// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package circuit builds Tor circuits over link channels and carries
// streams on them: CREATE_FAST / CREATE2 (ntor), EXTEND2, relay cell
// crypto, authenticated circuit SENDMEs and stream flow control
// (tor-spec §5–§7).
package circuit

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/gsoultan/gtor/cell"
	"github.com/gsoultan/gtor/crypto/fast"
	"github.com/gsoultan/gtor/crypto/ntor"
	"github.com/gsoultan/gtor/crypto/relaycrypto"
	"github.com/gsoultan/gtor/link"
)

// Flow-control constants (tor-spec §7.3, §7.4). The circuit window can be
// overridden by the consensus "circwindow" parameter.
const (
	CircWindow          = 1000
	CircWindowIncrement = 100
	StreamWindow        = 500
	StreamWindowIncr    = 50
	maxRelayEarly       = 8
)

// Params are consensus-derived circuit parameters.
type Params struct {
	CircWindow int // circwindow, default 1000
	// SendmeEmitMinVersion is sendme_emit_min_version (0 or 1); gtor
	// always emits v1, which every current relay accepts.
	SendmeAcceptMinVersion int // sendme_accept_min_version
}

func (p Params) circWindow() int {
	if p.CircWindow >= 100 && p.CircWindow <= 1000 {
		return p.CircWindow
	}
	return CircWindow
}

// Errors.
var (
	ErrClosed   = errors.New("circuit: closed")
	ErrProtocol = errors.New("circuit: protocol violation")
)

type hopState struct {
	pkgWin, delivWin int
	expect           [][20]byte // digests of every 100th DATA cell sent
}

// Circuit is an origin circuit.
type Circuit struct {
	lc     *link.Circ
	params Params

	mu        sync.Mutex
	crypt     relaycrypto.OriginCircuit
	hops      []*hopState
	streams   map[uint16]*Stream
	nextID    uint16
	early     int
	windowed  chan struct{} // closed and replaced whenever a window opens
	ctrl      chan ctrlMsg
	accept    chan *Stream // non-nil when incoming BEGINs are accepted
	dead      chan struct{}
	err       error
	closeOnce sync.Once
}

type ctrlMsg struct {
	hop int
	rc  cell.RelayCell
}

func newCircuit(lc *link.Circ, p Params) *Circuit {
	var b [2]byte
	rand.Read(b[:])
	return &Circuit{
		lc: lc, params: p,
		streams:  map[uint16]*Stream{},
		nextID:   binary.BigEndian.Uint16(b[:]) | 1,
		early:    maxRelayEarly,
		windowed: make(chan struct{}),
		ctrl:     make(chan ctrlMsg, 16),
		dead:     make(chan struct{}),
	}
}

// CreateFast builds a one-hop circuit with CREATE_FAST, as tor does for
// directory fetches from relays whose onion key it does not know.
func CreateFast(ctx context.Context, ch *link.Channel, p Params) (*Circuit, error) {
	lc, err := ch.NewCirc()
	if err != nil {
		return nil, err
	}
	st, x, err := fast.NewClient(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := lc.Send(cell.CreateFast, x); err != nil {
		return nil, err
	}
	reply, err := awaitCreated(ctx, lc, cell.CreatedFast)
	if err != nil {
		return nil, err
	}
	k, err := st.Finish(reply)
	if err != nil {
		lc.Destroy(cell.DestroyProtocol)
		return nil, err
	}
	hop, err := relaycrypto.NewHop(k.Df[:], k.Db[:], k.Kf[:], k.Kb[:])
	if err != nil {
		return nil, err
	}
	return start(lc, p, hop), nil
}

// Create builds a one-hop circuit with an ntor CREATE2 handshake.
func Create(ctx context.Context, ch *link.Channel, id [20]byte, ntorKey [32]byte, p Params) (*Circuit, error) {
	lc, err := ch.NewCirc()
	if err != nil {
		return nil, err
	}
	st, hs, err := ntor.NewClient(rand.Reader, id, ntorKey)
	if err != nil {
		return nil, err
	}
	body, err := cell.Create2Payload(cell.HandshakeNtor, hs)
	if err != nil {
		return nil, err
	}
	if err := lc.Send(cell.Create2, body); err != nil {
		return nil, err
	}
	reply, err := awaitCreated(ctx, lc, cell.Created2)
	if err != nil {
		return nil, err
	}
	hdata, err := cell.ParseCreated2(reply)
	if err != nil {
		lc.Destroy(cell.DestroyProtocol)
		return nil, err
	}
	hop, err := finishNtor(st, hdata)
	if err != nil {
		lc.Destroy(cell.DestroyProtocol)
		return nil, err
	}
	return start(lc, p, hop), nil
}

func finishNtor(st *ntor.ClientState, hdata []byte) (*relaycrypto.Hop, error) {
	k, err := st.Finish(hdata)
	if err != nil {
		return nil, err
	}
	return relaycrypto.NewHop(k.Df[:], k.Db[:], k.Kf[:], k.Kb[:])
}

func awaitCreated(ctx context.Context, lc *link.Circ, want cell.Command) ([]byte, error) {
	cl, err := lc.Recv(ctx)
	if err != nil {
		lc.Destroy(cell.DestroyFinished)
		return nil, err
	}
	if cl.Command != want {
		lc.Destroy(cell.DestroyProtocol)
		return nil, fmt.Errorf("%w: got %s, want %s", ErrProtocol, cl.Command, want)
	}
	return cl.Payload, nil
}

func start(lc *link.Circ, p Params, hop *relaycrypto.Hop) *Circuit {
	c := newCircuit(lc, p)
	c.addHop(hop)
	go c.readLoop()
	return c
}

func (c *Circuit) addHop(h *relaycrypto.Hop) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.crypt.Add(h)
	w := c.params.circWindow()
	c.hops = append(c.hops, &hopState{pkgWin: w, delivWin: w})
}

// EnableAccept makes the circuit accept RELAY_BEGIN cells from its last
// hop, as an onion service does on a rendezvous circuit. Accepted streams
// are returned by Accept.
func (c *Circuit) EnableAccept() {
	c.mu.Lock()
	if c.accept == nil {
		c.accept = make(chan *Stream, 64)
	}
	c.mu.Unlock()
}

// Accept returns the next stream a client opened (see EnableAccept).
func (c *Circuit) Accept(ctx context.Context) (*Stream, error) {
	c.mu.Lock()
	ch := c.accept
	c.mu.Unlock()
	if ch == nil {
		return nil, errors.New("circuit: accepting is not enabled")
	}
	select {
	case s := <-ch:
		return s, nil
	case <-c.dead:
		return nil, c.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// AddVirtualHop appends an end-to-end hop that is not a relay, such as the
// onion service's layer after a rendezvous (rend-spec-v3 §4.2.1).
func (c *Circuit) AddVirtualHop(h *relaycrypto.Hop) { c.addHop(h) }

// Len returns the number of hops.
func (c *Circuit) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.hops)
}

// Done is closed when the circuit dies.
func (c *Circuit) Done() <-chan struct{} { return c.dead }

// Err returns why the circuit died.
func (c *Circuit) Err() error {
	select {
	case <-c.dead:
		return c.err
	default:
		return nil
	}
}

// Close destroys the circuit.
func (c *Circuit) Close() error {
	c.lc.Destroy(cell.DestroyRequested)
	c.fail(ErrClosed)
	return nil
}

func (c *Circuit) fail(err error) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.err = err
		streams := c.streams
		c.streams = map[uint16]*Stream{}
		c.mu.Unlock()
		for _, s := range streams {
			s.remoteClosed(err)
		}
		close(c.dead)
	})
}

// teardown sends DESTROY for a protocol violation and fails the circuit.
func (c *Circuit) teardown(err error) {
	c.lc.Destroy(cell.DestroyProtocol)
	c.fail(err)
}

// send encrypts and sends one relay cell to hop. Callers hold c.mu.
func (c *Circuit) sendLocked(hop int, rc cell.RelayCell) error {
	select {
	case <-c.dead:
		return c.err
	default:
	}
	body, err := rc.Marshal()
	if err != nil {
		return err
	}
	if err := c.crypt.Encrypt(hop, body); err != nil {
		return err
	}
	cmd := cell.Relay
	// C tor spends RELAY_EARLY on EXTEND2 and on any cell not addressed
	// to the first hop, while it has any left (tor-spec §5.6).
	if c.early > 0 && (rc.Command == cell.RelayExtend2 || hop != 0) {
		cmd = cell.RelayEarly
		c.early--
	}
	return c.lc.Send(cmd, body)
}

// Send sends a non-DATA relay cell to hop (0-based).
func (c *Circuit) Send(hop int, rc cell.RelayCell) error {
	if rc.Command == cell.RelayData {
		return errors.New("circuit: use a stream to send DATA")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if hop < 0 || hop >= len(c.hops) {
		return errors.New("circuit: no such hop")
	}
	return c.sendLocked(hop, rc)
}

// Recv returns the next stream-0 control cell that is not handled by the
// circuit itself (e.g. INTRODUCE_ACK, RENDEZVOUS2).
func (c *Circuit) Recv(ctx context.Context) (hop int, rc cell.RelayCell, err error) {
	select {
	case m := <-c.ctrl:
		return m.hop, m.rc, nil
	case <-c.dead:
		return 0, cell.RelayCell{}, c.err
	case <-ctx.Done():
		return 0, cell.RelayCell{}, ctx.Err()
	}
}

func (c *Circuit) readLoop() {
	ctx := context.Background()
	for {
		cl, err := c.lc.Recv(ctx)
		if err != nil {
			c.fail(err)
			return
		}
		switch cl.Command {
		case cell.Relay, cell.RelayEarly:
		default:
			c.teardown(fmt.Errorf("%w: unexpected %s cell", ErrProtocol, cl.Command))
			return
		}
		if err := c.handleRelay(cl.Payload); err != nil {
			c.teardown(err)
			return
		}
	}
}

func (c *Circuit) handleRelay(body []byte) error {
	c.mu.Lock()
	hop, err := c.crypt.Decrypt(body)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	rc, err := cell.ParseRelay(body)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	hs := c.hops[hop]
	if rc.Command == cell.RelayData {
		hs.delivWin--
		if hs.delivWin < 0 {
			c.mu.Unlock()
			return fmt.Errorf("%w: circuit deliver window exceeded", ErrProtocol)
		}
		if hs.delivWin <= c.params.circWindow()-CircWindowIncrement {
			// Authenticated SENDME carrying the digest of the cell that
			// triggered it (tor-spec §7.3.1).
			d := c.crypt.LastReceived(hop)
			data := append([]byte{1, 0, 20}, d[:]...)
			hs.delivWin += CircWindowIncrement
			if err := c.sendLocked(hop, cell.RelayCell{Command: cell.RelaySendme, Data: data}); err != nil {
				c.mu.Unlock()
				return err
			}
		}
	}
	if rc.StreamID == 0 {
		switch rc.Command {
		case cell.RelaySendme:
			err := c.circuitSendme(hs, rc.Data)
			c.mu.Unlock()
			return err
		case cell.RelayData, cell.RelayBegin, cell.RelayConnected, cell.RelayEnd, cell.RelayResolved:
			c.mu.Unlock()
			return fmt.Errorf("%w: stream command %d on stream 0", ErrProtocol, rc.Command)
		case cell.RelayDrop:
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()
		select {
		case c.ctrl <- ctrlMsg{hop, rc}:
			return nil
		default:
			return fmt.Errorf("%w: too many unread control cells", ErrProtocol)
		}
	}
	s := c.streams[rc.StreamID]
	if s == nil && rc.Command == cell.RelayBegin && c.accept != nil && hop == len(c.hops)-1 {
		// An onion service accepting a client's stream (rend-spec-v3 §4).
		target, _, _ := strings.Cut(string(rc.Data), "\x00")
		s = &Stream{c: c, id: rc.StreamID, hop: hop, target: target, pkgWin: StreamWindow, delivWin: StreamWindow,
			connected: make(chan struct{}), notify: make(chan struct{}, 1)}
		s.markConnected()
		c.streams[rc.StreamID] = s
		err := c.sendLocked(hop, cell.RelayCell{Command: cell.RelayConnected, StreamID: rc.StreamID})
		c.mu.Unlock()
		if err != nil {
			return err
		}
		select {
		case c.accept <- s:
		default:
			s.Close() // nobody is accepting fast enough
		}
		return nil
	}
	if s == nil || s.hop != hop {
		c.mu.Unlock()
		return nil // late cells for a stream we closed are normal
	}
	if rc.Command == cell.RelaySendme {
		if s.pkgWin+StreamWindowIncr > StreamWindow {
			c.mu.Unlock()
			return fmt.Errorf("%w: stream SENDME overflows the window", ErrProtocol)
		}
		s.pkgWin += StreamWindowIncr
		c.signalLocked()
		c.mu.Unlock()
		return nil
	}
	if rc.Command == cell.RelayEnd {
		delete(c.streams, rc.StreamID)
	}
	c.mu.Unlock()
	return s.deliver(rc)
}

func (c *Circuit) circuitSendme(hs *hopState, data []byte) error {
	version := 0
	if len(data) > 0 {
		version = int(data[0])
	}
	if version < c.params.SendmeAcceptMinVersion {
		return fmt.Errorf("%w: SENDME version %d below minimum", ErrProtocol, version)
	}
	switch version {
	case 0:
	case 1:
		if len(data) < 3 || int(binary.BigEndian.Uint16(data[1:3])) < 20 || len(data) < 23 {
			return fmt.Errorf("%w: short authenticated SENDME", ErrProtocol)
		}
		if len(hs.expect) == 0 {
			return fmt.Errorf("%w: unexpected SENDME", ErrProtocol)
		}
		want := hs.expect[0]
		hs.expect = hs.expect[1:]
		if subtle.ConstantTimeCompare(want[:], data[3:23]) != 1 {
			return fmt.Errorf("%w: SENDME digest mismatch", ErrProtocol)
		}
	default:
		return fmt.Errorf("%w: unknown SENDME version %d", ErrProtocol, version)
	}
	if version == 0 && len(hs.expect) > 0 {
		hs.expect = hs.expect[1:]
	}
	if hs.pkgWin+CircWindowIncrement > c.params.circWindow() {
		return fmt.Errorf("%w: SENDME overflows the package window", ErrProtocol)
	}
	hs.pkgWin += CircWindowIncrement
	c.signalLocked()
	return nil
}

func (c *Circuit) signalLocked() {
	close(c.windowed)
	c.windowed = make(chan struct{})
}

// sendData sends one DATA cell on stream s, waiting for both windows.
func (c *Circuit) sendData(ctx context.Context, s *Stream, data []byte) error {
	c.mu.Lock()
	for {
		select {
		case <-c.dead:
			c.mu.Unlock()
			return c.err
		default:
		}
		hs := c.hops[s.hop]
		if hs.pkgWin > 0 && s.pkgWin > 0 {
			break
		}
		wait := c.windowed
		c.mu.Unlock()
		select {
		case <-wait:
		case <-c.dead:
		case <-ctx.Done():
			return ctx.Err()
		}
		c.mu.Lock()
	}
	defer c.mu.Unlock()
	hs := c.hops[s.hop]
	if err := c.sendLocked(s.hop, cell.RelayCell{Command: cell.RelayData, StreamID: s.id, Data: data}); err != nil {
		return err
	}
	hs.pkgWin--
	s.pkgWin--
	if hs.pkgWin%CircWindowIncrement == 0 {
		hs.expect = append(hs.expect, c.crypt.LastSent(s.hop))
	}
	return nil
}

// ExtendTarget describes the next hop for EXTEND2.
type ExtendTarget struct {
	// RawLinkSpecs, when set, is a complete link specifier block (NSPEC
	// and specifiers) sent verbatim, as onion-service descriptors require
	// for introduction points; Addrs and Ed25519 are then ignored.
	RawLinkSpecs []byte
	Addrs        []netip.AddrPort
	RSA          [20]byte
	Ed25519      [32]byte // zero when unknown
	NtorKey      [32]byte
}

// LinkSpecs encodes EXTEND2 link specifiers in C tor's order: IPv4, legacy
// identity, Ed25519 identity, IPv6 (tor-spec §5.1.2).
func (t ExtendTarget) LinkSpecs() ([]byte, error) {
	if len(t.RawLinkSpecs) > 0 {
		return append([]byte(nil), t.RawLinkSpecs...), nil
	}
	var v4, v6 *netip.AddrPort
	for i := range t.Addrs {
		a := t.Addrs[i]
		if a.Addr().Unmap().Is4() && v4 == nil {
			v4 = &a
		} else if a.Addr().Is6() && !a.Addr().Is4In6() && v6 == nil {
			v6 = &a
		}
	}
	if v4 == nil && v6 == nil {
		return nil, errors.New("circuit: extend target has no address")
	}
	n := byte(0)
	b := []byte{0}
	if v4 != nil {
		ip := v4.Addr().Unmap().As4()
		b = append(append(b, 0, 6), ip[:]...)
		b = binary.BigEndian.AppendUint16(b, v4.Port())
		n++
	}
	b = append(append(b, 2, 20), t.RSA[:]...)
	n++
	if t.Ed25519 != ([32]byte{}) {
		b = append(append(b, 3, 32), t.Ed25519[:]...)
		n++
	}
	if v6 != nil {
		ip := v6.Addr().As16()
		b = append(append(b, 1, 18), ip[:]...)
		b = binary.BigEndian.AppendUint16(b, v6.Port())
		n++
	}
	b[0] = n
	return b, nil
}

// Extend adds a hop with EXTEND2 and an ntor handshake.
func (c *Circuit) Extend(ctx context.Context, t ExtendTarget) error {
	specs, err := t.LinkSpecs()
	if err != nil {
		return err
	}
	st, hs, err := ntor.NewClient(rand.Reader, t.RSA, t.NtorKey)
	if err != nil {
		return err
	}
	body := append(specs, 0, byte(cell.HandshakeNtor), byte(len(hs)>>8), byte(len(hs)))
	body = append(body, hs...)
	c.mu.Lock()
	last := len(c.hops) - 1
	err = c.sendLocked(last, cell.RelayCell{Command: cell.RelayExtend2, Data: body})
	c.mu.Unlock()
	if err != nil {
		return err
	}
	for {
		hop, rc, err := c.Recv(ctx)
		if err != nil {
			c.Close()
			return err
		}
		if hop != last {
			continue
		}
		switch rc.Command {
		case cell.RelayExtended2:
			if len(rc.Data) < 2 || len(rc.Data) < 2+int(binary.BigEndian.Uint16(rc.Data)) {
				c.teardown(fmt.Errorf("%w: short EXTENDED2", ErrProtocol))
				return c.err
			}
			h, err := finishNtor(st, rc.Data[2:2+int(binary.BigEndian.Uint16(rc.Data))])
			if err != nil {
				c.teardown(err)
				return err
			}
			c.addHop(h)
			return nil
		case cell.RelayTruncated:
			c.Close()
			reason := byte(0)
			if len(rc.Data) > 0 {
				reason = rc.Data[0]
			}
			return fmt.Errorf("circuit: extend failed (TRUNCATED, reason %d)", reason)
		}
	}
}
