// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package testnet runs in-process Tor relays for tests: real link
// handshakes, CREATE_FAST / CREATE2, EXTEND2 forwarding, BEGIN_DIR and
// BEGIN streams, and both directions of circuit and stream flow control
// with authenticated SENDMEs. It is test infrastructure, not a relay.
package testnet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/gsoultan/gtor/cell"
	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/crypto/fast"
	"github.com/gsoultan/gtor/crypto/ntor"
	"github.com/gsoultan/gtor/crypto/relaycrypto"
	"github.com/gsoultan/gtor/link"
)

// Relay is an in-process relay.
type Relay struct {
	Link    *link.Relay
	NtorSec [32]byte
	NtorPub [32]byte
	Addr    netip.AddrPort
	// Dir serves BEGIN_DIR requests.
	Dir http.Handler
	// Exit handles BEGIN: it returns a connection for host:port, or nil to
	// refuse.
	Exit func(hostport string) net.Conn

	ln net.Listener
	mu sync.Mutex
	// Onion-service roles: circuits registered as introduction points (by
	// auth key) and rendezvous points (by cookie).
	intros map[[32]byte]*rcirc
	rends  map[[20]byte]*rcirc
	// Errors records protocol violations the relay detected in the client.
	Errors []error
}

// Start launches a relay on 127.0.0.1.
func Start() (*Relay, error) {
	lr, err := link.NewRelay(time.Now())
	if err != nil {
		return nil, err
	}
	r := &Relay{Link: lr, intros: map[[32]byte]*rcirc{}, rends: map[[20]byte]*rcirc{}}
	rand.Read(r.NtorSec[:])
	pub, err := curve25519.X25519(r.NtorSec[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(r.NtorPub[:], pub)
	r.ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r.Addr = netip.MustParseAddrPort(r.ln.Addr().String())
	go r.serve()
	return r, nil
}

// Close stops the relay.
func (r *Relay) Close() { r.ln.Close() }

// Target returns the link target for this relay.
func (r *Relay) Target() link.Target {
	id := r.Link.Keys.ID()
	return link.Target{Addr: r.Addr.String(), RSA: id.RSA, Ed25519: id.Ed25519}
}

// ExtendTarget returns the EXTEND2 description of this relay.
func (r *Relay) ExtendTarget() circuit.ExtendTarget {
	id := r.Link.Keys.ID()
	return circuit.ExtendTarget{Addrs: []netip.AddrPort{r.Addr}, RSA: id.RSA, Ed25519: id.Ed25519, NtorKey: r.NtorPub}
}

// Violations returns the protocol errors recorded so far.
func (r *Relay) Violations() []error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]error(nil), r.Errors...)
}

func (r *Relay) violation(err error) {
	r.mu.Lock()
	r.Errors = append(r.Errors, err)
	r.mu.Unlock()
}

func (r *Relay) serve() {
	for {
		raw, err := r.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			c, err := r.Link.Accept(ctx, raw, time.Now())
			cancel()
			if err != nil {
				raw.Close()
				return
			}
			(&conn{r: r, c: c, circs: map[uint32]*rcirc{}}).run()
		}()
	}
}

type conn struct {
	r     *Relay
	c     *link.Conn
	mu    sync.Mutex
	circs map[uint32]*rcirc
}

// rcirc is the relay's state for one circuit.
type rcirc struct {
	conn   *conn
	id     uint32
	mu     sync.Mutex
	side   *relaycrypto.RelaySide
	next   *link.Circ // set after EXTEND2
	joined *rcirc     // the other half of a rendezvous

	pkgWin, delivWin int
	expect           [][20]byte
	streams          map[uint16]*rstream
	windowed         chan struct{}
}

type rstream struct {
	id               uint16
	pkgWin, delivWin int
	conn             net.Conn // exit stream
	toExit           chan []byte
	dirBuf           bytes.Buffer
	dir              bool
}

func (cn *conn) run() {
	defer cn.c.Close()
	for {
		cl, err := cn.c.ReadCell()
		if err != nil {
			return
		}
		cn.mu.Lock()
		rc := cn.circs[cl.CircID]
		cn.mu.Unlock()
		switch cl.Command {
		case cell.CreateFast:
			reply, k, err := fast.Server(rand.Reader, cl.Payload)
			if err != nil {
				return
			}
			hop, _ := relaycrypto.NewHop(k.Df[:], k.Db[:], k.Kf[:], k.Kb[:])
			cn.newCirc(cl.CircID, hop)
			cn.c.WriteCell(cell.Cell{CircID: cl.CircID, Command: cell.CreatedFast, Payload: reply})
		case cell.Create2:
			_, hdata, err := cell.ParseCreate2(cl.Payload)
			if err != nil {
				return
			}
			reply, k, err := ntor.Server(rand.Reader, cn.r.Link.Keys.ID().RSA, cn.r.NtorSec, cn.r.NtorPub, hdata)
			if err != nil {
				cn.c.WriteCell(cell.Cell{CircID: cl.CircID, Command: cell.Destroy, Payload: []byte{1}})
				continue
			}
			hop, _ := relaycrypto.NewHop(k.Df[:], k.Db[:], k.Kf[:], k.Kb[:])
			cn.newCirc(cl.CircID, hop)
			body, _ := cell.Created2Payload(reply)
			cn.c.WriteCell(cell.Cell{CircID: cl.CircID, Command: cell.Created2, Payload: body})
		case cell.Relay, cell.RelayEarly:
			if rc != nil {
				rc.forward(cl.Payload)
			}
		case cell.Destroy:
			if rc != nil {
				cn.mu.Lock()
				delete(cn.circs, cl.CircID)
				cn.mu.Unlock()
				if rc.next != nil {
					rc.next.Destroy(cell.DestroyDestroyed)
				}
			}
		}
	}
}

func (cn *conn) newCirc(id uint32, hop *relaycrypto.Hop) {
	cn.mu.Lock()
	cn.circs[id] = &rcirc{conn: cn, id: id, side: relaycrypto.NewRelaySide(hop),
		pkgWin: circuit.CircWindow, delivWin: circuit.CircWindow,
		streams: map[uint16]*rstream{}, windowed: make(chan struct{})}
	cn.mu.Unlock()
}

func (rc *rcirc) forward(body []byte) {
	rc.mu.Lock()
	ok, err := rc.side.Forward(body)
	if err == nil && !ok && rc.next == nil && rc.joined != nil {
		// Spliced rendezvous: pass the cell to the other circuit as a
		// backward cell, adding our layer for that side.
		j := rc.joined
		rc.mu.Unlock()
		j.mu.Lock()
		j.side.Backward(body)
		j.conn.c.WriteCell(cell.Cell{CircID: j.id, Command: cell.Relay, Payload: body})
		j.mu.Unlock()
		return
	}
	if err != nil || (!ok && rc.next == nil) {
		rc.mu.Unlock()
		rc.conn.r.violation(errors.New("unrecognized relay cell at last hop"))
		return
	}
	if !ok {
		next := rc.next
		rc.mu.Unlock()
		next.Send(cell.Relay, body)
		return
	}
	m, err := cell.ParseRelay(body)
	if err != nil {
		rc.mu.Unlock()
		rc.conn.r.violation(err)
		return
	}
	if m.Command == cell.RelayData {
		rc.delivWin--
		if rc.delivWin <= circuit.CircWindow-circuit.CircWindowIncrement {
			d := rc.side.LastReceived()
			rc.delivWin += circuit.CircWindowIncrement
			rc.sendLocked(cell.RelayCell{Command: cell.RelaySendme, Data: append([]byte{1, 0, 20}, d[:]...)})
		}
	}
	rc.mu.Unlock()
	rc.handle(m)
}

func (rc *rcirc) sendLocked(m cell.RelayCell) {
	body, _ := m.Marshal()
	rc.side.Originate(body)
	rc.conn.c.WriteCell(cell.Cell{CircID: rc.id, Command: cell.Relay, Payload: body})
}

func (rc *rcirc) send(m cell.RelayCell) {
	rc.mu.Lock()
	rc.sendLocked(m)
	rc.mu.Unlock()
}

func (rc *rcirc) handle(m cell.RelayCell) {
	switch m.Command {
	case cell.RelaySendme:
		rc.mu.Lock()
		defer rc.mu.Unlock()
		if m.StreamID == 0 {
			if len(m.Data) < 23 || m.Data[0] != 1 || len(rc.expect) == 0 ||
				subtle.ConstantTimeCompare(rc.expect[0][:], m.Data[3:23]) != 1 {
				rc.conn.r.violation(errors.New("bad circuit SENDME from client"))
				return
			}
			rc.expect = rc.expect[1:]
			rc.pkgWin += circuit.CircWindowIncrement
		} else if s := rc.streams[m.StreamID]; s != nil {
			s.pkgWin += circuit.StreamWindowIncr
		}
		close(rc.windowed)
		rc.windowed = make(chan struct{})
	case cell.RelayBeginDir:
		rc.mu.Lock()
		rc.streams[m.StreamID] = &rstream{id: m.StreamID, pkgWin: circuit.StreamWindow, delivWin: circuit.StreamWindow, dir: true}
		rc.mu.Unlock()
		rc.send(cell.RelayCell{Command: cell.RelayConnected, StreamID: m.StreamID})
	case cell.RelayBegin:
		hostport, _, _ := bytes.Cut(m.Data, []byte{0})
		var c net.Conn
		if rc.conn.r.Exit != nil {
			c = rc.conn.r.Exit(string(hostport))
		}
		if c == nil {
			rc.send(cell.RelayCell{Command: cell.RelayEnd, StreamID: m.StreamID, Data: []byte{circuit.EndExitPolicy}})
			return
		}
		// Writes to the exit connection go through a queue so that a slow
		// destination never blocks the relay's cell reader (a real relay
		// buffers the same way).
		s := &rstream{id: m.StreamID, pkgWin: circuit.StreamWindow, delivWin: circuit.StreamWindow, conn: c, toExit: make(chan []byte, 4096)}
		go func() {
			for b := range s.toExit {
				c.Write(b)
			}
		}()
		rc.mu.Lock()
		rc.streams[m.StreamID] = s
		rc.mu.Unlock()
		rc.send(cell.RelayCell{Command: cell.RelayConnected, StreamID: m.StreamID, Data: []byte{127, 0, 0, 1, 0, 0, 0, 60}})
		go rc.pump(s)
	case cell.RelayData:
		rc.mu.Lock()
		s := rc.streams[m.StreamID]
		if s == nil {
			rc.mu.Unlock()
			return
		}
		s.delivWin--
		if s.delivWin < 0 {
			rc.conn.r.violation(errors.New("client overran the stream window"))
		}
		if s.delivWin <= circuit.StreamWindow-circuit.StreamWindowIncr {
			s.delivWin += circuit.StreamWindowIncr
			rc.sendLocked(cell.RelayCell{Command: cell.RelaySendme, StreamID: m.StreamID})
		}
		rc.mu.Unlock()
		if s.dir {
			s.dirBuf.Write(m.Data)
			rc.maybeServeDir(s)
		} else {
			s.toExit <- m.Data
		}
	case cell.RelayEnd:
		rc.mu.Lock()
		s := rc.streams[m.StreamID]
		delete(rc.streams, m.StreamID)
		rc.mu.Unlock()
		if s != nil && s.conn != nil {
			close(s.toExit)
			s.conn.Close()
		}
	case cell.RelayExtend2:
		go rc.extend(m.Data)
	case cell.RelayEstablishIntro:
		if len(m.Data) < 3+32 || m.Data[0] != 2 {
			rc.conn.r.violation(errors.New("bad ESTABLISH_INTRO"))
			return
		}
		var k [32]byte
		copy(k[:], m.Data[3:35])
		r := rc.conn.r
		r.mu.Lock()
		r.intros[k] = rc
		r.mu.Unlock()
		rc.send(cell.RelayCell{Command: cell.RelayIntroEstablished, Data: []byte{0}})
	case cell.RelayIntroduce1:
		if len(m.Data) < 20+3+32 {
			rc.conn.r.violation(errors.New("short INTRODUCE1"))
			return
		}
		var k [32]byte
		copy(k[:], m.Data[23:55])
		r := rc.conn.r
		r.mu.Lock()
		svc := r.intros[k]
		r.mu.Unlock()
		if svc == nil {
			rc.send(cell.RelayCell{Command: cell.RelayIntroduceAck, Data: []byte{0, 1, 0}})
			return
		}
		svc.send(cell.RelayCell{Command: cell.RelayIntroduce2, Data: m.Data})
		rc.send(cell.RelayCell{Command: cell.RelayIntroduceAck, Data: []byte{0, 0, 0}})
	case cell.RelayEstablishRendezvous:
		if len(m.Data) < 20 {
			rc.conn.r.violation(errors.New("short ESTABLISH_RENDEZVOUS"))
			return
		}
		var ck [20]byte
		copy(ck[:], m.Data)
		r := rc.conn.r
		r.mu.Lock()
		r.rends[ck] = rc
		r.mu.Unlock()
		rc.send(cell.RelayCell{Command: cell.RelayRendezvousEstablished})
	case cell.RelayRendezvous1:
		if len(m.Data) < 20 {
			return
		}
		var ck [20]byte
		copy(ck[:], m.Data)
		r := rc.conn.r
		r.mu.Lock()
		client := r.rends[ck]
		delete(r.rends, ck)
		r.mu.Unlock()
		if client == nil {
			rc.conn.r.violation(errors.New("RENDEZVOUS1 with unknown cookie"))
			return
		}
		client.send(cell.RelayCell{Command: cell.RelayRendezvous2, Data: m.Data[20:]})
		client.mu.Lock()
		client.joined = rc
		client.mu.Unlock()
		rc.mu.Lock()
		rc.joined = client
		rc.mu.Unlock()
	}
}

func (rc *rcirc) maybeServeDir(s *rstream) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(s.dirBuf.Bytes())))
	if err != nil {
		return // incomplete request
	}
	rec := httptest.NewRecorder()
	if rc.conn.r.Dir != nil {
		rc.conn.r.Dir.ServeHTTP(rec, req)
	} else {
		rec.WriteHeader(http.StatusNotFound)
	}
	var out bytes.Buffer
	res := rec.Result()
	res.Write(&out)
	go func() {
		rc.sendStream(s, out.Bytes())
		rc.send(cell.RelayCell{Command: cell.RelayEnd, StreamID: s.id, Data: []byte{circuit.EndDone}})
	}()
}

func (rc *rcirc) pump(s *rstream) {
	buf := make([]byte, cell.MaxRelayData)
	for {
		n, err := s.conn.Read(buf)
		if n > 0 {
			rc.sendStream(s, buf[:n])
		}
		if err != nil {
			rc.send(cell.RelayCell{Command: cell.RelayEnd, StreamID: s.id, Data: []byte{circuit.EndDone}})
			return
		}
	}
}

// sendStream sends data respecting both windows, recording SENDME digests.
func (rc *rcirc) sendStream(s *rstream, data []byte) {
	for len(data) > 0 {
		chunk := data
		if len(chunk) > cell.MaxRelayData {
			chunk = chunk[:cell.MaxRelayData]
		}
		rc.mu.Lock()
		for rc.pkgWin <= 0 || s.pkgWin <= 0 {
			w := rc.windowed
			rc.mu.Unlock()
			select {
			case <-w:
			case <-time.After(10 * time.Second):
				rc.conn.r.violation(errors.New("client never sent SENDME"))
				return
			}
			rc.mu.Lock()
		}
		rc.sendLocked(cell.RelayCell{Command: cell.RelayData, StreamID: s.id, Data: chunk})
		rc.pkgWin--
		s.pkgWin--
		if rc.pkgWin%circuit.CircWindowIncrement == 0 {
			rc.expect = append(rc.expect, rc.side.LastSent())
		}
		rc.mu.Unlock()
		data = data[len(chunk):]
	}
}

func (rc *rcirc) extend(body []byte) {
	fail := func(err error) {
		rc.conn.r.violation(err)
		rc.send(cell.RelayCell{Command: cell.RelayTruncated, Data: []byte{byte(cell.DestroyConnectFailed)}})
	}
	if len(body) < 1 {
		fail(errors.New("empty EXTEND2"))
		return
	}
	n, p := int(body[0]), body[1:]
	var t link.Target
	for i := 0; i < n; i++ {
		if len(p) < 2 || len(p) < 2+int(p[1]) {
			fail(errors.New("bad link specifier"))
			return
		}
		ty, l, v := p[0], int(p[1]), p[2:2+int(p[1])]
		p = p[2+l:]
		switch {
		case ty == 0 && l == 6:
			t.Addr = netip.AddrPortFrom(netip.AddrFrom4([4]byte(v[:4])), binary.BigEndian.Uint16(v[4:])).String()
		case ty == 2 && l == 20:
			copy(t.RSA[:], v)
		case ty == 3 && l == 32:
			copy(t.Ed25519[:], v)
		}
	}
	if len(p) < 4 || len(p) < 4+int(binary.BigEndian.Uint16(p[2:])) {
		fail(errors.New("bad EXTEND2 handshake"))
		return
	}
	htype, hdata := binary.BigEndian.Uint16(p), p[4:4+int(binary.BigEndian.Uint16(p[2:]))]
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lc, err := link.Dial(ctx, t, nil)
	if err != nil {
		fail(fmt.Errorf("extend dial: %w", err))
		return
	}
	ch := link.NewChannel(lc)
	nc, err := ch.NewCirc()
	if err != nil {
		fail(err)
		return
	}
	c2, _ := cell.Create2Payload(htype, hdata)
	nc.Send(cell.Create2, c2)
	reply, err := nc.Recv(ctx)
	if err != nil || reply.Command != cell.Created2 {
		fail(fmt.Errorf("extend: no CREATED2: %v", err))
		return
	}
	hd, err := cell.ParseCreated2(reply.Payload)
	if err != nil {
		fail(err)
		return
	}
	rc.mu.Lock()
	rc.next = nc
	rc.mu.Unlock()
	go func() {
		for {
			cl, err := nc.Recv(context.Background())
			if err != nil {
				return
			}
			if cl.Command == cell.Relay || cl.Command == cell.RelayEarly {
				rc.mu.Lock()
				rc.side.Backward(cl.Payload)
				rc.conn.c.WriteCell(cell.Cell{CircID: rc.id, Command: cell.Relay, Payload: cl.Payload})
				rc.mu.Unlock()
			}
		}
	}()
	out := binary.BigEndian.AppendUint16(nil, uint16(len(hd)))
	rc.send(cell.RelayCell{Command: cell.RelayExtended2, Data: append(out, hd...)})
}
