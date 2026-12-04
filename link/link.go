// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package link opens authenticated Tor link connections ("channels") to
// relays: TLS, then the in-protocol v3 handshake of tor-spec §4 (VERSIONS,
// CERTS, AUTH_CHALLENGE, NETINFO), then cell traffic multiplexed by circuit.
package link

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gsoultan/gtor/cell"
	"github.com/gsoultan/gtor/cert"
)

// Versions are the link protocol versions gtor offers, as C tor does.
// Versions 4+ use 4-byte circuit IDs; gtor requires at least 4.
var Versions = []uint16{3, 4, 5}

const minVersion = 4

// Target names the relay to connect to and the identity it must prove.
type Target struct {
	Addr string   // host:port of the ORPort
	RSA  [20]byte // RSA identity digest (always known: consensus or fallback list)
	// Ed25519 is the expected Ed25519 identity; all zero when unknown (a
	// microdescriptor or fallback entry supplies it when it is known).
	Ed25519 [32]byte
}

// Dialer opens the TCP connection; net.Dialer satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Config tunes a connection. The zero value is usable.
type Config struct {
	Dialer Dialer
	Now    func() time.Time
}

func (c *Config) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Conn is an open, authenticated link connection.
type Conn struct {
	raw     net.Conn
	r       *bufio.Reader
	codec   cell.Codec
	wmu     sync.Mutex
	Version uint16
	Peer    cert.RelayIdentity
	// PeerAddrs are the addresses the relay says it has (NETINFO); a client
	// uses them to check it reached the relay at a canonical address.
	PeerAddrs []netip.Addr
	// ClockSkew is the relay's NETINFO clock minus ours. Relays may lie; it
	// is a hint for diagnosing "certificates not yet valid" failures.
	ClockSkew time.Duration
}

// ReadCell reads the next cell. Only one goroutine may read at a time.
func (c *Conn) ReadCell() (cell.Cell, error) { return c.codec.Read(c.r) }

// WriteCell writes a cell; safe for concurrent use.
func (c *Conn) WriteCell(cl cell.Cell) error {
	b, err := c.codec.Encode(cl)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.raw.Write(b)
	return err
}

// Close closes the connection.
func (c *Conn) Close() error { return c.raw.Close() }

// Dial connects to t and runs the client handshake.
func Dial(ctx context.Context, t Target, cfg *Config) (*Conn, error) {
	var d Dialer = &net.Dialer{}
	if cfg != nil && cfg.Dialer != nil {
		d = cfg.Dialer
	}
	raw, err := d.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return nil, err
	}
	c, err := Client(ctx, raw, t, cfg)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// fakeHostname mimics C tor's random SNI: "www." + 4..25 base32 chars + ".com".
func fakeHostname() string {
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	n, _ := rand.Int(rand.Reader, big.NewInt(22))
	b := make([]byte, 4+n.Int64())
	rand.Read(b)
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return "www." + string(b) + ".com"
}

// Client runs TLS and the initiator handshake over raw. The relay is
// authenticated by its CERTS cell, not by the TLS PKI.
func Client(ctx context.Context, raw net.Conn, t Target, cfg *Config) (*Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
		defer raw.SetDeadline(time.Time{})
	}
	tc := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true, // replaced by the CERTS cell check below
		ServerName:         fakeHostname(),
		MinVersion:         tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("link: tls: %w", err)
	}
	st := tc.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("link: relay sent no TLS certificate")
	}
	c := &Conn{raw: tc, r: bufio.NewReaderSize(tc, 16<<10)}
	if err := c.clientHandshake(t, st.PeerCertificates[0].Raw, remoteAddr(raw), cfg); err != nil {
		return nil, err
	}
	return c, nil
}

func remoteAddr(c net.Conn) netip.Addr {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

// ErrIdentity is returned when the relay is not the one we asked for.
var ErrIdentity = errors.New("link: relay identity does not match")

func (c *Conn) clientHandshake(t Target, tlsCert []byte, peer netip.Addr, cfg *Config) error {
	if err := c.codec.Write(c.raw, cell.Cell{Command: cell.Versions, Payload: cell.VersionsPayload(Versions...)}); err != nil {
		return err
	}
	v, err := c.readVersions()
	if err != nil {
		return err
	}
	c.Version, c.codec = v, cell.Codec{Version: v}

	var certs cert.Certs
	for {
		cl, err := c.ReadCell()
		if err != nil {
			return fmt.Errorf("link: handshake: %w", err)
		}
		switch cl.Command {
		case cell.VPadding, cell.Padding:
		case cell.Certs:
			if certs != nil {
				return errors.New("link: two CERTS cells")
			}
			if certs, err = cert.ParseCertsCell(cl.Payload); err != nil {
				return err
			}
		case cell.AuthChallenge:
			// We do not authenticate; a client ignores it (tor-spec §4.3).
			if certs == nil {
				return errors.New("link: AUTH_CHALLENGE before CERTS")
			}
		case cell.Netinfo:
			if certs == nil {
				return errors.New("link: NETINFO before CERTS")
			}
			now := cfg.now()
			id, err := cert.VerifyResponder(certs, tlsCert, now)
			if err != nil {
				return fmt.Errorf("link: %w", err)
			}
			if subtle.ConstantTimeCompare(id.RSA[:], t.RSA[:]) != 1 {
				return ErrIdentity
			}
			if t.Ed25519 != ([32]byte{}) && subtle.ConstantTimeCompare(id.Ed25519[:], t.Ed25519[:]) != 1 {
				return ErrIdentity
			}
			c.Peer = *id
			ts, _, addrs := ParseNetinfo(cl.Payload)
			if !ts.IsZero() {
				c.ClockSkew = ts.Sub(now)
			}
			c.PeerAddrs = addrs
			return c.WriteCell(cell.Cell{Command: cell.Netinfo, Payload: NetinfoPayload(time.Time{}, peer, nil)})
		default:
			return fmt.Errorf("link: unexpected %s cell during handshake", cl.Command)
		}
	}
}

func (c *Conn) readVersions() (uint16, error) {
	cl, err := cell.Codec{}.Read(c.r)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, fmt.Errorf("link: peer closed the connection after TLS without speaking Tor (a TLS-intercepting proxy or firewall in the path?): %w", err)
		}
		return 0, fmt.Errorf("link: versions: %w", err)
	}
	if cl.Command != cell.Versions {
		return 0, fmt.Errorf("link: expected VERSIONS, got %s", cl.Command)
	}
	theirs, err := cell.ParseVersions(cl.Payload)
	if err != nil {
		return 0, err
	}
	v := cell.HighestCommon(Versions, theirs)
	if v < minVersion {
		return 0, fmt.Errorf("link: no common link protocol version (peer offers %v)", theirs)
	}
	return v, nil
}

// NetinfoPayload builds a NETINFO body (tor-spec §4.5). Clients send a zero
// time and no addresses of their own, to avoid fingerprinting.
func NetinfoPayload(ts time.Time, other netip.Addr, mine []netip.Addr) []byte {
	b := make([]byte, 4, 64)
	if !ts.IsZero() {
		binary.BigEndian.PutUint32(b, uint32(ts.Unix()))
	}
	b = appendAddr(b, other)
	b = append(b, byte(len(mine)))
	for _, a := range mine {
		b = appendAddr(b, a)
	}
	return b
}

func appendAddr(b []byte, a netip.Addr) []byte {
	switch {
	case a.Is4():
		v := a.As4()
		return append(append(b, 4, 4), v[:]...)
	case a.Is6():
		v := a.As16()
		return append(append(b, 6, 16), v[:]...)
	default:
		return append(b, 4, 4, 0, 0, 0, 0)
	}
}

// ParseNetinfo parses a NETINFO body, ignoring malformed addresses and
// trailing bytes as tor-spec §4.5 requires.
func ParseNetinfo(p []byte) (ts time.Time, other netip.Addr, mine []netip.Addr) {
	if len(p) < 4 {
		return
	}
	if s := binary.BigEndian.Uint32(p); s != 0 {
		ts = time.Unix(int64(s), 0).UTC()
	}
	p = p[4:]
	readAddr := func() (netip.Addr, bool) {
		if len(p) < 2 || len(p) < 2+int(p[1]) {
			p = nil
			return netip.Addr{}, false
		}
		t, l, v := p[0], int(p[1]), p[2:2+int(p[1])]
		p = p[2+l:]
		switch {
		case t == 4 && l == 4:
			return netip.AddrFrom4([4]byte(v)), true
		case t == 6 && l == 16:
			return netip.AddrFrom16([16]byte(v)), true
		}
		return netip.Addr{}, true
	}
	other, _ = readAddr()
	if len(p) < 1 {
		return
	}
	n := int(p[0])
	p = p[1:]
	for i := 0; i < n; i++ {
		a, ok := readAddr()
		if !ok {
			break
		}
		if a.IsValid() {
			mine = append(mine, a)
		}
	}
	return
}

var _ io.Closer = (*Conn)(nil)
