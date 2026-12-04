// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package link

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gsoultan/gtor/cell"
)

func handshake(t *testing.T, r *Relay, target func(*Relay) Target) (*Conn, *Conn, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			ch <- res{nil, err}
			return
		}
		c, err := r.Accept(ctx, raw, time.Now())
		if err != nil {
			raw.Close()
		}
		ch <- res{c, err}
	}()
	tg := target(r)
	tg.Addr = ln.Addr().String()
	c, err := Dial(ctx, tg, nil)
	rr := <-ch
	if err == nil && rr.err != nil {
		t.Fatalf("relay side: %v", rr.err)
	}
	return c, rr.c, err
}

func newRelay(t *testing.T) *Relay {
	t.Helper()
	r, err := NewRelay(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func exact(r *Relay) Target {
	id := r.Keys.ID()
	return Target{RSA: id.RSA, Ed25519: id.Ed25519}
}

func TestHandshake(t *testing.T) {
	r := newRelay(t)
	c, s, err := handshake(t, r, exact)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer s.Close()
	if c.Version != 5 || s.Version != 5 {
		t.Fatalf("versions %d/%d", c.Version, s.Version)
	}
	if c.Peer != r.Keys.ID() {
		t.Fatal("peer identity not recorded")
	}
	// Cells flow both ways with 4-byte circuit IDs.
	go s.WriteCell(cell.Cell{CircID: 0x80000001, Command: cell.Relay, Payload: []byte("hi")})
	got, err := c.ReadCell()
	if err != nil || got.CircID != 0x80000001 || !bytes.HasPrefix(got.Payload, []byte("hi")) {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestHandshakeRSAOnlyTarget(t *testing.T) {
	r := newRelay(t)
	c, s, err := handshake(t, r, func(r *Relay) Target { return Target{RSA: r.Keys.ID().RSA} })
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s.Close()
}

func TestHandshakeWrongIdentity(t *testing.T) {
	for name, mut := range map[string]func(*Target){
		"rsa": func(t *Target) { t.RSA[0] ^= 1 },
		"ed":  func(t *Target) { t.Ed25519[5] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRelay(t)
			c, _, err := handshake(t, r, func(r *Relay) Target { tg := exact(r); mut(&tg); return tg })
			if !errors.Is(err, ErrIdentity) {
				t.Fatalf("got %v (conn %v)", err, c)
			}
		})
	}
}

func TestNetinfoRoundTrip(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	other := netip.MustParseAddr("192.0.2.7")
	mine := []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")}
	ts, o, m := ParseNetinfo(append(NetinfoPayload(now, other, mine), 0xff, 0xff))
	if !ts.Equal(now) || o != other || len(m) != 2 || m[1] != mine[1] {
		t.Fatalf("got %v %v %v", ts, o, m)
	}
	// Arti's NETINFO vector: zero time, other 127.0.0.2, one address 127.0.0.3.
	ts, o, m = ParseNetinfo([]byte{0, 0, 0, 0, 4, 4, 127, 0, 0, 2, 1, 4, 4, 127, 0, 0, 3})
	if !ts.IsZero() || o != netip.MustParseAddr("127.0.0.2") || len(m) != 1 || m[0] != netip.MustParseAddr("127.0.0.3") {
		t.Fatalf("vector: %v %v %v", ts, o, m)
	}
	// Bad ALEN is ignored, not fatal.
	_, o, _ = ParseNetinfo([]byte{0, 0, 0, 0, 4, 3, 1, 2, 3, 0})
	if o.IsValid() {
		t.Fatal("accepted bad ALEN")
	}
	if !bytes.Equal(NetinfoPayload(time.Time{}, other, nil)[:4], []byte{0, 0, 0, 0}) {
		t.Fatal("client NETINFO must carry a zero timestamp")
	}
}

func TestChannelMux(t *testing.T) {
	r := newRelay(t)
	c, s, err := handshake(t, r, exact)
	if err != nil {
		t.Fatal(err)
	}
	ch := NewChannel(c)
	defer ch.Close()
	defer s.Close()
	a, _ := ch.NewCirc()
	b, _ := ch.NewCirc()
	if a.ID&0x80000000 == 0 || a.ID == b.ID {
		t.Fatalf("ids %x %x", a.ID, b.ID)
	}
	if err := a.Send(cell.CreateFast, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ReadCell(); got.CircID != a.ID || got.Command != cell.CreateFast {
		t.Fatalf("relay got %+v", got)
	}
	s.WriteCell(cell.Cell{CircID: b.ID, Command: cell.Relay, Payload: []byte("to b")})
	s.WriteCell(cell.Cell{CircID: 0x8000beef, Command: cell.Relay}) // unknown circuit: dropped
	s.WriteCell(cell.Cell{Command: cell.Padding})
	s.WriteCell(cell.Cell{CircID: a.ID, Command: cell.Relay, Payload: []byte("to a")})
	s.WriteCell(cell.Cell{CircID: a.ID, Command: cell.Destroy, Payload: []byte{byte(cell.DestroyFinished)}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got, err := b.Recv(ctx); err != nil || !bytes.HasPrefix(got.Payload, []byte("to b")) {
		t.Fatalf("b: %v %v", got, err)
	}
	if got, err := a.Recv(ctx); err != nil || !bytes.HasPrefix(got.Payload, []byte("to a")) {
		t.Fatalf("a: %v %v", got, err)
	}
	var de *DestroyedError
	if _, err := a.Recv(ctx); !errors.As(err, &de) || de.Reason != cell.DestroyFinished {
		t.Fatalf("a after destroy: %v", err)
	}
	b.Destroy(cell.DestroyRequested)
	if got, _ := s.ReadCell(); got.Command != cell.Destroy || got.CircID != b.ID {
		t.Fatalf("relay got %+v", got)
	}
	// Channel death closes circuits.
	d, _ := ch.NewCirc()
	s.Close()
	if _, err := d.Recv(ctx); err == nil {
		t.Fatal("circuit survived channel close")
	}
	<-ch.Done()
}
