// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package socks

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/hs"
	"github.com/gsoultan/gtor/onion"
)

type fakeDialer struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeDialer) DialIsolated(ctx context.Context, iso, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.calls = append(f.calls, iso+"|"+addr)
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	a, b := net.Pipe()
	go func() { io.Copy(b, b); b.Close() }()
	return a, nil
}

func start(t *testing.T, d Dialer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Dialer: d}
	go s.Serve(ln)
	t.Cleanup(func() { s.Close() })
	return ln.Addr().String()
}

// connect performs a client handshake; user "" means no auth.
func connect(t *testing.T, addr, user, pass string, atyp byte, dst []byte, port uint16) (net.Conn, byte) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	if user != "" {
		c.Write([]byte{5, 1, 2})
	} else {
		c.Write([]byte{5, 1, 0})
	}
	m := make([]byte, 2)
	io.ReadFull(br, m)
	if user != "" {
		if m[1] != 2 {
			t.Fatalf("method %x", m)
		}
		c.Write(append(append(append([]byte{1, byte(len(user))}, user...), byte(len(pass))), pass...))
		io.ReadFull(br, m)
		if m[1] != 0 {
			t.Fatal("auth refused")
		}
	}
	req := []byte{5, 1, 0, atyp}
	if atyp == 3 {
		req = append(req, byte(len(dst)))
	}
	req = append(req, dst...)
	req = append(req, byte(port>>8), byte(port))
	c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(br, rep); err != nil {
		t.Fatalf("reply: %v", err)
	}
	return &bufConn{c, br}, rep[1]
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func TestConnectAndIsolation(t *testing.T) {
	d := &fakeDialer{}
	addr := start(t, d)
	c, code := connect(t, addr, "", "", 3, []byte("example.com"), 443)
	if code != ReplySucceeded {
		t.Fatalf("code %x", code)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
	c.Close()
	c2, _ := connect(t, addr, "alice", "x", 1, []byte{10, 0, 0, 1}, 80)
	c2.Close()
	c3, _ := connect(t, addr, "bob", "", 4, net.ParseIP("2001:db8::1").To16(), 22)
	c3.Close()
	want := []string{"|example.com:443", "socks:5:alicex|10.0.0.1:80", "socks:3:bob|[2001:db8::1]:22"}
	d.mu.Lock()
	defer d.mu.Unlock()
	if fmt.Sprint(d.calls) != fmt.Sprint(want) {
		t.Fatalf("calls %q, want %q", d.calls, want)
	}
	// Different credentials must give different keys even when concatenated
	// strings match.
	if (Request{User: "ab", Pass: "c"}).Isolation() == (Request{User: "a", Pass: "bc"}).Isolation() {
		t.Fatal("isolation keys collide")
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		err  error
		want byte
	}{
		{&circuit.EndError{Reason: circuit.EndExitPolicy}, ReplyNotAllowed},
		{&circuit.EndError{Reason: circuit.EndConnectRefused}, ReplyConnectionRefused},
		{&circuit.EndError{Reason: circuit.EndResolveFailed}, ReplyHostUnreachable},
		{fmt.Errorf("x: %w", onion.ErrBadAddress), ReplyOnionBadAddress},
		{fmt.Errorf("%w on 6 HSDirs", hs.ErrDescriptorNotFound), ReplyOnionDescNotFound},
		{hs.ErrClientAuth, ReplyOnionMissingAuth},
		{fmt.Errorf("%w: %w", hs.ErrUnreachable, context.DeadlineExceeded), ReplyOnionIntroTimeout},
		{fmt.Errorf("%w: refused", hs.ErrUnreachable), ReplyOnionIntroFailed},
		{errors.New("boom"), ReplyGeneralFailure},
	}
	for _, tc := range cases {
		if got := ReplyCode(tc.err); got != tc.want {
			t.Errorf("%v: %x, want %x", tc.err, got, tc.want)
		}
	}
	addr := start(t, &fakeDialer{err: &circuit.EndError{Reason: circuit.EndExitPolicy}})
	_, code := connect(t, addr, "", "", 3, []byte("smtp.example"), 25)
	if code != ReplyNotAllowed {
		t.Fatalf("code %x", code)
	}
}

func TestRefusals(t *testing.T) {
	addr := start(t, &fakeDialer{})
	// SOCKS4 is dropped without a reply.
	c, _ := net.Dial("tcp", addr)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{4, 1, 0, 80, 1, 2, 3, 4, 0})
	if n, _ := c.Read(make([]byte, 8)); n != 0 {
		t.Fatal("SOCKS4 answered")
	}
	c.Close()
	// Only GSSAPI offered.
	c, _ = net.Dial("tcp", addr)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 1})
	m := make([]byte, 2)
	io.ReadFull(c, m)
	if !bytes.Equal(m, []byte{5, 0xFF}) {
		t.Fatalf("method reply %x", m)
	}
	c.Close()
	// BIND is refused with 0x07.
	c, _ = net.Dial("tcp", addr)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, m)
	c.Write([]byte{5, 2, 0, 1, 1, 2, 3, 4, 0, 80})
	rep := make([]byte, 10)
	io.ReadFull(c, rep)
	if rep[1] != ReplyCommandNotSupported {
		t.Fatalf("BIND reply %x", rep[1])
	}
	c.Close()
}

func FuzzHandshake(f *testing.F) {
	f.Add([]byte{5, 1, 0, 5, 1, 0, 3, 3, 'a', 'b', 'c', 0, 80})
	f.Add([]byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 1, 0, 4})
	f.Fuzz(func(t *testing.T, b []byte) {
		Handshake(bufio.NewReader(bytes.NewReader(b)), io.Discard)
	})
}
