// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package gtor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gsoultan/gtor/internal/testnet"
	"github.com/gsoultan/gtor/internal/testnet/onionsvc"
	"github.com/gsoultan/gtor/onion"
	"github.com/gsoultan/gtor/socks"
)

func testNetwork(t *testing.T) *testnet.Network {
	t.Helper()
	nw, err := testnet.NewNetwork(7, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	nw.EchoExit()
	t.Cleanup(nw.Close)
	return nw
}

func testClient(t *testing.T, nw *testnet.Network, dataDir string) *Client {
	t.Helper()
	c, err := New(Config{DataDir: dataDir, Fallbacks: nw.Fallbacks(), Trusted: nw.Trusted(), AllowSameSubnet: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func echo(t *testing.T, ctx context.Context, c *Client, iso string) {
	t.Helper()
	conn, err := c.DialIsolated(ctx, iso, "tcp", "echo.example:7")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("hello tor")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 9)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello tor" {
		t.Fatalf("echo %q %v", buf, err)
	}
}

func TestClientEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	nw := testNetwork(t)
	dataDir := t.TempDir()
	c := testClient(t, nw, dataDir)
	if err := c.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(c.NetDir().Relays); n != 7 {
		t.Fatalf("netdir has %d relays", n)
	}
	echo(t, ctx, c, "")
	echo(t, ctx, c, "") // reuses the circuit
	c.mu.Lock()
	pooled := len(c.pool)
	c.mu.Unlock()
	if pooled != 1 {
		t.Fatalf("pool has %d circuits after two same-isolation streams", pooled)
	}
	echo(t, ctx, c, "engagement-42")
	c.mu.Lock()
	pooled = len(c.pool)
	c.mu.Unlock()
	if pooled != 2 {
		t.Fatalf("isolated stream shared a circuit (pool %d)", pooled)
	}
	// Exit refusal surfaces as an end reason, not a hang.
	if _, err := c.Dial(ctx, "tcp", "blocked.example:25"); err == nil {
		t.Fatal("dial to a refused destination succeeded")
	}
	if _, err := c.Dial(ctx, "tcp", "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvw.onion:80"); !errors.Is(err, onion.ErrBadAddress) {
		t.Fatalf("onion: %v", err)
	}
	primary := c.guards.Primary()
	c.Close()

	// A second client on the same data directory starts from the cache and
	// keeps the same guards.
	fetches := nw.ConsensusFetches.Load()
	c2 := testClient(t, nw, dataDir)
	if err := c2.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if nw.ConsensusFetches.Load() != fetches {
		t.Fatal("second bootstrap refetched the consensus despite a live cache")
	}
	if p2 := c2.guards.Primary(); len(p2) == 0 || p2[0] != primary[0] {
		t.Fatal("guards did not persist across restarts")
	}
	echo(t, ctx, c2, "")
}

func TestClientRefresh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	nw := testNetwork(t)
	c := testClient(t, nw, "")
	if err := c.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	// The same consensus again is refused as not newer: proves the refresh
	// path (guard directory circuit, verification) runs end to end.
	if err := c.Refresh(ctx); err == nil || err.Error() != "gtor: directory served an older consensus" {
		t.Fatalf("refresh: %v", err)
	}
}

func TestClientOnionService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	nw := testNetwork(t)
	svc, err := onionsvc.Start(nw, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	c := testClient(t, nw, t.TempDir())
	if err := c.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := c.Dial(ctx, "tcp", svc.Addr.String()+":80")
	if err != nil {
		t.Fatalf("dial onion: %v (service errors %v, relay errors %v)", err, svc.Errors(), nw.Violations())
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	msg := bytes.Repeat([]byte("onion!"), 20000)
	go conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("onion echo: %v (service errors %v)", err, svc.Errors())
	}
	// A second stream reuses the rendezvous circuit.
	conn2, err := c.Dial(ctx, "tcp", svc.Addr.String()+":80")
	if err != nil {
		t.Fatal(err)
	}
	conn2.Close()
	if svc.Introductions() != 1 {
		t.Errorf("introductions = %d, want 1 (rendezvous circuit reuse)", svc.Introductions())
	}
}

func TestSOCKSFrontEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	nw := testNetwork(t)
	svc, err := onionsvc.Start(nw, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	c := testClient(t, nw, t.TempDir())
	if err := c.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &socks.Server{Dialer: c}
	go srv.Serve(ln)
	defer srv.Close()
	for _, host := range []string{"echo.example:7", svc.Addr.String() + ":80"} {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		h, p, _ := net.SplitHostPort(host)
		port, _ := strconv.Atoi(p)
		req := []byte{5, 1, 0, 5, 1, 0, 3, byte(len(h))}
		req = append(req, h...)
		req = append(req, byte(port>>8), byte(port))
		conn.Write(append(req, "through socks"...))
		rep := make([]byte, 12)
		if _, err := io.ReadFull(conn, rep); err != nil || rep[3] != 0 {
			t.Fatalf("%s: reply %x %v", host, rep, err)
		}
		got := make([]byte, len("through socks"))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "through socks" {
			t.Fatalf("%s: echo %q %v", host, got, err)
		}
		conn.Close()
	}
}
