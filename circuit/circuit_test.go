// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package circuit_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/internal/testnet"
	"github.com/gsoultan/gtor/link"
)

func relay(t *testing.T) *testnet.Relay {
	t.Helper()
	r, err := testnet.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		r.Close()
		if v := r.Violations(); len(v) > 0 {
			t.Errorf("relay saw protocol violations: %v", v)
		}
	})
	return r
}

func channel(t *testing.T, ctx context.Context, r *testnet.Relay) *link.Channel {
	t.Helper()
	c, err := link.Dial(ctx, r.Target(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := link.NewChannel(c)
	t.Cleanup(func() { ch.Close() })
	return ch
}

func TestCreateFastBeginDirLargeDocument(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	doc := make([]byte, 2<<20) // > circuit window: exercises SENDMEs
	rand.Read(doc)
	r := relay(t)
	r.Dir = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/tor/status-vote/current/consensus-microdesc" {
			http.NotFound(w, req)
			return
		}
		w.Write(doc)
	})
	circ, err := circuit.CreateFast(ctx, channel(t, ctx, r), circuit.Params{SendmeAcceptMinVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer circ.Close()
	s, err := circ.BeginDir(ctx)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(s, "GET /tor/status-vote/current/consensus-microdesc HTTP/1.0\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || !bytes.Equal(body, doc) {
		t.Fatalf("status %d, %d bytes", res.StatusCode, len(body))
	}
	s.Close()
}

func echoExit(hostport string) net.Conn {
	if hostport != "echo.example:7" {
		return nil
	}
	a, b := net.Pipe()
	go func() { io.Copy(b, b); b.Close() }()
	return a
}

func TestThreeHopStreamBothDirections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r1, r2, r3 := relay(t), relay(t), relay(t)
	r3.Exit = echoExit
	id := r1.Link.Keys.ID()
	circ, err := circuit.Create(ctx, channel(t, ctx, r1), id.RSA, r1.NtorPub, circuit.Params{SendmeAcceptMinVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer circ.Close()
	for _, r := range []*testnet.Relay{r2, r3} {
		if err := circ.Extend(ctx, r.ExtendTarget()); err != nil {
			t.Fatal(err)
		}
	}
	if circ.Len() != 3 {
		t.Fatalf("len %d", circ.Len())
	}
	s, err := circ.Begin(ctx, "echo.example:7")
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, 1<<20) // > both windows upstream
	rand.Read(msg)
	errc := make(chan error, 1)
	go func() { _, err := s.Write(msg); errc <- err }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("echo mismatch")
	}
	s.Close()
}

func TestExitRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := relay(t)
	r.Exit = echoExit
	circ, err := circuit.CreateFast(ctx, channel(t, ctx, r), circuit.Params{})
	if err != nil {
		t.Fatal(err)
	}
	defer circ.Close()
	_, err = circ.Begin(ctx, "blocked.example:25")
	var ee *circuit.EndError
	if !errors.As(err, &ee) || ee.Reason != circuit.EndExitPolicy {
		t.Fatalf("got %v", err)
	}
}

func TestExtendFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r1 := relay(t)
	gone, _ := testnet.Start()
	tgt := gone.ExtendTarget()
	gone.Close()
	circ, err := circuit.CreateFast(ctx, channel(t, ctx, r1), circuit.Params{})
	if err != nil {
		t.Fatal(err)
	}
	if err := circ.Extend(ctx, tgt); err == nil {
		t.Fatal("extend to a dead relay succeeded")
	}
	r1.Errors = nil // the relay records the failed dial; expected here
}

func TestWrongNtorKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := relay(t)
	id := r.Link.Keys.ID()
	var bad [32]byte
	bad[0] = 9
	if _, err := circuit.Create(ctx, channel(t, ctx, r), id.RSA, bad, circuit.Params{}); err == nil {
		t.Fatal("handshake with the wrong onion key succeeded")
	}
}

func TestStreamReadDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := relay(t)
	r.Exit = echoExit
	circ, err := circuit.CreateFast(ctx, channel(t, ctx, r), circuit.Params{})
	if err != nil {
		t.Fatal(err)
	}
	defer circ.Close()
	s, err := circ.Begin(ctx, "echo.example:7")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var ne net.Error
	if _, err := s.Read(make([]byte, 10)); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("got %v", err)
	}
	s.SetReadDeadline(time.Time{})
	s.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("after deadline reset: %q %v", buf, err)
	}
	if s.RemoteAddr().String() != "echo.example:7" {
		t.Fatal("remote addr")
	}
}
