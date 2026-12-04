// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Command gtor-check runs gtor against the live Tor network and reports each
// step: bootstrap from a fallback directory, consensus verification,
// microdescriptor download, a three-hop circuit and an HTTPS request through
// an exit. Run it on a machine with Internet access:
//
//	go run ./cmd/gtor-check
//
// Path selection here is deliberately simple (random Guard / middle / Exit
// weighted by bandwidth, distinct /16s); gtor's real path selection and
// guard persistence arrive in M3.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/dir"
	"github.com/gsoultan/gtor/dirclient"
)

func main() {
	url := flag.String("url", "https://check.torproject.org/api/ip", "HTTPS URL to fetch through the circuit")
	timeout := flag.Duration("timeout", 5*time.Minute, "overall timeout")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if err := run(ctx, *url); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	fmt.Println("PASS: all live checks succeeded")
}

func step(name string, start time.Time) {
	fmt.Printf("ok   %-48s %6.2fs\n", name, time.Since(start).Seconds())
}

func run(ctx context.Context, rawURL string) error {
	t := time.Now()
	res, err := (&dirclient.Bootstrapper{}).Consensus(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	defer res.Circuit.Close()
	cons := res.Consensus
	step(fmt.Sprintf("bootstrap via fallback %s", res.Fallback.Nickname), t)
	fmt.Printf("     consensus valid-after %s, %d relays, signed by a majority of %d authorities\n",
		cons.ValidAfter.Format(time.RFC3339), len(cons.Routers), len(dir.Authorities))

	t = time.Now()
	guard := pick(cons, func(r *dir.Router) bool { return r.Has("Guard") && r.Has("Fast") && r.Has("Stable") && r.Has("Valid") })
	exitPool := filter(cons, func(r *dir.Router) bool {
		return r.Has("Exit") && r.Has("Fast") && r.Has("Valid") && !r.Has("BadExit") && differentNet(r, guard)
	})
	var want [][32]byte
	for _, r := range exitPool {
		want = append(want, r.MicrodescSHA)
	}
	want = append(want, guard.MicrodescSHA)
	mds, err := dirclient.Microdescs(ctx, res.Circuit, want)
	if err != nil {
		return fmt.Errorf("microdescriptors: %w", err)
	}
	byDigest := map[[32]byte]*dir.Microdesc{}
	for _, m := range mds {
		byDigest[m.Digest] = m
	}
	step(fmt.Sprintf("downloaded %d microdescriptors", len(mds)), t)

	var exit *dir.Router
	for _, r := range shuffle(exitPool) {
		if m := byDigest[r.MicrodescSHA]; m != nil && allows(m.Policy4, 443) {
			exit = r
			break
		}
	}
	if exit == nil || byDigest[guard.MicrodescSHA] == nil {
		return fmt.Errorf("no usable exit or guard descriptor")
	}
	middle := pick(cons, func(r *dir.Router) bool {
		return r.Has("Fast") && r.Has("Valid") && r != guard && r != exit && differentNet(r, guard) && differentNet(r, exit)
	})
	if byDigest[middle.MicrodescSHA] == nil {
		more, err := dirclient.Microdescs(ctx, res.Circuit, [][32]byte{middle.MicrodescSHA})
		if err != nil || len(more) == 0 {
			return fmt.Errorf("middle descriptor: %v", err)
		}
		byDigest[middle.MicrodescSHA] = more[0]
	}

	t = time.Now()
	params := circuit.Params{CircWindow: int(cons.Param("circwindow", 1000)), SendmeAcceptMinVersion: int(cons.Param("sendme_accept_min_version", 0))}
	ch, err := dialRelay(ctx, guard, byDigest[guard.MicrodescSHA])
	if err != nil {
		return fmt.Errorf("guard %s: %w", guard.Nickname, err)
	}
	defer ch.Close()
	gm := byDigest[guard.MicrodescSHA]
	circ, err := circuit.Create(ctx, ch, guard.Identity, gm.NtorKey, params)
	if err != nil {
		return fmt.Errorf("CREATE2 to guard %s: %w", guard.Nickname, err)
	}
	defer circ.Close()
	for _, r := range []*dir.Router{middle, exit} {
		if err := circ.Extend(ctx, extendTarget(r, byDigest[r.MicrodescSHA])); err != nil {
			return fmt.Errorf("EXTEND2 to %s: %w", r.Nickname, err)
		}
	}
	step(fmt.Sprintf("3-hop circuit %s > %s > %s", guard.Nickname, middle.Nickname, exit.Nickname), t)

	t = time.Now()
	body, err := fetch(ctx, circ, rawURL)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	step("HTTPS through the exit", t)
	fmt.Printf("     response: %s\n", strings.TrimSpace(string(body)))
	return nil
}

func extendTarget(r *dir.Router, m *dir.Microdesc) circuit.ExtendTarget {
	t := circuit.ExtendTarget{Addrs: append([]netip.AddrPort{r.Addr}, r.IPv6...), RSA: r.Identity, NtorKey: m.NtorKey}
	if m.HasEd25519 {
		t.Ed25519 = m.Ed25519ID
	}
	return t
}

func fetch(ctx context.Context, circ *circuit.Circuit, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	s, err := circ.Begin(ctx, net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	defer s.Close()
	tc := tls.Client(streamConn{s}, &tls.Config{ServerName: host})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "close")
	if err := req.Write(tc); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// streamConn adapts a stream to net.Conn for crypto/tls.
type streamConn struct{ *circuit.Stream }

func (streamConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (streamConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (streamConn) SetDeadline(time.Time) error      { return nil }
func (streamConn) SetReadDeadline(time.Time) error  { return nil }
func (streamConn) SetWriteDeadline(time.Time) error { return nil }

func filter(c *dir.Consensus, ok func(*dir.Router) bool) []*dir.Router {
	var out []*dir.Router
	for _, r := range c.Routers {
		if ok(r) {
			out = append(out, r)
		}
	}
	return out
}

// pick chooses a router with probability proportional to bandwidth.
func pick(c *dir.Consensus, ok func(*dir.Router) bool) *dir.Router {
	rs := filter(c, ok)
	var total int64
	for _, r := range rs {
		total += r.Bandwidth + 1
	}
	if total == 0 {
		return nil
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(total))
	x := n.Int64()
	for _, r := range rs {
		x -= r.Bandwidth + 1
		if x < 0 {
			return r
		}
	}
	return rs[len(rs)-1]
}

func shuffle(in []*dir.Router) []*dir.Router {
	out := append([]*dir.Router(nil), in...)
	for i := len(out) - 1; i > 0; i-- {
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return out
}

func differentNet(a, b *dir.Router) bool {
	if a == nil || b == nil {
		return true
	}
	x, y := a.Addr.Addr().As4(), b.Addr.Addr().As4()
	return x[0] != y[0] || x[1] != y[1]
}

// allows evaluates a microdescriptor policy summary ("accept 80,443,1000-2000").
func allows(summary string, port int) bool {
	verb, list, ok := strings.Cut(summary, " ")
	if !ok {
		return false
	}
	in := false
	for _, part := range strings.Split(list, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, _ := strconv.Atoi(lo)
		b := a
		if isRange {
			b, _ = strconv.Atoi(hi)
		}
		if port >= a && port <= b {
			in = true
			break
		}
	}
	return (verb == "accept") == in
}
