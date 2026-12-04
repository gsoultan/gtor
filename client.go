// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package gtor is a Tor client in pure Go. A Client bootstraps a verified
// view of the network, keeps it fresh, keeps persistent entry guards and
// opens streams through three-hop circuits:
//
//	c, err := gtor.New(gtor.Config{DataDir: "/var/lib/myapp/tor"})
//	err = c.Bootstrap(ctx)
//	conn, err := c.Dial(ctx, "tcp", "example.com:443")
package gtor

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/dir"
	"github.com/gsoultan/gtor/dirclient"
	"github.com/gsoultan/gtor/hs"
	"github.com/gsoultan/gtor/link"
	"github.com/gsoultan/gtor/path"
)

// Config configures a Client. The zero value is a working client that keeps
// no state on disk.
type Config struct {
	// DataDir holds the directory cache and guard state. Without it every
	// start bootstraps from scratch and picks new guards, which weakens
	// anonymity; set it for any long-lived use.
	DataDir string
	// Link tunes relay connections (dialer, clock).
	Link *link.Config
	// MaxCircuitDirtiness is how long a circuit takes new streams after its
	// first one (C tor's MaxCircuitDirtiness, default 10 minutes).
	MaxCircuitDirtiness time.Duration

	// OnionClientKeys are x25519 client-authorization secret keys for
	// onion services that require them, by address ("xyz.onion").
	OnionClientKeys map[string][32]byte

	// Test-network overrides.
	Fallbacks       []dir.Fallback
	Trusted         [][20]byte
	AllowSameSubnet bool
	Now             func() time.Time
}

// Client is a Tor client. It is safe for concurrent use.
type Client struct {
	cfg Config

	mu        sync.Mutex
	netdir    *path.NetDir
	certs     []*dir.AuthCert
	guards    *path.Guards
	chans     map[[20]byte]*link.Channel
	pool      []*pooled
	closed    bool
	refresh   *time.Timer
	vanguards []vanguard
	hs        *hs.Client
}

type pooled struct {
	circ  *circuit.Circuit
	exit  *path.Relay
	iso   string
	dirty time.Time // first stream attached; zero while clean
	guard [20]byte
	onion string // set for rendezvous circuits
}

// New creates a client. Call Bootstrap before Dial.
func New(cfg Config) (*Client, error) {
	if cfg.MaxCircuitDirtiness == 0 {
		cfg.MaxCircuitDirtiness = 10 * time.Minute
	}
	gfile := ""
	if cfg.DataDir != "" {
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return nil, err
		}
		gfile = filepath.Join(cfg.DataDir, "guards.json")
	}
	g, err := path.LoadGuards(gfile)
	if err != nil {
		return nil, fmt.Errorf("gtor: guard state: %w", err)
	}
	return &Client{cfg: cfg, guards: g, chans: map[[20]byte]*link.Channel{}}, nil
}

func (c *Client) now() time.Time {
	if c.cfg.Now != nil {
		return c.cfg.Now()
	}
	return time.Now()
}

func (c *Client) trusted() [][20]byte {
	if c.cfg.Trusted != nil {
		return c.cfg.Trusted
	}
	return dir.TrustedV3Idents()
}

const (
	cacheConsensus  = "cached-microdesc-consensus"
	cacheCerts      = "cached-certs"
	cacheMicrodescs = "cached-microdescs"
)

func (c *Client) cachePath(name string) string { return filepath.Join(c.cfg.DataDir, name) }

// Bootstrap loads a verified consensus and microdescriptors, from the cache
// if it is still live and verifies, otherwise from a fallback directory.
func (c *Client) Bootstrap(ctx context.Context) error {
	if nd, certs, ok := c.loadCache(); ok {
		return c.install(nd, certs)
	}
	b := &dirclient.Bootstrapper{Fallbacks: c.cfg.Fallbacks, Trusted: c.cfg.Trusted, Link: c.cfg.Link, Now: c.cfg.Now}
	res, err := b.Consensus(ctx)
	if err != nil {
		return fmt.Errorf("gtor: bootstrap: %w", err)
	}
	defer res.Circuit.Close()
	mds, err := dirclient.Microdescs(ctx, res.Circuit, path.MissingMicrodescs(res.Consensus, nil))
	if err != nil {
		return fmt.Errorf("gtor: microdescriptors: %w", err)
	}
	c.saveCache(res.Raw, res.Certs, mds)
	return c.install(path.NewNetDir(res.Consensus, mds), res.Certs)
}

func (c *Client) install(nd *path.NetDir, certs []*dir.AuthCert) error {
	nd.AllowSameSubnet = c.cfg.AllowSameSubnet
	if len(nd.Relays) == 0 {
		return errors.New("gtor: no usable relays in the consensus")
	}
	if err := c.guards.Update(nd, c.now()); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.netdir, c.certs = nd, certs
	c.scheduleRefreshLocked()
	return nil
}

// scheduleRefreshLocked fetches the next consensus at a random time in the
// window dir-spec §5.1 gives clients: between fresh-until plus 3/4 and 7/8
// of the remaining validity.
func (c *Client) scheduleRefreshLocked() {
	if c.refresh != nil {
		c.refresh.Stop()
	}
	cons := c.netdir.Consensus
	span := cons.ValidUntil.Sub(cons.FreshUntil)
	at := cons.FreshUntil.Add(span*3/4 + time.Duration(rand.Int64N(int64(span/8)+1)))
	wait := max(at.Sub(c.now()), time.Minute)
	c.refresh = time.AfterFunc(wait, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := c.Refresh(ctx); err != nil {
			c.mu.Lock()
			if !c.closed {
				c.refresh = time.AfterFunc(5*time.Minute, func() { c.Refresh(context.Background()) })
			}
			c.mu.Unlock()
		}
	})
}

// Refresh downloads a new consensus and any new microdescriptors through a
// one-hop directory circuit to a guard (guards double as directory guards).
func (c *Client) Refresh(ctx context.Context) error {
	c.mu.Lock()
	old, certs := c.netdir, c.certs
	c.mu.Unlock()
	if old == nil {
		return c.Bootstrap(ctx)
	}
	guard, err := c.guards.Choose(c.now())
	if err != nil {
		return err
	}
	ch, err := c.channel(ctx, guard)
	if err != nil {
		c.guards.Report(guard.Identity, false, c.now())
		return err
	}
	circ, err := circuit.Create(ctx, ch, guard.Identity, guard.MD.NtorKey, circuit.Params{})
	if err != nil {
		c.guards.Report(guard.Identity, false, c.now())
		return err
	}
	defer circ.Close()
	raw, err := dirclient.Get(ctx, circ, "/tor/status-vote/current/consensus-microdesc")
	if err != nil {
		return err
	}
	cons, err := dir.ParseConsensus(raw)
	if err != nil {
		return err
	}
	now := c.now()
	if miss := cons.MissingCerts(c.trusted(), certs, now); len(miss) > 0 {
		names := make([]string, len(miss))
		for i, m := range miss {
			names[i] = m.Path()
		}
		cb, err := dirclient.Get(ctx, circ, "/tor/keys/fp-sk/"+strings.Join(names, "+"))
		if err != nil {
			return err
		}
		more, err := dir.ParseAuthCerts(cb)
		if err != nil {
			return err
		}
		certs = append(append([]*dir.AuthCert(nil), certs...), more...)
	}
	if err := cons.Verify(c.trusted(), certs, now); err != nil {
		return err
	}
	if !cons.ValidAfter.After(old.Consensus.ValidAfter) {
		return errors.New("gtor: directory served an older consensus")
	}
	have := map[[32]byte]bool{}
	var mds []*dir.Microdesc
	for _, r := range old.Relays {
		have[r.MD.Digest] = true
		mds = append(mds, r.MD)
	}
	fresh, err := dirclient.Microdescs(ctx, circ, path.MissingMicrodescs(cons, have))
	if err != nil {
		return err
	}
	mds = append(mds, fresh...)
	c.saveCache(raw, certs, mds)
	return c.install(path.NewNetDir(cons, mds), certs)
}

func (c *Client) loadCache() (*path.NetDir, []*dir.AuthCert, bool) {
	if c.cfg.DataDir == "" {
		return nil, nil, false
	}
	raw, err1 := os.ReadFile(c.cachePath(cacheConsensus))
	cb, err2 := os.ReadFile(c.cachePath(cacheCerts))
	mb, err3 := os.ReadFile(c.cachePath(cacheMicrodescs))
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, nil, false
	}
	cons, err := dir.ParseConsensus(raw)
	if err != nil || !cons.Live(c.now()) {
		return nil, nil, false
	}
	certs, err := dir.ParseAuthCerts(cb)
	if err != nil || cons.Verify(c.trusted(), certs, c.now()) != nil {
		return nil, nil, false
	}
	mds, err := dir.ParseMicrodescs(mb)
	if err != nil {
		return nil, nil, false
	}
	nd := path.NewNetDir(cons, mds)
	if len(nd.Relays) < len(cons.Routers)/2 {
		return nil, nil, false // too many descriptors missing; refetch
	}
	return nd, certs, true
}

func (c *Client) saveCache(raw []byte, certs []*dir.AuthCert, mds []*dir.Microdesc) {
	if c.cfg.DataDir == "" {
		return
	}
	write := func(name string, b []byte) {
		tmp := c.cachePath(name) + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			os.Rename(tmp, c.cachePath(name))
		}
	}
	write(cacheConsensus, raw)
	var cb []byte
	for _, ac := range certs {
		cb = append(cb, ac.Raw...)
	}
	write(cacheCerts, cb)
	var mb []byte
	for _, m := range mds {
		mb = append(mb, m.Raw...)
	}
	write(cacheMicrodescs, mb)
}

// channel returns an open channel to relay r, reusing one if possible.
func (c *Client) channel(ctx context.Context, r *path.Relay) (*link.Channel, error) {
	c.mu.Lock()
	ch := c.chans[r.Identity]
	c.mu.Unlock()
	if ch != nil {
		select {
		case <-ch.Done():
		default:
			return ch, nil
		}
	}
	t := link.Target{Addr: r.Addr.String(), RSA: r.Identity}
	if r.MD.HasEd25519 {
		t.Ed25519 = r.MD.Ed25519ID
	}
	conn, err := link.Dial(ctx, t, c.cfg.Link)
	if err != nil {
		return nil, err
	}
	ch = link.NewChannel(conn)
	c.mu.Lock()
	if old := c.chans[r.Identity]; old != nil {
		old.Close()
	}
	c.chans[r.Identity] = ch
	c.mu.Unlock()
	return ch, nil
}

func (c *Client) circParams() circuit.Params {
	cons := c.netdir.Consensus
	return circuit.Params{
		CircWindow:             int(cons.Param("circwindow", circuit.CircWindow)),
		SendmeAcceptMinVersion: int(cons.Param("sendme_accept_min_version", 0)),
	}
}

// BuildCircuit builds a fresh three-hop circuit for spec through a guard.
func (c *Client) BuildCircuit(ctx context.Context, spec path.Spec) (*circuit.Circuit, []*path.Relay, error) {
	c.mu.Lock()
	nd := c.netdir
	c.mu.Unlock()
	if nd == nil {
		return nil, nil, errors.New("gtor: not bootstrapped")
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		guard, err := c.guards.Choose(c.now())
		if err != nil {
			return nil, nil, err
		}
		hops, err := nd.Path(guard, spec)
		if err != nil {
			return nil, nil, err
		}
		circ, err := c.buildPath(ctx, hops)
		if err != nil {
			lastErr = err
			continue
		}
		return circ, hops, nil
	}
	return nil, nil, fmt.Errorf("gtor: could not build a circuit: %w", lastErr)
}

// buildPath creates a circuit through hops (hops[0] is the guard) and
// reports the guard's reachability.
func (c *Client) buildPath(ctx context.Context, hops []*path.Relay) (*circuit.Circuit, error) {
	guard := hops[0]
	ch, err := c.channel(ctx, guard)
	if err != nil {
		c.guards.Report(guard.Identity, false, c.now())
		return nil, err
	}
	c.mu.Lock()
	params := c.circParams()
	c.mu.Unlock()
	circ, err := circuit.Create(ctx, ch, guard.Identity, guard.MD.NtorKey, params)
	if err != nil {
		c.guards.Report(guard.Identity, false, c.now())
		return nil, err
	}
	for _, h := range hops[1:] {
		if err := circ.Extend(ctx, h.ExtendTarget()); err != nil {
			circ.Close()
			// A failure past the guard says nothing about the guard.
			return nil, fmt.Errorf("extend to %s: %w", h.Nickname, err)
		}
	}
	c.guards.Report(guard.Identity, true, c.now())
	return circ, nil
}

// Dial opens a stream to addr ("host:port") through Tor. network must be
// "tcp", "tcp4" or "tcp6". The host is resolved by the exit, never locally.
func (c *Client) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return c.DialIsolated(ctx, "", network, addr)
}

// DialIsolated is Dial with an isolation key: streams with different keys
// never share a circuit (like SOCKS username isolation in C tor). Ares uses
// one key per engagement so targets cannot be linked through a shared exit.
func (c *Client) DialIsolated(ctx context.Context, iso, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("gtor: unsupported network %q", network)
	}
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("gtor: bad port in %q", addr)
	}
	if h := strings.ToLower(strings.TrimSuffix(host, ".")); strings.HasSuffix(h, ".onion") {
		return c.dialOnion(ctx, iso, h, uint16(port))
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		p, err := c.exitCircuit(ctx, iso, uint16(port))
		if err != nil {
			return nil, err
		}
		s, err := p.circ.Begin(ctx, addr)
		if err == nil {
			return s, nil
		}
		lastErr = err
		var ee *circuit.EndError
		if errors.As(err, &ee) && (ee.Reason == circuit.EndExitPolicy || ee.Reason == circuit.EndResolveFailed && attempt > 0) {
			// The exit refused (policy summaries are approximations):
			// stop using it for this port and try another circuit.
			c.retire(p)
			continue
		}
		if errors.As(err, &ee) {
			return nil, err // the destination's answer; another exit will not help
		}
		c.retire(p)
	}
	return nil, lastErr
}

func (c *Client) exitCircuit(ctx context.Context, iso string, port uint16) (*pooled, error) {
	now := c.now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("gtor: client closed")
	}
	for _, p := range c.pool {
		if p.iso != iso || p.circ.Err() != nil || p.exit == nil || !dir.PolicyAllows(p.exit.MD.Policy4, port) {
			continue
		}
		if !p.dirty.IsZero() && now.Sub(p.dirty) > c.cfg.MaxCircuitDirtiness {
			continue
		}
		if p.dirty.IsZero() {
			p.dirty = now
		}
		c.mu.Unlock()
		return p, nil
	}
	c.mu.Unlock()
	circ, hops, err := c.BuildCircuit(ctx, path.Spec{Port: port})
	if err != nil {
		return nil, err
	}
	p := &pooled{circ: circ, exit: hops[len(hops)-1], iso: iso, dirty: now, guard: hops[0].Identity}
	c.mu.Lock()
	c.gcLocked(now)
	c.pool = append(c.pool, p)
	c.mu.Unlock()
	return p, nil
}

// gcLocked closes circuits that are dead or dirty for too long. Streams
// already on them keep running until the circuit is closed; C tor closes
// idle dirty circuits, which this approximates.
func (c *Client) gcLocked(now time.Time) {
	kept := c.pool[:0]
	for _, p := range c.pool {
		if p.circ.Err() != nil {
			continue
		}
		if !p.dirty.IsZero() && now.Sub(p.dirty) > 6*c.cfg.MaxCircuitDirtiness {
			p.circ.Close()
			continue
		}
		kept = append(kept, p)
	}
	c.pool = kept
}

func (c *Client) retire(p *pooled) {
	c.mu.Lock()
	for i, q := range c.pool {
		if q == p {
			c.pool = append(c.pool[:i], c.pool[i+1:]...)
			break
		}
	}
	c.mu.Unlock()
	p.circ.Close()
}

// NetDir returns the current network view.
func (c *Client) NetDir() *path.NetDir {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.netdir
}

// Close tears down every circuit and connection.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	if c.refresh != nil {
		c.refresh.Stop()
	}
	pool, chans := c.pool, c.chans
	c.pool, c.chans = nil, map[[20]byte]*link.Channel{}
	c.mu.Unlock()
	for _, p := range pool {
		p.circ.Close()
	}
	for _, ch := range chans {
		ch.Close()
	}
	return nil
}
