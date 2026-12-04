// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package gtor

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/hs"
	"github.com/gsoultan/gtor/path"
)

// vanguard is a layer-2 guard for onion-service circuits (proposal 333,
// "vanguards-lite", on by default in C tor): a small rotating set of second
// hops so an attacker who forces many onion circuits cannot quickly walk
// from the middle position to the client's guard.
type vanguard struct {
	id      [20]byte
	expires time.Time
}

const nVanguards = 4

func (c *Client) layer2(nd *path.NetDir, guard *path.Relay, avoid *path.Relay, now time.Time) (*path.Relay, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.vanguards[:0]
	for _, v := range c.vanguards {
		r := nd.ByRSA(v.id)
		if now.Before(v.expires) && r != nil && r.Has("Fast") && r.Has("Stable") {
			kept = append(kept, v)
		}
	}
	c.vanguards = kept
	for len(c.vanguards) < nVanguards {
		in := map[[20]byte]bool{}
		for _, v := range c.vanguards {
			in[v.id] = true
		}
		r, err := nd.Pick(path.Middle, func(r *path.Relay) bool { return r.Has("Fast") && r.Has("Stable") && !in[r.Identity] })
		if err != nil {
			break
		}
		life := 24*time.Hour + time.Duration(rand.Int64N(int64(11*24*time.Hour)))
		c.vanguards = append(c.vanguards, vanguard{id: r.Identity, expires: now.Add(life)})
	}
	for _, i := range rand.Perm(len(c.vanguards)) {
		r := nd.ByRSA(c.vanguards[i].id)
		if r != nil && nd.Compatible(r, guard, avoid) {
			return r, nil
		}
	}
	return nil, errors.New("gtor: no layer-2 vanguard compatible with the guard")
}

// Internal builds an onion-service circuit: guard, layer-2 vanguard,
// middle, then optionally last. It implements hs.Builder.
func (c *Client) Internal(ctx context.Context, last *circuit.ExtendTarget) (*circuit.Circuit, []*path.Relay, error) {
	nd := c.NetDir()
	if nd == nil {
		return nil, nil, errors.New("gtor: not bootstrapped")
	}
	var lastRelay *path.Relay
	if last != nil {
		lastRelay = nd.ByRSA(last.RSA)
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		now := c.now()
		guard, err := c.guards.Choose(now)
		if err != nil {
			return nil, nil, err
		}
		if lastRelay != nil && lastRelay.Identity == guard.Identity {
			lastErr = errors.New("gtor: target is our guard")
			continue
		}
		l2, err := c.layer2(nd, guard, lastRelay, now)
		if err != nil {
			return nil, nil, err
		}
		mid, err := nd.Pick(path.Middle, func(r *path.Relay) bool {
			return r.Has("Fast") && r.Identity != guard.Identity && r.Identity != l2.Identity &&
				nd.Compatible(r, guard, l2) && (lastRelay == nil || (r.Identity != lastRelay.Identity && nd.Compatible(r, lastRelay)))
		})
		if err != nil {
			return nil, nil, err
		}
		hops := []*path.Relay{guard, l2, mid}
		circ, err := c.buildPath(ctx, hops)
		if err != nil {
			lastErr = err
			continue
		}
		if last != nil {
			if err := circ.Extend(ctx, *last); err != nil {
				circ.Close()
				return nil, nil, fmt.Errorf("gtor: extend to onion-service target: %w", err)
			}
		}
		return circ, hops, nil
	}
	return nil, nil, fmt.Errorf("gtor: could not build an internal circuit: %w", lastErr)
}

// Now implements hs.Builder.
func (c *Client) Now() time.Time { return c.now() }

func (c *Client) onionClient() *hs.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hs == nil {
		c.hs = &hs.Client{B: c, ClientKeys: c.cfg.OnionClientKeys}
	}
	return c.hs
}

// dialOnion opens a stream to an onion service, reusing a rendezvous
// circuit for the same address and isolation key while it is fresh.
func (c *Client) dialOnion(ctx context.Context, iso, host string, port uint16) (*circuit.Stream, error) {
	now := c.now()
	c.mu.Lock()
	for _, p := range c.pool {
		if p.onion == host && p.iso == iso && p.circ.Err() == nil && now.Sub(p.dirty) <= c.cfg.MaxCircuitDirtiness {
			c.mu.Unlock()
			s, err := p.circ.Begin(ctx, fmt.Sprintf(":%d", port))
			if err == nil {
				return s, nil
			}
			c.retire(p)
			c.mu.Lock()
			break
		}
	}
	c.mu.Unlock()
	circ, err := c.onionClient().Rendezvous(ctx, host)
	if err != nil {
		return nil, err
	}
	p := &pooled{circ: circ, iso: iso, dirty: now, onion: host}
	c.mu.Lock()
	c.gcLocked(now)
	c.pool = append(c.pool, p)
	c.mu.Unlock()
	return circ.Begin(ctx, fmt.Sprintf(":%d", port))
}
