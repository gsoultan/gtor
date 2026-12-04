// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package path

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GuardParams are the guard-spec §3 parameters, overridable by consensus.
type GuardParams struct {
	MinFilteredSample int           // guard-min-filtered-sample-size (20)
	MaxSample         int           // guard-max-sample-size (60)
	MaxSamplePercent  int           // guard-max-sample-threshold-percent (20)
	NPrimary          int           // guard-n-primary-guards (3)
	Lifetime          time.Duration // guard-lifetime-days (120)
	RemoveUnlisted    time.Duration // guard-remove-unlisted-guards-after-days (20)
	ConfirmedLifetime time.Duration // guard-confirmed-min-lifetime-days (60)
}

func paramsFrom(n *NetDir) GuardParams {
	p := func(name string, def int64) int { return int(n.Consensus.Param(name, def)) }
	day := 24 * time.Hour
	return GuardParams{
		MinFilteredSample: p("guard-min-filtered-sample-size", 20),
		MaxSample:         p("guard-max-sample-size", 60),
		MaxSamplePercent:  p("guard-max-sample-threshold-percent", 20),
		NPrimary:          p("guard-n-primary-guards", 3),
		Lifetime:          time.Duration(p("guard-lifetime-days", 120)) * day,
		RemoveUnlisted:    time.Duration(p("guard-remove-unlisted-guards-after-days", 20)) * day,
		ConfirmedLifetime: time.Duration(p("guard-confirmed-min-lifetime-days", 60)) * day,
	}
}

// SampledGuard is one entry of the persistent guard sample (guard-spec §4.1).
type SampledGuard struct {
	RSA           [20]byte  `json:"rsa"`
	AddedOn       time.Time `json:"added_on"`
	UnlistedSince time.Time `json:"unlisted_since,omitzero"`
	ConfirmedOn   time.Time `json:"confirmed_on,omitzero"`
	// ConfirmedIdx orders confirmed guards; -1 when unconfirmed.
	ConfirmedIdx int `json:"confirmed_idx"`

	// Non-persistent reachability (guard-spec §4.5).
	listed       bool
	failingSince time.Time
	lastTried    time.Time
	reachable    int // 0 maybe, 1 yes, -1 no
}

// Guards implements the guard algorithm of guard-spec: a persistent,
// bandwidth-weighted sample of guards, a small ordered set of primary
// guards that are always tried first, confirmation on first successful use,
// and retry schedules for guards that failed. Persisting the sample is
// what keeps a client on the same few entry relays for months, the defence
// against guard-discovery and sybil entry attacks.
type Guards struct {
	mu      sync.Mutex
	file    string
	sample  []*SampledGuard
	primary []*SampledGuard
	nextIdx int
	params  GuardParams
	netdir  *NetDir
}

type guardFile struct {
	Version int             `json:"version"`
	Sample  []*SampledGuard `json:"sample"`
}

// LoadGuards loads the guard state from file ("" keeps it in memory only).
func LoadGuards(file string) (*Guards, error) {
	g := &Guards{file: file}
	if file == "" {
		return g, nil
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return g, nil
	}
	if err != nil {
		return nil, err
	}
	var gf guardFile
	if err := json.Unmarshal(b, &gf); err != nil {
		return nil, err
	}
	g.sample = gf.Sample
	for _, s := range g.sample {
		if s.ConfirmedIdx >= g.nextIdx {
			g.nextIdx = s.ConfirmedIdx + 1
		}
	}
	return g, nil
}

func (g *Guards) saveLocked() error {
	if g.file == "" {
		return nil
	}
	b, err := json.MarshalIndent(guardFile{Version: 1, Sample: g.sample}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(g.file), 0o700); err != nil {
		return err
	}
	tmp := g.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.file)
}

// Sample returns a copy of the current sample.
func (g *Guards) Sample() []SampledGuard {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]SampledGuard, len(g.sample))
	for i, s := range g.sample {
		out[i] = *s
	}
	return out
}

// Primary returns the RSA identities of the primary guards, in order.
func (g *Guards) Primary() [][20]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([][20]byte, len(g.primary))
	for i, s := range g.primary {
		out[i] = s.RSA
	}
	return out
}

// Update applies a new network view: marks guards listed or unlisted,
// drops expired ones, grows the sample if too few are usable and recomputes
// the primary guards (guard-spec §4.6–§4.7, §4.9).
func (g *Guards) Update(n *NetDir, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.netdir = n
	g.params = paramsFrom(n)
	p := g.params

	kept := g.sample[:0]
	for _, s := range g.sample {
		r := n.ByRSA(s.RSA)
		s.listed = r != nil && r.Has("Guard")
		if s.listed {
			s.UnlistedSince = time.Time{}
		} else if s.UnlistedSince.IsZero() {
			s.UnlistedSince = now
		}
		expired := now.Sub(s.AddedOn) > p.Lifetime && (s.ConfirmedOn.IsZero() || now.Sub(s.ConfirmedOn) > p.ConfirmedLifetime)
		gone := !s.UnlistedSince.IsZero() && now.Sub(s.UnlistedSince) > p.RemoveUnlisted
		if !expired && !gone {
			kept = append(kept, s)
		}
	}
	g.sample = kept

	nGuards := 0
	for _, r := range n.Relays {
		if r.Has("Guard") {
			nGuards++
		}
	}
	maxSample := min(p.MaxSample, max(p.MinFilteredSample, nGuards*p.MaxSamplePercent/100))
	for g.usableFilteredLocked() < p.MinFilteredSample && len(g.sample) < maxSample {
		in := map[[20]byte]bool{}
		for _, s := range g.sample {
			in[s.RSA] = true
		}
		r, err := n.Pick(Guard, func(r *Relay) bool { return r.Has("Guard") && !in[r.Identity] })
		if err != nil {
			break
		}
		// AddedOn is randomized into the past like C tor, so a guard's
		// age does not reveal when the client started.
		back := time.Duration(randInt(int(p.Lifetime/10/time.Second))) * time.Second
		g.sample = append(g.sample, &SampledGuard{RSA: r.Identity, AddedOn: now.Add(-back), ConfirmedIdx: -1, listed: true})
	}
	g.recomputePrimaryLocked()
	return g.saveLocked()
}

func (g *Guards) usableFilteredLocked() int {
	n := 0
	for _, s := range g.sample {
		if s.listed && s.reachable != -1 {
			n++
		}
	}
	return n
}

func (g *Guards) recomputePrimaryLocked() {
	var prim []*SampledGuard
	add := func(s *SampledGuard) {
		if len(prim) >= g.params.NPrimary || !s.listed {
			return
		}
		for _, p := range prim {
			if p == s {
				return
			}
		}
		prim = append(prim, s)
	}
	// Confirmed guards in confirmation order first, then the rest of the
	// sample in sample order.
	conf := g.confirmedLocked()
	for _, s := range conf {
		add(s)
	}
	for _, s := range g.sample {
		add(s)
	}
	g.primary = prim
}

func (g *Guards) confirmedLocked() []*SampledGuard {
	var conf []*SampledGuard
	for _, s := range g.sample {
		if s.ConfirmedIdx >= 0 {
			conf = append(conf, s)
		}
	}
	for i := 1; i < len(conf); i++ {
		for j := i; j > 0 && conf[j].ConfirmedIdx < conf[j-1].ConfirmedIdx; j-- {
			conf[j], conf[j-1] = conf[j-1], conf[j]
		}
	}
	return conf
}

// retryDelay is guard-spec §4.5's schedule.
func retryDelay(primary bool, failingFor time.Duration) time.Duration {
	h := time.Hour
	switch {
	case failingFor < 6*h:
		if primary {
			return 10 * time.Minute
		}
		return h
	case failingFor < 4*24*h:
		if primary {
			return 90 * time.Minute
		}
		return 4 * h
	case failingFor < 7*24*h:
		if primary {
			return 4 * h
		}
		return 18 * h
	default:
		if primary {
			return 9 * h
		}
		return 36 * h
	}
}

func (g *Guards) retryableLocked(s *SampledGuard, primary bool, now time.Time) bool {
	if s.reachable != -1 {
		return true
	}
	return now.Sub(s.lastTried) >= retryDelay(primary, now.Sub(s.failingSince))
}

// ErrNoGuard is returned when every guard is down and not yet retryable.
var ErrNoGuard = errors.New("path: no usable guard")

// Choose returns the guard to use for a new circuit: the first primary
// guard that is not known to be down, else a confirmed guard, else any
// sampled guard (guard-spec §4.9).
func (g *Guards) Choose(now time.Time) (*Relay, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.netdir == nil {
		return nil, errors.New("path: guards have no network view yet")
	}
	isPrim := map[*SampledGuard]bool{}
	for _, s := range g.primary {
		isPrim[s] = true
	}
	order := append(append(append([]*SampledGuard(nil), g.primary...), g.confirmedLocked()...), g.sample...)
	for _, s := range order {
		if !s.listed || !g.retryableLocked(s, isPrim[s], now) {
			continue
		}
		r := g.netdir.ByRSA(s.RSA)
		if r == nil {
			continue
		}
		s.lastTried = now
		return r, nil
	}
	return nil, ErrNoGuard
}

// Report records the outcome of using guard id: success confirms it.
func (g *Guards) Report(id [20]byte, ok bool, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.sample {
		if s.RSA != id {
			continue
		}
		if !ok {
			if s.reachable != -1 {
				s.failingSince = now
			}
			s.reachable = -1
			s.lastTried = now
			return nil
		}
		s.reachable = 1
		s.failingSince = time.Time{}
		if s.ConfirmedIdx < 0 {
			s.ConfirmedIdx = g.nextIdx
			g.nextIdx++
			// ConfirmedOn is randomized too (guard-spec §4.8).
			back := time.Duration(randInt(int(g.params.ConfirmedLifetime/10/time.Second)+1)) * time.Second
			s.ConfirmedOn = now.Add(-back)
			g.recomputePrimaryLocked()
			return g.saveLocked()
		}
		return nil
	}
	return nil
}
