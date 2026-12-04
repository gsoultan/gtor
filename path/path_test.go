// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package path

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/gtor/dir"
)

type spec struct {
	flags  string
	bw     int64
	addr   string
	policy string
	family []string
	fids   []string
}

func mkNet(t *testing.T, specs []spec, weights map[string]int64) *NetDir {
	t.Helper()
	c := &dir.Consensus{Params: map[string]int64{}, BandwidthWeights: weights}
	var mds []*dir.Microdesc
	for i, s := range specs {
		r := &dir.Router{Nickname: fmt.Sprintf("r%d", i), Flags: map[string]bool{"Running": true, "Valid": true}, Bandwidth: s.bw}
		r.Identity[0], r.Identity[1] = byte(i>>8), byte(i)
		r.Addr = netip.MustParseAddrPort(s.addr)
		for _, f := range strings.Fields(s.flags) {
			r.Flags[f] = true
		}
		md := &dir.Microdesc{Policy4: s.policy, Family: s.family, FamilyIDs: s.fids}
		md.Digest = sha256.Sum256([]byte(r.Nickname))
		r.MicrodescSHA = md.Digest
		c.Routers = append(c.Routers, r)
		mds = append(mds, md)
	}
	return NewNetDir(c, mds)
}

func fp(i int) string {
	return "$" + strings.ToUpper(hex.EncodeToString(append([]byte{byte(i >> 8), byte(i)}, make([]byte, 18)...)))
}

func TestWeightsByPosition(t *testing.T) {
	n := mkNet(t, []spec{
		{flags: "Fast Guard", bw: 1000, addr: "1.1.0.1:443"},
		{flags: "Fast Exit", bw: 1000, addr: "2.2.0.1:443", policy: "accept 443"},
		{flags: "Fast", bw: 1000, addr: "3.3.0.1:443"},
	}, map[string]int64{"Wgg": 10000, "Wgm": 0, "Wmg": 0, "Wme": 0, "Wmm": 10000, "Wee": 10000, "Wem": 0, "Weg": 0})
	for i := 0; i < 200; i++ {
		g, _ := n.Pick(Guard, nil)
		m, _ := n.Pick(Middle, nil)
		e, _ := n.Pick(Exit, nil)
		if g.Nickname != "r0" || m.Nickname != "r2" || e.Nickname != "r1" {
			t.Fatalf("picked %s %s %s", g.Nickname, m.Nickname, e.Nickname)
		}
	}
}

func TestPathConstraints(t *testing.T) {
	specs := []spec{
		{flags: "Fast Guard Stable", bw: 100, addr: "10.1.0.1:443"},                                           // 0 guard
		{flags: "Fast Exit", bw: 5000, addr: "10.1.9.9:443", policy: "accept 443"},                            // 1 same /16 as guard
		{flags: "Fast Exit", bw: 5000, addr: "20.1.0.1:443", policy: "accept 80"},                             // 2 wrong port
		{flags: "Fast Exit BadExit", bw: 5000, addr: "30.1.0.1:443", policy: "accept 443"},                    // 3 bad exit
		{flags: "Exit", bw: 5000, addr: "40.1.0.1:443", policy: "accept 443"},                                 // 4 not Fast
		{flags: "Fast Exit", bw: 5000, addr: "50.1.0.1:443", policy: "accept 443", family: []string{fp(0)}},   // 5 one-sided family: allowed
		{flags: "Fast Exit", bw: 10, addr: "60.1.0.1:443", policy: "accept 443", fids: []string{"ed25519:x"}}, // 6 shares family id with 8
		{flags: "Fast", bw: 5000, addr: "70.1.0.1:443"},                                                       // 7 middle
		{flags: "Fast", bw: 5000, addr: "80.1.0.1:443", fids: []string{"ed25519:x"}},                          // 8 middle, family of 6
	}
	n := mkNet(t, specs, nil)
	guard := n.Relays[0]
	for i := 0; i < 300; i++ {
		p, err := n.Path(guard, Spec{Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		e, m := p[2].Nickname, p[1].Nickname
		if e != "r5" && e != "r6" {
			t.Fatalf("exit %s", e)
		}
		if e == "r6" && m == "r8" {
			t.Fatal("chose two relays sharing a family ID")
		}
		if m == "r0" || m == p[2].Nickname {
			t.Fatalf("middle %s", m)
		}
	}
	// Mutual family listing blocks; one-sided does not.
	specs[0].family = []string{fp(5)}
	n = mkNet(t, specs, nil)
	for i := 0; i < 100; i++ {
		p, err := n.Path(n.Relays[0], Spec{Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		if p[2].Nickname == "r5" {
			t.Fatal("chose an exit in the guard's family")
		}
	}
	// Long-lived port needs Stable relays: none of the exits are.
	if _, err := n.Path(n.Relays[0], Spec{Port: 22}); err == nil {
		t.Fatal("built a long-lived path without Stable relays")
	}
}

func guardNet(t *testing.T, nGuards int) *NetDir {
	var specs []spec
	for i := 0; i < nGuards; i++ {
		specs = append(specs, spec{flags: "Fast Guard Stable", bw: int64(100 + i), addr: fmt.Sprintf("%d.%d.0.1:443", 1+i/200, i%200)})
	}
	return mkNet(t, specs, nil)
}

func TestGuardSampleAndPrimary(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	n := guardNet(t, 300)
	file := filepath.Join(t.TempDir(), "guards.json")
	g, err := LoadGuards(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Update(n, now); err != nil {
		t.Fatal(err)
	}
	if s := g.Sample(); len(s) != 20 {
		t.Fatalf("sample %d", len(s))
	}
	prim := g.Primary()
	if len(prim) != 3 {
		t.Fatalf("primary %d", len(prim))
	}
	r, err := g.Choose(now)
	if err != nil || r.Identity != prim[0] {
		t.Fatalf("choose %v %v", r, err)
	}
	// First primary fails: the second is chosen, and the first again only
	// after the 10-minute primary retry delay.
	g.Report(prim[0], false, now)
	if r, _ := g.Choose(now.Add(time.Minute)); r.Identity != prim[1] {
		t.Fatal("did not fall back to the second primary guard")
	}
	if r, _ := g.Choose(now.Add(11 * time.Minute)); r.Identity != prim[0] {
		t.Fatal("did not retry the first primary guard after its delay")
	}
	// Success confirms; confirmed guards lead the primary list and persist.
	g.Report(prim[1], true, now)
	if g.Primary()[0] != prim[1] {
		t.Fatal("confirmed guard is not first")
	}
	g2, err := LoadGuards(file)
	if err != nil {
		t.Fatal(err)
	}
	g2.Update(n, now.Add(time.Hour))
	if g2.Primary()[0] != prim[1] || len(g2.Sample()) != 20 {
		t.Fatal("guard state did not persist")
	}
}

func TestGuardUnlistedRemoval(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	n := guardNet(t, 300)
	g, _ := LoadGuards("")
	g.Update(n, now)
	first := g.Primary()[0]
	// The guard loses its Guard flag: it leaves the primary set at once and
	// the sample after 20 days.
	n.ByRSA(first).Flags["Guard"] = false
	g.Update(n, now.Add(time.Hour))
	for _, p := range g.Primary() {
		if p == first {
			t.Fatal("unlisted guard still primary")
		}
	}
	g.Update(n, now.Add(21*24*time.Hour))
	for _, s := range g.Sample() {
		if s.RSA == first {
			t.Fatal("unlisted guard kept past removal time")
		}
	}
}

func TestRetrySchedule(t *testing.T) {
	if retryDelay(true, time.Hour) != 10*time.Minute || retryDelay(false, time.Hour) != time.Hour ||
		retryDelay(true, 5*24*time.Hour) != 4*time.Hour || retryDelay(false, 30*24*time.Hour) != 36*time.Hour {
		t.Fatal("retry schedule differs from guard-spec")
	}
}
