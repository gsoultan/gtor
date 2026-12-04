// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package path chooses relays for circuits the way C tor does
// (path-spec §2.2): bandwidth-weighted by position with the consensus
// bandwidth weights, never two relays from one family or one /16, exit
// first, then guard, then middle.
package path

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"net/netip"
	"strings"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/dir"
)

// Relay is a consensus entry together with its microdescriptor.
type Relay struct {
	*dir.Router
	MD *dir.Microdesc
}

// ExtendTarget returns the EXTEND2 description of r.
func (r *Relay) ExtendTarget() circuit.ExtendTarget {
	t := circuit.ExtendTarget{Addrs: append([]netip.AddrPort{r.Addr}, r.IPv6...), RSA: r.Identity, NtorKey: r.MD.NtorKey}
	if r.MD.HasEd25519 {
		t.Ed25519 = r.MD.Ed25519ID
	}
	return t
}

// IsExit reports whether r is usable as an exit for weighting purposes: the
// Exit flag without BadExit.
func (r *Relay) IsExit() bool { return r.Has("Exit") && !r.Has("BadExit") }

// Position is where in a circuit a relay is being chosen for.
type Position int

const (
	Guard Position = iota
	Middle
	Exit
)

// NetDir is a usable view of the network: relays that are Running and
// Valid and whose microdescriptor we have.
type NetDir struct {
	Consensus *dir.Consensus
	Relays    []*Relay
	byRSA     map[[20]byte]*Relay
	scale     float64
	// AllowSameSubnet disables the /16 rule (EnforceDistinctSubnets 0);
	// only for private test networks.
	AllowSameSubnet bool
}

// NewNetDir joins the consensus with microdescriptors.
func NewNetDir(c *dir.Consensus, mds []*dir.Microdesc) *NetDir {
	by := map[[32]byte]*dir.Microdesc{}
	for _, m := range mds {
		by[m.Digest] = m
	}
	n := &NetDir{Consensus: c, byRSA: map[[20]byte]*Relay{}, scale: float64(c.Param("bwweightscale", 10000))}
	if n.scale <= 0 {
		n.scale = 10000
	}
	for _, r := range c.Routers {
		m := by[r.MicrodescSHA]
		if m == nil || !r.Has("Running") || !r.Has("Valid") {
			continue
		}
		rel := &Relay{Router: r, MD: m}
		n.Relays = append(n.Relays, rel)
		n.byRSA[r.Identity] = rel
	}
	return n
}

// ByRSA finds a relay by RSA identity.
func (n *NetDir) ByRSA(id [20]byte) *Relay { return n.byRSA[id] }

// MissingMicrodescs lists the digests of usable consensus entries whose
// microdescriptor is not in mds.
func MissingMicrodescs(c *dir.Consensus, have map[[32]byte]bool) [][32]byte {
	var out [][32]byte
	for _, r := range c.Routers {
		if r.Has("Running") && r.Has("Valid") && !have[r.MicrodescSHA] {
			out = append(out, r.MicrodescSHA)
		}
	}
	return out
}

// weight returns the selection weight of r for position p
// (path-spec §2.2, dir-spec §3.8.3). Missing weights default to 10000.
func (n *NetDir) weight(r *Relay, p Position) float64 {
	g, e := r.Has("Guard"), r.IsExit()
	var key string
	switch p {
	case Guard:
		switch {
		case g && e:
			key = "Wgd"
		case g:
			key = "Wgg"
		case e:
			return 0 // Weg/Wge: exits are not used as guards
		default:
			key = "Wgm"
		}
	case Middle:
		switch {
		case g && e:
			key = "Wmd"
		case g:
			key = "Wmg"
		case e:
			key = "Wme"
		default:
			key = "Wmm"
		}
	case Exit:
		switch {
		case g && e:
			key = "Wed"
		case g:
			key = "Weg"
		case e:
			key = "Wee"
		default:
			key = "Wem"
		}
	}
	w, ok := n.Consensus.BandwidthWeights[key]
	if !ok || w < 0 {
		w = 10000
	}
	return float64(r.Bandwidth) * float64(w) / n.scale
}

// ErrNoRelay is returned when no relay satisfies the constraints.
var ErrNoRelay = errors.New("path: no suitable relay")

// Pick chooses a relay for position p among those accepted by ok, with
// probability proportional to its weighted bandwidth. If every candidate
// has zero weight it chooses uniformly, as C tor does.
func (n *NetDir) Pick(p Position, ok func(*Relay) bool) (*Relay, error) {
	var cands []*Relay
	var ws []float64
	var total float64
	for _, r := range n.Relays {
		if ok != nil && !ok(r) {
			continue
		}
		w := n.weight(r, p)
		cands = append(cands, r)
		ws = append(ws, w)
		total += w
	}
	if len(cands) == 0 {
		return nil, ErrNoRelay
	}
	if total <= 0 {
		return cands[randInt(len(cands))], nil
	}
	x := randFloat() * total
	for i, w := range ws {
		x -= w
		if x < 0 {
			return cands[i], nil
		}
	}
	return cands[len(cands)-1], nil
}

func randInt(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

func randFloat() float64 {
	v, _ := rand.Int(rand.Reader, big.NewInt(1<<53))
	return float64(v.Int64()) / (1 << 53)
}

// SameFamily reports whether a and b are in the same family: each lists
// the other in its family line, or they share a family ID (proposal 321).
func SameFamily(a, b *Relay) bool {
	if a.Identity == b.Identity {
		return true
	}
	for _, x := range a.MD.FamilyIDs {
		for _, y := range b.MD.FamilyIDs {
			if x == y {
				return true
			}
		}
	}
	return lists(a, b) && lists(b, a)
}

func lists(a, b *Relay) bool {
	want := "$" + strings.ToUpper(hex.EncodeToString(b.Identity[:]))
	for _, f := range a.MD.Family {
		f = strings.ToUpper(f)
		if i := strings.IndexAny(f, "=~"); i > 0 {
			f = f[:i]
		}
		if f == want || (!strings.HasPrefix(f, "$") && strings.EqualFold(f, b.Nickname)) {
			return true
		}
	}
	return false
}

// SameSubnet reports whether a and b share an IPv4 /16 or an IPv6 /32
// (EnforceDistinctSubnets).
func SameSubnet(a, b *Relay) bool {
	pa, pb := netip.PrefixFrom(a.Addr.Addr().Unmap(), 16).Masked(), netip.PrefixFrom(b.Addr.Addr().Unmap(), 16).Masked()
	if a.Addr.Addr().Unmap().Is4() && b.Addr.Addr().Unmap().Is4() && pa == pb {
		return true
	}
	for _, x := range a.IPv6 {
		for _, y := range b.IPv6 {
			if netip.PrefixFrom(x.Addr(), 32).Masked() == netip.PrefixFrom(y.Addr(), 32).Masked() {
				return true
			}
		}
	}
	return false
}

// Compatible reports whether r may share a circuit with every relay in
// others.
func Compatible(r *Relay, others ...*Relay) bool { return compatible(false, r, others...) }

// Compatible applies the family and (unless disabled) subnet rules.
func (n *NetDir) Compatible(r *Relay, others ...*Relay) bool {
	return compatible(n.AllowSameSubnet, r, others...)
}

func compatible(sameSubnetOK bool, r *Relay, others ...*Relay) bool {
	for _, o := range others {
		if o == nil {
			continue
		}
		if r.Identity == o.Identity || SameFamily(r, o) || (!sameSubnetOK && SameSubnet(r, o)) {
			return false
		}
	}
	return true
}
