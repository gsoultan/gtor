// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dir

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func b64raw(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

const md1 = `onion-key
-----BEGIN RSA PUBLIC KEY-----
MIGJAoGBAMhPQtZPaxP3ukybV5LfofKQr20/ljpRk0e9IlGWWMSTkfVvBcHsa6IM
-----END RSA PUBLIC KEY-----
ntor-onion-key Gg73xH7+kTfT6bi1Wkml1bypM1eiOlNh5FFNCoFrMXQ=
family $0102030405060708090A0B0C0D0E0F1011121314
p accept 80,443
id ed25519 J1NUJ0/0mB5eYvZgN9zJ3xs9w3RSpGEHH6JNuuMKpEk
`

const md2 = `ntor-onion-key 3Uvn6U3Ty7xahVmVyHfEJT59v1QoMGxP1jLL7q4kBi0
p reject 1-65535
`

func consensusDoc(md1sha, md2sha [32]byte) string {
	id1 := b64raw(bytes.Repeat([]byte{1}, 20))
	id2 := b64raw(bytes.Repeat([]byte{2}, 20))
	srv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	return `network-status-version 3 microdesc
vote-status consensus
consensus-method 32
valid-after 2026-12-04 18:00:00
fresh-until 2026-12-04 19:00:00
valid-until 2026-12-04 21:00:00
known-flags Exit Fast Guard HSDir Running Stable V2Dir Valid
params CircuitPriorityHalflifeMsec=30000 hsdir_n_replicas=2 hsdir_spread_fetch=3
shared-rand-previous-value 9 ` + srv + `
shared-rand-current-value 9 ` + srv + `
dir-source moria1 D586D18309DED4CD6D57C18FDB97EFA96D330566 128.31.0.34 128.31.0.34 9131 9101
contact Roger
vote-digest 0000000000000000000000000000000000000000
r guardy ` + id1 + ` 2026-12-04 10:00:00 198.51.100.7 9001 0
a [2001:db8::7]:9001
s Fast Guard HSDir Running Stable V2Dir Valid
v Tor 0.4.8.13
pr Link=1-5 Relay=1-4 HSDir=2
w Bandwidth=12000
m ` + b64raw(md1sha[:]) + `
r exity ` + id2 + ` 2026-12-04 11:00:00 203.0.113.9 443 80
s Exit Fast Running Valid
w Bandwidth=500 Unmeasured=1
m ` + b64raw(md2sha[:]) + `
directory-footer
bandwidth-weights Wbd=0 Wbe=0 Wbg=4141 Wbm=10000 Wdb=10000 Wee=10000 Weg=10000 Wem=10000 Wgb=10000 Wgd=0 Wgg=5859 Wgm=5859 Wmb=10000 Wmd=0 Wme=0 Wmg=4141 Wmm=10000
directory-signature sha256 D586D18309DED4CD6D57C18FDB97EFA96D330566 1EA2B0A5A3C8C4E2B6C0B5A7E0F0C1D2E3F40506
-----BEGIN SIGNATURE-----
AAECAwQF
-----END SIGNATURE-----
`
}

func TestParseConsensus(t *testing.T) {
	doc := consensusDoc(sha256.Sum256([]byte(md1)), sha256.Sum256([]byte(md2)))
	c, err := ParseConsensus([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if !c.ValidAfter.Equal(time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)) || !c.Live(time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)) || c.Live(time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("times")
	}
	if c.Param("hsdir_spread_fetch", 0) != 3 || c.Param("missing", 42) != 42 {
		t.Fatal("params")
	}
	if c.SRVCurrent == nil || c.SRVCurrent.NumReveals != 9 || c.SRVCurrent.Value[0] != 7 {
		t.Fatal("srv")
	}
	if len(c.Routers) != 2 {
		t.Fatalf("routers = %d", len(c.Routers))
	}
	g, e := c.Routers[0], c.Routers[1]
	if g.Nickname != "guardy" || g.Addr.String() != "198.51.100.7:9001" || !g.Has("Guard") || !g.Has("HSDir") || g.Has("Exit") || g.Bandwidth != 12000 || g.Protocols["HSDir"] != "2" || len(g.IPv6) != 1 {
		t.Fatalf("guard = %+v", g)
	}
	if !e.Has("Exit") || !e.Unmeasured || e.DirPort != 80 || e.Identity[0] != 2 {
		t.Fatalf("exit = %+v", e)
	}
	if c.BandwidthWeights["Wgg"] != 5859 {
		t.Fatal("weights")
	}
	if len(c.Signatures) != 1 || c.Signatures[0].Algorithm != "sha256" || len(c.Signatures[0].Signature) != 6 {
		t.Fatalf("signatures = %+v", c.Signatures)
	}
	if !bytes.HasSuffix(c.SignedPortion, []byte("\ndirectory-signature ")) {
		t.Fatalf("signed portion ends %q", c.SignedPortion[len(c.SignedPortion)-30:])
	}
}

func TestConsensusRejectsJunk(t *testing.T) {
	good := consensusDoc([32]byte{}, [32]byte{})
	cases := map[string]string{
		"wrong flavour": strings.Replace(good, "3 microdesc", "3", 1),
		"bad r line":    strings.Replace(good, " 9001 0\n", " 9001\n", 1),
		"bad port":      strings.Replace(good, " 9001 0\n", " 0 0\n", 1),
		"short digest":  strings.Replace(good, "m "+b64raw(make([]byte, 32)), "m AAAA", 1),
		"no header":     "hello\n",
		"open sig":      strings.TrimSuffix(good, "-----END SIGNATURE-----\n"),
	}
	for name, doc := range cases {
		if _, err := ParseConsensus([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseMicrodescsMatchesConsensus(t *testing.T) {
	all := md1 + md2
	ms, err := ParseMicrodescs([]byte(all))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("got %d microdescs", len(ms))
	}
	if ms[0].Digest != sha256.Sum256([]byte(md1)) || ms[1].Digest != sha256.Sum256([]byte(md2)) {
		t.Fatal("digests do not match the consensus m-line rule")
	}
	if !ms[0].HasEd25519 || ms[0].Policy4 != "accept 80,443" || len(ms[0].Family) != 1 || ms[0].NtorKey[0] != 0x1a {
		t.Fatalf("md1 = %+v", ms[0])
	}
	if ms[1].HasEd25519 || ms[1].Policy4 != "reject 1-65535" {
		t.Fatalf("md2 = %+v", ms[1])
	}
	if _, err := ParseMicrodesc([]byte("p accept 80\n")); err == nil {
		t.Fatal("microdesc without ntor key accepted")
	}
}

func FuzzParseConsensus(f *testing.F) {
	f.Add([]byte(consensusDoc([32]byte{}, [32]byte{})))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseConsensus(b) })
}

func FuzzParseMicrodescs(f *testing.F) {
	f.Add([]byte(md1 + md2))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseMicrodescs(b) })
}
