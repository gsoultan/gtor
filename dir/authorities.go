// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dir

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// Authority is a directory authority. V3Ident is the fingerprint of its
// authority identity key, which signs consensus documents; it is not the
// relay identity of its ORPort.
type Authority struct {
	Nickname string
	V3Ident  [20]byte
	DirPorts []string
}

// Authorities are the directory authorities whose signatures gtor trusts,
// as shipped with Tor and Arti (tor-dircommon 0.45.0, mid-2026). A consensus
// needs valid signatures from more than half of them.
var Authorities = []Authority{
	{"bastet", hexID("27102BC123E7AF1D4741AE047E160C91ADC76B21"), []string{"204.13.164.118:80", "[2620:13:4000:6000::1000:118]:80"}},
	{"dannenberg", hexID("0232AF901C31A04EE9848595AF9BB7620D4C5B2E"), []string{"193.23.244.244:80", "[2001:678:558:1000::244]:80"}},
	{"dizum", hexID("E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58"), []string{"45.66.35.11:80", "[2a09:61c0::1337]:80"}},
	{"faravahar", hexID("70849B868D606BAECFB6128C5E3D782029AA394F"), []string{"216.218.219.41:80", "[2001:470:164:2::2]:80"}},
	{"gabelmoo", hexID("ED03BB616EB2F60BEC80151114BB25CEF515B226"), []string{"131.188.40.189:80", "[2001:638:a000:4140::ffff:189]:80"}},
	{"longclaw", hexID("23D15D965BC35114467363C165C4F724B64B4F66"), []string{"199.58.81.140:80"}},
	{"maatuska", hexID("49015F787433103580E3B66A1707A00E60F2D15B"), []string{"171.25.193.9:443", "[2001:67c:289c::9]:443"}},
	{"moria1", hexID("F533C81CEF0BC0267857C99B2F471ADF249FA232"), []string{"128.31.0.39:9231"}},
	{"tor26", hexID("2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C"), []string{"217.196.147.77:80", "[2a02:16a8:662:2203::1]:80"}},
}

// TrustedV3Idents returns the authority identity fingerprints for
// Consensus.Verify.
func TrustedV3Idents() [][20]byte {
	out := make([][20]byte, len(Authorities))
	for i, a := range Authorities {
		out[i] = a.V3Ident
	}
	return out
}

// Fallback is a fallback directory: a stable relay whose ORPort serves
// directory documents over BEGIN_DIR, used to bootstrap without loading the
// authorities.
type Fallback struct {
	Nickname string
	RSA      [20]byte
	Ed25519  [32]byte
	ORPorts  []string
}

// Fallbacks returns a copy of the shipped fallback directory list.
func Fallbacks() []Fallback { return append([]Fallback(nil), builtinFallbacks...) }

func hexID(s string) [20]byte {
	var out [20]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 20 {
		panic("dir: bad built-in identity " + s)
	}
	copy(out[:], b)
	return out
}

func b64Key(s string) [32]byte {
	var out [32]byte
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(b) != 32 {
		panic("dir: bad built-in key " + s)
	}
	copy(out[:], b)
	return out
}
