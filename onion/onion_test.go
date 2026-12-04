// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package onion

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

// rend-spec-v3 §6 example addresses.
var specAddrs = []string{
	"pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
	"sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion",
	"xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd.onion",
}

func TestSpecAddressesRoundTrip(t *testing.T) {
	for _, s := range specAddrs {
		a, err := Parse(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if a.String() != s {
			t.Fatalf("round trip %s -> %s", s, a.String())
		}
		if b, err := Parse("www." + s[:20] + s[20:] + "."); err != nil || b != a {
			t.Fatalf("subdomain/trailing dot form rejected: %v", err)
		}
	}
}

func TestBadAddressesRejected(t *testing.T) {
	good := specAddrs[0]
	bad := []string{
		"", "example.com", good[:55] + ".onion",
		"ph" + good[2:],          // checksum mismatch
		"expyuzz4wqqyqhjn.onion", // v2, retired
	}
	for _, s := range bad {
		if _, err := Parse(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestTimePeriodSpecExample(t *testing.T) {
	// §2.2.1: 2016-04-13 11:15:01 UTC is in period 16903 (length 1440).
	tm := time.Date(2016, 4, 13, 11, 15, 1, 0, time.UTC)
	if p := TimePeriod(tm, 1440); p != 16903 {
		t.Fatalf("period = %d", p)
	}
	if p := TimePeriod(time.Date(2016, 4, 13, 12, 0, 0, 0, time.UTC), 1440); p != 16904 {
		t.Fatalf("period boundary = %d", p)
	}
}

func TestBlindingConsistentWithPrivateKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	var a Address
	copy(a.PublicKey[:], pub)
	for _, period := range []int64{16903, 20000} {
		Ap, err := a.BlindedPublicKey(period, 1440)
		if err != nil {
			t.Fatal(err)
		}
		ap, err := BlindPrivateKey(priv, period, 1440)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := new(edwards25519.Scalar).SetCanonicalBytes(ap[:])
		if !bytes.Equal(new(edwards25519.Point).ScalarBaseMult(s).Bytes(), Ap[:]) {
			t.Fatal("A' != a'·B")
		}
		if bytes.Equal(Ap[:], pub) {
			t.Fatal("blinded key equals identity key")
		}
	}
	A1, _ := a.BlindedPublicKey(1, 1440)
	A2, _ := a.BlindedPublicKey(2, 1440)
	if A1 == A2 {
		t.Fatal("blinded key must change with the period")
	}
	if a.Subcredential(A1) == a.Subcredential(A2) {
		t.Fatal("subcredential must change with the period")
	}
}

func TestIndicesDiffer(t *testing.T) {
	var k, srv [32]byte
	k[0] = 1
	if ServiceIndex(k, 1, 1, 1440) == ServiceIndex(k, 2, 1, 1440) {
		t.Fatal("replicas must differ")
	}
	if RelayIndex(k, srv, 1, 1440) == RelayIndex(k, srv, 2, 1440) {
		t.Fatal("periods must differ")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range specAddrs {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if a, err := Parse(s); err == nil {
			if _, err := Parse(a.String()); err != nil {
				t.Fatalf("re-parse of %s failed", a)
			}
		}
	})
}
