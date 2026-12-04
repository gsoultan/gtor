// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dir

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"
)

// Chutney network consensus and certificates (see testdata-NOTICE.md).
var vecNow = time.Date(2020, 8, 7, 12, 42, 45, 0, time.UTC)

func loadVec(t *testing.T) (*Consensus, []*AuthCert, [][20]byte) {
	t.Helper()
	cb, err := os.ReadFile("testdata/authcerts2.txt")
	if err != nil {
		t.Fatal(err)
	}
	certs, err := ParseAuthCerts(cb)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 3 {
		t.Fatalf("got %d certs", len(certs))
	}
	db, err := os.ReadFile("testdata/mdconsensus1.txt")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConsensus(db)
	if err != nil {
		t.Fatal(err)
	}
	var ids [][20]byte
	for _, ac := range certs {
		ids = append(ids, ac.Fingerprint)
	}
	return c, certs, ids
}

func TestVerifyRealConsensus(t *testing.T) {
	c, certs, ids := loadVec(t)
	if err := c.Verify(ids, certs, vecNow); err != nil {
		t.Fatal(err)
	}
	if len(c.Routers) != 6 {
		t.Fatalf("routers = %d", len(c.Routers))
	}
	if m := c.MissingCerts(ids, certs, vecNow); len(m) != 0 {
		t.Fatalf("missing %v", m)
	}
	// One certificate is not enough for three trusted authorities.
	var nes *ErrNotEnoughSignatures
	if err := c.Verify(ids, certs[:1], vecNow); !errors.As(err, &nes) || nes.Good != 1 || nes.Need != 2 {
		t.Fatalf("one cert: %v", err)
	}
	if m := c.MissingCerts(ids, certs[:1], vecNow); len(m) != 2 {
		t.Fatalf("missing %v", m)
	}
	// The same certificate three times still counts once.
	if err := c.Verify(ids, []*AuthCert{certs[0], certs[0], certs[0]}, vecNow); err == nil {
		t.Fatal("counted one authority three times")
	}
	// Authorities we do not trust do not count.
	other := [][20]byte{{1}, {2}, {3}}
	if err := c.Verify(other, certs, vecNow); err == nil {
		t.Fatal("accepted signatures from untrusted authorities")
	}
	// Expired certificates do not count.
	if err := c.Verify(ids, certs, vecNow.AddDate(2, 0, 0)); err == nil {
		t.Fatal("accepted expired authority certificates")
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	db, _ := os.ReadFile("testdata/mdconsensus1.txt")
	_, certs, ids := loadVec(t)
	bad := bytes.Replace(db, []byte("valid-until 2020-08-07"), []byte("valid-until 2030-08-07"), 1)
	if bytes.Equal(bad, db) {
		t.Fatal("tamper target not found")
	}
	c, err := ParseConsensus(bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(ids, certs, vecNow); err == nil {
		t.Fatal("tampered consensus verified")
	}
}

func TestAuthCertRejectsTampering(t *testing.T) {
	cb, _ := os.ReadFile("testdata/authcerts2.txt")
	for _, m := range [][2]string{
		{"dir-key-expires 2021-08-07 12:40:25", "dir-key-expires 2031-08-07 12:40:25"},
		{"fingerprint 5A23BA701776C9C1AB1C06E734E92AB3D5350D64", "fingerprint 5A23BA701776C9C1AB1C06E734E92AB3D5350D65"},
	} {
		bad := bytes.Replace(cb, []byte(m[0]), []byte(m[1]), 1)
		if _, err := ParseAuthCerts(bad); err == nil {
			t.Fatalf("accepted %q", m[1])
		}
	}
}

func FuzzParseAuthCerts(f *testing.F) {
	cb, _ := os.ReadFile("testdata/authcerts2.txt")
	f.Add(cb)
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseAuthCerts(b) })
}

func TestBuiltinLists(t *testing.T) {
	if len(Authorities) != 9 || len(TrustedV3Idents()) != 9 {
		t.Fatal("expected nine authorities")
	}
	fb := Fallbacks()
	if len(fb) < 100 {
		t.Fatalf("only %d fallbacks", len(fb))
	}
	seen := map[[20]byte]bool{}
	for _, f := range fb {
		if seen[f.RSA] || len(f.ORPorts) == 0 || f.Ed25519 == ([32]byte{}) {
			t.Fatalf("bad fallback %+v", f)
		}
		seen[f.RSA] = true
	}
}

func TestPolicyAllows(t *testing.T) {
	for _, c := range []struct {
		s    string
		port uint16
		want bool
	}{
		{"accept 80,443", 443, true},
		{"accept 80,443", 22, false},
		{"accept 20-23,43,53,79-81,88,110,143,194,220,389,443", 81, true},
		{"reject 25,119,135-139,445,563,1214,4661-4666,6346-6429,6699,6881-6999", 443, true},
		{"reject 25,119,135-139", 137, false},
		{"reject 1-65535", 80, false},
		{"", 80, false},
		{"accept x", 80, false},
	} {
		if got := PolicyAllows(c.s, c.port); got != c.want {
			t.Errorf("%q port %d = %v", c.s, c.port, got)
		}
	}
	if PolicyAllowsAny("reject 1-65535") || !PolicyAllowsAny("accept 443") || !PolicyAllowsAny("reject 25") {
		t.Fatal("PolicyAllowsAny")
	}
}

func TestMicrodescsWithoutTAPKey(t *testing.T) {
	doc := []byte("ntor-onion-key gkQqYIYcecF1KwS2wVV/oVQAuf6oeTWzswXFkEVs/nE\nid ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" +
		"ntor-onion-key gkQqYIYcecF1KwS2wVV/oVQAuf6oeTWzswXFkEVs/nE\np accept 443\n")
	mds, err := ParseMicrodescs(doc)
	if err != nil || len(mds) != 2 || mds[1].Policy4 != "accept 443" {
		t.Fatalf("got %d, %v", len(mds), err)
	}
}
