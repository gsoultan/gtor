// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package fast

import (
	"crypto/rand"
	"crypto/sha1"
	"errors"
	"testing"
)

func TestKDFTorDefinition(t *testing.T) {
	k0 := []byte("Tor")
	got := KDFTor(k0, 45)
	a := sha1.Sum([]byte("Tor\x00"))
	b := sha1.Sum([]byte("Tor\x01"))
	c := sha1.Sum([]byte("Tor\x02"))
	want := append(append(a[:], b[:]...), c[:5]...)
	if string(got) != string(want) {
		t.Fatalf("KDF-TOR mismatch")
	}
}

func TestHandshake(t *testing.T) {
	c, x, err := NewClient(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reply, sk, err := Server(rand.Reader, x)
	if err != nil {
		t.Fatal(err)
	}
	ck, err := c.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	if *ck != *sk {
		t.Fatal("keys differ")
	}
	reply[25] ^= 1
	if _, err := c.Finish(reply); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered: %v", err)
	}
}
