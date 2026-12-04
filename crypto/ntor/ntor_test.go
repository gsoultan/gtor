// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package ntor

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Proposal 216, "Test vectors for HKDF-SHA256" (100 bytes of key material).
func TestKDFVectorsFromProposal216(t *testing.T) {
	cases := []struct{ in, out string }{
		{"", `d3490ed48b12a48f9547861583573fe3f19aafe3 f81dc7fc75eeed96d741b3290f941576c1f9f0b2
		      d463d1ec7ab2c6bf71cdd7f826c6298c00dbfe67 11635d7005f0269493edf6046cc7e7dcf6abe0d2
		      0c77cf363e8ffe358927817a3d3e73712cee28d8`},
		{"Tor", `5521492a85139a8d9107a2d5c0d9c91610d0f959 89975ebee6c02a4f8d622a6cfdf9b7c7edd3832e
		         2760ded1eac309b76f8d66c4a3c4d6225429b3a0 16e3c3d45911152fc87bc2de9630c3961be9fdb9
		         f93197ea8e5977180801926d3321fa21513e59ac`},
		{"AN ALARMING ITEM TO FIND ON YOUR CREDIT-RATING STATEMENT",
			`a2aa9b50da7e481d30463adb8f233ff06e9571a0 ca6ab6df0fb206fa34e5bc78d063fc291501beec
			 53b36e5a0e434561200c5f8bd13e0f88b3459600 b4dc21d69363e2895321c06184879d94b18f0784
			 11be70b767c7fc40679a9440a0c95ea83a23efbf`},
	}
	for _, c := range cases {
		if got := KDFFromSecret([]byte(c.in), 100); !bytes.Equal(got, unhex(t, c.out)) {
			t.Errorf("KDF(%q) = %x", c.in, got)
		}
	}
}

func relayKeys(t *testing.T) (id [IDLen]byte, b, B [KeyLen]byte) {
	t.Helper()
	rand.Read(id[:])
	rand.Read(b[:])
	pub, _ := curve25519.X25519(b[:], curve25519.Basepoint)
	copy(B[:], pub)
	return
}

func TestClientServerAgree(t *testing.T) {
	id, b, B := relayKeys(t)
	cs, msg, err := NewClient(nil, id, B)
	if err != nil || len(msg) != ClientHandshakeLen {
		t.Fatalf("client: %v len %d", err, len(msg))
	}
	reply, sk, err := Server(nil, id, b, B, msg)
	if err != nil || len(reply) != ServerHandshakeLen {
		t.Fatalf("server: %v", err)
	}
	ck, err := cs.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	if *ck != *sk {
		t.Fatal("client and server derived different keys")
	}
	if ck.Df == ck.Db || ck.Kf == ck.Kb {
		t.Fatal("forward and backward keys must differ")
	}
}

func TestTamperedAuthRejected(t *testing.T) {
	id, b, B := relayKeys(t)
	cs, msg, _ := NewClient(nil, id, B)
	reply, _, _ := Server(nil, id, b, B, msg)
	reply[40] ^= 1
	if _, err := cs.Finish(reply); err != ErrAuth {
		t.Fatalf("err = %v", err)
	}
	// A server that does not hold b cannot produce a valid reply.
	_, wrongB, _ := relayKeys(t)
	cs2, msg2, _ := NewClient(nil, id, B)
	if _, _, err := Server(nil, id, wrongB, B, msg2); err != nil {
		t.Fatal(err)
	} else if forged, _, _ := Server(nil, id, wrongB, B, msg2); forged != nil {
		if _, err := cs2.Finish(forged); err != ErrAuth {
			t.Fatalf("forged reply accepted: %v", err)
		}
	}
}

func TestDegenerateServerKeyRejected(t *testing.T) {
	id, _, B := relayKeys(t)
	cs, _, _ := NewClient(nil, id, B)
	if _, err := cs.Finish(make([]byte, ServerHandshakeLen)); err != ErrBadPoint {
		t.Fatalf("all-zero Y accepted: %v", err)
	}
}
