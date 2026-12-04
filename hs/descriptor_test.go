// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package hs

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/gsoultan/gtor/onion"
)

// Vectors from Arti's tor-netdoc test data (see testdata-NOTICE.md).
func hx(s string) [32]byte {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic(s)
	}
	copy(out[:], b)
	return out
}

var (
	blind1   = hx("43cc0d62fc6252f578705ca645a46109e265290343b1137e90189744b20b3f2d")
	subcred1 = hx("78210A0D2C72BB7A0CAF606BCD938B9A3696894FDDDBC3B87D424753A7E3DF37")
	when1    = time.Date(2023, 1, 23, 15, 0, 0, 0, time.UTC)
)

func TestParseRealDescriptor(t *testing.T) {
	doc, err := os.ReadFile("testdata/hsdesc1.txt")
	if err != nil {
		t.Fatal(err)
	}
	d, err := ParseDescriptor(doc, blind1, subcred1, when1)
	if err != nil {
		t.Fatal(err)
	}
	if d.Lifetime != 180*time.Minute || d.Revision != 19655750 || d.SingleOnion || len(d.IntroPoints) != 3 {
		t.Fatalf("%+v", d)
	}
	if d.IntroPoints[0].OnionKey != hx("553BF9F9E1979D6F5D5D7D20BB3FE7272E32E22B6E86E35C76A7CA8A377E402F") {
		t.Fatalf("intro point 0 onion key %x", d.IntroPoints[0].OnionKey)
	}
	for _, ip := range d.IntroPoints {
		if ip.AuthKey == ([32]byte{}) || ip.EncKey == ([32]byte{}) || ip.RSA == ([20]byte{}) {
			t.Fatalf("incomplete intro point %+v", ip)
		}
	}
}

func TestParseRealDescriptorRejects(t *testing.T) {
	doc, _ := os.ReadFile("testdata/hsdesc1.txt")
	wrong := blind1
	wrong[0] ^= 1
	if _, err := ParseDescriptor(doc, wrong, subcred1, when1); err == nil {
		t.Fatal("accepted descriptor for another blinded key")
	}
	badSub := subcred1
	badSub[3] ^= 1
	if _, err := ParseDescriptor(doc, blind1, badSub, when1); err == nil {
		t.Fatal("decrypted with the wrong subcredential")
	}
	tampered := bytes.Replace(doc, []byte("revision-counter 19655750"), []byte("revision-counter 19655751"), 1)
	if _, err := ParseDescriptor(tampered, blind1, subcred1, when1); err == nil {
		t.Fatal("accepted a tampered descriptor")
	}
	if _, err := ParseDescriptor(doc, blind1, subcred1, when1.AddDate(0, 0, 5)); err == nil {
		t.Fatal("accepted an expired signing key certificate")
	}
}

func TestBlindingAndClientAuthVectors(t *testing.T) {
	hsid := hx("781D978CE6CE9CAA8BCA306F53E82D2C993E5C91346625F1C151DCFC56D753D3")
	addr := onion.Address{PublicKey: hsid}
	if addr.String() != "paozpdhgz2okvc6kgbxvh2bnfsmt4xergrtcl4obkhopyvwxkpjzvoad.onion" {
		t.Fatalf("address %s", addr)
	}
	period := onion.TimePeriod(time.Date(2023, 2, 9, 12, 0, 0, 0, time.UTC), 1440)
	if period != 19397 {
		t.Fatalf("period %d", period)
	}
	blinded, err := addr.BlindedPublicKey(period, 1440)
	if err != nil {
		t.Fatal(err)
	}
	if blinded != hx("706628758208395D461AA0F460A5E76E7B828C66B5E794768592B451302E961D") {
		t.Fatalf("blinded key %x", blinded)
	}
	sub := addr.Subcredential(blinded)
	if sub != hx("24A133E905102BDA9A6AFE57F901366A1B8281865A91F1FE0853E4B50CC8B070") {
		t.Fatalf("subcredential %x", sub)
	}
	doc, err := os.ReadFile("testdata/hsdesc2.txt")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2023, 2, 9, 12, 0, 0, 0, time.UTC)
	if _, err := ParseDescriptor(doc, blinded, sub, now); !errors.Is(err, ErrClientAuth) {
		t.Fatalf("without client key: %v", err)
	}
	sk := hx("90F2D60F917F2423F0989CE9979639435A5B01CF7AB3E0A1B900BEB892BAE443")
	d, err := ParseDescriptorAuth(doc, blinded, sub, &sk, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.IntroPoints) != 3 {
		t.Fatalf("intro points %d", len(d.IntroPoints))
	}
}

func FuzzParseDescriptor(f *testing.F) {
	doc, _ := os.ReadFile("testdata/hsdesc1.txt")
	f.Add(doc)
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseDescriptor(b, blind1, subcred1, when1) })
}
