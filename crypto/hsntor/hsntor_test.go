// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package hsntor

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func k32(t *testing.T, s string) (out [32]byte) {
	copy(out[:], unhex(t, s))
	return
}

// rend-spec-v3 Appendix G.1, "Test vectors for hs-ntor".
func TestSpecVectorsG1(t *testing.T) {
	authKey := k32(t, "34E171E4358E501BFF21ED907E96AC6B FEF697C779D040BBAF49ACC30FC5D21F")
	B := k32(t, "8E5127A40E83AABF6493E41F142B6EE3 604B85A3961CD7E38D247239AFF71979")
	b := k32(t, "A0ED5DBF94EEB2EDB3B514E4CF6ABFF6 022051CC5F103391F1970A3FCD15296A")
	subcred := k32(t, "0085D26A9DEBA252263BF0231AEAC59B 17CA11BAD8A218238AD6487CBAD68B57")
	H := unhex(t, `000000000000000000000000000000000000000002002034E171E4358E501BFF
	               21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F00`)
	P := unhex(t, `6BD364C12638DD5C3BE23D76ACA05B04E6CE932C0101000100200DE6130E4FCA
	               C4EDDA24E21220CC3EADAE403EF6B7D11C8273AC71908DE565450300067F0000
	               0113890214F823C4F8CC085C792E0AEE0283FE00AD7520B37D0320728D5DF39B
	               7B7077A0118A900FF4456C382F0041300ACF9C58E51C392795EF870000000000
	               0000000000000000000000000000000000000000000000000000000000000000
	               000000000000000000000000000000000000000000000000000000000000`)
	x := unhex(t, "60B4D6BF5234DCF87A4E9D7487BDF3F4 A69B6729835E825CA29089CFDDA1E341")
	wantX := unhex(t, "BF04348B46D09AED726F1D66C618FDEA 1DE58E8CB8B89738D7356A0C59111D5D")
	wantEnc := unhex(t, "9B8917BA3D05F3130DACCE5300C3DC27 F6D012912F1C733036F822D0ED238706")
	wantMac := unhex(t, "FC4058DA59D4DF61E7B40985D122F502 FD59336BC21C30CAF5E7F0D4A2C38FD5")
	wantBody := unhex(t, `000000000000000000000000000000000000000002002034E171E4358E501BFF
	  21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F00BF04348B46D09AED
	  726F1D66C618FDEA1DE58E8CB8B89738D7356A0C59111D5DADBECCCB38E37830
	  4DCC179D3D9E437B452AF5702CED2CCFEC085BC02C4C175FA446525C1B9D5530
	  563C362FDFFB802DAB8CD9EBC7A5EE17DA62E37DEEB0EB187FBB48C63298B0E8
	  3F391B7566F42ADC97C46BA7588278273A44CE96BC68FFDAE31EF5F0913B9A9C
	  7E0F173DBC0BDDCD4ACB4C4600980A7DDD9EAEC6E7F3FA3FC37CD95E5B8BFB3E
	  35717012B78B4930569F895CB349A07538E42309C993223AEA77EF8AEA64F25D
	  DEE97DA623F1AEC0A47F150002150455845C385E5606E41A9A199E7111D54EF2
	  D1A51B7554D8B3692D85AC587FB9E69DF990EFB776D8`)
	y := k32(t, "68CB5188CA0CD7924250404FAB54EE13 92D3D2B9C049A2E446513875952F8F55")
	wantY := unhex(t, "8FBE0DB4D4A9C7FF46701E3E0EE7FD05 CD28BE4F302460ADDEEC9E93354EE700")
	wantAuth := unhex(t, "4A92E8437B8424D5E5EC279245D5C72B 25A0327ACF6DAF902079FCB643D8B208")
	wantSeed := unhex(t, "4D0C72FE8AFF35559D95ECC18EB5A368 83402B28CDFD48C8A530A5A3D7D578DB")

	c, err := NewClient(bytes.NewReader(x), authKey, B, subcred)
	if err != nil {
		t.Fatal(err)
	}
	if X := c.PublicKey(); !bytes.Equal(X[:], wantX) {
		t.Fatalf("X = %x", X)
	}
	if !bytes.Equal(c.Keys.Enc[:], wantEnc) || !bytes.Equal(c.Keys.Mac[:], wantMac) {
		t.Fatalf("ENC_KEY %x / MAC_KEY %x", c.Keys.Enc, c.Keys.Mac)
	}
	body := append(append([]byte{}, H...), c.SealIntroduce(H, P)...)
	if !bytes.Equal(body, wantBody) {
		t.Fatalf("INTRODUCE1 body differs:\n got %X\nwant %X", body, wantBody)
	}

	svc, err := NewService(authKey, b, subcred)
	if err != nil {
		t.Fatal(err)
	}
	if svc.B != B {
		t.Fatal("service B from b does not match the vector")
	}
	plain, X, err := svc.OpenIntroduce(H, body[len(H):])
	if err != nil || !bytes.Equal(plain, P) {
		t.Fatalf("service could not open INTRODUCE2: %v", err)
	}
	reply, seed, err := svc.Rendezvous(y, X)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reply[:32], wantY) || !bytes.Equal(reply[32:], wantAuth) || !bytes.Equal(seed, wantSeed) {
		t.Fatalf("Y %x AUTH %x SEED %x", reply[:32], reply[32:], seed)
	}
	cseed, err := c.FinishRendezvous(reply)
	if err != nil || !bytes.Equal(cseed, wantSeed) {
		t.Fatalf("client seed %x err %v", cseed, err)
	}
	reply[40] ^= 1
	if _, err := c.FinishRendezvous(reply); err == nil {
		t.Fatal("tampered AUTH accepted")
	}
	rk := ExpandRendKeys(seed)
	if rk.Df == rk.Db || rk.Kf == rk.Kb {
		t.Fatal("rend keys")
	}
}
