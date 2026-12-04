// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package cert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

// Certificates from a chutney network (see testdata-NOTICE.md).
const (
	vecT2        = "308201B930820122A0030201020208607C28BE6C390943300D06092A864886F70D01010B0500301F311D301B06035504030C147777772E74636A76356B766A646472322E636F6D301E170D3230303831303030303030305A170D3231303831303030303030305A301F311D301B06035504030C147777772E74636A76356B766A646472322E636F6D30819F300D06092A864886F70D010101050003818D0030818902818100D38B1E6CEB946E0DB0751F4CBACE3DCB9688B6C25304227B4710C35AFB73627E50500F5913E158B621802612D1C75827003703338375237552EB3CD3C12F6AB3604E60C1A2D26BB1FBAD206FF023969A90909D6A65A5458A5312C26EBD3A3DAD30302D4515CDCD264146AC18E6FC60A04BD3EC327F04294D96BA5AA25B464C3F0203010001300D06092A864886F70D01010B0500038181003BCE561EA7F95CC00B78AAB5D69573FF301C282A751D4A651921D042F1BECDBA24D918A6D8A5E138DC07BBA0B335478AE37ABD2C93A93932442AE9084329E846170FE0FC4A50AAFC804F311CC3CA4F41D845A7BA5901CBBC3E021E9794AAC70CE1F37B0A951592DB1B64F2B4AFB81AE52DBD9B6FEDE96A5FB8125EB6251EE50A"
	vecT4        = "01040006CC2A01F82294B866A31F01FC5D0DA8572850A9B929545C3266558D7D2316E3B74172B00100200400DCB604DB2034B00FD16986D4ADB9D16B21CB4E4457A33DEC0F538903683E96E9FF1A5203FA27F86EF7528D89A0845D2520166E340754FFEA2AAE0F612B7CE5DA094A0236CDAC45034B0B6842C18E7F6B51B93A3CF7E60663B8AD061C30A62602"
	vecT5        = "01050006C98A03B4FD606B64E4CBD466B8D76CB131069BAE6F3AA1878857C9F624E31D77A799B8007173E5F8068431D0D3F5EE16B4C9FFD59DF373E152A87281BAE744AA5FCF72171BF4B27C4E8FC1C6A9FC5CA11058BC49647063D7903CFD9F512F89099B27BC0C"
	vecT7        = "DCB604DB2034B00FD16986D4ADB9D16B21CB4E4457A33DEC0F538903683E96E90006DA3A805CF6006F9179066534DE6B45AD47A5C469063EE462762723396DC9F25452A0A52DA3F5087DD239F2A311F6B0D4DFEFF4ABD089DC3D0237A0ABAB19EB2045B91CDCAF04BE0A72D548A27BF2E77BD876ECFE5E1BE622350DA6BF31F6E306ED896488DD5B39409B23FC3EB7B2C9F7328EB18DA36D54D80575899EA6507CCBFCDF1F"
	vecTLSDigest = "b4fd606b64e4cbd466b8d76cb131069bae6f3aa1878857c9f624e31d77a799b8"
	vecEd        = "dcb604db2034b00fd16986d4adb9d16b21cb4e4457a33dec0f538903683e96e9"
	vecRSA       = "2f1fb49bb332a9eec617e41e911c33fb3890aef3"
)

var vecTime = time.Date(2020, 9, 26, 18, 1, 20, 0, time.UTC)

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func vecCerts() Certs {
	return Certs{TypeIDRSA: h(vecT2), TypeIDSigning: h(vecT4), TypeSigningLink: h(vecT5), TypeRSAEdCross: h(vecT7)}
}

// verifyWithDigest runs VerifyResponder's checks with a TLS-cert digest
// instead of the certificate (the vector only publishes the digest).
func verifyVec(t *testing.T, cs Certs, now time.Time) (*RelayIdentity, error) {
	t.Helper()
	old := tlsDigest
	tlsDigest = func([]byte) [32]byte { var d [32]byte; copy(d[:], h(vecTLSDigest)); return d }
	defer func() { tlsDigest = old }()
	return VerifyResponder(cs, []byte("tls"), now)
}

func TestVerifyResponderRealCerts(t *testing.T) {
	id, err := verifyVec(t, vecCerts(), vecTime)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id.RSA[:], h(vecRSA)) || !bytes.Equal(id.Ed25519[:], h(vecEd)) {
		t.Fatalf("identity = %x / %x", id.RSA, id.Ed25519)
	}
}

func TestVerifyResponderRejects(t *testing.T) {
	// Expired.
	if _, err := verifyVec(t, vecCerts(), vecTime.AddDate(2, 0, 0)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	// Missing each required cert.
	for _, ty := range []Type{TypeIDRSA, TypeIDSigning, TypeSigningLink, TypeRSAEdCross} {
		cs := vecCerts()
		delete(cs, ty)
		if _, err := verifyVec(t, cs, vecTime); err == nil {
			t.Fatalf("accepted without type %d", ty)
		}
	}
	// A flipped bit in any certificate breaks the chain.
	for _, ty := range []Type{TypeIDRSA, TypeIDSigning, TypeSigningLink, TypeRSAEdCross} {
		for _, off := range []int{8, 45} {
			cs := vecCerts()
			cs[ty][off] ^= 1
			if _, err := verifyVec(t, cs, vecTime); err == nil {
				t.Fatalf("accepted with type %d byte %d flipped", ty, off)
			}
		}
	}
	// Wrong TLS certificate.
	if _, err := VerifyResponder(vecCerts(), []byte("another cert"), vecTime); err == nil {
		t.Fatal("accepted a TLS cert the relay did not certify")
	}
}

func TestCertsCellRoundTrip(t *testing.T) {
	cs := vecCerts()
	got, err := ParseCertsCell(append(cs.Encode(), 0xde, 0xad)) // trailing bytes ignored
	if err != nil {
		t.Fatal(err)
	}
	for ty, c := range cs {
		if !bytes.Equal(got[ty], c) {
			t.Fatalf("type %d differs", ty)
		}
	}
	dup := []byte{2, 4, 0, 1, 0xaa, 4, 0, 1, 0xbb}
	if _, err := ParseCertsCell(dup); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := ParseCertsCell([]byte{1, 4, 0, 9, 1}); err == nil {
		t.Fatal("accepted truncated cert")
	}
}

func TestGeneratedChain(t *testing.T) {
	now := time.Now()
	r, err := NewRelayKeys(rand.Reader, now)
	if err != nil {
		t.Fatal(err)
	}
	tlsDER := []byte("pretend TLS certificate")
	cs, err := r.ResponderCerts(tlsDER, now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	id, err := VerifyResponder(cs, tlsDER, now)
	if err != nil {
		t.Fatal(err)
	}
	if id.RSA != RSAIdentity(&r.RSA.PublicKey) || !bytes.Equal(id.Ed25519[:], r.Identity.Public().(ed25519.PublicKey)) {
		t.Fatal("identity mismatch")
	}
}

func TestEd25519UnknownCriticalExtension(t *testing.T) {
	_, signer, _ := ed25519.GenerateKey(rand.Reader)
	b := NewEd25519(Ed25519Params{Type: TypeIDSigning, KeyType: KeyEd25519, Expires: time.Now().Add(time.Hour)}, signer)
	// Rebuild with one unknown AFFECTS_VALIDATION extension.
	body := append([]byte(nil), b[:39]...)
	body = append(body, 1, 0, 1, 0x77, flagAffects, 0x00)
	body = append(body, ed25519.Sign(signer, body)...)
	if _, err := ParseEd25519(body); !errors.Is(err, ErrUnknownExt) {
		t.Fatalf("got %v", err)
	}
}

func TestCrossCertRoundTrip(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var ed [32]byte
	ed[0] = 7
	b, err := NewCrossCert(ed, time.Now().Add(time.Hour), k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCrossCert(b)
	if err != nil || c.Verify(&k.PublicKey, time.Now()) != nil || c.EdIdentity != ed {
		t.Fatalf("cross cert: %v", err)
	}
}

func FuzzParseCertsCell(f *testing.F) {
	f.Add(vecCerts().Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		cs, err := ParseCertsCell(b)
		if err != nil {
			return
		}
		for _, c := range cs {
			_, _ = ParseEd25519(c)
			_, _ = ParseCrossCert(c)
		}
	})
}
