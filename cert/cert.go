// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package cert implements Tor's certificate formats: the Ed25519
// certificates of cert-spec §2.1, the RSA->Ed25519 cross-certificate of
// cert-spec §2.3, the X.509 RSA identity certificate of tor-spec §4.2, and
// the CERTS cell that carries them.
package cert

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Type is a certificate type (CERTS cell CertType / cert-spec A.1).
type Type uint8

const (
	TypeLinkRSA       Type = 1  // X.509 link cert signed by RSA identity
	TypeIDRSA         Type = 2  // self-signed X.509 RSA1024 identity
	TypeAuthRSA       Type = 3  // X.509 AUTHENTICATE link cert
	TypeIDSigning     Type = 4  // Ed25519 identity -> signing key
	TypeSigningLink   Type = 5  // signing key -> SHA256(TLS cert)
	TypeSigningAuth   Type = 6  // signing key -> AUTHENTICATE key
	TypeRSAEdCross    Type = 7  // RSA identity -> Ed25519 identity
	TypeHSDescSigning Type = 8  // onion service blinded key -> descriptor signing key
	TypeHSIntroAuth   Type = 9  // intro point auth key, cross-certifying desc signing key
	TypeNtorCross     Type = 10 // ntor onion key cross-certifying the identity
	TypeHSIntroEnc    Type = 11 // intro point encryption key
)

// KeyType is a CERT_KEY_TYPE value (cert-spec A.4).
type KeyType uint8

const (
	KeyEd25519      KeyType = 1
	KeySHA256RSA    KeyType = 2
	KeySHA256X509   KeyType = 3
	extSignedWithEd         = 4
	flagAffects             = 1
	edVersion               = 1
	minEdCertLen            = 1 + 1 + 4 + 1 + 32 + 1 + ed25519.SignatureSize
)

// Extension is one cert-spec §2.1 extension.
type Extension struct {
	Type  uint8
	Flags uint8
	Data  []byte
}

// Ed25519Cert is a parsed cert-spec §2.1 certificate. It is not trusted
// until Verify succeeds.
type Ed25519Cert struct {
	Type         Type
	Expires      time.Time // EXPIRATION_DATE, an hour boundary
	KeyType      KeyType
	CertifiedKey [32]byte
	Extensions   []Extension
	// SignedWith is the key from the signed-with-ed25519-key extension, if
	// present.
	SignedWith *[32]byte
	Signature  [ed25519.SignatureSize]byte
	raw        []byte
}

// Errors returned by parsing and verification.
var (
	ErrMalformed  = errors.New("cert: malformed certificate")
	ErrSignature  = errors.New("cert: bad signature")
	ErrExpired    = errors.New("cert: expired")
	ErrUnknownExt = errors.New("cert: unknown extension affects validation")
)

// ParseEd25519 parses a cert-spec §2.1 certificate. Extensions with the
// AFFECTS_VALIDATION flag that gtor does not understand make the
// certificate invalid, as the spec requires.
func ParseEd25519(b []byte) (*Ed25519Cert, error) {
	if len(b) < minEdCertLen || b[0] != edVersion {
		return nil, ErrMalformed
	}
	c := &Ed25519Cert{
		Type:    Type(b[1]),
		Expires: time.Unix(int64(binary.BigEndian.Uint32(b[2:6]))*3600, 0).UTC(),
		KeyType: KeyType(b[6]),
		raw:     append([]byte(nil), b...),
	}
	copy(c.CertifiedKey[:], b[7:39])
	n := int(b[39])
	p := b[40 : len(b)-ed25519.SignatureSize]
	for i := 0; i < n; i++ {
		if len(p) < 4 {
			return nil, ErrMalformed
		}
		l := int(binary.BigEndian.Uint16(p))
		if len(p) < 4+l {
			return nil, ErrMalformed
		}
		e := Extension{Type: p[2], Flags: p[3], Data: append([]byte(nil), p[4:4+l]...)}
		switch {
		case e.Type == extSignedWithEd:
			if l != 32 || c.SignedWith != nil {
				return nil, ErrMalformed
			}
			var k [32]byte
			copy(k[:], e.Data)
			c.SignedWith = &k
		case e.Flags&flagAffects != 0:
			return nil, ErrUnknownExt
		}
		c.Extensions = append(c.Extensions, e)
		p = p[4+l:]
	}
	if len(p) != 0 { // the signature must follow the last extension exactly
		return nil, ErrMalformed
	}
	copy(c.Signature[:], b[len(b)-ed25519.SignatureSize:])
	return c, nil
}

// Raw returns the encoded certificate.
func (c *Ed25519Cert) Raw() []byte { return c.raw }

// Verify checks the signature with signer and that the certificate has not
// expired at now. If the certificate carries a signed-with-ed25519-key
// extension, it must name signer.
func (c *Ed25519Cert) Verify(signer [32]byte, now time.Time) error {
	if c.SignedWith != nil && *c.SignedWith != signer {
		return fmt.Errorf("%w: signed-with key does not match", ErrSignature)
	}
	if !ed25519.Verify(signer[:], c.raw[:len(c.raw)-ed25519.SignatureSize], c.Signature[:]) {
		return ErrSignature
	}
	if !now.Before(c.Expires) {
		return ErrExpired
	}
	return nil
}

// Ed25519Params describes a certificate to create.
type Ed25519Params struct {
	Type         Type
	KeyType      KeyType
	CertifiedKey [32]byte
	Expires      time.Time
	// IncludeSigner adds the signed-with-ed25519-key extension.
	IncludeSigner bool
}

// NewEd25519 creates and signs a cert-spec §2.1 certificate. Relays and
// onion services issue these; gtor needs it for its test network and for
// onion-service client authorization later.
func NewEd25519(p Ed25519Params, signer ed25519.PrivateKey) []byte {
	hours := (p.Expires.Unix() + 3599) / 3600
	b := []byte{edVersion, byte(p.Type), 0, 0, 0, 0, byte(p.KeyType)}
	binary.BigEndian.PutUint32(b[2:6], uint32(hours))
	b = append(b, p.CertifiedKey[:]...)
	if p.IncludeSigner {
		b = append(b, 1, 0, 32, extSignedWithEd, 0)
		b = append(b, signer.Public().(ed25519.PublicKey)...)
	} else {
		b = append(b, 0)
	}
	return append(b, ed25519.Sign(signer, b)...)
}
