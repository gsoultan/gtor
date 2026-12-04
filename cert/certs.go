// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package cert

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Certs is the content of a CERTS cell (tor-spec §4.2), keyed by type.
type Certs map[Type][]byte

// ErrDuplicate is returned when a CERTS cell has two certs of one type.
var ErrDuplicate = errors.New("cert: duplicate certificate type in CERTS cell")

// ParseCertsCell parses a CERTS cell payload. Extra trailing bytes are
// ignored, as tor-spec §4.2 requires.
func ParseCertsCell(p []byte) (Certs, error) {
	if len(p) < 1 {
		return nil, ErrMalformed
	}
	n := int(p[0])
	p = p[1:]
	out := make(Certs, n)
	for i := 0; i < n; i++ {
		if len(p) < 3 {
			return nil, ErrMalformed
		}
		t, l := Type(p[0]), int(binary.BigEndian.Uint16(p[1:3]))
		if len(p) < 3+l {
			return nil, ErrMalformed
		}
		if _, dup := out[t]; dup {
			return nil, ErrDuplicate
		}
		out[t] = append([]byte(nil), p[3:3+l]...)
		p = p[3+l:]
	}
	return out, nil
}

// Encode serializes the certificates as a CERTS cell payload, in ascending
// type order (the order C tor uses).
func (cs Certs) Encode() []byte {
	b := []byte{0}
	for t := Type(0); t < 255; t++ {
		c, ok := cs[t]
		if !ok {
			continue
		}
		b[0]++
		b = append(b, byte(t), byte(len(c)>>8), byte(len(c)))
		b = append(b, c...)
	}
	return b
}

// tlsDigest is a variable so tests can use published vectors that give only
// the digest of the TLS certificate.
var tlsDigest = sha256.Sum256

// RelayIdentity is a relay's authenticated identity.
type RelayIdentity struct {
	RSA     [20]byte
	Ed25519 [32]byte
}

// VerifyResponder authenticates the responder of a link handshake as having
// an Ed25519+RSA identity (tor-spec §4.2, first list). tlsCert is the DER
// certificate that authenticated the TLS connection. Every relay on the
// network since 0.3.x presents Ed25519 certificates, so the RSA-only path is
// deliberately not accepted.
func VerifyResponder(cs Certs, tlsCert []byte, now time.Time) (*RelayIdentity, error) {
	for _, t := range []Type{TypeIDRSA, TypeIDSigning, TypeSigningLink, TypeRSAEdCross} {
		if _, ok := cs[t]; !ok {
			return nil, fmt.Errorf("cert: CERTS cell lacks a type %d certificate", t)
		}
	}
	rsaPub, err := VerifyRSAIdentityCert(cs[TypeIDRSA], now)
	if err != nil {
		return nil, err
	}
	idSign, err := ParseEd25519(cs[TypeIDSigning])
	if err != nil {
		return nil, err
	}
	if idSign.Type != TypeIDSigning || idSign.SignedWith == nil {
		return nil, fmt.Errorf("%w: identity->signing cert", ErrMalformed)
	}
	edID := *idSign.SignedWith
	if err := idSign.Verify(edID, now); err != nil {
		return nil, fmt.Errorf("identity->signing: %w", err)
	}
	link, err := ParseEd25519(cs[TypeSigningLink])
	if err != nil {
		return nil, err
	}
	if link.Type != TypeSigningLink {
		return nil, fmt.Errorf("%w: signing->link cert", ErrMalformed)
	}
	if err := link.Verify(idSign.CertifiedKey, now); err != nil {
		return nil, fmt.Errorf("signing->link: %w", err)
	}
	sum := tlsDigest(tlsCert)
	if subtle.ConstantTimeCompare(sum[:], link.CertifiedKey[:]) != 1 {
		return nil, errors.New("cert: TLS certificate is not the one certified by the relay")
	}
	cross, err := ParseCrossCert(cs[TypeRSAEdCross])
	if err != nil {
		return nil, err
	}
	if cross.EdIdentity != edID {
		return nil, errors.New("cert: cross-certificate names a different Ed25519 identity")
	}
	if err := cross.Verify(rsaPub, now); err != nil {
		return nil, fmt.Errorf("rsa->ed25519 cross-cert: %w", err)
	}
	return &RelayIdentity{RSA: RSAIdentity(rsaPub), Ed25519: edID}, nil
}
