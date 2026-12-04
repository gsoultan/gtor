// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package cert

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"time"
)

// RSAIdentity is the SHA-1 digest of a DER-encoded PKCS#1 RSA public key:
// a relay's legacy identity fingerprint (tor-spec §0.3).
func RSAIdentity(pub *rsa.PublicKey) [20]byte {
	return sha1.Sum(x509.MarshalPKCS1PublicKey(pub))
}

// VerifyRSAIdentityCert checks a CERTS type 2 certificate: X.509 with
// validity dates, a 1024-bit RSA key, correctly self-signed and valid at
// now. It returns the identity key.
func VerifyRSAIdentityCert(der []byte, now time.Time) (*rsa.PublicKey, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: rsa identity: %v", ErrMalformed, err)
	}
	pub, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != 1024 {
		return nil, fmt.Errorf("%w: identity key is not RSA-1024", ErrMalformed)
	}
	// Self-signature check against the certificate's own key. x509's
	// CheckSignatureFrom would demand CA basic constraints, which Tor's
	// identity certificates do not carry.
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		return nil, fmt.Errorf("%w: rsa identity: %v", ErrSignature, err)
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return nil, fmt.Errorf("%w: rsa identity certificate", ErrExpired)
	}
	return pub, nil
}

const crossCertPrefix = "Tor TLS RSA/Ed25519 cross-certificate"

// CrossCert is a parsed RSA->Ed25519 cross-certificate (cert-spec §2.3).
type CrossCert struct {
	EdIdentity [32]byte
	Expires    time.Time
	Signature  []byte
	raw        []byte
}

// ParseCrossCert parses a CERTS type 7 certificate.
func ParseCrossCert(b []byte) (*CrossCert, error) {
	if len(b) < 32+4+1 {
		return nil, ErrMalformed
	}
	n := int(b[36])
	if len(b) != 37+n {
		return nil, ErrMalformed
	}
	c := &CrossCert{
		Expires:   time.Unix(int64(binary.BigEndian.Uint32(b[32:36]))*3600, 0).UTC(),
		Signature: append([]byte(nil), b[37:]...),
		raw:       append([]byte(nil), b...),
	}
	copy(c.EdIdentity[:], b[:32])
	return c, nil
}

func crossDigest(body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(crossCertPrefix))
	h.Write(body)
	return h.Sum(nil)
}

// Verify checks the cross-certificate against the RSA identity key. Tor
// signs the bare digest with PKCS#1 v1.5 padding and no DigestInfo.
func (c *CrossCert) Verify(pub *rsa.PublicKey, now time.Time) error {
	if err := rsa.VerifyPKCS1v15(pub, crypto.Hash(0), crossDigest(c.raw[:36]), c.Signature); err != nil {
		return ErrSignature
	}
	if !now.Before(c.Expires) {
		return ErrExpired
	}
	return nil
}

// NewCrossCert signs an RSA->Ed25519 cross-certificate.
func NewCrossCert(ed [32]byte, expires time.Time, priv *rsa.PrivateKey) ([]byte, error) {
	b := make([]byte, 36, 37+128)
	copy(b, ed[:])
	binary.BigEndian.PutUint32(b[32:], uint32((expires.Unix()+3599)/3600))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.Hash(0), crossDigest(b))
	if err != nil {
		return nil, err
	}
	b = append(b, byte(len(sig)))
	return append(b, sig...), nil
}
