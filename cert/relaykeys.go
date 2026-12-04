// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package cert

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"time"
)

// RelayKeys is the long-term key set of a relay. gtor is a client; this
// exists so tests can run an in-process relay that authenticates exactly as
// a real one does.
type RelayKeys struct {
	RSA      *rsa.PrivateKey    // RSA1024 identity
	Identity ed25519.PrivateKey // Ed25519 master identity
	Signing  ed25519.PrivateKey // medium-term signing key
	created  time.Time
}

// NewRelayKeys generates a relay key set.
func NewRelayKeys(rnd io.Reader, now time.Time) (*RelayKeys, error) {
	k, err := rsa.GenerateKey(rnd, 1024)
	if err != nil {
		return nil, err
	}
	_, id, err := ed25519.GenerateKey(rnd)
	if err != nil {
		return nil, err
	}
	_, sk, err := ed25519.GenerateKey(rnd)
	if err != nil {
		return nil, err
	}
	return &RelayKeys{RSA: k, Identity: id, Signing: sk, created: now}, nil
}

// ID returns the relay identity.
func (r *RelayKeys) ID() RelayIdentity {
	var id RelayIdentity
	id.RSA = RSAIdentity(&r.RSA.PublicKey)
	copy(id.Ed25519[:], r.Identity.Public().(ed25519.PublicKey))
	return id
}

// ResponderCerts builds the CERTS cell a responder sends: types 2, 4, 5, 7.
func (r *RelayKeys) ResponderCerts(tlsDER []byte, expires time.Time) (Certs, error) {
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(r.created.UnixNano()),
		Subject:            pkix.Name{CommonName: "www.gtortest.net"},
		NotBefore:          r.created.Add(-24 * time.Hour),
		NotAfter:           expires,
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	idDER, err := x509.CreateCertificate(nil, tmpl, tmpl, &r.RSA.PublicKey, r.RSA)
	if err != nil {
		return nil, fmt.Errorf("cert: rsa identity: %w", err)
	}
	var signPub, idPub, digest [32]byte
	copy(signPub[:], r.Signing.Public().(ed25519.PublicKey))
	copy(idPub[:], r.Identity.Public().(ed25519.PublicKey))
	digest = sha256.Sum256(tlsDER)
	cross, err := NewCrossCert(idPub, expires, r.RSA)
	if err != nil {
		return nil, err
	}
	return Certs{
		TypeIDRSA:       idDER,
		TypeIDSigning:   NewEd25519(Ed25519Params{Type: TypeIDSigning, KeyType: KeyEd25519, CertifiedKey: signPub, Expires: expires, IncludeSigner: true}, r.Identity),
		TypeSigningLink: NewEd25519(Ed25519Params{Type: TypeSigningLink, KeyType: KeySHA256X509, CertifiedKey: digest, Expires: expires}, r.Signing),
		TypeRSAEdCross:  cross,
	}, nil
}
