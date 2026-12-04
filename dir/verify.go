// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dir

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// ErrNotEnoughSignatures is wrapped by Verify when too few trusted
// authorities signed.
type ErrNotEnoughSignatures struct{ Good, Need int }

func (e *ErrNotEnoughSignatures) Error() string {
	return fmt.Sprintf("dir: consensus has %d good authority signatures, needs %d", e.Good, e.Need)
}

// Verify checks that more than half of the trusted authorities signed the
// consensus with a signing key certified by a valid certificate
// (dir-spec §3.4.1 and §3.10). trusted lists the authorities' v3 identity
// fingerprints. Signatures by unknown authorities, with unknown algorithms
// or without a matching certificate are ignored, never fatal.
func (c *Consensus) Verify(trusted [][20]byte, certs []*AuthCert, now time.Time) error {
	need := len(trusted)/2 + 1
	good := map[[20]byte]bool{}
	isTrusted := map[[20]byte]bool{}
	for _, t := range trusted {
		isTrusted[t] = true
	}
	digests := map[string][]byte{}
	for _, s := range c.Signatures {
		alg := s.Algorithm
		if alg == "" {
			alg = "sha1"
		}
		d, ok := digests[alg]
		if !ok {
			switch alg {
			case "sha1":
				x := sha1.Sum(c.SignedPortion)
				d = x[:]
			case "sha256":
				x := sha256.Sum256(c.SignedPortion)
				d = x[:]
			default:
				continue
			}
			digests[alg] = d
		}
		id, ok1 := hex20(s.Identity)
		skd, ok2 := hex20(s.SigningKeyDig)
		if !ok1 || !ok2 || !isTrusted[id] || good[id] {
			continue
		}
		for _, ac := range certs {
			if ac.Fingerprint != id || ac.SigningKeyDigest != skd || !ac.Valid(now) {
				continue
			}
			if rsa.VerifyPKCS1v15(ac.SigningKey, crypto.Hash(0), d, s.Signature) == nil {
				good[id] = true
				break
			}
		}
	}
	if len(good) < need {
		return &ErrNotEnoughSignatures{Good: len(good), Need: need}
	}
	return nil
}

// MissingCerts returns the trusted authorities that signed the consensus
// but whose certificate (for the signing key they used) is not in certs, so
// a client can fetch exactly those from /tor/keys/fp-sk/.
func (c *Consensus) MissingCerts(trusted [][20]byte, certs []*AuthCert, now time.Time) []CertKey {
	isTrusted := map[[20]byte]bool{}
	for _, t := range trusted {
		isTrusted[t] = true
	}
	var out []CertKey
	for _, s := range c.Signatures {
		id, ok1 := hex20(s.Identity)
		skd, ok2 := hex20(s.SigningKeyDig)
		if !ok1 || !ok2 || !isTrusted[id] {
			continue
		}
		have := false
		for _, ac := range certs {
			if ac.Fingerprint == id && ac.SigningKeyDigest == skd && ac.Valid(now) {
				have = true
				break
			}
		}
		if !have {
			out = append(out, CertKey{Identity: id, SigningKey: skd})
		}
	}
	return out
}

// CertKey names an authority certificate by identity and signing key.
type CertKey struct{ Identity, SigningKey [20]byte }

// Path returns the fp-sk resource name, "<id>-<sk>".
func (k CertKey) Path() string {
	return strings.ToUpper(hex.EncodeToString(k.Identity[:]) + "-" + hex.EncodeToString(k.SigningKey[:]))
}

func hex20(s string) ([20]byte, bool) {
	var out [20]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 20 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}
