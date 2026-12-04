// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package onion implements v3 onion-service naming and the per-period key
// schedule a client needs to find a service: address encoding (rend-spec-v3
// §6), time periods (§2.2.1), Ed25519 key blinding (Appendix A.2),
// credentials and subcredentials (§2.1) and HSDir ring indices (§2.2.3).
package onion

import (
	"crypto/ed25519"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/sha3"
)

const (
	version       = 3
	checksumConst = ".onion checksum"
	// DefaultPeriodLength is hsdir-interval's default, in minutes.
	DefaultPeriodLength = 1440
	// rotationOffset is 12 voting periods of 60 minutes (§2.2.1).
	rotationOffset = 12 * 60
	blindString    = "Derive temporary signing key\x00"
	basepointStr   = "(15112221349535400772501151409588531511454012693041857206046113283949847762202, 46316835694926478169428394003475163141307993866256225615783033603165251855960)"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// ErrBadAddress is returned for a malformed or mistyped onion address.
var ErrBadAddress = errors.New("onion: not a valid v3 onion address")

// Address is a v3 onion service identity (its Ed25519 master public key).
type Address struct {
	PublicKey [32]byte
}

func checksum(pub []byte) []byte {
	h := sha3.New256()
	h.Write([]byte(checksumConst))
	h.Write(pub)
	h.Write([]byte{version})
	return h.Sum(nil)[:2]
}

// Parse decodes "xxx.onion" (case-insensitive, optional subdomain labels and
// trailing dot are accepted) and verifies version and checksum.
func Parse(s string) (Address, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	s = strings.TrimSuffix(s, ".onion")
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		s = s[i+1:] // drop subdomains: foo.<id>.onion
	}
	if len(s) != 56 {
		return Address{}, ErrBadAddress
	}
	raw, err := b32.DecodeString(strings.ToUpper(s))
	if err != nil || len(raw) != 35 || raw[34] != version {
		return Address{}, ErrBadAddress
	}
	if subtle.ConstantTimeCompare(raw[32:34], checksum(raw[:32])) != 1 {
		return Address{}, ErrBadAddress
	}
	var a Address
	copy(a.PublicKey[:], raw[:32])
	if _, err := new(edwards25519.Point).SetBytes(a.PublicKey[:]); err != nil {
		return Address{}, ErrBadAddress
	}
	return a, nil
}

// String encodes the address as "<56 chars>.onion".
func (a Address) String() string {
	raw := make([]byte, 0, 35)
	raw = append(raw, a.PublicKey[:]...)
	raw = append(raw, checksum(a.PublicKey[:])...)
	raw = append(raw, version)
	return strings.ToLower(b32.EncodeToString(raw)) + ".onion"
}

// TimePeriod returns the period number for t and a period length in minutes.
func TimePeriod(t time.Time, lengthMin int64) int64 {
	if lengthMin <= 0 {
		lengthMin = DefaultPeriodLength
	}
	minutes := t.Unix()/60 - rotationOffset
	return minutes / lengthMin
}

func int8b(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

// blindFactor computes the clamped h of Appendix A.2.
func blindFactor(pub []byte, period, length int64) []byte {
	h := sha3.New256()
	h.Write([]byte(blindString))
	h.Write(pub)
	h.Write([]byte(basepointStr))
	h.Write([]byte("key-blind"))
	h.Write(int8b(uint64(period)))
	h.Write(int8b(uint64(length)))
	f := h.Sum(nil)
	f[0] &= 248
	f[31] &= 63
	f[31] |= 64
	return f
}

// BlindedPublicKey returns A' = h·A for the given period (Appendix A.2).
func (a Address) BlindedPublicKey(period, length int64) ([32]byte, error) {
	var out [32]byte
	A, err := new(edwards25519.Point).SetBytes(a.PublicKey[:])
	if err != nil {
		return out, ErrBadAddress
	}
	h, err := new(edwards25519.Scalar).SetBytesWithClamping(blindFactor(a.PublicKey[:], period, length))
	if err != nil {
		return out, err
	}
	copy(out[:], new(edwards25519.Point).ScalarMult(h, A).Bytes())
	return out, nil
}

// BlindPrivateKey derives the period's blinded secret scalar a' = h·a mod l
// from an Ed25519 private key. A client never needs this; it exists so tests
// (and a future service implementation) can check A' = a'·B.
func BlindPrivateKey(priv ed25519.PrivateKey, period, length int64) ([32]byte, error) {
	var out [32]byte
	digest := sha512.Sum512(priv.Seed())
	a, err := new(edwards25519.Scalar).SetBytesWithClamping(digest[:32])
	if err != nil {
		return out, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	h, err := new(edwards25519.Scalar).SetBytesWithClamping(blindFactor(pub, period, length))
	if err != nil {
		return out, err
	}
	copy(out[:], new(edwards25519.Scalar).Multiply(h, a).Bytes())
	return out, nil
}

// Credential is N_hs_cred = H("credential" | public-identity-key).
func (a Address) Credential() [32]byte {
	return sha3.Sum256(append([]byte("credential"), a.PublicKey[:]...))
}

// Subcredential is N_hs_subcred = H("subcredential" | N_hs_cred | blinded-key).
func (a Address) Subcredential(blinded [32]byte) [32]byte {
	cred := a.Credential()
	in := append([]byte("subcredential"), cred[:]...)
	return sha3.Sum256(append(in, blinded[:]...))
}

// ServiceIndex is hs_service_index(replica) (§2.2.3).
func ServiceIndex(blinded [32]byte, replica int, period, length int64) [32]byte {
	in := append([]byte("store-at-idx"), blinded[:]...)
	in = append(in, int8b(uint64(replica))...)
	in = append(in, int8b(uint64(length))...)
	in = append(in, int8b(uint64(period))...)
	return sha3.Sum256(in)
}

// RelayIndex is hs_relay_index(node) (§2.2.3) for a relay's Ed25519 identity.
func RelayIndex(ed25519ID [32]byte, srv [32]byte, period, length int64) [32]byte {
	in := append([]byte("node-idx"), ed25519ID[:]...)
	in = append(in, srv[:]...)
	in = append(in, int8b(uint64(period))...)
	in = append(in, int8b(uint64(length))...)
	return sha3.Sum256(in)
}
