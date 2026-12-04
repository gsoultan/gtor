// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package ntor implements the ntor circuit handshake (tor-spec §5.1.4) and
// the KDF-RFC5869 key expansion (tor-spec §5.2.2), for both the client and
// the server role (the server side exists so tests can run both ends).
package ntor

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	protoID            = "ntor-curve25519-sha256-1"
	tMac               = protoID + ":mac"
	tKey               = protoID + ":key_extract"
	tVerify            = protoID + ":verify"
	mExpand            = protoID + ":key_expand"
	IDLen              = 20                      // ID_LENGTH
	KeyLen             = 32                      // G_LENGTH / H_LENGTH
	ClientHandshakeLen = IDLen + KeyLen + KeyLen // 84
	ServerHandshakeLen = KeyLen + KeyLen         // 64
)

// Relay-crypto key sizes (tor-spec §0.2): HASH_LEN 20, KEY_LEN 16.
const (
	HashLen      = 20
	CipherKeyLen = 16
)

// Keys are the per-hop circuit keys derived from KEY_SEED (tor-spec §5.2.2):
// Df | Db | Kf | Kb | KH (the last is the hs nonce in the onion protocol).
type Keys struct {
	Df, Db [HashLen]byte
	Kf, Kb [CipherKeyLen]byte
	KH     [HashLen]byte
}

// ErrAuth means the server's AUTH value did not verify.
var ErrAuth = errors.New("ntor: server authentication failed")

// ErrBadPoint means a Diffie-Hellman output was all-zero (point at infinity).
var ErrBadPoint = errors.New("ntor: degenerate curve25519 output")

// ClientState is the client half of an in-progress handshake.
type ClientState struct {
	id [IDLen]byte
	b  [KeyLen]byte
	x  [KeyLen]byte
	X  [KeyLen]byte
}

// NewClient starts a handshake with the relay whose RSA identity digest is id
// and whose ntor onion key is B. It returns the state and the 84-byte
// client handshake (NODEID | KEYID(B) | X) to put in CREATE2/EXTEND2.
func NewClient(rnd io.Reader, id [IDLen]byte, B [KeyLen]byte) (*ClientState, []byte, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	s := &ClientState{id: id, b: B}
	if _, err := io.ReadFull(rnd, s.x[:]); err != nil {
		return nil, nil, err
	}
	X, err := curve25519.X25519(s.x[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	copy(s.X[:], X)
	msg := make([]byte, 0, ClientHandshakeLen)
	msg = append(msg, id[:]...)
	msg = append(msg, B[:]...)
	msg = append(msg, s.X[:]...)
	return s, msg, nil
}

// Finish processes the 64-byte server reply (Y | AUTH), verifies AUTH and
// returns the expanded circuit keys.
func (s *ClientState) Finish(reply []byte) (*Keys, error) {
	if len(reply) < ServerHandshakeLen {
		return nil, errors.New("ntor: short server handshake")
	}
	var Y [KeyLen]byte
	copy(Y[:], reply[:KeyLen])
	auth := reply[KeyLen:ServerHandshakeLen]

	xy, err := curve25519.X25519(s.x[:], Y[:])
	if err != nil {
		return nil, ErrBadPoint
	}
	xb, err := curve25519.X25519(s.x[:], s.b[:])
	if err != nil {
		return nil, ErrBadPoint
	}
	secret := secretInput(xy, xb, s.id[:], s.b[:], s.X[:], Y[:])
	keys, want := derive(secret, s.id[:], s.b[:], s.X[:], Y[:])
	wipe(secret)
	wipe(s.x[:])
	if subtle.ConstantTimeCompare(want, auth) != 1 {
		return nil, ErrAuth
	}
	return keys, nil
}

// Server runs the server side: given the relay's identity, its ntor key pair
// (b, B) and the client's 84-byte handshake, it returns the 64-byte reply and
// the circuit keys. Used by tests and the in-process fake network.
func Server(rnd io.Reader, id [IDLen]byte, b, B [KeyLen]byte, client []byte) ([]byte, *Keys, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	if len(client) < ClientHandshakeLen {
		return nil, nil, errors.New("ntor: short client handshake")
	}
	if subtle.ConstantTimeCompare(client[:IDLen], id[:]) != 1 || subtle.ConstantTimeCompare(client[IDLen:IDLen+KeyLen], B[:]) != 1 {
		return nil, nil, errors.New("ntor: handshake not for this relay")
	}
	X := client[IDLen+KeyLen : ClientHandshakeLen]
	var y [KeyLen]byte
	if _, err := io.ReadFull(rnd, y[:]); err != nil {
		return nil, nil, err
	}
	Y, err := curve25519.X25519(y[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	xy, err := curve25519.X25519(y[:], X)
	if err != nil {
		return nil, nil, ErrBadPoint
	}
	xb, err := curve25519.X25519(b[:], X)
	if err != nil {
		return nil, nil, ErrBadPoint
	}
	secret := secretInput(xy, xb, id[:], B[:], X, Y)
	keys, auth := derive(secret, id[:], B[:], X, Y)
	wipe(secret)
	wipe(y[:])
	return append(append([]byte{}, Y...), auth...), keys, nil
}

func secretInput(xy, xb, id, B, X, Y []byte) []byte {
	s := make([]byte, 0, 32*5+IDLen+len(protoID))
	s = append(s, xy...)
	s = append(s, xb...)
	s = append(s, id...)
	s = append(s, B...)
	s = append(s, X...)
	s = append(s, Y...)
	return append(s, protoID...)
}

func derive(secret, id, B, X, Y []byte) (*Keys, []byte) {
	keySeed := mac(secret, tKey)
	verify := mac(secret, tVerify)
	ai := make([]byte, 0, 32+IDLen+32*3+len(protoID)+6)
	ai = append(ai, verify...)
	ai = append(ai, id...)
	ai = append(ai, B...)
	ai = append(ai, Y...)
	ai = append(ai, X...)
	ai = append(ai, protoID...)
	ai = append(ai, "Server"...)
	auth := mac(ai, tMac)
	keys := ExpandKeys(keySeed)
	wipe(keySeed)
	return keys, auth
}

// mac is H(x, t) = HMAC-SHA256 with message x and key t.
func mac(msg []byte, key string) []byte {
	h := hmac.New(sha256.New, []byte(key))
	h.Write(msg)
	return h.Sum(nil)
}

// KDF expands KEY_SEED into n bytes with KDF-RFC5869 (HKDF-SHA256 expand,
// PRK = KEY_SEED, info = m_expand).
func KDF(keySeed []byte, n int) []byte {
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, keySeed, []byte(mExpand)), out); err != nil {
		panic(err) // only if n > 255*32
	}
	return out
}

// KDFFromSecret is the full KDF-RFC5869 of tor-spec §5.2.2: HKDF with
// salt = t_key and IKM = secret input. It is what proposal 216's test vectors
// exercise.
func KDFFromSecret(secret []byte, n int) []byte {
	return KDF(mac(secret, tKey), n)
}

// ExpandKeys splits the KDF output into Df, Db, Kf, Kb, KH.
func ExpandKeys(keySeed []byte) *Keys {
	k := KDF(keySeed, 2*HashLen+2*CipherKeyLen+HashLen)
	var out Keys
	o := 0
	o += copy(out.Df[:], k[o:])
	o += copy(out.Db[:], k[o:])
	o += copy(out.Kf[:], k[o:])
	o += copy(out.Kb[:], k[o:])
	copy(out.KH[:], k[o:])
	wipe(k)
	return &out
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
