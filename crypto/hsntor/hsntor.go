// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package hsntor implements the onion-service variant of ntor,
// NTOR-WITH-EXTRA-DATA (rend-spec-v3 §3.3.2), used by INTRODUCE1/2 and
// RENDEZVOUS1/2, plus the rendezvous key expansion (rend-spec-v3 §4.2.1).
//
// Primitives per rend-spec-v3 §0.3: H = SHA3-256, KDF = SHAKE-256,
// MAC(k, m) = SHA3-256(htonll(len(k)) | k | m), STREAM = AES-256-CTR.
package hsntor

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/sha3"
)

const (
	protoID    = "tor-hs-ntor-curve25519-sha3-256-1"
	tHsenc     = protoID + ":hs_key_extract"
	tHsverify  = protoID + ":hs_verify"
	tHsmac     = protoID + ":hs_mac"
	mHsexpand  = protoID + ":hs_key_expand"
	KeyLen     = 32 // curve25519 / ed25519 key length
	SKeyLen    = 32 // S_KEY_LEN (AES-256)
	MACLen     = 32 // MAC_LEN (SHA3-256)
	HashLen    = 32 // HASH_LEN (SHA3-256)
	SubcredLen = 32
)

// MAC is rend-spec-v3's MAC(key, msg) = SHA3-256(htonll(len(key)) | key | msg).
func MAC(key, msg []byte) []byte {
	h := sha3.New256()
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(key)))
	h.Write(l[:])
	h.Write(key)
	h.Write(msg)
	return h.Sum(nil)
}

func kdf(input []byte, n int) []byte {
	out := make([]byte, n)
	sh := sha3.NewShake256()
	sh.Write(input)
	sh.Read(out)
	return out
}

// IntroKeys are the keys protecting the encrypted part of INTRODUCE1.
type IntroKeys struct {
	Enc [SKeyLen]byte
	Mac [MACLen]byte
}

func introKeys(dh, authKey, X, B, subcred []byte) IntroKeys {
	in := make([]byte, 0, 4*KeyLen+len(protoID)+len(tHsenc)+len(mHsexpand)+SubcredLen)
	in = append(in, dh...)
	in = append(in, authKey...)
	in = append(in, X...)
	in = append(in, B...)
	in = append(in, protoID...)
	in = append(in, tHsenc...)
	in = append(in, mHsexpand...)
	in = append(in, subcred...)
	k := kdf(in, SKeyLen+MACLen)
	var out IntroKeys
	copy(out.Enc[:], k)
	copy(out.Mac[:], k[SKeyLen:])
	return out
}

// Client is the client side of one introduction.
type Client struct {
	x, X       [KeyLen]byte
	authKey, B [KeyLen]byte
	subcred    [SubcredLen]byte
	Keys       IntroKeys
}

// NewClient starts an introduction to the service whose introduction point
// has auth key authKey (KP_hs_ipd_sid) and encryption key B (KP_hss_ntor).
func NewClient(rnd io.Reader, authKey, B [KeyLen]byte, subcred [SubcredLen]byte) (*Client, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	c := &Client{authKey: authKey, B: B, subcred: subcred}
	if _, err := io.ReadFull(rnd, c.x[:]); err != nil {
		return nil, err
	}
	X, err := curve25519.X25519(c.x[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(c.X[:], X)
	dh, err := curve25519.X25519(c.x[:], B[:])
	if err != nil {
		return nil, errors.New("hsntor: degenerate service key")
	}
	c.Keys = introKeys(dh, authKey[:], c.X[:], B[:], subcred[:])
	return c, nil
}

// PublicKey is X, sent as CLIENT_PK.
func (c *Client) PublicKey() [KeyLen]byte { return c.X }

// SealIntroduce builds the ENCRYPTED part of INTRODUCE1 given the cell header
// (everything before ENCRYPTED) and the plaintext: CLIENT_PK | C | MAC, where
// MAC covers header | CLIENT_PK | C.
func (c *Client) SealIntroduce(header, plaintext []byte) []byte {
	ct := streamXOR(c.Keys.Enc[:], plaintext)
	macIn := make([]byte, 0, len(header)+KeyLen+len(ct))
	macIn = append(append(append(macIn, header...), c.X[:]...), ct...)
	m := MAC(c.Keys.Mac[:], macIn)
	out := make([]byte, 0, KeyLen+len(ct)+MACLen)
	return append(append(append(out, c.X[:]...), ct...), m...)
}

// FinishRendezvous verifies the service's RENDEZVOUS2 handshake (Y | AUTH)
// and returns NTOR_KEY_SEED.
func (c *Client) FinishRendezvous(reply []byte) ([]byte, error) {
	if len(reply) < KeyLen+MACLen {
		return nil, errors.New("hsntor: short rendezvous handshake")
	}
	Y := reply[:KeyLen]
	xy, err := curve25519.X25519(c.x[:], Y)
	if err != nil {
		return nil, errors.New("hsntor: degenerate Y")
	}
	xb, err := curve25519.X25519(c.x[:], c.B[:])
	if err != nil {
		return nil, errors.New("hsntor: degenerate B")
	}
	seed, auth := rendSecret(xy, xb, c.authKey[:], c.B[:], c.X[:], Y)
	if subtle.ConstantTimeCompare(auth, reply[KeyLen:KeyLen+MACLen]) != 1 {
		return nil, errors.New("hsntor: rendezvous authentication failed")
	}
	return seed, nil
}

func rendSecret(xy, xb, authKey, B, X, Y []byte) (seed, auth []byte) {
	in := make([]byte, 0, 6*KeyLen+len(protoID))
	in = append(in, xy...)
	in = append(in, xb...)
	in = append(in, authKey...)
	in = append(in, B...)
	in = append(in, X...)
	in = append(in, Y...)
	in = append(in, protoID...)
	seed = MAC(in, []byte(tHsenc))
	verify := MAC(in, []byte(tHsverify))
	ai := make([]byte, 0, 5*KeyLen+len(protoID)+6)
	ai = append(ai, verify...)
	ai = append(ai, authKey...)
	ai = append(ai, B...)
	ai = append(ai, Y...)
	ai = append(ai, X...)
	ai = append(ai, protoID...)
	ai = append(ai, "Server"...)
	return seed, MAC(ai, []byte(tHsmac))
}

// Service holds the service-side keys for one introduction point. It exists
// for tests and the in-process fake network (gtor is a client).
type Service struct {
	AuthKey, B, b [KeyLen]byte
	Subcred       [SubcredLen]byte
}

// OpenIntroduce checks and decrypts the ENCRYPTED part of an INTRODUCE2 cell
// (CLIENT_PK | C | MAC) given the header before it. It returns the plaintext
// and X.
func (s *Service) OpenIntroduce(header, encrypted []byte) (plaintext, X []byte, err error) {
	if len(encrypted) < KeyLen+MACLen {
		return nil, nil, errors.New("hsntor: short INTRODUCE2")
	}
	X = encrypted[:KeyLen]
	ct := encrypted[KeyLen : len(encrypted)-MACLen]
	dh, err := curve25519.X25519(s.b[:], X)
	if err != nil {
		return nil, nil, errors.New("hsntor: degenerate X")
	}
	k := introKeys(dh, s.AuthKey[:], X, s.B[:], s.Subcred[:])
	macIn := append(append(append([]byte{}, header...), X...), ct...)
	if subtle.ConstantTimeCompare(MAC(k.Mac[:], macIn), encrypted[len(encrypted)-MACLen:]) != 1 {
		return nil, nil, errors.New("hsntor: INTRODUCE2 MAC mismatch")
	}
	return streamXOR(k.Enc[:], ct), X, nil
}

// Rendezvous completes the service side: with ephemeral y it returns the
// RENDEZVOUS1 handshake (Y | AUTH_INPUT_MAC) and NTOR_KEY_SEED.
func (s *Service) Rendezvous(y [KeyLen]byte, X []byte) (reply, seed []byte, err error) {
	Y, err := curve25519.X25519(y[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	xy, err := curve25519.X25519(y[:], X)
	if err != nil {
		return nil, nil, errors.New("hsntor: degenerate X")
	}
	xb, err := curve25519.X25519(s.b[:], X)
	if err != nil {
		return nil, nil, errors.New("hsntor: degenerate X")
	}
	seed, auth := rendSecret(xy, xb, s.AuthKey[:], s.B[:], X, Y)
	return append(append([]byte{}, Y...), auth...), seed, nil
}

// NewService builds service-side state from the private encryption key b.
func NewService(authKey [KeyLen]byte, b [KeyLen]byte, subcred [SubcredLen]byte) (*Service, error) {
	B, err := curve25519.X25519(b[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	s := &Service{AuthKey: authKey, b: b, Subcred: subcred}
	copy(s.B[:], B)
	return s, nil
}

// RendKeys are the end-to-end keys between client and service (§4.2.1):
// SHA3-256 digests and AES-256 keys.
type RendKeys struct {
	Df, Db [HashLen]byte
	Kf, Kb [SKeyLen]byte
}

// ExpandRendKeys derives RendKeys from NTOR_KEY_SEED.
func ExpandRendKeys(seed []byte) RendKeys {
	k := kdf(append(append([]byte{}, seed...), mHsexpand...), 2*HashLen+2*SKeyLen)
	var r RendKeys
	o := copy(r.Df[:], k)
	o += copy(r.Db[:], k[o:])
	o += copy(r.Kf[:], k[o:])
	copy(r.Kb[:], k[o:])
	return r
}

// streamXOR is AES-256-CTR with an all-zero IV, as used for INTRODUCE.
func streamXOR(key, in []byte) []byte {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	out := make([]byte, len(in))
	cipher.NewCTR(blk, make([]byte, aes.BlockSize)).XORKeyStream(out, in)
	return out
}
