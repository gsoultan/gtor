// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package relaycrypto implements onion encryption of relay cells and the
// 'recognized' / running-digest integrity check (tor-spec §5.5, §6.1).
//
// A Hop holds one hop's forward and backward stream ciphers and running
// digests. Ordinary hops use AES-128-CTR and SHA-1 (tor-spec §0.3); the
// virtual hop to an onion service uses AES-256-CTR and SHA3-256
// (rend-spec-v3 §4.2.1). An OriginCircuit stacks hops the way the client
// sees them; RelaySide is the relay's view, used by tests and fake relays.
package relaycrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"crypto/subtle"
	"encoding"
	"errors"
	"hash"

	"golang.org/x/crypto/sha3"

	"github.com/gsoultan/gtor/cell"
)

// Hop is one hop's symmetric state.
type Hop struct {
	fwd, bwd       cipher.Stream
	fwdDig, bwdDig hash.Hash
	// lastFwd and lastBwd are the running digests (truncated to 20 bytes)
	// after the most recent cell in each direction: authenticated SENDMEs
	// carry them (tor-spec §7.3.1).
	lastFwd, lastBwd [20]byte
}

// SendmeDigestLen is the size of an authenticated SENDME digest.
const SendmeDigestLen = 20

// NewHop builds a standard (AES-128 / SHA-1) hop from Df, Db, Kf, Kb.
func NewHop(df, db, kf, kb []byte) (*Hop, error) {
	return newHop(sha1.New, df, db, kf, kb)
}

// NewOnionHop builds the end-to-end onion-service hop (AES-256 / SHA3-256).
func NewOnionHop(df, db, kf, kb []byte) (*Hop, error) {
	return newHop(sha3.New256, df, db, kf, kb)
}

func newHop(h func() hash.Hash, df, db, kf, kb []byte) (*Hop, error) {
	f, err := ctr(kf)
	if err != nil {
		return nil, err
	}
	b, err := ctr(kb)
	if err != nil {
		return nil, err
	}
	fd, bd := h(), h()
	fd.Write(df)
	bd.Write(db)
	return &Hop{fwd: f, bwd: b, fwdDig: fd, bwdDig: bd}, nil
}

func ctr(key []byte) (cipher.Stream, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(blk, make([]byte, aes.BlockSize)), nil
}

// seal sets the digest field of an unencrypted relay body from d (updating
// the running digest, which includes the whole body with digest zeroed).
func seal(d hash.Hash, body []byte, last *[20]byte) {
	for i := 0; i < cell.DigestLen; i++ {
		body[cell.DigestOffset+i] = 0
	}
	d.Write(body)
	sum := d.Sum(nil)
	copy(last[:], sum)
	copy(body[cell.DigestOffset:], sum[:cell.DigestLen])
}

// recognize reports whether a decrypted body is addressed to this hop. The
// running digest is advanced only if it is.
func recognize(d hash.Hash, body []byte, last *[20]byte) (bool, error) {
	if cell.Recognized(body) != 0 {
		return false, nil
	}
	saved, err := d.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return false, err
	}
	var got [cell.DigestLen]byte
	copy(got[:], body[cell.DigestOffset:])
	for i := 0; i < cell.DigestLen; i++ {
		body[cell.DigestOffset+i] = 0
	}
	d.Write(body)
	sum := d.Sum(nil)
	ok := subtle.ConstantTimeCompare(sum[:cell.DigestLen], got[:]) == 1
	copy(body[cell.DigestOffset:], got[:])
	if ok {
		copy(last[:], sum)
	} else {
		if err := d.(encoding.BinaryUnmarshaler).UnmarshalBinary(saved); err != nil {
			return false, err
		}
	}
	return ok, nil
}

// OriginCircuit is the client's view: hops[0] is the first (guard) hop.
type OriginCircuit struct {
	hops []*Hop
}

// Add appends the next hop once its handshake completes.
func (c *OriginCircuit) Add(h *Hop) { c.hops = append(c.hops, h) }

// Len is the number of hops.
func (c *OriginCircuit) Len() int { return len(c.hops) }

// Encrypt prepares an unencrypted relay body for hop target (0-based): seal
// with that hop's forward digest, then onion-encrypt from target down to 0.
func (c *OriginCircuit) Encrypt(target int, body []byte) error {
	if target < 0 || target >= len(c.hops) {
		return errors.New("relaycrypto: no such hop")
	}
	if len(body) != cell.PayloadLen {
		return errors.New("relaycrypto: body must be PAYLOAD_LEN bytes")
	}
	seal(c.hops[target].fwdDig, body, &c.hops[target].lastFwd)
	for i := target; i >= 0; i-- {
		c.hops[i].fwd.XORKeyStream(body, body)
	}
	return nil
}

// ErrUnrecognized means no hop recognized an inbound cell; the circuit must
// be torn down (tor-spec §5.5.3).
var ErrUnrecognized = errors.New("relaycrypto: relay cell not recognized by any hop")

// Decrypt peels an inbound relay body in place and returns the index of the
// hop that sent it.
func (c *OriginCircuit) Decrypt(body []byte) (int, error) {
	if len(body) != cell.PayloadLen {
		return -1, errors.New("relaycrypto: body must be PAYLOAD_LEN bytes")
	}
	for i, h := range c.hops {
		h.bwd.XORKeyStream(body, body)
		ok, err := recognize(h.bwdDig, body, &h.lastBwd)
		if err != nil {
			return -1, err
		}
		if ok {
			return i, nil
		}
	}
	return -1, ErrUnrecognized
}

// RelaySide is one relay's view of a hop, for tests and fake relays.
type RelaySide struct{ h *Hop }

// NewRelaySide wraps a hop built from the same keys the client derived.
func NewRelaySide(h *Hop) *RelaySide { return &RelaySide{h: h} }

// Forward decrypts one layer; recognized reports whether the cell is for
// this relay (else it is passed on).
func (r *RelaySide) Forward(body []byte) (recognized bool, err error) {
	r.h.fwd.XORKeyStream(body, body)
	return recognize(r.h.fwdDig, body, &r.h.lastFwd)
}

// Originate seals and encrypts a relay body this relay sends back.
func (r *RelaySide) Originate(body []byte) {
	seal(r.h.bwdDig, body, &r.h.lastBwd)
	r.h.bwd.XORKeyStream(body, body)
}

// Backward adds this relay's layer to a cell from further along.
func (r *RelaySide) Backward(body []byte) { r.h.bwd.XORKeyStream(body, body) }

// LastSent returns the forward digest of the last cell sent to hop.
func (c *OriginCircuit) LastSent(hop int) [20]byte { return c.hops[hop].lastFwd }

// LastReceived returns the backward digest of the last cell hop sent us.
func (c *OriginCircuit) LastReceived(hop int) [20]byte { return c.hops[hop].lastBwd }

// LastReceived returns the digest of the last cell this relay recognized.
func (r *RelaySide) LastReceived() [20]byte { return r.h.lastFwd }

// LastSent returns the digest of the last cell this relay originated.
func (r *RelaySide) LastSent() [20]byte { return r.h.lastBwd }
