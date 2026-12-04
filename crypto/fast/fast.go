// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package fast implements the CREATE_FAST handshake (tor-spec §5.1.5) and
// KDF-TOR (§5.2.1). C tor uses CREATE_FAST for the first hop when it has no
// onion key for the relay, which is the case for one-hop directory circuits
// to fallback directories during bootstrap; gtor does the same so its
// bootstrap looks like tor's.
package fast

import (
	"crypto/sha1"
	"crypto/subtle"
	"errors"
	"io"
)

const (
	HashLen = 20
	KeyLen  = 16
)

// Keys is the circuit key material.
type Keys struct {
	KH, Df, Db [HashLen]byte
	Kf, Kb     [KeyLen]byte
}

// KDFTor expands k0 as K = H(K0|00) | H(K0|01) | ... (tor-spec §5.2.1).
func KDFTor(k0 []byte, n int) []byte {
	out := make([]byte, 0, n+HashLen)
	buf := append(append([]byte(nil), k0...), 0)
	for i := 0; len(out) < n; i++ {
		buf[len(buf)-1] = byte(i)
		s := sha1.Sum(buf)
		out = append(out, s[:]...)
	}
	return out[:n]
}

func derive(x, y []byte) *Keys {
	k := KDFTor(append(append([]byte(nil), x...), y...), 3*HashLen+2*KeyLen)
	var out Keys
	copy(out.KH[:], k[0:20])
	copy(out.Df[:], k[20:40])
	copy(out.Db[:], k[40:60])
	copy(out.Kf[:], k[60:76])
	copy(out.Kb[:], k[76:92])
	return &out
}

// Client is the client half of a CREATE_FAST handshake.
type Client struct{ x [HashLen]byte }

// NewClient returns the handshake state and the CREATE_FAST body (X).
func NewClient(rnd io.Reader) (*Client, []byte, error) {
	c := &Client{}
	if _, err := io.ReadFull(rnd, c.x[:]); err != nil {
		return nil, nil, err
	}
	return c, append([]byte(nil), c.x[:]...), nil
}

// ErrAuth is returned when KH does not match.
var ErrAuth = errors.New("fast: CREATED_FAST key hash mismatch")

// Finish processes a CREATED_FAST body (Y | KH).
func (c *Client) Finish(reply []byte) (*Keys, error) {
	if len(reply) < 2*HashLen {
		return nil, errors.New("fast: short CREATED_FAST")
	}
	k := derive(c.x[:], reply[:HashLen])
	if subtle.ConstantTimeCompare(k.KH[:], reply[HashLen:2*HashLen]) != 1 {
		return nil, ErrAuth
	}
	return k, nil
}

// Server answers a CREATE_FAST body; it returns the CREATED_FAST body.
func Server(rnd io.Reader, x []byte) ([]byte, *Keys, error) {
	if len(x) < HashLen {
		return nil, nil, errors.New("fast: short CREATE_FAST")
	}
	var y [HashLen]byte
	if _, err := io.ReadFull(rnd, y[:]); err != nil {
		return nil, nil, err
	}
	k := derive(x[:HashLen], y[:])
	return append(y[:], k.KH[:]...), k, nil
}
