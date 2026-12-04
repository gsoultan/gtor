// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package cell encodes and decodes Tor link cells (tor-spec §3) and relay
// cell bodies (tor-spec §6.1).
package cell

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Sizes from tor-spec §0.2 and §3.
const (
	PayloadLen = 509 // PAYLOAD_LEN
	// MaxVarPayload bounds variable-length cells we accept (the 2-byte length
	// allows 65535; real cells are far smaller, and a hostile peer must not be
	// able to make us allocate more than this per cell).
	MaxVarPayload = 16 << 10
)

// Command is a cell command (tor-spec §3).
type Command uint8

const (
	Padding          Command = 0
	Create           Command = 1
	Created          Command = 2
	Relay            Command = 3
	Destroy          Command = 4
	CreateFast       Command = 5
	CreatedFast      Command = 6
	Versions         Command = 7
	Netinfo          Command = 8
	RelayEarly       Command = 9
	Create2          Command = 10
	Created2         Command = 11
	PaddingNegotiate Command = 12
	VPadding         Command = 128
	Certs            Command = 129
	AuthChallenge    Command = 130
	Authenticate     Command = 131
	Authorize        Command = 132
)

// IsVariable reports whether cmd is a variable-length command on a link
// protocol v3+ connection (tor-spec §3).
func (c Command) IsVariable() bool { return c == Versions || c >= 128 }

func (c Command) String() string {
	names := map[Command]string{
		Padding: "PADDING", Create: "CREATE", Created: "CREATED", Relay: "RELAY",
		Destroy: "DESTROY", CreateFast: "CREATE_FAST", CreatedFast: "CREATED_FAST",
		Versions: "VERSIONS", Netinfo: "NETINFO", RelayEarly: "RELAY_EARLY",
		Create2: "CREATE2", Created2: "CREATED2", PaddingNegotiate: "PADDING_NEGOTIATE",
		VPadding: "VPADDING", Certs: "CERTS", AuthChallenge: "AUTH_CHALLENGE",
		Authenticate: "AUTHENTICATE", Authorize: "AUTHORIZE",
	}
	if n, ok := names[c]; ok {
		return n
	}
	return fmt.Sprintf("CMD(%d)", uint8(c))
}

// Cell is one link cell. For fixed-length commands Payload is exactly
// PayloadLen bytes once encoded (shorter payloads are NUL-padded); for
// variable-length commands it is the exact payload.
type Cell struct {
	CircID  uint32
	Command Command
	Payload []byte
}

// Codec reads and writes cells for one link protocol version.
type Codec struct {
	// Version is the negotiated link protocol version; 0 means "before
	// VERSIONS negotiation" (2-byte circuit IDs).
	Version uint16
}

func (c Codec) circIDLen() int {
	if c.Version >= 4 {
		return 4
	}
	return 2
}

// ErrTooLarge is returned for a variable cell above MaxVarPayload.
var ErrTooLarge = errors.New("cell: variable-length payload too large")

// Encode serializes a cell.
func (c Codec) Encode(cl Cell) ([]byte, error) {
	n := c.circIDLen()
	if n == 2 && cl.CircID > 0xffff {
		return nil, fmt.Errorf("cell: circuit id %d does not fit in 2 bytes", cl.CircID)
	}
	var out []byte
	if cl.Command.IsVariable() {
		if len(cl.Payload) > MaxVarPayload {
			return nil, ErrTooLarge
		}
		out = make([]byte, n+1+2+len(cl.Payload))
		putCirc(out, n, cl.CircID)
		out[n] = byte(cl.Command)
		binary.BigEndian.PutUint16(out[n+1:], uint16(len(cl.Payload)))
		copy(out[n+3:], cl.Payload)
		return out, nil
	}
	if len(cl.Payload) > PayloadLen {
		return nil, fmt.Errorf("cell: %s payload %d > %d", cl.Command, len(cl.Payload), PayloadLen)
	}
	out = make([]byte, n+1+PayloadLen)
	putCirc(out, n, cl.CircID)
	out[n] = byte(cl.Command)
	copy(out[n+1:], cl.Payload) // rest stays NUL padding
	return out, nil
}

// Write encodes and writes a cell.
func (c Codec) Write(w io.Writer, cl Cell) error {
	b, err := c.Encode(cl)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Read reads one cell.
func (c Codec) Read(r io.Reader) (Cell, error) {
	n := c.circIDLen()
	hdr := make([]byte, n+1)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Cell{}, err
	}
	cl := Cell{CircID: getCirc(hdr, n), Command: Command(hdr[n])}
	if cl.Command.IsVariable() {
		var l [2]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return Cell{}, err
		}
		size := int(binary.BigEndian.Uint16(l[:]))
		if size > MaxVarPayload {
			return Cell{}, ErrTooLarge
		}
		cl.Payload = make([]byte, size)
	} else {
		cl.Payload = make([]byte, PayloadLen)
	}
	if _, err := io.ReadFull(r, cl.Payload); err != nil {
		return Cell{}, err
	}
	return cl, nil
}

func putCirc(b []byte, n int, id uint32) {
	if n == 4 {
		binary.BigEndian.PutUint32(b, id)
	} else {
		binary.BigEndian.PutUint16(b, uint16(id))
	}
}

func getCirc(b []byte, n int) uint32 {
	if n == 4 {
		return binary.BigEndian.Uint32(b)
	}
	return uint32(binary.BigEndian.Uint16(b))
}

// VersionsPayload builds a VERSIONS payload (tor-spec §4.1).
func VersionsPayload(vs ...uint16) []byte {
	b := make([]byte, 2*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint16(b[2*i:], v)
	}
	return b
}

// ParseVersions parses a VERSIONS payload.
func ParseVersions(p []byte) ([]uint16, error) {
	if len(p)%2 != 0 {
		return nil, errors.New("cell: odd VERSIONS payload")
	}
	out := make([]uint16, len(p)/2)
	for i := range out {
		out[i] = binary.BigEndian.Uint16(p[2*i:])
	}
	return out, nil
}

// HighestCommon returns the highest version both sides support, or 0.
func HighestCommon(ours, theirs []uint16) uint16 {
	var best uint16
	for _, a := range ours {
		for _, b := range theirs {
			if a == b && a > best {
				best = a
			}
		}
	}
	return best
}

// Create2 handshake types (tor-spec §5.1).
const (
	HandshakeTAP    uint16 = 0
	HandshakeNtor   uint16 = 2
	HandshakeNtorV3 uint16 = 3
)

// Create2Payload builds a CREATE2 body: HTYPE, HLEN, HDATA.
func Create2Payload(htype uint16, hdata []byte) ([]byte, error) {
	if 4+len(hdata) > PayloadLen {
		return nil, errors.New("cell: CREATE2 handshake too long")
	}
	b := make([]byte, 4+len(hdata))
	binary.BigEndian.PutUint16(b, htype)
	binary.BigEndian.PutUint16(b[2:], uint16(len(hdata)))
	copy(b[4:], hdata)
	return b, nil
}

// ParseCreate2 parses a CREATE2 body.
func ParseCreate2(p []byte) (htype uint16, hdata []byte, err error) {
	if len(p) < 4 {
		return 0, nil, errors.New("cell: short CREATE2")
	}
	htype = binary.BigEndian.Uint16(p)
	l := int(binary.BigEndian.Uint16(p[2:]))
	if 4+l > len(p) {
		return 0, nil, errors.New("cell: CREATE2 length past payload")
	}
	return htype, p[4 : 4+l], nil
}

// Created2Payload builds a CREATED2 body: HLEN, HDATA.
func Created2Payload(hdata []byte) ([]byte, error) {
	if 2+len(hdata) > PayloadLen {
		return nil, errors.New("cell: CREATED2 handshake too long")
	}
	b := make([]byte, 2+len(hdata))
	binary.BigEndian.PutUint16(b, uint16(len(hdata)))
	copy(b[2:], hdata)
	return b, nil
}

// ParseCreated2 parses a CREATED2 body (also the body of EXTENDED2).
func ParseCreated2(p []byte) ([]byte, error) {
	if len(p) < 2 {
		return nil, errors.New("cell: short CREATED2")
	}
	l := int(binary.BigEndian.Uint16(p))
	if 2+l > len(p) {
		return nil, errors.New("cell: CREATED2 length past payload")
	}
	return p[2 : 2+l], nil
}

// DestroyReason is the one-byte reason in a DESTROY cell (tor-spec §5.4).
type DestroyReason uint8

// Destroy reasons (tor-spec §5.4).
const (
	DestroyNone          DestroyReason = 0
	DestroyProtocol      DestroyReason = 1
	DestroyInternal      DestroyReason = 2
	DestroyRequested     DestroyReason = 3
	DestroyHibernating   DestroyReason = 4
	DestroyResourceLimit DestroyReason = 5
	DestroyConnectFailed DestroyReason = 6
	DestroyORIdentity    DestroyReason = 7
	DestroyChannelClosed DestroyReason = 8
	DestroyFinished      DestroyReason = 9
	DestroyTimeout       DestroyReason = 10
	DestroyDestroyed     DestroyReason = 11
	DestroyNoSuchService DestroyReason = 12
)
