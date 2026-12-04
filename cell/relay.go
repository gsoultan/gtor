// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package cell

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
)

// RelayCommand is a relay cell command (tor-spec §6.1, rend-spec-v3 §0.5).
type RelayCommand uint8

const (
	RelayBegin                 RelayCommand = 1
	RelayData                  RelayCommand = 2
	RelayEnd                   RelayCommand = 3
	RelayConnected             RelayCommand = 4
	RelaySendme                RelayCommand = 5
	RelayExtend                RelayCommand = 6
	RelayExtended              RelayCommand = 7
	RelayTruncate              RelayCommand = 8
	RelayTruncated             RelayCommand = 9
	RelayDrop                  RelayCommand = 10
	RelayResolve               RelayCommand = 11
	RelayResolved              RelayCommand = 12
	RelayBeginDir              RelayCommand = 13
	RelayExtend2               RelayCommand = 14
	RelayExtended2             RelayCommand = 15
	RelayEstablishIntro        RelayCommand = 32
	RelayEstablishRendezvous   RelayCommand = 33
	RelayIntroduce1            RelayCommand = 34
	RelayIntroduce2            RelayCommand = 35
	RelayRendezvous1           RelayCommand = 36
	RelayRendezvous2           RelayCommand = 37
	RelayIntroEstablished      RelayCommand = 38
	RelayRendezvousEstablished RelayCommand = 39
	RelayIntroduceAck          RelayCommand = 40
)

// Relay cell header layout (tor-spec §6.1).
const (
	RelayHeaderLen = 11
	MaxRelayData   = PayloadLen - RelayHeaderLen // 498
	offCommand     = 0
	offRecognized  = 1
	offStreamID    = 3
	offDigest      = 5
	offLength      = 9
	DigestOffset   = offDigest
	DigestLen      = 4
)

// RelayCell is a decrypted relay cell body.
type RelayCell struct {
	Command  RelayCommand
	StreamID uint16
	Data     []byte
}

// Marshal builds an unencrypted PAYLOAD_LEN relay body with Recognized and
// Digest zero (the crypto layer fills the digest). Padding is four zero bytes
// followed by random bytes, as tor-spec §6.1 recommends.
func (r RelayCell) Marshal() ([]byte, error) {
	if len(r.Data) > MaxRelayData {
		return nil, errors.New("cell: relay data too long")
	}
	b := make([]byte, PayloadLen)
	b[offCommand] = byte(r.Command)
	binary.BigEndian.PutUint16(b[offStreamID:], r.StreamID)
	binary.BigEndian.PutUint16(b[offLength:], uint16(len(r.Data)))
	copy(b[RelayHeaderLen:], r.Data)
	pad := b[RelayHeaderLen+len(r.Data):]
	if len(pad) > 4 {
		if _, err := rand.Read(pad[4:]); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// ParseRelay parses a decrypted, recognized relay body.
func ParseRelay(b []byte) (RelayCell, error) {
	if len(b) != PayloadLen {
		return RelayCell{}, errors.New("cell: relay body must be PAYLOAD_LEN bytes")
	}
	l := int(binary.BigEndian.Uint16(b[offLength:]))
	if l > MaxRelayData {
		return RelayCell{}, errors.New("cell: relay length too large")
	}
	return RelayCell{
		Command:  RelayCommand(b[offCommand]),
		StreamID: binary.BigEndian.Uint16(b[offStreamID:]),
		Data:     append([]byte(nil), b[RelayHeaderLen:RelayHeaderLen+l]...),
	}, nil
}

// Recognized returns the 'recognized' field of a (possibly still encrypted) body.
func Recognized(b []byte) uint16 { return binary.BigEndian.Uint16(b[offRecognized:]) }
