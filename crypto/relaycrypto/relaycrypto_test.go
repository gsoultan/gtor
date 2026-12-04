// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package relaycrypto

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/gsoultan/gtor/cell"
	"github.com/gsoultan/gtor/crypto/ntor"
)

// threeHops builds matching client and relay views of a 3-hop circuit.
func threeHops(t *testing.T) (*OriginCircuit, []*RelaySide) {
	t.Helper()
	oc := &OriginCircuit{}
	var relays []*RelaySide
	for i := 0; i < 3; i++ {
		seed := make([]byte, 32)
		rand.Read(seed)
		k := ntor.ExpandKeys(seed)
		ch, err := NewHop(k.Df[:], k.Db[:], k.Kf[:], k.Kb[:])
		if err != nil {
			t.Fatal(err)
		}
		rh, _ := NewHop(k.Df[:], k.Db[:], k.Kf[:], k.Kb[:])
		oc.Add(ch)
		relays = append(relays, NewRelaySide(rh))
	}
	return oc, relays
}

func TestForwardDeliveredToTargetHopOnly(t *testing.T) {
	oc, relays := threeHops(t)
	for round := 0; round < 5; round++ { // running digests must stay in step
		for target := 0; target < 3; target++ {
			msg := cell.RelayCell{Command: cell.RelayData, StreamID: 9, Data: []byte{byte(round), byte(target)}}
			body, _ := msg.Marshal()
			if err := oc.Encrypt(target, body); err != nil {
				t.Fatal(err)
			}
			for i := 0; i <= target; i++ {
				rec, err := relays[i].Forward(body)
				if err != nil {
					t.Fatal(err)
				}
				if rec != (i == target) {
					t.Fatalf("round %d target %d: hop %d recognized=%v", round, target, i, rec)
				}
			}
			got, err := cell.ParseRelay(body)
			if err != nil || !bytes.Equal(got.Data, msg.Data) {
				t.Fatalf("payload corrupted: %+v %v", got, err)
			}
			// Later hops still see this cell's keystream position only if it
			// reached them; send a dummy to keep the ones beyond target in step
			// is NOT needed: their stream ciphers only advance for cells they get.
		}
	}
}

func TestBackwardIdentifiesSender(t *testing.T) {
	oc, relays := threeHops(t)
	for round := 0; round < 3; round++ {
		for sender := 2; sender >= 0; sender-- {
			body, _ := cell.RelayCell{Command: cell.RelayConnected, StreamID: 1, Data: []byte("ok")}.Marshal()
			relays[sender].Originate(body)
			for i := sender - 1; i >= 0; i-- {
				relays[i].Backward(body)
			}
			hop, err := oc.Decrypt(body)
			if err != nil || hop != sender {
				t.Fatalf("round %d: decrypt hop %d err %v, want %d", round, hop, err, sender)
			}
			if got, _ := cell.ParseRelay(body); string(got.Data) != "ok" {
				t.Fatal("payload")
			}
		}
	}
}

func TestTamperedCellUnrecognized(t *testing.T) {
	oc, relays := threeHops(t)
	body, _ := cell.RelayCell{Command: cell.RelayData, StreamID: 1, Data: []byte("x")}.Marshal()
	relays[2].Originate(body)
	relays[1].Backward(body)
	relays[0].Backward(body)
	body[100] ^= 0x80
	if _, err := oc.Decrypt(body); err != ErrUnrecognized {
		t.Fatalf("err = %v", err)
	}
}

func TestOnionHop(t *testing.T) {
	k := make([]byte, 32)
	rand.Read(k)
	c, err := NewOnionHop(k, k[:31], k, k)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewOnionHop(k, k[:31], k, k)
	oc := &OriginCircuit{}
	oc.Add(c)
	body, _ := cell.RelayCell{Command: cell.RelayData, StreamID: 3, Data: []byte("hs")}.Marshal()
	oc.Encrypt(0, body)
	if rec, _ := NewRelaySide(r).Forward(body); !rec {
		t.Fatal("onion hop (AES-256/SHA3) did not recognize")
	}
}
