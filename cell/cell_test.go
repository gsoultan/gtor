// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package cell

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFixedAndVariableRoundTrip(t *testing.T) {
	for _, v := range []uint16{0, 3, 4, 5} {
		c := Codec{Version: v}
		var buf bytes.Buffer
		in := []Cell{
			{CircID: 0, Command: Versions, Payload: VersionsPayload(4, 5)},
			{CircID: 7, Command: Create2, Payload: []byte{0, 2, 0, 1, 9}},
			{CircID: 7, Command: Certs, Payload: bytes.Repeat([]byte{1}, 700)},
		}
		for _, cl := range in {
			if err := c.Write(&buf, cl); err != nil {
				t.Fatal(err)
			}
		}
		wantLen := map[uint16]int{0: 2, 3: 2, 4: 4, 5: 4}[v]
		if got := buf.Len(); got != (wantLen+3+4)+(wantLen+1+PayloadLen)+(wantLen+3+700) {
			t.Fatalf("v%d: encoded %d bytes", v, got)
		}
		for i, want := range in {
			got, err := c.Read(&buf)
			if err != nil {
				t.Fatal(err)
			}
			if got.CircID != want.CircID || got.Command != want.Command {
				t.Fatalf("v%d cell %d: %+v", v, i, got)
			}
			if want.Command.IsVariable() && !bytes.Equal(got.Payload, want.Payload) {
				t.Fatalf("variable payload differs")
			}
			if !want.Command.IsVariable() && (len(got.Payload) != PayloadLen || !bytes.HasPrefix(got.Payload, want.Payload)) {
				t.Fatalf("fixed payload wrong")
			}
		}
	}
}

func TestRejectsHostileLengths(t *testing.T) {
	c := Codec{Version: 4}
	b := make([]byte, 7)
	b[4] = byte(Certs)
	binary.BigEndian.PutUint16(b[5:], 0xffff)
	if _, err := c.Read(bytes.NewReader(b)); err != ErrTooLarge {
		t.Fatalf("err = %v", err)
	}
	if _, err := (Codec{Version: 3}).Encode(Cell{CircID: 1 << 20, Command: Create2}); err == nil {
		t.Fatal("4-byte circ id accepted on v3")
	}
	if _, _, err := ParseCreate2([]byte{0, 2, 1, 0}); err == nil {
		t.Fatal("CREATE2 length past payload accepted")
	}
}

func TestVersionsNegotiation(t *testing.T) {
	vs, err := ParseVersions(VersionsPayload(3, 4, 5))
	if err != nil || HighestCommon([]uint16{4, 5}, vs) != 5 || HighestCommon([]uint16{4}, []uint16{3}) != 0 {
		t.Fatal("negotiation")
	}
	if _, err := ParseVersions([]byte{1}); err == nil {
		t.Fatal("odd versions accepted")
	}
}

func TestRelayCellRoundTrip(t *testing.T) {
	r := RelayCell{Command: RelayBegin, StreamID: 0x1234, Data: []byte("example.com:80\x00")}
	b, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != PayloadLen || Recognized(b) != 0 || !bytes.Equal(b[DigestOffset:DigestOffset+4], []byte{0, 0, 0, 0}) {
		t.Fatal("header")
	}
	if !bytes.Equal(b[RelayHeaderLen+len(r.Data):RelayHeaderLen+len(r.Data)+4], []byte{0, 0, 0, 0}) {
		t.Fatal("padding must start with four zero bytes")
	}
	got, err := ParseRelay(b)
	if err != nil || got.Command != r.Command || got.StreamID != r.StreamID || !bytes.Equal(got.Data, r.Data) {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := (RelayCell{Data: make([]byte, MaxRelayData+1)}).Marshal(); err == nil {
		t.Fatal("oversized relay data accepted")
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 129, 0, 3, 1, 2, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = Codec{Version: 4}.Read(bytes.NewReader(b))
	})
}
