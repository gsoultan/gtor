// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dir

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
)

// Microdesc is a parsed microdescriptor (dir-spec §3.3).
type Microdesc struct {
	Digest     [32]byte // SHA-256 of the document as sent; matches the consensus "m" line
	NtorKey    [32]byte // curve25519 ntor onion key
	Ed25519ID  [32]byte // "id ed25519"
	HasEd25519 bool
	Family     []string
	// FamilyIDs are "family-ids" entries (proposal 321 "happy families"):
	// relays sharing any family ID are in the same family.
	FamilyIDs []string
	Policy4   string // "p" summary, e.g. "accept 80,443"
	Policy6   string
	// Raw is the document as received, for caching.
	Raw []byte
}

// ParseMicrodescs splits a concatenation of microdescriptors (as served by
// /tor/micro/d/...) and parses each. Each starts with "onion-key" or, in
// newer documents without the legacy key, "ntor-onion-key".
func ParseMicrodescs(doc []byte) ([]*Microdesc, error) {
	if len(doc) > MaxDocumentSize {
		return nil, errors.New("dir: microdescriptors too large")
	}
	var starts []int
	for i := 0; i < len(doc); {
		if (i == 0 || doc[i-1] == '\n') && startsDesc(doc[i:]) {
			// "ntor-onion-key" right after an "onion-key" object belongs to
			// the same descriptor.
			if !(bytes.HasPrefix(doc[i:], []byte("ntor-onion-key")) && len(starts) > 0 && !hasNtor(doc[starts[len(starts)-1]:i])) {
				starts = append(starts, i)
			}
		}
		j := bytes.IndexByte(doc[i:], '\n')
		if j < 0 {
			break
		}
		i += j + 1
	}
	var out []*Microdesc
	for k, s := range starts {
		e := len(doc)
		if k+1 < len(starts) {
			e = starts[k+1]
		}
		m, err := ParseMicrodesc(doc[s:e])
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func startsDesc(b []byte) bool {
	return bytes.HasPrefix(b, []byte("onion-key\n")) || bytes.HasPrefix(b, []byte("onion-key ")) || bytes.HasPrefix(b, []byte("ntor-onion-key "))
}

// hasNtor reports whether a descriptor segment already has its
// ntor-onion-key line. Microdescriptors without the legacy TAP "onion-key"
// (proposal 350) start with ntor-onion-key itself.
func hasNtor(b []byte) bool {
	return bytes.HasPrefix(b, []byte("ntor-onion-key ")) || bytes.Contains(b, []byte("\nntor-onion-key "))
}

// ParseMicrodesc parses one microdescriptor.
func ParseMicrodesc(doc []byte) (*Microdesc, error) {
	m := &Microdesc{Digest: sha256.Sum256(doc), Raw: append([]byte(nil), doc...)}
	inObj := false
	gotNtor := false
	for _, raw := range strings.Split(string(doc), "\n") {
		if inObj {
			if strings.HasPrefix(raw, "-----END ") {
				inObj = false
			}
			continue
		}
		if strings.HasPrefix(raw, "-----BEGIN ") {
			inObj = true
			continue
		}
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "ntor-onion-key":
			if len(f) < 2 {
				return nil, errors.New("dir: bad ntor-onion-key")
			}
			k, err := b64(f[1])
			if err != nil || len(k) != 32 {
				return nil, errors.New("dir: ntor-onion-key must be 32 bytes")
			}
			copy(m.NtorKey[:], k)
			gotNtor = true
		case "id":
			if len(f) >= 3 && f[1] == "ed25519" {
				k, err := b64(f[2])
				if err != nil || len(k) != 32 {
					return nil, errors.New("dir: bad ed25519 id")
				}
				copy(m.Ed25519ID[:], k)
				m.HasEd25519 = true
			}
		case "family":
			m.Family = f[1:]
		case "family-ids":
			m.FamilyIDs = f[1:]
		case "p":
			m.Policy4 = strings.Join(f[1:], " ")
		case "p6":
			m.Policy6 = strings.Join(f[1:], " ")
		}
	}
	if inObj {
		return nil, errors.New("dir: unterminated object in microdescriptor")
	}
	if !gotNtor {
		return nil, errors.New("dir: microdescriptor without ntor-onion-key")
	}
	return m, nil
}
