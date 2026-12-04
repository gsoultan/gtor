// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package dir parses Tor directory documents a client uses: the microdesc-
// flavoured consensus (dir-spec §3.4.1, §3.9.2) and microdescriptors
// (dir-spec §3.3). Parsing is strict about structure and bounds but ignores
// unknown keywords, as the spec requires. Signature verification against
// directory authority certificates is in M2 (see PLAN.md); until then a
// parsed consensus must be treated as unauthenticated.
package dir

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// MaxDocumentSize bounds what the parsers accept (a microdesc consensus is a
// few MiB).
const MaxDocumentSize = 32 << 20

// Router is one relay entry of a microdesc consensus.
type Router struct {
	Nickname     string
	Identity     [20]byte // RSA identity digest
	Published    time.Time
	Addr         netip.AddrPort
	IPv6         []netip.AddrPort
	DirPort      uint16
	Flags        map[string]bool
	Version      string
	Protocols    map[string]string
	Bandwidth    int64
	Unmeasured   bool
	MicrodescSHA [32]byte // "m" line: SHA-256 of the microdescriptor
}

// Has reports whether the router carries flag f (e.g. "Guard", "Exit", "HSDir").
func (r *Router) Has(f string) bool { return r.Flags[f] }

// SharedRandom is a shared-rand-*-value line.
type SharedRandom struct {
	NumReveals int
	Value      [32]byte
}

// Signature is one directory-signature block (verified in M2).
type Signature struct {
	Algorithm     string
	Identity      string // hex fingerprint of the authority identity key
	SigningKeyDig string
	Signature     []byte
}

// Consensus is a parsed microdesc consensus.
type Consensus struct {
	ValidAfter, FreshUntil, ValidUntil time.Time
	KnownFlags                         []string
	Params                             map[string]int64
	SRVCurrent, SRVPrevious            *SharedRandom
	Routers                            []*Router
	BandwidthWeights                   map[string]int64
	Signatures                         []Signature
	// SignedPortion is the bytes the authorities signed, from the start
	// through "directory-signature " of the first signature (dir-spec §3.4.1).
	SignedPortion []byte
}

// Param returns a consensus parameter with a default.
func (c *Consensus) Param(name string, def int64) int64 {
	if v, ok := c.Params[name]; ok {
		return v
	}
	return def
}

// Live reports whether now is within [valid-after, valid-until].
func (c *Consensus) Live(now time.Time) bool {
	return !now.Before(c.ValidAfter) && !now.After(c.ValidUntil)
}

const timeLayout = "2006-01-02 15:04:05"

// ParseConsensus parses a microdesc-flavoured consensus.
func ParseConsensus(doc []byte) (*Consensus, error) {
	if len(doc) > MaxDocumentSize {
		return nil, errors.New("dir: consensus too large")
	}
	c := &Consensus{Params: map[string]int64{}, BandwidthWeights: map[string]int64{}}
	sc := bufio.NewScanner(bytes.NewReader(doc))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var cur *Router
	line := 0
	offset := 0
	sawHeader := false
	var sig *Signature
	var pem []string
	inPEM := false
	for sc.Scan() {
		raw := sc.Text()
		lineStart := offset
		offset += len(raw) + 1
		line++
		if inPEM {
			if strings.HasPrefix(raw, "-----END ") {
				inPEM = false
				b, err := base64.StdEncoding.DecodeString(strings.Join(pem, ""))
				if err != nil {
					return nil, fmt.Errorf("dir: line %d: bad signature encoding", line)
				}
				sig.Signature = b
				c.Signatures = append(c.Signatures, *sig)
				sig, pem = nil, nil
			} else {
				pem = append(pem, raw)
			}
			continue
		}
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		kw, args := f[0], f[1:]
		if !sawHeader {
			if kw != "network-status-version" || len(args) < 2 || args[0] != "3" || args[1] != "microdesc" {
				return nil, errors.New("dir: not a microdesc consensus (network-status-version 3 microdesc)")
			}
			sawHeader = true
			continue
		}
		var err error
		switch kw {
		case "valid-after":
			c.ValidAfter, err = parseTime(args)
		case "fresh-until":
			c.FreshUntil, err = parseTime(args)
		case "valid-until":
			c.ValidUntil, err = parseTime(args)
		case "known-flags":
			c.KnownFlags = args
		case "params":
			err = parseKV(args, c.Params)
		case "shared-rand-current-value", "shared-rand-previous-value":
			var s *SharedRandom
			s, err = parseSRV(args)
			if kw == "shared-rand-current-value" {
				c.SRVCurrent = s
			} else {
				c.SRVPrevious = s
			}
		case "r":
			cur, err = parseR(args)
			if err == nil {
				c.Routers = append(c.Routers, cur)
			}
		case "a":
			if cur != nil && len(args) == 1 {
				if ap, e := netip.ParseAddrPort(args[0]); e == nil {
					cur.IPv6 = append(cur.IPv6, ap)
				}
			}
		case "s":
			if cur != nil {
				cur.Flags = map[string]bool{}
				for _, fl := range args {
					cur.Flags[fl] = true
				}
			}
		case "v":
			if cur != nil {
				cur.Version = strings.Join(args, " ")
			}
		case "pr":
			if cur != nil {
				cur.Protocols = map[string]string{}
				for _, p := range args {
					if k, v, ok := strings.Cut(p, "="); ok {
						cur.Protocols[k] = v
					}
				}
			}
		case "w":
			if cur != nil {
				kv := map[string]int64{}
				err = parseKV(args, kv)
				cur.Bandwidth = kv["Bandwidth"]
				cur.Unmeasured = kv["Unmeasured"] == 1
			}
		case "m":
			if cur != nil {
				if len(args) != 1 {
					err = errors.New("bad m line")
					break
				}
				var d []byte
				d, err = b64(args[0])
				if err == nil && len(d) != 32 {
					err = errors.New("microdesc digest must be 32 bytes")
				}
				copy(cur.MicrodescSHA[:], d)
			}
		case "directory-footer":
			cur = nil
		case "bandwidth-weights":
			err = parseKV(args, c.BandwidthWeights)
		case "directory-signature":
			if c.SignedPortion == nil {
				c.SignedPortion = append([]byte(nil), doc[:lineStart+len("directory-signature ")]...)
			}
			sig = &Signature{Algorithm: "sha1"}
			switch len(args) {
			case 2:
				sig.Identity, sig.SigningKeyDig = args[0], args[1]
			case 3:
				sig.Algorithm, sig.Identity, sig.SigningKeyDig = args[0], args[1], args[2]
			default:
				err = errors.New("bad directory-signature")
			}
		default:
			if strings.HasPrefix(raw, "-----BEGIN ") {
				if sig == nil {
					return nil, fmt.Errorf("dir: line %d: unexpected object", line)
				}
				inPEM = true
			}
		}
		if err != nil {
			return nil, fmt.Errorf("dir: line %d (%s): %w", line, kw, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !sawHeader || c.ValidAfter.IsZero() || c.ValidUntil.IsZero() {
		return nil, errors.New("dir: consensus missing required header fields")
	}
	if inPEM {
		return nil, errors.New("dir: unterminated signature")
	}
	return c, nil
}

func parseTime(args []string) (time.Time, error) {
	if len(args) < 2 {
		return time.Time{}, errors.New("bad time")
	}
	return time.Parse(timeLayout, args[0]+" "+args[1])
}

func parseKV(args []string, into map[string]int64) error {
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			return fmt.Errorf("bad key=value %q", a)
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("bad value for %s", k)
		}
		into[k] = n
	}
	return nil
}

func parseSRV(args []string) (*SharedRandom, error) {
	if len(args) != 2 {
		return nil, errors.New("bad shared-rand value")
	}
	n, err := strconv.Atoi(args[0])
	if err != nil {
		return nil, err
	}
	v, err := base64.StdEncoding.DecodeString(args[1])
	if err != nil || len(v) != 32 {
		return nil, errors.New("shared-rand value must be 32 bytes")
	}
	s := &SharedRandom{NumReveals: n}
	copy(s.Value[:], v)
	return s, nil
}

// parseR parses "r nickname identity YYYY-MM-DD HH:MM:SS IP ORPort DirPort".
func parseR(a []string) (*Router, error) {
	if len(a) != 7 {
		return nil, fmt.Errorf("r line has %d fields, want 7", len(a))
	}
	id, err := b64(a[1])
	if err != nil || len(id) != 20 {
		return nil, errors.New("bad identity")
	}
	pub, err := time.Parse(timeLayout, a[2]+" "+a[3])
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(a[4])
	if err != nil || !ip.Is4() {
		return nil, errors.New("bad IPv4 address")
	}
	orp, err := strconv.ParseUint(a[5], 10, 16)
	if err != nil || orp == 0 {
		return nil, errors.New("bad ORPort")
	}
	dp, err := strconv.ParseUint(a[6], 10, 16)
	if err != nil {
		return nil, errors.New("bad DirPort")
	}
	r := &Router{Nickname: a[0], Published: pub, Addr: netip.AddrPortFrom(ip, uint16(orp)), DirPort: uint16(dp), Flags: map[string]bool{}}
	copy(r.Identity[:], id)
	return r, nil
}

// b64 decodes base64 with or without trailing '=' (Tor strips them).
func b64(s string) ([]byte, error) {
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
}
