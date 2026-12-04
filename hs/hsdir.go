// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package hs

import (
	"bytes"
	"encoding/binary"
	"sort"
	"time"

	"golang.org/x/crypto/sha3"

	"github.com/gsoultan/gtor/dir"
	"github.com/gsoultan/gtor/onion"
	"github.com/gsoultan/gtor/path"
)

// Ring describes the HSDir hash ring for the current consensus.
type Ring struct {
	Period, Length int64
	SRV            [32]byte
	Replicas       int
	SpreadFetch    int
}

// RingFor derives the ring parameters from a consensus (rend-spec-v3
// §2.2.1, §2.2.3, §2.2.4.1): the time period of valid-after, and the
// current SRV between a new time period and the next SRV, else the
// previous SRV; without SRVs, the disaster SRV.
func RingFor(c *dir.Consensus) Ring {
	length := c.Param("hsdir-interval", onion.DefaultPeriodLength)
	if length <= 0 {
		length = onion.DefaultPeriodLength
	}
	va := c.ValidAfter.UTC()
	period := onion.TimePeriod(va, length)
	r := Ring{Period: period, Length: length,
		Replicas:    int(clamp(c.Param("hsdir_n_replicas", 2), 1, 16)),
		SpreadFetch: int(clamp(c.Param("hsdir_spread_fetch", 3), 1, 128))}
	// The SR protocol run starts at 00:00 UTC; the time period starts 12
	// hours later. Between them, clients use the previous SRV.
	srvStart := time.Date(va.Year(), va.Month(), va.Day(), 0, 0, 0, 0, time.UTC)
	tpStart := srvStart.Add(12 * time.Hour)
	var srv *dir.SharedRandom
	if !va.Before(srvStart) && va.Before(tpStart) {
		srv = c.SRVPrevious
	} else {
		srv = c.SRVCurrent
	}
	if srv != nil {
		r.SRV = srv.Value
	} else {
		r.SRV = DisasterSRV(period, length)
	}
	return r
}

func clamp(v, lo, hi int64) int64 { return min(max(v, lo), hi) }

// DisasterSRV is the fallback SRV when the consensus has none.
func DisasterSRV(period, length int64) [32]byte {
	in := []byte("shared-random-disaster")
	in = binary.BigEndian.AppendUint64(in, uint64(length))
	in = binary.BigEndian.AppendUint64(in, uint64(period))
	return sha3.Sum256(in)
}

// HSDirs returns, per replica, the hsdir_spread_fetch relays responsible
// for the blinded key, skipping relays already chosen for a lower replica.
func (r Ring) HSDirs(nd *path.NetDir, blinded [32]byte) []*path.Relay {
	type entry struct {
		idx [32]byte
		rel *path.Relay
	}
	var ring []entry
	for _, rel := range nd.Relays {
		if !rel.Has("HSDir") || !rel.MD.HasEd25519 {
			continue
		}
		ring = append(ring, entry{onion.RelayIndex(rel.MD.Ed25519ID, r.SRV, r.Period, r.Length), rel})
	}
	if len(ring) == 0 {
		return nil
	}
	sort.Slice(ring, func(i, j int) bool { return bytes.Compare(ring[i].idx[:], ring[j].idx[:]) < 0 })
	chosen := map[*path.Relay]bool{}
	var out []*path.Relay
	for rep := 1; rep <= r.Replicas; rep++ {
		si := onion.ServiceIndex(blinded, rep, r.Period, r.Length)
		start := sort.Search(len(ring), func(i int) bool { return bytes.Compare(ring[i].idx[:], si[:]) > 0 })
		got := 0
		for k := 0; k < len(ring) && got < r.SpreadFetch; k++ {
			e := ring[(start+k)%len(ring)]
			if chosen[e.rel] {
				continue
			}
			chosen[e.rel] = true
			out = append(out, e.rel)
			got++
		}
	}
	return out
}
