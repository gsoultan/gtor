// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package path

import (
	"fmt"

	"github.com/gsoultan/gtor/dir"
)

// LongLivedPorts need Stable relays (path-spec §2.2, C tor's default list).
var LongLivedPorts = map[uint16]bool{21: true, 22: true, 706: true, 1863: true, 5050: true,
	5190: true, 5222: true, 5223: true, 6523: true, 6667: true, 6697: true, 8300: true}

// Spec describes the circuit wanted.
type Spec struct {
	// Port is the destination port for an exit circuit; 0 builds an
	// internal circuit (onion services, directory) whose last hop is chosen
	// like a middle relay.
	Port uint16
	// Stable requires Stable relays (implied by long-lived ports).
	Stable bool
}

func (s Spec) stable() bool { return s.Stable || LongLivedPorts[s.Port] }

// Path picks the rest of a three-hop path behind guard, choosing the exit
// first and then the middle, as C tor does.
func (n *NetDir) Path(guard *Relay, s Spec) ([]*Relay, error) {
	base := func(r *Relay) bool {
		return r.Has("Fast") && (!s.stable() || r.Has("Stable")) && r.Identity != guard.Identity
	}
	var last *Relay
	var err error
	if s.Port != 0 {
		last, err = n.Pick(Exit, func(r *Relay) bool {
			return base(r) && r.IsExit() && dir.PolicyAllows(r.MD.Policy4, s.Port) && n.Compatible(r, guard)
		})
	} else {
		last, err = n.Pick(Middle, func(r *Relay) bool { return base(r) && n.Compatible(r, guard) })
	}
	if err != nil {
		return nil, fmt.Errorf("path: last hop: %w", err)
	}
	middle, err := n.Pick(Middle, func(r *Relay) bool {
		return base(r) && r.Identity != last.Identity && n.Compatible(r, guard, last)
	})
	if err != nil {
		return nil, fmt.Errorf("path: middle hop: %w", err)
	}
	return []*Relay{guard, middle, last}, nil
}
