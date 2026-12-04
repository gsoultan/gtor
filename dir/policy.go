// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dir

import (
	"strconv"
	"strings"
)

// PolicyAllows evaluates an exit policy summary from a microdescriptor
// ("accept 80,443,1000-2000" or "reject 1-65535", dir-spec §3.9.2) for a
// port. An empty or malformed summary allows nothing.
func PolicyAllows(summary string, port uint16) bool {
	verb, list, ok := strings.Cut(strings.TrimSpace(summary), " ")
	if !ok || (verb != "accept" && verb != "reject") {
		return false
	}
	in := false
	for _, part := range strings.Split(list, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return false
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return false
			}
		}
		if int(port) >= a && int(port) <= b {
			in = true
			break
		}
	}
	return (verb == "accept") == in
}

// PolicyAllowsAny reports whether the summary accepts at least one port.
func PolicyAllowsAny(summary string) bool {
	verb, list, ok := strings.Cut(strings.TrimSpace(summary), " ")
	if !ok {
		return false
	}
	return verb == "accept" || list != "1-65535"
}
