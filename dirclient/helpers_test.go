// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dirclient

import (
	"context"
	"testing"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/link"
)

func openCirc(t *testing.T, ctx context.Context, b *Bootstrapper) *circuit.Circuit {
	t.Helper()
	fb := b.Fallbacks[0]
	c, err := link.Dial(ctx, link.Target{Addr: fb.ORPorts[0], RSA: fb.RSA, Ed25519: fb.Ed25519}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := link.NewChannel(c)
	t.Cleanup(func() { ch.Close() })
	circ, err := circuit.CreateFast(ctx, ch, circuit.Params{})
	if err != nil {
		t.Fatal(err)
	}
	return circ
}
