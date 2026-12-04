// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package main

import (
	"context"

	"github.com/gsoultan/gtor/dir"
	"github.com/gsoultan/gtor/link"
)

func dialRelay(ctx context.Context, r *dir.Router, m *dir.Microdesc) (*link.Channel, error) {
	t := link.Target{Addr: r.Addr.String(), RSA: r.Identity}
	if m.HasEd25519 {
		t.Ed25519 = m.Ed25519ID
	}
	c, err := link.Dial(ctx, t, nil)
	if err != nil {
		return nil, err
	}
	return link.NewChannel(c), nil
}
