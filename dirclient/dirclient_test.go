// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dirclient

import (
	"bytes"
	"compress/zlib"
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/gtor/dir"
	"github.com/gsoultan/gtor/internal/testnet"
)

var vecNow = time.Date(2020, 8, 7, 12, 42, 45, 0, time.UTC)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../dir/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func deflate(b []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func setup(t *testing.T, h http.HandlerFunc) (*Bootstrapper, *testnet.Relay) {
	t.Helper()
	r, err := testnet.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	r.Dir = h
	certs, err := dir.ParseAuthCerts(read(t, "authcerts2.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var trusted [][20]byte
	for _, c := range certs {
		trusted = append(trusted, c.Fingerprint)
	}
	tg := r.Target()
	return &Bootstrapper{
		Fallbacks: []dir.Fallback{{Nickname: "test", RSA: tg.RSA, Ed25519: tg.Ed25519, ORPorts: []string{tg.Addr}}},
		Trusted:   trusted,
		Now:       func() time.Time { return vecNow },
		Attempts:  1,
	}, r
}

func TestBootstrapVerifiedConsensus(t *testing.T) {
	cons, certs := read(t, "mdconsensus1.txt"), read(t, "authcerts2.txt")
	var certPath string
	b, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/tor/status-vote/current/consensus-microdesc":
			w.Header().Set("Content-Encoding", "deflate")
			w.Write(deflate(cons))
		case strings.HasPrefix(r.URL.Path, "/tor/keys/fp-sk/"):
			certPath = r.URL.Path
			w.Write(certs)
		default:
			http.NotFound(w, r)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := b.Consensus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Circuit.Close()
	if len(res.Consensus.Routers) != 6 || len(res.Certs) != 3 {
		t.Fatalf("routers %d certs %d", len(res.Consensus.Routers), len(res.Certs))
	}
	if strings.Count(certPath, "+") != 2 {
		t.Fatalf("cert request %q", certPath)
	}
}

func TestBootstrapRejectsForgedConsensus(t *testing.T) {
	cons := bytes.Replace(read(t, "mdconsensus1.txt"), []byte("known-flags "), []byte("known-flags Evil "), 1)
	certs := read(t, "authcerts2.txt")
	b, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/tor/keys/") {
			w.Write(certs)
			return
		}
		w.Write(cons)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := b.Consensus(ctx); err == nil {
		t.Fatal("forged consensus accepted")
	}
}

func TestBootstrapRejectsStaleConsensus(t *testing.T) {
	cons := read(t, "mdconsensus1.txt")
	b, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { w.Write(cons) })
	b.Now = func() time.Time { return vecNow.Add(72 * time.Hour) }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := b.Consensus(ctx); err == nil || !strings.Contains(err.Error(), "not live") {
		t.Fatalf("got %v", err)
	}
}

func TestMicrodescsDropsUnrequested(t *testing.T) {
	mdDoc := read(t, "microdesc2.txt")
	all, err := dir.ParseMicrodescs(mdDoc)
	if err != nil || len(all) < 2 {
		t.Fatalf("vector: %d %v", len(all), err)
	}
	var path string
	b, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Write(mdDoc) // serves every descriptor, requested or not
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := b.Consensus(ctx)
	if err == nil {
		res.Circuit.Close()
	}
	// Build a circuit directly for the microdesc fetch.
	circ := openCirc(t, ctx, b)
	defer circ.Close()
	got, err := Microdescs(ctx, circ, [][32]byte{all[0].Digest})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Digest != all[0].Digest {
		t.Fatalf("got %d descriptors", len(got))
	}
	if !strings.HasPrefix(path, "/tor/micro/d/") || strings.Contains(path, "=") {
		t.Fatalf("path %q", path)
	}
}
