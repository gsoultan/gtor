// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package dirclient downloads and verifies directory documents over
// BEGIN_DIR streams (dir-spec §4, §5): bootstrap from fallback directories,
// the microdesc consensus, authority certificates and microdescriptors.
package dirclient

import (
	"bufio"

	"compress/zlib"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/dir"
	"github.com/gsoultan/gtor/link"
)

// MaxBody bounds any directory response after decompression.
const MaxBody = dir.MaxDocumentSize

// Get fetches one directory resource over a new BEGIN_DIR stream on circ.
func Get(ctx context.Context, circ *circuit.Circuit, path string) ([]byte, error) {
	s, err := circ.BeginDir(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	req := "GET " + path + " HTTP/1.0\r\nAccept-Encoding: deflate, identity\r\n\r\n"
	if _, err := s.WriteContext(ctx, []byte(req)); err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(s), nil)
	if err != nil {
		return nil, fmt.Errorf("dirclient: %s: %w", path, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, &StatusError{Path: path, Code: res.StatusCode}
	}
	var body io.Reader = res.Body
	switch enc := res.Header.Get("Content-Encoding"); enc {
	case "", "identity":
	case "deflate":
		zr, err := zlib.NewReader(res.Body)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		body = zr
	default:
		return nil, fmt.Errorf("dirclient: unsupported encoding %q", enc)
	}
	b, err := io.ReadAll(io.LimitReader(body, MaxBody+1))
	if err != nil && !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return nil, err
	}
	if len(b) > MaxBody {
		return nil, errors.New("dirclient: response too large")
	}
	return b, nil
}

// StatusError is a non-200 directory response.
type StatusError struct {
	Path string
	Code int
}

func (e *StatusError) Error() string { return fmt.Sprintf("dirclient: %s: HTTP %d", e.Path, e.Code) }

// Bootstrapper fetches a verified consensus starting from nothing but the
// built-in fallback and authority lists.
type Bootstrapper struct {
	Fallbacks []dir.Fallback // default dir.Fallbacks()
	Trusted   [][20]byte     // default dir.TrustedV3Idents()
	Link      *link.Config
	Now       func() time.Time
	// Attempts is how many fallbacks to try (default 5).
	Attempts int
}

func (b *Bootstrapper) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Result is a verified consensus and the directory it came from.
type Result struct {
	Consensus *dir.Consensus
	Raw       []byte
	Certs     []*dir.AuthCert
	// Circuit is the open one-hop directory circuit, reusable for
	// microdescriptor downloads; the caller closes it.
	Circuit  *circuit.Circuit
	Fallback dir.Fallback
}

// Consensus connects to random fallbacks until one serves a consensus that
// verifies against the trusted authorities.
func (b *Bootstrapper) Consensus(ctx context.Context) (*Result, error) {
	fbs := b.Fallbacks
	if fbs == nil {
		fbs = dir.Fallbacks()
	}
	trusted := b.Trusted
	if trusted == nil {
		trusted = dir.TrustedV3Idents()
	}
	attempts := b.Attempts
	if attempts <= 0 {
		attempts = 5
	}
	fbs = shuffle(fbs)
	var errs []error
	for i := 0; i < attempts && i < len(fbs); i++ {
		r, err := b.tryFallback(ctx, fbs[i], trusted)
		if err == nil {
			return r, nil
		}
		errs = append(errs, fmt.Errorf("fallback %s: %w", fbs[i].Nickname, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

func (b *Bootstrapper) tryFallback(ctx context.Context, fb dir.Fallback, trusted [][20]byte) (*Result, error) {
	if len(fb.ORPorts) == 0 {
		return nil, errors.New("no ORPort")
	}
	ctx1, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	conn, err := link.Dial(ctx1, link.Target{Addr: fb.ORPorts[0], RSA: fb.RSA, Ed25519: fb.Ed25519}, b.Link)
	if err != nil {
		return nil, err
	}
	ch := link.NewChannel(conn)
	circ, err := circuit.CreateFast(ctx1, ch, circuit.Params{})
	if err != nil {
		ch.Close()
		return nil, err
	}
	fail := func(err error) (*Result, error) {
		circ.Close()
		ch.Close()
		return nil, err
	}
	raw, err := Get(ctx1, circ, "/tor/status-vote/current/consensus-microdesc")
	if err != nil {
		return fail(err)
	}
	cons, err := dir.ParseConsensus(raw)
	if err != nil {
		return fail(err)
	}
	now := b.now()
	if !cons.Live(now) {
		return fail(fmt.Errorf("consensus not live at %s (valid %s to %s); check the clock",
			now.UTC().Format(time.RFC3339), cons.ValidAfter.Format(time.RFC3339), cons.ValidUntil.Format(time.RFC3339)))
	}
	var certs []*dir.AuthCert
	if missing := cons.MissingCerts(trusted, nil, now); len(missing) > 0 {
		names := make([]string, len(missing))
		for i, m := range missing {
			names[i] = m.Path()
		}
		cb, err := Get(ctx1, circ, "/tor/keys/fp-sk/"+strings.Join(names, "+"))
		if err != nil {
			return fail(err)
		}
		if certs, err = dir.ParseAuthCerts(cb); err != nil {
			return fail(err)
		}
	}
	if err := cons.Verify(trusted, certs, now); err != nil {
		return fail(err)
	}
	return &Result{Consensus: cons, Raw: raw, Certs: certs, Circuit: circ, Fallback: fb}, nil
}

// MicrodescBatch is how many microdescriptors gtor asks for per request.
const MicrodescBatch = 256

// Microdescs downloads microdescriptors by digest over circ. Descriptors
// whose digest was not requested are discarded, so a directory cannot
// inject relays.
func Microdescs(ctx context.Context, circ *circuit.Circuit, want [][32]byte) ([]*dir.Microdesc, error) {
	need := map[[32]byte]bool{}
	for _, d := range want {
		need[d] = true
	}
	var out []*dir.Microdesc
	for start := 0; start < len(want); start += MicrodescBatch {
		end := min(start+MicrodescBatch, len(want))
		parts := make([]string, 0, end-start)
		for _, d := range want[start:end] {
			parts = append(parts, base64.RawStdEncoding.EncodeToString(d[:]))
		}
		b, err := Get(ctx, circ, "/tor/micro/d/"+strings.Join(parts, "-"))
		if err != nil {
			return out, err
		}
		mds, err := dir.ParseMicrodescs(b)
		if err != nil {
			return out, err
		}
		for _, m := range mds {
			if need[m.Digest] {
				delete(need, m.Digest)
				out = append(out, m)
			}
		}
	}
	return out, nil
}

func shuffle[T any](in []T) []T {
	out := append([]T(nil), in...)
	for i := len(out) - 1; i > 0; i-- {
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return out
}
