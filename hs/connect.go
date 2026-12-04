// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package hs

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/gsoultan/gtor/cell"
	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/crypto/hsntor"
	"github.com/gsoultan/gtor/crypto/relaycrypto"
	"github.com/gsoultan/gtor/dirclient"
	"github.com/gsoultan/gtor/onion"
	"github.com/gsoultan/gtor/path"
)

// Builder builds the circuits the onion-service protocol needs.
type Builder interface {
	NetDir() *path.NetDir
	Now() time.Time
	// Internal builds a fresh internal circuit (guard, layer-2 vanguard,
	// middle). With last non-nil it then extends to last, so the circuit
	// ends at that relay (HSDir or introduction point); otherwise the
	// third hop is the circuit's end (a rendezvous point). It returns the
	// relays chosen by path selection.
	Internal(ctx context.Context, last *circuit.ExtendTarget) (*circuit.Circuit, []*path.Relay, error)
}

// Client connects to onion services. It caches descriptors.
type Client struct {
	B Builder
	// ClientKeys holds x25519 client-authorization keys by address.
	ClientKeys map[string][32]byte

	mu    sync.Mutex
	descs map[[32]byte]cachedDesc
}

type cachedDesc struct {
	d       *Descriptor
	expires time.Time
	period  int64
}

// introMinPlaintext is C tor's minimum size of the INTRODUCE1 encrypted
// section (HS_CELL_INTRODUCE1_MIN_SIZE); shorter plaintexts are padded so
// cells do not leak their contents' size.
const introMinPlaintext = 246

// ErrUnreachable is returned when no introduction point worked.
var ErrUnreachable = errors.New("hs: onion service unreachable")

// ErrDescriptorNotFound is returned when no responsible HSDir had a descriptor.
var ErrDescriptorNotFound = errors.New("hs: descriptor not found")

// Dial connects to port on the onion service at addr and opens a stream.
func (c *Client) Dial(ctx context.Context, addr string, port uint16) (*circuit.Stream, error) {
	circ, err := c.Rendezvous(ctx, addr)
	if err != nil {
		return nil, err
	}
	s, err := circ.Begin(ctx, fmt.Sprintf(":%d", port))
	if err != nil {
		circ.Close()
		return nil, err
	}
	return s, nil
}

// Rendezvous runs the whole protocol and returns a circuit whose last hop
// is the onion service; open streams on it with Begin(":port").
func (c *Client) Rendezvous(ctx context.Context, addr string) (*circuit.Circuit, error) {
	a, err := onion.Parse(addr)
	if err != nil {
		return nil, err
	}
	nd := c.B.NetDir()
	if nd == nil {
		return nil, errors.New("hs: no network view")
	}
	ring := RingFor(nd.Consensus)
	blinded, err := a.BlindedPublicKey(ring.Period, ring.Length)
	if err != nil {
		return nil, err
	}
	subcred := a.Subcredential(blinded)
	desc, err := c.descriptor(ctx, a, ring, blinded, subcred)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		circ, err := c.connect(ctx, desc, subcred)
		if err == nil {
			return circ, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	// The service may have moved to new introduction points: drop the
	// cached descriptor so the next attempt refetches it.
	c.mu.Lock()
	delete(c.descs, blinded)
	c.mu.Unlock()
	return nil, fmt.Errorf("%w: %v", ErrUnreachable, lastErr)
}

func (c *Client) descriptor(ctx context.Context, a onion.Address, ring Ring, blinded, subcred [32]byte) (*Descriptor, error) {
	now := c.B.Now()
	c.mu.Lock()
	if c.descs == nil {
		c.descs = map[[32]byte]cachedDesc{}
	}
	if cd, ok := c.descs[blinded]; ok && now.Before(cd.expires) {
		c.mu.Unlock()
		return cd.d, nil
	}
	c.mu.Unlock()
	dirs := shuffle(ring.HSDirs(c.B.NetDir(), blinded))
	if len(dirs) == 0 {
		return nil, errors.New("hs: no HSDirs in the consensus")
	}
	var key *[32]byte
	if k, ok := c.ClientKeys[a.String()]; ok {
		key = &k
	}
	var errs []error
	for _, d := range dirs {
		t := d.ExtendTarget()
		circ, _, err := c.B.Internal(ctx, &t)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		doc, err := dirclient.Get(ctx, circ, "/tor/hs/3/"+base64.RawStdEncoding.EncodeToString(blinded[:]))
		circ.Close()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		desc, err := ParseDescriptorAuth(doc, blinded, subcred, key, now)
		if err != nil {
			if errors.Is(err, ErrClientAuth) {
				return nil, err
			}
			errs = append(errs, err)
			continue
		}
		c.mu.Lock()
		c.descs[blinded] = cachedDesc{d: desc, expires: now.Add(desc.Lifetime), period: ring.Period}
		c.mu.Unlock()
		return desc, nil
	}
	return nil, fmt.Errorf("%w on %d HSDirs: %w", ErrDescriptorNotFound, len(dirs), errors.Join(errs...))
}

func (c *Client) connect(ctx context.Context, desc *Descriptor, subcred [32]byte) (*circuit.Circuit, error) {
	rend, hops, err := c.B.Internal(ctx, nil)
	if err != nil {
		return nil, err
	}
	rp := hops[len(hops)-1]
	var cookie [20]byte
	rand.Read(cookie[:])
	last := rend.Len() - 1
	if err := rend.Send(last, cell.RelayCell{Command: cell.RelayEstablishRendezvous, Data: cookie[:]}); err != nil {
		rend.Close()
		return nil, err
	}
	if _, err := expect(ctx, rend, last, cell.RelayRendezvousEstablished); err != nil {
		rend.Close()
		return nil, fmt.Errorf("hs: ESTABLISH_RENDEZVOUS: %w", err)
	}
	rpSpecs, err := rp.ExtendTarget().LinkSpecs()
	if err != nil {
		rend.Close()
		return nil, err
	}
	var lastErr error
	for _, i := range perm(len(desc.IntroPoints)) {
		ip := desc.IntroPoints[i]
		hc, err := c.introduce(ctx, ip, subcred, cookie, rp.MD.NtorKey, rpSpecs)
		if err != nil {
			lastErr = err
			continue
		}
		// RENDEZVOUS2 carries HANDSHAKE_INFO = SERVER_PK | AUTH.
		wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		rc, err := expect(wctx, rend, last, cell.RelayRendezvous2)
		cancel()
		if err != nil {
			rend.Close()
			return nil, fmt.Errorf("hs: waiting for RENDEZVOUS2: %w", err)
		}
		seed, err := hc.FinishRendezvous(rc.Data)
		if err != nil {
			rend.Close()
			return nil, err
		}
		k := hsntor.ExpandRendKeys(seed)
		hop, err := relaycrypto.NewOnionHop(k.Df[:], k.Db[:], k.Kf[:], k.Kb[:])
		if err != nil {
			rend.Close()
			return nil, err
		}
		rend.AddVirtualHop(hop)
		return rend, nil
	}
	rend.Close()
	return nil, fmt.Errorf("hs: every introduction point failed: %w", lastErr)
}

// introduce sends INTRODUCE1 through a fresh circuit to ip and waits for
// INTRODUCE_ACK (rend-spec-v3 §3.2).
func (c *Client) introduce(ctx context.Context, ip IntroPoint, subcred [32]byte, cookie [20]byte, rpKey [32]byte, rpSpecs []byte) (*hsntor.Client, error) {
	t := circuit.ExtendTarget{RawLinkSpecs: ip.LinkSpecs, RSA: ip.RSA, NtorKey: ip.OnionKey}
	circ, _, err := c.B.Internal(ctx, &t)
	if err != nil {
		return nil, err
	}
	defer circ.Close()
	hc, err := hsntor.NewClient(rand.Reader, ip.AuthKey, ip.EncKey, subcred)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 20, 20+1+2+32+1)
	header = append(header, 2, 0, 32)
	header = append(header, ip.AuthKey[:]...)
	header = append(header, 0) // no extensions
	plain := append([]byte(nil), cookie[:]...)
	plain = append(plain, 0)        // no extensions
	plain = append(plain, 1, 0, 32) // ONION_KEY_TYPE ntor, length 32
	plain = append(plain, rpKey[:]...)
	plain = append(plain, rpSpecs...)
	if len(plain) < introMinPlaintext {
		plain = append(plain, make([]byte, introMinPlaintext-len(plain))...)
	}
	body := append(header, hc.SealIntroduce(header, plain)...)
	if len(body) > cell.MaxRelayData {
		return nil, errors.New("hs: INTRODUCE1 too large")
	}
	last := circ.Len() - 1
	if err := circ.Send(last, cell.RelayCell{Command: cell.RelayIntroduce1, Data: body}); err != nil {
		return nil, err
	}
	rc, err := expect(ctx, circ, last, cell.RelayIntroduceAck)
	if err != nil {
		return nil, fmt.Errorf("hs: INTRODUCE_ACK: %w", err)
	}
	if len(rc.Data) < 2 {
		return nil, errors.New("hs: short INTRODUCE_ACK")
	}
	if st := binary.BigEndian.Uint16(rc.Data); st != 0 {
		return nil, fmt.Errorf("hs: introduction point refused (status %d)", st)
	}
	return hc, nil
}

func expect(ctx context.Context, circ *circuit.Circuit, hop int, want cell.RelayCommand) (cell.RelayCell, error) {
	for {
		h, rc, err := circ.Recv(ctx)
		if err != nil {
			return rc, err
		}
		if h == hop && rc.Command == want {
			return rc, nil
		}
		if rc.Command == cell.RelayTruncated {
			return rc, errors.New("circuit truncated")
		}
	}
}

func perm(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return out
}

func shuffle(in []*path.Relay) []*path.Relay {
	out := make([]*path.Relay, len(in))
	for i, j := range perm(len(in)) {
		out[i] = in[j]
	}
	return out
}
