// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package onionsvc runs a minimal v3 onion service on a testnet network.
package onionsvc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/curve25519"

	"github.com/gsoultan/gtor/cell"
	"github.com/gsoultan/gtor/cert"
	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/crypto/hsntor"
	"github.com/gsoultan/gtor/crypto/relaycrypto"
	"github.com/gsoultan/gtor/dir"
	"github.com/gsoultan/gtor/hs"
	"github.com/gsoultan/gtor/internal/testnet"
	"github.com/gsoultan/gtor/link"
	"github.com/gsoultan/gtor/onion"
)

// OnionService is a minimal v3 onion service for tests: it publishes a
// real descriptor, keeps one introduction point and answers introductions
// with a rendezvous, then echoes every stream.
type OnionService struct {
	Addr          onion.Address
	nw            *testnet.Network
	id            ed25519.PrivateKey
	auth          ed25519.PrivateKey
	encSec        [32]byte
	encPub        [32]byte
	subcred       [32]byte
	intro         *circuit.Circuit
	ctx           context.Context
	cancel        context.CancelFunc
	mu            sync.Mutex
	errs          []error
	introductions int
}

// Errors returns the errors the service hit.
func (s *OnionService) Errors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.errs...)
}

// Introductions counts INTRODUCE2 cells handled.
func (s *OnionService) Introductions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.introductions
}

// signBlinded makes an Ed25519 signature with a blinded secret scalar.
func signBlinded(scalar, pub [32]byte, msg []byte) []byte {
	a, _ := edwards25519.NewScalar().SetCanonicalBytes(scalar[:])
	var nonce [64]byte
	rand.Read(nonce[:32])
	h := sha512.New()
	h.Write(nonce[:32])
	h.Write(msg)
	r, _ := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	R := new(edwards25519.Point).ScalarBaseMult(r)
	k := sha512.New()
	k.Write(R.Bytes())
	k.Write(pub[:])
	k.Write(msg)
	kk, _ := edwards25519.NewScalar().SetUniformBytes(k.Sum(nil))
	S := edwards25519.NewScalar().MultiplyAdd(kk, a, r)
	return append(R.Bytes(), S.Bytes()...)
}

func certPEM(b []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "ED25519 CERT", Bytes: b}))
}

func msgPEM(b []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "MESSAGE", Bytes: b}))
}

// Start starts a service on the network, with relay index
// introIdx as its introduction point.
func Start(nw *testnet.Network, introIdx int) (*OnionService, error) {
	_, id, _ := ed25519.GenerateKey(rand.Reader)
	_, auth, _ := ed25519.GenerateKey(rand.Reader)
	s := &OnionService{nw: nw, id: id, auth: auth}
	copy(s.Addr.PublicKey[:], id.Public().(ed25519.PublicKey))
	rand.Read(s.encSec[:])
	pub, _ := curve25519.X25519(s.encSec[:], curve25519.Basepoint)
	copy(s.encPub[:], pub)
	s.ctx, s.cancel = context.WithCancel(context.Background())

	cons, err := dir.ParseConsensus([]byte(nw.Consensus))
	if err != nil {
		return nil, err
	}
	ring := hs.RingFor(cons)
	blinded, err := s.Addr.BlindedPublicKey(ring.Period, ring.Length)
	if err != nil {
		return nil, err
	}
	scalar, err := onion.BlindPrivateKey(id, ring.Period, ring.Length)
	if err != nil {
		return nil, err
	}
	s.subcred = s.Addr.Subcredential(blinded)

	// Introduction circuit: relay 0, then the intro point.
	ip := nw.Relays[introIdx]
	circ, err := s.circuitTo(ip.ExtendTarget())
	if err != nil {
		return nil, fmt.Errorf("intro circuit: %w", err)
	}
	s.intro = circ
	authPub := auth.Public().(ed25519.PublicKey)
	est := append([]byte{2, 0, 32}, authPub...)
	est = append(est, 0)
	est = append(est, make([]byte, 32)...)
	est = append(est, 0, 64)
	est = append(est, make([]byte, 64)...)
	last := circ.Len() - 1
	if err := circ.Send(last, cell.RelayCell{Command: cell.RelayEstablishIntro, Data: est}); err != nil {
		return nil, err
	}
	if _, rc, err := circ.Recv(s.ctx); err != nil || rc.Command != cell.RelayIntroEstablished {
		return nil, fmt.Errorf("ESTABLISH_INTRO: %v %v", rc.Command, err)
	}

	// Descriptor.
	_, descSign, _ := ed25519.GenerateKey(rand.Reader)
	var dsPub [32]byte
	copy(dsPub[:], descSign.Public().(ed25519.PublicKey))
	exp := uint32((time.Now().Add(54*time.Hour).Unix() + 3599) / 3600)
	body := []byte{1, byte(cert.TypeHSDescSigning), 0, 0, 0, 0, 1}
	binary.BigEndian.PutUint32(body[2:6], exp)
	body = append(body, dsPub[:]...)
	body = append(body, 1, 0, 32, 4, 0)
	body = append(body, blinded[:]...)
	signingCert := append(body, signBlinded(scalar, blinded, body)...)

	var authKey [32]byte
	copy(authKey[:], authPub)
	authCert := cert.NewEd25519(cert.Ed25519Params{Type: cert.TypeHSIntroAuth, KeyType: cert.KeyEd25519, CertifiedKey: authKey, Expires: time.Now().Add(54 * time.Hour), IncludeSigner: true}, descSign)
	encCert := cert.NewEd25519(cert.Ed25519Params{Type: cert.TypeHSIntroEnc, KeyType: cert.KeyEd25519, CertifiedKey: s.encPub, Expires: time.Now().Add(54 * time.Hour), IncludeSigner: true}, descSign)
	specs, _ := ip.ExtendTarget().LinkSpecs()
	b64 := base64.StdEncoding.EncodeToString
	raw := base64.RawStdEncoding.EncodeToString
	inner := "create2-formats 2\n" +
		"introduction-point " + b64(specs) + "\n" +
		"onion-key ntor " + raw(ip.NtorPub[:]) + "\n" +
		"auth-key\n" + certPEM(authCert) +
		"enc-key ntor " + raw(s.encPub[:]) + "\n" +
		"enc-key-cert\n" + certPEM(encCert)
	const rev = 42
	var salt [16]byte
	rand.Read(salt[:])
	innerCT := hs.EncryptLayer([]byte(inner), blinded[:], s.subcred, rev, hs.InnerLayer, salt)
	var eph, cid [32]byte
	rand.Read(eph[:])
	rand.Read(cid[:])
	first := "desc-auth-type x25519\ndesc-auth-ephemeral-key " + b64(eph[:]) + "\n" +
		"auth-client " + raw(cid[:8]) + " " + raw(cid[8:24]) + " " + raw(cid[16:32]) + "\n" +
		"encrypted\n" + msgPEM(innerCT)
	firstB := []byte(first)
	if pad := len(firstB) % 10000; pad != 0 {
		firstB = append(firstB, make([]byte, 10000-pad)...)
	}
	rand.Read(salt[:])
	outerCT := hs.EncryptLayer(firstB, blinded[:], s.subcred, rev, hs.OuterLayer, salt)
	doc := "hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n" + certPEM(signingCert) +
		fmt.Sprintf("revision-counter %d\n", rev) + "superencrypted\n" + msgPEM(outerCT)
	sig := ed25519.Sign(descSign, append([]byte(hs.SigPrefix), doc...))
	doc += "signature " + raw(sig) + "\n"
	nw.PublishDescriptor(raw(blinded[:]), doc)

	go s.serve()
	return s, nil
}

// circuitTo builds relay0 -> relay1 -> target.
func (s *OnionService) circuitTo(t circuit.ExtendTarget) (*circuit.Circuit, error) {
	ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
	defer cancel()
	first := s.nw.Relays[1]
	if t.RSA == first.Link.Keys.ID().RSA {
		first = s.nw.Relays[2]
	}
	conn, err := link.Dial(ctx, first.Target(), nil)
	if err != nil {
		return nil, err
	}
	ch := link.NewChannel(conn)
	circ, err := circuit.Create(ctx, ch, first.Link.Keys.ID().RSA, first.NtorPub, circuit.Params{SendmeAcceptMinVersion: 1})
	if err != nil {
		return nil, err
	}
	if err := circ.Extend(ctx, t); err != nil {
		return nil, err
	}
	return circ, nil
}

func (s *OnionService) serve() {
	for {
		hop, rc, err := s.intro.Recv(s.ctx)
		if err != nil {
			return
		}
		if hop != s.intro.Len()-1 || rc.Command != cell.RelayIntroduce2 {
			continue
		}
		s.mu.Lock()
		s.introductions++
		s.mu.Unlock()
		go func() {
			if err := s.rendezvous(rc.Data); err != nil {
				s.mu.Lock()
				s.errs = append(s.errs, err)
				s.mu.Unlock()
			}
		}()
	}
}

func (s *OnionService) rendezvous(intro2 []byte) error {
	if len(intro2) < 20+3+32+1 {
		return errors.New("short INTRODUCE2")
	}
	n := int(intro2[55])
	p := intro2[56:]
	for i := 0; i < n; i++ {
		if len(p) < 2 || len(p) < 2+int(p[1]) {
			return errors.New("bad INTRODUCE2 extensions")
		}
		p = p[2+int(p[1]):]
	}
	header := intro2[:len(intro2)-len(p)]
	var authKey [32]byte
	copy(authKey[:], intro2[23:55])
	svc, err := hsntor.NewService(authKey, s.encSec, s.subcred)
	if err != nil {
		return err
	}
	plain, X, err := svc.OpenIntroduce(header, p)
	if err != nil {
		return fmt.Errorf("open INTRODUCE2: %w", err)
	}
	if len(plain) < 20+1+3+32+1 {
		return errors.New("short introduce plaintext")
	}
	cookie := plain[:20]
	q := plain[21:]
	if q[0] != 1 || binary.BigEndian.Uint16(q[1:3]) != 32 {
		return errors.New("unexpected onion key type")
	}
	var rpKey [32]byte
	copy(rpKey[:], q[3:35])
	specs := q[35:]
	nspec := int(specs[0])
	off := 1
	var t circuit.ExtendTarget
	for i := 0; i < nspec; i++ {
		ty, l := specs[off], int(specs[off+1])
		v := specs[off+2 : off+2+l]
		switch ty {
		case 0:
			t.Addrs = append(t.Addrs, netip.AddrPortFrom(netip.AddrFrom4([4]byte(v[:4])), binary.BigEndian.Uint16(v[4:])))
		case 2:
			copy(t.RSA[:], v)
		case 3:
			copy(t.Ed25519[:], v)
		}
		off += 2 + l
	}
	t.RawLinkSpecs = specs[:off]
	t.NtorKey = rpKey
	rend, err := s.circuitTo(t)
	if err != nil {
		return fmt.Errorf("rendezvous circuit: %w", err)
	}
	var y [32]byte
	rand.Read(y[:])
	reply, seed, err := svc.Rendezvous(y, X)
	if err != nil {
		return err
	}
	if err := rend.Send(rend.Len()-1, cell.RelayCell{Command: cell.RelayRendezvous1, Data: append(append([]byte(nil), cookie...), reply...)}); err != nil {
		return err
	}
	k := hsntor.ExpandRendKeys(seed)
	// The service's directions are the client's, swapped.
	hop, err := relaycrypto.NewOnionHop(k.Db[:], k.Df[:], k.Kb[:], k.Kf[:])
	if err != nil {
		return err
	}
	rend.AddVirtualHop(hop)
	rend.EnableAccept()
	for {
		st, err := rend.Accept(s.ctx)
		if err != nil {
			return nil
		}
		go func() { io.Copy(st, st); st.Close() }()
	}
}

// Close stops the service.
func (s *OnionService) Close() {
	s.cancel()
	if s.intro != nil {
		s.intro.Close()
	}
}
