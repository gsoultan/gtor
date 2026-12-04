// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package testnet

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsoultan/gtor/dir"
)

// Authority is a directory authority for a test network.
type Authority struct {
	ID, Signing *rsa.PrivateKey
}

// NewAuthority generates authority keys.
func NewAuthority() (*Authority, error) {
	id, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}
	sk, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}
	return &Authority{ID: id, Signing: sk}, nil
}

// V3Ident is the authority's identity fingerprint.
func (a *Authority) V3Ident() [20]byte {
	return sha1.Sum(x509.MarshalPKCS1PublicKey(&a.ID.PublicKey))
}

func pemKey(k *rsa.PublicKey) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(k)}))
}

func sign(k *rsa.PrivateKey, digest []byte, typ string) string {
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.Hash(0), digest)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: sig}))
}

const tl = "2006-01-02 15:04:05"

// Cert returns the authority's key certificate.
func (a *Authority) Cert(now time.Time) string {
	fp := a.V3Ident()
	var b strings.Builder
	fmt.Fprintf(&b, "dir-key-certificate-version 3\nfingerprint %X\n", fp)
	fmt.Fprintf(&b, "dir-key-published %s\ndir-key-expires %s\n", now.Add(-time.Hour).UTC().Format(tl), now.Add(365*24*time.Hour).UTC().Format(tl))
	b.WriteString("dir-identity-key\n" + pemKey(&a.ID.PublicKey))
	b.WriteString("dir-signing-key\n" + pemKey(&a.Signing.PublicKey))
	b.WriteString("dir-key-crosscert\n" + sign(a.Signing, fp[:], "ID SIGNATURE"))
	b.WriteString("dir-key-certification\n")
	d := sha1.Sum([]byte(b.String()))
	b.WriteString(sign(a.ID, d[:], "SIGNATURE"))
	return b.String()
}

// Microdesc returns the microdescriptor of a relay.
func (r *Relay) Microdesc(exit bool) string {
	id := r.Link.Keys.ID()
	md := "ntor-onion-key " + base64.RawStdEncoding.EncodeToString(r.NtorPub[:]) + "\n" +
		"id ed25519 " + base64.RawStdEncoding.EncodeToString(id.Ed25519[:]) + "\n"
	if exit {
		md += "p accept 1-65535\n"
	}
	return md
}

// Network is a complete test Tor network: relays (the first ones are
// guards, the last ones exits) and an authority signing a consensus.
type Network struct {
	Auth                         *Authority
	Relays                       []*Relay
	Exits                        map[*Relay]bool
	Consensus, Certs, Microdescs string
	// ConsensusFetches counts consensus downloads.
	ConsensusFetches atomic.Int64

	mu    sync.Mutex
	descs map[string]string // onion descriptors by base64 blinded key
}

// PublishDescriptor serves an onion descriptor at /tor/hs/3/<key>.
func (nw *Network) PublishDescriptor(key, doc string) {
	nw.mu.Lock()
	nw.descs[key] = doc
	nw.mu.Unlock()
}

// Violations collects protocol errors seen by every relay.
func (nw *Network) Violations() []error {
	var out []error
	for _, r := range nw.Relays {
		out = append(out, r.Violations()...)
	}
	return out
}

// NewNetwork starts n relays; the last nExits are exits. Every relay serves
// the directory documents.
func NewNetwork(n, nExits int, now time.Time) (*Network, error) {
	auth, err := NewAuthority()
	if err != nil {
		return nil, err
	}
	nw := &Network{Auth: auth, Exits: map[*Relay]bool{}, descs: map[string]string{}}
	for i := 0; i < n; i++ {
		r, err := Start()
		if err != nil {
			nw.Close()
			return nil, err
		}
		nw.Relays = append(nw.Relays, r)
		if i >= n-nExits {
			nw.Exits[r] = true
		}
	}
	nw.build(now)
	for _, r := range nw.Relays {
		r.Dir = http.HandlerFunc(nw.serveDir)
	}
	return nw, nil
}

func (nw *Network) build(now time.Time) {
	va := now.Add(-10 * time.Minute).UTC().Truncate(time.Second)
	var b, mds strings.Builder
	b.WriteString("network-status-version 3 microdesc\nvote-status consensus\nconsensus-method 33\n")
	fmt.Fprintf(&b, "valid-after %s\nfresh-until %s\nvalid-until %s\n", va.Format(tl), va.Add(time.Hour).Format(tl), va.Add(3*time.Hour).Format(tl))
	b.WriteString("known-flags Exit Fast Guard HSDir Running Stable V2Dir Valid\n")
	b.WriteString("params circwindow=1000 sendme_accept_min_version=1\n")
	fp := nw.Auth.V3Ident()
	fmt.Fprintf(&b, "dir-source test %X 127.0.0.1 127.0.0.1 0 0\n", fp)
	for i, r := range nw.Relays {
		md := r.Microdesc(nw.Exits[r])
		mds.WriteString(md)
		d := sha256.Sum256([]byte(md))
		id := r.Link.Keys.ID()
		fmt.Fprintf(&b, "r relay%d %s %s 127.0.0.1 %d 0\n", i, base64.RawStdEncoding.EncodeToString(id.RSA[:]), va.Format(tl), r.Addr.Port())
		fmt.Fprintf(&b, "m %s\n", base64.RawStdEncoding.EncodeToString(d[:]))
		flags := "Fast Guard HSDir Running Stable V2Dir Valid"
		if nw.Exits[r] {
			flags = "Exit Fast HSDir Running Stable V2Dir Valid"
		}
		fmt.Fprintf(&b, "s %s\nw Bandwidth=%d\n", flags, 1000+i)
	}
	b.WriteString("directory-footer\nbandwidth-weights Wbd=0 Wbe=0 Wbg=4000 Wbm=10000 Wdb=10000 Web=10000 Wed=10000 Wee=10000 Weg=10000 Wem=10000 Wgb=10000 Wgd=0 Wgg=6000 Wgm=6000 Wmb=10000 Wmd=0 Wme=0 Wmg=4000 Wmm=10000\n")
	skd := sha1.Sum(x509.MarshalPKCS1PublicKey(&nw.Auth.Signing.PublicKey))
	fmt.Fprintf(&b, "directory-signature sha256 %X %X\n", fp, skd)
	signed := b.String()
	// The digest covers the document through "directory-signature "
	// (dir-spec §3.4.1), not the algorithm and key fields after it.
	signed = signed[:len(signed)-len(fmt.Sprintf("sha256 %X %X\n", fp, skd))]
	d := sha256.Sum256([]byte(signed))
	b.WriteString(sign(nw.Auth.Signing, d[:], "SIGNATURE"))
	nw.Consensus, nw.Microdescs, nw.Certs = b.String(), mds.String(), nw.Auth.Cert(now)
}

// Trusted returns the authority list for Consensus.Verify.
func (nw *Network) Trusted() [][20]byte { return [][20]byte{nw.Auth.V3Ident()} }

// Fallbacks returns the first relay as the fallback directory.
func (nw *Network) Fallbacks() []dir.Fallback {
	t := nw.Relays[0].Target()
	return []dir.Fallback{{Nickname: "relay0", RSA: t.RSA, Ed25519: t.Ed25519, ORPorts: []string{t.Addr}}}
}

func (nw *Network) serveDir(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/tor/status-vote/current/consensus-microdesc":
		nw.ConsensusFetches.Add(1)
		w.Write([]byte(nw.Consensus))
	case strings.HasPrefix(r.URL.Path, "/tor/keys/"):
		w.Write([]byte(nw.Certs))
	case strings.HasPrefix(r.URL.Path, "/tor/micro/d/"):
		w.Write([]byte(nw.Microdescs))
	case strings.HasPrefix(r.URL.Path, "/tor/hs/3/"):
		nw.mu.Lock()
		d, ok := nw.descs[strings.TrimPrefix(r.URL.Path, "/tor/hs/3/")]
		nw.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(d))
	default:
		http.NotFound(w, r)
	}
}

// Close stops every relay.
func (nw *Network) Close() {
	for _, r := range nw.Relays {
		r.Close()
	}
}

// EchoExit makes every exit relay echo connections to echo.example:7.
func (nw *Network) EchoExit() {
	for r := range nw.Exits {
		r.Exit = func(hostport string) net.Conn {
			if hostport != "echo.example:7" {
				return nil
			}
			a, b := net.Pipe()
			go func() { io.Copy(b, b); b.Close() }()
			return a
		}
	}
}
