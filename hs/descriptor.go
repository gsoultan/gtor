// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package hs is the client side of v3 onion services (rend-spec-v3):
// finding the responsible HSDirs, fetching and decrypting descriptors, and
// the introduction and rendezvous protocols.
package hs

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/sha3"

	"github.com/gsoultan/gtor/cert"
	"github.com/gsoultan/gtor/crypto/hsntor"
)

// MaxDescriptorSize is the HSDir limit (rend-spec-v3 §2.4).
const MaxDescriptorSize = 50 << 10

const (
	sigPrefix      = "Tor onion service descriptor sig v3"
	constOuter     = "hsdir-superencrypted-data"
	constInner     = "hsdir-encrypted-data"
	saltLen        = 16
	macLen         = 32
	keyLen, ivLen  = 32, 16
	maxIntroPoints = 20
)

// IntroPoint is one introduction point from a descriptor.
type IntroPoint struct {
	// LinkSpecs is the link specifier block (NSPEC and specifiers) to send
	// verbatim in EXTEND2.
	LinkSpecs []byte
	RSA       [20]byte // legacy identity from the link specifiers
	OnionKey  [32]byte // ntor key of the intro relay
	AuthKey   [32]byte // KP_hs_ipt_sid
	EncKey    [32]byte // KP_hss_ntor
}

// Descriptor is a verified, decrypted onion service descriptor.
type Descriptor struct {
	Lifetime          time.Duration
	Revision          uint64
	SigningKey        [32]byte
	Create2Formats    []int
	IntroAuthRequired []string
	SingleOnion       bool
	IntroPoints       []IntroPoint
}

// Errors.
var (
	ErrDescriptor = errors.New("hs: malformed descriptor")
	ErrClientAuth = errors.New("hs: descriptor requires client authorization")
)

// keys derives SECRET_KEY, SECRET_IV and MAC_KEY (rend-spec-v3 §2.5.3).
func keys(secret []byte, subcred [32]byte, revision uint64, salt []byte, constant string) (k, iv, mac []byte) {
	sh := sha3.NewShake256()
	sh.Write(secret)
	sh.Write(subcred[:])
	var rc [8]byte
	binary.BigEndian.PutUint64(rc[:], revision)
	sh.Write(rc[:])
	sh.Write(salt)
	sh.Write([]byte(constant))
	out := make([]byte, keyLen+ivLen+macLen)
	sh.Read(out)
	return out[:keyLen], out[keyLen : keyLen+ivLen], out[keyLen+ivLen:]
}

func dmac(macKey, salt, ct []byte) []byte {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(salt)))
	msg := append(append(append([]byte(nil), l[:]...), salt...), ct...)
	return hsntor.MAC(macKey, msg)
}

func ctr(k, iv, in []byte) []byte {
	blk, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	out := make([]byte, len(in))
	cipher.NewCTR(blk, iv).XORKeyStream(out, in)
	return out
}

// decryptLayer opens SALT | ENCRYPTED | MAC.
func decryptLayer(blob, secret []byte, subcred [32]byte, revision uint64, constant string) ([]byte, error) {
	if len(blob) < saltLen+macLen {
		return nil, ErrDescriptor
	}
	salt, ct, mac := blob[:saltLen], blob[saltLen:len(blob)-macLen], blob[len(blob)-macLen:]
	k, iv, mk := keys(secret, subcred, revision, salt, constant)
	if subtle.ConstantTimeCompare(dmac(mk, salt, ct), mac) != 1 {
		return nil, fmt.Errorf("%w: layer MAC mismatch (wrong address or subcredential?)", ErrDescriptor)
	}
	return ctr(k, iv, ct), nil
}

// EncryptLayer is the inverse of the client's decryption, for services and
// tests: it returns SALT | ENCRYPTED | MAC.
func EncryptLayer(plain, secret []byte, subcred [32]byte, revision uint64, constant string, salt [16]byte) []byte {
	k, iv, mk := keys(secret, subcred, revision, salt[:], constant)
	ct := ctr(k, iv, plain)
	out := append(append([]byte(nil), salt[:]...), ct...)
	return append(out, dmac(mk, salt[:], ct)...)
}

// Layer constants, exported for services and tests.
const (
	OuterLayer = constOuter
	InnerLayer = constInner
	SigPrefix  = sigPrefix
)

// item is one keyword line with an optional object.
type item struct {
	kw   string
	args []string
	obj  *pem.Block
}

func items(doc []byte) ([]item, error) {
	var out []item
	rest := doc
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		var line []byte
		if nl < 0 {
			line, rest = rest, nil
		} else {
			line, rest = rest[:nl], rest[nl+1:]
		}
		line = bytes.TrimRight(line, "\x00")
		f := strings.Fields(string(line))
		if len(f) == 0 {
			continue
		}
		it := item{kw: f[0], args: f[1:]}
		if bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			blk, r := pem.Decode(rest)
			if blk == nil {
				// Tor omits the final newline after END; pem needs it.
				blk, r = pem.Decode(append(append([]byte(nil), rest...), '\n'))
				if blk == nil {
					return nil, fmt.Errorf("%w: bad object after %s", ErrDescriptor, it.kw)
				}
			}
			it.obj, rest = blk, r
		}
		out = append(out, it)
	}
	return out, nil
}

// ParseDescriptor verifies and decrypts a descriptor fetched for blinded
// key blinded with subcredential subcred.
func ParseDescriptor(doc []byte, blinded, subcred [32]byte, now time.Time) (*Descriptor, error) {
	return ParseDescriptorAuth(doc, blinded, subcred, nil, now)
}

// ParseDescriptorAuth is ParseDescriptor for services that use client
// authorization (C tor uses a 16-byte descriptor cookie): clientKey is the
// client's x25519 secret key
// (KS_hsc_desc_enc, rend-spec-v3 §2.5.1.2), or nil.
func ParseDescriptorAuth(doc []byte, blinded, subcred [32]byte, clientKey *[32]byte, now time.Time) (*Descriptor, error) {
	if len(doc) > MaxDescriptorSize {
		return nil, fmt.Errorf("%w: too large", ErrDescriptor)
	}
	if !bytes.HasPrefix(doc, []byte("hs-descriptor 3\n")) {
		return nil, fmt.Errorf("%w: not a v3 descriptor", ErrDescriptor)
	}
	sigAt := bytes.LastIndex(doc, []byte("\nsignature "))
	if sigAt < 0 {
		return nil, fmt.Errorf("%w: no signature", ErrDescriptor)
	}
	signed := doc[:sigAt+1]
	its, err := items(doc)
	if err != nil {
		return nil, err
	}
	d := &Descriptor{}
	var super []byte
	var sig []byte
	var signingCert *cert.Ed25519Cert
	seen := map[string]int{}
	for _, it := range its {
		seen[it.kw]++
		switch it.kw {
		case "descriptor-lifetime":
			m, err := strconv.Atoi(arg(it))
			if err != nil || m < 30 || m > 720 {
				return nil, fmt.Errorf("%w: descriptor-lifetime", ErrDescriptor)
			}
			d.Lifetime = time.Duration(m) * time.Minute
		case "descriptor-signing-key-cert":
			if it.obj == nil || it.obj.Type != "ED25519 CERT" {
				return nil, fmt.Errorf("%w: signing key cert", ErrDescriptor)
			}
			if signingCert, err = cert.ParseEd25519(it.obj.Bytes); err != nil {
				return nil, err
			}
		case "revision-counter":
			if d.Revision, err = strconv.ParseUint(arg(it), 10, 64); err != nil {
				return nil, fmt.Errorf("%w: revision-counter", ErrDescriptor)
			}
		case "superencrypted":
			if it.obj == nil || it.obj.Type != "MESSAGE" {
				return nil, fmt.Errorf("%w: superencrypted", ErrDescriptor)
			}
			super = it.obj.Bytes
		case "signature":
			if sig, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(arg(it), "=")); err != nil || len(sig) != ed25519.SignatureSize {
				return nil, fmt.Errorf("%w: signature", ErrDescriptor)
			}
		}
	}
	for _, k := range []string{"descriptor-lifetime", "descriptor-signing-key-cert", "revision-counter", "superencrypted", "signature"} {
		if seen[k] != 1 {
			return nil, fmt.Errorf("%w: need exactly one %s", ErrDescriptor, k)
		}
	}
	// The signing key is certified by the blinded key for this period.
	if signingCert.Type != cert.TypeHSDescSigning || signingCert.SignedWith == nil || *signingCert.SignedWith != blinded {
		return nil, fmt.Errorf("%w: signing key not certified by the blinded key", ErrDescriptor)
	}
	if err := signingCert.Verify(blinded, now); err != nil {
		return nil, fmt.Errorf("hs: descriptor signing key: %w", err)
	}
	d.SigningKey = signingCert.CertifiedKey
	if !ed25519.Verify(d.SigningKey[:], append([]byte(sigPrefix), signed...), sig) {
		return nil, fmt.Errorf("%w: bad descriptor signature", ErrDescriptor)
	}

	first, err := decryptLayer(super, blinded[:], subcred, d.Revision, constOuter)
	if err != nil {
		return nil, err
	}
	fits, err := items(bytes.TrimRight(first, "\x00"))
	if err != nil {
		return nil, err
	}
	var inner []byte
	var ephemeral [32]byte
	type authClient struct{ id, iv, cookie []byte }
	var clients []authClient
	for _, it := range fits {
		switch it.kw {
		case "encrypted":
			if it.obj != nil && it.obj.Type == "MESSAGE" {
				inner = it.obj.Bytes
			}
		case "desc-auth-ephemeral-key":
			ephemeral, _ = b64key(arg(it))
		case "auth-client":
			if len(it.args) == 3 {
				id, e1 := base64.RawStdEncoding.DecodeString(strings.TrimRight(it.args[0], "="))
				iv, e2 := base64.RawStdEncoding.DecodeString(strings.TrimRight(it.args[1], "="))
				ck, e3 := base64.RawStdEncoding.DecodeString(strings.TrimRight(it.args[2], "="))
				if e1 == nil && e2 == nil && e3 == nil && len(id) == 8 && len(iv) == 16 && (len(ck) == 16 || len(ck) == 32) {
					clients = append(clients, authClient{id, iv, ck})
				}
			}
		}
	}
	if inner == nil {
		return nil, fmt.Errorf("%w: no encrypted layer", ErrDescriptor)
	}
	secret := blinded[:]
	if clientKey != nil {
		seed, err := curve25519.X25519(clientKey[:], ephemeral[:])
		if err != nil {
			return nil, ErrClientAuth
		}
		sh := sha3.NewShake256()
		sh.Write(subcred[:])
		sh.Write(seed)
		ks := make([]byte, 40)
		sh.Read(ks)
		for _, c := range clients {
			if subtle.ConstantTimeCompare(c.id, ks[:8]) == 1 {
				cookie := ctr(ks[8:], c.iv, c.cookie)
				secret = append(append([]byte(nil), blinded[:]...), cookie...)
				break
			}
		}
	}
	second, err := decryptLayer(inner, secret, subcred, d.Revision, constInner)
	if err != nil {
		// Without client auth the inner layer uses only the blinded key;
		// a MAC failure here means the service requires authorization.
		return nil, ErrClientAuth
	}
	if err := d.parseInner(second); err != nil {
		return nil, err
	}
	return d, nil
}

func arg(it item) string {
	if len(it.args) == 0 {
		return ""
	}
	return it.args[0]
}

func b64key(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(b) != 32 {
		return k, ErrDescriptor
	}
	copy(k[:], b)
	return k, nil
}

func (d *Descriptor) parseInner(doc []byte) error {
	its, err := items(doc)
	if err != nil {
		return err
	}
	var cur *IntroPoint
	finish := func() error {
		if cur == nil {
			return nil
		}
		if cur.AuthKey == ([32]byte{}) || cur.EncKey == ([32]byte{}) || cur.OnionKey == ([32]byte{}) || cur.RSA == ([20]byte{}) {
			return fmt.Errorf("%w: incomplete introduction point", ErrDescriptor)
		}
		d.IntroPoints = append(d.IntroPoints, *cur)
		cur = nil
		return nil
	}
	for _, it := range its {
		switch it.kw {
		case "create2-formats":
			for _, a := range it.args {
				if n, err := strconv.Atoi(a); err == nil {
					d.Create2Formats = append(d.Create2Formats, n)
				}
			}
		case "intro-auth-required":
			d.IntroAuthRequired = it.args
		case "single-onion-service":
			d.SingleOnion = true
		case "introduction-point":
			if err := finish(); err != nil {
				return err
			}
			if len(d.IntroPoints) >= maxIntroPoints {
				return nil
			}
			ls, err := base64.StdEncoding.DecodeString(arg(it))
			if err != nil {
				if ls, err = base64.RawStdEncoding.DecodeString(arg(it)); err != nil {
					return fmt.Errorf("%w: link specifiers", ErrDescriptor)
				}
			}
			cur = &IntroPoint{LinkSpecs: ls}
			if cur.RSA, err = legacyID(ls); err != nil {
				return err
			}
		case "onion-key":
			if cur != nil && len(it.args) == 2 && it.args[0] == "ntor" {
				if cur.OnionKey, err = b64key(it.args[1]); err != nil {
					return err
				}
			}
		case "enc-key":
			if cur != nil && len(it.args) == 2 && it.args[0] == "ntor" {
				if cur.EncKey, err = b64key(it.args[1]); err != nil {
					return err
				}
			}
		case "auth-key":
			if cur != nil {
				if it.obj == nil {
					return fmt.Errorf("%w: auth-key", ErrDescriptor)
				}
				c, err := cert.ParseEd25519(it.obj.Bytes)
				if err != nil || c.Type != cert.TypeHSIntroAuth {
					return fmt.Errorf("%w: auth-key cert", ErrDescriptor)
				}
				cur.AuthKey = c.CertifiedKey
			}
		}
	}
	if err := finish(); err != nil {
		return err
	}
	ntor := false
	for _, f := range d.Create2Formats {
		ntor = ntor || f == 2
	}
	if !ntor {
		return fmt.Errorf("%w: service does not support ntor", ErrDescriptor)
	}
	if len(d.IntroPoints) == 0 {
		return fmt.Errorf("%w: no introduction points", ErrDescriptor)
	}
	return nil
}

// legacyID finds the RSA identity (type 2) in a link specifier block.
func legacyID(ls []byte) ([20]byte, error) {
	var id [20]byte
	if len(ls) < 1 {
		return id, ErrDescriptor
	}
	n, p := int(ls[0]), ls[1:]
	found := false
	for i := 0; i < n; i++ {
		if len(p) < 2 || len(p) < 2+int(p[1]) {
			return id, fmt.Errorf("%w: truncated link specifier", ErrDescriptor)
		}
		if p[0] == 2 && p[1] == 20 {
			copy(id[:], p[2:22])
			found = true
		}
		p = p[2+int(p[1]):]
	}
	if !found {
		return id, fmt.Errorf("%w: introduction point without legacy identity", ErrDescriptor)
	}
	return id, nil
}
