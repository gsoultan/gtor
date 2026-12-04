// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package dir

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AuthCert is a directory authority key certificate (dir-spec §3.1): the
// authority's long-term identity key certifying a medium-term signing key
// that signs consensus documents.
type AuthCert struct {
	Fingerprint [20]byte // SHA-1 of the DER identity key
	Published   time.Time
	Expires     time.Time
	IdentityKey *rsa.PublicKey
	SigningKey  *rsa.PublicKey
	// SigningKeyDigest is the SHA-1 of the DER signing key, as named by
	// directory-signature lines.
	SigningKeyDigest [20]byte
	// Raw is the certificate as received, for caching.
	Raw []byte
}

// ParseAuthCerts parses and verifies a concatenation of key certificates
// (the body of /tor/keys/... responses). Each certificate's self-signature
// and cross-certificate are checked; expiry is left to the caller.
func ParseAuthCerts(doc []byte) ([]*AuthCert, error) {
	const start = "dir-key-certificate-version "
	var out []*AuthCert
	for len(doc) > 0 {
		i := bytes.Index(doc, []byte(start))
		if i < 0 {
			break
		}
		doc = doc[i:]
		next := bytes.Index(doc[len(start):], []byte("\n"+start))
		var one []byte
		if next < 0 {
			one, doc = doc, nil
		} else {
			one, doc = doc[:len(start)+next+1], doc[len(start)+next+1:]
		}
		c, err := ParseAuthCert(one)
		if err != nil {
			return out, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("dir: no authority certificates")
	}
	return out, nil
}

// ParseAuthCert parses and verifies one key certificate.
func ParseAuthCert(doc []byte) (*AuthCert, error) {
	if len(doc) > 64<<10 {
		return nil, errors.New("dir: authority certificate too large")
	}
	if !bytes.HasPrefix(doc, []byte("dir-key-certificate-version 3\n")) {
		return nil, errors.New("dir: not a v3 authority key certificate")
	}
	c := &AuthCert{Raw: append([]byte(nil), doc...)}
	var fp, crossSig, certSig []byte
	var idDER, signDER []byte
	seen := map[string]bool{}
	rest := doc
	for len(rest) > 0 {
		lineStart := len(doc) - len(rest)
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return nil, errors.New("dir: authority certificate not newline-terminated")
		}
		line := string(rest[:nl])
		rest = rest[nl+1:]
		kw, args, _ := strings.Cut(line, " ")
		if kw == "" || strings.HasPrefix(kw, "-----") {
			return nil, fmt.Errorf("dir: authority certificate: unexpected %q", line)
		}
		once := map[string]bool{"fingerprint": true, "dir-key-published": true, "dir-key-expires": true,
			"dir-identity-key": true, "dir-signing-key": true, "dir-key-crosscert": true, "dir-key-certification": true}
		if once[kw] {
			if seen[kw] {
				return nil, fmt.Errorf("dir: authority certificate: duplicate %s", kw)
			}
			seen[kw] = true
		}
		var obj *pem.Block
		if bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			var r []byte
			obj, r = pem.Decode(rest)
			if obj == nil {
				return nil, fmt.Errorf("dir: authority certificate: bad object after %s", kw)
			}
			rest = r
		}
		switch kw {
		case "fingerprint":
			b, err := hex.DecodeString(strings.ReplaceAll(args, " ", ""))
			if err != nil || len(b) != 20 {
				return nil, errors.New("dir: authority certificate: bad fingerprint")
			}
			fp = b
		case "dir-key-published", "dir-key-expires":
			t, err := time.Parse(timeLayout, args)
			if err != nil {
				return nil, fmt.Errorf("dir: authority certificate: %s: %v", kw, err)
			}
			if kw == "dir-key-published" {
				c.Published = t
			} else {
				c.Expires = t
			}
		case "dir-identity-key", "dir-signing-key":
			if obj == nil || obj.Type != "RSA PUBLIC KEY" {
				return nil, fmt.Errorf("dir: authority certificate: %s lacks an RSA key", kw)
			}
			k, err := x509.ParsePKCS1PublicKey(obj.Bytes)
			if err != nil || k.N.BitLen() < 1024 {
				return nil, fmt.Errorf("dir: authority certificate: bad %s", kw)
			}
			if kw == "dir-identity-key" {
				c.IdentityKey, idDER = k, obj.Bytes
			} else {
				c.SigningKey, signDER = k, obj.Bytes
			}
		case "dir-key-crosscert":
			if obj == nil || (obj.Type != "ID SIGNATURE" && obj.Type != "SIGNATURE") {
				return nil, errors.New("dir: authority certificate: bad dir-key-crosscert")
			}
			crossSig = obj.Bytes
		case "dir-key-certification":
			if obj == nil || obj.Type != "SIGNATURE" {
				return nil, errors.New("dir: authority certificate: bad dir-key-certification")
			}
			certSig = obj.Bytes
			signed := sha1.Sum(doc[:lineStart+len(line)+1])
			if c.IdentityKey == nil {
				return nil, errors.New("dir: authority certificate: certification before identity key")
			}
			if err := rsa.VerifyPKCS1v15(c.IdentityKey, crypto.Hash(0), signed[:], certSig); err != nil {
				return nil, errors.New("dir: authority certificate: bad certification signature")
			}
			if len(bytes.TrimSpace(rest)) != 0 {
				return nil, errors.New("dir: authority certificate: data after certification")
			}
			rest = nil
		}
	}
	for _, k := range []string{"fingerprint", "dir-key-published", "dir-key-expires", "dir-identity-key", "dir-signing-key", "dir-key-crosscert", "dir-key-certification"} {
		if !seen[k] {
			return nil, fmt.Errorf("dir: authority certificate: missing %s", k)
		}
	}
	c.Fingerprint = sha1.Sum(idDER)
	if !bytes.Equal(fp, c.Fingerprint[:]) {
		return nil, errors.New("dir: authority certificate: fingerprint does not match identity key")
	}
	if err := rsa.VerifyPKCS1v15(c.SigningKey, crypto.Hash(0), c.Fingerprint[:], crossSig); err != nil {
		return nil, errors.New("dir: authority certificate: bad cross-certificate")
	}
	c.SigningKeyDigest = sha1.Sum(signDER)
	return c, nil
}

// Valid reports whether the certificate is in force at now.
func (c *AuthCert) Valid(now time.Time) bool {
	return !now.Before(c.Published.Add(-24*time.Hour)) && now.Before(c.Expires)
}
