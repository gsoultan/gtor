// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package link

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/gsoultan/gtor/cell"
	"github.com/gsoultan/gtor/cert"
)

// Relay is the responder half of the link handshake. gtor is a client; the
// responder exists so the whole stack can be tested against in-process
// relays that authenticate exactly like real ones.
type Relay struct {
	Keys *cert.RelayKeys
	TLS  tls.Certificate
}

// NewRelay creates a responder with fresh keys and a TLS link certificate.
func NewRelay(now time.Time) (*Relay, error) {
	keys, err := cert.NewRelayKeys(rand.Reader, now)
	if err != nil {
		return nil, err
	}
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "www.gtorlink.net"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pk.PublicKey, pk)
	if err != nil {
		return nil, err
	}
	return &Relay{Keys: keys, TLS: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: pk}}, nil
}

// Accept runs TLS and the responder handshake on raw.
func (r *Relay) Accept(ctx context.Context, raw net.Conn, now time.Time) (*Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
		defer raw.SetDeadline(time.Time{})
	}
	tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{r.TLS}, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	c := &Conn{raw: tc, r: bufio.NewReader(tc)}
	v, err := c.readVersions()
	if err != nil {
		return nil, err
	}
	if err := c.codec.Write(c.raw, cell.Cell{Command: cell.Versions, Payload: cell.VersionsPayload(Versions...)}); err != nil {
		return nil, err
	}
	c.Version, c.codec = v, cell.Codec{Version: v}
	certs, err := r.Keys.ResponderCerts(r.TLS.Certificate[0], now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	challenge := make([]byte, 32, 38)
	rand.Read(challenge)
	challenge = append(challenge, 0, 2, 0, 1, 0, 3) // methods: RSA-SHA256-TLSSecret, Ed25519-SHA256-RFC5705
	for _, cl := range []cell.Cell{
		{Command: cell.Certs, Payload: certs.Encode()},
		{Command: cell.AuthChallenge, Payload: challenge},
		{Command: cell.Netinfo, Payload: NetinfoPayload(now, remoteAddr(raw), nil)},
	} {
		if err := c.WriteCell(cl); err != nil {
			return nil, err
		}
	}
	for {
		cl, err := c.ReadCell()
		if err != nil {
			return nil, err
		}
		switch cl.Command {
		case cell.Padding, cell.VPadding:
		case cell.Netinfo:
			c.Peer = cert.RelayIdentity{} // the client is anonymous
			return c, nil
		case cell.Certs, cell.Authenticate:
			return nil, errors.New("link: client authentication is not supported by the test relay")
		default:
			return nil, fmt.Errorf("link: unexpected %s from client", cl.Command)
		}
	}
}
