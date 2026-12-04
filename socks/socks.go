// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package socks is a SOCKS5 front end (RFC 1928, RFC 1929) for a Tor
// client, with the Tor extensions in socks-extensions.txt: streams are
// isolated by SOCKS username and password (IsolateSOCKSAuth), hostnames are
// passed to the exit unresolved, and onion-service failures are reported
// with the extended reply codes of proposal 304 (0xF0-0xF7).
//
// SOCKS4 and SOCKS4a are refused: they cannot carry isolation credentials
// and SOCKS4 leaks DNS by design.
package socks

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/gsoultan/gtor/circuit"
	"github.com/gsoultan/gtor/hs"
	"github.com/gsoultan/gtor/onion"
)

// Dialer opens isolated streams; *gtor.Client implements it.
type Dialer interface {
	DialIsolated(ctx context.Context, iso, network, addr string) (net.Conn, error)
}

// Reply codes (RFC 1928 §6, socks-extensions §3, proposal 304).
const (
	ReplySucceeded           = 0x00
	ReplyGeneralFailure      = 0x01
	ReplyNotAllowed          = 0x02
	ReplyNetworkUnreachable  = 0x03
	ReplyHostUnreachable     = 0x04
	ReplyConnectionRefused   = 0x05
	ReplyTTLExpired          = 0x06
	ReplyCommandNotSupported = 0x07
	ReplyAddressNotSupported = 0x08
	ReplyOnionDescNotFound   = 0xF0
	ReplyOnionDescInvalid    = 0xF1
	ReplyOnionIntroFailed    = 0xF2
	ReplyOnionRendFailed     = 0xF3
	ReplyOnionMissingAuth    = 0xF4
	ReplyOnionWrongAuth      = 0xF5
	ReplyOnionBadAddress     = 0xF6
	ReplyOnionIntroTimeout   = 0xF7
)

// Server serves SOCKS5 on a listener.
type Server struct {
	Dialer Dialer
	// HandshakeTimeout bounds the SOCKS negotiation (default 30s).
	HandshakeTimeout time.Duration
	// DialTimeout bounds building the stream (default 2m, like C tor's
	// SocksTimeout).
	DialTimeout time.Duration
	// Logf, if set, receives one line per failed request (never the
	// destination, to keep logs safe).
	Logf func(format string, args ...any)

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

// ListenAndServe listens on addr (e.g. "127.0.0.1:9050") and serves.
func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts connections until the listener is closed.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		ln.Close()
		return net.ErrClosed
	}
	s.ln = ln
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.mu.Unlock()
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return net.ErrClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		if !s.track(c, true) {
			c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.track(c, false)
			s.handle(c)
		}()
	}
}

func (s *Server) track(c net.Conn, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		if s.closed {
			return false
		}
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
	return true
}

// Close stops the listener and every open connection.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		s.ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

// Request is a parsed SOCKS5 request.
type Request struct {
	User, Pass string
	Host       string // hostname or IP literal
	Port       uint16
}

// Isolation returns the isolation key: streams with different credentials
// never share a circuit.
func (r Request) Isolation() string {
	if r.User == "" && r.Pass == "" {
		return ""
	}
	return "socks:" + strconv.Itoa(len(r.User)) + ":" + r.User + r.Pass
}

var (
	errVersion = errors.New("socks: not SOCKS5")
	errMethod  = errors.New("socks: no acceptable auth method")
)

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	ht := s.HandshakeTimeout
	if ht == 0 {
		ht = 30 * time.Second
	}
	c.SetDeadline(time.Now().Add(ht))
	br := bufio.NewReader(c)
	req, code, err := Handshake(br, c)
	if err != nil {
		if code != 0 {
			writeReply(c, code)
		}
		s.logf("socks: handshake: %v", err)
		return
	}
	dt := s.DialTimeout
	if dt == 0 {
		dt = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), dt)
	up, err := s.Dialer.DialIsolated(ctx, req.Isolation(), "tcp", net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port))))
	cancel()
	if err != nil {
		writeReply(c, ReplyCode(err))
		s.logf("socks: connect failed: %v", err)
		return
	}
	defer up.Close()
	if err := writeReply(c, ReplySucceeded); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		// Bytes the client sent after the request are already buffered.
		// Tor streams are not half-closed by clients: when the application
		// stops sending, the stream ends (as in C tor).
		io.Copy(up, br)
		up.Close()
		close(done)
	}()
	io.Copy(c, up)
	c.Close()
	up.Close()
	<-done
}

// Handshake runs the SOCKS5 negotiation on r/w and returns the request. On
// error, code is the reply to send (0 if none should be sent).
func Handshake(r *bufio.Reader, w io.Writer) (Request, byte, error) {
	var req Request
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return req, 0, err
	}
	if hdr[0] != 5 {
		return req, 0, errVersion
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(r, methods); err != nil {
		return req, 0, err
	}
	var hasNone, hasUser bool
	for _, m := range methods {
		hasNone = hasNone || m == 0
		hasUser = hasUser || m == 2
	}
	switch {
	case hasUser:
		if _, err := w.Write([]byte{5, 2}); err != nil {
			return req, 0, err
		}
		// RFC 1929 sub-negotiation; any credentials are accepted, they only
		// select the isolation group.
		b := make([]byte, 2)
		if _, err := io.ReadFull(r, b); err != nil {
			return req, 0, err
		}
		if b[0] != 1 {
			return req, 0, errors.New("socks: bad auth version")
		}
		u := make([]byte, b[1])
		if _, err := io.ReadFull(r, u); err != nil {
			return req, 0, err
		}
		pl, err := r.ReadByte()
		if err != nil {
			return req, 0, err
		}
		p := make([]byte, pl)
		if _, err := io.ReadFull(r, p); err != nil {
			return req, 0, err
		}
		req.User, req.Pass = string(u), string(p)
		if _, err := w.Write([]byte{1, 0}); err != nil {
			return req, 0, err
		}
	case hasNone:
		if _, err := w.Write([]byte{5, 0}); err != nil {
			return req, 0, err
		}
	default:
		w.Write([]byte{5, 0xFF})
		return req, 0, errMethod
	}
	rh := make([]byte, 4)
	if _, err := io.ReadFull(r, rh); err != nil {
		return req, 0, err
	}
	if rh[0] != 5 {
		return req, ReplyGeneralFailure, errVersion
	}
	switch rh[3] {
	case 1:
		a := make([]byte, 4)
		if _, err := io.ReadFull(r, a); err != nil {
			return req, 0, err
		}
		req.Host = netip.AddrFrom4([4]byte(a)).String()
	case 4:
		a := make([]byte, 16)
		if _, err := io.ReadFull(r, a); err != nil {
			return req, 0, err
		}
		req.Host = netip.AddrFrom16([16]byte(a)).String()
	case 3:
		l, err := r.ReadByte()
		if err != nil {
			return req, 0, err
		}
		h := make([]byte, l)
		if _, err := io.ReadFull(r, h); err != nil {
			return req, 0, err
		}
		if l == 0 {
			return req, ReplyAddressNotSupported, errors.New("socks: empty hostname")
		}
		req.Host = string(h)
	default:
		return req, ReplyAddressNotSupported, errors.New("socks: unsupported address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return req, 0, err
	}
	req.Port = binary.BigEndian.Uint16(pb)
	if rh[1] != 1 {
		// BIND, UDP ASSOCIATE and Tor's RESOLVE (0xF0) are not offered.
		return req, ReplyCommandNotSupported, errors.New("socks: only CONNECT is supported")
	}
	if req.Port == 0 {
		return req, ReplyGeneralFailure, errors.New("socks: port 0")
	}
	return req, 0, nil
}

func writeReply(w io.Writer, code byte) error {
	_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

// ReplyCode maps a dial error to a SOCKS5 reply code.
func ReplyCode(err error) byte {
	var end *circuit.EndError
	switch {
	case errors.Is(err, onion.ErrBadAddress):
		return ReplyOnionBadAddress
	case errors.Is(err, hs.ErrClientAuth):
		return ReplyOnionMissingAuth
	case errors.Is(err, hs.ErrDescriptorNotFound):
		return ReplyOnionDescNotFound
	case errors.Is(err, hs.ErrDescriptor):
		return ReplyOnionDescInvalid
	case errors.Is(err, hs.ErrUnreachable):
		if errors.Is(err, context.DeadlineExceeded) {
			return ReplyOnionIntroTimeout
		}
		return ReplyOnionIntroFailed
	case errors.As(err, &end):
		switch end.Reason {
		case circuit.EndExitPolicy:
			return ReplyNotAllowed
		case circuit.EndConnectRefused:
			return ReplyConnectionRefused
		case circuit.EndResolveFailed:
			return ReplyHostUnreachable
		case circuit.EndNoRoute:
			return ReplyNetworkUnreachable
		case circuit.EndTimeout:
			return ReplyTTLExpired
		}
	case errors.Is(err, context.DeadlineExceeded):
		return ReplyTTLExpired
	}
	return ReplyGeneralFailure
}
