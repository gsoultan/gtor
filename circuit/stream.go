// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package circuit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/gsoultan/gtor/cell"
)

// End reasons (tor-spec §6.3).
const (
	EndMisc           = 1
	EndResolveFailed  = 2
	EndConnectRefused = 3
	EndExitPolicy     = 4
	EndDestroy        = 5
	EndDone           = 6
	EndTimeout        = 7
	EndNoRoute        = 8
	EndHibernating    = 9
	EndInternal       = 10
	EndResourceLimit  = 11
	EndConnReset      = 12
	EndTorProtocol    = 13
	EndNotDirectory   = 14
)

// EndError reports a stream the far end closed for a reason other than DONE.
type EndError struct{ Reason byte }

func (e *EndError) Error() string { return fmt.Sprintf("circuit: stream ended (reason %d)", e.Reason) }

// Stream is a Tor stream: a reliable byte stream to the hop that opened it.
type Stream struct {
	c      *Circuit
	id     uint16
	hop    int
	target string

	pkgWin int // guarded by c.mu

	connected chan struct{}
	connData  []byte

	mu       sync.Mutex
	recv     [][]byte
	notify   chan struct{}
	delivWin int
	endErr   error // set when the far end closed
	closed   bool  // we closed
	connOnce sync.Once
	rdl, wdl time.Time // deadlines (net.Conn)
}

// ErrDeadline is returned when a read or write deadline passes; it
// satisfies net.Error with Timeout() true.
var ErrDeadline error = deadlineErr{}

type deadlineErr struct{}

func (deadlineErr) Error() string   { return "circuit: i/o timeout" }
func (deadlineErr) Timeout() bool   { return true }
func (deadlineErr) Temporary() bool { return true }

// SetReadDeadline implements net.Conn.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.rdl = t
	s.mu.Unlock()
	s.wake()
	return nil
}

// SetWriteDeadline implements net.Conn.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.wdl = t
	s.mu.Unlock()
	return nil
}

// SetDeadline implements net.Conn.
func (s *Stream) SetDeadline(t time.Time) error {
	s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

// Addr is the placeholder address of a Tor stream.
type Addr string

func (a Addr) Network() string { return "tor" }
func (a Addr) String() string  { return string(a) }

// LocalAddr implements net.Conn.
func (s *Stream) LocalAddr() net.Addr { return Addr("tor-client") }

// RemoteAddr implements net.Conn: the requested target.
func (s *Stream) RemoteAddr() net.Addr { return Addr(s.target) }

func (c *Circuit) newStream(hop int) (*Stream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.dead:
		return nil, c.err
	default:
	}
	for i := 0; i < 65536; i++ {
		id := c.nextID
		c.nextID++
		if id == 0 || c.streams[id] != nil {
			continue
		}
		s := &Stream{c: c, id: id, hop: hop, pkgWin: StreamWindow, delivWin: StreamWindow,
			connected: make(chan struct{}), notify: make(chan struct{}, 1)}
		c.streams[id] = s
		return s, nil
	}
	return nil, errors.New("circuit: no free stream ID")
}

// BeginDir opens a directory stream to the last hop (RELAY_BEGIN_DIR).
func (c *Circuit) BeginDir(ctx context.Context) (*Stream, error) {
	return c.begin(ctx, cell.RelayBeginDir, nil)
}

// Begin opens a stream to hostport ("host:port") through the last hop,
// which must be an exit that allows it (tor-spec §6.2). gtor sends no
// flags, as C tor does by default.
func (c *Circuit) Begin(ctx context.Context, hostport string) (*Stream, error) {
	st, err := c.begin(ctx, cell.RelayBegin, append([]byte(hostport), 0))
	if st != nil {
		st.target = hostport
	}
	return st, err
}

func (c *Circuit) begin(ctx context.Context, cmd cell.RelayCommand, body []byte) (*Stream, error) {
	hop := c.Len() - 1
	s, err := c.newStream(hop)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	err = c.sendLocked(hop, cell.RelayCell{Command: cmd, StreamID: s.id, Data: body})
	c.mu.Unlock()
	if err != nil {
		s.forget()
		return nil, err
	}
	select {
	case <-s.connected:
		s.mu.Lock()
		err := s.endErr
		s.mu.Unlock()
		if err != nil && len(s.recv) == 0 {
			return nil, err
		}
		return s, nil
	case <-ctx.Done():
		s.Close()
		return nil, ctx.Err()
	case <-c.dead:
		return nil, c.err
	}
}

// ConnectedData returns the body of the RELAY_CONNECTED cell (for BEGIN:
// the exit's resolved address and TTL).
func (s *Stream) ConnectedData() []byte { return s.connData }

func (s *Stream) forget() {
	s.c.mu.Lock()
	if s.c.streams[s.id] == s {
		delete(s.c.streams, s.id)
	}
	s.c.mu.Unlock()
}

func (s *Stream) markConnected() { s.connOnce.Do(func() { close(s.connected) }) }

func (s *Stream) wake() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// deliver handles an inbound cell for this stream (called by the reader).
func (s *Stream) deliver(rc cell.RelayCell) error {
	switch rc.Command {
	case cell.RelayConnected:
		s.connData = rc.Data
		s.markConnected()
	case cell.RelayData:
		s.mu.Lock()
		s.delivWin--
		if s.delivWin < 0 {
			s.mu.Unlock()
			return fmt.Errorf("%w: stream deliver window exceeded", ErrProtocol)
		}
		if len(rc.Data) > 0 {
			s.recv = append(s.recv, rc.Data)
		}
		s.mu.Unlock()
		s.markConnected() // data before CONNECTED is a peer bug; be lenient
		s.wake()
	case cell.RelayEnd:
		reason := byte(EndMisc)
		if len(rc.Data) > 0 {
			reason = rc.Data[0]
		}
		var err error = io.EOF
		if reason != EndDone {
			err = &EndError{Reason: reason}
		}
		s.remoteClosed(err)
	}
	return nil
}

func (s *Stream) remoteClosed(err error) {
	s.mu.Lock()
	if s.endErr == nil {
		s.endErr = err
	}
	s.mu.Unlock()
	s.markConnected()
	s.wake()
}

// Read reads stream data.
func (s *Stream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if len(s.recv) > 0 {
			n := copy(p, s.recv[0])
			if n == len(s.recv[0]) {
				s.recv = s.recv[1:]
			} else {
				s.recv[0] = s.recv[0][n:]
			}
			sendme := s.endErr == nil && !s.closed && s.delivWin <= StreamWindow-StreamWindowIncr && len(s.recv) < 10
			if sendme {
				s.delivWin += StreamWindowIncr
			}
			s.mu.Unlock()
			if sendme {
				s.c.mu.Lock()
				err := s.c.sendLocked(s.hop, cell.RelayCell{Command: cell.RelaySendme, StreamID: s.id})
				s.c.mu.Unlock()
				if err != nil {
					return n, err
				}
			}
			return n, nil
		}
		if s.endErr != nil {
			err := s.endErr
			s.mu.Unlock()
			return 0, err
		}
		if s.closed {
			s.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		dl := s.rdl
		s.mu.Unlock()
		if dl.IsZero() {
			<-s.notify
			continue
		}
		wait := time.Until(dl)
		if wait <= 0 {
			return 0, ErrDeadline
		}
		t := time.NewTimer(wait)
		select {
		case <-s.notify:
		case <-t.C:
		}
		t.Stop()
	}
}

// Write sends data in cells of up to 498 bytes.
func (s *Stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	dl := s.wdl
	s.mu.Unlock()
	if dl.IsZero() {
		return s.WriteContext(context.Background(), p)
	}
	ctx, cancel := context.WithDeadline(context.Background(), dl)
	defer cancel()
	n, err := s.WriteContext(ctx, p)
	if errors.Is(err, context.DeadlineExceeded) {
		err = ErrDeadline
	}
	return n, err
}

// WriteContext is Write with cancellation while waiting for window.
func (s *Stream) WriteContext(ctx context.Context, p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		s.mu.Lock()
		err := s.endErr
		if s.closed {
			err = io.ErrClosedPipe
		}
		s.mu.Unlock()
		if err != nil {
			return n, err
		}
		chunk := p
		if len(chunk) > cell.MaxRelayData {
			chunk = chunk[:cell.MaxRelayData]
		}
		if err := s.c.sendData(ctx, s, chunk); err != nil {
			return n, err
		}
		n += len(chunk)
		p = p[len(chunk):]
	}
	return n, nil
}

// Close sends RELAY_END (reason DONE) unless the far end already closed.
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	remote := s.endErr != nil
	s.mu.Unlock()
	s.wake()
	s.forget()
	if remote {
		return nil
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.c.sendLocked(s.hop, cell.RelayCell{Command: cell.RelayEnd, StreamID: s.id, Data: []byte{EndDone}})
}

var _ net.Conn = (*Stream)(nil)
