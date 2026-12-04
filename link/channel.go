// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package link

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/gsoultan/gtor/cell"
)

// circQueue bounds the cells buffered per circuit. Circuit-level SENDME
// windows cap a well-behaved relay at 1000 relay cells in flight, so a
// circuit that overflows this is violating the protocol and is torn down
// rather than allowed to stall the whole channel.
const circQueue = 1200

// ErrClosed is returned once a channel or circuit is closed.
var ErrClosed = errors.New("link: closed")

// DestroyedError reports a circuit the relay destroyed.
type DestroyedError struct{ Reason cell.DestroyReason }

func (e *DestroyedError) Error() string {
	return fmt.Sprintf("link: circuit destroyed (reason %d)", e.Reason)
}

// Channel multiplexes circuits over one link connection (tor-spec §5).
type Channel struct {
	conn  *Conn
	mu    sync.Mutex
	circs map[uint32]*Circ
	err   error
	done  chan struct{}
}

// NewChannel starts demultiplexing cells from c.
func NewChannel(c *Conn) *Channel {
	ch := &Channel{conn: c, circs: map[uint32]*Circ{}, done: make(chan struct{})}
	go ch.readLoop()
	return ch
}

// Conn returns the underlying connection.
func (ch *Channel) Conn() *Conn { return ch.conn }

// Done is closed when the channel dies.
func (ch *Channel) Done() <-chan struct{} { return ch.done }

// Err returns why the channel closed.
func (ch *Channel) Err() error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.err
}

// Close closes the channel and every circuit on it.
func (ch *Channel) Close() error {
	ch.fail(ErrClosed)
	return nil
}

func (ch *Channel) fail(err error) {
	ch.mu.Lock()
	if ch.err != nil {
		ch.mu.Unlock()
		return
	}
	ch.err = err
	circs := ch.circs
	ch.circs = map[uint32]*Circ{}
	ch.mu.Unlock()
	ch.conn.Close()
	for _, c := range circs {
		c.close(err)
	}
	close(ch.done)
}

func (ch *Channel) readLoop() {
	for {
		cl, err := ch.conn.ReadCell()
		if err != nil {
			ch.fail(err)
			return
		}
		switch cl.Command {
		case cell.Padding, cell.VPadding, cell.PaddingNegotiate:
			continue
		case cell.Versions, cell.Certs, cell.AuthChallenge, cell.Authenticate, cell.Netinfo:
			ch.fail(fmt.Errorf("link: %s cell after handshake", cl.Command))
			return
		}
		ch.mu.Lock()
		c := ch.circs[cl.CircID]
		if c != nil && cl.Command == cell.Destroy {
			delete(ch.circs, cl.CircID)
		}
		ch.mu.Unlock()
		if c == nil {
			continue // a cell for a circuit we already closed
		}
		if cl.Command == cell.Destroy {
			var reason cell.DestroyReason
			if len(cl.Payload) > 0 {
				reason = cell.DestroyReason(cl.Payload[0])
			}
			c.close(&DestroyedError{Reason: reason})
			continue
		}
		select {
		case c.in <- cl:
		default:
			ch.mu.Lock()
			delete(ch.circs, cl.CircID)
			ch.mu.Unlock()
			ch.conn.WriteCell(cell.Cell{CircID: cl.CircID, Command: cell.Destroy, Payload: []byte{byte(cell.DestroyProtocol)}})
			c.close(errors.New("link: relay overran the circuit window"))
		}
	}
}

// Circ is one circuit's slot on a channel.
type Circ struct {
	ID   uint32
	ch   *Channel
	in   chan cell.Cell
	once sync.Once
	dead chan struct{}
	err  error
}

// NewCirc allocates a circuit ID. On link v4+ the initiator sets the most
// significant bit (tor-spec §5.1.1); IDs are random, as in C tor.
func (ch *Channel) NewCirc() (*Circ, error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.err != nil {
		return nil, ch.err
	}
	for i := 0; i < 64; i++ {
		var b [4]byte
		rand.Read(b[:])
		id := binary.BigEndian.Uint32(b[:]) | 0x80000000
		if _, used := ch.circs[id]; used {
			continue
		}
		c := &Circ{ID: id, ch: ch, in: make(chan cell.Cell, circQueue), dead: make(chan struct{})}
		ch.circs[id] = c
		return c, nil
	}
	return nil, errors.New("link: no free circuit ID")
}

// Send writes a cell on this circuit.
func (c *Circ) Send(cmd cell.Command, payload []byte) error {
	select {
	case <-c.dead:
		return c.err
	default:
	}
	return c.ch.conn.WriteCell(cell.Cell{CircID: c.ID, Command: cmd, Payload: payload})
}

// Recv returns the next cell on this circuit.
func (c *Circ) Recv(ctx context.Context) (cell.Cell, error) {
	select {
	case cl := <-c.in:
		return cl, nil
	default:
	}
	select {
	case cl := <-c.in:
		return cl, nil
	case <-c.dead:
		select { // deliver what arrived before the circuit died
		case cl := <-c.in:
			return cl, nil
		default:
		}
		return cell.Cell{}, c.err
	case <-ctx.Done():
		return cell.Cell{}, ctx.Err()
	}
}

// Done is closed when the circuit is gone.
func (c *Circ) Done() <-chan struct{} { return c.dead }

// Destroy tears the circuit down with a DESTROY cell.
func (c *Circ) Destroy(reason cell.DestroyReason) {
	c.ch.mu.Lock()
	_, live := c.ch.circs[c.ID]
	delete(c.ch.circs, c.ID)
	c.ch.mu.Unlock()
	if live {
		c.ch.conn.WriteCell(cell.Cell{CircID: c.ID, Command: cell.Destroy, Payload: []byte{byte(reason)}})
	}
	c.close(ErrClosed)
}

func (c *Circ) close(err error) {
	c.once.Do(func() {
		c.err = err
		close(c.dead)
	})
}
