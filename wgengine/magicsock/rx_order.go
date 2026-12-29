// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"slices"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
)

const (
	// rxOrderWait is how long packets wait for an earlier one. A packet that
	// was overtaken is typically less than 1ms late, one that is later than
	// this counts as lost.
	rxOrderWait = 5 * time.Millisecond

	// rxOrderMaxHeld is how many packets of a session may wait.
	rxOrderMaxHeld = 2048

	// rxOrderSessionIdle is when a session is forgotten. WireGuard rejects its
	// packets by then (device.RejectAfterTime).
	rxOrderSessionIdle = 3 * time.Minute

	// rxOrderMaxSessions bounds what forged packets, which WireGuard has yet to
	// reject, can have us remember. The packets of further sessions are handed
	// over as they come.
	rxOrderMaxSessions = 1 << 16
)

// rxOrder hands over WireGuard data packets in the order they were sent, by
// the counter each carries in the clear.
//
// A sender's packets overtake one another when its thread moves to another CPU,
// and so to another transmit queue of its network card. TCP in netstack takes
// the overtaken ones for lost, and halves its rate each time.
//
// It is not safe for concurrent use: every receive function has its own.
type rxOrder struct {
	sessions map[uint32]*rxSession // by WireGuard receiver index
	waiting  []*rxSession          // those that hold packets
	ready    []rxPacket            // in order, to be handed over
	swept    time.Time
}

type rxSession struct {
	next uint64     // the counter that comes next
	held []rxPacket // later ones, by counter
	seen time.Time
}

type rxPacket struct {
	counter uint64
	at      time.Time
	b       []byte
	ep      conn.Endpoint
}

// rxCounter returns the session and counter of a WireGuard data packet.
func rxCounter(b []byte) (session uint32, counter uint64, ok bool) {
	if len(b) < device.MessageTransportSize || binary.LittleEndian.Uint32(b) != device.MessageTransportType {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(b[device.MessageTransportOffsetReceiver:]), binary.LittleEndian.Uint64(b[device.MessageTransportOffsetCounter:]), true
}

// session returns the session a packet is of, or nil if there are too many.
func (o *rxOrder) session(id uint32, counter uint64, now time.Time) *rxSession {
	s := o.sessions[id]
	if s == nil {
		if len(o.sessions) >= rxOrderMaxSessions {
			return nil
		}
		if o.sessions == nil {
			o.sessions = map[uint32]*rxSession{}
		}
		s = &rxSession{next: counter}
		o.sessions[id] = s
	}
	s.seen = now
	return s
}

// arrange puts the n packets just read in order, and returns how many there
// are to hand over now. Packets that are in order stay where they are.
func (o *rxOrder) arrange(buffs [][]byte, sizes []int, eps []conn.Endpoint, n int, now time.Time) int {
	i := 0
	for ; i < n; i++ {
		id, counter, ok := rxCounter(buffs[i][:sizes[i]])
		if !ok {
			continue
		}
		s := o.session(id, counter, now)
		if s == nil {
			continue
		}
		if counter != s.next || len(s.held) > 0 {
			break
		}
		s.next++
	}
	if i == n {
		o.expire(now)
		return n
	}
	for j := i; j < n; j++ {
		if sizes[j] > 0 {
			o.add(rxPacket{at: now, b: slices.Clone(buffs[j][:sizes[j]]), ep: eps[j]})
		}
	}
	o.expire(now)
	return i + o.take(buffs[i:], sizes[i:], eps[i:])
}

func (o *rxOrder) add(p rxPacket) {
	var s *rxSession
	id, counter, ok := rxCounter(p.b)
	if ok {
		s = o.session(id, counter, p.at)
	}
	if s == nil {
		o.ready = append(o.ready, p)
		return
	}
	p.counter = counter
	if counter > s.next {
		if len(s.held) == 0 {
			o.waiting = append(o.waiting, s)
		}
		at, _ := slices.BinarySearchFunc(s.held, counter, func(h rxPacket, c uint64) int {
			if h.counter < c {
				return -1
			}
			return 1
		})
		s.held = slices.Insert(s.held, at, p)
		if len(s.held) > rxOrderMaxHeld {
			o.skip(s)
		}
		return
	}
	// Either the next one, or one that is too late to wait for.
	o.ready = append(o.ready, p)
	if counter == s.next {
		s.next++
		o.release(s)
	}
}

// release makes the held packets ready that nothing is missing before.
func (o *rxOrder) release(s *rxSession) {
	if len(s.held) == 0 {
		return
	}
	n := 0
	for n < len(s.held) && s.held[n].counter <= s.next {
		s.next = max(s.next, s.held[n].counter+1)
		n++
	}
	o.ready = append(o.ready, s.held[:n]...)
	s.held = slices.Delete(s.held, 0, n)
	if len(s.held) == 0 {
		i := slices.Index(o.waiting, s)
		o.waiting = slices.Delete(o.waiting, i, i+1)
	}
}

// skip gives up on the packets missing before the first held one.
func (o *rxOrder) skip(s *rxSession) {
	s.next = s.held[0].counter
	o.release(s)
}

// expire gives up on packets that others have waited rxOrderWait for.
func (o *rxOrder) expire(now time.Time) {
	for i := len(o.waiting) - 1; i >= 0; i-- {
		for s := o.waiting[i]; len(s.held) > 0 && now.Sub(s.held[0].at) >= rxOrderWait; {
			o.skip(s)
		}
	}
	if now.Sub(o.swept) > rxOrderSessionIdle {
		o.swept = now
		for id, s := range o.sessions {
			if len(s.held) == 0 && now.Sub(s.seen) > rxOrderSessionIdle {
				delete(o.sessions, id)
			}
		}
	}
}

// deadline is when the next expire is due, or zero if no packet waits.
func (o *rxOrder) deadline() (t time.Time) {
	for _, s := range o.waiting {
		if at := s.held[0].at.Add(rxOrderWait); t.IsZero() || at.Before(t) {
			t = at
		}
	}
	return t
}

// take moves ready packets to buffs, and returns how many.
func (o *rxOrder) take(buffs [][]byte, sizes []int, eps []conn.Endpoint) int {
	n := min(len(o.ready), len(buffs))
	for i, p := range o.ready[:n] {
		sizes[i] = copy(buffs[i], p.b)
		eps[i] = p.ep
	}
	o.ready = slices.Delete(o.ready, 0, n)
	return n
}
