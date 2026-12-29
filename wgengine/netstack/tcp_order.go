// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/envknob"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/netstack/gro"
)

const (
	// tcpOrderWait is how long packets wait for an earlier one. One that was
	// overtaken is typically less than 1ms late, one that is later than this
	// counts as lost.
	tcpOrderWait = 5 * time.Millisecond

	// tcpOrderFlowBytes and tcpOrderBytes are how much memory the waiting
	// packets of a connection, and of all of a stack's, may take. A connection
	// that needs more gets them as they are. It has one receive window at most
	// on the way, see tcpRXBufMaxSize.
	tcpOrderFlowBytes = 8 << 20
	tcpOrderBytes     = 32 << 20

	// tcpOrderFlows is how many connections are kept track of, and
	// tcpOrderFlowIdle for how long after their last packet.
	tcpOrderFlows    = 1 << 16
	tcpOrderFlowIdle = time.Minute
)

// TCPOrder is whether the TCP packets of peers are put back in the order they
// were sent before gVisor gets them. It may change at any time.
var TCPOrder atomic.Bool

func init() { TCPOrder.Store(envknob.Bool("TS_NETSTACK_TCP_ORDER")) }

// TCPOrderStats tells what TCPOrder did in this process.
type TCPOrderStats struct {
	Bytes       int64         // memory that waiting packets take now
	Waited      int64         // packets that waited for an earlier one
	Expired     int64         // times that one did not come in time
	Overflowed  int64         // times that too much waited
	LongestWait time.Duration // since the last ReadTCPOrderStats
}

var tcpOrderStats struct {
	bytes, waited, expired, overflowed, longestWait atomic.Int64
}

func ReadTCPOrderStats() TCPOrderStats {
	s := &tcpOrderStats
	return TCPOrderStats{
		Bytes:       s.bytes.Load(),
		Waited:      s.waited.Load(),
		Expired:     s.expired.Load(),
		Overflowed:  s.overflowed.Load(),
		LongestWait: time.Duration(s.longestWait.Swap(0)),
	}
}

// tcpOrder has the packets of a TCP connection wait for earlier ones that they
// overtook on the way.
//
// Packets of a peer overtake one another, mostly by less than a millisecond.
// The gVisor TCP that sent them runs without RACK, so it takes a packet that
// three others overtook for lost, and halves its rate each time.
//
// This happens after WireGuard authenticated the packets, whichever path they
// took and key they used. Only the connection that misses a packet waits.
type tcpOrder struct {
	deliver func(*stack.PacketBuffer) // takes ownership

	bytes atomic.Int64 // memory that waiting packets take
	used  atomic.Bool  // there are flows

	mu    sync.Mutex
	flows map[tcpFlowKey]*tcpFlow
	swept time.Time
}

type tcpFlowKey struct{ src, dst netip.AddrPort }

// tcpFlow is one direction of a connection. The goroutine that receives from
// its peer delivers its packets, and expire those that waited too long. While
// some wait, both deliver under mu.
type tcpFlow struct {
	o *tcpOrder

	mu     sync.Mutex
	next   uint32       // the sequence number that comes next
	held   []tcpSegment // later ones, by sequence number
	bytes  int64        // memory that held takes
	oldest time.Time    // when the one in held that waits longest came
	expiry *time.Timer
	seen   time.Time
}

type tcpSegment struct {
	seq, end uint32
	size     int64
	at       time.Time
	pkt      *stack.PacketBuffer
}

// tcpSpan returns the sequence numbers that p takes. It reports false for
// packets that need no order: other protocols, fragments, and mere ACKs.
func tcpSpan(p *packet.Parsed) (seq, end uint32, ok bool) {
	if p.IPProto != ipproto.TCP {
		return 0, 0, false
	}
	t := p.Transport()
	if len(t) < 20 {
		return 0, 0, false
	}
	hdr := int(t[12]>>4) * 4
	if hdr < 20 || hdr > len(t) {
		return 0, 0, false
	}
	seq = binary.BigEndian.Uint32(t[4:])
	end = seq + uint32(len(t)-hdr)
	if p.TCPFlags&packet.TCPSyn != 0 {
		end++
	}
	if p.TCPFlags&packet.TCPFin != 0 {
		end++
	}
	return seq, end, end != seq || p.TCPFlags&packet.TCPRst != 0
}

// add reports whether it took p, to deliver it now or later. If not, the caller
// is to. It may flush g, and then returns nil for it.
func (o *tcpOrder) add(p *packet.Parsed, g *gro.GRO) (_ *gro.GRO, took bool) {
	seq, end, ok := tcpSpan(p)
	if !ok {
		return g, false
	}
	if !TCPOrder.Load() {
		o.stop()
		return g, false
	}
	now := time.Now()
	key := tcpFlowKey{p.Src, p.Dst}
	f := o.flow(key, seq, now)
	if f == nil {
		return g, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = now
	if p.TCPFlags&packet.TCPSyn != 0 {
		// A new connection may use the addresses of an earlier one.
		f.releaseAll()
		f.next = seq
	}

	if int32(seq-f.next) > 0 {
		if len(f.held) == 0 && g != nil {
			g.Flush() // may have earlier ones, which expire is not to overtake
			g = nil
		}
		if pkt := gro.RXChecksumOffload(p); pkt != nil {
			f.hold(tcpSegment{seq: seq, end: end, at: now, pkt: pkt})
		}
		return g, true
	}

	// The next one, or one that is too late for others to wait for.
	if int32(end-f.next) > 0 {
		f.next = end
	}
	if len(f.held) == 0 {
		if p.TCPFlags&(packet.TCPFin|packet.TCPRst) != 0 {
			o.forget(key, f)
		}
		return g, false
	}
	if pkt := gro.RXChecksumOffload(p); pkt != nil {
		o.deliver(pkt)
	}
	f.release(0)
	return g, true
}

// flow returns what is known of a connection, or nil if there are too many. A
// connection that is not known starts at seq.
func (o *tcpOrder) flow(key tcpFlowKey, seq uint32, now time.Time) *tcpFlow {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.flows[key]
	if f != nil {
		return f
	}
	if now.Sub(o.swept) > tcpOrderFlowIdle {
		o.swept = now
		for key, f := range o.flows {
			if f.idle(now) {
				delete(o.flows, key)
			}
		}
	}
	if len(o.flows) >= tcpOrderFlows {
		return nil
	}
	if o.flows == nil {
		o.flows = map[tcpFlowKey]*tcpFlow{}
	}
	f = &tcpFlow{o: o, next: seq}
	o.flows[key] = f
	o.used.Store(true)
	return f
}

// stop delivers all that waits and forgets all connections.
func (o *tcpOrder) stop() {
	if !o.used.Load() {
		return
	}
	o.mu.Lock()
	flows := o.flows
	o.flows = nil
	o.used.Store(false)
	o.mu.Unlock() // forget takes it with a flow's
	for _, f := range flows {
		f.mu.Lock()
		f.releaseAll()
		f.mu.Unlock()
	}
}

func (o *tcpOrder) forget(key tcpFlowKey, f *tcpFlow) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.flows[key] == f {
		delete(o.flows, key)
	}
}

func (f *tcpFlow) idle(now time.Time) bool {
	if !f.mu.TryLock() {
		return false
	}
	defer f.mu.Unlock()
	return len(f.held) == 0 && now.Sub(f.seen) > tcpOrderFlowIdle
}

// hold has s wait, unless too much does already.
func (f *tcpFlow) hold(s tcpSegment) {
	s.size = int64(s.pkt.MemSize())
	at, _ := slices.BinarySearchFunc(f.held, s.seq, func(h tcpSegment, seq uint32) int {
		if int32(h.seq-seq) <= 0 {
			return -1 // a duplicate goes behind
		}
		return 1
	})
	f.held = slices.Insert(f.held, at, s)
	f.bytes += s.size
	tcpOrderStats.bytes.Add(s.size)
	tcpOrderStats.waited.Add(1)
	if f.o.bytes.Add(s.size) > tcpOrderBytes || f.bytes > tcpOrderFlowBytes {
		tcpOrderStats.overflowed.Add(1)
		f.releaseAll()
		return
	}
	if len(f.held) > 1 {
		return
	}
	f.oldest = s.at
	if f.expiry == nil {
		f.expiry = time.AfterFunc(tcpOrderWait, f.expire)
	} else {
		f.expiry.Reset(tcpOrderWait)
	}
}

// expire delivers what waited too long, and all that comes before it.
func (f *tcpFlow) expire() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.held) == 0 {
		return
	}
	now := time.Now()
	n := 0
	for i, h := range f.held {
		if now.Sub(h.at) >= tcpOrderWait {
			n = i + 1
		}
	}
	if n > 0 {
		tcpOrderStats.expired.Add(1)
		f.release(n)
	}
	if len(f.held) > 0 {
		f.expiry.Reset(f.oldest.Add(tcpOrderWait).Sub(now))
	}
}

func (f *tcpFlow) releaseAll() { f.release(len(f.held)) }

// release delivers the first n held packets, and those after them that nothing
// is missing before.
func (f *tcpFlow) release(n int) {
	i, size := 0, int64(0)
	for ; i < len(f.held); i++ {
		h := f.held[i]
		if i >= n && int32(h.seq-f.next) > 0 {
			break
		}
		if int32(h.end-f.next) > 0 {
			f.next = h.end
		}
		f.o.deliver(h.pkt)
		size += h.size
	}
	if i == 0 {
		return
	}
	f.bytes -= size
	f.o.bytes.Add(-size)
	tcpOrderStats.bytes.Add(-size)
	if waited := int64(time.Since(f.oldest)); waited > tcpOrderStats.longestWait.Load() {
		tcpOrderStats.longestWait.Store(waited)
	}
	if i == len(f.held) {
		f.held = nil // its memory too
		return
	}
	f.held = slices.Delete(f.held, 0, i)
	f.oldest = f.held[0].at
	for _, h := range f.held {
		if h.at.Before(f.oldest) {
			f.oldest = h.at
		}
	}
}
