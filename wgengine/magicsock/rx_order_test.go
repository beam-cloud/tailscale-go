// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
)

func dataPacket(session uint32, counter uint64) []byte {
	b := make([]byte, device.MessageTransportSize+8)
	binary.LittleEndian.PutUint32(b, device.MessageTransportType)
	binary.LittleEndian.PutUint32(b[device.MessageTransportOffsetReceiver:], session)
	binary.LittleEndian.PutUint64(b[device.MessageTransportOffsetCounter:], counter)
	return b
}

// rxOrderTest feeds an rxOrder like the receive function does.
type rxOrderTest struct {
	rxOrder
	buffs [][]byte
	sizes []int
	eps   []conn.Endpoint
	got   map[uint32][]uint64
}

func newRXOrderTest(batch int) *rxOrderTest {
	o := &rxOrderTest{buffs: make([][]byte, batch), sizes: make([]int, batch), eps: make([]conn.Endpoint, batch), got: map[uint32][]uint64{}}
	for i := range o.buffs {
		o.buffs[i] = make([]byte, 256)
	}
	return o
}

func (o *rxOrderTest) handOver(n int) {
	for i := range n {
		if id, c, ok := rxCounter(o.buffs[i][:o.sizes[i]]); ok {
			o.got[id] = append(o.got[id], c)
		}
	}
}

func (o *rxOrderTest) read(now time.Time, packets ...[]byte) {
	for i, p := range packets {
		o.sizes[i] = copy(o.buffs[i], p)
	}
	o.handOver(o.arrange(o.buffs, o.sizes, o.eps, len(packets), now))
	o.drain()
}

func (o *rxOrderTest) drain() {
	for {
		n := o.take(o.buffs, o.sizes, o.eps)
		if n == 0 {
			return
		}
		o.handOver(n)
	}
}

func (o *rxOrderTest) want(t *testing.T, session uint32, counters ...uint64) {
	t.Helper()
	if !slices.Equal(o.got[session], counters) {
		t.Fatalf("session %d: got %v, want %v", session, o.got[session], counters)
	}
}

func TestRXOrder(t *testing.T) {
	now := time.Now()

	t.Run("in order", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(1, 5), dataPacket(2, 0), dataPacket(1, 6), dataPacket(1, 7))
		o.want(t, 1, 5, 6, 7)
		o.want(t, 2, 0)
		if !o.deadline().IsZero() {
			t.Error("waits though nothing is missing")
		}
	})
	t.Run("overtaken in a read", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(1, 0), dataPacket(1, 3), dataPacket(1, 4), dataPacket(1, 1), dataPacket(1, 2))
		o.want(t, 1, 0, 1, 2, 3, 4)
	})
	t.Run("overtaken across reads", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(1, 0), dataPacket(1, 3), dataPacket(1, 2))
		o.want(t, 1, 0)
		if got := o.deadline(); !got.Equal(now.Add(rxOrderWait)) {
			t.Errorf("deadline %v, want %v", got, now.Add(rxOrderWait))
		}
		o.read(now.Add(time.Millisecond), dataPacket(1, 1), dataPacket(1, 4))
		o.want(t, 1, 0, 1, 2, 3, 4)
	})
	t.Run("lost", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(1, 0), dataPacket(1, 2), dataPacket(1, 4))
		o.read(now.Add(rxOrderWait-1), dataPacket(1, 5))
		o.want(t, 1, 0)
		o.expire(o.deadline())
		o.drain()
		o.want(t, 1, 0, 2, 4, 5)
		o.read(now.Add(2*rxOrderWait), dataPacket(1, 1), dataPacket(1, 6))
		o.want(t, 1, 0, 2, 4, 5, 1, 6)
	})
	t.Run("one session does not hold up another", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(1, 0), dataPacket(1, 2), dataPacket(2, 9), dataPacket(2, 10))
		o.want(t, 1, 0)
		o.want(t, 2, 9, 10)
	})
	t.Run("other packets pass", func(t *testing.T) {
		o := newRXOrderTest(8)
		handshake := make([]byte, device.MessageInitiationSize)
		handshake[0] = device.MessageInitiationType
		o.read(now, dataPacket(1, 0))
		copy(o.buffs[0], dataPacket(1, 2))
		o.sizes[0], o.sizes[1] = len(dataPacket(1, 2)), 0
		o.buffs[2] = append(o.buffs[2][:0], handshake...)
		o.sizes[2] = len(handshake)
		if n := o.arrange(o.buffs, o.sizes, o.eps, 3, now); n != 1 || o.sizes[0] != len(handshake) {
			t.Fatalf("handed over %d packets, first of %d bytes", n, o.sizes[0])
		}
	})
	t.Run("bounded", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(1, 0))
		for c := range uint64(rxOrderMaxHeld + 1) {
			o.read(now, dataPacket(1, c+2))
		}
		if len(o.got[1]) != rxOrderMaxHeld+2 || len(o.waiting) != 0 {
			t.Fatalf("got %d packets, %d sessions wait", len(o.got[1]), len(o.waiting))
		}
	})
	t.Run("forged sessions", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(0, 0))
		for id := range uint32(rxOrderMaxSessions) {
			o.read(now, dataPacket(id+1, 7))
		}
		last := uint32(rxOrderMaxSessions)
		o.read(now, dataPacket(last, 9), dataPacket(0, 2), dataPacket(last, 8), dataPacket(0, 1))
		o.want(t, last, 7, 9, 8)
		o.want(t, 0, 0, 1, 2)
		if len(o.sessions) != rxOrderMaxSessions {
			t.Fatalf("%d sessions", len(o.sessions))
		}
	})
	t.Run("forgets idle sessions", func(t *testing.T) {
		o := newRXOrderTest(8)
		o.read(now, dataPacket(1, 0))
		o.read(now.Add(2*rxOrderSessionIdle), dataPacket(2, 0))
		if len(o.sessions) != 1 {
			t.Fatalf("%d sessions", len(o.sessions))
		}
	})
}

// Any overtaking within the wait is undone, whatever the reads look like.
func TestRXOrderRandom(t *testing.T) {
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, 0))
		type arrival struct {
			at time.Duration
			p  []byte
		}
		var all []arrival
		const packets = 2000
		for id := range uint32(3) {
			late := time.Duration(0)
			for c := range uint64(packets) {
				if r.IntN(50) == 0 {
					late = time.Duration(r.Int64N(int64(rxOrderWait) - int64(time.Millisecond)))
				} else if r.IntN(10) == 0 {
					late = 0
				}
				if c == 0 {
					late = 0 // the first packet says where the session starts
				}
				all = append(all, arrival{time.Duration(c)*3*time.Microsecond + late, dataPacket(id, c)})
			}
		}
		slices.SortStableFunc(all, func(a, b arrival) int { return int(a.at - b.at) })
		o, start := newRXOrderTest(128), time.Now()
		for len(all) > 0 {
			n := min(1+r.IntN(128), len(all))
			// A read returns what has arrived by its last packet.
			var b [][]byte
			for _, a := range all[:n] {
				b = append(b, a.p)
			}
			o.read(start.Add(all[n-1].at), b...)
			all = all[n:]
		}
		for id := range uint32(3) {
			if len(o.got[id]) != packets || !slices.IsSorted(o.got[id]) {
				t.Fatalf("seed %d, session %d: %d packets, in order: %v", seed, id, len(o.got[id]), slices.IsSorted(o.got[id]))
			}
		}
	}
}

func BenchmarkRXOrder(b *testing.B) {
	o := newRXOrderTest(128)
	now := time.Now()
	c := uint64(0)
	for b.Loop() {
		for i := range o.buffs {
			o.sizes[i] = len(dataPacket(1, 0))
			binary.LittleEndian.PutUint32(o.buffs[i], device.MessageTransportType)
			binary.LittleEndian.PutUint64(o.buffs[i][device.MessageTransportOffsetCounter:], c)
			c++
		}
		o.arrange(o.buffs, o.sizes, o.eps, len(o.buffs), now)
	}
}
