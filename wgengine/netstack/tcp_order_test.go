// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
	"tailscale.com/wgengine/netstack/gro"
)

// tcpPacket returns a packet of 10 bytes of data that is the nth of a
// connection from the given port.
func tcpPacket(port uint16, n int, flags header.TCPFlags) []byte {
	return tcpPacketAt(port, uint32(n*10), 10, flags)
}

func tcpPacketAt(port uint16, seq uint32, size int, flags header.TCPFlags) []byte {
	src, dst := tcpip.AddrFrom4([4]byte{100, 64, 0, 1}), tcpip.AddrFrom4([4]byte{100, 64, 0, 2})
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+size)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: port, DstPort: 80, SeqNum: seq, DataOffset: header.TCPMinimumSize, Flags: flags | header.TCPFlagAck, WindowSize: 1000})
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(tcp)))
	tcp.SetChecksum(^tcp.CalculateChecksum(sum))
	return b
}

// tcpOrderTest is a stack's end of a link that records what is delivered.
type tcpOrderTest struct {
	*linkEndpoint
	mu  sync.Mutex
	got map[uint16][]uint32 // sequence numbers by port
}

func (*tcpOrderTest) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func (o *tcpOrderTest) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	b := pkt.ToView().AsSlice()
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	o.mu.Lock()
	defer o.mu.Unlock()
	// GRO may have merged some.
	for i := 0; i == 0 || i < len(tcp.Payload()); i += 10 {
		o.got[tcp.SourcePort()] = append(o.got[tcp.SourcePort()], tcp.SequenceNumber()+uint32(i))
	}
}

func newTCPOrderTest(t testing.TB, kind supportedGRO) *tcpOrderTest {
	TCPOrder.Store(true)
	t.Cleanup(func() { TCPOrder.Store(false) })
	o := &tcpOrderTest{linkEndpoint: newLinkEndpoint(1, 1280, "", kind), got: map[uint16][]uint32{}}
	o.Attach(o)
	return o
}

// receive is like tstun.Wrapper.Write with packets of a peer.
func (o *tcpOrderTest) receive(packets ...[]byte) {
	var g *gro.GRO
	var p packet.Parsed
	for _, b := range packets {
		b = slices.Clone(b)
		p.Decode(b)
		g = o.fromPeer(&p, g)
		clear(b) // it is not ours to keep
	}
	if g != nil {
		g.Flush()
	}
}

func (o *tcpOrderTest) want(t *testing.T, port uint16, ns ...int) {
	t.Helper()
	synctest.Wait()
	o.mu.Lock()
	defer o.mu.Unlock()
	var got []int
	for _, seq := range o.got[port] {
		got = append(got, int(seq/10))
	}
	if !slices.Equal(got, ns) {
		t.Fatalf("port %d: got %v, want %v", port, got, ns)
	}
}

func (o *tcpOrderTest) wantEmpty(t *testing.T) {
	t.Helper()
	for _, f := range o.tcpOrder.flows {
		if f.held != nil || f.bytes != 0 {
			t.Errorf("a connection keeps %d packets, %d bytes, room for %d", len(f.held), f.bytes, cap(f.held))
		}
	}
	if n := o.tcpOrder.bytes.Load(); n != 0 {
		t.Errorf("%d bytes held", n)
	}
	if n := tcpOrderStats.bytes.Load(); n != 0 {
		t.Errorf("%d bytes held of all stacks", n)
	}
}

func TestTCPOrder(t *testing.T) {
	kinds := map[string]supportedGRO{"": groNotSupported}
	if runtime.GOOS == "linux" {
		kinds["/gro"] = tcpGROSupported
	}
	const ms = time.Millisecond
	at := func(port uint16) func(n int) []byte { return func(n int) []byte { return tcpPacket(port, n, 0) } }
	a, b := at(1), at(2)

	for name, test := range map[string]func(t *testing.T, o *tcpOrderTest){
		"in order": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(5), b(0), a(6), a(7))
			o.want(t, 1, 5, 6, 7)
			o.want(t, 2, 0)
		},
		"overtaken in a read": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(3), a(4), a(1), a(2), a(5))
			o.want(t, 1, 0, 1, 2, 3, 4, 5)
		},
		"overtaken across reads": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(3), a(2))
			o.want(t, 1, 0)
			time.Sleep(4 * ms)
			o.receive(a(1), a(4))
			o.want(t, 1, 0, 1, 2, 3, 4)
		},
		// A connection's packets come by one function whatever path they took,
		// so this is also what happens when that changes from UDP to DERP.
		"lost": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(10), a(12))
			time.Sleep(1 * ms)
			o.receive(a(13))
			o.want(t, 1, 10)
			time.Sleep(4*ms - 1)
			o.want(t, 1, 10)
			time.Sleep(1)
			o.want(t, 1, 10, 12, 13)
			o.receive(a(14), a(11), a(15))
			o.want(t, 1, 10, 12, 13, 14, 11, 15)
		},
		"an earlier one does not extend the wait": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(3))
			time.Sleep(4 * ms)
			o.receive(a(2))
			time.Sleep(1 * ms)
			o.want(t, 1, 0, 2, 3)
		},
		"a duplicate does not extend the wait": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(3))
			time.Sleep(4 * ms)
			o.receive(a(3))
			time.Sleep(1 * ms)
			o.want(t, 1, 0, 3, 3)
		},
		"what came later waits on": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(2))
			time.Sleep(4 * ms)
			o.receive(a(4))
			time.Sleep(1 * ms)
			o.want(t, 1, 0, 2)
			time.Sleep(3 * ms)
			o.receive(a(3))
			o.want(t, 1, 0, 2, 3, 4)
		},
		"another connection does not wait": func(t *testing.T, o *tcpOrderTest) {
			o.receive(b(0), a(0), a(2), b(1), b(2))
			o.want(t, 1, 0)
			o.want(t, 2, 0, 1, 2)
		},
		"an ACK does not wait": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(2), tcpPacketAt(1, 30, 0, 0))
			o.want(t, 1, 0, 3)
		},
		"a reset waits": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), tcpPacketAt(1, 20, 0, header.TCPFlagRst), a(1))
			o.want(t, 1, 0, 1, 2)
		},
		"addresses used again": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(1000), a(1002), tcpPacketAt(1, 0, 0, header.TCPFlagSyn), tcpPacketAt(1, 11, 10, 0), tcpPacketAt(1, 1, 10, 0))
			o.want(t, 1, 1000, 1002, 0, 0, 1)
		},
		"sequence numbers wrap": func(t *testing.T, o *tcpOrderTest) {
			first := ^uint32(14)
			o.receive(tcpPacketAt(1, first, 10, 0), tcpPacketAt(1, first+20, 10, 0), tcpPacketAt(1, first+10, 10, 0))
			synctest.Wait()
			if want := []uint32{first, first + 10, first + 20}; !slices.Equal(o.got[1], want) {
				t.Fatalf("got %v, want %v", o.got[1], want)
			}
		},
		"forgets closed connections": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), tcpPacket(1, 1, header.TCPFlagFin), b(0), tcpPacketAt(2, 10, 0, header.TCPFlagRst))
			if n := len(o.tcpOrder.flows); n != 0 {
				t.Fatalf("%d connections", n)
			}
		},
		"forgets idle connections": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0))
			time.Sleep(2 * tcpOrderFlowIdle)
			o.receive(b(0))
			if n := len(o.tcpOrder.flows); n != 1 {
				t.Fatalf("%d connections", n)
			}
		},
		"too many connections": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0))
			for i := range tcpOrderFlows {
				o.tcpOrder.flow(tcpFlowKey{src: netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 1, byte(i >> 8), byte(i)}), 1)}, 0, time.Now())
			}
			o.receive(b(0), b(2), b(1), a(2), a(1))
			o.want(t, 1, 0, 1, 2)
			o.want(t, 2, 0, 2, 1)
			if n := len(o.tcpOrder.flows); n != tcpOrderFlows {
				t.Fatalf("%d connections", n)
			}
		},
		"turned off": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(2), b(0), b(2))
			TCPOrder.Store(false)
			o.receive(a(4), a(3))
			o.want(t, 1, 0, 2, 4, 3)
			o.want(t, 2, 0, 2)
			if o.tcpOrder.flows != nil {
				t.Fatal("keeps connections")
			}
		},
		"closed": func(t *testing.T, o *tcpOrderTest) {
			o.receive(a(0), a(2))
			o.Close()
			time.Sleep(tcpOrderWait)
			o.want(t, 1, 0)
		},
	} {
		for suffix, kind := range kinds {
			t.Run(name+suffix, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					o := newTCPOrderTest(t, kind)
					test(t, o)
					time.Sleep(tcpOrderWait)
					synctest.Wait()
					o.wantEmpty(t)
				})
			})
		}
	}
}

func TestTCPOrderMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := newTCPOrderTest(t, groNotSupported)
		// One connection.
		o.receive(tcpPacket(1, 0, 0))
		overflowed, most := tcpOrderStats.overflowed.Load(), int64(0)
		n := 2
		for ; tcpOrderStats.overflowed.Load() == overflowed; n++ {
			o.receive(tcpPacket(1, n, 0))
			most = max(most, o.tcpOrder.bytes.Load())
		}
		if most > tcpOrderFlowBytes {
			t.Errorf("a connection held %d bytes", most)
		}
		if got := o.got[1]; len(got) != n-1 || !slices.IsSorted(got) {
			t.Errorf("got %d packets of %d, in order: %v", len(got), n-1, slices.IsSorted(got))
		}
		o.wantEmpty(t)
		// It goes on as usual.
		o.receive(tcpPacket(1, n+1, 0), tcpPacket(1, n, 0))
		if got := o.got[1]; !slices.IsSorted(got) {
			t.Error("out of order after too much waited")
		}

		// Many of them.
		most = 0
		for c := range uint16(2 * tcpOrderBytes / tcpOrderFlowBytes) {
			o.receive(tcpPacket(100+c, 0, 0))
			for i := range n * 3 / 4 {
				o.receive(tcpPacket(100+c, i+2, 0))
				most = max(most, o.tcpOrder.bytes.Load())
			}
		}
		if most > tcpOrderBytes || most < tcpOrderBytes/2 {
			t.Errorf("held %d bytes", most)
		}
		time.Sleep(tcpOrderWait)
		synctest.Wait()
		o.wantEmpty(t)
	})
}

// Whatever overtakes within the wait is put back in order, and every packet is
// delivered once.
func TestTCPOrderRandom(t *testing.T) {
	kind := groNotSupported
	if runtime.GOOS == "linux" {
		kind = tcpGROSupported
	}
	for seed := range uint64(50) {
		synctest.Test(t, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 0))
			type arrival struct {
				at time.Duration
				b  []byte
			}
			var all []arrival
			const packets = 1000
			for port := range uint16(3) {
				late := time.Duration(0)
				for n := range packets {
					if n > 0 && r.IntN(50) == 0 {
						late = time.Duration(r.Int64N(int64(tcpOrderWait - time.Millisecond)))
					} else if r.IntN(10) == 0 {
						late = 0
					}
					all = append(all, arrival{time.Duration(n)*5*time.Microsecond + late, tcpPacket(port, n, 0)})
				}
			}
			slices.SortStableFunc(all, func(a, b arrival) int { return int(a.at - b.at) })
			o, start := newTCPOrderTest(t, kind), time.Now()
			for len(all) > 0 {
				// Read what has come in a while.
				time.Sleep(all[0].at + time.Duration(r.Int64N(int64(time.Millisecond))) - time.Since(start))
				n := 1
				for n < min(128, len(all)) && all[n].at <= time.Since(start) {
					n++
				}
				var b [][]byte
				for _, a := range all[:n] {
					b = append(b, a.b)
				}
				o.receive(b...)
				all = all[n:]
			}
			synctest.Wait()
			for port := range uint16(3) {
				if got := o.got[port]; len(got) != packets || !slices.IsSorted(got) {
					t.Fatalf("seed %d, port %d: %d packets, in order: %v", seed, port, len(got), slices.IsSorted(got))
				}
			}
			o.wantEmpty(t)
		})
	}
}

// Peers, expire and changes of TCPOrder all at once neither lose packets nor
// deadlock.
func TestTCPOrderConcurrent(t *testing.T) {
	o := newTCPOrderTest(t, groNotSupported)
	var peers, toggle sync.WaitGroup
	done := make(chan struct{})
	toggle.Go(func() {
		for on := false; ; on = !on {
			select {
			case <-done:
				return
			case <-time.After(3 * time.Millisecond):
				TCPOrder.Store(on)
			}
		}
	})
	const packets = 3000
	for port := range uint16(8) {
		peers.Go(func() {
			for n := 0; n < packets; n += 3 {
				first, second, third := tcpPacket(port, n, 0), tcpPacket(port, n+1, 0), tcpPacket(port, n+2, header.TCPFlagFin)
				if n%30 == 0 {
					o.receive(first, third)
					time.Sleep(tcpOrderWait - 50*time.Microsecond)
					o.receive(second)
				} else {
					o.receive(first, third, second)
				}
			}
		})
	}
	peers.Wait()
	close(done)
	toggle.Wait()
	for deadline := time.Now().Add(10 * time.Second); o.tcpOrder.bytes.Load() != 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for port := range uint16(8) {
		got := o.got[port]
		slices.Sort(got)
		if len(got) != packets || len(slices.Compact(got)) != packets {
			t.Errorf("port %d: %d packets of %d", port, len(got), packets)
		}
	}
}

func BenchmarkTCPOrder(b *testing.B) {
	for _, bench := range []struct {
		name string
		on   bool
		swap bool
	}{{"off", false, false}, {"in order", true, false}, {"overtaken", true, true}} {
		b.Run(bench.name, func(b *testing.B) {
			o := newTCPOrderTest(b, groNotSupported)
			o.Attach(nopDispatcher{})
			TCPOrder.Store(bench.on)
			batch := make([][]byte, 128)
			for i := range batch {
				batch[i] = tcpPacketAt(1, 0, 1240, 0)
			}
			var p packet.Parsed
			seq := uint32(0)
			b.ReportAllocs()
			for b.Loop() {
				for i := range batch {
					n := uint32(i)
					if bench.swap && (i == 1 || i == 2) {
						n = 3 - n
					}
					setSeq(batch[i], seq+n*1240)
				}
				seq += 128 * 1240
				for _, pkt := range batch {
					p.Decode(pkt)
					o.fromPeer(&p, nil)
				}
			}
		})
	}
}

type nopDispatcher struct{}

func (nopDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}
func (nopDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer)    {}

// setSeq changes a packet's sequence number, and its checksum to match.
func setSeq(b []byte, seq uint32) {
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	old := tcp.SequenceNumber()
	sum := uint32(^tcp.Checksum()) + uint32(^uint16(old>>16)) + uint32(^uint16(old)) + seq>>16 + seq&0xffff
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	tcp.SetSequenceNumber(seq)
	tcp.SetChecksum(^uint16(sum))
}
