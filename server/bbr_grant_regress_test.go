package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// A large advertised initial window reaches the stream's
// sending credit, clamped only at the largest initial
// window, and WIN credit frames add to that credit.
func TestAdvertisedWindowAndWinCreditApplied(t *testing.T) {
	addr := encodeAddr(netip.MustParseAddr("127.0.0.1"), 80)
	for _, tc := range []struct {
		advertised uint32
		want       int64
	}{
		{4 << 20, 4 << 20},
		{16 << 20, muxInitWindowMax},
		{1 << 20, 1 << 20},
	} {
		var trailer [4]byte
		binary.BigEndian.PutUint32(trailer[:], tc.advertised)
		_, _, win, ok := parseSYNData(append(append([]byte{}, addr...), trailer[:]...))
		if !ok || win != tc.want {
			t.Fatalf("advertised %d: win %d ok %v, want %d",
				tc.advertised, win, ok, tc.want)
		}
	}
	trunk := &muxTrunk{
		dead:    make(chan struct{}),
		streams: map[uint32]*muxStream{},
		pending: map[uint32]*muxPending{},
	}
	s := &muxStream{
		id: 7, trunk: trunk, cred: newCredit(4 << 20),
		dead: make(chan struct{}), inQ: newInboundQueue(1 << 20),
		outQ: newOutQueue(),
	}
	trunk.streams[7] = s
	var credit [4]byte
	binary.BigEndian.PutUint32(credit[:], 4<<20)
	if !trunk.handleFrame(muxEncode(7, muxWIN, 0, credit[:])) {
		t.Fatal("WIN frame rejected")
	}
	s.cred.mu.Lock()
	got := s.cred.val
	s.cred.mu.Unlock()
	if got != 8<<20 {
		t.Fatalf("credit after WIN = %d, want %d", got, 8<<20)
	}
}

// Delivery clocked by the PROBE_RTT cap does not rotate
// the bandwidth filter: many probe rounds leave the
// proven estimate standing.
func TestProbeRTTSamplesDoNotCollapseFilter(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	bbrAckChunk(s, 38400, 1<<20)
	peak := s.bbr.bw
	s.bbrEnterProbeRTT(time.Now(), false)
	for i := 0; i < 20; i++ {
		last := bbrSend(s, 4800, time.Now().Add(-100*time.Millisecond))
		for _, pkt := range s.unacked {
			pkt.bbrProbe = true
		}
		s.sendBuf = make([]byte, 1<<20)
		s.onAck(last+1, 0, 2<<20, uint32(last))
	}
	if s.bbr.bw != peak {
		t.Fatalf("probe rounds collapsed bw: %v -> %v", peak, s.bbr.bw)
	}
}

// Demand queued in the mux writer counts as backlog for
// the app-limited judgement, so a small ACK batch seeds
// the estimate while a bulk download waits in the writer
// behind the actor feed gate.
func TestWriterQueueBacklogSeedsEstimate(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	q := newOutQueue()
	q.mu.Lock()
	q.bytes = 100 << 10
	q.mu.Unlock()
	trunk := &muxTrunk{dead: make(chan struct{})}
	trunk.writer = &muxWriter{
		trunk:  trunk,
		queues: map[uint32]*outQueue{1: q},
	}
	s.mux = trunk
	bbrAckChunk(s, 2400, 0)
	if s.bbr.bw <= 0 {
		t.Fatal("writer-backed delivery did not seed bw")
	}
}

// The receive-rate estimate measures bursty arrivals at
// their delivered rate, and the ACK refill floor does
// not decay while an ACK is owed.
func TestRecvRateBurstAndAckFloorHold(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	base := time.Now()
	// Flights of 20 datagrams every 185ms: ~138KB/s.
	for burst := 0; burst < 8; burst++ {
		at := base.Add(time.Duration(burst) * 185 * time.Millisecond)
		for i := 0; i < 20; i++ {
			s.noteRecvWire(1280, at.Add(time.Duration(i)*50*time.Microsecond))
		}
	}
	if s.recvRate < 70_000 || s.recvRate > 300_000 {
		t.Fatalf("burst recvRate = %v, want near 138k", s.recvRate)
	}
	s.recvLast = time.Now().Add(-5 * time.Second)
	s.ackWaiting = true
	held := s.ackRefillFloor(time.Now())
	s.ackWaiting = false
	decayed := s.ackRefillFloor(time.Now())
	if held <= 0 || decayed > held/10 {
		t.Fatalf("ack floor held %v decayed %v", held, decayed)
	}
}

// The ceiling decay clock never lowers the acceptance
// ceiling below promised credit, so data sent inside
// granted credit is still accepted after a long idle
// stretch under a decay target.
func TestCeilingDecayKeepsPromisedCredit(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	s := &muxStream{
		id: 3, trunk: trunk, dead: make(chan struct{}),
		inQ: newInboundQueue(4 << 20), outQ: newOutQueue(),
		targetWin:    64 << 10,
		winCeil:      4 << 20,
		peerCredit:   (4 << 20) - (64 << 10),
		grantPending: 64 << 10,
		decayTarget:  64 << 10,
		decayCeilAt:  time.Now().Add(-time.Hour),
	}
	s.mu.Lock()
	s.decayCeilLocked(time.Now())
	ceil := s.ceilLocked()
	s.mu.Unlock()
	if ceil < 4<<20 {
		t.Fatalf("ceiling decayed below promised credit: %d", ceil)
	}
	if !s.inQ.push(make([]byte, 1<<20), false) {
		t.Fatal("in-credit data refused after ceiling decay")
	}
}

// The advertised receive window spans the receiver
// buffer, and a peer window up to the largest advertised
// buffer is honored instead of clamped below it.
func TestRwndAdvertiseAndClamp(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	if _, _, rwnd := s.ackFields(); rwnd != udpDeliverCap {
		t.Fatalf("advertised rwnd = %d, want %d", rwnd, udpDeliverCap)
	}
	s.peerRwnd = 0
	s.onAck(s.lastAckNext, 0, 4<<20, 0)
	if s.peerRwnd != 4<<20 {
		t.Fatalf("peerRwnd = %d, want %d", s.peerRwnd, 4<<20)
	}
	s.onAck(s.lastAckNext, 0, 64<<20, 0)
	if s.peerRwnd != 4<<20 {
		t.Fatalf("peerRwnd clamp = %d, want %d", s.peerRwnd, 4<<20)
	}
}

// Grant sizing follows the proven inbound rate when one
// exists, not the outbound estimate, scaled from wire
// bytes to the payload bytes grant windows count.
func TestGrantRatePrefersInboundHint(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	trunk.rateHint.Store(999_999)
	trunk.recvHint.Store(12_345)
	trunk.rttHint.Store(int64(100 * time.Millisecond))
	rate, rtt := trunk.grantRateRTT()
	want := wireToPayload(12_345)
	if rate != want || rtt != 100*time.Millisecond {
		t.Fatalf("grant evidence rate %v rtt %v, want %v",
			rate, rtt, want)
	}
}

// The model cwnd caps at the same payload ceiling as
// the inflight cap and the sender hard cap.
func TestBBRcwndClampAligned(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	s.bbr.bw = 50e6
	s.bbr.bwFilter[0] = 50e6
	s.bbr.round = 1
	s.estRate = 50e6
	bbrAckChunk(s, 4800, 1<<20)
	if s.cwnd > 2<<20 {
		t.Fatalf("cwnd %v above payload ceiling", s.cwnd)
	}
	if cap := s.bbrInflightCap(); cap > 2<<20 {
		t.Fatalf("inflight cap %d above payload ceiling", cap)
	}
}

// A small-queue stream in deficit debt does not borrow
// the interactive lane ahead of bulk, and a drained
// queue does not repay debt with free DRR quanta.
func TestDRRDebtNotReborrowedOrRepaidFree(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	bulk := newOutQueue()
	for i := 0; i < 20; i++ {
		bulk.enqueue(outItem{frame: muxEncode(99, muxDATA, 0, make([]byte, 4000)), data: 4000}, trunk.dead, trunk.dead)
	}
	w.register(99, bulk)
	defer bulk.drain()
	small := newOutQueue()
	small.enqueue(outItem{frame: muxEncode(5, muxDATA, 0, make([]byte, 1000)), data: 1000}, trunk.dead, trunk.dead)
	w.register(5, small)
	defer small.drain()
	empty := newOutQueue()
	w.register(6, empty)
	defer empty.drain()
	w.deficits[5] = -1000
	w.deficits[6] = -8000
	frames := w.gather()
	if len(frames) == 0 {
		t.Fatal("gather returned no frames")
	}
	if sid := binary.BigEndian.Uint32(frames[0].frame[0:4]); sid != 99 {
		t.Fatalf("first frame sid %d, want bulk 99 ahead of indebted small queue", sid)
	}
	if w.deficits[6] != -8000 {
		t.Fatalf("drained queue debt repaid free: deficit %d", w.deficits[6])
	}
}
