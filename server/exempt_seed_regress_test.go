package main

import (
	"math"
	"testing"
	"time"
)

// Valid chunks spaced three seconds apart, a fifteen
// second Karn-ambiguous span, then a minimum window and
// one more chunk: the seed interval keeps the pre-pause
// span, so the estimate lands near the delivered rate
// instead of compressing the counted bytes into the
// resume spacing.
func TestSeedKarnAnchorBounded(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 1224, true, 100<<10)
	shiftAckWin(s, 3*time.Second)
	ackSeedChunk(s, 1224, true, 100<<10)
	shiftAckWin(s, 3*time.Second)
	ackSeedChunk(s, 1224, true, 100<<10)
	if s.estRate != 0 {
		t.Fatalf("partial accumulation seeded estRate %v", s.estRate)
	}
	ackSeedChunk(s, 1224, false, 100<<10)
	if s.estRate != 0 {
		t.Fatalf("Karn chunk seeded estRate %v", s.estRate)
	}
	shiftAckWin(s, 15*time.Second)
	ackSeedChunk(s, 4800, true, 100<<10)
	if s.estRate < 700 || s.estRate > 900 {
		t.Fatalf("seed after Karn span = %v, want ~800", s.estRate)
	}
	shiftAckWin(s, 83*time.Millisecond)
	ackSeedChunk(s, 1224, true, 100<<10)
	if s.estRate > 2000 {
		t.Fatalf("estimate after resume chunk = %v, want near 800", s.estRate)
	}
}

// App-limited bytes after a Karn pause neither seed nor
// clear the anchor bound: a demand burst cannot compress
// the interval, and the backlogged completion still
// seeds near the pre-pause delivered rate.
func TestSeedAppBytesDoNotClearKarnBound(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 1224, true, 100<<10)
	shiftAckWin(s, 3*time.Second)
	ackSeedChunk(s, 1224, true, 100<<10)
	shiftAckWin(s, 3*time.Second)
	ackSeedChunk(s, 1224, true, 100<<10)
	ackSeedChunk(s, 1224, false, 100<<10)
	shiftAckWin(s, 15*time.Second)
	for i := 0; i < 4; i++ {
		ackSeedChunk(s, 1224, true, 0)
	}
	if s.estRate != 0 {
		t.Fatalf("app-limited burst seeded estRate %v", s.estRate)
	}
	if s.ackWinKarnBound.IsZero() {
		t.Fatal("app-limited bytes cleared the Karn anchor bound")
	}
	ackSeedChunk(s, 1224, true, 100<<10)
	if s.estRate < 700 || s.estRate > 1000 {
		t.Fatalf("backlogged completion seeded %v, want ~800", s.estRate)
	}
}

// A compressed first ACK burst seeds at the window/RTT
// cap, not at the burst spacing rate.
func TestSeedCapBindsCompressedBurst(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	s.cwnd = ccMinInflight
	ackSeedChunk(s, 1200, true, 100<<10)
	shiftAckWin(s, 50*time.Millisecond)
	ackSeedChunk(s, 2*ccMinInflight, true, 100<<10)
	// Uncapped sample: 9600 bytes over 50ms. Cap: twice
	// the window over the 100ms RTT.
	if s.estRate < 100_000 || s.estRate > 140_000 {
		t.Fatalf("compressed burst seeded %v, want the ~120k cap", s.estRate)
	}
	if cap := s.ccSeedCap(100 * time.Millisecond); s.estRate > cap+1 {
		t.Fatalf("seed %v above cap %v", s.estRate, cap)
	}
}

// The aggregate exempt bucket refills at two thirds of
// the effective rate and the droppable lane at half,
// with share-of-one-datagram floors on a collapsed
// estimate. The bucket cap stays one datagram above the
// ACK charge floor, so ACK charges at slow rates are
// nonzero and a WIN packet stays affordable at the
// floor.
func TestExemptRefillShareAndSlowFloors(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000 // effective rate floored at 1280
	if got, want := s.urgentRefillRate(), 1280*2.0/3.0; math.Abs(got-want) > 0.01 {
		t.Fatalf("slow exempt refill = %v, want %v", got, want)
	}
	if got, want := s.droppableRate(), 640.0; got != want {
		t.Fatalf("slow droppable refill = %v, want %v", got, want)
	}
	if got, want := s.urgentTokenCap(), 3840.0; got != want {
		t.Fatalf("slow exempt cap = %v, want %v", got, want)
	}
	if got, want := ackExemptFloor(), 2560.0; got != want {
		t.Fatalf("ACK exempt floor = %v, want %v", got, want)
	}
	if got, want := s.droppableBurst(), 1280.0; got != want {
		t.Fatalf("slow droppable burst = %v, want %v", got, want)
	}
	if got, want := s.urgentDebtBound(), 1280.0; got != want {
		t.Fatalf("slow essential debt bound = %v, want %v", got, want)
	}
	s.estRate = 90_000
	if got, want := s.urgentRefillRate(), 60_000.0; got != want {
		t.Fatalf("exempt refill = %v, want %v", got, want)
	}
	if got, want := s.droppableRate(), 45_000.0; got != want {
		t.Fatalf("droppable refill = %v, want %v", got, want)
	}
	s.estRate = 3_000_000
	if got, want := s.urgentTokenCap(), 10_000.0; got != want {
		t.Fatalf("fast exempt cap = %v, want %v", got, want)
	}

	// Slow-rate ACK charges are nonzero from a full
	// bucket and pin at the floor, never below it.
	s.estRate = 1000
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.chargeExemptCapped(128)
	if s.urgentTokens > 3840-100 {
		t.Fatalf("slow ACK charge forgiven: tokens %v", s.urgentTokens)
	}
	for i := 0; i < 100; i++ {
		s.chargeExemptCapped(128)
	}
	if s.urgentTokens < ackExemptFloor()-1 {
		t.Fatalf("ACK charges pushed bucket below floor: %v", s.urgentTokens)
	}
	// A WIN packet is affordable at the floor.
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != 1 {
		t.Fatal("WIN shed at the ACK floor; credit return stalled")
	}
}

// Droppable retransmissions respect the share bucket and
// the aggregate reserve gate like first transmissions,
// hold priority over droppable first transmissions while
// gated, and charge both buckets when they go out. A
// mixed packet's essential frames wait for the same
// bounded refill instead of escaping the share.
func TestDroppableRetransmitShareGate(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 2
	s.validated = true
	s.fsProven = true
	s.estRate = 50_000
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	win := chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}})

	// A packed droppable packet awaiting retransmission
	// with only part of its share available.
	pkt := &udpPkt{
		seq: 1, data: win.data, wire: make([]byte, udpMaxDatagram),
		sentAt: time.Now().Add(-time.Second), firstSent: time.Now().Add(-time.Second),
		urgent: true, urgentWire: udpMaxDatagram,
	}
	s.unacked[1] = pkt
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 500
	s.droppableLast = time.Now()
	if s.retransmit(pkt) {
		t.Fatal("droppable retransmit escaped the share bucket")
	}
	if pkt.retries != 0 || !s.droppableRetxWaiting {
		t.Fatal("gated droppable retransmit did not hold priority")
	}
	// A droppable first transmission that could afford
	// its own share sheds behind the waiting
	// retransmission, credit held.
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 1 || s.shedWin[3].credit == 0 {
		t.Fatal("droppable first transmission skimmed ahead of retransmission")
	}
	// Other retransmissions also leave the refill to
	// accumulate for the waiting packet.
	dataPkt := &udpPkt{seq: 9, data: make([]byte, udpDataMax),
		wire: make([]byte, udpMaxDatagram)}
	s.urgentTokens = 3000
	s.urgentLast = time.Now()
	if _, ok := s.retransmitGate(dataPkt); ok {
		t.Fatal("data retransmit skimmed ahead of waiting droppable retransmit")
	}
	// Share refilled: the retransmission is admitted
	// and charges both buckets. Admission and charge
	// are exercised directly; the socket write between
	// them is not under test here.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = udpMaxDatagram
	s.droppableLast = time.Now()
	dropCharge, ok := s.retransmitGate(pkt)
	if !ok || dropCharge != udpMaxDatagram {
		t.Fatalf("droppable retransmit gate = %d, %v", dropCharge, ok)
	}
	s.chargeRetransmit(pkt, dropCharge)
	if s.droppableRetxWaiting {
		t.Fatal("droppable retransmit did not clear its priority")
	}
	if s.droppableTokens > 100 {
		t.Fatalf("droppable retransmit not charged to share: %v", s.droppableTokens)
	}
	if s.urgentTokens > s.urgentTokenCap()-udpMaxDatagram+100 {
		t.Fatalf("droppable retransmit not charged to aggregate: %v", s.urgentTokens)
	}

	// Mixed essential+droppable retransmission: the
	// droppable payload share gates it, and the
	// aggregate reserve gate applies on top.
	mixed := chunkOf(
		[][]byte{
			muxEncode(3, muxRST, 0, nil),
			muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}),
		},
		[]essentialIdentity{{queue: q, gen: q.gen}, {queue: q, gen: q.gen}})
	mpkt := &udpPkt{
		seq: 2, data: mixed.data, wire: make([]byte, 128),
		sentAt: time.Now().Add(-time.Second), firstSent: time.Now().Add(-time.Second),
		urgent: true, urgentWire: 128,
	}
	s.unacked[2] = mpkt
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 0
	s.droppableLast = time.Now()
	if s.retransmit(mpkt) {
		t.Fatal("mixed retransmit escaped the droppable share")
	}
	s.droppableTokens = 100
	s.droppableLast = time.Now()
	s.urgentTokens = udpMaxDatagram // packet plus reserve not covered
	s.urgentLast = time.Now()
	if s.retransmit(mpkt) {
		t.Fatal("mixed retransmit spent the droppable reserve")
	}
	s.urgentTokens = 128 + udpMaxDatagram
	s.urgentLast = time.Now()
	dropCharge, ok = s.retransmitGate(mpkt)
	if !ok || dropCharge != 14 {
		t.Fatalf("mixed retransmit gate = %d, %v", dropCharge, ok)
	}
	s.chargeRetransmit(mpkt, dropCharge)
	if s.droppableTokens > 100-10 {
		t.Fatalf("mixed retransmit droppable payload not charged: %v", s.droppableTokens)
	}
	if s.urgentTokens < udpMaxDatagram-100 {
		t.Fatalf("mixed retransmit spent the reserve: %v", s.urgentTokens)
	}
}

// A mixed first transmission charges its droppable
// payload bytes to the share bucket, and revalidation
// dropping the essential frames as stale cannot turn it
// into an ungated droppable packet.
func TestMixedDroppableShareChargeAndStaleEssential(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 5000
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()

	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 100
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{
			muxEncode(3, muxRST, 0, nil),
			muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}),
		},
		[]essentialIdentity{{queue: q, gen: q.gen}, {queue: q, gen: q.gen}}))
	if len(s.unacked) != 1 {
		t.Fatal("mixed packet not emitted with share available")
	}
	if s.droppableTokens > 92 || s.droppableTokens < 80 {
		t.Fatalf("mixed droppable payload charge = %v tokens left, want ~86",
			s.droppableTokens)
	}

	// The essential frame is stale at emit time, leaving
	// a droppable packet whose whole wire length exceeds
	// the share the mixed payload charge fit in.
	s.unacked = map[uint64]*udpPkt{}
	s.urgentPkts, s.urgentByt = 0, 0
	s.shedWin = nil
	old := &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	trunk.pending[7] = &muxPending{id: 7}
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 50
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{
			muxEncode(7, muxRST, 0, nil),
			muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}),
		},
		[]essentialIdentity{{stream: old}, {queue: q, gen: q.gen}}))
	if len(s.unacked) != 0 {
		t.Fatal("stale-essential mixed packet emitted ungated droppable packet")
	}
	if s.shedWin[3].credit == 0 {
		t.Fatal("shed WIN credit not held")
	}
	if s.droppableTokens < 40 {
		t.Fatalf("shed droppable packet charged share: %v", s.droppableTokens)
	}
}

// A retransmission burst leaves the droppable reserve
// affordable for WIN credit return instead of skimming
// refill increments ahead of it.
func TestRetransmitLeavesWinReserve(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 2
	s.validated = true
	s.fsProven = true
	s.estRate = 50_000
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()

	pkt := &udpPkt{
		seq: 1, data: make([]byte, udpDataMax),
		wire:      make([]byte, udpMaxDatagram),
		sentAt:    time.Now().Add(-time.Second),
		firstSent: time.Now().Add(-time.Second),
	}
	s.unacked[1] = pkt
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	// Admission and charge exercised directly; the
	// socket write between them is not under test here.
	dropCharge, ok := s.retransmitGate(pkt)
	if !ok || dropCharge != 0 {
		t.Fatalf("retransmit gate from a full bucket = %d, %v", dropCharge, ok)
	}
	s.chargeRetransmit(pkt, dropCharge)
	if s.urgentTokens < ackExemptFloor()-100 {
		t.Fatalf("retransmit left %v, WIN reserve not affordable", s.urgentTokens)
	}
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != 2 {
		t.Fatal("WIN shed behind retransmission reserve")
	}
	// The next maximum-size retransmission waits for
	// refill above the reserve instead of spending it.
	if s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmission spent the droppable reserve")
	}
}
