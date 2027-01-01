package main

import (
	"math"
	"testing"
	"time"
)

// Slow backlogged delivery spaced seconds apart samples at
// its spacing rate each round, and the estimate tracks it
// down as faster rounds expire from the filter: delivery
// after a long Karn-ambiguous span neither compresses into
// the resume spacing nor holds a stale fast estimate.
func TestSeedKarnAnchorBounded(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	// 1224 payload = 1408 wire. First batch samples the
	// baseline spacing; batches 3s apart sample ~469/s.
	ackSeedChunk(s, 1224, true, 100<<10)
	for i := 0; i < 10; i++ {
		shiftAckWin(s, 3*time.Second)
		ackSeedChunk(s, 1224, i%2 == 0, 100<<10)
	}
	if s.estRate < 400 || s.estRate > 560 {
		t.Fatalf("slow spaced estimate = %v, want ~469", s.estRate)
	}
	// A minimum window after a 15s span samples its diluted
	// spacing and does not jump the estimate.
	shiftAckWin(s, 15*time.Second)
	ackSeedChunk(s, 4800, true, 100<<10)
	if s.estRate > 1000 {
		t.Fatalf("estimate after long-span window = %v, want near 469", s.estRate)
	}
}

// App-limited bytes after a long pause neither seed nor
// rotate the filter: a demand burst cannot compress the
// sample interval or expire a proven estimate, and the
// next backlogged batch samples at its own spacing.
func TestSeedAppBytesDoNotClearKarnBound(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 4800, true, 100<<10) // seeds ~51.2k
	shiftAckWin(s, 15*time.Second)
	for i := 0; i < 12; i++ {
		ackSeedChunk(s, 1224, true, 0)
	}
	if s.estRate < 48_000 || s.estRate > 54_000 {
		t.Fatalf("app-limited burst moved estimate to %v", s.estRate)
	}
	// Backlogged batch at baseline spacing confirms the rate.
	ackSeedChunk(s, 4800, true, 100<<10)
	if s.estRate < 48_000 || s.estRate > 54_000 {
		t.Fatalf("backlogged completion estimate = %v, want ~51.2k", s.estRate)
	}
}

// A bunched first ACK batch seeds at the delivered wire
// bytes over the delivery interval, never above the
// configured ceiling, and pacing and the inflight cap then
// run from that model estimate instead of the burst size.
func TestSeedCapBindsCompressedBurst(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	s.cwnd = ccMinInflight
	// Two minimum windows acked in one batch one baseline
	// after sending: 10240 wire over 100ms.
	ackSeedChunk(s, 2*ccMinInflight, true, 100<<10)
	if s.estRate < 95_000 || s.estRate > 110_000 {
		t.Fatalf("bunched batch seeded %v, want ~102.4k", s.estRate)
	}
	if ceiling := cfg.udpMbps * 1e6 / 8; s.estRate > ceiling {
		t.Fatalf("seed %v above ceiling %v", s.estRate, ceiling)
	}
	// Cap is twice the BDP scaled to payload, not the burst.
	wantCap := ccInflightCap(s.estRate, s.minRTT, s.srtt)
	if cap := s.bbrInflightCap(); cap < wantCap || cap > wantCap+ccMinInflight {
		t.Fatalf("inflight cap = %d, want near %d", cap, wantCap)
	}
}

// The aggregate exempt bucket refills at two thirds of
// the effective rate and the droppable lane at half,
// with share-of-one-datagram floors on a collapsed
// estimate. The bucket cap floor stays above the waiting
// ACK charge floor and the highest waiting gate, so ACK
// charges at slow rates are nonzero in either state and
// a WIN packet stays affordable at the floor.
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
	if got, want := s.urgentTokenCap(), 4224.0; got != want {
		t.Fatalf("slow exempt cap = %v, want %v", got, want)
	}
	if got, want := ackExemptFloor(), 2560.0; got != want {
		t.Fatalf("ACK exempt floor = %v, want %v", got, want)
	}
	if got, want := s.droppableBurst(), 1280.0; got != want {
		t.Fatalf("slow droppable burst = %v, want %v", got, want)
	}
	// Essential control spends only above the ACK floor,
	// so its gate for a maximum-size packet is the floor
	// plus one maximum datagram, below the slow cap.
	if got, want := ackExemptFloor()+udpMaxDatagram, 3840.0; got != want {
		t.Fatalf("slow essential gate = %v, want %v", got, want)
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

	// Slow-rate ACK charges are the full wire length
	// from a full bucket and stop at the floor, never
	// below it: below the gate the datagram is deferred
	// instead of charged in part.
	s.estRate = 1000
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	if ok, _ := s.chargeExemptGate(128); !ok {
		t.Fatal("ACK gate closed at a full slow bucket")
	}
	if s.urgentTokens > 4224-100 {
		t.Fatalf("slow ACK charge forgiven: tokens %v", s.urgentTokens)
	}
	for i := 0; i < 100; i++ {
		s.chargeExemptGate(128)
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
	// A WIN first transmission sends once and serves its
	// turn; further WIN packets shed behind the waiting
	// retransmission, credit held, until it is served.
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 2 {
		t.Fatal("WIN first transmission shed behind waiting retransmission")
	}
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 2 || s.shedWin[3].credit == 0 {
		t.Fatal("WIN supply skimmed ahead of retransmission after its turn")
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
	// whole wire length gates it in the share bucket,
	// and the aggregate reserve gate applies on top.
	// Share tokens covering only the droppable payload
	// bytes do not admit it.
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
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	if s.retransmit(mpkt) {
		t.Fatal("mixed retransmit admitted on droppable payload share alone")
	}
	// Held shed WIN credit is distinct from the WIN frame
	// in this packet: the retransmission leaves its
	// smallest first-transmission gate affordable in both
	// buckets (128 share, 1408 aggregate) instead of
	// refreshing the hold past it.
	s.droppableTokens = 256
	s.droppableLast = time.Now()
	s.urgentTokens = udpMaxDatagram // packet plus reserve not covered
	s.urgentLast = time.Now()
	if s.retransmit(mpkt) {
		t.Fatal("mixed retransmit spent the droppable reserve")
	}
	s.urgentTokens = 256 + udpMaxDatagram
	s.urgentLast = time.Now()
	dropCharge, ok = s.retransmitGate(mpkt)
	if !ok || dropCharge != 128 {
		t.Fatalf("mixed retransmit gate = %d, %v", dropCharge, ok)
	}
	s.chargeRetransmit(mpkt, dropCharge)
	if s.droppableTokens > 256-120 {
		t.Fatalf("mixed retransmit wire length not charged: %v", s.droppableTokens)
	}
	if s.urgentTokens < udpMaxDatagram-100 {
		t.Fatalf("mixed retransmit spent the reserve: %v", s.urgentTokens)
	}
}

// A mixed first transmission charges its whole wire
// length to the share bucket: share tokens covering only
// the droppable payload bytes shed the WIN frame and let
// the essential frame proceed alone. Revalidation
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

	mixed := chunkOf(
		[][]byte{
			muxEncode(3, muxRST, 0, nil),
			muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}),
		},
		[]essentialIdentity{{queue: q, gen: q.gen}, {queue: q, gen: q.gen}})
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 100
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(mixed)
	if len(s.unacked) != 1 {
		t.Fatal("essential frame not emitted alone below wire share")
	}
	if s.shedWin[3].credit == 0 {
		t.Fatal("WIN shed below wire share not held")
	}
	if s.droppableTokens < 95 {
		t.Fatalf("shed WIN charged share: %v", s.droppableTokens)
	}
	// Share covering the whole wire length admits the
	// mixed packet and charges all of it.
	s.unacked = map[uint64]*udpPkt{}
	s.essentialInFlight = nil
	s.urgentPkts, s.urgentByt = 0, 0
	s.shedWin = nil
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 200
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(mixed)
	if len(s.unacked) != 1 {
		t.Fatal("mixed packet not emitted with wire share available")
	}
	if s.droppableTokens > 80 || s.droppableTokens < 65 {
		t.Fatalf("mixed wire charge = %v tokens left, want ~72",
			s.droppableTokens)
	}

	// The essential frame is stale at emit time, leaving
	// a droppable packet whose whole wire length exceeds
	// the available share.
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
	// A further maximum-size retransmission is admitted
	// only while it still leaves the droppable reserve
	// behind; at the reserve boundary it waits for refill.
	if s.retxAllow(time.Now(), udpMaxDatagram) &&
		s.urgentTokens-udpMaxDatagram < udpMaxDatagram-1 {
		t.Fatal("retransmission spent the droppable reserve")
	}
	s.urgentTokens = 2*udpMaxDatagram - 1
	s.urgentLast = time.Now()
	if s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmission spent the droppable reserve")
	}
}

// A resume batch far larger than the minimum window after
// a long span samples the whole delivered volume over the
// whole span, not the resume spacing: the sample interval
// runs from the delivery snapshot, so a large bunched ACK
// cannot scale the estimate with however much happened to
// be acked at once.
func TestSeedKarnResumeChunkNumeratorCapped(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 1224, true, 100<<10)
	shiftAckWin(s, 15*time.Second)
	// ~35k wire acked at once after a 15s span samples
	// ~2.3k/s; the filter holds the first round's peak
	// until it expires, and pacing stays near the estimate
	// rather than the burst size.
	ackSeedChunk(s, 32768, true, 100<<10)
	if s.lastSample > 4000 {
		t.Fatalf("resume sample = %v, want span-diluted ~2.3k", s.lastSample)
	}
	if rate := s.pacerRate(); rate > s.estRate*bbrStartupGain+1 {
		t.Fatalf("pacing after large resume chunk = %v above gain*estimate", rate)
	}
}

// App-limited delivery followed by a long idle gap and a
// full-window completion does not seed at the idle rate
// while little stands behind the completion: the sample
// interval spans the wait, so it is excluded, and the next
// clean window seeds at its spacing. With a large backlog
// behind it the diluted sample counts but cannot collapse
// pacing to the floor, and the next window re-proves the
// rate.
func TestSeedIdleAppCompletionDoesNotCollapse(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	for _, behind := range []int{0, ccMinInflight/2 - 1, ccMinInflight / 2} {
		s := seedAckSession()
		ackSeedChunk(s, 1200, true, 0)
		ackSeedChunk(s, 2400, true, 0)
		shiftAckWin(s, 26*time.Second)
		ackSeedChunk(s, ccMinInflight, true, behind)
		if s.estRate != 0 {
			t.Fatalf("behind=%d: idle completion seeded %v",
				behind, s.estRate)
		}
		if rate := s.pacerRate(); rate <= udpMaxDatagram {
			t.Fatalf("behind=%d: pacing collapsed to floor %v",
				behind, rate)
		}
		ackSeedChunk(s, ccMinInflight, true, 100<<10)
		if s.estRate < 48_000 || s.estRate > 54_000 {
			t.Fatalf("behind=%d: next window seeded %v, want ~51.2k",
				behind, s.estRate)
		}
	}

	// Large backlog behind the completion: the diluted
	// sample counts (demand stood behind it) and seeds low,
	// pacing holds the one-datagram floor for that round,
	// and the next clean window attacks to the true rate.
	s := seedAckSession()
	ackSeedChunk(s, 1200, true, 0)
	shiftAckWin(s, 26*time.Second)
	ackSeedChunk(s, ccMinInflight, true, 100<<10)
	if rate := s.pacerRate(); rate < udpMaxDatagram {
		t.Fatalf("backlogged idle completion pacing below floor %v", rate)
	}
	ackSeedChunk(s, ccMinInflight, true, 100<<10)
	if s.estRate < 48_000 || s.estRate > 54_000 {
		t.Fatalf("next window seeded %v, want ~51.2k", s.estRate)
	}

	// A small completing chunk after the gap, backlogged:
	// diluted sample, no collapse, next window re-proves.
	small := seedAckSession()
	ackSeedChunk(small, 1200, true, 0)
	shiftAckWin(small, 26*time.Second)
	ackSeedChunk(small, 1200, true, 100<<10)
	if rate := small.pacerRate(); rate < udpMaxDatagram {
		t.Fatalf("small idle completion pacing below floor %v", rate)
	}
	ackSeedChunk(small, ccMinInflight, true, 100<<10)
	if small.estRate < 48_000 || small.estRate > 54_000 {
		t.Fatalf("next window seeded %v, want ~51.2k", small.estRate)
	}
}

// A packed mixed packet charges the whole wire length to
// the droppable share: share tokens covering the
// droppable payload bytes but not the wire length shed
// the WIN frames and let the essential frame proceed
// alone, and a full share charges every wire byte.
func TestMixedPackedShareChargeWireBytes(t *testing.T) {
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

	var frames [][]byte
	var ids []essentialIdentity
	for i := 0; i < 85; i++ {
		frames = append(frames,
			muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}))
		ids = append(ids, essentialIdentity{queue: q, gen: q.gen})
	}
	frames = append(frames, muxEncode(4, muxRST, 0, nil))
	ids = append(ids, essentialIdentity{})
	packed := chunkOf(frames, ids)
	if len(packed.data) != udpDataMax {
		t.Fatalf("packed payload = %d, want %d", len(packed.data), udpDataMax)
	}

	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 1200
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(packed)
	if len(s.unacked) != 1 {
		t.Fatal("essential frame not emitted alone below wire share")
	}
	for _, pkt := range s.unacked {
		if droppablePayloadBytes(pkt.data) != 0 {
			t.Fatal("WIN frames rode mixed packet below wire share")
		}
	}
	if s.shedWin[3].credit == 0 {
		t.Fatal("packed WIN credit not held")
	}
	if s.droppableTokens < 1195 {
		t.Fatalf("shed packed WIN charged share: %v", s.droppableTokens)
	}

	s.unacked = map[uint64]*udpPkt{}
	s.essentialInFlight = nil
	s.urgentPkts, s.urgentByt = 0, 0
	s.shedWin = nil
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = udpMaxDatagram
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(packed)
	if len(s.unacked) != 1 {
		t.Fatal("packed mixed packet not emitted with wire share")
	}
	if s.droppableTokens > 5 {
		t.Fatalf("packed mixed wire charge left %v share tokens",
			s.droppableTokens)
	}
}

// Essential churn cannot drive the exempt bucket negative
// or stall the other lanes: essential packets leave the
// reserve floor behind, shed to retry below their gate
// while WIN credit waits held, and refill then admits
// retransmission, essential, and WIN progress in turn.
func TestEssentialChurnLeavesWinAndRetxProgress(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	win := chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}})

	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	queued := 0
	for i := 0; i < 40; i++ {
		s.urgentLast = time.Now().Add(-100 * time.Millisecond)
		before := len(s.unacked)
		s.queueMuxCtrlChunk(chunkOf(
			[][]byte{muxEncode(uint32(100+i), muxRST, 0, nil)},
			[]essentialIdentity{{}}))
		if s.urgentTokens < 0 {
			t.Fatalf("essential churn drove tokens negative: %v",
				s.urgentTokens)
		}
		if len(s.unacked) > before {
			queued++
			if s.urgentTokens < ackExemptFloor()-1 {
				t.Fatalf("essential spent the reserve: %v",
					s.urgentTokens)
			}
		}
	}
	if queued == 0 || len(s.essentialRetry) == 0 {
		t.Fatalf("churn queued=%d retry=%d, want both",
			queued, len(s.essentialRetry))
	}
	// The barrier queues churn behind the first shed
	// frame instead of letting it skim refill increments
	// at the essential gate, so WIN credit return
	// progresses from tokens above that gate without
	// spending it, and serves the retry flush turn.
	before := len(s.unacked)
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != before+1 {
		t.Fatal("WIN blocked above the essential gate")
	}
	if s.urgentTokens < ackExemptFloor()+128-1 {
		t.Fatalf("WIN spent the essential gate: %v", s.urgentTokens)
	}
	if !s.essentialFairServedWin {
		t.Fatal("WIN progress did not serve the retry flush turn")
	}
	before = len(s.unacked)
	// A retransmission still progresses on refill, leaving
	// the full floor behind for the waiting essential gate.
	s.urgentLast = time.Now().Add(-2 * time.Second)
	if !s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmission starved by essential churn")
	}
	s.urgentTokens -= udpMaxDatagram
	if s.urgentTokens < ackExemptFloor()-1 {
		t.Fatalf("retransmission spent the essential floor: %v",
			s.urgentTokens)
	}
	// The retry flush queues waiting essential frames
	// within its per-tick share, then WIN credit return
	// and another retransmission follow on refill.
	s.urgentLast = time.Now().Add(-2 * time.Second)
	s.flushEssentialRetry()
	if len(s.unacked) <= before {
		t.Fatal("waiting essential frame not queued after refill")
	}
	if flushed := len(s.unacked) - before; flushed > 11 {
		t.Fatalf("retry flush exceeded per-tick share: %d packets",
			flushed)
	}
	before = len(s.unacked)
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.urgentLast = time.Now().Add(-2 * time.Second)
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != before+1 {
		t.Fatal("WIN starved after essential churn")
	}
	if !s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmission starved after WIN progress")
	}
}
