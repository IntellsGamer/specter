package main

import (
	"testing"
	"time"
)

// While essential frames wait in retry, the ACK/STATUS/RST
// charge floor is the highest competing gate and the slow
// bucket cap stays above it, so the charge is real rather
// than identically zero, an ACK stream pins at that gate
// instead of below it, and a maximum-size WIN packet and
// the waiting essential frame both still progress.
func TestAckChargeAndWinGateWhileEssentialWaiting(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000 // slow cap floor
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()

	// One essential frame held in retry.
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(999, muxRST, 0, nil)},
		[]essentialIdentity{{}}))
	if len(s.essentialRetry) != 1 || !s.essentialWaiting {
		t.Fatalf("retry=%d waiting=%v, want one waiting frame",
			len(s.essentialRetry), s.essentialWaiting)
	}

	// Every waiting gate fits within the slow cap.
	capTokens := s.urgentTokenCap()
	if capTokens != 4224 {
		t.Fatalf("slow cap=%v, want 4224", capTokens)
	}
	for name, gate := range map[string]float64{
		"ack floor":     ackExemptFloorWaiting(),
		"droppable max": droppableReserveWaiting() + udpMaxDatagram,
		"essential max": ackExemptFloor() + udpMaxDatagram,
		"retx max":      ackExemptFloor() + udpMaxDatagram,
	} {
		if gate > capTokens {
			t.Fatalf("%s gate %v above cap %v", name, gate, capTokens)
		}
	}

	// ACK and STATUS charges from a full bucket are the
	// real wire lengths, and a flood stops at the waiting
	// floor, never below it: below the gate the datagram
	// is deferred instead of charged in part.
	s.urgentTokens = capTokens
	s.urgentLast = time.Now()
	if ok, _ := s.chargeExemptGate(128); !ok {
		t.Fatal("ACK gate closed at a full bucket while essential waits")
	}
	if s.urgentTokens > capTokens-127 {
		t.Fatalf("ACK charge while essential waits forgiven: %v",
			s.urgentTokens)
	}
	before := s.urgentTokens
	if ok, _ := s.chargeExemptGate(64); !ok {
		t.Fatal("STATUS gate closed above the waiting floor")
	}
	if s.urgentTokens > before-63 {
		t.Fatalf("STATUS charge while essential waits forgiven: %v -> %v",
			before, s.urgentTokens)
	}
	for i := 0; i < 100; i++ {
		s.chargeExemptGate(128)
	}
	if s.urgentTokens < ackExemptFloorWaiting()-1 {
		t.Fatalf("ACK flood pinned below waiting floor: %v",
			s.urgentTokens)
	}

	// A packed maximum-size WIN packet is affordable at
	// the pinned level: its gate is the waiting floor.
	frames := make([][]byte, 0, 85)
	ids := make([]essentialIdentity, 0, 85)
	for i := 0; i < 85; i++ {
		frames = append(frames,
			muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}))
		ids = append(ids, essentialIdentity{queue: q, gen: q.gen})
	}
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(frames, ids))
	if len(s.unacked) != 1 {
		t.Fatal("packed WIN shed at the waiting ACK floor")
	}
	if !s.essentialFairServedWin {
		t.Fatal("packed WIN progress did not serve the retry turn")
	}

	// The waiting essential frame then flushes on its
	// served turn.
	s.flushEssentialRetry()
	if len(s.unacked) != 2 || len(s.essentialRetry) != 0 ||
		s.essentialWaiting {
		t.Fatalf("essential flush after WIN: unacked=%d retry=%d waiting=%v",
			len(s.unacked), len(s.essentialRetry), s.essentialWaiting)
	}
}

// A shed PING is droppable keepalive loss, not essential
// state: it never marks essential frames waiting, and an
// admitted PING charges the droppable share like PONG.
func TestPingShedDoesNotMarkEssentialWaiting(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	ping := chunkOf(
		[][]byte{muxEncode(0, muxPING, 0,
			[]byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}})

	// Below the droppable gate the PING sheds silently.
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(ping)
	if len(s.unacked) != 0 || len(s.essentialRetry) != 0 ||
		s.essentialWaiting {
		t.Fatalf("shed PING left essential state: unacked=%d retry=%d waiting=%v",
			len(s.unacked), len(s.essentialRetry), s.essentialWaiting)
	}

	// At the urgent bound a PING/WIN packet sheds the same
	// way, WIN credit held, still no essential state.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.urgentPkts = urgentMaxPkts
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{
			muxEncode(0, muxPING, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8}),
			muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}),
		},
		[]essentialIdentity{{}, {queue: q, gen: q.gen}}))
	if len(s.unacked) != 0 || s.essentialWaiting ||
		s.shedWin[3].credit == 0 {
		t.Fatalf("bound PING/WIN shed: unacked=%d waiting=%v credit=%d",
			len(s.unacked), s.essentialWaiting, s.shedWin[3].credit)
	}
	s.urgentPkts = 0
	s.shedWin = nil

	// Admitted, a PING charges the droppable share.
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(ping)
	if len(s.unacked) != 1 {
		t.Fatal("affordable PING not queued")
	}
	if s.droppableTokens > s.droppableBurst()-127 {
		t.Fatalf("PING escaped droppable share: %v", s.droppableTokens)
	}
	if s.essentialWaiting {
		t.Fatal("admitted PING marked essential waiting")
	}
}

// The essential retry flush takes only a per-tick share
// and, while a competing lane waits unserved, leaves the
// highest competing gate affordable, so WIN credit return
// and retransmissions progress in turn instead of the
// flush skimming every refill increment.
func TestEssentialRetryTickShareLeavesCompetingProgress(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()

	// Forty essential frames held in retry.
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	for i := 0; i < 40; i++ {
		s.queueMuxCtrlChunk(chunkOf(
			[][]byte{muxEncode(uint32(100+i), muxRST, 0, nil)},
			[]essentialIdentity{{}}))
	}
	if len(s.essentialRetry) != 40 || !s.essentialWaiting {
		t.Fatalf("retry=%d waiting=%v, want 40 waiting",
			len(s.essentialRetry), s.essentialWaiting)
	}
	// Held WIN credit is the competing lane.
	s.shedWin = map[uint32]shedWinEntry{
		3: {credit: 65536, queue: q, gen: q.gen},
	}

	// From a full bucket the unserved flush spends only
	// the tokens above the fair reserve: two smallest
	// packets, leaving the packed WIN and maximum
	// retransmission gates affordable.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.flushEssentialRetry()
	if len(s.unacked) != 2 {
		t.Fatalf("unserved flush queued %d packets, want 2",
			len(s.unacked))
	}
	if s.urgentTokens < ackExemptFloorWaiting()-1 {
		t.Fatalf("flush spent the fair reserve: %v", s.urgentTokens)
	}
	// A maximum-size retransmission does not bypass the
	// waiting WIN gate: it waits for WIN to serve its turn
	// instead of leaving only the floor reserve, below
	// both the WIN and essential gates.
	if s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("maximum retransmission bypassed the waiting WIN gate")
	}

	// WIN progress serves the turn; the next flush may
	// spend below the reserve, still within its share.
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != 3 || !s.essentialFairServedWin {
		t.Fatalf("WIN after flush: unacked=%d served=%v",
			len(s.unacked), s.essentialFairServedWin)
	}
	s.flushEssentialRetry()
	if flushed := len(s.unacked) - 3; flushed <= 2 || flushed > 11 {
		t.Fatalf("served flush queued %d packets, want share-bounded >2",
			flushed)
	}
	if len(s.essentialRetry) == 0 || !s.essentialWaiting {
		t.Fatal("retry drained past its per-tick share")
	}

	// Refill then admits WIN and retransmission progress
	// again; neither lane starves behind the retry queue.
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.urgentLast = time.Now().Add(-2 * time.Second)
	before := len(s.unacked)
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != before+1 {
		t.Fatal("WIN starved behind essential retry")
	}
	if !s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmission starved behind essential retry")
	}
}

// A new essential first transmission queues behind frames
// already waiting in retry instead of bypassing the flush
// share bound and skimming refill ahead of other lanes.
func TestEssentialBarrierQueuesBehindRetry(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, _ := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000

	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(100, muxRST, 0, nil)},
		[]essentialIdentity{{}}))
	if len(s.essentialRetry) != 1 {
		t.Fatalf("retry=%d, want 1", len(s.essentialRetry))
	}

	// Even from a full bucket the next essential frame
	// waits behind the retry queue, spending nothing.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(101, muxRST, 0, nil)},
		[]essentialIdentity{{}}))
	if len(s.unacked) != 0 || len(s.essentialRetry) != 2 {
		t.Fatalf("barrier bypassed: unacked=%d retry=%d",
			len(s.unacked), len(s.essentialRetry))
	}
	if s.urgentTokens < s.urgentTokenCap()-1 {
		t.Fatalf("barrier shed spent tokens: %v", s.urgentTokens)
	}

	// The flush itself bypasses the barrier and drains
	// both frames in order.
	s.flushEssentialRetry()
	if len(s.unacked) != 2 || len(s.essentialRetry) != 0 ||
		s.essentialWaiting {
		t.Fatalf("flush behind barrier: unacked=%d retry=%d waiting=%v",
			len(s.unacked), len(s.essentialRetry), s.essentialWaiting)
	}
}

// A droppable retransmission, PING included, holds
// priority over droppable first transmissions while it is
// share-gated, and charges both buckets when admitted.
func TestDroppableRetxPriorityOverFirstTransmissions(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 2
	s.validated = true
	s.fsProven = true
	s.estRate = 1000
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()

	ping := chunkOf(
		[][]byte{muxEncode(0, muxPING, 0,
			[]byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}})
	pkt := &udpPkt{
		seq: 1, data: ping.data, wire: make([]byte, udpMaxDatagram),
		sentAt:    time.Now().Add(-time.Second),
		firstSent: time.Now().Add(-time.Second),
		urgent:    true, urgentWire: udpMaxDatagram,
	}
	s.unacked[1] = pkt
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 500
	s.droppableLast = time.Now()
	if _, ok := s.retransmitGate(pkt); ok {
		t.Fatal("PING retransmit escaped the droppable share")
	}
	if !s.droppableRetxWaiting {
		t.Fatal("gated droppable retransmit did not hold priority")
	}

	// A WIN first transmission sends once and serves its
	// turn; a PING first transmission and further WIN
	// packets shed behind the hold until the
	// retransmission is served.
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	win := chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}})
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 2 {
		t.Fatalf("WIN first transmission shed behind droppable retx: unacked=%d",
			len(s.unacked))
	}
	s.queueMuxCtrlChunk(ping)
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 2 || s.shedWin[3].credit == 0 {
		t.Fatalf("first transmissions skimmed droppable retx after WIN turn: unacked=%d credit=%d",
			len(s.unacked), s.shedWin[3].credit)
	}
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()

	// Once the share affords it, the retransmission is
	// admitted and charges both buckets, clearing the
	// priority hold.
	dropCharge, ok := s.retransmitGate(pkt)
	if !ok || dropCharge != udpMaxDatagram {
		t.Fatalf("droppable retx gate = %d, %v", dropCharge, ok)
	}
	s.chargeRetransmit(pkt, dropCharge)
	if s.droppableRetxWaiting {
		t.Fatal("droppable retx priority not cleared on admission")
	}
	if s.droppableTokens > 1 {
		t.Fatalf("droppable retx share not charged: %v",
			s.droppableTokens)
	}
}
