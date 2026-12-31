package main

import (
	"testing"
	"time"
)

// slowExemptSession builds a mux session at the slow-rate
// bucket cap floor: effective rate 1280 B/s, aggregate
// refill 853 B/s, bucket cap 4224 bytes.
func slowExemptSession(t *testing.T) (*udpSession, *muxTrunk, *outQueue) {
	t.Helper()
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	t.Cleanup(func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps })
	refillControlBucket()
	t.Cleanup(refillControlBucket)

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000
	s.rto = 250 * time.Millisecond
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	q := newOutQueue()
	trunk.writer.register(3, q)
	t.Cleanup(q.drain)
	return s, trunk, q
}

func queueEssentialRetry(t *testing.T, s *udpSession, n int) {
	t.Helper()
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	for i := 0; i < n; i++ {
		s.queueMuxCtrlChunk(chunkOf(
			[][]byte{muxEncode(uint32(100+i), muxRST, 0, nil)},
			[]essentialIdentity{{}}))
	}
	if len(s.essentialRetry) != n || !s.essentialWaiting {
		t.Fatalf("retry=%d waiting=%v, want %d waiting",
			len(s.essentialRetry), s.essentialWaiting, n)
	}
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
}

// Standalone ACK, STATUS, and RST datagrams gate on the
// aggregate exempt bucket and charge in full: on a slow
// path an ACK flood sends only the bucket burst above
// the floor and then defers at the refill rate, instead
// of running at the global control rate with the excess
// forgiven.
func TestAckStatusRstGatedOnAggregateBucket(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	if cap := s.urgentTokenCap(); cap != 4224 {
		t.Fatalf("slow cap=%v, want 4224", cap)
	}
	for i := 0; i < 100; i++ {
		s.sendACK()
	}
	// Thirteen 128-byte ACKs spend the 1664 bytes above
	// the 2560-byte floor; the rest defer.
	if s.urgentTokens < ackExemptFloor() ||
		s.urgentTokens >= s.ackGate() {
		t.Fatalf("ACK flood tokens=%v, want [%v,%v)",
			s.urgentTokens, ackExemptFloor(), s.ackGate())
	}
	if !s.ackWaiting {
		t.Fatal("ACK flood did not defer at the aggregate gate")
	}
	if wait := time.Until(s.ackDeadline); wait < 50*time.Millisecond ||
		wait > time.Second {
		t.Fatalf("ACK deferral wait=%v, want refill time for 128 bytes at 853 B/s", wait)
	}

	// STATUS and RST gate on the same floor: at the floor
	// neither sends nor charges.
	s.urgentTokens = ackExemptFloor()
	s.urgentLast = time.Now()
	s.sendStatus(statusOK)
	s.sendRST(statusGeneral)
	if s.urgentTokens >= ackExemptFloor()+64 {
		t.Fatalf("STATUS/RST escaped the aggregate gate: %v",
			s.urgentTokens)
	}
	// Refill admits them again, charged in full.
	s.urgentLast = time.Now().Add(-time.Second)
	before := s.urgentTokens + 853
	s.sendStatus(statusOK)
	if s.urgentTokens > before-63 {
		t.Fatalf("STATUS not charged in full: %v -> %v",
			before, s.urgentTokens)
	}
	before = s.urgentTokens
	s.sendRST(statusGeneral)
	if s.urgentTokens > before-63 {
		t.Fatalf("RST not charged in full: %v -> %v",
			before, s.urgentTokens)
	}

	// While essential frames wait, the ACK gate rises to
	// 4096 bytes: at the 3968-byte waiting floor an ACK
	// defers, and from a full bucket it charges in full
	// leaving the waiting floor affordable.
	s2, _, _ := slowExemptSession(t)
	queueEssentialRetry(t, s2, 1)
	s2.urgentTokens = ackExemptFloorWaiting()
	s2.urgentLast = time.Now()
	s2.sendACK()
	if !s2.ackWaiting || s2.urgentTokens < ackExemptFloorWaiting() {
		t.Fatalf("ACK at waiting floor: waiting=%v tokens=%v",
			s2.ackWaiting, s2.urgentTokens)
	}
	s2.urgentTokens = s2.urgentTokenCap()
	s2.urgentLast = time.Now()
	s2.sendACK()
	if s2.urgentTokens > s2.urgentTokenCap()-127 ||
		s2.urgentTokens < ackExemptFloorWaiting() {
		t.Fatalf("ACK from full waiting bucket: tokens=%v",
			s2.urgentTokens)
	}
}

// A waiting ACK holds its charge floor against
// retransmissions, essential control, droppable control,
// and the essential retry flush, so small packets in
// those lanes cannot skim below the floor it waits
// above. Reserving the full gate instead made a
// maximum-size packet need more than the bucket cap and
// the flush budget zero at the gate.
func TestAckWaitingReserveAlternation(t *testing.T) {
	// Retransmission: blocked below the ACK gate reserve,
	// admitted from a full bucket leaving the gate behind.
	s, _, _ := slowExemptSession(t)
	s.ackWaiting = true
	pkt := &udpPkt{seq: 1, wire: make([]byte, udpMaxDatagram),
		sentAt: time.Now(), firstSent: time.Now()}
	s.unacked[1] = pkt
	s.urgentTokens = 3000
	s.urgentLast = time.Now()
	if _, ok := s.retransmitGate(pkt); ok {
		t.Fatal("retransmit skimmed the waiting ACK gate")
	}
	if !s.retxWaiting[1] {
		t.Fatal("gated retransmit not recorded waiting")
	}
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	if _, ok := s.retransmitGate(pkt); !ok {
		t.Fatal("retransmit blocked at a full bucket behind waiting ACK")
	}

	// Essential control: a small packet sheds below the
	// ACK gate reserve and queues from a full bucket
	// leaving the gate affordable.
	s2, _, q2 := slowExemptSession(t)
	s2.ackWaiting = true
	s2.urgentTokens = 2600
	s2.urgentLast = time.Now()
	s2.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxRST, 0, nil)},
		[]essentialIdentity{{queue: q2, gen: q2.gen}}))
	if len(s2.unacked) != 0 || len(s2.essentialRetry) != 1 {
		t.Fatalf("small essential skimmed waiting ACK: unacked=%d retry=%d",
			len(s2.unacked), len(s2.essentialRetry))
	}
	s3, _, q3 := slowExemptSession(t)
	s3.ackWaiting = true
	s3.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxRST, 0, nil)},
		[]essentialIdentity{{queue: q3, gen: q3.gen}}))
	if len(s3.unacked) != 1 || s3.urgentTokens < ackExemptFloor()-1 {
		t.Fatalf("essential at full bucket: unacked=%d tokens=%v floor=%v",
			len(s3.unacked), s3.urgentTokens, ackExemptFloor())
	}

	// Essential retry flush: the tokens above the waiting
	// ACK gate, one smallest packet from a full bucket,
	// leaving the full gate affordable for the tick-only
	// ACK retry.
	s4, _, _ := slowExemptSession(t)
	queueEssentialRetry(t, s4, 2)
	s4.ackWaiting = true
	s4.flushEssentialRetry()
	if len(s4.unacked) != 1 || len(s4.essentialRetry) != 1 ||
		s4.urgentTokens < s4.ackGate()-1 {
		t.Fatalf("flush behind waiting ACK: unacked=%d retry=%d tokens=%v floor=%v",
			len(s4.unacked), len(s4.essentialRetry),
			s4.urgentTokens, ackExemptFloorWaiting())
	}

	// WIN credit is held behind a waiting ACK and
	// progresses once the ACK sends from the refill.
	s5, _, q5 := slowExemptSession(t)
	s5.ackWaiting = true
	s5.urgentTokens = ackExemptFloor()
	s5.urgentLast = time.Now()
	win := chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q5, gen: q5.gen}})
	s5.queueMuxCtrlChunk(win)
	if len(s5.unacked) != 0 || s5.shedWin[3].credit == 0 {
		t.Fatalf("WIN skimmed waiting ACK: unacked=%d credit=%d",
			len(s5.unacked), s5.shedWin[3].credit)
	}
	s5.urgentTokens = s5.ackGate()
	s5.urgentLast = time.Now()
	s5.sendACK()
	s5.ackWaiting = false // a successful wire send clears the hold
	s5.queueMuxCtrlChunk(win)
	if len(s5.unacked) != 1 {
		t.Fatal("WIN shed after ACK served")
	}
}

// A gated droppable retransmission holds priority across
// ticks until it is served or acknowledged: droppable
// first transmissions shed behind it and fast or persist
// retransmissions leave its gate affordable.
func TestDroppableRetxWaitingPersistsAcrossTick(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)

	ping := chunkOf(
		[][]byte{muxEncode(0, muxPING, 0,
			[]byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}})
	pkt := &udpPkt{
		seq: 1, data: ping.data, wire: make([]byte, udpMaxDatagram),
		sentAt: time.Now(), firstSent: time.Now(),
		urgent: true, urgentWire: udpMaxDatagram,
	}
	s.unacked[1] = pkt
	s.nextSeq = 2
	s.droppableTokens = 500
	s.droppableLast = time.Now()
	if _, ok := s.retransmitGate(pkt); ok {
		t.Fatal("droppable retransmit escaped the share bucket")
	}
	if !s.droppableRetxWaiting || !s.retxWaiting[1] {
		t.Fatal("gated droppable retransmit did not hold priority")
	}

	// Tick does not clear the hold: the retransmit pass
	// attempts the waiting packet, still share-gated, and
	// the essential flush leaves its gate affordable.
	s.lastSeen = time.Now()
	s.lastActivity.Store(time.Now().UnixNano())
	s.tick()
	if !s.droppableRetxWaiting {
		t.Fatal("tick cleared the droppable retransmit hold")
	}

	// A WIN first transmission does not shed behind the
	// hold: gated retransmissions leave its gate
	// affordable, and its send serves the turn that
	// releases one of them. A PING first transmission
	// still sheds behind the hold.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	before := len(s.unacked)
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != before+1 || s.shedWin[3].credit != 0 {
		t.Fatal("WIN first transmission shed behind droppable retransmit")
	}
	if !s.essentialFairServedWin {
		t.Fatal("WIN first transmission did not serve the WIN turn")
	}
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(0, muxPING, 0,
			[]byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}}))
	if len(s.unacked) != before+1 {
		t.Fatal("PING first transmission skimmed droppable retransmit")
	}
	// Restore full buckets for the gate checks below.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()

	// Fast and persist retransmissions of a maximum-size
	// data packet leave the droppable gate (3840 bytes
	// while essential frames wait) affordable: from a
	// full bucket they are blocked, not skimmed ahead.
	fast := &udpPkt{seq: 2, wire: make([]byte, udpMaxDatagram),
		sentAt: time.Now(), firstSent: time.Now()}
	s.unacked[2] = fast
	s.nextSeq = 3
	if s.retransmit(fast) {
		t.Fatal("fast retransmit skimmed droppable retransmit gate")
	}
	if !s.droppableRetxWaiting {
		t.Fatal("fast retransmit cleared the droppable hold")
	}

	// Serving the droppable retransmission clears the
	// hold and serves the retransmission turn.
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(200, muxRST, 0, nil)},
		[]essentialIdentity{{}}))
	if len(s.essentialRetry) != 1 {
		t.Fatalf("retry=%d, want 1 waiting essential frame",
			len(s.essentialRetry))
	}
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	dropCharge, ok := s.retransmitGate(pkt)
	if !ok {
		t.Fatal("droppable retransmit still gated at full buckets")
	}
	s.chargeRetransmit(pkt, dropCharge)
	if s.droppableRetxWaiting || s.retxWaiting[1] {
		t.Fatal("served droppable retransmit kept its hold")
	}
	if !s.essentialFairServedRetx {
		t.Fatal("droppable retransmit did not serve the retx turn")
	}

	// Acknowledging the waiting packet clears the hold.
	s2, _, _ := slowExemptSession(t)
	pkt2 := &udpPkt{
		seq: 1, data: ping.data, wire: make([]byte, udpMaxDatagram),
		sentAt:    time.Now().Add(-time.Second),
		firstSent: time.Now().Add(-time.Second),
		urgent:    true, urgentWire: udpMaxDatagram,
	}
	s2.unacked[1] = pkt2
	s2.maxSentSeq = 1
	s2.lastAckNext = 1
	s2.droppableTokens = 500
	s2.droppableLast = time.Now()
	if _, ok := s2.retransmitGate(pkt2); ok {
		t.Fatal("droppable retransmit escaped the share bucket")
	}
	s2.onAck(2, 0, 256<<10, 0)
	if s2.droppableRetxWaiting || len(s2.retxWaiting) != 0 {
		t.Fatal("acknowledged droppable retransmit kept its hold")
	}
}

// The essential retry flush reserve is per lane: only a
// WIN packet attempted on the wire serves the WIN turn,
// only a retransmission serves the retransmission turn,
// a gated fast retransmission is visible to the reserve,
// and a flush dropped before the wire spends no turn.
func TestEssentialFairServedPerLane(t *testing.T) {
	// A keepalive packet sheds behind waiting WIN credit
	// and serves no WIN turn; the WIN packet itself does.
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	s.shedWin = map[uint32]shedWinEntry{
		3: {credit: 65536, queue: q, gen: q.gen},
	}
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(0, muxPONG, 0,
			[]byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}}))
	if len(s.unacked) != 0 || s.essentialFairServedWin {
		t.Fatalf("PONG skimmed or served WIN turn: unacked=%d served=%v",
			len(s.unacked), s.essentialFairServedWin)
	}
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != 1 || !s.essentialFairServedWin {
		t.Fatalf("WIN did not serve its turn: unacked=%d served=%v",
			len(s.unacked), s.essentialFairServedWin)
	}

	// A data retransmission serves the retransmission
	// turn only: the flush still leaves the WIN gate
	// affordable while WIN credit waits unserved.
	s2, _, q2 := slowExemptSession(t)
	queueEssentialRetry(t, s2, 10)
	s2.shedWin = map[uint32]shedWinEntry{
		3: {credit: 65536, queue: q2, gen: q2.gen},
	}
	data := &udpPkt{seq: 1, wire: make([]byte, udpMaxDatagram),
		sentAt: time.Now(), firstSent: time.Now()}
	s2.unacked[1] = data
	s2.nextSeq = 2
	s2.chargeRetransmit(data, 0)
	if !s2.essentialFairServedRetx || s2.essentialFairServedWin {
		t.Fatalf("data retransmit served turns: retx=%v win=%v",
			s2.essentialFairServedRetx, s2.essentialFairServedWin)
	}
	s2.urgentTokens = s2.urgentTokenCap()
	s2.urgentLast = time.Now()
	before := len(s2.unacked)
	s2.flushEssentialRetry()
	if flushed := len(s2.unacked) - before; flushed != 2 {
		t.Fatalf("flush behind waiting WIN queued %d, want 2", flushed)
	}
	if s2.urgentTokens < ackExemptFloorWaiting()-1 {
		t.Fatalf("flush spent the WIN reserve: %v", s2.urgentTokens)
	}

	// A WIN packet dropped before the wire (amplification
	// cap) serves no turn and refunds its charge.
	s3, _, q3 := slowExemptSession(t)
	queueEssentialRetry(t, s3, 1)
	s3.validated = false
	s3.bytesRecv.Store(0)
	s3.bytesSent.Store(0)
	s3.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q3, gen: q3.gen}}))
	if s3.essentialFairServedWin {
		t.Fatal("WIN dropped before the wire served the WIN turn")
	}
	if s3.urgentTokens < s3.urgentTokenCap()-1 {
		t.Fatalf("pre-wire WIN drop kept its charge: %v",
			s3.urgentTokens)
	}

	// A gated fast retransmission is visible to the
	// flush reserve even though it is not RTO-due: the
	// flush leaves the maximum retransmission gate
	// affordable and the retransmission then progresses.
	s4, _, _ := slowExemptSession(t)
	queueEssentialRetry(t, s4, 10)
	fast := &udpPkt{seq: 1, wire: make([]byte, udpMaxDatagram),
		sentAt: time.Now(), firstSent: time.Now()}
	s4.unacked[1] = fast
	s4.nextSeq = 2
	s4.urgentTokens = 0
	s4.urgentLast = time.Now()
	if s4.retransmit(fast) {
		t.Fatal("fast retransmit escaped an empty bucket")
	}
	s4.urgentTokens = s4.urgentTokenCap()
	s4.urgentLast = time.Now()
	before = len(s4.unacked)
	s4.flushEssentialRetry()
	if flushed := len(s4.unacked) - before; flushed != 3 {
		t.Fatalf("flush behind fast retransmit queued %d, want 3", flushed)
	}
	if s4.urgentTokens < s4.droppableRetxGateMax()-1 {
		t.Fatalf("flush spent the retransmit reserve: %v", s4.urgentTokens)
	}
	if !s4.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("fast retransmit starved behind essential flush")
	}

	// A flush whose packets all drop before the wire
	// spends no served turn.
	s5, _, _ := slowExemptSession(t)
	queueEssentialRetry(t, s5, 40)
	s5.essentialFairServedWin = true
	s5.validated = false
	s5.bytesRecv.Store(0)
	s5.bytesSent.Store(0)
	s5.flushEssentialRetry()
	if !s5.essentialFairServedWin {
		t.Fatal("flush dropped before the wire spent the served turn")
	}
	if len(s5.essentialRetry) == 0 {
		t.Fatal("retry drained by a pre-wire flush")
	}
}
