package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// At an effective rate whose droppable share burst is
// exactly one maximum packet, a WIN-carrying pool packet
// must not spend the whole share bucket through the
// ordinary gates in the tick that re-grants shed WIN
// credit: the writer chunk reaches the session after
// the tick, needs its share charge, and would shed
// behind the pool packet every tick, indefinitely. The
// owed WIN packet sends first and the pool keeps
// draining on the following refills.
func TestWinPoolShareBurstOwedWinAfterTick(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	s.estRate = 256 << 10
	if burst := s.droppableBurst(); burst != udpMaxDatagram {
		t.Fatalf("share burst=%v, want %d", burst, udpMaxDatagram)
	}
	// Held shed WIN credit, then a pool of maximum
	// WIN-carrying droppable retransmissions gated at
	// empty buckets.
	s.urgentTokens, s.droppableTokens = 0, 0
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if len(s.shedWin) != 1 {
		t.Fatalf("shed WIN=%d, want 1 held", len(s.shedWin))
	}
	pool := make([]*udpPkt, 0, 8)
	for i := 0; i < 8; i++ {
		pkt := laneRetxPkt(s, uint64(100+i), udpMaxDatagram, true)
		pkt.data = laneWinChunk(q, 85).data
		pkt.urgentWire = udpMaxDatagram
		pool = append(pool, pkt)
		if s.retransmit(pkt) {
			t.Fatalf("pool packet %d sent at empty buckets", i)
		}
	}
	// Age the pool past protection with standalone ACK
	// serves on simulated refill, the production path.
	aged := false
	for i := 0; i < 10000 && !aged; i++ {
		refillExemptAfter(s, 10*time.Millisecond)
		s.sendACK()
		aged = true
		for _, pkt := range pool {
			if s.retxWaitingAge[pkt.seq] < retxAgeProtectUnits {
				aged = false
			}
		}
	}
	if !aged {
		t.Fatal("pool never reached protection age")
	}
	// First pool packet sends on the share burst,
	// arming the owed WIN first turn.
	refillExemptAfter(s, 10*time.Millisecond)
	if !s.retransmit(pool[0]) {
		t.Fatalf("first pool packet stranded: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
	if !s.winFirstTurnOwed() {
		t.Fatal("WIN first turn not owed after pool send")
	}
	poolSent := 1
	winAt := time.Duration(-1)
	for i := 0; i < 100; i++ {
		refillExemptAfter(s, 10*time.Millisecond)
		if laneTickLanes(s, trunk, pool...) && winAt < 0 {
			winAt = time.Duration(i+1) * 10 * time.Millisecond
		}
		laneDrainUrgent(s, 1000)
		poolSent = 0
		for _, pkt := range pool {
			if pkt.retries > 0 {
				poolSent++
			}
		}
		if s.droppableTokens < -udpMaxDatagram-1 {
			t.Fatalf("step %d: share debt %v below one-packet floor",
				i, s.droppableTokens)
		}
	}
	if winAt < 0 || winAt > 100*time.Millisecond {
		t.Fatalf("owed WIN sent at %v, want within 100ms of ticks", winAt)
	}
	if poolSent < 3 {
		t.Fatalf("pool sent %d packets, want continued drain", poolSent)
	}
	if len(s.shedWin) != 0 {
		t.Fatalf("shed WIN still held: %d", len(s.shedWin))
	}
}

// Alternating ACK and STATUS supply between ticks must
// not starve the essential retry flush or waiting WIN
// credit at the slow-rate bucket cap. Each standalone
// serve leaves the bucket at the level the next
// datagram's need measures from, and fresh supply of
// the other lane arrives before the tick: the flush
// and the WIN chunk, which reaches the session after
// the tick, still make progress in bounded simulated
// time, and both standalone lanes keep sending.
func TestAlternatingAckStatusSupplyFlushWinProgress(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	if cap := s.urgentTokenCap(); cap != 4224 {
		t.Fatalf("slow cap=%v, want 4224", cap)
	}
	queueEssentialRetry(t, s, 2)
	s.urgentTokens, s.droppableTokens = 0, 0
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	s.sendACK()
	s.sendStatus(statusOK)
	if !s.ackWaiting || !s.statusWaiting || len(s.shedWin) != 1 {
		t.Fatalf("setup: ack=%v status=%v shed=%d",
			s.ackWaiting, s.statusWaiting, len(s.shedWin))
	}
	flushAt := time.Duration(-1)
	winAt := time.Duration(-1)
	standaloneSends := 0
	for i := 0; i < 3000; i++ {
		sim := time.Duration(i+1) * 10 * time.Millisecond
		refillExemptAfter(s, 10*time.Millisecond)
		before := s.urgentPkts
		if laneTickLanes(s, trunk) && winAt < 0 {
			winAt = sim
		}
		standaloneSends += s.urgentPkts - before
		laneDrainUrgent(s, 1000)
		if flushAt < 0 && len(s.essentialRetry) == 0 {
			flushAt = sim
		}
		// Fresh standalone supply between ticks,
		// alternating which lane arrives first.
		if i%2 == 0 {
			s.sendACK()
			s.sendStatus(statusOK)
		} else {
			s.sendStatus(statusOK)
			s.sendACK()
		}
		laneDrainUrgent(s, 1000)
		if flushAt >= 0 && winAt >= 0 && sim > 15*time.Second {
			break
		}
	}
	if winAt < 0 || winAt > 15*time.Second {
		t.Fatalf("WIN sent at %v under alternating supply", winAt)
	}
	if flushAt < 0 || flushAt > 15*time.Second {
		t.Fatalf("essential flush drained at %v under alternating supply",
			flushAt)
	}
	if standaloneSends == 0 {
		t.Fatal("standalone lanes made no progress")
	}
}

// Gathered WIN credit stays visible as waiting credit
// while the writer holds the batch: the owed episode
// survives served-turn sync, and the count clears when
// the actor takes custody of the chunk.
func TestGatheredWinVisibleWhileWriterHoldsBatch(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	trunk.writer.enqueueWin(3, 4096)
	frames := trunk.writer.gatherCtrl()
	if len(frames) == 0 {
		t.Fatal("writer gathered no WIN frame")
	}
	if !s.winWaiting() {
		t.Fatal("gathered WIN credit invisible to winWaiting")
	}
	if credit := s.winWaitingCredit(); credit != 4096 {
		t.Fatalf("gathered WIN credit=%d, want 4096", credit)
	}
	// An owed episode measured against the gathered
	// credit survives sync while the batch is held.
	s.shareRetxServed = true
	s.droppableRetxWaiting = true
	s.syncControlTurns()
	if !s.shareRetxServed {
		t.Fatal("sync cleared owed episode behind gathered WIN")
	}
	var chunk muxCtrlChunk
	chunk.parked = true
	for _, f := range frames {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f.frame)))
		chunk.data = append(chunk.data, lb[:]...)
		chunk.data = append(chunk.data, f.frame...)
		chunk.ids = append(chunk.ids, essentialIdentity{
			stream: f.stream, pending: f.pending,
			queue: f.queue, gen: f.gen,
		})
		if f.winGathered {
			chunk.winGathered++
			chunk.winGatheredCredit += int64(f.winCredit)
		}
	}
	s.queueMuxCtrlChunk(chunk)
	if trunk.writer.winGathered != 0 {
		t.Fatalf("gathered count=%d after custody, want 0",
			trunk.writer.winGathered)
	}
	_ = q
}

// With ACK and STATUS both waiting and a WIN turn owed,
// a packed WIN chunk splits to a smallest packet that
// sends at the bucket level a standalone serve leaves,
// instead of packing to a maximum packet against an
// uncapped reserve and shedding whole.
func TestPackedOwedWinSplitsAtStandaloneLevel(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	queueEssentialRetry(t, s, 1)
	// Held shed WIN credit, then two maximum
	// WIN-carrying retransmissions: the first sends on
	// the share burst, the second gates behind it,
	// arming the owed WIN turn.
	s.urgentTokens, s.droppableTokens = 0, 0
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	refillExemptAfter(s, 10*time.Second)
	first := laneRetxPkt(s, 100, udpMaxDatagram, true)
	first.data = laneWinChunk(q, 85).data
	first.urgentWire = udpMaxDatagram
	second := laneRetxPkt(s, 101, udpMaxDatagram, true)
	second.data = laneWinChunk(q, 85).data
	second.urgentWire = udpMaxDatagram
	if !s.retransmit(first) {
		t.Fatalf("first retransmission stranded: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
	if s.retransmit(second) {
		t.Fatal("second retransmission sent without share")
	}
	if !s.winFirstTurnOwed() {
		t.Fatal("WIN turn not owed")
	}
	// Both standalone lanes defer, then refill leaves
	// the bucket at the standalone serve level.
	s.sendACK()
	s.sendStatus(statusOK)
	if !s.ackWaiting || !s.statusWaiting {
		t.Fatalf("standalone waiting: ack=%v status=%v",
			s.ackWaiting, s.statusWaiting)
	}
	refillExemptAfter(s, 10*time.Second)
	s.urgentTokens = 4096
	before := s.urgentPkts
	s.queueMuxCtrlChunk(laneWinChunk(q, 85))
	if s.urgentPkts <= before {
		t.Fatalf("packed owed WIN shed whole: tokens=%v share=%v shed=%d",
			s.urgentTokens, s.droppableTokens, len(s.shedWin))
	}
	pkt := s.unacked[s.nextSeq-1]
	if pkt == nil || len(pkt.wire) != paddedWireLen(24) {
		wire := -1
		if pkt != nil {
			wire = len(pkt.wire)
		}
		t.Fatalf("packed WIN packet wire=%d, want smallest %d",
			wire, paddedWireLen(24))
	}
}
