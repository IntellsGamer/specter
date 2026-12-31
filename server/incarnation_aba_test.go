package main

import (
	"testing"
	"time"
)

// A parked DATA/FIN/WIN tail from one incarnation stays
// stale after the sid is reused, the reuse exits, and a
// third incarnation arrives. Occupant-only checks deliver
// the tail to the third incarnation in that sequence.
func TestABAOldTailDroppedAfterReuseExits(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.cwnd = 1 << 20
	s.peerRwnd = 1 << 20
	s.pacerTokens = 1 << 20
	s.pacerLast = time.Now()
	s.urgentTokens = 1 << 20
	s.urgentLast = time.Now()

	q1 := newOutQueue()
	trunk.writer.register(7, q1)
	s1 := &muxStream{
		id: 7, trunk: trunk, outQ: q1,
		dead: make(chan struct{}), gen: q1.gen,
	}
	trunk.streams[7] = s1
	trunk.writer.notePublished(7, s1, &muxPending{id: 7, gen: q1.gen})

	oldTail := chunkOf([][]byte{
		muxEncode(7, muxDATA, 0, []byte("old-tail")),
		muxEncode(7, muxFIN, 0, nil),
	}, []essentialIdentity{{queue: q1, gen: q1.gen}, {queue: q1, gen: q1.gen}})
	oldTailUnstamped := chunkOf([][]byte{
		muxEncode(7, muxDATA, 0, []byte("old-tail")),
		muxEncode(7, muxFIN, 0, nil),
	}, []essentialIdentity{{queue: q1}, {queue: q1}})
	oldWin := chunkOf(
		[][]byte{muxEncode(7, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q1, gen: q1.gen}})
	oldRST := chunkOf(
		[][]byte{muxEncode(7, muxRST, 0, nil)},
		[]essentialIdentity{{stream: s1, gen: s1.gen}})

	// Normal completion with no reuse: the tail still goes.
	delete(trunk.streams, 7)
	trunk.writer.unregister(7, q1)
	q1.drain()
	if kept := trunk.writer.revalidateChunk(oldTail); len(kept.data) == 0 {
		t.Fatal("completion tail dropped before any reuse")
	}

	assertOldDropped := func(stage string) {
		t.Helper()
		if kept := trunk.writer.revalidateChunk(oldTail); len(kept.data) != 0 {
			t.Fatalf("%s: old DATA/FIN tail survived", stage)
		}
		if kept := trunk.writer.revalidateChunk(oldTailUnstamped); len(kept.data) != 0 {
			t.Fatalf("%s: unstamped old DATA/FIN tail survived", stage)
		}
		s.urgentTokens = 1 << 20
		s.urgentLast = time.Now()
		s.queueMuxCtrlChunk(oldWin)
		if len(s.unacked) != 0 {
			t.Fatalf("%s: old WIN emitted", stage)
		}
		if e, ok := s.shedWin[7]; ok && e.credit != 0 {
			t.Fatalf("%s: old WIN credit held for re-grant: %d", stage, e.credit)
		}
		s.appendMuxChunk(oldTail)
		if len(s.sendBuf) != 0 {
			t.Fatalf("%s: old tail entered send buffer", stage)
		}
	}

	// Reuse: a new pending incarnation supersedes the old
	// one from SYN time, publishes, then exits.
	p2 := &muxPending{id: 7, dead: make(chan struct{})}
	trunk.pending[7] = p2
	trunk.writer.noteIncarnationStart(7, p2)
	assertOldDropped("reuse pending")

	q2 := newOutQueue()
	q2.gen = p2.gen
	s2 := &muxStream{
		id: 7, trunk: trunk, outQ: q2,
		dead: make(chan struct{}), gen: p2.gen,
	}
	delete(trunk.pending, 7)
	trunk.streams[7] = s2
	trunk.writer.notePublished(7, s2, p2)
	trunk.writer.register(7, q2)
	assertOldDropped("reuse live")

	delete(trunk.streams, 7)
	trunk.writer.unregister(7, q2)
	q2.drain()
	assertOldDropped("reuse exited, sid vacant")

	// Third incarnation: the old tail, WIN, and RST must
	// not act on it.
	p3 := &muxPending{id: 7, dead: make(chan struct{})}
	trunk.pending[7] = p3
	trunk.writer.noteIncarnationStart(7, p3)
	assertOldDropped("third pending")
	s.queueMuxCtrlChunk(oldRST)
	if len(s.unacked) != 0 {
		t.Fatal("old RST emitted against third incarnation")
	}

	// The third incarnation's own frames still go out.
	q3 := newOutQueue()
	q3.gen = p3.gen
	delete(trunk.pending, 7)
	trunk.writer.register(7, q3)
	defer q3.drain()
	ownTail := chunkOf(
		[][]byte{muxEncode(7, muxDATA, 0, []byte("own"))},
		[]essentialIdentity{{queue: q3, gen: q3.gen}})
	if kept := trunk.writer.revalidateChunk(ownTail); len(kept.data) == 0 {
		t.Fatal("third incarnation DATA dropped")
	}
	s.urgentTokens = 1 << 20
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(7, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q3, gen: q3.gen}}))
	if len(s.unacked) != 1 {
		t.Fatal("third incarnation WIN not emitted")
	}
}

// An unbound RST queued before any incarnation used the
// sid is superseded permanently by the first incarnation,
// not only while that incarnation occupies the sid.
func TestUnboundRSTSupersededByFirstIncarnation(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	trunk.writer.enqueueControl(muxEncode(11, muxRST, 0, nil), false)

	p1 := &muxPending{id: 11, dead: make(chan struct{})}
	trunk.pending[11] = p1
	trunk.writer.noteIncarnationStart(11, p1)
	delete(trunk.pending, 11)

	p2 := &muxPending{id: 11, dead: make(chan struct{})}
	trunk.pending[11] = p2
	trunk.writer.noteIncarnationStart(11, p2)
	for _, f := range trunk.writer.gather() {
		if len(f.frame) >= 8 && f.frame[4] == muxRST {
			t.Fatal("unbound RST gathered against a later incarnation")
		}
	}
}

// Retained generations and tombstones are hard-capped, and
// eviction cannot resurrect a stamped frame: a missing sid
// entry fails closed and a later incarnation carries a
// different generation.
func TestTombstoneEvictionBounded(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer
	q1 := newOutQueue()
	w.register(7, q1)
	oldTail := chunkOf(
		[][]byte{muxEncode(7, muxFIN, 0, nil)},
		[]essentialIdentity{{queue: q1, gen: q1.gen}})
	w.unregister(7, q1)
	q1.drain()

	// Churn distinct sids past the cap: the sid 7 generation
	// entry is evicted, and the stamped tail stays stale.
	for i := 0; i < incarnationTombstoneCap+100; i++ {
		sid := uint32(1000 + i)
		q := newOutQueue()
		w.register(sid, q)
		w.unregister(sid, q)
		q.drain()
	}
	w.mu.Lock()
	sidEntries := len(w.sidGen)
	w.mu.Unlock()
	if sidEntries > incarnationTombstoneCap {
		t.Fatalf("sid generation entries=%d past cap %d",
			sidEntries, incarnationTombstoneCap)
	}
	if kept := w.revalidateChunk(oldTail); len(kept.data) != 0 {
		t.Fatal("stamped tail resurrected by generation eviction")
	}
	q3 := newOutQueue()
	w.register(7, q3)
	defer q3.drain()
	if kept := w.revalidateChunk(oldTail); len(kept.data) != 0 {
		t.Fatal("stamped tail delivered to later incarnation after eviction")
	}

	// Churn one sid past the cap: tombstoned identities stay
	// bounded.
	for i := 0; i < incarnationTombstoneCap+100; i++ {
		q := newOutQueue()
		w.register(9, q)
		w.unregister(9, q)
		q.drain()
	}
	w.mu.Lock()
	dead := len(w.deadQueues) + len(w.deadStreams) + len(w.deadPending)
	deadOrder := len(w.deadOrder)
	w.mu.Unlock()
	if dead > incarnationTombstoneCap || deadOrder > incarnationTombstoneCap {
		t.Fatalf("tombstones dead=%d order=%d past cap %d",
			dead, deadOrder, incarnationTombstoneCap)
	}
}

// Droppable WIN/PONG may only spend exempt tokens above a
// one-maximum-datagram retransmit reserve, so a steady
// keepalive stream cannot skim refill increments and starve
// retransmissions. Essential control keeps its reserve
// below zero.
func TestDroppableCannotSkimRetransmitReserve(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 1000 // effective rate floored at one datagram per second
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	win := chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}})

	// Exactly the retransmit reserve: WIN sheds and holds
	// its credit, the reserve stays for a retransmission.
	s.urgentTokens = udpMaxDatagram
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 0 {
		t.Fatal("droppable WIN spent the retransmit reserve")
	}
	if s.shedWin[3].credit != 65536 {
		t.Fatal("reserve-shed WIN credit not held")
	}
	if s.urgentTokens < udpMaxDatagram {
		t.Fatal("retransmit reserve not intact after WIN shed")
	}
	// The reserve plus refill reaches the waiting WIN
	// gate first: a maximum-size retransmission leaves
	// that gate affordable until WIN serves its turn,
	// then the bypass admits it.
	s.urgentLast = time.Now().Add(-2 * time.Second)
	if s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmit bypassed the waiting WIN gate")
	}
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 1 || !s.essentialFairServedWin {
		t.Fatalf("WIN did not serve its turn: unacked=%d served=%v",
			len(s.unacked), s.essentialFairServedWin)
	}
	if !s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmit not admitted after WIN served")
	}
	s.unacked = map[uint64]*udpPkt{}
	s.urgentPkts, s.urgentByt = 0, 0

	// One WIN packet above the reserve: it goes, leaving
	// the reserve behind.
	s.urgentTokens = udpMaxDatagram + 128
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 1 {
		t.Fatal("droppable WIN above the reserve not emitted")
	}
	if s.urgentTokens < udpMaxDatagram-1 {
		t.Fatalf("WIN left tokens %v below the reserve", s.urgentTokens)
	}

	// A PONG every 1/13s against the floored exempt
	// refill: each PONG wire packet is 128 bytes, so an
	// uncapped droppable lane skims 1664 B/s and tokens
	// never reach retransmit size. With the reserve they
	// accumulate.
	s.urgentTokens = 0
	s.urgentPkts = 0
	s.urgentByt = 0
	base := len(s.unacked)
	pong := chunkOf(
		[][]byte{muxEncode(0, muxPONG, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}})
	for i := 0; i < 40; i++ {
		s.urgentLast = time.Now().Add(-time.Second / 13)
		s.queueMuxCtrlChunk(pong)
	}
	if emitted := len(s.unacked) - base; emitted >= 40 {
		t.Fatalf("all %d PONGs emitted; droppable lane not capped", emitted)
	}
	if s.urgentTokens < udpMaxDatagram {
		t.Fatalf("retransmit reserve spent by PONG skim: tokens=%v", s.urgentTokens)
	}
	s.urgentLast = time.Now().Add(-2 * time.Second)
	if !s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatalf("retransmit starved by PONG skim: tokens=%v", s.urgentTokens)
	}

	// Essential control below its reserve gate sheds to
	// retry without driving the bucket negative, and
	// queues once refill reaches the gate.
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.urgentPkts = 0
	s.urgentByt = 0
	before := len(s.unacked)
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxRST, 0, nil)},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != before || s.urgentTokens < 0 ||
		len(s.essentialRetry) != 1 {
		t.Fatal("essential control queued below its reserve gate")
	}
	s.urgentLast = time.Now().Add(-5 * time.Second)
	s.flushEssentialRetry()
	if len(s.unacked) != before+1 ||
		s.urgentTokens < ackExemptFloor() {
		t.Fatal("essential control not queued after refill")
	}
}
