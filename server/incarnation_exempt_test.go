package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func chunkOf(frames [][]byte, ids []essentialIdentity) muxCtrlChunk {
	var data []byte
	for _, f := range frames {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f)))
		data = append(data, lb[:]...)
		data = append(data, f...)
	}
	return muxCtrlChunk{data: data, ids: ids}
}

// A stale RST from a dead stream must not be emitted when the
// sid was reused by a pending stream, at writer gather or at
// actor emit. With no reuse it still goes out.
func TestStaleStreamRSTVsNewPending(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentTokens = 1e9
	s.urgentLast = time.Now()

	old := &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	trunk.pending[7] = &muxPending{id: 7}
	trunk.writer.enqueueControlFor(muxEncode(7, muxRST, 0, nil), false, old, nil)
	for _, f := range trunk.writer.gather() {
		if len(f.frame) >= 8 && f.frame[4] == muxRST {
			t.Fatal("writer gathered stale RST against new pending")
		}
	}
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(7, muxRST, 0, nil)},
		[]essentialIdentity{{stream: old}}))
	if len(s.unacked) != 0 {
		t.Fatal("actor emitted stale RST against new pending")
	}

	delete(trunk.pending, 7)
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(7, muxRST, 0, nil)},
		[]essentialIdentity{{stream: old}}))
	if len(s.unacked) != 1 {
		t.Fatal("RST with no reuse not emitted")
	}
}

// DATA/FIN identity survives the writer pending batch: a chunk
// held behind the feed gate drops frames whose queue was
// replaced, keeping live frames in order.
func TestPendingDataChunkStaleDrop(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	oldQ := newOutQueue()
	liveQ := newOutQueue()
	trunk.writer.register(8, liveQ)
	defer liveQ.drain()
	newQ := newOutQueue()
	trunk.writer.register(7, newQ)
	defer newQ.drain()

	chunk := chunkOf([][]byte{
		muxEncode(7, muxDATA, 0, []byte("stale")),
		muxEncode(7, muxFIN, 0, nil),
		muxEncode(8, muxDATA, 0, []byte("live")),
	}, []essentialIdentity{{queue: oldQ}, {queue: oldQ}, {queue: liveQ}})
	kept := trunk.writer.revalidateChunk(chunk)
	frames, rest, ok := splitMuxFrames(kept.data)
	if !ok || len(rest) != 0 || len(frames) != 1 {
		t.Fatalf("kept frames=%d ok=%v rest=%d", len(frames), ok, len(rest))
	}
	if binary.BigEndian.Uint32(frames[0][0:4]) != 8 ||
		!bytes.Contains(frames[0], []byte("live")) {
		t.Fatal("wrong frame survived pending-batch revalidation")
	}
	if len(kept.ids) != 1 || kept.ids[0].queue != liveQ {
		t.Fatal("surviving frame lost its identity")
	}
}

// DATA/FIN identity survives the session send buffer: frames
// waiting for packetization are spliced out when their sid is
// reused, while a frame already partly on the wire is
// committed and its remainder still follows.
func TestSendBufStaleDataFinSpliced(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.cwnd = 1 << 20
	s.peerRwnd = 1 << 20
	s.pacerTokens = 1 << 20
	s.pacerLast = time.Now()

	oldQ := newOutQueue()
	trunk.writer.register(7, oldQ)
	liveQ := newOutQueue()
	trunk.writer.register(8, liveQ)
	defer liveQ.drain()
	s.appendMuxChunk(chunkOf([][]byte{
		muxEncode(7, muxDATA, 0, []byte("stale-data")),
		muxEncode(7, muxFIN, 0, nil),
		muxEncode(8, muxDATA, 0, []byte("live-data")),
	}, []essentialIdentity{{queue: oldQ}, {queue: oldQ}, {queue: liveQ}}))

	// Sid 7 is reused before packetization.
	trunk.writer.unregister(7, oldQ)
	newQ := newOutQueue()
	trunk.writer.register(7, newQ)
	defer newQ.drain()

	s.trySend()
	if len(s.sendBuf) != 0 {
		t.Fatalf("sendBuf not drained: %d", len(s.sendBuf))
	}
	var sent []byte
	for seq := uint64(1); seq < s.nextSeq; seq++ {
		sent = append(sent, s.unacked[seq].data...)
	}
	if bytes.Contains(sent, []byte("stale-data")) {
		t.Fatal("stale DATA crossed into reused sid")
	}
	frames, rest, ok := splitMuxFrames(sent)
	if !ok || len(rest) != 0 || len(frames) != 1 ||
		binary.BigEndian.Uint32(frames[0][0:4]) != 8 {
		t.Fatalf("sent frames=%d ok=%v rest=%d", len(frames), ok, len(rest))
	}

	// Committed frame: first packet leaves, then the sid is
	// reused; the remainder must still be emitted whole.
	s2, trunk2 := muxCtrlSession(t)
	s2.nextSeq = 1
	s2.validated = true
	s2.fsProven = true
	s2.cwnd = 1300
	s2.peerRwnd = 1300
	s2.pacerTokens = 1 << 20
	s2.pacerLast = time.Now()
	q := newOutQueue()
	trunk2.writer.register(9, q)
	big := muxEncode(9, muxDATA, 0, make([]byte, 4000))
	chunk := chunkOf([][]byte{big}, []essentialIdentity{{queue: q}})
	s2.appendMuxChunk(chunk)
	s2.trySend()
	if len(s2.sendBuf) == 0 {
		t.Fatal("oversize frame fit one packet; test premise broken")
	}
	trunk2.writer.unregister(9, q)
	q2 := newOutQueue()
	trunk2.writer.register(9, q2)
	defer q2.drain()
	s2.cwnd = 1 << 20
	s2.peerRwnd = 1 << 20
	s2.pacerTokens = 1 << 20
	s2.trySend()
	if len(s2.sendBuf) != 0 {
		t.Fatalf("committed frame remainder dropped: %d left", len(s2.sendBuf))
	}
	total := 0
	for seq := uint64(1); seq < s2.nextSeq; seq++ {
		total += len(s2.unacked[seq].data)
	}
	if total != len(chunk.data) {
		t.Fatalf("committed frame bytes=%d want %d", total, len(chunk.data))
	}
}

// Decay persists while the sender is active at or above a
// quarter of the window per second, withholding part of the
// earned credit every grant (a bulk sender keeps credit
// flowing): the charged window shrinks to the target at
// once and the ceiling follows monotonically.
func TestTrickleDecayPersistsWhenActive(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}

	tok := newAdmissionReservation(trunk)
	if !tok.add(4<<20, minOutReserve) {
		t.Fatal("window reservation refused")
	}
	defer tok.release()
	stream := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(4 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 4 << 20, outReserved: minOutReserve,
		reservation: tok, winCounted: true,
		decayTarget:  1 << 20,
		lastAutotune: time.Now().Add(-2 * time.Second),
	}
	trunk.streams[1] = stream
	w.register(1, stream.outQ)
	defer stream.outQ.drain()

	prev := stream.ceilLocked()
	for i := 0; i < 4; i++ {
		stream.mu.Lock()
		// Active at half the window per assessment second.
		stream.receivedSince += stream.ceilLocked() / 2
		stream.grantPending += 512 << 10
		stream.mu.Unlock()
		stream.maybeGrant(true)
		if stream.ceilLocked() >= prev {
			t.Fatalf("active decay ceiling did not shrink: %d -> %d",
				prev, stream.ceilLocked())
		}
		if stream.targetWin != stream.decayTarget {
			t.Fatalf("charged window %d, want decay target %d",
				stream.targetWin, stream.decayTarget)
		}
		if stream.decayTarget == 0 {
			t.Fatal("activity disarmed decay before target")
		}
		prev = stream.ceilLocked()
	}
	w.mu.Lock()
	pendingWin := w.winPending[1]
	w.mu.Unlock()
	if pendingWin == 0 {
		t.Fatal("bulk decay withheld every earned byte")
	}
}

// Retransmissions, urgent control, and standalone ACKs draw
// from one exempt bucket: spending it in one lane blocks the
// others, essential control spends only above the reserve
// floor, and ACKs are counted.
func TestExemptBucketSharedAcrossLanes(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 50_000
	now := time.Now()
	s.urgentTokens = 0
	s.urgentLast = now
	if s.retxAllow(now, udpMaxDatagram) {
		t.Fatal("retransmit allowed on empty exempt bucket")
	}
	// One packet plus the droppable reserve of tokens:
	// the retransmit lane spends the packet, leaving the
	// reserve, and droppable urgent control then sheds
	// until refill puts it above its own reserve gate.
	s.urgentTokens = 2 * udpMaxDatagram
	if !s.retxAllow(now, udpMaxDatagram) {
		t.Fatal("retransmit blocked with tokens available")
	}
	s.urgentTokens -= udpMaxDatagram
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrlChunk(chunkOf([][]byte{win}, []essentialIdentity{{queue: q}}))
	if len(s.unacked) != 0 || s.shedWin[3].credit != 65536 {
		t.Fatal("droppable urgent spent past the shared bucket")
	}
	// Essential control below its reserve gate sheds to
	// retry instead of driving the bucket negative, and
	// queues once refill reaches the gate, leaving the
	// reserve behind for retransmissions.
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrlChunk(chunkOf([][]byte{rst}, []essentialIdentity{{queue: q}}))
	if len(s.unacked) != 0 || len(s.essentialRetry) != 1 {
		t.Fatal("essential control queued below its reserve gate")
	}
	if s.urgentTokens < 0 {
		t.Fatalf("essential shed drove bucket negative: %v", s.urgentTokens)
	}
	s.urgentLast = time.Now().Add(-time.Second)
	s.flushEssentialRetry()
	if len(s.unacked) != 1 {
		t.Fatal("essential control not queued after refill")
	}
	if s.urgentTokens < ackExemptFloor() {
		t.Fatalf("essential spent the reserve: %v", s.urgentTokens)
	}
	if !s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmit blocked behind essential reserve")
	}
	// Standalone ACKs are counted in the same bucket.
	udpControlBucket.mu.Lock()
	udpControlBucket.tokens = udpControlBucket.burst
	udpControlBucket.last = time.Now()
	udpControlBucket.mu.Unlock()
	s.urgentTokens = 4000
	s.urgentLast = time.Now()
	s.sendACK()
	if s.urgentTokens >= 4000 {
		t.Fatal("standalone ACK not counted in exempt bucket")
	}
}

// Pending WIN credit and the SYNACK marker are bound to their
// queue incarnation: reuse discards the old state, and a stale
// unregister cannot remove the new incarnation's state.
func TestWinSynackPendingIncarnation(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer
	q1 := newOutQueue()
	var win [4]byte
	binary.BigEndian.PutUint32(win[:], minInitialWin)
	q1.enqueue(outItem{frame: muxEncode(5, muxSYNACK, 0, win[:]), synack: true},
		trunk.dead, trunk.dead)
	w.register(5, q1)
	if !w.enqueueWinIfQueue(5, q1, 4096) {
		t.Fatal("WIN credit refused for live queue")
	}

	q2 := newOutQueue()
	q2.enqueue(outItem{frame: muxEncode(5, muxSYNACK, 0, win[:]), synack: true},
		trunk.dead, trunk.dead)
	w.register(5, q2)
	defer q2.drain()
	w.mu.Lock()
	staleWin, synackQ := w.winPending[5], w.synackQueue[5]
	w.mu.Unlock()
	if staleWin != 0 {
		t.Fatalf("old WIN credit survived reuse: %d", staleWin)
	}
	if synackQ != q2 {
		t.Fatal("SYNACK marker not bound to new queue")
	}
	if !w.enqueueWinIfQueue(5, q2, 1024) {
		t.Fatal("WIN credit refused for new queue")
	}
	// Stale cleanup for q1 must not touch q2's state.
	w.unregister(5, q1)
	w.mu.Lock()
	keptWin, keptSynack := w.winPending[5], w.synackQueue[5]
	w.mu.Unlock()
	if keptWin != 1024 || keptSynack != q2 {
		t.Fatalf("stale unregister removed new state: win=%d synackQ=%p", keptWin, keptSynack)
	}
	frames := w.gatherCtrl()
	var sawSynack, sawWin bool
	for _, f := range frames {
		switch f.frame[4] {
		case muxSYNACK:
			sawSynack = true
		case muxWIN:
			sawWin = true
			if got := binary.BigEndian.Uint32(f.frame[8:12]); got != 1024 {
				t.Fatalf("WIN credit=%d want 1024", got)
			}
		}
	}
	if !sawSynack || !sawWin {
		t.Fatalf("gatherCtrl frames synack=%v win=%v", sawSynack, sawWin)
	}
}

// Under a SYNACK flood the capped lane rotates by sid: after
// serving low sids, remaining high sids go before newly
// arrived low sids.
func TestSynackFloodSidRotation(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	addSynack := func(sid uint32) {
		q := newOutQueue()
		var win [4]byte
		binary.BigEndian.PutUint32(win[:], minInitialWin)
		q.enqueue(outItem{frame: muxEncode(sid, muxSYNACK, 0, win[:]), synack: true},
			trunk.dead, trunk.dead)
		w.register(sid, q)
		t.Cleanup(q.drain)
	}
	for sid := uint32(1); sid <= 40; sid++ {
		addSynack(sid)
	}
	served := map[uint32]bool{}
	maxServed := uint32(0)
	for _, f := range w.gatherCtrl() {
		if f.frame[4] == muxSYNACK {
			sid := binary.BigEndian.Uint32(f.frame[0:4])
			served[sid] = true
			if sid > maxServed {
				maxServed = sid
			}
		}
	}
	if len(served) == 0 || len(served) >= 40 {
		t.Fatalf("first gather served %d SYNACKs, want a capped subset", len(served))
	}
	// New low sids arrive (reuse) while high sids still wait.
	for sid := range served {
		addSynack(sid)
	}
	for _, f := range w.gatherCtrl() {
		if f.frame[4] != muxSYNACK {
			continue
		}
		sid := binary.BigEndian.Uint32(f.frame[0:4])
		if sid <= maxServed {
			t.Fatalf("rotation served low sid %d before waiting high sids (cursor %d)",
				sid, maxServed)
		}
	}
}

// A bounded reclaim scan advances past the window it examined,
// so successive calls reach disjoint streams instead of
// rescanning the same prefix.
func TestReclaimBudgetRotatesWindow(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	now := time.Now()
	for sid := uint32(1); sid <= 100; sid++ {
		stream := &muxStream{
			id: sid, trunk: trunk, inQ: newInboundQueue(128 << 10),
			outQ: newOutQueue(), dead: make(chan struct{}),
			targetWin: 128 << 10, grantPending: 128 << 10,
			outReserved: minOutReserve, winCounted: true,
		}
		stream.lastActivity.Store(now.Add(-time.Minute).UnixNano())
		trunk.streams[sid] = stream
		defer stream.outQ.drain()
	}
	shrunk := func() map[uint32]bool {
		out := map[uint32]bool{}
		for sid, stream := range trunk.streams {
			stream.mu.Lock()
			if stream.targetWin < 128<<10 {
				out[sid] = true
			}
			stream.mu.Unlock()
		}
		return out
	}
	budget := 10
	trunk.reclaimWindowsBudget(now, true, 0, &budget)
	first := shrunk()
	if len(first) != 10 {
		t.Fatalf("first reclaim shrank %d streams, want 10", len(first))
	}
	budget = 10
	trunk.reclaimWindowsBudget(now, true, 0, &budget)
	second := shrunk()
	if len(second) != 20 {
		t.Fatalf("second reclaim total shrank %d, want 20 disjoint", len(second))
	}
	for sid := range second {
		if first[sid] {
			continue
		}
		if sid <= 10 {
			t.Fatalf("second reclaim rescanned prefix sid %d", sid)
		}
	}
}

// Implied cwnd/srtt rates floor srtt, so a millisecond sample
// cannot inflate pacing and exempt-bucket scaling.
func TestSRTTRateFloor(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = false, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := &udpSession{cwnd: 64 << 10, srtt: time.Millisecond, rto: time.Second}
	want := float64(64<<10) / rateSRTTFloor.Seconds()
	if got := s.effectiveRate(); got > want*1.01 {
		t.Fatalf("effectiveRate=%v want <= %v", got, want)
	}
	if got := s.pacerRate(); got > want*1.01 {
		t.Fatalf("pacerRate=%v want <= %v", got, want)
	}
}
