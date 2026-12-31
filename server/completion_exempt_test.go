package main

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// Normal stream completion unregisters the queue while the
// gathered DATA/FIN tail still waits in the writer pending
// batch and the session send buffer. With no sid reuse the
// tail must still be delivered; only a replacement
// incarnation makes it stale.
func TestNormalCompletionDataFinDelivered(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.cwnd = 1 << 20
	s.peerRwnd = 1 << 20
	s.pacerTokens = 1 << 20
	s.pacerLast = time.Now()

	q := newOutQueue()
	trunk.writer.register(7, q)
	trunk.streams[7] = &muxStream{id: 7, trunk: trunk, outQ: q, dead: make(chan struct{})}
	chunk := chunkOf([][]byte{
		muxEncode(7, muxDATA, 0, []byte("tail-data")),
		muxEncode(7, muxFIN, 0, nil),
	}, []essentialIdentity{{queue: q}, {queue: q}})

	// Nothing stale: revalidation returns the chunk uncopied.
	kept := trunk.writer.revalidateChunk(chunk)
	if len(kept.data) != len(chunk.data) || &kept.data[0] != &chunk.data[0] {
		t.Fatal("clean chunk was rebuilt by revalidation")
	}

	s.appendMuxChunk(chunk)
	// Completion teardown: stream removed, queue unregistered
	// and drained, sid not reused.
	delete(trunk.streams, 7)
	trunk.writer.unregister(7, q)
	q.drain()

	kept = trunk.writer.revalidateChunk(chunk)
	frames, rest, ok := splitMuxFrames(kept.data)
	if !ok || len(rest) != 0 || len(frames) != 2 || frames[1][4] != muxFIN {
		t.Fatalf("pending tail dropped after completion: frames=%d ok=%v rest=%d",
			len(frames), ok, len(rest))
	}

	s.trySend()
	if len(s.sendBuf) != 0 {
		t.Fatalf("sendBuf tail not packetized: %d left", len(s.sendBuf))
	}
	var sent []byte
	for seq := uint64(1); seq < s.nextSeq; seq++ {
		sent = append(sent, s.unacked[seq].data...)
	}
	if !bytes.Contains(sent, []byte("tail-data")) {
		t.Fatal("completion DATA tail not sent")
	}
	frames, rest, ok = splitMuxFrames(sent)
	if !ok || len(rest) != 0 || len(frames) != 2 || frames[1][4] != muxFIN {
		t.Fatalf("completion FIN not sent: frames=%d ok=%v rest=%d",
			len(frames), ok, len(rest))
	}

	// The same tail is stale once the sid is reused, by a
	// new queue or by a pending stream.
	newQ := newOutQueue()
	trunk.writer.register(7, newQ)
	defer newQ.drain()
	if kept := trunk.writer.revalidateChunk(chunk); len(kept.data) != 0 {
		t.Fatal("tail survived sid reuse by a new queue")
	}
	trunk.writer.unregister(7, newQ)
	trunk.pending[7] = &muxPending{id: 7}
	if kept := trunk.writer.revalidateChunk(chunk); len(kept.data) != 0 {
		t.Fatal("tail survived sid reuse by a pending stream")
	}
}

// Idle and fair reclaim passes rotate independently: with
// eight streams alternating idle and active and a budget of
// half the set, alternating passes reach every stream
// instead of each pass type rescanning the same half.
func TestReclaimIdleFairCursorParity(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	now := time.Now()
	for sid := uint32(1); sid <= 8; sid++ {
		stream := &muxStream{
			id: sid, trunk: trunk, inQ: newInboundQueue(4 << 20),
			outQ: newOutQueue(), dead: make(chan struct{}),
			targetWin: 4 << 20, grantPending: 4 << 20,
			outReserved: minOutReserve, winCounted: true,
		}
		if sid%2 == 1 { // idle: A/C/E/G
			stream.lastActivity.Store(now.Add(-time.Minute).UnixNano())
		} else { // active with fair-share excess: B/D/F/H
			stream.lastActivity.Store(now.UnixNano())
		}
		trunk.streams[sid] = stream
		defer stream.outQ.drain()
	}
	for _, idleOnly := range []bool{true, false, true, false} {
		budget := 4
		extra := int64(0)
		if !idleOnly {
			extra = 1
		}
		trunk.reclaimWindowsBudget(now, idleOnly, extra, &budget)
	}
	for sid, stream := range trunk.streams {
		stream.mu.Lock()
		target := stream.targetWin
		stream.mu.Unlock()
		if sid%2 == 1 && target != minInitialWin {
			t.Fatalf("idle stream %d never idle-reclaimed: target=%d", sid, target)
		}
		if sid%2 == 0 && target >= 4<<20 {
			t.Fatalf("active stream %d never fair-reclaimed: target=%d", sid, target)
		}
	}
}

// Unused reclaim slices are redistributed: a requesting
// trunk beside seven empty same-address trunks can scan
// past its initial slice within one admission-pressure
// call instead of failing with most of the budget unused.
func TestReclaimRedistributesUnusedSlice(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.200")
	req, _ := regateWriter(t, 0)
	req.clientIP = ip
	req.initIPAccounting(ip)
	defer req.releaseIPQueuedRef()
	defer sweepIPQueued()
	for i := 0; i < 7; i++ {
		other, _ := regateWriter(t, 0)
		other.clientIP = ip
		other.initIPAccounting(ip)
		defer other.releaseIPQueuedRef()
		other.streams = map[uint32]*muxStream{}
		other.pending = map[uint32]*muxPending{}
	}
	req.streams = map[uint32]*muxStream{}
	req.pending = map[uint32]*muxPending{}
	now := time.Now()
	for sid := uint32(1); sid <= 100; sid++ {
		stream := &muxStream{
			id: sid, trunk: req, inQ: newInboundQueue(128 << 10),
			outQ: newOutQueue(), dead: make(chan struct{}),
			targetWin: 128 << 10, grantPending: 128 << 10,
			outReserved: minOutReserve, winCounted: true,
		}
		stream.lastActivity.Store(now.Add(-time.Minute).UnixNano())
		req.streams[sid] = stream
		defer stream.outQ.drain()
	}
	req.reclaimAdmissionPressure()
	shrunk := 0
	for _, stream := range req.streams {
		stream.mu.Lock()
		if stream.targetWin < 128<<10 {
			shrunk++
		}
		stream.mu.Unlock()
	}
	if shrunk != 100 {
		t.Fatalf("reclaim shrank %d of 100 streams; unused slice not redistributed", shrunk)
	}
}

func refillControlBucket() {
	udpControlBucket.mu.Lock()
	udpControlBucket.tokens = udpControlBucket.burst
	udpControlBucket.last = time.Now()
	udpControlBucket.mu.Unlock()
}

// A sustained ACK stream cannot pin the shared exempt
// bucket below the reserve floor or escape the aggregate
// refill: ACKs gate on the tokens above the floor and
// charge in full, leaving the floor intact for WIN
// credit return and retransmits, and the floor rises
// while essential frames wait so they reach their gate.
// STATUS and RST gate on the same bucket.
func TestAckFloodDoesNotPinExemptBucket(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 50_000
	s.urgentTokens = 1 << 20
	s.urgentLast = time.Now()
	for i := 0; i < 200; i++ {
		s.sendACK()
	}
	if s.urgentTokens < ackExemptFloor() {
		t.Fatalf("ACK flood pinned exempt bucket at %v", s.urgentTokens)
	}
	// The flood ends with an ACK deferred at the gate:
	// retransmissions leave that gate affordable instead
	// of skimming the refill, the ACK sends from the
	// refill, and retransmission progress resumes.
	if !s.ackWaiting {
		t.Fatal("ACK flood did not defer at the aggregate gate")
	}
	if s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmit skimmed the waiting ACK gate")
	}
	s.urgentLast = time.Now().Add(-10 * time.Millisecond)
	s.sendACK()
	s.ackWaiting = false // a successful wire send clears the hold
	if !s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("retransmit starved after ACK flood")
	}
	// Essential control sheds to retry at the floor, and
	// the ACK charge floor rises while it waits, so the
	// ACK stream cannot consume the refill increments it
	// needs to reach its gate.
	s.urgentTokens = ackExemptFloor()
	s.urgentLast = time.Now()
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrlChunk(chunkOf([][]byte{rst}, []essentialIdentity{{queue: q}}))
	if len(s.unacked) != 0 || len(s.essentialRetry) != 1 {
		t.Fatal("essential control queued below its reserve gate")
	}
	for i := 0; i < 50; i++ {
		s.urgentLast = time.Now().Add(-10 * time.Millisecond)
		s.sendACK()
	}
	if s.urgentTokens < ackExemptFloor()+udpMaxDatagram-1 {
		t.Fatalf("ACK stream pinned bucket below essential gate: %v",
			s.urgentTokens)
	}
	s.ackWaiting = false // a successful wire send clears the hold
	s.flushEssentialRetry()
	if len(s.unacked) != 1 {
		t.Fatal("essential control starved after ACK flood")
	}

	// STATUS and RST are gated on and charged in full to
	// the same bucket above the same floor. The slow-rate
	// cap stays above the floor so the charge is visible.
	s.estRate = 1000
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	before := s.urgentTokens
	s.sendStatus(statusOK)
	if s.urgentTokens >= before || s.urgentTokens < udpMaxDatagram {
		t.Fatalf("STATUS not counted in exempt bucket: %v -> %v", before, s.urgentTokens)
	}
	before = s.urgentTokens
	s.sendRST(statusGeneral)
	if s.urgentTokens >= before || s.urgentTokens < udpMaxDatagram {
		t.Fatalf("RST not counted in exempt bucket: %v -> %v", before, s.urgentTokens)
	}
	for i := 0; i < 100; i++ {
		s.sendStatus(statusOK)
	}
	if s.urgentTokens < udpMaxDatagram {
		t.Fatalf("STATUS flood pinned exempt bucket at %v", s.urgentTokens)
	}
}

// A control packet that never reaches the wire is not
// charged twice: the exempt charge is refunded when the
// amplification or egress buckets drop it, so its
// retransmission is the one charge for the wire packet.
func TestExemptChargeRefundedOnFailedSend(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	refillControlBucket()
	defer refillControlBucket()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.fsProven = true
	s.validated = false // amplification cap: nothing received
	s.bytesRecv.Store(0)
	s.bytesSent.Store(0)
	s.estRate = 50_000
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	before := s.urgentTokens
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrlChunk(chunkOf([][]byte{rst}, []essentialIdentity{{queue: q}}))
	pkt := s.unacked[1]
	if pkt == nil || !pkt.sentAt.IsZero() {
		t.Fatal("amplification-dropped packet not held unacked for retry")
	}
	if s.urgentTokens < before-1 {
		t.Fatalf("failed send kept its exempt charge: %v -> %v", before, s.urgentTokens)
	}
}

// A queue replacing another under the same sid starts with
// an even DRR deficit, not the old incarnation's.
func TestRegisterResetsDeficitOnReuse(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer
	q1 := newOutQueue()
	w.register(5, q1)
	w.mu.Lock()
	w.deficits[5] = -4 * drrQuantum
	w.mu.Unlock()
	q2 := newOutQueue()
	w.register(5, q2)
	defer q2.drain()
	w.mu.Lock()
	deficit := w.deficits[5]
	w.mu.Unlock()
	if deficit != 0 {
		t.Fatalf("new incarnation inherited DRR deficit %d", deficit)
	}
}

// Reaching a decay target resets the autotune counters, so
// activity accumulated during decay cannot regrow the
// window in the same grant.
func TestDecayCompletionDoesNotRegrow(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	tok := newAdmissionReservation(trunk)
	if !tok.add(1<<20, minOutReserve) {
		t.Fatal("window reservation refused")
	}
	defer tok.release()
	stream := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(1 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 1 << 20, outReserved: minOutReserve,
		reservation: tok, winCounted: true,
		decayTarget:   1 << 20,
		receivedSince: 1 << 20,
		grantPending:  1024,
		lastAutotune:  time.Now().Add(-200 * time.Millisecond),
	}
	trunk.streams[1] = stream
	w.register(1, stream.outQ)
	defer stream.outQ.drain()

	stream.maybeGrant(true)
	if stream.targetWin != 1<<20 {
		t.Fatalf("window regrew at decay completion: %d", stream.targetWin)
	}
	if stream.decayTarget != 0 || stream.receivedSince != 0 {
		t.Fatalf("decay state not reset: target=%d received=%d",
			stream.decayTarget, stream.receivedSince)
	}
	w.mu.Lock()
	pendingWin := w.winPending[1]
	w.mu.Unlock()
	if pendingWin != 1024 {
		t.Fatalf("earned credit not granted: %d", pendingWin)
	}
}
