package main

import (
	"sync/atomic"
	"testing"
	"time"
)

// seedAckSession is a session with a 100ms baseline and no
// rate estimate, for delivery-seed accumulation tests.
func seedAckSession() *udpSession {
	return &udpSession{
		cwnd: 16 << 10, ssthresh: 2 << 20,
		minRTT: 100 * time.Millisecond, srtt: 100 * time.Millisecond,
		nextSeq: 1, lastAckNext: 1,
		unacked: map[uint64]*udpPkt{},
	}
}

// ackSeedChunk acks one chunk of n bytes. valid carries a
// 100ms RTT sample; behind is the send-buffer backlog left
// after the ACK, which decides app-limited classification.
func ackSeedChunk(s *udpSession, n int, valid bool, behind int) {
	seq := s.nextSeq
	s.nextSeq++
	s.maxSentSeq = seq
	s.unacked[seq] = &udpPkt{
		seq: seq, data: make([]byte, n),
		sentAt: time.Now().Add(-100 * time.Millisecond),
		sendTs: uint32(seq),
	}
	s.inflight += n
	s.sendBuf = make([]byte, behind)
	var echo uint32
	if valid {
		echo = uint32(seq)
	}
	s.onAck(seq+1, 0, 2<<20, echo)
}

// shiftAckWin backdates the accumulation interval to
// simulate ACK spacing without sleeping.
func shiftAckWin(s *udpSession, d time.Duration) {
	if !s.ackWinStart.IsZero() {
		s.ackWinStart = s.ackWinStart.Add(-d)
	}
	if !s.ackWinLastAt.IsZero() {
		s.ackWinLastAt = s.ackWinLastAt.Add(-d)
	}
	if !s.ackWinPausedAt.IsZero() {
		s.ackWinPausedAt = s.ackWinPausedAt.Add(-d)
	}
	if !s.ackWinKarnBound.IsZero() {
		s.ackWinKarnBound = s.ackWinKarnBound.Add(-d)
	}
	for i := range s.ackWinChunks {
		s.ackWinChunks[i].at = s.ackWinChunks[i].at.Add(-d)
	}
}

// Demand-shaped delivery must not seed the first estimate:
// a tiny chunk and a near-minimum-window chunk spaced far
// apart, with nothing behind either, measure the wait
// between them, not the path. Pure app-limited trickle
// never completes a seed; backlogged completion seeds from
// the sliding interval at the delivered rate.
func TestSeedDemandDoesNotCollapse(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 1, true, 0)
	shiftAckWin(s, 100*time.Second)
	ackSeedChunk(s, ccMinInflight-1, true, 0)
	if s.estRate != 0 {
		t.Fatalf("demand-spaced chunks seeded estRate %v", s.estRate)
	}
	ackSeedChunk(s, 1200, true, 0)
	if s.estRate != 0 {
		t.Fatalf("app-limited trickle seeded estRate %v", s.estRate)
	}
	// Backlogged completion: the counted interval slides
	// past the demand chunk and seeds at the spacing rate
	// of the recent delivery, not the diluted demand rate.
	ackSeedChunk(s, 1200, true, 100<<10)
	shiftAckWin(s, 100*time.Millisecond)
	ackSeedChunk(s, 3600, true, 100<<10)
	if s.estRate < 40_000 || s.estRate > 55_000 {
		t.Fatalf("backlogged completion seeded %v, want ~48k", s.estRate)
	}
}

// Karn-ambiguous delivery neither counts toward the seed
// nor stretches its interval: the ambiguous span is
// excluded, so valid delivery either side of it seeds at
// its own spacing rate.
func TestSeedKarnSpanExcluded(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 1200, true, 100<<10)
	shiftAckWin(s, 100*time.Millisecond)
	ackSeedChunk(s, 1200, true, 100<<10)
	// A large Karn-ambiguous chunk: no valid sample, so it
	// must not complete the seed by itself.
	ackSeedChunk(s, 3600, false, 100<<10)
	if s.estRate != 0 {
		t.Fatalf("Karn chunk seeded estRate %v", s.estRate)
	}
	shiftAckWin(s, 10*time.Second)
	ackSeedChunk(s, 3600, true, 100<<10)
	if s.estRate < 40_000 || s.estRate > 55_000 {
		t.Fatalf("seed after Karn span = %v, want ~48k", s.estRate)
	}
}

// Bulk delivery after app-limited trickle seeds from its
// own span: the interval slides over the most recent
// minimum window, so trickle accumulation does not dilute
// the seed and recovery is not slowed by the demand rate.
func TestSeedSlidesPastTrickle(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 1200, true, 0)
	for i := 0; i < 4; i++ {
		shiftAckWin(s, 700*time.Millisecond)
		ackSeedChunk(s, 1200, true, 0)
	}
	if s.estRate != 0 {
		t.Fatalf("app trickle seeded estRate %v", s.estRate)
	}
	shiftAckWin(s, 100*time.Millisecond)
	ackSeedChunk(s, ccMinInflight, true, 100<<10)
	if s.estRate < 40_000 || s.estRate > 55_000 {
		t.Fatalf("bulk seed after trickle = %v, want ~48k", s.estRate)
	}
}

// A lone minimum window after a long gap with nothing
// behind it starts a fresh interval instead of seeding at
// the idle rate; a repeated minimum window then seeds at
// its spacing rate. Steady slow backlogged delivery seeds
// at its slow rate.
func TestSeedLoneWindowAndSlowDelivery(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	ackSeedChunk(s, 100, true, 0)
	shiftAckWin(s, 2*time.Second)
	ackSeedChunk(s, ccMinInflight, true, 0)
	if s.estRate != 0 {
		t.Fatalf("lone window after gap seeded estRate %v", s.estRate)
	}
	shiftAckWin(s, 100*time.Millisecond)
	ackSeedChunk(s, ccMinInflight, true, 0)
	if s.estRate < 40_000 || s.estRate > 55_000 {
		t.Fatalf("repeated window seeded %v, want ~48k", s.estRate)
	}

	slow := seedAckSession()
	ackSeedChunk(slow, 1200, true, 100<<10)
	for i := 0; i < 4; i++ {
		shiftAckWin(slow, 250*time.Millisecond)
		ackSeedChunk(slow, 1200, true, 100<<10)
	}
	if slow.estRate < 4_000 || slow.estRate > 5_500 {
		t.Fatalf("slow backlogged seed = %v, want ~4.8k", slow.estRate)
	}
}

// SACK delivery behind a hole still updates an existing
// estimate and grows cwnd: discarding it during loss
// recovery collapses the estimate when it is needed.
func TestSackDeliveryUpdatesEstimate(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := seedAckSession()
	s.estRate = 10_000
	s.nextSeq, s.maxSentSeq = 3, 2
	s.inflight = 2400
	s.unacked[1] = &udpPkt{seq: 1, data: make([]byte, 1200),
		sentAt: time.Now()}
	s.unacked[2] = &udpPkt{seq: 2, data: make([]byte, 1200),
		sentAt: time.Now()}
	s.ackWinStart = time.Now().Add(-100 * time.Millisecond)
	s.ackWinStartBytes = 1200
	s.ackWinLastAt = s.ackWinStart
	cwnd := s.cwnd
	s.onAck(1, 1, 2<<20, 0) // SACK seq 2, hole at seq 1
	if s.estRate <= 10_000 {
		t.Fatalf("SACK delivery did not update estRate: %v", s.estRate)
	}
	if s.cwnd <= cwnd {
		t.Fatalf("SACK delivery did not grow cwnd: %v -> %v", cwnd, s.cwnd)
	}
}

// A sustained ACK stream cannot pin the exempt bucket
// below the droppable WIN gate or escape the aggregate
// refill: ACKs defer at the gate, WIN credit is held
// behind the deferred ACK instead of skimming its refill,
// and both progress in turn from the refill.
func TestAckFloodLeavesWinGate(t *testing.T) {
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
		t.Fatalf("ACK flood pinned exempt bucket at %v, floor %v",
			s.urgentTokens, ackExemptFloor())
	}
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	win := chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}})
	// WIN credit is held behind the deferred ACK instead
	// of skimming its refill, then progresses once the
	// ACK sends from that refill: the lanes alternate
	// instead of skimming each other's gates.
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 0 || s.shedWin[3].credit == 0 {
		t.Fatalf("WIN skimmed waiting ACK: unacked=%d credit=%d",
			len(s.unacked), s.shedWin[3].credit)
	}
	s.urgentLast = time.Now().Add(-10 * time.Millisecond)
	s.sendACK()
	s.ackWaiting = false // a successful wire send clears the hold
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != 1 {
		t.Fatal("WIN shed after ACK served; credit return stalled")
	}
	if s.urgentTokens < udpMaxDatagram {
		t.Fatalf("retransmit reserve spent by WIN: tokens %v",
			s.urgentTokens)
	}
	if !s.retxAllow(time.Now().Add(10*time.Millisecond), udpMaxDatagram) {
		t.Fatalf("retransmit not admitted after WIN refill: tokens %v",
			s.urgentTokens)
	}
}

// Droppable urgent traffic is share-bound on top of the
// aggregate exempt bucket: a packed WIN stream cannot skim
// the full refill ahead of data, shed credit is held, and
// essential frames in a mixed packet proceed alone when
// the share is empty.
func TestDroppableShareBound(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.estRate = 400_000
	s.urgentTokens = 1 << 20
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	win := chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}})
	for i := 0; i < 20; i++ {
		s.queueMuxCtrlChunk(win)
	}
	// One WIN packet is 128 wire bytes; the share burst at
	// this rate admits at most burst/128 of them.
	if max := int(s.droppableBurst() / 128); len(s.unacked) > max {
		t.Fatalf("droppable stream emitted %d packets, share burst allows %d",
			len(s.unacked), max)
	}
	if len(s.unacked) >= 20 {
		t.Fatal("droppable stream not share-bound")
	}
	if s.shedWin[3].credit == 0 {
		t.Fatal("share-shed WIN credit not held")
	}
	// Mixed packet with the share empty: the WIN sheds
	// and its credit is held, and the RST proceeds alone
	// once refill reaches its reserve gate.
	s.droppableTokens = 0
	s.droppableLast = time.Now()
	before := len(s.unacked)
	creditBefore := s.shedWin[3].credit
	mixed := chunkOf(
		[][]byte{
			muxEncode(3, muxRST, 0, nil),
			muxEncode(3, muxWIN, 0, []byte{0, 0, 0x40, 0}),
		},
		[]essentialIdentity{{queue: q, gen: q.gen}, {queue: q, gen: q.gen}})
	s.queueMuxCtrlChunk(mixed)
	if s.shedWin[3].credit <= creditBefore {
		t.Fatal("mixed-packet WIN credit not held")
	}
	s.urgentLast = time.Now().Add(-time.Second)
	s.flushEssentialRetry()
	if len(s.unacked) != before+1 {
		t.Fatal("essential frame blocked by empty droppable share")
	}
	// The share refills at half the effective rate: after a
	// second the bucket is full again and WIN flows.
	s.droppableLast = time.Now().Add(-time.Second)
	s.urgentLast = time.Now().Add(-time.Second)
	before = len(s.unacked)
	s.queueMuxCtrlChunk(win)
	if len(s.unacked) != before+1 {
		t.Fatal("WIN still shed after share refill")
	}
}

// Gathered frames hold their parked generation reference
// from the moment gather returns, with no separate protect
// step: unregistering the incarnation and churning sids
// past the generation cap cannot evict the generation and
// drop the gathered FIN tail or RST as stale.
func TestGatherProtectsAtomically(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer

	q := newOutQueue()
	if !w.register(7, q) {
		t.Fatal("stream queue did not register")
	}
	q.enqueue(outItem{
		frame: muxEncode(7, muxDATA, 0, []byte("tail")), data: 12,
	}, trunk.dead, trunk.dead)
	q.enqueue(outItem{frame: muxEncode(7, muxFIN, 0, nil)},
		trunk.dead, trunk.dead)
	gen := q.gen
	frames := w.gather()
	if len(frames) != 2 {
		t.Fatalf("gathered %d frames, want DATA+FIN", len(frames))
	}
	if refs := parkedRefs(w, 7, gen); refs != 2 {
		t.Fatalf("parked refs at gather return = %d, want 2", refs)
	}
	w.unregister(7, q)
	q.drain()
	churnSids(t, w, 1000)
	kept := w.revalidateFrames(frames)
	if len(kept) != 2 || kept[1].frame[4] != muxFIN {
		t.Fatalf("gathered FIN tail dropped after churn: %v", kept)
	}
	w.releaseFrames(kept)
	if refs := parkedRefs(w, 7, gen); refs != 0 {
		t.Fatalf("parked refs after release = %d", refs)
	}

	// Essential control gathered through the control lane
	// is protected the same way.
	q2 := newOutQueue()
	if !w.register(8, q2) {
		t.Fatal("stream queue did not register")
	}
	stream := &muxStream{id: 8, trunk: trunk, outQ: q2,
		dead: make(chan struct{}), gen: q2.gen}
	trunk.streams[8] = stream
	w.notePublished(8, stream, &muxPending{id: 8, gen: q2.gen})
	if !w.enqueueControlFor(muxEncode(8, muxRST, 0, nil), false, stream, nil) {
		t.Fatal("RST not queued")
	}
	gen2 := q2.gen
	ctrl := w.gatherCtrlMode(true)
	if len(ctrl) != 1 || ctrl[0].frame[4] != muxRST {
		t.Fatalf("gathered ctrl = %v, want RST", ctrl)
	}
	if refs := parkedRefs(w, 8, gen2); refs != 1 {
		t.Fatalf("parked refs at gatherCtrl return = %d, want 1", refs)
	}
	delete(trunk.streams, 8)
	w.unregister(8, q2)
	q2.drain()
	churnSids(t, w, 100000)
	kept = w.revalidateFrames(ctrl)
	if len(kept) != 1 || kept[0].frame[4] != muxRST {
		t.Fatalf("gathered RST dropped after churn: %v", kept)
	}
	w.releaseFrames(kept)
}

// Gathering a FIN while other sids churn past the
// generation cap never loses the FIN to eviction: the
// reference is noted under the same lock eviction runs
// under, so there is no window to lose it in.
func TestGatherProtectUnderChurn(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer
	churnSids(t, w, 1000)

	stop := make(chan struct{})
	done := make(chan struct{})
	var counter atomic.Uint32
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			sid := 500000 + counter.Add(1)
			q := newOutQueue()
			if w.register(sid, q) {
				w.unregister(sid, q)
			}
			q.drain()
		}
	}()
	defer func() {
		close(stop)
		<-done
	}()

	for i := 0; i < 200; i++ {
		q := newOutQueue()
		if !w.register(7, q) {
			t.Fatalf("iteration %d: queue did not register", i)
		}
		q.enqueue(outItem{frame: muxEncode(7, muxFIN, 0, nil)},
			trunk.dead, trunk.dead)
		frames := w.gather()
		w.unregister(7, q)
		q.drain()
		kept := w.revalidateFrames(frames)
		found := false
		for _, f := range kept {
			if len(f.frame) >= 8 && f.frame[4] == muxFIN {
				found = true
			}
		}
		w.releaseFrames(kept)
		if !found {
			t.Fatalf("iteration %d: gathered FIN lost to eviction", i)
		}
	}
}

// An unbound essential token stays stale after its
// tombstone is evicted from the bounded set: the mark on
// the token itself fails closed, so the old RST cannot
// deliver against a later incarnation.
func TestUnboundTokenTombstoneEvictionFailsClosed(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer

	pendings := make([]*muxPending, 0, incarnationTombstoneCap)
	for i := 0; i < incarnationTombstoneCap; i++ {
		sid := uint32(1000 + i)
		p := &muxPending{id: sid, dead: make(chan struct{})}
		if !w.noteIncarnationStart(sid, p) {
			t.Fatalf("live pending %d took no generation", sid)
		}
		pendings = append(pendings, p)
	}
	if !w.enqueueControl(muxEncode(999999, muxRST, 0, nil), false) {
		t.Fatal("unbound RST at generation cap not queued")
	}
	w.mu.Lock()
	var token *muxPending
	for _, cf := range w.control {
		token = cf.pending
	}
	w.mu.Unlock()
	if token == nil {
		t.Fatal("unbound RST carries no identity token")
	}

	// An incarnation takes the sid and leaves again.
	w.noteIncarnationEnd(1000, pendings[0].gen)
	p := &muxPending{id: 999999, dead: make(chan struct{})}
	trunk.pending[999999] = p
	if !w.noteIncarnationStart(999999, p) {
		t.Fatal("incarnation took no generation")
	}
	delete(trunk.pending, 999999)
	w.noteIncarnationEnd(999999, p.gen)

	// Evict the token tombstone from the bounded set.
	w.mu.Lock()
	for i := 0; i < incarnationTombstoneCap+10; i++ {
		w.tombstoneLocked(essentialIdentity{
			pending: &muxPending{id: uint32(2000000 + i)},
		})
	}
	_, retained := w.deadPending[token]
	dead := w.identityDeadLocked(essentialIdentity{pending: token})
	w.mu.Unlock()
	if retained {
		t.Fatal("token tombstone was not evicted; test does not cover eviction")
	}
	if !dead {
		t.Fatal("token frame resurrected after tombstone eviction")
	}
	for _, f := range w.gather() {
		if len(f.frame) >= 8 && f.frame[4] == muxRST {
			t.Fatal("old RST gathered against a later incarnation")
		}
	}
}

// Unreferenced unbound tokens do not fill the bound
// forever: at the cap they are pruned (marked dead, so a
// frame parked outside the writer queues fails closed)
// and a new unbound frame is admitted.
func TestParkedUnboundPruneAtCap(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer

	for i := 0; i < incarnationTombstoneCap; i++ {
		sid := uint32(1000 + i)
		p := &muxPending{id: sid, dead: make(chan struct{})}
		if !w.noteIncarnationStart(sid, p) {
			t.Fatalf("live pending %d took no generation", sid)
		}
	}
	w.mu.Lock()
	w.parkedUnbound = map[uint32]*muxPending{}
	var dummy *muxPending
	for i := 0; i < incarnationTombstoneCap; i++ {
		dummy = &muxPending{id: uint32(2000000 + i)}
		w.parkedUnbound[uint32(2000000+i)] = dummy
	}
	w.mu.Unlock()

	if !w.enqueueControl(muxEncode(999999, muxRST, 0, nil), false) {
		t.Fatal("unbound RST dropped behind unreferenced tokens")
	}
	w.mu.Lock()
	n := len(w.parkedUnbound)
	_, admitted := w.parkedUnbound[999999]
	dummyDead := dummy.unboundDead
	w.mu.Unlock()
	if !admitted || n != 1 {
		t.Fatalf("parkedUnbound after prune = %d entries, admitted=%v", n, admitted)
	}
	if !dummyDead {
		t.Fatal("pruned token not marked dead")
	}
}
