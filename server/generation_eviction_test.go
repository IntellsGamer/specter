package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// Churn through other sids past the generation cap must not
// evict a live pending or stream generation, or a generation
// with a frame parked in the writer control queue: a missing
// entry fails closed, so eviction would drop the live
// incarnation's own frames as stale. Once the pending
// incarnation ends, its entry is evictable again.
func TestLiveGenerationSurvivesChurn(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer

	p := &muxPending{id: 7, inQ: newInboundQueue(minInitialWin),
		dead: make(chan struct{})}
	trunk.pending[7] = p
	if !w.noteIncarnationStart(7, p) {
		t.Fatal("pending incarnation took no generation")
	}

	q8 := newOutQueue()
	if !w.register(8, q8) {
		t.Fatal("stream queue did not register")
	}
	defer q8.drain()
	s8 := &muxStream{id: 8, trunk: trunk, outQ: q8,
		dead: make(chan struct{}), gen: q8.gen}
	trunk.streams[8] = s8
	w.notePublished(8, s8, &muxPending{id: 8, gen: q8.gen})

	// An unbound RST parked in the writer control queue.
	w.enqueueControl(muxEncode(9, muxRST, 0, nil), false)
	w.mu.Lock()
	parkedGen := w.sidGen[9]
	w.mu.Unlock()
	if parkedGen == 0 {
		t.Fatal("parked RST took no generation")
	}

	churn := func(base uint32) {
		t.Helper()
		for i := 0; i < incarnationTombstoneCap+200; i++ {
			sid := base + uint32(i)
			q := newOutQueue()
			if !w.register(sid, q) {
				t.Fatalf("churn sid %d did not register", sid)
			}
			w.unregister(sid, q)
			q.drain()
		}
	}
	churn(1000)

	w.mu.Lock()
	entries := len(w.sidGen)
	pendingGen, streamGen, rstGen := w.sidGen[7], w.sidGen[8], w.sidGen[9]
	w.mu.Unlock()
	if entries > incarnationTombstoneCap {
		t.Fatalf("generation entries=%d past cap %d",
			entries, incarnationTombstoneCap)
	}
	if pendingGen != p.gen {
		t.Fatalf("live pending generation evicted: %d != %d",
			pendingGen, p.gen)
	}
	if streamGen != q8.gen {
		t.Fatalf("live stream generation evicted: %d != %d",
			streamGen, q8.gen)
	}
	if rstGen != parkedGen {
		t.Fatalf("parked RST generation evicted: %d != %d",
			rstGen, parkedGen)
	}

	// The live pending's terminal frame is not stale, and
	// the live stream's FIN tail still validates.
	trunk.mu.Lock()
	w.mu.Lock()
	stale := w.essentialStaleLocked(7, nil, p, p.gen)
	w.mu.Unlock()
	trunk.mu.Unlock()
	if stale {
		t.Fatal("live pending frame stale after churn")
	}
	finTail := chunkOf(
		[][]byte{muxEncode(8, muxFIN, 0, nil)},
		[]essentialIdentity{{queue: q8, gen: q8.gen}})
	if kept := w.revalidateChunk(finTail); len(kept.data) == 0 {
		t.Fatal("live stream FIN dropped after churn")
	}

	// Ending the pending incarnation releases its entry to
	// eviction; the parked RST and live stream stay guarded.
	delete(trunk.pending, 7)
	w.noteIncarnationEnd(7, p.gen)
	churn(100000)
	w.mu.Lock()
	_, pendingRetained := w.sidGen[7]
	streamGen, rstGen = w.sidGen[8], w.sidGen[9]
	w.mu.Unlock()
	if pendingRetained {
		t.Fatal("ended pending generation never evicted")
	}
	if streamGen != q8.gen || rstGen != parkedGen {
		t.Fatal("live or parked generation evicted on second churn")
	}
	gatheredRST := false
	for _, f := range w.gather() {
		if len(f.frame) >= 8 && f.frame[4] == muxRST &&
			binary.BigEndian.Uint32(f.frame[0:4]) == 9 {
			gatheredRST = true
		}
	}
	if !gatheredRST {
		t.Fatal("parked RST dropped after churn")
	}
}

// When the generation table is full of live entries, churn
// cannot displace them: a new queue registration fails and a
// new SYN gets an honest SYNFAIL with no pending dial left
// behind. Ending one live incarnation makes room again.
func TestGenerationTableFullOfLiveSYNFAIL(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	w := trunk.writer

	// Fill the table with live pending incarnations. The
	// trunk stream caps are far below the generation cap, so
	// the writer live set is filled directly to reach the
	// generation bound itself.
	pendings := make([]*muxPending, 0, incarnationTombstoneCap)
	for i := 0; i < incarnationTombstoneCap; i++ {
		sid := uint32(1000 + i)
		p := &muxPending{id: sid, dead: make(chan struct{})}
		if !w.noteIncarnationStart(sid, p) {
			t.Fatalf("live pending %d took no generation", sid)
		}
		pendings = append(pendings, p)
	}

	// Churn cannot register a new incarnation over a live
	// entry.
	q := newOutQueue()
	if w.register(999999, q) {
		t.Fatal("registration displaced a live generation")
	}
	if q.gen != 0 {
		t.Fatalf("failed registration stamped generation %d", q.gen)
	}
	w.mu.Lock()
	if _, queued := w.queues[999999]; queued {
		t.Fatal("failed registration left a queue behind")
	}
	w.mu.Unlock()

	grantedBefore := trunk.grantedWin.Load()
	outBefore := trunk.outReserved.Load()
	globalBefore := globalStreams.Load()
	trunk.handleSYN(999997, []byte{1, 127, 0, 0, 1, 0, 80})

	trunk.mu.Lock()
	pendingLeft := len(trunk.pending)
	trunk.mu.Unlock()
	if pendingLeft != 0 {
		t.Fatalf("SYNFAIL left %d pending dials behind", pendingLeft)
	}
	if trunk.grantedWin.Load() != grantedBefore ||
		trunk.outReserved.Load() != outBefore ||
		globalStreams.Load() != globalBefore {
		t.Fatal("SYNFAIL leaked admission accounting")
	}
	synfail := false
	w.mu.Lock()
	for _, cf := range w.control {
		if len(cf.frame) >= 8 && cf.frame[4] == muxSYNFAIL &&
			binary.BigEndian.Uint32(cf.frame[0:4]) == 999997 {
			synfail = true
		}
	}
	entries, live := len(w.sidGen), len(w.liveGen)
	firstGen, lastGen := w.sidGen[1000],
		w.sidGen[1000+incarnationTombstoneCap-1]
	w.mu.Unlock()
	if !synfail {
		t.Fatal("new SYN did not get an honest SYNFAIL")
	}
	if entries != incarnationTombstoneCap || live != incarnationTombstoneCap {
		t.Fatalf("live table disturbed: entries=%d live=%d", entries, live)
	}
	if firstGen != pendings[0].gen ||
		lastGen != pendings[len(pendings)-1].gen {
		t.Fatal("live pending generation evicted by churn")
	}

	// Ending one live incarnation frees its entry, and the
	// next incarnation registers by evicting exactly that.
	w.noteIncarnationEnd(1000, pendings[0].gen)
	if !w.register(999999, q) {
		t.Fatal("registration still blocked after a live entry ended")
	}
	defer q.drain()
	w.unregister(999999, q)
	w.mu.Lock()
	_, endedRetained := w.sidGen[1000]
	entries = len(w.sidGen)
	w.mu.Unlock()
	if endedRetained {
		t.Fatal("ended entry retained while a new incarnation registered")
	}
	if entries > incarnationTombstoneCap {
		t.Fatalf("generation entries=%d past cap %d",
			entries, incarnationTombstoneCap)
	}
}

// A WIN packed with an essential frame must not ride the
// essential lane past the droppable retransmit reserve: the
// WIN is shed with its credit held and the essential frame
// proceeds alone. With tokens above the reserve, the mixed
// payload still goes out together.
func TestMixedDroppableEssentialBypass(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	winID := essentialIdentity{queue: q, gen: q.gen}

	frameTypes := func(pkt *udpPkt) []byte {
		t.Helper()
		frames, rest, ok := splitMuxFrames(pkt.data)
		if !ok || len(rest) > 0 {
			t.Fatal("emitted payload is not whole mux frames")
		}
		var types []byte
		for _, f := range frames {
			types = append(types, f[4])
		}
		return types
	}

	// Tokens above the reserve: WIN and RST share a packet.
	s.urgentTokens = 1 << 20
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{win, muxEncode(4, muxRST, 0, nil)},
		[]essentialIdentity{winID, {}}))
	if len(s.unacked) != 1 {
		t.Fatalf("mixed payload emitted %d packets", len(s.unacked))
	}
	for _, pkt := range s.unacked {
		if types := frameTypes(pkt); len(types) != 2 ||
			types[0] != muxWIN || types[1] != muxRST {
			t.Fatalf("mixed payload frames=%v", types)
		}
	}

	// Tokens at exactly the retransmit reserve: the WIN is
	// shed and held, the RST sheds to retry below its own
	// reserve gate, and the reserve is not skimmed by
	// either frame. Refill then queues the RST alone.
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s.estRate = 1000
	s.urgentTokens = udpMaxDatagram
	s.urgentLast = time.Now()
	s.urgentPkts = 0
	s.urgentByt = 0
	before := len(s.unacked)
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{win, muxEncode(5, muxRST, 0, nil)},
		[]essentialIdentity{winID, {}}))
	if len(s.unacked) != before {
		t.Fatalf("mixed payload emitted %d packets below reserve gates",
			len(s.unacked)-before)
	}
	if s.shedWin[3].credit != 65536 {
		t.Fatalf("shed WIN credit=%d, want held 65536",
			s.shedWin[3].credit)
	}
	if s.urgentTokens < udpMaxDatagram {
		t.Fatalf("mixed payload spent the reserve: %v", s.urgentTokens)
	}
	s.urgentLast = time.Now().Add(-5 * time.Second)
	s.flushEssentialRetry()
	if len(s.unacked) != before+1 {
		t.Fatalf("essential frame emitted %d packets after refill",
			len(s.unacked)-before)
	}
	for seq, pkt := range s.unacked {
		if seq == 1 {
			continue
		}
		if types := frameTypes(pkt); len(types) != 1 ||
			types[0] != muxRST {
			t.Fatalf("droppable frame rode essential lane: %v", types)
		}
	}
	if s.urgentTokens < ackExemptFloor() {
		t.Fatalf("essential frame spent the reserve: %v", s.urgentTokens)
	}
}
