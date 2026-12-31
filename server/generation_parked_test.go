package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// churnSids registers and unregisters distinct sids past the
// generation cap, forcing eviction of every unprotected
// retained generation.
func churnSids(t *testing.T, w *muxWriter, base uint32) {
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

func parkedRefs(w *muxWriter, sid uint32, gen uint64) int {
	w.parkedMu.Lock()
	defer w.parkedMu.Unlock()
	return w.parkedGen[sidGenEntry{sid: sid, gen: gen}]
}

// An essential frame shed to the session retry after its
// incarnation ended must survive sid churn past the
// generation cap: the writer queues no longer hold it, so
// without a parked reference its generation is evicted and
// the retry fails closed as stale, leaving the peer stream
// with no close. After the retry emits, the reference is
// released and the generation is evictable again.
func TestSessionEssentialRetrySurvivesChurn(t *testing.T) {
	for _, typ := range []byte{muxRST, muxSYNFAIL} {
		s, trunk := muxCtrlSession(t)
		w := trunk.writer
		s.nextSeq = 1
		s.validated = true
		s.fsProven = true
		s.urgentTokens = 1 << 20
		s.urgentLast = time.Now()

		var id essentialIdentity
		var gen uint64
		if typ == muxRST {
			q := newOutQueue()
			if !w.register(7, q) {
				t.Fatal("stream queue did not register")
			}
			stream := &muxStream{id: 7, trunk: trunk, outQ: q,
				dead: make(chan struct{}), gen: q.gen}
			trunk.streams[7] = stream
			w.notePublished(7, stream, &muxPending{id: 7, gen: q.gen})
			gen = q.gen
			id = essentialIdentity{stream: stream, gen: gen}
			// The incarnation ends before the RST is shed:
			// no live or writer-queue guard remains.
			delete(trunk.streams, 7)
			w.unregister(7, q)
			q.drain()
		} else {
			p := &muxPending{id: 7, dead: make(chan struct{})}
			trunk.pending[7] = p
			if !w.noteIncarnationStart(7, p) {
				t.Fatal("pending incarnation took no generation")
			}
			gen = p.gen
			id = essentialIdentity{pending: p, gen: gen}
			delete(trunk.pending, 7)
			w.noteIncarnationEnd(7, gen)
		}

		payload := chunkOf(
			[][]byte{muxEncode(7, typ, 0, []byte{1})},
			[]essentialIdentity{id}).data
		s.noteEssentialRetryIDs(payload, []essentialIdentity{id})
		if len(s.essentialRetry) != 1 {
			t.Fatalf("type %d: retry entries=%d, want 1",
				typ, len(s.essentialRetry))
		}
		if refs := parkedRefs(w, 7, gen); refs != 1 {
			t.Fatalf("type %d: parked refs=%d, want 1", typ, refs)
		}

		churnSids(t, w, 1000)
		w.mu.Lock()
		retained := w.sidGen[7]
		w.mu.Unlock()
		if retained != gen {
			t.Fatalf("type %d: session-parked generation evicted: %d != %d",
				typ, retained, gen)
		}

		s.flushEssentialRetry()
		if len(s.essentialRetry) != 0 {
			t.Fatalf("type %d: retry entry survived flush", typ)
		}
		if len(s.unacked) != 1 {
			t.Fatalf("type %d: flushed packets=%d, want 1",
				typ, len(s.unacked))
		}
		for _, pkt := range s.unacked {
			frames, rest, ok := splitMuxFrames(pkt.data)
			if !ok || len(rest) > 0 || len(frames) != 1 ||
				frames[0][4] != typ ||
				binary.BigEndian.Uint32(frames[0][0:4]) != 7 {
				t.Fatalf("type %d: flushed packet frames=%v", typ, frames)
			}
		}
		if refs := parkedRefs(w, 7, gen); refs != 0 {
			t.Fatalf("type %d: parked refs=%d after emit, want 0",
				typ, refs)
		}

		// Released, the generation is evictable again: the
		// protection does not leak into a permanent entry.
		churnSids(t, w, 100000)
		w.mu.Lock()
		_, retainedAfter := w.sidGen[7]
		w.mu.Unlock()
		if retainedAfter {
			t.Fatalf("type %d: generation retained after release", typ)
		}
	}
}

// A gathered DATA/FIN tail parked in the writer pending
// batch and then in send-buffer segments must survive sid
// churn past the generation cap. Evicting its generation
// fails the tail closed at revalidation, dropping the FIN
// with no RST in its place and hanging the peer stream.
func TestGatheredFINTailSurvivesChurn(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	w := trunk.writer

	q := newOutQueue()
	if !w.register(7, q) {
		t.Fatal("stream queue did not register")
	}
	stream := &muxStream{id: 7, trunk: trunk, outQ: q,
		dead: make(chan struct{}), gen: q.gen}
	trunk.streams[7] = stream
	w.notePublished(7, stream, &muxPending{id: 7, gen: q.gen})
	gen := q.gen
	id := essentialIdentity{queue: q, gen: gen}

	// Gathered into a pending batch, as the writer run loop
	// parks it behind the actor feed gate.
	frames := []outItem{
		{frame: muxEncode(7, muxDATA, 0, []byte("tail")), queue: q, gen: gen},
		{frame: muxEncode(7, muxFIN, 0, nil), queue: q, gen: gen},
	}
	w.protectFrames(frames)
	pending := chunkOf(
		[][]byte{frames[0].frame, frames[1].frame},
		[]essentialIdentity{id, id})
	pending.parked = true

	// Normal completion unregisters the queue while the
	// tail still waits.
	delete(trunk.streams, 7)
	w.unregister(7, q)
	q.drain()

	churnSids(t, w, 1000)
	kept := w.revalidateChunk(pending)
	keptFrames, rest, ok := splitMuxFrames(kept.data)
	if !ok || len(rest) > 0 || len(keptFrames) != 2 ||
		keptFrames[1][4] != muxFIN {
		t.Fatalf("gathered tail dropped after churn: frames=%v", keptFrames)
	}

	// Hand-off to the actor: segments note their own
	// references before the chunk references are released.
	s.appendMuxChunk(kept)
	w.releaseChunkParked(kept)
	if refs := parkedRefs(w, 7, gen); refs != 2 {
		t.Fatalf("segment parked refs=%d, want 2", refs)
	}
	churnSids(t, w, 100000)
	if s.dropStaleSendSegments(len(s.sendBuf)) {
		t.Fatal("parked FIN tail spliced out as stale after churn")
	}
	bufFrames, rest, ok := splitMuxFrames(s.sendBuf)
	if !ok || len(rest) > 0 || len(bufFrames) != 2 ||
		bufFrames[1][4] != muxFIN {
		t.Fatalf("send buffer tail lost after churn: frames=%v", bufFrames)
	}

	s.consumeSendSegments(len(s.sendBuf))
	if refs := parkedRefs(w, 7, gen); refs != 0 {
		t.Fatalf("parked refs=%d after consume, want 0", refs)
	}
	churnSids(t, w, 200000)
	w.mu.Lock()
	_, retained := w.sidGen[7]
	w.mu.Unlock()
	if retained {
		t.Fatal("generation retained after segment release")
	}
}

// An unbound essential frame that cannot take a generation
// because the table is full of live entries carries an
// identity token instead: deliverable while the sid is
// vacant, stale permanently once an incarnation takes the
// sid and leaves again. Occupant checks alone would deliver
// it against the next incarnation.
func TestUnboundEssentialAtGenerationCap(t *testing.T) {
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
	trunk.sendSYNFAIL(999998, statusGeneral, nil)

	w.mu.Lock()
	if len(w.sidGen) != incarnationTombstoneCap {
		t.Fatalf("generation entries=%d past cap", len(w.sidGen))
	}
	tokens := map[uint32]*muxPending{}
	for _, cf := range w.control {
		sid := binary.BigEndian.Uint32(cf.frame[0:4])
		if cf.gen != 0 || cf.pending == nil {
			t.Fatalf("sid %d frame gen=%d pending=%v, want token identity",
				sid, cf.gen, cf.pending)
		}
		tokens[sid] = cf.pending
	}
	unbound := len(w.parkedUnbound)
	w.mu.Unlock()
	if len(tokens) != 2 || unbound != 2 {
		t.Fatalf("token frames=%d parkedUnbound=%d, want 2/2",
			len(tokens), unbound)
	}

	stale := func(sid uint32) bool {
		trunk.mu.Lock()
		defer trunk.mu.Unlock()
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.essentialStaleLocked(sid, nil, tokens[sid], 0)
	}
	if stale(999999) || stale(999998) {
		t.Fatal("token frame stale while sid vacant")
	}

	// An incarnation takes sid 999999 and leaves again; the
	// token RST is stale permanently, the other sid's token
	// SYNFAIL is still deliverable.
	w.noteIncarnationEnd(1000, pendings[0].gen)
	p := &muxPending{id: 999999, dead: make(chan struct{})}
	trunk.pending[999999] = p
	if !w.noteIncarnationStart(999999, p) {
		t.Fatal("incarnation after a live entry ended took no generation")
	}
	delete(trunk.pending, 999999)
	w.noteIncarnationEnd(999999, p.gen)
	if !stale(999999) {
		t.Fatal("token RST not stale after incarnation left")
	}
	if stale(999998) {
		t.Fatal("token SYNFAIL stale without reuse")
	}

	gathered := map[byte]bool{}
	for _, f := range w.gather() {
		if len(f.frame) >= 8 {
			gathered[f.frame[4]] = true
		}
	}
	if gathered[muxRST] {
		t.Fatal("token RST gathered against a later incarnation")
	}
	if !gathered[muxSYNFAIL] {
		t.Fatal("token SYNFAIL not gathered while sid vacant")
	}
}
