package main

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// An urgent packet transmitted past unsent backlog must not let a
// claimed ackNext poison ackNextRemote past the hole: the genuine
// ACK that follows would read as stale and the backlog would
// retransmit until the retry budget kills the session.
func TestAckNextRemoteUrgentPoison(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 1e7
	u.mu.Lock()
	// seq1 data backlog unsent, seq2 urgent transmitted.
	data := &udpPkt{seq: 1, data: make([]byte, 100)}
	u.allocLocked(data)
	urgent := &udpPkt{seq: 2, data: make([]byte, 14), urgent: true,
		sentAt: time.Now(), firstSent: time.Now()}
	u.allocLocked(urgent)
	u.inflightByt += 14 + udpDataPrefix
	u.maxSentSeq = 2
	u.nextSeq = 3
	// Peer claims ackNext=3 (past the unsent hole).
	u.processAckLocked(3, 0, 1<<20, 0)
	if u.ackNextRemote != 1 {
		t.Fatalf("ackNextRemote poisoned past unsent hole: %d", u.ackNextRemote)
	}
	if _, ok := u.unacked[1]; !ok {
		t.Fatal("unsent backlog deleted by claimed ACK")
	}
	if _, ok := u.unacked[2]; ok {
		t.Fatal("transmitted urgent packet not retired")
	}
	// Data goes out; genuine ACK advances normally.
	data.sentAt = time.Now()
	data.firstSent = data.sentAt
	u.backlogByt -= 100
	u.backlogPkts--
	u.inflightByt += 100 + udpDataPrefix
	u.processAckLocked(2, 0, 1<<20, 0)
	if u.ackNextRemote != 2 {
		t.Fatalf("genuine ACK did not advance: %d", u.ackNextRemote)
	}
	if _, ok := u.unacked[1]; ok {
		t.Fatal("genuinely acked data not deleted")
	}
	u.processAckLocked(3, 0, 1<<20, 0)
	if u.ackNextRemote != 3 {
		t.Fatalf("ackNext did not reach 3: %d", u.ackNextRemote)
	}
	u.mu.Unlock()
}

// WIN requeue after a partially accepted WriteUrgent returns only
// the unqueued frames' credit; accepted WINs are not granted twice.
func TestWinRequeuePartial(t *testing.T) {
	s1 := &muxStream{id: 1, changed: make(chan struct{})}
	s2 := &muxStream{id: 2, changed: make(chan struct{})}
	tr := &muxTrunk{wake: make(chan struct{}, 1),
		streams:    map[uint32]*muxStream{1: s1, 2: s2},
		winPending: map[uint32]winEntry{}}
	s1.trunk, s2.trunk = tr, tr
	win := func(sid uint32, credit uint32) []byte {
		var d [4]byte
		d[0] = byte(credit >> 24)
		d[1] = byte(credit >> 16)
		d[2] = byte(credit >> 8)
		d[3] = byte(credit)
		return muxFrame(sid, muxWIN, 0, d[:])
	}
	frames := []ctrlItem{
		{frame: win(1, 1000), stream: s1},
		{frame: win(2, 2000), stream: s2},
		{frame: win(1, 4000), stream: s1},
	}
	// First frame (12 bytes framed, 14 length-prefixed) queued.
	tr.requeueWinFrames(frames, 14)
	if got := tr.winPending[1].credit; got != 4000 {
		t.Fatalf("sid1 requeued %d, want 4000 (accepted 1000 not duplicated)", got)
	}
	if got := tr.winPending[2].credit; got != 2000 {
		t.Fatalf("sid2 requeued %d, want 2000", got)
	}
	// Nothing queued: everything returns.
	tr2 := &muxTrunk{wake: make(chan struct{}, 1),
		streams:    map[uint32]*muxStream{1: s1, 2: s2},
		winPending: map[uint32]winEntry{}}
	tr2.requeueWinFrames(frames, 0)
	if tr2.winPending[1].credit != 5000 || tr2.winPending[2].credit != 2000 {
		t.Fatalf("full requeue wrong: %v", tr2.winPending)
	}
}

// WriteUrgent reports bytes actually queued when the bound hits
// mid-batch, so the caller can requeue only the remainder.
func TestWriteUrgentPartialQueuedCount(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	// Fill all but one droppable urgent slot: droppable
	// frames stop at half the bound.
	win := appendMuxFrame(nil, muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	for i := 0; i < urgentMaxPkts/2-1; i++ {
		if _, err := u.WriteUrgent(win); err != nil {
			t.Fatal(err)
		}
	}
	// Two packets' worth of frames: first fits, second refused.
	big := make([]byte, 0, 2*udpMaxChunk)
	frame := muxFrame(3, muxWIN, 0, make([]byte, 1000))
	big = appendMuxFrame(big, frame)
	firstPkt := len(big) // one frame per packet at this size
	big = appendMuxFrame(big, frame)
	queued, err := u.WriteUrgent(big)
	if !errors.Is(err, errUrgentFull) {
		t.Fatalf("err = %v, want errUrgentFull", err)
	}
	if queued != firstPkt {
		t.Fatalf("queued = %d, want first packet %d", queued, firstPkt)
	}
}

// App-limited chunks over a long idle span seed nothing;
// prompt backlogged delivery seeds at its spacing rate.
func TestCCSeedCollapseGuard(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 1e7,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		srtt: 50 * time.Millisecond, lastRTTAt: now}
	u.ccSampleLocked(50*time.Millisecond, 100, now)
	u.ccSampleLocked(50*time.Millisecond, ccMinWindow, now.Add(10*time.Second))
	if u.bwEst != 0 {
		t.Fatalf("idle trickle seeded estimate: %v", u.bwEst)
	}
	// Prompt bulk delivery seeds normally.
	u.backlogByt = 1 << 20
	u.ccSampleLocked(50*time.Millisecond, ccMinWindow, now.Add(10*time.Second+50*time.Millisecond))
	if u.bwEst <= 0 {
		t.Fatal("prompt delivery did not seed estimate")
	}
}

// Post-idle: the estimate is retained, minRTT expires with
// a probe armed, and the window is bounded by the retained
// BDP cap instead of bursting at the stale window.
func TestCCPostIdleAging(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 2 << 20, ssthresh: 4 << 20, ceiling: 1e7,
		minRTT: 50 * time.Millisecond, minRTTAt: now, srtt: 50 * time.Millisecond,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(5 * time.Second))
	if u.bwEst != 5e6 || u.cwnd != 2<<20 {
		t.Fatal("aged within window")
	}
	u.ageCCLocked(now.Add(30 * time.Second))
	if u.bwEst != 5e6 {
		t.Fatalf("retained bwEst dropped: %v", u.bwEst)
	}
	// Cap is 2 * 5e6 * 50ms = 500000.
	if u.cwnd > 500000 {
		t.Fatalf("stale cwnd kept: %v", u.cwnd)
	}
	if !u.bbr.probeRTTPending {
		t.Fatal("post-idle minRTT probe not armed")
	}
	if got := u.ccMinRTTAtLocked(now.Add(30 * time.Second)); got != 0 {
		t.Fatalf("minRTT not expired: %v", got)
	}
}

// Bulk heuristic sees upload rate, not only download.
func TestBulkUploadRate(t *testing.T) {
	s := &muxStream{id: 1, changed: make(chan struct{}), totalWritten: 1 << 20}
	s.lastWrite.Store(time.Now().UnixNano())
	tr := &muxTrunk{streams: map[uint32]*muxStream{1: s}, order: []uint32{1}}
	if tr.bulkStreams() != 1 {
		t.Fatal("recently active upload stream not bulk")
	}
	s.mu.Lock()
	s.bulkPrevAt = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if tr.bulkStreams() != 0 {
		t.Fatal("stalled upload still counted bulk")
	}
}

// Control frames dispatched around handler registration are
// delivered exactly once, never stranded in the pending buffer.
func TestMuxCtrlDispatchRegistrationRace(t *testing.T) {
	for trial := 0; trial < 20; trial++ {
		u := testUDPSession(t, modeUDPMux)
		var mu sync.Mutex
		got := 0
		frame := muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				u.dispatchMuxCtrl([][]byte{frame})
			}
		}()
		go func() {
			defer wg.Done()
			u.setMuxCtrlHandler(func(frames [][]byte) {
				mu.Lock()
				got += len(frames)
				mu.Unlock()
			})
		}()
		wg.Wait()
		mu.Lock()
		n := got
		mu.Unlock()
		if n != 50 {
			t.Fatalf("trial %d: delivered %d of 50 frames", trial, n)
		}
	}
}
