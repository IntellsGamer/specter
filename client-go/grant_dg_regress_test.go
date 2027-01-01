package main

import (
	"testing"
	"time"
)

// A trickle sender holding a maxed ceiling decays to
// twice its fair share on the clock, at any trickle
// rate: withholding earned credit alone cleared the
// excess at the consumption rate, so a kilobyte a
// second held the ceiling for hours.
func TestClientTrickleCeilDecaysOnClock(t *testing.T) {
	for _, rate := range []int64{100, 1000, 31 << 10, 33 << 10} {
		trunk := initialShareTrunk()
		trunk.liveStreams.Store(64)
		fair := trunk.fairRecvTgt()
		s := &muxStream{
			trunk: trunk, id: 1,
			changed:  make(chan struct{}),
			recvTgt:  muxMaxWin,
			recvCeil: muxMaxWin,
			openRes:  make(chan byte, 1),
		}
		now := time.Now()
		s.lastAssess = now
		reached := -1
		for sec := 1; sec <= 120; sec++ {
			s.mu.Lock()
			s.receivedSince = rate
			s.consumed = rate
			s.totalRead += rate
			s.grantLocked(now.Add(time.Duration(sec) * time.Second))
			ceil := s.ceilLocked()
			s.mu.Unlock()
			if ceil <= 2*fair && reached < 0 {
				reached = sec
			}
		}
		if reached < 0 {
			t.Fatalf("rate %d: ceiling still above twice fair %d after 120s",
				rate, fair)
		}
		if reached > 60 {
			t.Fatalf("rate %d: ceiling reached twice fair at %ds, want within 60s",
				rate, reached)
		}
		trunk.kill()
	}
}

// An idle stream's ceiling decays in the sweep,
// anchored when it went idle, without waiting for a
// grant or an admission to ask for its share.
func TestClientIdleCeilDecaysInSweep(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	trunk.liveStreams.Store(64)
	fair := trunk.fairRecvTgt()
	now := time.Now()
	s := &muxStream{
		trunk: trunk, id: 1,
		changed:  make(chan struct{}),
		recvTgt:  muxMaxWin,
		recvCeil: muxMaxWin,
		openRes:  make(chan byte, 1),
	}
	old := now.Add(-70 * time.Second).UnixNano()
	s.lastRead.Store(old)
	s.lastWrite.Store(old)
	trunk.streams[1] = s
	trunk.reclaimIdleWindows(now)
	s.mu.Lock()
	ceil := s.ceilLocked()
	s.mu.Unlock()
	if ceil > 2*fair {
		t.Fatalf("idle ceiling %d above twice fair %d after sweep",
			ceil, fair)
	}
}

// Withholding share is smooth across the old 32KiB/s
// threshold: rates just under and just over it withhold
// nearly the same share, not full versus half.
func TestClientDecayShareSmooth(t *testing.T) {
	under := decayShareMilli(31<<10, false)
	over := decayShareMilli(33<<10, false)
	if under-over > 50 || over < 500 || under > 1000 {
		t.Fatalf("share under=%d over=%d, want close smooth shares",
			under, over)
	}
	if got := decayShareMilli(100, false); got != 1000 {
		t.Fatalf("trickle share %d, want full", got)
	}
	if got := decayShareMilli(1<<20, false); got != 500 {
		t.Fatalf("bulk share %d, want half", got)
	}
}

// An established interactive stream with a small queue
// does not wait behind one oversize bulk frame per
// rate-sized batch: the bounded small-queue lane
// serves it in the first batches while bulk still
// progresses.
func TestClientEstablishedSmallQueuePriority(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.bwEst = 40000 // batchCap floor 2KiB
	u.minRTT, u.minRTTAt, u.srtt = 100*time.Millisecond, time.Now(), 100*time.Millisecond
	streams := map[uint32]*muxStream{}
	var order []uint32
	var bulk []*muxStream
	for i := uint32(1); i <= 64; i++ {
		s := &muxStream{id: i, changed: make(chan struct{}),
			synSent: true, sentFrames: 5,
			outQ: [][]byte{make([]byte, 65536)}, outBytes: 65536,
			openRes: make(chan byte, 1)}
		streams[i] = s
		order = append(order, i)
		bulk = append(bulk, s)
	}
	interactive := &muxStream{id: 65, changed: make(chan struct{}),
		synSent: true, sentFrames: 5,
		outQ: [][]byte{make([]byte, 100)}, outBytes: 100,
		openRes: make(chan byte, 1)}
	streams[65] = interactive
	order = append(order, 65)
	tr := &muxTrunk{udp: u, streams: streams, order: order,
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	for _, s := range streams {
		s.trunk = tr
	}
	go tr.writerLoop()
	defer tr.kill()
	// The session backlog bounds gathered batches to a
	// handful; without the lane the interactive stream,
	// last in order, is not gathered at all.
	time.Sleep(500 * time.Millisecond)
	interactive.mu.Lock()
	served := interactive.sentFrames
	remaining := interactive.outBytes
	interactive.mu.Unlock()
	// The lane frame slices to the fair-share credit
	// standing beside 64 bulk streams, so the 100
	// bytes may take two lane frames; both ride ahead
	// of bulk within the first batches.
	if served < 6 || remaining != 0 {
		t.Fatalf("interactive sentFrames %d remaining %d, "+
			"want served within first batches", served, remaining)
	}
	bulkServed := 0
	for _, s := range bulk {
		s.mu.Lock()
		bulkServed += 65536 - s.outBytes
		s.mu.Unlock()
	}
	if bulkServed == 0 {
		t.Fatal("bulk made no progress beside the small-queue lane")
	}
	// Gathered bulk bytes stay backlog-bounded; the
	// frame count is not the bound, since bulk frames
	// slice to the rate-sized batch room.
	if bulkServed > 128<<10 {
		t.Fatalf("bulk bytes gathered %d, want backlog-bounded",
			bulkServed)
	}
}
