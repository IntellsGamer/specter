package main

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

func initialShareTrunk() *muxTrunk {
	return &muxTrunk{
		streams:    map[uint32]*muxStream{},
		winPending: map[uint32]winEntry{},
		control:    make(chan ctrlItem, 512),
		wake:       make(chan struct{}, 1),
		nextID:     1,
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{},
	}
}

// Opening many streams in sequence keeps the promised
// receive-window sum inside the trunk queue budget,
// with the minimum window still reserved for every
// free stream slot, and every stream is admitted.
// The SYN for a window below the fixed initial window
// carries that window as a u32 trailer after the
// target; a full initial window carries no trailer.
func TestClientInitialFairShareManyStreams(t *testing.T) {
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	for _, count := range []int{128, muxMaxStreams} {
		trunk := initialShareTrunk()
		var streams []*muxStream
		var sum int64
		prev := int64(muxInitWin)
		for i := 0; i < count; i++ {
			s, err := trunk.openStream(target, false)
			if err != nil {
				t.Fatalf("count %d stream %d: %v", count, i, err)
			}
			streams = append(streams, s)
			if s.recvTgt < muxMinWin || s.recvTgt > muxInitWin {
				t.Fatalf("count %d stream %d window %d outside [%d, %d]",
					count, i, s.recvTgt, muxMinWin, muxInitWin)
			}
			if s.recvTgt > prev {
				t.Fatalf("count %d stream %d window %d above previous %d",
					count, i, s.recvTgt, prev)
			}
			prev = s.recvTgt
			sum += s.recvTgt
		}
		if got := trunk.promisedRecv.Load(); got != sum {
			t.Fatalf("count %d promised %d, want sum %d", count, got, sum)
		}
		reserve := int64(muxMaxStreams-count) * int64(muxMinWin)
		if sum+reserve > muxRecvBudget {
			t.Fatalf("count %d promised %d plus reserve %d past budget %d",
				count, sum, reserve, muxRecvBudget)
		}
		if streams[0].recvTgt != muxInitWin {
			t.Fatalf("first window %d, want %d",
				streams[0].recvTgt, muxInitWin)
		}
		if last := streams[count-1].recvTgt; last >= muxInitWin {
			t.Fatalf("count %d last window %d, want below %d",
				count, last, muxInitWin)
		}
		frames := map[uint32][]byte{}
		for len(trunk.control) > 0 {
			item := <-trunk.control
			sid := binary.BigEndian.Uint32(item.frame[0:4])
			frames[sid] = item.frame
		}
		if len(frames) != count {
			t.Fatalf("count %d queued %d SYN frames", count, len(frames))
		}
		for _, s := range streams {
			frame := frames[s.id]
			if frame == nil || frame[4] != muxSYN {
				t.Fatalf("stream %d has no SYN frame", s.id)
			}
			payload := frame[muxFrameHdr:]
			if s.recvTgt == muxInitWin {
				if len(payload) != len(target) {
					t.Fatalf("stream %d full-window SYN payload %d bytes, want %d",
						s.id, len(payload), len(target))
				}
				continue
			}
			if len(payload) != len(target)+4 {
				t.Fatalf("stream %d SYN payload %d bytes, want %d",
					s.id, len(payload), len(target)+4)
			}
			if got := int64(binary.BigEndian.Uint32(payload[len(target):])); got != s.recvTgt {
				t.Fatalf("stream %d advertised %d, want %d", s.id, got, s.recvTgt)
			}
		}
		trunk.kill()
		if got := trunk.promisedRecv.Load(); got != 0 {
			t.Fatalf("count %d promised %d after trunk kill, want 0", count, got)
		}
	}
}

// Growth, decay withholding, and teardown move the
// promised sum with the stream window.
func TestClientPromisedRecvAccounting(t *testing.T) {
	trunk := initialShareTrunk()
	s, err := trunk.openStream([]byte{1, 127, 0, 0, 1, 0, 80}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer trunk.kill()
	now := time.Now()
	s.mu.Lock()
	s.totalRead = muxInitWin
	s.consumed = 16 << 10
	s.grantLocked(now)
	s.mu.Unlock()
	if s.recvTgt != 2*muxInitWin {
		t.Fatalf("grown window %d, want %d", s.recvTgt, 2*muxInitWin)
	}
	if got := trunk.promisedRecv.Load(); got != s.recvTgt {
		t.Fatalf("promised %d after growth, want %d", got, s.recvTgt)
	}
	s.mu.Lock()
	s.lastAssess = now.Add(-2 * time.Second)
	s.receivedSince = 0
	s.consumed = 256 << 10
	grant := s.grantLocked(now)
	s.mu.Unlock()
	if grant != 0 {
		t.Fatalf("trickle grant %d, want withheld", grant)
	}
	// The promised sum charges the larger of the
	// window and the promise still parkable: decay
	// withholding retires part of the promise, and
	// the rest stays charged until it retires.
	want := s.recvTgt
	if s.ceilPromised > want {
		want = s.ceilPromised
	}
	if got := trunk.promisedRecv.Load(); got != want {
		t.Fatalf("promised %d after decay, want %d", got, want)
	}
	if want >= 2*muxInitWin {
		t.Fatalf("promise %d not retired by withholding", want)
	}
	trunk.killStream(s, false)
	if got := trunk.promisedRecv.Load(); got != 0 {
		t.Fatalf("promised %d after kill, want 0", got)
	}
	// A grant racing teardown moves nothing.
	s.mu.Lock()
	s.consumed = 16 << 10
	if grant := s.grantLocked(now); grant != 0 {
		t.Fatalf("dead stream grant %d, want 0", grant)
	}
	s.mu.Unlock()
	if got := trunk.promisedRecv.Load(); got != 0 {
		t.Fatalf("promised %d after dead grant, want 0", got)
	}
}

// Concurrent opens admit against the same promised
// sum, so the budget bound holds under racing opens.
func TestClientInitialFairShareConcurrentOpens(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	const count = 128
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := trunk.openStream(target, false)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	reserve := int64(muxMaxStreams-count) * int64(muxMinWin)
	if got := trunk.promisedRecv.Load(); got+reserve > muxRecvBudget {
		t.Fatalf("promised %d plus reserve %d past budget %d",
			got, reserve, muxRecvBudget)
	}
}

// Autotune growth claims against the promised budget
// with the minimum window reserved for every free
// slot, so streams grown to their fair share cannot
// leave later opens promising past the queue budget.
func TestClientGrowthPromisedBudgetThenOpens(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	now := time.Now()
	var grown []*muxStream
	for i := 0; i < 4; i++ {
		s, err := trunk.openStream(target, false)
		if err != nil {
			t.Fatal(err)
		}
		grown = append(grown, s)
	}
	for round := 0; round < 8; round++ {
		for _, s := range grown {
			s.mu.Lock()
			s.totalRead += s.recvTgt
			s.growthAt = now.Add(-time.Second)
			s.consumed = 16 << 10
			s.grantLocked(now)
			s.mu.Unlock()
		}
		reserve := int64(muxMaxStreams-4) * int64(muxMinWin)
		if got := trunk.promisedRecv.Load(); got+reserve > muxRecvBudget {
			t.Fatalf("round %d promised %d plus reserve %d past budget %d",
				round, got, reserve, muxRecvBudget)
		}
	}
	for i := 4; i < muxMaxStreams; i++ {
		if _, err := trunk.openStream(target, false); err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
	}
	if got := trunk.promisedRecv.Load(); got > muxRecvBudget {
		t.Fatalf("promised %d past budget %d at stream cap",
			got, muxRecvBudget)
	}
}

// Growth racing opens keeps the cap bound: every
// claim and admission is serialized on the promised
// sum, and reserve spending stays inside the cap
// headroom after the future minimums, so the sum at
// the stream cap is inside the queue cap.
func TestClientGrowthRacingOpensPromisedBudget(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	now := time.Now()
	var grown []*muxStream
	for i := 0; i < 4; i++ {
		s, err := trunk.openStream(target, false)
		if err != nil {
			t.Fatal(err)
		}
		grown = append(grown, s)
	}
	var wg sync.WaitGroup
	for _, s := range grown {
		wg.Add(1)
		go func(s *muxStream) {
			defer wg.Done()
			for round := 0; round < 16; round++ {
				s.mu.Lock()
				s.totalRead += s.recvTgt
				s.growthAt = now.Add(-time.Second)
				s.consumed = 16 << 10
				s.grantLocked(now)
				s.mu.Unlock()
			}
		}(s)
	}
	for i := 4; i < muxMaxStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = trunk.openStream(target, false)
		}()
	}
	wg.Wait()
	if got := trunk.promisedRecv.Load(); got > muxTrunkQueueCap {
		t.Fatalf("promised %d past cap %d after racing growth and opens",
			got, muxTrunkQueueCap)
	}
}

// A growth anchor from before a long idle stretch
// re-anchors on the first grant after bulk resumes
// instead of diluting the measured rate over the
// stretch, so the window grows on the next
// half-target drained rather than an idle-length
// wait later.
func TestClientGrowthReanchorsAfterIdle(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	s, err := trunk.openStream([]byte{1, 127, 0, 0, 1, 0, 80}, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.mu.Lock()
	s.growthAt = now.Add(-time.Hour)
	s.growthRead = 0
	s.totalRead = s.recvTgt / 2
	s.consumed = 16 << 10
	s.grantLocked(now)
	if s.recvTgt != muxInitWin {
		t.Fatalf("window %d on re-anchor grant, want %d",
			s.recvTgt, muxInitWin)
	}
	s.totalRead += s.recvTgt / 2
	s.consumed = 16 << 10
	s.grantLocked(now.Add(100 * time.Millisecond))
	s.mu.Unlock()
	if s.recvTgt != 2*muxInitWin {
		t.Fatalf("window %d after resumed bulk, want %d",
			s.recvTgt, 2*muxInitWin)
	}
}

// Growth spending the future-slot reserve toward
// half the fair share stays inside the queue cap
// after the minimum for every free slot, so the
// admissions that follow at the floor never promise
// past the cap at any step.
func TestClientGrowthReserveSpendPromisedCapSequence(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	now := time.Now()
	var streams []*muxStream
	for i := 0; i < 4; i++ {
		s, err := trunk.openStream(target, false)
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, s)
	}
	// Three active incumbents at 15MiB and a bulk
	// stream at the minimum: the promised sum plus
	// the future minimums is inside the cap, but
	// half the fair share for the bulk stream is
	// not reachable without spending past it.
	var promised int64
	for i, s := range streams {
		s.mu.Lock()
		if i < 3 {
			s.recvTgt = 15 << 20
		} else {
			s.recvTgt = muxMinWin
		}
		s.recvCeil = s.recvTgt
		promised += s.recvTgt
		s.mu.Unlock()
		s.lastRead.Store(now.UnixNano())
		s.lastWrite.Store(now.UnixNano())
	}
	trunk.promisedRecv.Store(promised)
	bulk := streams[3]
	fair := trunk.fairRecvTgt()
	check := func(step string) {
		t.Helper()
		got := trunk.promisedRecv.Load()
		free := int64(muxMaxStreams) - trunk.liveStreams.Load()
		if got > muxTrunkQueueCap {
			t.Fatalf("%s promised %d past cap %d",
				step, got, muxTrunkQueueCap)
		}
		if got+free*int64(muxMinWin) > muxTrunkQueueCap {
			t.Fatalf("%s promised %d plus future minimums "+
				"%d past cap %d", step, got,
				free*int64(muxMinWin), muxTrunkQueueCap)
		}
	}
	check("setup")
	for round := 0; round < 32; round++ {
		bulk.mu.Lock()
		bulk.totalRead += bulk.recvTgt
		bulk.consumed = 16 << 10
		bulk.grantLocked(now)
		bulk.mu.Unlock()
		check("growth")
	}
	if bulk.recvTgt <= muxMinWin {
		t.Fatalf("bulk window %d never grew past minimum",
			bulk.recvTgt)
	}
	if bulk.recvTgt >= fair/2 {
		t.Fatalf("bulk window %d reached half fair %d "+
			"past the cap headroom", bulk.recvTgt, fair/2)
	}
	for i := 4; i < muxMaxStreams; i++ {
		if _, err := trunk.openStream(target, false); err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		check("admission")
	}
	if got := trunk.promisedRecv.Load(); got != muxTrunkQueueCap {
		t.Fatalf("promised %d at stream cap, want cap %d",
			got, muxTrunkQueueCap)
	}
}

// A trickle sender holding a window far above its
// fair share shrinks to that share within a minute:
// the charged window moves immediately by its unused
// part instead of at the consumption rate, while
// credit already granted stays usable.
func TestClientTrickleWindowShrinksToFairWithinMinute(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	var streams []*muxStream
	for i := 0; i < 16; i++ {
		s, err := trunk.openStream(target, false)
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, s)
	}
	fair := trunk.fairRecvTgt()
	s := streams[0]
	s.mu.Lock()
	s.recvTgt = 15 << 20
	s.recvCeil = s.recvTgt
	s.ceilPromised = s.recvTgt
	s.chargedWin = s.recvTgt
	s.mu.Unlock()
	var promised int64
	for _, other := range streams {
		promised += other.recvTgt
	}
	trunk.promisedRecv.Store(promised)
	now := time.Now()
	s.mu.Lock()
	s.lastAssess = now
	s.mu.Unlock()
	seconds := 0
	for seconds = 1; seconds <= 60; seconds++ {
		now = now.Add(time.Second)
		s.mu.Lock()
		s.receivedSince = 5 << 10
		s.consumed = 5 << 10
		grant := s.grantLocked(now)
		tgt := s.recvTgt
		s.mu.Unlock()
		if grant != 0 {
			t.Fatalf("second %d trickle grant %d, want withheld",
				seconds, grant)
		}
		if tgt <= fair {
			break
		}
	}
	if seconds > 60 {
		t.Fatalf("window %d still above fair %d after 60s",
			s.recvTgt, fair)
	}
	if s.ceilLocked() <= fair {
		t.Fatalf("ceiling %d dropped to fair %d with the "+
			"charged window; granted credit must stay usable",
			s.ceilLocked(), fair)
	}
	if !s.pushInbound(make([]byte, 4096), false) {
		t.Fatal("in-credit DATA after shrink refused")
	}
	if got := trunk.promisedRecv.Load(); got >= promised {
		t.Fatalf("promised %d did not drop from %d",
			got, promised)
	}
}
