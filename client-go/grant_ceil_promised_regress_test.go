package main

import (
	"testing"
	"time"
)

// Idle reclaim shrinking the window must not free the
// granted promise for fresh streams to promise
// against: the sum of parkable windows stays inside
// the trunk queue cap, and every stream bursting its
// granted credit parks instead of being refused.
func TestClientIdleReclaimDoesNotRespendPromise(t *testing.T) {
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
	for round := 0; round < 16; round++ {
		for _, s := range streams {
			s.mu.Lock()
			s.totalRead += s.recvTgt
			s.growthAt = now.Add(-time.Second)
			s.consumed = 16 << 10
			s.grantLocked(now)
			s.mu.Unlock()
		}
	}
	var promised int64
	for _, s := range streams {
		promised += s.ceilPromised
	}
	if promised < 40<<20 {
		t.Fatalf("grown promise %d, want a large share of the cap",
			promised)
	}
	// Idle past the sweep threshold: windows shrink to
	// the minimum, but the promise stands charged.
	old := now.Add(-15 * time.Second).UnixNano()
	for _, s := range streams {
		s.lastRead.Store(old)
		s.lastWrite.Store(old)
	}
	trunk.reclaimIdleWindows(now)
	for _, s := range streams {
		if s.recvTgt != muxMinWin {
			t.Fatalf("idle window %d, want minimum %d",
				s.recvTgt, muxMinWin)
		}
	}
	if got := trunk.promisedRecv.Load(); got != promised {
		t.Fatalf("promised sum %d after idle reclaim, want "+
			"standing promise %d", got, promised)
	}
	// Fresh streams admit at the minimum and cannot
	// grow into the standing promise.
	var fresh []*muxStream
	for i := 0; i < 4; i++ {
		s, err := trunk.openStream(target, false)
		if err != nil {
			t.Fatal(err)
		}
		fresh = append(fresh, s)
	}
	for round := 0; round < 16; round++ {
		for _, s := range fresh {
			s.mu.Lock()
			s.totalRead += s.recvTgt
			s.growthAt = now.Add(-time.Second)
			s.consumed = 16 << 10
			s.grantLocked(now)
			s.mu.Unlock()
		}
	}
	streams = append(streams, fresh...)
	var sum int64
	for _, s := range streams {
		sum += s.ceilPromised
	}
	if sum > muxTrunkQueueCap {
		t.Fatalf("sum of promised windows %d past queue cap %d",
			sum, muxTrunkQueueCap)
	}
	// Every stream bursts its full granted credit.
	chunk := make([]byte, 64<<10)
	for _, s := range streams {
		var sent int64
		for sent < s.ceilPromised {
			n := int64(len(chunk))
			if rem := s.ceilPromised - sent; rem < n {
				n = rem
			}
			if !s.pushInbound(chunk[:n], false) {
				t.Fatalf("stream %d refused at %d of %d "+
					"granted credit", s.id, sent, s.ceilPromised)
			}
			sent += n
		}
	}
	if got := trunk.queued.Load(); got != sum {
		t.Fatalf("queued %d, want promised sum %d", got, sum)
	}
}
