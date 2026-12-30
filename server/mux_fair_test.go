package main

import (
	"encoding/binary"
	"testing"
)

// Two backlogged bulk streams on one TCP trunk must share writer
// batches roughly equally, and gather must never return an empty
// batch while stream queues hold data (the writer sleeps on wake
// only, so an empty batch stalls both streams until an unrelated
// enqueue).
func TestWriterTwoBulkStreamsFair(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	queues := map[uint32]*outQueue{}
	for _, sid := range []uint32{1, 2} {
		q := newOutQueue()
		queues[sid] = q
		if !w.register(sid, q) {
			t.Fatalf("register %d failed", sid)
		}
	}
	refill := func() {
		for sid, q := range queues {
			for q.bytes+4088 <= muxQueueCap {
				// Direct append: enqueue would block at cap and
				// charge globalQueued, neither wanted here.
				q.mu.Lock()
				q.items = append(q.items, outItem{
					frame: muxEncode(sid, muxDATA, 0, make([]byte, 4088)),
					data:  4088,
				})
				q.bytes += 4088
				q.mu.Unlock()
			}
		}
	}
	refill()
	got := map[uint32]int{}
	empty := 0
	for batch := 0; batch < 50; batch++ {
		frames := w.gather()
		if len(frames) == 0 {
			empty++
		}
		for _, f := range frames {
			if f.frame[4] == muxDATA {
				got[binary.BigEndian.Uint32(f.frame[0:4])] += len(f.frame) - 8
			}
		}
		refill()
	}
	t.Logf("stream1=%d stream2=%d emptyBatches=%d", got[1], got[2], empty)
	if empty > 0 {
		t.Fatalf("gather returned %d empty batches while queues backlogged", empty)
	}
	lo, hi := got[1], got[2]
	if lo > hi {
		lo, hi = hi, lo
	}
	if hi == 0 || float64(lo)/float64(hi) < 0.8 {
		t.Fatalf("unfair share: stream1=%d stream2=%d", got[1], got[2])
	}
}
