package main

import "testing"

// Frames beyond the take limit are not re-parked into a
// trunk that has already died: teardown cleared the retry
// queue and no writer will drain a resurrected one.
func TestTakeEssentialRetryDoesNotReparkDeadTrunk(t *testing.T) {
	trunk := &muxTrunk{
		streams:    map[uint32]*muxStream{},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
	}
	for _, sid := range []uint32{11, 12} {
		trunk.parkEssentialRetry([]ctrlItem{{
			frame:  muxFrame(sid, muxRST, 0, nil),
			absent: true,
		}})
	}
	if !trunk.essentialRetryPending() {
		t.Fatal("retry frames not parked")
	}
	trunk.dead.Store(true)
	items, expired := trunk.takeEssentialRetry(1)
	if expired {
		t.Fatal("fresh retry frames reported expired")
	}
	if len(items) != 1 {
		t.Fatalf("took %d frames, want 1", len(items))
	}
	if trunk.essentialRetryPending() {
		t.Fatal("kept frame re-parked into a dead trunk")
	}
}
