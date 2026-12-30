package main

import (
	"testing"
	"time"
)

// A bulk stream on a slow link delivers only ~100KB in its first 2s;
// pool selection must already treat the trunk as bulk-saturated then,
// or new streams pile onto it behind the bulk queue.
func TestBulkStreamsSlowLinkThreshold(t *testing.T) {
	mk := func(total int64, out int, age time.Duration) *muxTrunk {
		s := &muxStream{totalRead: total, outBytes: out}
		s.lastRead.Store(time.Now().Add(-age).UnixNano())
		return &muxTrunk{streams: map[uint32]*muxStream{1: s}}
	}
	if got := mk(100<<10, 0, 100*time.Millisecond).bulkStreams(); got != 1 {
		t.Fatalf("100KiB recent read: bulkStreams=%d, want 1", got)
	}
	if got := mk(10<<10, 0, 100*time.Millisecond).bulkStreams(); got != 0 {
		t.Fatalf("10KiB recent read: bulkStreams=%d, want 0", got)
	}
	if got := mk(1<<20, 0, 10*time.Second).bulkStreams(); got != 0 {
		t.Fatalf("stale bulk read: bulkStreams=%d, want 0", got)
	}
	if got := mk(0, 64<<10, time.Hour).bulkStreams(); got != 1 {
		t.Fatalf("64KiB queued upload: bulkStreams=%d, want 1", got)
	}
}
