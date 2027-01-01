package main

import (
	"testing"
	"time"
)

// A UDP carrier coalesces length-prefixed frames into
// datagrams, so the batch charge is the frame length
// scaled by the datagram wire ratio, not worst-case
// record padding per frame: small frames fill most of
// a batch instead of half of it.
func TestGateUDPBatchChargeFill(t *testing.T) {
	const batchCap = 8192
	for _, frameLen := range []int{128, 512, 1024} {
		charge := frameWireCharge(true, frameLen)
		frames := batchCap / charge
		fill := float64(frames*frameLen) / batchCap
		if fill < 0.85 {
			t.Errorf("frame %d charge %d fill %.2f, want >= 0.85",
				frameLen, charge, fill)
		}
		if tcp := frameWireCharge(false, frameLen); tcp <= charge {
			t.Errorf("frame %d tcp charge %d not above udp %d",
				frameLen, tcp, charge)
		}
	}
}

// The fair receive share divides by active streams
// while the sweep count is fresh: a crowd of idle
// streams does not shrink one bulk stream's share to
// the floor, and a stale count falls back to the live
// count.
func TestGateFairShareOverActiveStreams(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	now := time.Now()
	old := now.Add(-time.Minute).UnixNano()
	for i := 0; i < 255; i++ {
		s := &muxStream{
			trunk: trunk, id: uint32(i + 1),
			changed:  make(chan struct{}),
			recvTgt:  muxMinWin,
			recvCeil: muxMinWin,
			openRes:  make(chan byte, 1),
		}
		s.lastRead.Store(old)
		s.lastWrite.Store(old)
		trunk.streams[s.id] = s
	}
	bulk := &muxStream{
		trunk: trunk, id: 256,
		changed:  make(chan struct{}),
		recvTgt:  muxMinWin,
		recvCeil: muxMinWin,
		openRes:  make(chan byte, 1),
	}
	bulk.lastRead.Store(now.UnixNano())
	bulk.lastWrite.Store(now.UnixNano())
	trunk.streams[bulk.id] = bulk
	trunk.liveStreams.Store(256)
	if fair := trunk.fairRecvTgt(); fair > 512<<10 {
		t.Fatalf("pre-sweep fair %d, want near floor", fair)
	}
	trunk.reclaimIdleWindows(now)
	if fair := trunk.fairRecvTgt(); fair < muxMaxWin/2 {
		t.Fatalf("fair %d beside idle crowd, want bulk share", fair)
	}
	trunk.activeStreamsAt.Store(
		now.Add(-time.Minute).UnixNano())
	if fair := trunk.fairRecvTgt(); fair > 512<<10 {
		t.Fatalf("stale-count fair %d, want live-count floor", fair)
	}
}
