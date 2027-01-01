package main

import (
	"testing"
	"time"
)

// Closed-loop read simulation: the admitted rate is the
// smaller of demand and the clamped usable window over
// the RTT, received wire bytes advance at that rate, and
// the tuner sees 200ms windows. The level a rate sizes
// must admit at least that rate, so demand is served and
// the level settles instead of collapsing toward the
// floor and restarting on a probe excursion.
func TestTunerClosedLoopDemand(t *testing.T) {
	for _, tc := range []struct {
		rtt    time.Duration
		demand float64
	}{
		{185 * time.Millisecond, 2_675_000},
		{185 * time.Millisecond, 1_437_500},
		{185 * time.Millisecond, 300_000},
		{185 * time.Millisecond, 900_000},
		{700 * time.Millisecond, 1_000_000},
		{700 * time.Millisecond, 400_000},
		{1000 * time.Millisecond, 500_000},
		{1000 * time.Millisecond, 200_000},
	} {
		var tuner trunkBufTuner
		now := time.Now()
		tuner.observeAtSample(nil, 0, false, now,
			trunkInfoSample{
				minRTT: tc.rtt, recentRTT: tc.rtt})
		var received uint64
		rate := 0.0
		levels := make([]int, 0, 340)
		shrinks := 0
		prev := tuner.read.level
		for i := 0; i < 340; i++ {
			rate = float64(trunkWindowClamp(
				tuner.read.level)) / tc.rtt.Seconds()
			if rate > tc.demand {
				rate = tc.demand
			}
			now = now.Add(200 * time.Millisecond)
			received += uint64(rate * 0.2)
			tuner.observeAtSample(nil, int(rate*0.2),
				false, now, trunkInfoSample{
					minRTT: tc.rtt, recentRTT: tc.rtt,
					received: received, receivedOK: true})
			if tuner.read.level < prev {
				shrinks++
			}
			prev = tuner.read.level
			levels = append(levels, tuner.read.level)
		}
		if rate < tc.demand*0.98 {
			t.Fatalf("rtt %v demand %.0f: served %.0f "+
				"at level %d", tc.rtt, tc.demand, rate,
				tuner.read.level)
		}
		for _, level := range levels[len(levels)-25:] {
			if level != tuner.read.level {
				t.Fatalf("rtt %v demand %.0f: level "+
					"still moving %v", tc.rtt, tc.demand,
					levels[len(levels)-25:])
			}
		}
		// At most two shrinks: the fourfold jump can
		// overshoot a shaped demand and settle back
		// once, and one saturation probe excursion
		// can prove demand-limited and return under
		// long suppression. Repeated shrinks past
		// that are the collapse cycle.
		if shrinks > 2 {
			t.Fatalf("rtt %v demand %.0f: %d shrinks "+
				"on the way to level %d", tc.rtt,
				tc.demand, shrinks, tuner.read.level)
		}
	}
}

// A shaped slow path stays at the floor: its BDP is
// under the floor level, so no window proves growth.
func TestTunerShapedSlowFloor(t *testing.T) {
	if got := trunkBufWantRead(50_000,
		185*time.Millisecond); got != trunkBufMin {
		t.Fatalf("slow read want=%d, want floor", got)
	}
	if got := trunkBufWantRead(1_000_000,
		185*time.Millisecond); got != 192<<10 {
		t.Fatalf("read want=%d, want 192KiB", got)
	}
	if got := trunkBufWantRTT(1_000_000,
		185*time.Millisecond); got != 192<<10 {
		t.Fatalf("write want=%d, want 192KiB", got)
	}
	var tuner trunkBufTuner
	now := time.Now()
	var received uint64
	for i := 0; i < 60; i++ {
		now = now.Add(200 * time.Millisecond)
		received += 10_000
		tuner.observeAtSample(nil, 10_000, false, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 185 * time.Millisecond,
				received:  received, receivedOK: true})
	}
	if tuner.read.level != trunkBufMin {
		t.Fatalf("slow read level=%d, want floor",
			tuner.read.level)
	}
}

// The saturation probe raises the want at most one level
// past the standing level, even when the BDP want already
// reaches that level.
func TestTunerProbeAtMostOneLevel(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 128 << 10
	dir.warmup = false
	now := time.Now()
	dir.start = now
	dir.last = now
	dir.minRTT = 700 * time.Millisecond
	dir.minRTTAt = now
	now = now.Add(250 * time.Millisecond)
	// 220KB/s: the BDP want quantizes near the
	// standing level and the BDP nears the usable
	// window, so the probe raises the want at most
	// one doubling past the standing level.
	tuner.observeAtSample(nil, 55_000, true, now,
		trunkInfoSample{
			minRTT:    700 * time.Millisecond,
			recentRTT: 700 * time.Millisecond})
	if dir.level != 256<<10 {
		t.Fatalf("probe level=%d want=%d rate=%.0f probes=%d sat=%d, want one level up",
			dir.level, dir.want, dir.rate, dir.probes,
			dir.satWindows)
	}
}

// A long idle gap decays the level, and batch sizing
// decays with it before the next write lands.
func TestTunerIdleDecayLevelAndBatch(t *testing.T) {
	var tuner trunkBufTuner
	now := time.Now()
	tuner.write.level = trunkBufMax
	tuner.write.start = now
	tuner.write.last = now
	tuner.observeAt(nil, 100, true,
		now.Add(155*time.Second), 185*time.Millisecond)
	if tuner.write.level != 128<<10 {
		t.Fatalf("idle-decayed level=%d, want 128KiB",
			tuner.write.level)
	}
	trunk := &muxTrunk{dead: make(chan struct{})}
	trunk.bufTuner.write.level = trunkBufMax
	trunk.bufTuner.write.last = time.Now().
		Add(-155 * time.Second)
	w := &muxWriter{trunk: trunk}
	if got := w.batchCap(); got != 32<<10 {
		t.Fatalf("idle-decayed batch=%d, want 32KiB", got)
	}
}
