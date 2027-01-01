package main

import (
	"net"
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
func closedLoopRead(t *testing.T, rtt time.Duration,
	demand float64, windows int) (*trunkBufTuner, float64,
	[]int) {
	t.Helper()
	tn := &trunkBufTuner{write: false, level: trunkBufMin}
	now := time.Now()
	tn.observeAt(nil, 0, now, trunkInfoSample{
		minRTT: rtt, recentRTT: rtt})
	var received uint64
	rate := 0.0
	levels := make([]int, 0, windows)
	for i := 0; i < windows; i++ {
		rate = float64(trunkWindowClamp(tn.level)) /
			rtt.Seconds()
		if rate > demand {
			rate = demand
		}
		now = now.Add(200 * time.Millisecond)
		received += uint64(rate * 0.2)
		tn.observeAt(nil, int(rate*0.2), now,
			trunkInfoSample{
				minRTT: rtt, recentRTT: rtt,
				received: received, receivedOK: true})
		levels = append(levels, tn.level)
	}
	return tn, rate, levels
}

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
		tn, rate, levels := closedLoopRead(t, tc.rtt,
			tc.demand, 340)
		if rate < tc.demand*0.98 {
			t.Fatalf("rtt %v demand %.0f: served %.0f "+
				"at level %d", tc.rtt, tc.demand, rate,
				tn.level)
		}
		for _, level := range levels[len(levels)-25:] {
			if level != tn.level {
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
		if tn.shrinks > 2 {
			t.Fatalf("rtt %v demand %.0f: %d shrinks "+
				"on the way to level %d", tc.rtt,
				tc.demand, tn.shrinks, tn.level)
		}
	}
}

// A shaped slow path stays at the floor in both
// directions: its BDP is under the floor level, so no
// window proves growth.
func TestTunerShapedSlowFloor(t *testing.T) {
	tn, rate, _ := closedLoopRead(t,
		185*time.Millisecond, 50_000, 60)
	if tn.level != trunkBufMin || tn.grows != 0 ||
		rate != 50_000 {
		t.Fatalf("slow read level=%d grows=%d rate=%.0f",
			tn.level, tn.grows, rate)
	}
	wt := trunkBufTuner{write: true, level: trunkBufMin,
		warm: true}
	now := time.Now()
	for i := 0; i < 20; i++ {
		tunerWindow(&wt, &now, 50_000,
			185*time.Millisecond)
	}
	if wt.level != trunkBufMin || wt.grows != 0 {
		t.Fatalf("slow write level=%d grows=%d",
			wt.level, wt.grows)
	}
}

// Both wants divide by the usable-window ratio, so the
// clamped window holds the BDP plus the queue allowance
// in either direction and the coupled pair settles.
func TestTrunkBufWantReadWindow(t *testing.T) {
	if got := trunkBufWantRead(1_000_000,
		185*time.Millisecond, 2); got != 192<<10 {
		t.Fatalf("read want=%d, want 192KiB", got)
	}
	if got := trunkBufWantRTT(1_000_000,
		185*time.Millisecond); got != 192<<10 {
		t.Fatalf("write want=%d, want 192KiB", got)
	}
	if got := trunkBufWantRead(600_000,
		185*time.Millisecond, 1); got != 160<<10 {
		t.Fatalf("undoubled read want=%d, want 160KiB",
			got)
	}
	if got := trunkBufWantFactor(600_000,
		185*time.Millisecond, 1); got != 160<<10 {
		t.Fatalf("undoubled write want=%d, want 160KiB",
			got)
	}
	if got := trunkBufWantRead(50_000,
		185*time.Millisecond, 2); got != trunkBufMin {
		t.Fatalf("slow read want=%d, want floor", got)
	}
}

// The saturation probe raises the want at most one level
// past the standing level, even when the BDP want already
// reaches that level.
func TestTunerProbeAtMostOneLevel(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 128 << 10,
		warm: true, minRTT: 700 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now
	// 220KB/s: the BDP want quantizes near the
	// standing level and the BDP nears the usable
	// window, so the probe raises the want at most
	// one doubling past the standing level.
	tunerWindow(&tn, &now, 220_000, 700*time.Millisecond)
	if tn.level != 256<<10 {
		t.Fatalf("probe level=%d, want one level up",
			tn.level)
	}
}

// A transient rate spike bypasses probe suppression for
// its window without cancelling the cooldown.
func TestTunerSuppressionSurvivesTransient(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 64 << 10,
		warm: true, minRTT: 185 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now
	tn.probeSuppressUntil = now.Add(30 * time.Second)
	tn.probeSuppressRate = 100_000
	tunerWindow(&tn, &now, 500_000, 185*time.Millisecond)
	if tn.probeSuppressRate != 100_000 ||
		tn.probeSuppressUntil.IsZero() {
		t.Fatal("transient spike cleared suppression")
	}
}

// A long idle gap decays the level, and batch sizing
// decays with it before the next write lands.
func TestTunerIdleDecayLevelAndBatch(t *testing.T) {
	tn := trunkBufTuner{write: true, level: trunkBufMax,
		warm: true}
	now := time.Now()
	tn.start = now
	tn.last = now
	tn.observeAt(nil, 100, now.Add(95*time.Second),
		trunkInfoSample{minRTT: 185 * time.Millisecond})
	// Three idle halvings from the 4MiB ceiling.
	if tn.level != 512<<10 {
		t.Fatalf("idle-decayed level=%d, want 512KiB",
			tn.level)
	}
	tr := &muxTrunk{writeLastAt: time.Now().
		Add(-95 * time.Second)}
	tr.writeBufLevel.Store(trunkBufMax)
	if got := tr.batchCap(); got != 64<<10 {
		t.Fatalf("idle-decayed batch=%d, want 64KiB", got)
	}
}

// A failed resize is retried after a backoff, not on
// every window, and the backoff doubles.
func TestTunerApplyFailureBackoff(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tn := trunkBufTuner{write: true, level: 64 << 10,
		warm: true, minRTT: 185 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now
	window := func() {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = 250_000
		tn.last = now
		tn.observeAt(a, 0, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 185 * time.Millisecond})
	}
	window()
	if tn.applyFails != 1 || tn.synced {
		t.Fatalf("first failure: fails=%d synced=%v",
			tn.applyFails, tn.synced)
	}
	window()
	window()
	if tn.applyFails != 1 {
		t.Fatalf("retry inside backoff: fails=%d",
			tn.applyFails)
	}
	now = now.Add(2 * time.Second)
	tn.last = now
	window()
	if tn.applyFails != 2 ||
		tn.applyBackoff != 2*time.Second {
		t.Fatalf("retry after backoff: fails=%d "+
			"backoff=%v", tn.applyFails, tn.applyBackoff)
	}
	if tn.level != 64<<10 {
		t.Fatalf("failed resize moved level to %d",
			tn.level)
	}
}

// Baseline expiry takes the current unloaded sample, not
// a stale minimum, and a warmup window never expires it.
func TestTunerMinRTTExpiryCurrentSample(t *testing.T) {
	now := time.Now()
	window := func(tn *trunkBufTuner, at time.Time) {
		tn.start = at.Add(-250 * time.Millisecond)
		tn.bytes = 5_000
		tn.last = at
		tn.observeAt(nil, 0, at, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 700 * time.Millisecond})
	}
	tn := trunkBufTuner{write: true, level: 128 << 10,
		warm: true, minRTT: 185 * time.Millisecond,
		recentMin: 240 * time.Millisecond}
	tn.minRTTAt = now.Add(-31 * time.Second)
	for i := 0; i < 4 &&
		tn.minRTT != 700*time.Millisecond; i++ {
		window(&tn, now.Add(time.Duration(i)*
			250*time.Millisecond))
	}
	if tn.minRTT != 700*time.Millisecond {
		t.Fatalf("expired baseline %v, want current "+
			"sample 700ms", tn.minRTT)
	}
	warm := trunkBufTuner{write: true, level: 128 << 10,
		minRTT: 185 * time.Millisecond}
	warm.minRTTAt = now.Add(-31 * time.Second)
	window(&warm, now)
	if warm.minRTT != 185*time.Millisecond {
		t.Fatalf("warmup expired baseline to %v",
			warm.minRTT)
	}
}
