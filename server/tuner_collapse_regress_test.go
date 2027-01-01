package main

import (
	"net"
	"testing"
	"time"
)

// A baseline that expired upward on a lengthened route
// is not reseeded by the lifetime minimum on the next
// window: the minimum keeps reporting the old route,
// and accepting it pinned BDP sizing to that route at
// the floor. The level grows against the new baseline.
func TestTunerExpiryNotUndoneByLifetimeMin(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = trunkBufMin
	dir.warmup = false
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT = 185 * time.Millisecond
	dir.lifeMinRTT = 185 * time.Millisecond
	dir.minRTTAt = now.Add(-31 * time.Second)
	var acked uint64
	window := func(rate float64, recent time.Duration) {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = int64(rate * 0.25)
		dir.last = now
		acked += uint64(rate * 0.25)
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: recent,
				acked:     acked, ackedOK: true})
	}
	for i := 0; i < 4 &&
		dir.minRTT != 700*time.Millisecond; i++ {
		window(50_000, 700*time.Millisecond)
	}
	if dir.minRTT != 700*time.Millisecond {
		t.Fatalf("baseline %v, want expired to 700ms",
			dir.minRTT)
	}
	for i := 0; i < 16; i++ {
		rate := float64(trunkWindowClamp(dir.level)) / 0.7
		window(rate, 700*time.Millisecond)
		if dir.minRTT != 700*time.Millisecond {
			t.Fatalf("window %d baseline reseeded to %v",
				i, dir.minRTT)
		}
	}
	if dir.level <= trunkBufMin {
		t.Fatalf("level %d never grew against 700ms baseline",
			dir.level)
	}
	if dir.expiries < 1 || dir.reseedBlocked < 10 {
		t.Fatalf("counters expiries=%d reseedBlocked=%d",
			dir.expiries, dir.reseedBlocked)
	}
	// A recent sample confirming the short route, or a
	// minimum below every previous one, still pulls
	// the baseline down.
	window(50_000, 185*time.Millisecond)
	if dir.minRTT != 185*time.Millisecond {
		t.Fatalf("confirmed short route baseline %v",
			dir.minRTT)
	}
}

// Expiry is judged against the usable window: a BDP
// between the request level and five quarters of it is
// what the standing window admits without queue, so a
// lengthened route is learned under that load.
func TestTunerExpiryLoadedAgainstUsable(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 128 << 10
	dir.warmup = false
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT = 700 * time.Millisecond
	dir.lifeMinRTT = 185 * time.Millisecond
	dir.minRTTAt = now.Add(-31 * time.Second)
	var acked uint64
	for i := 0; i < 40 &&
		dir.minRTT != 850*time.Millisecond; i++ {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		// Demand of 207KB/s at 700ms is a 145KiB
		// BDP: past the 128KiB level, inside its
		// 160KiB usable window. The admitted rate
		// is what that window carries at the 850ms
		// sample, so rate and sample stay physically
		// consistent.
		rate := 207_000.0
		if capRate := trunkUsableRatio *
			float64(dir.level) / 0.85; capRate < rate {
			rate = capRate
		}
		dir.bytes = int64(rate / 4)
		dir.last = now
		acked += uint64(dir.bytes)
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 850 * time.Millisecond,
				acked:     acked, ackedOK: true})
	}
	if dir.minRTT != 850*time.Millisecond {
		t.Fatalf("baseline %v, want expired to 850ms",
			dir.minRTT)
	}
}

// A rate depressed under the window cap leaves the
// floor: its BDP never reaches the strong saturation
// mark, so consecutive mature windows within a quarter
// of the usable window earn the probe. A constant
// demand-limited rate at the same BDP probes once,
// returns, and does not cycle.
func TestTunerDepressedRateLeavesFloor(t *testing.T) {
	for _, tc := range []struct {
		k   float64
		rtt time.Duration
	}{
		{0.85, 700 * time.Millisecond},
		{0.9, 700 * time.Millisecond},
		{0.85, time.Second},
		{0.9, time.Second},
	} {
		var tuner trunkBufTuner
		now := time.Now()
		tuner.observeAtSample(nil, 0, false, now,
			trunkInfoSample{minRTT: tc.rtt, recentRTT: tc.rtt})
		var received uint64
		for i := 0; i < 100; i++ {
			rate := tc.k *
				float64(trunkWindowClamp(tuner.read.level)) /
				tc.rtt.Seconds()
			now = now.Add(200 * time.Millisecond)
			received += uint64(rate * 0.2)
			tuner.observeAtSample(nil, int(rate*0.2),
				false, now, trunkInfoSample{
					minRTT: tc.rtt, recentRTT: tc.rtt,
					received: received, receivedOK: true})
		}
		if tuner.read.level < 64<<10 {
			t.Fatalf("k=%.2f rtt=%v level=%d, want grown "+
				"past the floor", tc.k, tc.rtt,
				tuner.read.level)
		}
		if tuner.read.clampLevel !=
			trunkWindowClamp(tuner.read.level) {
			t.Fatalf("k=%.2f rtt=%v clamp=%d level=%d",
				tc.k, tc.rtt, tuner.read.clampLevel,
				tuner.read.level)
		}
	}

	var tuner trunkBufTuner
	now := time.Now()
	rtt := 700 * time.Millisecond
	tuner.observeAtSample(nil, 0, false, now,
		trunkInfoSample{minRTT: rtt, recentRTT: rtt})
	demand := 0.85 *
		float64(trunkWindowClamp(trunkBufMin)) / rtt.Seconds()
	var received uint64
	changes, prev := 0, tuner.read.level
	for i := 0; i < 160; i++ {
		now = now.Add(200 * time.Millisecond)
		received += uint64(demand * 0.2)
		tuner.observeAtSample(nil, int(demand*0.2),
			false, now, trunkInfoSample{
				minRTT: rtt, recentRTT: rtt,
				received: received, receivedOK: true})
		if tuner.read.level != prev {
			changes++
			prev = tuner.read.level
		}
	}
	if tuner.read.level != trunkBufMin || changes > 2 ||
		tuner.read.grows > 1 || tuner.read.shrinks > 1 {
		t.Fatalf("demand-limited level=%d changes=%d "+
			"grows=%d shrinks=%d, want one probe excursion",
			tuner.read.level, changes, tuner.read.grows,
			tuner.read.shrinks)
	}
}

// Coupled read and write levels settle at the demand:
// both size by the usable-window ratio, so the rate a
// level admits sizes a want at or above that level in
// either direction.
func TestTunerCoupledReadWriteSettles(t *testing.T) {
	for _, tc := range []struct {
		rtt    time.Duration
		demand float64
	}{
		{185 * time.Millisecond, 1_400_000},
		{700 * time.Millisecond, 600_000},
		{time.Second, 400_000},
	} {
		var tuner trunkBufTuner
		now := time.Now()
		for _, write := range []bool{false, true} {
			tuner.observeAtSample(nil, 0, write, now,
				trunkInfoSample{
					minRTT: tc.rtt, recentRTT: tc.rtt})
		}
		var wire uint64
		rate := 0.0
		readLevels := make([]int, 0, 340)
		writeLevels := make([]int, 0, 340)
		for i := 0; i < 340; i++ {
			level := tuner.read.level
			if tuner.write.level < level {
				level = tuner.write.level
			}
			rate = float64(trunkWindowClamp(level)) /
				tc.rtt.Seconds()
			if rate > tc.demand {
				rate = tc.demand
			}
			now = now.Add(200 * time.Millisecond)
			wire += uint64(rate * 0.2)
			tuner.observeAtSample(nil, int(rate*0.2),
				false, now, trunkInfoSample{
					minRTT: tc.rtt, recentRTT: tc.rtt,
					received: wire, receivedOK: true})
			tuner.observeAtSample(nil, int(rate*0.2),
				true, now, trunkInfoSample{
					minRTT: tc.rtt, recentRTT: tc.rtt,
					acked: wire, ackedOK: true})
			readLevels = append(readLevels, tuner.read.level)
			writeLevels = append(writeLevels,
				tuner.write.level)
		}
		if rate < tc.demand*0.98 {
			t.Fatalf("rtt %v served %.0f of %.0f",
				tc.rtt, rate, tc.demand)
		}
		for _, levels := range [][]int{readLevels, writeLevels} {
			for _, level := range levels[len(levels)-25:] {
				if level != levels[len(levels)-1] {
					t.Fatalf("rtt %v level still moving %v",
						tc.rtt, levels[len(levels)-25:])
				}
			}
		}
		if tuner.read.shrinks > 2 || tuner.write.shrinks > 2 {
			t.Fatalf("rtt %v shrinks read=%d write=%d",
				tc.rtt, tuner.read.shrinks,
				tuner.write.shrinks)
		}
	}
}

// A dipping or missing wire counter cannot prove
// growth past warmup, however fast bytes are handed
// to the kernel, and does not count as a low window.
func TestTunerWireDipMissingNoGrowth(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 64 << 10
	dir.warmup = false
	dir.lowWindows = 2
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT = 185 * time.Millisecond
	dir.minRTTAt = now
	dir.wireSeen = true
	dir.wireBase = 100_000
	dir.wireAt = now
	window := func(sample trunkInfoSample) {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = 250_000 // 1MB/s of kernel fill
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now, sample)
	}
	window(trunkInfoSample{
		minRTT:    185 * time.Millisecond,
		recentRTT: 185 * time.Millisecond,
		acked:     50_000, ackedOK: true}) // dip
	if dir.level != 64<<10 || dir.wireDips != 1 ||
		dir.lowWindows != 2 || dir.wireBase != 100_000 {
		t.Fatalf("dip level=%d dips=%d low=%d base=%d",
			dir.level, dir.wireDips, dir.lowWindows,
			dir.wireBase)
	}
	window(trunkInfoSample{
		minRTT:    185 * time.Millisecond,
		recentRTT: 185 * time.Millisecond}) // missing
	if dir.level != 64<<10 || dir.wireMissing != 1 ||
		dir.lowWindows != 2 {
		t.Fatalf("missing level=%d missing=%d low=%d",
			dir.level, dir.wireMissing, dir.lowWindows)
	}
}

// Trickle traffic spaced past the idle restart decays
// the level from the last proving window and does not
// restart the baseline confirmation clock.
func TestTunerTrickleDecayAndBaselineClock(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 256 << 10
	now := time.Now()
	dir.start, dir.last = now, now
	dir.provenAt, dir.provenLevel = now, dir.level
	dir.minRTT = 185 * time.Millisecond
	dir.lifeMinRTT = 185 * time.Millisecond
	dir.minRTTAt = now.Add(-40 * time.Second)
	confirmedAt := dir.minRTTAt
	for i := 0; i < 20; i++ {
		now = now.Add(2100 * time.Millisecond)
		tuner.observeAtSample(nil, 100, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 700 * time.Millisecond})
	}
	if dir.level >= 256<<10 {
		t.Fatalf("trickle held level at %d", dir.level)
	}
	if !dir.minRTTAt.Equal(confirmedAt) {
		t.Fatalf("trickle reset baseline clock to %v",
			dir.minRTTAt)
	}
	// Mature windows after the trickle expire the
	// stale baseline; the warmup window does not.
	for i := 0; i < 5 &&
		dir.minRTT != 700*time.Millisecond; i++ {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = 12_500
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 700 * time.Millisecond})
	}
	if dir.minRTT != 700*time.Millisecond {
		t.Fatalf("baseline %v after trickle, want 700ms",
			dir.minRTT)
	}
}

// A failed apply marks the standing level unsynced,
// and a later window close past the backoff re-applies
// it even when the want equals the level.
func TestTunerPartialApplyFailureResyncs(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 64 << 10
	dir.synced = true
	now := time.Now()
	if got := tuner.applyLockedAt(a, dir, true,
		256<<10, now); got != 64<<10 {
		t.Fatalf("failed apply returned %d", got)
	}
	if dir.synced || dir.applyFails != 1 ||
		dir.applyBackoff != time.Second {
		t.Fatalf("synced=%v fails=%d backoff=%v",
			dir.synced, dir.applyFails, dir.applyBackoff)
	}
	dir.warmup = false
	dir.minRTT = 185 * time.Millisecond
	dir.minRTTAt = now
	now = now.Add(2 * time.Second)
	dir.start = now.Add(-250 * time.Millisecond)
	dir.bytes = 85_000 // want quantizes to the level
	dir.last = now
	tuner.observeAtSample(a, 0, true, now,
		trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 185 * time.Millisecond})
	if dir.applyFails != 2 ||
		dir.applyBackoff != 2*time.Second || dir.synced {
		t.Fatalf("reapply fails=%d backoff=%v synced=%v",
			dir.applyFails, dir.applyBackoff, dir.synced)
	}
}

// Young-anchor windows hold the low count at any RTT,
// not only past 800ms: their bound understates a
// steady rate by construction.
func TestTunerYoungAnchorLowsHold(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 128 << 10
	dir.warmup = false
	dir.lowWindows = 2
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT = 700 * time.Millisecond
	dir.minRTTAt = now
	dir.wireSeen = true
	dir.wireAt = now
	var acked uint64
	for i := 0; i < 3; i++ {
		now = now.Add(200 * time.Millisecond)
		acked += 1_000
		tuner.observeAtSample(nil, 1_000, true, now,
			trunkInfoSample{
				minRTT:    700 * time.Millisecond,
				recentRTT: 700 * time.Millisecond,
				acked:     acked, ackedOK: true})
		if dir.lowWindows != 2 {
			t.Fatalf("young window %d low=%d, want held",
				i, dir.lowWindows)
		}
	}
	now = now.Add(200 * time.Millisecond)
	acked += 1_000
	tuner.observeAtSample(nil, 1_000, true, now,
		trunkInfoSample{
			minRTT:    700 * time.Millisecond,
			recentRTT: 700 * time.Millisecond,
			acked:     acked, ackedOK: true})
	if dir.lowWindows != 3 {
		t.Fatalf("mature window low=%d, want counted",
			dir.lowWindows)
	}
}

// Finer levels settle a BDP want without doubling the
// usable window.
func TestTunerFinerLevels(t *testing.T) {
	if got := trunkBufWantRTT(373_333,
		185*time.Millisecond); got != 80<<10 {
		t.Fatalf("want=%d, want 80KiB", got)
	}
	if got := trunkBufLevelDown(70 << 10); got != 64<<10 {
		t.Fatalf("levelDown=%d, want 64KiB", got)
	}
}
