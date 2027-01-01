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
	tn := trunkBufTuner{write: true, level: trunkBufMin,
		warm: true, minRTT: 185 * time.Millisecond,
		lifeMinRTT: 185 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now.Add(-31 * time.Second)
	var acked uint64
	window := func(rate float64, recent time.Duration) {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = int64(rate * 0.25)
		tn.last = now
		acked += uint64(rate * 0.25)
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: recent,
			acked:     acked, ackedOK: true})
	}
	for i := 0; i < 4 &&
		tn.minRTT != 700*time.Millisecond; i++ {
		window(50_000, 700*time.Millisecond)
	}
	if tn.minRTT != 700*time.Millisecond {
		t.Fatalf("baseline %v, want expired to 700ms",
			tn.minRTT)
	}
	for i := 0; i < 16; i++ {
		rate := float64(trunkWindowClamp(tn.level)) / 0.7
		window(rate, 700*time.Millisecond)
		if tn.minRTT != 700*time.Millisecond {
			t.Fatalf("window %d baseline reseeded to %v",
				i, tn.minRTT)
		}
	}
	if tn.level <= trunkBufMin {
		t.Fatalf("level %d never grew against 700ms baseline",
			tn.level)
	}
	if tn.expiries < 1 || tn.reseedBlocked < 10 {
		t.Fatalf("counters expiries=%d reseedBlocked=%d",
			tn.expiries, tn.reseedBlocked)
	}
	// A recent sample confirming the short route still
	// pulls the baseline down.
	window(50_000, 185*time.Millisecond)
	if tn.minRTT != 185*time.Millisecond {
		t.Fatalf("confirmed short route baseline %v",
			tn.minRTT)
	}
}

// Expiry is judged against the usable window: a BDP
// between the request level and five quarters of it is
// what the standing window admits without queue, so a
// lengthened route is learned under that load. The
// sample product sits inside the ambiguous band, so
// the route probe's flat verdict learns it within a
// few seconds instead of one expiry window.
func TestTunerExpiryLoadedAgainstUsable(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 128 << 10,
		warm: true, minRTT: 700 * time.Millisecond,
		lifeMinRTT: 185 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now.Add(-31 * time.Second)
	var acked uint64
	for i := 0; i < 40 &&
		tn.minRTT != 850*time.Millisecond; i++ {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		// 207KB/s at 700ms is a 145KiB BDP: past
		// the 128KiB level, inside its 160KiB
		// usable window. At the lengthened
		// 850ms sample the standing window caps
		// the admitted rate at its usable window
		// over that sample.
		rate := 207_000.0
		if capRate := float64(
			trunkWindowClamp(tn.level)) / 0.85; capRate < rate {
			rate = capRate
		}
		tn.bytes = int64(rate * 0.25)
		tn.last = now
		acked += uint64(rate * 0.25)
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 850 * time.Millisecond,
			acked:     acked, ackedOK: true})
	}
	if tn.minRTT != 850*time.Millisecond {
		t.Fatalf("baseline %v, want expired to 850ms",
			tn.minRTT)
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
		tn := trunkBufTuner{write: false, level: trunkBufMin}
		now := time.Now()
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT: tc.rtt, recentRTT: tc.rtt})
		var received uint64
		for i := 0; i < 100; i++ {
			rate := tc.k *
				float64(trunkWindowClamp(tn.level)) /
				tc.rtt.Seconds()
			now = now.Add(200 * time.Millisecond)
			received += uint64(rate * 0.2)
			tn.observeAt(nil, int(rate*0.2), now,
				trunkInfoSample{
					minRTT: tc.rtt, recentRTT: tc.rtt,
					received: received, receivedOK: true})
		}
		if tn.level < 64<<10 {
			t.Fatalf("k=%.2f rtt=%v level=%d, want grown "+
				"past the floor", tc.k, tc.rtt, tn.level)
		}
		if tn.clampLevel != trunkWindowClamp(tn.level) {
			t.Fatalf("k=%.2f rtt=%v clamp=%d level=%d",
				tc.k, tc.rtt, tn.clampLevel, tn.level)
		}
	}

	tn := trunkBufTuner{write: false, level: trunkBufMin}
	now := time.Now()
	rtt := 700 * time.Millisecond
	tn.observeAt(nil, 0, now, trunkInfoSample{
		minRTT: rtt, recentRTT: rtt})
	demand := 0.85 *
		float64(trunkWindowClamp(trunkBufMin)) / rtt.Seconds()
	var received uint64
	changes, prev := 0, tn.level
	for i := 0; i < 160; i++ {
		now = now.Add(200 * time.Millisecond)
		received += uint64(demand * 0.2)
		tn.observeAt(nil, int(demand*0.2), now,
			trunkInfoSample{
				minRTT: rtt, recentRTT: rtt,
				received: received, receivedOK: true})
		if tn.level != prev {
			changes++
			prev = tn.level
		}
	}
	if tn.level != trunkBufMin || changes > 2 ||
		tn.grows > 1 || tn.shrinks > 1 {
		t.Fatalf("demand-limited level=%d changes=%d "+
			"grows=%d shrinks=%d, want one probe excursion",
			tn.level, changes, tn.grows, tn.shrinks)
	}
}

// Coupled read and write levels settle at the demand
// at either usable ratio: both size by that ratio, so
// the rate a level admits sizes a want at or above
// that level in either direction.
func TestTunerCoupledReadWriteSettles(t *testing.T) {
	for _, a := range []float64{1, 1.25} {
		factor := 1
		if a > 1 {
			factor = 2
		}
		for _, tc := range []struct {
			rtt    time.Duration
			demand float64
		}{
			{185 * time.Millisecond, 1_400_000},
			{700 * time.Millisecond, 600_000},
			{time.Second, 400_000},
		} {
			read := trunkBufTuner{write: false,
				level: trunkBufMin, factor: factor}
			write := trunkBufTuner{write: true,
				level: trunkBufMin, factor: factor}
			now := time.Now()
			for _, tn := range []*trunkBufTuner{&read, &write} {
				tn.observeAt(nil, 0, now, trunkInfoSample{
					minRTT: tc.rtt, recentRTT: tc.rtt})
			}
			var wire uint64
			rate := 0.0
			readLevels := make([]int, 0, 340)
			writeLevels := make([]int, 0, 340)
			for i := 0; i < 340; i++ {
				level := read.level
				if write.level < level {
					level = write.level
				}
				rate = a * float64(level) / tc.rtt.Seconds()
				if rate > tc.demand {
					rate = tc.demand
				}
				now = now.Add(200 * time.Millisecond)
				wire += uint64(rate * 0.2)
				read.observeAt(nil, int(rate*0.2), now,
					trunkInfoSample{
						minRTT: tc.rtt, recentRTT: tc.rtt,
						received: wire, receivedOK: true})
				write.observeAt(nil, int(rate*0.2), now,
					trunkInfoSample{
						minRTT: tc.rtt, recentRTT: tc.rtt,
						acked: wire, ackedOK: true})
				readLevels = append(readLevels, read.level)
				writeLevels = append(writeLevels, write.level)
			}
			if rate < tc.demand*0.98 {
				t.Fatalf("a=%.2f rtt %v served %.0f of %.0f",
					a, tc.rtt, rate, tc.demand)
			}
			for _, levels := range [][]int{
				readLevels, writeLevels} {
				for _, level := range levels[len(levels)-25:] {
					if level != levels[len(levels)-1] {
						t.Fatalf("a=%.2f rtt %v level still "+
							"moving %v", a, tc.rtt,
							levels[len(levels)-25:])
					}
				}
			}
			if read.shrinks > 2 || write.shrinks > 2 {
				t.Fatalf("a=%.2f rtt %v shrinks read=%d write=%d",
					a, tc.rtt, read.shrinks, write.shrinks)
			}
		}
	}
}

// A dipping or missing wire counter cannot prove
// growth past warmup, however fast bytes are handed
// to the kernel, and does not count as a low window.
func TestTunerWireDipMissingNoGrowth(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 64 << 10,
		warm: true, lowWindows: 2,
		minRTT:   185 * time.Millisecond,
		wireSeen: true, wireBase: 100_000}
	now := time.Now()
	tn.minRTTAt, tn.wireAt = now, now
	window := func(sample trunkInfoSample) {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = 250_000 // 1MB/s of kernel fill
		tn.last = now
		tn.observeAt(nil, 0, now, sample)
	}
	window(trunkInfoSample{
		minRTT:    185 * time.Millisecond,
		recentRTT: 185 * time.Millisecond,
		acked:     50_000, ackedOK: true}) // dip
	if tn.level != 64<<10 || tn.wireDips != 1 ||
		tn.lowWindows != 2 || tn.wireBase != 100_000 {
		t.Fatalf("dip level=%d dips=%d low=%d base=%d",
			tn.level, tn.wireDips, tn.lowWindows,
			tn.wireBase)
	}
	window(trunkInfoSample{
		minRTT:    185 * time.Millisecond,
		recentRTT: 185 * time.Millisecond}) // missing
	if tn.level != 64<<10 || tn.wireMissing != 1 ||
		tn.lowWindows != 2 {
		t.Fatalf("missing level=%d missing=%d low=%d",
			tn.level, tn.wireMissing, tn.lowWindows)
	}
}

// Trickle traffic spaced past the idle restart decays
// the level from the last proving window and does not
// restart the baseline confirmation clock.
func TestTunerTrickleDecayAndBaselineClock(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 256 << 10,
		warm: true, minRTT: 185 * time.Millisecond,
		lifeMinRTT: 185 * time.Millisecond}
	now := time.Now()
	tn.start, tn.last = now, now
	tn.provenAt, tn.provenLevel = now, tn.level
	tn.minRTTAt = now.Add(-40 * time.Second)
	confirmedAt := tn.minRTTAt
	for i := 0; i < 20; i++ {
		now = now.Add(2100 * time.Millisecond)
		tn.observeAt(nil, 100, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 700 * time.Millisecond})
	}
	if tn.level >= 256<<10 {
		t.Fatalf("trickle held level at %d", tn.level)
	}
	if !tn.minRTTAt.Equal(confirmedAt) {
		t.Fatalf("trickle reset baseline clock to %v",
			tn.minRTTAt)
	}
	for i := 0; i < 5 &&
		tn.minRTT != 700*time.Millisecond; i++ {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = 12_500
		tn.last = now
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 700 * time.Millisecond})
	}
	if tn.minRTT != 700*time.Millisecond {
		t.Fatalf("baseline %v after trickle, want 700ms",
			tn.minRTT)
	}
}

// A failed apply marks the standing level unsynced,
// and a later window close past the backoff re-applies
// it even when the want equals the level.
func TestTunerPartialApplyFailureResyncs(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tn := trunkBufTuner{write: true, level: 64 << 10,
		warm: true, synced: true,
		minRTT: 185 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now
	if got := tn.applyAt(a, 256<<10, now); got != 64<<10 {
		t.Fatalf("failed apply returned %d", got)
	}
	if tn.synced || tn.applyFails != 1 ||
		tn.applyBackoff != time.Second {
		t.Fatalf("synced=%v fails=%d backoff=%v",
			tn.synced, tn.applyFails, tn.applyBackoff)
	}
	now = now.Add(2 * time.Second)
	tn.start = now.Add(-250 * time.Millisecond)
	tn.bytes = 85_000 // want quantizes to the level
	tn.last = now
	tn.observeAt(a, 0, now, trunkInfoSample{
		minRTT:    185 * time.Millisecond,
		recentRTT: 185 * time.Millisecond})
	if tn.applyFails != 2 ||
		tn.applyBackoff != 2*time.Second || tn.synced {
		t.Fatalf("reapply fails=%d backoff=%v synced=%v",
			tn.applyFails, tn.applyBackoff, tn.synced)
	}
}

// Young-anchor windows hold the low count at any RTT,
// not only past 800ms: their bound understates a
// steady rate by construction.
func TestTunerYoungAnchorLowsHold(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 128 << 10,
		warm: true, lowWindows: 2,
		minRTT: 700 * time.Millisecond, wireSeen: true}
	now := time.Now()
	tn.start, tn.last = now, now
	tn.minRTTAt, tn.wireAt = now, now
	var acked uint64
	for i := 0; i < 3; i++ {
		now = now.Add(200 * time.Millisecond)
		acked += 1_000
		tn.observeAt(nil, 1_000, now, trunkInfoSample{
			minRTT:    700 * time.Millisecond,
			recentRTT: 700 * time.Millisecond,
			acked:     acked, ackedOK: true})
		if tn.lowWindows != 2 {
			t.Fatalf("young window %d low=%d, want held",
				i, tn.lowWindows)
		}
	}
	now = now.Add(200 * time.Millisecond)
	acked += 1_000
	tn.observeAt(nil, 1_000, now, trunkInfoSample{
		minRTT:    700 * time.Millisecond,
		recentRTT: 700 * time.Millisecond,
		acked:     acked, ackedOK: true})
	if tn.lowWindows != 3 {
		t.Fatalf("mature window low=%d, want counted",
			tn.lowWindows)
	}
}

// Finer levels settle a BDP want without doubling the
// usable window.
func TestTunerFinerLevels(t *testing.T) {
	if got := trunkBufWantRTT(373_333,
		185*time.Millisecond); got != 64<<10 {
		t.Fatalf("want=%d, want 64KiB", got)
	}
	if got := trunkBufLevelDown(70 << 10); got != 64<<10 {
		t.Fatalf("levelDown=%d, want 64KiB", got)
	}
}
