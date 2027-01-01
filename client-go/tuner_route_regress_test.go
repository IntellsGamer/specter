package main

import (
	"testing"
	"time"
)

// Closed-loop route simulation: the admitted rate is
// the smaller of demand and the clamped usable window
// over the current RTT, scaled by a depression factor
// for a rate that clocks under the window cap. The
// lifetime minimum sample never rises, as on Linux.
type tunerRouteSim struct {
	tuner    trunkBufTuner
	now      time.Time
	received uint64
	lifeMin  time.Duration
}

func newTunerRouteSim(lifeMin time.Duration) *tunerRouteSim {
	s := &tunerRouteSim{now: time.Now(), lifeMin: lifeMin}
	s.tuner.observeAt(nil, 0, s.now,
		trunkInfoSample{minRTT: lifeMin, recentRTT: lifeMin})
	return s
}

func (s *tunerRouteSim) step(demand, depress float64,
	rtt time.Duration) float64 {
	rate := depress *
		float64(trunkWindowClamp(s.tuner.level)) /
		rtt.Seconds()
	if rate > demand {
		rate = demand
	}
	s.now = s.now.Add(200 * time.Millisecond)
	s.received += uint64(rate * 0.2)
	s.tuner.observeAt(nil, int(rate*0.2), s.now,
		trunkInfoSample{
			minRTT: s.lifeMin, recentRTT: rtt,
			received: s.received, receivedOK: true})
	return rate
}

func (s *tunerRouteSim) run(seconds float64, demand,
	depress float64, rtt time.Duration) float64 {
	rate := 0.0
	for i := 0; i < int(seconds*5); i++ {
		rate = s.step(demand, depress, rtt)
	}
	return rate
}

// A route that lengthens under settled demand must not
// collapse the level toward the floor while the stale
// baseline's confirmation clock runs out.
func TestTunerRouteLengtheningRecovers(t *testing.T) {
	for _, demand := range []float64{300_000, 50_000} {
		s := newTunerRouteSim(185 * time.Millisecond)
		s.run(15, demand, 1, 185*time.Millisecond)
		preLevel := s.tuner.level
		minLevel := preLevel
		recovered := -1.0
		for i := 0; i < 50; i++ {
			rate := s.step(demand, 1,
				700*time.Millisecond)
			if s.tuner.level < minLevel {
				minLevel = s.tuner.level
			}
			if recovered < 0 && rate >= demand*0.9 {
				recovered = float64(i+1) * 0.2
			}
		}
		if minLevel*2 < preLevel {
			t.Fatalf("demand %.0f: level collapsed "+
				"%d -> %d on route lengthening",
				demand, preLevel, minLevel)
		}
		if recovered < 0 || recovered > 5 {
			t.Fatalf("demand %.0f: rate recovered "+
				"after %.1fs at level %d baseline %v",
				demand, recovered, s.tuner.level,
				s.tuner.minRTT)
		}
		if s.tuner.minRTT != 700*time.Millisecond {
			t.Fatalf("demand %.0f: baseline %v, "+
				"want 700ms", demand, s.tuner.minRTT)
		}
	}
}

// A route that shortens above the lifetime minimum is
// learned downward and the level returns to the floor
// a slow path proves.
func TestTunerRouteShorteningExpiresDown(t *testing.T) {
	s := newTunerRouteSim(100 * time.Millisecond)
	s.run(20, 50_000, 1, 700*time.Millisecond)
	if s.tuner.minRTT != 700*time.Millisecond {
		t.Fatalf("long-route baseline %v, want 700ms",
			s.tuner.minRTT)
	}
	s.run(10, 50_000, 1, 185*time.Millisecond)
	if s.tuner.minRTT > 210*time.Millisecond {
		t.Fatalf("shortened-route baseline %v, "+
			"want about 185ms", s.tuner.minRTT)
	}
	if s.tuner.level != trunkBufMin {
		t.Fatalf("level %d at 50KB/s on 185ms, "+
			"want floor", s.tuner.level)
	}
}

// A rate depressed to about two thirds of the window
// cap leaves the floor on the deep saturation tier.
// A genuinely slow path at a rate the ultra-long
// tier cannot tell from a depressed cap excursions
// at most once in ten minutes and returns to the
// floor: that single excursion is the price of
// escaping a depression under the old deep mark.
func TestTunerDepressedRateDeepTier(t *testing.T) {
	for _, rtt := range []time.Duration{
		185 * time.Millisecond, 700 * time.Millisecond} {
		s := newTunerRouteSim(rtt)
		rate := s.run(30, 10_000_000, 0.65, rtt)
		if s.tuner.level <= trunkBufMin {
			t.Fatalf("rtt %v: depressed rate pinned "+
				"at floor, rate %.0f probes %d",
				rtt, rate, s.tuner.probes)
		}
	}
	s := newTunerRouteSim(185 * time.Millisecond)
	s.run(600, 50_000, 1, 185*time.Millisecond)
	if s.tuner.level != trunkBufMin || s.tuner.probes > 1 {
		t.Fatalf("slow path level %d probes %d, "+
			"want floor with at most one probe",
			s.tuner.level, s.tuner.probes)
	}
}

// Demand oscillating across the suppression rate
// bypass does not re-probe on every swing, and a
// constant-demand probe excursion returns promptly.
func TestTunerProbeSuppressionOscillation(t *testing.T) {
	s := newTunerRouteSim(700 * time.Millisecond)
	s.run(20, 50_000, 1, 700*time.Millisecond)
	probesBefore := s.tuner.probes
	for cycle := 0; cycle < 30; cycle++ {
		s.run(10, 70_000, 1, 700*time.Millisecond)
		s.run(10, 50_000, 1, 700*time.Millisecond)
	}
	if got := s.tuner.probes - probesBefore; got > 2 {
		t.Fatalf("oscillating demand probed %d times "+
			"in 600s, want at most 2", got)
	}

	s = newTunerRouteSim(700 * time.Millisecond)
	settled := 32 << 10
	excursion, longest := 0.0, 0.0
	for i := 0; i < 300; i++ {
		s.step(50_000, 1, 700*time.Millisecond)
		if s.tuner.level > settled {
			excursion += 0.2
			if excursion > longest {
				longest = excursion
			}
		} else {
			excursion = 0
		}
	}
	if longest > 2.2 {
		t.Fatalf("constant-demand probe excursion "+
			"lasted %.1fs, want about 2s", longest)
	}
}

// The grant growth cap binds below the initial window:
// a small BDP caps growth at the minimum window
// instead of leaving the fair share as the only
// ceiling for decay to halve back from, so the target
// settles instead of oscillating.
func TestGrantCapSettlesBelowInitWin(t *testing.T) {
	for _, tc := range []struct {
		rate   int64
		start  int64
		maxTgt int64
	}{
		{50_000, 128 << 10, 128 << 10},
		{1_000_000, 512 << 10, 768 << 10},
	} {
		trunk := &muxTrunk{}
		trunk.rttMin = 185 * time.Millisecond
		trunk.rttMinAt = time.Now()
		s := &muxStream{
			trunk: trunk, recvTgt: tc.start,
			changed: make(chan struct{}),
		}
		now := time.Now()
		s.lastAssess = now
		s.growthAt = now
		var targets []int64
		for i := 0; i < 60; i++ {
			now = now.Add(time.Second)
			trunk.rttMinAt = now
			s.receivedSince = tc.rate
			s.consumed = tc.rate
			s.totalRead += tc.rate
			s.grantLocked(now)
			targets = append(targets, s.recvTgt)
		}
		for _, tgt := range targets[len(targets)-20:] {
			if tgt != targets[len(targets)-1] {
				t.Fatalf("rate %d: target still "+
					"oscillating %v", tc.rate,
					targets[len(targets)-20:])
			}
		}
		if s.recvTgt > tc.maxTgt {
			t.Fatalf("rate %d: settled target %d, "+
				"want at most %d", tc.rate,
				s.recvTgt, tc.maxTgt)
		}
	}
}

// Idle resume: a decay target shaped before the gap
// does not halve grants once sustained bulk rate is
// assessed, and a stale target clears when the
// measured rate needs half the window.
func TestGrantIdleResumeStaleDecay(t *testing.T) {
	trunk := &muxTrunk{}
	s := &muxStream{
		trunk: trunk, recvTgt: 8 << 20,
		decayTarget: 4 << 20, consumed: 1 << 20,
		receivedSince: 1 << 10,
		changed:       make(chan struct{}),
	}
	now := time.Now()
	s.lastAssess = now.Add(-time.Minute)
	s.grantLocked(now)
	if !s.decayStale {
		t.Fatal("idle resume did not mark decay stale")
	}
	now = now.Add(time.Second)
	s.receivedSince = 4 << 20
	s.consumed = 4 << 20
	grant := s.grantLocked(now)
	if grant < (4<<20)*9/10 {
		t.Fatalf("grant %d after first assessment, "+
			"want at least 90%% of consumption", grant)
	}
	if s.decayTarget != 0 {
		t.Fatalf("stale decay target %d survived "+
			"sustained bulk", s.decayTarget)
	}

	s = &muxStream{
		trunk: trunk, recvTgt: 8 << 20,
		decayTarget: 1 << 20, decayStale: true,
		receivedSince: 2 << 20, consumed: 100 << 10,
		changed: make(chan struct{}),
	}
	s.lastAssess = now.Add(-time.Second)
	s.grantLocked(now)
	if s.decayTarget != 0 {
		t.Fatalf("stale decay target %d, want cleared "+
			"by sustained rate", s.decayTarget)
	}
}

// A stream bursting under a second and idling past
// the gap never reached an assessment; its window
// above the fair share decays on resume instead of
// holding incumbency over new streams.
func TestGrantIdleBurstFairDecay(t *testing.T) {
	trunk := &muxTrunk{}
	trunk.liveStreams.Store(64)
	fair := trunk.fairRecvTgt()
	s := &muxStream{
		trunk: trunk, recvTgt: 8 << 20,
		consumed: 1 << 20, recvCounted: true,
		changed: make(chan struct{}),
	}
	trunk.promisedRecv.Store(8 << 20)
	now := time.Now()
	s.lastAssess = now.Add(-time.Minute)
	grant := s.grantLocked(now)
	if s.decayTarget != fair || !s.decayStale {
		t.Fatalf("decay target %d stale %v, want fair "+
			"%d stale", s.decayTarget, s.decayStale, fair)
	}
	if grant != (1<<20)/2 {
		t.Fatalf("grant %d, want half withheld", grant)
	}
	if s.recvTgt != (8<<20)-(1<<19) {
		t.Fatalf("recvTgt %d, want shrunk by withheld "+
			"half", s.recvTgt)
	}
	for i := 0; i < 40 && s.recvTgt > fair; i++ {
		now = now.Add(time.Minute)
		s.consumed = 1 << 20
		s.grantLocked(now)
	}
	if s.recvTgt > fair {
		t.Fatalf("recvTgt %d after idle/burst cycles, "+
			"want at most fair %d", s.recvTgt, fair)
	}
}

// The PING minimum expires when samples stop
// confirming it, and reports stale after two minutes
// without confirmation.
func TestPingMinExpires(t *testing.T) {
	trunk := &muxTrunk{}
	now := time.Now()
	trunk.noteRTTSample(185*time.Millisecond, now)
	trunk.noteRTTSample(700*time.Millisecond,
		now.Add(10*time.Second))
	if trunk.rttMin != 185*time.Millisecond {
		t.Fatalf("fresh minimum moved to %v", trunk.rttMin)
	}
	trunk.noteRTTSample(700*time.Millisecond,
		now.Add(41*time.Second))
	if trunk.rttMin != 700*time.Millisecond {
		t.Fatalf("unconfirmed minimum %v, want 700ms",
			trunk.rttMin)
	}
	trunk.rttMinAt = time.Now().Add(-3 * time.Minute)
	if got := trunk.pingMinRTT(); got != 0 {
		t.Fatalf("stale ping minimum %v, want 0", got)
	}
}

// Batch decay runs from the proving window, not the
// last write: a trickle write does not hold the batch
// at a stale level's size.
func TestBatchCapTrickleDoesNotHoldLevel(t *testing.T) {
	trunk := &muxTrunk{writeLastAt: time.Now()}
	trunk.writeBufLevel.Store(trunkBufMax)
	trunk.writeBufProvenAt.Store(
		time.Now().Add(-200 * time.Second).UnixNano())
	if got := trunk.batchCap(); got != writerBatchCapTCP {
		t.Fatalf("batch %d after trickle-held level, "+
			"want floor batch %d", got, writerBatchCapTCP)
	}
}
