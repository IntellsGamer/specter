package main

import (
	"encoding/binary"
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
	s.tuner.observeAtSample(nil, 0, false, s.now,
		trunkInfoSample{minRTT: lifeMin, recentRTT: lifeMin})
	return s
}

// step advances one 200ms window and returns the
// admitted rate.
func (s *tunerRouteSim) step(demand, depress float64,
	rtt time.Duration) float64 {
	rate := depress *
		float64(trunkWindowClamp(s.tuner.read.level)) /
		rtt.Seconds()
	if rate > demand {
		rate = demand
	}
	s.now = s.now.Add(200 * time.Millisecond)
	s.received += uint64(rate * 0.2)
	s.tuner.observeAtSample(nil, int(rate*0.2), false,
		s.now, trunkInfoSample{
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
// baseline's confirmation clock runs out: the excess
// recent sample expires the baseline within a few
// windows and low windows do not count against it.
func TestTunerRouteLengtheningRecovers(t *testing.T) {
	for _, demand := range []float64{300_000, 50_000} {
		s := newTunerRouteSim(185 * time.Millisecond)
		s.run(15, demand, 1, 185*time.Millisecond)
		preLevel := s.tuner.read.level
		minLevel := preLevel
		recovered := -1.0
		for i := 0; i < 50; i++ {
			rate := s.step(demand, 1,
				700*time.Millisecond)
			if s.tuner.read.level < minLevel {
				minLevel = s.tuner.read.level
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
				demand, recovered, s.tuner.read.level,
				s.tuner.read.minRTT)
		}
		if s.tuner.read.minRTT != 700*time.Millisecond {
			t.Fatalf("demand %.0f: baseline %v, "+
				"want 700ms", demand,
				s.tuner.read.minRTT)
		}
	}
}

// The growth ramp is preserved: a saturated path
// reaches a large level in about a second at 185ms
// and a few seconds at 1000ms.
func TestTunerRampPreserved(t *testing.T) {
	for _, tc := range []struct {
		rtt   time.Duration
		limit float64
	}{
		{185 * time.Millisecond, 2},
		{time.Second, 7},
	} {
		s := newTunerRouteSim(tc.rtt)
		reached := -1.0
		for i := 0; i < 100; i++ {
			s.step(100_000_000, 1, tc.rtt)
			if s.tuner.read.level >= 512<<10 {
				reached = float64(i+1) * 0.2
				break
			}
		}
		if reached < 0 || reached > tc.limit {
			t.Fatalf("rtt %v: 512KiB reached after "+
				"%.1fs at level %d", tc.rtt, reached,
				s.tuner.read.level)
		}
	}
}

// A route that shortens above the lifetime minimum is
// learned downward: sustained recent samples far below
// the standing baseline expire it to the recent sample
// instead of confirming it forever, and the level
// returns to the floor a slow path proves.
func TestTunerRouteShorteningExpiresDown(t *testing.T) {
	s := newTunerRouteSim(100 * time.Millisecond)
	// Settle on the long route first: the baseline
	// expires up to it from the lifetime minimum.
	s.run(20, 50_000, 1, 700*time.Millisecond)
	if s.tuner.read.minRTT != 700*time.Millisecond {
		t.Fatalf("long-route baseline %v, want 700ms",
			s.tuner.read.minRTT)
	}
	s.run(10, 50_000, 1, 185*time.Millisecond)
	if s.tuner.read.minRTT > 210*time.Millisecond {
		t.Fatalf("shortened-route baseline %v, "+
			"want about 185ms", s.tuner.read.minRTT)
	}
	if s.tuner.read.level != trunkBufMin {
		t.Fatalf("level %d at 50KB/s on 185ms, "+
			"want floor", s.tuner.read.level)
	}
}

// A rate depressed to about two thirds of the window
// cap leaves the floor on the deep saturation tier.
// A genuinely slow path excursions at most once in
// ten minutes: the ultra-long tier cannot tell it
// from a cap depressed under half the window, and
// escaping that depression is worth the one bounded
// excursion, which returns to the floor.
func TestTunerDepressedRateDeepTier(t *testing.T) {
	for _, rtt := range []time.Duration{
		185 * time.Millisecond, 700 * time.Millisecond} {
		s := newTunerRouteSim(rtt)
		rate := s.run(30, 10_000_000, 0.65, rtt)
		if s.tuner.read.level <= trunkBufMin {
			t.Fatalf("rtt %v: depressed rate pinned "+
				"at floor, rate %.0f probes %d",
				rtt, rate, s.tuner.read.probes)
		}
	}
	s := newTunerRouteSim(185 * time.Millisecond)
	s.run(600, 50_000, 1, 185*time.Millisecond)
	if s.tuner.read.level != trunkBufMin ||
		s.tuner.read.probes > 1 {
		t.Fatalf("slow path level %d probes %d, "+
			"want floor with at most one excursion",
			s.tuner.read.level, s.tuner.read.probes)
	}
}

// Demand oscillating across the suppression rate
// bypass does not re-probe on every swing: suppression
// is keyed to the probed level, and a constant-demand
// probe excursion returns within about two seconds.
func TestTunerProbeSuppressionOscillation(t *testing.T) {
	s := newTunerRouteSim(700 * time.Millisecond)
	s.run(20, 50_000, 1, 700*time.Millisecond)
	probesBefore := s.tuner.read.probes
	for cycle := 0; cycle < 30; cycle++ {
		s.run(10, 70_000, 1, 700*time.Millisecond)
		s.run(10, 50_000, 1, 700*time.Millisecond)
	}
	if got := s.tuner.read.probes - probesBefore; got > 2 {
		t.Fatalf("oscillating demand probed %d times "+
			"in 600s, want at most 2", got)
	}

	s = newTunerRouteSim(700 * time.Millisecond)
	settled := 32 << 10
	excursion, longest := 0.0, 0.0
	for i := 0; i < 300; i++ {
		s.step(50_000, 1, 700*time.Millisecond)
		if s.tuner.read.level > settled {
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

// A probe raised but refused by the wire bound or a
// resize backoff is not counted; suppression stands
// across an idle gap so bursts cannot ratchet the
// level by re-probing after every pause.
func TestTunerProbeCountedOnLanding(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = trunkBufMin
	dir.warmup = false
	dir.synced = true
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT, dir.minRTTAt = 700*time.Millisecond, now
	dir.applyRetryAt = now.Add(time.Minute)
	now = now.Add(250 * time.Millisecond)
	dir.start = now.Add(-250 * time.Millisecond)
	dir.bytes = 12_500
	dir.last = now
	tuner.observeAtSample(nil, 0, true, now,
		trunkInfoSample{
			minRTT:    700 * time.Millisecond,
			recentRTT: 700 * time.Millisecond})
	if dir.probes != 0 || dir.level != trunkBufMin {
		t.Fatalf("refused probe counted: probes %d "+
			"level %d", dir.probes, dir.level)
	}

	dir.applyRetryAt = time.Time{}
	dir.probeSuppressUntil = now.Add(5 * time.Minute)
	dir.probeSuppressRate = 50_000
	dir.probeSuppressLevel = dir.level
	now = now.Add(3 * time.Second)
	tuner.observeAtSample(nil, 100, true, now,
		trunkInfoSample{
			minRTT:    700 * time.Millisecond,
			recentRTT: 700 * time.Millisecond})
	if dir.probeSuppressUntil.IsZero() {
		t.Fatal("suppression cleared across an idle gap")
	}
}

// Grant sizing uses the freshest direction's baseline,
// not the smaller of a current and a stale one.
func TestTunerMinRTTForFreshestDirection(t *testing.T) {
	var tuner trunkBufTuner
	now := time.Now()
	tuner.read.minRTT = 185 * time.Millisecond
	tuner.read.last = now.Add(-time.Minute)
	tuner.write.minRTT = 700 * time.Millisecond
	tuner.write.last = now
	if got := tuner.minRTTFor(); got != 700*time.Millisecond {
		t.Fatalf("minRTTFor %v, want freshest 700ms", got)
	}
	tuner.read.last = now.Add(time.Second)
	if got := tuner.minRTTFor(); got != 185*time.Millisecond {
		t.Fatalf("minRTTFor %v, want freshest 185ms", got)
	}
}

// Interactive debt is not forgiven when the queue
// drains, and a stream deep in debt leaves the
// interactive lane until DRR repays it, so bulk keeps
// more than its guaranteed frame under a flood.
func TestSchedulerInteractiveDebtNotForgiven(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues:        map[uint32]*outQueue{},
		wake:          make(chan struct{}, 1),
		deficits:      map[uint32]int{},
		synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	bulk := newOutQueue()
	for i := 0; i < 40; i++ {
		bulk.enqueue(outItem{
			frame: muxEncode(99, muxDATA, 0,
				make([]byte, 4000)),
			data: 4000}, trunk.dead, trunk.dead)
	}
	w.register(99, bulk)
	defer bulk.drain()
	small := newOutQueue()
	w.register(1, small)
	defer small.drain()
	bulkBytes := 0
	for gather := 0; gather < 20; gather++ {
		// Refill the small queue to just under the
		// bulk threshold each gather, as a flood
		// of interactive frames does.
		for small.bytes < 3000 {
			small.enqueue(outItem{
				frame: muxEncode(1, muxDATA, 0,
					make([]byte, 1000)),
				data: 1000}, trunk.dead, trunk.dead)
		}
		for _, f := range w.gather() {
			if binary.BigEndian.Uint32(
				f.frame[0:4]) == 99 {
				bulkBytes += frameWireLen(f.frame)
			}
		}
		if w.deficits[1] > 0 {
			t.Fatalf("gather %d: interactive debt "+
				"forgiven to %d", gather, w.deficits[1])
		}
	}
	if bulkBytes < 8*4000 {
		t.Fatalf("bulk served %d bytes in 20 gathers "+
			"under interactive flood", bulkBytes)
	}
}

// Idle resume: a decay target shaped before the gap
// withholds at most half until assessed, and sustained
// bulk rate clears it instead of halving grants toward
// the stale target.
func TestGrantIdleResumeStaleDecay(t *testing.T) {
	trunk, w := regateWriter(t, 40_000)
	q := newOutQueue()
	w.register(7, q)
	t.Cleanup(q.drain)
	s := &muxStream{
		id: 7, trunk: trunk, outQ: q,
		inQ:           newInboundQueue(8 << 20),
		dead:          make(chan struct{}),
		targetWin:     8 << 20,
		decayTarget:   4 << 20,
		grantPending:  1 << 20,
		receivedSince: 1 << 10,
		lastAutotune:  time.Now().Add(-time.Minute),
	}
	s.maybeGrant(true)
	if !s.decayStale {
		t.Fatal("idle resume did not mark decay stale")
	}
	w.mu.Lock()
	win := w.winPending[7]
	w.mu.Unlock()
	if win < (1<<20)/2 {
		t.Fatalf("first resumed grant WIN=%d, want "+
			"at least half of consumption", win)
	}
	s.lastAutotune = time.Now().Add(-time.Second)
	s.receivedSince = 4 << 20
	s.grantPending = 4 << 20
	s.maybeGrant(true)
	if s.decayTarget != 0 {
		t.Fatalf("stale decay target %d survived "+
			"sustained bulk", s.decayTarget)
	}
	w.mu.Lock()
	win = w.winPending[7]
	w.mu.Unlock()
	if int64(win) < (4<<20)*9/10 {
		t.Fatalf("WIN=%d after first assessment, want "+
			"at least 90%% of consumption", win)
	}
}

// A stream bursting under a second and idling past
// the gap never reached an assessment; its window
// above the fair share decays on resume instead of
// holding incumbency over new streams.
func TestGrantIdleBurstFairDecay(t *testing.T) {
	trunk, w := regateWriter(t, 40_000)
	trunk.reservationCount.Store(64)
	fair := trunk.fairWindowCap(0)
	q := newOutQueue()
	w.register(7, q)
	t.Cleanup(q.drain)
	s := &muxStream{
		id: 7, trunk: trunk, outQ: q,
		inQ:          newInboundQueue(8 << 20),
		dead:         make(chan struct{}),
		targetWin:    8 << 20,
		grantPending: 1 << 20,
		lastAutotune: time.Now().Add(-time.Minute),
	}
	s.maybeGrant(true)
	if s.decayTarget != fair || !s.decayStale {
		t.Fatalf("decay target %d stale %v, want fair "+
			"%d stale", s.decayTarget, s.decayStale, fair)
	}
	if s.targetWin != (8<<20)-(1<<19) {
		t.Fatalf("targetWin %d, want shrunk by withheld "+
			"half", s.targetWin)
	}
	for i := 0; i < 40 && s.targetWin > fair; i++ {
		s.lastAutotune = time.Now().Add(-time.Minute)
		// The burst consumed granted credit before
		// earning it back as grantPending.
		s.mu.Lock()
		s.peerCredit -= 1 << 20
		if s.peerCredit < 0 {
			s.peerCredit = 0
		}
		s.mu.Unlock()
		s.grantPending = 1 << 20
		s.maybeGrant(true)
	}
	if s.targetWin > fair {
		t.Fatalf("targetWin %d after idle/burst cycles, "+
			"want at most fair %d", s.targetWin, fair)
	}
}
