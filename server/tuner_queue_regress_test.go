package main

import (
	"testing"
	"time"
)

// Queue-aware closed-loop simulation: the admitted
// rate is the smallest of demand, link capacity, and
// the usable window over the propagation delay. When
// the link is the cap and the window exceeds its
// BDP, the excess window stands in queue and the
// recent sample is the usable window over the link
// rate; otherwise the recent sample is the
// propagation delay. The lifetime minimum never
// rises, as on Linux.
type tunerQueueSim struct {
	tuner    trunkBufTuner
	now      time.Time
	received uint64
	lifeMin  time.Duration
	prop     time.Duration
	link     float64
	demand   float64
}

func newTunerQueueSim(prop time.Duration, link,
	demand float64) *tunerQueueSim {
	s := &tunerQueueSim{now: time.Now(), lifeMin: prop,
		prop: prop, link: link, demand: demand}
	s.tuner.observeAtSample(nil, 0, false, s.now,
		trunkInfoSample{minRTT: prop, recentRTT: prop})
	return s
}

func (s *tunerQueueSim) step() float64 {
	// The lifetime minimum follows a propagation
	// delay shorter than any seen before, as the
	// platform minimum does; it never rises.
	if s.prop < s.lifeMin {
		s.lifeMin = s.prop
	}
	usable := float64(trunkWindowClamp(s.tuner.read.level))
	rate := s.demand
	if s.link < rate {
		rate = s.link
	}
	if capRate := usable / s.prop.Seconds(); capRate < rate {
		rate = capRate
	}
	recent := s.prop
	if rate == s.link && s.demand > s.link &&
		usable > s.link*s.prop.Seconds() {
		recent = time.Duration(usable / s.link *
			float64(time.Second))
	}
	s.now = s.now.Add(200 * time.Millisecond)
	s.received += uint64(rate * 0.2)
	s.tuner.observeAtSample(nil, int(rate*0.2), false,
		s.now, trunkInfoSample{
			minRTT: s.lifeMin, recentRTT: recent,
			received: s.received, receivedOK: true})
	return rate
}

func (s *tunerQueueSim) run(seconds float64) float64 {
	rate := 0.0
	for i := 0; i < int(seconds*5); i++ {
		rate = s.step()
	}
	return rate
}

// A slow link whose floor window stands in queue
// must not ratchet the baseline to the queued RTT:
// the excess sample is window-full, so expiry waits
// for the route probe, whose step moves the sample
// with the window and returns a queue verdict.
func TestTunerQueueAwareSlowLinkNoRatchet(t *testing.T) {
	for _, tc := range []struct {
		link     float64
		maxLevel int
		maxProbe int
	}{
		{25_000, 20 << 10, 3},
		{50_000, 24 << 10, 3},
		{125_000, 24 << 10, 6},
	} {
		s := newTunerQueueSim(185*time.Millisecond,
			tc.link, 10_000_000)
		s.run(600)
		dir := &s.tuner.read
		if dir.minRTT != 185*time.Millisecond {
			t.Fatalf("link %.0f: baseline %v, want "+
				"185ms", tc.link, dir.minRTT)
		}
		if dir.level > tc.maxLevel {
			t.Fatalf("link %.0f: level %d, want at "+
				"most %d", tc.link, dir.level,
				tc.maxLevel)
		}
		if dir.probes > tc.maxProbe {
			t.Fatalf("link %.0f: %d probes in 600s, "+
				"want at most %d", tc.link,
				dir.probes, tc.maxProbe)
		}
	}
}

// A moderate route lengthening recovers within
// seconds and never halves the level, saturated or
// demand-limited: outside the ambiguous band the
// suspect expiry learns it, inside it the route
// probe's step leaves the sample standing still.
func TestTunerModerateRouteLengtheningRecovers(t *testing.T) {
	for _, prop := range []time.Duration{
		240 * time.Millisecond, 260 * time.Millisecond,
		300 * time.Millisecond, 340 * time.Millisecond} {
		s := newTunerQueueSim(185*time.Millisecond,
			100_000_000, 1_000_000)
		s.run(15)
		preLevel := s.tuner.read.level
		s.prop = prop
		minLevel := preLevel
		recovered := -1.0
		for i := 0; i < 25; i++ {
			rate := s.step()
			if s.tuner.read.level < minLevel {
				minLevel = s.tuner.read.level
			}
			if recovered < 0 && rate >= 900_000 {
				recovered = float64(i+1) * 0.2
			}
		}
		if recovered < 0 || recovered > 5 {
			t.Fatalf("prop %v: recovered after %.1fs "+
				"level %d baseline %v", prop,
				recovered, s.tuner.read.level,
				s.tuner.read.minRTT)
		}
		if minLevel*2 <= preLevel {
			t.Fatalf("prop %v: level halved %d -> %d",
				prop, preLevel, minLevel)
		}
		if s.tuner.read.minRTT != prop {
			t.Fatalf("prop %v: baseline %v", prop,
				s.tuner.read.minRTT)
		}
	}
	for _, tc := range []struct {
		demand float64
		prop   time.Duration
	}{
		{300_000, 260 * time.Millisecond},
		{100_000, 260 * time.Millisecond},
		{50_000, 240 * time.Millisecond},
	} {
		s := newTunerQueueSim(185*time.Millisecond,
			100_000_000, tc.demand)
		s.run(15)
		s.prop = tc.prop
		s.run(5)
		if s.tuner.read.minRTT != tc.prop {
			t.Fatalf("demand %.0f prop %v: baseline "+
				"%v level %d", tc.demand, tc.prop,
				s.tuner.read.minRTT,
				s.tuner.read.level)
		}
	}
}

// A rate depressed under the window cap escapes the
// quantization trap at every depression and RTT:
// one step up, its raw want quantizes back to the
// level it reached, and the deep tier judges by the
// raw want under scaled persistence.
func TestTunerDeepSaturationQuantizationTrap(t *testing.T) {
	for _, dep := range []float64{0.61, 0.65, 0.75, 0.85, 0.9} {
		for _, rtt := range []time.Duration{
			185 * time.Millisecond,
			700 * time.Millisecond} {
			s := newTunerRouteSim(rtt)
			rate := s.run(600, 10_000_000, dep, rtt)
			floorRate := dep *
				float64(trunkWindowClamp(trunkBufMin)) /
				rtt.Seconds()
			if s.tuner.read.level < 256<<10 &&
				rate < 4*floorRate {
				t.Fatalf("dep %.2f rtt %v: level %d "+
					"rate %.0f, want 256KiB or "+
					"4x floor rate %.0f", dep, rtt,
					s.tuner.read.level, rate,
					floorRate)
			}
		}
	}
}

// Depression below the old deep mark, and at a
// short RTT under the probe floor, still escapes
// on the deep tier's scaled persistence.
func TestTunerDeepTierBelowAndShortRTT(t *testing.T) {
	for _, tc := range []struct {
		dep float64
		rtt time.Duration
	}{
		{0.5, 185 * time.Millisecond},
		{0.59, 185 * time.Millisecond},
		{0.5, 90 * time.Millisecond},
		{0.61, 90 * time.Millisecond},
	} {
		s := newTunerRouteSim(tc.rtt)
		rate := s.run(600, 10_000_000, tc.dep, tc.rtt)
		floorRate := tc.dep *
			float64(trunkWindowClamp(trunkBufMin)) /
			tc.rtt.Seconds()
		if s.tuner.read.level < 64<<10 &&
			rate < 4*floorRate {
			t.Fatalf("dep %.2f rtt %v: level %d rate "+
				"%.0f, want escape from floor",
				tc.dep, tc.rtt, s.tuner.read.level,
				rate)
		}
	}
}

// A wire-counter dip that outlasts the baseline RTT
// rebases the anchor instead of freezing the level,
// and growth resumes from the new anchor.
func TestTunerWireDipRebase(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 64 << 10
	dir.warmup = false
	dir.synced = true
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT, dir.minRTTAt = 185*time.Millisecond, now
	dir.wireSeen = true
	dir.wireBase, dir.wireAt = 100_000, now
	window := func(acked uint64, bytes int64) {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = bytes
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 185 * time.Millisecond,
				acked:     acked, ackedOK: true})
	}
	window(90_000, 12_500)
	if dir.wireBase != 100_000 {
		t.Fatalf("young dip rebased anchor to %d",
			dir.wireBase)
	}
	window(90_000, 12_500)
	if dir.wireBase != 90_000 {
		t.Fatalf("stale dip anchor %d, want rebased "+
			"to 90000", dir.wireBase)
	}
	window(340_000, 250_000)
	window(590_000, 250_000)
	if dir.level <= 64<<10 {
		t.Fatalf("level %d never grew after dip "+
			"rebase", dir.level)
	}
}

// Baseline expiry does not clear probe suppression,
// and a level proven by its raw want clears the
// pending probe return so a later shrink is
// ordinary.
func TestTunerExpiryKeepsSuppressionAndProofClears(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = trunkBufMin
	dir.warmup = false
	dir.synced = true
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT, dir.minRTTAt = 185*time.Millisecond, now
	dir.lifeMinRTT = 185 * time.Millisecond
	dir.probeSuppressUntil = now.Add(5 * time.Minute)
	dir.probeSuppressRate = 50_000
	dir.probeSuppressLevel = trunkBufMin
	for i := 0; i < 3; i++ {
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
		t.Fatalf("baseline %v, want expired to 700ms",
			dir.minRTT)
	}
	if dir.probeSuppressUntil.IsZero() {
		t.Fatal("baseline expiry cleared suppression")
	}

	dir.level = 32 << 10
	dir.minRTT = 185 * time.Millisecond
	dir.minRTTAt = now
	dir.probeFromLevel = trunkBufMin
	dir.probeRate = 50_000
	now = now.Add(250 * time.Millisecond)
	dir.start = now.Add(-250 * time.Millisecond)
	dir.bytes = 75_000 // 300KB/s: raw want past the level
	dir.last = now
	tuner.observeAtSample(nil, 0, true, now,
		trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 185 * time.Millisecond})
	if dir.probeFromLevel != 0 {
		t.Fatalf("proven level kept probe return "+
			"from %d", dir.probeFromLevel)
	}
}

// Tuner stat keys carry the direction last,
// including the level keys.
func TestTunerStatKeyOrder(t *testing.T) {
	statsMu.Lock()
	before := stats["mux_trunk_buf_level_16384_read"]
	statsMu.Unlock()
	trunkBufStat(false, "mux_trunk_buf_level_16384")
	statsMu.Lock()
	after := stats["mux_trunk_buf_level_16384_read"]
	wrong := stats["mux_trunk_buf_level_read_16384"]
	statsMu.Unlock()
	if after != before+1 || wrong != 0 {
		t.Fatalf("level stat key after=%d before=%d "+
			"wrong-order=%d", after, before, wrong)
	}
}

// A route that shortens under a standing queue is
// learned by draining: the window-full sample does
// not move when propagation delay drops, so the
// level steps down while the rate holds and the
// sample falls with the window, until the window
// cap bites and the sample stands at the new
// propagation delay. The baseline and level settle
// at the shortened route instead of holding the
// long route's queue.
func TestTunerRouteShorteningStandingQueueDrains(
	t *testing.T) {
	s := newTunerQueueSim(700*time.Millisecond,
		200_000, 10_000_000)
	s.run(60)
	if s.tuner.read.minRTT != 700*time.Millisecond {
		t.Fatalf("long-route baseline %v, want 700ms",
			s.tuner.read.minRTT)
	}
	s.prop = 185 * time.Millisecond
	rate := s.run(180)
	if rate < 190_000 {
		t.Fatalf("rate %.0f after drain, want link "+
			"rate", rate)
	}
	if s.tuner.read.minRTT > 260*time.Millisecond {
		t.Fatalf("baseline %v after shortening, "+
			"want about 185ms level %d",
			s.tuner.read.minRTT, s.tuner.read.level)
	}
	if s.tuner.read.level > 64<<10 {
		t.Fatalf("level %d after shortening, want "+
			"at most 64KiB", s.tuner.read.level)
	}
}

// Bursts separated by idle gaps do not ratchet the
// level: low windows and probe suppression counted
// before a gap stand after it, so a probe excursion
// a burst was too short to return still returns on
// the next burst and is not re-probed.
func TestTunerBurstIdleNoRatchet(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 32 << 10
	dir.synced = true
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT, dir.minRTTAt = 185*time.Millisecond, now
	dir.lifeMinRTT = 185 * time.Millisecond
	dir.probeFromLevel = trunkBufMin
	dir.probeRate = 50_000
	window := func() {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = 12_500
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 185 * time.Millisecond})
	}
	window() // one low window; probe return needs two
	now = now.Add(3 * time.Second)
	tuner.observeAtSample(nil, 100, true, now,
		trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 185 * time.Millisecond})
	window() // warmup window after the gap
	window() // second low window returns the probe
	if dir.level != trunkBufMin {
		t.Fatalf("level %d after burst-idle, want "+
			"probe returned to floor", dir.level)
	}
	if dir.probeSuppressUntil.IsZero() {
		t.Fatal("probe return set no suppression")
	}
	now = now.Add(3 * time.Second)
	tuner.observeAtSample(nil, 100, true, now,
		trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 185 * time.Millisecond})
	if dir.probeSuppressUntil.IsZero() {
		t.Fatal("suppression cleared across idle gap")
	}
}

// Saturation and route probes do not stack: an
// ambiguous excess sample is judged by the route
// probe alone, with no saturation doubling on the
// same evidence, and the route probe does not arm
// while a saturation probe return is still pending.
func TestTunerSaturationRouteProbeNoStack(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 128 << 10
	dir.synced = true
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT, dir.minRTTAt = 700*time.Millisecond, now
	dir.lifeMinRTT = 700 * time.Millisecond
	dir.satWindows = 2
	window := func() {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = 50_000 // 200KB/s, sample window-full
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    700 * time.Millisecond,
				recentRTT: 800 * time.Millisecond})
	}
	window()
	if dir.level != 128<<10 {
		t.Fatalf("level %d, saturation probe stacked "+
			"on ambiguous excess", dir.level)
	}
	dir.probeFromLevel = 64 << 10
	dir.probeRate = 200_000
	dir.excessWindows = 2
	window()
	window()
	if dir.level != 128<<10 || dir.routeFromLevel != 0 {
		t.Fatalf("level %d routeFrom %d, route probe "+
			"armed over pending probe return",
			dir.level, dir.routeFromLevel)
	}
}

// Drift inside the confirmation band is learned: a
// sustained recent sample below the baseline cannot
// be queueing and expires it down, and a sustained
// sample above it on an unloaded low-rate window,
// where no queue of this buffer's making stands,
// expires it up to the smallest such sample.
func TestTunerWithinBandDrift(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = trunkBufMin
	dir.synced = true
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT, dir.minRTTAt = 185*time.Millisecond, now
	dir.lifeMinRTT = 100 * time.Millisecond
	window := func(recent time.Duration) {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = 5_000 // 20KB/s
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    100 * time.Millisecond,
				recentRTT: recent})
	}
	for i := 0; i < 12; i++ {
		window(205 * time.Millisecond)
	}
	if dir.minRTT != 205*time.Millisecond {
		t.Fatalf("baseline %v, want drifted up to "+
			"205ms", dir.minRTT)
	}
	dir.minRTT, dir.minRTTAt = 700*time.Millisecond, now
	for i := 0; i < 4; i++ {
		window(640 * time.Millisecond)
	}
	if dir.minRTT != 640*time.Millisecond {
		t.Fatalf("baseline %v, want drifted down to "+
			"640ms", dir.minRTT)
	}
}

// A cross-traffic queue building past the baseline
// does not expire it while the sample is still
// rising: a lengthened route stands still, a queue
// ramp does not, and only a stable excess is
// learned.
func TestTunerCrossTrafficQueueRamp(t *testing.T) {
	var tuner trunkBufTuner
	dir := &tuner.write
	dir.level = 64 << 10
	dir.synced = true
	now := time.Now()
	dir.start, dir.last = now, now
	dir.minRTT, dir.minRTTAt = 185*time.Millisecond, now
	dir.lifeMinRTT = 185 * time.Millisecond
	for _, recent := range []time.Duration{
		300 * time.Millisecond, 400 * time.Millisecond,
		500 * time.Millisecond, 600 * time.Millisecond} {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = 12_500
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: recent})
		if dir.minRTT != 185*time.Millisecond {
			t.Fatalf("baseline %v ratcheted on queue "+
				"ramp sample %v", dir.minRTT, recent)
		}
	}
}
