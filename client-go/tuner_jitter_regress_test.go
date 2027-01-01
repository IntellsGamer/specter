package main

import (
	"math/rand"
	"testing"
	"time"
)

// Queue-aware closed-loop simulation with measurement
// jitter: the admitted rate is the smallest of demand,
// link capacity, and the usable window over the
// propagation delay, and a link-capped window larger
// than the link BDP stands in queue. The app rate and
// the recent-RTT sample each carry uniform jitter, and
// the recent sample lags the true RTT as a smoothed
// estimator does, so the product of rate and sample
// flickers around the usable window instead of sitting
// on it. The wire counter advances at the true rate
// with its own jittered increments.
type tunerJitterSim struct {
	tuner    trunkBufTuner
	now      time.Time
	received float64
	lifeMin  time.Duration
	prop     time.Duration
	link     float64
	demand   float64
	rng      *rand.Rand
	jitter   float64
	srtt     time.Duration
}

func newTunerJitterSim(prop time.Duration, link,
	demand, jitter float64, seed int64) *tunerJitterSim {
	s := &tunerJitterSim{now: time.Now(), lifeMin: prop,
		prop: prop, link: link, demand: demand,
		rng:    rand.New(rand.NewSource(seed)),
		jitter: jitter, srtt: prop}
	s.tuner.level = trunkBufMin
	s.tuner.observeAt(nil, 0, s.now,
		trunkInfoSample{minRTT: prop, recentRTT: prop})
	return s
}

func (s *tunerJitterSim) jittered(v float64) float64 {
	return v * (1 + s.jitter*(2*s.rng.Float64()-1))
}

func (s *tunerJitterSim) step() float64 {
	usable := float64(trunkWindowClamp(s.tuner.level))
	rate := s.demand
	if s.link < rate {
		rate = s.link
	}
	if capRate := usable / s.prop.Seconds(); capRate < rate {
		rate = capRate
	}
	trueRTT := s.prop
	if rate == s.link && s.demand > s.link &&
		usable > s.link*s.prop.Seconds() {
		trueRTT = time.Duration(usable / s.link *
			float64(time.Second))
	}
	// The smoothed sample moves a quarter of the way
	// to the jittered true RTT each window.
	target := time.Duration(s.jittered(
		float64(trueRTT)))
	s.srtt += (target - s.srtt) / 4
	s.now = s.now.Add(200 * time.Millisecond)
	s.received += s.jittered(rate * 0.2)
	s.tuner.observeAt(nil, int(s.jittered(rate*0.2)),
		s.now, trunkInfoSample{
			minRTT: s.lifeMin, recentRTT: s.srtt,
			received:   uint64(s.received),
			receivedOK: true})
	return rate
}

func (s *tunerJitterSim) run(seconds float64) float64 {
	rate := 0.0
	for i := 0; i < int(seconds*5); i++ {
		rate = s.step()
	}
	return rate
}

// A saturated slow link under rate and sample jitter
// must not ratchet the baseline to the queued RTT:
// the excess sample is the standing queue, however
// the jittered product flickers around the usable
// window, and expiry to it sizes a larger window and
// a larger queue in turn.
func TestTunerJitterSlowLinkNoRatchet(t *testing.T) {
	for _, jitter := range []float64{0.05, 0.10, 0.20} {
		for _, tc := range []struct {
			prop time.Duration
			link float64
		}{
			{185 * time.Millisecond, 25_000},
			{185 * time.Millisecond, 50_000},
			{185 * time.Millisecond, 125_000},
			{400 * time.Millisecond, 50_000},
			{700 * time.Millisecond, 100_000},
		} {
			for seed := int64(1); seed <= 3; seed++ {
				s := newTunerJitterSim(tc.prop,
					tc.link, 10_000_000, jitter, seed)
				s.run(600)
				if s.tuner.expiries != 0 ||
					s.tuner.minRTT > tc.prop+
						trunkBaselineBand(tc.prop)+
						50*time.Millisecond {
					t.Fatalf("jitter %.2f prop %v "+
						"link %.0f seed %d: baseline "+
						"%v expiries %d level %d",
						jitter, tc.prop, tc.link, seed,
						s.tuner.minRTT,
						s.tuner.expiries, s.tuner.level)
				}
				wantRaw := tc.link *
					(tc.prop + 50*time.Millisecond).
						Seconds() / 1.25
				if float64(s.tuner.level) >
					wantRaw*2+float64(trunkBufMin) {
					t.Fatalf("jitter %.2f prop %v "+
						"link %.0f seed %d: level %d "+
						"past twice the want %.0f",
						jitter, tc.prop, tc.link, seed,
						s.tuner.level, wantRaw)
				}
			}
		}
	}
}

// A saturation probe excursion on a link-capped path
// returns instead of deadlocking against the route
// probe: the standing queue the excursion opened is
// ambiguous excess, and neither probe may hold the
// shrink the other is waiting for.
func TestTunerProbeExcursionCensus(t *testing.T) {
	for _, prop := range []time.Duration{
		400 * time.Millisecond, 700 * time.Millisecond,
		1200 * time.Millisecond, 2000 * time.Millisecond} {
		for _, link := range []float64{
			50_000, 125_000, 250_000, 1_000_000} {
			s := newTunerQueueSim(prop, link, 10_000_000)
			s.run(600)
			// A pending return at an arbitrary
			// instant is an excursion in flight;
			// deadlock is one that never returns.
			returned := s.tuner.probeFromLevel == 0
			for i := 0; i < 150 && !returned; i++ {
				s.step()
				returned = s.tuner.probeFromLevel == 0
			}
			if !returned {
				t.Fatalf("prop %v link %.0f: probe "+
					"return pending from %d at level "+
					"%d baseline %v", prop, link,
					s.tuner.probeFromLevel,
					s.tuner.level, s.tuner.minRTT)
			}
			wantRaw := float64(
				trunkBufWantRTT(link, prop))
			if float64(s.tuner.level) >
				wantRaw*1.25 {
				t.Fatalf("prop %v link %.0f: level %d "+
					"past 1.25x want %.0f baseline %v",
					prop, link, s.tuner.level,
					wantRaw, s.tuner.minRTT)
			}
		}
	}
}

// A queue verdict standing when the route lengthens
// does not gate the recovery: the rate collapse past
// the verdict rate is new evidence, the level holds
// while the route probe reads the step, and the
// baseline is learned within seconds.
func TestTunerQueueGateRouteLengthening(t *testing.T) {
	for _, prop := range []time.Duration{
		340 * time.Millisecond, 700 * time.Millisecond} {
		s := newTunerQueueSim(185*time.Millisecond,
			200_000, 10_000_000)
		s.run(120)
		// Settled sizing no longer overshoots into
		// a queue verdict on this route, so stand
		// the verdict the test is about explicitly:
		// a drain verdict at the level above the
		// settled one, judged at the link rate.
		s.tuner.level = 40960
		s.tuner.queueUntil = s.now.Add(5 * time.Minute)
		s.tuner.queueSince = s.now.Add(-time.Minute)
		s.tuner.queueLevel = trunkBufLevelUp(s.tuner.level)
		s.tuner.queueRate = 200_000
		s.tuner.queueRecent = 307 * time.Millisecond
		s.tuner.queueCap = true
		s.tuner.queueDrain = true
		if !s.now.Before(s.tuner.queueUntil) {
			t.Fatalf("prop %v: no queue gate standing "+
				"at lengthening, level %d baseline %v",
				prop, s.tuner.level, s.tuner.minRTT)
		}
		preLevel := s.tuner.level
		s.prop = prop
		minRate := 200_000.0
		recovered := -1.0
		for i := 0; i < 50; i++ {
			rate := s.step()
			if rate < minRate {
				minRate = rate
			}
			if recovered < 0 && rate >= 180_000 {
				recovered = float64(i+1) * 0.2
			}
		}
		// The first window is capped by the settled
		// level over the lengthened delay; the rate
		// must not fall under that cap, which is the
		// shrink collapse the gate used to cause.
		capRate := float64(trunkWindowClamp(preLevel)) /
			prop.Seconds()
		if minRate < capRate*0.95 {
			t.Fatalf("prop %v: rate collapsed to %.0f "+
				"under the queue gate, level %d "+
				"baseline %v", prop, minRate,
				s.tuner.level, s.tuner.minRTT)
		}
		if recovered < 0 || recovered > 10 {
			t.Fatalf("prop %v: recovered after %.1fs "+
				"level %d baseline %v", prop,
				recovered, s.tuner.level,
				s.tuner.minRTT)
		}
	}
}

// A route that shortens under a standing queue is
// drained and learned across rates and long-route
// delays: the drain continues while the sample falls
// with the window at a held rate, and the settled
// level does not regrow into the queue the verdict
// just drained.
func TestTunerRouteShorteningDrainGrid(t *testing.T) {
	for _, tc := range []struct {
		long     time.Duration
		link     float64
		maxBase  time.Duration
		maxLevel int
	}{
		{700 * time.Millisecond, 50_000,
			450 * time.Millisecond, 24 << 10},
		{700 * time.Millisecond, 200_000,
			260 * time.Millisecond, 64 << 10},
		{1200 * time.Millisecond, 125_000,
			300 * time.Millisecond, 48 << 10},
		{1200 * time.Millisecond, 400_000,
			260 * time.Millisecond, 96 << 10},
	} {
		s := newTunerQueueSim(tc.long, tc.link,
			10_000_000)
		s.run(120)
		s.prop = 185 * time.Millisecond
		rate := s.run(75)
		probes := s.tuner.probes
		s.run(30)
		if rate < tc.link*0.95 {
			t.Fatalf("long %v link %.0f: rate %.0f "+
				"after shortening", tc.long, tc.link,
				rate)
		}
		if s.tuner.minRTT > tc.maxBase {
			t.Fatalf("long %v link %.0f: baseline %v "+
				"level %d after shortening",
				tc.long, tc.link, s.tuner.minRTT,
				s.tuner.level)
		}
		if s.tuner.level > tc.maxLevel {
			t.Fatalf("long %v link %.0f: level %d "+
				"baseline %v after shortening",
				tc.long, tc.link, s.tuner.level,
				s.tuner.minRTT)
		}
		if s.tuner.probes != probes {
			t.Fatalf("long %v link %.0f: %d more "+
				"probes after settling at level %d "+
				"baseline %v", tc.long, tc.link,
				s.tuner.probes-probes, s.tuner.level,
				s.tuner.minRTT)
		}
	}
}
