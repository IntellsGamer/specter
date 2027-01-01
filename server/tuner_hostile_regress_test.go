package main

import (
	"math/rand"
	"testing"
	"time"
)

// tailUtil runs the queue sim for seconds and returns
// the mean admitted rate over the run.
func tailUtil(s *tunerQueueSim, seconds float64) float64 {
	sum := 0.0
	n := int(seconds * 5)
	for i := 0; i < n; i++ {
		sum += s.step()
	}
	return sum / float64(n)
}

// A route that lengthens far past the sizing allowance
// is learned: the baseline expires to the new
// propagation delay within a minute and the tail runs
// at the link rate, even where a queue verdict from
// the old route stands when the lengthening lands.
func TestTunerLengtheningGridLearned(t *testing.T) {
	for _, from := range []time.Duration{
		50 * time.Millisecond, 185 * time.Millisecond,
		400 * time.Millisecond} {
		for _, to := range []time.Duration{
			500 * time.Millisecond, 900 * time.Millisecond,
			1400 * time.Millisecond} {
			if to <= from {
				continue
			}
			s := newTunerQueueSim(from, 200_000, 10_000_000)
			s.run(60)
			s.prop = to
			// A lengthening whose new delay stands
			// inside the old want's quantization
			// queue is indistinguishable from that
			// queue at the same level, rate, and
			// sample until the verdict gate's drain
			// step separates them; it runs at the
			// link rate meanwhile and learns on
			// that step.
			learn := 60.0
			if from == 400*time.Millisecond &&
				to == 500*time.Millisecond {
				learn = 150
			}
			s.run(learn)
			if s.tuner.read.minRTT != to {
				t.Fatalf("%v->%v: baseline %v after "+
					"%.0fs, want %v", from, to,
					s.tuner.read.minRTT, learn, to)
			}
			if util := tailUtil(s, 120) / 200_000; util < 0.97 {
				t.Fatalf("%v->%v: tail util %.3f, want "+
					"at least 0.97", from, to, util)
			}
		}
	}
	// A moderate lengthening behind a standing queue
	// verdict is learned the same way.
	s := newTunerQueueSim(50*time.Millisecond, 400_000, 10_000_000)
	s.run(60)
	s.prop = 120 * time.Millisecond
	s.run(60)
	if s.tuner.read.minRTT != 120*time.Millisecond {
		t.Fatalf("50ms->120ms: baseline %v, want 120ms",
			s.tuner.read.minRTT)
	}
	if util := tailUtil(s, 120) / 400_000; util < 0.97 {
		t.Fatalf("50ms->120ms: tail util %.3f", util)
	}
	// Demand-limited but window-capped lengthening.
	s = newTunerQueueSim(185*time.Millisecond, 10_000_000, 200_000)
	s.run(60)
	s.prop = 900 * time.Millisecond
	s.run(60)
	if s.tuner.read.minRTT != 900*time.Millisecond {
		t.Fatalf("demand 185ms->900ms: baseline %v, "+
			"want 900ms", s.tuner.read.minRTT)
	}
	if util := tailUtil(s, 120) / 200_000; util < 0.97 {
		t.Fatalf("demand 185ms->900ms: tail util %.3f", util)
	}
	// A slow link lengthening into its allowance runs
	// at the link rate: the verdict level serving the
	// link is held even where the sample cannot
	// separate the new propagation delay from queue.
	s = newTunerQueueSim(185*time.Millisecond, 50_000, 10_000_000)
	s.run(60)
	s.prop = 500 * time.Millisecond
	s.run(60)
	if util := tailUtil(s, 120) / 50_000; util < 0.97 {
		t.Fatalf("185ms->500ms at 50KB/s: tail util %.3f",
			util)
	}
}

// A clean saturated path settles: the sizing
// allowance and its quantization queue do not cycle
// the probe and drain, the tail runs at the link
// rate, and the standing queue stays within the
// allowance plus a quantization step.
func TestTunerCleanSaturatedSettles(t *testing.T) {
	for _, tc := range []struct {
		prop time.Duration
		link float64
	}{
		{20 * time.Millisecond, 5_000_000},
		{50 * time.Millisecond, 2_500_000},
		{120 * time.Millisecond, 400_000},
		{185 * time.Millisecond, 200_000},
		{300 * time.Millisecond, 200_000},
		{1000 * time.Millisecond, 200_000},
		{1500 * time.Millisecond, 200_000},
	} {
		s := newTunerQueueSim(tc.prop, tc.link, 10_000_000)
		s.run(120)
		probes := s.tuner.read.probes
		sum, maxQ := 0.0, time.Duration(0)
		for i := 0; i < 600*5; i++ {
			usable := float64(
				trunkWindowClamp(s.tuner.read.level))
			if q := time.Duration(usable/tc.link*
				float64(time.Second)) - tc.prop; q > maxQ {
				maxQ = q
			}
			sum += s.step()
		}
		if util := sum / (600 * 5) / tc.link; util < 0.97 {
			t.Fatalf("prop %v link %.0f: tail util %.3f",
				tc.prop, tc.link, util)
		}
		if got := s.tuner.read.probes - probes; got > 6 {
			t.Fatalf("prop %v link %.0f: %d probes in "+
				"600s tail, want at most 6",
				tc.prop, tc.link, got)
		}
		if s.tuner.read.minRTT != tc.prop {
			t.Fatalf("prop %v link %.0f: baseline %v",
				tc.prop, tc.link, s.tuner.read.minRTT)
		}
		if bound := 75*time.Millisecond + tc.prop/4; maxQ > bound {
			t.Fatalf("prop %v link %.0f: queue %v, "+
				"want at most %v", tc.prop, tc.link,
				maxQ, bound)
		}
	}
}

// A route lengthening by a quarter or less expires
// once and stays learned: the confirmation band does
// not let the lengthened sample confirm the lifetime
// minimum and undo the expiry in a cycle.
func TestTunerPercentLengtheningNoReseedTrap(t *testing.T) {
	for _, base := range []time.Duration{
		185 * time.Millisecond, 400 * time.Millisecond,
		700 * time.Millisecond} {
		for _, pct := range []int{15, 20, 25, 30} {
			s := newTunerQueueSim(base, 200_000, 10_000_000)
			s.run(60)
			expiries := s.tuner.read.expiries
			s.prop = base * time.Duration(100+pct) / 100
			s.run(480)
			if got := s.tuner.read.expiries - expiries; got > 2 {
				t.Fatalf("base %v +%d%%: %d expiries, "+
					"want at most 2", base, pct, got)
			}
			if util := tailUtil(s, 120) / 200_000; util < 0.97 {
				t.Fatalf("base %v +%d%%: tail util %.3f",
					base, pct, util)
			}
		}
	}
}

// Smoothed jitter does not ratchet the baseline to
// the jitter peak, and symmetric dips do not collapse
// it under the lifetime minimum.
func TestTunerJitterNoRatchet(t *testing.T) {
	for _, tc := range []struct {
		jitter time.Duration
		sym    bool
	}{
		{30 * time.Millisecond, false},
		{60 * time.Millisecond, false},
		{100 * time.Millisecond, false},
		{100 * time.Millisecond, true},
		{200 * time.Millisecond, true},
	} {
		for seed := int64(1); seed <= 3; seed++ {
			prop := 90 * time.Millisecond
			link := 200_000.0
			var tuner trunkBufTuner
			now := time.Now()
			tuner.observeAtSample(nil, 0, false, now,
				trunkInfoSample{
					minRTT: prop, recentRTT: prop})
			rng := rand.New(rand.NewSource(seed))
			srtt := prop
			var received uint64
			sum := 0.0
			const steps = 300 * 5
			for i := 0; i < steps; i++ {
				usable := float64(
					trunkWindowClamp(tuner.read.level))
				rate := link
				if capRate := usable /
					prop.Seconds(); capRate < rate {
					rate = capRate
				}
				trueRTT := prop
				if usable > link*prop.Seconds() {
					trueRTT = time.Duration(
						usable / link *
							float64(time.Second))
				}
				j := time.Duration(rng.Float64() *
					float64(tc.jitter))
				if tc.sym {
					j -= tc.jitter / 2
				}
				target := trueRTT + j
				if target < 10*time.Millisecond {
					target = 10 * time.Millisecond
				}
				srtt += (target - srtt) / 8
				now = now.Add(200 * time.Millisecond)
				received += uint64(rate * 0.2)
				tuner.observeAtSample(nil, int(rate*0.2),
					false, now, trunkInfoSample{
						minRTT: prop, recentRTT: srtt,
						received:   received,
						receivedOK: true})
				if i >= steps-120*5 {
					sum += rate
				}
			}
			if util := sum / (120 * 5) / link; util < 0.95 {
				t.Fatalf("jitter %v sym %v seed %d: "+
					"tail util %.3f", tc.jitter, tc.sym,
					seed, util)
			}
			if tuner.read.minRTT < prop ||
				tuner.read.minRTT > 120*time.Millisecond {
				t.Fatalf("jitter %v sym %v seed %d: "+
					"baseline %v, want within "+
					"90ms..120ms", tc.jitter, tc.sym,
					seed, tuner.read.minRTT)
			}
		}
	}
}

// A rate depressed to between a third and a half of
// the window cap escapes the floor on the ultra-long
// deep tier within minutes, while a demand-limited
// rate at the same level excursions at most once.
func TestTunerDeepCliffEscape(t *testing.T) {
	for _, dep := range []float64{0.35, 0.40, 0.45, 0.48} {
		s := newTunerRouteSim(185 * time.Millisecond)
		s.run(300, 10_000_000, dep, 185*time.Millisecond)
		if s.tuner.read.level <= trunkBufMin {
			t.Fatalf("dep %.2f: still at floor after "+
				"300s, probes %d", dep,
				s.tuner.read.probes)
		}
		rate := s.run(300, 10_000_000, dep,
			185*time.Millisecond)
		floorRate := dep * float64(
			trunkWindowClamp(trunkBufMin)) / 0.185
		if rate < floorRate*1.9 {
			t.Fatalf("dep %.2f: rate %.0f after 600s, "+
				"want at least %.0f", dep, rate,
				floorRate*1.9)
		}
		d := newTunerRouteSim(185 * time.Millisecond)
		d.run(600, floorRate, 1, 185*time.Millisecond)
		if d.tuner.read.probes > 1 ||
			d.tuner.read.level != trunkBufMin {
			t.Fatalf("dep %.2f demand-limited: probes "+
				"%d level %d, want at most one "+
				"excursion back at the floor",
				dep, d.tuner.read.probes,
				d.tuner.read.level)
		}
	}
}

// Other traffic churning across the bottleneck does
// not ratchet the baseline or churn the probe: the
// sample swings with the cross window, and only a
// sample standing collapsed at a stable value is
// route evidence.
func TestTunerCrossTrafficChurn(t *testing.T) {
	for _, cross := range []float64{100_000, 400_000} {
		prop := 185 * time.Millisecond
		link := 400_000.0
		var tuner trunkBufTuner
		now := time.Now()
		tuner.observeAtSample(nil, 0, false, now,
			trunkInfoSample{minRTT: prop, recentRTT: prop})
		var received uint64
		for i := 0; i < 720*5; i++ {
			usable := float64(
				trunkWindowClamp(tuner.read.level))
			cw := cross * 0.2
			if (i/25)%2 == 1 {
				cw = cross * 2
			}
			sample := time.Duration((usable + cw) / link *
				float64(time.Second))
			if sample < prop {
				sample = prop
			}
			rate := usable / sample.Seconds()
			now = now.Add(200 * time.Millisecond)
			received += uint64(rate * 0.2)
			tuner.observeAtSample(nil, int(rate*0.2), false,
				now, trunkInfoSample{
					minRTT: prop, recentRTT: sample,
					received:   received,
					receivedOK: true})
		}
		if tuner.read.minRTT != prop ||
			tuner.read.expiries != 0 {
			t.Fatalf("cross %.0f: baseline %v expiries "+
				"%d, want 185ms and none", cross,
				tuner.read.minRTT, tuner.read.expiries)
		}
		if tuner.read.probes > 10 {
			t.Fatalf("cross %.0f: %d probes in 720s, "+
				"want at most 10", cross,
				tuner.read.probes)
		}
	}
}

// A saturated path that lengthens from its settled
// level serves the link rate in the tail across the
// lengthening grid, and a lengthening past the queue
// allowance is learned as the baseline within five
// minutes instead of staircasing the level down a
// verdict gate at a time.
func TestTunerLengtheningGridTail(t *testing.T) {
	for _, base := range []time.Duration{
		50, 100, 185, 400, 700,
	} {
		for _, factor := range []float64{
			1.1, 1.25, 1.5, 2,
		} {
			for _, link := range []float64{
				50_000, 400_000,
			} {
				s := newTunerQueueSim(
					base*time.Millisecond, link,
					10_000_000)
				s.run(180)
				s.prop = time.Duration(
					float64(base)*factor) *
					time.Millisecond
				learn := -1.0
				sum := 0.0
				for i := 0; i < 300*5; i++ {
					rate := s.step()
					if i >= 240*5 {
						sum += rate
					}
					if learn < 0 &&
						s.tuner.read.minRTT >=
							s.prop*9/10 &&
						s.tuner.read.minRTT <=
							s.prop*11/10 {
						learn = float64(i+1) / 5
					}
				}
				if tail := sum / (60 * 5) / link; tail <
					0.97 {
					t.Errorf("base %v x%.2f link %.0f: "+
						"tail %.3f level %d baseline %v",
						base*time.Millisecond, factor,
						link, tail, s.tuner.read.level,
						s.tuner.read.minRTT)
				}
				if link == 400_000 && factor >= 1.5 &&
					base >= 185 &&
					(learn < 0 || learn > 300) {
					t.Errorf("base %v x%.2f link %.0f: "+
						"baseline %v learned at %.0fs, "+
						"want %v within 300s",
						base*time.Millisecond, factor,
						link, s.tuner.read.minRTT,
						learn, s.prop)
				}
			}
		}
	}
	// The 700ms to 770ms lengthening does not
	// staircase: after the first drain step the
	// level never falls below where that step
	// landed, and the baseline is learned.
	s := newTunerQueueSim(700*time.Millisecond,
		400_000, 10_000_000)
	s.run(180)
	s.prop = 770 * time.Millisecond
	prev := s.tuner.read.level
	drainLevel := 0
	sum := 0.0
	for i := 0; i < 300*5; i++ {
		rate := s.step()
		if i >= 240*5 {
			sum += rate
		}
		if s.tuner.read.level < prev &&
			drainLevel == 0 {
			drainLevel = s.tuner.read.level
		}
		if drainLevel > 0 &&
			s.tuner.read.level < drainLevel {
			t.Fatalf("level %d fell below first "+
				"drain level %d at %.0fs",
				s.tuner.read.level, drainLevel,
				float64(i+1)/5)
		}
		prev = s.tuner.read.level
	}
	if s.tuner.read.minRTT != 770*time.Millisecond {
		t.Fatalf("baseline %v, want 770ms",
			s.tuner.read.minRTT)
	}
	if tail := sum / (60 * 5) / 400_000; tail < 0.97 {
		t.Fatalf("tail %.3f, want at least 0.97", tail)
	}
}

// A rate depressed under the window cap escapes on
// the deep tier even where its own queue stands in
// excess over the baseline: the chain attributes
// that excess to the window it opened while the
// rate rises, instead of draining and suppressing
// the escape back to the floor in a cycle.
func TestTunerDeepDepressionEscape(t *testing.T) {
	for _, prop := range []time.Duration{185, 700} {
		for _, f := range []float64{
			0.34, 0.4, 0.44, 0.48, 0.55, 0.65, 0.9,
		} {
			var tuner trunkBufTuner
			now := time.Now()
			tuner.observeAtSample(nil, 0, false, now,
				trunkInfoSample{
					minRTT:    prop * time.Millisecond,
					recentRTT: prop * time.Millisecond})
			var received uint64
			link := 400_000.0
			sum := 0.0
			shrTail, prevShr := 0, 0
			for i := 0; i < 600*5; i++ {
				usable := float64(trunkWindowClamp(
					tuner.read.level))
				rate := f * usable /
					(prop * time.Millisecond).Seconds()
				if rate > link {
					rate = link
				}
				sample := prop * time.Millisecond
				if q := time.Duration(usable / link *
					float64(time.Second)); q > sample {
					sample = q
				}
				now = now.Add(200 * time.Millisecond)
				received += uint64(rate * 0.2)
				tuner.observeAtSample(nil,
					int(rate*0.2), false, now,
					trunkInfoSample{
						minRTT: prop *
							time.Millisecond,
						recentRTT:  sample,
						received:   received,
						receivedOK: true})
				if i >= 480*5 {
					sum += rate
					shrTail += tuner.read.shrinks -
						prevShr
				}
				prevShr = tuner.read.shrinks
			}
			if tail := sum / (120 * 5) / link; tail <
				0.90 {
				t.Errorf("prop %v f %.2f: tail %.3f "+
					"level %d baseline %v probes %d",
					prop*time.Millisecond, f, tail,
					tuner.read.level,
					tuner.read.minRTT,
					tuner.read.probes)
			}
			if shrTail > 2 {
				t.Errorf("prop %v f %.2f: %d tail "+
					"shrinks, want at most 2",
					prop*time.Millisecond, f, shrTail)
			}
		}
	}
}

// A baseline that drops by more than a factor of
// two sizes at once: the queue the old path's level
// stands in falls under 250ms within a minute,
// uncapped by a verdict the old baseline produced.
func TestTunerShorteningQueueDrains(t *testing.T) {
	s := newTunerQueueSim(1000*time.Millisecond,
		1_000_000, 10_000_000)
	s.run(180)
	s.prop = 200 * time.Millisecond
	queueAt := -1.0
	for i := 0; i < 60*5; i++ {
		s.step()
		usable := float64(trunkWindowClamp(
			s.tuner.read.level))
		if queue := usable/1_000_000*1000 - 200; queue <
			250 && queueAt < 0 {
			queueAt = float64(i+1) / 5
		}
	}
	if queueAt < 0 {
		t.Fatalf("queue still past 250ms after 60s: "+
			"level %d baseline %v",
			s.tuner.read.level, s.tuner.read.minRTT)
	}
	if s.tuner.read.minRTT != 200*time.Millisecond {
		t.Fatalf("baseline %v, want 200ms",
			s.tuner.read.minRTT)
	}
}

// Positive sample jitter does not pin the level
// under the link rate: the sample minimum confirms
// the baseline while the mean sample stands in
// excess, and the mean excess alone does not block
// growth to the sizing want.
func TestTunerPositiveJitterTail(t *testing.T) {
	for _, jit := range []time.Duration{100, 200, 300} {
		for seed := int64(1); seed <= 3; seed++ {
			prop := 185 * time.Millisecond
			link := 400_000.0
			var tuner trunkBufTuner
			now := time.Now()
			tuner.observeAtSample(nil, 0, false, now,
				trunkInfoSample{
					minRTT: prop, recentRTT: prop})
			rng := rand.New(rand.NewSource(seed))
			srtt := prop
			var received uint64
			sum := 0.0
			for i := 0; i < 600*5; i++ {
				usable := float64(trunkWindowClamp(
					tuner.read.level))
				rate := link
				if c := usable /
					prop.Seconds(); c < rate {
					rate = c
				}
				trueRTT := prop
				if usable > link*prop.Seconds() &&
					rate == link {
					trueRTT = time.Duration(
						usable / link *
							float64(time.Second))
				}
				target := trueRTT + time.Duration(
					rng.Float64()*float64(
						jit*time.Millisecond))
				srtt += (target - srtt) / 8
				now = now.Add(200 * time.Millisecond)
				received += uint64(rate * 0.2)
				tuner.observeAtSample(nil,
					int(rate*0.2), false, now,
					trunkInfoSample{
						minRTT:     prop,
						recentRTT:  srtt,
						received:   received,
						receivedOK: true})
				if i >= 480*5 {
					sum += rate
				}
			}
			if tail := sum / (120 * 5) / link; tail <
				0.95 {
				t.Errorf("jitter +%v seed %d: tail "+
					"%.3f level %d baseline %v",
					jit*time.Millisecond, seed, tail,
					tuner.read.level,
					tuner.read.minRTT)
			}
			if tuner.read.minRTT != prop {
				t.Errorf("jitter +%v seed %d: "+
					"baseline %v, want %v",
					jit*time.Millisecond, seed,
					tuner.read.minRTT, prop)
			}
		}
	}
}

// Other traffic churning across the bottleneck on
// a sub-second to seconds period does not resize
// the level on every swing.
func TestTunerCrossChurnResizeBound(t *testing.T) {
	for _, period := range []float64{0.4, 1, 5} {
		prop := 185 * time.Millisecond
		link := 400_000.0
		var tuner trunkBufTuner
		now := time.Now()
		tuner.observeAtSample(nil, 0, false, now,
			trunkInfoSample{
				minRTT: prop, recentRTT: prop})
		var received uint64
		half := int(period * 5 / 2)
		if half < 1 {
			half = 1
		}
		for i := 0; i < 300*5; i++ {
			usable := float64(trunkWindowClamp(
				tuner.read.level))
			cw := 20_000.0
			if (i/half)%2 == 1 {
				cw = 200_000
			}
			sample := time.Duration((usable + cw) /
				link * float64(time.Second))
			if sample < prop {
				sample = prop
			}
			rate := usable / sample.Seconds()
			now = now.Add(200 * time.Millisecond)
			received += uint64(rate * 0.2)
			tuner.observeAtSample(nil, int(rate*0.2),
				false, now, trunkInfoSample{
					minRTT:     prop,
					recentRTT:  sample,
					received:   received,
					receivedOK: true})
		}
		if resizes := tuner.read.grows +
			tuner.read.shrinks; resizes > 12 {
			t.Errorf("period %.1fs: %d resizes in "+
				"300s, want at most 12",
				period, resizes)
		}
		if tuner.read.minRTT != prop {
			t.Errorf("period %.1fs: baseline %v, "+
				"want %v", period,
				tuner.read.minRTT, prop)
		}
	}
}

// A clean ultra-long path settles without a probe
// cycle, and a burst after an idle gap ramps back
// to demand in seconds.
func TestTunerClean1500AndBurstRamp(t *testing.T) {
	s := newTunerQueueSim(1500*time.Millisecond,
		200_000, 10_000_000)
	s.run(120)
	probes := s.tuner.read.probes
	if tail := tailUtil(s, 600) / 200_000; tail <
		0.97 {
		t.Fatalf("1500ms tail %.3f level %d",
			tail, s.tuner.read.level)
	}
	if got := s.tuner.read.probes - probes; got > 6 {
		t.Fatalf("1500ms: %d probes in 600s tail, "+
			"want at most 6", got)
	}
	if s.tuner.read.minRTT != 1500*time.Millisecond {
		t.Fatalf("1500ms baseline %v",
			s.tuner.read.minRTT)
	}
	b := newTunerQueueSim(185*time.Millisecond,
		10_000_000, 1_000_000)
	b.run(30)
	b.demand = 0
	b.run(60)
	b.demand = 1_000_000
	recovered := -1.0
	for i := 0; i < 25; i++ {
		if rate := b.step(); rate >= 900_000 &&
			recovered < 0 {
			recovered = float64(i+1) * 0.2
		}
	}
	if recovered < 0 || recovered > 5 {
		t.Fatalf("burst recovered after %.1fs at "+
			"level %d", recovered, b.tuner.read.level)
	}
}
