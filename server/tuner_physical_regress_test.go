package main

import (
	"math/rand"
	"testing"
	"time"
)

// Physically consistent closed-loop regressions: the
// admitted rate is the smallest of demand, link
// capacity, and the usable window over the propagation
// delay, and a window past the link BDP stands in
// queue at the usable window over the link rate. The
// cross-traffic model shares one bottleneck: the
// sample is the total in-flight window over the
// bottleneck rate and the admitted rate is the usable
// window over that sample, so rate and sample always
// multiply back to the standing window.

func tunerTailAvg(s *tunerQueueSim, seconds float64) float64 {
	n := int(seconds * 5)
	sum := 0.0
	for i := 0; i < n; i++ {
		sum += s.step()
	}
	return sum / float64(n)
}

// A clean saturated path settles at its sizing want
// and serves the link rate in the tail, across
// propagation delays and link rates: the probe and
// drain cycle must not tax the tail under 97%.
func TestTunerPhysicalCleanGridTail(t *testing.T) {
	for _, prop := range []time.Duration{
		100, 150, 185, 250, 400, 700,
	} {
		for _, link := range []float64{
			50_000, 100_000, 200_000, 400_000, 1_000_000,
		} {
			s := newTunerQueueSim(
				prop*time.Millisecond, link, 10_000_000)
			s.run(120)
			avg := tunerTailAvg(s, 600)
			if avg < link*0.97 {
				t.Errorf("prop %v link %.0f: tail %.0f "+
					"(%.1f%%) level %d base %v probes %d",
					prop*time.Millisecond, link, avg,
					avg/link*100, s.tuner.read.level,
					s.tuner.read.minRTT, s.tuner.read.probes)
			}
			if s.tuner.read.minRTT != prop*time.Millisecond {
				t.Errorf("prop %v link %.0f: baseline %v",
					prop*time.Millisecond, link,
					s.tuner.read.minRTT)
			}
		}
	}
}

// A route-probe drain stops at the sizing want: a
// clean 150ms path at 200KB/s settles at the 32KiB
// want from the floor and from above it, instead of
// draining to the floor and gating there under the
// link rate.
func TestTunerPhysicalDrainStopsAtWant(t *testing.T) {
	for _, start := range []int{
		trunkBufMin, 32 << 10, 64 << 10, 128 << 10,
	} {
		s := newTunerQueueSim(
			150*time.Millisecond, 200_000, 10_000_000)
		s.tuner.read.level = start
		avg := tunerTailAvg(s, 600)
		if avg < 200_000*0.97 {
			t.Errorf("start %d: tail %.0f level %d",
				start, avg, s.tuner.read.level)
		}
		if s.tuner.read.level != 32<<10 {
			t.Errorf("start %d: level %d, want %d",
				start, s.tuner.read.level, 32<<10)
		}
		if s.tuner.read.probes > 8 {
			t.Errorf("start %d: %d probes", start,
				s.tuner.read.probes)
		}
	}
}

// A route lengthening smaller than the queue
// allowance still grows to serve the link: the raw
// want sits barely past the level at every level and
// the sample past the confirmation band, and neither
// the growth gate nor the queue cap may pin it.
func TestTunerPhysicalSmallLengthening(t *testing.T) {
	for _, delta := range []time.Duration{35, 40, 45} {
		s := newTunerQueueSim(
			185*time.Millisecond, 400_000, 10_000_000)
		s.run(60)
		s.prop = 185*time.Millisecond +
			delta*time.Millisecond
		avg := tunerTailAvg(s, 600)
		if avg < 400_000*0.97 {
			t.Errorf("delta %v: tail %.0f level %d base %v",
				delta*time.Millisecond, avg,
				s.tuner.read.level, s.tuner.read.minRTT)
		}
		if s.tuner.read.level < 64<<10 {
			t.Errorf("delta %v: level %d",
				delta*time.Millisecond, s.tuner.read.level)
		}
	}
}

// Bulk alternating with a trickle on a two-second
// square wave keeps the proven level through the
// trickle phase: the bulk phase serves its demand
// and the level does not churn per cycle.
func TestTunerPhysicalSquareWave(t *testing.T) {
	s := newTunerQueueSim(
		185*time.Millisecond, 10_000_000, 1_000_000)
	s.run(30)
	grows, shrinks, probes := s.tuner.read.grows,
		s.tuner.read.shrinks, s.tuner.read.probes
	bulkSum, bulkN := 0.0, 0
	for cycle := 0; cycle < 75; cycle++ {
		s.demand = 1_000_000
		for i := 0; i < 10; i++ {
			bulkSum += s.step()
			bulkN++
		}
		s.demand = 20_000
		for i := 0; i < 10; i++ {
			s.step()
		}
	}
	if bulkAvg := bulkSum / float64(bulkN); bulkAvg <
		1_000_000*0.97 {
		t.Errorf("bulk tail %.0f level %d", bulkAvg,
			s.tuner.read.level)
	}
	if s.tuner.read.grows-grows > 4 ||
		s.tuner.read.shrinks-shrinks > 4 ||
		s.tuner.read.probes-probes > 4 {
		t.Errorf("churn grows +%d shrinks +%d probes +%d",
			s.tuner.read.grows-grows,
			s.tuner.read.shrinks-shrinks,
			s.tuner.read.probes-probes)
	}
}

// Other traffic holding a standing queue at the
// bottleneck, constant or swinging across it, does
// not ratchet the baseline, excursion the level, or
// re-probe on every swing.
func TestTunerPhysicalCrossTraffic(t *testing.T) {
	for _, crossWin := range []float64{
		50_000, 100_000, 200_000, 400_000, 1_000_000,
	} {
		for _, churn := range []bool{false, true} {
			s := newTunerQueueSim(
				185*time.Millisecond, 200_000, 10_000_000)
			for i := 0; i < 3600; i++ {
				qc := crossWin
				if churn {
					if (i/25)%2 == 0 {
						qc = crossWin * 0.2
					} else {
						qc = crossWin * 2
					}
				}
				usable := float64(trunkWindowClamp(
					s.tuner.read.level))
				sample := s.prop
				rate := usable / s.prop.Seconds()
				if usable+qc >
					400_000*s.prop.Seconds() {
					sample = time.Duration(
						(usable + qc) / 400_000 *
							float64(time.Second))
					rate = usable / sample.Seconds()
				}
				if rate > 400_000 {
					rate = 400_000
				}
				s.now = s.now.Add(200 * time.Millisecond)
				s.received += uint64(rate * 0.2)
				s.tuner.observeAtSample(nil,
					int(rate*0.2), false,
					s.now, trunkInfoSample{
						minRTT:     s.lifeMin,
						recentRTT:  sample,
						received:   s.received,
						receivedOK: true})
			}
			if s.tuner.read.minRTT !=
				185*time.Millisecond {
				t.Errorf("cross %.0f churn %v: baseline %v",
					crossWin, churn, s.tuner.read.minRTT)
			}
			if s.tuner.read.expiries != 0 {
				t.Errorf("cross %.0f churn %v: %d expiries",
					crossWin, churn, s.tuner.read.expiries)
			}
			if s.tuner.read.level > 96<<10 {
				t.Errorf("cross %.0f churn %v: level %d",
					crossWin, churn, s.tuner.read.level)
			}
			if s.tuner.read.probes > 30 {
				t.Errorf("cross %.0f churn %v: %d probes",
					crossWin, churn, s.tuner.read.probes)
			}
		}
	}
}

// Sample jitter of plus or minus 30ms around the
// standing sample, smoothed as an estimator shows it,
// neither expires the baseline nor taxes the tail.
func TestTunerPhysicalJitter30(t *testing.T) {
	for _, tc := range []struct {
		prop time.Duration
		link float64
	}{
		{150 * time.Millisecond, 200_000},
		{185 * time.Millisecond, 400_000},
		{400 * time.Millisecond, 100_000},
	} {
		for seed := int64(1); seed <= 3; seed++ {
			s := newTunerQueueSim(tc.prop, tc.link,
				10_000_000)
			rng := rand.New(rand.NewSource(seed))
			srtt := tc.prop
			sum, n := 0.0, 0
			for i := 0; i < 3600; i++ {
				usable := float64(trunkWindowClamp(
					s.tuner.read.level))
				rate := tc.link
				if capRate := usable /
					tc.prop.Seconds(); capRate < rate {
					rate = capRate
				}
				trueRTT := tc.prop
				if rate == tc.link &&
					usable > tc.link*tc.prop.Seconds() {
					trueRTT = time.Duration(
						usable / tc.link *
							float64(time.Second))
				}
				target := trueRTT + time.Duration(
					(rng.Float64()*60-30)*
						float64(time.Millisecond))
				srtt += (target - srtt) / 4
				appRate := rate *
					(1 + 0.1*(2*rng.Float64()-1))
				s.now = s.now.Add(200 * time.Millisecond)
				s.received += uint64(rate * 0.2 *
					(1 + 0.05*(2*rng.Float64()-1)))
				s.tuner.observeAtSample(nil,
					int(appRate*0.2), false,
					s.now, trunkInfoSample{
						minRTT:     s.lifeMin,
						recentRTT:  srtt,
						received:   s.received,
						receivedOK: true})
				if i >= 600 {
					sum += rate
					n++
				}
			}
			if tail := sum / float64(n); tail <
				tc.link*0.97 {
				t.Errorf("prop %v link %.0f seed %d: "+
					"tail %.0f level %d base %v probes %d",
					tc.prop, tc.link, seed, tail,
					s.tuner.read.level,
					s.tuner.read.minRTT,
					s.tuner.read.probes)
			}
			if s.tuner.read.minRTT != tc.prop {
				t.Errorf("prop %v link %.0f seed %d: "+
					"baseline %v", tc.prop, tc.link, seed,
					s.tuner.read.minRTT)
			}
			if s.tuner.read.probes > 70 {
				t.Errorf("prop %v link %.0f seed %d: "+
					"%d probes", tc.prop, tc.link, seed,
					s.tuner.read.probes)
			}
		}
	}
}
