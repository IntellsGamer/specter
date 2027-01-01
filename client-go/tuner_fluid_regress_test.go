package main

import (
	"testing"
	"time"
)

// Fluid-queue closed loop: a bottleneck queue is
// integrated in small steps from window-clocked
// arrivals, and the reported sample is an EWMA of
// the true round trip, so a route change reaches
// the tuner through a rising or falling sample
// while the queue state moves with the level,
// instead of teleporting to its new value. The
// algebraic sims cannot express a verdict armed
// mid-transition, which is where a route probe
// can seal its own collapsed rate into a gate.
type tunerFluidSim struct {
	tuner    trunkBufTuner
	now      time.Time
	received uint64
	lifeMin  time.Duration
	prop     time.Duration
	link     float64
	demand   float64
	crossWin float64
	queue    float64
	srtt     time.Duration
	rate     float64
}

func newTunerFluidSim(prop time.Duration, link,
	demand float64) *tunerFluidSim {
	s := &tunerFluidSim{now: time.Now(), lifeMin: prop,
		prop: prop, link: link, demand: demand, srtt: prop}
	s.tuner.level = trunkBufMin
	s.tuner.observeAt(nil, 0, s.now,
		trunkInfoSample{minRTT: prop, recentRTT: prop})
	return s
}

// step advances one 200ms tuner window in 10ms fluid
// steps and returns the delivered rate over it.
func (s *tunerFluidSim) step() float64 {
	if s.prop < s.lifeMin {
		s.lifeMin = s.prop
	}
	const dt = 0.01
	delivered := 0.0
	for i := 0; i < 20; i++ {
		usable := float64(trunkWindowClamp(s.tuner.level))
		trueRTT := s.prop + time.Duration(
			s.queue/s.link*float64(time.Second))
		own := s.demand
		if capRate := usable / trueRTT.Seconds(); capRate < own {
			own = capRate
		}
		cross := 0.0
		if s.crossWin > 0 {
			cross = s.crossWin / trueRTT.Seconds()
		}
		arrival := own + cross
		service := s.link
		if s.queue <= 0 && arrival < service {
			service = arrival
		}
		s.queue += (arrival - service) * dt
		if s.queue < 0 {
			s.queue = 0
		}
		if arrival > 0 {
			delivered += service * own / arrival * dt
		}
		// ACK-clocked EWMA: many samples per window,
		// each moving the estimate toward the true
		// round trip, at a time constant of a few
		// hundred milliseconds, so a transition
		// sample is still moving when the first
		// windows close.
		s.srtt += (trueRTT - s.srtt) / 40
	}
	s.rate = delivered / 0.2
	s.now = s.now.Add(200 * time.Millisecond)
	s.received += uint64(delivered)
	s.tuner.observeAt(nil, int(delivered), s.now,
		trunkInfoSample{
			minRTT: s.lifeMin, recentRTT: s.srtt,
			received: s.received, receivedOK: true})
	return s.rate
}

func (s *tunerFluidSim) run(seconds float64) float64 {
	rate := 0.0
	for i := 0; i < int(seconds*5); i++ {
		rate = s.step()
	}
	return rate
}

func (s *tunerFluidSim) queueDelay() time.Duration {
	return time.Duration(s.queue / s.link *
		float64(time.Second))
}

// A large demand-limited lengthening recovers to
// demand within 30 seconds: the probe armed while
// the sample is still rising must not gate on its
// own collapsed rate for minutes.
func TestTunerFluidLengtheningRecovers(t *testing.T) {
	s := newTunerFluidSim(185*time.Millisecond,
		10_000_000, 400_000)
	s.run(60)
	s.prop = 700 * time.Millisecond
	recovered := -1.0
	for i := 0; i < 150; i++ {
		if rate := s.step(); recovered < 0 &&
			rate >= 400_000*0.97 {
			recovered = float64(i+1) * 0.2
		}
	}
	if recovered < 0 || recovered > 30 {
		t.Fatalf("recovered after %.1fs rate %.0f "+
			"level %d baseline %v", recovered, s.rate,
			s.tuner.level, s.tuner.minRTT)
	}
	if s.tuner.minRTT < 630*time.Millisecond ||
		s.tuner.minRTT > 770*time.Millisecond {
		t.Fatalf("baseline %v, want near 700ms",
			s.tuner.minRTT)
	}
	if avg := s.run(60); avg < 400_000*0.97 {
		t.Fatalf("tail rate %.0f level %d", avg,
			s.tuner.level)
	}
}

// A large shortening drains its standing queue
// under 120ms within 60 seconds at full rate,
// instead of holding the long route's level and
// queue behind a verdict gate.
func TestTunerFluidShorteningDrainsQueue(t *testing.T) {
	s := newTunerFluidSim(1000*time.Millisecond,
		400_000, 10_000_000)
	s.run(120)
	s.prop = 185 * time.Millisecond
	s.run(60)
	if q := s.queueDelay(); q > 120*time.Millisecond {
		t.Fatalf("queue %v after 60s level %d "+
			"baseline %v", q, s.tuner.level,
			s.tuner.minRTT)
	}
	if s.rate < 400_000*0.97 {
		t.Fatalf("rate %.0f level %d", s.rate,
			s.tuner.level)
	}
	if s.tuner.minRTT != 185*time.Millisecond {
		t.Fatalf("baseline %v, want 185ms",
			s.tuner.minRTT)
	}
}

// A clean saturated path serves the link rate with
// a tail queue under 120ms wherever the floor
// window itself can: a probe excursion the verdict
// judged at a held rate is not floored back up to
// its own standing queue.
func TestTunerFluidCleanGridTailQueue(t *testing.T) {
	for _, prop := range []time.Duration{
		100, 150, 185, 250, 400, 700,
	} {
		for _, link := range []float64{
			50_000, 100_000, 200_000, 400_000, 1_000_000,
		} {
			floorQueue := time.Duration(
				float64(trunkWindowClamp(trunkBufMin))/
					link*float64(time.Second)) -
				prop*time.Millisecond
			if floorQueue > 120*time.Millisecond {
				continue
			}
			s := newTunerFluidSim(
				prop*time.Millisecond, link, 10_000_000)
			s.run(60)
			sum, maxQ := 0.0, time.Duration(0)
			for i := 0; i < 300; i++ {
				sum += s.step()
				if q := s.queueDelay(); q > maxQ {
					maxQ = q
				}
			}
			if avg := sum / 300; avg < link*0.97 {
				t.Errorf("prop %v link %.0f: tail %.0f "+
					"level %d baseline %v",
					prop*time.Millisecond, link, avg,
					s.tuner.level, s.tuner.minRTT)
			}
			if maxQ > 120*time.Millisecond {
				t.Errorf("prop %v link %.0f: tail queue "+
					"%v level %d", prop*time.Millisecond,
					link, maxQ, s.tuner.level)
			}
			if s.tuner.minRTT != prop*time.Millisecond {
				t.Errorf("prop %v link %.0f: baseline %v",
					prop*time.Millisecond, link,
					s.tuner.minRTT)
			}
		}
	}
}

// Constant cross traffic holding a deep standing
// queue does not collapse this window's share to
// the floor: slow share probes under the stable
// window-capped excess buy rate back while the
// baseline stands.
func TestTunerFluidCrossTrafficShare(t *testing.T) {
	s := newTunerFluidSim(185*time.Millisecond,
		400_000, 10_000_000)
	s.crossWin = 100_000
	s.run(180)
	if s.rate < 140_000 {
		t.Fatalf("share rate %.0f level %d baseline %v "+
			"probes %d", s.rate, s.tuner.level,
			s.tuner.minRTT, s.tuner.probes)
	}
	if s.tuner.minRTT != 185*time.Millisecond ||
		s.tuner.expiries != 0 {
		t.Fatalf("baseline %v expiries %d",
			s.tuner.minRTT, s.tuner.expiries)
	}
	if excess := s.srtt - s.prop; excess >
		300*time.Millisecond {
		t.Fatalf("sample excess %v level %d", excess,
			s.tuner.level)
	}
}

// A very slow link dwells at or under the floor:
// the route probe does not cycle one level up
// inside its suppression, taxing the queue on
// every cycle, and the proven-slow drain steps
// under the floor only a bounded number of times.
func TestTunerFluidSlowLinkFloorDwell(t *testing.T) {
	s := newTunerFluidSim(185*time.Millisecond,
		10_000, 10_000_000)
	floorSteps, steps := 0, 0
	for i := 0; i < 600*5; i++ {
		s.step()
		steps++
		if s.tuner.level <= trunkBufMin {
			floorSteps++
		}
	}
	if frac := float64(floorSteps) / float64(steps); frac < 0.95 {
		t.Fatalf("floor dwell %.1f%% level %d",
			frac*100, s.tuner.level)
	}
	if s.tuner.probes > 12 {
		t.Fatalf("%d probes in 600s at the floor",
			s.tuner.probes)
	}
	if s.tuner.minRTT != 185*time.Millisecond {
		t.Fatalf("baseline %v, want 185ms",
			s.tuner.minRTT)
	}
}

// A clean 185ms path at multi-MB/s link rates
// reaches its BDP level and serves the link
// without a standing queue or cycling shrink; at
// a link past the ceiling window the level stands
// at the ceiling.
func TestTunerFluidMux185(t *testing.T) {
	for _, tc := range []struct {
		link     float64
		minLevel int
		minRate  float64
	}{
		{2_000_000, 320 << 10, 2_000_000 * 0.97},
		{4_500_000, 640 << 10, 4_500_000 * 0.97},
		{10_000_000, trunkBufMax, 7_000_000},
	} {
		s := newTunerFluidSim(185*time.Millisecond,
			tc.link, 100_000_000)
		s.run(60)
		sum, minLevel := 0.0, trunkBufMax
		for i := 0; i < 1200; i++ {
			sum += s.step()
			if s.tuner.level < minLevel {
				minLevel = s.tuner.level
			}
		}
		if avg := sum / 1200; avg < tc.minRate {
			t.Errorf("link %.0f: tail rate %.0f level %d",
				tc.link, avg, s.tuner.level)
		}
		if minLevel < tc.minLevel {
			t.Errorf("link %.0f: tail level fell to %d, "+
				"want at least %d", tc.link, minLevel,
				tc.minLevel)
		}
		if q := s.queueDelay(); q > 120*time.Millisecond {
			t.Errorf("link %.0f: queue %v level %d",
				tc.link, q, s.tuner.level)
		}
		if s.tuner.minRTT != 185*time.Millisecond {
			t.Errorf("link %.0f: baseline %v", tc.link,
				s.tuner.minRTT)
		}
	}
}

// Deep constant cross windows do not collapse the
// share: stable excess at any depth earns share
// probes on a cadence scaled to the depth, the
// baseline stands, and the tail rate holds a
// usable fraction of the fair share.
func TestTunerFluidDeepCrossShare(t *testing.T) {
	for _, crossWin := range []float64{
		75_000, 150_000, 200_000, 400_000,
	} {
		s := newTunerFluidSim(185*time.Millisecond,
			400_000, 10_000_000)
		s.crossWin = crossWin
		s.run(180)
		sum := 0.0
		for i := 0; i < 150; i++ {
			sum += s.step()
		}
		if avg := sum / 150; avg < 80_000 {
			t.Errorf("cross %.0f: tail rate %.0f level %d "+
				"baseline %v queue %v", crossWin, avg,
				s.tuner.level, s.tuner.minRTT,
				s.queueDelay())
		}
		if s.tuner.minRTT != 185*time.Millisecond {
			t.Errorf("cross %.0f: baseline %v ratcheted",
				crossWin, s.tuner.minRTT)
		}
	}
}

// A link-rate collapse drains its queue fast: the
// level shrinks toward the new BDP within seconds
// and never probes up while the measured rate is
// still falling through the collapse.
func TestTunerFluidRateCollapseDrains(t *testing.T) {
	s := newTunerFluidSim(185*time.Millisecond,
		400_000, 10_000_000)
	s.run(60)
	s.link = 50_000
	maxLevel := s.tuner.level
	drained := -1.0
	for i := 0; i < 150; i++ {
		s.step()
		if s.tuner.level > maxLevel {
			maxLevel = s.tuner.level
		}
		if drained < 0 &&
			s.queueDelay() < 500*time.Millisecond {
			drained = float64(i+1) * 0.2
		}
	}
	if drained < 0 || drained > 10 {
		t.Fatalf("queue %v after collapse, drained at "+
			"%.1fs level %d maxLevel %d",
			s.queueDelay(), drained, s.tuner.level,
			maxLevel)
	}
	if s.rate < 50_000*0.9 {
		t.Fatalf("tail rate %.0f level %d", s.rate,
			s.tuner.level)
	}
}

// Demand-limited lengthening recovers to demand
// at any demand level: persistence of the excess,
// not the demand rate, arms the route evidence.
func TestTunerFluidDemandLengthening(t *testing.T) {
	for _, tc := range []struct {
		prop, newProp time.Duration
		demand        float64
	}{
		{185 * time.Millisecond, 700 * time.Millisecond,
			50_000},
		{400 * time.Millisecond, 700 * time.Millisecond,
			400_000},
	} {
		s := newTunerFluidSim(tc.prop, 10_000_000,
			tc.demand)
		s.run(60)
		s.prop = tc.newProp
		recovered := -1.0
		for i := 0; i < 300; i++ {
			if rate := s.step(); recovered < 0 &&
				rate >= tc.demand*0.97 {
				recovered = float64(i+1) * 0.2
			}
		}
		if recovered < 0 || recovered > 30 {
			t.Errorf("demand %.0f %v->%v: recovered "+
				"%.1fs rate %.0f level %d baseline %v",
				tc.demand, tc.prop, tc.newProp,
				recovered, s.rate, s.tuner.level,
				s.tuner.minRTT)
		}
		if avg := s.run(30); avg < tc.demand*0.97 {
			t.Errorf("demand %.0f: tail rate %.0f "+
				"level %d", tc.demand, avg,
				s.tuner.level)
		}
	}
}

// Clean-path tail queue average stays near the
// sizing allowance across propagation delays and
// slow links, at full link rate.
func TestTunerFluidCleanQueueAverage(t *testing.T) {
	for _, tc := range []struct {
		prop time.Duration
		link float64
		maxQ time.Duration
	}{
		{185 * time.Millisecond, 400_000,
			50 * time.Millisecond},
		{1000 * time.Millisecond, 400_000,
			110 * time.Millisecond},
		{185 * time.Millisecond, 50_000,
			110 * time.Millisecond},
		{185 * time.Millisecond, 25_000,
			155 * time.Millisecond},
	} {
		s := newTunerFluidSim(tc.prop, tc.link,
			10_000_000)
		s.run(60)
		sum, qSum := 0.0, time.Duration(0)
		for i := 0; i < 300; i++ {
			sum += s.step()
			qSum += s.queueDelay()
		}
		if avg := sum / 300; avg < tc.link*0.97 {
			t.Errorf("prop %v link %.0f: tail rate %.0f "+
				"level %d", tc.prop, tc.link, avg,
				s.tuner.level)
		}
		if qAvg := qSum / 300; qAvg > tc.maxQ {
			t.Errorf("prop %v link %.0f: queue avg %v, "+
				"want <= %v level %d", tc.prop, tc.link,
				qAvg, tc.maxQ, s.tuner.level)
		}
		if s.tuner.minRTT != tc.prop {
			t.Errorf("prop %v link %.0f: baseline %v",
				tc.prop, tc.link, s.tuner.minRTT)
		}
	}
}

// Square-wave propagation and cross-traffic churn
// keep queue and baseline bounded: the level does
// not ratchet to the long phase or the churn peak
// and stand its queue there.
func TestTunerFluidSquareWaveAndChurn(t *testing.T) {
	s := newTunerFluidSim(185*time.Millisecond,
		400_000, 10_000_000)
	s.run(30)
	maxQ := time.Duration(0)
	for phase := 0; phase < 6; phase++ {
		if phase%2 == 0 {
			s.prop = 400 * time.Millisecond
		} else {
			s.prop = 185 * time.Millisecond
		}
		for i := 0; i < 100; i++ {
			s.step()
			if q := s.queueDelay(); q > maxQ {
				maxQ = q
			}
		}
	}
	if maxQ > 450*time.Millisecond {
		t.Errorf("square wave max queue %v level %d "+
			"baseline %v", maxQ, s.tuner.level,
			s.tuner.minRTT)
	}
	if s.tuner.minRTT > 450*time.Millisecond {
		t.Errorf("square wave baseline %v stuck high",
			s.tuner.minRTT)
	}
	c := newTunerFluidSim(185*time.Millisecond,
		400_000, 10_000_000)
	c.run(30)
	maxQ = 0
	for phase := 0; phase < 12; phase++ {
		if phase%2 == 0 {
			c.crossWin = 100_000
		} else {
			c.crossWin = 0
		}
		for i := 0; i < 50; i++ {
			c.step()
			if q := c.queueDelay(); q > maxQ {
				maxQ = q
			}
		}
	}
	if maxQ > 800*time.Millisecond {
		t.Errorf("cross churn max queue %v level %d "+
			"baseline %v", maxQ, c.tuner.level,
			c.tuner.minRTT)
	}
	if c.tuner.minRTT != 185*time.Millisecond {
		t.Errorf("cross churn baseline %v ratcheted",
			c.tuner.minRTT)
	}
}
