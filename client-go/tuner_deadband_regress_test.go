package main

import (
	"testing"
	"time"
)

// A route that lengthens, is learned, and shortens
// back must shed the learned baseline and level:
// the standing queue after shortening returns near
// the target instead of standing at the lengthened
// delay's allowance, and the baseline returns near
// propagation within two minutes.
func TestTunerLengthenShortenDrains(t *testing.T) {
	s := newTunerQueueSim(
		185*time.Millisecond, 400_000, 10_000_000)
	s.run(60)
	s.prop = 700 * time.Millisecond
	s.run(120)
	s.prop = 185 * time.Millisecond
	avg := tunerTailAvg(s, 120)
	if avg < 400_000*0.97 {
		t.Fatalf("shortened tail %.0f, want >= 97%%", avg)
	}
	if s.tuner.minRTT > 260*time.Millisecond {
		t.Fatalf("shortened baseline %v stuck high",
			s.tuner.minRTT)
	}
	// Standing queue from the usable window past
	// the link BDP at the shortened delay.
	usable := float64(trunkWindowClamp(s.tuner.level))
	queue := usable/400_000 - 0.185
	if queue > 0.120 {
		t.Fatalf("shortened standing queue %.0fms, "+
			"want < 120ms (level %d base %v)",
			queue*1000, s.tuner.level, s.tuner.minRTT)
	}
}

// A saturated route lengthening into the mid range
// recovers to the link rate: the level grows to
// the new want instead of sealing under it.
func TestTunerLengthen300Recovers(t *testing.T) {
	for _, prop := range []time.Duration{
		210 * time.Millisecond,
		260 * time.Millisecond,
		300 * time.Millisecond,
		350 * time.Millisecond,
	} {
		s := newTunerQueueSim(
			185*time.Millisecond, 400_000, 10_000_000)
		s.run(60)
		s.prop = prop
		avg := tunerTailAvg(s, 120)
		if avg < 400_000*0.97 {
			t.Errorf("prop %v: tail %.0f, want >= 97%% "+
				"(level %d base %v)", prop, avg,
				s.tuner.level, s.tuner.minRTT)
		}
	}
}
