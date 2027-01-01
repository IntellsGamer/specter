package main

import (
	"testing"
	"time"
)

// Route flap matrix: a lengthening the tuner
// learns, then a return to the short route, drains
// the standing queue under 120ms within thirty
// seconds at full rate and does not regrow it,
// across link rates and flap depths.
func TestTunerGateFlapMatrix(t *testing.T) {
	for _, tc := range []struct {
		short, long time.Duration
		link        float64
	}{
		{185 * time.Millisecond, 700 * time.Millisecond, 200_000},
		{185 * time.Millisecond, 700 * time.Millisecond, 100_000},
		{185 * time.Millisecond, 500 * time.Millisecond, 400_000},
		{185 * time.Millisecond, 500 * time.Millisecond, 100_000},
		{50 * time.Millisecond, 200 * time.Millisecond, 400_000},
		{50 * time.Millisecond, 200 * time.Millisecond, 100_000},
	} {
		s := newTunerFluidSim(tc.short, tc.link, 10_000_000)
		s.run(45)
		s.prop = tc.long
		s.run(60)
		s.prop = tc.short
		drained := -1.0
		for i := 0; i < 150; i++ {
			s.step()
			if drained < 0 &&
				s.queueDelay() < 120*time.Millisecond {
				drained = float64(i+1) * 0.2
			}
		}
		maxQ := time.Duration(0)
		sum := 0.0
		for i := 0; i < 150; i++ {
			sum += s.step()
			if q := s.queueDelay(); q > maxQ {
				maxQ = q
			}
		}
		t.Logf("flap %v->%v->%v link %.0f drained %.1fs "+
			"queue %v maxQ %v level %d baseline %v rate %.0f",
			tc.short, tc.long, tc.short, tc.link, drained,
			s.queueDelay(), maxQ, s.tuner.level,
			s.tuner.minRTT, sum/150)
		if drained < 0 || drained > 30 {
			t.Errorf("flap %v->%v link %.0f: queue %v "+
				"after 30s level %d baseline %v",
				tc.short, tc.long, tc.link, s.queueDelay(),
				s.tuner.level, s.tuner.minRTT)
		}
		if maxQ > 150*time.Millisecond {
			t.Errorf("flap %v->%v link %.0f: queue regrew "+
				"to %v level %d baseline %v",
				tc.short, tc.long, tc.link, maxQ,
				s.tuner.level, s.tuner.minRTT)
		}
		if avg := sum / 150; avg < tc.link*0.97 {
			t.Errorf("flap %v->%v link %.0f: tail rate %.0f",
				tc.short, tc.long, tc.link, avg)
		}
	}
}
