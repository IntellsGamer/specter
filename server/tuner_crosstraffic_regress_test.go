package main

import (
	"testing"
	"time"
)

// Cross-traffic standing in the same queue inflates
// the sample past what this window alone explains:
// the product sits above the ambiguous band, where
// persistence expiry used to ratchet the baseline
// through the queue. The route probe must judge it
// instead, and its queue verdict must hold.
func TestTunerCrossTrafficNoRatchet(t *testing.T) {
	for _, cross := range []float64{20_000, 40_000} {
		s := newTunerQueueSim(185*time.Millisecond,
			200_000, 10_000_000)
		dir := &s.tuner.read
		dir.level = 48 << 10
		for i := 0; i < 3000; i++ {
			usable := float64(
				trunkWindowClamp(dir.level))
			rate := 200_000.0
			if capRate := usable /
				s.prop.Seconds(); capRate < rate {
				rate = capRate
			}
			recent := time.Duration(
				(usable + cross) / 200_000 *
					float64(time.Second))
			if recent < s.prop {
				recent = s.prop
			}
			s.now = s.now.Add(200 * time.Millisecond)
			s.received += uint64(rate * 0.2)
			s.tuner.observeAtSample(nil,
				int(rate*0.2), false, s.now,
				trunkInfoSample{
					minRTT:     s.lifeMin,
					recentRTT:  recent,
					received:   s.received,
					receivedOK: true})
		}
		if dir.expiries != 0 ||
			dir.minRTT != 185*time.Millisecond {
			t.Fatalf("cross %.0f: baseline %v "+
				"expiries %d level %d", cross,
				dir.minRTT, dir.expiries, dir.level)
		}
		if dir.level > 64<<10 {
			t.Fatalf("cross %.0f: level %d ratcheted",
				cross, dir.level)
		}
	}
}

// A moderate route change behind a standing queue
// gate is learned within seconds: the rate falls
// past the invalid bound even though the verdict
// still explains the window for capping.
func TestTunerQueueGateModerateChange(t *testing.T) {
	s := newTunerQueueSim(185*time.Millisecond,
		200_000, 10_000_000)
	s.run(120)
	dir := &s.tuner.read
	if !s.now.Before(dir.queueUntil) {
		t.Fatalf("no queue gate standing, level %d "+
			"baseline %v", dir.level, dir.minRTT)
	}
	s.prop = 300 * time.Millisecond
	recovered := -1.0
	for i := 0; i < 50; i++ {
		if rate := s.step(); recovered < 0 &&
			rate >= 190_000 {
			recovered = float64(i+1) * 0.2
		}
	}
	if recovered < 0 || recovered > 10 {
		t.Fatalf("recovered after %.1fs level %d "+
			"baseline %v", recovered, dir.level,
			dir.minRTT)
	}
}
