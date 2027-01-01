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
		s.tuner.level = 48 << 10
		for i := 0; i < 3000; i++ {
			usable := float64(
				trunkWindowClamp(s.tuner.level))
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
			s.tuner.observeAt(nil, int(rate*0.2),
				s.now, trunkInfoSample{
					minRTT:     s.lifeMin,
					recentRTT:  recent,
					received:   s.received,
					receivedOK: true})
		}
		if s.tuner.expiries != 0 ||
			s.tuner.minRTT != 185*time.Millisecond {
			t.Fatalf("cross %.0f: baseline %v "+
				"expiries %d level %d", cross,
				s.tuner.minRTT, s.tuner.expiries,
				s.tuner.level)
		}
		if s.tuner.level > 64<<10 {
			t.Fatalf("cross %.0f: level %d ratcheted",
				cross, s.tuner.level)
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
	// Settled sizing no longer overshoots into a
	// queue verdict on this route, so stand the
	// verdict the test is about explicitly.
	s.tuner.level = 40960
	s.tuner.queueUntil = s.now.Add(5 * time.Minute)
	s.tuner.queueSince = s.now.Add(-time.Minute)
	s.tuner.queueLevel = trunkBufLevelUp(s.tuner.level)
	s.tuner.queueRate = 200_000
	s.tuner.queueRecent = 307 * time.Millisecond
	s.tuner.queueCap = true
	s.tuner.queueDrain = true
	if !s.now.Before(s.tuner.queueUntil) {
		t.Fatalf("no queue gate standing, level %d "+
			"baseline %v", s.tuner.level, s.tuner.minRTT)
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
			"baseline %v", recovered, s.tuner.level,
			s.tuner.minRTT)
	}
}
