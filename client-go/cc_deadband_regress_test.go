package main

import (
	"testing"
	"time"
)

// A moderate route lengthening under saturation must
// not seal the rate: the trough excess sits above the
// queue target, so the cap and drain pacing bind, and
// the baseline must still learn the new propagation
// delay instead of the estimate spiralling down
// against the stale baseline. Sweep the excess range
// between the queue target and the old suspect
// threshold across propagation delays and link rates.
func TestCCLengtheningDeadBandSweep(t *testing.T) {
	for _, prop := range []time.Duration{
		80 * time.Millisecond,
		185 * time.Millisecond,
		400 * time.Millisecond,
		700 * time.Millisecond,
	} {
		for _, delta := range []time.Duration{
			30 * time.Millisecond,
			45 * time.Millisecond,
			60 * time.Millisecond,
			100 * time.Millisecond,
			150 * time.Millisecond,
		} {
			out := runCCSimCfg(t, ccSimCfg{
				seconds: 90, prop: prop, link: 400_000,
				changes: []ccSimChange{
					{atSec: 30, prop: prop + delta,
						demand: -1},
				},
			})
			if out.rate < 0.9*400_000 {
				t.Errorf("prop %v +%v: tail rate %.0f, "+
					"want >= 90%% of link",
					prop, delta, out.rate)
			}
			if out.minRTT < prop+delta-40*time.Millisecond ||
				out.minRTT > prop+delta+40*time.Millisecond {
				t.Errorf("prop %v +%v: baseline %v, "+
					"want within 40ms of %v",
					prop, delta, out.minRTT, prop+delta)
			}
			if out.queueAvg > 80*time.Millisecond {
				t.Errorf("prop %v +%v: tail queue avg %v",
					prop, delta, out.queueAvg)
			}
		}
	}
	for _, link := range []float64{50_000, 2_000_000} {
		for _, delta := range []time.Duration{
			30 * time.Millisecond,
			45 * time.Millisecond,
			100 * time.Millisecond,
		} {
			out := runCCSimCfg(t, ccSimCfg{
				seconds: 90, prop: 185 * time.Millisecond,
				link: link,
				changes: []ccSimChange{
					{atSec: 30,
						prop:   185*time.Millisecond + delta,
						demand: -1},
				},
			})
			if out.rate < 0.9*link {
				t.Errorf("link %.0f +%v: tail rate %.0f, "+
					"want >= 90%% of link",
					link, delta, out.rate)
			}
			want := 185*time.Millisecond + delta
			if out.minRTT < want-40*time.Millisecond ||
				out.minRTT > want+40*time.Millisecond {
				t.Errorf("link %.0f +%v: baseline %v, "+
					"want within 40ms of %v",
					link, delta, out.minRTT, want)
			}
		}
	}
}

// Cross traffic arriving after a clean phase holds a
// standing queue the drain cannot move. The share
// must not seal at the floor window the stale
// baseline admits: buying share a step at a time is
// the intended trade, sealing at a trickle is not.
func TestCCCrossOnsetShare(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 240, prop: 185 * time.Millisecond,
		link: 400_000,
		changes: []ccSimChange{
			{atSec: 30, demand: -1, cross: 150_000},
		},
	})
	if out.rate < 0.4*400_000 {
		t.Fatalf("cross onset tail rate %.0f, want "+
			">= 40%% of link", out.rate)
	}
	if out.queueAvg > 800*time.Millisecond {
		t.Fatalf("cross onset tail queue avg %v, "+
			"want bounded", out.queueAvg)
	}
}

// Repeated share-buying re-baselines must not absorb
// a standing cross queue without bound: over a long
// run the baseline and the queue stop rising instead
// of ratcheting step by step.
func TestCCCrossRatchetBoundedLongRun(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 600, prop: 185 * time.Millisecond,
		link: 400_000,
		changes: []ccSimChange{
			{atSec: 30, demand: -1, cross: 150_000},
		},
	})
	if out.rate < 0.35*400_000 {
		t.Fatalf("long cross tail rate %.0f, want "+
			">= 35%% of link", out.rate)
	}
	if out.minRTT > 700*time.Millisecond {
		t.Fatalf("long cross baseline %v absorbed "+
			"past 700ms", out.minRTT)
	}
	if out.queueAvg > 800*time.Millisecond {
		t.Fatalf("long cross tail queue avg %v",
			out.queueAvg)
	}
	avgQ := func(from, to int) time.Duration {
		var sum time.Duration
		n := 0
		for s := from; s < to && s < len(out.queueBySec); s++ {
			if out.queueBySec[s] > 0 {
				sum += out.queueBySec[s]
				n++
			}
		}
		if n == 0 {
			return 0
		}
		return sum / time.Duration(n)
	}
	if late, early := avgQ(540, 600), avgQ(420, 480); late >
		early+150*time.Millisecond {
		t.Fatalf("queue still rising: %v at 420-480s, "+
			"%v at 540-600s", early, late)
	}
}

// A route that lengthens, is learned, and shortens
// back must shed the learned baseline: the queue
// must not stand at the lengthened delay's allowance
// and the baseline must return near propagation.
func TestCCLengthenShortenDrains(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 240, prop: 185 * time.Millisecond,
		link: 400_000,
		changes: []ccSimChange{
			{atSec: 30, prop: 700 * time.Millisecond,
				demand: -1},
			{atSec: 120, prop: 185 * time.Millisecond,
				demand: -1},
		},
	})
	if out.rate < 0.9*400_000 {
		t.Fatalf("shortened tail rate %.0f, want "+
			">= 90%% of link", out.rate)
	}
	if out.queueAvg > 120*time.Millisecond {
		t.Fatalf("shortened tail queue avg %v, want "+
			"< 120ms", out.queueAvg)
	}
	if out.minRTT > 260*time.Millisecond {
		t.Fatalf("shortened baseline %v stuck high",
			out.minRTT)
	}
}

// A deep cross window on a slow link: the cross
// window alone stands about 1.8s of queue at this
// rate, so the bound is a usable share at a queue
// near that floor instead of a trickle behind
// seconds of absorbed baseline. The baseline must
// not absorb the cross queue either.
func TestCCDeepCrossSlowLink(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 240, prop: 185 * time.Millisecond,
		link: 50_000,
		changes: []ccSimChange{
			{atSec: 30, demand: -1, cross: 100_000},
		},
	})
	if out.rate < 0.2*50_000 {
		t.Fatalf("deep cross slow tail rate %.0f, "+
			"want >= 20%% of link", out.rate)
	}
	if out.queueAvg > 2600*time.Millisecond {
		t.Fatalf("deep cross slow tail queue avg %v, "+
			"want <= 2.6s", out.queueAvg)
	}
	if out.minRTT > 800*time.Millisecond {
		t.Fatalf("deep cross slow baseline %v absorbed "+
			"the cross queue", out.minRTT)
	}
}

// Extreme jitter shapes are not queueing: a heavy
// exponential mean, wide symmetric jitter, and a
// short path with jitter several times its
// propagation delay must hold throughput with a
// bounded queue and an estimate near the link.
func TestCCJitterExtremes(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  ccSimCfg
	}{
		{"exp300", ccSimCfg{
			prop:       185 * time.Millisecond,
			jitterMean: 300 * time.Millisecond}},
		{"sym150", ccSimCfg{
			prop:      185 * time.Millisecond,
			jitterSym: 150 * time.Millisecond}},
		{"prop20exp30", ccSimCfg{
			prop:       20 * time.Millisecond,
			jitterMean: 30 * time.Millisecond}},
	} {
		cfg := tc.cfg
		cfg.seconds = 90
		cfg.link = 400_000
		out := runCCSimCfg(t, cfg)
		if out.rate < 0.85*400_000 {
			t.Errorf("%s: rate %.0f, want >= 85%%",
				tc.name, out.rate)
		}
		if out.queueAvg > 120*time.Millisecond {
			t.Errorf("%s: queue avg %v, want "+
				"<= 120ms", tc.name, out.queueAvg)
		}
		if out.bwEst > 1.6*400_000 {
			t.Errorf("%s: bwEst %.0f inflated past "+
				"1.6x link", tc.name, out.bwEst)
		}
	}
}

// Fast clean paths are not throttled by the delay
// control: a short-delay multi-megabyte path and a
// 185ms fast path both serve the link rate in the
// tail with bounded queue.
func TestCCFastCleanPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		prop time.Duration
		link float64
	}{
		{"local20ms30MB", 20 * time.Millisecond, 30_000_000},
		{"local5ms40MB", 5 * time.Millisecond, 40_000_000},
		{"185ms5MB", 185 * time.Millisecond, 5_000_000},
	} {
		out := runCCSimCfg(t, ccSimCfg{
			seconds: 60, prop: tc.prop, link: tc.link,
		})
		if out.rate < 0.95*tc.link {
			t.Errorf("%s: tail rate %.0f, want "+
				">= 95%% of link", tc.name, out.rate)
		}
		if out.queueAvg > 80*time.Millisecond {
			t.Errorf("%s: queue avg %v, want "+
				"<= 80ms", tc.name, out.queueAvg)
		}
	}
}

// A very long propagation path reaches full rate
// promptly at startup: the probe gain and estimate
// rise must not crawl for minutes at a 1.5s delay.
func TestCCLongPropStartup(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 120, prop: 1500 * time.Millisecond,
		link: 400_000,
	})
	if out.rate < 0.9*400_000 {
		t.Fatalf("prop1500 tail rate %.0f, want "+
			">= 90%% of link", out.rate)
	}
	reached := -1
	for s := 0; s+5 <= 60; s++ {
		sum := 0.0
		for i := 0; i < 5; i++ {
			sum += out.rateBySec[s+i]
		}
		if sum/5 >= 0.85*400_000 {
			reached = s
			break
		}
	}
	if reached < 0 {
		t.Fatalf("prop1500: no 85%% 5s span within "+
			"60s; rates %v", out.rateBySec[:61])
	}
}
