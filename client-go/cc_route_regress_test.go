package main

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// Generalized packet-level delay-CC simulation: a
// sender paced and window-capped by the real CC
// state, a FIFO bottleneck queue shared with an
// optional window-clocked cross flow, per-packet
// ACKs, and scheduled changes to propagation delay,
// link rate, jitter shape, and demand. Queue delay
// is measured at enqueue from the bottleneck
// departure clock, so route and rate changes reach
// the controller through the queue state instead of
// teleporting the RTT sample.
type ccSimCfg struct {
	seconds    float64
	prop       time.Duration
	link       float64 // bytes/sec
	demand     float64 // 0 = backlogged
	crossWin   float64 // bytes, 0 = none
	jitterMean time.Duration
	jitterSym  time.Duration
	// changes apply at atSec (sim seconds from start)
	changes []ccSimChange
	measure float64 // tail measure span, seconds
}

type ccSimChange struct {
	atSec  float64
	prop   time.Duration // 0 = keep
	link   float64       // 0 = keep
	demand float64       // -1 = keep, else set (0 = backlogged)
	cross  float64       // 0 = keep, else set cross window bytes
}

type ccSimOut struct {
	rate     float64
	queueAvg time.Duration
	queueMax time.Duration
	minRTT   time.Duration
	srtt     time.Duration
	bwEst    float64
	paceRate float64
	// rateBySec is delivered bytes in each sim second.
	rateBySec   []float64
	queueBySec  []time.Duration
	bwBySec     []float64
	minRTTBySec []time.Duration
}

func runCCSimCfg(t *testing.T, cfg ccSimCfg) ccSimOut {
	t.Helper()
	const pkt = 1200
	rng := rand.New(rand.NewSource(42))
	u := &udpSession{
		ceiling:  400e6 / 8,
		cwnd:     64 << 10,
		ssthresh: 1 << 30,
	}
	udpCCDelayCached.Store(true)
	start := time.Now()
	now := start
	end := start.Add(time.Duration(cfg.seconds *
		float64(time.Second)))
	measure := cfg.measure
	if measure <= 0 {
		measure = 20
	}
	measureFrom := end.Add(-time.Duration(measure *
		float64(time.Second)))
	prop, link, demand := cfg.prop, cfg.link, cfg.demand
	crossWin := cfg.crossWin
	type ackEvent struct {
		at    time.Time
		sent  time.Time
		cross bool
	}
	var acks []ackEvent
	var queueFree time.Time
	tokens := 0.0
	demandTokens := 0.0
	var lastRefill time.Time
	inflight := 0
	crossInflight := 0
	var delivered int64
	var queueSum time.Duration
	var queueN int
	var queueMax time.Duration
	secs := int(cfg.seconds) + 1
	rateBySec := make([]float64, secs)
	bwBySec := make([]float64, secs)
	minRTTBySec := make([]time.Duration, secs)
	queueSumSec := make([]time.Duration, secs)
	queueNSec := make([]int, secs)
	changeIdx := 0
	enqueue := func(cross bool) {
		depart := now
		if queueFree.After(depart) {
			depart = queueFree
		}
		queueDelay := depart.Sub(now)
		depart = depart.Add(time.Duration(
			float64(pkt) / link * float64(time.Second)))
		queueFree = depart
		ackAt := depart.Add(prop)
		if cfg.jitterMean > 0 {
			j := -math.Log(1-rng.Float64()) *
				float64(cfg.jitterMean)
			ackAt = ackAt.Add(time.Duration(j))
		}
		if cfg.jitterSym > 0 {
			j := (rng.Float64()*2 - 1) *
				float64(cfg.jitterSym)
			ackAt = ackAt.Add(time.Duration(j))
			if !ackAt.After(now.Add(time.Millisecond)) {
				ackAt = now.Add(time.Millisecond)
			}
		}
		acks = append(acks, ackEvent{at: ackAt,
			sent: now, cross: cross})
		if !cross {
			sec := int(now.Sub(start).Seconds())
			if sec >= 0 && sec < secs {
				queueSumSec[sec] += queueDelay
				queueNSec[sec]++
			}
			if now.After(measureFrom) {
				queueSum += queueDelay
				queueN++
				if queueDelay > queueMax {
					queueMax = queueDelay
				}
			}
		}
	}
	for now.Before(end) {
		elapsed := now.Sub(start).Seconds()
		for changeIdx < len(cfg.changes) &&
			cfg.changes[changeIdx].atSec <= elapsed {
			ch := cfg.changes[changeIdx]
			changeIdx++
			if ch.prop > 0 {
				prop = ch.prop
			}
			if ch.link > 0 && ch.link != link {
				// Recompute the departure clock from
				// the queued bytes at the new rate.
				if queueFree.After(now) {
					queued := queueFree.Sub(now).Seconds() *
						link
					queueFree = now.Add(time.Duration(
						queued / ch.link *
							float64(time.Second)))
				}
				link = ch.link
			}
			if ch.demand >= 0 {
				demand = ch.demand
				demandTokens = 0
			}
			if ch.cross > 0 {
				crossWin = ch.cross
			}
		}
		if !lastRefill.IsZero() {
			dt := now.Sub(lastRefill).Seconds()
			rate := u.paceRateLocked()
			tokens += dt * rate
			if burst := paceBurst(rate); tokens > burst {
				tokens = burst
			}
			if demand > 0 {
				demandTokens += dt * demand
				if demandTokens > 64<<10 {
					demandTokens = 64 << 10
				}
			}
		}
		lastRefill = now
		for {
			window := int(u.cwnd)
			if cap := u.ccInflightCapLocked(); cap > 0 &&
				cap < window {
				window = cap
			}
			if inflight+pkt > window || tokens < pkt {
				break
			}
			if demand > 0 && demandTokens < pkt {
				break
			}
			tokens -= pkt
			if demand > 0 {
				demandTokens -= pkt
			}
			inflight += pkt
			u.inflightByt = inflight
			u.backlogByt = 1 << 20
			if demand > 0 {
				u.backlogByt = int(demandTokens)
			}
			enqueue(false)
		}
		for crossWin > 0 &&
			float64(crossInflight+pkt) <= crossWin {
			crossInflight += pkt
			enqueue(true)
		}
		next := end
		for i := range acks {
			if acks[i].at.Before(next) {
				next = acks[i].at
			}
		}
		if tokens < pkt {
			if rate := u.paceRateLocked(); rate > 0 {
				at := now.Add(time.Duration(
					(float64(pkt) - tokens) / rate *
						float64(time.Second)))
				if at.Before(next) {
					next = at
				}
			}
		}
		if demand > 0 && demandTokens < pkt {
			at := now.Add(time.Duration(
				(float64(pkt) - demandTokens) / demand *
					float64(time.Second)))
			if at.Before(next) {
				next = at
			}
		}
		// Wake for the next scheduled change even if
		// no ACK or token event lands there.
		if changeIdx < len(cfg.changes) {
			at := start.Add(time.Duration(
				cfg.changes[changeIdx].atSec *
					float64(time.Second)))
			if at.After(now) && at.Before(next) {
				next = at
			}
		}
		if !next.After(now) {
			next = now.Add(time.Microsecond)
		}
		now = next
		kept := acks[:0]
		for _, ev := range acks {
			if ev.at.After(now) {
				kept = append(kept, ev)
				continue
			}
			if ev.cross {
				crossInflight -= pkt
				continue
			}
			inflight -= pkt
			if inflight < 0 {
				inflight = 0
			}
			u.inflightByt = inflight
			u.backlogByt = 1 << 20
			if demand > 0 {
				u.backlogByt = int(demandTokens)
			}
			rtt := ev.at.Sub(ev.sent)
			if u.srtt == 0 {
				u.srtt = rtt
				u.rttvar = rtt / 2
			} else {
				diff := u.srtt - rtt
				if diff < 0 {
					diff = -diff
				}
				u.rttvar = (3*u.rttvar + diff) / 4
				u.srtt = (7*u.srtt + rtt) / 8
			}
			u.ccSampleLocked(rtt, pkt, now)
			if u.cwnd < u.ssthresh {
				u.cwnd += pkt
			} else if u.cwnd > 0 {
				u.cwnd += float64(pkt) * 1200 / u.cwnd
			}
			sec := int(now.Sub(start).Seconds())
			if sec >= 0 && sec < secs {
				rateBySec[sec] += pkt
				bwBySec[sec] = u.ccBwEstLocked()
				minRTTBySec[sec] =
					u.ccMinRTTAtLocked(now)
			}
			if now.After(measureFrom) {
				delivered += pkt
			}
		}
		acks = kept
	}
	out := ccSimOut{
		rate:        float64(delivered) / measure,
		minRTT:      u.ccMinRTTAtLocked(now),
		srtt:        u.srtt,
		bwEst:       u.ccBwEstLocked(),
		paceRate:    u.paceRateLocked(),
		rateBySec:   rateBySec,
		bwBySec:     bwBySec,
		minRTTBySec: minRTTBySec,
		queueBySec:  make([]time.Duration, secs),
		queueMax:    queueMax,
	}
	if queueN > 0 {
		out.queueAvg = queueSum / time.Duration(queueN)
	}
	for i := range queueSumSec {
		if queueNSec[i] > 0 {
			out.queueBySec[i] = queueSumSec[i] /
				time.Duration(queueNSec[i])
		}
	}
	t.Logf("rate=%.0f queueAvg=%v queueMax=%v minRTT=%v "+
		"srtt=%v rttvar=%v bwEst=%.0f pace=%.0f cwnd=%.0f",
		out.rate, out.queueAvg, out.queueMax, out.minRTT,
		out.srtt, u.rttvar, out.bwEst, out.paceRate, u.cwnd)
	return out
}

// A route that lengthens under load re-baselines in
// seconds: the trough stands far above the old
// baseline, pacing drain does not move it, and the
// delivered rate must not seal at a trickle against
// the stale baseline.
func TestCCRouteLengtheningRebaselines(t *testing.T) {
	for _, prop := range []time.Duration{
		400 * time.Millisecond,
		700 * time.Millisecond,
	} {
		out := runCCSimCfg(t, ccSimCfg{
			seconds: 120, prop: 185 * time.Millisecond,
			link: 400_000,
			changes: []ccSimChange{
				{atSec: 30, prop: prop, demand: -1},
			},
		})
		if out.rate < 0.9*400_000 {
			t.Errorf("prop %v: tail rate %.0f, want "+
				">= 90%% of link", prop, out.rate)
		}
		if out.minRTT < prop-40*time.Millisecond ||
			out.minRTT > prop+40*time.Millisecond {
			t.Errorf("prop %v: baseline %v, want near "+
				"new propagation", prop, out.minRTT)
		}
		if out.queueAvg > 60*time.Millisecond {
			t.Errorf("prop %v: tail queue avg %v",
				prop, out.queueAvg)
		}
		// Recovery within 15s of the change: some
		// 5s span starting by then serves 85%.
		recovered := false
		for s := 30; s+5 <= 50; s++ {
			sum := 0.0
			for i := 0; i < 5; i++ {
				sum += out.rateBySec[s+i]
			}
			if sum/5 >= 0.85*400_000 {
				recovered = true
				break
			}
		}
		if !recovered {
			t.Errorf("prop %v: no 85%% 5s span within "+
				"20s of lengthening; rates %v",
				prop, out.rateBySec[30:55])
		}
	}
}

// Positive jitter is not queueing at any mean: the
// trough returns to propagation between delayed
// samples, so throughput holds and the queue stays
// bounded even when the mean delay dwarfs the
// queue target. Symmetric jitter likewise: the
// baseline sits at the jitter floor, and caps and
// cuts sized from it must not throttle delivery.
func TestCCJitterShapesNoCollapse(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  ccSimCfg
	}{
		{"exp150", ccSimCfg{jitterMean: 150 * time.Millisecond}},
		{"exp200", ccSimCfg{jitterMean: 200 * time.Millisecond}},
		{"sym80", ccSimCfg{jitterSym: 80 * time.Millisecond}},
	} {
		cfg := tc.cfg
		cfg.seconds = 90
		cfg.prop = 185 * time.Millisecond
		cfg.link = 400_000
		out := runCCSimCfg(t, cfg)
		if out.rate < 0.85*400_000 {
			t.Errorf("%s: rate %.0f, want >= 85%%",
				tc.name, out.rate)
		}
		if out.queueAvg > 80*time.Millisecond {
			t.Errorf("%s: queue avg %v", tc.name,
				out.queueAvg)
		}
		if out.bwEst > 1.6*400_000 {
			t.Errorf("%s: bwEst %.0f inflated",
				tc.name, out.bwEst)
		}
	}
}

// Clean-path standing queue stays near the target
// across rates and propagation delays, including
// long paths and slow links where one packet is a
// large slice of the BDP.
func TestCCCleanStandingQueueBounded(t *testing.T) {
	for _, tc := range []struct {
		prop time.Duration
		link float64
		maxQ time.Duration
	}{
		{185 * time.Millisecond, 400_000, 45 * time.Millisecond},
		{1000 * time.Millisecond, 400_000, 60 * time.Millisecond},
		{185 * time.Millisecond, 50_000, 80 * time.Millisecond},
		{185 * time.Millisecond, 25_000, 120 * time.Millisecond},
		{80 * time.Millisecond, 2_000_000, 45 * time.Millisecond},
	} {
		out := runCCSimCfg(t, ccSimCfg{
			seconds: 90, prop: tc.prop, link: tc.link,
		})
		if out.rate < 0.9*tc.link {
			t.Errorf("prop %v link %.0f: rate %.0f",
				tc.prop, tc.link, out.rate)
		}
		if out.queueAvg > tc.maxQ {
			t.Errorf("prop %v link %.0f: queue avg %v, "+
				"want <= %v", tc.prop, tc.link,
				out.queueAvg, tc.maxQ)
		}
	}
}

// A deep constant cross window does not collapse
// the share to a trickle, and the queue it holds
// does not ratchet without bound through repeated
// re-baselining. The deepest window still holds
// most of the share: buying fair share there
// means standing a window as deep as the cross
// window itself, and the queue that comes with
// it, so the bound is a usable share at a bounded
// queue rather than parity.
func TestCCCrossTrafficShareBounded(t *testing.T) {
	for _, tc := range []struct {
		crossWin float64
		minRate  float64
		maxQueue time.Duration
	}{
		{75_000, 200_000, 450 * time.Millisecond},
		{150_000, 160_000, 650 * time.Millisecond},
		{400_000, 30_000, 1000 * time.Millisecond},
	} {
		out := runCCSimCfg(t, ccSimCfg{
			seconds: 180, prop: 185 * time.Millisecond,
			link: 400_000, crossWin: tc.crossWin,
		})
		if out.rate < tc.minRate {
			t.Errorf("cross %.0f: rate %.0f, want "+
				">= %.0f", tc.crossWin, out.rate,
				tc.minRate)
		}
		if out.queueAvg > tc.maxQueue {
			t.Errorf("cross %.0f: queue avg %v "+
				"ratcheted past %v", tc.crossWin,
				out.queueAvg, tc.maxQueue)
		}
	}
}

// A fast jittery path ramps to the link rate in
// seconds: the rise bound and probe gain must not
// pin the estimate a multiple under the link while
// jitter keeps the trough verdict standing.
func TestCCFastRampJitter(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 30, prop: 80 * time.Millisecond,
		link: 2_000_000, jitterMean: 50 * time.Millisecond,
	})
	if out.rate < 0.9*2_000_000 {
		t.Fatalf("tail rate %.0f, want >= 90%% of link",
			out.rate)
	}
	reached := -1
	for s := 0; s+3 <= 15; s++ {
		sum := 0.0
		for i := 0; i < 3; i++ {
			sum += out.rateBySec[s+i]
		}
		if sum/3 >= 0.85*2_000_000 {
			reached = s
			break
		}
	}
	if reached < 0 {
		t.Fatalf("no 85%% 3s span within 15s; rates %v",
			out.rateBySec[:16])
	}
}

// Demand-limited lengthening recovers to demand:
// the cap sized from the stale baseline collapses
// delivery against the proven peak, which arms
// the re-baseline even though demand never filled
// the link.
func TestCCDemandLengthening(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 90, prop: 185 * time.Millisecond,
		link: 400_000, demand: 50_000,
		changes: []ccSimChange{
			{atSec: 30, prop: 700 * time.Millisecond,
				demand: -1},
		},
	})
	if out.rate < 0.9*50_000 {
		t.Fatalf("tail rate %.0f, want >= 90%% of demand",
			out.rate)
	}
	if out.minRTT < 630*time.Millisecond ||
		out.minRTT > 770*time.Millisecond {
		t.Fatalf("baseline %v, want near 700ms",
			out.minRTT)
	}
}

// A link-rate collapse drains its queue: pacing
// and the cap follow the estimate down, and the
// tail queue returns near the target at the new
// rate instead of standing at the old BDP.
func TestCCLinkCollapseDrains(t *testing.T) {
	out := runCCSimCfg(t, ccSimCfg{
		seconds: 90, prop: 185 * time.Millisecond,
		link: 400_000,
		changes: []ccSimChange{
			{atSec: 30, link: 50_000, demand: -1},
		},
	})
	if out.rate < 0.9*50_000 {
		t.Fatalf("tail rate %.0f, want >= 90%% of link",
			out.rate)
	}
	if out.queueAvg > 100*time.Millisecond {
		t.Fatalf("tail queue avg %v", out.queueAvg)
	}
	// Queue under 500ms within 10s of the collapse.
	for s := 40; s < 60; s++ {
		if out.queueBySec[s] > 500*time.Millisecond {
			t.Fatalf("queue %v at %ds, want drained "+
				"within 10s of collapse",
				out.queueBySec[s], s)
		}
	}
}
