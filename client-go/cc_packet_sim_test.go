package main

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// Packet-level delay-CC simulation: a backlogged sender
// paced and window-capped by the real CC state, a FIFO
// bottleneck queue, and per-packet ACKs carrying RTT
// samples. Clean path queueing stays near the target;
// positive jitter with an 80ms mean is not queueing and
// must not collapse throughput.
type ccSimResult struct {
	rate      float64 // delivered bytes/s over the measure span
	queueAvg  time.Duration
	queueMax  time.Duration
	minRTT    time.Duration
	srtt      time.Duration
	bwEst     float64
	paceRate  float64
	delivered int64
}

func runCCPacketSim(t *testing.T, jitterMean time.Duration,
	seconds float64) ccSimResult {
	return runCCPacketSimRate(t, jitterMean, seconds, 1_000_000)
}

func runCCPacketSimRate(t *testing.T, jitterMean time.Duration,
	seconds, bottleneck float64) ccSimResult {
	t.Helper()
	const (
		pkt     = 1200
		propRTT = 185 * time.Millisecond
	)
	rng := rand.New(rand.NewSource(42))
	u := &udpSession{
		ceiling:  400e6 / 8,
		cwnd:     64 << 10,
		ssthresh: 1 << 30,
	}
	udpCCDelayCached.Store(true)
	// Pacing and cap helpers read the real clock for
	// baseline age; anchor sim time there so the
	// baseline is fresh, not years stale.
	start := time.Now()
	now := start
	end := start.Add(time.Duration(seconds * float64(time.Second)))
	measureFrom := end.Add(-20 * time.Second)
	type ackEvent struct {
		at   time.Time
		sent time.Time
	}
	var acks []ackEvent
	ackHead := 0
	var queueFree time.Time // bottleneck departure clock
	tokens := 0.0
	var lastRefill time.Time
	inflight := 0
	var delivered int64
	var queueSum time.Duration
	var queueN int
	var queueMax time.Duration
	for now.Before(end) {
		// Refill pacing tokens to now.
		if !lastRefill.IsZero() {
			rate := u.paceRateLocked()
			tokens += now.Sub(lastRefill).Seconds() * rate
			if burst := paceBurst(rate); tokens > burst {
				tokens = burst
			}
		}
		lastRefill = now
		// Send while pacing and window allow.
		for {
			window := int(u.cwnd)
			if cap := u.ccInflightCapLocked(); cap > 0 &&
				cap < window {
				window = cap
			}
			if inflight+pkt > window || tokens < pkt {
				break
			}
			tokens -= pkt
			inflight += pkt
			u.inflightByt = inflight
			u.backlogByt = 1 << 20
			depart := now
			if queueFree.After(depart) {
				depart = queueFree
			}
			queueDelay := depart.Sub(now)
			depart = depart.Add(time.Duration(
				float64(pkt) / bottleneck * float64(time.Second)))
			queueFree = depart
			ackAt := depart.Add(propRTT)
			if jitterMean > 0 {
				j := -math.Log(1-rng.Float64()) *
					float64(jitterMean)
				ackAt = ackAt.Add(time.Duration(j))
			}
			acks = append(acks, ackEvent{at: ackAt, sent: now})
			if now.After(measureFrom) {
				queueSum += queueDelay
				queueN++
				if queueDelay > queueMax {
					queueMax = queueDelay
				}
			}
		}
		// Advance to the next ACK or token refill.
		next := end
		if ackHead < len(acks) && acks[ackHead].at.Before(next) {
			next = acks[ackHead].at
		}
		// ACKs may arrive out of order under jitter; find
		// the earliest pending.
		for i := ackHead; i < len(acks); i++ {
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
		if !next.After(now) {
			next = now.Add(time.Microsecond)
		}
		now = next
		// Process every ACK due.
		kept := acks[:ackHead]
		for i := ackHead; i < len(acks); i++ {
			ev := acks[i]
			if ev.at.After(now) {
				kept = append(kept, ev)
				continue
			}
			inflight -= pkt
			if inflight < 0 {
				inflight = 0
			}
			u.inflightByt = inflight
			u.backlogByt = 1 << 20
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
			if now.After(measureFrom) {
				delivered += pkt
			}
		}
		acks = kept
		ackHead = 0
	}
	res := ccSimResult{
		rate:      float64(delivered) / 20,
		minRTT:    u.ccMinRTTAtLocked(now),
		srtt:      u.srtt,
		bwEst:     u.ccBwEstLocked(),
		paceRate:  u.paceRateLocked(),
		delivered: delivered,
		queueMax:  queueMax,
	}
	if queueN > 0 {
		res.queueAvg = queueSum / time.Duration(queueN)
	}
	t.Logf("jitter=%v rate=%.0f B/s queueAvg=%v queueMax=%v "+
		"minRTT=%v srtt=%v rttvar=%v bwEst=%.0f pace=%.0f cwnd=%.0f",
		jitterMean, res.rate, res.queueAvg, res.queueMax,
		res.minRTT, res.srtt, u.rttvar, res.bwEst, res.paceRate, u.cwnd)
	return res
}

func TestCCPacketSimCleanQueueBounded(t *testing.T) {
	res := runCCPacketSim(t, 0, 60)
	if res.queueAvg > 50*time.Millisecond {
		t.Fatalf("clean standing queue avg %v, want <= 50ms",
			res.queueAvg)
	}
	if res.rate < 0.85*1_000_000 {
		t.Fatalf("clean rate %.0f, want >= 85%% of bottleneck",
			res.rate)
	}
}

func TestCCPacketSimSweep(t *testing.T) {
	for _, rate := range []float64{50_000, 250_000, 5_000_000} {
		res := runCCPacketSimRate(t, 0, 60, rate)
		if res.rate < 0.85*rate {
			t.Fatalf("clean %.0f: delivered %.0f, want >= 85%%",
				rate, res.rate)
		}
		if res.queueAvg > 100*time.Millisecond {
			t.Fatalf("clean %.0f: queue avg %v, want <= 100ms",
				rate, res.queueAvg)
		}
		res = runCCPacketSimRate(t, 80*time.Millisecond, 60, rate)
		if res.rate < 0.85*rate {
			t.Fatalf("jitter %.0f: delivered %.0f, want >= 85%%",
				rate, res.rate)
		}
		if res.queueAvg > 100*time.Millisecond {
			t.Fatalf("jitter %.0f: queue avg %v, want <= 100ms",
				rate, res.queueAvg)
		}
		if res.bwEst > 1.6*rate {
			t.Fatalf("jitter %.0f: bwEst %.0f inflated past "+
				"1.6x bottleneck", rate, res.bwEst)
		}
	}
	// Long clean run: the baseline must not ratchet
	// through the standing queue once it outlives the
	// minRTT window.
	res := runCCPacketSim(t, 0, 180)
	if res.queueAvg > 50*time.Millisecond {
		t.Fatalf("clean 180s queue avg %v, want <= 50ms",
			res.queueAvg)
	}
	if res.minRTT > 200*time.Millisecond {
		t.Fatalf("clean 180s minRTT %v ratcheted past 200ms",
			res.minRTT)
	}
	if res.rate < 0.85*1_000_000 {
		t.Fatalf("clean 180s rate %.0f, want >= 85%%", res.rate)
	}
}

func TestCCPacketSimPositiveJitterNoCollapse(t *testing.T) {
	res := runCCPacketSim(t, 80*time.Millisecond, 60)
	if res.rate < 0.85*1_000_000 {
		t.Fatalf("jitter rate %.0f, want >= 85%% of bottleneck",
			res.rate)
	}
	if res.queueAvg > 100*time.Millisecond {
		t.Fatalf("jitter queue avg %v, want <= 100ms", res.queueAvg)
	}
	if res.bwEst > 1.6*1_000_000 {
		t.Fatalf("jitter bwEst %.0f inflated past 1.6x bottleneck",
			res.bwEst)
	}
}
