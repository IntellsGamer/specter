package main

import (
	"math"
	"testing"
	"time"
)

// Packet-level BBR simulation: a backlogged sender paced by
// the real BBR state (pacing gain times estimate, inflight
// cap from the model) through a FIFO bottleneck with
// propagation delay, optional cross traffic, jitter, and
// aggregated ACKs. Wire sizes use the real padLen padding,
// so small packets pay their true overhead.

type simPkt struct {
	wire       int
	payload    int
	sentAt     time.Time
	deliverAt  time.Time // bottleneck departure + return prop
	snapshot   bbrAckInfo
	queueDelay time.Duration
}

type simCfg struct {
	prop      time.Duration
	link      float64 // wire bytes/sec
	payload   int
	seconds   float64
	cross     float64 // constant cross-traffic wire bytes/sec
	jitter    time.Duration
	ackEvery  int
	propAfter time.Duration // if >0, prop changes at half time
	linkAfter float64       // if >0, link changes at half time
}

type simResult struct {
	util      float64 // delivered wire / link capacity, tail half
	queueAvg  time.Duration
	queueP95  time.Duration
	delivered int64
	bw        float64
	mode      bbrMode
}

func runBBRSim(cfg simCfg) simResult {
	udpCCDelayCached.Store(true)
	start := time.Now()
	u := &udpSession{cwnd: 16 << 10, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, backlogByt: 1 << 30, lastRTTAt: start}
	rng := uint64(0x9e3779b97f4a7c15)
	var queue []simPkt
	var acks []simPkt
	linkFree := start // when the bottleneck next goes idle
	tokens := 0.0
	lastTick := start
	var deliveredTail int64
	var queueSamples []time.Duration
	ackPending := 0
	var ackBatch []simPkt
	end := start.Add(time.Duration(cfg.seconds * float64(time.Second)))
	tailStart := start.Add(time.Duration(cfg.seconds * 0.75 * float64(time.Second)))
	prop := cfg.prop
	link := cfg.link
	for now := start; now.Before(end); now = now.Add(time.Millisecond) {
		if cfg.propAfter > 0 && now.After(start.Add(time.Duration(cfg.seconds/2*float64(time.Second)))) {
			prop = cfg.propAfter
		}
		if cfg.linkAfter > 0 && now.After(start.Add(time.Duration(cfg.seconds/2*float64(time.Second)))) {
			link = cfg.linkAfter
		}
		dt := now.Sub(lastTick).Seconds()
		lastTick = now
		rate := u.ceiling
		if bw := u.ccBwEstLocked(); bw > 0 {
			rate = bw * u.bbrPacingGainLocked()
		} else if u.minRTT > 0 {
			rate = u.cwnd / rateSRTT(u.minRTT).Seconds()
		} else {
			rate = u.cwnd / 0.1
		}
		if rate > u.ceiling {
			rate = u.ceiling
		}
		tokens += rate * dt
		if burst := paceBurst(rate); tokens > burst {
			tokens = burst
		}
		cap := u.bbrInflightCapLocked(now)
		if cap == 0 {
			cap = int(u.cwnd)
		}
		// Send while pacing tokens and inflight cap allow.
		for {
			total := udpHdrLen + 2 + udpDataPrefix + cfg.payload + 16
			wire := total + padLen(total, &rng)
			if wire > udpMaxTotal {
				wire = udpMaxTotal
			}
			if tokens < float64(wire) || u.inflightByt+wire > cap {
				break
			}
			tokens -= float64(wire)
			p := &udpPkt{data: make([]byte, cfg.payload)}
			u.bbrStampLocked(p, now)
			depart := now
			if linkFree.After(depart) {
				depart = linkFree
			}
			avail := link - cfg.cross
			if avail < link*0.05 {
				avail = link * 0.05
			}
			tx := time.Duration(float64(wire) / avail * float64(time.Second))
			linkFree = depart.Add(tx)
			jit := time.Duration(0)
			if cfg.jitter > 0 {
				// Deterministic uniform jitter in [0, jitter).
				jit = time.Duration(splitmix(&rng) % uint64(cfg.jitter))
			}
			sp := simPkt{wire: wire, payload: cfg.payload, sentAt: now,
				deliverAt:  depart.Add(tx).Add(prop).Add(jit),
				queueDelay: depart.Sub(now),
				snapshot: bbrAckInfo{wire: int64(wire),
					delivered:   p.bbrDelivered,
					deliveredAt: p.bbrDeliveredAt,
					firstSent:   p.bbrFirstSent,
					sentAt:      now,
					appLimited:  p.bbrAppLimited,
					capLimited:  p.bbrCapLimited}}
			queue = append(queue, sp)
			u.inflightByt += wire
		}
		// Deliver ACKs whose return time arrived, aggregated.
		for len(queue) > 0 && !queue[0].deliverAt.After(now) {
			acks = append(acks, queue[0])
			queue = queue[1:]
		}
		ackBatch = append(ackBatch, acks...)
		acks = nil
		ackPending = len(ackBatch)
		if ackPending > 0 && (cfg.ackEvery <= 1 || ackPending >= cfg.ackEvery) {
			var wireSum int64
			payloadSum := 0
			latest := ackBatch[len(ackBatch)-1]
			for _, sp := range ackBatch {
				wireSum += int64(sp.wire)
				payloadSum += sp.payload + udpDataPrefix
				u.inflightByt -= sp.wire
				if now.After(tailStart) {
					deliveredTail += int64(sp.wire)
					queueSamples = append(queueSamples, sp.queueDelay)
				}
			}
			if u.inflightByt < 0 {
				u.inflightByt = 0
			}
			info := latest.snapshot
			info.wire = wireSum
			earliest := ackBatch[0]
			info.batchFirstSent = earliest.sentAt
			info.batchDelivered = earliest.snapshot.delivered
			info.batchDeliveredAt = earliest.snapshot.deliveredAt
			info.appLimited = true
			info.capLimited = true
			for _, sp := range ackBatch {
				if !sp.snapshot.appLimited {
					info.appLimited = false
				}
				if !sp.snapshot.capLimited {
					info.capLimited = false
				}
			}
			u.bbr.pending, u.bbr.pendingValid = info, true
			rtt := now.Sub(latest.sentAt)
			if u.srtt == 0 {
				u.srtt = rtt
			} else {
				u.srtt = (7*u.srtt + rtt) / 8
			}
			u.ccSampleLocked(rtt, payloadSum, now)
			ackBatch = nil
		}
	}
	res := simResult{delivered: deliveredTail, bw: u.bwEst, mode: u.bbr.mode}
	capacity := link * cfg.seconds / 4
	if cfg.linkAfter > 0 {
		capacity = cfg.linkAfter * cfg.seconds / 4
	}
	if cfg.cross > 0 {
		capacity = (link - cfg.cross) * cfg.seconds / 4
	}
	if capacity > 0 {
		res.util = float64(deliveredTail) / capacity
	}
	if len(queueSamples) > 0 {
		var sum time.Duration
		for _, q := range queueSamples {
			sum += q
		}
		res.queueAvg = sum / time.Duration(len(queueSamples))
		// Insertion-free p95 via counting sort on ms buckets.
		maxMs := 0
		for _, q := range queueSamples {
			if ms := int(q / time.Millisecond); ms > maxMs {
				maxMs = ms
			}
		}
		buckets := make([]int, maxMs+1)
		for _, q := range queueSamples {
			buckets[int(q/time.Millisecond)]++
		}
		need := int(math.Ceil(0.95 * float64(len(queueSamples))))
		seen := 0
		for ms, n := range buckets {
			seen += n
			if seen >= need {
				res.queueP95 = time.Duration(ms) * time.Millisecond
				break
			}
		}
	}
	return res
}

func TestBBRSimCleanGrid(t *testing.T) {
	for _, prop := range []time.Duration{20, 185, 700, 1500} {
		for _, link := range []float64{50e3, 400e3, 5e6} {
			secs := 20.0
			if prop >= 700 {
				secs = 80
			}
			r := runBBRSim(simCfg{prop: prop * time.Millisecond,
				link: link, payload: 1200, seconds: secs, ackEvery: 2})
			t.Logf("prop %v link %.0f util %.3f queueAvg %v p95 %v bw %.0f mode %v",
				prop*time.Millisecond, link, r.util, r.queueAvg, r.queueP95, r.bw, r.mode)
			if r.util < 0.90 {
				t.Errorf("prop %v link %.0f util %.3f < 0.90",
					prop*time.Millisecond, link, r.util)
			}
			if bound := prop*time.Millisecond + 100*time.Millisecond; r.queueAvg > bound {
				t.Errorf("prop %v link %.0f queueAvg %v > %v",
					prop*time.Millisecond, link, r.queueAvg, bound)
			}
		}
	}
}

func TestBBRSimSlowLinkQueue(t *testing.T) {
	r := runBBRSim(simCfg{prop: 185 * time.Millisecond, link: 50e3,
		payload: 1200, seconds: 30, ackEvery: 2})
	t.Logf("slow util %.3f queueAvg %v p95 %v", r.util, r.queueAvg, r.queueP95)
	if r.util < 0.90 || r.queueAvg > 120*time.Millisecond {
		t.Errorf("slow link util %.3f queueAvg %v", r.util, r.queueAvg)
	}
}

func TestBBRSimJitterCrossSmall(t *testing.T) {
	j := runBBRSim(simCfg{prop: 185 * time.Millisecond, link: 400e3,
		payload: 1200, seconds: 30, ackEvery: 4, jitter: 80 * time.Millisecond})
	t.Logf("jitter util %.3f queueAvg %v", j.util, j.queueAvg)
	if j.util < 0.85 {
		t.Errorf("jitter util %.3f < 0.85", j.util)
	}
	c := runBBRSim(simCfg{prop: 185 * time.Millisecond, link: 400e3,
		payload: 1200, seconds: 30, ackEvery: 2, cross: 200e3})
	t.Logf("cross util-of-fair %.3f queueAvg %v", c.util, c.queueAvg)
	if c.util < 0.80 {
		t.Errorf("cross share util %.3f < 0.80 of fair", c.util)
	}
	s := runBBRSim(simCfg{prop: 185 * time.Millisecond, link: 400e3,
		payload: 100, seconds: 30, ackEvery: 2})
	t.Logf("small util %.3f queueAvg %v", s.util, s.queueAvg)
	if s.util < 0.85 {
		t.Errorf("small-packet util %.3f < 0.85", s.util)
	}
}

func TestBBRSimRouteAndCollapse(t *testing.T) {
	l := runBBRSim(simCfg{prop: 185 * time.Millisecond, link: 400e3,
		payload: 1200, seconds: 40, ackEvery: 2,
		propAfter: 400 * time.Millisecond})
	t.Logf("lengthen util %.3f queueAvg %v", l.util, l.queueAvg)
	if l.util < 0.85 {
		t.Errorf("lengthening util %.3f < 0.85", l.util)
	}
	sh := runBBRSim(simCfg{prop: 700 * time.Millisecond, link: 400e3,
		payload: 1200, seconds: 40, ackEvery: 2,
		propAfter: 185 * time.Millisecond})
	t.Logf("shorten util %.3f queueAvg %v", sh.util, sh.queueAvg)
	if sh.util < 0.85 || sh.queueAvg > 500*time.Millisecond {
		t.Errorf("shortening util %.3f queueAvg %v", sh.util, sh.queueAvg)
	}
	col := runBBRSim(simCfg{prop: 185 * time.Millisecond, link: 400e3,
		payload: 1200, seconds: 40, ackEvery: 2, linkAfter: 50e3})
	t.Logf("collapse util %.3f queueAvg %v", col.util, col.queueAvg)
	if col.util < 0.85 || col.queueAvg > 600*time.Millisecond {
		t.Errorf("collapse util %.3f queueAvg %v", col.util, col.queueAvg)
	}
}
