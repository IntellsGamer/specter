package main

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// Packet-level delay-CC simulation: a backlogged sender
// paced and window-capped by the real CC state, a FIFO
// bottleneck queue shared with an optional fixed-window
// cross flow, and per-packet ACKs carrying RTT samples
// with optional return-path jitter. Algebraic sims clock
// delivery by the propagation delay and hide the cap /
// mean-RTT spiral and the depression-queue ratchet; this
// sim clocks delivery by the queue and the jitter the
// packets actually wait in.
type srvCCSim struct {
	s        *udpSession
	now      time.Time
	prop     time.Duration
	link     float64 // bottleneck bytes/s
	crossWin int     // fixed cross-flow window bytes
	jitter   string  // "", "exp", "sym"
	jitterMs float64
	rng      *rand.Rand

	queueFree   time.Time
	acks        []srvAck
	tokens      float64
	lastRefill  time.Time
	crossFlight int
	delivered   int64
	queueSum    time.Duration
	queueN      int
	queueMax    time.Duration
	measureFrom time.Time
}

type srvAck struct {
	at    time.Time
	sent  time.Time
	cross bool
}

func newSrvCCSim(prop time.Duration, link float64,
	seeded bool, seed int64) *srvCCSim {
	s := &udpSession{
		cwnd:     16 << 10,
		ssthresh: 2 << 20,
		sendBuf:  make([]byte, 1<<20),
		peerRwnd: 2 << 20,
	}
	now := time.Now()
	if seeded {
		s.cwnd = link * (prop + ccQueueTarget).Seconds()
		s.ssthresh = s.cwnd
		s.srtt = prop
		s.rttvar = prop / 10
		s.minRTT = prop
		s.minRTTAt = now
		s.estRate = link
		s.estPeakAt = now
		s.ccEstPeak = link
		s.ccEstPeakAt = now
		s.lastRTTAt = now
	}
	return &srvCCSim{s: s, now: now, prop: prop,
		link: link, rng: rand.New(rand.NewSource(seed)),
		measureFrom: now}
}

func (c *srvCCSim) jitterDelay() time.Duration {
	switch c.jitter {
	case "exp":
		return time.Duration(-math.Log(1-c.rng.Float64()) *
			c.jitterMs * float64(time.Millisecond))
	case "sym":
		return time.Duration((2*c.rng.Float64() - 1) *
			c.jitterMs * float64(time.Millisecond))
	}
	return 0
}

// run advances the sim by seconds and returns the own
// delivered rate over the final measure span, resetting
// the queue statistics at its start.
func (c *srvCCSim) run(seconds, measure float64) float64 {
	const pkt = udpDataMax
	end := c.now.Add(time.Duration(seconds *
		float64(time.Second)))
	c.measureFrom = end.Add(-time.Duration(measure *
		float64(time.Second)))
	c.delivered = 0
	c.queueSum, c.queueN, c.queueMax = 0, 0, 0
	enqueue := func(cross bool) {
		depart := c.now
		if c.queueFree.After(depart) {
			depart = c.queueFree
		}
		queueDelay := depart.Sub(c.now)
		depart = depart.Add(time.Duration(float64(pkt) /
			c.link * float64(time.Second)))
		c.queueFree = depart
		ackAt := depart.Add(c.prop)
		if !cross {
			ackAt = ackAt.Add(c.jitterDelay())
			if ackAt.Before(c.now.Add(time.Millisecond)) {
				ackAt = c.now.Add(time.Millisecond)
			}
			if !c.now.Before(c.measureFrom) {
				c.queueSum += queueDelay
				c.queueN++
				if queueDelay > c.queueMax {
					c.queueMax = queueDelay
				}
			}
		}
		c.acks = append(c.acks, srvAck{at: ackAt,
			sent: c.now, cross: cross})
	}
	for c.now.Before(end) {
		s := c.s
		if !c.lastRefill.IsZero() {
			rate := s.pacerRateAt(c.now)
			c.tokens += c.now.Sub(c.lastRefill).Seconds() * rate
			if burst := ccPaceBurst(rate); c.tokens > burst {
				c.tokens = burst
			}
		}
		c.lastRefill = c.now
		// Cross flow: fixed window, unpaced.
		for c.crossFlight+pkt <= c.crossWin {
			c.crossFlight += pkt
			enqueue(true)
		}
		for {
			window := int(s.cwnd)
			if capB := s.ccInflightCapNow(c.now); capB < window {
				window = capB
			}
			if int(s.peerRwnd) < window {
				window = int(s.peerRwnd)
			}
			if s.inflight+pkt > window || c.tokens < pkt {
				break
			}
			c.tokens -= pkt
			s.inflight += pkt
			enqueue(false)
		}
		next := end
		for _, ev := range c.acks {
			if ev.at.Before(next) {
				next = ev.at
			}
		}
		if c.tokens < pkt {
			if rate := s.pacerRateAt(c.now); rate > 0 {
				at := c.now.Add(time.Duration(
					(float64(pkt) - c.tokens) / rate *
						float64(time.Second)))
				if at.Before(next) {
					next = at
				}
			}
		}
		if !next.After(c.now) {
			next = c.now.Add(time.Microsecond)
		}
		c.now = next
		kept := c.acks[:0]
		for _, ev := range c.acks {
			if ev.at.After(c.now) {
				kept = append(kept, ev)
				continue
			}
			if ev.cross {
				c.crossFlight -= pkt
				continue
			}
			s.inflight -= pkt
			if s.inflight < 0 {
				s.inflight = 0
			}
			sample := ev.at.Sub(ev.sent)
			if sample < time.Millisecond {
				sample = time.Millisecond
			}
			// Mirror the ACK path: samples at or past
			// ten seconds are discarded there.
			var rttSample time.Duration
			if sample < 10*time.Second {
				if !s.lastRTTAt.IsZero() &&
					c.now.Sub(s.lastRTTAt) > ccMinRTTWindow {
					s.minRTTAt = c.now.Add(
						-ccMinRTTWindow - time.Second)
					s.estPeakAt = c.now.Add(
						-ccEstRateWindow - time.Second)
					s.resetAckWin()
				}
				rttSample = sample
				s.lastRTTAt = c.now
				if s.srtt == 0 {
					s.srtt = sample
					s.rttvar = sample / 2
				} else {
					diff := s.srtt - sample
					if diff < 0 {
						diff = -diff
					}
					s.rttvar = s.rttvar*3/4 + diff/4
					s.srtt = s.srtt*7/8 + sample/8
				}
				s.ccObserveRTT(c.now, sample)
			}
			s.ccDeliverySample(c.now, pkt, rttSample)
			s.ccGrowCwndAt(c.now, pkt)
			if !c.now.Before(c.measureFrom) {
				c.delivered += pkt
			}
		}
		c.acks = kept
	}
	if measure <= 0 {
		return 0
	}
	return float64(c.delivered) / measure
}

func (c *srvCCSim) queueAvg() time.Duration {
	if c.queueN == 0 {
		return 0
	}
	return c.queueSum / time.Duration(c.queueN)
}

// Clean and jittered paths at 185ms / 400KB/s deliver
// at least 85% of the link seeded and unseeded: the
// cap clocks srtt with probe headroom while no queue
// stands and the cap time while queueing, so jitter
// spread does not throttle delivery to cap/meanRTT
// and spiral the estimate down.
func TestSrvCCPacketJitter(t *testing.T) {
	ccSimCfg(t)
	prop := 185 * time.Millisecond
	for _, tc := range []struct {
		name   string
		jitter string
		ms     float64
		seeded bool
	}{
		{"clean-seeded", "", 0, true},
		{"clean-unseeded", "", 0, false},
		{"exp80-seeded", "exp", 80, true},
		{"exp80-unseeded", "exp", 80, false},
		{"exp200-seeded", "exp", 200, true},
		{"exp200-unseeded", "exp", 200, false},
		{"sym80-seeded", "sym", 80, true},
		{"sym80-unseeded", "sym", 80, false},
	} {
		c := newSrvCCSim(prop, 400_000, tc.seeded, 42)
		c.jitter, c.jitterMs = tc.jitter, tc.ms
		rate := c.run(60, 20)
		t.Logf("%s rate %.0f queueAvg %v minRTT %v est %.0f",
			tc.name, rate, c.queueAvg(), c.s.minRTT, c.s.estRate)
		if rate < 400_000*0.85 {
			t.Errorf("%s rate %.0f, want >= 85%% of link "+
				"(est %.0f minRTT %v srtt %v)", tc.name,
				rate, c.s.estRate, c.s.minRTT, c.s.srtt)
		}
		if c.queueAvg() > 100*time.Millisecond {
			t.Errorf("%s queue avg %v, want <= 100ms",
				tc.name, c.queueAvg())
		}
		if c.s.minRTT > prop+100*time.Millisecond {
			t.Errorf("%s minRTT %v ratcheted past prop+100ms",
				tc.name, c.s.minRTT)
		}
	}
}

// A link-rate collapse drains its depression queue
// under 500ms within 15 seconds and the baseline does
// not absorb it: no re-baseline while the trough
// rises or falls, queue priced at the delivered rate,
// delay-cut spacing capped at a second.
func TestSrvCCPacketCollapse(t *testing.T) {
	ccSimCfg(t)
	prop := 185 * time.Millisecond
	for _, drop := range []float64{50_000, 100_000} {
		c := newSrvCCSim(prop, 400_000, true, 42)
		c.run(20, 5)
		c.link = drop
		rate := c.run(15, 5)
		t.Logf("collapse->%.0f +15s rate %.0f queueAvg %v "+
			"queueMax %v minRTT %v", drop, rate, c.queueAvg(),
			c.queueMax, c.s.minRTT)
		if c.queueAvg() >= 500*time.Millisecond {
			t.Errorf("collapse->%.0f +15s queue avg %v max %v, "+
				"want avg < 500ms", drop, c.queueAvg(), c.queueMax)
		}
		if c.s.minRTT >= prop+100*time.Millisecond {
			t.Errorf("collapse->%.0f +15s minRTT %v, want < prop+100ms",
				drop, c.s.minRTT)
		}
		if rate < drop*0.85 {
			t.Errorf("collapse->%.0f +15s rate %.0f", drop, rate)
		}
		rate = c.run(45, 20)
		if c.queueAvg() >= 500*time.Millisecond {
			t.Errorf("collapse->%.0f +60s queue avg %v",
				drop, c.queueAvg())
		}
		if c.s.minRTT >= prop+100*time.Millisecond {
			t.Errorf("collapse->%.0f +60s minRTT %v",
				drop, c.s.minRTT)
		}
		if rate < drop*0.85 {
			t.Errorf("collapse->%.0f +60s rate %.0f", drop, rate)
		}
	}
}

// Cross-traffic share buys back to at least 35% of
// the link across seeded, unseeded, and onset
// histories, within 1.5x of each other.
func TestSrvCCPacketCrossShare(t *testing.T) {
	ccSimCfg(t)
	prop := 185 * time.Millisecond
	rates := map[string]float64{}
	for _, tc := range []struct {
		name   string
		seeded bool
		onset  bool
	}{
		{"seeded", true, false},
		{"unseeded", false, false},
		{"onset", true, true},
	} {
		c := newSrvCCSim(prop, 400_000, tc.seeded, 42)
		if tc.onset {
			c.run(20, 5)
		}
		c.crossWin = 75_000
		rates[tc.name] = c.run(60, 20)
		t.Logf("cross75 %s rate %.0f queueAvg %v",
			tc.name, rates[tc.name], c.queueAvg())
		if rates[tc.name] < 400_000*0.35 {
			t.Errorf("cross75 %s rate %.0f, want >= 35%% of link",
				tc.name, rates[tc.name])
		}
	}
	lo, hi := rates["seeded"], rates["seeded"]
	for _, r := range rates {
		if r < lo {
			lo = r
		}
		if r > hi {
			hi = r
		}
	}
	if hi > lo*1.5 {
		t.Errorf("cross75 history spread %.0f..%.0f, want within 1.5x",
			lo, hi)
	}
}

// Deep cross traffic on a slow link keeps at least a
// fifth of the link; the queue this sender adds past
// the cross-only queue stays bounded by the share
// probe ceiling.
func TestSrvCCPacketDeepCross(t *testing.T) {
	ccSimCfg(t)
	prop := 185 * time.Millisecond
	crossOnly := time.Duration(100_000.0/50_000*
		float64(time.Second)) - prop
	for _, seeded := range []bool{true, false} {
		c := newSrvCCSim(prop, 50_000, seeded, 42)
		c.crossWin = 100_000
		rate := c.run(120, 20)
		t.Logf("deepcross seeded=%v rate %.0f queueAvg %v "+
			"ownAdded %v minRTT %v", seeded, rate,
			c.queueAvg(), c.queueAvg()-crossOnly, c.s.minRTT)
		if rate < 50_000*0.20 {
			t.Errorf("deepcross seeded=%v rate %.0f, want >= 20%%",
				seeded, rate)
		}
		if seeded && c.queueAvg()-crossOnly >
			1750*time.Millisecond {
			t.Errorf("deepcross seeded own-added queue %v, "+
				"want <= 1.75s", c.queueAvg()-crossOnly)
		}
	}
}

// Route lengthening recovers to at least 93% of
// the link in the tail and shortening to 95%.
func TestSrvCCPacketRouteChange(t *testing.T) {
	ccSimCfg(t)
	prop := 185 * time.Millisecond
	c := newSrvCCSim(prop, 400_000, true, 42)
	c.run(20, 5)
	c.prop = 400 * time.Millisecond
	if rate := c.run(60, 20); rate < 400_000*0.93 {
		t.Errorf("lengthen tail rate %.0f est %.0f minRTT %v",
			rate, c.s.estRate, c.s.minRTT)
	}
	c = newSrvCCSim(700*time.Millisecond, 400_000, true, 42)
	c.run(30, 5)
	c.prop = prop
	rate := c.run(60, 20)
	if rate < 400_000*0.95 {
		t.Errorf("shorten tail rate %.0f est %.0f minRTT %v",
			rate, c.s.estRate, c.s.minRTT)
	}
	if c.queueAvg() > 100*time.Millisecond {
		t.Errorf("shorten tail queue avg %v", c.queueAvg())
	}
}

// Tuner depression: a link collapse drains the
// standing queue under 150ms within a minute at full
// rate, including at the level floor.
func TestTunerFluidDepressionDrains(t *testing.T) {
	prop := 185 * time.Millisecond
	for _, drop := range []float64{100_000, 50_000} {
		s := newTunerFluidSim(prop, 400_000, 10_000_000)
		s.run(60)
		s.link = drop
		s.run(60)
		sum := 0.0
		for i := 0; i < 100; i++ {
			sum += s.step()
		}
		if avg := sum / 100; avg < drop*0.97 {
			t.Errorf("tuner collapse->%.0f tail rate %.0f level %d",
				drop, avg, s.level())
		}
		if q := s.queueDelay(); q >= 150*time.Millisecond {
			d := &s.tuner.read
			t.Errorf("tuner collapse->%.0f queue %v level %d, "+
				"want < 150ms by +60s (qCap %v qAge %v "+
				"shareFrom %d shareChain %v auditUntilIn %v "+
				"want %d probes %d)", drop, q, s.level(),
				d.queueCap, s.now.Sub(d.queueSince),
				d.shareFromLevel, d.shareChain,
				d.auditUntil.Sub(s.now), d.want, d.probes)
		}
		if s.baseline() != prop {
			t.Errorf("tuner collapse->%.0f baseline %v",
				drop, s.baseline())
		}
	}
}
