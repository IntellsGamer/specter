package main

import (
	"encoding/binary"
	"math"
	"math/rand"
	"testing"
	"time"
)

// Wire-level delay-CC simulation: pacing tokens and
// the bottleneck charge full datagram wire bytes
// for a maximum-size payload chunk, ACKs may batch
// on a timer grid, and the send window is
// min(cwnd, inflight cap, advertised rwnd).
type wireCCSim struct {
	u        *udpSession
	now      time.Time
	start    time.Time
	prop     time.Duration
	link     float64 // wire bytes/s
	rwnd     int
	ackGrid  time.Duration
	jitter   string
	jitMs    float64
	rng      *rand.Rand
	crossWin int
	buffer   time.Duration

	queueFree   time.Time
	acks        []wireAck
	tokens      float64
	lastRefill  time.Time
	inflight    int
	crossFlight int
	delivered   int64
	queueSum    time.Duration
	queueN      int
	measureFrom time.Time
	losses      int
	lastLossCut time.Time
}

type wireAck struct {
	at    time.Time
	sent  time.Time
	cross bool
	drop  bool
}

const (
	wirePayload = udpMaxChunk
	wireBytes   = udpMaxTotal
)

func newWireCCSim(prop time.Duration, wireLink float64,
	seeded bool, seed int64) *wireCCSim {
	udpCCDelayCached.Store(true)
	u := &udpSession{
		ceiling:    400e6 / 8,
		cwnd:       16 << 10,
		ssthresh:   2 << 20,
		rwndRemote: 16 << 20,
	}
	now := time.Now()
	if seeded {
		payloadRate := wireLink * wirePayload / wireBytes
		u.cwnd = payloadRate * (prop + ccQueueTarget).Seconds()
		u.ssthresh = u.cwnd
		u.srtt = prop
		u.rttvar = prop / 10
		u.minRTT, u.minRTTAt = prop, now
		u.bwEst, u.bwEstAt = payloadRate, now
		u.ccDelivered = payloadRate
		u.ccBwPeak, u.ccBwPeakAt = payloadRate, now
		u.lastRTTAt = now
	}
	return &wireCCSim{u: u, now: now, start: now, prop: prop,
		link: wireLink, rwnd: 16 << 20,
		rng:         rand.New(rand.NewSource(seed)),
		measureFrom: now}
}

func (c *wireCCSim) jitterDelay() time.Duration {
	switch c.jitter {
	case "exp":
		return time.Duration(-math.Log(1-c.rng.Float64()) *
			c.jitMs * float64(time.Millisecond))
	case "sym":
		return time.Duration((2*c.rng.Float64() - 1) *
			c.jitMs * float64(time.Millisecond))
	}
	return 0
}

func (c *wireCCSim) run(seconds, measure float64) float64 {
	end := c.now.Add(time.Duration(seconds * float64(time.Second)))
	c.measureFrom = end.Add(-time.Duration(measure * float64(time.Second)))
	c.delivered = 0
	c.queueSum, c.queueN = 0, 0
	enqueue := func(cross bool) {
		depart := c.now
		if c.queueFree.After(depart) {
			depart = c.queueFree
		}
		queueDelay := depart.Sub(c.now)
		if c.buffer > 0 && queueDelay > c.buffer && !cross {
			c.losses++
			rto := c.u.srtt * 3 / 2
			if rto < 200*time.Millisecond {
				rto = 200 * time.Millisecond
			}
			c.acks = append(c.acks, wireAck{
				at: c.now.Add(rto), sent: c.now, drop: true})
			return
		}
		depart = depart.Add(time.Duration(float64(wireBytes) /
			c.link * float64(time.Second)))
		c.queueFree = depart
		ackAt := depart.Add(c.prop)
		if !cross {
			ackAt = ackAt.Add(c.jitterDelay())
			if ackAt.Before(c.now.Add(time.Millisecond)) {
				ackAt = c.now.Add(time.Millisecond)
			}
			if c.ackGrid > 0 {
				off := ackAt.Sub(c.start)
				ackAt = c.start.Add(
					(off/c.ackGrid + 1) * c.ackGrid)
			}
			if !c.now.Before(c.measureFrom) {
				c.queueSum += queueDelay
				c.queueN++
			}
		}
		c.acks = append(c.acks, wireAck{at: ackAt,
			sent: c.now, cross: cross})
	}
	for c.now.Before(end) {
		u := c.u
		if !c.lastRefill.IsZero() {
			rate := u.paceRateLocked()
			c.tokens += c.now.Sub(c.lastRefill).Seconds() * rate
			if burst := paceBurst(rate); c.tokens > burst {
				c.tokens = burst
			}
		}
		c.lastRefill = c.now
		for c.crossFlight+wirePayload <= c.crossWin {
			c.crossFlight += wirePayload
			enqueue(true)
		}
		for {
			window := int(u.cwnd)
			if capB := u.ccInflightCapLocked(); capB > 0 &&
				capB < window {
				window = capB
			}
			if c.rwnd < window {
				window = c.rwnd
			}
			if c.inflight+wirePayload > window ||
				c.tokens < wireBytes {
				break
			}
			c.tokens -= wireBytes
			c.inflight += wirePayload
			u.inflightByt = c.inflight
			u.backlogByt = 1 << 20
			enqueue(false)
		}
		next := end
		for _, ev := range c.acks {
			if ev.at.Before(next) {
				next = ev.at
			}
		}
		if c.tokens < wireBytes {
			if rate := u.paceRateLocked(); rate > 0 {
				at := c.now.Add(time.Duration(
					(float64(wireBytes) - c.tokens) / rate *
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
				c.crossFlight -= wirePayload
				continue
			}
			if ev.drop {
				if c.now.Sub(c.lastLossCut) >= u.srtt {
					c.lastLossCut = c.now
					u.cwnd /= 2
					if u.cwnd < ccMinWindow {
						u.cwnd = ccMinWindow
					}
					u.ssthresh = u.cwnd
					u.lastLossAt = c.now
				}
				c.tokens -= wireBytes
				enqueue(false)
				continue
			}
			c.inflight -= wirePayload
			if c.inflight < 0 {
				c.inflight = 0
			}
			u.inflightByt = c.inflight
			u.backlogByt = 1 << 20
			rtt := ev.at.Sub(ev.sent)
			if rtt < time.Millisecond {
				rtt = time.Millisecond
			}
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
			u.ccSampleLocked(rtt, wirePayload, c.now)
			if u.cwnd < u.ssthresh {
				u.cwnd += wirePayload
			} else if u.cwnd > 0 {
				u.cwnd += float64(wirePayload) * 1200 / u.cwnd
			}
			if u.cwnd > 64<<20 {
				u.cwnd = 64 << 20
			}
			if !c.now.Before(c.measureFrom) {
				c.delivered += wirePayload
			}
		}
		c.acks = kept
	}
	if measure <= 0 {
		return 0
	}
	return float64(c.delivered) / measure
}

func (c *wireCCSim) queueAvg() time.Duration {
	if c.queueN == 0 {
		return 0
	}
	return c.queueSum / time.Duration(c.queueN)
}

func payloadOf(wire float64) float64 {
	return wire * wirePayload / wireBytes
}

// Cold start and lengthening on a saturated wire
// link reach the payload rate at long baselines.
func TestWireCCColdAndLengthening(t *testing.T) {
	for _, prop := range []time.Duration{
		185 * time.Millisecond,
		300 * time.Millisecond,
		450 * time.Millisecond,
	} {
		c := newWireCCSim(prop, 400_000, false, 42)
		rate := c.run(60, 20)
		t.Logf("cold %v rate %.0f bwEst %.0f minRTT %v queue %v",
			prop, rate, c.u.bwEst, c.u.ccMinRTTAtLocked(c.now),
			c.queueAvg())
		if want := payloadOf(400_000) * 0.88; rate < want {
			t.Errorf("cold %v rate %.0f, want >= %.0f (bwEst %.0f)",
				prop, rate, want, c.u.bwEst)
		}
	}
	c := newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.run(20, 5)
	c.prop = 700 * time.Millisecond
	rate := c.run(60, 20)
	t.Logf("lengthen rate %.0f bwEst %.0f minRTT %v queue %v",
		rate, c.u.bwEst, c.u.ccMinRTTAtLocked(c.now), c.queueAvg())
	if want := payloadOf(400_000) * 0.88; rate < want {
		t.Errorf("lengthen rate %.0f, want >= %.0f (bwEst %.0f)",
			rate, want, c.u.bwEst)
	}
}

// ACK timer batching does not seal the estimate:
// delivery samples stay interval-aware across the
// batch grid, including grids past the deferral
// cap a contended lane can impose.
func TestWireCCAckIntervalSweep(t *testing.T) {
	for _, grid := range []time.Duration{
		0, 10 * time.Millisecond, 15 * time.Millisecond,
		20 * time.Millisecond, 25 * time.Millisecond,
		40 * time.Millisecond,
	} {
		c := newWireCCSim(185*time.Millisecond, 400_000, false, 42)
		c.ackGrid = grid
		rate := c.run(60, 20)
		t.Logf("ackGrid %v rate %.0f bwEst %.0f queue %v",
			grid, rate, c.u.bwEst, c.queueAvg())
		if want := payloadOf(400_000) * 0.85; rate < want {
			t.Errorf("ackGrid %v rate %.0f, want >= %.0f "+
				"(bwEst %.0f)", grid, rate, want, c.u.bwEst)
		}
	}
}

// Steady fast ACK clocking seeds the estimate.
func TestWireCCSeedSteadyFastAck(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{ceiling: 400e6 / 8, cwnd: 1 << 20,
		ssthresh: 2 << 20, srtt: 20 * time.Millisecond,
		minRTT: 20 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, inflightByt: 1 << 20, backlogByt: 1 << 20}
	for i := 0; i < 20000; i++ {
		now = now.Add(1500 * time.Microsecond)
		u.ccSampleLocked(20*time.Millisecond, 2400, now)
	}
	if u.bwEst <= 0 {
		t.Fatalf("steady fast ACK never seeded: bwEst %v", u.bwEst)
	}
	t.Logf("seeded bwEst %.0f", u.bwEst)
}

// Jitter does not ratchet the baseline or stand a
// growing queue in the tail: an estimate inflated
// past delivery decays toward delivery while a
// queue stands.
func TestWireCCJitterQueueBounded(t *testing.T) {
	for _, tc := range []struct {
		jitter string
		ms     float64
	}{
		{"exp", 20}, {"exp", 40}, {"exp", 80}, {"sym", 80},
	} {
		c := newWireCCSim(185*time.Millisecond, 400_000, true, 42)
		c.jitter, c.jitMs = tc.jitter, tc.ms
		rate := c.run(180, 30)
		minRTT := c.u.ccMinRTTAtLocked(c.now)
		t.Logf("jitter %s%.0f rate %.0f queue %v minRTT %v bwEst %.0f delivered %.0f",
			tc.jitter, tc.ms, rate, c.queueAvg(), minRTT,
			c.u.bwEst, c.u.ccDelivered)
		if rate < payloadOf(400_000)*0.85 {
			t.Errorf("jitter %s%.0f rate %.0f", tc.jitter, tc.ms, rate)
		}
		if c.queueAvg() > 130*time.Millisecond {
			t.Errorf("jitter %s%.0f tail queue %v, want <= 130ms",
				tc.jitter, tc.ms, c.queueAvg())
		}
		if minRTT > 185*time.Millisecond+80*time.Millisecond {
			t.Errorf("jitter %s%.0f minRTT %v ratcheted",
				tc.jitter, tc.ms, minRTT)
		}
	}
}

// The advertised receive window scales with proven
// receive BDP under a memory bound, and a peer
// window past the old cap is honored.
func TestWireCCRwndScalesWithProvenBDP(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := &udpSession{ceiling: 400e6 / 8, cwnd: 16 << 10,
		ssthresh: 2 << 20, srtt: 185 * time.Millisecond,
		minRTT: 185 * time.Millisecond, minRTTAt: time.Now(),
		pending: map[uint64]*udpPkt{},
		changed: make(chan struct{}), wake: make(chan struct{}, 1),
		unacked: map[uint64]*udpPkt{}}
	rwnd0 := binary.BigEndian.Uint32(u.ackDataLocked()[16:20])
	if rwnd0 != 2<<20 {
		t.Fatalf("initial rwnd %d, want %d", rwnd0, 2<<20)
	}
	now := time.Now()
	for i := 0; i < 200; i++ {
		u.noteRecvBytesLocked(1200*80, now.Add(
			time.Duration(i)*5*time.Millisecond))
	}
	rwnd := binary.BigEndian.Uint32(u.ackDataLocked()[16:20])
	t.Logf("rwnd after proven rate: %d (recvRate %.0f)",
		rwnd, u.recvRate)
	if rwnd < 8<<20 {
		t.Errorf("rwnd %d after proven fast receive, want >= 8MiB",
			rwnd)
	}
	if rwnd > 16<<20 {
		t.Errorf("rwnd %d past memory bound 16MiB", rwnd)
	}
	// Incoming peer rwnd past the old 2MiB clamp is
	// retained, bounded by the same ceiling.
	u.maxSentSeq = 10
	u.processAckLocked(1, 0, 12<<20, 0)
	if u.rwndRemote != 12<<20 {
		t.Errorf("rwndRemote %d, want %d", u.rwndRemote, 12<<20)
	}
	// Packet sim at a fast 185ms path with the
	// scaled window delivers past the old ceiling.
	c := newWireCCSim(185*time.Millisecond, 10_000_000, true, 42)
	c.rwnd = int(rwnd)
	rate := c.run(20, 10)
	t.Logf("fast185 rate %.0f rwnd %d bwEst %.0f", rate, rwnd,
		c.u.bwEst)
	if rate < 6_000_000 {
		t.Errorf("fast185 rate %.0f, want >= 6MB/s", rate)
	}
}

// Cross share, deep cross, collapse, and shallow
// buffer behavior on the wire sim.
func TestWireCCCrossCollapseShallow(t *testing.T) {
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
		c := newWireCCSim(185*time.Millisecond, 400_000,
			tc.seeded, 42)
		if tc.onset {
			c.run(20, 5)
		}
		c.crossWin = 75_000
		rates[tc.name] = c.run(90, 20)
		t.Logf("wire cross75 %s rate %.0f queue %v minRTT %v",
			tc.name, rates[tc.name], c.queueAvg(),
			c.u.ccMinRTTAtLocked(c.now))
		if rates[tc.name] < payloadOf(400_000)*0.35 {
			t.Errorf("wire cross75 %s rate %.0f, want >= 35%%",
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
	if hi > lo*1.6 {
		t.Errorf("wire cross75 history spread %.0f..%.0f", lo, hi)
	}
	c := newWireCCSim(185*time.Millisecond, 50_000, true, 42)
	c.crossWin = 100_000
	rate := c.run(120, 20)
	t.Logf("wire deepcross rate %.0f queue %v minRTT %v",
		rate, c.queueAvg(), c.u.ccMinRTTAtLocked(c.now))
	if rate < payloadOf(50_000)*0.20 {
		t.Errorf("wire deepcross rate %.0f, want >= 20%%", rate)
	}
	c = newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.run(20, 5)
	c.link = 100_000
	rate = c.run(30, 10)
	t.Logf("wire collapse rate %.0f queue %v minRTT %v",
		rate, c.queueAvg(), c.u.ccMinRTTAtLocked(c.now))
	if rate < payloadOf(100_000)*0.85 {
		t.Errorf("wire collapse rate %.0f", rate)
	}
	if c.queueAvg() > 500*time.Millisecond {
		t.Errorf("wire collapse queue %v", c.queueAvg())
	}
	c = newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.buffer = 20 * time.Millisecond
	rate = c.run(60, 20)
	t.Logf("wire shallow20 rate %.0f queue %v losses %d bwEst %.0f",
		rate, c.queueAvg(), c.losses, c.u.bwEst)
	if rate < payloadOf(400_000)*0.70 {
		t.Errorf("wire shallow20 rate %.0f, want >= 70%%", rate)
	}
}

// Tuner flap and standing queue (client mirror).
func TestTunerFluidFlapDrains(t *testing.T) {
	s := newTunerFluidSim(185*time.Millisecond, 400_000, 10_000_000)
	s.run(60)
	s.prop = 700 * time.Millisecond
	s.run(120)
	t.Logf("lengthened level %d baseline %v queue %v rate %.0f",
		s.tuner.level, s.tuner.minRTT, s.queueDelay(), s.rate)
	s.prop = 185 * time.Millisecond
	drained := -1.0
	for i := 0; i < 150; i++ {
		s.step()
		if drained < 0 && s.queueDelay() < 150*time.Millisecond {
			drained = float64(i+1) * 0.2
		}
	}
	t.Logf("flap drained %.1fs level %d baseline %v queue %v rate %.0f",
		drained, s.tuner.level, s.tuner.minRTT, s.queueDelay(),
		s.rate)
	if drained < 0 || drained > 30 {
		t.Errorf("flap queue %v after 30s level %d baseline %v",
			s.queueDelay(), s.tuner.level, s.tuner.minRTT)
	}
	if s.rate < 400_000*0.97 {
		t.Errorf("flap rate %.0f", s.rate)
	}
}

func TestTunerFluidStandingQueue(t *testing.T) {
	for _, link := range []float64{50_000, 400_000} {
		s := newTunerFluidSim(185*time.Millisecond, link, 10_000_000)
		s.run(120)
		sum, maxQ := 0.0, time.Duration(0)
		for i := 0; i < 300; i++ {
			sum += s.step()
			if q := s.queueDelay(); q > maxQ {
				maxQ = q
			}
		}
		t.Logf("standing link %.0f rate %.0f queue %v maxQ %v level %d baseline %v",
			link, sum/300, s.queueDelay(), maxQ, s.tuner.level,
			s.tuner.minRTT)
		if avg := sum / 300; avg < link*0.97 {
			t.Errorf("standing %.0f rate %.0f", link, avg)
		}
		if maxQ > 150*time.Millisecond {
			t.Errorf("standing %.0f tail queue %v level %d",
				link, maxQ, s.tuner.level)
		}
	}
}
