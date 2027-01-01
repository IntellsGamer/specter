package main

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// Wire-level delay-CC simulation: pacing tokens and
// the bottleneck both charge full datagram wire
// bytes for a maximum-size payload chunk, ACKs may
// be batched on a timer grid, and the send window
// is min(cwnd, inflight cap, advertised rwnd).
// Payload-only sims hide the estimate/pacer byte
// unit mismatch and the rwnd ceiling.
type wireCCSim struct {
	s        *udpSession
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
	buffer   time.Duration // drop past this queue delay; 0 = deep

	queueFree   time.Time
	acks        []wireAck
	tokens      float64
	lastRefill  time.Time
	crossFlight int
	delivered   int64
	totalDeliv  int64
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
	wirePayload = udpDataMax
	wireBytes   = udpMaxDatagram
)

func newWireCCSim(prop time.Duration, wireLink float64,
	seeded bool, seed int64) *wireCCSim {
	s := &udpSession{
		cwnd:     16 << 10,
		ssthresh: 2 << 20,
		sendBuf:  make([]byte, 1<<20),
		peerRwnd: 16 << 20,
	}
	now := time.Now()
	if seeded {
		payloadRate := wireLink * wirePayload / wireBytes
		s.cwnd = payloadRate * (prop + ccQueueTarget).Seconds()
		s.ssthresh = s.cwnd
		s.srtt = prop
		s.rttvar = prop / 10
		s.minRTT = prop
		s.minRTTAt = now
		s.estRate = payloadRate
		s.estPeakAt = now
		s.ccEstPeak = payloadRate
		s.ccEstPeakAt = now
		s.lastRTTAt = now
	}
	return &wireCCSim{s: s, now: now, start: now, prop: prop,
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
			rto := c.s.srtt * 3 / 2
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
				// Receiver ACK timer: batches release
				// on a fixed grid.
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
		s := c.s
		if !c.lastRefill.IsZero() {
			rate := s.pacerRateAt(c.now)
			c.tokens += c.now.Sub(c.lastRefill).Seconds() * rate
			if burst := ccPaceBurst(rate); c.tokens > burst {
				c.tokens = burst
			}
		}
		c.lastRefill = c.now
		for c.crossFlight+wirePayload <= c.crossWin {
			c.crossFlight += wirePayload
			enqueue(true)
		}
		for {
			window := int(s.cwnd)
			if capB := s.ccInflightCapNow(c.now); capB < window {
				window = capB
			}
			if c.rwnd < window {
				window = c.rwnd
			}
			if s.inflight+wirePayload > window ||
				c.tokens < wireBytes {
				break
			}
			c.tokens -= wireBytes
			s.inflight += wirePayload
			enqueue(false)
		}
		next := end
		for _, ev := range c.acks {
			if ev.at.Before(next) {
				next = ev.at
			}
		}
		if c.tokens < wireBytes {
			if rate := s.pacerRateAt(c.now); rate > 0 {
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
		retx := 0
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
				// Loss recovery: halve cwnd at most
				// once per srtt and retransmit,
				// pacing-exempt on token debt.
				if c.now.Sub(c.lastLossCut) >= s.srtt {
					c.lastLossCut = c.now
					s.cwnd /= 2
					if s.cwnd < ccMinInflight {
						s.cwnd = ccMinInflight
					}
					s.ssthresh = s.cwnd
					s.lastLossAt = c.now
				}
				c.tokens -= wireBytes
				// Enqueue after the iteration:
				// appending to c.acks here writes
				// into the array kept truncates,
				// losing the retransmission.
				retx++
				continue
			}
			s.inflight -= wirePayload
			if s.inflight < 0 {
				s.inflight = 0
			}
			sample := ev.at.Sub(ev.sent)
			if sample < time.Millisecond {
				sample = time.Millisecond
			}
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
			s.ccDeliverySample(c.now, wirePayload, rttSample)
			s.ccGrowCwndAt(c.now, wirePayload)
			c.totalDeliv += wirePayload
			if !c.now.Before(c.measureFrom) {
				c.delivered += wirePayload
			}
		}
		c.acks = kept
		for ; retx > 0; retx-- {
			enqueue(false)
		}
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

// Cold start and route lengthening on a saturated
// 400KB/s wire link reach the payload rate at long
// baselines: the pacing gain must clear the wire
// overhead ratio, or the delivery sample can never
// exceed the estimate and it seals far under the
// link.
func TestWireCCColdAndLengthening(t *testing.T) {
	ccSimCfg(t)
	for _, prop := range []time.Duration{
		185 * time.Millisecond,
		300 * time.Millisecond,
		450 * time.Millisecond,
	} {
		c := newWireCCSim(prop, 400_000, false, 42)
		rate := c.run(60, 20)
		t.Logf("cold %v rate %.0f est %.0f minRTT %v queue %v",
			prop, rate, c.s.estRate, c.s.minRTT, c.queueAvg())
		if want := payloadOf(400_000) * 0.88; rate < want {
			t.Errorf("cold %v rate %.0f, want >= %.0f "+
				"(est %.0f minRTT %v)", prop, rate, want,
				c.s.estRate, c.s.minRTT)
		}
	}
	c := newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.run(20, 5)
	c.prop = 700 * time.Millisecond
	rate := c.run(60, 20)
	t.Logf("lengthen 185->700 rate %.0f est %.0f minRTT %v queue %v "+
		"cwnd %.0f srtt %v trough %v cap %d pace %.0f inflight %d "+
		"peak %.0f recover %.0f lastSample %.0f",
		rate, c.s.estRate, c.s.minRTT, c.queueAvg(), c.s.cwnd,
		c.s.srtt, c.s.ccTrough(), c.s.ccInflightCapNow(c.now),
		c.s.pacerRateAt(c.now), c.s.inflight, c.s.ccEstPeak,
		c.s.ccRecoverPeak, c.s.lastSample)
	if want := payloadOf(400_000) * 0.88; rate < want {
		t.Errorf("lengthen rate %.0f, want >= %.0f (est %.0f "+
			"minRTT %v)", rate, want, c.s.estRate, c.s.minRTT)
	}
}

// Steady fast ACK clocking seeds the estimate: the
// sliding seed window must not pin the interval
// under the sample window forever.
func TestWireCCSeedSteadyFastAck(t *testing.T) {
	ccSimCfg(t)
	now := time.Now()
	s := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		sendBuf: make([]byte, 1<<20), srtt: 20 * time.Millisecond,
		minRTT: 20 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now}
	s.inflight = 1 << 20
	for i := 0; i < 20000; i++ {
		now = now.Add(1500 * time.Microsecond)
		s.ccDeliverySample(now, 2400, 20*time.Millisecond)
	}
	if s.estRate <= 0 {
		t.Fatalf("steady fast ACK never seeded: estRate %v",
			s.estRate)
	}
	t.Logf("seeded est %.0f", s.estRate)
}

// ACK timer batching does not seal the estimate:
// delivery samples stay interval-aware across the
// batch grid.
func TestWireCCAckIntervalSweep(t *testing.T) {
	ccSimCfg(t)
	for _, grid := range []time.Duration{
		0, 10 * time.Millisecond, 15 * time.Millisecond,
		20 * time.Millisecond, 25 * time.Millisecond,
		40 * time.Millisecond,
	} {
		c := newWireCCSim(185*time.Millisecond, 400_000, false, 42)
		c.ackGrid = grid
		rate := c.run(60, 20)
		t.Logf("ackGrid %v rate %.0f est %.0f queue %v",
			grid, rate, c.s.estRate, c.queueAvg())
		if want := payloadOf(400_000) * 0.85; rate < want {
			t.Errorf("ackGrid %v rate %.0f, want >= %.0f "+
				"(est %.0f)", grid, rate, want, c.s.estRate)
		}
	}
}

// The advertised receive window scales with proven
// receive BDP under a memory bound, so a fast long
// path is not capped by a fixed window.
func TestWireCCRwndScalesWithProvenBDP(t *testing.T) {
	ccSimCfg(t)
	s := &udpSession{srtt: 185 * time.Millisecond,
		minRTT:      185 * time.Millisecond,
		pending:     map[uint64][]byte{},
		pendingFIN:  map[uint64]bool{},
		pendingCtrl: map[uint64]bool{}}
	_, _, rwnd0 := s.ackFields()
	if rwnd0 != 512<<10 {
		t.Fatalf("initial rwnd %d, want %d", rwnd0, 512<<10)
	}
	// Prove a fast receive rate through the delivery
	// path, as in-order bulk arrival does.
	now := time.Now()
	for i := 0; i < 200; i++ {
		s.noteRecvBytes(1200*80, now.Add(
			time.Duration(i)*5*time.Millisecond))
	}
	_, _, rwnd := s.ackFields()
	t.Logf("rwnd after proven rate: %d (recvRate %.0f)",
		rwnd, s.recvRate)
	if rwnd < 4<<20 {
		t.Errorf("rwnd %d after proven fast receive, "+
			"want >= 4MiB", rwnd)
	}
	if rwnd > 16<<20 {
		t.Errorf("rwnd %d past memory bound 16MiB", rwnd)
	}
	// Packet sim at the advertised window: a fast
	// 185ms path delivers well past the old
	// 512KiB/rtt ceiling.
	c := newWireCCSim(185*time.Millisecond, 10_000_000, true, 42)
	c.rwnd = int(rwnd)
	rate := c.run(20, 10)
	t.Logf("fast185 rate %.0f rwnd %d est %.0f", rate, rwnd,
		c.s.estRate)
	if rate < 6_000_000 {
		t.Errorf("fast185 rate %.0f, want >= 6MB/s", rate)
	}
}

// Cross-traffic share on the wire sim: constant,
// onset, and deep cross histories buy a bounded
// share without absorbing an unbounded queue.
func TestWireCCCrossShare(t *testing.T) {
	ccSimCfg(t)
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
			tc.name, rates[tc.name], c.queueAvg(), c.s.minRTT)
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
		t.Errorf("wire cross75 history spread %.0f..%.0f",
			lo, hi)
	}
	// Deep cross on a slow link.
	c := newWireCCSim(185*time.Millisecond, 50_000, true, 42)
	c.crossWin = 100_000
	rate := c.run(120, 20)
	t.Logf("wire deepcross rate %.0f queue %v minRTT %v",
		rate, c.queueAvg(), c.s.minRTT)
	if rate < payloadOf(50_000)*0.20 {
		t.Errorf("wire deepcross rate %.0f, want >= 20%%", rate)
	}
	if c.s.minRTT > 185*time.Millisecond+1500*time.Millisecond {
		t.Errorf("wire deepcross minRTT %v absorbed past bound",
			c.s.minRTT)
	}
}

// Link collapse and shallow buffers on the wire sim
// recover rate without a long near-stall.
func TestWireCCCollapseAndShallow(t *testing.T) {
	ccSimCfg(t)
	c := newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.run(20, 5)
	c.link = 100_000
	rate := c.run(30, 10)
	t.Logf("wire collapse rate %.0f queue %v minRTT %v",
		rate, c.queueAvg(), c.s.minRTT)
	if rate < payloadOf(100_000)*0.85 {
		t.Errorf("wire collapse rate %.0f", rate)
	}
	if c.queueAvg() > 500*time.Millisecond {
		t.Errorf("wire collapse queue %v", c.queueAvg())
	}
	c = newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.jitter, c.jitMs = "exp", 80
	c.buffer = 100 * time.Millisecond
	rate = c.run(60, 20)
	t.Logf("wire shallow+jitter rate %.0f queue %v losses %d est %.0f",
		rate, c.queueAvg(), c.losses, c.s.estRate)
	if rate < payloadOf(400_000)*0.70 {
		t.Errorf("wire shallow+jitter rate %.0f, want >= 70%%",
			rate)
	}
	// Jitter alone: estimate inflation past
	// delivery decays instead of standing queue.
	for _, tc := range []struct {
		jitter string
		ms     float64
	}{
		{"exp", 40}, {"exp", 80}, {"sym", 80},
	} {
		c = newWireCCSim(185*time.Millisecond, 400_000, true, 42)
		c.jitter, c.jitMs = tc.jitter, tc.ms
		rate = c.run(180, 30)
		t.Logf("wire jitter %s%.0f rate %.0f queue %v minRTT %v est %.0f",
			tc.jitter, tc.ms, rate, c.queueAvg(), c.s.minRTT,
			c.s.estRate)
		if rate < payloadOf(400_000)*0.85 {
			t.Errorf("wire jitter %s%.0f rate %.0f",
				tc.jitter, tc.ms, rate)
		}
		if c.queueAvg() > 130*time.Millisecond {
			t.Errorf("wire jitter %s%.0f queue %v",
				tc.jitter, tc.ms, c.queueAvg())
		}
		if c.s.minRTT > 185*time.Millisecond+80*time.Millisecond {
			t.Errorf("wire jitter %s%.0f minRTT %v",
				tc.jitter, tc.ms, c.s.minRTT)
		}
	}
}

// Tuner flap: lengthen then shorten back; the
// standing queue drains promptly instead of
// sealing behind the lengthened baseline.
func TestTunerFluidFlapDrains(t *testing.T) {
	s := newTunerFluidSim(185*time.Millisecond, 400_000, 10_000_000)
	s.run(60)
	s.prop = 700 * time.Millisecond
	s.run(120)
	t.Logf("lengthened level %d baseline %v queue %v rate %.0f",
		s.level(), s.baseline(), s.queueDelay(), s.rate)
	s.prop = 185 * time.Millisecond
	drained := -1.0
	for i := 0; i < 150; i++ {
		s.step()
		if drained < 0 && s.queueDelay() < 150*time.Millisecond {
			drained = float64(i+1) * 0.2
		}
	}
	t.Logf("flap drained %.1fs level %d baseline %v queue %v rate %.0f",
		drained, s.level(), s.baseline(), s.queueDelay(), s.rate)
	if drained < 0 || drained > 30 {
		t.Errorf("flap queue %v after 30s level %d baseline %v",
			s.queueDelay(), s.level(), s.baseline())
	}
	if s.rate < 400_000*0.97 {
		t.Errorf("flap rate %.0f", s.rate)
	}
}

// Tuner standing queue at slow and moderate rates
// stays bounded in the tail.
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
			link, sum/300, s.queueDelay(), maxQ, s.level(),
			s.baseline())
		if avg := sum / 300; avg < link*0.97 {
			t.Errorf("standing %.0f rate %.0f", link, avg)
		}
		if maxQ > 150*time.Millisecond {
			t.Errorf("standing %.0f tail queue %v level %d",
				link, maxQ, s.level())
		}
	}
}
