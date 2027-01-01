package main

import (
	"strings"
	"testing"
	"time"
)

// Sim with real seal padding and variable packet size.
type probeSim struct {
	u        *udpSession
	now      time.Time
	start    time.Time
	prop     time.Duration
	link     float64
	pkt      int
	ackGrid  time.Duration
	crossWin int
	rng      uint64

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
	pendingWire int
}

func (c *probeSim) wireLen() int {
	total := udpHdrLen + 2 + udpDataPrefix + c.pkt + 16
	if total >= udpMaxTotal {
		return total
	}
	pad := padLen(total, &c.rng)
	if pad > maxPad {
		pad = maxPad
	}
	if total+pad > udpMaxTotal {
		pad = udpMaxTotal - total
	}
	if total+pad < 64 {
		pad = 64 - total
	}
	return total + pad
}

func (c *probeSim) meanWire() float64 {
	rng := uint64(12345)
	sum := 0
	for i := 0; i < 4000; i++ {
		total := udpHdrLen + 2 + udpDataPrefix + c.pkt + 16
		w := total
		if total < udpMaxTotal {
			pad := padLen(total, &rng)
			if total+pad > udpMaxTotal {
				pad = udpMaxTotal - total
			}
			w = total + pad
		}
		sum += w
	}
	return float64(sum) / 4000
}

func newProbeSim(prop time.Duration, link float64, pkt int, seeded bool) *probeSim {
	udpCCDelayCached.Store(true)
	u := &udpSession{ceiling: 400e6 / 8, cwnd: 16 << 10,
		ssthresh: 2 << 20, rwndRemote: 16 << 20}
	now := time.Now()
	c := &probeSim{u: u, now: now, start: now, prop: prop,
		link: link, pkt: pkt, rng: 999, measureFrom: now}
	if seeded {
		ackedRate := link * float64(pkt+udpDataPrefix) / c.meanWire()
		u.cwnd = ackedRate * (prop + ccQueueTarget).Seconds()
		u.ssthresh = u.cwnd
		u.srtt, u.rttvar = prop, prop/10
		u.minRTT, u.minRTTAt = prop, now
		u.bwEst, u.bwEstAt = ackedRate, now
		u.ccDelivered = ackedRate
		u.ccBwPeak, u.ccBwPeakAt = ackedRate, now
		u.lastRTTAt = now
		u.ccAckPktBytes = float64(pkt + udpDataPrefix)
	}
	return c
}

func (c *probeSim) run(seconds, measure float64) float64 {
	end := c.now.Add(time.Duration(seconds * float64(time.Second)))
	c.measureFrom = end.Add(-time.Duration(measure * float64(time.Second)))
	c.delivered = 0
	c.queueSum, c.queueN = 0, 0
	acked := c.pkt + udpDataPrefix
	enqueue := func(cross bool, wire int) {
		depart := c.now
		if c.queueFree.After(depart) {
			depart = c.queueFree
		}
		qd := depart.Sub(c.now)
		depart = depart.Add(time.Duration(float64(wire) / c.link * float64(time.Second)))
		c.queueFree = depart
		ackAt := depart.Add(c.prop)
		if !cross {
			if c.ackGrid > 0 {
				off := ackAt.Sub(c.start)
				ackAt = c.start.Add((off/c.ackGrid + 1) * c.ackGrid)
			}
			if !c.now.Before(c.measureFrom) {
				c.queueSum += qd
				c.queueN++
			}
		}
		c.acks = append(c.acks, wireAck{at: ackAt, sent: c.now, cross: cross})
	}
	for c.now.Before(end) {
		u := c.u
		if !c.lastRefill.IsZero() {
			rate := u.paceRateAtLocked(c.now)
			c.tokens += c.now.Sub(c.lastRefill).Seconds() * rate
			if burst := u.paceBurstLocked(c.now, rate); c.tokens > burst {
				c.tokens = burst
			}
		}
		c.lastRefill = c.now
		for c.crossFlight+1200 <= c.crossWin {
			c.crossFlight += 1200
			enqueue(true, udpMaxTotal)
		}
		for {
			window := int(u.cwnd)
			if capB := u.ccInflightCapAtLocked(c.now); capB > 0 && capB < window {
				window = capB
			}
			if minWin := u.ccMinWindowLocked(); window > 0 && window < minWin {
				window = minWin
			}
			if c.pendingWire == 0 {
				c.pendingWire = c.wireLen()
			}
			wire := c.pendingWire
			if c.inflight+acked > window || c.tokens < float64(wire) {
				break
			}
			c.pendingWire = 0
			c.tokens -= float64(wire)
			c.inflight += acked
			u.inflightByt = c.inflight
			u.backlogByt = 1 << 20
			enqueue(false, wire)
		}
		next := end
		for _, ev := range c.acks {
			if ev.at.Before(next) {
				next = ev.at
			}
		}
		if rate := u.paceRateAtLocked(c.now); rate > 0 {
			need := float64(c.pendingWire)
			if need == 0 {
				need = c.meanWire()
			}
			if c.tokens < need {
				at := c.now.Add(time.Duration((need - c.tokens) / rate * float64(time.Second)))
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
		aggCount := 0
		var aggRTT time.Duration
		for _, ev := range c.acks {
			if ev.at.After(c.now) {
				kept = append(kept, ev)
				continue
			}
			if ev.cross {
				c.crossFlight -= 1200
				continue
			}
			c.inflight -= acked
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
				u.srtt, u.rttvar = rtt, rtt/2
			} else {
				diff := u.srtt - rtt
				if diff < 0 {
					diff = -diff
				}
				u.rttvar = (3*u.rttvar + diff) / 4
				u.srtt = (7*u.srtt + rtt) / 8
			}
			u.noteAckPktBytesLocked(float64(acked))
			if c.ackGrid > 0 {
				aggCount++
				aggRTT = rtt
			} else {
				u.ccSampleLocked(rtt, acked, c.now)
				if u.cwnd < u.ssthresh {
					u.cwnd += float64(acked)
				} else if u.cwnd > 0 {
					u.cwnd += float64(acked) * 1200 / u.cwnd
				}
				if u.cwnd > 64<<20 {
					u.cwnd = 64 << 20
				}
			}
			if !c.now.Before(c.measureFrom) {
				c.delivered += int64(c.pkt)
			}
		}
		if aggCount > 0 {
			u.ccSampleLocked(aggRTT, acked*aggCount, c.now)
			if u.cwnd < u.ssthresh {
				u.cwnd += float64(acked * aggCount)
			} else if u.cwnd > 0 {
				u.cwnd += float64(acked*aggCount) * 1200 / u.cwnd
			}
			if u.cwnd > 64<<20 {
				u.cwnd = 64 << 20
			}
		}
		c.acks = kept
	}
	if measure <= 0 {
		return 0
	}
	return float64(c.delivered) / measure
}

func (c *probeSim) queueAvg() time.Duration {
	if c.queueN == 0 {
		return 0
	}
	return c.queueSum / time.Duration(c.queueN)
}

func TestSmallPacketWireRatioGrid(t *testing.T) {
	type cell struct {
		pkt  int
		prop time.Duration
		link float64
	}
	var cells []cell
	for _, pkt := range []int{1, 10, 20, 50, 100, 200, 500, 1200} {
		cells = append(cells, cell{pkt, 185, 400_000})
	}
	for _, pkt := range []int{1, 20, 100, 1200} {
		for _, prop := range []time.Duration{50, 700} {
			for _, link := range []float64{50_000, 400_000} {
				cells = append(cells, cell{pkt, prop, link})
			}
		}
	}
	cells = append(cells, cell{100, 185, 50_000}, cell{10, 185, 50_000})
	for _, tc := range cells {
		c := newProbeSim(tc.prop*time.Millisecond, tc.link, tc.pkt, false)
		rate := c.run(45, 15)
		want := tc.link * float64(tc.pkt) / c.meanWire()
		if frac := rate / want; frac < 0.85 {
			t.Errorf("pkt%d prop%v link%.0f frac %.2f q %v base %v",
				tc.pkt, tc.prop, tc.link, frac, c.queueAvg(),
				c.u.ccMinRTTAtLocked(c.now))
		}
		if q := c.queueAvg(); q > 120*time.Millisecond {
			t.Errorf("pkt%d prop%v link%.0f queue %v",
				tc.pkt, tc.prop, tc.link, q)
		}
		if base := c.u.ccMinRTTAtLocked(c.now); base > tc.prop*time.Millisecond+100*time.Millisecond {
			t.Errorf("pkt%d prop%v link%.0f base %v",
				tc.pkt, tc.prop, tc.link, base)
		}
	}
}

func TestExpectedPadLenMatchesSeal(t *testing.T) {
	for _, total := range []float64{64, 100, 200, 500, 1000, 1023, 1024, 2000, 4096} {
		rng := uint64(4242)
		sum := 0
		const n = 20000
		for i := 0; i < n; i++ {
			sum += padLen(int(total), &rng)
		}
		mean := float64(sum) / n
		if want := expectedPadLen(total); mean < want-3 || mean > want+3 {
			t.Errorf("total %.0f sampled pad %.1f expected %.1f", total, mean, want)
		}
	}
}

func TestLengtheningProbeVerdict(t *testing.T) {
	for _, tc := range [][2]time.Duration{{100, 1000}, {185, 700}, {185, 500}, {300, 1000}} {
		c := newProbeSim(tc[0]*time.Millisecond, 400_000, 1200, true)
		c.run(20, 5)
		c.prop = tc[1] * time.Millisecond
		rate := c.run(30, 10)
		want := 400_000 * 1200 / c.meanWire()
		if frac := rate / want; frac < 0.85 {
			t.Errorf("len %v->%v frac %.2f base %v", tc[0], tc[1], frac,
				c.u.ccMinRTTAtLocked(c.now))
		}
		base := c.u.ccMinRTTAtLocked(c.now)
		if base < tc[1]*time.Millisecond-50*time.Millisecond ||
			base > tc[1]*time.Millisecond+50*time.Millisecond {
			t.Errorf("len %v->%v base %v", tc[0], tc[1], base)
		}
	}
}

func TestCrossTrafficFairWindow(t *testing.T) {
	for _, tc := range []struct {
		cross   int
		minFrac float64
	}{
		{75_000, 0.40}, {150_000, 0.24}, {200_000, 0.16}, {300_000, 0.12},
	} {
		c := newProbeSim(185*time.Millisecond, 400_000, 1200, true)
		c.run(20, 5)
		c.crossWin = tc.cross
		rate := c.run(90, 20)
		want := 400_000 * 1200 / c.meanWire()
		if frac := rate / want; frac < tc.minFrac {
			t.Errorf("cross%d frac %.2f q %v base %v", tc.cross, frac,
				c.queueAvg(), c.u.ccMinRTTAtLocked(c.now))
		}
		if base := c.u.ccMinRTTAtLocked(c.now); base > 285*time.Millisecond {
			t.Errorf("cross%d base %v past lifetime band", tc.cross, base)
		}
	}
}

func TestAckGridSweep(t *testing.T) {
	for _, grid := range []time.Duration{0, 25, 50, 100, 200, 470} {
		c := newProbeSim(185*time.Millisecond, 400_000, 1200, false)
		c.ackGrid = grid * time.Millisecond
		rate := c.run(60, 20)
		want := 400_000 * 1200 / c.meanWire()
		if frac := rate / want; frac < 0.85 {
			t.Errorf("grid%v frac %.2f q %v bwEst %.0f", grid, frac,
				c.queueAvg(), c.u.bwEst)
		}
		if bwFrac := c.u.bwEst / (want * 1224 / 1200); bwFrac > 1.15 {
			t.Errorf("grid%v bwEst frac %.2f", grid, bwFrac)
		}
		qLimit := 90 * time.Millisecond
		if grid > 200 {
			qLimit = 160 * time.Millisecond
		}
		if q := c.queueAvg(); q > qLimit {
			t.Errorf("grid%v queue %v", grid, q)
		}
	}
}

func TestTunerFlapGrid(t *testing.T) {
	for _, tc := range []struct {
		short, long time.Duration
		link        float64
		qLimit      time.Duration
	}{
		{185, 700, 50_000, 130}, {185, 700, 40_000, 120},
		{50, 1000, 400_000, 120}, {185, 350, 400_000, 250},
		{185, 700, 400_000, 120}, {20, 250, 50_000, 150},
		{300, 1000, 2_000_000, 120}, {50, 350, 40_000, 150},
	} {
		s := newTunerFluidSim(tc.short*time.Millisecond, tc.link, 10_000_000)
		s.run(30)
		s.prop = tc.long * time.Millisecond
		s.run(60)
		s.prop = tc.short * time.Millisecond
		sum := 0.0
		for i := 0; i < 150; i++ {
			r := s.step()
			if i >= 100 {
				sum += r
			}
		}
		if frac := sum / 50 / tc.link; frac < 0.97 {
			t.Errorf("flap %v->%v link%.0f frac %.3f endQ %v",
				tc.short, tc.long, tc.link, frac, s.queueDelay())
		}
		if q := s.queueDelay(); q > tc.qLimit*time.Millisecond {
			t.Errorf("flap %v->%v link%.0f endQ %v level %d base %v",
				tc.short, tc.long, tc.link, q, s.tuner.level, s.tuner.minRTT)
		}
	}
}

func TestTunerCrossShare(t *testing.T) {
	for _, tc := range []struct {
		cross   float64
		minFrac float64
	}{
		{75_000, 0.24}, {150_000, 0.35}, {200_000, 0.30}, {300_000, 0.20},
	} {
		s := newTunerFluidSim(185*time.Millisecond, 400_000, 10_000_000)
		s.crossWin = tc.cross
		s.run(180)
		sum := 0.0
		for i := 0; i < 150; i++ {
			sum += s.step()
		}
		if frac := sum / 150 / 400_000; frac < tc.minFrac {
			t.Errorf("tuner cross%.0f frac %.2f q %v level %d",
				tc.cross, frac, s.queueDelay(), s.tuner.level)
		}
	}
}

func TestScrubDerivedPaths(t *testing.T) {
	secret := "/home/exampleuser/.config/specter/client.toml"
	for _, in := range []string{
		"open /home/exampleuser/.config/specter/client.toml failed",
		"open /home/exampleuser/.config/specter/client.ticket failed",
		`open \home\exampleuser\.config\specter\client.toml failed`,
		"user exampleuser denied",
	} {
		out := scrubSecrets(in, secret)
		for _, leak := range []string{"exampleuser", "specter", "client.toml", "client.ticket"} {
			if strings.Contains(out, leak) {
				t.Errorf("scrub %q leaked %q: %q", in, leak, out)
			}
		}
	}
}

func TestGrantZeroTimestampNotActive(t *testing.T) {
	trunk := &muxTrunk{streams: map[uint32]*muxStream{}}
	for i := 0; i < 8; i++ {
		s := &muxStream{id: uint32(i + 1), recvTgt: muxInitWin}
		trunk.streams[s.id] = s
	}
	demand := &muxStream{id: 99, recvTgt: muxInitWin, outBytes: 1000}
	trunk.streams[demand.id] = demand
	trunk.reclaimIdleWindows(time.Now())
	if got := trunk.activeStreams.Load(); got != 1 {
		t.Errorf("active streams %d, want 1 (demand only)", got)
	}
}

func TestAckShareFloorAtUploadFloor(t *testing.T) {
	u := &udpSession{srtt: 185 * time.Millisecond}
	u.bwEst = 1000
	if got := u.ackShareIntervalLocked(); got > 50*time.Millisecond {
		t.Errorf("ack share interval %v at upload floor", got)
	}
}

func TestFrameWireChargeSmallFrames(t *testing.T) {
	if got := frameWireCharge(true, 100); got > 120 {
		t.Errorf("udp small frame charge %d", got)
	}
}
