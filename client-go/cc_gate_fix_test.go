package main

import (
	"testing"
	"time"
)

// Packet-level gate simulation with variable packet
// size, aggregated ACK samples, and an optional
// dynamic advertised window. Pacing and the
// inflight cap are read at simulation time, ACK
// samples aggregate a configurable packet count,
// and the advertised window can follow the proven
// receive rate instead of standing fixed.
type gateSim struct {
	u      *udpSession
	recvU  *udpSession
	now    time.Time
	prop   time.Duration
	link   float64 // wire bytes/s
	pkt    int     // payload bytes per packet
	agg    int     // packets per ACK sample
	rwnd   int
	dynWin bool
	cross  int // cross-traffic window bytes
	offer  float64

	queueFree   time.Time
	acks        []gateAck
	ackHead     int
	tokens      float64
	offerTokens float64
	lastRefill  time.Time
	inflight    int
	crossFlight int
	delivered   int64
	queueSum    time.Duration
	queueN      int
	queueMax    time.Duration
	measureFrom time.Time
	aggBytes    int
	aggCount    int
	aggRTT      time.Duration
}

type gateAck struct {
	at    time.Time
	sent  time.Time
	bytes int // acked bytes, prefix included
	cross bool
}

func gateWire(payload int) float64 {
	total := float64(udpHdrLen+2+udpDataPrefix+payload) + 16
	step := 256.0
	if total < 1024 {
		step = 64
	} else if total < 4096 {
		step = 128
	}
	wire := total + step/2
	if wire > total+maxPad {
		wire = total + maxPad
	}
	if wire > udpMaxTotal {
		wire = udpMaxTotal
	}
	return wire
}

func newGateSim(prop time.Duration, link float64,
	seeded bool) *gateSim {
	udpCCDelayCached.Store(true)
	u := &udpSession{
		ceiling:    400e6 / 8,
		cwnd:       16 << 10,
		ssthresh:   2 << 20,
		rwndRemote: 16 << 20,
	}
	now := time.Now()
	if seeded {
		rate := link * float64(udpMaxChunk+udpDataPrefix) /
			gateWire(udpMaxChunk)
		u.cwnd = rate * (prop + ccQueueTarget).Seconds()
		u.ssthresh = u.cwnd
		u.srtt = prop
		u.rttvar = prop / 10
		u.minRTT, u.minRTTAt = prop, now
		u.bwEst, u.bwEstAt = rate, now
		u.ccDelivered = rate
		u.ccBwPeak, u.ccBwPeakAt = rate, now
		u.lastRTTAt = now
		u.ccAckPktBytes = udpMaxChunk + udpDataPrefix
	}
	return &gateSim{u: u, recvU: &udpSession{},
		now: now, prop: prop, link: link,
		pkt: udpMaxChunk, agg: 1, rwnd: 16 << 20}
}

func (g *gateSim) payloadRate() float64 {
	return g.link * float64(g.pkt) / gateWire(g.pkt)
}

func (g *gateSim) run(seconds, measure float64) float64 {
	end := g.now.Add(time.Duration(seconds * float64(time.Second)))
	g.measureFrom = end.Add(
		-time.Duration(measure * float64(time.Second)))
	g.delivered = 0
	g.queueSum, g.queueN, g.queueMax = 0, 0, 0
	enqueue := func(cross bool, payload int) {
		wire := gateWire(payload)
		depart := g.now
		if g.queueFree.After(depart) {
			depart = g.queueFree
		}
		queueDelay := depart.Sub(g.now)
		depart = depart.Add(time.Duration(
			wire / g.link * float64(time.Second)))
		g.queueFree = depart
		if !cross && !g.now.Before(g.measureFrom) {
			g.queueSum += queueDelay
			g.queueN++
			if queueDelay > g.queueMax {
				g.queueMax = queueDelay
			}
		}
		g.acks = append(g.acks, gateAck{
			at: depart.Add(g.prop), sent: g.now,
			bytes: payload + udpDataPrefix, cross: cross})
	}
	for g.now.Before(end) {
		u := g.u
		if !g.lastRefill.IsZero() {
			dt := g.now.Sub(g.lastRefill).Seconds()
			rate := u.paceRateAtLocked(g.now)
			g.tokens += dt * rate
			if burst := paceBurst(rate); g.tokens > burst {
				g.tokens = burst
			}
			if g.offer > 0 {
				g.offerTokens += dt * g.offer
				if g.offerTokens > float64(g.pkt) {
					g.offerTokens = float64(g.pkt)
				}
			}
		}
		g.lastRefill = g.now
		for g.crossFlight+udpMaxChunk <= g.cross {
			g.crossFlight += udpMaxChunk
			enqueue(true, udpMaxChunk)
		}
		rwnd := g.rwnd
		if g.dynWin {
			rwnd = g.recvU.recvCapAtLocked(g.now)
		}
		for {
			window := int(u.cwnd)
			if capB := u.ccInflightCapAtLocked(g.now); capB > 0 &&
				capB < window {
				window = capB
			}
			if rwnd < window {
				window = rwnd
			}
			if window > 0 && window < ccMinWindow &&
				rwnd >= ccMinWindow {
				window = ccMinWindow
			}
			acked := g.pkt + udpDataPrefix
			if g.inflight+acked > window ||
				g.tokens < gateWire(g.pkt) {
				break
			}
			if g.offer > 0 {
				if g.offerTokens < float64(g.pkt) {
					break
				}
				g.offerTokens -= float64(g.pkt)
			}
			g.tokens -= gateWire(g.pkt)
			g.inflight += acked
			u.inflightByt = g.inflight
			if g.offer > 0 {
				u.backlogByt = 0
			} else {
				u.backlogByt = 1 << 20
			}
			enqueue(false, g.pkt)
		}
		next := end
		if g.ackHead < len(g.acks) &&
			g.acks[g.ackHead].at.Before(next) {
			next = g.acks[g.ackHead].at
		}
		if g.tokens < gateWire(g.pkt) {
			if rate := u.paceRateAtLocked(g.now); rate > 0 {
				at := g.now.Add(time.Duration(
					(gateWire(g.pkt) - g.tokens) / rate *
						float64(time.Second)))
				if at.Before(next) {
					next = at
				}
			}
		}
		if g.offer > 0 && g.offerTokens < float64(g.pkt) {
			at := g.now.Add(time.Duration(
				(float64(g.pkt) - g.offerTokens) / g.offer *
					float64(time.Second)))
			if at.Before(next) {
				next = at
			}
		}
		if !next.After(g.now) {
			next = g.now.Add(time.Microsecond)
		}
		g.now = next
		for g.ackHead < len(g.acks) {
			ev := g.acks[g.ackHead]
			if ev.at.After(g.now) {
				break
			}
			g.ackHead++
			if ev.cross {
				g.crossFlight -= udpMaxChunk
				continue
			}
			g.inflight -= ev.bytes
			if g.inflight < 0 {
				g.inflight = 0
			}
			u.inflightByt = g.inflight
			if g.offer > 0 {
				u.backlogByt = 0
			} else {
				u.backlogByt = 1 << 20
			}
			rtt := ev.at.Sub(ev.sent)
			if rtt < time.Millisecond {
				rtt = time.Millisecond
			}
			g.aggBytes += ev.bytes
			g.aggCount++
			g.aggRTT = rtt
			if g.dynWin {
				g.recvU.noteRecvBytesLocked(ev.bytes, g.now)
			}
			if !g.now.Before(g.measureFrom) {
				g.delivered += int64(ev.bytes - udpDataPrefix)
			}
			if g.aggCount < g.agg {
				continue
			}
			ackedBytes := g.aggBytes
			g.aggBytes, g.aggCount = 0, 0
			if u.srtt == 0 {
				u.srtt = g.aggRTT
				u.rttvar = g.aggRTT / 2
			} else {
				diff := u.srtt - g.aggRTT
				if diff < 0 {
					diff = -diff
				}
				u.rttvar = (3*u.rttvar + diff) / 4
				u.srtt = (7*u.srtt + g.aggRTT) / 8
			}
			u.noteAckPktBytesLocked(
				float64(ackedBytes) / float64(g.agg))
			u.ccSampleLocked(g.aggRTT, ackedBytes, g.now)
			if u.cwnd < u.ssthresh {
				u.cwnd += float64(ackedBytes)
			} else if u.cwnd > 0 {
				u.cwnd += float64(ackedBytes) * 1200 / u.cwnd
			}
			if u.cwnd > 64<<20 {
				u.cwnd = 64 << 20
			}
		}
		if g.ackHead > 4096 {
			g.acks = append(g.acks[:0], g.acks[g.ackHead:]...)
			g.ackHead = 0
		}
	}
	if measure <= 0 {
		return 0
	}
	return float64(g.delivered) / measure
}

func (g *gateSim) queueAvg() time.Duration {
	if g.queueN == 0 {
		return 0
	}
	return g.queueSum / time.Duration(g.queueN)
}

// A collapsed estimate recovers under backlog: the
// long ACK spacing a slow pacer serializes is the
// delivery clock, not a stall to discard.
func TestGateEstimateSealRecovery(t *testing.T) {
	// Link depression: delivery falls to a twentieth
	// and the estimate must follow, then serve the
	// depressed link.
	g := newGateSim(185*time.Millisecond, 400_000, true)
	g.run(10, 5)
	g.link = 20_000
	rate := g.run(30, 10)
	t.Logf("depress rate %.0f want %.0f bwEst %.0f queue %v "+
		"boost %.2f pace %.0f srtt %v trough %v baseline %v delivered %.0f cwnd %.0f",
		rate, g.payloadRate(), g.u.bwEst, g.queueAvg(),
		g.u.ccProbeBoost, g.u.paceRateAtLocked(g.now), g.u.srtt,
		g.u.ccTroughLocked(g.now), g.u.ccMinRTTAtLocked(g.now),
		g.u.ccDelivered, g.u.cwnd)
	if rate < g.payloadRate()*0.85 {
		t.Errorf("depress rate %.0f, want >= 85%% of %.0f",
			rate, g.payloadRate())
	}
	// Small packets, then bulk: the estimate must
	// not seal at the small-packet pacing floor.
	g = newGateSim(185*time.Millisecond, 400_000, true)
	g.run(10, 5)
	g.pkt = 100
	g.run(30, 10)
	t.Logf("small bwEst %.0f pace %.0f",
		g.u.bwEst, g.u.paceRateAtLocked(g.now))
	g.pkt = udpMaxChunk
	rate = g.run(30, 10)
	t.Logf("small-to-bulk rate %.0f want %.0f bwEst %.0f queue %v",
		rate, g.payloadRate(), g.u.bwEst, g.queueAvg())
	if rate < g.payloadRate()*0.85 {
		t.Errorf("small-to-bulk rate %.0f, want >= 85%% of %.0f",
			rate, g.payloadRate())
	}
}

// Cold starts on long paths reach the link within
// thirty seconds without standing a deep queue.
func TestGateColdLongRTT(t *testing.T) {
	for _, prop := range []time.Duration{
		700 * time.Millisecond,
		1000 * time.Millisecond,
		1500 * time.Millisecond,
	} {
		for _, link := range []float64{400_000, 10_000_000} {
			g := newGateSim(prop, link, false)
			rate := g.run(30, 10)
			t.Logf("cold %v link %.0f rate %.0f want %.0f "+
				"bwEst %.0f queue %v max %v baseline %v",
				prop, link, rate, g.payloadRate(),
				g.u.bwEst, g.queueAvg(), g.queueMax,
				g.u.ccMinRTTAtLocked(g.now))
			if rate < g.payloadRate()*0.85 {
				t.Errorf("cold %v link %.0f rate %.0f, "+
					"want >= 85%% of %.0f",
					prop, link, rate, g.payloadRate())
			}
			if g.queueAvg() > 120*time.Millisecond {
				t.Errorf("cold %v link %.0f queue avg %v, "+
					"want <= 120ms", prop, link, g.queueAvg())
			}
		}
	}
}

// Small-packet bulk delivery reaches the payload
// rate the wire cost allows.
func TestGateSmallPacketBulk(t *testing.T) {
	g := newGateSim(185*time.Millisecond, 400_000, true)
	g.pkt = 100
	rate := g.run(60, 20)
	t.Logf("small bulk rate %.0f want %.0f bwEst %.0f queue %v",
		rate, g.payloadRate(), g.u.bwEst, g.queueAvg())
	if rate < g.payloadRate()*0.85 {
		t.Errorf("small bulk rate %.0f, want >= 85%% of %.0f",
			rate, g.payloadRate())
	}
}

// A shortened route drains its queue and the tail
// stands near the target, not in a pacing cycle.
func TestGateShorteningQueueTail(t *testing.T) {
	g := newGateSim(700*time.Millisecond, 400_000, true)
	g.run(30, 10)
	g.prop = 185 * time.Millisecond
	g.run(30, 10)
	rate := g.run(30, 30)
	t.Logf("shorten rate %.0f bwEst %.0f queue %v max %v "+
		"baseline %v pace %.0f",
		rate, g.u.bwEst, g.queueAvg(), g.queueMax,
		g.u.ccMinRTTAtLocked(g.now),
		g.u.paceRateAtLocked(g.now))
	if rate < g.payloadRate()*0.85 {
		t.Errorf("shorten rate %.0f, want >= 85%% of %.0f",
			rate, g.payloadRate())
	}
	if g.queueAvg() > 60*time.Millisecond {
		t.Errorf("shorten tail queue avg %v, want <= 60ms",
			g.queueAvg())
	}
}

// Cross traffic keeps a usable share without the
// baseline absorbing the standing queue whole.
func TestGateCrossShareQueue(t *testing.T) {
	for _, tc := range []struct {
		cross   int
		minRate float64
		maxQ    time.Duration
	}{
		{75_000, 0.50, 260 * time.Millisecond},
		// A 200KiB cross window stands most of
		// the queue itself: a larger share needs
		// an own window whose queue sum passes
		// the bound, so the bound prices a
		// usable share against that floor while
		// the baseline stays at propagation.
		{200_000, 0.10, 490 * time.Millisecond},
	} {
		g := newGateSim(185*time.Millisecond, 400_000, true)
		g.cross = tc.cross
		rate := g.run(90, 20)
		t.Logf("cross %d rate %.0f queue %v max %v baseline %v bwEst %.0f "+
			"cwnd %.0f cap %d pace %.0f sealed %v delivered %.0f peak %.0f srtt %v trough %v",
			tc.cross, rate, g.queueAvg(), g.queueMax,
			g.u.ccMinRTTAtLocked(g.now), g.u.bwEst, g.u.cwnd,
			g.u.ccInflightCapAtLocked(g.now),
			g.u.paceRateAtLocked(g.now), g.u.ccSealedProbe,
			g.u.ccDelivered, g.u.ccBwPeak, g.u.srtt,
			g.u.ccTroughLocked(g.now))
		if rate < g.payloadRate()*tc.minRate {
			t.Errorf("cross %d rate %.0f, want >= %.0f%%",
				tc.cross, rate, tc.minRate*100)
		}
		if g.queueAvg() > tc.maxQ {
			t.Errorf("cross %d queue avg %v, want <= %v",
				tc.cross, g.queueAvg(), tc.maxQ)
		}
	}
}

// Aggregated ACK samples and a dynamic advertised
// window still ramp a cold long path.
func TestGateAggregatedAckDynamicWindow(t *testing.T) {
	g := newGateSim(700*time.Millisecond, 400_000, false)
	g.agg = 8
	g.dynWin = true
	// The receiver earns no RTT sample in a
	// unidirectional flow; its window derives
	// from the proven receive rate alone.
	rate := g.run(30, 10)
	t.Logf("agg dynwin rate %.0f want %.0f bwEst %.0f queue %v rwnd %d",
		rate, g.payloadRate(), g.u.bwEst, g.queueAvg(),
		g.recvU.recvCapAtLocked(g.now))
	if rate < g.payloadRate()*0.85 {
		t.Errorf("agg dynwin rate %.0f, want >= 85%% of %.0f",
			rate, g.payloadRate())
	}
}
