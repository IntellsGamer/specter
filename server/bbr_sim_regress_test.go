package main

import (
	"testing"
	"time"
)

// Packet-level simulation of the server sender against a
// FIFO bottleneck: real padded wire lengths, aggregated
// ACKs, a dynamic advertised window, pacing and inflight
// caps from the session state. Virtual time drives the
// BBR entry points directly; the RTT estimator mirrors
// the ACK path.

type simPkt struct {
	pkt       *udpPkt
	deliverAt time.Time
	queueWait time.Duration
}

type simAck struct {
	at    time.Time
	acked []*udpPkt
	echo  *udpPkt
	rwnd  uint32
}

type bbrSim struct {
	s          *udpSession
	now        time.Time
	prop       time.Duration // round-trip propagation delay
	rate       float64       // bottleneck wire bytes/s
	ackEvery   int
	rwndCap    int // advertised window ceiling, payload bytes
	linkFreeAt time.Time
	inflightQ  []simPkt
	ackQ       []simAck
	sinceAck   int
	pendingAck []*udpPkt
	lastAckGen time.Time
	tokens     float64
	delivered  int64 // payload bytes delivered to receiver
	delivWire  int64
	// tail metrics, reset by markTail
	tailStart   time.Time
	tailDeliv   int64
	tailWire    int64
	tailQueue   time.Duration
	tailPackets int
}

func newBBRSim(prop time.Duration, rate float64, ackEvery int) *bbrSim {
	base := time.Unix(1_700_000_000, 0)
	s := &udpSession{
		cwnd: 16 << 10, ssthresh: 2 << 20,
		nextSeq: 1, lastAckNext: 1, peerRwnd: 256 << 10,
		unacked: map[uint64]*udpPkt{},
		sendBuf: make([]byte, 1<<20),
	}
	// Deterministic gain phase for the sim; phase
	// randomization has its own test.
	s.bbr.cycleSeeded = true
	return &bbrSim{
		s: s, now: base, prop: prop, rate: rate,
		ackEvery: ackEvery, rwndCap: 2 << 20,
		linkFreeAt: base, lastAckGen: base,
	}
}

func (sim *bbrSim) markTail() {
	sim.tailStart = sim.now
	sim.tailDeliv = 0
	sim.tailWire = 0
	sim.tailQueue = 0
	sim.tailPackets = 0
}

func (sim *bbrSim) tailUtil() float64 {
	dur := sim.now.Sub(sim.tailStart).Seconds()
	if dur <= 0 || sim.rate <= 0 {
		return 0
	}
	return float64(sim.tailWire) / (sim.rate * dur)
}

func (sim *bbrSim) tailQueueAvg() time.Duration {
	if sim.tailPackets == 0 {
		return 0
	}
	return sim.tailQueue / time.Duration(sim.tailPackets)
}

func (sim *bbrSim) step(dt time.Duration) {
	s := sim.s
	sim.now = sim.now.Add(dt)
	// Pacing refill.
	rate := s.pacerRate()
	burst := ccPaceBurst(rate)
	sim.tokens += rate * dt.Seconds()
	if sim.tokens > burst {
		sim.tokens = burst
	}
	// Send while window and tokens allow; backlog is
	// always present.
	if cap(s.sendBuf) < 1<<20 {
		s.sendBuf = make([]byte, 1<<20)
	} else {
		s.sendBuf = s.sendBuf[:1<<20]
	}
	for {
		window := int(s.cwnd)
		if int(s.peerRwnd) < window {
			window = int(s.peerRwnd)
		}
		s.bbrMaybeProbeRTT(sim.now)
		if cap := s.bbrInflightCap(); cap < window {
			window = cap
		}
		if s.inflight >= window || len(s.unacked) >= 1024 {
			break
		}
		chunk := udpDataMax
		if rem := window - s.inflight; chunk > rem {
			chunk = rem
		}
		if chunk <= 0 {
			break
		}
		wireLen := paddedWireLen(24 + chunk)
		if sim.tokens < float64(wireLen) {
			break
		}
		sim.tokens -= float64(wireLen)
		seq := s.nextSeq
		s.nextSeq++
		pkt := &udpPkt{
			seq: seq, data: make([]byte, chunk),
			wire: make([]byte, wireLen), sendTs: uint32(seq),
		}
		s.unacked[seq] = pkt
		s.inflight += chunk
		s.markSent(pkt, sim.now)
		service := time.Duration(float64(wireLen) / sim.rate *
			float64(time.Second))
		start := sim.now
		if sim.linkFreeAt.After(start) {
			start = sim.linkFreeAt
		}
		finish := start.Add(service)
		sim.linkFreeAt = finish
		sim.inflightQ = append(sim.inflightQ, simPkt{
			pkt:       pkt,
			deliverAt: finish.Add(sim.prop / 2),
			queueWait: start.Sub(sim.now),
		})
	}
	// Deliveries generate aggregated ACKs.
	for len(sim.inflightQ) > 0 &&
		!sim.inflightQ[0].deliverAt.After(sim.now) {
		sp := sim.inflightQ[0]
		sim.inflightQ = sim.inflightQ[1:]
		sim.delivered += int64(len(sp.pkt.data))
		sim.delivWire += int64(len(sp.pkt.wire))
		if !sim.tailStart.IsZero() {
			sim.tailDeliv += int64(len(sp.pkt.data))
			sim.tailWire += int64(len(sp.pkt.wire))
			sim.tailQueue += sp.queueWait
			sim.tailPackets++
		}
		sim.pendingAck = append(sim.pendingAck, sp.pkt)
		sim.sinceAck++
		if sim.sinceAck >= sim.ackEvery {
			sim.flushAck(sp.deliverAt)
		}
	}
	// Delayed-ACK flush so a drained flight still clocks.
	if len(sim.pendingAck) > 0 &&
		sim.now.Sub(sim.lastAckGen) > 25*time.Millisecond {
		sim.flushAck(sim.now)
	}
	// ACK arrivals.
	for len(sim.ackQ) > 0 && !sim.ackQ[0].at.After(sim.now) {
		ack := sim.ackQ[0]
		sim.ackQ = sim.ackQ[1:]
		sim.applyAck(ack)
	}
}

func (sim *bbrSim) flushAck(at time.Time) {
	if len(sim.pendingAck) == 0 {
		return
	}
	acked := sim.pendingAck
	sim.pendingAck = nil
	sim.sinceAck = 0
	sim.lastAckGen = at
	// Dynamic advertised window: receiver buffer less
	// what is still in flight toward it.
	rwnd := sim.rwndCap - sim.s.inflight
	if rwnd < 0 {
		rwnd = 0
	}
	sim.ackQ = append(sim.ackQ, simAck{
		at:    at.Add(sim.prop / 2),
		acked: acked,
		echo:  acked[len(acked)-1],
		rwnd:  uint32(rwnd),
	})
}

func (sim *bbrSim) applyAck(ack simAck) {
	s := sim.s
	ackedWire := 0
	ackedBytes := 0
	for _, pkt := range ack.acked {
		if _, ok := s.unacked[pkt.seq]; !ok {
			continue
		}
		delete(s.unacked, pkt.seq)
		s.inflight -= len(pkt.data)
		ackedWire += bbrWireLen(pkt)
		ackedBytes += len(pkt.data)
	}
	if s.inflight < 0 {
		s.inflight = 0
	}
	s.peerRwnd = ack.rwnd
	if ack.echo != nil {
		sample := ack.at.Sub(ack.echo.sentAt)
		if sample < time.Millisecond {
			sample = time.Millisecond
		}
		s.lastRTTAt = ack.at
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
		s.bbrOnRTTSample(ack.at, sample, ack.echo)
	}
	if ackedWire > 0 {
		s.ccOnAcked(ack.at, ack.acked, ackedBytes, ackedWire)
	}
}

func (sim *bbrSim) run(dur time.Duration) {
	dt := 500 * time.Microsecond
	if sim.prop > 500*time.Millisecond {
		dt = 2 * time.Millisecond
	}
	for end := sim.now.Add(dur); sim.now.Before(end); {
		sim.step(dt)
	}
}

// A bottleneck collapse under ACKs every two datagrams
// must expire the stale estimate within seconds, not
// pace into a multi-second queue at the old rate.
func TestSimCollapseAckEveryTwo(t *testing.T) {
	bbrCfg(t)
	sim := newBBRSim(185*time.Millisecond, 400_000, 2)
	sim.run(10 * time.Second)
	if sim.s.bbr.bw < 300_000 {
		t.Fatalf("pre-collapse bw %v, want near 400k", sim.s.bbr.bw)
	}
	sim.rate = 50_000
	sim.markTail()
	sim.run(5 * time.Second)
	if sim.s.bbr.bw >= 100_000 {
		t.Fatalf("bw %v 5s after collapse to 50k, want < 100k",
			sim.s.bbr.bw)
	}
	sim.markTail()
	sim.run(5 * time.Second)
	if q := sim.tailQueueAvg(); q >= 600*time.Millisecond {
		t.Fatalf("tail queue avg %v after collapse, want < 600ms", q)
	}
	if sim.s.bbr.bw >= 100_000 {
		t.Fatalf("tail bw %v, want < 2x the 50k link", sim.s.bbr.bw)
	}
	t.Logf("bw %.0f minRTT %v srtt %v qAvg %v util %.3f",
		sim.s.bbr.bw, sim.s.minRTT, sim.s.srtt,
		sim.tailQueueAvg(), sim.tailUtil())
}

// On a slow link the propagation baseline must stay near
// propagation plus one packet of serialization, not
// re-base on queue-inflated probe samples.
func TestSimProbeRTTSlowLinkBaseline(t *testing.T) {
	bbrCfg(t)
	sim := newBBRSim(20*time.Millisecond, 50_000, 2)
	sim.run(15 * time.Second)
	sim.markTail()
	sim.run(10 * time.Second)
	tx := time.Duration(float64(paddedWireLen(24+udpDataMax)) /
		50_000 * float64(time.Second))
	limit := (20*time.Millisecond + tx) * 3 / 2
	if sim.s.minRTT > limit {
		t.Fatalf("minRTT %v, want <= %v (1.5x prop+tx)",
			sim.s.minRTT, limit)
	}
	if q := sim.tailQueueAvg(); q >= 60*time.Millisecond {
		t.Fatalf("tail queue avg %v, want < 60ms", q)
	}
	t.Logf("bw %.0f minRTT %v srtt %v qAvg %v util %.3f",
		sim.s.bbr.bw, sim.s.minRTT, sim.s.srtt,
		sim.tailQueueAvg(), sim.tailUtil())
}

// A route that lengthens under load re-baselines and
// keeps utilizing the path instead of standing at a
// window sized for the old propagation delay.
func TestSimRouteLengthens(t *testing.T) {
	bbrCfg(t)
	sim := newBBRSim(20*time.Millisecond, 400_000, 2)
	sim.run(8 * time.Second)
	sim.prop = 185 * time.Millisecond
	sim.run(12 * time.Second)
	sim.markTail()
	sim.run(8 * time.Second)
	if u := sim.tailUtil(); u < 0.90 {
		t.Fatalf("lengthened-route utilization %.3f, want >= 0.90 (bw %.0f minRTT %v qAvg %v)",
			u, sim.s.bbr.bw, sim.s.minRTT, sim.tailQueueAvg())
	}
	if sim.s.minRTT < 150*time.Millisecond {
		t.Fatalf("minRTT %v did not follow lengthened route",
			sim.s.minRTT)
	}
	t.Logf("bw %.0f minRTT %v qAvg %v util %.3f",
		sim.s.bbr.bw, sim.s.minRTT, sim.tailQueueAvg(), sim.tailUtil())
}

// A bottleneck rate that flaps does not leave the
// estimate stuck at either extreme with a standing
// queue.
func TestSimRateFlap(t *testing.T) {
	bbrCfg(t)
	sim := newBBRSim(100*time.Millisecond, 400_000, 2)
	sim.run(8 * time.Second)
	for i := 0; i < 6; i++ {
		if i%2 == 0 {
			sim.rate = 100_000
		} else {
			sim.rate = 400_000
		}
		sim.run(3 * time.Second)
	}
	sim.rate = 400_000
	sim.run(4 * time.Second)
	sim.markTail()
	sim.run(6 * time.Second)
	if u := sim.tailUtil(); u < 0.90 {
		t.Fatalf("post-flap utilization %.3f, want >= 0.90 (bw %.0f qAvg %v)",
			u, sim.s.bbr.bw, sim.tailQueueAvg())
	}
	if q := sim.tailQueueAvg(); q >= 600*time.Millisecond {
		t.Fatalf("post-flap queue avg %v, want < 600ms", q)
	}
	t.Logf("bw %.0f minRTT %v qAvg %v util %.3f",
		sim.s.bbr.bw, sim.s.minRTT, sim.tailQueueAvg(), sim.tailUtil())
}

// Delivery capped by a small advertised window does
// not pin the estimate at the cap rate after the
// window opens.
func TestSimRwndCapOpens(t *testing.T) {
	bbrCfg(t)
	sim := newBBRSim(185*time.Millisecond, 400_000, 2)
	sim.rwndCap = 24 << 10
	sim.s.peerRwnd = 24 << 10
	sim.run(10 * time.Second)
	sim.rwndCap = 2 << 20
	sim.run(8 * time.Second)
	sim.markTail()
	sim.run(8 * time.Second)
	if u := sim.tailUtil(); u < 0.85 {
		t.Fatalf("post-cap utilization %.3f, want >= 0.85 (bw %.0f qAvg %v)",
			u, sim.s.bbr.bw, sim.tailQueueAvg())
	}
	t.Logf("bw %.0f minRTT %v qAvg %v util %.3f",
		sim.s.bbr.bw, sim.s.minRTT, sim.tailQueueAvg(), sim.tailUtil())
}

// A long propagation path must not pay a full-RTT
// PROBE_RTT stall every filter window in steady state.
func TestSimLongPathUtilization(t *testing.T) {
	bbrCfg(t)
	sim := newBBRSim(1500*time.Millisecond, 400_000, 2)
	sim.run(35 * time.Second)
	sim.markTail()
	sim.run(15 * time.Second)
	if u := sim.tailUtil(); u < 0.95 {
		t.Fatalf("tail utilization %.3f, want >= 0.95 (bw %.0f minRTT %v)",
			u, sim.s.bbr.bw, sim.s.minRTT)
	}
	t.Logf("bw %.0f minRTT %v srtt %v qAvg %v util %.3f",
		sim.s.bbr.bw, sim.s.minRTT, sim.s.srtt,
		sim.tailQueueAvg(), sim.tailUtil())
}
