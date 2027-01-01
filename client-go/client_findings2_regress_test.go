package main

import (
	"testing"
	"time"
)

// Packet simulation with dynamic receive window, demand
// schedule, cross-traffic bursts, and multiple flows
// sharing one FIFO bottleneck. Wire sizes use padLen and
// ACKs aggregate, matching the carrier.

type sim2Flow struct {
	u       *udpSession
	rng     uint64
	tokens  float64
	demand  float64 // bytes of demand credit; <0 means backlogged
	batch   []simPkt
	batchAt time.Time
	deliv   map[int]int64 // delivered wire by whole second
	queue   []time.Duration
	maxQ    time.Duration
}

type sim2Cfg struct {
	prop     time.Duration
	link     float64
	seconds  float64
	payload  int
	ackEvery int
	jitter   time.Duration
	flows    int
	// rwndAt returns the advertised window at elapsed t.
	rwndAt func(t float64) uint32
	// demandAt returns demand rate in payload bytes/sec
	// at elapsed t; negative means backlogged.
	demandAt func(t float64) float64
	// crossAt returns cross-traffic wire bytes/sec.
	crossAt func(t float64) float64
	linkAt  func(t float64) float64
	propAt  func(t float64) time.Duration
	seed    uint64
}

func runSim2(cfg sim2Cfg) []*sim2Flow {
	udpCCDelayCached.Store(true)
	if cfg.payload == 0 {
		cfg.payload = 1200
	}
	if cfg.ackEvery == 0 {
		cfg.ackEvery = 2
	}
	if cfg.flows == 0 {
		cfg.flows = 1
	}
	start := time.Now()
	flows := make([]*sim2Flow, cfg.flows)
	for i := range flows {
		seed := cfg.seed + uint64(i)*0x2545f4914f6cdd1d
		if seed == 0 {
			seed = 0x9e3779b97f4a7c15 + uint64(i)*0x2545f4914f6cdd1d
		}
		flows[i] = &sim2Flow{
			u: &udpSession{cwnd: 16 << 10, ssthresh: 2 << 20,
				ceiling: 400e6 / 8, backlogByt: 1 << 30,
				rwndRemote: 4 << 20, lastRTTAt: start,
				rng: seed},
			rng:   seed,
			deliv: map[int]int64{},
		}
	}
	var queue []struct {
		f  *sim2Flow
		sp simPkt
	}
	linkFree := start
	lastTick := start
	end := start.Add(time.Duration(cfg.seconds * float64(time.Second)))
	for now := start; now.Before(end); now = now.Add(time.Millisecond) {
		t := now.Sub(start).Seconds()
		dt := now.Sub(lastTick).Seconds()
		lastTick = now
		prop := cfg.prop
		if cfg.propAt != nil {
			prop = cfg.propAt(t)
		}
		link := cfg.link
		if cfg.linkAt != nil {
			link = cfg.linkAt(t)
		}
		cross := 0.0
		if cfg.crossAt != nil {
			cross = cfg.crossAt(t)
		}
		for _, f := range flows {
			u := f.u
			if cfg.rwndAt != nil {
				u.rwndRemote = cfg.rwndAt(t)
			}
			demandRate := -1.0
			if cfg.demandAt != nil {
				demandRate = cfg.demandAt(t)
			}
			if demandRate < 0 {
				u.backlogByt = 1 << 30
				f.demand = -1
			} else {
				if f.demand < 0 {
					f.demand = 0
				}
				f.demand += demandRate * dt
				if f.demand > 1<<20 {
					f.demand = 1 << 20
				}
				u.backlogByt = int(f.demand)
			}
			rate := u.paceRateLocked()
			f.tokens += rate * dt
			if burst := paceBurst(rate); f.tokens > burst {
				f.tokens = burst
			}
			window, _ := u.dataWindowLocked(now)
			for {
				total := udpHdrLen + 2 + udpDataPrefix + cfg.payload + 16
				wire := total + padLen(total, &f.rng)
				if wire > udpMaxTotal {
					wire = udpMaxTotal
				}
				if f.tokens < float64(wire) ||
					(u.inflightByt+wire > window && u.inflightByt > 0) {
					break
				}
				if f.demand >= 0 && f.demand < float64(cfg.payload) {
					break
				}
				if f.demand >= 0 {
					f.demand -= float64(cfg.payload)
					u.backlogByt = int(f.demand)
				}
				f.tokens -= float64(wire)
				p := &udpPkt{data: make([]byte, cfg.payload)}
				u.bbrStampLocked(p, now)
				depart := now
				if linkFree.After(depart) {
					depart = linkFree
				}
				avail := link - cross
				if avail < link*0.05 {
					avail = link * 0.05
				}
				tx := time.Duration(float64(wire) / avail *
					float64(time.Second))
				linkFree = depart.Add(tx)
				jit := time.Duration(0)
				if cfg.jitter > 0 {
					jit = time.Duration(splitmix(&f.rng) %
						uint64(cfg.jitter))
				}
				sp := simPkt{wire: wire, payload: cfg.payload,
					sentAt:     now,
					deliverAt:  depart.Add(tx).Add(prop).Add(jit),
					queueDelay: depart.Sub(now),
					snapshot: bbrAckInfo{wire: int64(wire),
						delivered:   p.bbrDelivered,
						deliveredAt: p.bbrDeliveredAt,
						firstSent:   p.bbrFirstSent,
						sentAt:      now,
						appLimited:  p.bbrAppLimited}}
				// Carry the cap-limited stamp through the
				// snapshot when the field exists on the
				// packet; the stamp helper sets both.
				sp.snapshot.capLimited = p.bbrCapLimited
				sp.snapshot.batchFirstSent = now
				queue = append(queue, struct {
					f  *sim2Flow
					sp simPkt
				}{f, sp})
				u.inflightByt += wire
			}
		}
		// ACK return, aggregated per flow.
		var rest []struct {
			f  *sim2Flow
			sp simPkt
		}
		for _, q := range queue {
			if q.sp.deliverAt.After(now) {
				rest = append(rest, q)
				continue
			}
			if len(q.f.batch) == 0 {
				q.f.batchAt = now
			}
			q.f.batch = append(q.f.batch, q.sp)
		}
		queue = rest
		for _, f := range flows {
			if len(f.batch) == 0 ||
				(len(f.batch) < cfg.ackEvery &&
					now.Sub(f.batchAt) < 10*time.Millisecond) {
				continue
			}
			u := f.u
			var wireSum int64
			payloadSum := 0
			latest := f.batch[len(f.batch)-1]
			earliest := f.batch[0]
			for _, sp := range f.batch {
				wireSum += int64(sp.wire)
				payloadSum += sp.payload + udpDataPrefix
				u.inflightByt -= sp.wire
				f.deliv[int(t)] += int64(sp.wire)
				if t > cfg.seconds*0.6 {
					f.queue = append(f.queue, sp.queueDelay)
				}
				if sp.queueDelay > f.maxQ {
					f.maxQ = sp.queueDelay
				}
			}
			if u.inflightByt < 0 {
				u.inflightByt = 0
			}
			info := latest.snapshot
			info.wire = wireSum
			info.batchFirstSent = earliest.sentAt
			info.batchDelivered = earliest.snapshot.delivered
			info.batchDeliveredAt = earliest.snapshot.deliveredAt
			// A batch is cap/app-limited only if every
			// packet in it was stamped so.
			info.appLimited = true
			info.capLimited = true
			for _, sp := range f.batch {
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
			u.growCwndLocked(payloadSum, info.appLimited || info.capLimited)
			f.batch = nil
		}
	}
	return flows
}

func (f *sim2Flow) rateBetween(t0, t1 int) float64 {
	var sum int64
	for s := t0; s < t1; s++ {
		sum += f.deliv[s]
	}
	return float64(sum) / float64(t1-t0)
}

func (f *sim2Flow) queueAvg() time.Duration {
	if len(f.queue) == 0 {
		return 0
	}
	var sum time.Duration
	for _, q := range f.queue {
		sum += q
	}
	return sum / time.Duration(len(f.queue))
}

// A poisoned minRTT baseline confirmed by queue-inflated
// samples at high inflight must still expire into
// PROBE_RTT within about twenty seconds.
func TestMinRTTPoisonedConfirmationExpires(t *testing.T) {
	udpCCDelayCached.Store(true)
	start := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, backlogByt: 1 << 30,
		inflightByt: 200 << 10, lastRTTAt: start,
		minRTT: 300 * time.Millisecond, minRTTAt: start}
	u.bbr.started = true
	u.bbr.mode = bbrProbeBW
	u.bbr.bw = 400e3
	u.bwEst = 400e3
	probeAt := time.Duration(-1)
	for sec := 1; sec <= 25; sec++ {
		now := start.Add(time.Duration(sec) * time.Second)
		u.lastRTTAt = now
		// 330ms samples: within the confirmation band of
		// the 300ms baseline, far above a 185ms path.
		u.ccSampleLocked(330*time.Millisecond, 12000, now)
		if u.bbr.mode == bbrProbeRTT && probeAt < 0 {
			probeAt = time.Duration(sec) * time.Second
		}
	}
	if probeAt < 0 || probeAt > 20*time.Second {
		t.Fatalf("PROBE_RTT entered at %v, want within 20s", probeAt)
	}
}

// A receive-window cap must not seed or drag the
// bandwidth estimate: after the window opens, delivery
// reaches most of the link within three seconds.
func TestCapLimitedOpenRamp(t *testing.T) {
	flows := runSim2(sim2Cfg{
		prop: 185 * time.Millisecond, link: 400e3, seconds: 30,
		rwndAt: func(t float64) uint32 {
			if t < 20 {
				return 8 << 10
			}
			return 4 << 20
		},
	})
	f := flows[0]
	rate := f.rateBetween(21, 24)
	t.Logf("post-open rate %.0f bw %.0f mode %v cwnd %.0f",
		rate, f.u.bwEst, f.u.bbr.mode, f.u.cwnd)
	if rate < 0.9*400e3 {
		t.Fatalf("rate 1-4s after open %.0f < 90%% of link", rate)
	}
	rate = f.rateBetween(20, 23)
	t.Logf("first-3s rate %.0f", rate)
	if rate < 0.6*400e3 {
		t.Fatalf("rate in first 3s after open %.0f too low", rate)
	}
}

// Link capacity rising must be probed promptly, not at
// the PROBE_BW cycle pace alone.
func TestLinkUpRamp(t *testing.T) {
	flows := runSim2(sim2Cfg{
		prop: 185 * time.Millisecond, link: 100e3, seconds: 30,
		linkAt: func(t float64) float64 {
			if t < 15 {
				return 100e3
			}
			return 400e3
		},
	})
	f := flows[0]
	rate := f.rateBetween(18, 21)
	t.Logf("link-up rate %.0f bw %.0f repeats %d maxRatio %.3f",
		rate, f.u.bwEst, f.u.bbr.probeUpRepeats,
		f.u.bbr.maxSampleRatio)
	if rate < 0.9*400e3 {
		t.Fatalf("rate 3-6s after link-up %.0f < 90%%", rate)
	}
}

// App-limited trickle must not grow an unbounded window
// that dumps into a slow link when bulk starts.
func TestTrickleBurstQueue(t *testing.T) {
	flows := runSim2(sim2Cfg{
		prop: 185 * time.Millisecond, link: 50e3, seconds: 20,
		demandAt: func(t float64) float64 {
			if t < 12 {
				return 12000 // one packet per 100ms
			}
			return -1
		},
	})
	f := flows[0]
	t.Logf("trickle-burst maxQ %v bw %.0f cwnd %.0f rate %.0f",
		f.maxQ, f.u.bwEst, f.u.cwnd, f.rateBetween(17, 20))
	if f.maxQ > 200*time.Millisecond {
		t.Fatalf("burst queue %v > 200ms", f.maxQ)
	}
	if rate := f.rateBetween(17, 20); rate < 0.9*50e3 {
		t.Fatalf("post-burst rate %.0f < 90%% of link", rate)
	}
}

// Jittered ACK return must not inflate the estimate far
// past the link or stand a large queue.
func TestJitterBwInflation(t *testing.T) {
	flows := runSim2(sim2Cfg{
		prop: 185 * time.Millisecond, link: 400e3, seconds: 30,
		ackEvery: 4, jitter: 80 * time.Millisecond,
	})
	f := flows[0]
	t.Logf("jitter bw %.0f queueAvg %v rate %.0f",
		f.u.bwEst, f.queueAvg(), f.rateBetween(24, 30))
	if f.u.bwEst > 1.05*400e3 {
		t.Fatalf("bw %.0f inflated past link", f.u.bwEst)
	}
	if f.queueAvg() > 100*time.Millisecond {
		t.Fatalf("queueAvg %v > 100ms", f.queueAvg())
	}
	if rate := f.rateBetween(24, 30); rate < 0.85*400e3 {
		t.Fatalf("jitter rate %.0f < 85%%", rate)
	}
}

// Cross-traffic bursts must not leave an inflated
// estimate standing a second-scale queue.
func TestCrossBurstQueue(t *testing.T) {
	flows := runSim2(sim2Cfg{
		prop: 185 * time.Millisecond, link: 80e3, seconds: 40,
		crossAt: func(t float64) float64 {
			// Half the link as cross traffic for 2s
			// every 10s.
			if int(t)%10 < 2 && t > 5 {
				return 40e3
			}
			return 0
		},
	})
	f := flows[0]
	t.Logf("cross bw %.0f queueAvg %v maxQ %v rate %.0f",
		f.u.bwEst, f.queueAvg(), f.maxQ, f.rateBetween(34, 40))
	if f.queueAvg() > 250*time.Millisecond {
		t.Fatalf("queueAvg %v > 250ms", f.queueAvg())
	}
	if f.u.bwEst > 1.1*80e3 {
		t.Fatalf("bw %.0f inflated past link", f.u.bwEst)
	}
}

// Two flows sharing a bottleneck converge near fairness
// instead of phase-locking at a large ratio.
func TestTwoFlowFairness(t *testing.T) {
	flows := runSim2(sim2Cfg{
		prop: 185 * time.Millisecond, link: 400e3, seconds: 40,
		flows: 2, seed: 12345,
	})
	a := flows[0].rateBetween(30, 40)
	b := flows[1].rateBetween(30, 40)
	ratio := a / b
	if ratio < 1 {
		ratio = 1 / ratio
	}
	t.Logf("two-flow rates %.0f %.0f ratio %.2f bw %.0f %.0f",
		a, b, ratio, flows[0].u.bwEst, flows[1].u.bwEst)
	if ratio > 1.3 {
		t.Fatalf("fairness ratio %.2f > 1.3", ratio)
	}
	if a+b < 0.9*400e3 {
		t.Fatalf("aggregate rate %.0f < 90%% of link", a+b)
	}
}

// Fast local upload: low propagation delay, high rate.
func TestFastLocalUpload(t *testing.T) {
	flows := runSim2(sim2Cfg{
		prop: 2 * time.Millisecond, link: 37.5e6, seconds: 12,
	})
	f := flows[0]
	rate := f.rateBetween(8, 12)
	t.Logf("fast local rate %.0f bw %.0f queueAvg %v cwnd %.0f",
		rate, f.u.bwEst, f.queueAvg(), f.u.cwnd)
	if rate < 0.9*37.5e6 {
		t.Fatalf("fast local rate %.0f < 90%%", rate)
	}
}

// Asymmetric path: ACK plus WIN need stays a bounded
// share of the uplink estimate instead of summing with
// data to multiples of it.
func TestAsymmetricAckWinBudget(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.bwEst = 50e3
	u.bbr.bw = 50e3
	u.bbr.started = true
	u.bbr.mode = bbrProbeBW
	u.recvRate = 400e3
	u.recvRateAt = now
	rate := u.paceRateLocked()
	need := u.ackNeedRateLocked(now) + u.winNeedRateLocked(now)
	t.Logf("asym rate %.0f ack+win need %.0f threshold %d quantum %d",
		rate, need, u.ackThresholdLocked(now),
		u.grantQuantumLocked(now))
	if need > rate/2 {
		t.Fatalf("ACK+WIN need %.0f over half uplink %.0f",
			need, rate)
	}
	if got := u.exemptBudgetRateLocked(rate, now); got > rate {
		t.Fatalf("exempt budget %.0f over uplink %.0f", got, rate)
	}
	if got := u.droppableBudgetRateLocked(rate, now); got > rate/2 {
		t.Fatalf("droppable budget %.0f over half uplink %.0f",
			got, rate)
	}
}

// Decay of the charged window does not free promised
// budget while the sender still holds the credit, and
// regrowth does not re-grant held credit: aggregate
// outstanding potential stays inside the budget.
func TestPromisedOutstandingCharge(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	var streams []*muxStream
	for i := 0; i < 32; i++ {
		s, err := trunk.openStream(target, false)
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, s)
	}
	if out := trunk.promisedOutstanding.Load(); out !=
		trunk.promisedRecv.Load() {
		t.Fatalf("admission outstanding %d != promised %d",
			out, trunk.promisedRecv.Load())
	}
	// Simulate decay shrinking every charged window to
	// the minimum while senders hold the full credit.
	trunk.promisedMu.Lock()
	for _, s := range streams {
		s.mu.Lock()
		shrink := s.recvTgt - muxMinWin
		s.recvTgt = muxMinWin
		s.recvCeil = muxMinWin
		trunk.promisedRecv.Add(-shrink)
		s.mu.Unlock()
	}
	trunk.promisedMu.Unlock()
	// A new stream's initial window is charged against
	// outstanding potential, not the decayed sum.
	win := trunk.initialRecvWin(33)
	if trunk.promisedOutstanding.Load()+win >
		int64(muxRecvBudget) {
		t.Fatalf("initial window %d overcommits outstanding %d",
			win, trunk.promisedOutstanding.Load())
	}
	// Killing a stream releases its outstanding
	// potential exactly once.
	before := trunk.promisedOutstanding.Load()
	s := streams[0]
	s.mu.Lock()
	potential := s.outstandingPotentialLocked()
	s.mu.Unlock()
	s.killLocal(0)
	s.killLocal(0)
	if got := trunk.promisedOutstanding.Load(); got !=
		before-potential {
		t.Fatalf("kill released outstanding %d -> %d, want %d",
			before, got, before-potential)
	}
}

// A stream capped by a queue-inflated effective RTT
// does not decay below the window its rate needs at
// that RTT, judged against the propagation baseline
// alone it would.
func TestGrantDecayEffectiveRTT(t *testing.T) {
	trunk := initialShareTrunk()
	u := bbrTestSession(time.Now())
	u.minRTT = 185 * time.Millisecond
	u.srtt = 2 * time.Second
	trunk.udp = u
	s, err := trunk.openStream([]byte{1, 127, 0, 0, 1, 0, 80},
		false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.mu.Lock()
	s.recvTgt = 1 << 20
	s.recvCeil = 1 << 20
	s.lastAssess = now.Add(-time.Second)
	s.receivedSince = 60 << 10 // 60KiB/s for one second
	s.consumed = 64 << 10
	grant := s.grantLocked(now)
	target := s.decayTarget
	s.mu.Unlock()
	t.Logf("grant %d decayTarget %d", grant, target)
	// Rate window at effective RTT is 2*60KiB*2s =
	// 240KiB; decay must not target below it.
	if target > 0 && target < 240<<10 {
		t.Fatalf("decay target %d below effective-RTT window",
			target)
	}
	if grant < 32<<10 {
		t.Fatalf("grant %d withheld past half", grant)
	}
}

// AIMD RTO loss cuts the window once per recovery
// epoch; delay mode does not cut.
func TestAIMDRTOLossCut(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 256 << 10, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, ackNextRemote: 10, nextSeq: 20}
	u.lossEventLocked()
	if u.cwnd != 128<<10 || u.ssthresh != 128<<10 {
		t.Fatalf("RTO cut cwnd %.0f ssthresh %.0f",
			u.cwnd, u.ssthresh)
	}
	u.lossEventLocked()
	if u.cwnd != 128<<10 {
		t.Fatalf("second cut in same epoch cwnd %.0f", u.cwnd)
	}
	udpCCDelayCached.Store(true)
	u.ackNextRemote = 30
	u.nextSeq = 40
	u.lossEventLocked()
	if u.cwnd != 128<<10 {
		t.Fatalf("delay mode cut cwnd %.0f", u.cwnd)
	}
}

// A WIN remainder for a dead incarnation does not
// discard credit a new incarnation parked meanwhile.
func TestWINRemainderABA(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	old, err := trunk.openStream(target, false)
	if err != nil {
		t.Fatal(err)
	}
	// Park more than one frame of credit for the old
	// incarnation, then simulate the writer having
	// taken it while a new incarnation parks its own.
	trunk.winMu.Lock()
	trunk.winPending[old.id] = winEntry{
		stream: old, credit: muxMaxCredit + 1000}
	e := trunk.winPending[old.id]
	delete(trunk.winPending, old.id)
	fresh := &muxStream{id: old.id, trunk: trunk}
	trunk.winPending[old.id] = winEntry{
		stream: fresh, credit: 777}
	trunk.winMu.Unlock()
	trunk.parkWinRemainder(old.id, e, e.credit-muxMaxCredit)
	trunk.winMu.Lock()
	got := trunk.winPending[old.id]
	trunk.winMu.Unlock()
	if got.stream != fresh || got.credit != 777 {
		t.Fatalf("new incarnation credit discarded: %+v", got)
	}
}

// The bandwidth filter retains ten rounds.
func TestBwFilterTenRounds(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.bbr.started = true
	u.bbr.mode = bbrProbeBW
	u.bbr.round = 20
	u.bbr.filter = []bbrBwSample{
		{round: 11, bw: 900e3},
		{round: 12, bw: 100e3},
	}
	u.bbr.bw = 900e3
	u.bwEst = 900e3
	u.bbr.delivered = 100000
	u.bbr.nextRoundDelivered = 0
	u.bbr.lastAckAt = now
	// Advance one round with a small sample: the
	// round-11 sample is then ten rounds back from
	// round 21 and must expire, leaving round 12.
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	if u.bwEst > 200e3 {
		t.Fatalf("bwEst %.0f kept sample past ten rounds",
			u.bwEst)
	}
}

// Batch estimation uses expected padding, not maximum.
func TestBatchEstimatorExpectedPad(t *testing.T) {
	est := sealedRecordLen(modeMux, 100)
	if est > 100+128 {
		t.Fatalf("small record estimate %d over expected pad",
			est)
	}
	trunk := initialShareTrunk()
	trunk.udp = bbrTestSession(time.Now())
	if got := trunk.batchEstLen(1200); got > 1400 {
		t.Fatalf("packed frame estimate %d too large", got)
	}
}
