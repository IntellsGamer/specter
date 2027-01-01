package main

import (
	"math"
	"testing"
	"time"
)

// bbrTestSession is a backlogged delay-mode session with a
// 50ms propagation RTT, driven through ccSampleLocked
// batches. The first batch anchors the delivery interval;
// later batches sample ackedBytes over their spacing.
func bbrTestSession(now time.Time) *udpSession {
	udpCCDelayCached.Store(true)
	return &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		backlogByt: 1 << 20, lastRTTAt: now}
}

// STARTUP paces at 2.89x the estimate, exits to DRAIN after
// three rounds without 25% bandwidth growth, DRAIN paces at
// 1/2.89 and exits once inflight falls to the BDP, and
// PROBE_BW cycles its gains per round.
func TestBBRStartupDrainProbeBWGains(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	// 5000 bytes acked every 50ms: a 100000 B/s sample.
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	if u.bbr.started {
		t.Fatal("first batch seeded without an interval")
	}
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	if !u.bbr.started || u.bwEst < 99000 || u.bwEst > 101000 {
		t.Fatalf("seed bwEst = %v, want near 100000", u.bwEst)
	}
	if u.bbr.mode != bbrStartup {
		t.Fatalf("mode = %v, want STARTUP", u.bbr.mode)
	}
	if rate := u.paceRateLocked(); rate < 2.89*99000 ||
		rate > 2.89*101000 {
		t.Fatalf("STARTUP pacing = %v, want 2.89x estimate", rate)
	}
	// Constant-rate rounds: full bandwidth after three
	// rounds without growth, then DRAIN.
	for i := 2; i <= 6 && u.bbr.mode == bbrStartup; i++ {
		u.ccSampleLocked(50*time.Millisecond, 5000,
			now.Add(time.Duration(i)*50*time.Millisecond))
	}
	// Inflight is zero, at or below the BDP, so DRAIN
	// exits to PROBE_BW in the same batch that leaves
	// STARTUP. The entry phase is randomized for flow
	// fairness; pin it to the up phase for gain checks.
	at := now.Add(400 * time.Millisecond)
	if u.bbr.mode != bbrProbeBW {
		t.Fatalf("mode = %v, want PROBE_BW", u.bbr.mode)
	}
	u.bbr.cycleIdx = 0
	if rate := u.paceRateLocked(); rate < 1.25*99000 ||
		rate > 1.25*101000 {
		t.Fatalf("PROBE_BW up pacing = %v, want 1.25x", rate)
	}
	// The cycle advances per round once a minRTT elapsed:
	// 0.75 next, then 1.
	u.ccSampleLocked(50*time.Millisecond, 5000,
		at.Add(50*time.Millisecond))
	if rate := u.paceRateLocked(); rate < 0.75*99000 ||
		rate > 0.75*101000 {
		t.Fatalf("PROBE_BW down pacing = %v, want 0.75x", rate)
	}
	u.ccSampleLocked(50*time.Millisecond, 5000,
		at.Add(100*time.Millisecond))
	if rate := u.paceRateLocked(); rate < 99000 || rate > 101000 {
		t.Fatalf("PROBE_BW cruise pacing = %v, want 1x", rate)
	}
	// Inflight cap is cwnd gain times BDP plus the
	// aggregation allowance, and cwnd follows it.
	bdp := u.bwEst * 0.05
	cap := u.ccInflightCapLocked()
	if float64(cap) < 2*bdp ||
		float64(cap) > math.Max(2*bdp+bdp, bbrMinWindow) {
		t.Fatalf("cap = %d, want in [2*BDP, max(3*BDP, minWindow)] (BDP %v)",
			cap, bdp)
	}
	if u.cwnd != float64(cap) {
		t.Fatalf("cwnd = %v, want BBR target %d", u.cwnd, cap)
	}

	// With inflight above the BDP, DRAIN holds and paces
	// at 1/2.89 until inflight falls to the BDP.
	d := bbrTestSession(now)
	d.inflightByt = 1 << 20
	for i := 0; i <= 6 && d.bbr.mode == bbrStartup; i++ {
		d.ccSampleLocked(50*time.Millisecond, 5000,
			now.Add(time.Duration(i)*50*time.Millisecond))
	}
	if d.bbr.mode != bbrDrain {
		t.Fatalf("mode = %v, want DRAIN held by inflight",
			d.bbr.mode)
	}
	if rate := d.paceRateLocked(); rate < 100000/2.89*0.99 ||
		rate > 100000/2.89*1.01 {
		t.Fatalf("DRAIN pacing = %v, want estimate/2.89", rate)
	}
	d.inflightByt = 0
	d.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(400*time.Millisecond))
	if d.bbr.mode != bbrProbeBW {
		t.Fatalf("mode = %v, want PROBE_BW after drain",
			d.bbr.mode)
	}
}

// The bandwidth estimate is a maximum over the last ten
// rounds: lower samples inside the window do not drag it
// down, and it follows a real rate drop once the high
// samples age out of the window.
func TestBBRBwMaxFilterWindow(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	if u.bwEst < 99000 {
		t.Fatalf("seed = %v, want near 100000", u.bwEst)
	}
	// 500 bytes per 50ms is a 10000 B/s sample.
	for i := 2; i <= 10; i++ {
		u.ccSampleLocked(50*time.Millisecond, 500,
			now.Add(time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst < 99000 {
		t.Fatalf("bwEst fell inside max-filter window: %v",
			u.bwEst)
	}
	for i := 11; i <= 16; i++ {
		u.ccSampleLocked(50*time.Millisecond, 500,
			now.Add(time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst > 11000 {
		t.Fatalf("bwEst did not follow rate drop: %v", u.bwEst)
	}
}

// App-limited batches measure demand, not capacity: they
// seed only a lower bound before any estimate exists, so
// cwnd and pacing are bounded when bulk follows trickle,
// and never move a standing estimate.
func TestBBRAppLimitedExcluded(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.backlogByt = 0
	for i := 0; i < 6; i++ {
		u.ccSampleLocked(50*time.Millisecond, 1224,
			now.Add(time.Duration(i)*50*time.Millisecond))
	}
	if !u.bbr.started || u.bwEst <= 0 || u.bwEst > 30000 {
		t.Fatalf("app-limited lower-bound seed: bwEst=%v", u.bwEst)
	}
	u.backlogByt = 1 << 20
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(300*time.Millisecond))
	if !u.bbr.started || u.bwEst <= 0 {
		t.Fatalf("backlogged batch did not seed: bwEst=%v",
			u.bwEst)
	}
	seed := u.bwEst
	u.backlogByt = 0
	u.inflightByt = 0
	for i := 1; i <= 4; i++ {
		u.ccSampleLocked(50*time.Millisecond, 100,
			now.Add(300*time.Millisecond+
				time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst != seed {
		t.Fatalf("app-limited batches moved estimate: %v -> %v",
			seed, u.bwEst)
	}
}

// The delivery-rate sample uses the latest acked packet's
// first-send snapshot and wire bytes: delivered delta over
// the longer of the ACK-side and send-side intervals, so a
// compressed ACK burst cannot inflate it.
func TestBBRDeliverySamplePerPacket(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		minRTT: 100 * time.Millisecond, minRTTAt: now,
		unacked: map[uint64]*udpPkt{}, retxNow: map[uint64]bool{},
		changed: make(chan struct{}), wake: make(chan struct{}, 1),
		rwndRemote: 1 << 20, backlogByt: 1 << 20,
		ackNextRemote: 1, nextSeq: 9, maxSentSeq: 8,
		lastRTTAt: now}
	// Four packets sent together 100ms ago, sealed 1280
	// wire bytes each.
	sent := now.Add(-100 * time.Millisecond)
	for seq := uint64(1); seq <= 4; seq++ {
		u.unacked[seq] = &udpPkt{seq: seq,
			data: make([]byte, 1200), sealed: make([]byte, 1280),
			sentAt: sent, firstSent: sent,
			bbrDeliveredAt: sent, bbrFirstSent: sent,
			inflightCharge: 1280}
		u.inflightByt += 1280
	}
	u.processAckLocked(5, 0, 1<<20, 0)
	if u.bbr.delivered != 4*1280 {
		t.Fatalf("delivered = %d, want %d", u.bbr.delivered,
			4*1280)
	}
	// 5120 wire bytes over the 100ms ACK interval.
	if u.bwEst < 48000 || u.bwEst > 54000 {
		t.Fatalf("bwEst = %v, want near 51200", u.bwEst)
	}
	if u.inflightByt != 0 {
		t.Fatalf("inflight = %d, want 0", u.inflightByt)
	}
	// Four more packets whose sends span 100ms but whose
	// ACK arrives compressed right after the previous one:
	// the send-side interval bounds the sample.
	for seq := uint64(5); seq <= 8; seq++ {
		at := now.Add(-time.Duration(8-seq) * 33 * time.Millisecond)
		u.unacked[seq] = &udpPkt{seq: seq,
			data: make([]byte, 1200), sealed: make([]byte, 1280),
			sentAt: at, firstSent: at,
			bbrDelivered:   4 * 1280,
			bbrDeliveredAt: now,
			bbrFirstSent:   now.Add(-100 * time.Millisecond),
			inflightCharge: 1280}
		u.inflightByt += 1280
	}
	u.processAckLocked(9, 0, 1<<20, 0)
	if u.bwEst > 60000 {
		t.Fatalf("compressed ACK inflated bwEst: %v", u.bwEst)
	}
}

// minRTT expiry with inflight above four packets enters
// PROBE_RTT: cwnd and cap drop to four packets for 200ms,
// then the previous mode resumes on an ACK-clocked batch
// with inflight drained.
func TestBBRProbeRTT(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	if !u.bbr.started {
		t.Fatal("estimate not seeded")
	}
	// Expire the minRTT filter and ack with inflight held
	// above four packets.
	u.minRTTAt = now.Add(-11 * time.Second)
	u.inflightByt = 8 * bbrMSS
	at := now.Add(100 * time.Millisecond)
	u.ccSampleLocked(50*time.Millisecond, 5000, at)
	if u.bbr.mode != bbrProbeRTT {
		t.Fatalf("mode = %v, want PROBE_RTT", u.bbr.mode)
	}
	if cap := u.ccInflightCapLocked(); cap != bbrProbeDrained {
		t.Fatalf("PROBE_RTT cap = %d, want %d", cap,
			bbrProbeDrained)
	}
	if u.cwnd != bbrProbeDrained {
		t.Fatalf("PROBE_RTT cwnd = %v, want %d", u.cwnd,
			bbrProbeDrained)
	}
	// Still probing inside the 200ms interval.
	u.inflightByt = 0
	u.ccSampleLocked(50*time.Millisecond, 5000,
		at.Add(100*time.Millisecond))
	if u.bbr.mode != bbrProbeRTT {
		t.Fatal("PROBE_RTT exited before 200ms")
	}
	u.ccSampleLocked(50*time.Millisecond, 5000,
		at.Add(250*time.Millisecond))
	if u.bbr.mode == bbrProbeRTT {
		t.Fatal("PROBE_RTT did not exit after 200ms drained")
	}
	if u.minRTT != 50*time.Millisecond {
		t.Fatalf("minRTT = %v, want refreshed 50ms", u.minRTT)
	}
}

// Idle aging retains the bandwidth estimate, expires the
// minRTT filter, clamps token balances to the pacing burst,
// and arms PROBE_RTT for the first backlogged batch on
// resume.
func TestBBRIdleRetainsBwAndProbesRTT(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	seed := u.bwEst
	u.tokens = 256 << 10
	u.exemptTokens = 256 << 10
	resume := now.Add(30 * time.Second)
	if !u.ageCCLocked(resume) {
		t.Fatal("idle aging did not run")
	}
	if u.bwEst != seed {
		t.Fatalf("idle dropped estimate: %v -> %v", seed,
			u.bwEst)
	}
	if got := u.ccMinRTTAtLocked(resume); got != 0 {
		t.Fatalf("minRTT not expired after idle: %v", got)
	}
	if u.tokens > paceBurst(u.paceRateLocked()) {
		t.Fatalf("stale token balance kept: %v", u.tokens)
	}
	if u.srtt != 0 {
		t.Fatalf("stale srtt kept: %v", u.srtt)
	}
	u.inflightByt = 8 * bbrMSS
	u.ccSampleLocked(60*time.Millisecond, 5000, resume)
	if u.bbr.mode != bbrProbeRTT {
		t.Fatalf("mode on resume = %v, want PROBE_RTT",
			u.bbr.mode)
	}
	if u.srtt != 60*time.Millisecond {
		t.Fatalf("srtt not re-seeded on resume: %v", u.srtt)
	}
}

// Loss does not cut cwnd in BBR mode; only the recovery
// epoch bookkeeping applies, once per epoch.
func TestBBRLossDoesNotCutCwnd(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	cwnd := u.cwnd
	u.ackNextRemote, u.recoverySeq, u.nextSeq = 10, 0, 11
	u.lossEventLocked()
	if u.cwnd != cwnd {
		t.Fatalf("loss cut cwnd: %v -> %v", cwnd, u.cwnd)
	}
	if u.recoverySeq != 11 {
		t.Fatalf("recoverySeq = %d, want 11", u.recoverySeq)
	}
	u.nextSeq = 20
	u.lossEventLocked()
	if u.recoverySeq != 11 {
		t.Fatalf("second loss in epoch moved recoverySeq: %d",
			u.recoverySeq)
	}
}

// ACK aggregation adds a bounded allowance to the cap: a
// burst acking far more than the estimate predicts over
// the ACK interval raises extraAcked, capped at one BDP.
func TestBBRExtraAckedAllowance(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	if u.bbr.extraAcked != 0 {
		t.Fatalf("extraAcked = %v on steady ACKs",
			u.bbr.extraAcked)
	}
	u.bbr.mode = bbrProbeBW
	// 20000 bytes acked 10ms after the previous batch:
	// the estimate predicts 1000.
	u.ccSampleLocked(50*time.Millisecond, 20000,
		now.Add(60*time.Millisecond))
	if u.bbr.extraAcked <= 0 {
		t.Fatal("aggregation burst did not raise extraAcked")
	}
	if bdp := u.bwEst * 0.05; u.bbr.extraAcked > bdp*1.01 {
		t.Fatalf("extraAcked %v above one BDP %v",
			u.bbr.extraAcked, bdp)
	}
}

// The exempt budget is floored by the ACK need at the
// receive rate, with the ACK threshold scaled so the
// need stays a bounded share of the uplink estimate,
// and ACK charges share the data pacing tokens down to
// the debt floor instead of summing past the uplink.
func TestAckBudgetFlooredByRecvRate(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.mu.Lock()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.bwEst = 100 // pacing at the one-packet floor
	u.minRTT, u.minRTTAt, u.srtt = 900*time.Millisecond, now,
		900*time.Millisecond
	u.tokens = paceBurst(u.paceRateLocked())
	u.exemptTokens = 10000
	// A 1MB/s download beside a collapsed uplink
	// estimate: the ACK threshold scales up so the
	// ACK stream is a bounded share, not the whole
	// uplink several times over.
	u.recvRate = 1e6
	u.recvRateAt = now
	need := u.ackNeedRateLocked(now)
	budget := u.exemptBudgetRateLocked(u.paceRateLocked(), now)
	share := u.ackShareIntervalLocked()
	tokens := u.tokens
	threshold := u.ackThresholdLocked(now)
	u.mu.Unlock()
	if threshold < 8 {
		t.Fatalf("ACK threshold %d did not scale", threshold)
	}
	if need > 30000 || budget < need {
		t.Fatalf("ACK budget %v need %v unbounded", budget, need)
	}
	if share > 25*time.Millisecond {
		t.Fatalf("ACK share interval = %v unbounded", share)
	}
	for i := 0; i < 20; i++ {
		u.sendAck()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.tokens >= tokens {
		t.Fatalf("ACK stream did not charge pacing tokens: %v -> %v",
			tokens, u.tokens)
	}
	if floor := ccDebtFloor(u.paceRateLocked()); u.tokens < floor {
		t.Fatalf("ACK token debt %v below floor %v",
			u.tokens, floor)
	}
	if u.ctrlSeq == 0 {
		t.Fatal("no ACK sent beside fast download")
	}
}
