package main

import (
	"errors"
	"testing"
	"time"
)

// Idle aging in delay mode retains the BBR bandwidth
// estimate, expires the minRTT filter, clears srtt so the
// RTO does not run on a stale path, bounds the window by
// the retained estimate, and clamps token balances so
// resume cannot dump an accumulated burst. PROBE_RTT is
// armed for the first backlogged batch on resume.
func TestCCPostIdleAgingResetsStaleState(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 4 << 20, ssthresh: 8 << 20, ceiling: 1e7,
		srtt: 5 * time.Millisecond, rttvar: 2 * time.Millisecond,
		minRTT: 5 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now,
		tokens: 256 << 10, exemptTokens: 256 << 10}
	u.ageCCLocked(now.Add(5 * time.Second))
	if u.ssthresh != 8<<20 || u.srtt != 5*time.Millisecond || u.bwEst != 5e6 {
		t.Fatal("aged within the window")
	}
	resume := now.Add(30 * time.Second)
	u.ageCCLocked(resume)
	if u.bwEst != 5e6 {
		t.Fatalf("idle dropped bwEst: %v", u.bwEst)
	}
	if u.srtt != 0 || u.rttvar != 0 {
		t.Fatalf("stale RTT kept: srtt=%v rttvar=%v", u.srtt, u.rttvar)
	}
	if got := u.ccMinRTTAtLocked(resume); got != 0 {
		t.Fatalf("minRTT not expired after idle: %v", got)
	}
	// Window bounded by twice the retained BDP.
	if want := 2 * 5e6 * 0.005; u.cwnd > want*1.01 {
		t.Fatalf("stale window kept: cwnd=%v, want <= %v",
			u.cwnd, want)
	}
	if u.tokens > paceBurst(u.paceRateLocked()) ||
		u.exemptTokens > ccExemptBurst(u.paceRateLocked(), u.cwnd) {
		t.Fatalf("stale token balances kept: tokens=%v exempt=%v",
			u.tokens, u.exemptTokens)
	}
	if !u.bbr.probeRTTPending {
		t.Fatal("PROBE_RTT not armed for resume")
	}
}

// A fresh sample arriving after the idle gap re-seeds srtt
// and minRTT from itself alone, without blending in the
// stale values, while the bandwidth estimate is retained.
func TestCCPostIdleFreshSampleReseedsRTT(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 4 << 20, ssthresh: 8 << 20, ceiling: 1e7,
		srtt: time.Millisecond, rttvar: time.Millisecond,
		minRTT: time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ccSampleLocked(300*time.Millisecond, 0, now.Add(30*time.Second))
	if u.srtt != 300*time.Millisecond || u.rttvar != 150*time.Millisecond {
		t.Fatalf("srtt not re-seeded from fresh sample: srtt=%v rttvar=%v",
			u.srtt, u.rttvar)
	}
	if u.minRTT != 300*time.Millisecond {
		t.Fatalf("minRTT not re-seeded: min=%v", u.minRTT)
	}
	if u.bwEst != 5e6 {
		t.Fatalf("idle dropped bwEst: %v", u.bwEst)
	}
}

// The first non-app-limited delivery sample seeds the
// bandwidth estimate directly, bounded only by the
// configured ceiling: per-packet snapshots bound the
// sample interval by the send span, so no proven-window
// gate or seed cap stands between delivery and the
// estimate. STARTUP pacing gain then ramps the rate.
func TestCCBwEstSeedBounded(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	// Slow path: 5000 bytes acked over 100ms seeds near
	// 50000 B/s on the first sampled batch.
	slow := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, minRTT: 900 * time.Millisecond,
		minRTTAt: now, srtt: 900 * time.Millisecond,
		backlogByt: 1 << 20, lastRTTAt: now}
	slow.ccSampleLocked(900*time.Millisecond, 5000, now)
	slow.ccSampleLocked(900*time.Millisecond, 5000,
		now.Add(100*time.Millisecond))
	if slow.bwEst < 45000 || slow.bwEst > 55000 {
		t.Fatalf("slow-path seed = %v, want near 50000",
			slow.bwEst)
	}
	if rate := slow.paceRateLocked(); rate < 2.89*45000 ||
		rate > 2.89*55000 {
		t.Fatalf("STARTUP pacing = %v, want 2.89x seed", rate)
	}

	// A sample above the ceiling clamps to it.
	fast := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
		ceiling: 1e6, minRTT: 10 * time.Millisecond,
		minRTTAt: now, srtt: 10 * time.Millisecond,
		backlogByt: 1 << 20, lastRTTAt: now}
	fast.ccSampleLocked(10*time.Millisecond, 1<<20, now)
	fast.ccSampleLocked(10*time.Millisecond, 1<<20,
		now.Add(5*time.Millisecond))
	if fast.bwEst != fast.ceiling {
		t.Fatalf("fast-path seed = %v, want ceiling %v",
			fast.bwEst, fast.ceiling)
	}
}

// Urgent/retransmit/pacing floors scale with the pacing rate on a
// slow link instead of standing at fixed values far above it,
// while a one-packet-per-second floor keeps recovery moving.
// The aggregate exempt budget is the exempt share of the
// pacing rate, leaving the rest of each refill for data.
func TestSlowLinkBudgetsScaleDown(t *testing.T) {
	pkt := float64(udpMaxChunk + udpDataPrefix)
	// Pacing rate far below the old fixed floors.
	rate := 4000.0
	if got, want := ccBudgetRate(rate), rate*ccExemptShare; got != want {
		t.Fatalf("budget rate = %v, want exempt share %v", got, want)
	}
	if got, want := ccDroppableRate(rate), rate*ccDroppableShare; got != want {
		t.Fatalf("droppable rate = %v, want droppable share %v", got, want)
	}
	if ccBudgetRate(rate)+rate/3 > rate*1.01 {
		t.Fatal("aggregate exempt share leaves no data share")
	}
	if got := paceBurst(rate); got != 2*pkt {
		t.Fatalf("urgent burst = %v, want 2 packets %v", got, 2*pkt)
	}
	// Even with a huge stale window, the retransmit burst
	// follows the rate, not a fixed 16KiB floor.
	if got := ccRetxBurst(rate, 4<<20); got != 2*pkt {
		t.Fatalf("retransmit burst = %v, want 2 packets %v", got, 2*pkt)
	}
	if got := ccDebtFloor(rate); got != -pkt {
		t.Fatalf("debt floor = %v, want %v", got, -pkt)
	}
	// Progress floor: the exempt share of one packet per
	// second for the budgets, one packet per second for
	// pacing itself under a collapsed estimate.
	if got, want := ccBudgetRate(100), pkt*ccExemptShare; got != want {
		t.Fatalf("budget progress floor = %v, want %v", got, want)
	}
	if got, want := ccDroppableRate(100), pkt*ccDroppableShare; got != want {
		t.Fatalf("droppable progress floor = %v, want %v", got, want)
	}
	now := time.Now()
	u := &udpSession{cwnd: 64 << 10, ssthresh: 64 << 10, ceiling: 1e7,
		minRTT: 300 * time.Millisecond, minRTTAt: now,
		srtt: 300 * time.Millisecond, bwEst: 80}
	if got := u.paceRateLocked(); got != pkt {
		t.Fatalf("pacing progress floor = %v, want %v", got, pkt)
	}
	// Fast link: budgets follow the rate up to their caps.
	if got, want := ccBudgetRate(17e6), 17e6*ccExemptShare; got < want*0.99 ||
		got > want*1.01 {
		t.Fatalf("fast budget rate = %v, want %v", got, want)
	}
	if got := ccRetxBurst(17e6, 1<<20); got != 256<<10 {
		t.Fatalf("fast retransmit burst = %v, want 256KiB cap", got)
	}
	if got := ccRetxBurst(1e6, 64<<10); got != 32<<10 {
		t.Fatalf("window-bounded retransmit burst = %v, want half window", got)
	}
	if got := ccDebtFloor(17e6); got != -64<<10 {
		t.Fatalf("fast debt floor = %v, want -64KiB cap", got)
	}
}

// On a slow link the scaled-down budgets still let a fast
// retransmit and a droppable urgent packet out promptly.
func TestSlowLinkRecoveryProgresses(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 4000 // ~32kbit/s estimate; pacing ~5KB/s
	u.minRTT, u.minRTTAt, u.srtt = 900*time.Millisecond, now, 900*time.Millisecond
	u.lastRTTAt = now
	u.lastPace = now
	u.mu.Lock()
	retx := &udpPkt{seq: 1, data: make([]byte, 1200),
		sentAt: now.Add(-time.Second), firstSent: now.Add(-time.Second)}
	u.allocLocked(retx)
	u.backlogByt -= 1200
	u.backlogPkts--
	u.inflightByt += 1200 + udpDataPrefix
	urgent := &udpPkt{seq: 2, data: make([]byte, 14), urgent: true}
	u.allocLocked(urgent)
	u.maxSentSeq = 1
	u.nextSeq = 3
	u.retxNow[1] = true
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		retried, urgentSent := retx.retries > 0, !urgent.sentAt.IsZero()
		u.mu.Unlock()
		if retried && urgentSent {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("slow-link retransmit or urgent packet did not progress")
}

// Repeated idle windows retain the BBR bandwidth estimate
// without discounting or re-deriving it: pacing stays at
// the retained estimate's gain, the window stays bounded
// by twice the retained BDP, and a lone tiny RTT sample
// between windows does not inflate pacing from cwnd/srtt.
// Fresh backlogged delivery on resume enters PROBE_RTT
// while the minRTT filter re-measures.
func TestCCSecondIdleWindowRetainsAgedEstimate(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	mk := func() *udpSession {
		return &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
			rttvar: 10 * time.Millisecond, minRTT: 100 * time.Millisecond,
			minRTTAt: now, bwEst: 50000, bwEstAt: now, lastRTTAt: now,
			backlogByt: 1 << 20}
	}

	idle := mk()
	idle.ageCCLocked(now.Add(11 * time.Second))
	pace := idle.paceRateLocked()
	if idle.bwEst != 50000 {
		t.Fatalf("idle dropped estimate: %v", idle.bwEst)
	}
	if want := 2 * 50000 * 0.1; idle.cwnd > want*1.01 {
		t.Fatalf("idle window kept: cwnd=%v, want <= %v",
			idle.cwnd, want)
	}
	idle.ageCCLocked(now.Add(22 * time.Second))
	idle.ageCCLocked(now.Add(60 * time.Second))
	if idle.bwEst != 50000 {
		t.Fatalf("later idle windows moved estimate: %v",
			idle.bwEst)
	}
	if rate := idle.paceRateLocked(); rate > pace*1.01 {
		t.Fatalf("later idle pacing jumped: %v -> %v", pace, rate)
	}

	// A lone tiny RTT sample between windows proves no
	// delivery rate and must not unbound pacing.
	u := mk()
	u.ageCCLocked(now.Add(11 * time.Second))
	pace = u.paceRateLocked()
	u.ccSampleLocked(5*time.Millisecond, 0, now.Add(11*time.Second))
	if rate := u.paceRateLocked(); rate > pace*1.01 {
		t.Fatalf("tiny RTT sample unbound pacing: %v -> %v",
			pace, rate)
	}
	if u.bwEst != 50000 {
		t.Fatalf("tiny RTT sample moved estimate: %v", u.bwEst)
	}

	// Backlogged delivery after a long idle enters
	// PROBE_RTT with inflight above four packets, and the
	// estimate then follows fresh samples.
	u.ageCCLocked(now.Add(33 * time.Second))
	u.inflightByt = 8 * bbrMSS
	u.ccSampleLocked(100*time.Millisecond, 5000,
		now.Add(33*time.Second))
	u.ccSampleLocked(100*time.Millisecond, 5000,
		now.Add(33*time.Second+100*time.Millisecond))
	if u.bbr.mode != bbrProbeRTT {
		t.Fatalf("mode on resume = %v, want PROBE_RTT",
			u.bbr.mode)
	}
	if u.bwEst <= 0 || u.bwEst > 50000*1.01 {
		t.Fatalf("resume estimate = %v, want near retained",
			u.bwEst)
	}
}

// ACK datagrams share the bottleneck with exempt traffic
// and upload data, so a sent ACK is charged to both the
// aggregate exempt bucket and the data pacing tokens,
// bounded by the debt floor.
func TestAckLaneCountedInPacingAccounting(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.mu.Lock()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.bwEst = 50000
	u.minRTT, u.minRTTAt, u.srtt = 100*time.Millisecond, now, 100*time.Millisecond
	u.tokens, u.exemptTokens = 10000, 10000
	u.mu.Unlock()
	u.sendAck()
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.exemptTokens >= 10000 {
		t.Fatalf("ACK not counted in exempt bucket: %v",
			u.exemptTokens)
	}
	if u.tokens >= 10000 || u.tokens != u.exemptTokens {
		t.Fatalf("ACK pacing charge: tokens %v exempt %v",
			u.tokens, u.exemptTokens)
	}
}

// In AIMD mode normal ACKs each clock less than a minimum
// window, so the aged bound must accumulate acked bytes across
// ACKs to lift at all; and one coalesced ACK must not jump
// pacing from the aged rate to cwnd over a tiny RTT sample.
// The bound doubles per minimum window proven, at most once
// per RTT, until it reaches the implied rate and lifts.
func TestAIMDAgedBoundAccumulatesAndLiftsGradually(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	now := time.Now()
	mk := func() *udpSession {
		u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
			bwEst: 50000, bwEstAt: now, lastRTTAt: now}
		u.ageCCLocked(now.Add(11 * time.Second))
		u.srtt = 4 * time.Millisecond // fresh tiny RTT sample
		u.backlogByt = 1 << 20        // bulk sender, not app-limited
		return u
	}

	// Normal ACKs of two datagrams each accumulate to a
	// minimum window and double the bound, no more.
	u := mk()
	aged := u.agedBw
	if aged <= 0 || aged > 50000 {
		t.Fatalf("aged estimate %v, want in (0, 50000]", aged)
	}
	half := ccMinWindow / 2
	u.ccSampleLocked(4*time.Millisecond, half, now.Add(12*time.Second))
	if u.agedBw != aged {
		t.Fatalf("half window changed aged bound: %v -> %v", aged, u.agedBw)
	}
	u.ccSampleLocked(4*time.Millisecond, half,
		now.Add(12*time.Second+50*time.Millisecond))
	if u.agedBw <= aged || u.agedBw > 2*aged*1.01 {
		t.Fatalf("accumulated ACKs did not double bound: %v -> %v",
			aged, u.agedBw)
	}
	if rate := u.paceRateLocked(); rate > 2*aged*1.01 {
		t.Fatalf("pacing jumped past twice aged rate: %v (aged %v)",
			rate, aged)
	}
	// Repeated proven windows lift the bound entirely.
	for i := 0; i < 10 && u.agedBw > 0; i++ {
		u.ccSampleLocked(4*time.Millisecond, ccMinWindow,
			now.Add(13*time.Second+time.Duration(i)*50*time.Millisecond))
	}
	if u.agedBw != 0 || u.agedEpisode {
		t.Fatalf("aged bound never lifted: aged=%v episode=%v",
			u.agedBw, u.agedEpisode)
	}

	// One coalesced ACK acking far more than a minimum window
	// earns a single doubling, not an unbounded jump.
	c := mk()
	aged = c.agedBw
	c.ccSampleLocked(4*time.Millisecond, 250000, now.Add(12*time.Second))
	if rate := c.paceRateLocked(); rate > 2*aged*1.01 {
		t.Fatalf("coalesced ACK pacing %v, want <= %v", rate, 2*aged)
	}
}

// Steady slow delivery seeds the estimate from its first
// sampled batch instead of accumulating a minimum window
// while cwnd grows unseeded.
func TestCCSeedSlowSteadyDelivery(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, minRTT: 100 * time.Millisecond,
		minRTTAt: now, srtt: 100 * time.Millisecond,
		backlogByt: 1 << 20}
	half := ccMinWindow / 2
	u.ccSampleLocked(100*time.Millisecond, half, now)
	// ~8000 B/s: two datagrams acked every ~300ms. The
	// first sampled batch seeds the estimate; no minimum
	// window of accumulation stands in the way.
	u.ccSampleLocked(100*time.Millisecond, half,
		now.Add(300*time.Millisecond))
	if u.bwEst < 6000 || u.bwEst > 10000 {
		t.Fatalf("slow steady seed = %v, want near 8000", u.bwEst)
	}

	// Slower still, wide ACK spacing still seeds from the
	// delivery interval.
	slow := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, minRTT: 50 * time.Millisecond,
		minRTTAt: now, srtt: 50 * time.Millisecond,
		backlogByt: 1 << 20}
	for i := 0; i < 4 && slow.bwEst == 0; i++ {
		slow.ccSampleLocked(50*time.Millisecond, half,
			now.Add(time.Duration(i)*600*time.Millisecond))
	}
	if slow.bwEst < 3000 || slow.bwEst > 5000 {
		t.Fatalf("gap-spaced seed = %v, want near 4000", slow.bwEst)
	}
}

// A long idle retains the bandwidth estimate at every
// aging step: no discount deepens it, the window stays
// bounded by twice the retained BDP, token balances clamp
// to the pacing burst, and PROBE_RTT stays armed for
// resume however long the idle lasts.
func TestCCLongIdleDiscountContinues(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 4 << 20, ssthresh: 8 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		minRTT: 100 * time.Millisecond, minRTTAt: now,
		bwEst: 4900000, bwEstAt: now, lastRTTAt: now,
		tokens: 256 << 10}
	u.ageCCLocked(now.Add(11 * time.Second))
	if u.bwEst != 4900000 {
		t.Fatalf("idle moved estimate: %v", u.bwEst)
	}
	u.ageCCLocked(now.Add(121 * time.Second))
	if u.bwEst != 4900000 {
		t.Fatalf("long idle moved estimate: %v", u.bwEst)
	}
	if want := 2 * 4900000 * 0.1; u.cwnd > want*1.01 {
		t.Fatalf("long-idle window kept: cwnd=%v, want <= %v",
			u.cwnd, want)
	}
	if u.tokens > paceBurst(u.paceRateLocked()) {
		t.Fatalf("stale token balance kept: %v", u.tokens)
	}
	if !u.bbr.probeRTTPending {
		t.Fatal("PROBE_RTT not armed after long idle")
	}
	if got := u.ccMinRTTAtLocked(now.Add(121 * time.Second)); got != 0 {
		t.Fatalf("minRTT not expired after long idle: %v", got)
	}
}

// An ACK stream is charged to the aggregate bucket into
// debt down to the essential reserve, so the accounting
// is real at slow rates where the droppable floor exceeds
// the whole bucket and an ACK stream cannot escape the
// aggregate budget past the first bucketful. Essential
// control can still spend its bounded overdraw, and
// refill restores the retransmit lane above the reserve.
func TestAckChargeBoundedAtDebtFloor(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.mu.Lock()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.bwEst = 50000
	u.minRTT, u.minRTTAt, u.srtt = 100*time.Millisecond, now, 100*time.Millisecond
	rate := u.paceRateLocked()
	reserve := ccEssentialReserve(ccExemptBurst(rate, u.cwnd))
	u.tokens, u.exemptTokens = 10000, reserve
	u.mu.Unlock()
	for i := 0; i < 50; i++ {
		u.sendAck()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.exemptTokens < -reserve || u.exemptTokens >= 0 || !u.ackPending {
		t.Fatalf("ACK stream exempt bucket = %v pending=%v, want bounded debt and deferral",
			u.exemptTokens, u.ackPending)
	}
	if u.tokens >= 10000 ||
		u.tokens < ccDebtFloor(rate) {
		t.Fatalf("ACK stream pacing tokens: %v", u.tokens)
	}
	if !u.exemptAllowedLocked(true, reserve) {
		t.Fatal("essential lane starved by ACK stream")
	}
	// Refill past the reserve puts the retransmit lane
	// back above it.
	u.exemptTokens += ccBudgetRate(rate) * 0.1
	if !u.exemptAllowedLocked(false, reserve) {
		t.Fatal("retransmit lane starved after refill")
	}
}

// Implied-rate math floors the RTT at 10ms: a millisecond
// sample must not imply a cwnd/RTT rate an order of magnitude
// above the floored value in either mode or in aging.
func TestRateSRTTFloor(t *testing.T) {
	now := time.Now()
	udpCCDelayCached.Store(false)
	u := &udpSession{cwnd: ccProbeWindow, ssthresh: ccProbeWindow,
		ceiling: 400e6 / 8, srtt: time.Millisecond, lastRTTAt: now}
	if rate, want := u.paceRateLocked(),
		float64(ccProbeWindow)/0.01; rate > want*1.01 {
		t.Fatalf("AIMD pacing %v, want <= %v", rate, want)
	}
	u.ageCCLocked(now.Add(11 * time.Second))
	if want := float64(ccProbeWindow) / 0.01; u.agedBw > want {
		t.Fatalf("AIMD aged bound %v, want <= %v", u.agedBw, want)
	}

	udpCCDelayCached.Store(true)
	defer udpCCDelayCached.Store(true)
	d := &udpSession{cwnd: ccProbeWindow, ssthresh: ccProbeWindow,
		ceiling: 400e6 / 8, srtt: time.Millisecond,
		minRTT: time.Millisecond, minRTTAt: now}
	if rate, want := d.paceRateLocked(),
		float64(ccProbeWindow)/0.01; rate > want*1.01 {
		t.Fatalf("delay fallback pacing %v, want <= %v", rate, want)
	}
}

// One-packet ACK chunks from a backlogged sender after
// idle are steady delivery on a slow link. The retained
// estimate holds through the max-filter window, then
// follows the slow delivery rate down once the retained
// samples age out, instead of collapsing on the first
// slow chunk.
func TestCCDelayTinyChunksAccumulateToSeed(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	// Seed a fast estimate first.
	u.ccSampleLocked(50*time.Millisecond, 250000, now)
	u.ccSampleLocked(50*time.Millisecond, 250000,
		now.Add(50*time.Millisecond))
	if u.bwEst < 4.9e6 {
		t.Fatalf("seed = %v, want near 5e6", u.bwEst)
	}
	u.ageCCLocked(now.Add(11 * time.Second))
	if u.bwEst < 4.9e6 {
		t.Fatalf("idle dropped estimate: %v", u.bwEst)
	}
	// One packet acked every 600ms is about 2000 B/s.
	pkt := udpMaxChunk + udpDataPrefix
	for i := 0; i < 6; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(11*time.Second+time.Duration(i)*600*time.Millisecond))
	}
	if u.bwEst < 4.9e6 {
		t.Fatalf("estimate collapsed inside max-filter window: %v",
			u.bwEst)
	}
	for i := 6; i < 16; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(11*time.Second+time.Duration(i)*600*time.Millisecond))
	}
	if u.bwEst > 3000 {
		t.Fatalf("estimate did not follow slow delivery: %v",
			u.bwEst)
	}
}

// Delivery with no valid RTT sample (Karn-ambiguous or
// SACK-only) still counts as delivered bytes for the
// bandwidth estimate, but it must not refresh the minRTT
// filter or collapse the retained estimate: the sample
// interval spans the recovery time and reads low, and the
// max filter holds the peak.
func TestCCPartialKarnDoesNotFreezeDiscount(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	u.ccSampleLocked(50*time.Millisecond, 250000, now)
	u.ccSampleLocked(50*time.Millisecond, 250000,
		now.Add(50*time.Millisecond))
	seed := u.bwEst
	u.ageCCLocked(now.Add(11 * time.Second))
	pkt := udpMaxChunk + udpDataPrefix
	for _, at := range []time.Duration{20, 29, 38, 47} {
		u.ccSampleLocked(0, pkt, now.Add(at*time.Second))
		if u.bwEst != seed {
			t.Fatalf("Karn chunk moved estimate: %v -> %v",
				seed, u.bwEst)
		}
		if u.minRTT != 50*time.Millisecond ||
			!u.minRTTAt.Equal(now) {
			t.Fatalf("Karn chunk refreshed minRTT: %v at %v",
				u.minRTT, u.minRTTAt)
		}
	}
	if u.bbr.delivered <= 500000 {
		t.Fatalf("Karn delivery not counted: delivered=%d",
			u.bbr.delivered)
	}
}

// The AIMD aged-bound lift has the same proven-delivery rule:
// Karn chunks do not accumulate toward it, partial valid-RTT
// chunks accumulate without resetting the discount base, and
// only a proven minimum window lifts the bound.
func TestAIMDPartialKarnDoesNotResetOrLift(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	u.srtt = 4 * time.Millisecond
	aged, base, since := u.agedBw, u.agedBase, u.agedSince
	pkt := udpMaxChunk + udpDataPrefix
	u.backlogByt = 1 << 20
	// A full minimum window of Karn chunks lifts nothing.
	for i := 0; i < 4; i++ {
		u.ccSampleLocked(0, pkt,
			now.Add(12*time.Second+time.Duration(i)*50*time.Millisecond))
	}
	if u.agedBw != aged || u.agedBase != base ||
		!u.agedSince.Equal(since) || u.agedAcked != 0 {
		t.Fatalf("Karn chunks moved AIMD aged state: aged=%v base=%v since=%v acked=%v",
			u.agedBw, u.agedBase, u.agedSince, u.agedAcked)
	}
	// Partial valid-RTT chunks accumulate, still without
	// resetting the discount base or lifting early.
	for i := 0; i < 3; i++ {
		u.ccSampleLocked(4*time.Millisecond, pkt,
			now.Add(13*time.Second+time.Duration(i)*50*time.Millisecond))
	}
	if u.agedBw != aged || u.agedBase != base ||
		!u.agedSince.Equal(since) {
		t.Fatalf("partial chunks reset AIMD discount: aged=%v base=%v since=%v",
			u.agedBw, u.agedBase, u.agedSince)
	}
	if u.agedAcked != 3*pkt {
		t.Fatalf("valid chunks not accumulated: agedAcked=%v", u.agedAcked)
	}
	// The chunk completing a proven minimum window lifts.
	u.ccSampleLocked(4*time.Millisecond, pkt,
		now.Add(13*time.Second+150*time.Millisecond))
	if u.agedBw <= aged || u.agedBw > 2*aged*1.01 {
		t.Fatalf("proven window did not lift AIMD bound: %v -> %v",
			aged, u.agedBw)
	}
}

// App-limited trickle after idle measures demand, not
// capacity: one packet every 400ms must not move the
// retained estimate or collapse pacing to the trickle
// rate. Bulk delivery afterwards samples from its own
// interval, undiluted by the trickle span.
func TestCCAppTrickleDoesNotClearAgedBound(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	u.ccSampleLocked(50*time.Millisecond, 250000, now)
	u.ccSampleLocked(50*time.Millisecond, 250000,
		now.Add(50*time.Millisecond))
	seed := u.bwEst
	u.ageCCLocked(now.Add(11 * time.Second))
	pace := u.paceRateLocked()
	u.backlogByt = 0
	pkt := udpMaxChunk + udpDataPrefix
	// Nothing inflight or backlogged: app-limited trickle.
	for i := 0; i < 8; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(11*time.Second+time.Duration(i)*400*time.Millisecond))
	}
	if u.bwEst != seed {
		t.Fatalf("app trickle moved estimate: %v -> %v",
			seed, u.bwEst)
	}
	if rate := u.paceRateLocked(); rate != pace {
		t.Fatalf("app trickle pacing %v, want retained %v",
			rate, pace)
	}
	// Bulk delivery samples at its own rate; the estimate
	// holds the retained peak inside the max-filter
	// window and pacing stays at the retained gain.
	u.backlogByt = 1 << 20
	at := now.Add(11*time.Second + 7*400*time.Millisecond + 50*time.Millisecond)
	for i := 0; i < 5; i++ {
		u.ccSampleLocked(50*time.Millisecond, 250000,
			at.Add(time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst < seed*0.99 || u.bwEst > seed*1.01 {
		t.Fatalf("bulk after trickle estimate = %v, want near %v",
			u.bwEst, seed)
	}
}

// App-limited trickle does not lift the AIMD aged bound either:
// volume accumulates, but the lift waits for a non-app-limited
// sample proving delivery.
func TestAIMDAppTrickleDoesNotLift(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	u.srtt = 4 * time.Millisecond
	aged, base, since := u.agedBw, u.agedBase, u.agedSince
	pkt := udpMaxChunk + udpDataPrefix
	for i := 0; i < 8; i++ {
		u.ccSampleLocked(4*time.Millisecond, pkt,
			now.Add(12*time.Second+time.Duration(i)*400*time.Millisecond))
	}
	if u.agedBw != aged || u.agedBase != base ||
		!u.agedSince.Equal(since) {
		t.Fatalf("app trickle lifted AIMD bound: aged=%v base=%v since=%v",
			u.agedBw, u.agedBase, u.agedSince)
	}
	u.backlogByt = 1 << 20
	u.ccSampleLocked(4*time.Millisecond, pkt,
		now.Add(16*time.Second))
	if u.agedBw != aged {
		t.Fatalf("bulk completion below half the aged bound lifted it: %v -> %v",
			aged, u.agedBw)
	}
	// Sustained bulk delivery near the bound lifts it.
	for i := 0; i < 5; i++ {
		u.ccSampleLocked(4*time.Millisecond, pkt,
			now.Add(16*time.Second+time.Duration(i)*10*time.Millisecond))
	}
	if u.agedBw <= aged || u.agedBw > 2*aged*1.01 {
		t.Fatalf("bulk sample did not lift AIMD bound: %v -> %v",
			aged, u.agedBw)
	}
}

// Tiny acked chunks from a backlogged sender spaced just
// over a second apart are steady slow delivery: the
// estimate seeds at the spacing rate on either side of
// the substantial-chunk size, with no accumulation gate
// and no cliff at any held-bytes threshold.
func TestCCTinyChunkGapAccumulatesToSeed(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	for _, tc := range []struct {
		chunk int
		gap   time.Duration
	}{
		{ccSeedChunk - 1, 1010 * time.Millisecond},
		{udpMaxChunk + udpDataPrefix, 1100 * time.Millisecond},
	} {
		u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now,
			lastRTTAt: now, backlogByt: 1 << 20}
		for i := 0; i < 4; i++ {
			u.ccSampleLocked(50*time.Millisecond, tc.chunk,
				now.Add(time.Duration(i)*tc.gap))
		}
		want := float64(tc.chunk) / tc.gap.Seconds()
		if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
			t.Fatalf("chunk %d gap %v seed = %v, want near %v",
				tc.chunk, tc.gap, u.bwEst, want)
		}
	}
}

// A substantial chunk with nothing inflight or backlogged
// is still app-limited: it measures demand, not capacity,
// so repeated chunks must not seed a demand-rate estimate
// or move the retained estimate in delay mode, or lift
// the aged bound in AIMD mode.
func TestCCAppLimitedChunkCannotClearAged(t *testing.T) {
	now := time.Now()
	udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	u.ccSampleLocked(50*time.Millisecond, 250000, now)
	u.ccSampleLocked(50*time.Millisecond, 250000,
		now.Add(50*time.Millisecond))
	seed := u.bwEst
	u.ageCCLocked(now.Add(11 * time.Second))
	pace := u.paceRateLocked()
	u.backlogByt = 0
	for i := 0; i < 8; i++ {
		u.ccSampleLocked(50*time.Millisecond, ccSeedChunk,
			now.Add(11*time.Second+time.Duration(i)*800*time.Millisecond))
	}
	if u.bwEst != seed {
		t.Fatalf("app-limited chunks moved estimate: %v -> %v",
			seed, u.bwEst)
	}
	if rate := u.paceRateLocked(); rate != pace {
		t.Fatalf("app-limited chunks collapsed pacing: %v, want %v",
			rate, pace)
	}

	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	a := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	a.ageCCLocked(now.Add(11 * time.Second))
	aged := a.agedBw
	a.srtt = 4 * time.Millisecond
	for i := 0; i < 8; i++ {
		a.ccSampleLocked(4*time.Millisecond, ccSeedChunk,
			now.Add(12*time.Second+time.Duration(i)*800*time.Millisecond))
	}
	if a.agedBw != aged {
		t.Fatalf("app-limited chunks lifted AIMD aged bound: %v -> %v",
			aged, a.agedBw)
	}
}

// At startup, app-limited trickle proves no delivery rate
// and must not seed the first estimate. Backlogged
// delivery seeds from its first sampled batch, with or
// without a valid RTT sample: Karn-ambiguous bytes are
// still delivered bytes.
func TestCCStartupTrickleAndKarnDoNotSeed(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	mk := func() *udpSession {
		return &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, minRTT: 50 * time.Millisecond,
			minRTTAt: now, srtt: 50 * time.Millisecond,
			lastRTTAt: now}
	}
	trickle := mk()
	for i := 0; i < 6; i++ {
		trickle.ccSampleLocked(50*time.Millisecond, ccSeedChunk,
			now.Add(time.Duration(i)*800*time.Millisecond))
	}
	if trickle.bwEst != 0 {
		t.Fatalf("startup app trickle seeded estimate: %v", trickle.bwEst)
	}
	karn := mk()
	karn.backlogByt = 1 << 20
	for i := 0; i < 6; i++ {
		karn.ccSampleLocked(0, ccSeedChunk,
			now.Add(time.Duration(i)*600*time.Millisecond))
	}
	if karn.bwEst <= 0 {
		t.Fatal("backlogged Karn delivery did not seed estimate")
	}
	if karn.minRTT != 50*time.Millisecond ||
		!karn.minRTTAt.Equal(now) {
		t.Fatalf("Karn chunks refreshed minRTT: %v at %v",
			karn.minRTT, karn.minRTTAt)
	}
}

// Valid-RTT app trickle after idle does not prove
// delivery. In AIMD mode it must not refresh the idle
// clock and freeze the aged discount: the bound keeps
// discounting in idle windows while only trickle arrives.
// In delay mode the retained estimate simply holds.
func TestCCTrickleDoesNotFreezeAgedDiscount(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix

	udpCCDelayCached.Store(false)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		minRTT: 100 * time.Millisecond, minRTTAt: now,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	aged, base, since := u.agedBw, u.agedBase, u.agedSince
	for i := 12; i <= 33; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(i)*time.Second))
	}
	if u.agedBw <= 0 || u.agedBw >= aged/2 {
		t.Fatalf("AIMD trickle froze discount: %v -> %v",
			aged, u.agedBw)
	}
	if u.agedBase != base || !u.agedSince.Equal(since) {
		t.Fatalf("AIMD trickle reset discount base: base=%v since=%v",
			u.agedBase, u.agedSince)
	}
	if u.bwEst != 0 {
		t.Fatalf("AIMD trickle seeded estimate: %v", u.bwEst)
	}

	udpCCDelayCached.Store(true)
	d := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		minRTT: 100 * time.Millisecond, minRTTAt: now,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	d.ageCCLocked(now.Add(11 * time.Second))
	for i := 12; i <= 33; i++ {
		d.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(i)*time.Second))
	}
	if d.bwEst != 50000 {
		t.Fatalf("delay trickle moved retained estimate: %v",
			d.bwEst)
	}
}

// A steady droppable urgent stream must not skim the exempt
// bucket refill increments ahead of an RTO retransmit: the
// droppable lane leaves a retransmit reserve, so loss
// recovery goes out promptly instead of waiting for the
// droppable queue to drain.
func TestDroppableUrgentLeavesRetransmitReserve(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 100 // pacing at the one-packet floor
	u.minRTT, u.minRTTAt, u.srtt = 900*time.Millisecond, now, 900*time.Millisecond
	u.lastRTTAt = now
	u.lastPace = now
	u.tokens = 1 << 20
	u.exemptTokens = ccExemptBurst(u.paceRateLocked(), u.cwnd)
	u.exemptLast = now
	u.mu.Lock()
	retx := &udpPkt{seq: 1, data: make([]byte, 1200),
		sentAt: now.Add(-2 * time.Second), firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(retx)
	u.backlogByt -= 1200
	u.backlogPkts--
	u.inflightByt += 1200 + udpDataPrefix
	for i := 0; i < 30; i++ {
		u.allocLocked(&udpPkt{seq: uint64(2 + i),
			data: make([]byte, 100), urgent: true})
	}
	u.maxSentSeq = 1
	u.nextSeq = 32
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		retried := retx.retries > 0
		u.mu.Unlock()
		if retried {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("RTO retransmit starved by droppable urgent skim")
}

// An ACK stream at the pacing floor charges the exempt
// bucket and the data pacing tokens, each into bounded
// debt with further ACKs deferred, so ACK plus data
// cannot sum past the uplink estimate.
func TestAckChargeBoundedInPacingBucket(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.mu.Lock()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.bwEst = 100 // pacing at the one-packet floor
	u.minRTT, u.minRTTAt, u.srtt = 100*time.Millisecond, now, 100*time.Millisecond
	u.tokens = udpMaxTotal
	u.exemptTokens = 10000
	rate := u.paceRateLocked()
	reserve := ccEssentialReserve(ccExemptBurst(rate, u.cwnd))
	u.mu.Unlock()
	for i := 0; i < 200; i++ {
		u.sendAck()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.tokens >= udpMaxTotal ||
		u.tokens < ccDebtFloor(rate) {
		t.Fatalf("ACK stream pacing tokens: %v", u.tokens)
	}
	if u.exemptTokens < -reserve || !u.ackPending {
		t.Fatalf("ACK stream exempt bucket = %v pending=%v, want bounded debt and deferral",
			u.exemptTokens, u.ackPending)
	}
}

// Repeated substantial Karn chunks spaced widely sample
// at their spacing rate without a valid RTT sample: the
// bytes are delivered, and the minRTT filter is untouched.
func TestCCKarnGapChunksDoNotSeed(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	for i := 0; i < 4; i++ {
		u.ccSampleLocked(0, ccSeedChunk,
			now.Add(time.Duration(i)*600*time.Millisecond))
	}
	want := float64(ccSeedChunk) / 0.6
	if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
		t.Fatalf("Karn gap seed = %v, want near %v", u.bwEst,
			want)
	}
	if !u.minRTTAt.Equal(now) {
		t.Fatalf("Karn chunks refreshed minRTT stamp: %v",
			u.minRTTAt)
	}
}

// Mixed app-limited and backlogged delivery: app-limited
// batches are excluded from the bandwidth filter, and the
// backlogged batches sample at their own spacing. In AIMD
// mode a demand-spaced completion retains the aged bound
// instead of lifting at the demand rate.
func TestCCMixedAppBackloggedSeedsAndLifts(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now}
	at := now
	for cycle := 0; cycle < 2; cycle++ {
		u.backlogByt = 0
		for i := 0; i < 3; i++ {
			u.ccSampleLocked(50*time.Millisecond, pkt, at)
			at = at.Add(time.Second)
		}
		if cycle == 0 && u.bwEst != 0 {
			t.Fatalf("app-limited batches seeded: %v", u.bwEst)
		}
		u.backlogByt = 1 << 20
		u.ccSampleLocked(50*time.Millisecond, pkt, at)
		at = at.Add(time.Second)
	}
	// Backlogged batches ack one packet per second of
	// spacing: the estimate sits near that rate, not at
	// the app-limited demand spacing diluted further.
	if u.bwEst < float64(pkt)*0.9 || u.bwEst > float64(pkt)*1.1 {
		t.Fatalf("mixed delivery estimate = %v, want near %d",
			u.bwEst, pkt)
	}

	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	a := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	a.ageCCLocked(now.Add(11 * time.Second))
	aged := a.agedBw
	a.srtt = 4 * time.Millisecond
	at = now.Add(12 * time.Second)
	for i := 0; i < 3; i++ {
		a.ccSampleLocked(4*time.Millisecond, pkt, at)
		at = at.Add(time.Second)
	}
	a.backlogByt = 1 << 20
	a.ccSampleLocked(4*time.Millisecond, pkt, at)
	if a.agedBw != aged {
		t.Fatalf("mixed app/backlogged completion below half the aged bound lifted it: %v -> %v",
			aged, a.agedBw)
	}
}

// A full minimum window acked at wide spacing seeds at
// the spacing rate from a backlogged sender, at
// sub-second spacing and at spacing near the idle window
// alike, while the same chunks with nothing held behind
// them are app-limited and seed nothing.
func TestCCFullChunkGapSeeds(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	for _, gap := range []time.Duration{
		800 * time.Millisecond, 9 * time.Second, 11 * time.Second,
	} {
		mk := func(backlog int) *udpSession {
			return &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
				ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
				minRTT: 50 * time.Millisecond, minRTTAt: now,
				lastRTTAt: now, backlogByt: backlog}
		}
		demand := mk(0)
		for i := 0; i < 4; i++ {
			demand.ccSampleLocked(50*time.Millisecond, ccMinWindow,
				now.Add(time.Duration(i)*gap))
		}
		if demand.bwEst != 0 {
			t.Fatalf("full chunk gap %v demand seeded: %v",
				gap, demand.bwEst)
		}

		u := mk(1 << 20)
		for i := 0; i < 4; i++ {
			u.ccSampleLocked(50*time.Millisecond, ccMinWindow,
				now.Add(time.Duration(i)*gap))
		}
		want := float64(ccMinWindow) / gap.Seconds()
		if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
			t.Fatalf("full chunk gap %v seed = %v, want near %v",
				gap, u.bwEst, want)
		}
	}
}

// Delivery just short of a minimum window seeds at its
// spacing rate from a backlogged sender, with no
// accumulation threshold to cross. In AIMD mode the same
// demand-spaced completion retains the aged bound instead
// of lifting at that rate.
func TestCCNearProvenAccumulationSurvivesGap(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	at := now
	for cycle := 0; cycle < 2; cycle++ {
		u.ccSampleLocked(50*time.Millisecond, ccMinWindow-1, at)
		at = at.Add(800 * time.Millisecond)
		u.ccSampleLocked(50*time.Millisecond, pkt, at)
		at = at.Add(800 * time.Millisecond)
	}
	// Samples alternate (ccMinWindow-1)/0.8s and pkt/0.8s;
	// the max filter holds the higher.
	want := float64(ccMinWindow-1) / 0.8
	if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
		t.Fatalf("near-window seed = %v, want near %v",
			u.bwEst, want)
	}

	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	a := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	a.ageCCLocked(now.Add(11 * time.Second))
	aged := a.agedBw
	a.srtt = 4 * time.Millisecond
	a.ccSampleLocked(4*time.Millisecond, ccMinWindow-1,
		now.Add(12*time.Second))
	a.backlogByt = 1 << 20
	a.ccSampleLocked(4*time.Millisecond, pkt,
		now.Add(12*time.Second+800*time.Millisecond))
	if a.agedBw != aged {
		t.Fatalf("near-proven completion below half the aged bound lifted it: %v -> %v",
			aged, a.agedBw)
	}
}

// A Karn-ambiguous chunk after a long gap samples over
// its full span and reads low; the max filter holds the
// earlier estimate, and a following prompt chunk samples
// at its own spacing without the gap compressing or
// diluting it.
func TestCCKarnGapExcludedFromSeedInterval(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	u.ccSampleLocked(50*time.Millisecond, pkt, now)
	u.ccSampleLocked(50*time.Millisecond, pkt, now.Add(time.Second))
	u.ccSampleLocked(50*time.Millisecond, pkt, now.Add(2*time.Second))
	if u.bwEst < float64(pkt)*0.9 || u.bwEst > float64(pkt)*1.1 {
		t.Fatalf("seed = %v, want near %d", u.bwEst, pkt)
	}
	seed := u.bwEst
	u.ccSampleLocked(0, pkt, now.Add(11*time.Second+500*time.Millisecond))
	if u.bwEst != seed {
		t.Fatalf("Karn gap chunk moved estimate: %v -> %v",
			seed, u.bwEst)
	}
	u.ccSampleLocked(50*time.Millisecond, 2*pkt,
		now.Add(11*time.Second+600*time.Millisecond))
	want := float64(2*pkt) / 0.1
	if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
		t.Fatalf("post-gap sample = %v, want near %v",
			u.bwEst, want)
	}
}

// A packed droppable urgent stream is bounded to a share of
// the pacing rate, so refill increments also accumulate for
// new data instead of being skimmed by urgent packets ahead
// of it in priority order.
func TestDroppablePackedLeavesDataShare(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 20480 // pacing rate 25600 with the probe gain
	u.minRTT, u.minRTTAt, u.srtt = time.Second, now, time.Second
	u.lastRTTAt = now
	u.lastPace = now
	u.tokens = 0
	u.exemptTokens = ccExemptBurst(u.paceRateLocked(), u.cwnd)
	u.exemptLast = now
	u.mu.Lock()
	for i := 0; i < 20; i++ {
		u.allocLocked(&udpPkt{seq: uint64(1 + i),
			data: make([]byte, udpMaxChunk), urgent: true})
	}
	data := &udpPkt{seq: 21, data: make([]byte, udpMaxChunk)}
	u.allocLocked(data)
	u.nextSeq = 22
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		sent := !data.sentAt.IsZero()
		u.mu.Unlock()
		if sent {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("new data starved by packed droppable urgent stream")
}

// An ACK stream must not pin the exempt bucket at the
// essential reserve where a droppable WIN packet can never
// afford its gate: the ACK charge floor leaves room for one
// droppable packet above the reserves, so credit return
// progresses between ACKs.
func TestAckStreamLeavesWinRoom(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 100 // pacing at the one-packet floor
	u.minRTT, u.minRTTAt, u.srtt = 900*time.Millisecond, now, 900*time.Millisecond
	u.lastRTTAt = now
	u.lastPace = now
	rate := u.paceRateLocked()
	reserve := ccEssentialReserve(ccExemptBurst(rate, u.cwnd))
	u.tokens = paceBurst(rate)
	u.exemptTokens = reserve
	u.exemptLast = now
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, 417), urgent: true, win: true}
	u.allocLocked(win)
	u.nextSeq = 2
	u.mu.Unlock()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				u.sendAck()
			}
		}
	}()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		sent := !win.sentAt.IsZero()
		u.mu.Unlock()
		if sent {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("droppable WIN starved by ACK stream pinning exempt bucket")
}
