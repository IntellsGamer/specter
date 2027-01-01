package main

import (
	"errors"
	"testing"
	"time"
)

// Idle aging clears the whole stale congestion baseline, not only
// the rate estimate: a huge ssthresh would let slow start double
// back to the old window, and stale srtt/minRTT would steer
// pacing and queueing detection on a possibly changed path.
func TestCCPostIdleAgingResetsStaleState(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 4 << 20, ssthresh: 8 << 20, ceiling: 1e7,
		srtt: 5 * time.Millisecond, rttvar: 2 * time.Millisecond,
		minRTT: 5 * time.Millisecond, minRTTPrev: 4 * time.Millisecond,
		minRTTAt: now, bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(5 * time.Second))
	if u.ssthresh != 8<<20 || u.srtt != 5*time.Millisecond || u.bwEst != 5e6 {
		t.Fatal("aged within the window")
	}
	u.ageCCLocked(now.Add(30 * time.Second))
	if u.cwnd > ccProbeWindow || u.ssthresh > ccProbeWindow {
		t.Fatalf("stale window kept: cwnd=%v ssthresh=%v", u.cwnd, u.ssthresh)
	}
	if u.srtt != 0 || u.rttvar != 0 {
		t.Fatalf("stale RTT kept: srtt=%v rttvar=%v", u.srtt, u.rttvar)
	}
	if u.minRTT != 0 || u.minRTTPrev != 0 || !u.minRTTAt.IsZero() {
		t.Fatalf("stale minRTT kept: min=%v prev=%v at=%v",
			u.minRTT, u.minRTTPrev, u.minRTTAt)
	}
	if u.bwEst != 0 {
		t.Fatalf("stale bwEst kept: %v", u.bwEst)
	}
	if got := u.ccMinRTTLocked(); got != 0 {
		t.Fatalf("effective minRTT after aging: %v", got)
	}
	if rate := u.paceRateLocked(); rate > float64(ccProbeWindow)/0.1*1.01 {
		t.Fatalf("post-idle pacing at stale rate: %v", rate)
	}
}

// A fresh sample arriving after the idle gap re-seeds srtt and
// minRTT from itself alone, without blending in the stale values.
func TestCCPostIdleFreshSampleReseedsRTT(t *testing.T) {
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
	if u.minRTT != 300*time.Millisecond || u.minRTTPrev != 0 {
		t.Fatalf("minRTT not re-seeded: min=%v prev=%v", u.minRTT, u.minRTTPrev)
	}
	if u.ssthresh > ccProbeWindow || u.bwEst != 0 {
		t.Fatalf("stale state kept: ssthresh=%v bwEst=%v", u.ssthresh, u.bwEst)
	}
}

// The first delivery-rate estimate is bounded by the window/RTT
// sanity cap and an absolute seed cap, so a compressed ACK burst
// cannot seed pacing far above what the window could clock. A
// fast link still raises the estimate by doubling per interval.
func TestCCBwEstSeedBounded(t *testing.T) {
	now := time.Now()
	// Slow path: 64KiB window over a 900ms RTT clocks ~73KB/s;
	// a 1MiB ACK burst compressed into 5ms must not seed more
	// than twice that.
	slow := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 900 * time.Millisecond, minRTTAt: now,
		srtt: 900 * time.Millisecond}
	slow.ccSampleLocked(900*time.Millisecond, 100, now)
	slow.ccSampleLocked(900*time.Millisecond, 1<<20, now.Add(5*time.Millisecond))
	if cap := 2 * float64(64<<10) / 0.9; slow.bwEst <= 0 || slow.bwEst > cap*1.01 {
		t.Fatalf("slow-path seed = %v, want in (0, %v]", slow.bwEst, cap)
	}

	// Fast path: the seed numerator counts at most one
	// proven window over the 5ms interval, below the
	// absolute seed cap, then the estimate rises at
	// most a probe gain per smoothed RTT toward the
	// real rate, so ACK bunching cannot double it
	// every few milliseconds.
	fast := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 10 * time.Millisecond, minRTTAt: now,
		srtt: 10 * time.Millisecond}
	fast.ccSampleLocked(10*time.Millisecond, 100, now)
	fast.ccSampleLocked(10*time.Millisecond, 1<<20, now.Add(5*time.Millisecond))
	if want := float64(ccMinWindow) / 0.005; fast.bwEst != want {
		t.Fatalf("fast-path seed = %v, want proven-window numerator %v",
			fast.bwEst, want)
	}
	seed := fast.bwEst
	for i := 1; i <= 2; i++ {
		fast.ccSampleLocked(10*time.Millisecond, 1<<20,
			now.Add(time.Duration(5+5*i)*time.Millisecond))
	}
	if fast.bwEst > seed*1.26 {
		t.Fatalf("fast-path estimate rose past a probe gain "+
			"per srtt: seed=%v now=%v", seed, fast.bwEst)
	}
	// Past the rise window, proven delivery raises it
	// another probe gain.
	fast.ccSampleLocked(10*time.Millisecond, 1<<20,
		now.Add(120*time.Millisecond))
	if fast.bwEst < seed*1.5 {
		t.Fatalf("fast-path estimate did not grow: seed=%v now=%v", seed, fast.bwEst)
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

// A second idle window with no fresh delivery in between must
// keep discounting the retained pre-idle rate: re-deriving the
// rate from the cleared estimate (or from cwnd over a lone tiny
// RTT sample) either drops the bound entirely or inflates
// pacing by an order of magnitude, freezing the first discount
// leaves a stale bound standing over a long idle, and resetting
// ssthresh re-expands the probe window. The aged bound also
// caps the first re-seed, and clears once fresh delivery proves
// a new estimate so a later idle gap ages that estimate
// normally.
func TestCCSecondIdleWindowRetainsAgedEstimate(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	mk := func() *udpSession {
		return &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
			rttvar: 10 * time.Millisecond, minRTT: 100 * time.Millisecond,
			minRTTAt: now, bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	}

	// No fresh sample at all between windows.
	idle := mk()
	idle.ageCCLocked(now.Add(11 * time.Second))
	aged, pace := idle.agedBw, idle.paceRateLocked()
	probeCwnd, probeSsthresh := idle.cwnd, idle.ssthresh
	if aged <= 0 || aged > 50000 {
		t.Fatalf("aged estimate %v, want in (0, 50000]", aged)
	}
	idle.ageCCLocked(now.Add(22 * time.Second))
	if idle.agedBw <= 0 || idle.agedBw >= aged {
		t.Fatalf("second window did not discount further: %v -> %v",
			aged, idle.agedBw)
	}
	if idle.cwnd > probeCwnd || idle.ssthresh > probeSsthresh {
		t.Fatalf("second window re-expanded probe: cwnd=%v ssthresh=%v",
			idle.cwnd, idle.ssthresh)
	}
	if rate := idle.paceRateLocked(); rate > pace*1.01 {
		t.Fatalf("second window pacing jumped: %v -> %v", pace, rate)
	}

	// A lone tiny RTT sample between windows proves no delivery
	// rate; the next window must not derive one from cwnd/srtt.
	u := mk()
	u.ageCCLocked(now.Add(11 * time.Second))
	aged, pace = u.agedBw, u.paceRateLocked()
	u.ccSampleLocked(5*time.Millisecond, 0, now.Add(11*time.Second))
	u.ageCCLocked(now.Add(22 * time.Second))
	u.ageCCLocked(now.Add(33 * time.Second))
	if u.agedBw <= 0 || u.agedBw >= aged {
		t.Fatalf("later windows did not discount further: %v -> %v",
			aged, u.agedBw)
	}
	aged = u.agedBw
	if rate := u.paceRateLocked(); rate > pace*1.01 {
		t.Fatalf("later windows pacing jumped: %v -> %v", pace, rate)
	}
	if u.ssthresh > ccMinWindow {
		t.Fatalf("later windows re-expanded ssthresh: %v", u.ssthresh)
	}

	// The retained bound caps the first re-seed: a compressed
	// ACK burst over a tiny RTT must not seed far above it.
	u.ccSampleLocked(5*time.Millisecond, 100, now.Add(33*time.Second))
	u.ccSampleLocked(5*time.Millisecond, 1<<20,
		now.Add(33*time.Second+5*time.Millisecond))
	if u.bwEst <= 0 || u.bwEst > 2*aged*1.01 {
		t.Fatalf("re-seed %v, want in (0, %v]", u.bwEst, 2*aged)
	}
	if u.agedBw != 0 {
		t.Fatalf("aged bound not lifted after re-seed: %v", u.agedBw)
	}

	// The episode ended at the re-seed: a later idle gap ages
	// the fresh estimate instead of retaining the old bound.
	fresh := u.bwEst
	u.ageCCLocked(now.Add(50 * time.Second))
	if u.agedBw <= 0 || u.agedBw >= fresh {
		t.Fatalf("post-episode aging: aged=%v fresh=%v", u.agedBw, fresh)
	}
}

// ACK datagrams share the bottleneck with data and exempt
// traffic, so a sent ACK is charged to both token buckets
// instead of bypassing pacing accounting entirely.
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
	if u.tokens >= 10000 || u.exemptTokens >= 10000 {
		t.Fatalf("ACK not counted: tokens=%v exempt=%v",
			u.tokens, u.exemptTokens)
	}
	if u.tokens != u.exemptTokens {
		t.Fatalf("ACK charged unevenly: tokens=%v exempt=%v",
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

// Steady delivery below twice the minimum window per second
// takes over half a second to accumulate a seed window. It
// must still seed the estimate instead of being discarded on
// every cycle while cwnd grows unseeded.
func TestCCSeedSlowSteadyDelivery(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, minRTT: 100 * time.Millisecond,
		minRTTAt: now, srtt: 100 * time.Millisecond,
		backlogByt: 1 << 20}
	half := ccMinWindow / 2
	u.ccSampleLocked(100*time.Millisecond, half, now)
	// ~8000 B/s: two datagrams acked every ~300ms.
	u.ccSampleLocked(100*time.Millisecond, half,
		now.Add(300*time.Millisecond))
	if u.bwEst != 0 {
		t.Fatalf("seeded from half a window: %v", u.bwEst)
	}
	u.ccSampleLocked(100*time.Millisecond, half,
		now.Add(600*time.Millisecond))
	if u.bwEst < 6000 || u.bwEst > 10000 {
		t.Fatalf("slow steady seed = %v, want near 8000", u.bwEst)
	}

	// Slower still, the ACK spacing itself exceeds the idle-gap
	// threshold; repeated substantial chunks still seed.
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

// The idle discount keeps deepening over a long idle from the
// original pre-idle rate, including past the probe-rate cap
// that masked the base rate at the first aging.
func TestCCLongIdleDiscountContinues(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 4 << 20, ssthresh: 8 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		minRTT: 100 * time.Millisecond, minRTTAt: now,
		bwEst: 4900000, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	if u.agedBw != float64(ccProbeWindow)/0.1 {
		t.Fatalf("first aged bound %v, want probe cap %v",
			u.agedBw, float64(ccProbeWindow)/0.1)
	}
	u.ageCCLocked(now.Add(121 * time.Second))
	// 4.9M discounted by the capped ten halvings.
	if want := 4900000.0 / 1024; u.agedBw < want*0.99 || u.agedBw > want*1.01 {
		t.Fatalf("long-idle aged bound %v, want near %v", u.agedBw, want)
	}
	if u.cwnd > ccMinWindow || u.ssthresh > ccMinWindow {
		t.Fatalf("long-idle probe kept: cwnd=%v ssthresh=%v",
			u.cwnd, u.ssthresh)
	}
	if rate := u.paceRateLocked(); rate > u.agedBw*1.01 {
		t.Fatalf("long-idle pacing %v above aged %v", rate, u.agedBw)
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

// One-packet ACK chunks from a backlogged sender are steady
// delivery on a slow link, even when their spacing exceeds the
// seed gap threshold. They must accumulate toward the minimum
// seed window without resetting the aged discount state. A
// completion far below half the aged bound retains the bound
// and the counted interval instead of seeding the collapsed
// rate, however much backlog is held.
func TestCCDelayTinyChunksAccumulateToSeed(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	aged, base, since := u.agedBw, u.agedBase, u.agedSince
	if aged != float64(ccProbeWindow)/0.1 {
		t.Fatalf("aged bound %v, want probe cap %v",
			aged, float64(ccProbeWindow)/0.1)
	}
	u.srtt = 50 * time.Millisecond
	u.backlogByt = 1 << 20 // bulk sender, not app-limited
	pkt := udpMaxChunk + udpDataPrefix
	for i := 0; i < 8 && u.bwEst == 0; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(11*time.Second+time.Duration(i)*600*time.Millisecond))
		if u.bwEst == 0 {
			if u.agedBw != aged || u.agedBase != base ||
				!u.agedSince.Equal(since) {
				t.Fatalf("tiny chunk %d reset aged state: aged=%v base=%v since=%v",
					i, u.agedBw, u.agedBase, u.agedSince)
			}
			if rate := u.paceRateLocked(); rate > aged*1.01 {
				t.Fatalf("tiny chunk %d pacing %v above aged %v",
					i, rate, aged)
			}
		}
	}
	if u.bwEst != 0 || !u.agedEpisode || u.agedBw != aged {
		t.Fatalf("tiny-chunk completion below half the aged bound seeded or cleared it: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
	if u.rateBytes < ccMinWindow {
		t.Fatalf("counted interval not kept: rateBytes=%d", u.rateBytes)
	}
}

// Partial delivery with no valid RTT sample (Karn-ambiguous or
// SACK-only) proves nothing about the current path: it must not
// restart the idle discount from the current bound, count
// toward lifting it, or freeze pacing at the bound while the
// discount should keep deepening.
func TestCCPartialKarnDoesNotFreezeDiscount(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	aged, base, since := u.agedBw, u.agedBase, u.agedSince
	pkt := udpMaxChunk + udpDataPrefix
	// One partial chunk 9s later: no state may move.
	u.ccSampleLocked(0, pkt, now.Add(20*time.Second))
	if u.agedBw != aged || u.agedBase != base ||
		!u.agedSince.Equal(since) || u.agedAcked != 0 {
		t.Fatalf("partial Karn chunk moved discount state: aged=%v base=%v since=%v acked=%v",
			u.agedBw, u.agedBase, u.agedSince, u.agedAcked)
	}
	// Repeated partial chunks must not freeze the bound: the
	// discount keeps deepening from the original base.
	for _, at := range []time.Duration{29, 38, 47, 56} {
		u.ccSampleLocked(0, pkt, now.Add(at*time.Second))
	}
	if u.agedBw <= 0 || u.agedBw >= aged {
		t.Fatalf("discount frozen by partial chunks: %v -> %v",
			aged, u.agedBw)
	}
	if u.bwEst != 0 {
		t.Fatalf("partial Karn chunks seeded estimate: %v", u.bwEst)
	}
	if rate := u.paceRateLocked(); rate > u.agedBw*1.01 {
		t.Fatalf("pacing %v above discounted bound %v", rate, u.agedBw)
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

// App-limited trickle after idle measures demand, not capacity:
// one packet every 400ms must not seed a trickle-rate estimate,
// clear the aged bound, or collapse pacing to the trickle rate.
// Bulk delivery afterwards still seeds promptly from its own
// interval, undiluted by the trickle span.
func TestCCAppTrickleDoesNotClearAgedBound(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	aged, base, since := u.agedBw, u.agedBase, u.agedSince
	u.srtt = 50 * time.Millisecond
	pkt := udpMaxChunk + udpDataPrefix
	// Nothing inflight or backlogged: app-limited trickle.
	for i := 0; i < 8; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(11*time.Second+time.Duration(i)*400*time.Millisecond))
	}
	if u.bwEst != 0 {
		t.Fatalf("app trickle seeded estimate: %v", u.bwEst)
	}
	if u.agedBw != aged || u.agedBase != base ||
		!u.agedSince.Equal(since) || !u.agedEpisode {
		t.Fatalf("app trickle moved aged state: aged=%v base=%v since=%v episode=%v",
			u.agedBw, u.agedBase, u.agedSince, u.agedEpisode)
	}
	if rate := u.paceRateLocked(); rate < aged*0.99 || rate > aged*1.01 {
		t.Fatalf("app trickle pacing %v, want aged bound %v", rate, aged)
	}
	// A bulk completion far below half the aged bound
	// retains it; sustained bulk delivery at a rate near
	// the bound then seeds from its own span.
	u.backlogByt = 1 << 20
	at := now.Add(11*time.Second + 7*400*time.Millisecond + 50*time.Millisecond)
	u.ccSampleLocked(50*time.Millisecond, ccMinWindow, at)
	if u.bwEst != 0 || !u.agedEpisode {
		t.Fatalf("bulk completion below half the aged bound seeded: bwEst=%v episode=%v",
			u.bwEst, u.agedEpisode)
	}
	for i := 1; i <= 5 && u.bwEst == 0; i++ {
		u.ccSampleLocked(50*time.Millisecond, ccMinWindow,
			at.Add(time.Duration(i)*10*time.Millisecond))
	}
	if u.bwEst < 50000 {
		t.Fatalf("bulk seed after trickle = %v, want prompt bulk rate", u.bwEst)
	}
	if u.agedEpisode || u.agedBw != 0 {
		t.Fatalf("aged bound not lifted after bulk seed: aged=%v episode=%v",
			u.agedBw, u.agedEpisode)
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

// Tiny acked chunks from a backlogged sender spaced just over
// a second apart are steady slow delivery: the accumulation
// persists across the gaps instead of resetting on every
// chunk. A completion far below half the aged bound retains
// the bound and the counted interval, with no cliff at the
// substantial-chunk size or at any held-bytes threshold.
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
			bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
		u.ageCCLocked(now.Add(11 * time.Second))
		if u.agedBw != float64(ccProbeWindow)/0.1 {
			t.Fatalf("aged bound %v, want probe cap", u.agedBw)
		}
		u.srtt = 50 * time.Millisecond
		u.backlogByt = 1 << 20
		for i := 0; i < 10 && u.bwEst == 0; i++ {
			u.ccSampleLocked(50*time.Millisecond, tc.chunk,
				now.Add(11*time.Second+time.Duration(i)*tc.gap))
		}
		if u.bwEst != 0 || !u.agedEpisode || u.agedBw <= 0 {
			t.Fatalf("chunk %d gap %v completion below half the aged bound seeded or cleared it: bwEst=%v aged=%v episode=%v",
				tc.chunk, tc.gap, u.bwEst, u.agedBw, u.agedEpisode)
		}
		if u.rateBytes < ccMinWindow {
			t.Fatalf("chunk %d gap %v counted interval not kept: rateBytes=%d",
				tc.chunk, tc.gap, u.rateBytes)
		}
		if rate := u.paceRateLocked(); rate < u.agedBw*0.99 ||
			rate > u.agedBw*1.01 {
			t.Fatalf("pacing %v, want retained aged bound %v", rate, u.agedBw)
		}
	}
}

// A substantial chunk with nothing inflight or backlogged is
// still app-limited: it measures demand, not capacity, so
// repeated chunks must not seed a demand-rate estimate, clear
// the aged bound, or lift it in AIMD mode.
func TestCCAppLimitedChunkCannotClearAged(t *testing.T) {
	now := time.Now()
	udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	aged := u.agedBw
	u.srtt = 50 * time.Millisecond
	for i := 0; i < 8; i++ {
		u.ccSampleLocked(50*time.Millisecond, ccSeedChunk,
			now.Add(11*time.Second+time.Duration(i)*800*time.Millisecond))
	}
	if u.bwEst != 0 || u.agedBw != aged || !u.agedEpisode {
		t.Fatalf("app-limited chunks seeded or cleared aged bound: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
	if rate := u.paceRateLocked(); rate < aged*0.99 {
		t.Fatalf("app-limited chunks collapsed pacing: %v, want aged %v",
			rate, aged)
	}

	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	a := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	a.ageCCLocked(now.Add(11 * time.Second))
	aged = a.agedBw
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

// At startup, with no aged bound standing, app-limited
// trickle and Karn-ambiguous chunks likewise prove no
// delivery rate and must not seed the first estimate. Valid
// bulk delivery afterwards still seeds promptly.
func TestCCStartupTrickleAndKarnDoNotSeed(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	mk := func() *udpSession {
		return &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, minRTT: 50 * time.Millisecond,
			minRTTAt: now, srtt: 50 * time.Millisecond}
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
	if karn.bwEst != 0 {
		t.Fatalf("startup Karn chunks seeded estimate: %v", karn.bwEst)
	}
	karn.ccSampleLocked(50*time.Millisecond, ccMinWindow,
		now.Add(5*600*time.Millisecond+50*time.Millisecond))
	if karn.bwEst <= 0 {
		t.Fatal("valid bulk delivery after Karn chunks did not seed")
	}
}

// Valid-RTT app trickle after idle does not prove delivery,
// so it must not refresh the idle clock and freeze the aged
// discount: the bound keeps discounting in idle windows
// while only trickle arrives, in either CC mode.
func TestCCTrickleDoesNotFreezeAgedDiscount(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	for _, delay := range []bool{true, false} {
		udpCCDelayCached.Store(delay)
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
			t.Fatalf("delay=%v trickle froze discount: %v -> %v",
				delay, aged, u.agedBw)
		}
		if u.agedBase != base || !u.agedSince.Equal(since) {
			t.Fatalf("delay=%v trickle reset discount base: base=%v since=%v",
				delay, u.agedBase, u.agedSince)
		}
		if u.bwEst != 0 {
			t.Fatalf("delay=%v trickle seeded estimate: %v", delay, u.bwEst)
		}
	}
	udpCCDelayCached.Store(true)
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

// The pacing charge goes into debt down to the debt
// floor like the exempt charge, further ACKs defer, and
// refill at the pacing rate restores a data packet.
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
	u.mu.Unlock()
	for i := 0; i < 50; i++ {
		u.sendAck()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.tokens < ccDebtFloor(u.paceRateLocked()) || u.tokens >= 0 ||
		!u.ackPending {
		t.Fatalf("ACK stream pacing bucket = %v pending=%v, want bounded debt and deferral",
			u.tokens, u.ackPending)
	}
	u.tokens += u.paceRateLocked() * 2.1
	if u.tokens < udpMaxTotal {
		t.Fatalf("pacing refill did not restore a data packet: %v",
			u.tokens)
	}
}

// Repeated substantial Karn chunks spaced beyond the gap
// threshold do not gap-seed an estimate or clear the aged
// bound without a valid RTT sample.
func TestCCKarnGapChunksDoNotSeed(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	aged, base, since := u.agedBw, u.agedBase, u.agedSince
	u.srtt = 50 * time.Millisecond
	u.backlogByt = 1 << 20
	for i := 0; i < 4; i++ {
		u.ccSampleLocked(0, ccSeedChunk,
			now.Add(11*time.Second+time.Duration(i)*600*time.Millisecond))
	}
	if u.bwEst != 0 || u.agedBw != aged || u.agedBase != base ||
		!u.agedSince.Equal(since) || u.agedAcked != 0 {
		t.Fatalf("Karn gap chunks seeded or moved aged state: bwEst=%v aged=%v base=%v since=%v acked=%v",
			u.bwEst, u.agedBw, u.agedBase, u.agedSince, u.agedAcked)
	}
}

// Mixed app-limited and backlogged delivery is one proven
// stream: the app-limited bytes count toward the seed
// accumulation. A completion far below half the aged bound
// retains the bound in both modes instead of seeding or
// lifting at the demand rate, and the idle clock is not
// refreshed, so the discount keeps deepening.
func TestCCMixedAppBackloggedSeedsAndLifts(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	if u.agedBw != float64(ccProbeWindow)/0.1 {
		t.Fatalf("aged bound %v, want probe cap", u.agedBw)
	}
	u.srtt = 50 * time.Millisecond
	at := now.Add(11 * time.Second)
	for cycle := 0; cycle < 2 && u.bwEst == 0; cycle++ {
		u.backlogByt = 0
		for i := 0; i < 3; i++ {
			u.ccSampleLocked(50*time.Millisecond, pkt, at)
			at = at.Add(time.Second)
		}
		u.backlogByt = 1 << 20
		u.ccSampleLocked(50*time.Millisecond, pkt, at)
		at = at.Add(time.Second)
	}
	if u.bwEst != 0 || !u.agedEpisode || u.agedBw <= 0 {
		t.Fatalf("mixed app/backlogged completion below half the aged bound seeded or cleared it: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
	if !u.lastRTTAt.Equal(u.agedSince) {
		t.Fatalf("idle clock refreshed by mixed completion: lastRTTAt=%v agedSince=%v",
			u.lastRTTAt, u.agedSince)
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

// A full minimum window acked after a long gap at a rate
// far below half the aged bound retains the aged bound
// instead of seeding a collapsed estimate and clearing
// the bound, with nothing held behind it and from a
// backlogged sender alike, at sub-second spacing and at
// spacing near the idle window.
func TestCCFullChunkGapSeeds(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	for _, gap := range []time.Duration{
		800 * time.Millisecond, 9 * time.Second, 11 * time.Second,
	} {
		mk := func(backlog int) *udpSession {
			u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
				ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
				minRTT: 50 * time.Millisecond, minRTTAt: now,
				bwEst: 5e6, bwEstAt: now, lastRTTAt: now,
				backlogByt: backlog}
			u.ageCCLocked(now.Add(11 * time.Second))
			u.srtt = 50 * time.Millisecond
			return u
		}
		demand := mk(0)
		aged := demand.agedBw
		for i := 0; i < 4; i++ {
			demand.ccSampleLocked(50*time.Millisecond, ccMinWindow,
				now.Add(11*time.Second+time.Duration(i)*gap))
		}
		if demand.bwEst != 0 || !demand.agedEpisode ||
			demand.agedBw <= 0 || demand.agedBw > aged {
			t.Fatalf("full chunk gap %v demand seeded or cleared aged bound: bwEst=%v aged=%v episode=%v",
				gap, demand.bwEst, demand.agedBw, demand.agedEpisode)
		}
		if rate := demand.paceRateLocked(); rate < demand.agedBw*0.99 {
			t.Fatalf("full chunk gap %v demand pacing %v below aged %v",
				gap, rate, demand.agedBw)
		}

		u := mk(1 << 20)
		for i := 0; i < 4; i++ {
			u.ccSampleLocked(50*time.Millisecond, ccMinWindow,
				now.Add(11*time.Second+time.Duration(i)*gap))
		}
		if u.bwEst != 0 || !u.agedEpisode ||
			u.agedBw <= 0 || u.agedBw > aged {
			t.Fatalf("full chunk gap %v backlogged completion seeded or cleared aged bound: bwEst=%v aged=%v episode=%v",
				gap, u.bwEst, u.agedBw, u.agedEpisode)
		}
	}
}

// Near-proven accumulation one byte short of a minimum
// window is retained across gaps and counts when a
// backlogged chunk completes it, in both modes, instead of
// being discarded where a full window would have seeded.
// A completion far below half the aged bound then retains
// the bound instead of seeding or lifting at that rate.
func TestCCNearProvenAccumulationSurvivesGap(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	u.srtt = 50 * time.Millisecond
	at := now.Add(11 * time.Second)
	for cycle := 0; cycle < 2 && u.bwEst == 0; cycle++ {
		u.backlogByt = 0
		u.ccSampleLocked(50*time.Millisecond, ccMinWindow-1, at)
		at = at.Add(800 * time.Millisecond)
		u.backlogByt = 1 << 20
		u.ccSampleLocked(50*time.Millisecond, pkt, at)
		at = at.Add(800 * time.Millisecond)
	}
	if u.bwEst != 0 || !u.agedEpisode || u.agedBw <= 0 {
		t.Fatalf("near-proven completion below half the aged bound seeded or cleared it: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
	if u.rateBytes < ccMinWindow {
		t.Fatalf("near-proven counted interval not kept: rateBytes=%d", u.rateBytes)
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

// A Karn-ambiguous chunk neither counts its bytes toward the
// seed nor stretches the seed interval: valid accumulation
// before a long Karn gap keeps its own span when valid
// delivery completes it. A completion far below half the
// aged bound retains the bound and the counted interval.
func TestCCKarnGapExcludedFromSeedInterval(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	u.srtt = 50 * time.Millisecond
	u.backlogByt = 1 << 20
	u.ccSampleLocked(50*time.Millisecond, pkt, now.Add(11*time.Second))
	u.ccSampleLocked(50*time.Millisecond, pkt, now.Add(12*time.Second))
	u.ccSampleLocked(50*time.Millisecond, pkt, now.Add(13*time.Second))
	acked := u.agedAcked
	u.ccSampleLocked(0, pkt, now.Add(22*time.Second+500*time.Millisecond))
	if u.bwEst != 0 || u.agedAcked != acked {
		t.Fatalf("Karn chunk counted toward seed: bwEst=%v agedAcked=%v want %v",
			u.bwEst, u.agedAcked, acked)
	}
	u.ccSampleLocked(50*time.Millisecond, 2*pkt,
		now.Add(22*time.Second+600*time.Millisecond))
	if u.bwEst != 0 || !u.agedEpisode || u.agedBw <= 0 {
		t.Fatalf("completion after Karn gap below half the aged bound seeded or cleared it: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
	if u.rateBytes < ccMinWindow {
		t.Fatalf("counted interval not kept after Karn gap: rateBytes=%d", u.rateBytes)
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
