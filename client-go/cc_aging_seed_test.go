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

	// Fast path: the absolute seed cap binds first, then the
	// estimate doubles per interval toward the real rate.
	fast := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 10 * time.Millisecond, minRTTAt: now,
		srtt: 10 * time.Millisecond}
	fast.ccSampleLocked(10*time.Millisecond, 100, now)
	fast.ccSampleLocked(10*time.Millisecond, 1<<20, now.Add(5*time.Millisecond))
	if fast.bwEst != ccSeedMaxRate {
		t.Fatalf("fast-path seed = %v, want seed cap %v", fast.bwEst, float64(ccSeedMaxRate))
	}
	seed := fast.bwEst
	for i := 1; i <= 2; i++ {
		fast.ccSampleLocked(10*time.Millisecond, 1<<20,
			now.Add(time.Duration(5+5*i)*time.Millisecond))
	}
	if fast.bwEst < seed*3.9 {
		t.Fatalf("fast-path estimate did not grow: seed=%v now=%v", seed, fast.bwEst)
	}
}

// Urgent/retransmit/pacing floors scale with the pacing rate on a
// slow link instead of standing at fixed values far above it,
// while a one-packet-per-second floor keeps recovery moving.
func TestSlowLinkBudgetsScaleDown(t *testing.T) {
	pkt := float64(udpMaxChunk + udpDataPrefix)
	// Pacing rate far below the old fixed floors.
	rate := 4000.0
	if got := ccBudgetRate(rate); got != rate {
		t.Fatalf("budget rate = %v, want pacing rate %v", got, rate)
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
	// Progress floor: one packet per second, for the budgets
	// and for pacing itself under a collapsed estimate.
	if got := ccBudgetRate(100); got != pkt {
		t.Fatalf("budget progress floor = %v, want %v", got, pkt)
	}
	now := time.Now()
	u := &udpSession{cwnd: 64 << 10, ssthresh: 64 << 10, ceiling: 1e7,
		minRTT: 300 * time.Millisecond, minRTTAt: now,
		srtt: 300 * time.Millisecond, bwEst: 80}
	if got := u.paceRateLocked(); got != pkt {
		t.Fatalf("pacing progress floor = %v, want %v", got, pkt)
	}
	// Fast link: budgets follow the rate up to their caps.
	if got := ccBudgetRate(17e6); got != 17e6 {
		t.Fatalf("fast budget rate = %v", got)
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

// Aging applies once per idle episode. A second idle window with
// no fresh delivery in between must retain the aged estimate and
// probe window: re-deriving the rate from the cleared estimate
// (or from cwnd over a lone tiny RTT sample) either drops the
// bound entirely or inflates pacing by an order of magnitude,
// and resetting ssthresh re-expands the probe window. The aged
// bound also caps the first re-seed, and clears once fresh
// delivery proves a new estimate so a later idle gap ages that
// estimate normally.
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
	if idle.agedBw != aged {
		t.Fatalf("second window changed aged estimate: %v -> %v",
			aged, idle.agedBw)
	}
	if idle.cwnd != probeCwnd || idle.ssthresh != probeSsthresh {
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
	if u.agedBw != aged {
		t.Fatalf("later windows changed aged estimate: %v -> %v",
			aged, u.agedBw)
	}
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
