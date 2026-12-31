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
