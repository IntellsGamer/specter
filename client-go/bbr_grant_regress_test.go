package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// A bulk download far below the initial window per
// second does not decay-spiral: the SYN advertises the
// full initial window as a trailer, grants keep
// returning at the consumption rate once the window
// reaches the rate-sized target, and the sender never
// stalls on credit.
func TestGrantDownloadSimNoDecaySpiral(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	rtt := 185 * time.Millisecond
	trunk.readBufMinRTT.Store(int64(rtt))
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	s, err := trunk.openStream(target, false)
	if err != nil {
		t.Fatal(err)
	}
	// The advertised window reaches the peer on the
	// wire, at the full initial size.
	item := <-trunk.control
	payload := item.frame[muxFrameHdr:]
	if len(payload) != len(target)+4 {
		t.Fatalf("SYN payload %d bytes, want target plus trailer",
			len(payload))
	}
	credit := int64(binary.BigEndian.Uint32(payload[len(target):]))
	if credit != muxInitWin {
		t.Fatalf("advertised window %d, want %d", credit,
			muxInitWin)
	}

	type event struct {
		at time.Duration
		n  int64
	}
	var arrivals, wins []event
	now := time.Now()
	const dt = time.Millisecond
	const total = 20 * time.Second
	const linkRate = 500e3 // 4Mbit/s download
	var delivered, deliveredLate, granted int64
	carry := 0.0
	for step := time.Duration(0); step < total; step += dt {
		for len(wins) > 0 && wins[0].at <= step {
			credit += wins[0].n
			wins = wins[1:]
		}
		carry += linkRate * dt.Seconds()
		send := int64(carry)
		if send > credit {
			send = credit
		}
		carry -= float64(send)
		if send > 0 {
			credit -= send
			arrivals = append(arrivals,
				event{step + rtt/2, send})
		}
		for len(arrivals) > 0 && arrivals[0].at <= step {
			n := arrivals[0].n
			arrivals = arrivals[1:]
			delivered += n
			if step >= total/2 {
				deliveredLate += n
			}
			s.mu.Lock()
			s.totalRead += n
			s.receivedSince += n
			s.consumed += n
			s.recvTotal += n
			if s.consumed >= 64<<10 {
				if g := s.grantLocked(now.Add(step)); g > 0 {
					granted += g
					wins = append(wins,
						event{step + rtt/2, g})
				}
			}
			s.mu.Unlock()
		}
	}
	util := float64(deliveredLate) /
		(linkRate * (total / 2).Seconds())
	if util < 0.9 {
		t.Fatalf("download utilization %.3f in second half, "+
			"want >= 0.9 (delivered %d, granted %d, "+
			"ceiling %d, decay target %d)", util, delivered,
			granted, s.ceilLocked(), s.decayTarget)
	}
	if ceil := s.ceilLocked(); ceil < 512<<10 {
		t.Fatalf("ceiling collapsed to %d at 500KB/s", ceil)
	}
	t.Logf("4Mbit/s 185ms download: delivered %d in 20s, "+
		"utilization %.3f, ceiling %d, decay target %d",
		delivered, util, s.ceilLocked(), s.decayTarget)
}

// Data sent against credit already granted is accepted
// however far the acceptance ceiling has decayed since
// the grant; only data past both the ceiling and the
// granted credit is refused.
func TestGrantCeilingDivergenceInCreditAccepted(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	s, err := trunk.openStream([]byte{1, 127, 0, 0, 1, 0, 80},
		false)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.recvTgt = muxMinWin
	s.recvCeil = muxMinWin
	s.mu.Unlock()
	if !s.pushInbound(make([]byte, 512<<10), false) {
		t.Fatal("in-credit DATA past decayed ceiling refused")
	}
	if s.pushInbound(make([]byte, 4<<20), false) {
		t.Fatal("DATA past granted credit accepted")
	}
}

// PROBE_RTT samples do not enter or collapse the
// bandwidth filter, and one jittered batch meeting the
// collapse test does not expire it either; two
// consecutive qualifying batches do.
func TestBBRProbeRTTSampleKeepsFilter(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	seed := u.bwEst
	u.minRTTAt = now.Add(-11 * time.Second)
	u.inflightByt = 8 * bbrMSS
	at := now.Add(100 * time.Millisecond)
	u.ccSampleLocked(50*time.Millisecond, 5000, at)
	if u.bbr.mode != bbrProbeRTT {
		t.Fatalf("mode = %v, want PROBE_RTT", u.bbr.mode)
	}
	// Probe-capped delivery at a tenth of the estimate
	// with inflated RTT: the filter must not follow.
	u.inflightByt = 0
	for i := 1; i <= 3; i++ {
		u.ccSampleLocked(200*time.Millisecond, 500,
			at.Add(time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst != seed {
		t.Fatalf("PROBE_RTT collapsed estimate: %v -> %v",
			seed, u.bwEst)
	}
	// Exit the probe, then one qualifying collapse
	// batch keeps the filter and the second expires it.
	u.ccSampleLocked(50*time.Millisecond, 5000,
		at.Add(300*time.Millisecond))
	if u.bbr.mode == bbrProbeRTT {
		t.Fatal("PROBE_RTT did not exit")
	}
	u.ccSampleLocked(200*time.Millisecond, 500,
		at.Add(350*time.Millisecond))
	if u.bwEst < seed*0.9 {
		t.Fatalf("one jittered batch collapsed estimate: %v",
			u.bwEst)
	}
	u.ccSampleLocked(200*time.Millisecond, 500,
		at.Add(400*time.Millisecond))
	if u.bwEst > seed/4 {
		t.Fatalf("sustained collapse did not expire filter: %v",
			u.bwEst)
	}
}

// App-limited trickle batches neither expire the
// bandwidth filter by advancing rounds nor move cwnd.
func TestBBRAppLimitedTrickleKeepsEstimateAndCwnd(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	seed, cwnd := u.bwEst, u.cwnd
	u.backlogByt = 0
	u.inflightByt = 0
	for i := 1; i <= 30; i++ {
		u.ccSampleLocked(50*time.Millisecond, 100,
			now.Add(50*time.Millisecond+
				time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst != seed {
		t.Fatalf("trickle moved estimate: %v -> %v",
			seed, u.bwEst)
	}
	if u.cwnd != cwnd {
		t.Fatalf("app-limited batches moved cwnd: %v -> %v",
			cwnd, u.cwnd)
	}
}

// An inflated RTT sample at minRTT expiry does not
// become the propagation baseline; PROBE_RTT stays
// armed and the next backlogged batch enters it.
func TestBBRMinRTTExpiryInflatedSample(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	u.minRTTAt = now.Add(-11 * time.Second)
	u.inflightByt = 0
	u.ccSampleLocked(200*time.Millisecond, 5000,
		now.Add(100*time.Millisecond))
	if u.minRTT != 50*time.Millisecond {
		t.Fatalf("inflated sample re-based minRTT: %v",
			u.minRTT)
	}
	u.inflightByt = 8 * bbrMSS
	u.ccSampleLocked(200*time.Millisecond, 5000,
		now.Add(150*time.Millisecond))
	if u.bbr.mode != bbrProbeRTT {
		t.Fatalf("mode = %v, want PROBE_RTT armed by expiry",
			u.bbr.mode)
	}
	if u.minRTT != 50*time.Millisecond {
		t.Fatalf("probe entry re-based minRTT: %v", u.minRTT)
	}
}

// ACK deferral stays bounded when the pacing estimate
// and receive rate have both collapsed, and the
// droppable (WIN) lane refill is floored by the
// receive rate beside a fast download.
func TestAckAndWinBudgetBounds(t *testing.T) {
	now := time.Now()
	u := bbrTestSession(now)
	u.bwEst = 100
	u.bbr.bw = 100
	u.bbr.started = true
	if share := u.ackShareIntervalLocked(); share > 25*time.Millisecond {
		t.Fatalf("ACK share interval %v past half minRTT", share)
	}
	if cap := u.ackDeferCapLocked(1<<20, 0, true, false); cap > 125*time.Millisecond {
		t.Fatalf("ACK deferral cap %v unbounded", cap)
	}
	u.recvRate = 1e6
	u.recvRateAt = now
	need := u.winNeedRateLocked(now)
	if got := u.droppableBudgetRateLocked(
		u.paceRateLocked(), now); got < need {
		t.Fatalf("droppable refill %v below WIN need %v",
			got, need)
	}
	if q := u.grantQuantumLocked(now); q < 256<<10 {
		t.Fatalf("grant quantum %d did not scale", q)
	}
}

// Coalesced WIN credit past one frame's maximum is
// kept pending, not discarded.
func TestWINPendingCoalesceKeepsCredit(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	s, err := trunk.openStream([]byte{1, 127, 0, 0, 1, 0, 80},
		false)
	if err != nil {
		t.Fatal(err)
	}
	trunk.sendWINFor(s.id, 20<<20, s)
	trunk.sendWINFor(s.id, 20<<20, s)
	trunk.winMu.Lock()
	got := trunk.winPending[s.id].credit
	trunk.winMu.Unlock()
	if got != 40<<20 {
		t.Fatalf("pending WIN credit %d, want %d", got, 40<<20)
	}
}

// The carrier receive window covers the mux initial
// window, and idle aging bounds resume cwnd to about
// one BDP of the retained estimate.
func TestRwndCoversInitWinAndIdleResumeCwnd(t *testing.T) {
	if udpReadQCap < muxInitWin {
		t.Fatalf("carrier rwnd cap %d below mux initial "+
			"window %d", udpReadQCap, muxInitWin)
	}
	now := time.Now()
	u := bbrTestSession(now)
	u.ccSampleLocked(50*time.Millisecond, 5000, now)
	u.ccSampleLocked(50*time.Millisecond, 5000,
		now.Add(50*time.Millisecond))
	u.cwnd = 1 << 20
	if !u.ageCCLocked(now.Add(30 * time.Second)) {
		t.Fatal("idle aging did not run")
	}
	if u.cwnd > 64<<10 {
		t.Fatalf("resume cwnd %v dumps stale window", u.cwnd)
	}
}
