package main

import (
	"errors"
	"testing"
	"time"
)

// A coalesced resume chunk after a Karn pause counts at
// most one proven window in the seed numerator, however
// large the chunk: the seed is the proven window over the
// accumulation span, not the whole chunk at that spacing.
func TestCCKarnResumeChunkSeedNumeratorCapped(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	seed := func(resume int) float64 {
		u := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now}
		for _, at := range []time.Duration{0, 3, 6, 9} {
			u.ccSampleLocked(50*time.Millisecond, 1000,
				now.Add(at*time.Second))
		}
		u.ccSampleLocked(0, 1000, now.Add(12*time.Second))
		u.backlogByt = 1 << 20
		u.ccSampleLocked(50*time.Millisecond, resume,
			now.Add(15*time.Second))
		return u.bwEst
	}
	want := float64(ccMinWindow) / 9
	for _, resume := range []int{12288, 48000} {
		if got := seed(resume); got < want*0.9 || got > want*1.1 {
			t.Fatalf("resume chunk %d seed = %v, want near %v",
				resume, got, want)
		}
	}
}

// App-spaced accumulation completed by a full window with
// less than a full window held behind it retains the aged
// bound instead of seeding the demand rate and clearing
// the bound, on both sides of the app-limited backlog
// threshold. A full window held behind the completing
// chunk is backlogged proof and seeds the measured rate.
func TestCCIdleAppCompletionRetainsAgedBound(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	mk := func(held int) *udpSession {
		u := &udpSession{cwnd: ccMinWindow, ssthresh: ccMinWindow,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now,
			lastRTTAt: now.Add(16100 * time.Millisecond),
			agedBw:    11600, agedBase: 11600,
			agedSince:   now.Add(16100 * time.Millisecond),
			agedEpisode: true}
		u.ccSampleLocked(50*time.Millisecond, pkt, now)
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(13*time.Second))
		u.backlogByt = held
		u.ccSampleLocked(50*time.Millisecond, ccMinWindow,
			now.Add(26040*time.Millisecond))
		return u
	}
	for _, held := range []int{0, ccSeedChunk - 1, ccSeedChunk} {
		u := mk(held)
		if u.bwEst != 0 || u.agedBw != 11600 || !u.agedEpisode {
			t.Fatalf("held %d demand completion seeded or cleared aged bound: bwEst=%v aged=%v episode=%v",
				held, u.bwEst, u.agedBw, u.agedEpisode)
		}
		if rate := u.paceRateLocked(); rate < 11600*0.99 ||
			rate > 11600*1.01 {
			t.Fatalf("held %d pacing = %v, want aged bound 11600",
				held, rate)
		}
	}
	// A following backlogged chunk seeds from the retained
	// interval.
	u := mk(ccSeedChunk)
	u.backlogByt = 1 << 20
	u.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(26140*time.Millisecond))
	if u.bwEst <= 0 || u.agedEpisode {
		t.Fatalf("backlogged completion did not seed: bwEst=%v episode=%v",
			u.bwEst, u.agedEpisode)
	}
	// A full window held behind the completing chunk seeds
	// the measured demand rate at once.
	backlogged := mk(ccMinWindow)
	if want := float64(ccMinWindow) / 13.04; backlogged.bwEst < want*0.9 ||
		backlogged.bwEst > want*1.1 {
		t.Fatalf("backlogged completion seed = %v, want near %v",
			backlogged.bwEst, want)
	}
}

// An RTO retransmit leaves the droppable gate affordable
// while a WIN packet waits, like a fast retransmit: the
// WIN sends from the refilled bucket first and the
// retransmit follows in the same pass.
func TestRTOLeavesWinRoom(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	u.exemptTokens = 2000
	u.mu.Lock()
	retx := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		sentAt:    now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(retx)
	u.backlogByt -= udpMaxChunk
	u.backlogPkts--
	u.inflightByt += udpMaxChunk + udpDataPrefix
	win := &udpPkt{seq: 2, data: make([]byte, 417), urgent: true,
		dropByt: 417}
	u.allocLocked(win)
	u.maxSentSeq = 1
	u.nextSeq = 3
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		winAt, retried := win.sentAt, retx.retries > 0
		retxAt := retx.sentAt
		u.mu.Unlock()
		if retried && !winAt.IsZero() {
			if winAt.After(retxAt) {
				t.Fatalf("RTO retransmit sent at %v before WIN at %v",
					retxAt, winAt)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("WIN or RTO retransmit did not progress")
}

// A continuous essential stream cannot overdraw the
// aggregate bucket and stall WIN credit return or loss
// recovery: essential debt after a packet is bounded by
// the essential reserve, and the waiting lanes progress in
// turn against the essential queue.
func TestEssentialChurnLeavesWinAndRetxProgress(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	u.exemptTokens = 0
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, 417), urgent: true,
		dropByt: 417}
	u.allocLocked(win)
	var essentials []*udpPkt
	for i := 0; i < 20; i++ {
		p := &udpPkt{seq: uint64(2 + i), data: make([]byte, 14),
			urgent: true, essential: true}
		u.allocLocked(p)
		essentials = append(essentials, p)
	}
	retx := &udpPkt{seq: 22, data: make([]byte, udpMaxChunk),
		sentAt:    now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(retx)
	u.backlogByt -= udpMaxChunk
	u.backlogPkts--
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.maxSentSeq = 22
	u.nextSeq = 23
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	reserve := ccEssentialReserve(ccExemptBurst(u.paceRateLocked(), u.cwnd))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		winSent := !win.sentAt.IsZero()
		retried := retx.retries > 0
		essentialSent := false
		for _, p := range essentials {
			if !p.sentAt.IsZero() {
				essentialSent = true
				break
			}
		}
		tokens := u.exemptTokens
		u.mu.Unlock()
		if tokens < -reserve-1 {
			t.Fatalf("essential debt unbounded: exemptTokens=%v reserve=%v",
				tokens, reserve)
		}
		if winSent && retried && essentialSent {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("WIN, retransmit, or essential packet did not progress")
}

// At the pacing floor the droppable floor exceeds the
// whole exempt burst, so an ACK charge capped at the floor
// would always be zero. The charge is the full datagram
// down to empty in both buckets, and a pending ACK is
// deferred while a WIN packet waits for the bucket instead
// of pinning it below the WIN gate.
func TestAckChargeNonzeroAtPacingFloor(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	rate := u.paceRateLocked()
	burst := ccExemptBurst(rate, u.cwnd)
	reserve := ccEssentialReserve(burst)
	if rate != 1224 || burst != 2448 || reserve != 1224 ||
		ccAckExemptFloor(burst, reserve) != 3116 {
		t.Fatalf("floor buckets: rate=%v burst=%v reserve=%v floor=%v, want 1224/2448/1224/3116",
			rate, burst, reserve, ccAckExemptFloor(burst, reserve))
	}
	u.sendAck()
	u.mu.Lock()
	if u.tokens != burst-ackDatagramBytes ||
		u.exemptTokens != burst-ackDatagramBytes {
		t.Fatalf("ACK charge at floor: tokens=%v exempt=%v, want %v",
			u.tokens, u.exemptTokens, burst-ackDatagramBytes)
	}
	u.mu.Unlock()
	for i := 0; i < 30; i++ {
		u.sendAck()
	}
	u.mu.Lock()
	if u.tokens != 0 || u.exemptTokens != 0 {
		t.Fatalf("ACK charge bound: tokens=%v exempt=%v, want empty",
			u.tokens, u.exemptTokens)
	}
	u.mu.Unlock()

	// A waiting WIN packet defers the ACK charge.
	v := floorRateSession(t, now)
	v.exemptTokens = reserve
	v.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, 417), urgent: true,
		dropByt: 417}
	v.allocLocked(win)
	v.nextSeq = 2
	v.mu.Unlock()
	v.sendAck()
	v.mu.Lock()
	if !v.ackPending || v.exemptTokens != reserve ||
		v.tokens != paceBurst(rate) {
		t.Fatalf("ACK not deferred behind WIN: pending=%v tokens=%v exempt=%v",
			v.ackPending, v.tokens, v.exemptTokens)
	}
	delete(v.unacked, win.seq)
	v.mu.Unlock()
	v.sendAck()
	v.mu.Lock()
	if v.ackPending || v.exemptTokens != reserve-ackDatagramBytes {
		t.Fatalf("ACK did not send after WIN cleared: pending=%v exempt=%v",
			v.ackPending, v.exemptTokens)
	}
	v.mu.Unlock()
	v.kill(errors.New("test done"))

	// Deferral caps at the pacing floor and at a faster
	// rate.
	if cap := u.ackDeferCapLocked(true); cap != 2*time.Second {
		t.Fatalf("exempt ACK deferral cap at floor = %v, want 2s", cap)
	}
	if cap := u.ackDeferCapLocked(false); cap != 250*time.Millisecond {
		t.Fatalf("data ACK deferral cap at floor = %v, want 250ms", cap)
	}
	u.bwEst = 81920 // pacing rate 102400 with the probe gain
	if cap := u.ackDeferCapLocked(true); cap < 70*time.Millisecond ||
		cap > 80*time.Millisecond {
		t.Fatalf("exempt ACK deferral cap at 102400 B/s = %v, want near 75ms",
			cap)
	}
	if cap := u.ackDeferCapLocked(false); cap != 5*time.Millisecond {
		t.Fatalf("data ACK deferral cap at 102400 B/s = %v, want 5ms", cap)
	}
	u.kill(errors.New("test done"))
}

// AIMD follows the delay-mode rule for demand-spaced
// accumulation: it retains the aged bound instead of
// doubling it, and lifts once a full window is held behind
// the completing chunk.
func TestAIMDAppTrickleRetainsAgedBound(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	u := &udpSession{cwnd: ccMinWindow, ssthresh: ccMinWindow,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		lastRTTAt: now, agedBw: 11600, agedBase: 11600,
		agedSince: now, agedEpisode: true}
	for i := 0; i < 4; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(i)*time.Second))
	}
	u.backlogByt = ccSeedChunk
	u.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(4*time.Second))
	if u.agedBw != 11600 || !u.agedEpisode {
		t.Fatalf("demand completion lifted AIMD bound: aged=%v episode=%v",
			u.agedBw, u.agedEpisode)
	}
	u.backlogByt = 1 << 20
	u.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(5*time.Second))
	if u.agedBw != 23200 {
		t.Fatalf("backlogged completion did not lift AIMD bound: aged=%v, want 23200",
			u.agedBw)
	}
}
