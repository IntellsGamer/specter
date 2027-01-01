package main

import (
	"errors"
	"testing"
	"time"
)

// App-limited accumulation seeds nothing; a backlogged
// resume chunk after a Karn pause samples over its own
// interval since the previous batch, however large the
// chunk, bounded by the ceiling.
func TestCCKarnResumeChunkSeedNumeratorCapped(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	seed := func(resume int) float64 {
		u := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now,
			lastRTTAt: now}
		for _, at := range []time.Duration{0, 3, 6, 9} {
			u.ccSampleLocked(50*time.Millisecond, 1000,
				now.Add(at*time.Second))
		}
		if u.bwEst != 0 {
			t.Fatalf("app-limited accumulation seeded: %v",
				u.bwEst)
		}
		u.ccSampleLocked(0, 1000, now.Add(12*time.Second))
		u.backlogByt = 1 << 20
		u.ccSampleLocked(50*time.Millisecond, resume,
			now.Add(15*time.Second))
		return u.bwEst
	}
	for _, resume := range []int{12288, 48000} {
		want := float64(resume) / 3
		if got := seed(resume); got < want*0.9 || got > want*1.1 {
			t.Fatalf("resume chunk %d seed = %v, want near %v",
				resume, got, want)
		}
	}
}

// App-spaced chunks with nothing held behind them are
// app-limited and seed nothing, however large the
// completing chunk; the same completion from a backlogged
// sender samples at its spacing rate. The app-limited
// boundary follows inflight plus backlog against half the
// window, with no cliff at a held-bytes threshold.
func TestCCIdleAppCompletionRetainsAgedBound(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	mk := func(held int) *udpSession {
		u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now,
			lastRTTAt: now}
		u.ccSampleLocked(50*time.Millisecond, pkt, now)
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(13*time.Second))
		u.backlogByt = held
		u.ccSampleLocked(50*time.Millisecond, ccMinWindow,
			now.Add(26040*time.Millisecond))
		return u
	}
	// Held bytes below half the window: app-limited, no
	// seed, pacing from the window fallback.
	for _, held := range []int{0, ccSeedChunk - 1, ccSeedChunk,
		ccMinWindow - 1, ccMinWindow} {
		u := mk(held)
		if u.bwEst != 0 {
			t.Fatalf("held %d demand completion seeded: bwEst=%v",
				held, u.bwEst)
		}
	}
	// Bulk backlog: the completing chunk samples over its
	// 13.04s spacing.
	u := mk(1 << 20)
	want := float64(ccMinWindow) / 13.04
	if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
		t.Fatalf("bulk completion seed = %v, want near %v",
			u.bwEst, want)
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
		dropByt: 417, win: true}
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
		dropByt: 417, win: true}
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
// would always be zero, and a charge capped at empty
// forgives an ACK stream past the first bucketful. The
// charge is the full datagram into debt in the exempt
// bucket, bounded by its debt floor, with further ACKs
// deferred at the true refill rate; the data pacing
// tokens are never charged. A pending ACK is deferred
// while a WIN packet waits for the bucket instead of
// pinning it below the WIN gate.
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
	// The charge is the actual sealed length: bucket
	// padding with jitter seals the 67-byte ACK to 128
	// or 192 bytes, charged to the exempt bucket only.
	if u.tokens != paceBurst(rate) ||
		(u.exemptTokens != burst-128 &&
			u.exemptTokens != burst-192) {
		t.Fatalf("ACK charge at floor: tokens=%v exempt=%v, want tokens untouched, exempt burst-128 or burst-192",
			u.tokens, u.exemptTokens)
	}
	u.mu.Unlock()
	for i := 0; i < 100; i++ {
		u.sendAck()
	}
	u.mu.Lock()
	// One bounded burst: the exempt bucket drains through
	// empty into debt at its floor, then ACKs defer
	// instead of escaping the aggregate budget uncharged.
	// Data tokens stay full throughout.
	if u.tokens != paceBurst(rate) ||
		u.exemptTokens < -reserve || u.exemptTokens >= 0 ||
		!u.ackPending || u.ctrlSeq > 29 {
		t.Fatalf("ACK aggregate escape: tokens=%v exempt=%v pending=%v sent=%d",
			u.tokens, u.exemptTokens, u.ackPending, u.ctrlSeq)
	}
	u.mu.Unlock()

	// A waiting WIN packet defers the ACK charge.
	v := floorRateSession(t, now)
	v.exemptTokens = reserve
	v.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, 417), urgent: true,
		dropByt: 417, win: true}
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
	if v.ackPending ||
		(v.exemptTokens != reserve-128 &&
			v.exemptTokens != reserve-192) {
		t.Fatalf("ACK did not send after WIN cleared: pending=%v exempt=%v",
			v.ackPending, v.exemptTokens)
	}
	v.mu.Unlock()
	v.kill(errors.New("test done"))

	// Deferral caps follow the true refill rate: half
	// the exempt refill per ACK at the pacing floor,
	// longer only while a waiting gate's actual deficit
	// refills, and the 5ms floor at a faster rate.
	w := floorRateSession(t, now)
	if cap := w.ackDeferCapLocked(0, 0, false, false); cap < 450*time.Millisecond ||
		cap > 490*time.Millisecond {
		t.Fatalf("ACK deferral cap at floor = %v, want near 471ms", cap)
	}
	w.exemptTokens = reserve
	if cap := w.ackDeferCapLocked(burst, 0, true, false); cap < 1400*time.Millisecond ||
		cap > 1600*time.Millisecond {
		t.Fatalf("ACK deferral cap for full-bucket deficit = %v, want near 1.5s", cap)
	}
	w.bwEst = 81920 // pacing rate 102400 with the probe gain
	w.tokens, w.exemptTokens = 1<<20, 1<<20
	if cap := w.ackDeferCapLocked(0, 0, false, false); cap != 5625*time.Microsecond {
		t.Fatalf("ACK deferral cap at 102400 B/s = %v, want 5.625ms", cap)
	}
	w.kill(errors.New("test done"))
	u.kill(errors.New("test done"))
}

// Demand-spaced accumulation retains the AIMD aged bound
// instead of doubling it, however much is held behind the
// completing chunk, and lifts once accumulation arrives
// near the bound.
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
	for i, held := range []int{ccSeedChunk, ccMinWindow - 1,
		ccMinWindow, 1 << 20} {
		u.backlogByt = held
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(4+i)*time.Second))
		if u.agedBw != 11600 || !u.agedEpisode {
			t.Fatalf("held %d demand completion lifted AIMD bound: aged=%v episode=%v",
				held, u.agedBw, u.agedEpisode)
		}
	}
	if !u.lastRTTAt.Equal(u.agedSince) {
		t.Fatalf("idle clock refreshed by demand completion: lastRTTAt=%v agedSince=%v",
			u.lastRTTAt, u.agedSince)
	}
	// Accumulation near the bound lifts it.
	v := &udpSession{cwnd: ccMinWindow, ssthresh: ccMinWindow,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		lastRTTAt: now, agedBw: 11600, agedBase: 11600,
		agedSince: now, agedEpisode: true, backlogByt: 1 << 20}
	for i := 0; i < 5; i++ {
		v.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(i)*100*time.Millisecond))
	}
	if v.agedBw != 23200 {
		t.Fatalf("near-bound accumulation did not lift AIMD bound: aged=%v, want 23200",
			v.agedBw)
	}
}
