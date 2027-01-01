package main

import (
	"errors"
	"math"
	"testing"
	"time"
)

// fastFloorSession is a floor-bucket session pacing at ten
// times the floor rate: the bucket sizes and gates are the
// floor values (exempt burst 2448, reserve 1224, droppable
// burst 1280) while refill runs ten times faster, so lane
// alternation cycles complete in test time.
func fastFloorSession(t *testing.T, now time.Time) *udpSession {
	t.Helper()
	u := floorRateSession(t, now)
	// Pacing rate 12240: at the 900ms baseline the
	// probe gain floor is 1.10.
	u.bwEst = 12240 / 1.10
	rate := u.paceRateLocked()
	if math.Abs(rate-12240) > 0.001 ||
		ccExemptBurst(rate, u.cwnd) != 2448 ||
		ccDroppableBurst(rate) != 1280 {
		t.Fatalf("fast floor buckets: rate=%v burst=%v droppable=%v",
			rate, ccExemptBurst(rate, u.cwnd), ccDroppableBurst(rate))
	}
	u.tokens = paceBurst(rate)
	u.exemptTokens = ccExemptBurst(rate, u.cwnd)
	u.droppableTokens = ccDroppableBurst(rate)
	u.lastPace, u.exemptLast, u.droppableLast = now, now, now
	return u
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s did not progress", what)
}

// Essential first transmissions send in allocation order:
// small essential packets behind a maximum essential
// barrier packet cannot skim the refill increments the
// barrier packet needs, so the barrier packet and the WIN
// packet behind it both progress under essential churn.
func TestEssentialAllocationOrderProtectsBarrierWin(t *testing.T) {
	now := time.Now()
	u := fastFloorSession(t, now)
	u.exemptTokens = 0
	u.mu.Lock()
	barrier := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, essential: true}
	u.allocLocked(barrier)
	win := &udpPkt{seq: 2, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true}
	u.allocLocked(win)
	var small []*udpPkt
	for i := 0; i < 20; i++ {
		p := &udpPkt{seq: uint64(3 + i), data: make([]byte, 14),
			urgent: true, essential: true}
		u.allocLocked(p)
		small = append(small, p)
	}
	u.nextSeq = 23
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	waitFor(t, "barrier essential or WIN", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return !win.sentAt.IsZero()
	})
	u.mu.Lock()
	defer u.mu.Unlock()
	if barrier.sentAt.IsZero() || barrier.sentAt.After(win.sentAt) {
		t.Fatalf("barrier essential sent at %v, WIN at %v",
			barrier.sentAt, win.sentAt)
	}
	for _, p := range small {
		if !p.sentAt.IsZero() && p.sentAt.Before(win.sentAt) {
			t.Fatal("small essential packet skimmed ahead of barrier WIN")
		}
	}
}

// Essential control gets one turn against a queued maximum
// WIN packet, however small the essential packets are:
// after that turn the refill accumulates to the WIN gates
// instead of being skimmed above the reserve on every
// increment while the share bucket refills.
func TestEssentialTurnAlternatesWithMaxWin(t *testing.T) {
	now := time.Now()
	u := fastFloorSession(t, now)
	u.exemptTokens = 1224 // the essential reserve
	u.droppableTokens = 0
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true}
	u.allocLocked(win)
	var essentials []*udpPkt
	for i := 0; i < 20; i++ {
		p := &udpPkt{seq: uint64(2 + i), data: make([]byte, 14),
			urgent: true, essential: true}
		u.allocLocked(p)
		essentials = append(essentials, p)
	}
	u.nextSeq = 22
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	waitFor(t, "WIN", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return !win.sentAt.IsZero()
	})
	u.mu.Lock()
	before := 0
	for _, p := range essentials {
		if !p.sentAt.IsZero() && !p.sentAt.After(win.sentAt) {
			before++
		}
	}
	u.mu.Unlock()
	if before > 1 {
		t.Fatalf("%d essential packets sent before WIN, want at most one turn", before)
	}
	waitFor(t, "essential packet after WIN", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		for _, p := range essentials {
			if !p.sentAt.IsZero() {
				return true
			}
		}
		return false
	})
}

// A retransmission reserves the droppable floor for a
// queued WIN first transmission even before the share
// bucket affords it, so the aggregate bucket is still
// full when the share refill arrives.
func TestRetxLeavesWinRoomBeforeShareAffordable(t *testing.T) {
	now := time.Now()
	u := fastFloorSession(t, now)
	u.droppableTokens = 0
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true}
	u.allocLocked(win)
	retx := &udpPkt{seq: 2, data: make([]byte, udpMaxChunk),
		sentAt: now.Add(-2 * time.Second), firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(retx)
	u.backlogByt -= udpMaxChunk
	u.backlogPkts--
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.maxSentSeq = 2
	u.nextSeq = 3
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	waitFor(t, "WIN or retransmit", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return !win.sentAt.IsZero() && retx.retries > 0
	})
	u.mu.Lock()
	defer u.mu.Unlock()
	if win.sentAt.After(retx.sentAt) {
		t.Fatalf("retransmit sent at %v before WIN at %v",
			retx.sentAt, win.sentAt)
	}
}

// Droppable first transmissions alternate with a waiting
// retransmission: once a PING first transmission serves
// the reserve, further PING churn waits for the maximum
// WIN retransmission turn instead of skimming the share
// bucket on every cycle.
func TestPingFirstChurnAlternatesWithWinRetransmit(t *testing.T) {
	now := time.Now()
	u := fastFloorSession(t, now)
	u.exemptTokens = 1224
	u.droppableTokens = 0
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true,
		sentAt: now.Add(-2 * time.Second), firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(win)
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.retxNow[1] = true
	u.maxSentSeq = 1
	u.nextSeq = 2
	u.mu.Unlock()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tick := time.NewTicker(30 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				u.mu.Lock()
				seq := u.nextSeq
				u.nextSeq++
				u.allocLocked(&udpPkt{seq: seq, data: make([]byte, 18),
					urgent: true, dropByt: 18})
				u.mu.Unlock()
			}
		}
	}()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	waitFor(t, "WIN retransmission", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return win.retries > 0
	})
	u.mu.Lock()
	defer u.mu.Unlock()
	pings := 0
	for _, p := range u.unacked {
		if p.urgent && !p.essential && !p.win && !p.sentAt.IsZero() {
			pings++
		}
	}
	if pings == 0 {
		t.Fatal("no PING first transmission progressed")
	}
}

// Mixed essential packets charge the droppable share, so
// essential churn carrying droppable payload gets the same
// one-turn alternation against a waiting WIN
// retransmission instead of draining the share bucket on
// every refill.
func TestMixedEssentialChurnAlternatesWithWinRetransmit(t *testing.T) {
	now := time.Now()
	u := fastFloorSession(t, now)
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true,
		sentAt: now.Add(-2 * time.Second), firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(win)
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.retxNow[1] = true
	ping := &udpPkt{seq: 2, data: make([]byte, 18),
		urgent: true, dropByt: 18}
	u.allocLocked(ping)
	var mixed []*udpPkt
	for i := 0; i < 20; i++ {
		p := &udpPkt{seq: uint64(3 + i), data: make([]byte, udpMaxChunk),
			urgent: true, essential: true, dropByt: 1000}
		u.allocLocked(p)
		mixed = append(mixed, p)
	}
	u.maxSentSeq = 1
	u.nextSeq = 23
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	waitFor(t, "WIN retransmission", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return win.retries > 0
	})
	u.mu.Lock()
	before := 0
	for _, p := range mixed {
		if !p.sentAt.IsZero() && !p.sentAt.After(win.sentAt) {
			before++
		}
	}
	u.mu.Unlock()
	if before > 1 {
		t.Fatalf("%d mixed essential packets sent before WIN retransmission, want at most one turn", before)
	}
	// The WIN retransmission sends ahead of the queued
	// PING; the PING then progresses within one refill
	// instead of starving behind the droppable lane.
	waitFor(t, "PING first transmission", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return !ping.sentAt.IsZero()
	})
}

// Bucket debt left by a collapsed rate estimate is clamped
// to the current floors and the ACK deferral is bounded
// from when the ACK first became due, so a stale ready
// time computed for a deep deficit expires instead of
// silencing ACKs for the old bucket's refill time.
func TestAckDeferralBoundedAfterRateCollapse(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	rate := u.paceRateLocked()
	burst := ccExemptBurst(rate, u.cwnd)
	reserve := ccEssentialReserve(burst)
	u.tokens, u.exemptTokens, u.droppableTokens = -65536, -32768, -32768
	if cap := u.ackDeferCapLocked(burst, udpMaxTotal, true, true); cap > 2400*time.Millisecond {
		t.Fatalf("ACK deferral cap with deep debt = %v, want at most about 2.35s", cap)
	}
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true}
	u.allocLocked(win)
	u.nextSeq = 2
	u.ackFirstDue = now
	u.mu.Unlock()
	u.sendAck()
	u.mu.Lock()
	if !u.ackPending || u.ctrlSeq != 0 {
		t.Fatalf("ACK not deferred behind WIN: pending=%v sent=%d",
			u.ackPending, u.ctrlSeq)
	}
	if u.tokens != ccDebtFloor(rate) || u.exemptTokens != -reserve ||
		u.droppableTokens != -ccDroppableBurst(rate) {
		t.Fatalf("deep debt not clamped: tokens=%v exempt=%v droppable=%v",
			u.tokens, u.exemptTokens, u.droppableTokens)
	}
	if u.ackDeferUntil.After(now.Add(2400 * time.Millisecond)) {
		t.Fatalf("ACK deferral until %v, want within about 2.35s of first due",
			u.ackDeferUntil)
	}
	// A stale ready time past the bound expires: the ACK
	// sends even while the WIN packet still waits.
	u.ackFirstDue = now.Add(-10 * time.Second)
	u.ackCapUntil = now.Add(-9 * time.Second)
	u.ackDeferUntil = now.Add(4 * time.Second)
	u.mu.Unlock()
	u.sendAck()
	u.mu.Lock()
	pending, sent, until := u.ackPending, u.ctrlSeq, u.ackDeferUntil
	u.mu.Unlock()
	if pending || sent != 1 || !until.IsZero() {
		t.Fatalf("stale ACK deferral did not expire: pending=%v sent=%d until=%v",
			pending, sent, until)
	}
	u.kill(errors.New("test done"))
}

// Data held by a closed receive window is not bucket
// contention: the ACK sends at once instead of deferring
// for a data packet the window cannot admit.
func TestAckFalseContentionClosedWindow(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	u.rwndRemote = 0
	u.lastPersist = now
	u.tokens = 0
	u.mu.Lock()
	data := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk)}
	u.allocLocked(data)
	u.nextSeq = 2
	u.mu.Unlock()
	u.sendAck()
	u.mu.Lock()
	pending, sent := u.ackPending, u.ctrlSeq
	u.mu.Unlock()
	if pending || sent != 1 {
		t.Fatalf("ACK deferred for window-held data: pending=%v sent=%d",
			pending, sent)
	}
	u.kill(errors.New("test done"))
}

// A failed write rolls back the lane turns its packet
// tentatively served or consumed, the fast-retransmit
// flag, and the packet's sent state, so alternation state
// never credits a packet that did not reach the wire.
func TestFailedWriteRollsBackServedTurns(t *testing.T) {
	now := time.Now()
	u := fastFloorSession(t, now)
	u.mu.Lock()
	win := &udpPkt{seq: 1, data: make([]byte, 417),
		urgent: true, dropByt: 417, win: true}
	u.allocLocked(win)
	essential := &udpPkt{seq: 2, data: make([]byte, udpMaxChunk),
		urgent: true, essential: true}
	u.allocLocked(essential)
	retx := &udpPkt{seq: 3, data: make([]byte, udpMaxChunk),
		sentAt: now.Add(-2 * time.Second), firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(retx)
	u.backlogByt -= udpMaxChunk
	u.backlogPkts--
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.retxNow[3] = true
	u.maxSentSeq = 3
	u.nextSeq = 4
	u.mu.Unlock()
	_ = u.conn.Close()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	time.Sleep(300 * time.Millisecond)
	// Poll: a pass in flight holds tentative state until
	// its writes fail and roll back.
	waitFor(t, "served-turn rollback", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return !u.droppableReserveServed && !u.essentialDroppableDone &&
			u.essentialTurnFor == 0 && win.sentAt.IsZero() &&
			essential.sentAt.IsZero()
	})

	// A selected fast retransmit whose write fails keeps
	// its fast-retransmit flag for the next pass.
	v := fastFloorSession(t, now)
	v.mu.Lock()
	fast := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		sentAt: now.Add(-2 * time.Second), firstSent: now.Add(-2 * time.Second)}
	v.allocLocked(fast)
	v.backlogByt -= udpMaxChunk
	v.backlogPkts--
	v.inflightByt += udpMaxChunk + udpDataPrefix
	v.retxNow[1] = true
	v.maxSentSeq = 1
	v.nextSeq = 2
	v.mu.Unlock()
	_ = v.conn.Close()
	go v.sendLoop()
	defer v.kill(errors.New("test done"))
	time.Sleep(300 * time.Millisecond)
	waitFor(t, "fast-retransmit flag rollback", func() bool {
		v.mu.Lock()
		defer v.mu.Unlock()
		return v.retxNow[1] && fast.retries == 0
	})
}
