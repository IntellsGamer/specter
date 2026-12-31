package main

import (
	"errors"
	"testing"
	"time"
)

// A maximum essential packet with a WIN packet held behind
// its ordering barrier progresses at the pacing floor:
// leaving the essential reserve behind for the
// barrier-held WIN packet would need more than the whole
// exempt burst cap, and the WIN packet cannot serve a
// turn while the barrier holds it, so reserving for it
// deadlocks both packets.
func TestEssentialBarrierWinProgressesAtFloor(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	u.mu.Lock()
	essential := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, essential: true}
	win := &udpPkt{seq: 2, data: make([]byte, 417), urgent: true,
		dropByt: 417, win: true}
	u.allocLocked(essential)
	u.allocLocked(win)
	u.nextSeq = 3
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		essentialAt, winAt := essential.sentAt, win.sentAt
		u.mu.Unlock()
		if !essentialAt.IsZero() && !winAt.IsZero() {
			if winAt.Before(essentialAt) {
				t.Fatalf("WIN sent at %v before essential barrier packet at %v",
					winAt, essentialAt)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("essential packet or barrier-held WIN did not progress")
}

// A droppable retransmit waits behind a queued droppable
// first transmission instead of spending share and
// aggregate refill increments ahead of a packed WIN
// packet and pinning it below both gates.
func TestDroppableRetransmitWaitsForWinFirst(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	u.mu.Lock()
	retx := &udpPkt{seq: 1, data: make([]byte, 100), urgent: true,
		dropByt: 100, sentAt: now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(retx)
	u.retxNow[1] = true
	win := &udpPkt{seq: 2, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true}
	u.allocLocked(win)
	u.maxSentSeq = 1
	u.nextSeq = 3
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		winAt, retried, retxAt := win.sentAt, retx.retries > 0, retx.sentAt
		u.mu.Unlock()
		if retried && !winAt.IsZero() {
			if !winAt.Before(retxAt) {
				t.Fatalf("droppable retransmit sent at %v before WIN first transmission at %v",
					retxAt, winAt)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("WIN first transmission or droppable retransmit did not progress")
}

// A PING send does not serve the turn a waiting WIN
// packet is owed against essential control, and neither
// does a data send: essential control overdraws only
// after the WIN packet itself has sent.
func TestPingAndDataDoNotServeWinTurn(t *testing.T) {
	now := time.Now()
	run := func(t *testing.T, first *udpPkt) {
		t.Helper()
		u := floorRateSession(t, now)
		u.exemptTokens = 2200
		u.mu.Lock()
		win := &udpPkt{seq: 2, data: make([]byte, udpMaxChunk),
			urgent: true, dropByt: udpMaxChunk, win: true}
		essential := &udpPkt{seq: 3, data: make([]byte, udpMaxChunk),
			urgent: true, essential: true}
		u.allocLocked(first)
		u.allocLocked(win)
		u.allocLocked(essential)
		u.nextSeq = 4
		u.mu.Unlock()
		go u.sendLoop()
		defer u.kill(errors.New("test done"))
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			u.mu.Lock()
			winAt, essentialAt := win.sentAt, essential.sentAt
			u.mu.Unlock()
			if !winAt.IsZero() && !essentialAt.IsZero() {
				if essentialAt.Before(winAt) {
					t.Fatalf("essential sent at %v before waiting WIN at %v",
						essentialAt, winAt)
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("WIN or essential packet did not progress")
	}
	t.Run("ping", func(t *testing.T) {
		run(t, &udpPkt{seq: 1, data: make([]byte, 18),
			urgent: true, dropByt: 18})
	})
	t.Run("data", func(t *testing.T) {
		run(t, &udpPkt{seq: 1, data: make([]byte, udpMaxChunk)})
	})
}

// An essential retransmit due for the aggregate gate
// competes with a pending ACK like any other retransmit:
// the ACK defers instead of charging the bucket below
// the retransmit gate. A small PING packet that stays
// affordable after the ACK charge is not contention and
// does not throttle the ACK.
func TestAckCompetingEssentialRetxAndFalseContention(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	rate := u.paceRateLocked()
	reserve := ccEssentialReserve(ccExemptBurst(rate, u.cwnd))
	u.exemptTokens = reserve
	u.mu.Lock()
	retx := &udpPkt{seq: 1, data: make([]byte, 14), urgent: true,
		essential: true, sentAt: now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(retx)
	u.maxSentSeq = 1
	u.nextSeq = 2
	u.mu.Unlock()
	u.sendAck()
	u.mu.Lock()
	if !u.ackPending || u.exemptTokens != reserve || u.ctrlSeq != 0 {
		t.Fatalf("ACK not deferred behind essential retransmit: pending=%v exempt=%v sent=%d",
			u.ackPending, u.exemptTokens, u.ctrlSeq)
	}
	u.mu.Unlock()
	u.kill(errors.New("test done"))

	v := floorRateSession(t, now)
	v.mu.Lock()
	ping := &udpPkt{seq: 1, data: make([]byte, 18), urgent: true,
		dropByt: 18}
	v.allocLocked(ping)
	v.nextSeq = 2
	v.mu.Unlock()
	v.sendAck()
	v.mu.Lock()
	if v.ackPending || v.ctrlSeq != 1 {
		t.Fatalf("ACK throttled by affordable PING packet: pending=%v sent=%d",
			v.ackPending, v.ctrlSeq)
	}
	v.mu.Unlock()
	v.kill(errors.New("test done"))
}

// A seed completing near the aged bound seeds from the
// retained span and clears the bound, bulk backlog
// included: retention applies only below half the bound.
func TestSeedNearAgedBoundSeedsWithBulkHeld(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	u := &udpSession{cwnd: ccMinWindow, ssthresh: ccMinWindow,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, agedBw: 11600, agedBase: 11600,
		agedSince: now, agedEpisode: true, backlogByt: 1 << 20}
	for i := 0; i < 5; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(i)*100*time.Millisecond))
	}
	if u.bwEst <= 0 || u.agedEpisode || u.agedBw != 0 {
		t.Fatalf("near-bound seed did not seed and clear: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
}
