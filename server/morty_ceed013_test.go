package main

import (
	"testing"
	"time"
)

// With ACK and STATUS both waiting, the essential flush
// leaves the full cross-floored need affordable instead
// of spending the increment above the gate each tick:
// ACK needs the cap, STATUS needs 4160, and both send in
// turn before the flush progresses.
func TestFlushLeavesAckStatusCrossNeed(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	s.ackWaiting, s.statusWaiting = true, true
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.flushEssentialRetry()
	if s.urgentTokens != s.urgentTokenCap() {
		t.Fatalf("flush stole cross need: tokens=%v", s.urgentTokens)
	}
	s.sendACK()
	if s.urgentTokens > 4096 {
		t.Fatalf("ACK did not charge at its cross need: tokens=%v",
			s.urgentTokens)
	}
	// The sandbox write may fail; a served turn is what
	// a successful send records.
	s.ackWaiting, s.ackServedTurn = false, true
	s.urgentLast = time.Now()
	s.flushEssentialRetry()
	if s.urgentTokens > 4097 {
		t.Fatalf("flush spent STATUS increment: tokens=%v",
			s.urgentTokens)
	}
	s.urgentTokens = 4160
	s.urgentLast = time.Now()
	s.sendStatus(statusOK)
	if s.urgentTokens > 4097 {
		t.Fatalf("STATUS did not charge at its cross need: tokens=%v",
			s.urgentTokens)
	}
}

// A smallest WIN first transmission or retransmission
// leaves a waiting ACK its full need: at 4160 tokens it
// sheds/gates instead of spending to the charge floor
// below the ACK need, and at the cap it sends leaving
// exactly the need behind.
func TestWinAndSmallRetxLeaveAckNeed(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	s.ackWaiting = true
	s.urgentTokens = 4160
	s.urgentLast = time.Now()
	s.droppableTokens = 128
	win := chunkOf([][]byte{muxEncode(3, muxWIN, 0,
		[]byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{queue: q}})
	s.queueMuxCtrlChunk(win)
	if s.urgentTokens < 4160 || s.urgentTokens > 4161 ||
		len(s.shedWin) == 0 {
		t.Fatalf("WIN stole ACK increment: tokens=%v shed=%d",
			s.urgentTokens, len(s.shedWin))
	}
	payload := chunkOf([][]byte{muxEncode(3, muxPING, 0, nil)},
		nil).data
	pkt := &udpPkt{seq: 70, urgent: true, data: payload,
		wire: make([]byte, 128)}
	s.unacked[pkt.seq] = pkt
	if _, ok := s.retransmitGate(pkt); ok {
		t.Fatal("small retransmission stole ACK increment")
	}
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	if _, ok := s.retransmitGate(pkt); !ok {
		t.Fatal("small retransmission denied at cap")
	}
}

// Share-gate deadlock: a maximum droppable
// retransmission needs more than the bucket cap while
// WIN credit waits unserved, and its share gate plus a
// smallest WIN packet exceeds the share burst. The WIN
// packet gets one share turn to serve the WIN turn,
// after which the retransmission is reachable.
func TestShareGateWinTurnBreaksRetxDeadlock(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	s.shedWin = map[uint32]shedWinEntry{3: {credit: 4096, queue: q}}
	payload := chunkOf([][]byte{muxEncode(3, muxPING, 0, nil)},
		nil).data
	pkt := &udpPkt{seq: 71, urgent: true, data: payload,
		wire: make([]byte, udpMaxDatagram)}
	s.unacked[pkt.seq] = pkt
	s.markRetxWaiting(pkt, udpMaxDatagram)
	s.shareFirstServed = true
	s.droppableTokens = float64(udpMaxDatagram)
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	if s.shareFirstAllowed(128) {
		t.Fatal("non-WIN first send bypassed share gate")
	}
	if !s.shareFirstAllowedWin(128, true) {
		t.Fatal("WIN first send deadlocked behind share gate")
	}
	if _, ok := s.retransmitGate(pkt); ok {
		t.Fatal("max retransmission reachable before WIN turn")
	}
	s.markWinServed(paddedWireLen(24))
	if _, ok := s.retransmitGate(pkt); !ok {
		t.Fatalf("max retransmission gated after WIN turn: tokens=%v",
			s.urgentTokens)
	}
}

// Held shed WIN credit distinct from a WIN
// retransmission gets a first-transmission turn after
// the retransmission serves, instead of shedding behind
// the refreshed hold and served turn forever.
func TestShedWinDistinctCreditGetsFirstTurn(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.shedWin = map[uint32]shedWinEntry{3: {credit: 4096, queue: q}}
	s.droppableRetxWaiting = true
	s.shareRetxServed = true
	s.shareFirstServed = false
	s.markWinServed(paddedWireLen(24))
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 128
	before := s.urgentPkts
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{queue: q}}))
	if s.urgentPkts <= before || !s.shareFirstServed {
		t.Fatalf("shed WIN credit got no first turn: pkts=%d first=%v",
			s.urgentPkts, s.shareFirstServed)
	}
}

// A due retransmission that has not been gated yet is
// invisible to the served-turn snapshot; the flush must
// still reserve its gate instead of spending down to a
// balance the maximum retransmission cannot use.
func TestFlushReservesDueUngatedRetx(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	pkt := &udpPkt{seq: 90, data: make([]byte, 1200),
		wire: make([]byte, 1280)}
	s.unacked[pkt.seq] = pkt
	s.essentialFairServedRetx = true
	s.servedRetxCount = 0
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.flushEssentialRetry()
	if s.urgentTokens < 3840 {
		t.Fatalf("flush left due retransmission below gate: %v",
			s.urgentTokens)
	}
	if _, ok := s.retransmitGate(pkt); !ok {
		t.Fatal("due retransmission still gated after flush")
	}
}
