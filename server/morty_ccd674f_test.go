package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The essential flush must not spend the ACK/STATUS served
// turns while a maximum retransmission waits for them:
// clearing both flags left the retransmission needing the
// reserve plus its wire length, more than the bucket cap.
func TestFlushCannotStealControlTurnsFromMaxRetx(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	s.ackWaiting, s.ackServedTurn = true, true
	s.statusWaiting, s.statusServedTurn = true, true
	pkt := &udpPkt{seq: 50, wire: make([]byte, udpMaxDatagram)}
	s.unacked[pkt.seq] = pkt
	s.markRetxWaiting(pkt, 0)
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.flushEssentialRetry()
	if !s.ackServedTurn || !s.statusServedTurn {
		t.Fatalf("flush stole turns: ack=%v status=%v",
			s.ackServedTurn, s.statusServedTurn)
	}
	if _, ok := s.retransmitGate(pkt); !ok {
		t.Fatalf("max retransmission gated after flush: tokens=%v",
			s.urgentTokens)
	}
}

// Share alternation, first-transmission side: after one
// droppable first send against a waiting maximum droppable
// retransmission, further WIN packets leave its share
// gate affordable instead of skimming each refill.
func TestShareFirstLeavesMaxDroppableRetxGate(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	payload := chunkOf([][]byte{muxEncode(3, muxWIN, 0,
		[]byte{0, 0, 0x10, 0})}, nil).data
	pkt := &udpPkt{seq: 60, urgent: true, data: payload,
		wire: make([]byte, udpMaxDatagram)}
	s.unacked[pkt.seq] = pkt
	s.markRetxWaiting(pkt, udpMaxDatagram)
	s.droppableTokens = float64(udpMaxDatagram)
	if !s.shareFirstAllowed(128) {
		t.Fatal("first droppable send denied its turn")
	}
	s.shareFirstServed = true
	if s.shareFirstAllowed(128) {
		t.Fatal("second WIN skimmed below max retx share gate")
	}
	s.droppableTokens = float64(udpMaxDatagram) + 128
	if !s.shareFirstAllowed(128) {
		t.Fatal("WIN denied above max retx share gate")
	}
}

// Share alternation, retransmission side: after one
// droppable retransmission against waiting WIN credit,
// further small retransmissions leave a smallest WIN
// packet's share charge affordable.
func TestShareRetxLeavesWinShareGate(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.shedWin = map[uint32]shedWinEntry{3: {credit: 4096, queue: q}}
	payload := chunkOf([][]byte{muxEncode(3, muxPING, 0, nil)},
		nil).data
	pkt := &udpPkt{seq: 61, urgent: true, data: payload,
		wire: make([]byte, 128)}
	s.unacked[pkt.seq] = pkt
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = 128
	s.shareRetxServed = true
	if _, ok := s.retransmitGate(pkt); ok {
		t.Fatal("small retx skimmed the WIN share gate")
	}
	s.droppableTokens = 256
	if _, ok := s.retransmitGate(pkt); !ok {
		t.Fatal("small retx denied above WIN share gate")
	}
}

// A droppable retransmission's share spend consumes the
// WIN turn even while aggregate tokens pin above the WIN
// gate, releasing held WIN credit from the retransmission
// hold instead of shedding it forever.
func TestDroppableRetxShareSpendConsumesWinTurn(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	s.shedWin = map[uint32]shedWinEntry{3: {credit: 4096, queue: q}}
	s.markWinServed(paddedWireLen(24))
	if !s.winTurnValid() {
		t.Fatal("WIN turn not valid after serve")
	}
	payload := chunkOf([][]byte{muxEncode(3, muxPING, 0, nil)},
		nil).data
	pkt := &udpPkt{seq: 62, urgent: true, data: payload,
		wire: make([]byte, 128)}
	s.unacked[pkt.seq] = pkt
	s.urgentTokens = s.urgentTokenCap()
	s.droppableTokens = 128
	s.chargeRetransmit(pkt, 128)
	if s.essentialFairServedWin || s.winTurnValid() {
		t.Fatal("share spend left WIN turn valid; WIN sheds forever")
	}
}

// Served turns clear once no competing lane waits, and a
// deferred STATUS arms a tick retry instead of latching;
// a dropped RST latches nothing.
func TestStaleTurnsAndStatusRetryLatch(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.ackServedTurn, s.statusServedTurn = true, true
	s.syncControlTurns()
	if s.ackServedTurn || s.statusServedTurn {
		t.Fatal("stale served turns survived lane drain")
	}
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.sendStatus(statusOK)
	if !s.statusWaiting || s.statusDeadline.IsZero() {
		t.Fatal("deferred STATUS has no retry deadline")
	}
	s.statusWaiting = false
	s.statusDeadline = time.Time{}
	s.sendRST(statusOK)
	if s.statusWaiting {
		t.Fatal("dropped RST latched statusWaiting")
	}
}

// Intermediate symlink components are owner-checked, not
// just the final link: a chain through a second link
// resolves, and a loop is refused.
func TestResolveCheckedSymlinksChainAndLoop(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	mid := filepath.Join(dir, "mid")
	if err := os.Symlink(target, mid); err != nil {
		t.Skipf("symlink: %v", err)
	}
	head := filepath.Join(dir, "head")
	if err := os.Symlink(mid, head); err != nil {
		t.Fatal(err)
	}
	got, err := resolveCheckedSymlinks(head)
	if err != nil || got != target {
		t.Fatalf("chain: got=%q err=%v", got, err)
	}
	loop := filepath.Join(dir, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCheckedSymlinks(loop); err == nil {
		t.Fatal("symlink loop accepted")
	}
}
