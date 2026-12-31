package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Real-path share-waiver sequence: a maximum droppable
// retransmission gated behind waiting WIN credit, a
// smallest WIN packet sending on the share exemption at
// 1152 share tokens, the essential flush then spending
// the served WIN turn down to 3968, and a further WIN
// packet shedding instead of skimming the share refill.
// The retransmission must still become reachable once
// its share charge refills: the flush consuming the
// turn must not strand it above the bucket cap.
func TestShareWaiverSurvivesFlushConsumingWinTurn(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 5)
	s.shedWin = map[uint32]shedWinEntry{3: {credit: 4096, queue: q}}
	payload := chunkOf([][]byte{muxEncode(3, muxPING, 0, nil)},
		nil).data
	pkt := &udpPkt{seq: 71, urgent: true, data: payload,
		wire: make([]byte, udpMaxDatagram)}
	s.unacked[pkt.seq] = pkt
	s.markRetxWaiting(pkt, udpMaxDatagram)
	s.shareFirstServed = true
	s.droppableTokens = 1152
	s.droppableLast = time.Now()
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	if _, ok := s.retransmitGate(pkt); ok {
		t.Fatal("max retransmission reachable before WIN serves")
	}
	win := func() {
		s.queueMuxCtrlChunk(chunkOf(
			[][]byte{muxEncode(3, muxWIN, 0,
				[]byte{0, 0, 0x10, 0})},
			[]essentialIdentity{{queue: q}}))
	}
	before := s.urgentPkts
	win()
	if s.urgentPkts <= before || !s.droppableRetxWinServed {
		t.Fatalf("WIN packet did not serve against hold: pkts=%d served=%v",
			s.urgentPkts, s.droppableRetxWinServed)
	}
	if s.droppableTokens > 1025 || s.urgentTokens > 4097 {
		t.Fatalf("WIN send charges: share=%v tokens=%v",
			s.droppableTokens, s.urgentTokens)
	}
	// The essential flush spends its share and consumes
	// the served WIN turn at the WIN gate.
	s.urgentLast = time.Now()
	s.flushEssentialRetry()
	if s.essentialFairServedWin {
		t.Fatalf("flush did not consume the served WIN turn: tokens=%v retry=%d pkts=%d",
			s.urgentTokens, len(s.essentialRetry), s.urgentPkts)
	}
	if s.urgentTokens > 3969 {
		t.Fatalf("flush left tokens=%v, want at most 3968",
			s.urgentTokens)
	}
	// A further WIN packet sheds behind the hold and
	// skims no share refill.
	before = s.urgentPkts
	share := s.droppableTokens
	s.droppableLast = time.Now()
	s.urgentLast = time.Now()
	win()
	if s.urgentPkts != before || s.droppableTokens > share+1 {
		t.Fatalf("second WIN skimmed share: pkts=%d share=%v",
			s.urgentPkts, s.droppableTokens)
	}
	// Share refill reaches the retransmission charge;
	// with WIN already served against the hold it is
	// reachable at the tokens the flush left behind.
	s.droppableTokens = udpMaxDatagram
	s.droppableLast = time.Now()
	s.urgentLast = time.Now()
	if _, ok := s.retransmitGate(pkt); !ok {
		t.Fatalf("max retransmission stranded after flush: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
}

// Without essential frames waiting, ACK and STATUS
// cross-floor each other at 2816 and 2752 bytes, and a
// smallest WIN packet sheds rather than spending the
// increment a waiting ACK is accumulating toward.
func TestPlainAckStatusCrossNeedAndWinShed(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.ackWaiting, s.statusWaiting = true, true
	if got := s.ackNeed(); got != 2816 {
		t.Fatalf("plain ACK cross need=%v, want 2816", got)
	}
	if got := s.statusNeed(); got != 2752 {
		t.Fatalf("plain STATUS cross need=%v, want 2752", got)
	}
	s.urgentTokens = 2816
	s.urgentLast = time.Now()
	s.droppableTokens = 128
	s.droppableLast = time.Now()
	before := s.urgentPkts
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{queue: q}}))
	if s.urgentPkts != before || len(s.shedWin) == 0 {
		t.Fatalf("WIN spent ACK cross increment: pkts=%d shed=%d",
			s.urgentPkts, len(s.shedWin))
	}
}

// An execute-only ancestor directory refuses the open
// the writable check relies on, but execute without
// write cannot replace entries: 0711 and 0300 are safe,
// while write-and-execute 0733 grants replacement and
// is refused. A directory that cannot even be stat'ed
// fails closed.
func TestDirWritableExecuteOnlyFailsClosed(t *testing.T) {
	if !dirWritableByOthers(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("unstatable directory reported safe")
	}
	dir := filepath.Join(t.TempDir(), "ancestor")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	for _, tc := range []struct {
		mode os.FileMode
		want bool
	}{
		{0o755, false},
		{0o711, false},
		{0o300, false},
		{0o733, true},
		{0o777, true},
		{os.ModeSticky | 0o777, false},
	} {
		if err := os.Chmod(dir, tc.mode); err != nil {
			t.Fatal(err)
		}
		if got := dirWritableByOthers(dir); got != tc.want {
			t.Fatalf("mode %o writable=%v, want %v",
				tc.mode, got, tc.want)
		}
	}
}

// The migration ACK charges the existing exempt balance
// exactly once instead of seeding it to the ACK need, so
// repeated migrations cannot mint the deficit each time
// and one confirming ACK is not billed twice when the
// balance covers the gate.
func TestMigrationAckChargesExistingBalance(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.sendMigrationACK()
	if s.urgentTokens < 4095 || s.urgentTokens > 4097 {
		t.Fatalf("migration ACK tokens=%v, want one 128-byte charge below 4224",
			s.urgentTokens)
	}
	// Below the gate the charge still lands once,
	// against the existing balance.
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.sendMigrationACK()
	if s.urgentTokens < -129 || s.urgentTokens > -127 {
		t.Fatalf("migration ACK below gate tokens=%v, want one charge into debt",
			s.urgentTokens)
	}
}
