package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A droppable retransmission gated once does not become
// exempt from the WIN reserve: while essential frames wait
// and WIN credit waits, repeated small droppable
// retransmissions leave the maximum WIN gate (3968 bytes
// at the slow floor) affordable instead of draining the
// bucket to the plain 2560-byte floor on every tick. The
// WIN first transmission then sends and serves the turn
// that releases one retransmission below the gate.
func TestGatedDroppableRetxNotWinExempt(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	// WIN credit waiting, held for re-grant.
	s.shedWin = map[uint32]shedWinEntry{3: {queue: q, credit: 65536, gen: q.gen}}
	if !s.winWaiting() || s.winGate() != ackExemptFloorWaiting() {
		t.Fatalf("winWaiting=%v gate=%v", s.winWaiting(), s.winGate())
	}
	ping := chunkOf(
		[][]byte{muxEncode(0, muxPING, 0,
			[]byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}})
	pkt := &udpPkt{
		seq: 1, data: ping.data, wire: make([]byte, 128),
		sentAt: time.Now(), firstSent: time.Now(),
		urgent: true, urgentWire: 128,
	}
	s.unacked[1] = pkt
	s.nextSeq = 2
	// Bucket at the plain floor plus the packet: the old
	// gate-once exemption sent from here, draining to
	// 2560 every tick. Now the packet gates, and stays
	// gated on the next attempt too.
	for attempt := 0; attempt < 2; attempt++ {
		s.urgentTokens = ackExemptFloor() + 128
		s.urgentLast = time.Now()
		s.droppableTokens = s.droppableBurst()
		s.droppableLast = time.Now()
		if _, ok := s.retransmitGate(pkt); ok {
			t.Fatalf("attempt %d: gated droppable retransmit drained below the WIN gate", attempt)
		}
	}
	// Refill to the WIN gate: the WIN first transmission
	// sends despite the droppable hold and serves its turn.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	before := len(s.unacked)
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if len(s.unacked) != before+1 {
		t.Fatal("WIN first transmission shed behind droppable retransmit hold")
	}
	if !s.winTurnValid() {
		t.Fatal("WIN send did not serve a valid WIN turn")
	}
	// The served turn releases the waiting retransmission
	// below the WIN gate, once.
	s.urgentTokens = ackExemptFloor() + 128
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	dropCharge, ok := s.retransmitGate(pkt)
	if !ok {
		t.Fatal("droppable retransmit still gated after WIN served its turn")
	}
	s.chargeRetransmit(pkt, dropCharge)
	if s.winTurnValid() {
		t.Fatal("retransmission below the WIN gate did not consume the turn")
	}
}

// Auto-discovery refuses a config under a group/world
// writable ancestor directory, not only an immediate one:
// a writable ancestor can rename the subtree and plant a
// config the operator never named.
func TestAutoConfigWritableAncestorRefused(t *testing.T) {
	// Pin the mapped filesystem class: ancestors above
	// the temp tree may sit on an unverifiable
	// filesystem (overlayfs root) and refuse for that
	// reason instead of the mode bits under test.
	oldFSType := fileFSType
	t.Cleanup(func() { fileFSType = oldFSType })
	fileFSType = func(*os.File) (int64, error) {
		return 0x01021994, nil // tmpfs
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(base), 0o755); err != nil {
		t.Fatal(err)
	}
	mid := filepath.Join(base, "mid")
	leaf := filepath.Join(mid, "leaf")
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(leaf, defaultConfigName)
	if err := os.WriteFile(path, []byte(`{"block_private":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAutoConfig(path); err != nil {
		t.Fatalf("clean tree refused: %v", err)
	}
	if err := os.Chmod(mid, 0o777); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(mid, 0o755)
	if _, err := checkAutoConfig(path); err == nil {
		t.Fatal("config under writable ancestor accepted")
	}
}
