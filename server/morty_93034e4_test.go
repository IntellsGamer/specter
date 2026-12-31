package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// refillExemptAfter simulates elapsed refill time by
// backdating the bucket clocks and refilling.
func refillExemptAfter(s *udpSession, d time.Duration) {
	now := time.Now()
	s.urgentLast = now.Add(-d)
	s.droppableLast = now.Add(-d)
	s.urgentRefill(now)
}

// twoDroppableRetxSetup drives the real lane paths to the
// state where the first of two maximum droppable
// retransmissions has sent, tick has re-granted held shed
// WIN credit to the writer, both buckets have refilled to
// their caps, and the second retransmission is share-gated
// behind a WIN first turn. No served-turn state is set
// directly: shed credit, the WIN send, the essential
// flush, both retransmission attempts, and the tick all go
// through their production paths.
func twoDroppableRetxSetup(t *testing.T) (
	*udpSession, *muxTrunk, *outQueue, *udpPkt) {
	t.Helper()
	s, trunk, q := slowExemptSession(t)
	// Capture datagrams instead of writing to a socket:
	// retransmission progress must not depend on UDP
	// loopback availability.
	s.conn = &captureWriter{}
	queueEssentialRetry(t, s, 5)
	winChunk := func() muxCtrlChunk {
		return chunkOf(
			[][]byte{muxEncode(3, muxWIN, 0,
				[]byte{0, 0, 0x10, 0})},
			[]essentialIdentity{{queue: q}})
	}
	// Shed WIN credit at empty buckets; it is held for
	// re-grant.
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(winChunk())
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit did not shed to held credit")
	}
	s.urgentTokens = s.urgentTokenCap()
	s.droppableTokens = s.droppableBurst()
	s.urgentLast, s.droppableLast = time.Now(), time.Now()

	payload := chunkOf([][]byte{muxEncode(3, muxPING, 0, nil)},
		nil).data
	mkPkt := func(seq uint64) *udpPkt {
		pkt := &udpPkt{
			seq: seq, urgent: true, data: payload,
			wire:      make([]byte, udpMaxDatagram),
			sentAt:    time.Now().Add(-time.Second),
			firstSent: time.Now().Add(-time.Second),
		}
		s.unacked[seq] = pkt
		return pkt
	}
	a, b := mkPkt(71), mkPkt(72)
	if s.retransmit(a) || s.retransmit(b) {
		t.Fatal("maximum retransmission sent before WIN served")
	}
	// One WIN packet serves against the hold, then the
	// essential flush spends its share and the served
	// turn.
	before := s.urgentPkts
	s.queueMuxCtrlChunk(winChunk())
	if s.urgentPkts <= before {
		t.Fatal("WIN packet did not serve against the hold")
	}
	s.flushEssentialRetry()
	if len(s.essentialRetry) >= 5 {
		t.Fatalf("essential flush made no progress: retry=%d",
			len(s.essentialRetry))
	}
	// Share refill reaches the first retransmission
	// charge and it sends, leaving the second gated
	// behind it.
	refillExemptAfter(s, 200*time.Millisecond)
	if !s.retransmit(a) {
		t.Fatalf("first retransmission did not send: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
	// Tick re-grants the held shed credit to the writer
	// and attempts the second retransmission.
	s.tick()
	if len(s.shedWin) != 0 {
		t.Fatalf("tick kept shed WIN credit held: %d", len(s.shedWin))
	}
	trunk.writer.mu.Lock()
	pending := trunk.writer.winPending[3]
	trunk.writer.mu.Unlock()
	if pending == 0 {
		t.Fatal("tick did not re-grant shed WIN credit")
	}
	if !s.retxWaiting[b.seq] {
		t.Fatal("second retransmission lost its gated hold")
	}
	// Both buckets refill to their caps: aggregate 4224,
	// share 1280. The second retransmission still cannot
	// send: it leaves a smallest WIN packet's share
	// charge affordable, and 1280-1280 is below it.
	refillExemptAfter(s, 2*time.Second)
	if s.urgentTokens < 4223 || s.droppableTokens < 1279 {
		t.Fatalf("buckets not at cap: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
	if s.retransmit(b) {
		t.Fatal("second retransmission sent without a WIN first turn")
	}
	return s, trunk, q, b
}

// Two maximum droppable retransmissions: serving WIN for
// the first episode must not strand the second. The
// re-granted WIN credit sends on its owed first turn
// instead of shedding behind the first episode's served
// record, the second retransmission then sends on the
// share refill, and the essential retry drains well
// inside its deadline.
func TestTwoDroppableRetxWinTurnPerEpisode(t *testing.T) {
	s, trunk, _, b := twoDroppableRetxSetup(t)
	// The writer gathers the re-granted credit and the
	// actor emits it, as in production.
	frames := trunk.writer.gatherCtrl()
	if len(frames) == 0 {
		t.Fatal("writer gathered no re-granted WIN frame")
	}
	var chunk muxCtrlChunk
	chunk.parked = true
	for _, f := range frames {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f.frame)))
		chunk.data = append(chunk.data, lb[:]...)
		chunk.data = append(chunk.data, f.frame...)
		chunk.ids = append(chunk.ids, essentialIdentity{
			stream: f.stream, pending: f.pending,
			queue: f.queue, gen: f.gen,
		})
	}
	before := s.urgentPkts
	s.queueMuxCtrlChunk(chunk)
	if s.urgentPkts <= before || len(s.shedWin) != 0 {
		t.Fatalf("re-granted WIN shed behind first episode: pkts=%d shed=%d tokens=%v share=%v",
			s.urgentPkts, len(s.shedWin),
			s.urgentTokens, s.droppableTokens)
	}
	// Tick order: the essential flush takes its owed
	// turn on the refill, then the retransmission
	// sends on the next refill.
	refillExemptAfter(s, 2*time.Second)
	s.flushEssentialRetry()
	refillExemptAfter(s, 2*time.Second)
	if !s.retransmit(b) {
		t.Fatalf("second retransmission stranded after WIN turn: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
	for i := 0; i < 10 && len(s.essentialRetry) > 0; i++ {
		refillExemptAfter(s, 2*time.Second)
		s.flushEssentialRetry()
	}
	if len(s.essentialRetry) != 0 {
		t.Fatalf("essential retry did not drain: %d left",
			len(s.essentialRetry))
	}
}

// Packed variant: the owed WIN first turn arrives as a
// maximum-size packed WIN packet. Leaving the gated
// retransmission's aggregate gate affordable would need
// 5120 tokens, above the 4224 bucket cap, so the packet
// must send on the owed turn instead of shedding whole
// on every re-grant cycle.
func TestTwoDroppableRetxPackedWinTurn(t *testing.T) {
	s, trunk, _, b := twoDroppableRetxSetup(t)
	var frames [][]byte
	var ids []essentialIdentity
	for sid := uint32(200); sid < 285; sid++ {
		q := newOutQueue()
		trunk.writer.register(sid, q)
		defer q.drain()
		frames = append(frames, muxEncode(sid, muxWIN, 0,
			[]byte{0, 0, 0x10, 0}))
		ids = append(ids, essentialIdentity{queue: q})
	}
	before := s.urgentPkts
	s.queueMuxCtrlChunk(chunkOf(frames, ids))
	if s.urgentPkts <= before || s.urgentTokens > 3200 {
		t.Fatalf("packed WIN packet shed on owed turn: pkts=%d tokens=%v share=%v shed=%d",
			s.urgentPkts, s.urgentTokens, s.droppableTokens,
			len(s.shedWin))
	}
	refillExemptAfter(s, 2*time.Second)
	s.flushEssentialRetry()
	refillExemptAfter(s, 2*time.Second)
	if !s.retransmit(b) {
		t.Fatalf("second retransmission stranded after packed WIN: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
	// Leftover shed WIN credit keeps the flush reserve
	// at the WIN gate, so the retry drains over refill
	// cycles instead of in one flush; it must still
	// drain.
	for i := 0; i < 10 && len(s.essentialRetry) > 0; i++ {
		refillExemptAfter(s, 2*time.Second)
		s.flushEssentialRetry()
	}
	if len(s.essentialRetry) != 0 {
		t.Fatalf("essential retry did not drain: %d left",
			len(s.essentialRetry))
	}
}

// Real-path ACK/STATUS cross floors with the essential
// flush: ACK and STATUS defer through their production
// gates, the flush leaves their cross-floored needs
// affordable until a standalone lane serves, then takes
// its owed turn against the capped reserve so
// alternating supply cannot re-arm the full reserve
// ahead of it indefinitely.
func TestFlushCrossNeedRealPath(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.conn = &captureWriter{}
	queueEssentialRetry(t, s, 1)
	// ACKs charge down to the waiting floor and defer;
	// STATUS then defers behind the waiting ACK.
	for i := 0; i < 10 && !s.ackWaiting; i++ {
		s.sendACK()
	}
	if !s.ackWaiting {
		t.Fatal("ACK never deferred at the exempt gate")
	}
	s.sendStatus(statusOK)
	if !s.statusWaiting {
		t.Fatal("STATUS never deferred behind the waiting ACK")
	}
	tokens := s.urgentTokens
	s.flushEssentialRetry()
	if s.urgentTokens < tokens || len(s.essentialRetry) != 1 {
		t.Fatalf("flush spent cross need: tokens=%v retry=%d",
			s.urgentTokens, len(s.essentialRetry))
	}
	// Refill to the cap: the ACK sends at its cross
	// need, leaving the bucket at the standalone serve
	// level. The flush is owed the next turn and
	// admits its packet against the capped STATUS
	// reserve, spending to the charge floor: leaving
	// the full STATUS need instead lets alternating
	// ACK supply re-arm the full reserve ahead of the
	// flush on every cycle.
	refillExemptAfter(s, 2*time.Second)
	s.sendACK()
	if s.ackWaiting {
		t.Fatal("ACK did not send at its cross need")
	}
	s.flushEssentialRetry()
	if len(s.essentialRetry) != 0 ||
		s.urgentTokens < s.ackChargeFloor()-1 {
		t.Fatalf("flush did not take its owed turn: tokens=%v retry=%d",
			s.urgentTokens, len(s.essentialRetry))
	}
	refillExemptAfter(s, 2*time.Second)
	s.sendStatus(statusOK)
	if s.statusWaiting {
		t.Fatal("STATUS did not send after the flush")
	}
}

// A real path migration on a path measured slow: the
// confirming ACK charges the exempt balance exactly
// once, and the measured rate below the probe rate
// carries over, so the bucket cap and refill do not
// jump to the probe rate on every migration.
func TestMigrationAckSingleChargeKeepsSlowRate(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	t.Cleanup(func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps })
	refillControlBucket()
	t.Cleanup(refillControlBucket)

	s, conn := testUDPSession(t)
	t.Cleanup(func() { conn.Close() })
	s.conn = &captureWriter{}
	s.validated = true
	s.fsProven = true
	s.estRate = 1000
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	if cap := s.urgentTokenCap(); cap != 4224 {
		t.Fatalf("slow cap=%v, want 4224", cap)
	}
	newIP := netip.MustParseAddr("127.0.0.77")
	udpMu.Lock()
	savedOld := udpPerIP[ipKey(s.countedIP)]
	savedNew := udpPerIP[ipKey(newIP)]
	udpMu.Unlock()
	t.Cleanup(func() {
		udpMu.Lock()
		if savedOld == 0 {
			delete(udpPerIP, ipKey(netip.MustParseAddr("127.0.0.1")))
		} else {
			udpPerIP[ipKey(netip.MustParseAddr("127.0.0.1"))] = savedOld
		}
		if savedNew == 0 {
			delete(udpPerIP, ipKey(newIP))
		} else {
			udpPerIP[ipKey(newIP)] = savedNew
		}
		udpMu.Unlock()
	})
	nonce := make([]byte, 16)
	s.candidateNonce = nonce
	s.candidateExpiry = time.Now().Add(time.Minute)
	s.candidateAddr = &net.UDPAddr{
		IP: net.ParseIP("127.0.0.77"), Port: 10}
	seq := uint64(udpPATHRESP)<<56 | 1
	ev := udpEvent{
		pkt:  sealClientDatagram(s, udpPATHRESP, seq, nonce),
		addr: s.candidateAddr,
	}
	s.handleMigration(ev, udpPATHRESP, seq, ev.pkt[25:])
	if s.clientIP != newIP {
		t.Fatalf("migration did not land: client=%v", s.clientIP)
	}
	if s.estRate <= 0 || s.estRate >= 16<<10 {
		t.Fatalf("measured slow rate reset to probe: estRate=%v",
			s.estRate)
	}
	if cap := s.urgentTokenCap(); cap != 4224 {
		t.Fatalf("exempt cap jumped to probe: cap=%v", cap)
	}
	// One 128-byte ACK charge from the full slow bucket,
	// not two.
	if s.urgentTokens < 4095 || s.urgentTokens > 4097 {
		t.Fatalf("migration ACK tokens=%v, want one charge below 4224",
			s.urgentTokens)
	}
	// The droppable share balance carries over like the
	// aggregate balance, clamped to the burst at the
	// carried-over rate: resetting it to zero left a
	// maximum-size share gate unreachable for seconds at
	// the slow refill rate, past the gated lanes'
	// deadlines, while repeated migrations could still
	// not mint share tokens past the clamp.
	if s.droppableTokens < 1279 || s.droppableTokens > 1281 {
		t.Fatalf("droppable share balance=%v, want carried-over 1280",
			s.droppableTokens)
	}
}

// The ACL check is bound to the validated file identity:
// a pathname swapped after the stat must not validate
// the replacement's clean mode and ACL against the file
// that was actually read.
func TestPathWritableBindsToIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if pathWritableByOthers(path, fi) {
		t.Fatal("clean 0600 file reported writable")
	}
	// Swap in a group/world-writable replacement; the
	// check against the original identity must fail
	// closed, not read the replacement's ACL as clean.
	repl := filepath.Join(dir, "replacement")
	if err := os.WriteFile(repl, []byte("{}"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(repl, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(repl, path); err != nil {
		t.Fatal(err)
	}
	if !pathWritableByOthers(path, fi) {
		t.Fatal("swapped pathname validated against stale identity")
	}
	id, ok := identityOf(fi)
	if !ok || !aclGrantsIdentity(path, id, 0o2) {
		t.Fatal("ACL check not bound to the original identity")
	}
}
