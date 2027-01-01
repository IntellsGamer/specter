package main

import (
	"math/rand"
	"net"
	"testing"
	"time"
)

// An owed WIN packet admitted past the essential retry
// barrier carries the retry entry's original shed time,
// at the earliest stamp held, instead of deleting the
// entry and losing the deadline with it.
func TestOwedWinAdmissionTransfersEssentialStamp(t *testing.T) {
	s, _, q, _ := twoDroppableRetxSetup(t)
	if !s.winFirstTurnOwed() {
		t.Fatal("setup: WIN first turn not owed")
	}
	first := time.Now().Add(-10 * time.Second)
	var retrySid uint32
	for key, e := range s.essentialRetry {
		retrySid = key.sid
		e.first = first
		s.essentialRetry[key] = e
		break
	}
	if retrySid == 0 {
		t.Fatal("setup: no essential retry entry remains")
	}
	before := len(s.essentialRetry)
	s.queueMuxCtrlChunk(chunkOf([][]byte{
		muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
		muxEncode(retrySid, muxRST, 0, nil),
	}, []essentialIdentity{{queue: q}, {}}))
	if len(s.essentialRetry) != before-1 {
		t.Fatalf("retry=%d, want %d after owed admission",
			len(s.essentialRetry), before-1)
	}
	found := false
	for _, pkt := range s.unacked {
		if payloadHasWin(pkt.data) &&
			hasEssentialCtrl(pkt.data) {
			found = true
			if !pkt.essentialFirst.Equal(first) {
				t.Fatalf("owed packet stamp=%v, want original shed %v",
					pkt.essentialFirst, first)
			}
		}
	}
	if !found {
		t.Fatal("owed mixed packet was not admitted")
	}
}

// Stamp aging: admission, duplicate coalescing, and a
// later re-shed of the same frame all keep the earliest
// shed time. No path refreshes the deadline.
func TestEssentialStampAgingKeepsEarliest(t *testing.T) {
	s, _ := muxCtrlSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentTokens = urgentMaxByt
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	rst := muxEncode(3, muxRST, 0, nil)
	chunk := chunkOf([][]byte{rst},
		[]essentialIdentity{{}})
	first := time.Now().Add(-20 * time.Second)
	s.noteEssentialRetryIDs(chunk.data, chunk.ids)
	for key, e := range s.essentialRetry {
		e.first = first
		s.essentialRetry[key] = e
	}
	s.flushEssentialRetry()
	var pkt *udpPkt
	for _, p := range s.unacked {
		pkt = p
	}
	if pkt == nil || !pkt.essentialFirst.Equal(first) {
		t.Fatalf("admitted stamp=%v, want %v",
			pkt, first)
	}
	// Duplicate coalesces behind the in-flight packet.
	s.queueMuxCtrlChunk(chunk)
	if !pkt.essentialFirst.Equal(first) ||
		len(s.essentialRetry) != 0 {
		t.Fatalf("coalesce moved stamp to %v, retry=%d",
			pkt.essentialFirst, len(s.essentialRetry))
	}
	// A later re-shed entry coalescing behind the same
	// packet transfers its stamp but never refreshes
	// the earliest one, and leaves no retry entry to
	// flush a second copy after delivery.
	s.noteEssentialRetryIDs(chunk.data, chunk.ids)
	s.queueMuxCtrlChunk(chunk)
	if !pkt.essentialFirst.Equal(first) {
		t.Fatalf("re-shed refreshed stamp to %v, want %v",
			pkt.essentialFirst, first)
	}
	if len(s.essentialRetry) != 0 {
		t.Fatalf("coalesced re-shed left retry=%d",
			len(s.essentialRetry))
	}
}

// A stamp does not kill after delivery: one copy
// acknowledged through SACK behind a hole prunes the
// stamp on the duplicate still unacked, and an exact
// retry entry for the delivered frame is removed.
func TestEssentialStampPrunedAfterDelivery(t *testing.T) {
	s, _ := muxCtrlSession(t)
	s.conn = &captureWriter{}
	s.validated = true
	s.fsProven = true
	rst := muxEncode(3, muxRST, 0, nil)
	payload := chunkOf([][]byte{rst},
		[]essentialIdentity{{}}).data
	key := essentialInFlightKey{frame: string(rst)}
	first := time.Now().
		Add(-essentialRetryDeadline - time.Second)
	mk := func(seq uint64) *udpPkt {
		pkt := &udpPkt{
			seq: seq, data: payload, urgent: true,
			wire:       make([]byte, paddedWireLen(24+len(payload))),
			urgentWire: paddedWireLen(24 + len(payload)),
			sentAt:     time.Now(), firstSent: time.Now(),
			essentialFrames: []essentialInFlightKey{key},
		}
		setEssentialStamp(pkt, key, first)
		s.unacked[seq] = pkt
		return pkt
	}
	hole := mk(10)
	mk(11)
	s.urgentPkts = 2
	s.urgentByt = 2 * hole.urgentWire
	s.inflight = 2 * len(payload)
	s.maxSentSeq = 11
	s.essentialInFlight = map[essentialInFlightKey]int{key: 2}
	s.noteEssentialRetryIDs(payload,
		[]essentialIdentity{{}})
	// SACK delivers seq 11 while seq 10 is the hole.
	s.onAck(10, 1, 256<<10, 0)
	if !hole.essentialFirst.IsZero() {
		t.Fatalf("delivered frame stamp survived: %v",
			hole.essentialFirst)
	}
	if len(s.essentialRetry) != 0 {
		t.Fatalf("delivered frame retry entry survived: %d",
			len(s.essentialRetry))
	}
	s.flushEssentialRetry()
	if s.closedFlag.Load() {
		t.Fatal("stamp killed the session after delivery")
	}
}

// A stamp does not kill after supersession: a frame for
// a replaced generation prunes before the deadline
// check, while a live frame past its deadline still
// closes the session.
func TestEssentialStampPrunedAfterSupersession(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.conn = &captureWriter{}
	s.validated = true
	s.fsProven = true
	rst := muxEncode(100, muxRST, 0, nil)
	payload := chunkOf([][]byte{rst},
		[]essentialIdentity{{gen: 1}}).data
	key := essentialInFlightKey{
		frame: string(rst), id: essentialIdentity{gen: 1}}
	pkt := &udpPkt{
		seq: 10, data: payload, urgent: true,
		wire:   make([]byte, paddedWireLen(24+len(payload))),
		sentAt: time.Now(), firstSent: time.Now(),
		essentialFrames: []essentialInFlightKey{key},
	}
	setEssentialStamp(pkt, key, time.Now().
		Add(-essentialRetryDeadline-time.Second))
	s.unacked[10] = pkt
	trunk.writer.mu.Lock()
	trunk.writer.sidGen = map[uint32]uint64{100: 2}
	trunk.writer.mu.Unlock()
	s.flushEssentialRetry()
	if s.closedFlag.Load() {
		t.Fatal("superseded stamp killed the session")
	}
	if !pkt.essentialFirst.IsZero() {
		t.Fatalf("superseded stamp survived: %v",
			pkt.essentialFirst)
	}

	s2, _ := muxCtrlSession(t)
	s2.conn = &captureWriter{}
	s2.validated = true
	s2.fsProven = true
	liveKey := essentialInFlightKey{frame: string(rst)}
	live := &udpPkt{
		seq: 10, data: payload, urgent: true,
		wire:   make([]byte, paddedWireLen(24+len(payload))),
		sentAt: time.Now(), firstSent: time.Now(),
		essentialFrames: []essentialInFlightKey{liveKey},
	}
	setEssentialStamp(live, liveKey, time.Now().
		Add(-essentialRetryDeadline-time.Second))
	s2.unacked[10] = live
	s2.flushEssentialRetry()
	if !s2.closedFlag.Load() {
		t.Fatal("live essential frame past deadline did not close")
	}
}

// Custody transfers in the writer and actor: an untagged
// chunk never releases another batch's gathered count, a
// tagged chunk releases exactly its own, WIN credit in
// the send buffer stays visible after custody passes to
// the actor, and chunk revalidation preserves gathered
// counts and completion callbacks.
func TestWriterCustodyTransfers(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	trunk.writer.mu.Lock()
	trunk.writer.winGathered = 1
	trunk.writer.winGatheredCredit = 4096
	trunk.writer.mu.Unlock()
	s.releaseGatheredChunk(laneWinChunk(q, 1))
	trunk.writer.mu.Lock()
	gathered := trunk.writer.winGathered
	trunk.writer.mu.Unlock()
	if gathered != 1 {
		t.Fatalf("untagged chunk released another batch: gathered=%d",
			gathered)
	}
	tagged := laneWinChunk(q, 1)
	tagged.winGathered = 1
	tagged.winGatheredCredit = 4096
	s.appendMuxChunk(tagged)
	trunk.writer.mu.Lock()
	gathered = trunk.writer.winGathered
	trunk.writer.mu.Unlock()
	if gathered != 0 {
		t.Fatalf("tagged chunk gathered=%d, want 0", gathered)
	}
	if !s.winWaiting() || s.winWaitingCredit() < 4096 {
		t.Fatalf("send-buffer WIN invisible: waiting=%v credit=%d",
			s.winWaiting(), s.winWaitingCredit())
	}

	fired := false
	chunk := chunkOf([][]byte{
		muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
		muxEncode(4, muxFIN, 0, nil),
	}, []essentialIdentity{{queue: q}, {queue: q}})
	chunk.winGathered = 1
	chunk.winGatheredCredit = 4096
	chunk.onSent = []func(){func() { fired = true }}
	kept := trunk.writer.revalidateChunk(chunk)
	if len(kept.onSent) != 1 || kept.winGathered != 1 {
		t.Fatalf("revalidation lost custody state: onSent=%d gathered=%d",
			len(kept.onSent), kept.winGathered)
	}
	if fired {
		t.Fatal("completion callback fired before actor custody")
	}
}

// Randomized lane traces with an acknowledgement hole,
// aging essential stamps, custody accounting, urgent
// volume bounds, and a closing FIN: caps hold at every
// step, stamps never refresh, gathered custody always
// settles, and no essential packet queues past the FIN.
func TestLanePropertyTracesHoleStampCustodyVolumeFin(t *testing.T) {
	for seed := int64(1); seed <= 8; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s, trunk, q := slowExemptSession(t)
		s.conn = &captureWriter{}
		s.nextSeq = 1000
		queueEssentialRetry(t, s, 3)
		first := time.Now().Add(-10 * time.Second)
		for key, e := range s.essentialRetry {
			e.first = first
			s.essentialRetry[key] = e
		}
		hole := laneRetxPkt(s, 71, paddedWireLen(24), true)
		for step := 0; step < 160; step++ {
			refillExemptAfter(s,
				time.Duration(10+rng.Intn(41))*
					time.Millisecond)
			switch rng.Intn(6) {
			case 0:
				s.queueMuxCtrlChunk(laneWinChunk(q, 1))
			case 1:
				s.queueMuxCtrlChunk(lanePingChunk())
			case 2:
				s.queueMuxCtrlChunk(laneEssentialChunk(
					uint32(300 + rng.Intn(40))))
			case 3:
				s.sendACK()
			case 4:
				s.sendStatus(statusOK)
			case 5:
				s.retransmit(hole)
			}
			laneTickLanes(s, trunk, hole)
			laneDrainUrgent(s, 1000)
			laneCheckCaps(t, s)
			if s.urgentPkts > urgentMaxPkts ||
				s.urgentByt > urgentMaxByt {
				t.Fatalf("seed %d step %d: urgent volume %d pkts %d bytes past bound",
					seed, step, s.urgentPkts, s.urgentByt)
			}
			if len(s.essentialRetry) > essentialRetryCap {
				t.Fatalf("seed %d step %d: retry volume %d past cap",
					seed, step, len(s.essentialRetry))
			}
			trunk.writer.mu.Lock()
			gathered, gatheredCredit :=
				trunk.writer.winGathered,
				trunk.writer.winGatheredCredit
			trunk.writer.mu.Unlock()
			if gathered < 0 || gatheredCredit < 0 ||
				(gathered == 0 && gatheredCredit != 0) {
				t.Fatalf("seed %d step %d: custody gathered=%d credit=%d",
					seed, step, gathered, gatheredCredit)
			}
			for key, e := range s.essentialRetry {
				if key.sid >= 100 && key.sid < 103 &&
					!e.first.Equal(first) {
					t.Fatalf("seed %d step %d: retry stamp refreshed to %v",
						seed, step, e.first)
				}
			}
			for _, pkt := range s.unacked {
				for _, f := range pkt.essentialFrames {
					if len(f.frame) >= 8 {
						sid := uint32(f.frame[0])<<24 |
							uint32(f.frame[1])<<16 |
							uint32(f.frame[2])<<8 |
							uint32(f.frame[3])
						if sid >= 100 && sid < 103 &&
							!pkt.essentialFirst.IsZero() &&
							!pkt.essentialFirst.Equal(first) {
							t.Fatalf("seed %d step %d: packet stamp %v, want earliest %v",
								seed, step,
								pkt.essentialFirst, first)
						}
					}
				}
			}
		}
		// FIN closes the essential lane: nothing queues
		// past it, and the flush admits nothing either.
		s.finSent = true
		before := len(s.unacked)
		s.queueMuxCtrlChunk(laneEssentialChunk(900))
		s.flushEssentialRetry()
		if len(s.unacked) != before {
			t.Fatalf("seed %d: essential packet queued past FIN",
				seed)
		}
	}
}

// Amplification credit, liveness, and piggyback
// acknowledgement processing follow DATA acceptance: a
// replay past the reorder cap or after the FIN earns
// none of them, however often it repeats.
func TestDataCreditOnlyOnAcceptance(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.conn = &captureWriter{}
	s.validated = true
	s.fsProven = true
	// Fill the reorder buffer to its entry cap, so
	// the replayed sequence past it is never parked.
	for seq := uint64(2); seq < 2+udpPendingMax; seq++ {
		s.pending[seq] = []byte{1}
	}
	s.pendingBytes = udpPendingMax
	past := time.Now().Add(-time.Hour)
	s.lastSeen = past
	s.peerRwnd = 12345
	data := make([]byte, 24+5)
	copy(data[24:], "hello")
	pkt := sealClientDatagram(s, udpDATA, 2+udpPendingMax+100, data)
	for i := 0; i < 3; i++ {
		s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
	}
	if s.bytesRecv.Load() != 0 || !s.lastSeen.Equal(past) {
		t.Fatalf("reorder replay credited: recv=%d lastSeen=%v",
			s.bytesRecv.Load(), s.lastSeen)
	}
	if s.peerRwnd != 12345 {
		t.Fatalf("reorder replay processed piggyback ACK: rwnd=%d",
			s.peerRwnd)
	}

	s2, conn2 := testUDPSession(t)
	defer conn2.Close()
	s2.conn = &captureWriter{}
	s2.validated = true
	s2.fsProven = true
	s2.recvFIN = true
	s2.recvFINSeq = 5
	s2.expect = 6
	s2.lastSeen = past
	pkt2 := sealClientDatagram(s2, udpDATA, 6, data)
	for i := 0; i < 3; i++ {
		s2.handleDatagram(udpEvent{pkt: pkt2, addr: s2.peer})
	}
	if s2.bytesRecv.Load() != 0 || !s2.lastSeen.Equal(past) {
		t.Fatalf("after-FIN replay credited: recv=%d lastSeen=%v",
			s2.bytesRecv.Load(), s2.lastSeen)
	}
}

// Wrong-direction control from the peer earns no credit
// or liveness and records no counter.
func TestWrongDirectionControlNoCredit(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.conn = &captureWriter{}
	s.validated = true
	s.fsProven = true
	past := time.Now().Add(-time.Hour)
	s.lastSeen = past
	for _, typ := range []byte{udpCHALLENGE, udpPATHRESP} {
		pkt := sealPaddedControlDatagram(s, typ, 1,
			make([]byte, 16))
		s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
		if _, ok := s.lastCtrlSeq[typ]; ok {
			t.Fatalf("wrong-direction type %d recorded a counter", typ)
		}
	}
	if s.bytesRecv.Load() != 0 || !s.lastSeen.Equal(past) {
		t.Fatalf("wrong-direction control credited: recv=%d lastSeen=%v",
			s.bytesRecv.Load(), s.lastSeen)
	}
	if s.closedFlag.Load() {
		t.Fatal("wrong-direction control closed the session")
	}
}

// Migration amplification credit is per-address: a
// trigger and its challenge leave the peer allowance
// untouched, and a completed migration resets the
// accounting to the new address.
func TestMigrationCreditPerAddress(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.validated = false
	s.bytesRecv.Store(1000)
	s.bytesSent.Store(2000)
	candidate := &net.UDPAddr{
		IP: net.ParseIP("127.0.0.2"), Port: 10}
	trigger := sealClientDatagram(s, udpACK,
		uint64(udpACK)<<56|1, make([]byte, 24))
	s.handleDatagram(udpEvent{pkt: trigger, addr: candidate})
	if s.candidateAddr == nil {
		t.Fatal("fresh trigger created no candidate")
	}
	if capture.count() != 1 ||
		len(capture.at(t, 0)) > len(trigger) {
		t.Fatalf("challenge count=%d, want one no longer than trigger",
			capture.count())
	}
	if s.bytesRecv.Load() != 1000 ||
		s.bytesSent.Load() != 2000 {
		t.Fatalf("candidate touched peer allowance: recv=%d sent=%d",
			s.bytesRecv.Load(), s.bytesSent.Load())
	}
	nonce := append([]byte{}, s.candidateNonce...)
	resp := sealPaddedControlDatagram(s, udpPATHRESP, 1,
		nonce)
	s.handleDatagram(udpEvent{pkt: resp, addr: candidate})
	if s.peer.Port != candidate.Port {
		t.Fatalf("migration did not complete: peer port %d",
			s.peer.Port)
	}
	if s.bytesRecv.Load() != int64(len(resp)) {
		t.Fatalf("new address recv=%d, want its own PATHRESP %d",
			s.bytesRecv.Load(), len(resp))
	}
	if s.bytesSent.Load() >= 2000 {
		t.Fatalf("old address sent accounting carried over: %d",
			s.bytesSent.Load())
	}
}

// Incoming sequence ceilings are rejected: an FS
// datagram at the stream or control ceiling closes the
// session without credit or a recorded counter, and a
// ceiling datagram from an unproven address buys no
// candidate, challenge, or migration.
func TestIncomingSeqCeilingRejected(t *testing.T) {
	data := make([]byte, 24)
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.conn = &captureWriter{}
	pkt := sealClientDatagram(s, udpDATA, seqCeiling, data)
	s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
	if !s.closedFlag.Load() || s.bytesRecv.Load() != 0 {
		t.Fatalf("stream ceiling: closed=%v recv=%d",
			s.closedFlag.Load(), s.bytesRecv.Load())
	}

	s2, conn2 := testUDPSession(t)
	defer conn2.Close()
	s2.conn = &captureWriter{}
	pkt2 := sealClientDatagram(s2, udpACK,
		uint64(udpACK)<<56|ctrlSeqCeiling, data)
	s2.handleDatagram(udpEvent{pkt: pkt2, addr: s2.peer})
	if !s2.closedFlag.Load() || s2.bytesRecv.Load() != 0 {
		t.Fatalf("control ceiling: closed=%v recv=%d",
			s2.closedFlag.Load(), s2.bytesRecv.Load())
	}
	if _, ok := s2.lastCtrlSeq[udpACK]; ok {
		t.Fatal("ceiling counter was recorded")
	}

	s3, conn3 := testUDPSession(t)
	defer conn3.Close()
	capture := &captureWriter{}
	s3.conn = capture
	candidate := &net.UDPAddr{
		IP: net.ParseIP("127.0.0.2"), Port: 10}
	pkt3 := sealClientDatagram(s3, udpDATA, seqCeiling, data)
	s3.handleDatagram(udpEvent{pkt: pkt3, addr: candidate})
	if s3.candidateAddr != nil || capture.count() != 0 ||
		s3.closedFlag.Load() || s3.bytesRecv.Load() != 0 {
		t.Fatalf("ceiling trigger: candidate=%v sent=%d closed=%v recv=%d",
			s3.candidateAddr, capture.count(),
			s3.closedFlag.Load(), s3.bytesRecv.Load())
	}
}

// A non-empty hello target in datagram or mux mode is
// refused before any RETRY cookie or session state.
func TestHelloNonEmptyTargetDgramMuxRejected(t *testing.T) {
	for _, mode := range []byte{modeUDPDgram, modeUDPMux} {
		psk := testPSK(71)
		oldPSKs, oldMux := cfg.psks, cfg.muxOn
		oldBucket := udpGlobalBucket
		cfg.psks = [][]byte{psk}
		cfg.muxOn = true
		udpGlobalBucket = nil
		server := &captureWriter{}
		addr := &net.UDPAddr{
			IP: net.ParseIP("127.0.0.1"), Port: 54341}
		sid := make([]byte, 16)
		for i := range sid {
			sid[i] = byte(0x40 + i)
		}
		hello := makeTestHelloSeed(psk, transportUDP,
			mode, commonPadMin, 0x71)
		target := []byte{1, 127, 0, 0, 1, 0, 80}
		pkt := buildUDPHelloPkt(t, psk, hello, sid, mode,
			0, target, commonHelloMin, nil)
		handleUDPHello(server, addr, pkt)
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		udpGlobalBucket = oldBucket
		if server.count() != 0 {
			t.Fatalf("mode %d: non-empty hello target drew a response",
				mode)
		}
		udpMu.Lock()
		_, exists := udpSessions[string(sid)]
		udpMu.Unlock()
		if exists {
			t.Fatalf("mode %d: non-empty hello target created a session",
				mode)
		}
	}
}
