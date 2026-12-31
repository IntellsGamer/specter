package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func ctrlChunkOf(frame []byte, id essentialIdentity) muxCtrlChunk {
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(frame)))
	data := append(append([]byte{}, lb[:]...), frame...)
	return muxCtrlChunk{data: data, ids: []essentialIdentity{id}}
}

// A gathered RST whose sid was reused before the actor emits it
// must not kill the new incarnation, on the non-shed path as
// well as the shed/retry path. The same holds for a SYNFAIL
// bound to a replaced pending stream.
func TestActorNonShedStaleEssentialReuse(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentTokens = 1e9
	s.urgentLast = time.Now()

	old := &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	trunk.streams[7] = &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	s.queueMuxCtrlChunk(ctrlChunkOf(
		muxEncode(7, muxRST, 0, nil), essentialIdentity{stream: old}))
	if len(s.unacked) != 0 {
		t.Fatal("stale RST emitted to reused sid")
	}

	oldPending := &muxPending{id: 8}
	trunk.pending[8] = &muxPending{id: 8}
	s.queueMuxCtrlChunk(ctrlChunkOf(
		muxEncode(8, muxSYNFAIL, 0, []byte{statusGeneral}),
		essentialIdentity{pending: oldPending}))
	if len(s.unacked) != 0 {
		t.Fatal("stale SYNFAIL emitted to reused sid")
	}

	// Control: an RST for a dead stream with no reuse emits.
	dead := &muxStream{id: 9, trunk: trunk, dead: make(chan struct{})}
	s.queueMuxCtrlChunk(ctrlChunkOf(
		muxEncode(9, muxRST, 0, nil), essentialIdentity{stream: dead}))
	if len(s.unacked) != 1 {
		t.Fatal("live RST for dead stream not emitted")
	}
}

// A SYNACK served by the DRR lane carries its queue identity,
// so shedding it at the actor and retrying it delivers it to
// the still-live stream instead of stale-dropping it into a
// zombie. WIN credit for the stream stays held until the
// SYNACK has actually been queued.
func TestDRRSynackRetryDeliversAndWinHeld(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentTokens = 1e9
	s.urgentLast = time.Now()

	q := newOutQueue()
	stream := &muxStream{
		id: 5, trunk: trunk, outQ: q, dead: make(chan struct{}),
	}
	trunk.streams[5] = stream
	var win [4]byte
	binary.BigEndian.PutUint32(win[:], minInitialWin)
	q.enqueue(outItem{
		frame:  muxEncode(5, muxSYNACK, 0, win[:]),
		synack: true, stream: stream,
	}, trunk.dead, trunk.dead)
	trunk.writer.register(5, q)
	defer q.drain()
	// Force the DRR lane: no synack-pending marker, so the
	// interactive lane does not classify the queue as new.
	trunk.writer.mu.Lock()
	delete(trunk.writer.synackPending, 5)
	trunk.writer.mu.Unlock()

	var synackItem *outItem
	for _, f := range trunk.writer.gather() {
		if len(f.frame) >= 8 && f.frame[4] == muxSYNACK {
			item := f
			synackItem = &item
		}
	}
	if synackItem == nil {
		t.Fatal("DRR gather did not serve the SYNACK")
	}
	if synackItem.queue != q || synackItem.stream != stream {
		t.Fatal("DRR SYNACK lost its incarnation identity")
	}

	// Shed the SYNACK at the urgent bound; it must be held.
	s.urgentPkts = urgentMaxPkts
	s.queueMuxCtrlChunk(ctrlChunkOf(synackItem.frame, essentialIdentity{
		stream: synackItem.stream, queue: synackItem.queue,
	}))
	if len(s.essentialRetry) != 1 || len(s.unacked) != 0 {
		t.Fatalf("shed SYNACK not held: retry=%d unacked=%d",
			len(s.essentialRetry), len(s.unacked))
	}

	// WIN for the same stream must not overtake the held
	// SYNACK; it is held as shed credit instead.
	s.urgentPkts = 0
	winFrame := muxEncode(5, muxWIN, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrlChunk(ctrlChunkOf(winFrame, essentialIdentity{queue: q}))
	if len(s.unacked) != 0 {
		t.Fatal("WIN emitted ahead of held SYNACK")
	}
	if s.shedWin[5].credit != 65536 {
		t.Fatalf("held WIN credit lost: %v", s.shedWin)
	}

	// Retry delivers the SYNACK to the live stream, then the
	// held WIN credit is re-granted.
	s.flushEssentialRetry()
	if len(s.unacked) != 1 || len(s.essentialRetry) != 0 {
		t.Fatalf("SYNACK retry not delivered: unacked=%d retry=%d",
			len(s.unacked), len(s.essentialRetry))
	}
	s.flushShedWin()
	trunk.writer.mu.Lock()
	pending := trunk.writer.winPending[5]
	trunk.writer.mu.Unlock()
	if pending != 65536 {
		t.Fatalf("WIN credit not re-granted after SYNACK: %d", pending)
	}
}

// Mass loss recovers at the estimated rate: the shared
// exempt bucket's burst goes out, the rest wait for the
// refill instead of dumping on forgiven pacer debt.
func TestRetransmitBucketBoundsMassLoss(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s, _ := muxCtrlSession(t)
	s.validated = true
	s.estRate = 50_000
	s.cwnd = 1 << 20
	s.pacerLast = time.Now()
	// Exercise the bucket admission/charge sequence every
	// retransmit path uses (charge lands after the packet
	// leaves; the socket itself is not under test here).
	now := time.Now()
	sent := 0
	for seq := 0; seq < 32; seq++ {
		if s.retxAllow(now, udpMaxDatagram) {
			sent++
			s.urgentTokens -= udpMaxDatagram
		}
	}
	if sent != 2 {
		t.Fatalf("mass-loss burst admitted %d packets at once, want 2", sent)
	}
	// The burst leaves the one-datagram droppable reserve
	// behind. After ~39ms of refill at the exempt share
	// (two thirds of the estimate) one more packet fits
	// above that reserve, and only one.
	if s.urgentTokens < udpMaxDatagram {
		t.Fatalf("mass-loss burst spent the droppable reserve: %v",
			s.urgentTokens)
	}
	if !s.retxAllow(now.Add(39*time.Millisecond), udpMaxDatagram) {
		t.Fatal("retransmit still blocked after refill interval")
	}
	s.urgentTokens -= udpMaxDatagram
	if s.retxAllow(now.Add(39*time.Millisecond), udpMaxDatagram) {
		t.Fatal("retransmit bucket allowed a second burst packet")
	}
}

// Pre-estimate floors scale to the probe/implied rate, not to
// the configured ceiling or a fixed burst.
func TestPreEstimateUrgentFloorsScale(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()

	s := &udpSession{cwnd: 16 << 10, rto: time.Second, pacerLast: time.Now()}
	if cap := s.urgentTokenCap(); cap > 16<<10 {
		t.Fatalf("pre-estimate urgent cap=%v", cap)
	}
	if gate := ackExemptFloor() + udpMaxDatagram; gate > s.urgentTokenCap() {
		t.Fatalf("pre-estimate essential gate=%v above cap=%v",
			gate, s.urgentTokenCap())
	}
	for i := 0; i < 100; i++ {
		s.pacerTakeUrgent(udpMaxDatagram)
	}
	if s.pacerTokens < -2*udpMaxDatagram {
		t.Fatalf("pre-estimate pacer debt floor unscaled: %v", s.pacerTokens)
	}
	// An implied rate from RTT samples scales the cap down
	// to the exempt cap floor.
	s.srtt = time.Second
	if cap := s.urgentTokenCap(); cap != exemptCapFloor() {
		t.Fatalf("implied-rate urgent cap=%v", cap)
	}
}

// Outbound fill does not veto inbound growth or admission,
// and the publication top-up reserves each dimension on its
// own.
func TestCrossDimensionAdmissionIndependent(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}

	fill := newAdmissionReservation(trunk)
	if !fill.add(0, trunkOutBudget) {
		t.Fatal("outbound fill refused")
	}
	defer fill.release()

	growth := newAdmissionReservation(trunk)
	defer growth.release()
	if !growth.addGrowth(minInitialWin, 0) {
		t.Fatal("outbound fill vetoed inbound growth")
	}
	minimum := newAdmissionReservation(trunk)
	defer minimum.release()
	if !minimum.add(minInitialWin, 0) {
		t.Fatal("outbound fill vetoed inbound minimum")
	}

	pending := &muxPending{
		id: 1, winReserved: minInitialWin, outReserved: 0,
		reservation: newAdmissionReservation(trunk),
	}
	defer pending.reservation.release()
	if !pending.reservation.add(minInitialWin, 0) {
		t.Fatal("pending minimum refused")
	}
	win, out := trunk.admitTopUp(pending)
	if win <= minInitialWin {
		t.Fatalf("top-up inbound vetoed by outbound fill: win=%d", win)
	}
	if out != 0 {
		t.Fatalf("top-up outbound reserved past full budget: out=%d", out)
	}
}

// A lone 14MiB trickle window decays by withholding earned
// credit on every grant, freeing enough reservation for the
// stream past the future-minimum headroom.
func TestTrickleDecayAdmitsPastHeadroom(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}

	loneTok := newAdmissionReservation(trunk)
	if !loneTok.add(14<<20, minOutReserve) {
		t.Fatal("lone window reservation refused")
	}
	defer loneTok.release()
	lone := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(14 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 14 << 20, outReserved: minOutReserve,
		reservation: loneTok, winCounted: true,
		lastAutotune: time.Now(),
	}
	trunk.streams[1] = lone
	w.register(1, lone.outQ)
	defer lone.outQ.drain()

	var tokens []*admissionReservation
	defer func() {
		for _, tok := range tokens {
			tok.release()
		}
	}()
	for i := 0; i < 32; i++ {
		tok := newAdmissionReservation(trunk)
		if !tok.add(minInitialWin, minOutReserve) {
			t.Fatalf("headroom minimum %d refused", i)
		}
		tokens = append(tokens, tok)
	}
	extra := newAdmissionReservation(trunk)
	if extra.add(minInitialWin, 0) {
		extra.release()
		t.Fatal("admission past a full inbound budget succeeded")
	}

	// Admission pressure records a decay target; trickle
	// consumption then withholds every earned byte.
	trunk.reclaimAdmissionPressure()
	for i := 0; i < 8; i++ {
		lone.mu.Lock()
		lone.grantPending += 8 << 10
		lone.receivedSince += 8 << 10
		lone.mu.Unlock()
		lone.maybeGrant(true)
	}
	if lone.targetWin > (14<<20)-minInitialWin {
		t.Fatalf("trickle window did not decay: target=%d", lone.targetWin)
	}
	w.mu.Lock()
	pendingWin := w.winPending[1]
	w.mu.Unlock()
	if pendingWin != 0 {
		t.Fatalf("decaying window re-granted trickle credit: %d", pendingWin)
	}
	if !extra.add(minInitialWin, minOutReserve) {
		t.Fatal("stream past headroom still refused after decay")
	}
	tokens = append(tokens, extra)
}

// A migration whose trunk move is refused rolls the per-IP
// session charge back and strands nothing: trunk accounting,
// counted charge, and peer all stay on the old address, and
// the same response can retry once the destination has room.
func TestMigrationRefusedTrunkMoveRollsBack(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	oldIP := netip.MustParseAddr("127.0.0.1")
	newIP := netip.MustParseAddr("127.0.0.77")
	trunk.clientIP = oldIP
	trunk.initIPAccounting(oldIP)
	defer trunk.releaseIPQueuedRef()
	defer sweepIPQueued()
	if !trunk.reserveAdmission(muxInitWindow, minOutReserve) {
		t.Fatal("reservation refused")
	}
	defer trunk.releaseAdmission(muxInitWindow, minOutReserve)

	dest := acquireIPEntry(newIP)
	admissionMu.Lock()
	dest.winReserved = ipWinBudget
	admissionMu.Unlock()
	defer func() {
		admissionMu.Lock()
		dest.winReserved = 0
		admissionMu.Unlock()
		releaseIPQueued(newIP)
		sweepIPQueued()
	}()

	s.sidKey = "migration-rollback-test"
	s.countedIP = oldIP
	udpMu.Lock()
	savedSessions := udpSessions[s.sidKey]
	udpSessions[s.sidKey] = s
	savedOld, savedNew := udpPerIP[ipKey(oldIP)], udpPerIP[ipKey(newIP)]
	udpPerIP[ipKey(oldIP)] = savedOld + 1
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		if savedSessions == nil {
			delete(udpSessions, s.sidKey)
		} else {
			udpSessions[s.sidKey] = savedSessions
		}
		if savedOld == 0 {
			delete(udpPerIP, ipKey(oldIP))
		} else {
			udpPerIP[ipKey(oldIP)] = savedOld
		}
		if savedNew == 0 {
			delete(udpPerIP, ipKey(newIP))
		} else {
			udpPerIP[ipKey(newIP)] = savedNew
		}
		udpMu.Unlock()
	}()

	nonce := make([]byte, 16)
	s.candidateNonce = nonce
	s.candidateExpiry = time.Now().Add(time.Minute)
	s.candidateAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.77"), Port: 10}
	peerBefore := s.peer
	seq := uint64(udpPATHRESP)<<56 | 1
	ev := udpEvent{pkt: sealClientDatagram(s, udpPATHRESP, seq, nonce), addr: s.candidateAddr}
	s.handleMigration(ev, udpPATHRESP, seq, ev.pkt[25:])

	if s.countedIP != oldIP || s.clientIP != oldIP || s.peer != peerBefore {
		t.Fatalf("refused migration moved session: counted=%v client=%v",
			s.countedIP, s.clientIP)
	}
	if trunk.clientIP != oldIP || trunk.ipEntry == dest {
		t.Fatal("refused migration stranded trunk accounting")
	}
	udpMu.Lock()
	oldCount, newCount := udpPerIP[ipKey(oldIP)], udpPerIP[ipKey(newIP)]
	udpMu.Unlock()
	if oldCount != savedOld+1 || newCount != savedNew {
		t.Fatalf("session charge not rolled back: old=%d new=%d", oldCount, newCount)
	}

	// Destination room frees; the same response retries and
	// the whole migration lands.
	admissionMu.Lock()
	dest.winReserved = 0
	admissionMu.Unlock()
	s.handleMigration(ev, udpPATHRESP, seq, ev.pkt[25:])
	if s.countedIP != newIP || s.clientIP != newIP || trunk.clientIP != newIP {
		t.Fatalf("migration retry did not land: counted=%v client=%v trunk=%v",
			s.countedIP, s.clientIP, trunk.clientIP)
	}
}

// WIN/PONG stop at half the urgent bound, reserving the rest
// for essential state.
func TestDroppableUrgentReserveForEssential(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentTokens = 1e9
	s.urgentLast = time.Now()
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()

	s.urgentPkts = urgentMaxPkts / 2
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrl(ctrlPayload(win)[24:])
	pong := muxEncode(0, muxPONG, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	s.queueMuxCtrl(ctrlPayload(pong)[24:])
	if len(s.unacked) != 0 {
		t.Fatal("droppable frames consumed the essential reserve")
	}
	if s.shedWin[3].credit != 65536 {
		t.Fatal("reserve-shed WIN credit not held")
	}
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	if len(s.unacked) != 1 {
		t.Fatal("essential frame blocked by droppable reserve")
	}
}

// Stale retry entries are pruned before the deadline check,
// so their age cannot close the session; a live entry past
// the deadline still closes it, including after FIN.
func TestEssentialRetryDeadlineOrdering(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.fsProven = true
	old := &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	trunk.streams[7] = &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	key := essentialKey{sid: 7, typ: muxRST, stream: old}
	s.essentialRetry = map[essentialKey]essentialRetryEntry{
		key: {
			frame: muxEncode(7, muxRST, 0, nil), stream: old,
			first: time.Now().Add(-time.Minute),
		},
	}
	s.essentialRetryOrder = []essentialKey{key}
	s.flushEssentialRetry()
	if s.closedFlag.Load() {
		t.Fatal("stale retry deadline closed the session")
	}
	if len(s.essentialRetry) != 0 {
		t.Fatal("stale retry entry not pruned")
	}

	s2, _ := muxCtrlSession(t)
	s2.fsProven = true
	s2.finSent = true
	key2 := essentialKey{sid: 9, typ: muxRST}
	s2.essentialRetry = map[essentialKey]essentialRetryEntry{
		key2: {
			frame: muxEncode(9, muxRST, 0, nil),
			first: time.Now().Add(-time.Minute),
		},
	}
	s2.essentialRetryOrder = []essentialKey{key2}
	s2.flushEssentialRetry()
	if !s2.closedFlag.Load() {
		t.Fatal("live retry past deadline after FIN did not close session")
	}
}
