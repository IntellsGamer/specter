package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func fullNonceCache() *nonceCacheT {
	nc := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	exp := time.Now().Add(time.Minute)
	for i := 0; i < nonceCacheCap; i++ {
		var k [32]byte
		binary.BigEndian.PutUint32(k[:4], uint32(i))
		k[4] = 0xa5
		nc.m[k] = nonceRecord{exp: exp}
		nc.order = append(nc.order, nonceEntry{k, exp})
	}
	return nc
}

// A full nonce cache reports unknown freshness, distinct
// from a seen nonce, on both the plain and cookie paths.
func TestNonceCacheFullTriState(t *testing.T) {
	nc := fullNonceCache()
	ip := netip.MustParseAddr("127.0.0.1")
	if state, _ := nc.checkAndRecordState(
		[]byte{1}, []byte("id")); state != nonceUnknownFull {
		t.Fatalf("plain full state=%v", state)
	}
	if state := nc.checkAndRecordCookieState(
		[]byte{2}, []byte("id"), ip); state != nonceUnknownFull {
		t.Fatalf("cookie full state=%v", state)
	}
	// A recorded issuance presented from another
	// address is issued-other-IP, distinct from
	// consumed: it establishes FS-only once, and the
	// next presentation reads consumed.
	nc2 := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	if !nc2.recordRetryIssued([]byte{3}, []byte("id"), ip) {
		t.Fatal("issuance not recorded")
	}
	if state := nc2.checkAndRecordCookieState([]byte{3},
		[]byte("id"), netip.MustParseAddr("127.0.0.2")); state != nonceIssuedOtherIP {
		t.Fatalf("other-address cookie state=%v", state)
	}
	if state := nc2.checkAndRecordCookieState([]byte{3},
		[]byte("id"), ip); state != nonceSeen {
		t.Fatalf("consumed cookie state=%v", state)
	}
}

// With the nonce cache full, a valid cookie still
// establishes a session, with no early acceptance, no
// early dial, and no ticket minted in the reply.
func TestCookieSessionWhenNonceCacheFull(t *testing.T) {
	psk := testPSK(41)
	oldPSKs, oldMux := cfg.psks, cfg.muxOn
	oldTicket, oldCookie, oldBucket := ticketKey, cookieKey, udpGlobalBucket
	oldCache := nonceCache
	cfg.psks = [][]byte{psk}
	cfg.muxOn = true
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	udpGlobalBucket = nil
	nonceCache = fullNonceCache()
	defer func() {
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		ticketKey, cookieKey, udpGlobalBucket = oldTicket, oldCookie, oldBucket
		nonceCache = oldCache
	}()
	server := &captureWriter{}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54322}
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x70 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP, modeUDPMux,
		commonPadMin, 0x51)
	pkt0 := buildUDPHelloPkt(t, psk, hello, sid, modeUDPMux, 0,
		nil, commonHelloMin+10, nil)
	handleUDPHello(server, addr, pkt0)
	retry := server.at(t, 0)
	if retry[16] != udpRETRY {
		t.Fatal("first hello earned no RETRY")
	}
	tail := append([]byte{}, retry[25:61]...)
	pkt1 := buildUDPHelloPkt(t, psk, hello, sid, modeUDPMux, 1,
		nil, commonHelloMax, tail)
	before := server.count()
	handleUDPHello(server, addr, pkt1)
	reply := server.at(t, before)[16:]
	if !bytes.Equal(reply[33:57], make([]byte, 24)) {
		t.Fatal("full-cache cookie reply minted a ticket")
	}
	if reply[57] != 0 {
		t.Fatal("full-cache cookie reply accepted early data")
	}
	udpMu.Lock()
	s := udpSessions[string(sid)]
	udpMu.Unlock()
	if s == nil {
		t.Fatal("full-cache cookie established no session")
	}
	defer func() {
		s.close()
		select {
		case <-s.runDone:
		case <-time.After(5 * time.Second):
			t.Error("session actor did not exit")
		}
	}()
	if s.earlyAccept || s.canDialEarly || !s.cookieValid {
		t.Fatalf("earlyAccept=%v canDialEarly=%v cookieValid=%v",
			s.earlyAccept, s.canDialEarly, s.cookieValid)
	}
}

// A low-order ephemeral earns no RETRY cookie and burns
// no nonce issuance binding.
func TestRetryValidatesEphemeralFirst(t *testing.T) {
	psk := testPSK(43)
	oldPSKs, oldMux := cfg.psks, cfg.muxOn
	oldBucket := udpGlobalBucket
	cfg.psks = [][]byte{psk}
	cfg.muxOn = true
	udpGlobalBucket = nil
	defer func() {
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		udpGlobalBucket = oldBucket
	}()
	hello := makeTestHelloSeed(psk, transportUDP, modeUDPMux,
		commonPadMin, 0x61)
	helloC := hello[:len(hello)-16]
	for i := 23; i < 55; i++ {
		helloC[i] = 0
	}
	tag := hmacSHA256(psk, []byte("specter-v4 client-hello"),
		helloC)[:16]
	hello = append(append([]byte{}, helloC...), tag...)
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x90 + i)
	}
	pkt := buildUDPHelloPkt(t, psk, hello, sid, modeUDPMux, 0,
		nil, commonHelloMin+10, nil)
	server := &captureWriter{}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54323}
	handleUDPHello(server, addr, pkt)
	if server.count() != 0 {
		t.Fatal("low-order ephemeral earned a RETRY")
	}
	nonceCache.mu.Lock()
	_, recorded := nonceCache.m[nonceKey(hello[7:23],
		pskFingerprint(psk))]
	nonceCache.mu.Unlock()
	if recorded {
		t.Fatal("low-order ephemeral burned a nonce record")
	}
}

// A lost CHALLENGE is recovered by re-presenting the
// same trigger from the same candidate, at most once a
// second and three times in the candidate window, with
// the same nonce and an unextended expiry. The same
// replay from another address buys nothing.
func TestLostChallengeRechallengeSameCandidate(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.validated = true
	candidate := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}
	data := make([]byte, 24)
	ev := udpEvent{pkt: sealClientDatagram(s, udpDATA, 1, data),
		addr: candidate}
	s.handleMigration(ev, udpDATA, 1, ev.pkt[25:])
	if s.candidateAddr == nil || capture.count() != 1 {
		t.Fatalf("first trigger: candidate=%v sent=%d",
			s.candidateAddr, capture.count())
	}
	nonce := append([]byte{}, s.candidateNonce...)
	expiry := s.candidateExpiry
	// Immediate replay is rate-limited.
	s.handleMigration(ev, udpDATA, 1, ev.pkt[25:])
	if capture.count() != 1 {
		t.Fatal("re-challenge inside one second")
	}
	for want := 2; want <= 3; want++ {
		s.lastChallenge = time.Now().Add(-2 * time.Second)
		s.handleMigration(ev, udpDATA, 1, ev.pkt[25:])
		if capture.count() != want {
			t.Fatalf("re-challenge %d: sent=%d", want,
				capture.count())
		}
		if !bytes.Equal(s.candidateNonce, nonce) {
			t.Fatal("re-challenge changed the nonce")
		}
		if !s.candidateExpiry.Equal(expiry) {
			t.Fatal("re-challenge extended the candidate window")
		}
	}
	// Three tries is the cap for this candidate window.
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	s.handleMigration(ev, udpDATA, 1, ev.pkt[25:])
	if capture.count() != 3 {
		t.Fatal("fourth challenge in one candidate window")
	}
	// Another address replaying the trigger buys nothing.
	other := udpEvent{pkt: ev.pkt,
		addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 10}}
	s.candidateExpiry = time.Now().Add(-time.Second)
	s.lastChallenge = time.Time{}
	s.handleMigration(other, udpDATA, 1, other.pkt[25:])
	if capture.count() != 3 || s.candidateAddr != nil {
		t.Fatal("replayed trigger from another address challenged")
	}
	// Tick clears an expired candidate.
	s.candidateAddr = candidate
	s.candidateNonce = nonce
	s.candidateExpiry = time.Now().Add(-time.Second)
	s.challengeTries = 2
	s.tick()
	if s.candidateAddr != nil || s.candidateNonce != nil ||
		s.challengeTries != 0 {
		t.Fatal("tick kept expired candidate state")
	}
}

// A control trigger re-presented by the same candidate
// also re-challenges, bounded the same way.
func TestLostChallengeRechallengeControlTrigger(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.validated = true
	candidate := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 11}
	seq := uint64(udpACK)<<56 | 7
	ev := udpEvent{pkt: sealClientDatagram(s, udpACK, seq,
		make([]byte, 24)), addr: candidate}
	s.handleMigration(ev, udpACK, seq, ev.pkt[25:])
	if capture.count() != 1 {
		t.Fatal("first control trigger issued no challenge")
	}
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	s.handleMigration(ev, udpACK, seq, ev.pkt[25:])
	if capture.count() != 2 {
		t.Fatal("same-candidate control replay did not re-challenge")
	}
}

// Standalone ACKs before FS proof are owed only for
// accepted early DATA inside the early window.
func TestEarlyAckGate(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.validated = true
	s.helloTime = time.Now()
	s.replyTime = time.Now()
	s.urgentLast = time.Now()
	s.urgentTokens = 1 << 20
	s.sendACK()
	if capture.count() != 0 || s.ackWaiting {
		t.Fatalf("pre-proof ACK sent=%d waiting=%v",
			capture.count(), s.ackWaiting)
	}
	s.earlyAccept = true
	s.earlyDgramsIn = 1
	s.ackWaiting = false
	s.ackDeadline = time.Time{}
	s.sendACK()
	if capture.count() != 1 {
		t.Fatal("early-window ACK did not send")
	}
	s.replyTime = time.Now().Add(-3 * time.Second)
	s.sendACK()
	if capture.count() != 1 {
		t.Fatal("ACK sent after the early window closed")
	}
	s.fsProven = true
	s.ackWaiting = false
	s.ackDeadline = time.Time{}
	s.sendACK()
	if capture.count() != 2 {
		t.Fatal("post-proof ACK did not send")
	}
}

// An early-sealed packet retransmits only inside the
// early window.
func TestEarlyRetransmitWindow(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.validated = true
	s.canDialEarly = true
	s.canSendEarly = true
	s.helloTime = time.Now()
	s.replyTime = time.Now()
	s.urgentLast = time.Now()
	s.urgentTokens = 1 << 20
	s.pacerTokens = 1 << 20
	pkt := &udpPkt{seq: 1, data: []byte{1, 2, 3},
		wire: make([]byte, 128), early: true,
		sentAt: time.Now(), firstSent: time.Now()}
	s.unacked[1] = pkt
	if !s.retransmit(pkt) {
		t.Fatal("early retransmit inside the window refused")
	}
	s.replyTime = time.Now().Add(-3 * time.Second)
	if s.retransmit(pkt) {
		t.Fatal("early retransmit after the window sent")
	}
	if len(s.retxWaiting) != 0 {
		t.Fatal("expired early packet joined the gated hold")
	}
}

// Share alternation latches clear when the droppable
// episode drains, and a served retransmission latch is
// not cleared merely because WIN credit has not arrived
// yet.
func TestWinOwedEpisodeClear(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.droppableRetxWaiting = true
	s.shareRetxServed = true
	s.syncControlTurns()
	if !s.shareRetxServed {
		t.Fatal("served latch cleared before WIN credit arrived")
	}
	if !s.winFirstTurnOwed() {
		t.Fatal("owed turn lost with the latch")
	}
	s.refreshRetxWaiting()
	if s.droppableRetxWaiting || s.shareRetxServed ||
		s.shareFirstServed || s.winFirstTurnOwed() {
		t.Fatal("episode latches crossed into the next episode")
	}
}

// Cross-served ACK/STATUS latches belong to one waiting
// episode and do not age-protect the next.
func TestCrossServedLatchEpisodeClear(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.ackWaitStatusServed = true
	s.statusWaitAckServed = true
	s.deferStatus(statusOK, 128)
	if s.statusWaitAckServed {
		t.Fatal("STATUS cross latch crossed episodes")
	}
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.sendACK()
	if !s.ackWaiting || s.ackWaitStatusServed {
		t.Fatal("ACK cross latch crossed episodes")
	}
}

// A WIN sid held for its SYNACK does not pin the
// rotation cursor: the cursor advances past the sids
// served, and the held sid rejoins the rotation once
// its SYNACK gathers.
func TestWinGatherRotationSkippedSid(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	_ = s
	q4 := newOutQueue()
	trunk.writer.register(4, q4)
	t.Cleanup(q4.drain)
	q5 := newOutQueue()
	trunk.writer.register(5, q5)
	t.Cleanup(q5.drain)
	trunk.writer.mu.Lock()
	trunk.writer.winPending = map[uint32]uint32{
		3: 4096, 4: 4096, 5: 4096,
	}
	trunk.writer.winQueue = map[uint32]*outQueue{
		3: q, 4: q4, 5: q5,
	}
	trunk.writer.synackPending = map[uint32]bool{3: true}
	trunk.writer.synackQueue = map[uint32]*outQueue{3: q}
	trunk.writer.mu.Unlock()
	frames := trunk.writer.gatherCtrl()
	if len(frames) != 2 {
		t.Fatalf("gathered %d frames, want WIN for sids 4 and 5",
			len(frames))
	}
	trunk.writer.mu.Lock()
	cursor := trunk.writer.winCursor
	sids := trunk.writer.winSidsLocked()
	trunk.writer.mu.Unlock()
	if cursor != 5 || len(sids) != 1 || sids[0] != 3 {
		t.Fatalf("cursor=%d next=%v, want cursor past served sids",
			cursor, sids)
	}
}

// A stale WIN frame packed with a PING and an essential
// frame does not carry the PING past the droppable
// gates on the essential remainder: the PING sheds and
// the essential frame proceeds alone.
func TestStaleWinEssentialRemainderGateRevalidation(t *testing.T) {
	s, _, _, _ := twoDroppableRetxSetup(t)
	staleQueue := newOutQueue()
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	before := s.urgentPkts
	s.queueMuxCtrlChunkFrom(chunkOf([][]byte{
		muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
		muxEncode(3, muxPING, 0, nil),
		muxEncode(300, muxRST, 0, nil),
	}, []essentialIdentity{{queue: staleQueue}, {}, {}}), true)
	if s.urgentPkts != before+1 {
		t.Fatalf("essential remainder did not send alone: pkts %d -> %d",
			before, s.urgentPkts)
	}
	pkt := s.unacked[s.nextSeq-1]
	if pkt == nil {
		t.Fatal("sent packet not unacked")
	}
	frames, _, ok := splitMuxFrames(pkt.data)
	if !ok || len(frames) != 1 || frames[0][4] != muxRST {
		t.Fatalf("remainder frames=%v, want RST alone", frames)
	}
	if !s.winFirstTurnOwed() {
		t.Fatal("stale WIN consumed the owed WIN turn")
	}
}

// Listen addresses are accepted only in exact spelling:
// empty or canonical IP host, decimal port with no sign
// or leading zeros.
func TestStrictListenSpelling(t *testing.T) {
	for _, s := range []string{
		":43117", "127.0.0.1:43117", "0.0.0.0:1",
		"[::]:43117", "[::1]:43117",
	} {
		if _, _, ok := parseListenAddr(s); !ok {
			t.Fatalf("rejected %q", s)
		}
	}
	for _, s := range []string{
		"localhost:43117", "127.000.0.1:43117",
		"0177.0.0.1:43117", "127.1:43117",
		"[0:0:0:0:0:0:0:1]:43117", "[::ffff:127.0.0.1]:43117",
		"[fe80::1%eth0]:43117", ":+43117", ":043117",
		":0", ":65536", ":43117 ", " :43117", "43117",
		"127.0.0.1:", "127.0.0.1:43x17",
		"[]:43117", "[127.0.0.1]:43117",
		"[0.0.0.0]:43117",
	} {
		if _, _, ok := parseListenAddr(s); ok {
			t.Fatalf("accepted %q", s)
		}
	}
}
