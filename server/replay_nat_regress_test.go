package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// A staged overflow issuance is not a tombstone until the
// RETRY reaches the wire: rollback of a staged issuance
// leaves the nonce unburned, commit burns it, and a
// presentation that merely observed the staged record
// does not turn a failed write into a commit.
func TestStagedBloomIssuanceCommitRollback(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	nc := fullNonceCache()
	nonce, id := []byte{0x51}, []byte("id")
	key := nonceKey(nonce, id)
	issuedHas := func() bool {
		nc.mu.Lock()
		defer nc.mu.Unlock()
		return nc.issuedBloom.hasLocked(key, time.Now())
	}
	_, staged := nc.recordRetryIssuedStaged(nonce, id, ip)
	if staged == nil {
		t.Fatal("overflow issuance was not staged")
	}
	if issuedHas() {
		t.Fatal("staged issuance committed before write")
	}
	nc.rollbackStagedIssuance(staged)
	if issuedHas() {
		t.Fatal("untouched staged issuance burned on rollback")
	}
	_, staged = nc.recordRetryIssuedStaged(nonce, id, ip)
	nc.commitStagedIssuance(staged)
	nc.mu.Lock()
	bound := nc.issuedIPBloom.hasLocked(
		nonceIPKey(nonce, id, ip), time.Now())
	nc.mu.Unlock()
	if !issuedHas() || !bound {
		t.Fatal("committed staged issuance missing tombstone")
	}
	// Observed path: a cookie presentation observing
	// the staged record records its own consumption,
	// but the issuance tombstone still commits only
	// on a written RETRY, so rollback drops it.
	nonce2 := []byte{0x52}
	key = nonceKey(nonce2, id)
	_, staged = nc.recordRetryIssuedStaged(nonce2, id, ip)
	if staged == nil {
		t.Fatal("second overflow issuance was not staged")
	}
	_ = nc.checkAndRecordCookieState(nonce2, id, ip)
	nc.rollbackStagedIssuance(staged)
	if issuedHas() {
		t.Fatal("observed staged issuance burned on rollback")
	}
}

// An invalid cookie beside a valid ticket preserves the
// issuance record for the later valid-cookie presentation.
func TestInvalidCookieValidTicketPreservesIssuance(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	nc := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	nonce, id := []byte{0x53}, []byte("id")
	if !nc.recordRetryIssued(nonce, id, ip) {
		t.Fatal("issuance not recorded")
	}
	if got := nc.checkAndRecordPreservingIssued(
		nonce, id); got != nonceSeen {
		t.Fatalf("preserving check = %v, want seen", got)
	}
	if got := nc.checkAndRecordCookieState(
		nonce, id, ip); got != nonceFresh {
		t.Fatalf("valid cookie after preserve = %v, want fresh", got)
	}
	if got := nc.checkAndRecordCookieState(
		nonce, id, ip); got != nonceSeen {
		t.Fatalf("cookie replay = %v, want seen", got)
	}
}

// A cookie presented from an address other than the one
// the RETRY issuance was bound to (the client address
// changed mid-handshake) is not a consumed cookie: it
// reads issued-to-another-address, which establishes an
// FS session with no early dial, and the presentation
// consumes the record so a second one reads consumed.
// The overflow tombstone form reads the same way.
func TestCookieIssuedOtherIPVerdict(t *testing.T) {
	ip1 := netip.MustParseAddr("127.0.0.1")
	ip2 := netip.MustParseAddr("127.0.0.2")
	nc := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	nonce, id := []byte{0x54}, []byte("id")
	if !nc.recordRetryIssued(nonce, id, ip1) {
		t.Fatal("issuance not recorded")
	}
	if got := nc.checkAndRecordCookieState(
		nonce, id, ip2); got != nonceIssuedOtherIP {
		t.Fatalf("cookie from new address = %v, "+
			"want issued-other-IP", got)
	}
	if got := nc.checkAndRecordCookieState(
		nonce, id, ip2); got != nonceSeen {
		t.Fatalf("second presentation = %v, want seen", got)
	}
	if got := nc.checkAndRecordCookieState(
		nonce, id, ip1); got != nonceSeen {
		t.Fatalf("first address after consumption = %v, "+
			"want seen", got)
	}

	// Tombstone form: issuance overflowed, cookie
	// presented from the other address.
	nc2 := fullNonceCache()
	nonce2 := []byte{0x55}
	nc2.recordRetryIssued(nonce2, id, ip1)
	if got := nc2.checkAndRecordCookieState(
		nonce2, id, ip2); got != nonceIssuedOtherIP {
		t.Fatalf("tombstone cookie from new address = %v, "+
			"want issued-other-IP", got)
	}
	if got := nc2.checkAndRecordCookieState(
		nonce2, id, ip2); got != nonceSeen {
		t.Fatalf("tombstone second presentation = %v, "+
			"want seen", got)
	}
}

func regressMigSession(t *testing.T) (*udpSession, *net.UDPConn) {
	t.Helper()
	s, conn := testUDPSession(t)
	s.fsProven = true
	s.validated = true
	return s, conn
}

func regressAddr(port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
}

// A later candidate replaying an earlier candidate's
// reliable trigger gets no re-challenge, the same
// candidate re-presenting its own trigger does, and the
// consumed sequence stays consumed under other reliable
// types.
func TestMigrationTriggerIdentity(t *testing.T) {
	s, conn := regressMigSession(t)
	defer conn.Close()
	candA, candB := regressAddr(40001), regressAddr(40002)
	trigger := func(typ byte, seq uint64, addr *net.UDPAddr) {
		data := make([]byte, 24+100)
		if typ == udpFIN {
			data = make([]byte, 24)
		}
		pkt := sealClientDatagram(s, typ, seq, data)
		s.handleMigration(udpEvent{pkt: pkt, addr: addr},
			typ, seq, pkt[25:])
	}
	trigger(udpDATA, 5, candA)
	if s.candidateAddr == nil || s.candidateAddr.Port != 40001 {
		t.Fatal("first trigger did not set candidate A")
	}
	// Expire A; B triggers and stands.
	s.candidateAddr = nil
	s.candidateNonce = nil
	s.challengeTries = 0
	s.lastChallenge = time.Time{}
	trigger(udpDATA, 6, candB)
	if s.candidateAddr == nil || s.candidateAddr.Port != 40002 {
		t.Fatal("second trigger did not set candidate B")
	}
	tries := s.challengeTries
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	// A's trigger replayed from standing candidate B is
	// not B's re-challenge.
	trigger(udpDATA, 5, candB)
	if s.challengeTries != tries {
		t.Fatal("later candidate replayed earlier trigger")
	}
	// The same sequence under FIN is the same consumed
	// sequence.
	trigger(udpFIN, 5, candB)
	if s.challengeTries != tries {
		t.Fatal("consumed DATA sequence rechallenged as FIN")
	}
	// A standing again re-presents its own trigger:
	// re-challenge, without duplicating the FIFO entry.
	s.candidateAddr = candA
	s.candidateExpiry = time.Now().Add(time.Minute)
	s.candidateNonce = []byte("nonce-a-12345678")
	trigger(udpDATA, 5, candA)
	if s.challengeTries != tries+1 {
		t.Fatal("exact trigger did not rechallenge")
	}
	if len(s.migTriggerOrder) != 2 {
		t.Fatalf("trigger order has %d entries, want 2",
			len(s.migTriggerOrder))
	}
}

// A control counter consumed on the peer path, or
// suppressed from a non-candidate address, cannot be
// replayed as the standing candidate's trigger; the
// candidate's own suppressed trigger can.
func TestMigrationControlTriggerIdentity(t *testing.T) {
	s, conn := regressMigSession(t)
	defer conn.Close()
	cand, other := regressAddr(40003), regressAddr(40004)
	s.candidateAddr = cand
	s.candidateExpiry = time.Now().Add(time.Minute)
	s.candidateNonce = []byte("nonce-c-12345678")
	s.challengeTries = 1
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	ack := func(counter uint64, addr *net.UDPAddr) {
		seq := uint64(udpACK)<<56 | counter
		pkt := sealClientDatagram(s, udpACK, seq, make([]byte, 24))
		s.handleMigration(udpEvent{pkt: pkt, addr: addr},
			udpACK, seq, pkt[25:])
	}
	// Counter 9 consumed with no exact record (peer
	// path): replay from the candidate buys nothing.
	s.lastCtrlSeq[udpACK] = 9
	ack(9, cand)
	if s.challengeTries != 1 {
		t.Fatal("peer-consumed counter rechallenged")
	}
	// Suppressed from a non-candidate: consumed, no
	// exact record, cannot be revived by the candidate.
	ack(10, other)
	if s.lastCtrlSeq[udpACK] != 10 {
		t.Fatal("suppressed control trigger not consumed")
	}
	ack(10, cand)
	if s.challengeTries != 1 {
		t.Fatal("non-candidate suppressed trigger revived")
	}
	// Suppressed from the standing candidate by spacing:
	// exact record saved, re-challenge after spacing.
	s.lastChallenge = time.Now()
	ack(11, cand)
	if s.lastCtrlSeq[udpACK] != 11 {
		t.Fatal("candidate suppressed trigger not consumed")
	}
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	ack(11, cand)
	if s.challengeTries != 2 {
		t.Fatal("candidate suppressed trigger did not rechallenge")
	}
	// The same counter from another address is not the
	// recorded trigger.
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	ack(11, other)
	if s.challengeTries != 2 {
		t.Fatal("control trigger rechallenged from wrong address")
	}
}

// A genuine RST/UDPDG trigger suppressed by another
// address's standing candidate is not consumed: no
// high-water mark or seen set advances, the exact
// trigger is recorded, and when the candidate expires
// it earns the deferred challenge and is applied once
// on proof.
func TestSuppressedNonCandidateTriggerPromoted(t *testing.T) {
	s, conn := regressMigSession(t)
	defer conn.Close()
	s.conn = &captureWriter{}
	s.mode = modeUDPDgram
	s.nat = &natTable{
		dests:    map[string]*natDest{},
		clientIP: s.clientIP,
		maxData:  1218,
		bucket:   regressBucket(),
		send:     func([]byte, []byte) bool { return true },
	}
	// The destination writes to a real socket: the
	// stashed RST closes the table right after delivery
	// and drains its write queue, so the delivered
	// payload is observed on the wire, not in the queue.
	listener, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer listener.Close()
	destConn, err := net.DialUDP("udp", nil,
		listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("udp dial unavailable: %v", err)
	}
	defer destConn.Close()
	dest := &natDest{ready: true, conn: destConn,
		wq: make(chan []byte, 8), done: make(chan struct{})}
	s.nat.dests[natDestKey("192.0.2.1", 53)] = dest
	go s.nat.writeDest(dest)
	defer dest.stop()
	candA := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}
	candB := &net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 10}
	s.candidateAddr = candA
	s.candidateNonce = make([]byte, 16)
	s.candidateExpiry = time.Now().Add(10 * time.Second)
	s.lastChallenge = time.Now().Add(-2 * time.Second)

	addr := encodeAddr(netip.MustParseAddr("192.0.2.1"), 53)
	dgData := append(append([]byte{}, addr...),
		make([]byte, 100)...)
	dgData[len(dgData)-1] = 'b'
	dgSeq := uint64(udpUDPDG)<<56 | 5
	dgPkt := sealClientDatagram(s, udpUDPDG, dgSeq, dgData)
	s.handleMigration(udpEvent{pkt: dgPkt, addr: candB},
		udpUDPDG, dgSeq, dgPkt[25:])
	// Padded RST, as a real client sends it, so the
	// deferred challenge fits the trigger length.
	rstSeq := uint64(udpRST)<<56 | 7
	pt := make([]byte, 100)
	pt[1] = 1
	wire := append([]byte{}, s.sid...)
	wire = append(wire, udpRST)
	var sb [8]byte
	for i := 0; i < 8; i++ {
		sb[i] = byte(rstSeq >> (56 - 8*i))
	}
	wire = append(wire, sb[:]...)
	rstPkt := s.sk.c2s.aead.Seal(wire,
		nonceFor(&s.sk.c2s, rstSeq), pt,
		s.sk.ad(0, udpRST, rstSeq))
	s.handleMigration(udpEvent{pkt: rstPkt, addr: candB},
		udpRST, rstSeq, rstPkt[25:])

	if len(s.migSuppressed) != 2 {
		t.Fatalf("suppressed records = %d, want 2",
			len(s.migSuppressed))
	}
	if s.lastCtrlSeq[udpUDPDG] != 0 ||
		s.lastCtrlSeq[udpRST] != 0 {
		t.Fatalf("suppression advanced high-water: %v",
			s.lastCtrlSeq)
	}
	if s.dgramSeen[dgSeq] {
		t.Fatal("suppression marked datagram seen")
	}
	if s.candidateAddr != candA || s.candidateRST ||
		len(s.candidateUDPDG) != 0 {
		t.Fatal("suppressed trigger touched candidate A stash")
	}

	// A expires; the tick promotes B's trigger.
	s.candidateExpiry = time.Now().Add(-time.Second)
	s.tick()
	if s.candidateAddr == nil ||
		migAddrKey(s.candidateAddr) != migAddrKey(candB) {
		t.Fatalf("candidate after expiry = %v, want B",
			s.candidateAddr)
	}
	if len(s.migSuppressed) != 0 ||
		len(s.candidateUDPDG) != 1 || !s.candidateRST {
		t.Fatalf("promotion stash: records=%d dg=%d rst=%v",
			len(s.migSuppressed),
			len(s.candidateUDPDG), s.candidateRST)
	}
	if s.lastCtrlSeq[udpUDPDG] != 5 ||
		s.lastCtrlSeq[udpRST] != 7 || !s.dgramSeen[dgSeq] {
		t.Fatal("promotion did not consume the triggers")
	}

	// B proves the path and the datagram is delivered
	// once. The stashed RST is held back here because
	// its close drains the destination queue before
	// the writer can put the payload on the wire; the
	// RST application is asserted in its own scenario
	// below.
	s.candidateRST = false
	respSeq := uint64(udpPATHRESP)<<56 | 1
	resp := sealClientDatagram(s, udpPATHRESP, respSeq,
		s.candidateNonce)
	s.handleMigration(udpEvent{pkt: resp, addr: candB},
		udpPATHRESP, respSeq, resp[25:])
	_ = listener.SetReadDeadline(
		time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("suppressed datagram not delivered "+
			"on proof: %v", err)
	}
	if n != 100 || buf[99] != 'b' {
		t.Fatalf("delivered payload %q", buf[:n])
	}
	_ = listener.SetReadDeadline(
		time.Now().Add(200 * time.Millisecond))
	if n, _, err := listener.ReadFromUDP(buf); err == nil {
		t.Fatalf("datagram delivered twice: %q", buf[:n])
	}

	// RST alone: suppressed under A, promoted at
	// expiry, applied on B's proof.
	s2, conn2 := regressMigSession(t)
	defer conn2.Close()
	s2.conn = &captureWriter{}
	s2.candidateAddr = candA
	s2.candidateNonce = make([]byte, 16)
	s2.candidateExpiry = time.Now().Add(10 * time.Second)
	s2.lastChallenge = time.Now().Add(-2 * time.Second)
	rstPkt2 := s2.sk.c2s.aead.Seal(
		append(append(append([]byte{}, s2.sid...),
			udpRST), sb[:]...),
		nonceFor(&s2.sk.c2s, rstSeq), pt,
		s2.sk.ad(0, udpRST, rstSeq))
	s2.handleMigration(udpEvent{pkt: rstPkt2, addr: candB},
		udpRST, rstSeq, rstPkt2[25:])
	if len(s2.migSuppressed) != 1 || s2.candidateRST {
		t.Fatal("RST not recorded suppressed")
	}
	s2.candidateExpiry = time.Now().Add(-time.Second)
	s2.tick()
	if s2.candidateAddr == nil ||
		migAddrKey(s2.candidateAddr) != migAddrKey(candB) ||
		!s2.candidateRST {
		t.Fatal("RST not promoted at candidate expiry")
	}
	resp2 := sealClientDatagram(s2, udpPATHRESP, respSeq,
		s2.candidateNonce)
	s2.handleMigration(udpEvent{pkt: resp2, addr: candB},
		udpPATHRESP, respSeq, resp2[25:])
	if !s2.closedFlag.Load() {
		t.Fatal("suppressed RST not applied on proof")
	}
}

func regressBucket() *tokenBucket {
	return &tokenBucket{tokens: 1e6, last: time.Now(),
		rate: 1e6, burst: 1e6}
}

func regressBalance(b *tokenBucket) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tokens
}

func regressCharge(t *testing.T, b *tokenBucket, n int) *natCharge {
	t.Helper()
	if !b.tryTake(n) {
		t.Fatal("bucket take failed")
	}
	return &natCharge{bucket: b, amount: n}
}

// NAT charge custody settles exactly once across mux
// droppable eviction and writer close, and gathering a
// frame settles nothing: its charge travels with the
// batch and a later drop still refunds it.
func TestNATChargeCustodyMux(t *testing.T) {
	bucket := regressBucket()
	before := regressBalance(bucket)
	newWriter := func() *muxWriter {
		trunk := &muxTrunk{dead: make(chan struct{}),
			udpOut: make(chan muxCtrlChunk)}
		w := &muxWriter{
			trunk: trunk, winPending: map[uint32]uint32{},
			queues:        map[uint32]*outQueue{},
			wake:          make(chan struct{}, 1),
			deficits:      map[uint32]int{},
			synackPending: map[uint32]bool{},
		}
		trunk.writer = w
		return w
	}
	frame := muxEncode(0, muxUDPDG, 0, []byte("reply"))

	// Essential frame evicts the oldest droppable: its
	// charge refunds exactly once.
	w := newWriter()
	c1 := regressCharge(t, bucket, 100)
	if !w.enqueueControlCustody(frame, c1) {
		t.Fatal("droppable enqueue failed")
	}
	w.mu.Lock()
	for len(w.control) < controlQueueCap {
		w.control = append(w.control, controlFrame{
			frame: frame, droppable: true})
	}
	w.mu.Unlock()
	if !w.enqueueControl(muxEncode(7, muxRST, 0, nil), false) {
		t.Fatal("essential enqueue failed")
	}
	c1.refund()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("eviction refund balance = %v, want %v",
			got, before)
	}

	// Writer close refunds a still-queued NAT frame once.
	w2 := newWriter()
	c2 := regressCharge(t, bucket, 100)
	if !w2.enqueueControlCustody(frame, c2) {
		t.Fatal("enqueue failed")
	}
	w2.close()
	c2.refund()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("close refund balance = %v, want %v", got, before)
	}

	// Gather settles nothing: the charge rides the
	// gathered item unsettled, so a post-gather drop
	// refunds it exactly once.
	w3 := newWriter()
	c3 := regressCharge(t, bucket, 100)
	if !w3.enqueueControlCustody(frame, c3) {
		t.Fatal("enqueue failed")
	}
	items := w3.gather()
	if len(items) != 1 || items[0].charge != c3 {
		t.Fatalf("gathered %d items, want 1 carrying "+
			"the charge", len(items))
	}
	if got := regressBalance(bucket); got != before-100 {
		t.Fatalf("gather settled the charge: balance %v", got)
	}
	items[0].charge.refund()
	c3.refund()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("post-gather refund balance = %v, want %v",
			got, before)
	}
}

// Table close refunds queued NAT writes exactly once,
// and a destination write failure refunds its charge.
func TestNATChargeCustodyDest(t *testing.T) {
	bucket := regressBucket()
	before := regressBalance(bucket)
	table := &natTable{
		dests: map[string]*natDest{}, bucket: bucket,
	}
	key := "127.0.0.1:53000"
	d := &natDest{
		wq: make(chan []byte, 4), done: make(chan struct{}),
	}
	table.dests[key] = d
	for i := 0; i < 2; i++ {
		d.wq <- []byte("x")
		d.wqCustody = append(d.wqCustody,
			regressCharge(t, bucket, 50))
	}
	table.close()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("close refund balance = %v, want %v", got, before)
	}

	// Write failure: writer takes the payload, the
	// write to a closed socket fails, charge refunds.
	conn, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	conn.Close()
	c := regressCharge(t, bucket, 50)
	d2 := &natDest{
		conn: conn, wq: make(chan []byte, 1),
		done: make(chan struct{}), wqCustody: []*natCharge{c},
	}
	d2.wq <- []byte("y")
	go table.writeDest(d2)
	deadline := time.Now().Add(2 * time.Second)
	for regressBalance(bucket) != before &&
		time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	d2.stop()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("write-failure refund balance = %v, want %v",
			got, before)
	}
	c.refund()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("double refund: balance = %v", got)
	}
}

// Replies queued at actor exit are refunded and later
// enqueues refused, so the caller refunds instead.
func TestNATReplyActorExitCustody(t *testing.T) {
	s, conn := regressMigSession(t)
	defer conn.Close()
	bucket := regressBucket()
	before := regressBalance(bucket)
	s.natReplies = make(chan natReply, 2)
	c := regressCharge(t, bucket, 10)
	s.natReplies <- natReply{data: []byte("q"), charge: c}
	// The actor-exit drain, as run() performs it.
	s.natReplyMu.Lock()
	s.natReplyClosed = true
drain:
	for {
		select {
		case reply := <-s.natReplies:
			reply.charge.refund()
		default:
			break drain
		}
	}
	s.natReplyMu.Unlock()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("exit drain did not refund: %v", got)
	}
}

// Pre-FS standalone ACK is owed only for accepted early
// DATA in udp-stream or udp-mux mode; other triggers
// latch nothing and sequence nothing.
func TestPreFSACKTrigger(t *testing.T) {
	s, conn := regressMigSession(t)
	defer conn.Close()
	s.fsProven = false
	s.earlyAccept = true
	s.earlyDgramsIn = 0
	s.helloTime = time.Now()
	s.sendACKMode(false)
	if s.ackWaiting || s.ctrlSeq != 0 {
		t.Fatal("ACK sent with no accepted early DATA")
	}
	// udp-mux with accepted early DATA: the ACK is owed.
	s.mode = modeUDPMux
	s.earlyDgramsIn = 1
	s.sendACKMode(false)
	if s.ctrlSeq == 0 && !s.ackWaiting {
		t.Fatal("ACK withheld for accepted udp-mux early DATA")
	}
	// A cookie alone never early-accepts, so it owes no
	// pre-FS ACK in udp-mux.
	s2, conn2 := regressMigSession(t)
	defer conn2.Close()
	s2.fsProven = false
	s2.mode = modeUDPMux
	s2.earlyAccept = false
	s2.cookieValid = true
	s2.earlyDgramsIn = 1
	s2.helloTime = time.Now()
	s2.sendACKMode(false)
	if s2.ackWaiting || s2.ctrlSeq != 0 {
		t.Fatal("ACK sent on cookie-only udp-mux session")
	}
}

// Early server-to-client DATA in udp-mux rides the byte
// stream under the early keys when the hello was
// early-accepted, and pauses until FS proof otherwise.
func TestEarlyMuxSendGate(t *testing.T) {
	s, conn := regressMigSession(t)
	defer conn.Close()
	s.fsProven = false
	s.mode = modeUDPMux
	s.earlyAccept = true
	s.canSendEarly = true
	s.pacerTokens = 1 << 20
	s.nextSeq = 1
	s.helloTime = time.Now()
	s.sendBuf = []byte("synack-frame-bytes")
	s.trySend()
	if s.earlyDgramsOut != 1 || len(s.sendBuf) != 0 {
		t.Fatalf("early mux DATA not sent: out=%d buf=%d",
			s.earlyDgramsOut, len(s.sendBuf))
	}
	if pkt := s.unacked[1]; pkt == nil || !pkt.early {
		t.Fatal("early mux packet not sealed as early")
	}
	// Cookie-only: nothing leaves before FS proof.
	s2, conn2 := regressMigSession(t)
	defer conn2.Close()
	s2.fsProven = false
	s2.mode = modeUDPMux
	s2.cookieValid = true
	s2.pacerTokens = 1 << 20
	s2.nextSeq = 1
	s2.helloTime = time.Now()
	s2.sendBuf = []byte("synack-frame-bytes")
	s2.trySend()
	if s2.earlyDgramsOut != 0 || len(s2.sendBuf) == 0 {
		t.Fatal("cookie-only mux DATA sent before FS proof")
	}
}

// A validated client ephemeral is remembered so captured
// hello replays skip revalidation; a low-order ephemeral
// never validates or caches.
func TestValidatedEphemeralCache(t *testing.T) {
	_, pub := genEphemeral()
	if !validateClientEph(pub) {
		t.Fatal("valid ephemeral rejected")
	}
	if !ephValidated(pub) {
		t.Fatal("validated ephemeral not cached")
	}
	zero := make([]byte, 32)
	if validateClientEph(zero) {
		t.Fatal("low-order ephemeral validated")
	}
	if ephValidated(zero) {
		t.Fatal("low-order ephemeral cached")
	}
}
