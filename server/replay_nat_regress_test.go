package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// A staged overflow issuance is not a tombstone until the
// RETRY reaches the wire: rollback of an untouched staged
// issuance leaves the nonce unburned, commit burns it, and
// a presentation that observed the staged record prevents
// rollback from making it fresh again.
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
	// Touched path: a cookie presentation observing the
	// staged record makes rollback commit instead.
	nonce2 := []byte{0x52}
	key = nonceKey(nonce2, id)
	_, staged = nc.recordRetryIssuedStaged(nonce2, id, ip)
	if staged == nil {
		t.Fatal("second overflow issuance was not staged")
	}
	_ = nc.checkAndRecordCookieState(nonce2, id, ip)
	nc.rollbackStagedIssuance(staged)
	if !issuedHas() {
		t.Fatal("touched staged issuance rolled back to fresh")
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
// droppable eviction and writer close, and a gathered
// frame's charge is committed, not refunded afterwards.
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
	if !w.enqueueControlCustody(frame, c1.refund, c1.commit) {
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
	if !w2.enqueueControlCustody(frame, c2.refund, c2.commit) {
		t.Fatal("enqueue failed")
	}
	w2.close()
	c2.refund()
	if got := regressBalance(bucket); got != before {
		t.Fatalf("close refund balance = %v, want %v", got, before)
	}

	// Gather commits: a later refund is a no-op.
	w3 := newWriter()
	c3 := regressCharge(t, bucket, 100)
	if !w3.enqueueControlCustody(frame, c3.refund, c3.commit) {
		t.Fatal("enqueue failed")
	}
	if items := w3.gather(); len(items) != 1 {
		t.Fatalf("gathered %d items, want 1", len(items))
	}
	c3.refund()
	if got := regressBalance(bucket); got != before-100 {
		t.Fatalf("gathered charge refunded: balance %v", got)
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
// DATA in udp-stream mode; other triggers latch nothing.
func TestPreFSACKTrigger(t *testing.T) {
	s, conn := regressMigSession(t)
	defer conn.Close()
	s.fsProven = false
	s.earlyAccept = true
	s.earlyDgramsIn = 0
	s.helloTime = time.Now()
	s.sendACKMode(false)
	if s.ackWaiting {
		t.Fatal("ACK latched with no accepted early DATA")
	}
	s.mode = modeUDPMux
	s.earlyDgramsIn = 1
	s.sendACKMode(false)
	if s.ackWaiting {
		t.Fatal("ACK latched outside udp-stream mode")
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
