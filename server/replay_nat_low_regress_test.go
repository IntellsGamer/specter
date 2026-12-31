package main

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A cookie presentation whose consumption the saturated
// consumed filter cannot record reads unknown-saturated
// on every repeat and never validates, so repeated
// cookie-only establishment stays inside the
// amplification cap. A recorded unknown presentation
// validates once and then reads consumed, and an
// issuance bound to another address never validates.
func TestCookieSaturationDoesNotValidate(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	nc := fullNonceCache()
	nc.consumedBloom.start = time.Now()
	nc.consumedBloom.adds[0] = nonceBloomMaxAdds
	for i := 0; i < 3; i++ {
		state := nc.checkAndRecordCookieState(
			[]byte{0x61}, []byte("id"), ip)
		if state != nonceUnknownSaturated {
			t.Fatalf("saturated presentation %d = %v, "+
				"want unknown-saturated", i, state)
		}
		if cookieValidates(state) {
			t.Fatal("saturated presentation validated")
		}
	}

	nc2 := fullNonceCache()
	state := nc2.checkAndRecordCookieState(
		[]byte{0x62}, []byte("id"), ip)
	if state != nonceUnknownFull ||
		!cookieValidates(state) {
		t.Fatalf("recorded unknown = %v, want "+
			"unknown-full validating", state)
	}
	if state := nc2.checkAndRecordCookieState(
		[]byte{0x62}, []byte("id"), ip); state != nonceSeen ||
		cookieValidates(state) {
		t.Fatalf("recorded unknown repeat = %v, want "+
			"seen unvalidated", state)
	}

	if cookieValidates(nonceIssuedOtherIP) ||
		cookieValidates(nonceSeen) ||
		!cookieValidates(nonceFresh) {
		t.Fatal("cookie validation states misclassified")
	}
}

// Presenters racing one staged issuance share the
// record: it survives one failed RETRY write, drops
// when every write has failed without burning the
// nonce, and commits when any presenter's RETRY is
// written.
func TestStagedIssuanceSharedPresenters(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	other := netip.MustParseAddr("127.0.0.2")
	nc := fullNonceCache()
	nonce, id := []byte{0x63}, []byte("id")
	key := nonceKey(nonce, id)
	issuedHas := func() bool {
		nc.mu.Lock()
		defer nc.mu.Unlock()
		return nc.issuedBloom.hasLocked(key, time.Now())
	}
	_, first := nc.recordRetryIssuedStaged(nonce, id, ip)
	_, second := nc.recordRetryIssuedStaged(
		nonce, id, other)
	if first == nil || second != first {
		t.Fatal("racing presenter did not join staged record")
	}
	nc.rollbackStagedIssuance(first)
	nc.mu.Lock()
	stillStaged := nc.stagedIssuedLocked(key) != nil
	nc.mu.Unlock()
	if !stillStaged {
		t.Fatal("one failed write dropped shared staged record")
	}
	nc.rollbackStagedIssuance(second)
	if issuedHas() {
		t.Fatal("all writes failed but issuance burned")
	}
	nc.mu.Lock()
	stillStaged = nc.stagedIssuedLocked(key) != nil
	nc.mu.Unlock()
	if stillStaged {
		t.Fatal("staged record survived every failed write")
	}

	_, first = nc.recordRetryIssuedStaged(nonce, id, ip)
	_, second = nc.recordRetryIssuedStaged(
		nonce, id, other)
	nc.rollbackStagedIssuance(first)
	nc.commitStagedIssuance(second)
	if !issuedHas() {
		t.Fatal("written RETRY did not commit issuance")
	}
	nc.mu.Lock()
	boundFirst := nc.issuedIPBloom.hasLocked(
		nonceIPKey(nonce, id, ip), time.Now())
	boundOther := nc.issuedIPBloom.hasLocked(
		nonceIPKey(nonce, id, other), time.Now())
	nc.mu.Unlock()
	if !boundFirst || boundOther {
		t.Fatalf("binding first=%v other=%v, want "+
			"first binding only", boundFirst, boundOther)
	}
}

// Garbage aimed at a plaintext session id is dropped
// by shape before queue admission, and datagrams from
// a non-peer address are bounded before they take
// session inbox slots, while peer datagrams pass.
func TestSessionPacketInboxFloodBound(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.sidKey = string(s.sid)
	s.inbox = make(chan udpEvent, 256)
	s.peerIP = netip.MustParseAddr("127.0.0.1")
	s.peerPort = 9
	udpMu.Lock()
	udpSessions[s.sidKey] = s
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		delete(udpSessions, s.sidKey)
		udpMu.Unlock()
	}()

	peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"),
		Port: 9}
	attacker := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"),
		Port: 10}
	data := make([]byte, 24)
	good := sealClientDatagram(s, udpDATA, 1, data)

	queue := make(chan udpEvent, 4096)
	garbage := append([]byte{}, good...)
	garbage[16] = udpCHALLENGE
	if enqueueUDPSessionPacket(queue,
		udpEvent{pkt: garbage, addr: attacker}) {
		t.Fatal("wrong-direction shape took a queue slot")
	}
	short := good[:40]
	if enqueueUDPSessionPacket(queue,
		udpEvent{pkt: short, addr: attacker}) {
		t.Fatal("short datagram took a queue slot")
	}
	if len(queue) != 0 {
		t.Fatal("garbage reached the routing queue")
	}

	// The non-peer bucket admits a migration-sized
	// burst and then bounds the flood, however many
	// datagrams arrive.
	admitted := 0
	for i := 0; i < 512; i++ {
		if routeUDPPacket(udpEvent{
			pkt: good, addr: attacker}) {
			admitted++
		}
	}
	if admitted == 0 || admitted > 64 {
		t.Fatalf("non-peer admitted %d, want a "+
			"bounded burst", admitted)
	}
	if len(s.inbox) != admitted {
		t.Fatalf("inbox holds %d, want admitted %d",
			len(s.inbox), admitted)
	}
	if !routeUDPPacket(udpEvent{pkt: good, addr: peer}) {
		t.Fatal("peer datagram refused after non-peer flood")
	}
}

func pathRespSession(t *testing.T) (
	*udpSession, *net.UDPConn, []byte,
	*net.UDPAddr, *net.UDPAddr) {
	t.Helper()
	s, conn := testUDPSession(t)
	s.conn = &captureWriter{}
	s.fsProven = true
	s.validated = true
	s.peerIP = netip.MustParseAddr("127.0.0.1")
	s.peerPort = 9
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	candidate := &net.UDPAddr{
		IP: net.ParseIP("127.0.0.2"), Port: 10}
	s.candidateAddr = candidate
	s.candidateNonce = nonce
	s.candidateExpiry = time.Now().Add(time.Minute)
	return s, conn, nonce, candidate,
		&net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 10}
}

func restorePerIP(t *testing.T, ips ...netip.Addr) {
	t.Helper()
	saved := map[string]int{}
	udpMu.Lock()
	for _, ip := range ips {
		saved[ipKey(ip)] = udpPerIP[ipKey(ip)]
	}
	udpMu.Unlock()
	t.Cleanup(func() {
		udpMu.Lock()
		for key, value := range saved {
			if value == 0 {
				delete(udpPerIP, key)
			} else {
				udpPerIP[key] = value
			}
		}
		udpMu.Unlock()
	})
}

// A PATHRESP answering the standing challenge from a
// wrong candidate address is rejected and consumes its
// counter, so the same datagram relayed in from the
// candidate address is a replay; a fresh response from
// the candidate migrates.
func TestPathRespWrongCandidateConsumed(t *testing.T) {
	s, conn, nonce, candidate, wrong :=
		pathRespSession(t)
	defer conn.Close()
	restorePerIP(t, netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("127.0.0.2"))

	seq := uint64(udpPATHRESP)<<56 | 1
	pkt := sealPaddedControlDatagram(s, udpPATHRESP, 1,
		nonce)
	s.handleMigration(udpEvent{pkt: pkt, addr: wrong},
		udpPATHRESP, seq, pkt[25:])
	if s.clientIP != netip.MustParseAddr("127.0.0.1") ||
		s.candidateAddr == nil {
		t.Fatal("wrong-candidate PATHRESP moved the peer")
	}
	s.handleMigration(
		udpEvent{pkt: pkt, addr: candidate},
		udpPATHRESP, seq, pkt[25:])
	if s.clientIP != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("relayed PATHRESP copy migrated the peer")
	}

	seq = uint64(udpPATHRESP)<<56 | 2
	pkt = sealPaddedControlDatagram(s, udpPATHRESP, 2,
		nonce)
	s.handleMigration(
		udpEvent{pkt: pkt, addr: candidate},
		udpPATHRESP, seq, pkt[25:])
	if s.clientIP != netip.MustParseAddr("127.0.0.2") ||
		s.candidateAddr != nil {
		t.Fatal("fresh candidate PATHRESP did not migrate")
	}
}

// A PATHRESP answering the standing challenge from the
// established peer address likewise consumes its
// counter, so relaying that datagram in from the
// candidate address cannot prove the candidate path.
func TestPathRespFromPeerConsumed(t *testing.T) {
	s, conn, nonce, candidate, _ := pathRespSession(t)
	defer conn.Close()
	restorePerIP(t, netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("127.0.0.2"))

	seq := uint64(udpPATHRESP)<<56 | 1
	pkt := sealPaddedControlDatagram(s, udpPATHRESP, 1,
		nonce)
	s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
	if s.lastCtrlSeq[udpPATHRESP] != 1 {
		t.Fatal("peer PATHRESP counter not consumed")
	}
	s.handleMigration(
		udpEvent{pkt: pkt, addr: candidate},
		udpPATHRESP, seq, pkt[25:])
	if s.clientIP != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("relayed peer PATHRESP migrated the peer")
	}

	seq = uint64(udpPATHRESP)<<56 | 2
	pkt = sealPaddedControlDatagram(s, udpPATHRESP, 2,
		nonce)
	s.handleMigration(
		udpEvent{pkt: pkt, addr: candidate},
		udpPATHRESP, seq, pkt[25:])
	if s.clientIP != netip.MustParseAddr("127.0.0.2") {
		t.Fatal("fresh candidate PATHRESP did not migrate")
	}
}

// A destination refused by policy as an address
// literal, or as an invalid hostname, burns no dial
// rate allowance, since no resolution or dial work
// happens. The per-address half of a charge whose
// global half is refused is refunded as well.
func TestBlockedLiteralDialBurnsNoRate(t *testing.T) {
	oldBlock := cfg.blockPrivate
	cfg.blockPrivate = true
	defer func() { cfg.blockPrivate = oldBlock }()

	clientIP := netip.MustParseAddr("192.0.2.55")
	key := ipKey(clientIP)
	dialBuckets.mu.Lock()
	delete(dialBuckets.m, key)
	dialBuckets.mu.Unlock()
	tokens := func() float64 {
		dialBuckets.mu.Lock()
		defer dialBuckets.mu.Unlock()
		if b, ok := dialBuckets.m[key]; ok {
			return b.tokens
		}
		return -1
	}

	if _, err := dialTarget("test", clientIP,
		"127.0.0.1", 443); !errors.Is(err, errBlocked) {
		t.Fatalf("blocked literal err = %v", err)
	}
	if got := tokens(); got != -1 {
		t.Fatalf("blocked literal charged dial bucket: %v", got)
	}
	if _, err := dialTarget("test", clientIP,
		"bad..name", 443); err == nil {
		t.Fatal("invalid hostname accepted")
	}
	if got := tokens(); got != -1 {
		t.Fatalf("invalid hostname charged dial bucket: %v", got)
	}

	// Global refusal refunds the per-address charge.
	dialGlobalBucket.mu.Lock()
	savedGlobal := dialGlobalBucket.m["global"]
	dialGlobalBucket.m["global"] = &bucket{
		tokens: 0, last: time.Now()}
	dialGlobalBucket.mu.Unlock()
	defer func() {
		dialGlobalBucket.mu.Lock()
		if savedGlobal == nil {
			delete(dialGlobalBucket.m, "global")
		} else {
			dialGlobalBucket.m["global"] = savedGlobal
		}
		dialGlobalBucket.mu.Unlock()
	}()
	if checkDialRate(clientIP) {
		t.Fatal("dial rate allowed past global bucket")
	}
	if got := tokens(); got != dialBuckets.burst {
		t.Fatalf("per-address tokens = %v, want "+
			"refunded burst %v", got, dialBuckets.burst)
	}
}
