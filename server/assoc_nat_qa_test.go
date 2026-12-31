package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Destination spellings that name one socket share one
// NAT entry: IPv4, IPv4-mapped IPv6, and domain-form IP
// literals, and domain names differing only in case or
// a trailing root dot. Aliases must not each reserve a
// destination slot or a global target charge.
func TestNATDestAliasCanonical(t *testing.T) {
	nt := &natTable{
		dests:    map[string]*natDest{},
		clientIP: netip.MustParseAddr("127.0.0.1"),
		maxData:  1218,
		bucket: &tokenBucket{tokens: 1e9,
			last: time.Now(), rate: 1, burst: 1e9},
		send: func([]byte, []byte) bool { return true },
	}
	ipDest := &natDest{ready: true,
		wq: make(chan []byte, 8), done: make(chan struct{})}
	nt.dests[natDestKey("192.0.2.1", 53)] = ipDest
	nameDest := &natDest{ready: true,
		wq: make(chan []byte, 8), done: make(chan struct{})}
	nt.dests[natDestKey("example.com", 53)] = nameDest

	before := globalTargets.Load()
	mapped := []byte{4}
	mapped = append(mapped,
		net.ParseIP("::ffff:192.0.2.1").To16()...)
	mapped = binary.BigEndian.AppendUint16(mapped, 53)
	domainForm := append([]byte{3, 9},
		[]byte("192.0.2.1")...)
	domainForm = binary.BigEndian.AppendUint16(
		domainForm, 53)
	for _, addr := range [][]byte{
		encodeAddr(netip.MustParseAddr("192.0.2.1"), 53),
		mapped,
		domainForm,
	} {
		nt.handle(append(append([]byte{}, addr...),
			'x'))
	}
	if len(nt.dests) != 2 {
		t.Fatalf("alias spellings created %d entries, "+
			"want 2", len(nt.dests))
	}
	if got := globalTargets.Load(); got != before {
		t.Fatalf("alias spellings charged global "+
			"targets %d -> %d", before, got)
	}
	for i := 0; i < 3; i++ {
		select {
		case <-ipDest.wq:
		default:
			t.Fatalf("alias datagram %d not queued to "+
				"the shared destination", i)
		}
	}
	for _, name := range []string{
		"example.com", "EXAMPLE.COM", "Example.Com.",
	} {
		addr := append([]byte{3, byte(len(name))},
			name...)
		addr = binary.BigEndian.AppendUint16(addr, 53)
		nt.handle(append(addr, 'y'))
	}
	if len(nt.dests) != 2 {
		t.Fatalf("domain spellings created %d entries, "+
			"want 2", len(nt.dests))
	}
	for i := 0; i < 3; i++ {
		select {
		case <-nameDest.wq:
		default:
			t.Fatalf("domain datagram %d not queued to "+
				"the shared destination", i)
		}
	}
}

// The NAT read deadline is the expiry instant, last use
// plus 120 seconds: a destination idle past it is
// removed promptly, and traffic during the window
// moves the deadline instead of the destination
// expiring under it.
func TestNATExpiryDeadline(t *testing.T) {
	server, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer server.Close()
	nt := &natTable{
		dests:    map[string]*natDest{},
		clientIP: netip.MustParseAddr("127.0.0.1"),
		maxData:  1218,
		bucket: &tokenBucket{tokens: 1e9,
			last: time.Now(), rate: 1, burst: 1e9},
		send: func([]byte, []byte) bool { return true },
	}
	d := &natDest{
		conn: server,
		ip:   netip.MustParseAddr("192.0.2.1"), port: 53,
		done: make(chan struct{}),
	}
	d.lastUse.Store(time.Now().Add(-119 * time.Second).UnixNano())
	nt.dests["k"] = d
	globalTargets.Add(1)
	go nt.pumpDest("k", d)
	deadline := time.Now().Add(4 * time.Second)
	for {
		nt.mu.Lock()
		_, present := nt.dests["k"]
		nt.mu.Unlock()
		if !present {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle destination not expired at " +
				"lastUse+120s")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Outbound traffic refreshes last use during the
	// read; the destination survives past the original
	// deadline.
	server2, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer server2.Close()
	d2 := &natDest{
		conn: server2,
		ip:   netip.MustParseAddr("192.0.2.1"), port: 53,
		done: make(chan struct{}),
	}
	d2.lastUse.Store(time.Now().Add(-118 * time.Second).UnixNano())
	nt.dests["k2"] = d2
	globalTargets.Add(1)
	go nt.pumpDest("k2", d2)
	time.Sleep(300 * time.Millisecond)
	d2.lastUse.Store(time.Now().UnixNano())
	time.Sleep(2200 * time.Millisecond)
	nt.mu.Lock()
	_, present := nt.dests["k2"]
	nt.mu.Unlock()
	if !present {
		t.Fatal("refreshed destination expired at the " +
			"original deadline")
	}
	nt.removeDest("k2", d2)
}

// A consumed cookie replayed beside a valid ticket
// establishes on the ticket's terms but does not lift
// the amplification cap again; the presentation that
// consumes the cookie validates.
func TestConsumedCookieTicketAmp(t *testing.T) {
	psk := testPSK(0x61)
	oldPSKs, oldMux := cfg.psks, cfg.muxOn
	oldTicket, oldCookie, oldBucket := ticketKey,
		cookieKey, udpGlobalBucket
	cfg.psks = [][]byte{psk}
	cfg.muxOn = true
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	udpGlobalBucket = nil
	defer func() {
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		ticketKey, cookieKey, udpGlobalBucket =
			oldTicket, oldCookie, oldBucket
	}()

	// A seed whose ephemeral passes the low-order check
	// the RETRY path requires.
	var hello []byte
	for seed := byte(0x71); ; seed++ {
		hello = makeTestHelloSeed(psk, transportUDP,
			modeUDPMux, commonPadMin, seed)
		if validateClientEph(hello[23:55]) {
			break
		}
		if seed == 0xff {
			t.Fatal("no usable hello seed")
		}
	}
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x60 + i)
	}
	server := &captureWriter{}
	clientAddr := &net.UDPAddr{
		IP: net.ParseIP("127.0.0.1"), Port: 54322}
	target := []byte{}
	pkt0 := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 0, target, commonHelloMin+10, nil)
	handleUDPHello(server, clientAddr, pkt0)
	retry := server.at(t, 0)
	if retry[16] != udpRETRY {
		t.Fatal("first hello did not earn a RETRY")
	}
	expiry := binary.BigEndian.Uint32(retry[25:29])
	cookie := retry[29:61]

	// The cookie-retry hello also carries a valid
	// ticket; nonce and ephemeral are unchanged, so
	// the cookie still binds.
	helloC := append([]byte(nil), hello[:len(hello)-16]...)
	copy(helloC[55:79], makeTicket(psk,
		netip.MustParseAddr("127.0.0.1"), modeUDPMux))
	tag := hmacSHA256(psk,
		[]byte("specter-v4 client-hello"), helloC)[:16]
	ticketHello := append(helloC, tag...)
	tail := make([]byte, 0, 36)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], expiry)
	tail = append(tail, eb[:]...)
	tail = append(tail, cookie...)
	pkt1 := buildUDPHelloPkt(t, psk, ticketHello, sid,
		modeUDPMux, 1, target, commonHelloMax, tail)

	closeSession := func() *udpSession {
		udpMu.Lock()
		s := udpSessions[string(sid)]
		udpMu.Unlock()
		if s == nil {
			t.Fatal("session not registered")
		}
		validated, cookieValid := s.validated, s.cookieValid
		s.close()
		select {
		case <-s.runDone:
		case <-time.After(5 * time.Second):
			t.Fatal("session actor did not exit")
		}
		return &udpSession{validated: validated,
			cookieValid: cookieValid}
	}

	handleUDPHello(server, clientAddr, pkt1)
	first := closeSession()
	if !first.validated || !first.cookieValid {
		t.Fatalf("consuming presentation validated=%v "+
			"cookieValid=%v, want both true",
			first.validated, first.cookieValid)
	}

	// Replay the consumed cookie beside the valid
	// ticket: the session establishes, inside the cap.
	handleUDPHello(server, clientAddr, pkt1)
	second := closeSession()
	if second.validated || second.cookieValid {
		t.Fatalf("consumed cookie replay validated=%v "+
			"cookieValid=%v, want both false",
			second.validated, second.cookieValid)
	}
}

// ASSOCIATE datagrams consumed as migration triggers
// are stashed and delivered once, in order, after
// PATHRESP proves the candidate; a replay from the new
// peer forwards nothing twice.
func TestUDPDGMigrationStash(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.mode = modeUDPDgram
	s.nat = &natTable{
		dests:    map[string]*natDest{},
		clientIP: s.clientIP,
		maxData:  1218,
		bucket: &tokenBucket{tokens: 1e9,
			last: time.Now(), rate: 1, burst: 1e9},
		send: func([]byte, []byte) bool { return true },
	}
	dest := &natDest{ready: true,
		wq: make(chan []byte, 8), done: make(chan struct{})}
	s.nat.dests[natDestKey("192.0.2.1", 53)] = dest
	candidate := &net.UDPAddr{
		IP: net.ParseIP("127.0.0.2"), Port: 10}
	newIP := netip.MustParseAddr("127.0.0.2")
	udpMu.Lock()
	savedOld := udpPerIP[ipKey(s.countedIP)]
	savedNew := udpPerIP[ipKey(newIP)]
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		udpPerIP[ipKey(s.countedIP)] = savedOld
		if savedNew == 0 {
			delete(udpPerIP, ipKey(newIP))
		} else {
			udpPerIP[ipKey(newIP)] = savedNew
		}
		udpMu.Unlock()
	}()

	addr := encodeAddr(netip.MustParseAddr("192.0.2.1"), 53)
	trigger := func(counter uint64, fill byte) []byte {
		data := append(append([]byte{}, addr...),
			bytes.Repeat([]byte{fill}, 100)...)
		seq := uint64(udpUDPDG)<<56 | counter
		return sealClientDatagram(s, udpUDPDG, seq, data)
	}
	pkt1 := trigger(1, 'a')
	s.handleDatagram(udpEvent{pkt: pkt1, addr: candidate})
	if s.candidateAddr == nil ||
		len(s.candidateUDPDG) != 1 {
		t.Fatalf("trigger not stashed: candidate=%v "+
			"stash=%d", s.candidateAddr,
			len(s.candidateUDPDG))
	}
	select {
	case payload := <-dest.wq:
		t.Fatalf("trigger forwarded before proof: %q",
			payload)
	default:
	}
	// A second datagram inside the challenge spacing
	// is suppressed and consumed; it stashes too.
	s.handleDatagram(udpEvent{
		pkt: trigger(2, 'b'), addr: candidate})
	if len(s.candidateUDPDG) != 2 {
		t.Fatalf("suppressed datagram not stashed: %d",
			len(s.candidateUDPDG))
	}

	seq := uint64(udpPATHRESP)<<56 | 1
	resp := sealClientDatagram(s, udpPATHRESP, seq,
		s.candidateNonce)
	s.handleMigration(udpEvent{pkt: resp, addr: candidate},
		udpPATHRESP, seq, resp[25:])
	if s.clientIP != newIP {
		t.Fatalf("migration did not complete: %v",
			s.clientIP)
	}
	if len(s.candidateUDPDG) != 0 {
		t.Fatal("stash not drained after PATHRESP")
	}
	for _, want := range []byte{'a', 'b'} {
		select {
		case payload := <-dest.wq:
			if len(payload) != 100 || payload[0] != want {
				t.Fatalf("stashed payload %q, want "+
					"100 bytes of %q", payload, want)
			}
		default:
			t.Fatalf("stashed datagram %q not delivered",
				want)
		}
	}
	// Replay of the trigger from the proven peer
	// forwards nothing twice.
	s.handleDatagram(udpEvent{pkt: pkt1, addr: candidate})
	select {
	case payload := <-dest.wq:
		t.Fatalf("replayed trigger forwarded: %q", payload)
	default:
	}
}

// Invalid UTF-8 anywhere in the server config file is
// fatal, including inside a value an environment
// override makes inert; a lone surrogate escape is an
// invalid value that an override preserves.
func TestServerConfigInvalidUTF8(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"SPECTER_PSK": testPSKHex}

	path := filepath.Join(dir, "config.json")
	// Invalid UTF-8 inside a string value is an
	// invalid value: fatal when effective, preserved
	// byte for byte when an override masks it.
	body := append([]byte(`{"psk_file":"/tmp/`),
		0xff)
	body = append(body, []byte(`"}`)...)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, path, nil, nil); err == nil {
		t.Fatal("effective invalid-UTF-8 psk_file accepted")
	}
	if _, err := parseTestConfig(t, path, nil, env); err != nil {
		t.Fatalf("overridden invalid-UTF-8 value "+
			"refused: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte{0xff}) {
		t.Fatalf("invalid UTF-8 not preserved: %q, %v",
			data, err)
	}

	body = []byte(`{"psk_file":"/tmp/\ud800"}`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, path, nil, env); err != nil {
		t.Fatalf("overridden lone-surrogate value "+
			"refused: %v", err)
	}

	// Invalid bytes outside a string are a syntax
	// error, fatal even when the key is overridden.
	body = append([]byte(`{"psk_file":`), 0xff)
	body = append(body, '}')
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, path, nil, env); err == nil {
		t.Fatal("invalid UTF-8 outside a string accepted")
	}
}

// Overlayfs is an unverifiable ACL class, judged before
// any NFSv4 presence check; the presence verdict's
// unsupported-interface answer is reserved for mapped
// filesystems that can carry an NFSv4 ACL.
func TestOverlayACLClassUnverifiable(t *testing.T) {
	if got := fsACLClass(0x794C7630); got !=
		fsACLUnverifiable {
		t.Fatalf("overlayfs class = %d, want unverifiable",
			got)
	}
	if got := fsACLClass(0x00C36400); got != fsACLMapped {
		t.Fatalf("CephFS class = %d, want mapped", got)
	}
}

// Idle expiry refreshes only when a datagram reaches
// the wire, in either direction: a datagram dropped
// for a full queue, pacing, or size, queued then
// dropped past the queue-age bound, or a reply that
// cannot be queued, does not keep the destination
// alive past the client's routing entry. Queue
// acceptance alone refreshes nothing.
func TestNATRefreshOnlySent(t *testing.T) {
	addr := encodeAddr(netip.MustParseAddr("192.0.2.1"),
		53)
	data := append(append([]byte{}, addr...), 'x')
	old := time.Now().Add(-100 * time.Second).UnixNano()
	newTable := func(bucket *tokenBucket) *natTable {
		return &natTable{
			dests:    map[string]*natDest{},
			clientIP: netip.MustParseAddr("127.0.0.1"),
			maxData:  1218,
			bucket:   bucket,
			send:     func([]byte, []byte) bool { return true },
		}
	}
	fullBucket := func() *tokenBucket {
		return &tokenBucket{tokens: 1e9,
			last: time.Now(), rate: 1, burst: 1e9}
	}

	// Write queue full: no refresh. Queued: still no
	// refresh until the wire write; queued past the
	// age bound: dropped, refunded, no refresh.
	nt := newTable(fullBucket())
	sink, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer sink.Close()
	destConn, err := net.DialUDP("udp", nil,
		sink.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("udp dial unavailable: %v", err)
	}
	defer destConn.Close()
	d := &natDest{ready: true, conn: destConn,
		wq: make(chan []byte, 1), done: make(chan struct{})}
	d.wq <- []byte("filler")
	d.lastUse.Store(old)
	nt.dests[natDestKey("192.0.2.1", 53)] = d
	nt.handle(data)
	if d.lastUse.Load() != old {
		t.Fatal("write-queue drop refreshed destination")
	}
	<-d.wq
	nt.handle(data)
	if d.lastUse.Load() != old {
		t.Fatal("queued datagram refreshed before wire")
	}
	// Age the queued datagram past the bound: the
	// writer drops it and refunds its charge.
	d.wqCustody[0].queuedAt = time.Now().
		Add(-natQueueMaxAge - time.Second)
	tokensOf := func() float64 {
		nt.bucket.mu.Lock()
		defer nt.bucket.mu.Unlock()
		return nt.bucket.tokens
	}
	tokensBefore := tokensOf()
	go nt.writeDest(d)
	deadline := time.Now().Add(2 * time.Second)
	for tokensOf() <= tokensBefore &&
		time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tokensOf() <= tokensBefore {
		t.Fatal("aged datagram charge not refunded")
	}
	if d.lastUse.Load() != old {
		t.Fatal("aged datagram refreshed destination")
	}
	_ = sink.SetReadDeadline(
		time.Now().Add(100 * time.Millisecond))
	if _, _, err := sink.ReadFromUDP(
		make([]byte, 64)); err == nil {
		t.Fatal("aged datagram reached the wire")
	}
	// A fresh datagram refreshes at its wire write.
	nt.handle(data)
	deadline = time.Now().Add(2 * time.Second)
	for d.lastUse.Load() <= old &&
		time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if d.lastUse.Load() <= old {
		t.Fatal("sent datagram did not refresh")
	}
	d.stop()

	// Pending full: no refresh. Pending queued: no
	// refresh until it is sent.
	nt = newTable(fullBucket())
	d = &natDest{done: make(chan struct{}),
		pending: make([][]byte, 8)}
	d.lastUse.Store(old)
	nt.dests[natDestKey("192.0.2.1", 53)] = d
	nt.handle(data)
	if d.lastUse.Load() != old {
		t.Fatal("pending drop refreshed destination")
	}
	d.pending = d.pending[:7]
	nt.handle(data)
	if d.lastUse.Load() != old {
		t.Fatal("pending datagram refreshed before wire")
	}

	// Pacing drop and dead destination: no refresh.
	nt = newTable(&tokenBucket{tokens: 0,
		last: time.Now(), rate: 1, burst: 1})
	d = &natDest{ready: true,
		wq: make(chan []byte, 1), done: make(chan struct{})}
	d.lastUse.Store(old)
	nt.dests[natDestKey("192.0.2.1", 53)] = d
	nt.handle(data)
	if d.lastUse.Load() != old {
		t.Fatal("pacing drop refreshed destination")
	}
	nt = newTable(fullBucket())
	d = &natDest{ready: true, dead: true,
		wq: make(chan []byte, 1), done: make(chan struct{})}
	d.lastUse.Store(old)
	nt.dests[natDestKey("192.0.2.1", 53)] = d
	nt.handle(data)
	if d.lastUse.Load() != old {
		t.Fatal("dead destination refreshed")
	}

	// Replies: unqueued and oversize replies do not
	// refresh; a sent reply does, at its commit.
	conn, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer conn.Close()
	sender, err := net.DialUDP("udp", nil,
		conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("udp dial unavailable: %v", err)
	}
	defer sender.Close()
	var queueReply atomic.Bool
	nt = newTable(fullBucket())
	nt.maxData = 16
	nt.send = func([]byte, []byte) bool {
		return queueReply.Load()
	}
	d = &natDest{
		conn: conn,
		ip:   netip.MustParseAddr("192.0.2.1"), port: 53,
		done: make(chan struct{}),
	}
	d.lastUse.Store(old)
	nt.dests["k"] = d
	globalTargets.Add(1)
	go nt.pumpDest("k", d)
	defer nt.removeDest("k", d)
	reply := func(payload []byte) {
		t.Helper()
		if _, err := sender.Write(payload); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	reply([]byte("x"))
	if d.lastUse.Load() != old {
		t.Fatal("unqueued reply refreshed destination")
	}
	queueReply.Store(true)
	reply(bytes.Repeat([]byte("y"), 20))
	if d.lastUse.Load() != old {
		t.Fatal("oversize reply refreshed destination")
	}
	reply([]byte("x"))
	if d.lastUse.Load() <= old {
		t.Fatal("sent reply did not refresh")
	}
}

// Suppressed migration triggers mark their sequences
// seen through the same bounded window as peer
// datagrams: thousands of them cannot grow the seen
// set without bound, and the stash itself stays
// capped.
func TestStashDgramSeenPruneBound(t *testing.T) {
	s := &udpSession{}
	for counter := uint64(1); counter <= 5000; counter++ {
		seq := uint64(udpUDPDG)<<56 | counter
		s.stashCandidateUDPDG(seq, []byte{1}, true)
	}
	if len(s.candidateUDPDG) != 8 {
		t.Fatalf("stash holds %d, want cap 8",
			len(s.candidateUDPDG))
	}
	if len(s.dgramSeen) > 2049 {
		t.Fatalf("seen set holds %d after 5000 "+
			"suppressed triggers, want bounded",
			len(s.dgramSeen))
	}
	if s.dgramSeen[uint64(udpUDPDG)<<56|1] {
		t.Fatal("oldest sequence not pruned")
	}
	if !s.dgramSeen[uint64(udpUDPDG)<<56|5000] {
		t.Fatal("newest sequence not recorded seen")
	}
	if want := uint64(udpUDPDG)<<56 | 5000; s.dgramMaxSeq != want {
		t.Fatalf("dgramMaxSeq = %x, want %x",
			s.dgramMaxSeq, want)
	}
}

// Stashed datagrams keep their order against a
// stashed RST: only datagrams that preceded the close
// are forwarded when the candidate path is proven,
// and one stashed after it forwards nothing. The
// destination write queue is full, so each forwarded
// datagram is counted by its queue drop; the close
// itself still applies.
func TestMigrationStashRSTOrder(t *testing.T) {
	run := func(t *testing.T, ackFirst bool) uint64 {
		t.Helper()
		s, conn := testUDPSession(t)
		defer conn.Close()
		s.mode = modeUDPDgram
		s.nat = &natTable{
			dests:    map[string]*natDest{},
			clientIP: s.clientIP,
			maxData:  1218,
			bucket: &tokenBucket{tokens: 1e9,
				last: time.Now(), rate: 1, burst: 1e9},
			send: func([]byte, []byte) bool { return true },
		}
		dest := &natDest{ready: true,
			wq:   make(chan []byte, 32),
			done: make(chan struct{})}
		for i := 0; i < 32; i++ {
			dest.wq <- []byte("filler")
		}
		s.nat.dests[natDestKey("192.0.2.1", 53)] = dest
		globalTargets.Add(1)
		candidate := &net.UDPAddr{
			IP: net.ParseIP("127.0.0.2"), Port: 10}
		newIP := netip.MustParseAddr("127.0.0.2")
		udpMu.Lock()
		savedOld := udpPerIP[ipKey(s.countedIP)]
		savedNew := udpPerIP[ipKey(newIP)]
		udpMu.Unlock()
		defer func() {
			udpMu.Lock()
			if savedOld == 0 {
				delete(udpPerIP, ipKey(s.countedIP))
			} else {
				udpPerIP[ipKey(s.countedIP)] = savedOld
			}
			if savedNew == 0 {
				delete(udpPerIP, ipKey(newIP))
			} else {
				udpPerIP[ipKey(newIP)] = savedNew
			}
			udpMu.Unlock()
		}()
		addr := encodeAddr(
			netip.MustParseAddr("192.0.2.1"), 53)
		dg := func(counter uint64, fill byte) []byte {
			data := append(append([]byte{}, addr...),
				bytes.Repeat([]byte{fill}, 100)...)
			seq := uint64(udpUDPDG)<<56 | counter
			return sealClientDatagram(s, udpUDPDG,
				seq, data)
		}
		if ackFirst {
			seq := uint64(udpACK)<<56 | 1
			pkt := sealClientDatagram(s, udpACK, seq,
				make([]byte, 24))
			s.handleDatagram(udpEvent{
				pkt: pkt, addr: candidate})
		} else {
			s.handleDatagram(udpEvent{
				pkt: dg(1, 'a'), addr: candidate})
		}
		if s.candidateAddr == nil {
			t.Fatal("trigger earned no candidate")
		}
		rstSeq := uint64(udpRST)<<56 | 2
		rst := sealClientDatagram(s, udpRST, rstSeq,
			[]byte{1})
		s.handleMigration(udpEvent{
			pkt: rst, addr: candidate},
			udpRST, rstSeq, rst[25:])
		if !s.candidateRST {
			t.Fatal("suppressed RST not stashed")
		}
		s.handleDatagram(udpEvent{
			pkt: dg(3, 'b'), addr: candidate})
		statsMu.Lock()
		before := stats["assoc_write_queue_drop"]
		statsMu.Unlock()
		respSeq := uint64(udpPATHRESP)<<56 | 1
		resp := sealClientDatagram(s, udpPATHRESP,
			respSeq, s.candidateNonce)
		s.handleMigration(udpEvent{
			pkt: resp, addr: candidate},
			udpPATHRESP, respSeq, resp[25:])
		if !s.closedFlag.Load() {
			t.Fatal("stashed RST not applied")
		}
		if len(s.candidateUDPDG) != 0 || s.candidateRST {
			t.Fatal("stash not cleared after migration")
		}
		statsMu.Lock()
		defer statsMu.Unlock()
		return stats["assoc_write_queue_drop"] - before
	}
	if got := run(t, true); got != 0 {
		t.Fatalf("datagram stashed after RST forwarded "+
			"%d times, want 0", got)
	}
	if got := run(t, false); got != 1 {
		t.Fatalf("datagrams around RST forwarded %d, "+
			"want only the one before it", got)
	}
}
