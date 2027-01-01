package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// applyStash proves candidate B's path with a PATHRESP
// carrying the standing nonce.
func applyStash(t *testing.T, s *udpSession,
	cand *net.UDPAddr) {
	t.Helper()
	respSeq := uint64(udpPATHRESP)<<56 | 1
	resp := sealClientDatagram(s, udpPATHRESP, respSeq,
		s.candidateNonce)
	s.handleMigration(udpEvent{pkt: resp, addr: cand},
		udpPATHRESP, respSeq, resp[25:])
}

// waitNATClosed waits for a draining table's deferred
// close to land, so no setup or writer goroutine
// outlives the test into restored globals.
func waitNATClosed(t *testing.T, nt *natTable) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		nt.mu.Lock()
		closed := nt.closed
		nt.mu.Unlock()
		if closed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("NAT table did not close after drain")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readListener(t *testing.T, listener *net.UDPConn,
	timeout time.Duration) ([]byte, error) {
	t.Helper()
	_ = listener.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// ASSOCIATE datagrams stashed ahead of a stashed RST
// forward when PATHRESP proves the candidate, even
// though the RST closes the session in the same step:
// the NAT table drains destination setup and queued
// writes before closing instead of refunding them.
// Datagrams stashed after the RST forward nothing.
// Both a ready destination and one created by the
// stashed datagram itself are covered.
func TestStashedPreRSTForwardedBeforeClose(t *testing.T) {
	cand := &net.UDPAddr{IP: net.ParseIP("127.0.0.3"),
		Port: 10}

	// Ready destination.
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
		createdAt: time.Now(),
		wq:        make(chan []byte, 8),
		done:      make(chan struct{})}
	s.nat.dests[natDestKey("192.0.2.1", 53)] = dest
	globalTargets.Add(1)
	go s.nat.writeDest(dest)
	addr := encodeAddr(netip.MustParseAddr("192.0.2.1"), 53)
	pre := append(append([]byte{}, addr...), "pre-rst"...)
	post := append(append([]byte{}, addr...), "post-rst"...)
	s.candidateAddr = cand
	s.candidateNonce = make([]byte, 16)
	s.candidateExpiry = time.Now().Add(10 * time.Second)
	s.candidateUDPDG = [][]byte{pre, post}
	s.candidateRST = true
	s.candidateRSTStash = 1
	applyStash(t, s, cand)
	if !s.closedFlag.Load() {
		t.Fatal("stashed RST not applied on proof")
	}
	got, err := readListener(t, listener, 2*time.Second)
	if err != nil {
		t.Fatalf("pre-RST datagram not forwarded: %v", err)
	}
	if string(got) != "pre-rst" {
		t.Fatalf("forwarded payload %q, want pre-rst", got)
	}
	if got, err := readListener(t, listener,
		300*time.Millisecond); err == nil {
		t.Fatalf("post-RST datagram forwarded: %q", got)
	}
	waitNATClosed(t, s.nat)

	// New destination: setup runs during the drain,
	// after the session has closed.
	oldBlock := cfg.blockPrivate
	cfg.blockPrivate = false
	defer func() { cfg.blockPrivate = oldBlock }()
	s2, conn2 := regressMigSession(t)
	defer conn2.Close()
	s2.conn = &captureWriter{}
	s2.mode = modeUDPDgram
	s2.nat = &natTable{
		dests:    map[string]*natDest{},
		clientIP: s2.clientIP,
		maxData:  1218,
		bucket:   regressBucket(),
		send:     func([]byte, []byte) bool { return true },
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	addr2 := encodeAddr(netip.MustParseAddr("127.0.0.1"),
		port)
	pre2 := append(append([]byte{}, addr2...), "new-dest"...)
	post2 := append(append([]byte{}, addr2...), "after"...)
	s2.candidateAddr = cand
	s2.candidateNonce = make([]byte, 16)
	s2.candidateExpiry = time.Now().Add(10 * time.Second)
	s2.candidateUDPDG = [][]byte{pre2, post2}
	s2.candidateRST = true
	s2.candidateRSTStash = 1
	applyStash(t, s2, cand)
	if !s2.closedFlag.Load() {
		t.Fatal("stashed RST not applied on proof (new dest)")
	}
	got, err = readListener(t, listener, 3*time.Second)
	if err != nil {
		t.Fatalf("pre-RST datagram to new destination "+
			"not forwarded: %v", err)
	}
	if string(got) != "new-dest" {
		t.Fatalf("forwarded payload %q, want new-dest", got)
	}
	if got, err := readListener(t, listener,
		300*time.Millisecond); err == nil {
		t.Fatalf("post-RST datagram forwarded: %q", got)
	}
	waitNATClosed(t, s2.nat)
}

// A deferred challenge the global/control buckets drop
// at promotion is re-sent on the tick once they
// refill, under the same spacing and try cap: the
// suppressed RST/ASSOCIATE triggers were consumed at
// promotion and the peer never re-presents them, so
// without the retry the migration and its stash would
// be lost. PATHRESP then applies the stash.
func TestBucketDroppedChallengeRetriedOnTick(t *testing.T) {
	oldGlobal, oldControl := udpGlobalBucket, udpControlBucket
	drained := func() *tokenBucket {
		return &tokenBucket{tokens: 0, last: time.Now(),
			rate: 1, burst: 1e6}
	}
	udpGlobalBucket = drained()
	udpControlBucket = drained()
	defer func() {
		udpGlobalBucket, udpControlBucket = oldGlobal, oldControl
	}()

	s, conn := regressMigSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.mode = modeUDPDgram
	s.nat = &natTable{
		dests:    map[string]*natDest{},
		clientIP: s.clientIP,
		maxData:  1218,
		bucket:   regressBucket(),
		send:     func([]byte, []byte) bool { return true },
	}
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
		createdAt: time.Now(),
		wq:        make(chan []byte, 8),
		done:      make(chan struct{})}
	s.nat.dests[natDestKey("192.0.2.1", 53)] = dest
	globalTargets.Add(1)
	go s.nat.writeDest(dest)

	candA := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"),
		Port: 10}
	candB := &net.UDPAddr{IP: net.ParseIP("127.0.0.3"),
		Port: 10}
	addr := encodeAddr(netip.MustParseAddr("192.0.2.1"), 53)
	dgData := append(append([]byte{}, addr...),
		make([]byte, 100)...)
	dgData[len(dgData)-1] = 'b'
	expires := time.Now().Add(20 * time.Second)
	s.candidateAddr = candA
	s.candidateNonce = make([]byte, 16)
	s.candidateExpiry = time.Now().Add(-time.Second)
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	s.migSuppressed = []migSuppressedTrigger{
		{typ: udpUDPDG, seq: uint64(udpUDPDG)<<56 | 5,
			addr: candB, data: dgData, pktLen: 200,
			expires: expires},
		{typ: udpRST, seq: uint64(udpRST)<<56 | 7,
			addr: candB, data: []byte{0}, pktLen: 200,
			expires: expires},
	}

	challenges := func() int {
		capture.mu.Lock()
		defer capture.mu.Unlock()
		n := 0
		for _, pkt := range capture.pkts {
			if len(pkt) > 16 && pkt[16] == udpCHALLENGE {
				n++
			}
		}
		return n
	}

	// Promotion consumes and stashes the triggers, but
	// the drained buckets drop the challenge.
	s.tick()
	if s.candidateAddr == nil ||
		migAddrKey(s.candidateAddr) != migAddrKey(candB) {
		t.Fatalf("candidate after promotion = %v, want B",
			s.candidateAddr)
	}
	if len(s.candidateUDPDG) != 1 || !s.candidateRST {
		t.Fatal("promotion did not stash the triggers")
	}
	if challenges() != 0 {
		t.Fatal("challenge sent through drained buckets")
	}
	if s.challengeTries != 1 {
		t.Fatalf("tries = %d, want 1", s.challengeTries)
	}

	// Inside the spacing no retry goes out even with
	// refilled buckets.
	for _, bucket := range []*tokenBucket{
		udpGlobalBucket, udpControlBucket} {
		bucket.mu.Lock()
		bucket.tokens = 1e6
		bucket.last = time.Now()
		bucket.mu.Unlock()
	}
	s.tick()
	if challenges() != 0 {
		t.Fatal("challenge re-sent inside the spacing")
	}

	// Past the spacing the tick re-sends it, same
	// candidate, and PATHRESP applies the stash.
	s.lastChallenge = time.Now().Add(-2 * time.Second)
	s.tick()
	if challenges() != 1 {
		t.Fatalf("challenges after refill tick = %d, want 1",
			challenges())
	}
	if s.challengeTries != 2 {
		t.Fatalf("tries = %d, want 2", s.challengeTries)
	}
	applyStash(t, s, candB)
	if !s.closedFlag.Load() {
		t.Fatal("stashed RST not applied after retry")
	}
	got, err := readListener(t, listener, 2*time.Second)
	if err != nil {
		t.Fatalf("stashed datagram not forwarded: %v", err)
	}
	if len(got) != 100 || got[99] != 'b' {
		t.Fatalf("forwarded payload %q", got)
	}
	waitNATClosed(t, s.nat)
}

// The destination write deadline never runs past the
// queue-age bound from queue acceptance, so a write
// cannot refresh the destination beyond the margin
// the client's routing entry allows.
func TestNATWriteDeadlineCappedAtQueueAge(t *testing.T) {
	now := time.Now()
	fresh := &natCharge{queuedAt: now}
	if got := natWriteDeadline(fresh, now); !got.Equal(
		now.Add(2 * time.Second)) {
		t.Fatalf("fresh deadline %v, want now+2s", got)
	}
	aged := &natCharge{
		queuedAt: now.Add(-natQueueMaxAge + time.Second)}
	if got := natWriteDeadline(aged, now); !got.Equal(
		aged.queuedAt.Add(natQueueMaxAge)) {
		t.Fatalf("aged deadline %v, want queuedAt+%v",
			got, natQueueMaxAge)
	}
	if got := natWriteDeadline(nil, now); !got.Equal(
		now.Add(2 * time.Second)) {
		t.Fatalf("unstamped deadline %v, want now+2s", got)
	}
}

// A destination that never carried wire traffic
// expires shortly after creation instead of holding
// its slot and global target charge for the full idle
// window on its creation stamp; one that carried
// traffic keeps the ordinary idle expiry.
func TestNATNeverUsedDestExpiresShortly(t *testing.T) {
	nt := &natTable{
		dests:    map[string]*natDest{},
		clientIP: netip.MustParseAddr("127.0.0.1"),
		maxData:  1218,
		bucket:   regressBucket(),
		send:     func([]byte, []byte) bool { return true },
	}
	mkDest := func(key string, used bool) *natDest {
		conn, err := net.ListenUDP("udp",
			&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Skipf("udp listen unavailable: %v", err)
		}
		t.Cleanup(func() { conn.Close() })
		created := time.Now().Add(
			-natNeverUsedExpiry - time.Second)
		d := &natDest{conn: conn, ready: true,
			ip:        netip.MustParseAddr("192.0.2.1"),
			port:      53,
			createdAt: created,
			done:      make(chan struct{})}
		d.lastUse.Store(created.UnixNano())
		if used {
			d.wireUsed.Store(true)
			d.lastUse.Store(time.Now().UnixNano())
		}
		nt.mu.Lock()
		nt.dests[key] = d
		nt.mu.Unlock()
		globalTargets.Add(1)
		go nt.pumpDest(key, d)
		return d
	}
	mkDest("unused", false)
	used := mkDest("used", true)

	deadline := time.Now().Add(3 * time.Second)
	for {
		nt.mu.Lock()
		_, present := nt.dests["unused"]
		nt.mu.Unlock()
		if !present {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never-used destination held past " +
				"the short expiry")
		}
		time.Sleep(20 * time.Millisecond)
	}
	nt.mu.Lock()
	_, present := nt.dests["used"]
	nt.mu.Unlock()
	if !present {
		t.Fatal("used destination expired on the " +
			"never-used bound")
	}
	nt.removeDest("used", used)
}
