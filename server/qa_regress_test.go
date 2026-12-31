package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Essential retry and held shed WIN credit behind the
// urgent half bound, with a pool of maximum-size
// retransmissions at the slow-rate cap: the WIN gate
// reserve made the retransmission gate 5248 bytes
// against the 4224-byte cap, no lane could serve, and
// the pool never aged. The retransmissions move first,
// through the real retransmit path, while the held
// lanes stay held behind the volume bound.
func TestVolumeBoundEssentialShedWinRetxProgress(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	queueEssentialRetry(t, s, 2)
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if len(s.shedWin) != 1 {
		t.Fatalf("shed WIN=%d, want 1 held", len(s.shedWin))
	}
	pool := make([]*udpPkt, 0, 4)
	for i := 0; i < 4; i++ {
		pool = append(pool,
			laneRetxPkt(s, uint64(100+i), udpMaxDatagram, false))
	}
	// Gate the pool at empty buckets so every episode is
	// waiting with no age.
	for _, pkt := range pool {
		if s.retransmit(pkt) {
			t.Fatal("pool packet sent at empty buckets")
		}
	}
	s.urgentPkts = urgentMaxPkts / 2
	s.urgentByt = urgentMaxByt / 2
	if !s.winVolumeBlocked() ||
		!s.essentialFlushVolumeBlocked() {
		t.Fatal("held lanes not volume-blocked at half bound")
	}
	refillExemptAfter(s, 10*time.Second)
	if cap := s.urgentTokenCap(); s.urgentTokens != cap {
		t.Fatalf("tokens=%v, want cap %v", s.urgentTokens, cap)
	}
	s.flushEssentialRetry()
	s.flushShedWin()
	if len(s.essentialRetry) != 2 || len(s.shedWin) != 1 {
		t.Fatalf("held lanes moved behind volume bound: retry=%d shed=%d",
			len(s.essentialRetry), len(s.shedWin))
	}
	if !s.retransmit(pool[0]) {
		t.Fatalf("maximum retransmission stranded at cap: tokens=%v",
			s.urgentTokens)
	}
	if age := s.retxWaitingAge[pool[1].seq]; age == 0 {
		t.Fatal("pool behind the first send did not age")
	}
	refillExemptAfter(s, 10*time.Second)
	if !s.retransmit(pool[1]) {
		t.Fatal("second pool packet stranded after refill")
	}
	if len(s.essentialRetry) != 2 || len(s.shedWin) != 1 {
		t.Fatal("held lanes were bypassed instead of held")
	}
}

// A captured hello replayed from another address earns a
// RETRY cookie for that address, but presenting it does
// not make the nonce fresh there: no early dial. The
// same presentation from the address that first
// presented the hello is fresh. Appending the cookie to
// the captured seq-0 hello, with or without flipping the
// sequence field, opens under neither seal attempt.
func TestCrossIPReplayCookieNotFresh(t *testing.T) {
	psk := testPSK(61)
	oldPSKs, oldMux := cfg.psks, cfg.muxOn
	oldTicket, oldCookie := ticketKey, cookieKey
	oldBucket, oldCache := udpGlobalBucket, nonceCache
	cfg.psks = [][]byte{psk}
	cfg.muxOn = true
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	udpGlobalBucket = nil
	nonceCache = &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	defer func() {
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		ticketKey, cookieKey = oldTicket, oldCookie
		udpGlobalBucket, nonceCache = oldBucket, oldCache
	}()

	server := &captureWriter{}
	victim := &net.UDPAddr{
		IP: net.ParseIP("198.51.100.10"), Port: 54321}
	attacker := &net.UDPAddr{
		IP: net.ParseIP("198.51.100.20"), Port: 54321}
	target := []byte{}
	closeSession := func(sid []byte) *udpSession {
		udpMu.Lock()
		s := udpSessions[string(sid)]
		udpMu.Unlock()
		if s == nil {
			t.Fatal("session not registered")
		}
		return s
	}
	retryTail := func(pkt []byte) []byte {
		if pkt[16] != udpRETRY {
			t.Fatalf("expected RETRY datagram, type %d len %d",
				pkt[16], len(pkt))
		}
		return append([]byte{}, pkt[25:61]...)
	}

	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x90 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP,
		modeUDPMux, commonPadMin, 0x61)
	pkt0 := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 0, target, commonHelloMin+10, nil)
	handleUDPHello(server, victim, pkt0)
	if server.count() != 1 {
		t.Fatal("victim hello earned no RETRY")
	}
	// Replay from another address: its own RETRY cookie.
	handleUDPHello(server, attacker, pkt0)
	if server.count() != 2 {
		t.Fatal("replayed hello earned no RETRY")
	}
	tail := retryTail(server.at(t, 1))
	// Appended cookie on the captured seq-0 seal, and
	// the same with the sequence field flipped to 1:
	// neither opens, neither earns a response.
	appended := append(append([]byte{}, pkt0...), tail...)
	handleUDPHello(server, attacker, appended)
	flipped := append([]byte{}, appended...)
	flipped[len(hello)+24] = 1
	handleUDPHello(server, attacker, flipped)
	if server.count() != 2 {
		t.Fatal("appended-cookie replay earned a response")
	}
	udpMu.Lock()
	_, exists := udpSessions[string(sid)]
	udpMu.Unlock()
	if exists {
		t.Fatal("appended-cookie replay created a session")
	}
	// A properly sealed cookie retry from the other
	// address establishes FS-only: the nonce was first
	// presented elsewhere, so the cookie is not fresh
	// there — no early acceptance, no early dial, no
	// ticket — but a valid cookie for the presenting
	// address proves routability, and an address
	// change between hello and retry is exactly this
	// shape. The issuance is consumed by it.
	pkt1 := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 1, target, commonHelloMin+10, tail)
	beforeCount := server.count()
	handleUDPHello(server, attacker, pkt1)
	if server.count() != beforeCount+1 {
		t.Fatal("cross-address cookie retry earned no reply")
	}
	sess := closeSession(sid)
	if sess.fsProven {
		t.Fatal("cross-address cookie retry proved FS early")
	}
	sess.close()
	select {
	case <-sess.runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("cross-address session actor did not exit")
	}

	// The address that first presents a hello keeps the
	// fresh cookie retry.
	sid2 := make([]byte, 16)
	for i := range sid2 {
		sid2[i] = byte(0xb0 + i)
	}
	hello2 := makeTestHelloSeed(psk, transportUDP,
		modeUDPMux, commonPadMin, 0x71)
	pkt0 = buildUDPHelloPkt(t, psk, hello2, sid2,
		modeUDPMux, 0, target, commonHelloMin+10, nil)
	before := server.count()
	handleUDPHello(server, victim, pkt0)
	tail = retryTail(server.at(t, before))
	pkt1 = buildUDPHelloPkt(t, psk, hello2, sid2,
		modeUDPMux, 1, target, commonHelloMin+10, tail)
	handleUDPHello(server, victim, pkt1)
	s := closeSession(sid2)
	// Fresh in udp-mux mode: the cookie validates and
	// the session stands, but the early dial effect is
	// udp-stream only.
	if !s.cookieValid || s.canDialEarly {
		t.Fatal("first-presenter cookie retry not fresh")
	}
	s.close()
	select {
	case <-s.runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("legitimate session actor did not exit")
	}
}

// A gathered WIN chunk taken into custody before FS
// proof ends its gathered count once: releasing it in
// both the control-chunk path and the send-buffer path
// cleared the count of another batch the writer still
// holds, making that credit invisible to winWaiting.
func TestGatheredWinCountReleasedOncePreFS(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	s.fsProven = false
	trunk.writer.enqueueWin(3, 4096)
	if frames := trunk.writer.gatherCtrl(); len(frames) == 0 {
		t.Fatal("writer gathered no WIN frame")
	}
	if trunk.writer.winGathered != 1 {
		t.Fatalf("gathered=%d, want 1", trunk.writer.winGathered)
	}
	// A second gathered batch reaches the actor first;
	// its count is the second unit in the writer total.
	chunk := laneWinChunk(q, 1)
	chunk.winGathered = 1
	chunk.winGatheredCredit = 4096
	trunk.writer.mu.Lock()
	trunk.writer.winGathered = 2
	trunk.writer.winGatheredCredit = 8192
	trunk.writer.mu.Unlock()
	s.queueMuxCtrlChunk(chunk)
	if trunk.writer.winGathered != 1 {
		t.Fatalf("gathered=%d after custody, want 1 still held",
			trunk.writer.winGathered)
	}
	if !s.winWaiting() {
		t.Fatal("held gathered WIN invisible to winWaiting")
	}
}

// Resolved addresses are bounded per family and
// interleaved, so a long IPv4 list cannot crowd IPv6
// out of the cache or the dial set.
func TestBoundResolvedIPsKeepsBothFamilies(t *testing.T) {
	var ips []netip.Addr
	for i := 0; i < 70; i++ {
		ips = append(ips, netip.AddrFrom4(
			[4]byte{192, 0, 2, byte(i + 1)}))
	}
	for i := 0; i < 5; i++ {
		ips = append(ips, netip.MustParseAddr(
			fmt.Sprintf("2001:db8::%d", i+1)))
	}
	bound := boundResolvedIPs(ips)
	if len(bound) != 37 {
		t.Fatalf("bound len=%d, want 32 IPv4 + 5 IPv6",
			len(bound))
	}
	v6InDialSet := false
	for _, ip := range bound[:4] {
		if ip.Is6() {
			v6InDialSet = true
		}
	}
	if !v6InDialSet {
		t.Fatal("dial set holds no IPv6 address")
	}
	if !bound[0].Is4() {
		t.Fatal("first retained address is not IPv4")
	}
}

// A hello-shaped datagram with another wire version
// reaches hello handling, where the mismatch is logged
// and the datagram dropped, instead of falling through
// to sid routing.
func TestUDPHelloShapeIncludesOtherVersions(t *testing.T) {
	pkt := make([]byte, commonHelloMin)
	pkt[0] = wireVer + 1
	pkt[1] = transportUDP
	pkt[2] = modeUDPMux
	if !isUDPHello(pkt) {
		t.Fatal("other-version hello not routed to hello handling")
	}
	server := &captureWriter{}
	addr := &net.UDPAddr{
		IP: net.ParseIP("198.51.100.30"), Port: 54321}
	handleUDPHello(server, addr, pkt)
	if server.count() != 0 {
		t.Fatal("other-version hello earned a response")
	}
}

// A sticky execute-only directory on a filesystem that
// can carry an NFSv4 ACL fails closed: the delete-child
// grant there is not bounded by the sticky bit, and the
// presence check needs a readable handle this directory
// refuses.
func TestCheckDirStickyExecuteOnlyNFS4Capable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens execute-only directories")
	}
	dir := filepath.Join(t.TempDir(), "ancestor")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := os.Chmod(dir,
		os.ModeSticky|0o111); err != nil {
		t.Fatal(err)
	}
	old := fileFSType
	t.Cleanup(func() { fileFSType = old })
	fileFSType = func(*os.File) (int64, error) {
		return 0x00C36400, nil // CephFS
	}
	if _, writable := checkDir(dir); !writable {
		t.Fatal("sticky execute-only CephFS directory reported safe")
	}
}

// The migration rewrite publishes through a temporary
// entry only with the final content in place and leaves
// no orphan behind.
func TestRewriteConfigTempNoOrphan(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "specter-server.json")
	if err := os.WriteFile(p, []byte(`{"psk":"x"}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := identityOf(fi)
	if !ok {
		t.Skip("file identity unavailable")
	}
	verify := func() bool {
		matches, _ := filepath.Glob(
			filepath.Join(dir, ".specter-server.json.tmp-*"))
		return len(matches) == 1
	}
	if err := rewriteConfigFile(p,
		[]byte(`{"psk":"secret"}`), 0o600, id, nil,
		verify); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil || string(data) != `{"psk":"secret"}` {
		t.Fatalf("migrated config %q %v", data, err)
	}
	matches, _ := filepath.Glob(
		filepath.Join(dir, ".specter-server.json.tmp-*"))
	if len(matches) != 0 {
		t.Fatalf("orphan temp files left: %v", matches)
	}
}

// An early-accepted TCP single session dials its target
// before the FS proof record arrives, holds STATUS
// until the proof, and holds its unauthenticated slot
// until the proof as well.
func TestTCPEarlyDialBeforeFSProof(t *testing.T) {
	psk := testPSK(91)
	oldPSKs, oldTicket := cfg.psks, ticketKey
	oldBlock, oldCache := cfg.blockPrivate, nonceCache
	cfg.psks = [][]byte{psk}
	ticketKey = make([]byte, 32)
	cfg.blockPrivate = false
	nonceCache = &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	defer func() {
		cfg.psks, ticketKey = oldPSKs, oldTicket
		cfg.blockPrivate, nonceCache = oldBlock, oldCache
	}()

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := targetLn.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var unauthReleased atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		handleTCP(c, func() { unauthReleased.Store(true) })
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	privC, ephC := genEphemeral()
	padLen := commonPadMin
	helloC := make([]byte, helloFixedLen+padLen)
	helloC[0] = wireVer
	helloC[1] = transportTCP
	helloC[2] = modeSingle
	for i := 0; i < 16; i++ {
		helloC[7+i] = 0x91 + byte(i)
	}
	copy(helloC[23:55], ephC)
	copy(helloC[55:79], makeTicket(psk,
		netip.MustParseAddr("127.0.0.1"), modeSingle))
	masked := uint16(padLen) ^
		binary.BigEndian.Uint16(helloC[7:9])
	binary.BigEndian.PutUint16(helloC[3:5], masked)
	copy(helloC[helloFixedLen:], shapedPad(padLen, 500))
	tag := hmacSHA256(psk,
		[]byte("specter-v4 client-hello"), helloC)[:16]
	hello := append(append([]byte{}, helloC...), tag...)

	targetPort := targetLn.Addr().(*net.TCPAddr).Port
	targetData := encodeAddr(
		netip.MustParseAddr("127.0.0.1"), targetPort)
	_, _, helloKeys := deriveEarlyKeys(psk, helloC)
	shell := &sessionKeys{
		transport: transportTCP, mode: modeSingle}
	pt := []byte{recData, 0, byte(len(targetData))}
	pt = append(pt, targetData...)
	ct := sealWith(shell, &helloKeys, 0, 0, 0, pt)
	helloKeys.zeroize()
	early := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(early, uint16(len(ct)))
	early = append(early, ct...)
	if _, err := conn.Write(append(hello, early...)); err != nil {
		t.Fatal(err)
	}

	body := make([]byte, replyBodyLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatalf("read reply body: %v", err)
	}
	if body[57] != 1 {
		t.Fatal("early flag not set with a valid ticket")
	}
	replyPad := int(binary.BigEndian.Uint16(body[58:60]) ^
		binary.BigEndian.Uint16(body[1:3]))
	rest := make([]byte, 16+replyPad)
	if _, err := io.ReadFull(conn, rest); err != nil {
		t.Fatalf("read reply tag+pad: %v", err)
	}
	ephS := body[1:33]

	// The target connection arrives before any FS proof
	// record is sent, and the unauthenticated slot is
	// still held.
	var targetConn net.Conn
	select {
	case targetConn = <-accepted:
		defer targetConn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("early target not dialed before FS proof")
	}
	if unauthReleased.Load() {
		t.Fatal("unauthenticated slot released before FS proof")
	}

	shared, ok := x25519Shared(privC, ephS)
	if !ok {
		t.Fatal("client X25519 failed")
	}
	sk := deriveKeys(psk, helloC, ephS, nil, shared)
	clear(shared)
	proofPt := []byte{recData, 0, 0}
	proofCt := sealWith(sk, &sk.c2s, 0, 0, 0, proofPt)
	proof := make([]byte, 2, 2+len(proofCt))
	binary.BigEndian.PutUint16(proof, uint16(len(proofCt)))
	proof = append(proof, proofCt...)
	if _, err := conn.Write(proof); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !unauthReleased.Load() &&
		time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !unauthReleased.Load() {
		t.Fatal("unauthenticated slot not released at FS proof")
	}
	// STATUS follows the proof.
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read STATUS header: %v", err)
	}
	statusCt := make([]byte,
		int(binary.BigEndian.Uint16(hdr[:])))
	if _, err := io.ReadFull(conn, statusCt); err != nil {
		t.Fatalf("read STATUS record: %v", err)
	}
	statusPt, err := openWith(sk, &sk.s2c, 1, 0, 0, statusCt)
	if err != nil {
		t.Fatalf("open STATUS record: %v", err)
	}
	if len(statusPt) < 4 || statusPt[0] != recStatus ||
		statusPt[3] != statusOK {
		t.Fatalf("STATUS record %v, want ok", statusPt)
	}
	if !bytes.Equal(body[0:1], []byte{wireVer}) {
		t.Fatal("reply version mismatch")
	}
	conn.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleTCP did not exit after client close")
	}
}
