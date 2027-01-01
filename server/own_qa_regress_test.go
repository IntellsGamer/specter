package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A UDPDG datagram accepted from the peer records its
// counter, so replaying it from another address cannot
// squat the migration candidate slot or draw a challenge.
// A fresh well-formed UDPDG from a new address still can.
func TestReplayedUDPDGNoMigrationCandidate(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.mode = modeUDPDgram
	s.nat = newNATTable(s.clientIP, 1218,
		func([]byte, []byte) bool { return true })
	defer s.nat.close()
	candidate := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}

	payload := append([]byte{1, 127, 0, 0, 1, 0, 53},
		bytes.Repeat([]byte("x"), 40)...)
	seq := uint64(udpUDPDG)<<56 | 5
	pkt := sealClientDatagram(s, udpUDPDG, seq, payload)
	s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
	if !s.fsProven {
		t.Fatal("accepted UDPDG did not prove FS keys")
	}
	credited := s.bytesRecv.Load()
	s.handleDatagram(udpEvent{pkt: pkt, addr: candidate})
	if s.candidateAddr != nil {
		t.Fatal("replayed UDPDG squatted the migration candidate")
	}
	if s.bytesRecv.Load() != credited {
		t.Fatal("replayed UDPDG earned amplification credit")
	}

	// A malformed UDPDG from a new address earns no
	// candidate either, even with a fresh counter.
	bad := append([]byte{9}, bytes.Repeat([]byte("y"), 46)...)
	badSeq := uint64(udpUDPDG)<<56 | 6
	badPkt := sealClientDatagram(s, udpUDPDG, badSeq, bad)
	s.handleDatagram(udpEvent{pkt: badPkt, addr: candidate})
	if s.candidateAddr != nil {
		t.Fatal("malformed UDPDG squatted the migration candidate")
	}

	// A fresh well-formed UDPDG from a new address is a
	// migration trigger.
	freshSeq := uint64(udpUDPDG)<<56 | 7
	freshPkt := sealClientDatagram(s, udpUDPDG, freshSeq, payload)
	s.handleDatagram(udpEvent{pkt: freshPkt, addr: candidate})
	if s.candidateAddr == nil ||
		!s.candidateAddr.IP.Equal(candidate.IP) ||
		s.candidateAddr.Port != candidate.Port {
		t.Fatal("fresh UDPDG did not create a migration candidate")
	}
}

// The cached reply resend is charged to the requesting
// peer's own amplification allowance. A different address
// or port has earned no credit and a repeated hello earns
// none, so it draws no resend on the original peer's
// allowance however large that allowance is.
func TestReplyResendDifferentPeerNoCredit(t *testing.T) {
	psk := testPSK(61)
	oldPSKs, oldBucket := cfg.psks, udpGlobalBucket
	cfg.psks = [][]byte{psk}
	udpGlobalBucket = nil
	defer func() { cfg.psks, udpGlobalBucket = oldPSKs, oldBucket }()

	server := &captureWriter{}
	peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54341}
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x30 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP,
		modeUDPStream, commonPadMin, 0x71)
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	replyDgram := append(append([]byte{}, sid...),
		shapedPad(116, 500)...)
	s := &udpSession{
		sid:         append([]byte{}, sid...),
		sidKey:      string(sid),
		mode:        modeUDPStream,
		helloNonce:  append([]byte{}, hello[7:23]...),
		ephC:        append([]byte{}, hello[23:55]...),
		replyDgram:  replyDgram,
		earlyTarget: target,
		helloIP:     netip.MustParseAddr("127.0.0.1"),
		helloPort:   peer.Port,
		peerIP:      netip.MustParseAddr("127.0.0.1"),
		peerPort:    peer.Port,
	}
	// The original peer has ample unused allowance.
	s.bytesRecv.Store(1 << 20)
	udpMu.Lock()
	udpSessions[s.sidKey] = s
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		delete(udpSessions, s.sidKey)
		udpMu.Unlock()
	}()

	pkt := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPStream, 0, target, commonHelloMin, nil)
	for _, addr := range []*net.UDPAddr{
		{IP: net.ParseIP("198.51.100.9"), Port: peer.Port},
		{IP: net.ParseIP("127.0.0.1"), Port: peer.Port + 1},
	} {
		handleUDPHello(server, addr, pkt)
		if server.count() != 0 {
			t.Fatalf("different peer %v drew a resend on the original peer's credit", addr)
		}
	}
	if s.resendCnt != 0 || s.bytesSent.Load() != 0 {
		t.Fatalf("denied resends charged the session: cnt=%d sent=%d",
			s.resendCnt, s.bytesSent.Load())
	}
	handleUDPHello(server, peer, pkt)
	if server.count() != 1 {
		t.Fatal("original peer did not draw the cached reply")
	}
}

// A named config temp file must be owner-only with no
// inherited ACL grant beyond the owner before content is
// written; anything else refuses the rewrite.
func TestVerifyNamedConfigTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "temp")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := verifyNamedConfigTemp(f); err != nil {
		t.Fatalf("owner-only temp refused: %v", err)
	}
	if err := f.Chmod(0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyNamedConfigTemp(f); err == nil {
		t.Fatal("group/world-readable temp accepted")
	}
	if err := f.Chmod(0o600); err != nil {
		t.Fatal(err)
	}
	// An inherited named-user grant, even masked to zero
	// by the creation mode, refuses where the filesystem
	// carries POSIX ACLs.
	acl := make([]byte, 4)
	binary.LittleEndian.PutUint32(acl, 2)
	entry := func(tag, perm uint16, id uint32) {
		var e [8]byte
		binary.LittleEndian.PutUint16(e[0:], tag)
		binary.LittleEndian.PutUint16(e[2:], perm)
		binary.LittleEndian.PutUint32(e[4:], id)
		acl = append(acl, e[:]...)
	}
	entry(0x01, 0o6, 0)    // owner
	entry(0x02, 0o4, 1000) // named user, read
	entry(0x04, 0, 0)      // owning group
	entry(0x10, 0, 0)      // mask
	entry(0x20, 0, 0)      // other
	if err := unix.Fsetxattr(int(f.Fd()),
		"system.posix_acl_access", acl, 0); err == nil {
		if err := verifyNamedConfigTemp(f); err == nil {
			t.Fatal("temp with inherited ACL grant accepted")
		}
	}
}

// An empty ASSOCIATE reply is dropped without charging
// the association allowance or refreshing the destination.
func TestNATEmptyReplyNoCharge(t *testing.T) {
	server, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	got := make(chan []byte, 4)
	nt := &natTable{
		dests:    map[string]*natDest{},
		clientIP: netip.MustParseAddr("127.0.0.1"),
		maxData:  1218,
		bucket: &tokenBucket{tokens: 10000, last: time.Now(),
			rate: 1, burst: 10000},
		send: func(addrEncoded, payload []byte) bool {
			got <- append([]byte{}, payload...)
			return true
		},
	}
	d := &natDest{
		conn: server,
		ip:   netip.MustParseAddr("127.0.0.1"), port: 1234,
		done: make(chan struct{}),
	}
	// Idle for a minute but not expired: an hour-old
	// destination is past its 120 s expiry and the pump
	// removes it before any reply can arrive.
	oldUse := time.Now().Add(-time.Minute).UnixNano()
	d.lastUse.Store(oldUse)
	nt.dests["k"] = d
	globalTargets.Add(1)
	defer nt.removeDest("k", d)
	go nt.pumpDest("k", d)

	if _, err := client.Write(nil); err != nil {
		t.Fatal(err)
	}
	select {
	case payload := <-got:
		t.Fatalf("empty reply forwarded: %q", payload)
	case <-time.After(200 * time.Millisecond):
	}
	if d.lastUse.Load() != oldUse {
		t.Fatal("empty reply refreshed the destination")
	}
	nt.bucket.mu.Lock()
	tokens := nt.bucket.tokens
	nt.bucket.mu.Unlock()
	if tokens < 9999 {
		t.Fatalf("empty reply charged the allowance: tokens=%v", tokens)
	}

	if _, err := client.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	select {
	case payload := <-got:
		if string(payload) != "hi" {
			t.Fatalf("reply payload %q, want hi", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("non-empty reply not forwarded")
	}
	nt.bucket.mu.Lock()
	tokens = nt.bucket.tokens
	nt.bucket.mu.Unlock()
	// One charge: address (7) + payload (2) + overhead (43).
	if tokens > 10000-52+1 || tokens < 10000-52-1 {
		t.Fatalf("allowance after one reply: tokens=%v", tokens)
	}
}

// A duplicate ACK must not shrink the receive window; it
// may reopen it, and an ACK acknowledging new bytes
// carries a fresh window reading that may shrink it.
func TestDupAckDoesNotShrinkRwnd(t *testing.T) {
	oldDelay := cfg.udpCCDelay
	cfg.udpCCDelay = false
	defer func() { cfg.udpCCDelay = oldDelay }()
	s := &udpSession{
		peerRwnd: 256 << 10, lastAckNext: 5, maxSentSeq: 10,
		cwnd: 1 << 20, ssthresh: 2 << 20, inflight: 2400,
		unacked: map[uint64]*udpPkt{
			5: {seq: 5, data: make([]byte, 1200),
				sentAt: time.Now()},
			6: {seq: 6, data: make([]byte, 1200),
				sentAt: time.Now()},
		},
	}
	s.onAck(5, 0, 0, 0)
	if s.peerRwnd != 256<<10 {
		t.Fatalf("duplicate ACK shrank rwnd to %d", s.peerRwnd)
	}
	s.onAck(5, 0, 512<<10, 0)
	if s.peerRwnd != 512<<10 {
		t.Fatalf("duplicate ACK did not reopen rwnd: %d", s.peerRwnd)
	}
	// SACK acknowledges seq 6: a fresh reading.
	s.onAck(5, 1, 0, 0)
	if s.peerRwnd != 0 {
		t.Fatalf("fresh ACK window reading ignored: %d", s.peerRwnd)
	}
}

// Only well-formed frames acting on something live count
// as mux activity for idle and FS-proof purposes.
func TestMuxFrameActivity(t *testing.T) {
	trunk := &muxTrunk{
		streams: map[uint32]*muxStream{},
		pending: map[uint32]*muxPending{
			7: {id: 7},
		},
		nat: &natTable{},
	}
	stream := &muxStream{id: 1}
	trunk.streams[1] = stream
	cases := []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"ping", muxEncode(0, muxPING, 0, make([]byte, 8)), true},
		{"pong bad len", muxEncode(0, muxPONG, 0, make([]byte, 4)), false},
		{"empty data", muxEncode(1, muxDATA, 0, nil), false},
		{"data", muxEncode(1, muxDATA, 0, []byte("x")), true},
		{"data unknown stream", muxEncode(9, muxDATA, 0, []byte("x")), false},
		{"fin pending", muxEncode(7, muxFIN, 0, nil), true},
		{"win unknown stream", muxEncode(9, muxWIN, 0, make([]byte, 4)), false},
		{"win pending", muxEncode(7, muxWIN, 0, make([]byte, 4)), true},
		{"syn valid target", muxEncode(3, muxSYN, 0,
			[]byte{1, 127, 0, 0, 1, 0, 80}), true},
		{"syn invalid target", muxEncode(3, muxSYN, 0,
			[]byte{9, 1, 2}), false},
		{"syn zero port", muxEncode(3, muxSYN, 0,
			[]byte{1, 127, 0, 0, 1, 0, 0}), false},
		{"udpdg valid", muxEncode(0, muxUDPDG, 0,
			[]byte{1, 127, 0, 0, 1, 0, 53, 'x'}), true},
		{"udpdg empty payload", muxEncode(0, muxUDPDG, 0,
			[]byte{1, 127, 0, 0, 1, 0, 53}), false},
		{"udpdg invalid addr", muxEncode(0, muxUDPDG, 0,
			[]byte{9, 'x'}), false},
		{"unknown type", muxEncode(0, 99, 0, nil), false},
	}
	for _, tc := range cases {
		if got := trunk.muxFrameIsActivity(tc.frame); got != tc.want {
			t.Errorf("%s: activity=%v want %v", tc.name, got, tc.want)
		}
	}
	bad := muxEncode(0, muxPING, 0, make([]byte, 8))
	bad[7]++
	if trunk.muxFrameIsActivity(bad) {
		t.Error("malformed length counted as activity")
	}
	stream.recvFIN = true
	if trunk.muxFrameIsActivity(muxEncode(1, muxDATA, 0, []byte("x"))) {
		t.Error("DATA after FIN counted as activity")
	}
	stream.recvFIN = false
	// Empty DATA does not refresh stream idle either.
	past := time.Now().Add(-time.Hour)
	stream.lastActivity.Store(past.UnixNano())
	if !trunk.handleFrame(muxEncode(1, muxDATA, 0, nil)) {
		t.Fatal("empty DATA killed the trunk")
	}
	if stream.lastActivity.Load() != past.UnixNano() {
		t.Fatal("empty DATA refreshed stream idle")
	}
}

// Per-address limits key IPv6 addresses by /64 and IPv4
// addresses exactly, consistently for every limit that
// shares the key.
func TestIPKeyIPv6Slash64(t *testing.T) {
	a := ipKey(netip.MustParseAddr("2001:db8:1:2::1"))
	b := ipKey(netip.MustParseAddr("2001:db8:1:2:ffff::99"))
	if a != b {
		t.Fatalf("same /64 keyed differently: %q vs %q", a, b)
	}
	c := ipKey(netip.MustParseAddr("2001:db8:1:3::1"))
	if a == c {
		t.Fatal("different /64 keyed the same")
	}
	if ipKey(netip.MustParseAddr("192.0.2.1")) ==
		ipKey(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("IPv4 addresses not keyed exactly")
	}
	if ipKey(netip.MustParseAddr("::ffff:192.0.2.1")) !=
		ipKey(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("IPv4-mapped address keyed differently from IPv4")
	}
}

// The zero ticket is never valid. A minted ticket stays
// valid on replay inside its window for the address,
// PSK, and mode it was issued to; freshness of the hello
// nonce, checked separately, is what gates early
// acceptance on a replay.
func TestTicketZeroAndReplaySemantics(t *testing.T) {
	oldKey := ticketKey
	ticketKey = make([]byte, 32)
	defer func() { ticketKey = oldKey }()
	psk := testPSK(77)
	ip := netip.MustParseAddr("203.0.114.9")
	if validTicket(make([]byte, 24), psk, ip, modeUDPStream) {
		t.Fatal("zero ticket accepted")
	}
	ticket := makeTicket(psk, ip, modeUDPStream)
	if !validTicket(ticket, psk, ip, modeUDPStream) {
		t.Fatal("minted ticket rejected")
	}
	if !validTicket(ticket, psk, ip, modeUDPStream) {
		t.Fatal("ticket replay inside its window rejected")
	}
	if validTicket(ticket, psk,
		netip.MustParseAddr("203.0.114.10"), modeUDPStream) {
		t.Fatal("ticket accepted for another address")
	}
	if validTicket(ticket, psk, ip, modeUDPMux) {
		t.Fatal("ticket accepted for another mode")
	}
	// A correctly MAC'd but expired ticket is invalid.
	expired := make([]byte, 24)
	binary.BigEndian.PutUint32(expired[0:4],
		uint32(time.Now().Add(-time.Hour).Unix()))
	mac := hmacSHA256(ticketKey, []byte("ticket"), expired[0:4],
		pskFingerprint(psk), ipBytes(ip), []byte{modeUDPStream})
	copy(expired[4:20], mac[:16])
	if validTicket(expired, psk, ip, modeUDPStream) {
		t.Fatal("expired ticket accepted")
	}
	// A reply that mints no ticket carries the zero
	// ticket, which no later hello can present as valid.
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportUDP, modeUDPStream
	_, ephS := genEphemeral()
	reply, err := buildReply(psk, helloC, make([]byte, 16), ephS,
		ip, false, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if validTicket(reply[33:57], psk, ip, modeUDPStream) {
		t.Fatal("zero ticket from an unminted reply accepted")
	}
}

// The own-listen check matches the actual listen socket:
// a specific listen address matches only itself, a
// wildcard matches local addresses of its family.
func TestOwnListenAddrTightened(t *testing.T) {
	oldAddrs, oldPort, oldIP, oldBlock :=
		localAddrs, listenPort, listenIP, cfg.blockPrivate
	defer func() {
		localAddrs, listenPort, listenIP, cfg.blockPrivate =
			oldAddrs, oldPort, oldIP, oldBlock
	}()
	localAddrs = []netip.Addr{
		netip.MustParseAddr("203.0.114.50"),
		netip.MustParseAddr("198.51.100.7"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("2001:db8::5"),
	}
	listenPort = 43117
	cfg.blockPrivate = false

	listenIP = netip.MustParseAddr("203.0.114.50")
	if !isOwnListenAddr(netip.MustParseAddr("203.0.114.50"), 43117) {
		t.Fatal("specific listen address not blocked")
	}
	for _, other := range []string{
		"198.51.100.7", "127.0.0.1", "2001:db8::5",
	} {
		if isOwnListenAddr(netip.MustParseAddr(other), 43117) {
			t.Fatalf("non-listen local address %s blocked as listen socket", other)
		}
	}
	if isOwnListenAddr(netip.MustParseAddr("203.0.114.50"), 22) {
		t.Fatal("listen address blocked on another port")
	}

	listenIP = netip.MustParseAddr("0.0.0.0")
	if !isOwnListenAddr(netip.MustParseAddr("198.51.100.7"), 43117) ||
		!isOwnListenAddr(netip.MustParseAddr("127.0.0.2"), 43117) {
		t.Fatal("IPv4 wildcard listen address not matched")
	}
	if isOwnListenAddr(netip.MustParseAddr("2001:db8::5"), 43117) ||
		isOwnListenAddr(netip.MustParseAddr("::1"), 43117) {
		t.Fatal("IPv6 address matched an IPv4 wildcard listen socket")
	}

	listenIP = netip.MustParseAddr("::")
	if !isOwnListenAddr(netip.MustParseAddr("2001:db8::5"), 43117) ||
		!isOwnListenAddr(netip.MustParseAddr("::1"), 43117) ||
		!isOwnListenAddr(netip.MustParseAddr("198.51.100.7"), 43117) {
		t.Fatal("dual-stack wildcard listen address not matched")
	}

	// Private blocking still covers every own address on
	// all ports, independently of the listen socket.
	cfg.blockPrivate = true
	if !isOwnBlocked(netip.MustParseAddr("198.51.100.7"), 22) {
		t.Fatal("own address not blocked under private blocking")
	}
}

// HKDF output slices handed to makeDirKeys are cleared
// after copying, leaving no second copy of key or IV.
func TestMakeDirKeysClearsInputs(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	iv := bytes.Repeat([]byte{0x24}, 12)
	d := makeDirKeys(key, iv)
	for i, b := range key {
		if b != 0 {
			t.Fatalf("key slice not cleared at %d", i)
		}
	}
	for i, b := range iv {
		if b != 0 {
			t.Fatalf("iv slice not cleared at %d", i)
		}
	}
	if !bytes.Equal(d.raw, bytes.Repeat([]byte{0x42}, 32)) ||
		!bytes.Equal(d.iv[:], bytes.Repeat([]byte{0x24}, 12)) {
		t.Fatal("direction keys do not hold the copied material")
	}
}

// Malformed, duplicate, wrong-mode, and unknown-type FS
// datagrams fail without proving FS keys; a well-formed
// fresh ACK proves them.
func TestMalformedControlNoFSProof(t *testing.T) {
	cases := []struct {
		name  string
		setup func(s *udpSession)
		typ   byte
		seq   uint64
		data  []byte
	}{
		{"unknown type", nil, 0x7f, 1, make([]byte, 24)},
		{"pathresp from peer", nil, udpPATHRESP,
			uint64(udpPATHRESP)<<56 | 1, make([]byte, 16)},
		{"challenge from peer", nil, udpCHALLENGE,
			uint64(udpCHALLENGE)<<56 | 1, make([]byte, 16)},
		{"rst malformed length", nil, udpRST,
			uint64(udpRST)<<56 | 1, make([]byte, 8)},
		{"ack malformed length", nil, udpACK,
			uint64(udpACK)<<56 | 1, make([]byte, 8)},
		{"data wrong mode", func(s *udpSession) {
			s.mode = modeUDPDgram
		}, udpDATA, 1, make([]byte, 24)},
		{"data duplicate", func(s *udpSession) {
			s.expect = 2
		}, udpDATA, 1, make([]byte, 24)},
		{"muxctrl without mux", func(s *udpSession) {
			s.mode = modeUDPMux
		}, udpMuxCtrl, 1, make([]byte, 24)},
		{"udpdg invalid payload", func(s *udpSession) {
			s.mode = modeUDPDgram
			s.nat = newNATTable(s.clientIP, 1218,
				func([]byte, []byte) bool { return true })
		}, udpUDPDG, uint64(udpUDPDG)<<56 | 1,
			append([]byte{9}, bytes.Repeat([]byte("z"), 46)...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, conn := testUDPSession(t)
			defer conn.Close()
			if tc.setup != nil {
				tc.setup(s)
			}
			pkt := sealClientDatagram(s, tc.typ, tc.seq, tc.data)
			s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
			if s.fsProven || s.validated {
				t.Fatal("malformed datagram proved FS keys")
			}
			select {
			case <-s.done:
				t.Fatal("malformed datagram closed the session")
			default:
			}
		})
	}

	s, conn := testUDPSession(t)
	defer conn.Close()
	seq := uint64(udpACK)<<56 | 1
	pkt := sealClientDatagram(s, udpACK, seq, make([]byte, 24))
	s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
	if !s.fsProven {
		t.Fatal("well-formed fresh ACK did not prove FS keys")
	}
}

// A placeholder PSK in a group/world-readable
// auto-discovered config is inert under an environment
// PSK source: startup succeeds and migration preserves
// the placeholder verbatim. A real PSK in the same
// readable auto-discovered config is still refused.
func TestPlaceholderPSKReadableAutoConfig(t *testing.T) {
	for _, placeholder := range []string{
		"REPLACE_WITH_64_HEX_CHARS",
		"REPLACE_WITH_64_HEX_CHARS_FROM_SERVER",
		"0000000000000000000000000000000000000000000000000000000000000000",
	} {
		dir := t.TempDir()
		p := writeConfig(t, dir, "specter-server.json",
			`{"psk":"`+placeholder+`"}`, 0o644)
		c, err := parseTestConfig(t, "", []string{dir},
			map[string]string{"SPECTER_PSK": testPSKHex})
		if err != nil {
			t.Fatalf("placeholder %q refused: %v",
				placeholder, err)
		}
		if len(c.psks) != 1 {
			t.Fatalf("placeholder %q: %d PSKs",
				placeholder, len(c.psks))
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b,
			[]byte(`"`+placeholder+`"`)) {
			t.Fatalf("placeholder %q not preserved: %s",
				placeholder, b)
		}
		if !bytes.Contains(b, []byte(`"listen"`)) {
			t.Fatalf("placeholder %q: defaults not filled: %s",
				placeholder, b)
		}
	}

	dir := t.TempDir()
	writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`"}`, 0o644)
	if _, err := parseTestConfig(t, "", []string{dir},
		map[string]string{
			"SPECTER_PSK": "abababababababababababababababababababababababababababababababab",
		}); err == nil {
		t.Fatal("real PSK in readable auto-discovered config accepted")
	}

	// A list mixing a placeholder with a real key is
	// not placeholder-only.
	dir = t.TempDir()
	writeConfig(t, dir, "specter-server.json",
		`{"psk":"REPLACE_WITH_64_HEX_CHARS,`+testPSKHex+`"}`,
		0o644)
	if _, err := parseTestConfig(t, "", []string{dir},
		map[string]string{
			"SPECTER_PSK": "abababababababababababababababababababababababababababababababab",
		}); err == nil {
		t.Fatal("mixed placeholder and real PSK accepted readable")
	}
}

// A number literal outside float64 range is an invalid
// value for its key: masked by an environment override
// it starts and migration preserves it verbatim, at the
// top level and nested inside an invalid value;
// effective it is fatal scoped to its key; an unknown
// key beside it still wins as the fatal error.
func TestMaskedOverflowLiteralConfig(t *testing.T) {
	env := map[string]string{
		"SPECTER_PSK":      testPSKHex,
		"SPECTER_UDP_MBPS": "250",
	}
	for _, body := range []string{
		`{"udp_mbps":1e999}`,
		`{"udp_mbps":{"nested":1e999}}`,
		`{"udp_mbps":[1e999]}`,
	} {
		dir := t.TempDir()
		p := writeConfig(t, dir, "specter-server.json",
			body, 0o600)
		c, err := parseTestConfig(t, p, nil, env)
		if err != nil {
			t.Fatalf("masked %s refused: %v", body, err)
		}
		if c.udpMbps != 250 {
			t.Fatalf("masked %s: udpMbps %v", body,
				c.udpMbps)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte("1e999")) {
			t.Fatalf("masked %s not preserved: %s", body, b)
		}
	}

	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"udp_mbps":1e999}`, 0o600)
	_, err := parseTestConfig(t, p, nil,
		map[string]string{"SPECTER_PSK": testPSKHex})
	if err == nil || !bytes.Contains([]byte(err.Error()),
		[]byte(`key "udp_mbps"`)) {
		t.Fatalf("effective overflow error = %v", err)
	}

	dir = t.TempDir()
	p = writeConfig(t, dir, "specter-server.json",
		`{"udp_mbps":1e999,"bogus":1}`, 0o600)
	_, err = parseTestConfig(t, p, nil, env)
	if err == nil || !bytes.Contains([]byte(err.Error()),
		[]byte(`unknown key "(redacted)"`)) ||
		bytes.Contains([]byte(err.Error()),
			[]byte("bogus")) {
		t.Fatalf("unknown key beside overflow error = %v", err)
	}
}

// An amplification drop on the mux-control flush and on
// retransmission is a pre-wire drop: it bills neither
// the exempt charge nor the pacer debt, and reports no
// attempted packet. The allowance is reserved before
// those charges, so a racing sender spending it first
// lands in the same state.
func TestAmpDropMuxCtrlRetransmitUnbilled(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.validated = false
	s.bytesRecv.Store(0)
	s.bytesSent.Store(0)
	s.pacerTokens = 12345
	s.pacerLast = time.Now()
	urgent, droppable := s.urgentTokens, s.droppableTokens
	attempted := s.queueMuxCtrlChunkFrom(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0,
			[]byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{}}), false)
	if attempted {
		t.Fatal("amplification drop reported attempted")
	}
	if s.urgentTokens != urgent ||
		s.droppableTokens != droppable ||
		s.pacerTokens != 12345 {
		t.Fatalf("amp drop billed: urgent %v->%v droppable %v->%v pacer %v",
			urgent, s.urgentTokens, droppable,
			s.droppableTokens, s.pacerTokens)
	}
	if s.bytesSent.Load() != 0 {
		t.Fatalf("amp drop charged allowance: %d",
			s.bytesSent.Load())
	}

	// One length-prefixed WIN frame, in the packed form
	// droppableShareCharge reads.
	pkt := &udpPkt{
		seq: 99, urgent: true,
		data: append([]byte{0, 12},
			muxEncode(3, muxWIN, 0,
				[]byte{0, 0, 0x10, 0})...),
		wire: make([]byte, 128),
	}
	s.unacked[99] = pkt
	if s.retransmit(pkt) {
		t.Fatal("amplification-dropped retransmit sent")
	}
	if s.urgentTokens != urgent ||
		s.droppableTokens != droppable ||
		s.pacerTokens != 12345 || pkt.retries != 0 {
		t.Fatalf("retransmit amp drop billed: urgent %v droppable %v pacer %v retries %d",
			s.urgentTokens, s.droppableTokens,
			s.pacerTokens, pkt.retries)
	}
}
