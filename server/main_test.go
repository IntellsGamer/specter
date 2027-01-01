package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Cross-check key schedule against the Python client's vectors.
func TestCryptoVectors(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i)
	}
	helloC := mustHex("05010201020304101112131415161718191a1b1c1d1e1f8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a000000000000000000000000000000000000000000000000")
	tag := hmacSHA256(psk, []byte("specter-v4 client-hello"), helloC)[:16]
	if hex.EncodeToString(tag) != "c3d7b52a9f26d1ed72afa8fc4fdfacd7" {
		t.Fatalf("tagC mismatch: %x", tag)
	}
	earlyC2S, earlyS2C, hello := deriveEarlyKeys(psk, helloC)
	if hex.EncodeToString(earlyC2S.raw) != "68050d5737e854a736d0140c729666d75b1850c2e0714849cf3c9d070198f11c" {
		t.Fatalf("early c2s key mismatch: %x", earlyC2S.raw)
	}
	if hex.EncodeToString(earlyC2S.iv[:]) != "e83ad16711e3aa6874479aa6" {
		t.Fatalf("early c2s iv mismatch: %x", earlyC2S.iv)
	}
	if hex.EncodeToString(earlyS2C.raw) != "bae6a4c32aae518642c67781cdbdc2689cf24c4d7b8f40143847971277539d1c" {
		t.Fatalf("early s2c key mismatch: %x", earlyS2C.raw)
	}
	if hex.EncodeToString(hello.raw) != "7a3e5988b1110aa971955dfd110caeab5f16ca53d5df6527bca073bc41277716" {
		t.Fatalf("hello key mismatch: %x", hello.raw)
	}
	if hex.EncodeToString(hello.iv[:]) != "f6fc8b021ddd2b1192020215" {
		t.Fatalf("hello iv mismatch: %x", hello.iv)
	}
	bobPub := mustHex("605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c")
	shared := mustHex("1f7c355063e79bf8f8ab4ee1988f9da5563e07bd76df142cbbfbad1f52b56d0b")
	sk := deriveKeys(psk, helloC, bobPub, nil, shared)
	if hex.EncodeToString(sk.c2s.raw) != "c85345f93d6ded3cc8e8bfe123cccc3e2b8282c8db9e480af8e6aac0516fa6c2" {
		t.Fatalf("c2s key mismatch: %x", sk.c2s.raw)
	}
	if hex.EncodeToString(sk.c2s.iv[:]) != "148e0f448e41d573315f86c3" {
		t.Fatalf("c2s iv mismatch: %x", sk.c2s.iv)
	}
	if hex.EncodeToString(sk.s2c.raw) != "8b9d6e46a86510b25b0d75b293c44fa4c114ce8675ed900db6ad19d17788a2d0" {
		t.Fatalf("s2c key mismatch: %x", sk.s2c.raw)
	}
	if hex.EncodeToString(sk.ad(0, 0, 0)) != "737065637465722d763405010200000000000000000000" {
		t.Fatalf("AD mismatch: %x", sk.ad(0, 0, 0))
	}
	if hex.EncodeToString(nonceFor(&sk.c2s, 1)) != "148e0f448e41d573315f86c2" {
		t.Fatalf("nonce mismatch: %x", nonceFor(&sk.c2s, 1))
	}
}

func TestRecordRoundtrip(t *testing.T) {
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportTCP, modeSingle
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, nil, make([]byte, 32))
	// Server writer (s2c) -> reader with swapped direction keys simulated by
	// sealing with s2c and opening via a reader whose ad dir is flipped:
	// instead test writer/reader pair on c2s keys directly.
	w := newRecordWriter(sk, &sk.c2s, 16384)
	var wire []byte
	wire = w.appendRecord(wire, recData, []byte("hello"))
	wire = w.appendRecord(wire, recFIN, nil)
	big := bytes.Repeat([]byte{7}, 16384)
	wire = w.appendRecord(wire, recData, big)
	// Reader expects dir 0 in AD; writer used dir 1. Patch by using a
	// sessionKeys copy is not possible (ad fixed), so verify manually:
	// read with recordReader after swapping: writer ad dir=1, reader dir=0
	// would fail by design (reflection protection). Check that.
	rr := newRecordReader(bufio.NewReader(bytes.NewReader(wire)), sk, &sk.c2s, 16384)
	if _, _, err := rr.read(); err == nil {
		t.Fatal("reflected record must not decrypt")
	}
	// Direct seal/open with matching dir.
	pt := []byte{recData, 0, 5, 'h', 'e', 'l', 'l', 'o'}
	ct := sealWith(sk, &sk.c2s, 0, 0, 42, pt)
	out, err := openWith(sk, &sk.c2s, 0, 0, 42, ct)
	if err != nil || !bytes.Equal(out, pt) {
		t.Fatalf("seal/open roundtrip failed: %v", err)
	}
	if _, err := openWith(sk, &sk.c2s, 1, 0, 42, ct); err == nil {
		t.Fatal("wrong-direction open must fail")
	}
}

func TestMuxFrameAndQueueAccounting(t *testing.T) {
	f := muxEncode(7, muxDATA, 1, []byte("abc"))
	if len(f) != 11 || f[4] != muxDATA || f[5] != 1 {
		t.Fatalf("bad frame %x", f)
	}
	before := globalQueued.Load()
	q := newInboundQueue(1 << 20)
	if !q.push([]byte("12345"), false) {
		t.Fatal("push failed")
	}
	if !q.push([]byte("678"), true) {
		t.Fatal("push fin failed")
	}
	if q.push([]byte("x"), false) {
		t.Fatal("push after fin must fail")
	}
	dead := make(chan struct{})
	chunk, fin, ok := q.popWait(dead)
	if !ok || fin || string(chunk) != "12345678" {
		t.Fatalf("pop1 %q %v %v", chunk, fin, ok)
	}
	_, fin, ok = q.popWait(dead)
	if !ok || !fin {
		t.Fatalf("pop fin %v %v", fin, ok)
	}
	q.drain()
	if globalQueued.Load() != before {
		t.Fatalf("queued accounting leak: before=%d after=%d", before, globalQueued.Load())
	}
	// Kill with queued bytes refunds.
	q2 := newInboundQueue(1 << 20)
	q2.push(make([]byte, 100000), false)
	q2.drain()
	if globalQueued.Load() != before {
		t.Fatalf("drain refund leak: %d vs %d", globalQueued.Load(), before)
	}
}

func TestPrivateBlock(t *testing.T) {
	initBlockedPrefixes()
	cfg.blockPrivate = true
	blocked := []string{"127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
		"169.254.1.1", "100.64.1.1", "0.1.2.3", "198.18.0.1", "240.0.0.1",
		"::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2001:db8::1",
		"2002::1", "2001::1", "64:ff9b:1::1", "::102:304", "2001:20::1", "2001:2::1"}
	for _, s := range blocked {
		if !isBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "203.0.114.1",
		"2001:1::1", "2003::1", "2001:30::1", "64:ff9c::1"}
	for _, s := range allowed {
		if isBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestTicketAndCookie(t *testing.T) {
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	psk := make([]byte, 32)
	ip := netip.MustParseAddr("203.0.114.9")
	ticket := makeTicket(psk, ip, modeUDPStream)
	if !validTicket(ticket, psk, ip, modeUDPStream) {
		t.Fatal("fresh ticket invalid")
	}
	if validTicket(ticket, psk, netip.MustParseAddr("203.0.114.10"), modeUDPStream) {
		t.Fatal("ticket must be bound to client IP")
	}
	if validTicket(ticket, psk, ip, modeUDPDgram) {
		t.Fatal("ticket must be bound to mode")
	}
	if validTicket(make([]byte, 24), psk, ip, modeUDPStream) {
		t.Fatal("zero ticket must be invalid")
	}
	nonce := make([]byte, 16)
	ephC := make([]byte, 32)
	sid := make([]byte, 16)
	target := []byte{1, 1, 2, 3, 4, 0, 80}
	expiry, cookie := makeCookie(psk, ip, 12345, nonce, ephC, sid, modeUDPStream, target)
	if !validCookie(psk, ip, 12345, nonce, ephC, sid, modeUDPStream, target, expiry, cookie) {
		t.Fatal("fresh cookie invalid")
	}
	if validCookie(psk, ip, 12346, nonce, ephC, sid, modeUDPStream, target, expiry, cookie) {
		t.Fatal("cookie must be bound to port")
	}
	if validCookie(psk, ip, 12345, nonce, ephC, sid, modeUDPDgram, target, expiry, cookie) {
		t.Fatal("cookie must be bound to mode")
	}
	other := []byte{1, 5, 6, 7, 8, 0, 80}
	if validCookie(psk, ip, 12345, nonce, ephC, sid, modeUDPStream, other, expiry, cookie) {
		t.Fatal("cookie must be bound to target")
	}
}

func TestNonceCache(t *testing.T) {
	nc := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	n := make([]byte, 16)
	n[0] = 1
	if !nc.checkAndRecord(n, []byte("client-a")) {
		t.Fatal("first nonce should record")
	}
	if nc.checkAndRecord(n, []byte("client-a")) {
		t.Fatal("replayed nonce must be rejected")
	}
	if !nc.checkAndRecord(n, []byte("client-b")) {
		t.Fatal("same nonce under another identity is not a replay")
	}
	// Rollback after a later presentation observed the
	// nonce consumed does not free it.
	nc.unrecord(n, []byte("client-a"))
	if nc.checkAndRecord(n, []byte("client-a")) {
		t.Fatal("touched nonce must stay consumed after rollback")
	}
	// An untouched record rolls back and records again.
	m := make([]byte, 16)
	m[0] = 2
	if !nc.checkAndRecord(m, []byte("client-a")) {
		t.Fatal("untouched nonce should record")
	}
	nc.unrecord(m, []byte("client-a"))
	if !nc.checkAndRecord(m, []byte("client-a")) {
		t.Fatal("nonce should record again after rollback")
	}
	// Rolling back one identity never frees another's record, and
	// rolling back an unknown nonce is a no-op.
	nc.unrecord(n, []byte("client-c"))
	if nc.checkAndRecord(n, []byte("client-b")) {
		t.Fatal("rollback under another identity must not free the record")
	}
}

func TestParseAddr(t *testing.T) {
	host, port, consumed, ok := parseAddr([]byte{1, 1, 2, 3, 4, 0x01, 0xbb})
	if !ok || host != "1.2.3.4" || port != 443 || consumed != 7 {
		t.Fatalf("ipv4 parse %s %d %d %v", host, port, consumed, ok)
	}
	d := append([]byte{3, 11}, []byte("example.com")...)
	d = append(d, 0, 80)
	host, port, consumed, ok = parseAddr(d)
	if !ok || host != "example.com" || port != 80 || consumed != len(d) {
		t.Fatalf("domain parse %s %d %d %v", host, port, consumed, ok)
	}
	if _, _, _, ok := parseAddr([]byte{9, 1, 2}); ok {
		t.Fatal("bad atyp must fail")
	}
}

func TestUDPReorderNoSplice(t *testing.T) {
	s := &udpSession{
		expect:     1,
		pending:    map[uint64][]byte{},
		pendingFIN: map[uint64]bool{},
	}
	// Seq 2 arrives first: parked, nothing delivered (no splice).
	s.onDataSeq(2, []byte("world"), false)
	if len(s.deliverQueue) != 0 {
		t.Fatal("out-of-order data must not be delivered")
	}
	// Seq 1 fills the hole: both delivered in order.
	s.onDataSeq(1, []byte("hello "), false)
	if len(s.deliverQueue) != 2 ||
		string(s.deliverQueue[0].data) != "hello " ||
		string(s.deliverQueue[1].data) != "world" {
		t.Fatalf("bad delivery %+v", s.deliverQueue)
	}
	// Duplicate dropped.
	s.onDataSeq(1, []byte("hello "), false)
	if len(s.deliverQueue) != 2 {
		t.Fatal("duplicate must not redeliver")
	}
	// FIN at seq 4 parked until 3 arrives.
	s.onDataSeq(4, nil, true)
	if s.recvFIN {
		t.Fatal("FIN must wait for hole")
	}
	s.onDataSeq(3, []byte("!"), false)
	if !s.recvFIN {
		t.Fatal("FIN should deliver after hole filled")
	}
}

func TestParseMbpsRejectsNaNInf(t *testing.T) {
	for _, s := range []string{"NaN", "nan", "+Inf", "-Inf", "Infinity", "1e999", "0", "-5", "10001", "abc",
		"+400", "0400", " 400", "400.", ".5", "4_00", "0x1p8"} {
		if _, ok := parseMbps(s, 1, 10000); ok {
			t.Errorf("parseMbps(%q) should fail", s)
		}
	}
	for _, s := range []string{"400", "4e2", "400.0"} {
		if v, ok := parseMbps(s, 1, 10000); !ok || v != 400 {
			t.Errorf("parseMbps(%q) = %v %v", s, v, ok)
		}
	}
	if v, ok := parseMbps("0", 0, 100000); !ok || v != 0 {
		t.Errorf("parseMbps(0, global) = %v %v", v, ok)
	}
}

func TestBucketMapOverflowShared(t *testing.T) {
	bm := newBucketMap(2, 0.0001, 2)
	if !bm.allow("a") || !bm.allow("a") || bm.allow("a") {
		t.Fatal("bucket a should drain after burst")
	}
	bm.allow("b")
	// Flood new keys: victim bucket a must not be evicted/reset, and
	// new keys share one overflow bucket (burst 2 total).
	allowed := 0
	for i := 0; i < 100; i++ {
		if bm.allow(string(rune('c' + i%20))) {
			allowed++
		}
	}
	if allowed > 2 {
		t.Fatalf("overflow keys got %d allows, want <=2", allowed)
	}
	if bm.allow("a") {
		t.Fatal("victim bucket was reset by key flooding")
	}
}

func TestRecordStrictness(t *testing.T) {
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportTCP, modeSingle
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, nil, make([]byte, 32))
	mkWire := func(pt []byte) []byte {
		ct := sealWith(sk, &sk.c2s, 0, 0, 0, pt)
		wire := []byte{byte(len(ct) >> 8), byte(len(ct))}
		return append(wire, ct...)
	}
	read := func(wire []byte) error {
		rr := newRecordReader(bufio.NewReader(bytes.NewReader(wire)), sk, &sk.c2s, 16384)
		_, _, err := rr.read()
		return err
	}
	// Nonzero pad byte.
	pt := []byte{recData, 0, 2, 'h', 'i', 0, 0, 7}
	if err := read(mkWire(pt)); err == nil {
		t.Fatal("nonzero pad must be rejected")
	}
	// Pad longer than 512.
	pt = make([]byte, 3+2+513)
	pt[0] = recData
	binary.BigEndian.PutUint16(pt[1:3], 2)
	if err := read(mkWire(pt)); err == nil {
		t.Fatal("oversize pad must be rejected")
	}
	// dlen beyond maxData (reader cap 16384, claim 16385 with body to fit
	// is impossible under body cap; use a small-max reader instead).
	pt = make([]byte, 3+100)
	pt[0] = recData
	binary.BigEndian.PutUint16(pt[1:3], 100)
	rr := newRecordReader(bufio.NewReader(bytes.NewReader(mkWire(pt))), sk, &sk.c2s, 50)
	if _, _, err := rr.read(); err == nil {
		t.Fatal("dlen beyond maxData must be rejected")
	}
	// Well-formed record passes.
	pt = []byte{recData, 0, 2, 'h', 'i', 0, 0, 0}
	if err := read(mkWire(pt)); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}
	// A full record carrying zero padding is accepted:
	// the pad bound is the same for full and partial
	// records, even though the reference sender does
	// not pad full records.
	pt = make([]byte, 3+50+512)
	pt[0] = recData
	binary.BigEndian.PutUint16(pt[1:3], 50)
	rr = newRecordReader(bufio.NewReader(bytes.NewReader(mkWire(pt))), sk, &sk.c2s, 50)
	typ, data, err := rr.read()
	if err != nil || typ != recData || len(data) != 50 {
		t.Fatalf("padded full record: typ=%d len=%d err=%v", typ, len(data), err)
	}
}

func TestWriterBatchCapAndSynackOrder(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	// Control flood: 100 large UDPDG frames.
	for i := 0; i < 100; i++ {
		w.control = append(w.control, controlFrame{frame: muxEncode(0, muxUDPDG, 0, make([]byte, 8000)), droppable: true})
	}
	// Stream 7: SYNACK head, then data; WIN pending for it.
	q := newOutQueue()
	var win [4]byte
	binary.BigEndian.PutUint32(win[:], muxInitWindow)
	q.enqueue(outItem{frame: muxEncode(7, muxSYNACK, 0, win[:]), synack: true}, trunk.dead, trunk.dead)
	for i := 0; i < 20; i++ {
		q.enqueue(outItem{frame: muxEncode(7, muxDATA, 0, make([]byte, 8000)), data: 8000}, trunk.dead, trunk.dead)
	}
	if !w.register(7, q) {
		t.Fatal("register failed")
	}
	w.enqueueWin(7, 65536)
	frames := w.gather()
	total := 0
	synackAt, winAt, dataAt := -1, -1, -1
	controlBytes := 0
	for i, f := range frames {
		total += frameWireLen(f.frame)
		sid := binary.BigEndian.Uint32(f.frame[0:4])
		switch f.frame[4] {
		case muxUDPDG:
			controlBytes += frameWireLen(f.frame)
		case muxSYNACK:
			if sid == 7 {
				synackAt = i
			}
		case muxWIN:
			if sid == 7 {
				winAt = i
			}
		case muxDATA:
			if sid == 7 && dataAt < 0 {
				dataAt = i
			}
		}
	}
	if total > writerBatchCap {
		t.Fatalf("batch wire total %d exceeds cap %d", total, writerBatchCap)
	}
	if synackAt < 0 {
		t.Fatal("SYNACK missing from batch (control starved data)")
	}
	if dataAt >= 0 && dataAt < synackAt {
		t.Fatal("DATA overtook SYNACK")
	}
	if winAt >= 0 && winAt < synackAt {
		t.Fatal("WIN overtook SYNACK")
	}
	if controlBytes > writerControlShare+9000 {
		t.Fatalf("control share %d unbounded while data backlogged", controlBytes)
	}
	q.drain()
}

func TestPendingPublicationVsKill(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listen unavailable: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg.blockPrivate = false
	defer func() { cfg.blockPrivate = true }()
	baseStreams := globalStreams.Load()
	baseTargets := globalTargets.Load()
	baseQueued := globalQueued.Load()
	for i := 0; i < 50; i++ {
		server, client := net.Pipe()
		client.Close()
		psk := make([]byte, 32)
		helloC := make([]byte, 79)
		helloC[0], helloC[1], helloC[2] = wireVer, transportTCP, modeMux
		_, ephS := genEphemeral()
		sk := deriveKeys(psk, helloC, ephS, nil, make([]byte, 32))
		trunk := &muxTrunk{
			conn: server, sk: sk, clientIP: netip.MustParseAddr("127.0.0.1"),
			streams: map[uint32]*muxStream{}, pending: map[uint32]*muxPending{},
			dead: make(chan struct{}),
		}
		trunk.writer = &muxWriter{
			trunk: trunk, winPending: map[uint32]uint32{},
			queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
			deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
			rec: newRecordWriter(sk, &sk.s2c, muxRecordMaxData),
		}
		if !reserveCounter(&globalStreams, globalStreamCap) {
			t.Fatal("reserve stream")
		}
		p := &muxPending{id: 1, inQ: newInboundQueue(muxInitWindow), dead: make(chan struct{})}
		p.inQ.push([]byte("parked"), false)
		trunk.mu.Lock()
		trunk.pending[1] = p
		trunk.mu.Unlock()
		done := make(chan struct{})
		go func() {
			trunk.dialPending(p, "127.0.0.1", port)
			close(done)
		}()
		trunk.kill()
		<-done
		// Stale drop after the fact must be a no-op for accounting.
		trunk.dropPending(p, true)
		if globalStreams.Load() != baseStreams {
			t.Fatalf("iter %d: globalStreams leak %d vs %d", i, globalStreams.Load(), baseStreams)
		}
		if globalTargets.Load() != baseTargets {
			t.Fatalf("iter %d: globalTargets leak %d vs %d", i, globalTargets.Load(), baseTargets)
		}
		if globalQueued.Load() != baseQueued {
			t.Fatalf("iter %d: globalQueued leak %d vs %d", i, globalQueued.Load(), baseQueued)
		}
	}
}

func TestAmplificationCap(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer conn.Close()
	s := &udpSession{conn: conn, peer: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9}}
	s.bytesRecv.Store(576)
	s.bytesSent.Store(576)
	if s.sendRaw(make([]byte, 2000), s.peer) || s.bytesSent.Load() != 576 {
		t.Fatal("send beyond 3x amplification cap must drop")
	}
	// Within cap: charged only if the write succeeds (some
	// sandboxes block UDP sendto entirely); a failed write must
	// not burn amplification allowance.
	if s.sendRaw(make([]byte, 100), s.peer) {
		if s.bytesSent.Load() != 676 {
			t.Fatal("successful send within cap must be charged")
		}
	} else if s.bytesSent.Load() != 576 {
		t.Fatal("failed send burned amplification allowance")
	}
	s.validated = true
	before := s.bytesSent.Load()
	if s.sendRaw(make([]byte, 5000), s.peer) && s.bytesSent.Load() != before+5000 {
		t.Fatal("validated session must not be capped")
	}
}

func TestDeliverCapAndDataAfterFIN(t *testing.T) {
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportUDP, modeUDPStream
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, make([]byte, 16), make([]byte, 32))
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer conn.Close()
	base := globalStreams.Load()
	s := &udpSession{
		sk: sk, sid: make([]byte, 16), conn: conn,
		peer:    &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9},
		done:    make(chan struct{}),
		expect:  1,
		pending: map[uint64][]byte{}, pendingFIN: map[uint64]bool{},
	}
	globalStreams.Add(1)
	// FIN at seq 1, then DATA at seq 2 must not deliver.
	s.onDataSeq(1, nil, true)
	s.onDataSeq(2, []byte("late"), false)
	for _, item := range s.deliverQueue {
		if len(item.data) > 0 {
			t.Fatal("DATA after FIN delivered")
		}
	}
	// Deliver queue overflow RSTs and closes.
	s.deliverBytes.Store(udpDeliverCap)
	s.deliver([]byte("x"), false)
	select {
	case <-s.done:
	default:
		t.Fatal("deliver overflow must close the session")
	}
	if globalStreams.Load() != base {
		t.Fatalf("globalStreams accounting off: %d vs %d", globalStreams.Load(), base)
	}
}

func TestOwnAddrBlocking(t *testing.T) {
	oldAddrs, oldPort, oldBlock := localAddrs, listenPort, cfg.blockPrivate
	defer func() { localAddrs, listenPort, cfg.blockPrivate = oldAddrs, oldPort, oldBlock }()
	localAddrs = []netip.Addr{netip.MustParseAddr("203.0.114.50")}
	listenPort = 43117
	ip := netip.MustParseAddr("203.0.114.50")
	cfg.blockPrivate = true
	if !isOwnBlocked(ip, 22) {
		t.Fatal("own public IP must be blocked on all ports when block on")
	}
	cfg.blockPrivate = false
	if isOwnBlocked(ip, 22) {
		t.Fatal("own IP other ports allowed when block off")
	}
	if !isOwnBlocked(ip, 43117) {
		t.Fatal("listen address always blocked")
	}
}

// Mux record data cap is 8192 including the 8-byte frame header, so
// frame payload caps at 8184; a full frame must round-trip at that cap.
func TestMuxFrameCapMatchesRecordCap(t *testing.T) {
	if muxRecordMaxData != 8192 || muxFrameMaxData != 8184 {
		t.Fatalf("mux caps record=%d frame=%d", muxRecordMaxData, muxFrameMaxData)
	}
}

// DATA chunk payload is a wire constant: clients reject chunks over
// 1200 stream bytes.
func TestUDPDataMaxWireConstant(t *testing.T) {
	if udpDataMax != 1200 {
		t.Fatalf("udpDataMax %d, want 1200", udpDataMax)
	}
}

func TestTicketReservedBytesMustBeZero(t *testing.T) {
	ticketKey = make([]byte, 32)
	psk := make([]byte, 32)
	ip := netip.MustParseAddr("203.0.114.9")
	for i := 20; i < 24; i++ {
		ticket := makeTicket(psk, ip, modeUDPStream)
		ticket[i] = 1
		if validTicket(ticket, psk, ip, modeUDPStream) {
			t.Fatalf("ticket with reserved byte %d set must be invalid", i)
		}
	}
}

func TestClassifyNetUnreach(t *testing.T) {
	if got := classifyDialErr(syscall.ENETUNREACH); got != statusNetUnreach {
		t.Fatalf("ENETUNREACH class %d, want %d", got, statusNetUnreach)
	}
	if got := classifyDialErr(syscall.EHOSTUNREACH); got != statusHostUnreach {
		t.Fatalf("EHOSTUNREACH class %d, want %d", got, statusHostUnreach)
	}
}

func TestOnAckClampsRwnd(t *testing.T) {
	s := &udpSession{unacked: map[uint64]*udpPkt{}, cwnd: 16 << 10, ssthresh: 2 << 20}
	s.onAck(0, 0, 64<<20, 0)
	if s.peerRwnd != 32<<20 {
		t.Fatalf("peerRwnd %d, want clamped to memory bound", s.peerRwnd)
	}
}

func TestFinArrivedAtClearedOnResolve(t *testing.T) {
	s := &udpSession{
		expect:     1,
		pending:    map[uint64][]byte{},
		pendingFIN: map[uint64]bool{},
	}
	s.onDataSeq(2, nil, true)
	if s.finArrivedAt.IsZero() {
		t.Fatal("parked FIN must stamp finArrivedAt")
	}
	s.onDataSeq(1, []byte("x"), false)
	if !s.recvFIN {
		t.Fatal("FIN should have resolved")
	}
	if !s.finArrivedAt.IsZero() {
		t.Fatal("finArrivedAt must clear when the FIN resolves")
	}
}

func TestPaddedWireLenMatchesSeal(t *testing.T) {
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportUDP, modeUDPStream
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, make([]byte, 16), make([]byte, 32))
	s := &udpSession{sk: sk, sid: make([]byte, 16)}
	for _, n := range []int{0, 1, 24, 100, 500, 1200, 1224} {
		wire := s.sealDatagram(&sk.s2c, udpDATA, 1, make([]byte, n))
		if len(wire) != paddedWireLen(n) {
			t.Fatalf("ptData %d: sealed %d, paddedWireLen %d", n, len(wire), paddedWireLen(n))
		}
	}
}

func TestDeliverCountsWriterChannelBytes(t *testing.T) {
	s := &udpSession{
		done:         make(chan struct{}),
		targetWriter: make(chan deliverItem, 4),
	}
	s.deliver([]byte("hello"), false)
	if got := s.deliverBytes.Load(); got != 5 {
		t.Fatalf("deliverBytes %d, want 5 while in writer channel", got)
	}
	if len(s.deliverQueue) != 0 {
		t.Fatal("item should have gone straight to the writer channel")
	}
	_, _, rwnd := s.ackFields()
	if rwnd != (512<<10)-5 {
		t.Fatalf("rwnd %d must reflect writer-channel bytes", rwnd)
	}
}

func TestBucketMapEvictsFullOnly(t *testing.T) {
	bm := newBucketMap(10, 10, 3)
	now := time.Now()
	// Two buckets refilled to full (idle), one still drained.
	bm.m["idle-a"] = &bucket{tokens: 9, last: now.Add(-time.Second)}
	bm.m["idle-b"] = &bucket{tokens: 0, last: now.Add(-2 * time.Second)}
	bm.m["victim"] = &bucket{tokens: 0, last: now}
	if !bm.allow("newcomer") {
		t.Fatal("newcomer must get a slot freed by a full bucket")
	}
	if _, ok := bm.m["victim"]; !ok {
		t.Fatal("drained bucket must never be evicted")
	}
	if _, ok := bm.m["newcomer"]; !ok {
		t.Fatal("newcomer must have its own bucket, not the overflow")
	}
	// With no full bucket to evict, new keys share the overflow and
	// the drained victim keeps its (empty) allowance.
	bm2 := newBucketMap(10, 10, 1)
	bm2.m["victim"] = &bucket{tokens: 0, last: time.Now()}
	bm2.allow("spoof")
	if _, ok := bm2.m["spoof"]; ok {
		t.Fatal("spoofed key must not displace a drained bucket")
	}
	if bm2.allow("victim") {
		t.Fatal("victim bucket must stay drained")
	}
	// One sweep evicts every full bucket it scans, so a burst of new
	// keys after idle slots exist gets individual buckets instead of
	// sharing the overflow one freed slot per sweep.
	bm3 := newBucketMap(10, 10, 21)
	for i := 0; i < 20; i++ {
		bm3.m["idle-"+string(rune('a'+i))] = &bucket{tokens: 10, last: now}
	}
	bm3.m["victim"] = &bucket{tokens: 0, last: now}
	for i := 0; i < 20; i++ {
		key := "new-" + string(rune('a'+i))
		if !bm3.allow(key) {
			t.Fatalf("newcomer %s must be allowed", key)
		}
		if _, ok := bm3.m[key]; !ok {
			t.Fatalf("newcomer %s must have its own bucket, not the overflow", key)
		}
	}
	if _, ok := bm3.m["victim"]; !ok {
		t.Fatal("drained bucket must survive the sweep")
	}
	if bm3.overflow != nil {
		t.Fatal("overflow bucket must not be used when idle slots were freed")
	}
}

func TestNonceOrderCompaction(t *testing.T) {
	nc := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	n := make([]byte, 16)
	for i := 0; i < 5000; i++ {
		n[0] = byte(i)
		n[1] = byte(i >> 8)
		if !nc.checkAndRecord(n, []byte("client")) {
			t.Fatalf("record %d failed", i)
		}
		nc.unrecord(n, []byte("client"))
	}
	if len(nc.m) != 0 {
		t.Fatalf("map should be empty, has %d", len(nc.m))
	}
	if len(nc.order) > 2048 {
		t.Fatalf("order grew unbounded under record/rollback cycles: %d", len(nc.order))
	}
	// A live record survives compaction and still rejects replays.
	n[0], n[1] = 0xaa, 0xbb
	if !nc.checkAndRecord(n, []byte("client")) {
		t.Fatal("record after compaction failed")
	}
	for i := 0; i < 5000; i++ {
		m := make([]byte, 16)
		m[0] = byte(i)
		m[1] = byte(i >> 8)
		nc.checkAndRecord(m, []byte("other"))
		nc.unrecord(m, []byte("other"))
	}
	if nc.checkAndRecord(n, []byte("client")) {
		t.Fatal("live record must still reject replay after compaction")
	}
}

func TestControlQueueDroppableCannotBlockEssential(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{trunk: trunk, wake: make(chan struct{}, 1)}
	// Flood with droppable NAT datagrams.
	for i := 0; i < 500; i++ {
		w.enqueueControl([]byte{1, 2, 3}, true)
	}
	if len(w.control) > controlDroppableCap {
		t.Fatalf("droppable frames exceeded their cap: %d", len(w.control))
	}
	// Essential frames still enqueue, evicting droppable ones.
	for i := 0; i < controlQueueCap; i++ {
		if !w.enqueueControl([]byte{9}, false) {
			t.Fatalf("essential frame %d blocked by droppable flood", i)
		}
	}
	for _, cf := range w.control {
		if cf.droppable {
			t.Fatal("droppable frames should have been evicted for essential ones")
		}
	}
	select {
	case <-trunk.dead:
		t.Fatal("trunk must not be killed by droppable flood")
	default:
	}
}

// sealClientDatagram builds a client-to-server FS datagram for tests.
func sealClientDatagram(s *udpSession, typ byte, seq uint64, data []byte) []byte {
	pt := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(pt[0:2], uint16(len(data)))
	copy(pt[2:], data)
	wire := append([]byte{}, s.sid...)
	wire = append(wire, typ)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	wire = append(wire, sb[:]...)
	return s.sk.c2s.aead.Seal(wire, nonceFor(&s.sk.c2s, seq), pt, s.sk.ad(0, typ, seq))
}

func testUDPSession(t *testing.T) (*udpSession, *net.UDPConn) {
	t.Helper()
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportUDP, modeUDPStream
	_, ephS := genEphemeral()
	sid := make([]byte, 16)
	sk := deriveKeys(psk, helloC, ephS, sid, make([]byte, 32))
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	s := &udpSession{
		sk: sk, sid: sid, conn: conn, mode: modeUDPStream,
		peer:        &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9},
		done:        make(chan struct{}),
		expect:      1,
		pending:     map[uint64][]byte{},
		pendingFIN:  map[uint64]bool{},
		dgramSeen:   map[uint64]bool{},
		lastCtrlSeq: map[byte]uint64{},
		unacked:     map[uint64]*udpPkt{},
		helloTime:   time.Now(),
		lastSeen:    time.Now(),
		cwnd:        16 << 10,
		peerRwnd:    256 << 10,
		pacerLast:   time.Now(),
		clientIP:    netip.MustParseAddr("127.0.0.1"),
		countedIP:   netip.MustParseAddr("127.0.0.1"),
	}
	return s, conn
}

func TestReplayedDataNoCreditOrLiveness(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	data := make([]byte, 24+5)
	copy(data[24:], "hello")
	pkt := sealClientDatagram(s, udpDATA, 1, data)
	ev := udpEvent{pkt: pkt, addr: s.peer}
	s.handleDatagram(ev)
	credited := s.bytesRecv.Load()
	if credited != int64(len(pkt)) {
		t.Fatalf("accepted datagram must credit bytesRecv, got %d", credited)
	}
	past := time.Now().Add(-time.Hour)
	s.lastSeen = past
	s.handleDatagram(ev)
	s.handleDatagram(ev)
	if s.bytesRecv.Load() != credited {
		t.Fatalf("replayed datagram inflated bytesRecv: %d -> %d", credited, s.bytesRecv.Load())
	}
	if !s.lastSeen.Equal(past) {
		t.Fatal("replayed datagram refreshed liveness")
	}
}

func TestMigrationDestCapAndNATUpdate(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	newIP := netip.MustParseAddr("127.0.0.2")
	s.nat = newNATTable(s.clientIP, 1024, func([]byte, []byte) bool { return true })
	nonce := make([]byte, 16)
	s.candidateNonce = nonce
	s.candidateExpiry = time.Now().Add(time.Minute)
	s.candidateAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}

	udpMu.Lock()
	saved := udpPerIP[ipKey(newIP)]
	udpPerIP[ipKey(newIP)] = udpPerIPCap
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		if saved == 0 {
			delete(udpPerIP, ipKey(newIP))
		} else {
			udpPerIP[ipKey(newIP)] = saved
		}
		udpMu.Unlock()
	}()

	seq := uint64(udpPATHRESP)<<56 | 1
	ev := udpEvent{pkt: sealClientDatagram(s, udpPATHRESP, seq, nonce), addr: s.candidateAddr}
	s.handleMigration(ev, udpPATHRESP, seq, ev.pkt[25:])
	if s.clientIP != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("migration to a capped destination must be rejected")
	}

	udpMu.Lock()
	udpPerIP[ipKey(newIP)] = udpPerIPCap - 1
	udpMu.Unlock()
	s.handleMigration(ev, udpPATHRESP, seq, ev.pkt[25:])
	if s.clientIP != newIP || s.countedIP != newIP {
		t.Fatalf("migration below cap must move charge, clientIP=%v countedIP=%v", s.clientIP, s.countedIP)
	}
	s.nat.mu.Lock()
	natIP := s.nat.clientIP
	s.nat.mu.Unlock()
	if natIP != newIP {
		t.Fatalf("NAT clientIP stale after migration: %v", natIP)
	}
	udpMu.Lock()
	got := udpPerIP[ipKey(newIP)]
	udpMu.Unlock()
	if got != udpPerIPCap {
		t.Fatalf("destination charge = %d, want %d", got, udpPerIPCap)
	}
}
