package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// makeTestHello builds a complete hello (fixed prefix, shaped
// padding, tag) for the given padding length.
func makeTestHello(psk []byte, transport, mode byte, padLen int) []byte {
	return makeTestHelloSeed(psk, transport, mode, padLen, 0x11)
}

func makeTestHelloSeed(psk []byte, transport, mode byte, padLen int, seed byte) []byte {
	helloC := make([]byte, helloFixedLen+padLen)
	helloC[0] = wireVer
	helloC[1] = transport
	helloC[2] = mode
	helloC[5] = 0xab
	helloC[6] = 0xcd
	for i := 0; i < 16; i++ {
		helloC[7+i] = seed + byte(i)
	}
	for i := 0; i < 32; i++ {
		helloC[23+i] = seed + 0x40 + byte(i)
	}
	masked := uint16(padLen) ^ binary.BigEndian.Uint16(helloC[7:9])
	binary.BigEndian.PutUint16(helloC[3:5], masked)
	copy(helloC[helloFixedLen:], shapedPad(padLen, 500))
	tag := hmacSHA256(psk, []byte("specter-v4 client-hello"), helloC)[:16]
	return append(helloC, tag...)
}

func testPSK(seed byte) []byte {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = seed + byte(i)
	}
	return psk
}

func TestParseHelloVariableLength(t *testing.T) {
	psk := testPSK(3)
	old := cfg.psks
	cfg.psks = [][]byte{psk}
	defer func() { cfg.psks = old }()

	for _, padLen := range []int{commonPadMin, commonPadMax} {
		hello := makeTestHello(psk, transportUDP, modeUDPMux, padLen)
		if len(hello) != 95+padLen {
			t.Fatalf("hello len %d want %d", len(hello), 95+padLen)
		}
		hi, ok := parseHello(hello)
		if !ok {
			t.Fatalf("padLen %d rejected", padLen)
		}
		if hi.padLen != padLen || !bytes.Equal(hi.psk, psk) {
			t.Fatalf("helloInfo mismatch: padLen=%d", hi.padLen)
		}
		if len(hi.helloC) != helloFixedLen+padLen ||
			!bytes.Equal(hi.nonce, hello[7:23]) ||
			!bytes.Equal(hi.ephC, hello[23:55]) ||
			!bytes.Equal(hi.ticket, hello[55:79]) {
			t.Fatal("helloInfo fields do not match the wire hello")
		}
	}

	// Pad lengths outside the common draw range are
	// accepted up to the bound: length shape is not
	// authenticated, and a peer drawing from a
	// PSK-independent distribution must not be rejected
	// for its choice of range.
	for _, padLen := range []int{0, commonPadMin - 1, commonPadMax + 1, helloPadMax} {
		if _, ok := parseHello(makeTestHello(psk, transportUDP, modeUDPMux, padLen)); !ok {
			t.Fatalf("padLen %d outside common range rejected", padLen)
		}
	}
	reject := map[string][]byte{
		"pad over bound": makeTestHello(psk, transportUDP, modeUDPMux, helloPadMax+1),
		"empty":          {},
		"short":          make([]byte, 94),
	}
	good := makeTestHello(psk, transportUDP, modeUDPMux, commonPadMin)
	reject["truncated"] = good[:len(good)-1]
	reject["extra byte"] = append(append([]byte{}, good...), 0)
	badTag := append([]byte{}, good...)
	badTag[len(badTag)-1] ^= 1
	reject["bad tag"] = badTag
	// Masked length that disagrees with the actual length.
	badLen := append([]byte{}, good...)
	badLen[4] ^= 1
	reject["length mismatch"] = badLen
	for name, hello := range reject {
		if _, ok := parseHello(hello); ok {
			t.Fatalf("%s: hello accepted", name)
		}
	}
}

func onesRatio(b []byte) float64 {
	ones := 0
	for _, c := range b {
		ones += popcount8(c)
	}
	return float64(ones) / float64(len(b)*8)
}

func TestShapedPadRatioAndNonzero(t *testing.T) {
	if shapedPad(0, 500) != nil {
		t.Fatal("zero-length pad should be nil")
	}
	for _, permille := range []int{350, 500, 650} {
		for _, n := range []int{32, 128, 512} {
			for trial := 0; trial < 30; trial++ {
				pad := shapedPad(n, permille)
				if len(pad) != n {
					t.Fatalf("pad len %d want %d", len(pad), n)
				}
				if r := onesRatio(pad); math.Abs(r-float64(permille)/1000) > 0.02 {
					t.Fatalf("permille %d n %d: ratio %.4f out of band", permille, n, r)
				}
				nonzero := false
				run := 0
				for _, c := range pad {
					if c != 0 {
						nonzero = true
						run = 0
					} else {
						run++
						if run >= 4 {
							t.Fatalf("permille %d n %d: zero run in pad", permille, n)
						}
					}
				}
				if !nonzero {
					t.Fatalf("permille %d n %d: all-zero pad", permille, n)
				}
			}
		}
	}
}

func TestBuildReplyFormat(t *testing.T) {
	psk := testPSK(9)
	hello := makeTestHello(psk, transportTCP, modeSingle, commonPadMin)
	helloC := hello[:len(hello)-16]
	_, ephS := genEphemeral()
	ip := netip.MustParseAddr("203.0.114.9")
	oldTicketKey := ticketKey
	ticketKey = make([]byte, 32)
	defer func() { ticketKey = oldTicketKey }()

	for _, padLen := range []int{0, 37, commonPadMax} {
		reply, err := buildReply(psk, helloC, nil, ephS, ip, true, true, padLen)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply) != replyFixedLen+padLen {
			t.Fatalf("reply len %d want %d", len(reply), replyFixedLen+padLen)
		}
		if reply[0] != wireVer || !bytes.Equal(reply[1:33], ephS) || reply[57] != 1 {
			t.Fatal("reply body fields mismatch")
		}
		decoded := int(binary.BigEndian.Uint16(reply[58:60]) ^ binary.BigEndian.Uint16(ephS[0:2]))
		if decoded != padLen {
			t.Fatalf("masked padLen decodes to %d want %d", decoded, padLen)
		}
		tag := hmacSHA256(psk, []byte("specter-v4 server-hello"), helloC, nil, reply[:replyBodyLen])[:16]
		if !bytes.Equal(tag, reply[replyBodyLen:replyFixedLen]) {
			t.Fatal("reply tag does not cover the 60-byte body")
		}
		if padLen > 0 {
			// The pad ratio is drawn per connection from
			// the full band, not fixed per PSK, so it
			// stays in band without converging to a
			// PSK-specific ratio.
			if r := onesRatio(reply[replyFixedLen:]); padLen >= 32 &&
				(r < 0.37 || r > 0.63) {
				t.Fatalf("reply pad ratio %.4f outside common band", r)
			}
		}
	}
}

func TestAmplificationCaps(t *testing.T) {
	for _, helloLen := range []int{31, 50, 100, 200, 576, 700, 1280} {
		for trial := 0; trial < 200; trial++ {
			pad := replyPadLenForUDP(helloLen)
			if pad < 0 || 16+replyFixedLen+pad > 3*helloLen {
				t.Fatalf("reply pad %d amplifies hello %d", pad, helloLen)
			}
			total := retryTotalLen(helloLen)
			if total > helloLen {
				t.Fatalf("retry total %d amplifies hello %d", total, helloLen)
			}
			if helloLen >= 128 && total < 128 {
				t.Fatalf("retry total %d below floor for hello %d", total, helloLen)
			}
			if helloLen >= commonHelloMax &&
				(total < commonHelloMin || total > commonHelloMax) {
				t.Fatalf("retry total %d outside common range", total)
			}
		}
	}
	// A cap below the common minimum wins over the minimum,
	// drawn uniformly under the cap rather than clamped to it.
	for trial := 0; trial < 50; trial++ {
		if pad := replyPadLenForUDP(50); pad < 0 || pad > 58 {
			t.Fatalf("capped pad %d outside 0..58 (3*50-92)", pad)
		}
	}
	if pad := replyPadLenForUDP(30); pad != 0 {
		t.Fatalf("capped pad %d want 0", pad)
	}
}

func TestParsePtDataShapedPadding(t *testing.T) {
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	pt := []byte{0, byte(len(target))}
	pt = append(pt, target...)
	pt = append(pt, shapedPad(200, 420)...)
	// Shaped padding is the hello exception; session
	// datagrams carry zero padding, verified on receipt.
	data, ok := parseHelloPtData(pt)
	if !ok || !bytes.Equal(data, target) {
		t.Fatalf("hello shaped padding rejected: ok=%v data=%v", ok, data)
	}
	if _, ok := parsePtData(pt); ok {
		t.Fatal("session shaped padding accepted")
	}
	zero := append([]byte{0, byte(len(target))}, target...)
	zero = append(zero, make([]byte, 200)...)
	if data, ok := parsePtData(zero); !ok || !bytes.Equal(data, target) {
		t.Fatalf("session zero padding rejected: ok=%v data=%v", ok, data)
	}
	if _, ok := parsePtData([]byte{0, 5, 1, 2}); ok {
		t.Fatal("overlong dlen accepted")
	}
	if _, ok := parsePtData([]byte{0}); ok {
		t.Fatal("short pt accepted")
	}
}

// buildUDPHelloPkt seals a hello target into a datagram of exactly
// total bytes, with cookieTail (expiry|cookie) appended when set.
func buildUDPHelloPkt(t *testing.T, psk, hello, sid []byte, mode byte, seq uint64, target []byte, total int, cookieTail []byte) []byte {
	t.Helper()
	helloC := hello[:len(hello)-16]
	ptLen := total - len(hello) - 25 - len(cookieTail) - 16
	if ptLen < 2+len(target) {
		t.Fatalf("total %d too small for hello %d", total, len(hello))
	}
	pt := make([]byte, 0, ptLen)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(target)))
	pt = append(pt, lb[:]...)
	pt = append(pt, target...)
	pt = append(pt, shapedPad(ptLen-len(pt), 500)...)
	_, _, helloKeys := deriveEarlyKeys(psk, helloC)
	shell := &sessionKeys{transport: transportUDP, mode: mode, sid: append([]byte{}, sid...)}
	ct := sealWith(shell, &helloKeys, 0, udpHELLO, seq, pt)
	helloKeys.zeroize()
	pkt := append([]byte{}, hello...)
	pkt = append(pkt, sid...)
	pkt = append(pkt, udpHELLO)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	pkt = append(pkt, sb[:]...)
	pkt = append(pkt, ct...)
	pkt = append(pkt, cookieTail...)
	if len(pkt) != total {
		t.Fatalf("pkt len %d want %d", len(pkt), total)
	}
	return pkt
}

// captureWriter records datagrams instead of sending them, so
// hello handling is testable without UDP sockets.
type captureWriter struct {
	mu   sync.Mutex
	pkts [][]byte
}

func (w *captureWriter) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pkts = append(w.pkts, append([]byte{}, b...))
	return len(b), nil
}

func (w *captureWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.pkts)
}

func (w *captureWriter) at(t *testing.T, i int) []byte {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if i < 0 || i >= len(w.pkts) {
		t.Fatalf("datagram %d not captured (have %d)", i, len(w.pkts))
	}
	return w.pkts[i]
}

func TestUDPHelloRetryThenReply(t *testing.T) {
	psk := testPSK(21)
	oldPSKs, oldMux := cfg.psks, cfg.muxOn
	oldTicket, oldCookie, oldBucket := ticketKey, cookieKey, udpGlobalBucket
	cfg.psks = [][]byte{psk}
	cfg.muxOn = true
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	udpGlobalBucket = nil
	defer func() {
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		ticketKey, cookieKey, udpGlobalBucket = oldTicket, oldCookie, oldBucket
	}()

	server := &captureWriter{}
	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}

	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x50 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP, modeUDPMux, commonPadMin, 0x31)
	target := []byte{}
	total := commonHelloMin + 10
	pkt0 := buildUDPHelloPkt(t, psk, hello, sid, modeUDPMux, 0, target, total, nil)

	// A total beyond the datagram bound is rejected;
	// totals inside the bound are accepted whatever range
	// the peer drew them from.
	tooBig := buildUDPHelloPkt(t, psk, hello, sid, modeUDPMux, 0, target,
		udpMaxDatagram+1, nil)
	handleUDPHello(server, clientAddr, tooBig)
	if server.count() != 0 {
		t.Fatal("oversize hello got a response")
	}

	// Seq 0 without a ticket earns a stateless RETRY no larger
	// than the hello.
	handleUDPHello(server, clientAddr, pkt0)
	retry := server.at(t, 0)
	if len(retry) > len(pkt0) || len(retry) < 128 {
		t.Fatalf("retry len %d, hello len %d", len(retry), len(pkt0))
	}
	if !bytes.Equal(retry[0:16], sid) || retry[16] != udpRETRY ||
		!bytes.Equal(retry[17:25], make([]byte, 8)) {
		t.Fatal("retry header mismatch")
	}
	expiry := binary.BigEndian.Uint32(retry[25:29])
	cookie := retry[29:61]
	nonce, ephC := hello[7:23], hello[23:55]
	if !validCookie(psk, netip.MustParseAddr("127.0.0.1"), clientAddr.Port, nonce, ephC, sid, modeUDPMux, target, expiry, cookie) {
		t.Fatal("retry cookie does not validate")
	}
	if r := onesRatio(retry[61:]); r < 0.37 || r > 0.63 {
		t.Fatalf("retry pad ratio %.4f outside common band", r)
	}
	if _, exists := udpSessions[string(sid)]; exists {
		t.Fatal("RETRY created session state")
	}

	// Seq 1 with the cookie establishes the session; the reply
	// datagram carries shaped padding within the 3x cap.
	tail := make([]byte, 0, 36)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], expiry)
	tail = append(tail, eb[:]...)
	tail = append(tail, cookie...)
	total1 := commonHelloMax
	pkt1 := buildUDPHelloPkt(t, psk, hello, sid, modeUDPMux, 1, target, total1, tail)
	before := server.count()
	handleUDPHello(server, clientAddr, pkt1)
	// The reply is written before the session goroutine starts;
	// later datagrams (STATUS) may follow it.
	replyDgram := server.at(t, before)
	if len(replyDgram) > 3*len(pkt1) {
		t.Fatalf("reply %d amplifies hello %d beyond 3x", len(replyDgram), len(pkt1))
	}
	if !bytes.Equal(replyDgram[0:16], sid) {
		t.Fatal("reply sid mismatch")
	}
	reply := replyDgram[16:]
	if len(reply) < replyFixedLen || reply[0] != wireVer {
		t.Fatalf("reply too short or bad version: %d bytes", len(reply))
	}
	padLen := int(binary.BigEndian.Uint16(reply[58:60]) ^ binary.BigEndian.Uint16(reply[1:3]))
	if len(reply) != replyFixedLen+padLen {
		t.Fatalf("reply len %d, masked padLen %d", len(reply), padLen)
	}
	if padLen < commonPadMin || padLen > commonPadMax {
		t.Fatalf("reply padLen %d outside common range [%d,%d]",
			padLen, commonPadMin, commonPadMax)
	}
	helloC := hello[:len(hello)-16]
	tag := hmacSHA256(psk, []byte("specter-v4 server-hello"), helloC, sid, reply[:replyBodyLen])[:16]
	if !bytes.Equal(tag, reply[replyBodyLen:replyFixedLen]) {
		t.Fatal("reply tag mismatch")
	}

	udpMu.Lock()
	s := udpSessions[string(sid)]
	udpMu.Unlock()
	if s == nil {
		t.Fatal("session not registered")
	}
	defer func() {
		s.close()
		select {
		case <-s.runDone:
		case <-time.After(5 * time.Second):
			t.Error("session actor did not exit")
		}
	}()
	if s.bytesRecv.Load() != int64(len(pkt1)) {
		t.Fatalf("bytesRecv %d want %d", s.bytesRecv.Load(), len(pkt1))
	}
	if !bytes.Equal(s.replyDgram, replyDgram) {
		t.Fatal("stored reply datagram differs from the wire reply")
	}
	if s.bytesSent.Load() < int64(len(replyDgram)) {
		t.Fatalf("bytesSent %d below reply length %d", s.bytesSent.Load(), len(replyDgram))
	}
}

func TestUDPRepeatedHelloResendAccounting(t *testing.T) {
	psk := testPSK(33)
	oldPSKs, oldBucket := cfg.psks, udpGlobalBucket
	cfg.psks = [][]byte{psk}
	udpGlobalBucket = nil
	defer func() { cfg.psks, udpGlobalBucket = oldPSKs, oldBucket }()

	server := &captureWriter{}
	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54322}

	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x70 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP, modeUDPStream, commonPadMin, 0x41)
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	replyDgram := append(append([]byte{}, sid...), shapedPad(116, 500)...)
	s := &udpSession{
		sid:         append([]byte{}, sid...),
		sidKey:      string(sid),
		mode:        modeUDPStream,
		helloNonce:  append([]byte{}, hello[7:23]...),
		ephC:        append([]byte{}, hello[23:55]...),
		replyDgram:  replyDgram,
		earlyTarget: target,
		helloIP:     netip.MustParseAddr("127.0.0.1"),
		helloPort:   clientAddr.Port,
		peerIP:      netip.MustParseAddr("127.0.0.1"),
		peerPort:    clientAddr.Port,
	}
	// 150 + 132 <= 3*100 allows the resend on actual length; a
	// fixed 576 charge would deny it.
	s.bytesRecv.Store(100)
	s.bytesSent.Store(150)
	udpMu.Lock()
	udpSessions[s.sidKey] = s
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		delete(udpSessions, s.sidKey)
		udpMu.Unlock()
	}()

	// The repeated hello is the complete authenticated
	// datagram, not just its plaintext prefix.
	pkt := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPStream, 0, target, commonHelloMin, nil)
	handleUDPHello(server, clientAddr, pkt)
	got := server.at(t, 0)
	if !bytes.Equal(got, replyDgram) {
		t.Fatal("resend datagram differs from stored reply")
	}
	if s.bytesSent.Load() != 150+int64(len(replyDgram)) || s.resendCnt != 1 {
		t.Fatalf("bytesSent %d resendCnt %d after resend", s.bytesSent.Load(), s.resendCnt)
	}

	// Now the actual-length check denies a further resend.
	s.helloMu.Lock()
	s.lastResend = time.Time{}
	s.helloMu.Unlock()
	handleUDPHello(server, clientAddr, pkt)
	if server.count() != 1 {
		t.Fatal("resend past the amplification cap was sent")
	}
	if s.bytesSent.Load() != 150+int64(len(replyDgram)) {
		t.Fatal("denied resend still charged bytesSent")
	}
}

func TestTCPVariableHelloAndReply(t *testing.T) {
	psk := testPSK(45)
	oldPSKs, oldTicket := cfg.psks, ticketKey
	cfg.psks = [][]byte{psk}
	ticketKey = make([]byte, 32)
	defer func() { cfg.psks, ticketKey = oldPSKs, oldTicket }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		handleTCP(c, func() {})
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	padLen := commonPadMax
	hello := makeTestHelloSeed(psk, transportTCP, modeSingle, padLen, 0x51)
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, replyBodyLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatalf("read reply body: %v", err)
	}
	replyPad := int(binary.BigEndian.Uint16(body[58:60]) ^ binary.BigEndian.Uint16(body[1:3]))
	if replyPad < commonPadMin || replyPad > commonPadMax {
		t.Fatalf("reply pad %d outside common range", replyPad)
	}
	rest := make([]byte, 16+replyPad)
	if _, err := io.ReadFull(conn, rest); err != nil {
		t.Fatalf("read reply tag+pad: %v", err)
	}
	helloC := hello[:len(hello)-16]
	tag := hmacSHA256(psk, []byte("specter-v4 server-hello"), helloC, nil, body)[:16]
	if !bytes.Equal(tag, rest[:16]) {
		t.Fatal("TCP reply tag mismatch")
	}
	if body[57] != 0 {
		t.Fatal("early flag set without a ticket")
	}
	conn.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleTCP did not exit after client close")
	}
}
