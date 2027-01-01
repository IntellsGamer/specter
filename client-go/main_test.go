package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func setupPSK(t *testing.T) {
	t.Helper()
	psk = bytes.Repeat([]byte{0xab}, 32)
	cfg = Config{Server: "127.0.0.1", Port: 43117, IdleTimeoutSec: 180}
	cfgPath = t.TempDir() + "/config.json"
}

// Simulate the server side of the handshake and verify the client accepts.
func TestHandshakeAndRecords(t *testing.T) {
	setupTicketCache(t)
	// The reply below is early-accepted, which requires
	// a presented ticket.
	saveTicket(freshTicket(0x11), transportTCP, modeSingle)
	h, err := makeHello(transportTCP, modeSingle)
	if err != nil {
		t.Fatal(err)
	}
	if pad := len(h.helloC) - helloFixedLen; pad < helloPadMin ||
		pad > helloPadMax || len(h.tag) != 16 {
		t.Fatalf("hello sizes %d %d, pad outside accepted range", len(h.helloC), len(h.tag))
	}
	if got := int(binary.BigEndian.Uint16(h.helloC[3:5]) ^
		binary.BigEndian.Uint16(h.helloC[7:9])); got != len(h.helloC)-helloFixedLen {
		t.Fatalf("masked hello padLen %d, want %d", got, len(h.helloC)-helloFixedLen)
	}
	// Server verifies tag.
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 client-hello"))
	mac.Write(h.helloC)
	if !hmac.Equal(mac.Sum(nil)[:16], h.tag) {
		t.Fatal("client tag mismatch")
	}
	ephC := h.helloC[23:55]
	privS := make([]byte, 32)
	_, _ = rand.Read(privS)
	ephS, _ := curve25519.X25519(privS, curve25519.Basepoint)
	sharedS, err := curve25519.X25519(privS, ephC)
	if err != nil {
		t.Fatal(err)
	}
	reply := []byte{wireVer}
	reply = append(reply, ephS...)
	reply = append(reply, freshTicket(0x42)...) // ticket
	reply = append(reply, 1)                    // earlyAccepted
	masked := uint16(123) ^ binary.BigEndian.Uint16(ephS[0:2])
	reply = append(reply, byte(masked>>8), byte(masked))
	mac = hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 server-hello"))
	mac.Write(h.helloC)
	mac.Write(reply)
	replyTag := append(reply, mac.Sum(nil)[:16]...)
	accepted, replyPad, err := h.verifyReply(replyTag, nil)
	if err != nil || !accepted || replyPad != 123 {
		t.Fatalf("verifyReply: %v accepted=%v pad=%d", err, accepted, replyPad)
	}
	// Server derives the same FS keys (directions swapped from its view).
	serverKS := &keySet{}
	deriveFSKeys(h.helloC, ephS, nil, sharedS, serverKS)
	var rng uint64 = 42
	// Client -> server record: seal with c2s, open as server would (dir 0
	// is baked into sealRecord/openRecordPt as c2s/s2c respectively, so
	// emulate by swapping: openRecordPt uses dir=1; instead verify via a
	// manual open with dir 0).
	data := []byte("hello specter")
	rec := sealRecord(nil, h.ks.c2s, h.ks.c2sIV, 0, modeSingle, recData, data, &rng)
	ln := int(binary.BigEndian.Uint16(rec[:2]))
	if ln != len(rec)-2 {
		t.Fatalf("record len field %d vs %d", ln, len(rec)-2)
	}
	pt, err := serverKS.c2s.Open(nil, nonceFor(serverKS.c2sIV, 0), rec[2:],
		adFor(transportTCP, modeSingle, 0, 0, 0, nil))
	if err != nil {
		t.Fatalf("server open c2s: %v", err)
	}
	if pt[0] != recData || !bytes.Equal(pt[3:3+len(data)], data) {
		t.Fatal("c2s plaintext mismatch")
	}
	// Server -> client: seal manually with s2c, open via openRecordPt.
	pt2 := append([]byte{recStatus, 0, 1, 0}, make([]byte, 60)...)
	body := serverKS.s2c.Seal(nil, nonceFor(serverKS.s2cIV, 0), pt2,
		adFor(transportTCP, modeSingle, 1, 0, 0, nil))
	typ, got, err := openRecordPt(body, h.ks.s2c, h.ks.s2cIV, 0, modeSingle)
	if err != nil || typ != recStatus || len(got) != 1 || got[0] != 0 {
		t.Fatalf("open s2c: typ=%d got=%v err=%v", typ, got, err)
	}
	// Wrong seq must fail (counter nonce + AD).
	if _, _, err := openRecordPt(body, h.ks.s2c, h.ks.s2cIV, 1, modeSingle); err == nil {
		t.Fatal("replay with wrong seq accepted")
	}
}

func TestUDPSealOpen(t *testing.T) {
	setupPSK(t)
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	sid := bytes.Repeat([]byte{7}, 16)
	// Fake FS keys on both sides.
	shared := bytes.Repeat([]byte{9}, 32)
	ephS := bytes.Repeat([]byte{3}, 32)
	deriveFSKeys(h.helloC, ephS, sid, shared, h.ks)
	u := &udpSession{ks: h.ks, sid: sid, mode: modeUDPStream, rng: 1,
		earlyUntil: time.Now().Add(time.Minute)}
	payload := append(make([]byte, udpDataPrefix), []byte("payload")...)
	dg := u.seal(udpData, 5, payload, false)
	if len(dg) > udpMaxTotal {
		t.Fatalf("datagram too large %d", len(dg))
	}
	// Server-side open: c2s keys, dir 0.
	pt, err := h.ks.c2s.Open(nil, nonceFor(h.ks.c2sIV, 5), dg[udpHdrLen:],
		adFor(transportUDP, modeUDPStream, 0, udpData, 5, sid))
	if err != nil {
		t.Fatalf("server open data: %v", err)
	}
	dlen := int(binary.BigEndian.Uint16(pt[:2]))
	if !bytes.Equal(pt[2:2+dlen], payload) {
		t.Fatal("data payload mismatch")
	}
	// Server -> client datagram opens via u.open (dir 1, s2c keys).
	srvPt := append([]byte{0, byte(len(payload))}, payload...)
	srvPt = append(srvPt, make([]byte, 40)...)
	srvDg := append(append([]byte(nil), sid...), udpData)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], 9)
	srvDg = append(srvDg, sb[:]...)
	srvDg = h.ks.s2c.Seal(srvDg, nonceFor(h.ks.s2cIV, 9), srvPt,
		adFor(transportUDP, modeUDPStream, 1, udpData, 9, sid))
	typ, seq, data, early, err := u.open(srvDg)
	if err != nil || typ != udpData || seq != 9 || early || !bytes.Equal(data, payload) {
		t.Fatalf("open s2c: typ=%d seq=%d early=%v err=%v", typ, seq, early, err)
	}
	// ACK seq field encodes (type<<56)|counter.
	ack := u.seal(udpAck, 5, make([]byte, 24), false)
	gotSeq := binary.BigEndian.Uint64(ack[17:25])
	if gotSeq != uint64(udpAck)<<56|5 {
		t.Fatalf("ack seq field %x", gotSeq)
	}
	if _, err := h.ks.c2s.Open(nil, nonceFor(h.ks.c2sIV, gotSeq), ack[udpHdrLen:],
		adFor(transportUDP, modeUDPStream, 0, udpAck, gotSeq, sid)); err != nil {
		t.Fatalf("server open ack: %v", err)
	}
}

// Cross-check against the Python implementation's published vectors:
// psk=00..1f, client_random=01020304, nonce=10..1f, alice eph, zero ticket.
func TestPythonVectors(t *testing.T) {
	psk = make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i)
	}
	alicePub := []byte{0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc,
		0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
		0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a}
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = byte(0x10 + i)
	}
	helloC := []byte{wireVer, transportTCP, modeSingle, 1, 2, 3, 4}
	helloC = append(helloC, nonce...)
	helloC = append(helloC, alicePub...)
	helloC = append(helloC, make([]byte, 24)...)
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 client-hello"))
	mac.Write(helloC)
	if got := mac.Sum(nil)[:16]; !bytes.Equal(got,
		[]byte{0xc3, 0xd7, 0xb5, 0x2a, 0x9f, 0x26, 0xd1, 0xed, 0x72, 0xaf, 0xa8, 0xfc, 0x4f, 0xdf, 0xac, 0xd7}) {
		t.Fatalf("tagC %x", got)
	}
	_, _, hello, _, _, _, raw := earlyKeys(helloC, nonce)
	_ = hello
	// raw[0]=EHK, raw[1]=early c2s key, raw[5]=hello key (see earlyKeys).
	wantEHK := []byte{0x8d, 0x02, 0x14, 0x6f, 0x5f, 0x71, 0x00, 0x4d, 0x22, 0xd1, 0xe9, 0xad,
		0xf2, 0xd9, 0x3e, 0xdf, 0x4a, 0x88, 0xea, 0xf9, 0x3b, 0x3e, 0x3f, 0x70,
		0xa1, 0x5e, 0xa8, 0x83, 0x83, 0x38, 0x76, 0x28}
	if !bytes.Equal(raw[0], wantEHK) {
		t.Fatalf("EHK %x", raw[0])
	}
	wantEarlyC2S := []byte{0x68, 0x05, 0x0d, 0x57, 0x37, 0xe8, 0x54, 0xa7, 0x36, 0xd0, 0x14, 0x0c,
		0x72, 0x96, 0x66, 0xd7, 0x5b, 0x18, 0x50, 0xc2, 0xe0, 0x71, 0x48, 0x49,
		0xcf, 0x3c, 0x9d, 0x07, 0x01, 0x98, 0xf1, 0x1c}
	if !bytes.Equal(raw[1], wantEarlyC2S) {
		t.Fatalf("early c2s key %x", raw[1])
	}
}

func TestMuxQueueAccounting(t *testing.T) {
	trunk := &muxTrunk{streams: map[uint32]*muxStream{},
		control: make(chan ctrlItem, 128), wake: make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}}
	s := &muxStream{trunk: trunk, id: 1, changed: make(chan struct{}),
		recvTgt: muxInitWin, openRes: make(chan byte, 1)}
	if !s.pushInbound([]byte("abc"), false) || !s.pushInbound([]byte("de"), true) {
		t.Fatal("push failed")
	}
	if trunk.queued.Load() != 5 {
		t.Fatalf("queued=%d", trunk.queued.Load())
	}
	if s.pushInbound([]byte("x"), false) {
		t.Fatal("DATA after FIN accepted")
	}
	buf := make([]byte, 16)
	n, err := s.Read(buf)
	if err != nil || string(buf[:n]) != "abcde" {
		t.Fatalf("read %q %v", buf[:n], err)
	}
	s.killLocal(1)
	if trunk.queued.Load() != 0 {
		t.Fatalf("queued after kill=%d (leak)", trunk.queued.Load())
	}
}

func TestPadAndAddr(t *testing.T) {
	var rng uint64 = 7
	for _, total := range []int{50, 500, 2000, 9000} {
		p := padLen(total, &rng)
		if p < 0 || p > 512 {
			t.Fatalf("padLen(%d)=%d", total, p)
		}
	}
	atyp, host, port, n, err := parseAddr([]byte{3, 4, 'a', '.', 'b', 'c', 0x01, 0xbb})
	if err != nil || atyp != 3 || host != "a.bc" || port != 443 || n != 8 {
		t.Fatalf("parseAddr: %d %s %d %d %v", atyp, host, port, n, err)
	}
	if _, _, _, _, err := parseAddr([]byte{9, 1, 2}); err == nil {
		t.Fatal("bad atyp accepted")
	}
}

// Full records carry zero padding; oversize dlen and nonzero pad are
// rejected on read.
func TestFullRecordPadZero(t *testing.T) {
	setupPSK(t)
	ks := &keySet{}
	deriveFSKeys(bytes.Repeat([]byte{1}, 79), bytes.Repeat([]byte{2}, 32),
		nil, bytes.Repeat([]byte{3}, 32), ks)
	var rng uint64 = 99
	full := bytes.Repeat([]byte{0x55}, singleMaxData)
	rec := sealRecord(nil, ks.c2s, ks.c2sIV, 0, modeSingle, recData, full, &rng)
	if want := 2 + 3 + singleMaxData + 16; len(rec) != want {
		t.Fatalf("full record wire len %d want %d (pad must be 0)", len(rec), want)
	}
	frame := bytes.Repeat([]byte{0x66}, muxMaxFrame)
	rec = sealRecord(nil, ks.c2s, ks.c2sIV, 1, modeMux, recData, frame, &rng)
	if want := 2 + 3 + muxMaxFrame + 16; len(rec) != want {
		t.Fatalf("full mux record wire len %d want %d", len(rec), want)
	}
	// Nonzero pad rejected.
	pt := []byte{recData, 0, 1, 'x', 0, 0, 7}
	body := ks.s2c.Seal(nil, nonceFor(ks.s2cIV, 0), pt,
		adFor(transportTCP, modeSingle, 1, 0, 0, nil))
	if _, _, err := openRecordPt(body, ks.s2c, ks.s2cIV, 0, modeSingle); err == nil {
		t.Fatal("nonzero pad accepted")
	}
	// dlen beyond mode cap rejected (mux cap 8192).
	big := make([]byte, 3+muxMaxFrame+1)
	big[0] = recData
	binary.BigEndian.PutUint16(big[1:3], muxMaxFrame+1)
	body = ks.s2c.Seal(nil, nonceFor(ks.s2cIV, 1), big,
		adFor(transportTCP, modeMux, 1, 0, 1, nil))
	if _, _, err := openRecordPt(body, ks.s2c, ks.s2cIV, 1, modeMux); err == nil {
		t.Fatal("oversize dlen accepted")
	}
	// Pad beyond 512 rejected.
	pt = append([]byte{recData, 0, 1, 'x'}, make([]byte, 600)...)
	body = ks.s2c.Seal(nil, nonceFor(ks.s2cIV, 2), pt,
		adFor(transportTCP, modeSingle, 1, 0, 2, nil))
	if _, _, err := openRecordPt(body, ks.s2c, ks.s2cIV, 2, modeSingle); err == nil {
		t.Fatal("oversize pad accepted")
	}
}

// Duplicate SYNACK must not reset credit; WIN credit that raced ahead
// is preserved; malformed SYNACK is rejected.
func TestSynackHandling(t *testing.T) {
	trunk := &muxTrunk{streams: map[uint32]*muxStream{},
		control: make(chan ctrlItem, 128), wake: make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}}
	s := &muxStream{trunk: trunk, id: 7, changed: make(chan struct{}),
		recvTgt: muxInitWin, openRes: make(chan byte, 1), credit: 5000}
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], muxInitWin)
	if !trunk.handleSynack(s, d[:]) {
		t.Fatal("valid SYNACK rejected")
	}
	if s.credit != muxInitWin+5000 {
		t.Fatalf("credit %d, WIN-ahead credit erased", s.credit)
	}
	s.credit = 123
	if !trunk.handleSynack(s, d[:]) {
		t.Fatal("duplicate SYNACK not ignored")
	}
	if s.credit != 123 {
		t.Fatalf("duplicate SYNACK reset credit to %d", s.credit)
	}
	s2 := &muxStream{trunk: trunk, id: 9, changed: make(chan struct{}),
		recvTgt: muxInitWin, openRes: make(chan byte, 1)}
	if trunk.handleSynack(s2, []byte{1, 2}) {
		t.Fatal("malformed SYNACK accepted")
	}
}

// CloseGraceful flushes queued DATA+FIN and emits no RST.
func TestTeardownFlush(t *testing.T) {
	setupPSK(t)
	ks := &keySet{}
	deriveFSKeys(bytes.Repeat([]byte{1}, 79), bytes.Repeat([]byte{2}, 32),
		nil, bytes.Repeat([]byte{3}, 32), ks)
	client, server := net.Pipe()
	trunk := &muxTrunk{
		conn: client, ks: ks,
		streams: map[uint32]*muxStream{}, control: make(chan ctrlItem, 128),
		wake: make(chan struct{}, 1), winPending: map[uint32]winEntry{},
		dgSinks: map[dgSink]bool{}, dgByDest: map[string]dgDestEntry{},
		rng: 7, nextID: 1,
	}
	s := &muxStream{trunk: trunk, id: 1, changed: make(chan struct{}),
		recvTgt: muxInitWin, openRes: make(chan byte, 1),
		credit: muxInitWin, synSent: true}
	trunk.streams[1] = s
	trunk.order = []uint32{1}
	if _, err := s.Write([]byte("request-bytes")); err != nil {
		t.Fatal(err)
	}
	_ = s.CloseWrite()
	go trunk.writerLoop()
	done := make(chan struct{})
	go func() {
		_ = s.CloseGraceful()
		close(done)
		_ = server.Close()
	}()
	// Read sealed records from the server end and decode frames.
	var seq uint64
	var frames []byte
	types := []byte{}
	buf := make([]byte, 65536)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, err := server.Read(buf)
		if err != nil {
			break
		}
		frames = append(frames, buf[:n]...)
		for len(frames) >= 2 {
			ln := int(binary.BigEndian.Uint16(frames[:2]))
			if len(frames) < 2+ln {
				break
			}
			typ, data, err := openRecordPt(frames[2:2+ln], ks.c2s, ks.c2sIV, seq, modeMux)
			_ = typ
			if err != nil {
				// openRecordPt expects s2c direction; decode manually.
				pt, err2 := ks.c2s.Open(nil, nonceFor(ks.c2sIV, seq), frames[2:2+ln],
					adFor(transportTCP, modeMux, 0, 0, seq, nil))
				if err2 != nil {
					t.Fatalf("decode record: %v", err2)
				}
				dlen := int(binary.BigEndian.Uint16(pt[1:3]))
				data = pt[3 : 3+dlen]
			}
			seq++
			types = append(types, data[4])
			if data[4] == muxDATA && string(data[muxFrameHdr:]) != "request-bytes" {
				t.Fatalf("DATA payload %q", data[muxFrameHdr:])
			}
			if data[4] == muxDATA && data[5]&1 == 0 {
				t.Fatal("DATA without FIN flag, FIN not flushed with data")
			}
			frames = frames[2+ln:]
		}
		select {
		case <-done:
			goto finished
		default:
		}
	}
finished:
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("CloseGraceful did not return")
	}
	for _, ft := range types {
		if ft == muxRST {
			t.Fatal("RST emitted on graceful teardown")
		}
	}
	found := false
	for _, ft := range types {
		if ft == muxDATA {
			found = true
		}
	}
	if !found {
		t.Fatalf("queued DATA never flushed, frame types %v", types)
	}
	trunk.kill()
	_ = server.Close()
}

// Cookie-retry hello seals at seq 1, first hello at seq 0, and both
// datagrams share the total drawn from the accepted UDP hello range.
func TestCookieHelloSeq(t *testing.T) {
	setupPSK(t)
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	sid := bytes.Repeat([]byte{7}, 16)
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	helloLen := len(h.helloC) + helloTagLen
	need := len(h.helloC) + helloTagLen + 16 + 9 + 16 + 36 + 2 + len(target)
	first, err := buildHelloDatagram(h, sid, modeUDPStream, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) < max(udpHelloMin, need) || len(first) > udpHelloMax {
		t.Fatalf("hello len %d outside accepted range [%d,%d]",
			len(first), max(udpHelloMin, need), udpHelloMax)
	}
	seq := binary.BigEndian.Uint64(first[helloLen+16+1 : helloLen+16+9])
	if seq != 0 {
		t.Fatalf("first hello seq %d", seq)
	}
	cookie := make([]byte, 36)
	retry, err := buildHelloDatagram(h, sid, modeUDPStream, target, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if len(retry) != len(first) {
		t.Fatalf("retry hello len %d, want same total %d", len(retry), len(first))
	}
	seq = binary.BigEndian.Uint64(retry[helloLen+16+1 : helloLen+16+9])
	if seq != 1 {
		t.Fatalf("cookie hello seq %d, want 1", seq)
	}
	// Retry plaintext opens under hello key seq 1, not seq 0.
	body := retry[helloLen+16+9 : len(retry)-36]
	if _, err := h.ks.hello.Open(nil, nonceFor(h.ks.helloIV, 1), body,
		adFor(transportUDP, modeUDPStream, 0, udpHello, 1, sid)); err != nil {
		t.Fatalf("cookie hello open seq1: %v", err)
	}
	if _, err := h.ks.hello.Open(nil, nonceFor(h.ks.helloIV, 0), body,
		adFor(transportUDP, modeUDPStream, 0, udpHello, 0, sid)); err == nil {
		t.Fatal("cookie hello also opens at seq 0")
	}
}

// UDPDG seqs carry the type in the high byte like other control types;
// the server drops datagrams without it.
func TestControlSeqUDPDG(t *testing.T) {
	if got := controlSeq(udpUDPDG, 7); got != uint64(udpUDPDG)<<56|7 {
		t.Fatalf("controlSeq(udpUDPDG,7) = %x", got)
	}
	if udpMaxChunk != 1200 {
		t.Fatalf("udpMaxChunk %d, want 1200", udpMaxChunk)
	}
}

// The shared SPECTER_UDP_MBPS spelling matches the
// server's exact JSON number grammar, and the ceiling
// reads the validated startup value, not the
// environment again.
func TestUdpMbpsSpelling(t *testing.T) {
	for _, s := range []string{"400", "4e2", "400.0"} {
		if v, err := parsePlainDecimalFloat(s); err != nil ||
			v != 400 {
			t.Errorf("parsePlainDecimalFloat(%q) = %v %v",
				s, v, err)
		}
	}
	for _, s := range []string{"+400", "0400", " 400",
		"400.", ".5", "4_00", "0x1p8"} {
		if _, err := parsePlainDecimalFloat(s); err == nil {
			t.Errorf("parsePlainDecimalFloat(%q) accepted", s)
		}
	}
	old := cfg.UdpMbps
	cfg.UdpMbps = 400
	defer func() { cfg.UdpMbps = old }()
	t.Setenv("SPECTER_UDP_MBPS", "0x1p8")
	if got := udpCeiling(); got != 400*1e6/8 {
		t.Fatalf("udpCeiling %v, want startup value", got)
	}
}
