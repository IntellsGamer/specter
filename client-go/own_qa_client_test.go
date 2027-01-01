package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// taggedReply builds a genuine server reply for h with
// the given ticket and early-accepted byte.
func taggedReply(t *testing.T, h *helloState, sid, ticket []byte,
	early byte) []byte {
	t.Helper()
	privS := make([]byte, 32)
	_, _ = rand.Read(privS)
	ephS, err := curve25519.X25519(privS, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	reply := []byte{wireVer}
	reply = append(reply, ephS...)
	reply = append(reply, ticket...)
	reply = append(reply, early)
	masked := uint16(200) ^ binary.BigEndian.Uint16(ephS[0:2])
	reply = append(reply, byte(masked>>8), byte(masked))
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 server-hello"))
	mac.Write(h.helloC)
	mac.Write(sid)
	mac.Write(reply)
	return append(reply, mac.Sum(nil)[:16]...)
}

// Early accepted with a minted ticket dated outside
// the local freshness window is clock disagreement:
// the reply verifies, early acceptance stands, and
// the ticket is not saved or presented again. A zero
// ticket, or nonzero reserved bytes, beside early
// accepted remains contradictory and is rejected.
func TestVerifyReplyEarlyTicketClockSkew(t *testing.T) {
	setupTicketCache(t)
	sid := bytes.Repeat([]byte{7}, 16)
	reject := func(name string, ticket []byte) {
		t.Helper()
		h, err := makeHello(transportUDP, modeUDPStream)
		if err != nil {
			t.Fatal(err)
		}
		defer h.discard()
		if _, _, err := h.verifyReply(
			taggedReply(t, h, sid, ticket, 1),
			sid); err == nil {
			t.Fatalf("early accepted with %s accepted", name)
		}
	}
	reject("zero ticket", make([]byte, 24))
	reserved := freshTicket(0x42)
	reserved[23] = 1
	reject("nonzero reserved bytes", reserved)
	// Reserved bytes reject even on a ticket that is
	// also outside the freshness window.
	binary.BigEndian.PutUint32(reserved[0:4],
		uint32(time.Now().Unix()-3600))
	reject("nonzero reserved bytes on an old ticket", reserved)

	for i, offset := range []int64{-3600, 3600} {
		// Seed a cached ticket so the outcome shows
		// in what a later hello would present. Each
		// seed is distinct: the first eviction
		// tombstones its ticket identity.
		saveTicket(freshTicket(byte(0x11+i)),
			transportUDP, modeUDPStream)
		skewed := freshTicket(0x42)
		binary.BigEndian.PutUint32(skewed[0:4],
			uint32(time.Now().Unix()+offset))
		if ticketFresh(skewed) {
			t.Fatalf("offset %d ticket unexpectedly fresh", offset)
		}
		h, err := makeHello(transportUDP, modeUDPStream)
		if err != nil {
			t.Fatal(err)
		}
		accepted, _, err := h.verifyReply(
			taggedReply(t, h, sid, skewed, 1), sid)
		h.discard()
		if err != nil || !accepted {
			t.Fatalf("offset %d: err=%v accepted=%v",
				offset, err, accepted)
		}
		if got := loadTicket(transportUDP,
			modeUDPStream); !bytes.Equal(got,
			make([]byte, 24)) {
			t.Fatalf("offset %d: ticket presented after "+
				"clock-skew reply: %x", offset, got)
		}
		if _, ok := readTicketFile(t)[ticketKey(
			transportUDP, modeUDPStream)]; ok {
			t.Fatalf("offset %d: ticket saved after "+
				"clock-skew reply", offset)
		}
	}
}

// A zero ticket with early not accepted is the no-mint
// outcome: the session proceeds and the cached ticket
// is evicted from memory and file, not replayed.
func TestVerifyReplyZeroTicketEvicts(t *testing.T) {
	setupTicketCache(t)
	sid := bytes.Repeat([]byte{7}, 16)
	old := freshTicket(0x11)
	saveTicket(old, transportUDP, modeUDPStream)
	other := freshTicket(0x22)
	saveTicket(other, transportTCP, modeSingle)
	if got := loadTicket(transportUDP, modeUDPStream); !bytes.Equal(got, old) {
		t.Fatalf("cached ticket %x, want %x", got, old)
	}
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	defer h.discard()
	accepted, _, err := h.verifyReply(
		taggedReply(t, h, sid, make([]byte, 24), 0), sid)
	if err != nil || accepted {
		t.Fatalf("no-mint reply: err=%v accepted=%v", err, accepted)
	}
	if got := loadTicket(transportUDP, modeUDPStream); !bytes.Equal(got, make([]byte, 24)) {
		t.Fatalf("evicted ticket still presented: %x", got)
	}
	m := readTicketFile(t)
	if _, ok := m[ticketKey(transportUDP, modeUDPStream)]; ok {
		t.Fatal("evicted ticket still in cache file")
	}
	if _, ok := m[ticketKey(transportTCP, modeSingle)]; !ok {
		t.Fatal("other key's ticket lost in eviction merge")
	}
	// A later save for another key must not resurrect
	// the evicted entry from a stale file snapshot.
	saveTicket(freshTicket(0x33), transportTCP, modeSingle)
	m = readTicketFile(t)
	if _, ok := m[ticketKey(transportUDP, modeUDPStream)]; ok {
		t.Fatal("evicted ticket resurrected by later merge")
	}
	// A fresh ticket clears the tombstone.
	fresh := freshTicket(0x44)
	saveTicket(fresh, transportUDP, modeUDPStream)
	if got := loadTicket(transportUDP, modeUDPStream); !bytes.Equal(got, fresh) {
		t.Fatalf("fresh ticket after eviction: %x", got)
	}
}

// Malformed, wrong-mode, duplicate and replayed
// datagrams earn no liveness or FS-proof credit; an
// accepted fresh datagram earns both.
func TestDatagramCreditOnlyAccepted(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	old := time.Now().Add(-time.Hour)
	u.lastRecv = old
	noCredit := func(name string, dg []byte) {
		t.Helper()
		u.handleDatagram(dg)
		if !u.lastRecv.Equal(old) {
			t.Fatalf("%s refreshed liveness", name)
		}
	}
	// Malformed ACK payload.
	noCredit("malformed ACK", serverDatagram(u, udpAck,
		uint64(udpAck)<<56|1, make([]byte, 10), false))
	// Malformed DATA: shorter than the prefix.
	noCredit("short DATA", serverDatagram(u, udpData, 1,
		make([]byte, 10), false))
	// FIN with a payload.
	noCredit("FIN with payload", serverDatagram(u, udpFIN, 1,
		make([]byte, udpDataPrefix+1), false))
	// Unknown type.
	noCredit("unknown type", serverDatagram(u, 99, 1,
		make([]byte, 24), false))
	// Wrong mode: UDPDG in a stream session.
	noCredit("wrong-mode UDPDG", serverDatagram(u, udpUDPDG,
		uint64(udpUDPDG)<<56|1,
		[]byte{1, 127, 0, 0, 1, 0, 80, 'x'}, false))
	if !u.ks.hasEarlyS2C() {
		t.Fatal("malformed datagrams retired early keys")
	}
	// Accepted fresh DATA credits and retires early.
	data := append(make([]byte, udpDataPrefix), []byte("hi")...)
	dg := serverDatagram(u, udpData, 1, data, false)
	u.handleDatagram(dg)
	if u.lastRecv.Equal(old) {
		t.Fatal("accepted DATA did not refresh liveness")
	}
	if u.ks.hasEarlyS2C() {
		t.Fatal("accepted FS DATA did not retire early keys")
	}
	// Duplicate DATA earns nothing.
	u.lastRecv = old
	noCredit("duplicate DATA", dg)
	// Replayed ACK earns nothing; fresh ACK credits.
	ack := serverDatagram(u, udpAck, uint64(udpAck)<<56|1,
		make([]byte, 24), false)
	u.handleDatagram(ack)
	if u.lastRecv.Equal(old) {
		t.Fatal("fresh ACK did not refresh liveness")
	}
	u.lastRecv = old
	noCredit("replayed ACK", ack)
}

// Malformed mux-control datagrams earn no credit and
// close the session; a valid one credits once and its
// duplicate does not.
func TestMuxCtrlCreditOnlyAccepted(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	// SYN is client-to-server only, never in mux control.
	bad := make([]byte, udpDataPrefix)
	bad = append(bad, appendMuxFrame(nil,
		muxFrame(3, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}))...)
	// Inner length mismatch.
	frame := muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0})
	frame[7] = 3
	bad2 := append(make([]byte, udpDataPrefix),
		appendMuxFrame(nil, frame)...)
	for _, payload := range [][]byte{bad, bad2} {
		u := testUDPSession(t, modeUDPMux)
		u.setMuxCtrlHandler(func([][]byte) {})
		u.lastRecv = old
		if u.handleDatagram(serverDatagram(u,
			udpMuxCtrl, 1, payload, false)) {
			t.Fatal("malformed mux control kept session alive")
		}
		if !u.lastRecv.Equal(old) {
			t.Fatal("malformed mux control earned credit")
		}
	}
	u := testUDPSession(t, modeUDPMux)
	u.setMuxCtrlHandler(func([][]byte) {})
	u.lastRecv = old
	good := make([]byte, udpDataPrefix)
	good = append(good, appendMuxFrame(nil,
		muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))...)
	dg := serverDatagram(u, udpMuxCtrl, 1, good, false)
	u.handleDatagram(dg)
	if u.lastRecv.Equal(old) {
		t.Fatal("valid mux control did not refresh liveness")
	}
	if u.ks.hasEarlyS2C() {
		t.Fatal("valid mux control did not retire early keys")
	}
	u.lastRecv = old
	u.handleDatagram(dg)
	if !u.lastRecv.Equal(old) {
		t.Fatal("duplicate mux control refreshed liveness")
	}
}

func testMuxTrunk() *muxTrunk {
	tr := &muxTrunk{
		streams:    map[uint32]*muxStream{},
		control:    make(chan ctrlItem, 64),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{},
	}
	tr.lastMeaningful.Store(time.Now().Add(-time.Hour).UnixNano())
	return tr
}

// Invalid mux frames follow the client column of the
// malformed-frame table: malformed PING/PONG and a
// stream frame on sid 0 close the trunk, a malformed
// WIN/SYNACK resets a known stream and is ignored for
// an unknown sid, a malformed SYNFAIL on a known stream
// closes the trunk, non-empty FIN/RST reset the stream,
// and only valid frames naming a live stream refresh
// the idle deadline.
func TestMuxInvalidFrameTable(t *testing.T) {
	old := time.Now().Add(-time.Hour).UnixNano()
	check := func(name string, tr *muxTrunk, frame []byte,
		wantAlive, wantCredit bool) {
		t.Helper()
		tr.lastMeaningful.Store(old)
		if alive := tr.handleFrame(frame); alive != wantAlive {
			t.Fatalf("%s: alive=%v want %v", name, alive, wantAlive)
		}
		credited := tr.lastMeaningful.Load() != old
		if credited != wantCredit {
			t.Fatalf("%s: credit=%v want %v", name, credited, wantCredit)
		}
	}
	tr := testMuxTrunk()
	check("short frame", tr, []byte{1, 2, 3}, false, false)
	check("length mismatch", tr,
		muxFrame(0, muxPING, 0, make([]byte, 8))[:10],
		false, false)
	check("malformed PING closes trunk", tr,
		muxFrame(0, muxPING, 0, make([]byte, 4)), false, false)
	check("valid PING", tr,
		muxFrame(0, muxPING, 0, make([]byte, 8)), true, true)
	check("PING nonzero sid", tr,
		muxFrame(3, muxPING, 0, make([]byte, 8)), false, false)
	check("malformed PONG closes trunk", tr,
		muxFrame(0, muxPONG, 0, make([]byte, 4)), false, false)
	check("PONG nonzero sid closes trunk", tr,
		muxFrame(3, muxPONG, 0, make([]byte, 8)), false, false)
	check("valid PONG", tr,
		muxFrame(0, muxPONG, 0, make([]byte, 8)), true, true)
	check("WIN sid 0 closes trunk", tr,
		muxFrame(0, muxWIN, 0, make([]byte, 4)), false, false)
	check("malformed WIN unknown sid ignored", tr,
		muxFrame(3, muxWIN, 0, make([]byte, 3)), true, false)
	check("valid WIN unknown stream no credit", tr,
		muxFrame(3, muxWIN, 0, make([]byte, 4)), true, false)
	check("malformed SYNACK unknown sid ignored", tr,
		muxFrame(3, muxSYNACK, 0, make([]byte, 3)), true, false)
	check("malformed SYNFAIL unknown sid ignored", tr,
		muxFrame(3, muxSYNFAIL, 0, make([]byte, 2)), true, false)
	check("empty DATA no credit", tr,
		muxFrame(3, muxDATA, 0, nil), true, false)
	check("DATA unknown stream no credit", tr,
		muxFrame(3, muxDATA, 0, []byte("x")), true, false)
	check("SYN from server", tr,
		muxFrame(3, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}),
		true, false)
	check("unknown type sid 0", tr,
		muxFrame(0, 99, 0, nil), false, false)
	check("bad flags sid 0", tr,
		muxFrame(0, muxPING, 2, make([]byte, 8)), false, false)
	check("bad flags stream", tr,
		muxFrame(3, muxDATA, 2, []byte("x")), true, false)
	check("UDPDG bad address", tr,
		muxFrame(0, muxUDPDG, 0, []byte{9, 9}), true, false)
	check("UDPDG valid address", tr,
		muxFrame(0, muxUDPDG, 0,
			[]byte{1, 127, 0, 0, 1, 0, 80, 'x'}), true, true)
	check("UDPDG empty payload no credit", tr,
		muxFrame(0, muxUDPDG, 0,
			[]byte{1, 127, 0, 0, 1, 0, 80}), true, false)
	check("RST unknown stream with payload ignored", tr,
		muxFrame(3, muxRST, 0, []byte{1, 2, 3}), true, false)
	// A non-empty FIN for an unknown sid is answered
	// with an RST.
	drainControl := func(tr *muxTrunk) []ctrlItem {
		var items []ctrlItem
		for {
			select {
			case item := <-tr.control:
				items = append(items, item)
			default:
				return items
			}
		}
	}
	drainControl(tr)
	check("FIN payload unknown sid", tr,
		muxFrame(3, muxFIN, 0, []byte{1}), true, false)
	if items := drainControl(tr); len(items) != 1 ||
		items[0].frame[4] != muxRST {
		t.Fatalf("FIN payload unknown sid queued %v, want one RST",
			items)
	}

	// A malformed SYNFAIL on a known stream closes
	// the trunk.
	tr2 := testMuxTrunk()
	s := &muxStream{id: 3, trunk: tr2,
		changed: make(chan struct{}),
		openRes: make(chan byte, 1)}
	tr2.streams[3] = s
	tr2.order = []uint32{3}
	check("malformed SYNFAIL known stream closes trunk", tr2,
		muxFrame(3, muxSYNFAIL, 0, []byte{1, 2}), false, false)
	// A malformed WIN resets its known stream.
	s3 := &muxStream{id: 7, trunk: tr2,
		changed: make(chan struct{}),
		openRes: make(chan byte, 1)}
	tr2.streams[7] = s3
	tr2.order = append(tr2.order, 7)
	check("malformed WIN known stream resets it", tr2,
		muxFrame(7, muxWIN, 0, make([]byte, 3)), true, false)
	if tr2.lookupStream(7) != nil {
		t.Fatal("malformed WIN did not reset its stream")
	}
	// RST with a payload resets its stream with an
	// RST reply, trunk alive, and earns no credit.
	s2 := &muxStream{id: 5, trunk: tr2,
		changed: make(chan struct{}),
		openRes: make(chan byte, 1)}
	tr2.streams[5] = s2
	tr2.order = append(tr2.order, 5)
	drainControl(tr2)
	check("RST with payload", tr2,
		muxFrame(5, muxRST, 0, []byte{9, 9}), true, false)
	if tr2.lookupStream(5) != nil {
		t.Fatal("RST did not kill its stream")
	}
	rstReply := false
	for _, item := range drainControl(tr2) {
		if item.frame[4] == muxRST {
			rstReply = true
		}
	}
	if !rstReply {
		t.Fatal("RST with payload queued no RST reply")
	}
}

// HKDF output is unchanged by the zeroizing
// implementation: RFC 5869 test case 1.
func TestHKDFRFC5869(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	info := []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6,
		0xf7, 0xf8, 0xf9}
	prk := hkdfExtract(ikm, salt)
	wantPRK := []byte{
		0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf,
		0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
		0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
		0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5}
	if !bytes.Equal(prk, wantPRK) {
		t.Fatalf("prk %x", prk)
	}
	okm := hkdfExpand(prk, string(info), 42)
	wantOKM := []byte{
		0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
		0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
		0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
		0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
		0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
		0x58, 0x65}
	if !bytes.Equal(okm, wantOKM) {
		t.Fatalf("okm %x", okm)
	}
	clear(prk)
	clear(okm)
}
