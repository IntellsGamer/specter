package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testUDPSession(t *testing.T, mode byte) *udpSession {
	t.Helper()
	setupPSK(t)
	h, err := makeHello(transportUDP, mode)
	if err != nil {
		t.Fatal(err)
	}
	sid := bytes.Repeat([]byte{7}, 16)
	deriveFSKeys(h.helloC, bytes.Repeat([]byte{3}, 32), sid, bytes.Repeat([]byte{9}, 32), h.ks)
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	conn, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &udpSession{
		conn: conn, ks: h.ks, sid: sid, mode: mode, rng: 1,
		changed: make(chan struct{}), nextSeq: 1, expect: 1,
		unacked: map[uint64]*udpPkt{}, pending: map[uint64]*udpPkt{},
		retxNow: map[uint64]bool{}, dgSeen: map[uint64]bool{},
		ctrlSeen: map[byte]uint64{}, statusCh: make(chan byte, 1),
		wake: make(chan struct{}, 1), earlyUntil: time.Now().Add(time.Minute),
		lastRecv: time.Now(), lastSend: time.Now(),
	}
}

func serverDatagram(u *udpSession, typ byte, seq uint64, data []byte, early bool) []byte {
	pt := append([]byte{byte(len(data) >> 8), byte(len(data))}, data...)
	if pad := 64 - (udpHdrLen + len(pt) + 16); pad > 0 {
		pt = append(pt, make([]byte, pad)...)
	}
	dg := append(append([]byte(nil), u.sid...), typ)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	dg = append(dg, sb[:]...)
	aead, iv := u.ks.s2c, u.ks.s2cIV
	if early {
		aead, iv = u.ks.earlyS2C, u.ks.earlyS2CIV
	}
	return aead.Seal(dg, nonceFor(iv, seq), pt, adFor(transportUDP, u.mode, 1, typ, seq, u.sid))
}

func TestStaleAckIgnored(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.nextSeq = 10
	u.ackNextRemote = 5
	u.rwndRemote = 12345
	u.mu.Lock()
	u.processAckLocked(3, ^uint64(0), 0, 0)
	u.mu.Unlock()
	if u.rwndRemote != 12345 || u.ackNextRemote != 5 {
		t.Fatalf("stale ACK moved state: rwnd=%d ackNext=%d", u.rwndRemote, u.ackNextRemote)
	}
}

func TestUDPDGDedupWindow(t *testing.T) {
	u := testUDPSession(t, modeUDPDgram)
	var delivered atomic.Int32
	u.setDGHandler(func([]byte) { delivered.Add(1) })
	send := func(counter uint64) {
		seq := uint64(udpUDPDG)<<56 | counter
		u.handleDatagram(serverDatagram(u, udpUDPDG, seq, []byte{1, 127, 0, 0, 1, 0, 80, 'x'}, false))
	}
	send(2000)
	send(2000) // duplicate
	send(976)  // 2000-1024: ancient, rejected
	send(977)  // inside window
	if got := delivered.Load(); got != 2 {
		t.Fatalf("delivered %d, want 2", got)
	}
}

func TestControlLengthBeforeFreshness(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	seq := uint64(udpStatus)<<56 | 5
	// Malformed STATUS (2-byte payload) must not burn counter 5.
	u.handleDatagram(serverDatagram(u, udpStatus, seq, []byte{0, 0}, false))
	if u.ctrlSeen[udpStatus] != 0 {
		t.Fatalf("malformed STATUS burned freshness: %d", u.ctrlSeen[udpStatus])
	}
	u.handleDatagram(serverDatagram(u, udpStatus, seq, []byte{0}, false))
	if u.ctrlSeen[udpStatus] != 5 {
		t.Fatalf("valid STATUS not accepted: ctrlSeen=%d", u.ctrlSeen[udpStatus])
	}
}

func TestEarlyDataReceiverCap(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.earlyAccepted = true
	payload := append(make([]byte, udpDataPrefix), make([]byte, udpMaxChunk)...)
	for seq := uint64(1); seq <= 20; seq++ {
		u.handleDatagram(serverDatagram(u, udpData, seq, payload, true))
	}
	// 13*1200=15600 fits in 16KiB; the 14th would exceed
	// it. The budget is charged at acceptance, after
	// dedup, so the charged count is the accepted count.
	if u.earlyDgrams != 13 {
		t.Fatalf("charged %d early datagrams, want 13", u.earlyDgrams)
	}
	if u.earlyBytes != 13*udpMaxChunk {
		t.Fatalf("charged %d early bytes, want %d",
			u.earlyBytes, 13*udpMaxChunk)
	}
	if _, _, _, _, err := u.open(make([]byte, 63)); err == nil {
		t.Fatal("datagram below 64-byte minimum accepted")
	}
}

func TestAssociateRaceLoserTeardown(t *testing.T) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	assoc := &dgAssoc{relay: relay}
	var loserTornDown atomic.Bool
	var onDeadMu sync.Mutex
	onDeads := map[string]func(){}
	setup := func(kind string, onDead func()) (carrierResult, error) {
		onDeadMu.Lock()
		onDeads[kind] = onDead
		onDeadMu.Unlock()
		if kind == "udp" {
			time.Sleep(100 * time.Millisecond)
			return carrierResult{teardown: func() { loserTornDown.Store(true) }}, nil
		}
		return carrierResult{teardown: func() {}}, nil
	}
	if _, err := raceCarriers(assoc, setup); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !loserTornDown.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !loserTornDown.Load() {
		t.Fatal("loser carrier never torn down")
	}
	onDeads["udp"]()
	if assoc.closed.Load() {
		t.Fatal("loser death tore down the association")
	}
	onDeads["tcp"]()
	if !assoc.closed.Load() {
		t.Fatal("winner death did not tear down the association")
	}
}

func TestAssociateRaceWinnerDiedBeforeDeclare(t *testing.T) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	assoc := &dgAssoc{relay: relay}
	setup := func(kind string, onDead func()) (carrierResult, error) {
		if kind == "udp" {
			time.Sleep(50 * time.Millisecond)
			return carrierResult{}, errors.New("udp blocked")
		}
		onDead()
		return carrierResult{teardown: func() {}}, nil
	}
	if _, err := raceCarriers(assoc, setup); err != nil {
		t.Fatal(err)
	}
	if !assoc.closed.Load() {
		t.Fatal("winner died before declare but association stayed open")
	}
}

func TestRegisterDGFuncsSink(t *testing.T) {
	trunk := &muxTrunk{dgSinks: map[dgSink]bool{}, dgByDest: map[string]dgDestEntry{}}
	sink := &dgSinkFuncs{deliver: func([]byte) {}, dead: func() {}}
	trunk.registerDG(sink)
	if !trunk.dgSinks[sink] {
		t.Fatal("sink not registered")
	}
	trunk.unregisterDG(sink)
	if len(trunk.dgSinks) != 0 {
		t.Fatal("sink not unregistered")
	}
}
