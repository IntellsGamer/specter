package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// sealPaddedControlDatagram builds a client-to-server FS
// control datagram with the given counter, padded with
// zero bytes to the minimum datagram size.
func sealPaddedControlDatagram(s *udpSession, typ byte,
	counter uint64, data []byte) []byte {
	seq := uint64(typ)<<56 | counter
	ptLen := 2 + len(data)
	if ptLen < 40 {
		ptLen = 40
	}
	pt := make([]byte, ptLen)
	binary.BigEndian.PutUint16(pt[0:2], uint16(len(data)))
	copy(pt[2:], data)
	wire := append([]byte{}, s.sid...)
	wire = append(wire, typ)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	wire = append(wire, sb[:]...)
	return s.sk.c2s.aead.Seal(wire, nonceFor(&s.sk.c2s, seq),
		pt, s.sk.ad(0, typ, seq))
}

func assertNoControlCredit(t *testing.T, s *udpSession,
	past time.Time) {
	t.Helper()
	if s.fsProven || s.validated {
		t.Fatal("counter 0 proved FS keys or validated the peer")
	}
	if got := s.bytesRecv.Load(); got != 0 {
		t.Fatalf("counter 0 earned amplification credit: %d bytes", got)
	}
	if !s.lastSeen.Equal(past) ||
		s.lastActivity.Load() != past.UnixNano() {
		t.Fatal("counter 0 refreshed session liveness")
	}
	select {
	case <-s.done:
		t.Fatal("counter 0 closed the session")
	default:
	}
}

func controlZeroSession(t *testing.T) (*udpSession, time.Time) {
	t.Helper()
	s, conn := testUDPSession(t)
	t.Cleanup(func() { conn.Close() })
	s.statusCode = -1
	past := time.Now().Add(-time.Hour)
	s.lastSeen = past
	s.lastActivity.Store(past.UnixNano())
	return s, past
}

// Counter 0 is never fresh for any control type, whether
// or not the check records the counter, and rejecting it
// does not burn counter 1.
func TestCtrlFreshRejectsCounterZero(t *testing.T) {
	for _, typ := range []byte{udpACK, udpSTATUS, udpRST,
		udpCHALLENGE, udpPATHRESP, udpUDPDG} {
		s := &udpSession{lastCtrlSeq: map[byte]uint64{}}
		if s.ctrlFresh(typ, 0, true) {
			t.Fatalf("type %d: counter 0 fresh with record", typ)
		}
		if _, ok := s.lastCtrlSeq[typ]; ok {
			t.Fatalf("type %d: counter 0 was recorded", typ)
		}
		if s.ctrlFresh(typ, 0, false) {
			t.Fatalf("type %d: counter 0 fresh without record", typ)
		}
		if !s.ctrlFresh(typ, 1, false) {
			t.Fatalf("type %d: counter 1 not fresh after counter 0", typ)
		}
		if !s.ctrlFresh(typ, 1, true) {
			t.Fatalf("type %d: counter 1 not recorded as fresh", typ)
		}
		if s.ctrlFresh(typ, 1, true) || s.ctrlFresh(typ, 0, true) {
			t.Fatalf("type %d: replayed counter accepted", typ)
		}
	}
}

// A counter-0 control datagram from the established peer
// is dropped for every control type: it proves no FS
// keys, validates nothing, earns no amplification credit,
// refreshes no liveness, and is not acted on. Counter 1
// behind it still proves FS keys where the type can.
func TestCounterZeroControlFromPeerDropped(t *testing.T) {
	udpdgPayload := append([]byte{1, 127, 0, 0, 1, 0, 53},
		bytes.Repeat([]byte("x"), 40)...)
	cases := []struct {
		name  string
		typ   byte
		data  []byte
		setup func(s *udpSession)
		prove bool
	}{
		{"ack", udpACK, make([]byte, 24), nil, true},
		{"status", udpSTATUS, []byte{0}, func(s *udpSession) {
			s.mode = modeUDPDgram
		}, true},
		{"rst", udpRST, nil, nil, false},
		{"challenge", udpCHALLENGE, make([]byte, 16), nil, false},
		{"pathresp", udpPATHRESP, make([]byte, 16), nil, false},
		{"udpdg", udpUDPDG, udpdgPayload, func(s *udpSession) {
			s.mode = modeUDPDgram
			s.nat = newNATTable(s.clientIP, 1218,
				func([]byte, []byte) bool { return true })
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, past := controlZeroSession(t)
			if tc.setup != nil {
				tc.setup(s)
			}
			if s.nat != nil {
				defer s.nat.close()
			}
			pkt := sealPaddedControlDatagram(s, tc.typ, 0, tc.data)
			s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
			assertNoControlCredit(t, s, past)
			if _, ok := s.lastCtrlSeq[tc.typ]; ok {
				t.Fatal("counter 0 was recorded as seen")
			}
			if len(s.dgramSeen) != 0 {
				t.Fatal("counter 0 entered the UDPDG seen set")
			}
			if s.statusCode != -1 {
				t.Fatalf("counter 0 set status code %d", s.statusCode)
			}
			if s.nat != nil {
				s.nat.mu.Lock()
				dests := len(s.nat.dests)
				s.nat.mu.Unlock()
				if dests != 0 {
					t.Fatal("counter 0 UDPDG reached the NAT table")
				}
			}
			if tc.prove {
				pkt = sealPaddedControlDatagram(s, tc.typ, 1, tc.data)
				s.handleDatagram(udpEvent{pkt: pkt, addr: s.peer})
				if !s.fsProven || !s.validated {
					t.Fatal("counter 1 did not prove FS keys after counter 0")
				}
				if s.bytesRecv.Load() == 0 {
					t.Fatal("counter 1 earned no amplification credit")
				}
				if s.nat != nil {
					// The NAT destination is created on
					// its own goroutine, which reads the
					// dial policy. Wait until it settles
					// (removed or ready, both recorded
					// under the table mutex after that
					// read) so no later test mutates the
					// policy concurrently with it.
					deadline := time.Now().Add(2 * time.Second)
					for {
						s.nat.mu.Lock()
						settled := len(s.nat.dests) == 0
						for _, d := range s.nat.dests {
							if d.ready {
								settled = true
							}
						}
						s.nat.mu.Unlock()
						if settled {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("NAT destination did not settle")
						}
						time.Sleep(time.Millisecond)
					}
				}
			}
		})
	}
}

// A counter-0 control datagram from a new address is not
// a migration trigger for any type that can trigger one:
// no candidate, no challenge state, no credit.
func TestCounterZeroControlNoMigrationTrigger(t *testing.T) {
	udpdgPayload := append([]byte{1, 127, 0, 0, 1, 0, 53},
		bytes.Repeat([]byte("x"), 40)...)
	cases := []struct {
		name  string
		typ   byte
		data  []byte
		setup func(s *udpSession)
	}{
		{"ack", udpACK, make([]byte, 24), nil},
		{"status", udpSTATUS, []byte{0}, nil},
		{"rst", udpRST, nil, nil},
		{"udpdg", udpUDPDG, udpdgPayload, func(s *udpSession) {
			s.mode = modeUDPDgram
			s.nat = newNATTable(s.clientIP, 1218,
				func([]byte, []byte) bool { return true })
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, past := controlZeroSession(t)
			if tc.setup != nil {
				tc.setup(s)
			}
			if s.nat != nil {
				defer s.nat.close()
			}
			candidate := &net.UDPAddr{
				IP: net.ParseIP("127.0.0.1"), Port: 10}
			pkt := sealPaddedControlDatagram(s, tc.typ, 0, tc.data)
			s.handleDatagram(udpEvent{pkt: pkt, addr: candidate})
			assertNoControlCredit(t, s, past)
			if s.candidateAddr != nil {
				t.Fatal("counter 0 created a migration candidate")
			}
			if len(s.migTriggers) != 0 {
				t.Fatal("counter 0 was recorded as a migration trigger")
			}
			if _, ok := s.lastCtrlSeq[tc.typ]; ok {
				t.Fatal("counter 0 was recorded as seen")
			}
		})
	}
}

// A counter-0 PATHRESP with the matching challenge nonce
// does not move the session, prove FS keys, validate the
// peer, or earn credit; counter 1 behind it still does.
func TestCounterZeroPathrespNoMigration(t *testing.T) {
	s, past := controlZeroSession(t)
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	candidate := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 10}
	s.candidateAddr = candidate
	s.candidateNonce = nonce
	s.candidateExpiry = time.Now().Add(time.Minute)
	s.challengeTries = 1

	pkt := sealPaddedControlDatagram(s, udpPATHRESP, 0, nonce)
	s.handleDatagram(udpEvent{pkt: pkt, addr: candidate})
	assertNoControlCredit(t, s, past)
	if s.peer.Port != 9 {
		t.Fatalf("counter 0 PATHRESP moved the peer to port %d",
			s.peer.Port)
	}
	if s.candidateAddr == nil {
		t.Fatal("counter 0 PATHRESP consumed the candidate")
	}
	if _, ok := s.lastCtrlSeq[udpPATHRESP]; ok {
		t.Fatal("counter 0 PATHRESP was recorded as seen")
	}

	pkt = sealPaddedControlDatagram(s, udpPATHRESP, 1, nonce)
	s.handleDatagram(udpEvent{pkt: pkt, addr: candidate})
	if s.peer.Port != candidate.Port {
		t.Fatalf("counter 1 PATHRESP did not migrate, peer port %d",
			s.peer.Port)
	}
	if !s.fsProven || !s.validated {
		t.Fatal("counter 1 PATHRESP did not prove FS keys")
	}
	if s.bytesRecv.Load() == 0 {
		t.Fatal("counter 1 PATHRESP earned no amplification credit")
	}
}

// sealClientRecord builds one client-to-server TCP record
// under the given direction keys at sequence 0.
func sealClientRecord(sk *sessionKeys, keys *dirKeys,
	typ byte, data []byte) []byte {
	pt := make([]byte, 3+len(data))
	pt[0] = typ
	binary.BigEndian.PutUint16(pt[1:3], uint16(len(data)))
	copy(pt[3:], data)
	ct := sealWith(sk, keys, 0, 0, 0, pt)
	wire := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(wire, uint16(len(ct)))
	return append(wire, ct...)
}

// readServerRecord reads and opens one server-to-client
// TCP record at the given sequence number.
func readServerRecord(t *testing.T, c net.Conn,
	sk *sessionKeys, seq uint64) (byte, []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatalf("read server record header: %v", err)
	}
	ct := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(c, ct); err != nil {
		t.Fatalf("read server record body: %v", err)
	}
	pt, err := openWith(sk, &sk.s2c, 1, 0, seq, ct)
	if err != nil {
		t.Fatalf("open server record: %v", err)
	}
	if len(pt) < 3 {
		t.Fatalf("server record plaintext too short: %d", len(pt))
	}
	dlen := int(binary.BigEndian.Uint16(pt[1:3]))
	if 3+dlen > len(pt) {
		t.Fatalf("server record dlen %d over plaintext %d",
			dlen, len(pt))
	}
	return pt[0], pt[3 : 3+dlen]
}

// After early acceptance, a client STATUS record as the
// first FS record is not FS proof: the server sends
// neither its STATUS nor any target bytes, and the
// early-dialed connection is closed unused. An empty
// DATA record in the same position is the proof and
// releases STATUS followed by the target banner.
func TestSingleEarlyFirstFSRecordType(t *testing.T) {
	run := func(t *testing.T, firstTyp byte, firstData []byte) {
		t.Helper()
		oldBlock := cfg.blockPrivate
		cfg.blockPrivate = false
		defer func() { cfg.blockPrivate = oldBlock }()

		targetLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer targetLn.Close()
		targetGot := make(chan []byte, 1)
		go func() {
			c, err := targetLn.Accept()
			if err != nil {
				targetGot <- nil
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write([]byte("banner"))
			got, _ := io.ReadAll(c)
			targetGot <- got
		}()

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}

		psk := testPSK(113)
		helloC := make([]byte, helloFixedLen)
		helloC[0] = wireVer
		helloC[1] = transportTCP
		helloC[2] = modeSingle
		_, ephS := genEphemeral()
		shared := make([]byte, 32)
		skServer := deriveKeys(psk, helloC, ephS, nil, shared)
		skClient := deriveKeys(psk, helloC, ephS, nil, shared)

		targetData := encodeAddr(netip.MustParseAddr("127.0.0.1"),
			targetLn.Addr().(*net.TCPAddr).Port)
		early := sealClientRecord(skClient, &skClient.hello,
			recData, targetData)
		first := sealClientRecord(skClient, &skClient.c2s,
			firstTyp, firstData)

		var released, consumed, unauth atomic.Bool
		done := make(chan struct{})
		now := time.Now()
		go func() {
			defer close(done)
			handleSingle(server, bufio.NewReader(server), skServer,
				netip.MustParseAddr("127.0.0.1"), true,
				now, now, now.Add(5*time.Second),
				func() { released.Store(true) },
				func() { consumed.Store(true) },
				func() { unauth.Store(true) })
		}()

		client.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Write(append(early, first...)); err != nil {
			t.Fatal(err)
		}

		if firstTyp == recStatus {
			got, err := io.ReadAll(client)
			if err != nil {
				t.Fatalf("read client connection: %v", err)
			}
			if len(got) != 0 {
				t.Fatalf("client STATUS released %d server bytes, "+
					"want none", len(got))
			}
			if unauth.Load() {
				t.Fatal("client STATUS released the unauthenticated slot")
			}
		} else {
			typ, data := readServerRecord(t, client, skClient, 0)
			if typ != recStatus || len(data) != 1 ||
				data[0] != statusOK {
				t.Fatalf("first server record = type %d data %v, "+
					"want STATUS ok", typ, data)
			}
			typ, data = readServerRecord(t, client, skClient, 1)
			if typ != recData || string(data) != "banner" {
				t.Fatalf("second server record = type %d data %q, "+
					"want target banner", typ, data)
			}
			if !unauth.Load() {
				t.Fatal("DATA proof did not release the unauthenticated slot")
			}
			client.Close()
		}

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("handleSingle did not return")
		}
		select {
		case got := <-targetGot:
			if len(got) != 0 {
				t.Fatalf("target received %q, want no client bytes", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("early-dialed target connection was not closed")
		}
		if !consumed.Load() || released.Load() {
			t.Fatal("early record nonce was not consumed exactly once")
		}
		// The early dial runs on its own goroutine and
		// reads the dial policy; its slot release drops
		// the per-address count under dialPerIPMu, and
		// observing the count gone under that mutex
		// orders those reads before the deferred policy
		// restore above.
		deadline := time.Now().Add(5 * time.Second)
		for {
			dialPerIPMu.Lock()
			inFlight := dialPerIP["127.0.0.1"]
			dialPerIPMu.Unlock()
			if inFlight == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("early dial goroutine did not finish")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	t.Run("status", func(t *testing.T) {
		run(t, recStatus, []byte{statusOK})
	})
	t.Run("data", func(t *testing.T) {
		run(t, recData, nil)
	})
}
