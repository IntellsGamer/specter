package main

import (
	"net"
	"testing"
)

func seqTestSession(t *testing.T) *udpSession {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return &udpSession{
		conn: conn, ks: &keySet{}, changed: make(chan struct{}),
		wake: make(chan struct{}, 1), statusCh: make(chan byte, 1),
		unacked: map[uint64]*udpPkt{}, nextSeq: 1,
	}
}

func TestControlSeqNoMask(t *testing.T) {
	// Counter values are never masked into another type's space.
	if got := controlSeq(udpAck, ctrlSeqCeiling-1); got != uint64(udpAck)<<56|(ctrlSeqCeiling-1) {
		t.Fatalf("controlSeq wrong: %x", got)
	}
}

func TestUDPCtrlSeqCeiling(t *testing.T) {
	u := seqTestSession(t)
	u.ctrlSeq = ctrlSeqCeiling - 2
	if seq := u.nextCtrlSeq(); seq != ctrlSeqCeiling-1 {
		t.Fatalf("counter below ceiling = %d", seq)
	}
	if seq := u.nextCtrlSeq(); seq != 0 {
		t.Fatalf("counter at ceiling = %d, want 0 (refused)", seq)
	}
	u.mu.Lock()
	dead := u.dead
	u.mu.Unlock()
	if !dead {
		t.Fatal("session must be killed at control ceiling")
	}
	if u.ctrlSeq != ctrlSeqCeiling-1 {
		t.Fatalf("counter advanced past ceiling: %d", u.ctrlSeq)
	}
	if dg := u.seal(udpAck, 0, []byte{1}, false); dg != nil {
		t.Fatal("seal must refuse seq 0")
	}
}

func TestUDPStreamSeqCeiling(t *testing.T) {
	u := seqTestSession(t)
	u.nextSeq = seqCeiling
	if _, err := u.Write([]byte("data")); err != errSeqExhausted {
		t.Fatalf("Write at ceiling err = %v", err)
	}
	if u.nextSeq != seqCeiling || len(u.unacked) != 0 {
		t.Fatal("no packet may be allocated at the ceiling")
	}
	u2 := seqTestSession(t)
	u2.nextSeq = seqCeiling
	if err := u2.CloseWrite(); err != errSeqExhausted {
		t.Fatalf("CloseWrite at ceiling err = %v", err)
	}
}

func TestUDPDGSeqCeiling(t *testing.T) {
	u := seqTestSession(t)
	// UDPDG draws from the shared control counter.
	u.ctrlSeq = ctrlSeqCeiling - 1
	if err := u.sendDG([]byte{1, 127, 0, 0, 1, 0, 53, 'x'}); err != errSeqExhausted {
		t.Fatalf("sendDG at ceiling err = %v", err)
	}
	u.mu.Lock()
	dead := u.dead
	u.mu.Unlock()
	if !dead {
		t.Fatal("session must be killed at datagram counter ceiling")
	}
}

func TestSingleRecordSeqCeiling(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s := &singleConn{conn: c1, ks: &keySet{}, sendSeq: seqCeiling, recvSeq: seqCeiling}
	if err := s.sendRecord(recData, []byte("x")); err != errSeqExhausted {
		t.Fatalf("sendRecord at ceiling err = %v", err)
	}
	if s.sendSeq != seqCeiling {
		t.Fatal("sendSeq advanced past ceiling")
	}
	if _, _, err := s.readRecord(); err != errSeqExhausted {
		t.Fatalf("readRecord at ceiling err = %v", err)
	}
}
