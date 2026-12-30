package main

import (
	"bufio"
	"bytes"
	"testing"
)

func TestRecordWriterSeqCeiling(t *testing.T) {
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportTCP, modeSingle
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, nil, make([]byte, 32))
	w := newRecordWriter(sk, &sk.s2c, 16384)
	w.seq = seqCeiling - 1
	wire := w.appendRecord(nil, recData, []byte("last"))
	if len(wire) == 0 || w.exhausted {
		t.Fatal("record below ceiling must seal")
	}
	if w.seq != seqCeiling {
		t.Fatalf("seq = %d, want ceiling", w.seq)
	}
	out := w.appendRecord(nil, recData, []byte("never"))
	if len(out) != 0 || !w.exhausted {
		t.Fatal("record at ceiling must not seal; exhausted must be set")
	}
	if w.seq != seqCeiling {
		t.Fatalf("seq advanced past ceiling: %d", w.seq)
	}
}

func TestRecordReaderSeqCeiling(t *testing.T) {
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportTCP, modeSingle
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, nil, make([]byte, 32))
	rr := newRecordReader(bufio.NewReader(bytes.NewReader(nil)), sk, &sk.c2s, 16384)
	rr.seq = seqCeiling
	if _, _, err := rr.read(); err == nil {
		t.Fatal("read at ceiling must fail")
	}
}

func testSessionKeys() *sessionKeys {
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] = wireVer, transportUDP, modeUDPStream
	_, ephS := genEphemeral()
	return deriveKeys(psk, helloC, ephS, nil, make([]byte, 32))
}

func TestUDPCtrlSeqCeiling(t *testing.T) {
	s := &udpSession{done: make(chan struct{}), sid: make([]byte, 16), sk: testSessionKeys()}
	s.ctrlSeq = ctrlSeqCeiling - 2
	seq := s.nextCtrlSeq(udpACK)
	if seq != uint64(udpACK)<<56|(ctrlSeqCeiling-1) {
		t.Fatalf("seq below ceiling wrong: %x", seq)
	}
	if seq := s.nextCtrlSeq(udpACK); seq != 0 {
		t.Fatalf("seq at ceiling = %x, want 0 (refused)", seq)
	}
	select {
	case <-s.done:
	default:
		t.Fatal("session must be closed at control ceiling")
	}
	if s.ctrlSeq != ctrlSeqCeiling-1 {
		t.Fatalf("counter advanced past ceiling: %d", s.ctrlSeq)
	}
	// sealDatagram refuses the zero seq.
	if wire := s.sealDatagram(&s.sk.s2c, udpACK, 0, []byte{1}); wire != nil {
		t.Fatal("sealDatagram must refuse seq 0")
	}
}

func TestUDPStreamSeqCeiling(t *testing.T) {
	s := &udpSession{done: make(chan struct{}), sid: make([]byte, 16), sk: testSessionKeys(),
		nextSeq: seqCeiling, sendBuf: []byte("data")}
	s.trySend()
	select {
	case <-s.done:
	default:
		t.Fatal("session must close at stream seq ceiling")
	}
	if s.nextSeq != seqCeiling {
		t.Fatalf("nextSeq advanced past ceiling: %d", s.nextSeq)
	}
}
