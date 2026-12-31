package main

import (
	"encoding/binary"
	"testing"
)

// A client may send the guaranteed minimum initial window
// before SYNACK; the server parks all of it, however it is
// framed, instead of resetting the pending stream.
func TestPreSynackParkedMinimumWindow(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	for _, tc := range []struct {
		sid   uint32
		chunk int
	}{
		{7, muxFrameMaxData},
		{8, 64},
	} {
		p := &muxPending{
			id: tc.sid, inQ: newInboundQueue(minInitialWin),
			dead: make(chan struct{}),
		}
		p.inQ.owner = trunk.owner()
		trunk.pending[tc.sid] = p
		sent := 0
		for sent < minInitialWin {
			n := tc.chunk
			if sent+n > minInitialWin {
				n = minInitialWin - sent
			}
			var flags byte
			if sent+n == minInitialWin {
				flags = 1
			}
			frame := muxEncode(tc.sid, muxDATA, flags,
				make([]byte, n))
			if !trunk.handleFrame(frame) {
				t.Fatalf("sid %d: trunk killed at %d bytes",
					tc.sid, sent)
			}
			sent += n
		}
		if trunk.pending[tc.sid] != p {
			t.Fatalf("sid %d: pending stream dropped at "+
				"the minimum window", tc.sid)
		}
		p.inQ.mu.Lock()
		parked, fin := p.inQ.bytes, p.inQ.fin
		p.inQ.mu.Unlock()
		if parked != minInitialWin || !fin {
			t.Fatalf("sid %d: parked=%d fin=%v, want %d/true",
				tc.sid, parked, fin, minInitialWin)
		}
		p.inQ.drain()
	}
}

// A partially packetized DATA segment is committed; its
// remaining payload is stream data, not a frame header, and
// must not be counted as waiting WIN credit. A whole WIN
// segment behind it still counts.
func TestSendBufWinCreditSkipsCommittedData(t *testing.T) {
	const consume = 100
	payload := make([]byte, 512)
	// Craft the payload so the remainder after consuming
	// `consume` bytes would parse as a WIN frame granting
	// a large credit if it were read as a frame header:
	// frame[4] sits at sendBuf[consume+6] and the credit
	// at sendBuf[consume+10:consume+14], where sendBuf
	// starts with the 2-byte length prefix and the 8-byte
	// DATA frame header.
	dataFrame := muxEncode(7, muxDATA, 0, payload)
	winFrame := muxEncode(7, muxWIN, 0,
		[]byte{0, 0, 0x10, 0})
	buf := make([]byte, 0, 2+len(dataFrame)+2+len(winFrame))
	buf = append(buf, byte(len(dataFrame)>>8),
		byte(len(dataFrame)))
	buf = append(buf, dataFrame...)
	buf[consume+6] = muxWIN
	binary.BigEndian.PutUint32(buf[consume+10:consume+14],
		0x00ffffff)
	buf = append(buf, byte(len(winFrame)>>8),
		byte(len(winFrame)))
	buf = append(buf, winFrame...)
	s := &udpSession{
		sendBuf: buf,
		sendSegs: []sendSegment{
			{n: 2 + len(dataFrame), sid: 7},
			{n: 2 + len(winFrame), sid: 7},
		},
	}
	s.sendSegBytes = len(buf)
	if got := s.sendBufWinCredit(); got != 0x1000 {
		t.Fatalf("credit before packetize = %d, want %d",
			got, 0x1000)
	}
	s.sendBuf = s.sendBuf[consume:]
	s.consumeSendSegments(consume)
	if !s.sendSegs[0].committed {
		t.Fatal("partially packetized segment not committed")
	}
	if got := s.sendBufWinCredit(); got != 0x1000 {
		t.Fatalf("credit after partial packetize = %d, "+
			"want %d (no phantom credit from DATA payload)",
			got, 0x1000)
	}
	if s.winWaiting() != true {
		t.Fatal("real WIN segment behind committed DATA " +
			"not counted as waiting")
	}
	// With only the committed DATA remainder left, no WIN
	// credit is waiting at all.
	s.sendSegs = s.sendSegs[:1]
	s.sendBuf = s.sendBuf[:s.sendSegs[0].n]
	if got := s.sendBufWinCredit(); got != 0 {
		t.Fatalf("phantom credit from committed DATA: %d", got)
	}
	if s.winWaiting() {
		t.Fatal("phantom WIN credit reported waiting")
	}
}
