package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func synPayload(win *uint32) []byte {
	data := []byte{1, 127, 0, 0, 1, 0, 80}
	if win != nil {
		var trailer [4]byte
		binary.BigEndian.PutUint32(trailer[:], *win)
		data = append(data, trailer[:]...)
	}
	return data
}

// A SYN without a trailer keeps the fixed initial
// window; a trailer is clamped to the minimum window
// and the largest initial window; any other trailing
// length is malformed, in the parser and in activity
// checks.
func TestParseSYNDataClientWindow(t *testing.T) {
	u32 := func(v uint32) *uint32 { return &v }
	for _, tc := range []struct {
		name string
		data []byte
		win  int64
		ok   bool
	}{
		{"absent", synPayload(nil), muxInitWindow, true},
		{"advertised", synPayload(u32(128 << 10)), 128 << 10, true},
		{"zero", synPayload(u32(0)), minInitialWin, true},
		{"below minimum", synPayload(u32(1)), minInitialWin, true},
		{"above initial", synPayload(u32(16 << 20)), muxInitWindowMax, true},
		{"trailer 1", append(synPayload(nil), 0), 0, false},
		{"trailer 3", append(synPayload(nil), 0, 0, 0), 0, false},
		{"trailer 5", append(synPayload(nil), 0, 0, 0, 0, 0), 0, false},
		{"port zero", []byte{1, 127, 0, 0, 1, 0, 0}, 0, false},
		{"bad atyp", []byte{2, 127, 0, 0, 1, 0, 80}, 0, false},
	} {
		host, port, win, ok := parseSYNData(tc.data)
		if ok != tc.ok {
			t.Fatalf("%s: ok %v, want %v", tc.name, ok, tc.ok)
		}
		if !ok {
			continue
		}
		if host != "127.0.0.1" || port != 80 || win != tc.win {
			t.Fatalf("%s: %s:%d window %d, want 127.0.0.1:80 window %d",
				tc.name, host, port, win, tc.win)
		}
	}
	_, trunk := muxCtrlSession(t)
	if !trunk.muxFrameIsActivity(muxEncode(1, muxSYN, 0, synPayload(u32(128<<10)))) {
		t.Fatal("SYN with window trailer is not activity")
	}
	if trunk.muxFrameIsActivity(muxEncode(1, muxSYN, 0, append(synPayload(nil), 0))) {
		t.Fatal("SYN with malformed trailer is activity")
	}
}

// The advertised window seeds the published stream's
// sending credit; a SYN without a trailer seeds the
// fixed initial window.
func TestHandleSYNClientWindowCredit(t *testing.T) {
	oldBlock := cfg.blockPrivate
	cfg.blockPrivate = false
	defer func() { cfg.blockPrivate = oldBlock }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	target := []byte{1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	withWin := append([]byte(nil), target...)
	var trailer [4]byte
	binary.BigEndian.PutUint32(trailer[:], 128<<10)
	withWin = append(withWin, trailer[:]...)

	_, trunk := muxCtrlSession(t)
	trunk.handleSYN(1, withWin)
	trunk.handleSYN(2, target)
	deadline := time.Now().Add(5 * time.Second)
	for {
		trunk.mu.Lock()
		s1, s2 := trunk.streams[1], trunk.streams[2]
		trunk.mu.Unlock()
		if s1 != nil && s2 != nil {
			if got := s1.cred.val; got != 128<<10 {
				t.Fatalf("advertised-window credit %d, want %d", got, 128<<10)
			}
			if got := s2.cred.val; got != muxInitWindow {
				t.Fatalf("no-trailer credit %d, want %d", got, muxInitWindow)
			}
			trunk.killStream(s1, false)
			trunk.killStream(s2, false)
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("streams did not publish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
