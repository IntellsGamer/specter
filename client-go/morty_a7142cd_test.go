package main

import (
	"errors"
	"testing"
	"time"
)

// A WIN retransmission serves the retransmit reserve turn
// instead of consuming it: the transition both retransmits
// and serves, and the served turn survives for the next
// data or essential retransmission.
func TestWinRetxTransitionServesReserve(t *testing.T) {
	u := &udpSession{}
	u.applySendTransitionLocked(sendTransition{
		serveDroppable: true, retxSend: true,
	})
	if !u.droppableReserveServed {
		t.Fatal("WIN retransmission consumed the turn it served")
	}
	u.applySendTransitionLocked(sendTransition{retxSend: true})
	if u.droppableReserveServed {
		t.Fatal("data retransmission did not consume the served turn")
	}
}

// Mixed essential+WIN first transmissions and WIN
// retransmissions serve the retransmit reserve, so a data
// retransmission waiting behind them progresses on a slow
// link where the droppable floor (3116 bytes) exceeds the
// whole exempt burst (2448 bytes) and it can never leave
// the floor affordable by itself.
func TestMixedAndWinRetxServeReserveProgress(t *testing.T) {
	for _, mixed := range []bool{true, false} {
		now := time.Now()
		u := fastFloorSession(t, now)
		u.mu.Lock()
		win := &udpPkt{seq: 1, data: make([]byte, 100),
			urgent: true, essential: mixed, dropByt: 100, win: true}
		if !mixed {
			win.sentAt = now.Add(-time.Second)
			win.firstSent = win.sentAt
			win.sealed = make([]byte, 256)
		}
		u.allocLocked(win)
		data := &udpPkt{seq: 2, data: make([]byte, 100),
			sentAt: now.Add(-time.Second), firstSent: now.Add(-time.Second),
			sealed: make([]byte, 256)}
		u.allocLocked(data)
		u.nextSeq = 3
		u.mu.Unlock()
		go u.sendLoop()
		waitFor(t, "data retransmission behind WIN", func() bool {
			u.mu.Lock()
			defer u.mu.Unlock()
			return data.retries > 0
		})
		u.kill(errors.New("test done"))
	}
}

// Trailing data after the config object is rejected,
// including a stray closing brace or bracket that a
// More-based check waves through, and a non-object
// document is not a config.
func TestParseConfigFieldsTrailingData(t *testing.T) {
	for _, doc := range []string{
		`{"server":"x"}}`, `{"server":"x"}]`,
		`{"server":"x"} {"port":1}`, `null`, `[1]`,
	} {
		if _, err := parseConfigFields([]byte(doc)); err == nil {
			t.Fatalf("parseConfigFields(%s) accepted", doc)
		}
	}
	if _, err := parseConfigFields([]byte(`{"server":"x"}`)); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

// The UDP hello total draw reserves a longest-form target
// regardless of the actual target, so the total length
// distribution does not leak the target length: with the
// same hello, a short target and a longest-form target
// draw from the same lower bound.
func TestHelloTotalDrawIndependentOfTarget(t *testing.T) {
	setupPSK(t)
	sid := make([]byte, 16)
	for _, targetLen := range []int{7, maxHelloTarget} {
		for i := 0; i < 64; i++ {
			h, err := makeHello(transportUDP, modeUDPStream)
			if err != nil {
				t.Fatal(err)
			}
			// Widest hello padding draw.
			for len(h.helloC) < helloFixedLen+helloPadMax {
				h.helloC = append(h.helloC, 0)
			}
			dg, err := buildHelloDatagram(h, sid, modeUDPStream,
				make([]byte, targetLen), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(dg) < 1023 || len(dg) > udpHelloMax {
				t.Fatalf("target %d: hello total %d outside [1023,%d]",
					targetLen, len(dg), udpHelloMax)
			}
			h.discard()
		}
	}
}
