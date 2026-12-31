package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// An over-long target fails honestly instead of drawing a
// hello total above the accepted range.
func TestHelloDatagramOvercapTarget(t *testing.T) {
	setupPSK(t)
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	defer h.discard()
	sid := make([]byte, 16)
	if dg, err := buildHelloDatagram(h, sid, modeUDPStream,
		make([]byte, maxHelloTarget+1), nil); err == nil || dg != nil {
		t.Fatalf("overcap target built %d-byte hello", len(dg))
	}
}

// A RETRY expiry inside the clock-skew window is accepted;
// the server remains authoritative for cookie validity.
func TestRetryExpirySkewWindow(t *testing.T) {
	sid := make([]byte, 16)
	mk := func(expiry int64) []byte {
		dg := make([]byte, 576)
		copy(dg, sid)
		dg[16] = udpRetry
		binary.BigEndian.PutUint32(dg[25:29], uint32(expiry))
		for i := 29; i < len(dg); i++ {
			dg[i] = 0xAB
		}
		return dg
	}
	now := time.Now().Unix()
	if _, ok := parseRetryForHello(mk(now-60), sid, 1214); !ok {
		t.Fatal("RETRY inside skew window rejected")
	}
	if _, ok := parseRetryForHello(mk(now-121), sid, 1214); ok {
		t.Fatal("RETRY outside skew window accepted")
	}
}
