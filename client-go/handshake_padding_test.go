package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"
)

// Hello padding length is drawn from the full accepted range
// under one PSK: samples span most of 16..590 instead of a
// narrow per-PSK band, the masked length field decodes to it,
// the tag covers the padded hello, and the padding bit ratio
// is drawn per connection from the accepted ones range.
func TestHelloPaddingShaped(t *testing.T) {
	setupPSK(t)
	sizes := map[int]bool{}
	lo, hi := helloPadMax, helloPadMin
	for i := 0; i < 256; i++ {
		h, err := makeHello(transportTCP, modeSingle)
		if err != nil {
			t.Fatal(err)
		}
		pad := len(h.helloC) - helloFixedLen
		sizes[pad] = true
		lo = min(lo, pad)
		hi = max(hi, pad)
		if pad < helloPadMin || pad > helloPadMax {
			t.Fatalf("hello pad %d outside [%d,%d]", pad,
				helloPadMin, helloPadMax)
		}
		masked := int(binary.BigEndian.Uint16(h.helloC[3:5]) ^
			binary.BigEndian.Uint16(h.helloC[7:9]))
		if masked != pad {
			t.Fatalf("masked padLen %d, want %d", masked, pad)
		}
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte("specter-v4 client-hello"))
		mac.Write(h.helloC)
		if !hmac.Equal(mac.Sum(nil)[:16], h.tag) {
			t.Fatal("hello tag does not cover the padded hello")
		}
		ones := 0
		for _, b := range h.helloC[helloFixedLen:] {
			ones += popcount8(b)
		}
		ratio := ones * 1000 / (pad * 8)
		if ratio < 370 || ratio > 630 {
			t.Fatalf("pad ones ratio %d permille outside accepted range", ratio)
		}
		h.discard()
	}
	if lo > 100 || hi < 500 {
		t.Fatalf("hello pads span only [%d,%d] under one PSK", lo, hi)
	}
	if len(sizes) < 128 {
		t.Fatalf("hello pads barely vary: %d distinct in 256 hellos", len(sizes))
	}
}

// Across PSKs, a UDP hello with a longest-form target always
// fits a total in [max(576,need),1214], and the cookie-retry
// hello keeps that total. The plaintext padding is shaped,
// not zero.
func TestHelloDatagramTotalInRange(t *testing.T) {
	setupPSK(t)
	sid := bytes.Repeat([]byte{7}, 16)
	target := make([]byte, maxHelloTarget)
	target[0] = 3
	lo, hi := udpHelloMax, udpHelloMin
	for i := 0; i < 64; i++ {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		psk = key
		h, err := makeHello(transportUDP, modeUDPStream)
		if err != nil {
			t.Fatal(err)
		}
		pad := len(h.helloC) - helloFixedLen
		if pad < helloPadMin || pad > helloPadMax {
			t.Fatalf("udp hello pad %d outside [%d,%d]", pad,
				helloPadMin, helloPadMax)
		}
		need := len(h.helloC) + helloTagLen + 16 + 9 + 16 + 36 + 2 + len(target)
		first, err := buildHelloDatagram(h, sid, modeUDPStream, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(first) < max(udpHelloMin, need) || len(first) > udpHelloMax {
			t.Fatalf("hello datagram total %d outside [%d,%d]",
				len(first), max(udpHelloMin, need), udpHelloMax)
		}
		lo = min(lo, len(first))
		hi = max(hi, len(first))
		retry, err := buildHelloDatagram(h, sid, modeUDPStream, target, make([]byte, 36))
		if err != nil {
			t.Fatal(err)
		}
		if len(retry) != len(first) {
			t.Fatalf("cookie hello total %d, want %d", len(retry), len(first))
		}
		// Open the first hello plaintext and inspect its padding.
		helloLen := len(h.helloC) + helloTagLen
		pt, err := h.ks.hello.Open(nil, nonceFor(h.ks.helloIV, 0),
			first[helloLen+16+9:],
			adFor(transportUDP, modeUDPStream, 0, udpHello, 0, sid))
		if err != nil {
			t.Fatalf("open hello plaintext: %v", err)
		}
		if int(binary.BigEndian.Uint16(pt[:2])) != len(target) ||
			!bytes.Equal(pt[2:2+len(target)], target) {
			t.Fatal("hello plaintext target mismatch")
		}
		padding := pt[2+len(target):]
		if len(padding) > 0 && bytes.Equal(padding, make([]byte, len(padding))) {
			t.Fatal("hello plaintext padding is all zero")
		}
		h.discard()
	}
	if hi-lo < 200 {
		t.Fatalf("udp hello totals span only [%d,%d]", lo, hi)
	}
	setupPSK(t)
}

// RETRY totals are accepted in 576..min(1214,helloLen) and
// rejected outside it, with the shape checks still applied.
func TestParseRetryForHelloBounds(t *testing.T) {
	sid := bytes.Repeat([]byte{7}, 16)
	mk := func(total int) []byte {
		dg := make([]byte, total)
		copy(dg, sid)
		dg[16] = udpRetry
		binary.BigEndian.PutUint32(dg[25:29], uint32(time.Now().Unix()+60))
		for i := 29; i < total; i++ {
			dg[i] = 0xAB
		}
		return dg
	}
	for _, tc := range []struct {
		helloLen int
		total    int
		ok       bool
	}{
		{1214, 575, false},
		{1214, 576, true},
		{1214, 1214, true},
		{1214, 1215, false},
		{800, 576, true},
		{800, 800, true},
		{800, 801, false},
		{2000, 1214, true},
		{2000, 1215, false},
	} {
		c, ok := parseRetryForHello(mk(tc.total), sid, tc.helloLen)
		if ok != tc.ok || (ok && len(c) != 36) {
			t.Fatalf("helloLen %d total %d: ok=%v len=%d, want ok=%v",
				tc.helloLen, tc.total, ok, len(c), tc.ok)
		}
	}
	// In-range totals still fail the shape checks.
	bad := mk(576)
	bad[0] ^= 1
	if _, ok := parseRetryForHello(bad, sid, 1214); ok {
		t.Fatal("wrong-sid RETRY accepted")
	}
	expired := mk(576)
	binary.BigEndian.PutUint32(expired[25:29], uint32(time.Now().Unix()-121))
	if _, ok := parseRetryForHello(expired, sid, 1214); ok {
		t.Fatal("expired RETRY accepted")
	}
}
