package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// The profile is a pure function of the PSK, its fields stay inside
// the design bounds, and different PSKs shape differently.
func TestHandshakeProfileVariance(t *testing.T) {
	// Exact values for a known PSK lock the derivation layout.
	want := handshakeProfile{
		helloPadMin: 110, helloPadSpan: 192,
		replyPadMin: 32, replyPadSpan: 349,
		udpHelloMin: 634, udpHelloSpan: 226,
		onesPermille: 540, firstChunk: 1062,
	}
	if got := profileForPSK(bytes.Repeat([]byte{0xab}, 32)); got != want {
		t.Fatalf("profile for known PSK = %+v, want %+v", got, want)
	}
	seen := map[handshakeProfile]bool{}
	for i := 0; i < 64; i++ {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		p := profileForPSK(key)
		if p != profileForPSK(key) {
			t.Fatal("profile not deterministic for a PSK")
		}
		seen[p] = true
		bounds := []struct {
			name   string
			min    int
			span   int
			minLo  int
			minHi  int
			spanLo int
			spanHi int
		}{
			{"helloPad", p.helloPadMin, p.helloPadSpan, 32, 159, 128, 383},
			{"replyPad", p.replyPadMin, p.replyPadSpan, 32, 159, 128, 383},
			{"udpHello", p.udpHelloMin, p.udpHelloSpan, 576, 767, 192, 447},
		}
		for _, b := range bounds {
			if b.min < b.minLo || b.min > b.minHi || b.span < b.spanLo || b.span > b.spanHi {
				t.Fatalf("%s min %d span %d outside design bounds", b.name, b.min, b.span)
			}
		}
		if p.onesPermille < 350 || p.onesPermille > 650 {
			t.Fatalf("onesPermille %d outside 350..650", p.onesPermille)
		}
		if p.firstChunk < 768 || p.firstChunk > 1200 {
			t.Fatalf("firstChunk %d outside 768..1200", p.firstChunk)
		}
	}
	if len(seen) < 60 {
		t.Fatalf("only %d distinct profiles from 64 PSKs", len(seen))
	}
}

// Hello padding length sits in the profile range, the masked length
// field decodes to it, the tag covers the padded hello, and the
// padding bit ratio tracks onesPermille.
func TestHelloPaddingShaped(t *testing.T) {
	setupPSK(t)
	prof := profileForPSK(psk)
	sizes := map[int]bool{}
	for i := 0; i < 32; i++ {
		h, err := makeHello(transportTCP, modeSingle)
		if err != nil {
			t.Fatal(err)
		}
		pad := len(h.helloC) - helloFixedLen
		sizes[len(h.helloC)] = true
		if pad < prof.helloPadMin || pad > prof.helloPadMin+prof.helloPadSpan {
			t.Fatalf("hello pad %d outside [%d,%d]", pad,
				prof.helloPadMin, prof.helloPadMin+prof.helloPadSpan)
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
		if ratio < prof.onesPermille-30 || ratio > prof.onesPermille+30 {
			t.Fatalf("pad ones ratio %d permille, profile %d", ratio, prof.onesPermille)
		}
		h.discard()
	}
	if len(sizes) < 16 {
		t.Fatalf("hello sizes barely vary: %d distinct in 32 hellos", len(sizes))
	}
}

// Across PSKs, a UDP hello with a longest-form target always fits a
// total inside the profile range, and the cookie-retry hello keeps
// that total. The plaintext padding is shaped, not zero.
func TestHelloDatagramTotalInProfileRange(t *testing.T) {
	setupPSK(t)
	sid := bytes.Repeat([]byte{7}, 16)
	target := make([]byte, maxHelloTarget)
	target[0] = 3
	for i := 0; i < 48; i++ {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		psk = key
		prof := profileForPSK(psk)
		h, err := makeHello(transportUDP, modeUDPStream)
		if err != nil {
			t.Fatal(err)
		}
		pad := len(h.helloC) - helloFixedLen
		if pad < prof.helloPadMin || pad > prof.helloPadMin+prof.helloPadSpan {
			t.Fatalf("udp hello pad %d outside [%d,%d]", pad,
				prof.helloPadMin, prof.helloPadMin+prof.helloPadSpan)
		}
		first := buildHelloDatagram(h, sid, modeUDPStream, target, nil)
		if len(first) < prof.udpHelloMin || len(first) > prof.udpHelloMin+prof.udpHelloSpan {
			t.Fatalf("hello datagram total %d outside [%d,%d]", len(first),
				prof.udpHelloMin, prof.udpHelloMin+prof.udpHelloSpan)
		}
		retry := buildHelloDatagram(h, sid, modeUDPStream, target, make([]byte, 36))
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
	setupPSK(t)
}
