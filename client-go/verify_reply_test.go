package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// A forged reply racing the genuine one must not destroy the ephemeral
// private key: after bad replies, the genuine reply still verifies and
// derives the same FS keys as the server side.
func TestVerifyReplyForgedFirst(t *testing.T) {
	setupTicketCache(t)
	// The genuine reply below is early-accepted, which
	// requires a presented ticket.
	saveTicket(freshTicket(0x11), transportUDP, modeUDPStream)
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	sid := bytes.Repeat([]byte{7}, 16)
	privBefore := append([]byte(nil), h.priv...)

	forged := make([]byte, replyFixedLen)
	forged[0] = wireVer
	_, _ = rand.Read(forged[1:])
	if _, _, err := h.verifyReply(forged, sid); err == nil {
		t.Fatal("forged reply accepted")
	}
	if _, _, err := h.verifyReply(forged[:40], sid); err == nil {
		t.Fatal("short reply accepted")
	}
	badVer := append([]byte(nil), forged...)
	badVer[0] = wireVer + 1
	if _, _, err := h.verifyReply(badVer, sid); err == nil {
		t.Fatal("bad-version reply accepted")
	}
	if !bytes.Equal(h.priv, privBefore) {
		t.Fatal("ephemeral private key modified by unverified replies")
	}

	// Genuine server reply.
	ephC := h.helloC[23:55]
	privS := make([]byte, 32)
	_, _ = rand.Read(privS)
	ephS, err := curve25519.X25519(privS, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	sharedS, err := curve25519.X25519(privS, ephC)
	if err != nil {
		t.Fatal(err)
	}
	reply := []byte{wireVer}
	reply = append(reply, ephS...)
	reply = append(reply, freshTicket(0x42)...)
	reply = append(reply, 1)
	masked := uint16(200) ^ binary.BigEndian.Uint16(ephS[0:2])
	reply = append(reply, byte(masked>>8), byte(masked))
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 server-hello"))
	mac.Write(h.helloC)
	mac.Write(sid)
	mac.Write(reply)
	replyTag := append(reply, mac.Sum(nil)[:16]...)

	accepted, replyPad, err := h.verifyReply(replyTag, sid)
	if err != nil || !accepted || replyPad != 200 {
		t.Fatalf("genuine reply after forged: err=%v accepted=%v pad=%d", err, accepted, replyPad)
	}
	if h.priv != nil {
		t.Fatal("ephemeral private key not discarded after success")
	}
	serverKS := &keySet{}
	deriveFSKeys(h.helloC, ephS, sid, sharedS, serverKS)
	if !bytes.Equal(h.ks.c2sIV, serverKS.c2sIV) || !bytes.Equal(h.ks.s2cIV, serverKS.s2cIV) {
		t.Fatal("FS IVs differ from server derivation")
	}
	var rng uint64 = 1
	rec := sealRecord(nil, h.ks.c2s, h.ks.c2sIV, 0, modeUDPStream, recData, []byte("x"), &rng)
	_ = rec
	body := serverKS.s2c.Seal(nil, nonceFor(serverKS.s2cIV, 0), []byte{recStatus, 0, 1, 0},
		adFor(transportUDP, modeUDPStream, 1, 0, 0, sid))
	if _, err := h.ks.s2c.Open(nil, nonceFor(h.ks.s2cIV, 0), body,
		adFor(transportUDP, modeUDPStream, 1, 0, 0, sid)); err != nil {
		t.Fatalf("FS keys do not match server side: %v", err)
	}
	// A consumed hello cannot verify a second reply.
	if _, _, err := h.verifyReply(replyTag, sid); err == nil {
		t.Fatal("second verifyReply on consumed hello accepted")
	}
	h.discard() // idempotent
}

// Reply pad lengths are accepted in 16..590 on TCP; on UDP the
// amplification cap may cut the draw below the minimum, so only
// the maximum binds there. Genuine tagged replies outside the
// accepted range are rejected.
func TestVerifyReplyPadBounds(t *testing.T) {
	setupTicketCache(t)
	sid := bytes.Repeat([]byte{7}, 16)
	verify := func(transport byte, padLen int) error {
		mode := byte(modeSingle)
		var replySID []byte
		if transport == transportUDP {
			mode = modeUDPStream
			replySID = sid
		}
		h, err := makeHello(transport, mode)
		if err != nil {
			t.Fatal(err)
		}
		defer h.discard()
		privS := make([]byte, 32)
		_, _ = rand.Read(privS)
		ephS, err := curve25519.X25519(privS, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		reply := []byte{wireVer}
		reply = append(reply, ephS...)
		reply = append(reply, make([]byte, 24)...)
		reply = append(reply, 0)
		masked := uint16(padLen) ^ binary.BigEndian.Uint16(ephS[0:2])
		reply = append(reply, byte(masked>>8), byte(masked))
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte("specter-v4 server-hello"))
		mac.Write(h.helloC)
		mac.Write(replySID)
		mac.Write(reply)
		_, gotPad, err := h.verifyReply(append(reply, mac.Sum(nil)[:16]...), replySID)
		if err == nil && gotPad != padLen {
			t.Fatalf("transport %d pad %d: got pad %d", transport, padLen, gotPad)
		}
		return err
	}
	for _, padLen := range []int{16, 590} {
		if err := verify(transportTCP, padLen); err != nil {
			t.Fatalf("tcp reply pad %d rejected: %v", padLen, err)
		}
	}
	for _, padLen := range []int{0, 15, 591} {
		if err := verify(transportTCP, padLen); err == nil {
			t.Fatalf("tcp reply pad %d accepted", padLen)
		}
	}
	for _, padLen := range []int{0, 15, 16, 590} {
		if err := verify(transportUDP, padLen); err != nil {
			t.Fatalf("udp reply pad %d rejected: %v", padLen, err)
		}
	}
	if err := verify(transportUDP, 591); err == nil {
		t.Fatal("udp reply pad 591 accepted")
	}
}

// discard clears the key and blocks later verification.
func TestHelloDiscard(t *testing.T) {
	setupPSK(t)
	h, err := makeHello(transportTCP, modeSingle)
	if err != nil {
		t.Fatal(err)
	}
	priv := h.priv
	h.discard()
	if h.priv != nil {
		t.Fatal("priv not nil after discard")
	}
	if !bytes.Equal(priv, make([]byte, 32)) {
		t.Fatal("priv bytes not cleared by discard")
	}
	if _, _, err := h.verifyReply(make([]byte, replyFixedLen), nil); err == nil {
		t.Fatal("verifyReply after discard accepted")
	}
	h.discard()
}
