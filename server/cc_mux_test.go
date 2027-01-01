package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestSplitMuxFrames(t *testing.T) {
	f1 := muxEncode(1, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80})
	f2 := muxEncode(1, muxDATA, 1, bytes.Repeat([]byte{7}, 8184))
	var stream []byte
	for _, f := range [][]byte{f1, f2} {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f)))
		stream = append(stream, lb[:]...)
		stream = append(stream, f...)
	}
	// Feed byte by byte: frames emerge only when complete.
	var buf []byte
	var got [][]byte
	for _, b := range stream {
		buf = append(buf, b)
		frames, rest, ok := splitMuxFrames(buf)
		if !ok {
			t.Fatalf("split rejected valid stream")
		}
		got = append(got, frames...)
		buf = append([]byte{}, rest...)
	}
	if len(got) != 2 || !bytes.Equal(got[0], f1) || !bytes.Equal(got[1], f2) {
		t.Fatalf("frames mismatch: %d frames", len(got))
	}
	if len(buf) != 0 {
		t.Fatalf("tail not empty: %d bytes", len(buf))
	}
	// Length below frame header and above record cap are violations.
	for _, n := range []int{0, 7, muxRecordMaxData + 1, 65535} {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(n))
		if _, _, ok := splitMuxFrames(lb[:]); ok {
			t.Fatalf("length %d accepted", n)
		}
	}
	// A partial frame is a tail, not an error.
	frames, rest, ok := splitMuxFrames(stream[:5])
	if !ok || len(frames) != 0 || len(rest) != 5 {
		t.Fatalf("partial frame mishandled: ok=%v frames=%d rest=%d", ok, len(frames), len(rest))
	}
}

func TestParseHelloModeTransportPairing(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	old := cfg.psks
	cfg.psks = [][]byte{psk}
	defer func() { cfg.psks = old }()
	mk := func(transport, mode byte) []byte {
		return makeTestHello(psk, transport, mode, commonPadMin)
	}
	cases := []struct {
		transport, mode byte
		ok              bool
	}{
		{transportUDP, modeUDPMux, true},
		{transportTCP, modeUDPMux, false},
		{transportUDP, modeMux, false},
		{transportUDP, modeSingle, false},
		{transportTCP, modeMux, true},
		{transportUDP, modeUDPStream, true},
		{transportUDP, modeUDPDgram, true},
		{transportUDP, 0x06, false},
	}
	for _, c := range cases {
		if _, ok := parseHello(mk(c.transport, c.mode)); ok != c.ok {
			t.Fatalf("transport=%d mode=%d: ok=%v want %v", c.transport, c.mode, ok, c.ok)
		}
	}
}

func TestCCInflightCap(t *testing.T) {
	// Unknown rate or baseline: bounded slow-start cap so the first
	// bulk transfer cannot flood a slow link before a sample lands.
	if got := ccInflightCap(0, 300*time.Millisecond, 300*time.Millisecond); got != 32<<10 {
		t.Fatalf("zero rate cap = %d", got)
	}
	if got := ccInflightCap(50_000, 0, 0); got != 32<<10 {
		t.Fatalf("zero minRTT cap = %d", got)
	}
	// 400 kb/s line, 300ms baseline: cap = BDP + 1-packet floor.
	// Queue above BDP is one packet, not the 16KiB floor that
	// stood as 320ms of queue.
	got := ccInflightCap(50_000, 300*time.Millisecond, 600*time.Millisecond)
	want := int(50_000*0.300) + udpDataMax
	if got != want {
		t.Fatalf("slow-link cap = %d want %d", got, want)
	}
	// Fast path, 1ms baseline: the queue-target term keeps the cap
	// far above estRate*minRTT, so it cannot bind below the delivery
	// rate ACKs actually clock (srtt > minRTT on loopback).
	got = ccInflightCap(7_300_000, time.Millisecond, 10*time.Millisecond)
	want = int(7_300_000*0.026) + (16 << 10)
	if got != want {
		t.Fatalf("fast-link cap = %d want %d", got, want)
	}
	// ACK-clock floor: host-delay srtt inflation must not cap
	// delivery below ~90% of the estimate (spiral guard).
	got = ccInflightCap(7_300_000, time.Millisecond, 68*time.Millisecond)
	if float64(got) < 7_300_000*0.068*0.9 {
		t.Fatalf("ack-clock floor cap = %d, throttles below estimate", got)
	}
	// Huge estimate clamps in float space (32-bit int safety)
	// at the memory bound.
	if got := ccInflightCap(1e18, time.Second, time.Second); got != 32<<20 {
		t.Fatalf("huge estimate cap = %d", got)
	}
	// Fast path: cap scales with estimate and RTT under the
	// memory bound instead of sealing at the slow-path cap.
	if got := ccInflightCap(50<<20, 100*time.Millisecond, 100*time.Millisecond); got <= 2<<20 {
		t.Fatalf("fast cap = %d, sealed at slow-path cap", got)
	}
}

func TestCCDelayFactor(t *testing.T) {
	min := 300 * time.Millisecond
	if f := ccDelayFactor(min+20*time.Millisecond, min, 0); f != 1 {
		t.Fatalf("within target factor = %v", f)
	}
	// Threshold is max(25ms, minRTT/10) = 30ms here.
	if f := ccDelayFactor(min+30*time.Millisecond, min, 0); f != 1 {
		t.Fatalf("at threshold factor = %v", f)
	}
	f := ccDelayFactor(600*time.Millisecond, min, 0)
	want := float64(min+ccQueueTarget) / float64(600*time.Millisecond)
	if f != want {
		t.Fatalf("inflated factor = %v want %v", f, want)
	}
	if f := ccDelayFactor(10*time.Second, min, 0); f != 0.5 {
		t.Fatalf("extreme factor = %v want clamp 0.5", f)
	}
	if f := ccDelayFactor(0, min, 0); f != 1 {
		t.Fatalf("zero srtt factor = %v", f)
	}
	if f := ccDelayFactor(min, 0, 0); f != 1 {
		t.Fatalf("zero minRTT factor = %v", f)
	}
	// Jitter shape: srtt inflated by an 80ms mean with
	// matching variance is not queueing and must not
	// cut; the same srtt with low variance is a
	// standing queue and cuts.
	if f := ccDelayFactor(185*time.Millisecond+80*time.Millisecond,
		185*time.Millisecond, 60*time.Millisecond); f != 1 {
		t.Fatalf("jitter-shaped factor = %v, want 1", f)
	}
	if f := ccDelayFactor(185*time.Millisecond+80*time.Millisecond,
		185*time.Millisecond, 2*time.Millisecond); f >= 1 {
		t.Fatalf("standing-queue factor = %v, want cut", f)
	}
}

func TestCCPaceBurst(t *testing.T) {
	// Slow link: two datagrams, not an 8KiB instant queue dump.
	if got := ccPaceBurst(50_000); got != 2*udpMaxDatagram {
		t.Fatalf("slow burst = %v want floor", got)
	}
	if got := ccPaceBurst(50 << 20); got != 256<<10 {
		t.Fatalf("fast burst = %v want cap", got)
	}
	if got := ccPaceBurst(2 << 20); got != float64(2<<20)*0.005 {
		t.Fatalf("mid burst = %v", got)
	}
}

func TestCCMinRTTUpdate(t *testing.T) {
	if got := ccMinRTTUpdate(0, 300*time.Millisecond, 0); got != 300*time.Millisecond {
		t.Fatalf("initial = %v", got)
	}
	if got := ccMinRTTUpdate(300*time.Millisecond, 250*time.Millisecond, time.Second); got != 250*time.Millisecond {
		t.Fatalf("new minimum = %v", got)
	}
	if got := ccMinRTTUpdate(300*time.Millisecond, 400*time.Millisecond, time.Second); got != 300*time.Millisecond {
		t.Fatalf("fresh baseline moved = %v", got)
	}
	// Stale baseline rises halfway to the sample per sample (the
	// timestamp is not reset while rising, so convergence is a few
	// samples, not one step per window).
	if got := ccMinRTTUpdate(300*time.Millisecond, 700*time.Millisecond, ccMinRTTWindow+time.Second); got != 500*time.Millisecond {
		t.Fatalf("stale baseline = %v want 500ms", got)
	}
	// Long-idle baseline re-baselines to the sample outright.
	if got := ccMinRTTUpdate(300*time.Millisecond, 700*time.Millisecond, 4*ccMinRTTWindow); got != 700*time.Millisecond {
		t.Fatalf("idle baseline = %v want 700ms", got)
	}
	// Sub-millisecond samples floor at 1ms.
	if got := ccMinRTTUpdate(0, 0, 0); got != time.Millisecond {
		t.Fatalf("zero sample = %v", got)
	}
}

func TestCCEstRateUpdate(t *testing.T) {
	if got := ccEstRateUpdate(0, 50_000, 0); got != 50_000 {
		t.Fatalf("initial = %v", got)
	}
	// Max-filter upward: a delivered rate is proven capacity.
	if got := ccEstRateUpdate(50_000, 100_000, 0); got != 100_000 {
		t.Fatalf("attack = %v want 100000", got)
	}
	// Fresh peak: lower samples do not decay the estimate (brief
	// sender-starved stalls must not collapse it).
	if got := ccEstRateUpdate(50_000, 0, time.Second); got != 50_000 {
		t.Fatalf("fresh peak decayed to %v", got)
	}
	// Stale peak: decay toward the sample.
	if got := ccEstRateUpdate(50_000, 0, 3*time.Second); got != 42_500 {
		t.Fatalf("stale decay = %v want 42500", got)
	}
}

func TestIsUDPHelloModes(t *testing.T) {
	mk := func(transport, mode byte, n int) []byte {
		pkt := make([]byte, n)
		if n > 2 {
			pkt[0] = wireVer
			pkt[1] = transport
			pkt[2] = mode
		}
		return pkt
	}
	for _, mode := range []byte{modeUDPStream, modeUDPDgram, modeUDPMux} {
		for _, n := range []int{udpHelloMinLen, 900, udpMaxDatagram} {
			if !isUDPHello(mk(transportUDP, mode, n)) {
				t.Fatalf("mode %#x len %d hello not classified as hello", mode, n)
			}
		}
	}
	for _, mode := range []byte{modeMux, modeSingle, 0x06} {
		if isUDPHello(mk(transportUDP, mode, udpHelloMinLen)) {
			t.Fatalf("mode %#x classified as UDP hello", mode)
		}
	}
	if isUDPHello(mk(transportTCP, modeUDPMux, udpHelloMinLen)) {
		t.Fatalf("TCP transport classified as UDP hello")
	}
	if isUDPHello(mk(transportUDP, modeUDPMux, udpHelloMinLen-1)) {
		t.Fatalf("short datagram classified as hello")
	}
	if isUDPHello(mk(transportUDP, modeUDPMux, udpMaxDatagram+1)) {
		t.Fatalf("oversize datagram classified as hello")
	}
	if isUDPHello(nil) {
		t.Fatalf("empty datagram classified as hello")
	}
}

func TestCCLossKeepsEstRate(t *testing.T) {
	old := cfg.udpCCDelay
	cfg.udpCCDelay = true
	defer func() { cfg.udpCCDelay = old }()
	s := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20, estRate: 50_000, nextSeq: 10, lastAckNext: 5}
	// Fast-retransmit loss: cwnd halves, estRate untouched.
	s.onLoss(false)
	if s.estRate != 50_000 {
		t.Fatalf("fast-retx loss decayed estRate to %v", s.estRate)
	}
	if s.cwnd != 32<<10 {
		t.Fatalf("cwnd = %v want halved", s.cwnd)
	}
	if s.lastLossAt.IsZero() {
		t.Fatalf("lastLossAt not recorded")
	}
	// RTO loss: mild trim only.
	s.lastAckNext = 20
	s.nextSeq = 30
	s.onLoss(true)
	if s.estRate != 50_000*0.85 {
		t.Fatalf("RTO estRate = %v want 42500", s.estRate)
	}
}

// Regression: at a low estimated rate the pacer serializes to one
// packet in flight; its ACK zeroes inflight and the window holds
// fewer bytes than ccMinInflight. That sample must still update the
// estimate when the send buffer is backlogged, or pacing and the
// inflight cap freeze the session at the low rate permanently.
func TestCCBackloggedSampleNotAppLimited(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay = true
	cfg.udpMbps = 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := &udpSession{
		cwnd: 2 << 20, ssthresh: 2 << 20, estRate: 109_030,
		minRTT: time.Millisecond, nextSeq: 2, maxSentSeq: 1, lastAckNext: 1,
		inflight:    udpDataMax,
		sendBuf:     make([]byte, 2<<20),
		unacked:     map[uint64]*udpPkt{1: {seq: 1, data: make([]byte, udpDataMax), sentAt: time.Now()}},
		ackWinStart: time.Now().Add(-10 * time.Millisecond),
	}
	s.onAck(2, 0, 2<<20, 0)
	// 1200 bytes over ~10ms samples ~120KB/s, above the frozen
	// estimate, so the max filter must raise it.
	if s.estRate <= 109_030 {
		t.Fatalf("estRate frozen at %v despite backlogged sample", s.estRate)
	}
	// A window spanning an idle gap with few bytes must not seed a
	// diluted estimate.
	s2 := &udpSession{
		cwnd: 16 << 10, ssthresh: 2 << 20,
		minRTT: time.Millisecond, nextSeq: 2, maxSentSeq: 1, lastAckNext: 1,
		inflight:    18,
		unacked:     map[uint64]*udpPkt{1: {seq: 1, data: make([]byte, 18), sentAt: time.Now()}},
		ackWinStart: time.Now().Add(-200 * time.Millisecond),
	}
	s2.onAck(2, 0, 2<<20, 0)
	if s2.estRate != 0 {
		t.Fatalf("idle-spanning window seeded estRate %v", s2.estRate)
	}
}

// A pacer-blocked sender must wake when tokens refill, not on the
// 10ms actor tick: burst-per-tick was the mux download collapse.
func TestCCPaceWakeTimer(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay = true
	cfg.udpMbps = 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := &udpSession{estRate: 300_000, pacerLast: time.Now(),
		paceTimer: time.NewTimer(time.Hour)}
	if !s.paceTimer.Stop() {
		<-s.paceTimer.C
	}
	defer s.paceTimer.Stop()
	start := time.Now()
	s.schedulePaceWake(1243)
	select {
	case <-s.paceTimer.C:
		if d := time.Since(start); d > 8*time.Millisecond {
			t.Fatalf("pace wake after %v, want ~3.7ms at 330KB/s", d)
		}
	case <-time.After(50 * time.Millisecond):
		t.Fatalf("pace wake never fired")
	}
}

func TestCCPacerUrgentDebt(t *testing.T) {
	old := cfg.udpCCDelay
	cfg.udpCCDelay = true
	defer func() { cfg.udpCCDelay = old }()
	s := &udpSession{estRate: 50_000, pacerLast: time.Now()}
	// Empty bucket: normal take fails, urgent take goes into debt so
	// a retransmit is never starved by the estimate.
	if s.pacerTake(udpMaxDatagram) {
		t.Fatalf("pacerTake succeeded on empty bucket")
	}
	s.pacerTakeUrgent(udpMaxDatagram)
	if s.pacerTokens >= 0 {
		t.Fatalf("urgent take left tokens %v, want debt", s.pacerTokens)
	}
	// Debt is bounded.
	for i := 0; i < 1000; i++ {
		s.pacerTakeUrgent(udpMaxDatagram)
	}
	if s.pacerTokens < -(256 << 10) {
		t.Fatalf("debt unbounded: %v", s.pacerTokens)
	}
}

// Regression (slow link, reused session): a control frame acked on an
// idle session seeded estRate at a few hundred bytes/s; pacing then
// serialized bulk to one packet per second-plus, and each resulting
// long ack window was discarded as an idle span, freezing the
// estimate forever. Tiny windows must not seed, backlogged long
// windows must sample, and pacing has a floor.
func TestCCCollapsedEstimateRecovers(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay = true
	cfg.udpMbps = 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	// Tiny first window does not seed.
	s := &udpSession{
		cwnd: 16 << 10, ssthresh: 2 << 20, minRTT: 150 * time.Millisecond,
		nextSeq: 2, maxSentSeq: 1, lastAckNext: 1, inflight: 11,
		unacked:     map[uint64]*udpPkt{1: {seq: 1, data: make([]byte, 11), sentAt: time.Now()}},
		ackWinStart: time.Now().Add(-36 * time.Millisecond),
	}
	s.onAck(2, 0, 2<<20, 0)
	if s.estRate != 0 {
		t.Fatalf("tiny window seeded estRate %v", s.estRate)
	}
	// Collapsed estimate with backlogged send buffer: a long window
	// acking one packet must raise the estimate toward the pacing
	// rate that produced it, not be discarded as an idle span.
	s2 := &udpSession{
		cwnd: 16 << 10, ssthresh: 2 << 20, estRate: 306,
		minRTT: 150 * time.Millisecond, nextSeq: 2, maxSentSeq: 1, lastAckNext: 1,
		inflight: udpDataMax, sendBuf: make([]byte, 1<<20),
		unacked:     map[uint64]*udpPkt{1: {seq: 1, data: make([]byte, udpDataMax), sentAt: time.Now()}},
		ackWinStart: time.Now().Add(-1360 * time.Millisecond),
	}
	s2.onAck(2, 0, 2<<20, 0)
	if s2.estRate <= 306 {
		t.Fatalf("backlogged long window did not raise estRate: %v", s2.estRate)
	}
	// Pacing floor.
	s3 := &udpSession{estRate: 306, minRTT: 150 * time.Millisecond, srtt: 150 * time.Millisecond}
	if r := s3.pacerRate(); r < udpMaxDatagram {
		t.Fatalf("pacerRate %v below one-datagram floor", r)
	}
}
