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
	// 400 kb/s line, 300ms baseline: cap is twice the wire BDP
	// scaled to payload accounting (inflight counts payload,
	// the estimate is wire rate).
	got := ccInflightCap(50_000, 300*time.Millisecond, 600*time.Millisecond)
	want := int(2 * 50_000 * 0.300 * udpDataMax / udpMaxDatagram)
	if got != want {
		t.Fatalf("slow-link cap = %d want %d", got, want)
	}
	// srtt is not an input: queue-inflated srtt must not raise
	// the cap and stand more queue.
	if got2 := ccInflightCap(50_000, 300*time.Millisecond, 3*time.Second); got2 != got {
		t.Fatalf("srtt moved cap: %d -> %d", got, got2)
	}
	// Tiny BDP floors at the minimum window.
	if got := ccInflightCap(1000, 10*time.Millisecond, 10*time.Millisecond); got != ccMinInflight {
		t.Fatalf("tiny BDP cap = %d want floor %d", got, ccMinInflight)
	}
	// Huge estimate clamps in float space (32-bit int safety).
	if got := ccInflightCap(1e18, time.Second, time.Second); got != 2<<20 {
		t.Fatalf("huge estimate cap = %d", got)
	}
	// Fast path: cap clamps at the session maximum.
	if got := ccInflightCap(50<<20, 100*time.Millisecond, 100*time.Millisecond); got != 2<<20 {
		t.Fatalf("fast cap = %d", got)
	}
}

// Pacing gains by mode: STARTUP probes at 2.89, DRAIN at its
// reciprocal, PROBE_BW cycles 1.25/0.75/1..., PROBE_RTT at the
// estimate. RTT inflation alone changes no gain and cuts
// nothing; the queue bound is pacing at the measured rate.
func TestBBRPacingGains(t *testing.T) {
	s := &udpSession{}
	cases := []struct {
		mode bbrMode
		gain float64
	}{
		{bbrStartup, 2.89},
		{bbrDrain, 1.0 / 2.89},
		{bbrProbeRTT, 0.5},
	}
	for _, c := range cases {
		s.bbr.mode = c.mode
		if gain := s.bbrPacingGain(); gain != c.gain {
			t.Fatalf("mode %v gain = %v want %v", c.mode, gain, c.gain)
		}
	}
	s.bbr.mode = bbrProbeBW
	want := [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}
	for i, w := range want {
		s.bbr.cycleIdx = i
		if gain := s.bbrPacingGain(); gain != w {
			t.Fatalf("probe phase %d gain = %v want %v", i, gain, w)
		}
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

// The bandwidth estimate attacks immediately on a higher
// sample and holds a peak for the 10-round filter window:
// brief sender-starved stalls must not collapse it, and a
// route downgrade expires it within 10 rounds of lower
// delivery. Covered end to end in TestBBRBWFilter; here the
// sample arithmetic itself: delivered delta over the longer
// of ACK-clock interval and send span, wire bytes.
func TestBBRDeliverySample(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := bbrTestSession()
	// 10 maximum packets acked one baseline after sending,
	// nothing behind them: proven volume seeds at wire rate.
	bbrAckChunk(s, 12000, 0)
	want := float64(10*udpMaxDatagram) / 0.1
	if s.bbr.bw < want*0.95 || s.bbr.bw > want*1.05 {
		t.Fatalf("bw = %v want ~%v", s.bbr.bw, want)
	}
	if s.lastSample != s.bbr.bw {
		t.Fatalf("lastSample %v != bw %v", s.lastSample, s.bbr.bw)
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

// Delay mode does not react to loss at all: no cwnd halving,
// no estimate trim, fast-retransmit or RTO. The loss
// bookkeeping still bounds one recovery episode per window.
// AIMD mode keeps the legacy halving exactly.
func TestCCLossKeepsEstRate(t *testing.T) {
	old := cfg.udpCCDelay
	cfg.udpCCDelay = true
	defer func() { cfg.udpCCDelay = old }()
	s := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20, estRate: 50_000, nextSeq: 10, lastAckNext: 5}
	s.bbr.bw = 50_000
	s.onLoss(false)
	if s.estRate != 50_000 || s.bbr.bw != 50_000 {
		t.Fatalf("fast-retx loss moved estimate: estRate %v bw %v",
			s.estRate, s.bbr.bw)
	}
	if s.cwnd != 64<<10 {
		t.Fatalf("delay-mode loss halved cwnd to %v", s.cwnd)
	}
	if s.lastLossAt.IsZero() || s.lossMark != 10 {
		t.Fatalf("loss bookkeeping missing: lastLossAt %v lossMark %d",
			s.lastLossAt, s.lossMark)
	}
	// RTO loss: same, no trim.
	s.lastAckNext = 20
	s.nextSeq = 30
	s.onLoss(true)
	if s.estRate != 50_000 || s.cwnd != 64<<10 {
		t.Fatalf("RTO loss moved state: estRate %v cwnd %v", s.estRate, s.cwnd)
	}
	// AIMD: halving and ssthresh exactly as legacy.
	cfg.udpCCDelay = false
	a := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20, nextSeq: 10, lastAckNext: 5}
	a.onLoss(false)
	if a.cwnd != 32<<10 || a.ssthresh != 32<<10 {
		t.Fatalf("AIMD loss: cwnd %v ssthresh %v, want halved", a.cwnd, a.ssthresh)
	}
	a.lastAckNext = 20
	a.nextSeq = 30
	a.onLoss(true)
	if a.cwnd != 16<<10 {
		t.Fatalf("AIMD RTO cwnd = %v want 16KiB", a.cwnd)
	}
}

// At a low estimated rate the pacer serializes to one packet
// in flight; its ACK zeroes inflight. That sample must still
// update the estimate when the send buffer is backlogged, or
// pacing and the inflight cap freeze the session at the low
// rate permanently. The same small batch with nothing behind
// it is app-limited and must not seed a diluted estimate.
func TestCCBackloggedSampleNotAppLimited(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay = true
	cfg.udpMbps = 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := bbrTestSession()
	s.estRate = 10_000
	s.bbr.bw = 10_000
	s.bbr.bwFilter[0] = 10_000
	// One packet acked over the 100ms baseline samples
	// 1280/0.1 = 12.8k wire rate, above the frozen estimate.
	bbrAckChunk(s, 1200, 2<<20)
	if s.estRate <= 10_000 {
		t.Fatalf("estRate frozen at %v despite backlogged sample", s.estRate)
	}
	// App-limited tiny batch seeds nothing.
	s2 := bbrTestSession()
	bbrAckChunk(s2, 18, 0)
	if s2.estRate != 0 {
		t.Fatalf("app-limited tiny batch seeded estRate %v", s2.estRate)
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
			t.Fatalf("pace wake after %v, want ~1.4ms at startup gain", d)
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

// A control frame acked on an idle session must not seed a
// few-hundred-bytes/s estimate that serializes bulk behind
// it, and a collapsed estimate with a backlogged send buffer
// must climb from the delivery it clocks: tiny app-limited
// batches do not seed, backlogged batches sample at their
// spacing, and pacing has a one-datagram floor.
func TestCCCollapsedEstimateRecovers(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay = true
	cfg.udpMbps = 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	// Tiny first batch does not seed.
	s := bbrTestSession()
	bbrAckChunk(s, 11, 0)
	if s.estRate != 0 {
		t.Fatalf("tiny batch seeded estRate %v", s.estRate)
	}
	// Collapsed estimate, backlogged: one packet acked over
	// the baseline samples far above the collapsed rate and
	// the max filter attacks to it.
	s2 := bbrTestSession()
	s2.estRate = 306
	s2.bbr.bw = 306
	s2.bbr.bwFilter[0] = 306
	bbrAckChunk(s2, 1200, 1<<20)
	if s2.estRate <= 306 {
		t.Fatalf("backlogged batch did not raise estRate: %v", s2.estRate)
	}
	// Pacing floor: one datagram per second at a collapsed
	// estimate in the lowest-gain mode.
	s3 := &udpSession{estRate: 306, minRTT: 150 * time.Millisecond, srtt: 150 * time.Millisecond}
	s3.bbr.mode = bbrDrain
	if r := s3.pacerRate(); r < udpMaxDatagram {
		t.Fatalf("pacerRate %v below one-datagram floor", r)
	}
}
