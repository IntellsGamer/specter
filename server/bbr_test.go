package main

import (
	"math"
	"testing"
	"time"
)

// bbrTestSession is a delay-mode session with a 100ms baseline
// and no bandwidth estimate yet.
func bbrTestSession() *udpSession {
	now := time.Now()
	return &udpSession{
		cwnd: 16 << 10, ssthresh: 2 << 20,
		minRTT: 100 * time.Millisecond, minRTTAt: now,
		srtt: 100 * time.Millisecond, lastRTTAt: now,
		nextSeq: 1, lastAckNext: 1, peerRwnd: 2 << 20,
		unacked: map[uint64]*udpPkt{},
	}
}

// bbrSend queues n payload bytes as maximum-size packets sent
// at sentAt, stamped with the current delivery snapshot as
// markSent would stamp them. It returns the last seq.
func bbrSend(s *udpSession, n int, sentAt time.Time) uint64 {
	var last uint64
	for n > 0 {
		chunk := n
		if chunk > udpDataMax {
			chunk = udpDataMax
		}
		n -= chunk
		seq := s.nextSeq
		s.nextSeq++
		s.maxSentSeq = seq
		deliveredAt := s.bbr.deliveredAt
		if deliveredAt.After(sentAt) {
			// The snapshot is taken at send time; an ACK that
			// landed after this packet was sent cannot be in it.
			deliveredAt = sentAt
		}
		s.unacked[seq] = &udpPkt{
			seq: seq, data: make([]byte, chunk),
			wire:           make([]byte, paddedWireLen(24+chunk)),
			sentAt:         sentAt,
			sendTs:         uint32(seq),
			bbrDelivered:   s.bbr.delivered,
			bbrDeliveredAt: deliveredAt,
			bbrFirstSent:   sentAt,
		}
		s.inflight += chunk
		last = seq
	}
	return last
}

// bbrAckChunk sends n payload bytes one baseline RTT ago and
// acks them now, with behind bytes queued in the send buffer.
// Each chunk is one delivery sample and one round: the sample
// is the chunk wire size over the longer of the baseline RTT
// and any bbrShift spacing since the previous ACK.
func bbrAckChunk(s *udpSession, n, behind int) {
	last := bbrSend(s, n, time.Now().Add(-100*time.Millisecond))
	s.sendBuf = make([]byte, behind)
	s.onAck(last+1, 0, 2<<20, uint32(last))
}

// bbrShift backdates the delivery clock, simulating ACK
// spacing (or an idle gap) before the next chunk without
// sleeping. The RTT baseline clock is left fresh.
func bbrShift(s *udpSession, d time.Duration) {
	if !s.bbr.deliveredAt.IsZero() {
		s.bbr.deliveredAt = s.bbr.deliveredAt.Add(-d)
	}
	if !s.bbr.lastAckAt.IsZero() {
		s.bbr.lastAckAt = s.bbr.lastAckAt.Add(-d)
	}
}

func bbrCfg(t *testing.T) {
	t.Helper()
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	t.Cleanup(func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps })
}

// The first ACK batch seeds the bandwidth estimate at the
// delivered wire rate; app-limited trickle does not seed, and
// a later backlogged batch seeds at its own rate, undiluted
// by the trickle or the wait before it.
func TestBBRSeedFirstBatch(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	// App-limited trickle: small chunks, nothing behind them.
	bbrAckChunk(s, 1200, 0)
	bbrShift(s, time.Second)
	bbrAckChunk(s, 1200, 0)
	if s.estRate != 0 || s.bbr.bw != 0 {
		t.Fatalf("app-limited trickle seeded bw %v", s.bbr.bw)
	}
	// Backlogged batch: 4800 payload = 5120 wire over the
	// 100ms baseline.
	bbrAckChunk(s, 4800, 100<<10)
	if s.bbr.bw < 48_000 || s.bbr.bw > 54_000 {
		t.Fatalf("seed bw = %v, want ~51.2k wire rate", s.bbr.bw)
	}
	if s.estRate != s.bbr.bw {
		t.Fatalf("estRate %v does not mirror bw %v", s.estRate, s.bbr.bw)
	}
	if s.bbr.mode != bbrStartup {
		t.Fatalf("mode = %v, want STARTUP", s.bbr.mode)
	}
	if gain := s.bbrPacingGain(); gain != bbrStartupGain {
		t.Fatalf("startup pacing gain = %v", gain)
	}
}

// STARTUP exits after 3 rounds without 25% bandwidth growth,
// drains while inflight exceeds the BDP, then cycles the
// PROBE_BW gains one phase per round.
func TestBBRStartupDrainProbeBW(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	// Growing delivery: each round more than 25% above the last.
	for _, n := range []int{4800, 9600, 19200, 38400} {
		bbrAckChunk(s, n, 1<<20)
		if s.bbr.mode != bbrStartup {
			t.Fatalf("left STARTUP while growing: mode %v bw %v",
				s.bbr.mode, s.bbr.bw)
		}
	}
	// Flat delivery at the proven rate. Keep inflight above
	// the BDP so DRAIN is observable instead of skipping
	// straight to PROBE_BW on an empty pipe.
	s.inflight += 1 << 20
	for i := 0; i < 3; i++ {
		bbrAckChunk(s, 38400, 1<<20)
	}
	if !s.bbr.fullBWReached {
		t.Fatal("full bandwidth not reached after 3 flat rounds")
	}
	if s.bbr.mode != bbrDrain {
		t.Fatalf("mode = %v, want DRAIN with inflight above BDP", s.bbr.mode)
	}
	if gain := s.bbrPacingGain(); gain != bbrDrainGain {
		t.Fatalf("drain pacing gain = %v", gain)
	}
	// Queue drained: next ACK enters PROBE_BW at the 1.25 phase.
	s.inflight = 0
	bbrAckChunk(s, 38400, 1<<20)
	if s.bbr.mode != bbrProbeBW {
		t.Fatalf("mode = %v, want PROBE_BW after drain", s.bbr.mode)
	}
	// The gain cycle advances one phase per round. The ACK
	// that entered PROBE_BW already consumed a round, so read
	// the phase from the state and walk the full cycle.
	start := s.bbr.cycleIdx
	for i := 0; i < len(bbrProbeBWGains); i++ {
		want := bbrProbeBWGains[(start+i)%len(bbrProbeBWGains)]
		if gain := s.bbrPacingGain(); gain != want {
			t.Fatalf("probe phase %d gain = %v want %v", i, gain, want)
		}
		bbrAckChunk(s, 38400, 1<<20)
	}
}

// The bandwidth estimate is the max sample of the last 10
// rounds: a peak holds through lower rounds and expires only
// when its round leaves the filter, and app-limited rounds do
// not rotate the filter at all.
func TestBBRBWFilter(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	bbrAckChunk(s, 38400, 1<<20) // ~410k wire rate peak
	peak := s.bbr.bw
	peakAt := s.estPeakAt
	// Eight lower rounds: the peak still stands inside
	// the ten-round window including the current round.
	for i := 0; i < 8; i++ {
		bbrAckChunk(s, 4800, 1<<20)
	}
	if s.bbr.bw != peak {
		t.Fatalf("bw decayed inside filter window: %v -> %v", peak, s.bbr.bw)
	}
	if !s.estPeakAt.Equal(peakAt) {
		t.Fatal("lower rounds refreshed the peak timestamp")
	}
	// App-limited rounds do not expire the peak.
	for i := 0; i < 12; i++ {
		bbrAckChunk(s, 1200, 0)
	}
	if s.bbr.bw != peak {
		t.Fatalf("app-limited rounds expired the peak: %v", s.bbr.bw)
	}
	// The ninth lower backlogged round rotates the peak out:
	// the filter holds the last ten rounds including the
	// current one, not eleven.
	bbrAckChunk(s, 4800, 1<<20)
	if s.bbr.bw >= peak {
		t.Fatalf("bw %v still holds expired peak %v", s.bbr.bw, peak)
	}
	if s.bbr.bw < 48_000 || s.bbr.bw > 54_000 {
		t.Fatalf("bw after expiry = %v, want the ~51.2k round rate", s.bbr.bw)
	}
}

// PROBE_RTT caps inflight at 4 MSS for 200ms once the
// baseline expires, re-measures the baseline from a packet
// sent into the capped window, and returns to the prior mode.
func TestBBRProbeRTT(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	bbrAckChunk(s, 4800, 100<<10)
	s.bbr.mode = bbrProbeBW
	s.bbr.fullBWReached = true
	now := time.Now()
	s.minRTTAt = now.Add(-11 * time.Second)
	s.bbrMaybeProbeRTT(now)
	if s.bbr.mode != bbrProbeRTT {
		t.Fatalf("mode = %v, want PROBE_RTT on baseline expiry", s.bbr.mode)
	}
	if cap := s.bbrInflightCap(); cap != ccMinInflight {
		t.Fatalf("probe cap = %d, want %d", cap, ccMinInflight)
	}
	if target := s.bbrCwndTargetWire(); target != 4*bbrMSS {
		t.Fatalf("probe cwnd target = %v, want %v", target, 4*bbrMSS)
	}
	// A sample from a packet queued before the probe does not
	// re-baseline or exit it.
	stale := &udpPkt{bbrFirstSent: now.Add(-time.Second)}
	s.bbrOnRTTSample(now.Add(250*time.Millisecond), 900*time.Millisecond, stale)
	if s.bbr.mode != bbrProbeRTT {
		t.Fatal("stale sample exited PROBE_RTT")
	}
	if s.minRTT != 100*time.Millisecond {
		t.Fatalf("stale sample re-baselined minRTT to %v", s.minRTT)
	}
	// A fresh sample after the probe duration re-baselines,
	// even upward, and exits to PROBE_BW.
	fresh := &udpPkt{bbrFirstSent: now.Add(10 * time.Millisecond)}
	s.bbrOnRTTSample(now.Add(250*time.Millisecond), 300*time.Millisecond, fresh)
	if s.bbr.mode != bbrProbeBW {
		t.Fatalf("mode = %v, want PROBE_BW after probe", s.bbr.mode)
	}
	if s.minRTT != 300*time.Millisecond {
		t.Fatalf("minRTT = %v, want probe measurement 300ms", s.minRTT)
	}
}

// After a long idle gap the bandwidth estimate is retained
// for pacing but inflight is probe-capped until the first
// fresh sample re-baselines the path.
func TestBBRIdleProbe(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	bbrAckChunk(s, 4800, 100<<10)
	bw := s.bbr.bw
	s.lastRTTAt = time.Now().Add(-time.Minute)
	s.ageCCOnIdle(time.Now())
	if s.bbr.bw != bw || s.estRate != bw {
		t.Fatalf("idle aging dropped retained bw: %v -> %v", bw, s.bbr.bw)
	}
	if s.bbr.mode != bbrProbeRTT || !s.bbr.idleProbe {
		t.Fatalf("mode = %v idleProbe=%v, want idle PROBE_RTT",
			s.bbr.mode, s.bbr.idleProbe)
	}
	if cap := s.bbrInflightCap(); cap != ccMinInflight {
		t.Fatalf("idle cap = %d, want probe cap %d", cap, ccMinInflight)
	}
	if rate := s.pacerRate(); rate <= udpMaxDatagram {
		t.Fatalf("pacing collapsed after idle: %v", rate)
	}
	// First fresh sample exits the idle probe immediately and
	// becomes the new baseline.
	now := time.Now()
	fresh := &udpPkt{bbrFirstSent: now}
	s.bbrOnRTTSample(now, 250*time.Millisecond, fresh)
	if s.bbr.mode == bbrProbeRTT {
		t.Fatal("fresh sample did not exit idle probe")
	}
	if s.minRTT != 250*time.Millisecond {
		t.Fatalf("minRTT = %v, want fresh 250ms", s.minRTT)
	}
}

// ACK aggregation surplus raises the inflight target through
// the bounded extraAcked allowance instead of oscillating
// delivery below the estimate.
func TestBBRExtraAcked(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	bbrAckChunk(s, 48000, 100<<10) // bw ~512k, BDP ~51200
	bdp := s.bbrBDP()
	base := s.bbrCwndTargetWire()
	// A bunched ACK: a full window acked almost immediately
	// after the previous ACK is aggregation surplus.
	s.bbr.lastAckAt = time.Now().Add(-time.Millisecond)
	bbrAckChunk(s, 48000, 100<<10)
	if s.bbr.extraAcked <= 0 {
		t.Fatal("aggregation surplus did not raise extraAcked")
	}
	if s.bbr.extraAcked > math.Max(bdp, 4*bbrMSS) {
		t.Fatalf("extraAcked %v above bound", s.bbr.extraAcked)
	}
	if got := s.bbrCwndTargetWire(); got <= base {
		t.Fatalf("cwnd target %v did not include extraAcked (base %v)",
			got, base)
	}
}

// The exempt refill is floored by the ACK need of the receive
// rate, so an upload-only flow's ACK stream clocks even with
// no download estimate, and the floor decays with silence.
func TestBBRAckRefillFloor(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	s.estRate = 0
	// Small implied rate, so the receive floor is what binds.
	s.cwnd = ccMinInflight
	s.srtt = time.Second
	// Receive 1280 wire bytes every 1.28ms: ~1MB/s upload.
	now := time.Now()
	for i := 0; i < 1000; i++ {
		s.noteRecvWire(1280, now.Add(time.Duration(i)*1280*time.Microsecond))
	}
	s.recvLast = time.Now()
	need := s.recvRate / (2 * udpDataMax) * 192 * 1.5
	if need < 50_000 {
		t.Fatalf("receive rate estimate too low: recvRate %v need %v",
			s.recvRate, need)
	}
	if rate := s.urgentRefillRate(); rate < need*0.99 {
		t.Fatalf("refill %v below ACK need %v", rate, need)
	}
	// Silence decays the floor back toward the share floor.
	s.recvLast = time.Now().Add(-10 * time.Second)
	if rate := s.urgentRefillRate(); rate > 20_000 {
		t.Fatalf("refill %v still held open after silence", rate)
	}
}

// A delivery sample spanning an idle gap before its packet
// was sent is diluted by the wait and must not seed or drag
// the estimate; the next clean batch samples normally.
func TestBBRIdleGapSampleExcluded(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	bbrAckChunk(s, 1200, 0) // app-limited, no seed
	bbrShift(s, 26*time.Second)
	// Full window after the gap, nothing behind it: the
	// interval spans the wait, not delivery spacing.
	bbrAckChunk(s, 4800, 0)
	if s.bbr.bw != 0 {
		t.Fatalf("idle-spanning batch seeded bw %v", s.bbr.bw)
	}
	if rate := s.pacerRate(); rate <= udpMaxDatagram {
		t.Fatalf("pacing collapsed to floor %v", rate)
	}
	// Next window samples at its own spacing.
	bbrAckChunk(s, 4800, 100<<10)
	if s.bbr.bw < 48_000 || s.bbr.bw > 54_000 {
		t.Fatalf("bw after clean batch = %v, want ~51.2k", s.bbr.bw)
	}
}
