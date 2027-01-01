package main

import (
	"bytes"
	"testing"
	"time"
)

func TestMuxFrameFramingRoundTrip(t *testing.T) {
	var buf []byte
	f1 := muxFrame(7, muxDATA, 1, []byte("hello"))
	f2 := muxFrame(0, muxPING, 0, make([]byte, 8))
	f3 := muxFrame(9, muxDATA, 0, make([]byte, muxMaxFrame-muxFrameHdr))
	for _, f := range [][]byte{f1, f2, f3} {
		buf = appendMuxFrame(buf, f)
	}
	r := bytes.NewReader(buf)
	for i, want := range [][]byte{f1, f2, f3} {
		got, err := readMuxFrame(r)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("frame %d mismatch", i)
		}
	}
	// Oversized and undersized lengths are fatal to the carrier.
	for _, ln := range []int{0, muxFrameHdr - 1, muxMaxFrame + 1, 0xffff} {
		bad := []byte{byte(ln >> 8), byte(ln)}
		bad = append(bad, make([]byte, 64)...)
		if _, err := readMuxFrame(bytes.NewReader(bad)); err == nil {
			t.Fatalf("length %d accepted", ln)
		}
	}
	// Truncated frame errors instead of returning partial data.
	trunc := appendMuxFrame(nil, f1)[:5]
	if _, err := readMuxFrame(bytes.NewReader(trunc)); err == nil {
		t.Fatal("truncated frame accepted")
	}
}

func TestCCInflightCapAndPaceRate(t *testing.T) {
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8}
	now := time.Now()
	// 400 kb/s line, 300ms propagation RTT.
	u.minRTT = 300 * time.Millisecond
	u.minRTTAt = now
	u.srtt = 300 * time.Millisecond
	// Feed delivery-rate samples: 50KB/s acked over 100ms intervals.
	for i := 0; i < 5; i++ {
		now = now.Add(100 * time.Millisecond)
		u.ccSampleLocked(300*time.Millisecond, 5000, now)
	}
	if u.bwEst < 45000 || u.bwEst > 55000 {
		t.Fatalf("bwEst = %v, want ~50000", u.bwEst)
	}
	cap := u.ccInflightCapLocked()
	want := int(50000*0.3*ccInflightGain) + ccFloorBytes
	if cap < want*9/10 || cap > want*11/10 {
		t.Fatalf("inflight cap = %d, want ~%d", cap, want)
	}
	rate := u.paceRateLocked()
	// Probe gain scales with the baseline delay so
	// the queue built per round trip stays near the
	// target, floored above wire overhead plus
	// ACK-window dilution: at 300ms the scaled
	// 1+25/300 sits under the floor, so pacing is
	// the estimate times the floor gain.
	if rate < 56000 || rate > 59000 {
		t.Fatalf("pace rate = %v, want ~57.5k (estimate*probe gain floor)", rate)
	}
	if b := paceBurst(rate); b != 2*(udpMaxChunk+udpDataPrefix) {
		t.Fatalf("slow-link burst = %v, want 2-packet floor", b)
	}
	if b := paceBurst(400e6 / 8); b != 256<<10 {
		t.Fatalf("fast-link burst = %v, want 256KiB cap", b)
	}
	// Queueing: cap drops to BDP + target queue and pacing drains
	// below the estimate, bounding queueing delay near the target.
	// The trough sample carries the queue: srtt alone is jitter
	// shape until a sample stands in the trough.
	u.srtt = 1300 * time.Millisecond
	for i := 0; i < 8; i++ {
		u.ccSampleLocked(1300*time.Millisecond, 0,
			now.Add(600*time.Millisecond+
				time.Duration(i)*10*time.Millisecond))
	}
	qcap := u.ccInflightCapLocked()
	qwant := int(50000*(0.3+ccQueueTarget.Seconds())) + 2*(udpMaxChunk+udpDataPrefix)
	if qcap < qwant*9/10 || qcap > qwant*11/10 {
		t.Fatalf("queueing cap = %d, want ~%d", qcap, qwant)
	}
	if queueMs := float64(qcap)/50000*1000 - 300; queueMs > 100 {
		t.Fatalf("queueing cap allows %.0fms queue, want <=100ms", queueMs)
	}
	if r := u.paceRateLocked(); r >= 50000 {
		t.Fatalf("queueing pace rate = %v, want below estimate (drain)", r)
	}
	// Ceiling still caps pacing (estimate clamped to ceiling,
	// drain gain applies below it).
	u.bwEst = 1e12
	if r := u.paceRateLocked(); r > u.ceiling {
		t.Fatalf("pace rate %v exceeds ceiling %v", r, u.ceiling)
	}
}

func TestCCDelayBackoffAndSlowStartExit(t *testing.T) {
	now := time.Now()
	u := &udpSession{
		cwnd: 256 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 300 * time.Millisecond, minRTTAt: now,
		srtt: 900 * time.Millisecond, bwEst: 50000,
	}
	u.ccSampleLocked(900*time.Millisecond, 0, now)
	if u.ssthresh != u.cwnd && u.ssthresh > 256<<10 {
		t.Fatalf("slow start did not exit on delay: ssthresh=%v", u.ssthresh)
	}
	if u.cwnd >= 256<<10 {
		t.Fatalf("cwnd not cut on RTT inflation: %v", u.cwnd)
	}
	if u.cwnd < ccFloorBytes {
		t.Fatalf("cwnd cut below floor: %v", u.cwnd)
	}
	// A second sample inside one minRTT must not cut again.
	cut := u.cwnd
	u.ccSampleLocked(900*time.Millisecond, 0, now.Add(10*time.Millisecond))
	if u.cwnd != cut {
		t.Fatalf("delay cut repeated within one minRTT: %v -> %v", cut, u.cwnd)
	}
	// A delay cut must not compound a loss cut from the same srtt.
	u3 := &udpSession{
		cwnd: 256 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 300 * time.Millisecond, minRTTAt: now,
		srtt: 900 * time.Millisecond, bwEst: 50000, lastLossAt: now,
	}
	u3.ccSampleLocked(900*time.Millisecond, 0, now.Add(100*time.Millisecond))
	if u3.cwnd != 256<<10 {
		t.Fatalf("delay cut compounded loss cut: %v", u3.cwnd)
	}
	// No inflation, no cut.
	u2 := &udpSession{
		cwnd: 64 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 300 * time.Millisecond, minRTTAt: now,
		srtt: 310 * time.Millisecond, bwEst: 50000,
	}
	u2.ccSampleLocked(310*time.Millisecond, 0, now)
	if u2.cwnd != 64<<10 {
		t.Fatalf("cwnd cut without inflation: %v", u2.cwnd)
	}
}

func TestCCMinRTTWindow(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 16 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8}
	u.ccSampleLocked(300*time.Millisecond, 0, now)
	u.ccSampleLocked(500*time.Millisecond, 0, now.Add(time.Second))
	if u.minRTT != 300*time.Millisecond {
		t.Fatalf("minRTT = %v, want 300ms", u.minRTT)
	}
	// After the window rotates, the previous minimum stays in
	// effect so one queue-inflated sample cannot poison the
	// baseline; it expires after the next window.
	u.ccSampleLocked(1300*time.Millisecond, 0, now.Add(ccMinRTTWindow+time.Second))
	if got := u.ccMinRTTLocked(); got != 300*time.Millisecond {
		t.Fatalf("minRTT after rotation = %v, want 300ms (previous window)", got)
	}
	u.ccSampleLocked(500*time.Millisecond, 0, now.Add(2*ccMinRTTWindow+2*time.Second))
	if got := u.ccMinRTTLocked(); got != 500*time.Millisecond {
		t.Fatalf("minRTT after two windows = %v, want 500ms", got)
	}
}

// On a fast link srtt is host delay (sender tick, delayed ACK), far
// above minRTT. The cap must still allow delivery above the current
// estimate, or bwEst freezes at the capped rate.
func TestCCFastLinkCapDoesNotBind(t *testing.T) {
	now := time.Now()
	u := &udpSession{
		cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: time.Millisecond, minRTTAt: now,
		srtt: 6 * time.Millisecond, bwEst: 5e6, // 40 Mbit/s estimate
	}
	cap := u.ccInflightCapLocked()
	// Window-limited throughput cap/srtt must exceed the estimate
	// by the probing gain, not sit below it.
	if got := float64(cap) / u.srtt.Seconds(); got < u.bwEst*1.2 {
		t.Fatalf("cap/srtt = %v, want > estimate*1.2 (%v)", got, u.bwEst*1.2)
	}
	if r := u.paceRateLocked(); r < u.bwEst*1.2 {
		t.Fatalf("pace rate = %v, want probing above estimate", r)
	}
}

// A delivery-rate sample spanning a stall (loss recovery) must not
// collapse bwEst, and decay toward a lower sample is time-based,
// not per-sample.
func TestCCBwEstStallAndDecay(t *testing.T) {
	now := time.Now()
	u := &udpSession{
		cwnd: 256 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		srtt: 50 * time.Millisecond, bwEst: 10e6,
	}
	u.ccSampleLocked(50*time.Millisecond, 1200, now) // seed interval
	// 2s stall, then a small ack: sample discarded.
	u.ccSampleLocked(0, 2400, now.Add(2*time.Second))
	if u.bwEst != 10e6 {
		t.Fatalf("bwEst collapsed by stall sample: %v", u.bwEst)
	}
	// Sustained lower delivery decays gradually: one 5ms sample at
	// half rate must not halve the estimate.
	u.ccSampleLocked(0, 25000, now.Add(2*time.Second+5*time.Millisecond))
	if u.bwEst < 9e6 {
		t.Fatalf("bwEst decayed too fast per sample: %v", u.bwEst)
	}
	// Upward tracking is bounded: an ACK compression
	// burst over a short interval measures the burst,
	// not capacity, and does not raise the estimate;
	// delivery sustained over a meaningful fraction of
	// srtt raises it at most a probe gain per srtt.
	u.ccSampleLocked(0, 200000, now.Add(2*time.Second+10*time.Millisecond))
	if u.bwEst > 10e6 {
		t.Fatalf("bwEst rose on a compression burst: %v", u.bwEst)
	}
	u.ccSampleLocked(0, 400000, now.Add(2*time.Second+35*time.Millisecond))
	if u.bwEst < 11e6 || u.bwEst > 13e6 {
		t.Fatalf("bwEst upward tracking out of bounds: %v", u.bwEst)
	}
}

func TestUDPPoolCreatingReservesSlots(t *testing.T) {
	udpPoolMu.Lock()
	oldPool, oldCreating, oldCap := udpPool, udpPoolCreating, cfg.MuxTrunks
	udpPool, udpPoolCreating, cfg.MuxTrunks = nil, 4, 4
	udpPoolMu.Unlock()
	defer func() {
		udpPoolMu.Lock()
		udpPool, udpPoolCreating, cfg.MuxTrunks = oldPool, oldCreating, oldCap
		udpPoolMu.Unlock()
	}()
	if _, _, wait := udpTrunkPool.getOnce(nil, false); !wait {
		t.Fatal("expected wait when UDP creation slots exhausted")
	}
}
