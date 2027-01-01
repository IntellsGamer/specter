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
	udpCCDelayCached.Store(true)
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		backlogByt: 1 << 20}
	now := time.Now()
	// 400 kb/s line, 300ms propagation RTT.
	u.minRTT = 300 * time.Millisecond
	u.minRTTAt = now
	u.srtt = 300 * time.Millisecond
	u.lastRTTAt = now
	// Feed delivery-rate samples: 50KB/s acked over 100ms intervals.
	for i := 0; i < 5; i++ {
		now = now.Add(100 * time.Millisecond)
		u.ccSampleLocked(300*time.Millisecond, 5000, now)
	}
	if u.bwEst < 45000 || u.bwEst > 55000 {
		t.Fatalf("bwEst = %v, want ~50000", u.bwEst)
	}
	// BBR cap is cwnd gain (2) times BDP plus the
	// aggregation allowance.
	cap := u.ccInflightCapLocked()
	bdp := 50000 * 0.3
	if float64(cap) < 2*bdp*0.9 || float64(cap) > 3*bdp {
		t.Fatalf("inflight cap = %d, want near 2*BDP %v", cap,
			2*bdp)
	}
	// Constant-rate rounds exit STARTUP through DRAIN to
	// PROBE_BW; entry phase is randomized for fairness,
	// pin the up phase, which paces at 1.25x.
	u.bbr.cycleIdx = 0
	rate := u.paceRateLocked()
	if rate < 60000 || rate > 65000 {
		t.Fatalf("pace rate = %v, want ~62.5k (estimate*1.25)", rate)
	}
	if b := paceBurst(rate); b != 2*(udpMaxChunk+udpDataPrefix) {
		t.Fatalf("slow-link burst = %v, want 2-packet floor", b)
	}
	if b := paceBurst(400e6 / 8); b != 256<<10 {
		t.Fatalf("fast-link burst = %v, want 256KiB cap", b)
	}
	// Queue-inflated srtt does not move the BBR cap or
	// pacing gain: both follow the bandwidth and minRTT
	// estimates, and the PROBE_BW drain phase empties the
	// queue the probe phase builds.
	u.srtt = 1300 * time.Millisecond
	if qcap := u.ccInflightCapLocked(); qcap != cap {
		t.Fatalf("queueing cap = %d, want unchanged %d", qcap, cap)
	}
	if r := u.paceRateLocked(); r != rate {
		t.Fatalf("queueing pace rate = %v, want unchanged %v",
			r, rate)
	}
	// Ceiling still caps pacing.
	u.bwEst = 1e12
	if r := u.paceRateLocked(); r > u.ceiling {
		t.Fatalf("pace rate %v exceeds ceiling %v", r, u.ceiling)
	}
}

// BBR does not cut cwnd on RTT inflation or loss: cwnd
// follows the bandwidth/minRTT target once the estimate
// seeds, and queueing is bounded by the cap and the
// PROBE_BW drain phase instead.
func TestCCDelayBackoffAndSlowStartExit(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{
		cwnd: 256 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 300 * time.Millisecond, minRTTAt: now,
		srtt: 900 * time.Millisecond, bwEst: 50000,
		backlogByt: 1 << 20, lastRTTAt: now,
	}
	// RTT-only samples with no delivery do not move cwnd
	// before the estimate seeds.
	u.ccSampleLocked(900*time.Millisecond, 0, now)
	u.ccSampleLocked(900*time.Millisecond, 0,
		now.Add(10*time.Millisecond))
	if u.cwnd != 256<<10 {
		t.Fatalf("cwnd moved without delivery: %v", u.cwnd)
	}
	// Delivery seeds the estimate and cwnd takes the BBR
	// target: STARTUP gain 1.5*BDP at 50000 B/s and
	// 300ms is 22500, far below the inflated window,
	// without any delay-cut step limit.
	u.ccSampleLocked(900*time.Millisecond, 5000,
		now.Add(100*time.Millisecond))
	u.ccSampleLocked(900*time.Millisecond, 5000,
		now.Add(200*time.Millisecond))
	if u.bwEst < 45000 || u.bwEst > 55000 {
		t.Fatalf("bwEst = %v, want near 50000", u.bwEst)
	}
	if u.cwnd < 20000 || u.cwnd > 34000 {
		t.Fatalf("cwnd = %v, want near 1.5*BDP 22500", u.cwnd)
	}
	// Loss does not cut the BBR window.
	cwnd := u.cwnd
	u.ackNextRemote, u.recoverySeq, u.nextSeq = 10, 0, 11
	u.lossEventLocked()
	if u.cwnd != cwnd {
		t.Fatalf("loss cut BBR cwnd: %v -> %v", cwnd, u.cwnd)
	}
}

func TestCCMinRTTWindow(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 16 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		lastRTTAt: now}
	u.ccSampleLocked(300*time.Millisecond, 0, now)
	u.ccSampleLocked(500*time.Millisecond, 0, now.Add(time.Second))
	if u.minRTT != 300*time.Millisecond {
		t.Fatalf("minRTT = %v, want 300ms", u.minRTT)
	}
	// The filter holds for ten seconds from measurement,
	// then expires: a queue-inflated sample after expiry
	// becomes the new baseline instead of the stale
	// minimum pinning caps to a changed path.
	if got := u.ccMinRTTAtLocked(now.Add(9 * time.Second)); got !=
		300*time.Millisecond {
		t.Fatalf("minRTT inside window = %v, want 300ms", got)
	}
	if got := u.ccMinRTTAtLocked(now.Add(11 * time.Second)); got != 0 {
		t.Fatalf("minRTT after expiry = %v, want 0", got)
	}
	u.ccSampleLocked(1300*time.Millisecond, 0,
		now.Add(ccMinRTTWindow+time.Second))
	if u.minRTT != 1300*time.Millisecond {
		t.Fatalf("minRTT after expiry sample = %v, want 1300ms",
			u.minRTT)
	}
	// A lower sample inside the window replaces it at once.
	u.ccSampleLocked(500*time.Millisecond, 0,
		now.Add(ccMinRTTWindow+2*time.Second))
	if u.minRTT != 500*time.Millisecond {
		t.Fatalf("minRTT = %v, want 500ms", u.minRTT)
	}
}

// On a fast link the BBR cap is twice the BDP at the
// minRTT baseline and pacing probes above the estimate, so
// delivery can keep growing the estimate instead of
// freezing at a capped rate.
func TestCCFastLinkCapDoesNotBind(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{
		cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: time.Millisecond, minRTTAt: now,
		srtt: 6 * time.Millisecond, bwEst: 5e6, // 40 Mbit/s estimate
	}
	cap := u.ccInflightCapLocked()
	if want := int(2 * 5e6 * 0.001); cap != want {
		t.Fatalf("cap = %d, want 2*BDP %d", cap, want)
	}
	if r := u.paceRateLocked(); r < u.bwEst*1.2 {
		t.Fatalf("pace rate = %v, want probing above estimate", r)
	}
}

// A delivery-rate sample spanning a stall (loss recovery)
// must not collapse bwEst: the ten-round max filter holds
// the peak, and only sustained lower delivery across the
// whole window lowers the estimate. Upward samples are
// clamped to the configured ceiling.
func TestCCBwEstStallAndDecay(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{
		cwnd: 256 << 10, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		srtt: 50 * time.Millisecond, backlogByt: 1 << 20,
		lastRTTAt: now,
	}
	// Seed at 10MB/s: 500000 bytes acked over 50ms.
	u.ccSampleLocked(50*time.Millisecond, 500000, now)
	u.ccSampleLocked(50*time.Millisecond, 500000,
		now.Add(50*time.Millisecond))
	if u.bwEst < 9.9e6 || u.bwEst > 10.1e6 {
		t.Fatalf("seed bwEst = %v, want near 10e6", u.bwEst)
	}
	// A stall-spanning small ack samples far below the
	// estimate; the max filter holds.
	u.ccSampleLocked(0, 2400, now.Add(2*time.Second))
	if u.bwEst < 9.9e6 {
		t.Fatalf("bwEst collapsed by stall sample: %v", u.bwEst)
	}
	// Sustained delivery at half rate for a few rounds
	// still holds the peak inside the window.
	for i := 1; i <= 5; i++ {
		u.ccSampleLocked(50*time.Millisecond, 250000,
			now.Add(2*time.Second+time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst < 9.9e6 {
		t.Fatalf("bwEst decayed inside max-filter window: %v",
			u.bwEst)
	}
	// Past ten rounds of half-rate delivery the estimate
	// follows the path down.
	for i := 6; i <= 14; i++ {
		u.ccSampleLocked(50*time.Millisecond, 250000,
			now.Add(2*time.Second+time.Duration(i)*50*time.Millisecond))
	}
	if u.bwEst > 5.5e6 {
		t.Fatalf("bwEst did not follow sustained drop: %v",
			u.bwEst)
	}
	// A compression burst samples above the ceiling and
	// clamps to it, never beyond.
	u.ccSampleLocked(50*time.Millisecond, 10<<20,
		now.Add(3*time.Second))
	if u.bwEst > u.ceiling {
		t.Fatalf("bwEst %v above ceiling %v", u.bwEst, u.ceiling)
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
