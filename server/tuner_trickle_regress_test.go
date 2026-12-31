package main

import (
	"testing"
	"time"
)

// Shaped 185ms bulk repro: the floor socket buffer caps
// the stream near 110KB/s (0.88Mbit/s), the autotuned
// window reads as oversized against that rate, and decay
// assesses. Credit must keep flowing on every grant
// while the reservation shrinks, and the tuner must ramp
// without shrinking, so the rate can prove its way out
// of the floor instead of settling into grow/shrink and
// decay oscillation.
func TestShaped185BulkDecayCreditFlows(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.udpOut = nil
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	tok := newAdmissionReservation(trunk)
	if !tok.add(512<<10, minOutReserve) {
		t.Fatal("setup reservation refused")
	}
	defer tok.release()
	s := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(512 << 10),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 512 << 10, outReserved: minOutReserve,
		reservation: tok, winCounted: true,
		decayTarget:  256 << 10,
		recvRate:     110_000,
		lastAutotune: time.Now(),
	}
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()

	prev := s.targetWin
	for i := 0; i < 8; i++ {
		s.mu.Lock()
		s.grantPending += 64 << 10
		s.mu.Unlock()
		s.maybeGrant(true)
		w.mu.Lock()
		pending := w.winPending[1]
		w.mu.Unlock()
		if pending == 0 {
			t.Fatalf("grant %d withheld every earned byte", i)
		}
		if s.targetWin > prev {
			t.Fatalf("window grew during decay: %d -> %d",
				prev, s.targetWin)
		}
		prev = s.targetWin
	}
	if s.targetWin >= 512<<10 {
		t.Fatalf("bulk decay never shrank reservation: %d",
			s.targetWin)
	}

	// The tuner ramp at the same shaping, wire counters
	// advancing at the shaped rate: growth only.
	var tuner trunkBufTuner
	now := time.Now()
	var acked uint64
	levels := []int{}
	for window := 0; window < 5; window++ {
		level := tuner.write.level
		if level == 0 {
			level = trunkBufMin
		}
		rate := float64(level) * 5 / 4 / 0.185
		if rate > 2_500_000 {
			rate = 2_500_000
		}
		now = now.Add(250 * time.Millisecond)
		acked += uint64(rate * 0.25)
		tuner.observeAtSample(nil, int(rate*0.25), true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 185 * time.Millisecond,
				acked:     acked, ackedOK: true})
		levels = append(levels, tuner.write.level)
	}
	for i := 1; i < len(levels); i++ {
		if levels[i] < levels[i-1] {
			t.Fatalf("tuner shrank during ramp: %v", levels)
		}
	}
	if tuner.write.level < 256<<10 {
		t.Fatalf("tuner level %d after ramp %v",
			tuner.write.level, levels)
	}
}

// A true trickle still withholds every earned byte:
// partial withholding is for bulk rates only.
func TestTrickleDecayWithholdsAll(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.udpOut = nil
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	tok := newAdmissionReservation(trunk)
	if !tok.add(4<<20, minOutReserve) {
		t.Fatal("setup reservation refused")
	}
	defer tok.release()
	s := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(4 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 4 << 20, outReserved: minOutReserve,
		reservation: tok, winCounted: true,
		decayTarget:  1 << 20,
		recvRate:     1024,
		lastAutotune: time.Now(),
	}
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()
	s.mu.Lock()
	s.grantPending = 64 << 10
	s.mu.Unlock()
	s.maybeGrant(true)
	w.mu.Lock()
	pending := w.winPending[1]
	w.mu.Unlock()
	if pending != 0 {
		t.Fatalf("trickle re-granted credit: %d", pending)
	}
	if s.targetWin != (4<<20)-(64<<10) {
		t.Fatalf("trickle decay targetWin=%d", s.targetWin)
	}
}

// Shrink moves one level per four low windows.
func TestTunerShrinkOneLevel(t *testing.T) {
	var tuner trunkBufTuner
	tuner.write.level = trunkBufMax
	tuner.write.warmup = false
	now := time.Now()
	for i := 0; i < 4; i++ {
		now = now.Add(250 * time.Millisecond)
		tuner.write.start = now.Add(-250 * time.Millisecond)
		tuner.write.bytes = 0
		tuner.write.last = now
		tuner.observeAt(nil, 100, true, now,
			185*time.Millisecond)
	}
	if tuner.write.level != trunkBufMax/2 {
		t.Fatalf("level=%d, want one level down",
			tuner.write.level)
	}
}

// The acknowledged-byte delta bounds write rate, and
// the received-byte delta bounds read rate, so kernel
// queue movement never proves capacity.
func TestTunerWireBounds(t *testing.T) {
	for _, write := range []bool{true, false} {
		var tuner trunkBufTuner
		now := time.Now()
		var counter uint64
		for i := 0; i < 4; i++ {
			now = now.Add(250 * time.Millisecond)
			counter += 12_500 // 50KB/s on the wire
			sample := trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 185 * time.Millisecond}
			if write {
				sample.acked, sample.ackedOK = counter, true
			} else {
				sample.received, sample.receivedOK = counter, true
			}
			// 500KB/s of kernel-buffer movement.
			tuner.observeAtSample(nil, 125_000, write,
				now, sample)
		}
		dir := &tuner.read
		if write {
			dir = &tuner.write
		}
		if dir.level != trunkBufMin {
			t.Fatalf("write=%v level=%d, want floor",
				write, dir.level)
		}
	}
}

// A lifetime-minimum baseline expires against recent
// samples when the route lengthens.
func TestTunerMinRTTExpiryRecentSample(t *testing.T) {
	var tuner trunkBufTuner
	now := time.Now()
	window := func(recent time.Duration) {
		now = now.Add(250 * time.Millisecond)
		tuner.observeAtSample(nil, 12_500, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: recent,
				acked:     uint64(now.UnixNano() / 1e6),
				ackedOK:   true})
	}
	window(185 * time.Millisecond)
	window(700 * time.Millisecond)
	if tuner.write.minRTT != 185*time.Millisecond {
		t.Fatalf("fresh baseline moved to %v",
			tuner.write.minRTT)
	}
	now = now.Add(31 * time.Second)
	tuner.write.last = now
	tuner.write.start = now
	tuner.write.warmup = false
	window(700 * time.Millisecond)
	if tuner.write.minRTT != 700*time.Millisecond {
		t.Fatalf("stale baseline %v, want 700ms",
			tuner.write.minRTT)
	}
}

// UDP batch sizing peak-holds the rate hint against
// estimate dips between ACK bursts.
func TestBatchCapUDPVarianceHold(t *testing.T) {
	trunk, w := regateWriter(t, 1_000_000)
	if got := w.batchCap(); got != 50_000 {
		t.Fatalf("batch=%d, want 50000", got)
	}
	trunk.rateHint.Store(10_000)
	if got := w.batchCap(); got < 40_000 {
		t.Fatalf("batch collapsed on dip: %d", got)
	}
	w.batchRateAt.Store(time.Now().Add(-5 * time.Second).UnixNano())
	if got := w.batchCap(); got != 2<<10 {
		t.Fatalf("batch after sustained drop=%d, want floor", got)
	}
}
