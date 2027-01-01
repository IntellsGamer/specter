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
	if s.targetWin != 1<<20 {
		t.Fatalf("trickle decay targetWin=%d, want decay target %d",
			s.targetWin, 1<<20)
	}
	if s.ceilLocked() != (4<<20)-(64<<10) {
		t.Fatalf("trickle decay ceiling=%d, want %d",
			s.ceilLocked(), (4<<20)-(64<<10))
	}
}

// A trickle sender holding a window far above its
// fair share shrinks to that share within a minute:
// the charged window moves immediately by its unused
// part instead of at the consumption rate, while
// credit already granted stays usable through the
// ceiling.
func TestTrickleWindowShrinksToFairWithinMinute(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.udpOut = nil
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	tok := newAdmissionReservation(trunk)
	if !tok.add(15<<20, minOutReserve) {
		t.Fatal("setup reservation refused")
	}
	defer tok.release()
	s := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(15 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 15 << 20, winCeil: 15 << 20,
		outReserved: minOutReserve,
		reservation: tok, winCounted: true,
		lastAutotune: time.Now(),
	}
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()
	fair := trunk.fairWindowCap(0)
	seconds := 0
	for seconds = 1; seconds <= 60; seconds++ {
		s.mu.Lock()
		s.receivedSince = 5 << 10
		s.grantPending = 5 << 10
		s.lastAutotune = time.Now().Add(-time.Second)
		s.mu.Unlock()
		s.maybeGrant(true)
		if s.targetWin <= fair {
			break
		}
	}
	if seconds > 60 {
		t.Fatalf("window %d still above fair %d after 60s",
			s.targetWin, fair)
	}
	if s.ceilLocked() <= fair {
		t.Fatalf("ceiling %d dropped to fair %d with the "+
			"charged window; granted credit must stay usable",
			s.ceilLocked(), fair)
	}
	w.mu.Lock()
	pending := w.winPending[1]
	w.mu.Unlock()
	if pending != 0 {
		t.Fatalf("trickle re-granted credit: %d", pending)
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
	var acked uint64
	window := func(recent time.Duration) {
		now = now.Add(250 * time.Millisecond)
		acked += 12_500
		tuner.observeAtSample(nil, 12_500, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: recent,
				acked:     acked,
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
	for i := 0; i < 4 &&
		tuner.write.minRTT != 700*time.Millisecond; i++ {
		window(700 * time.Millisecond)
	}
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

// A sender that bulked to the fair cap and then
// trickles decays on the next assessment: the bulk
// assessment resets its byte count even though growth
// was blocked at the cap, so the trickle assessment
// measures the trickle rate, not the stale bulk bytes
// re-read over a shortened interval.
func TestBulkThenTrickleDecayAssesses(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.udpOut = nil
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	tok := newAdmissionReservation(trunk)
	if !tok.add(14<<20, minOutReserve) {
		t.Fatal("setup reservation refused")
	}
	defer tok.release()
	s := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(14 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 14 << 20, outReserved: minOutReserve,
		reservation: tok, winCounted: true,
		receivedSince: 8 << 20,
		lastAutotune:  time.Now().Add(-time.Second),
	}
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()
	s.mu.Lock()
	s.grantPending = 64 << 10
	s.mu.Unlock()
	s.maybeGrant(true)
	if s.decayTarget != 0 {
		t.Fatalf("bulk assessment started decay: %d",
			s.decayTarget)
	}
	if s.receivedSince != 0 {
		t.Fatalf("bulk assessment left %d stale bytes",
			s.receivedSince)
	}
	if s.targetWin != 14<<20 {
		t.Fatalf("window moved at fair cap: %d", s.targetWin)
	}
	// One trickle second: 1KiB received, 1KiB earned.
	s.mu.Lock()
	s.receivedSince = 1 << 10
	s.grantPending = 1 << 10
	s.lastAutotune = time.Now().Add(-time.Second)
	s.mu.Unlock()
	s.maybeGrant(true)
	if s.decayTarget == 0 {
		t.Fatal("trickle after bulk started no decay")
	}
	if s.recvRate > 2048 {
		t.Fatalf("trickle recvRate=%.0f, want about 1KiB/s",
			s.recvRate)
	}
	if s.targetWin >= 14<<20 {
		t.Fatalf("trickle grant withheld nothing: %d",
			s.targetWin)
	}
}

// Bulk decay withholding carries the fractional half
// across grants: a thousand one-byte grants shrink
// the ceiling by about half the earned bytes instead
// of re-granting every byte, while the charged
// window sits at the decay target.
func TestBulkDecaySmallFrameWithholdCarry(t *testing.T) {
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
		recvRate:     110_000,
		lastAutotune: time.Now(),
	}
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()
	for i := 0; i < 1000; i++ {
		s.mu.Lock()
		s.grantPending = 1
		// Keep the assessment from re-measuring the
		// synthetic grant stream; the rate under test
		// is the standing bulk rate. The ceiling
		// clock is parked ahead of now so this
		// measures withholding carry alone.
		s.lastAutotune = time.Now()
		s.decayCeilAt = time.Now().Add(time.Hour)
		s.mu.Unlock()
		s.maybeGrant(true)
	}
	if got := (4 << 20) - s.ceilLocked(); got != 500 {
		t.Fatalf("1000 one-byte bulk grants shrank ceiling %d, want 500",
			got)
	}
	if s.targetWin != 1<<20 {
		t.Fatalf("charged window %d, want decay target %d",
			s.targetWin, 1<<20)
	}
}

// On a path longer than the measurement window, the
// wire bound applies on windows whose anchor is
// younger than the RTT: kernel fill handed over at
// memory speed after a growth does not grow the
// buffer again while acknowledged bytes advance at
// the shaped wire rate.
func TestTunerWireBoundYoungAnchorLongRTT(t *testing.T) {
	var tuner trunkBufTuner
	now := time.Now()
	dir := &tuner.write
	dir.level = 64 << 10
	dir.warmup = false
	dir.start = now
	dir.last = now
	dir.minRTT = 700 * time.Millisecond
	dir.minRTTAt = now
	dir.wireSeen = true
	dir.wireBase = 0
	dir.wireAt = now
	var acked uint64
	for i := 0; i < 12; i++ {
		now = now.Add(200 * time.Millisecond)
		acked += 22_000 // 110KB/s on the wire
		// 150KB of application bytes per window: the
		// fill a larger kernel queue would accept.
		tuner.observeAtSample(nil, 150_000, true, now,
			trunkInfoSample{
				minRTT:    700 * time.Millisecond,
				recentRTT: 700 * time.Millisecond,
				acked:     acked, ackedOK: true})
		if dir.level > 128<<10 {
			t.Fatalf("window %d level=%d, want at most 128KiB",
				i, dir.level)
		}
	}
	// The wire BDP nears the usable window, so one
	// probe doubling is earned; kernel fill alone
	// never grows it past that.
	if dir.level > 128<<10 {
		t.Fatalf("level=%d, want at most one probe doubling", dir.level)
	}
}

// A constant demand-limited rate on a sufficient
// level does not cycle: jump and probe need
// saturation evidence, and a shrink suppresses an
// immediate re-probe at the same rate.
func TestTunerConstantRateNoCycle(t *testing.T) {
	for _, rate := range []float64{200_000, 250_000, 300_000} {
		var tuner trunkBufTuner
		now := time.Now()
		dir := &tuner.write
		dir.level = 64 << 10
		dir.warmup = false
		dir.start = now
		dir.last = now
		dir.minRTT = 185 * time.Millisecond
		dir.minRTTAt = now
		changes := 0
		prev := dir.level
		for i := 0; i < 30; i++ {
			now = now.Add(250 * time.Millisecond)
			tuner.observeAtSample(nil, int(rate*0.25),
				true, now, trunkInfoSample{
					minRTT:    185 * time.Millisecond,
					recentRTT: 185 * time.Millisecond})
			if dir.level > 128<<10 {
				t.Fatalf("rate %.0f window %d level=%d, "+
					"want at most 128KiB", rate, i, dir.level)
			}
			if dir.level != prev {
				changes++
				prev = dir.level
			}
		}
		if changes > 1 {
			t.Fatalf("rate %.0f level changed %d times in "+
				"30 windows, final %d", rate, changes, dir.level)
		}
	}
}

// A loaded recent sample does not expire the
// baseline: queueing delay the buffer itself holds
// must not ratchet the propagation baseline up. The
// same sample on an unloaded window does expire it,
// so a genuinely longer route is still learned.
func TestTunerMinRTTExpiryLoadedGate(t *testing.T) {
	var tuner trunkBufTuner
	now := time.Now()
	dir := &tuner.write
	dir.level = 128 << 10
	dir.warmup = false
	dir.start = now
	dir.last = now
	dir.minRTT = 185 * time.Millisecond
	dir.minRTTAt = now.Add(-31 * time.Second)
	// Loaded: 1MB/s, BDP past the level, recent RTT
	// carrying about 50ms of queue.
	for i := 0; i < 4; i++ {
		now = now.Add(250 * time.Millisecond)
		dir.start = now.Add(-250 * time.Millisecond)
		dir.bytes = 250_000
		dir.last = now
		tuner.observeAtSample(nil, 0, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 235 * time.Millisecond})
	}
	if dir.minRTT != 185*time.Millisecond {
		t.Fatalf("loaded windows expired baseline to %v",
			dir.minRTT)
	}
	// Unloaded and low-rate: 20KB/s against the same
	// recent sample.
	now = now.Add(250 * time.Millisecond)
	dir.start = now.Add(-250 * time.Millisecond)
	dir.bytes = 5_000
	dir.last = now
	tuner.observeAtSample(nil, 0, true, now,
		trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 235 * time.Millisecond})
	if dir.minRTT != 235*time.Millisecond {
		t.Fatalf("unloaded window baseline %v, want 235ms",
			dir.minRTT)
	}
}

// A readback-proven ceiling caps growth only until
// it expires; then growth re-probes past it.
func TestTunerMaxLevelExpiryReprobe(t *testing.T) {
	for _, age := range []time.Duration{
		0, 61 * time.Second,
	} {
		var tuner trunkBufTuner
		now := time.Now()
		dir := &tuner.write
		dir.level = 64 << 10
		dir.warmup = false
		dir.start = now
		dir.last = now
		dir.minRTT = 185 * time.Millisecond
		dir.minRTTAt = now
		dir.maxLevel = 64 << 10
		dir.maxLevelAt = now.Add(-age)
		now = now.Add(250 * time.Millisecond)
		tuner.observeAtSample(nil, 250_000, true, now,
			trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 185 * time.Millisecond})
		if age == 0 && dir.level != 64<<10 {
			t.Fatalf("fresh ceiling did not cap: level=%d",
				dir.level)
		}
		if age > 0 && dir.level <= 64<<10 {
			t.Fatalf("expired ceiling still caps: level=%d",
				dir.level)
		}
	}
}

// The advertised-window clamp is the usable window of
// the read level, from the floor to the ceiling.
func TestTrunkWindowClampValues(t *testing.T) {
	for level, want := range map[int]int{
		16 << 10: 20_480,
		64 << 10: 80 << 10,
		1 << 20:  1_310_720,
	} {
		if got := trunkWindowClamp(level); got != want {
			t.Fatalf("clamp(%d)=%d, want %d", level, got, want)
		}
	}
}
