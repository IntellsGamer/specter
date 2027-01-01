package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// TCP_INFO_v1 offsets: RttUs 20, MinRttUs 24,
// BytesInFlight 28, BytesOut 48, BytesIn 56,
// BytesRetrans 68.
func TestParseWindowsTCPInfoOffsets(t *testing.T) {
	buf := make([]byte, 128)
	put32 := func(off int, v uint32) {
		binary.LittleEndian.PutUint32(buf[off:off+4], v)
	}
	put64 := func(off int, v uint64) {
		binary.LittleEndian.PutUint64(buf[off:off+8], v)
	}
	put32(20, 200_000) // RttUs
	put32(24, 185_000) // MinRttUs
	put32(28, 30_000)  // BytesInFlight
	put64(48, 1_000_000)
	put64(56, 2_000_000)
	put32(68, 10_000) // BytesRetrans
	s := parseWindowsTCPInfo(buf)
	if s.minRTT != 185*time.Millisecond ||
		s.recentRTT != 200*time.Millisecond {
		t.Fatalf("RTT min=%v recent=%v", s.minRTT, s.recentRTT)
	}
	if !s.ackedOK || s.acked != 960_000 {
		t.Fatalf("acked=%d ok=%v, want 960000", s.acked, s.ackedOK)
	}
	if !s.receivedOK || s.received != 2_000_000 {
		t.Fatalf("received=%d ok=%v", s.received, s.receivedOK)
	}
	if got := parseWindowsTCPInfo(buf[:40]); got.ackedOK {
		t.Fatal("short buffer reported acked")
	}
}

// Shaped 185ms repro with wire counters and resize
// instrumentation: the floor buffer clocks ~110KB/s
// (0.88Mbit/s), acknowledged bytes advance at the same
// rate, and the tuner grows without a single shrink
// until the socket window clocks over 1.7MB/s.
func TestTunerShaped185WireCounters(t *testing.T) {
	const rtt = 185 * time.Millisecond
	tn := trunkBufTuner{write: true, level: trunkBufMin}
	now := time.Now()
	var acked uint64
	rate := 0.0
	for window := 0; window < 6; window++ {
		rate = float64(tn.level) * 5 / 4 / rtt.Seconds()
		if rate > 2_500_000 {
			rate = 2_500_000
		}
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = int64(rate * 0.25)
		tn.last = now
		acked += uint64(rate * 0.25)
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT: rtt, recentRTT: rtt,
			acked: acked, ackedOK: true})
	}
	if tn.level < 256<<10 || rate < 1_700_000 {
		t.Fatalf("level=%d rate=%.0f, want ramp past 256KiB/1.7MB/s",
			tn.level, rate)
	}
	if tn.grows == 0 || tn.shrinks != 0 {
		t.Fatalf("grows=%d shrinks=%d, want growth without oscillation",
			tn.grows, tn.shrinks)
	}
}

// Jump and saturation probe combined grow at most
// fourfold in one window.
func TestTunerGrowthCapFourfold(t *testing.T) {
	tn := trunkBufTuner{write: true, level: trunkBufMin,
		warm: true}
	now := time.Now()
	tunerWindow(&tn, &now, 5_000_000, 185*time.Millisecond)
	if tn.level != 64<<10 {
		t.Fatalf("level=%d, want 64KiB (4x floor)", tn.level)
	}
}

// The BDP sizing caps kernel queue at about 50ms past
// the BDP instead of a second whole BDP.
func TestTrunkBufWantQueueCap(t *testing.T) {
	if got := trunkBufWantRTT(1_000_000,
		185*time.Millisecond); got != 160<<10 {
		t.Fatalf("want=%d, want 160KiB", got)
	}
	if got := trunkBufWantRTT(50_000,
		185*time.Millisecond); got != trunkBufMin {
		t.Fatalf("slow want=%d, want floor", got)
	}
}

// An acknowledged-estimate dip (queued bytes subtracted)
// neither bounds the window nor rebases the anchor, so
// the recovery cannot read as a false rate jump.
func TestTunerAckedDipNoRebase(t *testing.T) {
	const rtt = 185 * time.Millisecond
	tn := trunkBufTuner{write: true, level: trunkBufMin,
		warm: true}
	now := time.Now()
	window := func(byteRate float64, acked uint64) {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = int64(byteRate * 0.25)
		tn.last = now
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT: rtt, recentRTT: rtt,
			acked: acked, ackedOK: true})
	}
	window(50_000, 100_000) // anchors at 100000
	window(50_000, 50_000)  // estimate dip
	if tn.wireBase != 100_000 {
		t.Fatalf("anchor rebased to dip: %d", tn.wireBase)
	}
	// Recovery: 12500 acked over the 500ms anchor span
	// is 25KB/s, however fast bytes were handed over.
	window(500_000, 112_500)
	if tn.level != trunkBufMin {
		t.Fatalf("dip recovery grew tuner to %d", tn.level)
	}
}

// Read measurement is bounded by received wire bytes:
// draining a queued kernel buffer at memory speed does
// not prove path capacity.
func TestTunerReadBoundByWire(t *testing.T) {
	const rtt = 185 * time.Millisecond
	tn := trunkBufTuner{write: false, level: trunkBufMin,
		warm: true}
	now := time.Now()
	var received uint64
	for i := 0; i < 4; i++ {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = 125_000 // 500KB/s app reads
		tn.last = now
		received += 12_500 // 50KB/s on the wire
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT: rtt, recentRTT: rtt,
			received: received, receivedOK: true})
	}
	if tn.level != trunkBufMin {
		t.Fatalf("kernel drain grew read buffer to %d", tn.level)
	}
}

// A lifetime-minimum baseline expires against recent
// samples: the platform minimum keeps reporting the old
// route, the recent RTT does not.
func TestTunerMinRTTExpiryRecentSample(t *testing.T) {
	tn := trunkBufTuner{write: true, level: trunkBufMin,
		warm: true}
	now := time.Now()
	window := func(recent time.Duration) {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = 12_500
		tn.last = now
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: recent})
	}
	window(185 * time.Millisecond)
	if tn.minRTT != 185*time.Millisecond {
		t.Fatalf("baseline %v, want 185ms", tn.minRTT)
	}
	window(700 * time.Millisecond)
	if tn.minRTT != 185*time.Millisecond {
		t.Fatalf("fresh baseline moved to %v", tn.minRTT)
	}
	now = now.Add(31 * time.Second)
	tn.last = now.Add(-250 * time.Millisecond)
	for i := 0; i < 4 &&
		tn.minRTT != 700*time.Millisecond; i++ {
		window(700 * time.Millisecond)
	}
	if tn.minRTT != 700*time.Millisecond {
		t.Fatalf("stale baseline %v, want expired to 700ms",
			tn.minRTT)
	}
}

// The warmup window scales to the known RTT.
func TestTunerWarmupRTTScale(t *testing.T) {
	tn := trunkBufTuner{write: true, level: trunkBufMin,
		minRTT: 700 * time.Millisecond}
	now := time.Now()
	tn.observeAt(nil, 1<<20, now, trunkInfoSample{})
	tn.observeAt(nil, 1<<20, now.Add(250*time.Millisecond),
		trunkInfoSample{})
	if tn.warm || tn.bytes == 0 {
		t.Fatalf("warmup closed early: warm=%v bytes=%d",
			tn.warm, tn.bytes)
	}
	tn.observeAt(nil, 0, now.Add(700*time.Millisecond),
		trunkInfoSample{minRTT: 700 * time.Millisecond})
	if !tn.warm || tn.level != trunkBufMin {
		t.Fatalf("warmup close: warm=%v level=%d",
			tn.warm, tn.level)
	}
}

// A failed apply keeps the standing level and counts.
func TestTunerApplyFailureKeepsLevel(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tn := trunkBufTuner{write: true, level: 64 << 10}
	if got := tn.apply(a, 256<<10); got != 64<<10 {
		t.Fatalf("apply on non-TCP conn returned %d", got)
	}
	if tn.applyFails != 1 {
		t.Fatalf("applyFails=%d", tn.applyFails)
	}
}

// UDP batch sizing peak-holds the rate estimate: an
// instant dip between ACK bursts does not collapse the
// batch to the floor, and a sustained drop still does.
func TestBatchCapUDPVarianceHold(t *testing.T) {
	tr := &muxTrunk{udp: &udpSession{bwEst: 1_000_000}}
	if got := tr.batchCap(); got != 50_000 {
		t.Fatalf("batch=%d, want 50000", got)
	}
	tr.udp.bwEst = 10_000
	if got := tr.batchCap(); got < 40_000 {
		t.Fatalf("batch collapsed on dip: %d", got)
	}
	tr.batchRateAt = time.Now().Add(-5 * time.Second)
	if got := tr.batchCap(); got != 2<<10 {
		t.Fatalf("batch after sustained drop=%d, want floor", got)
	}
}

// On a path longer than the measurement window, the
// wire bound applies on windows whose anchor is
// younger than the RTT: kernel fill handed over at
// memory speed after a growth does not grow the
// buffer again while acknowledged bytes advance at
// the shaped wire rate.
func TestTunerWireBoundYoungAnchorLongRTT(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 64 << 10,
		warm: true, minRTT: 700 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now
	tn.wireSeen = true
	tn.wireBase = 0
	tn.wireAt = now
	var acked uint64
	for i := 0; i < 12; i++ {
		now = now.Add(200 * time.Millisecond)
		tn.start = now.Add(-200 * time.Millisecond)
		tn.bytes = 150_000
		tn.last = now
		acked += 22_000 // 110KB/s on the wire
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT:    700 * time.Millisecond,
			recentRTT: 700 * time.Millisecond,
			acked:     acked, ackedOK: true})
		if tn.level > 128<<10 {
			t.Fatalf("window %d level=%d, want at most 128KiB",
				i, tn.level)
		}
	}
	// The wire BDP nears the usable window, so one
	// probe doubling is earned; kernel fill alone
	// never grows it past that.
	if tn.level > 128<<10 {
		t.Fatalf("level=%d, want at most one probe doubling", tn.level)
	}
}

// A constant demand-limited rate on a sufficient
// level does not cycle: jump and probe need
// saturation evidence, and a shrink suppresses an
// immediate re-probe at the same rate.
func TestTunerConstantRateNoCycle(t *testing.T) {
	for _, rate := range []float64{200_000, 250_000, 300_000} {
		tn := trunkBufTuner{write: true, level: 64 << 10,
			warm: true, minRTT: 185 * time.Millisecond}
		now := time.Now()
		tn.minRTTAt = now
		changes := 0
		prev := tn.level
		for i := 0; i < 30; i++ {
			now = now.Add(250 * time.Millisecond)
			tn.start = now.Add(-250 * time.Millisecond)
			tn.bytes = int64(rate * 0.25)
			tn.last = now
			tn.observeAt(nil, 0, now, trunkInfoSample{
				minRTT:    185 * time.Millisecond,
				recentRTT: 185 * time.Millisecond})
			if tn.level > 128<<10 {
				t.Fatalf("rate %.0f window %d level=%d, "+
					"want at most 128KiB", rate, i, tn.level)
			}
			if tn.level != prev {
				changes++
				prev = tn.level
			}
		}
		if changes > 1 {
			t.Fatalf("rate %.0f level changed %d times in "+
				"30 windows, final %d", rate, changes, tn.level)
		}
	}
}

// A loaded recent sample does not expire the
// baseline: queueing delay the buffer itself holds
// must not ratchet the propagation baseline up. The
// same sample on an unloaded low-rate window does
// expire it, so a genuinely longer route is still
// learned.
func TestTunerMinRTTExpiryLoadedGate(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 128 << 10,
		warm: true, minRTT: 185 * time.Millisecond}
	now := time.Now()
	tn.minRTTAt = now.Add(-31 * time.Second)
	window := func(bytes int64) {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = bytes
		tn.last = now
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 235 * time.Millisecond})
	}
	// Loaded: 1MB/s, recent RTT carrying about 50ms
	// of queue.
	for i := 0; i < 4; i++ {
		window(250_000)
	}
	if tn.minRTT != 185*time.Millisecond {
		t.Fatalf("loaded windows expired baseline to %v",
			tn.minRTT)
	}
	// Unloaded and low-rate: 20KB/s.
	window(5_000)
	if tn.minRTT != 235*time.Millisecond {
		t.Fatalf("unloaded window baseline %v, want 235ms",
			tn.minRTT)
	}
}

// A readback-proven ceiling caps growth only until
// it expires; then growth re-probes past it.
func TestTunerMaxLevelExpiryReprobe(t *testing.T) {
	for _, age := range []time.Duration{
		0, 61 * time.Second,
	} {
		tn := trunkBufTuner{write: true, level: 64 << 10,
			warm: true, minRTT: 185 * time.Millisecond,
			maxLevel: 64 << 10}
		now := time.Now()
		tn.minRTTAt = now
		tn.maxLevelAt = now.Add(-age)
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = 250_000
		tn.last = now
		tn.observeAt(nil, 0, now, trunkInfoSample{
			minRTT:    185 * time.Millisecond,
			recentRTT: 185 * time.Millisecond})
		if age == 0 && tn.level != 64<<10 {
			t.Fatalf("fresh ceiling did not cap: level=%d",
				tn.level)
		}
		if age > 0 && tn.level <= 64<<10 {
			t.Fatalf("expired ceiling still caps: level=%d",
				tn.level)
		}
	}
}

// A fresh UDP session with no rate estimate batches
// at the floor, not the maximum: the first batch
// must not gather a 64KiB FIFO backlog ahead of
// interactive streams on an unproven path.
func TestBatchCapUDPZeroEstimateFloor(t *testing.T) {
	tr := &muxTrunk{udp: &udpSession{}}
	if got := tr.batchCap(); got != 2<<10 {
		t.Fatalf("zero-estimate batch=%d, want %d", got, 2<<10)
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

// A read apply that cannot move the buffer and clamp
// keeps the standing level and counts the failure.
func TestTunerReadApplyFailureKeepsLevel(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tn := trunkBufTuner{write: false, level: 64 << 10}
	if got := tn.apply(a, 256<<10); got != 64<<10 {
		t.Fatalf("read apply on non-TCP conn returned %d", got)
	}
	if tn.applyFails != 1 {
		t.Fatalf("applyFails=%d", tn.applyFails)
	}
}
