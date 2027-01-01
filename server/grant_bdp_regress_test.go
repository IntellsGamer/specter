package main

import (
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

// A trunk whose measured rate and propagation delay prove
// a large BDP grants a BDP-sized initial window, up to
// the initial ceiling, instead of the unproven scale; an
// unproven trunk keeps the legacy initial window.
func TestInitialWindowBDPSizedOnProvenTrunk(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	if win, _ := trunk.fairShareWindows(); win > muxInitWindow {
		t.Fatalf("unproven initial window %d past %d",
			win, muxInitWindow)
	}
	// 100Mbit/s at 185ms: twice the BDP is about
	// 4.6MB, so the initial ceiling binds.
	trunk.bufTuner.read.rate = 12_500_000
	trunk.bufTuner.read.last = time.Now()
	trunk.bufTuner.read.minRTT = 185 * time.Millisecond
	if win, _ := trunk.fairShareWindows(); win != muxInitWindowMax {
		t.Fatalf("proven initial window %d, want %d",
			win, muxInitWindowMax)
	}
	// A smaller proven BDP sizes proportionally:
	// 40Mbit/s at 185ms is a 1.85MB target.
	trunk.bufTuner.read.rate = 5_000_000
	win, _ := trunk.fairShareWindows()
	if want := bdpGrantTarget(5_000_000,
		185*time.Millisecond, muxInitWindowMax); win != want {
		t.Fatalf("proven initial window %d, want BDP target %d",
			win, want)
	}
	// Stale rate evidence is not proof: after the idle
	// horizon the initial window falls back.
	trunk.bufTuner.read.rate = 12_500_000
	trunk.bufTuner.read.last = time.Now().Add(-time.Minute)
	if win, _ := trunk.fairShareWindows(); win > muxInitWindow {
		t.Fatalf("stale-evidence initial window %d past %d",
			win, muxInitWindow)
	}
}

// Under crowd on a proven trunk the initial top-up
// shrinks instead of consuming the future-minimum
// headroom: promised credit from growth stops at the
// growth-usable budget and a minimum admission still
// fits behind it.
func TestInitialWindowCrowdRefusalKeepsHeadroom(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	trunk.bufTuner.read.rate = 12_500_000
	trunk.bufTuner.read.last = time.Now()
	trunk.bufTuner.read.minRTT = 185 * time.Millisecond
	var total int64
	defer func() { trunk.releaseAdmission(total, 0) }()
	wins := make([]int64, 0, 4)
	for i := 0; i < 4; i++ {
		win, ok := trunk.admitInitialWindow()
		if !ok {
			t.Fatalf("initial admission %d refused", i)
		}
		wins = append(wins, win)
		total += win
	}
	for i := 0; i < 3; i++ {
		if wins[i] != muxInitWindowMax {
			t.Fatalf("initial window %d = %d, want %d",
				i, wins[i], muxInitWindowMax)
		}
	}
	if wins[3] >= muxInitWindowMax {
		t.Fatalf("fourth initial window %d not shrunk under crowd",
			wins[3])
	}
	usable := int64(autotuneWinBudget) -
		admissionReserveSlots*minInitialWin
	if got := trunk.grantedWin.Load(); got > usable {
		t.Fatalf("growth promised %d past growth-usable %d",
			got, usable)
	}
	tok := newAdmissionReservation(trunk)
	defer tok.release()
	if !tok.add(minInitialWin, minOutReserve) {
		t.Fatal("minimum admission refused behind initial windows")
	}
	if tok.addGrowth(minInitialWin, 0) {
		t.Fatal("growth admitted into future-minimum headroom")
	}
}

// The promised-cap invariant under a randomized sequence
// of minimum admissions, growth, shrinks, and releases
// across trunks sharing an address and a second address:
// promised credit never exceeds the trunk, address, or
// global cap, and a growth step never leaves promised
// credit inside the future-minimum headroom.
func TestPromisedCapInvariantSequence(t *testing.T) {
	mkTrunk := func(ip string) *muxTrunk {
		trunk, _ := regateWriter(t, 0)
		trunk.streams = map[uint32]*muxStream{}
		trunk.pending = map[uint32]*muxPending{}
		trunk.clientIP = netip.MustParseAddr(ip)
		trunk.initIPAccounting(trunk.clientIP)
		t.Cleanup(trunk.releaseIPQueuedRef)
		return trunk
	}
	trunks := []*muxTrunk{
		mkTrunk("198.51.100.21"),
		mkTrunk("198.51.100.21"),
		mkTrunk("198.51.100.22"),
	}
	type held struct {
		trunk *muxTrunk
		tok   *admissionReservation
	}
	var live []held
	defer func() {
		for _, h := range live {
			h.tok.release()
		}
	}()
	check := func(step int, growth bool, grown *muxTrunk) {
		t.Helper()
		for _, trunk := range trunks {
			if got := trunk.grantedWin.Load(); got > autotuneWinBudget {
				t.Fatalf("step %d: trunk promised %d past cap %d",
					step, got, autotuneWinBudget)
			}
			if got := trunk.outReserved.Load(); got > trunkOutBudget {
				t.Fatalf("step %d: trunk outbound %d past cap %d",
					step, got, trunkOutBudget)
			}
		}
		admissionMu.Lock()
		for _, trunk := range trunks {
			if e := trunk.ipEntry; e != nil &&
				e.winReserved > ipWinBudget {
				admissionMu.Unlock()
				t.Fatalf("step %d: address promised %d past cap %d",
					step, e.winReserved, ipWinBudget)
			}
		}
		global := globalWinReserved.Load()
		admissionMu.Unlock()
		if global > globalWinBudget {
			t.Fatalf("step %d: global promised %d past cap %d",
				step, global, globalWinBudget)
		}
		if growth && grown != nil {
			hWin, _ := admissionHeadroom(
				grown.reservationCount.Load())
			if got := grown.grantedWin.Load(); got >
				int64(autotuneWinBudget)-hWin {
				t.Fatalf("step %d: growth left promised %d "+
					"inside headroom %d", step, got, hWin)
			}
		}
	}
	rng := rand.New(rand.NewSource(185))
	for step := 0; step < 4000; step++ {
		trunk := trunks[rng.Intn(len(trunks))]
		switch rng.Intn(4) {
		case 0: // minimum admission
			tok := newAdmissionReservation(trunk)
			if tok.add(minInitialWin, minOutReserve) {
				live = append(live, held{trunk, tok})
			}
			check(step, false, nil)
		case 1: // growth: initial top-up or autotune
			if len(live) == 0 {
				continue
			}
			h := live[rng.Intn(len(live))]
			ask := int64(1+rng.Intn(64)) << 16
			if h.tok.addGrowth(ask, 0) {
				check(step, true, h.trunk)
			} else {
				check(step, false, nil)
			}
		case 2: // shrink toward the minimums
			if len(live) == 0 {
				continue
			}
			h := live[rng.Intn(len(live))]
			h.tok.shrink(minInitialWin, minOutReserve)
			check(step, false, nil)
		case 3: // release
			if len(live) == 0 {
				continue
			}
			i := rng.Intn(len(live))
			live[i].tok.release()
			live = append(live[:i], live[i+1:]...)
			check(step, false, nil)
		}
	}
}

// Consumed credit at or past the quantum flushes a WIN
// synchronously on consume; sub-quantum credit flushes
// on the bounded grant timer instead of standing.
func TestWinGrantQuantumLatency(t *testing.T) {
	if q := winGrantQuantum(muxInitWindowMax); q != 128<<10 {
		t.Fatalf("quantum at initial ceiling %d, want %d",
			q, 128<<10)
	}
	if q := winGrantQuantum(muxInitWindow); q != 32<<10 {
		t.Fatalf("quantum at legacy window %d, want %d",
			q, 32<<10)
	}
	if d := winGrantDelay(185 * time.Millisecond); d != 185*time.Millisecond/50 {
		t.Fatalf("grant delay %v, want RTT/50", d)
	}
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	trunk.bufTuner.read.minRTT = 185 * time.Millisecond
	s := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(muxInitWindowMax),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: muxInitWindowMax, winCeil: muxInitWindowMax,
		lastAutotune: time.Now(),
	}
	w.register(1, s.outQ)
	defer s.outQ.drain()
	s.grantPending = winGrantQuantum(s.targetWin)
	s.maybeGrant(false)
	w.mu.Lock()
	granted := w.winPending[1]
	w.mu.Unlock()
	if granted != uint32(winGrantQuantum(s.targetWin)) {
		t.Fatalf("quantum WIN %d not flushed on consume", granted)
	}
	s.mu.Lock()
	s.grantPending = 1024
	s.mu.Unlock()
	s.maybeGrant(false)
	deadline := time.Now().Add(2 * time.Second)
	for {
		w.mu.Lock()
		granted = w.winPending[1]
		w.mu.Unlock()
		if granted > uint32(winGrantQuantum(s.targetWin)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sub-quantum WIN never flushed by timer")
		}
		time.Sleep(time.Millisecond)
	}
}

// The trunk buffer ceiling is a 4MiB request with a
// 5MiB advertised clamp, reached only by a sizing want
// a proven rate produces; a slow link stays near the
// floor and holds no standing queue past its allowance.
func TestTrunkBufCeilingAndSlowLinkFloor(t *testing.T) {
	if trunkBufMax != 4<<20 {
		t.Fatalf("trunk buffer ceiling %d, want %d",
			trunkBufMax, 4<<20)
	}
	if got := trunkWindowClamp(trunkBufMax); got != 5<<20 {
		t.Fatalf("ceiling clamp %d, want %d", got, 5<<20)
	}
	if got := trunkBufLevels[len(trunkBufLevels)-1]; got != trunkBufMax {
		t.Fatalf("top level %d, want ceiling %d", got, trunkBufMax)
	}
	// Per-trunk kernel bound at the ceiling: two
	// directions, doubled effective buffers.
	if bound := 2 * 2 * trunkBufMax; bound != 16<<20 {
		t.Fatalf("per-trunk buffer bound %d, want %d",
			bound, 16<<20)
	}
	// 100Mbit/s at 185ms sizes past the old 1MiB
	// ceiling, so the clamp no longer caps the trunk
	// under the link rate.
	want := trunkBufWantRead(12_500_000, 185*time.Millisecond)
	if want <= 1<<20 {
		t.Fatalf("fast-link want %d still at old ceiling scale", want)
	}
	if capRate := float64(trunkWindowClamp(want)) / 0.185; capRate < 12_500_000 {
		t.Fatalf("clamp at want %d caps rate at %.0f under link",
			want, capRate)
	}
	if got := trunkBufWantRead(1e9, 185*time.Millisecond); got != trunkBufMax {
		t.Fatalf("huge-rate want %d, want ceiling %d", got, trunkBufMax)
	}
	// Slow link: 400kbit/s at 185ms for two minutes of
	// simulated windows stays near the floor, and the
	// usable window over the link rate, the standing
	// queue delay it can hold, stays bounded.
	sim := newTunerQueueSim(185*time.Millisecond, 50_000, 10_000_000)
	sim.run(120)
	dir := &sim.tuner.read
	if dir.level > 24<<10 {
		t.Fatalf("slow-link level %d grew past floor scale", dir.level)
	}
	if queue := float64(trunkWindowClamp(dir.level)) / 50_000; queue > 0.65 {
		t.Fatalf("slow-link standing queue %.2fs past bound", queue)
	}
}

// Single-stream closed-loop simulation at 185ms over a
// 100Mbit/s link, driving the real grant path: sender
// credit, one-way delay each way, instant server
// consumption, WIN credit scheduled back. The window
// reaches the BDP scale within a few RTTs of first data
// and delivered utilization after the ramp is at least
// 90% of the link, proven-trunk and unproven alike.
func TestSingleStreamGrantSim185ms(t *testing.T) {
	for _, proven := range []bool{true, false} {
		util, windowAt3RTT, finalWin := runGrantSim(t, proven)
		if windowAt3RTT < muxInitWindowMax {
			t.Fatalf("proven=%v: window %d at 3 RTT, want at least %d",
				proven, windowAt3RTT, muxInitWindowMax)
		}
		if util < 0.90 {
			t.Fatalf("proven=%v: utilization %.3f after ramp, want >= 0.90",
				proven, util)
		}
		t.Logf("proven=%v window@3RTT=%d finalWindow=%d util=%.3f",
			proven, windowAt3RTT, finalWin, util)
	}
}

func runGrantSim(t *testing.T, proven bool) (float64, int64, int64) {
	t.Helper()
	const (
		rtt      = 185 * time.Millisecond
		linkRate = 12_500_000.0 // 100Mbit/s in bytes
		step     = time.Millisecond
		duration = 3 * time.Second
	)
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	trunk.bufTuner.read.minRTT = rtt
	trunk.bufTuner.read.last = time.Now()
	if proven {
		trunk.bufTuner.read.rate = linkRate
	}
	initWin, _ := trunk.fairShareWindows()
	tok := newAdmissionReservation(trunk)
	if !tok.add(initWin, minOutReserve) {
		t.Fatal("sim initial reservation refused")
	}
	defer tok.release()
	s := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(int(initWin)),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: initWin, winCeil: initWin,
		reservation: tok, outReserved: minOutReserve,
		winCounted: true, lastAutotune: time.Now(),
	}
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()

	type flight struct {
		at    time.Duration
		bytes float64
	}
	var dataFlights, creditFlights []flight
	credit := float64(initWin)
	var delivered, deliveredAfterRamp float64
	var windowAt3RTT int64
	firstDataAt := time.Duration(-1)
	lastFlush := time.Duration(0)
	for now := time.Duration(0); now < duration; now += step {
		// Credit arrivals.
		rest := creditFlights[:0]
		for _, f := range creditFlights {
			if f.at <= now {
				credit += f.bytes
			} else {
				rest = append(rest, f)
			}
		}
		creditFlights = rest
		// Sender: link-rate serialization bounded by credit.
		send := linkRate * step.Seconds()
		if send > credit {
			send = credit
		}
		if send > 0 {
			credit -= send
			dataFlights = append(dataFlights,
				flight{now + rtt/2, send})
		}
		// Data arrivals: consumed at once, credit earned.
		rest = dataFlights[:0]
		arrived := 0.0
		for _, f := range dataFlights {
			if f.at <= now {
				arrived += f.bytes
			} else {
				rest = append(rest, f)
			}
		}
		dataFlights = rest
		if arrived > 0 {
			if firstDataAt < 0 {
				firstDataAt = now
			}
			delivered += arrived
			if now >= time.Second {
				deliveredAfterRamp += arrived
			}
			s.mu.Lock()
			s.grantPending += int64(arrived)
			s.receivedSince += int64(arrived)
			s.mu.Unlock()
			// The grant timer is real-time; model its
			// bounded delay in simulated time.
			force := now-lastFlush >= winGrantDelay(rtt)
			s.maybeGrant(force)
			if force {
				lastFlush = now
			}
			w.mu.Lock()
			granted := w.winPending[1]
			delete(w.winPending, 1)
			w.mu.Unlock()
			if granted > 0 {
				creditFlights = append(creditFlights,
					flight{now + rtt/2, float64(granted)})
				lastFlush = now
			}
		}
		if firstDataAt >= 0 && windowAt3RTT == 0 &&
			now >= firstDataAt+3*rtt {
			s.mu.Lock()
			windowAt3RTT = s.targetWin
			s.mu.Unlock()
		}
	}
	_ = delivered
	util := deliveredAfterRamp /
		(linkRate * (duration - time.Second).Seconds())
	s.mu.Lock()
	finalWin := s.targetWin
	s.mu.Unlock()
	return util, windowAt3RTT, finalWin
}
