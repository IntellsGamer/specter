package main

import (
	"errors"
	"testing"
	"time"
)

// Proven minimum windows spaced one idle window apart lift
// the AIMD aged bound every time. The discount step in the
// call that delivers each window must not restamp the
// lift-spacing clock, or spacing measured from the discount
// stamp can never be satisfied and the bound never lifts.
func TestAIMDProvenWindowEachIdleWindowLifts(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	now := time.Now()
	mk := func() *udpSession {
		u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
			bwEst: 50000, bwEstAt: now, lastRTTAt: now}
		u.ageCCLocked(now.Add(11 * time.Second))
		u.srtt = 4 * time.Millisecond
		u.backlogByt = 1 << 20
		return u
	}

	// A proven window arriving in the call that ages lifts
	// at once instead of failing spacing against the aging
	// stamp.
	fresh := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now,
		backlogByt: 1 << 20}
	agedOnly := mk()
	fresh.ccSampleLocked(4*time.Millisecond, ccMinWindow,
		now.Add(11*time.Second))
	if fresh.agedBw <= agedOnly.agedBw {
		t.Fatalf("proven window in aging call did not lift: %v, aged only %v",
			fresh.agedBw, agedOnly.agedBw)
	}

	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now,
		backlogByt: 1 << 20}
	prev := agedOnly.agedBw
	if prev <= 0 {
		t.Fatal("no aged bound")
	}
	for i := 1; i <= 3; i++ {
		at := now.Add(time.Duration(11*i) * time.Second)
		u.ccSampleLocked(4*time.Millisecond, ccMinWindow, at)
		if u.agedBw <= prev {
			t.Fatalf("proven window %d one idle window later did not lift: %v -> %v",
				i, prev, u.agedBw)
		}
		if u.agedAcked != 0 {
			t.Fatalf("lift %d left accumulation behind: %v",
				i, u.agedAcked)
		}
		prev = u.agedBw
		// Spacing still runs from the proven lift: a second
		// proven window inside one RTT earns no second lift.
		u.ccSampleLocked(4*time.Millisecond, ccMinWindow,
			at.Add(time.Millisecond))
		if u.agedBw != prev {
			t.Fatalf("second window inside spacing lifted again: %v -> %v",
				prev, u.agedBw)
		}
		// Let the spacing expire before the next idle window
		// so only the discount stamp could block the lift.
		u.agedAcked = 0
	}
}

// A Karn span must not compress the delivery interval:
// chunks before and after a long ambiguous gap sample over
// their real spacing, and the estimate follows the slow
// spacing rate instead of jumping at the resume chunk.
func TestCCKarnPauseAnchorBounded(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		lastRTTAt: now, backlogByt: 1 << 20}
	// Steady spacing of one packet per 3s.
	u.ccSampleLocked(50*time.Millisecond, pkt, now)
	u.ccSampleLocked(50*time.Millisecond, pkt, now.Add(3*time.Second))
	u.ccSampleLocked(50*time.Millisecond, pkt, now.Add(6*time.Second))
	want := float64(pkt) / 3
	if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
		t.Fatalf("slow spacing seed = %v, want near %v",
			u.bwEst, want)
	}
	// A Karn chunk after a long ambiguous span, then a
	// full window 900ms later: the window samples over
	// its 900ms interval, not compressed against the
	// pre-pause chunks and not diluted by the whole gap.
	u.ccSampleLocked(0, pkt, now.Add(15*time.Second))
	if u.bwEst > want*1.1 {
		t.Fatalf("Karn gap chunk inflated estimate: %v", u.bwEst)
	}
	u.ccSampleLocked(50*time.Millisecond, ccMinWindow,
		now.Add(15*time.Second+900*time.Millisecond))
	want = float64(ccMinWindow) / 0.9
	if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
		t.Fatalf("resume window sample = %v, want near %v",
			u.bwEst, want)
	}
}

// Demand-spaced chunks move nothing on either side of
// the app-limited backlog threshold: with a retained
// estimate standing, app-limited chunks are excluded and
// a following low backlogged chunk is held off by the
// max filter instead of collapsing the estimate to the
// demand rate. The AIMD lift follows its own rule.
func TestCCAppLimitedBoundarySmooth(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	udpCCDelayCached.Store(true)
	mk := func() *udpSession {
		u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now,
			lastRTTAt: now, backlogByt: 1 << 20}
		u.ccSampleLocked(50*time.Millisecond, 250000, now)
		u.ccSampleLocked(50*time.Millisecond, 250000,
			now.Add(50*time.Millisecond))
		u.ageCCLocked(now.Add(11 * time.Second))
		u.backlogByt = 0
		// App-limited chunks: nothing behind them.
		for _, at := range []time.Duration{11, 14, 17, 20} {
			u.ccSampleLocked(50*time.Millisecond, pkt,
				now.Add(at*time.Second))
		}
		return u
	}

	at := mk()
	at.backlogByt = ccSeedChunk
	at.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(20*time.Second+900*time.Millisecond))
	if at.bwEst != 5e6 {
		t.Fatalf("demand chunk at backlog threshold moved estimate: %v",
			at.bwEst)
	}

	below := mk()
	below.backlogByt = ccSeedChunk - 1
	below.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(20*time.Second+900*time.Millisecond))
	if below.bwEst != 5e6 {
		t.Fatalf("app-limited chunk moved estimate: %v", below.bwEst)
	}
	// A low backlogged chunk is held off by the max
	// filter on both sides.
	for _, u := range []*udpSession{at, below} {
		u.backlogByt = 1 << 20
		u.ccSampleLocked(50*time.Millisecond, 100,
			now.Add(21*time.Second))
		if u.bwEst != 5e6 {
			t.Fatalf("low backlogged chunk collapsed estimate: %v",
				u.bwEst)
		}
	}

	none := mk()
	none.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(20*time.Second+900*time.Millisecond))
	none.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(21*time.Second))
	if none.bwEst != 5e6 {
		t.Fatalf("pure app trickle moved estimate: %v", none.bwEst)
	}

	// The AIMD lift follows the same boundary.
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	mkAIMD := func() *udpSession {
		u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
			ceiling: 400e6 / 8, srtt: 100 * time.Millisecond,
			bwEst: 50000, bwEstAt: now, lastRTTAt: now}
		u.ageCCLocked(now.Add(11 * time.Second))
		u.srtt = 4 * time.Millisecond
		for _, at := range []time.Duration{12, 13, 14, 15} {
			u.ccSampleLocked(4*time.Millisecond, pkt,
				now.Add(at*time.Second))
		}
		return u
	}
	liftAt := mkAIMD()
	aged := liftAt.agedBw
	liftAt.backlogByt = ccSeedChunk
	liftAt.ccSampleLocked(4*time.Millisecond, pkt,
		now.Add(16*time.Second))
	if liftAt.agedBw != aged {
		t.Fatalf("demand completion lifted AIMD bound at backlog threshold: %v -> %v",
			aged, liftAt.agedBw)
	}
	liftBelow := mkAIMD()
	liftBelow.backlogByt = ccSeedChunk - 1
	liftBelow.ccSampleLocked(4*time.Millisecond, pkt,
		now.Add(16*time.Second))
	if liftBelow.agedBw != aged {
		t.Fatalf("app-limited completing chunk lifted AIMD bound: %v -> %v",
			aged, liftBelow.agedBw)
	}
	for _, u := range []*udpSession{liftAt, liftBelow} {
		u.backlogByt = 1 << 20
		u.ccSampleLocked(4*time.Millisecond, pkt,
			now.Add(17*time.Second))
		if u.agedBw <= 0 || u.agedBw > aged {
			t.Fatalf("AIMD backlogged chunk after demand completion lifted bound: %v -> %v",
				aged, u.agedBw)
		}
		retained := u.agedBw
		// Sustained bulk delivery near the bound lifts it.
		for i := 0; i < 5; i++ {
			u.ccSampleLocked(4*time.Millisecond, pkt,
				now.Add(17*time.Second+time.Duration(i)*10*time.Millisecond))
		}
		if u.agedBw <= retained || u.agedBw > 2*retained*1.01 {
			t.Fatalf("AIMD lift after sustained bulk = %v, want near %v",
				u.agedBw, 2*retained)
		}
	}
}

// The app-limited boundary is half the window held or
// acked: a lone chunk that reaches it samples at its
// spacing rate, and one byte below it is app-limited and
// seeds nothing however often it repeats.
func TestCCLoneFullWindowBacklogBoundary(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	// cwnd 9600, half is 4800; one acked packet is 1224.
	for _, tc := range []struct {
		backlog int
		seeded  bool
	}{
		{4800 - pkt, true},
		{4800 - pkt - 1, false},
	} {
		u := &udpSession{cwnd: 9600, ssthresh: 9600,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now,
			lastRTTAt: now, backlogByt: tc.backlog}
		u.ccSampleLocked(50*time.Millisecond, pkt, now)
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(9*time.Second))
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(18*time.Second))
		if tc.seeded {
			want := float64(pkt) / 9
			if u.bwEst < want*0.9 || u.bwEst > want*1.1 {
				t.Fatalf("backlog %d seed = %v, want near %v",
					tc.backlog, u.bwEst, want)
			}
		} else if u.bwEst != 0 {
			t.Fatalf("backlog %d app-limited chunk seeded: %v",
				tc.backlog, u.bwEst)
		}
	}
}

// Droppable control and retransmits together are bounded by
// the aggregate exempt share, so their combination cannot
// consume every pacing refill increment and starve new
// data, while retransmission still progresses.
func TestCombinedExemptLeavesDataShare(t *testing.T) {
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 9792 // pacing rate 12240 with the probe gain
	u.minRTT, u.minRTTAt, u.srtt = time.Second, now, time.Second
	u.lastRTTAt = now
	u.lastPace = now
	u.tokens = 0
	u.exemptTokens = ccExemptBurst(u.paceRateLocked(), u.cwnd)
	u.exemptLast = now
	var retx, droppable []*udpPkt
	u.mu.Lock()
	for i := 0; i < 20; i++ {
		p := &udpPkt{seq: uint64(1 + i), data: make([]byte, udpMaxChunk),
			sentAt: now.Add(-time.Second), firstSent: now.Add(-time.Second)}
		u.allocLocked(p)
		u.backlogByt -= udpMaxChunk
		u.backlogPkts--
		u.retxNow[p.seq] = true
		retx = append(retx, p)
	}
	for i := 0; i < 20; i++ {
		p := &udpPkt{seq: uint64(21 + i),
			data: make([]byte, udpMaxChunk), urgent: true}
		u.allocLocked(p)
		droppable = append(droppable, p)
	}
	data := &udpPkt{seq: 41, data: make([]byte, udpMaxChunk)}
	u.allocLocked(data)
	u.maxSentSeq = 20
	u.nextSeq = 42
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		sent := !data.sentAt.IsZero()
		retried, dropped := 0, 0
		for _, p := range retx {
			if p.retries > 0 {
				retried++
			}
		}
		for _, p := range droppable {
			if !p.sentAt.IsZero() {
				dropped++
			}
		}
		u.mu.Unlock()
		if sent {
			if retried == 0 {
				t.Fatalf("retransmit lane did not progress: retx=%d droppable=%d",
					retried, dropped)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("new data starved by combined droppable and retransmit traffic")
}
