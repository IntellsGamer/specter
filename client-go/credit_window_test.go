package main

import (
	"testing"
	"time"
)

// A single stream on a fast 185ms path is not
// credit-capped: the initial window alone clocks more
// than the link rate, and with WIN grants returning
// after half an RTT the simulated sender keeps the
// link busy instead of stalling on credit each cycle.
func TestCreditWindowSingleStreamSim185ms(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	rtt := 185 * time.Millisecond
	trunk.readBufMinRTT.Store(int64(rtt))
	s, err := trunk.openStream([]byte{1, 127, 0, 0, 1, 0, 80},
		false)
	if err != nil {
		t.Fatal(err)
	}
	if s.recvTgt != muxInitWin {
		t.Fatalf("initial window %d, want %d", s.recvTgt,
			muxInitWin)
	}
	const linkRate = 12.5e6 // 100Mbit/s in bytes
	if clock := float64(s.recvTgt) / rtt.Seconds(); clock < linkRate {
		t.Fatalf("initial window clocks %v B/s at 185ms, "+
			"below link %v", clock, linkRate)
	}

	type event struct {
		at time.Duration
		n  int64
	}
	var arrivals, wins []event
	credit := s.recvTgt
	now := time.Now()
	const dt = time.Millisecond
	const total = 4 * time.Second
	var delivered, deliveredLate int64
	carry := 0.0
	for step := time.Duration(0); step < total; step += dt {
		// WIN grants land back at the sender.
		for len(wins) > 0 && wins[0].at <= step {
			credit += wins[0].n
			wins = wins[1:]
		}
		// The sender spends credit at the link rate.
		carry += linkRate * dt.Seconds()
		send := int64(carry)
		if send > credit {
			send = credit
		}
		carry -= float64(send)
		if send > 0 {
			credit -= send
			arrivals = append(arrivals,
				event{step + rtt/2, send})
		}
		// Arrivals are read at once; earned credit is
		// granted in 64KiB quanta and the WIN returns
		// after half an RTT.
		for len(arrivals) > 0 && arrivals[0].at <= step {
			n := arrivals[0].n
			arrivals = arrivals[1:]
			delivered += n
			if step >= total/2 {
				deliveredLate += n
			}
			s.mu.Lock()
			s.totalRead += n
			s.receivedSince += n
			s.consumed += n
			if s.consumed >= 64<<10 {
				if g := s.grantLocked(now.Add(step)); g > 0 {
					wins = append(wins,
						event{step + rtt/2, g})
				}
			}
			s.mu.Unlock()
		}
		// Promised invariant throughout: the promised
		// sum plus the minimum for every free slot
		// stays inside the receive budget.
		free := int64(muxMaxStreams) - trunk.liveStreams.Load()
		if got := trunk.promisedRecv.Load(); got+
			free*int64(muxMinWin) > muxRecvBudget {
			t.Fatalf("step %v promised %d plus reserve %d "+
				"past budget %d", step, got,
				free*int64(muxMinWin), muxRecvBudget)
		}
	}
	util := float64(deliveredLate) /
		(linkRate * (total / 2).Seconds())
	if util < 0.9 {
		t.Fatalf("single-stream utilization %.3f in second "+
			"half, want >= 0.9 (delivered %d)", util,
			delivered)
	}
	t.Logf("185ms 100Mbit/s single stream: delivered %d "+
		"bytes in 4s, second-half utilization %.3f, "+
		"window %d", delivered, util, s.recvTgt)
}

// Autotune growth targets twice the measured BDP: a
// stream clocking far faster than its window per RTT
// jumps to the BDP-sized window in one growth step
// instead of doubling once per half-window drained,
// still claimed against the promised budget.
func TestCreditGrowthTargetsTwiceBDP(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	rtt := 185 * time.Millisecond
	trunk.readBufMinRTT.Store(int64(rtt))
	s, err := trunk.openStream([]byte{1, 127, 0, 0, 1, 0, 80},
		false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.mu.Lock()
	// Shrink to a small window, then prove 2MiB read in
	// 100ms: a 20MB/s rate whose BDP at 185ms is
	// 3.7MB, so the target is about 7.4MB.
	s.recvTgt = 256 << 10
	s.recvCeil = s.recvTgt
	trunk.promisedRecv.Store(s.recvTgt)
	s.growthRead = 0
	s.growthAt = now.Add(-100 * time.Millisecond)
	s.totalRead = 2 << 20
	s.consumed = 64 << 10
	s.grantLocked(now)
	s.mu.Unlock()
	want := int64(2 * (2 << 20) / 0.1 * rtt.Seconds())
	if s.recvTgt < want*9/10 || s.recvTgt > want*11/10 {
		t.Fatalf("grown window %d, want near 2*BDP %d",
			s.recvTgt, want)
	}
	if got := trunk.promisedRecv.Load(); got != s.recvTgt {
		t.Fatalf("promised %d after growth, want %d", got,
			s.recvTgt)
	}
}

// Opening streams up to the cap with the larger initial
// window keeps the promised sum plus the minimum for
// every free slot inside the receive budget at each
// admission, and inside the queue cap at the stream cap.
func TestCreditPromisedInvariantManyStreams(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	for i := 0; i < muxMaxStreams; i++ {
		if _, err := trunk.openStream(target, false); err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		free := int64(muxMaxStreams) - trunk.liveStreams.Load()
		got := trunk.promisedRecv.Load()
		if got+free*int64(muxMinWin) > muxRecvBudget {
			t.Fatalf("open %d promised %d plus reserve %d "+
				"past budget %d", i, got,
				free*int64(muxMinWin), muxRecvBudget)
		}
	}
	if got := trunk.promisedRecv.Load(); got > muxTrunkQueueCap {
		t.Fatalf("promised %d past queue cap %d", got,
			muxTrunkQueueCap)
	}
}
