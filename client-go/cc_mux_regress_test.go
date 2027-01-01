package main

import (
	"errors"
	"testing"
	"time"
)

// Drain-phase pacing (0.75x in PROBE_BW, 1/2.89 in DRAIN)
// makes delivery sender-limited; the ten-round max filter
// must not decay toward that delivery rate and spiral.
func TestCCEstimateNoDrainSpiral(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: 60 * time.Millisecond, minRTTAt: now,
		srtt: 60 * time.Millisecond, backlogByt: 1 << 20,
		lastRTTAt: now}
	// Seed at 17.5MB/s, then deliver at 0.75x for several
	// rounds, as in a PROBE_BW drain phase.
	u.ccSampleLocked(60*time.Millisecond, int(17.5e6*0.06), now)
	u.ccSampleLocked(60*time.Millisecond, int(17.5e6*0.06),
		now.Add(60*time.Millisecond))
	if u.bwEst < 17e6 {
		t.Fatalf("seed bwEst = %v, want near 17.5e6", u.bwEst)
	}
	for i := 2; i <= 8; i++ {
		u.ccSampleLocked(60*time.Millisecond,
			int(17.5e6*0.75*0.06),
			now.Add(time.Duration(i)*60*time.Millisecond))
	}
	if u.bwEst < 17e6 {
		t.Fatalf("bwEst spiraled down under drain pacing: %v",
			u.bwEst)
	}
}

// The inflight cap is twice the BDP at the minRTT baseline
// regardless of queue-inflated srtt, and pacing probes
// above the estimate so the ACK clock can sustain it.
func TestCCQueueingCapAckClockFloor(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: time.Millisecond, minRTTAt: now, srtt: 68 * time.Millisecond,
		bwEst: 17.5e6, bwEstAt: now}
	cap := u.ccInflightCapLocked()
	if want := int(2 * 17.5e6 * 0.001); cap != want {
		t.Fatalf("cap = %d, want 2*BDP %d", cap, want)
	}
	if r := u.paceRateLocked(); r < u.bwEst*1.2 {
		t.Fatalf("pace rate = %v, want probing above estimate", r)
	}
	// Slow link: cap bounds inflight at twice the BDP, so
	// standing queue is at most one BDP.
	u.minRTT, u.srtt, u.bwEst = 150*time.Millisecond, 200*time.Millisecond, 50000
	cap = u.ccInflightCapLocked()
	if want := int(2 * 50000 * 0.15); cap != want {
		t.Fatalf("slow-link cap = %d, want 2*BDP %d", cap, want)
	}
}

// Mux control frames (WIN credit return) must not be paced by the
// data congestion controller: with no tokens and a closed window,
// an urgent packet still goes out while data waits.
func TestUrgentControlBypassesPacerAndWindow(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd = 1
	u.ssthresh = 2 << 20
	u.ceiling = 400e6 / 8
	u.rwndRemote = 0
	u.tokens = 0
	u.lastPace = time.Now()
	u.bwEst = 8000 // collapsed upstream estimate, as during download
	u.minRTT = time.Millisecond
	u.minRTTAt = time.Now()
	u.srtt = 60 * time.Millisecond
	if _, err := u.Write(make([]byte, udpMaxChunk)); err != nil {
		t.Fatal(err)
	}
	win := appendMuxFrame(nil, muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	if _, err := u.WriteUrgent(win); err != nil {
		t.Fatal(err)
	}
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		u.mu.Lock()
		dataSent := !u.unacked[1].sentAt.IsZero()
		winSent := !u.unacked[2].sentAt.IsZero()
		u.mu.Unlock()
		if winSent {
			if dataSent {
				t.Fatal("data packet sent despite zero tokens/window")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("urgent WIN packet starved by pacer/window")
		}
		time.Sleep(2 * time.Millisecond)
	}
}
