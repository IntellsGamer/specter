package main

import (
	"errors"
	"testing"
	"time"
)

// Drain pacing (0.9x estimate) makes delivery sender-limited; the
// estimate must not decay toward that delivery rate and spiral.
func TestCCEstimateNoDrainSpiral(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: time.Millisecond, minRTTAt: now, srtt: 60 * time.Millisecond,
		bwEst: 17.5e6, bwEstAt: now}
	// 20 samples over 100ms, each delivering 0.9x the estimate
	// (pacing-limited), as in mux upload with inflated srtt.
	for i := 1; i <= 20; i++ {
		u.ccSampleLocked(60*time.Millisecond, int(17.5e6*0.9*0.005),
			now.Add(time.Duration(i)*5*time.Millisecond))
	}
	if u.bwEst < 17e6 {
		t.Fatalf("bwEst spiraled down under drain pacing: %v", u.bwEst)
	}
}

// While queueing with host-inflated srtt, the inflight cap must not
// throttle throughput far below the estimated bottleneck rate.
func TestCCQueueingCapAckClockFloor(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		minRTT: time.Millisecond, minRTTAt: now, srtt: 68 * time.Millisecond,
		bwEst: 17.5e6, bwEstAt: now}
	cap := u.ccInflightCapLocked()
	if got := float64(cap) / u.srtt.Seconds(); got < u.bwEst*0.85 {
		t.Fatalf("cap/srtt = %v, want >= 0.85*bwEst (%v)", got, u.bwEst*0.85)
	}
	// Slow link: cap still bounds queue near BDP + target.
	u.minRTT, u.srtt, u.bwEst = 150*time.Millisecond, 200*time.Millisecond, 50000
	cap = u.ccInflightCapLocked()
	if want := int(50000*0.175) + 2*(udpMaxChunk+udpDataPrefix); cap > want {
		t.Fatalf("slow-link cap = %d, want <= %d", cap, want)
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
