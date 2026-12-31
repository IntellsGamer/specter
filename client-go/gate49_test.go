package main

import (
	"testing"
	"time"
)

// AIMD mode ages idle congestion state and records lastRTTAt:
// the delay-mode early return must not skip either.
func TestAIMDAgingAndLastRTT(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	now := time.Now()
	u := &udpSession{
		cwnd: 4 << 20, ssthresh: 8 << 20, ceiling: 1e7,
		srtt: 5 * time.Millisecond, rttvar: 2 * time.Millisecond,
		lastRTTAt: now.Add(-time.Minute),
	}
	u.ccSampleLocked(200*time.Millisecond, 0, now)
	if !u.lastRTTAt.Equal(now) {
		t.Fatalf("AIMD lastRTTAt not set: %v", u.lastRTTAt)
	}
	if u.cwnd > ccProbeWindow || u.ssthresh > ccProbeWindow {
		t.Fatalf("AIMD idle window kept: cwnd=%v ssthresh=%v", u.cwnd, u.ssthresh)
	}
	if u.srtt != 200*time.Millisecond {
		t.Fatalf("AIMD srtt not re-seeded after aging: %v", u.srtt)
	}
	// Fresh samples keep lastRTTAt moving in AIMD mode.
	later := now.Add(time.Second)
	u.ccSampleLocked(100*time.Millisecond, 0, later)
	if !u.lastRTTAt.Equal(later) {
		t.Fatalf("AIMD lastRTTAt stale: %v", u.lastRTTAt)
	}
}

// A parked RST keeps its incarnation: after sid reuse the
// writer-side stale check drops it instead of killing the new
// attempt. Same for a queued SYN and WIN credit.
func TestParkedRSTStaleAfterReuse(t *testing.T) {
	trunk := &muxTrunk{
		streams: map[uint32]*muxStream{},
		control: make(chan ctrlItem, controlQueueCap),
		wake:    make(chan struct{}, 1),
	}
	old := &muxStream{id: 7, trunk: trunk, changed: make(chan struct{})}
	trunk.streams[7] = old
	// Fill the control queue so the RST parks.
	for len(trunk.control) < controlQueueCap {
		trunk.control <- ctrlItem{frame: muxFrame(0, muxUDPDG, 0, []byte{1})}
	}
	trunk.sendRSTFor(old)
	parked := trunk.takePendingRSTs(rstPendingCap)
	if len(parked) != 1 || parked[0].stream != old {
		t.Fatalf("parked RST identity lost: %+v", parked)
	}
	// Sid reused by a new attempt: parked RST is stale.
	trunk.streams[7] = &muxStream{id: 7, trunk: trunk, changed: make(chan struct{})}
	if !trunk.ctrlStale(parked[0]) {
		t.Fatal("parked RST not stale after sid reuse")
	}
	// Unknown-sid RST records absence; reuse makes it stale.
	absent := ctrlItem{frame: muxFrame(9, muxRST, 0, nil), absent: true}
	if trunk.ctrlStale(absent) {
		t.Fatal("absent RST stale with no stream")
	}
	trunk.streams[9] = &muxStream{id: 9, trunk: trunk, changed: make(chan struct{})}
	if !trunk.ctrlStale(absent) {
		t.Fatal("absent RST not stale after sid reuse")
	}
	// Queued SYN/WIN for the old incarnation are stale too.
	syn := ctrlItem{frame: muxFrame(7, muxSYN, 0, nil), stream: old}
	win := ctrlItem{frame: muxFrame(7, muxWIN, 0, []byte{0, 0, 0, 1}), stream: old}
	if !trunk.ctrlStale(syn) || !trunk.ctrlStale(win) {
		t.Fatal("stale SYN/WIN not detected")
	}
	// WIN credit does not merge across incarnations.
	trunk.winPending = map[uint32]winEntry{}
	trunk.sendWINFor(7, 1000, old)
	trunk.sendWINFor(7, 2000, trunk.streams[7])
	if got := trunk.winPending[7]; got.credit != 2000 || got.stream != trunk.streams[7] {
		t.Fatalf("WIN credit merged across incarnations: %+v", got)
	}
}
