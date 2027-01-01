package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// HIGH: echoTs must tie to a sent+acked packet; fabricated echoes
// (near-zero or inflated) and Karn cases produce no RTT sample.
func TestAckEchoBoundToSentPacket(t *testing.T) {
	mk := func(retries int) *udpSession {
		return &udpSession{
			cwnd: 1 << 20, ssthresh: 2 << 20, srtt: 50 * time.Millisecond,
			rttvar: 10 * time.Millisecond, rto: time.Second,
			nextSeq: 2, maxSentSeq: 1, lastAckNext: 1, inflight: 1200,
			unacked: map[uint64]*udpPkt{1: {seq: 1, data: make([]byte, 1200),
				sendTs: 111, sentAt: time.Now().Add(-100 * time.Millisecond),
				retries: retries}},
		}
	}
	// Fabricated echo = now: no sample, srtt/minRTT untouched.
	s := mk(0)
	s.onAck(2, 0, 2<<20, uint32(time.Now().UnixMilli()))
	if s.srtt != 50*time.Millisecond || s.minRTT != 0 {
		t.Fatalf("fabricated echo moved RTT state: srtt=%v minRTT=%v", s.srtt, s.minRTT)
	}
	// Genuine echo: sample is the packet's local age (~100ms).
	s = mk(0)
	s.onAck(2, 0, 2<<20, 111)
	if s.srtt <= 50*time.Millisecond {
		t.Fatalf("genuine echo produced no sample: srtt=%v", s.srtt)
	}
	// Karn: acked packet was retransmitted, no sample.
	s = mk(1)
	s.onAck(2, 0, 2<<20, 111)
	if s.srtt != 50*time.Millisecond {
		t.Fatalf("Karn violated: srtt=%v", s.srtt)
	}
}

// HIGH: an ACK must not delete never-sent urgent packets queued
// behind an amplification/global drop.
func TestAckCannotDeleteUnsentUrgent(t *testing.T) {
	s := &udpSession{
		cwnd: 1 << 20, ssthresh: 2 << 20, nextSeq: 6, maxSentSeq: 3,
		lastAckNext: 1, inflight: 28, urgentPkts: 1, urgentByt: 28,
		unacked: map[uint64]*udpPkt{
			5: {seq: 5, data: make([]byte, 28), urgent: true}, // never sent
		},
	}
	// Cumulative ACK past the unsent seq, plus SACK bits.
	s.onAck(6, ^uint64(0), 2<<20, 0)
	if s.unacked[5] == nil {
		t.Fatal("ACK deleted never-sent urgent packet")
	}
	if s.urgentPkts != 1 || s.urgentByt != 28 {
		t.Fatalf("urgent accounting released for unsent packet: %d/%d",
			s.urgentPkts, s.urgentByt)
	}
	if s.lastAckNext > 4 {
		t.Fatalf("ackNext not clamped to sent: lastAckNext=%d", s.lastAckNext)
	}
}

func regateWriter(t *testing.T, rateHint int64) (*muxTrunk, *muxWriter) {
	t.Helper()
	trunk := &muxTrunk{dead: make(chan struct{}), udpOut: make(chan muxCtrlChunk)}
	trunk.rateHint.Store(rateHint)
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	return trunk, w
}

func addBulk(t *testing.T, trunk *muxTrunk, w *muxWriter, sid uint32, frames int) {
	t.Helper()
	q := newOutQueue()
	for i := 0; i < frames; i++ {
		q.enqueue(outItem{frame: muxEncode(sid, muxDATA, 0, make([]byte, 4000)), data: 4000},
			trunk.dead, trunk.dead)
	}
	w.register(sid, q)
	t.Cleanup(q.drain)
}

// HIGH: sustained small control/WIN against a 2KiB rate-sized batch
// must leave guaranteed room for stream data in every gather.
func TestControlShareLeavesDataRoom(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000
	addBulk(t, trunk, w, 99, 20)
	for i := 0; i < 60; i++ {
		w.control = append(w.control, controlFrame{
			frame: muxEncode(uint32(i+1), muxRST, 0, nil)})
	}
	for sid := uint32(1); sid <= 30; sid++ {
		w.winPending[sid] = 4096
		// WINs only gather for registered streams.
		q := newOutQueue()
		w.register(sid, q)
		t.Cleanup(q.drain)
	}
	for gather := 0; gather < 3; gather++ {
		frames := w.gather()
		dataBytes, ctrlBytes := 0, 0
		for _, f := range frames {
			if f.frame[4] == muxDATA {
				dataBytes += frameWireLen(f.frame)
			} else {
				ctrlBytes += frameWireLen(f.frame)
			}
		}
		if dataBytes == 0 {
			t.Fatalf("gather %d: control/WIN starved data (ctrl=%d)", gather, ctrlBytes)
		}
		if ctrlBytes > 2000 {
			t.Fatalf("gather %d: control/WIN took %d of 2000 batch", gather, ctrlBytes)
		}
	}
}

// HIGH: oversize interactive frames must not refill the priority
// lane ahead of bulk DRR on a small batch.
func TestSmallLaneOversizeDoesNotStarveBulk(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000
	addBulk(t, trunk, w, 99, 20)
	for sid := uint32(1); sid <= 20; sid++ {
		q := newOutQueue()
		// One 4000-byte frame: small queue, oversize for the lane.
		q.enqueue(outItem{frame: muxEncode(sid, muxDATA, 0, make([]byte, 4000)), data: 4000},
			trunk.dead, trunk.dead)
		w.register(sid, q)
		t.Cleanup(q.drain)
	}
	bulkServed := false
	for gather := 0; gather < 3 && !bulkServed; gather++ {
		for _, f := range w.gather() {
			if binary.BigEndian.Uint32(f.frame[0:4]) == 99 {
				bulkServed = true
			}
		}
	}
	if !bulkServed {
		t.Fatal("small lane starved bulk across gathers")
	}
}

// MED: urgent overflow sheds WIN/PONG and essential frames
// instead of closing; ACK-withholding is not a kill switch.
func TestUrgentOverflowShedsDroppable(t *testing.T) {
	s, _ := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentPkts = urgentMaxPkts
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrl(ctrlPayload(win)[24:])
	select {
	case <-s.done:
		t.Fatal("WIN overflow closed session instead of shedding")
	default:
	}
	if len(s.unacked) != 0 {
		t.Fatal("shed WIN still queued")
	}
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	select {
	case <-s.done:
		t.Fatal("essential urgent overflow closed session instead of shedding")
	default:
	}
	if len(s.unacked) != 0 {
		t.Fatal("shed essential frame still queued")
	}
}

// The estimate is bounded by what delivery proved: a batch
// seeds at its delivered wire bytes over its delivery
// interval and never above the configured ceiling, however
// bunched the ACKs arrive. A peer can only ack bytes that
// were sent, so the sample cannot outrun the flight.
func TestEstRateGrowthBounded(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := bbrTestSession()
	// A minimum window acked one baseline after sending
	// seeds at window/RTT, not at ceiling.
	bbrAckChunk(s, ccMinInflight, 1<<20)
	if s.estRate > 60_000 {
		t.Fatalf("seed estimate %v above delivered rate", s.estRate)
	}
	// Bunched ACKs of a larger flight sample the flight over
	// its interval, still bounded by the ceiling.
	bbrAckChunk(s, 256<<10, 1<<20)
	if ceiling := cfg.udpMbps * 1e6 / 8; s.estRate > ceiling {
		t.Fatalf("estimate %v above ceiling %v", s.estRate, ceiling)
	}
	want := float64(256<<10) * udpMaxDatagram / udpDataMax / 0.1
	if s.estRate > want*1.1 {
		t.Fatalf("estimate %v above delivered bound %v", s.estRate, want)
	}
}

// MED: tuner shrinks after sustained low windows, not on one idle.
func TestTrunkBufTunerShrink(t *testing.T) {
	var tuner trunkBufTuner
	tuner.write.level = 256 << 10
	for i := 0; i < 3; i++ {
		tuner.write.start = time.Now().Add(-time.Second)
		tuner.observe(nil, 50_000, true)
		if tuner.write.level != 256<<10 {
			t.Fatalf("shrank after %d low windows", i+1)
		}
	}
	tuner.write.start = time.Now().Add(-time.Second)
	tuner.observe(nil, 50_000, true)
	if tuner.write.level != 128<<10 {
		t.Fatalf("shrink after sustained low: level=%d, want one level down",
			tuner.write.level)
	}
	// Sustained low over simulated time reaches the
	// floor: a level proven within the last few
	// seconds holds its shrink hysteresis, so the
	// windows must advance past it, as real windows
	// do, rather than arriving at one instant.
	simNow := time.Now()
	for i := 0; i < 200 && tuner.write.level > 16<<10; i++ {
		simNow = simNow.Add(time.Second)
		tuner.write.start = simNow.Add(-time.Second)
		tuner.observeAt(nil, 50_000, true, simNow, 0)
	}
	if tuner.write.level != 16<<10 {
		t.Fatalf("sustained low never reached floor: level=%d",
			tuner.write.level)
	}
}

// Post-idle, delay mode retains the bandwidth estimate for
// pacing but expires the baseline and probe-caps inflight
// until a fresh sample; AIMD discounts the estimate and
// clamps the window as before.
func TestPostIdleCCAging(t *testing.T) {
	oldDelay := cfg.udpCCDelay
	cfg.udpCCDelay = true
	defer func() { cfg.udpCCDelay = oldDelay }()
	s := &udpSession{
		estRate: 40_000_000, minRTT: time.Millisecond,
		minRTTAt: time.Now(), lastRTTAt: time.Now().Add(-time.Minute),
		cwnd: 4 << 20, ssthresh: 4 << 20,
	}
	s.ageCCOnIdle(time.Now())
	if s.estRate != 40_000_000 {
		t.Fatalf("retained estimate moved: %v", s.estRate)
	}
	if time.Since(s.minRTTAt) <= ccMinRTTWindow {
		t.Fatal("stale minRTT baseline not aged")
	}
	if cap := s.bbrInflightCap(); cap != ccMinInflight {
		t.Fatalf("post-idle cap = %d, want probe cap %d", cap, ccMinInflight)
	}
	if s.cwnd > 64<<10 {
		t.Fatalf("post-idle cwnd not clamped: %v", s.cwnd)
	}
	// AIMD aging unchanged: estimate discounted to probe rate.
	cfg.udpCCDelay = false
	a := &udpSession{
		estRate: 40_000_000, minRTT: time.Millisecond,
		minRTTAt: time.Now(), lastRTTAt: time.Now().Add(-time.Minute),
	}
	a.ageCCOnIdle(time.Now())
	if a.estRate > 512<<10 {
		t.Fatalf("AIMD stale estimate not discounted: %v", a.estRate)
	}
}

// MED: type-11 SYN sequenced after the session FIN must not dial.
func TestMuxCtrlAfterFINNoDial(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.recvFIN = true
	s.recvFINSeq = 1
	s.expect = 2
	syn := muxEncode(7, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80})
	s.handleDatagram(udpEvent{
		pkt: sealClientDatagram(s, udpMuxCtrl, 2, ctrlPayload(syn)), addr: s.peer})
	trunk.mu.Lock()
	pending := len(trunk.pending)
	trunk.mu.Unlock()
	if pending != 0 {
		t.Fatal("SYN after FIN created a pending dial")
	}
	if len(writerControlTypes(trunk)) != 0 {
		t.Fatal("SYN after FIN queued a reply")
	}
}
