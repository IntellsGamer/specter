package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// HIGH: small streams refilling every gather, plus control/WIN
// shares filling the batch, must not starve a backlogged bulk
// queue: one bulk frame is guaranteed per gather.
func TestSmallLaneRefillBulkGuarantee(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000
	addBulk(t, trunk, w, 99, 40)
	for sid := uint32(1); sid <= 20; sid++ {
		q := newOutQueue()
		w.register(sid, q)
		t.Cleanup(q.drain)
	}
	for gather := 0; gather < 5; gather++ {
		// Refill the interactive lane and control/WIN shares.
		for sid := uint32(1); sid <= 20; sid++ {
			q := w.queues[sid]
			q.enqueue(outItem{frame: muxEncode(sid, muxDATA, 0, make([]byte, 200)), data: 200},
				trunk.dead, trunk.dead)
			w.winPending[sid] = 4096
		}
		for i := 0; i < 20; i++ {
			w.control = append(w.control, controlFrame{
				frame: muxEncode(uint32(i+1), muxRST, 0, nil)})
		}
		bulk := false
		for _, f := range w.gather() {
			if binary.BigEndian.Uint32(f.frame[0:4]) == 99 && f.frame[4] == muxDATA {
				bulk = true
			}
		}
		if !bulk {
			t.Fatalf("gather %d: bulk starved by small-lane refill", gather)
		}
	}
}

// HIGH: gatherCtrl while data is pending is bounded to half a
// batch, leaving the rest queued instead of taking the wire.
func TestGatherCtrlBoundedShare(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	trunk.rateHint.Store(40_000) // batchCap 2000, ctrl gather 1000
	q := newOutQueue()
	trunk.writer.register(1, q)
	defer q.drain()
	for i := 0; i < 60; i++ {
		trunk.writer.enqueueControl(muxEncode(uint32(i+2), muxRST, 0, nil), false)
	}
	for sid := uint32(1); sid <= 30; sid++ {
		qq := newOutQueue()
		trunk.writer.register(sid, qq)
		defer qq.drain()
		trunk.writer.winPending[sid] = 4096
	}
	frames := trunk.writer.gatherCtrl()
	total := 0
	for _, f := range frames {
		total += frameWireLen(f.frame)
	}
	if total > 1000 {
		t.Fatalf("gatherCtrl took %d wire bytes of a 2000 batch", total)
	}
	if len(trunk.writer.control) == 0 && len(trunk.writer.winPending) == 0 {
		t.Fatal("gatherCtrl drained everything; bound not applied")
	}
}

// MED: a large datagram frame at the control head must not block
// essential frames behind it.
func TestControlDGBypassEssential(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000, ctrl share 1000
	addBulk(t, trunk, w, 99, 5)
	dg := muxEncode(0, muxUDPDG, 0, make([]byte, 1500))
	w.control = append(w.control,
		controlFrame{frame: dg, droppable: true},
		controlFrame{frame: muxEncode(7, muxRST, 0, nil)},
	)
	rst := false
	for _, f := range w.gather() {
		if f.frame[4] == muxRST {
			rst = true
		}
		if f.frame[4] == muxUDPDG {
			t.Fatal("oversize DG took the batch ahead of RST")
		}
	}
	if !rst {
		t.Fatal("RST blocked behind large DG frame")
	}
	if len(w.control) != 1 || w.control[0].frame[4] != muxUDPDG {
		t.Fatal("DG frame not left queued")
	}
}

// MED: WIN credit shed at the urgent bound is held and re-granted
// once urgent volume drains, not lost.
func TestShedWinCreditRequeued(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	s.urgentPkts = urgentMaxPkts
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}) // 65536 credit
	s.queueMuxCtrl(ctrlPayload(win)[24:])
	if s.shedWin[3].credit != 65536 {
		t.Fatalf("shed WIN credit not held: %v", s.shedWin)
	}
	// Still at the bound: no re-grant yet.
	s.flushShedWin()
	if trunk.writer.winPending[3] != 0 {
		t.Fatal("shed WIN re-granted while urgent still full")
	}
	s.urgentPkts = 0
	s.flushShedWin()
	if trunk.writer.winPending[3] != 65536 {
		t.Fatalf("shed WIN credit not re-granted: %v", trunk.writer.winPending)
	}
	if len(s.shedWin) != 0 {
		t.Fatal("shed WIN map not cleared after re-grant")
	}
}

// Droppable urgent traffic is rate-bounded per pass, not
// only by unacked volume; essential control sheds to retry
// below its reserve gate and queues after refill.
func TestUrgentRateBucketShedsDroppable(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrl(ctrlPayload(win)[24:])
	if len(s.unacked) != 0 {
		t.Fatal("WIN queued past the urgent rate bound")
	}
	if s.shedWin[3].credit != 65536 {
		t.Fatal("rate-shed WIN credit not held for re-grant")
	}
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	if len(s.unacked) != 0 || len(s.essentialRetry) != 1 {
		t.Fatal("essential RST queued below its reserve gate")
	}
	s.urgentLast = time.Now().Add(-5 * time.Second)
	s.flushEssentialRetry()
	if len(s.unacked) != 1 {
		t.Fatal("essential RST blocked after refill")
	}
}

// MED: autotune growth is reserved against the trunk's total
// outstanding window, so sibling streams cannot over-promise
// credit past the queued budget.
func TestAutotuneOutstandingBudget(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	// Growth below charges global admission counters.
	t.Cleanup(func() { trunk.releaseAdmission(512<<10, 0) })
	mkStream := func(sid uint32) *muxStream {
		s := &muxStream{
			id: sid, trunk: trunk, inQ: newInboundQueue(muxInitWindow),
			outQ: newOutQueue(), dead: make(chan struct{}),
			targetWin: muxInitWindow, grantPending: muxInitWindow,
			receivedSince: muxInitWindow, lastAutotune: time.Now().Add(-time.Second),
		}
		w.register(sid, s.outQ)
		t.Cleanup(s.outQ.drain)
		return s
	}
	// Budget exhausted by sibling windows: no growth.
	trunk.grantedWin.Store(autotuneWinBudget)
	s := mkStream(1)
	s.maybeGrant(true)
	if s.targetWin != muxInitWindow {
		t.Fatalf("autotune grew past outstanding budget: %d", s.targetWin)
	}
	// Half a window of growth-usable budget left (inside
	// the future-minimum headroom does not count): growth
	// limited to it.
	usable := int64(autotuneWinBudget) - 32*minInitialWin
	trunk.grantedWin.Store(usable - (512 << 10))
	s2 := mkStream(2)
	s2.maybeGrant(true)
	if s2.targetWin != muxInitWindow+(512<<10) {
		t.Fatalf("autotune growth not limited to budget: %d", s2.targetWin)
	}
	if trunk.grantedWin.Load() != usable {
		t.Fatalf("grantedWin=%d, want usable budget %d",
			trunk.grantedWin.Load(), usable)
	}
}

// MED: a claimed ackNext jumping an unsent hole (urgent packet
// sent past it) must not poison cumulative ACK state.
func TestAckNextContiguousTransmitted(t *testing.T) {
	s := &udpSession{
		cwnd: 1 << 20, ssthresh: 2 << 20, nextSeq: 4, maxSentSeq: 3,
		lastAckNext: 1, inflight: 1228, urgentPkts: 1, urgentByt: 28,
		unacked: map[uint64]*udpPkt{
			2: {seq: 2, data: make([]byte, 1200)}, // unsent hole
			3: {seq: 3, data: make([]byte, 28), urgent: true,
				sentAt: time.Now()},
		},
	}
	s.onAck(4, 0, 2<<20, 0)
	if s.lastAckNext != 2 {
		t.Fatalf("ackNext poisoned past unsent hole: %d", s.lastAckNext)
	}
	if s.unacked[2] == nil {
		t.Fatal("unsent hole deleted by claimed ACK")
	}
	if s.unacked[3] != nil {
		t.Fatal("transmitted urgent packet not retired")
	}
	// Hole finally sent; the genuine ACK advances fully.
	s.markSent(s.unacked[2], time.Now())
	s.onAck(4, 0, 2<<20, 0)
	if s.lastAckNext != 4 {
		t.Fatalf("genuine ACK did not advance: %d", s.lastAckNext)
	}
}

// MED: ipQueued entries do not leak when bytes drain after the
// reference is released, and migration after kill acquires none.
func TestIPQueuedNoLeak(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.99")
	ptr := acquireIPQueued(ip)
	owner := &queuedOwner{ip: ptr}
	if !reserveQueued(owner, 1000) {
		t.Fatal("reserve failed")
	}
	releaseIPQueued(ip)
	ipQueuedMu.Lock()
	_, present := ipQueuedMap[ipKey(ip)]
	ipQueuedMu.Unlock()
	if !present {
		t.Fatal("entry dropped while bytes still queued")
	}
	releaseQueued(owner, 1000)
	ipQueuedMu.Lock()
	_, present = ipQueuedMap[ipKey(ip)]
	ipQueuedMu.Unlock()
	if present {
		t.Fatal("ipQueued entry leaked after drain")
	}

	trunk := &muxTrunk{clientIP: netip.MustParseAddr("127.0.0.98")}
	trunk.ipQueued = acquireIPQueued(trunk.clientIP)
	trunk.releaseIPQueuedRef()
	trunk.setClientIP(netip.MustParseAddr("127.0.0.97"))
	if trunk.ipQueued != nil {
		t.Fatal("migration after kill acquired a new ipQueued counter")
	}
	ipQueuedMu.Lock()
	_, present = ipQueuedMap[ipKey(netip.MustParseAddr("127.0.0.97"))]
	ipQueuedMu.Unlock()
	if present {
		t.Fatal("post-kill migration leaked an ipQueued entry")
	}
}

// MED: alternating two captured migration triggers cannot
// re-squat the candidate slot after expiry.
func TestMigrationTriggerAlternation(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.validated = true
	addrA := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}
	addrB := &net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 10}
	trigger := func(seq uint64, addr *net.UDPAddr) {
		data := make([]byte, 24+100)
		pkt := sealClientDatagram(s, udpDATA, seq, data)
		s.handleMigration(udpEvent{pkt: pkt, addr: addr}, udpDATA, seq, pkt[25:])
	}
	expire := func() {
		s.candidateExpiry = time.Now().Add(-time.Second)
		s.lastChallenge = time.Time{}
	}
	trigger(5, addrA)
	if s.candidateAddr == nil || !s.candidateAddr.IP.Equal(addrA.IP) {
		t.Fatal("first trigger did not set candidate")
	}
	expire()
	trigger(6, addrB)
	if s.candidateAddr == nil || !s.candidateAddr.IP.Equal(addrB.IP) {
		t.Fatal("second trigger did not set candidate")
	}
	expire()
	trigger(5, addrA) // replay of A
	if s.candidateAddr != nil {
		t.Fatal("replayed trigger A re-squatted candidate")
	}
	trigger(6, addrB) // replay of B
	if s.candidateAddr != nil {
		t.Fatal("replayed trigger B re-squatted candidate")
	}
	trigger(7, addrA) // fresh datagram still works
	if s.candidateAddr == nil {
		t.Fatal("fresh trigger did not set candidate")
	}
}

// MED: post-idle aging clamps stale cwnd in both CC modes.
func TestPostIdleCwndClamp(t *testing.T) {
	s := &udpSession{
		cwnd: 4 << 20, lastRTTAt: time.Now().Add(-time.Minute),
	}
	s.ageCCOnIdle(time.Now())
	if s.cwnd != 64<<10 {
		t.Fatalf("stale cwnd not clamped: %v", s.cwnd)
	}
}
