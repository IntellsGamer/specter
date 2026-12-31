package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// HIGH: a victim queue holding one maximum frame (4088 payload
// bytes, under the 4096 byte threshold) must get the bulk
// guarantee while two small streams refill the interactive
// lane every gather on a 2000-byte batch.
func TestBulkSingleFrameGuarantee(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000
	victim := newOutQueue()
	w.register(99, victim)
	t.Cleanup(victim.drain)
	for sid := uint32(1); sid <= 2; sid++ {
		q := newOutQueue()
		w.register(sid, q)
		t.Cleanup(q.drain)
	}
	for gather := 0; gather < 5; gather++ {
		victim.enqueue(outItem{
			frame: muxEncode(99, muxDATA, 0, make([]byte, 4088)), data: 4088,
		}, trunk.dead, trunk.dead)
		for sid := uint32(1); sid <= 2; sid++ {
			w.queues[sid].enqueue(outItem{
				frame: muxEncode(sid, muxDATA, 0, make([]byte, 300)), data: 300,
			}, trunk.dead, trunk.dead)
		}
		served := false
		total := 0
		for _, f := range w.gather() {
			total += frameWireLen(f.frame)
			if binary.BigEndian.Uint32(f.frame[0:4]) == 99 && f.frame[4] == muxDATA {
				served = true
			}
		}
		if !served {
			t.Fatalf("gather %d: single-frame victim starved by small refill", gather)
		}
		if total > 2000+maxFrameWireLen {
			t.Fatalf("gather %d: total %d exceeds batch+one-frame bound", gather, total)
		}
	}
}

// Essential urgent control is reserve-gated and duplicates
// coalesce; ACK-withholding overflow sheds instead of closing
// the session.
func TestEssentialUrgentBoundedNoKill(t *testing.T) {
	s, _ := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	if len(s.unacked) != 1 {
		t.Fatal("first essential RST not queued")
	}
	// Duplicate of the unacked RST coalesces.
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	if len(s.unacked) != 1 {
		t.Fatal("duplicate essential RST queued again")
	}
	// Below the reserve gate essential frames shed,
	// session lives.
	s.urgentTokens = -urgentMaxByt
	rst4 := muxEncode(4, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst4)[24:])
	if len(s.unacked) != 1 {
		t.Fatal("essential RST queued below reserve gate")
	}
	if s.closedFlag.Load() {
		t.Fatal("essential shed closed the session")
	}
	// Unacked overflow sheds instead of closing.
	s.urgentTokens = urgentMaxByt
	s.urgentPkts = urgentMaxPkts
	rst5 := muxEncode(5, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst5)[24:])
	if s.closedFlag.Load() {
		t.Fatal("urgent overflow closed the session")
	}
}

// MED: initial windows are admitted against the outstanding
// budget: fair-share windows sum to the budget and no more.
func TestInitialWindowAdmission(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	total := int64(0)
	admitted := 0
	for i := 0; i < 64; i++ {
		win, ok := trunk.admitInitialWindow()
		if !ok {
			break
		}
		admitted++
		total += win
		if win > muxInitWindow {
			t.Fatalf("initial window %d exceeds cap", win)
		}
	}
	defer trunk.releaseAdmission(total, 0)
	if total > autotuneWinBudget {
		t.Fatalf("admitted windows sum %d past budget %d", total, autotuneWinBudget)
	}
	// Growth stops at the future-minimum headroom, then
	// minimum admissions consume it: more than the old 16
	// fair-share windows fit, and the 17th stream is not
	// refused while headroom remains.
	if admitted <= 16 {
		t.Fatalf("admitted %d windows, want >16 with headroom", admitted)
	}
	if _, ok := trunk.admitInitialWindow(); ok {
		t.Fatal("admission succeeded with budget exhausted")
	}
	// Releasing one window admits a replacement.
	trunk.releaseAdmission(muxInitWindow, 0)
	total -= muxInitWindow
	win, ok := trunk.admitInitialWindow()
	if !ok || win <= 0 || win > muxInitWindow {
		t.Fatalf("readmission win=%d ok=%v", win, ok)
	}
	total += win
}

// MED: queued charge follows streams across migration: bytes
// queued before the move and reserves after it charge the new
// address, not the old.
func TestIPQueuedMigrationTransfer(t *testing.T) {
	oldIP := netip.MustParseAddr("127.0.0.91")
	newIP := netip.MustParseAddr("127.0.0.92")
	trunk, w := regateWriter(t, 0)
	trunk.clientIP = oldIP
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	trunk.ipQueued = acquireIPQueued(oldIP)
	trunk.ipQueuedPtr.Store(trunk.ipQueued)
	defer trunk.releaseIPQueuedRef()
	defer sweepIPQueued()

	q := newOutQueue()
	q.owner = trunk.owner()
	w.register(1, q)
	defer q.drain()
	stream := &muxStream{id: 1, trunk: trunk, inQ: newInboundQueue(1 << 20), outQ: q}
	stream.inQ.owner = trunk.owner()
	trunk.streams[1] = stream
	if !q.enqueue(outItem{frame: muxEncode(1, muxDATA, 0, make([]byte, 1000)), data: 1000},
		trunk.dead, trunk.dead) {
		t.Fatal("enqueue failed")
	}
	oldPtr := trunk.ipQueued
	if oldPtr.Load() != 1000 {
		t.Fatalf("old counter=%d, want 1000", oldPtr.Load())
	}
	trunk.setClientIP(newIP)
	if oldPtr.Load() != 0 {
		t.Fatalf("old counter kept %d after migration", oldPtr.Load())
	}
	if trunk.ipQueued.Load() != 1000 {
		t.Fatalf("new counter=%d, want transferred 1000", trunk.ipQueued.Load())
	}
	// Later reserves on the pre-migration queue charge the new
	// address; releases drain it, not the old.
	if !q.enqueue(outItem{frame: muxEncode(1, muxDATA, 0, make([]byte, 500)), data: 500},
		trunk.dead, trunk.dead) {
		t.Fatal("post-migration enqueue failed")
	}
	if trunk.ipQueued.Load() != 1500 || oldPtr.Load() != 0 {
		t.Fatalf("post-migration charge new=%d old=%d",
			trunk.ipQueued.Load(), oldPtr.Load())
	}
	q.drain()
	if trunk.ipQueued.Load() != 0 {
		t.Fatalf("new counter=%d after drain", trunk.ipQueued.Load())
	}
}

// MED: shed WIN credit is not re-granted to a reused sid's new
// incarnation.
func TestShedWinStaleIncarnation(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	q := newOutQueue()
	trunk.writer.register(3, q)
	s.urgentPkts = urgentMaxPkts
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrl(ctrlPayload(win)[24:])
	if s.shedWin[3].credit != 65536 {
		t.Fatal("shed WIN credit not held")
	}
	// Stream dies, sid reused by a new queue.
	trunk.writer.unregister(3, q)
	q.drain()
	q2 := newOutQueue()
	trunk.writer.register(3, q2)
	defer q2.drain()
	s.urgentPkts = 0
	s.flushShedWin()
	if trunk.writer.winPending[3] != 0 {
		t.Fatal("stale shed WIN credit granted to new incarnation")
	}
}

// MED: post-idle aging clamps ssthresh and floors srtt.
func TestPostIdleSsthreshSrttAging(t *testing.T) {
	s := &udpSession{
		cwnd: 4 << 20, ssthresh: 2 << 20, srtt: time.Millisecond,
		rttvar:    5 * time.Millisecond,
		lastRTTAt: time.Now().Add(-time.Minute),
	}
	s.ageCCOnIdle(time.Now())
	if s.ssthresh > 128<<10 {
		t.Fatalf("stale ssthresh not clamped: %v", s.ssthresh)
	}
	if s.srtt < 100*time.Millisecond {
		t.Fatalf("stale srtt not floored: %v", s.srtt)
	}
	if s.rttvar != 0 {
		t.Fatalf("stale rttvar not reset: %v", s.rttvar)
	}
}
