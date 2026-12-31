package main

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Reservation tokens release exactly once under concurrent
// kill/reclaim/autotune-style access and cannot steal another
// stream's reservation.
func TestReservationTokenExactlyOnce(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	if !trunk.reserveAdmission(muxInitWindow, minOutReserve) {
		t.Fatal("other reservation refused")
	}
	defer trunk.releaseAdmission(muxInitWindow, minOutReserve)
	tok := newAdmissionReservation(trunk)
	if !tok.add(minInitialWin, minOutReserve) {
		t.Fatal("token reservation refused")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			switch n % 4 {
			case 0:
				tok.release()
			case 1:
				tok.shrink(0, 0)
			case 2:
				tok.add(1024, 0)
			default:
				tok.amounts()
			}
		}(i)
	}
	wg.Wait()
	tok.release()
	granted, out := trunk.grantedWin.Load(), trunk.outReserved.Load()
	if granted != muxInitWindow || out != minOutReserve {
		t.Fatalf("token stole/leaked: granted=%d out=%d", granted, out)
	}
	if tok.add(1, 0) {
		t.Fatal("released token reserved again")
	}
}

// Migration moves reservations, queued ownership, and active
// demand atomically; destination refusal rolls back completely.
func TestMigrationAdmissionAtomic(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	srcIP := netip.MustParseAddr("198.51.100.1")
	dstIP := netip.MustParseAddr("198.51.100.2")
	trunk.clientIP = srcIP
	trunk.initIPAccounting(srcIP)
	defer trunk.releaseIPQueuedRef()
	tok := newAdmissionReservation(trunk)
	if !tok.add(muxInitWindow, minOutReserve) {
		t.Fatal("reservation refused")
	}
	s := &muxStream{id: 1, trunk: trunk, inQ: newInboundQueue(muxInitWindow),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: muxInitWindow, outReserved: minOutReserve,
		reservation: tok, winCounted: true}
	s.outQ.capBytes = minOutReserve
	s.inQ.owner = trunk.owner()
	s.outQ.owner = trunk.owner()
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer func() { tok.release(); s.outQ.drain() }()

	// Fill destination queued budget so migration must refuse.
	dst := acquireIPEntry(dstIP)
	dst.bytes.Store(perIPQueuedCap + 1)
	if trunk.setClientIP(dstIP) {
		t.Fatal("migration admitted past destination queued cap")
	}
	dst.bytes.Store(0)
	if trunk.ipEntry == dst || trunk.clientIP != srcIP {
		t.Fatal("refused migration moved state")
	}
	releaseIPQueued(dstIP)

	// Concurrent top-ups during migration: totals land on
	// exactly one side, never split or doubled.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				tok.add(1024, 0)
				tok.shrink(muxInitWindow, minOutReserve)
			}
		}()
	}
	if !trunk.setClientIP(dstIP) {
		t.Fatal("migration refused with room")
	}
	wg.Wait()
	tok.shrink(muxInitWindow, minOutReserve)
	admissionMu.Lock()
	dstEntry := trunk.ipEntry
	dstGranted, dstActive := dstEntry.winReserved, dstEntry.activeReservations
	admissionMu.Unlock()
	if trunk.clientIP != dstIP || dstGranted != muxInitWindow ||
		dstActive != 1 {
		t.Fatalf("migration totals wrong: ip=%s granted=%d active=%d",
			trunk.clientIP, dstGranted, dstActive)
	}
	if s.inQ.owner == nil || s.outQ.owner == nil ||
		s.inQ.owner.ip != &dstEntry.bytes ||
		s.outQ.owner.ip != &dstEntry.bytes {
		t.Fatal("queue owners not transferred")
	}
}

// Fair share divides across sequential streams and cross-trunk
// demand; autotune cannot take the whole budget while others
// are pending.
func TestFairShareSequentialCrossTrunk(t *testing.T) {
	trunkA, _ := regateWriter(t, 0)
	trunkA.streams = map[uint32]*muxStream{}
	trunkA.pending = map[uint32]*muxPending{}
	trunkB, _ := regateWriter(t, 0)
	trunkB.streams = map[uint32]*muxStream{}
	trunkB.pending = map[uint32]*muxPending{}
	sharedIP := netip.MustParseAddr("198.51.100.3")
	trunkA.clientIP = sharedIP
	trunkA.initIPAccounting(sharedIP)
	trunkB.clientIP = sharedIP
	trunkB.initIPAccounting(sharedIP)
	defer trunkA.releaseIPQueuedRef()
	defer trunkB.releaseIPQueuedRef()

	win1, _ := trunkA.fairShareWindows()
	var toks []*admissionReservation
	for i := 0; i < 32; i++ {
		tok := newAdmissionReservation(trunkB)
		if !tok.add(minInitialWin, minOutReserve) {
			t.Fatalf("pending reservation %d refused", i)
		}
		toks = append(toks, tok)
	}
	defer func() {
		for _, tok := range toks {
			tok.release()
		}
	}()
	win2, _ := trunkA.fairShareWindows()
	if win2 >= win1 {
		t.Fatalf("cross-trunk demand ignored: %d -> %d", win1, win2)
	}
	if cap := trunkA.fairWindowCap(0); cap > ipWinBudget/32 {
		t.Fatalf("autotune cap %d ignores pending demand", cap)
	}
}

// Essential control bypasses spacing, overflow sheds to retry
// instead of killing the session, and stale incarnations drop.
func TestWriterEssentialShedStaleBypass(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	// Fill control queue with droppable frames.
	for i := 0; i < controlQueueCap; i++ {
		w.control = append(w.control, controlFrame{
			frame: muxEncode(0, muxPONG, 0, make([]byte, 8)), droppable: true})
	}
	dead := &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	if w.enqueueControlFor(muxEncode(7, muxRST, 0, nil), false, dead, nil) {
		// Evicting a droppable frame to fit is also fine.
	} else if len(w.essentialRetry) != 1 {
		t.Fatal("essential overflow neither queued nor shed to retry")
	}
	select {
	case <-trunk.dead:
		t.Fatal("essential overflow killed session")
	default:
	}
	if !w.hasEssentialCtrl() {
		t.Fatal("essential state not visible for spacing bypass")
	}
	// WIN waits in essential-only gather; RST goes now.
	w.winPending[9] = 1024
	w.queues[9] = newOutQueue()
	frames := w.gatherCtrlMode(true)
	foundRST := false
	for _, f := range frames {
		if f.frame[4] == muxWIN {
			t.Fatal("WIN rode essential bypass")
		}
		if f.frame[4] == muxRST {
			foundRST = true
		}
	}
	if !foundRST {
		t.Fatal("RST did not bypass spacing")
	}
	// Stale RST for a reused sid is dropped, never delivered.
	old := &muxStream{id: 8, trunk: trunk, dead: make(chan struct{})}
	w.enqueueControlFor(muxEncode(8, muxRST, 0, nil), false, old, nil)
	trunk.streams[8] = &muxStream{id: 8, trunk: trunk, dead: make(chan struct{})}
	frames = w.gatherCtrlMode(true)
	for _, f := range frames {
		if len(f.frame) >= 8 && f.frame[4] == muxRST &&
			f.frame[3] == 8 {
			t.Fatal("stale RST delivered to reused sid")
		}
	}
}

// Shed WIN never flushes ahead of a held SYNACK, and actor
// essential retry drops stale RST after sid reuse.
func TestShedSynackOrderingAndStaleRST(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	q := newOutQueue()
	defer q.drain()
	trunk.writer.register(3, q)
	s.shedWin = map[uint32]shedWinEntry{3: {queue: q, credit: 4096}}
	s.essentialRetry = map[essentialKey]essentialRetryEntry{
		{sid: 3, typ: muxSYNACK}: {frame: muxEncode(3, muxSYNACK, 0,
			[]byte{0, 16, 0, 0}), queue: q, first: time.Now()},
	}
	s.flushShedWin()
	if len(s.shedWin) != 1 {
		t.Fatal("WIN flushed ahead of held SYNACK")
	}
	trunk.writer.mu.Lock()
	win := trunk.writer.winPending[3]
	trunk.writer.mu.Unlock()
	if win != 0 {
		t.Fatal("WIN credited ahead of SYNACK")
	}

	// Stale actor RST: noted with no live incarnation, then
	// sid reused; flush must drop it.
	s.urgentPkts, s.urgentByt = 0, 0
	s.noteEssentialRetry(muxEncode(4, muxRST, 0, nil))
	trunk.streams[4] = &muxStream{id: 4, trunk: trunk,
		dead: make(chan struct{})}
	s.flushEssentialRetry()
	if _, ok := s.essentialRetry[essentialKey{sid: 4, typ: muxRST}]; ok {
		t.Fatal("stale RST kept for reused sid")
	}
}

// Outbound cap reclaimed under pressure regrows with activity.
func TestOutboundRegrow(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	tok := newAdmissionReservation(trunk)
	if !tok.add(minInitialWin, minOutReserve) {
		t.Fatal("reservation refused")
	}
	defer tok.release()
	s := &muxStream{id: 1, trunk: trunk, inQ: newInboundQueue(minInitialWin),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: minInitialWin, outReserved: minOutReserve,
		reservation: tok, winCounted: true}
	s.outQ.capBytes = minOutReserve
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()
	s.outQ.mu.Lock()
	s.outQ.bytes = minOutReserve
	s.outQ.mu.Unlock()
	s.maybeGrowOutbound()
	if s.outReserved <= minOutReserve || s.outQ.capBytes <= minOutReserve {
		t.Fatalf("outbound did not regrow: reserved=%d cap=%d",
			s.outReserved, s.outQ.capBytes)
	}
	win, out, _ := tok.amounts()
	if win != minInitialWin || out != s.outReserved {
		t.Fatalf("token mirror mismatch win=%d out=%d", win, out)
	}
}
