package main

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// HIGH: pending minimums, outbound reservations, and per-IP /
// global budgets are all charged at admission; the minimum
// window fits every stream slot exactly.
func TestAdmissionReservationsAllBudgets(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	ip := netip.MustParseAddr("127.0.0.111")
	trunk.clientIP = ip
	trunk.initIPAccounting(ip)
	defer trunk.releaseIPQueuedRef()
	defer sweepIPQueued()

	globalWinBefore := globalWinReserved.Load()
	globalOutBefore := globalOutReserved.Load()
	for i := 0; i < muxMaxStreams; i++ {
		if !trunk.reserveAdmission(minInitialWin, minOutReserve) {
			t.Fatalf("minimum reservation %d refused", i)
		}
	}
	if trunk.grantedWin.Load() != autotuneWinBudget ||
		trunk.outReserved.Load() != trunkOutBudget {
		t.Fatalf("trunk reservations win=%d out=%d",
			trunk.grantedWin.Load(), trunk.outReserved.Load())
	}
	if trunk.ipEntry.winReserved != ipWinBudget {
		t.Fatalf("ip win reservation=%d, want %d",
			trunk.ipEntry.winReserved, ipWinBudget)
	}
	if globalWinReserved.Load()-globalWinBefore != autotuneWinBudget ||
		globalOutReserved.Load()-globalOutBefore != trunkOutBudget {
		t.Fatal("global reservations not charged")
	}
	if trunk.reserveAdmission(minInitialWin, minOutReserve) {
		t.Fatal("reservation past every budget admitted")
	}
	trunk.releaseAdmission(autotuneWinBudget, trunkOutBudget)
	if globalWinReserved.Load() != globalWinBefore ||
		globalOutReserved.Load() != globalOutBefore ||
		trunk.ipEntry.winReserved != 0 || trunk.ipEntry.outReserved != 0 {
		t.Fatal("reservations not fully released")
	}

	// A pending stream holds its reservation until drop, and
	// pre-SYNACK data is bounded by it.
	if !trunk.reserveAdmission(minInitialWin, minOutReserve) {
		t.Fatal("pending minimum refused")
	}
	p := &muxPending{
		id: 7, inQ: newInboundQueue(minInitialWin),
		dead:        make(chan struct{}),
		winReserved: minInitialWin, outReserved: minOutReserve,
	}
	p.inQ.owner = trunk.owner()
	trunk.pending[7] = p
	if p.inQ.push(make([]byte, minInitialWin+1), false) {
		t.Fatal("pre-SYNACK data past reserved window parked")
	}
	trunk.dropPending(p, false)
	if trunk.grantedWin.Load() != 0 || trunk.outReserved.Load() != 0 {
		t.Fatal("pending reservation not released on drop")
	}
}

// HIGH: greedy idle streams cannot block admission; idle
// charged windows shrink to the minimum immediately by
// their unused part, active streams keep theirs, and
// credit already granted stays usable through the ceiling.
func TestGreedyIdleWindowReclaim(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	old := time.Now().Add(-time.Minute)
	var streams []*muxStream
	for sid := uint32(1); sid <= 16; sid++ {
		if !trunk.reserveAdmission(muxInitWindow, minOutReserve) {
			t.Fatalf("stream %d reservation refused", sid)
		}
		out := int64(minOutReserve)
		s := &muxStream{
			id: sid, trunk: trunk, inQ: newInboundQueue(muxInitWindow),
			outQ: newOutQueue(), dead: make(chan struct{}),
			targetWin: muxInitWindow, outReserved: out, winCounted: true,
		}
		s.outQ.capBytes = int(out)
		// Earned but not yet granted; it stands until
		// withholding on the next grant judges it.
		s.grantPending = muxInitWindow - minInitialWin
		s.lastActivity.Store(old.UnixNano())
		trunk.streams[sid] = s
		w.register(sid, s.outQ)
		streams = append(streams, s)
	}
	defer func() {
		for _, s := range streams {
			trunk.releaseAdmission(s.targetWin, s.outReserved)
			s.outQ.drain()
		}
	}()
	// One active stream keeps its window. One idle stream
	// has no ungranted credit: its whole window is
	// granted and unused.
	streams[0].touch()
	streams[2].grantPending = 0
	// Budget is full: a new minimum reservation fails, then
	// reclaim frees idle windows and it fits.
	if trunk.reserveAdmission(minInitialWin, minOutReserve) {
		t.Fatal("reservation admitted past full budget")
	}
	freed := trunk.reclaimIdleWindows(time.Now())
	if freed <= 0 {
		t.Fatal("idle reclaim freed nothing")
	}
	if streams[0].targetWin != muxInitWindow {
		t.Fatal("active stream window shrunk")
	}
	if streams[1].targetWin != minInitialWin {
		t.Fatalf("idle stream window=%d, want minimum", streams[1].targetWin)
	}
	if streams[1].grantPending != muxInitWindow-minInitialWin {
		t.Fatalf("grantPending=%d, want earned credit standing",
			streams[1].grantPending)
	}
	// The ceiling decays on the clock from when the
	// stream went idle: after a minute it stands near
	// the fair share, not at the full granted window.
	if streams[2].targetWin != minInitialWin ||
		streams[2].ceilLocked() >= muxInitWindow ||
		streams[2].ceilLocked() <= minInitialWin {
		t.Fatalf("idle granted window target=%d ceiling=%d, "+
			"want minimum charged and ceiling decayed "+
			"below the granted window",
			streams[2].targetWin, streams[2].ceilLocked())
	}
	if !trunk.reserveAdmission(minInitialWin, minOutReserve) {
		t.Fatal("admission still blocked after idle reclaim")
	}
	trunk.releaseAdmission(minInitialWin, minOutReserve)
}

// MED: shed essential frames retry instead of zombifying the
// stream, and a shed SYNACK never lands on a reused sid.
func TestEssentialRetryNoZombie(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentPkts = urgentMaxPkts
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	if len(s.unacked) != 0 || len(s.essentialRetry) != 1 {
		t.Fatalf("shed RST not held for retry: unacked=%d retry=%d",
			len(s.unacked), len(s.essentialRetry))
	}
	s.urgentPkts = 0
	s.urgentTokens = urgentMaxByt
	s.flushEssentialRetry()
	if len(s.unacked) != 1 || len(s.essentialRetry) != 0 {
		t.Fatalf("essential retry not queued: unacked=%d retry=%d",
			len(s.unacked), len(s.essentialRetry))
	}

	// SYNACK incarnation guard.
	q := newOutQueue()
	trunk.writer.register(5, q)
	s.urgentPkts = urgentMaxPkts
	synack := muxEncode(5, muxSYNACK, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrl(ctrlPayload(synack)[24:])
	if len(s.essentialRetry) != 1 {
		t.Fatal("shed SYNACK not held for retry")
	}
	trunk.writer.unregister(5, q)
	q.drain()
	q2 := newOutQueue()
	trunk.writer.register(5, q2)
	defer q2.drain()
	s.urgentPkts = 0
	before := len(s.unacked)
	s.flushEssentialRetry()
	if len(s.unacked) != before || len(s.essentialRetry) != 0 {
		t.Fatal("stale SYNACK delivered to new incarnation")
	}
}

// MED: coalescing is exact-frame (incarnation-aware), not
// sid+type.
func TestEssentialCoalesceIncarnation(t *testing.T) {
	s, _ := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	synackA := muxEncode(3, muxSYNACK, 0, []byte{0, 1, 0, 0})
	s.queueMuxCtrl(ctrlPayload(synackA)[24:])
	s.queueMuxCtrl(ctrlPayload(synackA)[24:])
	if len(s.unacked) != 1 {
		t.Fatal("exact duplicate SYNACK not coalesced")
	}
	synackB := muxEncode(3, muxSYNACK, 0, []byte{0, 0, 0x40, 0})
	s.queueMuxCtrl(ctrlPayload(synackB)[24:])
	if len(s.unacked) != 2 {
		t.Fatal("new incarnation SYNACK coalesced behind old packet")
	}
}

// MED: gatherCtrl reserves shares so a SYNACK flood cannot
// starve RST and WIN.
func TestGatherCtrlShares(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000, ctrl 1000
	for sid := uint32(1); sid <= 40; sid++ {
		q := newOutQueue()
		q.enqueue(outItem{
			frame:  muxEncode(sid, muxSYNACK, 0, []byte{0, 1, 0, 0}),
			synack: true,
		}, trunk.dead, trunk.dead)
		w.register(sid, q)
		t.Cleanup(q.drain)
	}
	w.enqueueControl(muxEncode(99, muxRST, 0, nil), false)
	w.mu.Lock()
	w.winPending[1] = 65536
	w.mu.Unlock()
	frames := w.gatherCtrl()
	var synacks, rsts, wins, total int
	for _, f := range frames {
		total += frameWireLen(f.frame)
		switch f.frame[4] {
		case muxSYNACK:
			synacks++
		case muxRST:
			rsts++
		case muxWIN:
			wins++
		}
	}
	if rsts != 1 || wins != 1 {
		t.Fatalf("gatherCtrl starved RST/WIN: synack=%d rst=%d win=%d",
			synacks, rsts, wins)
	}
	if total > 1000+maxFrameWireLen {
		t.Fatalf("gatherCtrl total %d past bound", total)
	}
}

// MED: a SYNACK flood in gather cannot break the bulk
// guarantee.
func TestSynackFloodBulkGuarantee(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000
	victim := newOutQueue()
	victim.enqueue(outItem{
		frame: muxEncode(99, muxDATA, 0, make([]byte, 4088)), data: 4088,
	}, trunk.dead, trunk.dead)
	w.register(99, victim)
	t.Cleanup(victim.drain)
	for sid := uint32(1); sid <= 50; sid++ {
		q := newOutQueue()
		q.enqueue(outItem{
			frame:  muxEncode(sid, muxSYNACK, 0, []byte{0, 1, 0, 0}),
			synack: true,
		}, trunk.dead, trunk.dead)
		w.register(sid, q)
		t.Cleanup(q.drain)
	}
	served := false
	synackBytes := 0
	for _, f := range w.gather() {
		if f.frame[4] == muxSYNACK {
			synackBytes += frameWireLen(f.frame)
		}
		if binary.BigEndian.Uint32(f.frame[0:4]) == 99 && f.frame[4] == muxDATA {
			served = true
		}
	}
	if !served {
		t.Fatal("bulk victim starved by SYNACK flood")
	}
	if synackBytes > 1000+128 {
		t.Fatalf("SYNACK bytes %d past half-batch share", synackBytes)
	}
}

// MED: waited small-DATA and FIN heads get the one-frame
// guarantee.
func TestWaitedSmallAndFINGuarantee(t *testing.T) {
	for _, typ := range []byte{muxDATA, muxFIN} {
		trunk, w := regateWriter(t, 40_000) // batchCap 2000
		// Fill the batch with control and interactive refill.
		for i := 0; i < 12; i++ {
			w.enqueueControl(muxEncode(uint32(50+i), muxRST, 0, nil), false)
		}
		for sid := uint32(1); sid <= 2; sid++ {
			q := newOutQueue()
			q.enqueue(outItem{
				frame: muxEncode(sid, muxDATA, 0, make([]byte, 300)), data: 300,
			}, trunk.dead, trunk.dead)
			w.register(sid, q)
			t.Cleanup(q.drain)
		}
		victim := newOutQueue()
		data := 0
		var payload []byte
		if typ == muxDATA {
			payload = make([]byte, 300)
			data = 300
		}
		victim.enqueue(outItem{frame: muxEncode(99, typ, 0, payload), data: data},
			trunk.dead, trunk.dead)
		w.register(99, victim)
		t.Cleanup(victim.drain)
		w.waited = map[uint32]*outQueue{99: victim}
		served := false
		for _, f := range w.gather() {
			if binary.BigEndian.Uint32(f.frame[0:4]) == 99 && f.frame[4] == typ {
				served = true
			}
		}
		if !served {
			t.Fatalf("waited type %d head starved", typ)
		}
	}
}

// MED: shed-WIN map is bounded by pruning dead incarnations,
// and re-grant is incarnation-atomic.
func TestShedWinMapBound(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.shedWin = map[uint32]shedWinEntry{}
	for sid := uint32(1000); sid < 1000+muxMaxStreams; sid++ {
		s.shedWin[sid] = shedWinEntry{credit: 1, queue: newOutQueue()}
	}
	q := newOutQueue()
	trunk.writer.register(3, q)
	defer q.drain()
	s.noteShedWin(muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}), q)
	if s.shedWin[3].credit != 65536 {
		t.Fatal("live shed WIN credit lost to dead-entry map pressure")
	}
	if len(s.shedWin) > muxMaxStreams {
		t.Fatalf("shedWin map unbounded: %d", len(s.shedWin))
	}
	if trunk.writer.enqueueWinIfQueue(3, newOutQueue(), 1) {
		t.Fatal("WIN granted to wrong incarnation")
	}
}

// MED: migration refuses a destination whose admission budget
// cannot take the trunk's reservations, moving nothing.
func TestMigrationDestinationCap(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	oldIP := netip.MustParseAddr("127.0.0.121")
	newIP := netip.MustParseAddr("127.0.0.122")
	trunk.clientIP = oldIP
	trunk.initIPAccounting(oldIP)
	defer trunk.releaseIPQueuedRef()
	defer sweepIPQueued()
	if !trunk.reserveAdmission(muxInitWindow, minOutReserve) {
		t.Fatal("reservation refused")
	}
	defer trunk.releaseAdmission(muxInitWindow, minOutReserve)

	// Fill the destination address's window budget.
	dest := acquireIPEntry(newIP)
	admissionMu.Lock()
	dest.winReserved = ipWinBudget
	admissionMu.Unlock()
	defer func() {
		admissionMu.Lock()
		dest.winReserved = 0
		admissionMu.Unlock()
		releaseIPQueued(newIP)
		sweepIPQueued()
	}()
	if trunk.setClientIP(newIP) {
		t.Fatal("migration past destination admission cap admitted")
	}
	if trunk.clientIP != oldIP || trunk.ipEntry.winReserved != muxInitWindow {
		t.Fatal("refused migration moved accounting")
	}
}

// MED: waited map access races neither unregister nor gather.
func TestWaitedMapRace(t *testing.T) {
	trunk, w := regateWriter(t, 40_000)
	q := newOutQueue()
	q.enqueue(outItem{
		frame: muxEncode(1, muxDATA, 0, make([]byte, 300)), data: 300,
	}, trunk.dead, trunk.dead)
	w.register(1, q)
	defer q.drain()
	w.waited = map[uint32]*outQueue{1: q}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				w.gather()
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				w.unregister(1, q)
				w.register(1, q)
			}
		}()
	}
	wg.Wait()
}
