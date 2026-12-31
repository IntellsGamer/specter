package main

import (
	"errors"
	"testing"
	"time"
)

// Credit parked or re-queued for a previous incarnation must
// not grant the stream that reused its sid, and removing the
// old stream must not discard the new stream's parked credit.
func TestStaleWinCreditDroppedAfterReuse(t *testing.T) {
	old := &muxStream{id: 7, changed: make(chan struct{})}
	cur := &muxStream{id: 7, changed: make(chan struct{})}
	tr := &muxTrunk{
		streams:    map[uint32]*muxStream{7: cur},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
	}
	old.trunk, cur.trunk = tr, tr

	tr.sendWINFor(7, 100000, old)
	if _, ok := tr.winPending[7]; ok {
		t.Fatal("stale WIN credit parked for reused sid")
	}
	winFrame := muxFrame(7, muxWIN, 0, []byte{0, 1, 0, 0})
	tr.requeueWinFrames([]ctrlItem{{frame: winFrame, stream: old}}, 0)
	if _, ok := tr.winPending[7]; ok {
		t.Fatal("stale WIN credit re-queued for reused sid")
	}
	// Unbound WIN credit is dropped, never parked for whoever
	// holds the sid when the writer gathers.
	tr.sendWINFor(7, 5000, nil)
	if _, ok := tr.winPending[7]; ok {
		t.Fatal("unbound WIN credit parked")
	}
	// Current incarnation credit parks, survives removal of
	// the old stream, and is discarded by its own removal.
	tr.sendWIN(7, 4000)
	if got := tr.winPending[7]; got.credit != 4000 || got.stream != cur {
		t.Fatalf("current WIN credit not bound: %+v", got)
	}
	tr.removeStream(old)
	if got := tr.winPending[7]; got.credit != 4000 || got.stream != cur {
		t.Fatalf("old removal discarded new credit: %+v", got)
	}
	tr.removeStream(cur)
	if _, ok := tr.winPending[7]; ok {
		t.Fatal("own removal kept pending credit")
	}
}

// Gathered batches are revalidated at emission: frames of a
// replaced incarnation are dropped, current frames and
// unclaimed-sid resets are kept.
func TestFilterStaleItemsAtEmission(t *testing.T) {
	old := &muxStream{id: 7, changed: make(chan struct{})}
	cur := &muxStream{id: 7, changed: make(chan struct{})}
	tr := &muxTrunk{streams: map[uint32]*muxStream{7: cur}}
	items := []ctrlItem{
		{frame: muxFrame(7, muxSYN, 0, []byte{1}), stream: old},
		{frame: muxFrame(7, muxWIN, 0, []byte{0, 0, 0, 1}), stream: old},
		{frame: muxFrame(7, muxDATA, 0, []byte("old")), stream: old},
		{frame: muxFrame(7, muxFIN, 0, nil), stream: old},
		{frame: muxFrame(7, muxRST, 0, nil), stream: old},
		{frame: muxFrame(7, muxDATA, 0, []byte("new")), stream: cur},
		{frame: muxFrame(9, muxRST, 0, nil), absent: true},
		{frame: muxFrame(0, muxUDPDG, 0, []byte{1})},
		{frame: muxFrame(0, muxPING, 0, make([]byte, 8))},
	}
	kept := tr.filterStaleItems(items)
	if len(kept) != 4 {
		t.Fatalf("kept %d frames, want 4: %v", len(kept), kept)
	}
	for _, item := range kept {
		if item.stream == old {
			t.Fatalf("stale frame kept: type %d", item.frame[4])
		}
	}
}

// A stale SYN must not mark the sid's new stream SYN-sent:
// its DATA stays ungathered until its own SYN is emitted,
// and then the SYN precedes the DATA in carrier sequence.
func TestSynSentMarksOwningIncarnation(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.bwEst = 1e6
	u.minRTT, u.minRTTAt, u.srtt = 10*time.Millisecond, time.Now(), 10*time.Millisecond
	old := &muxStream{id: 7, changed: make(chan struct{}), openRes: make(chan byte, 1)}
	cur := &muxStream{id: 7, changed: make(chan struct{}), openRes: make(chan byte, 1),
		credit: muxInitWin, outQ: [][]byte{[]byte("hello")}, outBytes: 5}
	tr := &muxTrunk{udp: u, streams: map[uint32]*muxStream{7: cur}, order: []uint32{7},
		control: make(chan ctrlItem, controlQueueCap), wake: make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}, dgSinks: map[dgSink]bool{},
		dgByDest: map[string]dgDestEntry{}, rng: 1}
	old.trunk, cur.trunk = tr, tr
	tr.control <- ctrlItem{frame: muxFrame(7, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}), stream: old}
	go tr.writerLoop()
	defer tr.kill()
	time.Sleep(250 * time.Millisecond)
	cur.mu.Lock()
	synSent := cur.synSent
	cur.mu.Unlock()
	if synSent {
		t.Fatal("stale SYN marked new incarnation SYN-sent")
	}
	u.mu.Lock()
	queued := len(u.unacked)
	u.mu.Unlock()
	if queued != 0 {
		t.Fatalf("DATA gathered ahead of own SYN: %d packets queued", queued)
	}
	// The stream's own SYN marks it and precedes its DATA.
	tr.control <- ctrlItem{frame: muxFrame(7, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}), stream: cur}
	tr.wakeWriter()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		var synSeq, dataSeq uint64
		for seq, p := range u.unacked {
			if p.urgent && p.essential {
				synSeq = seq
			} else if !p.urgent {
				dataSeq = seq
			}
		}
		u.mu.Unlock()
		if synSeq != 0 && dataSeq != 0 {
			if synSeq > dataSeq {
				t.Fatalf("DATA seq %d ahead of SYN seq %d", dataSeq, synSeq)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("own SYN or DATA never queued")
}

// An essential packet deferred by the aggregate budget holds
// back later-allocated first transmissions, so DATA cannot
// reach the wire ahead of its SYN on the type-11 lane split.
func TestEssentialBarrierHoldsLaterData(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 100 // pacing at the one-packet floor
	u.minRTT, u.minRTTAt, u.srtt = 900*time.Millisecond, now, 900*time.Millisecond
	u.lastRTTAt = now
	u.lastPace = now
	u.tokens = 1 << 20
	// Aggregate bucket at the essential debt bound: a maximum
	// essential packet is deferred until refill repays the
	// debt. Debt beyond the bound is clamped to it, so the
	// deferral is the bound's refill time, not an arbitrary
	// deep-debt refill.
	u.exemptTokens = -1224
	u.exemptLast = now
	u.mu.Lock()
	syn := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, essential: true}
	data := &udpPkt{seq: 2, data: make([]byte, 100)}
	win := &udpPkt{seq: 3, data: appendMuxFrame(nil, muxFrame(7, muxWIN, 0, []byte{0, 0, 0, 1})),
		urgent: true, win: true}
	u.allocLocked(syn)
	u.allocLocked(data)
	u.allocLocked(win)
	u.nextSeq = 4
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	time.Sleep(300 * time.Millisecond)
	u.mu.Lock()
	synSent, dataSent, winSent := !syn.sentAt.IsZero(), !data.sentAt.IsZero(), !win.sentAt.IsZero()
	u.mu.Unlock()
	if synSent || dataSent || winSent {
		t.Fatalf("barrier leaked: syn=%v data=%v win=%v", synSent, dataSent, winSent)
	}
	// Budget restored: essential goes first, then the rest.
	u.mu.Lock()
	u.exemptTokens = 1 << 20
	u.mu.Unlock()
	select {
	case u.wake <- struct{}{}:
	default:
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		done := !syn.sentAt.IsZero() && !data.sentAt.IsZero() && !win.sentAt.IsZero()
		u.mu.Unlock()
		if done {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("packets did not send after budget restored")
}

// Every exempt lane spends from one aggregate bucket: combined
// burst is bounded by the bucket plus the essential reserve,
// and the reserve remains for essential control after
// droppable control and retransmits exhaust their share.
func TestExemptAggregateBoundAndReserve(t *testing.T) {
	rate := 50000.0 // 400kbit/s pacing
	burst := ccExemptBurst(rate, 64<<10)
	reserve := ccEssentialReserve(burst)
	if burst > paceBurst(rate)+ccRetxBurst(rate, 64<<10) {
		t.Fatalf("aggregate burst %v is not below the per-lane sum", burst)
	}
	if reserve <= 0 || reserve > burst {
		t.Fatalf("essential reserve %v outside bucket %v", reserve, burst)
	}
	u := &udpSession{exemptTokens: burst}
	pkt := float64(udpMaxChunk + udpDataPrefix)
	spent := 0.0
	// Alternate retransmit and droppable-control packets.
	for i := 0; i < 100; i++ {
		if !u.exemptAllowedLocked(false, reserve) {
			break
		}
		u.exemptTokens -= pkt
		spent += pkt
	}
	if u.exemptAllowedLocked(false, reserve) {
		t.Fatal("non-essential lane still allowed past the reserve")
	}
	if !u.exemptAllowedLocked(true, reserve) {
		t.Fatal("essential reserve spent by other lanes")
	}
	// Essential control spends the reserve and may overdraw
	// by it, then stops.
	essentialSpent := 0.0
	for i := 0; i < 100; i++ {
		if !u.exemptAllowedLocked(true, reserve) {
			break
		}
		u.exemptTokens -= pkt
		essentialSpent += pkt
	}
	if total := spent + essentialSpent; total > burst+reserve+pkt {
		t.Fatalf("combined exempt burst %v exceeds bucket+reserve %v",
			total, burst+reserve)
	}
	if u.exemptTokens <= -reserve-pkt {
		t.Fatalf("essential debt unbounded: %v", u.exemptTokens)
	}
}

// Mass loss retransmits at the aggregate bound, not all at
// once, on a slow link.
func TestMassLossRetxAggregateBounded(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 100 // pacing at the one-packet floor
	u.minRTT, u.minRTTAt, u.srtt = 900*time.Millisecond, now, 900*time.Millisecond
	u.lastRTTAt = now
	u.lastPace = now
	var pkts []*udpPkt
	u.mu.Lock()
	for i := 0; i < 50; i++ {
		p := &udpPkt{seq: uint64(i + 1), data: make([]byte, 1200),
			sentAt: now.Add(-time.Second), firstSent: now.Add(-time.Second)}
		u.allocLocked(p)
		u.backlogByt -= 1200
		u.backlogPkts--
		u.inflightByt += 1200 + udpDataPrefix
		u.retxNow[p.seq] = true
		pkts = append(pkts, p)
	}
	u.maxSentSeq = 50
	u.nextSeq = 51
	u.mu.Unlock()
	start := time.Now()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	time.Sleep(300 * time.Millisecond)
	elapsed := time.Since(start)
	u.mu.Lock()
	sent := 0
	for _, p := range pkts {
		if p.retries > 0 {
			sent++
		}
	}
	u.mu.Unlock()
	// Bucket burst plus refill over the interval, with one
	// packet of gate overshoot and scheduling slack.
	rate := float64(udpMaxChunk + udpDataPrefix)
	bound := ccExemptBurst(rate, 64<<10) + rate*(elapsed.Seconds()+0.1) + rate
	if float64(sent)*1200 > bound {
		t.Fatalf("mass-loss burst %d packets exceeds aggregate bound %.0f bytes",
			sent, bound)
	}
	if sent == 0 {
		t.Fatal("mass-loss retransmits made no progress")
	}
}

// The post-idle probe scales to the aged estimate: a slow
// pre-idle rate yields a slow probe window and pacing rate,
// token balances are clamped, and a tiny first RTT sample
// does not unbound pacing before delivery re-seeds.
func TestPostIdleProbeScalesToAgedEstimate(t *testing.T) {
	now := time.Now()
	slow := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		srtt: 100 * time.Millisecond, rttvar: 10 * time.Millisecond,
		minRTT: 100 * time.Millisecond, minRTTAt: now,
		bwEst: 50000, bwEstAt: now, lastRTTAt: now,
		tokens: 256 << 10, exemptTokens: 256 << 10}
	slow.ageCCLocked(now.Add(11 * time.Second))
	if slow.agedBw <= 0 || slow.agedBw > 50000 {
		t.Fatalf("aged estimate %v, want in (0, 50000]", slow.agedBw)
	}
	if slow.cwnd > ccMinWindow || slow.ssthresh > ccMinWindow {
		t.Fatalf("slow probe window kept: cwnd=%v ssthresh=%v",
			slow.cwnd, slow.ssthresh)
	}
	if rate := slow.paceRateLocked(); rate > 50000 {
		t.Fatalf("slow post-idle pacing %v above aged estimate", rate)
	}
	if slow.tokens > paceBurst(slow.paceRateLocked()) ||
		slow.exemptTokens > ccExemptBurst(slow.paceRateLocked(), slow.cwnd) {
		t.Fatalf("stale token balances kept: tokens=%v exempt=%v",
			slow.tokens, slow.exemptTokens)
	}
	// First fresh sample has a tiny RTT; pacing stays aged
	// until delivery re-seeds the estimate.
	slow.ccSampleLocked(5*time.Millisecond, 0, now.Add(11*time.Second))
	if rate := slow.paceRateLocked(); rate > 50000 {
		t.Fatalf("tiny first RTT unbound pacing: %v", rate)
	}
	// A loss during the probe does not re-expand the window
	// to fixed floors above the aged scale.
	slow.ackNextRemote, slow.recoverySeq, slow.nextSeq = 10, 0, 11
	slow.lossEventLocked()
	if slow.ssthresh > float64(ccMinWindow)*1.5 || slow.cwnd > float64(ccMinWindow) {
		t.Fatalf("loss floors re-expanded probe: cwnd=%v ssthresh=%v",
			slow.cwnd, slow.ssthresh)
	}

	// Longer idle discounts further.
	long := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 400e6 / 8,
		srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond,
		minRTTAt: now, bwEst: 50000, bwEstAt: now, lastRTTAt: now}
	long.ageCCLocked(now.Add(60 * time.Second))
	if long.agedBw > 50000/16 {
		t.Fatalf("long idle aged estimate %v not discounted", long.agedBw)
	}
	if rate := long.paceRateLocked(); rate > long.agedBw*1.01 &&
		rate > float64(udpMaxChunk+udpDataPrefix) {
		t.Fatalf("long idle pacing %v above aged %v", rate, long.agedBw)
	}

	// A fast pre-idle rate still probes at the bounded cap,
	// not at the stale rate.
	fast := &udpSession{cwnd: 4 << 20, ssthresh: 8 << 20, ceiling: 400e6 / 8,
		srtt: 5 * time.Millisecond, minRTT: 5 * time.Millisecond,
		minRTTAt: now, bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	fast.ageCCLocked(now.Add(11 * time.Second))
	if fast.cwnd > ccProbeWindow || fast.ssthresh > ccProbeWindow {
		t.Fatalf("fast probe window kept: cwnd=%v ssthresh=%v",
			fast.cwnd, fast.ssthresh)
	}
	if rate := fast.paceRateLocked(); rate > float64(ccProbeWindow)/0.1*1.01 {
		t.Fatalf("fast post-idle pacing at stale rate: %v", rate)
	}

	// AIMD mode derives the aged rate from cwnd/srtt.
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	aimd := &udpSession{cwnd: 5000, ssthresh: 1 << 20, ceiling: 400e6 / 8,
		srtt: 100 * time.Millisecond, lastRTTAt: now}
	aimd.ageCCLocked(now.Add(11 * time.Second))
	if aimd.agedBw <= 0 || aimd.agedBw > 50000 {
		t.Fatalf("AIMD aged estimate %v, want in (0, 50000]", aimd.agedBw)
	}
	if rate := aimd.paceRateLocked(); rate > 50000 {
		t.Fatalf("AIMD post-idle pacing %v above aged estimate", rate)
	}
	// Fresh delivery at probe scale lifts the aged bound.
	aimd.ccSampleLocked(10*time.Millisecond, ccMinWindow, now.Add(12*time.Second))
	if aimd.agedBw != 0 {
		t.Fatalf("AIMD aged bound not lifted after fresh delivery: %v", aimd.agedBw)
	}
}
