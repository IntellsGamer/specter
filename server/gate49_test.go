package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// Sixteen early streams at their fair share must not fill the
// budget so the seventeenth minimum admission fails: growth
// stops at the future-minimum headroom.
func TestHeadroomSeventeenthMinimumAdmitted(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	fair, _ := trunk.fairShareWindows()
	var tokens []*admissionReservation
	defer func() {
		for _, tok := range tokens {
			tok.release()
		}
	}()
	for i := 0; i < 16; i++ {
		tok := newAdmissionReservation(trunk)
		if !tok.add(minInitialWin, minOutReserve) {
			t.Fatalf("stream %d minimum refused", i)
		}
		if !tok.addGrowth(fair-minInitialWin, 0) {
			t.Fatalf("stream %d fair-share growth refused", i)
		}
		tokens = append(tokens, tok)
	}
	if trunk.grantedWin.Load() > autotuneWinBudget-32*minInitialWin {
		t.Fatalf("growth consumed headroom: granted=%d", trunk.grantedWin.Load())
	}
	tok17 := newAdmissionReservation(trunk)
	tokens = append(tokens, tok17)
	if !tok17.add(minInitialWin, minOutReserve) {
		t.Fatal("17th minimum admission refused")
	}
	extra := newAdmissionReservation(trunk)
	if extra.addGrowth(minInitialWin, 0) {
		extra.release()
		t.Fatal("growth admitted into headroom")
	}
}

// A trickle sender holding a large autotuned window decays:
// earned-but-ungranted credit is withheld toward the promised
// floor instead of being re-granted forever.
func TestTrickleWindowDecays(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	tok := newAdmissionReservation(trunk)
	if !tok.add(4<<20, minOutReserve) {
		t.Fatal("setup reservation refused")
	}
	defer tok.release()
	s := &muxStream{
		id: 1, trunk: trunk, inQ: newInboundQueue(4 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 4 << 20, grantPending: 3 << 20,
		receivedSince: 1024, lastAutotune: time.Now().Add(-2 * time.Second),
		reservation: tok, outReserved: minOutReserve, winCounted: true,
	}
	w.register(1, s.outQ)
	defer s.outQ.drain()
	s.maybeGrant(true)
	if s.targetWin >= 4<<20 {
		t.Fatalf("trickle window did not decay: %d", s.targetWin)
	}
	if s.targetWin < (1 << 20) {
		t.Fatalf("decay revoked promised credit: target=%d", s.targetWin)
	}
}

// Token release after trunk kill cleared ipEntry still
// decrements the per-address accounting.
func TestIPAccountingReleaseAfterKill(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.clientIP = netip.MustParseAddr("203.0.113.99")
	trunk.initIPAccounting(trunk.clientIP)
	entry := trunk.ipEntry
	if entry == nil {
		t.Fatal("no ip entry")
	}
	tok := newAdmissionReservation(trunk)
	if !tok.add(minInitialWin, minOutReserve) {
		t.Fatal("setup reservation refused")
	}
	trunk.releaseIPQueuedRef()
	if trunk.ipEntry != nil {
		t.Fatal("ipEntry not cleared")
	}
	tok.release()
	admissionMu.Lock()
	win, out, active := entry.winReserved, entry.outReserved, entry.activeReservations
	admissionMu.Unlock()
	if win != 0 || out != 0 || active != 0 {
		t.Fatalf("ip accounting leaked: win=%d out=%d active=%d", win, out, active)
	}
	// New charges after accounting closure are refused.
	tok2 := newAdmissionReservation(trunk)
	if tok2.add(minInitialWin, 0) {
		tok2.release()
		t.Fatal("reservation admitted after accounting closure")
	}
}

// Admission-pressure reclaim stays within the requesting
// tenant: another address's idle window is untouched.
func TestReclaimDoesNotStripOtherTenant(t *testing.T) {
	req, _ := regateWriter(t, 0)
	req.clientIP = netip.MustParseAddr("203.0.113.100")
	req.initIPAccounting(req.clientIP)
	defer req.releaseIPQueuedRef()

	other, _ := regateWriter(t, 0)
	other.clientIP = netip.MustParseAddr("203.0.113.101")
	other.initIPAccounting(other.clientIP)
	defer other.releaseIPQueuedRef()
	s := &muxStream{
		id: 1, trunk: other, inQ: newInboundQueue(4 << 20),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 4 << 20, grantPending: 3 << 20,
		outReserved: minOutReserve, winCounted: true,
	}
	s.lastActivity.Store(time.Now().Add(-time.Hour).UnixNano())
	other.streams = map[uint32]*muxStream{1: s}
	other.pending = map[uint32]*muxPending{}
	req.streams = map[uint32]*muxStream{}
	req.pending = map[uint32]*muxPending{}

	req.reclaimAdmissionPressure()
	if s.targetWin != 4<<20 {
		t.Fatalf("other tenant stripped: target=%d", s.targetWin)
	}
	// Rate limit: an immediate second call is a no-op scan.
	before := req.lastReclaim.Load()
	req.reclaimAdmissionPressure()
	if req.lastReclaim.Load() != before {
		t.Fatal("reclaim not rate-limited")
	}
}

// An essential frame shed by the actor keeps the incarnation
// identity captured by the writer; sid reuse before the shed
// does not rebind it to the new stream.
func TestActorShedKeepsIncarnation(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.fsProven = true
	s.urgentTokens = -1e9
	s.urgentLast = time.Now()
	old := &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	trunk.streams[7] = &muxStream{id: 7, trunk: trunk, dead: make(chan struct{})}
	var lb [2]byte
	frame := muxEncode(7, muxRST, 0, nil)
	binary.BigEndian.PutUint16(lb[:], uint16(len(frame)))
	chunk := append(append([]byte{}, lb[:]...), frame...)
	s.queueMuxCtrlChunk(muxCtrlChunk{
		data: chunk,
		ids:  []essentialIdentity{{stream: old}},
	})
	if len(s.essentialRetry) != 1 {
		t.Fatalf("shed RST not held: %d entries", len(s.essentialRetry))
	}
	for k := range s.essentialRetry {
		if k.stream != old {
			t.Fatal("shed RST rebound to new incarnation")
		}
	}
	s.urgentPkts, s.urgentByt = 0, 0
	s.flushEssentialRetry()
	if len(s.essentialRetry) != 0 {
		t.Fatal("stale RST kept after reuse")
	}
	if len(s.unacked) != 0 {
		t.Fatal("stale RST queued to new incarnation")
	}
}

// SYNFAIL emission is rate-bounded per trunk.
func TestSYNFAILRateBound(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	for i := uint32(1); i <= 150; i++ {
		trunk.sendSYNFAIL(i, statusGeneral, nil)
	}
	w.mu.Lock()
	n := len(w.control) + len(w.essentialRetry)
	w.mu.Unlock()
	if n > 100 {
		t.Fatalf("SYNFAIL bound exceeded: %d queued", n)
	}
}

// Essential-only gather reserves a WIN share.
func TestEssentialGatherWinShare(t *testing.T) {
	trunk, w := regateWriter(t, 1<<20)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	for i := uint32(1); i <= 40; i++ {
		dead := &muxStream{id: i, trunk: trunk, dead: make(chan struct{})}
		w.enqueueControlFor(muxEncode(i, muxRST, 0, nil), false, dead, nil)
	}
	w.winPending[99] = 4096
	w.queues[99] = newOutQueue()
	frames := w.gatherCtrlMode(true)
	var rst, win int
	for _, f := range frames {
		switch f.frame[4] {
		case muxRST:
			rst++
		case muxWIN:
			win++
		}
	}
	if rst == 0 || win == 0 {
		t.Fatalf("essential gather rst=%d win=%d, want both", rst, win)
	}
}

// Pacing/urgent floors scale to a slow estimate, and
// post-idle aging retains the estimate for pacing while
// probe-capping inflight and clamping the window.
func TestSlowLinkFloorsAndPostIdle(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := &udpSession{
		estRate: 8192, minRTT: 100 * time.Millisecond,
		minRTTAt: time.Now(),
		srtt:     150 * time.Millisecond, cwnd: 4 << 20,
		ssthresh: 4 << 20, lastRTTAt: time.Now().Add(-time.Minute),
	}
	// STARTUP pacing is the startup gain times the estimate,
	// still scaled to the slow link, not a fixed fast lane.
	if r := s.pacerRate(); r != 8192*bbrStartupGain {
		t.Fatalf("slow pacerRate=%v want gain*estimate", r)
	}
	if cap := s.urgentTokenCap(); cap > 8<<10 {
		t.Fatalf("slow urgent cap=%v", cap)
	}
	if gate := ackExemptFloor() + udpMaxDatagram; gate > s.urgentTokenCap() {
		t.Fatalf("slow essential gate=%v above cap=%v", gate, s.urgentTokenCap())
	}
	s.ageCCOnIdle(time.Now())
	if s.ssthresh > 64<<10 || s.cwnd > 64<<10 {
		t.Fatalf("post-idle window kept: cwnd=%v ssthresh=%v", s.cwnd, s.ssthresh)
	}
	if s.estRate != 8192 {
		t.Fatalf("post-idle estimate not retained: %v", s.estRate)
	}
	if cap := s.bbrInflightCap(); cap != ccMinInflight {
		t.Fatalf("post-idle cap=%d want probe cap %d", cap, ccMinInflight)
	}
	if time.Since(s.minRTTAt) <= ccMinRTTWindow {
		t.Fatal("post-idle baseline not expired")
	}
}

// Essential retry flush is bounded per tick and keeps order.
func TestEssentialRetryFlushBounded(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.fsProven = true
	s.urgentTokens = 1e9
	s.urgentLast = time.Now()
	s.essentialRetry = map[essentialKey]essentialRetryEntry{}
	for i := uint32(1); i <= 40; i++ {
		key := essentialKey{sid: i, typ: muxRST}
		s.essentialRetry[key] = essentialRetryEntry{
			frame: muxEncode(i, muxRST, 0, nil), first: time.Now(),
		}
		s.essentialRetryOrder = append(s.essentialRetryOrder, key)
	}
	_ = trunk
	s.flushEssentialRetry()
	if len(s.unacked) > 32 {
		t.Fatalf("retry flush burst: %d packets", len(s.unacked))
	}
	if len(s.essentialRetry) < 8 {
		t.Fatalf("retry flush unbounded: %d left", len(s.essentialRetry))
	}
	if len(s.essentialRetryOrder) > 0 && s.essentialRetryOrder[0].sid != 33 {
		t.Fatalf("retry order not FIFO: head sid=%d", s.essentialRetryOrder[0].sid)
	}
}
