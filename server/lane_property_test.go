package main

import (
	"encoding/binary"
	"math/rand"
	"net"
	"net/netip"
	"testing"
	"time"
)

// laneTickLanes runs one simulated scheduler tick in the
// production tick order: essential retry flush, shed WIN
// re-grant and writer gather, deferred ACK and STATUS
// retries, then gated retransmission attempts. Simulated
// time advances only through refillExemptAfter between
// ticks, so a lane retry here stands for the tick retry
// whose deadline the simulated refill has reached.
func laneTickLanes(s *udpSession, trunk *muxTrunk,
	retx ...*udpPkt) bool {
	winSent := false
	s.flushEssentialRetry()
	s.flushShedWin()
	if trunk != nil {
		frames := trunk.writer.gatherCtrl()
		if len(frames) > 0 {
			var chunk muxCtrlChunk
			chunk.parked = true
			for _, f := range frames {
				var lb [2]byte
				binary.BigEndian.PutUint16(lb[:],
					uint16(len(f.frame)))
				chunk.data = append(chunk.data, lb[:]...)
				chunk.data = append(chunk.data, f.frame...)
				chunk.ids = append(chunk.ids, essentialIdentity{
					stream: f.stream, pending: f.pending,
					queue: f.queue, gen: f.gen,
				})
			}
			before := s.urgentPkts
			s.queueMuxCtrlChunk(chunk)
			winSent = payloadHasWin(chunk.data) &&
				s.urgentPkts > before
		}
	}
	if s.ackWaiting {
		s.sendACK()
	}
	if s.statusWaiting {
		s.sendStatus(s.statusPendingCode)
	}
	for _, pkt := range retx {
		if s.retxWaiting[pkt.seq] {
			s.retransmit(pkt)
		}
	}
	return winSent
}

func laneWinChunk(q *outQueue, frames int) muxCtrlChunk {
	var fs [][]byte
	var ids []essentialIdentity
	for i := 0; i < frames; i++ {
		fs = append(fs, muxEncode(3, muxWIN, 0,
			[]byte{0, 0, 0x10, 0}))
		ids = append(ids, essentialIdentity{queue: q})
	}
	return chunkOf(fs, ids)
}

func laneEssentialChunk(sid uint32) muxCtrlChunk {
	return chunkOf(
		[][]byte{muxEncode(sid, muxRST, 0, nil)},
		[]essentialIdentity{{}})
}

func lanePingChunk() muxCtrlChunk {
	return chunkOf(
		[][]byte{muxEncode(0, muxPING, 0,
			[]byte{1, 2, 3, 4, 5, 6, 7, 8})},
		[]essentialIdentity{{}})
}

// laneRetxPkt inserts one unacked packet for retransmission
// supply: droppable packets carry a PING payload at the
// given wire length, data packets carry no control payload.
func laneRetxPkt(s *udpSession, seq uint64, wireLen int,
	droppable bool) *udpPkt {
	pkt := &udpPkt{
		seq: seq, wire: make([]byte, wireLen),
		sentAt:    time.Now().Add(-time.Second),
		firstSent: time.Now().Add(-time.Second),
	}
	if droppable {
		pkt.urgent = true
		pkt.data = lanePingChunk().data
	}
	s.unacked[seq] = pkt
	return pkt
}

// laneDrainUrgent models peer acknowledgements draining
// urgent control packets queued by queueMuxCtrlChunk
// (seqs at or above firstSeq), so a long simulated trace
// is bounded by the token and share gates rather than by
// unacked urgent volume the peer would have acked.
// Manually inserted retransmission packets keep their
// seqs below firstSeq and are never drained here.
func laneDrainUrgent(s *udpSession, firstSeq uint64) {
	for seq, pkt := range s.unacked {
		if seq < firstSeq || !pkt.urgent {
			continue
		}
		delete(s.unacked, seq)
		if s.urgentPkts > 0 {
			s.urgentPkts--
		}
		s.urgentByt -= pkt.urgentWire
		if s.urgentByt < 0 {
			s.urgentByt = 0
		}
		s.inflight -= len(pkt.data)
		if s.inflight < 0 {
			s.inflight = 0
		}
		for _, f := range pkt.essentialFrames {
			if s.essentialInFlight[f] <= 1 {
				delete(s.essentialInFlight, f)
			} else {
				s.essentialInFlight[f]--
			}
		}
	}
}

func laneCheckCaps(t *testing.T, s *udpSession) {
	t.Helper()
	if cap := s.urgentTokenCap(); s.urgentTokens > cap+1 {
		t.Fatalf("aggregate tokens %v exceed cap %v",
			s.urgentTokens, cap)
	}
	if burst := s.droppableBurst(); s.droppableTokens > burst+1 {
		t.Fatalf("share tokens %v exceed burst %v",
			s.droppableTokens, burst)
	}
	if s.closedFlag.Load() {
		t.Fatal("session closed during lane trace")
	}
}

// Age protection between the standalone control lanes: an
// ACK waiting at its cross-floored need is the oldest
// waiter, so a STATUS supply gets one turn against it and
// then leaves the ACK need affordable instead of skimming
// the refill increment below that need on every cycle.
// The mirror trace holds for a waiting STATUS against an
// ACK supply. Both traces run with and without essential
// frames in retry, which raises both cross needs to the
// bucket cap.
func TestAckStatusAgeProtectedTurn(t *testing.T) {
	for _, essential := range []bool{false, true} {
		// ACK waits first; STATUS supply churns.
		s, trunk, _ := slowExemptSession(t)
		s.conn = &captureWriter{}
		if essential {
			queueEssentialRetry(t, s, 1)
		}
		for i := 0; i < 20 && !s.ackWaiting; i++ {
			s.sendACK()
		}
		if !s.ackWaiting {
			t.Fatalf("essential=%v: ACK never deferred", essential)
		}
		statusSends := 0
		ackAt := time.Duration(-1)
		for step := 0; step < 500; step++ {
			refillExemptAfter(s, 10*time.Millisecond)
			before := s.conn.(*captureWriter).count()
			s.sendStatus(statusOK)
			if s.conn.(*captureWriter).count() > before {
				statusSends++
			}
			laneTickLanes(s, trunk)
			laneCheckCaps(t, s)
			if !s.ackWaiting {
				ackAt = time.Duration(step+1) * 10 *
					time.Millisecond
				break
			}
		}
		if ackAt < 0 || ackAt > 2*time.Second {
			t.Fatalf("essential=%v: waiting ACK starved by STATUS supply: ackAt=%v statusSends=%d tokens=%v",
				essential, ackAt, statusSends, s.urgentTokens)
		}
		if statusSends > 1 {
			t.Fatalf("essential=%v: STATUS supply took %d turns against one waiting ACK",
				essential, statusSends)
		}

		// STATUS waits first; ACK supply churns.
		s2, trunk2, _ := slowExemptSession(t)
		s2.conn = &captureWriter{}
		if essential {
			queueEssentialRetry(t, s2, 1)
		}
		for i := 0; i < 40 && !s2.statusWaiting; i++ {
			s2.sendStatus(statusOK)
		}
		if !s2.statusWaiting {
			t.Fatalf("essential=%v: STATUS never deferred", essential)
		}
		ackSends := 0
		statusAt := time.Duration(-1)
		for step := 0; step < 500; step++ {
			refillExemptAfter(s2, 10*time.Millisecond)
			before := s2.conn.(*captureWriter).count()
			s2.sendACK()
			if s2.conn.(*captureWriter).count() > before {
				ackSends++
			}
			laneTickLanes(s2, trunk2)
			laneCheckCaps(t, s2)
			if !s2.statusWaiting {
				statusAt = time.Duration(step+1) * 10 *
					time.Millisecond
				break
			}
		}
		if statusAt < 0 || statusAt > 2*time.Second {
			t.Fatalf("essential=%v: waiting STATUS starved by ACK supply: statusAt=%v ackSends=%d tokens=%v",
				essential, statusAt, ackSends, s2.urgentTokens)
		}
		if ackSends > 1 {
			t.Fatalf("essential=%v: ACK supply took %d turns against one waiting STATUS",
				essential, ackSends)
		}
	}
}

// Small WIN supply, a small droppable retransmission, and
// PING filler arriving on every cycle, with fresh
// essential frames joining the retry queue behind the
// originals: the original essential retry entries still
// flush within about five simulated seconds, and the WIN
// and retransmission lanes progress alongside instead of
// pinning the bucket below the flush gate.
func TestLaneEssentialFlushUnderFillerTrace(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	queueEssentialRetry(t, s, 3)
	retx := laneRetxPkt(s, 71, paddedWireLen(24), true)
	s.urgentTokens = ackExemptFloor()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	winSends, retxSends, pingAttempts := 0, 0, 0
	drainedAt := time.Duration(-1)
	for step := 0; step < 200; step++ {
		refillExemptAfter(s, 50*time.Millisecond)
		before := s.urgentPkts
		s.queueMuxCtrlChunk(laneWinChunk(q, 1))
		if s.urgentPkts > before {
			winSends++
		}
		s.queueMuxCtrlChunk(lanePingChunk())
		pingAttempts++
		if step%7 == 6 {
			s.queueMuxCtrlChunk(
				laneEssentialChunk(uint32(300 + step)))
		}
		if s.retransmit(retx) {
			retxSends++
		}
		laneTickLanes(s, trunk)
		laneDrainUrgent(s, 1000)
		laneCheckCaps(t, s)
		originals := 0
		for key := range s.essentialRetry {
			if key.sid >= 100 && key.sid < 103 {
				originals++
			}
		}
		if originals == 0 {
			drainedAt = time.Duration(step+1) *
				50 * time.Millisecond
			break
		}
	}
	if drainedAt < 0 || drainedAt > 5*time.Second {
		t.Fatalf("essential retry starved under filler trace: drainedAt=%v retry=%d tokens=%v share=%v win=%d retx=%d",
			drainedAt, len(s.essentialRetry), s.urgentTokens,
			s.droppableTokens, winSends, retxSends)
	}
	if winSends == 0 || retxSends == 0 || pingAttempts == 0 {
		t.Fatalf("competing lanes made no progress: win=%d retx=%d ping=%d",
			winSends, retxSends, pingAttempts)
	}
}

// A mixed essential and WIN packet whose WIN frame belongs
// to a superseded incarnation, repeated while an ACK waits
// and a WIN first turn is owed: the stale WIN frame serves
// neither the owed turn nor the ACK reserve, the essential
// remainder queues behind the barrier and is rechecked by
// the flush, and the ACK, the real owed WIN packet, the
// gated retransmission, and the retry queue all progress
// within bounded simulated time.
func TestLaneAckMixedStaleWinRemainder(t *testing.T) {
	s, trunk, _, b := twoDroppableRetxSetup(t)
	s.nextSeq = 1000
	for i := 0; i < 20 && !s.ackWaiting; i++ {
		s.sendACK()
	}
	if !s.ackWaiting || !s.winFirstTurnOwed() {
		t.Fatalf("setup: ackWaiting=%v owed=%v",
			s.ackWaiting, s.winFirstTurnOwed())
	}
	staleQueue := newOutQueue()
	defer staleQueue.drain()
	retryBefore := len(s.essentialRetry)
	s.queueMuxCtrlChunk(chunkOf([][]byte{
		muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
		muxEncode(400, muxRST, 0, nil),
	}, []essentialIdentity{{queue: staleQueue}, {}}))
	if !s.winFirstTurnOwed() {
		t.Fatal("stale WIN consumed the owed WIN turn")
	}
	if len(s.essentialRetry) != retryBefore+1 {
		t.Fatalf("stale essential remainder did not queue: retry %d -> %d",
			retryBefore, len(s.essentialRetry))
	}
	ackAt := time.Duration(-1)
	owedAt := time.Duration(-1)
	retxAt := time.Duration(-1)
	drainedAt := time.Duration(-1)
	for step := 0; step < 750; step++ {
		sim := time.Duration(step+1) * 20 * time.Millisecond
		refillExemptAfter(s, 20*time.Millisecond)
		if step < 25 {
			s.queueMuxCtrlChunk(chunkOf([][]byte{
				muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
				muxEncode(uint32(401+step), muxRST, 0, nil),
			}, []essentialIdentity{{queue: staleQueue}, {}}))
		}
		laneTickLanes(s, trunk, b)
		laneDrainUrgent(s, 1000)
		laneCheckCaps(t, s)
		if ackAt < 0 && !s.ackWaiting {
			ackAt = sim
		}
		if owedAt < 0 && !s.winFirstTurnOwed() {
			owedAt = sim
		}
		if retxAt < 0 && b.retries > 0 {
			retxAt = sim
		}
		if drainedAt < 0 && len(s.essentialRetry) == 0 {
			drainedAt = sim
		}
		if ackAt >= 0 && owedAt >= 0 && retxAt >= 0 &&
			drainedAt >= 0 {
			break
		}
	}
	if ackAt < 0 || ackAt > 5*time.Second {
		t.Fatalf("ACK starved behind stale mixed supply: ackAt=%v tokens=%v",
			ackAt, s.urgentTokens)
	}
	if owedAt < 0 || retxAt < 0 || drainedAt < 0 {
		t.Fatalf("lanes stranded behind stale mixed supply: owedAt=%v retxAt=%v drainedAt=%v retry=%d tokens=%v share=%v",
			owedAt, retxAt, drainedAt, len(s.essentialRetry),
			s.urgentTokens, s.droppableTokens)
	}
}

// Supply-protected ACK under churn: with essential frames
// in retry, held WIN credit, and a gated maximum droppable
// retransmission, a waiting ACK keeps its gate affordable
// against WIN, retransmission, essential, PING, and STATUS
// supply across ticks, sends within bounded simulated
// time, and every competing lane progresses afterwards.
func TestLaneAckSupplyProtectedUnderChurn(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	queueEssentialRetry(t, s, 2)
	// Held WIN credit at empty buckets, then a maximum
	// droppable retransmission gated behind it.
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit did not shed to held credit")
	}
	s.urgentTokens = s.urgentTokenCap()
	s.droppableTokens = s.droppableBurst()
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	retx := laneRetxPkt(s, 71, udpMaxDatagram, true)
	if s.retransmit(retx) {
		t.Fatal("maximum retransmission sent before WIN served")
	}
	for i := 0; i < 20 && !s.ackWaiting; i++ {
		s.sendACK()
	}
	if !s.ackWaiting {
		t.Fatal("ACK never deferred")
	}
	ackAt := time.Duration(-1)
	winAt := time.Duration(-1)
	retxAt := time.Duration(-1)
	drainedAt := time.Duration(-1)
	for step := 0; step < 1000; step++ {
		sim := time.Duration(step+1) * 20 * time.Millisecond
		refillExemptAfter(s, 20*time.Millisecond)
		switch step % 4 {
		case 0:
			s.queueMuxCtrlChunk(laneWinChunk(q, 1))
		case 1:
			s.retransmit(retx)
		case 2:
			s.queueMuxCtrlChunk(lanePingChunk())
		case 3:
			s.sendStatus(statusOK)
		}
		if step%25 == 24 && ackAt < 0 {
			s.queueMuxCtrlChunk(
				laneEssentialChunk(uint32(300 + step)))
		}
		if laneTickLanes(s, trunk, retx) && winAt < 0 {
			winAt = sim
		}
		if s.droppableRetxWinServed && winAt < 0 {
			winAt = sim
		}
		laneDrainUrgent(s, 1000)
		laneCheckCaps(t, s)
		if ackAt < 0 && !s.ackWaiting {
			ackAt = sim
		}
		if retxAt < 0 && retx.retries > 0 {
			retxAt = sim
		}
		if drainedAt < 0 && len(s.essentialRetry) == 0 {
			drainedAt = sim
		}
		if ackAt >= 0 && winAt >= 0 && retxAt >= 0 &&
			drainedAt >= 0 {
			break
		}
	}
	if ackAt < 0 || ackAt > 5*time.Second {
		t.Fatalf("waiting ACK starved under churn: ackAt=%v tokens=%v share=%v",
			ackAt, s.urgentTokens, s.droppableTokens)
	}
	if winAt < 0 || retxAt < 0 || drainedAt < 0 {
		t.Fatalf("competing lanes stranded under churn: winAt=%v retxAt=%v drainedAt=%v retry=%d tokens=%v share=%v",
			winAt, retxAt, drainedAt, len(s.essentialRetry),
			s.urgentTokens, s.droppableTokens)
	}
}

// ACK and STATUS both waiting with a WIN first turn owed,
// then a real path migration mid-wait: the migration ACK
// charges the existing balance once and mints no tokens,
// the STATUS and owed WIN lanes keep their waiting state
// across the migration, and STATUS, the owed WIN packet,
// and the gated retransmission all serve afterwards
// under continued ACK supply.
func TestLaneAckStatusOwedMigration(t *testing.T) {
	s, trunk, _, b := twoDroppableRetxSetup(t)
	s.nextSeq = 1000
	for i := 0; i < 20 && !s.ackWaiting; i++ {
		s.sendACK()
	}
	for i := 0; i < 20 && !s.statusWaiting; i++ {
		s.sendStatus(statusOK)
	}
	if !s.ackWaiting || !s.statusWaiting ||
		!s.winFirstTurnOwed() {
		t.Fatalf("setup: ack=%v status=%v owed=%v",
			s.ackWaiting, s.statusWaiting, s.winFirstTurnOwed())
	}
	oldIP := netip.MustParseAddr("127.0.0.1")
	newIP := netip.MustParseAddr("127.0.0.77")
	trunk.clientIP = oldIP
	trunk.initIPAccounting(oldIP)
	defer func() {
		trunk.releaseIPQueuedRef()
		releaseIPQueued(newIP)
		sweepIPQueued()
	}()
	udpMu.Lock()
	savedOld := udpPerIP[ipKey(oldIP)]
	savedNew := udpPerIP[ipKey(newIP)]
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		if savedOld == 0 {
			delete(udpPerIP, ipKey(oldIP))
		} else {
			udpPerIP[ipKey(oldIP)] = savedOld
		}
		if savedNew == 0 {
			delete(udpPerIP, ipKey(newIP))
		} else {
			udpPerIP[ipKey(newIP)] = savedNew
		}
		udpMu.Unlock()
	}()
	nonce := make([]byte, 16)
	s.candidateNonce = nonce
	s.candidateExpiry = time.Now().Add(time.Minute)
	s.candidateAddr = &net.UDPAddr{
		IP: net.ParseIP("127.0.0.77"), Port: 10}
	tokensBefore := s.urgentTokens
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	seq := uint64(udpPATHRESP)<<56 | 1
	ev := udpEvent{
		pkt:  sealClientDatagram(s, udpPATHRESP, seq, nonce),
		addr: s.candidateAddr,
	}
	s.handleMigration(ev, udpPATHRESP, seq, ev.pkt[25:])
	if s.clientIP != newIP {
		t.Fatalf("migration did not land: client=%v", s.clientIP)
	}
	// One migration ACK charge against the carried balance:
	// no seeding up to the ACK need, no share minting.
	if s.urgentTokens > tokensBefore+1 ||
		s.urgentTokens < tokensBefore-129 {
		t.Fatalf("migration minted or double-charged tokens: %v -> %v",
			tokensBefore, s.urgentTokens)
	}
	laneCheckCaps(t, s)
	if s.ackWaiting {
		t.Fatal("migration ACK did not serve the waiting ACK")
	}
	if !s.statusWaiting || !s.winFirstTurnOwed() {
		t.Fatalf("migration dropped waiting state: status=%v owed=%v",
			s.statusWaiting, s.winFirstTurnOwed())
	}
	statusAt := time.Duration(-1)
	owedAt := time.Duration(-1)
	retxAt := time.Duration(-1)
	ackSends := 0
	for step := 0; step < 750; step++ {
		sim := time.Duration(step+1) * 20 * time.Millisecond
		refillExemptAfter(s, 20*time.Millisecond)
		if step%10 == 9 {
			before := s.conn.(*captureWriter).count()
			s.sendACK()
			if s.conn.(*captureWriter).count() > before {
				ackSends++
			}
		}
		laneTickLanes(s, trunk, b)
		laneDrainUrgent(s, 1000)
		laneCheckCaps(t, s)
		if statusAt < 0 && !s.statusWaiting {
			statusAt = sim
		}
		if owedAt < 0 && !s.winFirstTurnOwed() {
			owedAt = sim
		}
		if retxAt < 0 && b.retries > 0 {
			retxAt = sim
		}
		if statusAt >= 0 && owedAt >= 0 && retxAt >= 0 {
			break
		}
	}
	if statusAt < 0 || owedAt < 0 || retxAt < 0 {
		t.Fatalf("lanes stranded after migration: statusAt=%v owedAt=%v retxAt=%v ackSends=%d tokens=%v share=%v",
			statusAt, owedAt, retxAt, ackSends,
			s.urgentTokens, s.droppableTokens)
	}
}

// Property trace over randomized lane churn: essential
// first transmissions, WIN credit (small and packed),
// mixed WIN and essential packets, PING filler, ACK and
// STATUS supply, and small, maximum droppable, and data
// retransmissions compete for thirty simulated seconds
// per seed. Every waiting episode (ACK, STATUS, essential
// retry head, WIN credit, each retransmission) must serve
// within the bound, token balances must stay within their
// caps, and the retry queue must stay bounded: no lane
// starves for the whole trace and no supply mints tokens.
func TestLanePropertyRandomChurnProgress(t *testing.T) {
	const (
		seeds    = 24
		step     = 20 * time.Millisecond
		steps    = 1500 // thirty simulated seconds
		epBound  = 15 * time.Second
		firstSeq = 1000
	)
	type episode struct {
		since time.Duration
		max   time.Duration
	}
	var totals struct {
		win, retx int
	}
	for seed := int64(1); seed <= seeds; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s, trunk, q := slowExemptSession(t)
		s.conn = &captureWriter{}
		s.nextSeq = firstSeq
		if n := rng.Intn(4); n > 0 {
			queueEssentialRetry(t, s, n)
		}
		pool := []*udpPkt{
			laneRetxPkt(s, 71, paddedWireLen(24), true),
			laneRetxPkt(s, 72, udpMaxDatagram, true),
			laneRetxPkt(s, 73, udpMaxDatagram, false),
		}
		s.urgentTokens = rng.Float64() * s.urgentTokenCap()
		s.droppableTokens = rng.Float64() * s.droppableBurst()
		s.urgentLast, s.droppableLast = time.Now(), time.Now()

		ackEp := episode{since: -1}
		statusEp := episode{since: -1}
		winEp := episode{since: -1}
		headEp := episode{since: -1}
		headSid := uint32(0)
		retxEp := map[uint64]*episode{}
		retriesSeen := map[uint64]int{}
		for _, pkt := range pool {
			retxEp[pkt.seq] = &episode{since: -1}
		}
		note := func(ep *episode, waiting bool, served bool,
			sim time.Duration) {
			if served && ep.since >= 0 {
				if d := sim - ep.since; d > ep.max {
					ep.max = d
				}
				ep.since = -1
			}
			if waiting && ep.since < 0 {
				ep.since = sim
			}
			if !waiting && !served {
				ep.since = -1
			}
		}
		essentialSid := uint32(1000)
		for i := 0; i < steps; i++ {
			sim := time.Duration(i+1) * step
			refillExemptAfter(s, step)
			winSent := false
			// Supply events in a seed-shuffled order, so
			// no lane holds a fixed first attempt.
			events := []int{0, 1, 2, 3, 4, 5, 6}
			rng.Shuffle(len(events), func(a, b int) {
				events[a], events[b] = events[b], events[a]
			})
			for _, ev := range events {
				switch ev {
				case 0: // essential first transmission
					if rng.Float64() < 0.06 {
						essentialSid++
						s.queueMuxCtrlChunk(
							laneEssentialChunk(essentialSid))
					}
				case 1: // WIN credit, small or packed
					if rng.Float64() < 0.18 {
						frames := 1 + rng.Intn(8)
						if rng.Intn(10) == 0 {
							frames = 40
						}
						before := s.urgentPkts
						s.queueMuxCtrlChunk(
							laneWinChunk(q, frames))
						winSent = winSent ||
							s.urgentPkts > before
					}
				case 2: // PING filler
					if rng.Float64() < 0.12 {
						s.queueMuxCtrlChunk(lanePingChunk())
					}
				case 3: // ACK supply
					if rng.Float64() < 0.15 {
						s.sendACK()
					}
				case 4: // STATUS supply
					if rng.Float64() < 0.12 {
						s.sendStatus(statusOK)
					}
				case 5: // retransmission supply
					if rng.Float64() < 0.18 {
						s.retransmit(pool[rng.Intn(len(pool))])
					}
				case 6: // mixed WIN and essential packet
					if rng.Float64() < 0.05 {
						essentialSid++
						before := s.urgentPkts
						s.queueMuxCtrlChunk(chunkOf([][]byte{
							muxEncode(3, muxWIN, 0,
								[]byte{0, 0, 0x10, 0}),
							muxEncode(essentialSid, muxRST,
								0, nil),
						}, []essentialIdentity{
							{queue: q}, {}}))
						winSent = winSent ||
							s.urgentPkts > before
					}
				}
			}
			winSent = laneTickLanes(s, trunk, pool...) || winSent
			laneDrainUrgent(s, firstSeq)
			laneCheckCaps(t, s)
			if len(s.essentialRetry) > essentialRetryCap {
				t.Fatalf("seed %d: retry queue unbounded: %d",
					seed, len(s.essentialRetry))
			}
			note(&ackEp, s.ackWaiting, !s.ackWaiting, sim)
			note(&statusEp, s.statusWaiting,
				!s.statusWaiting, sim)
			note(&winEp, s.winWaiting(), winSent, sim)
			if len(s.essentialRetryOrder) > 0 {
				head := s.essentialRetryOrder[0].sid
				if head != headSid {
					note(&headEp, true, headSid != 0, sim)
					headSid = head
					if headEp.since < 0 {
						headEp.since = sim
					}
				}
			} else {
				note(&headEp, false, headSid != 0, sim)
				headSid = 0
			}
			for _, pkt := range pool {
				served := pkt.retries > retriesSeen[pkt.seq]
				retriesSeen[pkt.seq] = pkt.retries
				note(retxEp[pkt.seq], s.retxWaiting[pkt.seq],
					served, sim)
			}
			if winSent {
				totals.win++
			}
		}
		end := time.Duration(steps) * step
		for lane, ep := range map[string]*episode{
			"ack": &ackEp, "status": &statusEp,
			"win": &winEp, "essential-head": &headEp,
		} {
			if ep.since >= 0 && end-ep.since > ep.max {
				ep.max = end - ep.since
			}
			if ep.max > epBound {
				t.Fatalf("seed %d: %s episode starved %v (bound %v): tokens=%v share=%v retry=%d ackWaiting=%v statusWaiting=%v",
					seed, lane, ep.max, epBound,
					s.urgentTokens, s.droppableTokens,
					len(s.essentialRetry), s.ackWaiting,
					s.statusWaiting)
			}
		}
		for _, pkt := range pool {
			ep := retxEp[pkt.seq]
			if ep.since >= 0 && end-ep.since > ep.max {
				ep.max = end - ep.since
			}
			if ep.max > epBound {
				t.Fatalf("seed %d: retransmission seq %d episode starved %v (bound %v): tokens=%v share=%v retry=%d",
					seed, pkt.seq, ep.max, epBound,
					s.urgentTokens, s.droppableTokens,
					len(s.essentialRetry))
			}
			totals.retx += pkt.retries
		}
		t.Logf("seed %d: max episodes ack=%v status=%v win=%v head=%v retx71=%v retx72=%v retx73=%v retryLeft=%d",
			seed, ackEp.max, statusEp.max, winEp.max,
			headEp.max, retxEp[71].max, retxEp[72].max,
			retxEp[73].max, len(s.essentialRetry))
	}
	if totals.win == 0 || totals.retx == 0 {
		t.Fatalf("property trace exercised no WIN or retransmission progress: %+v",
			totals)
	}
}

// Age protection for gated retransmissions: maximum
// droppable and data packets gated behind waiting WIN
// credit, a waiting ACK, and essential retry frames take
// a protected turn after bounded competing serves, while
// younger WIN, ACK, STATUS, essential, PING, and small
// retransmission supply keeps arriving every cycle. The
// small lanes fit their lower gates on every refill
// cycle; without age protection the maximum packets'
// reserves are re-armed by each younger serve and they
// wait behind the churn indefinitely.
func TestLaneAgedRetransmissionProtectedTurn(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	queueEssentialRetry(t, s, 2)
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit did not shed to held credit")
	}
	s.urgentTokens = s.urgentTokenCap()
	s.droppableTokens = s.droppableBurst()
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	small := laneRetxPkt(s, 71, paddedWireLen(24), true)
	maxDrop := laneRetxPkt(s, 72, udpMaxDatagram, true)
	data := laneRetxPkt(s, 73, udpMaxDatagram, false)
	if s.retransmit(maxDrop) || s.retransmit(data) {
		t.Fatal("maximum retransmission sent before WIN served")
	}
	for i := 0; i < 20 && !s.ackWaiting; i++ {
		s.sendACK()
	}
	if !s.ackWaiting {
		t.Fatal("ACK never deferred")
	}
	maxAt := time.Duration(-1)
	dataAt := time.Duration(-1)
	for step := 0; step < 750; step++ {
		sim := time.Duration(step+1) * 20 * time.Millisecond
		refillExemptAfter(s, 20*time.Millisecond)
		s.queueMuxCtrlChunk(laneWinChunk(q, 1))
		s.sendACK()
		s.sendStatus(statusOK)
		s.queueMuxCtrlChunk(lanePingChunk())
		if step%5 == 4 {
			s.queueMuxCtrlChunk(
				laneEssentialChunk(uint32(300 + step)))
		}
		s.retransmit(small)
		s.retransmit(maxDrop)
		s.retransmit(data)
		laneTickLanes(s, trunk, small, maxDrop, data)
		laneDrainUrgent(s, 1000)
		laneCheckCaps(t, s)
		if maxAt < 0 && maxDrop.retries > 0 {
			maxAt = sim
		}
		if dataAt < 0 && data.retries > 0 {
			dataAt = sim
		}
		if maxAt >= 0 && dataAt >= 0 {
			break
		}
	}
	if maxAt < 0 || maxAt > 10*time.Second ||
		dataAt < 0 || dataAt > 10*time.Second {
		t.Fatalf("aged retransmissions starved under churn: maxDropAt=%v dataAt=%v tokens=%v share=%v retry=%d",
			maxAt, dataAt, s.urgentTokens,
			s.droppableTokens, len(s.essentialRetry))
	}
}
