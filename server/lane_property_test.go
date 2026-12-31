package main

import (
	"encoding/binary"
	"math/rand"
	"net"
	"net/netip"
	"sort"
	"testing"
	"time"
)

// laneTickLanes runs one simulated scheduler tick in the
// production order. The tick itself runs the essential
// retry flush, the shed WIN re-grant, deferred ACK and
// STATUS retries, served-turn sync, and gated
// retransmission attempts in urgent-first sequence
// order under the per-tick retransmit burst budget.
// The writer gather and its chunk reach the session
// after the tick, through the writer goroutine, so the
// gathered chunk is queued only once the tick pass has
// run: queueing it inside the tick, ahead of the
// standalone retries and the retransmission pass,
// masked ordering faults where a lane spent the refill
// in the tick and the WIN chunk shed behind it.
// Simulated time advances only through
// refillExemptAfter between ticks, so a lane retry here
// stands for the tick retry whose deadline the
// simulated refill has reached; traces whose step is
// shorter than the standalone retry deadline cap use
// laneTickLanesRetry to space those retries out
// instead of retrying every step.
func laneTickLanes(s *udpSession, trunk *muxTrunk,
	retx ...*udpPkt) bool {
	return laneTickLanesRetry(s, trunk, true, retx...)
}

func laneTickLanesRetry(s *udpSession, trunk *muxTrunk,
	retryStandalone bool, retx ...*udpPkt) bool {
	s.flushEssentialRetry()
	s.flushShedWin()
	if retryStandalone && s.ackWaiting {
		s.sendACK()
	}
	if retryStandalone && s.statusWaiting {
		s.sendStatus(s.statusPendingCode)
	}
	s.syncControlTurns()
	ordered := append([]*udpPkt{}, retx...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].urgent != ordered[j].urgent {
			return ordered[i].urgent
		}
		return ordered[i].seq < ordered[j].seq
	})
	burstBudget := retransmitBudget(s.cwnd, s.estRate, s.srtt)
	burstBytes := 0
	protectedSeq, _, hasProtected := s.protectedRetx()
	for _, pkt := range ordered {
		if !s.retxWaiting[pkt.seq] {
			continue
		}
		if burstBytes > 0 &&
			burstBytes+len(pkt.wire) > burstBudget &&
			!(hasProtected && pkt.seq == protectedSeq) {
			if hasProtected &&
				s.retxWaiting[protectedSeq] {
				continue
			}
			break
		}
		if s.retransmit(pkt) {
			burstBytes += len(pkt.wire)
		}
	}
	winSent := false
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
				if f.winGathered {
					chunk.winGathered++
					chunk.winGatheredCredit +=
						int64(f.winCredit)
				}
			}
			before := s.urgentPkts
			s.queueMuxCtrlChunk(chunk)
			winSent = payloadHasWin(chunk.data) &&
				s.urgentPkts > before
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

// A protected maximum packet keeps its gate affordable
// against every smaller spender: at exactly the
// protected gate, a small essential retransmission
// whose own gate is that level, a small WIN packet, a
// standalone ACK, and an essential first transmission
// all wait instead of spending down to their plain
// reserves, and the protected packet then sends. The
// protection is earned through competing ACK serves on
// the real path, not set up directly.
func TestLaneProtectedMaxRetxNotSkimmed(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	maxData := laneRetxPkt(s, 73, udpMaxDatagram, false)
	smallEss := laneRetxPkt(s, 200, paddedWireLen(24), false)
	smallEss.urgent = true
	smallEss.data = laneEssentialChunk(400).data
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	if s.retransmit(maxData) {
		t.Fatal("maximum packet sent at empty buckets")
	}
	for i := 0; i < retxAgeProtectUnits; i++ {
		s.urgentTokens = s.urgentTokenCap()
		s.urgentLast = time.Now()
		before := s.conn.(*captureWriter).count()
		s.sendACK()
		if s.conn.(*captureWriter).count() == before {
			t.Fatalf("competing ACK serve %d did not send", i)
		}
	}
	if seq, _, ok := s.protectedRetx(); !ok || seq != 73 {
		t.Fatalf("protected packet = %d %v, want seq 73", seq, ok)
	}
	gate := protectedRetxGate(maxData)
	s.urgentTokens = gate
	s.droppableTokens = s.droppableBurst()
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	if s.retransmit(smallEss) {
		t.Fatal("small essential retransmission skimmed the protected gate")
	}
	urgentBefore := s.urgentPkts
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if s.urgentPkts != urgentBefore {
		t.Fatal("small WIN packet skimmed the protected gate")
	}
	s.sendACK()
	if !s.ackWaiting {
		t.Fatal("ACK skimmed the protected gate")
	}
	s.queueMuxCtrlChunk(laneEssentialChunk(401))
	if len(s.essentialRetry) == 0 {
		t.Fatal("essential first transmission skimmed the protected gate")
	}
	if s.urgentTokens < gate || s.urgentTokens > gate+1 {
		t.Fatalf("protected gate skimmed: tokens=%v gate=%v",
			s.urgentTokens, gate)
	}
	if !s.retransmit(maxData) || maxData.retries != 1 {
		t.Fatalf("protected packet did not send at its gate: retries=%d tokens=%v",
			maxData.retries, s.urgentTokens)
	}
}

// Protected droppable turns serialize in gated order
// on share debt: the whole pool ages to eligibility in
// parallel, the first protected packet may spend the
// share bucket one packet below zero, the next
// eligible packet cannot take its turn until refill
// has repaid the debt, and attempting the pool out of
// order does not let a younger packet bypass ahead of
// the protected one.
func TestLaneProtectedShareDebtBudget(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	pool := []*udpPkt{
		laneRetxPkt(s, 72, udpMaxDatagram, true),
		laneRetxPkt(s, 73, udpMaxDatagram, true),
		laneRetxPkt(s, 74, udpMaxDatagram, true),
	}
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	for _, pkt := range pool {
		if s.retransmit(pkt) {
			t.Fatal("pool packet sent at empty buckets")
		}
	}
	for i := 0; i < retxAgeProtectUnits; i++ {
		s.urgentTokens = s.urgentTokenCap()
		s.urgentLast = time.Now()
		s.droppableLast = time.Now()
		before := s.conn.(*captureWriter).count()
		s.sendACK()
		if s.conn.(*captureWriter).count() == before {
			t.Fatalf("competing ACK serve %d did not send", i)
		}
	}
	for _, pkt := range pool {
		if age := s.retxWaitingAge[pkt.seq]; age !=
			retxAgeProtectUnits {
			t.Fatalf("pool seq %d age = %d, want parallel eligibility %d",
				pkt.seq, age, retxAgeProtectUnits)
		}
	}
	for i, pkt := range pool {
		if seq, _, ok := s.protectedRetx(); !ok ||
			seq != pkt.seq {
			t.Fatalf("protected packet = %d %v, want gated-order seq %d",
				seq, ok, pkt.seq)
		}
		s.urgentTokens = protectedRetxGate(pkt)
		if i == 0 {
			s.droppableTokens = 0
		}
		s.urgentLast, s.droppableLast = time.Now(), time.Now()
		for _, younger := range pool[i+1:] {
			if s.retransmit(younger) {
				t.Fatalf("younger seq %d bypassed ahead of protected seq %d",
					younger.seq, pkt.seq)
			}
		}
		if i > 0 && s.retransmit(pkt) {
			t.Fatalf("protected seq %d sent into unpaid share debt %v",
				pkt.seq, s.droppableTokens)
		}
		if i > 0 {
			refillExemptAfter(s, 2*time.Second)
			if s.droppableTokens < -1 {
				t.Fatalf("share debt not repaid by refill: %v",
					s.droppableTokens)
			}
			s.urgentTokens = protectedRetxGate(pkt)
			s.urgentLast, s.droppableLast =
				time.Now(), time.Now()
		}
		if !s.retransmit(pkt) {
			t.Fatalf("protected seq %d did not send: tokens=%v share=%v",
				pkt.seq, s.urgentTokens, s.droppableTokens)
		}
		if s.droppableTokens < -udpMaxDatagram-1 ||
			s.droppableTokens > -udpMaxDatagram+1 {
			t.Fatalf("share debt after protected turn = %v, want one packet below zero",
				s.droppableTokens)
		}
	}
}

// Protected turns alternate with competing lanes: with
// WIN credit, an ACK, and essential frames waiting, the
// second eligible packet holds its turn until competing
// first-transmission and standalone serves take their
// ration of the refill, and because WIN and essential
// have not served, the ration rises to its larger bound
// before the turn releases. Standalone serves alone do
// not release it at the plain ration, and the ration
// bound alone does not release it while held WIN
// credit is owed its first turn: that packet sends
// first, then the protected turn proceeds.
func TestLaneProtectedTurnCompetingRation(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	queueEssentialRetry(t, s, 2)
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit did not shed to held credit")
	}
	first := laneRetxPkt(s, 72, udpMaxDatagram, true)
	second := laneRetxPkt(s, 73, udpMaxDatagram, true)
	if s.retransmit(first) || s.retransmit(second) {
		t.Fatal("pool packet sent at empty buckets")
	}
	serveAck := func() {
		t.Helper()
		s.urgentTokens = s.urgentTokenCap()
		s.urgentLast, s.droppableLast = time.Now(), time.Now()
		before := s.conn.(*captureWriter).count()
		s.sendACK()
		if s.conn.(*captureWriter).count() == before {
			t.Fatal("competing ACK serve did not send")
		}
	}
	for i := 0; i < retxAgeProtectUnits; i++ {
		serveAck()
	}
	s.urgentTokens = 0
	s.urgentLast = time.Now()
	s.sendACK()
	if !s.ackWaiting {
		t.Fatal("ACK never deferred")
	}
	s.urgentTokens = protectedRetxGate(first)
	s.droppableTokens = 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	if !s.retransmit(first) {
		t.Fatal("first protected packet did not send")
	}
	refillExemptAfter(s, 2*time.Second)
	if s.retransmit(second) {
		t.Fatal("second protected turn bypassed competing ration")
	}
	for serve := 1; serve <= 16; serve++ {
		serveAck()
		s.urgentTokens = 0
		s.urgentLast = time.Now()
		s.sendACK()
		if !s.ackWaiting {
			t.Fatal("ACK never re-deferred")
		}
		if serve == 4 {
			// Plain ration met by ACK serves alone;
			// WIN and essential still wait unserved.
			s.urgentTokens = protectedRetxGate(second)
			s.droppableTokens = 0
			s.urgentLast, s.droppableLast =
				time.Now(), time.Now()
			if s.retransmit(second) {
				t.Fatal("second protected turn released at plain ration while WIN and essential waited unserved")
			}
		}
	}
	s.urgentTokens = protectedRetxGate(second)
	s.droppableTokens = 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	if s.retransmit(second) {
		t.Fatal("second protected turn released at ration bound while held WIN credit was owed its first turn")
	}
	// The owed WIN first packet sends, ending the owed
	// state, and the protected turn then proceeds.
	s.urgentTokens = s.urgentTokenCap()
	s.droppableTokens = s.droppableBurst()
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	before := s.urgentPkts
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if s.urgentPkts == before || s.winFirstTurnOwed() {
		t.Fatalf("owed WIN packet did not send: pkts=%d owed=%v",
			s.urgentPkts, s.winFirstTurnOwed())
	}
	s.urgentTokens = protectedRetxGate(second)
	s.droppableTokens = 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	if !s.retransmit(second) {
		t.Fatalf("second protected packet did not send after owed WIN turn: tokens=%v share=%v competing=%d",
			s.urgentTokens, s.droppableTokens,
			s.protectedCompetingBytes)
	}
}

// A pool of maximum-size WIN-carrying retransmissions
// gated behind distinct held shed WIN credit: each
// protected turn at a zero share balance charges the
// share bucket one maximum packet below zero, and the
// owed WIN first packet needs one smallest packet of
// share credit past zero, so turns taken as soon as
// the balance repaid reset it short of that gate on
// every cycle. The owed packet interleaves between
// protected turns instead: it sends within bounded
// simulated time after the first turn, the pool keeps
// draining behind it, and share debt stays within one
// maximum packet.
func TestLaneProtectedWinPoolShedWinInterleaves(t *testing.T) {
	s, trunk, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(laneWinChunk(q, 1))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit did not shed to held credit")
	}
	pool := make([]*udpPkt, 0, 8)
	for i := 0; i < 8; i++ {
		pkt := laneRetxPkt(s, uint64(72+i),
			udpMaxDatagram, true)
		pkt.data = laneWinChunk(q, 1).data
		pool = append(pool, pkt)
	}
	for _, pkt := range pool {
		if s.retransmit(pkt) {
			t.Fatal("pool packet sent at empty buckets")
		}
	}
	for i := 0; i < retxAgeProtectUnits; i++ {
		s.urgentTokens = s.urgentTokenCap()
		s.urgentLast, s.droppableLast = time.Now(), time.Now()
		before := s.conn.(*captureWriter).count()
		s.sendACK()
		if s.conn.(*captureWriter).count() == before {
			t.Fatalf("competing ACK serve %d did not send", i)
		}
	}
	s.urgentTokens = protectedRetxGate(pool[0])
	s.droppableTokens = 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	if !s.retransmit(pool[0]) {
		t.Fatal("first protected packet did not send")
	}
	if s.droppableTokens < -udpMaxDatagram-1 ||
		s.droppableTokens > -udpMaxDatagram+1 ||
		!s.shedWinFirstTurn() {
		t.Fatalf("after first turn share=%v shedOwed=%v, want one maximum packet of debt and an owed shed turn",
			s.droppableTokens, s.shedWinFirstTurn())
	}
	winAt := time.Duration(-1)
	poolSent := 1
	for step := 0; step < 1500; step++ {
		sim := time.Duration(step+1) * 20 * time.Millisecond
		refillExemptAfter(s, 20*time.Millisecond)
		if laneTickLanes(s, trunk, pool...) && winAt < 0 {
			winAt = sim
		}
		laneDrainUrgent(s, 1000)
		laneCheckCaps(t, s)
		if s.droppableTokens < -udpMaxDatagram-1 {
			t.Fatalf("share debt %v below one-packet floor at %v",
				s.droppableTokens, sim)
		}
		poolSent = 0
		for _, pkt := range pool {
			poolSent += pkt.retries
		}
		if winAt >= 0 && poolSent >= 4 {
			break
		}
	}
	if winAt < 0 || winAt > 5*time.Second {
		t.Fatalf("owed shed WIN credit starved behind WIN-carrying protected pool: winAt=%v poolSent=%d share=%v shed=%d",
			winAt, poolSent, s.droppableTokens, len(s.shedWin))
	}
	if poolSent < 4 {
		t.Fatalf("protected pool stalled behind owed WIN turn: poolSent=%d winAt=%v share=%v",
			poolSent, winAt, s.droppableTokens)
	}
}

// The migration ACK bypass is bounded to one packet of
// aggregate debt: it sends from an empty balance, a
// second migration confirming before refill repays the
// debt defers to the tick ACK retry instead of stacking
// debt, and against a protected gate it skims at most
// its own wire length, which refill restores.
func TestLaneMigrationAckDebtBound(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.sendMigrationACK()
	if got := s.conn.(*captureWriter).count(); got != 1 {
		t.Fatalf("migration ACK sends = %d, want 1", got)
	}
	if s.urgentTokens < -retxAgeUnitBytes-1 ||
		s.urgentTokens > -retxAgeUnitBytes+1 {
		t.Fatalf("aggregate debt after migration ACK = %v, want one packet below zero",
			s.urgentTokens)
	}
	s.sendMigrationACK()
	if got := s.conn.(*captureWriter).count(); got != 1 {
		t.Fatalf("second migration ACK sent into unpaid debt: sends = %d", got)
	}
	if !s.ackWaiting {
		t.Fatal("second migration ACK did not defer to tick retry")
	}
	if s.urgentTokens < -retxAgeUnitBytes-1 {
		t.Fatalf("aggregate debt stacked past one packet: %v",
			s.urgentTokens)
	}
	refillExemptAfter(s, 5*time.Second)
	s.sendACK()
	if s.ackWaiting {
		t.Fatal("deferred migration ACK did not send from refill")
	}

	s2, _, _ := slowExemptSession(t)
	s2.conn = &captureWriter{}
	s2.nextSeq = 1000
	maxData := laneRetxPkt(s2, 73, udpMaxDatagram, false)
	s2.urgentTokens, s2.droppableTokens = 0, 0
	s2.urgentLast, s2.droppableLast = time.Now(), time.Now()
	if s2.retransmit(maxData) {
		t.Fatal("maximum packet sent at empty buckets")
	}
	for i := 0; i < retxAgeProtectUnits; i++ {
		s2.urgentTokens = s2.urgentTokenCap()
		s2.urgentLast, s2.droppableLast = time.Now(), time.Now()
		s2.sendACK()
	}
	if seq, _, ok := s2.protectedRetx(); !ok || seq != 73 {
		t.Fatalf("protected packet = %d %v, want seq 73", seq, ok)
	}
	s2.urgentTokens = protectedRetxGate(maxData)
	s2.droppableTokens = s2.droppableBurst()
	s2.urgentLast, s2.droppableLast = time.Now(), time.Now()
	s2.sendMigrationACK()
	if s2.retransmit(maxData) {
		t.Fatal("protected packet sent below its gate after migration skim")
	}
	refillExemptAfter(s2, 200*time.Millisecond)
	if !s2.retransmit(maxData) {
		t.Fatalf("protected packet did not send after skim refill: tokens=%v",
			s2.urgentTokens)
	}
}

// The age unit is one exempt-bucket packet reaching the
// wire, however many lanes it serves, weighted by its
// wire length and applied to every gated episode in
// parallel: a WIN-carrying retransmission, a WIN first
// transmission, and an essential first transmission
// each age the waiting episodes by one smallest-packet
// unit, a retry flush batch ages by its packet count,
// and a maximum-size packet ages by ten units, capped
// at the threshold.
func TestLaneAgeUnitOnePerPacket(t *testing.T) {
	gateHead := func(s *udpSession) *udpPkt {
		head := laneRetxPkt(s, 73, udpMaxDatagram, false)
		s.urgentTokens, s.droppableTokens = 0, 0
		s.urgentLast, s.droppableLast = time.Now(), time.Now()
		if s.retransmit(head) {
			t.Fatal("head packet sent at empty buckets")
		}
		s.urgentTokens = s.urgentTokenCap()
		s.droppableTokens = s.droppableBurst()
		s.urgentLast, s.droppableLast = time.Now(), time.Now()
		return head
	}

	s, _, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.nextSeq = 1000
	head := gateHead(s)
	winRetx := laneRetxPkt(s, 74, paddedWireLen(24), false)
	winRetx.urgent = true
	winRetx.data = laneWinChunk(q, 1).data
	if !s.retransmit(winRetx) {
		t.Fatal("WIN retransmission did not send")
	}
	if age := s.retxWaitingAge[head.seq]; age != 1 {
		t.Fatalf("WIN retransmission aged head by %d, want 1", age)
	}

	s2, _, q2 := slowExemptSession(t)
	s2.conn = &captureWriter{}
	s2.nextSeq = 1000
	head2 := gateHead(s2)
	s2.queueMuxCtrlChunk(laneWinChunk(q2, 1))
	if age := s2.retxWaitingAge[head2.seq]; age != 1 {
		t.Fatalf("WIN first transmission aged head by %d, want 1", age)
	}

	s3, _, _ := slowExemptSession(t)
	s3.conn = &captureWriter{}
	s3.nextSeq = 1000
	head3 := gateHead(s3)
	s3.queueMuxCtrlChunk(laneEssentialChunk(400))
	if age := s3.retxWaitingAge[head3.seq]; age != 1 {
		t.Fatalf("essential first transmission aged head by %d, want 1", age)
	}

	s4, _, _ := slowExemptSession(t)
	s4.conn = &captureWriter{}
	s4.nextSeq = 1000
	queueEssentialRetry(t, s4, 2)
	head4 := gateHead(s4)
	s4.flushEssentialRetry()
	if len(s4.essentialRetry) != 0 {
		t.Fatalf("flush batch did not admit both entries: retry=%d",
			len(s4.essentialRetry))
	}
	if age := s4.retxWaitingAge[head4.seq]; age != 2 {
		t.Fatalf("flush batch of two aged head by %d, want 2", age)
	}

	s5, _, q5 := slowExemptSession(t)
	s5.conn = &captureWriter{}
	s5.nextSeq = 1000
	head5 := gateHead(s5)
	second5 := laneRetxPkt(s5, 74, udpMaxDatagram, false)
	s5.urgentTokens, s5.droppableTokens = 0, 0
	s5.urgentLast, s5.droppableLast = time.Now(), time.Now()
	if s5.retransmit(second5) {
		t.Fatal("second packet sent at empty buckets")
	}
	for serve := 1; serve <= 2; serve++ {
		s5.urgentTokens = s5.urgentTokenCap()
		s5.droppableTokens = s5.droppableBurst()
		s5.urgentLast, s5.droppableLast = time.Now(), time.Now()
		before := s5.urgentPkts
		s5.queueMuxCtrlChunk(laneWinChunk(q5, 85))
		if s5.urgentPkts == before {
			t.Fatalf("maximum WIN serve %d did not send", serve)
		}
		want := serve * udpMaxDatagram / retxAgeUnitBytes
		if want > retxAgeProtectUnits {
			want = retxAgeProtectUnits
		}
		for _, pkt := range []*udpPkt{head5, second5} {
			if age := s5.retxWaitingAge[pkt.seq]; age != want {
				t.Fatalf("maximum serve %d aged seq %d to %d, want parallel byte-weighted %d",
					serve, pkt.seq, age, want)
			}
		}
	}
}

// Large-pool property trace: thirty-two maximum-size
// droppable PING retransmissions gated together,
// attempted in seed-shuffled order every tick against
// small WIN, PING, ACK, STATUS, essential, and small
// essential retransmission supply, with peer
// acknowledgements delayed by simulated seconds
// instead of draining urgent volume instantly, and
// the per-tick retransmit burst budget and standalone
// retry deadline caps modeled in the tick harness.
// The pool's urgent volume starts past half the urgent
// bound, so droppable first transmissions shed there
// except the owed WIN turn, and PING supply sheds
// behind the retransmission hold instead of growing
// that volume. Each pool packet was first sent one
// simulated second before the trace, so its
// thirty-second oldest-unacked deadline falls at
// twenty-nine simulated seconds: the trace ends
// there, where production closes the session, rather
// than claiming a full pool drain the share refill
// cannot afford inside the deadline. Within it every
// pool packet ages in parallel to protection, share
// debt never passes one maximum packet below zero,
// pool turns progress at a refill-bound rate, each
// retransmitted packet beats its own first-sent
// deadline, and every competing lane episode stays
// bounded.
func TestLanePropertyLargePoolBoundedDebt(t *testing.T) {
	const (
		seeds     = 3
		poolSize  = 32
		step      = 50 * time.Millisecond
		deadline  = 29 * time.Second
		maxSteps  = int(deadline / step)
		firstSeq  = 1000
		ackDelay  = 40 // steps, first transmissions
		poolDelay = 60 // steps, sent pool packets
		epBound   = 20 * time.Second
	)
	type episode struct {
		since time.Duration
		max   time.Duration
	}
	// Small supply and maximum-size WIN supply: byte
	// weighting bounds eligibility by competing volume
	// in both, where serve-count aging under maximum
	// supply stretched one episode's eligibility to
	// sixteen maximum-packet refill phases.
	for _, maxSupply := range []bool{false, true} {
		for seed := int64(1); seed <= seeds; seed++ {
			rng := rand.New(rand.NewSource(1000 + seed))
			s, trunk, q := slowExemptSession(t)
			s.conn = &captureWriter{}
			s.nextSeq = firstSeq
			queueEssentialRetry(t, s, 2)
			pool := make([]*udpPkt, 0, poolSize)
			firstSentAt := map[uint64]time.Duration{}
			for i := 0; i < poolSize; i++ {
				pkt := laneRetxPkt(s, uint64(100+i),
					udpMaxDatagram, true)
				pkt.urgentWire = udpMaxDatagram
				pool = append(pool, pkt)
				// laneRetxPkt first-sent one second
				// before the trace starts.
				firstSentAt[pkt.seq] = -time.Second
			}
			smallEss := laneRetxPkt(s, 200, paddedWireLen(24), false)
			smallEss.urgent = true
			smallEss.urgentWire = paddedWireLen(24)
			smallEss.data = laneEssentialChunk(400).data
			// The unacked pool is urgent volume past
			// half the bound (32 maximum packets),
			// as a mixed essential and droppable
			// backlog leaves it; first transmissions
			// in the trace must shed against that
			// volume, not against an empty counter.
			s.urgentPkts = poolSize + 1
			s.urgentByt = poolSize*udpMaxDatagram +
				paddedWireLen(24)
			if s.urgentByt < urgentMaxByt/2 {
				t.Fatalf("seed %d: pool urgent volume %d below half bound",
					seed, s.urgentByt)
			}
			s.urgentTokens, s.droppableTokens = 0, 0
			s.urgentLast, s.droppableLast = time.Now(), time.Now()
			order := rng.Perm(poolSize)
			for _, i := range order {
				if s.retransmit(pool[i]) {
					t.Fatalf("seed %d: pool packet sent at empty buckets", seed)
				}
			}
			if len(s.retxWaiting) != poolSize {
				t.Fatalf("seed %d: gated pool = %d, want %d",
					seed, len(s.retxWaiting), poolSize)
			}
			ackDue := map[uint64]int{}
			seenUrgent := map[uint64]bool{}
			retriesSeen := map[uint64]int{}
			sentAt := map[uint64]time.Duration{}
			sent := 0
			winSends, headChanges := 0, 0
			pingAttempts, pingSends := 0, 0
			pingSendsWhileHalf, halfBoundSteps := 0, 0
			minShare := 0.0
			ackEp := episode{since: -1}
			statusEp := episode{since: -1}
			winEp := episode{since: -1}
			headEp := episode{since: -1}
			headSid := uint32(0)
			note := func(ep *episode, waiting, served bool,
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
			ackPacket := func(seq uint64) {
				pkt := s.unacked[seq]
				if pkt == nil {
					return
				}
				delete(s.unacked, seq)
				if pkt.urgent {
					if s.urgentPkts > 0 {
						s.urgentPkts--
					}
					s.urgentByt -= pkt.urgentWire
					if s.urgentByt < 0 {
						s.urgentByt = 0
					}
				}
				if seq >= firstSeq && pkt.urgent {
					s.inflight -= len(pkt.data)
					if s.inflight < 0 {
						s.inflight = 0
					}
				}
				for _, f := range pkt.essentialFrames {
					if s.essentialInFlight[f] <= 1 {
						delete(s.essentialInFlight, f)
					} else {
						s.essentialInFlight[f]--
					}
				}
			}
			eligibleAt := time.Duration(-1)
			essentialSid := uint32(1000)
			for i := 0; i < maxSteps; i++ {
				sim := time.Duration(i+1) * step
				refillExemptAfter(s, step)
				for seq, due := range ackDue {
					if due <= i {
						ackPacket(seq)
						delete(ackDue, seq)
					}
				}
				winSent := false
				events := []int{0, 1, 2, 3, 4, 5}
				rng.Shuffle(len(events), func(a, b int) {
					events[a], events[b] = events[b], events[a]
				})
				for _, ev := range events {
					switch ev {
					case 0: // WIN credit
						if rng.Float64() < 0.45 {
							frames := 1
							if maxSupply {
								frames = 85
							}
							before := s.urgentPkts
							s.queueMuxCtrlChunk(
								laneWinChunk(q, frames))
							winSent = winSent ||
								s.urgentPkts > before
						}
					case 1: // PING filler
						if rng.Float64() < 0.3 {
							pingAttempts++
							half := s.urgentPkts >= urgentMaxPkts/2 ||
								s.urgentByt >= urgentMaxByt/2
							before := s.urgentPkts
							s.queueMuxCtrlChunk(lanePingChunk())
							if s.urgentPkts > before {
								pingSends++
								if half {
									pingSendsWhileHalf++
								}
							}
						}
					case 2: // ACK supply
						if rng.Float64() < 0.35 {
							s.sendACK()
						}
					case 3: // STATUS supply
						if rng.Float64() < 0.3 {
							s.sendStatus(statusOK)
						}
					case 4: // essential first transmission
						if i%10 == 9 {
							essentialSid++
							s.queueMuxCtrlChunk(
								laneEssentialChunk(essentialSid))
						}
					case 5: // small essential retransmission
						s.retransmit(smallEss)
					}
				}
				var waiting []*udpPkt
				for _, idx := range rng.Perm(poolSize) {
					if s.retxWaiting[pool[idx].seq] {
						waiting = append(waiting, pool[idx])
					}
				}
				// Standalone tick retries are deadline
				// capped at 250ms in production; the
				// 50ms step retries them every fifth
				// tick, not every step.
				winSent = laneTickLanesRetry(s, trunk,
					i%5 == 4, waiting...) || winSent
				for seq, pkt := range s.unacked {
					if seq >= firstSeq && pkt.urgent &&
						!seenUrgent[seq] {
						seenUrgent[seq] = true
						ackDue[seq] = i + ackDelay
					}
				}
				for _, pkt := range pool {
					if pkt.retries > retriesSeen[pkt.seq] {
						retriesSeen[pkt.seq] = pkt.retries
						sent++
						sentAt[pkt.seq] = sim
						ackDue[pkt.seq] = i + poolDelay
						// Per-episode first-sent
						// deadline: the tick closes
						// the session when the oldest
						// unacked packet passes thirty
						// seconds from first
						// transmission, so a
						// retransmission counted as
						// progress must beat its own
						// packet's deadline, not a
						// budget restarted at the
						// retransmission.
						if sim-firstSentAt[pkt.seq] >
							30*time.Second {
							t.Fatalf("seed %d: pool seq %d retransmitted at %v, past first-sent deadline %v",
								seed, pkt.seq, sim,
								firstSentAt[pkt.seq]+30*time.Second)
						}
					}
				}
				if s.droppableTokens < minShare {
					minShare = s.droppableTokens
				}
				if s.droppableTokens < -udpMaxDatagram-1 {
					t.Fatalf("seed %d step %d: share debt %v below one-packet floor",
						seed, i, s.droppableTokens)
				}
				if s.urgentTokens < -retxAgeUnitBytes-1 {
					t.Fatalf("seed %d step %d: aggregate debt %v below one-packet floor",
						seed, i, s.urgentTokens)
				}
				if eligibleAt < 0 {
					eligible := true
					for _, pkt := range pool {
						if s.retxWaiting[pkt.seq] &&
							s.retxWaitingAge[pkt.seq] <
								retxAgeProtectUnits {
							eligible = false
							break
						}
					}
					if eligible {
						eligibleAt = sim
					}
				}
				laneCheckCaps(t, s)
				if len(s.essentialRetry) > essentialRetryCap {
					t.Fatalf("seed %d step %d: essential retry queue unbounded: %d",
						seed, i, len(s.essentialRetry))
				}
				if s.urgentPkts > urgentMaxPkts ||
					s.urgentByt > urgentMaxByt {
					t.Fatalf("seed %d step %d: urgent volume %d packets %d bytes past full bound",
						seed, i, s.urgentPkts, s.urgentByt)
				}
				if s.urgentPkts >= urgentMaxPkts/2 ||
					s.urgentByt >= urgentMaxByt/2 {
					halfBoundSteps++
				}
				if winSent {
					winSends++
				}
				note(&ackEp, s.ackWaiting, !s.ackWaiting, sim)
				note(&statusEp, s.statusWaiting,
					!s.statusWaiting, sim)
				note(&winEp, s.winWaiting(), winSent, sim)
				if len(s.essentialRetryOrder) > 0 {
					head := s.essentialRetryOrder[0].sid
					if head != headSid {
						note(&headEp, true, headSid != 0, sim)
						if headSid != 0 {
							headChanges++
						}
						headSid = head
						if headEp.since < 0 {
							headEp.since = sim
						}
					}
				} else {
					note(&headEp, false, headSid != 0, sim)
					headSid = 0
				}
			}
			// The trace ends at the pool's first-sent
			// deadline with pool packets still
			// unacked: production closes the session
			// there, so progress is what sent inside
			// the deadline, not a drain past it.
			if sent >= poolSize {
				t.Fatalf("seed %d: pool drained %d packets inside deadline, want deadline-bounded progress",
					seed, sent)
			}
			oldestUnacked := time.Duration(0)
			foundUnacked := false
			for _, pkt := range pool {
				if s.unacked[pkt.seq] != nil {
					oldestUnacked = firstSentAt[pkt.seq]
					foundUnacked = true
					break
				}
			}
			if !foundUnacked ||
				deadline-oldestUnacked < 30*time.Second {
				t.Fatalf("seed %d: no pool packet at its first-sent deadline: oldest=%v sent=%d",
					seed, oldestUnacked, sent)
			}
			// Parallel byte-weighted aging: the whole
			// pool is protection-eligible after the
			// threshold competing volume, well inside
			// the thirty-second deadlines, not after
			// one aging phase per packet.
			if eligibleAt < 0 || eligibleAt > 15*time.Second {
				t.Fatalf("seed %d: pool eligibility at %v, want bounded well under deadline",
					seed, eligibleAt)
			}
			// Pool progress inside the deadline is
			// refill-bound both ways: share refill
			// over the trace affords at most fifteen
			// maximum share charges from an empty
			// balance with one packet of debt, so
			// more means protected turns bypassed
			// the share rate; far fewer means the
			// pool starved behind the churn.
			if sent < 6 || sent > 15 {
				t.Fatalf("seed %d: pool sent %d inside deadline, want refill-bound progress",
					seed, sent)
			}
			// PING supply was attempted throughout,
			// shed at the half bound and behind the
			// retransmission hold, and never grew
			// urgent volume past the half bound.
			if pingAttempts == 0 || pingSendsWhileHalf != 0 ||
				halfBoundSteps == 0 {
				t.Fatalf("seed %d: PING supply attempts=%d sends=%d sendsWhileHalf=%d halfSteps=%d",
					seed, pingAttempts, pingSends,
					pingSendsWhileHalf, halfBoundSteps)
			}
			if pingSends != 0 {
				t.Fatalf("seed %d: PING filler sent %d packets behind the gated pool hold",
					seed, pingSends)
			}
			for lane, ep := range map[string]*episode{
				"ack": &ackEp, "status": &statusEp,
				"win": &winEp,
			} {
				if ep.since >= 0 && deadline-ep.since > ep.max {
					ep.max = deadline - ep.since
				}
				if ep.max > epBound {
					t.Fatalf("seed %d: %s episode starved %v (bound %v) inside pool deadline",
						seed, lane, ep.max, epBound)
				}
			}
			// The essential head waits out the half
			// bound while pool acknowledgements drain
			// urgent volume; its bound is the retry
			// deadline itself, asserted below.
			if headEp.since >= 0 &&
				deadline-headEp.since > headEp.max {
				headEp.max = deadline - headEp.since
			}
			if winSends == 0 {
				t.Fatalf("seed %d: WIN lane made no progress: win=%d headChanges=%d",
					seed, winSends, headChanges)
			}
			if headEp.max > essentialRetryDeadline {
				t.Fatalf("seed %d: essential head episode %v past retry deadline %v",
					seed, headEp.max, essentialRetryDeadline)
			}
			t.Logf("maxSupply=%v seed %d: eligible=%v sent=%d/%d by deadline=%v minShare=%.0f max episodes ack=%v status=%v win=%v head=%v winSends=%d pingAttempts=%d halfSteps=%d",
				maxSupply, seed, eligibleAt, sent, poolSize,
				deadline, minShare,
				ackEp.max, statusEp.max, winEp.max, headEp.max,
				winSends, pingAttempts, halfBoundSteps)
		}
	}
}
