package main

import (
	"errors"
	"testing"
	"time"
)

// The Karn anchor bound is retained through the chunk that
// completes the seed window. App-limited accumulation before
// and after a Karn pause, completed by a backlogged crossing
// chunk, is measured over the accumulation span instead of
// the compressed post-pause spacing: at startup it seeds
// near that rate, and while an aged bound stands a rate far
// below half the bound retains the bound and the interval.
func TestCCKarnBoundRetainedThroughCrossingChunk(t *testing.T) {
	udpCCDelayCached.Store(true)
	now := time.Now()

	// Aged bound standing: 4000 app-limited bytes over 9s, a
	// Karn pause, more app-limited accumulation, then a
	// 1000-byte backlogged crossing chunk 50ms after the
	// previous chunk. Counted bytes total 6000 over the
	// 9.2s accumulation span.
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now,
		bwEst: 5e6, bwEstAt: now, lastRTTAt: now}
	u.ageCCLocked(now.Add(11 * time.Second))
	u.srtt = 50 * time.Millisecond
	for _, at := range []time.Duration{11, 14, 17, 20} {
		u.ccSampleLocked(50*time.Millisecond, 1000,
			now.Add(at*time.Second))
	}
	u.ccSampleLocked(0, 1000, now.Add(23*time.Second))
	u.ccSampleLocked(50*time.Millisecond, 1000, now.Add(26*time.Second))
	u.ccSampleLocked(50*time.Millisecond, 1000,
		now.Add(26*time.Second+50*time.Millisecond))
	u.ccSampleLocked(50*time.Millisecond, 1000,
		now.Add(26*time.Second+100*time.Millisecond))
	u.ccSampleLocked(50*time.Millisecond, 2000,
		now.Add(26*time.Second+150*time.Millisecond))
	if u.bwEst != 0 || !u.agedEpisode {
		t.Fatalf("app-limited accumulation seeded: bwEst=%v episode=%v",
			u.bwEst, u.agedEpisode)
	}
	u.backlogByt = 1 << 20
	u.ccSampleLocked(50*time.Millisecond, 1000,
		now.Add(26*time.Second+200*time.Millisecond))
	if u.bwEst != 0 || !u.agedEpisode || u.agedBw <= 0 {
		t.Fatalf("crossing chunk below half the aged bound seeded or cleared it: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
	if u.rateBytes < ccMinWindow {
		t.Fatalf("counted interval not kept through crossing chunk: rateBytes=%d",
			u.rateBytes)
	}

	// Startup, no aged episode: the same accumulation
	// completed by a 12288-byte backlogged resume chunk
	// 100ms after the previous chunk seeds near the
	// accumulation rate, not at the resume spacing rate.
	s := &udpSession{cwnd: 64 << 10, ssthresh: 2 << 20,
		ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
		minRTT: 50 * time.Millisecond, minRTTAt: now}
	for _, at := range []time.Duration{0, 3, 6, 9} {
		s.ccSampleLocked(50*time.Millisecond, 1000,
			now.Add(at*time.Second))
	}
	s.ccSampleLocked(0, 1000, now.Add(12*time.Second))
	s.ccSampleLocked(50*time.Millisecond, 1000, now.Add(15*time.Second))
	s.ccSampleLocked(50*time.Millisecond, 1000,
		now.Add(15*time.Second+50*time.Millisecond))
	s.ccSampleLocked(50*time.Millisecond, 1000,
		now.Add(15*time.Second+100*time.Millisecond))
	s.ccSampleLocked(50*time.Millisecond, 2000,
		now.Add(15*time.Second+150*time.Millisecond))
	if s.bwEst != 0 {
		t.Fatalf("app-limited accumulation seeded at startup: %v", s.bwEst)
	}
	s.backlogByt = 1 << 20
	s.ccSampleLocked(50*time.Millisecond, 12288,
		now.Add(15*time.Second+250*time.Millisecond))
	if want := float64(ccMinWindow) / 9.25; s.bwEst < want*0.8 || s.bwEst > want*1.25 {
		t.Fatalf("startup resume seed = %v, want near %v", s.bwEst, want)
	}
}

// App-limited bytes alone never seed or clear an aged bound:
// a 1-byte app-limited completing chunk over a minimum
// window of counted accumulation leaves the bound and pacing
// standing in both modes, and a backlogged completion far
// below half the bound retains it too. Sustained delivery
// near the bound seeds in delay mode and lifts in AIMD mode.
func TestCCAppLimitedChunkDoesNotSeedOrClearAged(t *testing.T) {
	now := time.Now()
	pkt := udpMaxChunk + udpDataPrefix
	mk := func() *udpSession {
		return &udpSession{cwnd: ccMinWindow, ssthresh: ccMinWindow,
			ceiling: 400e6 / 8, srtt: 50 * time.Millisecond,
			minRTT: 50 * time.Millisecond, minRTTAt: now,
			lastRTTAt: now, agedBw: 11600, agedBase: 11600,
			agedSince: now, agedEpisode: true}
	}

	udpCCDelayCached.Store(true)
	u := mk()
	for i := 0; i < 5; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(i)*time.Second))
	}
	u.backlogByt = ccSeedChunk - 1
	u.ccSampleLocked(50*time.Millisecond, 1, now.Add(5*time.Second))
	if u.bwEst != 0 || u.agedBw != 11600 || !u.agedEpisode {
		t.Fatalf("1-byte app-limited chunk seeded or cleared aged bound: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}
	if rate := u.paceRateLocked(); rate < 11600*0.99 || rate > 11600*1.01 {
		t.Fatalf("pacing after app-limited chunk = %v, want aged bound 11600",
			rate)
	}
	u.backlogByt = 1 << 20
	u.ccSampleLocked(50*time.Millisecond, pkt,
		now.Add(5*time.Second+100*time.Millisecond))
	if u.bwEst != 0 || !u.agedEpisode {
		t.Fatalf("backlogged completion below half the aged bound seeded or cleared it: bwEst=%v episode=%v",
			u.bwEst, u.agedEpisode)
	}
	for i := 1; i <= 5 && u.bwEst == 0; i++ {
		u.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(5*time.Second+100*time.Millisecond+
				time.Duration(i)*10*time.Millisecond))
	}
	if u.bwEst <= 0 || u.agedEpisode || u.agedBw != 0 {
		t.Fatalf("sustained delivery near the bound did not seed and clear: bwEst=%v aged=%v episode=%v",
			u.bwEst, u.agedBw, u.agedEpisode)
	}

	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	a := mk()
	for i := 0; i < 4; i++ {
		a.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(time.Duration(i)*time.Second))
	}
	a.backlogByt = ccSeedChunk - 1
	a.ccSampleLocked(50*time.Millisecond, 1, now.Add(4*time.Second))
	if a.agedBw != 11600 || !a.agedEpisode {
		t.Fatalf("1-byte app-limited chunk lifted AIMD bound: aged=%v episode=%v",
			a.agedBw, a.agedEpisode)
	}
	a.backlogByt = 1 << 20
	a.ccSampleLocked(50*time.Millisecond, pkt, now.Add(5*time.Second))
	if a.agedBw != 11600 || !a.agedEpisode {
		t.Fatalf("backlogged completion below half the aged bound lifted it: aged=%v episode=%v",
			a.agedBw, a.agedEpisode)
	}
	for i := 0; i < 5; i++ {
		a.ccSampleLocked(50*time.Millisecond, pkt,
			now.Add(5*time.Second+time.Duration(i)*100*time.Millisecond))
	}
	if a.agedBw != 23200 {
		t.Fatalf("sustained delivery near the bound did not lift AIMD bound: aged=%v, want 23200",
			a.agedBw)
	}
}

// floorRateSession is a session pacing at the one-packet
// floor with full exempt and droppable buckets.
func floorRateSession(t *testing.T, now time.Time) *udpSession {
	t.Helper()
	udpCCDelayCached.Store(true)
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.rwndRemote = 1 << 20
	u.bwEst = 100 // pacing at the one-packet floor
	u.minRTT, u.minRTTAt, u.srtt = 900*time.Millisecond, now, 900*time.Millisecond
	u.lastRTTAt = now
	u.lastPace = now
	rate := u.paceRateLocked()
	u.tokens = paceBurst(rate)
	u.exemptTokens = ccExemptBurst(rate, u.cwnd)
	u.exemptLast = now
	u.droppableTokens = ccDroppableBurst(rate)
	u.droppableLast = now
	return u
}

// A fast retransmit must leave the droppable gate
// affordable while a WIN packet waits: at the pacing floor
// the aggregate burst is 2448 and a maximum droppable packet
// needs the 3116 floor above the reserves, so the WIN sends
// from the full bucket first and the retransmit follows
// instead of skimming refill increments ahead of it.
func TestFastRetransmitLeavesWinRoom(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	rate := u.paceRateLocked()
	burst := ccExemptBurst(rate, u.cwnd)
	reserve := ccEssentialReserve(burst)
	if burst != 2448 || reserve != 1224 ||
		ccAckExemptFloor(burst, reserve) != 3116 {
		t.Fatalf("floor buckets: burst=%v reserve=%v floor=%v, want 2448/1224/3116",
			burst, reserve, ccAckExemptFloor(burst, reserve))
	}
	u.mu.Lock()
	retx := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		sentAt: now.Add(-time.Second), firstSent: now.Add(-time.Second)}
	u.allocLocked(retx)
	u.backlogByt -= udpMaxChunk
	u.backlogPkts--
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.retxNow[1] = true
	win := &udpPkt{seq: 2, data: make([]byte, 417), urgent: true,
		dropByt: 417, win: true}
	u.allocLocked(win)
	u.maxSentSeq = 1
	u.nextSeq = 3
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		winAt, retried := win.sentAt, retx.retries > 0
		retxAt := retx.sentAt
		u.mu.Unlock()
		if retried && !winAt.IsZero() {
			if !winAt.Before(retxAt) {
				t.Fatalf("fast retransmit sent at %v before WIN at %v",
					retxAt, winAt)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("WIN or fast retransmit did not progress")
}

// Essential and droppable frames are never packed into one
// urgent packet, and a mixed packet charges the droppable
// share for its droppable portion and the aggregate bucket
// for the whole packet.
func TestMixedEssentialDroppableChargedAndSplit(t *testing.T) {
	now := time.Now()
	u := floorRateSession(t, now)
	var buf []byte
	buf = appendMuxFrame(buf, muxFrame(1, muxSYN, 0, nil))
	buf = appendMuxFrame(buf, muxFrame(2, muxWIN, 0, []byte{0, 0, 0, 1}))
	buf = appendMuxFrame(buf, muxFrame(0, muxPING, 0, nil))
	queued, err := u.WriteUrgent(buf)
	if err != nil || queued != len(buf) {
		t.Fatalf("WriteUrgent mixed frames: queued=%d err=%v, want %d",
			queued, err, len(buf))
	}
	u.mu.Lock()
	if len(u.seqOrder) != 2 {
		t.Fatalf("mixed frames packed into %d packets, want 2 split packets",
			len(u.seqOrder))
	}
	first := u.unacked[u.seqOrder[0]]
	second := u.unacked[u.seqOrder[1]]
	if !first.essential || first.dropByt != 0 {
		t.Fatalf("first packet essential=%v dropByt=%d, want essential only",
			first.essential, first.dropByt)
	}
	if second.essential || second.dropByt != len(second.data) {
		t.Fatalf("second packet essential=%v dropByt=%d data=%d, want droppable only",
			second.essential, second.dropByt, len(second.data))
	}
	u.mu.Unlock()
	u.kill(errors.New("test done"))

	// A mixed packet charges both buckets in proportion.
	m := floorRateSession(t, now)
	m.mu.Lock()
	pkt := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, essential: true, dropByt: 1000}
	m.allocLocked(pkt)
	m.nextSeq = 2
	exemptBefore, droppableBefore := m.exemptTokens, m.droppableTokens
	m.mu.Unlock()
	go m.sendLoop()
	defer m.kill(errors.New("test done"))
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		sent := !pkt.sentAt.IsZero()
		exemptSpent := exemptBefore - m.exemptTokens
		droppableSpent := droppableBefore - m.droppableTokens
		m.mu.Unlock()
		if sent {
			if droppableSpent < 500 {
				t.Fatalf("mixed packet droppable share charge = %v, want most of the packet",
					droppableSpent)
			}
			if ratio := droppableSpent / exemptSpent; ratio < 0.7 || ratio > 0.95 {
				t.Fatalf("mixed packet charge ratio = %v, want near %v",
					ratio, 1000.0/udpMaxChunk)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("mixed packet did not send")
}

// Droppable retransmissions respect the droppable share
// bucket and the aggregate reserves like first
// transmissions, deferred until both afford them, while
// essential control is never blocked by the droppable lane.
func TestDroppableRetransmitRespectsShareAndReserve(t *testing.T) {
	now := time.Now()

	// Share bucket empty: the droppable retransmit waits
	// for share refill, the essential packet goes at once.
	u := floorRateSession(t, now)
	u.droppableTokens = 0
	u.mu.Lock()
	drop := &udpPkt{seq: 1, data: make([]byte, 100), urgent: true,
		dropByt: 100, sentAt: now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(drop)
	u.retxNow[1] = true
	essential := &udpPkt{seq: 2, data: make([]byte, 14),
		urgent: true, essential: true}
	u.allocLocked(essential)
	u.maxSentSeq = 1
	u.nextSeq = 3
	u.mu.Unlock()
	go u.sendLoop()
	deadline := time.Now().Add(2 * time.Second)
	essentialChecked := false
	for time.Now().Before(deadline) {
		u.mu.Lock()
		essentialSent := !essential.sentAt.IsZero()
		retried := drop.retries > 0
		u.mu.Unlock()
		if essentialSent && !essentialChecked {
			essentialChecked = true
			if retried {
				t.Fatal("droppable retransmit escaped the share bucket")
			}
		}
		if retried {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	u.kill(errors.New("test done"))
	if !essentialChecked {
		t.Fatal("essential packet blocked by droppable lane")
	}
	u.mu.Lock()
	retried := drop.retries > 0
	u.mu.Unlock()
	if !retried {
		t.Fatal("droppable retransmit never progressed after share refill")
	}

	// Aggregate bucket at the essential reserve: the
	// droppable retransmit waits for the reserves to
	// refill above it instead of spending the reserve.
	v := floorRateSession(t, now)
	rate := v.paceRateLocked()
	v.exemptTokens = ccEssentialReserve(ccExemptBurst(rate, v.cwnd))
	v.mu.Lock()
	drop = &udpPkt{seq: 1, data: make([]byte, 100), urgent: true,
		dropByt: 100, sentAt: now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	v.allocLocked(drop)
	v.retxNow[1] = true
	v.maxSentSeq = 1
	v.nextSeq = 2
	v.mu.Unlock()
	go v.sendLoop()
	defer v.kill(errors.New("test done"))
	time.Sleep(150 * time.Millisecond)
	v.mu.Lock()
	retried = drop.retries > 0
	v.mu.Unlock()
	if retried {
		t.Fatal("droppable retransmit spent the essential reserve")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		v.mu.Lock()
		retried = drop.retries > 0
		v.mu.Unlock()
		if retried {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("droppable retransmit never progressed after reserve refill")
}
