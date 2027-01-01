package main

import (
	"math"
	"testing"
	"time"
)

// A burst arriving at once raises the receive-rate
// estimate by at most its size over the integrator
// constant, and silence decays it on the same constant.
func TestRecvBurstBound(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	now := time.Now()
	burst := 50 * 1280
	for i := 0; i < 50; i++ {
		s.noteRecvWire(1280, now)
	}
	if limit := float64(burst) / 0.050; s.recvRate > limit {
		t.Fatalf("burst recvRate %v above burst/50ms %v",
			s.recvRate, limit)
	}
	held := s.recvRate
	s.noteRecvWire(1280, now.Add(100*time.Millisecond))
	want := held*math.Exp(-0.2) + 1280/recvRateTau.Seconds()
	if math.Abs(s.recvRate-want) > 1 {
		t.Fatalf("recvRate after 100ms silence %v, want %v",
			s.recvRate, want)
	}
}

// A published grant hint decays by its age: a rate
// proven before a silence does not size an initial
// window at its old value, and an expired outbound
// hint grants nothing.
func TestGrantHintStalenessDecay(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	now := time.Now()
	trunk.recvHint.Store(5_000_000)
	trunk.recvHintAt.Store(now.Add(-700 * time.Millisecond).UnixNano())
	trunk.rttHint.Store(int64(700 * time.Millisecond))
	trunk.rttHintAt.Store(now.UnixNano())
	rate, rtt := trunk.grantRateRTT()
	want := wireToPayload(5_000_000 * math.Exp(-1.4))
	if rate > want*1.05 || rtt != 700*time.Millisecond {
		t.Fatalf("decayed grant evidence rate %v rtt %v, want near %v",
			rate, rtt, want)
	}
	if target := trunk.initialGrantTarget(); target >= 2<<20 {
		t.Fatalf("stale hint sized initial window %d, want decayed",
			target)
	}
	trunk.recvHint.Store(0)
	trunk.rateHint.Store(5_000_000)
	trunk.rateHintAt.Store(now.Add(-11 * time.Second).UnixNano())
	if rate, _ := trunk.grantRateRTT(); rate != 0 {
		t.Fatalf("expired rate hint still grants at %v", rate)
	}
}

// Cap-limited samples neither enter the bandwidth
// filter nor rotate it, and a cap-limited sample seeds
// an estimate where none exists.
func TestCapLimitedSamplesExcludedAndSeed(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	bbrAckChunk(s, 38400, 1<<20)
	peak := s.bbr.bw
	round := s.bbr.round
	s.bbr.mode = bbrProbeBW
	s.bbr.cycleIdx = 2
	for i := 0; i < 12; i++ {
		last := bbrSend(s, 4800, time.Now().Add(-100*time.Millisecond))
		for _, pkt := range s.unacked {
			pkt.bbrCapLimited = true
		}
		s.sendBuf = make([]byte, 1<<20)
		s.onAck(last+1, 0, 2<<20, uint32(last))
	}
	if s.bbr.bw != peak {
		t.Fatalf("cap-limited rounds moved bw: %v -> %v", peak, s.bbr.bw)
	}
	if s.bbr.round != round {
		t.Fatalf("cap-limited rounds rotated filter: %d -> %d",
			round, s.bbr.round)
	}
	fresh := bbrTestSession()
	last := bbrSend(fresh, 4800, time.Now().Add(-100*time.Millisecond))
	for _, pkt := range fresh.unacked {
		pkt.bbrCapLimited = true
	}
	fresh.sendBuf = make([]byte, 1<<20)
	fresh.onAck(last+1, 0, 2<<20, uint32(last))
	if fresh.bbr.bw <= 0 {
		t.Fatal("cap-limited sample did not seed bw")
	}
}

// PROBE_BW entry randomizes the gain phase so flows
// starting together do not probe in lockstep.
func TestProbeBWPhaseRandomized(t *testing.T) {
	seen := map[int]bool{}
	now := time.Now()
	for i := 0; i < 64; i++ {
		s := &udpSession{}
		s.bbrEnterProbeBW(now, false)
		seen[s.bbr.cycleIdx] = true
	}
	if len(seen) < 4 {
		t.Fatalf("only %d distinct probe phases in 64 entries", len(seen))
	}
}

// Shrinking the charged window never releases budget
// still promised to the sender; it follows the promise
// down as credit is consumed or withheld.
func TestPromisedCreditChargedOnShrink(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	s := &muxStream{
		id: 7, trunk: trunk, dead: make(chan struct{}),
		inQ: newInboundQueue(4 << 20), outQ: newOutQueue(),
		targetWin: 4 << 20, winCeil: 4 << 20,
		peerCredit: (3 << 20) + (512 << 10), grantPending: 512 << 10,
	}
	if !s.inQ.push(make([]byte, 512<<10), false) {
		t.Fatal("queue setup refused")
	}
	s.mu.Lock()
	freed := s.shrinkWinLocked(minInitialWin)
	target := s.targetWin
	s.mu.Unlock()
	if freed != 0 || target != 4<<20 {
		t.Fatalf("shrink released promised credit: freed %d target %d",
			freed, target)
	}
	s.mu.Lock()
	s.peerCredit = 0
	s.grantPending = 0
	freed = s.shrinkWinLocked(minInitialWin)
	target = s.targetWin
	s.mu.Unlock()
	if target != 512<<10 || freed != (4<<20)-(512<<10) {
		t.Fatalf("shrink after promise consumed: freed %d target %d",
			freed, target)
	}
}

// Grant custody moves into peerCredit before the WIN
// frame queues, and a failed enqueue rolls it back.
func TestMaybeGrantPeerCreditCustody(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	mk := func(id uint32, register bool) *muxStream {
		s := &muxStream{
			id: id, trunk: trunk, dead: make(chan struct{}),
			inQ: newInboundQueue(1 << 20), outQ: newOutQueue(),
			targetWin: 1 << 20, winCeil: 1 << 20,
			grantPending: 64 << 10, lastAutotune: time.Now(),
		}
		if register {
			w.register(id, s.outQ)
			t.Cleanup(s.outQ.drain)
		}
		return s
	}
	s := mk(11, true)
	s.maybeGrant(true)
	s.mu.Lock()
	credit, pending := s.peerCredit, s.grantPending
	s.mu.Unlock()
	if credit != 64<<10 || pending != 0 {
		t.Fatalf("grant custody credit %d pending %d", credit, pending)
	}
	dead := mk(12, false)
	dead.maybeGrant(true)
	dead.mu.Lock()
	credit = dead.peerCredit
	dead.mu.Unlock()
	if credit != 0 {
		t.Fatalf("failed enqueue left peerCredit %d", credit)
	}
}

// Before the first delivery sample, pacing runs from
// the standing window over an assumed round, not at
// the configured ceiling, and data-prefix timestamps
// name one packet each.
func TestColdPacingAndSendTsUnique(t *testing.T) {
	bbrCfg(t)
	s := bbrTestSession()
	s.srtt = 0
	s.minRTT = 0
	rate := s.pacerRate()
	ceiling := cfg.udpMbps * 1e6 / 8
	if rate >= ceiling/10 {
		t.Fatalf("cold pacing rate %v near ceiling %v", rate, ceiling)
	}
	s.expect = 1
	s.pending = map[uint64][]byte{}
	prev := uint32(0)
	for i := 0; i < 200; i++ {
		_, ts := s.dataPrefix()
		if ts <= prev {
			t.Fatalf("sendTs %d not after previous %d", ts, prev)
		}
		prev = ts
	}
}
