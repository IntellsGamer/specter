package main

import (
	"net"
	"testing"
	"time"
)

// A trickle sender holding a maxed ceiling decays to
// twice its fair share on the clock, at any trickle
// rate: withholding earned credit alone cleared the
// excess at the consumption rate, so a kilobyte a
// second held the ceiling for hours and an idle
// sender held it indefinitely.
func TestServerTrickleCeilDecaysOnClock(t *testing.T) {
	const fair = 960 << 10
	for _, rate := range []int64{100, 1000, 31 << 10, 33 << 10} {
		trunk, w := regateWriter(t, 0)
		trunk.streams = map[uint32]*muxStream{}
		trunk.pending = map[uint32]*muxPending{}
		now := time.Now()
		s := &muxStream{
			id: 1, trunk: trunk,
			inQ:  newInboundQueue(muxMaxWindow),
			outQ: newOutQueue(), dead: make(chan struct{}),
			targetWin: fair, winCeil: muxMaxWindow,
			decayTarget: fair, decayCeilAt: now.Add(-120 * time.Second),
			recvRate: float64(rate), grantPending: rate,
			lastAutotune: now,
		}
		trunk.streams[1] = s
		w.register(1, s.outQ)
		s.maybeGrant(true)
		if ceil := s.ceilLocked(); ceil > 2*fair {
			t.Fatalf("rate %d: ceiling %d above twice fair %d after 120s of clock",
				rate, ceil, fair)
		}
		s.outQ.drain()
	}
	// The clock alone, applied second by second,
	// reaches twice the fair share well within 120s.
	trunk, _ := regateWriter(t, 0)
	now := time.Now()
	s := &muxStream{
		id: 1, trunk: trunk,
		inQ:  newInboundQueue(muxMaxWindow),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: fair, winCeil: muxMaxWindow,
		decayTarget: fair, decayCeilAt: now,
	}
	defer s.outQ.drain()
	reached := -1
	for sec := 1; sec <= 120; sec++ {
		s.mu.Lock()
		s.decayCeilLocked(now.Add(time.Duration(sec) * time.Second))
		ceil := s.ceilLocked()
		s.mu.Unlock()
		if ceil <= 2*fair && reached < 0 {
			reached = sec
		}
	}
	if reached < 0 || reached > 60 {
		t.Fatalf("ceiling reached twice fair at %ds, want within 60s", reached)
	}
}

// An idle stream's ceiling decays in the reclaim
// sweep, anchored when it went idle, without waiting
// for a grant it never makes.
func TestServerIdleCeilDecaysInSweep(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	trunk.reservationCount.Store(16)
	fair := trunk.fairWindowCap(0)
	now := time.Now()
	s := &muxStream{
		id: 1, trunk: trunk,
		inQ:  newInboundQueue(muxMaxWindow),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: muxMaxWindow, winCeil: muxMaxWindow,
		outReserved: minOutReserve, winCounted: true,
	}
	s.lastActivity.Store(now.Add(-70 * time.Second).UnixNano())
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()
	trunk.reclaimIdleWindows(now)
	if ceil := s.ceilLocked(); ceil > 2*fair {
		t.Fatalf("idle ceiling %d above twice fair %d after sweep",
			ceil, fair)
	}
	if s.targetWin != minInitialWin {
		t.Fatalf("idle charged window %d, want minimum", s.targetWin)
	}
}

// Withholding share is smooth across the old 32KiB/s
// threshold: rates just under and just over it withhold
// nearly the same share, not full versus half.
func TestServerDecayShareSmooth(t *testing.T) {
	under := decayShareMilli(31<<10, false)
	over := decayShareMilli(33<<10, false)
	if under-over > 50 || over < 500 || under > 1000 {
		t.Fatalf("share under=%d over=%d, want close smooth shares",
			under, over)
	}
	if got := decayShareMilli(100, false); got != 1000 {
		t.Fatalf("trickle share %d, want full", got)
	}
	if got := decayShareMilli(1<<20, false); got != 500 {
		t.Fatalf("bulk share %d, want half", got)
	}
}

// An established interactive stream with a small queue
// does not wait behind one oversize bulk frame per
// rate-sized batch on the server writer either.
func TestServerEstablishedSmallQueuePriority(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batchCap 2000
	for sid := uint32(1); sid <= 64; sid++ {
		addBulk(t, trunk, w, sid, 20)
	}
	small := newOutQueue()
	small.enqueue(outItem{
		frame: muxEncode(65, muxDATA, 0, make([]byte, 100)),
		data:  100,
	}, trunk.dead, trunk.dead)
	w.register(65, small)
	t.Cleanup(small.drain)
	for batch := 1; batch <= 4; batch++ {
		frames := w.gather()
		bulkServed := false
		for _, f := range frames {
			if len(f.frame) >= 8 && f.frame[4] == muxDATA {
				sid := uint32(f.frame[0])<<24 | uint32(f.frame[1])<<16 |
					uint32(f.frame[2])<<8 | uint32(f.frame[3])
				if sid == 65 {
					if !bulkServed && batch > 1 {
						t.Fatalf("interactive served in batch %d without bulk progress",
							batch)
					}
					return
				}
				bulkServed = true
			}
		}
		if !bulkServed {
			t.Fatalf("batch %d served no bulk frame", batch)
		}
	}
	t.Fatal("interactive frame not served within 4 batches")
}

// A standalone ACK deferred inside the early window
// does not latch the exempt lanes' reserves after the
// window expires: the tick retry clears the latch
// instead of returning with it standing.
func TestAckLatchClearsAfterEarlyExpiry(t *testing.T) {
	now := time.Now()
	s := &udpSession{
		mode: modeUDPMux, earlyAccept: true, earlyDgramsIn: 1,
		helloTime:           now.Add(-10 * time.Second),
		ackWaiting:          true,
		ackWaitStatusServed: true,
		ackDeadline:         now.Add(-time.Second),
	}
	s.sendACK()
	if s.ackWaiting || !s.ackDeadline.IsZero() ||
		s.ackWaitStatusServed {
		t.Fatalf("ack latch standing after early expiry: waiting=%v deadline=%v cross=%v",
			s.ackWaiting, s.ackDeadline, s.ackWaitStatusServed)
	}
}

// An amplification reservation that fails at write
// time is a pre-wire drop, not a write attempt, so
// callers refund the exempt charge; a real write
// error keeps it.
func TestSendControlAttemptedDistinguishesAmpDrop(t *testing.T) {
	s := &udpSession{peer: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9}}
	s.bytesRecv.Store(10)
	if sent, attempted := s.sendRawAttempted(make([]byte, 128), s.peer); sent || attempted {
		t.Fatalf("amp drop sent=%v attempted=%v, want false/false",
			sent, attempted)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	s.conn = conn
	s.validated = true
	if sent, attempted := s.sendRawAttempted(make([]byte, 128), s.peer); sent || !attempted {
		t.Fatalf("write error sent=%v attempted=%v, want false/true",
			sent, attempted)
	}
}
