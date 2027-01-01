package main

import (
	"testing"
	"time"
)

// Idle reclaim shrinking the window must not free the
// granted promise for fresh streams to promise
// against: the sum of parkable windows stays inside
// the admission budget, and every stream bursting its
// granted credit parks instead of being refused.
func TestServerIdleReclaimDoesNotRespendPromise(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	now := time.Now()
	var streams []*muxStream
	var tokens []*admissionReservation
	defer func() {
		for _, s := range streams {
			s.inQ.drain()
			s.outQ.drain()
		}
		for _, tok := range tokens {
			tok.release()
		}
	}()
	addStream := func(id uint32, win int64) *muxStream {
		tok := newAdmissionReservation(trunk)
		if !tok.add(win, minOutReserve) {
			t.Fatalf("stream %d reservation %d refused", id, win)
		}
		tokens = append(tokens, tok)
		s := &muxStream{
			id: id, trunk: trunk,
			inQ:  newInboundQueue(int(win)),
			outQ: newOutQueue(), dead: make(chan struct{}),
			targetWin: win, winCeil: win,
			creditGranted: win, ceilPromised: win,
			chargedWin: win, outReserved: minOutReserve,
			reservation: tok, winCounted: true,
			lastAutotune: now,
		}
		s.lastActivity.Store(now.UnixNano())
		trunk.streams[id] = s
		w.register(id, s.outQ)
		streams = append(streams, s)
		return s
	}
	var idle []*muxStream
	for i := uint32(1); i <= 4; i++ {
		idle = append(idle, addStream(i, 3<<20))
	}
	if got := trunk.grantedWin.Load(); got != 12<<20 {
		t.Fatalf("grantedWin %d, want %d", got, 12<<20)
	}
	// Idle past the reclaim threshold: windows shrink
	// to the minimum, but the promise stands charged.
	for _, s := range idle {
		s.lastActivity.Store(now.Add(-15 * time.Second).UnixNano())
	}
	trunk.reclaimIdleWindows(now)
	for _, s := range idle {
		if s.targetWin != minInitialWin {
			t.Fatalf("idle window %d, want minimum %d",
				s.targetWin, minInitialWin)
		}
		if s.chargedWin != 3<<20 {
			t.Fatalf("idle charged window %d, want standing "+
				"promise %d", s.chargedWin, 3<<20)
		}
	}
	if got := trunk.grantedWin.Load(); got != 12<<20 {
		t.Fatalf("grantedWin %d after idle reclaim, want %d",
			got, 12<<20)
	}
	// Fresh streams admit at the minimum and grow only
	// into budget the standing promise leaves.
	for i := uint32(5); i <= 8; i++ {
		s := addStream(i, minInitialWin)
		s.receivedSince = 1 << 20
		s.grantPending = 64 << 10
		s.lastAutotune = now.Add(-time.Second)
		s.maybeGrant(true)
	}
	var sum int64
	for _, s := range streams {
		sum += s.ceilPromised
	}
	if sum > autotuneWinBudget {
		t.Fatalf("sum of promised windows %d past budget %d",
			sum, autotuneWinBudget)
	}
	if got := trunk.grantedWin.Load(); got < sum {
		t.Fatalf("grantedWin %d below promised sum %d", got, sum)
	}
	// Every stream bursts its full granted credit; the
	// parked bound is the promise itself.
	chunk := make([]byte, 64<<10)
	for _, s := range streams {
		var sent int64
		for sent < s.ceilPromised {
			n := int64(len(chunk))
			if rem := s.ceilPromised - sent; rem < n {
				n = rem
			}
			if !s.inQ.pushParked(chunk[:n], false,
				int(s.ceilPromised)) {
				t.Fatalf("stream %d refused at %d of %d "+
					"granted credit", s.id, sent, s.ceilPromised)
			}
			sent += n
		}
	}
}
