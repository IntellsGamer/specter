package main

import (
	"crypto/cipher"
	"sync"
	"testing"
	"time"
)

// N trickle streams holding maximum windows decay to
// their fair share of the trunk queue budget by
// withholding earned credit: the promised sum stays
// inside the queue cap, and in-credit DATA after the
// decay is accepted instead of killing its stream.
// Growth is capped at the same fair share.
func TestClientGrantDecayFairShare(t *testing.T) {
	const n = 8
	trunk := &muxTrunk{
		streams:    map[uint32]*muxStream{},
		winPending: map[uint32]winEntry{},
	}
	trunk.liveStreams.Store(n)
	fair := trunk.fairRecvTgt()
	if fair*n >= muxTrunkQueueCap {
		t.Fatalf("fair share sum %d reaches queue cap %d",
			fair*n, muxTrunkQueueCap)
	}
	now := time.Now()
	var streams []*muxStream
	for i := 0; i < n; i++ {
		s := &muxStream{
			trunk: trunk, id: uint32(i + 1),
			changed:    make(chan struct{}),
			recvTgt:    muxMaxWin,
			lastAssess: now.Add(-2 * time.Second),
		}
		streams = append(streams, s)
		// Trickle consumption: each grant withholds
		// in full toward the fair target.
		for s.recvTgt > fair {
			s.mu.Lock()
			s.consumed = 256 << 10
			grant := s.grantLocked(now)
			s.mu.Unlock()
			if grant != 0 {
				t.Fatalf("trickle grant %d not withheld",
					grant)
			}
		}
		if s.recvTgt != fair {
			t.Fatalf("stream %d recvTgt %d, want fair %d",
				i, s.recvTgt, fair)
		}
	}
	// Every stream's queue full to its fair window
	// still leaves headroom: the next in-credit DATA
	// frame is accepted, not a stream kill.
	var queued int64
	for _, s := range streams {
		s.inBytes = int(fair) - 4096
		queued += int64(s.inBytes)
	}
	trunk.queued.Store(queued)
	if !streams[0].pushInbound(make([]byte, 4096), false) {
		t.Fatal("in-credit DATA after decay refused")
	}

	// Growth caps at the fair share, not the maximum
	// window, while n streams share the trunk.
	g := &muxStream{
		trunk: trunk, id: 99,
		changed:   make(chan struct{}),
		recvTgt:   muxInitWin,
		totalRead: muxInitWin,
	}
	for g.recvTgt < fair {
		g.mu.Lock()
		g.consumed = 16 << 10
		g.totalRead += g.recvTgt
		g.grantLocked(now)
		g.mu.Unlock()
	}
	if g.recvTgt != fair {
		t.Fatalf("growth recvTgt %d, want fair cap %d",
			g.recvTgt, fair)
	}
}

// DATA sequenced after a parked FIN is not accepted,
// credited, or parked; the gap fill ahead of the FIN
// still delivers and the FIN then lands.
func TestDataAfterParkedFIN(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	prefix := make([]byte, udpDataPrefix)
	u.handleDatagram(serverDatagram(u, udpFIN, 3, prefix, false))
	if u.finSeq != 3 {
		t.Fatalf("finSeq = %d, want 3", u.finSeq)
	}
	after := append(append([]byte{}, prefix...), []byte("late")...)
	u.handleDatagram(serverDatagram(u, udpData, 4, after, false))
	if _, ok := u.pending[4]; ok {
		t.Fatal("DATA after parked FIN was parked")
	}
	if u.maxSeen != 3 {
		t.Fatalf("maxSeen = %d, want 3", u.maxSeen)
	}
	// Fill the gap: DATA 1, DATA 2, FIN 3 delivers.
	u.handleDatagram(serverDatagram(u, udpData, 1,
		append(append([]byte{}, prefix...), 'a'), false))
	u.handleDatagram(serverDatagram(u, udpData, 2,
		append(append([]byte{}, prefix...), 'b'), false))
	if !u.recvFIN {
		t.Fatal("FIN did not deliver after gap fill")
	}
}

// MUXCTRL sequenced after a parked FIN is not dispatched
// or parked.
func TestMuxCtrlAfterParkedFIN(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	prefix := make([]byte, udpDataPrefix)
	u.handleDatagram(serverDatagram(u, udpFIN, 3, prefix, false))
	win := appendMuxFrame(nil,
		muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	data := append(append([]byte{}, prefix...), win...)
	u.handleDatagram(serverDatagram(u, udpMuxCtrl, 4, data, false))
	if _, ok := u.pending[4]; ok {
		t.Fatal("MUXCTRL after parked FIN was parked")
	}
	if u.maxSeen != 3 {
		t.Fatalf("maxSeen = %d, want 3", u.maxSeen)
	}
}

// Early seal/open are atomic with retirement: after
// retireEarly no early seal or open succeeds, including
// under concurrent retirement.
func TestEarlyKeyRetirementAtomic(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	ad := adFor(transportUDP, u.mode, 0, udpData, 1, u.sid)
	if out := u.ks.sealEarlyC2S(nil, 1, []byte("pt"), ad); out == nil {
		t.Fatal("early seal before retirement failed")
	}
	u.ks.retireEarly()
	if out := u.ks.sealEarlyC2S(nil, 2, []byte("pt"), ad); out != nil {
		t.Fatal("early seal after retirement succeeded")
	}
	if out := u.ks.sealHello(nil, 0, []byte("pt"), ad); out != nil {
		t.Fatal("hello seal after retirement succeeded")
	}
	if _, err := u.ks.openEarlyS2C(
		func(cipher.AEAD, []byte) ([]byte, error) {
			return nil, nil
		}); err == nil {
		t.Fatal("early open after retirement succeeded")
	}
}

// Concurrent early seals racing retirement never seal
// with cleared key material.
func TestEarlyKeyRetirementRace(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	ad := adFor(transportUDP, u.mode, 0, udpData, 1, u.sid)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(seq uint64) {
			defer wg.Done()
			for j := uint64(0); j < 200; j++ {
				_ = u.ks.sealEarlyC2S(nil, seq+j,
					[]byte("pt"), ad)
			}
		}(uint64(i * 1000))
	}
	u.ks.retireEarly()
	wg.Wait()
	if out := u.ks.sealEarlyC2S(nil, 99999, []byte("pt"), ad); out != nil {
		t.Fatal("early seal after retirement succeeded")
	}
}

// Every client sequence allocation path terminates the
// session at the ceiling instead of sealing or queueing
// past it.
func TestClientSeqCeilingTerminates(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.nextSeq = seqCeiling
	if _, err := u.tryWrite([]byte("x")); err == nil {
		t.Fatal("tryWrite at ceiling succeeded")
	}
	if !u.dead {
		t.Fatal("tryWrite at ceiling did not terminate")
	}

	u2 := testUDPSession(t, modeUDPMux)
	u2.nextSeq = seqCeiling
	win := appendMuxFrame(nil,
		muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	if _, err := u2.WriteUrgent(win); err == nil {
		t.Fatal("WriteUrgent at ceiling succeeded")
	}
	if !u2.dead {
		t.Fatal("WriteUrgent at ceiling did not terminate")
	}

	u3 := testUDPSession(t, modeUDPStream)
	u3.nextSeq = seqCeiling
	_ = queueEarlyData(u3, []byte("early"), true)
	if !u3.dead {
		t.Fatal("queueEarlyData at ceiling did not terminate")
	}
}
