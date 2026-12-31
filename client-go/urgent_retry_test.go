package main

import (
	"errors"
	"testing"
	"time"
)

// Droppable WIN packets stop at half the urgent bound,
// leaving the other half for essential SYN/RST: a grant
// cadence that queues WIN faster than the droppable
// share refills must not fill every urgent slot and
// leave stream setup nowhere to queue.
func TestWriteUrgentDroppableHalfBound(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	win := appendMuxFrame(nil,
		muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	for i := 0; i < urgentMaxPkts/2; i++ {
		if _, err := u.WriteUrgent(win); err != nil {
			t.Fatalf("WIN %d below half bound: %v", i, err)
		}
	}
	if _, err := u.WriteUrgent(win); !errors.Is(err, errUrgentFull) {
		t.Fatalf("WIN at half bound err = %v, want errUrgentFull", err)
	}
	// Essential frames still queue into the reserved half.
	syn := appendMuxFrame(nil,
		muxFrame(5, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}))
	for i := 0; i < urgentMaxPkts/2; i++ {
		if _, err := u.WriteUrgent(syn); err != nil {
			t.Fatalf("SYN %d in reserved half: %v", i, err)
		}
	}
	if _, err := u.WriteUrgent(syn); !errors.Is(err, errUrgentFull) {
		t.Fatalf("SYN at full bound err = %v, want errUrgentFull", err)
	}
	u.mu.Lock()
	pkts, byt := u.urgentPkts, u.urgentByt
	u.mu.Unlock()
	if pkts != urgentMaxPkts || byt > urgentMaxByt {
		t.Fatalf("urgent volume %d pkts %d bytes over bound", pkts, byt)
	}
}

// The droppable byte bound is halved the same way: a
// packed WIN packet that would cross half the byte
// bound sheds even with packet slots free, and an
// essential packet still queues behind it.
func TestWriteUrgentDroppableHalfByteBound(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.mu.Lock()
	u.urgentByt = urgentMaxByt/2 - 10
	u.mu.Unlock()
	win := appendMuxFrame(nil,
		muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	if _, err := u.WriteUrgent(win); !errors.Is(err, errUrgentFull) {
		t.Fatalf("WIN crossing half byte bound err = %v", err)
	}
	rst := appendMuxFrame(nil, muxFrame(3, muxRST, 0, nil))
	if _, err := u.WriteUrgent(rst); err != nil {
		t.Fatalf("RST in reserved half: %v", err)
	}
}

// Essential frames shed at the urgent bound coalesce
// per sid, type and incarnation, keep shed order and
// the earliest shed time, and drain stale-free.
func TestEssentialRetryCoalescing(t *testing.T) {
	s1 := &muxStream{id: 1, changed: make(chan struct{})}
	s2 := &muxStream{id: 1, changed: make(chan struct{})}
	tr := &muxTrunk{
		wake:    make(chan struct{}, 1),
		streams: map[uint32]*muxStream{1: s1},
	}
	s1.trunk, s2.trunk = tr, tr
	rst := func(s *muxStream, absent bool) ctrlItem {
		return ctrlItem{
			frame:  muxFrame(1, muxRST, 0, nil),
			stream: s, absent: absent,
		}
	}
	first := time.Now().Add(-time.Second)
	dup := rst(s1, false)
	dup.retrySince = first
	tr.parkEssentialRetry([]ctrlItem{dup})
	tr.parkEssentialRetry([]ctrlItem{rst(s1, false)})
	// Same sid and type, different incarnation and an
	// absent reset: distinct entries, not coalesced.
	tr.parkEssentialRetry([]ctrlItem{rst(s2, false), rst(nil, true)})
	syn := ctrlItem{
		frame:  muxFrame(1, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}),
		stream: s1,
	}
	tr.parkEssentialRetry([]ctrlItem{syn})
	if !tr.essentialRetryPending() {
		t.Fatal("retry queue empty after parking")
	}
	items, expired := tr.takeEssentialRetry(essentialRetryCap)
	if expired {
		t.Fatal("fresh retry entries reported expired")
	}
	// The s2 and absent resets are stale against the
	// current incarnation s1 and drop; the coalesced
	// s1 reset and the SYN survive in shed order.
	if len(items) != 2 {
		t.Fatalf("drained %d retry items, want 2: %v", len(items), items)
	}
	if items[0].frame[4] != muxRST || items[1].frame[4] != muxSYN {
		t.Fatalf("retry order wrong: %d then %d",
			items[0].frame[4], items[1].frame[4])
	}
	if !items[0].retrySince.Equal(first) {
		t.Fatalf("coalescing moved shed time to %v, want %v",
			items[0].retrySince, first)
	}
	if !items[0].fromRetry || !items[1].fromRetry {
		t.Fatal("drained items not marked fromRetry")
	}
	if tr.essentialRetryPending() {
		t.Fatal("retry queue not drained")
	}
}

// A retry frame past the deadline reports expired once
// its incarnation is still current, so the writer
// closes the trunk honestly instead of holding stream
// state the peer never received.
func TestEssentialRetryDeadline(t *testing.T) {
	s1 := &muxStream{id: 1, changed: make(chan struct{})}
	tr := &muxTrunk{
		wake:    make(chan struct{}, 1),
		streams: map[uint32]*muxStream{1: s1},
	}
	s1.trunk = tr
	old := ctrlItem{
		frame:      muxFrame(1, muxRST, 0, nil),
		stream:     s1,
		retrySince: time.Now().Add(-essentialRetryDeadline - time.Second),
	}
	tr.parkEssentialRetry([]ctrlItem{old})
	if _, expired := tr.takeEssentialRetry(essentialRetryCap); !expired {
		t.Fatal("past-deadline retry not reported expired")
	}
	// A stale past-deadline frame does not expire the
	// trunk: its incarnation is gone and it must never
	// be sent.
	tr.streams = map[uint32]*muxStream{}
	tr.parkEssentialRetry([]ctrlItem{{
		frame:  muxFrame(1, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}),
		stream: s1,
		retrySince: time.Now().Add(
			-essentialRetryDeadline - time.Second),
	}})
	items, expired := tr.takeEssentialRetry(essentialRetryCap)
	if expired || len(items) != 0 {
		t.Fatalf("stale retry expired=%v items=%d, want dropped",
			expired, len(items))
	}
}

// Retry overflow evicts the oldest RST before any SYN,
// so reset churn cannot push stream setup out of the
// bounded queue.
func TestEssentialRetryEviction(t *testing.T) {
	tr := &muxTrunk{
		wake:    make(chan struct{}, 1),
		streams: map[uint32]*muxStream{},
	}
	synStream := &muxStream{id: 1, changed: make(chan struct{}),
		openRes: make(chan byte, 1)}
	synStream.trunk = tr
	tr.streams[1] = synStream
	tr.parkEssentialRetry([]ctrlItem{{
		frame:  muxFrame(1, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}),
		stream: synStream,
	}})
	for i := 0; i < essentialRetryCap; i++ {
		tr.parkEssentialRetry([]ctrlItem{{
			frame:  muxFrame(uint32(1000+i), muxRST, 0, nil),
			absent: true,
		}})
	}
	tr.controlMu.Lock()
	n := len(tr.essentialRetry)
	_, synKept := tr.essentialRetry[essentialRetryKey{
		sid: 1, typ: muxSYN, stream: synStream}]
	tr.controlMu.Unlock()
	if n != essentialRetryCap {
		t.Fatalf("retry queue holds %d, want cap %d", n, essentialRetryCap)
	}
	if !synKept {
		t.Fatal("SYN evicted ahead of RST churn")
	}
}

// A SYN shed at a full urgent bound parks in essential
// retry and the trunk stays alive; once urgent space
// frees, the writer queues it and only then marks the
// stream SYN-sent, so its DATA cannot pass the SYN.
func TestWriterEssentialRetryAfterUrgentFull(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	// Fill the whole urgent bound with essential packets.
	synFill := appendMuxFrame(nil,
		muxFrame(9, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}))
	for i := 0; i < urgentMaxPkts; i++ {
		if _, err := u.WriteUrgent(synFill); err != nil {
			t.Fatal(err)
		}
	}
	s := &muxStream{id: 3, changed: make(chan struct{}),
		openRes: make(chan byte, 1)}
	tr := &muxTrunk{udp: u, streams: map[uint32]*muxStream{3: s},
		order:      []uint32{3},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	s.trunk = tr
	u.setSpaceWake(tr.wakeWriter)
	tr.control <- ctrlItem{
		frame:  muxFrame(3, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}),
		stream: s,
	}
	go tr.writerLoop()
	defer tr.kill()
	deadline := time.Now().Add(3 * time.Second)
	for !tr.essentialRetryPending() {
		if time.Now().After(deadline) {
			t.Fatal("shed SYN did not park in essential retry")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if tr.dead.Load() {
		t.Fatal("trunk killed by essential shed at urgent bound")
	}
	s.mu.Lock()
	sent := s.synSent
	s.mu.Unlock()
	if sent {
		t.Fatal("stream marked SYN-sent while SYN held in retry")
	}
	// Free the urgent bound, as ACKs do, and wake the
	// writer the way the ACK path does.
	u.mu.Lock()
	for seq, p := range u.unacked {
		if p.urgent {
			delete(u.unacked, seq)
		}
	}
	u.urgentPkts, u.urgentByt = 0, 0
	u.mu.Unlock()
	tr.wakeWriter()
	for time.Now().Before(deadline) {
		s.mu.Lock()
		sent = s.synSent
		s.mu.Unlock()
		if sent {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !sent {
		t.Fatal("retried SYN never queued after urgent space freed")
	}
	u.mu.Lock()
	var sawSyn bool
	for _, p := range u.unacked {
		if !p.urgent {
			continue
		}
		if frames, ok := parseMuxCtrlFrames(p.data, false); ok {
			for _, f := range frames {
				if f[4] == muxSYN &&
					f[3] == 3 {
					sawSyn = true
				}
			}
		}
	}
	u.mu.Unlock()
	if !sawSyn {
		t.Fatal("retried SYN not in urgent queue")
	}
	if tr.dead.Load() {
		t.Fatal("trunk died during essential retry")
	}
}
