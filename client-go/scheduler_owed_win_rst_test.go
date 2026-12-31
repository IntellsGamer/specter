package main

import (
	"testing"
	"time"
)

// Held WIN credit is owed a turn against essential churn:
// at an aged low rate the control share fits one essential
// frame, and the urgent bound is full of essential packets,
// so gathering and emission both used to leave the credit
// held while essential retry took every freed slot. The
// credit must queue into the first freed slot ahead of the
// waiting essential retry, which stays parked for the next
// slot instead of starving in return.
func TestHeldWinCreditAlternatesWithEssentialChurn(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.agedBw = 1000 // aged probe: batchCap at its floor
	u.agedEpisode = true
	synFill := appendMuxFrame(nil,
		muxFrame(9, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}))
	for i := 0; i < urgentMaxPkts; i++ {
		if _, err := u.WriteUrgent(synFill); err != nil {
			t.Fatal(err)
		}
	}
	bulk := &muxStream{id: 1, changed: make(chan struct{}),
		synSent: true, sentFrames: 5,
		outQ: [][]byte{make([]byte, 8192)}, outBytes: 8192,
		openRes: make(chan byte, 1)}
	winStream := &muxStream{id: 2, changed: make(chan struct{}),
		synSent: true, openRes: make(chan byte, 1)}
	fresh := &muxStream{id: 3, changed: make(chan struct{}),
		openRes: make(chan byte, 1)}
	tr := &muxTrunk{udp: u,
		streams: map[uint32]*muxStream{
			1: bulk, 2: winStream, 3: fresh},
		order:      []uint32{1, 2, 3},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	bulk.trunk, winStream.trunk, fresh.trunk = tr, tr, tr
	tr.sendWINFor(2, 65536, winStream)
	tr.control <- ctrlItem{
		frame:  muxFrame(3, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}),
		stream: fresh,
	}
	go tr.writerLoop()
	defer tr.kill()
	// Let the writer run blocked passes with the credit
	// held and the SYN shed to essential retry.
	waitFor(t, "essential retry to park", func() bool {
		return tr.essentialRetryPending()
	})
	time.Sleep(100 * time.Millisecond)
	if tr.dead.Load() {
		t.Fatal("trunk died while essential frame waited")
	}
	// Free one urgent slot, as an ACK does. The held WIN
	// credit, not the waiting essential retry, takes it.
	u.mu.Lock()
	for seq, p := range u.unacked {
		if p.urgent {
			delete(u.unacked, seq)
			u.urgentPkts--
			u.urgentByt -= p.urgentWire
			break
		}
	}
	u.mu.Unlock()
	tr.wakeWriter()
	waitFor(t, "held WIN credit to queue", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		for _, p := range u.unacked {
			if p.urgent && p.win {
				return true
			}
		}
		return false
	})
	if !tr.essentialRetryPending() {
		t.Fatal("essential retry vanished instead of waiting its turn")
	}
	if tr.dead.Load() {
		t.Fatal("trunk died during WIN/essential alternation")
	}
}

// A parked RST carries the essential deadline from when it
// was first issued: parking stamps it, a duplicate does not
// refresh the stamp, and the writer closes the trunk when
// a parked RST passes the deadline instead of holding it
// behind churn indefinitely.
func TestParkedRSTDeadline(t *testing.T) {
	tr := &muxTrunk{control: make(chan ctrlItem, controlQueueCap),
		wake: make(chan struct{}, 1)}
	for len(tr.control) < controlQueueCap {
		tr.control <- ctrlItem{frame: muxFrame(0, muxUDPDG, 0, []byte{1})}
	}
	tr.sendRSTItem(ctrlItem{frame: muxFrame(42, muxRST, 0, nil),
		absent: true})
	parked := tr.takePendingRSTs(rstPendingCap)
	if len(parked) != 1 || parked[0].retrySince.IsZero() {
		t.Fatalf("parked RST stamp = %v, want set", parked)
	}
	old := time.Now().Add(-time.Second)
	tr.sendRSTItem(ctrlItem{frame: muxFrame(42, muxRST, 0, nil),
		absent: true, retrySince: old})
	tr.sendRSTItem(ctrlItem{frame: muxFrame(42, muxRST, 0, nil),
		absent: true})
	parked = tr.takePendingRSTs(rstPendingCap)
	if len(parked) != 1 || !parked[0].retrySince.Equal(old) {
		t.Fatalf("duplicate park moved stamp to %v, want %v",
			parked[0].retrySince, old)
	}
	// A queued essential frame is stamped the same way, so
	// writer custody cannot stop its deadline clock.
	tr2 := &muxTrunk{control: make(chan ctrlItem, controlQueueCap),
		wake: make(chan struct{}, 1)}
	s := &muxStream{id: 7, changed: make(chan struct{})}
	if !tr2.sendControlFor(
		muxFrame(7, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}), s) {
		t.Fatal("SYN did not queue")
	}
	if item := <-tr2.control; item.retrySince.IsZero() {
		t.Fatal("queued SYN carries no deadline stamp")
	}
	// Past the deadline in the parked queue, the writer
	// closes the trunk.
	u := testUDPSession(t, modeUDPMux)
	tr3 := &muxTrunk{udp: u, streams: map[uint32]*muxStream{},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	tr3.rstPending = map[uint32]ctrlItem{42: {
		frame:  muxFrame(42, muxRST, 0, nil),
		absent: true,
		retrySince: time.Now().Add(
			-essentialRetryDeadline - time.Second),
	}}
	tr3.rstPendingOrder = []uint32{42}
	go tr3.writerLoop()
	defer tr3.kill()
	waitFor(t, "trunk to close on parked RST deadline", func() bool {
		return tr3.dead.Load()
	})
}

// Duplicate resets for one incarnation coalesce in writer
// custody, and an owed WIN packet may fill the full urgent
// bound once while ordinary droppable packets stop at half.
func TestDuplicateRSTCoalescesAndOwedWinBound(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	tr := &muxTrunk{udp: u, streams: map[uint32]*muxStream{},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	for i := 0; i < 3; i++ {
		tr.control <- ctrlItem{
			frame:  muxFrame(42, muxRST, 0, nil),
			absent: true, retrySince: time.Now(),
		}
	}
	go tr.writerLoop()
	defer tr.kill()
	waitFor(t, "reset to queue", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return len(u.unacked) > 0
	})
	time.Sleep(50 * time.Millisecond)
	u.mu.Lock()
	rsts := 0
	for _, p := range u.unacked {
		if frames, ok := parseMuxCtrlFrames(p.data, false); ok {
			for _, f := range frames {
				if f[4] == muxRST {
					rsts++
				}
			}
		}
	}
	u.mu.Unlock()
	if rsts != 1 {
		t.Fatalf("queued %d duplicate resets, want 1", rsts)
	}
	if tr.dead.Load() {
		t.Fatal("trunk died on duplicate resets")
	}

	v := testUDPSession(t, modeUDPMux)
	v.mu.Lock()
	v.urgentPkts = urgentMaxPkts / 2
	v.urgentByt = urgentMaxByt / 2
	v.mu.Unlock()
	win := appendMuxFrame(nil,
		muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	if _, err := v.WriteUrgent(win); err == nil {
		t.Fatal("ordinary WIN queued past half bound")
	}
	if _, err := v.writeUrgentOwedWin(win); err != nil {
		t.Fatalf("owed WIN at half bound: %v", err)
	}
	v.mu.Lock()
	v.urgentPkts = urgentMaxPkts
	v.mu.Unlock()
	if _, err := v.writeUrgentOwedWin(win); err == nil {
		t.Fatal("owed WIN queued past full bound")
	}
}
