package main

import (
	"encoding/binary"
	"testing"
)

// Beside many bulk streams the fair share is below one
// frame; accrual rounds within the gather must still
// fill the batch instead of serving a single
// guaranteed frame per gather.
func TestServerGatherFillsBatchBesideManyBulk(t *testing.T) {
	trunk, w := regateWriter(t, 327_680) // batchCap 16KiB
	for sid := uint32(1); sid <= 33; sid++ {
		addBulk(t, trunk, w, sid, 40)
	}
	for gather := 0; gather < 20; gather++ {
		frames := w.gather()
		payload := 0
		for _, f := range frames {
			if f.frame[4] == muxDATA {
				payload += len(f.frame) - 8
			}
		}
		if payload < 12_000 {
			t.Fatalf("gather %d payload %d, want batch "+
				"filled past 12000", gather, payload)
		}
	}
}

// On a rate-sized 2KiB batch a maximum bulk frame
// never fits whole, so DRR must slice it to the batch
// room: beside 32 bulk streams each gather still
// carries at least half a batch of payload instead
// of one small guarantee slice.
func TestServerGatherSmallBatchManyBulk(t *testing.T) {
	trunk, w := regateWriter(t, 40_960) // batchCap 2048
	for sid := uint32(1); sid <= 32; sid++ {
		addBulk(t, trunk, w, sid, 40)
	}
	for gather := 0; gather < 20; gather++ {
		payload := 0
		for _, f := range w.gather() {
			if f.frame[4] == muxDATA {
				payload += len(f.frame) - 8
			}
		}
		if payload < 1024 {
			t.Fatalf("gather %d payload %d, want at "+
				"least half the 2048 batch", gather, payload)
		}
	}
}

// Fresh streams churning through the priority lane
// must not starve an established bulk stream: over
// sustained gathers on a 2KiB batch the bulk stream
// keeps at least a tenth of the payload served,
// however many fresh queues contest each gather.
func TestServerGatherFreshChurnBulkShare(t *testing.T) {
	trunk, w := regateWriter(t, 40_960) // batchCap 2048
	addBulk(t, trunk, w, 100000, 60)
	bulkPayload, totalPayload := 0, 0
	nextSid := uint32(1)
	for gather := 0; gather < 100; gather++ {
		var fresh []*outQueue
		var freshSids []uint32
		for i := 0; i < 24; i++ {
			sid := nextSid
			nextSid++
			q := newOutQueue()
			q.enqueue(outItem{
				frame: muxEncode(sid, muxDATA, 0,
					make([]byte, 1000)),
				data: 1000}, trunk.dead, trunk.dead)
			w.register(sid, q)
			fresh = append(fresh, q)
			freshSids = append(freshSids, sid)
		}
		for _, f := range w.gather() {
			if f.frame[4] != muxDATA {
				continue
			}
			n := len(f.frame) - 8
			totalPayload += n
			if binary.BigEndian.Uint32(f.frame[0:4]) == 100000 {
				bulkPayload += n
			}
		}
		for i, q := range fresh {
			w.unregister(freshSids[i], q)
			q.drain()
		}
	}
	if totalPayload == 0 ||
		float64(bulkPayload) < 0.10*float64(totalPayload) {
		t.Fatalf("bulk payload %d of %d (%.1f%%), want "+
			"at least 10%% under fresh churn",
			bulkPayload, totalPayload,
			100*float64(bulkPayload)/float64(totalPayload))
	}
}

// Sliced service on a small batch still shares
// fairly over a long horizon: every bulk stream
// lands within a fifth of the mean share.
func TestServerGatherSmallBatchSharesFair(t *testing.T) {
	trunk, w := regateWriter(t, 40_960) // batchCap 2048
	for sid := uint32(1); sid <= 32; sid++ {
		addBulk(t, trunk, w, sid, 40)
	}
	served := map[uint32]int{}
	total := 0
	for gather := 0; gather < 320; gather++ {
		for _, f := range w.gather() {
			if f.frame[4] == muxDATA {
				sid := binary.BigEndian.Uint32(f.frame[0:4])
				served[sid] += len(f.frame) - 8
				total += len(f.frame) - 8
			}
		}
	}
	mean := float64(total) / 32
	for sid := uint32(1); sid <= 32; sid++ {
		if float64(served[sid]) < 0.8*mean ||
			float64(served[sid]) > 1.2*mean {
			t.Fatalf("sid %d served %d, mean %.0f, want "+
				"within 20%%", sid, served[sid], mean)
		}
	}
}

// A small queue refilling one frame per gather beside
// many bulk streams takes at most twice its fair
// share: lane service is charged to fair-share credit
// and accrual is the share, not a quantum.
func TestServerDRRGamerBounded(t *testing.T) {
	trunk, w := regateWriter(t, 327_680) // batchCap 16KiB
	for sid := uint32(2); sid <= 33; sid++ {
		addBulk(t, trunk, w, sid, 40)
	}
	gamerQ := newOutQueue()
	w.register(1, gamerQ)
	t.Cleanup(gamerQ.drain)
	served := map[uint32]int{}
	for gather := 0; gather < 200; gather++ {
		if _, ok := gamerQ.peek(); !ok {
			gamerQ.enqueue(outItem{
				frame: muxEncode(1, muxDATA, 0,
					make([]byte, 4000)),
				data: 4000}, trunk.dead, trunk.dead)
		}
		for _, f := range w.gather() {
			if f.frame[4] == muxDATA {
				sid := binary.BigEndian.Uint32(f.frame[0:4])
				served[sid] += len(f.frame) - 8
			}
		}
	}
	total := 0
	for _, n := range served {
		total += n
	}
	fair := float64(total) / 33
	if float64(served[1]) > fair*2.2 {
		t.Fatalf("gamer served %d, fair %.0f (%.2fx)",
			served[1], fair, float64(served[1])/fair)
	}
}
