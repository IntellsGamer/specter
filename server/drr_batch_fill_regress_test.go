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
