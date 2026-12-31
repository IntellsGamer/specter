package main

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

func TestParseRetryExactFormat(t *testing.T) {
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(i + 1)
	}
	mk := func(total int) []byte {
		dg := make([]byte, total)
		copy(dg, sid)
		dg[16] = udpRetry
		binary.BigEndian.PutUint32(dg[25:29], uint32(time.Now().Unix()+60))
		for i := 29; i < total; i++ {
			dg[i] = 0xAB
		}
		return dg
	}
	// Any total in 128..1280 with shaped (nonzero) padding parses.
	for _, total := range []int{128, 300, 576, 1280} {
		if c, ok := parseRetry(mk(total), sid); !ok || len(c) != 36 {
			t.Fatalf("valid RETRY total %d rejected: ok=%v len=%d", total, ok, len(c))
		}
	}
	bad := map[string]func([]byte) []byte{
		"short":       func(d []byte) []byte { return d[:127] },
		"long":        func(d []byte) []byte { return append(d, make([]byte, 1281-len(d))...) },
		"wrong sid":   func(d []byte) []byte { d[0] ^= 1; return d },
		"wrong type":  func(d []byte) []byte { d[16] = udpData; return d },
		"nonzero seq": func(d []byte) []byte { d[24] = 1; return d },
		"expired": func(d []byte) []byte {
			binary.BigEndian.PutUint32(d[25:29], uint32(time.Now().Unix()-121))
			return d
		},
		"far future": func(d []byte) []byte {
			binary.BigEndian.PutUint32(d[25:29], uint32(time.Now().Unix()+3600))
			return d
		},
	}
	for name, mut := range bad {
		if _, ok := parseRetry(mut(mk(576)), sid); ok {
			t.Fatalf("%s RETRY accepted", name)
		}
	}
}

func TestSendControlDatagramReserve(t *testing.T) {
	trunk := &muxTrunk{control: make(chan ctrlItem, controlQueueCap), wake: make(chan struct{}, 1)}
	dg := muxFrame(0, muxUDPDG, 0, []byte{1})
	for i := 0; i < controlDGMaxFill; i++ {
		if !trunk.sendControl(dg) {
			t.Fatalf("datagram %d dropped below reserve fill", i)
		}
	}
	if trunk.sendControl(dg) {
		t.Fatal("datagram queued into reserved essential slots")
	}
	if trunk.dead.Load() {
		t.Fatal("trunk killed by datagram flood")
	}
	// Essential frames still queue in the reserve.
	if !trunk.sendControl(muxFrame(1, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80})) {
		t.Fatal("SYN dropped despite reserved slots")
	}
	// Fill completely: further frames drop, trunk stays alive.
	for len(trunk.control) < controlQueueCap {
		trunk.control <- ctrlItem{frame: dg}
	}
	if trunk.sendControl(muxFrame(1, muxSYN, 0, nil)) {
		t.Fatal("SYN queued past capacity")
	}
	if trunk.dead.Load() {
		t.Fatal("trunk killed by full control queue")
	}
}

func TestPoolCreatingReservesSlots(t *testing.T) {
	poolMu.Lock()
	oldPool, oldCreating, oldCap := pool, poolCreating, cfg.MuxTrunks
	pool, poolCreating, cfg.MuxTrunks = nil, 4, 4
	poolMu.Unlock()
	defer func() {
		poolMu.Lock()
		pool, poolCreating, cfg.MuxTrunks = oldPool, oldCreating, oldCap
		poolMu.Unlock()
	}()
	// All slots taken by in-flight creations: caller must wait, not
	// create a fifth trunk.
	if _, _, wait := getTrunkOnce(nil, false); !wait {
		t.Fatal("expected wait when creation slots exhausted")
	}
}

func TestSendControlReserveConcurrent(t *testing.T) {
	trunk := &muxTrunk{control: make(chan ctrlItem, controlQueueCap), wake: make(chan struct{}, 1)}
	// Pre-fill to one below the droppable limit, then race many
	// droppable senders: exactly one may take the last droppable
	// slot, and the essential reserve must survive intact.
	dg := muxFrame(0, muxUDPDG, 0, []byte{1})
	for i := 0; i < controlDGMaxFill-1; i++ {
		trunk.control <- ctrlItem{frame: dg}
	}
	const senders = 64
	var wg sync.WaitGroup
	var mu sync.Mutex
	queued := 0
	start := make(chan struct{})
	for i := 0; i < senders; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			var f []byte
			switch i % 3 {
			case 0:
				f = muxFrame(0, muxUDPDG, 0, []byte{1})
			case 1:
				f = muxFrame(0, muxPING, 0, make([]byte, 8))
			default:
				f = muxFrame(0, muxPONG, 0, make([]byte, 8))
			}
			if trunk.sendControl(f) {
				mu.Lock()
				queued++
				mu.Unlock()
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if queued != 1 {
		t.Fatalf("droppable senders queued %d frames past reserve, want 1", queued)
	}
	if got := len(trunk.control); got != controlDGMaxFill {
		t.Fatalf("queue len %d, want %d", got, controlDGMaxFill)
	}
	// The full essential reserve is still available for SYN/RST.
	for i := 0; i < controlQueueCap-controlDGMaxFill; i++ {
		if !trunk.sendControl(muxFrame(uint32(i+1), muxSYN, 0, nil)) {
			t.Fatalf("essential frame %d dropped despite reserve", i)
		}
	}
}

func TestSendRSTParkedWhenQueueFull(t *testing.T) {
	trunk := &muxTrunk{control: make(chan ctrlItem, controlQueueCap), wake: make(chan struct{}, 1)}
	for len(trunk.control) < controlQueueCap {
		trunk.control <- ctrlItem{frame: muxFrame(0, muxUDPDG, 0, []byte{1})}
	}
	trunk.sendRST(42)
	trunk.sendRST(42) // duplicate parks once
	trunk.sendRST(43)
	frames := trunk.takePendingRSTs(rstPendingCap)
	if len(frames) != 2 {
		t.Fatalf("parked RSTs = %d, want 2", len(frames))
	}
	seen := map[uint32]bool{}
	for _, item := range frames {
		f := item.frame
		if f[4] != muxRST {
			t.Fatalf("parked frame type %d, want RST", f[4])
		}
		seen[binary.BigEndian.Uint32(f[0:4])] = true
	}
	if !seen[42] || !seen[43] {
		t.Fatalf("parked RST sids %v, want 42 and 43", seen)
	}
	if again := trunk.takePendingRSTs(rstPendingCap); len(again) != 0 {
		t.Fatalf("RST backlog not drained: %d frames", len(again))
	}
}
