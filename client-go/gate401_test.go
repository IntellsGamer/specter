package main

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestParseRetryExactFormat(t *testing.T) {
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(i + 1)
	}
	mk := func() []byte {
		dg := make([]byte, 576)
		copy(dg, sid)
		dg[16] = udpRetry
		binary.BigEndian.PutUint32(dg[25:29], uint32(time.Now().Unix()+60))
		for i := 29; i < 61; i++ {
			dg[i] = 0xAB
		}
		return dg
	}
	if c, ok := parseRetry(mk(), sid); !ok || len(c) != 36 {
		t.Fatalf("valid RETRY rejected: ok=%v len=%d", ok, len(c))
	}
	bad := map[string]func([]byte) []byte{
		"short":       func(d []byte) []byte { return d[:61] },
		"long":        func(d []byte) []byte { return append(d, 0) },
		"wrong sid":   func(d []byte) []byte { d[0] ^= 1; return d },
		"wrong type":  func(d []byte) []byte { d[16] = udpData; return d },
		"nonzero seq": func(d []byte) []byte { d[24] = 1; return d },
		"nonzero pad": func(d []byte) []byte { d[575] = 1; return d },
		"expired": func(d []byte) []byte {
			binary.BigEndian.PutUint32(d[25:29], uint32(time.Now().Unix()-1))
			return d
		},
		"far future": func(d []byte) []byte {
			binary.BigEndian.PutUint32(d[25:29], uint32(time.Now().Unix()+3600))
			return d
		},
	}
	for name, mut := range bad {
		if _, ok := parseRetry(mut(mk()), sid); ok {
			t.Fatalf("%s RETRY accepted", name)
		}
	}
}

func TestSendControlDatagramReserve(t *testing.T) {
	trunk := &muxTrunk{control: make(chan []byte, controlQueueCap), wake: make(chan struct{}, 1)}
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
		trunk.control <- dg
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
