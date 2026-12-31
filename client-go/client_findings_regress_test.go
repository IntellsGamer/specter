package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// Datagram payload queued while a data batch waits for
// carrier backlog space stays queued and is emitted
// after the pending batch, instead of gathering into a
// batch the pending one displaces.
func TestAssociateDatagramSurvivesPendingData(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	// A proven rate sizes the batch past the bulk
	// chunk, so it gathers into one pending batch; a
	// zero estimate batches at the floor instead.
	u.bwEst = 2_000_000
	// Backlog full: the first data batch stays pending.
	u.mu.Lock()
	u.backlogPkts = 1024
	u.mu.Unlock()
	bulk := &muxStream{id: 1, changed: make(chan struct{}),
		synSent: true, sentFrames: 5,
		outQ: [][]byte{make([]byte, 8192)}, outBytes: 8192,
		openRes: make(chan byte, 1)}
	tr := &muxTrunk{udp: u,
		streams:    map[uint32]*muxStream{1: bulk},
		order:      []uint32{1},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	bulk.trunk = tr
	go tr.writerLoop()
	defer tr.kill()
	// The bulk data gathers into the pending batch.
	waitFor(t, "bulk data to gather", func() bool {
		bulk.mu.Lock()
		defer bulk.mu.Unlock()
		return bulk.outBytes == 0
	})
	marker := []byte("associate-marker-payload")
	tr.control <- ctrlItem{
		frame: muxFrame(0, muxUDPDG, 0, marker)}
	tr.wakeWriter()
	// Several blocked passes run with the batch pending.
	time.Sleep(100 * time.Millisecond)
	// Backlog space frees: pending data, then the
	// datagram, reach the carrier.
	u.mu.Lock()
	u.backlogPkts = 0
	u.mu.Unlock()
	tr.wakeWriter()
	waitFor(t, "datagram to reach carrier", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		for _, p := range u.unacked {
			if bytes.Contains(p.data, marker) {
				return true
			}
		}
		return false
	})
	if tr.dead.Load() {
		t.Fatal("trunk died while datagram waited")
	}
}

// WIN credit gathers in sorted sid order rotated past
// the last sid served, so a share smaller than the
// pending set serves every sid in turn instead of a
// map-iteration subset.
func TestWinGatherRotationOrder(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 64<<10, 64<<10, 400e6/8
	u.agedBw = 1000 // aged probe: batchCap at its floor
	u.agedEpisode = true
	streams := map[uint32]*muxStream{}
	var order []uint32
	bulk := &muxStream{id: 999, changed: make(chan struct{}),
		synSent: true, sentFrames: 5,
		outQ: [][]byte{make([]byte, 8192)}, outBytes: 8192,
		openRes: make(chan byte, 1)}
	streams[999] = bulk
	order = append(order, 999)
	const winStreams = 64
	for i := 0; i < winStreams; i++ {
		id := uint32(2*i + 1)
		s := &muxStream{id: id,
			changed: make(chan struct{}),
			synSent: true, openRes: make(chan byte, 1)}
		streams[id] = s
		order = append(order, id)
	}
	tr := &muxTrunk{udp: u, streams: streams, order: order,
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	for _, s := range streams {
		s.trunk = tr
	}
	// Rotation resumes past sid 63.
	tr.winCursor = 63
	for i := 0; i < winStreams; i++ {
		id := uint32(2*i + 1)
		tr.sendWINFor(id, 65536, streams[id])
	}
	go tr.writerLoop()
	defer tr.kill()
	winSids := func() []uint32 {
		u.mu.Lock()
		defer u.mu.Unlock()
		seqs := make([]uint64, 0, len(u.unacked))
		for seq := range u.unacked {
			seqs = append(seqs, seq)
		}
		slices.Sort(seqs)
		var sids []uint32
		for _, seq := range seqs {
			p := u.unacked[seq]
			if !p.urgent {
				continue
			}
			frames, ok := parseMuxCtrlFrames(p.data, false)
			if !ok {
				continue
			}
			for _, f := range frames {
				if f[4] == muxWIN {
					sids = append(sids,
						binary.BigEndian.Uint32(f[0:4]))
				}
			}
		}
		return sids
	}
	waitFor(t, "all WIN credit to queue", func() bool {
		return len(winSids()) >= winStreams
	})
	got := winSids()[:winStreams]
	for i, sid := range got {
		want := uint32(65 + 2*i)
		if want > 127 {
			want -= 128
		}
		if sid != want {
			t.Fatalf("WIN order %v, want rotation past 63",
				got)
		}
	}
}

// A reparse target spelled with forward slashes is
// classified by the same form as its backslash
// spelling.
func TestReparseTargetForwardSlashes(t *testing.T) {
	target := func(s string) []byte {
		units := utf16.Encode([]rune(s))
		data := make([]byte, 20+2*len(units))
		binary.LittleEndian.PutUint32(data[0:4], 0xA000000C)
		binary.LittleEndian.PutUint16(data[4:6],
			uint16(len(data)-8))
		binary.LittleEndian.PutUint16(data[10:12],
			uint16(2*len(units)))
		if strings.HasPrefix(s, "../") {
			binary.LittleEndian.PutUint32(data[16:20], 1)
		}
		for i, u := range units {
			binary.LittleEndian.PutUint16(
				data[20+2*i:], u)
		}
		return data
	}
	for _, tc := range []struct{ in, want string }{
		{`C:/dir/config.json`, `C:\dir\config.json`},
		{`C:/dir./config.json`, `\\?\C:\dir.\config.json`},
		{`\??/C:/dir/config.json`,
			`\\?\C:\dir\config.json`},
		{`\??\unc/server/share/config.json`,
			`\\?\UNC\server\share\config.json`},
		{`//server/share/config.json`,
			`\\server\share\config.json`},
		{`../dir/config.json`, `..\dir\config.json`},
	} {
		got, err := parseReparseTarget(target(tc.in), `C:\link`)
		if err != nil || got != tc.want {
			t.Errorf("parseReparseTarget(%q) = %q, %v; want %q",
				tc.in, got, err, tc.want)
		}
	}
	if _, err := parseReparseTarget(
		target(`C:dir/config.json`), `C:\link`); err == nil {
		t.Fatal("drive-relative slash target accepted")
	}
}

// A null ticket entry is not a ticket string and the
// cache carrying it is refused as a whole.
func TestTicketCacheNullEntryRefused(t *testing.T) {
	for _, content := range []string{
		`{"k":null}`,
		`{"k":"AAAA","j":null}`,
	} {
		if _, err := parseTicketCache(
			[]byte(content)); err == nil {
			t.Fatalf("cache %q parsed, want refusal", content)
		}
	}
}

// Spellings of one endpoint share one ticket cache
// entry; a different endpoint does not.
func TestTicketKeyCanonicalHost(t *testing.T) {
	setupTicketCache(t)
	cfg.Server = "EXAMPLE.com."
	cfg.ServerIP = ""
	k1 := ticketKey(transportTCP, modeSingle)
	cfg.Server = "example.com"
	if k2 := ticketKey(transportTCP, modeSingle); k2 != k1 {
		t.Fatalf("host spelling split ticket key: %q vs %q",
			k1, k2)
	}
	cfg.Server = "other.example.com"
	if k3 := ticketKey(transportTCP, modeSingle); k3 == k1 {
		t.Fatalf("different host shared ticket key %q", k3)
	}
	cfg.Server = "0:0:0:0:0:0:0:1"
	k4 := ticketKey(transportTCP, modeSingle)
	cfg.Server = "::1"
	if k5 := ticketKey(transportTCP, modeSingle); k5 != k4 {
		t.Fatalf("IPv6 spelling split ticket key: %q vs %q",
			k4, k5)
	}
	cfg.Server = "example.com"
	cfg.ServerIP = "::ffff:192.0.2.1"
	k6 := ticketKey(transportTCP, modeSingle)
	cfg.ServerIP = "192.0.2.1"
	if k7 := ticketKey(transportTCP, modeSingle); k7 != k6 {
		t.Fatalf("mapped IPv4 split ticket key: %q vs %q",
			k6, k7)
	}
}

// The all-zero PSK is refused as a file value, by
// migration normalization, and as an effective value.
func TestAllZeroPSKRefused(t *testing.T) {
	zero := strings.Repeat("0", 64)
	if validPSKValue(zero) {
		t.Fatal("all-zero PSK accepted as a value")
	}
	if !validPSKValue(strings.Repeat("0", 63) + "1") {
		t.Fatal("nonzero PSK refused as a value")
	}
	if !validPSKValue("") ||
		!validPSKValue("REPLACE_WITH_64_HEX_CHARS_FROM_SERVER") {
		t.Fatal("unset PSK placeholder refused as a value")
	}
	content := `{"server":"192.0.2.1","psk":"` + zero + `"}`
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(content), &fields); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFileValues(fields); err == nil {
		t.Fatal("all-zero PSK validated")
	}
	if _, err := normalizeConfigValue(
		"psk", fields["psk"]); err == nil {
		t.Fatal("all-zero PSK normalized for migration")
	}
}

// The default config path is split from the executable
// path without cleaning, so a ".." after a link names
// the directory the kernel resolves it through.
func TestDefaultConfigPathLexicalDir(t *testing.T) {
	dir := t.TempDir()
	exe := dir + "/link/../bin/specter-client"
	want := dir + "/link/../bin/config.json"
	if got := defaultConfigPath(exe); got != want {
		t.Fatalf("defaultConfigPath = %q, want %q", got, want)
	}
}

// Shaped 185ms RTT: the usable socket window is about
// five quarters of the buffer request (the starting
// 16KiB request clocks ~20KiB per RTT, the observed
// ~110KB/s), and each RTT moves one usable window.
// The first window is warmup and cannot grow; the
// tuner must then grow the window past the BDP of a
// multi-Mbit path within two proving windows, while a
// 400kbit/s link stays at the floor.
func TestTrunkBufTunerShaped185msRTT(t *testing.T) {
	const rtt = 185 * time.Millisecond
	usable := func(level int) int { return level * 5 / 4 }
	tn := trunkBufTuner{write: true, level: trunkBufMin}
	if got := usable(tn.level); got != 20<<10 {
		t.Fatalf("starting usable window %d, want 20KiB", got)
	}
	rate := float64(usable(tn.level)) / rtt.Seconds()
	if rate < 100_000 || rate > 120_000 {
		t.Fatalf("starting rate %.0f B/s, want ~110KB/s", rate)
	}
	now := time.Now()
	window := func(tn *trunkBufTuner, rate float64) {
		now = now.Add(250 * time.Millisecond)
		tn.start = now.Add(-250 * time.Millisecond)
		tn.bytes = int64(rate * 0.25)
		tn.last = now
		tn.observeAt(nil, 0, now,
			trunkInfoSample{minRTT: rtt})
	}
	// Warmup window: no growth on the fill burst.
	window(&tn, rate)
	if tn.level != trunkBufMin {
		t.Fatalf("warmup window grew to %d, want floor %d",
			tn.level, trunkBufMin)
	}
	for i := 0; i < 2; i++ {
		window(&tn, float64(usable(tn.level))/rtt.Seconds())
	}
	// Two proving windows in, one RTT must move at
	// least 320KiB: over 1.7MB/s, past 13Mbit/s at
	// 185ms.
	if got := usable(tn.level); got < 320<<10 {
		t.Fatalf("usable window after two proving windows %d, "+
			"want at least 320KiB per RTT", got)
	}
	if floor := float64(usable(tn.level)) / rtt.Seconds(); floor < 1_700_000 {
		t.Fatalf("throughput floor %.0f B/s, want >1.7MB/s",
			floor)
	}
	// Growth continues to the ceiling under the same
	// shaping instead of stopping at an intermediate
	// level.
	for i := 0; i < 4 && tn.level < trunkBufMax; i++ {
		window(&tn, float64(usable(tn.level))/rtt.Seconds())
	}
	if tn.level != trunkBufMax {
		t.Fatalf("tuner stopped at %d, want ceiling %d",
			tn.level, trunkBufMax)
	}
	// A 400kbit/s link never jumps: its rate clocks
	// the floor level only about three times a second,
	// and its BDP at 185ms is under the floor.
	slow := trunkBufTuner{write: false, level: trunkBufMin}
	for i := 0; i < 4; i++ {
		window(&slow, 50_000)
	}
	if slow.level != trunkBufMin {
		t.Fatalf("slow link grew to %d, want floor %d",
			slow.level, trunkBufMin)
	}
}

// A stream Read returns the queued chunks that fit
// the caller's buffer together, and the receive
// target grows after half of it has drained, once
// per growth step.
func TestStreamReadCoalescesAndAutotunes(t *testing.T) {
	setupPSK(t)
	tr := &muxTrunk{streams: map[uint32]*muxStream{},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}}
	s := &muxStream{trunk: tr, id: 1,
		changed: make(chan struct{}),
		recvTgt: muxInitWin, openRes: make(chan byte, 1)}
	tr.streams[1] = s
	chunk := bytes.Repeat([]byte{0x5a}, 8192)
	// Queue just over half the initial target.
	total := 0
	for total <= muxInitWin/2 {
		if !s.pushInbound(chunk, false) {
			t.Fatal("inbound chunk refused")
		}
		total += len(chunk)
	}
	buf := make([]byte, 64<<10)
	n, err := s.Read(buf)
	if err != nil || n != len(buf) {
		t.Fatalf("coalesced Read = %d, %v; want %d",
			n, err, len(buf))
	}
	// Drain the rest; the target doubles once half of
	// it has been read and the queue is empty, and
	// does not double again on the next grant.
	for {
		s.mu.Lock()
		empty := len(s.inQ) == 0 && len(s.readBuf) == 0
		s.mu.Unlock()
		if empty {
			break
		}
		if _, err := s.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	tgt := s.recvTgt
	s.mu.Unlock()
	if tgt != 2*muxInitWin {
		t.Fatalf("receive target %d, want %d",
			tgt, 2*muxInitWin)
	}
	tr.winMu.Lock()
	pending := tr.winPending[1].credit
	tr.winMu.Unlock()
	// Credit returned covers every byte read plus the
	// growth step, minus at most one grant quantum
	// still inside its timer.
	if pending < uint64(total+muxInitWin-(16<<10)) {
		t.Fatalf("pending WIN credit %d, want about %d",
			pending, total+muxInitWin)
	}
}
