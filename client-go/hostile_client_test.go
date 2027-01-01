package main

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

// H2: backlog bound counts unsent bytes only and covers a BDP, so
// inflight data on a high-RTT path cannot park the writer.
func TestBacklogCapCountsUnsentOnly(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	now := time.Now()
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.minRTT, u.minRTTAt, u.srtt = 300*time.Millisecond, now, 300*time.Millisecond
	u.bwEst = 1e6 // BDP 300KB
	u.mu.Lock()
	cap := u.backlogCapLocked()
	u.mu.Unlock()
	if cap < 256<<10 {
		t.Fatalf("backlog cap %d below BDP headroom", cap)
	}
	// Inflight alone must not block tryWrite.
	u.inflightByt = 10 << 20
	u.unackByt = 10 << 20
	ok, err := u.tryWrite(make([]byte, 4096))
	if err != nil || !ok {
		t.Fatalf("tryWrite blocked by inflight: ok=%v err=%v", ok, err)
	}
	// Backlog beyond the cap refuses without allocating.
	u.mu.Lock()
	u.backlogByt = cap
	before := u.nextSeq
	u.mu.Unlock()
	ok, err = u.tryWrite(make([]byte, 4096))
	if err != nil || ok {
		t.Fatalf("tryWrite accepted over cap: ok=%v err=%v", ok, err)
	}
	u.mu.Lock()
	if u.nextSeq != before {
		t.Fatal("refused tryWrite allocated seqs")
	}
	u.mu.Unlock()
}

// H3: feedback loop on a host-delay path. Delivery is capped by
// cwnd/srtt; queue-inflated srtt must not spiral cwnd or bwEst.
func TestCCDelayCutFeedbackLoop(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 2 << 20, ssthresh: 4 << 20, ceiling: 400e6 / 8,
		minRTT: time.Millisecond, minRTTAt: now, srtt: 68 * time.Millisecond,
		bwEst: 17.5e6, bwEstAt: now}
	for i := 1; i <= 100; i++ {
		delivered := int(u.cwnd / u.srtt.Seconds() * 0.005)
		if max := int(17.5e6 * 0.005); delivered > max {
			delivered = max
		}
		u.ccSampleLocked(68*time.Millisecond, delivered,
			now.Add(time.Duration(i)*5*time.Millisecond))
	}
	if u.bwEst < 12e6 {
		t.Fatalf("bwEst spiraled: %v", u.bwEst)
	}
	if got := u.cwnd / u.srtt.Seconds(); got < 10e6 {
		t.Fatalf("cwnd/srtt spiraled: %v (cwnd %v)", got, u.cwnd)
	}
}

// H4: estimate clamped to ceiling; one compression burst cannot
// multiply it without bound.
func TestCCBwEstCeilingAndCompression(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 1e6,
		minRTT: 50 * time.Millisecond, minRTTAt: now, srtt: 50 * time.Millisecond,
		bwEst: 5e5, bwEstAt: now}
	u.ccSampleLocked(50*time.Millisecond, 1200, now)
	u.ccSampleLocked(50*time.Millisecond, 10<<20, now.Add(5*time.Millisecond))
	if u.bwEst > u.ceiling {
		t.Fatalf("bwEst %v above ceiling %v", u.bwEst, u.ceiling)
	}
	u.bwEst = 1e12
	if got := u.ccBwEstLocked(); got != u.ceiling {
		t.Fatalf("ccBwEstLocked = %v, want ceiling", got)
	}
	if clampCapBytes(1e18) != 64<<20 || clampCapBytes(-5) != 0 {
		t.Fatal("clampCapBytes bounds wrong")
	}
}

// H7: urgent unacked volume is bounded.
func TestUrgentBound(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	win := appendMuxFrame(nil, muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	for i := 0; i < urgentMaxPkts+10; i++ {
		_, err := u.WriteUrgent(win)
		if errors.Is(err, errUrgentFull) {
			u.mu.Lock()
			pkts, byt := u.urgentPkts, u.urgentByt
			u.mu.Unlock()
			if pkts > urgentMaxPkts || byt > urgentMaxByt {
				t.Fatalf("urgent over bound: %d pkts %d bytes", pkts, byt)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("urgent bound never enforced")
}

// H8: tuner grows out of its own cap, does not shrink on idle,
// shrinks only after sustained low windows, directions separate.
func TestTrunkBufTuner(t *testing.T) {
	now := time.Now()
	// Long-RTT self-cap regression: the starting buffer clocks
	// ~110KB/s at 185ms RTT and no RTT sample exists while bulk
	// flows, so growth must come from the measured rate alone.
	// Each level then proves the next until the cap.
	tn := trunkBufTuner{write: true, level: trunkBufMin}
	tn.observe(nil, 0)
	for _, rate := range []int64{110_000, 220_000, 440_000, 880_000,
		1_760_000, 3_520_000, 7_040_000, 14_080_000} {
		tn.start = time.Now().Add(-600 * time.Millisecond)
		tn.bytes = rate * 6 / 10
		tn.observe(nil, 0)
	}
	if tn.level != trunkBufMax {
		t.Fatalf("tuner did not grow out of long-RTT self-cap: level %d", tn.level)
	}
	// Idle gap keeps level.
	lvl := tn.level
	tn.last = time.Now().Add(-10 * time.Second)
	tn.observe(nil, 100)
	if tn.level != lvl {
		t.Fatalf("idle gap shrank tuner: %d -> %d", lvl, tn.level)
	}
	// A slow link stays at the floor: 400kbit/s measures
	// 50KB/s, whose rate-proportional size is below the floor.
	tn2 := trunkBufTuner{write: false, level: trunkBufMin}
	tn2.start = now.Add(-600 * time.Millisecond)
	tn2.bytes = 30000 // 50KB/s
	tn2.observe(nil, 0)
	if tn2.level != trunkBufMin {
		t.Fatalf("slow link grew past floor: %d", tn2.level)
	}
	if tn2.write {
		t.Fatal("read tuner marked write")
	}
	if got := trunkBufWant(110_000); got != 32<<10 {
		t.Fatalf("trunkBufWant(110KB/s) = %d, want 32KiB", got)
	}
	// Sustained low rate shrinks, not in one window.
	tn3 := trunkBufTuner{write: true, level: trunkBufMax}
	for i := 0; i < 3; i++ {
		tn3.start = time.Now().Add(-600 * time.Millisecond)
		tn3.bytes = 100
		tn3.observe(nil, 0)
	}
	if tn3.level != trunkBufMax {
		t.Fatalf("shrank before sustained low windows: %d", tn3.level)
	}
	tn3.start = time.Now().Add(-600 * time.Millisecond)
	tn3.bytes = 100
	tn3.observe(nil, 0)
	tn3.start = time.Now().Add(-600 * time.Millisecond)
	tn3.bytes = 100
	tn3.observe(nil, 0)
	// Shrink moves one level per four low windows, so a
	// rate dip cannot collapse a proven buffer to the
	// floor and restart the ramp.
	if tn3.level != trunkBufMax/2 {
		t.Fatalf("shrink after sustained low: %d, want one level down",
			tn3.level)
	}
	// Sustained low over simulated time reaches the
	// floor: a level proven within the last few
	// seconds holds its shrink hysteresis, so the
	// windows must advance past it, as real windows
	// do, rather than arriving at one instant.
	simNow := time.Now()
	for i := 0; i < 200 && tn3.level > trunkBufMin; i++ {
		simNow = simNow.Add(600 * time.Millisecond)
		tn3.start = simNow.Add(-600 * time.Millisecond)
		tn3.bytes = 100
		tn3.observeAt(nil, 0, simNow, trunkInfoSample{})
	}
	if tn3.level != trunkBufMin {
		t.Fatalf("sustained low never reached floor: %d", tn3.level)
	}
}

// H9: previous minRTT window expires; idle baseline goes stale
// and re-seeds from a fresh sample.
func TestMinRTTAging(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 1e6,
		minRTT:   200 * time.Millisecond,
		minRTTAt: now, srtt: 200 * time.Millisecond,
		lastRTTAt: now}
	if got := u.ccMinRTTAtLocked(now.Add(5 * time.Second)); got != 200*time.Millisecond {
		t.Fatalf("within window: %v", got)
	}
	if got := u.ccMinRTTAtLocked(now.Add(11 * time.Second)); got != 0 {
		t.Fatalf("expired baseline not dropped: %v", got)
	}
	u.ccSampleLocked(80*time.Millisecond, 1200, now.Add(25*time.Second))
	if u.minRTT != 80*time.Millisecond {
		t.Fatalf("idle re-seed wrong: min=%v", u.minRTT)
	}
	if got := u.ccMinRTTAtLocked(now.Add(25 * time.Second)); got != 80*time.Millisecond {
		t.Fatalf("reseeded baseline: %v", got)
	}
}

// M2: loss does not cut cwnd or ssthresh in delay mode;
// SACK-only samples (no fresh RTT) never cut on stale srtt.
func TestSsthreshAndStaleSack(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 1e7,
		minRTT: 50 * time.Millisecond, minRTTAt: now, srtt: 50 * time.Millisecond,
		bwEst: 1e6, bwEstAt: now, lastRTTAt: now}
	u.lossEventLocked()
	if u.cwnd != 1<<20 || u.ssthresh != 2<<20 {
		t.Fatalf("loss cut window: cwnd=%v ssthresh=%v",
			u.cwnd, u.ssthresh)
	}
	u.srtt = 500 * time.Millisecond // queueing by stale srtt
	cwnd := u.cwnd
	for i := 1; i <= 10; i++ {
		u.ccSampleLocked(0, 5000, now.Add(time.Duration(i)*10*time.Millisecond))
	}
	if u.cwnd != cwnd {
		t.Fatalf("SACK-only samples cut cwnd: %v -> %v", cwnd, u.cwnd)
	}
}

// M3: app-limited delivery does not decay the estimate.
func TestAppLimitedNoDecay(t *testing.T) {
	now := time.Now()
	u := &udpSession{cwnd: 1 << 20, ssthresh: 2 << 20, ceiling: 1e7,
		minRTT: 50 * time.Millisecond, minRTTAt: now, srtt: 50 * time.Millisecond,
		bwEst: 1e6, bwEstAt: now.Add(-time.Hour)}
	u.ccSampleLocked(50*time.Millisecond, 100, now)
	// Tiny acked, nothing inflight/backlogged: app-limited.
	u.ccSampleLocked(50*time.Millisecond, 100, now.Add(100*time.Millisecond))
	if u.bwEst != 1e6 {
		t.Fatalf("app-limited sample decayed bwEst: %v", u.bwEst)
	}
}

// M6: ASSOCIATE registration on a dead trunk fails and notifies once.
func TestDeadTrunkAssociate(t *testing.T) {
	tr := &muxTrunk{streams: map[uint32]*muxStream{},
		control: make(chan ctrlItem, 16), wake: make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}, dgSinks: map[dgSink]bool{},
		dgByDest: map[string]dgDestEntry{}}
	tr.kill()
	dead := 0
	sink := &dgSinkFuncs{deliver: func([]byte) {}, dead: func() { dead++ }}
	if tr.registerDG(sink) {
		t.Fatal("registered on dead trunk")
	}
	if dead != 1 {
		t.Fatalf("carrierDead notified %d times", dead)
	}
}

// M7: bulk heuristic is rate-based; a stream that stopped
// delivering stops counting as bulk.
func TestBulkRateHeuristic(t *testing.T) {
	s := &muxStream{id: 1, changed: make(chan struct{}), totalRead: 1 << 20}
	s.lastRead.Store(time.Now().UnixNano())
	tr := &muxTrunk{streams: map[uint32]*muxStream{1: s}, order: []uint32{1}}
	if tr.bulkStreams() != 1 {
		t.Fatal("recently active large stream not bulk")
	}
	// No delivery since the sample: next sample sees zero rate.
	s.mu.Lock()
	s.bulkPrevAt = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if tr.bulkStreams() != 0 {
		t.Fatal("stalled stream still counted bulk")
	}
}

// Morty ACK manipulation: unsent backlog is never acked away,
// rwnd is clamped, forged echo yields no RTT sample.
func TestAckManipulation(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 1e7
	// seq1 sent, seq2 backlog unsent.
	u.mu.Lock()
	p1 := &udpPkt{seq: 1, data: make([]byte, 100), sentAt: time.Now().Add(-50 * time.Millisecond),
		firstSent: time.Now().Add(-50 * time.Millisecond), sendTs: 4242}
	u.allocLocked(p1)
	u.backlogByt -= 100
	u.backlogPkts--
	u.inflightByt += 100 + udpDataPrefix
	u.maxSentSeq = 1
	p2 := &udpPkt{seq: 2, data: make([]byte, 100)}
	u.allocLocked(p2)
	u.nextSeq = 3
	// ACK claims everything, huge rwnd, forged echo.
	u.processAckLocked(100, ^uint64(0), ^uint32(0), 9999)
	u.mu.Unlock()
	u.mu.Lock()
	_, backlogAlive := u.unacked[2]
	rwnd, srtt, ackNext := u.rwndRemote, u.srtt, u.ackNextRemote
	u.mu.Unlock()
	if !backlogAlive {
		t.Fatal("ACK deleted unsent backlog")
	}
	if rwnd > udpReadQCap {
		t.Fatalf("rwnd unclamped: %d", rwnd)
	}
	if srtt != 0 {
		t.Fatalf("forged echo produced RTT sample: %v", srtt)
	}
	if ackNext != 2 {
		t.Fatalf("ackNext advanced past sent: %d", ackNext)
	}
	// Matching echo on a real acked packet does sample.
	u.mu.Lock()
	p2.sentAt = time.Now().Add(-40 * time.Millisecond)
	p2.firstSent = p2.sentAt
	p2.sendTs = 777
	u.backlogByt -= 100
	u.backlogPkts--
	u.inflightByt += 100 + udpDataPrefix
	u.maxSentSeq = 2
	u.processAckLocked(3, 0, 1<<20, 777)
	srtt = u.srtt
	u.mu.Unlock()
	if srtt < 30*time.Millisecond || srtt > 60*time.Millisecond {
		t.Fatalf("matching echo RTT wrong: %v", srtt)
	}
}

// Morty urgent: mux control dispatched immediately behind a data
// hole, exactly once, and expect advances past it when hole fills.
func TestMuxCtrlOutOfBand(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	var mu sync.Mutex
	var got [][]byte
	u.setMuxCtrlHandler(func(frames [][]byte) {
		mu.Lock()
		got = append(got, frames...)
		mu.Unlock()
	})
	win := appendMuxFrame(nil, muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	payload := make([]byte, udpDataPrefix)
	payload = append(payload, win...)
	// seq2 control while seq1 data missing.
	dg := serverDatagram(u, udpMuxCtrl, 2, payload, false)
	if !u.handleDatagram(dg) {
		t.Fatal("session died")
	}
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("control not dispatched behind hole: %d frames", n)
	}
	// Duplicate: no second dispatch.
	_ = u.handleDatagram(dg)
	mu.Lock()
	n = len(got)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("duplicate control dispatched: %d", n)
	}
	// Fill hole seq1; expect advances past control seq2.
	data := make([]byte, udpDataPrefix)
	data = append(data, []byte("hello")...)
	_ = u.handleDatagram(serverDatagram(u, udpData, 1, data, false))
	u.mu.Lock()
	expect, readByt := u.expect, u.readByt
	u.mu.Unlock()
	if expect != 3 || readByt != 5 {
		t.Fatalf("expect=%d readByt=%d, want 3/5", expect, readByt)
	}
	// DATA frame inside udpMuxCtrl is rejected.
	bad := make([]byte, udpDataPrefix)
	bad = append(bad, appendMuxFrame(nil, muxFrame(3, muxDATA, 0, []byte("x")))...)
	_ = u.handleDatagram(serverDatagram(u, udpMuxCtrl, 3, bad, false))
	mu.Lock()
	n = len(got)
	mu.Unlock()
	if n != 1 {
		t.Fatal("DATA frame accepted out of band")
	}
}

// Morty trunk deadlock: kill reentered via session onDead must
// complete and clean streams/DG sinks.
func TestTrunkKillReentrant(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	s := &muxStream{id: 1, changed: make(chan struct{}), openRes: make(chan byte, 1)}
	tr := &muxTrunk{udp: u, streams: map[uint32]*muxStream{1: s}, order: []uint32{1},
		control: make(chan ctrlItem, 16), wake: make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}, dgSinks: map[dgSink]bool{},
		dgByDest: map[string]dgDestEntry{}}
	s.trunk = tr
	dead := 0
	sink := &dgSinkFuncs{deliver: func([]byte) {}, dead: func() { dead++ }}
	if !tr.registerDG(sink) {
		t.Fatal("register failed")
	}
	u.setOnDead(tr.kill)
	done := make(chan struct{})
	go func() { tr.kill(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("trunk kill deadlocked")
	}
	s.mu.Lock()
	sdead := s.dead
	s.mu.Unlock()
	if !sdead || dead != 1 {
		t.Fatalf("cleanup incomplete: stream dead=%v dg dead=%d", sdead, dead)
	}
}

// Early-key retirement racing seal/open must not panic or race.
func TestEarlyKeyRetireRace(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = u.seal(udpData, uint64(j+1), []byte("x"), true)
				_ = u.ks.hasEarlyS2C()
				_, _ = u.ks.earlySnapshot(false)
			}
		}()
	}
	wg.Add(1)
	go func() { defer wg.Done(); u.ks.retireEarly() }()
	wg.Wait()
	if dg := u.seal(udpData, 999, []byte("x"), true); dg != nil {
		t.Fatal("early seal after retirement produced datagram")
	}
}

// Lows: CC mode cached at startup; env changes mid-session inert.
func TestUDPCCDelayCached(t *testing.T) {
	udpCCDelayCached.Store(false)
	defer udpCCDelayCached.Store(true)
	_ = os.Setenv("SPECTER_UDP_CC", "delay")
	defer os.Unsetenv("SPECTER_UDP_CC")
	if udpCCDelay() {
		t.Fatal("udpCCDelay re-read env instead of startup cache")
	}
}

// M4: retransmits go out despite deep pacer debt, and the debt
// is forgiven at a bounded floor so new data is not starved.
func TestRetransmitDebtBounded(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.rwndRemote = 1 << 20
	u.tokens = -1e6
	u.lastPace = time.Now()
	u.srtt = 50 * time.Millisecond
	u.mu.Lock()
	p1 := &udpPkt{seq: 1, data: make([]byte, 1200),
		sentAt: time.Now().Add(-time.Second), firstSent: time.Now().Add(-time.Second)}
	u.allocLocked(p1)
	u.backlogByt -= 1200
	u.backlogPkts--
	u.inflightByt += 1200 + udpDataPrefix
	u.maxSentSeq = 1
	u.nextSeq = 2
	u.retxNow[1] = true
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		retries, tokens := p1.retries, u.tokens
		u.mu.Unlock()
		if retries > 0 {
			if tokens < -64<<10 {
				t.Fatalf("pacer debt unbounded: %v", tokens)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("retransmit starved by pacer debt")
}

// M8: fresh-stream priority bounded; established stream still
// gets writer share in the first batches.
func TestFreshStreamBound(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.bwEst = 80000 // batchCap ~4KiB
	u.minRTT, u.minRTTAt, u.srtt = 100*time.Millisecond, time.Now(), 100*time.Millisecond
	streams := map[uint32]*muxStream{}
	var order []uint32
	for i := uint32(1); i <= 20; i++ {
		s := &muxStream{id: i, changed: make(chan struct{}), synSent: true,
			outQ: [][]byte{make([]byte, 4096)}, outBytes: 4096,
			openRes: make(chan byte, 1)}
		streams[i] = s
		order = append(order, i)
	}
	bulk := &muxStream{id: 99, changed: make(chan struct{}), synSent: true,
		sentFrames: 9, outQ: [][]byte{make([]byte, 65536)}, outBytes: 65536,
		openRes: make(chan byte, 1)}
	streams[99] = bulk
	order = append(order, 99)
	tr := &muxTrunk{udp: u, streams: streams, order: order,
		control: make(chan ctrlItem, controlQueueCap), wake: make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}, dgSinks: map[dgSink]bool{},
		dgByDest: map[string]dgDestEntry{}, rng: 1}
	for _, s := range streams {
		s.trunk = tr
	}
	go tr.writerLoop()
	defer tr.kill()
	// Give the writer a few batches, then check the established
	// stream was served despite 20 fresh streams ahead of it.
	time.Sleep(300 * time.Millisecond)
	bulk.mu.Lock()
	served := bulk.sentFrames > 9
	bulk.mu.Unlock()
	if !served {
		t.Fatal("established stream starved by fresh-stream flood")
	}
}

// H6/M8 writer: small batchCap with UDPDG flood + control present
// still emits stream DATA and the SYN is not starved.
func TestWriterDataRoomAndSynPriority(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	u.cwnd, u.ssthresh, u.ceiling = 1<<20, 2<<20, 400e6/8
	u.bwEst = 40000 // batchCap floor 2KiB
	u.minRTT, u.minRTTAt, u.srtt = 100*time.Millisecond, time.Now(), 100*time.Millisecond
	bulk := &muxStream{id: 1, changed: make(chan struct{}), synSent: true,
		sentFrames: 5, outQ: [][]byte{make([]byte, 8192)}, outBytes: 8192,
		openRes: make(chan byte, 1)}
	tr := &muxTrunk{udp: u, streams: map[uint32]*muxStream{1: bulk}, order: []uint32{1},
		control: make(chan ctrlItem, controlQueueCap), wake: make(chan struct{}, 1),
		winPending: map[uint32]winEntry{}, dgSinks: map[dgSink]bool{},
		dgByDest: map[string]dgDestEntry{}, rng: 1}
	bulk.trunk = tr
	fresh := &muxStream{id: 3, changed: make(chan struct{}), openRes: make(chan byte, 1)}
	fresh.trunk = tr
	tr.streams[3] = fresh
	tr.order = append(tr.order, 3)
	// UDPDG flood, then a SYN behind it.
	for i := 0; i < 40; i++ {
		tr.control <- ctrlItem{frame: muxFrame(9, muxUDPDG, 0, make([]byte, 1200))}
	}
	tr.control <- ctrlItem{frame: muxFrame(3, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}), stream: fresh}
	go tr.writerLoop()
	defer tr.kill()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		var sawData, sawSyn bool
		for _, p := range u.unacked {
			if p.urgent {
				if frames, ok := parseMuxCtrlFrames(p.data, false); ok {
					for _, f := range frames {
						if f[4] == muxSYN {
							sawSyn = true
						}
					}
				}
			} else if len(p.data) > 0 {
				sawData = true
			}
		}
		u.mu.Unlock()
		if sawData && sawSyn {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("writer starved DATA or SYN under UDPDG flood / small batchCap")
}
