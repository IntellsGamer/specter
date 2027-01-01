package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// H1: UDP mux protocol violation -> killSession -> onKill (session
// close) -> mux.kill must not deadlock on the trunk Once, and
// session accounting/registry/keys must be released.
func TestKillSessionNoDeadlock(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.mode = modeUDPMux
	trunk := &muxTrunk{
		sk: s.sk, streams: map[uint32]*muxStream{},
		pending: map[uint32]*muxPending{},
		dead:    make(chan struct{}), drained: make(chan struct{}),
		udpOut: s.muxOut, onKill: s.close,
		dialGate: func() bool { return true },
	}
	trunk.writer = &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	s.mux = trunk
	s.muxOut = make(chan muxCtrlChunk)
	closed := make(chan struct{})
	s.onClose = func(*udpSession) { close(closed) }
	base := globalStreams.Load()
	globalStreams.Add(1)
	done := make(chan struct{})
	go func() {
		// Bad frame length: protocol violation kill path.
		s.muxFeed([]byte{0, 1, 2}, false)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("killSession deadlocked")
	}
	select {
	case <-closed:
	default:
		t.Fatal("onClose did not run")
	}
	select {
	case <-s.done:
	default:
		t.Fatal("session done not closed")
	}
	if globalStreams.Load() != base {
		t.Fatalf("globalStreams leak: %d vs %d", globalStreams.Load(), base)
	}
	if !s.sk.s2c.retired.Load() {
		t.Fatal("keys not zeroized/retired")
	}
	// Plain kill racing ahead must not swallow a later killSession.
	s2, conn2 := testUDPSession(t)
	defer conn2.Close()
	trunk2 := &muxTrunk{
		sk: s2.sk, streams: map[uint32]*muxStream{},
		pending: map[uint32]*muxPending{},
		dead:    make(chan struct{}), drained: make(chan struct{}),
		onKill: s2.close,
	}
	trunk2.writer = &muxWriter{
		trunk: trunk2, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	s2.mux = trunk2
	globalStreams.Add(1)
	trunk2.kill()
	trunk2.killSession()
	select {
	case <-s2.done:
	default:
		t.Fatal("killSession after plain kill did not close session")
	}
	if globalStreams.Load() != base {
		t.Fatalf("globalStreams leak after kill race: %d vs %d", globalStreams.Load(), base)
	}
}

// RTT inflation alone cuts nothing: with a 1ms baseline and
// 68ms srtt, an ACK leaves the bandwidth estimate standing
// (the max filter, not a delay cut, is what revises it as
// lower delivery rounds accumulate), and pacing keeps
// running at the mode gain times the estimate.
func TestDelayCutDeliveryProof(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	echo := uint32(time.Now().Add(-68 * time.Millisecond).UnixMilli())
	s := &udpSession{
		cwnd: 1 << 20, ssthresh: 2 << 20, estRate: 7_300_000,
		minRTT: time.Millisecond, minRTTAt: time.Now(), srtt: 68 * time.Millisecond,
		rttvar: 10 * time.Millisecond, nextSeq: 2, maxSentSeq: 1, lastAckNext: 1,
		inflight: 500_000,
		unacked: map[uint64]*udpPkt{1: {seq: 1, data: make([]byte, 1200),
			sendTs: echo, sentAt: time.Now().Add(-68 * time.Millisecond)}},
	}
	s.onAck(2, 0, 2<<20, echo)
	if s.estRate != 7_300_000 {
		t.Fatalf("RTT inflation cut estimate: estRate=%v", s.estRate)
	}
}

// Closed-loop simulation: pacing and cap feed delivery,
// delivery samples feed the estimate. Against a fixed
// bottleneck the estimate must converge to it from a small
// seed, leave STARTUP, and hold through PROBE_BW cycles
// without spiralling down or standing unbounded queue.
func TestCCNoSpiralSimulation(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	const bottleneck = 512_000.0 // wire bytes/s
	s := bbrTestSession()
	bbrAckChunk(s, 4800, 1<<20) // seed ~51.2k
	for round := 0; round < 60; round++ {
		pacing := s.pacerRate()
		capWire := float64(s.bbrInflightCap()) * udpMaxDatagram / udpDataMax
		delivery := pacing * s.minRTT.Seconds()
		if capWire < delivery {
			delivery = capWire
		}
		if maxDelivery := bottleneck * s.minRTT.Seconds(); delivery > maxDelivery {
			delivery = maxDelivery
		}
		chunk := int(delivery * udpDataMax / udpMaxDatagram)
		if chunk < udpDataMax {
			chunk = udpDataMax
		}
		bbrAckChunk(s, chunk, 1<<20)
		if round > 20 && s.bbr.bw < bottleneck*0.5 {
			t.Fatalf("round %d: bw spiralled to %v", round, s.bbr.bw)
		}
	}
	if s.bbr.bw < bottleneck*0.85 || s.bbr.bw > bottleneck*1.15 {
		t.Fatalf("bw did not converge to bottleneck: %v", s.bbr.bw)
	}
	if s.bbr.mode == bbrStartup {
		t.Fatal("still in STARTUP after convergence")
	}
}

// H5: oversize first control frame must not wedge the lane.
func TestControlOversizeFirstFrame(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{}), udpOut: make(chan muxCtrlChunk)}
	trunk.rateHint.Store(40_000) // batchCap = 2000
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	w.control = append(w.control, controlFrame{
		frame: muxEncode(0, muxUDPDG, 0, make([]byte, 8000)), droppable: true})
	frames := w.gather()
	if len(frames) != 1 {
		t.Fatalf("oversize control frame wedged: %d frames", len(frames))
	}
	if len(w.control) != 0 {
		t.Fatal("control queue not drained")
	}
}

// H8: tuner sizing reachable at high RTT, both directions, no idle
// shrink below proven.
func TestTrunkBufTuner(t *testing.T) {
	if got := trunkBufWant(50_000); got != 16<<10 {
		t.Fatalf("slow link want=%d", got)
	}
	// 32KiB effective at 300ms clocks ~109KB/s; that rate must
	// already prove the next level.
	if got := trunkBufWant(109_000); got != 32<<10 {
		t.Fatalf("high-RTT bootstrap want=%d", got)
	}
	var tuner trunkBufTuner
	// Upload-only (read direction) growth. The first
	// window is warmup; the second proves the rate
	// and grows, bounded to four times per window.
	tuner.read.start = time.Now().Add(-time.Second)
	tuner.observe(nil, 2<<20, false)
	if tuner.read.level != trunkBufMin {
		t.Fatalf("warmup read-direction level=%d", tuner.read.level)
	}
	tuner.read.start = time.Now().Add(-time.Second)
	tuner.observe(nil, 2<<20, false)
	if tuner.read.level != 64<<10 {
		t.Fatalf("read-direction level=%d", tuner.read.level)
	}
	// Idle window in the other direction: no shrink of
	// the proven read level.
	tuner.write.start = time.Now().Add(-time.Second)
	tuner.observe(nil, 0, true)
	if tuner.read.level != 64<<10 {
		t.Fatalf("idle shrink to %d", tuner.read.level)
	}
}

// H9: stale baseline converges in a few samples.
func TestMinRTTConvergence(t *testing.T) {
	cur := 10 * time.Millisecond
	for i := 0; i < 6; i++ {
		cur = ccMinRTTUpdate(cur, 300*time.Millisecond, ccMinRTTWindow+time.Second)
	}
	if cur < 280*time.Millisecond {
		t.Fatalf("baseline converged only to %v", cur)
	}
}

// A stale peak expires from the max filter after 10 rounds
// of lower delivery, and neither the lower rounds nor the
// expiry refresh the peak timestamp.
func TestEstPeakNotRefreshedByDecay(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	peakAt := time.Now().Add(-10 * time.Second)
	s := bbrTestSession()
	s.estRate = 1_000_000
	s.estPeakAt = peakAt
	s.bbrAdopt()
	for i := 0; i < 11; i++ {
		bbrAckChunk(s, 4800, 1<<20) // ~51.2k rounds
	}
	if s.estRate >= 1_000_000 {
		t.Fatalf("stale estimate did not expire: %v", s.estRate)
	}
	if !s.estPeakAt.Equal(peakAt) {
		t.Fatal("expiry refreshed estPeakAt")
	}
}

// cwnd is set from the model target on ACK, so a small
// ssthresh cannot trap it below the proven BDP.
func TestSsthreshTrapRegrow(t *testing.T) {
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay, cfg.udpMbps = true, 400
	defer func() { cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps }()
	s := bbrTestSession()
	s.cwnd = 16 << 10
	s.ssthresh = 16 << 10
	s.estRate = 10_000_000
	s.minRTT = 10 * time.Millisecond
	s.srtt = 10 * time.Millisecond
	bbrAckChunk(s, 1200, 1<<20)
	// Target: twice the 100k BDP scaled to payload.
	want := wireToPayload(2 * 10_000_000 * 0.010)
	if s.cwnd < want*0.9 {
		t.Fatalf("cwnd trapped at %v, want model target ~%v", s.cwnd, want)
	}
}

// M4: retransmit burst budget bounds, rate-scaled when estimated.
func TestRetransmitBudget(t *testing.T) {
	// No estimate and no srtt: a few datagrams, not a fixed
	// 16KiB burst into an unmeasured path.
	if retransmitBudget(0, 0, 0) != udpMaxDatagram ||
		retransmitBudget(1<<20, 0, 0) != 4*udpMaxDatagram {
		t.Fatal("retransmit budget bounds wrong")
	}
	// No estimate but an srtt: implied rate cwnd/srtt scales
	// the budget (64KiB cwnd over 1s is a slow path), capped
	// at 20ms of that rate per tick.
	if got := retransmitBudget(64<<10, 0, time.Second); got != 1310 {
		t.Fatalf("srtt-scaled retransmit budget=%d", got)
	}
	// 50KB/s estimate: budget is 20ms of rate, not a floor
	// of 50ms per 10ms tick at 5x line rate.
	if got := retransmitBudget(1<<20, 50_000, 0); got != 1000 {
		t.Fatalf("slow-link retransmit budget=%d", got)
	}
	// 10MB/s estimate: ~20ms of rate.
	if got := retransmitBudget(1<<20, 10_000_000, 0); got != 200_000 {
		t.Fatalf("fast-link retransmit budget=%d", got)
	}
}

// M5: clientIP concurrent access (race detector).
func TestMuxClientIPRace(t *testing.T) {
	trunk := &muxTrunk{clientIP: netip.MustParseAddr("127.0.0.1")}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				trunk.setClientIP(netip.AddrFrom4([4]byte{127, 0, 0, byte(i + 1)}))
				_ = trunk.getClientIP()
			}
		}(i)
	}
	wg.Wait()
}

// M8: interactive lane aggregate bound + deficit charge.
func TestInteractiveLaneBound(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	// One bulk stream, registered first as in a live download.
	bulk := newOutQueue()
	for i := 0; i < 20; i++ {
		bulk.enqueue(outItem{frame: muxEncode(99, muxDATA, 0, make([]byte, 4000)), data: 4000}, trunk.dead, trunk.dead)
	}
	w.register(99, bulk)
	defer bulk.drain()
	// 20 small-queue streams: interactive lane would fill the
	// whole 16KiB TCP batch without an aggregate bound.
	for sid := uint32(1); sid <= 20; sid++ {
		q := newOutQueue()
		for i := 0; i < 3; i++ {
			q.enqueue(outItem{frame: muxEncode(sid, muxDATA, 0, make([]byte, 1000)), data: 1000}, trunk.dead, trunk.dead)
		}
		w.register(sid, q)
		defer q.drain()
	}
	frames := w.gather()
	bulkBytes := 0
	for _, f := range frames {
		if binary.BigEndian.Uint32(f.frame[0:4]) == 99 {
			bulkBytes += frameWireLen(f.frame)
		}
	}
	if bulkBytes == 0 {
		t.Fatalf("interactive lane starved bulk entirely: frames=%d deficits=%v", len(frames), w.deficits)
	}
	charged := false
	for sid := uint32(1); sid <= 20; sid++ {
		// Served streams had interactive bytes charged against
		// the quantum DRR then added; unserved accumulate >quantum.
		if w.deficits[sid] < drrQuantum {
			charged = true
		}
	}
	if !charged {
		t.Fatal("interactive service not charged to deficits")
	}
}

// Global queued fairness: one trunk at its cap cannot block another.
func TestPerTrunkQueuedFairness(t *testing.T) {
	var a, b atomic.Int64
	a.Store(perTrunkQueuedCap)
	oa := &queuedOwner{trunk: &a}
	ob := &queuedOwner{trunk: &b}
	if reserveQueued(oa, 1024) {
		t.Fatal("trunk over its queued cap reserved more")
	}
	if !reserveQueued(ob, 1024) {
		t.Fatal("unrelated trunk blocked by abusive trunk")
	}
	releaseQueued(ob, 1024)
	if b.Load() != 0 {
		t.Fatal("queued accounting leak")
	}
	// Per-IP aggregate: many trunks, one address, one cap.
	var ipCount atomic.Int64
	ipCount.Store(perIPQueuedCap)
	var c atomic.Int64
	oc := &queuedOwner{trunk: &c, ip: &ipCount}
	if reserveQueued(oc, 1024) {
		t.Fatal("address over its queued cap reserved more")
	}
	if c.Load() != 0 {
		t.Fatal("IP-cap failure left trunk charge")
	}
}

// Early gate: pre-FS frames other than SYN must not act, especially
// UDPDG through NAT.
func TestEarlyFrameGate(t *testing.T) {
	trunk := &muxTrunk{
		streams: map[uint32]*muxStream{}, pending: map[uint32]*muxPending{},
		dead: make(chan struct{}), drained: make(chan struct{}),
		dialGate: func() bool { return false },
	}
	trunk.writer = &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	handled := false
	trunk.nat = newNATTable(netip.MustParseAddr("127.0.0.1"), 1024,
		func([]byte, []byte) bool { handled = true; return true })
	// UDPDG with a valid address payload.
	payload := append([]byte{1, 127, 0, 0, 1, 0, 53}, []byte("x")...)
	if !trunk.handleFrame(muxEncode(0, muxUDPDG, 0, payload)) {
		t.Fatal("early UDPDG killed trunk")
	}
	trunk.nat.mu.Lock()
	ndests := len(trunk.nat.dests)
	trunk.nat.mu.Unlock()
	if ndests != 0 || handled {
		t.Fatal("early UDPDG reached NAT")
	}
	// DATA/WIN/RST/FIN dropped silently, no control queued.
	for _, f := range [][]byte{
		muxEncode(5, muxDATA, 0, []byte("hello")),
		muxEncode(5, muxWIN, 0, []byte{0, 1, 0, 0}),
		muxEncode(5, muxRST, 0, nil),
		muxEncode(5, muxFIN, 0, nil),
	} {
		trunk.handleFrame(f)
	}
	if len(trunk.writer.control) != 0 {
		t.Fatal("early frames queued control replies")
	}
	// SYN gets honest SYNFAIL.
	trunk.handleFrame(muxEncode(5, muxSYN, 0, []byte{1, 127, 0, 0, 1, 0, 80}))
	if len(trunk.writer.control) != 1 ||
		trunk.writer.control[0].frame[4] != muxSYNFAIL {
		t.Fatal("gated SYN did not SYNFAIL")
	}
}

// Token burn: global-bucket failure must not leave pacer debt;
// control charging refunds on write failure.
func TestTokenBurnOrder(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	oldDelay := cfg.udpCCDelay
	cfg.udpCCDelay = true
	defer func() { cfg.udpCCDelay = oldDelay }()
	oldBucket := udpGlobalBucket
	defer func() { udpGlobalBucket = oldBucket }()
	udpGlobalBucket = &tokenBucket{tokens: 0, last: time.Now(), rate: 1, burst: 1}
	s.validated = true
	s.estRate = 50_000
	s.pacerTokens = 0
	pkt := &udpPkt{wire: make([]byte, 1243)}
	if s.retransmit(pkt) {
		t.Fatal("retransmit succeeded with empty global bucket")
	}
	if s.pacerTokens < 0 {
		t.Fatalf("global drop left pacer debt %v", s.pacerTokens)
	}
	// Control: global charged, refunded if write fails; deducted
	// only on success.
	udpGlobalBucket = &tokenBucket{tokens: 1 << 20, last: time.Now(), rate: 1 << 20, burst: 1 << 20}
	before := udpGlobalBucket.tokens
	ok := s.sendControl(make([]byte, 100), s.peer)
	udpGlobalBucket.mu.Lock()
	after := udpGlobalBucket.tokens
	udpGlobalBucket.mu.Unlock()
	if ok && after > before-100 {
		t.Fatal("control send not charged to global egress")
	}
	if !ok && after < before {
		t.Fatal("failed control send burned global tokens")
	}
}

// Migration replay: trigger datagram cannot issue a second challenge.
func TestMigrationReplayNoSecondChallenge(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.validated = true
	candidate := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}
	seq := uint64(udpACK)<<56 | 7
	data := make([]byte, 24)
	ev := udpEvent{pkt: sealClientDatagram(s, udpACK, seq, data), addr: candidate}
	s.handleMigration(ev, udpACK, seq, ev.pkt[25:])
	if s.candidateAddr == nil {
		t.Fatal("first trigger issued no challenge")
	}
	// Expire candidate, replay the identical datagram.
	s.candidateAddr = nil
	s.candidateNonce = nil
	s.challengeTries = 0
	s.lastChallenge = time.Time{}
	s.handleMigration(ev, udpACK, seq, ev.pkt[25:])
	if s.candidateAddr != nil {
		t.Fatal("replayed trigger issued a second challenge")
	}
}

// FIN drain: queued writer data reaches the actor before drained
// signals, so session FIN queues behind it.
func TestMuxFinDrainOrder(t *testing.T) {
	trunk := &muxTrunk{
		streams: map[uint32]*muxStream{}, pending: map[uint32]*muxPending{},
		dead: make(chan struct{}), drained: make(chan struct{}),
		udpOut: make(chan muxCtrlChunk),
	}
	trunk.writer = &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	q := newOutQueue()
	q.enqueue(outItem{frame: muxEncode(1, muxDATA, 0, []byte("payload")), data: 7}, trunk.dead, trunk.dead)
	trunk.writer.register(1, q)
	go trunk.writer.run()
	trunk.beginDrain()
	select {
	case chunk := <-trunk.udpOut:
		if len(chunk.data) == 0 {
			t.Fatal("empty drain chunk")
		}
	case <-trunk.drained:
		t.Fatal("drained signalled before queued data")
	case <-time.After(5 * time.Second):
		t.Fatal("drain never delivered queued data")
	}
	select {
	case <-trunk.drained:
	case <-time.After(5 * time.Second):
		t.Fatal("drained never signalled")
	}
	q.drain()
}

// NAT token burn: closed table / dropped datagram charges nothing.
func TestNATNoBurnOnDrop(t *testing.T) {
	nt := newNATTable(netip.MustParseAddr("127.0.0.1"), 1024,
		func([]byte, []byte) bool { return true })
	nt.bucket.rate = 1 // negligible refill during the test
	nt.bucket.tokens = 1000
	nt.bucket.burst = 1000
	nt.closed = true
	nt.handle(append([]byte{1, 127, 0, 0, 1, 0, 53}, []byte("hello")...))
	nt.bucket.mu.Lock()
	tokens := nt.bucket.tokens
	nt.bucket.mu.Unlock()
	if tokens < 1000 {
		t.Fatalf("closed-table drop burned tokens: %v", tokens)
	}
}
