package main

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A direction that sat idle restarts its window: the idle
// gap neither dilutes the next burst nor counts as a low
// window, and the other direction's level is untouched.
func TestTunerPerDirectionIdleReset(t *testing.T) {
	var tuner trunkBufTuner
	now := time.Now()
	tuner.write.level = 256 << 10
	tuner.write.lowWindows = 3
	tuner.observeAt(nil, 1000, true, now, 0)
	// Ten idle seconds, then a small packet: no shrink
	// pressure from the gap itself, and the low
	// windows from before it stand, so bursts spaced
	// past the restart cannot ratchet the level by
	// discarding shrink evidence at every pause.
	tuner.observeAt(nil, 1000, true, now.Add(10*time.Second), 0)
	if tuner.write.lowWindows != 3 {
		t.Fatalf("idle gap cleared low windows: %d",
			tuner.write.lowWindows)
	}
	if tuner.write.level != 256<<10 {
		t.Fatalf("idle gap shrank level to %d", tuner.write.level)
	}
	// Read growth does not move the write level. The
	// first read window is warmup and grows nothing;
	// the second proves the rate and grows, bounded
	// to four times the floor in one window.
	tuner.read.start = now.Add(-time.Second)
	tuner.observeAt(nil, 2<<20, false, now, 0)
	if tuner.read.level != trunkBufMin {
		t.Fatalf("warmup window grew read level to %d",
			tuner.read.level)
	}
	tuner.observeAt(nil, 400<<10, false,
		now.Add(200*time.Millisecond), 0)
	if tuner.read.level != 64<<10 ||
		tuner.write.level != 256<<10 {
		t.Fatalf("levels read=%d write=%d",
			tuner.read.level, tuner.write.level)
	}
}

// Simulated long path: 185ms RTT, effective buffer twice
// the request level, only about sixty percent of it in
// flight per RTT, path capacity 2.5MB/s. At the 16KiB
// floor that shape moves ~20KiB per RTT (~110KB/s); the
// tuner must break that cap in both directions within a
// few 200ms windows, reaching a bytes-per-RTT floor far
// above it, and the same holds past 512ms RTT.
func TestTunerLongRTTSimulation(t *testing.T) {
	for _, rtt := range []time.Duration{
		185 * time.Millisecond, 700 * time.Millisecond,
	} {
		for _, write := range []bool{true, false} {
			var tuner trunkBufTuner
			now := time.Now()
			dir := &tuner.read
			if write {
				dir = &tuner.write
			}
			dir.start = now
			dir.last = now
			var rate float64
			for window := 0; window < 8; window++ {
				level := dir.level
				if level == 0 {
					level = trunkBufMin
				}
				eff := float64(2 * level)
				rate = eff / rtt.Seconds() * 0.62
				if rate > 2_500_000 {
					rate = 2_500_000
				}
				now = now.Add(200 * time.Millisecond)
				tuner.observeAt(nil, int(rate*0.2),
					write, now, rtt)
			}
			if rate < 850_000 {
				t.Fatalf("rtt %v write %v: rate %.0f B/s "+
					"after 8 windows, level %d",
					rtt, write, rate, dir.level)
			}
			if perRTT := rate * rtt.Seconds(); perRTT < 185<<10 {
				t.Fatalf("rtt %v write %v: %.0f bytes per RTT",
					rtt, write, perRTT)
			}
			if dir.level < 256<<10 {
				t.Fatalf("rtt %v write %v: level %d after "+
					"8 windows", rtt, write, dir.level)
			}
		}
	}
	// A slow path stays at the floor: 50KB/s at 185ms
	// has a BDP under the floor level.
	if got := trunkBufWantRTT(50_000, 185*time.Millisecond); got != 16<<10 {
		t.Fatalf("slow path want=%d", got)
	}
}

// An oversize datagram frame skipped beside backlogged
// bulk ages and takes a turn in the next gather.
func TestOversizeUDPDGAgedTurn(t *testing.T) {
	trunk, w := regateWriter(t, 40_000) // batch 2000, control share 1000
	addBulk(t, trunk, w, 99, 20)
	if !w.enqueueControl(
		muxEncode(0, muxUDPDG, 0, make([]byte, 1200)), true) {
		t.Fatal("datagram frame not queued")
	}
	frames := w.gather()
	for _, f := range frames {
		if len(f.frame) >= 8 && f.frame[4] == muxUDPDG {
			t.Fatal("oversize datagram jumped bulk on first gather")
		}
	}
	frames = w.gather()
	found := false
	for _, f := range frames {
		if len(f.frame) >= 8 && f.frame[4] == muxUDPDG {
			found = true
		}
	}
	if !found {
		t.Fatal("aged oversize datagram starved beside bulk")
	}
}

// A RETRY rollback does not delete a record another
// presentation has touched.
func TestRetryRollbackTouchedGuard(t *testing.T) {
	nc := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	ip := netip.MustParseAddr("127.0.0.1")
	other := netip.MustParseAddr("127.0.0.2")
	if !nc.recordRetryIssued([]byte{1}, []byte("id"), ip) {
		t.Fatal("issuance not recorded")
	}
	nc.recordRetryIssued([]byte{1}, []byte("id"), other)
	nc.unrecordRetryIssued([]byte{1}, []byte("id"), ip)
	nc.mu.Lock()
	_, present := nc.m[nonceKey([]byte{1}, []byte("id"))]
	nc.mu.Unlock()
	if !present {
		t.Fatal("rollback deleted a touched issuance record")
	}
	// Untouched rollback still removes the record.
	nc2 := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	nc2.recordRetryIssued([]byte{2}, []byte("id"), ip)
	nc2.unrecordRetryIssued([]byte{2}, []byte("id"), ip)
	nc2.mu.Lock()
	_, present = nc2.m[nonceKey([]byte{2}, []byte("id"))]
	nc2.mu.Unlock()
	if present {
		t.Fatal("untouched rollback kept the record")
	}
}

// With the map full, overflow tombstones make replays
// read as seen, an issuance binding stays with its first
// address, and issuance overflow does not block consumed
// records.
func TestNonceBloomTombstonePartition(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	other := netip.MustParseAddr("127.0.0.2")
	nc := fullNonceCache()
	if state, _ := nc.checkAndRecordState(
		[]byte{1}, []byte("id")); state != nonceUnknownFull {
		t.Fatalf("first full state=%v", state)
	}
	if state, _ := nc.checkAndRecordState(
		[]byte{1}, []byte("id")); state != nonceSeen {
		t.Fatalf("replay past full cache state=%v", state)
	}
	nc.recordRetryIssued([]byte{2}, []byte("id"), ip)
	if state := nc.checkAndRecordCookieState(
		[]byte{2}, []byte("id"), other); state != nonceIssuedOtherIP {
		t.Fatalf("other-address cookie state=%v", state)
	}
	if state := nc.checkAndRecordCookieState(
		[]byte{2}, []byte("id"), other); state != nonceSeen {
		t.Fatalf("consumed other-address cookie state=%v", state)
	}
	nc2 := fullNonceCache()
	nc2.recordRetryIssued([]byte{3}, []byte("id"), ip)
	if state := nc2.checkAndRecordCookieState(
		[]byte{3}, []byte("id"), ip); state != nonceUnknownFull {
		t.Fatalf("same-address cookie state=%v", state)
	}
	if state := nc2.checkAndRecordCookieState(
		[]byte{3}, []byte("id"), ip); state != nonceSeen {
		t.Fatalf("cookie replay state=%v", state)
	}
	// Issuance partition full, consumed partition open.
	nc3 := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	nc3.issued = nonceCacheCap * 3 / 4
	if nc3.recordRetryIssued([]byte{4}, []byte("id"), ip) {
		t.Fatal("issuance recorded past its partition")
	}
	if state, _ := nc3.checkAndRecordState(
		[]byte{5}, []byte("id")); state != nonceFresh {
		t.Fatalf("consumed record blocked by issuance flood: %v", state)
	}
}

// The writer batch follows the published rate hint,
// including a reset one, and the TCP batch follows the
// tuner level.
func TestWriterRateHintResetAndTCPBatch(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	if got := w.batchCap(); got != 2<<10 {
		t.Fatalf("zero hint batch=%d", got)
	}
	trunk.rateHint.Store(10_000_000)
	if got := w.batchCap(); got != 64<<10 {
		t.Fatalf("fast hint batch=%d", got)
	}
	s := &udpSession{mux: trunk, estRate: 0}
	s.publishRateHint()
	if got := w.batchCap(); got != 2<<10 {
		t.Fatalf("reset hint batch=%d", got)
	}
	tcpTrunk := &muxTrunk{dead: make(chan struct{})}
	tcpWriter := &muxWriter{trunk: tcpTrunk}
	if got := tcpWriter.batchCap(); got != writerBatchCapTCP {
		t.Fatalf("tcp floor batch=%d", got)
	}
	tcpTrunk.bufTuner.write.level = 128 << 10
	if got := tcpWriter.batchCap(); got != 32<<10 {
		t.Fatalf("tcp proven batch=%d, want quarter of level", got)
	}
	tcpTrunk.bufTuner.write.level = 256 << 10
	if got := tcpWriter.batchCap(); got != 64<<10 {
		t.Fatalf("tcp proven batch=%d", got)
	}
}

// Post-idle discount applies in both CC modes and is
// published to the writer.
func TestPostIdleDiscountPublishesHint(t *testing.T) {
	oldDelay := cfg.udpCCDelay
	cfg.udpCCDelay = false
	defer func() { cfg.udpCCDelay = oldDelay }()
	trunk := &muxTrunk{dead: make(chan struct{}),
		udpOut: make(chan muxCtrlChunk)}
	trunk.rateHint.Store(40_000_000)
	s := &udpSession{
		mux: trunk, cwnd: 4 << 20, ssthresh: 4 << 20,
		estRate: 40_000_000, srtt: time.Millisecond,
		lastRTTAt: time.Now().Add(-time.Minute),
	}
	s.ageCCOnIdle(time.Now())
	if s.estRate > 512<<10 || s.cwnd > 64<<10 {
		t.Fatalf("estRate=%v cwnd=%v", s.estRate, s.cwnd)
	}
	if hint := trunk.rateHint.Load(); hint > 512<<10 {
		t.Fatalf("stale rate hint %d", hint)
	}
}

// An RST that triggers migration is applied once the
// path is proven.
func TestMigrationRSTStash(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.validated = true
	candidate := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}
	seq := uint64(udpRST)<<56 | 7
	// A real client pads the datagram; an unpadded RST
	// is shorter than the challenge it would earn and
	// correctly buys no candidate.
	pt := make([]byte, 64)
	pt[1] = 1
	wire := append([]byte{}, s.sid...)
	wire = append(wire, udpRST)
	var sb [8]byte
	for i := 0; i < 8; i++ {
		sb[i] = byte(seq >> (56 - 8*i))
	}
	wire = append(wire, sb[:]...)
	pkt := s.sk.c2s.aead.Seal(wire, nonceFor(&s.sk.c2s, seq),
		pt, s.sk.ad(0, udpRST, seq))
	ev := udpEvent{pkt: pkt, addr: candidate}
	s.handleMigration(ev, udpRST, seq, ev.pkt[25:])
	if s.candidateAddr == nil || !s.candidateRST {
		t.Fatal("RST trigger did not stash")
	}
	respSeq := uint64(udpPATHRESP)<<56 | 1
	resp := udpEvent{
		pkt: sealClientDatagram(s, udpPATHRESP, respSeq,
			s.candidateNonce),
		addr: candidate,
	}
	s.handleMigration(resp, udpPATHRESP, respSeq, resp.pkt[25:])
	if !s.closedFlag.Load() {
		t.Fatal("stashed RST not applied after migration")
	}
}

// An RST from the standing candidate whose challenge is
// suppressed by the rate limit is consumed, so it is
// stashed for the proof the earlier challenge earns. An
// RST from another address stashes nothing.
func TestMigrationRSTStashSuppressed(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	s.conn = &captureWriter{}
	s.validated = true
	candidate := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 10}
	s.candidateAddr = candidate
	s.candidateNonce = make([]byte, 16)
	s.candidateExpiry = time.Now().Add(10 * time.Second)
	s.lastChallenge = time.Now()
	seq := uint64(udpRST)<<56 | 7
	pkt := sealClientDatagram(s, udpRST, seq, []byte{1})
	s.handleMigration(udpEvent{pkt: pkt, addr: candidate},
		udpRST, seq, pkt[25:])
	if !s.candidateRST {
		t.Fatal("suppressed candidate RST not stashed")
	}
	s.candidateRST = false
	seq2 := uint64(udpRST)<<56 | 8
	pkt2 := sealClientDatagram(s, udpRST, seq2, []byte{1})
	other := &net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 10}
	s.handleMigration(udpEvent{pkt: pkt2, addr: other},
		udpRST, seq2, pkt2[25:])
	if s.candidateRST {
		t.Fatal("non-candidate RST stashed")
	}
}

// A repeated hello from the current peer address earns
// a reply resend after migration.
func TestReplyResendCurrentPeer(t *testing.T) {
	psk := testPSK(47)
	oldPSKs, oldMux := cfg.psks, cfg.muxOn
	oldBucket := udpGlobalBucket
	cfg.psks = [][]byte{psk}
	cfg.muxOn = true
	udpGlobalBucket = nil
	defer func() {
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		udpGlobalBucket = oldBucket
	}()
	hello := makeTestHelloSeed(psk, transportUDP, modeUDPMux,
		commonPadMin, 0x71)
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0xb0 + i)
	}
	existing := &udpSession{
		mode:       modeUDPMux,
		helloNonce: append([]byte{}, hello[7:23]...),
		ephC:       append([]byte{}, hello[23:55]...),
		helloC:     append([]byte{}, hello[:len(hello)-16]...),
		replyDgram: make([]byte, 100),
		helloIP:    netip.MustParseAddr("127.0.0.1"),
		helloPort:  1111,
		peerIP:     netip.MustParseAddr("127.0.0.2"),
		peerPort:   2222,
	}
	existing.fsProvenAtom.Store(true)
	existing.cookieValid = true
	existing.bytesRecv.Store(1 << 20)
	udpMu.Lock()
	udpSessions[string(sid)] = existing
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		delete(udpSessions, string(sid))
		udpMu.Unlock()
	}()
	pkt := buildUDPHelloPkt(t, psk, hello, sid, modeUDPMux, 0,
		nil, commonHelloMin+10, nil)
	server := &captureWriter{}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 2222}
	handleUDPHello(server, addr, pkt)
	if server.count() != 1 {
		t.Fatalf("current-peer resend count=%d", server.count())
	}
}

// Hello rate limiting applies before queueing.
func TestHelloQueueRateLimitBeforeEnqueue(t *testing.T) {
	queue := make(chan udpEvent, 10000)
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.9.9"), Port: 10}
	accepted := 0
	for i := 0; i < 400; i++ {
		if enqueueUDPHello(queue, udpEvent{addr: addr}) {
			accepted++
		}
	}
	if accepted >= 400 || len(queue) != accepted {
		t.Fatalf("accepted=%d queued=%d", accepted, len(queue))
	}
}

// Unknown environment names are filtered before logging,
// and an all-zero PSK is refused.
func TestUnknownEnvFilterAndZeroPSK(t *testing.T) {
	got := unknownSpecterEnv([]string{
		"SPECTER_TYPO=1", "SPECTER_TYPO=2",
		"SPECTER_BAD\nNAME=1", "SPECTER_BAD-NAME=1",
		"SPECTER_" + strings.Repeat("A", 200) + "=1",
		"SPECTER_=1", "SPECTER_lower=1",
		"SPECTER_PSK=x",
	})
	if len(got) != 2 || got[0] != "SPECTER_TYPO" ||
		got[1] != "SPECTER_lower" {
		t.Fatalf("unknown env=%v", got)
	}
	getenv := func(name string) (string, bool) {
		if name == "SPECTER_PSK" {
			return strings.Repeat("00", 32), true
		}
		return "", false
	}
	if _, err := loadPSKs(getenv, nil, "", false); err == nil {
		t.Fatal("all-zero PSK accepted")
	}
}

// Decay keeps an active stream's window far above its
// BDP: the target is the rate floor, withholding is
// bounded by the excess over it, and WIN credit flows
// again once the floor is reached. Autotune grows
// without requiring a perfectly empty queue.
func TestGrantDecayFloorAndAutotune(t *testing.T) {
	trunk, w := regateWriter(t, 40_000)
	q := newOutQueue()
	w.register(7, q)
	t.Cleanup(q.drain)
	s := &muxStream{
		id: 7, trunk: trunk, outQ: q,
		inQ:           newInboundQueue(896 << 10),
		dead:          make(chan struct{}),
		targetWin:     300 << 10,
		grantPending:  64 << 10,
		receivedSince: 220 << 10,
		lastAutotune:  time.Now().Add(-2 * time.Second),
	}
	s.maybeGrant(true)
	if s.decayTarget > 220<<10 || s.decayTarget < 219<<10 {
		t.Fatalf("decay target=%d, want rate floor near %d",
			s.decayTarget, 220<<10)
	}
	// Bulk rate: the charged window shrinks to the
	// rate floor at once, half the earned grant is
	// withheld from the ceiling, half keeps flowing.
	if s.targetWin != s.decayTarget {
		t.Fatalf("target after shrink=%d, want floor %d",
			s.targetWin, s.decayTarget)
	}
	if s.ceilLocked() != 268<<10 {
		t.Fatalf("ceiling after withholding=%d", s.ceilLocked())
	}
	s.grantPending = 64 << 10
	s.maybeGrant(true)
	s.grantPending = 64 << 10
	s.maybeGrant(true)
	w.mu.Lock()
	win := w.winPending[7]
	w.mu.Unlock()
	if win == 0 {
		t.Fatal("WIN credit did not resume at the rate floor")
	}
	if s.targetWin > 220<<10 || s.targetWin < 219<<10 {
		t.Fatalf("target at floor=%d", s.targetWin)
	}
	// Autotune with a draining, non-empty queue.
	s.decayTarget = 0
	s.targetWin = 64 << 10
	s.receivedSince = 40 << 10
	s.grantPending = 4 << 10
	s.lastAutotune = time.Now().Add(-200 * time.Millisecond)
	s.inQ.bytes = 8 << 10
	s.maybeGrant(true)
	if s.targetWin <= 64<<10 {
		t.Fatalf("autotune did not grow: targetWin=%d", s.targetWin)
	}
}

// Gather stays correct with many bulk queues and a
// waited small queue: bulk is served every gather and
// the waited queue is served within a few.
func TestGatherBulkCacheCorrectness(t *testing.T) {
	trunk, w := regateWriter(t, 40_000)
	for sid := uint32(10); sid < 30; sid++ {
		addBulk(t, trunk, w, sid, 5)
	}
	small := newOutQueue()
	small.enqueue(outItem{
		frame: muxEncode(500, muxDATA, 0, make([]byte, 100)),
		data:  100,
	}, trunk.dead, trunk.dead)
	w.register(500, small)
	t.Cleanup(small.drain)
	w.mu.Lock()
	if w.waited == nil {
		w.waited = map[uint32]*outQueue{}
	}
	w.waited[500] = small
	w.mu.Unlock()
	smallServed := false
	for gather := 0; gather < 4 && !smallServed; gather++ {
		bulkServed := false
		for _, f := range w.gather() {
			if len(f.frame) < 8 || f.frame[4] != muxDATA {
				continue
			}
			sid := uint32(f.frame[0])<<24 | uint32(f.frame[1])<<16 |
				uint32(f.frame[2])<<8 | uint32(f.frame[3])
			if sid == 500 {
				smallServed = true
			} else {
				bulkServed = true
			}
		}
		if !bulkServed {
			t.Fatalf("gather %d served no bulk", gather)
		}
	}
	if !smallServed {
		t.Fatal("waited small queue never served")
	}
}
