package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A 50KB/s path whose kernel queue accepts a full
// buffer at once: write completions fill the queue
// instantly, then clock at the link rate. The tuner
// stays at the floor with and without an acknowledged-
// byte counter bounding the write rate.
func TestTunerSlowLinkKernelFillTrace(t *testing.T) {
	for _, delivery := range []float64{0, 50_000} {
		var tuner trunkBufTuner
		now := time.Now()
		// Two 16KiB batches complete at once into the
		// empty queue; later batches complete as the
		// 50KB/s link drains 16KiB each ~320ms.
		offsets := []time.Duration{
			0, 0,
			320 * time.Millisecond,
			640 * time.Millisecond,
			960 * time.Millisecond,
			1280 * time.Millisecond,
			1600 * time.Millisecond,
			1920 * time.Millisecond,
		}
		for _, off := range offsets {
			sample := trunkInfoSample{
				minRTT: 20 * time.Millisecond}
			if delivery > 0 {
				sample.acked = uint64(delivery *
					off.Seconds())
				sample.ackedOK = true
			}
			tuner.observeAtSample(nil, 16<<10, true,
				now.Add(off), sample)
			if tuner.write.level != trunkBufMin {
				t.Fatalf("delivery %v offset %v: level %d, want floor",
					delivery, off, tuner.write.level)
			}
		}
	}
}

// The 185ms ramp: exact levels per window, growth
// bounded to four times per window even where the
// jump and the saturation probe stack, reaching at
// least 256KiB in the third window.
func TestTuner185RampExactLevels(t *testing.T) {
	rtt := 185 * time.Millisecond
	for _, write := range []bool{true, false} {
		var tuner trunkBufTuner
		now := time.Now()
		dir := &tuner.read
		if write {
			dir = &tuner.write
		}
		dir.start = now
		dir.last = now
		want := []int{16 << 10, 64 << 10, 256 << 10, 1 << 20}
		for window, wantLevel := range want {
			level := dir.level
			if level == 0 {
				level = trunkBufMin
			}
			rate := float64(2*level) / rtt.Seconds() * 0.62
			if rate > 2_500_000 {
				rate = 2_500_000
			}
			now = now.Add(200 * time.Millisecond)
			tuner.observeAt(nil, int(rate*0.2), write, now, rtt)
			if dir.level != wantLevel {
				t.Fatalf("write %v window %d: level %d, want %d",
					write, window, dir.level, wantLevel)
			}
		}
	}
}

// Shaped 185ms components: the initial stream windows
// and credit are far above one floor buffer per RTT,
// WIN credit returns in full beside bulk, and the
// writer batch grows with the proven tuner level, so
// none of grant, credit, or batch caps the trunk at
// the floor rate once the socket buffer ramps.
func TestShaped185MuxComponents(t *testing.T) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	if got := w.batchCap(); got != writerBatchCapTCP {
		t.Fatalf("floor batch=%d", got)
	}
	win, out := trunk.fairShareWindows()
	if win < 256<<10 || out < 64<<10 {
		t.Fatalf("initial windows win=%d out=%d", win, out)
	}
	cred := newCredit(muxInitWindow)
	if got := cred.reserveUpTo(256<<10, trunk.dead, trunk.dead); got != 256<<10 {
		t.Fatalf("credit reserve=%d", got)
	}
	q := newOutQueue()
	w.register(7, q)
	t.Cleanup(q.drain)
	s := &muxStream{
		id: 7, trunk: trunk, outQ: q,
		inQ:          newInboundQueue(int(win)),
		dead:         make(chan struct{}),
		targetWin:    win,
		grantPending: 64 << 10,
		lastAutotune: time.Now(),
	}
	s.maybeGrant(true)
	w.mu.Lock()
	granted := w.winPending[7]
	w.mu.Unlock()
	if granted != 64<<10 {
		t.Fatalf("WIN grant=%d", granted)
	}
	trunk.bufTuner.write.level = 256 << 10
	if got := w.batchCap(); got != 64<<10 {
		t.Fatalf("proven batch=%d", got)
	}
}

// The tuner level reaches the actual socket: after a
// proven window the kernel send and receive buffers
// read back at or above the requested level.
func TestTunerSocketBufferActual(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()
	tuneTrunkTCP(server)
	sockOpt := func(opt int) int {
		tc := server.(*net.TCPConn)
		raw, err := tc.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var v int
		_ = raw.Control(func(fd uintptr) {
			v, _ = unix.GetsockoptInt(int(fd),
				unix.SOL_SOCKET, opt)
		})
		return v
	}
	floorSnd := sockOpt(unix.SO_SNDBUF)
	var tuner trunkBufTuner
	now := time.Now()
	// Warmup window, then a proven fast window: the
	// rate sizes a BDP want past the floor even at a
	// millisecond RTT, so growth is proven by sizing,
	// not by the jump ratio alone.
	tuner.observeAt(server, 512<<10, true, now, time.Millisecond)
	tuner.observeAt(server, 512<<10, true,
		now.Add(200*time.Millisecond), time.Millisecond)
	tuner.observeAt(server, 512<<10, true,
		now.Add(400*time.Millisecond), time.Millisecond)
	if tuner.write.level < 64<<10 {
		t.Fatalf("level=%d", tuner.write.level)
	}
	if got := sockOpt(unix.SO_SNDBUF); got < 64<<10 || got <= floorSnd {
		t.Fatalf("SO_SNDBUF actual=%d floor=%d level=%d",
			got, floorSnd, tuner.write.level)
	}
}

// A SYNACK-held WIN sid does not pin the rotation:
// share-cut sids behind it are served on the next
// gather instead of the same following sids again.
func TestWinRotationSynackHeldNoPin(t *testing.T) {
	// Batch 5000 beside large bulk: the guarantee
	// reserve leaves a WIN share that serves only
	// part of the pending WIN sids per gather at
	// carrier cost.
	trunk, w := regateWriter(t, 100_000)
	addBulk(t, trunk, w, 99, 20)
	queues := map[uint32]*outQueue{}
	for sid := uint32(1); sid <= 40; sid++ {
		q := newOutQueue()
		queues[sid] = q
		w.register(sid, q)
		t.Cleanup(q.drain)
		w.winPending[sid] = 4096
	}
	w.synackPending[1] = true
	if w.synackQueue == nil {
		w.synackQueue = map[uint32]*outQueue{}
	}
	w.synackQueue[1] = queues[1]
	winSids := func(frames []outItem) map[uint32]bool {
		got := map[uint32]bool{}
		for _, f := range frames {
			if len(f.frame) >= 8 && f.frame[4] == muxWIN {
				got[binary.BigEndian.Uint32(f.frame[0:4])] = true
			}
		}
		return got
	}
	first := winSids(w.gather())
	if first[1] || !first[2] || len(first) >= 39 {
		t.Fatalf("first gather WINs=%v", first)
	}
	for sid := range first {
		w.winPending[sid] = 4096
	}
	second := winSids(w.gather())
	servedCut := false
	for sid := uint32(2); sid <= 40; sid++ {
		if !first[sid] && second[sid] {
			servedCut = true
		}
	}
	if !servedCut {
		t.Fatalf("second gather WINs=%v, share-cut sids starved", second)
	}
}

// An aged datagram frame taking its turn past the
// share does not starve the WIN reserve in the same
// gather.
func TestAgedUDPDGWinReserve(t *testing.T) {
	trunk, w := regateWriter(t, 40_000)
	addBulk(t, trunk, w, 99, 20)
	q := newOutQueue()
	w.register(7, q)
	t.Cleanup(q.drain)
	if !w.enqueueControl(
		muxEncode(0, muxUDPDG, 0, make([]byte, 1200)), true) {
		t.Fatal("datagram frame not queued")
	}
	w.winPending[7] = 64 << 10
	w.gather()
	w.winPending[7] = 64 << 10
	var sawDG, sawWin bool
	for _, f := range w.gather() {
		if len(f.frame) < 8 {
			continue
		}
		switch f.frame[4] {
		case muxUDPDG:
			sawDG = true
		case muxWIN:
			sawWin = true
		}
	}
	if !sawDG || !sawWin {
		t.Fatalf("aged gather datagram=%v win=%v", sawDG, sawWin)
	}
}

// Bloom adds are capped per generation, so an
// overflow flood cannot saturate the filter into
// reading fresh nonces as seen.
func TestNonceBloomSaturationBound(t *testing.T) {
	var bloom nonceBloom
	now := time.Now()
	var first [32]byte
	for i := 0; i < nonceBloomMaxAdds+5000; i++ {
		key := sha256.Sum256([]byte{
			byte(i), byte(i >> 8), byte(i >> 16), byte(i >> 24)})
		if i == 0 {
			first = key
		}
		bloom.addLocked(key, now)
	}
	if bloom.adds[0] != nonceBloomMaxAdds {
		t.Fatalf("adds=%d", bloom.adds[0])
	}
	set := 0
	for _, word := range bloom.gens[0] {
		for word != 0 {
			set += int(word & 1)
			word >>= 1
		}
	}
	if frac := float64(set) / nonceBloomBits; frac > 0.45 {
		t.Fatalf("bloom fill fraction %.2f", frac)
	}
	if !bloom.hasLocked(first, now) {
		t.Fatal("early tombstone lost")
	}
}

// A lossy psk_file string is fatal when effective
// and preserved byte for byte when overridden.
func TestPSKFileLossyString(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"surrogate": `{"psk_file":"bad\ud800path"}`,
		"utf8":      "{\"psk_file\":\"bad\xffpath\"}",
	} {
		p := writeConfig(t, dir, name+".json", body, 0o600)
		if _, err := parseTestConfig(t, p, nil, nil); err == nil {
			t.Fatalf("%s: lossy psk_file accepted when effective", name)
		}
		if _, err := parseTestConfig(t, p, nil,
			map[string]string{"SPECTER_PSK": testPSKHex}); err != nil {
			t.Fatalf("%s: overridden lossy psk_file refused: %v", name, err)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if name == "surrogate" &&
			!strings.Contains(string(data), `\ud800`) {
			t.Fatalf("surrogate not preserved verbatim: %s", data)
		}
		if name == "utf8" && !bytes.Contains(data, []byte{0xff}) {
			t.Fatalf("invalid UTF-8 not preserved verbatim: %q", data)
		}
	}
	if jsonStringLossy([]byte(`"pair\ud83d\ude00"`)) ||
		jsonStringLossy([]byte(`"literal�"`)) ||
		!jsonStringLossy([]byte(`"lone\udc00"`)) {
		t.Fatal("lossy classification wrong")
	}
}

// Decay assessment restarts after an idle gap: the
// first grant after it is not withheld on stale
// counters.
func TestGrantDecayIdleRestart(t *testing.T) {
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
		receivedSince: 1 << 10,
		lastAutotune:  time.Now().Add(-time.Minute),
	}
	s.maybeGrant(true)
	if s.decayTarget != 0 {
		t.Fatalf("decay assessed after idle: target=%d", s.decayTarget)
	}
	w.mu.Lock()
	win := w.winPending[7]
	w.mu.Unlock()
	if win != 64<<10 {
		t.Fatalf("restart grant withheld: WIN=%d", win)
	}
}

// Pending datagram charges refund when destination
// creation fails, and an empty ASSOCIATE payload
// creates nothing and charges nothing.
func TestNATPendingChargeRefundAndEmpty(t *testing.T) {
	nt := newNATTable(netip.MustParseAddr("127.0.0.1"),
		muxFrameMaxData, func([]byte, []byte) bool { return true })
	nt.bucket = &tokenBucket{tokens: 0, last: time.Now(),
		rate: 1, burst: 100_000}
	d := &natDest{
		pending:        [][]byte{{1}, {2}},
		pendingCharges: []int{500, 700},
		pendingBytes:   2,
		wq:             make(chan []byte, 32),
		done:           make(chan struct{}),
	}
	nt.mu.Lock()
	nt.dests["x"] = d
	nt.mu.Unlock()
	globalTargets.Add(1)
	nt.removeDest("x", d)
	if nt.bucket.tokens != 1200 {
		t.Fatalf("tokens after refund=%v", nt.bucket.tokens)
	}
	nt.handle(encodeAddr(netip.MustParseAddr("127.0.0.1"), 53))
	nt.mu.Lock()
	dests := len(nt.dests)
	nt.mu.Unlock()
	if dests != 0 || nt.bucket.tokens != 1200 {
		t.Fatalf("empty ASSOCIATE dests=%d tokens=%v",
			dests, nt.bucket.tokens)
	}
}

type partialWriteConn struct {
	net.Conn
	n int
}

func (c *partialWriteConn) Write(b []byte) (int, error) {
	if c.n > 0 {
		n := c.n
		c.n = 0
		_, _ = c.Conn.Write(b[:n])
		return n, errors.New("write failed")
	}
	return c.Conn.Write(b)
}

// A partial TCP reply write does not roll the nonce
// record back; only a reply that never reached the
// wire does.
func TestTCPReplyPartialWriteNonce(t *testing.T) {
	psk := testPSK(91)
	oldPSKs, oldTicket := cfg.psks, ticketKey
	cfg.psks = [][]byte{psk}
	ticketKey = make([]byte, 32)
	defer func() { cfg.psks, ticketKey = oldPSKs, oldTicket }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		handleTCP(&partialWriteConn{Conn: c, n: 1}, func() {})
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hello := makeTestHelloSeed(psk, transportTCP, modeSingle,
		commonPadMin, 0x61)
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleTCP did not exit")
	}
	fresh, _ := nonceCache.checkAndRecordOwned(
		hello[7:23], pskFingerprint(psk))
	if fresh {
		t.Fatal("partial reply write rolled the nonce back")
	}
}

// A sticky directory's ACL record: mode-equivalent
// group/other write entries are excused, named
// grants still count.
func TestStickyACLParser(t *testing.T) {
	build := func(entries ...[3]uint32) []byte {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, 2)
		for _, e := range entries {
			var raw [8]byte
			binary.LittleEndian.PutUint16(raw[0:], uint16(e[0]))
			binary.LittleEndian.PutUint16(raw[2:], uint16(e[1]))
			binary.LittleEndian.PutUint32(raw[4:], e[2])
			buf = append(buf, raw[:]...)
		}
		return buf
	}
	modeOnly := build(
		[3]uint32{0x01, 0o7, 0},
		[3]uint32{0x04, 0o7, 0},
		[3]uint32{0x10, 0o7, 0},
		[3]uint32{0x20, 0o7, 0},
		[3]uint32{0x02, 0o4, 1000},
	)
	if aclGrantsBytesSticky(modeOnly, 0o2, 100, 100, true) {
		t.Fatal("sticky mode-equivalent entries counted as grant")
	}
	if !aclGrantsBytesSticky(modeOnly, 0o2, 100, 100, false) {
		t.Fatal("non-sticky group/other write not counted")
	}
	named := build(
		[3]uint32{0x01, 0o7, 0},
		[3]uint32{0x02, 0o2, 1000},
		[3]uint32{0x04, 0, 0},
		[3]uint32{0x10, 0o2, 0},
		[3]uint32{0x20, 0, 0},
	)
	if !aclGrantsBytesSticky(named, 0o2, 100, 100, true) {
		t.Fatal("sticky named write grant not counted")
	}
}

// Config migration preserves the full mode, special
// bits included.
func TestConfigMigrationPreservesFullMode(t *testing.T) {
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json", `{}`,
		0o600|os.ModeSetgid)
	if _, err := parseTestConfig(t, p, nil,
		map[string]string{"SPECTER_PSK": testPSKHex}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSetgid == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("migrated mode=%v", fi.Mode())
	}
}

// A repeated hello from the former hello address
// earns no resend after migration; the current peer
// does.
func TestReplyResendFormerPeerRefused(t *testing.T) {
	psk := testPSK(93)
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
		commonPadMin, 0x73)
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0xc0 + i)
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
	former := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1111}
	handleUDPHello(server, former, pkt)
	if server.count() != 0 {
		t.Fatalf("former-peer resend count=%d", server.count())
	}
	current := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 2222}
	handleUDPHello(server, current, pkt)
	if server.count() != 1 {
		t.Fatalf("current-peer resend count=%d", server.count())
	}
}

// The advertised-window clamp tracks the read level on
// the actual socket, growth and shrink alike, starting
// at the floor usable window: SO_RCVBUF alone locks
// out receive autotuning and would leave the window
// the peer may fill at its initial value however far
// the buffer grows.
func TestWindowClampTracksReadLevel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()
	tuneTrunkTCP(server)
	clamp := func() int {
		t.Helper()
		raw, err := server.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		v := 0
		_ = raw.Control(func(fd uintptr) {
			v, err = unix.GetsockoptInt(int(fd),
				unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := clamp(); got != 20_480 {
		t.Fatalf("initial clamp=%d, want 20480", got)
	}
	var tuner trunkBufTuner
	tuner.read.level = trunkBufMin
	for _, level := range []int{
		256 << 10, 64 << 10, trunkBufMin, 1 << 20,
	} {
		if got := tuner.applyLocked(server, &tuner.read,
			false, level); got != level {
			t.Fatalf("apply read %d returned %d", level, got)
		}
		tuner.read.level = level
		if got, want := clamp(), trunkWindowClamp(level); got != want {
			t.Fatalf("level %d clamp=%d, want %d",
				level, got, want)
		}
	}
}
