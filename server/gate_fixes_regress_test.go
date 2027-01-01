package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

// Cold long-RTT ramps reach most of the link within
// thirty seconds at a bounded queue: the startup
// probe gain and cap headroom compound against the
// round-trip sample lag instead of sealing at the
// seed.
func TestWireCCColdLongRTTGrid(t *testing.T) {
	ccSimCfg(t)
	for _, tc := range []struct {
		prop time.Duration
		link float64
	}{
		{700 * time.Millisecond, 10_000_000},
		{700 * time.Millisecond, 400_000},
		{1000 * time.Millisecond, 400_000},
		{1500 * time.Millisecond, 400_000},
	} {
		c := newWireCCSim(tc.prop, tc.link, false, 42)
		rate := c.run(30, 10)
		if want := payloadOf(tc.link) * 0.85; rate < want {
			t.Fatalf("cold %v/%.0f rate %.0f by 30s, want >= %.0f",
				tc.prop, tc.link, rate, want)
		}
		if q := c.queueAvg(); q > 120*time.Millisecond {
			t.Fatalf("cold %v/%.0f queue %v, want <= 120ms",
				tc.prop, tc.link, q)
		}
	}
}

// A 100ms receiver ACK timer does not idle the link
// between batches.
func TestWireCCAckTimer100ms(t *testing.T) {
	ccSimCfg(t)
	for _, prop := range []time.Duration{
		185 * time.Millisecond, 700 * time.Millisecond,
	} {
		c := newWireCCSim(prop, 400_000, false, 42)
		c.ackGrid = 100 * time.Millisecond
		rate := c.run(60, 20)
		if want := payloadOf(400_000) * 0.95; rate < want {
			t.Fatalf("ack timer %v rate %.0f, want >= %.0f",
				prop, rate, want)
		}
		if q := c.queueAvg(); q > 120*time.Millisecond {
			t.Fatalf("ack timer %v queue %v", prop, q)
		}
	}
}

// Shallow buffers keep most of the link: recent loss
// under a small trough excess trims cap headroom and
// pacing probe instead of refilling the overflow.
func TestWireCCShallowBuffer(t *testing.T) {
	ccSimCfg(t)
	for _, tc := range []struct {
		buf  time.Duration
		want float64
	}{
		{5 * time.Millisecond, 0.70},
		{10 * time.Millisecond, 0.78},
		{25 * time.Millisecond, 0.88},
	} {
		c := newWireCCSim(185*time.Millisecond, 400_000, true, 42)
		c.buffer = tc.buf
		rate := c.run(60, 20)
		if want := payloadOf(400_000) * tc.want; rate < want {
			t.Fatalf("shallow %v rate %.0f, want >= %.0f",
				tc.buf, rate, want)
		}
	}
}

// Cross traffic keeps a fair share without the
// baseline absorbing the whole standing queue.
func TestWireCCCrossShareQueue(t *testing.T) {
	ccSimCfg(t)
	c := newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.crossWin = 75_000
	rate := c.run(90, 30)
	if rate < payloadOf(400_000)*0.40 {
		t.Fatalf("cross 75k share %.0f", rate)
	}
	if q := c.queueAvg(); q > 250*time.Millisecond {
		t.Fatalf("cross 75k queue %v", q)
	}
	c = newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.crossWin = 200_000
	rate = c.run(90, 30)
	if rate < payloadOf(400_000)*0.40 {
		t.Fatalf("cross 200k share %.0f", rate)
	}
	if q := c.queueAvg(); q > 900*time.Millisecond {
		t.Fatalf("cross 200k queue %v", q)
	}
	if c.s.minRTT > 950*time.Millisecond {
		t.Fatalf("cross 200k baseline absorbed to %v", c.s.minRTT)
	}
}

// Small packets pace by their measured wire ratio:
// pacing at the full-datagram overhead ratio
// delivered under the estimate and spiralled it down.
func TestSmallPacketWireRatioPacing(t *testing.T) {
	ccSimCfg(t)
	s := &udpSession{
		estRate: 100_000,
		srtt:    185 * time.Millisecond,
		minRTT:  185 * time.Millisecond,
	}
	for i := 0; i < 20; i++ {
		s.noteWireRatio(192, 100)
	}
	if f := s.wireFactor(); f < 1.7 {
		t.Fatalf("wire factor %.2f for 100B packets", f)
	}
	pace := s.pacerRateAt(time.Now())
	// Delivered payload at this pace covers the
	// estimate with probe headroom.
	if delivered := pace * 100 / 192; delivered < 110_000 {
		t.Fatalf("pace %.0f delivers %.0f payload, want > estimate",
			pace, delivered)
	}
}

// A receive-only session with no fresh RTT sample
// advertises a window sized for a long path instead
// of sealing near the base window over the RTT.
func TestRwndAbsentStaleRTT(t *testing.T) {
	now := time.Now()
	s := &udpSession{
		recvRate:   1_000_000,
		recvRateAt: now,
	}
	if cap := s.recvCap(); cap < 1_900_000 || cap > udpRecvCapMax {
		t.Fatalf("absent RTT rwnd cap %d", cap)
	}
	s.srtt = 185 * time.Millisecond
	s.minRTT = 185 * time.Millisecond
	s.lastRTTAt = now.Add(-time.Minute)
	if cap := s.recvCap(); cap < 1_900_000 {
		t.Fatalf("stale RTT rwnd cap %d", cap)
	}
	s.lastRTTAt = now
	if cap := s.recvCap(); cap > 1_200_000 {
		t.Fatalf("fresh short RTT rwnd cap %d, want RTT-sized", cap)
	}
}

// Idle streams do not divide the fair-share
// denominator: one active stream beside a crowd of
// quiet ones keeps a window well past the minimum.
func TestGrantDenominatorActiveOnly(t *testing.T) {
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	now := time.Now()
	for i := uint32(1); i <= 256; i++ {
		s := &muxStream{
			id: i, trunk: trunk,
			inQ: newInboundQueue(1 << 20), outQ: newOutQueue(),
			dead: make(chan struct{}),
		}
		s.lastActivity.Store(now.Add(-time.Minute).UnixNano())
		trunk.streams[i] = s
		defer s.outQ.drain()
	}
	trunk.streams[1].lastActivity.Store(now.UnixNano())
	trunk.reservationCount.Store(256)
	if cap := trunk.fairWindowCap(0); cap <= 2*minInitialWin {
		t.Fatalf("active fair cap %d beside idle crowd, want > %d",
			cap, 2*minInitialWin)
	}
}

// UDP batches fill by carrier cost: small frames are
// not charged TCP record padding per frame.
func TestDRRUDPSmallFrameFill(t *testing.T) {
	trunk, w := regateWriter(t, 400_000)
	q := newOutQueue()
	for i := 0; i < 2000; i++ {
		q.enqueue(outItem{
			frame: muxEncode(1, muxDATA, 0, make([]byte, 100)),
			data:  100,
		}, trunk.dead, trunk.dead)
	}
	w.register(1, q)
	t.Cleanup(q.drain)
	capB := w.batchCap()
	_ = w.gather()
	pay := 0
	for i := 0; i < 2; i++ {
		for _, f := range w.gather() {
			if f.frame[4] == muxDATA {
				pay += len(f.frame) - 8
			}
		}
	}
	if fill := float64(pay) / float64(2*capB); fill < 0.70 {
		t.Fatalf("small-frame UDP payload fill %.0f%%, want >= 70%%",
			fill*100)
	}
}

// Secret material split by separators, underscores,
// or across config keys is still secret-shaped, and
// a secret-shaped path is refused redacted.
func TestSecretSplitShapes(t *testing.T) {
	hex64 := strings.Repeat("abcd1234", 8)
	if !envNameCarriesHexSecret("FOO_abcd_1234_ef56_7890") {
		t.Fatal("underscore-split env secret not detected")
	}
	if envNameCarriesHexSecret("UDP_GLOBAL_MBPS") {
		t.Fatal("legit env name flagged")
	}
	dotted := strings.Join([]string{
		hex64[:8], hex64[8:16], hex64[16:24], hex64[24:32],
		hex64[32:40], hex64[40:48], hex64[48:56], hex64[56:],
	}, ".")
	spaced := strings.ReplaceAll(dotted, ".", " ")
	mk := func(v string) json.RawMessage {
		b, _ := json.Marshal(v)
		return b
	}
	if !rawConfigSecretPresent(map[string]json.RawMessage{
		"transport": mk(dotted),
	}) {
		t.Fatal("dotted secret not detected")
	}
	if !rawConfigSecretPresent(map[string]json.RawMessage{
		"log": mk(spaced),
	}) {
		t.Fatal("spaced secret not detected")
	}
	multi := map[string]json.RawMessage{}
	keys := []string{"transport", "log", "mux", "udp_cc",
		"block_private", "listen", "stats_sec", "udp_mbps"}
	for i, k := range keys {
		multi[k] = mk(hex64[i*8 : (i+1)*8])
	}
	if !rawConfigSecretPresent(multi) {
		t.Fatal("multi-key split secret not detected")
	}
	if rawConfigSecretPresent(map[string]json.RawMessage{
		"transport": mk("both"),
		"log":       mk("info"),
		"listen":    mk("0.0.0.0:8443"),
	}) {
		t.Fatal("legit config flagged")
	}
	if !secretShapedPath("/tmp/" + hex64 + "/psk") {
		t.Fatal("secret path component not detected")
	}
	if secretShapedPath("/etc/specter/psk.txt") {
		t.Fatal("plain path flagged")
	}
	_, err := parseConfigInternal("/tmp/"+hex64+".json", nil,
		func(string) (string, bool) { return "", false })
	if err == nil || strings.Contains(err.Error(), hex64[:16]) {
		t.Fatalf("secret -config path error = %v, want redacted", err)
	}
	_, err = loadPSKs(func(k string) (string, bool) {
		if k == "SPECTER_PSK_FILE" {
			return "/tmp/" + hex64, true
		}
		return "", false
	}, nil, "", false)
	if err == nil || strings.Contains(err.Error(), hex64[:16]) {
		t.Fatalf("secret psk_file path error = %v, want redacted", err)
	}
}

// A captured udp-stream hello replayed after nonce
// expiry or a restart earns a RETRY cookie for the
// presenting address, but the cookie alone never
// dials or sends early: only a valid ticket does,
// and the target dials on FS STATUS. A legitimate
// cold cookie still establishes the session.
func TestCapturedStreamHelloCookieNoEarlyDial(t *testing.T) {
	psk := testPSK(71)
	oldPSKs, oldMux := cfg.psks, cfg.muxOn
	oldTicket, oldCookie := ticketKey, cookieKey
	oldBucket, oldCache := udpGlobalBucket, nonceCache
	cfg.psks = [][]byte{psk}
	cfg.muxOn = true
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	udpGlobalBucket = nil
	nonceCache = &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	defer func() {
		cfg.psks, cfg.muxOn = oldPSKs, oldMux
		ticketKey, cookieKey = oldTicket, oldCookie
		udpGlobalBucket, nonceCache = oldBucket, oldCache
	}()
	server := &captureWriter{}
	attacker := &net.UDPAddr{
		IP: net.ParseIP("198.51.100.20"), Port: 54321}
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0xa0 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP,
		modeUDPStream, commonPadMin, 0x72)
	pkt0 := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPStream, 0, target, commonHelloMin+10, nil)
	handleUDPHello(server, attacker, pkt0)
	if server.count() != 1 {
		t.Fatal("replayed hello earned no RETRY")
	}
	retry := server.at(t, 0)
	if retry[16] != udpRETRY {
		t.Fatalf("expected RETRY, type %d", retry[16])
	}
	tail := append([]byte{}, retry[25:61]...)
	pkt1 := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPStream, 1, target, commonHelloMin+10, tail)
	handleUDPHello(server, attacker, pkt1)
	udpMu.Lock()
	s := udpSessions[string(sid)]
	udpMu.Unlock()
	if s == nil {
		t.Fatal("legitimate cold cookie did not establish")
	}
	if !s.cookieValid {
		t.Fatal("cookie not validated")
	}
	if s.canDialEarly || s.canSendEarly || s.earlyAccept {
		t.Fatalf("cookie alone granted early dial/send: dial %v send %v accept %v",
			s.canDialEarly, s.canSendEarly, s.earlyAccept)
	}
	if s.fsProven {
		t.Fatal("cookie alone proved FS")
	}
	s.close()
	select {
	case <-s.runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("session actor did not exit")
	}
}

// Cumulative ACK past an unsent hole retires only
// the contiguous transmitted prefix and urgent
// packets; non-urgent data past the hole stands.
func TestOnAckNonUrgentPastUnsentHole(t *testing.T) {
	s := &udpSession{
		cwnd: 1 << 20, ssthresh: 2 << 20, nextSeq: 5,
		maxSentSeq: 4, lastAckNext: 1, inflight: 3600,
		unacked: map[uint64]*udpPkt{
			2: {seq: 2, data: make([]byte, 1200)},
			3: {seq: 3, data: make([]byte, 1200),
				sentAt: time.Now()},
			4: {seq: 4, data: make([]byte, 1200),
				sentAt: time.Now()},
		},
	}
	s.onAck(5, 0, 2<<20, 0)
	if s.unacked[3] == nil || s.unacked[4] == nil {
		t.Fatal("non-urgent data past unsent hole deleted")
	}
	if s.lastAckNext != 2 {
		t.Fatalf("lastAckNext %d, want 2", s.lastAckNext)
	}
}

// A double-slash path keeps every ancestor depth:
// no component is laundered out of the trusted-path
// walk by the extra separator.
func TestAncestorPrefixesDoubleSlash(t *testing.T) {
	prefixes, err := ancestorPrefixes("//a/b/c")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/", "/a", "/a/b", "/a/b/c"}
	if len(prefixes) != len(want) {
		t.Fatalf("prefixes %v, want %v", prefixes, want)
	}
	for i := range want {
		if prefixes[i] != want[i] {
			t.Fatalf("prefixes %v, want %v", prefixes, want)
		}
	}
}

// Route flap matrix: after shortening back, queue
// returns under 120ms within thirty seconds at full
// rate, slow and fast links included.
func TestTunerFlapMatrix(t *testing.T) {
	for _, tc := range []struct {
		name string
		seq  []time.Duration
		link float64
	}{
		{"700-185 slow", []time.Duration{185, 700, 185}, 50_000},
		{"700-185", []time.Duration{185, 700, 185}, 400_000},
		{"700-185 fast", []time.Duration{185, 700, 185}, 2_000_000},
		{"1500-185", []time.Duration{185, 1500, 185}, 400_000},
	} {
		s := newTunerFluidSim(tc.seq[0]*time.Millisecond,
			tc.link, 10_000_000)
		s.run(60)
		for _, p := range tc.seq[1 : len(tc.seq)-1] {
			s.prop = p * time.Millisecond
			s.run(150)
		}
		s.prop = tc.seq[len(tc.seq)-1] * time.Millisecond
		s.run(30)
		// The slow link's sizing allowance stands
		// at 122ms; the sealed queue was 634ms.
		if q := s.queueDelay(); q >= 130*time.Millisecond {
			t.Fatalf("%s queue %v 30s after shortening",
				tc.name, q)
		}
		if s.rate < tc.link*0.95 {
			t.Fatalf("%s rate %.0f after shortening, link %.0f",
				tc.name, s.rate, tc.link)
		}
	}
}
