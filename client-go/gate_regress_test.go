package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
)

// tunerWindow closes one 250ms tuner window at rate with
// the given min-RTT sample, advancing the shared clock.
func tunerWindow(tn *trunkBufTuner, now *time.Time,
	rate float64, minRTT time.Duration) {
	*now = now.Add(250 * time.Millisecond)
	tn.start = now.Add(-250 * time.Millisecond)
	tn.bytes = int64(rate * 0.25)
	tn.last = *now
	tn.observeAt(nil, 0, *now,
		trunkInfoSample{minRTT: minRTT})
}

// Shaped 400ms and 700ms RTT paths grow out of the
// floor buffer: the rate ratio alone cannot prove
// growth past ~312ms, so BDP sizing with the min-RTT
// sample and the saturation probe carry it.
func TestTrunkBufTunerLongRTTGrowth(t *testing.T) {
	for _, rtt := range []time.Duration{
		400 * time.Millisecond, 700 * time.Millisecond,
	} {
		tn := trunkBufTuner{write: true, level: trunkBufMin}
		now := time.Now()
		usable := func(level int) float64 {
			return float64(level) * 5 / 4
		}
		// Warmup, then proving windows at the shaped
		// rate the current level clocks.
		tunerWindow(&tn, &now, usable(tn.level)/rtt.Seconds(), rtt)
		if tn.level != trunkBufMin {
			t.Fatalf("rtt %v: warmup grew to %d", rtt, tn.level)
		}
		prev := tn.level
		for i := 0; i < 4; i++ {
			tunerWindow(&tn, &now,
				usable(tn.level)/rtt.Seconds(), rtt)
			if tn.level <= prev && tn.level < trunkBufMax {
				t.Fatalf("rtt %v window %d: level stuck at %d",
					rtt, i, tn.level)
			}
			prev = tn.level
		}
		if tn.level < 256<<10 {
			t.Fatalf("rtt %v: level %d after four proving windows, "+
				"want at least 256KiB", rtt, tn.level)
		}
	}
}

// A slow link's first window measures the kernel buffer
// filling, not the path: the warmup window cannot jump,
// and the ACK-clocked windows after it stay at the
// floor. The acknowledged-byte rate bounds growth the
// same way when bytes are merely queued in the kernel.
func TestTrunkBufTunerSlowKernelFillTrace(t *testing.T) {
	const rtt = 185 * time.Millisecond
	tn := trunkBufTuner{write: true, level: trunkBufMin}
	now := time.Now()
	// Fill trace: 48KiB handed over in the first
	// window, then 50KB/s ACK-clocked movement.
	tunerWindow(&tn, &now, 192_000, rtt)
	if tn.level != trunkBufMin {
		t.Fatalf("kernel-fill window grew to %d, want floor",
			tn.level)
	}
	for i := 0; i < 4; i++ {
		tunerWindow(&tn, &now, 50_000, rtt)
		if tn.level != trunkBufMin {
			t.Fatalf("50KB/s window %d grew to %d, want floor",
				i, tn.level)
		}
	}
	// Queued-but-unacked bytes do not prove capacity:
	// byte rate 500KB/s, acknowledged rate 50KB/s.
	tn2 := trunkBufTuner{write: true, level: trunkBufMin}
	acked := uint64(0)
	window := func(byteRate float64, ackedDelta uint64) {
		now = now.Add(250 * time.Millisecond)
		tn2.start = now.Add(-250 * time.Millisecond)
		tn2.bytes = int64(byteRate * 0.25)
		tn2.last = now
		acked += ackedDelta
		tn2.observeAt(nil, 0, now, trunkInfoSample{
			minRTT: rtt, acked: acked, ackedOK: true})
	}
	window(500_000, 125_000) // warmup, anchors acked rate
	for i := 0; i < 3; i++ {
		window(500_000, 12_500)
		if tn2.level != trunkBufMin {
			t.Fatalf("unacked queue grew tuner to %d, want floor",
				tn2.level)
		}
	}
}

// Idle semantics: a gap over two seconds restarts the
// window and the warmup, keeps the level, and keeps
// the low count counted before the gap, so bursts
// spaced past the restart cannot ratchet the level
// by discarding shrink evidence at every pause.
func TestTrunkBufTunerIdleSemantics(t *testing.T) {
	tn := trunkBufTuner{write: true, level: 256 << 10,
		lowWindows: 3, warm: true}
	now := time.Now()
	tn.start = now.Add(-time.Second)
	tn.last = now.Add(-3 * time.Second)
	tn.bytes = 1 << 20
	tn.observeAt(nil, 100, now,
		trunkInfoSample{minRTT: 185 * time.Millisecond})
	if tn.level != 256<<10 || tn.lowWindows != 3 || tn.warm {
		t.Fatalf("idle gap moved tuner: level %d low %d warm %v",
			tn.level, tn.lowWindows, tn.warm)
	}
	// The resumed window is warmup: a fill burst cannot
	// grow or shrink the level.
	tunerWindow(&tn, &now, 2_000_000, 185*time.Millisecond)
	if tn.level != 256<<10 {
		t.Fatalf("resumed warmup grew to %d", tn.level)
	}
}

// Early DATA delivers its payload but its piggyback ACK
// fields and echo timestamp are not acted on.
func TestEarlyDataPiggybackAckIgnored(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.cookiePresented = true
	u.cwnd = 64 << 10
	u.ssthresh = 2 << 20
	u.rwndRemote = 12345
	u.ackNextRemote = 1
	u.lastEchoTs = 777
	p := &udpPkt{seq: 1, data: []byte("sent"),
		sentAt: time.Now(), firstSent: time.Now()}
	u.mu.Lock()
	u.allocLocked(p)
	u.mu.Unlock()
	data := make([]byte, udpDataPrefix)
	binary.BigEndian.PutUint32(data[0:4], 424242)
	binary.BigEndian.PutUint64(data[4:12], 2)
	binary.BigEndian.PutUint64(data[12:20], ^uint64(0))
	binary.BigEndian.PutUint32(data[20:24], 0)
	data = append(data, []byte("hi")...)
	if !u.handleDatagram(serverDatagram(u, udpData, 1, data, true)) {
		t.Fatal("early DATA closed the session")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ackNextRemote != 1 || u.rwndRemote != 12345 ||
		u.lastEchoTs != 777 {
		t.Fatalf("early piggyback ACK moved state: ackNext %d "+
			"rwnd %d echo %d", u.ackNextRemote, u.rwndRemote,
			u.lastEchoTs)
	}
	if _, ok := u.unacked[1]; !ok {
		t.Fatal("early piggyback ACK retired sent data")
	}
	if u.expect != 2 {
		t.Fatalf("early payload not delivered: expect %d", u.expect)
	}
}

// A RETRY cookie authorizes early DATA in udp-stream
// mode only; udp-mux requires an early-accepted reply.
func TestCookieEarlyDataModeGate(t *testing.T) {
	data := append(make([]byte, udpDataPrefix), []byte("hi")...)
	mux := testUDPSession(t, modeUDPMux)
	mux.cookiePresented = true
	dg := serverDatagram(mux, udpData, 1, data, true)
	if _, _, _, _, err := mux.open(dg); err == nil {
		t.Fatal("cookie authorized early DATA in udp-mux mode")
	}
	mux.earlyAccepted = true
	if _, _, _, early, err := mux.open(dg); err != nil || !early {
		t.Fatalf("early-accepted udp-mux DATA refused: %v", err)
	}
	stream := testUDPSession(t, modeUDPStream)
	stream.cookiePresented = true
	dg = serverDatagram(stream, udpData, 1, data, true)
	if _, _, _, early, err := stream.open(dg); err != nil || !early {
		t.Fatalf("cookie udp-stream early DATA refused: %v", err)
	}
}

// ASSOCIATE drops empty payloads without spending
// pacing tokens or pinning the client, and refunds the
// tokens of an oversize datagram it drops.
func TestAssociateEmptyAndRefund(t *testing.T) {
	relay, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	bucket := newTokenBucket(0)
	bucket.tokens = 1000
	assoc := &dgAssoc{relay: relay, outBucket: bucket,
		inBucket: newTokenBucket(0)}
	assoc.inBucket.tokens = 1000
	sentCh := make(chan []byte, 4)
	var sendCalls atomic.Int32
	assoc.setSend(func(data []byte, _ *dgNote) error {
		sentCh <- append([]byte(nil), data...)
		if sendCalls.Add(1) == 1 {
			return errDatagramTooLarge
		}
		return nil
	}, nil)
	go assoc.run()
	defer func() {
		assoc.closed.Store(true)
		_ = relay.Close()
	}()
	client, err := net.DialUDP("udp", nil,
		relay.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	addr := []byte{1, 127, 0, 0, 1, 0, 80}
	send := func(payload []byte) {
		t.Helper()
		pkt := append([]byte{0, 0, 0}, addr...)
		pkt = append(pkt, payload...)
		if _, err := client.Write(pkt); err != nil {
			t.Fatal(err)
		}
	}
	send(nil)             // empty: dropped, no pin, no tokens
	send([]byte("12345")) // oversize drop: tokens refunded
	send([]byte("hello")) // forwarded, pins the client
	for i := 0; i < 2; i++ {
		select {
		case <-sentCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("send called %d times, want 2 "+
				"(empty dropped)", i)
		}
	}
	// Only the forwarded datagram's tokens stay spent:
	// 1000 - (7 addr + 5 payload).
	bucket.mu.Lock()
	tokens := bucket.tokens
	bucket.mu.Unlock()
	if tokens != 1000-12 {
		t.Fatalf("bucket tokens %v, want %v (oversize refunded)",
			tokens, 1000-12)
	}
	assoc.mu.Lock()
	pinned := assoc.clientAddr
	assoc.mu.Unlock()
	if pinned == nil {
		t.Fatal("forwarded datagram did not pin the client")
	}
	// Inbound empty payload: dropped before the bucket.
	assoc.deliverDG(addr)
	assoc.inBucket.mu.Lock()
	inTokens := assoc.inBucket.tokens
	assoc.inBucket.mu.Unlock()
	if inTokens != 1000 {
		t.Fatalf("inbound empty payload spent tokens: %v", inTokens)
	}
}

// A symlink reparse buffer's relative flag must agree
// with the target spelling, unknown flag bits fail
// closed, and a mount point has no relative form.
func TestReparseRelativeFlag(t *testing.T) {
	build := func(tag uint32, flags uint32, target string) []byte {
		units := utf16.Encode([]rune(target))
		headerLen := 16
		if tag == 0xA000000C {
			headerLen = 20
		}
		data := make([]byte, headerLen+2*len(units))
		binary.LittleEndian.PutUint32(data[0:4], tag)
		binary.LittleEndian.PutUint16(data[4:6],
			uint16(len(data)-8))
		binary.LittleEndian.PutUint16(data[10:12],
			uint16(2*len(units)))
		if headerLen == 20 {
			binary.LittleEndian.PutUint32(data[16:20], flags)
		}
		for i, u := range units {
			binary.LittleEndian.PutUint16(
				data[headerLen+2*i:], u)
		}
		return data
	}
	const symlink, mount = 0xA000000C, 0xA0000003
	for _, tc := range []struct {
		name   string
		data   []byte
		wantOK bool
	}{
		{"relative flagged", build(symlink, 1, `..\dir\x`), true},
		{"relative unflagged", build(symlink, 0, `..\dir\x`), false},
		{"absolute flagged relative",
			build(symlink, 1, `C:\dir\x`), false},
		{"absolute unflagged", build(symlink, 0, `C:\dir\x`), true},
		{"rooted flagged relative",
			build(symlink, 1, `\dir\x`), false},
		{"unknown flag bit", build(symlink, 2, `C:\dir\x`), false},
		{"unknown flag bit with relative",
			build(symlink, 3, `..\dir\x`), false},
		{"mount absolute",
			build(mount, 0, `\??\C:\dir`), true},
		{"mount relative", build(mount, 0, `..\dir`), false},
	} {
		_, err := parseReparseTarget(tc.data, `C:\link`)
		if (err == nil) != tc.wantOK {
			t.Errorf("%s: err %v, wantOK %v",
				tc.name, err, tc.wantOK)
		}
	}
}

// Unknown environment names are deduplicated, capped,
// and length-bounded.
func TestUnknownSpecterEnvDedupeCap(t *testing.T) {
	environ := []string{
		"SPECTER_TYPO=1", "SPECTER_TYPO=2",
		"SPECTER_SERVER=x",
		"SPECTER_" + strings.Repeat("A", 200) + "=1",
		"SPECTER_BAD-NAME=1",
		"OTHER=1",
	}
	for i := 0; i < 40; i++ {
		environ = append(environ,
			fmt.Sprintf("SPECTER_UNKNOWN_%d=1", i))
	}
	got := unknownSpecterEnv(environ)
	if len(got) != 32 {
		t.Fatalf("unknown env list %d entries, want cap 32",
			len(got))
	}
	seen := map[string]bool{}
	for _, name := range got {
		if seen[name] {
			t.Fatalf("duplicate unknown env %s", name)
		}
		seen[name] = true
		if len(name) > 128 {
			t.Fatalf("overlong unknown env %s", name)
		}
	}
	if !seen["SPECTER_TYPO"] {
		t.Fatal("unknown env name missing")
	}
}

// The server value is a bare host in one canonical
// spelling.
func TestValidServerValueSpellings(t *testing.T) {
	for _, s := range []string{
		"", "YOUR_SERVER_IP", "127.0.0.1", "203.0.113.10",
		"::1", "2001:db8::1", "fe80::1%eth0",
		"example.com", "example.com.", "localhost",
		"a-b.example-1.com", "xn--nxasmqxa.example",
		"123.example.com",
	} {
		if !validServerValue(s) {
			t.Errorf("validServerValue(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"example.com:43117", "[::1]", "https://example.com",
		"user@example.com", "example.com/path",
		"exa mple.com", " example.com", "example.com ",
		"-example.com", "example-.com", "example..com",
		".example.com", "example.com..", "_example.com",
		"exam_ple.com", "127.1", "2130706433", "0x7f000001",
		"0x7f.0.0.1", "0177.0.0.1", "127.000.0.1",
		"999.999.999.999", "1.2.3", "fe80::1%",
		"127.0.0.1%eth0", "example.com%eth0",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 130) + "com",
	} {
		if validServerValue(s) {
			t.Errorf("validServerValue(%q) = true, want false", s)
		}
	}
}

// A persist whose snapshot expired while writes kept
// failing still writes once to prune the cache file,
// instead of clearing the dirty flag and leaving the
// expired ticket on disk.
func TestTicketPersistPrunesExpired(t *testing.T) {
	setupTicketCache(t)
	if broad, err := parentChainBroadlyAccessible(
		ticketFile()); err != nil || broad {
		t.Skipf("cache parent chain not persistable here: "+
			"broad=%v err=%v", broad, err)
	}
	saveTicket(freshTicket(7), transportTCP, modeSingle)
	if m := readTicketFile(t); len(m) != 1 {
		t.Fatalf("cache file %d entries after save, want 1",
			len(m))
	}
	expired := freshTicket(7)
	binary.BigEndian.PutUint32(expired[0:4],
		uint32(time.Now().Add(-time.Hour).Unix()))
	ticketMu.Lock()
	for k := range ticketMem {
		ticketMem[k] = expired
	}
	ticketDirty = true
	ticketMu.Unlock()
	// Age the file entry too: merge correctly keeps a
	// fresh file entry over expired memory.
	m := readTicketFile(t)
	for k := range m {
		m[k] = base64.StdEncoding.EncodeToString(expired)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ticketFile(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	persistTickets()
	if m := readTicketFile(t); len(m) != 0 {
		t.Fatalf("cache file %d entries after expired persist, "+
			"want pruned to 0", len(m))
	}
	ticketMu.Lock()
	dirty := ticketDirty
	ticketMu.Unlock()
	if dirty {
		t.Fatal("dirty flag still set after prune persist")
	}
}

// Shaped 185ms trace with every client cap in the
// path: the socket floor binds first (usable ~20KiB
// per RTT, ~0.89Mbit/s), while stream credit (1MiB
// initial window), WIN grant return (16KiB quanta,
// coalesced per stream) and the writer batch (16KiB,
// back-to-back) all clock far above it. Growing the
// socket buffer is what lifts the rate.
func TestTrunkBufTunerShapedCaps185ms(t *testing.T) {
	const rtt = 185 * time.Millisecond
	const linkRate = 5_000_000.0 // bytes/s, shaped path
	creditCap := float64(muxInitWin) / rtt.Seconds()
	tn := trunkBufTuner{write: false, level: trunkBufMin}
	now := time.Now()
	rate := 0.0
	for window := 0; window < 8; window++ {
		socketCap := float64(tn.level) * 5 / 4 / rtt.Seconds()
		rate = linkRate
		if socketCap < rate {
			rate = socketCap
		}
		if creditCap < rate {
			rate = creditCap
		}
		if window == 0 {
			if rate < 100_000 || rate > 120_000 {
				t.Fatalf("starting shaped rate %.0f B/s, "+
					"want ~110KB/s (0.89Mbit/s)", rate)
			}
			if creditCap < 10*rate {
				t.Fatalf("credit cap %.0f B/s binds near "+
					"socket floor %.0f", creditCap, rate)
			}
		}
		tunerWindow(&tn, &now, rate, rtt)
	}
	if rate < 1_700_000 {
		t.Fatalf("shaped rate after ramp %.0f B/s, want >1.7MB/s",
			rate)
	}
}

// A min-RTT baseline no sample confirms for 30 seconds
// is stale and re-seeds from the current sample, so a
// route change to a longer path does not leave BDP
// sizing working from the old propagation delay.
func TestTrunkBufTunerMinRTTAging(t *testing.T) {
	tn := trunkBufTuner{write: true, level: trunkBufMin}
	now := time.Now()
	tunerWindow(&tn, &now, 110_000, 185*time.Millisecond)
	tunerWindow(&tn, &now, 110_000, 185*time.Millisecond)
	if tn.minRTT != 185*time.Millisecond {
		t.Fatalf("minRTT %v, want 185ms", tn.minRTT)
	}
	// Samples at the new, longer RTT do not move the
	// baseline while it is fresh.
	tunerWindow(&tn, &now, 29_000, 700*time.Millisecond)
	if tn.minRTT != 185*time.Millisecond {
		t.Fatalf("fresh baseline moved to %v", tn.minRTT)
	}
	now = now.Add(31 * time.Second)
	// Near a full window the probe/persistence path
	// learns it over a few windows rather than one
	// stale-clock expiry.
	for i := 0; i < 20 && tn.minRTT != 700*time.Millisecond; i++ {
		tunerWindow(&tn, &now, 29_000, 700*time.Millisecond)
	}
	if tn.minRTT != 700*time.Millisecond {
		t.Fatalf("stale baseline %v, want re-seeded 700ms",
			tn.minRTT)
	}
}
