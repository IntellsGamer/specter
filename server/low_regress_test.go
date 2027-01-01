package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A stale WIN frame in a mixed packet that carries no
// owed WIN turn still takes the WIN packet's gate terms
// with it when revalidation drops it: the essential
// remainder is rechecked against the essential ACK
// reserve and queues instead of sending on the plain
// reserve the WIN frame entered with.
func TestNonOwedStaleWinRemainderGate(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.fsProven = true
	s.validated = true
	s.nextSeq = 1000
	// A waiting ACK whose turn has served, with held WIN
	// credit as the gated lane waiting for that turn:
	// the plain ACK reserve is spent, the essential
	// reserve is not.
	s.ackWaiting = true
	s.ackServedTurn = true
	q := newOutQueue()
	defer q.drain()
	trunk.writer.queues[3] = q
	s.shedWin = map[uint32]shedWinEntry{
		3: {queue: q, credit: 4096, gen: q.gen},
	}
	if s.winFirstTurnOwed() {
		t.Fatal("setup: WIN turn owed")
	}
	chunk := chunkOf([][]byte{
		muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
		muxEncode(400, muxRST, 0, nil),
	}, []essentialIdentity{{queue: newOutQueue()}, {}})
	// Tokens above the plain essential floor for this
	// packet, below the essential ACK reserve.
	wireLen := paddedWireLen(24 + len(chunk.data))
	s.urgentTokens = float64(wireLen) + ackExemptFloor() +
		float64(paddedWireLen(24))/2
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.queueMuxCtrlChunk(chunk)
	if len(s.unacked) != 0 {
		t.Fatalf("stale WIN remainder sent past the essential reserve: unacked=%d",
			len(s.unacked))
	}
	if len(s.essentialRetry) != 1 {
		t.Fatalf("essential remainder did not queue: retry=%d",
			len(s.essentialRetry))
	}
}

// One tick retransmits the oldest unacked packet once,
// even when the retransmission timer and the persist
// probe are both due for it in that tick.
func TestTickPersistDoesNotRetransmitTwice(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.fsProven = true
	s.validated = true
	s.peerRwnd = 0
	s.sendBuf = []byte{1}
	s.rto = 100 * time.Millisecond
	s.lastPersist = time.Now().Add(-time.Second)
	s.urgentTokens = 1e9
	s.urgentLast = time.Now()
	s.droppableTokens = 1e9
	s.droppableLast = time.Now()
	s.pacerTokens = 1e9
	s.pacerLast = time.Now()
	pkt := &udpPkt{
		seq: 1, wire: make([]byte, 100),
		sentAt:    time.Now().Add(-time.Second),
		firstSent: time.Now().Add(-time.Second),
	}
	s.unacked[1] = pkt
	s.tick()
	if capture.count() != 1 {
		t.Fatalf("tick wrote %d datagrams, want 1", capture.count())
	}
	if pkt.retries != 1 {
		t.Fatalf("retries=%d, want 1", pkt.retries)
	}
}

// The ASSOCIATE carrier cap covers address encoding and
// payload together: a shorter address leaves its saved
// bytes to the payload, and a longer one takes bytes
// from it, in both directions.
func TestAssociateShorterAddressCap(t *testing.T) {
	const maxData = 100
	nt := &natTable{
		dests:    map[string]*natDest{},
		clientIP: netip.MustParseAddr("127.0.0.1"),
		maxData:  maxData,
		bucket: &tokenBucket{tokens: 1e9, last: time.Now(),
			rate: 1, burst: 1e9},
		send: func([]byte, []byte) bool { return true },
	}
	addDest := func(addr []byte) *natDest {
		d := &natDest{
			ready: true,
			wq:    make(chan []byte, 4),
			done:  make(chan struct{}),
		}
		host, port, _, _ := parseAddr(addr)
		nt.dests[natDestKey(host, port)] = d
		return d
	}
	ipv4 := encodeAddr(netip.MustParseAddr("203.0.113.7"), 53)
	ipv6 := encodeAddr(
		netip.MustParseAddr("2001:db8::7"), 53)
	domain := append([]byte{3, 11},
		[]byte("example.com")...)
	domain = append(domain, 0, 53)
	cases := []struct {
		name string
		addr []byte
	}{
		{"ipv4", ipv4},
		{"ipv6", ipv6},
		{"domain", domain},
	}
	for _, tc := range cases {
		d := addDest(tc.addr)
		fit := maxData - len(tc.addr)
		nt.handle(append(append([]byte{}, tc.addr...),
			make([]byte, fit)...))
		select {
		case payload := <-d.wq:
			if len(payload) != fit {
				t.Fatalf("%s: queued %d payload bytes, want %d",
					tc.name, len(payload), fit)
			}
		default:
			t.Fatalf("%s: payload at carrier cap dropped", tc.name)
		}
		nt.handle(append(append([]byte{}, tc.addr...),
			make([]byte, fit+1)...))
		select {
		case payload := <-d.wq:
			t.Fatalf("%s: payload over carrier cap queued: %d bytes",
				tc.name, len(payload))
		default:
		}
	}

	// Replies follow the same total: the reply address
	// encoding counts against the cap.
	for _, tc := range []struct {
		name string
		ip   string
	}{
		{"ipv4", "203.0.113.7"},
		{"ipv6", "2001:db8::7"},
	} {
		server, err := net.ListenUDP("udp",
			&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Skipf("udp listen unavailable: %v", err)
		}
		client, err := net.DialUDP("udp", nil,
			server.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan []byte, 4)
		rnt := &natTable{
			dests:    map[string]*natDest{},
			clientIP: netip.MustParseAddr("127.0.0.1"),
			maxData:  maxData,
			bucket: &tokenBucket{tokens: 1e9,
				last: time.Now(), rate: 1, burst: 1e9},
			send: func(addrEncoded, payload []byte) bool {
				got <- append([]byte{}, payload...)
				return true
			},
		}
		d := &natDest{
			conn: server,
			ip:   netip.MustParseAddr(tc.ip), port: 53,
			done: make(chan struct{}),
		}
		rnt.dests["k"] = d
		globalTargets.Add(1)
		go rnt.pumpDest("k", d)
		fit := maxData - len(encodeAddr(d.ip, d.port))
		if _, err := client.Write(make([]byte, fit+1)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(make([]byte, fit)); err != nil {
			t.Fatal(err)
		}
		select {
		case payload := <-got:
			if len(payload) != fit {
				t.Fatalf("%s reply: forwarded %d bytes, want %d at cap",
					tc.name, len(payload), fit)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s reply at carrier cap not forwarded", tc.name)
		}
		rnt.removeDest("k", d)
		client.Close()
	}
}

// Concurrent senders reserve amplification allowance
// atomically: only the datagrams that fit the cap send,
// and a failed write refunds its reservation.
func TestAmpReserveAtomic(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	capture := &captureWriter{}
	s.conn = capture
	s.validated = false
	s.bytesRecv.Store(100)
	s.bytesSent.Store(200)
	wire := make([]byte, 100)
	var wg sync.WaitGroup
	var sentMu sync.Mutex
	sent := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.sendRaw(wire, s.peer) {
				sentMu.Lock()
				sent++
				sentMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if sent != 1 || capture.count() != 1 {
		t.Fatalf("sent=%d written=%d, want exactly 1",
			sent, capture.count())
	}
	if got := s.bytesSent.Load(); got != 300 {
		t.Fatalf("bytesSent=%d, want 300 at the cap", got)
	}

	s.conn = ampFailingWriter{}
	s.bytesSent.Store(0)
	if s.sendRaw(wire, s.peer) {
		t.Fatal("failed write reported sent")
	}
	if got := s.bytesSent.Load(); got != 0 {
		t.Fatalf("failed write kept its reservation: bytesSent=%d", got)
	}
}

type ampFailingWriter struct{}

func (ampFailingWriter) WriteToUDP([]byte, *net.UDPAddr) (int, error) {
	return 0, errors.New("write failed")
}

// A randomness failure is returned by every handshake
// and padding draw instead of panicking in the
// connection goroutine.
func TestCSPRNGFailureThreaded(t *testing.T) {
	old := randRead
	randRead = func([]byte) (int, error) {
		return 0, errors.New("no randomness")
	}
	defer func() { randRead = old }()

	if priv, pub, err := genEphemeralErr(); err == nil ||
		priv != nil || pub != nil {
		t.Fatalf("genEphemeralErr = %v, %v, %v", priv, pub, err)
	}
	if priv, pub := genEphemeral(); priv != nil || pub != nil {
		t.Fatal("genEphemeral wrapper did not return nil pair")
	}
	if _, err := randIntnErr(10); err == nil {
		t.Fatal("randIntnErr did not return the failure")
	}
	if _, err := commonPadLenErr(); err == nil {
		t.Fatal("commonPadLenErr did not return the failure")
	}
	if _, err := serverPadOnesErr(); err == nil {
		t.Fatal("serverPadOnesErr did not return the failure")
	}
	if pad, err := shapedPadErr(16, 500); err == nil || pad != nil {
		t.Fatalf("shapedPadErr = %v, %v", pad, err)
	}
	if pad := shapedPad(16, 500); pad != nil {
		t.Fatal("shapedPad wrapper did not return nil")
	}
	if _, err := replyPadLenForUDPErr(576); err == nil {
		t.Fatal("replyPadLenForUDPErr did not return the failure")
	}
	if _, err := retryTotalLenErr(1214); err == nil {
		t.Fatal("retryTotalLenErr did not return the failure")
	}
	helloC := make([]byte, 79)
	if reply, err := buildReply(make([]byte, 32), helloC,
		nil, make([]byte, 32),
		netip.MustParseAddr("203.0.113.7"),
		false, false, 16); err == nil || reply != nil {
		t.Fatalf("buildReply = %v, %v", reply, err)
	}
	if w, err := newRecordWriterErr(nil, nil, 0); err == nil ||
		w != nil {
		t.Fatalf("newRecordWriterErr = %v, %v", w, err)
	}
	if w := newRecordWriter(nil, nil, 0); w != nil {
		t.Fatal("newRecordWriter wrapper did not return nil")
	}
}

// Padding around the listen address is never trimmed:
// a padded environment value is a startup error, and a
// padded file value is invalid, preserved verbatim when
// an environment override makes it inert.
func TestListenPaddingStrict(t *testing.T) {
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`","listen":"127.0.0.1:44001"}`,
		0o600)
	for _, env := range []map[string]string{
		{"SPECTER_LISTEN": " 127.0.0.1:44002"},
		{"SPECTER_LISTEN": "127.0.0.1:44002 "},
		{"SPECTER_LISTEN": "\t:44002"},
	} {
		if _, err := parseTestConfig(t, p, nil, env); err == nil {
			t.Fatalf("padded env listen %q accepted",
				env["SPECTER_LISTEN"])
		}
	}

	padded := writeConfig(t, dir, "padded.json",
		`{"psk":"`+testPSKHex+
			`","listen":" 127.0.0.1:44001 "}`, 0o600)
	if _, err := parseTestConfig(t, padded, nil, nil); err == nil {
		t.Fatal("padded file listen accepted")
	}
	c, err := parseTestConfig(t, padded, nil,
		map[string]string{"SPECTER_LISTEN": ":44002"})
	if err != nil {
		t.Fatalf("env override of padded file listen: %v", err)
	}
	if c.listen != ":44002" {
		t.Fatalf("listen=%q, want env value", c.listen)
	}
	b, err := os.ReadFile(padded)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `" 127.0.0.1:44001 "`) {
		t.Fatalf("padded file listen not preserved verbatim: %s", b)
	}
}

// A failed executable lookup is an error, never a
// silent skip of the beside-the-binary config and never
// a working-directory fallback.
func TestDefaultConfigExeFailure(t *testing.T) {
	if _, err := defaultConfigSearchDirsFrom("",
		errors.New("no exe")); err == nil {
		t.Fatal("executable lookup error accepted")
	}
	if _, err := defaultConfigSearchDirsFrom("", nil); err == nil {
		t.Fatal("empty executable path accepted")
	}
	dirs, err := defaultConfigSearchDirsFrom(
		"/opt/specter/specter-server", nil)
	if err != nil || len(dirs) != 1 || dirs[0] != "/opt/specter" {
		t.Fatalf("dirs=%v err=%v", dirs, err)
	}
}

// A NAT datagram to a destination refused without
// resolution, a blocked address literal or an invalid
// hostname, burns no association pacing allowance and
// takes no destination or global target slot: the
// refusal lands before any charge, not as a refund
// after asynchronous setup fails.
func TestBlockedNATDatagramBurnsNoPacing(t *testing.T) {
	oldBlock := cfg.blockPrivate
	cfg.blockPrivate = true
	defer func() { cfg.blockPrivate = oldBlock }()
	nt := newNATTable(netip.MustParseAddr("192.0.2.55"),
		8184, func([]byte, []byte) bool { return true })
	nt.bucket.rate = 1 // negligible refill during the test
	tokens := func() float64 {
		nt.bucket.mu.Lock()
		defer nt.bucket.mu.Unlock()
		return nt.bucket.tokens
	}
	before := tokens()
	targets := globalTargets.Load()
	blocked := []byte{1, 127, 0, 0, 1, 0, 53, 'x'}
	nt.handle(blocked)
	invalid := append([]byte{3, 9},
		[]byte("bad..name")...)
	invalid = append(invalid, 0, 53, 'x')
	nt.handle(invalid)
	if got := tokens(); got != before {
		t.Fatalf("refused datagrams charged pacing: "+
			"%v, want %v", got, before)
	}
	nt.mu.Lock()
	dests := len(nt.dests)
	nt.mu.Unlock()
	if dests != 0 {
		t.Fatalf("refused datagrams left %d destinations",
			dests)
	}
	if got := globalTargets.Load(); got != targets {
		t.Fatalf("refused datagrams took target slots: "+
			"%d, want %d", got, targets)
	}
}

// A single-mode RST counts as activity only in its
// well-formed shape, empty or one reason-code byte; a
// FIN counts only empty. A mux RST with a payload
// earns no activity or FS-proof credit, though it
// still tears the stream down.
func TestRSTPayloadShapeActivity(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  byte
		data []byte
		want bool
	}{
		{"rst empty", recRST, nil, true},
		{"rst reason", recRST, []byte{2}, true},
		{"rst oversized", recRST, []byte{2, 3}, false},
		{"fin empty", recFIN, nil, true},
		{"fin payload", recFIN, []byte{1}, false},
	} {
		if got := singleRecordIsActivity(tc.typ, tc.data,
			true, false); got != tc.want {
			t.Errorf("%s: activity=%v, want %v",
				tc.name, got, tc.want)
		}
	}
	trunk := &muxTrunk{
		streams: map[uint32]*muxStream{1: {id: 1}},
		pending: map[uint32]*muxPending{},
		nat:     &natTable{},
	}
	if !trunk.muxFrameIsActivity(
		muxEncode(1, muxRST, 0, nil)) {
		t.Error("empty mux RST not activity")
	}
	if trunk.muxFrameIsActivity(
		muxEncode(1, muxRST, 0, []byte{2})) {
		t.Error("mux RST with payload counted as activity")
	}
}
