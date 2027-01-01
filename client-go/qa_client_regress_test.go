package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// The exempt-gate estimate charges the maximum sealed
// wire length, padding included, for every payload size:
// a fixed padding allowance undercharged the sizes whose
// padding draw runs to several hundred bytes.
func TestWireEstimateChargesMaxWireLength(t *testing.T) {
	for _, payloadLen := range []int{
		0, 1, 13, 100, 500, 956, 957, 1000, 1199,
		udpMaxChunk,
	} {
		p := &udpPkt{data: make([]byte, payloadLen)}
		if got, want := p.wireEstimate(),
			float64(urgentWireLen(payloadLen)); got != want {
			t.Fatalf("payload %d estimate %v, want %v",
				payloadLen, got, want)
		}
	}
	sealed := &udpPkt{data: make([]byte, 13),
		sealed: make([]byte, 200)}
	if got := sealed.wireEstimate(); got != 200 {
		t.Fatalf("sealed estimate %v, want 200", got)
	}
}

// A cold hello presents the zero ticket, sends no early
// data under the early keys, and does not accept an
// early-accepted reply. The queued data stays in backlog
// for FS transmission instead of being lost.
func TestColdHelloPresentedTicketGate(t *testing.T) {
	setupTicketCache(t)
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	if h.presentedTicket {
		t.Fatal("cold hello reports a presented ticket")
	}
	sid := bytes.Repeat([]byte{7}, 16)
	if _, _, err := h.verifyReply(
		taggedReply(t, h, sid, freshTicket(0x42), 1),
		sid); err == nil {
		t.Fatal("early-accepted reply on a cold hello accepted")
	}
	h.discard()

	saveTicket(freshTicket(0x11), transportUDP, modeUDPStream)
	h, err = makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	defer h.discard()
	if !h.presentedTicket {
		t.Fatal("warm hello reports no presented ticket")
	}

	u := testUDPSession(t, modeUDPStream)
	data := bytes.Repeat([]byte{0x5a}, udpMaxChunk+100)
	if dgs := queueEarlyData(u, data, false); len(dgs) != 0 {
		t.Fatalf("cold early data produced %d datagrams",
			len(dgs))
	}
	if len(u.unacked) != 2 || u.backlogPkts != 2 ||
		u.backlogByt != len(data) || u.inflightByt != 0 {
		t.Fatalf("cold queue: unacked %d backlog %d/%d "+
			"inflight %d", len(u.unacked), u.backlogPkts,
			u.backlogByt, u.inflightByt)
	}
	for _, p := range u.unacked {
		if p.early || p.sealed != nil || !p.sentAt.IsZero() {
			t.Fatalf("cold packet sealed early: %+v", p)
		}
	}

	v := testUDPSession(t, modeUDPStream)
	dgs := queueEarlyData(v, data, true)
	// Inflight counts sealed wire bytes.
	wire := 0
	for _, dg := range dgs {
		wire += len(dg)
	}
	if len(dgs) != 2 || v.backlogPkts != 0 ||
		v.inflightByt != wire {
		t.Fatalf("warm queue: datagrams %d backlog %d "+
			"inflight %d", len(dgs), v.backlogPkts,
			v.inflightByt)
	}
	for _, p := range v.unacked {
		if !p.early || len(p.sealed) == 0 || p.sentAt.IsZero() {
			t.Fatalf("warm packet not sent early: %+v", p)
		}
	}
}

// Early server-to-client DATA is accepted only under an
// early-accepted reply or a presented cookie. On a cold
// handshake it is dropped without charging the budget.
func TestEarlyDataReceiveGate(t *testing.T) {
	payload := append(make([]byte, udpDataPrefix),
		[]byte("hello")...)
	cold := testUDPSession(t, modeUDPStream)
	cold.handleDatagram(
		serverDatagram(cold, udpData, 1, payload, true))
	if cold.earlyDgrams != 0 || len(cold.pending) != 0 {
		t.Fatalf("cold early DATA accepted: charged %d "+
			"pending %d", cold.earlyDgrams, len(cold.pending))
	}
	for _, gate := range []string{"accepted", "cookie"} {
		u := testUDPSession(t, modeUDPStream)
		if gate == "accepted" {
			u.earlyAccepted = true
		} else {
			u.cookiePresented = true
		}
		u.handleDatagram(
			serverDatagram(u, udpData, 1, payload, true))
		if u.earlyDgrams != 1 {
			t.Fatalf("%s early DATA charged %d, want 1",
				gate, u.earlyDgrams)
		}
	}
}

// An essential frame still in the control channel is
// judged against the essential deadline, a stale frame
// does not expire the trunk, and a duplicate reset whose
// first copy reached writer custody does not expire it
// either.
func TestEssentialQueuedDeadline(t *testing.T) {
	old := time.Now().Add(-essentialRetryDeadline - time.Second)
	stream := &muxStream{id: 7, changed: make(chan struct{})}
	tr := &muxTrunk{
		streams: map[uint32]*muxStream{7: stream},
		control: make(chan ctrlItem, controlQueueCap),
		wake:    make(chan struct{}, 1),
	}
	syn := muxFrame(7, muxSYN, 0,
		[]byte{1, 127, 0, 0, 1, 0, 80})
	if !tr.sendControlItem(ctrlItem{frame: syn,
		stream: stream, retrySince: old}) {
		t.Fatal("SYN did not queue")
	}
	if !tr.controlQueuedExpired(time.Now()) {
		t.Fatal("queued SYN past the deadline not expired")
	}
	drained := <-tr.control
	tr.noteControlDrained(drained)
	if tr.controlQueuedExpired(time.Now()) {
		t.Fatal("drained SYN still judged as queued")
	}

	// A stale queued frame is dropped by the writer, not
	// a reason to close the trunk.
	if !tr.sendControlItem(ctrlItem{frame: syn,
		stream: &muxStream{id: 7,
			changed: make(chan struct{})},
		retrySince: old}) {
		t.Fatal("stale SYN did not queue")
	}
	if tr.controlQueuedExpired(time.Now()) {
		t.Fatal("stale queued SYN expired the trunk")
	}
	<-tr.control

	// Duplicate resets: the first copy reaching writer
	// custody serves the obligation for both.
	for i := 0; i < 2; i++ {
		if !tr.sendControlItem(ctrlItem{
			frame:      muxFrame(42, muxRST, 0, nil),
			absent:     true,
			retrySince: old,
		}) {
			t.Fatal("RST did not queue")
		}
	}
	if !tr.controlQueuedExpired(time.Now()) {
		t.Fatal("queued RST past the deadline not expired")
	}
	tr.noteControlDrained(<-tr.control)
	if tr.controlQueuedExpired(time.Now()) {
		t.Fatal("duplicate queued RST expired the trunk")
	}
}

// Pruning bounds the JSON-encoded size, escapes included,
// so an escape-heavy cache cannot prune to a size the
// marshal then refuses.
func TestPruneTicketCacheEncodedSize(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString(
		freshTicket(0x42))
	cache := map[string]string{}
	for i := 0; i < 128; i++ {
		key := strings.Repeat("<", 300) +
			fmt.Sprintf("/%d", i)
		cache[key] = encoded
	}
	keepKey := strings.Repeat("<", 300) + "/keep"
	cache[keepKey] = encoded
	keep := map[string][]byte{keepKey: freshTicket(0x42)}
	pruneTicketCache(cache, keep)
	out, err := json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > 48<<10 {
		t.Fatalf("pruned cache encodes to %d bytes, "+
			"want at most %d", len(out), 48<<10)
	}
	if _, ok := cache[keepKey]; !ok {
		t.Fatal("kept entry evicted ahead of stale entries")
	}
	if len(cache) == 0 {
		t.Fatal("prune dropped every entry")
	}
}

// Unknown SPECTER_* names are reported by name only;
// known client and server names pass, and a name that
// could inject log lines is not echoed.
func TestUnknownSpecterEnv(t *testing.T) {
	unknown := unknownSpecterEnv([]string{
		"SPECTER_SERVER=example",
		"SPECTER_LISTEN=127.0.0.1:1",
		"SPECTER_PSK_FILE=/run/secrets/psk",
		"SPECTER_TRANSPROT=udp",
		"SPECTER_psk=secret",
		"SPECTER_FOO\nBAR=1",
		"SPECTER_=1",
		"PATH=/usr/bin",
	})
	want := []string{"SPECTER_TRANSPROT", "SPECTER_psk"}
	if fmt.Sprint(unknown) != fmt.Sprint(want) {
		t.Fatalf("unknown = %v, want %v", unknown, want)
	}
}

// The loopback spelling check accepts localhost in any
// case and loopback literals, and nothing else.
func TestIsLoopbackHostSpellings(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1":   true,
		"127.0.0.2":   true,
		"::1":         true,
		"LOCALHOST":   true,
		"LocalHost":   true,
		"localhost.":  false,
		"0.0.0.0":     false,
		"192.168.1.1": false,
		"example.com": false,
		"127.1":       false,
		"":            false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v",
				host, got, want)
		}
	}
}

func reparseBuffer(tag uint32, target string) []byte {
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
	for i, unit := range units {
		binary.LittleEndian.PutUint16(
			data[headerLen+2*i:], unit)
	}
	return data
}

// A stored UNC reparse target in any prefix case returns
// in long UNC form for the share check, preserving any
// literal trailing-dot component, a pipe share is then
// refused by path parsing, and the declared length
// bounds the target.
func TestParseReparseTargetUNCShare(t *testing.T) {
	for _, tc := range []struct{ target, want string }{
		{`\??\UNC\server\share\dir`,
			`\\?\UNC\server\share\dir`},
		{`\??\unc\server\share\dir`,
			`\\?\UNC\server\share\dir`},
		{`\\?\UNC\server\share\dir`,
			`\\?\UNC\server\share\dir`},
		{`\\?\unc\server\share\dir`,
			`\\?\unc\server\share\dir`},
	} {
		got, err := parseReparseTarget(
			reparseBuffer(0xA0000003, tc.target), `C:\link`)
		if err != nil || got != tc.want {
			t.Fatalf("target %q = %q, %v", tc.target, got, err)
		}
	}
	got, err := parseReparseTarget(
		reparseBuffer(0xA0000003, `\??\unc\host\pipe\evil`),
		`C:\link`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseWindowsPath(got); err == nil {
		t.Fatalf("pipe target %q parsed as a file path", got)
	}
	if got, err := parseReparseTarget(
		reparseBuffer(0xA000000C, `\??\c:\real\dir`),
		`C:\link`); err != nil || got != `\\?\c:\real\dir` {
		t.Fatalf("drive target = %q, %v", got, err)
	}
	// Bytes past the declared length are not part of
	// the target, however long the read buffer is.
	data := reparseBuffer(0xA0000003, `\??\UNC\server\share`)
	binary.LittleEndian.PutUint16(data[4:6], 8)
	if _, err := parseReparseTarget(data, `C:\link`); err == nil {
		t.Fatal("target past declared length accepted")
	}
	if _, err := parseReparseTarget(
		reparseBuffer(0xA0000001, `C:\real`), `C:\link`); err == nil {
		t.Fatal("unknown reparse tag accepted")
	}
}
