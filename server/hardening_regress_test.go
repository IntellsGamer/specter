package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"flag"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A captured TCP single hello plus its early record,
// replayed with FS proof withheld, dials the target
// once and never again: the nonce stays consumed after
// the early record validates, so the replay is not
// early-accepted and earns no fresh ticket.
func TestTCPReplayedHelloNeverRedials(t *testing.T) {
	psk := testPSK(101)
	oldPSKs, oldTicket := cfg.psks, ticketKey
	oldBlock, oldCache := cfg.blockPrivate, nonceCache
	cfg.psks = [][]byte{psk}
	ticketKey = make([]byte, 32)
	cfg.blockPrivate = false
	nonceCache = &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	defer func() {
		cfg.psks, ticketKey = oldPSKs, oldTicket
		cfg.blockPrivate, nonceCache = oldBlock, oldCache
	}()

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var sessions sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer sessions.Done()
				handleTCP(c, func() {})
			}()
		}
	}()

	privC, ephC := genEphemeral()
	_ = privC
	padLen := commonPadMin
	helloC := make([]byte, helloFixedLen+padLen)
	helloC[0] = wireVer
	helloC[1] = transportTCP
	helloC[2] = modeSingle
	for i := 0; i < 16; i++ {
		helloC[7+i] = 0xa1 + byte(i)
	}
	copy(helloC[23:55], ephC)
	copy(helloC[55:79], makeTicket(psk,
		netip.MustParseAddr("127.0.0.1"), modeSingle))
	masked := uint16(padLen) ^
		binary.BigEndian.Uint16(helloC[7:9])
	binary.BigEndian.PutUint16(helloC[3:5], masked)
	copy(helloC[helloFixedLen:], shapedPad(padLen, 500))
	tag := hmacSHA256(psk,
		[]byte("specter-v4 client-hello"), helloC)[:16]
	hello := append(append([]byte{}, helloC...), tag...)
	targetData := encodeAddr(netip.MustParseAddr("127.0.0.1"),
		targetLn.Addr().(*net.TCPAddr).Port)
	_, _, helloKeys := deriveEarlyKeys(psk, helloC)
	shell := &sessionKeys{transport: transportTCP, mode: modeSingle}
	pt := []byte{recData, 0, byte(len(targetData))}
	pt = append(pt, targetData...)
	ct := sealWith(shell, &helloKeys, 0, 0, 0, pt)
	helloKeys.zeroize()
	early := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(early, uint16(len(ct)))
	early = append(early, ct...)
	captured := append(hello, early...)

	present := func() []byte {
		sessions.Add(1)
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(captured); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, replyBodyLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("read reply body: %v", err)
		}
		replyPad := int(binary.BigEndian.Uint16(body[58:60]) ^
			binary.BigEndian.Uint16(body[1:3]))
		rest := make([]byte, 16+replyPad)
		if _, err := io.ReadFull(conn, rest); err != nil {
			t.Fatalf("read reply tag+pad: %v", err)
		}
		// Withhold FS proof and close.
		return body
	}

	body := present()
	if body[57] != 1 {
		t.Fatal("first presentation not early-accepted")
	}
	if bytes.Equal(body[33:57], make([]byte, 24)) {
		t.Fatal("fresh hello earned no ticket")
	}
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("first presentation did not dial early")
	}
	// Let the first session observe the close and the
	// withheld proof before replaying.
	time.Sleep(200 * time.Millisecond)

	body = present()
	if body[57] != 0 {
		t.Fatal("replayed hello early-accepted again")
	}
	if !bytes.Equal(body[33:57], make([]byte, 24)) {
		t.Fatal("replayed hello minted a fresh ticket")
	}
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("replayed hello re-dialed the target")
	case <-time.After(500 * time.Millisecond):
	}
	// Both sessions finish before the shared test
	// globals are restored. The early dial runs on its
	// own goroutine and reads cfg after the session
	// handler returns, so also wait for its dial slot
	// to be released: the release drops the per-address
	// count under dialPerIPMu, and observing the count
	// gone under that mutex orders the dial goroutine's
	// cfg reads before the deferred restore writes.
	sessions.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		dialPerIPMu.Lock()
		inFlight := dialPerIP["127.0.0.1"]
		dialPerIPMu.Unlock()
		if inFlight == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("early dial goroutine did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// An early record outside the 3s/2s window is not
// dialed on, even when FS proof could still arrive
// inside its own deadline.
func TestTCPEarlyRecordOutsideWindowNotDialed(t *testing.T) {
	psk := testPSK(103)
	helloC := make([]byte, helloFixedLen)
	helloC[0] = wireVer
	helloC[1] = transportTCP
	helloC[2] = modeSingle
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, nil, make([]byte, 32))
	server, client := net.Pipe()
	defer client.Close()
	var released, consumed atomic.Bool
	done := make(chan struct{})
	now := time.Now()
	go func() {
		defer close(done)
		handleSingle(server, bufio.NewReader(server), sk,
			netip.MustParseAddr("127.0.0.1"), true,
			now.Add(-4*time.Second), now.Add(-3*time.Second),
			now.Add(5*time.Second),
			func() { released.Store(true) },
			func() { consumed.Store(true) },
			func() {})
	}()
	// The early record is valid but late.
	_, _, helloKeys := deriveEarlyKeys(psk, helloC)
	shell := &sessionKeys{transport: transportTCP, mode: modeSingle}
	targetData := encodeAddr(netip.MustParseAddr("127.0.0.1"), 9)
	pt := []byte{recData, 0, byte(len(targetData))}
	pt = append(pt, targetData...)
	ct := sealWith(shell, &helloKeys, 0, 0, 0, pt)
	helloKeys.zeroize()
	early := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(early, uint16(len(ct)))
	early = append(early, ct...)
	client.SetDeadline(time.Now().Add(2 * time.Second))
	go client.Write(early)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("late early record session did not close")
	}
	if consumed.Load() {
		t.Fatal("late early record consumed the nonce")
	}
	if !released.Load() {
		t.Fatal("late early record did not release the nonce")
	}
}

// A repeated UDP hello earns the cached reply only as a
// complete authenticated datagram, and the
// amplification cap is lifted only for the validated
// peer address, not for a spoofed source.
func TestUDPReplyResendNeedsAEADAndValidatedSource(t *testing.T) {
	psk := testPSK(107)
	oldPSKs, oldBucket := cfg.psks, udpGlobalBucket
	cfg.psks = [][]byte{psk}
	udpGlobalBucket = nil
	defer func() { cfg.psks, udpGlobalBucket = oldPSKs, oldBucket }()

	server := &captureWriter{}
	peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54331}
	spoofed := &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 54331}
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x60 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP,
		modeUDPStream, commonPadMin, 0x51)
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	replyDgram := append(append([]byte{}, sid...),
		shapedPad(116, 500)...)
	s := &udpSession{
		sid:         append([]byte{}, sid...),
		sidKey:      string(sid),
		mode:        modeUDPStream,
		helloNonce:  append([]byte{}, hello[7:23]...),
		ephC:        append([]byte{}, hello[23:55]...),
		replyDgram:  replyDgram,
		earlyTarget: target,
		helloIP:     netip.MustParseAddr("127.0.0.1"),
		helloPort:   peer.Port,
		peerIP:      netip.MustParseAddr("127.0.0.1"),
		peerPort:    peer.Port,
		cookieValid: true,
	}
	// Sent already past 3x received: only the validated
	// peer address may draw another reply.
	s.bytesRecv.Store(100)
	s.bytesSent.Store(1000)
	udpMu.Lock()
	udpSessions[s.sidKey] = s
	udpMu.Unlock()
	defer func() {
		udpMu.Lock()
		delete(udpSessions, s.sidKey)
		udpMu.Unlock()
	}()

	pkt := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPStream, 0, target, commonHelloMin, nil)
	garbage := append([]byte{}, pkt...)
	for i := len(hello) + 25; i < len(garbage); i++ {
		garbage[i] ^= 0xff
	}
	handleUDPHello(server, peer, garbage)
	if server.count() != 0 {
		t.Fatal("garbage-tail hello drew the cached reply")
	}
	handleUDPHello(server, spoofed, pkt)
	if server.count() != 0 {
		t.Fatal("spoofed source drew a reply past the amplification cap")
	}
	handleUDPHello(server, peer, pkt)
	if server.count() != 1 ||
		!bytes.Equal(server.at(t, 0), replyDgram) {
		t.Fatal("validated peer did not draw the cached reply")
	}
}

// A RETRY that does not reach the wire leaves no nonce
// binding behind, so the same hello presented again
// still earns its cookie and its fresh retry.
func TestUDPRetryUnsentLeavesNoBinding(t *testing.T) {
	psk := testPSK(109)
	oldPSKs, oldTicket, oldCookie := cfg.psks, ticketKey, cookieKey
	oldBucket, oldCache := udpGlobalBucket, nonceCache
	oldMux := cfg.muxOn
	cfg.muxOn = true
	defer func() { cfg.muxOn = oldMux }()
	cfg.psks = [][]byte{psk}
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	nonceCache = &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	defer func() {
		cfg.psks, ticketKey, cookieKey = oldPSKs, oldTicket, oldCookie
		udpGlobalBucket, nonceCache = oldBucket, oldCache
	}()

	server := &captureWriter{}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54332}
	sid := make([]byte, 16)
	for i := range sid {
		sid[i] = byte(0x80 + i)
	}
	hello := makeTestHelloSeed(psk, transportUDP,
		modeUDPMux, commonPadMin, 0x61)
	target := []byte{}
	pkt := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 0, target, commonHelloMin, nil)

	// Global bucket empty: the RETRY is not sent.
	udpGlobalBucket = &tokenBucket{
		tokens: 0, last: time.Now(), rate: 1, burst: 0}
	handleUDPHello(server, addr, pkt)
	if server.count() != 0 {
		t.Fatal("RETRY sent past the global bucket")
	}
	nonceCache.mu.Lock()
	bound := len(nonceCache.m)
	nonceCache.mu.Unlock()
	if bound != 0 {
		t.Fatal("unsent RETRY left a nonce binding")
	}

	udpGlobalBucket = nil
	handleUDPHello(server, addr, pkt)
	if server.count() != 1 {
		t.Fatal("hello after unsent RETRY earned no RETRY")
	}
}

// The version log fires only for a complete tag-valid
// hello on another version, not for arbitrary bytes.
func TestGenuineVersionMismatch(t *testing.T) {
	psk := testPSK(113)
	oldPSKs := cfg.psks
	cfg.psks = [][]byte{psk}
	defer func() { cfg.psks = oldPSKs }()

	hello := makeTestHello(psk, transportUDP, modeUDPMux, commonPadMin)
	if genuineVersionMismatch(hello, transportUDP) {
		t.Fatal("current-version hello counted as mismatch")
	}
	old := append([]byte{}, hello...)
	old[0] = wireVer - 1
	// Re-tag as the old peer would have.
	helloC := old[:len(old)-16]
	copy(old[len(old)-16:],
		hmacSHA256(psk, []byte("specter-v4 client-hello"), helloC)[:16])
	if !genuineVersionMismatch(old, transportUDP) {
		t.Fatal("tag-valid old-version hello not recognized")
	}
	garbage := append([]byte{}, old...)
	garbage[len(garbage)-1] ^= 1
	if genuineVersionMismatch(garbage, transportUDP) {
		t.Fatal("garbage counted as a version mismatch")
	}
	if genuineVersionMismatch(old, transportTCP) {
		t.Fatal("transport mismatch counted as version mismatch")
	}
}

// A relative psk_file resolves through the same
// symlink and ".." components as the config path, not
// through their lexical cleaning: the decoy beside the
// lexical directory is never loaded.
func TestRelativePSKFileThroughSymlinkDotDot(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	inner := filepath.Join(real, "inner")
	decoyDir := filepath.Join(base, "decoy")
	for _, d := range []string{real, inner, decoyDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Config lives in real/, reached as link/../config
	// where link points at real/inner, so the kernel
	// resolves the config directory to real/. Lexical
	// cleaning would resolve it to base/.
	if err := os.Symlink(inner, filepath.Join(base, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	writeConfig(t, real, "specter-server.json",
		`{"psk_file":"psk.txt"}`, 0o600)
	if err := os.WriteFile(filepath.Join(real, "psk.txt"),
		[]byte(testPSKHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	decoy := strings.Repeat("ef", 32)
	if err := os.WriteFile(filepath.Join(base, "psk.txt"),
		[]byte(decoy+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := base + "/link/../specter-server.json"
	c, err := parseTestConfig(t, path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.psks) != 1 ||
		!bytes.Equal(c.psks[0], mustHex(testPSKHex)) {
		t.Fatal("relative psk_file loaded the lexical decoy")
	}
}

// Explicit config and PSK file paths get the same
// owner and ancestor checks as auto-discovered ones: a
// planted file in a writable directory is refused
// however it was named.
func TestExplicitPathsTrustChecked(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`"}`, 0o600)
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("explicit config in writable directory accepted")
	}
	pskPath := filepath.Join(dir, "psk.txt")
	if err := os.WriteFile(pskPath,
		[]byte(testPSKHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, "", []string{t.TempDir()},
		map[string]string{"SPECTER_PSK_FILE": pskPath}); err == nil {
		t.Fatal("explicit PSK file in writable directory accepted")
	}
	// A foreign-owned explicit config is refused when
	// the test can plant one.
	if os.Geteuid() == 0 {
		priv := t.TempDir()
		if err := os.Chmod(priv, 0o700); err != nil {
			t.Fatal(err)
		}
		planted := writeConfig(t, priv, "specter-server.json",
			`{"psk":"`+testPSKHex+`"}`, 0o600)
		if err := os.Chown(planted, 1000, 1000); err == nil {
			if _, err := parseTestConfig(t, planted, nil, nil); err == nil {
				t.Fatal("foreign-owned explicit config accepted")
			}
		}
	}
}

// A whitespace-only -config is an error, never a
// silent fall back to auto-discovery.
func TestWhitespaceConfigPathRefused(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, defaultConfigName,
		`{"psk":"`+testPSKHex+`"}`, 0o600)
	if _, err := parseTestConfig(t, " ", []string{dir}, nil); err == nil {
		t.Fatal("whitespace -config fell back to discovery")
	}
}

// An explicitly empty -config is fatal; only an unset
// flag auto-discovers.
func TestExplicitEmptyConfigRefused(t *testing.T) {
	for _, args := range [][]string{
		{}, {"-config", "x"},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		v := fs.String("config", "", "")
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		if _, err := explicitConfigPath(fs, *v); err != nil {
			t.Fatalf("args %v refused: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"-config", ""}, {"-config="},
		{"-config", "x", "-config", ""},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		v := fs.String("config", "", "")
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		if _, err := explicitConfigPath(fs, *v); err == nil {
			t.Fatalf("args %v accepted", args)
		}
	}
}

// Duplicate PSKs are refused from every source: a
// repeated key masks rotation and multiplies trial
// work per hello.
func TestDuplicatePSKRefused(t *testing.T) {
	upper := strings.ToUpper(testPSKHex)
	env := map[string]string{
		"SPECTER_PSK": testPSKHex + "," + upper}
	if _, err := parseTestConfig(t, "", nil, env); err == nil {
		t.Fatal("duplicate env PSK accepted")
	}
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`,`+upper+`"}`, 0o600)
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("duplicate config PSK accepted")
	}
	other := strings.Repeat("cd", 32)
	env = map[string]string{
		"SPECTER_PSK": testPSKHex + "," + other}
	c, err := parseTestConfig(t, "", nil, env)
	if err != nil || len(c.psks) != 2 {
		t.Fatalf("distinct PSKs: %v %d", err, len(c.psks))
	}
}

// Duplicate keys nested inside an overridden invalid
// value are still refused.
func TestNestedDuplicateKeysRefused(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"object": `{"psk":"` + testPSKHex + `","mux":{"a":1,"a":2}}`,
		"array":  `{"psk":"` + testPSKHex + `","mux":[{"a":1,"a":2}]}`,
	} {
		p := writeConfig(t, dir, "specter-server.json", body, 0o600)
		env := map[string]string{"SPECTER_MUX": "on"}
		if _, err := parseTestConfig(t, p, nil, env); err == nil {
			t.Fatalf("%s: nested duplicate key accepted", name)
		}
	}
}

// Migration never expands the config past the size the
// next start accepts.
func TestMigrationDoesNotExpandPastLimit(t *testing.T) {
	dir := t.TempDir()
	body := `{"psk":"` + strings.Repeat("a", 65400) + `"}`
	if len(body) > configMaxBytes {
		t.Fatalf("fixture %d bytes over limit", len(body))
	}
	p := writeConfig(t, dir, "specter-server.json", body, 0o600)
	env := map[string]string{"SPECTER_PSK": testPSKHex}
	if _, err := parseTestConfig(t, p, nil, env); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != body {
		t.Fatal("migration expanded the config past the limit")
	}
	if _, err := parseTestConfig(t, p, nil, env); err != nil {
		t.Fatalf("config bricked for the next start: %v", err)
	}
}

// A hardlinked config is not migration-rewritten: the
// rename would leave the old contents, PSK included,
// behind under the other link.
func TestHardlinkedConfigNotMigrated(t *testing.T) {
	dir := t.TempDir()
	body := `{"psk":"` + testPSKHex + `"}`
	p := writeConfig(t, dir, "specter-server.json", body, 0o600)
	other := filepath.Join(dir, "other.json")
	if err := os.Link(p, other); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if _, err := parseTestConfig(t, p, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{p, other} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != body {
			t.Fatalf("hardlinked config %s was rewritten: %s", path, b)
		}
	}
}

// An unverifiable filesystem is reported as such, not
// as a mode problem chmod could fix.
func TestOverlayfsAccessProblemMessage(t *testing.T) {
	old := fileFSType
	t.Cleanup(func() { fileFSType = old })
	fileFSType = func(*os.File) (int64, error) {
		return 0x794c7630, nil // overlayfs
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "specter-server.json")
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	problem := accessProblem("config file", p, 0o600, 0o022, 0o2, f)
	if !strings.Contains(problem, "cannot be verified") ||
		strings.Contains(problem, "chmod") {
		t.Fatalf("overlayfs problem misreported: %s", problem)
	}
}

// EOPNOTSUPP from the NFSv4 ACL interface fails closed
// on filesystems that can carry an NFSv4 ACL.
func TestNFS4EOPNOTSUPPFailsClosedOnCephLustre(t *testing.T) {
	for _, typ := range []int64{0x00C36400, 0x0BD00BD0} {
		if !nfs4PresentVerdict(syscall.EOPNOTSUPP, typ) {
			t.Fatalf("EOPNOTSUPP on %#x counted as absent", typ)
		}
	}
	if nfs4PresentVerdict(syscall.EOPNOTSUPP, 0x01021994) {
		t.Fatal("EOPNOTSUPP on tmpfs counted as present")
	}
	if nfs4PresentVerdict(syscall.ENODATA, 0x00C36400) {
		t.Fatal("ENODATA on CephFS counted as present")
	}
}

// The migration rename is bound to the held parent
// directory: swapping the parent pathname during the
// rewrite cannot redirect it into another directory.
func TestMigrationRenameHeldParent(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	other := filepath.Join(base, "other")
	for _, d := range []string{real, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	realCfg := filepath.Join(real, "specter-server.json")
	otherCfg := filepath.Join(other, "specter-server.json")
	if err := os.WriteFile(realCfg, []byte(`{"psk":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherCfg, []byte(`{"psk":"y"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	fi, err := os.Stat(realCfg)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := identityOf(fi)
	if !ok {
		t.Skip("file identity unavailable")
	}
	verify := func() bool {
		// Swap the parent pathname to the other
		// directory after the temp file is written.
		os.Remove(link)
		_ = os.Symlink(other, link)
		return true
	}
	path := filepath.Join(link, "specter-server.json")
	if err := rewriteConfigFile(path,
		[]byte(`{"psk":"secret"}`), 0o600, id, nil,
		verify); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(realCfg); string(b) != `{"psk":"secret"}` {
		t.Fatalf("held parent config not rewritten: %s", b)
	}
	if b, _ := os.ReadFile(otherCfg); string(b) != `{"psk":"y"}` {
		t.Fatalf("rename redirected into swapped parent: %s", b)
	}
}

// The age-protected retransmission head is attempted on
// a tick whose burst budget a supply of due packets
// ahead of it has already spent.
func TestProtectedHeadSurvivesTickBurstBreak(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.conn = &captureWriter{}
	s.helloTime = time.Now()
	s.lastSeen = time.Now()
	s.lastActivity.Store(time.Now().UnixNano())
	if s.retxWaiting == nil {
		s.retxWaiting = map[uint64]bool{}
	}
	if s.retxWaitingAge == nil {
		s.retxWaitingAge = map[uint64]int{}
	}
	// Due droppable supply ahead of the protected head,
	// each large enough to spend the small burst budget.
	for seq := uint64(10); seq < 14; seq++ {
		laneRetxPkt(s, seq, 128, true)
		s.retxWaiting[seq] = true
		s.retxWaitingOrder = append(s.retxWaitingOrder, seq)
	}
	protected := laneRetxPkt(s, 20, 1280, true)
	s.retxWaiting[20] = true
	s.retxWaitingAge[20] = retxAgeProtectUnits
	s.retxWaitingOrder = append(s.retxWaitingOrder, 20)
	s.cwnd = 16384
	s.estRate = 1000
	s.srtt = time.Second
	s.tick()
	if protected.retries == 0 {
		t.Fatal("protected head delayed by the tick burst break")
	}
}

// The hello seq field alone selects the form: a seal
// that does not match its seq field is dropped with no
// trial fallback to the other form, an invalid cookie
// beside a valid ticket is ignored on the ticket path,
// and an invalid cookie without a ticket is dropped
// with no RETRY.
func TestUDPHelloSeqFieldSelectsForm(t *testing.T) {
	psk := testPSK(77)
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

	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"),
		Port: 54321}
	target := []byte{}
	total := commonHelloMin + 10
	helloWithTicket := func(seed byte) []byte {
		hello := makeTestHelloSeed(psk, transportUDP,
			modeUDPMux, commonPadMin, seed)
		helloC := hello[:len(hello)-16]
		copy(helloC[55:79], makeTicket(psk,
			netip.MustParseAddr("127.0.0.1"), modeUDPMux))
		tag := hmacSHA256(psk,
			[]byte("specter-v4 client-hello"), helloC)[:16]
		return append(append([]byte{}, helloC...), tag...)
	}
	sidFor := func(seed byte) []byte {
		sid := make([]byte, 16)
		for i := range sid {
			sid[i] = seed + byte(i)
		}
		return sid
	}
	sessionFor := func(sid []byte) *udpSession {
		udpMu.Lock()
		defer udpMu.Unlock()
		return udpSessions[string(sid)]
	}
	flipSeq := func(pkt, hello []byte, seq byte) []byte {
		out := append([]byte{}, pkt...)
		out[len(hello)+24] = seq
		return out
	}

	// Seq field 1 on a seq-0 seal, valid ticket: dropped.
	w := &captureWriter{}
	hello := helloWithTicket(0x21)
	sid := sidFor(0xa0)
	pkt := buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 0, target, total, nil)
	handleUDPHello(w, addr, flipSeq(pkt, hello, 1))
	if w.count() != 0 || sessionFor(sid) != nil {
		t.Fatal("seq-1 field on seq-0 seal was accepted")
	}

	// Seq field 0 on a seq-1 seal with a valid cookie:
	// dropped.
	w = &captureWriter{}
	hello = makeTestHelloSeed(psk, transportUDP,
		modeUDPMux, commonPadMin, 0x31)
	sid = sidFor(0xb0)
	expiry, cookie := makeCookie(psk,
		netip.MustParseAddr("127.0.0.1"), addr.Port,
		hello[7:23], hello[23:55], sid, modeUDPMux, target)
	tail := make([]byte, 0, 36)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], expiry)
	tail = append(tail, eb[:]...)
	tail = append(tail, cookie...)
	pkt = buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 1, target, total, tail)
	handleUDPHello(w, addr, flipSeq(pkt, hello, 0))
	if w.count() != 0 || sessionFor(sid) != nil {
		t.Fatal("seq-0 field on seq-1 seal was accepted")
	}

	// Invalid cookie, no ticket: dropped, no RETRY.
	w = &captureWriter{}
	hello = makeTestHelloSeed(psk, transportUDP,
		modeUDPMux, commonPadMin, 0x41)
	sid = sidFor(0xc0)
	pkt = buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 1, target, total, make([]byte, 36))
	handleUDPHello(w, addr, pkt)
	if w.count() != 0 || sessionFor(sid) != nil {
		t.Fatal("invalid cookie without ticket was answered")
	}

	// Invalid cookie beside a valid ticket: the ticket
	// path proceeds, unvalidated by the cookie.
	w = &captureWriter{}
	hello = helloWithTicket(0x51)
	sid = sidFor(0xd0)
	pkt = buildUDPHelloPkt(t, psk, hello, sid,
		modeUDPMux, 1, target, total, make([]byte, 36))
	handleUDPHello(w, addr, pkt)
	s := sessionFor(sid)
	if s == nil {
		t.Fatal("valid ticket with invalid cookie dropped")
	}
	if s.cookieValid || s.validated {
		t.Fatal("invalid cookie validated the peer")
	}
	// udp-mux: the ticket early-accepts, but the early
	// dial effect is udp-stream only.
	if !s.earlyAccept || s.canDialEarly {
		t.Fatal("valid ticket did not early-accept")
	}
	s.close()
	select {
	case <-s.runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("session actor did not exit")
	}
}
