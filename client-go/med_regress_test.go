package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Single-mode record shape is validated on read: an
// unknown type, a FIN carrying payload, an oversized
// RST payload, and a STATUS that is not one byte are
// refused instead of ignored.
func TestSingleRecordShapeValidation(t *testing.T) {
	setupPSK(t)
	key := bytes.Repeat([]byte{0x42}, 32)
	iv := bytes.Repeat([]byte{0x24}, 12)
	seal := func(typ byte, data []byte) []byte {
		pt := []byte{typ, byte(len(data) >> 8), byte(len(data))}
		pt = append(pt, data...)
		body := mustAEAD(key).Seal(nil, nonceFor(iv, 0), pt,
			adFor(transportTCP, modeSingle, 1, 0, 0, nil))
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(body)))
		return append(hdr[:], body...)
	}
	read := func(wire []byte) (byte, []byte, error) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		s := &singleConn{
			conn:     client,
			br:       bufio.NewReader(bytes.NewReader(wire)),
			ks:       &keySet{s2c: mustAEAD(key), s2cIV: iv},
			deadline: time.Now().Add(time.Minute),
		}
		s.touch()
		return s.readRecord()
	}
	for _, tc := range []struct {
		name string
		typ  byte
		data []byte
	}{
		{"unknown type", 0x7f, nil},
		{"FIN payload", recFIN, []byte{1}},
		{"RST payload", recRST, []byte{1, 2}},
		{"STATUS length", recStatus, []byte{0, 0}},
		{"STATUS empty", recStatus, nil},
	} {
		if _, _, err := read(seal(tc.typ, tc.data)); err == nil {
			t.Errorf("%s accepted", tc.name)
		}
	}
	for _, tc := range []struct {
		name string
		typ  byte
		data []byte
	}{
		{"FIN empty", recFIN, nil},
		{"RST one byte", recRST, []byte{1}},
		{"STATUS one byte", recStatus, []byte{0}},
		{"DATA", recData, []byte("x")},
		{"UDPDG", recUDPDG, []byte{1, 2, 3}},
	} {
		typ, data, err := read(seal(tc.typ, tc.data))
		if err != nil || typ != tc.typ || !bytes.Equal(data, tc.data) {
			t.Errorf("%s: typ=%d data=%v err=%v",
				tc.name, typ, data, err)
		}
	}
}

// A datagram arriving before STATUS is held and
// delivered when the handler registers, bounded so a
// flood before STATUS cannot grow without limit.
func TestSinglePreStatusDGBuffered(t *testing.T) {
	s := &singleConn{}
	if err := s.bufferPreStatusDG([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if err := s.bufferPreStatusDG([]byte{4, 5}); err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	s.setDGHandler(func(dg []byte) {
		got = append(got, append([]byte(nil), dg...))
	})
	if len(got) != 2 || !bytes.Equal(got[0], []byte{1, 2, 3}) ||
		!bytes.Equal(got[1], []byte{4, 5}) {
		t.Fatalf("buffered datagrams delivered as %v", got)
	}
	// With a handler registered, delivery is direct.
	if err := s.bufferPreStatusDG([]byte{6}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("direct datagram not delivered: %v", got)
	}
	// The pre-registration buffer is bounded.
	s2 := &singleConn{}
	for i := 0; i < 256; i++ {
		if err := s2.bufferPreStatusDG([]byte{1}); err != nil {
			t.Fatalf("datagram %d below cap: %v", i, err)
		}
	}
	if err := s2.bufferPreStatusDG([]byte{1}); err == nil {
		t.Fatal("pre-STATUS datagram cap not enforced")
	}
}

// The reply tag verifies before the version is judged:
// a forged reply with a bad version and a bad tag gets
// the tag verdict, and only a correctly tagged reply
// reaches the version check.
func TestVerifyReplyVersionAfterTag(t *testing.T) {
	setupPSK(t)
	h, err := makeHello(transportTCP, modeSingle)
	if err != nil {
		t.Fatal(err)
	}
	defer h.discard()
	privS := make([]byte, 32)
	_, _ = rand.Read(privS)
	ephS, err := curve25519.X25519(privS, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	reply := []byte{wireVer + 1}
	reply = append(reply, ephS...)
	reply = append(reply, make([]byte, 24)...)
	reply = append(reply, 1)
	masked := uint16(200) ^ binary.BigEndian.Uint16(ephS[0:2])
	reply = append(reply, byte(masked>>8), byte(masked))

	forged := append(append([]byte(nil), reply...),
		make([]byte, 16)...)
	if _, _, err := h.verifyReply(forged, nil); err == nil ||
		!strings.Contains(err.Error(), "tag") {
		t.Fatalf("forged bad-version reply err = %v, want tag verdict", err)
	}
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 server-hello"))
	mac.Write(h.helloC)
	mac.Write(reply)
	tagged := append(append([]byte(nil), reply...),
		mac.Sum(nil)[:16]...)
	if _, _, err := h.verifyReply(tagged, nil); err == nil ||
		!strings.Contains(err.Error(), "version") {
		t.Fatalf("tagged bad-version reply err = %v, want version verdict", err)
	}
}

// The ticket cache key names the effective dial target:
// changing server_ip under the same server name is a
// different cache entry, so a ticket is never presented
// to a different server than the one that issued it.
func TestTicketKeyIncludesServerIP(t *testing.T) {
	setupTicketCache(t)
	cfg.Server = "example.com"
	cfg.ServerIP = "192.0.2.1"
	k1 := ticketKey(transportTCP, modeSingle)
	if !strings.Contains(k1, "192.0.2.1") {
		t.Fatalf("ticket key %q does not name server_ip", k1)
	}
	cfg.ServerIP = "192.0.2.2"
	if k2 := ticketKey(transportTCP, modeSingle); k2 == k1 {
		t.Fatalf("ticket key unchanged across server_ip: %q", k2)
	}
	cfg.ServerIP = ""
	if k3 := ticketKey(transportTCP, modeSingle); !strings.Contains(
		k3, "example.com") {
		t.Fatalf("ticket key %q does not name server", k3)
	}
}

// The dummy config's documentation-range server is an
// unset placeholder: a real PSK from the environment
// must not turn it into a dial target. A real
// server_ip beside the placeholder is complete.
func TestDummyServerIsUnset(t *testing.T) {
	var dummy map[string]any
	if err := json.Unmarshal(dummyConfigContent(), &dummy); err != nil {
		t.Fatal(err)
	}
	server, _ := dummy["server"].(string)
	if !serverUnset(server) {
		t.Fatalf("dummy server %q not treated as unset", server)
	}
	realPSK := strings.Repeat("ab", 32)
	if !configMissing(server, "", realPSK) {
		t.Fatal("dummy server with env PSK considered complete")
	}
	if configMissing(server, "192.0.2.1", realPSK) {
		t.Fatal("placeholder server with server_ip considered missing")
	}
	if configMissing("192.0.2.1", "", realPSK) {
		t.Fatal("real server and PSK considered missing")
	}
	if !configMissing("192.0.2.1", "", "REPLACE_WITH_64_HEX") {
		t.Fatal("placeholder PSK considered complete")
	}
	// Editing only the PSK leaves the server missing,
	// and editing only the server leaves the PSK
	// missing; the message names the one still unset.
	if s, p := configMissingParts(server, "", realPSK); !s || p {
		t.Fatalf("edited PSK parts = %v/%v, want true/false", s, p)
	}
	if s, p := configMissingParts("192.0.2.1", "",
		"REPLACE_WITH_64_HEX"); s || !p {
		t.Fatalf("edited server parts = %v/%v, want false/true", s, p)
	}
}

// The default config sits beside the resolved
// executable, not beside a link that launched it: a
// symlinked executable reads the config beside its
// target, matching the Python client's realpath rule.
func TestDefaultConfigPathSymlinkedExe(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	linkDir := filepath.Join(base, "link")
	for _, dir := range []string{realDir, linkDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(realDir, "specter-client")
	if err := os.WriteFile(exe, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(linkDir, "specter-client")
	if err := os.Symlink(exe, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	resolvedDir, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := defaultConfigPath(link),
		filepath.Join(resolvedDir, "config.json"); got != want {
		t.Fatalf("linked exe config %q, want %q", got, want)
	}
	if got, want := defaultConfigPath(exe),
		filepath.Join(resolvedDir, "config.json"); got != want {
		t.Fatalf("real exe config %q, want %q", got, want)
	}
	if got := defaultConfigPath(""); got != "config.json" {
		t.Fatalf("empty exe config %q, want config.json", got)
	}
}

// Migration refuses a config owned by someone other
// than the effective user instead of replacing it with
// a differently-owned file.
func TestMigrateConfigOwnerPreserved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix ownership")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a differently-owned config")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	content := []byte(`{"server":"192.0.2.1","psk":"` +
		strings.Repeat("ab", 32) + `"}` + "\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 1000, 1000); err != nil {
		t.Skipf("chown unavailable: %v", err)
	}
	migrated, err := migrateConfigFile(path, content)
	if migrated || err == nil ||
		!strings.Contains(err.Error(), "owner") {
		t.Fatalf("migrate differently-owned config: migrated=%v err=%v",
			migrated, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, content) {
		t.Fatalf("config changed by refused migration: %q %v", data, err)
	}
}

// A hardlinked ticket cache is not replaced: the old
// tickets would survive at the other name. The save
// stays dirty and the failure is latched for reporting
// until the extra link is removed and a save lands.
func TestTicketHardlinkedCacheRefused(t *testing.T) {
	setupTicketCache(t)
	t.Cleanup(func() {
		ticketMu.Lock()
		ticketPersistWarned = false
		ticketMu.Unlock()
	})
	if err := os.WriteFile(ticketFile(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(ticketFile()), "other.json")
	if err := os.Link(ticketFile(), other); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	saveTicket(freshTicket(0x21), 1, 2)
	ticketMu.Lock()
	dirty, warned := ticketDirty, ticketPersistWarned
	ticketMu.Unlock()
	if !dirty {
		t.Fatal("dirty flag cleared after hardlinked cache refusal")
	}
	if !warned {
		t.Fatal("persistence failure not latched for reporting")
	}
	for _, path := range []string{ticketFile(), other} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "{}" {
			t.Fatalf("hardlinked cache %s changed: %q %v",
				path, data, err)
		}
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	saveTicket(freshTicket(0x22), 1, 3)
	ticketMu.Lock()
	dirty, warned = ticketDirty, ticketPersistWarned
	ticketMu.Unlock()
	if dirty || warned {
		t.Fatalf("after recovery dirty=%v warned=%v, want both clear",
			dirty, warned)
	}
	m := readTicketFile(t)
	if m[ticketKey(1, 2)] == "" || m[ticketKey(1, 3)] == "" {
		t.Fatalf("cache after recovery holds %v, want both tickets", m)
	}
}

// Only the outstanding PING's PONG echo is an RTT
// sample: an unsolicited PONG, and a repeat of the
// genuine echo, leave the estimate untouched.
func TestPongTimingNeedsOutstandingPing(t *testing.T) {
	tr := &muxTrunk{streams: map[uint32]*muxStream{}}
	pong := func(stamp int64) {
		var d [8]byte
		binary.BigEndian.PutUint64(d[:], uint64(stamp))
		if !tr.handleFrame(muxFrame(0, muxPONG, 0, d[:])) {
			t.Fatal("well-formed PONG closed the trunk")
		}
	}
	now := time.Now().UnixNano()
	pong(now - int64(time.Second))
	if tr.lastRTT() != 0 {
		t.Fatalf("unsolicited PONG set RTT %v", tr.lastRTT())
	}
	tr.pingOutstanding.Store(now - int64(10*time.Millisecond))
	pong(now - int64(10*time.Millisecond))
	if tr.lastRTT() <= 0 {
		t.Fatal("outstanding PONG echo set no RTT")
	}
	first := tr.lastRTT()
	pong(now - int64(time.Second))
	if tr.lastRTT() != first {
		t.Fatalf("repeated PONG moved RTT %v -> %v",
			first, tr.lastRTT())
	}
}
