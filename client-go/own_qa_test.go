package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// sealServerRecord seals one record as the server would:
// direction 1 in the associated data.
func sealServerRecord(aeadKey, iv []byte, seq uint64,
	typ byte, data []byte) []byte {
	pt := []byte{typ, byte(len(data) >> 8), byte(len(data))}
	pt = append(pt, data...)
	body := mustAEAD(aeadKey).Seal(nil, nonceFor(iv, seq), pt,
		adFor(transportTCP, modeSingle, 1, 0, seq, nil))
	out := make([]byte, 2)
	binary.BigEndian.PutUint16(out, uint16(len(body)))
	return append(out, body...)
}

func singleWithKeys(fsKey, fsIV []byte) (*singleConn, net.Conn) {
	client, server := net.Pipe()
	s := &singleConn{
		conn: client,
		br:   bufio.NewReader(client),
		ks: &keySet{
			s2c:   mustAEAD(fsKey),
			s2cIV: fsIV,
		},
		deadline: time.Now().Add(5 * time.Second),
	}
	return s, server
}

// TCP single mode has no early server-to-client data: a
// DATA record sealed under the early keys is rejected,
// never buffered for delivery after STATUS, while an FS
// STATUS record is accepted.
func TestSingleRejectsEarlyServerData(t *testing.T) {
	fsKey := make([]byte, 32)
	earlyKey := make([]byte, 32)
	for i := range fsKey {
		fsKey[i] = byte(i + 1)
		earlyKey[i] = byte(i + 101)
	}
	iv := make([]byte, 12)

	s, server := singleWithKeys(fsKey, iv)
	go func() {
		_, _ = server.Write(sealServerRecord(
			earlyKey, iv, 0, recData, []byte("early")))
	}()
	if _, _, err := s.readRecord(); err == nil {
		t.Fatal("early-sealed DATA record was accepted")
	}
	_ = s.conn.Close()
	_ = server.Close()

	s, server = singleWithKeys(fsKey, iv)
	go func() {
		_, _ = server.Write(sealServerRecord(
			fsKey, iv, 0, recStatus, []byte{0}))
	}()
	typ, data, err := s.readRecord()
	if err != nil || typ != recStatus || len(data) != 1 {
		t.Fatalf("FS STATUS: typ %d data %q err %v",
			typ, data, err)
	}
	_ = s.conn.Close()
	_ = server.Close()
}

// Every present file value is validated as written, so an
// invalid value an environment override would mask is
// still fatal, and explicit zero/empty forms are invalid
// where null means unset.
func TestValidateConfigFileValuesMaskedInvalid(t *testing.T) {
	invalid := []string{
		`{"port":"43117"}`,
		`{"port":0}`,
		`{"transport":""}`,
		`{"transport":"sctp"}`,
		`{"mux":"sometimes"}`,
		`{"mux_trunks":0}`,
		`{"idle_timeout_sec":180.5}`,
		`{"udp_mbps":"400"}`,
		`{"socks_listen":"::1:1080"}`,
		`{"socks_listen":"127.0.0.1:http"}`,
		`{"socks_listen":":1080"}`,
		`{"server_ip":"fe80::1%eth0"}`,
		`{"server":"bad host"}`,
		`{"psk":"abcd"}`,
		`{"socks_user":"u"}`,
		`{"early_reply":1}`,
	}
	for _, content := range invalid {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(
			[]byte(content), &fields); err != nil {
			t.Fatal(err)
		}
		if err := validateConfigFileValues(fields); err == nil {
			t.Fatalf("%s validated, want refusal", content)
		}
	}
	valid := []string{
		`{"port":null,"transport":null,"mux":"auto"}`,
		`{"server":"203.0.113.10","psk":"` +
			strings.Repeat("ab", 32) + `"}`,
		`{"server":"REPLACE_ME","psk":"REPLACE_WITH_X"}`,
		`{"socks_listen":"[::1]:1080","server_ip":"::1"}`,
		`{"socks_user":"","socks_pass":""}`,
	}
	for _, content := range valid {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(
			[]byte(content), &fields); err != nil {
			t.Fatal(err)
		}
		if err := validateConfigFileValues(fields); err != nil {
			t.Fatalf("%s refused: %v", content, err)
		}
	}
}

func TestParseClientArgs(t *testing.T) {
	if path, explicit, err := parseClientArgs(
		[]string{"--", "-config.json"}); err != nil ||
		!explicit || path != "-config.json" {
		t.Fatalf("dash path: %q %v %v", path, explicit, err)
	}
	for _, args := range [][]string{
		{"a.json", "b.json"},
		{"--bogus"},
		{""},
	} {
		if _, _, err := parseClientArgs(args); err == nil {
			t.Fatalf("args %q accepted", args)
		}
	}
	// The usage line's own form works: a version or
	// help flag beside one config path, in either
	// order, is that command. After "--" the flag
	// spelling is a literal path, and the bare words
	// beside a path are an extra argument, not a
	// command.
	for args, want := range map[string]string{
		"--version":               "version",
		"version":                 "version",
		"config.json --version":   "version",
		"--version config.json":   "version",
		"config.json -version":    "version",
		"config.json --help":      "help",
		"--help config.json":      "help",
		"help":                    "help",
		"config.json":             "",
		"-- --version":            "",
		"config.json version":     "",
		"config.json --bogus":     "",
		"--version --help":        "",
		"a.json b.json --version": "",
	} {
		if got := clientCommand(
			strings.Fields(args)); got != want {
			t.Errorf("clientCommand(%q) = %q, want %q",
				args, got, want)
		}
	}
}

// The dummy config carries only the keys a first run
// needs, with the shared mux value, so either client can
// read what the other wrote.
func TestDummyConfigContent(t *testing.T) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(dummyConfigContent(),
		&fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 5 || string(fields["mux"]) != `"auto"` {
		t.Fatalf("dummy fields %v", fields)
	}
	if err := validateConfigFileValues(fields); err != nil {
		t.Fatalf("dummy config invalid: %v", err)
	}
}

// A hardlinked config is broadly accessible: the other
// name sits in a directory the walk never judged.
func TestHardlinkedConfigBroad(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix hard link semantics")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(path); err != nil ||
		broad {
		t.Fatalf("single-link config: broad %v err %v",
			broad, err)
	}
	if err := os.Link(path,
		filepath.Join(dir, "other.json")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if broad, err := configBroadlyAccessible(path); err != nil ||
		!broad {
		t.Fatalf("hardlinked config: broad %v err %v",
			broad, err)
	}
}
