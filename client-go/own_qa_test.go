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
		`{"server":"REPLACE_ME","psk":"REPLACE_WITH_64_HEX_CHARS"}`,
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

// A hop that climbs above the share root and names
// another share is refused before that share's root is
// opened, in relative, rooted and subdirectory
// spellings, on the same terms as an absolute hop
// naming another share. Re-entering the same share
// through the hop stays allowed.
func TestTraversalHopShareEscapeRefused(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		links map[string]string
	}{
		{
			"relative at share root",
			`\\server\share\link\config.json`,
			map[string]string{
				`\\server\share\link`: `..\othershare\config.json`,
			},
		},
		{
			"rooted at share root",
			`\\server\share\link\config.json`,
			map[string]string{
				`\\server\share\link`: `\..\othershare\config.json`,
			},
		},
		{
			"relative from subdirectory",
			`\\server\share\dir\link\config.json`,
			map[string]string{
				`\\server\share\dir\link`: `..\..\othershare\config.json`,
			},
		},
		{
			"rooted from subdirectory",
			`\\server\share\dir\link\config.json`,
			map[string]string{
				`\\server\share\dir\link`: `\..\othershare\config.json`,
			},
		},
		{
			"literal sibling share",
			`\\?\UNC\server\share\link\config.json`,
			map[string]string{
				`\\?\UNC\server\share\link`: `..\share.\config.json`,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := &fakeWinFS{dirs: map[string]bool{},
				links: c.links}
			if _, err := traverseWindowsPath(c.path,
				`C:\`, true, fs.ops()); err == nil {
				t.Fatalf("hop share escape %s passed",
					c.path)
			}
			for _, root := range fs.roots {
				if strings.Contains(
					strings.ToLower(root),
					"othershare") ||
					strings.Contains(root, `share.\`) {
					t.Fatalf("walk opened root %q", root)
				}
			}
			for _, opened := range fs.opened {
				if strings.Contains(
					strings.ToLower(opened),
					"othershare") {
					t.Fatalf("walk opened %q", opened)
				}
			}
		})
	}

	// Same-share re-entry through a hop, relative and
	// rooted, resolves inside the share.
	for _, target := range []string{
		`..\share\real\config.json`,
		`\..\SHARE\real\config.json`,
	} {
		fs := &fakeWinFS{
			dirs: map[string]bool{},
			links: map[string]string{
				`\\server\share\link`: target,
			},
		}
		res, err := traverseWindowsPath(
			`\\server\share\link`, `C:\`, true, fs.ops())
		if err != nil {
			t.Fatalf("same-share re-entry %q: %v",
				target, err)
		}
		if !strings.HasSuffix(
			strings.ToLower(res.resolved),
			`\share\real\config.json`) {
			t.Fatalf("same-share re-entry %q resolved %q",
				target, res.resolved)
		}
	}
}

// A whitespace-only SOCKS credential is a set
// credential in the file and in the environment alike;
// only a truly empty environment value is the
// set-but-empty error, and other settings keep the
// whitespace-only spelling as that error.
func TestSocksWhitespaceCredentialParity(t *testing.T) {
	for _, name := range []string{
		"SPECTER_SOCKS_USER", "SPECTER_SOCKS_PASS",
	} {
		if specterEnvSetButEmpty(name, " ") ||
			specterEnvSetButEmpty(name, "  x ") {
			t.Fatalf("%s whitespace credential read empty",
				name)
		}
		if !specterEnvSetButEmpty(name, "") {
			t.Fatalf("%s empty value not the empty error",
				name)
		}
	}
	if !specterEnvSetButEmpty("SPECTER_SERVER", " ") {
		t.Fatal("whitespace-only server not the empty error")
	}
	fields := map[string]json.RawMessage{
		"socks_user": json.RawMessage(`" "`),
		"socks_pass": json.RawMessage(`" "`),
	}
	if err := validateConfigFileValues(fields); err != nil {
		t.Fatalf("space-only file credentials refused: %v",
			err)
	}
	if err := validateSocksCredentials(" ", " "); err != nil {
		t.Fatalf("space-only credentials refused: %v", err)
	}
}
