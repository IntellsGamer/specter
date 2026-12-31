package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func writeConfig(t *testing.T, dir, name, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile mode is subject to umask; force the exact mode.
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func parseTestConfig(t *testing.T, path string, searchDirs []string, env map[string]string) (config, error) {
	t.Helper()
	oldPort, oldIP := listenPort, listenIP
	defer func() { listenPort, listenIP = oldPort, oldIP }()
	// Ancestors above the temp tree may sit on an
	// unverifiable filesystem (overlayfs root), which
	// the trust checks refuse; pin the mapped class so
	// these tests exercise config handling, not the
	// host filesystem.
	oldFSType := fileFSType
	defer func() { fileFSType = oldFSType }()
	fileFSType = func(*os.File) (int64, error) {
		return 0x01021994, nil // tmpfs
	}
	// Test temp directories can be group-writable
	// under a permissive umask; the trust checks
	// refuse those, so privatize the directories a
	// test hands over at exactly that default mode.
	// A directory a test deliberately widened further
	// keeps its mode and its refusal.
	privatize := func(dir string) {
		if fi, err := os.Stat(dir); err == nil &&
			fi.IsDir() && fi.Mode().Perm() == 0o770 {
			_ = os.Chmod(dir, 0o700)
		}
	}
	if path != "" {
		privatize(lexicalDir(path))
	}
	for _, dir := range searchDirs {
		privatize(dir)
	}
	return parseConfigInternal(path, searchDirs, envMap(env))
}

const testPSKHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func TestConfigFileValuesAndEnvPrecedence(t *testing.T) {
	dir := t.TempDir()
	body := `{
  "psk": "` + testPSKHex + `",
  "listen": "127.0.0.1:44001",
  "transport": "udp",
  "mux": false,
  "block_private": "off",
  "log": "debug",
  "stats_sec": 60,
  "udp_cc": "aimd",
  "udp_mbps": 123.5,
  "udp_global_mbps": 0
}`
	p := writeConfig(t, dir, "specter-server.json", body, 0o600)
	c, err := parseTestConfig(t, p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.psks) != 1 || hex.EncodeToString(c.psks[0]) != testPSKHex ||
		c.listen != "127.0.0.1:44001" || c.transport != "udp" || c.muxOn ||
		c.blockPrivate || c.logLevel != logDebug || c.statsEvery != 60*time.Second ||
		c.udpCCDelay || c.udpMbps != 123.5 || c.udpGlobalMbps != 0 {
		t.Fatalf("config file values not applied: %+v", c)
	}

	// Every environment variable overrides its file key.
	envPSK := strings.Repeat("ab", 32)
	env := map[string]string{
		"SPECTER_PSK":             envPSK,
		"SPECTER_LISTEN":          ":44002",
		"SPECTER_TRANSPORT":       "tcp",
		"SPECTER_MUX":             "on",
		"SPECTER_BLOCK_PRIVATE":   "on",
		"SPECTER_LOG":             "error",
		"SPECTER_STATS_SEC":       "30",
		"SPECTER_UDP_CC":          "delay",
		"SPECTER_UDP_MBPS":        "999",
		"SPECTER_UDP_GLOBAL_MBPS": "2000",
	}
	c, err = parseTestConfig(t, p, nil, env)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(c.psks[0]) != envPSK || c.listen != ":44002" ||
		c.transport != "tcp" || !c.muxOn || !c.blockPrivate ||
		c.logLevel != logError || c.statsEvery != 30*time.Second ||
		!c.udpCCDelay || c.udpMbps != 999 || c.udpGlobalMbps != 2000 {
		t.Fatalf("environment did not override file: %+v", c)
	}
}

func TestConfigMigrationFillsDefaultsOnce(t *testing.T) {
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`","transport":"udp","mux":"off","udp_mbps":"250"}`, 0o640)
	c, err := parseTestConfig(t, p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.transport != "udp" || c.muxOn || c.udpMbps != 250 ||
		c.listen != ":43117" || !c.blockPrivate || c.logLevel != logWarn ||
		c.statsEvery != 300*time.Second || !c.udpCCDelay || c.udpGlobalMbps != 1600 {
		t.Fatalf("migrated config values wrong: %+v", c)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("rewritten config is not JSON: %v", err)
	}
	for _, k := range []string{"psk", "psk_file", "listen", "transport", "mux",
		"block_private", "log", "stats_sec", "udp_cc", "udp_mbps", "udp_global_mbps"} {
		if _, ok := raw[k]; !ok {
			t.Fatalf("rewritten config missing key %s: %s", k, b)
		}
	}
	if string(raw["mux"]) != "false" || string(raw["transport"]) != `"udp"` ||
		string(raw["udp_mbps"]) != "250" || string(raw["psk"]) != `"`+testPSKHex+`"` {
		t.Fatalf("migration did not preserve values: %s", b)
	}
	if !strings.Contains(string(b), "\n  \"listen\": \":43117\"") {
		t.Fatalf("rewritten config is not pretty JSON: %s", b)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("migration changed mode to %o", fi.Mode().Perm())
	}

	// A complete file is left untouched on later loads.
	old := time.Unix(1700000000, 0)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, p, nil, nil); err != nil {
		t.Fatal(err)
	}
	fi, err = os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(old) {
		t.Fatal("complete config file was rewritten again")
	}
	b2, _ := os.ReadFile(p)
	if string(b2) != string(b) {
		t.Fatal("complete config file content changed on reload")
	}
}

func TestConfigMigrationThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	target := writeConfig(t, dir, "real.json", `{"psk":"`+testPSKHex+`"}`, 0o600)
	link := filepath.Join(dir, defaultConfigName)
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := parseTestConfig(t, link, nil, nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("migration replaced the symlink with a regular file")
	}
	b, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"listen": ":43117"`) {
		t.Fatalf("symlink target was not migrated: %s", b)
	}
}

func TestConfigStrictAndErrors(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"unknown key":   `{"psk":"` + testPSKHex + `","bogus":1}`,
		"trailing data": `{"psk":"` + testPSKHex + `"} {}`,
		"bad type":      `{"psk":"` + testPSKHex + `","mux":"maybe"}`,
		"bad stats":     `{"psk":"` + testPSKHex + `","stats_sec":1}`,
		"bad transport": `{"psk":"` + testPSKHex + `","transport":"sctp"}`,
		"both psk keys": `{"psk":"` + testPSKHex + `","psk_file":"psk.txt"}`,
		"not an object": `["psk"]`,
		"empty file":    ``,
	}
	for name, body := range cases {
		p := writeConfig(t, dir, "specter-server.json", body, 0o600)
		if _, err := parseTestConfig(t, p, nil, nil); err == nil {
			t.Fatalf("%s: config accepted", name)
		}
		if b, _ := os.ReadFile(p); string(b) != body {
			t.Fatalf("%s: invalid config was rewritten: %s", name, b)
		}
	}
	// An explicit path that does not exist is an error.
	if _, err := parseTestConfig(t, filepath.Join(dir, "missing.json"), nil, nil); err == nil {
		t.Fatal("missing explicit config accepted")
	}
	// Both environment PSK sources remain an error even with a file.
	p := writeConfig(t, dir, "specter-server.json", `{"psk":"`+testPSKHex+`"}`, 0o600)
	env := map[string]string{"SPECTER_PSK": testPSKHex, "SPECTER_PSK_FILE": "x"}
	if _, err := parseTestConfig(t, p, nil, env); err == nil {
		t.Fatal("both environment PSK sources accepted")
	}
}

func TestConfigDiscoveryAndNoCreate(t *testing.T) {
	// Ancestors above the temp tree may sit on an
	// unverifiable filesystem (overlayfs root), which
	// auto-discovery refuses; pin the mapped class so
	// this test exercises discovery, not the host fs.
	oldFSType := fileFSType
	t.Cleanup(func() { fileFSType = oldFSType })
	fileFSType = func(*os.File) (int64, error) {
		return 0x01021994, nil // tmpfs
	}
	binDir := t.TempDir()
	cwdDir := t.TempDir()
	for _, d := range []string{binDir, cwdDir} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// No file anywhere and no environment PSK: error, and no file
	// is created unasked.
	if _, err := parseTestConfig(t, "", []string{binDir, cwdDir}, nil); err == nil {
		t.Fatal("missing PSK accepted")
	}
	for _, d := range []string{binDir, cwdDir} {
		if _, err := os.Stat(filepath.Join(d, defaultConfigName)); !os.IsNotExist(err) {
			t.Fatalf("config file created unasked in %s", d)
		}
	}

	// Working-directory file is found; beside-binary wins over it.
	writeConfig(t, cwdDir, defaultConfigName,
		`{"psk":"`+testPSKHex+`","transport":"udp"}`, 0o600)
	c, err := parseTestConfig(t, "", []string{binDir, cwdDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.transport != "udp" {
		t.Fatalf("cwd config not used: %+v", c)
	}
	writeConfig(t, binDir, defaultConfigName,
		`{"psk":"`+testPSKHex+`","transport":"tcp"}`, 0o600)
	c, err = parseTestConfig(t, "", []string{binDir, cwdDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.transport != "tcp" {
		t.Fatalf("beside-binary config did not win: %+v", c)
	}
}

func TestConfigPSKFileRelativeAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "psk.txt"), []byte(testPSKHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := writeConfig(t, dir, "specter-server.json", `{"psk_file":"psk.txt"}`, 0o600)
	c, err := parseTestConfig(t, p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(c.psks[0]) != testPSKHex {
		t.Fatal("relative psk_file not resolved beside the config file")
	}
	// Environment PSK overrides the file psk_file without a
	// both-set error.
	envPSK := strings.Repeat("cd", 32)
	c, err = parseTestConfig(t, p, nil, map[string]string{"SPECTER_PSK": envPSK})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(c.psks[0]) != envPSK {
		t.Fatal("environment PSK did not override config psk_file")
	}
}

func TestConfigDefaultsWithoutFile(t *testing.T) {
	dir := t.TempDir()
	c, err := parseTestConfig(t, "", []string{dir},
		map[string]string{"SPECTER_PSK": testPSKHex})
	if err != nil {
		t.Fatal(err)
	}
	if c.listen != ":43117" || c.transport != "both" || !c.muxOn ||
		!c.blockPrivate || c.logLevel != logWarn ||
		c.statsEvery != 300*time.Second || !c.udpCCDelay ||
		c.udpMbps != 400 || c.udpGlobalMbps != 1600 {
		t.Fatalf("defaults changed: %+v", c)
	}
}

// Auto-discovery looks beside the resolved binary, not
// beside a symlink that launched it.
func TestResolvedExeDirSymlink(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	linkDir := filepath.Join(base, "link")
	for _, dir := range []string{realDir, linkDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(realDir, "specter-server")
	if err := os.WriteFile(exe, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(linkDir, "specter-server")
	if err := os.Symlink(exe, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	resolvedDir, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := resolvedExeDir(link); got != resolvedDir {
		t.Fatalf("linked exe dir %q, want %q", got, resolvedDir)
	}
}
