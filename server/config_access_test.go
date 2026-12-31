package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A config boolean accepts a JSON boolean or the exact
// environment spelling as a string, and nothing padded or
// quoted inside the string: migration rewrites the value
// as a clean boolean, so a sloppy spelling must be an
// error instead of silently becoming one.
func TestOnOffStrictSpelling(t *testing.T) {
	for raw, want := range map[string]bool{
		`true`: true, `false`: false,
		`"on"`: true, `"off"`: false,
		`"ON"`: true, `"Off"`: false,
	} {
		var v onOff
		if err := json.Unmarshal([]byte(raw), &v); err != nil ||
			bool(v) != want {
			t.Errorf("onOff %s = %v %v, want %v",
				raw, v, err, want)
		}
	}
	for _, raw := range []string{
		`"true"`, `"false"`, `" on "`, `"on "`,
		`"\"on\""`, `"yes"`, `1`, `0`, `null`, `""`,
	} {
		var v onOff
		if err := json.Unmarshal([]byte(raw), &v); err == nil {
			t.Errorf("onOff %s accepted as %v", raw, v)
		}
	}
	// The environment spelling migrates to a JSON boolean.
	var v onOff
	if err := json.Unmarshal([]byte(`"off"`), &v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(&v)
	if err != nil || string(out) != "false" {
		t.Fatalf("migrated boolean %s %v", out, err)
	}
}

// A numeric config value accepts a JSON number or the
// exact number spelling as a string, and nothing padded,
// quoted inside the string, or otherwise normalized by a
// permissive parser: migration rewrites the value as a
// clean number, so a sloppy spelling must be an error
// instead of silently becoming one.
func TestFlexNumericStrictSpelling(t *testing.T) {
	for raw, want := range map[string]int{
		`60`: 60, `"60"`: 60, `0`: 0, `-5`: -5,
	} {
		var v flexInt
		if err := json.Unmarshal([]byte(raw), &v); err != nil ||
			int(v) != want {
			t.Errorf("flexInt %s = %v %v, want %v",
				raw, v, err, want)
		}
	}
	for _, raw := range []string{
		`" 60"`, `"60 "`, `" 43117 "`, `"\"60\""`,
		`"+60"`, `"060"`, `"60.0"`, `60.0`, `6e1`,
		`""`, `"6_0"`, `"0x3c"`, `true`, `null`,
	} {
		var v flexInt
		if err := json.Unmarshal([]byte(raw), &v); err == nil {
			t.Errorf("flexInt %s accepted as %v", raw, v)
		}
	}
	for raw, want := range map[string]float64{
		`400`: 400, `"400"`: 400, `123.5`: 123.5,
		`"123.5"`: 123.5, `"1e3"`: 1000, `0`: 0,
	} {
		var v flexFloat
		if err := json.Unmarshal([]byte(raw), &v); err != nil ||
			float64(v) != want {
			t.Errorf("flexFloat %s = %v %v, want %v",
				raw, v, err, want)
		}
	}
	for _, raw := range []string{
		`" 400"`, `"400 "`, `" 43117 "`, `"\"400\""`,
		`"+400"`, `"0400"`, `".5"`, `"400."`, `"NaN"`,
		`"Inf"`, `"-Inf"`, `"4_00"`, `"0x10"`, `""`,
		`true`, `null`,
	} {
		var v flexFloat
		if err := json.Unmarshal([]byte(raw), &v); err == nil {
			t.Errorf("flexFloat %s accepted as %v", raw, v)
		}
	}
	// The exact numeric string migrates to a JSON number.
	var v flexFloat
	if err := json.Unmarshal([]byte(`"250"`), &v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(&v)
	if err != nil || string(out) != "250" {
		t.Fatalf("migrated number %s %v", out, err)
	}
}

// A padded numeric value is fatal when effective and the
// file is left untouched; under an environment override
// migration preserves it verbatim, never as the clean
// number, so it stays fatal once the override goes away.
func TestConfigPaddedNumericNotLaundered(t *testing.T) {
	dir := t.TempDir()
	body := `{"psk":"` + testPSKHex + `","udp_mbps":" 250 "}`
	p := writeConfig(t, dir, "specter-server.json", body, 0o600)
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("padded numeric config value accepted")
	}
	if b, _ := os.ReadFile(p); string(b) != body {
		t.Fatalf("invalid config was rewritten: %s", b)
	}
	env := map[string]string{"SPECTER_UDP_MBPS": "300"}
	c, err := parseTestConfig(t, p, nil, env)
	if err != nil {
		t.Fatal(err)
	}
	if c.udpMbps != 300 {
		t.Fatalf("environment override not applied: %v", c.udpMbps)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"udp_mbps": " 250 "`) {
		t.Fatalf("migration laundered padded value: %s", b)
	}
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("preserved padded value accepted without override")
	}
}

// An auto-discovered config reached through a link inside
// a replaceable directory is refused even when the
// lexical parent and the final target chain are private:
// whoever can replace the intermediate link repoints the
// config.
func TestCheckAutoConfigLinkParentReplaceable(t *testing.T) {
	// Pin the mapped filesystem class: ancestors above
	// the temp tree may sit on an unverifiable
	// filesystem (overlayfs root) and refuse for that
	// reason instead of the mode bits under test.
	oldFSType := fileFSType
	t.Cleanup(func() { fileFSType = oldFSType })
	fileFSType = func(*os.File) (int64, error) {
		return 0x01021994, nil // tmpfs
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(real, "specter-server.json")
	if err := os.WriteFile(config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	mid := filepath.Join(base, "mid")
	if err := os.Mkdir(mid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real,
		filepath.Join(mid, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	entry := filepath.Join(base, "specter-server.json")
	if err := os.Symlink(
		filepath.Join(mid, "link", "specter-server.json"),
		entry); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAutoConfig(entry); err != nil {
		t.Fatalf("private link parent refused: %v", err)
	}
	if err := os.Chmod(mid, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAutoConfig(entry); err == nil {
		t.Fatal("replaceable link parent accepted")
	}
	if err := os.Chmod(mid, 0o700); err != nil {
		t.Fatal(err)
	}
	// A group-writable ancestor of the target is refused
	// the same way.
	if err := os.Chmod(real, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAutoConfig(entry); err == nil {
		t.Fatal("group-writable target parent accepted")
	}
}

// A malformed POSIX ACL record fails closed: an absent
// record grants nothing, but a present empty, truncated,
// unknown-tag, repeated-singleton or out-of-rwx record
// is not a clearance.
func TestACLGrantsBytesMalformed(t *testing.T) {
	mk := func(entries ...[2]uint16) []byte {
		buf := []byte{2, 0, 0, 0}
		for _, e := range entries {
			buf = append(buf, byte(e[0]), byte(e[0]>>8),
				byte(e[1]), byte(e[1]>>8), 0, 0, 0, 0)
		}
		return buf
	}
	if aclGrantsBytes(nil, 0o7) {
		t.Fatal("absent ACL counted as a grant")
	}
	for name, buf := range map[string][]byte{
		"empty":          {},
		"sentinel":       {0},
		"truncated":      {2, 0, 0, 0, 1, 0},
		"unknown tag":    mk([2]uint16{0x40, 0}),
		"repeated mask":  mk([2]uint16{0x10, 0}, [2]uint16{0x10, 0o7}),
		"repeated other": mk([2]uint16{0x20, 0}, [2]uint16{0x20, 0o4}),
		"perm outside":   mk([2]uint16{0x01, 0o10}),
	} {
		if !aclGrantsBytes(buf, 0o7) {
			t.Errorf("%s ACL did not fail closed", name)
		}
	}
}

// A migration temp file moved to another name before the
// rename is refused and emptied by descriptor, so its
// content does not survive wherever it went, and no
// orphan temp file is left in the config directory. A
// rewrite that fails while preserving the ACL likewise
// removes its temp file.
func TestRewriteMovedTempScrubbedNoOrphan(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "specter-server.json")
	if err := os.WriteFile(p, []byte(`{"psk":"x"}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := identityOf(fi)
	if !ok {
		t.Skip("file identity unavailable")
	}
	moved := filepath.Join(dir, "moved.tmp")
	verify := func() bool {
		matches, _ := filepath.Glob(
			filepath.Join(dir, ".specter-server.json.tmp-*"))
		if len(matches) == 1 {
			_ = os.Rename(matches[0], moved)
		}
		return true
	}
	if err := rewriteConfigFile(p,
		[]byte(`{"psk":"secret"}`), 0o600, id, nil,
		verify); err == nil {
		t.Fatal("moved temp file was published")
	}
	if st, err := os.Stat(moved); err != nil ||
		st.Size() != 0 {
		t.Fatalf("moved temp not emptied: %v %v", st, err)
	}
	if err := rewriteConfigFile(p,
		[]byte(`{"psk":"secret"}`), 0o600, id,
		[]byte{0}, nil); err == nil {
		t.Fatal("unapplicable ACL was preserved")
	}
	matches, _ := filepath.Glob(
		filepath.Join(dir, ".specter-server.json.tmp-*"))
	if len(matches) != 0 {
		t.Fatalf("orphan temp files left: %v", matches)
	}
	data, err := os.ReadFile(p)
	if err != nil || string(data) != `{"psk":"x"}` {
		t.Fatalf("original config changed: %q %v", data, err)
	}
}

// A FIFO at a directory path refuses the directory check
// instead of blocking its open until a writer appears.
func TestCheckDirFIFORefused(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if _, writable := checkDir(fifo); !writable {
		t.Fatal("FIFO directory check did not fail closed")
	}
}
