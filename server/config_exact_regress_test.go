package main

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Server enum values are exact-spelling, case aside:
// padding is invalid in the file and the environment,
// never trimmed into a value the operator did not
// write.
func TestServerEnumNoTrim(t *testing.T) {
	str := func(s string) *string { return &s }
	for key, fc := range map[string]*fileConfig{
		"transport": {Transport: str(" udp")},
		"log":       {Log: str("warn ")},
		"udp_cc":    {UDPCC: str(" delay")},
	} {
		if fileValueValid(key, fc) {
			t.Fatalf("padded %s classified valid", key)
		}
	}
	if _, ok := parseLogLevel(" warn"); ok {
		t.Fatal("padded log level accepted")
	}
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`","transport":"udp"}`,
		0o600)
	if _, err := parseTestConfig(t, p, nil,
		map[string]string{
			"SPECTER_TRANSPORT": " udp",
		}); err == nil {
		t.Fatal("padded environment transport accepted")
	}
	if _, err := parseTestConfig(t, p, nil,
		map[string]string{
			"SPECTER_MUX": " on",
		}); err == nil {
		t.Fatal("padded environment mux accepted")
	}
}

// A psk_file path is clean and untrimmed: padding is
// part of the path, whitespace-only and control
// characters are invalid, and the padded file is the
// one opened, not its trimmed decoy.
func TestPSKFileCleanNoTrim(t *testing.T) {
	str := func(s string) *string { return &s }
	for _, s := range []string{"", "psk.txt",
		" psk.txt "} {
		if !fileValueValid("psk_file",
			&fileConfig{PSKFile: str(s)}) {
			t.Fatalf("psk_file %q classified invalid", s)
		}
	}
	for _, s := range []string{" ", "psk\x00.txt",
		"psk\n.txt", "psk\x7f.txt"} {
		if fileValueValid("psk_file",
			&fileConfig{PSKFile: str(s)}) {
			t.Fatalf("psk_file %q classified valid", s)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	padded := filepath.Join(dir, " psk.txt ")
	if err := os.WriteFile(padded,
		[]byte(testPSKHex), 0o600); err != nil {
		t.Fatal(err)
	}
	decoy := strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(dir,
		"psk.txt"), []byte(decoy), 0o600); err != nil {
		t.Fatal(err)
	}
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk_file":" psk.txt "}`, 0o600)
	c, err := parseTestConfig(t, p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.psks) != 1 ||
		hex.EncodeToString(c.psks[0]) != testPSKHex {
		t.Fatal("padded psk_file was trimmed to the decoy")
	}
}

// An all-zero PSK is an invalid present value for
// classification, not a well-formed key that merely
// fails later.
func TestZeroPSKClassification(t *testing.T) {
	zero := strings.Repeat("00", 32)
	fc := &fileConfig{PSK: &zero}
	if fileValueValid("psk", fc) {
		t.Fatal("all-zero PSK classified valid")
	}
	mixed := testPSKHex + "," + zero
	fc.PSK = &mixed
	if fileValueValid("psk", fc) {
		t.Fatal("PSK list carrying an all-zero key " +
			"classified valid")
	}
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+zero+`","listen":":43117"}`,
		0o600)
	// Overridden by the environment, the zero key is
	// preserved verbatim by migration instead of being
	// carried as a valid value.
	if _, err := parseTestConfig(t, p, nil,
		map[string]string{
			"SPECTER_PSK": testPSKHex,
		}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), zero) {
		t.Fatalf("zero PSK not preserved: %s", data)
	}
}

// An incomplete POSIX ACL record fails closed: a
// record missing an entry every such ACL carries, or
// a mask beside a named entry, is malformed.
func TestPOSIXACLIncompleteFailsClosed(t *testing.T) {
	build := func(entries ...[3]uint32) []byte {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, 2)
		for _, e := range entries {
			var raw [8]byte
			binary.LittleEndian.PutUint16(raw[0:],
				uint16(e[0]))
			binary.LittleEndian.PutUint16(raw[2:],
				uint16(e[1]))
			binary.LittleEndian.PutUint32(raw[4:],
				e[2])
			buf = append(buf, raw[:]...)
		}
		return buf
	}
	for name, buf := range map[string][]byte{
		"empty record": build(),
		"missing owner": build(
			[3]uint32{0x04, 0, 0},
			[3]uint32{0x20, 0, 0}),
		"missing group": build(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x20, 0, 0}),
		"missing other": build(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0, 0}),
		"named without mask": build(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x02, 0, 1002},
			[3]uint32{0x04, 0, 0},
			[3]uint32{0x20, 0, 0}),
	} {
		if !aclGrantsBytes(buf, 0o7) {
			t.Fatalf("%s did not fail closed", name)
		}
	}
	complete := build(
		[3]uint32{0x01, 0o7, 0},
		[3]uint32{0x04, 0, 0},
		[3]uint32{0x20, 0, 0})
	if aclGrantsBytes(complete, 0o7) {
		t.Fatal("complete owner-only ACL flagged")
	}
}

// A dangling executable symlink has no discovery
// directory: falling back to the link's directory
// would redirect auto-discovery into the directory
// the resolution exists to avoid.
func TestResolvedExeDirDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "specter-server")
	if err := os.Symlink(filepath.Join(dir, "gone"),
		link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got := resolvedExeDir(link); got != "" {
		t.Fatalf("dangling exe link dir %q, want empty",
			got)
	}
	if _, err := defaultConfigSearchDirsFrom(link,
		nil); err == nil {
		t.Fatal("dangling exe link produced a search dir")
	}
}

// A config path spelled with a trailing slash, and a
// symlink whose target is spelled that way, name a
// directory in kernel resolution and must not resolve
// to the regular file they point at. A link to a
// directory spelled with one still resolves through
// it.
func TestResolveTrailingSlashRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCheckedSymlinks(path); err != nil {
		t.Fatalf("plain config path refused: %v", err)
	}
	for _, p := range []string{path + "/", path + "/."} {
		if _, err := resolveCheckedSymlinks(p); err == nil {
			t.Fatalf("trailing-slash path %q accepted", p)
		}
	}
	for _, tc := range []struct{ name, target string }{
		{"slash-link", path + "/"},
		{"dot-link", path + "/."},
		{"rel-link", "config.json/"},
	} {
		link := filepath.Join(dir, tc.name)
		if err := os.Symlink(tc.target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, err := resolveCheckedSymlinks(link); err == nil {
			t.Fatalf("symlink %s to %q accepted",
				tc.name, tc.target)
		}
	}
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink(dir+"/", dirLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := resolveCheckedSymlinks(
		filepath.Join(dirLink, "config.json")); err != nil {
		t.Fatalf("directory link with trailing slash refused: %v",
			err)
	}
}
