package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Argument values, environment names, and config key
// names carrying a credential or a chunk of one never
// echo into errors or warnings; only known keys are
// named.
func TestSecretEchoArgsEnvKeys(t *testing.T) {
	secret := strings.Repeat("0123456789abcdef", 4)
	chunk := secret[:16]
	for _, args := range [][]string{
		{"-" + secret},
		{"--" + chunk},
		{"-version=" + secret},
		{"-config"},
		{secret},
		{"-config", "x.json", secret},
	} {
		var out bytes.Buffer
		_, _, _, err := parseServerFlags(args, &out)
		if err == nil {
			t.Errorf("args %q accepted", args)
		}
		if strings.Contains(out.String(), chunk) ||
			(err != nil &&
				strings.Contains(err.Error(), chunk)) {
			t.Errorf("args %q echoed secret: %q %v",
				args, out.String(), err)
		}
	}
	var out bytes.Buffer
	if _, _, help, err := parseServerFlags(
		[]string{"-h"}, &out); err != nil || !help ||
		!strings.Contains(out.String(), "-config") {
		t.Fatalf("help: help=%v err=%v out=%q",
			help, err, out.String())
	}
	if path, version, _, err := parseServerFlags(
		[]string{"-config", "x.json", "-version"},
		&out); err != nil || path != "x.json" ||
		!version {
		t.Fatalf("valid flags: %q %v %v",
			path, version, err)
	}

	for _, name := range unknownSpecterEnv([]string{
		"SPECTER_" + secret + "=x",
		"SPECTER_PSK_" + secret + "=x",
		"SPECTER_" + chunk + "=x",
		"SPECTER_DEADBEEF=x",
		"SPECTER_" + strings.ToUpper(secret) + "=x",
		"SPECTER_TYPO_NAME=x",
	}) {
		if strings.Contains(name, chunk) ||
			strings.Contains(name,
				strings.ToUpper(chunk)) ||
			name == "SPECTER_DEADBEEF" {
			t.Errorf("unknown env echoed %q", name)
		}
	}
	found := false
	for _, name := range unknownSpecterEnv(
		[]string{"SPECTER_TYPO_NAME=x"}) {
		found = found || name == "SPECTER_TYPO_NAME"
	}
	if !found {
		t.Fatal("plain typo name not warned about")
	}

	if got := safeKeyName("abcdefghijklmnop"); got != "(redacted)" {
		t.Fatalf("split chunk key echoed: %q", got)
	}
	dir := t.TempDir()
	for _, body := range []string{
		`{"abcdefghijklmnop":1}`,
		`{"abcdefghijklmnop":1,"abcdefghijklmnop":2}`,
		`{"listen":{"abcdefghijklmnop":1,` +
			`"abcdefghijklmnop":2}}`,
	} {
		path := writeConfig(t, dir,
			"specter-server.json", body, 0o600)
		if _, err := parseTestConfig(t, path, nil,
			nil); err == nil ||
			strings.Contains(err.Error(),
				"abcdefghijklmnop") {
			t.Fatalf("body %s error echoes chunk: %v",
				body, err)
		}
	}
}

// captureConfigLog runs parseTestConfig with the log
// captured, for warning assertions.
func captureConfigLog(t *testing.T, path string,
	searchDirs []string,
	env map[string]string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	_, err := parseTestConfig(t, path, searchDirs, env)
	log.SetOutput(old)
	return buf.String(), err
}

// A config psk_file made inert by an environment PSK
// source is judged on the effective file's access
// verdict without its contents being read: readable
// refuses auto-discovery and warns explicitly, trust
// failures refuse either way, and a value naming no
// verifiable path is never silently inert.
func TestOverriddenPSKFileAccessVerdict(t *testing.T) {
	env := map[string]string{"SPECTER_PSK": testPSKHex}
	setup := func(t *testing.T, body string,
		pskMode os.FileMode) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "psk.txt")
		if err := os.WriteFile(p,
			[]byte(testPSKHex), pskMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, pskMode); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, dir, "specter-server.json",
			body, 0o600)
		return dir
	}
	auto := func(t *testing.T, dir string) (string, error) {
		t.Helper()
		return captureConfigLog(t, "",
			[]string{dir}, env)
	}
	explicit := func(t *testing.T,
		dir string) (string, error) {
		t.Helper()
		return captureConfigLog(t,
			filepath.Join(dir, "specter-server.json"),
			nil, env)
	}

	// Readable named file: auto refuses, explicit warns.
	dir := setup(t, `{"psk_file":"psk.txt"}`, 0o644)
	if _, err := auto(t, dir); err == nil {
		t.Fatal("readable overridden psk_file accepted auto")
	}
	if out, err := explicit(t, dir); err != nil ||
		!strings.Contains(out, "PSK file") ||
		!strings.Contains(out, "accessible") {
		t.Fatalf("readable overridden psk_file explicit: err=%v out=%q",
			err, out)
	}
	// Private named file: both start, no access warning.
	dir = setup(t, `{"psk_file":"psk.txt"}`, 0o600)
	for _, run := range []func(*testing.T, string) (string, error){
		auto, explicit} {
		if out, err := run(t, dir); err != nil ||
			strings.Contains(out, "accessible") {
			t.Fatalf("private overridden psk_file: err=%v out=%q",
				err, out)
		}
	}
	// Writable named file: refused either way, as the
	// effective file is.
	dir = setup(t, `{"psk_file":"psk.txt"}`, 0o666)
	if _, err := auto(t, dir); err == nil {
		t.Fatal("writable overridden psk_file accepted auto")
	}
	if _, err := explicit(t, dir); err == nil {
		t.Fatal("writable overridden psk_file accepted explicit")
	}
	// Missing named file holds no secret: both start.
	dir = setup(t, `{"psk_file":"missing.txt"}`, 0o600)
	if _, err := auto(t, dir); err != nil {
		t.Fatalf("missing overridden psk_file auto: %v", err)
	}
	if _, err := explicit(t, dir); err != nil {
		t.Fatalf("missing overridden psk_file explicit: %v", err)
	}
	// Wrapped spelling naming a readable file, and a
	// private one.
	dir = setup(t, `{"psk_file":["psk.txt"]}`, 0o644)
	if _, err := auto(t, dir); err == nil {
		t.Fatal("wrapped readable psk_file accepted auto")
	}
	if out, err := explicit(t, dir); err != nil ||
		!strings.Contains(out, "accessible") {
		t.Fatalf("wrapped readable psk_file explicit: err=%v out=%q",
			err, out)
	}
	dir = setup(t, `{"psk_file":{"file":"psk.txt"}}`, 0o600)
	if _, err := auto(t, dir); err != nil {
		t.Fatalf("wrapped private psk_file auto: %v", err)
	}
	if _, err := explicit(t, dir); err != nil {
		t.Fatalf("wrapped private psk_file explicit: %v", err)
	}
	// Values naming no verifiable path: auto refuses,
	// explicit warns, neither echoes the value.
	for _, body := range []string{
		`{"psk_file":12345}`,
		`{"psk_file":[12345]}`,
		"{\"psk_file\":\"psk\\n.txt\"}",
		`{"psk_file":"bad\ud800path"}`,
	} {
		dir = setup(t, body, 0o644)
		if _, err := auto(t, dir); err == nil {
			t.Fatalf("unverifiable psk_file %s accepted auto",
				body)
		}
		if out, err := explicit(t, dir); err != nil ||
			!strings.Contains(out,
				"cannot be verified") {
			t.Fatalf("unverifiable psk_file %s explicit: err=%v out=%q",
				body, err, out)
		}
	}
	// A symlink to a readable file is judged by its
	// target; a symlink to a private file starts.
	dir = setup(t, `{"psk_file":"link.txt"}`, 0o644)
	if err := os.Symlink(filepath.Join(dir, "psk.txt"),
		filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := auto(t, dir); err == nil {
		t.Fatal("symlink to readable psk_file accepted auto")
	}
	if out, err := explicit(t, dir); err != nil ||
		!strings.Contains(out, "accessible") {
		t.Fatalf("symlink to readable psk_file explicit: err=%v out=%q",
			err, out)
	}
	if err := os.Chmod(filepath.Join(dir, "psk.txt"),
		0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auto(t, dir); err != nil {
		t.Fatalf("symlink to private psk_file auto: %v", err)
	}
	// An ACL read grant on a private-mode file counts
	// on the same tiers, where the filesystem carries
	// POSIX ACLs.
	dir = setup(t, `{"psk_file":"psk.txt"}`, 0o600)
	acl := make([]byte, 4)
	binary.LittleEndian.PutUint32(acl, 2)
	entry := func(tag, perm uint16, id uint32) {
		var e [8]byte
		binary.LittleEndian.PutUint16(e[0:], tag)
		binary.LittleEndian.PutUint16(e[2:], perm)
		binary.LittleEndian.PutUint32(e[4:], id)
		acl = append(acl, e[:]...)
	}
	entry(0x01, 0o6, 0)
	entry(0x02, 0o4, 424242)
	entry(0x04, 0, 0)
	entry(0x10, 0, 0)
	entry(0x20, 0, 0)
	f, err := os.Open(filepath.Join(dir, "psk.txt"))
	if err != nil {
		t.Fatal(err)
	}
	aclErr := unix.Fsetxattr(int(f.Fd()),
		"system.posix_acl_access", acl, 0)
	f.Close()
	if aclErr == nil {
		if _, err := auto(t, dir); err == nil {
			t.Fatal("ACL-readable overridden psk_file accepted auto")
		}
		if out, err := explicit(t, dir); err != nil ||
			!strings.Contains(out, "accessible") {
			t.Fatalf("ACL-readable overridden psk_file explicit: err=%v out=%q",
				err, out)
		}
	}
	// A foreign-owned named file is refused either
	// way, where ownership can be changed.
	dir = setup(t, `{"psk_file":"psk.txt"}`, 0o600)
	if os.Geteuid() != 424242 {
		if err := os.Chown(
			filepath.Join(dir, "psk.txt"),
			424242, -1); err == nil {
			if _, err := auto(t, dir); err == nil {
				t.Fatal("foreign-owned overridden psk_file accepted auto")
			}
			if _, err := explicit(t, dir); err == nil {
				t.Fatal("foreign-owned overridden psk_file accepted explicit")
			}
		}
	}
	// A named file on a filesystem whose ACLs cannot
	// be verified fails closed either way. The class
	// is pinned by file name so the config itself
	// stays on a mapped class.
	dir = setup(t, `{"psk_file":"pskfile.txt"}`, 0o600)
	if err := os.Rename(filepath.Join(dir, "psk.txt"),
		filepath.Join(dir, "pskfile.txt")); err != nil {
		t.Fatal(err)
	}
	oldFSType := fileFSType
	defer func() { fileFSType = oldFSType }()
	fileFSType = func(f *os.File) (int64, error) {
		if strings.Contains(f.Name(), "pskfile") {
			return 0x12345678, nil
		}
		return 0x01021994, nil
	}
	for _, tc := range []struct {
		path string
		dirs []string
	}{
		{"", []string{dir}},
		{filepath.Join(dir, "specter-server.json"), nil},
	} {
		if _, err := parseConfigInternal(tc.path,
			tc.dirs, envMap(env)); err == nil {
			t.Fatalf("unverifiable-FS overridden psk_file accepted: path=%q",
				tc.path)
		}
	}
}

// Wrapped, split, whitespace-encoded, container-
// structured, and wrong-key secret material in a
// readable config refuses auto-discovery and warns
// explicitly, even under an environment override;
// placeholder and empty shapes stay exempt.
func TestWrappedSecretReadableGates(t *testing.T) {
	env := map[string]string{
		"SPECTER_PSK":       testPSKHex,
		"SPECTER_LISTEN":    ":43117",
		"SPECTER_TRANSPORT": "tcp",
		"SPECTER_UDP_MBPS":  "400",
	}
	secretBodies := []string{
		`{"psk":{"abcdefghijklmnop":"",` +
			`"qrstuvwxyzabcdef":"",` +
			`"ghijklmnopabcdef":"",` +
			`"stuvwxyzabcdefgh":""}}`,
		`{"psk":"` + strings.Repeat(` \t`, 32) + `"}`,
		`{"psk":[[],[],[]]}`,
		`{"psk":{"a":[],"b":[]}}`,
		`{"psk":[[["REPLACE_WITH_64_HEX_CHARS"]]]}`,
		`{"psk":["REPLACE_WITH_64_HEX_CHARS",` +
			`"REPLACE_WITH_64_HEX_CHARS",` +
			`"REPLACE_WITH_64_HEX_CHARS"]}`,
		`{"psk":"REPLACE_WITH_64_HEX_CHARS,` +
			`REPLACE_WITH_64_HEX_CHARS,` +
			`REPLACE_WITH_64_HEX_CHARS"}`,
		`{"psk":"REPLACE_WITH_64_HEX_CHARS",` +
			`"listen":"` + testPSKHex + `"}`,
		`{"transport":["abcdefghijklmnop",` +
			`"qrstuvwxyzabcdef"]}`,
		`{"listen":"abcdefghijklmnop",` +
			`"transport":"qrstuvwxyzabcdef"}`,
		`{"udp_mbps":12345678901234567890}`,
	}
	for _, body := range secretBodies {
		dir := t.TempDir()
		writeConfig(t, dir, "specter-server.json",
			body, 0o644)
		if _, err := captureConfigLog(t, "",
			[]string{dir}, env); err == nil {
			t.Errorf("secret body %s accepted readable auto",
				body)
		}
		out, err := captureConfigLog(t,
			filepath.Join(dir, "specter-server.json"),
			nil, env)
		if err != nil {
			t.Errorf("secret body %s explicit: %v",
				body, err)
		}
		if !strings.Contains(out, "contains a PSK") {
			t.Errorf("secret body %s explicit: no warning in %q",
				body, out)
		}
	}
	exemptBodies := []string{
		`{}`,
		`{"psk":""}`,
		`{"psk":null}`,
		`{"psk":[]}`,
		`{"psk":{}}`,
		`{"psk":"REPLACE_WITH_64_HEX_CHARS"}`,
		`{"psk":["REPLACE_WITH_64_HEX_CHARS",` +
			`"REPLACE_WITH_64_HEX_CHARS_FROM_SERVER"]}`,
		`{"psk":{"key":"REPLACE_WITH_64_HEX_CHARS"}}`,
		`{"psk":"REPLACE_WITH_64_HEX_CHARS",` +
			`"listen":":43117","transport":"both"}`,
		`{"psk":"REPLACE_WITH_64_HEX_CHARS",` +
			`"transport":"sctp"}`,
	}
	for _, body := range exemptBodies {
		dir := t.TempDir()
		writeConfig(t, dir, "specter-server.json",
			body, 0o644)
		if _, err := captureConfigLog(t, "",
			[]string{dir}, env); err != nil {
			t.Errorf("exempt body %s refused readable auto: %v",
				body, err)
		}
	}
	for raw, want := range map[string]bool{
		`{"abcdefghijklmnop":"","qrstuvwxyzabcdef":""}`: true,
		`" \t \t \t"`:                         true,
		`[[],[]]`:                             true,
		`{"key":""}`:                          true,
		`{"key":"REPLACE_WITH_64_HEX_CHARS"}`: false,
		`{"REPLACE_WITH_64_HEX_CHARS":null}`:  false,
		`""`:                                  false,
	} {
		if got := rawPSKSecretPresent(
			json.RawMessage(raw)); got != want {
			t.Errorf("raw %s secret=%v, want %v",
				raw, got, want)
		}
	}
}

// The documented nesting depth and rwnd clamps match
// the code constants, and the warning and gitignore
// inventories name the mux-off warning, the Windows
// environment case folding, and the unit, launcher,
// and office families.
func TestDocsMatchConfigConstants(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	readme := read("../README.md")
	spec := read("../docs/SPEC.md")
	envExample := read("env.example")
	depth := fmt.Sprintf("deeper than %d levels",
		configJSONMaxDepth)
	for name, doc := range map[string]string{
		"README": readme, "SPEC": spec,
		"env.example": envExample,
	} {
		flat := strings.Join(strings.Fields(doc), " ")
		if !strings.Contains(flat, depth) ||
			strings.Contains(flat, "than 1000 levels") {
			t.Errorf("%s nesting depth does not match %q",
				name, depth)
		}
	}
	clampMiB := func(src, pattern string) string {
		t.Helper()
		m := regexp.MustCompile(pattern).
			FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("clamp pattern %q not found", pattern)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		return strconv.Itoa(n) + " MiB"
	}
	clientClamp := clampMiB(read("../client-go/main.go"),
		`udpReadQCap\s+=\s+(\d+)\s*<<\s*20`)
	serverClamp := clampMiB(read("main.go"),
		`udpRecvCapMax\s+=\s+(\d+)\s*<<\s*20`)
	i := strings.Index(spec, "`rwnd` is clamped")
	if i < 0 {
		t.Fatal("SPEC rwnd clamp sentence missing")
	}
	window := spec[i:min(i+320, len(spec))]
	if !strings.Contains(window, clientClamp) ||
		!strings.Contains(window, serverClamp) {
		t.Fatalf("SPEC rwnd clamp %q does not carry client %s and server %s",
			window, clientClamp, serverClamp)
	}
	for _, want := range []string{
		"mux off on the server",
		"case variant of a known name",
		"*.socket", "*.timer", "*.mount",
		"*.target", "*.path", "*.service.d/",
		"start.sh", "run.cmd", "*.desktop",
		"*.docm", "*.xlsm", "*.csv", "*.pdf",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README inventory missing %q", want)
		}
	}
	if !strings.Contains(envExample,
		"mux off, an unknown variable") {
		t.Error("env.example warning inventory missing mux off")
	}
}
