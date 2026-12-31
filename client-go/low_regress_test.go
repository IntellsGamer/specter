package main

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// A malformed mux-control datagram, or one carrying a
// frame type not legal on that lane, closes the session
// and dispatches nothing, on the same terms the server
// applies.
func TestMalformedMuxCtrlClosesSession(t *testing.T) {
	for _, tc := range []struct {
		name string
		bad  []byte
	}{
		{"data frame", appendMuxFrame(nil,
			muxFrame(3, muxDATA, 0, []byte("x")))},
		{"syn frame", appendMuxFrame(nil,
			muxFrame(3, muxSYN, 0,
				[]byte{1, 127, 0, 0, 1, 0, 80}))},
		{"truncated length", []byte{0, 40, 1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := testUDPSession(t, modeUDPMux)
			dispatched := 0
			u.setMuxCtrlHandler(func(frames [][]byte) {
				dispatched += len(frames)
			})
			payload := append(make([]byte, udpDataPrefix),
				tc.bad...)
			if u.handleDatagram(serverDatagram(u,
				udpMuxCtrl, 1, payload, false)) {
				t.Fatal("malformed mux control kept session alive")
			}
			u.mu.Lock()
			dead := u.dead
			u.mu.Unlock()
			if !dead {
				t.Fatal("malformed mux control did not kill session")
			}
			if dispatched != 0 {
				t.Fatalf("malformed mux control dispatched %d frames",
					dispatched)
			}
		})
	}
}

// A randomness failure is returned by every handshake,
// padding, and seed draw instead of panicking in the
// connection goroutine.
func TestCSPRNGFailureThreaded(t *testing.T) {
	setupPSK(t)
	old := randRead
	randRead = func([]byte) (int, error) {
		return 0, errors.New("no randomness")
	}
	defer func() { randRead = old }()

	if _, err := randSeed(); err == nil {
		t.Fatal("randSeed did not return the failure")
	}
	if _, err := randOddID(); err == nil {
		t.Fatal("randOddID did not return the failure")
	}
	if _, err := randIntn(10); err == nil {
		t.Fatal("randIntn did not return the failure")
	}
	if _, err := helloPadLen(); err == nil {
		t.Fatal("helloPadLen did not return the failure")
	}
	if _, err := padOnes(); err == nil {
		t.Fatal("padOnes did not return the failure")
	}
	if pad, err := shapedPad(16, 500); err == nil || pad != nil {
		t.Fatalf("shapedPad = %v, %v", pad, err)
	}
	if h, err := makeHello(transportTCP, modeSingle); err == nil ||
		h != nil {
		t.Fatalf("makeHello = %v, %v", h, err)
	}
}

// A failed executable lookup is an error, never a
// working-directory config; an explicit path does not
// need the executable at all.
func TestDefaultConfigExeFailure(t *testing.T) {
	if _, _, err := resolveConfigPath(nil, "",
		errors.New("no exe")); err == nil {
		t.Fatal("executable lookup error accepted")
	}
	if _, _, err := resolveConfigPath(nil, "", nil); err == nil {
		t.Fatal("empty executable path accepted")
	}
	path, explicit, err := resolveConfigPath(
		[]string{"chosen.json"}, "", errors.New("no exe"))
	if err != nil || !explicit || path != "chosen.json" {
		t.Fatalf("explicit path = %q, %v, %v", path, explicit, err)
	}
	exe := filepath.Join(t.TempDir(), "specter-client")
	path, explicit, err = resolveConfigPath(nil, exe, nil)
	if err != nil || explicit ||
		path != filepath.Join(filepath.Dir(exe), "config.json") {
		t.Fatalf("default path = %q, %v, %v", path, explicit, err)
	}
	if got := defaultConfigPath(""); got != "" {
		t.Fatalf("empty exe config %q, want empty", got)
	}
}

// Trailing dots and spaces follow Win32 semantics: an
// ordinary component is stripped, a long-path or stored
// component is literal, and reserved devices and pipe
// shares stay refused in every form.
func TestWindowsTrailingDotParity(t *testing.T) {
	for _, path := range []string{
		`C:\dir.\config.json`,
		`C:\dir\config.json.`,
		`C:\dir \config.json `,
		`\\?\C:\dir.\config.json`,
		`\\server\share.\config.json`,
		`\\?\UNC\server\share.\config.json`,
	} {
		if _, err := parseWindowsPath(path); err != nil {
			t.Errorf("parseWindowsPath(%q) = %v, want pass",
				path, err)
		}
	}
	for _, path := range []string{
		`C:\dir\CON.`,
		`C:\dir\AUX.txt`,
		`C:\dir\config.json:stream`,
		`\\server\pipe.\config.json`,
		`\\?\UNC\server\IPC$\config.json`,
	} {
		if _, err := parseWindowsPath(path); err == nil {
			t.Errorf("parseWindowsPath(%q) passed, want refusal",
				path)
		}
	}

	parts, err := parseWindowsPath(`C:\dir.\config.json.`)
	if err != nil || parts.root != `C:\` ||
		len(parts.comps) != 2 || parts.comps[0] != "dir" ||
		parts.comps[1] != "config.json" {
		t.Fatalf("ordinary parse = %+v, %v", parts, err)
	}
	parts, err = parseWindowsPath(`\\?\c:\dir.\config.json.`)
	if err != nil || parts.root != `\\?\C:\` ||
		len(parts.comps) != 2 || parts.comps[0] != "dir." ||
		parts.comps[1] != "config.json." {
		t.Fatalf("long parse = %+v, %v", parts, err)
	}
	parts, err = parseWindowsPath(
		`\\server.\share.\config.json`)
	if err != nil || parts.server != "server" ||
		parts.share != "share" ||
		parts.root != `\\server\share\` {
		t.Fatalf("ordinary UNC parse = %+v, %v", parts, err)
	}
	parts, err = parseWindowsPath(
		`\\?\UNC\server.\share.\config.json`)
	if err != nil || parts.server != "server." ||
		parts.share != "share." ||
		parts.root != `\\?\UNC\server.\share.\` {
		t.Fatalf("long UNC parse = %+v, %v", parts, err)
	}
	parts, err = parseWindowsPathLiteral(
		`C:\dir.\config.json`, true)
	if err != nil || len(parts.comps) != 2 ||
		parts.comps[0] != "dir." {
		t.Fatalf("literal parse = %+v, %v", parts, err)
	}
	if _, err := parseWindowsPath(`C:\...\config.json`); err == nil {
		t.Fatal("component of only dots accepted")
	}

	if got := winLongPathForm(`C:\dir.\config.json`); got !=
		`\\?\C:\dir.\config.json` {
		t.Fatalf("literal-suffix long form = %q", got)
	}
	if got := winLongPathForm(`C:\dir\config.json`); got !=
		`C:\dir\config.json` {
		t.Fatalf("short ordinary long form = %q", got)
	}
	if got := winLongPathForm(`dir.\config.json`); got !=
		`dir.\config.json` {
		t.Fatalf("relative long form = %q", got)
	}
}

// The walk opens the entry each form names: ordinary
// components stripped, long-path and stored components
// literal under a long-path prefix, including the
// working directory and a reparse target.
func TestWindowsTrailingDotTraversal(t *testing.T) {
	fs := &fakeWinFS{dirs: map[string]bool{}}
	res, err := traverseWindowsPath(
		`C:\dir.\config.json.`, `C:\cwd`, true, fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.opened) != 2 || fs.opened[0] != `C:\dir` ||
		fs.opened[1] != `C:\dir\config.json` {
		t.Fatalf("ordinary walk opened %v", fs.opened)
	}
	if res.resolved != `C:\dir\config.json` {
		t.Fatalf("ordinary resolved %q", res.resolved)
	}

	fs = &fakeWinFS{dirs: map[string]bool{}}
	res, err = traverseWindowsPath(
		`\\?\C:\dir.\config.json`, `C:\cwd`, true, fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.roots) != 1 || fs.roots[0] != `\\?\C:\` ||
		len(fs.opened) != 2 ||
		fs.opened[0] != `\\?\C:\dir.` ||
		fs.opened[1] != `\\?\C:\dir.\config.json` {
		t.Fatalf("long walk roots=%v opened=%v", fs.roots, fs.opened)
	}
	if res.resolved != `\\?\C:\dir.\config.json` {
		t.Fatalf("long resolved %q", res.resolved)
	}
	for _, dirPath := range res.dirPaths {
		if strings.Contains(dirPath, `dir.\`) &&
			!strings.HasPrefix(dirPath, `\\?\`) {
			t.Fatalf("dir path not literal-safe: %q", dirPath)
		}
	}

	// A working directory with a trailing-dot component
	// is that directory itself.
	fs = &fakeWinFS{dirs: map[string]bool{}}
	if _, err := traverseWindowsPath(
		`config.json`, `C:\work.\sub`, true, fs.ops()); err != nil {
		t.Fatal(err)
	}
	if len(fs.opened) == 0 ||
		fs.opened[0] != `\\?\C:\work.` {
		t.Fatalf("cwd walk opened %v", fs.opened)
	}

	// A reparse target's trailing-dot component is the
	// stored entry, not its stripped sibling.
	fs = &fakeWinFS{
		dirs: map[string]bool{},
		links: map[string]string{
			`C:\link`: `C:\dir.\config.json`,
		},
	}
	res, err = traverseWindowsPath(
		`C:\link`, `C:\cwd`, true, fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, opened := range fs.opened {
		if opened == `\\?\C:\dir.` {
			found = true
		}
		if opened == `C:\dir` {
			t.Fatalf("reparse walk opened stripped sibling: %v",
				fs.opened)
		}
	}
	if !found || res.resolved != `\\?\C:\dir.\config.json` {
		t.Fatalf("reparse walk opened=%v resolved=%q",
			fs.opened, res.resolved)
	}

	// Above the share root, a literal share name keeps
	// its suffix and the root is rebuilt in long form.
	fs = &fakeWinFS{
		dirs: map[string]bool{},
		links: map[string]string{
			`\\?\UNC\server\share\link`: `..\share.\config.json`,
		},
	}
	if _, err := traverseWindowsPath(
		`\\?\UNC\server\share\link`, `C:\cwd`, true,
		fs.ops()); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, root := range fs.roots {
		if root == `\\?\UNC\server\share.\` {
			found = true
		}
	}
	if !found {
		t.Fatalf("above-share roots %v", fs.roots)
	}
}

// Reparse targets keep their literal identity: NT and
// long forms return in long form, a stored absolute
// target with a trailing-dot component is preserved,
// and a drive-relative target is refused.
func TestWindowsReparseTargetTrailingDot(t *testing.T) {
	target := func(s string) []byte {
		units := utf16.Encode([]rune(s))
		data := make([]byte, 20+2*len(units))
		binary.LittleEndian.PutUint32(data[0:4], 0xA000000C)
		binary.LittleEndian.PutUint16(data[4:6],
			uint16(len(data)-8))
		binary.LittleEndian.PutUint16(data[10:12],
			uint16(2*len(units)))
		if strings.HasPrefix(s, `..\`) {
			binary.LittleEndian.PutUint32(data[16:20], 1)
		}
		for i, u := range units {
			binary.LittleEndian.PutUint16(
				data[20+2*i:], u)
		}
		return data
	}
	for _, tc := range []struct{ in, want string }{
		{`\??\C:\dir.\config.json`,
			`\\?\C:\dir.\config.json`},
		{`\??\UNC\server\share.\config.json`,
			`\\?\UNC\server\share.\config.json`},
		{`\\?\C:\dir.\config.json`,
			`\\?\C:\dir.\config.json`},
		{`C:\dir.\config.json`,
			`\\?\C:\dir.\config.json`},
		{`\\server\share.\config.json`,
			`\\?\UNC\server\share.\config.json`},
		{`C:\dir\config.json`, `C:\dir\config.json`},
		{`..\dir.\config.json`, `..\dir.\config.json`},
	} {
		got, err := parseReparseTarget(target(tc.in), `C:\link`)
		if err != nil || got != tc.want {
			t.Errorf("parseReparseTarget(%q) = %q, %v; want %q",
				tc.in, got, err, tc.want)
		}
	}
	if _, err := parseReparseTarget(
		target(`C:dir\config.json`), `C:\link`); err == nil {
		t.Fatal("drive-relative reparse target accepted")
	}
}

// The dummy-config split normalizes the final name for
// an ordinary target, keeps it literal for a long-path
// target, and creates a bare name in the working
// directory as stored.
func TestWindowsDummyParentName(t *testing.T) {
	dir, name, err := winDummyParentName(
		`C:\dir.\config.json.`, `C:\cwd`)
	if err != nil || dir != `C:\dir.` || name != "config.json" {
		t.Fatalf("ordinary dummy = %q, %q, %v", dir, name, err)
	}
	dir, name, err = winDummyParentName(
		`\\?\C:\dir.\config.json.`, `C:\cwd`)
	if err != nil || dir != `\\?\C:\dir.` ||
		name != "config.json." {
		t.Fatalf("long dummy = %q, %q, %v", dir, name, err)
	}
	dir, name, err = winDummyParentName(
		`config.json`, `C:\work.\sub`)
	if err != nil || dir != `\\?\C:\work.\sub` ||
		name != "config.json" {
		t.Fatalf("bare dummy = %q, %q, %v", dir, name, err)
	}
	if _, _, err := winDummyParentName(
		`C:\dir\...`, `C:\cwd`); err == nil {
		t.Fatal("dummy name of only dots accepted")
	}
}
