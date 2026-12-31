package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A component ending in a dot or space opens the entry
// its form names: stripped for an ordinary component,
// literal under a long-path prefix for a long-path or
// stored component, never the stripped sibling of a
// literal name.
func TestTraversalTrailingDotSpaceRefused(t *testing.T) {
	cases := []struct {
		path     string
		links    map[string]string
		resolved string
	}{
		{`\\?\C:\dir.\config.json`, nil,
			`\\?\C:\dir.\config.json`},
		{`\\?\C:\dir\config.json `, nil,
			`\\?\C:\dir\config.json `},
		{`C:\dir.\config.json`, nil, `C:\dir\config.json`},
		{`C:\dir \config.json`, nil, `C:\dir\config.json`},
		{`\\?\UNC\server\share.\config.json`, nil,
			`\\?\UNC\server\share.\config.json`},
		{`\\server\share\dir.\config.json`, nil,
			`\\server\share\dir\config.json`},
		{`C:\link\config.json`, map[string]string{
			`C:\link`: `D:\real.`,
		}, `\\?\D:\real.\config.json`},
		{`\\?\C:\link\dir.\config.json`, map[string]string{
			`\\?\C:\link`: `D:\real`,
		}, `\\?\D:\real\dir.\config.json`},
	}
	for _, c := range cases {
		fs := &fakeWinFS{dirs: map[string]bool{},
			links: c.links}
		res, err := traverseWindowsPath(c.path, `C:\`,
			true, fs.ops())
		if err != nil {
			t.Errorf("traversal of %s: %v", c.path, err)
			continue
		}
		if res.resolved != c.resolved {
			t.Errorf("traversal of %s resolved %q, want %q",
				c.path, res.resolved, c.resolved)
		}
		for _, opened := range fs.opened {
			if strings.Contains(opened, `dir.\`) &&
				!strings.HasPrefix(opened, `\\?\`) {
				t.Errorf("walk opened literal %q in ordinary form for %s",
					opened, c.path)
			}
		}
	}
}

// Lowercase drive and UNC long-path forms resolve like
// their uppercase spellings.
func TestTraversalLowercaseVolumeAndUNC(t *testing.T) {
	fs := &fakeWinFS{dirs: map[string]bool{}}
	res, err := traverseWindowsPath(
		`\\?\c:\dir\config.json`, `C:\`, true, fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	if res.resolved != `\\?\C:\dir\config.json` {
		t.Fatalf("resolved %q", res.resolved)
	}
	fs = &fakeWinFS{dirs: map[string]bool{}}
	res, err = traverseWindowsPath(
		`\\?\unc\server\share\config.json`, `C:\`, true,
		fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	if res.resolved != `\\?\UNC\server\share\config.json` {
		t.Fatalf("resolved %q", res.resolved)
	}
	if dir, name := winParentDir(`C:\link\..\config.json`); dir != `C:\link\..` || name != "config.json" {
		t.Fatalf("winParentDir = %q %q", dir, name)
	}
	// Volume-GUID long-path forms are refused in either
	// case rather than opened through the device
	// namespace.
	for _, path := range []string{
		`\\?\Volume{12345678-1234-1234-1234-123456789abc}\config.json`,
		`\\?\volume{12345678-1234-1234-1234-123456789abc}\config.json`,
	} {
		fs = &fakeWinFS{dirs: map[string]bool{}}
		if _, err := traverseWindowsPath(path, `C:\`,
			true, fs.ops()); err == nil {
			t.Errorf("traversal of %s passed", path)
		}
	}
}

// The retained check set covers the parents and links a
// hop left behind, not only the final resolved chain: a
// junction in a replaceable directory and a final link
// are both present with their kinds.
func TestTraversalCheckDirsCoverLinkParents(t *testing.T) {
	fs := &fakeWinFS{
		dirs: map[string]bool{},
		links: map[string]string{
			`C:\broad\link`: `D:\safe\real`,
		},
	}
	res, err := traverseWindowsPath(
		`C:\broad\link\config.json`, `C:\`, true, fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, check := range res.checkDirs {
		kinds[check.path] = check.kind
	}
	want := map[string]int{
		`C:\`:           aceAccessAncestor,
		`C:\broad`:      aceAccessAncestor,
		`C:\broad\link`: aceAccessLink,
		`D:\`:           aceAccessAncestor,
		`D:\safe`:       aceAccessAncestor,
		`D:\safe\real`:  aceAccessParent,
	}
	for path, kind := range want {
		if got, ok := kinds[path]; !ok || got != kind {
			t.Errorf("check %q kind %d present %v, want %d",
				path, got, ok, kind)
		}
	}
	fs = &fakeWinFS{
		dirs: map[string]bool{},
		links: map[string]string{
			`C:\a\config.json`: `D:\safe\config.json`,
		},
	}
	res, err = traverseWindowsPath(`C:\a\config.json`,
		`C:\`, true, fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	kinds = map[string]int{}
	for _, check := range res.checkDirs {
		kinds[check.path] = check.kind
	}
	if kinds[`C:\a\config.json`] != aceAccessLink ||
		kinds[`C:\a`] != aceAccessAncestor ||
		kinds[`D:\safe`] != aceAccessParent {
		t.Fatalf("final link checks %v", kinds)
	}
}

// Link grants that matter are write, delete and re-ACL
// rights: a write-data or append-data grant retargets a
// symlink or junction. A read grant on a link is not
// access to its target.
func TestAceGrantsLinkAccess(t *testing.T) {
	const me = "S-1-5-21-1-2-3-1001"
	const other = "S-1-5-21-1-2-3-1002"
	for _, mask := range []uint32{
		0x2,        // FILE_WRITE_DATA
		0x4,        // FILE_APPEND_DATA
		0x10000,    // DELETE
		0x40000,    // WRITE_DAC
		0x80000,    // WRITE_OWNER
		0x40000000, // GENERIC_WRITE
		0x10000000, // GENERIC_ALL
	} {
		if !aceGrantsInsecureAccess(0, 0, mask, other, me,
			aceAccessLink) {
			t.Fatalf("link grant %#x not flagged", mask)
		}
	}
	if aceGrantsInsecureAccess(0, 0, 0x1, other, me,
		aceAccessLink) {
		t.Fatal("read grant on link flagged")
	}
	if aceGrantsInsecureAccess(0, 0, 0x10000000, me, me,
		aceAccessLink) {
		t.Fatal("owner grant on link flagged")
	}
	if aceGrantsInsecureAccess(0, 0, 0x2,
		"S-1-5-18", me, aceAccessLink) {
		t.Fatal("system write grant on link flagged")
	}
}

// A file in a drive or share root keeps that root as its
// parent, and a parent split never cleans a ".." after a
// link into the lexical parent.
func TestWinParentDirRoots(t *testing.T) {
	cases := []struct{ path, dir, name string }{
		{`C:\config.json`, `C:\`, "config.json"},
		{`c:\config.json`, `c:\`, "config.json"},
		{`\\server\share\config.json`,
			`\\server\share`, "config.json"},
		{`\config.json`, `\`, "config.json"},
		{`C:\link\..\config.json`, `C:\link\..`,
			"config.json"},
		{"config.json", ".", "config.json"},
		{`C:\dir\config.json`, `C:\dir`, "config.json"},
	}
	for _, c := range cases {
		dir, name := winParentDir(c.path)
		if dir != c.dir || name != c.name {
			t.Errorf("winParentDir(%q) = %q %q, want %q %q",
				c.path, dir, name, c.dir, c.name)
		}
	}
}

// A path approaching the legacy length limit is opened
// in long-path form; short and relative paths are left
// alone, and an existing long-path form is not doubled.
func TestWinLongPathForm(t *testing.T) {
	long := `C:\` + strings.Repeat(`dir\`, 70) +
		"config.json"
	if got := winLongPathForm(long); got != `\\?\`+long {
		t.Fatalf("drive long path = %q", got)
	}
	unc := `\\server\share\` + strings.Repeat(`dir\`, 70) +
		"config.json"
	if got := winLongPathForm(unc); got !=
		`\\?\UNC\server\share\`+
			strings.Repeat(`dir\`, 70)+"config.json" {
		t.Fatalf("UNC long path = %q", got)
	}
	if got := winLongPathForm(`C:\dir\config.json`); got !=
		`C:\dir\config.json` {
		t.Fatalf("short path changed: %q", got)
	}
	already := `\\?\` + long
	if got := winLongPathForm(already); got != already {
		t.Fatalf("long-path form doubled: %q", got)
	}
	relative := strings.Repeat(`dir\`, 70) + "config.json"
	if got := winLongPathForm(relative); got != relative {
		t.Fatalf("relative path changed: %q", got)
	}
}

// A migration failure under another principal's
// ownership is explained as such; the same failure under
// the current user's ownership is left to the underlying
// error.
func TestMigrationOwnerError(t *testing.T) {
	cause := errors.New("access denied")
	err := migrationOwnerError("S-1-5-18",
		"S-1-5-21-1-2-3-1001", cause)
	if err == nil ||
		!strings.Contains(err.Error(), "S-1-5-18") ||
		!strings.Contains(err.Error(), "not rewriting") {
		t.Fatalf("system owner error = %v", err)
	}
	if err := migrationOwnerError("S-1-5-21-1-2-3-1001",
		"S-1-5-21-1-2-3-1001", cause); err != nil {
		t.Fatalf("own owner error = %v", err)
	}
	if err := migrationOwnerError("S-1-5-18",
		"S-1-5-21-1-2-3-1001", nil); err != nil {
		t.Fatalf("nil cause error = %v", err)
	}
}

// A valid surrogate pair in a reparse target is accepted;
// lone surrogates and embedded NUL are not.
func TestValidUTF16Units(t *testing.T) {
	if !validUTF16Units([]uint16{'C', ':', '\\',
		0xD83D, 0xDE00, '\\', 'x'}) {
		t.Fatal("valid surrogate pair refused")
	}
	for _, units := range [][]uint16{
		{0xD83D, 'x'},
		{0xDE00},
		{'x', 0xD83D},
		{'x', 0, 'y'},
		{0xD83D, 0xD83D, 0xDE00},
	} {
		if validUTF16Units(units) {
			t.Errorf("units %x accepted", units)
		}
	}
}

// POSIX ACL grants beyond the owner are bounded by the
// mask for named and group entries, and a malformed ACL
// fails closed.
func TestPosixACLGrants(t *testing.T) {
	// No owner context: every named grant is beyond
	// the owner.
	posixACLGrants := func(buf []byte, perm uint16) bool {
		return posixACLGrantsFor(buf, perm,
			^uint32(0), ^uint32(0))
	}
	build := func(entries ...[3]uint16) []byte {
		// Complete the record with the entries every
		// POSIX ACL carries, at zero permission,
		// unless the case supplies its own.
		present := map[uint16]bool{}
		for _, e := range entries {
			present[e[0]] = true
		}
		for _, tag := range []uint16{0x01, 0x04, 0x20} {
			if !present[tag] {
				entries = append(entries,
					[3]uint16{tag, 0, 0})
			}
		}
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, 2)
		for _, e := range entries {
			var raw [8]byte
			binary.LittleEndian.PutUint16(raw[0:], e[0])
			binary.LittleEndian.PutUint16(raw[2:], e[1])
			binary.LittleEndian.PutUint16(raw[4:], e[2])
			buf = append(buf, raw[:]...)
		}
		return buf
	}
	// Named user read, mask read: grant applies.
	if !posixACLGrants(build(
		[3]uint16{0x02, 0o4, 1002},
		[3]uint16{0x10, 0o4, 0}), 0o4) {
		t.Fatal("named user read grant missed")
	}
	// Named user read, mask empty: the grant is latent,
	// not removed, because a later chmod of the group
	// bits unmasks it.
	if !posixACLGrants(build(
		[3]uint16{0x02, 0o4, 1002},
		[3]uint16{0x10, 0, 0}), 0o4) {
		t.Fatal("latent masked grant missed")
	}
	// Other write is not bounded by the mask.
	if !posixACLGrants(build(
		[3]uint16{0x20, 0o2, 0},
		[3]uint16{0x10, 0, 0}), 0o2) {
		t.Fatal("other write grant missed")
	}
	// The owner entry grants nobody else.
	if posixACLGrants(build(
		[3]uint16{0x01, 0o7, 0}), 0o7) {
		t.Fatal("owner entry flagged")
	}
	// A record missing an entry every POSIX ACL
	// carries, or a mask beside a named entry, is
	// malformed and fails closed.
	for name, buf := range map[string][]byte{
		"missing owner": posixACLRecord([][3]uint32{
			{0x04, 0, 0xffffffff},
			{0x20, 0, 0xffffffff},
		}),
		"missing group": posixACLRecord([][3]uint32{
			{0x01, 0o7, 0xffffffff},
			{0x20, 0, 0xffffffff},
		}),
		"missing other": posixACLRecord([][3]uint32{
			{0x01, 0o7, 0xffffffff},
			{0x04, 0, 0xffffffff},
		}),
		"named without mask": posixACLRecord([][3]uint32{
			{0x01, 0o7, 0xffffffff},
			{0x02, 0, 1002},
			{0x04, 0, 0xffffffff},
			{0x20, 0, 0xffffffff},
		}),
		"empty record": posixACLRecord(nil),
	} {
		if !posixACLGrants(buf, 0o7) {
			t.Errorf("%s did not fail closed", name)
		}
	}
	if !posixACLGrants([]byte{1, 2, 3}, 0o4) {
		t.Fatal("malformed ACL did not fail closed")
	}
	// An entry type the parser does not model, a
	// repeated singleton entry, and permission bits
	// outside rwx are malformed readings, not grants
	// that can be bounded here.
	for name, buf := range map[string][]byte{
		"unknown tag": build([3]uint16{0x40, 0, 0}),
		"unknown tag with perm": build(
			[3]uint16{0x40, 0o4, 0}),
		"repeated mask": build(
			[3]uint16{0x10, 0, 0},
			[3]uint16{0x10, 0o7, 0}),
		"repeated other": build(
			[3]uint16{0x20, 0, 0},
			[3]uint16{0x20, 0o4, 0}),
		"perm bits outside rwx": build(
			[3]uint16{0x01, 0o10, 0}),
	} {
		if !posixACLGrants(buf, 0o7) {
			t.Errorf("%s did not fail closed", name)
		}
	}
}

// Every present config gets the broad-access check,
// wherever the PSK comes from and even before one is
// set, and strict mode makes the problem fatal.
func TestConfigAccessProblemEnvPSK(t *testing.T) {
	broad := regularFileRead{broad: true}
	unchecked := regularFileRead{
		checkErr: errors.New("cannot inspect")}
	cases := []struct {
		present     bool
		read        regularFileRead
		strict      bool
		wantProblem bool
		wantFatal   bool
	}{
		{true, broad, true, true, true},
		{true, broad, false, true, false},
		{true, unchecked, true, true, true},
		{true, unchecked, false, true, false},
		{false, broad, true, false, false},
		{true, regularFileRead{}, true, false, false},
	}
	for i, c := range cases {
		msg, fatal := configAccessProblem("config.json",
			c.present, c.read, c.strict)
		if (msg != "") != c.wantProblem ||
			fatal != c.wantFatal {
			t.Errorf("case %d: msg %q fatal %v", i, msg,
				fatal)
		}
	}
}

func writePrivateConfig(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Real paths: a group-writable ancestor, a replaceable
// link parent inside a target chain, and a group-writable
// target ancestor each make the config broadly
// accessible, while sticky directories holding trusted
// entries do not.
func TestParentChainRealPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix path semantics")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	// Group-writable ancestor above a private parent.
	anc := filepath.Join(base, "anc")
	config := writePrivateConfig(t,
		filepath.Join(anc, "sub"))
	if err := os.Chmod(anc, 0o770); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(config); err != nil ||
		!broad {
		t.Fatalf("group-writable ancestor: %v %v", broad, err)
	}
	if err := os.Chmod(anc, 0o700); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(config); err != nil ||
		broad {
		t.Fatalf("private ancestor: %v %v", broad, err)
	}
	// Replaceable link parent inside a target chain: the
	// lexical parent and the final target are private,
	// the directory holding the intermediate link is
	// group-writable.
	real := filepath.Join(base, "real")
	writePrivateConfig(t, real)
	mid := filepath.Join(base, "mid")
	if err := os.Mkdir(mid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real,
		filepath.Join(mid, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	entry := filepath.Join(base, "entry.json")
	if err := os.Symlink(
		filepath.Join(mid, "link", "config.json"),
		entry); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mid, 0o770); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(entry); err != nil ||
		!broad {
		t.Fatalf("replaceable link parent: %v %v", broad, err)
	}
	if err := os.Chmod(mid, 0o700); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(entry); err != nil ||
		broad {
		t.Fatalf("private link parent: %v %v", broad, err)
	}
	// Group-writable ancestor of a link target.
	tanc := filepath.Join(base, "tanc")
	writePrivateConfig(t, filepath.Join(tanc, "sub"))
	if err := os.Chmod(tanc, 0o770); err != nil {
		t.Fatal(err)
	}
	tlink := filepath.Join(base, "tlink.json")
	if err := os.Symlink(
		filepath.Join(tanc, "sub", "config.json"),
		tlink); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(tlink); err != nil ||
		!broad {
		t.Fatalf("group-writable target ancestor: %v %v",
			broad, err)
	}
	// A ".." after a symlink resolves against the link
	// target, not lexically: the config sits in the
	// group-writable target parent.
	danc := filepath.Join(base, "danc")
	if err := os.MkdirAll(filepath.Join(danc, "sub"),
		0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(danc, "config.json"),
		[]byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	dlink := filepath.Join(base, "dlink")
	if err := os.Symlink(filepath.Join(danc, "sub"),
		dlink); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(danc, 0o770); err != nil {
		t.Fatal(err)
	}
	through := dlink + string(filepath.Separator) +
		".." + string(filepath.Separator) + "config.json"
	if broad, err := configBroadlyAccessible(through); err != nil ||
		!broad {
		t.Fatalf("dot-dot after link: %v %v", broad, err)
	}
	// Sticky ancestor and sticky parent holding trusted
	// entries pass.
	sticky := filepath.Join(base, "sticky")
	sconfig := writePrivateConfig(t,
		filepath.Join(sticky, "sub"))
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(sconfig); err != nil ||
		broad {
		t.Fatalf("sticky ancestor: %v %v", broad, err)
	}
	pconfig := filepath.Join(sticky, "config.json")
	if err := os.WriteFile(pconfig, []byte("{}"),
		0o600); err != nil {
		t.Fatal(err)
	}
	if broad, err := configBroadlyAccessible(pconfig); err != nil ||
		broad {
		t.Fatalf("sticky parent: %v %v", broad, err)
	}
}

// A dummy config is refused in a replaceable parent and
// created through a symlinked parent into the verified
// target directory.
func TestCreateDummyConfigParentChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode semantics")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	broadDir := filepath.Join(base, "broad")
	if err := os.Mkdir(broadDir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(broadDir, 0o770); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(broadDir, "config.json")
	wrote, err := createDummyConfig(path, []byte("{}\n"))
	if wrote || err == nil {
		t.Fatalf("dummy in replaceable parent: %v %v",
			wrote, err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("dummy created in replaceable parent: %v",
			err)
	}
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "linkdir")
	if err := os.Symlink(real, linkDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	through := filepath.Join(linkDir, "config.json")
	wrote, err = createDummyConfig(through, []byte("{}\n"))
	if err != nil || !wrote {
		t.Fatalf("dummy through link dir: %v %v", wrote, err)
	}
	data, err := os.ReadFile(
		filepath.Join(real, "config.json"))
	if err != nil || string(data) != "{}\n" {
		t.Fatalf("dummy content: %q %v", data, err)
	}
	fi, err := os.Stat(through)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("dummy mode: %v %v", fi, err)
	}
	// A sticky parent holding the dummy is accepted: the
	// dummy is owned by the effective user, so others
	// cannot replace it there.
	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	wrote, err = createDummyConfig(
		filepath.Join(sticky, "config.json"),
		[]byte("{}\n"))
	if err != nil || !wrote {
		t.Fatalf("dummy in sticky parent: %v %v", wrote, err)
	}
}
