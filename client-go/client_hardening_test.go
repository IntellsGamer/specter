package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeWinFS drives the traversal state machine with a
// recorded set of components, so intermediate junction
// handling is tested on any platform. opened records every
// candidate path the walk asked to open.
type fakeWinFS struct {
	dirs    map[string]bool
	links   map[string]string
	opened  []string
	roots   []string
	finalOK bool
}

func (f *fakeWinFS) ops() winTraversalOps {
	return winTraversalOps{
		openRoot: func(root string) (any, error) {
			f.roots = append(f.roots, root)
			return root, nil
		},
		openComponent: func(parent any, prefix, comp string,
			final bool) (winComponentResult, error) {
			candidate := prefix + comp
			f.opened = append(f.opened, candidate)
			if target, ok := f.links[candidate]; ok {
				return winComponentResult{
					handle: candidate, reparse: true,
					target: target,
				}, nil
			}
			return winComponentResult{
				handle:    candidate,
				directory: f.dirs[candidate] || !final,
			}, nil
		},
		closeHandle: func(any) {},
	}
}

// An intermediate junction to a UNC pipe share is refused
// before the pipe path is ever opened, in absolute,
// relative-escape and share-escape spellings. This is the
// bypass a final-component-only check misses.
func TestTraversalIntermediateJunctionToPipeRefused(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		links map[string]string
	}{
		{
			"absolute pipe target",
			`C:\dir\link\config.json`,
			map[string]string{
				`C:\dir\link`: `\\host\pipe\evil`,
			},
		},
		{
			"ipc target",
			`C:\link\config.json`,
			map[string]string{
				`C:\link`: `\\localhost\IPC$\evil`,
			},
		},
		{
			"device target",
			`C:\link\config.json`,
			map[string]string{
				`C:\link`: `\??\pipe\evil`,
			},
		},
		{
			"share escape to pipe",
			`\\server\share\link\config.json`,
			map[string]string{
				`\\server\share\link`: `\\server\share\..\pipe\evil`,
			},
		},
		{
			"relative escape to pipe share",
			`\\server\share\dir\link\config.json`,
			map[string]string{
				`\\server\share\dir\link`: `..\..\pipe\evil`,
			},
		},
		{
			"final link to pipe",
			`C:\dir\config.json`,
			map[string]string{
				`C:\dir\config.json`: `\\host\pipe\evil`,
			},
		},
		{
			"reserved intermediate in target",
			`C:\link\config.json`,
			map[string]string{
				`C:\link`: `C:\CONIN$\dir`,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := &fakeWinFS{dirs: map[string]bool{},
				links: c.links}
			_, err := traverseWindowsPath(c.path, `C:\`,
				true, fs.ops())
			if err == nil {
				t.Fatalf("traversal of %s passed", c.path)
			}
			for _, opened := range fs.opened {
				lower := strings.ToLower(opened)
				if strings.Contains(lower, `\pipe\`) ||
					strings.Contains(lower, `\ipc$\`) ||
					strings.Contains(lower, "conin$") {
					t.Fatalf("walk opened %q before refusing",
						opened)
				}
			}
			for _, root := range fs.roots {
				lower := strings.ToLower(root)
				if strings.Contains(lower, `\pipe\`) ||
					strings.Contains(lower, `\ipc$\`) {
					t.Fatalf("walk opened root %q", root)
				}
			}
		})
	}
}

// An intermediate junction to a UNC file share is
// refused before its root is opened: following a planted
// link must not contact an SMB server the user never
// named. A relative junction target resolves against the
// link's parent, including dot-dot components.
func TestTraversalIntermediateJunctionResolves(t *testing.T) {
	fs := &fakeWinFS{
		dirs: map[string]bool{},
		links: map[string]string{
			`C:\link`: `\\server\share\real`,
		},
	}
	if _, err := traverseWindowsPath(`C:\link\config.json`,
		`C:\`, true, fs.ops()); err == nil {
		t.Fatal("junction to a new UNC root was followed")
	}
	for _, root := range fs.roots {
		if strings.Contains(strings.ToLower(root),
			`\\server\`) {
			t.Fatalf("walk opened UNC root %q", root)
		}
	}
	// A relative junction target resolves against the
	// link's parent, including dot-dot components.
	fs = &fakeWinFS{
		dirs: map[string]bool{},
		links: map[string]string{
			`C:\a\b\link`: `..\real`,
		},
	}
	res, err := traverseWindowsPath(`C:\a\b\link\config.json`,
		`C:\`, true, fs.ops())
	if err != nil {
		t.Fatal(err)
	}
	if res.resolved != `C:\a\real\config.json` {
		t.Fatalf("resolved %q", res.resolved)
	}
}

// Strict access covers broad write, WRITE_DAC, WRITE_OWNER,
// delete, a specific other trustee, and owner mismatch,
// for the file, its parent and its ancestors under their
// different rules. Grants to the current user and
// privileged principals pass, as do inherit-only and deny
// entries.
func TestAceGrantsInsecureAccess(t *testing.T) {
	const me = "S-1-5-21-1-2-3-1001"
	const other = "S-1-5-21-1-2-3-1002"
	cases := []struct {
		aceType, flags byte
		mask           uint32
		sid            string
		kind           int
		want           bool
	}{
		{0, 0, 0x1, "S-1-1-0", aceAccessFile, true},
		{0, 0, 0x2, "S-1-1-0", aceAccessFile, true},
		{0, 0, 0x40000, other, aceAccessFile, true},
		{0, 0, 0x80000, other, aceAccessFile, true},
		{0, 0, 0x10000, other, aceAccessFile, true},
		{0, 0, 0x1, other, aceAccessFile, true},
		{0, 0, 0x10000000, me, aceAccessFile, false},
		{0, 0, 0x10000000, "S-1-5-18", aceAccessFile, false},
		{0, 0, 0x10000000, "S-1-5-32-544", aceAccessFile, false},
		{0, 0, 0x10000000, "S-1-3-0", aceAccessFile, false},
		{1, 0, 0x10000000, "S-1-1-0", aceAccessFile, false},
		{0, 0x8, 0x10000000, "S-1-1-0", aceAccessFile, false},
		{0, 0, 0x20000, other, aceAccessFile, false},
		{0, 0, 0x2, "S-1-5-11", aceAccessParent, true},
		{0, 0, 0x40, other, aceAccessParent, true},
		{0, 0, 0x40000000, other, aceAccessParent, true},
		{0, 0, 0x1, "S-1-1-0", aceAccessParent, false},
		{0, 0, 0x20, "S-1-1-0", aceAccessParent, false},
		{0, 0, 0x4, "S-1-5-11", aceAccessAncestor, false},
		{0, 0, 0x40, other, aceAccessAncestor, true},
		{0, 0, 0x40000, other, aceAccessAncestor, true},
		{0, 0, 0x1, "", aceAccessFile, true},
	}
	for _, c := range cases {
		if got := aceGrantsInsecureAccess(c.aceType, c.flags,
			c.mask, c.sid, me, c.kind); got != c.want {
			t.Errorf("ace(%d,%#x,%#x,%q,kind %d) = %v, want %v",
				c.aceType, c.flags, c.mask, c.sid, c.kind,
				got, c.want)
		}
	}
	if !ownerInsecure(other, me) || ownerInsecure(me, me) ||
		ownerInsecure("S-1-5-32-544", me) {
		t.Fatal("owner verdict wrong")
	}
}

// Real paths: a config through an intermediate symlinked
// directory reads and migrates, a final FIFO is refused
// without blocking, and a group-writable parent makes the
// config broadly accessible even at mode 0600.
func TestRealPathIntermediateSymlinkAndParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix path semantics")
	}
	dir := t.TempDir()
	// Isolate the link parent: a group-writable ancestor
	// is broadly accessible in its own right.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	content := `{"server":"203.0.113.10","psk":"` +
		strings.Repeat("ab", 32) + `"}`
	target := filepath.Join(real, "config.json")
	if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(real, linkDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	through := filepath.Join(linkDir, "config.json")
	read, err := readRegularFileFull(through, 1<<20, true)
	if err != nil || string(read.data) != content || read.broad {
		t.Fatalf("read through link dir: broad=%v err=%v",
			read.broad, err)
	}
	if err := os.Chmod(real, 0o770); err != nil {
		t.Fatal(err)
	}
	read, err = readRegularFileFull(through, 1<<20, true)
	if err != nil || !read.broad {
		t.Fatalf("group-writable parent: broad=%v err=%v",
			read.broad, err)
	}
	if err := os.Chmod(real, 0o700); err != nil {
		t.Fatal(err)
	}
	// A FIFO at the final component, reached through the
	// symlinked directory, is refused promptly.
	fifo := filepath.Join(real, "fifo.json")
	if err := makeFIFO(fifo); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readRegularFile(
			filepath.Join(linkDir, "fifo.json"), 1<<20)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO config accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO config blocked the read")
	}
}

// An expired ticket is neither presented from memory or
// disk nor persisted, and a broad cache's tickets are not
// presented; the next save replaces the broad cache with a
// restricted file holding only fresh entries.
func TestTicketExpiredAndBroadCacheRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are Unix")
	}
	setupTicketCache(t)
	expired := freshTicket(0x21)
	binary.BigEndian.PutUint32(expired[0:4],
		uint32(time.Now().Add(-time.Hour).Unix()))
	saveTicket(expired, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, make([]byte, 24)) {
		t.Fatalf("expired ticket presented: %x", got)
	}
	if _, err := os.Lstat(ticketFile()); !os.IsNotExist(err) {
		t.Fatalf("expired ticket persisted: %v", err)
	}
	// Seed a broad cache holding a fresh ticket.
	fresh := freshTicket(0x22)
	seed, _ := json.Marshal(map[string]string{
		ticketKey(1, 2): base64.StdEncoding.EncodeToString(fresh),
		"other":         base64.StdEncoding.EncodeToString(freshTicket(0x23)),
	})
	if err := os.WriteFile(ticketFile(), seed, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := loadTicket(1, 2); !bytes.Equal(got, make([]byte, 24)) {
		t.Fatalf("ticket from broad cache presented: %x", got)
	}
	mine := freshTicket(0x24)
	saveTicket(mine, 1, 3)
	fi, err := os.Stat(ticketFile())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("replaced cache mode %o, want 600",
			fi.Mode().Perm())
	}
	m := readTicketFile(t)
	if _, ok := m["other"]; ok {
		t.Fatal("exposed merged entry carried forward")
	}
	if m[ticketKey(1, 3)] !=
		base64.StdEncoding.EncodeToString(mine) {
		t.Fatalf("cache holds %v", m)
	}
}

// A symlinked or broad lock file does not split or weaken
// the lock: the symlink is refused, the broad file is
// tightened under the owner's control.
func TestTicketLockSymlinkAndBroad(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are Unix")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, ".specter-tickets.lock")
	if err := os.Symlink(victim, lock); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, ok := acquireFileLock(lock); ok {
		t.Fatal("symlinked lock file accepted")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	release, ok := acquireFileLock(lock)
	if !ok {
		t.Fatal("broad owned lock file refused")
	}
	release()
	fi, err := os.Stat(lock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock mode %o, want 600", fi.Mode().Perm())
	}
}

// The dummy config is created owner-only and an existing
// file is never overwritten.
func TestCreateDummyConfigRestricted(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		// A replaceable parent refuses dummy creation;
		// isolate the file restriction itself.
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.json")
	wrote, err := createDummyConfig(path, []byte("{}\n"))
	if err != nil || !wrote {
		t.Fatalf("createDummyConfig = %v %v", wrote, err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("dummy mode %o, want 600", fi.Mode().Perm())
		}
	}
	wrote, err = createDummyConfig(path, []byte("other"))
	if wrote || err == nil {
		t.Fatalf("second createDummyConfig = %v %v", wrote, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "{}\n" {
		t.Fatalf("dummy overwritten: %q %v", data, err)
	}
}

// Migration whose pretty-printed output would cross the
// 1 MiB read bound is refused with the original untouched.
func TestMigrateConfigOutputTooLargeRefused(t *testing.T) {
	// A long socks_user value keeps the input just under
	// the bound; filling the missing defaults and
	// indenting pushes the output over it.
	pad := strings.Repeat("x", (1<<20)-200)
	content := `{"server":"203.0.113.10","psk":"` +
		strings.Repeat("ab", 32) + `","socks_user":"` + pad + `"}`
	if len(content) > 1<<20 {
		t.Fatalf("test input %d bytes over bound", len(content))
	}
	path := writeConfig(t, content)
	migrated, err := migrateConfigFile(path, []byte(content))
	if err == nil || migrated {
		t.Fatalf("migrate = %v %v, want refusal", migrated, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != content {
		t.Fatal("oversized migration changed the original")
	}
}

// A temp path swapped after creation is neither removed
// nor published: identity checks refuse both.
func TestTempSwapRefused(t *testing.T) {
	dir := t.TempDir()
	tmp, err := createTicketTemp(dir, parentIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.cleanup()
	tmpName := tmp.name
	tmpInfo, _ := tmp.file.Stat()
	if _, err := tmp.file.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := tmp.file.Close(); err != nil {
		t.Fatal(err)
	}
	// Swap the temp path for a different file.
	if err := os.Remove(tmpName); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpName, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp.removeUnpublished()
	data, err := os.ReadFile(tmpName)
	if err != nil || string(data) != "planted" {
		t.Fatalf("swapped temp removed: %q %v", data, err)
	}
	target := filepath.Join(dir, ".specter-tickets.json")
	if err := publishTicketTemp(tmp, target,
		tmpInfo, nil); err == nil {
		t.Fatal("swapped temp published")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("swapped temp reached target: %v", err)
	}
}

// A temp file moved to another name before cleanup is
// emptied by the descriptor held since creation, so its
// bytes do not survive cleanup under the new name, and
// a file planted at the temp name is left alone.
func TestTempSwapCleanupScrubsMovedFile(t *testing.T) {
	dir := t.TempDir()
	tmp, err := createTicketTemp(dir, parentIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.file.Write(
		[]byte("ticket-bytes")); err != nil {
		t.Fatal(err)
	}
	if err := tmp.file.Close(); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(dir, "moved.tmp")
	if err := os.Rename(tmp.name, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp.name,
		[]byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp.cleanup()
	data, err := os.ReadFile(moved)
	if err != nil || len(data) != 0 {
		t.Fatalf("moved temp not emptied: %q %v",
			data, err)
	}
	data, err = os.ReadFile(tmp.name)
	if err != nil || string(data) != "planted" {
		t.Fatalf("planted file touched: %q %v", data, err)
	}
}

// A SOCKS credential is bounded by the one-byte length
// field of the authentication subnegotiation, counted
// in bytes: 255 bytes pass, 256 fail, including padding
// and multibyte characters.
func TestSocksCredentialLengthBound(t *testing.T) {
	if err := validateSocksCredentials(
		strings.Repeat("u", 255),
		strings.Repeat("p", 255)); err != nil {
		t.Fatalf("255-byte credentials refused: %v", err)
	}
	if err := validateSocksCredentials(
		strings.Repeat("u", 256), "p"); err == nil {
		t.Fatal("256-byte user accepted")
	}
	if err := validateSocksCredentials(
		"u", strings.Repeat("p", 255)+" "); err == nil {
		t.Fatal("padded 256-byte pass accepted")
	}
	if err := validateSocksCredentials(
		strings.Repeat("é", 128), "p"); err == nil {
		t.Fatal("256-byte multibyte user accepted")
	}
	if _, err := normalizeConfigValue("socks_pass",
		[]byte(strconvQuote(strings.Repeat("p", 256)))); err == nil {
		t.Fatal("migration carried a 256-byte pass")
	}
}

func strconvQuote(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
