package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Device-namespace, named-pipe and reserved-device paths
// are refused by the path parser before any open, in
// every spelling Win32 normalization would map onto the
// device. Ordinary drive, UNC file-share and long-path
// forms pass.
func TestRejectDevicePath(t *testing.T) {
	refused := []string{
		`\\.\pipe\evil`,
		`\\?\pipe\evil`,
		`\??\pipe\evil`,
		`\\?\GLOBALROOT\Device\NamedPipe\evil`,
		`\\localhost\pipe\evil`,
		`\\LOCALHOST\PIPE\evil`,
		`//localhost/pipe/evil`,
		`\\127.0.0.1\pipe\evil`,
		`\\server\pipe\evil`,
		`\\localhost\pipe.\evil`,
		`\\localhost\pipe \evil`,
		`\\localhost\IPC$\evil`,
		`\\?\UNC\localhost\pipe\evil`,
		`\\?\UNC\server\IPC$\evil`,
		`C:\dir\NUL`,
		`C:\dir\nul.txt`,
		`C:\dir\CONIN$`,
		`C:\dir\conout$.txt`,
		`C:\dir\CONIN$::$DATA`,
		`CONIN$`,
		`conout$`,
		`C:\CONIN$\config.json`,
		`C:\dir\COM0`,
		`C:\dir\lpt9.json`,
		`C:\dir\COM¹`,
		`C:\dir\config.json:stream`,
		`C:\dir:stream\config.json`,
		`C:config.json`,
		`\\server\share\CONIN$`,
		`\\?\C:\dir\AUX`,
		`\\server`,
	}
	for _, path := range refused {
		if _, err := parseWindowsPath(path); err == nil {
			t.Errorf("parseWindowsPath(%q) passed, want refusal", path)
		}
	}
	allowed := []string{
		`C:\dir\config.json`,
		`C:\pipe\config.json`,
		`\\server\share\config.json`,
		`\\localhost\C$\dir\config.json`,
		`\\?\C:\dir\config.json`,
		`\\?\UNC\server\share\config.json`,
		`config.json`,
		`dir\config.json`,
		`..\config.json`,
		`C:\dir\console.json`,
		`C:\dir\com10.json`,
	}
	for _, path := range allowed {
		if _, err := parseWindowsPath(path); err != nil {
			t.Errorf("parseWindowsPath(%q) = %v, want pass",
				path, err)
		}
	}
}

// DELETE counts for every kind: on the file it removes
// the config, on the parent or an ancestor it deletes
// or renames the directory on the path, and on a link
// it replaces the link. GENERIC_WRITE counts for the
// file, parent and link, where it writes or retargets,
// but not for an ancestor, where it only creates
// entries beside the child directory. Deny entries,
// inherit-only entries and grants to the owner or a
// privileged principal never count.
func TestAceGrantsInsecureAccessKinds(t *testing.T) {
	const me = "S-1-5-21-1-2-3-1001"
	const other = "S-1-5-21-1-2-3-1002"
	kinds := []int{
		aceAccessFile, aceAccessParent,
		aceAccessAncestor, aceAccessLink,
	}
	for _, kind := range kinds {
		if !aceGrantsInsecureAccess(0, 0, 0x00010000,
			other, me, kind) {
			t.Errorf("kind %d: DELETE grant not flagged",
				kind)
		}
		if aceGrantsInsecureAccess(1, 0, 0x00010000,
			other, me, kind) {
			t.Errorf("kind %d: deny DELETE flagged", kind)
		}
		if aceGrantsInsecureAccess(0, 0x08, 0x10000000,
			other, me, kind) {
			t.Errorf("kind %d: inherit-only grant flagged",
				kind)
		}
		if aceGrantsInsecureAccess(0, 0, 0x10000000,
			me, me, kind) {
			t.Errorf("kind %d: owner grant flagged", kind)
		}
		if aceGrantsInsecureAccess(0, 0, 0x10000000,
			"S-1-5-18", me, kind) {
			t.Errorf("kind %d: system grant flagged", kind)
		}
		if !aceGrantsInsecureAccess(0, 0, 0x10000000,
			"", me, kind) {
			t.Errorf("kind %d: unidentified trustee passed",
				kind)
		}
	}
	for _, kind := range []int{
		aceAccessFile, aceAccessParent, aceAccessLink,
	} {
		if !aceGrantsInsecureAccess(0, 0, 0x40000000,
			other, me, kind) {
			t.Errorf("kind %d: GENERIC_WRITE not flagged",
				kind)
		}
	}
	if aceGrantsInsecureAccess(0, 0, 0x40000000,
		other, me, aceAccessAncestor) {
		t.Fatal("ancestor GENERIC_WRITE flagged")
	}
	if !aceGrantsInsecureAccess(0, 0, 0x00000040,
		other, me, aceAccessAncestor) {
		t.Fatal("ancestor FILE_DELETE_CHILD not flagged")
	}
	if aceGrantsInsecureAccess(0, 0, 0x00000002,
		other, me, aceAccessAncestor) {
		t.Fatal("ancestor add-file grant flagged")
	}
	// Read counts only for the file itself.
	if !aceGrantsInsecureAccess(0, 0, 0x80000000,
		"S-1-1-0", me, aceAccessFile) {
		t.Fatal("broad GENERIC_READ on file not flagged")
	}
	for _, kind := range []int{
		aceAccessParent, aceAccessAncestor, aceAccessLink,
	} {
		if aceGrantsInsecureAccess(0, 0, 0x80000000,
			"S-1-1-0", me, kind) {
			t.Errorf("kind %d: GENERIC_READ flagged", kind)
		}
	}
	// A compound entry and any other type outside the
	// allow and known non-granting sets has unknown
	// semantics: a relevant mask counts whatever
	// trustee reading accompanies it, while an entry
	// with no relevant mask and the known label and
	// audit entries grant nothing.
	for _, aceType := range []byte{4, 22, 99, 255} {
		if !aceGrantsInsecureAccess(aceType, 0,
			0x10000000, me, me, aceAccessFile) {
			t.Errorf("unknown ACE type %d passed", aceType)
		}
		if aceGrantsInsecureAccess(aceType, 0, 0,
			other, me, aceAccessFile) {
			t.Errorf("empty ACE type %d flagged", aceType)
		}
	}
	for _, aceType := range []byte{2, 3, 17, 18, 21} {
		if aceGrantsInsecureAccess(aceType, 0,
			0x10000000, other, me, aceAccessFile) {
			t.Errorf("non-granting ACE type %d flagged",
				aceType)
		}
	}
}

// Attribute states a replacement cannot reproduce refuse
// the migration; the rest map to creation and basic
// attributes.
func TestWindowsAttrPlan(t *testing.T) {
	create, basic, sparse, err := windowsAttrPlan(
		winAttrHidden | winAttrArchive | winAttrReadonly)
	if err != nil || sparse ||
		create != winAttrHidden|winAttrArchive ||
		basic != winAttrHidden|winAttrArchive|winAttrReadonly {
		t.Fatalf("plan = %#x %#x %v %v", create, basic, sparse, err)
	}
	create, basic, sparse, err = windowsAttrPlan(
		winAttrEncrypted | winAttrSparse)
	if err != nil || !sparse ||
		create != winAttrEncrypted || basic != winAttrNormal {
		t.Fatalf("plan = %#x %#x %v %v", create, basic, sparse, err)
	}
	for _, attrs := range []uint32{
		winAttrOffline, winAttrRecallOnOpen, winAttrVirtual,
		winAttrEncrypted | winAttrCompressed,
		winAttrReparse, winAttrDirectory,
	} {
		if _, _, _, err := windowsAttrPlan(attrs); err == nil {
			t.Errorf("windowsAttrPlan(%#x) passed, want refusal",
				attrs)
		}
	}
}

// A dangling ticket-cache symlink refuses the save and is
// left exactly as it was: the merge read looks like an
// absent cache, and writing through the link would create
// the file it points at.
func TestTicketDanglingSymlinkNotWrittenThrough(t *testing.T) {
	setupTicketCache(t)
	dir := filepath.Dir(ticketFile())
	missing := filepath.Join(dir, "missing-target.json")
	if err := os.Symlink(missing, ticketFile()); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	saveTicket(freshTicket(0x66), 1, 2)
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("save created the dangling target: %v", err)
	}
	fi, err := os.Lstat(ticketFile())
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("dangling link changed: %v %v", fi, err)
	}
	ticketMu.Lock()
	dirty := ticketDirty
	ticketMu.Unlock()
	if !dirty {
		t.Fatal("dirty flag cleared after a refused save")
	}
}

// A cache that cannot be read for the merge (corrupt or
// oversized) and is owned by the current user is
// replaced with the restricted cache holding only fresh
// entries: its entries are unrecoverable, and leaving it
// would block persistence until it is removed by hand.
// A cache owned by anyone else, or hardlinked, is
// refused untouched instead.
func TestTicketUnreadableOwnedCacheReplaced(t *testing.T) {
	for name, content := range map[string][]byte{
		"corrupt":   []byte("{not json"),
		"oversized": bytes.Repeat([]byte("x"), 64<<10+1),
		"null":      []byte("null"),
	} {
		t.Run(name, func(t *testing.T) {
			setupTicketCache(t)
			if err := os.WriteFile(ticketFile(), content,
				0o600); err != nil {
				t.Fatal(err)
			}
			mine := freshTicket(0x77)
			saveTicket(mine, 1, 2)
			m := readTicketFile(t)
			if len(m) != 1 ||
				m[ticketKey(1, 2)] !=
					base64.StdEncoding.EncodeToString(mine) {
				t.Fatalf("replaced cache holds %v", m)
			}
			if runtime.GOOS != "windows" {
				fi, err := os.Stat(ticketFile())
				if err != nil {
					t.Fatal(err)
				}
				if fi.Mode().Perm() != 0o600 {
					t.Fatalf("replaced cache mode %o, "+
						"want 600", fi.Mode().Perm())
				}
			}
		})
	}
}

// While another process holds the cache lock, a save keeps
// its dirty state and writes nothing; once the lock is
// free, the retry merges the entry the other process
// wrote instead of clobbering it.
func TestTicketSaveUnderLockContentionMerges(t *testing.T) {
	setupTicketCache(t)
	target, ok := ticketTarget()
	if !ok {
		t.Fatal("ticketTarget refused an absent cache")
	}
	release, ok := acquireFileLock(filepath.Join(
		filepath.Dir(target), ".specter-tickets.lock"))
	if !ok {
		t.Fatal("could not take the cache lock")
	}
	other := freshTicket(0x11)
	seed, _ := json.Marshal(map[string]string{
		"other-process": base64.StdEncoding.EncodeToString(other),
	})
	if err := os.WriteFile(ticketFile(), seed, 0o600); err != nil {
		t.Fatal(err)
	}
	mine := freshTicket(0x22)
	saveTicket(mine, 1, 2)
	ticketMu.Lock()
	dirty := ticketDirty
	ticketMu.Unlock()
	if !dirty {
		t.Fatal("save under lock contention cleared dirty")
	}
	if data, err := os.ReadFile(ticketFile()); err != nil ||
		!bytes.Equal(data, seed) {
		t.Fatalf("save under lock contention wrote: %q %v",
			data, err)
	}
	release()
	saveTicket(freshTicket(0x33), 1, 3)
	m := readTicketFile(t)
	if m["other-process"] !=
		base64.StdEncoding.EncodeToString(other) ||
		m[ticketKey(1, 2)] !=
			base64.StdEncoding.EncodeToString(mine) {
		t.Fatalf("merged cache holds %v", m)
	}
}

// Migration through a symlinked config rewrites the
// target and leaves the link in place, and the
// broadly-readable check reads the target's mode.
func TestMigrateConfigThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		// Isolate the file mode: a group-writable parent
		// is broadly accessible in its own right.
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(dir, "real-config.json")
	old := `{"server":"203.0.113.10","psk":"` +
		"abababababababababababababababababababababababababababababababab" +
		`"}`
	if err := os.WriteFile(target, []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if runtime.GOOS != "windows" {
		if broad, err := configBroadlyReadable(link); err != nil ||
			!broad {
			t.Fatalf("configBroadlyReadable = %v %v, want true",
				broad, err)
		}
	}
	migrated, err := migrateConfigFile(link, []byte(old))
	if err != nil || !migrated {
		t.Fatalf("migrate: migrated=%v err=%v", migrated, err)
	}
	fi, err := os.Lstat(link)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("migration destroyed the symlink: %v %v", fi, err)
	}
	fields := readConfigMap(t, target)
	if _, ok := fields["port"]; !ok {
		t.Fatal("target was not migrated")
	}
	if runtime.GOOS != "windows" {
		if broad, err := configBroadlyReadable(link); err != nil ||
			broad {
			t.Fatalf("migrated config broadly readable: %v %v",
				broad, err)
		}
	}
}

// After the early keys retire, a cached hello datagram is
// not handed out again and no fresh seal is made.
func TestHelloDatagramAfterRetireRefused(t *testing.T) {
	oldCfg, oldCfgPath, oldPsk := cfg, cfgPath, psk
	t.Cleanup(func() { cfg, cfgPath, psk = oldCfg, oldCfgPath, oldPsk })
	psk = bytes.Repeat([]byte{0xab}, 32)
	cfg = Config{Server: "127.0.0.1", Port: 43117}
	cfgPath = filepath.Join(t.TempDir(), "config.json")
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	sid := bytes.Repeat([]byte{0x01}, 16)
	target := []byte{3, 3, 'a', '.', 'b', 0, 80}
	if dg, err := buildHelloDatagram(h, sid, modeUDPStream,
		target, nil); err != nil || dg == nil {
		t.Fatal("first hello datagram was refused")
	}
	h.ks.retireEarly()
	if dg, err := buildHelloDatagram(h, sid, modeUDPStream,
		target, nil); err == nil || dg != nil {
		t.Fatal("cached hello handed out after retirement")
	}
	if dg, err := buildHelloDatagram(h, sid, modeUDPStream,
		target, make([]byte, 36)); err == nil || dg != nil {
		t.Fatal("cookie hello sealed after retirement")
	}
}
