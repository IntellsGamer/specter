package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// freshTicket builds a well-formed ticket issued now, so
// expiry validation sees the same shape the server issues
// instead of synthetic bytes that mask it.
func freshTicket(fill byte) []byte {
	t := bytes.Repeat([]byte{fill}, 24)
	binary.BigEndian.PutUint32(t[0:4],
		uint32(time.Now().Unix()))
	for i := 20; i < 24; i++ {
		t[i] = 0
	}
	return t
}

// A symlinked ticket cache is followed on save as well as
// on load: the target is replaced, the link survives, and a
// cold load through the link returns the saved ticket.
func TestTicketSavePreservesSymlink(t *testing.T) {
	setupTicketCache(t)
	dir := filepath.Dir(ticketFile())
	target := filepath.Join(dir, "tickets-target.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, ticketFile()); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	want := freshTicket(0x33)
	saveTicket(want, 1, 2)
	fi, err := os.Lstat(ticketFile())
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("save destroyed the symlink: %v %v", fi, err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m[ticketKey(1, 2)] !=
		base64.StdEncoding.EncodeToString(want) {
		t.Fatalf("target holds %v, want the saved ticket", m)
	}
	ticketMu.Lock()
	ticketMem = map[string][]byte{}
	ticketDirty = false
	ticketMu.Unlock()
	if got := loadTicket(1, 2); !bytes.Equal(got, want) {
		t.Fatalf("cold load through link got %x want %x", got, want)
	}
}

// A failed ticket write keeps the dirty flag so the next
// save retries, instead of the ticket being silently
// dropped from persistence.
func TestTicketDirtyRestoredOnWriteFailure(t *testing.T) {
	setupTicketCache(t)
	// A directory where the cache file belongs makes the
	// rename fail.
	if err := os.Mkdir(ticketFile(), 0o700); err != nil {
		t.Fatal(err)
	}
	first := freshTicket(0x44)
	saveTicket(first, 1, 2)
	ticketMu.Lock()
	dirty := ticketDirty
	ticketMu.Unlock()
	if !dirty {
		t.Fatal("dirty flag cleared after a failed write")
	}
	if err := os.Remove(ticketFile()); err != nil {
		t.Fatal(err)
	}
	second := freshTicket(0x55)
	saveTicket(second, 1, 3)
	ticketMu.Lock()
	dirty = ticketDirty
	ticketMu.Unlock()
	if dirty {
		t.Fatal("dirty flag still set after a successful write")
	}
	m := readTicketFile(t)
	if m[ticketKey(1, 2)] !=
		base64.StdEncoding.EncodeToString(first) ||
		m[ticketKey(1, 3)] !=
			base64.StdEncoding.EncodeToString(second) {
		t.Fatalf("cache file holds %v, want both tickets", m)
	}
}

// A parent link repointed between temp creation and
// publish does not redirect the rename onto a file in
// the new directory: the publish is refused and the
// other directory's file is untouched, whether the
// target already existed or was absent, and even when
// the new directory holds hard links to the temp file
// and the target that identity checks alone would
// accept. Cleanup after the flip removes the temp file
// in the original directory and leaves a same-named
// file in the new directory alone, and temp creation
// bound to the original parent refuses after the flip.
func TestTicketPublishParentLinkFlipRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix link semantics")
	}
	base := t.TempDir()
	real := filepath.Join(base, "real")
	victim := filepath.Join(base, "victim")
	for _, dir := range []string{real, victim} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	target := filepath.Join(link, ".specter-tickets.json")
	realCache := filepath.Join(real, ".specter-tickets.json")
	victimCache := filepath.Join(victim,
		".specter-tickets.json")
	if err := os.WriteFile(realCache,
		[]byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	flip := func(to string) {
		t.Helper()
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	makeTemp := func() (*heldTemp, os.FileInfo) {
		t.Helper()
		bound, err := captureParentIdentity(target)
		if err != nil {
			t.Fatal(err)
		}
		tmp, err := createTicketTemp(link, bound)
		if err != nil {
			t.Fatal(err)
		}
		tmpInfo, err := tmp.file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tmp.file.Write(
			[]byte(`{"new":1}`)); err != nil {
			t.Fatal(err)
		}
		if err := tmp.file.Close(); err != nil {
			t.Fatal(err)
		}
		return tmp, tmpInfo
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	tmp, tmpInfo := makeTemp()
	// Repoint the parent link at the other directory,
	// planting hard links to the temp file and the
	// cache there, so entry identity checks under the
	// flipped parent would accept both.
	flip(victim)
	if err := os.Link(
		filepath.Join(real, filepath.Base(tmp.name)),
		filepath.Join(victim,
			filepath.Base(tmp.name))); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	if err := os.Link(realCache, victimCache); err != nil {
		t.Fatal(err)
	}
	if err := publishTicketTemp(tmp, target,
		tmpInfo, before); err == nil {
		t.Fatal("publish through flipped parent succeeded")
	}
	for _, path := range []string{realCache, victimCache} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "{}" {
			t.Fatalf("cache %s overwritten: %q %v",
				path, data, err)
		}
	}
	// Cleanup removes the temp file in the original
	// directory under the held parent, leaving the
	// hard link planted in the flipped directory.
	tmp.cleanup()
	if _, err := os.Lstat(filepath.Join(real,
		filepath.Base(tmp.name))); !os.IsNotExist(err) {
		t.Fatalf("temp file left in original parent: %v",
			err)
	}
	if _, err := os.Lstat(filepath.Join(victim,
		filepath.Base(tmp.name))); err != nil {
		t.Fatalf("planted hard link removed: %v", err)
	}
	// With no prior cache the flipped publish is refused
	// the same way and creates nothing in the new
	// directory.
	flip(real)
	for _, path := range []string{
		realCache, victimCache,
		filepath.Join(victim, filepath.Base(tmp.name)),
	} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	tmp, tmpInfo = makeTemp()
	flip(victim)
	if err := os.Link(
		filepath.Join(real, filepath.Base(tmp.name)),
		filepath.Join(victim,
			filepath.Base(tmp.name))); err != nil {
		t.Fatal(err)
	}
	if err := publishTicketTemp(tmp, target,
		tmpInfo, nil); err == nil {
		t.Fatal("absent-target publish through flipped " +
			"parent succeeded")
	}
	if _, err := os.Lstat(victimCache); !os.IsNotExist(err) {
		t.Fatalf("cache created in flipped parent: %v", err)
	}
	tmp.cleanup()
	// Temp creation bound to the original parent refuses
	// after the flip and plants nothing in the new
	// directory.
	flip(real)
	bound, err := captureParentIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	flip(victim)
	entriesBefore, err := os.ReadDir(victim)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createTicketTemp(link, bound); err == nil {
		t.Fatal("temp creation through flipped parent " +
			"succeeded")
	}
	entriesAfter, err := os.ReadDir(victim)
	if err != nil {
		t.Fatal(err)
	}
	if len(entriesAfter) != len(entriesBefore) {
		t.Fatalf("temp planted in flipped parent: %v",
			entriesAfter)
	}
}

// A hardlinked lock file is refused before any mode
// tightening, so the other file it names keeps its mode.
func TestTicketLockHardlinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are Unix")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("x"),
		0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o666); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, ".specter-tickets.lock")
	if err := os.Link(victim, lock); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	if release, ok := acquireFileLock(lock); ok {
		release()
		t.Fatal("hardlinked lock file accepted")
	}
	fi, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 {
		t.Fatalf("victim mode tightened to %o",
			fi.Mode().Perm())
	}
}

// A ticket cache in a parent directory someone else can
// replace entries in is neither presented from nor
// saved through: a planted cache link at a victim file
// in a narrow directory does not get the victim
// overwritten, and no cache, lock or temp file is
// created in the broad parent either.
func TestTicketBroadParentSymlinkVictimRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are Unix")
	}
	setupTicketCache(t)
	dir := filepath.Dir(ticketFile())
	victimDir := t.TempDir()
	victim := filepath.Join(victimDir, "victim.json")
	if err := os.WriteFile(victim, []byte("{}"),
		0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, ticketFile()); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	saveTicket(freshTicket(0x66), 1, 2)
	data, err := os.ReadFile(victim)
	if err != nil || string(data) != "{}" {
		t.Fatalf("victim overwritten through broad "+
			"parent link: %q %v", data, err)
	}
	entries, err := os.ReadDir(victimDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("lock or temp planted beside victim: %v",
			entries)
	}
	// A ticket already in the victim file is not
	// presented through the broad parent either.
	stored := map[string]string{
		ticketKey(1, 2): base64.StdEncoding.EncodeToString(
			freshTicket(0x77)),
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ticketMu.Lock()
	ticketMem = map[string][]byte{}
	ticketDirty = false
	ticketMu.Unlock()
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("ticket presented through broad parent: %x",
			got)
	}
	// With no cache at all, the broad parent still
	// refuses creation.
	if err := os.Remove(ticketFile()); err != nil {
		t.Fatal(err)
	}
	saveTicket(freshTicket(0x11), 1, 3)
	if _, err := os.Lstat(ticketFile()); !os.IsNotExist(err) {
		t.Fatalf("cache created in broad parent: %v", err)
	}
}
