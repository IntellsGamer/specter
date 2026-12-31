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
// target already existed or was absent.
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
	if err := os.WriteFile(
		filepath.Join(real, ".specter-tickets.json"),
		[]byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(victim, ".specter-tickets.json"),
		[]byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	tmp, err := createTicketTemp(link)
	if err != nil {
		t.Fatal(err)
	}
	tmpName := tmp.Name()
	tmpInfo, _ := tmp.Stat()
	if _, err := tmp.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	// Repoint the parent link at the other directory,
	// planting a same-named temp entry there.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(victim, filepath.Base(tmpName)),
		[]byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publishTicketTemp(tmpName, target,
		tmpInfo, before); err == nil {
		t.Fatal("publish through flipped parent succeeded")
	}
	data, err := os.ReadFile(
		filepath.Join(victim, ".specter-tickets.json"))
	if err != nil || string(data) != "victim" {
		t.Fatalf("victim cache overwritten: %q %v", data, err)
	}
	// With no prior cache the flipped publish is refused
	// the same way and creates nothing in the new
	// directory.
	if err := os.Remove(filepath.Join(victim,
		".specter-tickets.json")); err != nil {
		t.Fatal(err)
	}
	if err := publishTicketTemp(tmpName, target,
		tmpInfo, nil); err == nil {
		t.Fatal("absent-target publish through flipped " +
			"parent succeeded")
	}
	if _, err := os.Lstat(filepath.Join(victim,
		".specter-tickets.json")); !os.IsNotExist(err) {
		t.Fatalf("cache created in flipped parent: %v", err)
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
