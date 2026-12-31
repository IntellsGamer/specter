package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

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
	want := bytes.Repeat([]byte{0x33}, 24)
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
	first := bytes.Repeat([]byte{0x44}, 24)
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
	second := bytes.Repeat([]byte{0x55}, 24)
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
