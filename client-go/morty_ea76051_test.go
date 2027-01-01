package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// A symlinked config (or ticket cache) must be followed to
// the regular file it points at on every platform, while a
// link to a non-regular target or a link loop is refused.
func TestReadRegularFileSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.json")
	want := []byte(`{"server":"127.0.0.1"}`)
	if err := os.WriteFile(target, want, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	chain := filepath.Join(dir, "chain.json")
	if err := os.Symlink(link, chain); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, chain} {
		data, err := readRegularFile(path, 1<<20)
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("read via %s: data=%q err=%v", path, data, err)
		}
	}
	if _, err := readRegularFile(link, 4); err == nil {
		t.Fatal("oversized symlinked file accepted")
	}
	dirLink := filepath.Join(dir, "dirlink")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFile(dirLink, 1<<20); err == nil {
		t.Fatal("symlink to directory accepted")
	}
	loop := filepath.Join(dir, "loop.json")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFile(loop, 1<<20); err == nil {
		t.Fatal("symlink loop accepted")
	}
	dangling := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(filepath.Join(dir, "missing.json"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFile(dangling, 1<<20); err == nil {
		t.Fatal("dangling symlink accepted")
	}
}

func setupTicketCache(t *testing.T) {
	t.Helper()
	oldCfg, oldCfgPath, oldPsk := cfg, cfgPath, psk
	ticketMu.Lock()
	oldMem, oldDirty := ticketMem, ticketDirty
	oldDeleted := ticketDeleted
	oldWarned := ticketPersistWarned
	oldBound := ticketDeletedBound
	oldHashes := ticketDeletedHashes
	oldPending, oldBackoff := ticketPrunePending,
		ticketPruneBackoff
	oldRetry := ticketRetryScheduled
	oldBudget := ticketPersistBudget
	ticketPersistBudget = 5 * time.Second
	ticketMem = map[string][]byte{}
	ticketDeleted = map[string]time.Time{}
	ticketDeletedBound = map[string]int64{}
	ticketDeletedHashes = map[string]map[[32]byte]struct{}{}
	ticketDirty = false
	ticketPersistWarned = false
	ticketPrunePending = false
	ticketPruneBackoff = 0
	ticketRetryScheduled = false
	ticketMu.Unlock()
	t.Cleanup(func() {
		cfg, cfgPath, psk = oldCfg, oldCfgPath, oldPsk
		ticketPersistBudget = oldBudget
		ticketMu.Lock()
		ticketMem, ticketDirty = oldMem, oldDirty
		ticketDeleted = oldDeleted
		ticketPersistWarned = oldWarned
		ticketDeletedBound = oldBound
		ticketDeletedHashes = oldHashes
		ticketPrunePending = oldPending
		ticketPruneBackoff = oldBackoff
		ticketRetryScheduled = oldRetry
		ticketMu.Unlock()
	})
	psk = bytes.Repeat([]byte{0xab}, 32)
	cfg = Config{Server: "127.0.0.1", Port: 43117, IdleTimeoutSec: 180}
	dir := t.TempDir()
	// The cache parent must not be replaceable beyond
	// its owner, as a restricted config directory is;
	// a group-writable temp directory would refuse
	// every save.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(dir, "config.json")
}

func readTicketFile(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile(ticketFile())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Concurrent saves for distinct keys must all reach memory
// and, once persistence settles, the cache file: moving the
// file IO out from under ticketMu must not let concurrent
// read-modify-write cycles clobber each other.
func TestTicketCacheConcurrentSaveLoad(t *testing.T) {
	setupTicketCache(t)
	const n = 32
	wants := make([][]byte, n)
	for i := range wants {
		wants[i] = freshTicket(byte(i + 1))
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			saveTicket(wants[i], 1, byte(i))
			_ = loadTicket(1, byte(i))
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if got := loadTicket(1, byte(i)); !bytes.Equal(got, wants[i]) {
			t.Fatalf("ticket %d: got %x want %x", i, got, wants[i])
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		m := readTicketFile(t)
		if len(m) == n {
			for i := 0; i < n; i++ {
				want := base64.StdEncoding.EncodeToString(wants[i])
				if m[ticketKey(1, byte(i))] != want {
					t.Fatalf("stored ticket %d mismatch", i)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("cache file holds %d entries, want %d", len(m), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A ticket loaded from disk must not overwrite a newer one
// saved while the file was being read.
func TestLoadTicketDoesNotResurrectStale(t *testing.T) {
	setupTicketCache(t)
	stale := freshTicket(0x11)
	// The stale ticket is issued earlier, not in the
	// same second: same-second ordering is by identity
	// hash, so a same-second fixture passes or fails
	// on the hash instead of on freshness.
	binary.BigEndian.PutUint32(stale[0:4],
		uint32(time.Now().Add(-10*time.Second).Unix()))
	fresh := freshTicket(0x22)
	seed, _ := json.Marshal(map[string]string{
		ticketKey(1, 2): base64.StdEncoding.EncodeToString(stale),
	})
	if err := os.WriteFile(ticketFile(), seed, 0o600); err != nil {
		t.Fatal(err)
	}
	saveTicket(fresh, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, fresh) {
		t.Fatalf("got %x want fresh %x", got, fresh)
	}
	// The file snapshot alone still loads when memory is cold.
	ticketMu.Lock()
	ticketMem = map[string][]byte{}
	ticketMu.Unlock()
	if got := loadTicket(1, 2); !bytes.Equal(got, fresh) {
		t.Fatalf("cold load got %x want %x", got, fresh)
	}
}

// Eviction past the bound drops stale entries before ones
// held in memory, so a live ticket is not lost while
// entries for other servers or rotated keys remain.
func TestPruneTicketCacheKeepsMemoryEntries(t *testing.T) {
	m := map[string]string{}
	keep := map[string][]byte{}
	encoded := base64.StdEncoding.EncodeToString(freshTicket(0x42))
	for i := 0; i < 200; i++ {
		m[fmt.Sprintf("stale-%d", i)] = encoded
	}
	for i := 0; i < 4; i++ {
		k := fmt.Sprintf("live-%d", i)
		m[k] = encoded
		keep[k] = freshTicket(0x42)
	}
	pruneTicketCache(m, keep)
	if len(m) != 128 {
		t.Fatalf("pruned to %d entries, want 128", len(m))
	}
	for k := range keep {
		if _, ok := m[k]; !ok {
			t.Fatalf("live entry %s evicted", k)
		}
	}
}
