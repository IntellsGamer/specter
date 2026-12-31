package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A dangling executable symlink has no default config
// path: falling back to the link's directory would
// redirect the default config, and the dummy created
// there, into the directory the resolution exists to
// avoid.
func TestDefaultConfigPathDanglingExeSymlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "specter-client")
	if err := os.Symlink(filepath.Join(dir, "gone"),
		link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got := defaultConfigPath(link); got != "" {
		t.Fatalf("dangling exe link config %q, want empty",
			got)
	}
	if _, _, err := resolveConfigPath(nil, link,
		nil); err == nil {
		t.Fatal("dangling exe link resolved a config path")
	}
}

// The ticket merge is issued-at aware: a stored entry
// issued after this process's ticket survives a save,
// and a tombstone bound at the evicted ticket's
// issued-at does not delete or block that fresher
// entry.
func TestTicketMergeIssuedAtTombstoneBound(t *testing.T) {
	setupTicketCache(t)
	ticketMu.Lock()
	ticketDeletedBound = map[string]int64{}
	ticketMu.Unlock()
	now := time.Now().Unix()
	older := freshTicket(0x51)
	binary.BigEndian.PutUint32(older[0:4],
		uint32(now-60))
	newer := freshTicket(0x52)
	binary.BigEndian.PutUint32(newer[0:4],
		uint32(now-10))
	seed, _ := json.Marshal(map[string]string{
		ticketKey(1, 2): base64.StdEncoding.EncodeToString(
			newer),
	})
	if err := os.WriteFile(ticketFile(), seed,
		0o600); err != nil {
		t.Fatal(err)
	}
	saveTicket(older, 1, 2)
	if got := readTicketFile(t)[ticketKey(1, 2)]; got !=
		base64.StdEncoding.EncodeToString(newer) {
		t.Fatal("older snapshot overwrote the newer " +
			"stored ticket")
	}
	forgetTicket(1, 2)
	if got := readTicketFile(t)[ticketKey(1, 2)]; got !=
		base64.StdEncoding.EncodeToString(newer) {
		t.Fatal("tombstone deleted a ticket issued " +
			"past its bound")
	}
	if got := loadTicket(1, 2); !bytes.Equal(got,
		newer) {
		t.Fatalf("fresher ticket blocked by tombstone: "+
			"%x", got)
	}
}

// A failed persist retries by the dirty work's
// deadline, not on a fixed interval that can land
// after the tickets expire.
func TestTicketRetryDelayDeadline(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		deadline time.Time
		want     time.Duration
	}{
		{now.Add(time.Minute), 2 * time.Second},
		{now.Add(500 * time.Millisecond),
			500 * time.Millisecond},
		{now, 0},
		{now.Add(-time.Minute), 0},
	} {
		if got := ticketRetryDelay(now,
			tc.deadline); got != tc.want {
			t.Fatalf("deadline %v: delay %v, want %v",
				tc.deadline, got, tc.want)
		}
	}
}
