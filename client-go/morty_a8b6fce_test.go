package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Hello retransmissions and cookie retries resend the cached
// sealed datagram byte-identically: rebuilding would seal fresh
// shaped padding under the same early hello key and seq.
func TestHelloDatagramRetransmitByteIdentical(t *testing.T) {
	setupPSK(t)
	sid := bytes.Repeat([]byte{9}, 16)
	target := []byte{3, 4, 'a', '.', 'b', 0, 80}
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	defer h.discard()
	first, err := buildHelloDatagram(h, sid, modeUDPStream, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		again, err := buildHelloDatagram(h, sid, modeUDPStream, target, nil)
		if err != nil || !bytes.Equal(again, first) {
			t.Fatal("seq-0 hello retransmit is not byte-identical")
		}
	}
	cookieA := append([]byte{0, 0, 0, 1}, bytes.Repeat([]byte{1}, 32)...)
	cookieB := append([]byte{0, 0, 0, 2}, bytes.Repeat([]byte{2}, 32)...)
	retryA, err := buildHelloDatagram(h, sid, modeUDPStream, target, cookieA)
	if err != nil {
		t.Fatal(err)
	}
	retryB, err := buildHelloDatagram(h, sid, modeUDPStream, target, cookieB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(retryA[:len(retryA)-36], retryB[:len(retryB)-36]) {
		t.Fatal("cookie hello sealed part changed across RETRYs")
	}
	if !bytes.HasSuffix(retryB, cookieB) {
		t.Fatal("cookie hello does not carry the latest cookie")
	}
	// Fallback to the seq-0 form is also byte-identical.
	again, err := buildHelloDatagram(h, sid, modeUDPStream, target, nil)
	if err != nil || !bytes.Equal(again, first) {
		t.Fatal("seq-0 fallback hello is not byte-identical")
	}
}

// Migration rewrites a symlinked config's target, keeps the
// symlink, and refuses to clobber a file changed since read.
func TestMigrateConfigSymlinkAndStale(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	body := []byte(`{"server":"203.0.113.10","psk":"` +
		"abababababababababababababababababababababababababababababababab" + `"}`)
	if err := os.WriteFile(target, body, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	migrated, err := migrateConfigFile(link, body)
	if err != nil || !migrated {
		t.Fatalf("migrate = %v, %v", migrated, err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("migration destroyed the symlink")
	}
	// Stale read: file changed after the bytes were captured.
	cur, _ := os.ReadFile(target)
	if err := os.WriteFile(target, append(cur, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	partial := []byte(`{"server":"203.0.113.10"}`)
	if _, err := migrateConfigFile(link, partial); err == nil {
		t.Fatal("stale migration overwrote a changed config")
	}
}
