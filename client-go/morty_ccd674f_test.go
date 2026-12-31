package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Ticket/config reads are bounded: a file past the limit
// is an error, never an unbounded read or a truncation.
func TestReadRegularFileLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFile(path, 1024); err == nil {
		t.Fatal("oversized file accepted")
	}
	data, err := readRegularFile(path, 4096)
	if err != nil || len(data) != 4096 {
		t.Fatalf("at-limit read: len=%d err=%v", len(data), err)
	}
}
