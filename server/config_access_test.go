package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A config boolean accepts a JSON boolean or the exact
// environment spelling as a string, and nothing padded or
// quoted inside the string: migration rewrites the value
// as a clean boolean, so a sloppy spelling must be an
// error instead of silently becoming one.
func TestOnOffStrictSpelling(t *testing.T) {
	for raw, want := range map[string]bool{
		`true`: true, `false`: false,
		`"on"`: true, `"off"`: false,
		`"ON"`: true, `"Off"`: false,
	} {
		var v onOff
		if err := json.Unmarshal([]byte(raw), &v); err != nil ||
			bool(v) != want {
			t.Errorf("onOff %s = %v %v, want %v",
				raw, v, err, want)
		}
	}
	for _, raw := range []string{
		`"true"`, `"false"`, `" on "`, `"on "`,
		`"\"on\""`, `"yes"`, `1`, `0`, `null`, `""`,
	} {
		var v onOff
		if err := json.Unmarshal([]byte(raw), &v); err == nil {
			t.Errorf("onOff %s accepted as %v", raw, v)
		}
	}
	// The environment spelling migrates to a JSON boolean.
	var v onOff
	if err := json.Unmarshal([]byte(`"off"`), &v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(&v)
	if err != nil || string(out) != "false" {
		t.Fatalf("migrated boolean %s %v", out, err)
	}
}

// An auto-discovered config reached through a link inside
// a replaceable directory is refused even when the
// lexical parent and the final target chain are private:
// whoever can replace the intermediate link repoints the
// config.
func TestCheckAutoConfigLinkParentReplaceable(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(real, "specter-server.json")
	if err := os.WriteFile(config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	mid := filepath.Join(base, "mid")
	if err := os.Mkdir(mid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real,
		filepath.Join(mid, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	entry := filepath.Join(base, "specter-server.json")
	if err := os.Symlink(
		filepath.Join(mid, "link", "specter-server.json"),
		entry); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAutoConfig(entry); err != nil {
		t.Fatalf("private link parent refused: %v", err)
	}
	if err := os.Chmod(mid, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAutoConfig(entry); err == nil {
		t.Fatal("replaceable link parent accepted")
	}
	if err := os.Chmod(mid, 0o700); err != nil {
		t.Fatal(err)
	}
	// A group-writable ancestor of the target is refused
	// the same way.
	if err := os.Chmod(real, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAutoConfig(entry); err == nil {
		t.Fatal("group-writable target parent accepted")
	}
}
