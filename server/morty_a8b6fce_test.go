package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// While essential frames wait and WIN credit is unserved, a
// small retransmission leaves the waiting WIN/essential gate
// affordable instead of skimming refill below it.
func TestSmallRetxSkimBoundedWhileEssentialWaits(t *testing.T) {
	s := &udpSession{
		essentialWaiting: true,
		shedWin:          map[uint32]shedWinEntry{1: {credit: 1024}},
		urgentTokens:     ackExemptFloorWaiting() + 64,
		urgentLast:       time.Now(),
		droppableLast:    time.Now(),
		estRate:          1280,
		srtt:             time.Second,
		cwnd:             16384,
	}
	if s.retxAllowDrop(time.Now(), 128, 0) {
		t.Fatal("small retransmission skimmed below the waiting gate")
	}
	s.urgentTokens = ackExemptFloorWaiting() + 128
	s.urgentLast = time.Now()
	if !s.retxAllowDrop(time.Now(), 128, 0) {
		t.Fatal("small retransmission above the waiting gate was gated")
	}
}

// An undecodable config value overridden by the environment is
// inert; the same value effective is fatal. An empty env var
// never falls back to the file, and a credentials directory
// without the credential does not fall through to the file PSK.
func TestConfigEnvOverrideInvalidAndEmpty(t *testing.T) {
	dir := t.TempDir()
	body := `{"psk":"` + testPSKHex + `","udp_mbps":"NaN","block_private":false}`
	p := writeConfig(t, dir, "specter-server.json", body, 0o600)
	c, err := parseTestConfig(t, p, nil, map[string]string{
		"SPECTER_UDP_MBPS": "500",
	})
	if err != nil {
		t.Fatalf("env-overridden invalid value was fatal: %v", err)
	}
	if c.udpMbps != 500 {
		t.Fatalf("udpMbps = %v, want env value 500", c.udpMbps)
	}
	// The overridden run preserved the NaN verbatim through
	// migration; without the override it is fatal.
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("preserved NaN udp_mbps was accepted without override")
	}
	writeConfig(t, dir, "specter-server.json", body, 0o600)
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("effective NaN udp_mbps was accepted")
	}
	writeConfig(t, dir, "specter-server.json", body, 0o600)
	if _, err := parseTestConfig(t, p, nil, map[string]string{
		"SPECTER_UDP_MBPS":      "500",
		"SPECTER_BLOCK_PRIVATE": "",
	}); err == nil {
		t.Fatal("empty SPECTER_BLOCK_PRIVATE fell back to file value")
	}
	if _, err := parseTestConfig(t, p, nil, map[string]string{
		"SPECTER_UDP_MBPS":      "500",
		"CREDENTIALS_DIRECTORY": dir,
	}); err == nil {
		t.Fatal("missing credential fell through to config PSK")
	}
}

// Auto-discovery never searches the working directory and
// refuses a group/world-writable auto-discovered config.
func TestAutoConfigDiscoverySafety(t *testing.T) {
	dir := t.TempDir()
	body := `{"psk":"` + testPSKHex + `","block_private":false}`
	writeConfig(t, dir, "specter-server.json", body, 0o666)
	if _, err := parseTestConfig(t, "", []string{dir}, nil); err == nil {
		t.Fatal("writable auto-discovered config was accepted")
	}
	if got := findDefaultConfig(nil); got != "" {
		t.Fatalf("findDefaultConfig(nil) = %q, want empty", got)
	}
	// Explicit path still works with the same file.
	p := filepath.Join(dir, "specter-server.json")
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, p, nil, nil); err != nil {
		t.Fatalf("explicit config rejected: %v", err)
	}
}
