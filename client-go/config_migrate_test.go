package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readConfigMap(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("migrated config does not parse: %v", err)
	}
	return fields
}

// An old config with only mux/psk/server/transport gains every
// defaulted key, with its own values preserved.
func TestMigrateConfigV3(t *testing.T) {
	old := `{"mux":"off","psk":"` +
		"abababababababababababababababababababababababababababababababab" +
		`","server":"203.0.113.10","transport":"udp"}`
	path := writeConfig(t, old)
	migrated, err := migrateConfigFile(path, []byte(old))
	if err != nil || !migrated {
		t.Fatalf("migrate: migrated=%v err=%v", migrated, err)
	}
	fields := readConfigMap(t, path)
	for key := range configDefaults {
		if _, ok := fields[key]; !ok {
			t.Fatalf("key %s still missing after migration", key)
		}
	}
	preserved := map[string]string{
		"mux":       `"off"`,
		"server":    `"203.0.113.10"`,
		"transport": `"udp"`,
	}
	for key, want := range preserved {
		if got := string(fields[key]); got != want {
			t.Fatalf("%s = %s, want preserved %s", key, got, want)
		}
	}
	if got := string(fields["port"]); got != "43117" {
		t.Fatalf("filled port = %s, want 43117", got)
	}
	if got := string(fields["socks_listen"]); got != `"127.0.0.1:10867"` {
		t.Fatalf("filled socks_listen = %s", got)
	}
	// A second pass finds nothing missing and leaves the file alone.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	migrated, err = migrateConfigFile(path, data)
	if err != nil || migrated {
		t.Fatalf("second migrate: migrated=%v err=%v", migrated, err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(data) {
		t.Fatal("second migration rewrote a complete config")
	}
}

// A complete config is left byte-identical, however it is formatted.
func TestMigrateConfigCompleteUntouched(t *testing.T) {
	complete := `{"server":"203.0.113.10","port":43117,"psk":"` +
		"abababababababababababababababababababababababababababababababab" +
		`","transport":"auto","mux":"on","mux_trunks":4,"early_reply":false,` +
		`"socks_listen":"127.0.0.1:10867","socks_user":"","socks_pass":"",` +
		`"allow_insecure_bind":false,"server_ip":"","idle_timeout_sec":180,` +
		`"udp_mbps":400,"udp_cc":"delay"}`
	path := writeConfig(t, complete)
	migrated, err := migrateConfigFile(path, []byte(complete))
	if err != nil || migrated {
		t.Fatalf("migrate complete: migrated=%v err=%v", migrated, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != complete {
		t.Fatal("complete config was rewritten")
	}
}

// Non-default user values survive migration exactly, including
// number formatting.
func TestMigrateConfigPreservesValues(t *testing.T) {
	old := `{"server":"198.51.100.7","psk":"` +
		"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" +
		`","port":12345,"udp_mbps":12.50,"socks_user":"alice","early_reply":true}`
	path := writeConfig(t, old)
	migrated, err := migrateConfigFile(path, []byte(old))
	if err != nil || !migrated {
		t.Fatalf("migrate: migrated=%v err=%v", migrated, err)
	}
	fields := readConfigMap(t, path)
	preserved := map[string]string{
		"server":      `"198.51.100.7"`,
		"port":        "12345",
		"udp_mbps":    "12.50",
		"socks_user":  `"alice"`,
		"early_reply": "true",
	}
	for key, want := range preserved {
		if got := string(fields[key]); got != want {
			t.Fatalf("%s = %s, want preserved %s", key, got, want)
		}
	}
}

// A config that does not parse is never overwritten.
func TestMigrateConfigParseErrorUntouched(t *testing.T) {
	broken := `{"server": `
	path := writeConfig(t, broken)
	if _, err := migrateConfigFile(path, []byte(broken)); err == nil {
		t.Fatal("broken config migrated without error")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != broken {
		t.Fatal("broken config was overwritten")
	}
}
