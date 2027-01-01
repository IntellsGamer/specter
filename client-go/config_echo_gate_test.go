package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Argument values, environment names, and config key
// names carrying a credential or a chunk of one never
// echo into errors or warnings; only known keys are
// named, and a credential in the server field is not
// quoted by the hostname warning.
func TestSecretEchoArgsEnvKeys(t *testing.T) {
	secret := strings.Repeat("0123456789abcdef", 4)
	chunk := secret[:16]
	for _, args := range [][]string{
		{"-" + secret},
		{"config.json", secret},
		{"config.json", chunk},
	} {
		if _, _, err := parseClientArgs(args); err == nil ||
			strings.Contains(err.Error(), chunk) {
			t.Errorf("args %q error echoes secret: %v",
				args, err)
		}
	}
	if got := safeConfigKeyName(
		"abcdefghijklmnop"); got != "<redacted>" {
		t.Fatalf("split chunk key echoed: %q", got)
	}
	if got := safeConfigKeyName("server"); got != `"server"` {
		t.Fatalf("known key = %q", got)
	}
	for _, body := range []string{
		`{"abcdefghijklmnop":1,"abcdefghijklmnop":2}`,
	} {
		if _, err := parseConfigFields(
			[]byte(body)); err == nil ||
			strings.Contains(err.Error(),
				"abcdefghijklmnop") {
			t.Fatalf("body %s error echoes chunk: %v",
				body, err)
		}
	}
	if _, err := normalizeConfigValue(
		"abcdefghijklmnop", []byte(`1`)); err == nil ||
		strings.Contains(err.Error(),
			"abcdefghijklmnop") {
		t.Fatalf("unknown chunk key echoed: %v", err)
	}

	for _, name := range unknownSpecterEnv([]string{
		"SPECTER_" + secret + "=x",
		"SPECTER_PSK_" + secret + "=x",
		"SPECTER_" + chunk + "=x",
		"SPECTER_DEADBEEF=x",
		"SPECTER_" + strings.ToUpper(secret) + "=x",
		// Underscore-split chunks reassemble the
		// credential across separators.
		"SPECTER_DEAD_BEEF_CAFE=x",
		"SPECTER_AB_CD_EF_GH=x",
		"SPECTER_MY_PASS_123=x",
		"SPECTER_CORRECT_HORSE_BATTERY_STAPLE=x",
	}) {
		t.Errorf("unknown env echoed %q", name)
	}
	// Dotted, spaced, and multi-key split chunks in
	// key position are redacted like any unknown key.
	for _, key := range []string{
		"dead.beef.cafe", "correct horse",
		"chunk-one", "chunk_two",
	} {
		if got := safeConfigKeyName(key); got != "<redacted>" {
			t.Errorf("key %q echoed as %q", key, got)
		}
		body := `{"` + key + `":1,"` + key + `":2}`
		if _, err := parseConfigFields(
			[]byte(body)); err == nil ||
			strings.Contains(err.Error(), key) {
			t.Errorf("duplicate key %q echoed: %v", key, err)
		}
	}
	if got := scrubSecrets(
		"open /tmp/"+chunk+"/config.json: denied",
		"/tmp/"+chunk+"/config.json"); strings.Contains(
		got, chunk) {
		t.Errorf("scrubSecrets left the path: %q", got)
	}
	found := false
	for _, name := range unknownSpecterEnv(
		[]string{"SPECTER_TYPO_NAME=x"}) {
		found = found || name == "SPECTER_TYPO_NAME"
	}
	if !found {
		t.Fatal("plain typo name not warned about")
	}
	// Windows case folding: a case variant of a known
	// name is recognized, an unknown name keeps its
	// spelling.
	for _, name := range unknownSpecterEnvFor(
		[]string{"specter_psk=x", "Specter_Port=1"},
		true) {
		t.Errorf("case variant warned about: %q", name)
	}
	found = false
	for _, name := range unknownSpecterEnvFor(
		[]string{"Specter_Typo=x"}, true) {
		found = found || name == "Specter_Typo"
	}
	if !found {
		t.Fatal("unknown case-folded name not warned about")
	}
}

// A credential pasted into the server field reaches
// the hostname warning as a hostname-shaped string;
// the warning must not quote it. loadConfig exits on
// fatal errors and owns process state, so the load
// runs in a helper process.
func TestHostnameWarningDoesNotQuoteServer(t *testing.T) {
	secret := strings.Repeat("0123456789abcdef", 4)
	if os.Getenv("SPECTER_TEST_HOSTNAME_WARNING") == "1" {
		os.Args = []string{os.Args[0],
			os.Getenv("SPECTER_TEST_CONFIG_PATH")}
		loadConfig()
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	// Two labels, since one 64-character label is not
	// a valid hostname spelling at all.
	body := `{"server":"` + secret[:32] + "." +
		secret[32:] + `","psk":"` +
		strings.Repeat("ab", 32) + `"}`
	if err := os.WriteFile(path, []byte(body),
		0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0],
		"-test.run=^TestHostnameWarningDoesNotQuoteServer$",
		"-test.count=1")
	cmd.Env = append(os.Environ(),
		"SPECTER_TEST_HOSTNAME_WARNING=1",
		"SPECTER_TEST_CONFIG_PATH="+path,
		"SPECTER_LOG=warn")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("loadConfig failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out),
		"server is a hostname") {
		t.Fatalf("hostname warning missing:\n%s", out)
	}
	if strings.Contains(string(out), secret[:16]) {
		t.Fatalf("hostname warning quoted the server value:\n%s",
			out)
	}
}
