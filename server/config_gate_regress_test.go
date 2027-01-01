package main

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// A secret carried as a JSON object key, nested or
// mixed with a placeholder, is still a secret in a
// readable config: auto discovery refuses it and an
// explicit config warns. Only the exact placeholder
// spellings and the all-zero dummy are exempt; a
// REPLACE prefix with a real secret suffix is not.
func TestPSKObjectKeyAndPlaceholderSuffix(t *testing.T) {
	env := map[string]string{
		"SPECTER_PSK": "abababababababababababababababab" +
			"abababababababababababababababab",
	}
	secretBodies := []string{
		`{"psk":{"` + testPSKHex + `":""}}`,
		`{"psk":{"outer":{"` + testPSKHex + `":""}}}`,
		`{"psk":["REPLACE_WITH_64_HEX_CHARS","` +
			testPSKHex + `"]}`,
		`{"psk":"REPLACE_WITH_` + testPSKHex + `"}`,
		`{"psk":["REPLACE_WITH_` + testPSKHex + `"]}`,
		`{"psk":{"key":"REPLACE_WITH_` + testPSKHex + `"}}`,
		`{"psk":{"REPLACE_WITH_` + testPSKHex + `":""}}`,
	}
	for _, body := range secretBodies {
		dir := t.TempDir()
		writeConfig(t, dir, "specter-server.json", body, 0o644)
		if _, err := parseTestConfig(t, "", []string{dir},
			env); err == nil {
			t.Errorf("secret body %s accepted readable auto", body)
		}
		var buf bytes.Buffer
		old := log.Writer()
		log.SetOutput(&buf)
		_, err := parseTestConfig(t,
			dir+"/specter-server.json", nil, env)
		log.SetOutput(old)
		if err != nil {
			t.Errorf("secret body %s explicit: %v", body, err)
		}
		if !bytes.Contains(buf.Bytes(),
			[]byte("contains a PSK")) {
			t.Errorf("secret body %s explicit: no warning in %q",
				body, buf.String())
		}
	}
	placeholderBodies := []string{
		`{"psk":"REPLACE_WITH_64_HEX_CHARS"}`,
		`{"psk":"REPLACE_WITH_64_HEX_CHARS_FROM_SERVER"}`,
		`{"psk":"` + strings.Repeat("0", 64) + `"}`,
		`{"psk":{"REPLACE_WITH_64_HEX_CHARS":""}}`,
		`{"psk":["REPLACE_WITH_64_HEX_CHARS",` +
			`"REPLACE_WITH_64_HEX_CHARS_FROM_SERVER"]}`,
	}
	for _, body := range placeholderBodies {
		dir := t.TempDir()
		writeConfig(t, dir, "specter-server.json", body, 0o644)
		if _, err := parseTestConfig(t, "", []string{dir},
			map[string]string{"SPECTER_PSK": testPSKHex}); err != nil {
			t.Errorf("placeholder body %s refused: %v", body, err)
		}
	}
}

// A masked value nested thousands of levels deep is
// preserved verbatim under an environment override;
// nesting past the decoder limit is still fatal.
func TestMaskedDeepNestingConfig(t *testing.T) {
	env := map[string]string{
		"SPECTER_PSK":      testPSKHex,
		"SPECTER_UDP_MBPS": "250",
	}
	deep := strings.Repeat("[", 2000) + "1e999" +
		strings.Repeat("]", 2000)
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"udp_mbps":`+deep+`}`, 0o600)
	c, err := parseTestConfig(t, p, nil, env)
	if err != nil {
		t.Fatalf("masked deep nesting refused: %v", err)
	}
	if c.udpMbps != 250 {
		t.Fatalf("masked deep nesting udpMbps %v", c.udpMbps)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(deep)) {
		t.Fatal("masked deep nesting not preserved verbatim")
	}
	tooDeep := strings.Repeat("[", configJSONMaxDepth+100) +
		"1" + strings.Repeat("]", configJSONMaxDepth+100)
	dir = t.TempDir()
	p = writeConfig(t, dir, "specter-server.json",
		`{"udp_mbps":`+tooDeep+`}`, 0o600)
	if _, err := parseTestConfig(t, p, nil, env); err == nil {
		t.Fatal("nesting past decoder limit accepted")
	}
}
