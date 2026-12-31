package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Enum values carrying a control character are invalid as
// written, in the file exactly as in the environment:
// trimming must not launder a tab or newline into an
// accepted spelling one client reads and the other
// refuses. Plain-space trimming still works.
func TestEnumControlWhitespaceRefused(t *testing.T) {
	invalid := []string{
		`{"transport":"\ttcp"}`,
		`{"transport":"tcp\n"}`,
		`{"mux":"\roff"}`,
		`{"udp_cc":"\bdelay"}`,
		`{"udp_cc":"aimd\f"}`,
		`{"server":"[::1]"}`,
		`{"server":"example.com/path"}`,
		`{"server":"example.com\\path"}`,
		`{"socks_listen":"[fe80::1%eth0]:1080"}`,
	}
	for _, content := range invalid {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(
			[]byte(content), &fields); err != nil {
			t.Fatal(err)
		}
		if err := validateConfigFileValues(fields); err == nil {
			t.Fatalf("%s validated, want refusal", content)
		}
	}
	for _, value := range []string{
		"\tinfo", "warn\n", " tcp ", "AUTO",
	} {
		got, clean := normalizeEnumValue(value)
		if strings.ContainsAny(value, "\t\n") && clean {
			t.Fatalf("normalizeEnumValue(%q) accepted", value)
		}
		if !strings.ContainsAny(value, "\t\n") &&
			(!clean || got != strings.ToLower(
				strings.TrimSpace(value))) {
			t.Fatalf("normalizeEnumValue(%q) = %q, %v",
				value, got, clean)
		}
	}
	if _, _, err := parseSocksListen(
		"[fe80::1%eth0]:1080"); err == nil {
		t.Fatal("zone socks_listen accepted")
	}
	if host, port, err := parseSocksListen(
		"[::1]:1080"); err != nil || host != "::1" ||
		port != 1080 {
		t.Fatalf("bracketed socks_listen: %q %d %v",
			host, port, err)
	}
}

func freshTicketForTest() []byte {
	ticket := make([]byte, 24)
	binary.BigEndian.PutUint32(ticket,
		uint32(time.Now().Unix()))
	for i := 4; i < 20; i++ {
		ticket[i] = byte(i)
	}
	return ticket
}

// A cache with duplicate keys is unrecoverable as a
// whole, and a ticket entry is read only in canonical
// base64: embedded line breaks and excess padding are
// spellings neither client writes.
func TestTicketCacheDuplicateAndBase64Parity(t *testing.T) {
	ticket := freshTicketForTest()
	encoded := base64.StdEncoding.EncodeToString(ticket)
	good := `{"k":"` + encoded + `"}`
	m, err := parseTicketCache([]byte(good))
	if err != nil || m["k"] != encoded {
		t.Fatalf("good cache: %v %v", m, err)
	}
	for _, content := range []string{
		`{"k":"` + encoded + `","k":"` + encoded + `"}`,
		`{"k":1}`,
		`null`,
		`[]`,
		good + `{}`,
		"{\"k\":\"" + encoded + "\"}\xff",
	} {
		if _, err := parseTicketCache(
			[]byte(content)); err == nil {
			t.Fatalf("cache %q parsed, want refusal", content)
		}
	}
	if raw, ok := decodeTicketEntry(encoded); !ok ||
		string(raw) != string(ticket) {
		t.Fatalf("canonical entry refused: %v", ok)
	}
	for _, value := range []string{
		encoded[:16] + "\r\n" + encoded[16:],
		encoded + "=",
		encoded + "==",
		" " + encoded,
		encoded[:31],
	} {
		if _, ok := decodeTicketEntry(value); ok {
			t.Fatalf("entry %q accepted, want refusal", value)
		}
	}
	// Pruning drops a non-canonical entry instead of
	// merging it forward.
	cache := map[string]string{
		"good": encoded,
		"bad":  encoded[:16] + "\n" + encoded[16:],
	}
	pruneTicketCache(cache, nil)
	if _, ok := cache["good"]; !ok {
		t.Fatal("prune dropped the canonical entry")
	}
	if _, ok := cache["bad"]; ok {
		t.Fatal("prune kept the non-canonical entry")
	}
}
