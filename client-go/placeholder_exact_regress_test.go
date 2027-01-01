package main

import (
	"strings"
	"testing"
)

// Only the exact placeholder spellings are unset: a
// value that merely starts with the placeholder
// text is a malformed key, refused as a value and
// never read as the first-run placeholder.
func TestPSKPlaceholderExactSpelling(t *testing.T) {
	for _, s := range []string{
		"REPLACE_WITH_64_HEX_CHARS",
		"REPLACE_WITH_64_HEX_CHARS_FROM_SERVER",
	} {
		if !pskPlaceholder(s) || !validPSKValue(s) {
			t.Errorf("%q not an exact placeholder", s)
		}
		if _, p := configMissingParts(
			"192.0.2.1", "", s); !p {
			t.Errorf("%q PSK not missing", s)
		}
	}
	realHex := strings.Repeat("ab", 32)
	for _, s := range []string{
		"REPLACE_WITH_" + realHex,
		"REPLACE_WITH_64_HEX",
		"REPLACE_WITH_X",
		"REPLACE",
		"REPLACE_WITH_64_HEX_CHARS_EXTRA",
	} {
		if pskPlaceholder(s) {
			t.Errorf("%q read as placeholder", s)
		}
		if validPSKValue(s) {
			t.Errorf("%q validated as a PSK value", s)
		}
		if _, p := configMissingParts(
			"192.0.2.1", "", s); p {
			t.Errorf("%q PSK read as missing placeholder", s)
		}
	}
	if pskPlaceholder(strings.Repeat("0", 64)) ||
		validPSKValue(strings.Repeat("0", 64)) {
		t.Error("all-zero PSK exempted")
	}
}
