package main

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

// A sticky parent directory is judged on the same terms
// with and without an ACL record: the owning-group and
// other entries that merely mirror the mode write bits
// are excused, a named write grant still counts, and a
// group or other write entry the mode does not mirror
// counts as the grant beyond the mode it is.
func TestStickyParentACLMatrix(t *testing.T) {
	owner, euid := uint32(1000), uint32(1000)
	record := func(entries ...[3]uint32) []byte {
		return posixACLRecord(entries)
	}
	modeOnly := record(
		[3]uint32{0x01, 0o7, 0xffffffff},
		[3]uint32{0x04, 0o7, 0xffffffff},
		[3]uint32{0x10, 0o7, 0xffffffff},
		[3]uint32{0x20, 0o7, 0xffffffff},
	)
	cases := []struct {
		name string
		buf  []byte
		mode os.FileMode
		want bool
	}{
		{"1777 mode-equivalent", modeOnly, 0o777, false},
		{"1775 group mirrored", record(
			[3]uint32{0x01, 0o7, 0xffffffff},
			[3]uint32{0x04, 0o7, 0xffffffff},
			[3]uint32{0x20, 0o5, 0xffffffff},
		), 0o775, false},
		{"1757 other mirrored", record(
			[3]uint32{0x01, 0o7, 0xffffffff},
			[3]uint32{0x04, 0o5, 0xffffffff},
			[3]uint32{0x20, 0o7, 0xffffffff},
		), 0o757, false},
		{"named user write", record(
			[3]uint32{0x01, 0o7, 0xffffffff},
			[3]uint32{0x02, 0o2, 1002},
			[3]uint32{0x04, 0o7, 0xffffffff},
			[3]uint32{0x10, 0o7, 0xffffffff},
			[3]uint32{0x20, 0o7, 0xffffffff},
		), 0o777, true},
		{"named group write", record(
			[3]uint32{0x01, 0o7, 0xffffffff},
			[3]uint32{0x08, 0o2, 1002},
			[3]uint32{0x04, 0o7, 0xffffffff},
			[3]uint32{0x10, 0o7, 0xffffffff},
			[3]uint32{0x20, 0o7, 0xffffffff},
		), 0o777, true},
		{"named user read only", record(
			[3]uint32{0x01, 0o7, 0xffffffff},
			[3]uint32{0x02, 0o4, 1002},
			[3]uint32{0x04, 0o7, 0xffffffff},
			[3]uint32{0x10, 0o7, 0xffffffff},
			[3]uint32{0x20, 0o7, 0xffffffff},
		), 0o777, false},
		{"group write not mirrored", record(
			[3]uint32{0x01, 0o7, 0xffffffff},
			[3]uint32{0x04, 0o7, 0xffffffff},
			[3]uint32{0x20, 0o5, 0xffffffff},
		), 0o755, true},
		{"other write not mirrored", record(
			[3]uint32{0x01, 0o7, 0xffffffff},
			[3]uint32{0x04, 0o5, 0xffffffff},
			[3]uint32{0x20, 0o7, 0xffffffff},
		), 0o755, true},
	}
	for _, c := range cases {
		if got := posixACLGrantsStickyParent(c.buf,
			0o2, owner, euid, c.mode, true); got != c.want {
			t.Errorf("%s: sticky parent grant = %v, want %v",
				c.name, got, c.want)
		}
	}
	// The same mode-equivalent record counts in full
	// without the sticky parent, and for a read verdict
	// the mirrored write excuse does not clear the
	// group and other read entries.
	if !posixACLGrantsStickyParent(modeOnly, 0o2,
		owner, euid, 0o777, false) {
		t.Fatal("non-sticky group/other write not counted")
	}
	if !posixACLGrantsStickyParent(modeOnly, 0o4,
		owner, euid, 0o777, true) {
		t.Fatal("sticky parent read grant excused")
	}
}

// An execute-only directory on a mapped filesystem
// whose ACL cannot be read fails closed when it is the
// caller's own, and when it is a sticky immediate
// parent with the group write bit set, whoever owns
// it: that bit is the mask a named write grant would
// be effective through, and a named grantee there can
// plant entries beside the final component. A sticky
// parent without the group write bit, the same
// directory as an ancestor, and a sticky ancestor
// holding a trusted child pass on their mode.
func TestPathOnlyMappedDirBroadMatrix(t *testing.T) {
	cases := []struct {
		name            string
		parent          bool
		stickyProtected bool
		mode            os.FileMode
		ownerSelf       bool
		want            bool
	}{
		{"1730 parent other owner", true, false,
			os.ModeSticky | 0o730, false, true},
		{"1733 parent other owner", true, false,
			os.ModeSticky | 0o733, false, true},
		{"1730 parent own", true, false,
			os.ModeSticky | 0o730, true, true},
		{"1711 parent other owner", true, false,
			os.ModeSticky | 0o711, false, false},
		{"1711 parent own", true, false,
			os.ModeSticky | 0o711, true, true},
		{"1711 ancestor own", false, false,
			os.ModeSticky | 0o711, true, true},
		{"1713 parent other owner", true, false,
			os.ModeSticky | 0o713, false, false},
		{"1730 ancestor other owner", false, false,
			os.ModeSticky | 0o730, false, false},
		{"1733 sticky ancestor trusted child",
			false, true, os.ModeSticky | 0o733,
			false, false},
		{"0730 parent other owner no sticky",
			true, false, 0o730, false, false},
		{"0711 parent own", true, false,
			0o711, true, true},
		{"0711 ancestor own", false, false,
			0o711, true, true},
		{"1730 ancestor own trusted child",
			false, true, os.ModeSticky | 0o730,
			true, false},
	}
	for _, c := range cases {
		if got := pathOnlyMappedDirBroad(c.parent,
			c.stickyProtected, c.mode,
			c.ownerSelf); got != c.want {
			t.Errorf("%s: broad = %v, want %v",
				c.name, got, c.want)
		}
	}
}

// The placeholder address copied into server_ip is
// refused as a value and does not complete a placeholder
// server; other documentation-range addresses remain
// ordinary literals.
func TestPlaceholderServerIPRefused(t *testing.T) {
	for _, s := range []string{
		"203.0.113.10", "::ffff:203.0.113.10",
		"::ffff:cb00:710a",
	} {
		if !serverIPPlaceholder(s) {
			t.Errorf("serverIPPlaceholder(%q) = false", s)
		}
	}
	for _, s := range []string{
		"", "203.0.113.11", "192.0.2.1",
		"198.51.100.7", "example.com",
	} {
		if serverIPPlaceholder(s) {
			t.Errorf("serverIPPlaceholder(%q) = true", s)
		}
	}
	realPSK := strings.Repeat("ab", 32)
	if s, _ := configMissingParts("203.0.113.10",
		"203.0.113.10", realPSK); !s {
		t.Fatal("placeholder server_ip completed placeholder server")
	}
	if s, _ := configMissingParts("203.0.113.10",
		"192.0.2.1", realPSK); s {
		t.Fatal("real server_ip beside placeholder considered missing")
	}
	for _, content := range []string{
		`{"server_ip":"203.0.113.10"}`,
		`{"server_ip":"::ffff:203.0.113.10"}`,
	} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(
			[]byte(content), &fields); err != nil {
			t.Fatal(err)
		}
		if err := validateConfigFileValues(fields); err == nil {
			t.Fatalf("%s validated, want refusal", content)
		}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(
		[]byte(`{"server_ip":"192.0.2.1"}`),
		&fields); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFileValues(fields); err != nil {
		t.Fatalf("documentation-range server_ip refused: %v", err)
	}
}

// Startup configuration warnings print even at
// SPECTER_LOG=error; routine warnings still follow the
// level.
func TestConfigWarningsBypassLogLevel(t *testing.T) {
	var buf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	oldLevel := logLevel
	log.SetOutput(&buf)
	log.SetFlags(0)
	logLevel = logError
	t.Cleanup(func() {
		log.SetOutput(oldOut)
		log.SetFlags(oldFlags)
		logLevel = oldLevel
	})
	warnConfigf("warning: config accessible beyond its owner")
	logf(logWarn, "routine warning")
	out := buf.String()
	if !strings.Contains(out, "accessible beyond its owner") {
		t.Fatalf("config warning suppressed at error level: %q", out)
	}
	if strings.Contains(out, "routine warning") {
		t.Fatalf("routine warning printed at error level: %q", out)
	}
}

// The eviction tombstone outlives the evicted ticket's
// last fresh instant at the boundary: issued five whole
// seconds in the future, fresh for 120 whole seconds.
func TestTicketTombstoneTTLBoundary(t *testing.T) {
	if ticketTombstoneTTL != 126*time.Second {
		t.Fatalf("ticketTombstoneTTL = %v, want 126s",
			ticketTombstoneTTL)
	}
	// Eviction at a fractional instant: the latest
	// issued-at fresh then is five whole seconds past
	// the whole second, and that ticket stays fresh
	// until just under 126 seconds after the eviction.
	evicted := time.Unix(1_700_000_000, 900_000_000)
	issued := evicted.Unix() + 5
	lastFresh := time.Unix(issued+120, 999_999_999)
	if !evicted.Add(ticketTombstoneTTL).After(lastFresh) {
		t.Fatal("tombstone expires before the evicted " +
			"ticket's last fresh instant")
	}
}
