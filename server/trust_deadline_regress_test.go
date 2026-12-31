package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The essential-retry deadline runs from the original
// shed, across the flush that unpacks the entry into an
// unacked packet and across a duplicate coalescing
// behind that packet. Admission used to drop the
// deadline entirely, so a frame shed near it rode in
// flight for a fresh interval while the session
// otherwise progressed.
func TestEssentialRetryDeadlineSurvivesFlushAdmission(t *testing.T) {
	s, _ := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	s.fsProven = true
	s.urgentPkts = urgentMaxPkts
	rst := muxEncode(3, muxRST, 0, nil)
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	if len(s.essentialRetry) != 1 {
		t.Fatalf("shed RST not held: retry=%d", len(s.essentialRetry))
	}
	first := time.Now().Add(-essentialRetryDeadline + time.Second)
	for key, e := range s.essentialRetry {
		e.first = first
		s.essentialRetry[key] = e
	}
	s.urgentPkts = 0
	s.urgentTokens = urgentMaxByt
	s.flushEssentialRetry()
	if len(s.unacked) != 1 || len(s.essentialRetry) != 0 {
		t.Fatalf("flush did not admit: unacked=%d retry=%d",
			len(s.unacked), len(s.essentialRetry))
	}
	var pkt *udpPkt
	for _, p := range s.unacked {
		pkt = p
	}
	if !pkt.essentialFirst.Equal(first) {
		t.Fatalf("admitted packet shed time = %v, want original %v",
			pkt.essentialFirst, first)
	}
	// A duplicate coalesces behind the in-flight packet
	// and must not restart the deadline either.
	s.queueMuxCtrl(ctrlPayload(rst)[24:])
	if len(s.unacked) != 1 || len(s.essentialRetry) != 0 {
		t.Fatalf("duplicate not coalesced: unacked=%d retry=%d",
			len(s.unacked), len(s.essentialRetry))
	}
	if !pkt.essentialFirst.Equal(first) {
		t.Fatalf("coalesced duplicate moved shed time to %v, want %v",
			pkt.essentialFirst, first)
	}
	if s.closedFlag.Load() {
		t.Fatal("session closed before the deadline")
	}
	// The deadline passes with the packet still
	// unacknowledged: the next flush closes the
	// session instead of granting a fresh interval
	// from admission.
	past := time.Now().
		Add(-essentialRetryDeadline - time.Second)
	pkt.essentialFirst = past
	for key := range pkt.essentialStamps {
		pkt.essentialStamps[key] = past
	}
	s.flushEssentialRetry()
	if !s.closedFlag.Load() {
		t.Fatal("in-flight essential frame past its shed deadline did not close the session")
	}
}

// A PSK file and a config file under a replaceable
// directory are refused on trust grounds before the
// file is opened for reading. The FIFO proves the
// order: opening it first reported the file type
// instead of the untrusted directory.
func TestTrustCheckedBeforeOpen(t *testing.T) {
	// Ancestors above the temp tree may sit on an
	// unverifiable filesystem, which the trust checks
	// refuse first; pin the mapped class so the test
	// exercises the writable-directory refusal.
	oldFSType := fileFSType
	t.Cleanup(func() { fileFSType = oldFSType })
	fileFSType = func(*os.File) (int64, error) {
		return 0x01021994, nil // tmpfs
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(shared, "psk.txt")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	getenv := func(name string) (string, bool) {
		if name == "SPECTER_PSK_FILE" {
			return fifo, true
		}
		return "", false
	}
	if _, err := loadPSKs(getenv, nil, "", false); err == nil ||
		!strings.Contains(err.Error(), "group/world-writable directory") {
		t.Fatalf("PSK file trust error = %v, want writable-directory refusal before open", err)
	}
	if _, err := loadFileConfig(fifo); err == nil ||
		!strings.Contains(err.Error(), "group/world-writable directory") {
		t.Fatalf("config file trust error = %v, want writable-directory refusal before open", err)
	}
}

// A named-user ACL grant to root, to the file owner, or
// to the effective user does not widen access to
// another account, as on a root-owned file the service
// account reads only through its named entry. Grants
// to anyone else, and group grants including the root
// group, still count.
func TestACLNamedUserTrustedGrants(t *testing.T) {
	build := func(tag uint16, perm uint16, ident uint32) []byte {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, 2)
		entries := []struct {
			tag, perm uint16
			ident     uint32
		}{
			{0x01, 0o6, 0},
			{tag, perm, ident},
			{0x10, 0o6, 0},
			{0x20, 0, 0},
		}
		if tag != 0x04 {
			// A complete record carries the owning
			// group entry as well.
			entries = append(entries, struct {
				tag, perm uint16
				ident     uint32
			}{0x04, 0, 0})
		}
		for _, e := range entries {
			var raw [8]byte
			binary.LittleEndian.PutUint16(raw[0:], e.tag)
			binary.LittleEndian.PutUint16(raw[2:], e.perm)
			binary.LittleEndian.PutUint32(raw[4:], e.ident)
			buf = append(buf, raw[:]...)
		}
		return buf
	}
	// Root-owned file, service account is the reader.
	if aclGrantsBytesFor(build(0x02, 0o4, 1001), 0o4, 0, 1001) {
		t.Fatal("named-user grant to the effective user counted as broad")
	}
	if aclGrantsBytesFor(build(0x02, 0o6, 0), 0o2, 0, 1001) {
		t.Fatal("named-user grant to root counted as broad")
	}
	if aclGrantsBytesFor(build(0x02, 0o6, 1000), 0o2, 1000, 1001) {
		t.Fatal("named-user grant to the owner counted as broad")
	}
	if !aclGrantsBytesFor(build(0x02, 0o4, 1002), 0o4, 0, 1001) {
		t.Fatal("named-user grant to another account missed")
	}
	if !aclGrantsBytesFor(build(0x08, 0o4, 0), 0o4, 0, 1001) {
		t.Fatal("named-group grant to the root group missed")
	}
	if !aclGrantsBytesFor(build(0x04, 0o4, 0), 0o4, 0, 1001) {
		t.Fatal("owning-group grant missed")
	}
	// Without owner context a grant to root still
	// grants nothing root does not already hold.
	if aclGrantsBytes(build(0x02, 0o6, 0), 0o2) {
		t.Fatal("named-user grant to root counted without owner context")
	}
	if !aclGrantsBytes(build(0x02, 0o6, 1002), 0o2) {
		t.Fatal("named-user grant to another account missed without owner context")
	}
}
