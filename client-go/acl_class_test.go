package main

import (
	"encoding/binary"
	"testing"
)

// Filesystem types whose ACLs cannot be inspected fail
// closed: the unmapped network and foreign filesystems,
// FUSE and virtiofs, 9p, ZFS and NTFS, and any type not
// known to map its ACLs onto the POSIX mask and other
// mode bits. Mapped filesystems answer through the POSIX
// ACL xattr, and mode-only filesystems have no ACL
// grants beyond the mode.
func TestFSACLClass(t *testing.T) {
	unverifiable := map[string]int64{
		"overlay":  0x794C7630,
		"NFS":      0x6969,
		"CIFS":     0xFF534D42,
		"SMB2":     0xFE534D42,
		"SMB":      0x517B,
		"FUSE":     0x65735546,
		"virtiofs": 0x65735546,
		"9p":       0x01021997,
		"ZFS":      0x2FC12FC1,
		"NTFS":     0x5346544E,
		"NTFS3":    0x7366746E,
		"VFAT":     0x4D44,
		"exFAT":    0x2011BAB0,
		"UDF":      0x15013346,
		"HFS+":     0x482B,
		"AFS":      0x5346414F,
		"unknown":  0xDEADBEEF,
		"zero":     0,
	}
	for name, typ := range unverifiable {
		if got := fsACLClass(typ); got != fsACLUnverifiable {
			t.Errorf("%s (%#x) class %d, want unverifiable",
				name, typ, got)
		}
		for _, outcome := range []int{
			aclXattrRead, aclXattrAbsent,
			aclXattrUnsupported, aclXattrFailed,
		} {
			if !aclXattrFailsClosed(fsACLClass(typ), outcome) {
				t.Errorf("%s outcome %d did not fail closed",
					name, outcome)
			}
		}
	}
	mapped := map[string]int64{
		"ext4":   0xEF53,
		"XFS":    0x58465342,
		"Btrfs":  0x9123683E,
		"tmpfs":  0x01021994,
		"F2FS":   0xF2F52010,
		"JFS":    0x3153464A,
		"CephFS": 0x00C36400,
		"Lustre": 0x0BD00BD0,
	}
	for name, typ := range mapped {
		if got := fsACLClass(typ); got != fsACLMapped {
			t.Errorf("%s (%#x) class %d, want mapped",
				name, typ, got)
		}
	}
	modeOnly := map[string]int64{
		"ramfs":    0x858458F6,
		"SquashFS": 0x73717368,
		"EROFS":    0xE0F5E1E2,
		"ISO9660":  0x9660,
	}
	for name, typ := range modeOnly {
		if got := fsACLClass(typ); got != fsACLModeOnly {
			t.Errorf("%s (%#x) class %d, want mode-only",
				name, typ, got)
		}
	}
}

// An overlayfs ancestor directory is the one
// unverifiable class judged on the replacement
// criteria instead of failing closed on the class
// alone. The same type as the immediate parent, and
// every other unverifiable type in an ancestor, still
// fail closed; the class itself stays unverifiable, so
// the file verdict is unchanged.
func TestOverlayAncestorDir(t *testing.T) {
	cases := []struct {
		name   string
		typ    int64
		parent bool
		want   bool
	}{
		{"overlay ancestor", fsTypeOverlay, false, true},
		{"overlay parent", fsTypeOverlay, true, false},
		{"NFS ancestor", 0x6969, false, false},
		{"FUSE ancestor", 0x65735546, false, false},
		{"unknown ancestor", 0xDEADBEEF, false, false},
		{"tmpfs ancestor", 0x01021994, false, false},
	}
	for _, c := range cases {
		if got := overlayAncestorDir(c.typ,
			c.parent); got != c.want {
			t.Errorf("%s: overlayAncestorDir(%#x, %v) = %v, want %v",
				c.name, c.typ, c.parent, got, c.want)
		}
	}
	if got := fsACLClass(fsTypeOverlay); got !=
		fsACLUnverifiable {
		t.Errorf("overlayfs class %d, want unverifiable",
			got)
	}
}

// An ACL xattr that cannot be read fails closed except
// where its absence proves there is no grant: an absent
// ACL on a mapped filesystem, and an absent or
// unsupported ACL on a mode-only filesystem.
// Unsupported on a mapped filesystem is unverifiable,
// not proof of privacy.
func TestACLXattrFailsClosed(t *testing.T) {
	cases := []struct {
		class, outcome int
		want           bool
	}{
		{fsACLMapped, aclXattrRead, false},
		{fsACLMapped, aclXattrAbsent, false},
		{fsACLMapped, aclXattrUnsupported, true},
		{fsACLMapped, aclXattrFailed, true},
		{fsACLModeOnly, aclXattrRead, false},
		{fsACLModeOnly, aclXattrAbsent, false},
		{fsACLModeOnly, aclXattrUnsupported, false},
		{fsACLModeOnly, aclXattrFailed, true},
		{fsACLUnverifiable, aclXattrRead, true},
		{fsACLUnverifiable, aclXattrAbsent, true},
		{fsACLUnverifiable, aclXattrUnsupported, true},
		{fsACLUnverifiable, aclXattrFailed, true},
	}
	for _, c := range cases {
		if got := aclXattrFailsClosed(c.class,
			c.outcome); got != c.want {
			t.Errorf("class %d outcome %d = %v, want %v",
				c.class, c.outcome, got, c.want)
		}
	}
}

// A malformed ACE fails closed: declared sizes that run
// past the ACL, entries too short for a header and mask,
// and trustee SIDs that do not fit inside the entry are
// rejected without reading past the buffer. A well-formed
// allow entry parses its trustee, and an object entry
// with unmodelled flag bits parses unidentified.
func TestParseACEMalformedBounds(t *testing.T) {
	for _, c := range []struct {
		aclSize, offset, aceSize int
		want                     bool
	}{
		{8, 8, 8, false},    // no room for the entry
		{16, 8, 8, true},    // exact fit
		{16, 8, 12, false},  // runs past the ACL
		{64, 4, 16, false},  // inside the ACL header
		{64, 8, 4, false},   // shorter than header+mask
		{64, 8, 0, false},   // zero size
		{64, 60, 8, false},  // tail overrun
		{0, 8, 8, false},    // empty ACL
		{64, 8, 56, true},   // exact tail fit
		{-1, 8, 8, false},   // negative ACL size
		{64, -8, 16, false}, // negative offset
	} {
		if got := aceBoundsOK(c.aclSize, c.offset,
			c.aceSize); got != c.want {
			t.Errorf("aceBoundsOK(%d,%d,%d) = %v, want %v",
				c.aclSize, c.offset, c.aceSize, got, c.want)
		}
	}
	sid := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	build := func(typ byte, mask uint32, body []byte) []byte {
		buf := make([]byte, 8+len(body))
		buf[0] = typ
		binary.LittleEndian.PutUint16(buf[2:4],
			uint16(len(buf)))
		binary.LittleEndian.PutUint32(buf[4:8], mask)
		copy(buf[8:], body)
		return buf
	}
	typ, _, mask, gotSID, ok := parseACE(build(0, 1, sid))
	if !ok || typ != 0 || mask != 1 || gotSID != "S-1-5-18" {
		t.Fatalf("valid ACE: typ=%d mask=%d sid=%q ok=%v",
			typ, mask, gotSID, ok)
	}
	bad := map[string][]byte{
		"empty":         {},
		"short":         {0, 0, 4, 0},
		"size mismatch": build(0, 1, sid),
		"no sid":        build(0, 1, nil),
		"short sid":     build(0, 1, sid[:8]),
		"sid overrun":   build(0, 1, sid[:11]),
		"bad revision":  build(0, 1, append([]byte{2}, sid[1:]...)),
		"count overrun": build(0, 1, append([]byte{1, 15}, sid[2:]...)),
		"object short":  build(5, 1, []byte{1, 0}),
		"object no sid": build(5, 1, []byte{0, 0, 0, 0}),
		"object guid cut": build(5, 1,
			append([]byte{1, 0, 0, 0}, make([]byte, 8)...)),
	}
	bad["size mismatch"][2] = 0xff
	for name, buf := range bad {
		if _, _, _, _, ok := parseACE(buf); ok {
			t.Errorf("%s: malformed ACE parsed", name)
		}
	}
	// Object entry with both GUIDs present.
	body := append([]byte{3, 0, 0, 0}, make([]byte, 32)...)
	body = append(body, sid...)
	if _, _, _, gotSID, ok := parseACE(build(11, 2, body)); !ok ||
		gotSID != "S-1-5-18" {
		t.Fatalf("object ACE: sid=%q ok=%v", gotSID, ok)
	}
	// Unmodelled object flags: unidentified trustee.
	body = append([]byte{4, 0, 0, 0}, sid...)
	if _, _, _, gotSID, ok := parseACE(build(5, 1, body)); !ok ||
		gotSID != "" {
		t.Fatalf("unmodelled flags: sid=%q ok=%v", gotSID, ok)
	}
	// A deny entry needs no trustee reading.
	if _, _, _, gotSID, ok := parseACE(build(1, 1, nil)); !ok ||
		gotSID != "" {
		t.Fatalf("deny ACE: sid=%q ok=%v", gotSID, ok)
	}
}

// A parent identity only matches itself when both sides
// were captured; an uncaptured identity matches nothing.
func TestParentIdentityEqual(t *testing.T) {
	a := parentIdentity{a: 1, b: 2, ok: true}
	if !a.equal(a) {
		t.Fatal("identity does not equal itself")
	}
	if a.equal(parentIdentity{a: 1, b: 3, ok: true}) ||
		a.equal(parentIdentity{}) ||
		(parentIdentity{}).equal(parentIdentity{}) {
		t.Fatal("distinct or uncaptured identities matched")
	}
}

// A parent identity distinguishes the wider identity
// words and the form they were captured in, so a legacy
// volume-serial identity never matches a FileIdInfo one.
func TestParentIdentityWideWords(t *testing.T) {
	a := parentIdentity{a: 1, b: 2, c: 3, d: 1, ok: true}
	if a.equal(parentIdentity{a: 1, b: 2, c: 4, d: 1,
		ok: true}) ||
		a.equal(parentIdentity{a: 1, b: 2, c: 3, d: 2,
			ok: true}) {
		t.Fatal("wide identity words ignored")
	}
}

// The Darwin ACL record parser grants only on permit
// entries beyond the owner: deny-only and owner entries
// pass, inherit-only entries do not apply to the object
// itself, an add-file grant counts for a parent but not
// for an ancestor, a delete-child grant counts for
// both, and a malformed record fails closed.
func TestDarwinACLGrants(t *testing.T) {
	build := func(aces ...[3]uint32) []byte {
		// Each ace is guid seed, flags, rights. The
		// owner guid is seed 1 repeated.
		buf := make([]byte, 44+len(aces)*24)
		put32 := func(off int, v uint32) {
			buf[off] = byte(v)
			buf[off+1] = byte(v >> 8)
			buf[off+2] = byte(v >> 16)
			buf[off+3] = byte(v >> 24)
		}
		put32(0, 0x012cc16d)
		for i := 0; i < 16; i++ {
			buf[4+i] = 1
		}
		put32(36, uint32(len(aces)))
		for i, ace := range aces {
			base := 44 + i*24
			for j := 0; j < 16; j++ {
				buf[base+j] = byte(ace[0])
			}
			put32(base+16, ace[1])
			put32(base+20, ace[2])
		}
		return buf
	}
	const (
		// The kind is the low nibble of the flags
		// word, and generic rights sit at bits 21-24
		// of the rights word.
		permit         = 1
		deny           = 2
		onlyInherit    = 1 << 8
		readData       = 1 << 1
		addFile        = 1 << 2
		deleteChild    = 1 << 6
		genericAll     = 1 << 21
		genericExecute = 1 << 22
		genericWrite   = 1 << 23
		genericRead    = 1 << 24
	)
	noACL := build()
	noACL[36], noACL[37], noACL[38], noACL[39] =
		0xff, 0xff, 0xff, 0xff
	cases := []struct {
		name   string
		buf    []byte
		perm   uint16
		isDir  bool
		parent bool
		want   bool
	}{
		{"no acl", noACL, 0o7, false, true, false},
		{"empty", build(), 0o7, false, true, false},
		{"deny only", build([3]uint32{2, deny,
			readData | addFile | deleteChild}),
			0o7, true, true, false},
		{"owner permit", build([3]uint32{1, permit,
			readData}), 0o7, false, true, false},
		{"other read", build([3]uint32{2, permit,
			readData}), 0o7, false, true, true},
		{"other read, write perm", build(
			[3]uint32{2, permit, readData}),
			0o2, false, true, false},
		{"inherit only", build([3]uint32{2,
			permit | onlyInherit, readData}),
			0o7, false, true, false},
		{"add file parent", build([3]uint32{2,
			permit, addFile}), 0o2, true, true, true},
		{"add file ancestor", build([3]uint32{2,
			permit, addFile}), 0o2, true, false, false},
		{"delete child ancestor", build(
			[3]uint32{2, permit, deleteChild}),
			0o2, true, false, true},
		{"generic read", build([3]uint32{2, permit,
			genericRead}), 0o4, false, true, true},
		{"generic read, write perm", build(
			[3]uint32{2, permit, genericRead}),
			0o2, false, true, false},
		{"generic write parent", build(
			[3]uint32{2, permit, genericWrite}),
			0o2, true, true, true},
		{"generic write ancestor", build(
			[3]uint32{2, permit, genericWrite}),
			0o2, true, false, false},
		{"generic all ancestor", build(
			[3]uint32{2, permit, genericAll}),
			0o2, true, false, true},
		{"generic execute", build([3]uint32{2,
			permit, genericExecute}),
			0o1, false, true, true},
		{"generic deny", build([3]uint32{2, deny,
			genericAll}), 0o7, false, true, false},
		{"unknown kind", build([3]uint32{2, 0,
			readData}), 0o7, false, true, true},
		{"high-bit kind", build([3]uint32{2,
			0x10000000, readData}),
			0o7, false, true, true},
		{"unknown right", build([3]uint32{2, permit,
			1 << 25}), 0o7, false, true, true},
		{"malformed", []byte{1, 2, 3},
			0o7, false, true, true},
	}
	for _, c := range cases {
		if got := darwinACLGrantsFor(c.buf, c.perm,
			c.isDir, c.parent, nil); got != c.want {
			t.Errorf("%s: got %v want %v",
				c.name, got, c.want)
		}
	}
}

// An execute-only directory on a filesystem that can
// carry an NFSv4 ACL fails closed on the carrier
// alone, overlayfs ancestors included: the presence
// check needs a readable handle, and a delete-child
// grant there is bounded by neither mode nor sticky
// bit. A readable overlayfs ancestor is judged by
// that check itself, not by this table.
func TestNFS4CarrierPathOnly(t *testing.T) {
	cases := []struct {
		name   string
		typ    int64
		parent bool
		want   bool
	}{
		{"overlay ancestor", fsTypeOverlay, false, true},
		{"overlay parent", fsTypeOverlay, true, false},
		{"cephfs ancestor", 0x00C36400, false, true},
		{"cephfs parent", 0x00C36400, true, true},
		{"lustre ancestor", 0x0BD00BD0, false, true},
		{"ext4 ancestor", 0xEF53, false, false},
		{"tmpfs ancestor", 0x01021994, false, false},
	}
	for _, c := range cases {
		if got := nfs4CarrierPathOnly(c.typ,
			c.parent); got != c.want {
			t.Errorf("%s: nfs4CarrierPathOnly(%#x, %v) = %v, want %v",
				c.name, c.typ, c.parent, got, c.want)
		}
	}
}
