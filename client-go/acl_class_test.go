package main

import "testing"

// Filesystem types whose ACLs cannot be inspected fail
// closed: the unmapped network and foreign filesystems,
// FUSE and virtiofs, 9p, ZFS and NTFS, and any type not
// known to map its ACLs onto the POSIX mask and other
// mode bits. Mapped filesystems answer through the POSIX
// ACL xattr, and mode-only filesystems have no ACL
// grants beyond the mode.
func TestFSACLClass(t *testing.T) {
	unverifiable := map[string]int64{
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
		"ext4":    0xEF53,
		"XFS":     0x58465342,
		"Btrfs":   0x9123683E,
		"tmpfs":   0x01021994,
		"F2FS":    0xF2F52010,
		"overlay": 0x794C7630,
		"JFS":     0x3153464A,
		"CephFS":  0x00C36400,
		"Lustre":  0x0BD00BD0,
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
