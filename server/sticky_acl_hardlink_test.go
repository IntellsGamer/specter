package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A sticky directory excuses group/other mode write, but a
// POSIX ACL write grant on it still counts, as in both
// clients. A sticky directory with no ACL grant passes.
func TestCheckDirStickyPOSIXACL(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if _, writable := checkDir(dir); writable {
		// The temporary filesystem may be unverifiable
		// for ACL purposes, which fails closed either
		// way; only a mapped filesystem can show the
		// sticky mode-write excuse.
		f, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		class, ok := fileACLClass(f)
		f.Close()
		if !ok || class == fsACLUnverifiable {
			t.Skip("temporary filesystem ACLs unverifiable")
		}
		t.Fatal("sticky world-writable directory with no ACL grant reported writable")
	}
	acl := make([]byte, 4)
	binary.LittleEndian.PutUint32(acl, 2)
	entry := func(tag, perm uint16, id uint32) {
		var e [8]byte
		binary.LittleEndian.PutUint16(e[0:], tag)
		binary.LittleEndian.PutUint16(e[2:], perm)
		binary.LittleEndian.PutUint32(e[4:], id)
		acl = append(acl, e[:]...)
	}
	entry(0x01, 0o7, 0)    // owner
	entry(0x02, 0o2, 1000) // named user, write
	entry(0x04, 0, 0)      // owning group
	entry(0x10, 0o2, 0)    // mask
	entry(0x20, 0, 0)      // other
	if err := unix.Setxattr(dir,
		"system.posix_acl_access", acl, 0); err != nil {
		t.Skipf("POSIX ACL unavailable: %v", err)
	}
	if err := os.Chmod(dir, os.ModeSticky|0o755); err != nil {
		t.Fatal(err)
	}
	if _, writable := checkDir(dir); !writable {
		t.Fatal("sticky directory with POSIX ACL write grant reported safe")
	}
}

// A target that gains a hard link after it was read is
// refused at the rename point, so the old contents do not
// survive at the other name; the same holds for a temp
// file that gains a link.
func TestRewriteConfigHardlinkAtRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := identityOf(fi)
	if !ok {
		t.Fatal("identity unavailable")
	}
	other := filepath.Join(dir, "other.json")
	if err := os.Link(path, other); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	err = rewriteConfigFile(path, []byte("{\"x\":1}"),
		0o600, id, nil, nil)
	if err == nil {
		t.Fatal("rewrite over hardlinked target accepted")
	}
	for _, p := range []string{path, other} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "{}" {
			t.Fatalf("%s changed: %s", p, data)
		}
	}
}
