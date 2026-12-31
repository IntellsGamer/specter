//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

type fakeDirInfo struct {
	mode os.FileMode
	uid  uint32
}

func (f fakeDirInfo) Name() string { return "dir" }
func (f fakeDirInfo) Size() int64  { return 0 }
func (f fakeDirInfo) Mode() os.FileMode {
	return f.mode
}
func (f fakeDirInfo) ModTime() time.Time { return time.Time{} }
func (f fakeDirInfo) IsDir() bool        { return true }
func (f fakeDirInfo) Sys() any {
	return &syscall.Stat_t{Uid: f.uid}
}

// A sticky group- or world-writable directory protects a
// trusted child entry and not an entry owned by someone
// else; without the sticky bit, group write alone is
// enough to replace the child.
func TestUnixDirBroadlyAccessibleSticky(t *testing.T) {
	me := uint32(os.Geteuid())
	sticky := fakeDirInfo{
		os.ModeDir | os.ModeSticky | 0o777, me}
	if unixDirBroadlyAccessible(sticky, false) {
		t.Fatal("sticky dir with trusted child flagged")
	}
	if !unixDirBroadlyAccessible(sticky, true) {
		t.Fatal("sticky dir with foreign child passed")
	}
	groupWrite := fakeDirInfo{os.ModeDir | 0o770, me}
	if !unixDirBroadlyAccessible(groupWrite, false) {
		t.Fatal("group-writable dir passed")
	}
	plain := fakeDirInfo{os.ModeDir | 0o755, me}
	if unixDirBroadlyAccessible(plain, false) {
		t.Fatal("plain dir flagged")
	}
	foreign := fakeDirInfo{os.ModeDir | 0o700, me + 1}
	if me != 0 && !unixDirBroadlyAccessible(foreign,
		false) {
		t.Fatal("foreign-owned dir passed")
	}
}

// A file in the root directory keeps the root as its
// parent, and the root parent identity captures the root
// inode itself, so a root publish binds to the held root
// handle like any other parent.
func TestSplitParentNameRoot(t *testing.T) {
	cases := []struct{ path, dir, name string }{
		{"/config.json", "/", "config.json"},
		{"/dir/config.json", "/dir", "config.json"},
		{"config.json", ".", "config.json"},
		{"/link/../config.json", "/link/..", "config.json"},
	}
	for _, c := range cases {
		dir, name := splitParentName(c.path)
		if dir != c.dir || name != c.name {
			t.Errorf("splitParentName(%q) = %q %q, want %q %q",
				c.path, dir, name, c.dir, c.name)
		}
	}
	id, err := captureParentIdentity("/config.json")
	if err != nil || !id.ok {
		t.Fatalf("root parent identity: %v %v", id, err)
	}
	again, err := captureParentIdentity("/other.json")
	if err != nil || !id.equal(again) {
		t.Fatalf("root parent identities differ: %v %v %v",
			id, again, err)
	}
}

// A config under the caller's own execute-only
// directory is read, but the directory's ACL cannot be
// read from the held handle, so a latent masked grant
// cannot be ruled out and the verdict fails closed.
func TestReadConfigExecuteOnlyParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("path-only directory handles are Linux")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "xonly")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"),
		0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	read, err := readRegularFileFull(path, 1<<20, true)
	if err != nil {
		t.Fatal(err)
	}
	// Root opens the directory for reading despite the
	// mode, so its ACL is readable and clears; any other
	// owner gets the path-only verdict above.
	wantBroad := os.Geteuid() != 0
	if string(read.data) != "{}" || read.broad != wantBroad ||
		read.checkErr != nil {
		t.Fatalf("execute-only parent read: %q broad %v "+
			"checkErr %v", read.data, read.broad,
			read.checkErr)
	}
}
