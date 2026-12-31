//go:build !windows

package main

import (
	"os"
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
