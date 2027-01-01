//go:build linux

package main

import (
	"os"
	"syscall"
	"testing"
)

// On a container root filesystem the root directory is
// an overlayfs ancestor of every config path. Judged as
// an ancestor it passes on its owner and mode, so a
// config whose parent and file sit on a known local
// filesystem is not broadly accessible for the root
// above them; judged as the immediate parent, and as a
// file, the same inode still fails closed on the
// unverifiable class.
func TestOverlayAncestorRealRoot(t *testing.T) {
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(root.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	if st.Type != fsTypeOverlay {
		t.Skip("root filesystem is not overlayfs")
	}
	fi, err := root.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if ownerInsecureUnix(fi) ||
		unixDirBroadlyAccessible(fi, false) {
		t.Skipf("root directory owner or mode %v is not clean",
			fi.Mode())
	}
	if dirACLAccessBeyondOwnerHeld(root, false, false,
		0o2, false, false) {
		t.Fatal("overlayfs ancestor judged broadly accessible")
	}
	if !dirACLAccessBeyondOwnerHeld(root, false, true,
		0o2, false, false) {
		t.Fatal("overlayfs parent did not fail closed")
	}
	if !aclAccessBeyondOwner(root, 0o2) {
		t.Fatal("overlayfs file verdict did not fail closed")
	}
}
