//go:build linux

package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Filesystem types whose ACLs do not map onto the POSIX
// mask and other mode bits: a grant there can allow access
// a private-looking mode denies, and the POSIX ACL xattr
// does not describe it.
func aclUnmappedFSType(typ int64) bool {
	switch typ {
	case 0x6969, // NFS
		0xFF534D42, // CIFS
		0xFE534D42, // SMB2
		0x517B:     // SMB
		return true
	}
	return false
}

// aclAccessBeyondOwner reports whether the POSIX access
// ACL on the open file or directory grants perm (4 read,
// 2 write, 1 execute) beyond the owner. A filesystem whose
// ACLs mode bits cannot bound, or an ACL that cannot be
// read, fails closed.
func aclAccessBeyondOwner(f *os.File, perm uint16) bool {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil ||
		aclUnmappedFSType(st.Type) {
		return true
	}
	n, err := unix.Fgetxattr(int(f.Fd()),
		"system.posix_acl_access", nil)
	if err != nil {
		return !errors.Is(err, syscall.ENODATA) &&
			!errors.Is(err, syscall.EOPNOTSUPP)
	}
	if n <= 0 {
		return false
	}
	buf := make([]byte, n)
	m, err := unix.Fgetxattr(int(f.Fd()),
		"system.posix_acl_access", buf)
	if err != nil {
		return !errors.Is(err, syscall.ENODATA) &&
			!errors.Is(err, syscall.EOPNOTSUPP)
	}
	return posixACLGrants(buf[:m], perm)
}

// dirACLAccessBeyondOwner is aclAccessBeyondOwner for a
// directory named by path. A directory that cannot be
// opened (execute-only, for example) is judged by its
// mode bits, which bound POSIX ACL grants through the
// mask, unless it sits on a filesystem whose ACLs mode
// bits cannot bound.
func dirACLAccessBeyondOwner(dir string, perm uint16) bool {
	f, err := os.Open(dir)
	if err != nil {
		var st syscall.Statfs_t
		if serr := syscall.Statfs(dir, &st); serr != nil ||
			aclUnmappedFSType(st.Type) {
			return true
		}
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.IsDir() {
		return true
	}
	if st, serr := os.Stat(dir); serr != nil ||
		!os.SameFile(fi, st) {
		return true
	}
	return aclAccessBeyondOwner(f, perm)
}
