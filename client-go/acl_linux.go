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

// dirACLAccessBeyondOwnerHeld is aclAccessBeyondOwner
// for a held directory handle, so the verdict is bound
// to the directory inode that was traversed. A
// path-only handle (an execute-only directory) cannot
// have its ACL read; it is judged by its mode bits,
// which bound POSIX ACL grants through the mask, unless
// it sits on a filesystem whose ACLs mode bits cannot
// bound.
func dirACLAccessBeyondOwnerHeld(f *os.File,
	pathOnly bool, perm uint16) bool {
	if pathOnly {
		var st syscall.Statfs_t
		if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil ||
			aclUnmappedFSType(st.Type) {
			return true
		}
		return false
	}
	return aclAccessBeyondOwner(f, perm)
}

// openHeldDirAt opens the directory named by name under
// a held parent directory handle, without following a
// final link. A negative parent handle opens name as a
// path, for the root directory. An execute-only
// directory that cannot be opened for reading is held
// path-only instead, which still binds traversal and
// identity to that inode.
func openHeldDirAt(parentFd int, name string) (
	*os.File, bool, error) {
	flags := os.O_RDONLY | syscall.O_DIRECTORY |
		syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	var fd int
	var err error
	if parentFd < 0 {
		fd, err = unix.Open(name, flags, 0)
	} else {
		fd, err = unix.Openat(parentFd, name, flags, 0)
	}
	if err != nil && errors.Is(err, syscall.EACCES) {
		flags = unix.O_PATH | syscall.O_DIRECTORY |
			syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		if parentFd < 0 {
			fd, err = unix.Open(name, flags, 0)
		} else {
			fd, err = unix.Openat(parentFd, name, flags, 0)
		}
		if err == nil {
			return os.NewFile(uintptr(fd), name), true, nil
		}
	}
	if err != nil {
		return nil, false, err
	}
	return os.NewFile(uintptr(fd), name), false, nil
}
