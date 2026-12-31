//go:build linux

package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// aclXattrOutcome classifies an ACL xattr read error.
// ENODATA is an absent ACL. EOPNOTSUPP is a filesystem
// that does not support the xattr at all, which on a
// filesystem expected to map ACLs leaves the verdict
// unverifiable rather than proving there is no grant.
func aclXattrOutcome(err error) int {
	switch {
	case err == nil:
		return aclXattrRead
	case errors.Is(err, syscall.ENODATA):
		return aclXattrAbsent
	case errors.Is(err, syscall.EOPNOTSUPP):
		return aclXattrUnsupported
	default:
		return aclXattrFailed
	}
}

// aclAccessBeyondOwner reports whether the POSIX access
// ACL on the open file or directory grants perm (4 read,
// 2 write, 1 execute) beyond the owner. A filesystem
// whose ACLs mode bits cannot bound, an unknown
// filesystem type, or an ACL that cannot be read fails
// closed: the caller treats the object as accessible
// beyond its owner, which refuses a temp, lock or dummy
// creation, drops a ticket cache, and makes a config
// broadly accessible (fatal under strict mode).
func aclAccessBeyondOwner(f *os.File, perm uint16) bool {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return true
	}
	class := fsACLClass(st.Type)
	if class == fsACLUnverifiable {
		return true
	}
	n, err := unix.Fgetxattr(int(f.Fd()),
		"system.posix_acl_access", nil)
	if err != nil {
		return aclXattrFailsClosed(class,
			aclXattrOutcome(err))
	}
	if n <= 0 {
		// A zero-length ACL xattr is not an absent
		// ACL; it cannot be parsed into a verdict.
		return true
	}
	buf := make([]byte, n)
	m, err := unix.Fgetxattr(int(f.Fd()),
		"system.posix_acl_access", buf)
	if err != nil {
		return aclXattrFailsClosed(class,
			aclXattrOutcome(err))
	}
	if m <= 0 {
		return true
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
// bound or whose type is unknown.
func dirACLAccessBeyondOwnerHeld(f *os.File,
	pathOnly, parent bool, perm uint16) bool {
	if pathOnly {
		var st syscall.Statfs_t
		if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil ||
			fsACLClass(st.Type) == fsACLUnverifiable {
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
