//go:build darwin

package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// On macOS the mode and owner checks are the access
// verdict. macOS ACLs are not inspected: an ACL can
// grant a named user or group access that the mode bits
// do not show, and there is no interface available here
// to read it from a held handle, so such a grant is a
// residual the verdict does not cover. A config, ticket
// cache or lock file whose only protection against a
// named grant is its mode is judged private here even
// when a macOS ACL grants that access.
func aclAccessBeyondOwner(f *os.File, perm uint16) bool {
	return false
}

func dirACLAccessBeyondOwnerHeld(f *os.File,
	pathOnly bool, perm uint16) bool {
	return false
}

// openHeldDirAt opens the directory named by name under
// a held parent directory handle, without following a
// final link. A negative parent handle opens name as a
// path, for the root directory. An execute-only
// directory that cannot be opened for reading is held
// search-only instead, which still binds traversal,
// identity and rename to that inode; its mode and owner
// are judged from the held handle, and its ACL is the
// residual above.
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
		flags = unix.O_SEARCH | syscall.O_DIRECTORY |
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
