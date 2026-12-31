//go:build !windows && !linux && !darwin

package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// On Unix platforms other than Linux and macOS there
// is no interface here to read platform ACLs, and an
// ACL can grant a named user or group access that the
// mode bits do not show. The verdict therefore fails
// closed, as it does for an unreadable ACL on Linux
// and macOS: the object is treated as accessible
// beyond its owner, which refuses a temp, lock or
// dummy creation, drops a ticket cache, and makes a
// config broadly accessible. An execute-only directory
// on these platforms cannot be held for traversal, so
// a path through one fails to open rather than passing
// unchecked.
func aclAccessBeyondOwner(f *os.File, perm uint16) bool {
	return true
}

func dirACLAccessBeyondOwnerHeld(f *os.File,
	pathOnly, parent bool, perm uint16,
	stickyProtected, stickyParent bool) bool {
	return true
}

// openHeldDirAt opens the directory named by name under
// a held parent directory handle, without following a
// final link. A negative parent handle opens name as a
// path, for the root directory.
func openHeldDirAt(parentFd int, name string) (
	*os.File, bool, error) {
	// O_NONBLOCK beside O_DIRECTORY: a FIFO swapped
	// in for the directory between the entry check
	// and this open must refuse, never block.
	flags := os.O_RDONLY | syscall.O_DIRECTORY |
		syscall.O_NONBLOCK | syscall.O_NOFOLLOW |
		syscall.O_CLOEXEC
	var fd int
	var err error
	if parentFd < 0 {
		fd, err = unix.Open(name, flags, 0)
	} else {
		fd, err = unix.Openat(parentFd, name, flags, 0)
	}
	if err != nil {
		return nil, false, err
	}
	return os.NewFile(uintptr(fd), name), false, nil
}
