//go:build darwin

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// aclAccessBeyondOwner reports whether the macOS ACL on
// the open file or directory grants perm (4 read,
// 2 write, 1 execute) beyond the owner. The ACL is read
// from the held handle with fgetattrlist
// ATTR_CMN_EXTENDED_SECURITY, which returns the
// kauth_filesec record, so the verdict is bound to the
// inode that was opened and works without cgo. A
// filesystem that does not carry macOS ACLs with
// ownership intact (anything but a local APFS or HFS
// volume without ignore-ownership), an ACL that cannot
// be read, or a malformed record fails closed: the
// caller treats the object as accessible beyond its
// owner, which refuses a temp, lock or dummy creation,
// drops a ticket cache, and makes a config broadly
// accessible (fatal under strict mode).
func aclAccessBeyondOwner(f *os.File, perm uint16) bool {
	fi, err := f.Stat()
	if err != nil {
		return true
	}
	return darwinACLAccessBeyondOwner(f, perm,
		fi.IsDir(), true)
}

func dirACLAccessBeyondOwnerHeld(f *os.File,
	pathOnly, parent bool, perm uint16,
	stickyProtected, stickyParent bool) bool {
	// A search-only handle is tried like any other:
	// fgetattrlist needs no read access to the
	// directory contents, and a failure fails closed
	// rather than judging by mode bits an ACL grant
	// can widen.
	return darwinACLAccessBeyondOwner(f, perm, true, parent)
}

func darwinACLAccessBeyondOwner(f *os.File, perm uint16,
	isDir, parent bool) bool {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &fs); err != nil {
		return true
	}
	kind := strings.TrimRight(
		string(fs.Fstypename[:]), "\x00")
	if (kind != "apfs" && kind != "hfs") ||
		fs.Flags&unix.MNT_LOCAL == 0 ||
		fs.Flags&unix.MNT_IGNORE_OWNERSHIP != 0 {
		return true
	}
	// uint32 total length, an attrreference (offset and
	// size), then the kauth_filesec record: a 44-byte
	// header and at most 128 entries of 24 bytes.
	buf := make([]byte, 12+44+128*24)
	attrs := unix.Attrlist{
		Bitmapcount: unix.ATTR_BIT_MAP_COUNT,
		Commonattr:  unix.ATTR_CMN_EXTENDED_SECURITY,
	}
	_, _, errno := syscall.Syscall6(
		unix.SYS_FGETATTRLIST, f.Fd(),
		uintptr(unsafe.Pointer(&attrs)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)), 0, 0)
	runtime.KeepAlive(f)
	if errno != 0 {
		return true
	}
	total := int(binary.NativeEndian.Uint32(buf[0:4]))
	start := 4 + int(binary.NativeEndian.Uint32(buf[4:8]))
	size := int(binary.NativeEndian.Uint32(buf[8:12]))
	if total < 12 || total > len(buf) || start < 12 ||
		size < 0 || start+size > total {
		return true
	}
	if size == 0 {
		// On a volume verified above to carry ACLs,
		// an empty extended-security attribute is an
		// absent ACL, not an unreadable one.
		return false
	}
	return darwinACLGrantsFor(buf[start:start+size], perm,
		isDir, parent, darwinSelfGUID())
}

var (
	darwinSelfGUIDOnce  sync.Once
	darwinSelfGUIDValue []byte
)

// darwinSelfGUID is the effective user's GUID as ACL
// entries name it, resolved through mbr_uid_to_uuid: a
// network account's GUID is its directory GUID, not the
// generated FFFFEEEE form of its uid, so synthesizing
// that form would count a grant to the account itself
// as a grant beyond the owner. The generated form is
// the fallback when the resolution fails, which still
// matches a local account and fails closed for a
// network account it cannot name. The lookup runs once;
// the effective user does not change under a running
// client.
func darwinSelfGUID() []byte {
	darwinSelfGUIDOnce.Do(func() {
		uid := uint32(os.Geteuid())
		guid := make([]byte, 16)
		r1, _, _ := syscall_syscall6(
			libc_mbr_uid_to_uuid_trampoline_addr,
			uintptr(uid),
			uintptr(unsafe.Pointer(&guid[0])),
			0, 0, 0, 0)
		if int32(r1) == 0 {
			darwinSelfGUIDValue = guid
			return
		}
		darwinSelfGUIDValue = darwinGeneratedGUID(uid)
	})
	return darwinSelfGUIDValue
}

var libc_mbr_uid_to_uuid_trampoline_addr uintptr

//go:cgo_import_dynamic libc_mbr_uid_to_uuid mbr_uid_to_uuid "/usr/lib/libSystem.B.dylib"

// Implemented in the runtime package (runtime/sys_darwin.go).
func syscall_syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

//go:linkname syscall_syscall6 syscall.syscall6

// openHeldDirAt opens the directory named by name under
// a held parent directory handle, without following a
// final link. A negative parent handle opens name as a
// path, for the root directory. An execute-only
// directory that cannot be opened for reading is held
// search-only instead, which still binds traversal,
// identity and rename to that inode; its mode and owner
// are judged from the held handle, and its ACL from the
// same handle as above.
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
