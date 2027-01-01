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
	// The file itself is judged as a parent is: the
	// overlayfs ancestor exception never applies.
	return aclBeyondOwner(f, perm, true, false, true)
}

// aclBeyondOwner is aclAccessBeyondOwner with the POSIX
// grant verdict switchable: in a sticky ancestor holding
// a trusted child, a POSIX write grant cannot replace
// that child, so posixCounts is false there and only
// the filesystem class and an NFSv4 ACL, neither of
// which the sticky bit bounds, can fail the verdict. In
// a sticky parent directory the grant verdict still
// runs, since a named grantee can plant entries beside
// the final component, but the owning-group and other
// entries that merely mirror the mode write bits are
// excused there (stickyParent): the same parent with no
// ACL record passes on its mode, and a present record
// must not refuse it for that mode alone. An overlayfs
// ancestor directory (parent unset, and the type
// overlayfs) is judged as a mapped filesystem for this
// replacement verdict, as overlayAncestorDir describes;
// the parent directory and the file keep the
// unverifiable class and fail closed.
func aclBeyondOwner(f *os.File, perm uint16,
	posixCounts, stickyParent, parent bool) bool {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return true
	}
	class := fsACLClass(st.Type)
	if overlayAncestorDir(st.Type, parent) {
		class = fsACLMapped
	}
	if class == fsACLUnverifiable {
		return true
	}
	// A present NFSv4 ACL is not described by the
	// POSIX ACL xattr, whatever the filesystem type
	// reports. Its presence fails closed rather than
	// being cleared by a synthesized or absent POSIX
	// ACL, and on a filesystem that can carry one an
	// unsupported NFSv4 xattr proves nothing either:
	// only an absent answer clears it there.
	if _, err := unix.Fgetxattr(int(f.Fd()),
		"system.nfs4_acl", nil); err == nil {
		return true
	} else if errors.Is(err, syscall.EOPNOTSUPP) {
		switch st.Type {
		case 0x00C36400, // CephFS
			0x0BD00BD0: // Lustre
			return true
		}
	} else if !errors.Is(err, syscall.ENODATA) {
		return true
	}
	if !posixCounts {
		return false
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
	// The owner comes from the same held handle as the
	// ACL record, so a named-user grant to the owner,
	// to root, or to this process is judged as the
	// access it is rather than a grant beyond the owner.
	fi, err := f.Stat()
	if err != nil {
		return true
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return posixACLGrantsStickyParent(buf[:m], perm,
		stat.Uid, uint32(os.Geteuid()), fi.Mode(),
		stickyParent)
}

// dirACLAccessBeyondOwnerHeld is aclAccessBeyondOwner
// for a held directory handle, so the verdict is bound
// to the directory inode that was traversed. A
// path-only handle (an execute-only directory) cannot
// have its ACL read. Mode bits bound its effective
// grants, but not a latent named grant the mask holds
// at zero: a later chmod of the group bits unmasks it.
// When the directory is the caller's own, that chmod is
// an ordinary operation on it, so the unreadable ACL
// fails closed on a filesystem that can carry one.
// When another owner holds it, unmasking takes that
// owner's chmod, and the owner can already replace
// entries, so the mode verdict stands, with one
// exception: a sticky immediate parent with the group
// write bit set (mode 1730, 1733 and kin) fails closed
// whoever owns it, since that bit is the mask a named
// write grant would be effective through and a named
// grantee there can plant entries beside the final
// component, which the sticky bit does not bound. A
// mapped filesystem that can also carry an NFSv4 ACL
// the POSIX record does not describe — CephFS, Lustre —
// cannot be cleared this way either, since the NFSv4
// presence check needs a readable handle, and neither
// can a filesystem whose ACLs mode bits cannot bound
// or whose type is unknown. An overlayfs ancestor
// directory is judged as a mapped filesystem here,
// as overlayAncestorDir describes, with the same
// carrier exception: execute-only, its upper may
// surface a delete-child grant no readable check can
// clear, so it fails closed sticky or not, while a
// readable overlayfs ancestor passes the presence
// check itself. In a
// sticky ancestor holding a trusted child, a latent or
// effective POSIX grant still cannot replace that
// child, so the unreadable-ACL failure does not apply
// there; the filesystem-class and NFSv4-carrier
// failures above still do, since neither is bounded by
// the sticky bit.
func dirACLAccessBeyondOwnerHeld(f *os.File,
	pathOnly, parent bool, perm uint16,
	stickyProtected, stickyParent bool) bool {
	if pathOnly {
		var st syscall.Statfs_t
		if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
			return true
		}
		class := fsACLClass(st.Type)
		if overlayAncestorDir(st.Type, parent) {
			class = fsACLMapped
		}
		if class == fsACLUnverifiable {
			return true
		}
		if nfs4CarrierPathOnly(st.Type, parent) {
			return true
		}
		if class == fsACLMapped && !stickyProtected {
			fi, err := f.Stat()
			if err != nil {
				return true
			}
			stat, ok := fi.Sys().(*syscall.Stat_t)
			ownerSelfOrUnknown := !ok ||
				int(stat.Uid) == os.Geteuid()
			if pathOnlyMappedDirBroad(parent,
				stickyProtected, fi.Mode(),
				ownerSelfOrUnknown) {
				return true
			}
		}
		return false
	}
	return aclBeyondOwner(f, perm, !stickyProtected,
		stickyParent, parent)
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
