//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// openRegularFile opens path without blocking on a FIFO or
// device swapped in after a stat check: the open is
// non-blocking and the opened file itself must be regular.
// An intermediate symlink can only lead to a directory or
// fail; the final component is what could be a FIFO or
// device, and it is checked from the opened handle.
func openRegularFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

// ownerInsecureUnix reports whether a file or directory
// owner is someone other than the effective user or root.
// Another owner can chmod the object or replace entries
// under a directory they own, whatever the mode says.
func ownerInsecureUnix(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	uid := uint32(os.Geteuid())
	return st.Uid != uid && st.Uid != 0
}

// unixDirBroadlyAccessible is the verdict for one
// directory on a traversed path. A directory owned by
// someone else, or writable by group or others, lets
// someone else replace the child entry on the path. The
// sticky bit protects an entry owned by the effective
// user or root from deletion or replacement by others, so
// a sticky group- or world-writable directory is safe
// only when the directory owner and the child entry owner
// both pass: an entry owned by another user can be
// removed by that user from a sticky directory and
// replaced at will.
func unixDirBroadlyAccessible(fi os.FileInfo,
	childOwnerInsecure bool) bool {
	if ownerInsecureUnix(fi) {
		return true
	}
	if fi.Mode().Perm()&0o022 == 0 {
		return false
	}
	return fi.Mode()&os.ModeSticky == 0 || childOwnerInsecure
}

// parentChainBroadlyAccessible checks every directory
// traversed to reach path: the final parent, every
// ancestor, the parent of every symlink traversed, and
// the ancestors of every link target. Checking only the
// lexical ancestors misses a replaceable link parent that
// can repoint the path, and the target ancestors a final
// or intermediate link jumps to. The walk resolves one
// component at a time and records the containing
// directory of each component with that component's owner
// verdict, which is exactly the set of entries someone
// else would have to replace to redirect the path. A
// missing final component is recorded with a trusted
// child owner, for a file about to be created there.
func parentChainBroadlyAccessible(path string) (bool, error) {
	// The absolute form is built without cleaning: a
	// ".." after a symlink resolves against the link
	// target in the kernel, and lexical cleaning would
	// check a different directory than the one opened.
	abs := path
	if !filepath.IsAbs(abs) {
		cwd, err := os.Getwd()
		if err != nil {
			return false, err
		}
		abs = cwd + string(filepath.Separator) + path
	}
	split := func(p string) []string {
		var parts []string
		for _, part := range strings.Split(p,
			string(filepath.Separator)) {
			if part != "" && part != "." {
				parts = append(parts, part)
			}
		}
		return parts
	}
	type dirCheck struct {
		dir                string
		childOwnerInsecure bool
	}
	var checks []dirCheck
	record := func(dir string, childInsecure bool) {
		for i := range checks {
			if checks[i].dir == dir {
				checks[i].childOwnerInsecure =
					checks[i].childOwnerInsecure ||
						childInsecure
				return
			}
		}
		checks = append(checks, dirCheck{dir, childInsecure})
	}
	pending := split(abs)
	current := string(filepath.Separator)
	links := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if part == ".." {
			current = filepath.Dir(current)
			continue
		}
		candidate := filepath.Join(current, part)
		lfi, err := os.Lstat(candidate)
		if err != nil {
			if os.IsNotExist(err) && len(pending) == 0 {
				record(current, false)
				break
			}
			return false, err
		}
		record(current, ownerInsecureUnix(lfi))
		if lfi.Mode()&os.ModeSymlink == 0 {
			current = candidate
			continue
		}
		links++
		if links > 40 {
			return false, fmt.Errorf(
				"%s: too many symbolic links", path)
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return false, err
		}
		if filepath.IsAbs(target) {
			current = string(filepath.Separator)
		}
		pending = append(split(target), pending...)
	}
	for _, check := range checks {
		fi, err := os.Stat(check.dir)
		if err != nil {
			return false, err
		}
		if !fi.IsDir() {
			return false, fmt.Errorf(
				"%s is not a directory", check.dir)
		}
		if unixDirBroadlyAccessible(fi,
			check.childOwnerInsecure) {
			return true, nil
		}
		// An ACL write grant beyond the owner replaces
		// entries like a group or other write bit. It
		// is checked even under the sticky bit: on a
		// filesystem whose ACLs mode bits cannot
		// bound, neither the mode nor the sticky bit
		// proves a grant cannot replace entries.
		if dirACLAccessBeyondOwner(check.dir, 0o2) {
			return true, nil
		}
	}
	return false, nil
}

// fileBroadlyAccessibleUnix establishes the verdict for an
// opened regular file from its own handle: any group or
// other access bit, an owner other than the effective
// user or root, or an ACL grant beyond the owner on a
// filesystem whose ACLs mode bits cannot bound.
func fileBroadlyAccessibleUnix(fi os.FileInfo,
	f *os.File) bool {
	if fi.Mode().Perm()&0o077 != 0 ||
		ownerInsecureUnix(fi) {
		return true
	}
	return f != nil && aclAccessBeyondOwner(f, 0o7)
}

// readRegularFileFull reads at most limit bytes and
// establishes the broad-access verdict for the same opened
// handle (and, when requested, the parent chain), so a
// path swapped between reading and checking cannot
// substitute a different file for the check.
func readRegularFileFull(path string, limit int64,
	includeParent bool) (regularFileRead, error) {
	var out regularFileRead
	f, err := openRegularFile(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	if out.info, err = f.Stat(); err != nil {
		return out, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return out, err
	}
	if int64(len(data)) > limit {
		return out, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	out.data = data
	out.broad = fileBroadlyAccessibleUnix(out.info, f)
	if includeParent && !out.broad {
		out.broad, out.checkErr =
			parentChainBroadlyAccessible(path)
	}
	return out, nil
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	read, err := readRegularFileFull(path, limit, false)
	return read.data, err
}

// pathPresent reports whether path names an existing
// object, counting a dangling link as present.
func pathPresent(path string) (bool, error) {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// syncParentDir flushes the directory containing path,
// best effort.
func syncParentDir(path string) {
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// resolveLinkTarget returns the file a symlinked path
// points at, so a rewrite replaces the target and the link
// itself survives. The result is rechecked by identity at
// publish time.
func resolveLinkTarget(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}

// createMigratedTemp creates the config migration temp
// file restricted to the owner-only mode before any config
// bytes are written into it, and verifies the restriction
// on the created handle.
func createMigratedTemp(target string, before os.FileInfo,
	mode os.FileMode) (*os.File, func(*os.File) error, error) {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".config-*.tmp")
	if err != nil {
		return nil, nil, err
	}
	if err := tmp.Chmod(mode); err != nil {
		info, _ := tmp.Stat()
		name := tmp.Name()
		_ = tmp.Close()
		removeTempFile(name, info)
		return nil, nil, err
	}
	if fi, err := tmp.Stat(); err != nil ||
		fi.Mode().Perm()&0o077 != 0 ||
		aclAccessBeyondOwner(tmp, 0o7) {
		info, _ := tmp.Stat()
		name := tmp.Name()
		_ = tmp.Close()
		removeTempFile(name, info)
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, errors.New(
			"config temp file cannot be restricted to the owner")
	}
	return tmp, nil, nil
}

// createTicketTemp creates a ticket cache temp file
// restricted to the owner before ticket bytes are written
// into it, verified on the created handle.
func createTicketTemp(dir string) (*os.File, error) {
	tmp, err := os.CreateTemp(dir, ".specter-tickets-*.tmp")
	if err != nil {
		return nil, err
	}
	if err := tmp.Chmod(0600); err != nil {
		info, _ := tmp.Stat()
		name := tmp.Name()
		_ = tmp.Close()
		removeTempFile(name, info)
		return nil, err
	}
	if fi, err := tmp.Stat(); err != nil ||
		fi.Mode().Perm() != 0600 || ownerInsecureUnix(fi) ||
		aclAccessBeyondOwner(tmp, 0o7) {
		info, _ := tmp.Stat()
		name := tmp.Name()
		_ = tmp.Close()
		removeTempFile(name, info)
		if err != nil {
			return nil, err
		}
		return nil, errors.New(
			"ticket cache cannot be restricted to the owner")
	}
	return tmp, nil
}

// createDummyConfig creates the first-run dummy config
// owner-only, verified on the created handle before the
// content lands, so the file the user is about to put a
// PSK into is never group or world accessible. A parent
// chain someone else can replace entries in refuses
// creation outright: the dummy sits there until the user
// fills it in, and a replaceable parent lets another
// account swap it for a broadly accessible file or a link
// in between. Creation happens under a held parent
// directory handle and the created identity is verified
// against the path afterwards, so a parent swapped during
// creation cannot redirect the dummy. It reports whether
// the file was created.
func createDummyConfig(path string,
	content []byte) (bool, error) {
	if broad, err := parentChainBroadlyAccessible(path); err != nil ||
		broad {
		if err != nil {
			return false, err
		}
		return false, errors.New(
			"dummy config parent directory is accessible " +
				"or replaceable beyond its owner; " +
				"restrict it before creating a config there")
	}
	// Split without cleaning, so a ".." after a symlink
	// in the parent resolves against the link target
	// exactly as the checked walk resolved it.
	dir, name := ".", path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		dir, name = path[:i], path[i+1:]
		if dir == "" {
			dir = "/"
		}
	}
	if name == "" || name == "." || name == ".." {
		return false, fmt.Errorf(
			"%s is not a regular file", path)
	}
	parent, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer parent.Close()
	parentInfo, err := parent.Stat()
	if err != nil || !parentInfo.IsDir() {
		return false, fmt.Errorf(
			"%s is not a directory", dir)
	}
	if st, err := os.Stat(dir); err != nil ||
		!os.SameFile(parentInfo, st) {
		return false, errors.New(
			"dummy config parent changed since it was checked")
	}
	fd, err := unix.Openat(int(parent.Fd()), name,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW,
		0600)
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, _ := f.Stat()
	removeCreated := func() {
		_ = f.Close()
		// Remove only the file created under the held
		// parent, and only while that entry still
		// names it.
		if fd2, err := unix.Openat(int(parent.Fd()),
			name, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil {
			f2 := os.NewFile(uintptr(fd2), path)
			fi2, serr := f2.Stat()
			_ = f2.Close()
			if serr == nil && info != nil &&
				os.SameFile(info, fi2) {
				_ = unix.Unlinkat(
					int(parent.Fd()), name, 0)
			}
		}
	}
	if err := f.Chmod(0600); err != nil {
		removeCreated()
		return false, err
	}
	if fi, err := f.Stat(); err != nil ||
		fi.Mode().Perm() != 0600 || ownerInsecureUnix(fi) ||
		aclAccessBeyondOwner(f, 0o7) {
		removeCreated()
		if err != nil {
			return false, err
		}
		return false, errors.New(
			"dummy config cannot be restricted to the owner")
	}
	if _, err := f.Write(content); err != nil {
		removeCreated()
		return false, err
	}
	if err := f.Sync(); err != nil {
		removeCreated()
		return false, err
	}
	if err := f.Close(); err != nil {
		removeCreated()
		return false, err
	}
	if st, err := os.Lstat(path); err != nil ||
		!st.Mode().IsRegular() || info == nil ||
		!os.SameFile(info, st) {
		// The path no longer names the created file:
		// remove the created file under the held
		// parent and refuse, rather than report a
		// dummy the user would fill through a swapped
		// path.
		removeCreated()
		return false, errors.New(
			"dummy config parent changed since it was checked")
	}
	return true, nil
}

// verifyPublishIdentity rechecks that tmpName and target
// still name the exact files that were checked, so a temp
// path swapped for a link or another file is refused
// instead of renamed into place. A nil targetInfo means
// the target must still be absent.
func verifyPublishIdentity(tmpName, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	fi, err := os.Lstat(tmpName)
	if err != nil || !fi.Mode().IsRegular() ||
		tmpInfo == nil || !os.SameFile(tmpInfo, fi) {
		return errors.New(
			"temp file changed since it was written")
	}
	if targetInfo == nil {
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			return errors.New(
				"target appeared since it was read")
		}
		return nil
	}
	fi, err = os.Lstat(target)
	if err != nil || !fi.Mode().IsRegular() ||
		!os.SameFile(targetInfo, fi) {
		return errors.New(
			"target changed since it was checked")
	}
	return nil
}

// replaceMigratedFile publishes the migration temp file
// over the config file after identity-checking both.
func replaceMigratedFile(tmpName, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	if err := verifyPublishIdentity(tmpName, target,
		tmpInfo, targetInfo); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}

// publishTicketTemp renames the ticket temp file over the
// cache file after identity-checking both.
func publishTicketTemp(tmpName, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	if err := verifyPublishIdentity(tmpName, target,
		tmpInfo, targetInfo); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}

// removeTempFile removes a temp file that was not
// published, but only when the path still names the exact
// file that was created: a path swapped or replanted
// after publishing is left alone.
func removeTempFile(path string, expected os.FileInfo) {
	if path == "" || expected == nil {
		return
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() ||
		!os.SameFile(expected, fi) {
		return
	}
	_ = os.Remove(path)
}

// configBroadlyAccessible reports whether the config file
// is accessible beyond its owner, or sits in a parent
// directory where someone else can plant or replace
// entries, or under an ancestor someone else can replace.
func configBroadlyAccessible(path string) (bool, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if fileBroadlyAccessibleUnix(fi, f) {
		return true, nil
	}
	return parentChainBroadlyAccessible(path)
}

func configBroadlyReadable(path string) (bool, error) {
	return configBroadlyAccessible(path)
}

// acquireFileLock takes an exclusive advisory lock on the
// lock file at path, creating it owner-only if needed. A
// planted symlink is refused rather than followed, a lock
// file owned by another user is refused, and a broad mode
// under the effective user's ownership is tightened
// before locking. After locking, the path is rechecked to
// still name the locked file, so an unlink-and-recreate
// swap cannot split the lock between two files. The wait
// is bounded.
func acquireFileLock(path string) (func(), bool) {
	f, err := os.OpenFile(path,
		os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, false
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() ||
		ownerInsecureUnix(fi) {
		_ = f.Close()
		return nil, false
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0600); err != nil {
			_ = f.Close()
			return nil, false
		}
	}
	if aclAccessBeyondOwner(f, 0o7) {
		_ = f.Close()
		return nil, false
	}
	for attempt := 0; attempt < 50; attempt++ {
		err = syscall.Flock(int(f.Fd()),
			syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// The locked file must still be the file
			// the path names; otherwise another
			// process can lock the replacement and
			// both believe they hold the lock.
			if st, serr := os.Lstat(path); serr != nil ||
				!os.SameFile(fi, st) {
				_ = syscall.Flock(int(f.Fd()),
					syscall.LOCK_UN)
				_ = f.Close()
				return nil, false
			}
			return func() {
				_ = syscall.Flock(int(f.Fd()),
					syscall.LOCK_UN)
				_ = f.Close()
			}, true
		}
		if err != syscall.EWOULDBLOCK {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = f.Close()
	return nil, false
}
