//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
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

// parentChainBroadlyAccessible checks the parent directory
// of path and every ancestor above it. The parent must not
// be writable by group or others without the sticky bit,
// or owned by another user: either lets someone else
// replace the config or entries beside it. A sticky
// parent (such as a shared temp directory) still protects
// the owner's entries from deletion or replacement. An
// ancestor matters when it is writable by others without
// the sticky bit, or owned by another user, because then
// the child directory on the path can be replaced by
// anyone.
func parentChainBroadlyAccessible(path string) (bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	dir := filepath.Dir(abs)
	for parent := true; ; parent = false {
		fi, err := os.Stat(dir)
		if err != nil {
			return false, err
		}
		if !fi.IsDir() {
			return false, fmt.Errorf(
				"%s is not a directory", dir)
		}
		if ownerInsecureUnix(fi) {
			return true, nil
		}
		mode := fi.Mode()
		if parent {
			if mode.Perm()&0o022 != 0 &&
				mode&os.ModeSticky == 0 {
				return true, nil
			}
		} else if mode.Perm()&0o002 != 0 &&
			mode&os.ModeSticky == 0 {
			return true, nil
		}
		up := filepath.Dir(dir)
		if up == dir {
			return false, nil
		}
		dir = up
	}
}

// fileBroadlyAccessibleUnix establishes the verdict for an
// opened regular file from its own handle: any group or
// other access bit, or an owner other than the effective
// user or root. A POSIX ACL granting a named user or group
// access is reflected in the group bits through the ACL
// mask, so the mode check covers it.
func fileBroadlyAccessibleUnix(fi os.FileInfo) bool {
	return fi.Mode().Perm()&0o077 != 0 ||
		ownerInsecureUnix(fi)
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
	out.broad = fileBroadlyAccessibleUnix(out.info)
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
		fi.Mode().Perm()&0o077 != 0 {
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
		fi.Mode().Perm() != 0600 || ownerInsecureUnix(fi) {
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
// PSK into is never group or world accessible. It reports
// whether the file was created.
func createDummyConfig(path string,
	content []byte) (bool, error) {
	f, err := os.OpenFile(path,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW,
		0600)
	if err != nil {
		return false, err
	}
	info, _ := f.Stat()
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		removeTempFile(path, info)
		return false, err
	}
	if fi, err := f.Stat(); err != nil ||
		fi.Mode().Perm() != 0600 || ownerInsecureUnix(fi) {
		_ = f.Close()
		removeTempFile(path, info)
		if err != nil {
			return false, err
		}
		return false, errors.New(
			"dummy config cannot be restricted to the owner")
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		removeTempFile(path, info)
		return false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		removeTempFile(path, info)
		return false, err
	}
	if err := f.Close(); err != nil {
		removeTempFile(path, info)
		return false, err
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
	if fileBroadlyAccessibleUnix(fi) {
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
