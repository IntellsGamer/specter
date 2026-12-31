//go:build !windows

package main

import (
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

// readRegularFile reads at most limit bytes from path,
// refusing a non-regular file from the opened handle
// itself. A file longer than the limit is an error, never
// a silent truncation.
func readRegularFile(path string, limit int64) ([]byte, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

// resolveLinkTarget returns the file a symlinked path
// points at, so a rewrite replaces the target and the link
// itself survives.
func resolveLinkTarget(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}

// createMigratedTemp creates the config migration temp file
// restricted to the owner-only mode before any config bytes
// are written into it. The returned finalize step runs
// after the content is written and synced, before close.
func createMigratedTemp(target string, before os.FileInfo,
	mode os.FileMode) (*os.File, func(*os.File) error, error) {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".config-*.tmp")
	if err != nil {
		return nil, nil, err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, nil, err
	}
	return tmp, nil, nil
}

// createTicketTemp creates a ticket cache temp file
// restricted to the owner before ticket bytes are written
// into it.
func createTicketTemp(dir string) (*os.File, error) {
	tmp, err := os.CreateTemp(dir, ".specter-tickets-*.tmp")
	if err != nil {
		return nil, err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, err
	}
	return tmp, nil
}

// replaceMigratedFile publishes the migration temp file
// over the config file.
func replaceMigratedFile(tmpName, target string) error {
	return os.Rename(tmpName, target)
}

// removeTempFile removes a temp file that was not
// published.
func removeTempFile(path string) {
	_ = os.Remove(path)
}

// configBroadlyReadable reports whether the config file is
// readable by group or others. The mode is read from the
// opened regular file, not from a pathname stat.
func configBroadlyReadable(path string) (bool, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	return fi.Mode().Perm()&0o077 != 0, nil
}

// acquireFileLock takes an exclusive advisory lock on the
// lock file at path, creating it owner-only if needed. A
// planted symlink is refused rather than followed. The
// wait is bounded: a lock held by another process makes
// the caller keep its dirty state and retry on a later
// save instead of stalling a handshake.
func acquireFileLock(path string) (func(), bool) {
	f, err := os.OpenFile(path,
		os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, false
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, false
	}
	for attempt := 0; attempt < 50; attempt++ {
		err = syscall.Flock(int(f.Fd()),
			syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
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
