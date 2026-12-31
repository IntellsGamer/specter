//go:build !windows

package main

import (
	"crypto/rand"
	"encoding/hex"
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

// Path traversal on Unix holds a directory handle for
// every component it walks, opening each component
// relative to the held parent without following a final
// link and expanding links from their targets. The
// broad-access verdict is established from those held
// handles and from the opened file itself, so a path
// whose inode flips after a check cannot substitute a
// different file or directory for the verdict, and
// creation, publish and removal happen relative to the
// held parent directory instead of through a path a
// repointed parent link could redirect.

// lexicalParentDir splits path into its parent directory
// without cleaning, so a ".." after a symlink keeps
// resolving against the link target during traversal
// instead of naming the lexical parent.
func lexicalParentDir(path string) string {
	dir, _ := splitParentName(path)
	return dir
}

func splitParentName(path string) (dir, name string) {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		dir, name = path[:i], path[i+1:]
		if dir == "" {
			dir = "/"
		}
		return dir, name
	}
	return ".", path
}

func lexicalJoin(dir, name string) string {
	if strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

// ownerInsecureUID reports whether an owner is someone
// other than the effective user or root. Another owner
// can chmod the object or replace entries under a
// directory they own, whatever the mode says.
func ownerInsecureUID(uid uint32) bool {
	return uid != uint32(os.Geteuid()) && uid != 0
}

func ownerInsecureUnix(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return ownerInsecureUID(st.Uid)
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

type unixDirCheck struct {
	dir                *os.File
	pathOnly           bool
	childOwnerInsecure bool
	key                [2]uint64
	hasKey             bool
}

type unixWalk struct {
	file    *os.File
	parent  *os.File
	name    string
	entry   *unix.Stat_t
	missing bool
	held    []*os.File
	checks  []unixDirCheck
}

func (w *unixWalk) close() {
	seen := map[*os.File]bool{}
	for _, f := range w.held {
		if f != nil && !seen[f] {
			seen[f] = true
			_ = f.Close()
		}
	}
}

func (w *unixWalk) closeExcept(keep *os.File) {
	seen := map[*os.File]bool{}
	for _, f := range w.held {
		if f != nil && f != keep && !seen[f] {
			seen[f] = true
			_ = f.Close()
		}
	}
}

// broadlyAccessible establishes the parent-chain verdict
// from the held directory handles: every directory
// traversed, the parent of every symlink traversed, and
// the ancestors of every link target, each judged with
// the owner of the child entry that was traversed
// through it. An ACL write grant beyond the owner
// replaces entries like a group or other write bit and
// is checked even under the sticky bit.
func (w *unixWalk) broadlyAccessible() (bool, error) {
	for _, check := range w.checks {
		fi, err := check.dir.Stat()
		if err != nil {
			return false, err
		}
		if !fi.IsDir() {
			return false, fmt.Errorf(
				"%s is not a directory", check.dir.Name())
		}
		if unixDirBroadlyAccessible(fi,
			check.childOwnerInsecure) {
			return true, nil
		}
		if dirACLAccessBeyondOwnerHeld(check.dir,
			check.pathOnly, 0o2) {
			return true, nil
		}
	}
	return false, nil
}

const (
	// walkFile follows every link and opens the final
	// regular file.
	walkFile = iota
	// walkParent follows intermediate links and stops
	// at the final component, returning its held
	// parent directory and name.
	walkParent
	// walkChain follows every link and stops at the
	// final component, for a parent-chain verdict over
	// a file that may not exist yet.
	walkChain
	// walkDir follows every link and opens the final
	// directory.
	walkDir
)

func statIdentity(st *unix.Stat_t) [2]uint64 {
	return [2]uint64{uint64(int64(st.Dev)), uint64(st.Ino)}
}

func fileIdentity(fi os.FileInfo) ([2]uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return [2]uint64{}, false
	}
	return [2]uint64{uint64(int64(st.Dev)),
		uint64(st.Ino)}, true
}

func entryMatchesFile(st *unix.Stat_t, fi os.FileInfo) bool {
	if st == nil || fi == nil {
		return false
	}
	id, ok := fileIdentity(fi)
	return ok && id == statIdentity(st)
}

// walkUnix walks path one component at a time under held
// directory handles. The absolute form is built without
// cleaning: a ".." after a symlink resolves against the
// link target, exactly as the kernel resolves it, and
// lexical cleaning would check a different directory
// than the one opened. Each opened component is
// identity-checked against the entry that was recorded,
// so a component swapped mid-walk is refused instead of
// silently substituted.
func walkUnix(path string, mode int) (*unixWalk, error) {
	if path == "" {
		return nil, &os.PathError{Op: "open", Path: path,
			Err: syscall.ENOENT}
	}
	abs := path
	if !filepath.IsAbs(abs) {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		abs = cwd + "/" + path
	}
	split := func(p string) []string {
		var parts []string
		for _, part := range strings.Split(p, "/") {
			if part != "" && part != "." {
				parts = append(parts, part)
			}
		}
		return parts
	}
	w := &unixWalk{}
	root, rootPathOnly, err := openHeldDirAt(-1, "/")
	if err != nil {
		return nil, err
	}
	w.held = append(w.held, root)
	current, currentPathOnly := root, rootPathOnly
	record := func(dir *os.File, pathOnly bool,
		childInsecure bool) {
		var key [2]uint64
		hasKey := false
		if fi, err := dir.Stat(); err == nil {
			key, hasKey = fileIdentity(fi)
		}
		for i := range w.checks {
			if w.checks[i].dir == dir ||
				(hasKey && w.checks[i].hasKey &&
					w.checks[i].key == key) {
				w.checks[i].childOwnerInsecure =
					w.checks[i].childOwnerInsecure ||
						childInsecure
				return
			}
		}
		w.checks = append(w.checks, unixDirCheck{
			dir: dir, pathOnly: pathOnly,
			childOwnerInsecure: childInsecure,
			key:                key, hasKey: hasKey,
		})
	}
	pending := split(abs)
	links := 0
	for steps := 0; steps < 8192; steps++ {
		if len(pending) == 0 {
			if mode == walkDir {
				w.file = current
				return w, nil
			}
			w.close()
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		comp := pending[0]
		pending = pending[1:]
		last := len(pending) == 0
		if comp == ".." {
			if last && mode == walkParent {
				w.close()
				return nil, fmt.Errorf(
					"%s is not a regular file", path)
			}
			next, pathOnly, err := openHeldDirAt(
				int(current.Fd()), "..")
			if err != nil {
				w.close()
				return nil, err
			}
			w.held = append(w.held, next)
			current, currentPathOnly = next, pathOnly
			if last {
				if mode == walkDir {
					w.file = current
					return w, nil
				}
				w.close()
				return nil, fmt.Errorf(
					"%s is not a regular file", path)
			}
			continue
		}
		var st unix.Stat_t
		err := unix.Fstatat(int(current.Fd()), comp, &st,
			unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) && last {
				// A missing final component is
				// recorded with a trusted child
				// owner, for a file about to be
				// created there.
				record(current, currentPathOnly, false)
				if mode == walkParent ||
					mode == walkChain {
					w.parent = current
					w.name = comp
					w.missing = true
					return w, nil
				}
			}
			w.close()
			return nil, &os.PathError{Op: "open",
				Path: path, Err: err}
		}
		record(current, currentPathOnly,
			ownerInsecureUID(st.Uid))
		kind := uint32(st.Mode) & unix.S_IFMT
		if kind == unix.S_IFLNK &&
			!(last && mode == walkParent) {
			links++
			if links > 40 {
				w.close()
				return nil, fmt.Errorf(
					"%s: too many symbolic links", path)
			}
			var target string
			for size := 4096; ; size *= 2 {
				buf := make([]byte, size)
				n, err := unix.Readlinkat(
					int(current.Fd()), comp, buf)
				if err != nil {
					w.close()
					return nil, err
				}
				if n < size {
					target = string(buf[:n])
					break
				}
				if size > 1<<20 {
					w.close()
					return nil, fmt.Errorf(
						"%s: link target too long",
						path)
				}
			}
			if target == "" {
				w.close()
				return nil, fmt.Errorf(
					"%s is not a regular file", path)
			}
			if filepath.IsAbs(target) {
				current, currentPathOnly =
					root, rootPathOnly
			}
			pending = append(split(target), pending...)
			continue
		}
		if last && (mode == walkParent || mode == walkChain) {
			entry := st
			w.parent = current
			w.name = comp
			w.entry = &entry
			return w, nil
		}
		if !last || mode == walkDir {
			if kind != unix.S_IFDIR {
				w.close()
				return nil, &os.PathError{Op: "open",
					Path: path, Err: syscall.ENOTDIR}
			}
			next, pathOnly, err := openHeldDirAt(
				int(current.Fd()), comp)
			if err != nil {
				w.close()
				return nil, err
			}
			w.held = append(w.held, next)
			fi, err := next.Stat()
			if err != nil || !entryMatchesFile(&st, fi) {
				w.close()
				return nil, errors.New(
					"directory changed during traversal")
			}
			current, currentPathOnly = next, pathOnly
			if last {
				w.file = current
				return w, nil
			}
			continue
		}
		// Final regular file, opened without following
		// a link and without blocking on a FIFO or
		// device swapped in after the entry check.
		fd, err := unix.Openat(int(current.Fd()), comp,
			os.O_RDONLY|syscall.O_NONBLOCK|
				syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			w.close()
			return nil, err
		}
		f := os.NewFile(uintptr(fd), path)
		w.held = append(w.held, f)
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() ||
			!entryMatchesFile(&st, fi) {
			w.close()
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		w.parent = current
		w.name = comp
		entry := st
		w.entry = &entry
		w.file = f
		return w, nil
	}
	w.close()
	return nil, fmt.Errorf("%s: too many symbolic links", path)
}

// openRegularFile opens path through the held-directory
// walk, so the opened file is the regular file the walk
// checked and no intermediate link can redirect it
// between check and open.
func openRegularFile(path string) (*os.File, error) {
	w, err := walkUnix(path, walkFile)
	if err != nil {
		return nil, err
	}
	w.closeExcept(w.file)
	return w.file, nil
}

// parentChainBroadlyAccessible checks every directory
// traversed to reach path from held handles: the final
// parent, every ancestor, the parent of every symlink
// traversed, and the ancestors of every link target.
func parentChainBroadlyAccessible(path string) (bool, error) {
	w, err := walkUnix(path, walkChain)
	if err != nil {
		return false, err
	}
	defer w.close()
	return w.broadlyAccessible()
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

// readRegularFileFull reads at most limit bytes from the
// file the held-directory walk opened and establishes
// the broad-access verdict for that same inode and the
// held directories traversed to reach it, so a path
// swapped between reading and checking cannot substitute
// a different file for the check.
func readRegularFileFull(path string, limit int64,
	includeParent bool) (regularFileRead, error) {
	var out regularFileRead
	w, err := walkUnix(path, walkFile)
	if err != nil {
		return out, err
	}
	defer w.close()
	f := w.file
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
		out.broad, out.checkErr = w.broadlyAccessible()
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
// reached through the held-directory walk, best effort.
func syncParentDir(path string) {
	w, err := walkUnix(lexicalParentDir(path), walkDir)
	if err != nil {
		return
	}
	defer w.close()
	_ = w.file.Sync()
}

// resolveLinkTarget returns the file a symlinked path
// points at, so a rewrite replaces the target and the link
// itself survives. The result is rechecked by identity at
// publish time.
func resolveLinkTarget(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}

// createRestrictedTemp creates a temp file under the held
// directory handle for dir, restricted to mode and
// verified on the created handle before any bytes are
// written into it. A failure removes the created file
// under the held parent, and only while that entry still
// names it.
func createRestrictedTemp(dir, prefix string,
	mode os.FileMode, exactMode bool) (*os.File, error) {
	w, err := walkUnix(dir, walkDir)
	if err != nil {
		return nil, err
	}
	defer w.close()
	for attempt := 0; attempt < 100; attempt++ {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, err
		}
		name := prefix + hex.EncodeToString(random[:]) +
			".tmp"
		fd, err := unix.Openat(int(w.file.Fd()), name,
			os.O_RDWR|os.O_CREATE|os.O_EXCL|
				syscall.O_NOFOLLOW|syscall.O_CLOEXEC,
			0600)
		if errors.Is(err, syscall.EEXIST) {
			continue
		}
		if err != nil {
			return nil, err
		}
		tmp := os.NewFile(uintptr(fd),
			lexicalJoin(dir, name))
		removeCreated := func() {
			var created, st unix.Stat_t
			if err := unix.Fstat(fd, &created); err == nil {
				if err := unix.Fstatat(int(w.file.Fd()),
					name, &st,
					unix.AT_SYMLINK_NOFOLLOW); err == nil &&
					statIdentity(&st) ==
						statIdentity(&created) {
					_ = unix.Unlinkat(
						int(w.file.Fd()), name, 0)
				}
			}
			_ = tmp.Close()
		}
		if err := tmp.Chmod(mode); err != nil {
			removeCreated()
			return nil, err
		}
		fi, err := tmp.Stat()
		if err != nil || ownerInsecureUnix(fi) ||
			aclAccessBeyondOwner(tmp, 0o7) ||
			(exactMode && fi.Mode().Perm() != mode) ||
			(!exactMode && fi.Mode().Perm()&0o077 != 0) {
			removeCreated()
			if err != nil {
				return nil, err
			}
			return nil, errors.New(
				"temp file cannot be restricted to the owner")
		}
		return tmp, nil
	}
	return nil, errors.New("cannot create temp file")
}

// deleteCreatedFile removes a temp file this process
// created and still holds open, under its held parent
// directory and only while that entry still names the
// created inode, so cleanup cannot be redirected onto a
// different file planted at its path. The caller closes
// the file afterwards.
func deleteCreatedFile(f *os.File) {
	var created unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &created); err != nil {
		return
	}
	w, err := walkUnix(f.Name(), walkParent)
	if err != nil {
		return
	}
	defer w.close()
	if !w.missing && w.entry != nil &&
		statIdentity(w.entry) == statIdentity(&created) {
		_ = unix.Unlinkat(int(w.parent.Fd()), w.name, 0)
	}
}

// createMigratedTemp creates the config migration temp
// file restricted to the owner-only mode before any config
// bytes are written into it, and verifies the restriction
// on the created handle.
func createMigratedTemp(target string, before os.FileInfo,
	mode os.FileMode) (*os.File, func(*os.File) error, error) {
	tmp, err := createRestrictedTemp(
		lexicalParentDir(target), ".config-", mode, false)
	if err != nil {
		return nil, nil, err
	}
	return tmp, nil, nil
}

// createTicketTemp creates a ticket cache temp file
// restricted to the owner before ticket bytes are written
// into it, verified on the created handle.
func createTicketTemp(dir string) (*os.File, error) {
	return createRestrictedTemp(dir, ".specter-tickets-",
		0600, true)
}

// createDummyConfig creates the first-run dummy config
// owner-only under the held parent directory handle,
// verified on the created handle before the content
// lands, so the file the user is about to put a PSK into
// is never group or world accessible. A parent chain
// someone else can replace entries in refuses creation
// outright: the dummy sits there until the user fills it
// in, and a replaceable parent lets another account swap
// it for a broadly accessible file or a link in between.
// The verdict and the creation are bound to the same
// held parent inode, and every failure after creation
// removes the created file under that parent. It reports
// whether the file was created.
func createDummyConfig(path string,
	content []byte) (bool, error) {
	_, name := splitParentName(path)
	if name == "" || name == "." || name == ".." {
		return false, fmt.Errorf(
			"%s is not a regular file", path)
	}
	w, err := walkUnix(path, walkParent)
	if err != nil {
		return false, err
	}
	defer w.close()
	if broad, err := w.broadlyAccessible(); err != nil ||
		broad {
		if err != nil {
			return false, err
		}
		return false, errors.New(
			"dummy config parent directory is accessible " +
				"or replaceable beyond its owner; " +
				"restrict it before creating a config there")
	}
	fd, err := unix.Openat(int(w.parent.Fd()), w.name,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL|
			syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), path)
	var created unix.Stat_t
	createdErr := unix.Fstat(fd, &created)
	removeCreated := func() {
		_ = f.Close()
		if createdErr != nil {
			return
		}
		var st unix.Stat_t
		if err := unix.Fstatat(int(w.parent.Fd()), w.name,
			&st, unix.AT_SYMLINK_NOFOLLOW); err == nil &&
			statIdentity(&st) == statIdentity(&created) {
			_ = unix.Unlinkat(int(w.parent.Fd()),
				w.name, 0)
		}
	}
	if createdErr != nil {
		removeCreated()
		return false, createdErr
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
	// The entry under the held parent must still name
	// the created file; a swapped entry is refused and
	// the created file removed rather than reporting a
	// dummy the user would fill through a swapped path.
	var st unix.Stat_t
	if err := unix.Fstatat(int(w.parent.Fd()), w.name, &st,
		unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG ||
		statIdentity(&st) != statIdentity(&created) {
		removeCreated()
		return false, errors.New(
			"dummy config parent changed since it was checked")
	}
	return true, nil
}

// publishHeld renames the temp file over the target
// relative to the held parent directory both entries
// were verified under. The temp entry and the target
// entry (or its absence) are identity-checked under
// their held parents, and the parents must be the same
// directory inode, so a parent link repointed between
// temp creation and publish cannot redirect the rename
// onto a file in another directory.
func publishHeld(tmpName, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	tmpWalk, err := walkUnix(tmpName, walkParent)
	if err != nil {
		return err
	}
	defer tmpWalk.close()
	if tmpWalk.missing || tmpWalk.entry == nil ||
		uint32(tmpWalk.entry.Mode)&unix.S_IFMT !=
			unix.S_IFREG ||
		!entryMatchesFile(tmpWalk.entry, tmpInfo) {
		return errors.New(
			"temp file changed since it was written")
	}
	targetWalk, err := walkUnix(target, walkParent)
	if err != nil {
		return err
	}
	defer targetWalk.close()
	tmpParent, err := tmpWalk.parent.Stat()
	if err != nil {
		return err
	}
	targetParent, err := targetWalk.parent.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(tmpParent, targetParent) {
		return errors.New(
			"target parent changed since it was read")
	}
	if targetInfo == nil {
		if !targetWalk.missing {
			return errors.New(
				"target appeared since it was read")
		}
	} else if targetWalk.missing ||
		targetWalk.entry == nil ||
		uint32(targetWalk.entry.Mode)&unix.S_IFMT !=
			unix.S_IFREG ||
		!entryMatchesFile(targetWalk.entry, targetInfo) {
		return errors.New(
			"target changed since it was checked")
	}
	return unix.Renameat(int(targetWalk.parent.Fd()),
		tmpWalk.name, int(targetWalk.parent.Fd()),
		targetWalk.name)
}

// replaceMigratedFile publishes the migration temp file
// over the config file under the held parent directory.
func replaceMigratedFile(tmpName, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	return publishHeld(tmpName, target, tmpInfo, targetInfo)
}

// publishTicketTemp renames the ticket temp file over the
// cache file under the held parent directory.
func publishTicketTemp(tmpName, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	return publishHeld(tmpName, target, tmpInfo, targetInfo)
}

// removeTempFile removes a temp file that was not
// published, but only when the entry under its held
// parent directory still names the exact file that was
// created: a path swapped or replanted after publishing
// is left alone.
func removeTempFile(path string, expected os.FileInfo) {
	if path == "" || expected == nil {
		return
	}
	w, err := walkUnix(path, walkParent)
	if err != nil {
		return
	}
	defer w.close()
	if w.missing || w.entry == nil ||
		uint32(w.entry.Mode)&unix.S_IFMT != unix.S_IFREG ||
		!entryMatchesFile(w.entry, expected) {
		return
	}
	_ = unix.Unlinkat(int(w.parent.Fd()), w.name, 0)
}

// configBroadlyAccessible reports whether the config file
// is accessible beyond its owner, or sits in a parent
// directory where someone else can plant or replace
// entries, or under an ancestor someone else can replace.
// The verdict is established from the opened file and
// the held directories traversed to reach it.
func configBroadlyAccessible(path string) (bool, error) {
	w, err := walkUnix(path, walkFile)
	if err != nil {
		return false, err
	}
	defer w.close()
	fi, err := w.file.Stat()
	if err != nil {
		return false, err
	}
	if fileBroadlyAccessibleUnix(fi, w.file) {
		return true, nil
	}
	return w.broadlyAccessible()
}

func configBroadlyReadable(path string) (bool, error) {
	return configBroadlyAccessible(path)
}

// acquireFileLock takes an exclusive advisory lock on the
// lock file at path, creating it owner-only under the
// held parent directory if needed. A planted symlink is
// refused rather than followed, a lock file owned by
// another user is refused, and a hardlinked lock file is
// refused before any mode tightening, because tightening
// or locking it would act on the other file it names. A
// broad mode under the effective user's ownership is
// tightened before locking. After locking, the entry
// under the held parent is rechecked to still name the
// locked file, so an unlink-and-recreate swap cannot
// split the lock between two files. The wait is bounded.
func acquireFileLock(path string) (func(), bool) {
	_, name := splitParentName(path)
	if name == "" || name == "." || name == ".." {
		return nil, false
	}
	w, err := walkUnix(path, walkParent)
	if err != nil {
		return nil, false
	}
	f, err := func() (*os.File, error) {
		fd, err := unix.Openat(int(w.parent.Fd()), w.name,
			os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|
				syscall.O_CLOEXEC, 0600)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), path), nil
	}()
	if err != nil {
		w.close()
		return nil, false
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() ||
		ownerInsecureUnix(fi) {
		_ = f.Close()
		w.close()
		return nil, false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok ||
		st.Nlink != 1 {
		_ = f.Close()
		w.close()
		return nil, false
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0600); err != nil {
			_ = f.Close()
			w.close()
			return nil, false
		}
	}
	if aclAccessBeyondOwner(f, 0o7) {
		_ = f.Close()
		w.close()
		return nil, false
	}
	for attempt := 0; attempt < 50; attempt++ {
		err = syscall.Flock(int(f.Fd()),
			syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// The locked file must still be the file
			// the entry under the held parent names;
			// otherwise another process can lock the
			// replacement and both believe they hold
			// the lock.
			var st unix.Stat_t
			if serr := unix.Fstatat(int(w.parent.Fd()),
				w.name, &st,
				unix.AT_SYMLINK_NOFOLLOW); serr != nil ||
				!entryMatchesFile(&st, fi) {
				_ = syscall.Flock(int(f.Fd()),
					syscall.LOCK_UN)
				_ = f.Close()
				w.close()
				return nil, false
			}
			return func() {
				_ = syscall.Flock(int(f.Fd()),
					syscall.LOCK_UN)
				_ = f.Close()
				w.close()
			}, true
		}
		if err != syscall.EWOULDBLOCK {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = f.Close()
	w.close()
	return nil, false
}
