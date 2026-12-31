//go:build windows

package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// reparseTarget reads the target of the symlink or junction
// named by an open reparse-point handle and returns it as a
// path the next hop can open. A target in the device
// namespace is returned as-is so the traversal refuses it
// before any open.
func reparseTarget(h windows.Handle, linkPath string) (string, error) {
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var returned uint32
	err := windows.DeviceIoControl(h,
		windows.FSCTL_GET_REPARSE_POINT, nil, 0,
		&buf[0], uint32(len(buf)), &returned, nil)
	if err != nil {
		return "", err
	}
	if returned < 16 {
		return "", errors.New("short reparse data")
	}
	tag := binary.LittleEndian.Uint32(buf[0:4])
	var headerLen uint32
	switch tag {
	case windows.IO_REPARSE_TAG_SYMLINK:
		headerLen = 20
	case windows.IO_REPARSE_TAG_MOUNT_POINT:
		headerLen = 16
	default:
		return "", fmt.Errorf(
			"%s is not a regular file", linkPath)
	}
	if returned < headerLen {
		return "", errors.New("short reparse data")
	}
	subOff := uint32(binary.LittleEndian.Uint16(buf[8:10]))
	subLen := uint32(binary.LittleEndian.Uint16(buf[10:12]))
	start := headerLen + subOff
	end := start + subLen
	if subLen == 0 || subLen%2 != 0 || end > returned {
		return "", errors.New("bad reparse target")
	}
	units := make([]uint16, subLen/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(
			buf[start+uint32(2*i):])
	}
	if !validUTF16Units(units) {
		return "", errors.New("bad reparse target")
	}
	target := string(utf16.Decode(units))
	switch {
	case strings.HasPrefix(target, `\??\UNC\`):
		return `\\` + target[len(`\??\UNC\`):], nil
	case strings.HasPrefix(target, `\??\`):
		rest := target[len(`\??\`):]
		if len(rest) >= 3 && rest[1] == ':' && rest[2] == '\\' {
			return rest, nil
		}
		return target, nil
	case strings.HasPrefix(target, `\\?\UNC\`):
		return `\\` + target[len(`\\?\UNC\`):], nil
	default:
		return target, nil
	}
}

func currentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

// userOnlySD builds a protected DACL granting the current
// user full access and nobody else, applied at creation so
// a file never exists under the directory ACL.
func userOnlySD() (*windows.SECURITY_DESCRIPTOR, string, error) {
	sid, err := currentUserSID()
	if err != nil {
		return nil, "", err
	}
	sd, err := windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return nil, "", err
	}
	return sd, sid, nil
}

const winDirAccess = windows.FILE_TRAVERSE |
	windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL |
	windows.SYNCHRONIZE

type winOpenOptions struct {
	access      uint32
	share       uint32
	disposition uint32
	flags       uint32
	sd          *windows.SECURITY_DESCRIPTOR
	followFinal bool
	// rootAccess is extra access requested on a root
	// handle, for a caller whose final directory is the
	// root itself and which renames into it by handle:
	// the root is opened by the root opener, not as a
	// final component, so the final-component access
	// would never reach it.
	rootAccess uint32
	// degraded is set when a directory on the path could
	// be traversed but its ACL could not be read, so a
	// broad-access verdict over the path is incomplete.
	degraded *bool
}

// lexicalParentDir splits path into its parent directory
// without cleaning, so a ".." after a junction keeps
// resolving against the junction target during traversal
// instead of naming the lexical parent.
func lexicalParentDir(path string) string {
	dir, _ := winParentDir(path)
	return dir
}

func lexicalJoin(dir, name string) string {
	return winJoin(dir, name)
}

func winCreateFile(path string, access, share uint32,
	sd *windows.SECURITY_DESCRIPTOR, disposition,
	flags uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(
		winLongPathForm(path))
	if err != nil {
		return 0, err
	}
	var sa *windows.SecurityAttributes
	if sd != nil {
		sa = &windows.SecurityAttributes{
			Length: uint32(unsafe.Sizeof(
				windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
	}
	return windows.CreateFile(p, access, share, sa,
		disposition, flags, 0)
}

func winHandleInfo(h windows.Handle) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(h, &info)
	return info, err
}

// traverseWin walks path component by component. Every
// intermediate directory is opened as a reparse point
// under the verified prefix and held without delete
// sharing; a junction or symlink at any depth is expanded
// from its reparse data and rechecked, so an intermediate
// link to a UNC pipe share is refused before it is opened,
// not merely a final link.
func traverseWin(path string,
	opts winOpenOptions) (*winTraversalResult, error) {
	cwd, _ := os.Getwd()
	openDirAccess := func(candidate string,
		access uint32) (windows.Handle, error) {
		h, err := winCreateFile(candidate, access,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|
				windows.FILE_FLAG_BACKUP_SEMANTICS)
		if err != nil &&
			errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// Traverse-only directory: the walk can
			// proceed, but its ACL cannot be read.
			if opts.degraded != nil {
				*opts.degraded = true
			}
			h, err = winCreateFile(candidate,
				windows.FILE_TRAVERSE|
					windows.FILE_READ_ATTRIBUTES|
					windows.SYNCHRONIZE,
				windows.FILE_SHARE_READ|
					windows.FILE_SHARE_WRITE,
				nil, windows.OPEN_EXISTING,
				windows.FILE_FLAG_OPEN_REPARSE_POINT|
					windows.FILE_FLAG_BACKUP_SEMANTICS)
		}
		return h, err
	}
	openDir := func(candidate string) (windows.Handle, error) {
		return openDirAccess(candidate, winDirAccess)
	}
	ops := winTraversalOps{
		openRoot: func(root string) (any, error) {
			h, err := openDirAccess(root,
				winDirAccess|opts.rootAccess)
			if err != nil {
				return nil, err
			}
			info, err := winHandleInfo(h)
			if err != nil || info.FileAttributes&
				(windows.FILE_ATTRIBUTE_REPARSE_POINT|
					windows.FILE_ATTRIBUTE_DIRECTORY) !=
				windows.FILE_ATTRIBUTE_DIRECTORY {
				_ = windows.CloseHandle(h)
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf(
					"%s is not a regular file", path)
			}
			if ft, err := windows.GetFileType(h); err != nil ||
				ft != windows.FILE_TYPE_DISK {
				_ = windows.CloseHandle(h)
				return nil, fmt.Errorf(
					"%s is not a regular file", path)
			}
			return h, nil
		},
		openComponent: func(parent any, prefix, comp string,
			final bool) (winComponentResult, error) {
			candidate := prefix + comp
			var h windows.Handle
			var err error
			if final {
				h, err = winCreateFile(candidate, opts.access,
					opts.share, opts.sd, opts.disposition,
					opts.flags|
						windows.FILE_FLAG_OPEN_REPARSE_POINT|
						windows.FILE_FLAG_BACKUP_SEMANTICS)
			} else {
				h, err = openDir(candidate)
			}
			if err != nil {
				return winComponentResult{}, err
			}
			info, err := winHandleInfo(h)
			if err != nil {
				_ = windows.CloseHandle(h)
				return winComponentResult{}, err
			}
			res := winComponentResult{
				handle: h,
				directory: info.FileAttributes&
					windows.FILE_ATTRIBUTE_DIRECTORY != 0,
			}
			if info.FileAttributes&
				windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				res.reparse = true
				if final && !opts.followFinal {
					return res, nil
				}
				target, err := reparseTarget(h, candidate)
				if err != nil {
					_ = windows.CloseHandle(h)
					return winComponentResult{}, err
				}
				res.target = target
			}
			return res, nil
		},
		closeHandle: func(v any) {
			if h, ok := v.(windows.Handle); ok && h != 0 {
				_ = windows.CloseHandle(h)
			}
		},
	}
	return traverseWindowsPath(path, cwd, opts.followFinal, ops)
}

// closeWinResult closes every handle a traversal holds:
// the final handle unless keepHandle, the directory
// handles, and the retained traversed directory and link
// handles, each exactly once.
func closeWinResult(res *winTraversalResult, keepHandle bool) {
	if res == nil {
		return
	}
	seen := map[windows.Handle]bool{}
	closeOne := func(v any) {
		h, ok := v.(windows.Handle)
		if !ok || h == 0 || seen[h] {
			return
		}
		if keepHandle && v == res.handle {
			return
		}
		seen[h] = true
		_ = windows.CloseHandle(h)
	}
	if !keepHandle {
		closeOne(res.handle)
	}
	for i := len(res.dirs) - 1; i >= 0; i-- {
		closeOne(res.dirs[i])
	}
	for i := len(res.checkDirs) - 1; i >= 0; i-- {
		closeOne(res.checkDirs[i].handle)
	}
}

func winJoin(dir, name string) string {
	if strings.HasSuffix(dir, `\`) {
		return dir + name
	}
	return dir + `\` + name
}

// validateWinRegular checks a final handle is a plain disk
// file, never a directory, link, pipe or device.
func validateWinRegular(h windows.Handle, path string) error {
	info, err := winHandleInfo(h)
	if err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|
		windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if ft, err := windows.GetFileType(h); err != nil ||
		ft != windows.FILE_TYPE_DISK {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

func openRegularFileAccess(path string,
	access uint32) (*os.File, error) {
	res, err := traverseWin(path, winOpenOptions{
		access: access,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
	})
	if err != nil {
		return nil, err
	}
	h := res.handle.(windows.Handle)
	if err := validateWinRegular(h, path); err != nil {
		closeWinResult(res, false)
		return nil, err
	}
	closeWinResult(res, true)
	return os.NewFile(uintptr(h), res.resolved), nil
}

func openRegularFile(path string) (*os.File, error) {
	return openRegularFileAccess(path, windows.FILE_GENERIC_READ)
}

// pathPresent reports whether path names an existing
// object, walking every component without following a
// final link, so a dangling link counts as present and an
// intermediate junction to a pipe share is refused rather
// than statted through.
func pathPresent(path string) (bool, error) {
	res, err := traverseWin(path, winOpenOptions{
		access:      windows.FILE_READ_ATTRIBUTES,
		share:       windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: false,
	})
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
			errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return false, err
	}
	closeWinResult(res, false)
	return true, nil
}

// syncParentDir flushes the directory containing path,
// reached by walking its components, best effort.
func syncParentDir(path string) {
	res, err := traverseWinDir(lexicalParentDir(path))
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(res.handle.(windows.Handle)),
		res.resolved)
	_ = f.Sync()
	_ = f.Close()
	closeWinResult(res, true)
}

// readRegularFileFull reads at most limit bytes and, from
// the same handle and the directory handles held during
// the walk, establishes whether the file (and optionally
// its parent directories) is accessible beyond its owner.
func readRegularFileFull(path string, limit int64,
	includeParent bool) (regularFileRead, error) {
	var out regularFileRead
	degraded := false
	res, err := traverseWin(path, winOpenOptions{
		access: windows.FILE_GENERIC_READ |
			windows.READ_CONTROL,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
		degraded:    &degraded,
	})
	if err != nil {
		return out, err
	}
	defer closeWinResult(res, false)
	h := res.handle.(windows.Handle)
	if err := validateWinRegular(h, path); err != nil {
		return out, err
	}
	f := os.NewFile(uintptr(h), res.resolved)
	// The file object owns the handle now; the traversal
	// must not close it a second time.
	res.handle = windows.Handle(0)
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
	out.broad, out.checkErr = traversalBroadlyAccessible(
		res, h, includeParent)
	if degraded && out.checkErr == nil {
		out.checkErr = errors.New(
			"a directory on the path could not be inspected")
	}
	return out, nil
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	read, err := readRegularFileFull(path, limit, false)
	return read.data, err
}

// resolveLinkTarget returns the file a symlinked or
// junction path points at, expanding every component from
// its reparse data. A path that is not a link resolves to
// itself; the caller checks that the result is regular.
func resolveLinkTarget(path string) (string, error) {
	res, err := traverseWin(path, winOpenOptions{
		access: windows.FILE_GENERIC_READ,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
	})
	if err != nil {
		return "", err
	}
	defer closeWinResult(res, false)
	return res.resolved, nil
}

// traverseWinDir walks to a directory, expanding links at
// every depth, and returns the held handles. The caller
// closes the result.
func traverseWinDir(dir string) (*winTraversalResult, error) {
	res, err := traverseWin(dir, winOpenOptions{
		access: winDirAccess,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
	})
	if err != nil {
		return nil, err
	}
	h := res.handle.(windows.Handle)
	info, err := winHandleInfo(h)
	if err != nil || info.FileAttributes&
		windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&
			windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		closeWinResult(res, false)
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	if ft, err := windows.GetFileType(h); err != nil ||
		ft != windows.FILE_TYPE_DISK {
		closeWinResult(res, false)
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	return res, nil
}

// parentIdentityOfHandle identifies the file or
// directory a handle names. The FileIdInfo form carries
// a 64-bit volume serial number and a 128-bit file
// identifier, so two volumes that share the legacy
// 32-bit serial number, or two files whose legacy
// 64-bit index collides on a filesystem with wider
// identifiers, do not compare equal. A filesystem that
// cannot answer FileIdInfo falls back to the legacy
// volume serial and file index, tagged so the two forms
// never compare equal to each other.
func parentIdentityOfHandle(h windows.Handle) (
	parentIdentity, error) {
	var buf [24]byte
	if err := windows.GetFileInformationByHandleEx(h,
		windows.FileIdInfo, &buf[0],
		uint32(len(buf))); err == nil {
		return parentIdentity{
			a:  binary.LittleEndian.Uint64(buf[0:8]),
			b:  binary.LittleEndian.Uint64(buf[8:16]),
			c:  binary.LittleEndian.Uint64(buf[16:24]),
			d:  1,
			ok: true,
		}, nil
	}
	info, err := winHandleInfo(h)
	if err != nil {
		return parentIdentity{}, err
	}
	return parentIdentity{
		a: uint64(info.VolumeSerialNumber),
		b: uint64(info.FileIndexHigh)<<32 |
			uint64(info.FileIndexLow),
		d:  2,
		ok: true,
	}, nil
}

// captureParentIdentity identifies the directory the
// parent of path currently resolves to, reached by
// walking every component. A parent that is a drive or
// share root identifies that root.
func captureParentIdentity(path string) (parentIdentity, error) {
	dir, _ := winParentDir(path)
	res, err := traverseWinDir(dir)
	if err != nil {
		return parentIdentity{}, err
	}
	defer closeWinResult(res, false)
	return parentIdentityOfHandle(
		res.handle.(windows.Handle))
}

// heldTemp is a temp file together with the held parent
// directory traversal it was created under. The parent
// handles and the parent identity stay held from
// creation through publish or cleanup: publish renames
// relative to a handle verified to be that same parent
// only while the target path still resolves to it, and
// cleanup deletes by handle only while the temp path
// still names the created file under that parent. A
// parent path flipped to a junction naming another
// directory after creation is therefore refused at
// publish and cannot redirect cleanup onto a file
// planted in that directory, even a hard link to the
// temp file itself. The directory handles are held
// without delete sharing, so a verified directory
// cannot be renamed or replaced by a junction while
// held.
type heldTemp struct {
	file *os.File
	// scrub is a reopened handle held from creation,
	// so cleanup can empty the created file even after
	// its name was swapped or moved and path cleanup
	// can no longer reach it by name. It stays open
	// across publish: its full sharing mode admits the
	// publish opens, and reopening by name after a
	// failed publish could no longer reach a temp
	// file that was moved during the attempt.
	scrub     *os.File
	name      string
	info      os.FileInfo
	dirRes    *winTraversalResult
	parentID  parentIdentity
	published bool
	cleaned   bool
	released  bool
}

// scrubCreated empties the created file through the
// scrub handle held since creation, reopening it by
// verified identity when publish closed it. A temp
// name swapped or moved before cleanup leaves the
// created file somewhere path cleanup cannot reach;
// emptying it by handle keeps its bytes from surviving
// there, and a hard link planted to it is emptied
// with it.
func (t *heldTemp) scrubCreated() {
	if t.scrub == nil {
		scrub, err := reopenWinScrub(t.name, t.info)
		if err != nil {
			return
		}
		t.scrub = scrub
	}
	_ = setBasicAttrsHandle(
		windows.Handle(t.scrub.Fd()),
		windows.FILE_ATTRIBUTE_NORMAL)
	_ = t.scrub.Truncate(0)
	_ = t.scrub.Sync()
}

// removeUnpublished deletes the temp file by handle,
// only while its path still names the created file
// under the held parent, and empties the created file
// by handle either way. A published temp is left
// alone: its name is the target now, or a file planted
// since.
func (t *heldTemp) removeUnpublished() {
	if t.published || t.cleaned {
		return
	}
	t.cleaned = true
	t.scrubCreated()
	removeTempFileBound(t.name, t.info, t.parentID)
}

// deleteCreated unlinks the temp file by its open
// handle, which carries delete access, so removal
// cannot be redirected by swapping the path. The caller
// closes the file afterwards.
func (t *heldTemp) deleteCreated() {
	if t.published || t.cleaned {
		return
	}
	t.cleaned = true
	t.scrubCreated()
	deleteCreatedFile(t.file)
}

// cleanup removes an unpublished temp file and releases
// the held parent directory. It is idempotent and does
// not close the temp file itself.
func (t *heldTemp) cleanup() {
	t.removeUnpublished()
	if t.scrub != nil {
		_ = t.scrub.Close()
		t.scrub = nil
	}
	if !t.released {
		t.released = true
		closeWinResult(t.dirRes, false)
	}
}

// reopenWinScrub reopens a created file by name with
// full sharing, verified against the created identity,
// so the scrub handle stays usable after the original
// is closed for publish without its sharing mode
// blocking the publish or verification opens. A
// duplicate handle would inherit the creation sharing
// mode of none and block both.
func reopenWinScrub(name string,
	info os.FileInfo) (*os.File, error) {
	h, err := winCreateFile(name,
		windows.FILE_GENERIC_READ|
			windows.FILE_GENERIC_WRITE|windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|
			windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return nil, err
	}
	if err := validateWinRegular(h, name); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	f := os.NewFile(uintptr(h), name)
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New(
			"created file changed since it was created")
	}
	return f, nil
}

// createTempWithSecurity creates a temp file in dir with
// the given security descriptor applied at creation, so
// the file never exists under the directory ACL. The
// directory is walked component by component and held
// while the temp file is created under it, so an
// intermediate junction to a pipe share is refused and a
// verified directory cannot be swapped mid-creation.
// When bound carries an identity, the directory dir
// resolves to must be that directory, so a parent
// flipped after the identity was captured refuses
// creation instead of planting the temp file in the new
// directory. The held parent traversal is returned with
// the temp file and released by its cleanup.
func createTempWithSecurity(dir, prefix string,
	sd *windows.SECURITY_DESCRIPTOR,
	createFlags uint32,
	bound parentIdentity) (*heldTemp, error) {
	dirRes, err := traverseWinDir(dir)
	if err != nil {
		return nil, err
	}
	parentID, err := parentIdentityOfHandle(
		dirRes.handle.(windows.Handle))
	if err != nil {
		closeWinResult(dirRes, false)
		return nil, err
	}
	if bound.ok && !bound.equal(parentID) {
		closeWinResult(dirRes, false)
		return nil, errors.New(
			"parent directory changed since it was checked")
	}
	for attempt := 0; attempt < 100; attempt++ {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			closeWinResult(dirRes, false)
			return nil, err
		}
		name := winJoin(dirRes.resolved,
			prefix+hex.EncodeToString(random[:])+".tmp")
		// Sharing is full so the scrub handle can be
		// reopened and publish can verify the file
		// while it is held; the security descriptor
		// applied at creation, not the sharing mode,
		// is what keeps other accounts out.
		h, err := winCreateFile(name,
			windows.FILE_GENERIC_READ|
				windows.FILE_GENERIC_WRITE|windows.DELETE,
			windows.FILE_SHARE_READ|
				windows.FILE_SHARE_WRITE|
				windows.FILE_SHARE_DELETE,
			sd, windows.CREATE_NEW,
			createFlags|windows.FILE_FLAG_BACKUP_SEMANTICS)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) ||
			errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		}
		if err != nil {
			closeWinResult(dirRes, false)
			return nil, err
		}
		f := os.NewFile(uintptr(h), name)
		info, err := f.Stat()
		if err == nil {
			var winInfo windows.ByHandleFileInformation
			winInfo, err = winHandleInfo(h)
			if err == nil && winInfo.NumberOfLinks != 1 {
				err = errors.New(
					"temp file cannot be restricted to the owner")
			}
		}
		if err != nil {
			// Without the created identity, cleanup
			// by path cannot be verified, so the
			// file is deleted by handle now.
			deleteCreatedFile(f)
			_ = f.Close()
			closeWinResult(dirRes, false)
			return nil, err
		}
		scrub, err := reopenWinScrub(name, info)
		if err != nil {
			deleteCreatedFile(f)
			_ = f.Close()
			closeWinResult(dirRes, false)
			return nil, err
		}
		return &heldTemp{
			file: f, scrub: scrub, name: name, info: info,
			dirRes: dirRes, parentID: parentID,
		}, nil
	}
	closeWinResult(dirRes, false)
	return nil, errors.New("cannot create temp file")
}

type fileBasicInfo struct {
	creationTime   int64
	lastAccessTime int64
	lastWriteTime  int64
	changeTime     int64
	fileAttributes uint32
	_              uint32
}

func setBasicAttrs(f *os.File, attrs uint32) error {
	info := fileBasicInfo{fileAttributes: attrs}
	return windows.SetFileInformationByHandle(
		windows.Handle(f.Fd()), 0,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)))
}

func setBasicAttrsHandle(h windows.Handle, attrs uint32) error {
	info := fileBasicInfo{fileAttributes: attrs}
	return windows.SetFileInformationByHandle(h, 0,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)))
}

// sameWinHandle reports whether two handles name the
// same file or directory, by the same volume and file
// identity parentIdentityOfHandle captures.
func sameWinHandle(a, b any) bool {
	ha, oka := a.(windows.Handle)
	hb, okb := b.(windows.Handle)
	if !oka || !okb || ha == 0 || hb == 0 {
		return false
	}
	ia, err := parentIdentityOfHandle(ha)
	if err != nil {
		return false
	}
	ib, err := parentIdentityOfHandle(hb)
	if err != nil {
		return false
	}
	return ia.equal(ib)
}

// deleteCreatedFile unlinks a file this process created
// and still holds open, by handle, so cleanup cannot be
// redirected onto a different file planted at its path
// and does not depend on a path identity captured after
// creation. The caller closes the file afterwards.
func deleteCreatedFile(f *os.File) {
	h := windows.Handle(f.Fd())
	_ = setBasicAttrsHandle(h, windows.FILE_ATTRIBUTE_NORMAL)
	_ = deleteWinHandle(h)
}

// winDeleteRetryable reports whether a failed temp-file
// delete open or disposition is worth retrying: another
// process briefly holding the file without delete sharing
// (a scanner or indexer pass over a just-written temp
// file) surfaces as a sharing, lock, or access-denied
// failure that clears on its own. Any other failure is
// final, so cleanup never spins on a real refusal.
func winDeleteRetryable(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// winDeleteRetrySleep waits between delete attempts,
// doubling from 10 ms to a 100 ms cap.
func winDeleteRetrySleep(attempt int) {
	delay := 10 * time.Millisecond << attempt
	if delay > 100*time.Millisecond {
		delay = 100 * time.Millisecond
	}
	time.Sleep(delay)
}

const winDeleteAttempts = 10

// deleteWinHandle unlinks the file named by an open handle
// with delete access, so removal cannot be redirected by
// swapping the path after it was checked. A transient
// sharing, lock, or access-denied failure is retried a
// bounded number of times: a single attempt would leave
// the temp file behind whenever another process held it
// briefly without delete sharing.
func deleteWinHandle(h windows.Handle) error {
	flags := uint32(windows.FILE_DISPOSITION_DELETE |
		windows.FILE_DISPOSITION_POSIX_SEMANTICS |
		windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
	var err error
	for attempt := 0; attempt < winDeleteAttempts; attempt++ {
		err = windows.SetFileInformationByHandle(h,
			windows.FileDispositionInfoEx,
			(*byte)(unsafe.Pointer(&flags)), 4)
		if err == nil || !winDeleteRetryable(err) {
			return err
		}
		if attempt+1 < winDeleteAttempts {
			winDeleteRetrySleep(attempt)
		}
	}
	return err
}

// aclDeclaredSize reads the size field of an ACL header
// (revision, padding, size, count, padding).
func aclDeclaredSize(acl *windows.ACL) int {
	return int(*(*uint16)(unsafe.Add(
		unsafe.Pointer(acl), 2)))
}

// aclEntriesEqual reports whether two ACLs carry the
// same entries in the same order, byte for byte. A null
// ACL equals only a null ACL.
func aclEntriesEqual(a, b *windows.ACL) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	if a.AceCount != b.AceCount {
		return false
	}
	// The 8-byte ACL header carries the revision and
	// entry count; its size field may differ by padding
	// the entries do not use, so only the revision byte
	// is compared from it.
	if *(*byte)(unsafe.Pointer(a)) !=
		*(*byte)(unsafe.Pointer(b)) {
		return false
	}
	for i := uint16(0); i < a.AceCount; i++ {
		var aceA, aceB *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(a, uint32(i), &aceA); err != nil {
			return false
		}
		if err := windows.GetAce(b, uint32(i), &aceB); err != nil {
			return false
		}
		if aceA.Header.AceSize != aceB.Header.AceSize {
			return false
		}
		size := int(aceA.Header.AceSize)
		// The declared ACE size is only trusted once
		// the entry lies wholly inside its ACL; a
		// malformed entry is unequal, never read past
		// the ACL allocation.
		if !aceBoundsOK(aclDeclaredSize(a),
			int(uintptr(unsafe.Pointer(aceA))-
				uintptr(unsafe.Pointer(a))), size) ||
			!aceBoundsOK(aclDeclaredSize(b),
				int(uintptr(unsafe.Pointer(aceB))-
					uintptr(unsafe.Pointer(b))), size) {
			return false
		}
		bytesA := unsafe.Slice((*byte)(unsafe.Pointer(aceA)), size)
		bytesB := unsafe.Slice((*byte)(unsafe.Pointer(aceB)), size)
		for j := range bytesA {
			if bytesA[j] != bytesB[j] {
				return false
			}
		}
	}
	return true
}

// securityDescriptorsEqual reports whether two security
// descriptors carry the same owner, group, DACL and
// SACL (the mandatory label rides in the SACL), including
// whether each part is present and whether it was
// defaulted, and, for a present DACL or SACL, whether it
// is protected from inheritance. The protected bits are
// part of the access the descriptor carries: an
// unprotected temp file with entries equal to the
// original at check time still takes inherited entries
// from a later parent ACL change while it holds the PSK.
// A broad/not-broad verdict is not enough for migration:
// a temp file everyone can read and a source one named
// user can read are both broad, and writing the PSK into
// the temp would widen access.
func securityDescriptorsEqual(
	a, b *windows.SECURITY_DESCRIPTOR) bool {
	controlA, _, errA := a.Control()
	controlB, _, errB := b.Control()
	if (errA == nil) != (errB == nil) {
		return false
	}
	ownerA, defA, errA := a.Owner()
	ownerB, defB, errB := b.Owner()
	if (errA == nil) != (errB == nil) || defA != defB ||
		(ownerA == nil) != (ownerB == nil) ||
		(ownerA != nil && ownerA.String() != ownerB.String()) {
		return false
	}
	groupA, defA, errA := a.Group()
	groupB, defB, errB := b.Group()
	if (errA == nil) != (errB == nil) || defA != defB ||
		(groupA == nil) != (groupB == nil) ||
		(groupA != nil && groupA.String() != groupB.String()) {
		return false
	}
	daclA, defA, errA := a.DACL()
	daclB, defB, errB := b.DACL()
	if (errA == nil) != (errB == nil) || defA != defB ||
		!aclEntriesEqual(daclA, daclB) {
		return false
	}
	// A protected bit only carries meaning beside a
	// present ACL: an absent SACL is the implicit label,
	// and its protected bit is not preserved by the
	// filesystem, so comparing it would refuse every
	// migration of a file with no explicit label.
	if daclA != nil && daclB != nil &&
		controlA&windows.SE_DACL_PROTECTED !=
			controlB&windows.SE_DACL_PROTECTED {
		return false
	}
	saclA, defA, errA := a.SACL()
	saclB, defB, errB := b.SACL()
	if (errA == nil) != (errB == nil) || defA != defB ||
		!aclEntriesEqual(saclA, saclB) {
		return false
	}
	if saclA != nil && saclB != nil &&
		controlA&windows.SE_SACL_PROTECTED !=
			controlB&windows.SE_SACL_PROTECTED {
		return false
	}
	return true
}

// createMigratedTemp creates the config migration temp
// file carrying the original file's owner, group, DACL
// and mandatory label from the moment it is created. The
// security is read from a handle verified to be the file
// that was checked, reached by walking every component.
// The target parent must be the directory bound
// identifies, captured before the config was read for
// the rewrite, and the temp parent must be that same
// directory.
func createMigratedTemp(target string, before os.FileInfo,
	mode os.FileMode, bound parentIdentity) (
	*heldTemp, func(*os.File) error, error) {
	res, err := traverseWin(target, winOpenOptions{
		access: windows.FILE_GENERIC_READ |
			windows.READ_CONTROL,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
	})
	if err != nil {
		return nil, nil, err
	}
	defer closeWinResult(res, false)
	h := res.handle.(windows.Handle)
	if err := validateWinRegular(h, target); err != nil {
		return nil, nil, err
	}
	src := os.NewFile(uintptr(h), res.resolved)
	res.handle = windows.Handle(0)
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(before, st) {
		return nil, nil, errors.New(
			"config changed since it was read; not rewriting")
	}
	if bound.ok {
		parentID, err := parentIdentityOfHandle(
			res.parent.(windows.Handle))
		if err != nil || !bound.equal(parentID) {
			return nil, nil, errors.New(
				"config parent changed since it was read; " +
					"not rewriting")
		}
	}
	info, err := winHandleInfo(h)
	if err != nil {
		return nil, nil, err
	}
	createFlags, basicAttrs, sparse, err :=
		windowsAttrPlan(info.FileAttributes)
	if err != nil {
		return nil, nil, err
	}
	sd, err := windows.GetSecurityInfo(h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|
			windows.GROUP_SECURITY_INFORMATION|
			windows.DACL_SECURITY_INFORMATION|
			windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	if err := sd.SetControl(
		windows.SE_DACL_PROTECTED|windows.SE_SACL_PROTECTED,
		windows.SE_DACL_PROTECTED|windows.SE_SACL_PROTECTED); err != nil {
		return nil, nil, err
	}
	sid, err := currentUserSID()
	if err != nil {
		return nil, nil, err
	}
	parent := res.dirPaths[len(res.dirPaths)-1]
	tmp, err := createTempWithSecurity(parent, ".config-",
		sd, createFlags, bound)
	if err != nil {
		// A replacement carrying another principal's
		// ownership, such as the system account or the
		// administrators group, cannot be created
		// without the privilege to assign that owner.
		// The original is untouched; report why
		// instead of changing the owner silently.
		if owner, _, oerr := sd.Owner(); oerr == nil &&
			owner != nil {
			if merr := migrationOwnerError(
				owner.String(), sid, err); merr != nil {
				return nil, nil, merr
			}
		}
		return nil, nil, err
	}
	cleanup := func(err error) (*heldTemp, func(*os.File) error, error) {
		tmp.deleteCreated()
		_ = tmp.file.Close()
		tmp.cleanup()
		return nil, nil, err
	}
	if sparse {
		var returned uint32
		if err := windows.DeviceIoControl(
			windows.Handle(tmp.file.Fd()),
			windows.FSCTL_SET_SPARSE, nil, 0, nil, 0,
			&returned, nil); err != nil {
			return cleanup(err)
		}
	}
	var tmpWinInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		windows.Handle(tmp.file.Fd()), &tmpWinInfo); err != nil {
		return cleanup(err)
	}
	const atRest = windows.FILE_ATTRIBUTE_ENCRYPTED |
		windows.FILE_ATTRIBUTE_COMPRESSED |
		windows.FILE_ATTRIBUTE_SPARSE_FILE
	if tmpWinInfo.FileAttributes&atRest !=
		info.FileAttributes&atRest {
		return cleanup(errors.New(
			"config file attributes cannot be preserved; " +
				"not rewriting"))
	}
	// A volume that cannot carry the copied security
	// (a FAT volume, for example) must not leave the
	// temp file under different access than the
	// original while it holds the PSK. The comparison
	// is exact, owner, group, DACL and label included,
	// with the protected bits set on the copied
	// descriptor above required on the temp file for
	// each present ACL: two different grants can both
	// be broad, a null DACL replaced by an inherited
	// one is a different descriptor, and an
	// unprotected temp file takes inherited entries
	// from a later parent ACL change, none of which is
	// a preserved descriptor.
	tmpSD, err := windows.GetSecurityInfo(
		windows.Handle(tmp.file.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|
			windows.GROUP_SECURITY_INFORMATION|
			windows.DACL_SECURITY_INFORMATION|
			windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		return cleanup(err)
	}
	equal := securityDescriptorsEqual(sd, tmpSD)
	windows.LocalFree(windows.Handle(unsafe.Pointer(tmpSD)))
	if !equal {
		return cleanup(errors.New(
			"config file access cannot be preserved; " +
				"not rewriting"))
	}
	finalize := func(f *os.File) error {
		return setBasicAttrs(f, basicAttrs)
	}
	return tmp, finalize, nil
}

// createTicketTemp creates a ticket cache temp file
// restricted to the current user from the moment it is
// created, and verifies the restriction took effect
// before any ticket bytes are written: on a volume with
// no ACLs the temp file would be readable by everyone,
// and the save is refused instead. The temp parent must
// be the directory bound identifies, captured before
// the cache was read for the merge.
func createTicketTemp(dir string,
	bound parentIdentity) (*heldTemp, error) {
	sd, sid, err := userOnlySD()
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	tmp, err := createTempWithSecurity(dir,
		".specter-tickets-", sd, windows.FILE_ATTRIBUTE_NORMAL,
		bound)
	if err != nil {
		return nil, err
	}
	broad, err := handleBroadlyAccessible(
		windows.Handle(tmp.file.Fd()), aceAccessFile, sid)
	if err != nil || broad {
		tmp.deleteCreated()
		_ = tmp.file.Close()
		tmp.cleanup()
		if err != nil {
			return nil, err
		}
		return nil, errors.New(
			"ticket cache cannot be restricted to the owner")
	}
	return tmp, nil
}

// createDummyConfig creates the first-run dummy config
// restricted to the current user at creation, so the file
// the user is about to put a PSK into never sits under a
// broad directory ACL. A parent chain someone else can
// replace entries in refuses creation outright: the dummy
// sits there until the user fills it in, and a replaceable
// parent lets another account swap it for a broadly
// accessible file or a link in between. It reports
// whether the file was created; a created file whose
// restriction or identity could not be verified is
// removed again rather than left for the user to put a
// PSK into.
func createDummyConfig(path string,
	content []byte) (bool, error) {
	sd, sid, err := userOnlySD()
	if err != nil {
		return false, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	dir, name := winParentDir(path)
	if name == "" || name == "." || name == ".." {
		return false, fmt.Errorf(
			"%s is not a regular file", path)
	}
	dirRes, err := traverseWinDir(dir)
	if err != nil {
		return false, err
	}
	defer closeWinResult(dirRes, false)
	if _, err := normalizeWinComponent(path, name); err != nil {
		return false, err
	}
	full := winJoin(dirRes.resolved, name)
	if present, err := pathPresent(full); err != nil ||
		present {
		if err != nil {
			return false, err
		}
		// A pre-planted entry is refused untouched: it
		// is never overwritten or replaced with the
		// dummy.
		return false, fmt.Errorf(
			"%s already exists; not overwriting it", path)
	}
	if broad, err := traversalDirsBroadlyAccessible(
		dirRes, sid); err != nil || broad {
		if err != nil {
			return false, err
		}
		return false, errors.New(
			"dummy config parent directory is accessible " +
				"or replaceable beyond its owner; " +
				"restrict it before creating a config there")
	}
	// Sharing is full so the scrub handle can be
	// reopened and the final verification can open the
	// path while it is held; the owner-only descriptor
	// applied at creation is what keeps other accounts
	// out.
	h, err := winCreateFile(full,
		windows.FILE_GENERIC_READ|
			windows.FILE_GENERIC_WRITE|windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		sd, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|
			windows.FILE_FLAG_BACKUP_SEMANTICS)
	if errors.Is(err, windows.ERROR_FILE_EXISTS) ||
		errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return false, fmt.Errorf(
			"%s already exists; not overwriting it", path)
	}
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(h), full)
	info, statErr := f.Stat()
	// A reopened scrub handle stays held across the
	// close and final path verification, so a dummy
	// whose path was swapped in between can still be
	// emptied by handle instead of surviving under
	// another name.
	var scrub *os.File
	var scrubErr error
	if statErr == nil && info != nil {
		scrub, scrubErr = reopenWinScrub(full, info)
	}
	// Every failure after creation removes the created
	// file by handle while it is still held, so no
	// unverified or unrestricted dummy is left behind
	// and cleanup cannot be redirected by a swapped
	// path.
	fail := func(err error) (bool, error) {
		_ = f.Truncate(0)
		deleteCreatedFile(f)
		_ = f.Close()
		if scrub != nil {
			_ = scrub.Close()
		}
		return false, err
	}
	if scrubErr != nil {
		return fail(scrubErr)
	}
	if statErr != nil || info == nil {
		// Without the created identity the path
		// cannot be verified after closing, so the
		// dummy is removed by handle instead of
		// being left for the user to fill in.
		if statErr != nil {
			return fail(statErr)
		}
		return fail(errors.New(
			"dummy config identity could not be verified"))
	}
	if _, err := f.Write(content); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	broad, checkErr := handleBroadlyAccessible(
		h, aceAccessFile, sid)
	if checkErr != nil {
		return fail(checkErr)
	}
	if broad {
		return fail(errors.New(
			"dummy config could not be restricted to the owner"))
	}
	if err := f.Close(); err != nil {
		_ = scrub.Truncate(0)
		_ = scrub.Sync()
		_ = scrub.Close()
		removeTempFile(full, info)
		return false, err
	}
	// The path must still name the file that was created
	// and verified, reached by walking every component
	// without following a final link.
	res, err := traverseWin(full, winOpenOptions{
		access: windows.FILE_READ_ATTRIBUTES |
			windows.READ_CONTROL,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: false,
	})
	if err != nil {
		_ = scrub.Truncate(0)
		_ = scrub.Sync()
		_ = scrub.Close()
		removeTempFile(full, info)
		return false, err
	}
	defer closeWinResult(res, false)
	winInfo, winInfoErr := winHandleInfo(
		res.handle.(windows.Handle))
	if err := verifyWinIdentity(res, full, info); err != nil ||
		winInfoErr != nil || winInfo.NumberOfLinks != 1 {
		if err == nil {
			err = errors.New(
				"dummy config cannot be restricted to the owner")
		}
		// Remove only the created file, and only while
		// its path still names it; a swapped path is
		// left alone, and the created file is emptied
		// by handle wherever it was moved to.
		_ = scrub.Truncate(0)
		_ = scrub.Sync()
		_ = scrub.Close()
		removeTempFile(full, info)
		return false, err
	}
	_ = scrub.Close()
	return true, nil
}

var procReplaceFileW = windows.NewLazySystemDLL("kernel32.dll").
	NewProc("ReplaceFileW")

// verifyWinTempTarget walks both publish paths without
// following a final link, verifies each final handle is
// the expected plain disk file, and returns the held
// traversals so the caller can publish while the verified
// directories cannot be swapped for junctions.
func verifyWinPublishPair(tmpName, target string,
	tmpInfo, targetInfo os.FileInfo) (
	tmpRes, targetRes *winTraversalResult, err error) {
	tmpRes, err = traverseWin(tmpName, winOpenOptions{
		access: windows.FILE_READ_ATTRIBUTES |
			windows.READ_CONTROL | windows.DELETE,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: false,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := verifyWinIdentity(tmpRes, tmpName,
		tmpInfo); err != nil {
		closeWinResult(tmpRes, false)
		return nil, nil, err
	}
	if info, err := winHandleInfo(
		tmpRes.handle.(windows.Handle)); err != nil ||
		info.NumberOfLinks != 1 {
		closeWinResult(tmpRes, false)
		return nil, nil, errors.New(
			"temp file changed since it was written")
	}
	if targetInfo == nil {
		return tmpRes, nil, nil
	}
	targetRes, err = traverseWin(target, winOpenOptions{
		access: windows.FILE_READ_ATTRIBUTES |
			windows.READ_CONTROL,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: false,
	})
	if err != nil {
		closeWinResult(tmpRes, false)
		return nil, nil, err
	}
	if err := verifyWinIdentity(targetRes, target,
		targetInfo); err != nil {
		closeWinResult(tmpRes, false)
		closeWinResult(targetRes, false)
		return nil, nil, err
	}
	// The temp file and its target must sit in the same
	// held directory: a parent link repointed between
	// temp creation and publish would otherwise rename
	// the temp file into a directory it was never
	// created in, over whatever entry names the target
	// there.
	if !sameWinHandle(tmpRes.parent, targetRes.parent) {
		closeWinResult(tmpRes, false)
		closeWinResult(targetRes, false)
		return nil, nil, errors.New(
			"temp file parent changed since it was written")
	}
	return tmpRes, targetRes, nil
}

func verifyWinIdentity(res *winTraversalResult, path string,
	expected os.FileInfo) error {
	h := res.handle.(windows.Handle)
	if err := validateWinRegular(h, path); err != nil {
		return err
	}
	if expected == nil {
		return errors.New("missing file identity")
	}
	// Stat through a duplicated handle so the traversal
	// keeps sole ownership of the original.
	var dup windows.Handle
	proc := windows.CurrentProcess()
	if err := windows.DuplicateHandle(proc, h, proc, &dup,
		0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return err
	}
	f := os.NewFile(uintptr(dup), res.resolved)
	st, err := f.Stat()
	_ = f.Close()
	if err != nil {
		return err
	}
	if !os.SameFile(expected, st) {
		return fmt.Errorf("%s changed since it was checked", path)
	}
	return nil
}

// verifyHeldParent checks the publish is still bound
// to the parent directory held since temp creation:
// the target path must still resolve to that parent,
// and the temp file walk must have found the temp file
// under it. A parent flipped to a junction naming
// another directory after creation is refused, even
// when that directory holds hard links to the temp file
// and the target that identity checks alone would
// accept.
func verifyHeldParent(t *heldTemp, target string,
	tmpRes *winTraversalResult) error {
	current, err := captureParentIdentity(target)
	if err != nil {
		return err
	}
	if !current.equal(t.parentID) {
		return errors.New(
			"target parent changed since it was read")
	}
	tmpParentID, err := parentIdentityOfHandle(
		tmpRes.parent.(windows.Handle))
	if err != nil || !tmpParentID.equal(t.parentID) {
		return errors.New(
			"temp file parent changed since it was written")
	}
	return nil
}

// publishWin runs a publish with the scrub handle
// held open, so a temp file swapped or moved during
// the attempt can still be emptied by handle when the
// publish fails: reopening by name afterwards would
// find the swapped entry or nothing at all, and the
// moved file would keep its bytes wherever it went.
// The scrub handle's full sharing mode admits the
// publish opens and the replace itself.
func (t *heldTemp) publishWin(fn func() error) error {
	err := fn()
	if err != nil && !t.published {
		t.scrubCreated()
	}
	return err
}

func replaceMigratedFile(t *heldTemp, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	return t.publishWin(func() error {
		return replaceMigratedFileWin(t, target,
			tmpInfo, targetInfo)
	})
}

func publishTicketTemp(t *heldTemp, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	return t.publishWin(func() error {
		return publishTicketTempWin(t, target,
			tmpInfo, targetInfo)
	})
}

// replaceMigratedFileWin publishes the migration temp file
// over the config file with ReplaceFile, which merges
// the original file's attributes and ACLs onto the
// replacement. Both paths are walked and identity-checked
// first, the target parent must still be the parent
// held since temp creation, and the verified directories
// are held without delete sharing across the publish, so
// an intermediate junction cannot be swapped in between
// the check and the replace. ReplaceFile itself takes
// paths, so the held directory handles are what bind
// those paths to the checked directories for its
// duration.
func replaceMigratedFileWin(t *heldTemp, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	if t.published || t.released {
		return errors.New("temp file already published")
	}
	tmpRes, targetRes, err := verifyWinPublishPair(
		t.name, target, tmpInfo, targetInfo)
	if err != nil {
		return err
	}
	if err := verifyHeldParent(t, target, tmpRes); err != nil {
		closeWinResult(tmpRes, false)
		closeWinResult(targetRes, false)
		return err
	}
	defer closeWinResult(tmpRes, false)
	defer closeWinResult(targetRes, false)
	// A hardlinked target keeps its old bytes at the
	// other name after replacement, PSK included, in a
	// directory this walk never judged.
	if info, err := winHandleInfo(
		targetRes.handle.(windows.Handle)); err != nil ||
		info.NumberOfLinks != 1 {
		return errors.New(
			"config file access cannot be preserved; " +
				"not rewriting")
	}
	// Close the final handles; ReplaceFile replaces the
	// files themselves. The directory handles stay held.
	if h, ok := tmpRes.handle.(windows.Handle); ok && h != 0 {
		_ = windows.CloseHandle(h)
		tmpRes.handle = windows.Handle(0)
	}
	if h, ok := targetRes.handle.(windows.Handle); ok && h != 0 {
		_ = windows.CloseHandle(h)
		targetRes.handle = windows.Handle(0)
	}
	replaced, err := windows.UTF16PtrFromString(
		winLongPathForm(targetRes.resolved))
	if err != nil {
		return err
	}
	replacement, err := windows.UTF16PtrFromString(
		winLongPathForm(tmpRes.resolved))
	if err != nil {
		return err
	}
	r1, _, e1 := procReplaceFileW.Call(
		uintptr(unsafe.Pointer(replaced)),
		uintptr(unsafe.Pointer(replacement)),
		0, 0, 0, 0)
	if r1 == 0 {
		if e1 != nil {
			return e1
		}
		return errors.New("ReplaceFile failed")
	}
	t.published = true
	return nil
}

// publishTicketTempWin renames the ticket temp file over the
// cache file by handle, relative to the parent directory
// held since temp creation, after identity-checking the
// temp file (and the existing cache, when there is one)
// and verifying the target path still resolves to the
// held parent. A temp path swapped for a link or another
// file, or a parent flipped to a junction naming another
// directory, is refused instead of being renamed into
// place, and a hardlinked cache is refused so its old
// tickets do not survive at the other name. A cache in
// a drive or share root publishes relative to the held
// root handle the same way.
func publishTicketTempWin(t *heldTemp, target string,
	tmpInfo, targetInfo os.FileInfo) error {
	if t.published || t.released {
		return errors.New("temp file already published")
	}
	tmpRes, targetRes, err := verifyWinPublishPair(
		t.name, target, tmpInfo, targetInfo)
	if err != nil {
		return err
	}
	defer closeWinResult(tmpRes, false)
	if err := verifyHeldParent(t, target, tmpRes); err != nil {
		if targetRes != nil {
			closeWinResult(targetRes, false)
		}
		return err
	}
	var parentRes *winTraversalResult
	var targetName string
	var destParent any
	if targetRes != nil {
		defer closeWinResult(targetRes, false)
		// A hardlinked cache keeps its old tickets at
		// the other name after replacement, in a
		// directory this walk never judged.
		if info, err := winHandleInfo(
			targetRes.handle.(windows.Handle)); err != nil ||
			info.NumberOfLinks != 1 {
			return errors.New(
				"ticket cache is hardlinked; not rewriting")
		}
		if h, ok := targetRes.handle.(windows.Handle); ok && h != 0 {
			_ = windows.CloseHandle(h)
			targetRes.handle = windows.Handle(0)
		}
		parentRes = targetRes
		destParent = targetRes.parent
		_, targetName = winParentDir(targetRes.resolved)
	} else {
		// Split without cleaning: a ".." after a
		// junction resolves against the junction
		// target during traversal, and the lexical
		// parent would publish into a different
		// directory than the one the merge read
		// resolved to. A target in a drive or share
		// root keeps that root as its parent.
		parentDir, name := winParentDir(target)
		targetName = name
		if targetName == "" || targetName == "." ||
			targetName == ".." {
			return fmt.Errorf(
				"%s is not a regular file", target)
		}
		parentRes, err = traverseWinDir(parentDir)
		if err != nil {
			return err
		}
		defer closeWinResult(parentRes, false)
		destParent = parentRes.handle
		if _, err := normalizeWinComponent(
			target, targetName); err != nil {
			return err
		}
		// The temp file must have been created in
		// this same held directory; a parent link
		// repointed since creation must not redirect
		// the publish into another directory.
		destID, err := parentIdentityOfHandle(
			destParent.(windows.Handle))
		if err != nil || !destID.equal(t.parentID) ||
			!sameWinHandle(tmpRes.parent, destParent) {
			return errors.New(
				"ticket cache parent changed since it was read")
		}
		// The cache must still be absent under the held
		// parent; a file planted since the merge read is
		// not silently replaced.
		full := winJoin(parentRes.resolved, targetName)
		h, err := winCreateFile(full,
			windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
				windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|
				windows.FILE_FLAG_BACKUP_SEMANTICS)
		if err == nil {
			_ = windows.CloseHandle(h)
			return errors.New(
				"ticket cache appeared since it was read")
		}
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) &&
			!errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return err
		}
	}
	// Renaming into a directory needs add-file access on
	// the destination directory handle, which the
	// traversal handles do not request. Reopen the
	// verified parent with that access while the
	// traversal directories stay held.
	parentPath := parentRes.dirPaths[len(parentRes.dirPaths)-1]
	if targetRes == nil {
		parentPath = parentRes.resolved
	}
	addRes, err := traverseWin(parentPath, winOpenOptions{
		access: windows.FILE_WRITE_DATA | windows.FILE_TRAVERSE |
			windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE,
		share:       windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
		// When the parent is a volume or share root,
		// it is opened as a root rather than a final
		// component and still needs add-file access
		// for the rename.
		rootAccess: windows.FILE_WRITE_DATA,
	})
	if err != nil {
		return err
	}
	defer closeWinResult(addRes, false)
	// The reopened directory must be the parent held
	// since temp creation itself, not a directory a
	// repointed link now names: the rename below is
	// relative to this handle, so its identity is
	// what binds the publish to the checked
	// directory.
	addID, err := parentIdentityOfHandle(
		addRes.handle.(windows.Handle))
	if err != nil || !addID.equal(t.parentID) ||
		!sameWinHandle(addRes.handle, destParent) {
		return errors.New(
			"ticket cache parent changed since it was read")
	}
	parentHandle := addRes.handle.(windows.Handle)
	name16, err := windows.UTF16FromString(targetName)
	if err != nil {
		return err
	}
	name16 = name16[:len(name16)-1]
	// FILE_RENAME_INFO_EX: flags, root directory handle,
	// name length in bytes, then the name.
	buf := make([]byte, 20+len(name16)*2)
	binary.LittleEndian.PutUint32(buf[0:4],
		windows.FILE_RENAME_REPLACE_IF_EXISTS)
	*(*windows.Handle)(unsafe.Pointer(&buf[8])) = parentHandle
	binary.LittleEndian.PutUint32(buf[16:20],
		uint32(len(name16)*2))
	for i, u := range name16 {
		binary.LittleEndian.PutUint16(buf[20+2*i:], u)
	}
	tmpHandle := tmpRes.handle.(windows.Handle)
	if err := windows.SetFileInformationByHandle(tmpHandle,
		windows.FileRenameInfoEx, &buf[0],
		uint32(len(buf))); err != nil {
		return err
	}
	t.published = true
	return nil
}

// removeTempFile removes a file that was not published,
// but only when the path still names the exact file that
// was created: a path swapped or replanted is left
// alone. Removal is by handle, clearing a read-only
// attribute first. This form carries no held parent and
// is for the dummy config, whose parent traversal is
// released before the path is verified.
func removeTempFile(path string, expected os.FileInfo) {
	removeTempFileBound(path, expected, parentIdentity{})
}

// removeTempFileBound is removeTempFile with the parent
// bound to the directory held since creation: when bound
// carries an identity, the path must still resolve
// through that parent, so cleanup after a parent flip
// cannot delete a hard link planted in the new
// directory.
func removeTempFileBound(path string, expected os.FileInfo,
	bound parentIdentity) {
	if path == "" || expected == nil {
		return
	}
	// The DELETE open itself can lose to a process briefly
	// holding the temp file without delete sharing, so a
	// transient failure retries the whole verified open a
	// bounded number of times. An identity or parent
	// mismatch is never retried: the path no longer names
	// the created file, and waiting cannot change that
	// verdict safely.
	for attempt := 0; attempt < winDeleteAttempts; attempt++ {
		res, err := traverseWin(path, winOpenOptions{
			access: windows.DELETE | windows.FILE_WRITE_ATTRIBUTES |
				windows.FILE_READ_ATTRIBUTES,
			share: windows.FILE_SHARE_READ |
				windows.FILE_SHARE_WRITE |
				windows.FILE_SHARE_DELETE,
			disposition: windows.OPEN_EXISTING,
			followFinal: false,
		})
		if err != nil {
			if !winDeleteRetryable(err) ||
				attempt+1 >= winDeleteAttempts {
				return
			}
			winDeleteRetrySleep(attempt)
			continue
		}
		if bound.ok {
			parentID, err := parentIdentityOfHandle(
				res.parent.(windows.Handle))
			if err != nil || !parentID.equal(bound) {
				closeWinResult(res, false)
				return
			}
		}
		if err := verifyWinIdentity(res, path, expected); err != nil {
			closeWinResult(res, false)
			return
		}
		h := res.handle.(windows.Handle)
		_ = setBasicAttrsHandle(h, windows.FILE_ATTRIBUTE_NORMAL)
		_ = deleteWinHandle(h)
		closeWinResult(res, false)
		return
	}
}

// handleBroadlyAccessible reports whether the object named
// by h is accessible beyond its owner for the given kind:
// a null DACL, an owner other than the current user or a
// privileged principal, an allow entry granting relevant
// access to anyone else, an insecure mandatory integrity
// label in the SACL (a level below medium, or a policy
// without no-write-up, lets a lower-integrity process
// running as the same user reach the object through the
// owner grant), or, for a file, a hard link count other
// than one (another name for the same file sits in a
// directory this walk never judged, and a rewrite by
// replacement would leave the old bytes behind at that
// name).
func handleBroadlyAccessible(h windows.Handle, kind int,
	currentSID string) (bool, error) {
	if kind == aceAccessFile {
		info, err := winHandleInfo(h)
		if err != nil {
			return false, err
		}
		if info.NumberOfLinks != 1 {
			return true, nil
		}
	}
	sd, err := windows.GetSecurityInfo(h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|
			windows.DACL_SECURITY_INFORMATION|
			windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsValid() {
		return false, errors.New("cannot read file owner")
	}
	if ownerInsecure(owner.String(), currentSID) {
		return true, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
			return true, nil
		}
		return false, err
	}
	if dacl == nil {
		return true, nil
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i),
			&ace); err != nil {
			return false, err
		}
		// Bounds first: the mask and trustee are read
		// only from an entry wholly inside the DACL,
		// and a malformed entry fails closed as broad
		// whatever its mask claims.
		size := int(ace.Header.AceSize)
		if !aceBoundsOK(aclDeclaredSize(dacl),
			int(uintptr(unsafe.Pointer(ace))-
				uintptr(unsafe.Pointer(dacl))), size) {
			return true, nil
		}
		aceType, aceFlags, mask, sid, ok := parseACE(
			unsafe.Slice((*byte)(unsafe.Pointer(ace)), size))
		if !ok {
			return true, nil
		}
		if aceGrantsInsecureAccess(aceType,
			aceFlags, mask, sid,
			currentSID, kind) {
			return true, nil
		}
	}
	// The mandatory label rides in the SACL the label
	// query returns. An absent SACL is the implicit
	// medium label; a present one is judged entry by
	// entry with the same bounds discipline as the DACL,
	// and a malformed entry fails closed as broad.
	sacl, _, err := sd.SACL()
	if err != nil {
		if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
			return false, nil
		}
		return false, err
	}
	if sacl == nil {
		return false, nil
	}
	var entries []saclEntry
	for i := uint16(0); i < sacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(sacl, uint32(i),
			&ace); err != nil {
			return false, err
		}
		size := int(ace.Header.AceSize)
		if !aceBoundsOK(aclDeclaredSize(sacl),
			int(uintptr(unsafe.Pointer(ace))-
				uintptr(unsafe.Pointer(sacl))), size) {
			return true, nil
		}
		aceType, aceFlags, mask, sid, ok := parseACE(
			unsafe.Slice((*byte)(unsafe.Pointer(ace)), size))
		entries = append(entries, saclEntry{
			aceType: aceType, aceFlags: aceFlags,
			mask: mask, sid: sid, ok: ok,
		})
	}
	return labelSACLInsecure(entries), nil
}

// traversalDirsBroadlyAccessible establishes the verdict
// for every traversed directory and link from the held
// handles: the final parent under the parent rules, other
// directories under the replacement rules, and traversed
// links under the link rules. Link parents a hop left
// behind are included, so a junction in a replaceable
// directory cannot pass on the strength of a narrow
// target directory.
func traversalDirsBroadlyAccessible(
	res *winTraversalResult, sid string) (bool, error) {
	for _, dir := range res.checkDirs {
		broad, err := handleBroadlyAccessible(
			dir.handle.(windows.Handle), dir.kind, sid)
		if err != nil || broad {
			return broad, err
		}
	}
	return false, nil
}

// traversalBroadlyAccessible establishes the verdict for a
// traversed file from its own handle and the held
// traversed directory and link handles.
func traversalBroadlyAccessible(res *winTraversalResult,
	h windows.Handle, includeParent bool) (bool, error) {
	sid, err := currentUserSID()
	if err != nil {
		return false, err
	}
	broad, err := handleBroadlyAccessible(h, aceAccessFile, sid)
	if err != nil || broad || !includeParent {
		return broad, err
	}
	return traversalDirsBroadlyAccessible(res, sid)
}

// parentChainBroadlyAccessible checks every directory
// traversed to reach the parent of path from held
// handles: the parent itself under the parent rules,
// ancestors under the replacement rules, and traversed
// links under the link rules. The final component is
// not opened, so an absent file is judged by the
// directory it would be created in, and a final link is
// judged by the directory holding the link; a caller
// that follows the link checks the resolved target's
// chain as well.
func parentChainBroadlyAccessible(path string) (bool, error) {
	dir, _ := winParentDir(path)
	res, err := traverseWinDir(dir)
	if err != nil {
		return false, err
	}
	defer closeWinResult(res, false)
	sid, err := currentUserSID()
	if err != nil {
		return false, err
	}
	return traversalDirsBroadlyAccessible(res, sid)
}

// configBroadlyAccessible reports whether the config file
// is readable, writable, deletable or re-ACLable beyond
// its owner, or sits in a parent directory where someone
// else can plant or replace entries, or under an ancestor
// someone else can replace. The verdict is established
// from handles reached by walking every component.
func configBroadlyAccessible(path string) (bool, error) {
	degraded := false
	res, err := traverseWin(path, winOpenOptions{
		access: windows.FILE_READ_ATTRIBUTES |
			windows.READ_CONTROL,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
		degraded:    &degraded,
	})
	if err != nil {
		return false, err
	}
	defer closeWinResult(res, false)
	h := res.handle.(windows.Handle)
	if err := validateWinRegular(h, path); err != nil {
		return false, err
	}
	broad, err := traversalBroadlyAccessible(res, h, true)
	if err == nil && degraded {
		err = errors.New(
			"a directory on the path could not be inspected")
	}
	return broad, err
}

func configBroadlyReadable(path string) (bool, error) {
	return configBroadlyAccessible(path)
}

// handleOwnerSID reads the owner SID of the object a
// handle names, so a caller can tell a broad DACL it may
// reset from another owner's file it must not touch.
func handleOwnerSID(h windows.Handle) (string, error) {
	sd, err := windows.GetSecurityInfo(h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsValid() {
		return "", errors.New("cannot read file owner")
	}
	return owner.String(), nil
}

// ownedRegularFile reports whether path still names the
// regular file info describes, owned by the current user
// with a single link, so replacing it by rename removes
// only the caller's own entry and leaves no old bytes
// behind at another name. The verdict comes from a
// handle reached by walking every component.
func ownedRegularFile(path string, info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() {
		return false
	}
	res, err := traverseWin(path, winOpenOptions{
		access: windows.FILE_READ_ATTRIBUTES |
			windows.READ_CONTROL,
		share: windows.FILE_SHARE_READ |
			windows.FILE_SHARE_WRITE |
			windows.FILE_SHARE_DELETE,
		disposition: windows.OPEN_EXISTING,
		followFinal: true,
	})
	if err != nil {
		return false
	}
	defer closeWinResult(res, false)
	h := res.handle.(windows.Handle)
	if err := validateWinRegular(h, path); err != nil {
		return false
	}
	if err := verifyWinIdentity(res, path, info); err != nil {
		return false
	}
	winInfo, err := winHandleInfo(h)
	if err != nil || winInfo.NumberOfLinks != 1 {
		return false
	}
	ownerSID, err := handleOwnerSID(h)
	if err != nil {
		return false
	}
	sid, err := currentUserSID()
	return err == nil && ownerSID == sid
}

// acquireFileLock takes an exclusive lock on the lock file
// at path, creating it restricted to the current user if
// needed. The parent directory is walked and held for the
// life of the lock, the lock file itself must be a plain
// disk file owned by the current user or a privileged
// principal (a broad DACL is reset to owner-only only
// under the current user's exact ownership; a broad lock
// file owned by anyone else, privileged principals
// included, is refused untouched), and neither the lock
// file nor its directories are shared for deletion while
// held, so the locked file cannot be swapped for a fresh
// one another process would lock instead. The wait is
// bounded.
func acquireFileLock(path string) (func(), bool) {
	sd, sid, err := userOnlySD()
	if err != nil {
		return nil, false
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	dir, name := winParentDir(path)
	dirRes, err := traverseWinDir(dir)
	if err != nil {
		return nil, false
	}
	releaseDirs := func() { closeWinResult(dirRes, false) }
	if _, err := normalizeWinComponent(path, name); err != nil {
		releaseDirs()
		return nil, false
	}
	full := winJoin(dirRes.resolved, name)
	access := uint32(windows.FILE_GENERIC_READ |
		windows.FILE_GENERIC_WRITE | windows.READ_CONTROL |
		windows.WRITE_DAC)
	share := uint32(windows.FILE_SHARE_READ |
		windows.FILE_SHARE_WRITE)
	h, err := winCreateFile(full, access, share, sd,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|
			windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		if !errors.Is(err, windows.ERROR_FILE_EXISTS) &&
			!errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			releaseDirs()
			return nil, false
		}
		h, err = winCreateFile(full, access, share, nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|
				windows.FILE_FLAG_BACKUP_SEMANTICS)
		if err != nil &&
			errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// A narrow DACL may grant read/write without
			// WRITE_DAC. Proceed without it; resetting a
			// broad DACL will then fail and refuse.
			h, err = winCreateFile(full,
				access&^windows.WRITE_DAC, share, nil,
				windows.OPEN_EXISTING,
				windows.FILE_FLAG_OPEN_REPARSE_POINT|
					windows.FILE_FLAG_BACKUP_SEMANTICS)
		}
		if err != nil {
			releaseDirs()
			return nil, false
		}
	}
	// A newly created lock file is verified exactly like
	// an existing one: on a volume that cannot carry the
	// creation DACL it would otherwise sit broadly
	// accessible with no check at all.
	if err := validateWinRegular(h, path); err != nil {
		_ = windows.CloseHandle(h)
		releaseDirs()
		return nil, false
	}
	// A hardlinked lock file is another name for a
	// different file: resetting its DACL or locking it
	// would act on that file, so it is refused before
	// any DACL reset below.
	if info, err := winHandleInfo(h); err != nil ||
		info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		releaseDirs()
		return nil, false
	}
	broad, err := handleBroadlyAccessible(
		h, aceAccessFile, sid)
	if err != nil {
		_ = windows.CloseHandle(h)
		releaseDirs()
		return nil, false
	}
	if broad {
		// Reset a broad DACL only when the handle's
		// owner is the current user exactly. The
		// broad verdict alone does not say whether
		// it came from the DACL or the owner, and
		// resetting another owner's DACL would
		// modify that file before the owner check
		// refused it; a privileged owner's broad
		// lock file is refused untouched the same
		// way.
		ownerSID, oerr := handleOwnerSID(h)
		if oerr != nil || ownerSID != sid {
			_ = windows.CloseHandle(h)
			releaseDirs()
			return nil, false
		}
		dacl, _, derr := sd.DACL()
		if derr != nil || dacl == nil {
			_ = windows.CloseHandle(h)
			releaseDirs()
			return nil, false
		}
		if err := windows.SetSecurityInfo(h,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|
				windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil, nil, dacl, nil); err != nil {
			_ = windows.CloseHandle(h)
			releaseDirs()
			return nil, false
		}
		broad, err = handleBroadlyAccessible(
			h, aceAccessFile, sid)
		if err != nil || broad {
			_ = windows.CloseHandle(h)
			releaseDirs()
			return nil, false
		}
	}
	var overlapped windows.Overlapped
	for attempt := 0; attempt < 50; attempt++ {
		err = windows.LockFileEx(h,
			windows.LOCKFILE_EXCLUSIVE_LOCK|
				windows.LOCKFILE_FAIL_IMMEDIATELY,
			0, 1, 0, &overlapped)
		if err == nil {
			return func() {
				_ = windows.UnlockFileEx(h, 0, 1, 0,
					&overlapped)
				_ = windows.CloseHandle(h)
				releaseDirs()
			}, true
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = windows.CloseHandle(h)
	releaseDirs()
	return nil, false
}
