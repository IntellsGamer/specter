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
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// reparseTarget reads the target of the symlink or junction
// named by an open reparse-point handle and returns it as a
// path the next hop can open. A target in the device
// namespace is returned as-is so rejectDevicePath refuses
// it before any open.
func reparseTarget(h windows.Handle, linkPath string) (string, error) {
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var returned uint32
	err := windows.DeviceIoControl(h,
		windows.FSCTL_GET_REPARSE_POINT, nil, 0,
		&buf[0], uint32(len(buf)), &returned, nil)
	if err != nil {
		return "", err
	}
	// REPARSE_DATA_BUFFER: tag, data length, reserved, then
	// for a symlink or junction the substitute/print name
	// offsets and lengths (a symlink adds a flags word)
	// followed by the UTF-16 path buffer.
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
		// Another reparse type (a cloud placeholder, a
		// deduplicated file): not a redirect this code can
		// follow safely, so refuse rather than open it
		// blind.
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
	target := string(utf16.Decode(units))
	switch {
	case strings.HasPrefix(target, `\??\UNC\`):
		return `\\` + target[len(`\??\UNC\`):], nil
	case strings.HasPrefix(target, `\??\`):
		rest := target[len(`\??\`):]
		if len(rest) >= 3 && rest[1] == ':' && rest[2] == '\\' {
			return rest, nil
		}
		// A device-namespace target: refused by the
		// next hop before it is opened.
		return target, nil
	case strings.HasPrefix(target, `\\?\UNC\`):
		return `\\` + target[len(`\\?\UNC\`):], nil
	case filepath.IsAbs(target):
		return target, nil
	case len(target) >= 2 && target[1] == ':':
		// Drive-relative: ambiguous, refuse.
		return "", fmt.Errorf(
			"%s is not a regular file", linkPath)
	case strings.HasPrefix(target, `\`):
		if vol := filepath.VolumeName(linkPath); vol != "" {
			return vol + target, nil
		}
		return target, nil
	default:
		return filepath.Join(filepath.Dir(linkPath), target), nil
	}
}

// openRegularFileAccess opens path as a regular file with
// the requested access without ever following a link into
// a pipe or device: each hop is opened with
// FILE_FLAG_OPEN_REPARSE_POINT, so the handle names the
// object at the path itself and a link swapped in after
// any earlier check is inspected instead of connected to.
// Links are resolved by name, bounded, and rechecked at
// every hop; the final handle must be a disk file, not a
// directory, pipe or device.
func openRegularFileAccess(path string,
	access uint32) (*os.File, error) {
	cur := path
	for hop := 0; hop < 40; hop++ {
		if err := rejectDevicePath(cur); err != nil {
			return nil, err
		}
		p, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p, access,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
				windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|
				windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return nil, err
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(
			h, &info); err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
		if info.FileAttributes&
			windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			target, err := reparseTarget(h, cur)
			_ = windows.CloseHandle(h)
			if err != nil {
				return nil, err
			}
			cur = target
			continue
		}
		if info.FileAttributes&
			windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		ft, err := windows.GetFileType(h)
		if err != nil || ft != windows.FILE_TYPE_DISK {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		return os.NewFile(uintptr(h), cur), nil
	}
	return nil, fmt.Errorf("%s: too many symbolic links", path)
}

func openRegularFile(path string) (*os.File, error) {
	return openRegularFileAccess(path, windows.FILE_GENERIC_READ)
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

// resolveLinkTarget returns the file a symlinked or
// junction path points at, resolving each hop from the
// reparse data of a handle opened on the link itself, so
// a link to a pipe or device is refused before it is ever
// connected to. A path that is not a link resolves to
// itself; the caller checks that the result is regular.
func resolveLinkTarget(path string) (string, error) {
	cur := path
	for hop := 0; hop < 40; hop++ {
		if err := rejectDevicePath(cur); err != nil {
			return "", err
		}
		p, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return "", err
		}
		h, err := windows.CreateFile(p,
			windows.FILE_GENERIC_READ,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
				windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|
				windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return "", err
		}
		var info windows.ByHandleFileInformation
		err = windows.GetFileInformationByHandle(h, &info)
		if err != nil {
			_ = windows.CloseHandle(h)
			return "", err
		}
		if info.FileAttributes&
			windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
			_ = windows.CloseHandle(h)
			return cur, nil
		}
		target, err := reparseTarget(h, cur)
		_ = windows.CloseHandle(h)
		if err != nil {
			return "", err
		}
		cur = target
	}
	return "", fmt.Errorf("%s: too many symbolic links", path)
}

// createTempWithSecurity creates a temp file in dir with
// the given security descriptor applied at creation, so
// the file never exists under the directory ACL: a handle
// opened by a directory grantee before a later ACL change
// would keep its granted access after the change. The
// name is random and creation is exclusive. No sharing is
// granted while the content is written.
func createTempWithSecurity(dir, prefix string,
	sd *windows.SECURITY_DESCRIPTOR,
	createFlags uint32) (*os.File, error) {
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	for attempt := 0; attempt < 100; attempt++ {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, err
		}
		name := filepath.Join(dir,
			prefix+hex.EncodeToString(random[:])+".tmp")
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p,
			windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE,
			0, sa, windows.CREATE_NEW,
			createFlags|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) ||
			errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(h), name), nil
	}
	return nil, errors.New("cannot create temp file")
}

// fileBasicInfo mirrors FILE_BASIC_INFO for
// SetFileInformationByHandle with FileBasicInfo (class 0).
// A zero time leaves that timestamp unchanged.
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

// createMigratedTemp creates the config migration temp
// file carrying the original file's owner, group, DACL
// and mandatory label from the moment it is created, so
// the config content is never written under wider access
// than the original. The security is read from a handle
// verified to be the file that was checked. Attributes
// that a replacement cannot reproduce refuse the
// migration with the original untouched; the remaining
// attributes are carried by the creation flags, the
// finalize step, and the ReplaceFile merge at publish
// time. The mode argument is the Unix permission cap and
// does not apply here.
func createMigratedTemp(target string, before os.FileInfo,
	mode os.FileMode) (*os.File, func(*os.File) error, error) {
	src, err := openRegularFileAccess(target,
		windows.FILE_GENERIC_READ|windows.READ_CONTROL)
	if err != nil {
		return nil, nil, err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(before, st) {
		return nil, nil, errors.New(
			"config changed since it was read; not rewriting")
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		windows.Handle(src.Fd()), &info); err != nil {
		return nil, nil, err
	}
	createFlags, basicAttrs, sparse, err :=
		windowsAttrPlan(info.FileAttributes)
	if err != nil {
		return nil, nil, err
	}
	sd, err := windows.GetSecurityInfo(
		windows.Handle(src.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|
			windows.GROUP_SECURITY_INFORMATION|
			windows.DACL_SECURITY_INFORMATION|
			windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	// The copied DACL and label are complete as read;
	// protect them from inheriting directory entries the
	// original did not have.
	if err := sd.SetControl(
		windows.SE_DACL_PROTECTED|windows.SE_SACL_PROTECTED,
		windows.SE_DACL_PROTECTED|windows.SE_SACL_PROTECTED); err != nil {
		return nil, nil, err
	}
	tmp, err := createTempWithSecurity(filepath.Dir(target),
		".config-", sd, createFlags)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func(err error) (*os.File, func(*os.File) error, error) {
		_ = tmp.Close()
		removeTempFile(tmp.Name())
		return nil, nil, err
	}
	if sparse {
		var returned uint32
		if err := windows.DeviceIoControl(
			windows.Handle(tmp.Fd()),
			windows.FSCTL_SET_SPARSE, nil, 0, nil, 0,
			&returned, nil); err != nil {
			return cleanup(err)
		}
	}
	// Verify the attributes that protect the content at
	// rest actually took effect on this volume before any
	// content is written; a creation flag the filesystem
	// ignored would otherwise leave the content plainer
	// than the original.
	var tmpInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		windows.Handle(tmp.Fd()), &tmpInfo); err != nil {
		return cleanup(err)
	}
	const atRest = windows.FILE_ATTRIBUTE_ENCRYPTED |
		windows.FILE_ATTRIBUTE_COMPRESSED |
		windows.FILE_ATTRIBUTE_SPARSE_FILE
	if tmpInfo.FileAttributes&atRest !=
		info.FileAttributes&atRest {
		return cleanup(errors.New(
			"config file attributes cannot be preserved; " +
				"not rewriting"))
	}
	finalize := func(f *os.File) error {
		return setBasicAttrs(f, basicAttrs)
	}
	return tmp, finalize, nil
}

// createTicketTemp creates a ticket cache temp file
// restricted to the current user from the moment it is
// created, before ticket bytes are written into it.
func createTicketTemp(dir string) (*os.File, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	return createTempWithSecurity(dir, ".specter-tickets-", sd,
		windows.FILE_ATTRIBUTE_NORMAL)
}

var procReplaceFileW = windows.NewLazySystemDLL("kernel32.dll").
	NewProc("ReplaceFileW")

// replaceMigratedFile publishes the migration temp file
// over the config file with ReplaceFile, which merges
// the original file's attributes and ACLs (including
// the audit SACL and security resource attributes that
// cannot be read without privilege) onto the
// replacement. The merge-error-ignore flags are not
// used, so a merge that cannot be done fails and leaves
// the original untouched instead of silently dropping
// that state.
func replaceMigratedFile(tmpName, target string) error {
	replaced, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	replacement, err := windows.UTF16PtrFromString(tmpName)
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
	return nil
}

// removeTempFile removes a temp file that was not
// published, clearing a read-only attribute the finalize
// step may have applied first. The path is reopened as a
// reparse point and must be a plain disk file, so a
// swapped temp path cannot redirect the attribute change
// or the delete.
func removeTempFile(path string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	// DELETE plus attribute access only: a read-only temp
	// file cannot be opened for write, and clearing its
	// attributes is what makes it removable.
	h, err := windows.CreateFile(p,
		windows.DELETE|0x00000100|0x00000080,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|
			windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|
		windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return
	}
	if ft, err := windows.GetFileType(h); err != nil ||
		ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return
	}
	f := os.NewFile(uintptr(h), path)
	_ = setBasicAttrs(f, windows.FILE_ATTRIBUTE_NORMAL)
	_ = f.Close()
	_ = os.Remove(path)
}

// configBroadlyReadable reports whether the config file's
// DACL grants read access to a broad group, or the file
// has no DACL at all (which grants everyone full access).
// The DACL is read from a handle verified to be a regular
// disk file.
func configBroadlyReadable(path string) (bool, error) {
	f, err := openRegularFileAccess(path,
		windows.FILE_GENERIC_READ|windows.READ_CONTROL)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	dacl, _, err := sd.DACL()
	if err != nil {
		if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
			// No DACL present: everyone has full access.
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
		sid, ok := aceSID(ace)
		if !ok {
			// An allow entry whose trustee cannot be
			// identified is treated as broad rather
			// than assumed narrow.
			if aceGrantsBroadRead(ace.Header.AceType,
				uint32(ace.Mask), "S-1-1-0") {
				return true, nil
			}
			continue
		}
		if aceGrantsBroadRead(ace.Header.AceType,
			uint32(ace.Mask), sid) {
			return true, nil
		}
	}
	return false, nil
}

// aceSID returns the trustee SID string of an allow entry.
// Object entries carry object-type GUIDs between the mask
// and the SID, selected by their flags word.
func aceSID(ace *windows.ACCESS_ALLOWED_ACE) (string, bool) {
	base := unsafe.Pointer(ace)
	sidOffset := unsafe.Offsetof(ace.SidStart)
	switch ace.Header.AceType {
	case 0, 9: // allowed, allowed callback
	case 5, 11: // allowed object, allowed callback object
		flags := *(*uint32)(unsafe.Add(base,
			unsafe.Offsetof(ace.SidStart)))
		sidOffset += 4
		if flags&0x1 != 0 { // ACE_OBJECT_TYPE_PRESENT
			sidOffset += 16
		}
		if flags&0x2 != 0 { // ACE_INHERITED_OBJECT_TYPE_PRESENT
			sidOffset += 16
		}
	default:
		return "", false
	}
	if uintptr(ace.Header.AceSize) < sidOffset+8 {
		return "", false
	}
	sid := (*windows.SID)(unsafe.Add(base, sidOffset))
	if !sid.IsValid() {
		return "", false
	}
	return sid.String(), true
}

// acquireFileLock takes an exclusive lock on the lock file
// at path, creating it restricted to the current user if
// needed. An existing lock file must be a plain disk
// file, never a link. The wait is bounded: a lock held by
// another process makes the caller keep its dirty state
// and retry on a later save instead of stalling a
// handshake.
func acquireFileLock(path string) (func(), bool) {
	if err := rejectDevicePath(path); err != nil {
		return nil, false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, false
	}
	sd, err := windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return nil, false
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false
	}
	h, err := windows.CreateFile(p,
		windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|
			windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if !errors.Is(err, windows.ERROR_FILE_EXISTS) &&
			!errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, false
		}
		h, err = windows.CreateFile(p,
			windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
				windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|
				windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return nil, false
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(
			h, &info); err != nil ||
			info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|
				windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
			_ = windows.CloseHandle(h)
			return nil, false
		}
		if ft, err := windows.GetFileType(h); err != nil ||
			ft != windows.FILE_TYPE_DISK {
			_ = windows.CloseHandle(h)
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
			}, true
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = windows.CloseHandle(h)
	return nil, false
}
