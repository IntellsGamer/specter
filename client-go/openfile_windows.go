//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// rejectDevicePath refuses a device-namespace or
// reserved-device path before any open: opening one can
// connect to a named pipe or block on a device instead of
// reading a file. Ordinary drive, UNC and long-path forms
// pass.
func rejectDevicePath(path string) error {
	p := strings.ReplaceAll(path, "/", `\`)
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, `\\.\`) ||
		strings.HasPrefix(lower, `\??\`) {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if strings.HasPrefix(lower, `\\?\`) {
		rest := p[4:]
		drive := len(rest) >= 3 && rest[1] == ':' &&
			rest[2] == '\\' &&
			((rest[0] >= 'a' && rest[0] <= 'z') ||
				(rest[0] >= 'A' && rest[0] <= 'Z'))
		if !drive && !strings.HasPrefix(
			strings.ToLower(rest), `unc\`) {
			return fmt.Errorf("%s is not a regular file", path)
		}
	}
	base := p[strings.LastIndex(p, `\`)+1:]
	if strings.Contains(base, ":") {
		// An alternate data stream or a drive-relative
		// name, never the plain file the caller named.
		return fmt.Errorf("%s is not a regular file", path)
	}
	name := strings.TrimRight(base, ". ")
	if i := strings.Index(name, "."); i >= 0 {
		name = name[:i]
	}
	switch strings.ToUpper(name) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5",
		"COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
		"LPT6", "LPT7", "LPT8", "LPT9":
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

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

// openRegularFile opens path as a regular file without ever
// following a link into a pipe or device: each hop is
// opened with FILE_FLAG_OPEN_REPARSE_POINT, so the handle
// names the object at the path itself and a link swapped in
// after any earlier check is inspected instead of
// connected to. Links are resolved by name, bounded, and
// rechecked at every hop; the final handle must be a disk
// file, not a directory, pipe or device.
func openRegularFile(path string) (*os.File, error) {
	cur := path
	for hop := 0; hop < 40; hop++ {
		if err := rejectDevicePath(cur); err != nil {
			return nil, err
		}
		p, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p,
			windows.FILE_GENERIC_READ,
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

// setTempSecurity applies an owner and a protected DACL to
// a temp file before any sensitive bytes are written into
// it. The temp file is reopened by name as a reparse point
// with WRITE_DAC/WRITE_OWNER (the CreateTemp handle may not
// carry them) and verified to be the same file, so a
// swapped temp path cannot redirect the ACL change.
func setTempSecurity(tmp *os.File, owner *windows.SID,
	dacl *windows.ACL) error {
	p, err := windows.UTF16PtrFromString(tmp.Name())
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p,
		windows.READ_CONTROL|windows.WRITE_DAC|
			windows.WRITE_OWNER,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|
			windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|
		windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return errors.New("temp file changed; not writing")
	}
	var tmpInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		windows.Handle(tmp.Fd()), &tmpInfo); err != nil {
		return err
	}
	if info.VolumeSerialNumber != tmpInfo.VolumeSerialNumber ||
		info.FileIndexHigh != tmpInfo.FileIndexHigh ||
		info.FileIndexLow != tmpInfo.FileIndexLow {
		return errors.New("temp file changed; not writing")
	}
	flags := windows.SECURITY_INFORMATION(
		windows.DACL_SECURITY_INFORMATION |
			windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner != nil {
		flags |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		flags, owner, nil, dacl, nil)
}

// prepareMigratedTemp copies the original config file's
// owner and DACL onto the migration temp file before any
// config bytes are written, so the rewrite is never more
// readable than the original (a fresh temp file would
// otherwise inherit the directory ACL, readable by every
// directory grantee). The ACL is read from a handle
// verified to be the file that was checked, and any
// failure refuses the migration with the original
// untouched.
func prepareMigratedTemp(tmp *os.File, target string,
	before os.FileInfo, mode os.FileMode) error {
	src, err := openRegularFile(target)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, st) {
		return errors.New(
			"config changed since it was read; not rewriting")
	}
	sd, err := windows.GetSecurityInfo(
		windows.Handle(src.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|
			windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return setTempSecurity(tmp, owner, dacl)
}

// prepareTicketTemp restricts a ticket cache temp file to
// the current user before ticket bytes are written into
// it; a fresh temp file would otherwise inherit the
// directory ACL.
func prepareTicketTemp(tmp *os.File) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return setTempSecurity(tmp, user.User.Sid, dacl)
}
