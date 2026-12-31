package main

import (
	"fmt"
	"os"
	"strings"
)

// This file holds the pure Windows path and access checks so
// they can be tested on any platform. The Windows code in
// openfile_windows.go applies them before opening a config
// or ticket file.

// regularFileRead is one identity-bound read: the bytes,
// the identity of the handle they were read from, and the
// broad-access verdict for that same handle (and, when
// requested, its parent directories), so a path swapped
// between reading and checking cannot substitute a
// different file for the check. checkErr is set when the
// verdict could not be established.
type regularFileRead struct {
	data     []byte
	info     os.FileInfo
	broad    bool
	checkErr error
}

// reservedDeviceStem reports whether a single path component
// names a Windows device once the extension and trailing
// dots or spaces that Win32 normalization strips are removed.
func reservedDeviceStem(component string) bool {
	stem := strings.TrimRight(component, ". ")
	if i := strings.Index(stem, "."); i >= 0 {
		stem = strings.TrimRight(stem[:i], ". ")
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL", "CLOCK$",
		"CONIN$", "CONOUT$",
		"COM0", "COM1", "COM2", "COM3", "COM4", "COM5",
		"COM6", "COM7", "COM8", "COM9",
		"COM¹", "COM²", "COM³",
		"LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
		"LPT6", "LPT7", "LPT8", "LPT9",
		"LPT¹", "LPT²", "LPT³":
		return true
	}
	return false
}

// checkPathComponents refuses a component that carries an
// alternate data stream (a colon) or names a reserved
// device. A drive component such as "C:" is handled by the
// caller and never reaches this check.
func checkPathComponents(path string, components []string) error {
	for _, component := range components {
		if component == "" || component == "." ||
			component == ".." {
			continue
		}
		if strings.Contains(component, ":") ||
			reservedDeviceStem(component) {
			return fmt.Errorf("%s is not a regular file", path)
		}
	}
	return nil
}

// rejectDevicePath refuses a device-namespace, named-pipe or
// reserved-device path before any open: opening one can
// connect to a named pipe or block on a device instead of
// reading a file. Ordinary drive, UNC file-share and
// long-path forms pass. The UNC pipe and IPC shares are
// refused for every host, including localhost and IP
// literals, in plain and long-path UNC form.
func rejectDevicePath(path string) error {
	p := strings.ReplaceAll(path, "/", `\`)
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, `\\.\`) ||
		strings.HasPrefix(lower, `\??\`) {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if strings.HasPrefix(lower, `\\?\`) {
		rest := p[4:]
		components := strings.Split(rest, `\`)
		if len(components) >= 2 && len(components[0]) == 2 &&
			components[0][1] == ':' &&
			((components[0][0] >= 'a' && components[0][0] <= 'z') ||
				(components[0][0] >= 'A' && components[0][0] <= 'Z')) {
			// Long-path drive form: \\?\C:\dir\file.
			return checkPathComponents(path, components[1:])
		}
		if len(components) >= 3 &&
			strings.EqualFold(components[0], "UNC") {
			return checkUNCComponents(path, components[1:])
		}
		return fmt.Errorf("%s is not a regular file", path)
	}
	if strings.HasPrefix(p, `\\`) {
		return checkUNCComponents(path,
			strings.Split(p[2:], `\`))
	}
	components := strings.Split(p, `\`)
	if len(components) >= 2 && len(components[0]) == 2 &&
		components[0][1] == ':' &&
		((components[0][0] >= 'a' && components[0][0] <= 'z') ||
			(components[0][0] >= 'A' && components[0][0] <= 'Z')) {
		// Drive-absolute form: C:\dir\file. A drive-relative
		// form (C:file) keeps its colon in the first
		// component and is refused by the component check.
		return checkPathComponents(path, components[1:])
	}
	return checkPathComponents(path, components)
}

// checkUNCComponents validates the server, share and file
// components of a UNC path. The pipe and IPC shares are the
// named-pipe namespace, never a file share.
func checkUNCComponents(path string, components []string) error {
	if len(components) < 3 || components[0] == "" ||
		components[1] == "" {
		return fmt.Errorf("%s is not a regular file", path)
	}
	share := strings.TrimRight(components[1], ". ")
	if i := strings.Index(share, "."); i >= 0 {
		share = strings.TrimRight(share[:i], ". ")
	}
	switch strings.ToUpper(share) {
	case "PIPE", "PIPE$", "IPC$":
		return fmt.Errorf("%s is not a regular file", path)
	}
	return checkPathComponents(path, components)
}

// isBroadSID reports whether a SID string names a group
// whose membership is effectively everyone who can log on
// or reach the machine, rather than a specific user or a
// deliberately chosen group.
func isBroadSID(sid string) bool {
	switch sid {
	case "S-1-1-0", // Everyone
		"S-1-2-0",      // LOCAL
		"S-1-2-1",      // CONSOLE LOGON
		"S-1-5-2",      // NETWORK
		"S-1-5-4",      // INTERACTIVE
		"S-1-5-7",      // ANONYMOUS LOGON
		"S-1-5-11",     // Authenticated Users
		"S-1-5-32-545", // BUILTIN\Users
		"S-1-5-32-546": // BUILTIN\Guests
		return true
	}
	// Domain Users and Domain Computers cover every account
	// in the domain.
	if strings.HasPrefix(sid, "S-1-5-21-") &&
		(strings.HasSuffix(sid, "-513") ||
			strings.HasSuffix(sid, "-515")) {
		return true
	}
	return false
}

// Access kinds for the strict-config check. The file itself
// must not be readable, writable, deletable or re-ACLable
// beyond its owner and privileged system principals. The
// parent directory must not let anyone else plant or replace
// entries beside the config. An ancestor above the parent
// only matters when it lets someone else replace the child
// directory on the path, so ordinary create-file rights on a
// volume root do not fail every config under it.
const (
	aceAccessFile = iota
	aceAccessParent
	aceAccessAncestor
)

// trustedSID reports whether a trustee is a principal that
// can already read any file on the machine, or a placeholder
// that resolves to the file owner, so a grant to it does not
// widen access beyond the owner in any meaningful sense.
func trustedSID(sid, currentSID string) bool {
	if sid != "" && sid == currentSID {
		return true
	}
	switch sid {
	case "S-1-5-18", // LocalSystem
		"S-1-5-32-544", // BUILTIN\Administrators
		"S-1-3-0",      // CREATOR OWNER
		"S-1-3-4",      // OWNER RIGHTS
		// TrustedInstaller service SID.
		"S-1-5-80-956008885-3418522649-1831038044-" +
			"1853292631-2271478464":
		return true
	}
	return false
}

// ownerInsecure reports whether the owner of the config or
// of a directory on its path is someone other than the
// current user or a privileged principal. An owner can
// always rewrite the DACL, so a narrow DACL under another
// user's ownership is not protection.
func ownerInsecure(ownerSID, currentSID string) bool {
	return !trustedSID(ownerSID, currentSID)
}

// aceGrantsInsecureAccess reports whether one DACL entry
// grants access that matters for the given kind to a trustee
// other than the current user or a privileged principal.
// That covers broad groups and a specific other user or
// group alike. Only allow entries that apply to the object
// itself count; deny entries are not netted against them,
// so the result is conservative. An unidentified trustee is
// treated as insecure rather than assumed narrow.
func aceGrantsInsecureAccess(aceType, aceFlags byte,
	mask uint32, sid, currentSID string, kind int) bool {
	switch aceType {
	case 0, // ACCESS_ALLOWED_ACE_TYPE
		5,  // ACCESS_ALLOWED_OBJECT_ACE_TYPE
		9,  // ACCESS_ALLOWED_CALLBACK_ACE_TYPE
		11: // ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
	default:
		return false
	}
	if aceFlags&0x08 != 0 { // INHERIT_ONLY_ACE
		return false
	}
	var bits uint32
	switch kind {
	case aceAccessParent:
		bits = 0x00000002 | // FILE_WRITE_DATA / ADD_FILE
			0x00000004 | // FILE_APPEND_DATA / ADD_SUBDIRECTORY
			0x00000010 | // FILE_WRITE_EA
			0x00000040 | // FILE_DELETE_CHILD
			0x00000100 | // FILE_WRITE_ATTRIBUTES
			0x00010000 | // DELETE
			0x00040000 | // WRITE_DAC
			0x00080000 | // WRITE_OWNER
			0x02000000 | // MAXIMUM_ALLOWED
			0x10000000 | // GENERIC_ALL
			0x40000000 // GENERIC_WRITE
	case aceAccessAncestor:
		bits = 0x00000040 | // FILE_DELETE_CHILD
			0x00010000 | // DELETE
			0x00040000 | // WRITE_DAC
			0x00080000 | // WRITE_OWNER
			0x02000000 | // MAXIMUM_ALLOWED
			0x10000000 // GENERIC_ALL
	default:
		bits = 0x00000001 | // FILE_READ_DATA
			0x00000002 | // FILE_WRITE_DATA
			0x00000004 | // FILE_APPEND_DATA
			0x00000010 | // FILE_WRITE_EA
			0x00000100 | // FILE_WRITE_ATTRIBUTES
			0x00010000 | // DELETE
			0x00040000 | // WRITE_DAC
			0x00080000 | // WRITE_OWNER
			0x02000000 | // MAXIMUM_ALLOWED
			0x10000000 | // GENERIC_ALL
			0x40000000 | // GENERIC_WRITE
			0x80000000 // GENERIC_READ
	}
	if mask&bits == 0 {
		return false
	}
	return sid == "" || !trustedSID(sid, currentSID)
}

// aceGrantsBroadRead reports whether one DACL entry grants
// file-data read access to a broad group.
func aceGrantsBroadRead(aceType byte, mask uint32, sid string) bool {
	switch aceType {
	case 0, 5, 9, 11:
	default:
		return false
	}
	const readBits = 0x00000001 | 0x80000000 | 0x10000000
	return mask&readBits != 0 && isBroadSID(sid)
}

// Windows file attribute bits used by the migration plan.
const (
	winAttrReadonly          = 0x00000001
	winAttrHidden            = 0x00000002
	winAttrSystem            = 0x00000004
	winAttrDirectory         = 0x00000010
	winAttrArchive           = 0x00000020
	winAttrDevice            = 0x00000040
	winAttrNormal            = 0x00000080
	winAttrTemporary         = 0x00000100
	winAttrSparse            = 0x00000200
	winAttrReparse           = 0x00000400
	winAttrCompressed        = 0x00000800
	winAttrOffline           = 0x00001000
	winAttrNotContentIndexed = 0x00002000
	winAttrEncrypted         = 0x00004000
	winAttrIntegrityStream   = 0x00008000
	winAttrVirtual           = 0x00010000
	winAttrNoScrubData       = 0x00020000
	winAttrRecallOnOpen      = 0x00040000
	winAttrPinned            = 0x00080000
	winAttrUnpinned          = 0x00100000
	winAttrRecallOnData      = 0x00400000
)

// windowsAttrPlan maps the attributes of the file being
// migrated to the creation flags for its replacement, the
// basic attributes to apply once the content is written,
// and whether the replacement must be made sparse before
// any content lands. Attributes that describe a cloud
// placeholder or another state a plain replacement cannot
// reproduce refuse the migration instead of being dropped.
func windowsAttrPlan(attrs uint32) (createFlags, basicAttrs uint32,
	sparse bool, err error) {
	const refuse = winAttrDirectory | winAttrDevice |
		winAttrReparse | winAttrOffline |
		winAttrIntegrityStream | winAttrVirtual |
		winAttrNoScrubData | winAttrRecallOnOpen |
		winAttrPinned | winAttrUnpinned | winAttrRecallOnData
	if attrs&refuse != 0 {
		return 0, 0, false, fmt.Errorf(
			"config file attributes %#x cannot be preserved; "+
				"not rewriting", attrs)
	}
	if attrs&winAttrEncrypted != 0 &&
		attrs&winAttrCompressed != 0 {
		return 0, 0, false, fmt.Errorf(
			"config file attributes %#x cannot be preserved; "+
				"not rewriting", attrs)
	}
	const createKeep = winAttrHidden | winAttrSystem |
		winAttrArchive | winAttrTemporary |
		winAttrNotContentIndexed | winAttrEncrypted |
		winAttrCompressed
	createFlags = attrs & createKeep
	if createFlags == 0 {
		createFlags = winAttrNormal
	}
	const basicKeep = winAttrReadonly | winAttrHidden |
		winAttrSystem | winAttrArchive | winAttrTemporary |
		winAttrNotContentIndexed
	basicAttrs = attrs & basicKeep
	if basicAttrs == 0 {
		basicAttrs = winAttrNormal
	}
	return createFlags, basicAttrs,
		attrs&winAttrSparse != 0, nil
}
