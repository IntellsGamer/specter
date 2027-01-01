package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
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

// parentIdentity identifies one directory inode: device
// and inode on Unix, volume and file index on Windows.
// It binds a publish to the directory the temp file was
// created in, so a parent path flipped to a link naming
// another directory is refused instead of followed. The
// zero value is no identity captured yet.
type parentIdentity struct {
	a, b, c, d uint64
	ok         bool
}

func (p parentIdentity) equal(q parentIdentity) bool {
	return p.ok && q.ok && p.a == q.a && p.b == q.b &&
		p.c == q.c && p.d == q.d
}

// Filesystem ACL classes for the Linux statfs type. A
// mapped filesystem describes every ACL grant through
// the POSIX access ACL xattr bounded by the mask and
// other mode bits. A mode-only filesystem has no ACL
// grants beyond its mode bits. Everything else is
// unverifiable: its ACLs either do not map onto the
// POSIX mask and other bits (a grant there can allow
// access a private-looking mode denies, and the POSIX
// ACL xattr does not describe it), or the type is not
// known to map, so a clean mode cannot prove the file
// is private and the verdict fails closed. The one
// exception is an overlayfs ancestor directory, judged
// by overlayAncestorDir below: an ancestor only has to
// resist replacement of the trusted child entry on the
// path, while the file itself and its immediate parent
// on overlayfs still fail closed on the class alone.
const (
	fsACLUnverifiable = iota
	fsACLMapped
	fsACLModeOnly
)

// fsTypeOverlay is the Linux statfs type of overlayfs,
// the usual container root filesystem.
const fsTypeOverlay = 0x794C7630

// overlayAncestorDir reports whether a directory of the
// given filesystem type is an overlayfs ancestor: not
// the immediate parent, where entries can be planted
// beside the final component, but a directory above it
// whose only bearing on the file is whether the trusted
// child entry on the path can be replaced. Such an
// ancestor is judged on the replacement criteria —
// owner, mode bits, the sticky bit over a trusted
// child, and the ACL record the overlay surfaces —
// instead of failing closed on the filesystem class
// alone, so a config or ticket file whose parent and
// file sit on a known local filesystem is not refused
// for the container root above them. Every other
// unverifiable type still fails closed in an ancestor,
// and overlayfs still fails closed for the parent
// directory and the file, where a grant the upper
// filesystem does not surface could plant entries
// beside the file or read and write it.
func overlayAncestorDir(typ int64, parent bool) bool {
	return !parent && typ == fsTypeOverlay
}

// nfs4CarrierPathOnly reports whether an execute-only
// directory of the given filesystem type can carry an
// NFSv4 ACL its unreadable handle cannot clear: a
// mapped carrier (CephFS, Lustre), or an overlayfs
// ancestor, whose upper filesystem may surface a
// delete-child grant the sticky bit does not bound
// and the POSIX record does not describe. A readable
// overlayfs ancestor is judged by the presence check
// itself; only the execute-only form, where that
// check cannot run, fails closed on the carrier
// alone, sticky or not.
func nfs4CarrierPathOnly(typ int64, parent bool) bool {
	switch typ {
	case 0x00C36400, // CephFS
		0x0BD00BD0: // Lustre
		return true
	}
	return overlayAncestorDir(typ, parent)
}

func fsACLClass(typ int64) int {
	switch typ {
	case 0xEF53, // ext2/ext3/ext4
		0x58465342, // XFS
		0x9123683E, // Btrfs
		0x01021994, // tmpfs
		0xF2F52010, // F2FS
		0x3153464A, // JFS
		0x52654973, // ReiserFS
		0x3434,     // NILFS2
		0x24051905, // UBIFS
		0x72B6,     // JFFS2
		0x7461636F, // OCFS2
		0x01161970, // GFS2
		0x00C36400, // CephFS
		0x0BD00BD0, // Lustre
		0xCA451A4E: // bcachefs
		return fsACLMapped
	case 0x858458F6, // ramfs
		0x73717368, // SquashFS
		0xE0F5E1E2, // EROFS
		0x28CD3D45, // cramfs
		0x7275,     // romfs
		0x9660:     // ISO9660
		// No ACL grants beyond the mode bits: ramfs
		// has no ACLs, and the read-only images carry
		// only the mode they were built with.
		return fsACLModeOnly
	case 0x6969, // NFS
		fsTypeOverlay, // overlayfs: the upper filesystem
		// decides what grants apply, and an upper whose
		// ACLs do not map onto the POSIX mask and other
		// bits is not reliably surfaced through the
		// overlay xattrs, so a clean mode and a clean
		// POSIX record cannot prove the file private.
		// An explicit config on overlayfs is therefore
		// broadly accessible (fatal only under strict
		// mode), and auto-created files there refuse.
		// An overlayfs ancestor directory alone is the
		// exception overlayAncestorDir describes.
		0xFF534D42, // CIFS
		0xFE534D42, // SMB2
		0x517B,     // SMB
		0x65735546, // FUSE, and virtiofs, which shares
		// the FUSE statfs type: the server decides
		// what the mode bits and xattrs mean
		0x01021997, // 9p (v9fs)
		0x2FC12FC1, // ZFS: NFSv4-style ACLs unless the
		// dataset is in POSIX ACL mode, which statfs
		// cannot distinguish
		0x5346544E, // NTFS
		0x7366746E, // NTFS3
		0x4D44,     // VFAT
		0x2011BAB0, // exFAT
		0x15013346, // UDF
		0x4244,     // HFS
		0x482B,     // HFS+
		0x5346414F, // AFS
		0x6B414653, // AFS (alternate)
		0x73757245, // Coda
		0x564C,     // NCP
		0xF15F,     // eCryptfs: the lower filesystem
		// decides what grants apply
		0x786F4256, // VirtualBox shared folders
		0xBACBACBC: // VMware shared folders
		return fsACLUnverifiable
	}
	// An unlisted type is not known to map its ACLs
	// onto the POSIX mask and other bits.
	return fsACLUnverifiable
}

// pathOnlyMappedDirBroad is the verdict for an
// execute-only directory on a mapped filesystem, whose
// ACL cannot be read through the search-only handle.
// Mode bits bound a named grant's current effect
// through the mask, which is the group bits, but not a
// latent grant the mask holds at zero. When the
// directory is the caller's own, unmasking it is an
// ordinary chmod on it, so the unreadable ACL fails
// closed. The same holds for a sticky immediate parent
// with the group write bit set (mode 1730, 1733 and
// kin), whoever owns it: that bit is the mask a named
// write grant would be effective through, and a named
// grantee there can plant entries beside the final
// component, which the sticky bit does not bound. A
// sticky ancestor holding a trusted child is exempt:
// no grant there can replace that child. Any other
// execute-only directory held by another owner passes
// on its mode, since unmasking takes that owner's
// chmod and the owner can already replace entries.
func pathOnlyMappedDirBroad(parent, stickyProtected bool,
	mode os.FileMode, ownerSelfOrUnknown bool) bool {
	if stickyProtected {
		return false
	}
	if ownerSelfOrUnknown {
		return true
	}
	return parent && mode&os.ModeSticky != 0 &&
		mode.Perm()&0o020 != 0
}

// ACL xattr read outcomes, abstracted from the errno so
// the policy is testable on any platform.
const (
	aclXattrRead = iota
	aclXattrAbsent
	aclXattrUnsupported
	aclXattrFailed
)

// aclXattrFailsClosed reports whether an ACL xattr read
// outcome leaves the access verdict unverifiable for a
// filesystem of the given class. An absent ACL on a
// mapped filesystem, and an absent or unsupported ACL
// on a mode-only filesystem, prove there is no grant
// beyond the mode. Unsupported on a mapped filesystem
// proves nothing: the filesystem was expected to answer
// and did not, so the verdict fails closed.
func aclXattrFailsClosed(class, outcome int) bool {
	switch class {
	case fsACLMapped:
		return outcome != aclXattrRead &&
			outcome != aclXattrAbsent
	case fsACLModeOnly:
		return outcome == aclXattrFailed
	default:
		return true
	}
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
// device. A trailing dot or space is not refused here:
// an ordinary component is normalized by stripping it,
// the way Win32 does, and a long-path or stored component
// keeps it as part of the literal name. The traversal
// applies that distinction per component and opens the
// result in a form that names the same entry. A drive
// component such as "C:" is handled by the caller and
// never reaches this check.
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
	// aceAccessLink covers a traversed symlink or
	// junction itself: a grant of write, delete or
	// re-ACL rights on the link lets its holder retarget
	// or replace the link even when the containing
	// directory is narrow, while a read grant on a link
	// carries no access to the target.
	aceAccessLink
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

// aceBoundsOK reports whether an ACE lies wholly inside
// its ACL: the ACL header is 8 bytes, an ACE header plus
// mask is 8 bytes, and the declared ACE size must not
// run past the declared ACL size. Sizes come from the
// descriptor itself, so every field is checked before
// any byte past the ACE header is read.
func aceBoundsOK(aclSize, aceOffset, aceSize int) bool {
	return aclSize >= 8 && aceOffset >= 8 &&
		aceSize >= 8 && aceOffset <= aclSize-aceSize
}

// parseACE parses one ACE from exactly its declared
// bytes. ok is false for a malformed entry: a declared
// size that does not match the buffer, a truncated
// object-entry header, or a trustee SID that does not
// fit inside the entry or is not a well-formed SID.
// Callers fail closed on !ok rather than judging a mask
// read from a malformed entry. An object entry whose
// flag bits this parser does not model parses with an
// empty SID: the trustee is unidentified, which the
// grant check treats as insecure when the mask matters.
func parseACE(buf []byte) (aceType, aceFlags byte,
	mask uint32, sid string, ok bool) {
	if len(buf) < 8 ||
		int(binary.LittleEndian.Uint16(buf[2:4])) != len(buf) {
		return 0, 0, 0, "", false
	}
	aceType, aceFlags = buf[0], buf[1]
	mask = binary.LittleEndian.Uint32(buf[4:8])
	sidOffset := 8
	switch aceType {
	case 0, 9, 17: // allow, allow callback, mandatory label
	case 5, 11: // allow object, allow callback object
		if len(buf) < sidOffset+4 {
			return 0, 0, 0, "", false
		}
		flags := binary.LittleEndian.Uint32(buf[sidOffset:])
		if flags&^0x3 != 0 {
			return aceType, aceFlags, mask, "", true
		}
		sidOffset += 4
		if flags&0x1 != 0 {
			sidOffset += 16
		}
		if flags&0x2 != 0 {
			sidOffset += 16
		}
	default:
		// Other entry types carry no trustee this
		// parser reads; the grant check decides
		// their semantics from the type alone.
		return aceType, aceFlags, mask, "", true
	}
	if len(buf) < sidOffset+8 {
		return 0, 0, 0, "", false
	}
	revision := buf[sidOffset]
	count := int(buf[sidOffset+1])
	if revision != 1 || count > 15 ||
		len(buf) < sidOffset+8+4*count {
		return 0, 0, 0, "", false
	}
	var authority uint64
	for _, b := range buf[sidOffset+2 : sidOffset+8] {
		authority = authority<<8 | uint64(b)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", revision, authority)
	for i := 0; i < count; i++ {
		fmt.Fprintf(&sb, "-%d", binary.LittleEndian.Uint32(
			buf[sidOffset+8+4*i:]))
	}
	return aceType, aceFlags, mask, sb.String(), true
}

// aceGrantsInsecureAccess reports whether one DACL entry
// grants access that matters for the given kind to a trustee
// other than the current user or a privileged principal.
// That covers broad groups and a specific other user or
// group alike. Only allow entries that apply to the object
// itself count; deny entries are not netted against them,
// so the result is conservative. An unidentified trustee is
// treated as insecure rather than assumed narrow. Entry
// types that grant nothing themselves are the deny, audit
// and alarm entries and the system entries that label or
// restrict rather than grant; a type outside that set and
// the allow set, the reserved compound entry included, has
// unknown semantics, so a relevant mask on one is treated
// as a grant to an unidentified trustee.
func aceGrantsInsecureAccess(aceType, aceFlags byte,
	mask uint32, sid, currentSID string, kind int) bool {
	switch aceType {
	case 1, 2, 3, // deny, audit, alarm
		6, 7, 8, // deny/audit/alarm object
		10,     // deny callback
		12, 13, // deny/audit callback object
		14, 15, 16, // alarm callback, audit/alarm callback object
		17, 18, 19, // mandatory label, resource attribute, scoped policy
		20, 21: // process trust label, access filter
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
		// DELETE and FILE_DELETE_CHILD on an ancestor
		// let its holder delete or rename the child
		// directory on the path, so both count here
		// as they do for the parent and the file.
		// GENERIC_WRITE does not: it expands to
		// add-file, add-subdirectory, write-EA and
		// write-attributes, none of which replaces
		// an existing child, and ordinary create
		// rights on a volume root must not fail
		// every config under it.
		bits = 0x00000040 | // FILE_DELETE_CHILD
			0x00010000 | // DELETE
			0x00040000 | // WRITE_DAC
			0x00080000 | // WRITE_OWNER
			0x02000000 | // MAXIMUM_ALLOWED
			0x10000000 // GENERIC_ALL
	case aceAccessLink:
		// Write-data and append-data grants on a reparse
		// point allow its target to be rewritten, so
		// they retarget the link just as delete and
		// re-ACL grants replace it.
		bits = 0x00000002 | // FILE_WRITE_DATA
			0x00000004 | // FILE_APPEND_DATA
			0x00000010 | // FILE_WRITE_EA
			0x00000100 | // FILE_WRITE_ATTRIBUTES
			0x00010000 | // DELETE
			0x00040000 | // WRITE_DAC
			0x00080000 | // WRITE_OWNER
			0x02000000 | // MAXIMUM_ALLOWED
			0x10000000 | // GENERIC_ALL
			0x40000000 // GENERIC_WRITE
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
	switch aceType {
	case 0, // ACCESS_ALLOWED_ACE_TYPE
		5,  // ACCESS_ALLOWED_OBJECT_ACE_TYPE
		9,  // ACCESS_ALLOWED_CALLBACK_ACE_TYPE
		11: // ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
	default:
		// Unknown semantics, compound entry included:
		// the trustee layout is not the one the SID was
		// read from, so no trustee reading clears it.
		return true
	}
	return sid == "" || !trustedSID(sid, currentSID)
}

// Mandatory integrity levels carried by a label ACE
// trustee SID (S-1-16-<rid>) and the label policy bits in
// its mask. An object with no label ACE carries the
// implicit medium level with the no-write-up policy, so
// only a label that weakens that default is insecure: a
// level below medium lets a lower-integrity process
// running as the same user reach the object through the
// owner grant in its DACL, and a policy without
// no-write-up lets such a process write to it. Unknown
// policy bits and a trustee that is not a well-formed
// integrity SID fail closed.
const (
	integrityMedium = 8192

	labelNoWriteUp   = 0x1
	labelNoReadUp    = 0x2
	labelNoExecuteUp = 0x4
)

func mandatoryLabelInsecure(mask uint32, sid string) bool {
	if mask&^(labelNoWriteUp|labelNoReadUp|
		labelNoExecuteUp) != 0 {
		return true
	}
	if mask&labelNoWriteUp == 0 {
		return true
	}
	ridText, ok := strings.CutPrefix(sid, "S-1-16-")
	if !ok {
		return true
	}
	rid, err := strconv.ParseUint(ridText, 10, 32)
	if err != nil {
		return true
	}
	return rid < integrityMedium
}

// saclEntry is one parsed entry of the SACL a label
// query returns, abstracted so the verdict is testable
// on any platform.
type saclEntry struct {
	aceType  byte
	aceFlags byte
	mask     uint32
	sid      string
	ok       bool
}

// labelSACLInsecure reports whether the SACL returned by
// a label query carries an insecure mandatory label. No
// entries is the implicit medium label and passes. A
// malformed entry, an entry that is not a label, or more
// than one applicable label fails closed: the query asks
// for the label alone, so anything else is a descriptor
// this check cannot bound. An inherit-only label does
// not apply to the object itself; entries created under
// it carry the label on their own descriptors, where
// this check sees it.
func labelSACLInsecure(entries []saclEntry) bool {
	labels := 0
	for _, entry := range entries {
		if !entry.ok || entry.aceType != 17 {
			return true
		}
		if entry.aceFlags&0x08 != 0 { // INHERIT_ONLY_ACE
			continue
		}
		labels++
		if labels > 1 ||
			mandatoryLabelInsecure(entry.mask, entry.sid) {
			return true
		}
	}
	return false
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
	// A bit outside the known set is an attribute this
	// plan does not understand: dropping it silently
	// would rewrite the file without a state the
	// replacement was never shown to reproduce, so it
	// refuses on the same terms as the named states.
	const known = refuse | winAttrReadonly | winAttrHidden |
		winAttrSystem | winAttrArchive | winAttrNormal |
		winAttrTemporary | winAttrSparse |
		winAttrCompressed | winAttrNotContentIndexed |
		winAttrEncrypted
	if attrs&^known != 0 || attrs&refuse != 0 {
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

// migrationOwnerError explains a migration temp creation
// failure caused by the original file being owned by a
// principal other than the current user, such as the
// system account or the administrators group: a
// replacement carrying that owner cannot be created
// without the privilege to assign it, so the original is
// left untouched and the failure is reported rather than
// silently changing the owner. It returns nil when the
// owner is the current user, so the caller reports the
// underlying error unchanged.
func migrationOwnerError(ownerSID, currentSID string,
	err error) error {
	if err == nil || ownerSID == "" ||
		ownerSID == currentSID {
		return nil
	}
	return fmt.Errorf(
		"config is owned by %s, not the current user; "+
			"not rewriting it (%v)", ownerSID, err)
}

// posixACLGrantsFor reports whether a present POSIX
// access ACL grants perm (4 read, 2 write, 1 execute)
// to anyone beyond the owner, judged for an
// object owned by ownerUID and read by a process with
// effective uid euid: a named user or group, the owning
// group, or others. A named-user grant to root grants
// nothing root does not already hold, a grant to the
// owner is not beyond the owner, and a grant to the
// effective user is the access this process itself was
// given, as on a root-owned file the account may read
// only through that entry; none of the three widens
// access to another account. Named-group and
// owning-group grants still count whoever the group
// is: a group can hold accounts beyond the owner and
// this process, the root group included. The mask
// entry does not clear a named or group grant: the
// group mode bits are the mask, so a later chmod of
// those bits unmasks the grant without touching the
// ACL, and a grant tightened only by the mask is
// latent rather than removed. A malformed ACL fails
// closed: a wrong version or length, permission bits
// outside rwx, an entry type this parser does not
// model, a repeated singleton entry (owner, owning
// group, mask, other) whose second reading could
// contradict the first, or a record missing an entry
// every POSIX ACL carries (owner, owning group and
// other, plus a mask beside any named entry), whose
// absent reading could hide a grant.
func posixACLGrantsFor(buf []byte, perm uint16,
	ownerUID, euid uint32) bool {
	return posixACLGrantsStickyParent(buf, perm,
		ownerUID, euid, 0, false)
}

// posixACLGrantsStickyParent is posixACLGrantsFor judged
// for the parent directory of the final component when
// that directory is sticky. The owning-group and other
// entries there mirror the group and other mode bits:
// when the matching mode write bit is present, the
// sticky bit bounds replacement of a trusted child entry
// exactly as it bounds the mode write itself, so counting
// the mirrored entry would refuse a sticky parent for its
// mode alone whenever an ACL record is present, while the
// same parent with no ACL record passes. Only the write
// bit is excused, and only where the mode carries it: a
// group or other write entry the mode does not mirror is
// a grant beyond the mode, and a named-user or
// named-group write grant still counts, since a grantee
// can plant entries beside the final component.
func posixACLGrantsStickyParent(buf []byte, perm uint16,
	ownerUID, euid uint32, mode os.FileMode,
	stickyParent bool) bool {
	if len(buf) < 4 || (len(buf)-4)%8 != 0 ||
		binary.LittleEndian.Uint32(buf[0:4]) != 2 {
		return true
	}
	type entry struct {
		tag, perm uint16
		ident     uint32
	}
	var entries []entry
	seen := map[uint16]bool{}
	for off := 4; off+8 <= len(buf); off += 8 {
		tag := binary.LittleEndian.Uint16(buf[off:])
		p := binary.LittleEndian.Uint16(buf[off+2:])
		if p&^0o7 != 0 {
			return true
		}
		switch tag {
		case 0x01, 0x02, 0x04, 0x08, 0x10, 0x20:
		default:
			return true
		}
		if tag != 0x02 && tag != 0x08 {
			if seen[tag] {
				return true
			}
			seen[tag] = true
		}
		entries = append(entries, entry{tag, p,
			binary.LittleEndian.Uint32(buf[off+4:])})
	}
	if !seen[0x01] || !seen[0x04] || !seen[0x20] {
		return true
	}
	for _, e := range entries {
		if (e.tag == 0x02 || e.tag == 0x08) &&
			!seen[0x10] {
			return true
		}
	}
	// A repeated named entry for one user or group is
	// a second reading that could contradict the first.
	named := map[uint64]bool{}
	for off := 4; off+8 <= len(buf); off += 8 {
		tag := binary.LittleEndian.Uint16(buf[off:])
		if tag != 0x02 && tag != 0x08 {
			continue
		}
		key := uint64(tag)<<32 |
			uint64(binary.LittleEndian.Uint32(buf[off+4:]))
		if named[key] {
			return true
		}
		named[key] = true
	}
	for _, e := range entries {
		switch e.tag {
		case 0x02: // named user
			if e.ident == 0 || e.ident == ownerUID ||
				e.ident == euid {
				continue
			}
			if e.perm&perm != 0 {
				return true
			}
		case 0x04, 0x08, 0x20:
			// Owning group, named group, other.
			// The mask is not applied: see the
			// latent-grant note above.
			granted := e.perm & perm
			if stickyParent && e.tag != 0x08 {
				mirrored := os.FileMode(0o002)
				if e.tag == 0x04 {
					mirrored = 0o020
				}
				if mode.Perm()&mirrored != 0 {
					granted &^= 0o2
				}
			}
			if granted != 0 {
				return true
			}
		}
	}
	return false
}

// darwinRootGUID is the generated GUID of uid 0,
// FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000, in record byte
// order. A grant to it grants root nothing it does not
// already hold.
var darwinRootGUID = []byte{
	0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc,
	0xbb, 0xbb, 0xaa, 0xaa, 0, 0, 0, 0,
}

// darwinGeneratedGUID is the generated GUID form of a
// local uid, FFFFEEEE-DDDD-CCCC-BBBB-AAAAxxxxxxxx with
// the uid in the last word, in record byte order.
func darwinGeneratedGUID(uid uint32) []byte {
	guid := append([]byte(nil), darwinRootGUID...)
	binary.BigEndian.PutUint32(guid[12:16], uid)
	return guid
}

// darwinACLGrantsFor reports whether a kauth_filesec
// record grants perm beyond the owner, with the
// effective user's GUID: an entry for the owner GUID,
// for root, or for the effective user itself is not a
// grant beyond the owner, as on a root-owned file the
// account may read only through that entry. Only
// permit entries count: deny entries grant nothing, and
// audit or alarm entries grant nothing either, so a
// deny-only ACL on a system directory does not make
// every path under it broadly accessible. An
// inherit-only entry does not apply to the object
// itself. For a directory, parent selects the rights
// that plant or replace entries beside the final
// component; an ancestor only needs the rights that
// delete or replace the child directory on the path, so
// an add-file grant on a volume root does not fail
// every path under it. A malformed record fails closed.
// The record is native-endian; the supported Darwin
// architectures are little-endian.
func darwinACLGrantsFor(buf []byte, perm uint16,
	isDir, parent bool, selfGUID []byte) bool {
	const (
		headerSize = 44
		aceSize    = 24
		magic      = 0x012cc16d
		noACL      = 0xffffffff
		// The entry kind is the low nibble of the
		// flags word: permit, deny, audit and alarm
		// are small values there, not high bits.
		kindMask    = 0xf
		kindPermit  = 1
		kindDeny    = 2
		kindAudit   = 3
		kindAlarm   = 4
		onlyInherit = 1 << 8
	)
	if len(buf) < headerSize ||
		binary.LittleEndian.Uint32(buf[0:4]) != magic {
		return true
	}
	count := binary.LittleEndian.Uint32(buf[36:40])
	if count == noACL {
		return len(buf) != headerSize
	}
	if count > 128 ||
		len(buf) != headerSize+int(count)*aceSize {
		return true
	}
	owner := buf[4:20]
	ownerKnown := false
	for _, b := range owner {
		if b != 0 {
			ownerKnown = true
			break
		}
	}
	// Rights bits, from the vnode action numbering the
	// ACL rights share.
	const (
		rightReadData        = 1 << 1
		rightWriteData       = 1 << 2 // add-file on a directory
		rightExecute         = 1 << 3 // search on a directory
		rightDelete          = 1 << 4
		rightAppendData      = 1 << 5 // add-subdirectory
		rightDeleteChild     = 1 << 6
		rightWriteAttributes = 1 << 8
		rightWriteExtAttrs   = 1 << 10
		rightWriteSecurity   = 1 << 12
		rightTakeOwnership   = 1 << 13
		// Generic rights expand to the specific
		// rights above, so a generic grant counts
		// for every perm it covers even when no
		// specific bit is set beside it.
		rightGenericAll     = 1 << 21
		rightGenericExecute = 1 << 22
		rightGenericWrite   = 1 << 23
		rightGenericRead    = 1 << 24
	)
	var rights uint32
	if perm&0o4 != 0 {
		rights |= rightReadData | rightGenericAll |
			rightGenericRead
	}
	if perm&0o1 != 0 {
		rights |= rightExecute | rightGenericAll |
			rightGenericExecute
	}
	if perm&0o2 != 0 {
		switch {
		case !isDir:
			rights |= rightWriteData | rightAppendData |
				rightDelete | rightWriteAttributes |
				rightWriteExtAttrs | rightWriteSecurity |
				rightTakeOwnership | rightGenericAll |
				rightGenericWrite
		case parent:
			rights |= rightWriteData | rightAppendData |
				rightDeleteChild | rightDelete |
				rightWriteAttributes | rightWriteExtAttrs |
				rightWriteSecurity | rightTakeOwnership |
				rightGenericAll | rightGenericWrite
		default:
			// Generic write expands to add-file and
			// attribute writes, which do not replace
			// an existing child; generic all covers
			// delete and re-ACL rights as well.
			rights |= rightDeleteChild | rightDelete |
				rightWriteSecurity | rightTakeOwnership |
				rightGenericAll
		}
	}
	for i := 0; i < int(count); i++ {
		ace := buf[headerSize+i*aceSize:]
		flags := binary.LittleEndian.Uint32(ace[16:20])
		switch flags & kindMask {
		case kindPermit:
		case kindDeny, kindAudit, kindAlarm:
			continue
		default:
			return true
		}
		if flags&onlyInherit != 0 {
			continue
		}
		if ownerKnown &&
			string(ace[0:16]) == string(owner) {
			continue
		}
		if string(ace[0:16]) == string(darwinRootGUID) ||
			(len(selfGUID) == 16 &&
				string(ace[0:16]) == string(selfGUID)) {
			continue
		}
		granted := binary.LittleEndian.Uint32(ace[20:24])
		// Rights bits outside the modeled set —
		// specific rights, read-attribute and
		// synchronize bits, and the generic rights —
		// have an effect this parser cannot bound.
		const knownRights = 0x3ffe | 1<<20 | 0x1e00000
		if granted&^knownRights != 0 {
			return true
		}
		if granted&rights != 0 {
			return true
		}
	}
	return false
}

// validUTF16Units reports whether units form a well-formed
// UTF-16 string with no embedded NUL: every high surrogate
// is followed by its low surrogate, and no low surrogate
// stands alone.
func validUTF16Units(units []uint16) bool {
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u == 0 {
			return false
		}
		if u >= 0xD800 && u <= 0xDBFF {
			if i+1 >= len(units) ||
				units[i+1] < 0xDC00 ||
				units[i+1] > 0xDFFF {
				return false
			}
			i++
			continue
		}
		if u >= 0xDC00 && u <= 0xDFFF {
			return false
		}
	}
	return true
}
