package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Component-wise Windows path traversal. Opening a full
// path with FILE_FLAG_OPEN_REPARSE_POINT only protects the
// final component: an intermediate junction or symlink is
// followed by the system, so a directory component that
// resolves to a UNC named-pipe share would connect to the
// pipe before any final-component check runs. Traversal
// therefore opens one component at a time under a verified
// prefix, reads each reparse target from the link itself,
// splices the remaining components onto the target, and
// rechecks the result before opening the next component.
// Verified directory handles stay open for the whole walk
// (and, for callers that publish or create under them, for
// the publish), opened without delete sharing, so a verified
// directory cannot be renamed or replaced by a junction
// while the walk is in progress. Every traversed directory
// and link handle is retained in the result, including
// link parents a hop left behind, so the access verdict
// covers the whole traversed path and not only the final
// resolved chain.

type winPathParts struct {
	root     string // C:\ or \\server\share\
	server   string // UNC server, empty for a drive root
	share    string // UNC share, empty for a drive root
	comps    []string
	relative bool
	rooted   bool
	long     bool
}

func isDriveLetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// winParentDir splits a path into parent and final
// component without cleaning: a ".." after a junction
// resolves against the junction target during traversal,
// and lexical cleaning would name a different directory.
func winParentDir(path string) (dir, name string) {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		dir, name = path[:i], path[i+1:]
		if dir == "" {
			dir = `\`
		}
		if len(dir) == 2 && dir[1] == ':' &&
			isDriveLetter(dir[0]) {
			// A file in a drive root: the parent is
			// the root itself, not the drive-relative
			// form the bare drive letter names.
			dir += `\`
		}
		return dir, name
	}
	return ".", path
}

// winLongPathForm returns the long-path form of an
// absolute drive or UNC path long enough to approach the
// legacy path length limit, so opening it does not fail
// on length alone. Shorter paths and relative forms are
// returned unchanged. Callers pass paths whose components
// have already been validated, so the literal component
// semantics of the long-path form cannot reach a sibling
// the plain form would have normalized away.
func winLongPathForm(path string) string {
	if len(utf16.Encode([]rune(path))) < 240 {
		return path
	}
	lower := strings.ToLower(path)
	if strings.HasPrefix(lower, `\\?\`) ||
		strings.HasPrefix(lower, `\\.\`) {
		return path
	}
	if len(path) >= 3 && path[1] == ':' &&
		isDriveLetter(path[0]) && path[2] == '\\' {
		return `\\?\` + path
	}
	if strings.HasPrefix(path, `\\`) {
		return `\\?\UNC\` + path[2:]
	}
	return path
}

// splitWinComps splits a path remainder into components,
// dropping empty pieces from repeated separators.
func splitWinComps(s string) []string {
	var out []string
	for _, c := range strings.Split(s, `\`) {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func checkWinServerShare(path, server, share string) error {
	if server == "" || server == "." || server == ".." ||
		share == "" || share == "." || share == ".." {
		return fmt.Errorf("%s is not a regular file", path)
	}
	shareStem := strings.TrimRight(share, ". ")
	if i := strings.Index(shareStem, "."); i >= 0 {
		shareStem = strings.TrimRight(shareStem[:i], ". ")
	}
	switch strings.ToUpper(shareStem) {
	case "PIPE", "PIPE$", "IPC$":
		return fmt.Errorf("%s is not a regular file", path)
	}
	return checkPathComponents(path, []string{server, share})
}

// parseWindowsPath classifies a Windows path without
// opening anything. Device-namespace, named-pipe and
// drive-relative forms are refused here; component checks
// run again as each component is reached, because a reparse
// target can introduce components the original path did not
// contain.
func parseWindowsPath(path string) (winPathParts, error) {
	var parts winPathParts
	if path == "" || strings.ContainsRune(path, 0) {
		return parts, fmt.Errorf("%s is not a regular file", path)
	}
	p := strings.ReplaceAll(path, "/", `\`)
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, `\\.\`) ||
		strings.HasPrefix(lower, `\??\`) {
		return parts, fmt.Errorf("%s is not a regular file", path)
	}
	if strings.HasPrefix(lower, `\\?\`) {
		parts.long = true
		comps := splitWinComps(p[4:])
		if len(comps) >= 1 && len(comps[0]) == 2 &&
			comps[0][1] == ':' && isDriveLetter(comps[0][0]) {
			parts.root = comps[0] + `\`
			parts.comps = comps[1:]
			return parts, nil
		}
		if len(comps) >= 3 && strings.EqualFold(comps[0], "UNC") {
			parts.server, parts.share = comps[1], comps[2]
			if err := checkWinServerShare(path,
				parts.server, parts.share); err != nil {
				return parts, err
			}
			parts.root = `\\` + parts.server + `\` +
				parts.share + `\`
			parts.comps = comps[3:]
			return parts, nil
		}
		return parts, fmt.Errorf("%s is not a regular file", path)
	}
	if strings.HasPrefix(p, `\\`) {
		comps := splitWinComps(p[2:])
		if len(comps) < 2 {
			return parts, fmt.Errorf(
				"%s is not a regular file", path)
		}
		parts.server, parts.share = comps[0], comps[1]
		if err := checkWinServerShare(path,
			parts.server, parts.share); err != nil {
			return parts, err
		}
		parts.root = `\\` + parts.server + `\` + parts.share + `\`
		parts.comps = comps[2:]
		return parts, nil
	}
	if len(p) >= 2 && p[1] == ':' && isDriveLetter(p[0]) {
		if len(p) < 3 || p[2] != '\\' {
			return parts, fmt.Errorf(
				"%s is not a regular file", path)
		}
		parts.root = p[:2] + `\`
		parts.comps = splitWinComps(p[3:])
		return parts, nil
	}
	if strings.HasPrefix(p, `\`) {
		parts.rooted = true
		parts.comps = splitWinComps(p[1:])
		return parts, nil
	}
	parts.relative = true
	parts.comps = splitWinComps(p)
	return parts, nil
}

// normalizeWinComponent validates one component before it
// is opened. A component ending in a dot or space is
// refused in every path form: under a long-path prefix it
// names a literal component, but the walk opens components
// under a plain prefix where Win32 strips the suffix, so
// opening it would silently reach a sibling directory or
// file instead of the one named. Refusing keeps the
// component that was checked identical to the component
// that is opened.
func normalizeWinComponent(path, comp string) (string, error) {
	if comp == "." || comp == ".." {
		return comp, nil
	}
	if strings.Contains(comp, ":") ||
		strings.HasSuffix(comp, ".") ||
		strings.HasSuffix(comp, " ") ||
		reservedDeviceStem(comp) {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	return comp, nil
}

type winComponentResult struct {
	handle    any
	reparse   bool
	directory bool
	target    string
}

type winTraversalOps struct {
	openRoot      func(root string) (any, error)
	openComponent func(parent any, prefix, comp string,
		final bool) (winComponentResult, error)
	closeHandle func(any)
}

// winCheckDir is one traversed directory or link whose
// access verdict the caller must establish: every root and
// intermediate directory of every hop, including the
// parents of traversed links and the directories a hop
// left behind, plus each traversed link itself. Checking
// only the final resolved chain would miss a replaceable
// junction parent that can repoint the path at will.
type winCheckDir struct {
	handle any
	kind   int
	path   string
}

type winTraversalResult struct {
	handle   any
	resolved string
	// dirs holds the root handle followed by each verified
	// intermediate directory handle, in path order. The
	// last entry is the final component's parent, or the
	// root when the final component sits in the root. When
	// the path names a directory itself, handle is that
	// directory and dirs holds its ancestors.
	dirs     []any
	dirPaths []string
	parent   any
	// checkDirs holds every traversed directory and link
	// handle, held open until the result is closed, with
	// the access kind each must be judged under. The final
	// component's parent (or the final directory itself)
	// carries the parent kind; other directories carry
	// the ancestor kind and links the link kind.
	checkDirs []winCheckDir
	// handleInDirs is set when handle is also the last dirs
	// entry (the path named the root or a directory reached
	// by trailing dot components), so callers do not close
	// it twice.
	handleInDirs bool
}

type winStackEntry struct {
	name   string
	handle any
}

// parseReparseTarget reads the substitute name from a
// symlink or junction reparse buffer and returns it as a
// path the next hop can open. The declared reparse data
// length bounds every field after the 8-byte header:
// bytes past it are not part of the target however long
// the buffer the caller read is. An NT-namespace UNC
// target returns in plain UNC form and a drive target
// in drive form, with the prefix matched
// case-insensitively as the namespace itself is, so a
// stored \??\unc\server\share target is judged by the
// same share check as its uppercase spelling instead of
// refused as a device path. A target in the rest of the
// device namespace is returned as-is so the traversal
// refuses it before any open.
func parseReparseTarget(data []byte, linkPath string) (string, error) {
	if len(data) < 16 {
		return "", fmt.Errorf("short reparse data")
	}
	tag := binary.LittleEndian.Uint32(data[0:4])
	var headerLen int
	switch tag {
	case 0xA000000C: // IO_REPARSE_TAG_SYMLINK
		headerLen = 20
	case 0xA0000003: // IO_REPARSE_TAG_MOUNT_POINT
		headerLen = 16
	default:
		return "", fmt.Errorf(
			"%s is not a regular file", linkPath)
	}
	if len(data) < headerLen {
		return "", fmt.Errorf("short reparse data")
	}
	declared := int(binary.LittleEndian.Uint16(data[4:6]))
	if declared < headerLen-8 || 8+declared > len(data) {
		return "", fmt.Errorf("bad reparse target")
	}
	subOff := int(binary.LittleEndian.Uint16(data[8:10]))
	subLen := int(binary.LittleEndian.Uint16(data[10:12]))
	start := headerLen + subOff
	end := start + subLen
	if subLen == 0 || subLen%2 != 0 || end > 8+declared {
		return "", fmt.Errorf("bad reparse target")
	}
	units := make([]uint16, subLen/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(
			data[start+2*i:])
	}
	if !validUTF16Units(units) {
		return "", fmt.Errorf("bad reparse target")
	}
	target := string(utf16.Decode(units))
	lower := strings.ToLower(target)
	switch {
	case strings.HasPrefix(lower, `\??\unc\`):
		return `\\` + target[len(`\??\UNC\`):], nil
	case strings.HasPrefix(lower, `\??\`):
		rest := target[len(`\??\`):]
		if len(rest) >= 3 && isDriveLetter(rest[0]) &&
			rest[1] == ':' && rest[2] == '\\' {
			return rest, nil
		}
		return target, nil
	case strings.HasPrefix(lower, `\\?\unc\`):
		return `\\` + target[len(`\\?\UNC\`):], nil
	default:
		return target, nil
	}
}

// traverseWindowsPath walks path one component at a time.
// cwd supplies the root and starting components for a
// relative or rooted path; the starting components are
// walked and checked like any others, so a working
// directory reached through a junction is expanded rather
// than trusted. followFinal expands a final link as well;
// without it the final link itself is returned.
func traverseWindowsPath(path, cwd string, followFinal bool,
	ops winTraversalOps) (*winTraversalResult, error) {
	parts, err := parseWindowsPath(path)
	if err != nil {
		return nil, err
	}
	queue := parts.comps
	root := parts.root
	server, share := parts.server, parts.share
	if parts.relative || parts.rooted {
		cwdParts, err := parseWindowsPath(cwd)
		if err != nil || cwdParts.relative || cwdParts.rooted {
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		root, server, share = cwdParts.root,
			cwdParts.server, cwdParts.share
		if parts.relative {
			queue = append(append([]string{},
				cwdParts.comps...), queue...)
		}
	}
	// held records every handle the walk opens, and
	// checkDirs every directory and link among them.
	// Handles are not closed when a hop leaves a directory
	// behind: the caller judges access from the held
	// handles, and holding them without delete sharing
	// also keeps a verified directory or link parent from
	// being renamed or replaced during the walk.
	var held []any
	var checkDirs []winCheckDir
	record := func(handle any, kind int, p string) {
		held = append(held, handle)
		checkDirs = append(checkDirs,
			winCheckDir{handle, kind, p})
	}
	rootHandle, err := ops.openRoot(root)
	if err != nil {
		return nil, err
	}
	record(rootHandle, aceAccessAncestor, root)
	var stack []winStackEntry
	aboveShare := false
	cleanup := func() {
		seen := map[any]bool{}
		for _, h := range held {
			if h != nil && !seen[h] {
				seen[h] = true
				ops.closeHandle(h)
			}
		}
	}
	prefix := func() string {
		if aboveShare {
			return `\\` + server + `\`
		}
		p := root
		for _, e := range stack {
			p += e.name + `\`
		}
		return p
	}
	parentHandle := func() any {
		if len(stack) > 0 {
			return stack[len(stack)-1].handle
		}
		return rootHandle
	}
	result := func(handle any, resolved string,
		inDirs, finalDir bool) *winTraversalResult {
		dirs := []any{rootHandle}
		dirPaths := []string{root}
		p := root
		for _, e := range stack {
			p += e.name + `\`
			dirs = append(dirs, e.handle)
			dirPaths = append(dirPaths, p)
		}
		// The directory entries will be planted beside
		// the final component, or inside the final
		// directory itself, carries the parent kind;
		// every other traversed directory only has to
		// resist replacement of the child on the path.
		parentEntry := parentHandle()
		if finalDir {
			parentEntry = handle
		}
		checks := append([]winCheckDir{}, checkDirs...)
		found := false
		for i := range checks {
			if checks[i].handle == parentEntry &&
				checks[i].kind == aceAccessAncestor {
				checks[i].kind = aceAccessParent
				found = true
			}
		}
		if !found && finalDir {
			checks = append(checks, winCheckDir{
				handle, aceAccessParent, resolved})
		}
		return &winTraversalResult{
			handle: handle, resolved: resolved,
			dirs: dirs, dirPaths: dirPaths,
			parent: parentHandle(), checkDirs: checks,
			handleInDirs: inDirs,
		}
	}
	hops := 0
	for steps := 0; steps < 4096; steps++ {
		if len(queue) == 0 {
			if aboveShare {
				cleanup()
				return nil, fmt.Errorf(
					"%s is not a regular file", path)
			}
			resolved := strings.TrimRight(root, `\`)
			if share == "" {
				resolved = root
			}
			if len(stack) > 0 {
				resolved = strings.TrimRight(prefix(), `\`)
				return result(stack[len(stack)-1].handle,
					resolved, true, true), nil
			}
			return result(rootHandle, resolved,
				true, true), nil
		}
		comp := queue[0]
		queue = queue[1:]
		if comp == "." {
			continue
		}
		if comp == ".." {
			switch {
			case len(stack) > 0:
				// The popped directory stays held
				// and checked: it was traversed,
				// and its parent could have
				// replaced it before the walk.
				stack = stack[:len(stack)-1]
			case share != "" && !aboveShare:
				// Above the share root the next
				// component names a share again,
				// and is checked as one: this is
				// how a target such as
				// \\server\share\..\pipe\evil is
				// refused instead of opened.
				rootHandle = nil
				aboveShare = true
			}
			continue
		}
		comp, err = normalizeWinComponent(path, comp)
		if err != nil {
			cleanup()
			return nil, err
		}
		if aboveShare {
			if err := checkWinServerShare(path,
				server, comp); err != nil {
				cleanup()
				return nil, err
			}
			share = comp
			root = `\\` + server + `\` + share + `\`
			rootHandle, err = ops.openRoot(root)
			if err != nil {
				cleanup()
				return nil, err
			}
			record(rootHandle, aceAccessAncestor, root)
			aboveShare = false
			continue
		}
		final := len(queue) == 0
		res, err := ops.openComponent(parentHandle(),
			prefix(), comp, final)
		if err != nil {
			cleanup()
			return nil, err
		}
		if final && !followFinal {
			if res.reparse {
				record(res.handle, aceAccessLink,
					prefix()+comp)
			}
			return result(res.handle, prefix()+comp,
				false, res.directory && !res.reparse), nil
		}
		if res.reparse {
			record(res.handle, aceAccessLink,
				prefix()+comp)
			hops++
			if hops > 40 {
				cleanup()
				return nil, fmt.Errorf(
					"%s: too many symbolic links", path)
			}
			target, err := parseWindowsPath(res.target)
			if err != nil {
				cleanup()
				return nil, err
			}
			switch {
			case target.relative:
				queue = append(append([]string{},
					target.comps...), queue...)
			case target.rooted:
				// Directories left behind stay held
				// and checked as traversed link
				// parents and ancestors.
				stack = nil
				queue = append(append([]string{},
					target.comps...), queue...)
			default:
				// A link naming a UNC root the walk
				// is not already on would make the
				// client contact that SMB server
				// merely by following a planted
				// link. Only a root the user named
				// (or the working directory supplied)
				// may open a network share; a hop
				// within the same share contacts
				// nothing new.
				if target.server != "" &&
					!(strings.EqualFold(target.server, server) &&
						strings.EqualFold(target.share, share)) {
					cleanup()
					return nil, fmt.Errorf(
						"%s is not a regular file", path)
				}
				stack = nil
				root, server, share = target.root,
					target.server, target.share
				rootHandle, err = ops.openRoot(root)
				if err != nil {
					rootHandle = nil
					cleanup()
					return nil, err
				}
				record(rootHandle, aceAccessAncestor, root)
				aboveShare = false
				queue = append(append([]string{},
					target.comps...), queue...)
			}
			continue
		}
		if final {
			return result(res.handle, prefix()+comp,
				false, res.directory), nil
		}
		if !res.directory {
			ops.closeHandle(res.handle)
			cleanup()
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		record(res.handle, aceAccessAncestor, prefix()+comp)
		stack = append(stack, winStackEntry{comp, res.handle})
	}
	cleanup()
	return nil, fmt.Errorf("%s: too many symbolic links", path)
}
