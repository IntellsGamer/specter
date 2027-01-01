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

// winToLongForm returns the long-path form of an
// absolute drive or UNC path, unconditionally.
// Already-long, device and relative forms are returned
// unchanged.
func winToLongForm(path string) string {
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

// winHasLiteralSuffix reports whether a component of
// path ends in a dot or space that is part of a stored
// name rather than a dot component: opening such a path
// in ordinary form would strip the suffix and reach a
// sibling entry.
func winHasLiteralSuffix(path string) bool {
	p := strings.ReplaceAll(path, "/", `\`)
	for _, comp := range strings.Split(p, `\`) {
		if comp != "" && comp != "." && comp != ".." &&
			(strings.HasSuffix(comp, ".") ||
				strings.HasSuffix(comp, " ")) {
			return true
		}
	}
	return false
}

// winLiteralSafeForm returns path in a form that opens
// the entries it names: an absolute path carrying a
// trailing-dot or trailing-space component is put in
// long-path form, where the component is literal,
// however the path was assembled. A literal component
// can reach an ordinary prefix when a link hop changes
// the root form, when a stored name is joined under a
// resolved parent, or when a filesystem-derived
// directory (the working directory, the executable
// directory) is spelled in ordinary form.
func winLiteralSafeForm(path string) string {
	if winHasLiteralSuffix(path) {
		return winToLongForm(path)
	}
	return path
}

// winLongPathForm returns the form to open an absolute
// drive or UNC path in: long-path form when it
// approaches the legacy path length limit, so opening
// it does not fail on length alone, and whenever a
// component ends in a dot or space, so the literal
// entry is opened instead of its stripped sibling.
// Shorter paths without such a component and relative
// forms are returned unchanged. Callers pass paths
// whose components have already been validated; an
// ordinary component was normalized when it was parsed,
// so a trailing suffix here came from a literal source
// and must be preserved.
func winLongPathForm(path string) string {
	if len(utf16.Encode([]rune(path))) >= 240 ||
		winHasLiteralSuffix(path) {
		return winToLongForm(path)
	}
	return path
}

// winDummyParentName splits a dummy-config target into
// the parent directory to walk and the final name to
// create, without cleaning: a trailing-dot directory in
// a long-path target stays literal, a name with a
// trailing dot or space stays literal only in that
// form, and a bare name is created in the working
// directory as stored, trailing-dot component included,
// never in its stripped sibling.
func winDummyParentName(target, cwd string) (string, string, error) {
	p := strings.ReplaceAll(target, "/", `\`)
	var directory, name string
	if i := strings.LastIndex(p, `\`); i >= 0 {
		directory, name = p[:i], p[i+1:]
		if strings.HasSuffix(directory, ":") {
			directory += `\`
		}
		if directory == "" {
			directory = `\`
		}
	} else {
		directory, name = winLiteralSafeForm(cwd), p
	}
	long := strings.HasPrefix(strings.ToLower(p), `\\?\`)
	name, err := normalizeWinComponent(target, name, long)
	if err != nil {
		return "", "", err
	}
	if name == "" || name == "." || name == ".." {
		return "", "", fmt.Errorf(
			"%s is not a regular file", target)
	}
	return directory, name, nil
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

// checkWinServerShare validates a UNC server/share pair
// and returns the pair to open: both names normalized
// for an ordinary path, both literal for a long path.
// Normalizing the share alone would leave an ordinary
// server name carrying a trailing dot or space to be
// opened in long-path form, naming a different root
// than the ordinary spelling denotes.
func checkWinServerShare(path, server, share string,
	long bool) (string, string, error) {
	if server == "" || server == "." || server == ".." ||
		share == "" || share == "." || share == ".." ||
		strings.TrimRight(server, ". ") == "" {
		return "", "", fmt.Errorf(
			"%s is not a regular file", path)
	}
	shareStem := strings.TrimRight(share, ". ")
	if i := strings.Index(shareStem, "."); i >= 0 {
		shareStem = strings.TrimRight(shareStem[:i], ". ")
	}
	switch strings.ToUpper(shareStem) {
	case "PIPE", "PIPE$", "IPC$":
		return "", "", fmt.Errorf(
			"%s is not a regular file", path)
	}
	if err := checkPathComponents(path,
		[]string{server, share}); err != nil {
		return "", "", err
	}
	server, err := normalizeWinComponent(path, server, long)
	if err != nil {
		return "", "", err
	}
	share, err = normalizeWinComponent(path, share, long)
	if err != nil {
		return "", "", err
	}
	return server, share, nil
}

func parseWindowsPath(path string) (winPathParts, error) {
	return parseWindowsPathLiteral(path, false)
}

// parseWindowsPathLiteral classifies a Windows path
// without opening anything. Device-namespace, named-pipe
// and drive-relative forms are refused here. Components
// are returned in the literal form to open, normalized
// according to the form of the path they came from, and
// a long path keeps its prefix in the root so every
// candidate built from it is opened literally.
// literalComponents is for a path read back from the
// filesystem (a reparse target), whose components name
// entries as stored: a trailing dot or space there is
// part of the name in every form, not Win32 spelling to
// normalize away.
func parseWindowsPathLiteral(path string,
	literalComponents bool) (winPathParts, error) {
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
	normalized := func(comps []string,
		long bool) ([]string, error) {
		out := make([]string, 0, len(comps))
		for _, c := range comps {
			n, err := normalizeWinComponent(path, c, long)
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		return out, nil
	}
	if strings.HasPrefix(lower, `\\?\`) {
		parts.long = true
		comps := splitWinComps(p[4:])
		if len(comps) >= 1 && len(comps[0]) == 2 &&
			comps[0][1] == ':' && isDriveLetter(comps[0][0]) {
			parts.root = `\\?\` +
				strings.ToUpper(comps[0][:1]) + `:\`
			var err error
			parts.comps, err = normalized(comps[1:], true)
			return parts, err
		}
		if len(comps) >= 3 && strings.EqualFold(comps[0], "UNC") {
			server, share, err := checkWinServerShare(
				path, comps[1], comps[2], true)
			if err != nil {
				return parts, err
			}
			parts.server, parts.share = server, share
			parts.root = `\\?\UNC\` + server + `\` +
				share + `\`
			parts.comps, err = normalized(comps[3:], true)
			return parts, err
		}
		return parts, fmt.Errorf("%s is not a regular file", path)
	}
	if strings.HasPrefix(p, `\\`) {
		comps := splitWinComps(p[2:])
		if len(comps) < 2 {
			return parts, fmt.Errorf(
				"%s is not a regular file", path)
		}
		server, share, err := checkWinServerShare(
			path, comps[0], comps[1], literalComponents)
		if err != nil {
			return parts, err
		}
		parts.server, parts.share = server, share
		parts.root = winLiteralSafeForm(
			`\\` + server + `\` + share + `\`)
		parts.comps, err = normalized(
			comps[2:], literalComponents)
		return parts, err
	}
	if len(p) >= 2 && p[1] == ':' && isDriveLetter(p[0]) {
		if len(p) < 3 || p[2] != '\\' {
			return parts, fmt.Errorf(
				"%s is not a regular file", path)
		}
		parts.root = strings.ToUpper(p[:1]) + `:\`
		var err error
		parts.comps, err = normalized(
			splitWinComps(p[3:]), literalComponents)
		return parts, err
	}
	if strings.HasPrefix(p, `\`) {
		parts.rooted = true
		var err error
		parts.comps, err = normalized(
			splitWinComps(p[1:]), literalComponents)
		return parts, err
	}
	parts.relative = true
	var err error
	parts.comps, err = normalized(
		splitWinComps(p), literalComponents)
	return parts, err
}

// normalizeWinComponent returns the literal name to open
// for one component. A long-path component is literal: a
// trailing dot or space is part of the name and must
// survive to the open, or a sibling entry would be
// opened instead. An ordinary component is normalized
// the way Win32 normalizes it, by stripping trailing
// dots and spaces, so the name checked is the name
// opened.
func normalizeWinComponent(path, comp string,
	long bool) (string, error) {
	if comp == "." || comp == ".." {
		return comp, nil
	}
	if strings.Contains(comp, ":") ||
		reservedDeviceStem(comp) {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if !long {
		comp = strings.TrimRight(comp, ". ")
		if comp == "" {
			return "", fmt.Errorf(
				"%s is not a regular file", path)
		}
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

// winQueueComp is one queued component with its source:
// a component a reparse hop spliced in is marked, so a
// share change the hop causes can be refused on the
// same terms as a hop naming another share outright,
// while a share the named path itself spells stays the
// user's choice.
type winQueueComp struct {
	name string
	hop  bool
}

func winQueueComps(comps []string, hop bool) []winQueueComp {
	out := make([]winQueueComp, len(comps))
	for i, c := range comps {
		out[i] = winQueueComp{c, hop}
	}
	return out
}

// parseReparseTarget reads the substitute name from a
// symlink or junction reparse buffer and returns it as a
// path the next hop can open. The declared reparse data
// length bounds every field after the 8-byte header:
// bytes past it are not part of the target however long
// the buffer the caller read is. A symlink's flags word
// (data[16:20]) carries the relative bit and no other
// defined bit: an unknown bit fails closed, and the bit
// must agree with the target spelling, since the two
// readings name different locations. A mount point has
// no relative form, so a relative target there is
// refused as well. An NT-namespace or
// long-path target is literal: a trailing dot or space
// in a component is part of the name, so it returns in
// long form with its identity intact instead of ordinary
// form, where Win32 normalization would strip the suffix
// and open a sibling entry. The prefix is matched
// case-insensitively, as the namespace itself is, so a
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
	// A stored target may spell its separators with
	// forward slashes, which name the same components:
	// normalize them before classifying the prefix, so
	// a drive or NT-namespace target in that spelling
	// is judged by the same form as its backslash
	// spelling instead of refused or left to parse as
	// a relative path.
	target := strings.ReplaceAll(
		string(utf16.Decode(units)), "/", `\`)
	// A relative target names a location beside the
	// link: no root, no drive, no namespace prefix.
	relativeTarget := !strings.HasPrefix(target, `\`) &&
		!(len(target) >= 2 && target[1] == ':')
	if tag == 0xA000000C {
		flags := binary.LittleEndian.Uint32(data[16:20])
		if flags&^1 != 0 || (flags&1 != 0) != relativeTarget {
			return "", fmt.Errorf("bad reparse target")
		}
	} else if relativeTarget {
		return "", fmt.Errorf("bad reparse target")
	}
	lower := strings.ToLower(target)
	switch {
	case strings.HasPrefix(lower, `\??\unc\`):
		return `\\?\UNC\` + target[len(`\??\UNC\`):], nil
	case strings.HasPrefix(lower, `\??\`):
		rest := target[len(`\??\`):]
		if len(rest) >= 3 && isDriveLetter(rest[0]) &&
			rest[1] == ':' && rest[2] == '\\' {
			return `\\?\` + rest, nil
		}
		return target, nil
	case strings.HasPrefix(lower, `\\?\`):
		return target, nil
	case strings.HasPrefix(target, `\\`) ||
		(len(target) >= 3 && isDriveLetter(target[0]) &&
			target[1] == ':' && target[2] == '\\'):
		// A stored absolute target names entries as
		// stored, in ordinary spelling included: a
		// trailing-dot component is preserved in
		// long-path form instead of stripped to a
		// sibling.
		return winLiteralSafeForm(target), nil
	case len(target) >= 2 && target[1] == ':':
		return "", fmt.Errorf(
			"%s is not a regular file", linkPath)
	default:
		// Rooted and relative targets are returned as
		// written; the traversal splices them onto the
		// verified prefix and parses their components
		// literally, as stored.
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
	queue := winQueueComps(parts.comps, false)
	root := parts.root
	server, share := parts.server, parts.share
	if parts.relative || parts.rooted {
		// The working directory is a stored name, not
		// spelling: a trailing-dot component in it is
		// the directory itself, never its stripped
		// sibling.
		cwdParts, err := parseWindowsPath(
			winLiteralSafeForm(cwd))
		if err != nil || cwdParts.relative || cwdParts.rooted {
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		root, server, share = cwdParts.root,
			cwdParts.server, cwdParts.share
		if parts.relative {
			queue = append(winQueueComps(
				cwdParts.comps, false), queue...)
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
	// aboveShareFromHop marks an above-share state a
	// hop component caused: the share named next may
	// only be the share the walk is already on, since
	// a hop into another share is refused outright
	// and reaching it through dot-dot components
	// must not launder it.
	aboveShareFromHop := false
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
		// A literal component under an ordinary root
		// (a link hop changed the root form) is opened
		// in long-path form, never as its sibling.
		p := root
		for _, e := range stack {
			p += e.name + `\`
		}
		return winLiteralSafeForm(p)
	}
	parentHandle := func() any {
		if len(stack) > 0 {
			return stack[len(stack)-1].handle
		}
		return rootHandle
	}
	result := func(handle any, resolved string,
		inDirs, finalDir bool) *winTraversalResult {
		// Resolved and directory paths are handed back
		// for later opens (temp creation, publish,
		// cleanup), so they keep a form that names the
		// same entries when reopened.
		dirs := []any{rootHandle}
		dirPaths := []string{winLiteralSafeForm(root)}
		p := root
		for _, e := range stack {
			p += e.name + `\`
			dirs = append(dirs, e.handle)
			dirPaths = append(dirPaths,
				winLiteralSafeForm(p))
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
			handle:   handle,
			resolved: winLiteralSafeForm(resolved),
			dirs:     dirs, dirPaths: dirPaths,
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
		comp := queue[0].name
		compFromHop := queue[0].hop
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
				aboveShareFromHop = compFromHop
			}
			continue
		}
		if aboveShare {
			if aboveShareFromHop &&
				!strings.EqualFold(comp, share) {
				// The hop climbed above the share
				// root and named another share:
				// the same escape an absolute hop
				// target is refused for, reached
				// through relative or rooted
				// dot-dot components. Re-entering
				// the same share contacts nothing
				// new and stays allowed.
				cleanup()
				return nil, fmt.Errorf(
					"%s is not a regular file", path)
			}
			// A share component carrying a literal
			// suffix keeps it, and the root is rebuilt
			// in long-path form so the share opened is
			// the share named, not its sibling.
			literal := strings.HasPrefix(
				strings.ToLower(root), `\\?\`) ||
				winHasLiteralSuffix(comp)
			var err error
			server, share, err = checkWinServerShare(
				path, server, comp, literal)
			if err != nil {
				cleanup()
				return nil, err
			}
			if literal {
				root = `\\?\UNC\` + server + `\` +
					share + `\`
			} else {
				root = `\\` + server + `\` + share + `\`
			}
			rootHandle, err = ops.openRoot(root)
			if err != nil {
				cleanup()
				return nil, err
			}
			record(rootHandle, aceAccessAncestor, root)
			aboveShare = false
			aboveShareFromHop = false
			continue
		}
		final := len(queue) == 0
		pfx := prefix()
		if winHasLiteralSuffix(comp) {
			pfx = winToLongForm(pfx)
		}
		res, err := ops.openComponent(parentHandle(),
			pfx, comp, final)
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
			target, err := parseWindowsPathLiteral(
				res.target, true)
			if err != nil {
				cleanup()
				return nil, err
			}
			switch {
			case target.relative:
				queue = append(winQueueComps(
					target.comps, true), queue...)
			case target.rooted:
				// Directories left behind stay held
				// and checked as traversed link
				// parents and ancestors.
				stack = nil
				queue = append(winQueueComps(
					target.comps, true), queue...)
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
				aboveShareFromHop = false
				queue = append(winQueueComps(
					target.comps, true), queue...)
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
