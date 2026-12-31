package main

import (
	"fmt"
	"strings"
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
// while the walk is in progress.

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

// normalizeWinComponent applies the trailing dot and space
// stripping Win32 performs, so the component that is opened
// is the component that was checked. A component that
// strips to nothing is refused.
func normalizeWinComponent(path, comp string,
	long bool) (string, error) {
	if comp == "." || comp == ".." {
		return comp, nil
	}
	if strings.Contains(comp, ":") || reservedDeviceStem(comp) {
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
	long := parts.long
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
		long = false
	}
	rootHandle, err := ops.openRoot(root)
	if err != nil {
		return nil, err
	}
	var stack []winStackEntry
	aboveShare := false
	cleanup := func() {
		for _, e := range stack {
			ops.closeHandle(e.handle)
		}
		if rootHandle != nil {
			ops.closeHandle(rootHandle)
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
		inDirs bool) *winTraversalResult {
		dirs := []any{rootHandle}
		dirPaths := []string{root}
		p := root
		for _, e := range stack {
			p += e.name + `\`
			dirs = append(dirs, e.handle)
			dirPaths = append(dirPaths, p)
		}
		return &winTraversalResult{
			handle: handle, resolved: resolved,
			dirs: dirs, dirPaths: dirPaths,
			parent: parentHandle(), handleInDirs: inDirs,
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
					resolved, true), nil
			}
			return result(rootHandle, resolved, true), nil
		}
		comp := queue[0]
		queue = queue[1:]
		if comp == "." {
			continue
		}
		if comp == ".." {
			switch {
			case len(stack) > 0:
				ops.closeHandle(stack[len(stack)-1].handle)
				stack = stack[:len(stack)-1]
			case share != "" && !aboveShare:
				// Above the share root the next
				// component names a share again,
				// and is checked as one: this is
				// how a target such as
				// \\server\share\..\pipe\evil is
				// refused instead of opened.
				ops.closeHandle(rootHandle)
				rootHandle = nil
				aboveShare = true
			}
			continue
		}
		comp, err = normalizeWinComponent(path, comp, long)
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
			return result(res.handle, prefix()+comp,
				false), nil
		}
		if res.reparse {
			ops.closeHandle(res.handle)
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
				for _, e := range stack {
					ops.closeHandle(e.handle)
				}
				stack = nil
				queue = append(append([]string{},
					target.comps...), queue...)
			default:
				for _, e := range stack {
					ops.closeHandle(e.handle)
				}
				stack = nil
				if rootHandle != nil {
					ops.closeHandle(rootHandle)
				}
				root, server, share = target.root,
					target.server, target.share
				long = target.long
				rootHandle, err = ops.openRoot(root)
				if err != nil {
					rootHandle = nil
					cleanup()
					return nil, err
				}
				aboveShare = false
				queue = append(append([]string{},
					target.comps...), queue...)
			}
			continue
		}
		if final {
			return result(res.handle, prefix()+comp,
				false), nil
		}
		if !res.directory {
			ops.closeHandle(res.handle)
			cleanup()
			return nil, fmt.Errorf(
				"%s is not a regular file", path)
		}
		stack = append(stack, winStackEntry{comp, res.handle})
	}
	cleanup()
	return nil, fmt.Errorf("%s: too many symbolic links", path)
}
