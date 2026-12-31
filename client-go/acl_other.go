//go:build !windows && !linux

package main

import "os"

// On non-Linux Unix platforms the mode and owner checks
// are the access verdict: there is no portable POSIX ACL
// xattr to read, and platform ACLs that mode bits do not
// bound are not inspected.
func aclAccessBeyondOwner(f *os.File, perm uint16) bool {
	return false
}

func dirACLAccessBeyondOwner(dir string, perm uint16) bool {
	return false
}
