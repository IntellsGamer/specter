package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A sticky execute-only immediate parent with the group
// write bit set fails closed: its ACL cannot be read
// through the search-only handle, that bit is the mask a
// named write grant would be effective through, and a
// named grantee there can plant entries beside the file.
// The same directory as an ancestor passes on its mode
// and filesystem class, since a grant there cannot
// replace the trusted child entry the sticky bit
// protects, and a sticky execute-only parent without
// the group write bit passes: no named write grant is
// effective through a mask with no write bit.
func TestCheckDirStickyExecuteOnlyParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens execute-only directories")
	}
	dir := filepath.Join(t.TempDir(), "parent")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := os.Chmod(dir, os.ModeSticky|0o333); err != nil {
		t.Fatal(err)
	}
	// The ancestor verdict establishes that this
	// filesystem can clear an execute-only directory at
	// all; on an unverifiable filesystem both verdicts
	// fail closed for that separate reason.
	if _, verdict := checkDirVerdict(dir, false); verdict != aclNoGrant {
		t.Skipf("ancestor verdict %v on this filesystem", verdict)
	}
	if _, verdict := checkDirVerdict(dir, true); verdict != aclUnreadable {
		t.Fatalf("sticky execute-only parent verdict = %v, want unreadable",
			verdict)
	}
	if err := os.Chmod(dir, os.ModeSticky|0o311); err != nil {
		t.Fatal(err)
	}
	if _, verdict := checkDirVerdict(dir, true); verdict != aclNoGrant {
		t.Fatalf("sticky execute-only parent without group write verdict = %v, want no grant",
			verdict)
	}
	// A readable sticky parent is judged on its ACL
	// record as before: mode-equivalent entries pass.
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if _, verdict := checkDirVerdict(dir, true); verdict != aclNoGrant {
		t.Fatalf("readable sticky parent verdict = %v, want no grant",
			verdict)
	}
}
