package main

import (
	"os"
	"path/filepath"
	"testing"
)

// An overlayfs ancestor directory is judged on the
// replacement criteria — mode bits, the sticky bit, and
// the ACL record the overlay surfaces — instead of
// failing closed on the filesystem class alone, so a
// config whose parent and file sit on a known local
// filesystem is not refused for the container root
// above them. The same directory as the immediate
// parent, the file itself on overlayfs, and an ancestor
// on any other unverifiable filesystem still fail
// closed, and a group/world-writable overlayfs ancestor
// is still a grant.
func TestOverlayAncestorDirVerdict(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldFSType := fileFSType
	t.Cleanup(func() { fileFSType = oldFSType })
	stub := func(typ int64) {
		fileFSType = func(*os.File) (int64, error) {
			return typ, nil
		}
	}

	stub(fsTypeOverlay)
	if _, verdict := checkDirVerdict(dir, false); verdict != aclNoGrant {
		t.Fatalf("overlayfs ancestor verdict = %v, want no grant",
			verdict)
	}
	if _, verdict := checkDirVerdict(dir, true); verdict != aclUnverifiableFS {
		t.Fatalf("overlayfs parent verdict = %v, want unverifiable",
			verdict)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if verdict := aclVerdictFile(f, 0o2); verdict != aclUnverifiableFS {
		t.Fatalf("overlayfs file verdict = %v, want unverifiable",
			verdict)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, verdict := checkDirVerdict(dir, false); verdict != aclGrant {
		t.Fatalf("writable overlayfs ancestor verdict = %v, want grant",
			verdict)
	}
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if _, verdict := checkDirVerdict(dir, false); verdict != aclNoGrant {
		t.Fatalf("sticky overlayfs ancestor verdict = %v, want no grant",
			verdict)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	for name, typ := range map[string]int64{
		"NFS":     0x6969,
		"FUSE":    0x65735546,
		"unknown": 0xDEADBEEF,
	} {
		stub(typ)
		if _, verdict := checkDirVerdict(dir, false); verdict != aclUnverifiableFS {
			t.Errorf("%s ancestor verdict = %v, want unverifiable",
				name, verdict)
		}
	}
}
