package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// A sticky execute-only immediate parent fails closed:
// its ACL cannot be read through the search-only
// handle, so a named write grant latent under the mask
// cannot be told from no grant, and a group-bits chmod
// unmasks it beside the file. The same directory as an
// ancestor passes on its mode and filesystem class,
// since a grant there cannot replace the trusted child
// entry the sticky bit protects. A sticky execute-only
// parent without the group write bit fails closed on
// the same terms: the latent grant is exactly what the
// unreadable record cannot rule out.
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
	if _, verdict := checkDirVerdict(dir, true); verdict != aclUnreadable {
		t.Fatalf("sticky execute-only parent without group write verdict = %v, want unreadable",
			verdict)
	}
	if err := os.Chmod(dir, os.ModeSticky|0o111); err != nil {
		t.Fatal(err)
	}
	if _, verdict := checkDirVerdict(dir, true); verdict != aclUnreadable {
		t.Fatalf("execute-only parent verdict = %v, want unreadable",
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

// A sticky directory excuses only the group and other
// write its mode bits carry. At mode 1755 the group mode
// bits are the mask, r-x, so an owning-group rwx entry
// is latent under that mask and a group-bits chmod
// would unmask it: it counts. At 1777 the mask carries
// write and the entry merely mirrors the mode, so it
// passes, as a named write grant under the same mode
// does not.
func TestStickyOwningGroupLatentWrite(t *testing.T) {
	record := func(entries ...[3]uint32) []byte {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, 2)
		for _, e := range entries {
			var raw [8]byte
			binary.LittleEndian.PutUint16(raw[0:],
				uint16(e[0]))
			binary.LittleEndian.PutUint16(raw[2:],
				uint16(e[1]))
			binary.LittleEndian.PutUint32(raw[4:], e[2])
			buf = append(buf, raw[:]...)
		}
		return buf
	}
	cases := []struct {
		name string
		buf  []byte
		perm uint16
		want bool
	}{
		{"1755 latent group write", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o5, 0},
			[3]uint32{0x20, 0o5, 0},
		), 0o2, true},
		{"1777 mirrored group and other write", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o7, 0},
		), 0o2, false},
		{"1775 mirrored group write", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o5, 0},
		), 0o2, false},
		{"1777 named user write", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x02, 0o2, 1002},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o7, 0},
		), 0o2, true},
		{"1777 named group write", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x08, 0o2, 1002},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o7, 0},
		), 0o2, true},
		{"1777 group read not excused", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o7, 0},
		), 0o4, true},
	}
	for _, c := range cases {
		if got := aclGrantsBytesSticky(c.buf, c.perm,
			1000, 1000, true); got != c.want {
			t.Errorf("%s: sticky grant = %v, want %v",
				c.name, got, c.want)
		}
	}
	// Judged against the real mode, a write entry the
	// mode does not mirror counts for the other entry
	// exactly as for the owning group, while the
	// mirrored other write at the same record passes.
	modeCases := []struct {
		name string
		buf  []byte
		mode os.FileMode
		want bool
	}{
		{"1775 other write not mirrored", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o7, 0},
		), os.ModeSticky | 0o775, true},
		{"1777 other write mirrored", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o7, 0},
		), os.ModeSticky | 0o777, false},
		{"1757 group write not mirrored by mode", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o7, 0},
			[3]uint32{0x10, 0o7, 0},
			[3]uint32{0x20, 0o7, 0},
		), os.ModeSticky | 0o757, true},
		{"1757 other write mirrored", record(
			[3]uint32{0x01, 0o7, 0},
			[3]uint32{0x04, 0o5, 0},
			[3]uint32{0x10, 0o5, 0},
			[3]uint32{0x20, 0o7, 0},
		), os.ModeSticky | 0o757, false},
	}
	for _, c := range modeCases {
		if got := aclGrantsBytesStickyMode(c.buf, 0o2,
			1000, 1000, c.mode, true); got != c.want {
			t.Errorf("%s: sticky grant = %v, want %v",
				c.name, got, c.want)
		}
	}
}
