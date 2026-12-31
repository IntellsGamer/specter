package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The urgent bound charges the maximum sealed wire
// length, so no padding draw can push unacked urgent
// volume past the bound on the wire.
func TestUrgentWireLenBoundsSealed(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	for _, payloadLen := range []int{
		0, 1, 13, 100, 500, 956, 957, 1000, 1199,
		udpMaxChunk,
	} {
		data := make([]byte, udpDataPrefix+payloadLen)
		for seed := uint64(1); seed <= 200; seed++ {
			u.rng = seed * 0x9e3779b97f4a7c15
			dg := u.seal(udpMuxCtrl, 1, data, false)
			if dg == nil {
				t.Fatalf("seal payload %d failed",
					payloadLen)
			}
			if len(dg) > urgentWireLen(payloadLen) {
				t.Fatalf("payload %d sealed to %d, "+
					"charged %d", payloadLen, len(dg),
					urgentWireLen(payloadLen))
			}
		}
		if payloadLen < udpMaxChunk &&
			urgentWireLen(payloadLen) <=
				payloadLen+udpDataPrefix+udpHdrLen+18 {
			t.Fatalf("payload %d charged %d, no padding "+
				"allowance", payloadLen,
				urgentWireLen(payloadLen))
		}
	}
}

// Packed droppable packets shed at half the byte bound
// by wire length: the packet that would still fit by
// payload alone is refused, and the charged volume is
// the wire sum.
func TestWriteUrgentChargesWireLength(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	win := appendMuxFrame(nil,
		muxFrame(3, muxWIN, 0, []byte{0, 1, 0, 0}))
	packed := bytes.Repeat(win, 85)
	if len(packed) != 1190 {
		t.Fatalf("packed WIN packet %d bytes", len(packed))
	}
	queued := 0
	for {
		_, err := u.WriteUrgent(packed)
		if errors.Is(err, errUrgentFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		queued++
		if queued > urgentMaxPkts {
			t.Fatal("droppable bound never enforced")
		}
	}
	u.mu.Lock()
	pkts, byt := u.urgentPkts, u.urgentByt
	u.mu.Unlock()
	if pkts != queued ||
		byt != queued*urgentWireLen(len(packed)) {
		t.Fatalf("urgent volume %d pkts %d bytes, want "+
			"%d pkts %d wire bytes", pkts, byt, queued,
			queued*urgentWireLen(len(packed)))
	}
	if byt > urgentMaxByt/2 {
		t.Fatalf("urgent wire volume %d over half bound",
			byt)
	}
	if queued*len(packed)+len(packed) > urgentMaxByt/2 {
		t.Fatal("test does not separate payload and " +
			"wire accounting")
	}
}

// An ACK refunds the wire charge allocation made, not
// the payload length.
func TestUrgentAckRefundsWireLength(t *testing.T) {
	u := testUDPSession(t, modeUDPMux)
	p := &udpPkt{seq: 1, data: make([]byte, 13),
		urgent: true, sentAt: time.Now()}
	u.mu.Lock()
	u.allocLocked(p)
	u.maxSentSeq = 1
	if u.urgentByt != urgentWireLen(13) ||
		u.urgentPkts != 1 {
		u.mu.Unlock()
		t.Fatalf("allocated urgent volume %d pkts %d bytes",
			u.urgentPkts, u.urgentByt)
	}
	u.processAckLocked(2, 0, 1<<20, 0)
	pkts, byt := u.urgentPkts, u.urgentByt
	u.mu.Unlock()
	if pkts != 0 || byt != 0 {
		t.Fatalf("after ACK urgent volume %d pkts %d bytes",
			pkts, byt)
	}
}

// A mandatory label below medium, or without the
// no-write-up policy, is insecure; the implicit medium
// label and explicit medium or higher labels with the
// policy pass. Malformed or unexpected SACL entries
// fail closed.
func TestLabelSACLInsecure(t *testing.T) {
	label := func(mask uint32, sid string) saclEntry {
		return saclEntry{aceType: 17, mask: mask,
			sid: sid, ok: true}
	}
	cases := []struct {
		name    string
		entries []saclEntry
		want    bool
	}{
		{"absent", nil, false},
		{"medium", []saclEntry{
			label(labelNoWriteUp, "S-1-16-8192")}, false},
		{"medium no read up", []saclEntry{
			label(labelNoWriteUp|labelNoReadUp,
				"S-1-16-8192")}, false},
		{"high", []saclEntry{
			label(labelNoWriteUp, "S-1-16-12288")}, false},
		{"low", []saclEntry{
			label(labelNoWriteUp, "S-1-16-4096")}, true},
		{"untrusted", []saclEntry{
			label(labelNoWriteUp, "S-1-16-0")}, true},
		{"medium no policy", []saclEntry{
			label(0, "S-1-16-8192")}, true},
		{"medium read policy only", []saclEntry{
			label(labelNoReadUp, "S-1-16-8192")}, true},
		{"unknown policy bit", []saclEntry{
			label(labelNoWriteUp|0x8,
				"S-1-16-8192")}, true},
		{"not an integrity sid", []saclEntry{
			label(labelNoWriteUp, "S-1-5-18")}, true},
		{"malformed rid", []saclEntry{
			label(labelNoWriteUp, "S-1-16-x")}, true},
		{"non label entry", []saclEntry{
			{aceType: 2, ok: true}}, true},
		{"malformed entry", []saclEntry{
			{aceType: 17, ok: false}}, true},
		{"two labels", []saclEntry{
			label(labelNoWriteUp, "S-1-16-8192"),
			label(labelNoWriteUp, "S-1-16-8192")}, true},
		{"inherit only low", []saclEntry{
			{aceType: 17, aceFlags: 0x08,
				mask: labelNoWriteUp,
				sid:  "S-1-16-4096", ok: true}}, false},
	}
	for _, tc := range cases {
		if got := labelSACLInsecure(tc.entries); got != tc.want {
			t.Errorf("%s: insecure = %v, want %v",
				tc.name, got, tc.want)
		}
	}
	// A label ACE parses its integrity SID from the
	// same layout as an allow ACE.
	ace := make([]byte, 20)
	ace[0] = 17
	binary.LittleEndian.PutUint16(ace[2:4], 20)
	binary.LittleEndian.PutUint32(ace[4:8], labelNoWriteUp)
	ace[8] = 1 // SID revision
	ace[9] = 1 // one subauthority
	ace[15] = 16
	binary.LittleEndian.PutUint32(ace[16:20], 4096)
	aceType, _, mask, sid, ok := parseACE(ace)
	if !ok || aceType != 17 || mask != labelNoWriteUp ||
		sid != "S-1-16-4096" {
		t.Fatalf("parseACE label = %d %d %q %v",
			aceType, mask, sid, ok)
	}
}

// A corrupt or oversized ticket cache owned by the
// current user in a sticky directory is replaced by the
// restricted cache; a hardlinked corrupt cache is
// refused untouched.
func TestTicketStickySquattingCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sticky directory semantics are Unix")
	}
	setupTicketCache(t)
	dir := filepath.Dir(ticketFile())
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := os.WriteFile(ticketFile(),
		[]byte("planted, not json"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ticketFile(), 0o666); err != nil {
		t.Fatal(err)
	}
	mine := freshTicket(0x31)
	saveTicket(mine, 1, 2)
	fi, err := os.Stat(ticketFile())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("replaced cache mode %o, want 600",
			fi.Mode().Perm())
	}
	if got := readTicketFile(t)[ticketKey(1, 2)]; got !=
		base64.StdEncoding.EncodeToString(mine) {
		t.Fatalf("cache holds %q, want saved ticket", got)
	}
	// Oversized owned cache is replaced the same way.
	if err := os.WriteFile(ticketFile(),
		[]byte(strings.Repeat("x", 70<<10)), 0o600); err != nil {
		t.Fatal(err)
	}
	second := freshTicket(0x32)
	saveTicket(second, 1, 3)
	if got := readTicketFile(t)[ticketKey(1, 3)]; got !=
		base64.StdEncoding.EncodeToString(second) {
		t.Fatalf("oversized cache not replaced: %q", got)
	}
	// A hardlinked corrupt cache names another file as
	// well; it is refused and both names keep the bytes.
	if err := os.WriteFile(ticketFile(),
		[]byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim")
	if err := os.Link(ticketFile(), victim); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	saveTicket(freshTicket(0x33), 1, 4)
	data, err := os.ReadFile(victim)
	if err != nil || string(data) != "corrupt" {
		t.Fatalf("hardlinked cache replaced: %q %v",
			data, err)
	}
	ticketMu.Lock()
	dirty := ticketDirty
	ticketMu.Unlock()
	if !dirty {
		t.Fatal("dirty flag cleared after refused save")
	}
}

// A pre-planted dummy config in a sticky directory is
// refused untouched, never overwritten.
func TestDummyStickySquattingRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sticky directory semantics are Unix")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("planted"),
		0o666); err != nil {
		t.Fatal(err)
	}
	wrote, err := createDummyConfig(path, []byte("{}\n"))
	if wrote || err == nil {
		t.Fatalf("createDummyConfig = %v %v, want refusal",
			wrote, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "planted" {
		t.Fatalf("planted dummy overwritten: %q %v",
			data, err)
	}
}

// A tombstone removes the evicted ticket from the cache
// file while it is live, then expires: a fresh ticket
// saved for the key afterwards loads again, and an
// expired tombstone whose persist cannot succeed keeps
// the prune pending until a write succeeds, so the
// expired residue is not left on disk by a retry that
// snapshots an already-pruned memory.
func TestTicketTombstoneExpiry(t *testing.T) {
	setupTicketCache(t)
	evicted := freshTicket(0x41)
	seed, _ := json.Marshal(map[string]string{
		ticketKey(1, 2): base64.StdEncoding.EncodeToString(
			evicted),
	})
	if err := os.WriteFile(ticketFile(), seed, 0o600); err != nil {
		t.Fatal(err)
	}
	forgetTicket(1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("evicted ticket presented: %x", got)
	}
	if _, ok := readTicketFile(t)[ticketKey(1, 2)]; ok {
		t.Fatal("evicted ticket left in cache file")
	}
	// Expire the tombstone and plant a fresh ticket for
	// the key, as another process would after renewal.
	ticketMu.Lock()
	for k := range ticketDeleted {
		ticketDeleted[k] = time.Now().Add(-time.Second)
	}
	ticketMu.Unlock()
	fresh := freshTicket(0x42)
	seed, _ = json.Marshal(map[string]string{
		ticketKey(1, 2): base64.StdEncoding.EncodeToString(
			fresh),
	})
	if err := os.WriteFile(ticketFile(), seed, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadTicket(1, 2); !bytes.Equal(got, fresh) {
		t.Fatalf("fresh ticket blocked by expired "+
			"tombstone: %x", got)
	}
	// An expired tombstone with a persist that cannot
	// succeed keeps the dirty flag and the pending
	// prune: the tombstone is gone from memory, so
	// only the pending record keeps the retry writing
	// until the cache file is pruned.
	if err := os.Remove(ticketFile()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ticketFile(), 0o700); err != nil {
		t.Fatal(err)
	}
	ticketMu.Lock()
	ticketMem = map[string][]byte{}
	ticketDeleted = map[string]time.Time{
		ticketKey(1, 2): time.Now().Add(-time.Second),
	}
	ticketDirty = true
	ticketPrunePending = false
	ticketMu.Unlock()
	t.Cleanup(func() {
		ticketMu.Lock()
		ticketPrunePending = false
		ticketPruneBackoff = 0
		ticketMu.Unlock()
	})
	persistTickets()
	ticketMu.Lock()
	dirty, tombstones := ticketDirty, len(ticketDeleted)
	pending := ticketPrunePending
	ticketMu.Unlock()
	if !dirty || !pending || tombstones != 0 {
		t.Fatalf("expired tombstone retry state: "+
			"dirty %v prunePending %v tombstones %d",
			dirty, pending, tombstones)
	}
}
