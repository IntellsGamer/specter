package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

type recordingDGSink struct {
	got [][]byte
}

func (s *recordingDGSink) deliverDG(data []byte) {
	s.got = append(s.got, append([]byte(nil), data...))
}

func (s *recordingDGSink) carrierDead() {}

func dgIPv4Addr(ip string, port int) []byte {
	b := []byte{1}
	b = append(b, net.ParseIP(ip).To4()...)
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func dgMappedAddr(ip string, port int) []byte {
	b := []byte{4}
	b = append(b, net.ParseIP("::ffff:"+ip).To16()...)
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func dgDomainAddr(name string, port int) []byte {
	b := []byte{3, byte(len(name))}
	b = append(b, name...)
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func newDGTrunk(t *testing.T,
	sinks ...*recordingDGSink) *muxTrunk {
	t.Helper()
	trunk := &muxTrunk{
		dgSinks:  map[dgSink]bool{},
		dgByDest: map[string]dgDestEntry{},
	}
	for _, sink := range sinks {
		if !trunk.registerDG(sink) {
			t.Fatal("registerDG refused a live trunk")
		}
	}
	return trunk
}

// A domain destination and an IP destination at the
// same port on one mux trunk cannot both be admitted:
// the domain's replies carry its resolved IP, which may
// be the other association's address, and untagged
// replies would go to the wrong association. The first
// destination stands, the conflicting datagram is
// refused before sending, and the reply reaches the
// association that owns the destination.
func TestMuxDGDomainAndIPIsolation(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	if admitted, _ := trunk.noteDest(a,
		dgDomainAddr("example.com", 53)); !admitted {
		t.Fatal("domain destination refused")
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); admitted {
		t.Fatal("IP destination beside a domain " +
			"destination at the same port admitted")
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 5353)); !admitted {
		t.Fatal("IP destination at another port refused")
	}
	reply := append(dgIPv4Addr("192.0.2.1", 53), 'x')
	if !trunk.deliverDG(reply) {
		t.Fatal("domain reply not a valid frame")
	}
	if len(a.got) != 1 || len(b.got) != 0 {
		t.Fatalf("domain reply delivered a=%d b=%d, "+
			"want a=1 b=0", len(a.got), len(b.got))
	}
	reply = append(dgIPv4Addr("192.0.2.1", 5353), 'y')
	if !trunk.deliverDG(reply) {
		t.Fatal("IP reply not a valid frame")
	}
	if len(a.got) != 1 || len(b.got) != 1 {
		t.Fatalf("IP reply delivered a=%d b=%d, "+
			"want a=1 b=1", len(a.got), len(b.got))
	}

	// The same conflict in the other order: the IP
	// destination stands and the domain datagram is
	// refused, so its replies cannot be confused with
	// the IP association's.
	a, b = &recordingDGSink{}, &recordingDGSink{}
	trunk = newDGTrunk(t, a, b)
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); !admitted {
		t.Fatal("IP destination refused")
	}
	if admitted, _ := trunk.noteDest(a,
		dgDomainAddr("example.com", 53)); admitted {
		t.Fatal("domain destination beside an IP " +
			"destination at the same port admitted")
	}
	if admitted, _ := trunk.noteDest(a,
		dgDomainAddr("other.example", 53)); admitted {
		t.Fatal("second domain at the same port admitted")
	}
	reply = append(dgIPv4Addr("192.0.2.1", 53), 'x')
	trunk.deliverDG(reply)
	if len(a.got) != 0 || len(b.got) != 1 {
		t.Fatalf("IP reply delivered a=%d b=%d, "+
			"want a=0 b=1", len(a.got), len(b.got))
	}
}

// Spellings of one IP destination share one routing
// entry: an IPv4-mapped IPv6 destination is answered
// from the unmapped IPv4 address, and a domain-form IP
// literal names the same destination as the plain form.
func TestMuxDGMappedCanonical(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	if admitted, _ := trunk.noteDest(a,
		dgMappedAddr("192.0.2.1", 53)); !admitted {
		t.Fatal("mapped destination refused")
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); admitted {
		t.Fatal("plain form beside mapped form admitted")
	}
	reply := append(dgIPv4Addr("192.0.2.1", 53), 'x')
	trunk.deliverDG(reply)
	if len(a.got) != 1 || len(b.got) != 0 {
		t.Fatalf("mapped reply delivered a=%d b=%d, "+
			"want a=1 b=0", len(a.got), len(b.got))
	}

	a, b = &recordingDGSink{}, &recordingDGSink{}
	trunk = newDGTrunk(t, a, b)
	if admitted, _ := trunk.noteDest(a,
		dgDomainAddr("192.0.2.1", 53)); !admitted {
		t.Fatal("domain-form IP destination refused")
	}
	if admitted, _ := trunk.noteDest(b,
		dgMappedAddr("192.0.2.1", 53)); admitted {
		t.Fatal("mapped form beside domain-form IP admitted")
	}
	trunk.deliverDG(reply)
	if len(a.got) != 1 || len(b.got) != 0 {
		t.Fatalf("domain-form reply delivered a=%d b=%d, "+
			"want a=1 b=0", len(a.got), len(b.got))
	}
}

// Two associations to the same IP destination cannot
// share a trunk slot, while distinct addresses at one
// port route exactly. A rolled-back admission frees
// the destination for another association.
func TestMuxDGSameIPAndUndo(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	admitted, undo := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 53))
	if !admitted {
		t.Fatal("first IP destination refused")
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); admitted {
		t.Fatal("same IP destination admitted twice")
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.2", 53)); !admitted {
		t.Fatal("distinct IP at the same port refused")
	}
	undo()
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); !admitted {
		t.Fatal("destination not freed by undo")
	}
}

// A reply matching no live destination is dropped even
// when the trunk carries a single association: it may
// be a stale reply to a destination an earlier
// association held on this trunk, and the sole current
// association never sent to its source.
func TestMuxDGSingleSinkUnmatchedDropped(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a)
	if admitted, _ := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 53)); !admitted {
		t.Fatal("destination refused")
	}
	// A source the sole association never sent to.
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.9", 53),
		'x'))
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.1", 5353),
		'x'))
	if len(a.got) != 0 {
		t.Fatalf("unmatched reply delivered to sole "+
			"sink: %d", len(a.got))
	}
	// The earlier association ends and a new sole
	// association registers; a stale reply to the
	// earlier destination is not the new one's.
	trunk.unregisterDG(a)
	if !trunk.registerDG(b) {
		t.Fatal("registerDG refused a live trunk")
	}
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.1", 53),
		'x'))
	if len(b.got) != 0 {
		t.Fatalf("stale reply delivered to new sole "+
			"sink: %d", len(b.got))
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.2", 53)); !admitted {
		t.Fatal("new destination refused")
	}
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.2", 53),
		'y'))
	if len(b.got) != 1 {
		t.Fatalf("matched reply not delivered: %d",
			len(b.got))
	}
}

// The routing entry outlives the server destination's
// 120-second expiry, so a reply queued at the server
// just before that expiry still routes on arrival; it
// does expire shortly after.
func TestMuxDGRoutingEntryOutlivesServerExpiry(t *testing.T) {
	a := &recordingDGSink{}
	trunk := newDGTrunk(t, a)
	if admitted, _ := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 53)); !admitted {
		t.Fatal("destination refused")
	}
	key, _, _, ok := canonicalDGDest(
		dgIPv4Addr("192.0.2.1", 53))
	if !ok {
		t.Fatal("destination did not canonicalize")
	}
	entry := trunk.dgByDest[key]
	entry.seen = time.Now().Add(-122 * time.Second)
	trunk.dgByDest[key] = entry
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.1", 53),
		'x'))
	if len(a.got) != 1 {
		t.Fatal("reply at 122s idle not routed")
	}
	entry = trunk.dgByDest[key]
	entry.seen = time.Now().Add(-126 * time.Second)
	trunk.dgByDest[key] = entry
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.1", 53),
		'x'))
	if len(a.got) != 1 {
		t.Fatal("reply past routing expiry delivered")
	}
}

// A sink that is not registered on the trunk records
// no destination: admission after teardown would block
// conflicting destinations and route replies to an
// association that no longer exists.
func TestMuxDGNoteDestUnregisteredSink(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a)
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); admitted {
		t.Fatal("unregistered sink admitted")
	}
	if len(trunk.dgByDest) != 0 {
		t.Fatal("unregistered sink recorded a destination")
	}
	trunk.unregisterDG(a)
	if admitted, _ := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 53)); admitted {
		t.Fatal("torn-down sink admitted")
	}
	if len(trunk.dgByDest) != 0 {
		t.Fatal("torn-down sink recorded a destination")
	}
}

// Rolling back an admission that evicted the sink's
// oldest entry at the cap restores that entry, so a
// datagram that then fails to send does not strand
// the evicted destination's replies; an entry another
// association claimed meanwhile is not overwritten.
func TestMuxDGEvictionUndo(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	now := time.Now()
	oldestKey := ""
	for i := 0; i < dgDestCap; i++ {
		addr := dgIPv4Addr("192.0.2.1", 1000+i)
		key, _, port, ok := canonicalDGDest(addr)
		if !ok {
			t.Fatal("destination did not canonicalize")
		}
		if i == 0 {
			oldestKey = key
		}
		trunk.dgByDest[key] = dgDestEntry{
			sink: a, port: port,
			seen: now.Add(-100*time.Second +
				time.Duration(i)*50*time.Millisecond),
		}
	}
	admitted, undo := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 60000))
	if !admitted {
		t.Fatal("destination at the cap refused")
	}
	if _, present := trunk.dgByDest[oldestKey]; present {
		t.Fatal("oldest entry not evicted at the cap")
	}
	undo()
	if entry, present := trunk.dgByDest[oldestKey]; !present ||
		entry.sink != a {
		t.Fatal("evicted entry not restored by undo")
	}
	newKey, _, _, _ := canonicalDGDest(
		dgIPv4Addr("192.0.2.1", 60000))
	if _, present := trunk.dgByDest[newKey]; present {
		t.Fatal("rolled-back destination still recorded")
	}

	// Evict again, let the other association claim the
	// evicted destination, then roll back: its entry
	// stands.
	admitted, undo = trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 60000))
	if !admitted {
		t.Fatal("destination at the cap refused again")
	}
	// Free one cap slot so the claim itself is admitted.
	otherKey, _, _, _ := canonicalDGDest(
		dgIPv4Addr("192.0.2.1", 2000))
	delete(trunk.dgByDest, otherKey)
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 1000)); !admitted {
		t.Fatal("evicted destination not claimable")
	}
	undo()
	if entry := trunk.dgByDest[oldestKey]; entry.sink != b {
		t.Fatal("undo overwrote a claimed destination")
	}
	if _, present := trunk.dgByDest[newKey]; present {
		t.Fatal("rolled-back destination still recorded")
	}
}

func resetTicketPruneState(t *testing.T) {
	t.Helper()
	ticketMu.Lock()
	oldPending, oldBackoff := ticketPrunePending,
		ticketPruneBackoff
	oldBound := ticketDeletedBound
	ticketPrunePending = false
	ticketPruneBackoff = 0
	ticketDeletedBound = map[string]int64{}
	ticketMu.Unlock()
	t.Cleanup(func() {
		ticketMu.Lock()
		ticketPrunePending = oldPending
		ticketPruneBackoff = oldBackoff
		ticketDeletedBound = oldBound
		ticketMu.Unlock()
	})
}

// A persist that prunes expired entries from memory and
// then fails to write keeps the prune pending: the
// retry writes even though its snapshot is empty, the
// expired residue leaves the cache file, and the dirty
// flag clears only after that successful write. The
// same holds for an expired tombstone.
func TestTicketPrunePendingRetry(t *testing.T) {
	setupTicketCache(t)
	resetTicketPruneState(t)
	if broad, err := parentChainBroadlyAccessible(
		ticketFile()); err != nil || broad {
		t.Skipf("cache parent chain not persistable "+
			"here: broad=%v err=%v", broad, err)
	}
	key := ticketKey(1, 2)
	expired := freshTicket(0x61)
	binary.BigEndian.PutUint32(expired[0:4],
		uint32(time.Now().Add(-time.Hour).Unix()))
	seed, _ := json.Marshal(map[string]string{
		key: base64.StdEncoding.EncodeToString(expired),
	})

	failWrite := func() func() {
		if err := os.WriteFile(ticketFile(), seed,
			0o600); err != nil {
			t.Fatal(err)
		}
		saved := ticketFile() + ".saved"
		if err := os.Rename(ticketFile(), saved); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(ticketFile(), 0o700); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.Remove(ticketFile()); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(saved,
				ticketFile()); err != nil {
				t.Fatal(err)
			}
		}
	}
	assertPending := func(what string) {
		t.Helper()
		ticketMu.Lock()
		dirty, pending := ticketDirty, ticketPrunePending
		ticketMu.Unlock()
		if !dirty || !pending {
			t.Fatalf("%s: dirty=%v prunePending=%v "+
				"after failed write, want both set",
				what, dirty, pending)
		}
	}
	assertPruned := func(what string) {
		t.Helper()
		if m := readTicketFile(t); len(m) != 0 {
			t.Fatalf("%s: cache file holds %v after "+
				"retry, want pruned empty", what, m)
		}
		ticketMu.Lock()
		dirty, pending := ticketDirty, ticketPrunePending
		ticketMu.Unlock()
		if dirty || pending {
			t.Fatalf("%s: dirty=%v prunePending=%v "+
				"after successful retry, want both clear",
				what, dirty, pending)
		}
	}

	// Expired entry only.
	restore := failWrite()
	ticketMu.Lock()
	ticketMem[key] = append([]byte(nil), expired...)
	ticketDirty = true
	ticketMu.Unlock()
	persistTickets()
	assertPending("expired entry")
	restore()
	persistTickets()
	assertPruned("expired entry")

	// Expired tombstone only.
	restore = failWrite()
	ticketMu.Lock()
	ticketMem = map[string][]byte{}
	ticketDeleted[key] = time.Now().Add(-time.Second)
	ticketDeletedBound[key] = ticketIssuedAt(expired)
	ticketDirty = true
	ticketMu.Unlock()
	persistTickets()
	assertPending("expired tombstone")
	restore()
	persistTickets()
	assertPruned("expired tombstone")
}

// Concurrent hellos complete out of order: an older
// ticket must not overwrite a fresher cached one, a
// no-renewal reply evicts only the ticket that hello
// presented, and a cold hello evicts nothing.
func TestTicketSaveForgetGuards(t *testing.T) {
	setupTicketCache(t)
	resetTicketPruneState(t)
	now := time.Now().Unix()
	older := freshTicket(0x71)
	binary.BigEndian.PutUint32(older[0:4],
		uint32(now-30))
	newer := freshTicket(0x72)

	saveTicket(newer, 1, 2)
	saveTicket(older, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, newer) {
		t.Fatalf("older save overwrote fresher ticket: %x",
			got)
	}
	forgetTicketPresented(older, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, newer) {
		t.Fatalf("forget of older presented ticket "+
			"evicted fresher ticket: %x", got)
	}
	forgetTicketPresented(make([]byte, 24), 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, newer) {
		t.Fatalf("cold hello evicted cached ticket: %x",
			got)
	}
	forgetTicketPresented(newer, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("presented ticket not evicted: %x", got)
	}
	// A delayed save of the evicted ticket does not
	// resurrect it past the tombstone bound.
	saveTicket(newer, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("evicted ticket resurrected by save: %x",
			got)
	}
	// A ticket issued past the bound is a fresh mint.
	fresh := freshTicket(0x73)
	binary.BigEndian.PutUint32(fresh[0:4],
		uint32(now+2))
	saveTicket(fresh, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, fresh) {
		t.Fatalf("fresh mint past tombstone bound "+
			"not cached: %x", got)
	}
}

// A config path spelled with a trailing slash names a
// directory in kernel resolution and must not load the
// file it points at.
func TestWalkTrailingSlashRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("trailing-slash walk semantics are Unix")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFile(path, 1<<20); err != nil {
		t.Fatalf("plain config path refused: %v", err)
	}
	if _, err := readRegularFile(path+"/", 1<<20); err == nil {
		t.Fatal("trailing-slash config path accepted")
	}
	if _, err := readRegularFile(path+"/.", 1<<20); err == nil {
		t.Fatal("final-dot config path accepted")
	}
}

// A symlink owned by another user inside a trusted,
// non-writable parent cannot be repointed by its owner
// and does not broaden the chain; the same link inside
// a sticky writable parent can be removed and replaced
// by its owner, and does.
func TestForeignSymlinkParentChain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink owner semantics are Unix")
	}
	if os.Geteuid() != 0 {
		t.Skip("chown to a foreign owner needs root")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(target, "config.json"),
		[]byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if broad, err := parentChainBroadlyAccessible(
		filepath.Join(target, "config.json")); err != nil ||
		broad {
		t.Skipf("ancestor chain not judgeable here: "+
			"broad=%v err=%v", broad, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Lchown(link, 65534, 65534); err != nil {
		t.Skipf("foreign chown unavailable: %v", err)
	}
	path := filepath.Join(link, "config.json")
	broad, err := parentChainBroadlyAccessible(path)
	if err != nil {
		t.Fatalf("parent chain check: %v", err)
	}
	if broad {
		t.Fatal("foreign symlink in a trusted parent " +
			"flagged broadly accessible")
	}
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	broad, err = parentChainBroadlyAccessible(path)
	if err != nil {
		t.Fatalf("parent chain check: %v", err)
	}
	if !broad {
		t.Fatal("foreign symlink in a sticky writable " +
			"parent passed")
	}
}

// Attribute bits outside the known set refuse the
// Windows migration instead of being silently dropped
// from the rewritten file.
func TestWindowsAttrPlanUnknownBitsRefused(t *testing.T) {
	for _, attrs := range []uint32{
		0x00000008, 0x00200000, 0x80000000,
		winAttrHidden | 0x00000008,
	} {
		if _, _, _, err := windowsAttrPlan(attrs); err == nil {
			t.Errorf("windowsAttrPlan(%#x) passed, "+
				"want refusal", attrs)
		}
	}
	if _, _, _, err := windowsAttrPlan(
		winAttrHidden | winAttrArchive |
			winAttrReadonly); err != nil {
		t.Fatalf("known attributes refused: %v", err)
	}
}
