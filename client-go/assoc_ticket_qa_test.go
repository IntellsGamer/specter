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
	"strconv"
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

// An admitted datagram that waited in the writer
// queues past the queue-age bound drops at emission
// with its admission rolled back: no refresh stands,
// so the destination is free for another association
// and the server never sees a datagram whose reply
// could outlive the routing entry. Inside the bound,
// emission refreshes the entry to the wire send.
func TestDGQueueAgeDropNoRefresh(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	addr := dgIPv4Addr("203.0.113.7", 53)
	admitted, note := trunk.noteDestCustody(a, addr)
	if !admitted {
		t.Fatal("admission refused")
	}
	item := ctrlItem{
		frame:  muxFrame(0, muxUDPDG, 0, addr),
		dgNote: note,
	}
	late := note.notedAt.Add(dgQueueMaxAge + time.Second)
	if kept := trunk.prepareDGItems(
		[]ctrlItem{item}, late); len(kept) != 0 {
		t.Fatal("stale datagram kept at emission")
	}
	if len(trunk.dgByDest) != 0 {
		t.Fatal("stale datagram left a routing entry")
	}
	// The destination is free again immediately.
	if admitted, _ := trunk.noteDest(b, addr); !admitted {
		t.Fatal("destination still blocked after rollback")
	}

	// Inside the bound the datagram stands and the
	// wire send refreshes the entry past admission.
	admitted, note2 := trunk.noteDestCustody(b, addr)
	if !admitted {
		t.Fatal("readmission refused")
	}
	item2 := ctrlItem{
		frame:  muxFrame(0, muxUDPDG, 0, addr),
		dgNote: note2,
	}
	sendAt := note2.notedAt.Add(2 * time.Second)
	kept := trunk.prepareDGItems([]ctrlItem{item2}, sendAt)
	if len(kept) != 1 {
		t.Fatal("fresh datagram dropped at emission")
	}
	trunk.commitDGItems(kept, sendAt)
	entry := trunk.dgByDest[note2.key]
	if !entry.seen.Equal(sendAt) {
		t.Fatalf("entry seen %v, want wire send %v",
			entry.seen, sendAt)
	}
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

// Chained admissions of one destination undo as a
// chain: undoing every note in order leaves no phantom
// entry, and a commit in the chain stands when the
// other notes undo.
func TestMuxDGUndoChain(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	var notes []*dgNote
	for i := 0; i < 3; i++ {
		admitted, note := trunk.noteDestCustody(a,
			dgIPv4Addr("192.0.2.1", 53))
		if !admitted {
			t.Fatal("chained admission refused")
		}
		notes = append(notes, note)
	}
	for _, note := range notes {
		note.undo()
	}
	if len(trunk.dgByDest) != 0 {
		t.Fatalf("phantom entry after undoing chain: %v",
			trunk.dgByDest)
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); !admitted {
		t.Fatal("destination not freed by chain undo")
	}
	trunk.unregisterDG(b)
	notes = notes[:0]
	for i := 0; i < 3; i++ {
		admitted, note := trunk.noteDestCustody(a,
			dgIPv4Addr("192.0.2.3", 53))
		if !admitted {
			t.Fatal("second chain admission refused")
		}
		notes = append(notes, note)
	}
	notes[0].commit(time.Now())
	notes[1].undo()
	notes[2].undo()
	notes[0].undo()
	if _, present := trunk.dgByDest[notes[0].key]; !present {
		t.Fatal("committed chain entry rolled back")
	}
}

// A torn-down association's destinations tombstone:
// they keep their cap slots and block conflicting
// claims until expiry, while re-admitting the same
// destination reuses its slot.
func TestMuxDGTombstoneCap(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	for i := 0; i < dgDestCap; i++ {
		addr := dgIPv4Addr(
			"192.0.2."+strconv.Itoa(i+1), 53)
		if admitted, _ := trunk.noteDest(a, addr); !admitted {
			t.Fatalf("destination %d refused", i)
		}
	}
	trunk.unregisterDG(a)
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("198.51.100.1", 53)); admitted {
		t.Fatal("new destination admitted past tombstone cap")
	}
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 53)); !admitted {
		t.Fatal("tombstoned destination not re-admitted")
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

// At the destination cap a new destination is refused
// while the standing entries are live: evicting the
// oldest live entry would free its destination for
// another association to claim while the server
// destination behind it is still live, and the first
// association's replies would deliver to the claimant.
// Only an expired entry frees a slot. Refreshing a
// standing destination at the cap still admits.
func TestMuxDGCapRefusesLiveEntries(t *testing.T) {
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
	if admitted, _ := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 60000)); admitted {
		t.Fatal("new destination at the cap admitted " +
			"over live entries")
	}
	if len(trunk.dgByDest) != dgDestCap {
		t.Fatalf("cap refusal changed entry count to %d",
			len(trunk.dgByDest))
	}
	if entry, present := trunk.dgByDest[oldestKey]; !present ||
		entry.sink != a {
		t.Fatal("oldest live entry evicted at the cap")
	}
	newKey, _, _, _ := canonicalDGDest(
		dgIPv4Addr("192.0.2.1", 60000))
	if _, present := trunk.dgByDest[newKey]; present {
		t.Fatal("refused destination recorded")
	}
	// The oldest destination stays claimed: the other
	// association cannot take it, and its reply
	// reaches the owner, not the claimant.
	if admitted, _ := trunk.noteDest(b,
		dgIPv4Addr("192.0.2.1", 1000)); admitted {
		t.Fatal("live destination claimed by another " +
			"association")
	}
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.1", 1000),
		'x'))
	if len(a.got) != 1 || len(b.got) != 0 {
		t.Fatalf("reply delivered a=%d b=%d, want a=1 b=0",
			len(a.got), len(b.got))
	}
	// A standing destination refreshes at the cap.
	if admitted, _ := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 1001)); !admitted {
		t.Fatal("standing destination refused at the cap")
	}
	// An expired entry frees its slot for a new
	// destination.
	entry := trunk.dgByDest[oldestKey]
	entry.seen = time.Now().Add(-dgDestExpiry - time.Second)
	trunk.dgByDest[oldestKey] = entry
	if admitted, _ := trunk.noteDest(a,
		dgIPv4Addr("192.0.2.1", 60000)); !admitted {
		t.Fatal("new destination refused after an " +
			"entry expired")
	}
	if _, present := trunk.dgByDest[oldestKey]; present {
		t.Fatal("expired entry not pruned")
	}
	if _, present := trunk.dgByDest[newKey]; !present {
		t.Fatal("admitted destination not recorded")
	}
}

// A persist that prunes expired entries from memory and
// then fails to write keeps the prune pending: the
// retry writes even though its snapshot is empty, the
// expired residue leaves the cache file, and the dirty
// flag clears only after that successful write. The
// same holds for an expired tombstone.
func TestTicketPrunePendingRetry(t *testing.T) {
	setupTicketCache(t)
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

// Two distinct tickets minted in the same second are
// told apart by identity, not issued-at: evicting one
// leaves the other cached, loadable, and merged, a
// delayed save of the evicted one resurrects nothing,
// and same-second saves converge on the identity order
// instead of the last writer winning.
func TestTicketSameSecondDistinctIdentity(t *testing.T) {
	setupTicketCache(t)
	a := freshTicket(0x81)
	b := freshTicket(0x82)
	if ticketIssuedAt(a) != ticketIssuedAt(b) {
		t.Fatal("test tickets not same-second")
	}
	// Saves converge: whichever order the pair is
	// saved in, the identity-order winner stands.
	winner, loser := a, b
	if ticketOrderCompare(b, a) > 0 {
		winner, loser = b, a
	}
	saveTicket(loser, 1, 2)
	saveTicket(winner, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, winner) {
		t.Fatalf("same-second save winner = %x, want %x",
			got, winner)
	}
	saveTicket(loser, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, winner) {
		t.Fatalf("delayed same-second save overwrote: %x",
			got)
	}

	// Evicting the loser leaves the distinct winner
	// standing beside the tombstone, in memory and in
	// the merged cache file.
	forgetTicketPresented(loser, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, winner) {
		t.Fatalf("distinct same-second ticket evicted: %x",
			got)
	}
	key := ticketKey(1, 2)
	persistable := true
	if broad, err := parentChainBroadlyAccessible(
		ticketFile()); err != nil || broad {
		persistable = false
	}
	if persistable {
		if stored := readTicketFile(t)[key]; stored !=
			base64.StdEncoding.EncodeToString(winner) {
			t.Fatalf("merged cache holds %q, want winner",
				stored)
		}
	}
	// A delayed save of the evicted ticket resurrects
	// nothing and does not displace the winner.
	saveTicket(loser, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got, winner) {
		t.Fatalf("evicted same-second ticket resurrected: %x",
			got)
	}
	// Evicting the winner then leaves nothing: the
	// tombstone holds both identities.
	forgetTicketPresented(winner, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("winner not evicted: %x", got)
	}
	if persistable {
		if _, present := readTicketFile(t)[key]; present {
			t.Fatal("evicted ticket merged back into cache file")
		}
	}
	saveTicket(a, 1, 2)
	saveTicket(b, 1, 2)
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("evicted identity resurrected: %x", got)
	}
}

// The merge keeps a distinct same-second ticket
// whichever side of the identity order the evicted
// ticket sits on: a stored evicted ticket ordering
// after the distinct snapshot ticket must not displace
// it and then be deleted itself, leaving neither, and
// an evicted snapshot ticket must not displace a
// distinct stored one the same way.
func TestTicketMergeDistinctSameSecondBothOrders(
	t *testing.T) {
	a := freshTicket(0x91)
	b := freshTicket(0x92)
	if ticketIssuedAt(a) != ticketIssuedAt(b) {
		t.Fatal("test tickets not same-second")
	}
	winner, loser := a, b
	if ticketOrderCompare(b, a) > 0 {
		winner, loser = b, a
	}
	key := "key"
	encode := base64.StdEncoding.EncodeToString
	for _, c := range []struct {
		name     string
		stored   []byte
		snapshot []byte
		evicted  []byte
		want     []byte
	}{
		{"stored evicted orders after", winner,
			loser, winner, loser},
		{"stored evicted orders before", loser,
			winner, loser, winner},
		{"snapshot evicted orders after", loser,
			winner, winner, loser},
		{"snapshot evicted orders before", winner,
			loser, loser, winner},
		{"both evicted", winner, loser, winner, nil},
	} {
		m := map[string]string{key: encode(c.stored)}
		deleted := map[string]ticketTombstoneInfo{
			key: {
				bound: ticketIssuedAt(c.evicted),
				hashes: map[[32]byte]struct{}{
					ticketIdentityHash(c.evicted): {},
				},
			},
		}
		if c.want == nil {
			deleted[key].hashes[ticketIdentityHash(
				c.snapshot)] = struct{}{}
		}
		mergeTicketCacheEntries(m,
			map[string][]byte{key: c.snapshot},
			deleted)
		got, present := m[key]
		if c.want == nil {
			if present {
				t.Errorf("%s: merged cache holds %q, "+
					"want no entry", c.name, got)
			}
			continue
		}
		if !present || got != encode(c.want) {
			t.Errorf("%s: merged cache holds %q, "+
				"want the distinct ticket",
				c.name, got)
		}
	}
}

// A load that finds expired residue, in the cache file
// or in memory, marks the prune pending and dirty so
// a write is scheduled to remove it, instead of
// leaving dead tickets on disk until a later save
// happens to write. The scheduled write prunes the
// file and clears both flags.
func TestTicketLoadExpiredResiduePrunePending(
	t *testing.T) {
	setupTicketCache(t)
	persistable := true
	if broad, err := parentChainBroadlyAccessible(
		ticketFile()); err != nil || broad {
		persistable = false
	}
	key := ticketKey(1, 2)
	expired := freshTicket(0x93)
	binary.BigEndian.PutUint32(expired[0:4],
		uint32(time.Now().Add(-time.Hour).Unix()))
	seed, _ := json.Marshal(map[string]string{
		key: base64.StdEncoding.EncodeToString(expired),
	})
	if err := os.WriteFile(ticketFile(), seed,
		0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("expired ticket presented: %x", got)
	}
	ticketMu.Lock()
	dirty, pending := ticketDirty, ticketPrunePending
	ticketMu.Unlock()
	if !dirty || !pending {
		t.Fatalf("expired file residue: dirty=%v "+
			"prunePending=%v, want both set",
			dirty, pending)
	}
	if persistable {
		persistTickets()
		if m := readTicketFile(t); len(m) != 0 {
			t.Fatalf("cache file holds %v after prune, "+
				"want empty", m)
		}
		ticketMu.Lock()
		dirty, pending = ticketDirty, ticketPrunePending
		ticketMu.Unlock()
		if dirty || pending {
			t.Fatalf("after prune write: dirty=%v "+
				"prunePending=%v, want both clear",
				dirty, pending)
		}
	}

	// Expired memory residue beside an absent file
	// entry marks the same pending prune.
	ticketMu.Lock()
	ticketMem[key] = append([]byte(nil), expired...)
	ticketMu.Unlock()
	if got := loadTicket(1, 2); !bytes.Equal(got,
		make([]byte, 24)) {
		t.Fatalf("expired memory ticket presented: %x",
			got)
	}
	ticketMu.Lock()
	dirty, pending = ticketDirty, ticketPrunePending
	ticketMu.Unlock()
	if !dirty || !pending {
		t.Fatalf("expired memory residue: dirty=%v "+
			"prunePending=%v, want both set",
			dirty, pending)
	}
	if persistable {
		persistTickets()
	}
}

// A config path spelled with a trailing slash names a
// directory in kernel resolution and must not load the
// file it points at. The same spelling inside a
// symlink target is refused the same way, while a
// link to a directory spelled with one still resolves
// through it.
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
	for _, tc := range []struct{ name, target string }{
		{"slash-link", path + "/"},
		{"dot-link", path + "/."},
		{"rel-link", "config.json/"},
		{"chain-link", filepath.Join(dir, "slash-link")},
		{"missing-dir", filepath.Join(dir, "gone") + "/"},
	} {
		link := filepath.Join(dir, tc.name)
		if err := os.Symlink(tc.target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, err := readRegularFile(link, 1<<20); err == nil {
			t.Fatalf("symlink %s to %q accepted",
				tc.name, tc.target)
		}
	}
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink(dir+"/", dirLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := readRegularFile(
		filepath.Join(dirLink, "config.json"),
		1<<20); err != nil {
		t.Fatalf("directory link with trailing slash refused: %v",
			err)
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
