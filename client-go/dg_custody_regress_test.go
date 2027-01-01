package main

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// newDGWriterTrunk builds a UDP-mux trunk with one
// registered sink for writer custody tests.
func newDGWriterTrunk(t *testing.T) (*muxTrunk,
	*recordingDGSink, *udpSession) {
	t.Helper()
	u := testUDPSession(t, modeUDPMux)
	u.bwEst = 2_000_000
	go u.sendLoop()
	sink := &recordingDGSink{}
	tr := &muxTrunk{udp: u,
		streams:    map[uint32]*muxStream{},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 1}
	if !tr.registerDG(sink) {
		t.Fatal("registerDG refused a live trunk")
	}
	return tr, sink, u
}

// queueDG admits one datagram destination aged by age
// and queues its frame with custody, as the
// association send path does.
func queueDG(t *testing.T, tr *muxTrunk,
	sink *recordingDGSink, marker string,
	age time.Duration) *dgNote {
	t.Helper()
	addr := dgIPv4Addr("192.0.2.1", 53)
	admitted, note := tr.noteDestCustody(sink, addr)
	if !admitted {
		t.Fatal("destination refused")
	}
	if age != 0 {
		note.notedAt = time.Now().Add(-age)
		tr.dgMu.Lock()
		entry := tr.dgByDest[note.key]
		entry.seen = note.notedAt
		tr.dgByDest[note.key] = entry
		tr.dgMu.Unlock()
	}
	payload := append(append([]byte{}, addr...), marker...)
	tr.control <- ctrlItem{
		frame:  muxFrame(0, muxUDPDG, 0, payload),
		dgNote: note,
	}
	tr.wakeWriter()
	return note
}

func dgEntrySeen(tr *muxTrunk, note *dgNote) (time.Time, bool) {
	tr.dgMu.Lock()
	defer tr.dgMu.Unlock()
	entry, present := tr.dgByDest[note.key]
	return entry.seen, present
}

func carrierHas(u *udpSession, marker string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, p := range u.unacked {
		if bytes.Contains(p.data, []byte(marker)) {
			return true
		}
	}
	return false
}

// An admitted datagram that waited past the queue-age
// bound drops in the writer's data batch with its
// admission rolled back, on the UDP carrier: it never
// reaches the carrier and no routing refresh stands.
func TestDGWriterAgedDropUDPMux(t *testing.T) {
	tr, sink, u := newDGWriterTrunk(t)
	note := queueDG(t, tr, sink, "aged-marker",
		dgQueueMaxAge+time.Second)
	go tr.writerLoop()
	defer tr.kill()
	waitFor(t, "aged datagram admission rollback", func() bool {
		_, present := dgEntrySeen(tr, note)
		return !present
	})
	if carrierHas(u, "aged-marker") {
		t.Fatal("aged datagram reached the carrier")
	}
}

// A fresh datagram refreshes its routing entry at the
// wire send on the UDP carrier, not at admission.
func TestDGWriterFreshRefreshUDPMux(t *testing.T) {
	tr, sink, u := newDGWriterTrunk(t)
	note := queueDG(t, tr, sink, "fresh-marker",
		2*time.Second)
	go tr.writerLoop()
	defer tr.kill()
	waitFor(t, "fresh datagram to reach carrier", func() bool {
		return carrierHas(u, "fresh-marker")
	})
	waitFor(t, "routing entry refresh at wire send",
		func() bool {
			seen, present := dgEntrySeen(tr, note)
			return present &&
				seen.After(note.notedAt.Add(time.Second))
		})
}

// A datagram held in the pending data batch behind a
// full carrier backlog keeps its admission unrefreshed
// while it waits, drops with rollback once it ages
// past the bound there, and a fresh one refreshes
// only when the backlog accepts the batch.
func TestDGWriterPendingDataCustody(t *testing.T) {
	tr, sink, u := newDGWriterTrunk(t)
	u.mu.Lock()
	u.backlogPkts = 1024
	u.mu.Unlock()
	note := queueDG(t, tr, sink, "pending-marker",
		dgQueueMaxAge-400*time.Millisecond)
	go tr.writerLoop()
	defer tr.kill()
	// Several refused emission attempts run inside
	// the age bound.
	time.Sleep(150 * time.Millisecond)
	if seen, present := dgEntrySeen(tr, note); !present ||
		!seen.Equal(note.notedAt) {
		t.Fatalf("pending datagram refreshed on backlog "+
			"refusal: seen %v present %v", seen, present)
	}
	if carrierHas(u, "pending-marker") {
		t.Fatal("pending datagram reached a full backlog")
	}
	// It crosses the bound while it waits: the next
	// emission attempt drops it with rollback.
	waitFor(t, "aged pending datagram rollback", func() bool {
		_, present := dgEntrySeen(tr, note)
		return !present
	})
	u.mu.Lock()
	u.backlogPkts = 0
	u.mu.Unlock()
	tr.wakeWriter()
	time.Sleep(100 * time.Millisecond)
	if carrierHas(u, "pending-marker") {
		t.Fatal("aged pending datagram emitted after " +
			"backlog freed")
	}

	// A fresh pending datagram refreshes at acceptance.
	tr2, sink2, u2 := newDGWriterTrunk(t)
	u2.mu.Lock()
	u2.backlogPkts = 1024
	u2.mu.Unlock()
	note2 := queueDG(t, tr2, sink2, "pending-fresh",
		2*time.Second)
	go tr2.writerLoop()
	defer tr2.kill()
	time.Sleep(100 * time.Millisecond)
	if seen, present := dgEntrySeen(tr2, note2); !present ||
		!seen.Equal(note2.notedAt) {
		t.Fatalf("fresh pending datagram refreshed "+
			"early: seen %v present %v", seen, present)
	}
	u2.mu.Lock()
	u2.backlogPkts = 0
	u2.mu.Unlock()
	tr2.wakeWriter()
	waitFor(t, "pending datagram acceptance", func() bool {
		return carrierHas(u2, "pending-fresh")
	})
	waitFor(t, "pending entry refresh at acceptance",
		func() bool {
			seen, present := dgEntrySeen(tr2, note2)
			return present &&
				seen.After(note2.notedAt.Add(time.Second))
		})
}

// The TCP carrier judges the data batch the same way:
// an aged datagram drops with rollback and never
// reaches the wire, and a fresh one refreshes its
// entry at the write.
func TestDGWriterCustodyTCPMux(t *testing.T) {
	setupPSK(t)
	ks := &keySet{}
	deriveFSKeys(bytes.Repeat([]byte{1}, 79),
		bytes.Repeat([]byte{2}, 32), nil,
		bytes.Repeat([]byte{3}, 32), ks)
	client, server := net.Pipe()
	defer server.Close()
	sink := &recordingDGSink{}
	tr := &muxTrunk{conn: client, ks: ks,
		streams:    map[uint32]*muxStream{},
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{}, rng: 7}
	if !tr.registerDG(sink) {
		t.Fatal("registerDG refused a live trunk")
	}
	note := queueDG(t, tr, sink, "tcp-aged",
		dgQueueMaxAge+time.Second)
	go tr.writerLoop()
	defer tr.kill()
	waitFor(t, "aged TCP datagram rollback", func() bool {
		_, present := dgEntrySeen(tr, note)
		return !present
	})
	_ = server.SetReadDeadline(
		time.Now().Add(150 * time.Millisecond))
	if n, err := server.Read(make([]byte, 4096)); err == nil {
		t.Fatalf("aged datagram wrote %d bytes", n)
	}
	note2 := queueDG(t, tr, sink, "tcp-fresh",
		2*time.Second)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, err := server.Read(buf)
	if err != nil || n == 0 {
		t.Fatalf("fresh datagram write: n=%d err=%v", n, err)
	}
	waitFor(t, "TCP entry refresh at write", func() bool {
		seen, present := dgEntrySeen(tr, note2)
		return present &&
			seen.After(note2.notedAt.Add(time.Second))
	})
}

// A destination refused at the cap drops locally: the
// send path never runs, pacing tokens refund, and the
// association source does not pin on a datagram that
// was never forwarded.
func TestDGCapRefusalNoPinRefund(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	now := time.Now()
	for i := 0; i < dgDestCap; i++ {
		addr := dgIPv4Addr("192.0.2.1", 1000+i)
		key, _, port, _ := canonicalDGDest(addr)
		trunk.dgByDest[key] = dgDestEntry{
			sink: a, port: port, seen: now}
	}
	relay, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer relay.Close()
	assoc := &dgAssoc{relay: relay,
		outBucket: newTokenBucket(1 << 20)}
	sent := make(chan struct{}, 1)
	assoc.setSend(func([]byte, *dgNote) error {
		sent <- struct{}{}
		return nil
	}, func(addr []byte) (bool, *dgNote) {
		return trunk.noteDestCustody(b, addr)
	})
	go assoc.run()
	defer assoc.carrierDead()
	client, err := net.DialUDP("udp", nil,
		relay.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("udp dial unavailable: %v", err)
	}
	defer client.Close()
	payload := append([]byte{0, 0, 0},
		dgIPv4Addr("192.0.2.1", 60000)...)
	payload = append(payload, 'x')
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	select {
	case <-sent:
		t.Fatal("cap-refused datagram reached the send path")
	default:
	}
	assoc.mu.Lock()
	pinned := assoc.clientAddr
	assoc.mu.Unlock()
	if pinned != nil {
		t.Fatalf("cap-refused datagram pinned source %v",
			pinned)
	}
	assoc.outBucket.mu.Lock()
	tokens := assoc.outBucket.tokens
	assoc.outBucket.mu.Unlock()
	if tokens < float64(256<<10)-1 {
		t.Fatalf("cap-refused datagram burned pacing "+
			"tokens: %v", tokens)
	}
	if len(trunk.dgByDest) != dgDestCap {
		t.Fatalf("cap refusal changed entry count to %d",
			len(trunk.dgByDest))
	}
}

// A reply matching several domain destinations of one
// association at a port delivers to that association
// but refreshes none of them: only one earned it, and
// refreshing all would hold each past its own traffic.
func TestDGDeliverAmbiguousDomainRefresh(t *testing.T) {
	a := &recordingDGSink{}
	trunk := newDGTrunk(t, a)
	for _, name := range []string{
		"one.example", "two.example"} {
		if admitted, _ := trunk.noteDest(a,
			dgDomainAddr(name, 53)); !admitted {
			t.Fatalf("domain %s refused", name)
		}
	}
	old := time.Now().Add(-time.Minute)
	for k, entry := range trunk.dgByDest {
		entry.seen = old
		trunk.dgByDest[k] = entry
	}
	trunk.deliverDG(append(dgIPv4Addr("192.0.2.1", 53),
		'x'))
	if len(a.got) != 1 {
		t.Fatalf("ambiguous reply delivered %d, want 1",
			len(a.got))
	}
	for k, entry := range trunk.dgByDest {
		if !entry.seen.Equal(old) {
			t.Fatalf("ambiguous reply refreshed %q", k)
		}
	}
}
