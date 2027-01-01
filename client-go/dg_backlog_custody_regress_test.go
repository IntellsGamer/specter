package main

import (
	"testing"
	"time"
)

// A datagram accepted into the UDP carrier backlog is
// not on the wire: pacing, window, or loss recovery
// can delay its send past the five-second margin
// between the routing entry and the server
// destination. The carrier packet holds the entry
// against expiry while unacked, so another
// association cannot claim the destination and take
// the late reply; the ack releases the hold and
// refreshes the entry from then.
func TestDGBacklogHoldPastExpiryMargin(t *testing.T) {
	a, b := &recordingDGSink{}, &recordingDGSink{}
	trunk := newDGTrunk(t, a, b)
	u := testUDPSession(t, modeUDPMux)
	addr := dgIPv4Addr("203.0.113.7", 53)
	admitted, note := trunk.noteDestCustody(a, addr)
	if !admitted {
		t.Fatal("destination refused")
	}
	payload := append(append([]byte{}, addr...), 'x')
	ok, err := u.tryWriteNotes(payload, []*dgNote{note})
	if err != nil || !ok {
		t.Fatalf("tryWriteNotes ok=%v err=%v", ok, err)
	}
	trunk.commitDGItems(
		[]ctrlItem{{dgNote: note}}, time.Now())

	// The packet sits in the backlog past the entry
	// expiry: without the hold the entry would prune
	// and the destination would be claimable while
	// the server destination behind the late send is
	// still live.
	aged := time.Now().Add(-dgDestExpiry - 10*time.Second)
	trunk.dgMu.Lock()
	entry := trunk.dgByDest[note.key]
	if entry.held != 1 {
		trunk.dgMu.Unlock()
		t.Fatalf("held = %d, want 1", entry.held)
	}
	entry.seen = aged
	trunk.dgByDest[note.key] = entry
	trunk.dgMu.Unlock()

	if admitted, _ := trunk.noteDestCustody(b, addr); admitted {
		t.Fatal("second association claimed a held " +
			"destination past the expiry margin")
	}
	trunk.dgMu.Lock()
	entry, present := trunk.dgByDest[note.key]
	trunk.dgMu.Unlock()
	if !present || entry.sink != a {
		t.Fatal("held entry pruned or reassigned")
	}

	// The packet finally sends and is acked: the hold
	// releases and the entry refreshes from the ack,
	// past the server destination's own expiry.
	u.mu.Lock()
	var seq uint64
	for s, p := range u.unacked {
		seq = s
		p.sentAt = time.Now()
		u.maxSentSeq = s
	}
	u.processAckLocked(seq+1, 0, 1<<20, 0)
	u.mu.Unlock()
	trunk.dgMu.Lock()
	entry, present = trunk.dgByDest[note.key]
	trunk.dgMu.Unlock()
	if !present || entry.held != 0 ||
		!entry.seen.After(aged.Add(dgDestExpiry)) {
		t.Fatalf("after ack present=%v held=%d seen=%v",
			present, entry.held, entry.seen)
	}

	// The late reply delivers to the original
	// association, never the would-be claimant.
	trunk.deliverDG(payload)
	if len(a.got) != 1 || len(b.got) != 0 {
		t.Fatalf("reply delivered a=%d b=%d, want 1/0",
			len(a.got), len(b.got))
	}

	// Once released and genuinely idle past expiry,
	// the destination frees for the other association.
	trunk.dgMu.Lock()
	entry = trunk.dgByDest[note.key]
	entry.seen = aged
	trunk.dgByDest[note.key] = entry
	trunk.dgMu.Unlock()
	if admitted, _ := trunk.noteDestCustody(b, addr); !admitted {
		t.Fatal("released expired destination not claimable")
	}
}
