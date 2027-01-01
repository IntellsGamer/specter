package main

import (
	"testing"
	"time"
)

func dgCustodyEntry(t *testing.T, trunk *muxTrunk,
	key string) dgDestEntry {
	t.Helper()
	trunk.dgMu.Lock()
	defer trunk.dgMu.Unlock()
	entry, present := trunk.dgByDest[key]
	if !present {
		t.Fatalf("destination entry %q missing", key)
	}
	return entry
}

func dgAgeEntry(trunk *muxTrunk, key string,
	seen time.Time) {
	trunk.dgMu.Lock()
	entry := trunk.dgByDest[key]
	entry.seen = seen
	trunk.dgByDest[key] = entry
	trunk.dgMu.Unlock()
}

// A carrier packet still unacked when its association
// ends holds the destination through the tombstone.
// Re-admitting the destination under another
// association moves that hold to the stale bucket, so
// the old ack releases it by generation instead of
// leaving the entry pinned forever behind a sink
// check it can no longer pass. Once released and
// aged, the entry prunes and the destination is
// claimable again.
func TestDGStaleHoldAcrossTombstoneReadmission(t *testing.T) {
	a, b, c := &recordingDGSink{}, &recordingDGSink{},
		&recordingDGSink{}
	trunk := newDGTrunk(t, a, b, c)
	addr := dgIPv4Addr("203.0.113.9", 53)
	admitted, old := trunk.noteDestCustody(a, addr)
	if !admitted {
		t.Fatal("first admission refused")
	}
	old.hold()
	trunk.unregisterDG(a)
	if entry := dgCustodyEntry(t, trunk, old.key); !entry.tombstone ||
		entry.held != 1 {
		t.Fatalf("tombstone held=%d tombstone=%v, want 1/true",
			entry.held, entry.tombstone)
	}
	admitted, fresh := trunk.noteDestCustody(b, addr)
	if !admitted {
		t.Fatal("tombstoned destination not re-admitted")
	}
	entry := dgCustodyEntry(t, trunk, old.key)
	if entry.held != 0 || entry.staleHeld != 1 ||
		entry.pending != 1 {
		t.Fatalf("re-admitted held=%d staleHeld=%d pending=%d, want 0/1/1",
			entry.held, entry.staleHeld, entry.pending)
	}
	fresh.commit(time.Now())
	entry = dgCustodyEntry(t, trunk, old.key)
	if entry.pending != 0 || !entry.committed {
		t.Fatalf("committed pending=%d committed=%v, want 0/true",
			entry.pending, entry.committed)
	}
	// Aged past expiry, the stale hold alone keeps the
	// entry from pruning under a conflicting claim.
	dgAgeEntry(trunk, old.key,
		time.Now().Add(-dgDestExpiry-time.Second))
	if admitted, _ := trunk.noteDestCustody(c, addr); admitted {
		t.Fatal("conflicting claim admitted over a stale hold")
	}
	if entry := dgCustodyEntry(t, trunk, old.key); entry.sink != b {
		t.Fatal("stale-held entry pruned or reassigned")
	}
	// The old ack releases its own bucket and settles
	// nothing of the newer chain.
	old.release(time.Now())
	entry = dgCustodyEntry(t, trunk, old.key)
	if entry.held != 0 || entry.staleHeld != 0 ||
		entry.pending != 0 {
		t.Fatalf("after old release held=%d staleHeld=%d pending=%d, want 0/0/0",
			entry.held, entry.staleHeld, entry.pending)
	}
	trunk.unregisterDG(b)
	dgAgeEntry(trunk, old.key,
		time.Now().Add(-dgDestExpiry-time.Second))
	if !trunk.registerDG(a) {
		t.Fatal("re-register refused")
	}
	admitted, again := trunk.noteDestCustody(a, addr)
	if !admitted {
		t.Fatal("aged released destination not claimable")
	}
	entry = dgCustodyEntry(t, trunk, again.key)
	if entry.sink != a || entry.held != 0 ||
		entry.staleHeld != 0 || entry.pending != 1 {
		t.Fatalf("pruned-and-readmitted sink=%p held=%d staleHeld=%d pending=%d",
			entry.sink, entry.held, entry.staleHeld,
			entry.pending)
	}
}

// A successful datagram settles its pending count, so
// the chain closes and the next admission snapshots a
// fresh base. A dropped datagram after a success then
// rolls back to that base instead of leaving its
// admission refresh standing through a chain that
// never ended.
func TestDGSuccessSettlesPendingFreshChain(t *testing.T) {
	a := &recordingDGSink{}
	trunk := newDGTrunk(t, a)
	addr := dgIPv4Addr("203.0.113.10", 53)
	admitted, first := trunk.noteDestCustody(a, addr)
	if !admitted {
		t.Fatal("first admission refused")
	}
	first.commit(time.Now())
	if entry := dgCustodyEntry(t, trunk, first.key); entry.pending != 0 {
		t.Fatalf("pending=%d after commit, want 0",
			entry.pending)
	}
	base := time.Now().Add(-time.Minute)
	dgAgeEntry(trunk, first.key, base)
	admitted, dropped := trunk.noteDestCustody(a, addr)
	if !admitted {
		t.Fatal("second admission refused")
	}
	if entry := dgCustodyEntry(t, trunk, first.key); entry.pending != 1 ||
		entry.committed {
		t.Fatalf("fresh chain pending=%d committed=%v, want 1/false",
			entry.pending, entry.committed)
	}
	dropped.undo()
	entry := dgCustodyEntry(t, trunk, first.key)
	if entry.pending != 0 || !entry.seen.Equal(base) {
		t.Fatalf("after dropped undo pending=%d seen=%v, want 0/%v",
			entry.pending, entry.seen, base)
	}
	// Release settles the same way, and repeated
	// releases drop only counted holds.
	admitted, acked := trunk.noteDestCustody(a, addr)
	if !admitted {
		t.Fatal("third admission refused")
	}
	acked.hold()
	acked.hold()
	acked.release(time.Now())
	if entry := dgCustodyEntry(t, trunk, first.key); entry.pending != 0 ||
		entry.held != 1 {
		t.Fatalf("after first release pending=%d held=%d, want 0/1",
			entry.pending, entry.held)
	}
	acked.release(time.Now())
	acked.release(time.Now())
	acked.unhold()
	if entry := dgCustodyEntry(t, trunk, first.key); entry.pending != 0 ||
		entry.held != 0 {
		t.Fatalf("after repeated release pending=%d held=%d, want 0/0",
			entry.pending, entry.held)
	}
	// A chain with one success and one drop closes
	// with the entry standing.
	_, one := trunk.noteDestCustody(a, addr)
	_, two := trunk.noteDestCustody(a, addr)
	if entry := dgCustodyEntry(t, trunk, first.key); entry.pending != 2 {
		t.Fatalf("chain pending=%d, want 2", entry.pending)
	}
	one.commit(time.Now())
	two.undo()
	if entry := dgCustodyEntry(t, trunk, first.key); entry.pending != 0 ||
		!entry.committed {
		t.Fatalf("settled chain pending=%d committed=%v, want 0/true",
			entry.pending, entry.committed)
	}
}

// Settlement is idempotent and generation-bound: a
// double undo spends no second pending count, a
// commit after an undo refreshes and commits nothing,
// and a stale commit against a re-admitted entry by
// the same sink leaves the newer chain to roll back
// to its tombstone base.
func TestDGSettlementIdempotentGenBound(t *testing.T) {
	a := &recordingDGSink{}
	trunk := newDGTrunk(t, a)
	addr := dgIPv4Addr("203.0.113.11", 53)
	_, one := trunk.noteDestCustody(a, addr)
	_, two := trunk.noteDestCustody(a, addr)
	one.undo()
	one.undo()
	if entry := dgCustodyEntry(t, trunk, one.key); entry.pending != 1 {
		t.Fatalf("pending=%d after double undo, want 1",
			entry.pending)
	}
	base := time.Now().Add(-time.Minute)
	dgAgeEntry(trunk, one.key, base)
	one.commit(time.Now())
	entry := dgCustodyEntry(t, trunk, one.key)
	if entry.pending != 1 || entry.committed ||
		!entry.seen.Equal(base) {
		t.Fatalf("commit after undo pending=%d committed=%v seen=%v",
			entry.pending, entry.committed, entry.seen)
	}
	two.undo()
	trunk.dgMu.Lock()
	_, present := trunk.dgByDest[one.key]
	trunk.dgMu.Unlock()
	if present {
		t.Fatal("fully undone chain left a phantom entry")
	}
	// Stale commit, same sink, newer generation.
	_, stale := trunk.noteDestCustody(a, addr)
	trunk.unregisterDG(a)
	if !trunk.registerDG(a) {
		t.Fatal("re-register refused")
	}
	_, fresh := trunk.noteDestCustody(a, addr)
	dgAgeEntry(trunk, fresh.key, base)
	stale.commit(time.Now())
	entry = dgCustodyEntry(t, trunk, fresh.key)
	if entry.pending != 1 || entry.committed ||
		!entry.seen.Equal(base) {
		t.Fatalf("stale commit pending=%d committed=%v seen=%v",
			entry.pending, entry.committed, entry.seen)
	}
	stale.undo()
	if entry := dgCustodyEntry(t, trunk, fresh.key); entry.pending != 1 {
		t.Fatalf("pending=%d after stale undo, want 1",
			entry.pending)
	}
	fresh.undo()
	entry = dgCustodyEntry(t, trunk, fresh.key)
	if !entry.tombstone || entry.pending != 0 {
		t.Fatalf("rolled-back entry tombstone=%v pending=%d, want true/0",
			entry.tombstone, entry.pending)
	}
}

// Three idle streams at the maximum window must not
// pin a new bulk stream at the minimum window
// forever. Admission sweeps the idle windows,
// shrinking them to the minimum immediately by the
// unused part while the ceiling and the promised
// window decay on the clock toward the fair share,
// and records the fair share as their stale decay
// target. The budget charges the standing promise
// until it retires, so the new stream admits at the
// minimum and grows into the headroom the retired
// excess leaves, not into promise still parkable.
func TestClientGrantIdleIncumbency(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	now := time.Now()
	var idle []*muxStream
	for i := 0; i < 3; i++ {
		s, err := trunk.openStream(target, false)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, s)
	}
	var promised int64
	for _, s := range idle {
		s.mu.Lock()
		s.recvTgt = muxMaxWin
		s.recvCeil = muxMaxWin
		s.ceilPromised = muxMaxWin
		s.chargedWin = muxMaxWin
		s.mu.Unlock()
		promised += muxMaxWin
		old := now.Add(-time.Hour).UnixNano()
		s.lastRead.Store(old)
		s.lastWrite.Store(old)
	}
	idle[0].mu.Lock()
	idle[0].consumed = 512 << 10
	idle[0].mu.Unlock()
	trunk.promisedRecv.Store(promised)
	trunk.lastIdleSweep.Store(0)

	bulk, err := trunk.openStream(target, false)
	if err != nil {
		t.Fatal(err)
	}
	if bulk.recvTgt != muxMinWin {
		t.Fatalf("new bulk window %d, want minimum %d "+
			"while idle promise stands charged",
			bulk.recvTgt, muxMinWin)
	}
	fair := trunk.fairRecvTgt()
	for _, s := range idle {
		s.mu.Lock()
		decay, stale := s.decayTarget, s.decayStale
		s.mu.Unlock()
		if decay != fair || !stale {
			t.Fatalf("idle decay target %d stale=%v, want fair %d/true",
				decay, stale, fair)
		}
	}
	idle[0].mu.Lock()
	// An hour idle, the ceiling clock has run the
	// excess down to the fair share.
	if idle[0].recvTgt != muxMinWin ||
		idle[0].ceilLocked() > 2*fair ||
		idle[0].consumed != 512<<10 {
		t.Fatalf("swept window %d ceiling %d consumed %d, "+
			"want %d/at most %d/%d",
			idle[0].recvTgt, idle[0].ceilLocked(),
			idle[0].consumed,
			muxMinWin, 2*fair, 512<<10)
	}
	idle[0].mu.Unlock()
	// The active stream is not swept.
	trunk.reclaimIdleWindows(now)
	bulk.mu.Lock()
	if bulk.decayTarget != 0 {
		t.Fatalf("active stream decay target %d, want 0",
			bulk.decayTarget)
	}
	bulk.mu.Unlock()
	for round := 0; round < 32; round++ {
		bulk.mu.Lock()
		bulk.totalRead += bulk.recvTgt
		bulk.consumed = 16 << 10
		bulk.grantLocked(now)
		bulk.mu.Unlock()
	}
	// Growth spends the queue-cap headroom past the
	// future-minimum reserve: well past the minimum,
	// bounded while the idle promises stand at fair.
	if bulk.recvTgt <= muxInitWin {
		t.Fatalf("bulk window %d pinned near minimum "+
			"beside idle incumbents", bulk.recvTgt)
	}
	if got := trunk.promisedRecv.Load(); got > muxTrunkQueueCap {
		t.Fatalf("promised %d past queue cap %d",
			got, muxTrunkQueueCap)
	}
}
