package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Small WIN and retransmission supply alternating at
// their low gates must not pin the aggregate bucket
// below the essential retry flush gate indefinitely:
// each lane serves, the flush is owed a turn, and refill
// then accumulates to the flush gate instead of being
// spent at the WIN and retransmission gates on every
// cycle until the retry deadline.
func TestEssentialFlushTurnAfterWinRetxSupply(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	queueEssentialRetry(t, s, 3)
	retx := &udpPkt{
		seq: 71, wire: make([]byte, paddedWireLen(24)),
		sentAt:    time.Now().Add(-time.Second),
		firstSent: time.Now().Add(-time.Second),
	}
	s.unacked[retx.seq] = retx
	s.urgentTokens = ackExemptFloor()
	s.urgentLast = time.Now()
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	winSends, retxSends := 0, 0
	for cycle := 0; cycle < 80 && len(s.essentialRetry) > 0; cycle++ {
		refillExemptAfter(s, 150*time.Millisecond)
		before := s.urgentPkts
		s.queueMuxCtrlChunk(chunkOf(
			[][]byte{muxEncode(3, muxWIN, 0,
				[]byte{0, 0, 0x10, 0})},
			[]essentialIdentity{{queue: q}}))
		if s.urgentPkts > before {
			winSends++
		}
		s.flushEssentialRetry()
		if s.retransmit(retx) {
			retxSends++
		}
	}
	if len(s.essentialRetry) != 0 {
		t.Fatalf("essential retry starved by WIN/retransmission supply: retry=%d tokens=%v share=%v win=%d retx=%d",
			len(s.essentialRetry), s.urgentTokens,
			s.droppableTokens, winSends, retxSends)
	}
	if winSends == 0 || retxSends == 0 {
		t.Fatalf("competing lanes made no progress: win=%d retx=%d",
			winSends, retxSends)
	}
}

// A standalone ACK supply at its waiting gate must not
// pin the bucket below the essential flush gate either:
// the ACK serves, the flush is owed a turn, and the next
// ACK leaves the flush gate affordable.
func TestEssentialFlushTurnAfterAckSupply(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.conn = &captureWriter{}
	queueEssentialRetry(t, s, 2)
	// Held WIN credit waiting behind the flush reserve:
	// an ACK supply spending at its waiting gate pins the
	// bucket at the reserve, below the flush gate.
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0,
			[]byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{queue: q}}))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit did not shed to held credit")
	}
	s.urgentTokens = ackExemptFloorWaiting()
	s.urgentLast = time.Now()
	ackSends := 0
	for cycle := 0; cycle < 60 && len(s.essentialRetry) > 0; cycle++ {
		refillExemptAfter(s, 150*time.Millisecond)
		before := s.urgentTokens
		s.sendACK()
		if s.urgentTokens < before {
			ackSends++
		}
		s.flushEssentialRetry()
		s.flushShedWin()
	}
	if len(s.essentialRetry) != 0 {
		t.Fatalf("essential retry starved by ACK supply: retry=%d tokens=%v ack=%d",
			len(s.essentialRetry), s.urgentTokens, ackSends)
	}
	if ackSends == 0 {
		t.Fatal("ACK lane made no progress")
	}
}

func gatherCtrlChunk(t *testing.T, trunk *muxTrunk) muxCtrlChunk {
	t.Helper()
	frames := trunk.writer.gatherCtrl()
	if len(frames) == 0 {
		t.Fatal("writer gathered no control frames")
	}
	var chunk muxCtrlChunk
	chunk.parked = true
	for _, f := range frames {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f.frame)))
		chunk.data = append(chunk.data, lb[:]...)
		chunk.data = append(chunk.data, f.frame...)
		chunk.ids = append(chunk.ids, essentialIdentity{
			stream: f.stream, pending: f.pending,
			queue: f.queue, gen: f.gen,
		})
	}
	return chunk
}

// A WIN frame from a superseded incarnation packed with
// an essential frame does not carry the owed WIN turn:
// revalidation drops the stale WIN frame, and the
// essential remainder queues behind the retry barrier
// instead of bypassing it on every repeat while the
// gated retransmission waits. The real held credit then
// sends on its owed turn and the retransmission follows.
func TestStaleWinDoesNotLaunderEssentialBarrier(t *testing.T) {
	s, trunk, _, b := twoDroppableRetxSetup(t)
	staleQueue := newOutQueue()
	before := s.urgentPkts
	retryBefore := len(s.essentialRetry)
	for i := 0; i < 3; i++ {
		s.queueMuxCtrlChunk(chunkOf([][]byte{
			muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
			muxEncode(uint32(300+i), muxRST, 0, nil),
		}, []essentialIdentity{{queue: staleQueue}, {}}))
	}
	if s.urgentPkts != before {
		t.Fatalf("stale WIN laundered essential frames past the barrier: pkts %d -> %d",
			before, s.urgentPkts)
	}
	if len(s.essentialRetry) != retryBefore+3 {
		t.Fatalf("essential remainders did not queue behind the barrier: retry %d -> %d",
			retryBefore, len(s.essentialRetry))
	}
	if !s.winFirstTurnOwed() {
		t.Fatal("stale WIN consumed the owed WIN turn")
	}
	s.queueMuxCtrlChunk(gatherCtrlChunk(t, trunk))
	if s.urgentPkts <= before {
		t.Fatalf("real owed WIN packet did not send: pkts=%d tokens=%v share=%v",
			s.urgentPkts, s.urgentTokens, s.droppableTokens)
	}
	retxSent := false
	for i := 0; i < 20 && !retxSent; i++ {
		refillExemptAfter(s, 2*time.Second)
		s.flushEssentialRetry()
		retxSent = s.retransmit(b)
	}
	if !retxSent {
		t.Fatalf("gated retransmission stranded after real WIN turn: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
}

// A maximum-size mixed packet carrying the owed WIN turn
// (1152-byte share charge, mostly WIN frames with one
// essential frame) with an older small droppable
// retransmission gated behind it: the packet splits to
// the available budget so a smallest WIN packet sends
// on the owed turn, and the small essential remainder
// must not send ahead of it on every cycle, pinning the
// aggregate bucket below both the owed packet gate and
// the older retransmission gate while the share bucket
// refills past both.
func TestMaxMixedOwedOlderSmallRetxProgress(t *testing.T) {
	s, _, q, b := twoDroppableRetxSetup(t)
	// Drain the essential retry queue so no barrier
	// protects the owed turn; the owed state itself
	// stands until a WIN packet sends.
	for i := 0; i < 10 && len(s.essentialRetry) > 0; i++ {
		refillExemptAfter(s, 2*time.Second)
		s.flushEssentialRetry()
	}
	if len(s.essentialRetry) != 0 || !s.winFirstTurnOwed() {
		t.Fatalf("setup drain: retry=%d owed=%v",
			len(s.essentialRetry), s.winFirstTurnOwed())
	}
	pingPayload := chunkOf(
		[][]byte{muxEncode(3, muxPING, 0, nil)}, nil).data
	small := &udpPkt{
		seq: 69, urgent: true, data: pingPayload,
		wire:      make([]byte, 192),
		sentAt:    time.Now().Add(-time.Second),
		firstSent: time.Now().Add(-time.Second),
	}
	s.unacked[small.seq] = small
	mixedChunk := func(rstSid uint32) muxCtrlChunk {
		var frames [][]byte
		var ids []essentialIdentity
		for i := 0; i < 76; i++ {
			frames = append(frames,
				muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}))
			ids = append(ids, essentialIdentity{queue: q})
		}
		frames = append(frames, muxEncode(rstSid, muxRST, 0, nil))
		ids = append(ids, essentialIdentity{})
		return chunkOf(frames, ids)
	}
	if wire := paddedWireLen(24 + len(mixedChunk(400).data)); wire != 1152 {
		t.Fatalf("mixed packet wire=%d, want 1152", wire)
	}
	s.urgentTokens = ackExemptFloor()
	s.urgentLast = time.Now()
	s.droppableTokens = 128
	s.droppableLast = time.Now()
	// The packed owed packet splits to the available
	// budget: a smallest WIN packet sends on the owed
	// turn and the essential remainder queues behind
	// it in retry instead of sending ahead of the
	// gated retransmissions.
	refillExemptAfter(s, 150*time.Millisecond)
	before := s.urgentPkts
	s.queueMuxCtrlChunk(mixedChunk(400))
	if s.urgentPkts != before+1 || len(s.essentialRetry) != 1 {
		t.Fatalf("packed owed packet did not split WIN-first: pkts %d -> %d retry=%d",
			before, s.urgentPkts, len(s.essentialRetry))
	}
	if pkt := s.unacked[s.nextSeq-1]; pkt == nil ||
		!payloadHasWin(pkt.data) {
		t.Fatal("split packet did not carry the owed WIN frames")
	}
	smallSent, maxSent := false, false
	for cycle := 1; cycle < 100 && !(smallSent && maxSent); cycle++ {
		refillExemptAfter(s, 150*time.Millisecond)
		s.queueMuxCtrlChunk(mixedChunk(uint32(400 + cycle)))
		s.flushEssentialRetry()
		s.flushShedWin()
		if !smallSent && s.retransmit(small) {
			smallSent = true
		}
		if smallSent && !maxSent && s.retransmit(b) {
			maxSent = true
		}
	}
	if !smallSent || !maxSent {
		t.Fatalf("older small retransmission starved behind max mixed owed packet: small=%v max=%v tokens=%v share=%v retry=%d",
			smallSent, maxSent, s.urgentTokens,
			s.droppableTokens, len(s.essentialRetry))
	}
}

// Held WIN credit owed the first turn lets the SYNACK
// blocking it flush across half the urgent bound, but
// only that one packet: a supply of blocking SYNACK
// entries for other streams does not amplify urgent
// volume past the half bound in one flush.
func TestOwedSynackHalfBoundFlushBounded(t *testing.T) {
	s, trunk, q, _ := twoDroppableRetxSetup(t)
	q4 := newOutQueue()
	trunk.writer.register(4, q4)
	t.Cleanup(q4.drain)
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	for _, tc := range []struct {
		sid uint32
		q   *outQueue
	}{{3, q}, {4, q4}} {
		s.queueMuxCtrlChunk(chunkOf(
			[][]byte{muxEncode(tc.sid, muxSYNACK, 0,
				[]byte{0, 1, 0, 0})},
			[]essentialIdentity{{queue: tc.q}}))
		s.queueMuxCtrlChunk(chunkOf(
			[][]byte{muxEncode(tc.sid, muxWIN, 0,
				[]byte{0, 0, 0x10, 0})},
			[]essentialIdentity{{queue: tc.q}}))
	}
	if len(s.shedWin) != 2 {
		t.Fatalf("held WIN credit=%d, want 2", len(s.shedWin))
	}
	refillExemptAfter(s, 10*time.Second)
	s.urgentPkts = urgentMaxPkts / 2
	retryBefore := len(s.essentialRetry)
	s.flushEssentialRetry()
	if len(s.essentialRetry) != retryBefore-1 {
		t.Fatalf("half-bound flush emitted %d SYNACK entries, want 1: retry %d -> %d",
			retryBefore-len(s.essentialRetry),
			retryBefore, len(s.essentialRetry))
	}
}

// An openable directory or file on a filesystem whose
// ACLs do not map onto the POSIX mask and other mode
// bits fails closed for both write and read grants: the
// POSIX ACL xattr does not describe NFS, CIFS/SMB, FUSE
// or virtiofs, 9p, ZFS, NTFS, or unknown-filesystem
// grants, so a clean mode and a clean xattr cannot prove
// that group or others lack access. An execute-only
// directory on such a filesystem fails closed too. The
// filesystem type is substituted because the test host
// has no such mount.
func TestACLUnmappedOpenableFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "specter-server.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if dirWritableByOthers(dir) {
		t.Fatal("clean local directory reported writable")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if aclGrantsFile(f, 0o2) || aclGrantsFile(f, 0o4) {
		t.Fatal("clean local file reported ACL-granted")
	}
	f.Close()

	old := fileFSType
	t.Cleanup(func() { fileFSType = old })
	defer os.Chmod(dir, 0o700)
	for _, typ := range []int64{
		0x6969,     // NFS
		0x65735546, // FUSE and virtiofs
		0x01021997, // 9p
		0x2fc12fc1, // ZFS
		0x5346544e, // NTFS
		0xdeadbeef, // unknown
	} {
		fileFSType = func(*os.File) (int64, error) {
			return typ, nil
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if !dirWritableByOthers(dir) {
			t.Fatalf("openable directory on filesystem %#x reported safe", typ)
		}
		if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
			t.Fatal(err)
		}
		if !dirWritableByOthers(dir) {
			t.Fatalf("sticky directory on filesystem %#x reported safe", typ)
		}
		for _, mode := range []os.FileMode{0o711, 0o300} {
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			if !dirWritableByOthers(dir) {
				t.Fatalf("execute-only directory mode %o on filesystem %#x reported safe",
					mode, typ)
			}
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err = os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		grants := aclGrantsFile(f, 0o2) &&
			aclGrantsFile(f, 0o4)
		f.Close()
		if !grants {
			t.Fatalf("file grants on filesystem %#x not failed closed for write and read", typ)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !pathWritableByOthers(path, fi) {
			t.Fatalf("config path on filesystem %#x reported not writable by others", typ)
		}
		if _, err := loadFileConfig(path); err == nil {
			t.Fatalf("config on filesystem %#x loaded despite unprovable ACL", typ)
		}
	}
}
