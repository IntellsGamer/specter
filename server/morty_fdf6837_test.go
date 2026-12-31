package main

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// A WIN frame packed with an essential frame is the owed
// WIN first transmission for the gated droppable
// retransmission episode: it must send whole instead of
// shedding the WIN frame behind the retransmission hold
// and the essential retry queue on every churn cycle,
// which left the gated packet share-gated indefinitely.
// One mixed packet ends the owed state; the next mixed
// packet sheds its WIN frame behind the hold again.
func TestMixedWinEssentialOwedTurnSends(t *testing.T) {
	s, _, q, b := twoDroppableRetxSetup(t)
	mixed := func(sid uint32) muxCtrlChunk {
		return chunkOf([][]byte{
			muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
			muxEncode(sid, muxRST, 0, nil),
		}, []essentialIdentity{{queue: q}, {}})
	}
	// Essential churn: repeated mixed packets, refill,
	// and tick cycles. The first must serve the owed
	// turn; none may leave the gated packet stranded.
	before := s.urgentPkts
	s.queueMuxCtrlChunk(mixed(300))
	if s.urgentPkts <= before || len(s.shedWin) != 0 {
		t.Fatalf("owed mixed WIN packet shed: pkts=%d shed=%d tokens=%v share=%v",
			s.urgentPkts, len(s.shedWin),
			s.urgentTokens, s.droppableTokens)
	}
	// The owed state is spent: a second mixed packet
	// sheds its WIN frame behind the still-gated
	// retransmission instead of skimming the share.
	s.queueMuxCtrlChunk(mixed(301))
	if len(s.shedWin) == 0 {
		t.Fatalf("second mixed WIN packet skimmed past the hold: pkts=%d",
			s.urgentPkts)
	}
	refillExemptAfter(s, 2*time.Second)
	s.flushEssentialRetry()
	refillExemptAfter(s, 2*time.Second)
	if !s.retransmit(b) {
		t.Fatalf("gated retransmission stranded after mixed WIN turn: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
	for i := 0; i < 10 && len(s.essentialRetry) > 0; i++ {
		refillExemptAfter(s, 2*time.Second)
		s.flushEssentialRetry()
		s.flushShedWin()
	}
	if len(s.essentialRetry) != 0 {
		t.Fatalf("essential retry did not drain: %d left",
			len(s.essentialRetry))
	}
}

// A mixed owed packet that sheds its WIN frame at the
// share gate leaves an essential-only remainder that is
// not the owed packet: it still queues behind the
// essential retry barrier instead of bypassing it, and
// the held credit serves the turn once the share
// refills.
func TestMixedOwedWinShareShedEssentialBarriers(t *testing.T) {
	s, trunk, q, b := twoDroppableRetxSetup(t)
	s.droppableTokens = 0
	s.droppableLast = time.Now()
	before, retryBefore := s.urgentPkts, len(s.essentialRetry)
	s.queueMuxCtrlChunk(chunkOf([][]byte{
		muxEncode(3, muxWIN, 0, []byte{0, 0, 0x10, 0}),
		muxEncode(300, muxRST, 0, nil),
	}, []essentialIdentity{{queue: q}, {}}))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN frame did not shed at the share gate")
	}
	if s.urgentPkts != before ||
		len(s.essentialRetry) != retryBefore+1 {
		t.Fatalf("essential remainder bypassed the retry barrier: pkts=%d retry=%d",
			s.urgentPkts, len(s.essentialRetry))
	}
	refillExemptAfter(s, 10*time.Second)
	s.tick()
	if len(s.shedWin) != 0 {
		t.Fatalf("held WIN credit not re-granted: %d held",
			len(s.shedWin))
	}
	frames := trunk.writer.gatherCtrl()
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
	before = s.urgentPkts
	s.queueMuxCtrlChunk(chunk)
	if s.urgentPkts <= before || len(s.shedWin) != 0 {
		t.Fatalf("re-granted WIN packet shed: pkts=%d shed=%d",
			s.urgentPkts, len(s.shedWin))
	}
	refillExemptAfter(s, 2*time.Second)
	if !s.retransmit(b) {
		t.Fatalf("gated retransmission stranded: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
}

// Held shed WIN credit owed the first-transmission turn
// re-grants and sends at half the urgent bound: the
// gated retransmission cannot progress until that WIN
// packet sends, and unacked volume cannot drain below
// half while it waits, so shedding at the half bound
// deadlocks both lanes. Exactly one packet crosses the
// half bound; the next WIN packet sheds there again.
func TestOwedWinHalfBoundHeldCredit(t *testing.T) {
	s, trunk, q, b := twoDroppableRetxSetup(t)
	// Shed WIN credit at empty buckets so it is held.
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0,
			[]byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{queue: q}}))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit did not shed to held credit")
	}
	// Buckets refill to their caps while unacked urgent
	// volume stands at half the bound.
	refillExemptAfter(s, 10*time.Second)
	s.urgentPkts = urgentMaxPkts / 2
	s.tick()
	if len(s.shedWin) != 0 {
		t.Fatalf("held owed WIN credit not re-granted at half bound: %d held",
			len(s.shedWin))
	}
	frames := trunk.writer.gatherCtrl()
	if len(frames) == 0 {
		t.Fatal("writer gathered no re-granted WIN frame")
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
	before := s.urgentPkts
	s.queueMuxCtrlChunk(chunk)
	if s.urgentPkts != before+1 || len(s.shedWin) != 0 {
		t.Fatalf("owed WIN packet shed at half bound: pkts=%d shed=%d tokens=%v share=%v",
			s.urgentPkts, len(s.shedWin),
			s.urgentTokens, s.droppableTokens)
	}
	// The turn is spent: further WIN credit sheds at
	// the half bound again.
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0,
			[]byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{queue: q}}))
	if len(s.shedWin) == 0 || s.urgentPkts != before+1 {
		t.Fatalf("WIN packet crossed half bound without an owed turn: pkts=%d shed=%d",
			s.urgentPkts, len(s.shedWin))
	}
	refillExemptAfter(s, 2*time.Second)
	s.flushEssentialRetry()
	refillExemptAfter(s, 2*time.Second)
	if !s.retransmit(b) {
		t.Fatalf("gated retransmission stranded after half-bound WIN turn: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
}

// Owed WIN credit held behind its own SYNACK in
// essential retry at half the urgent bound: the SYNACK
// flush crosses the half bound for that entry, the
// credit then re-grants and sends, and the gated
// retransmission progresses. Other retry entries stay
// behind the half bound.
func TestOwedWinHalfBoundSynackRetry(t *testing.T) {
	s, trunk, q, b := twoDroppableRetxSetup(t)
	s.urgentTokens, s.droppableTokens = 0, 0
	s.urgentLast, s.droppableLast = time.Now(), time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxSYNACK, 0,
			[]byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q}}))
	if !s.synackRetryPending(3, q) {
		t.Fatal("SYNACK did not shed to essential retry")
	}
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0,
			[]byte{0, 0, 0x10, 0})},
		[]essentialIdentity{{queue: q}}))
	if len(s.shedWin) == 0 {
		t.Fatal("WIN credit not held behind SYNACK")
	}
	refillExemptAfter(s, 10*time.Second)
	s.urgentPkts = urgentMaxPkts / 2
	retryBefore := len(s.essentialRetry)
	s.tick()
	if s.synackRetryPending(3, q) {
		t.Fatalf("blocking SYNACK stayed in retry at half bound: retry=%d pkts=%d",
			len(s.essentialRetry), s.urgentPkts)
	}
	if len(s.essentialRetry) != retryBefore-1 {
		t.Fatalf("half-bound flush emitted more than the blocking SYNACK: retry %d -> %d",
			retryBefore, len(s.essentialRetry))
	}
	if len(s.shedWin) != 0 {
		t.Fatalf("owed WIN credit not re-granted after SYNACK: %d held",
			len(s.shedWin))
	}
	frames := trunk.writer.gatherCtrl()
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
	before := s.urgentPkts
	s.queueMuxCtrlChunk(chunk)
	if s.urgentPkts != before+1 || len(s.shedWin) != 0 {
		t.Fatalf("owed WIN packet shed at half bound: pkts=%d shed=%d",
			s.urgentPkts, len(s.shedWin))
	}
	refillExemptAfter(s, 2*time.Second)
	if !s.retransmit(b) {
		t.Fatalf("gated retransmission stranded: tokens=%v share=%v",
			s.urgentTokens, s.droppableTokens)
	}
}

type failingWriter struct{}

func (failingWriter) WriteToUDP([]byte, *net.UDPAddr) (int, error) {
	return 0, errors.New("write failed")
}

// A standalone ACK, STATUS, or RST whose write fails
// serves no turn: a served flag earned by an earlier
// datagram must not survive the failed attempt and
// release the reserve of the datagram now waiting.
func TestAckStatusRstWriteErrorServesNoTurn(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	s.conn = &captureWriter{}
	queueEssentialRetry(t, s, 1)

	refillExemptAfter(s, 2*time.Second)
	s.sendACK()
	if !s.ackServedTurn {
		t.Fatal("sent ACK did not serve a turn")
	}
	s.conn = failingWriter{}
	refillExemptAfter(s, 2*time.Second)
	s.sendACK()
	if !s.ackWaiting || s.ackServedTurn || s.ackReserve() == 0 {
		t.Fatalf("failed ACK kept served turn: waiting=%v served=%v reserve=%v",
			s.ackWaiting, s.ackServedTurn, s.ackReserve())
	}

	s.conn = &captureWriter{}
	refillExemptAfter(s, 2*time.Second)
	// Clear the waiting ACK first: while it waits, a
	// STATUS defers at the ACK gate and never reaches
	// the write this test fails.
	s.sendACK()
	refillExemptAfter(s, 2*time.Second)
	s.sendStatus(statusOK)
	if !s.statusServedTurn {
		t.Fatal("sent STATUS did not serve a turn")
	}
	s.conn = failingWriter{}
	refillExemptAfter(s, 2*time.Second)
	s.sendStatus(statusOK)
	if !s.statusWaiting || s.statusServedTurn ||
		s.statusReserve() == 0 {
		t.Fatalf("failed STATUS kept served turn: waiting=%v served=%v reserve=%v",
			s.statusWaiting, s.statusServedTurn, s.statusReserve())
	}

	s.conn = &captureWriter{}
	refillExemptAfter(s, 2*time.Second)
	s.sendRST(statusGeneral)
	if !s.statusServedTurn {
		t.Fatal("sent RST did not serve a turn")
	}
	s.conn = failingWriter{}
	refillExemptAfter(s, 2*time.Second)
	s.sendRST(statusGeneral)
	if s.statusServedTurn {
		t.Fatal("failed RST kept served turn")
	}
}

// Filesystem types whose ACLs cannot be inspected fail
// closed: the unmapped network and foreign filesystems,
// FUSE and virtiofs, 9p, ZFS and NTFS, and any type not
// known to map its ACLs onto the POSIX mask and other
// mode bits. Mapped filesystems answer through the POSIX
// ACL xattr, and mode-only filesystems have no ACL
// grants beyond the mode.
func TestACLUnmappedFSTypes(t *testing.T) {
	for _, typ := range []int64{
		0x6969,     // NFS
		0xff534d42, // CIFS
		0xfe534d42, // SMB2
		0x517b,     // SMB
		0x65735546, // FUSE and virtiofs
		0x01021997, // 9p
		0x2fc12fc1, // ZFS
		0x5346544e, // NTFS
		0x7366746e, // NTFS3
		0x4d44,     // VFAT
		0x2011bab0, // exFAT
		0x794c7630, // overlayfs: upper filesystem decides
		0xdeadbeef, // unknown
		0,          // unknown
	} {
		if !aclUnmappedFSType(typ) {
			t.Fatalf("filesystem type %#x not treated as ACL-unmapped", typ)
		}
	}
	for _, typ := range []int64{
		0xef53,     // ext4
		0x01021994, // tmpfs
		0x58465342, // XFS
		0x9123683e, // Btrfs
		0xf2f52010, // F2FS
		0x858458f6, // ramfs, mode-only
		0x73717368, // SquashFS, mode-only
		0xe0f5e1e2, // EROFS, mode-only
		0x9660,     // ISO9660, mode-only
	} {
		if aclUnmappedFSType(typ) {
			t.Fatalf("filesystem type %#x treated as ACL-unmapped", typ)
		}
	}
	if fsACLClass(0x858458f6) != fsACLModeOnly ||
		fsACLClass(0xef53) != fsACLMapped {
		t.Fatal("mapped and mode-only classes conflated")
	}
}
