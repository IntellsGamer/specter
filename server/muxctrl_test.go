package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// muxCtrlSession builds a udp-mux session with a trunk whose writer
// queues can be inspected. The dial gate is open.
func muxCtrlSession(t *testing.T) (*udpSession, *muxTrunk) {
	t.Helper()
	s, conn := testUDPSession(t)
	t.Cleanup(func() { conn.Close() })
	s.mode = modeUDPMux
	s.muxOut = make(chan muxCtrlChunk, 16)
	s.muxCtrlOut = make(chan muxCtrlChunk, 16)
	trunk := &muxTrunk{
		sk: s.sk, streams: map[uint32]*muxStream{},
		pending: map[uint32]*muxPending{},
		dead:    make(chan struct{}), drained: make(chan struct{}),
		udpOut: s.muxOut, udpCtrlOut: s.muxCtrlOut, onKill: s.close,
		dialGate: func() bool { return true },
	}
	trunk.writer = &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
	}
	s.mux = trunk
	return s, trunk
}

func ctrlPayload(frames ...[]byte) []byte {
	data := make([]byte, 24)
	for _, f := range frames {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f)))
		data = append(data, lb[:]...)
		data = append(data, f...)
	}
	return data
}

func writerControlTypes(trunk *muxTrunk) []byte {
	trunk.writer.mu.Lock()
	defer trunk.writer.mu.Unlock()
	var types []byte
	for _, cf := range trunk.writer.control {
		types = append(types, cf.frame[4])
	}
	return types
}

// Inbound udpMuxCtrl dispatches behind a data hole, deduplicates,
// reports in SACK, and advances expect once the hole fills.
func TestMuxCtrlInboundOutOfBand(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	ping := muxEncode(0, muxPING, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	pkt := sealClientDatagram(s, udpMuxCtrl, 2, ctrlPayload(ping))
	ev := udpEvent{pkt: pkt, addr: s.peer}
	s.handleDatagram(ev)
	if got := writerControlTypes(trunk); len(got) != 1 || got[0] != muxPONG {
		t.Fatalf("control not dispatched behind hole: %v", got)
	}
	if s.expect != 1 {
		t.Fatalf("expect advanced past hole: %d", s.expect)
	}
	ackNext, sack, _ := s.ackFields()
	if ackNext != 1 || sack&1 == 0 {
		t.Fatalf("SACK does not report ctrl seq: ackNext=%d sack=%b", ackNext, sack)
	}
	credited := s.bytesRecv.Load()
	// Duplicate: no second dispatch, no amplification credit.
	s.handleDatagram(ev)
	if got := writerControlTypes(trunk); len(got) != 1 {
		t.Fatalf("duplicate control dispatched: %v", got)
	}
	if s.bytesRecv.Load() != credited {
		t.Fatal("duplicate control earned credit")
	}
	// Fill the hole at seq 1; expect advances past the marker.
	data := make([]byte, 24)
	s.handleDatagram(udpEvent{pkt: sealClientDatagram(s, udpDATA, 1, data), addr: s.peer})
	if s.expect != 3 {
		t.Fatalf("expect=%d, want 3", s.expect)
	}
	if len(s.pendingCtrl) != 0 {
		t.Fatal("ctrl marker not drained")
	}
}

// A DATA frame inside udpMuxCtrl is a protocol violation: nothing
// is dispatched and the session is closed.
func TestMuxCtrlDataFrameRejected(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	globalStreams.Add(1)
	bad := ctrlPayload(muxEncode(3, muxDATA, 0, []byte("x")))
	s.handleDatagram(udpEvent{pkt: sealClientDatagram(s, udpMuxCtrl, 1, bad), addr: s.peer})
	select {
	case <-s.done:
	default:
		t.Fatal("DATA frame in udpMuxCtrl did not close session")
	}
	if got := writerControlTypes(trunk); len(got) != 0 {
		t.Fatalf("violation queued control replies: %v", got)
	}
	// Server-only frame types from a client are likewise rejected.
	s2, _ := muxCtrlSession(t)
	globalStreams.Add(1)
	bad2 := ctrlPayload(muxEncode(3, muxSYNACK, 0, []byte{0, 1, 0, 0}))
	s2.handleDatagram(udpEvent{pkt: sealClientDatagram(s2, udpMuxCtrl, 1, bad2), addr: s2.peer})
	select {
	case <-s2.done:
	default:
		t.Fatal("SYNACK frame in client udpMuxCtrl did not close session")
	}
}

// udpMuxCtrl under early keys is dropped whole: FS-only, even with
// early acceptance. The same seq under FS keys then works.
func TestMuxCtrlEarlyDropped(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	s.earlyAccept = true
	ping := muxEncode(0, muxPING, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	data := ctrlPayload(ping)
	pt := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(pt[0:2], uint16(len(data)))
	copy(pt[2:], data)
	wire := append([]byte{}, s.sid...)
	wire = append(wire, udpMuxCtrl)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], 1)
	wire = append(wire, sb[:]...)
	wire = s.sk.earlyC2S.aead.Seal(wire, nonceFor(&s.sk.earlyC2S, 1), pt,
		s.sk.ad(0, udpMuxCtrl, 1))
	s.handleDatagram(udpEvent{pkt: wire, addr: s.peer})
	if got := writerControlTypes(trunk); len(got) != 0 {
		t.Fatalf("early udpMuxCtrl dispatched: %v", got)
	}
	if s.expect != 1 || s.bytesRecv.Load() != 0 {
		t.Fatalf("early udpMuxCtrl consumed seq/credit: expect=%d recv=%d",
			s.expect, s.bytesRecv.Load())
	}
	// FS-sealed at the same seq dispatches.
	s.handleDatagram(udpEvent{pkt: sealClientDatagram(s, udpMuxCtrl, 1, data), addr: s.peer})
	if got := writerControlTypes(trunk); len(got) != 1 || got[0] != muxPONG {
		t.Fatalf("FS udpMuxCtrl not dispatched: %v", got)
	}
	if s.expect != 2 {
		t.Fatalf("expect=%d, want 2", s.expect)
	}
}

// udpMuxCtrl outside udp-mux mode is dropped without consuming seq.
func TestMuxCtrlWrongModeDropped(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	ping := muxEncode(0, muxPING, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	s.handleDatagram(udpEvent{
		pkt: sealClientDatagram(s, udpMuxCtrl, 1, ctrlPayload(ping)), addr: s.peer})
	if s.expect != 1 || len(s.pendingCtrl) != 0 {
		t.Fatalf("wrong-mode udpMuxCtrl consumed state: expect=%d pending=%v",
			s.expect, s.pendingCtrl)
	}
}

// Outbound: control frames pack whole into type-11 packets in the
// reliable seq space; pre-FS they ride the byte stream; after FIN
// they are dropped.
func TestMuxCtrlOutbound(t *testing.T) {
	s, _ := muxCtrlSession(t)
	s.nextSeq = 1
	s.validated = true
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	synack := muxEncode(3, muxSYNACK, 0, []byte{0, 16, 0, 0})
	// Writer order: SYNACK heads the stream, WIN follows it.
	chunk := ctrlPayload(synack, win)[24:]

	// Pre-FS: byte stream, no urgent packet.
	s.queueMuxCtrl(chunk)
	if len(s.unacked) != 0 || !bytes.Equal(s.sendBuf, chunk) {
		t.Fatalf("pre-FS ctrl not on byte stream: unacked=%d sendBuf=%d",
			len(s.unacked), len(s.sendBuf))
	}
	s.sendBuf = nil

	// FS: one type-11 packet, whole frames, urgent accounting.
	s.fsProven = true
	s.queueMuxCtrl(chunk)
	pkt := s.unacked[1]
	if pkt == nil || !pkt.urgent {
		t.Fatalf("no urgent packet queued: %v", s.unacked)
	}
	if pkt.wire[16] != udpMuxCtrl {
		t.Fatalf("wire type=%d, want %d", pkt.wire[16], udpMuxCtrl)
	}
	pt, err := openWith(s.sk, &s.sk.s2c, 1, udpMuxCtrl, 1, pkt.wire[25:])
	if err != nil {
		t.Fatalf("open outbound ctrl: %v", err)
	}
	data, ok := parsePtData(pt)
	if !ok || len(data) < 24 || !bytes.Equal(data[24:], chunk) {
		t.Fatalf("outbound ctrl payload mismatch: ok=%v len=%d", ok, len(data))
	}
	// Urgent volume charges wire bytes, not payload.
	if s.urgentPkts != 1 || s.urgentByt != len(pkt.wire) || s.inflight != len(chunk) {
		t.Fatalf("urgent accounting: pkts=%d byt=%d inflight=%d",
			s.urgentPkts, s.urgentByt, s.inflight)
	}
	// ACK releases urgent accounting once the packet has actually
	// been transmitted (sandbox UDP writes may not land).
	s.markSent(pkt, time.Now())
	s.onAck(2, 0, 256<<10, 0)
	if s.urgentPkts != 0 || s.urgentByt != 0 || len(s.unacked) != 0 {
		t.Fatalf("urgent accounting after ACK: pkts=%d byt=%d unacked=%d",
			s.urgentPkts, s.urgentByt, len(s.unacked))
	}

	// Packing: many WIN frames split across packets, each payload
	// within the chunk cap and frame-aligned. A high estimate
	// refills the exempt and droppable share buckets so the
	// packing bound, not the rate bound, is what splits them.
	s.estRate = 10_000_000
	s.urgentLast = time.Time{}
	s.droppableLast = time.Time{}
	var big []byte
	for i := 0; i < 300; i++ {
		big = append(big, ctrlPayload(win)[24:]...)
	}
	s.queueMuxCtrl(big)
	if len(s.unacked) < 2 {
		t.Fatalf("expected multiple ctrl packets, got %d", len(s.unacked))
	}
	for seq, p := range s.unacked {
		if len(p.data) > udpDataMax {
			t.Fatalf("ctrl packet %d payload %d over cap", seq, len(p.data))
		}
		if _, ok := parseMuxCtrlFrames(p.data, false); !ok {
			t.Fatalf("ctrl packet %d not whole frames", seq)
		}
	}

	// After FIN: dropped, no seq consumed.
	s2, _ := muxCtrlSession(t)
	s2.nextSeq = 5
	s2.fsProven = true
	s2.finSent = true
	s2.queueMuxCtrl(chunk)
	if len(s2.unacked) != 0 || s2.nextSeq != 5 {
		t.Fatal("ctrl after FIN queued")
	}
}

// Writer partition: SYNACK/WIN/RST go to the ctrl lane, DATA and
// UDPDG to the data lane.
func TestMuxWriterPartition(t *testing.T) {
	s, trunk := muxCtrlSession(t)
	_ = s
	q := newOutQueue()
	q.enqueue(outItem{frame: muxEncode(1, muxSYNACK, 0, []byte{0, 16, 0, 0}), synack: true},
		trunk.dead, trunk.dead)
	q.enqueue(outItem{frame: muxEncode(1, muxDATA, 0, []byte("payload")), data: 7},
		trunk.dead, trunk.dead)
	trunk.writer.register(1, q)
	trunk.writer.enqueueWin(1, 4096)
	trunk.writer.enqueueControl(muxEncode(2, muxRST, 0, nil), false)
	trunk.writer.enqueueControl(muxEncode(0, muxUDPDG, 0, []byte{1, 127, 0, 0, 1, 0, 53, 'x'}), true)
	go trunk.writer.run()
	defer trunk.kill()

	var ctrlChunk, dataChunk []byte
	deadline := time.After(5 * time.Second)
	for ctrlChunk == nil || dataChunk == nil {
		select {
		case c := <-s.muxCtrlOut:
			ctrlChunk = append(ctrlChunk, c.data...)
		case c := <-s.muxOut:
			dataChunk = append(dataChunk, c.data...)
		case <-deadline:
			t.Fatalf("writer lanes incomplete: ctrl=%d data=%d", len(ctrlChunk), len(dataChunk))
		}
		// One batch may arrive as one chunk per lane; stop once
		// both lanes delivered and queues are drained.
		if ctrlChunk != nil && dataChunk != nil {
			break
		}
	}
	ctrlFrames, rest, ok := splitMuxFrames(ctrlChunk)
	if !ok || len(rest) != 0 {
		t.Fatalf("ctrl chunk malformed: ok=%v rest=%d", ok, len(rest))
	}
	ctrlTypes := map[byte]bool{}
	for _, f := range ctrlFrames {
		ctrlTypes[f[4]] = true
		if !isMuxCtrlFrame(f) {
			t.Fatalf("data-lane frame %d on ctrl lane", f[4])
		}
	}
	for _, want := range []byte{muxSYNACK, muxWIN, muxRST} {
		if !ctrlTypes[want] {
			t.Fatalf("ctrl lane missing frame type %d: %v", want, ctrlTypes)
		}
	}
	dataFrames, rest, ok := splitMuxFrames(dataChunk)
	if !ok || len(rest) != 0 {
		t.Fatalf("data chunk malformed: ok=%v rest=%d", ok, len(rest))
	}
	dataTypes := map[byte]bool{}
	for _, f := range dataFrames {
		dataTypes[f[4]] = true
	}
	if !dataTypes[muxDATA] || !dataTypes[muxUDPDG] {
		t.Fatalf("data lane missing DATA/UDPDG: %v", dataTypes)
	}
}

// gatherCtrl takes SYNACK/RST/WIN and leaves UDPDG queued.
func TestGatherCtrlLeavesUDPDG(t *testing.T) {
	_, trunk := muxCtrlSession(t)
	q := newOutQueue()
	q.enqueue(outItem{frame: muxEncode(1, muxSYNACK, 0, []byte{0, 16, 0, 0}), synack: true},
		trunk.dead, trunk.dead)
	q.enqueue(outItem{frame: muxEncode(1, muxDATA, 0, []byte("payload")), data: 7},
		trunk.dead, trunk.dead)
	trunk.writer.register(1, q)
	trunk.writer.enqueueWin(1, 4096)
	trunk.writer.enqueueControl(muxEncode(0, muxUDPDG, 0, []byte{1, 127, 0, 0, 1, 0, 53, 'x'}), true)
	trunk.writer.enqueueControl(muxEncode(2, muxRST, 0, nil), false)

	frames := trunk.writer.gatherCtrl()
	types := map[byte]bool{}
	for _, f := range frames {
		types[f.frame[4]] = true
	}
	for _, want := range []byte{muxSYNACK, muxWIN, muxRST} {
		if !types[want] {
			t.Fatalf("gatherCtrl missing %d: %v", want, types)
		}
	}
	if types[muxUDPDG] || types[muxDATA] {
		t.Fatalf("gatherCtrl took data-lane frames: %v", types)
	}
	if got := writerControlTypes(trunk); len(got) != 1 || got[0] != muxUDPDG {
		t.Fatalf("UDPDG not left queued: %v", got)
	}
	// SYNACK consumed from the stream queue; DATA remains.
	head, ok := q.peek()
	if !ok || head.frame[4] != muxDATA {
		t.Fatal("gatherCtrl disturbed stream DATA queue")
	}
}
