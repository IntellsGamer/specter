package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// Bounded custody transfers: the writer takes only what
// its pending room holds, the rest stays parked under
// the queue cap, and parked order is preserved.
func TestBoundedRSTCustody(t *testing.T) {
	tr := &muxTrunk{}
	for sid := uint32(1); sid <= 5; sid++ {
		tr.sendRSTItem(ctrlItem{frame: muxFrame(sid, muxRST, 0, nil)})
	}
	// A duplicate park keeps its original position.
	tr.sendRSTItem(ctrlItem{frame: muxFrame(2, muxRST, 0, nil)})
	got := tr.takePendingRSTs(2)
	if len(got) != 2 ||
		binary.BigEndian.Uint32(got[0].frame[0:4]) != 1 ||
		binary.BigEndian.Uint32(got[1].frame[0:4]) != 2 {
		t.Fatalf("first take = %v, want sids 1,2", got)
	}
	if len(tr.rstPending) != 3 {
		t.Fatalf("parked after bounded take = %d, want 3",
			len(tr.rstPending))
	}
	rest := tr.takePendingRSTs(rstPendingCap)
	if len(rest) != 3 ||
		binary.BigEndian.Uint32(rest[0].frame[0:4]) != 3 {
		t.Fatalf("second take = %v, want sids 3,4,5", rest)
	}
	if len(tr.rstPending) != 0 || len(tr.rstPendingOrder) != 0 {
		t.Fatal("parked RST state not drained")
	}
}

func TestBoundedEssentialRetryCustody(t *testing.T) {
	tr := &muxTrunk{streams: map[uint32]*muxStream{}}
	for sid := uint32(1); sid <= 3; sid++ {
		tr.streams[sid] = &muxStream{id: sid}
	}
	shed := time.Now().Add(-time.Second)
	for sid := uint32(1); sid <= 3; sid++ {
		tr.parkEssentialRetry([]ctrlItem{{
			frame:      muxFrame(sid, muxSYN, 0, nil),
			stream:     tr.streams[sid],
			fromRetry:  true,
			retrySince: shed,
		}})
	}
	got, expired := tr.takeEssentialRetry(1)
	if expired || len(got) != 1 ||
		binary.BigEndian.Uint32(got[0].frame[0:4]) != 1 {
		t.Fatalf("bounded take = %v expired=%v", got, expired)
	}
	if len(tr.essentialRetry) != 2 {
		t.Fatalf("parked after bounded take = %d, want 2",
			len(tr.essentialRetry))
	}
	// A frame past the deadline beyond the take limit
	// still expires the trunk: bounding custody must
	// not hide it.
	for key, item := range tr.essentialRetry {
		item.retrySince = time.Now().
			Add(-essentialRetryDeadline - time.Second)
		tr.essentialRetry[key] = item
	}
	if _, expired := tr.takeEssentialRetry(1); !expired {
		t.Fatal("expired frame beyond take limit not reported")
	}
}

// A retry frame already in writer custody keeps its
// shed time and its deadline.
func TestRetryExpiredInWriterCustody(t *testing.T) {
	now := time.Now()
	items := []ctrlItem{
		{frame: muxFrame(1, muxSYN, 0, nil)},
		{frame: muxFrame(2, muxSYN, 0, nil), fromRetry: true,
			retrySince: now.Add(-time.Second)},
	}
	if retryExpired(items, now) {
		t.Fatal("fresh retry frame reported expired")
	}
	items[1].retrySince = now.
		Add(-essentialRetryDeadline - time.Second)
	if !retryExpired(items, now) {
		t.Fatal("stale retry frame in custody not expired")
	}
}

// A duplicate early datagram must not burn the early
// budget a second time.
func TestEarlyDuplicateDoesNotBurnBudget(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.earlyAccepted = true
	payload := append(make([]byte, udpDataPrefix),
		[]byte("hello")...)
	dg := serverDatagram(u, udpData, 1, payload, true)
	u.handleDatagram(dg)
	u.handleDatagram(dg)
	if u.earlyDgrams != 1 || u.earlyBytes != 5 {
		t.Fatalf("early charge = %d dgrams %d bytes, want 1/5",
			u.earlyDgrams, u.earlyBytes)
	}
}

// Incoming sequence ceilings: a stream seq or control
// counter at the ceiling is rejected with no credit and
// no freshness or dedup state moved.
func TestIncomingSeqCeilingRejected(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.lastRecv = time.Time{}
	payload := append(make([]byte, udpDataPrefix),
		[]byte("hello")...)
	u.handleDatagram(serverDatagram(u, udpData,
		seqCeiling, payload, false))
	if !u.lastRecv.IsZero() || u.maxSeen != 0 ||
		len(u.pending) != 0 {
		t.Fatal("ceiling DATA earned credit or state")
	}
	ack := make([]byte, 24)
	u.handleDatagram(serverDatagram(u, udpAck,
		uint64(udpAck)<<56|ctrlSeqCeiling, ack, false))
	if u.ctrlSeen[udpAck] != 0 || !u.lastRecv.IsZero() {
		t.Fatal("ceiling ACK burned freshness or credit")
	}

	d := testUDPSession(t, modeUDPDgram)
	d.lastRecv = time.Time{}
	delivered := 0
	d.dgHandler = func([]byte) { delivered++ }
	dgPayload := append([]byte{1, 127, 0, 0, 1, 0, 53}, 'x')
	d.handleDatagram(serverDatagram(d, udpUDPDG,
		uint64(udpUDPDG)<<56|ctrlSeqCeiling, dgPayload, false))
	if delivered != 0 || len(d.dgSeen) != 0 ||
		!d.lastRecv.IsZero() {
		t.Fatal("ceiling UDPDG delivered or earned credit")
	}
}

// A malformed UDPDG payload earns no credit and does
// not burn its dedup counter; the same counter with a
// valid address form is still accepted.
func TestMalformedUDPDGNoCredit(t *testing.T) {
	d := testUDPSession(t, modeUDPDgram)
	d.lastRecv = time.Time{}
	var got [][]byte
	d.dgHandler = func(p []byte) {
		got = append(got, append([]byte(nil), p...))
	}
	seq := uint64(udpUDPDG)<<56 | 7
	bad := []byte{9, 1, 2, 3}
	d.handleDatagram(serverDatagram(d, udpUDPDG, seq, bad, false))
	if len(got) != 0 || len(d.dgSeen) != 0 ||
		!d.lastRecv.IsZero() {
		t.Fatal("malformed UDPDG delivered or earned credit")
	}
	good := append([]byte{1, 127, 0, 0, 1, 0, 53}, 'x')
	d.handleDatagram(serverDatagram(d, udpUDPDG, seq, good, false))
	if len(got) != 1 {
		t.Fatalf("valid UDPDG after malformed one: %d delivered",
			len(got))
	}
}

// A wrong-direction session datagram type earns no
// credit.
func TestWrongDirectionNoCredit(t *testing.T) {
	u := testUDPSession(t, modeUDPStream)
	u.lastRecv = time.Time{}
	u.handleDatagram(serverDatagram(u, udpPathResp,
		uint64(udpPathResp)<<56|1, make([]byte, 16), false))
	if !u.lastRecv.IsZero() {
		t.Fatal("path-response datagram earned credit")
	}
}

// Only the stream mode carries a hello target.
func TestHelloTargetModeGuard(t *testing.T) {
	target := []byte{1, 127, 0, 0, 1, 0, 80}
	sid := make([]byte, 16)
	for _, mode := range []byte{modeUDPMux, modeUDPDgram} {
		h, err := makeHello(transportUDP, mode)
		if err != nil {
			t.Fatal(err)
		}
		if dg, err := buildHelloDatagram(h, sid, mode,
			target, nil); err == nil || dg != nil {
			t.Fatalf("mode %d hello with target built", mode)
		}
	}
	h, err := makeHello(transportUDP, modeUDPStream)
	if err != nil {
		t.Fatal(err)
	}
	if dg, err := buildHelloDatagram(h, sid, modeUDPStream,
		target, nil); err != nil || dg == nil {
		t.Fatal("stream hello with target refused")
	}
}

func posixACLRecord(entries [][3]uint32) []byte {
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, 2)
	for _, e := range entries {
		var ent [8]byte
		binary.LittleEndian.PutUint16(ent[0:], uint16(e[0]))
		binary.LittleEndian.PutUint16(ent[2:], uint16(e[1]))
		binary.LittleEndian.PutUint32(ent[4:], e[2])
		buf = append(buf, ent[:]...)
	}
	return buf
}

// A named-user grant to root, the owner or the
// effective user is not beyond the owner; a named
// group grant is, the root group included.
func TestPosixACLNamedUserExemptions(t *testing.T) {
	const owner, euid = 1000, 1001
	for _, ident := range []uint32{0, owner, euid} {
		buf := posixACLRecord([][3]uint32{
			{0x01, 0o6, 0xffffffff},
			{0x02, 0o6, ident},
			{0x04, 0, 0xffffffff},
			{0x10, 0o6, 0xffffffff},
			{0x20, 0, 0xffffffff},
		})
		if posixACLGrantsFor(buf, 0o6, owner, euid) {
			t.Fatalf("named-user grant to %d counted broad",
				ident)
		}
	}
	other := posixACLRecord([][3]uint32{
		{0x01, 0o6, 0xffffffff},
		{0x02, 0o4, 1002},
		{0x04, 0, 0xffffffff},
		{0x10, 0o4, 0xffffffff},
		{0x20, 0, 0xffffffff},
	})
	if !posixACLGrantsFor(other, 0o4, owner, euid) {
		t.Fatal("named-user grant to another user not broad")
	}
	rootGroup := posixACLRecord([][3]uint32{
		{0x01, 0o6, 0xffffffff},
		{0x04, 0, 0xffffffff},
		{0x08, 0o4, 0},
		{0x10, 0o4, 0xffffffff},
		{0x20, 0, 0xffffffff},
	})
	if !posixACLGrantsFor(rootGroup, 0o4, owner, euid) {
		t.Fatal("named-group grant to root group not broad")
	}
}

// A Darwin permit entry for root or for the effective
// user is not beyond the owner.
func TestDarwinACLRootSelfExemptions(t *testing.T) {
	record := func(trustee []byte) []byte {
		buf := make([]byte, 44+24)
		binary.LittleEndian.PutUint32(buf[0:4], 0x012cc16d)
		// Owner GUID: a third principal.
		copy(buf[4:20], darwinGeneratedGUID(1000))
		binary.LittleEndian.PutUint32(buf[36:40], 1)
		ace := buf[44:]
		copy(ace[0:16], trustee)
		binary.LittleEndian.PutUint32(ace[16:20], 1) // permit
		binary.LittleEndian.PutUint32(ace[20:24], 1<<1)
		return buf
	}
	self := darwinGeneratedGUID(1001)
	if darwinACLGrantsFor(record(darwinRootGUID),
		0o4, false, false, self) {
		t.Fatal("root permit entry counted broad")
	}
	if darwinACLGrantsFor(record(self),
		0o4, false, false, self) {
		t.Fatal("self permit entry counted broad")
	}
	// A network account's GUID is its directory GUID,
	// not the generated form of its uid: a permit entry
	// naming that GUID is a grant to the account itself
	// when the resolved self GUID is passed in.
	networkSelf := []byte{
		0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	}
	if darwinACLGrantsFor(record(networkSelf),
		0o4, false, false, networkSelf) {
		t.Fatal("network-account self permit entry counted broad")
	}
	if !darwinACLGrantsFor(record(networkSelf),
		0o4, false, false, self) {
		t.Fatal("network-account permit entry cleared by generated GUID")
	}
	if !darwinACLGrantsFor(record(darwinGeneratedGUID(1002)),
		0o4, false, false, self) {
		t.Fatal("other permit entry not broad")
	}
}
