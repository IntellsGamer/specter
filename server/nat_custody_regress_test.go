package main

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// custodyBucket is a bucket whose refill is too slow
// to move balances during a test.
func custodyBucket() *tokenBucket {
	return &tokenBucket{tokens: 1e6, last: time.Now(),
		rate: 1, burst: 2e6}
}

// balanceNear reports whether the bucket balance is
// within refill noise of want.
func balanceNear(b *tokenBucket, want float64) bool {
	got := regressBalance(b)
	return got > want-5 && got < want+5
}

// custodyCharge takes n from the bucket and returns a
// charge whose commit is observable.
func custodyCharge(t *testing.T, b *tokenBucket,
	n int, committed *atomic.Bool) *natCharge {
	t.Helper()
	c := regressCharge(t, b, n)
	c.queuedAt = time.Now()
	c.onCommit = func(time.Time) { committed.Store(true) }
	return c
}

func custodyWriter() (*muxTrunk, *muxWriter) {
	trunk := &muxTrunk{dead: make(chan struct{}),
		streams: map[uint32]*muxStream{},
		pending: map[uint32]*muxPending{}}
	w := &muxWriter{
		trunk: trunk, winPending: map[uint32]uint32{},
		queues:        map[uint32]*outQueue{},
		wake:          make(chan struct{}, 1),
		deficits:      map[uint32]int{},
		synackPending: map[uint32]bool{},
	}
	trunk.writer = w
	return trunk, w
}

func dgFrame(payload string) []byte {
	return muxEncode(0, muxUDPDG, 0,
		append([]byte{1, 192, 0, 2, 1, 0, 53},
			payload...))
}

func lengthPrefixed(frame []byte) []byte {
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(frame)))
	return append(lb[:], frame...)
}

// A reply gathered into a writer batch and then held
// past the queue-age bound drops at emission
// revalidation with its charge refunded and no
// destination refresh: gather settled nothing.
func TestNATReplyAgedAfterGather(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	_, w := custodyWriter()
	if !w.enqueueControlCustody(dgFrame("reply"), charge) {
		t.Fatal("enqueue failed")
	}
	items := w.gather()
	if len(items) != 1 {
		t.Fatalf("gathered %d items, want 1", len(items))
	}
	if committed.Load() ||
		!balanceNear(bucket, before-100) {
		t.Fatal("gather settled the charge")
	}
	charge.queuedAt = time.Now().
		Add(-natQueueMaxAge - time.Second)
	if kept := w.revalidateFrames(items); len(kept) != 0 {
		t.Fatal("aged reply kept at emission")
	}
	if committed.Load() {
		t.Fatal("aged reply refreshed its destination")
	}
	if got := regressBalance(bucket); !balanceNear(bucket, before) {
		t.Fatalf("aged reply refund balance = %v, want %v",
			got, before)
	}
}

// A reply held in a pending writer chunk behind the
// actor feed gate drops aged at chunk revalidation,
// refunded exactly once, instead of emitting stale
// when the gate opens.
func TestNATReplyAgedPendingChunk(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	charge.queuedAt = time.Now().
		Add(-natQueueMaxAge - time.Second)
	_, w := custodyWriter()
	chunk := muxCtrlChunk{
		data:    lengthPrefixed(dgFrame("reply")),
		ids:     []essentialIdentity{{}},
		charges: []*natCharge{charge},
	}
	kept := w.revalidateChunk(chunk)
	if len(kept.data) != 0 {
		t.Fatal("aged pending reply kept")
	}
	charge.refund()
	if committed.Load() ||
		!balanceNear(bucket, before) {
		t.Fatal("aged pending reply not refunded once")
	}
}

// A reply appended to the session send buffer drops
// aged at packetization splice, refunded with no
// refresh; a fresh reply commits at its first
// successful wire send, not at packetization. An
// already-aged reply drops at actor append instead
// of entering the buffer.
func TestNATReplySegmentCustody(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	s := &udpSession{}
	s.appendMuxChunk(muxCtrlChunk{
		data:    lengthPrefixed(dgFrame("reply")),
		ids:     []essentialIdentity{{}},
		charges: []*natCharge{charge},
	})
	if len(s.sendBuf) == 0 || committed.Load() {
		t.Fatal("append settled or lost the reply")
	}
	charge.queuedAt = time.Now().
		Add(-natQueueMaxAge - time.Second)
	if !s.dropStaleSendSegments(len(s.sendBuf)) {
		t.Fatal("aged segment not spliced")
	}
	if len(s.sendBuf) != 0 || committed.Load() ||
		!balanceNear(bucket, before) {
		t.Fatal("aged segment emitted or not refunded")
	}

	charge = custodyCharge(t, bucket, 100, &committed)
	s.appendMuxChunk(muxCtrlChunk{
		data:    lengthPrefixed(dgFrame("fresh")),
		ids:     []essentialIdentity{{}},
		charges: []*natCharge{charge},
	})
	charges := s.consumeSendSegments(5)
	if committed.Load() || len(charges) != 1 {
		t.Fatal("packetization settled the charge")
	}
	pkt := &udpPkt{charges: charges}
	s.markSent(pkt, time.Now())
	if !committed.Load() {
		t.Fatal("wire send did not commit the charge")
	}
	if got := regressBalance(bucket); !balanceNear(bucket, before-100) {
		t.Fatalf("committed charge refunded: balance %v",
			got)
	}

	var committed2 atomic.Bool
	aged := custodyCharge(t, bucket, 100, &committed2)
	aged.queuedAt = time.Now().
		Add(-natQueueMaxAge - time.Second)
	s2 := &udpSession{}
	s2.appendMuxChunk(muxCtrlChunk{
		data:    lengthPrefixed(dgFrame("aged")),
		ids:     []essentialIdentity{{}},
		charges: []*natCharge{aged},
	})
	if len(s2.sendBuf) != 0 || committed2.Load() ||
		!balanceNear(bucket, before-100) {
		t.Fatalf("aged reply entered the send buffer: "+
			"buf=%d committed=%v balance=%v want %v",
			len(s2.sendBuf), committed2.Load(),
			regressBalance(bucket), before-100)
	}
}

// Carrier death with a reply held in the writer's
// pending data batch refunds its charge exactly once
// and refreshes nothing.
func TestNATReplyCarrierKillPending(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	s, trunk := muxCtrlSession(t)
	_ = s
	// No actor receives: the batch stays pending.
	trunk.udpOut = make(chan muxCtrlChunk)
	if !trunk.writer.enqueueControlCustody(
		dgFrame("reply"), charge) {
		t.Fatal("enqueue failed")
	}
	go trunk.writer.run()
	time.Sleep(150 * time.Millisecond)
	if committed.Load() ||
		!balanceNear(bucket, before-100) {
		t.Fatal("pending reply settled before carrier death")
	}
	trunk.kill()
	deadline := time.Now().Add(5 * time.Second)
	for !balanceNear(bucket, before) &&
		time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !balanceNear(bucket, before) || committed.Load() {
		t.Fatal("carrier kill did not refund the pending reply")
	}
}

// On the TCP carrier an aged reply drops in the
// writer with refund and no wire bytes, and a fresh
// reply commits at the write.
func TestNATReplyTCPWriterCustody(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	charge.queuedAt = time.Now().
		Add(-natQueueMaxAge - time.Second)
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] =
		wireVer, transportTCP, modeMux
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, nil,
		make([]byte, 32))
	client, server := net.Pipe()
	defer server.Close()
	trunk, w := custodyWriter()
	trunk.conn = client
	trunk.sk = sk
	w.rec = newRecordWriter(sk, &sk.s2c, muxRecordMaxData)
	if !w.enqueueControlCustody(dgFrame("aged"), charge) {
		t.Fatal("enqueue failed")
	}
	go w.run()
	defer trunk.kill()
	deadline := time.Now().Add(5 * time.Second)
	for !balanceNear(bucket, before) &&
		time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !balanceNear(bucket, before) || committed.Load() {
		t.Fatal("aged TCP reply not refunded without refresh")
	}
	_ = server.SetReadDeadline(
		time.Now().Add(150 * time.Millisecond))
	if n, err := server.Read(make([]byte, 4096)); err == nil {
		t.Fatalf("aged TCP reply wrote %d bytes", n)
	}

	var committed2 atomic.Bool
	fresh := custodyCharge(t, bucket, 100, &committed2)
	if !w.enqueueControlCustody(dgFrame("fresh"), fresh) {
		t.Fatal("fresh enqueue failed")
	}
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := server.Read(make([]byte, 4096)); err != nil ||
		n == 0 {
		t.Fatalf("fresh TCP reply write: n=%d err=%v", n, err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for !committed2.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !committed2.Load() ||
		!balanceNear(bucket, before-100) {
		t.Fatal("fresh TCP reply did not commit at write")
	}
}

// A single-mode reply that ages past the bound while
// blocked behind the write mutex drops with refund
// and no refresh once the mutex frees; a fresh reply
// commits at its write.
func TestNATReplySingleBlockedAged(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	charge.queuedAt = time.Now().
		Add(-natQueueMaxAge + 300*time.Millisecond)
	psk := make([]byte, 32)
	helloC := make([]byte, 79)
	helloC[0], helloC[1], helloC[2] =
		wireVer, transportTCP, modeSingle
	_, ephS := genEphemeral()
	sk := deriveKeys(psk, helloC, ephS, nil,
		make([]byte, 32))
	client, server := net.Pipe()
	defer server.Close()
	s := &singleSession{
		conn: client, sk: sk,
		wrec: newRecordWriter(sk, &sk.s2c, 16384),
		done: make(chan struct{}),
	}
	data := append([]byte{1, 192, 0, 2, 1, 0, 53},
		"reply"...)
	s.wmu.Lock()
	done := make(chan bool, 1)
	go func() { done <- s.sendRecordCharged(data, charge) }()
	time.Sleep(500 * time.Millisecond)
	s.wmu.Unlock()
	if !<-done {
		t.Fatal("charged send did not take custody")
	}
	if committed.Load() ||
		!balanceNear(bucket, before) {
		t.Fatal("blocked aged reply not refunded " +
			"without refresh")
	}
	_ = server.SetReadDeadline(
		time.Now().Add(150 * time.Millisecond))
	if n, err := server.Read(make([]byte, 4096)); err == nil {
		t.Fatalf("blocked aged reply wrote %d bytes", n)
	}

	var committed2 atomic.Bool
	fresh := custodyCharge(t, bucket, 100, &committed2)
	go s.sendRecordCharged(data, fresh)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := server.Read(make([]byte, 4096)); err != nil ||
		n == 0 {
		t.Fatalf("fresh single reply write: n=%d err=%v",
			n, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !committed2.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !committed2.Load() ||
		!balanceNear(bucket, before-100) {
		t.Fatal("fresh single reply did not commit at write")
	}
}
