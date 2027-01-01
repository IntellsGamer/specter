package main

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func statValue(key string) uint64 {
	statsMu.Lock()
	defer statsMu.Unlock()
	return stats[key]
}

// decryptServerRecords opens captured records at
// consecutive sequence numbers starting at firstSeq,
// proving which sequence each record consumed.
func decryptServerRecords(t *testing.T, sk *sessionKeys,
	wire []byte, firstSeq uint64) [][]byte {
	t.Helper()
	var out [][]byte
	seq := firstSeq
	for len(wire) > 0 {
		if len(wire) < 2 {
			t.Fatalf("trailing %d wire bytes", len(wire))
		}
		n := int(binary.BigEndian.Uint16(wire[:2]))
		if len(wire) < 2+n {
			t.Fatalf("record of %d bytes truncated at %d",
				n, len(wire)-2)
		}
		body := append([]byte{}, wire[2:2+n]...)
		pt, err := sk.s2c.aead.Open(body[:0],
			nonceFor(&sk.s2c, seq), body, sk.ad(1, 0, seq))
		if err != nil {
			t.Fatalf("record at seq %d does not open: %v",
				seq, err)
		}
		dlen := int(binary.BigEndian.Uint16(pt[1:3]))
		out = append(out, append([]byte{}, pt[3:3+dlen]...))
		wire = wire[2+n:]
		seq++
	}
	return out
}

// An omitted record consumes no sequence number: an
// oversize omission counts as an oversize drop and
// the next live record seals at the same sequence,
// while a retired-key omission counts nothing and
// every later append stays omitted.
func TestAppendRecordOKOmissionSeqAndStat(t *testing.T) {
	sk := testSessionKeys()
	w := newRecordWriter(sk, &sk.s2c, 64)
	statBefore := statValue("record_oversize_drop")

	wire, ok := w.appendRecordOK(nil, recData, []byte("a"))
	if !ok || w.seq != 1 {
		t.Fatalf("first record ok=%v seq=%d", ok, w.seq)
	}
	if got := decryptServerRecords(t, sk, wire, 0); len(got) != 1 ||
		string(got[0]) != "a" {
		t.Fatalf("first record payload %q", got)
	}

	out, ok := w.appendRecordOK(wire, recData, make([]byte, 65))
	if ok || len(out) != len(wire) || w.seq != 1 {
		t.Fatalf("oversize omission ok=%v len=%d seq=%d",
			ok, len(out), w.seq)
	}
	if got := statValue("record_oversize_drop"); got != statBefore+1 {
		t.Fatalf("oversize stat = %d, want %d", got, statBefore+1)
	}

	wire2, ok := w.appendRecordOK(nil, recData, []byte("b"))
	if !ok || w.seq != 2 {
		t.Fatalf("record after omission ok=%v seq=%d", ok, w.seq)
	}
	if got := decryptServerRecords(t, sk, wire2, 1); len(got) != 1 ||
		string(got[0]) != "b" {
		t.Fatalf("record after omission payload %q, "+
			"want it sealed at seq 1", got)
	}

	sk.s2c.zeroize()
	for i := 0; i < 3; i++ {
		out, ok = w.appendRecordOK(wire2, recData, []byte("c"))
		if ok || len(out) != len(wire2) || w.seq != 2 || w.exhausted {
			t.Fatalf("retired omission %d ok=%v len=%d seq=%d "+
				"exhausted=%v", i, ok, len(out), w.seq, w.exhausted)
		}
	}
	if got := statValue("record_oversize_drop"); got != statBefore+1 {
		t.Fatalf("retired omission inflated oversize stat: %d, "+
			"want %d", got, statBefore+1)
	}

	// At the sequence ceiling the record omits as
	// exhausted, again consuming nothing and counting
	// no oversize drop.
	sk2 := testSessionKeys()
	w2 := newRecordWriter(sk2, &sk2.s2c, 64)
	w2.seq = seqCeiling - 1
	if _, ok := w2.appendRecordOK(nil, recData, []byte("last")); !ok ||
		w2.seq != seqCeiling || w2.exhausted {
		t.Fatalf("record below ceiling ok=%v seq=%d exhausted=%v",
			ok, w2.seq, w2.exhausted)
	}
	if out, ok := w2.appendRecordOK(nil, recData, []byte("never")); ok ||
		len(out) != 0 || w2.seq != seqCeiling || !w2.exhausted {
		t.Fatalf("ceiling omission ok=%v len=%d seq=%d exhausted=%v",
			ok, len(out), w2.seq, w2.exhausted)
	}
	if got := statValue("record_oversize_drop"); got != statBefore+1 {
		t.Fatalf("ceiling omission inflated oversize stat: %d", got)
	}
}

// Retiring the key while appends are in flight never
// reopens admission and never reuses a sequence: the
// written records take consecutive sequences and
// every append after the first omission omits.
func TestAppendRecordOKRetiredRaceNoReuse(t *testing.T) {
	sk := testSessionKeys()
	w := newRecordWriter(sk, &sk.s2c, 64)
	statBefore := statValue("record_oversize_drop")
	var mu sync.Mutex
	var writtenSeqs []uint64
	var results []bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			mu.Lock()
			seq := w.seq
			_, ok := w.appendRecordOK(nil, recData, []byte("x"))
			results = append(results, ok)
			if ok {
				writtenSeqs = append(writtenSeqs, seq)
			}
			mu.Unlock()
			time.Sleep(100 * time.Microsecond)
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(writtenSeqs)
		mu.Unlock()
		if n >= 10 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	sk.s2c.zeroize()
	<-done
	if len(writtenSeqs) == 0 || len(writtenSeqs) >= 200 {
		t.Fatalf("written %d of 200, want a partial run",
			len(writtenSeqs))
	}
	for i, seq := range writtenSeqs {
		if seq != uint64(i) {
			t.Fatalf("written seq %d at position %d, want "+
				"consecutive from 0 with no reuse", seq, i)
		}
	}
	omitted := false
	for i, ok := range results {
		if !ok {
			omitted = true
		} else if omitted {
			t.Fatalf("append %d wrote after an omission: "+
				"retired key reopened admission", i)
		}
	}
	if w.seq != uint64(len(writtenSeqs)) {
		t.Fatalf("seq = %d, want %d written records",
			w.seq, len(writtenSeqs))
	}
	if got := statValue("record_oversize_drop"); got != statBefore {
		t.Fatalf("retired race inflated oversize stat: %d, want %d",
			got, statBefore)
	}
}

// captureWriteConn records written bytes and can fail
// the write after a chosen byte count.
type captureWriteConn struct {
	net.Conn
	mu     sync.Mutex
	buf    []byte
	failAt int // negative: write succeeds
}

func (c *captureWriteConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failAt >= 0 {
		n := c.failAt
		if n > len(b) {
			n = len(b)
		}
		c.buf = append(c.buf, b[:n]...)
		return n, errors.New("write failed")
	}
	c.buf = append(c.buf, b...)
	return len(b), nil
}

func (c *captureWriteConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte{}, c.buf...)
}

type frameProbe struct {
	charge    *natCharge
	committed atomic.Bool
	sent      atomic.Int32
}

// probeFrames builds stream frames of the given
// payload sizes, each carrying a 100-unit charge and
// a completion callback, payloads tagged by index.
func probeFrames(t *testing.T, bucket *tokenBucket,
	sizes ...int) ([]outItem, []*frameProbe) {
	t.Helper()
	var items []outItem
	var probes []*frameProbe
	for i, size := range sizes {
		p := &frameProbe{}
		p.charge = custodyCharge(t, bucket, 100, &p.committed)
		payload := make([]byte, size)
		for j := range payload {
			payload[j] = byte(i + 1)
		}
		items = append(items, outItem{
			frame:  muxEncode(1, muxDATA, 0, payload),
			data:   size,
			charge: p.charge,
			onSent: func() { p.sent.Add(1) },
		})
		probes = append(probes, p)
	}
	return items, probes
}

// runMuxRecordBatch drives one writer batch of the
// given frames over a capture connection and waits
// for every charge to settle.
func runMuxRecordBatch(t *testing.T, maxData int, seq uint64,
	conn *captureWriteConn, items []outItem,
	probes []*frameProbe) (*muxTrunk, *muxWriter, *sessionKeys) {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	conn.Conn = client
	trunk, w := custodyWriter()
	sk := testSessionKeys()
	trunk.conn = conn
	trunk.sk = sk
	w.rec = newRecordWriter(sk, &sk.s2c, maxData)
	w.rec.seq = seq
	q := newOutQueue()
	for _, item := range items {
		q.enqueue(item, trunk.dead, trunk.dead)
	}
	if !w.register(1, q) {
		t.Fatal("register failed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run()
	}()
	t.Cleanup(func() {
		trunk.kill()
		<-done
		q.drain()
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		settled := true
		for _, p := range probes {
			if !p.charge.settled.Load() {
				settled = false
			}
		}
		if settled {
			return trunk, w, sk
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("charges never settled")
	return nil, nil, nil
}

// In a successful mux batch, written records commit
// their charges and fire completion while omitted
// records interleaved between them refund and fire
// nothing, and the written records take consecutive
// sequences with none consumed by the omissions.
func TestMuxWriterRecordOmissionSuccess(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	statBefore := statValue("record_oversize_drop")
	// Frame length 108 seals whole at maxData 108;
	// frame length 208 omits as oversize.
	items, probes := probeFrames(t, bucket, 100, 200, 100, 200, 100)
	conn := &captureWriteConn{failAt: -1}
	_, w, sk := runMuxRecordBatch(t, 108, 0, conn, items, probes)
	// Completion fires after the commit loop.
	deadline := time.Now().Add(5 * time.Second)
	for probes[4].sent.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	for i, p := range probes {
		written := i%2 == 0
		if p.committed.Load() != written {
			t.Fatalf("frame %d committed=%v, want %v",
				i, p.committed.Load(), written)
		}
		wantSent := int32(0)
		if written {
			wantSent = 1
		}
		if p.sent.Load() != wantSent {
			t.Fatalf("frame %d onSent=%d, want %d",
				i, p.sent.Load(), wantSent)
		}
	}
	if !balanceNear(bucket, before-300) {
		t.Fatalf("balance = %v, want %v (three commits, "+
			"two refunds)", regressBalance(bucket), before-300)
	}
	if w.rec.seq != 3 {
		t.Fatalf("record seq = %d, want 3 written records", w.rec.seq)
	}
	records := decryptServerRecords(t, sk, conn.bytes(), 0)
	if len(records) != 3 {
		t.Fatalf("wire holds %d records, want 3", len(records))
	}
	for i, rec := range records {
		if len(rec) != 108 || rec[8] != byte(2*i+1) {
			t.Fatalf("record %d is not frame %d", i, 2*i)
		}
	}
	if got := statValue("record_oversize_drop"); got != statBefore+2 {
		t.Fatalf("oversize stat = %d, want %d", got, statBefore+2)
	}
}

// A partial mux write settles each interleaved frame
// by where the write stopped: records written whole
// commit with refresh, the record stopped inside
// settles without refresh or refund, records past it
// and omitted records refund, and no completion
// fires on the error path.
func TestMuxWriterRecordPartialWriteBoundaries(t *testing.T) {
	// Written records are 129 bytes each (108 frame,
	// full record, no padding) at offsets 0, 129, 258.
	for _, failAt := range []int{0, 1, 128, 129, 130, 257, 258, 386, 387} {
		bucket := custodyBucket()
		before := regressBalance(bucket)
		items, probes := probeFrames(t, bucket, 100, 200, 100, 200, 100)
		conn := &captureWriteConn{failAt: failAt}
		runMuxRecordBatch(t, 108, 0, conn, items, probes)
		kept := 0 // charges settled without refund
		for i, p := range probes {
			if p.sent.Load() != 0 {
				t.Fatalf("failAt %d frame %d onSent fired "+
					"on the error path", failAt, i)
			}
			if i%2 == 1 {
				if p.committed.Load() {
					t.Fatalf("failAt %d omitted frame %d "+
						"committed", failAt, i)
				}
				continue
			}
			start := 129 * (i / 2)
			end := start + 129
			switch {
			case end <= failAt:
				if !p.committed.Load() {
					t.Fatalf("failAt %d frame %d written "+
						"whole but not committed", failAt, i)
				}
				kept++
			case start < failAt:
				if p.committed.Load() {
					t.Fatalf("failAt %d frame %d partial "+
						"but refreshed", failAt, i)
				}
				kept++
			default:
				if p.committed.Load() {
					t.Fatalf("failAt %d frame %d unwritten "+
						"but committed", failAt, i)
				}
			}
		}
		want := before - float64(100*kept)
		if !balanceNear(bucket, want) {
			t.Fatalf("failAt %d balance = %v, want %v",
				failAt, regressBalance(bucket), want)
		}
	}
}

// A batch that reaches the sequence ceiling refunds
// every charge in it, including the record that
// sealed below the ceiling, writes nothing, and
// fires no completion.
func TestMuxWriterSeqCeilingBatchRefunds(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	items, probes := probeFrames(t, bucket, 10, 10, 10)
	conn := &captureWriteConn{failAt: -1}
	_, w, _ := runMuxRecordBatch(t, 108, seqCeiling-1, conn, items, probes)
	if w.rec.seq != seqCeiling || !w.rec.exhausted {
		t.Fatalf("seq = %d exhausted=%v at ceiling batch",
			w.rec.seq, w.rec.exhausted)
	}
	if len(conn.bytes()) != 0 {
		t.Fatalf("ceiling batch wrote %d bytes", len(conn.bytes()))
	}
	for i, p := range probes {
		if p.committed.Load() || p.sent.Load() != 0 {
			t.Fatalf("frame %d committed=%v sent=%d at ceiling",
				i, p.committed.Load(), p.sent.Load())
		}
	}
	if !balanceNear(bucket, before) {
		t.Fatalf("balance = %v, want all refunded %v",
			regressBalance(bucket), before)
	}
}

// A retired key omits the whole mux batch: charges
// refund, no completion fires, no sequence is
// consumed, and the oversize count does not move.
func TestMuxWriterRetiredKeyRefundsNoOnSent(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	statBefore := statValue("record_oversize_drop")
	items, probes := probeFrames(t, bucket, 10, 10, 10)
	conn := &captureWriteConn{failAt: -1}
	client, server := net.Pipe()
	defer server.Close()
	conn.Conn = client
	trunk, w := custodyWriter()
	sk := testSessionKeys()
	trunk.conn = conn
	trunk.sk = sk
	w.rec = newRecordWriter(sk, &sk.s2c, 108)
	sk.s2c.zeroize()
	q := newOutQueue()
	for _, item := range items {
		q.enqueue(item, trunk.dead, trunk.dead)
	}
	w.register(1, q)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run()
	}()
	defer func() {
		trunk.kill()
		<-done
		q.drain()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		settled := true
		for _, p := range probes {
			if !p.charge.settled.Load() {
				settled = false
			}
		}
		if settled {
			break
		}
		time.Sleep(time.Millisecond)
	}
	for i, p := range probes {
		if !p.charge.settled.Load() || p.committed.Load() ||
			p.sent.Load() != 0 {
			t.Fatalf("frame %d settled=%v committed=%v sent=%d",
				i, p.charge.settled.Load(), p.committed.Load(),
				p.sent.Load())
		}
	}
	if len(conn.bytes()) != 0 || w.rec.seq != 0 {
		t.Fatalf("retired batch wrote %d bytes at seq %d",
			len(conn.bytes()), w.rec.seq)
	}
	if !balanceNear(bucket, before) {
		t.Fatalf("balance = %v, want all refunded %v",
			regressBalance(bucket), before)
	}
	if got := statValue("record_oversize_drop"); got != statBefore {
		t.Fatalf("retired batch inflated oversize stat: %d, want %d",
			got, statBefore)
	}
}

// The single-stream charged path refunds on every
// omission shape and commits only at the wire:
// retired and oversize records write nothing, the
// ceiling refunds, and partial writes settle by how
// much of the record reached the wire.
func TestSingleChargedRecordOmissionPaths(t *testing.T) {
	data := append([]byte{1, 192, 0, 2, 1, 0, 53}, "reply"...)
	newSingle := func(maxData int, conn *captureWriteConn) (
		*singleSession, *sessionKeys) {
		client, server := net.Pipe()
		t.Cleanup(func() { server.Close() })
		conn.Conn = client
		sk := testSessionKeys()
		return &singleSession{
			conn: conn, sk: sk,
			wrec: newRecordWriter(sk, &sk.s2c, maxData),
			done: make(chan struct{}),
		}, sk
	}

	// Retired key: custody is taken, the charge
	// refunds, nothing writes, and a second reply
	// meets the same closed admission.
	bucket := custodyBucket()
	before := regressBalance(bucket)
	statBefore := statValue("record_oversize_drop")
	conn := &captureWriteConn{failAt: -1}
	s, sk := newSingle(16384, conn)
	sk.s2c.zeroize()
	for i := 0; i < 2; i++ {
		var committed atomic.Bool
		charge := custodyCharge(t, bucket, 100, &committed)
		if !s.sendRecordCharged(data, charge) {
			t.Fatal("charged send did not take custody")
		}
		if committed.Load() || !balanceNear(bucket, before) {
			t.Fatal("retired single reply not refunded cleanly")
		}
	}
	if len(conn.bytes()) != 0 || s.wrec.seq != 0 {
		t.Fatalf("retired single wrote %d bytes at seq %d",
			len(conn.bytes()), s.wrec.seq)
	}
	if got := statValue("record_oversize_drop"); got != statBefore {
		t.Fatalf("retired single inflated oversize stat: %d", got)
	}

	// Oversize omission refunds and consumes no
	// sequence; the next live reply seals at seq 0.
	bucket = custodyBucket()
	before = regressBalance(bucket)
	conn = &captureWriteConn{failAt: -1}
	s, sk = newSingle(len(data), conn)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	if !s.sendRecordCharged(append(append([]byte{}, data...), 0),
		charge) {
		t.Fatal("oversize charged send did not take custody")
	}
	if committed.Load() || !balanceNear(bucket, before) ||
		s.wrec.seq != 0 {
		t.Fatal("oversize single reply not refunded cleanly")
	}
	if got := statValue("record_oversize_drop"); got != statBefore+1 {
		t.Fatalf("oversize stat = %d, want %d", got, statBefore+1)
	}
	charge = custodyCharge(t, bucket, 100, &committed)
	if !s.sendRecordCharged(data, charge) || !committed.Load() {
		t.Fatal("live single reply after omission did not commit")
	}
	if records := decryptServerRecords(t, sk, conn.bytes(), 0); len(records) != 1 ||
		string(records[0]) != string(data) {
		t.Fatalf("live single record %q, want seq 0 payload", records)
	}

	// Sequence ceiling: the charged reply refunds
	// and nothing writes.
	bucket = custodyBucket()
	before = regressBalance(bucket)
	conn = &captureWriteConn{failAt: -1}
	s, _ = newSingle(16384, conn)
	s.wrec.seq = seqCeiling
	committed.Store(false)
	charge = custodyCharge(t, bucket, 100, &committed)
	if !s.sendRecordCharged(data, charge) {
		t.Fatal("ceiling charged send did not take custody")
	}
	if committed.Load() || !balanceNear(bucket, before) ||
		len(conn.bytes()) != 0 || !s.wrec.exhausted {
		t.Fatal("ceiling single reply not refunded cleanly")
	}

	// Partial-write boundaries on a full record of
	// 21+len(data) bytes: nothing written refunds, a
	// partial record settles without refresh, and a
	// record written whole before the error commits.
	recordLen := 21 + len(data)
	for _, tc := range []struct {
		failAt        int
		wantCommitted bool
		wantKept      bool
	}{
		{0, false, false},
		{1, false, true},
		{recordLen - 1, false, true},
		{recordLen, true, true},
	} {
		bucket = custodyBucket()
		before = regressBalance(bucket)
		conn = &captureWriteConn{failAt: tc.failAt}
		s, _ = newSingle(len(data), conn)
		committed.Store(false)
		charge = custodyCharge(t, bucket, 100, &committed)
		s.sendRecordCharged(data, charge)
		if committed.Load() != tc.wantCommitted {
			t.Fatalf("failAt %d committed=%v, want %v",
				tc.failAt, committed.Load(), tc.wantCommitted)
		}
		want := before
		if tc.wantKept {
			want = before - 100
		}
		if !balanceNear(bucket, want) {
			t.Fatalf("failAt %d balance = %v, want %v",
				tc.failAt, regressBalance(bucket), want)
		}
	}
}

// Racing commit, incomplete commit, and refund on
// one charge settle it exactly once: the bucket is
// either refunded or kept, never both, and the
// refresh callback fires at most once.
func TestNatChargeSettleOnceRace(t *testing.T) {
	for iter := 0; iter < 200; iter++ {
		bucket := custodyBucket()
		before := regressBalance(bucket)
		var refreshes atomic.Int32
		charge := regressCharge(t, bucket, 100)
		charge.queuedAt = time.Now()
		charge.onCommit = func(time.Time) { refreshes.Add(1) }
		var wg sync.WaitGroup
		for _, settle := range []func(){
			charge.commit, charge.commitIncomplete,
			charge.refund, charge.refund, charge.commit,
		} {
			wg.Add(1)
			go func(settle func()) {
				defer wg.Done()
				settle()
			}(settle)
		}
		wg.Wait()
		balance := regressBalance(bucket)
		if !balanceNear(bucket, before) &&
			!balanceNear(bucket, before-100) {
			t.Fatalf("iter %d balance = %v, want %v or %v",
				iter, balance, before, before-100)
		}
		if refreshes.Load() > 1 {
			t.Fatalf("iter %d refresh fired %d times",
				iter, refreshes.Load())
		}
		if refreshes.Load() == 1 && !balanceNear(bucket, before-100) {
			t.Fatalf("iter %d refreshed but refunded", iter)
		}
		// Settled is settled: later calls change nothing.
		charge.refund()
		charge.commit()
		if regressBalance(bucket) != balance ||
			refreshes.Load() > 1 {
			t.Fatalf("iter %d settled charge moved again", iter)
		}
	}
}

// The UDP analogues refund the same way: a retired
// key seals nothing, a chunk queued after FIN
// refunds its charges, and an aged reply spliced at
// revalidation refunds while a fresh one keeps its
// charge in custody.
func TestUDPChargeRefundAnalogues(t *testing.T) {
	s, conn := testUDPSession(t)
	defer conn.Close()
	if wire := s.sealDatagram(&s.sk.s2c, udpUDPDG,
		uint64(udpUDPDG)<<56|1, []byte("reply")); len(wire) == 0 {
		t.Fatal("live key sealed nothing")
	}
	s.sk.s2c.zeroize()
	if wire := s.sealDatagram(&s.sk.s2c, udpUDPDG,
		uint64(udpUDPDG)<<56|2, []byte("reply")); wire != nil {
		t.Fatal("retired key sealed a datagram")
	}

	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	finSession := &udpSession{finSent: true}
	finSession.queueMuxCtrlChunk(muxCtrlChunk{
		data:    lengthPrefixed(dgFrame("reply")),
		ids:     []essentialIdentity{{}},
		charges: []*natCharge{charge},
	})
	if committed.Load() || !balanceNear(bucket, before) {
		t.Fatal("after-FIN chunk did not refund its charge")
	}

	aged := custodyCharge(t, bucket, 100, &committed)
	aged.queuedAt = time.Now().Add(-natQueueMaxAge - time.Second)
	kept, _, keptCharges := (&udpSession{}).
		revalidateCtrlPayloadCharges(
			lengthPrefixed(dgFrame("aged")),
			[]essentialIdentity{{}}, []*natCharge{aged})
	if len(kept) != 0 || len(keptCharges) != 0 ||
		committed.Load() || !balanceNear(bucket, before) {
		t.Fatal("aged UDP reply not refunded at revalidation")
	}

	fresh := custodyCharge(t, bucket, 100, &committed)
	kept, _, keptCharges = (&udpSession{}).
		revalidateCtrlPayloadCharges(
			lengthPrefixed(dgFrame("fresh")),
			[]essentialIdentity{{}}, []*natCharge{fresh})
	if len(kept) == 0 || len(keptCharges) != 1 ||
		keptCharges[0] != fresh || committed.Load() ||
		!balanceNear(bucket, before-100) {
		t.Fatal("fresh UDP reply lost its charge custody")
	}
	fresh.refund()
}
