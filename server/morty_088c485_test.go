package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// At the cap floor with essential frames waiting, an ACK
// supply must alternate with the essential retry flush:
// the flush leaves the full ACK gate affordable so the
// tick-only ACK retry can send, and the served ACK turn
// then releases the reserve for the flush. Spending the
// increment above the charge floor on every tick kept
// tokens below the gate forever. STATUS is the same lane.
func TestAckStatusServedTurnFlushAlternation(t *testing.T) {
	for _, status := range []bool{false, true} {
		s, _, _ := slowExemptSession(t)
		queueEssentialRetry(t, s, 2)
		if status {
			s.statusWaiting = true
		} else {
			s.ackWaiting = true
		}
		s.urgentTokens = s.ackGate()
		s.urgentLast = time.Now()
		s.flushEssentialRetry()
		if len(s.unacked) != 0 || len(s.essentialRetry) != 2 {
			t.Fatalf("status=%v flush stole ACK gate: unacked=%d retry=%d",
				status, len(s.unacked), len(s.essentialRetry))
		}
		// The ACK/STATUS sends from the gate the flush
		// left affordable, a new one waits immediately,
		// and the served turn lets the next flush spend.
		s.urgentLast = time.Now()
		if status {
			s.sendStatus(statusOK)
			s.statusWaiting = true
			// The sandbox write may fail; a served turn
			// is what a successful send records.
			s.statusServedTurn = true
		} else {
			s.sendACK()
			s.ackWaiting = true
			s.ackServedTurn = true
		}
		s.flushEssentialRetry()
		if len(s.essentialRetry) != 0 {
			t.Fatalf("status=%v flush after served turn: retry=%d tokens=%v",
				status, len(s.essentialRetry), s.urgentTokens)
		}
	}
}

// A packed WIN first transmission progresses in
// budget-sized packets while an ACK waits and essential
// frames are in retry. Reserving the full ACK gate made
// even the packing budget zero and a maximum-size WIN
// packet need more than the bucket cap.
func TestWinFirstProgressesBehindWaitingAck(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 1)
	s.ackWaiting = true
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	var frames [][]byte
	var ids []essentialIdentity
	for i := 0; i < 32; i++ {
		frames = append(frames, muxEncode(3, muxWIN, 0,
			[]byte{0, 0, 0x10, 0}))
		ids = append(ids, essentialIdentity{queue: q, gen: q.gen})
	}
	s.queueMuxCtrlChunk(chunkOf(frames, ids))
	if len(s.unacked) == 0 {
		t.Fatal("packed WIN shed whole behind waiting ACK")
	}
	for _, pkt := range s.unacked {
		if payloadHasWin(pkt.data) {
			return
		}
	}
	t.Fatal("no WIN packet reached the wire behind waiting ACK")
}

// A FIFO swapped in for a config or PSK file is refused
// without blocking the open.
func TestOpenRegularFileRefusesFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, _, err := openRegularFile(path)
		if f != nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted as regular file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("openRegularFile blocked on FIFO")
	}
}
