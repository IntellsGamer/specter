package main

import (
	"bytes"
	"math"
	"math/rand"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Packet sim with the shapes a live path carries and
// the clean sim does not: ACKs batched on a timer,
// positive jitter on the return path, a finite
// bottleneck queue that drops, loss halving cwnd, and
// a sender tick refilling pacing tokens in bursts.
type liveSimCfg struct {
	seconds    float64
	prop       time.Duration
	link       float64
	jitterMean time.Duration
	ackBatch   time.Duration
	queueCap   time.Duration
	changes    []ccSimChange
	measure    float64
}

type liveSimOut struct {
	rate       float64
	queueAvg   time.Duration
	queueMax   time.Duration
	minRTT     time.Duration
	srtt       time.Duration
	bwEst      float64
	paceRate   float64
	losses     int
	rateBySec  []float64
	queueBySec []time.Duration
	minBySec   []time.Duration
}

func runLiveSim(t *testing.T, cfg liveSimCfg) liveSimOut {
	t.Helper()
	const pkt = 1200
	rng := rand.New(rand.NewSource(7))
	u := &udpSession{
		ceiling:  400e6 / 8,
		cwnd:     64 << 10,
		ssthresh: 1 << 30,
	}
	udpCCDelayCached.Store(true)
	start := time.Now()
	now := start
	end := start.Add(time.Duration(cfg.seconds *
		float64(time.Second)))
	measure := cfg.measure
	if measure <= 0 {
		measure = 20
	}
	measureFrom := end.Add(-time.Duration(measure *
		float64(time.Second)))
	prop, link := cfg.prop, cfg.link
	type ackEvent struct {
		at   time.Time
		sent time.Time
	}
	var acks []ackEvent
	var queueFree time.Time
	tokens := 0.0
	var lastRefill time.Time
	inflight := 0
	var delivered int64
	var queueSum time.Duration
	var queueN int
	var queueMax time.Duration
	losses := 0
	var lastLoss time.Time
	secs := int(cfg.seconds) + 1
	rateBySec := make([]float64, secs)
	queueSumSec := make([]time.Duration, secs)
	queueNSec := make([]int, secs)
	minBySec := make([]time.Duration, secs)
	changeIdx := 0
	for now.Before(end) {
		elapsed := now.Sub(start).Seconds()
		for changeIdx < len(cfg.changes) &&
			cfg.changes[changeIdx].atSec <= elapsed {
			ch := cfg.changes[changeIdx]
			changeIdx++
			if ch.prop > 0 {
				prop = ch.prop
			}
			if ch.link > 0 && ch.link != link {
				if queueFree.After(now) {
					queued := queueFree.Sub(now).Seconds() *
						link
					queueFree = now.Add(time.Duration(
						queued / ch.link *
							float64(time.Second)))
				}
				link = ch.link
			}
		}
		if !lastRefill.IsZero() {
			rate := u.paceRateLocked()
			tokens += now.Sub(lastRefill).Seconds() * rate
			if burst := paceBurst(rate); tokens > burst {
				tokens = burst
			}
		}
		lastRefill = now
		for {
			window := int(u.cwnd)
			if cap := u.ccInflightCapLocked(); cap > 0 &&
				cap < window {
				window = cap
			}
			if inflight+pkt > window || tokens < pkt {
				break
			}
			tokens -= pkt
			inflight += pkt
			u.inflightByt = inflight
			u.backlogByt = 1 << 20
			depart := now
			if queueFree.After(depart) {
				depart = queueFree
			}
			queueDelay := depart.Sub(now)
			if cfg.queueCap > 0 &&
				queueDelay > cfg.queueCap {
				// Dropped at the bottleneck: no ACK,
				// inflight frees on loss detection
				// one srtt later, approximated by
				// freeing now and halving cwnd at
				// most once per srtt.
				inflight -= pkt
				u.inflightByt = inflight
				losses++
				if lastLoss.IsZero() ||
					now.Sub(lastLoss) > u.srtt {
					lastLoss = now
					u.cwnd /= 2
					if u.cwnd < 16<<10 {
						u.cwnd = 16 << 10
					}
					u.ssthresh = u.cwnd * 1.5
					u.lastLossAt = now
				}
				continue
			}
			depart = depart.Add(time.Duration(
				float64(pkt) / link * float64(time.Second)))
			queueFree = depart
			ackAt := depart.Add(prop)
			if cfg.jitterMean > 0 {
				j := -math.Log(1-rng.Float64()) *
					float64(cfg.jitterMean)
				ackAt = ackAt.Add(time.Duration(j))
			}
			if cfg.ackBatch > 0 {
				// ACKs release on a batching timer.
				rel := ackAt.Sub(start)
				rel = (rel/cfg.ackBatch + 1) * cfg.ackBatch
				ackAt = start.Add(rel)
			}
			acks = append(acks, ackEvent{at: ackAt, sent: now})
			sec := int(now.Sub(start).Seconds())
			if sec >= 0 && sec < secs {
				queueSumSec[sec] += queueDelay
				queueNSec[sec]++
			}
			if now.After(measureFrom) {
				queueSum += queueDelay
				queueN++
				if queueDelay > queueMax {
					queueMax = queueDelay
				}
			}
		}
		next := end
		for i := range acks {
			if acks[i].at.Before(next) {
				next = acks[i].at
			}
		}
		if tokens < pkt {
			if rate := u.paceRateLocked(); rate > 0 {
				at := now.Add(time.Duration(
					(float64(pkt) - tokens) / rate *
						float64(time.Second)))
				if at.Before(next) {
					next = at
				}
			}
		}
		// Sender tick.
		if tick := now.Add(5 * time.Millisecond); tick.Before(next) &&
			inflight > 0 {
			next = tick
		}
		if changeIdx < len(cfg.changes) {
			at := start.Add(time.Duration(
				cfg.changes[changeIdx].atSec *
					float64(time.Second)))
			if at.After(now) && at.Before(next) {
				next = at
			}
		}
		if !next.After(now) {
			next = now.Add(time.Microsecond)
		}
		now = next
		kept := acks[:0]
		for _, ev := range acks {
			if ev.at.After(now) {
				kept = append(kept, ev)
				continue
			}
			inflight -= pkt
			if inflight < 0 {
				inflight = 0
			}
			u.inflightByt = inflight
			u.backlogByt = 1 << 20
			rtt := ev.at.Sub(ev.sent)
			if u.srtt == 0 {
				u.srtt = rtt
				u.rttvar = rtt / 2
			} else {
				diff := u.srtt - rtt
				if diff < 0 {
					diff = -diff
				}
				u.rttvar = (3*u.rttvar + diff) / 4
				u.srtt = (7*u.srtt + rtt) / 8
			}
			u.ccSampleLocked(rtt, pkt, now)
			if u.cwnd < u.ssthresh {
				u.cwnd += pkt
			} else if u.cwnd > 0 {
				u.cwnd += float64(pkt) * 1200 / u.cwnd
			}
			sec := int(now.Sub(start).Seconds())
			if sec >= 0 && sec < secs {
				rateBySec[sec] += pkt
				minBySec[sec] = u.ccMinRTTAtLocked(now)
			}
			if now.After(measureFrom) {
				delivered += pkt
			}
		}
		acks = kept
	}
	out := liveSimOut{
		rate:       float64(delivered) / measure,
		minRTT:     u.ccMinRTTAtLocked(now),
		srtt:       u.srtt,
		bwEst:      u.ccBwEstLocked(),
		paceRate:   u.paceRateLocked(),
		queueMax:   queueMax,
		losses:     losses,
		rateBySec:  rateBySec,
		minBySec:   minBySec,
		queueBySec: make([]time.Duration, secs),
	}
	if queueN > 0 {
		out.queueAvg = queueSum / time.Duration(queueN)
	}
	for i := range queueSumSec {
		if queueNSec[i] > 0 {
			out.queueBySec[i] = queueSumSec[i] /
				time.Duration(queueNSec[i])
		}
	}
	t.Logf("rate=%.0f queueAvg=%v queueMax=%v minRTT=%v "+
		"srtt=%v rttvar=%v bwEst=%.0f pace=%.0f cwnd=%.0f losses=%d",
		out.rate, out.queueAvg, out.queueMax, out.minRTT,
		out.srtt, u.rttvar, out.bwEst, out.paceRate, u.cwnd,
		losses)
	return out
}

// A jittery long path with batched ACKs and a finite
// queue keeps near link rate: spread between srtt and
// the trough is jitter, not queue, and pacing trimmed
// for it seals throughput under the link.
func TestLiveSimJitterBatchedACKs(t *testing.T) {
	out := runLiveSim(t, liveSimCfg{
		seconds: 60, prop: 170 * time.Millisecond,
		link: 4_400_000, jitterMean: 40 * time.Millisecond,
		ackBatch: 25 * time.Millisecond,
		queueCap: 250 * time.Millisecond,
	})
	if out.rate < 0.9*4_400_000 {
		t.Fatalf("rate %.0f, want >= 90%% of link", out.rate)
	}
	if out.queueAvg > 75*time.Millisecond {
		t.Fatalf("queue avg %v, want <= 75ms", out.queueAvg)
	}
}

// A short fast path ramps to link rate and stays
// there: host delay in the trough samples is not a
// standing queue to drain against.
func TestLiveSimFastPath(t *testing.T) {
	out := runLiveSim(t, liveSimCfg{
		seconds: 30, prop: 20 * time.Millisecond,
		link: 28_000_000, jitterMean: 10 * time.Millisecond,
		ackBatch: 10 * time.Millisecond,
		queueCap: 100 * time.Millisecond, measure: 10,
	})
	if out.rate < 0.9*28_000_000 {
		t.Fatalf("rate %.0f, want >= 90%% of link", out.rate)
	}
}

// A route that shortens under load drains its queue
// and re-learns the baseline: an estimate ACK
// bunching inflated above the link must decay while
// pacing stands above delivery, or drain gain paces
// above the link and the queue stands indefinitely
// behind the stale baseline.
func TestLiveSimShorteningDrains(t *testing.T) {
	out := runLiveSim(t, liveSimCfg{
		seconds: 60, prop: 450 * time.Millisecond,
		link: 400_000, jitterMean: 20 * time.Millisecond,
		ackBatch: 25 * time.Millisecond,
		queueCap: 500 * time.Millisecond,
		changes: []ccSimChange{
			{atSec: 20, prop: 150 * time.Millisecond, demand: -1},
		},
	})
	// Queue in the five seconds ending ten seconds
	// after the shortening.
	var q time.Duration
	for sec := 25; sec < 30; sec++ {
		q += out.queueBySec[sec]
	}
	if q/5 > 75*time.Millisecond {
		t.Fatalf("queue 5-10s after shortening avg %v, "+
			"want <= 75ms (by sec %v)", q/5,
			out.queueBySec[20:35])
	}
	if out.minBySec[50] > 200*time.Millisecond {
		t.Fatalf("baseline 30s after shortening %v, "+
			"want <= 200ms", out.minBySec[50])
	}
	if out.rate < 0.9*400_000 {
		t.Fatalf("rate %.0f, want >= 90%% of link", out.rate)
	}
}

// A route that lengthens under load recovers near
// link rate after the re-base instead of sealing at
// the collapsed estimate the stale baseline admitted.
func TestLiveSimLengtheningRecovers(t *testing.T) {
	out := runLiveSim(t, liveSimCfg{
		seconds: 70, prop: 150 * time.Millisecond,
		link: 400_000, jitterMean: 20 * time.Millisecond,
		ackBatch: 25 * time.Millisecond,
		queueCap: 500 * time.Millisecond,
		changes: []ccSimChange{
			{atSec: 20, prop: 450 * time.Millisecond, demand: -1},
		},
	})
	t.Logf("rate by sec %v", out.rateBySec[20:45])
	if out.rate < 0.9*400_000 {
		t.Fatalf("rate %.0f, want >= 90%% of link", out.rate)
	}
	// Five-second window starting fifteen seconds
	// after the lengthening, past suspect span and
	// re-base, must already serve near link rate.
	var r float64
	for sec := 35; sec < 40; sec++ {
		r += out.rateBySec[sec]
	}
	if r/5 < 0.9*400_000 {
		t.Fatalf("rate 15-20s after lengthening %.0f, "+
			"want >= 90%% of link", r/5)
	}
}

// writerTestTrunk builds a TCP mux trunk over a pipe
// with a draining peer for writer gather tests.
func writerTestTrunk(t *testing.T) *muxTrunk {
	t.Helper()
	setupPSK(t)
	ks := &keySet{}
	deriveFSKeys(bytes.Repeat([]byte{1}, 79),
		bytes.Repeat([]byte{2}, 32), nil,
		bytes.Repeat([]byte{3}, 32), ks)
	client, server := net.Pipe()
	t.Cleanup(func() { server.Close() })
	trunk := &muxTrunk{
		conn: client, ks: ks,
		streams:    map[uint32]*muxStream{},
		control:    make(chan ctrlItem, 128),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{},
		rng:        7, nextID: 1,
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	return trunk
}

func writerTestStream(trunk *muxTrunk, id uint32,
	chunk, deep, sentFrames int) *muxStream {
	s := &muxStream{trunk: trunk, id: id,
		changed: make(chan struct{}),
		recvTgt: muxInitWin,
		openRes: make(chan byte, 1),
		credit:  muxInitWin, synSent: true,
		sentFrames: sentFrames}
	for s.outBytes < deep {
		s.outQ = append(s.outQ, make([]byte, chunk))
		s.outBytes += chunk
	}
	trunk.mu.Lock()
	trunk.streams[id] = s
	trunk.order = append(trunk.order, id)
	trunk.mu.Unlock()
	return s
}

// Fresh-stream churn plus small-queue refills beside
// bulk: the two priority lanes together must leave
// bulk a real share of every batch, not fill it
// jointly gather after gather.
func TestWriterFreshSmallChurnBulkShare(t *testing.T) {
	trunk := writerTestTrunk(t)
	bulk := writerTestStream(trunk, 1, 4000, 8<<20, 5)
	bulkInitial := bulk.outBytes
	var smalls []*muxStream
	for i := 0; i < 4; i++ {
		smalls = append(smalls, writerTestStream(
			trunk, uint32(10+i), 4000, 4000, 5))
	}
	stop := make(chan struct{})
	defer close(stop)
	var laneServed atomic.Int64
	// Small queues refill whenever they drain; fresh
	// streams arrive continuously and are replaced as
	// they drain.
	go func() {
		nextID := uint32(100)
		var fresh []*muxStream
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, s := range smalls {
				s.mu.Lock()
				if s.outBytes == 0 {
					s.outQ = append(s.outQ,
						make([]byte, 4000))
					s.outBytes += 4000
					laneServed.Add(4000)
				}
				s.mu.Unlock()
			}
			kept := fresh[:0]
			for _, s := range fresh {
				s.mu.Lock()
				drained := s.outBytes == 0
				s.mu.Unlock()
				if !drained {
					kept = append(kept, s)
				}
			}
			fresh = kept
			for len(fresh) < 4 {
				s := writerTestStream(trunk, nextID,
					4000, 8000, 0)
				nextID++
				laneServed.Add(8000)
				fresh = append(fresh, s)
			}
			trunk.wakeWriter()
			time.Sleep(time.Millisecond)
		}
	}()
	go trunk.writerLoop()
	defer trunk.kill()
	deadline := time.Now().Add(30 * time.Second)
	for {
		bulk.mu.Lock()
		bulkServed := bulkInitial - bulk.outBytes
		bulk.mu.Unlock()
		total := int64(bulkServed) + laneServed.Load()
		if total >= 4<<20 {
			if float64(bulkServed) < 0.10*float64(total) {
				t.Fatalf("bulk served %d of %d (%.1f%%), "+
					"want >= 10%% beside fresh+small churn",
					bulkServed, total,
					100*float64(bulkServed)/float64(total))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("bulk served %d lane %d, want total %d",
				bulkServed, laneServed.Load(), 4<<20)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Oversize datagram frames beside bulk: the first
// frame gathers whole, and the overshoot debt then
// holds later datagrams while bulk repays it, so
// datagram share stays bounded instead of taking
// most of every batch. A lone datagram with no bulk
// waiting gathers at once.
func TestWriterOversizeDGShare(t *testing.T) {
	trunk := writerTestTrunk(t)
	bulk := writerTestStream(trunk, 1, 4000, 8<<20, 5)
	bulkInitial := bulk.outBytes
	stop := make(chan struct{})
	defer close(stop)
	var dgFed atomic.Int64
	go func() {
		frame := muxFrame(0, muxUDPDG, 0, make([]byte, 8192))
		for {
			select {
			case <-stop:
				return
			case trunk.control <- ctrlItem{frame: frame}:
				dgFed.Add(int64(len(frame)))
			}
		}
	}()
	go trunk.writerLoop()
	defer trunk.kill()
	deadline := time.Now().Add(30 * time.Second)
	for {
		bulk.mu.Lock()
		bulkServed := bulkInitial - bulk.outBytes
		bulk.mu.Unlock()
		// Datagrams still queued in the control
		// channel have not gathered yet.
		dgServed := dgFed.Load() -
			int64(len(trunk.control))*(8192+muxFrameHdr)
		total := int64(bulkServed) + dgServed
		if total >= 4<<20 && dgServed > 0 {
			if float64(dgServed) > 0.40*float64(total) {
				t.Fatalf("datagrams %d of %d (%.1f%%), "+
					"want <= 40%% beside bulk",
					dgServed, total,
					100*float64(dgServed)/float64(total))
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bulk %d datagrams %d, want total %d",
				bulkServed, dgServed, 4<<20)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Lone datagram, no bulk: gathers immediately.
	lone := writerTestTrunk(t)
	go lone.writerLoop()
	defer lone.kill()
	lone.control <- ctrlItem{frame: muxFrame(0, muxUDPDG, 0,
		make([]byte, 8192))}
	deadline = time.Now().Add(5 * time.Second)
	for len(lone.control) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("lone datagram held in control queue")
		}
		time.Sleep(time.Millisecond)
	}
}

// A credential pasted where a name belongs must not
// be echoed: config keys and environment names in
// errors and warnings are redacted unless they are
// plain short identifiers.
func TestSecretNameEchoRedacted(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	if _, err := parseConfigFields([]byte(
		`{"` + secret + `":1,"` + secret + `":2}`)); err == nil ||
		strings.Contains(err.Error(), secret) {
		t.Fatalf("duplicate hex key echoed: %v", err)
	}
	if _, err := normalizeConfigValue(secret,
		[]byte(`1`)); err == nil ||
		strings.Contains(err.Error(), secret) {
		t.Fatalf("unknown hex key echoed: %v", err)
	}
	for _, name := range unknownSpecterEnv([]string{
		"SPECTER_" + secret + "=x",
		"SPECTER_" + strings.ToUpper(secret) + "=x",
		"SPECTER_TYPO_NAME=x",
	}) {
		if strings.Contains(name, secret) ||
			strings.Contains(name, strings.ToUpper(secret)) {
			t.Fatalf("hex env name echoed: %q", name)
		}
	}
	found := false
	for _, name := range unknownSpecterEnv(
		[]string{"SPECTER_TYPO_NAME=x"}) {
		if name == "SPECTER_TYPO_NAME" {
			found = true
		}
	}
	if !found {
		t.Fatal("plain unknown env name not reported")
	}
	// Case variants of known names are honored by
	// lookup on Windows and must not warn as ignored
	// there; elsewhere they are unknown names.
	if got := unknownSpecterEnvFor(
		[]string{"SPECTER_server=x", "specter_port=1"},
		true); len(got) != 0 {
		t.Fatalf("windows case variants warned: %v", got)
	}
	if got := unknownSpecterEnvFor(
		[]string{"SPECTER_server=x"}, false); len(got) != 1 {
		t.Fatalf("case variant not reported off windows: %v", got)
	}
}

// A padded placeholder is not the exact unset
// spelling and is refused as a malformed value, not
// read as the first-run placeholder.
func TestPaddedPlaceholderNotExact(t *testing.T) {
	for _, s := range []string{
		" REPLACE_WITH_64_HEX_CHARS",
		"REPLACE_WITH_64_HEX_CHARS ",
		"\tREPLACE_WITH_64_HEX_CHARS_FROM_SERVER\n",
	} {
		if pskPlaceholder(s) || validPSKValue(s) {
			t.Errorf("%q read as exact placeholder", s)
		}
		if _, p := configMissingParts(
			"192.0.2.1", "", s); p {
			t.Errorf("%q PSK read as missing placeholder", s)
		}
	}
}
