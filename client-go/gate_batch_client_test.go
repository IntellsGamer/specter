package main

import (
	"bytes"
	"math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Queue-aware physical simulation: the sender holds
// the usable window in flight when demand exceeds
// what the window clocks, the bottleneck serves at
// the link rate, and the sample is propagation plus
// queue over link rate. Rate is never capped at
// usable over propagation with a propagation sample
// beside it, which would hide a window standing in
// its own queue or capped by a lengthened route.
type physSim struct {
	tuner    trunkBufTuner
	now      time.Time
	received uint64
	lifeMin  time.Duration
	prop     time.Duration
	link     float64
	demand   float64
	jitter   *rand.Rand
	jitterMs float64
	srtt     time.Duration
	sample   time.Duration
}

func newPhysSim(prop time.Duration, link, demand float64) *physSim {
	s := &physSim{now: time.Now(), lifeMin: prop,
		prop: prop, link: link, demand: demand}
	s.tuner.level = trunkBufMin
	s.tuner.observeAt(nil, 0, s.now,
		trunkInfoSample{minRTT: prop, recentRTT: prop})
	return s
}

func (s *physSim) step() float64 {
	if s.prop < s.lifeMin {
		s.lifeMin = s.prop
	}
	usable := float64(trunkWindowClamp(s.tuner.level))
	var rate float64
	sample := s.prop
	if s.demand*s.prop.Seconds() <= usable &&
		s.demand <= s.link {
		rate = s.demand
	} else {
		// Window full: queue is the in-flight
		// excess over the link BDP.
		if q := usable - s.link*s.prop.Seconds(); q > 0 {
			sample = s.prop + time.Duration(
				q/s.link*float64(time.Second))
		}
		rate = usable / sample.Seconds()
		if rate > s.demand {
			rate = s.demand
		}
		if rate > s.link {
			rate = s.link
		}
	}
	if s.jitter != nil {
		// The platform sample is a smoothed
		// estimator, not the raw jittered delay.
		target := sample + time.Duration(
			(s.jitter.Float64()*2-1)*s.jitterMs*
				float64(time.Millisecond))
		if s.srtt == 0 {
			s.srtt = sample
		}
		s.srtt += (target - s.srtt) / 4
		sample = s.srtt
		if sample < 10*time.Millisecond {
			sample = 10 * time.Millisecond
		}
	}
	s.sample = sample
	s.now = s.now.Add(200 * time.Millisecond)
	s.received += uint64(rate * 0.2)
	s.tuner.observeAt(nil, int(rate*0.2), s.now,
		trunkInfoSample{minRTT: s.lifeMin,
			recentRTT: sample, received: s.received,
			receivedOK: true})
	return rate
}

func (s *physSim) run(seconds float64) float64 {
	rate := 0.0
	for i := 0; i < int(seconds*5); i++ {
		rate = s.step()
	}
	return rate
}

func (s *physSim) tail(seconds float64) float64 {
	sum := 0.0
	n := int(seconds * 5)
	for i := 0; i < n; i++ {
		sum += s.step()
	}
	return sum / float64(n)
}

// Demand-limited traffic reveals a moderate route
// lengthening, then bulk demand arrives: the level
// must escape the dead band between the growth
// gate and the suspect threshold and serve the
// link within 30 seconds, across the excess grid.
func TestTunerPhysDemandJumpLengthening(t *testing.T) {
	for _, delta := range []time.Duration{
		15, 25, 35, 45, 55, 70,
	} {
		s := newPhysSim(90*time.Millisecond,
			1_000_000, 60_000)
		s.run(60)
		s.prop = 90*time.Millisecond +
			delta*time.Millisecond
		s.run(30)
		s.demand = 10_000_000
		recovered := -1.0
		for sec := 0; sec < 60; sec++ {
			avg := s.tail(1)
			if recovered < 0 && avg >= 970_000 {
				recovered = float64(sec + 1)
			}
		}
		tail := s.tail(30)
		if recovered < 0 || recovered > 30 {
			t.Errorf("delta %v: recovered at %.0fs, "+
				"tail %.0f level %d base %v",
				delta*time.Millisecond, recovered,
				tail, s.tuner.level, s.tuner.minRTT)
		}
		if tail < 970_000 {
			t.Errorf("delta %v: tail %.0f level %d base %v",
				delta*time.Millisecond, tail,
				s.tuner.level, s.tuner.minRTT)
		}
	}
}

// Settled lengthening grid: a saturated path whose
// route lengthens by a moderate excess recovers
// full utilization instead of pinning under it.
func TestTunerPhysSettledLengtheningGrid(t *testing.T) {
	for _, delta := range []time.Duration{
		20, 30, 40, 50, 65, 90,
	} {
		s := newPhysSim(185*time.Millisecond,
			400_000, 10_000_000)
		s.run(120)
		s.prop = 185*time.Millisecond +
			delta*time.Millisecond
		s.run(60)
		tail := s.tail(60)
		if tail < 400_000*0.97 {
			t.Errorf("delta %v: tail %.0f (%.1f%%) "+
				"level %d base %v probes %d",
				delta*time.Millisecond, tail,
				tail/4000, s.tuner.level,
				s.tuner.minRTT, s.tuner.probes)
		}
	}
}

// Jitter of plus or minus 30ms on a 90ms path does
// not ratchet the baseline up seed after seed: the
// tail baseline stays near propagation and the
// link stays served.
func TestTunerPhysJitterSeedsNoRatchet(t *testing.T) {
	for seed := int64(1); seed <= 50; seed++ {
		s := newPhysSim(90*time.Millisecond,
			400_000, 10_000_000)
		s.lifeMin = 60 * time.Millisecond
		s.jitter = rand.New(rand.NewSource(seed))
		s.jitterMs = 30
		s.run(600)
		tail := s.tail(60)
		if s.tuner.minRTT > 110*time.Millisecond {
			t.Errorf("seed %d: baseline %v level %d",
				seed, s.tuner.minRTT, s.tuner.level)
		}
		if tail < 400_000*0.97 {
			t.Errorf("seed %d: tail %.0f level %d base %v",
				seed, tail, s.tuner.level,
				s.tuner.minRTT)
		}
	}
}

// A slow link whose floor window already queues
// stays at the floor: no standing probe cycle
// above it, and the sample stays at the floor
// queue instead of cycling higher.
func TestTunerPhysSlowLinkFloorDwell(t *testing.T) {
	s := newPhysSim(185*time.Millisecond,
		50_000, 10_000_000)
	s.run(120)
	probes := s.tuner.probes
	floorSteps, steps := 0, 0
	for i := 0; i < 600*5; i++ {
		s.step()
		steps++
		if s.tuner.level <= trunkBufMin {
			floorSteps++
		}
	}
	if frac := float64(floorSteps) / float64(steps); frac < 0.95 {
		t.Errorf("floor dwell %.1f%% level %d base %v",
			frac*100, s.tuner.level, s.tuner.minRTT)
	}
	if got := s.tuner.probes - probes; got > 1 {
		t.Errorf("%d probes in 600s at the floor, want at most 1",
			got)
	}
	if s.tuner.minRTT != 185*time.Millisecond {
		t.Errorf("baseline %v, want 185ms", s.tuner.minRTT)
	}
}

// A route that lengthens, is learned, and returns
// short is re-learned promptly: baseline and queue
// fall within two minutes instead of standing at
// the long route's sizing.
func TestTunerPhysLengthenLearnReturn(t *testing.T) {
	s := newPhysSim(185*time.Millisecond,
		400_000, 10_000_000)
	s.run(60)
	s.prop = 400 * time.Millisecond
	s.run(180)
	if s.tuner.minRTT < 350*time.Millisecond {
		t.Fatalf("lengthened baseline %v, want learned near 400ms",
			s.tuner.minRTT)
	}
	s.prop = 185 * time.Millisecond
	s.run(120)
	tail := s.tail(30)
	if s.tuner.minRTT > 220*time.Millisecond {
		t.Errorf("returned baseline %v level %d sample %v",
			s.tuner.minRTT, s.tuner.level, s.sample)
	}
	if queue := s.sample - s.prop; queue > 120*time.Millisecond {
		t.Errorf("returned queue %v level %d base %v",
			queue, s.tuner.level, s.tuner.minRTT)
	}
	if tail < 400_000*0.97 {
		t.Errorf("returned tail %.0f level %d base %v",
			tail, s.tuner.level, s.tuner.minRTT)
	}
}

// A legitimately long route is not taxed by the
// shortening audit: after learning, the tail stays
// at the link rate.
func TestTunerPhysLongRouteAuditTax(t *testing.T) {
	s := newPhysSim(185*time.Millisecond,
		400_000, 10_000_000)
	s.run(60)
	s.prop = 400 * time.Millisecond
	s.run(180)
	if tail := s.tail(600); tail < 400_000*0.97 {
		t.Errorf("long route tail %.0f level %d base %v",
			tail, s.tuner.level, s.tuner.minRTT)
	}
}

// drrTrunk builds a TCP trunk over a pipe with a
// draining peer, streams holding deep queues of the
// given chunk sizes, and returns served-byte counts
// once totalTarget bytes have gathered.
func drrServed(t *testing.T, chunkSizes []int,
	totalTarget int, gamer bool) []int {
	t.Helper()
	setupPSK(t)
	ks := &keySet{}
	deriveFSKeys(bytes.Repeat([]byte{1}, 79),
		bytes.Repeat([]byte{2}, 32), nil,
		bytes.Repeat([]byte{3}, 32), ks)
	client, server := net.Pipe()
	defer server.Close()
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
	var streams []*muxStream
	initial := make([]int, len(chunkSizes))
	for i, chunk := range chunkSizes {
		s := &muxStream{trunk: trunk, id: uint32(i + 1),
			changed: make(chan struct{}),
			recvTgt: muxInitWin,
			openRes: make(chan byte, 1),
			credit:  muxInitWin, synSent: true,
			sentFrames: 5}
		deep := 4 << 20
		if gamer && i == 0 {
			deep = chunk
		}
		for s.outBytes < deep {
			s.outQ = append(s.outQ, make([]byte, chunk))
			s.outBytes += chunk
		}
		initial[i] = s.outBytes
		streams = append(streams, s)
		trunk.streams[s.id] = s
		trunk.order = append(trunk.order, s.id)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	var refilled atomic.Int64
	stop := make(chan struct{})
	defer close(stop)
	if gamer {
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				g := streams[0]
				g.mu.Lock()
				if g.outBytes == 0 {
					g.outQ = append(g.outQ,
						make([]byte, chunkSizes[0]))
					g.outBytes += chunkSizes[0]
					refilled.Add(int64(chunkSizes[0]))
				}
				g.mu.Unlock()
				trunk.wakeWriter()
				time.Sleep(time.Millisecond)
			}
		}()
	}
	go trunk.writerLoop()
	defer trunk.kill()
	served := make([]int, len(streams))
	deadline := time.Now().Add(30 * time.Second)
	for {
		total := 0
		for i, s := range streams {
			s.mu.Lock()
			served[i] = initial[i] - s.outBytes
			s.mu.Unlock()
			if gamer && i == 0 {
				served[i] += int(refilled.Load())
			}
			total += served[i]
		}
		if total >= totalTarget {
			return served
		}
		if time.Now().After(deadline) {
			t.Fatalf("served %v, want total %d", served, totalTarget)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Bulk shares stay within a fifth of fair across
// frame sizes, including the batch-truncation and
// mixed-size cases.
func TestDRRFairShares(t *testing.T) {
	for _, sizes := range [][]int{
		{4000, 4000, 4000, 4000},
		{100, 100, 100, 4000},
		{100, 1000, 4000, 4000, 500, 2000},
		{4000, 4000},
	} {
		served := drrServed(t, sizes, 2<<20, false)
		total := 0
		for _, n := range served {
			total += n
		}
		fair := float64(total) / float64(len(sizes))
		for i, n := range served {
			if float64(n) < fair*0.8 ||
				float64(n) > fair*1.2 {
				t.Errorf("sizes %v stream %d served %d, "+
					"fair %.0f (shares %v)",
					sizes, i, n, fair, served)
			}
		}
	}
}

// A small queue refilling one frame per gather
// beside many bulk streams takes at most twice its
// fair share.
func TestDRRGamerBounded(t *testing.T) {
	sizes := []int{4000}
	for i := 0; i < 32; i++ {
		sizes = append(sizes, 4000)
	}
	served := drrServed(t, sizes, 2<<20, true)
	total := 0
	for _, n := range served {
		total += n
	}
	fair := float64(total) / float64(len(sizes))
	if float64(served[0]) > fair*2.2 {
		t.Errorf("gamer served %d, fair %.0f (%.2fx)",
			served[0], fair, float64(served[0])/fair)
	}
}

// A phantom DG chain: one note holds a carrier
// packet, another note's undo defers to the hold,
// then the held packet fails and unholds and its
// note undoes. No wire traffic ever happened, so
// the entry must not stand, and a conflicting
// association must be admitted. The ack companion
// case, where the hold releases, keeps the entry.
func TestDGPhantomCommittedHold(t *testing.T) {
	for _, ack := range []bool{false, true} {
		sink := &recordingDGSink{}
		other := &recordingDGSink{}
		trunk := newDGTrunk(t, sink, other)
		addr := dgIPv4Addr("203.0.113.9", 8080)
		okA, noteA := trunk.noteDestCustody(sink, addr)
		okB, noteB := trunk.noteDestCustody(sink, addr)
		if !okA || !okB {
			t.Fatalf("ack %v: admission okA=%v okB=%v",
				ack, okA, okB)
		}
		noteA.hold()
		noteB.undo()
		if ack {
			noteA.release(time.Now())
		} else {
			noteA.unhold()
			noteA.undo()
		}
		trunk.dgMu.Lock()
		_, present := trunk.dgByDest[noteA.key]
		trunk.dgMu.Unlock()
		if ack && !present {
			t.Fatal("ack-proven entry was deleted")
		}
		if !ack {
			if present {
				t.Fatal("phantom entry stands with no wire traffic")
			}
			if ok, _ := trunk.noteDestCustody(other, addr); !ok {
				t.Fatal("conflicting association refused after phantom")
			}
		}
	}
}

// In-credit data after idle ceiling decay parks
// instead of resetting the stream: a sender that
// was granted a megabyte and idles while the
// ceiling decays may still burst that megabyte.
func TestCeilPromisedBurstParks(t *testing.T) {
	trunk := initialShareTrunk()
	defer trunk.kill()
	s := &muxStream{
		trunk: trunk, id: 1,
		changed:      make(chan struct{}),
		recvTgt:      80_896,
		recvCeil:     80_896,
		ceilPromised: 1 << 20,
		openRes:      make(chan byte, 1),
	}
	frame := make([]byte, 16<<10)
	for sent := 0; sent < 1<<20; sent += len(frame) {
		if !s.pushInbound(frame, false) {
			t.Fatalf("in-credit burst refused at %d bytes", sent)
		}
	}
	if s.inBytes != 1<<20 {
		t.Fatalf("parked %d bytes, want %d", s.inBytes, 1<<20)
	}
	// Past the promised ceiling is over-credit.
	if s.pushInbound(make([]byte, 64<<10), false) {
		t.Fatal("over-credit data past promised ceiling accepted")
	}
}
