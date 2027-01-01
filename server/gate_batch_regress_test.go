package main

import (
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

// gatePhysSim is a queue-aware physical path model:
// the sample is propagation plus queue over rate,
// never a rate capped at usable over propagation.
// Demand-limited steps sample propagation; a
// saturated window samples usable over link rate
// (propagation plus the standing queue); a
// window-capped step samples propagation at the
// window-clocked rate.
type gatePhysSim struct {
	tuner    trunkBufTuner
	now      time.Time
	received uint64
	lifeMin  time.Duration
	prop     time.Duration
	link     float64
	demand   float64
	lastRate float64
	lastSamp time.Duration
}

func newGatePhys(prop time.Duration, link, demand float64) *gatePhysSim {
	s := &gatePhysSim{now: time.Now(), lifeMin: prop, prop: prop,
		link: link, demand: demand}
	s.tuner.observeAtSample(nil, 0, false, s.now,
		trunkInfoSample{minRTT: prop, recentRTT: prop})
	return s
}

func (s *gatePhysSim) step() float64 {
	if s.prop < s.lifeMin {
		s.lifeMin = s.prop
	}
	usable := float64(trunkWindowClamp(s.tuner.read.level))
	var rate float64
	var sample time.Duration
	switch {
	case s.demand <= s.link && s.demand*s.prop.Seconds() <= usable:
		rate, sample = s.demand, s.prop
	case s.demand >= s.link && usable >= s.link*s.prop.Seconds():
		rate = s.link
		sample = time.Duration(usable / s.link * float64(time.Second))
	default:
		sample = s.prop
		rate = usable / sample.Seconds()
		if rate > s.demand {
			rate = s.demand
		}
		if rate > s.link {
			rate = s.link
		}
	}
	s.lastRate, s.lastSamp = rate, sample
	s.now = s.now.Add(200 * time.Millisecond)
	s.received += uint64(rate * 0.2)
	s.tuner.observeAtSample(nil, int(rate*0.2), false, s.now,
		trunkInfoSample{minRTT: s.lifeMin, recentRTT: sample,
			received: s.received, receivedOK: true})
	return rate
}

func (s *gatePhysSim) run(sec float64) float64 {
	sum := 0.0
	n := int(sec * 5)
	for i := 0; i < n; i++ {
		sum += s.step()
	}
	return sum / float64(n)
}

// A demand-limited path whose propagation lengthens
// inside the old dead band (past a third of the
// baseline, inside the 50ms allowance) must still
// grow to a later bulk demand: tail utilization at
// least 97% and recovery inside 30s across the
// lengthening grid.
func TestGateLengtheningDemandJump(t *testing.T) {
	for _, tc := range []struct {
		base, delta time.Duration
		link        float64
	}{
		{90 * time.Millisecond, 45 * time.Millisecond, 1_000_000},
		{90 * time.Millisecond, 35 * time.Millisecond, 1_000_000},
		{90 * time.Millisecond, 50 * time.Millisecond, 1_000_000},
		{50 * time.Millisecond, 20 * time.Millisecond, 400_000},
		{50 * time.Millisecond, 25 * time.Millisecond, 400_000},
		{185 * time.Millisecond, 45 * time.Millisecond, 200_000},
		{185 * time.Millisecond, 60 * time.Millisecond, 200_000},
	} {
		s := newGatePhys(tc.base, tc.link, 60_000)
		s.run(60)
		s.prop = tc.base + tc.delta
		s.run(30)
		s.demand = 10_000_000
		s.run(20)
		if avg := s.run(10); avg < 0.97*tc.link {
			t.Fatalf("base %v delta %v: recovery avg %.0f of %.0f at 20-30s level %d base %v sample %v rate %.0f",
				tc.base, tc.delta, avg, tc.link, s.tuner.read.level, s.tuner.read.minRTT, s.lastSamp, s.lastRate)
		}
		if avg := s.run(60); avg < 0.97*tc.link {
			t.Fatalf("base %v delta %v: tail avg %.0f of %.0f",
				tc.base, tc.delta, avg, tc.link)
		}
		if s.tuner.read.level <= trunkBufMin {
			t.Fatalf("base %v delta %v: level pinned at floor",
				tc.base, tc.delta)
		}
	}
}

// Jitter around a 90ms path must not ratchet the
// baseline up across seeds: the audit drain against
// the lifetime minimum reverts a baseline the queue
// alone was holding up.
func TestGateJitterBaselineBounded(t *testing.T) {
	for seed := int64(1); seed <= 50; seed++ {
		link := 400_000.0
		s := newTunerQueueSim(90*time.Millisecond, link, 10_000_000)
		rng := rand.New(rand.NewSource(seed))
		srtt := 90 * time.Millisecond
		for i := 0; i < 3000; i++ {
			usable := float64(trunkWindowClamp(s.tuner.read.level))
			rate := link
			if capRate := usable / s.prop.Seconds(); capRate < rate {
				rate = capRate
			}
			trueRTT := s.prop
			if rate == link && usable > link*s.prop.Seconds() {
				trueRTT = time.Duration(
					usable / link * float64(time.Second))
			}
			target := trueRTT + time.Duration(
				(rng.Float64()*60-30)*float64(time.Millisecond))
			srtt += (target - srtt) / 4
			appRate := rate * (1 + 0.1*(2*rng.Float64()-1))
			s.now = s.now.Add(200 * time.Millisecond)
			s.received += uint64(rate * 0.2 *
				(1 + 0.05*(2*rng.Float64()-1)))
			s.tuner.observeAtSample(nil, int(appRate*0.2),
				false, s.now,
				trunkInfoSample{minRTT: s.lifeMin,
					recentRTT:  srtt,
					received:   s.received,
					receivedOK: true})
		}
		if base := s.tuner.read.minRTT; base > 110*time.Millisecond {
			t.Fatalf("seed %d: baseline %v above 110ms", seed, base)
		}
	}
}

// A slow path whose floor already serves the link
// returns to the floor on the queue verdict for a
// floor up-step and gates there: floor duty at
// least 95% and at most one probe per 600s.
func TestGateSlowProbeFloorDuty(t *testing.T) {
	s := newGatePhys(185*time.Millisecond, 50_000, 10_000_000)
	s.run(120)
	probes0 := s.tuner.read.probes
	floorSteps, steps := 0, 0
	sum := 0.0
	for i := 0; i < 3000; i++ {
		sum += s.step()
		steps++
		if s.tuner.read.level <= trunkBufMin {
			floorSteps++
		}
	}
	if duty := float64(floorSteps) / float64(steps); duty < 0.95 {
		t.Fatalf("floor duty %.2f below 0.95", duty)
	}
	if probes := s.tuner.read.probes - probes0; probes > 1 {
		t.Fatalf("probes +%d in 600s, want at most 1", probes)
	}
	if avg := sum / float64(steps); avg < 0.97*50_000 {
		t.Fatalf("avg %.0f below 97%% of link", avg)
	}
}

// A stale-high baseline over a shorter route is
// audited down against the lifetime minimum within
// 120s, with or without a standing queue gate:
// baseline at most 220ms, queue at most 120ms.
func TestGateShorteningAudit(t *testing.T) {
	for _, gated := range []bool{false, true} {
		s := newGatePhys(185*time.Millisecond, 100_000, 10_000_000)
		s.run(5)
		d := &s.tuner.read
		d.minRTT = 400 * time.Millisecond
		d.level = 40960
		if gated {
			d.queueUntil = s.now.Add(5 * time.Minute)
			d.queueRate = 100_000
			d.queueLevel = 40960
			d.queueRecent = 512 * time.Millisecond
			d.queueCap = true
			d.queueDrain = true
			d.probeSuppressUntil = s.now.Add(10 * time.Minute)
			d.probeSuppressRate = 100_000
			d.probeSuppressLevel = 40960
		}
		s.run(120)
		if d.minRTT > 220*time.Millisecond {
			t.Fatalf("gated %v: baseline %v above 220ms after 120s",
				gated, d.minRTT)
		}
		if queue := s.lastSamp - s.prop; queue > 120*time.Millisecond {
			t.Fatalf("gated %v: queue %v above 120ms after 120s",
				gated, queue)
		}
	}
}

func gateDRRWriter(t *testing.T, sids []uint32) (*muxWriter,
	map[uint32]*outQueue) {
	trunk := &muxTrunk{dead: make(chan struct{})}
	w := &muxWriter{trunk: trunk, winPending: map[uint32]uint32{},
		queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
		deficits: map[uint32]int{}, synackPending: map[uint32]bool{}}
	trunk.writer = w
	qs := map[uint32]*outQueue{}
	for _, sid := range sids {
		q := newOutQueue()
		qs[sid] = q
		if !w.register(sid, q) {
			t.Fatalf("register %d", sid)
		}
		t.Cleanup(q.drain)
	}
	return w, qs
}

func gateDRRRefill(qs map[uint32]*outQueue, sizes map[uint32]int,
	frames int) {
	for sid, q := range qs {
		for q.bytes < frames*sizes[sid] {
			q.mu.Lock()
			q.items = append(q.items, outItem{
				frame: muxEncode(sid, muxDATA, 0,
					make([]byte, sizes[sid])),
				data: sizes[sid]})
			q.bytes += sizes[sid]
			q.mu.Unlock()
		}
	}
}

func gateDRRSid(frame []byte) uint32 {
	return uint32(frame[0])<<24 | uint32(frame[1])<<16 |
		uint32(frame[2])<<8 | uint32(frame[3])
}

// Backlogged streams share payload within 20% of
// fair across frame-size mixes and batch caps, and
// a one-frame-per-gather gamer stays within twice
// its fair share against bulk streams.
func TestGateDRRFairShares(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sizes map[uint32]int
		rate  int64
	}{
		{"4x4000 cap20000",
			map[uint32]int{1: 4000, 2: 4000, 3: 4000, 4: 4000},
			400_000},
		{"mixed cap2048",
			map[uint32]int{1: 100, 2: 100, 3: 100, 4: 4000},
			40_960},
		{"mixed cap8192",
			map[uint32]int{1: 500, 2: 1000, 3: 2000, 4: 4000},
			163_840},
		{"8x1000 cap4096",
			map[uint32]int{1: 1000, 2: 1000, 3: 1000, 4: 1000,
				5: 1000, 6: 1000, 7: 1000, 8: 1000},
			81_920},
	} {
		var sids []uint32
		for sid := range tc.sizes {
			sids = append(sids, sid)
		}
		w, qs := gateDRRWriter(t, sids)
		w.trunk.udpOut = make(chan muxCtrlChunk, 1)
		w.trunk.rateHint.Store(tc.rate)
		gateDRRRefill(qs, tc.sizes, 64)
		got := map[uint32]int{}
		total := 0
		for g := 0; g < 200; g++ {
			for _, f := range w.gather() {
				if f.frame[4] == muxDATA {
					got[gateDRRSid(f.frame)] +=
						len(f.frame) - 8
					total += len(f.frame) - 8
				}
			}
			gateDRRRefill(qs, tc.sizes, 64)
		}
		fair := 1.0 / float64(len(tc.sizes))
		for sid := range tc.sizes {
			share := float64(got[sid]) / float64(total)
			if share < 0.8*fair || share > 1.2*fair {
				t.Fatalf("%s sid %d share %.3f outside "+
					"20%% of fair %.3f",
					tc.name, sid, share, fair)
			}
		}
	}

	// Gamer: one frame per gather against 32 bulk.
	sizes := map[uint32]int{1: 4000}
	sids := []uint32{1}
	for sid := uint32(2); sid <= 33; sid++ {
		sizes[sid] = 4000
		sids = append(sids, sid)
	}
	w, qs := gateDRRWriter(t, sids)
	w.trunk.udpOut = make(chan muxCtrlChunk, 1)
	w.trunk.rateHint.Store(400_000)
	got, total := 0, 0
	for g := 0; g < 200; g++ {
		q := qs[1]
		q.mu.Lock()
		if q.bytes == 0 {
			q.items = append(q.items, outItem{
				frame: muxEncode(1, muxDATA, 0,
					make([]byte, 4000)),
				data: 4000})
			q.bytes += 4000
		}
		q.mu.Unlock()
		bulk := map[uint32]*outQueue{}
		for sid := uint32(2); sid <= 33; sid++ {
			bulk[sid] = qs[sid]
		}
		gateDRRRefill(bulk, sizes, 64)
		for _, f := range w.gather() {
			if f.frame[4] == muxDATA {
				total += len(f.frame) - 8
				if gateDRRSid(f.frame) == 1 {
					got += len(f.frame) - 8
				}
			}
		}
	}
	if ratio := float64(got) / float64(total) * 33; ratio > 2 {
		t.Fatalf("gamer ratio %.2f above twice fair", ratio)
	}
}

// Data inside credit already promised parks past a
// decayed queue cap instead of resetting the stream;
// data past the promise still resets.
func TestGatePromisedCreditParks(t *testing.T) {
	trunk, w := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	s := &muxStream{
		id: 1, trunk: trunk,
		inQ:  newInboundQueue(80_896),
		outQ: newOutQueue(), dead: make(chan struct{}),
		targetWin: 80_896, winCeil: 80_896,
		creditGranted: 1 << 20,
	}
	s.inQ.owner = trunk.owner()
	trunk.streams[1] = s
	w.register(1, s.outQ)
	defer s.outQ.drain()
	sent := 0
	for sent < 1<<20 {
		n := 4088
		if sent+n > 1<<20 {
			n = (1 << 20) - sent
		}
		if !trunk.handleFrame(muxEncode(1, muxDATA, 0,
			make([]byte, n))) {
			t.Fatalf("handleFrame refused at %d", sent)
		}
		sent += n
		select {
		case <-s.dead:
			t.Fatalf("stream reset inside promised credit at %d",
				sent)
		default:
		}
	}
	s.inQ.mu.Lock()
	queued := s.inQ.bytes
	s.inQ.mu.Unlock()
	if queued != 1<<20 {
		t.Fatalf("parked %d bytes, want %d", queued, 1<<20)
	}
	// Past the promise resets.
	trunk.handleFrame(muxEncode(1, muxDATA, 0, make([]byte, 4088)))
	select {
	case <-s.dead:
	default:
		t.Fatal("over-credit data did not reset the stream")
	}
}

// A nonce whose recording saturation refused must
// not read as fresh after the cache drains, on the
// cookie, plain, and staged-issuance paths.
func TestGateNonceSaturationAfterDrain(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	drain := func(nc *nonceCacheT) {
		nc.mu.Lock()
		for k := range nc.m {
			delete(nc.m, k)
			break
		}
		nc.consumedBloom.adds = [3]int{}
		nc.issuedBloom.adds = [3]int{}
		nc.issuedIPBloom.adds = [3]int{}
		nc.mu.Unlock()
	}

	// Cookie path.
	nc := fullNonceCache()
	nc.consumedBloom.start = time.Now()
	nc.consumedBloom.adds[0] = nonceBloomMaxAdds
	if state := nc.checkAndRecordCookieState(
		[]byte{0x71}, []byte("id"), ip); state != nonceUnknownSaturated {
		t.Fatalf("saturated cookie = %v", state)
	}
	drain(nc)
	if state := nc.checkAndRecordCookieState(
		[]byte{0x71}, []byte("id"), ip); state == nonceFresh ||
		cookieValidates(state) {
		t.Fatalf("cookie fresh after drain = %v", state)
	}

	// Plain path.
	nc = fullNonceCache()
	nc.consumedBloom.start = time.Now()
	nc.consumedBloom.adds[0] = nonceBloomMaxAdds
	if state, _ := nc.checkAndRecordState(
		[]byte{0x72}, []byte("id")); state != nonceUnknownSaturated {
		t.Fatalf("saturated plain = %v", state)
	}
	drain(nc)
	if state, _ := nc.checkAndRecordState(
		[]byte{0x72}, []byte("id")); state == nonceFresh {
		t.Fatalf("plain fresh after drain = %v", state)
	}

	// Staged issuance whose tombstone adds saturate.
	nc = fullNonceCache()
	nc.issuedBloom.start = time.Now()
	nc.issuedBloom.adds[0] = nonceBloomMaxAdds
	nc.issuedIPBloom.start = time.Now()
	nc.issuedIPBloom.adds[0] = nonceBloomMaxAdds
	_, st := nc.recordRetryIssuedStaged(
		[]byte{0x73}, []byte("id"), ip)
	if st == nil {
		t.Fatal("staged issuance not created")
	}
	nc.commitStagedIssuance(st)
	drain(nc)
	if state := nc.checkAndRecordCookieState(
		[]byte{0x73}, []byte("id"), ip); state == nonceFresh ||
		cookieValidates(state) {
		t.Fatalf("staged cookie fresh after drain = %v", state)
	}

	// Issuance tombstones seeded beside a saturated
	// consumed filter: the first presentation cannot
	// record its consumption and marks the epoch, and
	// the presentation after the drain must not
	// validate on the tombstone path while that mark
	// stands.
	nc = fullNonceCache()
	now := time.Now()
	k := nonceKey([]byte{0x74}, []byte("id"))
	nc.issuedBloom.addLocked(k, now)
	nc.issuedIPBloom.addLocked(
		nonceIPKey([]byte{0x74}, []byte("id"), ip), now)
	nc.consumedBloom.start = now
	nc.consumedBloom.adds[0] = nonceBloomMaxAdds
	if state := nc.checkAndRecordCookieState(
		[]byte{0x74}, []byte("id"), ip); state != nonceUnknownSaturated {
		t.Fatalf("saturated tombstone cookie = %v", state)
	}
	drain(nc)
	if state := nc.checkAndRecordCookieState(
		[]byte{0x74}, []byte("id"), ip); state == nonceFresh ||
		cookieValidates(state) {
		t.Fatalf("tombstone cookie validates after drain = %v",
			state)
	}
}

// popFront keeps order queues from pinning a growing
// backing array.
func TestGatePopFrontBoundsBacking(t *testing.T) {
	s := make([]int, 0, 8)
	for i := 0; i < 10000; i++ {
		s = append(s, i)
		if len(s) > 4 {
			s = popFront(s)
		}
	}
	if cap(s) > 4*len(s)+64 {
		t.Fatalf("backing cap %d for len %d", cap(s), len(s))
	}
	if s[0] != 9996 {
		t.Fatalf("head %d, want 9996", s[0])
	}
}
