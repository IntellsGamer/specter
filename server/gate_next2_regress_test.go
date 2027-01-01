package main

import (
	"bytes"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// Packet/fluid closed loop for the delay CC: delivery
// is the smallest of the link rate, the inflight cap
// clocked by the propagation delay, and the pacer
// rate; the RTT sample is the propagation delay plus
// any queue the inflight stands over the link.
type ccSim struct {
	s       *udpSession
	now     time.Time
	prop    time.Duration
	link    float64
	jitter  bool
	stepIdx int
}

func ccSimCfg(t *testing.T) {
	t.Helper()
	oldDelay, oldMbps := cfg.udpCCDelay, cfg.udpMbps
	cfg.udpCCDelay = true
	cfg.udpMbps = 400
	t.Cleanup(func() {
		cfg.udpCCDelay, cfg.udpMbps = oldDelay, oldMbps
	})
}

func newCCSim(prop time.Duration, link float64) *ccSim {
	s := &udpSession{
		cwnd:     link * (prop + ccQueueTarget).Seconds(),
		ssthresh: link * (prop + ccQueueTarget).Seconds(),
		srtt:     prop, rttvar: prop / 10,
		minRTT: prop, minRTTAt: time.Now(),
		estRate: link, estPeakAt: time.Now(),
		ccEstPeak: link, ccEstPeakAt: time.Now(),
		sendBuf: make([]byte, 256<<10),
	}
	return &ccSim{s: s, now: time.Now(), prop: prop,
		link: link}
}

func (c *ccSim) step() float64 {
	const dt = 50 * time.Millisecond
	c.now = c.now.Add(dt)
	c.stepIdx++
	s := c.s
	capBytes := s.ccInflightCapNow(c.now)
	if int(s.cwnd) < capBytes {
		capBytes = int(s.cwnd)
	}
	s.inflight = capBytes
	delivery := c.link
	if r := float64(capBytes) / c.prop.Seconds(); r < delivery {
		delivery = r
	}
	if r := s.pacerRate(); r < delivery {
		delivery = r
	}
	sample := c.prop
	if q := time.Duration(float64(capBytes)/c.link*
		float64(time.Second)) - c.prop; q > 0 {
		sample += q
	}
	if c.jitter {
		// Mean excess about 200ms, trough at the
		// propagation delay every fourth sample.
		if c.stepIdx%4 == 0 {
			sample = c.prop
		} else {
			sample = c.prop + 267*time.Millisecond
		}
	}
	diff := s.srtt - sample
	if diff < 0 {
		diff = -diff
	}
	s.rttvar = s.rttvar*3/4 + diff/4
	s.srtt = s.srtt*7/8 + sample/8
	s.ccObserveRTT(c.now, sample)
	acked := int(delivery * dt.Seconds())
	s.ccDeliverySample(c.now, acked, sample)
	s.ccGrowCwnd(acked)
	return delivery
}

func (c *ccSim) run(seconds float64) float64 {
	rate := 0.0
	for i := 0; i < int(seconds*20); i++ {
		rate = c.step()
	}
	return rate
}

// A route lengthening from 185ms to 400ms at
// 400KB/s recovers in seconds: the trough
// re-baselines instead of the judged queue sealing
// the inflight cap against the stale baseline for
// minutes at a fraction of the link.
func TestCCLengtheningRecoversSeconds(t *testing.T) {
	ccSimCfg(t)
	c := newCCSim(185*time.Millisecond, 400_000)
	c.run(10)
	c.prop = 400 * time.Millisecond
	recovered := -1.0
	for i := 0; i < 30*20; i++ {
		rate := c.step()
		if recovered < 0 && rate >= 400_000*0.8 {
			recovered = float64(i+1) * 0.05
		}
	}
	if recovered < 0 || recovered > 15 {
		t.Fatalf("recovered after %.1fs est %.0f minRTT %v",
			recovered, c.s.estRate, c.s.minRTT)
	}
	if c.s.minRTT < 300*time.Millisecond ||
		c.s.minRTT > 500*time.Millisecond {
		t.Fatalf("baseline %v did not follow the route",
			c.s.minRTT)
	}
	sum := 0.0
	for i := 0; i < 100; i++ {
		sum += c.step()
	}
	if avg := sum / 100; avg < 400_000*0.8 {
		t.Fatalf("tail rate %.0f est %.0f", avg, c.s.estRate)
	}
}

// Jitter with a 200ms mean excess and a trough at
// the baseline is not standing queue: the estimate
// neither cuts to the floor nor refuses to rise.
func TestCCJitterTroughNoCollapse(t *testing.T) {
	ccSimCfg(t)
	c := newCCSim(185*time.Millisecond, 400_000)
	c.jitter = true
	c.run(30)
	if c.s.estRate < 400_000*0.5 {
		t.Fatalf("est collapsed to %.0f under jitter",
			c.s.estRate)
	}
	if c.s.minRTT > 250*time.Millisecond {
		t.Fatalf("baseline ratcheted to %v under jitter",
			c.s.minRTT)
	}
}

// A fast path keeps its estimate: trough judgment
// does not disturb host-delay-dominated delivery.
func TestCCFastPathNoRegress(t *testing.T) {
	ccSimCfg(t)
	c := newCCSim(5*time.Millisecond, 5_000_000)
	c.s.srtt = 30 * time.Millisecond
	c.run(10)
	if c.s.estRate < 5_000_000*0.5 {
		t.Fatalf("fast-path est %.0f", c.s.estRate)
	}
}

// A small-frame queue refilling beside many bulk
// streams takes at most about twice its fair share
// of the batch across frame sizes, bulk counts, and
// batch caps: lane service slices to credit and a
// per-stream share, and accrual rounds divide by
// every backlogged stream.
func TestServerDRRGamerMatrix(t *testing.T) {
	for _, frame := range []int{100, 1000, 4000} {
		for _, bulk := range []int{16, 32, 100} {
			for _, capBytes := range []int{2048, 16384, 65536} {
				trunk, w := regateWriter(t,
					int64(capBytes*20))
				bulkQs := map[uint32]*outQueue{}
				for sid := uint32(2); sid <= uint32(bulk+1); sid++ {
					q := newOutQueue()
					bulkQs[sid] = q
					w.register(sid, q)
					q.capBytes = muxQueueCap
					q.owner = nil
					t.Cleanup(q.drain)
				}
				gamerQ := newOutQueue()
				w.register(1, gamerQ)
				gamerQ.capBytes = muxQueueCap
				gamerQ.owner = nil
				t.Cleanup(gamerQ.drain)
				bulkFrames := map[uint32][]byte{}
				for sid := range bulkQs {
					bulkFrames[sid] = muxEncode(sid,
						muxDATA, 0, make([]byte, 4000))
				}
				gamerFrame := muxEncode(1, muxDATA, 0,
					make([]byte, frame))
				refill := func() {
					for sid, q := range bulkQs {
						for q.isEmpty() {
							for i := 0; i < 10; i++ {
								q.enqueue(outItem{
									frame: bulkFrames[sid],
									data:  4000},
									trunk.dead, trunk.dead)
							}
						}
					}
					if gamerQ.isEmpty() {
						gamerQ.enqueue(outItem{
							frame: gamerFrame,
							data:  frame},
							trunk.dead, trunk.dead)
					}
				}
				const gathers = 100
				gamerServed := 0
				for g := 0; g < gathers; g++ {
					refill()
					for _, f := range w.gather() {
						if len(f.frame) >= 8 &&
							f.frame[4] == muxDATA &&
							binary.BigEndian.Uint32(f.frame[0:4]) == 1 {
							gamerServed += len(f.frame) - 8
						}
					}
				}
				fair := float64(capBytes) /
					float64(bulk+1) * gathers
				if float64(gamerServed) > fair*2.2 {
					t.Errorf("frame %d bulk %d cap %d: gamer %d fair %.0f (%.2fx)",
						frame, bulk, capBytes,
						gamerServed, fair,
						float64(gamerServed)/fair)
				}
			}
		}
	}
}

// A saturated epoch mark standing while the Bloom
// filter has rotated room again and the map is still
// full does not validate a cookie presentation: the
// repeat presentation saturation refused to record
// must not lift the amplification cap.
func TestCookieSaturatedEpochFullCache(t *testing.T) {
	nc := fullNonceCache()
	nc.saturatedUntil = time.Now().Add(time.Minute)
	ip := netip.MustParseAddr("127.0.0.1")
	state := nc.checkAndRecordCookieState(
		[]byte{9}, []byte("id"), ip)
	if state != nonceUnknownSaturated ||
		cookieValidates(state) {
		t.Fatalf("saturated full-cache cookie state=%v validates=%v",
			state, cookieValidates(state))
	}
	if state, _ := nc.checkAndRecordState(
		[]byte{10}, []byte("id")); state != nonceUnknownSaturated {
		t.Fatalf("saturated full-cache plain state=%v", state)
	}
}

// A secret wrapped in a non-string psk value is
// judged as written: readable auto-discovered
// configs refuse it, explicit configs warn, and a
// wrapped placeholder stays exempt.
func TestRawPSKReadableGates(t *testing.T) {
	env := map[string]string{
		"SPECTER_PSK": "abababababababababababababababababababababababababababababababab",
	}
	for _, body := range []string{
		`{"psk":["` + testPSKHex + `"]}`,
		`{"psk":{"key":"` + testPSKHex + `"}}`,
	} {
		dir := t.TempDir()
		writeConfig(t, dir, "specter-server.json", body, 0o644)
		if _, err := parseTestConfig(t, "", []string{dir},
			env); err == nil {
			t.Fatalf("wrapped PSK %s accepted readable auto", body)
		}
		// Explicit config warns instead of refusing.
		var buf bytes.Buffer
		old := log.Writer()
		log.SetOutput(&buf)
		_, err := parseTestConfig(t,
			dir+"/specter-server.json", nil, env)
		log.SetOutput(old)
		if err != nil {
			t.Fatalf("wrapped PSK %s explicit: %v", body, err)
		}
		if !bytes.Contains(buf.Bytes(),
			[]byte("contains a PSK")) {
			t.Fatalf("wrapped PSK %s explicit: no warning in %q",
				body, buf.String())
		}
	}
	for _, body := range []string{
		`{"psk":["REPLACE_WITH_64_HEX_CHARS"]}`,
		`{"psk":{"key":"REPLACE_WITH_64_HEX_CHARS"}}`,
	} {
		dir := t.TempDir()
		writeConfig(t, dir, "specter-server.json", body, 0o644)
		if _, err := parseTestConfig(t, "", []string{dir},
			map[string]string{"SPECTER_PSK": testPSKHex}); err != nil {
			t.Fatalf("wrapped placeholder %s refused: %v",
				body, err)
		}
	}
}

// Reply custody commits at the first successful wire
// send, not at packetization: a packet that drops
// pre-wire carries its charge unsettled.
func TestDGCustodyCommitsAtWire(t *testing.T) {
	bucket := custodyBucket()
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	s := &udpSession{
		sendBuf: make([]byte, 64),
		sendSegs: []sendSegment{
			{n: 64, charges: []*natCharge{charge}},
		},
		sendSegBytes: 64,
		unacked:      map[uint64]*udpPkt{},
	}
	charges := s.consumeSendSegments(64)
	if committed.Load() {
		t.Fatal("charge committed at packetization")
	}
	pkt := &udpPkt{seq: 1, charges: charges}
	s.unacked[1] = pkt
	// Pre-wire drop: no markSent, charge still held.
	if committed.Load() || len(pkt.charges) != 1 {
		t.Fatal("pre-wire packet settled its charge")
	}
	s.markSent(pkt, time.Now())
	if !committed.Load() || pkt.charges != nil {
		t.Fatal("charge did not commit at wire send")
	}
	// A packet that never reaches the wire refunds.
	var committed2 atomic.Bool
	charge2 := custodyCharge(t, bucket, 100, &committed2)
	before := regressBalance(bucket)
	charge2.refund()
	if committed2.Load() ||
		!balanceNear(bucket, before+100) {
		t.Fatal("unsent packet charge not refunded")
	}
}

// A partial TCP write of a charged reply settles its
// charge instead of refunding bytes that went out,
// but does not refresh the NAT destination: the
// record never arrived whole.
func TestTCPPartialWriteChargeCommits(t *testing.T) {
	bucket := custodyBucket()
	before := regressBalance(bucket)
	var committed atomic.Bool
	charge := custodyCharge(t, bucket, 100, &committed)
	sk := testSessionKeys()
	client, server := net.Pipe()
	defer server.Close()
	s := &singleSession{
		conn: &partialWriteConn{Conn: client, n: 1},
		sk:   sk,
		wrec: newRecordWriter(sk, &sk.s2c, 16384),
		done: make(chan struct{}),
	}
	go func() {
		buf := make([]byte, 4096)
		_, _ = server.Read(buf)
	}()
	data := append([]byte{1, 192, 0, 2, 1, 0, 53},
		"reply"...)
	s.sendRecordCharged(data, charge)
	if committed.Load() {
		t.Fatal("partial write refreshed the NAT destination")
	}
	if !balanceNear(bucket, before-100) {
		t.Fatal("partial write refunded the charge")
	}
}

// Deep cross-traffic share collapse escapes the
// floor: share steps under the deep tier buy rate
// back while the baseline stands.
func TestTunerFluidDeepCrossShare(t *testing.T) {
	for _, tc := range []struct {
		cross   float64
		minRate float64
	}{
		{200_000, 70_000},
		{400_000, 40_000},
	} {
		s := newTunerFluidSim(185*time.Millisecond,
			400_000, 10_000_000)
		s.crossWin = tc.cross
		s.run(180)
		sum := 0.0
		for i := 0; i < 300; i++ {
			sum += s.step()
		}
		if avg := sum / 300; avg < tc.minRate {
			t.Errorf("cross %.0f tail %.0f level %d",
				tc.cross, avg, s.level())
		}
		if s.baseline() != 185*time.Millisecond {
			t.Errorf("cross %.0f baseline %v",
				tc.cross, s.baseline())
		}
	}
}
