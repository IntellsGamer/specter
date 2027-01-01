package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A route that lengthens and shortens back drains
// its sealed queue across flap depths and link
// rates: divergence and standing queue are judged
// rate-scaled, not by absolute rate or level gates.
func TestTunerFlapGrid(t *testing.T) {
	for _, short := range []time.Duration{20, 50, 185, 300} {
		for _, long := range []time.Duration{250, 350, 700, 1000} {
			if long <= short {
				continue
			}
			for _, link := range []float64{
				40_000, 50_000, 400_000, 2_000_000,
			} {
				s := newTunerFluidSim(
					short*time.Millisecond, link, 10_000_000)
				s.run(60)
				s.prop = long * time.Millisecond
				s.run(150)
				s.prop = short * time.Millisecond
				s.run(30)
				// Slow links size at the floor
				// window, whose standing queue
				// drains on the floor-audit
				// spacing; the bound there is
				// looser than the sealed-queue
				// bound at higher rates.
				bound := 120 * time.Millisecond
				if link <= 50_000 {
					bound = 250 * time.Millisecond
				}
				if q := s.queueDelay(); q >= bound {
					t.Errorf("flap %v->%v->%v link %.0f queue %v, want < %v",
						short, long, short, link, q, bound)
				}
				if s.rate < link*0.97 {
					t.Errorf("flap %v->%v->%v link %.0f rate %.0f, want >= 97%%",
						short, long, short, link, s.rate)
				}
			}
		}
	}
	// Repeat flap on a shorter cycle.
	s := newTunerFluidSim(185*time.Millisecond, 400_000, 10_000_000)
	s.run(60)
	for i := 0; i < 3; i++ {
		s.prop = 700 * time.Millisecond
		s.run(60)
		s.prop = 185 * time.Millisecond
		s.run(30)
		if q := s.queueDelay(); q >= 120*time.Millisecond {
			t.Errorf("repeat flap %d queue %v, want < 120ms", i, q)
		}
		if s.rate < 400_000*0.97 {
			t.Errorf("repeat flap %d rate %.0f", i, s.rate)
		}
	}
}

// A stable cross-traffic queue buys share back at
// moderate and deep depths instead of sealing where
// baseline absorption left it.
func TestWireCCCrossShareDeep(t *testing.T) {
	ccSimCfg(t)
	c := newWireCCSim(185*time.Millisecond, 400_000, true, 42)
	c.crossWin = 150_000
	rate := c.run(90, 30)
	if ratio := rate / payloadOf(400_000); ratio < 0.35 {
		t.Errorf("cross150 share %.2f, want >= 0.35", ratio)
	}
	if q := c.queueAvg(); q > 700*time.Millisecond {
		t.Errorf("cross150 queue %v, want <= 700ms", q)
	}
	// Deep cross queue on a slow link: the cross
	// window alone stands seconds of queue, so the
	// bound is share held without absorbing the
	// queue into the baseline.
	c = newWireCCSim(185*time.Millisecond, 50_000, true, 42)
	c.crossWin = 150_000
	rate = c.run(90, 30)
	if ratio := rate / payloadOf(50_000); ratio < 0.30 {
		t.Errorf("deep cross share %.2f, want >= 0.30", ratio)
	}
	if c.s.minRTT > 400*time.Millisecond {
		t.Errorf("deep cross baseline %v absorbed queue", c.s.minRTT)
	}
}

// Tiny packets pace at their measured wire cost:
// the factor cap sits at the physical ratio, so
// delivered payload covers the estimate.
func TestWireFactorTinyPackets(t *testing.T) {
	ccSimCfg(t)
	for _, pkt := range []int{1, 10, 14, 20} {
		s := &udpSession{
			estRate: 100_000,
			srtt:    185 * time.Millisecond,
			minRTT:  185 * time.Millisecond,
		}
		wire := paddedWireLen(pkt + 24)
		for i := 0; i < 50; i++ {
			s.noteWireRatio(wire, pkt)
		}
		delivered := s.pacerRateAt(time.Now()) *
			float64(pkt) / float64(wire)
		if delivered < s.estRate {
			t.Errorf("pkt %d delivered %.0f, want >= estimate %.0f",
				pkt, delivered, s.estRate)
		}
	}
}

// A batched ACK timer does not seal the estimate
// under the link at any grid or propagation delay.
func TestWireCCAckGrid(t *testing.T) {
	ccSimCfg(t)
	for _, grid := range []time.Duration{100, 200, 250} {
		for _, prop := range []time.Duration{185, 700} {
			c := newWireCCSim(prop*time.Millisecond, 400_000, false, 42)
			c.ackGrid = grid * time.Millisecond
			rate := c.run(60, 20)
			if ratio := rate / payloadOf(400_000); ratio < 0.80 {
				t.Errorf("ackGrid %v prop %v ratio %.2f, want >= 0.80",
					grid, prop, ratio)
			}
		}
	}
}

// A cold multi-second path ramps to the link
// inside thirty seconds.
func TestWireCCColdLongPath(t *testing.T) {
	ccSimCfg(t)
	c := newWireCCSim(2500*time.Millisecond, 10_000_000, false, 42)
	c.rwnd = udpRecvCapMax
	rate := c.run(30, 5)
	if ratio := rate / payloadOf(10_000_000); ratio < 0.85 {
		t.Errorf("cold 2.5s/10M ratio %.2f by 30s, want >= 0.85", ratio)
	}
	if q := c.queueAvg(); q > 300*time.Millisecond {
		t.Errorf("cold 2.5s/10M queue %v, want <= 300ms", q)
	}
}

func grantTestTrunk(t *testing.T, entry *ipQueuedEntry) *muxTrunk {
	t.Helper()
	trunk, _ := regateWriter(t, 0)
	trunk.streams = map[uint32]*muxStream{}
	trunk.pending = map[uint32]*muxPending{}
	trunk.ipEntry = entry
	admissionMu.Lock()
	admissionTrunks[trunk] = struct{}{}
	admissionMu.Unlock()
	t.Cleanup(func() {
		admissionMu.Lock()
		delete(admissionTrunks, trunk)
		admissionMu.Unlock()
		for _, s := range trunk.streams {
			s.outQ.drain()
		}
	})
	return trunk
}

func grantTestStream(trunk *muxTrunk, id uint32,
	queued int, age time.Duration, rate int64) *muxStream {
	s := &muxStream{
		id: id, trunk: trunk,
		inQ: newInboundQueue(1 << 20), outQ: newOutQueue(),
		dead: make(chan struct{}),
	}
	s.lastActivity.Store(time.Now().Add(-age).UnixNano())
	s.demandRate.Store(rate)
	if queued > 0 {
		s.inQ.mu.Lock()
		s.inQ.bytes = queued
		s.inQ.mu.Unlock()
	}
	trunk.streams[id] = s
	return s
}

// Idle streams on other addresses do not divide the
// global fair-share denominator, and one-byte or
// trickle streams count by demand, not whole: a
// lone bulk stream keeps a large window beside
// each crowd.
func TestGrantDemandWeighted(t *testing.T) {
	bulkEntry := &ipQueuedEntry{trunks: map[*muxTrunk]struct{}{}}
	bulk := grantTestTrunk(t, bulkEntry)
	grantTestStream(bulk, 1, 256<<10, 0, 1_000_000)
	bulk.reservationCount.Store(1)

	// Cross-address idle crowd.
	for i := 0; i < 20; i++ {
		entry := &ipQueuedEntry{trunks: map[*muxTrunk]struct{}{}}
		tr := grantTestTrunk(t, entry)
		for j := uint32(1); j <= 50; j++ {
			grantTestStream(tr, j, 0, time.Minute, 0)
		}
		tr.reservationCount.Store(50)
	}
	if cap := bulk.fairWindowCap(0); cap < 1_000_000 {
		t.Errorf("fair cap %d beside cross-address idle crowd, want >= 1M", cap)
	}

	// One-byte active crowd on the same trunk.
	oneByte := grantTestTrunk(t,
		&ipQueuedEntry{trunks: map[*muxTrunk]struct{}{}})
	grantTestStream(oneByte, 1, 256<<10, 0, 1_000_000)
	for j := uint32(2); j <= 257; j++ {
		grantTestStream(oneByte, j, 1, 0, 1)
	}
	oneByte.reservationCount.Store(257)
	if cap := oneByte.fairWindowCap(0); cap < 1_000_000 {
		t.Errorf("fair cap %d beside one-byte crowd, want >= 1M", cap)
	}

	// Trickle streams last touched most of the idle
	// span ago.
	trickle := grantTestTrunk(t,
		&ipQueuedEntry{trunks: map[*muxTrunk]struct{}{}})
	grantTestStream(trickle, 1, 256<<10, 0, 1_000_000)
	for j := uint32(2); j <= 257; j++ {
		grantTestStream(trickle, j, 0, 9*time.Second, 100)
	}
	trickle.reservationCount.Store(257)
	if cap := trickle.fairWindowCap(0); cap < 1_000_000 {
		t.Errorf("fair cap %d beside trickle crowd, want >= 1M", cap)
	}
}

// Path material in errors is redacted by default at
// every chunk size and spelling, and wrapped errors
// stay reachable.
func TestPathRedactionChunks(t *testing.T) {
	hex64 := strings.Repeat("abcd1234", 8)
	for _, chunk := range []int{2, 4, 8, 16, 32, 64} {
		var parts []string
		for i := 0; i < len(hex64); i += chunk {
			parts = append(parts, hex64[i:i+chunk])
		}
		for _, sep := range []string{"/", ".", "_", "-"} {
			path := "/tmp/" + strings.Join(parts, sep) + "/config"
			msg := scrubPathText("open "+path+": permission denied", path)
			for _, p := range parts {
				if len(p) >= 8 && strings.Contains(msg, p) {
					t.Errorf("chunk %d sep %q leaked %q in %q",
						chunk, sep, p, msg)
				}
			}
			// A wrapped error quoting a resolved
			// spelling the caller did not name.
			wrapped := scrubPathError(
				errors.New("open " + path + ": permission denied"))
			if strings.Contains(wrapped.Error(), hex64[:16]) {
				t.Errorf("chunk %d sep %q wrapped leak %q",
					chunk, sep, wrapped)
			}
		}
	}
	err := scrubPathError(
		&os.PathError{Op: "open", Path: "/tmp/" + hex64, Err: os.ErrNotExist},
		"/tmp/"+hex64)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("scrubbed error lost wrap: %v", err)
	}
	if strings.Contains(err.Error(), hex64[:16]) {
		t.Errorf("scrubbed error leaked path: %v", err)
	}
}

// A group-writable ancestor of a symlinked config
// is refused without quoting the ancestor, the
// resolved target, or the secret-shaped component.
func TestTrustedPathSymlinkRedacted(t *testing.T) {
	hex64 := strings.Repeat("abcd1234", 8)
	base := t.TempDir()
	secretDir := filepath.Join(base, hex64)
	if err := os.Mkdir(secretDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretDir, 0o777); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(secretDir, "config")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	_, err := checkTrustedPath(link, "config file")
	if err == nil {
		t.Fatal("group-writable ancestor accepted")
	}
	for _, leak := range []string{hex64, hex64[:16], secretDir, target, link} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaked %q: %v", leak, err)
		}
	}
}

// Unknown-environment reporting omits secret-shaped
// names under the shared predicate and folds case
// on Windows.
func TestUnknownEnvCorpus(t *testing.T) {
	omitted := []string{
		"SPECTER_AB_CD_EF_GH=1",
		"SPECTER_MY_PASS_123=1",
		"SPECTER_CORRECT_HORSE_BATTERY_STAPLE=1",
		"SPECTER_FOO_abcd_1234_ef56_7890=1",
	}
	reported := unknownSpecterEnv(append(omitted,
		"SPECTER_UDP_MBPS=1", // known
		"SPECTER_TYPO_OPTION=1",
	))
	if len(reported) != 1 || reported[0] != "SPECTER_TYPO_OPTION" {
		t.Errorf("reported %v, want only the plain typo", reported)
	}
	// Windows case folding: a lowercase spelling of
	// a known name is known, an unknown one is
	// still reported.
	folded := unknownSpecterEnvFor([]string{
		"specter_udp_mbps=1",
		"Specter_Typo_Option=1",
	}, true)
	if len(folded) != 1 {
		t.Errorf("folded reported %v, want one unknown", folded)
	}
	unfolded := unknownSpecterEnvFor([]string{
		"specter_udp_mbps=1",
	}, false)
	if len(unfolded) != 0 {
		t.Errorf("unfolded reported %v, want none", unfolded)
	}
}

// The mux feed cap is continuous through the former
// 200KiB/s seam.
func TestMuxFeedCapSeam(t *testing.T) {
	old := cfg.udpCCDelay
	cfg.udpCCDelay = true
	defer func() { cfg.udpCCDelay = old }()
	prev := 0
	for rate := 10_000.0; rate <= 4_000_000; rate *= 1.05 {
		cap := muxFeedCap(rate)
		if cap < prev {
			t.Fatalf("feed cap fell at rate %.0f: %d < %d", rate, cap, prev)
		}
		if prev > 0 && cap > prev*2 {
			t.Fatalf("feed cap jumped at rate %.0f: %d -> %d", rate, prev, cap)
		}
		prev = cap
	}
	if cap := muxFeedCap(200 << 10); cap <= 0 || cap > 32<<10 {
		t.Errorf("feed cap at seam %d", cap)
	}
	cfg.udpCCDelay = false
	if cap := muxFeedCap(1_000_000); cap != 256<<10 {
		t.Errorf("feed cap CC off %d, want %d", cap, 256<<10)
	}
}

// Secret material split across keys at the lowered
// aggregate thresholds is detected, and a plain
// readable config is not flagged.
func TestSplitSecretThresholds(t *testing.T) {
	mk := func(v string) json.RawMessage {
		b, _ := json.Marshal(v)
		return b
	}
	if !rawConfigSecretPresent(map[string]json.RawMessage{
		"a": mk("abcd1234"), "b": mk("ef567890"),
	}) {
		t.Error("8+8 hex split across keys not detected")
	}
	if rawConfigSecretPresent(map[string]json.RawMessage{
		"listen": mk("127.0.0.1:8443"),
		"log":    mk("info"),
	}) {
		t.Error("plain readable config flagged")
	}
}

// ACK deferral is bounded by half the srtt, and
// the exempt refill floors at the ACK cost of the
// proven receive rate.
func TestAckDeferralBound(t *testing.T) {
	s := &udpSession{srtt: 400 * time.Millisecond}
	if bound := s.ackDeferBound(); bound != 200*time.Millisecond {
		t.Errorf("ack defer bound %v, want 200ms", bound)
	}
	s.srtt = 4 * time.Second
	if bound := s.ackDeferBound(); bound != 250*time.Millisecond {
		t.Errorf("ack defer bound %v, want capped 250ms", bound)
	}
	s.srtt = 185 * time.Millisecond
	s.recvRate = 400_000
	s.recvRateAt = time.Now()
	need := 400_000 * float64(paddedWireLen(24)) / (2 * udpDataMax)
	if rate := s.urgentRefillRate(); rate < need {
		t.Errorf("urgent refill %.0f below ACK need %.0f", rate, need)
	}
}
