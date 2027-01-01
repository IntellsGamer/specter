package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A clean slow path's estimate stays at the delivered
// rate and its queue near the target: the delivery
// sample counts each chunk once, pacing drains past a
// moderate excess, and the inflight cap does not slice
// the sender's own queue into its window.
func TestSrvCCPacketSlowCleanTail(t *testing.T) {
	ccSimCfg(t)
	for _, tc := range []struct {
		prop time.Duration
		link float64
	}{
		{20 * time.Millisecond, 50_000},
		{150 * time.Millisecond, 50_000},
		{20 * time.Millisecond, 400_000},
		{150 * time.Millisecond, 400_000},
	} {
		c := newSrvCCSim(tc.prop, tc.link, true, 42)
		rate := c.run(120, 20)
		estCap := tc.link * 1.10
		if tc.link == 400_000 {
			estCap = 412_000
		}
		if c.s.estRate > estCap {
			t.Errorf("prop %v link %.0f est %.0f, want <= %.0f",
				tc.prop, tc.link, c.s.estRate, estCap)
		}
		if c.queueAvg() > 40*time.Millisecond {
			t.Errorf("prop %v link %.0f queue avg %v, want <= 40ms",
				tc.prop, tc.link, c.queueAvg())
		}
		if c.s.minRTT > tc.prop+10*time.Millisecond {
			t.Errorf("prop %v link %.0f baseline %v ratcheted",
				tc.prop, tc.link, c.s.minRTT)
		}
		if rate < tc.link*0.95 {
			t.Errorf("prop %v link %.0f rate %.0f", tc.prop, tc.link, rate)
		}
	}
}

// A route shortening drains the old level's queue
// instead of expiring the baseline back up into it.
func TestTunerFluidShortening450To150(t *testing.T) {
	s := newTunerFluidSim(450*time.Millisecond, 400_000, 10_000_000)
	s.run(120)
	s.prop = 150 * time.Millisecond
	s.run(10)
	if q := s.queueDelay(); q >= 75*time.Millisecond {
		t.Fatalf("queue %v at +10s level %d baseline %v, want < 75ms",
			q, s.level(), s.baseline())
	}
	s.run(20)
	if s.baseline() >= 200*time.Millisecond {
		t.Fatalf("baseline %v at +30s, want < 200ms", s.baseline())
	}
	if s.rate < 400_000*0.97 {
		t.Fatalf("rate %.0f at +30s", s.rate)
	}
}

// A slow short path drains under the floor level so
// its standing queue stays bounded.
func TestTunerFluidSlowShortTail(t *testing.T) {
	s := newTunerFluidSim(20*time.Millisecond, 50_000, 10_000_000)
	s.run(120)
	if s.level() > 8<<10 {
		t.Fatalf("level %d, want <= 8KiB", s.level())
	}
	if q := s.queueDelay(); q > 150*time.Millisecond {
		t.Fatalf("queue %v, want <= 150ms", q)
	}
	if s.rate < 50_000*0.97 {
		t.Fatalf("rate %.0f", s.rate)
	}
}

// Guarantee frames are sliced to the batch room on a
// slow link: no gather overshoots the batch cap by a
// whole bulk frame.
func TestServerGatherGuaranteeSlicedToBatch(t *testing.T) {
	trunk, w := regateWriter(t, 50_000)
	addBulk(t, trunk, w, 99, 20)
	interQ := newOutQueue()
	w.register(1, interQ)
	t.Cleanup(interQ.drain)
	capB := w.batchCap()
	for gather := 0; gather < 50; gather++ {
		if _, ok := interQ.peek(); !ok {
			interQ.enqueue(outItem{
				frame: muxEncode(1, muxDATA, 0, make([]byte, 200)),
				data:  200}, trunk.dead, trunk.dead)
		}
		total := 0
		for _, f := range w.gather() {
			total += frameWireLen(f.frame)
		}
		if total > capB+128 {
			t.Fatalf("gather %d wire %d, want <= batchCap %d + overhead",
				gather, total, capB)
		}
	}
}

// Fast-path caps scale with the estimated BDP under
// the memory bound, so a 28MB/s path at 130ms is not
// window-capped under 200Mbit/s.
func TestCCFastPathCapsScale(t *testing.T) {
	ccSimCfg(t)
	s := &udpSession{
		estRate: 28_000_000,
		minRTT:  130 * time.Millisecond,
		srtt:    130 * time.Millisecond,
	}
	capB := s.ccInflightCapNow(time.Now())
	bdp := 28_000_000 * 0.130
	if float64(capB) < bdp {
		t.Fatalf("inflight cap %d, want >= BDP %.0f", capB, bdp)
	}
	if rate := float64(capB) / 0.130; rate < 25_000_000 {
		t.Fatalf("cap-clocked rate %.0f, want > 200Mbit/s", rate)
	}
	if n := ccPacketHardCap(28_000_000, 130*time.Millisecond); n <= int(bdp)/udpDataMax {
		t.Fatalf("packet cap %d binds under BDP packets %d",
			n, int(bdp)/udpDataMax)
	}
	if hard := ccInflightHardCap(1e12, time.Second); hard > 32<<20 {
		t.Fatalf("hard cap %d past memory bound", hard)
	}
}

// Wrapped raw PSK values fail closed however the key
// material is split or spelled; exact placeholders and
// empty containers stay exempt, padded ones do not.
func TestRawPSKSecretPresentWrapped(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"0123456789abcdef01234":null,"56789abcdef0123456789":null}`, true},
		{`{"aGVsbG8td29ybGQta2V5LW1hdGVyaWFs":null}`, true},
		{`{"01234567-89ab-cdef-0123-456789abcdef":null}`, true},
		{`["0123456789abcdef01234","56789abcdef0123456789"]`, true},
		{`"REPLACE_WITH_64_HEX_CHARS"`, false},
		{`["REPLACE_WITH_64_HEX_CHARS"]`, false},
		{`{}`, false},
		{`[]`, false},
		{`null`, false},
		{`" REPLACE_WITH_64_HEX_CHARS "`, true},
		{`{"key":"REPLACE_WITH_64_HEX_CHARS"}`, false},
	} {
		if got := rawPSKSecretPresent(json.RawMessage(tc.raw)); got != tc.want {
			t.Errorf("raw %s secret=%v, want %v", tc.raw, got, tc.want)
		}
	}
}

// Secret-shaped key names and misplaced environment
// values never echo into errors.
func TestConfigSecretEchoRedacted(t *testing.T) {
	hexKey := strings.Repeat("0123456789abcdef", 4)
	if got := safeKeyName(hexKey); strings.Contains(got, hexKey[:16]) {
		t.Fatalf("safeKeyName echoed hex key: %q", got)
	}
	if got := safeKeyName("listen_addr"); got != "(redacted)" {
		t.Fatalf("safeKeyName unknown identifier = %q", got)
	}
	if got := safeKeyName("listen"); got != "listen" {
		t.Fatalf("safeKeyName known key = %q", got)
	}
	dir := t.TempDir()
	path := writeConfig(t, dir, "specter-server.json",
		`{"`+hexKey+`":true}`, 0o600)
	if _, err := parseTestConfig(t, path, nil, nil); err == nil ||
		strings.Contains(err.Error(), hexKey[:16]) {
		t.Fatalf("unknown hex key error echoes secret: %v", err)
	}
	path = writeConfig(t, dir, "specter-server.json",
		`{"listen":"`+hexKey+`","listen":"`+hexKey+`"}`, 0o600)
	if _, err := parseTestConfig(t, path, nil, nil); err == nil ||
		strings.Contains(err.Error(), hexKey[:16]) {
		t.Fatalf("duplicate key error echoes secret: %v", err)
	}
	for name, env := range map[string]map[string]string{
		"mux":       {"SPECTER_MUX": hexKey},
		"transport": {"SPECTER_TRANSPORT": hexKey},
		"listen":    {"SPECTER_LISTEN": hexKey},
		"cc":        {"SPECTER_UDP_CC": hexKey},
	} {
		env["SPECTER_PSK"] = hexKey
		if _, err := parseTestConfig(t, "", nil, env); err == nil ||
			strings.Contains(err.Error(), hexKey[:16]) {
			t.Fatalf("%s error echoes misplaced secret: %v", name, err)
		}
	}
}
