package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Older small droppable retransmissions plus a continuing
// supply of small droppable first transmissions must not
// skim the buckets a maximum WIN retransmission needs:
// the WIN packet gets a bounded allocation deadline, with
// at most one small droppable turn ahead of it.
func TestOlderPongRetxSupplyDoesNotStarveWinRetransmit(t *testing.T) {
	now := time.Now()
	u := fastFloorSession(t, now)
	u.exemptTokens = 0
	u.droppableTokens = 0
	u.mu.Lock()
	var pongs []*udpPkt
	for i := 0; i < 20; i++ {
		p := &udpPkt{seq: uint64(1 + i), data: make([]byte, 18),
			urgent: true, dropByt: 18,
			sentAt:    now.Add(-2 * time.Second),
			firstSent: now.Add(-2 * time.Second)}
		u.allocLocked(p)
		u.retxNow[p.seq] = true
		pongs = append(pongs, p)
	}
	win := &udpPkt{seq: 50, data: make([]byte, udpMaxChunk),
		urgent: true, dropByt: udpMaxChunk, win: true,
		sentAt:    now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(win)
	u.retxNow[50] = true
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.maxSentSeq = 50
	u.nextSeq = 51
	u.mu.Unlock()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				u.mu.Lock()
				seq := u.nextSeq
				u.nextSeq++
				p := &udpPkt{seq: seq, data: make([]byte, 18),
					urgent: true, dropByt: 18}
				u.allocLocked(p)
				u.mu.Unlock()
				u.mu.Lock()
				pongs = append(pongs, p)
				u.mu.Unlock()
			}
		}
	}()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	waitFor(t, "WIN retransmission", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return win.retries > 0
	})
	u.mu.Lock()
	defer u.mu.Unlock()
	before := 0
	for _, p := range pongs {
		if !p.sentAt.IsZero() && p.sentAt.Before(win.sentAt) &&
			p.sentAt.After(now) {
			before++
		}
	}
	if before > 1 {
		t.Fatalf("%d small droppable packets sent before WIN, want at most one turn", before)
	}
}

// A mixed essential+droppable packet charges the whole
// wire length to the droppable share, and its
// retransmission is gated by that share like a
// droppable-only packet instead of riding an overdraw.
func TestMixedPacketWholeWireShareAndRetxGate(t *testing.T) {
	mixed := &udpPkt{data: make([]byte, udpMaxChunk), urgent: true,
		essential: true, dropByt: 14, win: true}
	if got := mixed.droppableWireEstimate(); got != udpMaxTotal {
		t.Fatalf("mixed droppable wire estimate = %v, want %d", got, udpMaxTotal)
	}
	if got := mixed.droppableShareCharge(udpMaxTotal); got != udpMaxTotal {
		t.Fatalf("mixed droppable share charge = %v, want %d", got, udpMaxTotal)
	}
	essentialOnly := &udpPkt{data: make([]byte, udpMaxChunk),
		urgent: true, essential: true}
	if got := essentialOnly.droppableShareCharge(udpMaxTotal); got != 0 {
		t.Fatalf("essential-only share charge = %v, want 0", got)
	}

	now := time.Now()
	u := fastFloorSession(t, now)
	u.exemptTokens = 2448
	u.droppableTokens = 0
	u.mu.Lock()
	p := &udpPkt{seq: 1, data: make([]byte, udpMaxChunk),
		urgent: true, essential: true, dropByt: 14, win: true,
		sentAt:    now.Add(-2 * time.Second),
		firstSent: now.Add(-2 * time.Second)}
	u.allocLocked(p)
	u.retxNow[1] = true
	u.inflightByt += udpMaxChunk + udpDataPrefix
	u.maxSentSeq = 1
	u.nextSeq = 2
	u.mu.Unlock()
	go u.sendLoop()
	defer u.kill(errors.New("test done"))
	// The share bucket needs about 210ms to refill to a
	// maximum packet at this rate; an overdraw gate would
	// send in the first pass.
	time.Sleep(80 * time.Millisecond)
	u.mu.Lock()
	early := p.retries
	u.mu.Unlock()
	if early != 0 {
		t.Fatal("mixed retransmission sent before the droppable share afforded it")
	}
	waitFor(t, "mixed retransmission", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return p.retries > 0
	})
}

// Hello padding length, UDP hello total, and padding
// one-bit ratio are drawn from the full accepted ranges
// independent of the PSK, so samples do not identify the
// deployment.
func TestHelloPaddingIndependentOfPSK(t *testing.T) {
	setupPSK(t)
	for k := 0; k < 2; k++ {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		psk = key
		ratioSum := 0
		lo, hi := helloPadMax, helloPadMin
		const samples = 64
		for i := 0; i < samples; i++ {
			h, err := makeHello(transportTCP, modeSingle)
			if err != nil {
				t.Fatal(err)
			}
			pad := len(h.helloC) - helloFixedLen
			if pad < helloPadMin || pad > helloPadMax {
				t.Fatalf("hello pad %d outside [%d,%d]", pad,
					helloPadMin, helloPadMax)
			}
			lo = min(lo, pad)
			hi = max(hi, pad)
			ones := 0
			for _, b := range h.helloC[helloFixedLen:] {
				ones += popcount8(b)
			}
			ratioSum += ones * 1000 / (pad * 8)
			h.discard()
		}
		if hi-lo < 200 {
			t.Fatalf("hello pads span only [%d,%d] under one PSK", lo, hi)
		}
		if mean := ratioSum / samples; mean < 440 || mean > 560 {
			t.Fatalf("mean pad ratio %d, want near 500", mean)
		}
	}
	// UDP hello totals stay in the accepted range and fit
	// the hello plus a longest-form target and cookie.
	sid := bytes.Repeat([]byte{7}, 16)
	target := make([]byte, maxHelloTarget)
	target[0] = 3
	for i := 0; i < 32; i++ {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		psk = key
		h, err := makeHello(transportUDP, modeUDPStream)
		if err != nil {
			t.Fatal(err)
		}
		need := len(h.helloC) + helloTagLen + 16 + 9 + 16 + 36 + 2 + len(target)
		dg, err := buildHelloDatagram(h, sid, modeUDPStream, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(dg) < max(udpHelloMin, need) || len(dg) > udpHelloMax {
			t.Fatalf("udp hello total %d outside [%d,%d]",
				len(dg), max(udpHelloMin, need), udpHelloMax)
		}
		h.discard()
	}
	setupPSK(t)
}

// Invalid values already in the file are never migrated
// into a different value: migration refuses and leaves
// the file byte-identical. Null and zero forms of every
// defaulted key normalize to the effective default.
func TestMigrateConfigInvalidValuesPreserved(t *testing.T) {
	// Fixtures carry a valid 64-hex PSK so each case
	// is judged on the value it names, not the key.
	fixPSK := func(s string) string {
		return strings.Replace(s, `"psk":"abab"`,
			`"psk":"`+strings.Repeat("ab", 32)+`"`, 1)
	}
	invalid := []string{
		`{"server":"203.0.113.10","psk":"abab","transport":"bogus"}`,
		`{"server":"203.0.113.10","psk":"abab","mux":"sometimes"}`,
		`{"server":"203.0.113.10","psk":"abab","udp_cc":"cubic"}`,
		`{"server":"203.0.113.10","psk":"abab","port":70000}`,
		`{"server":"203.0.113.10","psk":"abab","port":-1}`,
		`{"server":"203.0.113.10","psk":"abab","port":"43117"}`,
		`{"server":"203.0.113.10","psk":"abab","mux_trunks":99}`,
		`{"server":"203.0.113.10","psk":"abab","idle_timeout_sec":5}`,
		`{"server":"203.0.113.10","psk":"abab","udp_mbps":0.5}`,
		`{"server":"203.0.113.10","psk":"abab","udp_mbps":"400"}`,
		`{"server":"203.0.113.10","psk":"abab","early_reply":"true"}`,
		`{"server":"203.0.113.10","psk":"abab","allow_insecure_bind":1}`,
		`{"server":"203.0.113.10","psk":"abab","socks_listen":"noport"}`,
		`{"server":"203.0.113.10","psk":"abab","server_ip":"not-an-ip"}`,
		`{"server":"203.0.113.10","psk":"abab","unknown_key":true}`,
		`{"server":123,"psk":"abab"}`,
		`{"server":"203.0.113.10","server":"198.51.100.7","psk":"abab"}`,
		`null`,
		`[1,2,3]`,
	}
	for _, content := range invalid {
		content = fixPSK(content)
		path := writeConfig(t, content)
		migrated, err := migrateConfigFile(path, []byte(content))
		if err == nil || migrated {
			t.Fatalf("migrate %s: migrated=%v err=%v, want refusal", content, migrated, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != content {
			t.Fatalf("invalid config %s was rewritten to %s", content, data)
		}
	}

	nulls := fixPSK(`{"server":"203.0.113.10","psk":"abab","port":null,` +
		`"transport":null,"mux":null,"mux_trunks":null,"early_reply":null,` +
		`"socks_listen":null,"socks_user":null,"socks_pass":null,` +
		`"allow_insecure_bind":null,"server_ip":null,` +
		`"idle_timeout_sec":null,"udp_mbps":null,"udp_cc":null}`)
	path := writeConfig(t, nulls)
	migrated, err := migrateConfigFile(path, []byte(nulls))
	if err != nil || !migrated {
		t.Fatalf("migrate nulls: migrated=%v err=%v", migrated, err)
	}
	fields := readConfigMap(t, path)
	for key, def := range configDefaults {
		if got := string(fields[key]); got != def {
			t.Fatalf("%s = %s, want default %s", key, got, def)
		}
	}

	// An explicit zero or empty value for a key whose
	// default is neither is invalid, not unset: migration
	// refuses it instead of silently substituting the
	// default.
	for _, content := range []string{
		`{"server":"203.0.113.10","psk":"abab","transport":""}`,
		`{"server":"203.0.113.10","psk":"abab","mux_trunks":0}`,
		`{"server":"203.0.113.10","psk":"abab","idle_timeout_sec":0}`,
		`{"server":"203.0.113.10","psk":"abab","udp_mbps":0.0}`,
		`{"server":"203.0.113.10","psk":"abab","udp_cc":""}`,
	} {
		content = fixPSK(content)
		path := writeConfig(t, content)
		if migrated, err := migrateConfigFile(path,
			[]byte(content)); err == nil || migrated {
			t.Fatalf("migrate %s: migrated=%v err=%v, want refusal",
				content, migrated, err)
		}
	}

	// Case normalizes and padding does not; mux "auto"
	// stays the shared value both clients read.
	alias := fixPSK(`{"server":"203.0.113.10","psk":"abab","transport":"UDP",` +
		`"mux":"auto","udp_cc":"AIMD"}`)
	path = writeConfig(t, alias)
	if _, err := migrateConfigFile(path, []byte(alias)); err != nil {
		t.Fatal(err)
	}
	fields = readConfigMap(t, path)
	for key, want := range map[string]string{
		"transport": `"udp"`, "mux": `"auto"`, "udp_cc": `"aimd"`,
	} {
		if got := string(fields[key]); got != want {
			t.Fatalf("%s = %s, want %s", key, got, want)
		}
	}
}

// Migration does not carry group/world access onto the
// rewritten config, which contains the PSK.
func TestMigrateConfigTightensMode(t *testing.T) {
	content := `{"server":"203.0.113.10","psk":"` +
		strings.Repeat("ab", 32) + `"}`
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	migrated, err := migrateConfigFile(path, []byte(content))
	if err != nil || !migrated {
		t.Fatalf("migrate: migrated=%v err=%v", migrated, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm&0077 != 0 {
		t.Fatalf("migrated config mode %o is group/world accessible", perm)
	}
	// The migrated file still parses and carries defaults.
	var fields map[string]json.RawMessage
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
}
