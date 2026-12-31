package main

import (
	"encoding/binary"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A maximum-size retransmission must not bypass the waiting
// WIN gate, a served WIN turn is consumed by one bypass,
// and new WIN credit makes a served turn stale. With those
// bounds, refill reaches the WIN gate and the essential
// flush instead of pinning at the floor reserve.
func TestMaxRetxReserveBypassBoundedAndTurnStale(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 4)
	s.shedWin = map[uint32]shedWinEntry{
		3: {credit: 65536, queue: q, gen: q.gen},
	}
	// At the WIN gate a maximum-size retransmission is
	// gated, small and large alike.
	s.urgentTokens = ackExemptFloorWaiting()
	s.urgentLast = time.Now()
	if s.retxAllow(time.Now(), udpMaxDatagram) {
		t.Fatal("maximum retransmission bypassed the WIN gate")
	}
	if s.retxAllow(time.Now(), 128) {
		t.Fatal("small retransmission bypassed the WIN gate")
	}
	// WIN serves its turn; one maximum-size retransmission
	// may then spend below the gate, consuming the turn.
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})},
		[]essentialIdentity{{queue: q, gen: q.gen}}))
	if !s.essentialFairServedWin {
		t.Fatal("WIN packet did not serve its turn")
	}
	s.urgentTokens = udpMaxDatagram + ackExemptFloor()
	s.urgentLast = time.Now()
	data := &udpPkt{seq: 90, wire: make([]byte, udpMaxDatagram),
		sentAt: time.Now(), firstSent: time.Now()}
	s.unacked[90] = data
	if _, ok := s.retransmitGate(data); !ok {
		t.Fatal("retransmission gated after WIN served")
	}
	s.chargeRetransmit(data, 0)
	if s.essentialFairServedWin {
		t.Fatal("bypass below the WIN gate did not consume the turn")
	}
	if s.urgentTokens > ackExemptFloor()+1 {
		t.Fatalf("tokens %v after bypass, want floor reserve", s.urgentTokens)
	}
	// A served turn measured against earlier credit goes
	// stale when new credit arrives.
	s.markWinServed(paddedWireLen(24))
	s.shedWin[3] = shedWinEntry{credit: 131072, queue: q, gen: q.gen}
	if s.winTurnValid() {
		t.Fatal("served turn survived new WIN credit")
	}
	// Refill to the cap admits the essential flush above
	// the WIN reserve: the deadline is reachable even
	// while WIN credit waits unserved.
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	before := len(s.unacked)
	s.flushEssentialRetry()
	if len(s.unacked) == before {
		t.Fatal("essential flush made no progress at a full bucket")
	}
	if s.urgentTokens < ackExemptFloorWaiting()-1 {
		t.Fatalf("flush spent the WIN reserve: %v", s.urgentTokens)
	}
}

// Small droppable and mixed retransmissions must not skim
// the droppable share refill ahead of an older gated
// droppable retransmission: the oldest packet reaches its
// share charge first.
func TestSmallDroppableRetxCannotSkimShare(t *testing.T) {
	s, _, _ := slowExemptSession(t)
	mkPkt := func(seq uint64, frames [][]byte, wire int) *udpPkt {
		chunk := chunkOf(frames, make([]essentialIdentity, len(frames)))
		return &udpPkt{
			seq: seq, data: chunk.data, wire: make([]byte, wire),
			sentAt: time.Now(), firstSent: time.Now(),
			urgent: true, urgentWire: wire,
		}
	}
	win := muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0})
	pong := muxEncode(0, muxPONG, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	rst := muxEncode(9, muxRST, 0, nil)
	oldest := mkPkt(1, [][]byte{win}, udpMaxDatagram)
	small := mkPkt(2, [][]byte{pong}, 128)
	mixed := mkPkt(3, [][]byte{win, rst}, 128)
	for _, pkt := range []*udpPkt{oldest, small, mixed} {
		s.unacked[pkt.seq] = pkt
	}
	s.nextSeq = 4
	// Share refill arrives in small increments; the small
	// packets are attempted at each increment and must
	// stay gated behind the oldest packet.
	s.droppableTokens = 0
	s.droppableLast = time.Now()
	if _, ok := s.retransmitGate(oldest); ok {
		t.Fatal("oldest droppable retransmission escaped the share bucket")
	}
	for step := 0; step < 10; step++ {
		s.droppableTokens += 128
		s.droppableLast = time.Now()
		s.urgentTokens = s.urgentTokenCap()
		s.urgentLast = time.Now()
		if _, ok := s.retransmitGate(small); ok {
			t.Fatalf("small droppable retransmission skimmed share at step %d", step)
		}
		if _, ok := s.retransmitGate(mixed); ok {
			t.Fatalf("small mixed retransmission skimmed share at step %d", step)
		}
	}
	if s.droppableTokens < udpMaxDatagram {
		t.Fatalf("share tokens %v, want the oldest charge accumulated", s.droppableTokens)
	}
	dropCharge, ok := s.retransmitGate(oldest)
	if !ok {
		t.Fatal("oldest droppable retransmission still gated at its charge")
	}
	s.chargeRetransmit(oldest, dropCharge)
	// The next oldest may now spend the share.
	s.droppableTokens = s.droppableBurst()
	s.droppableLast = time.Now()
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	if _, ok := s.retransmitGate(small); !ok {
		t.Fatal("next droppable retransmission gated after oldest served")
	}
}

// Packed WIN frames split to the available budget while
// essential frames wait, so credit progress does not need
// the full share burst in one packet.
func TestPackedWinSplitsToAvailableBudget(t *testing.T) {
	s, _, q := slowExemptSession(t)
	queueEssentialRetry(t, s, 2)
	var frames [][]byte
	var ids []essentialIdentity
	for i := 0; i < 32; i++ {
		frames = append(frames, muxEncode(3, muxWIN, 0, []byte{0, 1, 0, 0}))
		ids = append(ids, essentialIdentity{queue: q, gen: q.gen})
	}
	// Share budget affords a 640-byte packet, not the
	// whole packed chunk.
	s.droppableTokens = 640
	s.droppableLast = time.Now()
	s.urgentTokens = s.urgentTokenCap()
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(frames, ids))
	if len(s.unacked) == 0 {
		t.Fatal("packed WIN made no progress within the available budget")
	}
	for _, pkt := range s.unacked {
		if len(pkt.wire) > 640 {
			t.Fatalf("WIN packet wire %d exceeds available budget 640", len(pkt.wire))
		}
		if !payloadHasWin(pkt.data) {
			t.Fatal("split packet carries no WIN frame")
		}
	}
	if !s.essentialFairServedWin {
		t.Fatal("split WIN progress did not serve the turn")
	}
}

// Essential first transmissions and deferred STATUS keep
// each other's and the WIN gate affordable.
func TestEssentialAndStatusLeaveWaitingGates(t *testing.T) {
	s, _, q := slowExemptSession(t)
	s.shedWin = map[uint32]shedWinEntry{
		3: {credit: 65536, queue: q, gen: q.gen},
	}
	s.essentialWaiting = true
	// At the essential gate alone, a small essential packet
	// would leave tokens below the WIN gate; it sheds to
	// retry instead.
	s.urgentTokens = ackExemptFloor() + 128
	s.urgentLast = time.Now()
	s.queueMuxCtrlChunk(chunkOf(
		[][]byte{muxEncode(100, muxRST, 0, nil)},
		[]essentialIdentity{{}}))
	if len(s.unacked) != 0 {
		t.Fatal("small essential packet skimmed below the WIN gate")
	}
	if len(s.essentialRetry) != 1 {
		t.Fatal("skimming essential packet was not held for retry")
	}
	// A deferred STATUS holds its gate against ACK charges
	// and its charge floor against retransmissions.
	s2, _, _ := slowExemptSession(t)
	s2.peer = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9}
	s2.conn = &captureWriter{}
	oldBucket := udpGlobalBucket
	udpGlobalBucket = nil
	t.Cleanup(func() { udpGlobalBucket = oldBucket })
	refillControlBucket()
	s2.urgentTokens = 0
	s2.urgentLast = time.Now()
	s2.sendStatus(statusOK)
	if !s2.statusWaiting {
		t.Fatal("deferred STATUS did not mark itself waiting")
	}
	s2.urgentTokens = ackExemptFloor() + 40
	s2.urgentLast = time.Now()
	if ok, _ := s2.chargeExemptGate(128); ok {
		t.Fatal("ACK charge skimmed the waiting STATUS gate")
	}
	if s2.retxAllow(time.Now(), 128) {
		t.Fatal("retransmission skimmed the waiting STATUS gate")
	}
	s2.urgentTokens = s2.urgentTokenCap()
	s2.urgentLast = time.Now()
	s2.sendStatus(statusOK)
	if s2.statusWaiting {
		t.Fatal("sent STATUS kept its waiting mark")
	}
}

// Every config field: an invalid value overridden by the
// environment is preserved verbatim through migration and
// stays fatal (never a dangerous default) once the
// override is gone.
func TestInvalidConfigValuesNeverMigrateToDangerous(t *testing.T) {
	cases := []struct {
		key string
		raw string
		env map[string]string
	}{
		{"block_private", `"maybe"`, map[string]string{"SPECTER_BLOCK_PRIVATE": "on"}},
		{"mux", `"maybe"`, map[string]string{"SPECTER_MUX": "on"}},
		{"stats_sec", `0`, map[string]string{"SPECTER_STATS_SEC": "60"}},
		{"stats_sec", `"soon"`, map[string]string{"SPECTER_STATS_SEC": "60"}},
		{"udp_global_mbps", `"off"`, map[string]string{"SPECTER_UDP_GLOBAL_MBPS": "1600"}},
		{"udp_global_mbps", `-5`, map[string]string{"SPECTER_UDP_GLOBAL_MBPS": "1600"}},
		{"udp_mbps", `"NaN"`, map[string]string{"SPECTER_UDP_MBPS": "400"}},
		{"udp_mbps", `0`, map[string]string{"SPECTER_UDP_MBPS": "400"}},
		{"transport", `"sctp"`, map[string]string{"SPECTER_TRANSPORT": "both"}},
		{"log", `"loud"`, map[string]string{"SPECTER_LOG": "warn"}},
		{"udp_cc", `"fast"`, map[string]string{"SPECTER_UDP_CC": "delay"}},
		{"listen", `"nowhere"`, map[string]string{"SPECTER_LISTEN": ":43117"}},
		{"psk", `12345`, map[string]string{"SPECTER_PSK": testPSKHex}},
		{"psk", `"not-hex"`, map[string]string{"SPECTER_PSK": testPSKHex}},
		{"psk_file", `12345`, map[string]string{"SPECTER_PSK": testPSKHex}},
	}
	for _, tc := range cases {
		t.Run(tc.key+"="+tc.raw, func(t *testing.T) {
			dir := t.TempDir()
			// A missing key forces the migration rewrite.
			body := `{"psk":"` + testPSKHex + `","` + tc.key + `":` + tc.raw + `}`
			if tc.key == "psk" || tc.key == "psk_file" {
				body = `{"` + tc.key + `":` + tc.raw + `}`
			}
			p := writeConfig(t, dir, "specter-server.json", body, 0o600)
			if _, err := parseTestConfig(t, p, nil, tc.env); err != nil {
				t.Fatalf("overridden invalid value was fatal: %v", err)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), `"`+tc.key+`": `+tc.raw) {
				t.Fatalf("migration did not preserve invalid %s verbatim: %s", tc.key, b)
			}
			if !strings.Contains(string(b), `"listen"`) {
				t.Fatalf("migration did not fill defaults: %s", b)
			}
			// Without the override the preserved value is
			// fatal, not applied as false/off/zero.
			if _, err := parseTestConfig(t, p, nil, nil); err == nil {
				t.Fatalf("preserved invalid %s accepted without override: %s", tc.key, b)
			}
		})
	}
}

// Duplicate keys, a group/world-writable explicit config,
// and a writable PSK file are refused.
func TestConfigDuplicateAndWritableRefused(t *testing.T) {
	dir := t.TempDir()
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`","block_private":true,"block_private":false}`, 0o600)
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("duplicate config key accepted")
	}
	p = writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`"}`, 0o666)
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("group/world-writable explicit config accepted")
	}
	pskPath := filepath.Join(dir, "psk.txt")
	if err := os.WriteFile(pskPath, []byte(testPSKHex), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pskPath, 0o666); err != nil {
		t.Fatal(err)
	}
	p = writeConfig(t, dir, "specter-server.json",
		`{"psk_file":"psk.txt"}`, 0o600)
	if _, err := parseTestConfig(t, p, nil, nil); err == nil {
		t.Fatal("group/world-writable PSK file accepted")
	}
}

// Credentials are a PSK source with consistent precedence:
// empty is fatal, combining sources is fatal, and a
// missing credential never falls through to the file.
func TestCredentialsPrecedenceAndEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`"}`, 0o600)
	if _, err := parseTestConfig(t, p, nil, map[string]string{
		"CREDENTIALS_DIRECTORY": "",
	}); err == nil {
		t.Fatal("empty CREDENTIALS_DIRECTORY fell through to file PSK")
	}
	if _, err := parseTestConfig(t, p, nil, map[string]string{
		"CREDENTIALS_DIRECTORY": dir,
		"SPECTER_PSK":           testPSKHex,
	}); err == nil {
		t.Fatal("credential combined with SPECTER_PSK accepted")
	}
	if _, err := parseTestConfig(t, p, nil, map[string]string{
		"CREDENTIALS_DIRECTORY": dir,
	}); err == nil {
		t.Fatal("missing credential fell through to file PSK")
	}
	cred := filepath.Join(dir, "specter-psk")
	if err := os.WriteFile(cred, []byte(testPSKHex), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := parseTestConfig(t, p, nil, map[string]string{
		"CREDENTIALS_DIRECTORY": dir,
	})
	if err != nil {
		t.Fatalf("valid credential rejected: %v", err)
	}
	if len(c.psks) != 1 {
		t.Fatal("credential PSK not loaded")
	}
	// An empty credential file is fatal, not ignored.
	if err := os.WriteFile(cred, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, p, nil, map[string]string{
		"CREDENTIALS_DIRECTORY": dir,
	}); err == nil {
		t.Fatal("empty credential accepted")
	}
}

// Auto-discovery refuses a planted symlink target in a
// writable directory and a dangling symlink, and an
// explicit path to the same target is refused too:
// naming a planted path does not waive the trust checks.
func TestAutoConfigPlantedSymlinkRefused(t *testing.T) {
	binDir := t.TempDir()
	if err := os.Chmod(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Dangling symlink: discovered, then refused loudly.
	link := filepath.Join(binDir, defaultConfigName)
	if err := os.Symlink(filepath.Join(binDir, "missing.json"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := parseTestConfig(t, "", []string{binDir}, nil); err == nil {
		t.Fatal("dangling auto-discovered symlink silently skipped")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	// Symlink to a config in a group/world-writable
	// directory: the target can be replaced by others.
	plantDir := t.TempDir()
	if err := os.Chmod(plantDir, 0o777); err != nil {
		t.Fatal(err)
	}
	target := writeConfig(t, plantDir, "real.json",
		`{"psk":"`+testPSKHex+`","block_private":false}`, 0o600)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, "", []string{binDir}, nil); err == nil {
		t.Fatal("auto-discovered symlink into writable directory accepted")
	}
	if _, err := parseTestConfig(t, target, nil, nil); err == nil {
		t.Fatal("explicit config in writable directory accepted")
	}
	// Auto-discovered config containing a PSK must not be
	// group/world readable.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, binDir, defaultConfigName,
		`{"psk":"`+testPSKHex+`"}`, 0o644)
	if _, err := parseTestConfig(t, "", []string{binDir}, nil); err == nil {
		t.Fatal("auto-discovered PSK config group/world readable accepted")
	}
}

// The ACL parser sees named-user/group write grants that
// mode bits hide, including grants the mask currently
// suppresses: a group-bits chmod rewrites the mask and
// makes a masked grant effective without touching the
// ACL, so it is a latent grant.
func TestACLGrantsParser(t *testing.T) {
	mk := func(entries ...[3]uint16) []byte {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, 2)
		for _, e := range entries {
			var ent [8]byte
			binary.LittleEndian.PutUint16(ent[0:], e[0])
			binary.LittleEndian.PutUint16(ent[2:], e[1])
			binary.LittleEndian.PutUint32(ent[4:], uint32(e[2]))
			buf = append(buf, ent[:]...)
		}
		return buf
	}
	// Owner rwx, named user rw- under mask rw-, other ---.
	grant := mk(
		[3]uint16{0x01, 0o7, 0},
		[3]uint16{0x02, 0o6, 1000},
		[3]uint16{0x04, 0o0, 0},
		[3]uint16{0x10, 0o6, 0},
		[3]uint16{0x20, 0o0, 0},
	)
	if !aclGrantsBytes(grant, 0o2) {
		t.Fatal("named-user ACL write grant not seen")
	}
	// Same grant masked to read-only is a latent write
	// grant: widening the group bits unmasks it.
	masked := mk(
		[3]uint16{0x01, 0o7, 0},
		[3]uint16{0x02, 0o6, 1000},
		[3]uint16{0x04, 0o0, 0},
		[3]uint16{0x10, 0o4, 0},
		[3]uint16{0x20, 0o0, 0},
	)
	if !aclGrantsBytes(masked, 0o2) {
		t.Fatal("masked ACL entry not counted as latent write grant")
	}
	if !aclGrantsBytes(masked, 0o4) {
		t.Fatal("masked ACL read grant not seen")
	}
	// Owner-only ACL grants nothing to others.
	ownerOnly := mk(
		[3]uint16{0x01, 0o7, 0},
		[3]uint16{0x04, 0o0, 0},
		[3]uint16{0x20, 0o0, 0},
	)
	if aclGrantsBytes(ownerOnly, 0o2) || aclGrantsBytes(ownerOnly, 0o4) {
		t.Fatal("owner-only ACL counted as a grant to others")
	}
}

// Migration refuses to overwrite a file replaced since it
// was read, and preserves mode and owner when it does run.
func TestMigrationTOCTOUAndPreservation(t *testing.T) {
	// Ancestors above the temp tree may sit on an
	// unverifiable filesystem, which the trust checks
	// in loadFileConfig refuse; pin the mapped class
	// so the test exercises migration, not the host
	// filesystem.
	oldFSType := fileFSType
	t.Cleanup(func() { fileFSType = oldFSType })
	fileFSType = func(*os.File) (int64, error) {
		return 0x01021994, nil // tmpfs
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := writeConfig(t, dir, "specter-server.json",
		`{"psk":"`+testPSKHex+`"}`, 0o640)
	lc, err := loadFileConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the file (new inode, different content)
	// between read and migration.
	replacement := `{"psk":"` + testPSKHex + `","transport":"udp"}`
	tmp := filepath.Join(dir, "replacement.json")
	if err := os.WriteFile(tmp, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	lc.migrate()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != replacement {
		t.Fatalf("migration overwrote replaced config: %s", b)
	}
	// A normal migration preserves mode and owner.
	p2 := writeConfig(t, dir, "second.json",
		`{"psk":"`+testPSKHex+`"}`, 0o640)
	before, err := os.Stat(p2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseTestConfig(t, p2, nil, nil); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(p2)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != 0o640 {
		t.Fatalf("migration changed mode to %o", after.Mode().Perm())
	}
	bid, _ := identityOf(before)
	aid, _ := identityOf(after)
	if bid.uid != aid.uid || bid.gid != aid.gid {
		t.Fatalf("migration changed owner %d:%d to %d:%d",
			bid.uid, bid.gid, aid.uid, aid.gid)
	}
}

// Server padding distributions do not converge to a PSK:
// the draws take no PSK input, and independent sample means
// of reply pad, RETRY length, and pad bit ratio stay close
// to the common mean.
func TestServerPaddingNotPSKLinkable(t *testing.T) {
	meanOf := func(n int, draw func() int) float64 {
		sum := 0
		for i := 0; i < n; i++ {
			sum += draw()
		}
		return float64(sum) / float64(n)
	}
	const samples = 4000
	loReply := meanOf(samples, func() int { return replyPadLenForUDP(1280) })
	hiReply := meanOf(samples, func() int { return replyPadLenForUDP(1280) })
	if math.Abs(loReply-hiReply) > 30 {
		t.Fatalf("reply pad means diverge: %v vs %v", loReply, hiReply)
	}
	commonMean := float64(commonPadMin+commonPadMax) / 2
	if math.Abs(loReply-commonMean) > 30 || math.Abs(hiReply-commonMean) > 30 {
		t.Fatalf("reply pad means %v/%v far from common mean %v", loReply, hiReply, commonMean)
	}
	loRetry := meanOf(samples, func() int { return retryTotalLen(1280) })
	hiRetry := meanOf(samples, func() int { return retryTotalLen(1280) })
	if math.Abs(loRetry-hiRetry) > 30 {
		t.Fatalf("RETRY length means diverge: %v vs %v", loRetry, hiRetry)
	}
	loOnes := meanOf(samples, func() int { return serverPadOnes() })
	hiOnes := meanOf(samples, func() int { return serverPadOnes() })
	if math.Abs(loOnes-hiOnes) > 15 || math.Abs(loOnes-500) > 15 {
		t.Fatalf("pad ratio means diverge: %v vs %v", loOnes, hiOnes)
	}
	// Draws cover the full common range.
	seenLow, seenHigh := false, false
	for i := 0; i < samples; i++ {
		v := commonPadLen()
		if v < commonPadMin || v > commonPadMax {
			t.Fatalf("common pad draw %d outside range", v)
		}
		if v < 40 {
			seenLow = true
		}
		if v > 560 {
			seenHigh = true
		}
	}
	if !seenLow || !seenHigh {
		t.Fatal("common pad draws do not cover the range")
	}
}
