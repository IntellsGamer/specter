// Specter server: X25519 forward secrecy, HKDF session keys, AEAD records.
// Configuration is via environment variables or an optional JSON
// config file; see env.example.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/sys/unix"
)

const version = "4.1.0"

const (
	wireVer       = 0x05
	transportTCP  = 0x01
	transportUDP  = 0x02
	modeMux       = 0x01
	modeSingle    = 0x02
	modeUDPStream = 0x03
	modeUDPDgram  = 0x04
	modeUDPMux    = 0x05
)

// Sequence ceilings: a session terminates before its sequence space
// can wrap or reuse a nonce. Both are unreachable in practice; the
// guards exist so exhaustion is a clean close, never a wrap.
const (
	seqCeiling     = uint64(1) << 63 // TCP record and UDP stream seq
	ctrlSeqCeiling = uint64(1) << 55 // UDP control counter (type<<56|counter)
)

const (
	recData   = 0x01
	recFIN    = 0x02
	recRST    = 0x03
	recStatus = 0x04
	recUDPDG  = 0x05
)

const (
	muxSYN     = 1
	muxDATA    = 2
	muxFIN     = 3
	muxRST     = 4
	muxSYNACK  = 5
	muxSYNFAIL = 6
	muxPING    = 7
	muxPONG    = 8
	muxWIN     = 9
	muxUDPDG   = 10
)

const (
	udpHELLO     = 1
	udpRETRY     = 2
	udpDATA      = 3
	udpACK       = 4
	udpFIN       = 5
	udpRST       = 6
	udpCHALLENGE = 7
	udpPATHRESP  = 8
	udpUDPDG     = 9
	udpSTATUS    = 10
	// udpMuxCtrl carries whole mux control frames out of band in
	// modeUDPMux. It shares the reliable DATA sequence space (ACK,
	// SACK and retransmission apply unchanged) but the receiver
	// dispatches the frames immediately instead of queueing them
	// behind a data-sequence hole in the byte stream. FS keys
	// only: it is never sent or accepted under early keys.
	udpMuxCtrl = 11
)

const (
	statusOK          = 0
	statusGeneral     = 1
	statusNotAllowed  = 2
	statusNetUnreach  = 3
	statusHostUnreach = 4
	statusRefused     = 5
	statusTimeout     = 6
)

const (
	dialTimeout      = 10 * time.Second
	handshakeTimeout = 10 * time.Second
	idleTimeout      = 180 * time.Second
	muxInitWindow    = 1 << 20
	muxMaxWindow     = 16 << 20
	muxMaxCredit     = 32 << 20
	muxMaxStreams    = 256
	muxMaxPending    = 64
	muxQueueCap      = 256 << 10
	globalQueuedCap  = 64 << 20
	globalStreamCap  = 4096
	globalTargetCap  = 8192
	globalDialCap    = 256
	udpMaxDatagram   = 1280
	helloFixedLen    = 79
	helloTagLen      = 16
	helloPadMax      = 1024
	replyBodyLen     = 60
	replyFixedLen    = 76
	udpHelloMinLen   = 576
	udpSessionCap    = 4096
	udpPerIPCap      = 256
	earlyMaxBytes    = 16 << 10
	earlyMaxDgrams   = 64
)

// ---- configuration ----

type config struct {
	psks          [][]byte
	listen        string
	transport     string
	muxOn         bool
	logLevel      int
	statsEvery    time.Duration
	udpMbps       float64
	udpGlobalMbps float64
	udpCCDelay    bool
	blockPrivate  bool
}

var cfg config
var ticketKey []byte
var cookieKey []byte
var listenPort int
var listenIP netip.Addr
var localAddrs []netip.Addr

const (
	logError = iota
	logWarn
	logInfo
	logDebug
)

// parseLogLevel reads a log level in its exact spelling,
// case aside: padding is invalid rather than trimmed,
// the same exact-spelling rule as the other server
// enum values.
func parseLogLevel(s string) (int, bool) {
	switch strings.ToLower(s) {
	case "", "warn":
		return logWarn, true
	case "error":
		return logError, true
	case "info":
		return logInfo, true
	case "debug":
		return logDebug, true
	}
	return logWarn, false
}

func logf(level int, format string, args ...interface{}) {
	if level <= cfg.logLevel {
		log.Printf(format, args...)
	}
}

var rlMu sync.Mutex
var rlNext = map[string]time.Time{}
var rlSupp = map[string]int{}

func logRL(cat string, level int, every time.Duration, format string, args ...interface{}) {
	if level > cfg.logLevel {
		return
	}
	now := time.Now()
	rlMu.Lock()
	if now.Before(rlNext[cat]) {
		rlSupp[cat]++
		rlMu.Unlock()
		return
	}
	supp := rlSupp[cat]
	rlSupp[cat] = 0
	rlNext[cat] = now.Add(every)
	rlMu.Unlock()
	if supp > 0 {
		log.Printf(format+" (suppressed %d)", append(args, supp)...)
	} else {
		log.Printf(format, args...)
	}
}

var statsMu sync.Mutex
var stats = map[string]uint64{}

func statAdd(k string, n uint64) {
	statsMu.Lock()
	stats[k] += n
	statsMu.Unlock()
}
func statInc(k string) { statAdd(k, 1) }

func statReport() {
	for {
		time.Sleep(cfg.statsEvery)
		statsMu.Lock()
		keys := make([]string, 0, len(stats))
		for k := range stats {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, stats[k]))
		}
		statsMu.Unlock()
		logf(logInfo, "stats %s", strings.Join(parts, " "))
	}
}

// envLower lower-cases an environment enum value in its
// exact spelling: padding is left in place so the
// caller's switch refuses it instead of trimming it
// into a value the operator did not write.
func envLower(getenv func(string) (string, bool), name string) string {
	v, _ := getenv(name)
	return strings.ToLower(v)
}

// cleanPathString reports whether a path value can be
// opened as written: no control characters, which would
// truncate at a C boundary or forge log lines instead
// of failing as a configuration error. Padding is not
// a control character and is never trimmed away: a
// path with surrounding spaces names a different file
// than the trimmed spelling.
func cleanPathString(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func envVal(getenv func(string) (string, bool), name string) string {
	v, _ := getenv(name)
	return v
}

// openRegularFile opens path without ever blocking on a
// FIFO or device swapped in after a stat check: the open
// is non-blocking and the opened file itself must be
// regular.
func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, fi, nil
}

// loadPSKs resolves the PSK source. Environment (including a
// systemd credential) overrides the config file as a whole: when
// either environment source is set, the file keys are ignored.
// Within one source, psk and psk_file are mutually exclusive. A
// relative config psk_file resolves beside the config file.
// Path components are joined without lexical cleaning: a ".."
// after a symlink resolves against the link target in the
// kernel, and cleaning it away first would name a different
// directory than the one the config was read from.
// pskListPlaceholderOnly reports whether every
// configured PSK value is a publicly known placeholder:
// the all-zero key or one of the exact dummy spellings
// the example configs carry. A REPLACE prefix alone is
// not a placeholder: a real secret appended to the
// prefix is a secret standing in the file. No secret
// stands in the file under an exact spelling, so
// neither the auto-discovery readability refusal nor
// the readable PSK warning applies to it; the value
// itself stays an invalid present value, fatal when
// effective and inert under an environment PSK source.
// A list mixing a placeholder with a real key is not
// placeholder-only.
func pskListPlaceholderOnly(raw string) bool {
	for _, part := range strings.Split(raw, ",") {
		// Exact spellings only: a padded
		// placeholder is not the placeholder,
		// and judging it as one exempted a
		// value that is not publicly known
		// from the readability refusal.
		switch part {
		case "REPLACE_WITH_64_HEX_CHARS",
			"REPLACE_WITH_64_HEX_CHARS_FROM_SERVER":
			continue
		}
		if len(part) != 64 {
			return false
		}
		for _, c := range part {
			if c != '0' {
				return false
			}
		}
	}
	return true
}

// plainPSKFieldName reports whether key is a plain
// lowercase field name short enough to wrap a
// placeholder without carrying material itself. It
// exempts nothing on its own: the object holding it
// must also be the single-entry shape below, since
// material split across several plain keys is still
// material standing in the file.
func plainPSKFieldName(key string) bool {
	if len(key) == 0 || len(key) > 16 {
		return false
	}
	for _, c := range key {
		if !('a' <= c && c <= 'z' || c == '_') {
			return false
		}
	}
	return true
}

// placeholderListExempt is pskListPlaceholderOnly
// with the list length bounded: an unbounded run of
// placeholders encodes material in its count, so
// only a short list stays exempt.
func placeholderListExempt(raw string) bool {
	return len(strings.Split(raw, ",")) <= 2 &&
		pskListPlaceholderOnly(raw)
}

// rawPSKSecretPresent judges the raw psk value as
// written, not the decoded string: a secret wrapped
// in an array or object fails string decoding, and
// judging the decoded value alone let a readable
// file carry it past the readability refusal and
// warning under an environment override, with
// migration preserving it verbatim. The exemption is
// narrow and fail-closed. Only an empty or null
// value, an exact placeholder (a short placeholder
// list included), an empty container, a short array
// of exact placeholders, and a single-entry object
// wrapping a placeholder under a plain field name
// or carrying a placeholder as its key over an
// empty value are exempt. Everything else counts:
// material split across several plain keys, a
// whitespace-only string (whitespace encodes as
// readily as digits), nested or repeated container
// structure, and any non-string scalar.
func rawPSKSecretPresent(raw json.RawMessage) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	var v interface{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return true
	}
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return t != "" && !placeholderListExempt(t)
	case []interface{}:
		if len(t) == 0 {
			return false
		}
		if len(t) > 2 {
			return true
		}
		for _, e := range t {
			s, ok := e.(string)
			if !ok || !placeholderListExempt(s) {
				return true
			}
		}
		return false
	case map[string]interface{}:
		if len(t) == 0 {
			return false
		}
		if len(t) != 1 {
			return true
		}
		for k, e := range t {
			if placeholderListExempt(k) {
				return e != nil && e != ""
			}
			if plainPSKFieldName(k) {
				s, ok := e.(string)
				return !ok ||
					!placeholderListExempt(s)
			}
			return true
		}
		return true
	default:
		return true
	}
}

// hexRunLen returns the longest run of hex
// characters in s.
func hexRunLen(s string) int {
	best, run := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('0' <= c && c <= '9') ||
			('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F') {
			run++
			if run > best {
				best = run
			}
			continue
		}
		run = 0
	}
	return best
}

// strippedHexRun returns the longest run of hex
// characters in s, allowing single separators (dot,
// underscore, dash, space) between hex groups: a
// secret split into dotted or spaced groups is the
// same material as the joined spelling.
func strippedHexRun(s string) int {
	best, run := 0, 0
	pendingSep := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('0' <= c && c <= '9') ||
			('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F') {
			run++
			pendingSep = false
			if run > best {
				best = run
			}
			continue
		}
		if (c == '.' || c == '_' || c == '-' ||
			c == ' ') && run > 0 && !pendingSep {
			pendingSep = true
			continue
		}
		run = 0
		pendingSep = false
	}
	return best
}

// hexSegmentTotal sums the lengths of all-hex
// segments of s (split on non-alphanumerics) that
// are at least four characters: material split
// across separators or keys still totals up.
func hexSegmentTotal(s string) int {
	total, seg := 0, 0
	flush := func() {
		if seg >= 4 {
			total += seg
		}
		seg = 0
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('0' <= c && c <= '9') ||
			('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F') {
			seg++
			continue
		}
		if ('a' <= c && c <= 'z') ||
			('A' <= c && c <= 'Z') ||
			('0' <= c && c <= '9') {
			// A non-hex alphanumeric poisons its
			// segment: it is a word, not a hex
			// group.
			seg = -1 << 30
			continue
		}
		flush()
	}
	flush()
	return total
}

// separatedTokenLen returns the alphanumeric length
// of s when it is token groups joined by separators
// (dot, underscore, dash, space, plus, slash,
// equals), or 0 for any other shape. A long
// separated token under a scalar key is material
// split by punctuation, not a plausible value.
func separatedTokenLen(s string) int {
	alnum, seps := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case ('a' <= c && c <= 'z') ||
			('A' <= c && c <= 'Z') ||
			('0' <= c && c <= '9'):
			alnum++
		case c == '.' || c == '_' || c == '-' ||
			c == ' ' || c == '+' || c == '/' ||
			c == '=':
			seps++
		default:
			return 0
		}
	}
	if seps == 0 {
		return 0
	}
	return alnum
}

// secretShapedPath reports whether a path carries
// secret-shaped material in a component, joined or
// split by separators or across directories. Such
// a path is refused with a redacted error instead
// of being echoed into logs and error messages,
// where a credential pasted as a path would stand
// in plain text.
func secretShapedPath(path string) bool {
	if strippedHexRun(path) >= 48 {
		return true
	}
	for _, comp := range strings.Split(path,
		string(filepath.Separator)) {
		if strippedHexRun(comp) >= 32 {
			return true
		}
	}
	return hexSegmentTotal(path) >= 48
}

// rawValueSecretPresent judges one non-psk raw
// config value for secret material standing in it
// under the wrong key. Every config key takes a
// plain scalar, so a non-empty container under any
// of them is non-trivial structure that can carry
// material split across its keys or elements, and
// counts. A string counts when it carries a long
// hex run, a long token, a long whitespace-only
// spelling, or a long token-shaped value that is
// not a plausible value for its key; a short
// invalid value (a mistyped enum word) does not. A
// plain psk_file path is judged as a path instead:
// a secret-shaped component in it counts here, and
// the named file itself is judged separately. A
// valid listen address is exempt from the split-
// material rules: its groups are an address, and
// the value is judged as an address elsewhere.
func rawValueSecretPresent(key string,
	raw json.RawMessage) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	var v interface{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return true
	}
	switch t := v.(type) {
	case nil, bool:
		return false
	case json.Number:
		digits := 0
		for i := 0; i < len(t); i++ {
			if '0' <= t[i] && t[i] <= '9' {
				digits++
			}
		}
		return digits >= 16
	case []interface{}:
		return len(t) != 0
	case map[string]interface{}:
		return len(t) != 0
	case string:
		if t == "" || placeholderListExempt(t) {
			return false
		}
		if key == "psk_file" {
			return secretShapedPath(t) ||
				(strings.TrimSpace(t) == "" &&
					len(t) >= 16)
		}
		if strings.TrimSpace(t) == "" {
			return len(t) >= 16
		}
		if key == "listen" {
			if _, _, ok := parseListenAddr(t); ok {
				return false
			}
		}
		if strippedHexRun(t) >= 16 {
			return true
		}
		if separatedTokenLen(t) >= 32 {
			return true
		}
		token := true
		for _, c := range t {
			if !('a' <= c && c <= 'z' ||
				'A' <= c && c <= 'Z' ||
				'0' <= c && c <= '9' ||
				c == '_' || c == '-' ||
				c == '+' || c == '/' ||
				c == '=') {
				token = false
				break
			}
		}
		if !token {
			return false
		}
		if len(t) >= 32 {
			return true
		}
		if len(t) < 12 {
			return false
		}
		switch key {
		case "transport":
			switch strings.ToLower(t) {
			case "tcp", "udp", "both":
				return false
			}
		case "mux", "block_private":
			switch strings.ToLower(t) {
			case "on", "off":
				return false
			}
		case "log":
			switch strings.ToLower(t) {
			case "error", "warn", "info", "debug":
				return false
			}
		case "udp_cc":
			switch strings.ToLower(t) {
			case "delay", "aimd":
				return false
			}
		case "listen":
			if _, _, ok := parseListenAddr(t); ok {
				return false
			}
		}
		return true
	default:
		return true
	}
}

// rawConfigSecretPresent judges every raw config
// value, not only psk: material under a wrong key
// stands in the file on the same terms, and
// migration would preserve it verbatim under an
// environment override. Repeated empty containers
// and whitespace-only spellings across keys count
// together, since either encodes in its count and
// placement across the keys that carry it. Short
// hex or token fragments under several keys count
// together too: material split across keys is the
// same material, and no single fragment needs to
// reach a per-value threshold.
func rawConfigSecretPresent(
	raw map[string]json.RawMessage) bool {
	if rawPSKSecretPresent(raw["psk"]) {
		return true
	}
	emptyContainers := 0
	whitespace := 0
	fragHex := 0
	fragToken := 0
	fragDigits := 0
	for key, msg := range raw {
		if key == "psk" {
			continue
		}
		if rawValueSecretPresent(key, msg) {
			return true
		}
		var v interface{}
		dec := json.NewDecoder(
			bytes.NewReader(msg))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return true
		}
		switch t := v.(type) {
		case []interface{}:
			if len(t) == 0 {
				emptyContainers++
			}
		case map[string]interface{}:
			if len(t) == 0 {
				emptyContainers++
			}
		case json.Number:
			for i := 0; i < len(t); i++ {
				if '0' <= t[i] && t[i] <= '9' {
					fragDigits++
				}
			}
		case string:
			if t != "" &&
				strings.TrimSpace(t) == "" {
				whitespace += len(t)
			}
			if key == "psk_file" {
				continue
			}
			if key == "listen" {
				if _, _, ok := parseListenAddr(t); ok {
					continue
				}
			}
			fragHex += hexSegmentTotal(t)
			if n := separatedTokenLen(t); n >= 8 {
				fragToken += n
			} else if len(t) >= 8 &&
				hexSegmentTotal(t) == 0 {
				// A plain token fragment: count
				// it toward split material only
				// when it is not a plausible
				// enum spelling, which the
				// per-value check already judged.
				token := true
				for i := 0; i < len(t); i++ {
					c := t[i]
					if !(('a' <= c && c <= 'z') ||
						('A' <= c && c <= 'Z') ||
						('0' <= c && c <= '9') ||
						c == '_' || c == '-' ||
						c == '+' || c == '/' ||
						c == '=') {
						token = false
						break
					}
				}
				if token {
					fragToken += len(t)
				}
			}
		}
	}
	return emptyContainers > 1 || whitespace >= 32 ||
		fragHex >= 32 || fragToken >= 64 ||
		fragDigits >= 32
}

// overriddenPSKFileCandidates extracts the path
// spellings a raw config psk_file value names: the
// plain string itself, or every string value inside
// a wrapped spelling. A value that names no clean
// path spelling at all (a number, a control-char or
// lossy string, a container with no string value)
// is unverifiable rather than inert, since the file
// it may name cannot be judged. An absent, null,
// empty, or empty-container value names nothing.
func overriddenPSKFileCandidates(fc *fileConfig) (
	paths []string, unverifiable bool) {
	raw := fc.pskFileRaw
	if len(raw) == 0 {
		if fc.PSKFile != nil &&
			strings.TrimSpace(*fc.PSKFile) != "" {
			if cleanPathString(*fc.PSKFile) {
				return []string{*fc.PSKFile}, false
			}
			return nil, true
		}
		return nil, false
	}
	if string(raw) == "null" {
		return nil, false
	}
	if jsonStringLossy(raw) {
		return nil, true
	}
	var v interface{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, true
	}
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch t := v.(type) {
		case string:
			if strings.TrimSpace(t) == "" {
				return
			}
			if !cleanPathString(t) {
				unverifiable = true
				return
			}
			paths = append(paths, t)
		case []interface{}:
			for _, e := range t {
				walk(e)
			}
		case map[string]interface{}:
			for _, e := range t {
				walk(e)
			}
		case nil:
		default:
			unverifiable = true
		}
	}
	walk(v)
	switch t := v.(type) {
	case []interface{}:
		if len(t) != 0 && len(paths) == 0 {
			unverifiable = true
		}
	case map[string]interface{}:
		if len(t) != 0 && len(paths) == 0 {
			unverifiable = true
		}
	}
	return paths, unverifiable
}

// judgeOverriddenPSKFile applies the effective PSK
// file access verdict to the file a config psk_file
// names while an environment source overrides it,
// without reading its contents: the same trusted
// path checks (owner, symlink components, ancestors,
// writable mode or ACL, unverifiable filesystem),
// bound to the opened inode, and the same
// readability tier (refusal for an auto-discovered
// config, a warning otherwise). A named file that
// does not exist holds no secret and is not judged.
// A value naming no verifiable path is refused for
// an auto-discovered config and warned about
// otherwise, never silently inert.
func judgeOverriddenPSKFile(fc *fileConfig,
	configDir string, autoConfig bool) error {
	paths, unverifiable :=
		overriddenPSKFileCandidates(fc)
	if unverifiable {
		problem := "config psk_file value cannot " +
			"be verified as a clean path; the " +
			"file it names may be accessible " +
			"beyond its owner"
		if autoConfig {
			return fmt.Errorf(
				"%s (named by an auto-discovered config)",
				problem)
		}
		log.Printf("warn: %s", problem)
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) && configDir != "" {
			p = configDir +
				string(filepath.Separator) + p
		}
		if secretShapedPath(p) {
			return errors.New("config psk_file path is secret-shaped (redacted); name a file, not the credential")
		}
		checked, err := checkTrustedPath(p,
			"PSK file")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		f, fi, err := openRegularFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("PSK file %s: %w",
				p, err)
		}
		warned := false
		verdict := func(fi os.FileInfo) error {
			if fid, ok := identityOf(fi); !ok ||
				checked.dev != fid.dev ||
				checked.ino != fid.ino ||
				checked.uid != fid.uid {
				return fmt.Errorf(
					"PSK file %s changed while it was being opened",
					p)
			}
			if fi.Mode().Perm()&0o022 != 0 ||
				aclGrantsFile(f, 0o2) {
				return errors.New(accessProblem(
					"PSK file", p,
					fi.Mode().Perm(), 0o022,
					0o2, f))
			}
			if fi.Mode().Perm()&0o077 != 0 ||
				aclGrantsFile(f, 0o4) {
				problem := accessProblem(
					"PSK file", p,
					fi.Mode().Perm(), 0o077,
					0o4, f)
				if autoConfig {
					return fmt.Errorf(
						"%s (named by an auto-discovered config)",
						problem)
				}
				if !warned {
					warned = true
					log.Printf("warn: %s", problem)
				}
			}
			return nil
		}
		err = verdict(fi)
		if err == nil {
			// Recheck on the same opened inode:
			// a chmod or ACL grant landing
			// during the verdict must not leave
			// it based on stale bits. Contents
			// are never read.
			var fi2 os.FileInfo
			fi2, err = f.Stat()
			if err != nil {
				err = fmt.Errorf(
					"PSK file %s: %w", p, err)
			} else {
				err = verdict(fi2)
			}
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func loadPSKs(getenv func(string) (string, bool), fc *fileConfig, configDir string, autoConfig bool) ([][]byte, error) {
	fileRaw, fileSet := getenv("SPECTER_PSK_FILE")
	envRaw, envSet := getenv("SPECTER_PSK")
	// A PSK file path is used exactly as written, padding
	// included: trimming it would open a different file
	// than the one named. A whitespace-only value names
	// no file and is the empty-value error below, and a
	// control character is refused rather than carried
	// into an open or a log line. The PSK value itself
	// keeps its whitespace tolerance, as a hex list does.
	file := fileRaw
	env := strings.TrimSpace(envRaw)
	// An environment variable set to an empty value is an
	// operator error, not an unset variable: silently falling
	// through to the config file could resurrect a PSK (or a
	// block_private=false) the environment meant to replace.
	if fileSet && strings.TrimSpace(file) == "" {
		return nil, errors.New("SPECTER_PSK_FILE is set but empty")
	}
	if fileSet && !cleanPathString(file) {
		return nil, errors.New("SPECTER_PSK_FILE contains control characters")
	}
	if fileSet && secretShapedPath(file) {
		return nil, errors.New("SPECTER_PSK_FILE path is secret-shaped (redacted); name a file, not the credential")
	}
	if envSet && env == "" {
		return nil, errors.New("SPECTER_PSK is set but empty")
	}
	// A systemd credential is a PSK source in its own right,
	// with the same precedence rules as the other sources: an
	// empty directory value is an error rather than an unset
	// variable, a missing credential never falls through to
	// the config file, and combining it with an environment
	// PSK source is an error rather than a silent choice.
	if dirRaw, ok := getenv("CREDENTIALS_DIRECTORY"); ok {
		dir := dirRaw
		if strings.TrimSpace(dir) == "" {
			return nil, errors.New("CREDENTIALS_DIRECTORY is set but empty")
		}
		if !cleanPathString(dir) {
			return nil, errors.New("CREDENTIALS_DIRECTORY contains control characters")
		}
		if secretShapedPath(dir) {
			return nil, errors.New("CREDENTIALS_DIRECTORY path is secret-shaped (redacted)")
		}
		if file != "" || env != "" {
			return nil, errors.New("CREDENTIALS_DIRECTORY credential and SPECTER_PSK/SPECTER_PSK_FILE are both set; set only one PSK source")
		}
		p := dir + string(filepath.Separator) + "specter-psk"
		if _, err := os.Stat(p); err != nil {
			return nil, fmt.Errorf("CREDENTIALS_DIRECTORY is set but %s is missing: %w", p, err)
		}
		file = p
	}
	configSourcedFile := false
	if file == "" && env == "" && fc != nil {
		filePSK, filePath := "", ""
		if fc.PSK != nil {
			filePSK = strings.TrimSpace(*fc.PSK)
		}
		if fc.PSKFile != nil {
			filePath = *fc.PSKFile
		}
		if filePath != "" &&
			(strings.TrimSpace(filePath) == "" ||
				!cleanPathString(filePath)) {
			return nil, errors.New("config psk_file must be a clean path string")
		}
		if filePSK != "" && filePath != "" {
			return nil, errors.New("config psk and psk_file are both set; set only one")
		}
		if filePath != "" && !filepath.IsAbs(filePath) &&
			configDir != "" {
			filePath = configDir +
				string(filepath.Separator) + filePath
		}
		if filePath != "" && secretShapedPath(filePath) {
			return nil, errors.New("config psk_file path is secret-shaped (redacted); name a file, not the credential")
		}
		file, env = filePath, filePSK
		configSourcedFile = filePath != ""
	} else if file != "" && env != "" {
		return nil, errors.New("SPECTER_PSK_FILE and SPECTER_PSK are both set; set only one")
	}
	if (file != "" || env != "") && !configSourcedFile &&
		fc != nil {
		// An environment source overriding a config
		// psk_file does not make the named file
		// inert: the secret still stands in it, on
		// the same terms as a config psk under the
		// override. Judge it without reading its
		// contents, on the effective file's access
		// verdict.
		if err := judgeOverriddenPSKFile(fc,
			configDir, autoConfig); err != nil {
			return nil, err
		}
	}
	var raw string
	if file != "" {
		// Every PSK file source gets the same trust
		// boundary, explicit paths included, and it is
		// judged before the file is opened for reading:
		// owner, symlink components, and ancestors are
		// checked first, so a file planted by another
		// account cannot supply the credential to a
		// process running as a different user, and an
		// untrusted path is refused without opening
		// whatever it currently names.
		checked, err := checkTrustedPath(file, "PSK file")
		if err != nil {
			return nil, err
		}
		f, fi, err := openRegularFile(file)
		if err != nil {
			return nil, fmt.Errorf("read PSK file: %w", err)
		}
		// The open must name the inode the trust checks
		// judged: a path or link swapped after them
		// would otherwise substitute a different file
		// than the one validated.
		if fid, ok := identityOf(fi); !ok ||
			checked.dev != fid.dev || checked.ino != fid.ino ||
			checked.uid != fid.uid {
			f.Close()
			return nil, fmt.Errorf("PSK file %s changed while it was being opened", file)
		}
		// Anyone who can write the PSK file can replace the
		// credential; that is refused, not warned about.
		// Group/world readability stays a warning: some
		// deployments share the file with a service group.
		if fi.Mode().Perm()&0o022 != 0 || aclGrantsFile(f, 0o2) {
			problem := accessProblem("PSK file", file,
				fi.Mode().Perm(), 0o022, 0o2, f)
			f.Close()
			return nil, errors.New(problem)
		}
		if fi.Mode().Perm()&0o077 != 0 || aclGrantsFile(f, 0o4) {
			problem := accessProblem("PSK file", file,
				fi.Mode().Perm(), 0o077, 0o4, f)
			if autoConfig && configSourcedFile {
				f.Close()
				return nil, fmt.Errorf("%s (named by an auto-discovered config)", problem)
			}
			log.Printf("warn: %s", problem)
		}
		// Recheck mode and ACL on the opened file right
		// before and after reading: a chmod or ACL grant
		// after the checks above, or during the read
		// itself, must not leave the refusal based on
		// stale mode bits while the file on disk is now
		// writable or, for an auto-discovered config,
		// readable by group or others.
		recheck := func() error {
			fi2, err := f.Stat()
			if err != nil {
				return fmt.Errorf("read PSK file: %w", err)
			}
			if fid, ok := identityOf(fi2); !ok ||
				checked.dev != fid.dev ||
				checked.ino != fid.ino ||
				checked.uid != fid.uid {
				return fmt.Errorf("PSK file %s changed while it was being read", file)
			}
			if fi2.Mode().Perm()&0o022 != 0 || aclGrantsFile(f, 0o2) {
				return errors.New(accessProblem("PSK file",
					file, fi2.Mode().Perm(), 0o022, 0o2, f))
			}
			if autoConfig && configSourcedFile &&
				(fi2.Mode().Perm()&0o077 != 0 || aclGrantsFile(f, 0o4)) {
				return fmt.Errorf("%s (named by an auto-discovered config)",
					accessProblem("PSK file", file,
						fi2.Mode().Perm(), 0o077, 0o4, f))
			}
			return nil
		}
		if err := recheck(); err != nil {
			f.Close()
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(f, 16385))
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("read PSK file: %w", err)
		}
		err = recheck()
		f.Close()
		if err != nil {
			return nil, err
		}
		if len(b) > 16384 {
			return nil, errors.New("PSK file too large")
		}
		raw = strings.TrimSpace(string(b))
	} else {
		raw = env
	}
	if raw == "" {
		return nil, errors.New("SPECTER_PSK (64 hex chars) or SPECTER_PSK_FILE is required, or psk/psk_file in the config file")
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 64 {
		return nil, errors.New("at most 64 PSKs may be configured")
	}
	var out [][]byte
	seen := map[string]bool{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		b, err := hex.DecodeString(part)
		if err != nil || len(b) != 32 {
			return nil, errors.New("each PSK must be 64 hex chars (32 bytes)")
		}
		// An all-zero PSK is a publicly known key, not a
		// secret: accepting it would let anyone who guesses
		// the placeholder configuration authenticate.
		zero := true
		for _, v := range b {
			if v != 0 {
				zero = false
				break
			}
		}
		if zero {
			return nil, errors.New("each PSK must not be all zero")
		}
		if seen[string(b)] {
			// A duplicate masks rotation: removing
			// one copy would not revoke the key,
			// and every hello pays one trial per
			// copy.
			return nil, errors.New(
				"duplicate PSK configured")
		}
		seen[string(b)] = true
		out = append(out, b)
	}
	return out, nil
}

// onOff is a config boolean that also accepts the environment
// spelling "on"/"off". It marshals as a JSON boolean.
type onOff bool

func (v *onOff) UnmarshalJSON(b []byte) error {
	// Only a JSON boolean or the exact environment
	// spelling as a JSON string: trimming quotes and
	// spaces from the raw bytes would also accept a
	// string containing a quoted or padded value, which
	// migration would then rewrite as a clean boolean
	// the operator never wrote.
	switch string(b) {
	case "true":
		*v = true
		return nil
	case "false":
		*v = false
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("must be true, false, \"on\", or \"off\"")
	}
	switch strings.ToLower(s) {
	case "on":
		*v = true
	case "off":
		*v = false
	default:
		return fmt.Errorf("must be true, false, \"on\", or \"off\"")
	}
	return nil
}

// flexInt and flexFloat accept a JSON number or a numeric
// string in the exact JSON number spelling, mirroring the
// environment values, and marshal as numbers. Padding,
// quotes inside the string, a leading plus, leading zeros,
// and other spellings a permissive parser would normalize
// are errors: migration rewrites the value as a clean
// number, so a sloppy spelling must not silently become
// one the operator never wrote.
type flexInt int

// exactNumberSpelling reports whether s is a JSON number
// literal: an optional minus, an integer part with no
// leading zeros, and, when fraction is set, an optional
// fraction and exponent. An integer field takes neither.
func exactNumberSpelling(s string, fraction bool) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) {
		return false
	}
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if fraction && i < len(s) && s[i] == '.' {
		i++
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	if fraction && i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	return i == len(s)
}

// flexNumberText returns the exact number spelling of a
// JSON number or a string holding one, and nothing else.
func flexNumberText(b []byte, fraction bool) (string, bool) {
	s := string(b)
	if len(s) > 0 && s[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return "", false
		}
		s = str
	}
	if !exactNumberSpelling(s, fraction) {
		return "", false
	}
	return s, true
}

func (v *flexInt) UnmarshalJSON(b []byte) error {
	s, ok := flexNumberText(b, false)
	if !ok {
		return fmt.Errorf("must be an integer")
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("must be an integer")
	}
	*v = flexInt(n)
	return nil
}

type flexFloat float64

func (v *flexFloat) UnmarshalJSON(b []byte) error {
	s, ok := flexNumberText(b, true)
	if !ok {
		return fmt.Errorf("must be a number")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("must be a number")
	}
	*v = flexFloat(f)
	return nil
}

// fileConfig mirrors the SPECTER_* environment variables. Pointer
// fields distinguish a missing key (filled with its default on
// migration) from a key set to a zero value.
type fileConfig struct {
	PSK           *string    `json:"psk"`
	PSKFile       *string    `json:"psk_file"`
	Listen        *string    `json:"listen"`
	Transport     *string    `json:"transport"`
	Mux           *onOff     `json:"mux"`
	BlockPrivate  *onOff     `json:"block_private"`
	Log           *string    `json:"log"`
	StatsSec      *flexInt   `json:"stats_sec"`
	UDPCC         *string    `json:"udp_cc"`
	UDPMbps       *flexFloat `json:"udp_mbps"`
	UDPGlobalMbps *flexFloat `json:"udp_global_mbps"`
	// pskFileRaw is the raw psk_file value as
	// written, kept so a wrapped or otherwise
	// undecodable spelling can still be judged for
	// the file it names when an environment source
	// overrides it. It is never migrated as a value
	// of its own; migration carries the raw map.
	pskFileRaw json.RawMessage `json:"-"`
}

func defaultFileConfig() fileConfig {
	str := func(s string) *string { return &s }
	on := func(b bool) *onOff { v := onOff(b); return &v }
	stats := flexInt(300)
	udpMbps := flexFloat(400)
	udpGlobal := flexFloat(1600)
	return fileConfig{
		PSK:           str(""),
		PSKFile:       str(""),
		Listen:        str(":43117"),
		Transport:     str("both"),
		Mux:           on(true),
		BlockPrivate:  on(true),
		Log:           str("warn"),
		StatsSec:      &stats,
		UDPCC:         str("delay"),
		UDPMbps:       &udpMbps,
		UDPGlobalMbps: &udpGlobal,
	}
}

// fillMissingDefaults sets every nil field from the defaults and
// reports whether any field was missing.
func (fc *fileConfig) fillMissingDefaults() bool {
	d := defaultFileConfig()
	missing := false
	if fc.PSK == nil {
		fc.PSK, missing = d.PSK, true
	}
	if fc.PSKFile == nil {
		fc.PSKFile, missing = d.PSKFile, true
	}
	if fc.Listen == nil {
		fc.Listen, missing = d.Listen, true
	}
	if fc.Transport == nil {
		fc.Transport, missing = d.Transport, true
	}
	if fc.Mux == nil {
		fc.Mux, missing = d.Mux, true
	}
	if fc.BlockPrivate == nil {
		fc.BlockPrivate, missing = d.BlockPrivate, true
	}
	if fc.Log == nil {
		fc.Log, missing = d.Log, true
	}
	if fc.StatsSec == nil {
		fc.StatsSec, missing = d.StatsSec, true
	}
	if fc.UDPCC == nil {
		fc.UDPCC, missing = d.UDPCC, true
	}
	if fc.UDPMbps == nil {
		fc.UDPMbps, missing = d.UDPMbps, true
	}
	if fc.UDPGlobalMbps == nil {
		fc.UDPGlobalMbps, missing = d.UDPGlobalMbps, true
	}
	return missing
}

// fileIdentity is the device/inode pair naming one file, used
// to detect a config path being replaced between read and
// migration rewrite.
type fileIdentity struct {
	dev   uint64
	ino   uint64
	uid   uint32
	gid   uint32
	nlink uint64
}

func identityOf(fi os.FileInfo) (fileIdentity, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, false
	}
	return fileIdentity{
		dev: uint64(st.Dev), ino: uint64(st.Ino),
		uid: st.Uid, gid: st.Gid, nlink: uint64(st.Nlink),
	}, true
}

// aclGrantsIdentity reports whether the POSIX access ACL
// on path grants perm (4 read, 2 write) to anyone beyond
// the owner: a named user or group, the owning group, or
// others. Mode bits alone do not show named-user/group
// grants, and the group mode bits show the ACL mask
// rather than the owning-group entry, so a file can be
// writable by another account while its mode looks
// private. A grant the mask currently suppresses still
// counts: a later chmod of the group bits rewrites the
// mask and makes the grant effective without touching
// the ACL, so a masked grant is a latent grant. The ACL
// read is bound to one file identity:
// it must name the inode the caller already validated,
// not whatever a swapped pathname resolves to afterwards.
// A mismatch or an open failure fails closed.
func aclGrantsIdentity(path string, id fileIdentity, perm uint16) bool {
	fd, err := unix.Open(path,
		unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return true
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return true
	}
	if fid, ok := identityOf(fi); !ok ||
		fid.dev != id.dev || fid.ino != id.ino {
		return true
	}
	return aclGrantsFile(f, perm)
}

// aclGrantsBytes parses one POSIX access ACL record
// without owner context. A malformed record fails
// closed: a wrong version or length, permission bits
// outside rwx, an entry type this parser does not
// model, a repeated singleton entry (owner, owning
// group, mask, other) whose second reading could
// contradict the first, or an incomplete record
// missing an entry every POSIX ACL carries (owner,
// owning group and other, plus a mask beside any
// named entry), whose absent reading could hide a
// grant.
func aclGrantsBytes(buf []byte, perm uint16) bool {
	return aclGrantsBytesFor(buf, perm, ^uint32(0), ^uint32(0))
}

// aclGrantsBytesFor is aclGrantsBytes judged for a file
// owned by ownerUID and read by a process with effective
// uid euid. A named-user grant to root grants nothing
// root does not already hold, a grant to the owner is
// not beyond the owner, and a grant to the effective
// user is the access this process itself was given, as
// on a root-owned file the service account may read
// only through that entry; none of the three widens
// access to another account. Named-group and
// owning-group grants still count whoever the group is:
// a group can hold accounts beyond the owner and this
// process, the root group included.
func aclGrantsBytesFor(buf []byte, perm uint16,
	ownerUID, euid uint32) bool {
	return aclGrantsBytesSticky(buf, perm, ownerUID, euid, false)
}

// aclGrantsBytesSticky is aclGrantsBytesStickyMode
// judged for a mode whose group and other bits both
// carry write, so a mode-equivalent record is excused
// on the terms below. Callers holding the directory
// itself pass its real mode instead.
func aclGrantsBytesSticky(buf []byte, perm uint16,
	ownerUID, euid uint32, sticky bool) bool {
	return aclGrantsBytesStickyMode(buf, perm,
		ownerUID, euid, 0o777, sticky)
}

// aclGrantsBytesStickyMode is aclGrantsBytesFor judged
// for a sticky directory's write permission, with the
// directory mode the record was read from. The other
// entry mirrors the other mode bits only where those
// bits carry write, and the owning group entry
// mirrors the group mode bits only where those bits
// carry write: the group mode bits are the mask entry
// when one is present and the owning group entry
// otherwise, so a group write entry under a mask
// without write is latent, not mirrored, and a later
// group-bits chmod rewrites the mask and makes it
// effective. A write entry the mode does not mirror
// is a grant beyond the mode and still counts, for
// the other entry exactly as for the owning group.
// Only a mirrored write bit is excused, as the sticky
// bit already excuses that mode write; counting it
// would refuse a sticky directory for its mode alone
// whenever any ACL record is present. Named user and
// group grants still count under the sticky bit.
func aclGrantsBytesStickyMode(buf []byte, perm uint16,
	ownerUID, euid uint32, mode os.FileMode,
	sticky bool) bool {
	if buf == nil {
		// No ACL record at all, as readACLFile reports
		// an absent ACL; a present empty record below
		// is malformed instead.
		return false
	}
	if len(buf) < 4 || (len(buf)-4)%8 != 0 ||
		binary.LittleEndian.Uint32(buf[0:4]) != 2 {
		return true
	}
	type entry struct {
		tag, perm uint16
		ident     uint32
	}
	var entries []entry
	seen := map[uint16]bool{}
	for off := 4; off+8 <= len(buf); off += 8 {
		tag := binary.LittleEndian.Uint16(buf[off:])
		p := binary.LittleEndian.Uint16(buf[off+2:])
		if p&^0o7 != 0 {
			return true
		}
		switch tag {
		case 0x01, 0x02, 0x04, 0x08, 0x10, 0x20:
		default:
			return true
		}
		if tag != 0x02 && tag != 0x08 {
			if seen[tag] {
				return true
			}
			seen[tag] = true
		}
		entries = append(entries, entry{tag, p,
			binary.LittleEndian.Uint32(buf[off+4:])})
	}
	if !seen[0x01] || !seen[0x04] || !seen[0x20] {
		return true
	}
	for _, e := range entries {
		if (e.tag == 0x02 || e.tag == 0x08) &&
			!seen[0x10] {
			return true
		}
	}
	// A repeated named entry for one user or group is
	// a second reading that could contradict the first.
	named := map[uint64]bool{}
	for off := 4; off+8 <= len(buf); off += 8 {
		tag := binary.LittleEndian.Uint16(buf[off:])
		if tag != 0x02 && tag != 0x08 {
			continue
		}
		key := uint64(tag)<<32 |
			uint64(binary.LittleEndian.Uint32(buf[off+4:]))
		if named[key] {
			return true
		}
		named[key] = true
	}
	// The group mode write bit, for the sticky excuse
	// below: the mask entry carries it when present,
	// the owning group entry otherwise.
	groupModeWrite := false
	for _, e := range entries {
		if e.tag == 0x10 {
			groupModeWrite = e.perm&0o2 != 0
		}
	}
	if !seen[0x10] {
		for _, e := range entries {
			if e.tag == 0x04 {
				groupModeWrite = e.perm&0o2 != 0
			}
		}
	}
	for _, e := range entries {
		switch e.tag {
		case 0x02: // named user
			if e.ident == 0 || e.ident == ownerUID ||
				e.ident == euid {
				continue
			}
			if e.perm&perm != 0 {
				return true
			}
		case 0x04, 0x08, 0x20: // group, named group, other
			granted := e.perm & perm
			if sticky && e.tag == 0x20 &&
				mode.Perm()&0o002 != 0 {
				// Mirrored other write only: an
				// other write entry the other mode
				// bits do not carry is a grant
				// beyond the mode, and still
				// counts.
				granted &^= 0o2
			}
			if sticky && e.tag == 0x04 &&
				groupModeWrite &&
				mode.Perm()&0o020 != 0 {
				// Mirrored group write only: a group
				// write entry the group mode bits do
				// not carry is latent under the mask
				// until a group-bits chmod unmasks
				// it, and still counts.
				granted &^= 0o2
			}
			if granted != 0 {
				return true
			}
		}
	}
	return false
}

// readACLBytesFile returns the access ACL of an open
// file, sized by a first query so a large ACL is read
// whole, so the ACL read names the inode that was
// opened rather than whatever a swapped pathname
// resolves to afterwards. A missing ACL is (nil, nil);
// an unsupported ACL interface is reported, since only
// the filesystem class says whether that proves there
// is no grant beyond the mode bits.
func readACLBytesFile(f *os.File) ([]byte, error) {
	n, err := unix.Fgetxattr(int(f.Fd()),
		"system.posix_acl_access", nil)
	if err != nil {
		if errors.Is(err, syscall.ENODATA) {
			return nil, nil
		}
		return nil, err
	}
	if n <= 0 {
		// A zero-length ACL xattr is not an absent
		// ACL; it cannot be parsed into a verdict.
		return nil, errors.New("empty ACL record")
	}
	buf := make([]byte, n)
	m, err := unix.Fgetxattr(int(f.Fd()),
		"system.posix_acl_access", buf)
	if err != nil {
		if errors.Is(err, syscall.ENODATA) {
			return nil, nil
		}
		return nil, err
	}
	if m <= 0 {
		return nil, errors.New("empty ACL record")
	}
	return buf[:m], nil
}

// nfs4ACLPresent reports whether the open file carries
// an NFSv4 ACL, which the POSIX ACL xattr does not
// describe whatever the filesystem type reports. It
// matters on mapped filesystems that can also carry
// one, CephFS and Lustre, and on an overlayfs ancestor
// directory, which is judged on the replacement
// criteria instead of failing closed on its class
// alone: a present NFSv4 ACL there still fails closed.
// For the file itself and its immediate parent,
// overlayfs is not mapped and its class is judged
// before this check, so those never reach it.
// An unreadable answer counts as present, so callers
// fail closed rather than clearing the file on a
// synthesized or absent POSIX ACL. An unsupported
// interface counts as absent only where the filesystem
// cannot carry an NFSv4 ACL: on CephFS and Lustre it
// can, so EOPNOTSUPP there proves nothing about the
// grants that apply and fails closed.
func nfs4ACLPresent(f *os.File) bool {
	_, err := unix.Fgetxattr(int(f.Fd()),
		"system.nfs4_acl", nil)
	if err == nil {
		return true
	}
	typ, terr := fileFSType(f)
	if terr != nil && errors.Is(err, syscall.EOPNOTSUPP) {
		return true
	}
	return nfs4PresentVerdict(err, typ)
}

// nfs4PresentVerdict judges one NFSv4 ACL xattr answer
// on a filesystem of the given type.
func nfs4PresentVerdict(err error, typ int64) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, syscall.ENODATA) {
		return false
	}
	if errors.Is(err, syscall.EOPNOTSUPP) {
		switch typ {
		case 0x00C36400, 0x0BD00BD0: // CephFS, Lustre
			return true
		}
		return false
	}
	return true
}

// aclVerdict is the reason an ACL check cleared or
// refused a file, so a refusal can name the remedy that
// actually applies: chmod fixes mode bits, not an
// unverifiable filesystem or an NFSv4 ACL.
type aclVerdict int

const (
	aclNoGrant aclVerdict = iota
	aclGrant
	aclUnverifiableFS
	aclNFS4Present
	aclUnreadable
)

func aclVerdictFile(f *os.File, perm uint16) aclVerdict {
	// The file itself is judged as a parent is: the
	// overlayfs ancestor exception never applies.
	return aclVerdictFileSticky(f, perm, false, true)
}

// aclVerdictFileSticky judges one opened file or
// directory. parent marks the immediate containing
// directory of the config or PSK file, and the file
// itself; an overlayfs directory that is neither, an
// ancestor above the parent, is judged as a mapped
// filesystem for the replacement verdict, as
// overlayAncestorDir describes.
func aclVerdictFileSticky(f *os.File, perm uint16,
	sticky, parent bool) aclVerdict {
	// On a filesystem whose ACLs do not map onto the
	// POSIX mask and other mode bits, the POSIX ACL
	// xattr does not describe the grants that apply, so
	// a clean mode and a clean xattr cannot prove that
	// group or others lack the permission. Fail closed
	// for read and write alike, openable or not, an
	// overlayfs ancestor directory excepted. An
	// unsupported ACL interface proves no grant only
	// on a filesystem with no ACL mechanism at all; on
	// a mapped filesystem it was expected to answer.
	typ, err := fileFSType(f)
	if err != nil {
		return aclUnverifiableFS
	}
	class := fsACLClass(typ)
	if overlayAncestorDir(typ, parent) {
		class = fsACLMapped
	}
	if class == fsACLUnverifiable {
		return aclUnverifiableFS
	}
	if nfs4ACLPresent(f) {
		return aclNFS4Present
	}
	buf, err := readACLBytesFile(f)
	if err != nil {
		if class == fsACLModeOnly &&
			errors.Is(err, syscall.EOPNOTSUPP) {
			return aclNoGrant
		}
		return aclUnreadable
	}
	// The owner comes from the same opened file as the
	// ACL record: a named-user grant to the owner, to
	// root, or to this process is not a grant beyond
	// the owner, and judging it without the owner
	// refused root-owned files whose only reader is
	// the service account named in the ACL.
	fi, err := f.Stat()
	if err != nil {
		return aclUnreadable
	}
	id, idOK := identityOf(fi)
	if !idOK {
		return aclUnreadable
	}
	if aclGrantsBytesStickyMode(buf, perm, id.uid,
		uint32(os.Geteuid()), fi.Mode(), sticky) {
		// A malformed record also lands here; it is
		// not a readable grant, and removing or
		// repairing the ACL is the remedy either way.
		if buf != nil && (len(buf) < 4 ||
			(len(buf)-4)%8 != 0 ||
			binary.LittleEndian.Uint32(buf[0:4]) != 2) {
			return aclUnreadable
		}
		return aclGrant
	}
	return aclNoGrant
}

func aclGrantsFile(f *os.File, perm uint16) bool {
	return aclVerdictFile(f, perm) != aclNoGrant
}

// accessProblem describes why a file's mode or ACL does
// not clear it, naming the remedy for that reason. A
// mode-bits grant is fixed by chmod; an ACL grant is
// not, since chmod only rewrites the mask and the grant
// returns when the group bits widen again; and no chmod
// makes an unverifiable filesystem verifiable.
func accessProblem(what, path string, mode os.FileMode,
	modeMask os.FileMode, perm uint16, f *os.File) string {
	verb := "accessible"
	if perm == 0o2 {
		verb = "writable"
	}
	if mode&modeMask != 0 {
		return fmt.Sprintf("%s %s is group/world %s (mode %o); chmod 600 it",
			what, path, verb, mode)
	}
	switch aclVerdictFile(f, perm) {
	case aclUnverifiableFS:
		return fmt.Sprintf("%s %s is on a filesystem whose ACLs cannot be verified (mode %o); move it to a filesystem with POSIX ACLs or mode-only semantics",
			what, path, mode)
	case aclNFS4Present:
		return fmt.Sprintf("%s %s carries an NFSv4 ACL that cannot be verified (mode %o); remove the NFSv4 ACL or move the file",
			what, path, mode)
	case aclUnreadable:
		return fmt.Sprintf("%s %s has an ACL that cannot be read (mode %o); repair or remove the ACL, or move the file",
			what, path, mode)
	default:
		return fmt.Sprintf("%s %s is %s through an ACL grant (mode %o); remove the ACL grant",
			what, path, verb, mode)
	}
}

func readACLFile(f *os.File) []byte {
	class, ok := fileACLClass(f)
	if !ok || class == fsACLUnverifiable ||
		nfs4ACLPresent(f) {
		// A sentinel that cannot be applied, so migration
		// aborts instead of silently dropping an ACL it
		// cannot read.
		return []byte{0}
	}
	buf, err := readACLBytesFile(f)
	if err != nil {
		if class == fsACLModeOnly &&
			errors.Is(err, syscall.EOPNOTSUPP) {
			return nil
		}
		return []byte{0}
	}
	return buf
}

// aclHasGroupEntry reports whether the ACL carries an
// owning-group or named-group entry, whose meaning depends
// on the file's group.
func aclHasGroupEntry(buf []byte) bool {
	for off := 4; off+8 <= len(buf); off += 8 {
		tag := binary.LittleEndian.Uint16(buf[off:])
		if tag == 0x04 || tag == 0x08 {
			return true
		}
	}
	return false
}

// pathWritableByOthers reports whether group or others can
// write the file at path, by mode bits or by ACL grant.
// The ACL read is bound to fi's identity: checking the
// pathname alone validated a clean replacement swapped
// in after fi was stat'ed, while the file actually read
// kept its grant.
func pathWritableByOthers(path string, fi os.FileInfo) bool {
	if fi.Mode().Perm()&0o022 != 0 {
		return true
	}
	id, ok := identityOf(fi)
	if !ok {
		return true
	}
	return aclGrantsIdentity(path, id, 0o2)
}

// Filesystem ACL classes for the Linux statfs type. A
// mapped filesystem describes every ACL grant through
// the POSIX access ACL xattr bounded by the mask and
// other mode bits. A mode-only filesystem has no ACL
// grants beyond its mode bits. Everything else is
// unverifiable: its ACLs either do not map onto the
// POSIX mask and other bits (a grant there can allow
// access a private-looking mode denies, and the POSIX
// ACL xattr does not describe it), or the type is not
// known to map, so a clean mode cannot prove the file
// is private and the verdict fails closed. The one
// exception is an overlayfs ancestor directory, judged
// by overlayAncestorDir below: an ancestor only has to
// resist replacement of the trusted child entry on the
// path, while the file itself and its immediate parent
// on overlayfs still fail closed on the class alone.
const (
	fsACLUnverifiable = iota
	fsACLMapped
	fsACLModeOnly
)

// fsTypeOverlay is the Linux statfs type of overlayfs,
// the usual container root filesystem.
const fsTypeOverlay = 0x794C7630

// overlayAncestorDir reports whether a directory of the
// given filesystem type is an overlayfs ancestor: not
// the immediate parent, where entries can be planted
// beside the final component, but a directory above it
// whose only bearing on the file is whether the trusted
// child entry on the path can be replaced. Such an
// ancestor is judged on the replacement criteria —
// owner, mode bits, the sticky bit over a trusted
// child, and the ACL record the overlay surfaces —
// instead of failing closed on the filesystem class
// alone, so a config or PSK file whose parent and file
// sit on a known local filesystem is not refused for
// the container root above them. Every other
// unverifiable type still fails closed in an ancestor,
// and overlayfs still fails closed for the parent
// directory and the file, where a grant the upper
// filesystem does not surface could plant entries
// beside the file or read and write it.
func overlayAncestorDir(typ int64, parent bool) bool {
	return !parent && typ == fsTypeOverlay
}

// nfs4CarrierPathOnly reports whether an execute-only
// directory of the given filesystem type can carry an
// NFSv4 ACL its unreadable handle cannot clear: a
// mapped carrier (CephFS, Lustre), or an overlayfs
// ancestor, whose upper filesystem may surface a
// delete-child grant the sticky bit does not bound
// and the POSIX record does not describe. A readable
// overlayfs ancestor is judged by the presence check
// itself; only the execute-only form, where that
// check cannot run, fails closed on the carrier
// alone, sticky or not.
func nfs4CarrierPathOnly(typ int64, parent bool) bool {
	switch typ {
	case 0x00C36400, // CephFS
		0x0BD00BD0: // Lustre
		return true
	}
	return overlayAncestorDir(typ, parent)
}

func fsACLClass(typ int64) int {
	switch typ {
	case 0xEF53, // ext2/ext3/ext4
		0x58465342, // XFS
		0x9123683E, // Btrfs
		0x01021994, // tmpfs
		0xF2F52010, // F2FS
		0x3153464A, // JFS
		0x52654973, // ReiserFS
		0x3434,     // NILFS2
		0x24051905, // UBIFS
		0x72B6,     // JFFS2
		0x7461636F, // OCFS2
		0x01161970, // GFS2
		0x00C36400, // CephFS
		0x0BD00BD0, // Lustre
		0xCA451A4E: // bcachefs
		return fsACLMapped
	case 0x858458F6, // ramfs
		0x73717368, // SquashFS
		0xE0F5E1E2, // EROFS
		0x28CD3D45, // cramfs
		0x7275,     // romfs
		0x9660:     // ISO9660
		// No ACL grants beyond the mode bits: ramfs
		// has no ACLs, and the read-only images carry
		// only the mode they were built with.
		return fsACLModeOnly
	case 0x6969, // NFS
		fsTypeOverlay, // overlayfs: the upper filesystem
		// decides what grants apply, and an upper whose
		// ACLs do not map onto the POSIX mask and other
		// bits is not reliably surfaced through the
		// overlay xattrs, so a clean mode and a clean
		// POSIX record cannot prove the file private.
		// An overlayfs ancestor directory alone is the
		// exception overlayAncestorDir describes
		0xFF534D42, // CIFS
		0xFE534D42, // SMB2
		0x517B,     // SMB
		0x65735546, // FUSE, and virtiofs, which shares
		// the FUSE statfs type: the server decides
		// what the mode bits and xattrs mean
		0x01021997, // 9p (v9fs)
		0x2FC12FC1, // ZFS: NFSv4-style ACLs unless the
		// dataset is in POSIX ACL mode, which statfs
		// cannot distinguish
		0x5346544E, // NTFS
		0x7366746E, // NTFS3
		0x4D44,     // VFAT
		0x2011BAB0, // exFAT
		0x15013346, // UDF
		0x4244,     // HFS
		0x482B,     // HFS+
		0x5346414F, // AFS
		0x6B414653, // AFS (alternate)
		0x73757245, // Coda
		0x564C,     // NCP
		0xF15F,     // eCryptfs: the lower filesystem
		// decides, as with overlayfs, without the
		// xattr passthrough that bounds it there
		0x786F4256, // VirtualBox shared folders
		0xBACBACBC: // VMware shared folders
		return fsACLUnverifiable
	}
	// An unlisted type is not known to map its ACLs
	// onto the POSIX mask and other bits.
	return fsACLUnverifiable
}

// aclUnmappedFSType reports whether a filesystem type
// is unverifiable for ACL purposes, so mode bits alone
// cannot clear a file or directory on it.
func aclUnmappedFSType(typ int64) bool {
	return fsACLClass(typ) == fsACLUnverifiable
}

// fileFSType returns the filesystem type of an open file.
var fileFSType = func(f *os.File) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil {
		return 0, err
	}
	return int64(st.Type), nil
}

// fileACLClass returns the ACL class of an open file's
// filesystem. A statfs failure reports no class, and
// callers fail closed on it.
func fileACLClass(f *os.File) (int, bool) {
	typ, err := fileFSType(f)
	if err != nil {
		return fsACLUnverifiable, false
	}
	return fsACLClass(typ), true
}

// openDirForCheck opens dir for identity, mode, owner,
// and filesystem checks. A readable directory gets a
// real descriptor, which also answers ACL reads. An
// execute-only directory refuses that open, so it is
// opened by path descriptor instead: that names the
// same inode for stat and statfs without granting
// read access, and its mode bits bound any POSIX ACL
// grant, so no ACL read is needed on that path. The
// second result reports whether ACL reads are possible
// on the descriptor.
func openDirForCheck(dir string) (*os.File, os.FileInfo,
	bool, error) {
	// O_DIRECTORY with O_NONBLOCK: a FIFO at the
	// directory path refuses instead of blocking the
	// open until a writer appears.
	fd0, err := unix.Open(dir,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|
			unix.O_CLOEXEC, 0)
	var f *os.File
	if err == nil {
		f = os.NewFile(uintptr(fd0), dir)
	}
	if err == nil {
		fi, serr := f.Stat()
		if serr != nil {
			f.Close()
			return nil, nil, false, serr
		}
		return f, fi, true, nil
	}
	fd, oerr := unix.Open(dir,
		unix.O_PATH|unix.O_DIRECTORY|unix.O_NONBLOCK|
			unix.O_CLOEXEC, 0)
	if oerr != nil {
		return nil, nil, false, err
	}
	f = os.NewFile(uintptr(fd), dir)
	fi, serr := f.Stat()
	if serr != nil {
		f.Close()
		return nil, nil, false, serr
	}
	return f, fi, false, nil
}

// dirWritableByOthers reports whether group or others can
// replace entries in dir. A sticky directory still protects
// files owned by someone else from replacement under mode
// bits, so group/other mode write does not count there; a
// POSIX ACL write grant is judged even under the sticky
// bit, in a parent directory and an ancestor alike: the
// grant names accounts beyond the owner who can plant
// entries beside the file, and a
// masked grant is latent until a group-bits chmod unmasks
// it. An NFSv4 ACL is judged first, since its
// delete-child grant is not bounded by the sticky bit or
// described by the POSIX record. A directory that cannot
// be opened is judged
// by its mode bits: execute-only for group and others
// (0711) refuses the open but grants no write, so entries
// cannot be replaced, while write-and-execute (0733)
// refuses the open and does grant replacement. Mode bits
// also bound POSIX ACL grants: a named-user or group write
// grant is effective only through the mask, which is the
// group write bit, and the other entry is the other write
// bit, so no group/other write bit means no effective
// ACL write grant either. The one execute-only form that
// bound does not clear is a sticky immediate parent with
// the group write bit set (mode 1733 and kin): its ACL
// cannot be read through the search-only handle, the
// group write bit is the mask a named write grant would
// be effective through, and a named grantee there can
// plant entries beside the file, so that parent fails
// closed as unreadable instead of passing on its mode.
// A sticky execute-only ancestor is judged by its mode
// and filesystem class alone, since a grant there cannot
// replace the trusted child entry the sticky bit
// protects. That bound does not hold where
// ACLs do not map onto the mask and other bits, so a
// directory on such a filesystem fails closed whatever
// its mode bits show, openable or not, sticky or not:
// neither the mode nor the sticky bit proves that an
// unmapped ACL grant cannot replace entries. The one
// exception is an overlayfs ancestor directory, judged
// on the replacement criteria above instead of its
// class alone, as overlayAncestorDir describes; an
// overlayfs parent still fails closed. Anything
// that cannot even be stat'ed fails closed.
func dirWritableByOthers(dir string) bool {
	_, writable := checkDir(dir)
	return writable
}

// checkDir returns the opened directory's file info and
// whether group or others can replace entries in it,
// judged on that one inode: a swap between a pathname
// stat and an ACL read must not validate a clean
// replacement for a writable directory, and an owner
// check against the returned info names the directory
// the writable verdict came from. Anything that cannot
// be opened or stat'ed fails closed with no info.
func checkDir(dir string) (os.FileInfo, bool) {
	fi, verdict := checkDirVerdict(dir, false)
	return fi, verdict != aclNoGrant
}

// checkDirVerdict is checkDir with the refusal reason:
// a directory on an unverifiable filesystem is not a
// group/world-writable directory, and the remedy
// differs. parent marks the immediate containing
// directory of the file (or of a symlink traversed to
// reach it), where entries are planted beside the final
// component, as opposed to an ancestor that only has to
// resist replacement of the child entry on the path.
func checkDirVerdict(dir string,
	parent bool) (os.FileInfo, aclVerdict) {
	f, fi, aclReadable, err := openDirForCheck(dir)
	if err != nil || !fi.IsDir() {
		if f != nil {
			f.Close()
		}
		return nil, aclUnreadable
	}
	defer f.Close()
	typ, terr := fileFSType(f)
	if terr != nil ||
		(fsACLClass(typ) == fsACLUnverifiable &&
			!overlayAncestorDir(typ, parent)) {
		return fi, aclUnverifiableFS
	}
	// An NFSv4 ACL is judged before the sticky bit and
	// the mode bits: a delete-child grant there replaces
	// entries the sticky bit would otherwise protect,
	// and the POSIX record does not describe it. On a
	// filesystem that can carry one — CephFS, Lustre,
	// or an overlayfs ancestor — an execute-only
	// directory cannot be cleared either, since the
	// presence check needs a readable handle.
	if aclReadable {
		if nfs4ACLPresent(f) {
			return fi, aclNFS4Present
		}
	} else if nfs4CarrierPathOnly(typ, parent) {
		return fi, aclNFS4Present
	}
	if fi.Mode().Perm()&0o022 != 0 &&
		fi.Mode()&os.ModeSticky == 0 {
		return fi, aclGrant
	}
	if !aclReadable {
		// Execute-only: the mode bits bound any POSIX
		// ACL grant's current effect, and an
		// unverifiable filesystem already failed
		// closed above, an overlayfs ancestor
		// excepted. A sticky immediate parent
		// with the group write bit set is the
		// exception: that bit is the mask, so an
		// unreadable named write grant there would
		// be effective and could plant entries
		// beside the file, and the sticky bit does
		// not bound planting. It fails closed as
		// unreadable; the remedy is a readable
		// parent or no group write bit.
		if parent &&
			fi.Mode()&os.ModeSticky != 0 &&
			fi.Mode().Perm()&0o020 != 0 {
			return fi, aclUnreadable
		}
		return fi, aclNoGrant
	}
	return fi, aclVerdictFileSticky(f, 0o2,
		fi.Mode()&os.ModeSticky != 0, parent)
}

// createConfigTemp creates the migration temp file in
// the held parent directory dfd, unnamed where the
// filesystem supports it. The named fallback is for
// filesystems without unnamed creation. A named temp
// file is reachable by pathname from the moment it
// exists, so an inherited ACL grant beyond the owner
// refuses the rewrite instead of being stripped after
// creation: a grantee who opened the empty file in that
// window would keep the descriptor, and stripping the
// ACL would not revoke it before content is written.
// The returned name is the entry name within dfd, never
// a pathname a swapped parent could redirect.
func createConfigTemp(dfd int) (*os.File, string, bool, error) {
	// No O_EXCL: that form of unnamed file cannot be
	// linked into the directory afterwards.
	fd, err := unix.Openat(dfd, ".",
		unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC,
		0o600)
	if err == nil {
		return os.NewFile(uintptr(fd), "config-temp"), "", true, nil
	}
	if !errors.Is(err, syscall.EOPNOTSUPP) &&
		!errors.Is(err, syscall.EINVAL) &&
		!errors.Is(err, syscall.ENOSYS) &&
		!errors.Is(err, syscall.EISDIR) {
		return nil, "", false, err
	}
	for i := 0; i < 100; i++ {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, "", false, err
		}
		name := ".specter-server.json.tmp-" +
			hex.EncodeToString(suffix[:])
		fd, err := unix.Openat(dfd, name,
			unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|
				unix.O_CLOEXEC, 0o600)
		if err == nil {
			f := os.NewFile(uintptr(fd), name)
			if err := verifyNamedConfigTemp(f); err != nil {
				// Still empty: remove the entry so the
				// refused temp file does not linger.
				_ = unix.Unlinkat(dfd, name, 0)
				_ = f.Close()
				return nil, "", false, err
			}
			return f, name, false, nil
		}
		if !errors.Is(err, syscall.EEXIST) {
			return nil, "", false, err
		}
	}
	return nil, "", false, errors.New("create config temp entry: name collision")
}

// verifyNamedConfigTemp checks a just-created named
// temp file on its own descriptor, before any content
// is written: owner-only mode and no ACL grant beyond
// the owner, masked grants included. Anything else
// refuses the rewrite; the caller removes the still
// empty entry.
func verifyNamedConfigTemp(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return errors.New("create config temp entry: temp file is not owner-only")
	}
	if aclGrantsFile(f, 0o7) {
		return errors.New("create config temp entry: inherited ACL grants access beyond the owner")
	}
	return nil
}

// linkConfigTemp gives an unnamed temp file its
// temporary entry in the held parent directory dfd,
// under a random name no existing entry uses.
func linkConfigTemp(dfd int, tmp *os.File) (string, error) {
	for i := 0; i < 100; i++ {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return "", err
		}
		name := ".specter-server.json.tmp-" +
			hex.EncodeToString(suffix[:])
		err := unix.Linkat(int(tmp.Fd()), "", dfd, name,
			unix.AT_EMPTY_PATH)
		if err != nil && !errors.Is(err, syscall.EEXIST) {
			// Naming an unnamed file through the empty
			// path needs a capability some sandboxes
			// drop; the proc descriptor link names the
			// same inode without it.
			proc := "/proc/self/fd/" +
				strconv.Itoa(int(tmp.Fd()))
			err = unix.Linkat(unix.AT_FDCWD, proc,
				dfd, name, unix.AT_SYMLINK_FOLLOW)
		}
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, syscall.EEXIST) {
			return "", err
		}
	}
	return "", errors.New("create config temp entry: name collision")
}

// rewriteConfigFile atomically replaces path with data,
// preserving the existing file mode, owner, and access ACL.
// The temporary file is created unnamed where the
// filesystem supports it, so no pathname names it while
// inherited ACL grants are stripped and its final owner,
// ACL, and mode are set: a grantee of an inherited
// default or NFSv4 ACL opening a named empty temp file
// would keep that access to the content written
// afterwards, and stripping the ACL does not revoke an
// open descriptor. Where unnamed creation is unsupported
// a named temp file carrying an inherited ACL grant
// beyond the owner refuses the rewrite before content
// is written, for the same reason.
// Either way the final owner and ACL are set before the
// mode is widened and before any content is written, so
// the content never sits under wider access than the
// file it replaces. The rename does not silently drop an
// ACL or change the owner. verify, when set, runs
// immediately before the rename and must still hold for
// the replacement to proceed. Every entry operation is
// bound to a held descriptor for the parent directory,
// so a parent pathname swapped after the temp file is
// created cannot redirect the rename into another
// directory; parentID, when set, pins that descriptor
// to the directory the config was read from.
func rewriteConfigFile(path string, data []byte, mode os.FileMode, id fileIdentity, acl []byte, verify func() bool) error {
	return rewriteConfigFileParent(path, data, mode, id, acl, verify, nil)
}

func rewriteConfigFileParent(path string, data []byte, mode os.FileMode, id fileIdentity, acl []byte, verify func() bool, parentID *fileIdentity) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if base == "." || base == string(filepath.Separator) {
		return fmt.Errorf("config file %s: no file name", path)
	}
	// A readable parent gets a real descriptor, which
	// also syncs after the rename; a write-and-execute
	// parent refuses that open, so it is held by path
	// descriptor instead, which still binds every entry
	// operation below to the same directory inode.
	dfd, derr := unix.Open(dir,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|
			unix.O_CLOEXEC, 0)
	syncable := derr == nil
	if derr != nil {
		dfd, derr = unix.Open(dir,
			unix.O_PATH|unix.O_DIRECTORY|unix.O_NONBLOCK|
				unix.O_CLOEXEC, 0)
		if derr != nil {
			return derr
		}
	}
	parent := os.NewFile(uintptr(dfd), dir)
	defer parent.Close()
	if parentID != nil {
		pfi, err := parent.Stat()
		if err != nil {
			return err
		}
		pid, ok := identityOf(pfi)
		if !ok || pid.dev != parentID.dev ||
			pid.ino != parentID.ino {
			return errors.New("config directory changed since the config was read")
		}
	}
	tmp, tmpName, unnamed, err := createConfigTemp(dfd)
	if err != nil {
		return err
	}
	// Cleanup is armed before anything else can fail,
	// so no failure path leaves an orphan temp file
	// behind. The descriptor stays open through the
	// rename: an unpublished temp file is emptied by
	// descriptor either way, so one swapped or moved
	// before cleanup does not survive with its bytes
	// wherever it went, and the pathname is removed
	// only while it still names the created inode and
	// only before the rename, never a replacement
	// swapped in under the same name.
	renamed := false
	var tmpID fileIdentity
	tmpIDOK := false
	defer func() {
		if !renamed {
			_ = tmp.Truncate(0)
			_ = tmp.Sync()
			if tmpIDOK && tmpName != "" {
				var st unix.Stat_t
				if err := unix.Fstatat(dfd, tmpName, &st,
					unix.AT_SYMLINK_NOFOLLOW); err == nil &&
					uint64(st.Dev) == tmpID.dev &&
					uint64(st.Ino) == tmpID.ino {
					_ = unix.Unlinkat(dfd, tmpName, 0)
				}
			}
		}
		_ = tmp.Close()
	}()
	// The temp file's identity comes from its own
	// descriptor, with a raw fstat behind the first
	// reading so a transient failure does not abandon
	// the created file unidentified.
	if tfi, err := tmp.Stat(); err == nil {
		tmpID, tmpIDOK = identityOf(tfi)
	}
	if !tmpIDOK {
		var st unix.Stat_t
		if err := unix.Fstat(int(tmp.Fd()), &st); err == nil {
			tmpID = fileIdentity{
				dev: uint64(st.Dev), ino: uint64(st.Ino),
				uid: st.Uid, gid: st.Gid,
				nlink: uint64(st.Nlink),
			}
			tmpIDOK = true
		}
	}
	if !tmpIDOK {
		return errors.New("preserve config identity: temp file identity unavailable")
	}
	// Strip inherited ACL grants first, before the owner
	// change and any content: an inherited NFSv4 ACL from
	// a directory default is not the original file's ACL
	// and is not described by the POSIX record, and a
	// POSIX access ACL inherited the same way has named
	// entries the creation mode only masks. Refuse the
	// rewrite when either cannot be stripped rather than
	// publishing under grants the original did not carry.
	if nfs4ACLPresent(tmp) {
		_ = unix.Fremovexattr(int(tmp.Fd()),
			"system.nfs4_acl")
		if nfs4ACLPresent(tmp) {
			return errors.New(
				"clear inherited config ACL: NFSv4 ACL " +
					"cannot be removed")
		}
	}
	if acl == nil {
		if err := unix.Fremovexattr(int(tmp.Fd()),
			"system.posix_acl_access"); err != nil &&
			!errors.Is(err, syscall.ENODATA) {
			// Unsupported proves there is no inherited
			// ACL only where no ACL mechanism exists.
			class, ok := fileACLClass(tmp)
			if !ok || class != fsACLModeOnly ||
				!errors.Is(err, syscall.EOPNOTSUPP) {
				return fmt.Errorf("clear inherited config ACL: %w", err)
			}
		}
	}
	if euid := os.Geteuid(); int(id.uid) != euid {
		if err := tmp.Chown(int(id.uid), int(id.gid)); err != nil {
			return fmt.Errorf("preserve config owner: %w", err)
		}
	} else if err := tmp.Chown(-1, int(id.gid)); err != nil {
		// Group preservation is best-effort when the process
		// is not a member of the file's group, unless the
		// ACL carries a group entry or the mode grants the
		// group access: either would then apply to a
		// different group than it did before, widening who
		// can read the migrated file.
		if aclHasGroupEntry(acl) || mode&0o070 != 0 {
			return fmt.Errorf("preserve config group: %w", err)
		}
	}
	if tfi, err := tmp.Stat(); err != nil {
		return fmt.Errorf("preserve config group: %w", err)
	} else if tid, ok := identityOf(tfi); !ok ||
		tid.dev != tmpID.dev || tid.ino != tmpID.ino ||
		(tid.gid != id.gid &&
			(aclHasGroupEntry(acl) || mode&0o070 != 0)) {
		return errors.New("preserve config group: group changed")
	}
	if acl != nil {
		if err := unix.Fsetxattr(int(tmp.Fd()),
			"system.posix_acl_access", acl, 0); err != nil {
			return fmt.Errorf("preserve config ACL: %w", err)
		}
	}
	// Only now widen to the final mode: the inherited
	// ACL is gone or replaced by the original's, so
	// the chmod cannot unmask a grant the original
	// file did not carry. Re-applying the original ACL
	// afterwards restores its mask entry, which the
	// chmod rewrites from the group mode bits.
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if acl != nil {
		if err := unix.Fsetxattr(int(tmp.Fd()),
			"system.posix_acl_access", acl, 0); err != nil {
			return fmt.Errorf("preserve config ACL: %w", err)
		}
	}
	// The full mode, special bits included, must be
	// in place before publishing: a chmod that
	// silently dropped them would strip the migrated
	// file's mode without a word.
	if tfi, err := tmp.Stat(); err != nil {
		return fmt.Errorf("preserve config mode: %w", err)
	} else if fullFileMode(tfi.Mode()) != fullFileMode(mode) {
		return fmt.Errorf(
			"preserve config mode: mode %v not applied",
			fullFileMode(mode))
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if unnamed {
		// Publish the temp entry only now, with the
		// final owner, ACL, mode, and content in place.
		name, err := linkConfigTemp(dfd, tmp)
		if err != nil {
			return err
		}
		tmpName = name
	}
	if verify != nil && !verify() {
		return errors.New("config file changed since it was read")
	}
	// The temp entry must still name the file that was
	// written, and the target entry in the held parent
	// must still name the file that was read; a swapped
	// or moved entry is refused instead of renamed into
	// place, and the cleanup above empties the created
	// file by descriptor. Either entry gaining a hard
	// link since it was checked is refused at the same
	// point: renaming over a hardlinked target would
	// leave the old contents, PSK included, behind at
	// the other name, and a hardlinked temp file would
	// leave the new contents there.
	var tst unix.Stat_t
	if err := unix.Fstatat(dfd, tmpName, &tst,
		unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	} else if uint64(tst.Dev) != tmpID.dev ||
		uint64(tst.Ino) != tmpID.ino ||
		tst.Mode&unix.S_IFMT != unix.S_IFREG ||
		tst.Nlink != 1 {
		return errors.New("temp file changed since it was written")
	}
	var ost unix.Stat_t
	if err := unix.Fstatat(dfd, base, &ost,
		unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	} else if uint64(ost.Dev) != id.dev ||
		uint64(ost.Ino) != id.ino || ost.Nlink != 1 {
		return errors.New("config file changed since it was read")
	}
	if err := unix.Renameat(dfd, tmpName, dfd, base); err != nil {
		return err
	}
	renamed = true
	if syncable {
		parent.Sync()
	}
	return nil
}

// configKeys is the migration write order for config keys.
var configKeys = []string{
	"psk", "psk_file", "listen", "transport", "mux",
	"block_private", "log", "stats_sec", "udp_cc",
	"udp_mbps", "udp_global_mbps",
}

// parseListenAddr validates a listen address in its
// exact spelling: an empty host or a canonical IP
// literal, and a decimal port with no sign or leading
// zeros. Brackets belong only to an IPv6 literal: a
// bracketed empty or IPv4 host is an alternate
// spelling of the same address. Hostnames and other
// alternate address spellings are rejected rather
// than resolved or normalized, so the address the
// operator wrote is the address bound and the address
// the private-destination check compares against.
func parseListenAddr(s string) (netip.Addr, int, bool) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil || !exactNumberSpelling(portStr, false) {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return netip.Addr{}, 0, false
	}
	if host == "" {
		if strings.HasPrefix(s, "[") {
			return netip.Addr{}, 0, false
		}
		return netip.Addr{}, port, true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || addr.Is4In6() ||
		addr.String() != host ||
		(strings.HasPrefix(s, "[") && !addr.Is6()) {
		return netip.Addr{}, 0, false
	}
	return addr.Unmap(), port, true
}

// jsonStringLossy reports whether one raw JSON string
// token decodes lossily: invalid UTF-8 bytes or a lone
// surrogate escape decode to the replacement character,
// so the decoded string names a different value than
// the one written. A valid surrogate pair and a literal
// replacement character are not lossy.
func jsonStringLossy(raw json.RawMessage) bool {
	if !utf8.Valid(raw) {
		return true
	}
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' || i+4 >= len(raw) {
			continue
		}
		v, err := strconv.ParseUint(
			string(raw[i+1:i+5]), 16, 32)
		if err != nil {
			continue
		}
		i += 4
		if v < 0xd800 || v > 0xdfff {
			continue
		}
		if v >= 0xdc00 {
			return true
		}
		// High surrogate: only a following low
		// surrogate escape completes it.
		if i+6 >= len(raw) || raw[i+1] != '\\' ||
			raw[i+2] != 'u' {
			return true
		}
		lo, err := strconv.ParseUint(
			string(raw[i+3:i+7]), 16, 32)
		if err != nil || lo < 0xdc00 || lo > 0xdfff {
			return true
		}
		i += 6
	}
	return false
}

// fileValueValid reports whether one decoded config value is
// semantically valid on its own, independent of any
// environment override. An invalid value is fatal when
// effective and preserved verbatim when overridden; it is
// never rewritten as a default or a zero value, either of
// which could turn a malformed block_private into false or a
// malformed udp_global_mbps into off on the next start.
func fileValueValid(key string, fc *fileConfig) bool {
	switch key {
	case "psk":
		if fc.PSK == nil {
			return false
		}
		s := strings.TrimSpace(*fc.PSK)
		if s == "" {
			return true
		}
		parts := strings.Split(s, ",")
		if len(parts) > 64 {
			return false
		}
		seen := map[string]bool{}
		for _, part := range parts {
			b, err := hex.DecodeString(strings.TrimSpace(part))
			if err != nil || len(b) != 32 {
				return false
			}
			// An all-zero PSK is an invalid present
			// value here as well as a load failure:
			// classifying it as well-formed would
			// let migration carry it as a valid key
			// and an override mask it without the
			// invalid-value warning.
			zero := true
			for _, v := range b {
				if v != 0 {
					zero = false
					break
				}
			}
			if zero || seen[string(b)] {
				return false
			}
			seen[string(b)] = true
		}
		return true
	case "psk_file":
		if fc.PSKFile == nil {
			return false
		}
		// Empty means unset. A set value must be a
		// clean path string as written: no control
		// characters, not whitespace-only, and
		// padding is part of the path, never trimmed
		// into a different file.
		s := *fc.PSKFile
		return s == "" || (cleanPathString(s) &&
			strings.TrimSpace(s) != "")
	case "listen":
		if fc.Listen == nil {
			return false
		}
		// Exact spelling, padding included: a padded
		// value is invalid, never trimmed into a
		// different address than the one written.
		_, _, ok := parseListenAddr(*fc.Listen)
		return ok
	case "transport":
		if fc.Transport == nil {
			return false
		}
		switch strings.ToLower(*fc.Transport) {
		case "both", "tcp", "udp":
			return true
		}
		return false
	case "mux":
		return fc.Mux != nil
	case "block_private":
		return fc.BlockPrivate != nil
	case "log":
		if fc.Log == nil {
			return false
		}
		_, ok := parseLogLevel(*fc.Log)
		return ok && *fc.Log != ""
	case "stats_sec":
		return fc.StatsSec != nil && *fc.StatsSec >= 5 && *fc.StatsSec <= 86400
	case "udp_cc":
		if fc.UDPCC == nil {
			return false
		}
		switch strings.ToLower(*fc.UDPCC) {
		case "delay", "aimd":
			return true
		}
		return false
	case "udp_mbps":
		if fc.UDPMbps == nil {
			return false
		}
		f := float64(*fc.UDPMbps)
		return !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 1 && f <= 10000
	case "udp_global_mbps":
		if fc.UDPGlobalMbps == nil {
			return false
		}
		f := float64(*fc.UDPGlobalMbps)
		return !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 && f <= 100000
	}
	return false
}

// loadedConfig is a decoded config file plus the bookkeeping
// needed to migrate it after the whole configuration validates.
type loadedConfig struct {
	fc      *fileConfig
	path    string
	mode    os.FileMode
	missing bool
	// errs holds per-key decode errors. A key whose value does
	// not decode is fatal only when it is the effective
	// value; an environment override for that key makes the
	// file value inert for this start.
	errs map[string]error
	// invalid holds every key whose value is undecodable or
	// semantically invalid. Migration preserves those values
	// verbatim from raw instead of writing the decoded zero
	// value or a default in their place.
	invalid map[string]bool
	raw     map[string]json.RawMessage
	// pskSecretPresent judges every raw value: a
	// non-placeholder secret wrapped in a non-string
	// value, or standing under a wrong key, still
	// stands in the file for the readability refusal
	// and warning.
	pskSecretPresent bool
	// orig is the exact bytes read, and id the file they were
	// read from, so migration can refuse to overwrite a file
	// that changed or was replaced since it was read.
	orig []byte
	id   fileIdentity
	acl  []byte
	// parentID pins the migration rename to the directory
	// the rewrite target was read from.
	parentID *fileIdentity
	// hardlinked marks a config with other hard links:
	// a rename migration would leave the old contents,
	// PSK included, behind under those names.
	hardlinked bool
	// noMigrate marks a config whose rewrite target could not
	// be pinned to the file that was read.
	noMigrate bool
}

const configMaxBytes = 65536

// fullFileMode is the mode migration preserves: the
// permission bits plus the setuid, setgid, and sticky
// bits, which Perm alone drops. A rewrite that applied
// only Perm silently stripped those bits from the
// migrated file.
func fullFileMode(m os.FileMode) os.FileMode {
	return m & (os.ModePerm | os.ModeSetuid |
		os.ModeSetgid | os.ModeSticky)
}

// unchanged reports whether path still names the same file
// with the same content, mode, owner, group, and access ACL
// that were read. Comparing content alone let migration
// revert a mode, owner, or ACL change made after the load
// back to the stale values captured then.
func (lc *loadedConfig) unchanged() bool {
	f, ofi, err := openRegularFile(lc.path)
	if err != nil {
		return false
	}
	defer f.Close()
	// Identity and mode come from the opened file: a
	// pathname stat could name a replacement swapped
	// in after the open, and comparing its mode or
	// content against the loaded values could pass on
	// identical bytes.
	if id, ok := identityOf(ofi); !ok || id != lc.id {
		return false
	}
	if fullFileMode(ofi.Mode()) != lc.mode {
		return false
	}
	if !bytes.Equal(readACLFile(f), lc.acl) {
		return false
	}
	cur, err := io.ReadAll(io.LimitReader(f, configMaxBytes+1))
	if err != nil || !bytes.Equal(cur, lc.orig) {
		return false
	}
	// ACL, mode, and identity again after the content
	// read, from the opened file: a change landing
	// during it must not leave migration applying the
	// stale captured values.
	if !bytes.Equal(readACLFile(f), lc.acl) {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fullFileMode(fi.Mode()) != lc.mode {
		return false
	}
	if id, ok := identityOf(fi); !ok || id != lc.id {
		return false
	}
	// The rename target must still name that inode.
	fi, err = os.Stat(lc.path)
	if err != nil {
		return false
	}
	id, ok := identityOf(fi)
	return ok && id == lc.id
}

// migratedBytes renders the config with defaults filled in.
// Valid present values marshal from their decoded form;
// invalid present values keep their exact original JSON, so
// an overridden malformed value survives migration unchanged
// and stays fatal (never dangerous) once the override goes
// away.
func (lc *loadedConfig) migratedBytes() ([]byte, error) {
	fields := map[string]interface{}{
		"psk": lc.fc.PSK, "psk_file": lc.fc.PSKFile,
		"listen": lc.fc.Listen, "transport": lc.fc.Transport,
		"mux": lc.fc.Mux, "block_private": lc.fc.BlockPrivate,
		"log": lc.fc.Log, "stats_sec": lc.fc.StatsSec,
		"udp_cc": lc.fc.UDPCC, "udp_mbps": lc.fc.UDPMbps,
		"udp_global_mbps": lc.fc.UDPGlobalMbps,
	}
	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, key := range configKeys {
		var val []byte
		if raw, present := lc.raw[key]; present &&
			string(raw) != "null" && lc.invalid[key] {
			val = raw
		} else {
			b, err := json.Marshal(fields[key])
			if err != nil {
				return nil, err
			}
			val = b
		}
		kb, _ := json.Marshal(key)
		buf.WriteString("  ")
		buf.Write(kb)
		buf.WriteString(": ")
		buf.Write(val)
		if i < len(configKeys)-1 {
			buf.WriteString(",")
		}
		buf.WriteString("\n")
	}
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

// migrate rewrites the file once with defaults filled in and
// existing values preserved. A rewrite failure (for example a
// read-only directory) warns and startup continues with the
// in-memory defaults.
func (lc *loadedConfig) migrate() {
	if lc == nil {
		return
	}
	if !lc.missing {
		return
	}
	if lc.hardlinked {
		log.Printf("warn: config file %s has multiple hard links; not rewriting it, and the other links keep its current contents", lc.path)
		return
	}
	if lc.noMigrate {
		return
	}
	if !lc.unchanged() {
		log.Printf("warn: config file %s changed since it was read; not rewriting it with defaults", lc.path)
		return
	}
	mode := lc.mode
	if mode == 0 {
		mode = 0o600
	}
	data, err := lc.migratedBytes()
	if err != nil {
		log.Printf("warn: could not rewrite config file %s with defaults filled in: %v", lc.path, err)
		return
	}
	if len(data) > configMaxBytes {
		// Writing the expansion would produce a file
		// the next start refuses as too large.
		log.Printf("warn: config file %s would expand past %d bytes with defaults filled in; not rewriting it", lc.path, configMaxBytes)
		return
	}
	if err := rewriteConfigFileParent(lc.path, data, mode, lc.id, lc.acl, lc.unchanged, lc.parentID); err != nil {
		log.Printf("warn: could not rewrite config file %s with defaults filled in: %v", lc.path, err)
	}
}

// loadFileConfig reads and strictly decodes the JSON config at
// path. Unknown keys and trailing data are errors. Missing keys
// are filled with defaults in memory; the caller migrates the
// file on disk once validation succeeds.
func loadFileConfig(path string) (*loadedConfig, error) {
	// Trust is judged before the file is opened for
	// reading, whoever the caller is: ancestors,
	// symlink components, owner, and mode first, so an
	// untrusted path is refused without opening
	// whatever it currently names. The opened file
	// must then be the inode those checks judged, and
	// is itself checked regular without blocking on a
	// FIFO or device.
	checked, err := checkTrustedPath(path, "config file")
	if err != nil {
		return nil, err
	}
	f, fi, err := openRegularFile(path)
	if err != nil {
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	if fid, ok := identityOf(fi); !ok ||
		checked.dev != fid.dev || checked.ino != fid.ino ||
		checked.uid != fid.uid {
		f.Close()
		return nil, fmt.Errorf("config file %s changed while it was being opened", path)
	}
	// Anyone who can write the config can set
	// block_private=false or swap the PSK, so a config
	// writable by group or others (mode bits or ACL grant)
	// is refused whether it was named explicitly or
	// auto-discovered.
	if fi.Mode().Perm()&0o022 != 0 || aclGrantsFile(f, 0o2) {
		problem := accessProblem("config file", path,
			fi.Mode().Perm(), 0o022, 0o2, f)
		f.Close()
		return nil, errors.New(problem)
	}
	id, idOK := identityOf(fi)
	// Migration rewrites the resolved target so a symlinked
	// config stays a symlink, but only when the resolved
	// path still names the file that was opened; a target
	// swapped in between is never rewritten.
	rewritePath := path
	noMigrate := !idOK
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		if rf, rfi, err := openRegularFile(resolved); err == nil {
			rf.Close()
			if rid, ok := identityOf(rfi); ok && rid.dev == id.dev && rid.ino == id.ino {
				rewritePath = resolved
			} else {
				noMigrate = true
			}
		} else {
			noMigrate = true
		}
	} else {
		noMigrate = true
	}
	// Pin the rewrite parent now: the migration rename
	// is bound to this directory inode, not to whatever
	// the parent pathname resolves to at rewrite time.
	var parentID *fileIdentity
	if pf, pfi, _, perr := openDirForCheck(
		filepath.Dir(rewritePath)); perr == nil {
		if pid, ok := identityOf(pfi); ok && pfi.IsDir() {
			parentID = &pid
		} else {
			noMigrate = true
		}
		pf.Close()
	} else {
		noMigrate = true
	}
	acl := readACLFile(f)
	b, err := io.ReadAll(io.LimitReader(f, configMaxBytes+1))
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	// Recheck mode and ACL on the opened file after the
	// read, and capture the ACL as it stands then: a
	// grant added during the read must not leave the
	// refusal, the PSK readability warning, or the
	// migration ACL based on stale values from before
	// the content was read.
	if fi2, serr := f.Stat(); serr != nil {
		f.Close()
		return nil, fmt.Errorf("config file %s: %w", path, serr)
	} else if fi2.Mode().Perm()&0o022 != 0 || aclGrantsFile(f, 0o2) {
		problem := accessProblem("config file", path,
			fi2.Mode().Perm(), 0o022, 0o2, f)
		f.Close()
		return nil, errors.New(problem)
	} else {
		fi = fi2
		if id2, ok := identityOf(fi2); ok &&
			id2.dev == id.dev && id2.ino == id.ino {
			id = id2
		}
		acl = readACLFile(f)
	}
	f.Close()
	if len(b) > configMaxBytes {
		return nil, fmt.Errorf("config file %s is too large", path)
	}
	// Invalid UTF-8 inside a string value decodes
	// lossily to U+FFFD, so the value read would not
	// be the value written: it is an invalid value,
	// fatal when effective and preserved byte for
	// byte when an environment override masks it, on
	// the same terms as any other invalid value
	// below. Invalid bytes outside a string are a
	// syntax error and fatal either way. The clients
	// are stricter and refuse a file that is not
	// valid UTF-8 as a whole.
	if err := checkConfigObjectShape(b); err != nil {
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	// Decode per key so one undecodable value does not fail
	// startup when the environment overrides that key. Unknown
	// keys and trailing data stay hard errors. A null value
	// counts as missing and migrates to the default.
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	if raw == nil {
		return nil, fmt.Errorf("config file %s: must be a JSON object", path)
	}
	var fc fileConfig
	errs := map[string]error{}
	fields := map[string]interface{}{
		"psk": &fc.PSK, "psk_file": &fc.PSKFile, "listen": &fc.Listen,
		"transport": &fc.Transport, "mux": &fc.Mux,
		"block_private": &fc.BlockPrivate, "log": &fc.Log,
		"stats_sec": &fc.StatsSec, "udp_cc": &fc.UDPCC,
		"udp_mbps": &fc.UDPMbps, "udp_global_mbps": &fc.UDPGlobalMbps,
	}
	for key, msg := range raw {
		dst, ok := fields[key]
		if !ok {
			return nil, fmt.Errorf("config file %s: unknown key %q", path, safeKeyName(key))
		}
		if string(msg) == "null" {
			continue
		}
		if err := json.Unmarshal(msg, dst); err != nil {
			errs[key] = err
		}
	}
	fc.pskFileRaw = raw["psk_file"]
	secretPresent := rawConfigSecretPresent(raw)
	if secretPresent &&
		(fi.Mode().Perm()&0o077 != 0 ||
			aclGrantsBytesFor(acl, 0o4, id.uid,
				uint32(os.Geteuid()))) {
		if fi.Mode().Perm()&0o077 != 0 {
			log.Printf("warn: config file %s contains a PSK and is group/world accessible (mode %o); chmod 600 it", path, fi.Mode().Perm())
		} else {
			log.Printf("warn: config file %s contains a PSK and is accessible through an ACL grant (mode %o); remove the ACL grant", path, fi.Mode().Perm())
		}
	}
	// Classify present values before defaults are filled in:
	// a present null counts as missing, and a present invalid
	// value is recorded so migration preserves it verbatim
	// and the caller can tell an overridden invalid value
	// from a valid one. Invalid values alone do not trigger
	// a rewrite; only missing keys do.
	invalid := map[string]bool{}
	for key, msg := range raw {
		if string(msg) == "null" {
			continue
		}
		if _, bad := errs[key]; bad || !fileValueValid(key, &fc) {
			invalid[key] = true
		}
	}
	// A psk_file string that decodes lossily names a
	// different path than the one written: invalid
	// when effective, and preserved byte for byte in
	// the raw form when an environment source
	// overrides it, like any other invalid value.
	if msg, present := raw["psk_file"]; present &&
		string(msg) != "null" && jsonStringLossy(msg) {
		invalid["psk_file"] = true
	}
	// Both PSK keys set is invalid as a pair even when each
	// value is well-formed alone.
	if fc.PSK != nil && fc.PSKFile != nil &&
		strings.TrimSpace(*fc.PSK) != "" && strings.TrimSpace(*fc.PSKFile) != "" {
		invalid["psk"] = true
		invalid["psk_file"] = true
	}
	missing := fc.fillMissingDefaults()
	hardlinked := id.nlink > 1
	return &loadedConfig{
		fc: &fc, path: rewritePath, mode: fullFileMode(fi.Mode()),
		missing: missing, errs: errs, invalid: invalid, raw: raw,
		pskSecretPresent: secretPresent,
		orig:             b, id: id, acl: acl, parentID: parentID,
		hardlinked: hardlinked,
		noMigrate:  noMigrate || hardlinked,
	}, nil
}

// checkConfigObjectShape rejects duplicate keys and trailing
// data. Duplicate keys are ambiguous about which value the
// operator meant, and a decoder that keeps the last one
// would let an appended block_private=false silently win
// over the value earlier in the file. The check recurses
// into nested values: a nested object is an invalid value
// for every key, but an environment override makes it
// inert and migration preserves it verbatim, so a
// duplicate inside it must not pass unseen either.
func checkConfigObjectShape(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	// Numbers stay in their written spelling here: a
	// literal outside float64 range is an invalid value
	// for its key, classified per key below, not a
	// shape error that stays fatal even when an
	// environment override masks the key. Token
	// decoding without UseNumber range-checks every
	// literal in the document, nested values included,
	// before that classification can run.
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("must be a JSON object")
	}
	if err := checkConfigObjectBody(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing data after JSON object")
		}
		return err
	}
	return nil
}

// configJSONMaxDepth bounds config JSON nesting at
// the standard decoder's own nesting limit: a masked
// invalid value nested past a smaller bound was fatal
// even under an environment override, while the
// decoder accepts it and migration preserves it
// verbatim.
const configJSONMaxDepth = 10000

// checkConfigObjectBody consumes one object body whose
// opening brace was already read, through its closing
// brace, rejecting duplicate keys at this level and in
// every nested value.
func checkConfigObjectBody(dec *json.Decoder, depth int) error {
	if depth > configJSONMaxDepth {
		return errors.New("JSON nested too deeply")
	}
	seen := map[string]bool{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := ktok.(string)
		if !ok {
			return errors.New("must be a JSON object")
		}
		if seen[key] {
			return fmt.Errorf("duplicate key %q", safeKeyName(key))
		}
		seen[key] = true
		if err := checkConfigValue(dec, depth+1); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// checkConfigValue consumes one JSON value, recursing
// into objects and arrays so no nested duplicate key
// hides inside an overridden invalid value.
func checkConfigValue(dec *json.Decoder, depth int) error {
	if depth > configJSONMaxDepth {
		return errors.New("JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		return checkConfigObjectBody(dec, depth)
	case '[':
		for dec.More() {
			if err := checkConfigValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return errors.New("must be a JSON object")
	}
}

// safeKeyName renders a config key name for an error
// or log line only when it is a known key. Any other
// spelling is redacted, however short or plain it
// looks: a secret split into short chunks in key
// position is still a secret, and echoing one chunk
// per error would reassemble it in the log.
func safeKeyName(key string) string {
	for _, known := range configKeys {
		if key == known {
			return key
		}
	}
	return "(redacted)"
}

const defaultConfigName = "specter-server.json"

// findDefaultConfig returns the default config beside the
// binary when it exists, else "". The working directory is
// deliberately not searched: a stray specter-server.json in
// whatever directory the server happens to start in must not
// silently shadow the operator's configuration (it could carry
// block_private=false or a different PSK). A config elsewhere
// requires an explicit -config.
func findDefaultConfig(searchDirs []string) string {
	for _, dir := range searchDirs {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, defaultConfigName)
		// Lstat, not Stat: a planted dangling symlink is
		// still a discovered config and must fail loudly in
		// the auto-discovery checks, not be silently skipped
		// as if no file existed.
		if _, err := os.Lstat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
			return p
		}
	}
	return ""
}

// resolvedExeDir is the directory of the resolved
// executable: a symlinked binary discovers its config
// beside the target, not beside whichever link launched
// it, so a link in a writable directory cannot redirect
// auto-discovery into that directory. When resolution
// fails and the executable path itself is a symlink,
// there is no directory to discover in: falling back
// to the link's directory would redirect discovery
// into exactly the directory the resolution exists to
// avoid, so the empty result is an error for the
// caller. A non-link executable whose path cannot be
// resolved (a deleted binary, an unsearchable
// ancestor) keeps its own directory, which names the
// same place through the path as written.
func resolvedExeDir(exe string) string {
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	} else if fi, lerr := os.Lstat(exe); lerr == nil &&
		fi.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	return filepath.Dir(exe)
}

func defaultConfigSearchDirs() []string {
	dirs, err := defaultConfigSearchDirsFrom(os.Executable())
	if err != nil {
		log.Fatal(err)
	}
	return dirs
}

// defaultConfigSearchDirsFrom is the beside-the-binary
// search directory for an executable lookup result. A
// failed lookup is an error, never a silent skip of the
// beside-the-binary config and never a fall back to the
// working directory.
func defaultConfigSearchDirsFrom(exe string,
	exeErr error) ([]string, error) {
	if exeErr != nil {
		return nil, fmt.Errorf(
			"cannot locate the executable for the default config: %w",
			exeErr)
	}
	if exe == "" {
		return nil, errors.New(
			"cannot locate the executable for the default config")
	}
	dir := resolvedExeDir(exe)
	if dir == "" {
		return nil, errors.New(
			"cannot resolve the executable symlink for the default config")
	}
	return []string{dir}, nil
}

// parseMbps parses a Mbit/s rate, rejecting NaN and infinities so
// pacing can never be silently disabled by a malformed value.
func parseMbps(s string, lo, hi float64) (float64, bool) {
	if !exactNumberSpelling(s, true) {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < lo || f > hi {
		return 0, false
	}
	return f, true
}

// parseConfig loads configuration for startup. An explicit
// -config path must exist; without one, specter-server.json
// beside the binary (never the working directory) is used when
// present and its use is logged. Environment variables
// override config file values.

// envNameCarriesHexSecret reports whether the suffix
// of an unknown SPECTER_* name carries hex material
// no setting name carries: a suffix that is itself
// one hex string, a long hex run anywhere inside
// it, or hex groups split by underscores totalling
// a credential chunk, as in a credential pasted
// after a setting word or split beside one. Such a
// name is not echoed into the warning.
func envNameCarriesHexSecret(suffix string) bool {
	run := 0
	hexOnly := len(suffix) > 0
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if ('0' <= c && c <= '9') ||
			('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F') {
			run++
			if run >= 12 {
				return true
			}
			continue
		}
		if c != '_' {
			hexOnly = false
		}
		run = 0
	}
	if hexOnly && strippedHexRun(suffix) >= 8 {
		return true
	}
	return hexSegmentTotal(suffix) >= 16
}

// unknownSpecterEnv names SPECTER_* variables no
// component reads, so a misspelled setting is visible
// instead of silently falling back to defaults. Names
// only: values may be credentials. Client variables are
// known because both may share one environment. A name
// carrying hex material is a credential pasted where
// a name belongs and is not echoed.
func unknownSpecterEnv(environ []string) []string {
	known := map[string]bool{}
	for _, name := range []string{
		"SPECTER_PSK", "SPECTER_PSK_FILE", "SPECTER_LISTEN",
		"SPECTER_TRANSPORT", "SPECTER_MUX",
		"SPECTER_BLOCK_PRIVATE", "SPECTER_LOG",
		"SPECTER_STATS_SEC", "SPECTER_UDP_CC",
		"SPECTER_UDP_MBPS", "SPECTER_UDP_GLOBAL_MBPS",
		"SPECTER_SERVER", "SPECTER_PORT",
		"SPECTER_SOCKS_LISTEN", "SPECTER_SOCKS_USER",
		"SPECTER_SOCKS_PASS", "SPECTER_STRICT_CONFIG",
	} {
		known[name] = true
	}
	var unknown []string
	seen := map[string]bool{}
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "SPECTER_") || known[name] ||
			seen[name] {
			continue
		}
		// The name is written to the log verbatim, so only
		// plain variable-name characters may pass: an
		// environment entry carrying newlines or terminal
		// escapes could otherwise forge log lines. The
		// list is also capped, so a flooded environment
		// cannot bury startup output.
		plain := len(name) > len("SPECTER_") &&
			len(name) <= 128
		for i := 0; plain && i < len(name); i++ {
			c := name[i]
			plain = c == '_' || ('A' <= c && c <= 'Z') ||
				('a' <= c && c <= 'z') ||
				('0' <= c && c <= '9')
		}
		if !plain {
			continue
		}
		if envNameCarriesHexSecret(
			name[len("SPECTER_"):]) {
			continue
		}
		seen[name] = true
		unknown = append(unknown, name)
		if len(unknown) >= 32 {
			break
		}
	}
	return unknown
}

func parseConfig(configPath string) config {
	for _, name := range unknownSpecterEnv(os.Environ()) {
		log.Printf("warn: unknown environment variable %s ignored", name)
	}
	c, err := parseConfigInternal(configPath, defaultConfigSearchDirs(), os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}
	return c
}

// checkTrustedPath validates a config or PSK file path,
// however it was named, and returns the resolved file's
// identity: the file must be regular, owned by root or
// the effective user, and not writable by group or
// others. Every ancestor directory of the link, of the
// target, and of every symlink traversed on the way must
// likewise be owned by root or the effective user and
// must not let others replace entries: checking only the
// immediate directory left a writable or foreign-owned
// ancestor free to rename the whole subtree and plant a
// file (block_private=false, a swapped PSK) the process
// then reads with its own privileges. Naming a path
// explicitly does not waive this: a service definition
// can point at a path another account planted. A sticky
// ancestor owned by root or the effective user still
// protects the entries below it from replacement by
// others.
// resolveCheckedSymlinks resolves path component by
// component, owner-checking every symlink encountered,
// including intermediate links inside a target directory
// and links in a chain. EvalSymlinks alone hides those:
// an attacker-owned intermediate link passes target
// checks while its owner can repoint it at will.
func resolveCheckedSymlinks(path string) (string, error) {
	resolved, _, err := resolveCheckedSymlinksParents(path)
	return resolved, err
}

// resolveCheckedSymlinksParents additionally returns the
// containing directory of every symlink traversed. The
// ancestors of the lexical path and of the final target
// do not cover those: a link inside a target directory
// can sit in a replaceable directory neither chain
// visits, and whoever can replace that link repoints the
// whole path.
func resolveCheckedSymlinksParents(path string) (string,
	[]string, error) {
	// A trailing slash, or a final dot component,
	// names a directory in kernel resolution: opening
	// a regular file through either fails, and the
	// component split below drops both spellings.
	if strings.HasSuffix(path, "/") ||
		strings.HasSuffix(path, "/.") {
		return "", nil, &os.PathError{Op: "open",
			Path: path, Err: syscall.ENOTDIR}
	}
	// The absolute form is built without cleaning: a
	// ".." after a symlink resolves against the link
	// target in the kernel, and lexical cleaning would
	// check a different directory than the one opened.
	abs := path
	if !filepath.IsAbs(abs) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", nil, err
		}
		abs = cwd + string(filepath.Separator) + path
	}
	euid := os.Geteuid()
	split := func(p string) []string {
		var parts []string
		for _, part := range strings.Split(p, string(filepath.Separator)) {
			if part != "" && part != "." {
				parts = append(parts, part)
			}
		}
		return parts
	}
	pending := split(abs)
	// dirRequired parallels pending: a component a
	// symlink target spelled with a trailing slash or
	// final dot must resolve to a directory, exactly
	// as kernel resolution of that target requires.
	dirRequired := make([]bool, len(pending))
	current := string(filepath.Separator)
	links := 0
	var linkParents []string
	for len(pending) > 0 {
		part := pending[0]
		requireDir := dirRequired[0]
		pending = pending[1:]
		dirRequired = dirRequired[1:]
		if part == ".." {
			current = filepath.Dir(current)
			continue
		}
		candidate := filepath.Join(current, part)
		lfi, err := os.Lstat(candidate)
		if err != nil {
			return "", nil, err
		}
		if lfi.Mode()&os.ModeSymlink == 0 {
			if requireDir && !lfi.IsDir() {
				return "", nil, &os.PathError{
					Op: "open", Path: path,
					Err: syscall.ENOTDIR}
			}
			current = candidate
			continue
		}
		lid, ok := identityOf(lfi)
		if !ok {
			return "", nil, fmt.Errorf("passes through symlink %s whose identity is unavailable", candidate)
		}
		if int(lid.uid) != 0 && int(lid.uid) != euid {
			return "", nil, fmt.Errorf("passes through symlink %s owned by uid %d, not root or uid %d", candidate, lid.uid, euid)
		}
		links++
		if links > 40 {
			return "", nil, errors.New("too many levels of symbolic links")
		}
		linkParents = append(linkParents, current)
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", nil, err
		}
		if filepath.IsAbs(target) {
			current = string(filepath.Separator)
		}
		expanded := split(target)
		expandedRequired := make([]bool, len(expanded))
		if len(expanded) > 0 &&
			(requireDir ||
				strings.HasSuffix(target, "/") ||
				strings.HasSuffix(target, "/.")) {
			expandedRequired[len(expanded)-1] = true
		}
		pending = append(expanded, pending...)
		dirRequired = append(expandedRequired,
			dirRequired...)
	}
	return current, linkParents, nil
}

func checkAutoConfig(path string) (fileIdentity, error) {
	return checkTrustedPath(path, "config file")
}

// lexicalDir returns the directory part of path without
// cleaning it: filepath.Dir cleans away a ".." after a
// symlink, naming a different directory than the kernel
// resolves the path through.
func lexicalDir(path string) string {
	i := strings.LastIndex(path, string(filepath.Separator))
	if i < 0 {
		return "."
	}
	if i == 0 {
		return string(filepath.Separator)
	}
	return path[:i]
}

// ancestorPrefixes returns every ancestor directory of
// dir as a pathname prefix, built without lexical
// cleaning: a ".." after a symlink names the link
// target's parent in the kernel, and cleaning the path
// first would check a different directory than the one
// the file was reached through.
func ancestorPrefixes(dir string) ([]string, error) {
	abs := dir
	if !filepath.IsAbs(abs) {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		abs = cwd + string(filepath.Separator) + dir
	}
	sep := string(filepath.Separator)
	prefixes := []string{sep}
	cur := ""
	for _, part := range strings.Split(abs, sep) {
		if part == "" {
			continue
		}
		cur += sep + part
		prefixes = append(prefixes, cur)
	}
	return prefixes, nil
}

func checkTrustedPath(path, what string) (fileIdentity, error) {
	resolved, linkParents, err :=
		resolveCheckedSymlinksParents(path)
	if err != nil {
		return fileIdentity{}, fmt.Errorf("%s %s: %w", what, path, err)
	}
	euid := os.Geteuid()
	// Ancestors are judged before the file is opened
	// for reading: a file planted under a replaceable
	// or foreign-owned directory must be refused on
	// that ground, without opening whatever the path
	// currently names.
	starts := append([]string{lexicalDir(path),
		lexicalDir(resolved)}, linkParents...)
	// The last prefix of each start is that start's
	// immediate directory: the file's parent, the
	// resolved target's parent, or a traversed link's
	// parent. A directory that is an immediate parent
	// on one chain and only an ancestor on another is
	// judged as a parent, the stricter verdict, so the
	// parent marks are collected before any directory
	// is judged.
	type dirCheck struct {
		dir    string
		parent bool
	}
	var checks []dirCheck
	seenDirs := map[string]int{}
	for _, start := range starts {
		prefixes, err := ancestorPrefixes(start)
		if err != nil {
			return fileIdentity{}, fmt.Errorf("%s %s: %w", what, path, err)
		}
		for i, dir := range prefixes {
			parent := i == len(prefixes)-1
			if at, seen := seenDirs[dir]; seen {
				if parent {
					checks[at].parent = true
				}
				continue
			}
			seenDirs[dir] = len(checks)
			checks = append(checks,
				dirCheck{dir, parent})
		}
	}
	for _, check := range checks {
		dir := check.dir
		{
			// Owner and writable verdicts come from
			// the same opened directory inode.
			dfi, verdict := checkDirVerdict(dir,
				check.parent)
			if dfi == nil {
				return fileIdentity{}, fmt.Errorf("%s %s sits under directory %s that cannot be checked", what, path, dir)
			}
			did, ok := identityOf(dfi)
			if !ok {
				return fileIdentity{}, fmt.Errorf("%s %s sits under directory %s whose identity is unavailable", what, path, dir)
			}
			if int(did.uid) != 0 && int(did.uid) != euid {
				return fileIdentity{}, fmt.Errorf("%s %s sits under directory %s owned by uid %d, not root or uid %d", what, path, dir, did.uid, euid)
			}
			switch verdict {
			case aclNoGrant:
			case aclUnverifiableFS:
				return fileIdentity{}, fmt.Errorf("%s %s sits under directory %s on a filesystem whose ACLs cannot be verified; move the file and its parent directory to a filesystem with POSIX ACLs or mode-only semantics, under ancestors on such a filesystem or on overlayfs", what, path, dir)
			case aclNFS4Present:
				return fileIdentity{}, fmt.Errorf("%s %s sits under directory %s carrying an NFSv4 ACL that cannot be verified; remove the NFSv4 ACL or move the file", what, path, dir)
			case aclUnreadable:
				return fileIdentity{}, fmt.Errorf("%s %s sits under directory %s whose ACL cannot be read; repair or remove the ACL, or move the file", what, path, dir)
			default:
				return fileIdentity{}, fmt.Errorf("%s %s sits under group/world-writable directory %s", what, path, dir)
			}
		}
	}
	// Owner, type, and mode are judged on a path
	// descriptor, which names the inode without
	// opening its content: a foreign-owned or
	// non-regular file is refused before any readable
	// open. The ACL record needs a readable descriptor,
	// so that open comes last, after the ancestors,
	// owner, and mode have passed, and must name the
	// same inode the path descriptor judged.
	pfd, err := unix.Open(resolved,
		unix.O_PATH|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return fileIdentity{}, fmt.Errorf("%s %s: %w", what, path, err)
	}
	pf := os.NewFile(uintptr(pfd), resolved)
	pfi, err := pf.Stat()
	pf.Close()
	if err != nil {
		return fileIdentity{}, fmt.Errorf("%s %s: %w", what, path, err)
	}
	if !pfi.Mode().IsRegular() {
		return fileIdentity{}, fmt.Errorf("%s %s: %s is not a regular file", what, path, resolved)
	}
	pid, idOK := identityOf(pfi)
	if !idOK {
		return fileIdentity{}, fmt.Errorf("%s %s identity unavailable", what, path)
	}
	if int(pid.uid) != 0 && int(pid.uid) != euid {
		return fileIdentity{}, fmt.Errorf("%s %s is owned by uid %d, not root or uid %d", what, path, pid.uid, euid)
	}
	if pfi.Mode().Perm()&0o022 != 0 {
		// The mode branch of accessProblem needs no
		// descriptor, so a writable file is refused
		// without opening it either.
		return fileIdentity{}, errors.New(accessProblem(
			what, path, pfi.Mode().Perm(), 0o022, 0o2, nil))
	}
	rf, fi, err := openRegularFile(resolved)
	if err != nil {
		return fileIdentity{}, fmt.Errorf("%s %s: %w", what, path, err)
	}
	defer rf.Close()
	id, idOK := identityOf(fi)
	if !idOK || id.dev != pid.dev || id.ino != pid.ino ||
		id.uid != pid.uid {
		return fileIdentity{}, fmt.Errorf("%s %s changed while it was being opened", what, path)
	}
	if aclGrantsFile(rf, 0o2) {
		return fileIdentity{}, errors.New(accessProblem(
			what, path, fi.Mode().Perm(), 0o022, 0o2, rf))
	}
	return id, nil
}

func parseConfigInternal(configPath string, searchDirs []string, getenv func(string) (string, bool)) (config, error) {
	var c config
	// A whitespace-only -config is an operator error,
	// not an unset flag: trimming it to empty would
	// silently fall back to auto-discovery.
	if configPath != "" && strings.TrimSpace(configPath) == "" {
		return c, errors.New("-config path is whitespace only")
	}
	path := configPath
	autoConfig := false
	if path == "" {
		path = findDefaultConfig(searchDirs)
		autoConfig = path != ""
	}
	if path != "" && secretShapedPath(path) {
		// Refused before any log or error can echo
		// it: a credential pasted as the config path
		// must not stand in plain text in either.
		if autoConfig {
			return c, errors.New("auto-discovered config path is secret-shaped (redacted)")
		}
		return c, errors.New("-config path is secret-shaped (redacted); name a file, not the credential")
	}
	if autoConfig {
		// An auto-discovered config is never silent.
		log.Printf("warn: using auto-discovered config file %s (pass -config to choose explicitly)", path)
	}
	if path != "" {
		// Anyone who can write the config could set
		// block_private=false or swap the PSK, and a
		// planted file read with this process's
		// privileges is the same risk whether it was
		// auto-discovered or named explicitly: the
		// file (or a symlink target) must be owned by
		// root or this process, writable by neither
		// group nor others by mode or ACL, and sit in
		// directories others cannot replace entries in.
		if _, err := checkTrustedPath(path, "config file"); err != nil {
			return c, err
		}
	}
	var fc *fileConfig
	var loaded *loadedConfig
	configDir := ""
	if path != "" {
		lc, err := loadFileConfig(path)
		if err != nil {
			return c, err
		}
		loaded = lc
		fc = lc.fc
		{
			// Re-validate after the load and require the
			// same file identity: a symlink or ancestor
			// swapped between the first check and the open
			// must not substitute a config the checks never
			// saw.
			id, err := checkTrustedPath(path, "config file")
			if err != nil {
				return c, err
			}
			if id.dev != lc.id.dev || id.ino != lc.id.ino ||
				id.uid != lc.id.uid {
				return c, fmt.Errorf("config file %s changed while it was being read", path)
			}
		}
		if autoConfig && lc.pskSecretPresent {
			// A placeholder PSK is not a secret
			// standing in the file, so it does not
			// trigger the readability refusal; it is
			// judged as an invalid value instead,
			// fatal when effective and inert under
			// an environment PSK source.
			// Fresh mode and ACL, not the values captured
			// at load: a chmod since then must not leave
			// the refusal based on stale bits. Both reads
			// are bound to the loaded file's identity; a
			// pathname swapped since the load fails
			// closed instead of validating the
			// replacement's clean bits against the PSK
			// actually read.
			pf, fi, err := openRegularFile(path)
			if err != nil {
				return c, fmt.Errorf("config file %s changed while it was being read", path)
			}
			id, ok := identityOf(fi)
			mode := fi.Mode().Perm()
			grants := aclGrantsFile(pf, 0o4)
			problem := ""
			if mode&0o077 != 0 || grants {
				problem = accessProblem("config file",
					path, mode, 0o077, 0o4, pf)
			}
			pf.Close()
			if !ok || id.dev != lc.id.dev ||
				id.ino != lc.id.ino || id.uid != lc.id.uid {
				return c, fmt.Errorf("config file %s changed while it was being read", path)
			}
			if problem != "" {
				return c, fmt.Errorf("%s (contains a PSK and was auto-discovered)", problem)
			}
		}
		// The lexical directory, uncleaned: a relative
		// psk_file joined onto it resolves through the
		// same symlink and ".." components the kernel
		// resolved the config path through.
		configDir = lexicalDir(path)
	}
	// An environment variable set to an empty value is an
	// error, never a silent fallback to the config file: an
	// empty SPECTER_BLOCK_PRIVATE must not resurrect a file's
	// block_private=false.
	for _, name := range []string{
		"SPECTER_PSK", "SPECTER_PSK_FILE", "CREDENTIALS_DIRECTORY",
		"SPECTER_LISTEN", "SPECTER_TRANSPORT", "SPECTER_MUX",
		"SPECTER_BLOCK_PRIVATE", "SPECTER_LOG", "SPECTER_STATS_SEC",
		"SPECTER_UDP_CC", "SPECTER_UDP_MBPS", "SPECTER_UDP_GLOBAL_MBPS",
	} {
		if v, ok := getenv(name); ok && strings.TrimSpace(v) == "" {
			return c, fmt.Errorf("%s is set but empty", name)
		}
	}
	// An invalid config value is fatal only when it would be
	// effective. When the environment overrides that key, the
	// file value is inert for this start, the override is
	// logged, and migration preserves the original value
	// verbatim: it must never be rewritten as a default or a
	// zero value that a later start without the override
	// would then apply.
	if loaded != nil {
		keyEnv := map[string]string{
			"listen": "SPECTER_LISTEN", "transport": "SPECTER_TRANSPORT",
			"mux": "SPECTER_MUX", "block_private": "SPECTER_BLOCK_PRIVATE",
			"log": "SPECTER_LOG", "stats_sec": "SPECTER_STATS_SEC",
			"udp_cc": "SPECTER_UDP_CC", "udp_mbps": "SPECTER_UDP_MBPS",
			"udp_global_mbps": "SPECTER_UDP_GLOBAL_MBPS",
		}
		envPSKSource := false
		for _, name := range []string{"SPECTER_PSK", "SPECTER_PSK_FILE", "CREDENTIALS_DIRECTORY"} {
			if v, ok := getenv(name); ok && strings.TrimSpace(v) != "" {
				envPSKSource = true
			}
		}
		for _, key := range configKeys {
			if !loaded.invalid[key] {
				continue
			}
			overridden := envPSKSource
			if key != "psk" && key != "psk_file" {
				v, ok := getenv(keyEnv[key])
				overridden = ok && strings.TrimSpace(v) != ""
			}
			if overridden {
				log.Printf("warn: config file %s: key %q has an invalid value overridden by the environment; the file value is preserved unchanged", path, key)
				continue
			}
			if derr, bad := loaded.errs[key]; bad {
				return c, fmt.Errorf("config file %s: key %q: %w", path, key, derr)
			}
			return c, fmt.Errorf("config file %s: key %q has an invalid value", path, key)
		}
		// An environment PSK source overriding a file PSK is
		// logged even when the file value is well-formed, so
		// the file credential is never dropped silently.
		if envPSKSource && fc != nil &&
			(loaded.pskSecretPresent ||
				(fc.PSKFile != nil && strings.TrimSpace(*fc.PSKFile) != "")) &&
			!loaded.invalid["psk"] && !loaded.invalid["psk_file"] {
			log.Printf("warn: config file %s: psk/psk_file overridden by the environment PSK source", path)
		}
	}
	psks, err := loadPSKs(getenv, fc, configDir, autoConfig)
	if err != nil {
		return c, err
	}
	c.psks = psks

	// pickString returns the environment value when set, else the
	// config value, else the default, with a label naming the
	// source for error messages.
	// Enum values are taken exactly as written, padding
	// included, from either source: trimming here would
	// apply a spelling the operator did not write, and
	// a padded value must fail the caller's switch
	// instead. Presence, not non-emptiness after
	// trimming, decides the source; an empty or
	// whitespace-only environment value already failed
	// above, and an empty file value is invalid there.
	pickString := func(envName, key string, fileVal *string, def string) (string, string) {
		if v, ok := getenv(envName); ok {
			return v, envName
		}
		if fc != nil && fileVal != nil {
			return *fileVal, "config " + key
		}
		return def, "config " + key
	}
	pickOnOff := func(envName string, fileVal *onOff, def bool) (bool, error) {
		switch v := envLower(getenv, envName); v {
		case "on":
			return true, nil
		case "off":
			return false, nil
		case "":
		default:
			return false, fmt.Errorf("%s must be on or off", envName)
		}
		if fc != nil && fileVal != nil {
			return bool(*fileVal), nil
		}
		return def, nil
	}

	// The listen address is taken exactly as written,
	// padding included: trimming it here would bind an
	// address spelled differently from the one the
	// operator configured, and a padded value must fail
	// instead. An empty environment value already failed
	// above; an invalid file value already failed unless
	// the environment overrides it.
	var listenLabel string
	if v, ok := getenv("SPECTER_LISTEN"); ok {
		c.listen, listenLabel = v, "SPECTER_LISTEN"
	} else if fc != nil && fc.Listen != nil {
		c.listen, listenLabel = *fc.Listen, "config listen"
	} else {
		c.listen, listenLabel = ":43117", "config listen"
	}
	hostAddr, port, listenOK := parseListenAddr(c.listen)
	if !listenOK {
		return c, fmt.Errorf("%s must be an IP literal or empty host with a decimal port 1-65535", listenLabel)
	}
	listenPort = port
	listenIP = hostAddr
	transport, transportLabel := pickString("SPECTER_TRANSPORT", "transport", fileString(fc, func(f *fileConfig) *string { return f.Transport }), "both")
	switch t := strings.ToLower(transport); t {
	case "both", "tcp", "udp":
		c.transport = t
	default:
		return c, fmt.Errorf("%s must be tcp, udp, or both", transportLabel)
	}
	var muxVal, blockVal *onOff
	if fc != nil {
		muxVal, blockVal = fc.Mux, fc.BlockPrivate
	}
	if c.muxOn, err = pickOnOff("SPECTER_MUX", muxVal, true); err != nil {
		return c, err
	}
	logVal, logLabel := pickString("SPECTER_LOG", "log", fileString(fc, func(f *fileConfig) *string { return f.Log }), "warn")
	lvl, ok := parseLogLevel(logVal)
	if !ok {
		return c, fmt.Errorf("%s must be error, warn, info, or debug", logLabel)
	}
	c.logLevel = lvl
	c.statsEvery = 300 * time.Second
	if s := envVal(getenv, "SPECTER_STATS_SEC"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || !exactNumberSpelling(s, false) || n < 5 || n > 86400 {
			return c, errors.New("SPECTER_STATS_SEC must be an integer 5-86400")
		}
		c.statsEvery = time.Duration(n) * time.Second
	} else if fc != nil && fc.StatsSec != nil {
		n := int(*fc.StatsSec)
		if n < 5 || n > 86400 {
			return c, errors.New("config stats_sec must be an integer 5-86400")
		}
		c.statsEvery = time.Duration(n) * time.Second
	}
	c.udpMbps = 400
	if s := envVal(getenv, "SPECTER_UDP_MBPS"); s != "" {
		f, ok := parseMbps(s, 1, 10000)
		if !ok {
			return c, errors.New("SPECTER_UDP_MBPS must be a number 1-10000 (Mbit/s)")
		}
		c.udpMbps = f
	} else if fc != nil && fc.UDPMbps != nil {
		f := float64(*fc.UDPMbps)
		if math.IsNaN(f) || math.IsInf(f, 0) || f < 1 || f > 10000 {
			return c, errors.New("config udp_mbps must be a number 1-10000 (Mbit/s)")
		}
		c.udpMbps = f
	}
	c.udpGlobalMbps = 1600
	if s := envVal(getenv, "SPECTER_UDP_GLOBAL_MBPS"); s != "" {
		f, ok := parseMbps(s, 0, 100000)
		if !ok {
			return c, errors.New("SPECTER_UDP_GLOBAL_MBPS must be a number 0-100000 (Mbit/s, 0=off)")
		}
		c.udpGlobalMbps = f
	} else if fc != nil && fc.UDPGlobalMbps != nil {
		f := float64(*fc.UDPGlobalMbps)
		if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 100000 {
			return c, errors.New("config udp_global_mbps must be a number 0-100000 (Mbit/s, 0=off)")
		}
		c.udpGlobalMbps = f
	}
	ccVal, ccLabel := pickString("SPECTER_UDP_CC", "udp_cc", fileString(fc, func(f *fileConfig) *string { return f.UDPCC }), "delay")
	switch cc := strings.ToLower(ccVal); cc {
	case "delay":
		c.udpCCDelay = true
	case "aimd":
		c.udpCCDelay = false
	default:
		return c, fmt.Errorf("%s must be delay or aimd", ccLabel)
	}
	if c.blockPrivate, err = pickOnOff("SPECTER_BLOCK_PRIVATE", blockVal, true); err != nil {
		return c, err
	}
	loaded.migrate()
	return c, nil
}

func fileString(fc *fileConfig, get func(*fileConfig) *string) *string {
	if fc == nil {
		return nil
	}
	return get(fc)
}

// ---- rate limiting ----

type bucket struct {
	tokens float64
	last   time.Time
}

type bucketMap struct {
	mu        sync.Mutex
	m         map[string]*bucket
	overflow  *bucket
	burst     float64
	refill    float64
	cap       int
	lastSweep time.Time
}

func newBucketMap(burst, refill float64, cap int) *bucketMap {
	return &bucketMap{m: map[string]*bucket{}, burst: burst, refill: refill, cap: cap}
}

func (bm *bucketMap) allow(key string) bool {
	now := time.Now()
	bm.mu.Lock()
	defer bm.mu.Unlock()
	b, ok := bm.m[key]
	if !ok {
		if len(bm.m) >= bm.cap {
			bm.evictFull(now)
		}
		if len(bm.m) >= bm.cap {
			// Overflow keys share one bucket until a sweep frees a
			// slot, so key flooding cannot reset a victim's bucket.
			if bm.overflow == nil {
				bm.overflow = &bucket{tokens: bm.burst, last: now}
			}
			b = bm.overflow
		} else {
			b = &bucket{tokens: bm.burst, last: now}
			bm.m[key] = b
		}
	}
	b.tokens += now.Sub(b.last).Seconds() * bm.refill
	if b.tokens > bm.burst {
		b.tokens = bm.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evictFull frees slots held by buckets that have refilled to full.
// A full bucket is indistinguishable from a fresh one, so evicting it
// resets nothing; a bucket still below full is never evicted, so key
// flooding cannot reset a victim's allowance. Every full bucket found
// in the scan is evicted, not just enough to admit one key: freeing a
// single slot per rate-limited sweep would leave a burst of legitimate
// new keys sharing the overflow bucket long after idle slots exist.
// The scan examines at most 1024 entries and runs at most once per
// 50ms, so full buckets beyond the scan bound survive to a later
// sweep and a flood of new keys cannot turn it into a hot loop.
// Caller holds bm.mu.
func (bm *bucketMap) evictFull(now time.Time) {
	if now.Sub(bm.lastSweep) < 50*time.Millisecond {
		return
	}
	bm.lastSweep = now
	scanned := 0
	for key, b := range bm.m {
		scanned++
		if scanned > 1024 {
			return
		}
		if b.tokens+now.Sub(b.last).Seconds()*bm.refill >= bm.burst {
			delete(bm.m, key)
		}
	}
}

// refund returns one token to a key's bucket, capped
// at the burst. It settles a charge whose work never
// happened, such as the per-address half of a dial
// charge whose global half was refused.
func (bm *bucketMap) refund(key string) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if b, ok := bm.m[key]; ok && b.tokens < bm.burst {
		b.tokens++
	}
}

var handshakeBuckets = newBucketMap(240, 80, 10000)
var dialBuckets = newBucketMap(300, 60, 10000)
var dialGlobalBucket = newBucketMap(1500, 300, 1)
var resendBuckets = newBucketMap(20, 5, 10000)

// Session datagrams are routed by a plaintext session
// id, so a sender that knows or guesses one can aim
// unauthenticated datagrams at a session inbox. The
// per-source bucket bounds queue admission before any
// session work, sized above the packet rate the
// configured per-session ceiling implies at full-size
// datagrams; the non-peer bucket bounds datagrams from
// an address other than the session peer, which in
// legitimate use are migration triggers and responses,
// a handful per candidate window.
var sessionPacketBuckets = newBucketMap(16384, 65536, 10000)
var nonPeerBuckets = newBucketMap(64, 32, 10000)

func ipKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		b := ip.As16()
		return hex.EncodeToString(b[:8]) + "/64"
	}
	return ip.String()
}

func remoteIP(addr net.Addr) netip.Addr {
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

// ---- global budgets ----

var globalStreams atomic.Int64
var globalQueued atomic.Int64
var globalTargets atomic.Int64
var globalDials atomic.Int64

// Queued-byte caps bound actual queue memory per trunk, per
// client address, and globally. Admission reservations partition
// the same totals by direction before any promise is made:
// inbound windows (pending reservations, pre-SYNACK parked data,
// and SYNACK/WIN credit) plus outbound queue reservations never
// exceed the trunk, address, or global budget, so a promised
// window cannot fail later on enqueue. The trunk inbound budget
// holds the minimum window for every stream slot
// (256 x 64KiB = 16MiB); fair-share initial windows and idle
// reclaim keep a few greedy streams from taking it all.
const (
	perTrunkQueuedCap = 18 << 20
	perIPQueuedCap    = 24 << 20
	autotuneWinBudget = 16 << 20 // per-trunk inbound window budget
	trunkOutBudget    = 2 << 20  // per-trunk outbound queue budget
	ipWinBudget       = 16 << 20
	ipOutBudget       = 8 << 20
	globalWinBudget   = 48 << 20
	globalOutBudget   = 16 << 20
	minInitialWin     = 64 << 10
	minOutReserve     = 8 << 10
	// admissionReserveSlots is future-minimum headroom that
	// initial top-ups and autotune may not consume. Without it
	// the first sixteen 1MiB windows filled the trunk budget
	// and the seventeenth SYN failed although its 64KiB
	// minimum is the admission unit the budget was sized for.
	admissionReserveSlots = 32
)

// Admission reservations: promised inbound credit and outbound
// queue space, charged at SYN time (minimum), topped up to a
// fair share at publication, grown by autotune only against
// remaining budget, and released on stream/pending teardown.
// admissionMu serializes reserve/release/migration-transfer so
// trunk, address, and global counters move atomically. Each
// stream/pending owns one reservation token; the token is the
// single release owner, so kill, drop, reclaim, and autotune
// paths cannot double-release or steal another stream's budget.
var admissionMu sync.Mutex
var globalWinReserved atomic.Int64
var globalOutReserved atomic.Int64
var globalActiveReservations int64             // guarded by admissionMu
var admissionTrunks = map[*muxTrunk]struct{}{} // guarded by admissionMu

// queuedOwner is the accounting identity charged for queued bytes:
// the owning trunk and its client address at queue creation.
type queuedOwner struct {
	trunk *atomic.Int64
	ip    *atomic.Int64
}

var ipQueuedMu sync.Mutex
var ipQueuedMap = map[string]*ipQueuedEntry{}

type ipQueuedEntry struct {
	bytes atomic.Int64
	refs  int
	// Admission reservations for this address, guarded by
	// admissionMu.
	winReserved        int64
	outReserved        int64
	activeReservations int64
	// trunks is the same-address reclaim candidate set,
	// guarded by admissionMu. Keeping it per address avoids
	// scanning every admission trunk under the lock on a
	// failed SYN and keeps reclaim within one tenant.
	trunks map[*muxTrunk]struct{}
}

// acquireIPEntry returns the shared per-address accounting entry,
// creating it on first use. Each acquire pairs with releaseIPQueued.
func acquireIPEntry(ip netip.Addr) *ipQueuedEntry {
	if !ip.IsValid() {
		return nil
	}
	key := ipKey(ip)
	ipQueuedMu.Lock()
	defer ipQueuedMu.Unlock()
	e := ipQueuedMap[key]
	if e == nil {
		e = &ipQueuedEntry{}
		ipQueuedMap[key] = e
	}
	e.refs++
	return e
}

// acquireIPQueued returns the shared queued counter for an address.
func acquireIPQueued(ip netip.Addr) *atomic.Int64 {
	if e := acquireIPEntry(ip); e != nil {
		return &e.bytes
	}
	return nil
}

func ipEntryEmpty(e *ipQueuedEntry) bool {
	// TryLock: sweep runs from queue release paths holding a
	// queue mutex, while migration holds admissionMu and then
	// takes queue mutexes. Blocking here would deadlock the
	// two; a busy admission lock just defers the sweep.
	if !admissionMu.TryLock() {
		return false
	}
	defer admissionMu.Unlock()
	return e.bytes.Load() <= 0 && e.winReserved <= 0 && e.outReserved <= 0
}

func releaseIPQueued(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	key := ipKey(ip)
	ipQueuedMu.Lock()
	e := ipQueuedMap[key]
	if e != nil && e.refs > 0 {
		e.refs--
	}
	refs := 0
	if e != nil {
		refs = e.refs
	}
	ipQueuedMu.Unlock()
	if e != nil && refs <= 0 && ipEntryEmpty(e) {
		ipQueuedMu.Lock()
		if ipQueuedMap[key] == e && e.refs <= 0 {
			delete(ipQueuedMap, key)
		}
		ipQueuedMu.Unlock()
	}
}

// sweepIPQueued drops entries whose last reference, last queued
// byte, and last reservation are all gone. releaseIPQueued alone
// leaks the entry when queues still hold bytes at release time:
// the bytes drain later through releaseQueued, which never
// revisited the map.
func sweepIPQueued() {
	ipQueuedMu.Lock()
	var dead []string
	for key, e := range ipQueuedMap {
		if e.refs <= 0 {
			dead = append(dead, key)
		}
	}
	ipQueuedMu.Unlock()
	for _, key := range dead {
		ipQueuedMu.Lock()
		e := ipQueuedMap[key]
		ipQueuedMu.Unlock()
		if e != nil && ipEntryEmpty(e) {
			ipQueuedMu.Lock()
			if ipQueuedMap[key] == e && e.refs <= 0 {
				delete(ipQueuedMap, key)
			}
			ipQueuedMu.Unlock()
		}
	}
}

func reserveQueued(owner *queuedOwner, n int) bool {
	if owner != nil && owner.trunk != nil &&
		owner.trunk.Add(int64(n)) > perTrunkQueuedCap {
		owner.trunk.Add(-int64(n))
		statInc("trunk_queued_cap_drop")
		return false
	}
	if owner != nil && owner.ip != nil &&
		owner.ip.Add(int64(n)) > perIPQueuedCap {
		owner.ip.Add(-int64(n))
		if owner.trunk != nil {
			owner.trunk.Add(-int64(n))
		}
		statInc("ip_queued_cap_drop")
		return false
	}
	if globalQueued.Add(int64(n)) > globalQueuedCap {
		globalQueued.Add(-int64(n))
		if owner != nil {
			if owner.trunk != nil {
				owner.trunk.Add(-int64(n))
			}
			if owner.ip != nil {
				owner.ip.Add(-int64(n))
			}
		}
		statInc("global_queued_cap_drop")
		return false
	}
	return true
}

func releaseQueued(owner *queuedOwner, n int) {
	if n <= 0 {
		return
	}
	globalQueued.Add(-int64(n))
	if owner != nil {
		if owner.trunk != nil {
			owner.trunk.Add(-int64(n))
		}
		if owner.ip != nil && owner.ip.Add(-int64(n)) <= 0 {
			sweepIPQueued()
		}
	}
}

// admissionHeadroom is the future-minimum reserve at one
// scope. Trunk headroom shrinks only when fewer stream slots
// than the reserve remain; address/global scopes always keep
// room for the next minimum admissions.
func admissionHeadroom(trunkDemand int64) (win, out int64) {
	slots := int64(admissionReserveSlots)
	if trunkDemand >= 0 {
		if remain := int64(muxMaxStreams) - trunkDemand; remain < slots {
			slots = remain
		}
		if slots < 0 {
			slots = 0
		}
	}
	return slots * minInitialWin, slots * minOutReserve
}

// accountingEntryLocked is the address entry releases must
// decrement: the live entry, or the retired one after trunk
// kill cleared ipEntry. Caller holds admissionMu.
func (t *muxTrunk) accountingEntryLocked() *ipQueuedEntry {
	if t.ipEntry != nil {
		return t.ipEntry
	}
	return t.retiredIPEntry
}

// reserveAdmissionLocked charges promised inbound window and
// outbound queue space against trunk, address, and global
// budgets atomically. Caller holds admissionMu, which also
// guards t.ipEntry: migration swaps it under the same lock, so
// a reserve always charges exactly one address. Growth
// (initial top-up/autotune/outbound regrow) may not consume
// the future-minimum headroom; minimum admission may.
func (t *muxTrunk) reserveAdmissionLocked(win, out int64) bool {
	return t.reserveAdmissionModeLocked(win, out, false)
}

func (t *muxTrunk) reserveAdmissionModeLocked(win, out int64, growth bool) bool {
	if win < 0 || out < 0 {
		return false
	}
	if win == 0 && out == 0 {
		return true
	}
	if t.ipAccountingClosed {
		return false
	}
	winCap, outCap := int64(autotuneWinBudget), int64(trunkOutBudget)
	ipWinCap, ipOutCap := int64(ipWinBudget), int64(ipOutBudget)
	globalWinCap, globalOutCap := int64(globalWinBudget), int64(globalOutBudget)
	if growth {
		hWin, hOut := admissionHeadroom(t.reservationCount.Load())
		winCap -= hWin
		outCap -= hOut
		hWin, hOut = admissionHeadroom(-1)
		ipWinCap -= hWin
		ipOutCap -= hOut
		globalWinCap -= hWin
		globalOutCap -= hOut
	}
	// Each dimension is checked only when it is being charged.
	// Minimum admissions legitimately consume the growth
	// headroom in one dimension; checking the uncharged
	// dimension against its growth cap then vetoes growth in
	// the other dimension even when that budget has room, so
	// outbound fill blocked inbound admission and vice versa.
	if win > 0 && (t.grantedWin.Load()+win > winCap ||
		globalWinReserved.Load()+win > globalWinCap) {
		return false
	}
	if out > 0 && (t.outReserved.Load()+out > outCap ||
		globalOutReserved.Load()+out > globalOutCap) {
		return false
	}
	if e := t.ipEntry; e != nil &&
		((win > 0 && e.winReserved+win > ipWinCap) ||
			(out > 0 && e.outReserved+out > ipOutCap)) {
		return false
	}
	t.grantedWin.Add(win)
	t.outReserved.Add(out)
	globalWinReserved.Add(win)
	globalOutReserved.Add(out)
	if e := t.ipEntry; e != nil {
		e.winReserved += win
		e.outReserved += out
	}
	admissionTrunks[t] = struct{}{}
	return true
}

// reserveAdmission is the only path that creates a promise:
// pending minimums, publication top-ups, and autotune growth
// all reserve here first, so no SYNACK/WIN credit or outbound
// queue cap can exceed any budget.
func (t *muxTrunk) reserveAdmission(win, out int64) bool {
	admissionMu.Lock()
	defer admissionMu.Unlock()
	return t.reserveAdmissionLocked(win, out)
}

func (t *muxTrunk) reserveAdmissionGrowth(win, out int64) bool {
	admissionMu.Lock()
	defer admissionMu.Unlock()
	return t.reserveAdmissionModeLocked(win, out, true)
}

// releaseAdmissionLocked returns a reservation. Caller holds
// admissionMu. Counters clamp at zero so a stray release
// cannot mint budget; token-owned reservations additionally
// release exactly once (see admissionReservation).
func (t *muxTrunk) releaseAdmissionLocked(win, out int64) {
	clampSub := func(c *atomic.Int64, n int64) {
		for n > 0 {
			v := c.Load()
			if v <= 0 {
				return
			}
			d := n
			if d > v {
				d = v
			}
			if c.CompareAndSwap(v, v-d) {
				return
			}
		}
	}
	clampSub(&t.grantedWin, win)
	clampSub(&t.outReserved, out)
	clampSub(&globalWinReserved, win)
	clampSub(&globalOutReserved, out)
	if e := t.accountingEntryLocked(); e != nil {
		e.winReserved -= win
		if e.winReserved < 0 {
			e.winReserved = 0
		}
		e.outReserved -= out
		if e.outReserved < 0 {
			e.outReserved = 0
		}
	}
	if t.grantedWin.Load() <= 0 && t.outReserved.Load() <= 0 &&
		t.reservationCount.Load() <= 0 {
		delete(admissionTrunks, t)
	}
}

func (t *muxTrunk) releaseAdmission(win, out int64) {
	if win <= 0 && out <= 0 {
		return
	}
	admissionMu.Lock()
	defer admissionMu.Unlock()
	t.releaseAdmissionLocked(win, out)
}

// admissionReservation is the single-owner token for one
// pending/stream reservation. Amounts change only through
// add/shrink, and release is a one-way transition under the
// token mutex: whichever of kill, dropPending, publication
// failure, or reclaim reaches it first owns the accounting,
// and every later path is a no-op instead of a second release
// clamped against other streams' budget.
type admissionReservation struct {
	trunk *muxTrunk
	mu    sync.Mutex
	win   int64
	out   int64
	// state: 0 open, 1 released. Guarded by mu; the transition
	// is the exactly-once release claim.
	state  int32
	active bool // counted in trunk/address/global demand
}

func newAdmissionReservation(t *muxTrunk) *admissionReservation {
	return &admissionReservation{trunk: t}
}

// add reserves more budget and records it on the token
// atomically with respect to release: if release won the race,
// nothing is reserved and the caller must not promise it.
func (r *admissionReservation) add(win, out int64) bool {
	return r.addMode(win, out, false)
}

// addGrowth is add for top-up/autotune/regrow amounts, which
// may not consume future-minimum headroom.
func (r *admissionReservation) addGrowth(win, out int64) bool {
	return r.addMode(win, out, true)
}

func (r *admissionReservation) addMode(win, out int64, growth bool) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != 0 {
		return false
	}
	admissionMu.Lock()
	defer admissionMu.Unlock()
	if !r.trunk.reserveAdmissionModeLocked(win, out, growth) {
		return false
	}
	r.win += win
	r.out += out
	if !r.active && (r.win > 0 || r.out > 0) {
		r.active = true
		r.trunk.reservationCount.Add(1)
		globalActiveReservations++
		if e := r.trunk.ipEntry; e != nil {
			e.activeReservations++
		}
		admissionTrunks[r.trunk] = struct{}{}
	}
	return true
}

// shrink releases the part of the reservation above the given
// floors and returns what was freed. Floors are computed by
// the caller from promised credit; shrink never releases
// below them and never after release.
func (r *admissionReservation) shrink(winFloor, outFloor int64) (int64, int64) {
	if r == nil {
		return 0, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != 0 {
		return 0, 0
	}
	dWin := r.win - winFloor
	if dWin < 0 {
		dWin = 0
	}
	dOut := r.out - outFloor
	if dOut < 0 {
		dOut = 0
	}
	if dWin == 0 && dOut == 0 {
		return 0, 0
	}
	r.win -= dWin
	r.out -= dOut
	admissionMu.Lock()
	r.trunk.releaseAdmissionLocked(dWin, dOut)
	admissionMu.Unlock()
	return dWin, dOut
}

func (r *admissionReservation) amounts() (win, out int64, released bool) {
	if r == nil {
		return 0, 0, true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.win, r.out, r.state != 0
}

// release claims the token and returns its full reservation
// exactly once. Later calls, from any teardown path, do
// nothing.
func (r *admissionReservation) release() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.state != 0 {
		r.mu.Unlock()
		return
	}
	r.state = 1
	win, out, active := r.win, r.out, r.active
	r.win, r.out, r.active = 0, 0, false
	r.mu.Unlock()
	admissionMu.Lock()
	if active {
		r.trunk.reservationCount.Add(-1)
		globalActiveReservations--
		if globalActiveReservations < 0 {
			globalActiveReservations = 0
		}
		if e := r.trunk.accountingEntryLocked(); e != nil && e.activeReservations > 0 {
			e.activeReservations--
		}
	}
	r.trunk.releaseAdmissionLocked(win, out)
	admissionMu.Unlock()
}

func reserveCounter(c *atomic.Int64, cap int64) bool {
	for {
		v := c.Load()
		if v >= cap {
			return false
		}
		if c.CompareAndSwap(v, v+1) {
			return true
		}
	}
}

// ---- nonce replay cache (FIFO expiry) ----

type nonceEntry struct {
	key [32]byte
	exp time.Time
}

// nonceRecord is one cached hello nonce. A record created
// when a RETRY cookie is issued is bound to the address
// that first presented the hello and is not yet consumed:
// the cookie retry from that address is still fresh, and
// a presentation from any other address is not. A consumed
// record is a nonce a session was admitted on, fresh for
// no later presentation from any address.
type nonceRecord struct {
	exp      time.Time
	issuedIP netip.Addr
	issued   bool
	owner    uint64
	touched  bool
}

type nonceCacheT struct {
	mu    sync.Mutex
	m     map[[32]byte]nonceRecord
	order []nonceEntry
	next  uint64
	// issued counts unconsumed RETRY issuance records.
	// Issuance is capped below the full cache size so a
	// flood of first hellos cannot occupy every slot and
	// leave consumed nonces, the records that stop cookie
	// replay, with nowhere to go.
	issued int
	// Overflow tombstones, partitioned by record kind:
	// consumed nonces, issued nonces, and issued
	// nonce+address bindings. When the map is full a
	// presentation still leaves a tombstone, so its
	// replay reads as seen instead of unknown again.
	// A tombstone never grants freshness: a binding hit
	// reports unknown, exactly as a full cache did, so a
	// false positive can only withhold early acceptance,
	// never mint it for a replay.
	consumedBloom nonceBloom
	issuedBloom   nonceBloom
	issuedIPBloom nonceBloom
	// staged holds issuance tombstones whose RETRY has
	// not reached the wire yet. Checks consult them like
	// committed tombstones, so a racing presentation
	// cannot read the nonce as unseen. A staged record
	// commits into the filters only when a presenter's
	// RETRY write succeeds; presenters that join the
	// same staged record share it, and it drops when
	// every presenter's write has failed. Observing a
	// staged record commits nothing: a presentation
	// that read it as issued earned no early acceptance
	// on it, so dropping it after a failed write burns
	// no nonce and grants no second early dial. Entries
	// live only for the synchronous sends, so their
	// count is bounded by concurrent hello handling.
	staged map[*nonceStagedIssuance]struct{}
	// saturatedUntil is the epoch mark a refused
	// tombstone leaves: a presentation whose
	// recording the filters refused must not read
	// as fresh after the cache drains, so while
	// the mark stands a nonce with no exact record
	// reads unknown-saturated, never fresh. The
	// mark lasts one cache window from the last
	// refusal, covering the validity of every
	// nonce refused under it. It never grants
	// freshness; its cost is early acceptance for
	// unknown nonces during saturation, which is
	// the fail-closed side.
	saturatedUntil time.Time
}

// nonceStagedIssuance is one uncommitted issuance
// tombstone pair: the nonce key and its address
// binding. refs counts presenters whose RETRY write
// has not settled yet.
type nonceStagedIssuance struct {
	key   [32]byte
	ipKey [32]byte
	refs  int
	done  bool
}

// nonceBloom is a rotating Bloom filter: three
// generations, each covering half the cache window, so a
// tombstone stands for between one and one and a half
// windows and then expires with the records it replaced.
// Adds per generation are capped: past the cap the filter
// would saturate toward all bits set, and a false
// positive reads a fresh nonce as seen, so an overflow
// flood could refuse every later hello. At the cap about
// a third of the bits are set and the false-positive
// rate stays near a tenth of a percent per generation.
// A lookup consults all three generations, so a filter
// with every generation at the cap reads a fresh key as
// present near three tenths of a percent of the time,
// and a verdict consulting two such filters (consumed
// or issued) near six tenths; a verdict requiring both
// an issued hit and its binding hit multiplies the two
// rates instead. Presentations past the cap leave no
// tombstone and read as unknown-saturated, and the
// refusal leaves an epoch mark on the cache so the
// same nonce cannot read as fresh after the cache
// drains.
type nonceBloom struct {
	gens  [3][]uint64
	adds  [3]int
	start time.Time
}

const (
	nonceBloomBits    = 1 << 22
	nonceBloomHashes  = 6
	nonceBloomEpoch   = nonceCacheWindow / 2
	nonceBloomMaxAdds = nonceCacheCap
)

func (b *nonceBloom) rotateLocked(now time.Time) {
	if b.start.IsZero() {
		b.start = now
		return
	}
	elapsed := now.Sub(b.start)
	if elapsed < nonceBloomEpoch {
		return
	}
	if elapsed >= 3*nonceBloomEpoch {
		b.gens = [3][]uint64{}
		b.adds = [3]int{}
		b.start = now
		return
	}
	for elapsed >= nonceBloomEpoch {
		b.gens[2] = b.gens[1]
		b.gens[1] = b.gens[0]
		b.gens[0] = nil
		b.adds[2] = b.adds[1]
		b.adds[1] = b.adds[0]
		b.adds[0] = 0
		b.start = b.start.Add(nonceBloomEpoch)
		elapsed = now.Sub(b.start)
	}
}

func nonceBloomPos(key [32]byte, i int) uint64 {
	h1 := binary.BigEndian.Uint64(key[0:8])
	h2 := binary.BigEndian.Uint64(key[8:16]) | 1
	return (h1 + uint64(i)*h2) % nonceBloomBits
}

// addLocked records key and reports whether it did:
// at the per-generation add cap the filter is left
// alone and the presentation stays unrecorded, which
// callers that grant an effect on the recording must
// distinguish from a recorded tombstone.
func (b *nonceBloom) addLocked(key [32]byte, now time.Time) bool {
	b.rotateLocked(now)
	if b.adds[0] >= nonceBloomMaxAdds {
		return false
	}
	b.adds[0]++
	if b.gens[0] == nil {
		b.gens[0] = make([]uint64, nonceBloomBits/64)
	}
	for i := 0; i < nonceBloomHashes; i++ {
		pos := nonceBloomPos(key, i)
		b.gens[0][pos/64] |= 1 << (pos % 64)
	}
	return true
}

func (b *nonceBloom) hasLocked(key [32]byte, now time.Time) bool {
	b.rotateLocked(now)
	for _, gen := range b.gens {
		if gen == nil {
			continue
		}
		hit := true
		for i := 0; i < nonceBloomHashes; i++ {
			pos := nonceBloomPos(key, i)
			if gen[pos/64]&(1<<(pos%64)) == 0 {
				hit = false
				break
			}
		}
		if hit {
			return true
		}
	}
	return false
}

// markSaturatedLocked records a refused tombstone
// add. Caller holds nc.mu.
func (nc *nonceCacheT) markSaturatedLocked(now time.Time) {
	if until := now.Add(nonceCacheWindow); until.After(
		nc.saturatedUntil) {
		nc.saturatedUntil = until
	}
	statInc("nonce_cache_saturated")
}

// saturatedLocked reports the epoch mark standing.
// Caller holds nc.mu.
func (nc *nonceCacheT) saturatedLocked(now time.Time) bool {
	return now.Before(nc.saturatedUntil)
}

// deleteLocked removes one record, keeping the issued
// count exact. Caller holds nc.mu.
func (nc *nonceCacheT) deleteLocked(k [32]byte) {
	if rec, ok := nc.m[k]; ok {
		if rec.issued && nc.issued > 0 {
			nc.issued--
		}
		delete(nc.m, k)
	}
}

// consumeLocked marks a record consumed and touched.
// Caller holds nc.mu.
func (nc *nonceCacheT) consumeLocked(k [32]byte, rec nonceRecord) {
	if rec.issued && nc.issued > 0 {
		nc.issued--
	}
	rec.issued = false
	rec.touched = true
	nc.m[k] = rec
}

func nonceIPKey(nonce, identity []byte, ip netip.Addr) [32]byte {
	bound := append(append([]byte{}, identity...),
		ip.Unmap().String()...)
	return nonceKey(nonce, bound)
}

var nonceCache = &nonceCacheT{m: map[[32]byte]nonceRecord{}}

func nonceKey(nonce, identity []byte) [32]byte {
	h := sha256.New()
	h.Write(nonce)
	h.Write(identity)
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

const nonceCacheCap = 262144
const nonceCacheWindow = 130 * time.Second

// nonceFreshness distinguishes a nonce that was seen
// before from one whose freshness is unknown because
// the cache is full, and from one whose only prior
// sighting was a RETRY issuance bound to another
// address. The three must not collapse into one
// boolean: a replayed (consumed) cookie establishes
// nothing, while a cookie whose nonce could not be
// recorded, or whose issuance was bound to the address
// the client has since left, may still establish a
// session with no early acceptance.
type nonceFreshness int

const (
	nonceSeen nonceFreshness = iota
	nonceFresh
	nonceUnknownFull
	// nonceIssuedOtherIP is a cookie presentation whose
	// nonce record is an unconsumed RETRY issuance to a
	// different address: the address changed between
	// the first hello and the cookie retry, so the
	// nonce is not fresh and no early dial is earned.
	// The session establishes for FS proof with the
	// peer unvalidated, and the presentation consumes
	// the record, so presenting it again reads
	// consumed where the consumption could be
	// recorded.
	nonceIssuedOtherIP
	// nonceUnknownSaturated is unknown freshness whose
	// consumption could not be recorded because the
	// consumed filter is at its add cap. A repeat
	// presentation reads the same state, so it must
	// not carry the one-time effect a recorded
	// unknown presentation carries: the session
	// establishes for FS proof with the peer
	// unvalidated, inside the amplification cap.
	nonceUnknownSaturated
)

// cookieValidates reports whether a valid cookie
// presentation in this freshness state lifts the
// amplification cap: only a presentation that
// consumes the cookie exactly once, a fresh nonce or
// an unknown nonce whose consumption was recorded.
// A consumed replay, an issuance bound to another
// address, and an unrecorded saturated presentation
// establish unvalidated until FS proof.
func cookieValidates(state nonceFreshness) bool {
	return state == nonceFresh ||
		state == nonceUnknownFull
}

// popFront drops the head of an order queue without
// pinning its backing array: the head slot clears so
// the evicted entry is not retained, and once the
// array is mostly dead prefix the live tail copies to
// a fresh array instead of the queue reslicing and
// appending its way down an ever-growing one.
func popFront[T any](s []T) []T {
	var zero T
	s[0] = zero
	s = s[1:]
	if cap(s) > 4*len(s)+64 {
		kept := make([]T, len(s))
		copy(kept, s)
		return kept
	}
	return s
}

// pruneLocked drops expired records from the head of the
// expiry order. Caller holds nc.mu.
func (nc *nonceCacheT) pruneLocked(now time.Time) {
	for len(nc.order) > 0 && !nc.order[0].exp.After(now) {
		e := nc.order[0]
		nc.order = popFront(nc.order)
		if rec, ok := nc.m[e.key]; ok && !rec.exp.After(now) {
			nc.deleteLocked(e.key)
		}
	}
	if len(nc.order) > 2*len(nc.m)+1024 {
		nc.compactLocked()
	}
}

// stagedIssuedLocked reports a staged issuance for k.
// Observing it changes nothing: only a presenter's
// successful RETRY write commits it. Caller holds
// nc.mu.
func (nc *nonceCacheT) stagedIssuedLocked(
	k [32]byte) *nonceStagedIssuance {
	for st := range nc.staged {
		if st.key == k {
			return st
		}
	}
	return nil
}

// commitStagedIssuance moves a staged issuance into the
// Bloom filters once its RETRY has reached the wire.
func (nc *nonceCacheT) commitStagedIssuance(
	st *nonceStagedIssuance) {
	if st == nil {
		return
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	if st.done {
		return
	}
	st.done = true
	delete(nc.staged, st)
	now := time.Now()
	// A refused tombstone leaves the epoch mark:
	// the issuance could not be recorded, so its
	// cookie presentation must not read as fresh
	// once space frees.
	if !nc.issuedBloom.addLocked(st.key, now) {
		nc.markSaturatedLocked(now)
	}
	if !nc.issuedIPBloom.addLocked(st.ipKey, now) {
		nc.markSaturatedLocked(now)
	}
}

// rollbackStagedIssuance settles one presenter whose
// RETRY did not reach the wire. The staged record
// drops only when every presenter has failed; a
// presenter still in flight may yet write its RETRY
// and commit it, and a committed record stands.
func (nc *nonceCacheT) rollbackStagedIssuance(
	st *nonceStagedIssuance) {
	if st == nil {
		return
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	if st.done {
		return
	}
	st.refs--
	if st.refs > 0 {
		return
	}
	st.done = true
	delete(nc.staged, st)
}

// checkAndRecord records nonce under nonce+identity (the
// matched PSK fingerprint) and reports whether it was
// fresh: never seen, from any address. Keying by address
// as well made a captured hello replayed from another
// address fresh again. Callers invoke it only after hello
// authentication has succeeded. Where the record must
// precede a later admission check (the TCP reply carries
// the freshness flag), the caller rolls back with
// unrecord if admission then fails before any early dial
// or AEAD validation, so a replayed hello that never
// proves itself cannot burn the nonce. Once an early
// target has been dialed on the record it stands: rolling
// it back would let the same captured hello dial again.
// A nonce
// previously seen only as a RETRY issuance is not fresh
// on this path; the cookie path below is the one that
// presentation was issued for.
func (nc *nonceCacheT) checkAndRecord(nonce, identity []byte) bool {
	fresh, _ := nc.checkAndRecordOwned(nonce, identity)
	return fresh
}

// checkAndRecordOwned also returns the record's owner
// token. A later presentation marks the record touched;
// rollback by the owner then no longer deletes it, so a
// presentation that observed the nonce consumed cannot
// be followed by a rollback that makes it fresh again.
func (nc *nonceCacheT) checkAndRecordOwned(nonce, identity []byte) (bool, uint64) {
	state, owner := nc.checkAndRecordState(nonce, identity)
	return state == nonceFresh, owner
}

func (nc *nonceCacheT) checkAndRecordState(nonce, identity []byte) (nonceFreshness, uint64) {
	return nc.checkAndRecordStateMode(nonce, identity, false)
}

// checkAndRecordPreservingIssued is the ticket path for
// a cookie-form hello whose cookie does not validate:
// the invalid cookie is ignored, so an unconsumed RETRY
// issuance for the nonce stands for the address it was
// issued to instead of being consumed by a presentation
// that proved no cookie. The presentation itself reads
// seen while an issuance stands, exactly as the plain
// ticket path reads it; only the consumption differs.
func (nc *nonceCacheT) checkAndRecordPreservingIssued(
	nonce, identity []byte) nonceFreshness {
	state, _ := nc.checkAndRecordStateMode(nonce, identity, true)
	return state
}

func (nc *nonceCacheT) checkAndRecordStateMode(
	nonce, identity []byte,
	preserveIssued bool) (nonceFreshness, uint64) {
	k := nonceKey(nonce, identity)
	now := time.Now()
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.pruneLocked(now)
	if rec, seen := nc.m[k]; seen {
		if preserveIssued && rec.issued {
			rec.touched = true
			nc.m[k] = rec
			return nonceSeen, 0
		}
		nc.consumeLocked(k, rec)
		return nonceSeen, 0
	}
	if nc.stagedIssuedLocked(k) != nil {
		return nonceSeen, 0
	}
	if nc.consumedBloom.hasLocked(k, now) ||
		nc.issuedBloom.hasLocked(k, now) {
		return nonceSeen, 0
	}
	if len(nc.m) >= nonceCacheCap {
		statInc("nonce_cache_full")
		if !nc.consumedBloom.addLocked(k, now) {
			nc.markSaturatedLocked(now)
			return nonceUnknownSaturated, 0
		}
		if nc.saturatedLocked(now) {
			// The epoch mark stands while the
			// filter has rotated room again:
			// this may be a nonce whose
			// recording saturation refused, so
			// recording it now does not make
			// the presentation one-time proof.
			return nonceUnknownSaturated, 0
		}
		return nonceUnknownFull, 0
	}
	nc.next++
	exp := now.Add(nonceCacheWindow)
	nc.m[k] = nonceRecord{exp: exp, owner: nc.next}
	nc.order = append(nc.order, nonceEntry{k, exp})
	if nc.saturatedLocked(now) {
		// Space freed under a standing epoch
		// mark: this nonce may be one whose
		// recording saturation refused, so it
		// records exactly now and reads
		// unknown-saturated, never fresh.
		return nonceUnknownSaturated, nc.next
	}
	return nonceFresh, nc.next
}

// recordRetryIssued reserves the RETRY issuance binding
// for this nonce to clientIP, the first address to
// present the hello, and reports whether this call
// created the binding. The caller sends the RETRY after
// reserving, so a cookie presentation racing the send
// still finds the binding, and rolls the reservation
// back with unrecordRetryIssued when the RETRY does not
// reach the wire: a binding for a cookie never sent
// would let a presenter burn the nonce's freshness for
// the legitimate address without earning a response.
// The first binding stands: a replay from another
// address earns its own cookie for that address, but
// presenting it does not make the nonce fresh there.
// When the cache is full the issuance overflows to a
// tombstone and the cookie presentation reports unknown
// freshness by the same cap, so a full cache cannot be
// used to launder a replay into a fresh nonce or early
// dial. The tombstone is staged, not committed: Bloom
// bits cannot be unset on rollback, so committing
// before the send would burn the nonce for a RETRY that
// never reached the wire, exactly what the exact-record
// rollback exists to prevent.
func (nc *nonceCacheT) recordRetryIssued(nonce, identity []byte,
	clientIP netip.Addr) bool {
	reserved, staged := nc.recordRetryIssuedStaged(
		nonce, identity, clientIP)
	nc.commitStagedIssuance(staged)
	return reserved
}

// recordRetryIssuedStaged is recordRetryIssued with the
// overflow tombstone left staged for the caller to
// commit once the RETRY write succeeds, or roll back
// when it does not. A presenter that finds the nonce
// already staged joins that record, keeping its first
// binding, and settles it on the same terms: its own
// written RETRY commits the tombstone, and its failed
// write alone does not drop a record another presenter
// may still write. reserved reports an exact record
// the caller rolls back with unrecordRetryIssued.
func (nc *nonceCacheT) recordRetryIssuedStaged(
	nonce, identity []byte,
	clientIP netip.Addr) (bool, *nonceStagedIssuance) {
	k := nonceKey(nonce, identity)
	now := time.Now()
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.pruneLocked(now)
	if rec, seen := nc.m[k]; seen {
		rec.touched = true
		nc.m[k] = rec
		return false, nil
	}
	if st := nc.stagedIssuedLocked(k); st != nil {
		st.refs++
		return false, st
	}
	if nc.consumedBloom.hasLocked(k, now) ||
		nc.issuedBloom.hasLocked(k, now) {
		// A tombstoned issuance keeps its first binding:
		// a replay from another address must not add its
		// own address binding beside it.
		return false, nil
	}
	if len(nc.m) >= nonceCacheCap ||
		nc.issued >= nonceCacheCap*3/4 {
		st := &nonceStagedIssuance{
			key:   k,
			ipKey: nonceIPKey(nonce, identity, clientIP),
			refs:  1,
		}
		if nc.staged == nil {
			nc.staged = map[*nonceStagedIssuance]struct{}{}
		}
		nc.staged[st] = struct{}{}
		statInc("nonce_cache_full")
		return false, st
	}
	exp := now.Add(nonceCacheWindow)
	nc.m[k] = nonceRecord{
		exp: exp, issuedIP: clientIP.Unmap(), issued: true,
	}
	nc.issued++
	nc.order = append(nc.order, nonceEntry{k, exp})
	return true, nil
}

// unrecordRetryIssued rolls back a reservation created
// by recordRetryIssued when the RETRY was not sent. It
// removes the record only while it is still the
// unconsumed, untouched issuance to the same address:
// a cookie presentation that already consumed it stands,
// and so does a record another presentation has since
// observed, since deleting that one would make a nonce
// a second presenter already saw read as fresh again.
func (nc *nonceCacheT) unrecordRetryIssued(nonce, identity []byte,
	clientIP netip.Addr) {
	k := nonceKey(nonce, identity)
	nc.mu.Lock()
	if rec, seen := nc.m[k]; seen && rec.issued &&
		!rec.touched &&
		rec.issuedIP == clientIP.Unmap() {
		nc.deleteLocked(k)
		if len(nc.order) > 2*len(nc.m)+1024 {
			nc.compactLocked()
		}
	}
	nc.mu.Unlock()
}

// checkAndRecordCookie is checkAndRecord for a hello
// presenting a valid RETRY cookie: fresh when the nonce
// was never seen, or when its only prior sighting was
// the RETRY issuance to this same address. Either way
// the record is consumed, so the cookie cannot be
// presented twice for two early dials.
func (nc *nonceCacheT) checkAndRecordCookie(nonce, identity []byte,
	clientIP netip.Addr) bool {
	return nc.checkAndRecordCookieState(nonce, identity,
		clientIP) == nonceFresh
}

func (nc *nonceCacheT) checkAndRecordCookieState(nonce, identity []byte,
	clientIP netip.Addr) nonceFreshness {
	k := nonceKey(nonce, identity)
	now := time.Now()
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.pruneLocked(now)
	if rec, seen := nc.m[k]; seen {
		fresh := rec.issued &&
			rec.issuedIP == clientIP.Unmap()
		issuedOther := rec.issued && !fresh
		nc.consumeLocked(k, rec)
		if fresh {
			return nonceFresh
		}
		if issuedOther {
			return nonceIssuedOtherIP
		}
		return nonceSeen
	}
	if nc.consumedBloom.hasLocked(k, now) {
		return nonceSeen
	}
	// A staged issuance is an issuance tombstone whose
	// RETRY write has not settled yet; it reads the
	// same way. Observing it commits nothing: this
	// presentation records its own consumption below.
	staged := nc.stagedIssuedLocked(k)
	issuedTombstone := staged != nil ||
		nc.issuedBloom.hasLocked(k, now)
	binding := nc.issuedIPBloom.hasLocked(
		nonceIPKey(nonce, identity, clientIP), now)
	if staged != nil && staged.ipKey ==
		nonceIPKey(nonce, identity, clientIP) {
		binding = true
	}
	if issuedTombstone && !binding {
		// Issued to another address: presenting its
		// cookie here consumes it, as the map record
		// would, so the first address cannot use it
		// afterwards either, and a second presentation
		// reads consumed where the consumption could
		// be recorded. The verdict is the
		// issued-to-another-address one, not consumed:
		// the session establishes with no early dial
		// and the peer unvalidated, so an unrecorded
		// repeat lifts no amplification cap either.
		if !nc.consumedBloom.addLocked(k, now) {
			nc.markSaturatedLocked(now)
		}
		return nonceIssuedOtherIP
	}
	if len(nc.m) >= nonceCacheCap {
		recorded := nc.consumedBloom.addLocked(k, now)
		statInc("nonce_cache_full")
		if !recorded {
			// The consumed filter is at its add cap,
			// so a repeat presentation would read
			// unknown again. It establishes
			// unvalidated rather than lifting the
			// amplification cap on every repeat,
			// and the epoch mark keeps it from
			// reading fresh after the cache drains.
			nc.markSaturatedLocked(now)
			return nonceUnknownSaturated
		}
		if nc.saturatedLocked(now) {
			// The epoch mark stands while the
			// filter has rotated room again and
			// the map is still full: this may be
			// a nonce whose consumption
			// saturation refused to record, and
			// recording it now must not lift
			// the amplification cap on the
			// repeat presentation.
			return nonceUnknownSaturated
		}
		return nonceUnknownFull
	}
	exp := now.Add(nonceCacheWindow)
	nc.m[k] = nonceRecord{exp: exp}
	nc.order = append(nc.order, nonceEntry{k, exp})
	if nc.saturatedLocked(now) {
		// A standing epoch mark outranks the
		// issuance tombstone as well: this may be a
		// nonce whose consumption saturation refused
		// to record, so it records exactly now and
		// stays unknown-saturated rather than
		// validating on the tombstone path.
		return nonceUnknownSaturated
	}
	if issuedTombstone {
		// Space freed after the issuance overflowed:
		// the binding tombstone cannot prove freshness,
		// so record the consumption and stay unknown.
		return nonceUnknownFull
	}
	return nonceFresh
}

// compactLocked drops order entries whose map record is gone (rolled
// back) or superseded by a re-record, keeping order proportional to
// the live map. Caller holds nc.mu.
func (nc *nonceCacheT) compactLocked() {
	kept := nc.order[:0]
	for _, e := range nc.order {
		if rec, ok := nc.m[e.key]; ok && rec.exp.Equal(e.exp) {
			kept = append(kept, e)
		}
	}
	// Clear the tail so dropped entries do not pin the backing array.
	for i := len(kept); i < len(nc.order); i++ {
		nc.order[i] = nonceEntry{}
	}
	nc.order = kept
}

// unrecord rolls back a checkAndRecord from a session that was then
// rejected. The stale order entry is harmless for expiry (only a map
// entry whose expiry has passed is deleted, so a later re-record
// survives it), but replay-and-abort cycles would grow order without
// bound inside the cache window, so it is compacted once stale
// entries dominate.
func (nc *nonceCacheT) unrecord(nonce, identity []byte) {
	nc.unrecordOwned(nonce, identity, 0)
}

// unrecordOwned deletes only the caller's own untouched
// record. Owner zero matches records created without an
// owner token.
func (nc *nonceCacheT) unrecordOwned(nonce, identity []byte, owner uint64) {
	k := nonceKey(nonce, identity)
	nc.mu.Lock()
	if rec, seen := nc.m[k]; seen && !rec.touched &&
		(owner == 0 || rec.owner == owner) {
		nc.deleteLocked(k)
		if len(nc.order) > 2*len(nc.m)+1024 {
			nc.compactLocked()
		}
	}
	nc.mu.Unlock()
}

// ---- address encoding ----

func parseAddr(buf []byte) (string, int, int, bool) {
	if len(buf) < 1 {
		return "", 0, 0, false
	}
	switch buf[0] {
	case 1:
		if len(buf) < 7 {
			return "", 0, 0, false
		}
		return netip.AddrFrom4([4]byte(buf[1:5])).String(), int(binary.BigEndian.Uint16(buf[5:7])), 7, true
	case 3:
		if len(buf) < 2 {
			return "", 0, 0, false
		}
		n := int(buf[1])
		if n == 0 || len(buf) < 2+n+2 {
			return "", 0, 0, false
		}
		return string(buf[2 : 2+n]), int(binary.BigEndian.Uint16(buf[2+n : 4+n])), 4 + n, true
	case 4:
		if len(buf) < 19 {
			return "", 0, 0, false
		}
		return netip.AddrFrom16([16]byte(buf[1:17])).String(), int(binary.BigEndian.Uint16(buf[17:19])), 19, true
	}
	return "", 0, 0, false
}

func encodeAddr(ip netip.Addr, port int) []byte {
	ip = ip.Unmap()
	if ip.Is4() {
		b := make([]byte, 7)
		b[0] = 1
		a := ip.As4()
		copy(b[1:5], a[:])
		binary.BigEndian.PutUint16(b[5:7], uint16(port))
		return b
	}
	b := make([]byte, 19)
	b[0] = 4
	a := ip.As16()
	copy(b[1:17], a[:])
	binary.BigEndian.PutUint16(b[17:19], uint16(port))
	return b
}

// parseSYNData parses a SYN payload: a target address
// and an optional u32 trailer carrying the client's
// initial receive window. No trailer means the fixed
// initial window. The advertised value is clamped to
// the minimum and initial windows, so a peer can ask
// for less credit than the fixed window but never
// more, and never below the minimum every stream is
// admitted with. Any other trailing length is
// malformed.
func parseSYNData(data []byte) (string, int, int64, bool) {
	host, port, consumed, ok := parseAddr(data)
	if !ok || port < 1 || port > 65535 {
		return "", 0, 0, false
	}
	switch len(data) - consumed {
	case 0:
		return host, port, muxInitWindow, true
	case 4:
		win := int64(binary.BigEndian.Uint32(data[consumed:]))
		if win < minInitialWin {
			win = minInitialWin
		}
		if win > muxInitWindow {
			win = muxInitWindow
		}
		return host, port, win, true
	}
	return "", 0, 0, false
}

func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// ---- private-range blocking ----

var blockedPrefixes []netip.Prefix

func initBlockedPrefixes() {
	blockedPrefixes = nil
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"2001:db8::/32", "64:ff9b::/96", "2002::/16", "2001::/32",
		"64:ff9b:1::/48", "::/96", "2001:20::/28", "2001:2::/48",
	} {
		blockedPrefixes = append(blockedPrefixes, netip.MustParsePrefix(s))
	}
}

func isBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isOwnAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if listenIP.IsValid() && ip == listenIP {
		return true
	}
	for _, a := range localAddrs {
		if ip == a.Unmap() {
			return true
		}
	}
	return false
}

// isOwnListenAddr reports whether ip:port is the address
// this server listens on. A specific listen address
// matches only itself: another interface address at the
// same port is not the listen socket. A wildcard listen
// address matches every local address of its family,
// loopback aliases included, since a dial to any of them
// reaches the socket. An unset listen address (empty or
// hostname host) is treated as the dual-stack wildcard
// the listener binds in that case.
func isOwnListenAddr(ip netip.Addr, port int) bool {
	if port != listenPort {
		return false
	}
	ip = ip.Unmap()
	if listenIP.IsValid() && !listenIP.IsUnspecified() {
		return ip == listenIP.Unmap()
	}
	if listenIP.IsValid() && listenIP.Is4() && ip.Is6() {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	return isOwnAddr(ip)
}

// isOwnBlocked reports whether dialing ip:port would reach this host.
// The listen address is always blocked; with private blocking on, every
// own interface address is blocked on all ports.
func isOwnBlocked(ip netip.Addr, port int) bool {
	return isOwnListenAddr(ip, port) || (cfg.blockPrivate && isOwnAddr(ip))
}

var errBlocked = errors.New("blocked destination")
var errRateLimited = errors.New("rate limited")

func classifyDialErr(err error) byte {
	if errors.Is(err, errBlocked) {
		return statusNotAllowed
	}
	if errors.Is(err, errRateLimited) {
		return statusGeneral
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return statusTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return statusRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) {
		return statusNetUnreach
	}
	if errors.Is(err, syscall.EHOSTUNREACH) {
		return statusHostUnreach
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return statusHostUnreach
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return statusRefused
	case strings.Contains(s, "i/o timeout"), strings.Contains(s, "deadline"):
		return statusTimeout
	case strings.Contains(s, "no such host"), strings.Contains(s, "server misbehaving"):
		return statusHostUnreach
	case strings.Contains(s, "network is unreachable"):
		return statusNetUnreach
	case strings.Contains(s, "no route to host"):
		return statusHostUnreach
	}
	return statusGeneral
}

// ---- DNS cache + resolution ----

type dnsEntry struct {
	ips []netip.Addr
	exp time.Time
}
type dnsCall struct {
	done chan struct{}
	ips  []netip.Addr
	err  error
}

var dnsMu sync.Mutex
var dnsCache = map[string]dnsEntry{}
var dnsOrder []string
var dnsFlight = map[string]*dnsCall{}

func resolveHost(host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	if !validHostname(host) {
		return nil, &net.DNSError{Err: "invalid hostname", Name: host, IsNotFound: true}
	}
	// One cache and flight entry per name however it
	// was spelled: case and one trailing root dot name
	// the same host.
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	now := time.Now()
	dnsMu.Lock()
	if e, ok := dnsCache[key]; ok && e.exp.After(now) {
		ips := e.ips
		dnsMu.Unlock()
		return ips, nil
	}
	if call, ok := dnsFlight[key]; ok {
		dnsMu.Unlock()
		<-call.done
		return call.ips, call.err
	}
	if len(dnsFlight) >= 1024 {
		dnsMu.Unlock()
		return nil, errors.New("too many concurrent DNS lookups")
	}
	call := &dnsCall{done: make(chan struct{})}
	dnsFlight[key] = call
	dnsMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	cancel()
	var ips []netip.Addr
	if err == nil {
		seen := map[netip.Addr]bool{}
		for _, ia := range addrs {
			if ip, ok := netip.AddrFromSlice(ia.IP); ok {
				ip = ip.Unmap()
				if !seen[ip] {
					seen[ip] = true
					ips = append(ips, ip)
				}
			}
		}
		if len(ips) == 0 {
			err = &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
		}
	}
	ips = boundResolvedIPs(ips)

	dnsMu.Lock()
	delete(dnsFlight, key)
	if err == nil {
		if _, exists := dnsCache[key]; !exists {
			for len(dnsCache) >= 10000 && len(dnsOrder) > 0 {
				old := dnsOrder[0]
				dnsOrder = popFront(dnsOrder)
				delete(dnsCache, old)
			}
			dnsOrder = append(dnsOrder, key)
		}
		dnsCache[key] = dnsEntry{ips: ips, exp: now.Add(60 * time.Second)}
	}
	call.ips, call.err = ips, err
	close(call.done)
	dnsMu.Unlock()
	return ips, err
}

// boundResolvedIPs bounds a resolved address list for the
// cache at 32 addresses per family, interleaved with IPv4
// first and resolver order preserved within each family.
// Sorting IPv4 first and truncating the whole list let 64
// IPv4 addresses crowd every IPv6 address out before
// address policy filtering ran, and left the four-address
// dial set with no IPv6 address to try when IPv4 was
// unreachable. Interleaving keeps both families in the
// retained list and in the dial set the caller truncates
// after filtering.
func boundResolvedIPs(ips []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		if ip.Is4() {
			if len(v4) < 32 {
				v4 = append(v4, ip)
			}
		} else if len(v6) < 32 {
			v6 = append(v6, ip)
		}
	}
	out := make([]netip.Addr, 0, len(v4)+len(v6))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}

func filterDialIPs(ips []netip.Addr, port int) []netip.Addr {
	var out []netip.Addr
	for _, ip := range ips {
		if isOwnBlocked(ip, port) {
			continue
		}
		if cfg.blockPrivate && isBlockedIP(ip) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

var dialPerIPMu sync.Mutex
var dialPerIP = map[string]int{}

func dialAcquire(ip netip.Addr) (func(), bool) {
	if !reserveCounter(&globalDials, globalDialCap) {
		return nil, false
	}
	key := ipKey(ip)
	dialPerIPMu.Lock()
	if dialPerIP[key] >= 32 {
		dialPerIPMu.Unlock()
		globalDials.Add(-1)
		return nil, false
	}
	dialPerIP[key]++
	dialPerIPMu.Unlock()
	return func() {
		globalDials.Add(-1)
		dialPerIPMu.Lock()
		dialPerIP[key]--
		if dialPerIP[key] <= 0 {
			delete(dialPerIP, key)
		}
		dialPerIPMu.Unlock()
	}, true
}

func checkDialRate(clientIP netip.Addr) bool {
	if !dialBuckets.allow(ipKey(clientIP)) {
		return false
	}
	if !dialGlobalBucket.allow("global") {
		// No dial work happened, so the per-address
		// half of the charge does not stand.
		dialBuckets.refund(ipKey(clientIP))
		return false
	}
	return true
}

// preDialErr reports a destination refusal that needs
// no resolution: an address literal the destination
// policy blocks, or a hostname that is not valid. It
// is checked before the dial rate charge, so a
// destination refused without DNS or dial work burns
// no dial allowance. A name that resolves only to
// blocked addresses is different: the resolution work
// happened under the charge, and refunding it would
// make that work unrate-limited, so its charge stands.
func preDialErr(host string, port int) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if isOwnBlocked(ip, port) ||
			(cfg.blockPrivate && isBlockedIP(ip)) {
			return errBlocked
		}
		return nil
	}
	if !validHostname(host) {
		return &net.DNSError{
			Err: "invalid hostname", Name: host,
			IsNotFound: true,
		}
	}
	return nil
}

func dialTarget(kind string, clientIP netip.Addr, host string, port int) (net.Conn, error) {
	if err := preDialErr(host, port); err != nil {
		if errors.Is(err, errBlocked) {
			statInc("dial_blocked")
		}
		return nil, err
	}
	if !checkDialRate(clientIP) {
		statInc("dial_rate_limited")
		return nil, errRateLimited
	}
	release, ok := dialAcquire(clientIP)
	if !ok {
		statInc("dial_rate_limited")
		return nil, errRateLimited
	}
	defer release()
	start := time.Now()
	ips, err := resolveHost(host)
	if err != nil {
		statInc("dial_fail")
		logRL("dialfail-dns-"+kind, logWarn, 10*time.Second, "dial fail kind=%s class=dns dur=%s", kind, time.Since(start).Round(time.Millisecond))
		logRL("dialfail-debug-dns-"+kind, logDebug, 10*time.Second, "dial fail kind=%s target=%s:%d err=%v", kind, host, port, err)
		return nil, err
	}
	filtered := filterDialIPs(ips, port)
	if len(filtered) == 0 {
		statInc("dial_blocked")
		logRL("dialblocked-debug-"+kind, logDebug, 10*time.Second, "dial blocked kind=%s target=%s:%d", kind, host, port)
		return nil, errBlocked
	}
	if len(filtered) > 4 {
		filtered = filtered[:4]
	}
	conn, err := dialRace(filtered, port)
	dur := time.Since(start)
	if err != nil {
		statInc("dial_fail")
		logRL("dialfail-"+kind, logWarn, 10*time.Second, "dial fail kind=%s addrs=%d class=%d dur=%s", kind, len(filtered), classifyDialErr(err), dur.Round(time.Millisecond))
		logRL("dialfail-debug-"+kind, logDebug, 10*time.Second, "dial fail kind=%s target=%s:%d err=%v", kind, host, port, err)
		return nil, err
	}
	if dur > 2*time.Second {
		statInc("dial_slow")
		logRL("dialslow-"+kind, logWarn, 10*time.Second, "dial slow kind=%s dur=%s", kind, dur.Round(time.Millisecond))
		logRL("dialslow-debug-"+kind, logDebug, 10*time.Second, "dial slow kind=%s target=%s:%d dur=%s", kind, host, port, dur.Round(time.Millisecond))
	}
	return conn, nil
}

func dialRace(ips []netip.Addr, port int) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	dialer := &net.Dialer{
		Timeout: dialTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			if isOwnBlocked(ip, port) {
				return errBlocked
			}
			if cfg.blockPrivate && isBlockedIP(ip) {
				return errBlocked
			}
			return nil
		},
	}
	results := make(chan result, len(ips))
	var launched atomic.Int64
	launch := func(ip netip.Addr) {
		launched.Add(1)
		go func() {
			conn, err := dialer.Dial("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
			results <- result{conn, err}
		}()
	}
	launch(ips[0])
	next := 1
	var lastErr error
	finished := 0
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case r := <-results:
			finished++
			if r.err == nil {
				go func(remaining int) {
					for i := 0; i < remaining; i++ {
						rr := <-results
						if rr.conn != nil {
							rr.conn.Close()
						}
					}
				}(int(launched.Load()) - finished)
				return r.conn, nil
			}
			lastErr = r.err
			if finished >= len(ips) {
				return nil, lastErr
			}
			if next < len(ips) {
				launch(ips[next])
				next++
			}
		case <-ticker.C:
			if next < len(ips) {
				launch(ips[next])
				next++
			}
		}
	}
}

// ---- crypto ----

func hmacSHA256(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func hkdfExpand(prk []byte, label string, n int) []byte {
	r := hkdf.Expand(sha256.New, prk, []byte(label))
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err)
	}
	return out
}

type dirKeys struct {
	aead    cipher.AEAD
	iv      [12]byte
	raw     []byte
	retired *atomic.Bool
}

// makeDirKeys copies key and iv into the direction state
// and clears the caller's slices: they are HKDF output
// that must not linger as a second copy of the key or IV.
func makeDirKeys(key, iv []byte) dirKeys {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	d := dirKeys{aead: a, raw: append([]byte{}, key...), retired: &atomic.Bool{}}
	copy(d.iv[:], iv)
	clear(key)
	clear(iv)
	return d
}

// zeroize retires the key. It must be safe against concurrent seal/open
// users (session teardown races pumps), so it never nils the AEAD or
// clears the IV under them; users check retired and stop. The raw key
// copy is wiped; the AEAD's internal schedule cannot be.
func (d *dirKeys) zeroize() {
	d.retired.Store(true)
	clear(d.raw)
}

type sessionKeys struct {
	c2s, s2c           dirKeys
	earlyC2S, earlyS2C dirKeys
	hello              dirKeys
	transport, mode    byte
	sid                []byte // nil for TCP, 16 bytes for UDP
}

func (sk *sessionKeys) zeroizeAll() {
	sk.c2s.zeroize()
	sk.s2c.zeroize()
	sk.earlyC2S.zeroize()
	sk.earlyS2C.zeroize()
	sk.hello.zeroize()
}

func deriveKeys(psk, helloC, ephS, sid, shared []byte) *sessionKeys {
	th := sha256.New()
	th.Write([]byte("specter-v4"))
	th.Write(helloC)
	th.Write(ephS)
	th.Write(sid)
	ikm := append(append([]byte{}, shared...), psk...)
	prk := hkdf.Extract(sha256.New, ikm, th.Sum(nil))
	clear(ikm)
	sk := &sessionKeys{
		transport: helloC[1],
		mode:      helloC[2],
		sid:       sid,
		c2s:       makeDirKeys(hkdfExpand(prk, "c2s key", 32), hkdfExpand(prk, "c2s iv", 12)),
		s2c:       makeDirKeys(hkdfExpand(prk, "s2c key", 32), hkdfExpand(prk, "s2c iv", 12)),
	}
	nonce := helloC[7:23]
	hh := sha256.Sum256(helloC)
	info := append([]byte("specter-v4 early"), hh[:]...)
	eprk := hkdf.Extract(sha256.New, psk, nonce)
	// Bind the early secret to the hello transcript via an extra expand step.
	earlyPRK := hkdfExpand(eprk, string(info), 32)
	sk.earlyC2S = makeDirKeys(hkdfExpand(earlyPRK, "early c2s key", 32), hkdfExpand(earlyPRK, "early c2s iv", 12))
	sk.earlyS2C = makeDirKeys(hkdfExpand(earlyPRK, "early s2c key", 32), hkdfExpand(earlyPRK, "early s2c iv", 12))
	sk.hello = makeDirKeys(hkdfExpand(earlyPRK, "hello key", 32), hkdfExpand(earlyPRK, "hello iv", 12))
	clear(prk)
	clear(eprk)
	clear(earlyPRK)
	return sk
}

// earlyKeysOnly derives just the early/hello keys (needed before ephS exists
// for opening the UDP hello target / TCP early record).
func deriveEarlyKeys(psk, helloC []byte) (earlyC2S, earlyS2C, hello dirKeys) {
	nonce := helloC[7:23]
	hh := sha256.Sum256(helloC)
	info := append([]byte("specter-v4 early"), hh[:]...)
	eprk := hkdf.Extract(sha256.New, psk, nonce)
	earlyPRK := hkdfExpand(eprk, string(info), 32)
	earlyC2S = makeDirKeys(hkdfExpand(earlyPRK, "early c2s key", 32), hkdfExpand(earlyPRK, "early c2s iv", 12))
	earlyS2C = makeDirKeys(hkdfExpand(earlyPRK, "early s2c key", 32), hkdfExpand(earlyPRK, "early s2c iv", 12))
	hello = makeDirKeys(hkdfExpand(earlyPRK, "hello key", 32), hkdfExpand(earlyPRK, "hello iv", 12))
	clear(eprk)
	clear(earlyPRK)
	return
}

func (sk *sessionKeys) ad(dir, typ byte, seq uint64) []byte {
	ad := make([]byte, 0, 10+1+1+1+1+1+8+len(sk.sid))
	ad = append(ad, "specter-v4"...)
	ad = append(ad, wireVer, sk.transport, sk.mode, dir, typ)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	ad = append(ad, sb[:]...)
	ad = append(ad, sk.sid...)
	return ad
}

// nonceFor: IV XOR seq, where seq is the wire seq field as-is. UDP control
// datagrams (ACK/STATUS/CHALLENGE/PATHRESP/RST/UDPDG) encode their seq as
// (type<<56)|counter so nonces never repeat across types under one key;
// DATA/FIN share the plain data seq space (FIN consumes a seq).
func nonceFor(d *dirKeys, seq uint64) []byte {
	var nonce [12]byte
	copy(nonce[:], d.iv[:])
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= sb[i]
	}
	return nonce[:]
}

func sealWith(sk *sessionKeys, d *dirKeys, dir, typ byte, seq uint64, pt []byte) []byte {
	return d.aead.Seal(nil, nonceFor(d, seq), pt, sk.ad(dir, typ, seq))
}

func openWith(sk *sessionKeys, d *dirKeys, dir, typ byte, seq uint64, ct []byte) ([]byte, error) {
	if d.retired.Load() {
		return nil, errors.New("key retired")
	}
	return d.aead.Open(nil, nonceFor(d, seq), ct, sk.ad(dir, typ, seq))
}

// randRead is the randomness source for handshake and
// padding draws. A failure is returned to the caller,
// which fails that connection or datagram: panicking in
// a connection goroutine would take down every session
// the process serves.
var randRead = rand.Read

func genEphemeralErr() (priv, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err := randRead(priv); err != nil {
		clear(priv)
		return nil, nil, err
	}
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		clear(priv)
		return nil, nil, err
	}
	return priv, pub, nil
}

// genEphemeral is genEphemeralErr for callers that treat
// a nil pair as failure.
func genEphemeral() (priv, pub []byte) {
	priv, pub, _ = genEphemeralErr()
	return priv, pub
}

func x25519Shared(priv, pub []byte) ([]byte, bool) {
	shared, err := curve25519.X25519(priv, pub)
	if err != nil {
		return nil, false
	}
	var acc byte
	for _, b := range shared {
		acc |= b
	}
	if acc == 0 {
		return nil, false
	}
	return shared, true
}

// validatedEphCache remembers client ephemerals that
// already passed low-order validation. Validation is a
// property of the ephemeral alone, so a captured hello
// replayed for a RETRY answer does not pay two scalar
// multiplications and a randomness draw per replay;
// the session path still generates a fresh server
// ephemeral and shared secret for every admission.
// Bounded FIFO: distinct-ephemeral floods evict the
// oldest entries and pay validation again, never grow
// the cache past the cap.
var validatedEphCache = struct {
	mu    sync.Mutex
	seen  map[[32]byte]struct{}
	order [][32]byte
}{seen: map[[32]byte]struct{}{}}

const validatedEphCap = 8192

func ephValidated(pub []byte) bool {
	if len(pub) != 32 {
		return false
	}
	var key [32]byte
	copy(key[:], pub)
	validatedEphCache.mu.Lock()
	defer validatedEphCache.mu.Unlock()
	_, ok := validatedEphCache.seen[key]
	return ok
}

func markEphValidated(pub []byte) {
	if len(pub) != 32 {
		return
	}
	var key [32]byte
	copy(key[:], pub)
	validatedEphCache.mu.Lock()
	defer validatedEphCache.mu.Unlock()
	if _, ok := validatedEphCache.seen[key]; ok {
		return
	}
	validatedEphCache.seen[key] = struct{}{}
	validatedEphCache.order = append(validatedEphCache.order, key)
	if len(validatedEphCache.order) > validatedEphCap {
		delete(validatedEphCache.seen,
			validatedEphCache.order[0])
		validatedEphCache.order = popFront(validatedEphCache.order)
	}
}

// validateClientEph reports whether pub is a usable
// client ephemeral, without keeping any key material:
// the throwaway pair exists only to run the low-order
// check a RETRY answer requires before issuance.
func validateClientEph(pub []byte) bool {
	if ephValidated(pub) {
		return true
	}
	priv, _, err := genEphemeralErr()
	if err != nil {
		return false
	}
	shared, ok := x25519Shared(priv, pub)
	clear(priv)
	clear(shared)
	if ok {
		markEphValidated(pub)
	}
	return ok
}

// matchPSK trial-verifies the hello tag against every configured PSK
// without early exit. Returns the matched PSK or nil.
func matchPSK(helloC, tag []byte) []byte {
	var matched []byte
	for _, psk := range cfg.psks {
		expect := hmacSHA256(psk, []byte("specter-v4 client-hello"), helloC)[:16]
		if subtle.ConstantTimeCompare(expect, tag) == 1 {
			matched = psk
		}
	}
	return matched
}

func pskFingerprint(psk []byte) []byte {
	h := sha256.Sum256(psk)
	return h[:8]
}

func ipBytes(ip netip.Addr) []byte {
	ip = ip.Unmap()
	b := ip.AsSlice()
	return b
}

// Tickets are bound to the PSK, client IP, and mode they were issued for.
func makeTicket(psk []byte, clientIP netip.Addr, mode byte) []byte {
	t := make([]byte, 24)
	binary.BigEndian.PutUint32(t[0:4], uint32(time.Now().Unix()))
	mac := hmacSHA256(ticketKey, []byte("ticket"), t[0:4], pskFingerprint(psk), ipBytes(clientIP), []byte{mode})
	copy(t[4:20], mac[:16])
	return t
}

func validTicket(ticket, psk []byte, clientIP netip.Addr, mode byte) bool {
	if len(ticket) != 24 {
		return false
	}
	// Reserved bytes must be zero.
	if ticket[20] != 0 || ticket[21] != 0 || ticket[22] != 0 || ticket[23] != 0 {
		return false
	}
	issued := int64(binary.BigEndian.Uint32(ticket[0:4]))
	now := time.Now().Unix()
	if issued > now+5 || now-issued > 120 {
		return false
	}
	mac := hmacSHA256(ticketKey, []byte("ticket"), ticket[0:4], pskFingerprint(psk), ipBytes(clientIP), []byte{mode})
	return subtle.ConstantTimeCompare(mac[:16], ticket[4:20]) == 1
}

func targetHash(target []byte) []byte {
	h := sha256.Sum256(target)
	return h[:16]
}

// Cookies are bound to the PSK fingerprint, client
// address, hello nonce/ephemeral, sid, mode, and target,
// so a cookie cannot be replayed for another target or
// under another PSK.
func makeCookie(psk []byte, clientIP netip.Addr, clientPort int, nonce, ephC, sid []byte, mode byte, target []byte) (expiry uint32, cookie []byte) {
	expiry = uint32(time.Now().Add(60 * time.Second).Unix())
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], expiry)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(clientPort))
	cookie = hmacSHA256(cookieKey, []byte("cookie"), pskFingerprint(psk), ipBytes(clientIP), pb[:], nonce, ephC, sid, []byte{mode}, targetHash(target), eb[:])
	return expiry, cookie
}

func validCookie(psk []byte, clientIP netip.Addr, clientPort int, nonce, ephC, sid []byte, mode byte, target []byte, expiry uint32, cookie []byte) bool {
	if int64(expiry) < time.Now().Unix() {
		return false
	}
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], expiry)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(clientPort))
	expect := hmacSHA256(cookieKey, []byte("cookie"), pskFingerprint(psk), ipBytes(clientIP), pb[:], nonce, ephC, sid, []byte{mode}, targetHash(target), eb[:])
	return subtle.ConstantTimeCompare(expect, cookie) == 1
}

// randIntnErr returns a uniform value in [0, n). n must
// be positive.
func randIntnErr(n int) (int, error) {
	if n <= 1 {
		return 0, nil
	}
	limit := uint32(1<<32-1) - uint32(1<<32-1)%uint32(n)
	var b [4]byte
	for {
		if _, err := randRead(b[:]); err != nil {
			return 0, err
		}
		if v := binary.BigEndian.Uint32(b[:]); v < limit {
			return int(v % uint32(n)), nil
		}
	}
}

// Server padding draws use ranges common to every PSK. A
// per-PSK range would be narrow enough that a few dozen
// samples estimate its mean closely enough to link
// connections to one PSK; a common range with a
// per-connection uniform draw has the same distribution for
// every PSK, so samples converge to the common mean and
// carry no PSK identity.
const (
	commonPadMin   = 16
	commonPadMax   = 590
	commonHelloMin = 576
	commonHelloMax = 1214
)

// commonPadLenErr draws a reply padding length from the
// common range.
func commonPadLenErr() (int, error) {
	n, err := randIntnErr(commonPadMax - commonPadMin + 1)
	if err != nil {
		return 0, err
	}
	return commonPadMin + n, nil
}

func commonPadLen() int {
	n, _ := commonPadLenErr()
	return n
}

// serverPadOnesErr draws the one-bit ratio for one server
// pad from the full 400-600 permille band, independently
// per connection. A fixed per-PSK ratio is estimable from
// a handful of pads; a uniform draw over the band is not.
func serverPadOnesErr() (int, error) {
	n, err := randIntnErr(201)
	if err != nil {
		return 0, err
	}
	return 400 + n, nil
}

func serverPadOnes() int {
	n, _ := serverPadOnesErr()
	return n
}

// shapedPadErr returns n random bytes whose one-bit ratio
// sits within about two percent of onesPermille/1000. The
// padding is never a run of zero bytes. Bit selection uses
// a splitmix generator seeded from the pad bytes
// themselves: one batched random read per pad, never a
// random read per flipped bit, so a replayed hello cannot
// amplify into hundreds of thousands of random reads per
// second.
func shapedPadErr(n, onesPermille int) ([]byte, error) {
	if n <= 0 {
		return nil, nil
	}
	pad := make([]byte, n)
	if _, err := randRead(pad); err != nil {
		return nil, err
	}
	rng := splitmix{state: uint64(n) ^ 0x9e3779b97f4a7c15}
	for i := 0; i < n && i < 8; i++ {
		rng.state = rng.state<<8 | uint64(pad[i])
	}
	fastIntn := func(m int) int {
		if m <= 1 {
			return 0
		}
		return int(rng.next() % uint64(m))
	}
	bits := n * 8
	target := (bits*onesPermille + 500) / 1000
	// Jitter the target by up to one percent of the bits so the
	// ratio is near the target value without being exact.
	if jitter := bits / 100; jitter > 0 {
		target += fastIntn(2*jitter+1) - jitter
	}
	if target < 0 {
		target = 0
	}
	if target > bits {
		target = bits
	}
	ones := 0
	for _, b := range pad {
		ones += popcount8(b)
	}
	// Flip randomly chosen bits of the majority kind until the
	// count reaches the target. Each pass flips at most the
	// remaining difference, so this terminates in one pass.
	for tries := 0; ones != target && tries < 4; tries++ {
		wantOne := ones < target
		need := target - ones
		if need < 0 {
			need = -need
		}
		var pos []int
		for i := 0; i < bits; i++ {
			if (pad[i/8]>>(uint(i)%8))&1 == 1 != wantOne {
				pos = append(pos, i)
			}
		}
		for i := len(pos) - 1; i > 0; i-- {
			j := fastIntn(i + 1)
			pos[i], pos[j] = pos[j], pos[i]
		}
		if need > len(pos) {
			need = len(pos)
		}
		for _, i := range pos[:need] {
			pad[i/8] ^= 1 << (uint(i) % 8)
		}
		if wantOne {
			ones += need
		} else {
			ones -= need
		}
	}
	// Break up any run of four or more zero bytes, compensating
	// the one-bit count elsewhere so the ratio stays in band.
	for i := 0; i < n; {
		if pad[i] != 0 {
			i++
			continue
		}
		j := i
		for j < n && pad[j] == 0 {
			j++
		}
		for k := i + 3; k < j; k += 4 {
			pad[k] = 1 << uint(fastIntn(8))
			ones++
			for t := 0; t < 64; t++ {
				idx := fastIntn(n)
				if idx != k && popcount8(pad[idx]) >= 2 {
					// Clear one set bit in a byte that
					// stays nonzero.
					for bit := 0; bit < 8; bit++ {
						if pad[idx]&(1<<uint(bit)) != 0 {
							pad[idx] &^= 1 << uint(bit)
							ones--
							break
						}
					}
					break
				}
			}
		}
		i = j
	}
	if ones == 0 {
		pad[fastIntn(n)] = 1 << uint(fastIntn(8))
	}
	return pad, nil
}

// shapedPad is shapedPadErr for callers that treat a nil
// pad for a positive length as failure.
func shapedPad(n, onesPermille int) []byte {
	pad, _ := shapedPadErr(n, onesPermille)
	return pad
}

func popcount8(b byte) int {
	n := 0
	for b != 0 {
		n += int(b & 1)
		b >>= 1
	}
	return n
}

// decodeHelloPadLen reads the masked padding length from the fixed
// hello prefix: bytes 3:5 hold padLen XOR nonce[0:2], big-endian.
func decodeHelloPadLen(prefix []byte) (int, bool) {
	if len(prefix) < helloFixedLen {
		return 0, false
	}
	padLen := int(binary.BigEndian.Uint16(prefix[3:5]) ^ binary.BigEndian.Uint16(prefix[7:9]))
	if padLen > helloPadMax {
		return 0, false
	}
	return padLen, true
}

type helloInfo struct {
	helloC []byte
	psk    []byte
	nonce  []byte
	ephC   []byte
	ticket []byte
	padLen int
}

// parseHello validates a complete hello: the 79-byte fixed prefix,
// padLen shaped padding, then the 16-byte tag. The transcript and
// early keys cover the full helloC, padding included.
func parseHello(hello []byte) (*helloInfo, bool) {
	if len(hello) < helloFixedLen+helloTagLen {
		return nil, false
	}
	padLen, ok := decodeHelloPadLen(hello)
	if !ok || len(hello) != helloFixedLen+padLen+helloTagLen {
		return nil, false
	}
	helloC := hello[:helloFixedLen+padLen]
	if helloC[0] != wireVer {
		return nil, false
	}
	transport, mode := helloC[1], helloC[2]
	valid := (transport == transportTCP && (mode == modeMux || mode == modeSingle)) ||
		(transport == transportUDP && (mode == modeUDPStream || mode == modeUDPDgram || mode == modeUDPMux))
	if !valid {
		return nil, false
	}
	psk := matchPSK(helloC, hello[helloFixedLen+padLen:])
	if psk == nil {
		return nil, false
	}
	// Padding length is not authenticated shape: the tag
	// covers the hello as sent, and decodeHelloPadLen has
	// already bounded it. Accept any length in that bound,
	// so a peer drawing lengths from a PSK-independent
	// distribution is not rejected for its choice of range.
	full := append([]byte{}, helloC...)
	return &helloInfo{
		helloC: full,
		psk:    psk,
		nonce:  full[7:23],
		ephC:   full[23:55],
		ticket: full[55:79],
		padLen: padLen,
	}, true
}

// buildReply returns the 76-byte fixed reply (60-byte body plus
// 16-byte tag) followed by padLen shaped padding bytes. The body
// carries padLen masked with ephS[0:2]; the tag covers the body.
// A fresh ticket is minted only for a fresh hello nonce: the
// reply precedes FS proof, so minting on a replayed hello
// would renew a ticket for a presenter who proved nothing
// beyond holding a captured hello. A replay earns the zero
// ticket, which no later hello can present as valid.
func buildReply(psk, helloC, sid, ephS []byte, clientIP netip.Addr, earlyAccepted, mintTicket bool, padLen int) ([]byte, error) {
	if padLen < 0 {
		padLen = 0
	}
	ones, err := serverPadOnesErr()
	if err != nil {
		return nil, err
	}
	pad, err := shapedPadErr(padLen, ones)
	if err != nil {
		return nil, err
	}
	return buildReplyWithPad(psk, helloC, sid, ephS, clientIP,
		earlyAccepted, mintTicket, pad), nil
}

// buildReplyWithPad assembles the reply around padding
// drawn earlier, for a caller that must draw before
// recording admission state a failed draw would burn.
func buildReplyWithPad(psk, helloC, sid, ephS []byte, clientIP netip.Addr, earlyAccepted, mintTicket bool, pad []byte) []byte {
	padLen := len(pad)
	reply := make([]byte, 0, replyFixedLen+padLen)
	reply = append(reply, wireVer)
	reply = append(reply, ephS...)
	if mintTicket {
		reply = append(reply, makeTicket(psk, clientIP, helloC[2])...)
	} else {
		reply = append(reply, make([]byte, 24)...)
	}
	if earlyAccepted {
		reply = append(reply, 1)
	} else {
		reply = append(reply, 0)
	}
	masked := uint16(padLen) ^ binary.BigEndian.Uint16(ephS[0:2])
	var mb [2]byte
	binary.BigEndian.PutUint16(mb[:], masked)
	reply = append(reply, mb[:]...)
	tag := hmacSHA256(psk, []byte("specter-v4 server-hello"), helloC, sid, reply)[:16]
	reply = append(reply, tag...)
	reply = append(reply, pad...)
	return reply
}

// replyPadLenForUDPErr draws a reply padding length from
// the common range, capped so the whole reply datagram
// (sid plus reply) stays within three times the hello
// datagram. The draw is uniform over the truncated range:
// clamping a draw to the cap would pile all probability
// mass above it onto exactly the cap. The distribution is
// identical for every PSK at a given hello length.
func replyPadLenForUDPErr(helloLen int) (int, error) {
	capPad := 3*helloLen - 16 - replyFixedLen
	if capPad < 0 {
		return 0, nil
	}
	lo := commonPadMin
	if capPad < lo {
		lo = 0
	}
	hi := commonPadMax
	if hi > capPad {
		hi = capPad
	}
	n, err := randIntnErr(hi - lo + 1)
	if err != nil {
		return 0, err
	}
	return lo + n, nil
}

func replyPadLenForUDP(helloLen int) int {
	n, _ := replyPadLenForUDPErr(helloLen)
	return n
}

// retryTotalLenErr draws a RETRY datagram length uniformly
// from the common UDP hello range truncated at the hello
// length, so a RETRY never amplifies and no probability
// mass piles onto exactly the hello length. The floor is
// 128 bytes when the hello allows it. As with the reply
// pad, the draw is PSK-independent.
func retryTotalLenErr(helloLen int) (int, error) {
	lo := commonHelloMin
	if lo > helloLen {
		lo = helloLen
	}
	if lo < 128 && helloLen >= 128 {
		lo = 128
	}
	hi := commonHelloMax
	if hi > helloLen {
		hi = helloLen
	}
	if hi < lo {
		hi = lo
	}
	n, err := randIntnErr(hi - lo + 1)
	if err != nil {
		return 0, err
	}
	return lo + n, nil
}

func retryTotalLen(helloLen int) int {
	n, _ := retryTotalLenErr(helloLen)
	return n
}

// ---- TCP record layer ----

type splitmix struct{ state uint64 }

func (s *splitmix) next() uint64 {
	s.state += 0x9e3779b97f4a7c15
	z := s.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func bucketPad(total int, full bool, rng *splitmix) int {
	if full {
		return 0
	}
	step := 256
	if total < 1024 {
		step = 64
	} else if total < 4096 {
		step = 128
	}
	pad := (step - total%step) % step
	pad += int(rng.next() % uint64(step))
	return pad
}

// maxBucketPad is the worst-case padding bucketPad can add for a record
// whose unpadded wire length is total. Writers budget with it so a batch
// never exceeds its byte cap once padding is applied.
func maxBucketPad(total int, full bool) int {
	if full {
		return 0
	}
	step := 256
	if total < 1024 {
		step = 64
	} else if total < 4096 {
		step = 128
	}
	return 2*step - 2
}

var bufPool = sync.Pool{New: func() interface{} {
	b := make([]byte, 0, 64<<10)
	return &b
}}

func getBuf() *[]byte { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) {
	clear((*b)[:cap(*b)])
	*b = (*b)[:0]
	bufPool.Put(b)
}

// recordWriter seals records with a per-direction counter. Not safe for
// concurrent use; callers serialize (mutex or single writer goroutine).
type recordWriter struct {
	sk        *sessionKeys
	keys      *dirKeys
	seq       uint64
	rng       splitmix
	maxData   int
	exhausted bool
}

func newRecordWriterErr(sk *sessionKeys, keys *dirKeys, maxData int) (*recordWriter, error) {
	var seed [8]byte
	if _, err := randRead(seed[:]); err != nil {
		return nil, err
	}
	return &recordWriter{sk: sk, keys: keys, maxData: maxData, rng: splitmix{state: binary.BigEndian.Uint64(seed[:])}}, nil
}

// newRecordWriter is newRecordWriterErr for callers that
// treat a nil writer as failure.
func newRecordWriter(sk *sessionKeys, keys *dirKeys, maxData int) *recordWriter {
	w, _ := newRecordWriterErr(sk, keys, maxData)
	return w
}

// appendRecord seals one record onto dst.
func (w *recordWriter) appendRecord(dst []byte, typ byte, data []byte) []byte {
	out, _ := w.appendRecordOK(dst, typ, data)
	return out
}

// appendRecordOK seals one record onto dst and
// reports whether it was written: a retired key or an
// oversize record is omitted silently, and callers
// settling charges or completion callbacks for the
// record must not settle them for a record that never
// reached the wire.
func (w *recordWriter) appendRecordOK(dst []byte, typ byte, data []byte) ([]byte, bool) {
	if w.seq >= seqCeiling {
		w.exhausted = true
		return dst, false
	}
	if w.keys.retired.Load() {
		// A retired key omits the record at
		// teardown; that is not an oversize drop
		// and must not inflate its count.
		return dst, false
	}
	if len(data) > w.maxData {
		statInc("record_oversize_drop")
		return dst, false
	}
	full := len(data) >= w.maxData
	total := 2 + 16 + 3 + len(data)
	pad := bucketPad(total, full, &w.rng)
	ptLen := 3 + len(data) + pad
	dst = append(dst, byte((ptLen+16)>>8), byte(ptLen+16))
	start := len(dst)
	dst = append(dst, make([]byte, ptLen+16)...)
	pt := dst[start : start+ptLen]
	pt[0] = typ
	binary.BigEndian.PutUint16(pt[1:3], uint16(len(data)))
	copy(pt[3:], data)
	// Pad bytes are already zero.
	ct := w.keys.aead.Seal(pt[:0], nonceFor(w.keys, w.seq), pt, w.sk.ad(1, 0, w.seq))
	_ = ct
	w.seq++
	return dst, true
}

type recordReader struct {
	br      *bufio.Reader
	sk      *sessionKeys
	keys    *dirKeys
	seq     uint64
	maxData int
	buf     []byte
}

func newRecordReader(br *bufio.Reader, sk *sessionKeys, keys *dirKeys, maxData int) *recordReader {
	return &recordReader{br: br, sk: sk, keys: keys, maxData: maxData}
}

var errBadRecord = errors.New("bad record")

// read returns type and data (valid until next read).
func (r *recordReader) read() (byte, []byte, error) {
	if r.seq >= seqCeiling {
		return 0, nil, errBadRecord
	}
	if r.keys.retired.Load() {
		return 0, nil, errBadRecord
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	bodyLen := int(binary.BigEndian.Uint16(hdr[:]))
	maxBody := 16 + 3 + r.maxData + 512
	if bodyLen < 16+3 || bodyLen > maxBody {
		return 0, nil, errBadRecord
	}
	if cap(r.buf) < bodyLen {
		r.buf = make([]byte, bodyLen)
	}
	body := r.buf[:bodyLen]
	if _, err := io.ReadFull(r.br, body); err != nil {
		return 0, nil, err
	}
	pt, err := r.keys.aead.Open(body[:0], nonceFor(r.keys, r.seq), body, r.sk.ad(0, 0, r.seq))
	if err != nil {
		return 0, nil, errBadRecord
	}
	if len(pt) < 3 {
		return 0, nil, errBadRecord
	}
	dlen := int(binary.BigEndian.Uint16(pt[1:3]))
	if dlen > r.maxData || 3+dlen > len(pt) {
		return 0, nil, errBadRecord
	}
	pad := pt[3+dlen:]
	// Zero padding up to 512 bytes is accepted on any
	// record, full records included; the reference
	// sender simply does not pad full records.
	if len(pad) > 512 {
		return 0, nil, errBadRecord
	}
	for _, b := range pad {
		if b != 0 {
			return 0, nil, errBadRecord
		}
	}
	r.seq++
	return pt[0], pt[3 : 3+dlen], nil
}

func tuneTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
}

// tuneTrunkTCP bounds a mux trunk's kernel queues. Autotuned buffers
// can hold seconds of bulk data on a slow link, and every new stream's
// SYNACK/DATA waits behind it in TCP order; writer priority cannot
// overtake bytes already in the kernel queue. Buffers start at 16KiB
// (Linux doubles the request, so ~32KiB effective, ~0.65s at
// 400kbit/s) and trunkBufTuner grows them only when the measured
// trunk rate proves the link is fast. The receive window clamp
// starts at the floor level's usable window and tracks the read
// level from there: setting SO_RCVBUF locks out receive
// autotuning, so without the clamp the advertised window stays
// at its initial value however far the tuner grows the buffer,
// and the peer's send window caps the trunk near the floor
// window per RTT on a long path.
func tuneTrunkTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		_ = tc.SetWriteBuffer(16 << 10)
		_ = tc.SetReadBuffer(16 << 10)
		_ = setWindowClamp(c, trunkWindowClamp(16<<10))
	}
}

// trunkWindowClamp is the advertised-window ceiling for
// a read level: the usable window, five quarters of the
// request, under the doubled effective buffer. The
// ceiling level admits about 1.25MiB of window.
func trunkWindowClamp(level int) int {
	return level + level/4
}

// setWindowClamp sets TCP_WINDOW_CLAMP, the ceiling the
// advertised receive window may grow to, and reads it
// back: a setsockopt success the kernel then adjusted
// would leave the advertised window at a size the tuner
// does not claim. It tracks the read level on every
// resize, growth and shrink alike, so the window the
// peer may fill always matches the buffer the tuner
// has proven.
func setWindowClamp(c net.Conn, clamp int) bool {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return false
	}
	var setErr error
	got := 0
	_ = raw.Control(func(fd uintptr) {
		setErr = unix.SetsockoptInt(int(fd),
			unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, clamp)
		if setErr == nil {
			got, setErr = unix.GetsockoptInt(int(fd),
				unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
		}
	})
	return setErr == nil && got == clamp
}

// trunkBufWant sizes the socket buffer request to ~250ms of the
// measured rate, clamped. Fixed rate thresholds self-cap at high
// RTT: a 32KiB effective buffer at 300ms RTT clocks at most
// ~109KB/s, below a 128KB/s growth threshold, so the buffer could
// never grow. Rate-proportional sizing always can: the effective
// buffer (Linux doubles the request) holds ~500ms of rate, above
// the BDP of any path under 500ms RTT, so each level proves the
// next. A 400kbit/s link measures 50KB/s and stays at the floor.
func trunkBufWant(rate float64) int {
	return trunkBufWantRTT(rate, 0)
}

// trunkBufWantRTT adds the propagation delay to the
// sizing, capped so the usable window holds the BDP
// plus about 50ms of queue, not two whole BDPs. Both
// directions divide by the usable-window ratio, five
// quarters: the peer's advertised window is clamped to
// five quarters of its read level, so a write level
// sized by the doubled effective buffer (dividing by
// two) admits a rate whose next want quantizes a level
// down, the smaller level admits less, and the coupled
// pair oscillates or collapses toward the floor even
// though each direction looks stable alone. Dividing
// by five quarters makes the window a level admits
// size a want at or above that level in both
// directions. Rate alone self-caps on a long path, and
// a full-BDP request overshoots into a queue the next
// low window then shrinks away; the queue cap plus the
// jump and saturation probe below still prove growth
// at any RTT, while a demand-limited rate on a
// genuinely slow path, whose min-RTT excludes its own
// queueing, stays near the floor because its BDP is
// small: 50KB/s at 185ms is a 9KiB BDP.
const (
	trunkBufMin = 16 << 10
	trunkBufMax = 1 << 20
	// trunkUsableRatio is the usable window per unit
	// of request level: the advertised-window clamp
	// is five quarters of the read level, under the
	// doubled effective buffer.
	trunkUsableRatio = 1.25
)

// trunkBufLevels are the request levels, in finer than
// doubling steps so a BDP want just past a level does
// not double the usable window (and the queue behind
// it) on a long path. The probe and jump still move
// in doublings where the evidence carries them; the
// finer steps are where a proven rate settles. Levels
// under the floor exist only for the proven-slow
// drain: a slow link whose floor window queues
// hundreds of milliseconds steps down through them
// under a queue verdict, never by sizing alone.
var trunkBufLevels = []int{
	6 << 10, 8 << 10, 10 << 10, 12 << 10, 14 << 10,
	16 << 10, 20 << 10, 24 << 10, 32 << 10, 40 << 10,
	48 << 10, 64 << 10, 80 << 10, 96 << 10, 128 << 10,
	160 << 10, 192 << 10, 256 << 10, 320 << 10,
	384 << 10, 512 << 10, 640 << 10, 768 << 10,
	1 << 20,
}

func trunkBufWantRTT(rate float64, minRTT time.Duration) int {
	return trunkBufWantDiv(rate, minRTT, trunkUsableRatio)
}

// trunkBaselineBand is how far a recent sample may sit
// above the propagation baseline and still confirm it.
// A quarter of the baseline is a confirmation band of
// 175ms on a 700ms route, wide enough to confirm a
// route that lengthened by 150ms forever; a tenth,
// with a 25ms floor for short paths, still absorbs
// the queue allowance the sizing itself holds.
func trunkBaselineBand(baseline time.Duration) time.Duration {
	if band := baseline / 10; band > 25*time.Millisecond {
		return band
	}
	return 25 * time.Millisecond
}

// trunkBufWantRead sizes the read request by the usable
// window, not the effective buffer: the advertised window
// is clamped to five quarters of the request, so dividing
// by two sized the window to about five eighths of
// rate*(minRTT+50ms). In closed loop that window caps the
// measured rate below the rate that sized it, the next
// want shrinks a level, the smaller window caps the rate
// further, and the level collapses toward the floor until
// a probe excursion restarts the cycle. Dividing by five
// quarters makes the clamped window itself hold the BDP
// plus about 50ms of queue, so the rate a level admits
// sizes a want at or above that level and the fixed point
// is stable.
func trunkBufWantRead(rate float64, minRTT time.Duration) int {
	return trunkBufWantDiv(rate, minRTT, trunkUsableRatio)
}

func trunkBufWantDiv(rate float64, minRTT time.Duration,
	div float64) int {
	if div <= 0 {
		div = 1
	}
	want := int(rate * 0.25)
	if minRTT > 0 {
		// The sizing allowance is 50ms of queue
		// past the BDP: a smaller allowance
		// quantizes a level under the want on a
		// lengthened route whose baseline has not
		// learned yet, and the window caps the
		// tail under the link rate. Sizing never
		// goes under the floor; only the
		// proven-slow drain steps there.
		want = int(rate * (minRTT + 50*time.Millisecond).Seconds() /
			div)
	}
	for _, level := range trunkBufLevels {
		if level < trunkBufMin {
			continue
		}
		if want <= level {
			return level
		}
	}
	return trunkBufMax
}

// trunkBufIdleDecayLevel decays a proven level over a
// long idle gap, halving it per 30 seconds of idle, to
// the floor. A level proven before the gap says nothing
// about the path after it, and standing at full size it
// lets the first resumed burst queue a whole proven
// buffer ahead of interactive streams. Short gaps keep
// the level: the ramp is not restarted for a pause
// between bursts.
func trunkBufIdleDecayLevel(level int, idle time.Duration) int {
	for steps := int(idle / (30 * time.Second)); steps > 0 &&
		level > trunkBufMin; steps-- {
		level = trunkBufLevelDown(level / 2)
	}
	if level < trunkBufMin && level > 0 {
		level = trunkBufMin
	}
	return level
}

// trunkInfoSample is one TCP_INFO reading: the lifetime
// minimum RTT, the smoothed recent RTT, and cumulative
// acknowledged and received byte counters. Min_rtt can
// never rise when a route lengthens, so the recent sample
// is what lets a stale baseline expire. The byte counters
// are exact wire counters; the kernel delivery-rate
// estimate is not used, because it dips falsely between
// ACK bursts and a dip read as a low window shrinks a
// proven buffer back toward the floor.
type trunkInfoSample struct {
	minRTT     time.Duration
	recentRTT  time.Duration
	acked      uint64
	ackedOK    bool
	received   uint64
	receivedOK bool
}

func trunkTCPInfo(c net.Conn) trunkInfoSample {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return trunkInfoSample{}
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return trunkInfoSample{}
	}
	var sample trunkInfoSample
	_ = raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd),
			unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		us := func(v uint32) time.Duration {
			if v == 0 ||
				v >= uint32(time.Hour/time.Microsecond) {
				return 0
			}
			return time.Duration(v) * time.Microsecond
		}
		sample.minRTT = us(info.Min_rtt)
		sample.recentRTT = us(info.Rtt)
		sample.acked = info.Bytes_acked
		sample.ackedOK = true
		sample.received = info.Bytes_received
		sample.receivedOK = true
	})
	return sample
}

// trunkBufActual reads back the effective socket buffer
// size and the effective-to-requested factor. Linux
// doubles the request for per-buffer overhead.
func trunkBufActual(c net.Conn, write bool) (int, int, bool) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return 0, 0, false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	opt := unix.SO_RCVBUF
	if write {
		opt = unix.SO_SNDBUF
	}
	size := 0
	var getErr error
	_ = raw.Control(func(fd uintptr) {
		size, getErr = unix.GetsockoptInt(int(fd),
			unix.SOL_SOCKET, opt)
	})
	if getErr != nil || size <= 0 {
		return 0, 0, false
	}
	return size, 2, true
}

// trunkBufLevelDown quantizes a request size down to a
// tuner level, the floor when it is below every level.
func trunkBufLevelDown(size int) int {
	level := 6 << 10
	for _, l := range trunkBufLevels {
		if size >= l {
			level = l
		}
	}
	return level
}

// trunkBufLevelUp is the next finer level above size,
// the ceiling itself when size is already there.
func trunkBufLevelUp(size int) int {
	for _, l := range trunkBufLevels {
		if l > size {
			return l
		}
	}
	return trunkBufMax
}

// trunkBufTuner adapts trunk socket buffers to measured rate,
// per direction: slow links keep a small kernel queue so new
// streams are not stuck behind seconds of bulk; fast links grow
// buffers for throughput. Each direction carries its own window,
// level, and idle clock, so a download-only trunk does not grow
// the read queue, an upload-only trunk does not grow the write
// queue, and a direction that sat idle restarts its window
// instead of diluting its next burst across the idle gap or
// counting that gap as a low-rate window. The first window
// after a start or idle gap is a warmup window and changes
// nothing: write completions in it measure the kernel queue
// filling, not the link, so a slow path whose queue accepts
// a full buffer at once reads several times its real rate
// there, and only the next window, clocked by ACKs or by
// arrivals, proves the rate growth may follow. Growth is
// then bounded to four times the level per window however
// the sizing rules stack; shrink requires four consecutive
// low windows, so an idle window does not re-cap the next
// burst, but a path that durably downgraded does not keep a
// fast link's kernel queue standing ahead of interactive
// streams forever.
type trunkBufDir struct {
	start      time.Time
	last       time.Time
	bytes      int64
	level      int
	lowWindows int
	warmup     bool
	// minRTT is the propagation baseline and minRTTAt
	// when a recent sample last confirmed it; recentMin
	// is the smallest recent sample since confirmation
	// stopped. lifeMinRTT is the smallest lifetime-
	// minimum sample ever reported: after the baseline
	// expires upward on a lengthened route, the same
	// lifetime minimum keeps being reported, and only
	// a sample below every previous one, or a recent
	// sample confirming the lower value, may pull the
	// baseline back down.
	minRTT     time.Duration
	minRTTAt   time.Time
	recentMin  time.Duration
	lifeMinRTT time.Duration
	// suspectWindows counts consecutive mature
	// windows whose recent sample sits far above the
	// baseline on an unloaded window, the signature
	// of a route that lengthened: the baseline was
	// confirmed by unloaded traffic right up to the
	// change, so waiting out the ordinary expiry
	// clock judges shrink against the stale baseline
	// for its whole span and collapses the level.
	// downWindows is the mirror: consecutive recent
	// samples far below the baseline, a route that
	// shortened above the lifetime minimum, which
	// the reseed rule alone can never learn.
	suspectWindows int
	downWindows    int
	downLast       time.Duration
	// satWindows counts consecutive mature windows
	// whose BDP sits within a quarter of the usable
	// window without reaching the strong saturation
	// mark. A depressed rate a few percent under the
	// window cap never reaches the strong mark, so
	// persistence at the weak mark is its evidence.
	// deepSatWindows is the slower tier below it:
	// a rate depressed further under the cap sits
	// past the deep mark of the usable window, and
	// longer persistence there earns the probe,
	// while a genuinely slow path whose BDP is
	// under that mark never accumulates it.
	// deepChain records that the standing level was
	// reached by a deep probe: a quantization trap
	// there re-earns its next step on the shorter
	// persistence, while a settled demand-limited
	// level in the same BDP range, which looks
	// identical in one window, must persist far
	// longer before its excursion.
	satWindows     int
	deepSatWindows int
	deepChain      bool
	// excessWindows counts consecutive mature windows
	// whose recent sample sits far above the baseline
	// while the window is full by that sample: the
	// excess is then as consistent with queue the
	// standing window holds as with a lengthened
	// route, and neither expiry nor shrink may judge
	// it until a route probe separates the two. The
	// route probe steps the level one finer level,
	// up where the want still reaches half the level
	// and down where it does not, and reads the
	// response: queue delay moves with the window
	// while route delay stands still. routeFromLevel,
	// routeRate, and routeRecent record the step's
	// starting point, routeDelta its signed usable-
	// window change, and routeWindows the mature
	// windows since it landed. A queue verdict sets
	// queueUntil, queueRate, queueLevel, and
	// queueRecent: expiry and re-probing stay gated
	// near that rate, at or below that level, and
	// near that sample until the deadline, and the
	// want does not regrow past that level while
	// the verdict still explains the window, so a
	// slow link whose floor window stands in queue
	// does not ratchet its baseline or cycle the
	// probe. A rate far under the verdict rate or
	// a sample far past the verdict sample is new
	// evidence the verdict does not explain, and
	// re-arms the probe. queueDrain records a
	// verdict whose queue was never separated from
	// a shortened route hiding behind it: when its
	// gate expires at a still-full window, one
	// drain step re-probes instead of regrowing
	// into the queue first.
	excessWindows  int
	routeFromLevel int
	routeRate      float64
	routeRecent    time.Duration
	routeMin       time.Duration
	routeMax       time.Duration
	// routeSum and routeRateSum accumulate the
	// verdict windows' samples and rates: the
	// verdict judges their averages, so one jittered
	// sample or rate at the verdict window does not
	// decide it, and the gate keys to the average
	// sample and rate it was reached at.
	routeSum     time.Duration
	routeRateSum float64
	routeDelta   int
	routeWindows int
	routeAt      time.Time
	queueUntil   time.Time
	queueRate    float64
	queueLevel   int
	queueRecent  time.Duration
	queueDrain   bool
	// queueInvalidWindows counts consecutive mature
	// windows whose rate collapsed under the scaled
	// verdict rate with excess standing, and
	// queueInvalidMin and queueInvalidMax bound
	// that run's sample: a sample swinging far
	// outside the run's range restarts it, since
	// other traffic swinging across the bottleneck
	// collapses the rate and inflates the sample
	// together for a few seconds at a time, and
	// re-probing every swing churned the level
	// without learning anything the verdict had
	// not already judged. A severe collapse, or a
	// sample far past any route the baseline could
	// expire to, persists far longer before it
	// re-arms the probe; a lengthened route stands
	// collapsed at a stable sample through it.
	queueInvalidWindows int
	queueInvalidMin     time.Duration
	queueInvalidMax     time.Duration
	// drainSample and drainCount record consecutive
	// drain verdicts whose sample stood unmoved: a
	// second such verdict at a lower level is route
	// evidence the first could not separate from
	// its allowance queue, and expires the baseline
	// to that sample instead of re-arming the gate
	// lower again. sampleMin and sampleMinAt are
	// the smallest recent sample of the last few
	// seconds: a minimum confirming the baseline
	// while the mean sample stands in excess is
	// jitter, and the mean excess alone does not
	// block growth. routeVerdictAt and growAt anchor
	// resize dwell, so traffic swinging across the
	// bottleneck cannot resize the level on every
	// swing. baselineShiftAt is when the baseline
	// last moved by more than a factor of two:
	// sizing then applies at once, uncapped by a
	// verdict the old baseline produced.
	// baselineShiftDown records that the shift was
	// a shortening: the standing sample then
	// carries the old level's queue over the new
	// route, and expiry up into it would absorb
	// that queue as the baseline again.
	drainSample       time.Duration
	drainCount        int
	routeInvalid      bool
	deepFromLevel     int
	deepRate          float64
	sampleMin         time.Duration
	sampleMinAt       time.Time
	routeVerdictAt    time.Time
	growAt            time.Time
	baselineShiftAt   time.Time
	baselineShiftDown bool
	// queueCap records a queue verdict, as opposed
	// to a flat verdict that proved the baseline:
	// only a queue verdict holds the want at its
	// level, since a flat verdict's level can be a
	// drained floor the sizing want must regrow
	// past to serve the rate.
	queueCap bool
	// queueWant and queueFromLevel record the sizing
	// want and the pre-step level a queue verdict was
	// reached at: the verdict floor holds the want at
	// the smaller of its level and the larger of those
	// two, so an excursion the verdict judged is not
	// floored back up to its own queue. queueSince is
	// when the standing verdict was reached.
	queueWant      int
	queueFromLevel int
	queueSince     time.Time
	// queueFloorHeld records a verdict whose rate
	// held across the step: the smaller level
	// serves the same rate, so the floor may gate
	// there instead of at the excursion level.
	queueFloorHeld bool
	// queueFromDrain records a verdict reached by
	// a down step: its drain chain is still
	// separating queue from a stale baseline, and
	// a share step up would mask that separation.
	queueFromDrain bool
	// routeRearm records a verdict whose sample was
	// still moving monotonically across a large range
	// when it fell due: the step was armed
	// mid-transition and separated nothing, so the
	// probe steps again from the settled sample
	// instead of gating on its own transition.
	// routeRearmDir is the step direction and
	// routeRearms bounds consecutive re-arms.
	routeRearm    bool
	routeRearmDir int
	routeRearms   int
	// shareAt, shareFromLevel, and shareRate record
	// a share probe: one level up under a stable
	// window-capped excess a queue verdict already
	// judged, where other traffic in the same queue
	// holds the rate under the sizing want. A rate
	// rise proves the step bought share and rekeys
	// the verdict there; no rise suppresses the
	// next share probe for minutes.
	shareAt            time.Time
	shareFromLevel     int
	shareRate          float64
	shareProveWindows  int
	shareSuppressUntil time.Time
	// shareChain records a share step that bought
	// rate under a deep excess: the next step
	// re-earns on a shorter cadence, so escaping a
	// deep share collapse climbs instead of
	// restarting the full stability span per level.
	shareChain bool
	// shareStableSince is when share steps first
	// started buying rate under the standing
	// excess; a verdict audit waits for that
	// stability instead of draining the ramp.
	shareStableSince time.Time
	// shareDeepSteps bounds deep-tier steps per
	// escape episode: past it the ordinary gates
	// govern, so buying share does not become an
	// unbounded window arms race against the queue.
	shareDeepSteps int
	shareDeepAt    time.Time
	// suspectMin is the smallest suspect sample in
	// the standing suspect run, and driftWindows
	// counts consecutive unloaded low-rate windows
	// whose recent sample sits above the baseline
	// inside its confirmation band. A suspect run
	// whose sample keeps rising is a queue building,
	// not a route standing still, so it restarts
	// instead of expiring the baseline to a queued
	// sample; drift inside the band is learned from
	// the smallest sample once it persists, since
	// confirmation alone would refresh the expiry
	// clock on a baseline the path has moved past.
	suspectMin   time.Duration
	driftWindows int
	// drainPending records a down-step route probe
	// whose queue verdict left the sample still
	// proving queue or a stale-high baseline: the
	// next mature window steps down again while the
	// rate holds, draining a standing queue a
	// shortened route hides behind, until the
	// window cap bites or the sample settles within
	// the sizing allowance. drainRate is the rate
	// the verdict held at.
	drainPending bool
	drainRate    float64
	// auditUntil spaces baseline audit drain steps,
	// auditRate is the rate an audit chain started
	// at, and auditActive marks a chain in progress:
	// a baseline far above the lifetime minimum at a
	// full window may be queue the window itself
	// holds over a shorter route, and only draining
	// the window separates the two.
	auditUntil  time.Time
	auditRate   float64
	auditActive bool
	// floorAuditAt spaces floor verdict audit steps
	// on their own clock: a deep audit's spacing
	// must not block the floor step that finishes a
	// depression drain, and the floor step must not
	// cycle against probe returns.
	floorAuditAt time.Time
	// probeFromLevel and probeRate record a probe
	// growth and the rate it was tried at. A shrink
	// back to that level at about that rate is the
	// probe's negative result, and suppresses the
	// next probe far longer than an ordinary shrink:
	// a demand-limited BDP near the usable window
	// looks exactly like a depressed capped rate
	// until probed, and re-probing it on the short
	// cooldown is a grow/shrink cycle at constant
	// demand.
	probeFromLevel int
	probeRate      float64
	// probeProveWindows counts mature windows at
	// the quantized want with an allowance sample,
	// the persistence that proves a probe level
	// no shrink can return.
	probeProveWindows int
	// provenAt and provenLevel anchor idle decay to
	// the last window that proved the standing level,
	// not to the last byte: a trickle spaced just
	// past the idle-gap restart would otherwise reset
	// the decay clock forever and keep a level no
	// bulk window has proven since.
	provenAt    time.Time
	provenLevel int
	// wireBase and wireAt anchor the wire-byte rate:
	// acknowledged bytes for write, received for read.
	wireBase uint64
	wireAt   time.Time
	wireSeen bool
	// wireDipSince is when the wire counter first
	// read below its anchor: a dip that outlasts
	// the baseline RTT is a new anchor, not a
	// transient estimate, and holding the old one
	// freezes growth and shrink alike.
	wireDipSince time.Time
	// maxLevel is a readback-proven kernel ceiling
	// and maxLevelAt when it was proven; the ceiling
	// expires so a raised system limit is re-probed
	// instead of capping the trunk for its whole life.
	maxLevel   int
	maxLevelAt time.Time
	// probeSuppressUntil, probeSuppressRate, and
	// probeSuppressLevel record a shrink at a
	// measured rate and from a measured level: jump
	// and probe growth past the BDP want is
	// suppressed at about that rate, and at or below
	// that level at any rate, until the deadline, so
	// a demand-limited rate whose BDP sits near the
	// usable window does not cycle grow, shrink, and
	// grow again. Keying only to the rate let demand
	// oscillating past the bypass margin re-probe on
	// every swing; BDP-want growth itself is never
	// suppressed, so a genuine demand rise still
	// grows to its want while the probe waits. Only
	// the deadline, or an idle gap, clears it.
	probeSuppressUntil time.Time
	probeSuppressRate  float64
	probeSuppressLevel int
	// synced records that a resize has landed on the
	// socket, so the standing level is known to match
	// the buffer and the window clamp. Until then the
	// first window close applies the standing level
	// itself: the initial socket setup is best-effort,
	// and a failed initial buffer or clamp would
	// otherwise never be retried while the want equals
	// the floor. applyRetryAt and applyBackoff space
	// retries after a failed resize, doubling from one
	// second to a 30-second ceiling, so a persistently
	// failing setsockopt is not re-issued every window.
	synced       bool
	applyRetryAt time.Time
	applyBackoff time.Duration
	// rate is the last proven window rate and want
	// the level it sized; clampLevel is the window
	// clamp last verified on the socket. The counters
	// record resize and evidence outcomes so a
	// collapsed trunk's mode is visible in stats:
	// whether it never probes, probes and shrinks,
	// loses its baseline to expiry, or is held by a
	// dipping or missing wire counter.
	rate          float64
	want          int
	clampLevel    int
	grows         int
	shrinks       int
	probes        int
	applyFails    int
	expiries      int
	reseedBlocked int
	wireDips      int
	wireMissing   int
}

type trunkBufTuner struct {
	mu    sync.Mutex
	read  trunkBufDir
	write trunkBufDir
}

// levelFor reports the current buffer request level
// for a direction, zero before the first window closes.
// A direction whose level was last proven long ago
// reports its decayed level, matching the decay the
// next observation applies to the socket, so batch
// sizing on resume is not sized from a level proven
// before the gap. Decay runs from the last proving
// window, not the last byte, so trickle traffic spaced
// past the idle restart does not hold the level up.
func (b *trunkBufTuner) levelFor(write bool) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	dir := &b.read
	if write {
		dir = &b.write
	}
	if !dir.provenAt.IsZero() && dir.provenLevel > 0 {
		return trunkBufIdleDecayLevel(dir.provenLevel,
			time.Since(dir.provenAt))
	}
	if dir.last.IsZero() {
		return dir.level
	}
	return trunkBufIdleDecayLevel(dir.level,
		time.Since(dir.last))
}

// minRTTFor reports the propagation baseline of the
// direction observed most recently, for grant sizing.
// Taking the smaller of the two let an idle direction's
// stale baseline, from a route the trunk no longer
// uses, size grants against a path that is gone; the
// freshest direction's baseline is the current route
// evidence either way it moved.
func (b *trunkBufTuner) minRTTFor() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	read, write := &b.read, &b.write
	if read.minRTT == 0 {
		return write.minRTT
	}
	if write.minRTT == 0 {
		return read.minRTT
	}
	if write.last.After(read.last) {
		return write.minRTT
	}
	return read.minRTT
}

// trunkBufStat records a tuner counter under its
// direction, so read and write outcomes are not merged
// into one number that cannot say which direction is
// pinned.
func trunkBufStat(write bool, name string) {
	if write {
		statInc(name + "_write")
	} else {
		statInc(name + "_read")
	}
}

// applyLocked sets the socket buffer to level and
// returns the level the socket actually took, verified
// by readback: kernels clamp the request to a system
// ceiling silently, and a tuner believing the requested
// level sizes batches and growth ratios from a buffer
// that does not exist. A clamped growth records the
// ceiling so later windows stop asking past it until
// it expires and is re-probed, and a failed apply
// keeps the old level. A read resize also moves the
// advertised-window clamp to the honored level, growth
// and shrink alike: SO_RCVBUF alone locks out receive
// autotuning and leaves the advertised window at its
// initial value, so a grown buffer the peer may never
// fill proves nothing. The buffer and the clamp move
// as one resize: growth sets the buffer first and
// shrink sets the clamp first, so the advertised
// window never exceeds the buffer behind it, and a
// failure partway rolls the part that moved back to
// the standing level instead of leaving the pair
// mismatched under a level the tuner does not claim.
// A failed resize is retried after a backoff, not on
// every window. Caller holds b.mu; setsockopt and the
// readback are both immediate.
func (b *trunkBufTuner) applyLocked(c net.Conn,
	dir *trunkBufDir, write bool, level int) int {
	return b.applyLockedAt(c, dir, write, level, time.Now())
}

func (b *trunkBufTuner) applyLockedAt(c net.Conn,
	dir *trunkBufDir, write bool, level int,
	now time.Time) int {
	if c == nil {
		dir.synced = true
		dir.applyRetryAt, dir.applyBackoff = time.Time{}, 0
		if !write {
			dir.clampLevel = trunkWindowClamp(level)
		}
		return level
	}
	if now.Before(dir.applyRetryAt) {
		return dir.level
	}
	fail := func() int {
		// A partway failure may leave the buffer
		// and clamp mismatched despite the rollback
		// attempt, so the standing level is no
		// longer known to match the socket: mark it
		// unsynced and the next window close past
		// the backoff re-applies the standing pair
		// even when the want equals the level.
		dir.synced = false
		dir.applyFails++
		trunkBufStat(write, "mux_trunk_buf_apply_fail")
		if dir.applyBackoff < time.Second {
			dir.applyBackoff = time.Second
		} else if dir.applyBackoff < 30*time.Second {
			dir.applyBackoff *= 2
			if dir.applyBackoff > 30*time.Second {
				dir.applyBackoff = 30 * time.Second
			}
		}
		dir.applyRetryAt = now.Add(dir.applyBackoff)
		return dir.level
	}
	succeed := func(got int) int {
		dir.synced = true
		dir.applyRetryAt, dir.applyBackoff = time.Time{}, 0
		if !write {
			dir.clampLevel = trunkWindowClamp(got)
		}
		return got
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return fail()
	}
	setBuf := func(size int) error {
		if write {
			return tc.SetWriteBuffer(size)
		}
		return tc.SetReadBuffer(size)
	}
	rollback := func() {
		_ = setBuf(dir.level)
		if !write {
			_ = setWindowClamp(c,
				trunkWindowClamp(dir.level))
		}
	}
	clampMoved := false
	if !write && level < dir.level {
		if !setWindowClamp(c, trunkWindowClamp(level)) {
			return fail()
		}
		clampMoved = true
	}
	if err := setBuf(level); err != nil {
		if clampMoved {
			rollback()
		}
		return fail()
	}
	got := level
	if actual, factor, ok := trunkBufActual(c, write); ok &&
		actual > 0 && factor >= 1 {
		if honored := actual / factor; honored < level {
			got = trunkBufLevelDown(honored)
			if level > dir.level && got <= dir.level {
				// A clamped growth is a proven
				// ceiling, not a failed apply:
				// the resize landed at the
				// standing level and the pair
				// stays synced, so it does not
				// count as an apply failure.
				dir.maxLevel = dir.level
				dir.maxLevelAt = now
				got = dir.level
			} else if level > dir.level {
				// Only a refused growth proves
				// a ceiling. A shrink readback
				// below its target proves
				// nothing about how far the
				// kernel would let the buffer
				// grow later, and recording it
				// capped every later growth at
				// the shrunken level for the
				// life of the trunk.
				dir.maxLevel = got
				dir.maxLevelAt = now
			}
		}
	}
	if !write &&
		!setWindowClamp(c, trunkWindowClamp(got)) {
		rollback()
		return fail()
	}
	return succeed(got)
}

func (b *trunkBufTuner) observe(c net.Conn, n int, write bool) {
	// Min-RTT is read only when a window closes, in
	// observeAt, not on every record.
	b.observeAt(c, n, write, time.Now(), 0)
}

// observeAt is observe with the clock and min-RTT
// supplied, so the window arithmetic is testable
// without a live socket.
func (b *trunkBufTuner) observeAt(c net.Conn, n int, write bool,
	now time.Time, minRTT time.Duration) {
	b.observeAtSample(c, n, write, now,
		trunkInfoSample{minRTT: minRTT})
}

// observeAtSample is observeAt with a full TCP-info
// sample supplied.
// wireBound bounds the measured rate by wire
// movement: bytes the application queued into the
// socket buffer, or that arrived into it, are not
// path throughput until acknowledged or received
// past it. It returns the bounded rate, whether
// the wire counter proved movement this window,
// and whether that proof is still young. The
// first counter reading only anchors, so it proves
// nothing yet; a young counter under-proves, and
// a dip or a missing counter proves nothing
// either way. Ambiguity, expiry, and suspect
// evidence judge the bounded rate, never the raw
// application rate: application jitter alone
// otherwise flickers a full window in and out of
// the ambiguous band, and the windows outside it
// expire the baseline to the standing queue.
func (dir *trunkBufDir) wireBound(sample trunkInfoSample,
	rate float64, now time.Time, queried bool,
	write bool) (float64, bool, bool, bool) {
	// The bound applies on every window, not only
	// once the anchor spans an RTT: on a path longer
	// than the 200ms window most windows close with
	// a young anchor, and leaving those unbounded
	// counted the kernel fill a growth had just
	// opened as path rate, growing the buffer again
	// on fill alone while the wire rate never moved.
	// A young anchor bounds by its delta over a full
	// RTT, which understates a steady wire rate
	// rather than overstating it, and the anchor is
	// not rebased until it spans an RTT, so the
	// delta keeps accumulating toward the true rate
	// instead of restarting the understatement every
	// window. A counter that moved backwards (an
	// estimate that subtracts queued bytes dips when
	// a burst queues) or went missing cannot prove
	// growth: its wire bound is zero, and leaving
	// the window unbounded counted kernel fill as
	// path rate and grew the buffer on fill alone.
	// Such a window also does not count as low,
	// since the bound says nothing about demand; the
	// anchor is kept while the dip is younger than
	// the baseline RTT, so the recovery window is
	// bounded by the whole delta over the whole
	// span, and rebased once a dip outlasts that
	// RTT: an estimate that stays below its anchor
	// under a standing queue is the new counter
	// value, and holding the old anchor froze the
	// level for as long as the queue stood. Growth
	// proof is required whenever the sample came
	// from the socket query or a counter was seen
	// before; a supplied sizing simulation with
	// neither keeps the app-rate proof.
	wire, wireOK := sample.received, sample.receivedOK
	if write {
		wire, wireOK = sample.acked, sample.ackedOK
	}
	wireAnchored := false
	wireYoung := false
	wireProof := true
	if wireOK {
		switch {
		case !dir.wireSeen:
			dir.wireBase, dir.wireAt, dir.wireSeen =
				wire, now, true
			dir.wireDipSince = time.Time{}
			wireAnchored = true
			wireYoung = true
			wireProof = false
		case wire < dir.wireBase:
			dir.wireDips++
			trunkBufStat(write, "mux_trunk_buf_wire_dip")
			wireProof = false
			if dir.wireDipSince.IsZero() {
				dir.wireDipSince = now
			} else if bound := dir.minRTT; now.Sub(
				dir.wireDipSince) > bound {
				dir.wireBase, dir.wireAt = wire, now
				dir.wireDipSince = time.Time{}
				wireYoung = true
			}
		case now.After(dir.wireAt):
			dir.wireDipSince = time.Time{}
			age := now.Sub(dir.wireAt)
			span := age
			if dir.minRTT > span {
				span = dir.minRTT
			}
			wireRate := float64(wire-dir.wireBase) /
				span.Seconds()
			if wireRate < rate {
				rate = wireRate
			}
			wireYoung = age < dir.minRTT
			if age >= dir.minRTT {
				dir.wireBase, dir.wireAt = wire, now
			}
		default:
			wireProof = false
		}
	} else if queried || dir.wireSeen {
		dir.wireMissing++
		trunkBufStat(write, "mux_trunk_buf_wire_missing")
		wireProof = false
	}
	return rate, wireYoung, wireProof, wireAnchored
}

func (b *trunkBufTuner) observeAtSample(c net.Conn, n int,
	write bool, now time.Time, sample trunkInfoSample) {
	b.mu.Lock()
	dir := &b.read
	if write {
		dir = &b.write
	}
	if dir.start.IsZero() || (!dir.last.IsZero() &&
		now.Sub(dir.last) > 2*time.Second) {
		// First traffic, or the first after an idle gap
		// in this direction: restart the window here.
		// Counting the gap would dilute the rate and
		// read as a low window the path never proved.
		// Decay runs
		// from the last window that proved the level,
		// not from the last byte: traffic spaced just
		// past this restart threshold, a trickle every
		// couple of seconds, would otherwise reset
		// the decay clock on every burst and hold a
		// level no bulk window has proven since, and
		// resetting the baseline confirmation clock
		// the same way would keep a stale baseline
		// from ever expiring. The warmup window still
		// cannot expire the baseline, so a queued
		// first sample after the gap is safe without
		// restarting that clock. Low windows, probe
		// suppression, and a queue verdict stand
		// across the gap: clearing them let bursts
		// spaced past the restart threshold ratchet
		// the level up, each burst too short to
		// return its probe excursion and the next
		// re-probing it under a fresh suppression
		// clock. A resumed rate far past the
		// suppression rate bypasses it where it
		// stands, and BDP-want growth is never
		// suppressed, so a genuine bulk resume still
		// grows. Saturation and route-change
		// evidence restart, since the warmup window
		// proves none of it.
		if !dir.last.IsZero() && dir.level > trunkBufMin {
			anchor, anchorLevel := dir.last, dir.level
			if !dir.provenAt.IsZero() &&
				dir.provenLevel > 0 {
				anchor, anchorLevel =
					dir.provenAt, dir.provenLevel
			}
			if decayed := trunkBufIdleDecayLevel(
				anchorLevel, now.Sub(anchor)); decayed < dir.level {
				if got := b.applyLockedAt(c, dir, write,
					decayed, now); got < dir.level {
					dir.level = got
					dir.shrinks++
					dir.satWindows = 0
					dir.deepSatWindows = 0
					trunkBufStat(write,
						"mux_trunk_buf_shrink")
					trunkBufStat(write, fmt.Sprintf(
						"mux_trunk_buf_level_%d", got))
				}
			}
		}
		dir.start = now
		dir.bytes = 0
		dir.warmup = true
		dir.wireSeen = false
		dir.rate = 0
		dir.recentMin = 0
		dir.satWindows = 0
		dir.deepSatWindows = 0
		dir.deepChain = false
		dir.suspectWindows = 0
		dir.downWindows = 0
		dir.excessWindows = 0
		dir.routeFromLevel = 0
		dir.routeRate = 0
		dir.routeRecent = 0
		dir.routeDelta = 0
		dir.routeWindows = 0
		dir.routeAt = time.Time{}
		dir.suspectMin = 0
		dir.driftWindows = 0
		dir.drainPending = false
		dir.drainRate = 0
		dir.routeRearm = false
		dir.routeRearmDir = 0
		dir.routeRearms = 0
		dir.shareFromLevel = 0
		dir.shareRate = 0
		dir.auditActive = false
		dir.wireDipSince = time.Time{}
	}
	if dir.level == 0 {
		// The socket starts at the floor request; the
		// tuner level starts there too.
		dir.level = trunkBufMin
		dir.warmup = true
	}
	dir.last = now
	dir.bytes += int64(n)
	elapsed := now.Sub(dir.start)
	// The window is 200ms, just over one long-path RTT.
	// A warmup window scales to the known RTT (capped
	// at a second): on a 700ms path a 200ms warmup
	// closes before the first ACK clocking can prove
	// anything, and the window after it still measures
	// the fill draining rather than the path.
	window := 200 * time.Millisecond
	if dir.warmup && dir.minRTT > window {
		window = dir.minRTT
		if window > time.Second {
			window = time.Second
		}
	}
	if elapsed < window {
		b.mu.Unlock()
		return
	}
	rate := float64(dir.bytes) / elapsed.Seconds()
	dir.start = now
	dir.bytes = 0
	if !dir.synced {
		// Land the standing level on the socket
		// once, buffer and clamp together, so a
		// failed initial setup is retried here
		// instead of standing for the life of the
		// trunk while the want equals the floor.
		if got := b.applyLockedAt(c, dir, write,
			dir.level, now); got != dir.level {
			dir.level = got
		}
	}
	queried := false
	if c != nil && sample.minRTT == 0 && !sample.ackedOK &&
		!sample.receivedOK {
		// The query is one getsockopt at most a few
		// times a second per direction.
		sample = trunkTCPInfo(c)
		queried = true
	}
	// The wire bound runs before every judgment
	// below, so ambiguity, expiry, and suspect
	// evidence read the wire-bounded rate, never
	// the raw application rate.
	var wireYoung, wireProof, wireAnchored bool
	rate, wireYoung, wireProof, wireAnchored =
		dir.wireBound(sample, rate, now, queried, write)
	// Mature evidence is a wire proof spanning an
	// RTT, or the first counter reading, which only
	// anchors and leaves the application rate to
	// judge under the persistence rules below. A
	// young, dipped, or missing counter holds
	// suspect evidence instead of advancing it.
	mature := wireProof && !wireYoung || wireAnchored
	// Expiry is gated on the window not standing full
	// by the recent sample. A slow link whose usable
	// window exceeds its BDP stands in queue the
	// window itself holds: the recent sample is the
	// usable window over the rate, however far above
	// the baseline that sits, and expiring to it
	// sizes a larger window, a larger queue, and the
	// next expiry step, until the level reaches the
	// ceiling over seconds of queue. Judging load by
	// the baseline BDP misses exactly that case,
	// because a slow rate's BDP fits inside the
	// floor window while its queue does not. The
	// ambiguous band is a recent-sample product
	// near the usable window: below it the window
	// is not full and no queue of this buffer's
	// making stands, above it the sample exceeds
	// what a full window can explain, and inside it
	// queue and a lengthened route capped by the
	// same window are indistinguishable in one
	// window. The band is wide, because rate jitter
	// and a lagging smoothed sample move the product
	// by tens of percent around a full window, and
	// a narrow band lets those windows expire the
	// baseline to the standing queue between the
	// windows that judge it ambiguous. Inside the
	// band expiry and shrink both wait for the route
	// probe below, which steps the level and reads
	// whether the sample moves with the window. A
	// stale-low baseline is the safe direction
	// meanwhile: sizing stays smaller and the
	// saturation probe still grows a capped buffer.
	suspectSample := sample.recentRTT
	if suspectSample == 0 && sample.minRTT > dir.minRTT {
		suspectSample = sample.minRTT
	}
	usableNow := trunkUsableRatio * float64(dir.level)
	fullRatio := 0.0
	if suspectSample > 0 && usableNow > 0 {
		fullRatio = rate * suspectSample.Seconds() /
			usableNow
	}
	ambiguousFull := dir.minRTT > 0 && suspectSample > 0 &&
		fullRatio > 0.80 && fullRatio <= 1.15
	// Near a full window the sample is queue-shaped
	// however the product flickers: ordinary expiry
	// waits there, since the queue sample never
	// confirms the baseline and the confirmation
	// clock is always stale, and suspect evidence
	// needs the longer persistence below.
	nearFull := fullRatio > 0.60 && fullRatio <= 1.90
	loaded := dir.minRTT > 0 &&
		rate*dir.minRTT.Seconds() > usableNow
	if mature && sample.recentRTT > 0 {
		if dir.sampleMin == 0 ||
			sample.recentRTT <= dir.sampleMin ||
			now.Sub(dir.sampleMinAt) > 8*time.Second {
			dir.sampleMin = sample.recentRTT
			dir.sampleMinAt = now
		}
	}
	// sampleMinConfirms is a recent sample minimum
	// confirming the baseline while the standing
	// sample is in excess: positive jitter over a
	// path the minimum still reaches.
	sampleMinConfirms := dir.minRTT > 0 &&
		dir.sampleMin > 0 &&
		now.Sub(dir.sampleMinAt) <= 8*time.Second &&
		dir.sampleMin <=
			dir.minRTT+125*time.Millisecond &&
		suspectSample-dir.sampleMin >
			75*time.Millisecond &&
		suspectSample >
			dir.minRTT+trunkBaselineBand(dir.minRTT)
	// queueGateStanding is a queue verdict still
	// gating at its level: the excess sample is the
	// queue that verdict judged, however far past
	// the near-full band other traffic pushes its
	// product, and neither suspect persistence nor
	// the ordinary expiry clock may expire the
	// baseline through it. A route that lengthened
	// behind the gate collapses the rate and
	// re-arms the route probe on invalid evidence
	// below, whose step separates route from queue.
	queueGateStanding := !dir.queueUntil.IsZero() &&
		now.Before(dir.queueUntil) && dir.queueLevel > 0 &&
		dir.level <= trunkBufLevelUp(dir.queueLevel)
	// A small excess over the baseline at a bulk rate
	// is queue-shaped even when a probe excursion has
	// enlarged the level enough for the BDP to fit
	// inside it, so it does not expire the baseline
	// either; a large excess, or any excess at a low
	// rate where the sizing consequence is negligible,
	// is learned outside the ambiguous band.
	expiryOK := func(excess time.Duration) bool {
		return mature && !loaded && !ambiguousFull &&
			!nearFull && !queueGateStanding &&
			(rate < 32<<10 || excess > 100*time.Millisecond)
	}
	// A recent sample over 50ms above the baseline,
	// past the confirmation band, outside the
	// ambiguous band is a route-lengthening suspect:
	// queueing the sizing itself holds is about
	// 50ms, and a window that is not full by the
	// sample holds no standing queue of its own, so
	// a moderate lengthening a demand-limited rate
	// reveals is learned in a few windows instead of
	// pinning the level against the stale baseline
	// for the ordinary expiry clock. A few such
	// windows expire the baseline without waiting out
	// the confirmation clock, which unloaded traffic
	// refreshed right up to the change; while the
	// excess stands, low windows do not count, since
	// the want they judge is sized by the stale
	// baseline. The mirror suspect, a recent sample
	// far below the baseline, is a shortened route:
	// queueing only adds delay, so a sustained sample
	// under the baseline cannot be queue-shaped, and
	// expiring down to it is the only way to learn a
	// route shorter than the standing baseline but
	// above the lifetime minimum, which the reseed
	// rule below rightly refuses.
	// Near a full window persistence alone never
	// expires the baseline: cross-traffic queue and a
	// lengthened route capped by the same window are
	// indistinguishable by persistence at any ratio
	// the window can explain, and only the route
	// probe's step separates them. Suspect expiry is
	// for samples the window cannot explain at all.
	// A shortening shift holds suspect expiry up
	// while the old level's queue stands over the
	// new route: the excess sample is that queue,
	// and expiring into it re-absorbs it as the
	// baseline and seals the level. The drain
	// steps below separate queue from route
	// instead; a genuine lengthening inside the
	// hold still learns once the queue drains or
	// the hold lapses.
	shorteningHold := dir.baselineShiftDown &&
		!dir.baselineShiftAt.IsZero() &&
		now.Sub(dir.baselineShiftAt) < 30*time.Second &&
		suspectSample-dir.minRTT > 75*time.Millisecond
	routeSuspect := dir.minRTT > 0 && suspectSample > 0 &&
		suspectSample-dir.minRTT > 50*time.Millisecond &&
		suspectSample >
			dir.minRTT+trunkBaselineBand(dir.minRTT) &&
		!shorteningHold &&
		(!nearFull || fullRatio > 1.60 &&
			rate*(dir.minRTT+
				50*time.Millisecond).Seconds()/
				trunkUsableRatio <
				float64(dir.level)*0.65) && !loaded
	// The downward threshold is half the confirmation
	// band: queueing only adds delay, so a sustained
	// sample that far under the baseline proves the
	// baseline stale-high even inside the band, and
	// waiting for a sample past the whole band left
	// within-band shortening unlearned while
	// confirmation refreshed the expiry clock.
	downSuspect := dir.minRTT > 0 && sample.recentRTT > 0 &&
		sample.recentRTT <
			dir.minRTT-trunkBaselineBand(dir.minRTT)/2
	// A lower minimum sample pulls the baseline down
	// only when it is evidence about the current
	// route: either it is below every lifetime minimum
	// reported before (the route is shorter than it
	// has ever been), or a recent sample confirms a
	// value near it, within the same confirmation
	// band the baseline itself uses. A wider band
	// confirms the lifetime minimum from a route
	// lengthened by up to that width, undoing every
	// upward expiry to it on the next window. The
	// unconditional accept this
	// replaces undid every upward expiry on the next
	// window, because the lifetime minimum keeps
	// reporting the old route forever: the baseline
	// expired to the lengthened route, reseeded to
	// the stale minimum at once, and BDP sizing stayed
	// pinned to the old path at the floor. A rejected
	// reseed falls through to the recent-sample logic
	// below, which is what confirms or expires the
	// standing baseline.
	acceptedLower := false
	if sample.minRTT > 0 {
		newLifeLow := dir.lifeMinRTT == 0 ||
			sample.minRTT < dir.lifeMinRTT
		if newLifeLow {
			dir.lifeMinRTT = sample.minRTT
		}
		recentConfirms := sample.recentRTT > 0 &&
			sample.recentRTT <=
				sample.minRTT+
					trunkBaselineBand(sample.minRTT)/2
		if dir.minRTT == 0 ||
			(sample.minRTT < dir.minRTT &&
				(newLifeLow || recentConfirms)) {
			if dir.minRTT > 0 &&
				sample.minRTT*2 < dir.minRTT {
				dir.baselineShiftAt = now
				dir.baselineShiftDown = true
			}
			dir.minRTT, dir.minRTTAt, dir.recentMin =
				sample.minRTT, now, 0
			acceptedLower = true
		} else if sample.minRTT < dir.minRTT {
			dir.reseedBlocked++
			trunkBufStat(write,
				"mux_trunk_buf_reseed_blocked")
		}
	}
	expireBaseline := func(to time.Duration) {
		// The lifetime minimum floors expiry while
		// the platform still reports it: a recent
		// sample under it is a jitter dip under a
		// propagation delay the path has already
		// proved, and expiring to the dip sizes
		// the want from a delay that does not
		// exist and collapses the level. A route
		// genuinely shorter than every previous
		// one lowers the lifetime minimum itself
		// first, through the reseed rule above;
		// with no minimum sample reporting, a
		// sustained sample under the remembered
		// minimum is that shortening evidence and
		// expiry learns it.
		if dir.lifeMinRTT > 0 && to < dir.lifeMinRTT &&
			sample.minRTT >= dir.lifeMinRTT {
			to = dir.lifeMinRTT
		}
		if dir.minRTT > 0 && (to > dir.minRTT*2 ||
			to*2 < dir.minRTT) {
			// A baseline moving by more than a
			// factor of two is a different path:
			// sizing against the new one applies
			// at once, uncapped by the old
			// baseline's verdict.
			dir.baselineShiftAt = now
			dir.baselineShiftDown = to < dir.minRTT
		}
		dir.minRTT, dir.minRTTAt, dir.recentMin = to, now, 0
		dir.suspectWindows, dir.downWindows = 0, 0
		dir.suspectMin, dir.driftWindows = 0, 0
		dir.drainPending, dir.drainRate = false, 0
		dir.auditActive = false
		dir.drainSample, dir.drainCount = 0, 0
		dir.routeInvalid = false
		dir.excessWindows = 0
		dir.routeFromLevel = 0
		dir.routeRate = 0
		dir.routeRecent = 0
		dir.routeDelta = 0
		dir.routeWindows = 0
		dir.routeAt = time.Time{}
		// A queue verdict judged the old baseline's
		// window; the learned baseline is new
		// evidence its gate does not explain. A
		// verdict that learns the baseline sets a
		// fresh gate after expiring.
		dir.queueUntil = time.Time{}
		dir.queueRate = 0
		dir.queueLevel = 0
		dir.queueRecent = 0
		dir.queueDrain = false
		dir.queueCap = false
		dir.expiries++
		trunkBufStat(write, "mux_trunk_buf_baseline_expiry")
		// Probe suppression stands across expiry:
		// clearing it let a queue-inflated expiry
		// re-probe at once and ratchet again, and
		// recovery on a genuinely longer route is
		// BDP-want growth, which suppression never
		// blocks.
		routeSuspect = false
	}
	if acceptedLower {
		// Baseline just seeded from current evidence.
		dir.suspectWindows, dir.downWindows = 0, 0
		dir.suspectMin, dir.driftWindows = 0, 0
		dir.drainPending, dir.drainRate = false, 0
		dir.auditActive = false
		dir.excessWindows = 0
		dir.routeFromLevel = 0
		dir.routeRate = 0
		dir.routeRecent = 0
		dir.routeDelta = 0
		dir.routeWindows = 0
		dir.routeAt = time.Time{}
		dir.queueUntil = time.Time{}
		dir.queueRate = 0
		dir.queueLevel = 0
		dir.queueRecent = 0
		dir.queueDrain = false
		dir.queueCap = false
		routeSuspect = false
	} else if routeSuspect && !dir.warmup && mature &&
		!queueGateStanding &&
		dir.routeFromLevel == 0 && !dir.drainPending {
		// A suspect sample still rising past the
		// run's smallest is a queue building, cross
		// traffic included, and one falling far
		// under it is a queue draining through a
		// lagging smoothed sample, not a route
		// standing still either way: restart the
		// run at the new sample instead of expiring
		// the baseline to a queued value. A stable
		// excess expires to the run's smallest
		// sample. While a route probe or drain
		// stands, the sample is the probe's response
		// and neither suspect count may preempt its
		// verdict.
		if dir.suspectMin == 0 ||
			suspectSample >
				dir.suspectMin+trunkBaselineBand(dir.minRTT) ||
			suspectSample <
				dir.suspectMin-trunkBaselineBand(dir.minRTT)/2 {
			dir.suspectWindows = 0
			dir.suspectMin = suspectSample
		} else if suspectSample < dir.suspectMin {
			dir.suspectMin = suspectSample
		}
		dir.suspectWindows++
		if dir.suspectWindows > 1 &&
			suspectSample == dir.suspectMin {
			// A sample standing still is a route,
			// not jitter flicker: it counts
			// double toward persistence.
			dir.suspectWindows++
		}
		dir.downWindows = 0
		// Near a full window the excess is as
		// consistent with jitter pushing a standing
		// queue outside the band as with a route
		// change, so it persists far longer before
		// expiring, and the stale-confirmation
		// shortcut does not apply: a queue sample
		// never confirms the baseline, so that
		// clock is always stale exactly where the
		// shortcut would ratchet it. Far from full,
		// a few windows or a stale clock suffice.
		// Persistence scales to a time, not a fixed
		// count: mature windows are spaced by about
		// the baseline RTT, and jitter flickering a
		// standing queue past the near-full edge
		// must not expire it in a few windows, while
		// a genuine lengthening still learns within
		// seconds. The stale-confirmation shortcut
		// does not apply for the same reason: a
		// queue sample never confirms the baseline,
		// so that clock is always stale exactly
		// where the shortcut would ratchet it.
		suspectNeeded := int(2400 *
			time.Millisecond / dir.minRTT)
		if suspectNeeded < 3 {
			suspectNeeded = 3
		}
		if suspectNeeded > 12 {
			suspectNeeded = 12
		}
		// A sample far past what the window can
		// explain is not jitter flicker: it learns
		// on the short persistence.
		if fullRatio > 2.2 && suspectNeeded > 3 {
			suspectNeeded = 3
		} else if fullRatio > 1.7 && suspectNeeded > 4 {
			suspectNeeded = 4
		} else if suspectSample == dir.suspectMin &&
			now.Sub(dir.minRTTAt) > 30*time.Second &&
			suspectNeeded > 4 {
			suspectNeeded = 4
		}
		if dir.suspectWindows >= suspectNeeded {
			expireBaseline(dir.suspectMin)
		}
	} else if downSuspect && !dir.warmup && mature &&
		dir.routeFromLevel == 0 && !dir.drainPending {
		dir.downWindows++
		if sample.recentRTT == dir.downLast {
			dir.downWindows++
		}
		dir.downLast = sample.recentRTT
		dir.suspectWindows = 0
		// A sample under the baseline persists
		// before expiring it down: jitter around a
		// standing queue dips under the baseline
		// for a few windows, while a shortened
		// route stands still and counts double.
		downNeeded := int(2400 *
			time.Millisecond / dir.minRTT)
		if downNeeded < 6 {
			downNeeded = 6
		}
		if downNeeded > 12 {
			downNeeded = 12
		}
		if dir.downWindows >= downNeeded {
			expireBaseline(sample.recentRTT)
		}
	} else if sample.recentRTT > 0 || suspectSample > 0 {
		// A sample that is neither suspect clears
		// both counts; no sample at all holds them.
		// An ambiguous-full window only decays the
		// suspect count: jitter flickering across
		// the band edge neither proves the route
		// nor clears the evidence outright, and a
		// count that merely held would accumulate
		// across flickers until it expired to the
		// queued sample. A standing queue gate
		// clears the suspect count outright: its
		// verdict judged the excess, and a count
		// held across the gate would expire the
		// baseline the moment the gate lapses,
		// before the drain step can judge it.
		if queueGateStanding {
			dir.suspectWindows = 0
			dir.suspectMin = 0
		} else if !routeSuspect {
			if nearFull && mature {
				// Jitter flickering either side of
				// the ambiguous band decays the
				// count: both tails are the same
				// standing queue, and counting
				// only the outside tail while
				// decaying only the middle is a
				// random walk that expires the
				// baseline to the queued sample.
				dir.suspectWindows -= 2
				if dir.suspectWindows < 0 {
					dir.suspectWindows = 0
				}
				if dir.suspectWindows == 0 {
					dir.suspectMin = 0
				}
			} else if !nearFull {
				dir.suspectWindows = 0
				dir.suspectMin = 0
			}
		}
		if !downSuspect {
			dir.downWindows = 0
		}
	}
	if acceptedLower || routeSuspect || downSuspect {
		// Fast expiry above, or evidence still
		// accumulating: the ordinary branches below
		// must not confirm the standing baseline
		// from a sample that contradicts it.
	} else if sample.minRTT >
		dir.minRTT+trunkBaselineBand(dir.minRTT) &&
		dir.minRTT > 0 && !dir.warmup &&
		expiryOK(sample.minRTT-dir.minRTT) &&
		now.Sub(dir.minRTTAt) > 30*time.Second {
		expireBaseline(sample.minRTT)
	} else if sample.recentRTT > 0 && dir.minRTT > 0 {
		// Only a recent sample confirms the baseline:
		// Min_rtt is a lifetime minimum and keeps
		// reporting the old propagation delay after a
		// route change to a longer path, so confirming
		// from it would pin the BDP sizing to a path
		// that no longer exists. A baseline no recent
		// sample has confirmed for 30 seconds expires
		// to the current sample on a mature unloaded
		// window, bounded by the smallest sample
		// since confirmation stopped plus the
		// confirmation band: a stable lengthened
		// route expires to its sample in one step,
		// while a jittered sample standing above
		// every recent minimum by more than the band
		// is a jitter peak, and expiring to the peak
		// ratchets the baseline through the jitter.
		// The bound is not the minimum itself: that
		// can be a stale transient the path has
		// moved past, and expiring to it restarts
		// the 30-second clock short of the route.
		// A warmup window never expires the
		// baseline; its sample can carry the
		// resumed burst's queue.
		if sample.recentRTT <=
			dir.minRTT+trunkBaselineBand(dir.minRTT) {
			// A sample above the baseline inside
			// the band confirms it, but sustained
			// there on an unloaded low-rate window
			// it is drift the confirmation clock
			// would otherwise hide forever: no
			// queue of this buffer's making stands
			// at that rate, so persistence learns
			// the smallest such sample. At bulk
			// rates the same offset is the sizing
			// queue allowance and learns nothing.
			if !dir.warmup && rate < 32<<10 &&
				!loaded && !ambiguousFull &&
				sample.recentRTT > dir.minRTT+
					trunkBaselineBand(dir.minRTT)/2 {
				if dir.recentMin == 0 ||
					sample.recentRTT < dir.recentMin {
					dir.recentMin = sample.recentRTT
				}
				dir.driftWindows++
				dir.minRTTAt = now
				if dir.driftWindows >= 10 {
					expireBaseline(dir.recentMin)
				}
			} else {
				dir.driftWindows = 0
				dir.minRTTAt, dir.recentMin = now, 0
			}
		} else {
			if dir.recentMin == 0 ||
				sample.recentRTT < dir.recentMin {
				dir.recentMin = sample.recentRTT
			}
			if !dir.warmup &&
				expiryOK(sample.recentRTT-dir.minRTT) &&
				now.Sub(dir.minRTTAt) > 30*time.Second {
				to := sample.recentRTT
				if bound := dir.recentMin +
					trunkBaselineBand(dir.minRTT); bound < to {
					to = bound
				}
				expireBaseline(to)
			}
		}
	} else if sample.minRTT > 0 && sample.recentRTT == 0 &&
		sample.minRTT <=
			dir.minRTT+trunkBaselineBand(dir.minRTT) &&
		sample.minRTT >=
			dir.minRTT-trunkBaselineBand(dir.minRTT) {
		// No recent sample: a minimum near the
		// baseline confirms it. A minimum far below
		// it is the stale lifetime value a rejected
		// reseed just refused, and confirming from
		// it would restart the expiry clock on the
		// old route.
		dir.minRTTAt = now
	}
	minRTT := dir.minRTT
	// floorReturn is set by a queue verdict on an
	// up-step from the floor: the level returns to
	// the floor in the same window instead of
	// standing at the stepped level for the gate.
	floorReturn := false
	// Route-probe verdict: the level stepped one
	// finer level against an excess sample the full
	// window could explain either way. Queue delay
	// moves with the window by about the usable
	// change over the rate; route delay stands
	// still while the rate moves with the window,
	// or stands still with it once demand is met.
	// The verdict waits about one route RTT of
	// mature windows for the step to clock through,
	// and a probe no sample answers within its
	// verdict span is abandoned to the ordinary
	// rules. The span scales with the sample:
	// mature windows are spaced by about the
	// baseline RTT, so on a long baseline the
	// verdict windows themselves take well past
	// ten seconds, and abandoning the probe
	// there let saturation growth stack on the
	// step the verdict was still reading.
	if dir.routeFromLevel > 0 {
		verdictSpan := 10 * time.Second
		if span := 12 * dir.routeRecent; span > verdictSpan {
			verdictSpan = span
		}
		switch {
		case now.Sub(dir.routeAt) > verdictSpan:
			dir.routeFromLevel = 0
			dir.routeRate = 0
			dir.routeRecent = 0
			dir.routeDelta = 0
			dir.routeWindows = 0
			dir.routeAt = time.Time{}
		case !dir.warmup && wireProof && !wireYoung &&
			sample.recentRTT > 0 && dir.routeRate > 0:
			dir.routeWindows++
			dir.routeSum += sample.recentRTT
			dir.routeRateSum += rate
			if dir.routeMin == 0 ||
				sample.recentRTT < dir.routeMin {
				dir.routeMin = sample.recentRTT
			}
			if sample.recentRTT > dir.routeMax {
				dir.routeMax = sample.recentRTT
			}
			// Mature windows are spaced by about
			// the baseline RTT, the anchor span,
			// so the verdict waits about two
			// route RTTs of mature windows rather
			// than a fixed count that stretches
			// a drain chain over tens of seconds
			// on a long baseline.
			spacing := dir.minRTT
			if spacing < 200*time.Millisecond {
				spacing = 200 * time.Millisecond
			}
			needed := int(2 * dir.routeRecent / spacing)
			if needed < 2 {
				needed = 2
			}
			if needed > 5 {
				needed = 5
			}
			if dir.routeRecent > dir.minRTT+
				50*time.Millisecond && needed < 6 {
				// An excess verdict that could
				// expire the baseline up waits
				// longer: jitter around a
				// standing queue is flat over a
				// few windows by chance, and
				// the sample range over six
				// separates it from a route
				// standing still.
				needed = 6
			}
			if dir.routeMax == dir.routeMin &&
				dir.routeWindows >= 3 {
				needed = 3
			}
			if dir.routeRecent > dir.minRTT+
				700*time.Millisecond {
				// A sample that far past the
				// baseline is as consistent with
				// other traffic standing in a
				// deep queue for a few seconds
				// as with a route lengthened
				// past the old expiry cap, and
				// the two separate only over a
				// span a queue swing does not
				// stand still through. The
				// verdict persists about six
				// seconds of mature windows
				// before it may expire the
				// baseline to it.
				hugeNeeded := int(6000 *
					time.Millisecond / spacing)
				if hugeNeeded < 8 {
					hugeNeeded = 8
				}
				if hugeNeeded > 32 {
					hugeNeeded = 32
				}
				if needed < hugeNeeded {
					needed = hugeNeeded
				}
			}
			if dir.routeWindows >= needed {
				delta := float64(dir.routeDelta)
				if delta < 0 {
					delta = -delta
				}
				expected := time.Duration(delta /
					dir.routeRate *
					float64(time.Second))
				moved := sample.recentRTT -
					dir.routeRecent
				avgSample := dir.routeSum /
					time.Duration(dir.routeWindows)
				avgRate := dir.routeRateSum /
					float64(dir.routeWindows)
				movedAvg := avgSample - dir.routeRecent
				// The flat tolerance is tight: a
				// smoothed sample under rate and
				// sample jitter moves tens of
				// milliseconds window to window
				// around a standing queue, and a
				// quarter of the expected step
				// called that movement flat and
				// expired the baseline to the
				// queued sample. The average
				// sample carries the flat test,
				// with the sample range bounded
				// by the jitter a smoothed
				// estimator shows around a
				// standing sample, so jitter
				// alone neither makes a queue
				// look flat nor keeps a flat
				// route from its verdict. The
				// tolerance is also capped: at a
				// low verdict rate the expected
				// movement is seconds, and a
				// sixteenth of it called a deep
				// queue's sample movement across
				// the step flat and expired the
				// baseline through it.
				flatTol := expected / 16
				if flatTol < 5*time.Millisecond {
					flatTol = 5 * time.Millisecond
				}
				if flatTol > 10*time.Millisecond {
					flatTol = 10 * time.Millisecond
				}
				rangeTol := flatTol
				if rangeTol < 60*time.Millisecond {
					rangeTol = 60 * time.Millisecond
				}
				flat := movedAvg <= flatTol &&
					movedAvg >= -flatTol &&
					dir.routeMax-dir.routeMin <= rangeTol
				// A step whose expected queue
				// movement is small beside the
				// excess it judges cannot
				// separate a route from a queue
				// other traffic holds: the
				// sample stands still under
				// either, and expiring the
				// baseline to it ratchets
				// through that queue. Upward
				// expiry needs a step sensitive
				// to the excess; an insensitive
				// flat step gates as a queue
				// verdict instead.
				stepSensitive := expected >=
					20*time.Millisecond &&
					dir.routeRecent-dir.minRTT <=
						4*expected
				queueMoved := dir.routeDelta > 0 &&
					(moved > expected/2 ||
						movedAvg > expected/2) ||
					dir.routeDelta < 0 &&
						(moved < -expected/2 ||
							movedAvg < -expected/2)
				// A sample that moved most of the
				// expected queue change is queue
				// proof even if the rate jittered
				// past the moved threshold in the
				// same window; the rate thresholds
				// sit past ordinary rate jitter,
				// inside the finer level step's
				// cap change.
				queueStrong := dir.routeDelta > 0 &&
					moved > expected*3/4 ||
					dir.routeDelta < 0 &&
						moved < -expected*3/4
				// The rate thresholds sit inside
				// the finer step's cap change: one
				// level moves the cap by at most a
				// quarter, and a step crossing the
				// link rate moves it by less, so a
				// threshold at the full step ratio
				// is a rate movement the step
				// itself can almost never prove.
				rateMoved := dir.routeDelta > 0 &&
					avgRate >= dir.routeRate*1.10 ||
					dir.routeDelta < 0 &&
						avgRate <= dir.routeRate*0.90
				// A sample drifting in the queue
				// direction inside the flat
				// tolerance is a smoothed sample
				// still lagging the step, not a
				// route standing still: wait for
				// it to settle or cross the queue
				// threshold instead of expiring
				// the baseline to the lagging
				// value.
				driftQueue := dir.routeDelta > 0 &&
					movedAvg > flatTol/4 ||
					dir.routeDelta < 0 &&
						movedAvg < -flatTol/4
				// Rate movement alone is not a
				// route verdict: other traffic
				// draining across the step moves
				// the rate and collapses the
				// sample together, and expiring
				// the baseline to their average
				// ratcheted it through a queue
				// that had already gone. The
				// sample must stand still, within
				// jitter, while the rate moves.
				stableTol := flatTol * 2
				if stableTol < 15*time.Millisecond {
					stableTol = 15 * time.Millisecond
				}
				sampleStable := movedAvg <= stableTol &&
					movedAvg >= -stableTol &&
					dir.routeMax-dir.routeMin <= rangeTol
				// The expiry candidate must be a
				// propagation delay the standing
				// window can clock at the verdict
				// rate: rate times candidate past
				// the usable window means the
				// sample carries queue or jitter
				// the window alone does not hold,
				// however flat the smoothed sample
				// stood across the step, and
				// expiring to it ratchets the
				// baseline through that excess.
				// A lengthened route clocks at or
				// under the window over its delay,
				// saturated or demand-limited.
				toCandidate := avgSample
				if dir.routeRecent < toCandidate {
					toCandidate = dir.routeRecent
				}
				productConsistent := usableNow <= 0 ||
					avgRate*toCandidate.Seconds() <=
						usableNow*1.10
				// A down step crossing the link
				// BDP loses exactly the queue
				// allowance the larger window
				// held: the sample falls by that
				// allowance, inside the drift
				// guard, while the rate falls
				// with the window and the sample
				// then stands at the route delay.
				// That is a lengthened route
				// standing still, not a lagging
				// sample, and gating it capped
				// the level under the link rate
				// at the drained level. The
				// allowance step expires only a
				// moderate lengthening: a deep
				// queue other traffic holds falls
				// by the same allowance across a
				// down step, and expiring to it
				// ratchets the baseline through
				// that queue. A larger lengthening
				// stands flat across a later step
				// once the allowance is gone. Its
				// stability is the sample standing
				// still at its new value within a
				// tight range, not the movement
				// across the step: that movement
				// is the allowance itself, and
				// judging it by the flat tolerance
				// gated the drained level under
				// the link rate for the long gate.
				tightRange := flatTol
				if tightRange < 10*time.Millisecond {
					tightRange = 10 * time.Millisecond
				}
				allowanceStep := dir.routeDelta < 0 &&
					rateMoved && productConsistent &&
					dir.routeMax-dir.routeMin <=
						tightRange-movedAvg &&
					movedAvg < 0 &&
					movedAvg >= -75*time.Millisecond &&
					toCandidate <= dir.minRTT*135/100
				// Sensitivity by stability: an
				// excess past the sensitive bound
				// still expires where the sample
				// stood still within a tight
				// range while the rate moved with
				// the window. A queue that large
				// moves the sample by the step
				// over the link rate; a sample
				// that did not move at all, at a
				// rate the candidate clocks, is
				// the route.
				sensitiveOrStable := stepSensitive ||
					expected >= 20*time.Millisecond &&
						rateMoved && sampleStable &&
						dir.routeMax-dir.routeMin <= tightRange
				// Consecutive drain verdicts at an
				// unmoved sample: the first may be
				// the allowance queue crossing, the
				// second, at a lower level with the
				// sample standing where it stood, is
				// the route. Re-arming the gate at
				// that lower level and rate without
				// expiring staircases the level down
				// a gate at a time under the link
				// rate.
				if dir.routeDelta < 0 &&
					(avgSample > dir.minRTT+
						50*time.Millisecond ||
						avgSample < dir.minRTT-
							50*time.Millisecond) {
					unmovedTol :=
						trunkBaselineBand(dir.minRTT) / 4
					if unmovedTol < 10*time.Millisecond {
						unmovedTol = 10 * time.Millisecond
					}
					if dir.drainSample > 0 &&
						avgSample <= dir.drainSample+
							unmovedTol &&
						avgSample >= dir.drainSample-
							unmovedTol {
						dir.drainCount++
					} else {
						dir.drainCount = 1
					}
					dir.drainSample = avgSample
				}
				secondDrain := dir.drainCount >= 2
				dir.routeVerdictAt = now
				// A sample minimum confirming the
				// baseline during the verdict
				// windows is jitter or queue, not
				// a route the mean sample expired
				// to. A minimum from before the
				// step is the old route's and does
				// not block learning the new one.
				expiryUpOK := !(sampleMinConfirms &&
					dir.sampleMinAt.After(dir.routeAt)) &&
					!shorteningHold
				// A sample still moving
				// monotonically across a large
				// range when the verdict falls
				// due is inconclusive: the probe
				// armed mid-transition, while a
				// smoothed sample was still
				// travelling to its new value,
				// and neither the flat test nor
				// the queue test judged the
				// settled path. Gating there
				// keys the verdict to its own
				// collapsed rate and travelling
				// sample, which the settled
				// window then explains by
				// construction for the gate's
				// whole span. Step again from
				// the settled sample instead,
				// bounded so a swinging sample
				// cannot ratchet the level.
				sampleRange := dir.routeMax - dir.routeMin
				rising := sample.recentRTT >=
					dir.routeMax-rangeTol/4 &&
					movedAvg > sampleRange/2
				falling := sample.recentRTT <=
					dir.routeMin+rangeTol/4 &&
					movedAvg < -sampleRange/2
				inconclusive := sampleRange >
					75*time.Millisecond &&
					(rising || falling) &&
					(avgSample > dir.minRTT+
						150*time.Millisecond ||
						avgSample < dir.minRTT-
							75*time.Millisecond) &&
					dir.routeRearms < 3 &&
					!(queueStrong && dir.routeDelta > 0) &&
					!(dir.routeDelta > 0 && rising &&
						avgRate >= dir.routeRate*0.85)
				switch {
				case inconclusive:
					dir.routeRearm = true
					dir.routeRearmDir = -1
					if dir.routeDelta > 0 ||
						rising && avgRate <
							dir.routeRate*0.85 {
						// A rising sample with
						// the rate collapsed
						// under the step's rate
						// is a lengthening
						// still arriving: the
						// separating step is
						// up, where a flat
						// sample at a rising
						// rate expires the
						// baseline, not down
						// into a deeper
						// collapse. A falling
						// sample drains down.
						dir.routeRearmDir = 1
					}
					if falling {
						dir.routeRearmDir = -1
					}
					dir.routeRearms++
					dir.excessWindows = 0
					dir.routeFromLevel = 0
					dir.routeRate = 0
					dir.routeRecent = 0
					dir.routeDelta = 0
					dir.routeWindows = 0
					dir.routeAt = time.Time{}
				case (flat || rateMoved && sampleStable ||
					allowanceStep) &&
					(!driftQueue || allowanceStep) &&
					(!queueMoved || allowanceStep):
					to := avgSample
					if dir.routeRecent < to {
						to = dir.routeRecent
					}
					// The step proved the
					// level, so a later
					// shrink is ordinary,
					// not a probe return.
					dir.probeFromLevel = 0
					dir.probeRate = 0
					if dir.auditActive {
						// The sample stood
						// still across an
						// audit drain step:
						// the baseline is
						// the route, and
						// the next audit
						// waits out a long
						// spacing.
						dir.auditActive = false
						dir.auditUntil = now.Add(
							10 * time.Minute)
					}
					// A flat sample inside the
					// queue allowance past the
					// baseline does not expire
					// it up: a lagging smoothed
					// sample crossing the step
					// can stand there while the
					// queue it reports is still
					// draining, and expiring to
					// it ratchets the baseline
					// by allowance steps. Past
					// the allowance, excess
					// magnitude alone does not
					// refuse expiry: a step
					// sensitive to the excess,
					// with the sample standing
					// still or the rate moving
					// with the window, is the
					// separation the probe
					// exists to make, and capping
					// the learnable excess left
					// a route lengthened past
					// the cap collapsed at the
					// floor under renewing queue
					// verdicts forever.
					if sensitiveOrStable &&
						productConsistent && expiryUpOK &&
						to >= dir.minRTT+
							50*time.Millisecond &&
						(to >= dir.minRTT*115/100 ||
							allowanceStep ||
							rateMoved && sampleStable &&
								dir.routeMax-
									dir.routeMin <=
									tightRange ||
							secondDrain) ||
						to < dir.minRTT*85/100 ||
						secondDrain &&
							to < dir.minRTT-
								50*time.Millisecond {
						// A flat sample far
						// under the baseline
						// is the drained
						// route standing at
						// its propagation
						// delay: learn it
						// down, or sizing
						// regrows the queue
						// the drain removed.
						expireBaseline(to)
						// The step proved
						// the propagation
						// delay, and the
						// level regrows to
						// the sizing want at
						// the learned
						// baseline, whose
						// queue allowance
						// excess would
						// re-arm the probe
						// at once and drain
						// again in a cycle.
						// Gate re-probing at
						// that want and its
						// allowance sample;
						// a rate collapse or
						// sample jump past
						// the gate is new
						// evidence and
						// re-arms it.
						dir.queueUntil =
							now.Add(5 * time.Minute)
						dir.queueRate = avgRate
						dir.queueLevel =
							trunkBufWantRTT(
								avgRate, to)
						if !write {
							dir.queueLevel =
								trunkBufWantRead(
									avgRate, to)
						}
						dir.queueRecent =
							to + 50*time.Millisecond
						dir.queueDrain = false
						dir.queueCap = false
						if dir.queueUntil.After(
							dir.probeSuppressUntil) {
							dir.probeSuppressUntil =
								dir.queueUntil
							dir.probeSuppressRate =
								avgRate
							dir.probeSuppressLevel =
								dir.queueLevel
						}
					} else {
						// The step proved the
						// baseline, or could not
						// separate it from a
						// queue other traffic
						// holds: space the next
						// probe instead of
						// re-arming on the
						// standing excess at
						// once. A down step
						// keeps the drain gate:
						// regrowth to the want
						// can stand in excess a
						// shortened route hides
						// behind, and the
						// periodic drain step at
						// gate expiry, only while
						// excess stands past the
						// allowance, is what
						// learns it. The gate is
						// minutes, not seconds:
						// a clean want standing
						// in its quantization
						// excess is the common
						// case here, and draining
						// it on a short gate
						// cycles the level under
						// its link rate forever
						// for a shortening that
						// has not happened. An
						// unseparated excess
						// also keeps the want
						// cap, since its queue
						// was never separated.
						// Under a shortening
						// hold the excess is
						// the old level's
						// queue: drain again
						// at once instead of
						// gating it standing.
						if shorteningHold &&
							dir.routeDelta < 0 &&
							avgSample > dir.minRTT+
								75*time.Millisecond {
							dir.drainPending = true
							dir.drainRate = avgRate
						}
						gate := 5 * time.Minute
						if dir.routeDelta < 0 &&
							avgRate > 0 &&
							time.Duration(
								trunkUsableRatio*
									float64(trunkBufWantRTT(
										avgRate, dir.minRTT))/
									avgRate*
									float64(time.Second))-
								dir.minRTT >
								75*time.Millisecond {
							// The want itself
							// stands in excess
							// past the allowance
							// and its quantization,
							// where a shortened
							// route can hide; a
							// want inside that
							// range keeps the
							// long gate instead
							// of draining in a
							// cycle.
							gate = 2 * time.Minute
						}
						if dir.routeDelta < 0 &&
							rateMoved && sampleStable &&
							avgSample > dir.minRTT+
								50*time.Millisecond {
							// A drain verdict at a
							// stable sample past the
							// baseline that expiry
							// could not yet separate
							// confirms on a short
							// gate: the second drain
							// verdict at the same
							// sample expires it, and
							// a five-minute gate
							// stands the level under
							// the link rate meanwhile.
							gate = time.Minute
						}
						dir.queueCap = avgSample >
							dir.minRTT+50*time.Millisecond &&
							(!stepSensitive ||
								!productConsistent)
						dir.queueDrain =
							dir.level > trunkBufMin
						dir.queueLevel = dir.level
						if dir.routeDelta > 0 &&
							dir.routeFromLevel ==
								trunkBufMin &&
							!rateMoved &&
							avgSample > dir.minRTT+
								50*time.Millisecond {
							// An up-step from
							// the floor at a
							// held rate that
							// could not separate
							// queue from route
							// returns to the
							// floor at once and
							// gates there, so
							// the stepped level
							// does not stand in
							// queue for the
							// gate and then
							// drain and re-probe
							// in a cycle. A rate
							// that rose with the
							// step proved the
							// window was the cap
							// and keeps the
							// stepped level.
							floorReturn = true
							gate = 10 * time.Minute
							dir.queueLevel =
								trunkBufMin
							dir.queueDrain = false
						}
						dir.queueUntil = now.Add(gate)
						dir.queueRate = avgRate
						dir.queueRecent = avgSample
						dir.queueWant =
							trunkBufWantRTT(
								avgRate, dir.minRTT)
						if !write {
							dir.queueWant =
								trunkBufWantRead(
									avgRate, dir.minRTT)
						}
						dir.queueFromLevel =
							dir.routeFromLevel
						dir.queueSince = now
						dir.queueFloorHeld =
							avgRate >= dir.routeRate*0.90 &&
								avgRate <= dir.routeRate*1.10
						dir.queueFromDrain =
							dir.routeDelta < 0
						if floorReturn {
							// The gate keys to
							// the floor's rate
							// and sample, not
							// the stepped
							// level's: keying
							// to the step made
							// the return itself
							// read as invalid
							// evidence and
							// re-arm the probe
							// at once.
							dir.queueRate = avgRate *
								float64(trunkBufMin) /
								float64(dir.level)
							dir.queueRecent =
								dir.routeRecent
						}
						// A drain that lost rate
						// proved the drained level
						// under-serves: suppression
						// does not hold regrowth or
						// the next probe there.
						if dir.queueUntil.After(
							dir.probeSuppressUntil) &&
							avgRate >= dir.routeRate*0.90 {
							dir.probeSuppressUntil =
								dir.queueUntil
							dir.probeSuppressRate =
								avgRate
							dir.probeSuppressLevel =
								dir.queueLevel
						}
						dir.routeFromLevel = 0
						dir.routeRate = 0
						dir.routeRecent = 0
						dir.routeDelta = 0
						dir.routeWindows = 0
						dir.routeAt = time.Time{}
					}
				case queueMoved &&
					(!rateMoved || queueStrong) ||
					dir.routeWindows >= needed &&
						avgSample <= dir.minRTT+
							50*time.Millisecond &&
						dir.routeMax-dir.routeMin <= rangeTol ||
					dir.routeWindows >= needed+5:
					// A sample settled inside the
					// allowance over the verdict
					// windows is the queue verdict
					// without waiting out the
					// timeout span: on a long
					// baseline those extra mature
					// windows are seconds spent at
					// the drained level under the
					// link rate, or regrowing into
					// the queue the step drained.
					// A down step whose sample
					// fell with the window at
					// a held rate, and still
					// proves queue past the
					// sizing allowance or a
					// baseline the sample now
					// sits under, drains one
					// step further instead of
					// gating at this level: a
					// shortened route hides
					// behind its standing
					// queue exactly here, and
					// gating held the long
					// route's level and queue
					// for the whole cooldown.
					// A sample inside the
					// allowance at or under
					// the sizing want does not
					// drain: that is the want
					// standing as sized, and
					// draining it to the
					// floor and gating there
					// pinned a clean path
					// under its link rate for
					// the gate's whole span.
					// Past the raw want, or under
					// the baseline where the
					// want is sized by a
					// stale-high baseline,
					// the drain continues
					// until the sample
					// settles inside the
					// allowance or stands
					// still for a flat
					// verdict. At or under the
					// raw want with the sample
					// inside the allowance the
					// drain stops and the queue
					// verdict below gates the
					// level it landed on:
					// draining further on the
					// excess regrowth to the
					// quantized want predicts
					// overshot a clean want to
					// a level the window caps,
					// from which the jump
					// regrew past the want and
					// the whole probe and drain
					// cycle repeated with no
					// verdict ever gating it.
					// A shortened route hiding
					// behind the want is learned
					// by the verdict's periodic
					// drain step instead. The
					// held-rate bound is loose:
					// the wire rate across a
					// route transition
					// understates the rate the
					// drain is holding, and a
					// tight bound cancelled the
					// drain and expired the
					// baseline to the queue
					// sample instead.
					wantRawVerdict := rate * (dir.minRTT +
						50*time.Millisecond).Seconds() /
						trunkUsableRatio
					// An audit chain keeps
					// draining while the sample
					// falls with the window at
					// a held rate and still
					// stands past the lifetime
					// minimum plus its queue
					// allowance, whatever the
					// stale baseline's want
					// says: stopping at that
					// want regrows the queue
					// the audit is separating
					// from the route.
					auditChain := dir.auditActive &&
						queueMoved &&
						dir.routeDelta < 0 &&
						dir.level > trunkBufLevels[0] &&
						dir.lifeMinRTT > 0 &&
						rate >= dir.auditRate*0.90 &&
						sample.recentRTT >
							dir.lifeMinRTT+
								60*time.Millisecond &&
						// At or under the floor
						// the chain stops once
						// the queue over the
						// lifetime minimum is
						// inside the floor
						// allowance: draining
						// further collapses the
						// rate, the verdict
						// restores the floor, and
						// the standing queue
						// returns with it.
						!(dir.level <= trunkBufMin &&
							dir.lifeMinRTT >=
								100*time.Millisecond &&
							sample.recentRTT <=
								dir.lifeMinRTT+
									150*time.Millisecond)
					if auditChain || queueMoved &&
						(!rateMoved || queueStrong) &&
						dir.routeDelta < 0 &&
						dir.level > trunkBufLevels[0] &&
						(dir.level > trunkBufMin ||
							dir.auditActive ||
							shorteningHold) &&
						!(dir.auditActive &&
							dir.level <= trunkBufMin &&
							dir.lifeMinRTT >=
								100*time.Millisecond &&
							sample.recentRTT <=
								dir.lifeMinRTT+
									150*time.Millisecond) &&
						rate >= dir.routeRate*0.75 &&
						(sample.recentRTT >
							dir.minRTT+50*time.Millisecond &&
							float64(dir.level) >
								wantRawVerdict ||
							sample.recentRTT <
								dir.minRTT-trunkBaselineBand(dir.minRTT)/2 ||
							// The sample fell with
							// the window at a held
							// rate and now sits
							// under the baseline:
							// queue still stands
							// over a shorter route,
							// and stopping at the
							// stale want regrows it.
							dir.routeInvalid &&
								sample.recentRTT <
									dir.minRTT &&
								float64(dir.level) <
									wantRawVerdict &&
								rate >= dir.routeRate*0.88) {
						dir.drainPending = true
						dir.drainRate = avgRate
						dir.routeFromLevel = 0
						dir.routeRate = 0
						dir.routeRecent = 0
						dir.routeDelta = 0
						dir.routeWindows = 0
						dir.routeAt = time.Time{}
						break
					}
					// A drainable verdict, a
					// level above the floor
					// near its route sizing,
					// re-probes on the drain
					// gate: while the window
					// stands full a shortened
					// route is indistinguishable
					// from the standing queue,
					// and only the periodic
					// drain step learns it. A
					// floor queue cannot drain
					// and keeps the long gate.
					// The drain gate is minutes:
					// the clean want standing
					// in quantization excess is
					// the common verdict, and
					// re-draining it on a short
					// gate taxed the tail and
					// churned the level in a
					// permanent probe cycle.
					// The drain step itself
					// fires only while excess
					// stands past the
					// allowance, and the
					// explained keying below
					// lets regrowth to the
					// want proceed in the
					// meantime without
					// re-probing it in a
					// fast cycle.
					gate := 5 * time.Minute
					if dir.level > trunkBufMin &&
						dir.routeRate*(dir.minRTT+
							50*time.Millisecond).Seconds()/
							trunkUsableRatio >=
							float64(dir.level)/2 &&
						avgRate > 0 &&
						time.Duration(
							trunkUsableRatio*
								float64(trunkBufWantRTT(
									avgRate, dir.minRTT))/
								avgRate*
								float64(time.Second))-
							dir.minRTT >
							75*time.Millisecond {
						gate = 2 * time.Minute
					}
					if dir.routeDelta < 0 &&
						rateMoved && sampleStable &&
						!queueMoved &&
						avgSample > dir.minRTT+
							50*time.Millisecond {
						// A drain verdict at a
						// stable sample past the
						// baseline confirms on a
						// short gate: the next
						// drain verdict at the same
						// sample expires it, instead
						// of standing under the link
						// rate for the long gate.
						gate = time.Minute
					}
					// A verdict reached only by
					// waiting out the verdict span
					// separated nothing: neither
					// the sample moving with the
					// step nor settling inside the
					// allowance judged it. Its gate
					// scales with the excess it
					// leaves standing, and its
					// invalid keying stays at the
					// pre-step rate and sample, so
					// a window collapsed far under
					// the rate the step was taken
					// at, or standing far past its
					// sample, is new evidence
					// instead of a verdict the
					// collapsed window explains by
					// construction.
					timeoutVerdict := !(queueMoved &&
						(!rateMoved || queueStrong)) &&
						!(avgSample <= dir.minRTT+
							50*time.Millisecond &&
							dir.routeMax-dir.routeMin <=
								rangeTol)
					if timeoutVerdict &&
						sampleRange <=
							75*time.Millisecond &&
						avgSample > dir.minRTT+
							400*time.Millisecond &&
						gate > time.Minute {
						gate = time.Minute
					}
					// A drained sample under
					// the baseline that cannot
					// drain further, at the
					// floor or with the rate
					// fallen away, expires the
					// baseline down to it:
					// sizing by the stale
					// baseline regrew past
					// the gate's level and
					// recreated the queue the
					// drain removed, in a
					// cycle the gate keying
					// never caught. The gate
					// then keys to the level
					// the drain landed on,
					// the rate and sample it
					// landed at, and holds
					// the want there while
					// it explains the window.
					expiredDown := sample.recentRTT <
						dir.minRTT-trunkBaselineBand(
							dir.minRTT) &&
						dir.minRTT-sample.recentRTT >
							100*time.Millisecond &&
						(dir.level <= trunkBufMin ||
							rate < dir.routeRate*0.90 ||
							!queueMoved || secondDrain)
					if expiredDown {
						expireBaseline(
							sample.recentRTT)
					}
					// An audit chain that
					// drained the sample to
					// the lifetime minimum's
					// allowance at a held rate
					// proved the excess was
					// queue over that route:
					// the baseline expires to
					// the lifetime minimum. A
					// chain whose rate fell
					// with the window capped
					// at the standing sample
					// instead, and that sample
					// is the route it expires
					// to. Either way the next
					// audit waits out a long
					// spacing, and the gate
					// below keys to the learned
					// baseline without capping
					// regrowth to its want.
					auditDone := dir.auditActive &&
						dir.routeDelta < 0 &&
						dir.lifeMinRTT > 0 &&
						(sample.recentRTT <=
							dir.lifeMinRTT+
								60*time.Millisecond ||
							dir.level <= trunkBufMin &&
								dir.lifeMinRTT >=
									100*time.Millisecond &&
								sample.recentRTT <=
									dir.lifeMinRTT+
										150*time.Millisecond ||
							dir.level <= trunkBufLevels[0] ||
							rate < dir.auditRate*0.90 &&
								sample.recentRTT <=
									dir.lifeMinRTT*3/2)
					if dir.auditActive &&
						dir.routeDelta < 0 &&
						rate < dir.auditRate*0.90 &&
						!auditDone {
						// The rate fell with
						// the window while the
						// sample still stands
						// far past the lifetime
						// minimum: other
						// traffic's queue, or a
						// depressed cap, moves
						// both together, and
						// expiring the baseline
						// to that sample would
						// ratchet it through
						// the queue. The audit
						// is inconclusive and
						// spaces far out; the
						// queue verdict below
						// gates the level.
						dir.auditActive = false
						dir.auditUntil = now.Add(
							10 * time.Minute)
					}
					auditGateRecent := time.Duration(0)
					if auditDone && !expiredDown {
						to := dir.lifeMinRTT
						if rate < dir.auditRate*0.90 &&
							sample.recentRTT > to {
							to = sample.recentRTT
						}
						if to < dir.minRTT {
							expireBaseline(to)
						} else {
							dir.auditActive = false
						}
						dir.auditUntil = now.Add(
							10 * time.Minute)
						auditGateRecent = to +
							50*time.Millisecond
						expiredDown = true
						if dir.level <= trunkBufMin &&
							dir.lifeMinRTT >=
								100*time.Millisecond &&
							gate > 2*time.Minute {
							// A floor audit
							// verdict must not
							// seal a later
							// lengthening at
							// the drained
							// level for the
							// long gate.
							gate = 2 * time.Minute
						}
					}
					dir.queueUntil = now.Add(gate)
					dir.queueRate = avgRate
					dir.queueLevel = dir.level
					dir.queueRecent = avgSample
					if auditGateRecent > 0 {
						dir.queueRecent =
							auditGateRecent
					}
					dir.queueWant = trunkBufWantRTT(
						avgRate, dir.minRTT)
					if !write {
						dir.queueWant =
							trunkBufWantRead(
								avgRate, dir.minRTT)
					}
					dir.queueFromLevel = dir.routeFromLevel
					dir.queueSince = now
					dir.queueFloorHeld =
						avgRate >= dir.routeRate*0.90 &&
							avgRate <= dir.routeRate*1.10
					dir.queueFromDrain = dir.routeDelta < 0
					if timeoutVerdict && !expiredDown &&
						sampleRange <=
							75*time.Millisecond &&
						avgSample > dir.minRTT+
							150*time.Millisecond &&
						avgRate < dir.routeRate*0.85 {
						// Key invalid evidence to
						// the pre-step window: the
						// transition collapsed the
						// rate or carried the
						// sample far past where
						// the step was taken, and
						// keying to the verdict
						// averages seals that
						// collapse inside the gate.
						if dir.routeRate > dir.queueRate {
							dir.queueRate = dir.routeRate
						}
						if dir.routeRecent > 0 &&
							avgSample > dir.routeRecent {
							dir.queueRecent =
								dir.routeRecent
						}
					}
					dir.queueDrain =
						dir.level > trunkBufMin &&
							!expiredDown
					if dir.routeDelta > 0 &&
						dir.routeFromLevel ==
							trunkBufMin &&
						!rateMoved &&
						avgSample > dir.minRTT+
							50*time.Millisecond &&
						!expiredDown {
						// A queue verdict on
						// an up-step from the
						// floor at a held rate
						// returns to the
						// floor in this
						// window and gates
						// there for ten
						// minutes: standing
						// at the stepped
						// level for the gate,
						// draining, and
						// re-probing cycled
						// the level and its
						// queue indefinitely
						// on a slow link. A
						// rate that rose with
						// the step proved the
						// window was the cap
						// and keeps the
						// stepped level. The
						// gate keys to the
						// floor's rate and
						// sample, so the
						// return does not read
						// as invalid evidence
						// and re-arm at once.
						floorReturn = true
						dir.queueUntil = now.Add(
							10 * time.Minute)
						dir.queueLevel = trunkBufMin
						dir.queueRate = avgRate *
							float64(trunkBufMin) /
							float64(dir.level)
						dir.queueRecent =
							dir.routeRecent
						dir.queueDrain = false
						dir.queueWant = trunkBufMin
						dir.queueSince = now
					}
					// A baseline learned down
					// sizes the want correctly,
					// so the gate spaces
					// re-probing without
					// capping regrowth to the
					// drained level under the
					// link rate.
					dir.queueCap = !expiredDown
					if !expiredDown &&
						avgSample <= dir.minRTT+
							50*time.Millisecond &&
						dir.routeRate > 0 &&
						avgRate < dir.routeRate*0.90 {
						// The drain landed
						// inside the allowance
						// only because the
						// window now caps the
						// rate: capping the
						// want at the drained
						// level pins the path
						// under the rate the
						// step held. The
						// verdict keys instead
						// to the sizing want at
						// the held rate and the
						// sample that want
						// predicts, regrowth to
						// it proceeds, and the
						// gate spaces the next
						// drain check from
						// there. Where the rate
						// held at the drained
						// level, that level
						// serves the link inside
						// the allowance and the
						// cap holds it there
						// instead of regrowing
						// into quantization
						// queue.
						wantLevel :=
							trunkBufWantRTT(
								dir.routeRate,
								dir.minRTT)
						if !write {
							wantLevel =
								trunkBufWantRead(
									dir.routeRate,
									dir.minRTT)
						}
						if wantLevel > dir.level {
							dir.queueLevel =
								wantLevel
							dir.queueRate =
								dir.routeRate
							dir.queueRecent =
								time.Duration(
									trunkUsableRatio *
										float64(wantLevel) /
										dir.routeRate *
										float64(time.Second))
							dir.queueCap = false
							dir.queueDrain = true
							dir.queueWant = wantLevel
							dir.queueSince = now
							dir.queueUntil = now.Add(
								2 * time.Minute)
						}
					}
					if until := now.Add(
						10 * time.Minute); until.After(
						dir.probeSuppressUntil) &&
						avgRate >= dir.routeRate*0.90 {
						dir.probeSuppressUntil =
							until
						dir.probeSuppressRate =
							avgRate
						dir.probeSuppressLevel =
							dir.queueLevel
					}
					dir.routeFromLevel = 0
					dir.routeRate = 0
					dir.routeRecent = 0
					dir.routeDelta = 0
					dir.routeWindows = 0
					dir.routeAt = time.Time{}
				}
			}
		}
	}
	minRTT = dir.minRTT
	dir.rate = rate
	if dir.warmup {
		// Warmup window: the kernel queue was empty
		// when it opened, so completions in it include
		// the fill and overstate the link rate. It
		// proves nothing in either direction; the
		// baseline and wire anchors above still
		// update, and the next window is ACK- or
		// arrival-clocked.
		dir.warmup = false
		b.mu.Unlock()
		return
	}
	// Both directions size by the usable window; see
	// trunkBufWantRTT. wantRaw is the unquantized
	// sizing: a want that quantizes back to the
	// standing level from below it is not proof the
	// level is earned, and the deep tier and the
	// probe-return rule both judge by the raw value.
	want := trunkBufWantRTT(rate, minRTT)
	if !write {
		want = trunkBufWantRead(rate, minRTT)
	}
	wantRaw := rate * 0.25
	if minRTT > 0 {
		wantRaw = rate * (minRTT +
			50*time.Millisecond).Seconds() /
			trunkUsableRatio
	}
	// A queue verdict explains the window at the
	// level and sample it was reached at, scaled to
	// the standing level: regrowth to the sizing
	// want raises the rate past the verdict rate and
	// the sample toward its allowance, and keying
	// explained to an upper rate bound dissolved
	// the verdict exactly as regrowth succeeded,
	// re-arming the probe against the level the
	// verdict had just judged. The queue part of
	// the verdict sample scales with the level, the
	// propagation part does not, and an allowance
	// sample is explained at any verdict sample.
	// A level at or under the sizing want is
	// explained at any gate level for the same
	// reason. While the verdict explains the window
	// the want does not regrow past the level it
	// landed on, except where the window itself is
	// the cap at that level, below.
	queueStanding := !dir.queueUntil.IsZero() &&
		now.Before(dir.queueUntil) && dir.queueLevel > 0 &&
		dir.queueRate > 0
	// scaledQueueRate is the verdict rate at the
	// standing level: a window-capped rate scales
	// with the level, so a level drained under the
	// verdict level measures a lower rate on the
	// same path, and judging it against the
	// unscaled verdict rate invalidated the verdict
	// with its own drain. Scaling only downward
	// keeps a regrown level, whose rate the link
	// may cap under the scaled value, from
	// invalidating the verdict the same way.
	scaledQueueRate := dir.queueRate
	if queueStanding && dir.level < dir.queueLevel {
		scaledQueueRate = dir.queueRate *
			float64(dir.level) / float64(dir.queueLevel)
	}
	queueSampleUpper := dir.queueRecent*5/4 +
		trunkBaselineBand(dir.minRTT)
	if queueStanding && dir.queueRecent > dir.minRTT {
		if scaled := dir.minRTT + time.Duration(
			float64(dir.queueRecent-dir.minRTT)*
				float64(dir.level)/
				float64(dir.queueLevel)) +
			trunkBaselineBand(dir.minRTT); scaled >
			queueSampleUpper {
			queueSampleUpper = scaled
		}
	}
	if allowance := dir.minRTT + 50*time.Millisecond +
		trunkBaselineBand(dir.minRTT); allowance >
		queueSampleUpper {
		queueSampleUpper = allowance
	}
	// windowCapped is a rate the standing window
	// itself caps: the BDP is a substantial share
	// of the usable window and the sample stands
	// inside the queue allowance, so no standing
	// queue past the allowance explains the rate
	// and a larger window is the only way the rate
	// can rise. A second, lower share tier covers
	// the dead band a lengthening inside the
	// allowance creates: it caps the rate at the
	// usable window over the longer delay, so its
	// BDP share is the baseline over the sample,
	// and a three-quarter threshold left every
	// lengthening past a third of the baseline
	// where the suspect and probe thresholds, both
	// past the allowance, could not fire either
	// and the growth gate pinned the level
	// forever. The lower tier requires the sample
	// past the confirmation band by a margin, so
	// a settled want standing in its quantization
	// excess does not regrow past a queue verdict
	// on the lower share alone.
	windowCapped := dir.minRTT > 0 && usableNow > 0 &&
		suspectSample > 0 &&
		(suspectSample <= dir.minRTT+50*time.Millisecond ||
			sampleMinConfirms) &&
		(rate*dir.minRTT.Seconds() >= 0.75*usableNow ||
			rate*dir.minRTT.Seconds() >= 0.55*usableNow &&
				suspectSample > dir.minRTT+
					trunkBaselineBand(dir.minRTT)+
					10*time.Millisecond)
	// The explained band stays wide so jitter does
	// not dissolve the verdict, and it has no lower
	// sample bound: a sample falling under the
	// verdict sample is a queue easing, still the
	// queue the verdict judged while excess stands.
	// The invalid band is narrow: a moderate route
	// change behind the gate moves the rate by more
	// than jitter, and gating it for the whole
	// cooldown held a double-digit rate loss the
	// verdict never judged. Invalid evidence re-arms
	// the probe below even while the verdict still
	// explains the window for capping purposes.
	queueExplained := queueStanding &&
		(dir.level <= trunkBufLevelUp(dir.queueLevel) ||
			float64(dir.level) <= float64(want)*1.25) &&
		rate >= scaledQueueRate*0.75 &&
		(dir.queueRecent == 0 || suspectSample == 0 ||
			suspectSample <= queueSampleUpper)
	// Invalid is a mature rate collapse under the
	// scaled verdict rate with excess standing: a
	// young wire anchor understates a steady rate
	// by construction and invalidated the verdict
	// on arithmetic, and a collapse inside the
	// allowance is demand or a small lengthening
	// the growth rules below serve without a probe.
	// A lengthened route caps the rate; a shortened
	// one is learned by the drain gate and the
	// downward suspect. A severe collapse, or a
	// sample far past any route the baseline could
	// expire to, persists about six seconds of
	// mature windows first, as the field comment
	// records; a moderate collapse re-arms on a
	// few windows, so a route that lengthened
	// behind the gate is still learned in seconds.
	// Scaling alone self-seals at a level drained
	// under the verdict level on a lengthened
	// route: the window-capped rate scales exactly
	// with the level, so it never falls under the
	// scaled verdict rate, however far under the
	// verdict rate itself it collapsed. The sample
	// separates that from the verdict's own drain,
	// whose sample falls with the window: a rate
	// collapsed under the unscaled verdict rate
	// with the sample still standing at the
	// verdict sample is invalid evidence too. It
	// persists on the severe span: other traffic
	// swinging across the bottleneck collapses
	// the rate under the unscaled verdict rate
	// with the sample standing for a few seconds
	// at a time, and re-arming on the swing
	// churned the probe on every swing, while a
	// lengthened route stands collapsed through
	// the whole span.
	scaledInvalid := rate < scaledQueueRate*0.90
	// A sample standing past the verdict sample by
	// more than the band is likewise evidence the
	// verdict does not explain, at a held rate as
	// much as a collapsed one: a route that changed
	// behind the gate moves the sample while the
	// link rate holds, and gating it re-armed the
	// verdict lower a gate at a time. It persists
	// on the severe span below, so other traffic
	// swinging the sample past the verdict for a
	// few seconds does not re-probe every swing.
	sampleJumpInvalid := dir.queueRecent > 0 &&
		!sampleMinConfirms &&
		dir.level <= dir.queueLevel &&
		suspectSample > dir.queueRecent+
			trunkBaselineBand(dir.minRTT) &&
		(dir.queueRecent <= dir.minRTT ||
			suspectSample > dir.minRTT+time.Duration(
				float64(dir.queueRecent-dir.minRTT)*
					float64(dir.level)/
					float64(dir.queueLevel))+
				trunkBaselineBand(dir.minRTT))
	rawQueueInvalid := queueStanding && mature &&
		suspectSample >= dir.minRTT+50*time.Millisecond &&
		(scaledInvalid || sampleJumpInvalid ||
			dir.level < dir.queueLevel &&
				rate < dir.queueRate*0.90 &&
				suspectSample >= dir.queueRecent-
					trunkBaselineBand(dir.minRTT))
	if rawQueueInvalid {
		if dir.queueInvalidWindows == 0 ||
			suspectSample < dir.queueInvalidMin-
				trunkBaselineBand(dir.minRTT) ||
			suspectSample > dir.queueInvalidMax+
				trunkBaselineBand(dir.minRTT) {
			dir.queueInvalidWindows = 0
			dir.queueInvalidMin = suspectSample
			dir.queueInvalidMax = suspectSample
		}
		if suspectSample < dir.queueInvalidMin {
			dir.queueInvalidMin = suspectSample
		}
		if suspectSample > dir.queueInvalidMax {
			dir.queueInvalidMax = suspectSample
		}
		dir.queueInvalidWindows++
	} else if mature {
		dir.queueInvalidWindows = 0
		dir.queueInvalidMin = 0
		dir.queueInvalidMax = 0
	}
	invalidNeeded := 3
	if dir.minRTT > 0 &&
		(suspectSample > dir.minRTT+700*time.Millisecond ||
			rate < scaledQueueRate*0.6 ||
			sampleJumpInvalid && !scaledInvalid ||
			rawQueueInvalid && !scaledInvalid) {
		invalidNeeded = int(6000 *
			time.Millisecond / dir.minRTT)
		if invalidNeeded < 8 {
			invalidNeeded = 8
		}
		if invalidNeeded > 32 {
			invalidNeeded = 32
		}
	}
	queueInvalid := rawQueueInvalid &&
		dir.queueInvalidWindows >= invalidNeeded
	// Inside the gate's level keying, only invalid
	// evidence re-arms the route probe: a sample or
	// rate swing past the explained bounds is as
	// consistent with other traffic moving across
	// the bottleneck as with a route change, and
	// arming on the swing alone re-probed every
	// swing. A level that escaped the keying, or
	// no standing verdict, arms as before.
	queueGateBlocks := queueStanding &&
		(dir.level <= trunkBufLevelUp(dir.queueLevel) ||
			float64(dir.level) <= float64(want)*1.25)
	// The cap never holds the want under the sizing
	// want at a level the window itself caps: the
	// verdict level is then the rate's ceiling, the
	// want sized by the capped rate already reaches
	// past it, and capping there pinned the path
	// under its link rate for the gate's span.
	queueCapWant := queueExplained && dir.queueCap &&
		!windowCapped &&
		dir.level <= dir.queueLevel
	if queueCapWant && want > dir.queueLevel {
		// The cap holds at or under the verdict
		// level, inside the allowance as well as
		// past it: a drained level serving the
		// link inside the allowance regrew to
		// the quantized want's quantization
		// queue, re-armed the probe there, and
		// cycled. A cap-limited rate is exempt
		// through windowCapped above, so sizing
		// growth a rising rate proves is not
		// pinned under the link rate, and a
		// level already regrown past the verdict
		// level is not shrunk back to it in a
		// cycle.
		want = dir.queueLevel
	}
	if queueCapWant && want < dir.queueLevel &&
		rate >= scaledQueueRate*0.90 {
		// The verdict level is also a floor
		// while the rate it was reached at
		// holds: a want sized by a baseline the
		// verdict could not separate from queue
		// shrank the level back under the rate
		// the verdict level was serving, and
		// the gate then renewed at the floor.
		// A rate fallen away from the verdict
		// rate releases the floor, so a demand
		// drop still shrinks. The floor gates
		// at the smaller of the verdict level
		// and the larger of the sizing want and
		// the verdict's own want or pre-step
		// level, whichever is smaller: a probe
		// excursion the verdict judged at a
		// held rate proved the smaller level
		// serves the link, and flooring the
		// want back to the excursion level
		// held its standing queue for the
		// gate's whole span at full rate.
		floorLevel := dir.queueLevel
		if dir.queueWant > 0 && dir.queueFloorHeld {
			floorLevel = dir.queueWant
			if dir.queueFromLevel > 0 &&
				dir.queueFromLevel < floorLevel {
				floorLevel = dir.queueFromLevel
			}
			if floorLevel > dir.queueLevel {
				floorLevel = dir.queueLevel
			}
		}
		if want < floorLevel {
			want = floorLevel
		}
	}
	regrowRaised := false
	if queueCapWant && dir.level < dir.queueLevel &&
		rate < dir.queueRate*0.90 &&
		rate >= scaledQueueRate*0.90 &&
		want < dir.queueLevel {
		// The shrink to the verdict floor dropped
		// the rate under the verdict rate in step
		// with the level: the verdict level was
		// serving that rate against a baseline the
		// verdict could not separate from queue,
		// and the floor sized by that baseline
		// caps it. Regrow to the verdict level;
		// where the rate held at the floor, the
		// smaller level serves the link and no
		// regrowth stands its queue back up.
		// The floor then holds the verdict level
		// itself, so the shrink and regrowth do
		// not cycle on every low window.
		want = dir.queueLevel
		regrowRaised = true
		dir.queueWant = dir.queueLevel
		dir.queueFromLevel = dir.queueLevel
	}
	dir.want = want
	// Jump and probe growth past the BDP want needs
	// saturation evidence, not merely a fast rate: the
	// usable window is roughly five quarters of the
	// request once per-buffer overhead is counted, so
	// a buffer-capped direction measures a BDP near
	// that usable window, while a demand-limited rate
	// whose BDP sits well under it is already served
	// by the standing level. Without the evidence a
	// constant 300KB/s at 185ms on a sufficient 64KiB
	// level jumped to 256KiB, shrank back over eight
	// low windows, and jumped again forever, holding
	// a queue peak near 1.7s at a rate that never
	// changed. With no RTT baseline there is no BDP
	// to judge saturation by, and the rate ratio
	// below carries the jump as before. A shrink at
	// about the current rate also suppresses jump and
	// probe for a cooldown: the larger level was just
	// returned unproven at this rate, and re-probing
	// it on the next window is the same cycle with a
	// longer period. BDP-want growth itself is never
	// suppressed; it is sized by the measured rate.
	// The strong mark is a BDP past 92% of the usable
	// window. A rate depressed a few percent under the
	// window cap, by loss, scheduling, or a peer that
	// clocks slightly under its clamp, never reaches
	// it: at 85% of the cap the BDP sits near the
	// request level, the want quantizes back to the
	// standing level, and the direction is pinned at
	// whatever level it reached, the floor included.
	// Persistence is the missing evidence there: a
	// BDP within a quarter of the usable window on
	// three consecutive mature windows earns the
	// probe, but not the fourfold jump, and a
	// demand-limited rate that proves the probe
	// unneeded shrinks back under suppression
	// instead of cycling. A rate depressed further
	// sits under even the weak mark, and one step
	// up its raw want still quantizes back to the
	// level it just reached, so a deep tier that
	// required the want strictly under the level
	// pinned it one level past the floor forever.
	// The deep tier therefore judges by the raw
	// want, and its persistence scales with the
	// depression: ten mature windows past three
	// fifths of the usable window with the want
	// under the level or at the floor, thirty where
	// quantization alone holds the want at a level
	// a deep probe reached or the ratio sits
	// between eleven twentieths and three fifths,
	// forty down to twelve twenty-fifths, and far
	// longer where quantization holds the want at
	// a settled level no deep probe reached, so a
	// rate depressed to about half the window cap
	// still escapes without excursioning every
	// demand-limited fixed point in the range.
	// Below that mark an ultra-long tier reaches
	// to about a third of the usable window: a
	// rate depressed to two fifths of the cap sat
	// at the floor forever under the old mark,
	// indistinguishable in one window from a
	// genuinely slow path at the same rate, so
	// its persistence is minutes of mature
	// windows, scaled to their spacing, and a
	// demand-limited fixed point in the range
	// excursions at most once in that span
	// before suppression and a fresh persistence
	// are owed. A step a deep probe reached
	// re-earns the next on a far shorter
	// persistence, so the escape climbs instead
	// of restarting the minutes at every level.
	// Deep evidence does not accumulate under
	// probe suppression: counting it there made
	// the next excursion fire the moment
	// suppression lapsed.
	// Young-anchor and
	// unproven windows hold both counts, neither
	// advancing nor clearing them, because their
	// bound understates or cannot prove the rate;
	// only a mature proven window speaks.
	bdp := rate * minRTT.Seconds()
	usable := trunkUsableRatio * float64(dir.level)
	saturated := minRTT == 0 || bdp > 0.92*usable
	weakSaturated := minRTT > 0 && !saturated &&
		bdp > 0.75*usable && want <= dir.level
	deepRatio := 0.0
	if usable > 0 {
		deepRatio = bdp / usable
	}
	deepSaturated := minRTT > 0 && !saturated &&
		deepRatio > 0.32 && want <= dir.level &&
		wantRaw < float64(dir.level)
	probeSuppressed := now.Before(dir.probeSuppressUntil) &&
		rate <= dir.probeSuppressRate*2 &&
		(dir.level <= dir.probeSuppressLevel ||
			rate <= dir.probeSuppressRate*1.25)
	deepRequired := 10
	switch {
	case deepRatio <= 0.48:
		spacing := minRTT
		if spacing < 200*time.Millisecond {
			spacing = 200 * time.Millisecond
		}
		persist := 180 * time.Second
		if dir.deepChain {
			persist = 12 * time.Second
		}
		deepRequired = int(persist / spacing)
		if deepRequired < 10 {
			deepRequired = 10
		}
		if deepRequired > 900 {
			deepRequired = 900
		}
	case deepRatio <= 0.55:
		deepRequired = 40
	case deepRatio <= 0.6:
		deepRequired = 30
	case want == dir.level && dir.level > trunkBufMin:
		deepRequired = 30
		if !dir.deepChain {
			deepRequired = 600
		}
	}
	if !wireYoung && wireProof {
		if weakSaturated {
			dir.satWindows++
		} else {
			dir.satWindows = 0
		}
		if deepSaturated && !probeSuppressed {
			dir.deepSatWindows++
		} else if !deepSaturated ||
			deepRatio <= 0.48 {
			dir.deepSatWindows = 0
		}
	}
	// A deep chain continues only where the rate
	// rose with the step it reached: a demand-
	// limited rate stands still across the
	// excursion, and re-probing it on the chain
	// persistence stacked a second excursion on
	// the first before its return could judge it.
	deepQualified := deepSaturated &&
		dir.deepSatWindows >= deepRequired &&
		(!dir.deepChain || dir.deepFromLevel == 0 ||
			rate > dir.deepRate*1.05)
	probeSaturated := saturated || dir.satWindows >= 3 ||
		deepQualified
	if !now.Before(dir.probeSuppressUntil) {
		// Only the deadline clears suppression. A
		// rate above the recorded one bypasses it
		// for that window only past the recorded
		// level, where the higher rate and level
		// are their own proof, or at twice the
		// recorded rate at any level, where a
		// resumed burst is plainly not the demand
		// the shrink judged; neither cancels it:
		// when demand falls back, the shrink's
		// evidence still stands for the rest of
		// the cooldown.
		dir.probeSuppressUntil = time.Time{}
		dir.probeSuppressRate = 0
		dir.probeSuppressLevel = 0
	}
	// Route-probe arming: an excess sample inside
	// the ambiguous band, judged by the wire-bounded
	// rate, on three consecutive mature windows. A
	// queue verdict near its rate, level, and sample
	// disarms it until its deadline; evidence past
	// the verdict re-arms it. The step is one finer
	// level up where the want reaches half the level
	// but not the level itself, or where a standing
	// verdict was invalidated by a rate collapse or
	// sample jump, the signature of a route that
	// lengthened behind the gate and needs the
	// larger window a saturated lengthened route
	// proves by a flat sample; and one finer level
	// down where the
	// want already reaches the level, does not reach
	// half of it, or the ceiling leaves no room up:
	// a level at its want holding excess queue is
	// overshot or sized by a stale-high baseline,
	// and stepping it up only deepens the queue the
	// probe is meant to judge, while the down step
	// drains it and its response separates queue
	// from route as surely as growing does. While a
	// saturation probe return is pending and the
	// want sits under the level, the return shrink
	// resolves the excursion and the route probe
	// does not stack on it; where the want reaches
	// the level no shrink can return it, or a
	// standing verdict was invalidated and the
	// shrink holds for the route probe, a far longer
	// ambiguous excess preempts the pending return
	// with the drain step instead of deadlocking
	// against it. Jump and saturation growth wait
	// on an ambiguous excess, so the two probes
	// never stack on the same evidence. While a
	// route probe stands, shrink holds, so the
	// response is the step's alone.
	// An excess inside the confirmation band at a
	// saturated want is ambiguous too: on a long
	// baseline the band is wider than the queue
	// allowance, so a shortened route's standing
	// queue sits inside it, confirms the stale
	// baseline, and never arms the drain that would
	// learn it. A demand-limited want in the same
	// range is the allowance standing as sized and
	// does not probe.
	// The probe arms across the whole near-full
	// range, not only the ambiguous band: above the
	// band a cross-traffic queue is exactly as
	// consistent with the sample as a lengthened
	// route, and persistence expiry there ratcheted
	// the baseline through the queue. The step
	// verdict separates them at any ratio the
	// window can explain.
	// An excess inside the allowance plus its
	// quantization margin does not re-arm on a
	// fresh verdict's heels, but invalid evidence
	// behind that verdict arms at any excess past
	// the allowance: a moderate lengthening whose
	// excess sits inside the margin was gated by
	// the verdict it invalidated, forever.
	// A deep chain whose rate rose with its step
	// attributes its excess to its own queue: the
	// sample the standing window predicts at the
	// measured rate, usable over rate, stands past
	// the sample, so the excess is the window the
	// chain opened, not route evidence, and neither
	// the route probe nor its drain may preempt the
	// chain while the rate keeps rising.
	deepOwnQueue := dir.deepChain &&
		dir.deepFromLevel > 0 &&
		rate >= dir.deepRate*0.98 &&
		suspectSample > minRTT+50*time.Millisecond &&
		fullRatio <= 1.05 &&
		rate*suspectSample.Seconds() <= usableNow*1.05
	// The arm threshold past a recent verdict is
	// the confirmation band plus 25ms, capped at
	// the old 75ms: the growth exemption covers a
	// lengthening inside the 50ms allowance, and
	// the probe must arm just past it, or a
	// lengthening between the allowance and a
	// fixed 75ms stood gated by a verdict it had
	// already invalidated in substance.
	ambArm := trunkBaselineBand(minRTT) +
		25*time.Millisecond
	if ambArm > 75*time.Millisecond {
		ambArm = 75 * time.Millisecond
	}
	// standingFull is a sample the standing window
	// clocks exactly, inside the queue allowance:
	// rate times sample is the usable window, so
	// the window is the cap whatever share of it
	// the baseline BDP is, and growth is the only
	// probe that separates a lengthened route
	// inside the allowance from queue the window
	// holds. It exempts the growth gate below on
	// the same terms as a window-capped rate; a
	// queue verdict after the step gates regrowth
	// where the step proved queue instead.
	standingFull := fullRatio >= 0.90 &&
		fullRatio <= 1.10 &&
		suspectSample <= minRTT+75*time.Millisecond
	ambiguousExcess := minRTT > 0 &&
		suspectSample > 0 && !deepOwnQueue &&
		(suspectSample-minRTT > 50*time.Millisecond ||
			queueInvalid &&
				suspectSample-minRTT >=
					50*time.Millisecond) &&
		(suspectSample-minRTT > ambArm ||
			queueInvalid ||
			dir.queueUntil.IsZero() ||
			now.After(dir.queueUntil.Add(time.Minute))) &&
		(suspectSample >
			minRTT+trunkBaselineBand(minRTT) ||
			wantRaw >= float64(dir.level)*0.9) &&
		fullRatio > 0.80 && fullRatio <= 1.90
	// Jump and saturation growth also wait on any
	// standing excess near a full window, not only
	// the ambiguous band: jitter flickering the
	// product outside the band otherwise lets an
	// excursion stack on the queue the route probe
	// is judging.
	queueStandingSample := minRTT > 0 &&
		suspectSample-minRTT > 50*time.Millisecond &&
		nearFull && !deepOwnQueue
	if deepOwnQueue && fullRatio >= 0.97 &&
		dir.queueLevel != dir.level {
		// The chain reached the link: the window
		// stands full by its sample at a rate that
		// rose with every step. Hold the level as a
		// queue verdict would, so the sizing want
		// under it does not shrink the escape back
		// and restart the chain under suppression.
		dir.queueUntil = now.Add(10 * time.Minute)
		dir.queueRate = rate
		dir.queueLevel = dir.level
		dir.queueRecent = suspectSample
		dir.queueDrain = false
		dir.queueCap = true
	}
	probePending := dir.probeFromLevel > 0 &&
		dir.level > dir.probeFromLevel &&
		rate <= dir.probeRate*1.25
	probeBlock := probePending && want < dir.level &&
		!queueInvalid
	// At the floor the route probe's only step is
	// up, into queue the floor window already
	// holds on a slow link, and arming it inside
	// probe suppression cycled the level between
	// the floor and one level up, taxing the queue
	// on every cycle. Suppression holds the floor
	// probe while the rate it was judged at
	// stands; a rate collapsed far under it is new
	// evidence and arms as before.
	floorSuppressed := dir.level <= trunkBufMin &&
		now.Before(dir.probeSuppressUntil) &&
		rate >= dir.probeSuppressRate*0.90 &&
		!dir.routeRearm
	// Share-probe verdict: a step up under a stable
	// window-capped excess either bought rate,
	// proving other traffic holds the rest of the
	// queue and the larger window earns its share,
	// or it did not, and the excursion returns
	// under a long share suppression. Success
	// rekeys the queue verdict at the level the
	// step reached, so its floor holds the share
	// and the route probe does not drain it back.
	if dir.shareFromLevel > 0 && !dir.warmup &&
		wireProof && !wireYoung {
		if rate >= dir.shareRate*1.05 {
			dir.shareProveWindows++
		} else {
			dir.shareProveWindows = 0
		}
		switch {
		case dir.level <= dir.shareFromLevel:
			dir.shareFromLevel = 0
			dir.shareRate = 0
			dir.shareProveWindows = 0
			dir.shareChain = false
		case dir.shareProveWindows >= 3:
			dir.queueUntil = now.Add(5 * time.Minute)
			dir.queueRate = rate
			dir.queueLevel = dir.level
			dir.queueRecent = suspectSample
			dir.queueWant = dir.level
			dir.queueFromLevel = dir.level
			dir.queueSince = now
			dir.queueCap = true
			dir.queueDrain = false
			dir.probeFromLevel = 0
			dir.probeRate = 0
			dir.shareFromLevel = 0
			dir.shareRate = 0
			dir.shareProveWindows = 0
			dir.shareChain = suspectSample >
				dir.minRTT+250*time.Millisecond ||
				wantRaw <= float64(dir.level)*0.45
			if dir.shareChain {
				dir.shareDeepSteps++
				dir.shareDeepAt = now
			}
			if dir.shareStableSince.IsZero() {
				dir.shareStableSince = now
			}
		case now.Sub(dir.shareAt) > 12*time.Second:
			dir.shareSuppressUntil =
				now.Add(5 * time.Minute)
			dir.shareFromLevel = 0
			dir.shareRate = 0
			dir.shareProveWindows = 0
			dir.shareChain = false
		}
	}
	// A share probe qualifies only under a queue
	// verdict that has stood stable at its level
	// while the sizing want sits well under that
	// level: the window is full by the sample, the
	// baseline is already judged correct, and the
	// rate is depressed under what the baseline
	// sizing expects, which is the signature of a
	// queue other traffic holds most of. The
	// excess cap bounds the queue tax the step
	// can add, and the cadence bounds how fast
	// share can be bought.
	// A deep collapse sits past those ordinary
	// gates by construction: the excess stands far
	// past the cap, the want a small fraction of
	// the level, the rate under the verdict rate,
	// the level at the floor. Gating the deep tier
	// on the ordinary bounds sealed the share at
	// the floor for as long as other traffic held
	// the queue. The deep tier keeps the stability
	// evidence (verdict age, stable sample, full
	// window) and relaxes the magnitude bounds,
	// and a step that bought rate chains the next
	// on a shorter cadence, bounded per episode.
	if suspectSample <= dir.minRTT+50*time.Millisecond {
		dir.shareStableSince = time.Time{}
		dir.shareChain = false
		dir.shareDeepSteps = 0
	}
	if !dir.shareDeepAt.IsZero() &&
		now.Sub(dir.shareDeepAt) > 10*time.Minute {
		dir.shareDeepSteps = 0
	}
	deepShare := (suspectSample >
		dir.minRTT+250*time.Millisecond ||
		wantRaw <= float64(dir.level)*0.45) &&
		dir.shareDeepSteps < 3
	shareCadence := 20 * time.Second
	if dir.shareChain && deepShare {
		shareCadence = 5 * time.Second
	}
	shareQualified := queueStanding &&
		(dir.queueCap || deepShare &&
			now.Sub(dir.queueSince) >= 60*time.Second) &&
		!sampleMinConfirms &&
		(!dir.queueFromDrain ||
			now.Sub(dir.queueSince) >= 90*time.Second) &&
		dir.shareFromLevel == 0 &&
		(!probePending ||
			now.Sub(dir.queueSince) >= shareCadence) &&
		!dir.queueSince.IsZero() &&
		(now.Sub(dir.queueSince) >= shareCadence ||
			dir.level < dir.queueLevel &&
				suspectSample >= dir.queueRecent-
					trunkBaselineBand(dir.minRTT)/2) &&
		(dir.shareAt.IsZero() ||
			now.Sub(dir.shareAt) >= shareCadence) &&
		now.After(dir.shareSuppressUntil) &&
		dir.level <= trunkBufLevelUp(dir.queueLevel) &&
		(dir.level > trunkBufMin || deepShare) &&
		dir.level < trunkBufMax &&
		wantRaw < float64(dir.level)*0.85 &&
		(wantRaw > float64(dir.level)*0.60 ||
			deepShare &&
				wantRaw > float64(dir.level)*0.15) &&
		fullRatio > 0.80 &&
		(fullRatio <= 1.15 || deepShare && fullRatio <= 1.35) &&
		suspectSample > dir.minRTT+50*time.Millisecond &&
		(suspectSample <= dir.minRTT+250*time.Millisecond ||
			deepShare &&
				suspectSample <=
					dir.minRTT+2500*time.Millisecond) &&
		(rate >= scaledQueueRate*0.90 ||
			deepShare && rate >= scaledQueueRate*0.70) &&
		suspectSample <= dir.queueRecent+
			trunkBaselineBand(dir.minRTT)
	if !wireYoung && wireProof {
		if ambiguousExcess && !floorSuppressed &&
			(!queueGateBlocks || queueInvalid) &&
			dir.routeFromLevel == 0 && !probeBlock {
			dir.excessWindows++
			if probePending && want >= dir.level &&
				suspectSample <= minRTT+
					trunkBaselineBand(minRTT) &&
				dir.excessWindows >= 3 {
				// The want reaches the level
				// the probe grew to and the
				// sample sits inside the
				// confirmation band: the
				// level is the sizing want
				// standing in its allowance,
				// not an excursion awaiting
				// return, and draining it
				// would cycle against the
				// want. The pending return
				// clears; an excess past the
				// band still preempts it with
				// the drain step on the
				// longer persistence.
				dir.probeFromLevel = 0
				dir.probeRate = 0
				dir.excessWindows = 0
			}
		} else if queueGateBlocks && !queueInvalid ||
			probeBlock || floorSuppressed ||
			suspectSample <= minRTT+50*time.Millisecond ||
			!ambiguousExcess &&
				!(suspectSample-minRTT >
					50*time.Millisecond &&
					suspectSample > minRTT+
						trunkBaselineBand(minRTT)) {
			// An excess sample whose product a
			// rate measurement mismatch pushed
			// just past the band holds the count:
			// the excess stands, only its band
			// arithmetic flickered.
			dir.excessWindows = 0
		}
	}
	routeRaised := false
	routeShrinkRaised := false
	routeTarget := 0
	routeRaiseRate := rate
	routeRaiseRecent := suspectSample
	if dir.drainPending && !wireYoung &&
		wireProof && dir.routeFromLevel == 0 {
		// The drain steps again at once while the
		// rate holds; a rate that fell away took
		// the queue with it and cancels the drain.
		// The step is to about three quarters of
		// the level: one finer level per verdict
		// stretched a long-baseline drain chain
		// over tens of seconds of mature-window
		// spacing, and the sample response separates
		// queue from route at the larger step as
		// surely. The step stops at the raw sizing
		// want while the sample does not prove the
		// baseline stale-high: a three-quarter step
		// past the want overshot a clean path to a
		// level the window caps, from which the
		// jump regrew past the want and the probe
		// cycle repeated. The excess regrowth to
		// the quantized want predicts is its
		// allowance and quantization queue, not
		// proof the want is stale; a sample under
		// the baseline is that proof, and only
		// then does the drain step past the want.
		dir.drainPending = false
		if rate >= dir.drainRate*0.88 &&
			dir.level > trunkBufLevels[0] &&
			(dir.level > trunkBufMin || dir.auditActive ||
				shorteningHold) &&
			sample.recentRTT > 0 {
			routeTarget = trunkBufLevelDown(
				dir.level * 3 / 4)
			if sample.recentRTT >= minRTT &&
				!dir.auditActive {
				// Stop at the raw want, not
				// its quantization: a want
				// quantizing back to the
				// standing level would
				// cancel the drain step
				// while excess still stands.
				if wantRawDrain := rate * (minRTT +
					50*time.Millisecond).Seconds() /
					trunkUsableRatio; routeTarget <
					trunkBufLevelDown(
						int(wantRawDrain)) {
					routeTarget = trunkBufLevelDown(
						int(wantRawDrain))
				}
			}
			if routeTarget < dir.level {
				want = routeTarget
				routeShrinkRaised = true
				routeRaiseRecent = sample.recentRTT
			}
		}
		dir.drainRate = 0
	}
	if dir.queueDrain && !dir.queueUntil.IsZero() &&
		!now.Before(dir.queueUntil) &&
		!wireYoung && wireProof &&
		dir.routeFromLevel == 0 && !routeShrinkRaised &&
		(dir.level > trunkBufMin ||
			dir.level > trunkBufLevels[0] &&
				suspectSample > minRTT+150*time.Millisecond &&
				wantRaw <= float64(dir.level)*0.65) &&
		dir.level <= trunkBufLevelUp(dir.queueLevel) &&
		rate >= dir.queueRate*0.88 &&
		suspectSample > minRTT+50*time.Millisecond &&
		fullRatio > 0.80 {
		// A queue verdict that never separated its
		// queue from a shortened route hiding behind
		// it expires at a still-full window with
		// excess standing past the allowance: drain
		// one step from the level the verdict held,
		// instead of regrowing into the queue and
		// re-probing the same step in a cycle. A
		// sample inside the allowance is the want
		// standing as sized and does not drain. The
		// verdict chain drains further while the
		// sample falls at a held rate, or gates
		// again at the level it lands on.
		routeTarget = trunkBufLevelDown(dir.level - 1)
		want = routeTarget
		routeShrinkRaised = true
		routeRaiseRecent = suspectSample
		dir.queueUntil = time.Time{}
		dir.queueRate = 0
		dir.queueLevel = 0
		dir.queueRecent = 0
		dir.queueDrain = false
		dir.queueCap = false
		dir.excessWindows = 0
	}
	// Baseline audit: a baseline far above the
	// lifetime minimum, at a full window whose
	// sample stands past that minimum's queue
	// allowance, may be queue the window itself
	// holds over a shorter route. No suspect or
	// probe threshold separates it, because the
	// excess over the inflated baseline can sit
	// inside its own band while the queue over
	// the true route stands for the life of the
	// trunk, and a queue gate renewing at the
	// inflated want holds it there. The audit
	// drains one finer level, bypassing the gate,
	// and the verdict chain above either expires
	// the baseline toward the lifetime minimum
	// as the sample falls with the window, or
	// proves the baseline is the route and spaces
	// the next audit far out. A baseline only
	// moderately above the lifetime minimum is
	// ordinary lengthening evidence and does not
	// audit.
	// A queue verdict standing for minutes at a
	// stable moderate excess may equally be a route
	// that lengthened behind the gate: the sample
	// and rate the verdict explains are then the
	// lengthened route's own, and share steps buy
	// rate by growing the window without ever
	// learning the baseline. A periodic audit drain
	// separates them, bounded to moderate excess
	// so a deep cross-traffic queue, whose sample
	// barely moves across the step, is not expired
	// into the baseline.
	verdictAudit := queueStanding && dir.queueCap &&
		dir.shareFromLevel == 0 && !dir.shareChain &&
		!dir.queueSince.IsZero() &&
		now.Sub(dir.queueSince) >= 20*time.Second &&
		!dir.shareStableSince.IsZero() &&
		now.Sub(dir.shareStableSince) >= 90*time.Second &&
		suspectSample > minRTT+100*time.Millisecond &&
		suspectSample <= minRTT+300*time.Millisecond &&
		fullRatio > 0.80 && fullRatio <= 1.35
	// A verdict standing at a deep excess with the
	// sizing want a small fraction of the level may
	// be a depression queue the verdict floor holds
	// at full rate: the rate holds because the link
	// serves it, the sample stands because the
	// window stands in its own queue, and neither
	// invalid evidence nor share steps separate it
	// from cross traffic. The audit drain does: a
	// sample falling with the window at a held rate
	// chains the drain to the want, while a rate
	// falling with the window is share other
	// traffic holds and spaces the audit far out.
	// The excess-window bound keeps a small share
	// window, whose whole queue tax is minor, out
	// of the audit.
	deepVerdictAudit := queueStanding && dir.queueCap &&
		dir.shareFromLevel == 0 && !dir.shareChain &&
		!dir.queueSince.IsZero() &&
		now.Sub(dir.queueSince) >= 20*time.Second &&
		suspectSample > minRTT+250*time.Millisecond &&
		suspectSample <= minRTT+2500*time.Millisecond &&
		wantRaw <= float64(dir.level)*0.45 &&
		usableNow-rate*(minRTT+
			50*time.Millisecond).Seconds() > 64<<10 &&
		fullRatio > 0.80 && fullRatio <= 1.35
	// At the level floor the usable window alone can
	// stand over 200ms of queue on a slow path whose
	// BDP is far under it; the same audit steps one
	// finer level under the floor, and a rate that
	// falls with the step restores the verdict. The
	// excess threshold is deep: a moderate floor
	// queue is the sizing allowance at a slow rate,
	// and draining under the floor there seals a
	// later lengthening at the drained level. The
	// want bound separates the two: a sizing want
	// well under the floor proves the floor window
	// itself stands the queue, while a want near
	// the floor is allowance the rate needs. A
	// stable sample separates it from jitter,
	// whose excess is bunching occupancy.
	floorVerdictAudit := queueStanding &&
		rate >= 15_000 &&
		dir.level <= trunkBufMin &&
		(dir.floorAuditAt.IsZero() ||
			now.Sub(dir.floorAuditAt) >= 30*time.Second) &&
		dir.shareFromLevel == 0 && !dir.shareChain &&
		!dir.queueSince.IsZero() &&
		now.Sub(dir.queueSince) >= 10*time.Second &&
		suspectSample > minRTT+100*time.Millisecond &&
		dir.sampleMin > 0 &&
		suspectSample-dir.sampleMin <= 25*time.Millisecond &&
		suspectSample <= minRTT+2500*time.Millisecond &&
		wantRaw <= float64(dir.level)*0.65 &&
		fullRatio > 0.80 && fullRatio <= 1.35
	verdictAudit = verdictAudit || deepVerdictAudit ||
		floorVerdictAudit
	// A baseline more than three times the lifetime
	// minimum with the sample standing past it at
	// a full window is a route that shortened
	// back under its own queue: the sample cannot
	// fall under the baseline while the window
	// stands, so no suspect or reseed separates
	// it, and audit spacing set by an earlier
	// flat verdict on the long route must not
	// hold the queue for minutes. The drain step
	// bypasses the spacing; the verdict chain
	// still expires the baseline only as the
	// sample falls with the window at a held
	// rate, so a genuinely long route re-proves
	// itself instead of collapsing.
	flapAudit := dir.lifeMinRTT >= 100*time.Millisecond &&
		(rate >= 300_000 ||
			rate >= 40_000 && dir.level <= 2*trunkBufMin) &&
		minRTT > 3*dir.lifeMinRTT &&
		suspectSample >= minRTT &&
		suspectSample <= minRTT+250*time.Millisecond &&
		// A sample standing at the baseline with
		// no excess is also a route that just
		// lengthened to it, and draining that
		// route staircases the level under the
		// link rate. The soft case is bounded to
		// high rates, where the window a sealed
		// queue holds is large and the drain
		// verdict separates it in one step;
		// excess past the baseline audits at
		// any rate.
		(suspectSample > minRTT+50*time.Millisecond ||
			rate >= 400_000) &&
		fullRatio > 0.80 && fullRatio <= 1.90
	if !routeShrinkRaised && !wireYoung && wireProof &&
		dir.routeFromLevel == 0 && !probePending &&
		!dir.deepChain &&
		dir.level > trunkBufLevels[0] && dir.lifeMinRTT > 0 &&
		(verdictAudit ||
			minRTT > dir.lifeMinRTT+35*time.Millisecond &&
				minRTT*100 > dir.lifeMinRTT*135 &&
				suspectSample > dir.lifeMinRTT+
					60*time.Millisecond &&
				fullRatio > 0.80 && fullRatio <= 1.90) &&
		(floorVerdictAudit || flapAudit ||
			!now.Before(dir.auditUntil)) &&
		(dir.routeVerdictAt.IsZero() ||
			now.Sub(dir.routeVerdictAt) >=
				10*time.Second ||
			flapAudit && now.Sub(dir.routeVerdictAt) >=
				5*time.Second) {
		if !dir.auditActive {
			dir.auditRate = rate
		}
		dir.auditActive = true
		if verdictAudit {
			// One separating step per spacing:
			// the verdict outcome may not set
			// the spacing on every branch, and
			// re-auditing each cadence drained
			// a cross-traffic share to the
			// floor a step at a time.
			dir.auditUntil = now.Add(10 * time.Minute)
		}
		if floorVerdictAudit {
			dir.floorAuditAt = now
			// The step under the floor is the
			// verdict; a saturation probe straight
			// back to the floor would undo it and
			// cycle. Suppress probes at this rate
			// for the audit spacing.
			dir.probeSuppressUntil = now.Add(30 * time.Second)
			dir.probeSuppressRate = rate
			dir.probeSuppressLevel = trunkBufLevels[0]
		}
		routeTarget = trunkBufLevelDown(dir.level - 1)
		if flapAudit && !floorVerdictAudit {
			// A flap drain steps to three
			// quarters of the level: one finer
			// level per verdict spacing left a
			// deep sealed queue standing past
			// thirty seconds, and the sample
			// response separates queue from
			// route at the larger step as
			// surely.
			routeTarget = trunkBufLevelDown(
				dir.level * 3 / 4)
		}
		want = routeTarget
		routeShrinkRaised = true
		routeRaiseRecent = suspectSample
		dir.queueUntil = time.Time{}
		dir.queueRate = 0
		dir.queueLevel = 0
		dir.queueRecent = 0
		dir.queueDrain = false
		dir.queueCap = false
		dir.excessWindows = 0
	}
	excessNeeded := 3
	if probePending && minRTT > 0 {
		excessNeeded = int(3000 *
			time.Millisecond / minRTT)
		if excessNeeded < 8 {
			excessNeeded = 8
		}
		if excessNeeded > 15 {
			excessNeeded = 15
		}
	}
	// Resize dwell: a route probe does not re-arm
	// within seconds of the last verdict on the
	// same excess, so traffic swinging across the
	// bottleneck resizes at most once per dwell
	// instead of on every swing. Invalid evidence
	// behind a verdict is exempt: it is the route
	// change the dwell must not delay.
	routeDwell := !dir.routeVerdictAt.IsZero() &&
		(now.Sub(dir.routeVerdictAt) < 20*time.Second &&
			!queueInvalid ||
			sampleMinConfirms &&
				dir.sampleMinAt.After(
					dir.routeVerdictAt) &&
				now.Sub(dir.routeVerdictAt) <
					60*time.Second)
	if (dir.excessWindows >= excessNeeded ||
		dir.routeRearm) && !wireYoung &&
		wireProof && dir.routeFromLevel == 0 &&
		!routeShrinkRaised &&
		(!routeDwell || dir.routeRearm) &&
		!floorSuppressed {
		dir.excessWindows = 0
		if dir.routeRearm {
			// The inconclusive verdict steps
			// again at once in its direction,
			// from the sample it settled at:
			// dwell and excess persistence
			// judged the transition, not this
			// step. A down re-arm against a
			// large excess steps to about
			// three quarters, so a standing
			// queue drains in a few verdicts
			// instead of one finer level per
			// verdict for minutes.
			stepDir := dir.routeRearmDir
			dir.routeRearm = false
			dir.routeRearmDir = 0
			if stepDir < 0 && dir.level > trunkBufLevels[0] &&
				(dir.level > trunkBufMin || dir.auditActive ||
					shorteningHold) {
				routeTarget = trunkBufLevelDown(
					dir.level - 1)
				if suspectSample > dir.minRTT+
					300*time.Millisecond {
					if down := trunkBufLevelDown(
						dir.level * 3 / 4); down <
						routeTarget {
						routeTarget = down
					}
				}
				want = routeTarget
				routeShrinkRaised = true
			} else if stepDir > 0 &&
				dir.level < trunkBufMax &&
				(dir.maxLevel == 0 ||
					dir.maxLevel > dir.level) {
				routeTarget = trunkBufLevelUp(dir.level)
				if want < routeTarget {
					want = routeTarget
				}
				routeRaised = true
			}
		} else {
			dir.routeRearms = 0
		}
		if !routeRaised && !routeShrinkRaised {
			// Invalid evidence at a held rate with
			// the sample jumped past the verdict is
			// queue over a shorter route: step
			// down. A collapsed rate is a
			// lengthened route needing the larger
			// window: step up.
			sampleJumpHeld := sampleJumpInvalid &&
				dir.queueRate > 0 &&
				rate >= dir.queueRate*0.90 &&
				dir.level > trunkBufLevels[0]
			if (want >= dir.level*3/4 && want < dir.level ||
				queueInvalid && !sampleJumpHeld) &&
				!(dir.level < trunkBufMin &&
					suspectSample > dir.minRTT+
						75*time.Millisecond) &&
				dir.level < trunkBufMax &&
				(dir.maxLevel == 0 ||
					dir.maxLevel > dir.level) {
				routeTarget = trunkBufLevelUp(dir.level)
				if want < routeTarget {
					want = routeTarget
				}
				routeRaised = true
			} else if dir.level > trunkBufLevels[0] &&
				(dir.level > trunkBufMin || dir.auditActive ||
					shorteningHold) {
				// Below the floor a down step
				// needs own-queue proof: an audit
				// chain whose sample moved with
				// the window, or a shortening
				// hold. Sizing far under the
				// level is not proof: a share
				// window under cross traffic
				// sizes small by its collapsed
				// rate, and draining it drains
				// share while its flat verdict
				// expires the baseline through
				// the cross queue.
				routeTarget = trunkBufLevelDown(
					dir.level - 1)
				want = routeTarget
				routeShrinkRaised = true
			} else if dir.level < trunkBufMax &&
				!(dir.level < trunkBufMin &&
					suspectSample > dir.minRTT+
						75*time.Millisecond) &&
				(dir.maxLevel == 0 ||
					dir.maxLevel > dir.level) {
				// At the drain floor there is
				// no down step: the up step is
				// the only probe a slow link's
				// standing queue admits.
				routeTarget = trunkBufLevelUp(dir.level)
				if want < routeTarget {
					want = routeTarget
				}
				routeRaised = true
			}
		}
	}
	routeActive := dir.routeFromLevel > 0
	// When the measured rate clocks the current level
	// more than four times a second and the direction
	// is saturated, the buffer is the cap, not the
	// link: that ratio means the path RTT is under
	// ~300ms and every RTT moves a full window.
	// Growth then jumps four times at once instead of
	// one level per window: from the 16KiB floor at
	// 185ms RTT (usable ~20KiB per RTT, ~110KB/s) the
	// first proven window jumps to 64KiB and the next
	// to 256KiB, whose usable window clocks ~1.7MB/s
	// at that RTT. A 400kbit/s link measures 50KB/s,
	// a ratio of three against the floor, and never
	// jumps. The ceiling is a 1MiB request, so the
	// socket buffer stops being the cap once the
	// tuner has grown it there.
	if saturated && !probeSuppressed && !routeActive &&
		!routeRaised && !routeShrinkRaised &&
		!queueStandingSample &&
		rate > 4*float64(dir.level) && want < dir.level*4 {
		want = dir.level * 4
	}

	// Saturation probe for longer paths, where the
	// ratio above cannot fire: when the measured BDP
	// already nears the usable window, the measured
	// rate is buffer-capped and understates the path,
	// so BDP sizing alone creeps one level per window
	// toward a BDP that grows with every level. The
	// probe raises the want at most one level past
	// the standing level, however far the BDP want
	// already reaches: doubling a want that
	// quantization had already raised a level probed
	// two levels past the proof, and the overshoot
	// shrank back through the level the rate had
	// actually proven. The shrink path returns the
	// buffer if the next windows do not prove the
	// probe, and the shrink suppresses an immediate
	// re-probe at the same rate.
	// The probe is counted where it lands, in the
	// growth branch below, not where it is raised:
	// a raised want the wire bound or a failed
	// resize then refuses never probed anything.
	probeRaised := routeRaised
	probeWeak := false
	// The 100ms floor keeps a short path's probe
	// excursion, and its queue, from buying nothing:
	// BDP sizing already grows there. A deep-tier
	// probe is the exception, because a depressed
	// rate just under that floor quantizes its raw
	// want back to the level and pins there, and
	// its step is one finer level under the longest
	// persistence the tiers ask.
	deepOnlyProbe := deepQualified && !saturated &&
		dir.satWindows < 3
	// A standing-full sample past the confirmation
	// band inside the allowance is saturation
	// evidence at any baseline: the sizing want
	// quantizes back to the level exactly at the
	// allowance boundary, and the deep tier's
	// finer step on its long persistence stretched
	// recovery there past any demand jump.
	standingGrow := standingFull &&
		(dir.level <= trunkBufMin ||
			dir.probeFromLevel > 0 &&
				rate > dir.probeRate*1.25) &&
		suspectSample > minRTT+trunkBaselineBand(minRTT) &&
		want <= dir.level
	if (probeSaturated || standingGrow) &&
		(!probeSuppressed || standingGrow &&
			rate > dir.probeSuppressRate*1.25) &&
		!routeActive && !routeRaised &&
		!routeShrinkRaised &&
		(!queueStandingSample || standingGrow) &&
		(minRTT >= 100*time.Millisecond ||
			deepOnlyProbe || standingGrow) &&
		want < dir.level*2 &&
		(saturated || standingGrow || want <= dir.level) {
		want *= 2
		if want > dir.level*2 {
			want = dir.level * 2
		}
		if !saturated && !standingGrow &&
			dir.satWindows < 3 {
			// A deep-tier probe steps one finer
			// level, not a doubling: its evidence
			// is the weakest, and a demand-limited
			// rate in this range returns from a
			// small excursion under suppression
			// instead of a doubled queue. A
			// depressed rate re-earns the next
			// step on the same evidence.
			if up := trunkBufLevelUp(dir.level); want != up {
				// The step is one finer level
				// even where the sizing want
				// sits far under the level and
				// doubling it still does not
				// reach the next level.
				want = up
			}
		}
		if want > trunkBufMax {
			want = trunkBufMax
		}
		if want > dir.level {
			probeRaised = true
			probeWeak = !saturated
		}
	}
	// The share probe steps one finer level up
	// past the sizing want, exempt from the queue
	// sample and suppression blocks that pin a
	// share-collapsed level: those blocks judged
	// the standing queue, and this step is how a
	// window buying share out of that queue is
	// separated from a demand-limited rate, whose
	// step buys nothing and suppresses the next.
	shareRaised := false
	if shareQualified && !routeActive && !routeRaised &&
		!routeShrinkRaised {
		up := trunkBufLevelUp(dir.level)
		if up > dir.level {
			want = up
			shareRaised = true
			probeRaised = true
		}
	}
	// The jump and the probe stack on the same
	// evidence, so their combined growth is capped
	// at four times the level per window, as is any
	// single window's growth: the next window
	// re-proves the rate at the new level before it
	// grows again, which bounds the kernel queue a
	// misread rate can open ahead of interactive
	// streams.
	if want > dir.level*4 {
		want = dir.level * 4
	}
	if want > trunkBufMax {
		want = trunkBufMax
	}
	if routeActive && want > dir.level {
		want = dir.level
	}
	if want > dir.level && !routeRaised && !shareRaised &&
		!regrowRaised &&
		!windowCapped && !standingFull &&
		!probeSaturated &&
		!(dir.level <= trunkBufMin &&
			want <= trunkBufLevelUp(trunkBufMin) &&
			suspectSample > minRTT+150*time.Millisecond &&
			dir.sampleMin > minRTT+100*time.Millisecond) &&
		suspectSample > minRTT+
			trunkBaselineBand(minRTT) &&
		wantRaw < float64(dir.level)*1.1 {
		// A raw want barely past the level, rate
		// jitter crossing a quantization boundary,
		// does not grow into standing excess: the
		// excursion opens queue the route probe
		// then drains, in a cycle whose lagging
		// sample can expire the baseline. A want
		// well past the level is demand proof and
		// grows as before. A window-capped rate, or
		// saturation persistence, is exempt: a
		// route lengthened by less than the queue
		// allowance leaves the sample past the
		// confirmation band at every level, the raw
		// want barely past the level at every level,
		// and capping growth there pinned the path
		// under its link rate with no probe able to
		// fire, since the quantized want already
		// reached past the level.
		want = dir.level
	}
	if floorReturn && want > trunkBufMin {
		// The verdict return stands over jump and
		// probe growth raised on the same window:
		// the step just proved the floor is the
		// level this rate earns.
		want = trunkBufMin
	}
	if queueStanding && !routeRaised && !shareRaised &&
		!standingGrow && want > dir.want {
		// Jump and saturation growth do not excursion
		// past the sizing want a queue verdict
		// already judged while that verdict stands;
		// the route probe's own step is the
		// exception, and it arms only on evidence
		// the verdict does not explain. BDP-want
		// growth itself proceeds, including past
		// the verdict level where the window caps
		// the rate there, but a rate swing other
		// traffic causes does not jump the level
		// multiples past its want into the queue
		// the verdict measured.
		want = dir.want
		if !dir.queueCap && dir.queueLevel > want {
			// Regrowth to the level a drain
			// verdict keyed, whose rate the
			// drained level lost, is the
			// verdict's own sizing, not an
			// excursion past it.
			want = dir.queueLevel
		}
		if want < dir.level {
			want = dir.level
		}
	}
	if dir.maxLevel > 0 &&
		(dir.maxLevelAt.IsZero() ||
			now.Sub(dir.maxLevelAt) > time.Minute) {
		// A proven ceiling expires and is re-probed:
		// a system limit raised after the clamp, or a
		// clamp read during a transient, must not cap
		// growth for the life of the trunk. The
		// re-probe is one setsockopt; a ceiling still
		// standing is recorded again with a fresh
		// deadline.
		dir.maxLevel = 0
		dir.maxLevelAt = time.Time{}
	}
	if dir.maxLevel > 0 && want > dir.maxLevel &&
		dir.maxLevel >= dir.level {
		want = dir.maxLevel
	}
	if dir.level < trunkBufMin && want > dir.level &&
		suspectSample <= minRTT+150*time.Millisecond &&
		fullRatio > 0.80 && fullRatio <= 1.35 &&
		!routeRaised && !shareRaised {
		// A level drained under the floor at a
		// held rate is proven-slow: sizing want
		// never goes under the floor, so uncapped
		// it regrows the queue the drain just
		// removed in one window, and jump or
		// probe growth stacked on it undoes the
		// drain outright. While excess stands the
		// level holds; once it clears, regrowth
		// steps one finer level at a time, each
		// step judged by its own sample, instead
		// of jumping back to the floor want whose
		// queue the drain already measured. A
		// faster link moves the sample and the
		// rate, and the steps follow it up. A
		// large excess releases the cap: that is
		// a lengthened route capping the rate at
		// the drained level, not the queue the
		// drain measured, and holding there seals
		// the tail under the link rate.
		if suspectSample > minRTT+75*time.Millisecond {
			want = dir.level
		} else if up := trunkBufLevelUp(dir.level); want > up {
			want = up
		}
	}
	if want > dir.level && !wireProof {
		// No wire proof this window: a first counter
		// reading, a dip, or a missing counter. The
		// app rate may be kernel fill, so it cannot
		// prove growth, and it does not count as a
		// low window either. The level and the low
		// count stand until a bounded window speaks.
	} else if want > dir.level {
		// A young-anchor bound understates the rate,
		// so a want above the level despite it is
		// proven growth and is not gated. A failed
		// resize retries after its backoff instead
		// of on every window.
		dir.lowWindows = 0
		dir.provenAt, dir.provenLevel = now, dir.level
		if !now.Before(dir.applyRetryAt) {
			if got := b.applyLockedAt(c, dir, write,
				want, now); got > dir.level {
				if routeRaised {
					dir.routeFromLevel = dir.level
					dir.routeRate = routeRaiseRate
					dir.routeRecent =
						routeRaiseRecent
					dir.routeMin = routeRaiseRecent
					dir.routeMax = routeRaiseRecent
					dir.routeSum = 0
					dir.routeRateSum = 0
					dir.routeDelta = int(
						trunkUsableRatio *
							float64(got-dir.level))
					dir.routeWindows = 0
					dir.routeAt = now
				} else if dir.probeFromLevel > 0 &&
					dir.level > dir.probeFromLevel &&
					wantRaw >= float64(dir.level) {
					// The standing level is
					// proven by its raw want:
					// the probe that reached
					// it is no longer pending
					// a verdict, and a later
					// shrink is ordinary.
					dir.probeFromLevel = 0
					dir.probeRate = 0
				}
				if probeRaised && !routeRaised &&
					want <= dir.want {
					// Growth the sizing want
					// already asked for is not a
					// probe excursion, however
					// the saturation rules stacked
					// on it: no return is pending
					// against the want.
					probeRaised = false
				}
				if probeRaised {
					dir.probeFromLevel = dir.level
					dir.probeRate = rate
					if shareRaised {
						dir.shareAt = now
						dir.shareFromLevel = dir.level
						dir.shareProveWindows = 0
						// Judge the step
						// against the verdict
						// rate scaled to this
						// level, not a jittered
						// landing window: a low
						// window at the step
						// would let ordinary
						// jitter prove share
						// the step never bought.
						dir.shareRate = rate
						if dir.queueLevel > 0 {
							if scaled := dir.queueRate *
								float64(dir.level) /
								float64(dir.queueLevel); scaled >
								dir.shareRate {
								dir.shareRate = scaled
							}
						}
					}
					if deepOnlyProbe {
						dir.deepFromLevel = dir.level
						dir.deepRate = rate
					}
					dir.probes++
					trunkBufStat(write,
						"mux_trunk_buf_probe")
					if probeWeak {
						trunkBufStat(write,
							"mux_trunk_buf_probe_weak_sat")
					}
				}
				dir.deepChain = probeRaised &&
					deepOnlyProbe
				dir.level = got
				dir.growAt = now
				dir.grows++
				dir.satWindows = 0
				dir.deepSatWindows = 0
				dir.provenAt, dir.provenLevel =
					now, got
				trunkBufStat(write, "mux_trunk_buf_grow")
				trunkBufStat(write, fmt.Sprintf(
					"mux_trunk_buf_level_%d", got))
			}
		}
	} else if want < dir.level && wireYoung {
		// A young anchor understates a steady rate by
		// the anchor age over the RTT, at any RTT:
		// counting those windows as low shrank a
		// proven level on arithmetic, not on the
		// path, and at a long RTT four young windows
		// close before one mature window can speak.
		// The young bound gates growth only here;
		// shrink waits for a mature anchor, whose
		// span measures the rate it judges. The low
		// count stands, neither grown nor cleared,
		// until a mature window speaks.
	} else if want < dir.level && !wireProof {
		// A dip, missing counter, or first counter
		// reading bounds nothing about demand, so it
		// neither shrinks nor clears the low count:
		// an anchored window judges nothing, on the
		// same terms as the client.
	} else if want < dir.level && routeSuspect {
		// The want is sized by a baseline the
		// recent sample contradicts: counting
		// these windows as low halves the level
		// toward the floor on stale arithmetic
		// while the route evidence accumulates.
		// The count stands until the baseline
		// expires or the excess clears.
	} else if want < dir.level &&
		dir.shareFromLevel > 0 &&
		dir.level > dir.shareFromLevel &&
		now.Sub(dir.shareAt) < 12*time.Second {
		// A share probe is being judged: the want
		// sits under the stepped level by
		// construction, and counting those windows
		// as low returns the step before the rate
		// response can prove or refuse it.
	} else if want < dir.level && !routeShrinkRaised &&
		routeActive {
		// A route probe stands: shrink holds so the
		// response is the step's alone, pending
		// saturation return included, since the
		// route step itself records one.
	} else if want < dir.level && !routeShrinkRaised &&
		!floorReturn &&
		(!probePending || queueInvalid) &&
		ambiguousExcess &&
		(!queueExplained || queueInvalid) {
		// The excess sample is inside the ambiguous
		// band and the route probe is arming or
		// standing: shrinking on the stale baseline
		// is the moderate-lengthening pin, and it
		// would also move the window under the
		// probe's response. The count stands until
		// the verdict, however far under the level
		// the stale want sits: a rate collapse
		// behind a queue gate sized exactly such a
		// want and halved the level before the probe
		// could read its step. A queue verdict
		// releases the count, and the down-step
		// probe is the shrink that separates queue
		// from route meanwhile. A pending saturation
		// probe return is exempt: its excursion
		// opened the standing queue, the route probe
		// does not arm over its return, and holding
		// the shrink against both deadlocked the
		// level at the excursion with its queue
		// standing.
	} else if want < dir.level && deepSaturated &&
		!probeSuppressed && !routeShrinkRaised &&
		!ambiguousExcess &&
		(!probePending || rate > dir.probeRate*1.05 ||
			deepOwnQueue) &&
		(!dir.deepChain || dir.deepFromLevel == 0 ||
			rate >= dir.deepRate*0.98) {
		// The BDP sits past the deep mark of the
		// usable window while the want quantizes
		// under the level: that is the depressed
		// cap the deep tier probes, and counting
		// these windows as low shrinks the level
		// back before the tier's evidence can
		// accumulate. Under suppression the
		// probe already answered, so lows count
		// and the level settles; under an
		// ambiguous excess the standing queue
		// already proves the level overshot, and
		// holding the shrink for deep evidence
		// the excess blocks from probing would
		// stand the queue for the gate's span.
		// A deep chain whose rate did not rise
		// with its step is demand-limited and
		// cannot qualify, so its excursion
		// returns instead of standing forever.
	} else if want < dir.level {
		dir.lowWindows++
		// A probe the next windows do not prove
		// returns after two low windows, not four:
		// the excursion's standing queue is the
		// cost being bounded, and its evidence is
		// already specific. An ordinary shrink
		// still needs four, so a rate dip does not
		// collapse a proven buffer. A level proven
		// within the last few seconds needs far
		// longer: bulk alternating with a trickle
		// on a two-second square wave shrank the
		// level in every trickle phase and regrew
		// it in every bulk phase, serving the bulk
		// phase under its demand while the level
		// churned. The hysteresis is bounded by
		// the proving window's age, so a durable
		// demand drop still shrinks once the proof
		// is stale.
		lowNeeded := 4
		if !dir.provenAt.IsZero() &&
			now.Sub(dir.provenAt) < 6*time.Second &&
			dir.provenLevel >= dir.level {
			lowNeeded = 30
		}
		if dir.probeFromLevel > 0 &&
			dir.level > dir.probeFromLevel &&
			rate <= dir.probeRate*1.25 {
			lowNeeded = 2
		}
		if routeShrinkRaised || floorReturn {
			lowNeeded = 0
		}
		// Shrink dwell: two low windows inside the
		// dwell after a growth do not return it.
		// Traffic swinging across the bottleneck
		// on a sub-second period otherwise grows
		// and shrinks the level on every swing;
		// a durable drop outlasts the dwell and
		// shrinks then. A baseline that just moved
		// by more than a factor of two sizes at
		// once, dwell included.
		if !routeShrinkRaised && !floorReturn &&
			!probePending &&
			!dir.growAt.IsZero() &&
			now.Sub(dir.growAt) < 10*time.Second &&
			(dir.baselineShiftAt.IsZero() ||
				now.Sub(dir.baselineShiftAt) >
					30*time.Second) &&
			lowNeeded < 50 {
			lowNeeded = 50
		}
		if dir.lowWindows >= lowNeeded &&
			!now.Before(dir.applyRetryAt) {
			// Shrink to the want, at most halving
			// per shrink: a rate dip (credit pause,
			// ACK burst gap) must not collapse a
			// proven buffer straight to the floor
			// and restart the ramp, which is the
			// grow/shrink oscillation a long path
			// otherwise settles into. A route
			// down-step shrinks one finer level.
			target := want
			if half := dir.level / 2; target < half &&
				(dir.baselineShiftAt.IsZero() ||
					now.Sub(dir.baselineShiftAt) >
						30*time.Second) {
				// A baseline that just moved by
				// more than a factor of two sizes
				// to its want in one shrink: the
				// standing queue is the old
				// path's, and halving toward the
				// want stands it for minutes.
				target = half
			}
			if routeShrinkRaised {
				target = routeTarget
			}
			fromLevel := dir.level
			if got := b.applyLockedAt(c, dir, write,
				target, now); got < dir.level {
				if routeShrinkRaised {
					dir.routeFromLevel = fromLevel
					dir.routeRate = routeRaiseRate
					dir.routeRecent =
						routeRaiseRecent
					dir.routeMin = routeRaiseRecent
					dir.routeMax = routeRaiseRecent
					dir.routeSum = 0
					dir.routeRateSum = 0
					dir.routeDelta = int(
						trunkUsableRatio *
							float64(got-fromLevel))
					dir.routeWindows = 0
					dir.routeAt = now
					if queueInvalid {
						dir.routeInvalid = true
					}
					dir.probeFromLevel = 0
					dir.probeRate = 0
					if !floorVerdictAudit &&
						!dir.auditActive {
						dir.probes++
						trunkBufStat(write,
							"mux_trunk_buf_probe")
					}
				}
				dir.level = got
				dir.shrinks++
				dir.satWindows = 0
				if !(dir.deepChain &&
					dir.deepFromLevel > 0 &&
					rate > dir.deepRate*1.05) {
					// A shrink of a chain whose
					// rate rose with its step is
					// not its negative result:
					// the chain and its evidence
					// stand, and the suppression
					// below stays short.
					dir.deepSatWindows = 0
					dir.deepChain = false
				}
				dir.provenAt, dir.provenLevel =
					now, got
				// A shrink back to the level a
				// probe grew from, at about the
				// probe's rate, is the probe's
				// negative result: suppress far
				// longer than an ordinary shrink
				// so constant demand does not
				// cycle. Suppression is keyed to
				// the level shrunk from as well
				// as the rate, and a shorter
				// suppression never replaces a
				// longer one still standing:
				// demand oscillating past the
				// rate bypass otherwise re-probes
				// on every swing and each return
				// shrink resets the clock short.
				suppress := 30 * time.Second
				suppressRate := rate
				if dir.probeFromLevel > 0 &&
					got <= dir.probeFromLevel &&
					rate <= dir.probeRate*1.25 &&
					!(dir.deepChain &&
						rate > dir.deepRate*1.05) {
					suppress = 5 * time.Minute
					// Suppression keys to the
					// rate the probe was tried
					// at, not the rate the
					// return shrink happens to
					// measure: bulk alternating
					// with a trickle returned
					// the probe in the trickle
					// phase, and the next bulk
					// phase bypassed suppression
					// keyed to the trickle rate
					// and re-probed every cycle.
					if dir.probeRate > suppressRate {
						suppressRate = dir.probeRate
					}
					dir.probeFromLevel = 0
					dir.probeRate = 0
				}
				if routeShrinkRaised {
					// The down-step is a
					// diagnostic, not a
					// returned probe: its
					// verdict sets whatever
					// suppression follows.
					suppress = 0
				}
				if suppress > 0 {
					if until := now.Add(
						suppress); until.After(
						dir.probeSuppressUntil) {
						dir.probeSuppressUntil =
							until
						dir.probeSuppressRate =
							suppressRate
						dir.probeSuppressLevel =
							fromLevel
					} else if fromLevel >
						dir.probeSuppressLevel {
						dir.probeSuppressLevel =
							fromLevel
					}
				}
				trunkBufStat(write,
					"mux_trunk_buf_shrink")
				trunkBufStat(write, fmt.Sprintf(
					"mux_trunk_buf_level_%d", got))
			}
			dir.lowWindows = 0
		}
	} else {
		// The standing level is proven by this
		// window: decay runs from here. An unproven
		// window (dip or missing counter) does not
		// refresh the decay anchor.
		dir.lowWindows = 0
		if wireProof {
			dir.provenAt, dir.provenLevel = now, dir.level
			if mature && suspectSample <=
				minRTT+trunkBaselineBand(
					minRTT)+50*time.Millisecond {
				dir.probeProveWindows++
			} else {
				dir.probeProveWindows = 0
			}
			if dir.probeFromLevel > 0 &&
				dir.level > dir.probeFromLevel &&
				(wantRaw >= float64(dir.level) ||
					rate > dir.probeRate*1.25 ||
					dir.probeProveWindows >= 8) {
				// The raw want, a rate well past
				// the probe's, or the quantized
				// want standing at the level
				// with an allowance sample
				// persisting proves the level
				// the probe reached: a later
				// shrink is ordinary and must
				// not inherit the probe
				// return's long suppression,
				// and a pending return that no
				// shrink can resolve does not
				// stand forever against the
				// want.
				dir.probeFromLevel = 0
				dir.probeRate = 0
				dir.probeProveWindows = 0
			}
		}
	}
	b.mu.Unlock()
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.CloseWrite()
		return
	}
	c.Close()
}

// readBurst reads once (blocking) then drains already-buffered bytes.
func readBurst(br *bufio.Reader, buf []byte) (int, error) {
	n, err := br.Read(buf)
	if n > 0 {
		for n < len(buf) && br.Buffered() > 0 {
			m, _ := br.Read(buf[n:])
			if m == 0 {
				break
			}
			n += m
		}
		return n, nil
	}
	return 0, err
}

// ---- UDP ASSOCIATE NAT table ----

// natQueueMaxAge bounds how long an ASSOCIATE
// datagram or reply may wait in a queue before it
// reaches the wire. The destination refreshes at the
// wire send, not at queue acceptance, and the
// client's routing entry expires five seconds after
// this destination: a datagram queued past the bound
// would refresh the destination long after the
// client admitted it, leaving the destination live
// after the routing entry expired for another
// association to claim. Past the bound the datagram
// drops with its charge refunded and no refresh
// stands for traffic that never went out.
const natQueueMaxAge = 5 * time.Second

// natDestCap bounds destinations per NAT table. The
// client's mux routing table uses the same cap, so a
// destination the client admits is never refused at
// the server for a slot the client counted as free.
const natDestCap = 64

// natDestExpiry is the destination idle expiry: 120
// seconds after its last wire traffic in either
// direction. lastUse carries nanoseconds so the
// expiry instant is that traffic plus the window,
// not a whole-second truncation of it.
const natDestExpiry = 120 * time.Second

// natNeverUsedExpiry bounds a destination that has
// carried no wire traffic in either direction. The
// creation stamp starts its idle clock so setup has a
// deadline, but a destination whose queued datagrams
// all dropped or failed to write holds its slot and
// global target charge for no traffic the peer ever
// saw; it expires shortly after the last queued
// datagram could still have gone out, and a later
// datagram recreates it. A young queued write still
// holds it past this bound until it settles.
const natNeverUsedExpiry = natQueueMaxAge + 2*time.Second

// natCharge is custody of one association bucket
// charge. The charge travels with its datagram through
// every queue between acceptance and the wire — the
// writer control queue, a gathered batch, a pending
// writer chunk, and the session send buffer's
// segments — and settles exactly once: commit when
// the datagram reaches the wire (the carrier write,
// or packetization into the reliable session), refund
// when any stage drops it (queue-age expiry at any
// emission check, stale-incarnation splice, write
// failure, destination eviction or table close with
// writes still queued, control-queue eviction, or
// the session actor refusing a reply). Gathering a
// frame into a batch settles nothing. Settling is a
// single CAS, so racing drop paths and a racing
// successful send cannot refund twice or refund a
// datagram that went out. queuedAt stamps queue
// acceptance for the age bound; onCommit, when set,
// runs once on commit — a reply refreshes its
// destination there, at the wire send, never at
// queue acceptance or gather.
type natCharge struct {
	bucket   *tokenBucket
	amount   int
	queuedAt time.Time
	onCommit func(time.Time)
	settled  atomic.Bool
}

func (c *natCharge) commit() {
	if c != nil && c.settled.CompareAndSwap(false, true) &&
		c.onCommit != nil {
		// The refresh instant is capped at the
		// queue-age bound: a carrier write that
		// blocked past it delivered the reply
		// early in the batch long before
		// completion, and refreshing from
		// completion would let the destination
		// outlive the client's routing entry.
		refreshAt := time.Now()
		if !c.queuedAt.IsZero() {
			if bound := c.queuedAt.Add(
				natQueueMaxAge); bound.Before(refreshAt) {
				refreshAt = bound
			}
		}
		c.onCommit(refreshAt)
	}
}

// commitIncomplete settles the charge for bytes that
// went out in an incomplete record: the bucket charge
// stands, but the destination does not refresh,
// because the peer never received a whole reply.
func (c *natCharge) commitIncomplete() {
	if c != nil {
		c.settled.CompareAndSwap(false, true)
	}
}

// aged reports whether the datagram waited in queues
// past the age bound. An unstamped charge is not aged.
func (c *natCharge) aged(now time.Time) bool {
	return c != nil && !c.queuedAt.IsZero() &&
		now.Sub(c.queuedAt) > natQueueMaxAge
}

func (c *natCharge) refund() {
	if c != nil && c.settled.CompareAndSwap(false, true) {
		c.bucket.refund(c.amount)
	}
}

// natReply is one ASSOCIATE reply queued for the UDP
// session actor, with its bucket charge in custody:
// the actor commits it when the datagram reaches the
// wire and refunds it when amplification, the global
// bucket, or the write drops it.
type natReply struct {
	data   []byte
	charge *natCharge
}

type natDest struct {
	conn    *net.UDPConn
	ip      netip.Addr
	port    int
	lastUse atomic.Int64
	// createdAt stamps destination creation, the
	// anchor for the never-used expiry; wireUsed
	// records the first datagram that reached the
	// wire in either direction, after which the
	// ordinary idle expiry governs. writing counts
	// writes the writer has taken from the queue but
	// not settled, guarded by the table mutex, so a
	// draining close can tell queued from in-flight.
	createdAt time.Time
	wireUsed  atomic.Bool
	writing   int
	// writingUntil is the queue-age bound of the
	// in-flight write, guarded by the table mutex:
	// expiry must not reap the destination under a
	// young write the writer already took from the
	// queue, whose custody no longer stands there.
	writingUntil time.Time
	pending      [][]byte
	// pendingCharges is the bucket charge of each
	// pending datagram, parallel to pending: a
	// destination that never becomes ready refunds
	// them, since none of the datagrams was sent.
	// pendingCustody carries the same charges as
	// custody tokens once they move to the write queue.
	pendingCharges []int
	pendingCustody []*natCharge
	pendingBytes   int
	wq             chan []byte
	// wqCustody is the charge of each queued write,
	// parallel to wq in FIFO order, guarded by the
	// table mutex. Enqueue appends under that mutex
	// together with the channel send, and eviction
	// drains both under it, so a charge cannot be
	// stranded in the queue or settled by two holders.
	wqCustody []*natCharge
	done      chan struct{}
	doneOnce  sync.Once
	ready     bool
	dead      bool
}

func (d *natDest) stop() {
	d.doneOnce.Do(func() { close(d.done) })
}

type natTable struct {
	mu     sync.Mutex
	dests  map[string]*natDest
	closed bool
	// draining refuses new datagrams while queued
	// and pending writes settle ahead of a deferred
	// close; destination setup already in flight
	// still completes so its datagrams can go out.
	draining bool
	send     func(addrEncoded, payload []byte) bool
	// sendCharged, when set, takes custody of the reply
	// charge: returning true means the receiver settles
	// it (commit at the wire send, refund on any drop
	// before it); returning false leaves it with the
	// caller, which refunds. Without it, a successful
	// send commits.
	sendCharged func(addrEncoded, payload []byte,
		charge *natCharge) bool
	clientIP netip.Addr
	// maxData is the carrier data cap: address encoding
	// plus payload together. A shorter address encoding
	// leaves the saved bytes to the payload, and a
	// longer one (a domain name) takes them from it, so
	// the payload cap follows the address actually
	// carried instead of the longest IP form.
	maxData int
	// One bucket shared by both directions: the association ceiling
	// applies to in+out combined, not per direction.
	bucket *tokenBucket
}

func newNATTable(clientIP netip.Addr, maxData int, send func([]byte, []byte) bool) *natTable {
	rate := cfg.udpMbps * 1e6 / 8
	burst := rate * 0.010
	if burst > 64<<10 {
		burst = 64 << 10
	}
	if burst < 8192 {
		burst = 8192
	}
	return &natTable{
		dests: map[string]*natDest{}, send: send, clientIP: clientIP,
		maxData: maxData,
		bucket:  &tokenBucket{tokens: burst, last: time.Now(), rate: rate, burst: burst},
	}
}

// setClientIP moves dial-rate and dial-admission charging to a new
// client address (peer migration).
func (nt *natTable) setClientIP(ip netip.Addr) {
	nt.mu.Lock()
	nt.clientIP = ip
	nt.mu.Unlock()
}

// natDestKey canonicalizes a destination spelling to
// the one NAT entry it names: an IPv4-mapped IPv6
// literal, a domain-form IP literal, and the plain IPv4
// form share an entry, as do domain spellings differing
// only in case or one trailing root dot. Aliases held
// as separate entries would each reserve a global
// target slot and a destination slot for one socket's
// worth of traffic. A domain name and the address it
// resolves to stay separate entries: resolution is not
// known at key time and may change between datagrams.
func natDestKey(host string, port int) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		return "i\x00" + ip.Unmap().String() + "\x00" +
			strconv.Itoa(port)
	}
	return "d\x00" + strings.ToLower(
		strings.TrimSuffix(host, ".")) + "\x00" +
		strconv.Itoa(port)
}

func (nt *natTable) handle(data []byte) {
	host, port, consumed, ok := parseAddr(data)
	if !ok || port < 1 || port > 65535 {
		return
	}
	payload := data[consumed:]
	if len(payload) == 0 || len(data) > nt.maxData {
		statInc("assoc_oversize_drop")
		return
	}
	// A destination refused without resolution, a
	// blocked address literal or an invalid hostname,
	// is refused before the pacing charge, the
	// destination slot, and the global target charge,
	// on the same terms as the dial rate charge: no
	// setup work happens for it, so a burst of such
	// datagrams cannot pace out or crowd out
	// datagrams that would have been forwarded while
	// an asynchronous setup failure refunds them. A
	// name that resolves only to blocked addresses
	// keeps its charge until setup fails, since the
	// resolution work happened under it.
	if err := preDialErr(host, port); err != nil {
		if errors.Is(err, errBlocked) {
			statInc("dial_blocked")
		}
		return
	}
	// Charged only once the datagram is accepted below: charging
	// here burns the association budget on closed/cap/pending
	// drops. Wire size, not payload alone, is the cost.
	charge := len(data) + 43
	key := natDestKey(host, port)
	nt.mu.Lock()
	if nt.closed || nt.draining {
		nt.mu.Unlock()
		return
	}
	d, exists := nt.dests[key]
	if !exists {
		if len(nt.dests) >= natDestCap || !nt.bucket.tryTake(charge) {
			nt.mu.Unlock()
			statInc("assoc_dest_cap_drop")
			return
		}
		if !reserveCounter(&globalTargets, globalTargetCap) {
			nt.bucket.refund(charge)
			nt.mu.Unlock()
			statInc("assoc_dest_cap_drop")
			return
		}
		d = &natDest{
			createdAt:      time.Now(),
			pending:        [][]byte{append([]byte{}, payload...)},
			pendingCharges: []int{charge},
			pendingCustody: []*natCharge{
				{bucket: nt.bucket, amount: charge,
					queuedAt: time.Now()}},
			pendingBytes: len(payload),
			wq:           make(chan []byte, 32),
			done:         make(chan struct{}),
		}
		d.lastUse.Store(time.Now().UnixNano())
		nt.dests[key] = d
		nt.mu.Unlock()
		go nt.createDest(key, d, host, port)
		return
	}
	// Idle expiry refreshes only when a datagram
	// reaches the wire, in either direction: queue
	// acceptance is not traffic the peer can observe,
	// and a datagram queued then dropped, or queued
	// past the age bound, must not keep the
	// destination alive past the client's
	// routing-entry expiry, so later replies arrived
	// with no entry to route them by. Custody stamps
	// queue acceptance for the age bound instead.
	if d.dead {
		nt.mu.Unlock()
		return
	}
	if !d.ready {
		if len(d.pending) < 8 && d.pendingBytes+len(payload) <= 32<<10 {
			if !nt.bucket.tryTake(charge) {
				statInc("assoc_pacing_drop")
			} else {
				d.pending = append(d.pending, append([]byte{}, payload...))
				d.pendingCharges = append(d.pendingCharges, charge)
				d.pendingCustody = append(d.pendingCustody,
					&natCharge{bucket: nt.bucket, amount: charge,
						queuedAt: time.Now()})
				d.pendingBytes += len(payload)
			}
		} else {
			statInc("assoc_pending_drop")
		}
		nt.mu.Unlock()
		return
	}
	if !nt.bucket.tryTake(charge) {
		nt.mu.Unlock()
		statInc("assoc_pacing_drop")
		return
	}
	// Enqueue payload and custody together under the
	// table mutex: eviction drains both under the same
	// mutex, so a write queued after eviction drained
	// the queue cannot strand its charge there.
	select {
	case d.wq <- append([]byte{}, payload...):
		d.wqCustody = append(d.wqCustody,
			&natCharge{bucket: nt.bucket, amount: charge,
				queuedAt: time.Now()})
		nt.mu.Unlock()
	default:
		nt.mu.Unlock()
		nt.bucket.refund(charge)
		statInc("assoc_write_queue_drop")
	}
}

// natWriteDeadline caps a destination write at the
// queue-age bound from queue acceptance: a fixed two
// seconds from dequeue let a datagram queued nearly
// five seconds refresh the destination nearly seven
// seconds after acceptance, past the margin the
// client's routing entry allows.
func natWriteDeadline(charge *natCharge,
	now time.Time) time.Time {
	deadline := now.Add(2 * time.Second)
	if charge != nil && !charge.queuedAt.IsZero() {
		if bound := charge.queuedAt.Add(
			natQueueMaxAge); bound.Before(deadline) {
			deadline = bound
		}
	}
	return deadline
}

// writeDest drains a destination's write queue off the caller's read loop,
// with a write deadline so a full socket buffer cannot stall other work.
func (nt *natTable) writeDest(d *natDest) {
	for {
		select {
		case payload := <-d.wq:
			// The head custody entry is this
			// payload's charge: one writer, FIFO
			// queue, and eviction refunds only the
			// tail entries matching payloads it
			// drained itself.
			nt.mu.Lock()
			var charge *natCharge
			if len(d.wqCustody) > 0 {
				charge = d.wqCustody[0]
				d.wqCustody = d.wqCustody[1:]
			}
			d.writing++
			d.writingUntil = natWriteDeadline(charge,
				time.Now())
			nt.mu.Unlock()
			settle := func() {
				nt.mu.Lock()
				d.writing--
				d.writingUntil = time.Time{}
				nt.mu.Unlock()
			}
			if charge.aged(time.Now()) {
				charge.refund()
				statInc("assoc_queue_age_drop")
				settle()
				continue
			}
			deadline := natWriteDeadline(charge,
				time.Now())
			if !deadline.After(time.Now()) {
				charge.refund()
				statInc("assoc_queue_age_drop")
				settle()
				continue
			}
			d.conn.SetWriteDeadline(deadline)
			if _, err := d.conn.Write(payload); err != nil {
				charge.refund()
				statInc("assoc_write_error")
			} else {
				d.lastUse.Store(time.Now().UnixNano())
				d.wireUsed.Store(true)
				charge.commit()
			}
			settle()
		case <-d.done:
			return
		}
	}
}

func (nt *natTable) createDest(key string, d *natDest, host string, port int) {
	nt.mu.Lock()
	clientIP := nt.clientIP
	nt.mu.Unlock()
	if err := preDialErr(host, port); err != nil {
		if errors.Is(err, errBlocked) {
			statInc("dial_blocked")
		}
		nt.removeDest(key, d)
		return
	}
	if !checkDialRate(clientIP) {
		statInc("dial_rate_limited")
		nt.removeDest(key, d)
		return
	}
	release, ok := dialAcquire(clientIP)
	if !ok {
		nt.removeDest(key, d)
		return
	}
	defer release()
	ips, err := resolveHost(host)
	if err != nil {
		nt.removeDest(key, d)
		return
	}
	filtered := filterDialIPs(ips, port)
	if len(filtered) == 0 {
		statInc("dial_blocked")
		nt.removeDest(key, d)
		return
	}
	ip := filtered[0]
	udpAddr := &net.UDPAddr{IP: ip.AsSlice(), Port: port}
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		nt.removeDest(key, d)
		return
	}
	nt.mu.Lock()
	if nt.closed || d.dead {
		nt.mu.Unlock()
		conn.Close()
		return
	}
	d.conn = conn
	d.ip = ip
	d.port = port
	d.ready = true
	pending := d.pending
	pendingCustody := d.pendingCustody
	d.pending = nil
	d.pendingCharges = nil
	d.pendingCustody = nil
	d.pendingBytes = 0
	// Transfer pending writes and their custody to the
	// write queue under the table mutex, on the same
	// terms as handle: eviction after this point drains
	// payload and charge together, and no pending write
	// can land in the queue after that drain.
	var dropped []*natCharge
	for i, p := range pending {
		var charge *natCharge
		if i < len(pendingCustody) {
			charge = pendingCustody[i]
		}
		if charge.aged(time.Now()) {
			// Setup outlasted the queue-age bound:
			// the datagram drops instead of
			// refreshing the destination long
			// after the client admitted it.
			dropped = append(dropped, charge)
			continue
		}
		select {
		case d.wq <- p:
			d.wqCustody = append(d.wqCustody, charge)
		default:
			dropped = append(dropped, charge)
		}
	}
	nt.mu.Unlock()
	for _, charge := range dropped {
		charge.refund()
		statInc("assoc_write_queue_drop")
	}
	go nt.writeDest(d)
	go nt.pumpDest(key, d)
}

// hasYoungQueued reports whether a write inside the
// queue-age bound is still queued or in flight for
// the destination.
func (nt *natTable) hasYoungQueued(d *natDest) bool {
	nt.mu.Lock()
	defer nt.mu.Unlock()
	now := time.Now()
	if d.writing > 0 && now.Before(d.writingUntil) {
		return true
	}
	for _, charge := range d.wqCustody {
		if charge != nil && !charge.aged(now) {
			return true
		}
	}
	return false
}

// destExpiry is the instant a destination expires:
// last wire traffic plus the idle window, or, while
// no datagram has reached the wire in either
// direction, the short never-used bound from
// creation, whichever comes first.
func (d *natDest) destExpiry() time.Time {
	expiry := time.Unix(0,
		d.lastUse.Load()).Add(natDestExpiry)
	if !d.wireUsed.Load() && !d.createdAt.IsZero() {
		if bound := d.createdAt.Add(
			natNeverUsedExpiry); bound.Before(expiry) {
			expiry = bound
		}
	}
	return expiry
}

func (nt *natTable) pumpDest(key string, d *natDest) {
	// Creation stamps last use before the pump starts;
	// a zero stamp is unset, not an expiry in 1970.
	if d.lastUse.Load() == 0 {
		d.lastUse.Store(time.Now().UnixNano())
	}
	if d.createdAt.IsZero() {
		d.createdAt = time.Now()
	}
	buf := make([]byte, 16<<10)
	for {
		// The read deadline is the expiry instant
		// itself, last use plus the idle window: a
		// fixed window from each read start let
		// outbound traffic near the end of a window
		// push expiry a further window out, holding
		// the destination and its global target slot
		// long past 120 seconds idle. Traffic during
		// the read moves last use, the deadline fires
		// early, and the loop re-arms at the new
		// instant.
		d.conn.SetReadDeadline(d.destExpiry())
		n, err := d.conn.Read(buf)
		if err != nil {
			// Idle expiry: keep the destination while its
			// expiry instant is still ahead (traffic
			// during the read moved it), or while a
			// queued write inside the age bound is still
			// heading for the wire: refresh moved to the
			// wire send, so expiry must not reap the
			// destination under a datagram about to
			// refresh it.
			if time.Now().Before(d.destExpiry()) ||
				nt.hasYoungQueued(d) {
				select {
				case <-d.done:
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			nt.removeDest(key, d)
			return
		}
		payload := buf[:n]
		if len(payload) == 0 {
			// Empty payloads are dropped in both
			// directions: an empty reply earns no
			// destination refresh and charges no
			// association allowance.
			statInc("assoc_empty_drop")
			continue
		}
		addrEncoded := encodeAddr(d.ip, d.port)
		if len(addrEncoded)+len(payload) > nt.maxData {
			statInc("assoc_oversize_drop")
			continue
		}
		// Charge full wire cost (address + framing
		// overhead) in custody: the charge stays only
		// for a reply that reaches the wire, and every
		// queue or emission drop refunds it, so a
		// dropped reply burns nothing.
		charge := len(addrEncoded) + len(payload) + 43
		if !nt.bucket.tryTake(charge) {
			statInc("assoc_pacing_drop")
			continue
		}
		// Refresh at the wire send, through the
		// custody commit, not on receipt or queue
		// acceptance: an oversize, paced-out,
		// unqueued, or queue-aged reply never reaches
		// the client, so it must not keep this
		// destination alive past the client's routing
		// entry for it.
		custody := &natCharge{
			bucket: nt.bucket, amount: charge,
			queuedAt: time.Now(),
			onCommit: func(refreshAt time.Time) {
				for {
					cur := d.lastUse.Load()
					if refreshAt.UnixNano() <= cur ||
						d.lastUse.CompareAndSwap(cur,
							refreshAt.UnixNano()) {
						break
					}
				}
				d.wireUsed.Store(true)
			},
		}
		sent := false
		if nt.sendCharged != nil {
			sent = nt.sendCharged(addrEncoded, payload, custody)
		} else if nt.send != nil && nt.send(addrEncoded, payload) {
			custody.commit()
			sent = true
		}
		if !sent {
			custody.refund()
			statInc("assoc_reply_queue_drop")
		}
	}
}

// refundPendingLocked returns the bucket charges of
// datagrams still pending on a destination that will
// never send them, and of writes still queued for it.
// Caller holds nt.mu; the charges are cleared so a
// second removal refunds nothing. Queued writes drain
// here: payloads the writer already took keep their
// head custody entries and settle on the write result,
// so only the tail entries matching drained payloads
// refund here.
func (nt *natTable) refundPendingLocked(d *natDest) {
	if len(d.pendingCustody) > 0 {
		for _, charge := range d.pendingCustody {
			charge.refund()
		}
	} else {
		for _, charge := range d.pendingCharges {
			nt.bucket.refund(charge)
		}
	}
	d.pending = nil
	d.pendingCharges = nil
	d.pendingCustody = nil
	d.pendingBytes = 0
	if d.wq != nil {
		drained := 0
	drain:
		for {
			select {
			case <-d.wq:
				drained++
			default:
				break drain
			}
		}
		if drained > len(d.wqCustody) {
			drained = len(d.wqCustody)
		}
		tail := d.wqCustody[len(d.wqCustody)-drained:]
		for _, charge := range tail {
			charge.refund()
		}
		d.wqCustody = d.wqCustody[:len(d.wqCustody)-drained]
	}
}

func (nt *natTable) removeDest(key string, d *natDest) {
	nt.mu.Lock()
	if nt.dests[key] == d {
		delete(nt.dests, key)
		globalTargets.Add(-1)
	}
	d.dead = true
	// Creation failure lands here with datagrams
	// still pending: their charges refund, since
	// none was sent.
	nt.refundPendingLocked(d)
	conn := d.conn
	nt.mu.Unlock()
	d.stop()
	if conn != nil {
		conn.Close()
	}
}

func (nt *natTable) close() {
	nt.mu.Lock()
	nt.closed = true
	var dests []*natDest
	for _, d := range nt.dests {
		d.dead = true
		nt.refundPendingLocked(d)
		dests = append(dests, d)
		globalTargets.Add(-1)
	}
	nt.dests = map[string]*natDest{}
	nt.mu.Unlock()
	for _, d := range dests {
		d.stop()
		if d.conn != nil {
			d.conn.Close()
		}
	}
}

// settled reports whether every destination's queued,
// pending, and in-flight writes have settled: nothing
// is left that a close would drain or refund instead
// of forwarding.
func (nt *natTable) settled() bool {
	nt.mu.Lock()
	defer nt.mu.Unlock()
	for _, d := range nt.dests {
		if len(d.pending) > 0 ||
			len(d.wqCustody) > 0 || d.writing > 0 {
			return false
		}
	}
	return true
}

// closeAfterFlush defers the close until writes
// already accepted settle, bounded by maxWait: a
// datagram forwarded just before a close (a stashed
// ASSOCIATE datagram ahead of a stashed RST, applied
// on migration proof) is still in destination setup
// or the write queue when the close lands, and an
// immediate close drains and refunds it instead of
// forwarding it. New datagrams are refused from the
// start of the drain, so nothing sent after the
// close forwards; setup already in flight completes.
// Past the bound the close proceeds and unsettled
// writes drop on the usual terms.
func (nt *natTable) closeAfterFlush(maxWait time.Duration) {
	nt.mu.Lock()
	if nt.closed || nt.draining {
		nt.mu.Unlock()
		return
	}
	nt.draining = true
	nt.mu.Unlock()
	go func() {
		deadline := time.Now().Add(maxWait)
		for !nt.settled() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		nt.close()
	}()
}

// ---- mux ----

const muxRecordMaxData = 8192
const muxFrameMaxData = muxRecordMaxData - 8

func muxEncode(sid uint32, typ, flags byte, data []byte) []byte {
	f := make([]byte, 8+len(data))
	binary.BigEndian.PutUint32(f[0:4], sid)
	f[4] = typ
	f[5] = flags
	binary.BigEndian.PutUint16(f[6:8], uint16(len(data)))
	copy(f[8:], data)
	return f
}

type inboundQueue struct {
	mu     sync.Mutex
	notify chan struct{}
	chunks [][]byte
	bytes  int
	fin    bool
	closed bool
	cap    int
	owner  *queuedOwner // trunk+IP queued accounting
}

func newInboundQueue(capBytes int) *inboundQueue {
	return &inboundQueue{notify: make(chan struct{}, 1), cap: capBytes}
}

func (q *inboundQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

const queueChunkCap = 4096

// push returns false on overflow/closed; caller RSTs the stream. Tiny
// chunks coalesce into the tail chunk so chunk count stays bounded by
// bytes, and a hard chunk cap applies regardless.
func (q *inboundQueue) push(data []byte, fin bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.fin {
		return false
	}
	if len(data) > 0 {
		if q.bytes+len(data) > q.cap {
			return false
		}
		if len(q.chunks) >= queueChunkCap {
			return false
		}
		if !reserveQueued(q.owner, len(data)) {
			return false
		}
		if n := len(q.chunks); n > 0 && len(q.chunks[n-1]) < 8192 &&
			len(q.chunks[n-1])+len(data) <= 8192 {
			q.chunks[n-1] = append(q.chunks[n-1], data...)
		} else {
			q.chunks = append(q.chunks, data)
		}
		q.bytes += len(data)
	}
	if fin {
		q.fin = true
	}
	q.signal()
	return true
}

// pushParked accepts data inside promised credit
// past the decayed queue cap, bounded by maxBytes
// of queued data and by the queued budgets. Tiny
// chunks coalesce before the chunk cap applies, so
// a promised burst framed small parks by bytes,
// not by chunk count.
func (q *inboundQueue) pushParked(data []byte, fin bool,
	maxBytes int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.fin {
		return false
	}
	if len(data) > 0 {
		if q.bytes+len(data) > maxBytes {
			return false
		}
		coalesce := false
		if n := len(q.chunks); n > 0 &&
			len(q.chunks[n-1]) < 8192 &&
			len(q.chunks[n-1])+len(data) <= 8192 {
			coalesce = true
		}
		if !coalesce && len(q.chunks) >= queueChunkCap {
			return false
		}
		if !reserveQueued(q.owner, len(data)) {
			return false
		}
		if coalesce {
			n := len(q.chunks)
			q.chunks[n-1] = append(q.chunks[n-1], data...)
		} else {
			q.chunks = append(q.chunks, data)
		}
		q.bytes += len(data)
	}
	if fin {
		q.fin = true
	}
	q.signal()
	return true
}

func (q *inboundQueue) popWait(dead <-chan struct{}) ([]byte, bool, bool) {
	for {
		q.mu.Lock()
		if len(q.chunks) > 0 {
			chunk := q.chunks[0]
			q.chunks = q.chunks[1:]
			q.bytes -= len(chunk)
			releaseQueued(q.owner, len(chunk))
			q.mu.Unlock()
			return chunk, false, true
		}
		if q.fin {
			q.mu.Unlock()
			return nil, true, true
		}
		if q.closed {
			q.mu.Unlock()
			return nil, false, false
		}
		q.mu.Unlock()
		select {
		case <-q.notify:
		case <-dead:
			return nil, false, false
		}
	}
}

func (q *inboundQueue) empty() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.chunks) == 0
}

func (q *inboundQueue) chunkCount() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.chunks)
}

func (q *inboundQueue) drain() {
	q.mu.Lock()
	releaseQueued(q.owner, q.bytes)
	q.chunks = nil
	q.bytes = 0
	q.closed = true
	q.mu.Unlock()
	q.signal()
}

type credit struct {
	mu      sync.Mutex
	changed chan struct{}
	val     int64
}

func newCredit(init int64) *credit {
	return &credit{changed: make(chan struct{}), val: init}
}

func (c *credit) add(n int64) {
	c.mu.Lock()
	c.val += n
	if c.val > muxMaxCredit {
		c.val = muxMaxCredit
	}
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
}

// reserveUpTo blocks until credit is available, then deducts and returns
// the amount granted (<= max). Returns 0 if dead.
func (c *credit) reserveUpTo(max int, dead, trunkDead <-chan struct{}) int {
	for {
		c.mu.Lock()
		if c.val > 0 {
			n := int64(max)
			if c.val < n {
				n = c.val
			}
			c.val -= n
			c.mu.Unlock()
			return int(n)
		}
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ch:
		case <-dead:
			return 0
		case <-trunkDead:
			return 0
		}
	}
}

type outItem struct {
	frame  []byte
	data   int // payload bytes counted against queue cap / global queued
	synack bool
	onSent func()
	// winGathered marks a WIN frame built from pending
	// writer credit at gather time, and winCredit is
	// the credit it carries. The writer counts such
	// frames until custody passes to the session
	// actor or the frame is dropped, so waiting-credit
	// checks see credit that has left the pending map
	// but has not reached the actor yet.
	winGathered bool
	winCredit   uint32
	// Incarnation identity for essential control frames,
	// carried through gather and the actor shed path so a
	// frame gathered for one incarnation can never be
	// re-bound to a reused sid's new stream at shed time.
	stream  *muxStream
	pending *muxPending
	queue   *outQueue
	// gen is the sid incarnation generation the frame was
	// gathered or queued for. A later incarnation under the
	// same sid carries a different generation, so the frame
	// stays stale after that incarnation also leaves.
	gen uint64
	// charge is the ASSOCIATE reply charge in custody
	// with this frame, settled at the wire send or
	// refunded on any drop before it. Gather moves it
	// here unsettled.
	charge *natCharge
}

type outQueue struct {
	mu     sync.Mutex
	items  []outItem
	bytes  int
	space  chan struct{}
	closed bool
	owner  *queuedOwner // trunk+IP queued accounting
	// capBytes is the admission-reserved outbound queue space
	// for this stream. The pump blocks at it instead of
	// enqueueing into unreserved budget and dying on a
	// queued-cap failure.
	capBytes int
	// gen is the incarnation generation this queue belongs
	// to, assigned at pending creation or writer registration
	// and stamped on frames gathered from the queue.
	// Guarded by the writer mutex once registered.
	gen uint64
}

func newOutQueue() *outQueue {
	return &outQueue{space: make(chan struct{}, 1), capBytes: muxQueueCap}
}

func (q *outQueue) signalSpace() {
	select {
	case q.space <- struct{}{}:
	default:
	}
}

// enqueue blocks while the queue is at cap (data items only; FIN passes
// with data=0 and bypasses the cap but keeps tail order).
func (q *outQueue) enqueue(item outItem, dead, trunkDead <-chan struct{}) bool {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return false
		}
		capBytes := q.capBytes
		if capBytes < drrQuantum {
			// A stream admitted without an outbound
			// reservation still queues one frame; treating
			// zero as the full queue cap would promise
			// unreserved space, and treating it as zero
			// would wedge the pump on its first frame.
			capBytes = drrQuantum
		}
		if item.data == 0 || (q.bytes+item.data <= capBytes && len(q.items) < queueChunkCap) {
			if item.data > 0 && !reserveQueued(q.owner, item.data) {
				q.mu.Unlock()
				return false
			}
			q.items = append(q.items, item)
			q.bytes += item.data
			q.mu.Unlock()
			return true
		}
		q.mu.Unlock()
		select {
		case <-q.space:
		case <-dead:
			return false
		case <-trunkDead:
			return false
		}
	}
}

func (q *outQueue) tryPop() (outItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return outItem{}, false
	}
	item := q.items[0]
	q.items = q.items[1:]
	q.bytes -= item.data
	releaseQueued(q.owner, item.data)
	q.signalSpace()
	return item, true
}

// tryPopSlice pops at most maxPayload payload bytes
// of the head DATA frame, requeueing the remainder at
// the head with the frame flags and completion
// callback. Lane service slices to the credit and
// per-stream share standing instead of borrowing a
// whole frame past both. A non-DATA head, or a frame
// that fits, pops whole.
func (q *outQueue) tryPopSlice(maxPayload int) (outItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return outItem{}, false
	}
	item := q.items[0]
	if maxPayload <= 0 || len(item.frame) < 8 ||
		item.frame[4] != muxDATA ||
		len(item.frame)-8 <= maxPayload {
		q.items = q.items[1:]
		q.bytes -= item.data
		releaseQueued(q.owner, item.data)
		q.signalSpace()
		return item, true
	}
	sid := binary.BigEndian.Uint32(item.frame[0:4])
	payload := item.frame[8:]
	sliced := item
	sliced.frame = muxEncode(sid, muxDATA, 0,
		payload[:maxPayload])
	sliced.onSent = nil
	sliced.synack = false
	rem := item
	rem.frame = muxEncode(sid, muxDATA, item.frame[5],
		payload[maxPayload:])
	if item.data == len(payload) {
		sliced.data = maxPayload
		rem.data = item.data - maxPayload
		q.bytes -= maxPayload
		releaseQueued(q.owner, maxPayload)
	} else {
		sliced.data = 0
	}
	sliced.charge = nil
	q.items[0] = rem
	q.signalSpace()
	return sliced, true
}

func (q *outQueue) peek() (outItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return outItem{}, false
	}
	return q.items[0], true
}

func (q *outQueue) isClosed() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closed
}

func (q *outQueue) isEmpty() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items) == 0
}

func (q *outQueue) drain() {
	q.mu.Lock()
	releaseQueued(q.owner, q.bytes)
	q.items = nil
	q.bytes = 0
	q.closed = true
	q.mu.Unlock()
	q.signalSpace()
}

type controlFrame struct {
	frame     []byte
	droppable bool
	// aged marks a droppable datagram frame a gather
	// already skipped because it could not fit the
	// control share beside backlogged bulk. An aged
	// frame takes one oversize turn in a later gather,
	// so sustained bulk cannot starve it forever.
	aged bool
	// Incarnation identity for essential frames: the stream
	// or pending this RST/SYNFAIL belongs to. Both nil means
	// no incarnation existed at enqueue; if one exists at
	// gather time the sid was reused and the frame is stale.
	// gen records the generation at enqueue either way, so
	// reuse that starts and ends while the frame waits still
	// makes it stale.
	stream  *muxStream
	pending *muxPending
	gen     uint64
	// charge is the ASSOCIATE reply charge in custody
	// with this frame. It refunds when the frame is
	// evicted, shed as stale or queue-aged, or still
	// queued at writer close; gather carries it into
	// the batch unsettled, and it commits only at the
	// wire send. Its queuedAt stamp bounds the whole
	// wait, so a reply that reaches emission past the
	// bound drops instead of refreshing its
	// destination stale.
	charge *natCharge
}

type writerEssentialRetry struct {
	frame   []byte
	stream  *muxStream
	pending *muxPending
	gen     uint64
}

type muxWriter struct {
	trunk      *muxTrunk
	mu         sync.Mutex
	control    []controlFrame
	winPending map[uint32]uint32
	// winGathered and winGatheredCredit count WIN
	// frames built from pending credit that the writer
	// still holds, in a gathered batch or a chunk
	// waiting for the session actor. Guarded by mu.
	winGathered       int
	winGatheredCredit int64
	// winQueue and synackQueue are the incarnation identity
	// of the pending WIN credit and SYNACK marker under each
	// sid. The credit/marker maps alone cannot tell a reused
	// sid's new stream from the one that earned the credit or
	// is owed the SYNACK hold, and a stale unregister arriving
	// after reuse must clean up only its own entries.
	winQueue map[uint32]*outQueue
	queues   map[uint32]*outQueue
	order    []uint32
	rr       int
	deficits map[uint32]int
	// prevDataCharge is the DATA payload the last
	// gather served, the virtual-time advance the
	// next gather's fair-share accrual is sized
	// from.
	prevDataCharge int
	synackPending  map[uint32]bool
	synackQueue    map[uint32]*outQueue
	// synackCursor is the last sid served a SYNACK, so a
	// SYNACK flood rotates through sids instead of always
	// serving the lowest ones first under the lane cap.
	synackCursor uint32
	// winCursor is the last sid served WIN credit, so a
	// WIN share smaller than the pending set rotates
	// through sids instead of serving whichever subset
	// map iteration happens to visit first each gather.
	winCursor uint32
	// batchRatePeak and batchRateAt peak-hold the UDP
	// rate hint for batch sizing, so an estimate dip
	// between ACK bursts does not collapse the batch.
	batchRatePeak atomic.Uint64
	batchRateAt   atomic.Int64
	// waited holds queues whose head DATA frame went unserved
	// through a whole gather, identity-guarded against sid
	// reuse. A waited queue is bulk for guarantee purposes
	// regardless of queued bytes: one maximum frame (4088
	// payload bytes) is under any byte threshold yet cannot
	// fit the interactive lane of a rate-sized batch.
	waited map[uint32]*outQueue
	// Essential frames shed at the control queue bound, held
	// for the next gather instead of killing the session.
	essentialRetry      map[essentialKey]writerEssentialRetry
	essentialRetryOrder []essentialKey
	// Incarnation generations and tombstones. Occupant-only
	// staleness checks cannot tell a parked frame from an
	// earlier incarnation apart from the current one once a
	// reused sid's occupant leaves and a third incarnation
	// arrives. Each incarnation start therefore takes a
	// fresh trunk-wide generation (never reused, so an
	// evicted sid entry cannot make an old generation match
	// a later incarnation) and tombstones the previous
	// incarnation's queue/stream/pending identities. A frame
	// stamped with a superseded generation, or bound to a
	// tombstoned identity, is stale permanently, including
	// while the sid is vacant: the peer may already hold the
	// next incarnation locally before its SYN is processed
	// here. Both structures are hard-capped with oldest-first
	// eviction; eviction cannot resurrect a stamped frame,
	// because a missing sid entry fails closed and a later
	// incarnation always carries a new generation. A live
	// pending or stream generation is never evicted: churn
	// through other sids must not make a live incarnation's
	// own frames fail closed. When every retained entry is
	// live (or parked in the writer control queues), a new
	// incarnation cannot take a generation and its SYN fails
	// honestly instead of displacing a live entry. Frames
	// parked outside the writer queues (gathered batches,
	// session essential retry, send-buffer segments) hold a
	// parkedGen reference instead, so churn cannot evict
	// their generation while they wait either.
	sidGen      map[uint32]uint64
	sidGenOrder []sidGenEntry
	nextGen     uint64
	// parkedGen counts parked-frame references per sid
	// generation. Its own mutex, taken inside w.mu by
	// eviction and alone by the session actor, so reference
	// updates never need the writer lock.
	parkedMu  sync.Mutex
	parkedGen map[sidGenEntry]int
	// parkedUnbound is the identity token for an unbound
	// essential frame that could not take a generation
	// because the table was full: the next incarnation
	// under the sid tombstones the token, so the frame
	// stays stale after that incarnation leaves instead of
	// relying on occupant checks alone. Bounded by the
	// generation cap; unreferenced tokens are pruned at
	// the bound, and past it the frame is dropped and the
	// peer fails by timeout.
	parkedUnbound map[uint32]*muxPending
	// liveGen is the generation of the live pending or
	// stream incarnation under each sid, from SYN until the
	// pending drops or the stream unregisters. A pending
	// incarnation has no registered queue yet, so the queue
	// map alone cannot mark it live.
	liveGen     map[uint32]uint64
	lastQueue   map[uint32]*outQueue
	lastStream  map[uint32]*muxStream
	lastPending map[uint32]*muxPending
	deadQueues  map[*outQueue]struct{}
	deadStreams map[*muxStream]struct{}
	deadPending map[*muxPending]struct{}
	deadOrder   []essentialIdentity
	closed      bool
	wake        chan struct{}
	rec         *recordWriter
}

type sidGenEntry struct {
	sid uint32
	gen uint64
}

// incarnationTombstoneCap bounds retained sid generations
// and tombstoned identities per trunk. It is far beyond the
// live stream cap, so eviction needs thousands of intervening
// incarnations while a frame stays parked; stamped frames
// stay stale even then (see muxWriter).
const incarnationTombstoneCap = 4096

// maxFrameWireLen bounds one maximum DATA frame on the wire
// (4088 payload + frame/record overhead + bucket padding).
const maxFrameWireLen = 21 + 8 + (drrQuantum - 8) + 510

// frameWireLen is the worst-case on-wire length of one mux frame record,
// including header, tag, and maximum padding.
func frameWireLen(frame []byte) int {
	return frameWireLenN(len(frame))
}

func frameWireLenN(frameLen int) int {
	total := 2 + 16 + 3 + frameLen
	return total + maxBucketPad(total, frameLen >= muxRecordMaxData)
}

// frameCharge is what a frame costs its stream's
// fair-share credit: DATA payload bytes, so mixed
// frame sizes share payload equally instead of the
// small-frame stream paying worst-case padding on
// every frame; other frames charge their wire
// length, which is small and bounded.
func frameCharge(frame []byte) int {
	if len(frame) >= 8 && frame[4] == muxDATA {
		return len(frame) - 8
	}
	return frameWireLen(frame)
}

// fitDataSlice is the largest DATA payload whose
// worst-case wire length fits room, so DRR service
// can slice a head frame to the batch room left
// instead of yielding the room whenever a whole
// frame cannot fit it.
func fitDataSlice(room int) int {
	slice := room - 29
	for slice > 0 {
		wl := frameWireLenN(8 + slice)
		if wl <= room {
			return slice
		}
		slice -= wl - room
	}
	return 0
}

// frameCost is what one frame costs a gather batch
// on this writer's carrier. On TCP each frame is a
// record with worst-case bucket padding. On UDP the
// mux stream is packetized into datagrams, so a
// frame costs its stream bytes plus the amortized
// datagram prefix and padding; charging TCP record
// padding per frame underfilled UDP batches badly
// for small frames, whose padding charge rivaled
// their payload several times over.
func (w *muxWriter) frameCost(frame []byte) int {
	return w.frameCostN(len(frame))
}

func (w *muxWriter) frameCostN(frameLen int) int {
	if w.trunk != nil && w.trunk.udpOut != nil {
		return frameLen + frameLen/16 + 16
	}
	return frameWireLenN(frameLen)
}

// fitDataSlice is fitDataSlice at this writer's
// carrier cost.
func (w *muxWriter) fitDataSlice(room int) int {
	slice := room - 29
	for slice > 0 {
		wl := w.frameCostN(8 + slice)
		if wl <= room {
			return slice
		}
		slice -= wl - room
	}
	return 0
}

func (w *muxWriter) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

const (
	controlQueueCap     = 128
	controlDroppableCap = 64
)

// enqueueControl: droppable frames (PING/PONG, NAT datagrams) are capped
// at half the queue and dropped at the cap; essential frames evict
// the oldest droppable entries to make room, so droppable traffic
// can never block essential control (RST/SYNFAIL). Essential frames
// coalesce per sid+type and overflow sheds to a bounded retry
// map drained by later gathers: a control flood or a peer not
// reading must not kill the session and every unrelated stream.
func (w *muxWriter) enqueueControl(frame []byte, droppable bool) bool {
	return w.enqueueControlFor(frame, droppable, nil, nil)
}

// enqueueControlCustody queues a droppable frame
// carrying a charge in custody: the charge refunds
// if the frame leaves the control queue without
// reaching the wire, and commits at the wire send.
func (w *muxWriter) enqueueControlCustody(
	frame []byte, charge *natCharge) bool {
	return w.enqueueControlMode(frame, true, nil, nil,
		charge)
}

func (w *muxWriter) enqueueControlFor(frame []byte, droppable bool, stream *muxStream, pending *muxPending) bool {
	return w.enqueueControlMode(frame, droppable, stream,
		pending, nil)
}

func (w *muxWriter) enqueueControlMode(
	frame []byte, droppable bool,
	stream *muxStream, pending *muxPending,
	charge *natCharge) bool {
	essential := !droppable && len(frame) >= 8 &&
		(frame[4] == muxRST || frame[4] == muxSYNFAIL)
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return false
	}
	// Stamp the incarnation generation the frame belongs to:
	// the bound stream/pending generation when there is one
	// (never the current sid generation, which may already
	// be a reuse), otherwise the sid generation at enqueue,
	// so a later incarnation makes an unbound frame stale
	// even after that incarnation leaves again.
	var gen uint64
	if len(frame) >= 8 {
		switch {
		case stream != nil:
			gen = stream.gen
		case pending != nil:
			gen = pending.gen
		default:
			sid := binary.BigEndian.Uint32(frame[0:4])
			gen = w.sidGen[sid]
			if gen == 0 && essential {
				// No incarnation has used this sid
				// yet. Assigning a generation now
				// makes the first incarnation
				// supersede this frame permanently,
				// instead of only while it occupies
				// the sid. If the generation table
				// is full of live entries, an
				// identity token stands in for the
				// stamp: the next incarnation
				// tombstones it, so the frame stays
				// stale after that incarnation
				// leaves. Displacing a live
				// generation for an unbound frame
				// is never the trade, and past the
				// token bound the frame is dropped
				// and the peer fails by timeout.
				var ok bool
				gen, ok = w.assignGenLocked(sid)
				if !ok {
					if w.parkedUnbound == nil {
						w.parkedUnbound = map[uint32]*muxPending{}
					}
					token := w.parkedUnbound[sid]
					if token == nil {
						if len(w.parkedUnbound) >= incarnationTombstoneCap {
							w.pruneUnboundLocked()
						}
						if len(w.parkedUnbound) >= incarnationTombstoneCap {
							w.mu.Unlock()
							statInc("mux_control_unbound_token_cap_drop")
							return false
						}
						token = &muxPending{id: sid}
						w.parkedUnbound[sid] = token
					}
					pending = token
				}
			}
		}
	}
	var key essentialKey
	if essential {
		key = essentialIdentity{stream: stream, pending: pending, gen: gen}.key(
			binary.BigEndian.Uint32(frame[0:4]), frame[4])
	}
	if droppable {
		n := 0
		for _, cf := range w.control {
			if cf.droppable {
				n++
			}
		}
		if n >= controlDroppableCap || len(w.control) >= controlQueueCap {
			w.mu.Unlock()
			statInc("mux_control_droppable_drop")
			return false
		}
	} else {
		if essential {
			// Coalesce duplicates already queued or held
			// for retry, same incarnation only: a reused
			// sid's frame queues separately and the stale
			// one drops at gather.
			for i, cf := range w.control {
				if !cf.droppable && len(cf.frame) >= 8 &&
					binary.BigEndian.Uint32(cf.frame[0:4]) == key.sid &&
					cf.frame[4] == key.typ &&
					cf.stream == stream && cf.pending == pending {
					w.control[i] = controlFrame{frame: frame, stream: stream, pending: pending, gen: gen}
					w.mu.Unlock()
					w.signal()
					return true
				}
			}
			if _, exists := w.essentialRetry[key]; exists {
				w.essentialRetry[key] = writerEssentialRetry{frame: frame, stream: stream, pending: pending, gen: gen}
				w.mu.Unlock()
				w.signal()
				return true
			}
		}
		for len(w.control) >= controlQueueCap {
			idx := -1
			for i, cf := range w.control {
				if cf.droppable {
					idx = i
					break
				}
			}
			if idx < 0 {
				break
			}
			evicted := w.control[idx]
			w.control = append(w.control[:idx], w.control[idx+1:]...)
			evicted.charge.refund()
			statInc("mux_control_droppable_evict")
		}
		if len(w.control) >= controlQueueCap {
			if essential {
				w.noteEssentialRetryLocked(key, frame, stream, pending, gen)
			}
			w.mu.Unlock()
			statInc("mux_control_overflow_shed")
			w.signal()
			return false
		}
	}
	cf := controlFrame{
		frame: frame, droppable: droppable, stream: stream, pending: pending, gen: gen,
		charge: charge,
	}
	w.control = append(w.control, cf)
	w.mu.Unlock()
	w.signal()
	return true
}

// noteEssentialRetryLocked holds a shed essential frame for a
// later gather. Bounded; overflow evicts the oldest RST, then
// the oldest SYNFAIL, never the session. Caller holds w.mu.
func (w *muxWriter) noteEssentialRetryLocked(key essentialKey, frame []byte, stream *muxStream, pending *muxPending, gen uint64) {
	if w.essentialRetry == nil {
		w.essentialRetry = map[essentialKey]writerEssentialRetry{}
	}
	if _, exists := w.essentialRetry[key]; !exists {
		if len(w.essentialRetry) >= essentialRetryCap {
			evicted := false
			for _, typ := range []byte{muxRST, muxSYNFAIL} {
				for i, k := range w.essentialRetryOrder {
					if k.typ == typ {
						delete(w.essentialRetry, k)
						w.essentialRetryOrder = append(
							w.essentialRetryOrder[:i], w.essentialRetryOrder[i+1:]...)
						evicted = true
						break
					}
				}
				if evicted {
					break
				}
			}
			if !evicted && len(w.essentialRetryOrder) > 0 {
				delete(w.essentialRetry, w.essentialRetryOrder[0])
				w.essentialRetryOrder = popFront(w.essentialRetryOrder)
			}
		}
		w.essentialRetryOrder = append(w.essentialRetryOrder, key)
	}
	w.essentialRetry[key] = writerEssentialRetry{frame: frame, stream: stream, pending: pending, gen: gen}
}

// noteParkedGen and releaseParkedGen hold a generation
// entry against eviction while a stamped frame waits
// outside the writer queues: gathered in a batch, shed to
// the session essential retry, or segmented in the send
// buffer. Every note is paired with exactly one release
// when the frame is emitted, dropped, or handed to a
// holder that notes its own reference first.
func (w *muxWriter) noteParkedGen(sid uint32, gen uint64) {
	if w == nil || gen == 0 {
		return
	}
	w.parkedMu.Lock()
	if w.parkedGen == nil {
		w.parkedGen = map[sidGenEntry]int{}
	}
	w.parkedGen[sidGenEntry{sid: sid, gen: gen}]++
	w.parkedMu.Unlock()
}

func (w *muxWriter) releaseParkedGen(sid uint32, gen uint64) {
	if w == nil || gen == 0 {
		return
	}
	w.parkedMu.Lock()
	key := sidGenEntry{sid: sid, gen: gen}
	if w.parkedGen[key] <= 1 {
		delete(w.parkedGen, key)
	} else {
		w.parkedGen[key]--
	}
	w.parkedMu.Unlock()
}

// protectFrames notes one parked reference per gathered
// frame; releaseFrames drops them. A chunk built from
// protected frames carries the references (muxCtrlChunk
// parked) and its holder releases them with
// releaseChunkParked once the frames are emitted, dropped,
// or re-parked under a new holder. Gather paths note the
// reference at the moment a frame leaves the queue that
// guarded its generation, under w.mu (protectFrameLocked):
// protecting only after gather returns leaves a window
// where the incarnation ends and sid churn evicts the
// generation, and the gathered FIN/RST then fails closed
// as stale at revalidation.
func (w *muxWriter) protectFrames(frames []outItem) {
	for _, f := range frames {
		w.protectFrameLocked(f)
	}
}

// protectFrameLocked notes one parked reference for a frame
// being gathered. Caller holds w.mu, the lock eviction
// runs under, so removal from the guarding queue and the
// reference are atomic against eviction.
func (w *muxWriter) protectFrameLocked(f outItem) {
	if len(f.frame) >= 8 {
		w.noteParkedGen(binary.BigEndian.Uint32(f.frame[0:4]), f.gen)
	}
}

// releaseWinGathered drops n gathered WIN frames
// carrying credit from the writer's waiting-credit
// count, at the point custody passes to the session
// actor or the frames are dropped.
func (w *muxWriter) releaseWinGathered(n int, credit int64) {
	if n <= 0 {
		return
	}
	w.mu.Lock()
	w.winGathered -= n
	if w.winGathered < 0 {
		w.winGathered = 0
	}
	w.winGatheredCredit -= credit
	if w.winGatheredCredit < 0 {
		w.winGatheredCredit = 0
	}
	w.mu.Unlock()
}

func (w *muxWriter) releaseFrames(frames []outItem) {
	n, credit := 0, int64(0)
	for _, f := range frames {
		if f.winGathered {
			n++
			credit += int64(f.winCredit)
		}
		if len(f.frame) >= 8 {
			w.releaseParkedGen(binary.BigEndian.Uint32(f.frame[0:4]), f.gen)
		}
	}
	w.releaseWinGathered(n, credit)
}

func (w *muxWriter) releaseChunkParked(chunk muxCtrlChunk) {
	if !chunk.parked {
		return
	}
	frames, rest, ok := splitMuxFrames(chunk.data)
	if !ok || len(rest) > 0 {
		return
	}
	for i, f := range frames {
		if i < len(chunk.ids) && len(f) >= 8 {
			w.releaseParkedGen(binary.BigEndian.Uint32(f[0:4]), chunk.ids[i].gen)
		}
	}
}

// assignGenLocked gives sid a fresh incarnation generation,
// evicting the oldest retained sid entries to stay within
// the cap. An entry is never evicted while its incarnation
// is live (pending or stream, registered queue or not) or
// while a frame stamped with it is parked in the writer
// control queues or holds a parkedGen reference: a missing
// entry fails closed, so evicting either would drop the
// incarnation's own SYNACK, RST, SYNFAIL, WIN, or FIN tail
// as stale. Replacing the entry of a sid
// already retained needs no room and always succeeds. A new
// sid with no evictable entry fails, and the caller fails
// the incarnation honestly rather than displacing a live
// entry or letting the table grow past its bound. Caller
// holds w.mu.
func (w *muxWriter) assignGenLocked(sid uint32) (uint64, bool) {
	if w.sidGen == nil {
		w.sidGen = map[uint32]uint64{}
	}
	if _, retained := w.sidGen[sid]; !retained &&
		len(w.sidGen) >= incarnationTombstoneCap {
		w.evictGenLocked()
		if len(w.sidGen) >= incarnationTombstoneCap {
			return 0, false
		}
	}
	w.nextGen++
	gen := w.nextGen
	w.sidGen[sid] = gen
	w.sidGenOrder = append(w.sidGenOrder, sidGenEntry{sid: sid, gen: gen})
	if len(w.sidGenOrder) > 2*incarnationTombstoneCap+1024 {
		kept := w.sidGenOrder[:0]
		for _, e := range w.sidGenOrder {
			if w.sidGen[e.sid] == e.gen {
				kept = append(kept, e)
			}
		}
		w.sidGenOrder = kept
	}
	return gen, true
}

// evictGenLocked frees retained generation entries, oldest
// first, until the table is below the cap, skipping live
// incarnations and generations with frames parked in the
// writer control queues or holding a parkedGen reference.
// It reports whether any entry was freed. Caller holds w.mu.
func (w *muxWriter) evictGenLocked() bool {
	parked := map[sidGenEntry]bool{}
	w.parkedMu.Lock()
	for e, n := range w.parkedGen {
		if n > 0 {
			parked[e] = true
		}
	}
	w.parkedMu.Unlock()
	for _, cf := range w.control {
		if cf.gen != 0 && len(cf.frame) >= 8 {
			parked[sidGenEntry{
				sid: binary.BigEndian.Uint32(cf.frame[0:4]),
				gen: cf.gen,
			}] = true
		}
	}
	for key := range w.essentialRetry {
		if key.gen != 0 {
			parked[sidGenEntry{sid: key.sid, gen: key.gen}] = true
		}
	}
	for sid, q := range w.winQueue {
		if q != nil && q.gen != 0 {
			parked[sidGenEntry{sid: sid, gen: q.gen}] = true
		}
	}
	for sid, q := range w.synackQueue {
		if q != nil && q.gen != 0 {
			parked[sidGenEntry{sid: sid, gen: q.gen}] = true
		}
	}
	kept := w.sidGenOrder[:0]
	freed := false
	for i, e := range w.sidGenOrder {
		if len(w.sidGen) < incarnationTombstoneCap {
			kept = append(kept, w.sidGenOrder[i:]...)
			break
		}
		if w.sidGen[e.sid] != e.gen {
			continue // superseded order entry
		}
		if w.liveGen[e.sid] == e.gen || w.queues[e.sid] != nil ||
			parked[e] {
			kept = append(kept, e)
			continue
		}
		delete(w.sidGen, e.sid)
		delete(w.lastQueue, e.sid)
		delete(w.lastStream, e.sid)
		delete(w.lastPending, e.sid)
		freed = true
	}
	w.sidGenOrder = kept
	return freed
}

// tombstoneLocked records one superseded identity. Bounded
// oldest-first; duplicate records coalesce. Caller holds w.mu.
func (w *muxWriter) tombstoneLocked(id essentialIdentity) {
	switch {
	case id.queue != nil:
		if w.deadQueues == nil {
			w.deadQueues = map[*outQueue]struct{}{}
		}
		if _, exists := w.deadQueues[id.queue]; exists {
			return
		}
		w.deadQueues[id.queue] = struct{}{}
	case id.stream != nil:
		if w.deadStreams == nil {
			w.deadStreams = map[*muxStream]struct{}{}
		}
		if _, exists := w.deadStreams[id.stream]; exists {
			return
		}
		w.deadStreams[id.stream] = struct{}{}
	case id.pending != nil:
		if w.deadPending == nil {
			w.deadPending = map[*muxPending]struct{}{}
		}
		if _, exists := w.deadPending[id.pending]; exists {
			return
		}
		w.deadPending[id.pending] = struct{}{}
	default:
		return
	}
	w.deadOrder = append(w.deadOrder, id)
	for len(w.deadQueues)+len(w.deadStreams)+len(w.deadPending) >
		incarnationTombstoneCap && len(w.deadOrder) > 0 {
		old := w.deadOrder[0]
		w.deadOrder = popFront(w.deadOrder)
		delete(w.deadQueues, old.queue)
		delete(w.deadStreams, old.stream)
		delete(w.deadPending, old.pending)
	}
}

// supersedeUnboundLocked tombstones the identity token of
// an unbound essential frame parked under sid, so the frame
// is stale permanently once an incarnation takes the sid.
// The token itself is marked dead as well: the tombstone
// set is bounded and evicts oldest-first, and a frame that
// outlives its tombstone must fail closed, not deliver
// against the incarnation that superseded it or a later
// one. Caller holds w.mu.
func (w *muxWriter) supersedeUnboundLocked(sid uint32) {
	if token := w.parkedUnbound[sid]; token != nil {
		token.unboundDead = true
		w.tombstoneLocked(essentialIdentity{pending: token})
		delete(w.parkedUnbound, sid)
	}
}

// pruneUnboundLocked drops identity tokens no writer queue
// references any more, marking each dead first. A token
// whose frame already delivered or dropped otherwise stays
// in the map until an incarnation takes its sid, so churn
// through distinct sids fills the bound with dead entries
// and every later unbound frame drops. Marking dead keeps
// the prune fail-closed for a frame still parked outside
// the writer queues (gathered batch, session retry): it
// drops as stale instead of acting on a later incarnation.
// Caller holds w.mu.
func (w *muxWriter) pruneUnboundLocked() {
	referenced := map[*muxPending]bool{}
	for _, cf := range w.control {
		if cf.pending != nil {
			referenced[cf.pending] = true
		}
	}
	for _, e := range w.essentialRetry {
		if e.pending != nil {
			referenced[e.pending] = true
		}
	}
	for sid, token := range w.parkedUnbound {
		if !referenced[token] {
			token.unboundDead = true
			delete(w.parkedUnbound, sid)
		}
	}
}

// tombstonePreviousLocked supersedes the previous incarnation
// identities remembered for sid. Caller holds w.mu.
func (w *muxWriter) tombstonePreviousLocked(sid uint32) {
	w.supersedeUnboundLocked(sid)
	if q := w.lastQueue[sid]; q != nil {
		w.tombstoneLocked(essentialIdentity{queue: q})
	}
	if s := w.lastStream[sid]; s != nil {
		w.tombstoneLocked(essentialIdentity{stream: s})
	}
	if p := w.lastPending[sid]; p != nil {
		w.tombstoneLocked(essentialIdentity{pending: p})
	}
}

// noteIncarnationStart records a new pending incarnation
// under sid: the previous incarnation's identities are
// tombstoned and the sid takes a fresh generation, so frames
// parked from the previous incarnation stay stale after this
// incarnation also leaves. It reports false when the
// generation table is full of live entries and no generation
// could be assigned; the caller then fails the SYN honestly
// instead of running an incarnation whose own frames would
// fail closed. Caller holds trunk.mu; the writer mutex is
// taken inside, matching the trunk-then-writer order of the
// staleness checks.
func (w *muxWriter) noteIncarnationStart(sid uint32, p *muxPending) bool {
	if w == nil {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tombstonePreviousLocked(sid)
	gen, ok := w.assignGenLocked(sid)
	if !ok {
		return false
	}
	p.gen = gen
	if w.lastPending == nil {
		w.lastPending = map[uint32]*muxPending{}
	}
	w.lastPending[sid] = p
	delete(w.deadPending, p)
	if w.liveGen == nil {
		w.liveGen = map[uint32]uint64{}
	}
	w.liveGen[sid] = gen
	return true
}

// notePublished records the stream a pending incarnation
// became, under the same generation. Caller holds trunk.mu.
func (w *muxWriter) notePublished(sid uint32, s *muxStream, p *muxPending) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.supersedeUnboundLocked(sid)
	if w.lastStream == nil {
		w.lastStream = map[uint32]*muxStream{}
	}
	if w.lastPending == nil {
		w.lastPending = map[uint32]*muxPending{}
	}
	w.lastStream[sid] = s
	w.lastPending[sid] = p
	delete(w.deadStreams, s)
	delete(w.deadPending, p)
	if s.gen != 0 {
		if w.liveGen == nil {
			w.liveGen = map[uint32]uint64{}
		}
		w.liveGen[sid] = s.gen
	}
	w.mu.Unlock()
}

// noteIncarnationEnd marks a pending incarnation no longer
// live, so its generation entry becomes evictable under
// churn. A generation mismatch means a newer incarnation
// already owns the sid and is left alone.
func (w *muxWriter) noteIncarnationEnd(sid uint32, gen uint64) {
	if w == nil || gen == 0 {
		return
	}
	w.mu.Lock()
	if w.liveGen[sid] == gen {
		delete(w.liveGen, sid)
	}
	w.mu.Unlock()
}

// genStaleLocked reports whether a stamped generation has
// been superseded. Generation zero is unstamped and falls
// back to identity and occupant checks. A missing sid entry
// fails closed: the entry was evicted after thousands of
// intervening incarnations, and a later incarnation under
// the sid always carries a different generation. Caller
// holds w.mu.
func (w *muxWriter) genStaleLocked(sid uint32, gen uint64) bool {
	if gen == 0 {
		return false
	}
	cur, ok := w.sidGen[sid]
	return !ok || cur != gen
}

// identityDeadLocked reports whether any identity component
// was tombstoned by a later incarnation. Caller holds w.mu.
func (w *muxWriter) identityDeadLocked(id essentialIdentity) bool {
	if id.queue != nil {
		if _, dead := w.deadQueues[id.queue]; dead {
			return true
		}
	}
	if id.stream != nil {
		if _, dead := w.deadStreams[id.stream]; dead {
			return true
		}
	}
	if id.pending != nil {
		if id.pending.unboundDead {
			return true
		}
		if _, dead := w.deadPending[id.pending]; dead {
			return true
		}
	}
	return false
}

// essentialStaleLocked reports whether an essential frame's
// incarnation has been replaced by sid reuse. Caller holds
// trunk.mu (so creation cannot interleave) and w.mu.
func (w *muxWriter) essentialStaleLocked(sid uint32, stream *muxStream, pending *muxPending, gen uint64) bool {
	if w.genStaleLocked(sid, gen) ||
		w.identityDeadLocked(essentialIdentity{stream: stream, pending: pending}) {
		return true
	}
	if stream != nil {
		// A pending stream under the sid is a new incarnation
		// just as a live stream is: the old stream was removed
		// before its RST was queued, so checking only the live
		// map let a stale RST kill the pending replacement.
		return w.trunk.pending[sid] != nil ||
			(w.trunk.streams[sid] != nil && w.trunk.streams[sid] != stream)
	}
	if pending != nil {
		// Send only while this pending still exists or after
		// it dropped with no reuse; a live stream or a new
		// pending under the sid makes the frame stale.
		return w.trunk.pending[sid] != pending &&
			(w.trunk.pending[sid] != nil || w.trunk.streams[sid] != nil)
	}
	return w.trunk.streams[sid] != nil || w.trunk.pending[sid] != nil
}

// clearWinLocked and clearSynackLocked drop pending WIN/SYNACK
// state and its incarnation identity together. Caller holds w.mu.
func (w *muxWriter) clearWinLocked(sid uint32) {
	delete(w.winPending, sid)
	delete(w.winQueue, sid)
}

func (w *muxWriter) clearSynackLocked(sid uint32) {
	delete(w.synackPending, sid)
	delete(w.synackQueue, sid)
}

// synackHeldLocked reports whether WIN credit for queue q must
// wait for a SYNACK still in q. A marker bound to another queue
// is a stale incarnation: it is cleared and does not hold q's
// credit. Caller holds w.mu.
func (w *muxWriter) synackHeldLocked(sid uint32, q *outQueue) bool {
	if !w.synackPending[sid] {
		return false
	}
	if id := w.synackQueue[sid]; id != nil && id != q {
		if w.queues[sid] != id {
			w.clearSynackLocked(sid)
		}
		return false
	}
	return true
}

// noteSynackServedLocked clears the SYNACK marker for the queue
// that was actually served and advances the rotation cursor. A
// marker bound to a newer incarnation under the same sid is left
// alone. Caller holds w.mu.
func (w *muxWriter) noteSynackServedLocked(sid uint32, q *outQueue) {
	if id := w.synackQueue[sid]; id == nil || id == q {
		w.clearSynackLocked(sid)
	}
	w.synackCursor = sid
}

// rotateSids rotates a sorted sid list to start just past the
// last served sid, wrapping around, so capped lanes rotate
// through sids instead of always serving the lowest first.
func rotateSids(sids []uint32, cursor uint32) []uint32 {
	start := sort.Search(len(sids), func(i int) bool { return sids[i] > cursor })
	if start == 0 || start == len(sids) {
		return sids
	}
	out := append([]uint32{}, sids[start:]...)
	return append(out, sids[:start]...)
}

// winSidsLocked returns pending WIN sids in sorted order
// rotated past the last sid served. Caller holds w.mu.
func (w *muxWriter) winSidsLocked() []uint32 {
	sids := make([]uint32, 0, len(w.winPending))
	for sid := range w.winPending {
		sids = append(sids, sid)
	}
	sort.Slice(sids, func(i, j int) bool { return sids[i] < sids[j] })
	return rotateSids(sids, w.winCursor)
}

// hasEssentialCtrl reports whether RST/SYNFAIL/SYNACK state is
// waiting, for bypassing control-gather spacing.
func (w *muxWriter) hasEssentialCtrl() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for sid := range w.synackPending {
		if id := w.synackQueue[sid]; id == nil || w.queues[sid] == id {
			return true
		}
	}
	if len(w.essentialRetry) > 0 {
		return true
	}
	for _, cf := range w.control {
		if !cf.droppable && len(cf.frame) >= 8 &&
			(cf.frame[4] == muxRST || cf.frame[4] == muxSYNFAIL) {
			return true
		}
	}
	return false
}

func (w *muxWriter) enqueueWin(sid uint32, creditBytes uint32) {
	w.mu.Lock()
	if q, ok := w.queues[sid]; ok {
		w.addWinLocked(sid, q, creditBytes)
	}
	w.mu.Unlock()
	w.signal()
}

// addWinLocked accumulates WIN credit bound to queue q. Credit
// left by a previous incarnation under the same sid is discarded
// first, never added to. Caller holds w.mu.
func (w *muxWriter) addWinLocked(sid uint32, q *outQueue, creditBytes uint32) {
	if w.winQueue == nil {
		w.winQueue = map[uint32]*outQueue{}
	}
	if id := w.winQueue[sid]; id != nil && id != q {
		w.winPending[sid] = 0
	}
	w.winQueue[sid] = q
	if uint64(w.winPending[sid])+uint64(creditBytes) > 0xffffffff {
		w.winPending[sid] = 0xffffffff
	} else {
		w.winPending[sid] += creditBytes
	}
}

// enqueueWinIfQueue grants WIN credit only if the registered
// queue is still the incarnation that earned it, checked and
// applied under one lock hold: checking identity, unlocking,
// then enqueueing let a reused sid's new stream collect the
// old stream's credit in between.
func (w *muxWriter) enqueueWinIfQueue(sid uint32, q *outQueue, creditBytes uint32) bool {
	w.mu.Lock()
	if w.queues[sid] != q {
		w.mu.Unlock()
		return false
	}
	w.addWinLocked(sid, q, creditBytes)
	w.mu.Unlock()
	w.signal()
	return true
}

// register adds a stream queue to the writer. Registering a closed queue
// (stream killed before publication finished) is a no-op, and a sid can
// appear in the DRR order at most once.
func (w *muxWriter) register(sid uint32, q *outQueue) bool {
	if q.isClosed() {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || q.isClosed() {
		return false
	}
	// Generation and tombstone: a queue carrying the sid's
	// current generation is the pending incarnation being
	// published; any other queue is a new incarnation and
	// supersedes the previous one. Re-registering the queue
	// already in place changes nothing. A new incarnation
	// that cannot take a generation because the table is
	// full of live entries fails registration, so its stream
	// is failed honestly instead of running with frames that
	// fail closed under churn.
	if w.queues[sid] != q {
		if q.gen == 0 || q.gen != w.sidGen[sid] {
			gen, ok := w.assignGenLocked(sid)
			if !ok {
				return false
			}
			q.gen = gen
		}
		w.supersedeUnboundLocked(sid)
		if prev := w.lastQueue[sid]; prev != nil && prev != q {
			w.tombstoneLocked(essentialIdentity{queue: prev})
		}
		if w.lastQueue == nil {
			w.lastQueue = map[uint32]*outQueue{}
		}
		w.lastQueue[sid] = q
		delete(w.deadQueues, q)
		if w.liveGen == nil {
			w.liveGen = map[uint32]uint64{}
		}
		w.liveGen[sid] = q.gen
	}
	if _, exists := w.queues[sid]; !exists {
		w.order = append(w.order, sid)
	}
	// Pending state bound to a previous incarnation under
	// this sid dies at reuse, not at the next gather. The
	// DRR deficit is per-incarnation too: a queue replacing
	// another under the same sid starts even, instead of
	// inheriting the old stream's borrowed priority (or
	// its accumulated credit).
	if old, exists := w.queues[sid]; exists && old != q {
		delete(w.deficits, sid)
	}
	if id := w.winQueue[sid]; id != nil && id != q {
		w.clearWinLocked(sid)
	}
	if id := w.synackQueue[sid]; id != nil && id != q {
		w.clearSynackLocked(sid)
	}
	w.queues[sid] = q
	if head, ok := q.peek(); ok && head.synack {
		if w.synackQueue == nil {
			w.synackQueue = map[uint32]*outQueue{}
		}
		w.synackPending[sid] = true
		w.synackQueue[sid] = q
	}
	return true
}

// unregister removes a stream queue, identity-guarded so a stale
// cleanup cannot remove a reused sid's new incarnation.
func (w *muxWriter) unregister(sid uint32, q *outQueue) {
	w.mu.Lock()
	// The incarnation is no longer live, even if its queue
	// was never registered or the sid was already reused; a
	// generation mismatch means a newer incarnation owns the
	// sid and stays protected.
	if q.gen != 0 && w.liveGen[sid] == q.gen {
		delete(w.liveGen, sid)
	}
	// Clean up this incarnation's pending state even when the
	// sid was already reused: returning early here left the
	// old WIN credit and SYNACK marker for the new stream to
	// collect. The new incarnation's own state is untouched.
	if w.winQueue[sid] == q {
		w.clearWinLocked(sid)
	}
	if w.synackQueue[sid] == q {
		w.clearSynackLocked(sid)
	}
	if w.queues[sid] != q {
		w.mu.Unlock()
		return
	}
	delete(w.queues, sid)
	w.clearWinLocked(sid)
	delete(w.deficits, sid)
	w.clearSynackLocked(sid)
	// waited is not deleted here: gather reads a snapshot of
	// the map outside w.mu, and deleting from the live map
	// raced that read. Entries are identity-guarded against
	// sid reuse and replaced wholesale by the next gather.
	kept := w.order[:0]
	for _, id := range w.order {
		if id != sid {
			kept = append(kept, id)
		}
	}
	w.order = kept
	if w.rr >= len(w.order) {
		w.rr = 0
	}
	w.mu.Unlock()
}

func (w *muxWriter) close() {
	w.mu.Lock()
	w.closed = true
	queued := w.control
	w.control = nil
	w.winPending = map[uint32]uint32{}
	w.winQueue = nil
	w.queues = map[uint32]*outQueue{}
	w.order = nil
	w.deficits = map[uint32]int{}
	w.synackPending = map[uint32]bool{}
	w.synackQueue = nil
	w.waited = nil
	w.essentialRetry = nil
	w.essentialRetryOrder = nil
	w.liveGen = nil
	w.parkedUnbound = nil
	w.parkedMu.Lock()
	w.parkedGen = nil
	w.parkedMu.Unlock()
	w.mu.Unlock()
	for _, cf := range queued {
		cf.charge.refund()
	}
	w.signal()
}

const (
	writerBatchCap = 64 << 10 // largest UDP mux writer batch;
	// batchCap() shrinks it on slow or unproven links
	writerBatchCapTCP = 16 << 10 // TCP trunk: one batch handed to the
	// kernel is at most ~0.33s at 400kbit/s, not 1.3s
	writerControlShare = 16 << 10
	writerWinShare     = 4 << 10
	drrQuantum         = 4096
)

// batchCap bounds one writer batch by carrier. On UDP mux the batch
// queues FIFO in the session send buffer, so it is sized to ~50ms of
// the estimated rate (clamped): a fixed 16KiB batch is ~450ms of
// standing queue ahead of an interactive frame at 400kbit/s, while
// fast links keep large batches.
func (w *muxWriter) batchCap() int {
	if w.trunk.udpOut != nil {
		// A zero hint is a probe rate, not an unknown
		// one: before the first estimate, and after a
		// migration or idle discount resets it, a
		// maximum batch would stand ahead of
		// interactive frames on a path that has proved
		// nothing yet. The floor batch still makes
		// progress and the hint rises with the estimate.
		r := float64(w.trunk.rateHint.Load())
		if r == 0 {
			// A reset hint is explicit: probe at the
			// floor instead of holding the old peak.
			w.batchRatePeak.Store(0)
			w.batchRateAt.Store(0)
			return 2 << 10
		}
		// Peak-hold the hint with a one-second decay:
		// the delivery estimate dips between ACK
		// bursts on a jittery path, and sizing each
		// batch to the instant dip collapses the
		// batch to the floor, which starves the
		// session of backlog and makes the next
		// estimate dip further. A reset hint (zero)
		// still probes at the floor once the held
		// peak decays.
		now := time.Now()
		if at := w.batchRateAt.Load(); at > 0 {
			held := math.Float64frombits(
				w.batchRatePeak.Load()) *
				math.Exp(-now.Sub(
					time.Unix(0, at)).Seconds())
			if held > r {
				r = held
			}
		}
		if r > 0 {
			w.batchRatePeak.Store(math.Float64bits(r))
			w.batchRateAt.Store(now.UnixNano())
		}
		cap := int(r * 0.05)
		if cap < 2<<10 {
			cap = 2 << 10
		}
		if cap > 64<<10 {
			cap = 64 << 10
		}
		return cap
	}
	// TCP: one batch handed to the kernel is at most
	// a quarter of the proven write buffer, so control
	// gathered on the next pass enters the kernel queue
	// behind at most that much bulk, while a proven
	// fast path still hands over large batches and
	// keeps several in flight. A slow path, whose
	// level stays at the floor, keeps the small batch
	// that bounds interactive delay behind bulk.
	if level := w.trunk.bufTuner.levelFor(true); level > 64<<10 {
		if cap := level / 4; cap < 64<<10 {
			return cap
		}
		return 64 << 10
	}
	return writerBatchCapTCP
}

// gather collects one writer batch: bounded control share, bounded WIN
// share, then deficit-round-robin stream data. The batch never exceeds
// writerBatchCap including worst-case record padding. Leftover control
// or WIN frames fill the batch only after stream data had its share, so
// control floods cannot starve data. WIN frames for a stream whose
// SYNACK has not been written yet are held until after that SYNACK.
func (w *muxWriter) gather() []outItem {
	var frames []outItem
	total := 0
	batchCap := w.batchCap()
	// Classify stream queues before control/WIN shares are
	// taken: an oversize droppable control frame must not use
	// its first-frame exemption to push the batch past the cap
	// ahead of a backlogged bulk queue, or the guaranteed bulk
	// frame then stacks on top and total overshoot is additive
	// (oversize control + shares + bulk frame). With bulk
	// backlogged the pre-DRR total stays within the cap and
	// overshoot is at most the one guaranteed frame.
	//
	// Bulk is not just queued bytes: a single maximum DATA
	// frame (4088 payload bytes, ~4.6KiB on the wire) sits
	// under a 4096-byte threshold yet can never fit the
	// interactive lane of a rate-sized batch, so byte-count
	// classification left it with no guarantee while small
	// streams refilled the lane every gather. A queue is bulk
	// when it holds more than the threshold, when its head
	// DATA frame exceeds the interactive lane, or when that
	// head already waited through a whole gather unserved.
	interactiveCap := batchCap / 2
	var newSids []uint32
	bulkSids := map[uint32]bool{}
	largeBulkSids := map[uint32]bool{}
	queuedLargeSids := map[uint32]bool{}
	servedSids := map[uint32]bool{}
	backloggedSids := map[uint32]bool{}
	w.mu.Lock()
	synackHeld := map[uint32]bool{}
	for sid := range w.synackPending {
		if id := w.synackQueue[sid]; id != nil && w.queues[sid] != id {
			w.clearSynackLocked(sid)
			continue
		}
		synackHeld[sid] = true
		newSids = append(newSids, sid)
	}
	for sid, q := range w.queues {
		head, hasHead := q.peek()
		q.mu.Lock()
		queued := q.bytes
		q.mu.Unlock()
		headData := hasHead && len(head.frame) >= 8 && head.frame[4] == muxDATA
		headFIN := hasHead && len(head.frame) >= 8 && head.frame[4] == muxFIN
		if queued > 0 || headFIN {
			backloggedSids[sid] = true
		}
		if queued > 4096 {
			bulkSids[sid] = true
			largeBulkSids[sid] = true
			queuedLargeSids[sid] = true
		} else if headData &&
			w.frameCost(head.frame) > interactiveCap {
			// Large for guarantee purposes, but
			// not queued-large: one frame past
			// the lane is exactly the refill
			// shape the per-stream share slices,
			// and exempting it from that share
			// served it whole every gather.
			bulkSids[sid] = true
			largeBulkSids[sid] = true
		} else if (headData || headFIN) && w.waited[sid] == q {
			// A small DATA or bare FIN head that already
			// waited a whole gather is bulk for guarantee
			// purposes: neither fits a batch already filled
			// by control/interactive shares, so without the
			// guarantee refill starves it indefinitely.
			bulkSids[sid] = true
		} else if (queued > 0 || headFIN) && !synackHeld[sid] {
			newSids = append(newSids, sid)
		}
	}
	synackCursor := w.synackCursor
	w.mu.Unlock()
	// The bulk guarantee slice is one fair share of
	// the batch among the bulk queues it rotates
	// over: smaller starves bulk below its share
	// beside small frames, larger charges debt the
	// per-gather accrual cannot repay and the next
	// guarantee is refused. The denominator counts
	// bulk queues only, not every backlogged stream:
	// fresh streams churning through the lane each
	// gather otherwise shrink the slice to its floor
	// while their aggregate lane and DRR service
	// fills the batch, and bulk share collapses
	// however long the churn lasts. Beside a large
	// bulk queue the slice also caps at a quarter of
	// the batch, the bulk class share the reserve
	// below holds open against the lane.
	guaranteeDenom := len(largeBulkSids)
	if guaranteeDenom == 0 {
		guaranteeDenom = len(bulkSids)
	}
	guaranteeSlice := batchCap
	if guaranteeDenom > 0 {
		guaranteeSlice = batchCap / guaranteeDenom
	}
	if guaranteeSlice < 64 {
		guaranteeSlice = 64
	}
	if guaranteeSlice > 1024 {
		guaranteeSlice = 1024
	}
	if len(largeBulkSids) > 0 &&
		guaranteeSlice > batchCap/4 {
		guaranteeSlice = batchCap / 4
	}
	if guaranteeSlice > batchCap/2 {
		guaranteeSlice = batchCap / 2
	}
	guaranteeReserve := guaranteeSlice + 288
	bulkBacklogged := len(bulkSids) > 0
	sort.Slice(newSids, func(i, j int) bool { return newSids[i] < newSids[j] })
	// Rotate the new-stream lane past the last SYNACK served:
	// under a SYNACK flood the lane cap otherwise serves the
	// lowest sids every gather and high sids wait indefinitely.
	newSids = rotateSids(newSids, synackCursor)
	agedTurnUsed := false
	takeControl := func(share int) {
		// trunk.mu before w.mu: essential incarnation
		// validation must be atomic with sid reuse, which
		// inserts under trunk.mu.
		w.trunk.mu.Lock()
		defer w.trunk.mu.Unlock()
		w.mu.Lock()
		defer w.mu.Unlock()
		used := 0
		// Shed essential retry first, stale incarnations
		// dropped, within the same control share.
		if len(w.essentialRetry) > 0 {
			keptOrder := w.essentialRetryOrder[:0]
			for _, key := range w.essentialRetryOrder {
				e, ok := w.essentialRetry[key]
				if !ok {
					continue
				}
				if w.essentialStaleLocked(key.sid, e.stream, e.pending, e.gen) {
					delete(w.essentialRetry, key)
					statInc("mux_control_essential_stale_drop")
					continue
				}
				wl := w.frameCost(e.frame)
				if used+wl > share && len(frames) > 0 {
					keptOrder = append(keptOrder, key)
					continue
				}
				item := outItem{frame: e.frame, stream: e.stream, pending: e.pending, gen: e.gen}
				w.protectFrameLocked(item)
				frames = append(frames, item)
				total += wl
				used += wl
				delete(w.essentialRetry, key)
			}
			w.essentialRetryOrder = keptOrder
		}
		essentialQueued := len(w.essentialRetry) > 0
		for _, cf := range w.control {
			if !cf.droppable {
				essentialQueued = true
				break
			}
		}
		kept := w.control[:0]
		for _, cf := range w.control {
			if !cf.droppable && len(cf.frame) >= 8 &&
				(cf.frame[4] == muxRST || cf.frame[4] == muxSYNFAIL) &&
				w.essentialStaleLocked(binary.BigEndian.Uint32(cf.frame[0:4]), cf.stream, cf.pending, cf.gen) {
				cf.charge.refund()
				statInc("mux_control_essential_stale_drop")
				continue
			}
			if cf.charge.aged(time.Now()) {
				cf.charge.refund()
				statInc("assoc_queue_age_drop")
				continue
			}
			wl := w.frameCost(cf.frame)
			// A first frame larger than the batch cap (small
			// rate-sized UDP batch, large datagram frame) must
			// still go out alone; breaking here wedges the
			// control lane behind it forever. Any frame that
			// fits the batch at all respects the share, so
			// sustained small control cannot take the batch.
			oversize := len(frames) == 0 && wl > batchCap &&
				(!cf.droppable || !essentialQueued) &&
				!(cf.droppable && bulkBacklogged)
			// An oversize datagram frame that already
			// waited a gather beside backlogged bulk
			// takes one turn past the share, like the
			// waited bulk queue's guarantee: without
			// it, sustained bulk refills every batch
			// and the frame, which can never fit the
			// share on a slow link, starves until it
			// is evicted. One per gather, and only
			// while the batch is at most half full, so
			// overshoot stays one frame past the cap
			// beside the bulk guarantee.
			agedTurn := cf.aged && cf.droppable &&
				len(cf.frame) >= 8 && cf.frame[4] == muxUDPDG &&
				wl > share && !agedTurnUsed &&
				total <= batchCap/2
			if !agedTurn &&
				((total+wl > batchCap && len(frames) > 0) ||
					(used+wl > share && !oversize)) {
				// A large datagram frame at the head must not
				// block essential frames behind it: it may
				// never fit the share on a slow link, so
				// breaking here parks RST/SYNFAIL forever.
				// Skip droppable frames that do not fit and
				// keep scanning for essential ones that do;
				// droppable order among themselves is kept.
				if cf.droppable && bulkBacklogged &&
					len(cf.frame) >= 8 &&
					cf.frame[4] == muxUDPDG && wl > share {
					cf.aged = true
				}
				kept = append(kept, cf)
				continue
			}
			if agedTurn {
				agedTurnUsed = true
			}
			item := outItem{frame: cf.frame, stream: cf.stream, pending: cf.pending, gen: cf.gen, charge: cf.charge}
			w.protectFrameLocked(item)
			frames = append(frames, item)
			total += wl
			used += wl
		}
		// Clear the tail so dropped frame references are released.
		for i := len(kept); i < len(w.control); i++ {
			w.control[i] = controlFrame{}
		}
		w.control = kept
	}
	takeWins := func(share int) {
		w.mu.Lock()
		defer w.mu.Unlock()
		used := 0
		var firstSkipped *uint32
		noteSkipped := func(sid uint32) {
			if firstSkipped == nil {
				v := sid
				firstSkipped = &v
			}
		}
		for _, sid := range w.winSidsLocked() {
			c := w.winPending[sid]
			q, ok := w.queues[sid]
			if !ok || (w.winQueue[sid] != nil && w.winQueue[sid] != q) {
				w.clearWinLocked(sid)
				continue
			}
			if w.synackHeldLocked(sid, q) {
				// A SYNACK-held sid does not pin the
				// rotation: it cannot be served until
				// its SYNACK gathers, and pinning the
				// cursor to it re-served the same
				// following sids every gather while
				// share-cut sids behind them starved.
				// Once the SYNACK gathers, the sid
				// rejoins the rotation and the
				// share-cut pinning below bounds its
				// wait to one cycle.
				continue
			}
			var d [4]byte
			binary.BigEndian.PutUint32(d[:], c)
			frame := muxEncode(sid, muxWIN, 0, d[:])
			wl := w.frameCost(frame)
			// An aged datagram frame took its turn
			// past the share ahead of this lane; the
			// first WIN still rides this batch past
			// the cap, or a sustained datagram
			// supply starves credit return one aged
			// frame per gather. Overshoot is the
			// one WIN frame.
			winGuarantee := agedTurnUsed && used == 0
			if (total+wl > batchCap && len(frames) > 0 &&
				!winGuarantee) || used+wl > share {
				noteSkipped(sid)
				continue
			}
			item := outItem{frame: frame, queue: q, gen: q.gen,
				winGathered: true, winCredit: c}
			w.protectFrameLocked(item)
			frames = append(frames, item)
			total += wl
			used += wl
			w.winCursor = sid
			w.winGathered++
			w.winGatheredCredit += int64(c)
			w.clearWinLocked(sid)
		}
		if firstSkipped != nil {
			// Rotation resumes at the first eligible
			// sid this gather share-cut, not past the
			// last one served: a share-cut sid that
			// later sids overtook otherwise rotated
			// to the back every gather and starved
			// behind newer sids.
			w.winCursor = *firstSkipped - 1
		}
	}
	// Control and WIN shares scale with the batch: absolute shares
	// (16KiB/4KiB) against a 2KiB rate-sized batch let sustained
	// PONG/SYNFAIL/RST/WIN fill every batch ahead of DRR data.
	// Half the batch for control, a quarter for WIN, leaves a
	// guaranteed data share in every gather.
	ctrlShare := writerControlShare
	if half := batchCap / 2; ctrlShare > half {
		ctrlShare = half
	}
	winShare := writerWinShare
	if quarter := batchCap / 4; winShare > quarter {
		winShare = quarter
	}
	// Priority shares leave room for the bulk
	// guarantee slice where a large bulk queue
	// waits: the guarantee is sliced to the batch
	// room now, so shares filling the batch first
	// would starve the queue it exists to move.
	priorityCap := batchCap
	if len(bulkSids) > 0 && guaranteeReserve < batchCap {
		priorityCap = batchCap - guaranteeReserve
		if ctrlShare+winShare > priorityCap/2 {
			ctrlShare = priorityCap / 3
			winShare = priorityCap / 6
		}
	}
	takeControl(ctrlShare)
	takeWins(winShare)
	// Fair-share accrual: every backlogged stream
	// earns an equal share of this batch's data
	// budget, whether or not the batch reaches it.
	// Accruing a quantum per visit instead paid
	// only the streams a truncated batch reached,
	// so the streams past the truncation point
	// fell further behind every gather and shares
	// alternated far from fair; and a stream
	// refilling one frame per gather borrowed the
	// interactive lane every time because its
	// charge never had to repay against a share.
	// Credit caps at a quantum past one share, so
	// an unserved stream banks at most about one
	// frame of priority, and service below picks
	// the highest credit first, so truncation
	// leaves the richest streams for the next
	// batch instead of the poorest.
	if n := len(backloggedSids); n > 0 {
		if budget := batchCap - total; budget > 0 {
			// Accrual advances by the payload the
			// last batch actually served, not the
			// wire budget: worst-case padding
			// makes a small-frame batch serve far
			// less payload than its wire size, and
			// accruing the wire budget issued
			// credit the batch could never spend
			// except through a large frame's
			// overshoot, skewing shares to it.
			// Half the wire budget floors the
			// advance so a quiet batch does not
			// collapse the next one's credit.
			w.mu.Lock()
			prev := w.prevDataCharge
			w.mu.Unlock()
			if prev > 0 && prev < budget {
				budget = prev
			}
			if floor := (batchCap - total) / 2; budget < floor {
				budget = floor
			}
			share := budget / n
			if share > 0 {
				creditCap := drrQuantum + share
				w.mu.Lock()
				for sid := range backloggedSids {
					if w.queues[sid] == nil {
						continue
					}
					w.deficits[sid] += share
					if w.deficits[sid] > creditCap {
						w.deficits[sid] = creditCap
					}
				}
				w.mu.Unlock()
			}
		}
	}
	// New-stream and interactive priority: SYNACK and the first DATA
	// frame behind it, plus frames from streams with only a small
	// amount queued (interactive request/response), go before bulk
	// DRR data, so they are not stuck behind a download already
	// queued in the writer.
	// Aggregate bound: many small-queue streams must not fill every
	// batch ahead of bulk DRR. The lane gets at most half a batch
	// (SYNACKs are tiny and still fit), and bytes served here are
	// charged to the stream's DRR deficit so priority is borrowed
	// from its fair share, not added on top.
	interactiveBytes := 0
	synackBytes := 0
	// Per-stream lane share: at most twice the fair
	// share of this batch while bulk waits, across
	// the lane and the DRR service below. Gating the
	// lane only on negative credit let a queue
	// refilling one small frame per gather take that
	// frame whole every gather, many times its fair
	// share beside many bulk streams, with accrual
	// rounds in the same gather repaying the debt.
	// Lane frames slice to the credit and share
	// standing, so priority is order, not bytes past
	// the share. With no bulk waiting the lane is
	// work-conserving as before.
	lanePerStream := batchCap
	if len(bulkSids) > 0 && len(backloggedSids) > 0 {
		lanePerStream = 2 * batchCap / len(backloggedSids)
		if lanePerStream < 16 {
			lanePerStream = 16
		}
	}
	laneSids := map[uint32]bool{}
	for _, sid := range newSids {
		laneSids[sid] = true
	}
	servedCharge := map[uint32]int{}
	// SYNACKs share the lane bound in aggregate: exempting each
	// one let a SYNACK flood (hundreds of streams resolving at
	// once) fill the batch past the cap before DRR, and the
	// bulk guarantee then broke on the overshoot ceiling. At
	// most half the batch of SYNACKs per gather; the rest wait
	// one gather, still ahead of their own DATA.
	synackCap := batchCap / 2
	dataServed := false // a stream DATA frame reached this batch
	dataChargeServed := 0
	for _, sid := range newSids {
		// Hold w.mu across peek, pop, and protect: the
		// registered queue guards the generation until
		// the frame leaves it, and the parked reference
		// must be noted before unregister and churn can
		// evict the generation in between.
		w.mu.Lock()
		q := w.queues[sid]
		var qGen uint64
		if q != nil {
			qGen = q.gen
		}
		if q == nil {
			w.mu.Unlock()
			continue
		}
		for taken := 0; taken < 2; taken++ {
			head, ok := q.peek()
			if !ok {
				break
			}
			// The lane spends only credit standing,
			// sliced to it and to the per-stream
			// share: a SYNACK head is exempt so
			// setup is never queued behind debt,
			// and the DATA behind it slices to
			// whatever credit and share remain.
			slice := 0
			if !head.synack {
				slice = w.deficits[sid]
				if room := lanePerStream -
					servedCharge[sid]; slice > room {
					slice = room
				}
				if slice <= 0 {
					break
				}
				if charge := frameCharge(head.frame); slice > charge {
					slice = charge
				}
			}
			wl := w.frameCost(head.frame)
			if slice > 0 && len(head.frame) >= 8 &&
				head.frame[4] == muxDATA {
				wl = w.frameCostN(8 + slice)
			}
			if head.synack && synackBytes > 0 && synackBytes+wl > synackCap {
				break
			}
			if total+wl > priorityCap && len(frames) > 0 && !head.synack {
				break
			}
			if interactiveBytes+wl > interactiveCap && !head.synack {
				// Slice to the lane room left
				// instead of yielding the whole
				// frame to DRR, where accrual
				// rounds would mint credit for
				// it whole beside bulk.
				room := interactiveCap - interactiveBytes
				if room <= 64 {
					break
				}
				if slice > room-64 {
					slice = room - 64
				}
				if slice <= 0 {
					break
				}
				wl = w.frameCostN(8 + slice)
			}
			item, ok := q.tryPopSlice(slice)
			if !ok {
				break
			}
			wl = w.frameCost(item.frame)
			item.queue = q
			item.gen = qGen
			w.protectFrameLocked(item)
			frames = append(frames, item)
			total += wl
			interactiveBytes += wl
			if item.synack {
				synackBytes += wl
			} else {
				dataServed = true
				servedSids[sid] = true
			}
			w.deficits[sid] -= frameCharge(item.frame)
			if !item.synack {
				dataChargeServed +=
					frameCharge(item.frame)
				servedCharge[sid] +=
					frameCharge(item.frame)
			}
			if w.deficits[sid] < -4*drrQuantum {
				w.deficits[sid] = -4 * drrQuantum
			}
			if item.synack {
				w.noteSynackServedLocked(sid, q)
			} else {
				// Advance the lane rotation on any
				// new-stream serve, not only SYNACKs.
				w.synackCursor = sid
				break
			}
		}
		w.mu.Unlock()
	}
	// Deficit round-robin over stream queues with a
	// persistent cursor, on the fair-share credit
	// accrued above. A backlogged bulk queue is
	// guaranteed progress even when control, WIN,
	// and interactive bytes fill the batch: small
	// streams refill every gather, so without the
	// guarantee bulk gets zero indefinitely. The
	// guarantee is per bulk queue, not any-bulk:
	// waited small queues classify as bulk too, and
	// serving one of them must not discharge the
	// guarantee owed to a large queue still waiting
	// behind the filled batch. Among large queues
	// the overshoot exemption is owed to the first
	// one served this gather, or to one that
	// already waited a whole gather: guaranteeing
	// every large queue an overshoot frame per
	// gather breaks fairness between bulk streams
	// themselves. A waited small-DATA or FIN queue
	// gets the same exemption, one per gather.
	largeServed := false
	waitedServed := false
	w.mu.Lock()
	waitedSnapshot := make(map[uint32]*outQueue, len(w.waited))
	waitedNow := make(map[uint32]bool, len(w.waited))
	for sid, q := range w.waited {
		waitedSnapshot[sid] = q
		if w.queues[sid] == q {
			waitedNow[sid] = true
		}
	}
	w.mu.Unlock()
	isWaited := func(sid uint32) bool {
		return !servedSids[sid] && waitedNow[sid]
	}
	needBulkSid := func(sid uint32) bool {
		if servedSids[sid] {
			return false
		}
		if largeBulkSids[sid] {
			if !largeServed {
				return true
			}
			return isWaited(sid)
		}
		return bulkSids[sid] && !waitedServed && isWaited(sid)
	}
	// Service picks the highest-credit backlogged
	// stream whose head frame, or a room-sized slice
	// of it, its credit covers and the batch still
	// fits, charging the payload served. A frame the
	// batch truncates keeps its credit and leads the
	// next batch; a frame whose credit has not yet
	// accrued to its slice waits while accrual, paid
	// to every backlogged stream each gather and in
	// the rounds within it, closes the gap. That is the
	// multi-gather progress guarantee: no stream
	// needs a per-visit quantum to move, and none
	// can spend banked credit past about one frame
	// beyond its share.
	w.mu.Lock()
	order := append([]uint32{}, w.order...)
	start := w.rr
	w.mu.Unlock()
	if start >= len(order) {
		start = 0
	}
	// capSlice bounds one service of a non-large
	// stream to its per-stream share of this gather
	// while bulk waits, across lane and DRR alike.
	capSlice := func(sid uint32, charge int) (int, bool) {
		if queuedLargeSids[sid] || len(bulkSids) == 0 {
			return charge, true
		}
		room := lanePerStream - servedCharge[sid]
		if room <= 0 {
			return 0, false
		}
		if charge > room {
			charge = room
		}
		return charge, true
	}
	serveOneLimit := func(sid uint32, idx, limit int) bool {
		w.mu.Lock()
		q := w.queues[sid]
		if q == nil {
			w.mu.Unlock()
			return false
		}
		qGen := q.gen
		head, ok := q.peek()
		if !ok {
			w.mu.Unlock()
			return false
		}
		slice, ok := capSlice(sid, frameCharge(head.frame))
		if !ok {
			w.mu.Unlock()
			return false
		}
		if limit > 0 && slice > limit {
			slice = limit
		}
		// Pop and protect under w.mu: the registered
		// queue guards the generation until the frame
		// leaves it, and the parked reference must be
		// noted before unregister and churn can evict
		// the generation in between.
		item, ok := q.tryPopSlice(slice)
		if !ok {
			w.mu.Unlock()
			return false
		}
		wl := w.frameCost(item.frame)
		// The queue is part of the frame's
		// incarnation identity on every gather path;
		// without it a shed SYNACK reads as stale at
		// retry time and the live stream is left
		// without its SYNACK.
		item.queue = q
		item.gen = qGen
		w.protectFrameLocked(item)
		w.deficits[sid] -= frameCharge(item.frame)
		if w.deficits[sid] < -4*drrQuantum {
			w.deficits[sid] = -4 * drrQuantum
		}
		// Debt stands, guarantee frames included:
		// forgiving it when priority shares filled
		// the batch let the same queue take the
		// guarantee every gather at several times
		// its fair share. Accrual repays it and
		// the guarantee rotates meanwhile.
		if item.synack {
			w.noteSynackServedLocked(sid, q)
		}
		w.rr = idx + 1
		w.mu.Unlock()
		frames = append(frames, item)
		total += wl
		if !item.synack {
			dataServed = true
			dataChargeServed += frameCharge(item.frame)
			servedCharge[sid] += frameCharge(item.frame)
			if waitedSnapshot[sid] == q &&
				!largeBulkSids[sid] {
				waitedServed = true
			}
			servedSids[sid] = true
			if largeBulkSids[sid] {
				largeServed = true
			}
		}
		return true
	}
	// serveGuarantee serves one guarantee frame
	// sliced to the room the batch cap leaves, so a
	// slow link's small batch is not overshot by a
	// whole bulk frame standing ahead of the next
	// interactive frame. No room, no guarantee this
	// gather: accrual and the next batch serve it.
	serveGuarantee := func(sid uint32, idx int) bool {
		// Room leaves worst-case record padding
		// and frame overhead past the slice. The
		// slice itself is small: the guarantee is
		// progress, not share, and a slice the
		// per-gather accrual cannot repay puts
		// the queue in debt that then refuses
		// the next guarantee.
		room := batchCap - total - 288
		if room < 64 {
			return false
		}
		if room > guaranteeSlice {
			room = guaranteeSlice
		}
		return serveOneLimit(sid, idx, room)
	}
	// pick returns the highest-credit stream whose
	// head frame passes accept, ties broken by the
	// rotation cursor so equal credit rotates.
	// Accept returns the payload slice to serve: a
	// DATA head too large for the batch room left
	// slices to that room instead of yielding it,
	// so a maximum frame on a rate-sized batch
	// still fills the batch at its credit standing.
	pick := func(accept func(sid uint32, deficit, wl, charge int, isData bool) (int, bool)) (uint32, int, int, bool) {
		w.mu.Lock()
		queues := make(map[uint32]*outQueue, len(w.queues))
		for sid, q := range w.queues {
			queues[sid] = q
		}
		deficits := make(map[uint32]int, len(w.deficits))
		for sid, d := range w.deficits {
			deficits[sid] = d
		}
		w.mu.Unlock()
		bestSid, bestIdx, bestDeficit := uint32(0), 0, 0
		bestSlice := 0
		found := false
		for i := 0; i < len(order); i++ {
			idx := (start + i) % len(order)
			sid := order[idx]
			q := queues[sid]
			if q == nil {
				continue
			}
			head, ok := q.peek()
			if !ok || head.synack &&
				len(bulkSids) > 0 {
				// Beside bulk, SYNACKs serve
				// only through the lane share;
				// DRR filling the batch
				// remainder with them past that
				// share breaks the bulk
				// guarantee bound. With no bulk
				// waiting a SYNACK head still
				// needs DRR progress.
				continue
			}
			charge := frameCharge(head.frame)
			slice, ok := capSlice(sid, charge)
			if !ok {
				continue
			}
			isData := len(head.frame) >= 8 &&
				head.frame[4] == muxDATA
			wl := w.frameCost(head.frame)
			if slice < charge && isData {
				wl = w.frameCostN(8 + slice)
			}
			serveSlice, ok := accept(sid,
				deficits[sid], wl, slice, isData)
			if !ok {
				continue
			}
			if !found || deficits[sid] > bestDeficit {
				bestSid, bestIdx = sid, idx
				bestDeficit = deficits[sid]
				bestSlice = serveSlice
				found = true
			}
		}
		return bestSid, bestIdx, bestSlice, found
	}
	// priorityTotal is the batch fill the control,
	// WIN, and lane shares reached before DRR
	// service: the bulk guarantee below keys to
	// it, not to a batch DRR data itself filled.
	priorityTotal := total
	// DRR fill leaves room for the bulk guarantee
	// slice where a large bulk queue with
	// nonnegative credit waits unserved: filling
	// the batch with small frames first left no
	// room to slice into, and the guarantee the
	// batch bound now requires starved the bulk
	// queue it exists to move.
	drrCap := batchCap
	w.mu.Lock()
	for sid := range largeBulkSids {
		if needBulkSid(sid) && w.deficits[sid] >= -2*guaranteeSlice {
			if guaranteeReserve < batchCap {
				drrCap = batchCap - guaranteeReserve
			}
			break
		}
	}
	w.mu.Unlock()
	// Rounds repeat the accrual and service while the
	// batch still has room a backlogged head frame
	// fits: one accrual pass underfills the batch
	// whenever a share went to a queue the lane then
	// drained, or the share beside many streams is
	// below one frame and no credit covers a head
	// yet. Later rounds accrue only to queues still
	// backlogged, by an equal share of the room left,
	// so the batch fills work-conservingly without
	// paying any stream past its share of the room
	// it actually contests. Credit caps at a quantum
	// past one share each round, as the first accrual.
	fillDRR := func(fillCap int) {
		roundsLimit := 128
		for round := 0; ; round++ {
			for total < fillCap {
				sid, idx, slice, ok := pick(func(sid uint32, deficit, wl, charge int, isData bool) (int, bool) {
					if deficit >= charge &&
						total+wl <= fillCap {
						return charge, true
					}
					// A DATA head that cannot
					// fit the room left slices
					// to it at its credit
					// standing: yielding the
					// room left a maximum
					// frame on a small batch
					// with only the guarantee
					// slice per gather, since
					// its whole-frame charge
					// never fits the batch.
					// The slice floor keeps
					// record padding from
					// eating the batch in
					// tiny records.
					if isData {
						if fit := w.fitDataSlice(fillCap - total); fit >= 128 &&
							fit < charge &&
							deficit >= fit {
							return fit, true
						}
					}
					return 0, false
				})
				if !ok || !serveOneLimit(sid, idx, slice) {
					break
				}
			}
			if total >= fillCap || round >= roundsLimit {
				break
			}
			remaining := fillCap - total
			w.mu.Lock()
			var still []uint32
			needMint := false
			for sid, q := range w.queues {
				if head, ok := q.peek(); ok {
					// Large bulk heads accrue
					// in the rounds too: their
					// whole frame cannot fit
					// the room left, but the
					// slice service above
					// spends credit on a
					// room-sized slice, and
					// excluding them left that
					// credit to the per-gather
					// accrual alone, below one
					// slice for many gathers.
					still = append(still, sid)
					// Minting only helps where
					// a head could serve the
					// room left once its credit
					// covers the charge or the
					// room-sized slice, or where
					// a waiting large bulk queue
					// still owes its guarantee
					// slice: the guarantee room
					// stands outside this fill
					// cap, so its credit must
					// accrue in the rounds or
					// the slice the denominator
					// now sizes is refused for
					// debt gather after gather.
					// Where neither holds,
					// rounds mint every queue to
					// the credit cap gather
					// after gather, erasing the
					// deficit ordering service
					// picks by.
					if largeBulkSids[sid] &&
						needBulkSid(sid) &&
						w.deficits[sid] < guaranteeSlice {
						needMint = true
					}
					if head.synack &&
						len(bulkSids) > 0 {
						continue
					}
					charge := frameCharge(head.frame)
					slice, ok := capSlice(sid, charge)
					if !ok {
						continue
					}
					isData := len(head.frame) >= 8 &&
						head.frame[4] == muxDATA
					wl := w.frameCost(head.frame)
					if slice < charge && isData {
						wl = w.frameCostN(8 + slice)
					}
					if wl <= remaining {
						if w.deficits[sid] < slice {
							needMint = true
						}
					} else if isData {
						if fit := w.fitDataSlice(remaining); fit >= 128 &&
							fit <= slice &&
							w.deficits[sid] < fit {
							needMint = true
						}
					}
				}
			}
			if len(still) == 0 || !needMint {
				w.mu.Unlock()
				break
			}
			// The share denominator counts every
			// backlogged stream, not only heads that
			// fit the room left: bulk frames too large
			// for the remaining batch still contest
			// the share, and dividing by fitting heads
			// alone minted the whole remaining batch
			// to a small-frame queue beside them.
			denom := len(still)
			if len(backloggedSids) > denom {
				denom = len(backloggedSids)
			}
			share := remaining / denom
			if share < 16 {
				share = 16
			}
			if round == 0 {
				// Minting past one quantum of credit
				// cannot change service: every head
				// its credit could cover already
				// had the chance.
				roundsLimit = drrQuantum/share + 2
				if roundsLimit > 128 {
					roundsLimit = 128
				}
			}
			creditCap := drrQuantum + share
			for _, sid := range still {
				w.deficits[sid] += share
				if w.deficits[sid] > creditCap {
					w.deficits[sid] = creditCap
				}
			}
			w.mu.Unlock()
		}
	}
	fillDRR(drrCap)
	if !dataServed {
		// Progress guarantee: a batch with no stream
		// data yet serves the highest-credit
		// backlogged frame past its credit, sliced
		// to the batch room, so a frame larger than
		// a rate-sized batch, or credit still
		// accruing toward it, never wedges the
		// writer and never overshoots the batch by
		// a whole frame. The charge stands against
		// its share.
		if sid, idx, _, ok := pick(func(sid uint32, deficit, wl, charge int, isData bool) (int, bool) {
			return charge, true
		}); ok {
			serveGuarantee(sid, idx)
		}
	}
	// Bulk guarantee: one large bulk queue with
	// nonnegative credit still moves past a batch
	// it cannot fit, highest credit first, charged
	// against its share so the next guarantee
	// rotates to another queue or waits for accrual
	// to repay it. That is the multi-gather
	// progress guarantee for a frame larger than a
	// rate-sized batch. The charge stands into
	// debt even where priority shares filled the
	// batch: forgiving it let the same queue take
	// the guarantee every gather. Debt past two
	// guarantee slices refuses the guarantee, sole
	// queue included: it already borrowed more
	// than a share, and accrual repays it within
	// a few gathers while interactive shares
	// serve meanwhile. The
	// guarantee frame is sliced to the batch room,
	// so the batch stays within its cap plus frame
	// overhead however large the bulk frame is.
	priorityFilled := priorityTotal*3 >= batchCap*2
	if total < batchCap {
		if sid, idx, _, ok := pick(func(sid uint32, deficit, wl, charge int, isData bool) (int, bool) {
			return charge, largeBulkSids[sid] &&
				needBulkSid(sid) &&
				deficit >= -2*guaranteeSlice
		}); ok {
			serveGuarantee(sid, idx)
		}
	}
	if priorityFilled {
		if sid, idx, _, ok := pick(func(sid uint32, deficit, wl, charge int, isData bool) (int, bool) {
			return charge, bulkSids[sid] &&
				!largeBulkSids[sid] &&
				needBulkSid(sid) &&
				deficit >= -2*guaranteeSlice
		}); ok {
			serveGuarantee(sid, idx)
		}
	}
	// The guarantee reserve room the slice did not
	// use fills with ordinary DRR service, so the
	// batch stays work-conserving.
	if drrCap < batchCap {
		fillDRR(batchCap)
	}
	// Fill remaining batch space with leftover control/WIN frames,
	// but only while no stream data is backlogged: filling to the
	// whole batch whenever DRR yielded nothing (deficits spent)
	// would let sustained control take every batch in full.
	backlogged := false
	w.mu.Lock()
	for _, q := range w.queues {
		if !q.isEmpty() {
			backlogged = true
			break
		}
	}
	w.mu.Unlock()
	if !backlogged {
		takeWins(batchCap)
		takeControl(batchCap)
	}
	// Record queues whose head DATA or FIN frame waited
	// through this gather unserved; next gather they classify
	// as bulk and get the one-frame guarantee whatever their
	// byte count.
	w.mu.Lock()
	waited := map[uint32]*outQueue{}
	for sid, q := range w.queues {
		if q.isEmpty() && w.deficits[sid] > 0 {
			// A drained queue forfeits saved
			// credit, so an idle stream cannot
			// bank a burst; debt is not forgiven,
			// or lane borrowing would be free
			// every time the queue empties.
			w.deficits[sid] = 0
		}
		if servedSids[sid] {
			continue
		}
		if head, ok := q.peek(); ok && len(head.frame) >= 8 &&
			(head.frame[4] == muxDATA || head.frame[4] == muxFIN) {
			waited[sid] = q
		}
	}
	w.waited = waited
	w.prevDataCharge = dataChargeServed
	w.mu.Unlock()
	return frames
}

// gatherCtrl collects only udpMuxCtrl-lane frames: pending SYNACKs,
// essential control queue entries, and coalesced WINs. It runs while
// a data batch is waiting for the session actor's feed gate, so
// credit and stream-state frames are never parked behind bulk data
// the actor has not accepted yet. UDPDG frames stay in the control
// queue: they are datagram payload and ride the data lane. The
// whole gather is bounded to half a batch: control packets are
// pacing-exempt at the actor, so a full-batch gather repeated in
// a loop would let sustained control/WIN traffic take the wire
// ahead of the pending data batch indefinitely. The writer also
// spaces these gathers in time (see run).
func (w *muxWriter) gatherCtrl() []outItem {
	return w.gatherCtrlMode(false)
}

// gatherCtrlMode with essentialOnly collects SYNACK and
// RST/SYNFAIL state first, bypassing gather spacing:
// stream-state frames must not wait out a 50ms control-spacing
// interval behind pending data. A reserved WIN/PONG share
// rides along in the same gather, so sustained essential
// traffic cannot starve credit return or keepalive replies
// gather after gather.
func (w *muxWriter) gatherCtrlMode(essentialOnly bool) []outItem {
	var frames []outItem
	total := 0
	batchCap := w.batchCap() / 2
	if batchCap < 512 {
		batchCap = 512
	}
	// Shares are reserved before anything is taken: SYNACKs
	// first (so WINs below are not held behind a SYNACK still
	// in its queue) but capped, with room held for essential
	// control and WINs. Uncapped SYNACKs filled the whole
	// gather under a stream-setup flood and RST/WIN starved
	// behind them gather after gather.
	w.mu.Lock()
	var synackSids []uint32
	for sid := range w.synackPending {
		if id := w.synackQueue[sid]; id != nil && w.queues[sid] != id {
			w.clearSynackLocked(sid)
			continue
		}
		synackSids = append(synackSids, sid)
	}
	synackCursor := w.synackCursor
	winWaiting := len(w.winPending) > 0
	ctrlWaiting := len(w.essentialRetry) > 0
	pongWaiting := false
	for _, cf := range w.control {
		if len(cf.frame) < 8 || cf.frame[4] != muxUDPDG {
			ctrlWaiting = true
		}
		if len(cf.frame) >= 8 && (cf.frame[4] == muxPING || cf.frame[4] == muxPONG) {
			pongWaiting = true
		}
	}
	w.mu.Unlock()
	reserveWin, reserveCtrl, reservePong := 0, 0, 0
	if winWaiting {
		reserveWin = batchCap / 4
	}
	if pongWaiting {
		reservePong = batchCap / 8
	}
	if ctrlWaiting {
		reserveCtrl = batchCap / 4
	}
	synackCap := batchCap - reserveWin - reserveCtrl
	if synackCap < batchCap/2 {
		synackCap = batchCap / 2
	}
	sort.Slice(synackSids, func(i, j int) bool { return synackSids[i] < synackSids[j] })
	// Rotate past the last SYNACK served so the cap cannot
	// starve high sids under a sustained setup flood.
	synackSids = rotateSids(synackSids, synackCursor)
	synackBytes := 0
	for _, sid := range synackSids {
		// Hold w.mu across peek, pop, and protect, as in
		// gather: the parked reference must be noted
		// before unregister and churn can evict the
		// generation the SYNACK is stamped with.
		w.mu.Lock()
		q := w.queues[sid]
		var qGen uint64
		if q != nil {
			qGen = q.gen
		}
		if q == nil {
			w.mu.Unlock()
			continue
		}
		head, ok := q.peek()
		if !ok || !head.synack {
			w.mu.Unlock()
			continue
		}
		wl := w.frameCost(head.frame)
		if synackBytes > 0 && synackBytes+wl > synackCap {
			w.mu.Unlock()
			continue
		}
		if total+wl > batchCap && len(frames) > 0 {
			w.mu.Unlock()
			continue
		}
		item, ok := q.tryPop()
		if !ok {
			w.mu.Unlock()
			continue
		}
		item.queue = q
		item.gen = qGen
		w.protectFrameLocked(item)
		frames = append(frames, item)
		total += wl
		synackBytes += wl
		w.noteSynackServedLocked(sid, q)
		w.mu.Unlock()
	}
	// Essential control entries; UDPDG entries keep their queue
	// position relative to each other and wait for a data batch.
	// RST/SYNFAIL take the control share before PING/PONG, and
	// the WIN reserve is held so sustained control cannot
	// starve credit return. trunk.mu makes incarnation
	// validation atomic with sid reuse.
	w.trunk.mu.Lock()
	w.mu.Lock()
	ctrlCap := batchCap - reserveWin - reservePong
	pongBytes := 0
	if len(w.essentialRetry) > 0 {
		keptOrder := w.essentialRetryOrder[:0]
		for _, key := range w.essentialRetryOrder {
			e, ok := w.essentialRetry[key]
			if !ok {
				continue
			}
			if w.essentialStaleLocked(key.sid, e.stream, e.pending, e.gen) {
				delete(w.essentialRetry, key)
				statInc("mux_control_essential_stale_drop")
				continue
			}
			wl := w.frameCost(e.frame)
			if total+wl > ctrlCap && len(frames) > 0 {
				keptOrder = append(keptOrder, key)
				continue
			}
			item := outItem{frame: e.frame, stream: e.stream, pending: e.pending, gen: e.gen}
			w.protectFrameLocked(item)
			frames = append(frames, item)
			total += wl
			delete(w.essentialRetry, key)
		}
		w.essentialRetryOrder = keptOrder
	}
	for _, essentialFirst := range []bool{true, false} {
		kept := w.control[:0]
		for _, cf := range w.control {
			isEssential := len(cf.frame) >= 8 &&
				(cf.frame[4] == muxRST || cf.frame[4] == muxSYNFAIL)
			if isEssential && w.essentialStaleLocked(
				binary.BigEndian.Uint32(cf.frame[0:4]), cf.stream, cf.pending, cf.gen) {
				cf.charge.refund()
				statInc("mux_control_essential_stale_drop")
				continue
			}
			if essentialFirst && cf.charge.aged(time.Now()) {
				// Datagram replies wait here for a
				// data batch; past the age bound
				// they drop now instead of holding
				// their charge until that batch
				// gathers.
				cf.charge.refund()
				statInc("assoc_queue_age_drop")
				continue
			}
			isPong := len(cf.frame) >= 8 &&
				(cf.frame[4] == muxPING || cf.frame[4] == muxPONG)
			if (len(cf.frame) >= 8 && cf.frame[4] == muxUDPDG) ||
				isEssential != essentialFirst ||
				(essentialOnly && !isEssential && !isPong) {
				kept = append(kept, cf)
				continue
			}
			wl := w.frameCost(cf.frame)
			capFor := ctrlCap
			if !isEssential {
				capFor = batchCap - reserveWin
				if pongBytes > 0 && pongBytes+wl > reservePong {
					kept = append(kept, cf)
					continue
				}
			}
			if total+wl > capFor && len(frames) > 0 {
				kept = append(kept, cf)
				continue
			}
			item := outItem{frame: cf.frame, stream: cf.stream, pending: cf.pending, gen: cf.gen, charge: cf.charge}
			w.protectFrameLocked(item)
			frames = append(frames, item)
			total += wl
			if isPong {
				pongBytes += wl
			}
		}
		for i := len(kept); i < len(w.control); i++ {
			w.control[i] = controlFrame{}
		}
		w.control = kept
	}
	w.mu.Unlock()
	w.trunk.mu.Unlock()
	// Coalesced WINs, held until their SYNACK has been gathered.
	// They ride the reserved share in both modes.
	w.mu.Lock()
	defer w.mu.Unlock()
	var firstSkipped *uint32
	for _, sid := range w.winSidsLocked() {
		c := w.winPending[sid]
		q, ok := w.queues[sid]
		if !ok || (w.winQueue[sid] != nil && w.winQueue[sid] != q) {
			w.clearWinLocked(sid)
			continue
		}
		if w.synackHeldLocked(sid, q) {
			// Held sids do not pin the rotation;
			// see the WIN lane in gather.
			continue
		}
		var d [4]byte
		binary.BigEndian.PutUint32(d[:], c)
		frame := muxEncode(sid, muxWIN, 0, d[:])
		wl := w.frameCost(frame)
		if total+wl > batchCap && len(frames) > 0 {
			if firstSkipped == nil {
				v := sid
				firstSkipped = &v
			}
			continue
		}
		item := outItem{frame: frame, queue: q, gen: q.gen,
			winGathered: true, winCredit: c}
		w.protectFrameLocked(item)
		frames = append(frames, item)
		total += wl
		w.winCursor = sid
		w.winGathered++
		w.winGatheredCredit += int64(c)
		w.clearWinLocked(sid)
	}
	if firstSkipped != nil {
		w.winCursor = *firstSkipped - 1
	}
	return frames
}

// revalidateFrames drops control frames whose incarnation was
// replaced between gather and write, under the same locks sid
// reuse inserts under, and ASSOCIATE replies that waited past
// the queue-age bound. The UDP actor revalidates its chunks
// the same way at emit time. The caller holds one parked
// reference per frame; dropped frames release theirs here
// and refund any charge in custody, kept frames keep theirs
// for the next holder.
func (w *muxWriter) revalidateFrames(frames []outItem) []outItem {
	var kept []outItem
	var dropped []outItem
	var fail []*muxStream
	now := time.Now()
	w.trunk.mu.Lock()
	w.mu.Lock()
	for _, f := range frames {
		stale, kill := w.trunk.ctrlStaleLocked(f.frame, essentialIdentity{
			stream: f.stream, pending: f.pending, queue: f.queue, gen: f.gen,
		})
		if stale {
			statInc("mux_control_stale_drop")
			if kill != nil {
				fail = append(fail, kill)
			}
			dropped = append(dropped, f)
			continue
		}
		if f.charge.aged(now) {
			statInc("assoc_queue_age_drop")
			dropped = append(dropped, f)
			continue
		}
		kept = append(kept, f)
	}
	w.mu.Unlock()
	w.trunk.mu.Unlock()
	for _, f := range dropped {
		f.charge.refund()
	}
	w.releaseFrames(dropped)
	for _, stream := range fail {
		w.trunk.killStream(stream, true)
	}
	return kept
}

// revalidateChunk drops frames from a packed chunk whose
// incarnation was replaced while the chunk waited, and
// ASSOCIATE replies that waited past the queue-age bound,
// keeping the surviving frames' identities and charges in
// order. A pending data batch can sit behind the actor feed
// gate while its sid is reused or a reply in it ages out;
// without the identities carried in the chunk, the stale
// DATA/FIN would be emitted into the new stream, and
// without the age check the reply would emit stale with
// its destination refreshed long after queueing. A parked
// chunk's dropped frames release their parked references
// and refund their charges; survivors keep theirs.
func (w *muxWriter) revalidateChunk(chunk muxCtrlChunk) muxCtrlChunk {
	frames, rest, ok := splitMuxFrames(chunk.data)
	if !ok || len(rest) > 0 {
		return chunk
	}
	// First pass only marks dropped frames: rebuilding the
	// chunk unconditionally copies a whole writer batch (up
	// to 64 KiB) on every revalidation, and a pending batch
	// is revalidated on every writer loop while it waits.
	var staleAt []bool
	var fail []*muxStream
	now := time.Now()
	w.trunk.mu.Lock()
	w.mu.Lock()
	for i, f := range frames {
		var id essentialIdentity
		if i < len(chunk.ids) {
			id = chunk.ids[i]
		}
		if stale, kill := w.trunk.ctrlStaleLocked(f, id); stale {
			statInc("mux_data_stale_drop")
			if staleAt == nil {
				staleAt = make([]bool, len(frames))
			}
			staleAt[i] = true
			if kill != nil {
				fail = append(fail, kill)
			}
			continue
		}
		if chunk.chargeAt(i).aged(now) {
			statInc("assoc_queue_age_drop")
			if staleAt == nil {
				staleAt = make([]bool, len(frames))
			}
			staleAt[i] = true
		}
	}
	w.mu.Unlock()
	w.trunk.mu.Unlock()
	for _, stream := range fail {
		w.trunk.killStream(stream, true)
	}
	if staleAt == nil {
		return chunk
	}
	var kept []byte
	var keptIDs []essentialIdentity
	var keptCharges []*natCharge
	droppedWin, droppedWinCredit := 0, int64(0)
	for i, f := range frames {
		var id essentialIdentity
		if i < len(chunk.ids) {
			id = chunk.ids[i]
		}
		if staleAt[i] {
			chunk.chargeAt(i).refund()
			if chunk.parked && len(f) >= 8 {
				w.releaseParkedGen(binary.BigEndian.Uint32(f[0:4]), id.gen)
			}
			if len(f) >= 12 && f[4] == muxWIN &&
				droppedWin < chunk.winGathered {
				droppedWin++
				droppedWinCredit += int64(
					binary.BigEndian.Uint32(f[8:12]))
			}
			continue
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f)))
		kept = append(kept, lb[:]...)
		kept = append(kept, f...)
		keptIDs = append(keptIDs, id)
		keptCharges = append(keptCharges, chunk.chargeAt(i))
	}
	w.releaseWinGathered(droppedWin, droppedWinCredit)
	return muxCtrlChunk{
		data: kept, ids: keptIDs, parked: chunk.parked,
		winGathered: chunk.winGathered - droppedWin,
		winGatheredCredit: chunk.winGatheredCredit -
			droppedWinCredit,
		onSent:  chunk.onSent,
		charges: keptCharges,
	}
}

func (w *muxWriter) run() {
	buf := getBuf()
	defer putBuf(buf)
	// UDP mux data batch waiting for the actor's feed gate. While
	// it waits, the writer keeps gathering control frames so WIN
	// and stream-state frames are not parked behind bulk data.
	// The batch carries each frame's incarnation identity and is
	// revalidated before every hand-off attempt: a sid reused
	// while the batch waited must not receive the old stream's
	// DATA or FIN.
	var pendingData *muxCtrlChunk
	defer func() {
		if pendingData != nil {
			// Custody never transferred: end the
			// gathered count, release the parked
			// references, refund reply charges,
			// and fire completion callbacks so no
			// holder state leaks with the writer.
			w.releaseWinGathered(pendingData.winGathered,
				pendingData.winGatheredCredit)
			w.releaseChunkParked(*pendingData)
			pendingData.refundCharges()
			for _, cb := range pendingData.onSent {
				cb()
			}
		}
	}()
	var lastCtrlGather time.Time
	for {
		if pendingData != nil {
			kept := w.revalidateChunk(*pendingData)
			if len(kept.data) == 0 {
				pendingData = nil
				w.releaseWinGathered(kept.winGathered,
					kept.winGatheredCredit)
				for _, cb := range kept.onSent {
					cb()
				}
			} else {
				pendingData = &kept
			}
		}
		var frames []outItem
		if pendingData != nil {
			// Space control gathers while data is pending:
			// each gather is half a batch (~25ms of rate) and
			// control packets are pacing-exempt, so gathering
			// back-to-back lets a control flood consume the
			// wire and the pending batch never clocks out.
			// One gather per batch interval bounds control to
			// about half the estimated rate; the pending
			// batch is offered to the actor throughout.
			// Essential stream state bypasses the spacing:
			// RST/SYNFAIL/SYNACK waiting out 50ms behind
			// pending data, gather after gather, starves
			// stream teardown/setup while WIN/PONG floods
			// are what spacing exists to bound.
			if w.hasEssentialCtrl() {
				frames = w.gatherCtrlMode(true)
			} else if wait := 50*time.Millisecond - time.Since(lastCtrlGather); wait > 0 && !lastCtrlGather.IsZero() {
				select {
				case w.trunk.udpOut <- *pendingData:
					pendingData = nil
					continue
				case <-w.trunk.dead:
					return
				case <-time.After(wait):
				}
			}
			if frames == nil {
				frames = w.gatherCtrl()
				if len(frames) > 0 {
					lastCtrlGather = time.Now()
				}
			}
		} else {
			frames = w.gather()
		}
		if len(frames) == 0 {
			if pendingData != nil {
				select {
				case w.trunk.udpOut <- *pendingData:
					pendingData = nil
					continue
				case <-w.wake:
					continue
				case <-w.trunk.dead:
					return
				case <-time.After(5 * time.Millisecond):
					continue
				}
			}
			if w.trunk.draining.Load() && w.trunk.pumpsDone.Load() {
				if w.trunk.drained != nil {
					w.trunk.drainOnce.Do(func() { close(w.trunk.drained) })
				}
				return
			}
			select {
			case <-w.wake:
				continue
			case <-w.trunk.dead:
				return
			}
		}
		// Gathered frames hold a parked reference per
		// frame, noted at gather time under w.mu, until
		// the batch is written, handed to the actor as a
		// parked chunk, or dropped as stale.
		if w.trunk.udpOut != nil {
			frames = w.revalidateFrames(frames)
			if len(frames) == 0 {
				continue
			}
			// UDP mux: u16 length-prefixed frames. Control frames
			// (SYNACK/SYNFAIL/WIN/PING/PONG/RST) go to the actor's
			// udpMuxCtrl lane; DATA/FIN/UDPDG ride the reliable
			// byte stream, where the actor applies backpressure
			// by not receiving while its send buffer is full.
			var ctrlChunk, dataChunk []byte
			var ctrlIDs, dataIDs []essentialIdentity
			var ctrlCharges, dataCharges []*natCharge
			var ctrlOnSent, dataOnSent []func()
			ctrlWin, dataWin := 0, 0
			var ctrlWinCredit, dataWinCredit int64
			for _, f := range frames {
				var lb [2]byte
				binary.BigEndian.PutUint16(lb[:], uint16(len(f.frame)))
				id := essentialIdentity{
					stream: f.stream, pending: f.pending, queue: f.queue, gen: f.gen,
				}
				if w.trunk.udpCtrlOut != nil && isMuxCtrlFrame(f.frame) {
					ctrlChunk = append(ctrlChunk, lb[:]...)
					ctrlChunk = append(ctrlChunk, f.frame...)
					ctrlIDs = append(ctrlIDs, id)
					ctrlCharges = append(ctrlCharges, f.charge)
					if f.winGathered {
						ctrlWin++
						ctrlWinCredit += int64(f.winCredit)
					}
					if f.onSent != nil {
						ctrlOnSent = append(ctrlOnSent, f.onSent)
					}
				} else {
					dataChunk = append(dataChunk, lb[:]...)
					dataChunk = append(dataChunk, f.frame...)
					dataIDs = append(dataIDs, id)
					dataCharges = append(dataCharges, f.charge)
					if f.winGathered {
						dataWin++
						dataWinCredit += int64(f.winCredit)
					}
					if f.onSent != nil {
						dataOnSent = append(dataOnSent, f.onSent)
					}
				}
			}
			if len(ctrlChunk) > 0 {
				select {
				case w.trunk.udpCtrlOut <- muxCtrlChunk{
					data: ctrlChunk, ids: ctrlIDs, parked: true,
					winGathered:       ctrlWin,
					winGatheredCredit: ctrlWinCredit,
					onSent:            ctrlOnSent,
					charges:           ctrlCharges,
				}:
				case <-w.trunk.dead:
					w.releaseWinGathered(ctrlWin, ctrlWinCredit)
					w.releaseWinGathered(dataWin, dataWinCredit)
					w.releaseChunkParked(muxCtrlChunk{
						data: ctrlChunk, ids: ctrlIDs,
						parked: true})
					w.releaseChunkParked(muxCtrlChunk{
						data: dataChunk, ids: dataIDs,
						parked: true})
					for _, charge := range ctrlCharges {
						charge.refund()
					}
					for _, charge := range dataCharges {
						charge.refund()
					}
					for _, cb := range ctrlOnSent {
						cb()
					}
					for _, cb := range dataOnSent {
						cb()
					}
					return
				}
			}
			if len(dataChunk) > 0 && pendingData == nil {
				pendingData = &muxCtrlChunk{
					data: dataChunk, ids: dataIDs, parked: true,
					winGathered:       dataWin,
					winGatheredCredit: dataWinCredit,
					onSent:            dataOnSent,
					charges:           dataCharges,
				}
			} else if len(dataChunk) > 0 {
				// A data batch gathered while one is
				// already pending merges behind it in
				// order, with its identities, gathered
				// count, parked references, charges,
				// and callbacks. Dropping it lost
				// DATA/FIN frames and their
				// completion state.
				pendingData.data = append(
					pendingData.data, dataChunk...)
				pendingData.ids = append(
					pendingData.ids, dataIDs...)
				pendingData.charges = append(
					pendingData.charges, dataCharges...)
				pendingData.winGathered += dataWin
				pendingData.winGatheredCredit += dataWinCredit
				pendingData.onSent = append(
					pendingData.onSent, dataOnSent...)
			}
			if pendingData != nil {
				select {
				case w.trunk.udpOut <- *pendingData:
					pendingData = nil
				case <-w.trunk.dead:
					return
				default:
					// Feed gate closed: keep the batch pending
					// and loop back to gather control.
				}
			}
			continue
		}
		frames = w.revalidateFrames(frames)
		if len(frames) == 0 {
			continue
		}
		*buf = (*buf)[:0]
		recordAt := make([]int, len(frames))
		recordWritten := make([]bool, len(frames))
		for i, f := range frames {
			recordAt[i] = len(*buf)
			*buf, recordWritten[i] = w.rec.appendRecordOK(
				*buf, recData, f.frame)
		}
		if w.rec.exhausted {
			for _, f := range frames {
				f.charge.refund()
			}
			w.releaseFrames(frames)
			w.trunk.kill()
			return
		}
		w.trunk.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if n, err := w.trunk.conn.Write(*buf); err != nil {
			// A partial write already put the
			// leading records on the wire:
			// refunding their charges too leaks
			// the bucket for datagrams that went
			// out. Records written whole commit
			// with their destination refresh; the
			// record the write stopped inside
			// settles without refreshing, because
			// the peer never received it whole;
			// records past it refund.
			for i, f := range frames {
				end := len(*buf)
				if i+1 < len(frames) {
					end = recordAt[i+1]
				}
				switch {
				case !recordWritten[i]:
					// Omitted record: it never
					// reached the wire, so its
					// charge refunds and no
					// completion fires.
					f.charge.refund()
				case end <= n:
					f.charge.commit()
				case recordAt[i] < n:
					f.charge.commitIncomplete()
				default:
					f.charge.refund()
				}
			}
			w.releaseFrames(frames)
			w.trunk.kill()
			return
		}
		// Reply charges commit at the wire write:
		// gather and queueing settled nothing, and a
		// failed write above refunded instead. An
		// omitted record refunds and fires no
		// completion: it never reached the wire.
		for i, f := range frames {
			if recordWritten[i] {
				f.charge.commit()
			} else {
				f.charge.refund()
			}
		}
		w.releaseFrames(frames)
		w.trunk.bufTuner.observe(w.trunk.conn, len(*buf), true)
		for i, f := range frames {
			if recordWritten[i] && f.onSent != nil {
				f.onSent()
			}
		}
	}
}

type muxStream struct {
	id           uint32
	trunk        *muxTrunk
	target       net.Conn
	inQ          *inboundQueue
	outQ         *outQueue
	cred         *credit
	dead         chan struct{}
	once         sync.Once
	lastActivity atomic.Int64
	gen          uint64 // incarnation generation, from the pending

	mu         sync.Mutex
	sendFIN    bool
	recvFIN    bool
	closed     bool // set under mu before reservation release
	winCounted bool // targetWin charged to admission budgets
	targetWin  int64
	// winCeil is the acceptance ceiling for inbound
	// DATA: queued bytes plus credit already granted
	// to the sender and not yet earned back. Decay
	// shrinks targetWin, the window charged to the
	// admission budgets, toward its target
	// immediately by the unused part of the window,
	// while winCeil keeps accepting data sent
	// against credit granted before the shrink;
	// withholding earned credit and the decay clock
	// then lower winCeil toward targetWin, so a
	// trickle or idle sender's unused credit expires
	// over time instead of holding the ceiling at
	// the consumption rate. Zero means targetWin
	// (streams built without it).
	winCeil int64
	// creditGranted is cumulative inbound credit
	// promised to the sender, initial window plus
	// every WIN grant sent; creditPopped is
	// cumulative bytes the pump took from the
	// inbound queue. Outstanding promised credit
	// is granted minus popped minus queued, and
	// data inside it is parked even where ceiling
	// decay has lowered the queue cap below it:
	// decay revokes future credit, it cannot
	// un-promise credit already sent, and
	// resetting an honest sender for using it
	// breaks the stream the promise was made to.
	// Parked bytes stay bounded by that promised
	// amount and by the queued budgets push
	// charges.
	creditGranted int64
	creditPopped  int64
	// ceilPromised is the sender window actually
	// granted: the initial window plus growth credit,
	// less credit withheld on grants and less what
	// the decay clock retires. Admission budgets
	// charge the larger of targetWin and
	// ceilPromised until withholding or the decay
	// clock retires the promise: shrinking targetWin
	// alone must not free budget for other streams to
	// promise against, or the sum of parkable windows
	// passes the queued caps and an honest burst
	// inside granted credit is refused at the cap.
	ceilPromised int64
	// chargedWin is the inbound amount currently
	// charged to the admission budgets for this
	// stream, mirroring the reservation token.
	chargedWin    int64
	outReserved   int64 // outbound queue space charged to budgets
	reservation   *admissionReservation
	grantPending  int64
	receivedSince int64
	// decayTarget is the window a trickle/admission-pressure
	// decay is shrinking toward by withholding earned credit
	// and by the decay clock; zero means no decay in
	// progress. It persists across grants so every trickle
	// consumption frees reservation, not only the first
	// chunk of each assessment second. decayCeilAt is when
	// the ceiling clock last applied (or anchored) for the
	// standing target.
	decayTarget int64
	decayCeilAt time.Time
	// decayStale marks a decay target set before an
	// idle gap: the rate that shaped it describes
	// the period before the gap, so the first
	// assessment after resumed traffic may raise or
	// clear it on sustained rate instead of only
	// ever moving it down. A target admission
	// pressure sets while the stream is active is
	// never stale and keeps moving only down.
	decayStale bool
	// recvRate is the received rate measured over the
	// last decay assessment interval, bytes per second.
	// It distinguishes a bulk sender on a long path,
	// whose window looks oversized against its rate
	// only because the socket buffer caps that rate,
	// from a trickle sender holding the same window.
	recvRate float64
	// decayCarry is the scaled fractional remainder
	// owed by decay withholding across grants, in
	// thousandths of a byte: rounding each grant on
	// its own withholds nothing from a one-byte
	// grant at a half share, so a bulk sender in
	// tiny frames re-granted every byte and decay
	// never progressed.
	decayCarry   int64
	lastAutotune time.Time
	lastOutGrow  time.Time
	grantTimer   *time.Timer
}

func (s *muxStream) touch() {
	s.lastActivity.Store(time.Now().UnixNano())
}

// muxPending is a SYN whose dial has not resolved. Its state transitions
// exactly once, under trunk.mu: pending -> transferred (stream published,
// accounting ownership moves to the stream) or pending -> dropped
// (queue drained, globalStreams refunded here). A drop request that
// arrives after transfer kills the live stream instead of being lost.
type muxPending struct {
	id        uint32
	inQ       *inboundQueue
	dead      chan struct{}
	state     int // 0 pending, 1 transferred, 2 dropped; guarded by trunk.mu
	stream    *muxStream
	winCredit int64 // WIN credit received before publication; trunk.mu
	// clientWin is the client's advertised initial
	// receive window, clamped at SYN parse; it seeds
	// the stream's sending credit at publication.
	clientWin int64
	// Admission reservation held from SYN until transfer to
	// the stream or release on drop. Pre-SYNACK parked data
	// is bounded by winReserved, so pending streams cannot
	// promise queue memory outside the budgets.
	winReserved int64
	outReserved int64
	reservation *admissionReservation
	gen         uint64 // incarnation generation, assigned at SYN
	// unboundDead marks an identity token for an unbound
	// essential frame that an incarnation has superseded.
	// Guarded by the writer mutex. The mark lives on the
	// token the frame itself holds, so eviction of the
	// bounded tombstone set cannot resurrect the frame
	// against a later incarnation.
	unboundDead bool
}

const (
	pendingOpen = iota
	pendingTransferred
	pendingDropped
)

// muxTrunk is the stream demultiplexer shared by TCP mux (conn/br set)
// and UDP mux (udpOut set; frames ride the reliable-UDP byte stream,
// each prefixed with a u16 length). Exactly one transport is set.
type muxTrunk struct {
	conn              net.Conn
	br                *bufio.Reader
	sk                *sessionKeys
	writer            *muxWriter
	clientIP          netip.Addr
	helloTime         time.Time
	handshakeDeadline time.Time
	releaseNonce      func()
	releaseUnauth     func()
	nat               *natTable

	// UDP mux only: framed outbound bytes for the session actor, a
	// callback that closes the owning session, and the SYN dial gate
	// (FS proof or valid-ticket early acceptance). Nil on TCP, where
	// the record layer itself is the FS proof.
	udpOut     chan muxCtrlChunk
	udpCtrlOut chan muxCtrlChunk
	onKill     func()
	dialGate   func() bool
	// rateHint is the session's estimated bottleneck rate (bytes/s),
	// published by the actor so the writer can size batches to a
	// slice of the rate instead of queueing a fixed large batch
	// ahead of interactive streams on a slow link.
	rateHint atomic.Int64
	bufTuner trunkBufTuner
	queued   atomic.Int64 // this trunk's share of globalQueued
	// grantedWin is this trunk's inbound admission reservation:
	// pending minimums plus live streams' target windows,
	// credit promised whether or not bytes have arrived.
	// outReserved is the matching outbound queue reservation.
	grantedWin  atomic.Int64
	outReserved atomic.Int64
	// reservationCount is live token demand on this trunk,
	// for fair-share admission across sequential streams.
	reservationCount atomic.Int64
	// ipQueued is the shared per-address queued counter, guarded
	// by clientIPMu together with clientIP and ipQueuedReleased.
	// ipEntry is the same address's admission reservation entry.
	ipQueued    *atomic.Int64
	ipQueuedPtr atomic.Pointer[atomic.Int64]
	ipEntry     *ipQueuedEntry
	// retiredIPEntry keeps release accounting reachable after
	// kill clears ipEntry; ipAccountingClosed (admissionMu)
	// stops new charges landing on a dead trunk.
	retiredIPEntry     *ipQueuedEntry
	ipAccountingClosed bool
	ipQueuedReleased   bool
	lastReclaim        atomic.Int64
	lastIdleReclaim    atomic.Int64
	reclaimCursor      atomic.Uint64
	// Idle and fair reclaim passes rotate independently.
	// One shared cursor advanced by each pass in turn locks
	// each pass type onto the same segment whenever the two
	// advances sum to the stream count: the idle pass always
	// rescans one half and the fair pass the other, so half
	// the streams are never examined by the pass that could
	// reclaim them.
	reclaimCursorIdle atomic.Uint64
	reclaimCursorFair atomic.Uint64

	mu              sync.Mutex
	streams         map[uint32]*muxStream
	pending         map[uint32]*muxPending
	deadFlag        bool
	rstWinStart     time.Time
	rstWinCount     int
	synfailWinStart time.Time
	synfailWinCount int

	// Empty-DATA flood accounting, touched only by the frame reader
	// (TCP trunk goroutine or UDP session actor).
	emptyWinStart time.Time
	emptyCount    int

	dead        chan struct{}
	deadOnce    sync.Once
	sessionOnce sync.Once
	clientIPMu  sync.RWMutex
	// Graceful drain (UDP mux client FIN): streams are torn down,
	// the writer flushes already-queued frames, then drained
	// closes so the actor queues the session FIN after that data,
	// never ahead of a writer batch still in flight.
	draining  atomic.Bool
	drainOnce sync.Once
	drained   chan struct{}
	pumpWG    sync.WaitGroup
	pumpsDone atomic.Bool
}

func (t *muxTrunk) getClientIP() netip.Addr {
	t.clientIPMu.RLock()
	defer t.clientIPMu.RUnlock()
	return t.clientIP
}

// transferQueuedIP moves one queue's already-charged bytes
// from its owner's address counter to cur and repoints the
// owner. Caller holds the queue's mutex, which also serializes
// reserve/release for that queue, so no charge can land on the
// old counter after the transfer.
func transferQueuedIP(owner *queuedOwner, queuedBytes int, cur *atomic.Int64) {
	if owner == nil {
		return
	}
	if owner.ip == cur {
		return
	}
	if queuedBytes > 0 {
		if owner.ip != nil {
			owner.ip.Add(-int64(queuedBytes))
		}
		if cur != nil {
			cur.Add(int64(queuedBytes))
		}
	}
	owner.ip = cur
}

// initIPAccounting attaches the per-address queued and
// admission accounting entry for a new trunk.
func (t *muxTrunk) initIPAccounting(ip netip.Addr) {
	t.ipEntry = acquireIPEntry(ip)
	if t.ipEntry != nil {
		t.ipQueued = &t.ipEntry.bytes
		t.ipQueuedPtr.Store(t.ipQueued)
		admissionMu.Lock()
		if t.ipEntry.trunks == nil {
			t.ipEntry.trunks = map[*muxTrunk]struct{}{}
		}
		t.ipEntry.trunks[t] = struct{}{}
		admissionMu.Unlock()
	}
}

// setClientIP moves the trunk to a new client address,
// transferring queued bytes and admission reservations. The
// whole transfer runs under admissionMu: the reservation
// snapshot, destination cap check, counter move, entry swap,
// and per-queue charge transfer are one atomic step with
// respect to reserve/release, so a concurrent top-up or
// teardown cannot be charged to the old address, lost between
// snapshot and move, or concentrated past the destination
// cap. It reports false, moving nothing (the acquired
// destination reference is rolled back), when the destination
// cannot take this trunk within its budgets.
func (t *muxTrunk) setClientIP(ip netip.Addr) bool {
	t.clientIPMu.Lock()
	old := t.clientIP
	if t.ipQueuedReleased || old == ip {
		// After kill released the counter, a late migration
		// must not acquire a new one nobody will release.
		t.clientIP = ip
		t.clientIPMu.Unlock()
		return true
	}
	newEntry := acquireIPEntry(ip)
	admissionMu.Lock()
	// Freeze the stream/pending set and every queue charge:
	// trunk.mu stops creation/publication mid-transfer, and
	// holding each queue mutex stops reserve/release for that
	// queue, so the queued-byte snapshot and the transfer
	// describe the same bytes.
	t.mu.Lock()
	type queueRef struct {
		owner  *queuedOwner
		bytes  *int
		lock   func()
		unlock func()
	}
	var queues []queueRef
	for _, s := range t.streams {
		queues = append(queues,
			queueRef{s.inQ.owner, &s.inQ.bytes, s.inQ.mu.Lock, s.inQ.mu.Unlock},
			queueRef{s.outQ.owner, &s.outQ.bytes, s.outQ.mu.Lock, s.outQ.mu.Unlock})
	}
	for _, p := range t.pending {
		queues = append(queues,
			queueRef{p.inQ.owner, &p.inQ.bytes, p.inQ.mu.Lock, p.inQ.mu.Unlock})
	}
	for _, q := range queues {
		q.lock()
	}
	winRes := t.grantedWin.Load()
	outRes := t.outReserved.Load()
	active := t.reservationCount.Load()
	var queuedBytes int64
	for _, q := range queues {
		if q.owner != nil && q.owner.ip != nil &&
			(newEntry == nil || q.owner.ip != &newEntry.bytes) {
			queuedBytes += int64(*q.bytes)
		}
	}
	if newEntry != nil && newEntry != t.ipEntry &&
		(newEntry.winReserved+winRes > ipWinBudget ||
			newEntry.outReserved+outRes > ipOutBudget ||
			newEntry.bytes.Load()+queuedBytes > perIPQueuedCap) {
		for _, q := range queues {
			q.unlock()
		}
		t.mu.Unlock()
		admissionMu.Unlock()
		releaseIPQueued(ip)
		t.clientIPMu.Unlock()
		statInc("udp_migration_cap_drop")
		return false
	}
	oldEntry := t.ipEntry
	if oldEntry != nil && oldEntry != newEntry {
		oldEntry.winReserved -= winRes
		if oldEntry.winReserved < 0 {
			oldEntry.winReserved = 0
		}
		oldEntry.outReserved -= outRes
		if oldEntry.outReserved < 0 {
			oldEntry.outReserved = 0
		}
		oldEntry.activeReservations -= active
		if oldEntry.activeReservations < 0 {
			oldEntry.activeReservations = 0
		}
	}
	if newEntry != nil && newEntry != oldEntry {
		newEntry.winReserved += winRes
		newEntry.outReserved += outRes
		newEntry.activeReservations += active
	}
	if oldEntry != nil && oldEntry != newEntry {
		delete(oldEntry.trunks, t)
	}
	if newEntry != nil {
		if newEntry.trunks == nil {
			newEntry.trunks = map[*muxTrunk]struct{}{}
		}
		newEntry.trunks[t] = struct{}{}
	}
	// Swap the entry under admissionMu so a concurrent
	// reserveAdmission charges exactly one address.
	t.ipEntry = newEntry
	t.clientIP = ip
	var cur *atomic.Int64
	if newEntry != nil {
		cur = &newEntry.bytes
	}
	t.ipQueued = cur
	t.ipQueuedPtr.Store(cur)
	// The charge follows the streams: queues created before
	// migration captured the old address counter, so their
	// existing bytes and every later reserve/release kept
	// charging the old address, evading the new address's cap
	// for the life of those streams.
	for _, q := range queues {
		transferQueuedIP(q.owner, *q.bytes, cur)
	}
	for _, q := range queues {
		q.unlock()
	}
	t.mu.Unlock()
	admissionMu.Unlock()
	if oldEntry != nil {
		releaseIPQueued(old)
	}
	t.clientIPMu.Unlock()
	return true
}

// releaseIPQueuedRef drops this trunk's per-address queued
// counter reference exactly once, under the same locks
// migration uses, so the entry swap and the release cannot
// interleave into a leaked or double-released reference.
func (t *muxTrunk) releaseIPQueuedRef() {
	t.clientIPMu.Lock()
	if t.ipQueuedReleased {
		t.clientIPMu.Unlock()
		return
	}
	t.ipQueuedReleased = true
	old := t.clientIP
	hadEntry := t.ipEntry != nil
	admissionMu.Lock()
	t.retiredIPEntry = t.ipEntry
	if t.ipEntry != nil {
		delete(t.ipEntry.trunks, t)
	}
	t.ipEntry = nil
	t.ipAccountingClosed = true
	t.ipQueued = nil
	t.ipQueuedPtr.Store(nil)
	delete(admissionTrunks, t)
	admissionMu.Unlock()
	t.clientIPMu.Unlock()
	if hadEntry {
		releaseIPQueued(old)
	}
}

// owner is the queued-accounting identity for new stream queues.
func (t *muxTrunk) owner() *queuedOwner {
	return &queuedOwner{trunk: &t.queued, ip: t.ipQueuedPtr.Load()}
}

func (t *muxTrunk) kill() { t.killInternal(false) }

// killSession additionally closes the owning UDP session. A plain kill
// leaves the session alive so it can drain queued bytes and FIN after
// a graceful client half-close.
func (t *muxTrunk) killSession() { t.killInternal(true) }

// beginDrain starts graceful UDP-mux shutdown after client FIN:
// pending SYNs drop, NAT closes, target conns close so pumps enqueue
// their FIN frames and exit, and the writer flushes every queued
// frame before signalling drained. Streams stay registered (their
// outQueues are the data being drained); the actor kills the trunk
// once drained closes, then queues the session FIN behind the data.
func (t *muxTrunk) beginDrain() {
	if t.draining.Swap(true) {
		return
	}
	t.mu.Lock()
	streams := make([]*muxStream, 0, len(t.streams))
	for _, s := range t.streams {
		streams = append(streams, s)
	}
	pend := make([]*muxPending, 0, len(t.pending))
	for _, p := range t.pending {
		pend = append(pend, p)
	}
	t.mu.Unlock()
	for _, p := range pend {
		t.dropPending(p, false)
	}
	if t.nat != nil {
		t.nat.close()
	}
	for _, s := range streams {
		s.inQ.drain()
		if s.target != nil {
			s.target.Close()
		}
	}
	t.writer.signal()
	// Drained only after pumps have enqueued their FIN frames (or a
	// bounded wait for a pump stuck on credit the half-closed peer
	// will never grant).
	go func() {
		done := make(chan struct{})
		go func() {
			t.pumpWG.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		t.pumpsDone.Store(true)
		t.writer.signal()
	}()
}

func (t *muxTrunk) killInternal(closeSession bool) {
	t.deadOnce.Do(func() {
		t.mu.Lock()
		t.deadFlag = true
		streams := make([]*muxStream, 0, len(t.streams))
		for _, s := range t.streams {
			streams = append(streams, s)
		}
		pend := make([]*muxPending, 0, len(t.pending))
		for _, p := range t.pending {
			pend = append(pend, p)
		}
		t.streams = map[uint32]*muxStream{}
		t.pending = map[uint32]*muxPending{}
		t.mu.Unlock()
		close(t.dead)
		if t.conn != nil {
			t.conn.Close()
		}
		t.writer.close()
		for _, s := range streams {
			t.killStream(s, false)
		}
		for _, p := range pend {
			t.dropPending(p, false)
		}
		if t.nat != nil {
			t.nat.close()
		}
		t.releaseIPQueuedRef()
		if t.conn != nil {
			// FS keys are retired with the TCP trunk. On UDP the
			// session owns the keys and retires them at close, so
			// ACK/FIN sealing still works while it drains.
			t.sk.c2s.zeroize()
			t.sk.s2c.zeroize()
		}
		statInc("mux_trunk_dead")
	})
	// onKill closes the owning session, which calls back into
	// mux.kill. It must run outside deadOnce: nested inside, the
	// callback's kill would block on the in-progress Once forever,
	// leaking the session, its counts, and its keys. A separate
	// Once keeps the callback exactly-once even when a plain kill
	// raced ahead of killSession.
	if closeSession && t.onKill != nil {
		t.sessionOnce.Do(t.onKill)
	}
}

func (t *muxTrunk) killStream(s *muxStream, sendRST bool) {
	t.mu.Lock()
	if t.streams[s.id] == s {
		delete(t.streams, s.id)
	}
	t.mu.Unlock()
	s.once.Do(func() {
		close(s.dead)
		s.mu.Lock()
		// Closed first, under the same mutex maybeGrant and
		// reclaim hold while they reserve/shrink: either they
		// finish before this and the token release below
		// returns their amounts, or they see closed and
		// reserve nothing. No growth can land after the
		// release snapshot and leak.
		s.closed = true
		if s.grantTimer != nil {
			s.grantTimer.Stop()
			s.grantTimer = nil
		}
		s.grantPending = 0
		s.decayTarget = 0
		s.recvRate = 0
		win := s.chargedWin
		if win == 0 {
			win = s.targetWin
			if s.ceilPromised > win {
				win = s.ceilPromised
			}
		}
		out := s.outReserved
		counted := s.winCounted
		reservation := s.reservation
		s.mu.Unlock()
		if reservation != nil {
			reservation.release()
		} else if counted {
			t.releaseAdmission(win, out)
		}
		s.inQ.drain()
		t.writer.unregister(s.id, s.outQ)
		s.outQ.drain()
		if s.target != nil {
			s.target.Close()
			globalTargets.Add(-1)
		}
		globalStreams.Add(-1)
		if sendRST {
			t.writer.enqueueControlFor(muxEncode(s.id, muxRST, 0, nil), false, s, nil)
		}
	})
}

// dropPending terminates a pending SYN. If the dial already transferred
// it to a live stream, the stream is killed instead; accounting is
// refunded exactly once on exactly one of the two paths.
func (t *muxTrunk) dropPending(p *muxPending, sendRST bool) {
	t.mu.Lock()
	if t.pending[p.id] == p {
		delete(t.pending, p.id)
	}
	switch p.state {
	case pendingTransferred:
		s := p.stream
		t.mu.Unlock()
		if s != nil {
			t.killStream(s, sendRST)
		}
		return
	case pendingDropped:
		t.mu.Unlock()
		return
	}
	p.state = pendingDropped
	winRes, outRes := p.winReserved, p.outReserved
	reservation := p.reservation
	p.winReserved, p.outReserved = 0, 0
	t.mu.Unlock()
	close(p.dead)
	p.inQ.drain()
	if reservation != nil {
		reservation.release()
	} else {
		t.releaseAdmission(winRes, outRes)
	}
	globalStreams.Add(-1)
	if sendRST && t.rstAllowed() {
		t.writer.enqueueControlFor(muxEncode(p.id, muxRST, 0, nil), false, nil, p)
	}
	// No longer live once its terminal frame is parked in
	// the writer queues, where the parked-frame eviction
	// guard takes over from the live guard.
	t.writer.noteIncarnationEnd(p.id, p.gen)
}

func (t *muxTrunk) rstAllowed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if now.Sub(t.rstWinStart) > time.Second {
		t.rstWinStart = now
		t.rstWinCount = 0
	}
	t.rstWinCount++
	return t.rstWinCount <= 100
}

func (t *muxTrunk) sendRST(sid uint32) {
	if t.rstAllowed() {
		t.writer.enqueueControl(muxEncode(sid, muxRST, 0, nil), false)
	}
}

// sendSYNFAIL rate-bounds SYNFAIL like RST: a SYN flood that
// fails admission must not fill the essential lane with one
// pacing-exempt frame per attempt. Excess attempts fail by
// client timeout, which is the same honest outcome slower.
func (t *muxTrunk) sendSYNFAIL(sid uint32, status byte, pending *muxPending) {
	t.mu.Lock()
	now := time.Now()
	if now.Sub(t.synfailWinStart) > time.Second {
		t.synfailWinStart = now
		t.synfailWinCount = 0
	}
	t.synfailWinCount++
	allowed := t.synfailWinCount <= 100
	t.mu.Unlock()
	if !allowed {
		statInc("mux_synfail_rate_drop")
		return
	}
	t.writer.enqueueControlFor(muxEncode(sid, muxSYNFAIL, 0, []byte{status}), false, nil, pending)
}

// ceilLocked is the inbound acceptance ceiling,
// never below the window. Caller holds s.mu.
func (s *muxStream) ceilLocked() int64 {
	if s.winCeil < s.targetWin {
		return s.targetWin
	}
	return s.winCeil
}

// promisedLocked is the parkable sender window: the
// larger of the acceptance ceiling and the granted
// promise standing above it. Decay is judged against
// it, not the ceiling alone, or a promise the clock
// lowered the ceiling below would stand unjudged.
// Caller holds s.mu.
func (s *muxStream) promisedLocked() int64 {
	if s.ceilPromised > s.ceilLocked() {
		return s.ceilPromised
	}
	return s.ceilLocked()
}

// syncChargedWinLocked releases admission budget
// down to the larger of targetWin and ceilPromised:
// budget returns only as the promise itself retires,
// never when the window alone shrinks under it.
// Growth charges explicitly before raising either
// quantity, so this only releases. It returns the
// reservation freed. Caller holds s.mu.
func (s *muxStream) syncChargedWinLocked() int64 {
	if s.chargedWin == 0 {
		s.chargedWin = s.targetWin
		if s.ceilPromised > s.chargedWin {
			s.chargedWin = s.ceilPromised
		}
	}
	want := s.targetWin
	if s.ceilPromised > want {
		want = s.ceilPromised
	}
	if s.chargedWin <= want {
		return 0
	}
	var freed int64
	if s.reservation != nil {
		freed, _ = s.reservation.shrink(want, s.outReserved)
	} else {
		freed = s.chargedWin - want
		s.trunk.releaseAdmission(freed, 0)
	}
	s.chargedWin -= freed
	return freed
}

// shrinkWinLocked lowers the window toward target
// immediately, by at most the unused part of the
// window: queued bytes stay charged, and the
// acceptance ceiling is untouched, so data sent
// against credit granted before the shrink still
// lands. The reservation follows only where the
// granted promise has already retired to the new
// window. It returns the reservation freed. Caller
// holds s.mu.
func (s *muxStream) shrinkWinLocked(target int64) int64 {
	s.inQ.mu.Lock()
	inBytes := int64(s.inQ.bytes)
	s.inQ.mu.Unlock()
	if target < inBytes {
		target = inBytes
	}
	if s.chargedWin == 0 {
		s.chargedWin = s.targetWin
		if s.ceilPromised > s.chargedWin {
			s.chargedWin = s.ceilPromised
		}
	}
	if s.targetWin > target {
		s.winCeil = s.ceilLocked()
		s.targetWin = target
	}
	freed := s.syncChargedWinLocked()
	if freed > 0 {
		statInc("mux_trickle_window_decay")
	}
	return freed
}

// ceilDecayHalving is the time for the acceptance
// ceiling's excess over a decay target to halve on
// the clock. Withholding earned credit alone lowers
// the ceiling at the consumption rate, so a sender
// trickling at a kilobyte a second held a maxed
// ceiling for hours and an idle sender held it
// indefinitely, and a later burst could still queue
// the whole stale window against the trunk cap. The
// clock bounds that incumbency to tens of seconds
// while leaving in-flight data, which lands within a
// round trip of the grant, far inside the first
// halving. The ceiling never drops below queued
// bytes or the charged window.
const ceilDecayHalving = 10 * time.Second

// decayCeilLocked applies the ceiling clock for a
// standing decay target: the excess over the target
// halves every ceilDecayHalving of elapsed time,
// applied on grants and on reclaim sweeps so trickle
// and idle streams decay alike. A stale target waits
// for the assessment on resumed traffic before its
// clock runs against a charged window still standing
// above it. Caller holds s.mu.
func (s *muxStream) decayCeilLocked(now time.Time) {
	if s.decayTarget <= 0 || s.promisedLocked() <= s.decayTarget {
		s.decayCeilAt = time.Time{}
		return
	}
	if s.decayCeilAt.IsZero() {
		s.decayCeilAt = now
		return
	}
	elapsed := now.Sub(s.decayCeilAt)
	if elapsed <= 0 {
		return
	}
	s.inQ.mu.Lock()
	inBytes := int64(s.inQ.bytes)
	s.inQ.mu.Unlock()
	floor := s.decayTarget
	if inBytes > floor {
		floor = inBytes
	}
	if !s.decayStale {
		s.shrinkWinLocked(floor)
	}
	if s.targetWin > floor {
		floor = s.targetWin
	}
	ceil := s.ceilLocked()
	promised := s.promisedLocked()
	if promised <= floor {
		s.decayCeilAt = now
		return
	}
	// The clock retires the granted promise with the
	// ceiling, by the same halving of each excess
	// over the floor, and the reservation follows
	// the retired part: budget freed here is budget
	// no sender can still park against.
	decay := math.Exp2(-elapsed.Seconds() /
		ceilDecayHalving.Seconds())
	newCeil := ceil
	if ceil > floor {
		newCeil = floor + int64(
			float64(ceil-floor)*decay+0.5)
	}
	newPromised := floor + int64(
		float64(promised-floor)*decay+0.5)
	if newCeil >= ceil && newPromised >= promised {
		// Less than a byte of decay stands; the
		// stamp stands with it, so elapsed time
		// accumulates across frequent grants
		// instead of each truncating a byte.
		return
	}
	if newCeil < ceil {
		s.winCeil = newCeil
	}
	if s.ceilPromised > newPromised {
		s.ceilPromised = newPromised
	}
	s.syncChargedWinLocked()
	s.inQ.mu.Lock()
	s.inQ.cap = int(s.ceilLocked())
	s.inQ.mu.Unlock()
	s.decayCeilAt = now
}

// decayShareMilli is the share of an earned grant
// decay withholds, in thousandths: the whole grant at
// trickle rates, half at bulk rates, smooth between
// 8KiB/s and 64KiB/s. A fixed threshold between full
// and half withholding made a sender just under it
// decay twice as fast as one just over it for no path
// reason. A stale target withholds half: the rate is
// unknown, not trickle-proven.
func decayShareMilli(rate float64, stale bool) int64 {
	if stale || rate >= 64<<10 {
		return 500
	}
	if rate <= 8<<10 {
		return 1000
	}
	x := (rate - (8 << 10)) / (56 << 10)
	return 1000 - int64(500*x*x*(3-2*x))
}

func (s *muxStream) maybeGrant(force bool) {
	select {
	case <-s.dead:
		return
	default:
	}
	s.mu.Lock()
	if s.closed || s.grantPending == 0 {
		s.mu.Unlock()
		return
	}
	if !force && s.grantPending < 64<<10 {
		if s.grantTimer == nil {
			s.grantTimer = time.AfterFunc(5*time.Millisecond, func() {
				s.mu.Lock()
				s.grantTimer = nil
				s.mu.Unlock()
				s.maybeGrant(true)
			})
		}
		s.mu.Unlock()
		return
	}
	if s.recvFIN {
		// The sender is done: decay exists to bound a
		// live sender's reservation, and withholding
		// credit from a closing stream only delays
		// its teardown accounting.
		s.decayTarget = 0
	}
	// Trickle decay: a large autotuned window whose sender
	// uses only a small slice per second must not keep its
	// whole reservation forever merely by staying active.
	// The assessment sets a persistent decay target (half
	// the window, or the fair share under current demand,
	// whichever is lower) and the charged window shrinks
	// toward it immediately by its unused part, so the
	// reservation returns at once instead of at the
	// trickle rate. Credit already granted stays usable
	// through the acceptance ceiling, which withholding
	// earned credit lowers toward the charged window:
	// assessing and withholding only on the first chunk
	// of each second freed at most one chunk per second
	// while the rest of the trickle was re-granted, so a
	// lone 14MiB window effectively never decayed and
	// the stream past the headroom was refused
	// indefinitely.
	//
	// growthProof snapshots the assessed byte count for
	// the autotune growth check below when this grant's
	// assessment starts no decay. The assessment resets
	// the counters on every branch, so the snapshot is
	// the only same-grant growth evidence, and it dies
	// with this call: growth blocked here (fair cap,
	// queue, maximum window) cannot re-read the same
	// bytes as fresh activity on the next assessment.
	var growthProof int64
	growthDue := false
	if elapsed := time.Since(s.lastAutotune); elapsed > idleReclaimAfter {
		// No grant for an idle interval: the counters
		// describe the period before the gap, not a
		// trickle second, so assessing decay on the
		// first grant after it withholds credit from
		// a restarting sender on stale evidence.
		// Restart the assessment window; a decay
		// already running keeps withholding below,
		// at most half until assessed, and idle
		// reclaim bounds the reservation while the
		// stream sits quiet. Its target is marked
		// stale: shaped by the pre-gap rate, the
		// first assessment on resumed traffic may
		// raise or clear it on sustained rate
		// instead of halving grants toward it long
		// after bulk resumed.
		s.receivedSince = 0
		s.recvRate = 0
		s.lastAutotune = time.Now()
		if s.decayTarget > 0 {
			s.decayStale = true
		}
		// Fair-share excess is current demand, not
		// stale rate evidence: a stream bursting
		// under a second and idling past the gap
		// never reached an assessment, and its
		// autotuned window held incumbency over
		// new streams indefinitely. Record the
		// fair target stale, so withholding on
		// resume is at most half until sustained
		// rate judges it.
		if fairCap := s.trunk.fairWindowCap(0); s.promisedLocked() > fairCap &&
			(s.decayTarget == 0 || fairCap < s.decayTarget) {
			s.decayTarget = fairCap
			s.decayStale = true
		}
	} else if elapsed >= time.Second {
		// The assessment rate is received bytes over
		// the actual interval, not the byte count
		// read as a per-second rate: a grant that
		// arrives five seconds after the last
		// assessment otherwise floors the decay
		// target at ten seconds of real rate, and a
		// bulk stream on a long path, whose rate the
		// socket buffer caps near the floor level per
		// RTT, is misread as a trickle against its
		// autotuned window.
		assessed := s.receivedSince
		s.recvRate = float64(assessed) / elapsed.Seconds()
		// Decay, once started, persists until the window
		// reaches its target regardless of activity: a sender
		// using a quarter of an oversized window per second
		// returns promised credit fast, and disarming decay
		// at that activity level let it keep the whole
		// reservation (and block admissions past the
		// headroom) indefinitely. Activity only chooses the
		// target: a trickle decays toward half the window,
		// an active stream toward the fair/headroom cap, and
		// the target only ever moves down while decay runs,
		// so the reservation shrinks monotonically.
		var desired int64
		fairCap := s.trunk.fairWindowCap(0)
		// The assessment judges the promised window,
		// the window the sender actually holds, not
		// the window or ceiling decay may already
		// have shrunk below it.
		ceil := s.promisedLocked()
		switch {
		case ceil > minInitialWin &&
			s.recvRate < float64(ceil)/2:
			desired = ceil / 2
			// The decay floor follows the measured
			// rate: two seconds of received rate,
			// and at least four BDPs at the trunk's
			// proven propagation delay, so an
			// active stream keeps a window far
			// above its BDP instead of halving
			// toward the minimum while it is still
			// filling the path. A trickle's floor
			// is negligible and decay proceeds as
			// before.
			floor := int64(2 * s.recvRate)
			if rtt := s.trunk.bufTuner.minRTTFor(); rtt > 0 {
				if bdp := int64(4 * s.recvRate *
					rtt.Seconds()); bdp > floor {
					floor = bdp
				}
			}
			if desired < floor {
				desired = floor
			}
			if desired > fairCap {
				desired = fairCap
			}
		case ceil > fairCap:
			desired = fairCap
		}
		if (s.decayTarget == 0 || s.decayStale) &&
			int64(2*s.recvRate) >= ceil &&
			ceil <= fairCap {
			// Activity at or above the rate floor
			// for the whole window starts no decay:
			// the window is filling a path, not
			// sitting oversized. A decay already
			// running is not disarmed by activity;
			// its target was set under admission
			// pressure and freeing it is the point.
			// A stale target from before an idle
			// gap is the exception: sustained
			// rate on resumed traffic clears it.
			s.decayTarget = 0
			s.decayCarry = 0
			desired = 0
		}
		if desired > 0 {
			if desired < minInitialWin {
				desired = minInitialWin
			}
			if desired < ceil &&
				(s.decayTarget == 0 ||
					desired < s.decayTarget ||
					s.decayStale) {
				// The target only moves down while
				// decay runs, so the reservation
				// shrinks monotonically toward it.
				// The rate floor above shapes a
				// newly set target; it does not
				// raise one admission pressure
				// already set. A stale target
				// rises to the rate-floored
				// desired value instead.
				s.decayTarget = desired
			} else if s.decayStale &&
				desired >= ceil {
				s.decayTarget = 0
				s.decayCarry = 0
			}
		}
		s.decayStale = false
		if s.decayTarget == 0 {
			// No decay starts or runs: the assessed
			// bytes are this grant's growth proof,
			// due now even though the assessment
			// stamp below restarts the growth
			// interval. Backdating the stamp instead
			// left the byte count standing, and when
			// growth was blocked at the fair cap the
			// next assessment re-read the same bulk
			// bytes over a shortened interval as a
			// fresh high rate, so a sender that
			// bulked once and then trickled held its
			// whole reservation indefinitely.
			growthProof = assessed
			growthDue = true
		}
		// Every assessment branch resets the counters:
		// the next assessment measures only bytes
		// received after this one, whatever it decided.
		s.receivedSince = 0
		s.lastAutotune = time.Now()
	}
	// A judged decay target shrinks the charged
	// window immediately by its unused part; a stale
	// target waits for the assessment on resumed
	// traffic, withholding at most half meanwhile.
	// The ceiling clock then lowers the acceptance
	// ceiling toward the target on elapsed time, so
	// the excess does not stand at the trickle rate
	// withholding alone would clear it.
	if s.decayTarget > 0 && !s.decayStale {
		s.shrinkWinLocked(s.decayTarget)
	}
	s.decayCeilLocked(time.Now())
	if s.decayTarget > 0 && s.promisedLocked() > s.decayTarget && s.grantPending > 0 {
		withhold := s.promisedLocked() - s.decayTarget
		// Withholding is a smooth share of the earned
		// grant by measured rate (decayShareMilli):
		// the whole grant at trickle rates, half at
		// bulk rates. A bulk sender on a long path
		// reads as a trickle against its autotuned
		// window, and withholding every earned byte
		// drains its credit to zero and stalls it at
		// that capped rate, which keeps the tuner at
		// the floor and the decay assessing forever;
		// the half floor shrinks the reservation
		// monotonically while credit keeps flowing,
		// so the sender never stalls and the rate can
		// prove the buffer growth that ends the
		// misread. The share is carried fractionally
		// across grants, in thousandths, so tiny
		// frames cannot evade it.
		if withhold > s.grantPending {
			withhold = s.grantPending
		}
		scaled := s.grantPending*
			decayShareMilli(s.recvRate, s.decayStale) +
			s.decayCarry
		if cap := scaled / 1000; withhold > cap {
			withhold = cap
		}
		s.decayCarry = scaled % 1000
		s.inQ.mu.Lock()
		inBytes := int64(s.inQ.bytes)
		s.inQ.mu.Unlock()
		promised := s.promisedLocked()
		if promised-withhold < inBytes {
			withhold = promised - inBytes
		}
		if withhold > 0 {
			// Withholding first retires promise
			// standing above the ceiling; only
			// the remainder lowers the ceiling
			// itself, never below queued bytes.
			if drop := withhold -
				(promised - s.ceilLocked()); drop > 0 {
				s.winCeil = s.ceilLocked() - drop
			}
			s.grantPending -= withhold
			if s.grantPending < 0 {
				s.grantPending = 0
			}
			// Withheld credit recalls sender
			// window, so the promise follows it
			// down and the reservation returns
			// the retired part.
			if s.ceilPromised > 0 {
				s.ceilPromised -= withhold
				if s.ceilPromised < s.ceilLocked() {
					s.ceilPromised = s.ceilLocked()
				}
			}
			// The window follows down where it
			// still stands above the target
			// (queued bytes held it up, or the
			// target is stale).
			if floor := s.targetWin - withhold; floor > s.decayTarget {
				s.shrinkWinLocked(floor)
			} else {
				s.shrinkWinLocked(s.decayTarget)
			}
			s.syncChargedWinLocked()
			s.inQ.mu.Lock()
			s.inQ.cap = int(s.ceilLocked())
			s.inQ.mu.Unlock()
			statInc("mux_trickle_window_decay")
		}
	}
	if s.decayTarget > 0 && s.promisedLocked() <= s.decayTarget {
		s.decayTarget = 0
		s.decayCarry = 0
		s.decayCeilAt = time.Time{}
		s.decayStale = false
		// Decay completion resets the autotune
		// counters: activity accumulated while the
		// window was shrinking must not immediately
		// regrow it, or the reservation bounces back
		// and decay frees nothing for long. Regrowth
		// needs fresh sustained demand after decay.
		s.receivedSince = 0
		s.lastAutotune = time.Now()
	}
	// Autotune: queue drained while sender was pushing hard.
	// Growth is reserved against trunk, address, and global
	// admission budgets before it is promised, not just this
	// stream's window or the currently queued bytes: promising
	// every stream a cap-sized window guarantees enqueue
	// failure and stream RST once senders use the credit.
	// Only an active stream grows; idle windows are reclaimed
	// under admission pressure instead. A window still above
	// its decay target never grows: regrowth between
	// withholding grants would undo the monotonic shrink.
	if elapsed := time.Since(s.lastAutotune); elapsed >= 100*time.Millisecond &&
		s.receivedSince > 0 {
		s.recvRate = float64(s.receivedSince) / elapsed.Seconds()
	}
	// Growth does not require a perfectly empty queue:
	// on a long path the sender refills the queue as
	// fast as the pump drains it, so the empty instant
	// may never coincide with a grant, and the window
	// stayed at its initial size while the sender was
	// plainly window-limited. A queue drained to a
	// quarter of the window while half a window was
	// received is the same proof.
	s.inQ.mu.Lock()
	inQueued := int64(s.inQ.bytes)
	s.inQ.mu.Unlock()
	receivedProof := s.receivedSince
	if growthProof > receivedProof {
		receivedProof = growthProof
	}
	if s.decayTarget == 0 && inQueued <= s.targetWin/4 &&
		receivedProof >= s.targetWin/2 &&
		(growthDue ||
			time.Since(s.lastAutotune) > 100*time.Millisecond) &&
		s.targetWin < muxMaxWindow {
		// Fair-share ceiling: while other streams are pending
		// or live on this trunk, address, or globally, one
		// stream may not autotune into the whole budget and
		// starve sequential admissions. Alone it may still
		// grow to the full window. A rate ceiling applies
		// beside it: a window far above a few BDPs of the
		// measured received rate only promises credit the
		// sender cannot clock, and decay then withholds
		// grants to take it back. A window-limited sender
		// receives at targetWin/RTT, so four BDPs of its
		// rate sits above the doubling step and never
		// binds real growth. The ceiling is floored at
		// the minimum window so a small BDP still caps
		// growth instead of leaving the fair share as
		// the only ceiling for decay to halve back from.
		capWin := s.trunk.fairWindowCap(0)
		if rtt := s.trunk.bufTuner.minRTTFor(); rtt > 0 &&
			s.recvRate > 0 {
			rateCap := int64(4 * s.recvRate *
				rtt.Seconds())
			if rateCap < minInitialWin {
				rateCap = minInitialWin
			}
			if rateCap < capWin {
				capWin = rateCap
			}
		}
		growth := s.targetWin
		if s.targetWin+growth > capWin {
			growth = capWin - s.targetWin
		}
		if growth < 0 {
			growth = 0
		}
		// The claim is measured from the charged
		// promise, not targetWin: growth back up to
		// a promise still standing costs no budget,
		// and growth past it reserves only the
		// excess.
		charged := s.chargedWin
		if charged == 0 {
			charged = s.promisedLocked()
		}
		reserve := func(n int64) bool {
			if n <= 0 {
				return true
			}
			if s.reservation != nil {
				return s.reservation.addGrowth(n, 0)
			}
			return s.trunk.reserveAdmissionGrowth(n, 0)
		}
		for growth > 0 &&
			!reserve(s.targetWin+growth-charged) {
			growth /= 2
		}
		if growth > 0 && !s.closed {
			// Growth back toward a promise decay
			// shrank the window below grants no
			// new credit: the sender already
			// holds it. Only growth past the
			// promise grants, and the ceiling
			// rises to accept what the sender
			// may already send.
			if promised := s.promisedLocked(); s.targetWin+growth > promised {
				s.grantPending += s.targetWin + growth - promised
				s.ceilPromised = s.targetWin + growth
			}
			if s.targetWin+growth > s.ceilLocked() {
				s.winCeil = s.targetWin + growth
			}
			s.targetWin += growth
			s.chargedWin = charged
			if s.chargedWin < s.targetWin {
				s.chargedWin = s.targetWin
			}
			if s.ceilPromised < s.targetWin {
				s.ceilPromised = s.targetWin
			}
			s.decayTarget = 0
			s.decayStale = false
			s.receivedSince = 0
			s.lastAutotune = time.Now()
			s.inQ.mu.Lock()
			s.inQ.cap = int(s.ceilLocked())
			s.inQ.mu.Unlock()
		}
	}
	grant := s.grantPending
	s.grantPending = 0
	s.mu.Unlock()
	for grant > 0 {
		n := grant
		if n > 0xffffffff {
			n = 0xffffffff
		}
		// Identity-checked: a grant timer or pump racing
		// teardown must not credit a reused sid's new stream.
		if !s.trunk.writer.enqueueWinIfQueue(s.id, s.outQ, uint32(n)) {
			break
		}
		s.mu.Lock()
		s.creditGranted += n
		s.mu.Unlock()
		grant -= n
	}
}

// maybeGrowOutbound regrows an outbound reservation that
// idle/fair reclaim shrank, once the stream is active again
// and its queue is pressing the cap. Without it a reclaimed
// stream stayed at the minimum queue forever, throttling
// downloads long after admission pressure passed. Growth is
// reserved on the token first and capped at the fair share.
func (s *muxStream) maybeGrowOutbound() {
	s.outQ.mu.Lock()
	queued, capBytes := s.outQ.bytes, s.outQ.capBytes
	s.outQ.mu.Unlock()
	if capBytes < drrQuantum {
		capBytes = drrQuantum
	}
	if queued < capBytes*3/4 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || time.Since(s.lastOutGrow) < 100*time.Millisecond {
		return
	}
	s.lastOutGrow = time.Now()
	_, wantOut := s.trunk.fairShareWindows()
	if wantOut <= s.outReserved {
		return
	}
	growth := wantOut - s.outReserved
	reserve := func(n int64) bool {
		if s.reservation != nil {
			return s.reservation.addGrowth(0, n)
		}
		return s.trunk.reserveAdmissionGrowth(0, n)
	}
	for growth > 0 && !reserve(growth) {
		growth /= 2
	}
	if growth <= 0 {
		return
	}
	s.outReserved += growth
	s.outQ.mu.Lock()
	s.outQ.capBytes = int(s.outReserved)
	s.outQ.mu.Unlock()
	s.outQ.signalSpace()
}

func (s *muxStream) checkComplete() {
	s.mu.Lock()
	done := s.sendFIN && s.recvFIN
	s.mu.Unlock()
	// Never tear down with a FIN (or data) still queued for the writer.
	if done && s.inQ.empty() && s.outQ.isEmpty() {
		s.trunk.killStream(s, false)
	}
}

func (s *muxStream) inboundPump() {
	defer s.trunk.pumpWG.Done()
	for {
		chunk, fin, ok := s.inQ.popWait(s.dead)
		if !ok {
			return
		}
		if fin {
			s.mu.Lock()
			s.recvFIN = true
			s.mu.Unlock()
			closeWrite(s.target)
			s.maybeGrant(true)
			s.checkComplete()
			return
		}
		s.mu.Lock()
		s.creditPopped += int64(len(chunk))
		s.mu.Unlock()
		s.target.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := s.target.Write(chunk); err != nil {
			s.trunk.killStream(s, true)
			return
		}
		s.touch()
		s.mu.Lock()
		s.grantPending += int64(len(chunk))
		s.receivedSince += int64(len(chunk))
		s.mu.Unlock()
		s.maybeGrant(s.inQ.empty())
	}
}

func (s *muxStream) targetPump() {
	defer s.trunk.pumpWG.Done()
	br := bufio.NewReaderSize(s.target, 64<<10)
	buf := make([]byte, 64<<10)
	for {
		// Idle is measured from activity in either direction, so an
		// upload-only stream is not killed by a quiet download side.
		deadline := time.Unix(0, s.lastActivity.Load()).Add(idleTimeout)
		if min := time.Now().Add(time.Second); deadline.Before(min) {
			deadline = min
		}
		s.target.SetReadDeadline(deadline)
		n, err := readBurst(br, buf)
		if n > 0 {
			s.touch()
			// Frames are capped near the DRR quantum so bulk
			// streams interleave finely and a writer batch holds
			// several frames; full-size frames left one frame per
			// batch and coarse head-of-line delay for interactive
			// streams sharing the trunk.
			frameMax := drrQuantum - 8
			off := 0
			for off < n {
				want := n - off
				if want > frameMax {
					want = frameMax
				}
				grant := s.cred.reserveUpTo(want, s.dead, s.trunk.dead)
				if grant == 0 {
					return
				}
				s.maybeGrowOutbound()
				frame := muxEncode(s.id, muxDATA, 0, buf[off:off+grant])
				if !s.outQ.enqueue(outItem{frame: frame, data: grant}, s.dead, s.trunk.dead) {
					s.trunk.killStream(s, true)
					return
				}
				s.trunk.writer.signal()
				off += grant
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() &&
				time.Since(time.Unix(0, s.lastActivity.Load())) < idleTimeout {
				continue
			}
			if errors.Is(err, io.EOF) || s.trunk.draining.Load() {
				frame := muxEncode(s.id, muxFIN, 0, nil)
				if s.outQ.enqueue(outItem{frame: frame, data: 0, onSent: s.checkComplete}, s.dead, s.trunk.dead) {
					s.trunk.writer.signal()
					s.mu.Lock()
					s.sendFIN = true
					s.mu.Unlock()
					s.checkComplete()
				}
			} else {
				select {
				case <-s.dead:
				default:
					s.trunk.killStream(s, true)
				}
			}
			return
		}
	}
}

func (s *muxStream) watchdog() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.dead:
			return
		case <-ticker.C:
			if s.trunk.draining.Load() {
				return
			}
			last := time.Unix(0, s.lastActivity.Load())
			if time.Since(last) > idleTimeout {
				s.trunk.killStream(s, true)
				return
			}
			// Idle autotuned windows decay without waiting
			// for admission pressure, and a standing decay
			// target's ceiling clock runs on the sweep
			// even while its stream stays active; one scan
			// per trunk per interval, however many
			// watchdogs fire.
			now := time.Now()
			for {
				prev := s.trunk.lastIdleReclaim.Load()
				if prev != 0 && now.UnixNano()-prev < int64(idleReclaimAfter) {
					break
				}
				if s.trunk.lastIdleReclaim.CompareAndSwap(prev, now.UnixNano()) {
					s.trunk.reclaimIdleWindows(now)
					break
				}
			}
		}
	}
}

// idleReclaimAfter is how long a stream must be quiet before
// admission pressure may shrink its window to the minimum.
const idleReclaimAfter = 10 * time.Second

// trunkDemand is one trunk's fair-share demand:
// active and pending streams, plus reservations not
// yet published as streams. Idle streams do not
// divide the share: counting them floored an active
// stream's window at the minimum beside a crowd of
// quiet streams, capping it near minimum/RTT on a
// long path while the budget stood mostly unused.
// The reservation budgets still bound every grant,
// so an idle stream waking later contends through
// admission and reclaim, not through a denominator
// that starves the active stream meanwhile. It also
// returns the idle count, for scopes that only know
// reservation totals.
func (t *muxTrunk) trunkDemand() (demand, idle int64) {
	t.mu.Lock()
	streams := make([]*muxStream, 0, len(t.streams))
	for _, s := range t.streams {
		streams = append(streams, s)
	}
	pending := int64(len(t.pending))
	t.mu.Unlock()
	now := time.Now()
	var active int64
	for _, s := range streams {
		queued := false
		if s.inQ != nil {
			s.inQ.mu.Lock()
			queued = s.inQ.bytes > 0
			s.inQ.mu.Unlock()
		}
		if !queued && s.outQ != nil {
			s.outQ.mu.Lock()
			queued = s.outQ.bytes > 0
			s.outQ.mu.Unlock()
		}
		last := s.lastActivity.Load()
		if queued || (last != 0 &&
			now.Sub(time.Unix(0, last)) <
				idleReclaimAfter) {
			active++
		} else {
			idle++
		}
	}
	demand = t.reservationCount.Load() - idle
	if demand < active+pending {
		demand = active + pending
	}
	if demand < 1 {
		demand = 1
	}
	return demand, idle
}

// admissionDemand is fair-share demand at trunk,
// address, and global scope, plus extra prospective
// streams. Fair-share math uses all three scopes:
// sequential streams on one trunk, many trunks from
// one address, and many addresses globally each
// divide the budget they contend for. The global
// denominator is bounded: past a few hundred
// reservations it no longer distinguishes contention
// the reservation budget does not already enforce,
// and an unbounded count of mostly idle streams
// floored every active window at the minimum.
func (t *muxTrunk) admissionDemand(extra int64) (trunk, ip, global int64) {
	trunk, idle := t.trunkDemand()
	admissionMu.Lock()
	global = globalActiveReservations
	var trunks []*muxTrunk
	ipReservations := int64(0)
	if e := t.ipEntry; e != nil {
		ipReservations = e.activeReservations
		for tr := range e.trunks {
			if tr != t {
				trunks = append(trunks, tr)
			}
		}
	}
	admissionMu.Unlock()
	ip = trunk
	idleTotal := idle
	for _, tr := range trunks {
		d, id := tr.trunkDemand()
		ip += d
		idleTotal += id
	}
	if ipReservations-idleTotal > ip {
		ip = ipReservations - idleTotal
	}
	if ip < trunk {
		ip = trunk
	}
	global -= idleTotal
	if global > 256 && ip <= 256 {
		global = 256
	}
	if global < ip {
		global = ip
	}
	return trunk + extra, ip + extra, global + extra
}

// fairWindowCap is the largest inbound window one stream may
// hold under current demand: the smallest fair share of the
// growth-usable budget (future-minimum headroom excluded)
// across trunk, address, and global scopes. A lone trickle
// stream therefore autotunes to at most budget-headroom, so
// its promised credit can never block every later minimum.
func (t *muxTrunk) fairWindowCap(extra int64) int64 {
	trunk, ip, global := t.admissionDemand(extra)
	hWin, _ := admissionHeadroom(trunk)
	usableTrunk := int64(autotuneWinBudget) - hWin
	hWin, _ = admissionHeadroom(-1)
	capWin := int64(muxMaxWindow)
	for _, c := range []int64{
		usableTrunk / trunk,
		(int64(ipWinBudget) - hWin) / ip,
		(int64(globalWinBudget) - hWin) / global,
	} {
		if c < capWin {
			capWin = c
		}
	}
	if capWin < minInitialWin {
		capWin = minInitialWin
	}
	return capWin
}

func (t *muxTrunk) fairOutCap(extra int64) int64 {
	trunk, ip, global := t.admissionDemand(extra)
	_, hOut := admissionHeadroom(trunk)
	usableTrunk := int64(trunkOutBudget) - hOut
	_, hOut = admissionHeadroom(-1)
	capOut := int64(muxQueueCap)
	for _, c := range []int64{
		usableTrunk / trunk,
		(int64(ipOutBudget) - hOut) / ip,
		(int64(globalOutBudget) - hOut) / global,
	} {
		if c < capOut {
			capOut = c
		}
	}
	if capOut < minOutReserve {
		capOut = minOutReserve
	}
	return capOut
}

// reclaimWindows shrinks streams' windows toward the
// minimums (idleOnly) or toward their fair share under
// prospective demand (admission pressure), by the unused
// part of the window, never below queued bytes. The
// acceptance ceiling and granted promise decay on the
// clock toward the recorded target, anchored when an
// idle stream went quiet, so unused credit does not
// stand at its granted size through an idle or trickle
// stretch and the reservation returns only the retired
// part;
// earned-but-ungranted credit (grantPending) stands
// until withholding judges it. An idleOnly pass also
// runs the ceiling clock for an active stream with a
// decay target standing. Outbound space is an internal
// queue promise only, so it shrinks to queued bytes and
// regrows under activity (maybeGrowOutbound).
func (t *muxTrunk) reclaimWindows(now time.Time, idleOnly bool, extra int64) int64 {
	budget := 512
	return t.reclaimWindowsBudget(now, idleOnly, extra, &budget)
}

func (t *muxTrunk) reclaimWindowsBudget(now time.Time, idleOnly bool, extra int64, budget *int) int64 {
	t.mu.Lock()
	streams := make([]*muxStream, 0, len(t.streams))
	for _, s := range t.streams {
		streams = append(streams, s)
	}
	t.mu.Unlock()
	// Rotate the scan start past the streams this call will
	// examine, so a bounded budget reaches every stream over
	// successive calls of the same pass type instead of
	// rescanning nearly the same prefix (advancing by one)
	// while the tail keeps its excess for hundreds of calls.
	// The cursor advances by the examined count only: a call
	// with no budget examines nothing and moves nothing.
	sort.Slice(streams, func(i, j int) bool { return streams[i].id < streams[j].id })
	if len(streams) > 1 {
		examined := len(streams)
		if budget != nil && *budget < examined {
			examined = *budget
		}
		if examined > 0 {
			cursor := &t.reclaimCursorFair
			if idleOnly {
				cursor = &t.reclaimCursorIdle
			}
			start := int(cursor.Add(uint64(examined))-uint64(examined)) % len(streams)
			rotated := append([]*muxStream{}, streams[start:]...)
			streams = append(rotated, streams[:start]...)
		}
	}
	fairWin := t.fairWindowCap(extra)
	fairOut := t.fairOutCap(extra)
	var freed int64
	for _, s := range streams {
		if budget != nil {
			if *budget <= 0 {
				break
			}
			*budget--
		}
		s.mu.Lock()
		// Activity and closed rechecked under mu: a stream
		// that woke between the snapshot and here keeps its
		// window, and a dying stream's token release owns
		// its accounting.
		if s.closed || !s.winCounted {
			s.mu.Unlock()
			continue
		}
		if idleOnly &&
			now.Sub(time.Unix(0, s.lastActivity.Load())) < idleReclaimAfter {
			// An active stream keeps its charged
			// window; only the ceiling clock runs,
			// and only against a target already
			// judged, so a sender that stopped
			// earning grants cannot hold the excess
			// between assessments.
			if s.decayTarget > 0 &&
				s.promisedLocked() > s.decayTarget {
				s.decayCeilLocked(now)
			}
			s.mu.Unlock()
			continue
		}
		s.inQ.mu.Lock()
		inBytes := int64(s.inQ.bytes)
		s.inQ.mu.Unlock()
		s.outQ.mu.Lock()
		outBytes := int64(s.outQ.bytes)
		s.outQ.mu.Unlock()
		newWin := int64(minInitialWin)
		if !idleOnly && fairWin > newWin {
			newWin = fairWin
		}
		if inBytes > newWin {
			newWin = inBytes
		}
		// Record the desired window as the decay target:
		// later consumption withholds earned credit
		// toward it instead of re-granting, so the
		// acceptance ceiling returns to it over time.
		// An idle stream's decay target is the fair
		// share, not the minimum: decay persists
		// through renewed activity, and shrinking a
		// stream that woke up all the way to the
		// minimum in usable credit would punish the
		// activity reclaim exists to make room for.
		// The immediate idle shrink still goes to the
		// minimum/queued floor in window; the
		// reservation follows the promise as the
		// clock retires it.
		decayWin := newWin
		if idleOnly && fairWin > decayWin {
			decayWin = fairWin
		}
		if decayWin < s.promisedLocked() &&
			(s.decayTarget == 0 || decayWin < s.decayTarget) {
			s.decayTarget = decayWin
			s.decayStale = false
		}
		if idleOnly && s.decayTarget > 0 &&
			s.decayCeilAt.IsZero() &&
			s.lastActivity.Load() != 0 {
			// The ceiling clock runs from when the
			// stream went idle, not from this sweep:
			// a first sweep an hour into the idle
			// stretch applies the hour, so the
			// ceiling a waking sender can burst
			// against is already near its fair share.
			s.decayCeilAt = time.Unix(0,
				s.lastActivity.Load()).
				Add(idleReclaimAfter)
		}
		if newWin > s.targetWin {
			newWin = s.targetWin
		}
		newOut := int64(minOutReserve)
		if !idleOnly && fairOut > newOut {
			newOut = fairOut
		}
		if outBytes > newOut {
			newOut = outBytes
		}
		if newOut > s.outReserved {
			newOut = s.outReserved
		}
		diffWin := s.targetWin - newWin
		diffOut := s.outReserved - newOut
		if diffWin <= 0 && diffOut <= 0 {
			// The window already stands at its
			// floor; the ceiling clock still runs
			// against the promise above it.
			chargedBefore := s.chargedWin
			s.decayCeilLocked(now)
			if s.chargedWin < chargedBefore {
				freed += chargedBefore - s.chargedWin
			}
			s.mu.Unlock()
			continue
		}
		if diffWin < 0 {
			diffWin = 0
		}
		if diffOut < 0 {
			diffOut = 0
		}
		// Release through the token while holding s.mu, so
		// kill (closed under mu, then token release) and
		// reclaim cannot both release the same bytes.
		// Outbound space shrinks at once; the inbound
		// reservation returns only what the promise has
		// retired, here and in the clock below.
		if s.chargedWin == 0 {
			s.chargedWin = s.promisedLocked()
		}
		chargedBefore := s.chargedWin
		var freedOut int64
		if s.reservation != nil {
			_, freedOut = s.reservation.shrink(
				s.chargedWin, newOut)
		} else if diffOut > 0 {
			freedOut = diffOut
			t.releaseAdmission(0, freedOut)
		}
		if diffWin > 0 {
			s.winCeil = s.ceilLocked()
			s.targetWin = newWin
		}
		s.outReserved -= freedOut
		s.syncChargedWinLocked()
		s.receivedSince = 0
		s.lastAutotune = now
		s.inQ.mu.Lock()
		s.inQ.cap = int(s.ceilLocked())
		s.inQ.mu.Unlock()
		s.outQ.mu.Lock()
		s.outQ.capBytes = int(s.outReserved)
		s.outQ.mu.Unlock()
		s.decayCeilLocked(now)
		freedWin := chargedBefore - s.chargedWin
		if freedWin < 0 {
			freedWin = 0
		}
		s.mu.Unlock()
		freed += freedWin + freedOut
		statInc("mux_idle_window_reclaim")
	}
	return freed
}

func (t *muxTrunk) reclaimIdleWindows(now time.Time) int64 {
	return t.reclaimWindows(now, true, 0)
}

// reclaimAdmissionPressure frees budget for a prospective
// stream from the requesting trunk and same-address trunks
// only: stripping other tenants' unpromised credit for one
// address's failed SYN is both unfair and an unbounded scan
// (every registered trunk x every stream, repeatable per
// failed SYN). Candidates come from the per-address registry,
// at most eight trunks and 512 streams per call, rotating,
// and calls are rate-limited per trunk; global pressure from
// other tenants answers SYNFAIL instead of reclaiming them.
func (t *muxTrunk) reclaimAdmissionPressure() {
	now := time.Now()
	for {
		last := t.lastReclaim.Load()
		if last != 0 && now.UnixNano()-last < int64(25*time.Millisecond) {
			return
		}
		if t.lastReclaim.CompareAndSwap(last, now.UnixNano()) {
			break
		}
	}
	admissionMu.Lock()
	trunks := []*muxTrunk{t}
	if e := t.ipEntry; e != nil {
		for tr := range e.trunks {
			if tr != t {
				trunks = append(trunks, tr)
			}
		}
	}
	admissionMu.Unlock()
	if len(trunks) > 8 {
		// Rotate the same-address candidates; the requesting
		// trunk always leads.
		start := int(t.reclaimCursor.Add(1)-1) % (len(trunks) - 1)
		rest := append([]*muxTrunk{}, trunks[1+start:]...)
		rest = append(rest, trunks[1:1+start]...)
		trunks = append([]*muxTrunk{t}, rest[:7]...)
	}
	// Split the scan budget between the idle and fair passes
	// and share each pass evenly across candidate trunks:
	// one trunk with many non-reclaimable streams otherwise
	// consumed the whole budget in the idle pass, call after
	// call, and no other trunk's excess was ever reached.
	// Slices a trunk cannot use are redistributed to the
	// trunks that exhausted theirs, in further rounds, until
	// the pass budget is spent or every trunk has been fully
	// scanned: the requesting trunk leads, so without
	// redistribution it kept the smallest slice (32 streams
	// beside seven empty trunks) while most of
	// the budget went unused and admission still failed.
	for _, pass := range []struct {
		idleOnly bool
		extra    int64
	}{{true, 0}, {false, 1}} {
		remaining := 256
		active := trunks
		for remaining > 0 && len(active) > 0 {
			var exhausted []*muxTrunk
			for i, tr := range active {
				if remaining <= 0 {
					break
				}
				slice := remaining / (len(active) - i)
				if slice < 1 {
					slice = 1
				}
				budget := slice
				tr.reclaimWindowsBudget(now, pass.idleOnly, pass.extra, &budget)
				remaining -= slice - budget
				if budget == 0 {
					// The slice ran out; this trunk may
					// hold unscanned streams and takes
					// part in redistribution. A trunk
					// returning budget scanned all of
					// its streams and drops out.
					exhausted = append(exhausted, tr)
				}
			}
			active = exhausted
		}
	}
}

// fairShareWindows returns the initial inbound window and
// outbound reservation for a new stream given live demand at
// trunk, address, and global scope. Divisor floors keep the
// first streams from taking the whole budget: at most a
// sixteenth of any inbound budget and an eighth of the trunk
// outbound budget per stream initially, shrinking as
// sequential streams, same-address trunks, or global demand
// grow. Autotune growth is capped by the same fair shares
// (fairWindowCap). Minimums fit every slot: 256 x 64KiB
// inbound and 256 x 8KiB outbound equal the trunk budgets.
func (t *muxTrunk) fairShareWindows() (win, out int64) {
	trunk, ip, global := t.admissionDemand(0)
	// Shares divide the growth-usable budget: future-minimum
	// headroom is not part of any initial window.
	hWinTrunk, hOutTrunk := admissionHeadroom(trunk)
	hWin, hOut := admissionHeadroom(-1)
	win = int64(muxInitWindow)
	for _, c := range []struct {
		budget, demand, floor int64
	}{
		{autotuneWinBudget - hWinTrunk, trunk, 16},
		{ipWinBudget - hWin, ip, 16},
		{globalWinBudget - hWin, global, 48},
	} {
		div := c.demand
		if div < c.floor {
			div = c.floor
		}
		if share := c.budget / div; share < win {
			win = share
		}
	}
	if win < minInitialWin {
		win = minInitialWin
	}
	out = int64(muxQueueCap)
	for _, c := range []struct {
		budget, demand, floor int64
	}{
		{trunkOutBudget - hOutTrunk, trunk, 8},
		{ipOutBudget - hOut, ip, 32},
		{globalOutBudget - hOut, global, 64},
	} {
		div := c.demand
		if div < c.floor {
			div = c.floor
		}
		if share := c.budget / div; share < out {
			out = share
		}
	}
	if out < minOutReserve {
		out = minOutReserve
	}
	return win, out
}

// admitTopUp grows a pending stream's minimum reservation to
// its fair share at publication, shrinking the ask until it
// fits trunk, address, and global budgets. The pending
// minimum is already reserved, so admission itself cannot
// fail here; only the top-up is best-effort. Idle reclaim is
// tried once before shrinking.
func (t *muxTrunk) admitTopUp(p *muxPending) (win, out int64) {
	wantWin, wantOut := t.fairShareWindows()
	t.mu.Lock()
	baseWin, baseOut := p.winReserved, p.outReserved
	t.mu.Unlock()
	if p.reservation != nil {
		var released bool
		baseWin, baseOut, released = p.reservation.amounts()
		if released {
			return 0, 0
		}
	}
	// Dimensions reserve independently: an atomic win+out ask
	// let a full outbound budget veto the inbound top-up (and
	// vice versa) even when the other budget had room, and
	// the shrink loop then gave up both. Each dimension
	// shrinks its own ask toward its base until it fits.
	reserve := func(dWin, dOut int64) bool {
		if p.reservation != nil {
			return p.reservation.addGrowth(dWin, dOut)
		}
		return t.reserveAdmissionGrowth(dWin, dOut)
	}
	released := func() bool {
		if p.reservation == nil {
			return false
		}
		_, _, rel := p.reservation.amounts()
		return rel
	}
	win, out = baseWin, baseOut
	for attempt := 0; attempt < 2; attempt++ {
		for ask := wantWin; ask > win; {
			if reserve(ask-win, 0) {
				win = ask
				break
			}
			if released() {
				return 0, 0
			}
			next := win + (ask-win)/2
			if next <= win {
				break
			}
			ask = next
		}
		for ask := wantOut; ask > out; {
			if reserve(0, ask-out) {
				out = ask
				break
			}
			if released() {
				return 0, 0
			}
			next := out + (ask-out)/2
			if next <= out {
				break
			}
			ask = next
		}
		if win >= wantWin && out >= wantOut {
			break
		}
		if attempt == 0 {
			t.reclaimAdmissionPressure()
		}
	}
	return win, out
}

// admitInitialWindow reserves a fair-share initial window for
// a stream with no pending reservation. Kept for callers that
// admit directly; the SYN path reserves minimums at SYN time
// and tops up through admitTopUp.
func (t *muxTrunk) admitInitialWindow() (int64, bool) {
	if !t.reserveAdmission(minInitialWin, 0) {
		t.reclaimAdmissionPressure()
		if !t.reserveAdmission(minInitialWin, 0) {
			return 0, false
		}
	}
	win, _ := t.fairShareWindows()
	for win > minInitialWin {
		if t.reserveAdmissionGrowth(win-minInitialWin, 0) {
			return win, true
		}
		win /= 2
	}
	return minInitialWin, true
}

func (t *muxTrunk) dialPending(p *muxPending, host string, port int) {
	target, err := dialTarget("mux", t.getClientIP(), host, port)
	if err != nil {
		t.dropPending(p, false)
		select {
		case <-t.dead:
		default:
			t.sendSYNFAIL(p.id, classifyDialErr(err), p)
		}
		return
	}
	if !reserveCounter(&globalTargets, globalTargetCap) {
		target.Close()
		t.dropPending(p, false)
		t.sendSYNFAIL(p.id, statusGeneral, p)
		return
	}
	// Top the pending minimum reservation up to a fair share.
	// Admission cannot fail here: the minimum was reserved at
	// SYN time against trunk, address, and global budgets.
	initWin, outRes := t.admitTopUp(p)
	if initWin <= 0 {
		// Token released by a racing drop: the pending
		// reservation is gone, so nothing may be promised.
		target.Close()
		globalTargets.Add(-1)
		t.dropPending(p, false)
		return
	}
	clientWin := p.clientWin
	if clientWin <= 0 {
		clientWin = muxInitWindow
	}
	s := &muxStream{
		id: p.id, trunk: t, target: target, inQ: p.inQ,
		outQ: newOutQueue(), cred: newCredit(clientWin),
		dead: make(chan struct{}), targetWin: initWin,
		winCeil:       initWin,
		creditGranted: initWin,
		ceilPromised:  initWin,
		chargedWin:    initWin,
		outReserved:   outRes, reservation: p.reservation,
		lastAutotune: time.Now(), gen: p.gen,
	}
	// Queue caps match the reservations; bytes a pending
	// stream already queued were bounded by its minimum
	// reservation and stay charged either way.
	s.inQ.mu.Lock()
	s.inQ.cap = int(initWin)
	s.inQ.mu.Unlock()
	s.outQ.capBytes = int(outRes)
	s.outQ.owner = t.owner()
	s.outQ.gen = p.gen
	s.touch()
	// SYNACK heads the stream outbound queue, so DATA/FIN for this sid
	// can never overtake it; WIN frames are held by the writer until
	// the SYNACK has been gathered.
	var win [4]byte
	binary.BigEndian.PutUint32(win[:], uint32(initWin))
	s.outQ.enqueue(outItem{frame: muxEncode(s.id, muxSYNACK, 0, win[:]), synack: true, stream: s}, s.dead, t.dead)
	// Publication is atomic with trunk death and pending drop: all
	// three take trunk.mu, and the pending state moves exactly once.
	t.mu.Lock()
	if t.deadFlag || t.draining.Load() || t.pending[p.id] != p || p.state != pendingOpen {
		t.mu.Unlock()
		target.Close()
		globalTargets.Add(-1)
		// Token release is exactly-once: if dropPending
		// already claimed it this is a no-op, and the
		// dropPending below cannot release it again.
		if p.reservation != nil {
			p.reservation.release()
		} else {
			t.releaseAdmission(initWin-p.winReserved, outRes-p.outReserved)
		}
		s.outQ.drain()
		t.dropPending(p, false)
		return
	}
	p.state = pendingTransferred
	p.stream = s
	s.cred.val += p.winCredit
	if s.cred.val > muxMaxCredit {
		s.cred.val = muxMaxCredit
	}
	delete(t.pending, p.id)
	// The reservation transfers from pending to stream;
	// killStream releases it.
	p.winReserved, p.outReserved = 0, 0
	s.winCounted = true
	// A migration between owner capture and publication must
	// not leave either queue charging the old address.
	if cur := t.ipQueuedPtr.Load(); s.outQ.owner == nil || s.outQ.owner.ip != cur {
		s.outQ.mu.Lock()
		transferQueuedIP(s.outQ.owner, s.outQ.bytes, cur)
		s.outQ.mu.Unlock()
	}
	if cur := t.ipQueuedPtr.Load(); s.inQ.owner == nil || s.inQ.owner.ip != cur {
		s.inQ.mu.Lock()
		transferQueuedIP(s.inQ.owner, s.inQ.bytes, cur)
		s.inQ.mu.Unlock()
	}
	t.streams[p.id] = s
	t.writer.notePublished(p.id, s, p)
	close(p.dead)
	// Add under trunk.mu, before any drain snapshot can observe
	// this stream: beginDrain sets draining, then snapshots under
	// the same mutex, so its pumpWG.Wait either sees this count
	// or publication above already failed on draining. Adding
	// after unlock raced Wait at counter zero (panic or early
	// drained signal with pumps still enqueueing).
	t.pumpWG.Add(2)
	t.mu.Unlock()
	tuneTCP(target)
	if !t.writer.register(s.id, s.outQ) {
		// Pumps never start; balance the Add.
		t.pumpWG.Done()
		t.pumpWG.Done()
		t.killStream(s, false)
		return
	}
	t.writer.signal()
	go s.watchdog()
	go s.inboundPump()
	go s.targetPump()
	statInc("mux_stream_open")
}

func (t *muxTrunk) handleSYN(sid uint32, data []byte) {
	host, port, clientWin, ok := parseSYNData(data)
	if !ok {
		t.sendRST(sid)
		return
	}
	// UDP mux: a SYN dials only after FS proof or valid-ticket early
	// acceptance. Early frames without acceptance are dropped before
	// demux and replayed frames are deduplicated by seq, so this gate
	// is defense in depth; a gated SYN fails honestly rather than
	// dialing or queueing.
	if t.dialGate != nil && !t.dialGate() {
		statInc("udp_mux_syn_gated")
		t.sendSYNFAIL(sid, statusGeneral, nil)
		return
	}
	t.mu.Lock()
	if t.deadFlag || t.draining.Load() {
		t.mu.Unlock()
		t.sendSYNFAIL(sid, statusGeneral, nil)
		return
	}
	if s, exists := t.streams[sid]; exists {
		t.mu.Unlock()
		t.killStream(s, true)
		return
	}
	if p, exists := t.pending[sid]; exists {
		t.mu.Unlock()
		t.dropPending(p, true)
		return
	}
	if len(t.streams)+len(t.pending) >= muxMaxStreams || len(t.pending) >= muxMaxPending {
		t.mu.Unlock()
		t.sendSYNFAIL(sid, statusGeneral, nil)
		statInc("mux_stream_cap_drop")
		return
	}
	t.mu.Unlock()
	// Reserve the minimum window and outbound space before
	// the pending stream exists: pre-SYNACK parked data is
	// bounded by this reservation, and publication tops it
	// up to a fair share. Cross-trunk reclaim runs once under
	// pressure so greedy idle streams cannot block admission.
	reservation := newAdmissionReservation(t)
	outReserved := int64(minOutReserve)
	if !reservation.add(minInitialWin, minOutReserve) {
		t.reclaimAdmissionPressure()
		if !reservation.add(minInitialWin, minOutReserve) {
			// The inbound minimum is a promise to the peer
			// and is mandatory; outbound queue space is an
			// internal cap that can start at zero and regrow
			// (the queue still admits one frame). A full
			// outbound budget must not veto an inbound
			// minimum the inbound budget can take.
			outReserved = 0
			if !reservation.add(minInitialWin, 0) {
				reservation.release()
				t.sendSYNFAIL(sid, statusGeneral, nil)
				statInc("mux_initial_window_admission_drop")
				return
			}
		}
	}
	t.mu.Lock()
	if t.deadFlag || t.draining.Load() || t.streams[sid] != nil || t.pending[sid] != nil ||
		len(t.streams)+len(t.pending) >= muxMaxStreams || len(t.pending) >= muxMaxPending {
		t.mu.Unlock()
		reservation.release()
		t.sendSYNFAIL(sid, statusGeneral, nil)
		return
	}
	if !reserveCounter(&globalStreams, globalStreamCap) {
		t.mu.Unlock()
		reservation.release()
		t.sendSYNFAIL(sid, statusGeneral, nil)
		return
	}
	p := &muxPending{
		id: sid, inQ: newInboundQueue(minInitialWin), dead: make(chan struct{}),
		winReserved: minInitialWin, outReserved: outReserved,
		reservation: reservation, clientWin: clientWin,
	}
	// Owner captured under trunk.mu: migration holds the same
	// mutex through its transfer, so this queue either is in
	// the transfer set or starts on the new address.
	p.inQ.owner = t.owner()
	t.pending[sid] = p
	// A new incarnation supersedes the previous one from
	// this moment, not from publication: parked frames from
	// the previous incarnation are stale even if this dial
	// fails and the sid goes vacant again.
	if !t.writer.noteIncarnationStart(sid, p) {
		// The generation table is full of live entries.
		// Fail this SYN honestly instead of evicting a live
		// incarnation's generation or dialing a stream
		// whose own frames would fail closed under churn.
		delete(t.pending, sid)
		p.state = pendingDropped
		t.mu.Unlock()
		close(p.dead)
		p.inQ.drain()
		reservation.release()
		globalStreams.Add(-1)
		statInc("mux_generation_cap_drop")
		t.sendSYNFAIL(sid, statusGeneral, nil)
		return
	}
	t.mu.Unlock()
	go t.dialPending(p, host, port)
}

func (t *muxTrunk) lookup(sid uint32) (*muxStream, *muxPending) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.streams[sid], t.pending[sid]
}

// run is the TCP trunk read loop. UDP mux frames arrive through the
// session actor and enter at handleFrame directly; session-level FS
// proof, idle, and amplification rules live in the UDP layer there.
func (t *muxTrunk) run() {
	go t.writer.run()
	rr := newRecordReader(t.br, t.sk, &t.sk.c2s, muxRecordMaxData)
	// FS proof: the first FS record is due within 5s of the
	// hello and within the absolute handshake deadline
	// from acceptance, whichever is sooner. After that,
	// empty DATA frames do not refresh the idle deadline.
	deadline := t.helloTime.Add(5 * time.Second)
	if t.helloTime.IsZero() {
		deadline = time.Now().Add(5 * time.Second)
	}
	if !t.handshakeDeadline.IsZero() &&
		t.handshakeDeadline.Before(deadline) {
		deadline = t.handshakeDeadline
	}
	fsProven := false
	for {
		t.conn.SetReadDeadline(deadline)
		typ, data, err := rr.read()
		if err != nil {
			if !fsProven {
				statInc("tcp_no_fs_proof")
				if t.releaseNonce != nil {
					t.releaseNonce()
				}
			}
			t.kill()
			return
		}
		if typ != recData {
			t.kill()
			return
		}
		t.bufTuner.observe(t.conn, len(data), false)
		// Only a well-formed frame that acts on a live
		// stream, a valid target, or the association
		// counts as activity: it proves FS keys and
		// refreshes the idle deadline. A malformed
		// frame, an empty DATA frame, or a frame for an
		// unknown stream does neither, so invalid
		// traffic cannot keep an idle trunk alive or
		// stand in for FS proof.
		if t.muxFrameIsActivity(data) {
			if !fsProven {
				fsProven = true
				if t.releaseUnauth != nil {
					t.releaseUnauth()
				}
			}
			deadline = time.Now().Add(idleTimeout)
		}
		if !t.handleFrame(data) {
			t.kill()
			return
		}
	}
}

// muxFrameIsActivity reports whether a client mux frame
// is well-formed and acts on something live: a SYN with
// a valid target, DATA/FIN/RST/WIN for an existing
// stream or pending dial, a keepalive, or an ASSOCIATE
// datagram with a valid destination and payload. Empty
// DATA, malformed frames, and frames naming an unknown
// stream or an invalid target are not activity.
func (t *muxTrunk) muxFrameIsActivity(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	sid := binary.BigEndian.Uint32(data[0:4])
	ftyp, flags := data[4], data[5]
	if 8+int(binary.BigEndian.Uint16(data[6:8])) != len(data) {
		return false
	}
	if flags&^1 != 0 || (flags != 0 && ftyp != muxDATA) {
		return false
	}
	payload := data[8:]
	switch ftyp {
	case muxSYN:
		if sid == 0 {
			return false
		}
		_, _, _, ok := parseSYNData(payload)
		return ok
	case muxDATA:
		if sid == 0 || len(payload) > muxFrameMaxData ||
			(len(payload) == 0 && flags&1 == 0) {
			return false
		}
		s, p := t.lookup(sid)
		if s != nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			return !s.recvFIN
		}
		return p != nil
	case muxFIN:
		if sid == 0 || len(payload) != 0 {
			return false
		}
		s, p := t.lookup(sid)
		return s != nil || p != nil
	case muxRST:
		// A mux RST carries no payload; a non-empty
		// one still tears the stream or pending dial
		// down in handleFrame, but it is not
		// well-formed, so it earns no activity or
		// FS-proof credit.
		if sid == 0 || len(payload) != 0 {
			return false
		}
		s, p := t.lookup(sid)
		return s != nil || p != nil
	case muxWIN:
		if sid == 0 || len(payload) != 4 {
			return false
		}
		s, p := t.lookup(sid)
		return s != nil || p != nil
	case muxPING, muxPONG:
		return sid == 0 && len(payload) == 8
	case muxUDPDG:
		if sid != 0 || len(payload) > muxFrameMaxData ||
			t.nat == nil {
			return false
		}
		_, port, consumed, ok := parseAddr(payload)
		return ok && port >= 1 && port <= 65535 &&
			consumed < len(payload)
	}
	return false
}

// handleFrame demultiplexes one mux frame. It returns false on a
// protocol violation that must kill the trunk (and, on UDP, the
// session). Called only by the frame reader goroutine for the trunk.
func (t *muxTrunk) handleFrame(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	sid := binary.BigEndian.Uint32(data[0:4])
	ftyp, flags := data[4], data[5]
	dlen := int(binary.BigEndian.Uint16(data[6:8]))
	if 8+dlen != len(data) {
		return false
	}
	payload := data[8:]
	// Pre-FS gate coverage: without FS proof or valid-ticket early
	// acceptance, no frame type may act. DATA/WIN/FIN/RST for a
	// stream that cannot exist yet, and UDPDG (which would dial and
	// forward a replayed payload through NAT), are dropped; SYN
	// alone proceeds to its honest SYNFAIL. Session-layer early
	// acceptance already filters most of this; this is the
	// demux-level guarantee.
	if t.dialGate != nil && !t.dialGate() && ftyp != muxSYN {
		statInc("udp_mux_early_frame_drop")
		return true
	}
	if ftyp == muxDATA && len(payload) == 0 && flags == 0 {
		if time.Since(t.emptyWinStart) > time.Second {
			t.emptyWinStart = time.Now()
			t.emptyCount = 0
		}
		t.emptyCount++
		if t.emptyCount > 1000 {
			statInc("mux_empty_data_flood")
			return false
		}
	}
	if flags&^1 != 0 || (flags != 0 && ftyp != muxDATA) {
		if sid == 0 {
			return false
		}
		if s, p := t.lookup(sid); s != nil {
			t.killStream(s, true)
		} else if p != nil {
			t.dropPending(p, true)
		} else {
			t.sendRST(sid)
		}
		return true
	}
	switch ftyp {
	case muxSYN:
		if sid == 0 || flags != 0 {
			return false
		}
		t.handleSYN(sid, payload)
	case muxDATA:
		if sid == 0 {
			return false
		}
		s, p := t.lookup(sid)
		fin := flags&1 != 0
		if len(payload) > muxFrameMaxData {
			if s != nil {
				t.killStream(s, true)
			} else if p != nil {
				t.dropPending(p, true)
			}
			return true
		}
		if s != nil {
			s.mu.Lock()
			recvFIN := s.recvFIN
			s.mu.Unlock()
			if recvFIN {
				t.killStream(s, true)
				return true
			}
			if len(payload) == 0 && !fin {
				// Empty DATA is not stream activity.
				return true
			}
			s.touch()
			chunk := append([]byte{}, payload...)
			if !s.inQ.push(chunk, fin) {
				// Ceiling decay may have lowered
				// the queue cap below credit
				// already promised to the
				// sender. Data inside that
				// promise parks, bounded by the
				// promised amount and the queued
				// budgets, instead of resetting
				// an honest sender for using
				// credit it was granted; data
				// past the promise still resets.
				s.mu.Lock()
				s.inQ.mu.Lock()
				queued := int64(s.inQ.bytes)
				s.inQ.mu.Unlock()
				outstanding := s.creditGranted -
					s.creditPopped - queued
				s.mu.Unlock()
				if int64(len(chunk)) > outstanding ||
					!s.inQ.pushParked(chunk, fin,
						int(queued+outstanding)) {
					t.killStream(s, true)
					return true
				}
			}
			if fin {
				s.mu.Lock()
				s.recvFIN = true
				s.mu.Unlock()
			}
		} else if p != nil {
			if p.inQ.chunkCount() >= 1024 {
				t.dropPending(p, true)
				return true
			}
			if len(payload) == 0 && !fin {
				return true
			}
			chunk := append([]byte{}, payload...)
			if !p.inQ.push(chunk, fin) {
				t.dropPending(p, true)
			}
		} else {
			t.sendRST(sid)
		}
	case muxFIN:
		if sid == 0 {
			return false
		}
		s, p := t.lookup(sid)
		if len(payload) != 0 {
			if s != nil {
				t.killStream(s, true)
			} else if p != nil {
				t.dropPending(p, true)
			}
			return true
		}
		if s != nil {
			s.touch()
			s.mu.Lock()
			already := s.recvFIN
			s.recvFIN = true
			s.mu.Unlock()
			if !already {
				s.inQ.push(nil, true)
			}
		} else if p != nil {
			p.inQ.push(nil, true)
		} else {
			t.sendRST(sid)
		}
	case muxRST:
		if sid == 0 {
			return false
		}
		s, p := t.lookup(sid)
		if s != nil {
			t.killStream(s, false)
		} else if p != nil {
			t.dropPending(p, false)
		}
	case muxWIN:
		if sid == 0 || len(payload) != 4 {
			return true
		}
		creditBytes := int64(binary.BigEndian.Uint32(payload))
		t.mu.Lock()
		if s := t.streams[sid]; s != nil {
			t.mu.Unlock()
			s.touch()
			s.cred.add(creditBytes)
		} else if p := t.pending[sid]; p != nil {
			p.winCredit += creditBytes
			if p.winCredit > muxMaxCredit {
				p.winCredit = muxMaxCredit
			}
			t.mu.Unlock()
		} else {
			t.mu.Unlock()
		}
	case muxPING:
		if sid != 0 {
			return false
		}
		if len(payload) == 8 {
			t.writer.enqueueControl(muxEncode(0, muxPONG, 0, payload), true)
		}
	case muxPONG:
		// Client keepalive reply; length-checked, otherwise ignored.
		if sid != 0 || len(payload) != 8 {
			return true
		}
	case muxUDPDG:
		if sid != 0 {
			return false
		}
		if len(payload) > muxFrameMaxData {
			statInc("assoc_oversize_drop")
			return true
		}
		t.nat.handle(append([]byte{}, payload...))
	default:
		// SYNACK/SYNFAIL/unknown from a client is a protocol violation.
		return false
	}
	return true
}

// ---- single-stream TCP ----

type singleSession struct {
	conn     net.Conn
	br       *bufio.Reader
	sk       *sessionKeys
	clientIP netip.Addr
	target   net.Conn
	nat      *natTable

	wmu  sync.Mutex
	wrec *recordWriter

	closeOnce    sync.Once
	done         chan struct{}
	clientFIN    atomic.Bool
	targetFIN    atomic.Bool
	lastActivity atomic.Int64
}

func (s *singleSession) touch() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *singleSession) sendRecord(typ byte, data []byte) bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	buf := getBuf()
	defer putBuf(buf)
	var written bool
	*buf, written = s.wrec.appendRecordOK((*buf)[:0], typ, data)
	if s.wrec.exhausted {
		s.closeAll()
		return false
	}
	if !written {
		return false
	}
	s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.conn.Write(*buf)
	if err != nil {
		s.closeAll()
		return false
	}
	return true
}

// sendRecordCharged writes one ASSOCIATE reply record
// with its charge in custody. The queue-age bound is
// judged after the write mutex is held: a reply that
// waited behind a blocked write past the bound drops
// with its charge refunded and no destination refresh,
// instead of emitting stale once the mutex frees. A
// successful write commits; exhaustion or a write
// failure refunds. Custody is taken either way.
func (s *singleSession) sendRecordCharged(
	data []byte, charge *natCharge) bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if charge.aged(time.Now()) {
		charge.refund()
		statInc("assoc_queue_age_drop")
		return true
	}
	buf := getBuf()
	defer putBuf(buf)
	var written bool
	*buf, written = s.wrec.appendRecordOK((*buf)[:0], recUDPDG, data)
	if s.wrec.exhausted {
		charge.refund()
		s.closeAll()
		return true
	}
	if !written {
		charge.refund()
		return true
	}
	s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if n, err := s.conn.Write(*buf); err != nil {
		// A partial write put part of the reply on
		// the wire; refunding its charge leaks the
		// bucket for bytes that went out, and
		// refreshing its destination credits a reply
		// the peer never received whole. Only a
		// record written whole refreshes.
		switch {
		case n >= len(*buf):
			charge.commit()
		case n > 0:
			charge.commitIncomplete()
		default:
			charge.refund()
		}
		s.closeAll()
		return true
	}
	charge.commit()
	return true
}

func (s *singleSession) closeAll() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.conn.Close()
		if s.target != nil {
			s.target.Close()
			globalTargets.Add(-1)
		}
		if s.nat != nil {
			s.nat.close()
		}
		globalStreams.Add(-1)
		s.sk.c2s.zeroize()
		s.sk.s2c.zeroize()
		s.sk.earlyC2S.zeroize()
		s.sk.earlyS2C.zeroize()
		s.sk.hello.zeroize()
	})
}

func (s *singleSession) maybeComplete() {
	if s.clientFIN.Load() && (s.target == nil || s.targetFIN.Load()) {
		s.closeAll()
	}
}

func (s *singleSession) targetPump() {
	br := bufio.NewReaderSize(s.target, 64<<10)
	buf := make([]byte, 64<<10)
	for {
		deadline := time.Unix(0, s.lastActivity.Load()).Add(idleTimeout)
		if min := time.Now().Add(time.Second); deadline.Before(min) {
			deadline = min
		}
		s.target.SetReadDeadline(deadline)
		n, err := readBurst(br, buf)
		if n > 0 {
			s.touch()
			off := 0
			for off < n {
				end := off + 16384
				if end > n {
					end = n
				}
				if !s.sendRecord(recData, buf[off:end]) {
					return
				}
				off = end
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() &&
				time.Since(time.Unix(0, s.lastActivity.Load())) < idleTimeout {
				continue
			}
			if errors.Is(err, io.EOF) {
				// FIN is on the wire before completion can close the
				// connection, even if the client FIN races it.
				s.sendRecord(recFIN, nil)
				s.targetFIN.Store(true)
				s.maybeComplete()
			} else {
				select {
				case <-s.done:
				default:
					s.sendRecord(recRST, nil)
					s.closeAll()
				}
			}
			return
		}
	}
}

func handleSingle(c net.Conn, br *bufio.Reader, sk *sessionKeys, clientIP netip.Addr, earlyAccepted bool, helloTime, replyTime, handshakeDeadline time.Time, releaseNonce, consumeNonce, releaseUnauth func()) {
	wrec, err := newRecordWriterErr(sk, &sk.s2c, 16384)
	if err != nil {
		releaseNonce()
		c.Close()
		return
	}
	if !reserveCounter(&globalStreams, globalStreamCap) {
		releaseNonce()
		c.Close()
		return
	}
	s := &singleSession{
		conn: c, br: br, sk: sk, clientIP: clientIP,
		wrec: wrec,
		done: make(chan struct{}),
	}
	s.nat = newNATTable(clientIP, 16384, nil)
	s.nat.sendCharged = func(addrEncoded, payload []byte,
		charge *natCharge) bool {
		data := append(append([]byte{}, addrEncoded...), payload...)
		return s.sendRecordCharged(data, charge)
	}
	s.touch()
	defer s.closeAll()

	// Early record (hello key, seq 0) always sent by the client. The
	// early record alone is not FS proof: the first FS record is due
	// within 5s of the hello and within the absolute
	// handshake deadline from connection acceptance,
	// whichever is sooner.
	fsDeadline := helloTime.Add(5 * time.Second)
	if helloTime.IsZero() {
		fsDeadline = time.Now().Add(5 * time.Second)
	}
	if !handshakeDeadline.IsZero() &&
		handshakeDeadline.Before(fsDeadline) {
		fsDeadline = handshakeDeadline
	}
	// The early record is early data: it is acted on
	// only within 3s of the hello and at most 2s after
	// the reply, whichever bound is tighter. Reading it
	// under the 5s FS deadline let a delayed record
	// dial outside that window.
	earlyDeadline := helloTime.Add(3 * time.Second)
	if helloTime.IsZero() {
		earlyDeadline = time.Now().Add(3 * time.Second)
	}
	if !replyTime.IsZero() &&
		replyTime.Add(2*time.Second).Before(earlyDeadline) {
		earlyDeadline = replyTime.Add(2 * time.Second)
	}
	if fsDeadline.Before(earlyDeadline) {
		earlyDeadline = fsDeadline
	}
	c.SetReadDeadline(earlyDeadline)
	earlyReader := newRecordReader(br, sk, &sk.hello, 16384)
	typ, earlyData, err := earlyReader.read()
	if err != nil || typ != recData || time.Now().After(earlyDeadline) {
		// No valid early record in the window: the
		// hello alone must not burn the nonce, and a
		// late record is not dialed on.
		releaseNonce()
		statInc("tcp_hs_reject")
		return
	}
	// The early record's AEAD validated in the window:
	// the nonce record stands from here. Rolling it
	// back when FS proof then fails would make the
	// same captured hello and early record fresh
	// again, and each replay would dial the target
	// once more before withholding proof.
	if consumeNonce != nil {
		consumeNonce()
	}
	c.SetReadDeadline(fsDeadline)
	// Early/hello keys retire once the early record is consumed.
	sk.earlyC2S.zeroize()
	sk.earlyS2C.zeroize()
	sk.hello.zeroize()
	var targetData []byte
	fsReader := newRecordReader(br, sk, &sk.c2s, 16384)
	if earlyAccepted {
		targetData = append([]byte{}, earlyData...)
		// Dial the early target now, concurrently with
		// reading the FS proof record: waiting for the
		// proof first spent the round trip early
		// acceptance exists to save, and a slow dial
		// must not make a prompt proof look late either.
		// STATUS and any target bytes still wait for the
		// proof; without it the dialed connection is
		// closed unused, and the nonce stays consumed
		// so the same hello cannot dial again.
		earlyDial := make(chan earlyDialResult, 1)
		go func() {
			earlyDial <- dialEarlyTarget(s.clientIP,
				targetData)
		}()
		// The FS proof after early acceptance is a DATA
		// record, empty or carrying stream bytes. Any
		// other first FS record type, STATUS included,
		// is not proof: neither the server STATUS nor
		// target bytes are released, and the dialed
		// connection is closed unused.
		typ, data, err := fsReader.read()
		if err != nil || typ != recData {
			statInc("tcp_no_fs_proof")
			go func() {
				if r := <-earlyDial; r.target != nil {
					r.target.Close()
				}
			}()
			return
		}
		if releaseUnauth != nil {
			releaseUnauth()
		}
		s.runRelay(fsReader, targetData, &pendingRecord{typ: typ, data: append([]byte{}, data...)}, earlyDial)
		return
	}
	// Wait for the FS target record; it is also the FS proof.
	typ, data, err := fsReader.read()
	if err != nil || typ != recData {
		statInc("tcp_no_fs_proof")
		return
	}
	if releaseUnauth != nil {
		releaseUnauth()
	}
	targetData = append([]byte{}, data...)
	// Continue with this reader (counter advanced).
	s.runRelay(fsReader, targetData, nil, nil)
}

type pendingRecord struct {
	typ  byte
	data []byte
}

// earlyDialResult is the outcome of dialing an
// early-accepted target while the FS proof record is
// read. status is the STATUS code to report when no
// target connection was made.
type earlyDialResult struct {
	target net.Conn
	status byte
}

func dialEarlyTarget(clientIP netip.Addr,
	targetData []byte) earlyDialResult {
	if len(targetData) == 0 {
		return earlyDialResult{status: statusOK}
	}
	host, port, consumed, ok := parseAddr(targetData)
	if !ok || consumed != len(targetData) || port < 1 || port > 65535 {
		return earlyDialResult{status: statusGeneral}
	}
	target, err := dialTarget("single", clientIP, host, port)
	if err != nil {
		return earlyDialResult{status: classifyDialErr(err)}
	}
	return earlyDialResult{target: target, status: statusOK}
}

// singleRecordIsActivity reports whether a single-mode
// record acts, and so refreshes the idle deadline:
// empty DATA, a FIN with payload, an RST whose payload
// is neither empty nor a single reason-code byte, DATA
// with no target or after a received FIN, and an
// ASSOCIATE datagram with an invalid destination or
// empty payload do not. A well-formed RST counts on
// the same shape terms the client applies to a server
// RST.
func singleRecordIsActivity(typ byte, data []byte,
	hasTarget, clientFIN bool) bool {
	switch typ {
	case recData:
		return len(data) > 0 && hasTarget && !clientFIN
	case recFIN:
		return len(data) == 0
	case recRST:
		return len(data) <= 1
	case recUDPDG:
		if len(data) > 16384 {
			return false
		}
		_, port, consumed, ok := parseAddr(data)
		return ok && port >= 1 && port <= 65535 &&
			consumed < len(data)
	}
	return false
}

func (s *singleSession) runRelay(rr *recordReader, targetData []byte, first *pendingRecord, earlyDial chan earlyDialResult) {
	if earlyDial != nil {
		r := <-earlyDial
		if r.target == nil && len(targetData) > 0 {
			s.sendRecord(recStatus, []byte{r.status})
			return
		}
		if r.target != nil {
			if !reserveCounter(&globalTargets, globalTargetCap) {
				r.target.Close()
				s.sendRecord(recStatus, []byte{statusGeneral})
				return
			}
			s.target = r.target
			tuneTCP(s.target)
		}
	} else if len(targetData) > 0 {
		host, port, consumed, ok := parseAddr(targetData)
		if !ok || consumed != len(targetData) || port < 1 || port > 65535 {
			s.sendRecord(recStatus, []byte{statusGeneral})
			return
		}
		target, err := dialTarget("single", s.clientIP, host, port)
		if err != nil {
			s.sendRecord(recStatus, []byte{classifyDialErr(err)})
			return
		}
		if !reserveCounter(&globalTargets, globalTargetCap) {
			target.Close()
			s.sendRecord(recStatus, []byte{statusGeneral})
			return
		}
		s.target = target
		tuneTCP(target)
	}
	if !s.sendRecord(recStatus, []byte{statusOK}) {
		return
	}
	statInc("single_open")
	s.touch()
	if s.target != nil {
		go s.targetPump()
	}
	deadline := time.Now().Add(idleTimeout)
	for {
		var typ byte
		var data []byte
		var err error
		if first != nil {
			typ, data, first = first.typ, first.data, nil
		} else {
			s.conn.SetReadDeadline(deadline)
			typ, data, err = rr.read()
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() &&
				time.Since(time.Unix(0, s.lastActivity.Load())) < idleTimeout {
				deadline = time.Unix(0, s.lastActivity.Load()).Add(idleTimeout)
				continue
			}
			s.closeAll()
			return
		}
		activity := singleRecordIsActivity(typ, data,
			s.target != nil, s.clientFIN.Load())
		if activity {
			deadline = time.Now().Add(idleTimeout)
			s.touch()
		}
		switch typ {
		case recData:
			if len(data) == 0 {
				continue
			}
			if s.clientFIN.Load() || s.target == nil {
				s.sendRecord(recRST, nil)
				s.closeAll()
				return
			}
			s.target.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := s.target.Write(data); err != nil {
				s.sendRecord(recRST, nil)
				s.closeAll()
				return
			}
		case recFIN:
			if len(data) != 0 {
				s.closeAll()
				return
			}
			s.clientFIN.Store(true)
			if s.target != nil {
				closeWrite(s.target)
			}
			s.maybeComplete()
			select {
			case <-s.done:
				return
			default:
			}
		case recRST:
			s.closeAll()
			return
		case recUDPDG:
			if len(data) > 16384 {
				statInc("assoc_oversize_drop")
				continue
			}
			s.nat.handle(append([]byte{}, data...))
		default:
			s.closeAll()
			return
		}
	}
}

// ---- TCP handshake ----

// genuineVersionMismatch reports whether hello is a
// complete, tag-valid hello for transport speaking a
// different wire version. The version byte alone proves
// nothing: any garbage or crafted packet carries one,
// and logging it as a mismatched client misleads the
// operator. Only a hello whose tag verifies under a
// configured PSK is evidence of a real peer on another
// version.
func genuineVersionMismatch(hello []byte, transport byte) bool {
	if len(hello) < helloFixedLen+helloTagLen ||
		hello[0] == wireVer || hello[1] != transport {
		return false
	}
	mode := hello[2]
	valid := (transport == transportTCP &&
		(mode == modeMux || mode == modeSingle)) ||
		(transport == transportUDP &&
			(mode == modeUDPStream || mode == modeUDPDgram ||
				mode == modeUDPMux))
	if !valid {
		return false
	}
	padLen, ok := decodeHelloPadLen(hello)
	if !ok || len(hello) != helloFixedLen+padLen+helloTagLen {
		return false
	}
	return matchPSK(hello[:helloFixedLen+padLen],
		hello[helloFixedLen+padLen:]) != nil
}

func handleTCP(c net.Conn, releaseUnauth func()) {
	clientIP := remoteIP(c.RemoteAddr())
	acceptTime := time.Now()
	tuneTCP(c)
	br := bufio.NewReaderSize(c, 64<<10)
	c.SetReadDeadline(acceptTime.Add(handshakeTimeout))
	if first, err := br.Peek(1); err != nil || first[0] != wireVer {
		// Silent on the wire (no version oracle). A
		// mismatched version is logged rate-limited
		// only once the whole hello proves genuine:
		// the first byte of arbitrary traffic is not
		// evidence of a mismatched client. The probe
		// read is short; a real client sent the whole
		// hello at once, and the connection is refused
		// either way.
		if err == nil {
			ver := first[0]
			// The probe shares the absolute handshake
			// deadline from acceptance: a first byte
			// arriving near it must not mint a fresh
			// two-second window past it.
			probeDeadline := time.Now().Add(2 * time.Second)
			if abs := acceptTime.Add(handshakeTimeout); probeDeadline.After(abs) {
				probeDeadline = abs
			}
			c.SetReadDeadline(probeDeadline)
			prefix := make([]byte, helloFixedLen)
			if _, rerr := io.ReadFull(br, prefix); rerr == nil {
				if padLen, padOK := decodeHelloPadLen(prefix); padOK {
					hello := make([]byte,
						helloFixedLen+padLen+helloTagLen)
					copy(hello, prefix)
					if _, rerr := io.ReadFull(br,
						hello[helloFixedLen:]); rerr == nil &&
						genuineVersionMismatch(hello, transportTCP) {
						logRL("hs_version", logWarn, time.Minute,
							"tcp hello with wire version %#x rejected (this server speaks %#x; both ends must run a release with the same wire version)", ver, wireVer)
					}
				}
			}
		}
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	prefix := make([]byte, helloFixedLen)
	if _, err := io.ReadFull(br, prefix); err != nil {
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	padLen, padOK := decodeHelloPadLen(prefix)
	if !padOK {
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	hello := make([]byte, helloFixedLen+padLen+helloTagLen)
	copy(hello, prefix)
	if _, err := io.ReadFull(br, hello[helloFixedLen:]); err != nil {
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	hi, ok := parseHello(hello)
	if !ok || hi.helloC[1] != transportTCP {
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	if hi.helloC[2] == modeMux && !cfg.muxOn {
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	// The unauthenticated slot is held until FS proof:
	// a hello tag alone can be a captured hello replayed
	// by someone who cannot prove the ephemeral, and
	// releasing the slot here let such replays hold
	// connections past the unauthenticated budget until
	// the FS deadline.
	priv, ephS, err := genEphemeralErr()
	if err != nil {
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	shared, ok := x25519Shared(priv, hi.ephC)
	clear(priv)
	if !ok {
		statInc("tcp_hs_reject")
		c.Close()
		return
	}
	// The nonce is recorded only after hello authentication and X25519
	// succeed. Early dial in single mode requires a fresh nonce and a
	// valid ticket: a captured hello replayed after the nonce cache
	// expires (or a restart) carries no ticket the attacker can mint,
	// so it cannot re-dial or re-deliver early data. Without early
	// acceptance the client resends the target under FS keys. Mux has
	// no early data; its flag reports the same condition.
	identity := pskFingerprint(hi.psk)
	freshNonce, nonceOwner := nonceCache.checkAndRecordOwned(hi.nonce, identity)
	earlyAccepted := freshNonce && validTicket(hi.ticket, hi.psk, clientIP, hi.helloC[2])
	// The reply below must carry the freshness flag, so the record
	// precedes early-record AEAD verification and FS proof.
	// releaseNonce rolls the record back (once, and only if this
	// session recorded it) when admission fails before the
	// early record validates, so a captured hello alone cannot
	// burn the nonce. consumeNonce marks the record as spent
	// once the early record has validated and its target may
	// dial: from there a rollback would let the same captured
	// hello dial again on every replay.
	released := false
	consumed := false
	releaseNonce := func() {
		if freshNonce && !released && !consumed {
			released = true
			nonceCache.unrecordOwned(hi.nonce, identity, nonceOwner)
		}
	}
	consumeNonce := func() { consumed = true }
	helloTime := time.Now()
	sk := deriveKeys(hi.psk, hi.helloC, ephS, nil, shared)
	clear(shared)
	padLen, padErr := commonPadLenErr()
	var reply []byte
	if padErr == nil {
		reply, padErr = buildReply(hi.psk, hi.helloC, nil, ephS,
			clientIP, earlyAccepted, freshNonce, padLen)
	}
	if padErr != nil {
		releaseNonce()
		sk.c2s.zeroize()
		sk.s2c.zeroize()
		sk.earlyC2S.zeroize()
		sk.earlyS2C.zeroize()
		sk.hello.zeroize()
		c.Close()
		return
	}
	// The handshake deadline is absolute from acceptance:
	// the reply write and the FS proof share the same
	// bound the hello read started under, instead of
	// each stage minting a fresh window.
	handshakeDeadline := acceptTime.Add(handshakeTimeout)
	c.SetWriteDeadline(handshakeDeadline)
	if n, err := c.Write(reply); err != nil {
		// Rollback only when no reply byte reached
		// the wire: a partial write already delivered
		// part of a reply carrying a minted ticket,
		// and rolling the record back would let the
		// same captured hello mint another.
		if n == 0 {
			releaseNonce()
		}
		sk.c2s.zeroize()
		sk.s2c.zeroize()
		sk.earlyC2S.zeroize()
		sk.earlyS2C.zeroize()
		sk.hello.zeroize()
		c.Close()
		return
	}
	// The written reply carries a minted ticket when the
	// nonce was fresh, so the record stands from here:
	// rolling it back on a later proof failure would let
	// the same captured hello mint another ticket on
	// every replay. Rollback remains for a reply that
	// never reached the wire.
	consumeNonce()
	replyTime := time.Now()
	statInc("tcp_hs_ok")
	if hi.helloC[2] == modeMux {
		rec, recErr := newRecordWriterErr(sk, &sk.s2c,
			muxRecordMaxData)
		if recErr != nil {
			sk.c2s.zeroize()
			sk.s2c.zeroize()
			sk.earlyC2S.zeroize()
			sk.earlyS2C.zeroize()
			sk.hello.zeroize()
			c.Close()
			return
		}
		tuneTrunkTCP(c)
		trunk := &muxTrunk{
			conn: c, br: br, sk: sk, clientIP: clientIP, helloTime: helloTime,
			handshakeDeadline: handshakeDeadline,
			releaseNonce:      releaseNonce,
			releaseUnauth:     releaseUnauth,
			streams:           map[uint32]*muxStream{},
			pending:           map[uint32]*muxPending{},
			dead:              make(chan struct{}),
			drained:           make(chan struct{}),
		}
		trunk.initIPAccounting(clientIP)
		trunk.writer = &muxWriter{
			trunk: trunk, winPending: map[uint32]uint32{},
			queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
			deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
			rec: rec,
		}
		trunk.nat = newNATTable(clientIP, muxFrameMaxData, nil)
		trunk.nat.sendCharged = func(addrEncoded, payload []byte,
			charge *natCharge) bool {
			data := append(append([]byte{}, addrEncoded...), payload...)
			return trunk.writer.enqueueControlCustody(
				muxEncode(0, muxUDPDG, 0, data), charge)
		}
		// Early keys are not used on mux trunks.
		sk.earlyC2S.zeroize()
		sk.earlyS2C.zeroize()
		sk.hello.zeroize()
		trunk.run()
		return
	}
	handleSingle(c, br, sk, clientIP, earlyAccepted, helloTime,
		replyTime, handshakeDeadline, releaseNonce, consumeNonce,
		releaseUnauth)
}

// ---- UDP ----

// Stream bytes per DATA datagram. Clients reject larger chunks, so
// this is a wire constant, not merely the datagram-size budget.
const udpDataMax = 1200

type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	rate   float64 // bytes per second
	burst  float64
}

func (tb *tokenBucket) tryTake(n int) bool {
	if tb == nil || tb.rate <= 0 {
		return true
	}
	now := time.Now()
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.tokens += now.Sub(tb.last).Seconds() * tb.rate
	if tb.tokens > tb.burst {
		tb.tokens = tb.burst
	}
	tb.last = now
	if tb.tokens < float64(n) {
		return false
	}
	tb.tokens -= float64(n)
	return true
}

// refund returns tokens taken for a send that did not happen, so a
// later stage's failure cannot burn an earlier bucket's budget.
func (tb *tokenBucket) refund(n int) {
	if tb == nil || tb.rate <= 0 {
		return
	}
	tb.mu.Lock()
	tb.tokens += float64(n)
	if tb.tokens > tb.burst {
		tb.tokens = tb.burst
	}
	tb.mu.Unlock()
}

var udpGlobalBucket *tokenBucket

// udpControlBucket bounds aggregate server control datagrams (ACK,
// STATUS, RST, CHALLENGE) so reflection-style floods stay capped even
// across sessions.
var udpControlBucket = &tokenBucket{
	tokens: 256 << 10, last: time.Now(), rate: 4 << 20, burst: 256 << 10,
}

type udpEvent struct {
	pkt  []byte
	addr *net.UDPAddr
}

type udpPkt struct {
	seq       uint64
	data      []byte // stream bytes (nil for FIN)
	fin       bool
	wire      []byte
	sentAt    time.Time // zero until the packet reaches the wire
	sendTs    uint32    // timestamp stamped in the data prefix
	firstSent time.Time
	retries   int
	early     bool
	// urgent marks a udpMuxCtrl packet: exempt from pacing and
	// the inflight window (bounded debt), dispatched out of band
	// by the receiver.
	urgent bool
	// urgentWire is the on-wire length charged to the urgent
	// bound and rate bucket. Charging payload bytes let
	// padding and prefix overhead exceed the stated bound.
	urgentWire int
	// essentialFrames are the exact essential frame bytes in
	// this packet, removed from the coalesce index on ACK.
	essentialFrames []essentialInFlightKey
	// essentialFirst is the earliest shed time of an
	// essential frame this packet carries out of the
	// retry queue, zero when it carries none. The retry
	// deadline runs from that shed, not from the flush
	// that unpacked the entry into this packet: losing
	// it at admission let a frame shed near the deadline
	// ride in flight for a fresh interval, and a
	// duplicate coalescing behind this packet restarted
	// the clock again each cycle while the session
	// otherwise progressed. essentialStamps keeps the
	// shed time per frame, so delivery or supersession
	// of one frame prunes only its stamp and never
	// clears or keeps another frame's deadline by
	// association. essentialFirst is their minimum.
	essentialFirst  time.Time
	essentialStamps map[essentialInFlightKey]time.Time
	// charges are ASSOCIATE reply charges packetized
	// into this packet. They commit at the first
	// successful wire send, not at packetization: a
	// pre-wire drop (amplification race, write
	// failure) leaves the packet queued for
	// retransmit, and committing there refreshed the
	// destination for a reply that had not gone out.
	charges []*natCharge
}

type deliverItem struct {
	data []byte
	fin  bool
}

// ackChunk is one counted acked chunk in the seed interval.
// backlogged reports whether at least half a minimum window
// was still in flight or queued behind the chunk when it was
// acked, so delivery after it was demand-backed.
type ackChunk struct {
	at         time.Time
	bytes      int
	backlogged bool
}

type dialResult struct {
	conn net.Conn
	err  error
}

type migTriggerKey struct {
	typ byte
	seq uint64
}

// migCtrlTrigger is the exact control datagram last
// consumed as a migration trigger for one type: its
// counter and the candidate address that presented it.
// The per-type counter high-water mark alone cannot
// distinguish that datagram from a counter consumed on
// the peer path or suppressed from another address,
// and treating either as the standing candidate's
// trigger let a replay earn a re-challenge and burn
// the candidate's tries.
type migCtrlTrigger struct {
	counter uint64
	addr    string
}

// migAddrKey is the exact candidate address identity
// trigger records bind to.
func migAddrKey(addr *net.UDPAddr) string {
	return remoteIP(addr).String() + "/" +
		strconv.Itoa(addr.Port)
}

type udpSession struct {
	sid      []byte
	sidKey   string
	sk       *sessionKeys
	mode     byte
	clientIP netip.Addr
	// countedIP is the address charged in the per-IP session count;
	// migration moves the charge so close decrements the right entry.
	countedIP netip.Addr
	peer      *net.UDPAddr
	conn      udpPacketWriter

	helloNonce []byte
	ephC       []byte
	// helloC is the exact client hello transcript the
	// reply tag covers, nonce and ticket included. A
	// reply resend is bound to it: a repeated hello
	// with the same nonce and ephemeral but a different
	// ticket or padding is a different transcript, and
	// the cached reply does not validate against it.
	helloC     []byte
	replyDgram []byte
	// helloIP and helloPort are the immutable source
	// address the session hello arrived from. peer
	// moves on migration and is actor-owned, so the
	// resend path cannot read it.
	helloIP   netip.Addr
	helloPort int
	// peerIP and peerPort are the current peer address,
	// published under helloMu on migration: a repeated
	// hello earns a reply resend only from the current
	// peer address, which is the hello address until
	// migration moves it. The resend path cannot read
	// the actor-owned peer field.
	peerIP     netip.Addr
	peerPort   int
	helloMu    sync.Mutex
	lastResend time.Time
	resendCnt  int

	inbox        chan udpEvent
	targetChunks chan []byte
	targetDone   chan error
	natReplies   chan natReply
	// natReplyMu serializes reply enqueue against the
	// actor's exit drain, so a reply charge cannot land
	// in the queue after the drain that refunds queued
	// replies and strand unsettled.
	natReplyMu     sync.Mutex
	natReplyClosed bool
	dialResults    chan dialResult
	rstCh          chan byte
	muxOut         chan muxCtrlChunk
	muxCtrlOut     chan muxCtrlChunk
	done           chan struct{}
	runDone        chan struct{}
	closedFlag     atomic.Bool
	onClose        func(*udpSession)

	// UDP mux only: stream demultiplexer and the partial-frame buffer
	// for the u16 length-prefixed frame stream. Actor-owned.
	mux           *muxTrunk
	muxBuf        []byte
	muxFinPending bool

	validated    bool
	fsProven     bool
	fsProvenAtom atomic.Bool
	helloTime    time.Time
	replyTime    time.Time
	lastSeen     time.Time
	lastActivity atomic.Int64

	target       net.Conn
	targetWriter chan deliverItem
	dialed       bool
	dialing      bool
	statusCode   int // -1 unknown
	earlyTarget  []byte
	earlyAccept  bool // early DATA may be delivered (ticket + fresh nonce)
	canDialEarly bool // early dial allowed (udp-stream, fresh + ticket)
	canSendEarly bool // early s2c DATA allowed (see session setup)
	cookieValid  bool
	nat          *natTable
	// natFlushOnClose defers the NAT table close
	// until accepted writes settle, for a close that
	// follows datagrams forwarded in the same step
	// (stashed ASSOCIATE datagrams ahead of a
	// stashed RST).
	natFlushOnClose atomic.Bool

	// sender state (actor-owned)
	nextSeq uint64
	// maxSentSeq is the highest seq actually transmitted. ACKs are
	// clamped to it: clamping to nextSeq (the allocation counter)
	// let an ACK delete queued packets that never reached the wire.
	maxSentSeq uint64
	ctrlSeq    uint64
	sendBuf    []byte
	// sendSegs tracks the mux frames inside sendBuf, in order,
	// so a frame whose stream incarnation was replaced while
	// its bytes waited for packetization can be spliced out
	// before emission instead of crossing into the reused sid.
	// Plain stream bytes carry no segments.
	sendSegs     []sendSegment
	sendSegBytes int
	heldChunk    []byte
	heldEOF      bool
	finQueued    bool
	finSent      bool
	unacked      map[uint64]*udpPkt
	inflight     int
	cwnd         float64
	ssthresh     float64
	srtt         time.Duration
	rttvar       time.Duration
	rto          time.Duration
	// Delay-based congestion control state (SPECTER_UDP_CC=delay).
	minRTT   time.Duration
	minRTTAt time.Time
	// When baseline rise first deferred to a standing
	// queue, and when queueing last stood: rise
	// defers while queueing is recent, bounded by
	// the memory, so queue-inflated samples do not
	// ratchet the baseline blind.
	ccMinRTTFrozenSince time.Time
	ccQueueStoodAt      time.Time
	// Trough RTT: the smallest sample of the current
	// and previous short epochs. A trough at the
	// baseline proves any queue drains to zero, so
	// mean-sample excess is jitter or host delay, not
	// standing queue; a trough far past the baseline
	// for seconds, with the rate collapsed under its
	// peak, is a lengthened route the baseline must
	// follow instead of sealing the window against.
	ccTroughCur       time.Duration
	ccTroughPrev      time.Duration
	ccTroughAt        time.Time
	ccTroughHighSince time.Time
	ccRebaseAt        time.Time
	// Route suspect: a trough standing far past the
	// baseline at a stable value. A trough still
	// rising is a queue still building and a trough
	// falling is a queue draining; either re-arms
	// the suspect instead of re-baselining through
	// the queue. ccBaseFloor is the lowest baseline
	// seen recently, the anchor the share-probing
	// queue ceiling measures absorbed queue from.
	ccSuspectSince  time.Time
	ccSuspectTrough time.Duration
	ccSuspectBase   time.Duration
	ccBaseFloor     time.Duration
	ccBaseFloorAt   time.Time
	// Recovery peak: the proven peak a re-baseline
	// reset, kept briefly so pacing and estimate
	// rise probe at full gain while the estimate
	// stands far under it with no queue standing.
	ccRecoverPeak  float64
	ccRecoverUntil time.Time
	// ccEstPeak is the highest delivery-rate estimate
	// reached recently; a collapse far under it bounds
	// how long baseline rise may defer to a queue.
	ccEstPeak   float64
	ccEstPeakAt time.Time
	estRate     float64 // bottleneck delivery-rate estimate, bytes/s
	estPeakAt   time.Time
	// wireRatio is the recent wire bytes per payload
	// byte of data datagrams. The estimate counts
	// payload and the pacer charges wire, so small
	// packets (a 100-byte payload in a padded
	// datagram) need a pacing rate scaled by this
	// ratio or delivery lands under the estimate and
	// the estimate spirals down to the floor.
	wireRatio float64
	// ccStartup marks the ramp from the first seed
	// until a queue verdict ends it. Delivery
	// samples lag pacing by a round trip, so a
	// probe gain near unity ramps a cold long path
	// over minutes; startup paces and caps at twice
	// the estimate, and the first standing queue
	// returns both to their steady gains.
	ccStartup bool
	// ccEstDecayAt paces estimate decay to once per
	// round trip: decay per delivery sample compounds
	// at sample spacing, far inside one RTT, and a
	// sample systematically under the estimate by
	// cap or pacing construction spirals it to the
	// floor before the window can answer.
	ccEstDecayAt time.Time
	// Rise-rate bound for the estimate: the base it
	// may rise a probe gain past, and when that
	// window started.
	estRiseBase  float64
	estRiseAt    time.Time
	lastSample   float64 // most recent delivery-rate sample, bytes/s
	lastSampleAt time.Time
	lastRTTAt    time.Time
	// Delivery-rate accumulation: ackWinBytes counts acked
	// bytes after the chunk that started the interval
	// (ackWinStart, ackWinStartBytes uncounted), so an idle
	// or app-limited wait before that chunk does not dilute
	// the sample. ackWinChunks holds the counted chunks
	// while seeding, oldest first; the interval slides over
	// the most recent minimum window of counted bytes.
	// ackWinPausedAt is the last valid sample time when a
	// Karn-ambiguous chunk paused the seed interval.
	// ackWinKarnBound is the earliest effective seed anchor
	// after a pause: the pre-pause anchor shifted by the
	// ambiguous span, so sliding the counted window to the
	// resume chunk cannot compress bytes accumulated over
	// the pre-pause span into a near-zero interval. It
	// stands until a minimum window of proven post-pause
	// bytes (ackWinPostKarnBytes) has been counted on its
	// own spacing.
	ackWinBytes         int
	ackWinStart         time.Time
	ackWinStartBytes    int
	ackWinLastAt        time.Time
	ackWinChunks        []ackChunk
	ackWinPausedAt      time.Time
	ackWinKarnBound     time.Time
	ackWinPostKarnBytes int
	// ackWinStartBacklogged and ackWinAppBytes record
	// whether the interval anchor and the counted chunks
	// were demand-backed when acked. An interval anchored
	// or filled by unbacklogged delivery can span a demand
	// wait, which must not seed the estimate.
	ackWinStartBacklogged bool
	ackWinAppBytes        int
	lastDelayCut          time.Time
	lastLossAt            time.Time
	dupAcks               int
	lastAckNext           uint64
	lossMark              uint64
	peerRwnd              uint32
	pacerTokens           float64
	pacerLast             time.Time
	paceTimer             *time.Timer // actor-owned pacing wakeup
	fastRetxSeq           uint64
	fastRetxAt            time.Time
	persistProbe          bool
	lastPersist           time.Time
	lastCtrlSeq           map[byte]uint64
	dupAckLast            time.Time
	statusRepLast         time.Time

	// receiver state (actor-owned)
	expect       uint64
	pending      map[uint64][]byte
	pendingBytes int
	// Proven in-order receive rate, for scaling the
	// advertised receive window with the receive
	// BDP under a per-session memory bound. A fixed
	// window caps a fast long path at window/RTT
	// however much capacity the path proves.
	recvRate     float64
	recvRateAt   time.Time
	recvWinBytes int
	recvWinStart time.Time
	pendingFIN   map[uint64]bool
	// pendingCtrl marks received udpMuxCtrl seqs parked purely
	// for dedup/SACK: their frames were dispatched out of band
	// and contribute no byte-stream data.
	pendingCtrl map[uint64]bool
	// Unacked urgent (udpMuxCtrl) volume, bounded at queue time.
	urgentPkts int
	urgentByt  int
	// The single pacing-exempt token bucket, shared by every
	// exempt lane: retransmissions (tick, fast retransmit,
	// persist and tail probes), urgent control, and standalone
	// ACK/STATUS/RST datagrams all draw from it, so the lanes
	// together cannot exceed the refill rate however they
	// combine. ACK/STATUS/RST datagrams are gated on the
	// tokens above a reserve floor and charged in full (see
	// chargeExemptGate): forgiving the excess above the floor
	// let an ACK stream run at the global control rate on a
	// slow path, far past the aggregate refill. Separate
	// retransmit and urgent buckets each refilled at the
	// full rate and summed to multiples of it. Essential
	// control
	// spends only above the ACK charge floor, leaving that
	// reserve behind for WIN credit return and
	// retransmissions: driving the bucket negative let
	// essential churn re-spend every refill increment
	// before either gated lane could reach its gate.
	// Retransmissions and droppable control each spend
	// only above a one-maximum-datagram reserve left for
	// the other lane, so neither can skim refill
	// increments ahead of loss recovery or credit return.
	urgentTokens float64
	urgentLast   time.Time
	// essentialWaiting marks essential frames held in
	// retry; it stands exactly while the retry map is
	// non-empty, never for a shed droppable frame.
	// Droppable first transmissions spend only above the
	// essential gate while it stands and retransmissions
	// leave the full reserve behind, so refill increments
	// accumulate to the essential gate instead of being
	// skimmed by the lanes the reserve protects, while WIN
	// credit return still progresses from tokens above
	// that gate.
	essentialWaiting bool
	// essentialFairServedWin and essentialFairServedRetx
	// mark a WIN-carrying packet and a retransmission,
	// respectively, that reached the wire while essential
	// frames waited in retry. The next retry flush may then
	// spend below the fair reserve for that lane only: a
	// PING/PONG or data send does not serve a waiting WIN
	// packet, a data retransmission does not serve it
	// either, and a packet dropped before the wire serves
	// nothing. The flush consumes both turns once it
	// admits a packet; they clear with the retry map.
	essentialFairServedWin  bool
	essentialFairServedRetx bool
	// essentialFlushServed marks a competing lane (WIN,
	// retransmission, ACK, or STATUS) that reached the
	// wire while essential frames waited in retry, since
	// the last retry flush admission. essentialFlushDebt
	// arms when a flush then cannot admit a packet: the
	// flush is owed the next turn, and every other lane
	// leaves the flush gate affordable until it admits
	// one packet. Without the debt, small WIN and
	// retransmission supply alternating at their low
	// gates pinned the bucket below the flush gate on
	// every refill cycle, each serve staling or
	// consuming the turn the flush reserve waited for,
	// until the retry deadline. The debt clears on a
	// flush admission and when the retry queue drains.
	essentialFlushServed bool
	essentialFlushDebt   bool
	// essentialFlushDebtRetx marks the one
	// retransmission allowed below the flush debt
	// reserve per debt arming: a maximum-size
	// retransmission cannot leave the flush gate
	// affordable under the bucket cap, and loss
	// recovery must not wait behind a flush that
	// cannot admit yet. Further retransmissions wait
	// for the flush admission.
	essentialFlushDebtRetx bool
	// Served-turn snapshots: the waiting WIN credit and
	// gated retransmission count at the moment the turn was
	// served. A turn is one bounded reserve bypass for the
	// lane state that was served; credit or retransmissions
	// arriving afterwards make it stale, so a bypass earned
	// by an earlier WIN packet cannot be spent against a
	// later one that has not been served yet.
	servedWinCredit int64
	servedRetxCount int
	// ackWaiting marks a standalone ACK deferred at the
	// aggregate gate. Gated lanes then leave the ACK gate
	// affordable instead of skimming refill increments
	// ahead of it, so the deferred ACK is sent from the
	// refill it is waiting for and the lanes alternate.
	ackWaiting bool
	// statusWaiting marks a STATUS or RST datagram deferred
	// at the aggregate gate, with the same reserve
	// protection as a waiting ACK: without it, smaller
	// gated lanes skimmed every refill increment below the
	// STATUS gate and the deferred datagram starved behind
	// traffic it was meant to alternate with.
	statusWaiting bool
	// A deferred STATUS is retried from tick until it
	// sends: latching statusWaiting with no retry armed
	// raised the gated lanes' floors forever for a
	// datagram nobody would resend.
	statusPendingCode byte
	statusDeadline    time.Time
	// ackServedTurn and statusServedTurn mark a standalone
	// ACK or STATUS/RST that reached the wire. The next
	// gated lane may then spend below the charge floor
	// once: reserving the full ACK gate for every later
	// ACK made the essential flush budget zero at the cap
	// floor (tokens at the gate, reserve at the gate) and
	// a maximum-size WIN packet needed more than the cap,
	// so both starved behind an ACK supply that never
	// served a turn. One bounded bypass per served
	// datagram keeps the lanes alternating.
	ackServedTurn    bool
	statusServedTurn bool
	// ackWaitStatusServed marks a STATUS/RST that reached
	// the wire while an ACK was waiting, and
	// statusWaitAckServed an ACK that reached the wire
	// while a STATUS was waiting. Each lane gets one turn
	// against the waiting lane; after that turn the
	// waiting lane is age-protected and the other lane
	// leaves its full cross-floored need affordable
	// instead of skimming the refill increment below it
	// on every supply cycle. The marks clear when the
	// waiting lane sends.
	ackWaitStatusServed bool
	statusWaitAckServed bool
	// retxWaiting holds the seqs whose retransmission
	// attempt was gated, fast retransmit and persist and
	// tail probes included. A gated fast retransmission is
	// not RTO-due, so without this record the essential
	// retry flush could not see it waiting and spent the
	// refill increments its gate needed. Entries clear
	// when the packet is retransmitted or acknowledged.
	retxWaiting map[uint64]bool
	// retxWaitingOrder is the gated episodes in the
	// order they gated. Aging and protected turns follow
	// it, and a packet retransmitted and gated again
	// joins the tail as a new episode: ordering by seq
	// or by age alone let a small set of packets cycle
	// protection between themselves while an episode
	// that gated earlier never aged at all.
	retxWaitingOrder []uint64
	// retxWaitingAge counts byte-weighted competing
	// serves for every gated retransmission episode in
	// parallel. A maximum packet needs its wire length
	// above reserves that younger small lanes keep
	// re-arming at their lower gates, so under churn it
	// can wait while every smaller lane alternates
	// ahead of it. After enough competing bytes have
	// been served against its episode the packet is
	// age-protected: its next attempt needs only its
	// wire length and a smallest packet above zero in
	// the aggregate bucket, and a droppable packet also
	// needs the share bucket out of debt, charged in
	// full to both buckets, so a waiter gets one
	// bounded turn instead of starving. Aging in
	// parallel makes a whole gated pool eligible after
	// the same bounded competing volume instead of one
	// aging phase per packet; the turns themselves
	// still serialize in gated order (see
	// protectedRetx), so parallel eligibility cannot
	// stack share debt past one packet.
	retxWaitingAge map[uint64]int
	// protectedCompetingBytes counts competing
	// first-transmission and standalone-control bytes
	// served since the last protected turn, capped at
	// protectedTurnCompetingMaxBytes, and
	// protectedRationArmed marks that a protected
	// turn has been taken. The next protected turn
	// waits for the ration while a competing lane
	// waits: a whole pool becoming eligible in
	// parallel must not let protected turns repeat at
	// the refill rate while the lanes they bypassed
	// wait out the entire drain, since their gates
	// sit above the level a protected turn leaves
	// behind. Holding the turn lets refill accumulate
	// past the protected gate to those lanes' gates,
	// and their serves release the next turn, so the
	// drain and the bypassed lanes share the refill
	// instead of the drain taking all of it.
	protectedCompetingBytes int
	protectedRationArmed    bool
	// protectedWinServed and protectedEssentialServed
	// mark a WIN or essential packet attempted since
	// the last protected turn. While either lane
	// waits unserved through a turn, the ration rises
	// to the larger bound in protectedTurnHeld: the
	// plain ration can be met by standalone serves
	// alone while WIN credit and the essential flush
	// stay behind the standalone lanes' reserves.
	protectedWinServed       bool
	protectedEssentialServed bool
	// Droppable urgent transmissions, first and
	// retransmitted alike, have their own share of the
	// effective rate on top of the aggregate exempt
	// bucket, so a packed droppable stream cannot skim
	// the full exempt refill ahead of new data.
	droppableTokens float64
	droppableLast   time.Time
	// droppableRetxWaiting marks a droppable-containing
	// urgent packet whose retransmission is gated by the
	// share or aggregate bucket. Droppable first
	// transmissions shed while it stands, and other
	// retransmissions and essential control leave its gate
	// affordable, so no lane can skim refill increments
	// ahead of it. It persists until the retransmission
	// is served or the packet is acknowledged; clearing
	// it on tick let first transmissions and fast or
	// persist retransmissions skim ahead in the interval
	// before the next retransmit pass re-gated it.
	droppableRetxWaiting bool
	// Share-bucket alternation between droppable first
	// transmissions and droppable retransmissions: each
	// lane gets one send against the other, then leaves
	// the other's share gate affordable. Without it a
	// small-packet supply in either lane skimmed every
	// share refill increment ahead of a maximum packet
	// in the other, indefinitely.
	shareFirstServed bool
	shareRetxServed  bool
	// droppableRetxWinServed records that a WIN packet
	// reached the wire while a droppable retransmission
	// was gated. It is separate from the served WIN turn:
	// the essential flush spending that turn, or new
	// credit making it stale, must not strand the gated
	// retransmission above the bucket cap with the share
	// waiver already spent. The record is per
	// retransmission episode: it stands until that packet
	// sends or the hold drains, so a WIN supply cannot
	// re-waive the share gate and skim the refill ahead
	// of it, and serving WIN against one gated packet
	// does not strand the next gated packet behind a
	// turn it never received.
	droppableRetxWinServed bool
	// WIN credit shed at the urgent bound, re-granted once
	// urgent volume drains. Dropping it outright loses the
	// credit forever: grantPending was already consumed, and
	// a sender stopped at a zero window sends nothing that
	// would earn a later grant.
	shedWin map[uint32]shedWinEntry
	// Essential frames shed at the urgent bound, retried from
	// tick until queued or the deadline closes the session
	// honestly. Dropping a SYNACK/RST/SYNFAIL outright left
	// zombie streams the peer believed in another state.
	essentialRetry      map[essentialKey]essentialRetryEntry
	essentialRetryOrder []essentialKey
	// Exact essential frames already in flight, for O(1)
	// coalescing. Matching sid+type alone suppressed a new
	// incarnation's RST/SYNACK behind the old one's packet,
	// and scanning every unacked packet per flush was
	// quadratic under churn.
	essentialInFlight map[essentialInFlightKey]int
	recvFINSeq        uint64
	recvFIN           bool
	finArrivedAt      time.Time
	deliverQueue      []deliverItem
	// deliverBytes counts queued bytes plus bytes handed to the target
	// writer channel but not yet written; the writer goroutine
	// decrements it, hence atomic.
	deliverBytes atomic.Int64
	ackCount     int
	ackDeadline  time.Time
	lastEchoTs   uint32
	maxSeen      uint64
	dgramSeen    map[uint64]bool
	dgramMaxSeq  uint64

	earlyBytesIn, earlyDgramsIn   int
	earlyBytesOut, earlyDgramsOut int
	bytesRecv, bytesSent          atomic.Int64

	candidateAddr   *net.UDPAddr
	candidateNonce  []byte
	candidateExpiry time.Time
	lastChallenge   time.Time
	challengeTries  int
	// candidateTriggerLen is the wire length of the
	// datagram that earned the standing challenge,
	// the bound a tick re-challenge is sized against:
	// a challenge the buckets dropped or the path
	// lost is re-sent on the tick, since a consumed
	// RST/ASSOCIATE trigger is never re-presented.
	candidateTriggerLen int
	// candidateRST stashes an RST that triggered the
	// migration challenge. Its counter is consumed as a
	// trigger, so the peer will not resend it from the
	// new address; applying it once migration proves
	// the path keeps the close from being lost.
	// candidateRSTStash is how many stashed ASSOCIATE
	// datagrams preceded the RST: datagrams stashed
	// after it were sent after the close and are not
	// forwarded when the path is proven.
	candidateRST      bool
	candidateRSTStash int
	// candidateUDPDG stashes ASSOCIATE datagrams that
	// triggered or were suppressed during the migration
	// challenge, on the same terms as candidateRST:
	// their counters are consumed as triggers, so the
	// peer will not resend them from the new address,
	// and forwarding them before the path is proven
	// would let an unproven address inject datagrams.
	// They are delivered to the NAT table once, in
	// order, when PATHRESP proves the candidate, and
	// each sequence is recorded seen at stash time so a
	// replay after migration forwards nothing twice.
	// The stash is bounded; datagrams past the bound
	// are dropped as ordinary UDP loss.
	candidateUDPDG [][]byte
	// Datagrams that issued a challenge: their replays must not
	// issue another, even after the candidate expires. A set,
	// not just the last one: alternating two captured datagrams
	// otherwise re-squats the candidate slot and re-earns
	// amplification credit on every cycle. Each record
	// binds the exact candidate address that presented
	// the trigger: a re-challenge is that address
	// re-presenting its own trigger while its window
	// stands, never a later candidate replaying an
	// earlier candidate's datagram. Control triggers
	// keep one exact record per type beside the counter
	// high-water marks, for the same distinction.
	migTriggers     map[migTriggerKey]string
	migTriggerOrder []migTriggerKey
	migCtrlTriggers map[byte]migCtrlTrigger
	// migSuppressed holds exact RST/UDPDG triggers
	// suppressed only because another address held the
	// candidate slot. Consuming them through the
	// counter high-water mark or the datagram seen set
	// lost them for good: the peer does not resend a
	// close or a datagram it already sent, and after
	// the squatting candidate expired its replay read
	// as already consumed. The record instead keeps
	// the trigger un-consumed until the slot frees,
	// when it earns the challenge it was suppressed
	// from and is stashed for proof like any other
	// trigger. Bounded and expiring, since the
	// presenter is unproven.
	migSuppressed []migSuppressedTrigger
}

// migSuppressedTrigger is one RST or ASSOCIATE
// datagram suppressed by a standing candidate from a
// different address, kept exact: type, sequence,
// presenting address, payload, and the wire length
// that bounds its deferred challenge.
type migSuppressedTrigger struct {
	typ     byte
	seq     uint64
	addr    *net.UDPAddr
	data    []byte
	pktLen  int
	expires time.Time
}

const migSuppressedCap = 8

// reserveAmp atomically charges n bytes against the
// amplification allowance before the write, so concurrent
// senders cannot each pass a check against the same
// uncharged total and together exceed the cap. A failed
// write refunds the reservation: it must not burn
// allowance. Validated peers charge unconditionally, as
// the accounting still bounds a later unvalidated phase.
func (s *udpSession) reserveAmp(n int, validated bool) bool {
	if validated {
		s.bytesSent.Add(int64(n))
		return true
	}
	for {
		sent := s.bytesSent.Load()
		if sent+int64(n) > 3*s.bytesRecv.Load() {
			return false
		}
		if s.bytesSent.CompareAndSwap(sent, sent+int64(n)) {
			return true
		}
	}
}

func (s *udpSession) refundAmp(n int) {
	s.bytesSent.Add(-int64(n))
}

// sendRaw writes one datagram, enforcing the amplification cap until
// the peer is validated (FS proof or valid cookie): total bytes sent
// never exceed 3x authenticated bytes received. Every send type goes
// through here. Returns false when the cap drops the datagram.
func (s *udpSession) sendRaw(wire []byte, addr *net.UDPAddr) bool {
	sent, _ := s.sendRawAttempted(wire, addr)
	return sent
}

// sendRawAttempted is sendRaw reporting whether the
// write was attempted: an amplification reservation
// that fails here, after an earlier ampOK check passed,
// is a pre-wire drop a racing sender caused by charging
// the allowance in between, not a write error, and
// callers refunding pre-wire charges must not keep the
// charge for it.
func (s *udpSession) sendRawAttempted(wire []byte, addr *net.UDPAddr) (bool, bool) {
	if len(wire) == 0 {
		return false, false
	}
	if addr == nil {
		addr = s.peer
	}
	if !s.reserveAmp(len(wire), s.validated) {
		statInc("udp_amplification_drop")
		return false, false
	}
	if _, err := s.conn.WriteToUDP(wire, addr); err != nil {
		s.refundAmp(len(wire))
		return false, true
	}
	return true, true
}

// ampOK reports whether a datagram of this length passes the
// amplification cap, without sending or charging anything. Bucket
// charging happens only after this passes, so an amplification drop
// cannot burn global/control tokens.
func (s *udpSession) ampOK(n int) bool {
	return s.validated || s.bytesSent.Load()+int64(n) <= 3*s.bytesRecv.Load()
}

// sendControl sends a control datagram under the global egress
// bucket and the aggregate control bucket. Control traffic is
// charged to global egress like data: uncharged control/reply/RETRY
// paths would make the configured ceiling a data-only fiction.
func (s *udpSession) sendControl(wire []byte, addr *net.UDPAddr) bool {
	sent, _ := s.sendControlAttempted(wire, addr)
	return sent
}

// sendControlAttempted is sendControl reporting whether
// the datagram was attempted on the wire. A pre-wire drop
// (amplification or bucket) refunds the caller's exempt
// charge; a write error keeps it, so repeated failed
// attempts cannot ride the bucket for free.
func (s *udpSession) sendControlAttempted(wire []byte, addr *net.UDPAddr) (bool, bool) {
	if len(wire) == 0 || !s.ampOK(len(wire)) {
		if len(wire) > 0 {
			statInc("udp_amplification_drop")
		}
		return false, false
	}
	if !udpGlobalBucket.tryTake(len(wire)) {
		statInc("udp_global_bucket_drop")
		return false, false
	}
	if !udpControlBucket.tryTake(len(wire)) {
		udpGlobalBucket.refund(len(wire))
		statInc("udp_control_bucket_drop")
		return false, false
	}
	if sent, attempted := s.sendRawAttempted(wire, addr); !sent {
		udpGlobalBucket.refund(len(wire))
		udpControlBucket.refund(len(wire))
		return false, attempted
	}
	return true, true
}

// sendChallenge sends a migration challenge to an
// unproven candidate address. Amplification credit is
// per-address: the challenge is balanced against the
// triggering datagram from that same address alone
// (never longer than it), so neither the trigger nor
// the challenge touches the peer address's allowance.
// Crediting triggers to the session-wide allowance let
// datagrams from arbitrary candidate addresses inflate
// what could be sent to the peer, and charging the
// challenge against it let candidates spend the peer's
// allowance. The global and control buckets still apply.
func (s *udpSession) sendChallenge(wire []byte,
	addr *net.UDPAddr, triggerLen int) bool {
	if len(wire) == 0 || len(wire) > triggerLen {
		return false
	}
	if !udpGlobalBucket.tryTake(len(wire)) {
		statInc("udp_global_bucket_drop")
		return false
	}
	if !udpControlBucket.tryTake(len(wire)) {
		udpGlobalBucket.refund(len(wire))
		statInc("udp_control_bucket_drop")
		return false
	}
	if _, err := s.conn.WriteToUDP(wire, addr); err != nil {
		udpGlobalBucket.refund(len(wire))
		udpControlBucket.refund(len(wire))
		return false
	}
	return true
}

// sealDatagram builds a full datagram. ptData is the inner data (after dlen).
func (s *udpSession) sealDatagram(keys *dirKeys, typ byte, seq uint64, ptData []byte) []byte {
	if seq == 0 || keys.retired.Load() {
		return nil
	}
	total := 25 + 16 + 2 + len(ptData)
	pad := 0
	if total < udpMaxDatagram {
		pad = (64 - total%64) % 64
	}
	if total+pad > udpMaxDatagram {
		pad = udpMaxDatagram - total
	}
	pt := make([]byte, 2+len(ptData)+pad)
	binary.BigEndian.PutUint16(pt[0:2], uint16(len(ptData)))
	copy(pt[2:], ptData)
	wire := make([]byte, 0, total+pad)
	wire = append(wire, s.sid...)
	wire = append(wire, typ)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	wire = append(wire, sb[:]...)
	wire = keys.aead.Seal(wire, nonceFor(keys, seq), pt, s.sk.ad(1, typ, seq))
	return wire
}

// Receive-window bounds: the base window serves a
// slow or unproven path; proven receive rate grows
// it toward twice the receive BDP, under a
// per-session memory bound the delivery and reorder
// queues share.
const (
	udpRecvCapBase = 512 << 10
	udpRecvCapMax  = 16 << 20
	udpPendingMax  = 8192
)

// noteRecvBytes folds in-order delivered bytes into
// the proven receive-rate estimate. Actor goroutine
// only.
func (s *udpSession) noteRecvBytes(n int, now time.Time) {
	if n <= 0 {
		return
	}
	if s.recvWinStart.IsZero() {
		s.recvWinStart = now
	}
	s.recvWinBytes += n
	span := now.Sub(s.recvWinStart)
	if span < 20*time.Millisecond {
		return
	}
	inst := float64(s.recvWinBytes) / span.Seconds()
	if inst > s.recvRate {
		s.recvRate = inst
	} else {
		s.recvRate += (inst - s.recvRate) / 4
	}
	s.recvRateAt = now
	s.recvWinBytes = 0
	s.recvWinStart = now
}

// recvCap is the advertised-window ceiling: base
// plus twice the proven receive BDP. A receive-only
// session has no RTT sample of its own, and a stale
// sample describes a path the receive rate no
// longer proves: sizing from a 100ms floor there
// seals the window at base plus a fifth of the
// rate, so on a long path the window itself caps
// delivery near base/(RTT-200ms) however fast the
// link is. With no fresh RTT the effective delay
// floors at a second instead: the sender's own
// congestion window still bounds its queue, the
// advertised window only bounds receiver memory,
// and that stays under the per-session maximum. A
// stale proof decays back toward the base.
func (s *udpSession) recvCap() int {
	capBytes := udpRecvCapBase
	if s.recvRate > 0 && !s.recvRateAt.IsZero() &&
		time.Since(s.recvRateAt) < 5*time.Second {
		eff := s.srtt
		if s.minRTT > eff {
			eff = s.minRTT
		}
		freshRTT := !s.lastRTTAt.IsZero() &&
			time.Since(s.lastRTTAt) < 5*time.Second
		if !freshRTT {
			if eff < time.Second {
				eff = time.Second
			}
		} else if eff < 100*time.Millisecond {
			eff = 100 * time.Millisecond
		}
		want := udpRecvCapBase +
			int(s.recvRate*eff.Seconds()*2)
		if want > capBytes {
			capBytes = want
		}
	}
	if capBytes > udpRecvCapMax {
		capBytes = udpRecvCapMax
	}
	return capBytes
}

func (s *udpSession) ackFields() (ackNext, sack uint64, rwnd uint32) {
	ackNext = s.expect
	for i := uint64(0); i < 64; i++ {
		seq := s.expect + 1 + i
		if _, ok := s.pending[seq]; ok || s.pendingFIN[seq] || s.pendingCtrl[seq] {
			sack |= 1 << i
		}
	}
	used := s.pendingBytes + int(s.deliverBytes.Load())
	if capBytes := s.recvCap(); used < capBytes {
		rwnd = uint32(capBytes - used)
	}
	return ackNext, sack, rwnd
}

func (s *udpSession) dataPrefix() ([]byte, uint32) {
	ackNext, sack, rwnd := s.ackFields()
	p := make([]byte, 24)
	sendTs := uint32(time.Now().UnixMilli())
	binary.BigEndian.PutUint32(p[0:4], sendTs)
	binary.BigEndian.PutUint64(p[4:12], ackNext)
	binary.BigEndian.PutUint64(p[12:20], sack)
	binary.BigEndian.PutUint32(p[20:24], rwnd)
	return p, sendTs
}

// markSent records a packet's first wire transmission.
func (s *udpSession) markSent(pkt *udpPkt, now time.Time) {
	pkt.sentAt = now
	if pkt.seq > s.maxSentSeq {
		s.maxSentSeq = pkt.seq
	}
	for _, charge := range pkt.charges {
		charge.commit()
	}
	pkt.charges = nil
}

// nextCtrlSeq returns the wire seq for a control datagram: (type<<56)|counter.
// At the counter ceiling it closes the session and returns 0, which
// sealDatagram refuses, so no datagram is sent with a wrapped counter.
func (s *udpSession) nextCtrlSeq(typ byte) uint64 {
	if s.ctrlSeq+1 >= ctrlSeqCeiling {
		s.close()
		return 0
	}
	s.ctrlSeq++
	return uint64(typ)<<56 | s.ctrlSeq
}

// ackExemptFloor is the exempt-bucket level an
// ACK/STATUS/RST charge may not push below: the
// one-maximum-datagram reserve each gated lane leaves
// plus one maximum datagram for a gated packet, so a
// maximum-size retransmission or droppable packet stays
// affordable at the floor. Essential control leaves this
// same floor behind when it spends. Capping the charge
// at the retransmit reserve alone let an ACK stream pin
// the bucket there, below the droppable gate (wire length
// plus the reserve), so WIN credit return could never
// afford to send between ACKs and a bidirectional transfer
// stalled on credit the receiver was trying to return.
func ackExemptFloor() float64 {
	return 2 * udpMaxDatagram
}

// droppableReserveWaiting is the reserve a droppable
// packet leaves behind while essential frames wait in
// retry: the plain floor plus the smallest essential
// packet, so WIN progress cannot skim the refill
// increments the essential gate needs.
func droppableReserveWaiting() float64 {
	return ackExemptFloor() + float64(paddedWireLen(24))
}

// ackExemptFloorWaiting is the ACK/STATUS/RST charge floor
// while essential frames wait in retry: the highest gate
// any competing lane must reach in that state, a
// maximum-size droppable packet above its waiting
// reserve. An ACK stream pinning the bucket at a lower
// floor consumed every refill increment above it, so a
// packed WIN packet and the essential retry flush (which
// leaves this gate affordable) could both wait forever
// behind ACK charges; pinning here leaves the gate
// itself affordable.
func ackExemptFloorWaiting() float64 {
	return droppableReserveWaiting() + udpMaxDatagram
}

// exemptCapFloor is the smallest exempt bucket cap. It
// stays two smallest packets above the waiting ACK charge
// floor: one ACK datagram of real charge headroom and one
// essential packet of retry-flush budget above the fair
// reserve. A cap at the waiting charge floor made the
// ACK/STATUS/RST charge identically zero in that state
// and the maximum-size droppable gate unreachable; at
// this floor one ACK charge from a full bucket is real
// and still leaves every maximum-size gate affordable.
func exemptCapFloor() float64 {
	return ackExemptFloorWaiting() +
		2*float64(paddedWireLen(24))
}

// ackChargeFloor is the current ACK/STATUS/RST charge
// floor: the plain floor, raised to the highest competing
// gate while essential frames wait in retry, and to the
// owed WIN gate while a WIN first turn is owed, so an
// ACK supply cannot pin the bucket below either gate.
func (s *udpSession) ackChargeFloor() float64 {
	floor := ackExemptFloor()
	if s.essentialWaiting {
		floor = ackExemptFloorWaiting()
	}
	if r := s.owedWinReserve(); r > floor {
		floor = r
	}
	return floor
}

// ackGate is the bucket level a standalone ACK needs
// before it may send: its wire length above the charge
// floor, so sending leaves the floor affordable for the
// gated lanes. While an ACK waits at this gate, gated
// lanes leave the gate itself affordable.
func (s *udpSession) ackGate() float64 {
	return s.ackChargeFloor() + float64(paddedWireLen(24))
}

// droppableRetxGateMax is the highest aggregate gate a
// droppable retransmission must reach: a maximum-size
// packet above the reserve retransmissions leave in the
// current state. Lanes that would skim refill ahead of a
// waiting droppable retransmission leave this level
// affordable, whatever their own packet size.
func (s *udpSession) droppableRetxGateMax() float64 {
	if s.essentialWaiting {
		return udpMaxDatagram + ackExemptFloor()
	}
	return 2 * udpMaxDatagram
}

// sendBufWinCredit totals WIN credit in send-buffer
// segments. Custody of a gathered WIN chunk ends the
// writer's gathered count when the actor appends it,
// and the credit then waits in the send buffer: without
// counting it here, waiting-credit checks went blind to
// it between custody transfer and packetization, and
// reserves measured against a smaller waiting total.
func (s *udpSession) sendBufWinCredit() int64 {
	var total int64
	off := 0
	for _, seg := range s.sendSegs {
		// Only an uncommitted segment is a whole frame at a
		// known offset. A committed segment is the remainder
		// of a partially packetized frame (or untracked
		// bytes): parsing its payload as a frame header
		// would invent WIN credit from stream data.
		if !seg.committed && seg.n == 14 &&
			off+seg.n <= len(s.sendBuf) {
			frame := s.sendBuf[off+2 : off+seg.n]
			if frame[4] == muxWIN && frame[5] == 0 &&
				binary.BigEndian.Uint16(frame[6:8]) == 4 {
				total += int64(
					binary.BigEndian.Uint32(frame[8:12]))
			}
		}
		off += seg.n
	}
	return total
}

// winWaiting reports whether WIN credit is waiting for
// the exempt refill: held shed credit, pending writer
// credit, a gathered WIN frame the writer still holds,
// a WIN frame in the writer control queue, or WIN
// credit the actor holds in its send buffer.
// PING/PONG keepalives do not count: they are droppable
// and their send does not serve credit return.
func (s *udpSession) winWaiting() bool {
	if len(s.shedWin) > 0 || s.sendBufWinCredit() > 0 {
		return true
	}
	if s.mux != nil {
		s.mux.writer.mu.Lock()
		defer s.mux.writer.mu.Unlock()
		if s.mux.writer.winGathered > 0 {
			return true
		}
		for _, credit := range s.mux.writer.winPending {
			if credit > 0 {
				return true
			}
		}
		for _, cf := range s.mux.writer.control {
			if len(cf.frame) >= 8 && cf.frame[4] == muxWIN {
				return true
			}
		}
	}
	return false
}

// urgentHalfBound reports whether unacked urgent volume
// is at half its bound, where droppable first
// transmissions shed and held shed WIN credit and the
// essential retry flush normally wait for volume to
// drain.
func (s *udpSession) urgentHalfBound() bool {
	return s.urgentPkts >= urgentMaxPkts/2 ||
		s.urgentByt >= urgentMaxByt/2
}

// winVolumeBlocked reports whether waiting WIN credit
// cannot send however far the exempt bucket refills:
// urgent volume is at the half bound a smallest WIN
// packet would cross, and no owed WIN first turn exempts
// that packet from the bound. Reserving the WIN gate
// against retransmissions in this state deadlocks all
// three lanes at the slow-rate cap: the essential flush
// and the WIN packet wait on volume draining, a
// maximum-size retransmission leaving the 3968-byte WIN
// gate needs 5248 bytes against a 4224-byte cap, and no
// competing serve ever ages the gated pool to its
// protected turn. Volume drains through the
// acknowledgements a retransmission elicits, so the
// retransmission is the lane that must move first.
func (s *udpSession) winVolumeBlocked() bool {
	if s.finSent || s.winFirstTurnOwed() {
		return false
	}
	return s.urgentPkts >= urgentMaxPkts/2 ||
		s.urgentByt+paddedWireLen(24) > urgentMaxByt/2
}

// essentialFlushVolumeBlocked reports whether the
// essential retry flush cannot admit a packet however
// far the bucket refills: urgent volume is at the half
// bound and no held shed WIN credit owed the first turn
// earns the blocking-SYNACK exception. The flush gate
// is not reserved against retransmissions in this
// state, for the same reason as the WIN gate above.
func (s *udpSession) essentialFlushVolumeBlocked() bool {
	return s.urgentHalfBound() && !s.shedWinFirstTurn()
}

// winGate is the bucket level a maximum-size WIN packet
// needs before it may send in the current state. Lanes
// spending ahead of waiting WIN credit leave this level
// affordable unless WIN has served its turn, so refill
// accumulates to the gate instead of being skimmed below
// it by smaller packets, whatever their size.
func (s *udpSession) winGate() float64 {
	if s.essentialWaiting {
		return ackExemptFloorWaiting()
	}
	return 2 * udpMaxDatagram
}

// statusGate is the bucket level a deferred STATUS/RST
// datagram needs before it may send, on the same terms as
// the ACK gate.
func (s *udpSession) statusGate() float64 {
	return s.ackGate()
}

// ackNeed is the bucket level a waiting ACK needs before
// it may send, including the cross floor a waiting STATUS
// imposes on its charge. Leaving only the charge floor
// let a smallest WIN or retransmission spend the refill
// increment above the floor on every cycle, so tokens
// never reached the level the ACK charge required.
func (s *udpSession) ackNeed() float64 {
	floor := s.ackChargeFloor()
	if s.statusWaiting && s.statusGate() > floor {
		floor = s.statusGate()
	}
	return floor + float64(paddedWireLen(24))
}

// statusNeed is ackNeed for a waiting STATUS/RST, with
// the cross floor a waiting ACK imposes on its charge.
func (s *udpSession) statusNeed() float64 {
	floor := s.ackChargeFloor()
	if s.ackWaiting && s.ackGate() > floor {
		floor = s.ackGate()
	}
	return floor + float64(paddedWireLen(1))
}

// ackReserve is the level gated lanes leave affordable
// for a waiting ACK: its full need, not the charge floor.
// A maximum-size gated packet then waits for the ACK to
// serve its turn, which releases the reserve for one
// bounded bypass, instead of skimming the increment the
// ACK is accumulating toward.
func (s *udpSession) ackReserve() float64 {
	if s.ackWaiting && !s.ackServedTurn {
		return s.ackNeed()
	}
	return 0
}

// statusReserve is ackReserve for a waiting STATUS/RST.
func (s *udpSession) statusReserve() float64 {
	if s.statusWaiting && !s.statusServedTurn {
		return s.statusNeed()
	}
	return 0
}

// gatedLaneWaiting reports whether a lane the ACK/STATUS
// served turn releases is waiting: WIN credit, a gated
// retransmission, or a gated droppable retransmission.
// The turn is owned by those lanes; the essential flush
// and essential first transmissions are not its
// beneficiaries while one of them waits.
func (s *udpSession) gatedLaneWaiting() bool {
	return s.winWaiting() || len(s.retxWaiting) > 0 ||
		s.droppableRetxWaiting
}

// ackReserveEssential is the level the essential flush and
// essential first transmissions leave affordable for a
// waiting ACK: the full gate, not the charge floor, and
// regardless of a served turn while a gated lane waits
// for that turn. Leaving only the floor let a smallest
// essential packet spend the refill increment above it
// on every tick, so tokens never reached the gate the
// tick-only ACK retry needed; spending the turn let the
// flush clear both served flags and left a maximum
// retransmission needing the reserve plus its wire
// length, more than the bucket cap, unreachable. With no
// gated lane waiting the flush is the beneficiary and
// the plain reserve applies.
func (s *udpSession) ackReserveEssential() float64 {
	if !s.ackWaiting {
		return 0
	}
	if s.ackServedTurn && !s.gatedLaneWaiting() {
		return s.ackReserve()
	}
	return s.ackNeed()
}

// statusReserveEssential is ackReserveEssential for a
// waiting STATUS.
func (s *udpSession) statusReserveEssential() float64 {
	if !s.statusWaiting {
		return 0
	}
	if s.statusServedTurn && !s.gatedLaneWaiting() {
		return s.statusReserve()
	}
	return s.statusNeed()
}

// essentialFlushGate is the bucket level the essential
// retry flush needs to admit one smallest packet while
// a competing lane waits unserved: the waiting WIN gate
// plus that packet's wire length.
func essentialFlushGate() float64 {
	return ackExemptFloorWaiting() + float64(paddedWireLen(24))
}

// flushDebtReserve is the level other lanes leave
// affordable while the essential retry flush is owed a
// turn, so refill accumulates to the flush gate instead
// of being spent at lower gates on every cycle.
func (s *udpSession) flushDebtReserve() float64 {
	if s.essentialWaiting && s.essentialFlushDebt {
		return essentialFlushGate()
	}
	return 0
}

// armEssentialFlushDebt arms the flush turn debt,
// restoring the one retransmission bypass below its
// reserve for the new arming.
func (s *udpSession) armEssentialFlushDebt() {
	if !s.essentialFlushDebt {
		s.essentialFlushDebt = true
		s.essentialFlushDebtRetx = false
	}
}

// noteEssentialFlushServe records a competing lane
// reaching the wire while essential frames wait in
// retry. The latch stands until a flush admission or
// the retry queue draining: new credit or a new gated
// retransmission does not stale it, and another lane's
// send does not consume it, or alternating supply could
// destroy the flush turn before the tick flush runs.
// One serve also ages every gated retransmission
// episode, weighted by the packet's wire length.
func (s *udpSession) noteEssentialFlushServe(wireLen int) {
	s.noteEssentialFlushLatch()
	s.noteRetxWaitingAge(wireLen)
}

// noteEssentialFlushLatch is noteEssentialFlushServe
// without the age unit, for a packet whose serve is
// already counted once by another lane mark: the age
// unit is one exempt-bucket packet reaching the wire,
// however many lanes that packet serves.
func (s *udpSession) noteEssentialFlushLatch() {
	if s.essentialWaiting {
		s.essentialFlushServed = true
	}
}

// retxAgeProtectUnits is the byte-weighted competing
// volume after which a gated retransmission is
// age-protected, in units of one smallest packet
// (retxAgeUnitBytes). One competing packet attempted
// on the wire contributes its wire length in units,
// rounded up, so the threshold is sixteen units of
// competing volume rather than a serve count or a fixed
// byte total: sixteen smallest packets, two maximum
// packets, or a mix crossing sixteen units at a
// different byte total age every gated episode to
// protection. Competing serves are
// charged to the aggregate bucket, so that volume is
// refill-bounded however the supply is packed, and a
// gated pool becomes eligible within the refill time
// of the threshold volume instead of one such phase
// per packet. Eligibility alone spends nothing: the
// protected turn still charges both buckets in full
// and serializes (see protectedRetx), which is what
// bounds the protected rate and the share debt.
const retxAgeProtectUnits = 16

// retxAgeUnitBytes is the wire length one age unit
// stands for: a smallest packet.
const retxAgeUnitBytes = 128

// syncRetxWaitingOrder prunes gated episodes whose
// packet was acknowledged and appends any waiting seq
// missing from the order, so the order always names
// exactly the waiting episodes. A dead episode holds
// no reserve and blocks no aging behind it.
func (s *udpSession) syncRetxWaitingOrder() {
	if len(s.retxWaitingOrder) == len(s.retxWaiting) {
		clean := true
		for _, seq := range s.retxWaitingOrder {
			if !s.retxWaiting[seq] || s.unacked[seq] == nil {
				clean = false
				break
			}
		}
		if clean {
			return
		}
	}
	kept := s.retxWaitingOrder[:0]
	seen := map[uint64]bool{}
	for _, seq := range s.retxWaitingOrder {
		if !s.retxWaiting[seq] || s.unacked[seq] == nil {
			delete(s.retxWaiting, seq)
			delete(s.retxWaitingAge, seq)
			continue
		}
		if !seen[seq] {
			kept = append(kept, seq)
			seen[seq] = true
		}
	}
	s.retxWaitingOrder = kept
	var missing []uint64
	for seq := range s.retxWaiting {
		if s.unacked[seq] == nil {
			delete(s.retxWaiting, seq)
			delete(s.retxWaitingAge, seq)
			continue
		}
		if !seen[seq] {
			missing = append(missing, seq)
		}
	}
	sort.Slice(missing, func(i, j int) bool {
		return missing[i] < missing[j]
	})
	s.retxWaitingOrder = append(s.retxWaitingOrder, missing...)
}

// removeRetxWaiting ends one gated episode.
func (s *udpSession) removeRetxWaiting(seq uint64) {
	delete(s.retxWaiting, seq)
	delete(s.retxWaitingAge, seq)
	for i, waiting := range s.retxWaitingOrder {
		if waiting == seq {
			s.retxWaitingOrder = append(
				s.retxWaitingOrder[:i],
				s.retxWaitingOrder[i+1:]...)
			break
		}
	}
}

// protectedRetx returns the one age-protected gated
// retransmission, if any: the earliest gated episode
// at or past the threshold. Only that packet may take
// a protected turn; any other eligible packet waits
// for its own turn behind it in gated order, so
// protected turns serialize instead of a whole pool
// bypassing the reserves and the share gate at once.
func (s *udpSession) protectedRetx() (uint64, *udpPkt, bool) {
	s.syncRetxWaitingOrder()
	for _, seq := range s.retxWaitingOrder {
		if s.retxWaitingAge[seq] >= retxAgeProtectUnits {
			return seq, s.unacked[seq], true
		}
	}
	return 0, nil, false
}

// protectedRetxGate is the aggregate bucket level the
// protected packet needs before it may send: its wire
// length and a smallest packet above zero.
func protectedRetxGate(pkt *udpPkt) float64 {
	return float64(len(pkt.wire) + paddedWireLen(24))
}

// protectedRetxReserve is the level every other spender
// leaves affordable while a protected packet waits, so
// a small packet spending at its own lower gate cannot
// skim the refill increment below the protected gate
// on every cycle and strand the oldest waiter behind
// the churn it already waited through. The protected
// packet's own attempt is the one spender exempt.
func (s *udpSession) protectedRetxReserve() float64 {
	if _, pkt, ok := s.protectedRetx(); ok {
		return protectedRetxGate(pkt)
	}
	return 0
}

// protectedTurnCompetingBytes is the competing
// first-transmission and standalone-control volume
// that must serve between protected turns while a
// competing lane waits: four smallest packets, so a
// maximum-size protected turn leaves at least a
// quarter of the refill it cycles on to the lanes it
// bypasses, however their supply is packed.
const protectedTurnCompetingBytes = 4 * retxAgeUnitBytes

// protectedTurnCompetingMaxBytes is the ration bound
// while WIN credit or essential retry waits unserved
// through a protected turn: the same competing
// volume that ages a gated episode to protection.
// The bound is an escape as well as a ration: under
// supply that keeps those lanes behind the
// standalone reserves however far refill accumulates,
// the drain still progresses once the competing
// lanes have taken this volume of refill.
const protectedTurnCompetingMaxBytes = retxAgeProtectUnits *
	retxAgeUnitBytes

// noteProtectedTurn arms the competing-serve ration
// for the next protected turn.
func (s *udpSession) noteProtectedTurn() {
	s.protectedRationArmed = true
	s.protectedCompetingBytes = 0
	s.protectedWinServed = false
	s.protectedEssentialServed = false
}

// noteProtectedCompetingServe counts one competing
// first-transmission or standalone-control packet
// attempted on the wire toward the ration between
// protected turns. Retransmissions do not count: the
// ration is the bypassed lanes' share of the refill,
// and a retransmission supply serving against the
// protected head must not release the next turn
// while those lanes still wait.
func (s *udpSession) noteProtectedCompetingServe(wireLen int) {
	if s.protectedCompetingBytes <
		protectedTurnCompetingMaxBytes {
		s.protectedCompetingBytes += wireLen
		if s.protectedCompetingBytes >
			protectedTurnCompetingMaxBytes {
			s.protectedCompetingBytes =
				protectedTurnCompetingMaxBytes
		}
	}
}

// protectedTurnHeld reports whether the next
// protected turn must wait for competing lanes to
// serve their ration of the refill. The protected
// gate stays reserved meanwhile, so refill
// accumulates past it to the waiting lanes' gates
// and they serve from that refill. With no competing
// lane waiting the ration does not hold the drain,
// and neither does a lane that cannot serve however
// far refill accumulates: essential retry and WIN
// credit behind the urgent-volume half bound or a
// sent FIN wait on volume draining or the close,
// not on tokens, and protected retransmissions are
// part of what elicits the acknowledgements that
// drain it. A WIN frame the protected packet itself
// carries serves the WIN lane, so waiting WIN credit
// alone does not hold that packet. Credit owed a WIN
// first turn is distinct from that frame, held shed
// credit and re-granted pending credit alike: the
// owed packet needs a smallest packet of share credit
// past the balance a protected turn leaves, so a
// WIN-carrying pool taking a turn whenever the share
// balance reached zero reset it one smallest packet
// short of that gate on every cycle and the owed
// credit never sent. The owed turn therefore
// interleaves ahead of the next protected turn,
// outside the competing ration, whose serves can be
// spent from accumulated aggregate tokens before the
// share refill affords the owed packet. It releases
// when the owed packet sends, when no credit waits
// for it, on a sent FIN, or when urgent volume is at
// the full bound and no WIN packet can queue until
// acknowledgements drain it.
func (s *udpSession) protectedTurnHeld(hasWin bool) bool {
	if s.winFirstTurnOwed() && s.winWaiting() &&
		!s.finSent && s.urgentPkts < urgentMaxPkts &&
		s.urgentByt+paddedWireLen(24) <= urgentMaxByt {
		return true
	}
	if !s.protectedRationArmed ||
		s.protectedCompetingBytes >=
			protectedTurnCompetingMaxBytes {
		return false
	}
	halfBound := s.urgentPkts >= urgentMaxPkts/2 ||
		s.urgentByt >= urgentMaxByt/2
	winHeld := s.winWaiting() && !hasWin && !s.finSent &&
		!(halfBound && !s.winFirstTurnOwed())
	essentialHeld := s.essentialWaiting && !s.finSent &&
		!(halfBound && !s.shedWinFirstTurn())
	if !s.ackWaiting && !s.statusWaiting &&
		!winHeld && !essentialHeld {
		return false
	}
	if s.protectedCompetingBytes <
		protectedTurnCompetingBytes {
		return true
	}
	// The plain ration is met, but WIN credit or
	// essential retry has waited through the turn
	// without serving: standalone serves alone must
	// not release the next turn while those lanes
	// stay behind the standalone reserves.
	return (winHeld && !s.protectedWinServed) ||
		(essentialHeld && !s.protectedEssentialServed)
}

// noteRetxWaitingAge ages every gated retransmission
// episode in parallel by one competing packet
// attempted on the wire, weighted by its wire length
// in smallest-packet units. The age unit stays one
// packet attempted, however many lanes it serves; the
// weight is what keeps a maximum-size supply from
// stretching eligibility to one refill phase per
// gated packet. Age caps at the threshold, so a long
// wait banks no credit past eligibility, and a packet
// retransmitted and gated again starts a fresh
// episode at the tail with no age carried over. A
// protected serve ages the episodes behind it like
// any competing packet, so eligibility renews across
// a draining pool; the serialized turn, the share
// debt bound, and the competing ration between turns
// are what keep that renewal refill-bound.
func (s *udpSession) noteRetxWaitingAge(wireLen int) {
	if len(s.retxWaiting) == 0 {
		return
	}
	s.syncRetxWaitingOrder()
	if len(s.retxWaitingOrder) == 0 {
		return
	}
	if s.retxWaitingAge == nil {
		s.retxWaitingAge = map[uint64]int{}
	}
	units := (wireLen + retxAgeUnitBytes - 1) /
		retxAgeUnitBytes
	if units < 1 {
		units = 1
	}
	for _, seq := range s.retxWaitingOrder {
		if age := s.retxWaitingAge[seq]; age <
			retxAgeProtectUnits {
			age += units
			if age > retxAgeProtectUnits {
				age = retxAgeProtectUnits
			}
			s.retxWaitingAge[seq] = age
		}
	}
}

// owedWinReserve is the level other lanes leave
// affordable while a WIN first transmission is owed
// the next share turn: a maximum-size mixed packet
// carrying that turn needs its wire length above the
// essential floor, and smaller packets spending at
// their own lower gates pinned the bucket below that
// gate and below the gated retransmission gate behind
// it, however far the share bucket refilled.
func (s *udpSession) owedWinReserve() float64 {
	if s.winFirstTurnOwed() {
		return udpMaxDatagram + ackExemptFloor()
	}
	return 0
}

// owedWinStandaloneReserve caps a waiting ACK or
// STATUS reserve against the packet carrying the owed
// WIN first turn. The packet may spend the reserve
// down to the standalone charge floor, and no lower:
// both standalone needs can sit at the bucket cap
// while essential frames wait, and standalone sends
// leave the bucket one smallest packet below that
// cap, so a reserve capped only at the cap minus the
// packet wire length still put a smallest owed packet
// above the level those sends leave behind. Sending
// the owed packet ends the episode, so the cap covers
// one packet and the standalone lane refills to its
// need behind it.
func (s *udpSession) owedWinStandaloneReserve(
	reserve float64, wireLen int, owed bool) float64 {
	if owed {
		cap := s.urgentTokenCap() - float64(wireLen)
		if floor := s.ackChargeFloor(); cap > floor {
			cap = floor
		}
		if reserve > cap {
			return cap
		}
	}
	return reserve
}

// flushStandaloneReserve caps a waiting ACK or STATUS
// reserve against an essential retry flush packet
// while the flush is owed a turn, on the same terms
// as the owed WIN packet: the flush may spend the
// reserve down to the standalone charge floor for
// the one admission that clears the debt. Without
// the cap, alternating ACK and STATUS supply keeps
// one full standalone need in the flush reserve at
// all times, the flush budget at the bucket cap is
// below one smallest packet, and the retry queue
// waits behind standalone sends that each leave the
// bucket below the flush gate.
func (s *udpSession) flushStandaloneReserve(
	reserve float64, fromRetry bool) float64 {
	if fromRetry && s.essentialFlushDebt {
		if floor := s.ackChargeFloor(); reserve > floor {
			return floor
		}
	}
	return reserve
}

// syncControlTurns clears served ACK/STATUS turns once no
// competing lane waits for them, so a turn earned against
// an earlier queue cannot release the reserve of a later,
// unrelated waiting episode.
func (s *udpSession) syncControlTurns() {
	if !s.essentialWaiting && !s.gatedLaneWaiting() {
		s.ackServedTurn = false
		s.statusServedTurn = false
	}
	if !s.ackWaiting {
		s.ackWaitStatusServed = false
	}
	if !s.statusWaiting {
		s.statusWaitAckServed = false
	}
	if !s.droppableRetxWaiting {
		s.shareFirstServed = false
		s.droppableRetxWinServed = false
	}
	// shareRetxServed is not cleared for want of
	// waiting WIN credit: credit arriving after the
	// retransmission served is still owed its turn
	// against this episode. The latch clears when
	// the episode drains (refreshRetxWaiting).
}

// shareFirstAllowed reports whether a droppable first
// transmission may spend share tokens while a droppable
// retransmission waits: one turn, then it leaves the
// retransmission's share gate affordable. New WIN credit
// arriving after a WIN send makes the WIN turn stale and
// re-exempted the next WIN packet from the retransmission
// hold, so a WIN supply skimmed the share refill ahead of
// a maximum mixed retransmission indefinitely.
func (s *udpSession) shareFirstAllowed(dropCharge int) bool {
	return s.shareFirstAllowedWin(dropCharge, false)
}

// shareFirstAllowedWin is shareFirstAllowed for a packet
// that may carry WIN credit. A WIN packet is exempt from
// the share gate until one has reached the wire against
// the current droppable hold: a maximum droppable
// retransmission's aggregate gate sits above the bucket
// cap while WIN credit waits unserved, and its share
// gate plus a smallest WIN packet exceeds the share
// burst, so gating the WIN packet on both deadlocked
// credit return and loss recovery behind each other.
// The WIN send makes the retransmission reachable, and
// the share gate then protects its refill until the
// hold drains. A WIN packet shed or dropped before the
// wire serves nothing and consumes no exemption.
func (s *udpSession) shareFirstAllowedWin(dropCharge int, hasWin bool) bool {
	if !s.droppableRetxWaiting || !s.shareFirstServed {
		return true
	}
	if hasWin && !s.droppableRetxWinServed {
		return true
	}
	return s.droppableTokens-float64(dropCharge) >=
		s.droppableRetxShareGate()
}

// winFirstTurnOwed reports whether a WIN first
// transmission is owed the next share turn against the
// droppable retransmission hold: a droppable
// retransmission has served since the last droppable
// first send, and the next gated retransmission leaves
// a smallest WIN packet's share charge affordable, so
// it cannot progress until a WIN packet sends. The
// owed packet must not shed behind the hold or leave
// the retransmission gate affordable in the aggregate
// bucket: a maximum-size packet leaving that gate
// needs more than the bucket cap, and the held credit
// re-granting and shedding again on every tick while
// the retransmission waits for its share turn is a
// deadlock, not alternation. One WIN send ends the
// owed state, so a WIN supply cannot skim behind it.
func (s *udpSession) winFirstTurnOwed() bool {
	return s.droppableRetxWaiting && s.shareRetxServed &&
		!s.shareFirstServed
}

// shedWinFirstTurn reports whether held shed WIN credit
// is owed a first-transmission turn against the
// droppable retransmission hold: a retransmission has
// served since the last droppable first send, and the
// held credit is distinct from any WIN frame a
// retransmission carried. Without the turn, a WIN
// retransmission supply refreshed the served WIN turn
// and the hold together, and the held credit shed
// behind both forever.
func (s *udpSession) shedWinFirstTurn() bool {
	return len(s.shedWin) > 0 && s.winFirstTurnOwed()
}

// owedWinPacket reports whether payload carries the WIN
// first transmission owed the next share turn. That one
// packet is the WIN lane's turn however it is packed:
// mixed with essential frames it does not shed its WIN
// frames behind the retransmission hold or the essential
// retry queue, queue behind the retry barrier, coalesce
// behind a duplicate essential frame, or shed at half
// the urgent bound, since the gated retransmission
// cannot progress until it sends and unacked volume
// cannot drain while it waits. Sending it ends the owed
// state, so the exemptions cover one packet per episode
// and a WIN or essential supply cannot skim behind them.
// The full urgent bound and the token and share gates
// still apply.
func (s *udpSession) owedWinPacket(payload []byte) bool {
	return payloadHasWin(payload) && s.winFirstTurnOwed()
}

// droppableRetxShareGate is the share charge of the
// largest gated droppable retransmission, the level
// droppable first transmissions leave affordable in the
// share bucket once they have had their turn against it.
func (s *udpSession) droppableRetxShareGate() float64 {
	gate := 0
	for seq := range s.retxWaiting {
		pkt := s.unacked[seq]
		if pkt != nil && pkt.urgent {
			if c := droppableShareCharge(pkt.data,
				len(pkt.wire)); c > gate {
				gate = c
			}
		}
	}
	return float64(gate)
}

// markAckServed records a served ACK turn only when a
// gated lane was waiting behind it: an ACK flood with no
// competing lane earns no bypass for lanes arriving later.
func (s *udpSession) markAckServed(wireLen int) {
	s.noteProtectedCompetingServe(wireLen)
	s.noteEssentialFlushServe(wireLen)
	if s.statusWaiting {
		s.statusWaitAckServed = true
	}
	if s.essentialWaiting || s.winWaiting() ||
		len(s.retxWaiting) > 0 || s.droppableRetxWaiting {
		s.ackServedTurn = true
	}
}

// markStatusServed is markAckServed for STATUS/RST.
func (s *udpSession) markStatusServed(wireLen int) {
	s.noteProtectedCompetingServe(wireLen)
	s.noteEssentialFlushServe(wireLen)
	if s.ackWaiting {
		s.ackWaitStatusServed = true
	}
	if s.essentialWaiting || s.winWaiting() ||
		len(s.retxWaiting) > 0 || s.droppableRetxWaiting {
		s.statusServedTurn = true
	}
}

// consumeControlTurns spends served ACK/STATUS turns once a
// gated lane has spent the bucket to the charge floor:
// the bypass is one packet, not a standing exemption.
func (s *udpSession) consumeControlTurns() {
	if s.urgentTokens <= s.ackChargeFloor() {
		s.ackServedTurn = false
		s.statusServedTurn = false
	}
}

// winWaitingCredit totals the WIN credit currently waiting:
// held shed credit, pending and gathered writer credit,
// and WIN frames in the writer control queue. It is the snapshot a served
// WIN turn is measured against, so credit arriving after
// the turn was served makes it stale.
func (s *udpSession) winWaitingCredit() int64 {
	var total int64
	for _, e := range s.shedWin {
		total += int64(e.credit)
	}
	total += s.sendBufWinCredit()
	if s.mux != nil {
		s.mux.writer.mu.Lock()
		defer s.mux.writer.mu.Unlock()
		total += s.mux.writer.winGatheredCredit
		for _, credit := range s.mux.writer.winPending {
			total += int64(credit)
		}
		for _, cf := range s.mux.writer.control {
			if len(cf.frame) >= 12 && cf.frame[4] == muxWIN {
				total += int64(binary.BigEndian.Uint32(cf.frame[8:12]))
			}
		}
	}
	return total
}

// markWinServed records that a WIN-carrying packet reached
// the wire, earning one bounded reserve bypass measured
// against the credit still waiting at that moment.
func (s *udpSession) markWinServed(wireLen int) {
	s.markWinServedCounted(true, wireLen)
}

// markWinServedCounted is markWinServed for a packet whose
// serve is already counted by another mark, so a
// WIN-carrying retransmission or control packet ages
// the waiting episodes once, not once per lane it
// serves.
func (s *udpSession) markWinServedCounted(countAge bool,
	wireLen int) {
	s.protectedWinServed = true
	if countAge {
		s.noteEssentialFlushServe(wireLen)
	} else {
		s.noteEssentialFlushLatch()
	}
	s.essentialFairServedWin = true
	s.servedWinCredit = s.winWaitingCredit()
	if s.droppableRetxWaiting {
		s.droppableRetxWinServed = true
	}
}

// markRetxServed records that a retransmission reached the
// wire, earning one bounded reserve bypass measured
// against the gated retransmissions still waiting.
func (s *udpSession) markRetxServed(wireLen int) {
	s.noteEssentialFlushServe(wireLen)
	s.essentialFairServedRetx = true
	s.servedRetxCount = len(s.retxWaiting)
}

// winTurnValid reports whether the served WIN turn still
// applies to the credit now waiting. Credit arriving after
// the turn was served makes it stale: the bypass was earned
// against the earlier waiting state, not the new credit.
func (s *udpSession) winTurnValid() bool {
	if !s.essentialFairServedWin {
		return false
	}
	if s.winWaitingCredit() > s.servedWinCredit {
		s.essentialFairServedWin = false
		return false
	}
	return true
}

// retxTurnValid is winTurnValid for the retransmission
// turn: a retransmission gated after the turn was served
// makes it stale.
func (s *udpSession) retxTurnValid() bool {
	if !s.essentialFairServedRetx {
		return false
	}
	if len(s.retxWaiting) > s.servedRetxCount {
		s.essentialFairServedRetx = false
		return false
	}
	return true
}

// consumeWinTurn spends the served WIN turn when a lane
// has just spent the bucket below the WIN gate: the bypass
// is one packet's worth of reserve, not a standing
// exemption other lanes can skim behind repeatedly.
func (s *udpSession) consumeWinTurn() {
	if s.urgentTokens < s.winGate() {
		s.essentialFairServedWin = false
	}
}

// markRetxWaiting records one gated retransmission
// attempt, holding droppable priority when the packet
// carries droppable frames.
func (s *udpSession) markRetxWaiting(pkt *udpPkt, dropCharge int) {
	if s.retxWaiting == nil {
		s.retxWaiting = map[uint64]bool{}
	}
	// Prune a hold whose packet was acknowledged since
	// it gated, so served state from that episode does
	// not leak into the one starting here.
	s.refreshRetxWaiting()
	if !s.retxWaiting[pkt.seq] {
		// A new episode joins the tail of the aging
		// order; a repeated attempt of an episode
		// already waiting keeps its place and age.
		s.retxWaitingOrder = append(s.retxWaitingOrder, pkt.seq)
	}
	s.retxWaiting[pkt.seq] = true
	if s.retxWaitingAge == nil {
		s.retxWaitingAge = map[uint64]int{}
	}
	if _, ok := s.retxWaitingAge[pkt.seq]; !ok {
		s.retxWaitingAge[pkt.seq] = 0
	}
	if dropCharge > 0 {
		if !s.droppableRetxWaiting {
			s.droppableRetxWinServed = false
		}
		s.droppableRetxWaiting = true
	}
}

// refreshRetxWaiting prunes retransmission-waiting state
// for packets that left the unacked set and recomputes
// the droppable hold from the waiting seqs that remain.
// A waiting droppable packet holds priority until it is
// retransmitted or acknowledged, however many ticks pass
// in between; serving one packet does not clear the hold
// of another still waiting behind it.
func (s *udpSession) refreshRetxWaiting() {
	s.syncRetxWaitingOrder()
	s.droppableRetxWaiting = false
	for seq := range s.retxWaiting {
		pkt := s.unacked[seq]
		if pkt != nil && pkt.urgent &&
			droppableShareCharge(pkt.data, len(pkt.wire)) > 0 {
			s.droppableRetxWaiting = true
			break
		}
	}
	if !s.droppableRetxWaiting {
		s.droppableRetxWinServed = false
		if !s.winWaiting() {
			// The share alternation latches belong
			// to the episode that just drained.
			// Leaving them set with no WIN credit
			// waiting crossed the owed WIN turn
			// into a later episode, where a newly
			// gated retransmission was share-gated
			// behind a WIN turn it had never
			// served against. Credit already
			// waiting at the drain keeps the latch:
			// the next gated packet is owed that
			// WIN turn.
			s.shareFirstServed = false
			s.shareRetxServed = false
		}
	}
}

// retxCompetingWaiting reports whether a retransmission
// lane is waiting for the exempt refill: a gated
// droppable retransmission, a gated retransmission
// attempt of any kind (fast retransmit and persist and
// tail probes included, none of which need be RTO-due),
// or an unacked data packet due for retransmission.
// Urgent control packets due for retransmission count
// only through a gated attempt: an essential packet's
// retransmission is the essential lane itself, and a
// droppable packet already attempted once holds its
// priority through the droppable hold, so neither blocks
// the essential flush reserve on its own.
func (s *udpSession) retxCompetingWaiting(now time.Time) bool {
	s.refreshRetxWaiting()
	if s.droppableRetxWaiting || len(s.retxWaiting) > 0 {
		return true
	}
	for _, pkt := range s.unacked {
		if !pkt.urgent &&
			(pkt.sentAt.IsZero() || now.Sub(pkt.sentAt) > s.rto) {
			return true
		}
	}
	return false
}

// dueUngatedRetx reports whether a data packet is due for
// retransmission but has not been gated yet, so it is
// invisible to the served-turn snapshot count. A stale
// served turn must not release the flush reserve against
// it: the flush spent its whole share and left the
// maximum retransmission below its gate.
func (s *udpSession) dueUngatedRetx(now time.Time) bool {
	for seq, pkt := range s.unacked {
		if !pkt.urgent && !s.retxWaiting[seq] &&
			(pkt.sentAt.IsZero() || now.Sub(pkt.sentAt) > s.rto) {
			return true
		}
	}
	return false
}

// syncEssentialWaiting restores the invariant that
// essentialWaiting stands exactly while essential frames
// are held in retry, and drops any fair-served turn once
// none wait.
func (s *udpSession) syncEssentialWaiting() {
	s.essentialWaiting = len(s.essentialRetry) > 0
	if !s.essentialWaiting {
		s.essentialFlushServed = false
		s.essentialFlushDebt = false
		s.essentialFlushDebtRetx = false
		// A served turn also bounds reserve bypasses
		// between WIN credit and retransmissions outside
		// the essential-retry state, so it stands while
		// that lane still waits and clears once it drains.
		if !s.winWaiting() {
			s.essentialFairServedWin = false
		}
		if len(s.retxWaiting) == 0 {
			s.essentialFairServedRetx = false
		}
	}
	s.syncControlTurns()
}

// payloadHasWin reports whether a packed control payload
// carries a WIN frame.
func payloadHasWin(payload []byte) bool {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return false
	}
	for _, f := range frames {
		if len(f) >= 8 && f[4] == muxWIN {
			return true
		}
	}
	return false
}

// chargeExemptGate charges one standalone control
// datagram (ACK, STATUS, RST) in full to the shared
// pacing-exempt bucket, admitted only when the tokens
// cover its wire length above the charge floor, so the
// sustained rate of these datagrams is bounded by the
// aggregate refill together with every other exempt lane
// and sending leaves the gated lanes' floor affordable.
// Forgiving the charge above the floor instead let an
// ACK stream send at the global control bucket rate on a
// path whose aggregate refill is a fraction of a
// datagram per second, escaping the aggregate bound
// entirely. While essential frames wait in retry the
// floor rises to the highest competing gate, so ACK
// charges cannot consume the refill increments a packed
// WIN packet and the essential flush need. The bucket
// cap floor stays above even the raised floor by two
// smallest packets, so a full bucket always admits one
// ACK and one smallest essential packet above the
// reserve. It reports whether the datagram may send and
// the token deficit when it may not.
func (s *udpSession) chargeExemptGate(wireLen int) (bool, float64) {
	// A waiting STATUS/RST keeps its gate affordable
	// against ACK charges, mirroring the floor STATUS
	// leaves for a waiting ACK.
	floor := 0.0
	if s.statusWaiting {
		// The STATUS served turn releases its reserve
		// for the gated lanes, not for the ACK datagram:
		// honoring it here gave one serve two bypasses.
		floor = s.statusGate()
		if s.statusWaitAckServed {
			// An ACK already had its turn against the
			// waiting STATUS: leave the STATUS
			// cross-floored need itself affordable, so
			// an ACK supply cannot skim the increment
			// below it on every cycle.
			floor += float64(paddedWireLen(1))
		}
	}
	if r := s.flushDebtReserve(); r > floor {
		// The flush is owed the next turn: the ACK
		// leaves the flush gate affordable instead of
		// spending the refill increment it waits for.
		floor = r
	}
	return s.chargeExemptGateAbove(wireLen, floor)
}

// chargeExemptGateAbove is chargeExemptGate with the tokens
// after the charge required to stay at or above floor.
// STATUS and RST pass the ACK gate while an ACK waits: their
// smaller wire length otherwise lets them skim the refill a
// deferred ACK is waiting for, on every re-request cycle.
func (s *udpSession) chargeExemptGateAbove(wireLen int, floor float64) (bool, float64) {
	s.urgentRefill(time.Now())
	if r := s.protectedRetxReserve(); r > floor {
		// A protected retransmission keeps its gate
		// affordable against standalone control too.
		floor = r
	}
	need := s.ackChargeFloor() + float64(wireLen)
	if f := floor + float64(wireLen); f > need {
		need = f
	}
	if s.urgentTokens < need {
		return false, need - s.urgentTokens
	}
	s.urgentTokens -= float64(wireLen)
	return true, 0
}

// refundExemptGate returns a chargeExemptGate charge for
// a datagram dropped before the wire, so the drop and
// its retry are charged once between them. A write error
// keeps the charge.
func (s *udpSession) refundExemptGate(wireLen int) {
	s.urgentTokens += float64(wireLen)
	if cap := s.urgentTokenCap(); s.urgentTokens > cap {
		s.urgentTokens = cap
	}
}

func (s *udpSession) sendACK() {
	s.sendACKMode(false)
}

// sendMigrationACK sends the ACK that confirms a path
// migration without waiting for the exempt gate, but
// charges it against the existing balance. Seeding the
// bucket to the ACK need instead minted the deficit on
// every migration, and migrations repeat at the
// challenge rate, so the exempt lanes could spend above
// their refill indefinitely by migrating. The bypass
// is bounded to one ACK packet of debt: it charges
// only from a non-negative balance, so the aggregate
// bucket never goes below one smallest packet under
// zero, and a migration confirming while that debt is
// still unpaid defers to the tick ACK retry like any
// gated ACK. One packet is also the most it can skim
// below a waiting lane's reserve, the protected gate
// included, and migrations repeat at most at the
// challenge rate, whose charge rate stays below the
// refill floor, so refill accumulation toward every
// waiting gate stays net positive. The send itself is
// the ACK lane's serve: it ages gated episodes, counts
// toward the protected-turn ration, and marks the
// served and cross-served turns, and it clears no
// other lane's waiting state.
func (s *udpSession) sendMigrationACK() {
	s.sendACKMode(true)
}

func (s *udpSession) sendACKMode(migration bool) {
	if !migration && !s.fsProven &&
		!((s.mode == modeUDPStream || s.mode == modeUDPMux) &&
			s.earlyAccept &&
			s.earlyDgramsIn > 0 &&
			!s.earlyExpired(time.Now())) {
		// Before FS proof a standalone ACK is sealed
		// under FS keys to a peer that has proved
		// nothing yet. It is owed only for accepted
		// early DATA inside the early window, in
		// udp-stream or udp-mux mode; the
		// earlyAccepted flag alone, with no early
		// DATA accepted, owes nothing. Other
		// pre-proof triggers (a replayed or duplicate
		// FS datagram, a deferred retry) draw no
		// FS-sealed traffic and latch no waiting
		// state: a latched ackWaiting from a replay
		// held the exempt lanes' reserves for a
		// datagram nobody was owed, until proof or
		// the proof deadline. A latch standing from
		// an ACK deferred inside the early window
		// clears here once that window expires: the
		// tick retry reaches this return, sends
		// nothing, and without the clear the latch
		// and its deadline held the reserves until
		// proof or the proof deadline.
		s.ackWaiting = false
		s.ackWaitStatusServed = false
		s.ackDeadline = time.Time{}
		return
	}
	ackNext, sack, rwnd := s.ackFields()
	d := make([]byte, 24)
	binary.BigEndian.PutUint64(d[0:8], ackNext)
	binary.BigEndian.PutUint64(d[8:16], sack)
	binary.BigEndian.PutUint32(d[16:20], rwnd)
	binary.BigEndian.PutUint32(d[20:24], s.lastEchoTs)
	wire := s.sealDatagram(&s.sk.s2c, udpACK, s.nextCtrlSeq(udpACK), d)
	// Standalone ACKs draw from the shared exempt bucket
	// in addition to the global and aggregate control
	// buckets in sendControl. Below the gate the ACK is
	// deferred and coalesced: ackWaiting holds the gated
	// lanes to leaving the ACK gate affordable, and the
	// deadline is the refill time for the actual deficit,
	// so the ACK sends from the refill it waited for
	// instead of escaping the aggregate bound.
	charged := false
	deficit := 0.0
	if migration {
		// Charge the existing balance once, without
		// waiting for the gate, but only from a
		// non-negative balance: the bypass debt is
		// one ACK packet, and a second migration
		// confirming before refill repays it defers
		// to the tick retry below instead of
		// stacking debt past the bound. Running the
		// gate check as well charged a second time
		// whenever the balance covered the gate.
		s.urgentRefill(time.Now())
		if s.urgentTokens >= 0 {
			s.urgentTokens -= float64(len(wire))
			charged = true
		} else {
			deficit = s.ackGate() - s.urgentTokens
		}
	} else if ok, d := s.chargeExemptGate(len(wire)); ok {
		charged = true
	} else {
		deficit = d
	}
	if !charged {
		if !s.ackWaiting {
			// A new waiting episode starts with no
			// cross-served turn: a STATUS serve
			// against an earlier ACK wait does not
			// age-protect this one.
			s.ackWaitStatusServed = false
		}
		s.ackWaiting = true
		// An unspent served turn stands across this
		// deferral: the turn was earned against a
		// competing lane that is still waiting, and
		// clearing it when the next ACK in a supply
		// defers re-armed the full reserve before
		// that lane could spend the turn, so
		// alternating ACK and STATUS supply kept a
		// full standalone reserve in every gated
		// lane's gate indefinitely. A turn with no
		// competing lane left is cleared by
		// syncControlTurns.
		wait := time.Duration(deficit / s.urgentRefillRate() *
			float64(time.Second))
		if wait < 10*time.Millisecond {
			wait = 10 * time.Millisecond
		}
		if wait > 250*time.Millisecond {
			// Recheck soon: the refill rate can rise
			// with the estimate, and a multi-second
			// deadline computed at the floor rate
			// would hold the ACK long past its need.
			wait = 250 * time.Millisecond
		}
		s.ackDeadline = time.Now().Add(wait)
		statInc("udp_ack_exempt_deferred")
		return
	}
	if sent, attempted := s.sendControlAttempted(wire, s.peer); sent {
		// Standalone control pays pacer debt like a
		// retransmission: exempt refill plus uncharged
		// pacer floor otherwise sums past the effective
		// rate on a collapsed estimate.
		s.pacerTakeUrgent(len(wire))
		s.ackWaiting = false
		s.markAckServed(len(wire))
		s.ackWaitStatusServed = false
		s.ackCount = 0
		s.ackDeadline = time.Time{}
	} else {
		if !attempted {
			s.refundExemptGate(len(wire))
		}
		// A write error keeps the charge but serves
		// no turn: the datagram never reached the
		// wire, so no lane was alternated with, and
		// a served flag earned earlier does not
		// survive the failed attempt to release the
		// reserve of the datagram now waiting. A
		// gate deferral above is different: no
		// attempt was made, and the unspent turn
		// stands across it.
		s.ackServedTurn = false
		if !s.ackWaiting {
			s.ackWaitStatusServed = false
		}
		s.ackWaiting = true
		if s.ackDeadline.IsZero() {
			s.ackDeadline = time.Now().Add(25 * time.Millisecond)
		}
	}
}

func (s *udpSession) sendStatus(code byte) {
	wire := s.sealDatagram(&s.sk.s2c, udpSTATUS, s.nextCtrlSeq(udpSTATUS), []byte{code})
	// Gated and charged like ACKs: STATUS re-sends
	// bypassing the bucket rode free beside a full bucket
	// of retransmissions and urgent control. Below the
	// gate the datagram defers to the tick retry. While
	// an ACK waits, STATUS leaves the ACK gate affordable;
	// the ACK served turn belongs to the gated lanes, not
	// to this datagram.
	floor := 0.0
	if s.ackWaiting {
		floor = s.ackGate()
		if s.ackWaitStatusServed {
			// A STATUS already had its turn against
			// the waiting ACK: leave the ACK
			// cross-floored need itself affordable, so
			// a STATUS supply cannot skim the
			// increment below it on every cycle while
			// the flush debt holds the ACK gate at
			// that need.
			floor += float64(paddedWireLen(24))
		}
	}
	if r := s.flushDebtReserve(); r > floor {
		floor = r
	}
	if ok, deficit := s.chargeExemptGateAbove(len(wire), floor); !ok {
		s.deferStatus(code, deficit)
		statInc("udp_status_exempt_deferred")
		return
	}
	if sent, attempted := s.sendControlAttempted(wire, s.peer); sent {
		s.pacerTakeUrgent(len(wire))
		s.statusWaiting = false
		s.statusDeadline = time.Time{}
		s.markStatusServed(len(wire))
		s.statusWaitAckServed = false
	} else {
		if !attempted {
			s.refundExemptGate(len(wire))
		}
		// A failed write serves no turn and clears
		// an earlier served flag, as with ACK; a
		// gate deferral keeps it.
		s.statusServedTurn = false
		s.deferStatus(code, float64(len(wire)))
	}
}

// deferStatus arms the tick retry for a STATUS that could
// not send, at the refill time for its deficit. An
// unspent served turn stands across the deferral, as
// with a deferred ACK.
func (s *udpSession) deferStatus(code byte, deficit float64) {
	if !s.statusWaiting {
		s.statusWaitAckServed = false
	}
	s.statusWaiting = true
	s.statusPendingCode = code
	wait := time.Duration(deficit / s.urgentRefillRate() *
		float64(time.Second))
	if wait < 10*time.Millisecond {
		wait = 10 * time.Millisecond
	}
	if wait > 250*time.Millisecond {
		wait = 250 * time.Millisecond
	}
	s.statusDeadline = time.Now().Add(wait)
}

func (s *udpSession) sendRST(code byte) {
	wire := s.sealDatagram(&s.sk.s2c, udpRST, s.nextCtrlSeq(udpRST), []byte{code})
	// Gated and charged on the same path as ACK and
	// STATUS. Below the gate the datagram is dropped and
	// the session teardown that follows the RST stands;
	// the peer recovers by timeout or a fresh hello. While
	// an ACK waits, RST leaves the ACK gate affordable.
	floor := 0.0
	if s.ackWaiting {
		floor = s.ackGate()
	}
	if ok, _ := s.chargeExemptGateAbove(len(wire), floor); !ok {
		// No latch: teardown follows the RST, and a
		// waiting flag nobody retries would raise the
		// gated lanes' floors for the session's rest.
		statInc("udp_rst_exempt_deferred")
		return
	}
	if sent, attempted := s.sendControlAttempted(wire, s.peer); sent {
		s.pacerTakeUrgent(len(wire))
		s.markStatusServed(len(wire))
	} else {
		if !attempted {
			s.refundExemptGate(len(wire))
		}
		// A failed RST serves no turn, and a served
		// flag earned earlier does not survive it to
		// release a waiting STATUS reserve.
		s.statusServedTurn = false
	}
}

// close tears the session down exactly once. The CAS guard (rather
// than sync.Once) lets trunk kill and session close call each other
// without deadlocking on re-entry.
func (s *udpSession) close() {
	if !s.closedFlag.CompareAndSwap(false, true) {
		return
	}
	close(s.done)
	if s.mux != nil {
		s.mux.kill()
	}
	if s.target != nil {
		s.target.Close()
		globalTargets.Add(-1)
	}
	if s.nat != nil {
		if s.natFlushOnClose.Load() {
			s.nat.closeAfterFlush(natQueueMaxAge +
				2*time.Second)
		} else {
			s.nat.close()
		}
	}
	globalStreams.Add(-1)
	if s.onClose != nil {
		s.onClose(s)
	}
	s.sk.c2s.zeroize()
	s.sk.s2c.zeroize()
	s.sk.earlyC2S.zeroize()
	s.sk.earlyS2C.zeroize()
	s.sk.hello.zeroize()
	statInc("udp_session_close")
}

func (s *udpSession) startDial(host string, port int) {
	if s.dialing || s.dialed {
		return
	}
	s.dialing = true
	// Snapshot the address before the goroutine: migration
	// rewrites s.clientIP on the actor while the dial runs.
	clientIP := s.clientIP
	go func() {
		conn, err := dialTarget("udp", clientIP, host, port)
		select {
		case s.dialResults <- dialResult{conn, err}:
		case <-s.done:
			if conn != nil {
				conn.Close()
			}
		}
	}()
}

func (s *udpSession) onDialResult(r dialResult) {
	s.dialing = false
	if r.err != nil {
		s.statusCode = int(classifyDialErr(r.err))
		s.sendStatus(byte(s.statusCode))
		return
	}
	if !reserveCounter(&globalTargets, globalTargetCap) {
		r.conn.Close()
		s.statusCode = statusGeneral
		s.sendStatus(statusGeneral)
		return
	}
	select {
	case <-s.done:
		r.conn.Close()
		globalTargets.Add(-1)
		return
	default:
	}
	s.target = r.conn
	s.dialed = true
	s.statusCode = statusOK
	tuneTCP(r.conn)
	s.targetWriter = make(chan deliverItem, 64)
	go s.targetWritePump()
	go s.targetReadPump()
	// Queued deliveries flush non-blockingly from tick, in order.
	s.sendStatus(statusOK)
	statInc("udp_stream_open")
}

func (s *udpSession) targetWritePump() {
	for {
		select {
		case item := <-s.targetWriter:
			if len(item.data) > 0 {
				s.target.SetWriteDeadline(time.Now().Add(30 * time.Second))
				_, err := s.target.Write(item.data)
				s.deliverBytes.Add(-int64(len(item.data)))
				if err != nil {
					// RST is allocated and sent by the actor goroutine.
					select {
					case s.rstCh <- statusGeneral:
					case <-s.done:
					}
					return
				}
			}
			if item.fin {
				closeWrite(s.target)
			}
		case <-s.done:
			return
		}
	}
}

func (s *udpSession) targetReadPump() {
	br := bufio.NewReaderSize(s.target, 64<<10)
	buf := make([]byte, 64<<10)
	for {
		deadline := time.Unix(0, s.lastActivity.Load()).Add(idleTimeout)
		if min := time.Now().Add(time.Second); deadline.Before(min) {
			deadline = min
		}
		s.target.SetReadDeadline(deadline)
		n, err := readBurst(br, buf)
		if n > 0 {
			s.lastActivity.Store(time.Now().UnixNano())
			chunk := append([]byte{}, buf[:n]...)
			select {
			case s.targetChunks <- chunk:
			case <-s.done:
				return
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() &&
				time.Since(time.Unix(0, s.lastActivity.Load())) < idleTimeout {
				continue
			}
			select {
			case s.targetDone <- err:
			case <-s.done:
			}
			return
		}
	}
}

// The delivery queue shares the receive-window
// memory bound: advertising a window the queue
// cannot hold would overflow it mid-stream.
const udpDeliverCap = udpRecvCapMax

// splitMuxFrames extracts complete u16 length-prefixed mux frames
// from buf, returning them and the unconsumed tail. A length outside
// [8, muxRecordMaxData] is a protocol violation (ok=false). The tail
// is bounded by one maximum frame, so buffering stays small.
func splitMuxFrames(buf []byte) (frames [][]byte, rest []byte, ok bool) {
	for len(buf) >= 2 {
		n := int(binary.BigEndian.Uint16(buf[0:2]))
		if n < 8 || n > muxRecordMaxData {
			return frames, buf, false
		}
		if len(buf) < 2+n {
			break
		}
		frames = append(frames, buf[2:2+n])
		buf = buf[2+n:]
	}
	return frames, buf, true
}

// parseMuxCtrlFrames splits a udpMuxCtrl payload (after the 24-byte
// prefix) into whole mux frames. Only control frame types are legal
// out of band, and only in the direction that sends them: SYN, RST,
// WIN, PING and PONG from the client; SYNACK, SYNFAIL, WIN, PING,
// PONG and RST from the server. DATA, FIN and UDPDG stay in the
// byte stream. The whole payload must be consumed by whole frames.
func parseMuxCtrlFrames(payload []byte, fromClient bool) ([][]byte, bool) {
	var frames [][]byte
	for len(payload) > 0 {
		if len(payload) < 2 {
			return nil, false
		}
		ln := int(binary.BigEndian.Uint16(payload[:2]))
		if ln < 8 || ln > muxRecordMaxData || 2+ln > len(payload) {
			return nil, false
		}
		frame := payload[2 : 2+ln]
		if 8+int(binary.BigEndian.Uint16(frame[6:8])) != ln {
			return nil, false
		}
		if fromClient {
			switch frame[4] {
			case muxSYN, muxRST, muxPING, muxPONG, muxWIN:
			default:
				return nil, false
			}
		} else {
			switch frame[4] {
			case muxSYNACK, muxSYNFAIL, muxWIN, muxPING, muxPONG, muxRST:
			default:
				return nil, false
			}
		}
		frames = append(frames, append([]byte{}, frame...))
		payload = payload[2+ln:]
	}
	return frames, len(frames) > 0
}

// isMuxCtrlFrame reports whether a server-to-client mux frame rides
// the udpMuxCtrl lane on a UDP carrier instead of the byte stream.
func isMuxCtrlFrame(frame []byte) bool {
	if len(frame) < 8 {
		return false
	}
	switch frame[4] {
	case muxSYNACK, muxSYNFAIL, muxWIN, muxPING, muxPONG, muxRST:
		return true
	}
	return false
}

// muxFeed demultiplexes inbound mux stream bytes in the session actor,
// preserving frame order. A session FIN half-closes the trunk: pumps
// stop, queued outbound frames drain through the writer into the
// send buffer, only then is the server FIN queued behind them, and
// the session closes once it is acknowledged (see tick/onAck).
func (s *udpSession) muxFeed(data []byte, fin bool) {
	if len(data) > 0 && s.mux != nil {
		s.muxBuf = append(s.muxBuf, data...)
		frames, rest, ok := splitMuxFrames(s.muxBuf)
		if !ok {
			statInc("udp_mux_bad_frame_len")
			s.mux.killSession()
			return
		}
		// Copy the tail so a large backing array is not retained.
		s.muxBuf = append([]byte{}, rest...)
		for _, frame := range frames {
			if !s.mux.handleFrame(frame) {
				statInc("udp_mux_protocol_violation")
				s.mux.killSession()
				return
			}
		}
	}
	if fin {
		if s.mux != nil {
			// Drain first: queued writer frames (and pump FIN
			// frames) must reach sendBuf before the session FIN
			// is queued, or DATA would race after FIN and be
			// discarded by the peer. The actor queues FIN when
			// the trunk signals drained.
			s.muxFinPending = true
			s.mux.beginDrain()
		} else {
			s.finQueued = true
			s.trySend()
		}
	}
}

// deliver queues stream bytes for the target in order. The queue is
// capped; overflow RSTs the session rather than growing without bound
// or dropping bytes mid-stream. UDP mux bytes demultiplex instead.
func (s *udpSession) deliver(data []byte, fin bool) {
	s.noteRecvBytes(len(data), time.Now())
	if s.mode == modeUDPMux {
		s.muxFeed(data, fin)
		return
	}
	if int(s.deliverBytes.Load())+len(data) > udpDeliverCap || len(s.deliverQueue) >= 16384 {
		statInc("udp_deliver_overflow")
		s.sendRST(statusGeneral)
		s.close()
		return
	}
	item := deliverItem{data: data, fin: fin}
	// Counted from enqueue until the writer has written it, whether it
	// waits in the queue or in the writer channel.
	s.deliverBytes.Add(int64(len(data)))
	if s.targetWriter != nil && len(s.deliverQueue) == 0 {
		select {
		case s.targetWriter <- item:
			return
		default:
		}
	}
	s.deliverQueue = append(s.deliverQueue, item)
}

// onDataSeq handles an in-order-or-parked DATA/FIN seq. Returns true if an
// immediate ACK should be sent.
func (s *udpSession) onDataSeq(seq uint64, data []byte, fin bool) bool {
	if seq > s.maxSeen {
		s.maxSeen = seq
	}
	if s.recvFIN && seq > s.recvFINSeq {
		// DATA after FIN is never delivered.
		statInc("udp_data_after_fin")
		return true
	}
	if seq < s.expect {
		return true // duplicate: immediate ACK
	}
	if seq == s.expect {
		s.expect++
		if fin {
			s.recvFIN = true
			s.recvFINSeq = seq
			s.finArrivedAt = time.Time{}
			s.deliver(nil, true)
			// Anything parked beyond the FIN is discarded.
			for pseq, chunk := range s.pending {
				if pseq > seq {
					s.pendingBytes -= len(chunk)
					delete(s.pending, pseq)
				}
			}
			for pseq := range s.pendingFIN {
				if pseq > seq {
					delete(s.pendingFIN, pseq)
				}
			}
			for pseq := range s.pendingCtrl {
				if pseq > seq {
					delete(s.pendingCtrl, pseq)
				}
			}
			return true
		} else if len(data) > 0 {
			s.deliver(data, false)
		}
		s.drainParked()
		return fin
	}
	// Future seq: park it (never splice over the hole).
	if fin {
		if !s.pendingFIN[seq] {
			if len(s.pending)+len(s.pendingFIN)+len(s.pendingCtrl) >= udpPendingMax {
				return true
			}
			s.pendingFIN[seq] = true
			if s.finArrivedAt.IsZero() {
				s.finArrivedAt = time.Now()
			}
		}
		return true
	}
	if _, exists := s.pending[seq]; exists {
		return true
	}
	if len(s.pending)+len(s.pendingFIN)+len(s.pendingCtrl) >= udpPendingMax || s.pendingBytes+len(data) > s.recvCap() {
		statInc("udp_pending_drop")
		return true
	}
	s.pending[seq] = data
	s.pendingBytes += len(data)
	return true // gap: immediate ACK with SACK
}

// drainParked delivers parked contiguous seqs starting at expect,
// stopping at FIN. udpMuxCtrl markers contribute no stream bytes:
// their frames were already dispatched out of band, so the marker
// only advances expect (and with it the cumulative ACK).
func (s *udpSession) drainParked() {
	for !s.recvFIN {
		if chunk, ok := s.pending[s.expect]; ok {
			delete(s.pending, s.expect)
			s.pendingBytes -= len(chunk)
			s.expect++
			s.deliver(chunk, false)
			continue
		}
		if s.pendingCtrl[s.expect] {
			delete(s.pendingCtrl, s.expect)
			s.expect++
			continue
		}
		if s.pendingFIN[s.expect] {
			delete(s.pendingFIN, s.expect)
			s.recvFIN = true
			s.recvFINSeq = s.expect
			s.finArrivedAt = time.Time{}
			s.expect++
			s.deliver(nil, true)
			// Anything parked beyond the FIN is discarded.
			for pseq, chunk := range s.pending {
				if pseq > s.recvFINSeq {
					s.pendingBytes -= len(chunk)
					delete(s.pending, pseq)
				}
			}
			for pseq := range s.pendingFIN {
				if pseq > s.recvFINSeq {
					delete(s.pendingFIN, pseq)
				}
			}
			for pseq := range s.pendingCtrl {
				if pseq > s.recvFINSeq {
					delete(s.pendingCtrl, pseq)
				}
			}
			continue
		}
		break
	}
}

// ---- delay-based congestion control ----
//
// Loss-based AIMD alone fills a slow link's modem buffer: RTT inflates
// to seconds, throughput oscillates, and interactive traffic sharing
// the link stalls. The delay mode keeps three estimates instead:
//   - minRTT: windowed minimum RTT, the propagation baseline.
//   - estRate: bottleneck delivery rate from ACK clocking (bytes acked
//     per window, max-filtered upward), a BBR-lite estimate.
//   - inflight cap: estRate*(minRTT+queueTarget) plus a small floor,
//     so queued bytes stay bounded even while cwnd probes upward. The
//     queueTarget term matters on fast paths: ACKs return on srtt,
//     not minRTT (delayed ACKs, scheduling, ms timestamp granularity),
//     so a cap of estRate*minRTT alone binds below the delivery rate
//     and the estimate can never discover more capacity.
// On top of that, RTT inflation past minRTT + max(25ms, minRTT/10)
// cuts cwnd and estRate multiplicatively (at most once per srtt, and
// not in the srtt after a loss event, whose inflated samples are
// retransmit artifacts, not queue) and exits slow start, before loss
// occurs. Cutting estRate is what drains an established queue: pacing
// runs at estRate*ccPaceGain, so a cwnd-only cut leaves the pacer
// injecting above line rate and the queue standing. The pacing
// probe gain must exceed wire-overhead plus ACK-window dilution
// (mux ACK clocking gaps eat several percent per window), or the
// delivery sample never exceeds the estimate and it cannot grow;
// 1.25 is the usual BBR probing gain. The delay cut removes the
// queue it creates. Loss halves cwnd as in AIMD mode but does not
// decay estRate (random loss says nothing about bottleneck rate);
// only an RTO trims it mildly. Retransmits bypass the pacer on token
// debt so recovery is never starved by a collapsed estimate.
// SPECTER_UDP_CC=aimd restores the legacy behavior exactly.

const (
	ccPaceGain = 1.25
	// ccWireRatio is the wire cost of a maximum-size
	// datagram per payload byte. The delivery
	// estimate counts payload bytes and the pacer
	// charges wire bytes, so a pacing gain under
	// this ratio delivers under the estimate and no
	// sample can prove more: a long path, whose
	// probe gain scales down toward unity, seals
	// far under the link. Probe and standing-queue
	// gain floors sit above the ratio plus
	// ACK-window dilution; the inflight cap bounds
	// the queue the larger gain can build.
	ccWireRatio       = float64(udpMaxDatagram) / float64(udpDataMax)
	ccProbeGainFloor  = 1.15
	ccStandingGainMin = 1.12
	ccQueueTarget     = 25 * time.Millisecond
	ccMinRTTWindow    = 10 * time.Second
	// ccInflightGain is the probe headroom on the
	// inflight cap while no queue stands: a cap of
	// exactly estRate*srtt delivers exactly the
	// estimate and no sample can prove more, so a
	// seeded-low estimate seals itself.
	ccInflightGain = 1.25
	// ccPaceDrain is the pacing gain under a full
	// queue target of trough excess: pacing below
	// the estimate drains the standing queue.
	ccPaceDrain = 0.9
	// ccQueueCeiling bounds the queue share probing
	// may absorb into the baseline, measured from
	// the lowest recent baseline: past it the
	// trough is a depression queue to drain, not a
	// route or a share to buy.
	ccQueueCeiling = 750 * time.Millisecond
	// ccMinRTTMemory bounds how long baseline rise
	// defers to a standing queue before a lengthened
	// route re-baselines anyway.
	ccMinRTTMemory = 5 * time.Minute
	// ccMinInflight is the smallest usable window: enough packets in
	// flight to clock ACKs and trigger fast retransmit, small enough
	// not to stand as queue on a slow link (16KiB is 320ms of queue
	// at 400 kb/s).
	ccMinInflight = 4 * udpDataMax
)

// ccInflightHardCap bounds inflight bytes and, through
// it, unacked packet count: the bound scales with the
// estimated BDP so a fast long path is not capped
// under its delivery rate by a fixed window, under a
// per-session memory bound.
func ccInflightHardCap(estRate float64,
	srtt time.Duration) int {
	hard := float64(2 << 20)
	if estRate > 0 && srtt > 0 {
		if want := estRate * srtt.Seconds() * 1.5; want > hard {
			hard = want
		}
	}
	if hard > 32<<20 {
		hard = 32 << 20
	}
	return int(hard)
}

// ccPacketHardCap bounds unacked packets at the byte
// bound's packet count with headroom for small
// packets, so the packet bound never binds first.
func ccPacketHardCap(estRate float64,
	srtt time.Duration) int {
	n := ccInflightHardCap(estRate, srtt) / udpDataMax * 2
	if n < 1024 {
		n = 1024
	}
	if n > 65536 {
		n = 65536
	}
	return n
}

// ccInflightCap bounds bytes in flight to the estimated BDP plus one
// queue-target worth of bytes and a floor scaled to the rate, so slow
// links keep a usable window without a standing queue and fast links
// are not capped below what cwnd/rwnd allow.
func ccInflightCap(estRate float64, minRTT, srtt time.Duration) int {
	if estRate <= 0 || minRTT <= 0 {
		// No estimate yet: bound slow start so the first bulk
		// transfer cannot flood a slow link's queue before the
		// first delivery sample lands.
		return 32 << 10
	}
	floor := estRate * 0.010
	queue := ccQueueTarget
	if minRTT > ccQueueTarget {
		// Long-baseline path: srtt inflation is real bottleneck
		// queue, and the estimate is a max-filtered peak that
		// already overstates the sustainable rate, so allow
		// only a small queue slice above BDP.
		queue = 0
		if floor < udpDataMax {
			floor = udpDataMax
		}
	} else if floor < 2*udpDataMax {
		floor = 2 * udpDataMax
	}
	if floor > 16<<10 {
		floor = 16 << 10
	}
	capF := estRate*(minRTT+queue).Seconds() + floor
	// ACK-clock floor on host-delay-dominated paths: when minRTT is
	// tiny, srtt inflation is scheduling/delayed-ACK delay, not
	// bottleneck queue, and a cap below estRate*srtt throttles
	// delivery below the estimate, which then decays toward the
	// throttled rate in a spiral. The cap must let ACKs clock at
	// ~90% of the estimated rate. Long-baseline paths keep the
	// strict BDP bound: there srtt inflation is real queue.
	if minRTT <= ccQueueTarget && srtt > minRTT {
		if ackClock := estRate * srtt.Seconds() * 0.9; ackClock > capF {
			capF = ackClock
		}
	}
	// Clamp in float space: converting an unbounded estimate to int
	// overflows on 32-bit builds before any int clamp can run.
	if hard := float64(ccInflightHardCap(estRate, srtt)); capF > hard {
		return int(hard)
	}
	cap := int(capF)
	if cap < ccMinInflight {
		cap = ccMinInflight
	}
	return cap
}

// ccTroughExcess is the fresh trough sample's excess
// over the baseline, or -1 with no fresh trough or
// baseline. It is the queue estimate: jitter moves
// srtt, a standing queue moves the trough.
func (s *udpSession) ccTroughExcess(now time.Time) time.Duration {
	trough := s.ccTrough()
	if trough <= 0 || s.minRTT <= 0 || s.ccTroughAt.IsZero() {
		return -1
	}
	fresh := 4 * s.srtt
	if fresh < time.Second {
		fresh = time.Second
	}
	if now.Sub(s.ccTroughAt) > fresh {
		return -1
	}
	return trough - s.minRTT
}

// ccJitterAllowance scales the queueing threshold to
// the sample spread: on a jittery path the trough
// minimum over a short epoch sits above propagation
// by a slice of the jitter, and srtt standing far
// above the trough is that jitter's shape. Half the
// spread, capped, absorbs it without blinding
// detection to a standing queue.
func (s *udpSession) ccJitterAllowance(now time.Time) time.Duration {
	trough := s.ccTrough()
	if trough <= 0 || s.srtt <= trough {
		return 0
	}
	allowance := (s.srtt - trough) / 2
	if allowance > ccQueueTarget {
		allowance = ccQueueTarget
	}
	return allowance
}

// ccQueueing reports whether the trough shows
// queueing beyond the target, as opposed to jitter
// or host delay. With no fresh trough it falls back
// to the srtt shape.
func (s *udpSession) ccQueueing(now time.Time) bool {
	if s.minRTT <= 0 {
		return false
	}
	if excess := s.ccTroughExcess(now); excess >= 0 {
		return excess > ccQueueTarget+
			s.ccJitterAllowance(now)
	}
	return s.ccQueueFactor(now) < 1
}

// ccSuspectStable reports the trough standing far
// past the baseline at a stable value for seconds:
// a queue this window sustains would drain or build
// under the cap and drain pacing in that span, so a
// stable deep trough is a queue other traffic holds
// or a route that lengthened, and share probing may
// clock it. A rising trough is a depression queue
// still building and a falling trough is one
// draining; neither is stable.
func (s *udpSession) ccSuspectStable(now time.Time) bool {
	return s.ccSuspectStableFor(now, 4*time.Second)
}

func (s *udpSession) ccSuspectStableFor(now time.Time,
	span time.Duration) bool {
	if s.ccSuspectSince.IsZero() ||
		now.Sub(s.ccSuspectSince) < span {
		return false
	}
	trough := s.ccTrough()
	excess := trough - s.minRTT
	if excess <= 0 {
		return false
	}
	// The rise band is wide: share probing itself
	// raises the trough as the window buys queue
	// share, and leaving the stable state on that
	// rise collapses the cap mid-probe. A
	// depression queue building fast re-arms the
	// suspect through the route-suspect band
	// before the stable span elapses, and the
	// re-baseline ceiling bounds absorption.
	return trough >= s.ccSuspectTrough-
		max(25*time.Millisecond, excess/4) &&
		trough <= s.ccSuspectTrough+
			max(25*time.Millisecond, excess/2)
}

// ccCapTime is the window time the inflight cap
// sizes from while queueing: srtt less the trough
// excess past the queue target, plus half the
// excess capped at 100ms. Sizing from the baseline
// alone throttles delivery to cap/srtt whenever
// srtt stands far above the baseline for reasons
// the trough does not carry, jitter spread above
// all: packets delayed by jitter occupy the window
// for srtt, so the window must clock srtt at the
// estimate less only the queue the trough proves.
// The excess slice clocks half the standing queue
// other traffic holds: without it the cap delivers
// cap/srtt under a stable cross queue, the
// estimate follows delivery down, and the share
// spirals between re-baseline steps. The slice
// stands only under a proven-stable trough: an
// unproven excess is as likely this sender's own
// queue, and slicing it into the cap sizes the
// window to stand in that queue. Drain pacing
// past a moderate excess is the proof test: an
// own queue drains and its trough falls out of
// the stable band, a cross queue does not move.
func (s *udpSession) ccCapTime(now time.Time) time.Duration {
	capTime := s.minRTT + ccQueueTarget
	if excess := s.ccTroughExcess(now); excess > ccQueueTarget &&
		s.srtt > 0 {
		if t := s.srtt - (excess - ccQueueTarget); t > capTime {
			capTime = t
		}
		var slice time.Duration
		if excess > 100*time.Millisecond && s.srtt < time.Second &&
			!s.ccSuspectSince.IsZero() &&
			now.Sub(s.ccSuspectSince) >= time.Second &&
			s.ccRateCollapsed(now) {
			// A deep excess standing past the
			// suspect arm with the estimate
			// collapsed under its peak is a
			// lengthened route: half of it
			// clocks the window so delivery
			// does not spiral under the
			// estimate while the trough
			// proves stable.
			slice = excess / 2
			if slice > 100*time.Millisecond {
				slice = 100 * time.Millisecond
			}
		}
		if s.ccSuspectStable(now) {
			// Stable deep trough: clock the
			// standing delay so the share probe
			// window can deliver past the
			// estimate, up to a ceiling slice:
			// past it the window would chase its
			// own queue without bound. A trough
			// that starts falling leaves the
			// stable state and the slice cap.
			slice = excess
			if ceiling := 2*ccQueueCeiling +
				500*time.Millisecond; slice > ceiling {
				slice = ceiling
			}
		}
		capTime += slice
	}
	if s.ccRecoverPeak > 0 && s.estRate < s.ccRecoverPeak &&
		now.Before(s.ccRecoverUntil) && s.srtt < time.Second &&
		s.ccTroughExcess(now) <= 50*time.Millisecond {
		// Recovery toward the proven peak: the
		// cap sized from the collapsed estimate
		// clocks delivery at the estimate, so
		// the sample never proves more. A slice
		// of window lets delivery run past it
		// while no queue stands.
		capTime += 100 * time.Millisecond
	}
	return capTime
}

// ccInflightCapNow is the session inflight cap. While
// queueing it sizes from the cap time, so the window
// holds the BDP plus the target queue plus the
// jitter spread packets actually occupy it for.
// While no queue stands it clocks srtt at the
// estimate with probe headroom, on any baseline: a
// cap sized from the baseline alone delivers
// cap/meanRTT under jitter or host delay, the
// estimate follows delivery down, and the next cap
// lands lower still. A collapsed estimate under a
// confirming trough doubles the cap, because a cap
// sized by the collapsed estimate clocked by a
// longer propagation delay delivers exactly the
// collapsed rate and no sample can prove more.
func (s *udpSession) ccInflightCapNow(now time.Time) int {
	capBytes := ccInflightCap(s.estRate, s.minRTT, s.srtt)
	if cfg.udpCCDelay && s.estRate > 0 && s.minRTT > 0 {
		var capF float64
		if s.ccQueueing(now) {
			capF = s.estRate * s.ccCapTime(now).Seconds()
			if s.minRTT > 500*time.Millisecond &&
				s.ccTroughExcess(now) >
					50*time.Millisecond &&
				s.ccTroughExcess(now) <=
					250*time.Millisecond &&
				s.lastSample > 0 &&
				s.estRate <= s.lastSample*21/20 {
				// Absorbed long baseline with a
				// stable moderate excess: a cap
				// of exactly the estimated BDP
				// delivers at the estimate
				// after ACK-clock dilution, the
				// sample confirms it, and the
				// share seals. Probe headroom
				// lets delivery prove past the
				// estimate; pacing gain bounds
				// the queue.
				capF *= ccInflightGain
			}
		} else {
			eff := s.srtt
			if eff < s.minRTT+ccQueueTarget {
				eff = s.minRTT + ccQueueTarget
			}
			gain := ccInflightGain
			if !s.lastLossAt.IsZero() &&
				now.Sub(s.lastLossAt) < 2*s.srtt {
				// Recent loss with no standing
				// queue is a shallow buffer
				// overflowing at the queue
				// target: cap headroom past
				// the BDP only refills the
				// overflow. Hold the cap under
				// the BDP until loss stops.
				gain = 0.85
			}
			if spread := s.srtt - s.ccTrough(); spread >
				25*time.Millisecond && gain > 1 {
				// ACK clocking arrives in batches
				// a timer or jitter spread wide:
				// the window must cover the
				// batching delay or the link
				// idles between batches while
				// the cap waits for credit.
				gain += float64(spread) /
					float64(200*time.Millisecond)
				if gain > ccInflightGain+0.5 {
					gain = ccInflightGain + 0.5
				}
			}
			if s.ccStartup {
				// Startup cap headroom matches
				// the startup pacing gain, or
				// the cap clocks delivery at
				// the steady gain and the
				// sample never proves the
				// faster ramp.
				gain = 2
			}
			capF = s.estRate * eff.Seconds() * gain
		}
		capF += 2 * udpDataMax
		hard := ccInflightHardCap(s.estRate, s.srtt)
		if s.ccStartup && s.estRate > 0 && s.srtt > 0 {
			// The hard bound must not clip the
			// startup cap gain back to the
			// steady one.
			if want := int(s.estRate *
				s.srtt.Seconds() * 2.5); want > hard {
				hard = want
			}
			if hard > 32<<20 {
				hard = 32 << 20
			}
		}
		if capF > float64(hard) {
			capF = float64(hard)
		}
		if int(capF) > capBytes {
			capBytes = int(capF)
		}
		if s.ccRateCollapsed(now) &&
			s.ccTroughConfirms(now) {
			capBytes *= 2
			if capBytes > hard {
				capBytes = hard
			}
		}
	}
	return capBytes
}

// ccDelayFactor returns the multiplicative cwnd cut for the observed
// RTT inflation, or 1 when queueing delay is within target. The
// excess must also exceed the jitter shape: positive jitter
// inflates srtt by roughly its mean while rttvar tracks the
// spread, and cutting the estimate against delay no drain can
// remove compounds each round. A standing queue inflates srtt
// with little variance, so it crosses the shaped threshold
// early. The variance allowance is capped, so extreme variance
// cannot blind detection to a large standing queue.
func ccDelayFactor(srtt, minRTT, rttvar time.Duration) float64 {
	if minRTT <= 0 || srtt <= 0 {
		return 1
	}
	thresh := ccQueueTarget
	if t := minRTT / 10; t > thresh {
		thresh = t
	}
	allowance := 2 * rttvar
	if allowance > 150*time.Millisecond {
		allowance = 150 * time.Millisecond
	}
	thresh += allowance
	if srtt <= minRTT+thresh {
		return 1
	}
	f := float64(minRTT+ccQueueTarget+allowance) / float64(srtt)
	if f < 0.5 {
		f = 0.5
	}
	if f > 0.95 {
		f = 0.95
	}
	return f
}

// ccBaselineBand is the excess past the baseline that
// counts as queueing or route movement rather than
// sample noise.
func ccBaselineBand(minRTT time.Duration) time.Duration {
	if t := minRTT / 10; t > ccQueueTarget {
		return t
	}
	return ccQueueTarget
}

// ccTrough reports the smallest RTT sample of the
// current and previous trough epochs.
func (s *udpSession) ccTrough() time.Duration {
	trough := s.ccTroughCur
	if s.ccTroughPrev > 0 &&
		(trough == 0 || s.ccTroughPrev < trough) {
		trough = s.ccTroughPrev
	}
	return trough
}

// ccTroughConfirms reports a recent trough at the
// baseline: the queue, if any, drains to zero inside
// the epoch, so mean-sample excess above it is jitter
// or host delay that no drain can remove. Cutting the
// estimate against it, or refusing estimate rise
// while it stands, spirals the window down to the
// floor on a path whose propagation delay never
// moved.
func (s *udpSession) ccTroughConfirms(now time.Time) bool {
	trough := s.ccTrough()
	if trough <= 0 || s.minRTT <= 0 || s.ccTroughAt.IsZero() {
		return false
	}
	fresh := 4 * s.srtt
	if fresh < time.Second {
		fresh = time.Second
	}
	return now.Sub(s.ccTroughAt) <= fresh &&
		trough <= s.minRTT+ccBaselineBand(s.minRTT)
}

// ccQueueFactor is ccDelayFactor judged by the trough:
// a confirming trough means no standing queue, however
// far the mean sample sits past the baseline.
func (s *udpSession) ccQueueFactor(now time.Time) float64 {
	if s.ccTroughConfirms(now) {
		return 1
	}
	return ccDelayFactor(s.srtt, s.minRTT, s.rttvar)
}

// ccRateCollapsed reports the estimate fallen far
// under its recent peak, the signature of a window
// sealed against a lengthened route (or a share
// collapse a larger window must probe out of).
func (s *udpSession) ccRateCollapsed(now time.Time) bool {
	return s.ccEstPeak > 0 && s.estRate > 0 &&
		s.estRate < 0.6*s.ccEstPeak &&
		now.Sub(s.ccEstPeakAt) < 2*time.Minute
}

// ccRouteSuspect arms and judges the lengthened-route
// suspect on each fresh sample, reporting whether it
// re-baselined. The trough standing far above the
// baseline is queue-shaped while pacing drain and
// the inflight cap can move it: a trough rising
// toward a standing queue is a queue still building,
// as after a link-rate collapse, and a trough
// falling is a queue draining; either re-arms the
// suspect at the new value instead of re-baselining
// through the depression queue. A trough standing
// still past the drain, with delivery collapsed
// under the proven peak, is a route that lengthened
// or a queue other traffic holds at the same shape:
// the baseline re-bases toward the trough and the
// peak resets to the standing estimate, so a queue
// absorbed this way must collapse the rate against
// a fresh peak before it can re-base again instead
// of ratcheting step by step. A stable excess with
// no collapse is a share other traffic holds, or a
// lengthened route demand still fits under: it
// re-bases on a slower clock, buying share a step
// at a time instead of sealing it at the window the
// stale baseline admits. The queue the standing
// inflight explains is priced at the current
// delivered rate, not the peak: priced at the peak
// a depression queue reads as a small slice of its
// true delay and the baseline absorbs the rest.
// The priced queue is capped at half the excess, so
// a stable trough still buys share; the absorbed
// queue is bounded by the ceiling over the lowest
// recent baseline, past which the trough is a
// depression queue to drain, never to absorb.
func (s *udpSession) ccRouteSuspect(now time.Time,
	trough time.Duration) bool {
	if s.minRTT <= 0 || trough <= 0 {
		s.ccSuspectSince = time.Time{}
		return false
	}
	excess := trough - s.minRTT
	threshold := s.minRTT / 8
	if threshold < 30*time.Millisecond {
		threshold = 30 * time.Millisecond
	}
	if excess <= threshold || !s.ccQueueing(now) {
		s.ccSuspectSince = time.Time{}
		return false
	}
	collapsed := s.ccEstPeak > 0 && s.estRate > 0 &&
		s.estRate < s.ccEstPeak*17/20 &&
		now.Sub(s.ccEstPeakAt) < 2*time.Minute
	if s.ccSuspectSince.IsZero() ||
		s.ccSuspectBase != s.minRTT ||
		trough < s.ccSuspectTrough-
			max(25*time.Millisecond, excess/4) ||
		trough > s.ccSuspectTrough+
			max(25*time.Millisecond, excess/2) {
		s.ccSuspectSince = now
		s.ccSuspectTrough = trough
		s.ccSuspectBase = s.minRTT
		return false
	}
	span := 10 * time.Second
	interval := 15 * time.Second
	if collapsed {
		span = 4 * s.srtt
		if span < time.Second {
			span = time.Second
		}
		if span > 4*time.Second {
			span = 4 * time.Second
		}
		interval = 10 * time.Second
	}
	if now.Sub(s.ccSuspectSince) < span {
		return false
	}
	if !s.ccRebaseAt.IsZero() &&
		now.Sub(s.ccRebaseAt) < interval {
		return false
	}
	// Queue ceiling: absorbed queue over the lowest
	// recent baseline stays bounded, however stable
	// the trough stands.
	floor := s.ccBaseFloor
	if floor <= 0 || floor > s.minRTT {
		floor = s.minRTT
	}
	if trough > floor+ccQueueCeiling {
		return false
	}
	var queueEst time.Duration
	if delivered := s.lastSample; delivered > 0 &&
		s.inflight > 0 {
		queueEst = time.Duration(
			float64(s.inflight)/delivered*
				float64(time.Second)) - s.minRTT
		if queueEst < 0 {
			queueEst = 0
		}
	}
	// A collapsed rate absorbs at least three
	// quarters of the excess: absorbing half leaves
	// a residual excess in the band where the cap
	// clocks below srtt and drain pacing spirals
	// the estimate, with too little excess left to
	// arm the suspect again. A non-collapsed share
	// step absorbs at least half. The collapsed
	// residual also stays at or under the drain
	// threshold pacing and the recovery cap slice
	// key to: a quarter of a large excess still
	// lands past it, and drain pacing under the
	// estimate then decays the estimate toward
	// the drained sample in a spiral to the floor,
	// however much of the peak the re-base
	// restored.
	absorb := excess / 2
	if collapsed {
		absorb = excess / 4
		if absorb > 50*time.Millisecond {
			absorb = 50 * time.Millisecond
		}
	}
	if queueEst > absorb {
		queueEst = absorb
	}
	to := trough - queueEst
	if to <= s.minRTT {
		return false
	}
	s.minRTT = to
	s.minRTTAt = now
	s.ccMinRTTFrozenSince = time.Time{}
	s.ccQueueStoodAt = time.Time{}
	s.ccSuspectSince = time.Time{}
	s.ccRebaseAt = now
	s.ccTroughHighSince = now
	s.lastDelayCut = time.Time{}
	if s.estRate > 0 {
		if s.ccEstPeak > s.estRate*2 {
			s.ccRecoverPeak = s.ccEstPeak
			s.ccRecoverUntil = now.Add(30 * time.Second)
			if excess <= 750*time.Millisecond &&
				trough-to <= 150*time.Millisecond {
				// The estimate spiralled far
				// under the proven peak while
				// the suspect span elapsed.
				// Restore half the peak at the
				// re-base: pacing and the cap
				// are proportional to it, and
				// regrowing from the sealed
				// rate at a probe gain a round
				// trip takes tens of seconds at
				// a long delay. Half the peak
				// is a rate the path recently
				// proved, and delivery samples
				// decay it again if the path no
				// longer serves it.
				s.estRate = s.ccEstPeak / 2
			}
		}
		// Regrow the window to the new BDP at
		// once, sized from the restored estimate
		// where one landed: cwnd was cut toward
		// the stale baseline's BDP, and AIMD
		// regrowth from there takes many round
		// trips at the longer delay, with
		// delivery samples confirming the sealed
		// rate meanwhile. The peak resets to the
		// standing estimate for the reason
		// above; the proven peak is kept briefly
		// as the recovery probe target.
		if bdp := s.estRate * to.Seconds(); s.cwnd < bdp {
			s.cwnd = bdp
			if hard := float64(ccInflightHardCap(
				s.estRate, s.srtt)); s.cwnd > hard {
				s.cwnd = hard
			}
		}
		if s.ssthresh < s.cwnd {
			s.ssthresh = s.cwnd
		}
		s.ccEstPeak, s.ccEstPeakAt = s.estRate, now
	}
	statInc("udp_cc_rebaseline")
	return true
}

// ccObserveRTT folds one RTT sample into the trough,
// the baseline, and the delay cut. Actor goroutine
// only; srtt and rttvar already include the sample.
func (s *udpSession) ccObserveRTT(now time.Time,
	sample time.Duration) {
	epoch := s.srtt
	if epoch < 200*time.Millisecond {
		epoch = 200 * time.Millisecond
	}
	if epoch > time.Second {
		epoch = time.Second
	}
	switch {
	case s.ccTroughAt.IsZero() ||
		now.Sub(s.ccTroughAt) > 2*epoch:
		s.ccTroughPrev = 0
		s.ccTroughCur = sample
		s.ccTroughAt = now
	case now.Sub(s.ccTroughAt) > epoch:
		s.ccTroughPrev = s.ccTroughCur
		s.ccTroughCur = sample
		s.ccTroughAt = now
	case sample < s.ccTroughCur || s.ccTroughCur == 0:
		s.ccTroughCur = sample
	}
	if s.ccQueueFactor(now) < 1 {
		s.ccQueueStoodAt = now
	}
	if s.ccStartup && s.minRTT > 0 &&
		s.ccTrough() >= s.minRTT+ccQueueTarget {
		// A standing queue at the target ends the
		// startup ramp: the estimate has reached
		// the link, and steady gains hold the
		// queue the ramp built.
		s.ccStartup = false
	}
	trough := s.ccTrough()
	if s.minRTT > 0 && trough > s.minRTT+
		ccBaselineBand(s.minRTT) {
		if s.ccTroughHighSince.IsZero() {
			s.ccTroughHighSince = now
		}
	} else {
		s.ccTroughHighSince = time.Time{}
	}
	if s.minRTT > 0 && (s.ccBaseFloor <= 0 ||
		s.minRTT < s.ccBaseFloor ||
		now.Sub(s.ccBaseFloorAt) > 5*time.Minute) {
		s.ccBaseFloor, s.ccBaseFloorAt = s.minRTT, now
	}
	if s.ccRouteSuspect(now, trough) {
		return
	}
	age := now.Sub(s.minRTTAt)
	if nv := ccMinRTTUpdate(s.minRTT, sample, age); nv != s.minRTT {
		rising := nv > s.minRTT && s.minRTT > 0
		// Rise defers while a queue stands: rising
		// then installs queue-inflated samples as
		// the baseline within a few ACKs, queueing
		// detection goes blind, and the queue
		// stands for good. The deferral is bounded
		// by the trough re-baseline above and by
		// the memory here, so a lengthened route
		// re-baselines in seconds once its trough
		// stands, not after the memory.
		standing := !s.ccQueueStoodAt.IsZero() &&
			now.Sub(s.ccQueueStoodAt) <= ccMinRTTWindow
		if rising && standing &&
			(s.ccMinRTTFrozenSince.IsZero() ||
				now.Sub(s.ccMinRTTFrozenSince) <=
					ccMinRTTMemory) {
			if s.ccMinRTTFrozenSince.IsZero() {
				s.ccMinRTTFrozenSince = now
			}
		} else if rising &&
			trough <= s.minRTT+ccBaselineBand(s.minRTT) {
			// The trough confirms the baseline:
			// this sample's excess is queue or
			// jitter over it, and installing it
			// would chase the sender's own queue
			// upward without bound.
		} else {
			if rising && nv > trough {
				nv = trough
			}
			if rising && s.ccBaseFloor > 0 &&
				nv > s.ccBaseFloor+ccQueueCeiling {
				// The rise path absorbs queue
				// past the ceiling the
				// re-baseline path enforces:
				// each rise shrinks the excess
				// until queueing detection goes
				// blind and the next rise
				// installs more queue as
				// baseline. Bound absorbed
				// delay over the lowest recent
				// baseline on both paths.
				nv = s.ccBaseFloor + ccQueueCeiling
			}
			s.minRTT = nv
			if !rising {
				s.minRTTAt = now
				s.ccMinRTTFrozenSince = time.Time{}
			}
			// Rising toward a longer path: keep the
			// stale timestamp so the next sample
			// rises again.
		}
	}
	// Delay cut: queueing past target shrinks cwnd
	// and estRate and exits slow start before loss.
	// Spaced by srtt capped at a second, so a deep
	// queue's inflated srtt cannot stretch the cut
	// spacing to the queue delay itself and leave
	// the queue standing; skipped in the srtt after
	// a loss event, and only while inflight exceeds
	// the estimated BDP, i.e. the queue is ours.
	spacing := s.srtt
	if spacing < 20*time.Millisecond {
		spacing = 20 * time.Millisecond
	}
	if spacing > time.Second {
		spacing = time.Second
	}
	// Delivery proof exemption: on a
	// host-delay-dominated path (tiny minRTT) a
	// fresh delivery sample at the estimated rate
	// proves the srtt inflation is not drainable
	// bottleneck queue.
	proven := s.minRTT <= ccQueueTarget &&
		s.lastSample >= s.estRate*0.9 && s.estRate > 0 &&
		now.Sub(s.lastSampleAt) < 2*s.srtt+100*time.Millisecond
	if f := s.ccQueueFactor(now); f < 1 && !proven &&
		s.estRate > 0 &&
		float64(s.inflight) > s.estRate*s.minRTT.Seconds() &&
		now.Sub(s.lastDelayCut) >= spacing &&
		now.Sub(s.lastLossAt) >= s.srtt {
		s.lastDelayCut = now
		// Under a stable deep trough, cut cwnd
		// toward the cap-time window instead of
		// below it: cutting under the window the
		// cap admits seals delivery at cwnd/srtt
		// there, where the cap already bounds the
		// queue. Elsewhere the factor cut is the
		// queue drain.
		if s.ccSuspectStable(now) {
			if target := s.estRate *
				s.ccCapTime(now).Seconds(); s.cwnd > target {
				s.cwnd *= f
				if s.cwnd < target {
					s.cwnd = target
				}
			}
		} else {
			s.cwnd *= f
		}
		if s.cwnd < ccMinInflight {
			s.cwnd = ccMinInflight
		}
		if s.ssthresh > s.cwnd {
			s.ssthresh = s.cwnd
		}
		// The cut trims the estimate toward proven
		// delivery, never below it: cutting under
		// the delivered rate spirals the window
		// against a queue other traffic holds, and
		// the cap plus drain pacing already bound
		// the queue this window stands. Under a
		// stable deep trough the estimate is not
		// cut at all: the queue is proven not this
		// window's, and sample quantization at a
		// small share would reset the probe. One
		// second of stability is enough when the
		// trough is deep or stands still at the
		// suspect value: a lengthened route's
		// trough stands still from the first
		// sample, and a deep cross queue's trough
		// is proven other traffic's by its depth,
		// while a depression queue's trough keeps
		// rising through the suspect band.
		if !(s.ccSuspectStableFor(now, time.Second) &&
			(s.ccTrough() > time.Second ||
				s.ccTrough() <= s.ccSuspectTrough+
					25*time.Millisecond)) {
			s.estRate *= f
			if s.lastSample > 0 &&
				now.Sub(s.lastSampleAt) <
					max(4*s.srtt, time.Second) &&
				s.estRate < s.lastSample {
				s.estRate = s.lastSample
			}
		}
		statInc("udp_cc_delay_cut")
	}
}

// ccPaceBurst bounds pacing burst to ~5ms of rate, clamped. The floor
// is two datagrams: an 8KiB burst is 160ms of queue dumped instantly
// on a 400 kb/s link. The ceiling is high enough that pacing never
// serializes a fast link below line rate between ACKs.
func ccPaceBurst(rate float64) float64 {
	burst := rate * 0.005
	if burst > 256<<10 {
		burst = 256 << 10
	}
	if burst < 2*udpMaxDatagram {
		burst = 2 * udpMaxDatagram
	}
	return burst
}

// ccMinRTTUpdate folds one RTT sample into the windowed minimum. A
// stale baseline (route change to a longer path) rises gradually
// toward fresh samples instead of pinning the session to a dead path's
// propagation delay.
func ccMinRTTUpdate(cur, sample time.Duration, age time.Duration) time.Duration {
	if sample < time.Millisecond {
		sample = time.Millisecond
	}
	if cur <= 0 || sample <= cur {
		return sample
	}
	if age > 3*ccMinRTTWindow {
		// Long-idle baseline: the sample is the path now.
		return sample
	}
	if age > ccMinRTTWindow {
		return cur + (sample-cur)/2
	}
	return cur
}

// ccEstRateWindow is how long a peak delivery-rate sample stays
// authoritative before the estimate decays toward fresh samples.
const ccEstRateWindow = 2 * time.Second

// ccEstRateUpdate folds one delivery-rate sample into the estimate
// as a max filter over ccEstRateWindow, BBR-style: a window that
// delivered at a rate proves the path carries it, and lower samples
// do not decay the estimate while the peak is fresh. Per-sample
// decay collapses the estimate during brief sender-starved stalls
// (mux credit/writer cadence), after which pacing and the inflight
// cap pin delivery near the collapsed rate and ACK-window dilution
// prevents re-climbing. A stale peak (route downgrade) decays
// toward the sample; queue formation from an overstated estimate
// is corrected sooner by the delay cut, which multiplies the
// estimate directly. peakAge is the time since the peak sample.
func ccEstRateUpdate(cur, sample float64, peakAge time.Duration) float64 {
	if cur <= 0 || sample >= cur {
		return sample
	}
	if peakAge > ccEstRateWindow {
		if v := cur * 0.85; v > sample {
			return v
		}
		return sample
	}
	return cur
}

// resetAckWin clears the delivery-rate accumulation. The
// next acked chunk starts a fresh interval uncounted.
func (s *udpSession) resetAckWin() {
	s.ackWinBytes = 0
	s.ackWinStart = time.Time{}
	s.ackWinStartBytes = 0
	s.ackWinLastAt = time.Time{}
	s.ackWinChunks = nil
	s.ackWinPausedAt = time.Time{}
	s.ackWinKarnBound = time.Time{}
	s.ackWinPostKarnBytes = 0
	s.ackWinStartBacklogged = false
	s.ackWinAppBytes = 0
}

// ccSeedCap bounds the first delivery-rate estimate:
// sustained delivery cannot exceed roughly the window
// clocked by the RTT, so a compressed first ACK burst must
// not seed the estimate far above cwnd/RTT (with headroom
// for slow-start growth during the interval), nor above an
// absolute cap when the RTT is tiny. The doubling bound on
// later samples then lets a genuinely fast link raise the
// estimate within a few intervals.
func (s *udpSession) ccSeedCap(rtt time.Duration) float64 {
	effRTT := s.srtt
	if rtt > effRTT {
		effRTT = rtt
	}
	if effRTT <= 0 {
		effRTT = s.minRTT
	}
	if effRTT <= 0 {
		effRTT = 100 * time.Millisecond
	}
	window := s.cwnd
	if window < ccMinInflight {
		window = ccMinInflight
	}
	seedCap := 2 * window / rateSRTT(effRTT).Seconds()
	if seedCap > 32<<20 {
		seedCap = 32 << 20
	}
	return seedCap
}

// ccDeliverySample folds ackedBytes into the delivery-rate
// estimate. rtt is the valid RTT sample this ACK carried,
// or zero when Karn's rule or a stalled ackNext suppressed
// it. Actor goroutine only.
//
// Only proven delivery may seed the first estimate: at
// least a minimum window of counted bytes acked with valid
// RTT samples, completed by a sample that is not
// app-limited. An acked chunk below a minimum window with
// little inflight or backlogged behind it is app-limited:
// it measures demand, not capacity, so it cannot by itself
// prove delivery, whatever its exact size. App-limited
// bytes still count toward the accumulation, so mixed
// app-limited and backlogged delivery seeds on its
// backlogged completion; pure app-limited trickle cannot
// complete a seed, because the completing sample is
// app-limited. Chunks from a backlogged sender are ACK
// clocking on a slow link and accumulate across ACK gaps
// of any size, and a full minimum window acked at once is
// proven volume on its own. Karn-ambiguous chunks neither
// count bytes nor stretch the seed interval: accumulation
// from valid samples is retained and the ambiguous span is
// excluded when the next valid chunk lands, but the
// shifted pre-pause anchor bounds the interval from
// below until a minimum window of proven post-pause bytes
// has been counted, so sliding the counted window to the
// resume chunk cannot compress pre-pause accumulation
// into the resume spacing. App-limited bytes do not
// clear that bound. The interval slides over the most
// recent minimum window of counted bytes, so older
// accumulation does not dilute a later bulk seed, and the
// chunk that started the interval is not counted, so the
// wait before it does not dilute the sample either. A
// completing chunk after a long gap does not seed from an
// interval anchored or filled by unbacklogged delivery, or
// from an interval the gap dominates: that span is a
// demand wait, and seeding from it collapses pacing to
// the idle rate. The chunk starts a fresh interval
// instead, whatever backlog stands behind it now, so the
// next proven window seeds at its own spacing. The seed
// numerator counts proven bytes from earlier chunks
// across the retained interval plus at most one minimum
// window of the completing chunk: a single bunched chunk
// larger than the window proves no spacing for the
// excess, however it arrives, while steady fast delivery
// across the interval counts in full. App-limited chunks
// count toward completing the accumulation but not the
// numerator past the minimum-window floor: a demand
// burst after a pause otherwise inflates the seed past
// the delivered rate the interval spacing proves. Once
// an estimate exists, SACK/Karn delivery still updates
// it; the guards below keep app-limited and
// stall-spanning samples from decaying it.
func (s *udpSession) ccDeliverySample(now time.Time, ackedBytes int, rtt time.Duration) {
	seeding := s.estRate == 0
	// Sample window, clamped to [5ms, 50ms] below.
	seedWin := s.minRTT
	if seedWin < 5*time.Millisecond {
		seedWin = 5 * time.Millisecond
	}
	if seedWin > 50*time.Millisecond {
		seedWin = 50 * time.Millisecond
	}
	behind := s.inflight + len(s.sendBuf)
	appLimited := ackedBytes < ccMinInflight && behind < ccMinInflight/2
	provenSeed := rtt > 0 && !appLimited
	var gap time.Duration
	if !s.ackWinLastAt.IsZero() {
		gap = now.Sub(s.ackWinLastAt)
	}
	startInterval := func() {
		s.ackWinBytes = 0
		s.ackWinStart = now
		s.ackWinStartBytes = ackedBytes
		s.ackWinLastAt = now
		s.ackWinChunks = nil
		s.ackWinPausedAt = time.Time{}
		s.ackWinKarnBound = time.Time{}
		s.ackWinPostKarnBytes = 0
		s.ackWinStartBacklogged = behind >= ccMinInflight/2
		s.ackWinAppBytes = 0
	}
	// Span accumulated before this chunk's gap, from the
	// effective anchor. A long gap that dominates it, or
	// that follows unbacklogged delivery, is a demand
	// wait rather than delivery spacing. The one
	// exception is spacing between backlogged minimum
	// windows, where the gap itself is the measurement.
	spanBeforeGap := time.Duration(0)
	if !s.ackWinLastAt.IsZero() && !s.ackWinStart.IsZero() {
		anchor := s.ackWinStart
		if seeding && !s.ackWinKarnBound.IsZero() &&
			s.ackWinKarnBound.Before(anchor) {
			anchor = s.ackWinKarnBound
		}
		spanBeforeGap = s.ackWinLastAt.Sub(anchor)
	}
	idleCompletion := seeding && provenSeed &&
		s.ackWinPausedAt.IsZero() &&
		gap > max(4*s.srtt, 500*time.Millisecond) &&
		s.ackWinBytes+ackedBytes >= ccMinInflight &&
		!(s.ackWinBytes == 0 && s.ackWinStartBacklogged &&
			s.ackWinStartBytes >= ccMinInflight) &&
		(!s.ackWinStartBacklogged || s.ackWinAppBytes > 0 ||
			gap > spanBeforeGap)
	switch {
	case seeding && rtt == 0:
		// Karn-ambiguous bytes stay out of the seed
		// interval and pause its clock. With no
		// accumulation the interval restarts at this
		// chunk.
		if s.ackWinBytes == 0 {
			startInterval()
		} else if s.ackWinPausedAt.IsZero() {
			s.ackWinPausedAt = s.ackWinLastAt
		}
	case s.ackWinStart.IsZero():
		// These bytes were delivered over an unknown
		// prior interval and must not be counted.
		startInterval()
	case seeding && appLimited && s.ackWinPausedAt.IsZero() &&
		gap > max(4*s.srtt, 500*time.Millisecond):
		// An app-limited chunk after a long gap spans a
		// demand wait, not delivery spacing: retaining
		// the accumulation across it seeds from the wait
		// and collapses the estimate when backlogged
		// delivery later completes it. The chunk starts
		// a fresh interval; prompt app-limited chunks
		// still accumulate toward a mixed seed.
		startInterval()
	case idleCompletion:
		// A completing chunk after a long gap, on an
		// interval anchored or filled by unbacklogged
		// delivery or dominated by the gap, spans an
		// idle span rather than delivery spacing:
		// seeding from it collapses the estimate to
		// the idle rate, and a Karn bound aged by the
		// wait clears on the collapsed seed. Backlog
		// behind the completing chunk and the size of
		// the prior accumulation do not change that:
		// neither proves demand stood behind the
		// interval while the gap elapsed. The chunk
		// starts a fresh interval instead, so the
		// next proven window seeds at its spacing
		// rate. Proven accumulation whose span the
		// gap does not dominate is retained and seeds
		// across the gap, as slow backlogged delivery
		// requires.
		startInterval()
	default:
		if seeding && !s.ackWinPausedAt.IsZero() {
			shift := now.Sub(s.ackWinPausedAt)
			// Bound the shifted anchor: excluding the
			// ambiguous span must not let the sliding
			// window move the anchor to the resume
			// chunk and compress counted bytes that
			// accumulated over the pre-pause span into
			// a near-zero interval. The effective
			// anchor stays at the shifted original
			// anchor, so the seed interval keeps at
			// least that pre-pause span until a
			// minimum window of proven post-pause
			// bytes has been counted on its own
			// spacing.
			anchor := s.ackWinStart
			if !s.ackWinKarnBound.IsZero() &&
				s.ackWinKarnBound.Before(anchor) {
				anchor = s.ackWinKarnBound
			}
			s.ackWinKarnBound = anchor.Add(shift)
			s.ackWinPostKarnBytes = 0
			s.ackWinStart = s.ackWinStart.Add(shift)
			for i := range s.ackWinChunks {
				s.ackWinChunks[i].at =
					s.ackWinChunks[i].at.Add(shift)
			}
			s.ackWinPausedAt = time.Time{}
		} else if seeding && !s.ackWinKarnBound.IsZero() &&
			!appLimited {
			// Only proven delivery clears the bound:
			// app-limited bytes measure demand, and
			// letting them clear it would let a
			// demand burst compress the interval the
			// bound protects.
			s.ackWinPostKarnBytes += ackedBytes
			if s.ackWinPostKarnBytes >= ccMinInflight {
				s.ackWinKarnBound = time.Time{}
				s.ackWinPostKarnBytes = 0
			}
		}
		s.ackWinBytes += ackedBytes
		if seeding {
			backloggedChunk := behind >= ccMinInflight/2
			if !backloggedChunk {
				s.ackWinAppBytes += ackedBytes
			}
			s.ackWinChunks = append(s.ackWinChunks,
				ackChunk{at: now, bytes: ackedBytes,
					backlogged: backloggedChunk})
			// Slide only once the retained interval
			// can complete a sample: sliding at a
			// steady fast ACK clock pins the span
			// at one minimum window over the rate,
			// under the sample window forever, and
			// the estimate never seeds. Retaining
			// the anchor lets the interval reach
			// the window with its counted bytes.
			for len(s.ackWinChunks) > 1 &&
				s.ackWinBytes-s.ackWinChunks[0].bytes >= ccMinInflight &&
				(now.Sub(s.ackWinChunks[0].at) >= seedWin ||
					s.ccTroughExcess(now) >
						250*time.Millisecond) {
				s.ackWinBytes -= s.ackWinChunks[0].bytes
				if !s.ackWinChunks[0].backlogged {
					s.ackWinAppBytes -= s.ackWinChunks[0].bytes
				}
				s.ackWinStart = s.ackWinChunks[0].at
				s.ackWinStartBacklogged =
					s.ackWinChunks[0].backlogged
				s.ackWinChunks = s.ackWinChunks[1:]
			}
		}
		s.ackWinLastAt = now
	}
	// Sample over a window clamped to [5ms, 50ms]: a full
	// baseline RTT on a slow path delays the estimate by
	// that RTT, and a longer window on a fast path averages
	// the ramp and understates the rate. A tiny accumulation
	// must not seed the first estimate; keep accumulating
	// until the interval holds a minimum window of counted
	// bytes proven as above.
	win := seedWin
	// The seed interval runs from the sliding anchor,
	// bounded below by the Karn anchor bound while one
	// stands.
	effectiveStart := s.ackWinStart
	if seeding && !s.ackWinKarnBound.IsZero() &&
		s.ackWinKarnBound.Before(effectiveStart) {
		effectiveStart = s.ackWinKarnBound
	}
	iv := now.Sub(effectiveStart)
	if iv < win || s.ackWinBytes == 0 ||
		(seeding && !(provenSeed && s.ackWinBytes >= ccMinInflight)) {
		return
	}
	// Counted bytes only: the anchor chunk was
	// counted in the interval it completed (or
	// delivered before an idle wait), so adding it
	// again inflates every sample by one chunk per
	// interval, worst on slow links where the chunk
	// is a large slice of the window.
	counted := s.ackWinBytes
	numerator := counted
	if seeding && numerator > ccMinInflight {
		// Proven bytes counted in earlier chunks
		// prove their spacing over the interval;
		// the completing instant proves at most
		// one minimum window of it. Counting a
		// bunched completing chunk whole scales
		// the seed with the chunk size, so a large
		// resume chunk seeds far above the
		// delivered rate, while capping the whole
		// numerator at one window understates
		// steady fast delivery whose counted
		// bytes arrived across the retained
		// interval. App-limited chunks are demand,
		// not proven delivery: counting a burst of
		// them whole likewise scales the seed with
		// the burst, so only backlogged or
		// minimum-window chunks add to the
		// numerator, and the floor below keeps a
		// mixed accumulation seeding at one window
		// over the interval.
		numerator = 0
		for _, ch := range s.ackWinChunks {
			if ch.at.Before(now) &&
				(ch.backlogged ||
					ch.bytes >= ccMinInflight) {
				numerator += ch.bytes
			}
		}
		if ackedBytes < ccMinInflight {
			numerator += ackedBytes
		} else {
			numerator += ccMinInflight
		}
		if numerator > counted {
			numerator = counted
		}
		if numerator < ccMinInflight {
			numerator = ccMinInflight
		}
		if s.ccTroughExcess(now) > 250*time.Millisecond {
			// Under a deep trough excess the
			// counted bytes crossed a queue
			// other traffic holds; seeding at
			// the full counted rate paces into
			// that queue and absorbs its delay
			// into the baseline, sealing the
			// share. The conservative window
			// seed lets share probing buy in.
			numerator = ccMinInflight
		}
	}
	sample := float64(numerator) / iv.Seconds()
	// A rise sample over a short interval measures ACK
	// bunching, not capacity: jitter-delayed ACKs
	// release together and a few tens of milliseconds
	// of release can carry an srtt of delivery. Keep
	// accumulating until the interval is a meaningful
	// fraction of srtt, so the rise is proven over the
	// clock that delivered it. Seeds and decay samples
	// keep the short window.
	if !seeding && s.estRate > 0 && sample > s.estRate {
		riseIv := s.srtt / 2
		if riseIv < 5*time.Millisecond {
			riseIv = 5 * time.Millisecond
		}
		if riseIv > 250*time.Millisecond {
			riseIv = 250 * time.Millisecond
		}
		if iv < riseIv {
			return
		}
		if excess := s.ccTroughExcess(now); excess >
			250*time.Millisecond &&
			!s.ccSuspectStable(now) {
			// Delivery past the estimate under a
			// deep trough excess is the depression
			// queue draining or ACKs bunching, not
			// new capacity. A moderate stable
			// excess is a queue other traffic
			// holds or jitter the trough carries:
			// refusing rise there seals the share
			// at the window the stale baseline
			// admits, so rise stays bounded by the
			// probe gain instead.
			sample = s.estRate
		} else {
			// Rise at most a probe gain per srtt.
			// Recovery from a collapse far under
			// the peak, with the trough confirming
			// the baseline or a re-baseline just
			// landed, rises at the ACK-compression
			// bound instead: the delivery was
			// window-sealed, and a probe gain per
			// srtt stretches the tail for many
			// round trips past the seal opening.
			gain := ccPaceGain
			if s.ccTroughExcess(now) <=
				ccQueueTarget {
				// No queue stands: delivery past
				// the estimate is capacity the
				// pacer and cap sealed under,
				// not queue draining, and a
				// probe gain per srtt ramps a
				// cold long path for minutes.
				// The ACK-compression bound
				// (doubling per srtt) still
				// caps bunching, and the trough
				// verdict ends the fast rise
				// as soon as a queue stands.
				gain = 2
			}
			if s.minRTT > 500*time.Millisecond &&
				s.ccTroughExcess(now) >
					50*time.Millisecond &&
				s.ccTroughExcess(now) <=
					250*time.Millisecond {
				// Absorbed long baseline: a
				// probe gain per multi-second
				// srtt stretches share
				// buy-back over minutes.
				gain = 2
			}
			if (s.ccRateCollapsed(now) ||
				(s.ccRecoverPeak > 0 &&
					s.estRate < s.ccRecoverPeak*17/20 &&
					now.Before(s.ccRecoverUntil))) &&
				(s.ccTroughConfirms(now) ||
					now.Sub(s.ccRebaseAt) <
						10*time.Second) {
				gain = 2
			}
			window := s.srtt
			if window < 100*time.Millisecond {
				window = 100 * time.Millisecond
			}
			if s.estRiseAt.IsZero() ||
				now.Sub(s.estRiseAt) >= window {
				s.estRiseBase = s.estRate
				s.estRiseAt = now
			}
			if cap := s.estRiseBase * gain; sample > cap {
				sample = cap
			}
		}
	}
	// The completing chunk starts the next interval
	// uncounted, like the first chunk of this one.
	s.ackWinBytes = 0
	s.ackWinStart = now
	s.ackWinStartBytes = ackedBytes
	s.ackWinLastAt = now
	s.ackWinChunks = nil
	s.ackWinPausedAt = time.Time{}
	s.ackWinKarnBound = time.Time{}
	s.ackWinPostKarnBytes = 0
	s.ackWinStartBacklogged = behind >= ccMinInflight/2
	s.ackWinAppBytes = 0
	if ceiling := cfg.udpMbps * 1e6 / 8; sample > ceiling {
		sample = ceiling
	}
	// ACK-compression sanity: a bunched ACK burst measures
	// the burst, not the bottleneck. Growth is at most 2x
	// per window, and the seed is capped so one compressed
	// first window cannot pace at the ceiling.
	if s.estRate > 0 && sample > 2*s.estRate {
		sample = 2 * s.estRate
	}
	if seeding {
		if seedCap := s.ccSeedCap(rtt); sample > seedCap {
			sample = seedCap
		}
	}
	backlogged := len(s.sendBuf) > 0 || behind >= ccMinInflight/2
	switch {
	case !seeding && iv > 4*s.srtt && iv > 500*time.Millisecond &&
		!backlogged:
		// The interval spans a stall or idle gap with
		// nothing queued behind it: it measures neither
		// capacity nor its absence. With a backlogged
		// send buffer the long duration is the pacer
		// serializing at a collapsed estimate, and the
		// sample is exactly what lets the estimate
		// climb back; discarding it freezes pacing at
		// the collapsed rate forever. The first seed is
		// exempt either way: steady slow delivery takes
		// this long to accumulate a minimum window.
		return
	case !seeding && sample < s.estRate && counted < ccMinInflight &&
		behind < ccMinInflight:
		// App-limited: too little was in flight for
		// delivery to say anything about capacity.
		// Decaying here punishes interactive use and
		// the next bulk burst starts from a collapsed
		// estimate.
		return
	}
	s.lastSample = sample
	s.lastSampleAt = now
	if s.estRate > s.ccEstPeak ||
		now.Sub(s.ccEstPeakAt) > 2*time.Minute {
		s.ccEstPeak = s.estRate
		s.ccEstPeakAt = now
	}
	if !seeding && sample > 0 &&
		s.estRate > sample*21/20 &&
		s.minRTT >= 100*time.Millisecond &&
		s.srtt-s.ccTrough() > 75*time.Millisecond &&
		s.ccTroughExcess(now) > 0 &&
		s.ccTroughExcess(now) <= 250*time.Millisecond &&
		!s.ccSuspectStable(now) {
		// Estimate inflated past delivery with a
		// queue standing and jitter spread past
		// the trough: ACK bunching reads as
		// capacity, and the max-filter hold paces
		// and caps above the link into the queue
		// it stands. Decay toward the sample on a
		// short time constant. A stable deep
		// trough is exempt: there delivery is
		// share-limited, not capacity-limited,
		// and its spread is small.
		tau := 2 * s.srtt
		if tau < 100*time.Millisecond {
			tau = 100 * time.Millisecond
		}
		alpha := 1 - math.Exp(-iv.Seconds()/tau.Seconds())
		s.estRate += (sample - s.estRate) * alpha
	} else if nv := ccEstRateUpdate(s.estRate, sample, now.Sub(s.estPeakAt)); nv != s.estRate {
		// Only a new peak refreshes the peak timestamp;
		// refreshing on decay would keep a stale estimate
		// authoritative forever, one decay step per window.
		if nv > s.estRate {
			s.estPeakAt = now
			s.estRate = nv
		} else {
			spacing := s.srtt / 2
			if spacing < 50*time.Millisecond {
				spacing = 50 * time.Millisecond
			}
			if spacing > time.Second {
				spacing = time.Second
			}
			if now.Sub(s.ccEstDecayAt) >= spacing {
				s.ccEstDecayAt = now
				s.estRate = nv
			}
		}
	}
	if s.estRate > s.ccEstPeak {
		s.ccEstPeak = s.estRate
		s.ccEstPeakAt = now
	}
	if seeding && s.estRate > 0 {
		s.ccStartup = true
	}
}

// ccGrowCwnd grows the congestion window for acked bytes.
// Fast regrow to the proven BDP: a delay cut pins ssthresh
// at the cut cwnd, and AIMD growth from there (one datagram
// per RTT) traps the session far below a rate delivery
// already proved. While no queueing is observed and cwnd
// is below the estimated BDP, grow at slow-start pace; the
// inflight cap still bounds what actually goes on the wire.
func (s *udpSession) ccGrowCwnd(ackedBytes int) {
	s.ccGrowCwndAt(time.Now(), ackedBytes)
}

func (s *udpSession) ccGrowCwndAt(now time.Time,
	ackedBytes int) {
	provenBDP := 0.0
	if cfg.udpCCDelay && s.estRate > 0 && s.minRTT > 0 &&
		s.ccQueueFactor(now) >= 1 {
		provenBDP = s.estRate * (s.minRTT + ccQueueTarget).Seconds()
	}
	// A collapsed estimate with a confirming trough
	// probes the window at slow-start pace: the
	// proven BDP is sized by the collapsed estimate
	// itself, so AIMD growth from it never proves a
	// higher delivery rate and the depression seals.
	// A stable deep trough probes the same way: the
	// delay cut floored cwnd there, and AIMD growth
	// from the floor seals the share at cwnd/srtt
	// while the cap admits far more. The inflight
	// cap still bounds the wire.
	probe := cfg.udpCCDelay &&
		((s.ccRateCollapsed(now) &&
			s.ccTroughConfirms(now)) ||
			s.ccSuspectStable(now) ||
			// A re-baseline kept the proven peak
			// as a recovery target: probing at
			// slow-start pace toward it is how
			// delivery re-proves the rate the
			// lengthened route still carries.
			s.ccRecoverPeak > 0 &&
				s.estRate < s.ccRecoverPeak &&
				now.Before(s.ccRecoverUntil) &&
				s.srtt < time.Second &&
				s.ccTroughConfirms(now))
	if s.cwnd < s.ssthresh || s.cwnd < provenBDP || probe {
		s.cwnd += float64(ackedBytes)
	} else {
		s.cwnd += float64(udpDataMax) * float64(ackedBytes) / s.cwnd
	}
	if hard := float64(ccInflightHardCap(
		s.estRate, s.srtt)); s.cwnd > hard {
		s.cwnd = hard
	}
}

func (s *udpSession) onAck(ackNext, sack uint64, rwnd, echoTs uint32) {
	// Never ack unsent data: ackNext clamps to one past the highest
	// seq actually transmitted, and packets still queued behind an
	// amplification/global drop (sentAt zero) are not ackable by
	// cumulative ACK or SACK. Otherwise a peer ACK could delete a
	// never-sent SYNACK/WIN packet and hang the stream with no
	// retransmit ever due.
	if maxAck := s.maxSentSeq + 1; ackNext > maxAck {
		ackNext = maxAck
	}
	if ackNext < s.lastAckNext {
		return // stale ACK must not move rwnd or sender state
	}
	// Cumulative state advances only over the contiguous
	// transmitted prefix. An urgent packet sent past an unsent
	// hole raises maxSentSeq, so clamping to it alone lets a
	// claimed ackNext jump the hole: lastAckNext is poisoned
	// past packets still owed, the genuine ACK then reads as
	// stale, and the hole retransmits into the retry budget.
	// Transmitted packets inside the claimed span (the urgent
	// packet itself) still retire below; SACK bits stay mapped
	// against the wire ackNext.
	contigAck := s.lastAckNext
	for contigAck < ackNext {
		pkt := s.unacked[contigAck]
		if pkt != nil && pkt.sentAt.IsZero() {
			break
		}
		contigAck++
	}
	if rwnd > 32<<20 {
		rwnd = 32 << 20
	}
	now := time.Now()
	ackedBytes := 0
	ackedRetransmitted := false
	var echoPkt *udpPkt
	var deliveredEssential []essentialInFlightKey
	for seq, pkt := range s.unacked {
		if pkt.sentAt.IsZero() || seq > s.maxSentSeq {
			continue
		}
		// Past an unsent hole only an urgent packet may
		// retire on the claimed cumulative span: a data
		// packet there cannot have been cumulatively
		// received while the hole was never sent, and
		// deleting it would lose data no retransmit
		// covers. SACK bits below retire either kind.
		acked := seq < contigAck ||
			(pkt.urgent && seq < ackNext)
		if !acked && seq > ackNext && seq <= ackNext+64 {
			acked = sack&(1<<(seq-ackNext-1)) != 0
		}
		if acked {
			if pkt.retries > 0 {
				ackedRetransmitted = true
			}
			if echoTs != 0 && pkt.sendTs == echoTs && pkt.retries == 0 {
				if echoPkt == nil || pkt.sentAt.After(echoPkt.sentAt) {
					echoPkt = pkt
				}
			}
			ackedBytes += len(pkt.data)
			if pkt.urgent {
				s.urgentPkts--
				s.urgentByt -= pkt.urgentWire
				if s.urgentByt < 0 {
					s.urgentByt = 0
				}
				for _, f := range pkt.essentialFrames {
					deliveredEssential = append(
						deliveredEssential, f)
					if s.essentialInFlight[f] <= 1 {
						delete(s.essentialInFlight, f)
					} else {
						s.essentialInFlight[f]--
					}
				}
			}
			s.inflight -= len(pkt.data)
			if s.inflight < 0 {
				s.inflight = 0
			}
			delete(s.unacked, seq)
		}
	}
	// Delivered essential frames prune their stamps on
	// duplicate copies still unacked behind a hole, and
	// any exact retry entry, here at acknowledgement.
	s.pruneDeliveredEssentialStamps(deliveredEssential)
	// Acknowledged packets no longer wait for
	// retransmission; their holds clear here, not on tick.
	s.refreshRetxWaiting()
	advanced := contigAck > s.lastAckNext
	// A duplicate ACK (no cumulative advance and nothing
	// newly acknowledged) must not shrink the receive
	// window: a reordered stale ACK carrying a small
	// rwnd would otherwise pin peerRwnd there until some
	// later ACK happened to reopen it. A duplicate may
	// still reopen the window, and any ACK that advances
	// cumulative state or acknowledges new bytes carries
	// a fresh window reading.
	if advanced || ackedBytes > 0 || rwnd > s.peerRwnd {
		s.peerRwnd = rwnd
	}
	var rttSample time.Duration
	if advanced {
		s.lastAckNext = contigAck
		s.dupAcks = 0
		// The echo must tie to a packet actually sent and acked by
		// this ACK, and the sample is that packet's local age. A
		// free-floating echoTs let the peer fabricate near-zero or
		// inflated RTTs and steer minRTT, pacing, and delay cuts.
		// Karn's rule: no sample when any acked packet was
		// retransmitted, since the echo may belong to the original.
		if echoPkt != nil && !ackedRetransmitted {
			if sample := now.Sub(echoPkt.sentAt); sample > 0 && sample < 10*time.Second {
				if sample < time.Millisecond {
					sample = time.Millisecond
				}
				if cfg.udpCCDelay && !s.lastRTTAt.IsZero() &&
					now.Sub(s.lastRTTAt) > ccMinRTTWindow {
					// Idle resume: baseline and estimate describe
					// a path from before the gap. Age both so the
					// first fresh samples re-baseline instead of
					// fighting stale state.
					s.minRTTAt = now.Add(-ccMinRTTWindow - time.Second)
					s.estPeakAt = now.Add(-ccEstRateWindow - time.Second)
					s.resetAckWin()
				}
				rttSample = sample
				s.lastRTTAt = now
				if s.srtt == 0 {
					s.srtt = sample
					s.rttvar = sample / 2
				} else {
					diff := s.srtt - sample
					if diff < 0 {
						diff = -diff
					}
					s.rttvar = s.rttvar*3/4 + diff/4
					s.srtt = s.srtt*7/8 + sample/8
				}
				s.rto = s.srtt + 4*s.rttvar
				if s.rto < 250*time.Millisecond {
					s.rto = 250 * time.Millisecond
				}
				if cfg.udpCCDelay && s.rto < s.srtt+s.srtt/2 {
					// Queueing delay makes the RTT tail long;
					// an RTO near srtt retransmits packets
					// still queued at the bottleneck, and the
					// duplicates deepen that queue.
					s.rto = s.srtt + s.srtt/2
				}
				if s.rto > 3*time.Second {
					s.rto = 3 * time.Second
				}
				if cfg.udpCCDelay {
					s.ccObserveRTT(now, sample)
				}
			}
		}
		if ackedBytes > 0 {
			if cfg.udpCCDelay {
				s.ccDeliverySample(now, ackedBytes, rttSample)
			}
			s.ccGrowCwnd(ackedBytes)
		}
	}
	if !advanced {
		// Acked bytes count toward the delivery-rate
		// estimate and cwnd growth even when ackNext is
		// stalled behind a hole (SACK) or Karn suppresses
		// the RTT sample; discarding them during loss
		// recovery collapses the estimate exactly when it
		// is needed. Seeding still requires valid-RTT
		// proven delivery, so these chunks only update an
		// existing estimate.
		if ackedBytes > 0 {
			if cfg.udpCCDelay {
				s.ccDeliverySample(now, ackedBytes, 0)
			}
			s.ccGrowCwnd(ackedBytes)
		}
	}
	if !advanced && ackNext == s.lastAckNext && s.unacked[ackNext] != nil && sack != 0 {
		s.dupAcks++
		// Fast retransmit on 3 dup ACKs or a SACK hole with >=3 later pkts.
		hole := ackNext
		later := 0
		for i := uint64(0); i < 64; i++ {
			if sack&(1<<i) != 0 {
				later++
			}
		}
		if (s.dupAcks >= 3 || later >= 3) && hole >= 1 {
			if pkt, ok := s.unacked[hole]; ok && !pkt.sentAt.IsZero() &&
				!(s.fastRetxSeq == hole && now.Sub(s.fastRetxAt) < s.rto) {
				if s.retransmit(pkt) {
					s.fastRetxSeq = hole
					s.fastRetxAt = now
					s.onLoss(false)
					s.dupAcks = 0
				}
			}
		}
	}
}

func (s *udpSession) onLoss(rtoLoss bool) {
	if s.lastAckNext <= s.lossMark {
		return
	}
	s.lossMark = s.nextSeq
	s.lastLossAt = time.Now()
	s.ccStartup = false
	s.ssthresh = s.cwnd / 2
	if s.ssthresh < 16<<10 {
		s.ssthresh = 16 << 10
	}
	if rtoLoss {
		s.cwnd = 16 << 10
	} else {
		s.cwnd = s.ssthresh
	}
	// Random loss says nothing about bottleneck rate, so fast-retransmit
	// loss leaves estRate alone; decaying it per loss event compounds
	// with the cwnd halving and the inflight cap until recovery stalls.
	// An RTO means the ACK clock stopped, which does trim the estimate,
	// mildly.
	if cfg.udpCCDelay && s.estRate > 0 && rtoLoss {
		s.estRate *= 0.85
	}
}

// paddedWireLen is the on-wire length sealDatagram produces for an
// inner data length, including bucket padding. Pacing budgets this,
// not the unpadded length.
func paddedWireLen(ptDataLen int) int {
	total := 25 + 16 + 2 + ptDataLen
	pad := 0
	if total < udpMaxDatagram {
		pad = (64 - total%64) % 64
	}
	if total+pad > udpMaxDatagram {
		pad = udpMaxDatagram - total
	}
	return total + pad
}

// pacerRefill tops up the per-session pacer token bucket.
func (s *udpSession) pacerRefill() {
	now := time.Now()
	rate := s.pacerRate()
	var burst float64
	if cfg.udpCCDelay && s.estRate > 0 {
		burst = ccPaceBurst(rate)
	} else {
		burst = rate * 0.010
		if burst > 64<<10 {
			burst = 64 << 10
		}
		if burst < udpMaxDatagram {
			burst = udpMaxDatagram
		}
	}
	s.pacerTokens += now.Sub(s.pacerLast).Seconds() * rate
	if s.pacerTokens > burst {
		s.pacerTokens = burst
	}
	s.pacerLast = now
}

// schedulePaceWake arms the actor's pacing timer for when enough
// tokens refill for one more datagram. Without it a pacer-blocked
// sender retries only on the next ACK or the 10ms tick: ACKs arrive
// before tokens refill, and by the tick the burst cap has discarded
// the accumulated refill, so throughput collapses to burst-per-tick
// regardless of the estimated rate. This bites mux sessions, whose
// writer stops feeding the actor once the send buffer is full;
// stream sessions are rescued by continuous target-chunk arrivals
// re-calling trySend. Actor goroutine only.
func (s *udpSession) schedulePaceWake(wireLen int) {
	if s.paceTimer == nil {
		return
	}
	rate := s.pacerRate()
	if rate <= 0 {
		return
	}
	wait := time.Duration((float64(wireLen) - s.pacerTokens) / rate * float64(time.Second))
	if wait < 100*time.Microsecond {
		wait = 100 * time.Microsecond
	}
	if wait > 50*time.Millisecond {
		wait = 50 * time.Millisecond
	}
	if !s.paceTimer.Stop() {
		select {
		case <-s.paceTimer.C:
		default:
		}
	}
	s.paceTimer.Reset(wait)
}

// pacerTake refills the per-session pacer and deducts n wire bytes if
// available.
func (s *udpSession) pacerTake(n int) bool {
	s.pacerRefill()
	if s.pacerTokens < float64(n) {
		return false
	}
	s.pacerTokens -= float64(n)
	return true
}

// rateSRTT floors srtt for implied-rate math. A millisecond
// timestamp sample on a slow link otherwise implies a
// cwnd/srtt rate orders of magnitude above the path, and every
// floor, burst, and bucket scaled from it (pacing, exempt
// refill, retransmit budget) inherits the inflation.
const rateSRTTFloor = 10 * time.Millisecond

func rateSRTT(srtt time.Duration) time.Duration {
	if srtt < rateSRTTFloor {
		return rateSRTTFloor
	}
	return srtt
}

// effectiveRate is the best current bottleneck-rate estimate
// for scaling floors and recovery pacing: the delivery-rate
// estimate when one exists, the implied cwnd/srtt rate when
// only RTT samples exist, and a probe rate derived from the
// initial window over the initial RTO before either. Floors
// scaled to the configured ceiling before any measurement
// let a slow link absorb ceiling-sized bursts and debt.
func (s *udpSession) effectiveRate() float64 {
	rate := 0.0
	switch {
	case cfg.udpCCDelay && s.estRate > 0:
		rate = s.estRate
	case s.srtt > 0 && s.cwnd > 0:
		rate = s.cwnd / rateSRTT(s.srtt).Seconds()
	case s.estRate > 0:
		rate = s.estRate
	case s.cwnd > 0 && s.rto > 0:
		rate = s.cwnd / s.rto.Seconds()
	default:
		rate = 16 << 10
	}
	if ceiling := cfg.udpMbps * 1e6 / 8; ceiling > 0 && rate > ceiling {
		rate = ceiling
	}
	if rate < udpMaxDatagram {
		rate = udpMaxDatagram
	}
	return rate
}

// wireFactor scales a payload-rate budget to the wire
// bytes it must pay for at the recent packet size,
// relative to the maximum-datagram ratio the pacing
// gains already cover. It is 1 for full datagrams and
// rises for small packets, bounded so a run of tiny
// packets cannot inflate budgets without limit; the
// configured ceiling still bounds the pacer itself.
func (s *udpSession) wireFactor() float64 {
	if s.wireRatio <= ccWireRatio {
		return 1
	}
	f := s.wireRatio / ccWireRatio
	if f > 8 {
		f = 8
	}
	return f
}

// noteWireRatio folds one data datagram's wire and
// payload lengths into the ratio estimate. The average
// is byte-weighted over a short horizon so a size
// change registers within a few datagrams, while one
// small packet in a bulk stream barely moves it.
func (s *udpSession) noteWireRatio(wireLen, payloadLen int) {
	if wireLen <= 0 || payloadLen <= 0 {
		return
	}
	ratio := float64(wireLen) / float64(payloadLen)
	if s.wireRatio <= 0 {
		s.wireRatio = ratio
		return
	}
	// Weight by payload share of a 16KiB horizon,
	// floored per datagram so a stream of small
	// packets registers its ratio within a few
	// datagrams instead of a few hundred.
	w := float64(payloadLen) / (16 << 10)
	if w < 1.0/16 {
		w = 1.0 / 16
	}
	if w > 0.25 {
		w = 0.25
	}
	s.wireRatio += (ratio - s.wireRatio) * w
}

// retxAllow refills the shared pacing-exempt bucket and
// reports whether a retransmit of n wire bytes may go out
// now. Retransmissions draw from the same bucket as urgent
// control and ACKs: tokens covering the packet plus a
// one-maximum-datagram reserve are required, so a
// retransmit burst cannot skim refill increments ahead of
// WIN credit return and starve it, mirroring the reserve
// droppable control leaves for retransmissions. While
// essential frames wait in retry, the reserve left behind
// is the full ACK charge floor, so refill then reaches
// the essential gate instead of being skimmed back down.
// A waiting ACK raises the reserve to the ACK gate, and a
// waiting droppable retransmission raises it for every
// other packet to that packet's highest gate, so fast
// and persist retransmissions cannot skim ahead of
// either waiting lane whatever their size. Charging
// happens only after the packet actually leaves (see
// retransmit).
func (s *udpSession) retxAllow(now time.Time, n int) bool {
	return s.retxAllowDrop(now, n, 0)
}

func (s *udpSession) retxAllowDrop(now time.Time, n, dropCharge int) bool {
	return s.retxAllowWin(now, n, dropCharge, false)
}

// retxAllowWin is retxAllowDrop for a packet that may itself
// carry WIN credit. A retransmission of any size must leave
// the waiting WIN gate affordable until WIN has served its
// turn: exempting maximum-size packets let each one leave
// only the floor reserve, below both the WIN gate and the
// essential gate, so repeated maximum-size retransmissions
// pinned the bucket there on every refill and neither lane
// ever reached its gate. After WIN serves, one
// retransmission may spend below the gate (the turn is
// consumed on charge), so loss recovery still alternates
// with credit return instead of waiting behind it forever.
// A WIN-carrying retransmission is the WIN lane itself and
// keeps the plain reserve.
func (s *udpSession) retxAllowWin(now time.Time, n, dropCharge int, hasWin bool) bool {
	s.urgentRefill(now)
	reserve := float64(udpMaxDatagram)
	if s.essentialWaiting {
		reserve = ackExemptFloor()
	}
	if !hasWin && s.winWaiting() && !s.winVolumeBlocked() &&
		(s.winFirstTurnOwed() ||
			(!s.winTurnValid() && !s.droppableRetxWinServed)) &&
		s.winGate() > reserve {
		// A WIN packet already served against the
		// droppable hold releases this reserve for that
		// episode, even if the flush spent the served
		// turn or new credit made it stale: re-imposing
		// the gate then put a maximum retransmission
		// above the bucket cap with no WIN send left
		// able to release it. An owed WIN first turn
		// re-imposes it for the next episode: other
		// retransmissions spending to the plain reserve
		// on every refill kept a packed WIN packet
		// below its gate while the gated packet waited
		// for that WIN send to progress at all.
		reserve = s.winGate()
	}
	if hasWin && s.winFirstTurnOwed() && s.winWaiting() {
		// Waiting WIN credit is distinct from the WIN
		// frame this retransmission carries, whether
		// it is held shed credit, pending writer
		// credit after a re-grant, or a gathered
		// frame: leave its smallest
		// first-transmission gate affordable instead
		// of refreshing the hold past it. Checking
		// held shed credit alone opened the gate in
		// the interval between re-grant and the WIN
		// chunk reaching the session, and a pool of
		// WIN-carrying retransmissions spent the
		// share and aggregate refill in that interval
		// on every tick while the owed packet shed
		// behind it.
		gate := float64(udpMaxDatagram + paddedWireLen(24))
		if s.essentialWaiting {
			gate = droppableReserveWaiting() +
				float64(paddedWireLen(24))
		}
		if gate > reserve {
			reserve = gate
		}
	}
	if r := s.ackReserve(); r > reserve {
		reserve = r
	}
	if r := s.statusReserve(); r > reserve {
		reserve = r
	}
	if dropCharge == 0 && s.droppableRetxWaiting &&
		s.droppableRetxGateMax() > reserve {
		reserve = s.droppableRetxGateMax()
	}
	if s.essentialFlushDebtRetx &&
		!s.essentialFlushVolumeBlocked() {
		if r := s.flushDebtReserve(); r > reserve {
			reserve = r
		}
	}
	if !hasWin {
		if r := s.owedWinReserve(); r > reserve {
			reserve = r
		}
	}
	// A protected packet waiting for its turn keeps its
	// gate affordable against every other
	// retransmission: a small essential packet whose
	// own gate is the protected gate, spending down to
	// the plain reserve, otherwise repeats on every
	// refill cycle and the protected packet never
	// reaches its gate. The protected packet itself
	// does not come through here.
	if r := s.protectedRetxReserve(); r > reserve {
		reserve = r
	}
	return s.urgentTokens >= float64(n)+reserve
}

// pacerTakeUrgent deducts n wire bytes unconditionally, letting the
// bucket go into bounded debt. Retransmits use it so loss recovery is
// never starved by a collapsed rate estimate; the debt is repaid from
// future refills before new data flows. The floor scales with the
// effective rate: a fixed -256KiB floor at 50KB/s starves new data
// for five seconds while the bucket refills, so debt beyond ~50ms
// of rate is forgiven instead.
func (s *udpSession) pacerTakeUrgent(n int) {
	floor := s.effectiveRate() * 0.05
	if floor < udpMaxDatagram {
		floor = udpMaxDatagram
	}
	if floor > 64<<10 {
		floor = 64 << 10
	}
	s.pacerTakeUrgentFloor(n, -floor)
}

// pacerTakeUrgentFloor is pacerTakeUrgent with a caller-chosen debt
// floor: new udpMuxCtrl packets use a shallower floor than
// retransmits so a control burst cannot starve new data while the
// bucket refills from deep negative.
func (s *udpSession) pacerTakeUrgentFloor(n int, floor float64) {
	s.pacerRefill()
	s.pacerTokens -= float64(n)
	if s.pacerTokens < floor {
		s.pacerTokens = floor
	}
}

// retransmitGate reports whether one retransmission may
// go out now and the droppable share charge it carries:
// the whole wire length for any packet carrying droppable
// frames, droppable-only or mixed, and zero for data and
// essential-only packets. Charging a mixed packet only
// its droppable payload bytes let the padding and prefix
// overhead of a small WIN frame ride the essential lane
// at a fraction of its wire cost. The share burst floor
// is one maximum datagram, so a mixed retransmission
// always becomes affordable, and a gated one holds
// priority over droppable first transmissions until it
// goes out, so refill increments reach it first.
func (s *udpSession) retransmitGate(pkt *udpPkt) (int, bool) {
	dropCharge := 0
	hasWin := false
	if pkt.urgent {
		dropCharge = droppableShareCharge(pkt.data, len(pkt.wire))
		hasWin = payloadHasWin(pkt.data)
	}
	// Age protection: after enough competing bytes
	// served against this gated episode, the one
	// protected packet (the earliest eligible in
	// gated order) takes one bounded turn past the
	// reserves younger lanes keep re-arming, the
	// sequence order, and the share gate. Both
	// buckets still charge in full, so the turn is
	// repaid from refill like any other send. A
	// droppable protected packet may spend the share
	// bucket below zero only from a non-negative
	// balance, so total share debt stays within one
	// packet and refill repays it before the next
	// protected turn: bypassing the share gate from
	// any balance let a pool of protected packets
	// stack debt packet after packet, and the
	// droppable lane then waited out the whole stack.
	// Competing lanes waiting since the last
	// protected turn hold this turn until they have
	// served their ration of the refill; the eligible
	// packet may still send through the ordinary
	// gates meanwhile, which leave every waiting
	// lane's reserve affordable.
	protectedSeq, _, hasProtected := s.protectedRetx()
	protected := hasProtected && protectedSeq == pkt.seq &&
		!s.protectedTurnHeld(hasWin)
	// Droppable retransmissions spend the share bucket in
	// sequence order: while an older droppable packet is
	// gated, a smaller later one must not skim the share
	// refill increments the older packet is accumulating
	// toward its charge. Without the order, repeated small
	// droppable or mixed retransmissions each spent the
	// refill as it arrived and a maximum-size packet never
	// reached its share charge. The oldest gated packet
	// always progresses, because droppable first
	// transmissions already shed behind the hold.
	if dropCharge > 0 && !protected &&
		s.olderDroppableRetxWaiting(pkt.seq) {
		s.markRetxWaiting(pkt, dropCharge)
		return dropCharge, false
	}
	// A gated droppable retransmission keeps leaving the
	// WIN gate affordable until WIN serves its turn. A
	// standing exemption for any packet gated once let a
	// supply of droppable retransmissions drain the bucket
	// to the plain floor on every tick, so neither a
	// maximum WIN packet nor the essential gate was ever
	// reached. WIN first transmissions do not shed behind
	// the droppable hold, so WIN can serve the turn that
	// releases one retransmission below the gate, and the
	// lanes alternate instead of deadlocking.
	exemptWin := hasWin
	// Share alternation: after one droppable
	// retransmission against waiting WIN credit, further
	// retransmissions leave a smallest WIN packet's share
	// charge affordable, including retransmissions that
	// carry a WIN frame of their own. The waiting credit
	// is a distinct first transmission, and at a share
	// burst of one maximum datagram a maximum-size
	// WIN-carrying pool packet spending the full burst
	// through the ordinary gate left the owed packet
	// below its share charge on every refill cycle.
	shareWinGate := dropCharge > 0 && !protected &&
		s.winWaiting() && s.shareRetxServed &&
		!s.shareFirstServed &&
		s.droppableTokens-float64(dropCharge) <
			float64(paddedWireLen(24))
	aggregateOK := false
	if protected {
		s.urgentRefill(time.Now())
		aggregateOK = s.urgentTokens >=
			protectedRetxGate(pkt) &&
			(dropCharge == 0 || s.droppableTokens >= 0)
	} else {
		aggregateOK = s.retxAllowWin(time.Now(),
			len(pkt.wire), dropCharge, exemptWin)
	}
	if shareWinGate || !aggregateOK ||
		(!protected && dropCharge > 0 &&
			s.droppableTokens < float64(dropCharge)) {
		s.markRetxWaiting(pkt, dropCharge)
		return dropCharge, false
	}
	return dropCharge, true
}

// olderDroppableRetxWaiting reports whether a droppable-
// carrying retransmission older than seq is gated and
// still unacked.
func (s *udpSession) olderDroppableRetxWaiting(seq uint64) bool {
	for waiting := range s.retxWaiting {
		if waiting >= seq {
			continue
		}
		pkt := s.unacked[waiting]
		if pkt != nil && pkt.urgent &&
			droppableShareCharge(pkt.data, len(pkt.wire)) > 0 {
			return true
		}
	}
	return false
}

// chargeRetransmit counts one retransmission that
// reached the wire in the aggregate exempt bucket and,
// for droppable-carrying packets, the droppable share
// bucket.
func (s *udpSession) chargeRetransmit(pkt *udpPkt, dropCharge int) {
	seq, _, hasProtected := s.protectedRetx()
	protectedTurn := hasProtected && seq == pkt.seq
	s.urgentTokens -= float64(len(pkt.wire))
	if s.essentialFlushDebt &&
		s.urgentTokens < essentialFlushGate() {
		s.essentialFlushDebtRetx = true
	}
	s.removeRetxWaiting(pkt.seq)
	if dropCharge > 0 {
		s.droppableTokens -= float64(dropCharge)
		s.shareRetxServed = true
		s.shareFirstServed = false
		if !payloadHasWin(pkt.data) {
			// A droppable retransmission's share spend
			// consumes the WIN turn regardless of the
			// aggregate level: the scarcity it alternates
			// against WIN credit is in the share bucket,
			// and keying consumption to aggregate tokens
			// left the turn valid while tokens pinned
			// above the WIN gate, so held WIN credit shed
			// behind the retransmission hold forever.
			s.essentialFairServedWin = false
		}
		// The hold clears only when no other
		// droppable-carrying packet remains unacked
		// behind this one.
		s.refreshRetxWaiting()
	}
	// A retransmission that reached the wire serves the
	// retransmission turn; a WIN-carrying packet serves
	// the WIN turn as well. A data retransmission serves
	// no WIN turn, and one that spent below the WIN gate
	// consumes the WIN bypass it used.
	s.markRetxServed(len(pkt.wire))
	s.consumeControlTurns()
	if pkt.urgent && payloadHasWin(pkt.data) {
		// One packet, one age contribution: the
		// retransmission mark above already counted
		// this serve.
		s.markWinServedCounted(false, len(pkt.wire))
	} else {
		s.consumeWinTurn()
	}
	if dropCharge > 0 && s.droppableRetxWaiting {
		// Another droppable retransmission is gated
		// behind this one: a new episode, owed its own
		// WIN turn. A WIN packet that served against
		// this packet, or a WIN frame this packet
		// carried, must not leave the next packet
		// share-gated behind a WIN first transmission
		// that sheds behind the served record, with
		// held credit re-granting and shedding again
		// on every tick at full buckets.
		s.droppableRetxWinServed = false
		s.essentialFairServedWin = false
	}
	if protectedTurn {
		// The eligible head reached the wire, by
		// its protected turn or through the
		// ordinary gates: arm the competing-serve
		// ration for the next protected turn. The
		// reset stands after this packet's own
		// serve marks, so its bytes cannot count
		// toward the ration it arms.
		s.noteProtectedTurn()
	}
}

// retransmit resends one unacked packet, bounded by the
// shared pacing-exempt token bucket and still through the
// global bucket. Every caller (tick, fast
// retransmit, persist and tail probes) goes through here, so
// no path can dump the unacked window at once: the tick's
// first-due exemption and forgiven pacer debt previously let
// mass loss leave at multiples of a slow link's rate. It
// reports whether the packet went out; on a drop
// sentAt/retries are untouched so the timer retries it.
// A retransmission carrying droppable frames respects
// the droppable share bucket and the aggregate reserve
// gate like a first transmission, charged the whole wire
// length whether the packet is droppable-only or mixed.
// Essential frames in a mixed packet
// wait for the same bounded refill (the share and
// aggregate floors guarantee progress) instead of
// shedding droppable frames whose original transmission
// may already have arrived, which would re-grant WIN
// credit twice.
func (s *udpSession) retransmit(pkt *udpPkt) bool {
	if pkt.early && (s.fsProven || !s.canSendEarly ||
		s.earlyExpired(time.Now())) {
		// An early-sealed packet is retransmitted only
		// inside the early window it was first sent
		// in. Past it the peer drops early keys, so
		// the resend is wire volume nobody can open;
		// FS proof re-seals the packet under FS keys
		// and the ordinary timer takes over.
		return false
	}
	dropCharge, ok := s.retransmitGate(pkt)
	if !ok {
		return false
	}
	gated := func() bool {
		s.markRetxWaiting(pkt, dropCharge)
		return false
	}
	// Charge order: amplification, global, pacer. A later failure
	// refunds earlier buckets; urgent pacer debt is taken last so a
	// global drop cannot leave the session in debt for a packet
	// that never left. The amplification allowance is reserved
	// here, not merely checked, so a racing sender cannot spend
	// it between the check and the send and turn that pre-wire
	// drop into a billed write attempt.
	if len(pkt.wire) == 0 ||
		!s.reserveAmp(len(pkt.wire), s.validated) {
		if len(pkt.wire) > 0 {
			statInc("udp_amplification_drop")
		}
		return gated()
	}
	if !udpGlobalBucket.tryTake(len(pkt.wire)) {
		s.refundAmp(len(pkt.wire))
		return gated()
	}
	if pkt.urgent {
		// Control retransmits are pacing-exempt in both CC modes:
		// credit return starved by the pacer stalls the peer.
		// Debt floor scales with rate like data retransmits: a
		// fixed -64KiB floor is seconds of new-data starvation
		// on a slow link while the bucket refills.
		s.pacerTakeUrgent(len(pkt.wire))
	} else if cfg.udpCCDelay {
		s.pacerTakeUrgent(len(pkt.wire))
	} else if !s.pacerTake(len(pkt.wire)) {
		s.refundAmp(len(pkt.wire))
		udpGlobalBucket.refund(len(pkt.wire))
		return gated()
	}
	if _, err := s.conn.WriteToUDP(pkt.wire, s.peer); err != nil {
		s.refundAmp(len(pkt.wire))
		udpGlobalBucket.refund(len(pkt.wire))
		return gated()
	}
	s.chargeRetransmit(pkt, dropCharge)
	s.markSent(pkt, time.Now())
	pkt.retries++
	statInc("udp_retransmit")
	return true
}

func (s *udpSession) pacerRate() float64 {
	return s.pacerRateAt(time.Now())
}

func (s *udpSession) pacerRateAt(now time.Time) float64 {
	ceiling := cfg.udpMbps * 1e6 / 8
	if cfg.udpCCDelay && s.estRate > 0 {
		// Pace at the measured bottleneck rate with a
		// gain shaped by trough excess, never at
		// cwnd/srtt with a queue-poisoned srtt. The
		// probe gain scales with the baseline delay:
		// a pacing change reaches the trough one
		// round trip later, so a fixed gain builds
		// (gain-1)*minRTT of queue before the verdict
		// can answer it. Bounding the build per round
		// trip to the queue target keeps the
		// overshoot near the target at any delay,
		// while a short path still probes at the full
		// gain. Gain falls with trough excess, from
		// probe at no queue through unity near the
		// target to drain past twice it, instead of
		// flipping between probe and drain at the
		// verdict; jitter spread trims it further,
		// because the estimate under jitter reads ACK
		// bunching as capacity.
		probe := ccPaceGain
		if s.minRTT > 0 {
			if g := 1 + float64(ccQueueTarget)/
				float64(s.minRTT); g < probe {
				probe = g
			}
		}
		if floor := ccProbeGainFloor; probe < floor &&
			s.minRTT >= 250*time.Millisecond {
			// The floor stays above the wire
			// overhead ratio at every baseline:
			// stepping it down toward the ratio
			// on long paths left delivery barely
			// past the estimate, so a cold
			// estimate ramped for minutes. The
			// excess shaping below, not the
			// floor, is what stops the probe
			// buying into a standing queue.
			probe = floor
		}
		if s.ccTroughExcess(now) <= ccQueueTarget {
			// No queue stands in the trough: the
			// estimate is window- or pacer-sealed
			// under the link (a cold seed above
			// all), and only a full probe gain
			// lets delivery prove past it at a
			// rate that ramps in round trips, not
			// minutes. The inflight cap bounds
			// the queue this can build before the
			// trough verdict answers, and the
			// excess shaping below drains it.
			probe = ccPaceGain
			if s.ccStartup {
				// Startup doubles the probe:
				// delivery lags pacing by a
				// round trip, so a gain near
				// unity compounds at only a
				// few percent per round trip
				// against the lagging sample.
				probe = 2
			}
		}
		if (s.ccRateCollapsed(now) ||
			(s.ccRecoverPeak > 0 &&
				s.estRate < s.ccRecoverPeak &&
				now.Before(s.ccRecoverUntil))) &&
			s.ccTroughExcess(now) <= ccQueueTarget {
			// The estimate stands far under the
			// proven peak with no queue standing:
			// it collapsed against a stale
			// baseline or a depression since
			// drained, and the scaled probe gain
			// would ramp it back over tens of
			// seconds at a long delay. The cap
			// window, sized from the collapsed
			// estimate, bounds the queue a full
			// probe gain can build meanwhile.
			probe = ccPaceGain
		}
		if !s.lastLossAt.IsZero() &&
			now.Sub(s.lastLossAt) < 2*s.srtt &&
			s.ccTroughExcess(now) <= 50*time.Millisecond &&
			probe > 1 {
			// Recent loss under a shallow buffer:
			// probing past the estimate refills
			// the overflow before the trough
			// verdict can answer. Pace at the
			// estimate until loss stops.
			probe = 1
		}
		gain := probe
		if excess := s.ccTroughExcess(now); excess >= 0 {
			frac := float64(excess) /
				float64(2*ccQueueTarget)
			if frac > 1 {
				frac = 1
			}
			gain -= (probe - ccPaceDrain) * frac
			if spread := s.srtt - s.ccTrough(); spread > 0 {
				frac := float64(spread) /
					float64(200*time.Millisecond)
				if frac > 1 {
					frac = 1
				}
				gain -= 0.25 * frac
			}
			if gain < 0.85 {
				gain = 0.85
			}
			// Past a moderate excess, pacing
			// drains at most 0.85 of the estimate
			// until the trough proves stable
			// under that drain: a queue this
			// sender stands falls out of the
			// stable band, while a queue other
			// traffic holds does not move and
			// only then earns share probing. A
			// probe floor under an unproven
			// excess paces above the link into
			// the sender's own queue and holds
			// it standing. The floor also needs
			// the estimate at or under proven
			// delivery: an estimate standing
			// above delivery is already probing,
			// and flooring its gain compounds
			// the overstatement into queue.
			if excess > 50*time.Millisecond &&
				s.minRTT > 500*time.Millisecond &&
				excess <= 250*time.Millisecond &&
				s.lastSample > 0 &&
				s.estRate <= s.lastSample*21/20 {
				// Absorbed long baseline at a
				// moderate excess with the
				// estimate sealed at proven
				// delivery: full probe gain is
				// the share buy-back clock.
				// Drain pacing here delivers
				// exactly the estimate and
				// seals the share.
				gain = ccPaceGain
			} else if excess > 50*time.Millisecond &&
				!s.ccSuspectStable(now) {
				if gain > 0.85 {
					gain = 0.85
				}
			} else if (excess <= 50*time.Millisecond ||
				(excess <= 250*time.Millisecond &&
					s.ccSuspectStable(now) &&
					s.lastSample > 0 &&
					s.estRate <= s.lastSample)) &&
				gain < ccStandingGainMin {
				// The standing floor clears wire
				// overhead only on a long
				// baseline, where the scaled
				// probe gain falls under it; on
				// a short path it would stand
				// queue the probe gain already
				// clears.
				if s.minRTT >= 100*time.Millisecond {
					gain = ccStandingGainMin
				} else if gain < 1.05 {
					gain = 1.05
				}
			}
			if excess > 250*time.Millisecond &&
				s.ccSuspectStable(now) {
				if s.ccTrough() <= s.ccBaseFloor+
					2*ccQueueCeiling+250*time.Millisecond {
					// Stable deep trough: full
					// probe gain buys share at a
					// rate the window can
					// answer; a five-percent
					// probe grows the window
					// slower than sample noise
					// resets the estimate under
					// it. The probe stops at the
					// queue ceiling over the
					// lowest recent baseline,
					// past which pacing holds
					// the share it bought instead
					// of growing the queue
					// further.
					gain = ccPaceGain
				} else if gain < ccStandingGainMin {
					// Holding share past the
					// ceiling still paces above
					// wire overhead: at a drain
					// gain delivery falls under
					// the estimate, the sample
					// follows it down, and the
					// share spirals away.
					gain = ccStandingGainMin
				}
			}
		} else if s.ccQueueing(now) {
			gain = ccPaceDrain
		}
		rate := s.estRate * gain * s.wireFactor()
		// In deep trough excess, pacing also caps
		// near the delivered rate: after a link-rate
		// collapse the estimate stands at the old
		// rate while it decays, and pacing a drain
		// gain of that estimate into the depression
		// queue grows it for seconds. Delivery is
		// the rate the queue is actually serving.
		// The cap sits a probe gain above delivery,
		// not under it: a lengthened route's
		// delivered rate is cap-limited, and pacing
		// under it seals delivery at the collapsed
		// rate the re-baseline is about to lift.
		if s.lastSample > 0 &&
			s.ccTroughExcess(now) > 250*time.Millisecond &&
			!s.ccSuspectStable(now) {
			if r := s.lastSample * ccPaceGain; r < rate {
				rate = r
			}
		}
		if rate < udpMaxDatagram {
			// Floor of one datagram per second so a
			// collapsed estimate can always clock enough
			// ACKs to re-measure the path, without pacing
			// a slow link at a fixed 8KiB/s.
			rate = udpMaxDatagram
		}
		if rate < ceiling {
			return rate
		}
		return ceiling
	}
	if s.srtt > 0 {
		rate := s.cwnd / rateSRTT(s.srtt).Seconds() *
			s.wireFactor()
		if rate < ceiling {
			return rate
		}
	}
	return ceiling
}

// publishRateHint mirrors the current rate estimate to
// the mux writer, including a reset or discounted one:
// publishing only positive estimates left the writer
// sizing batches to the pre-migration or pre-idle rate
// while the session paced at the probe rate.
func (s *udpSession) publishRateHint() {
	if s.mux != nil {
		s.mux.rateHint.Store(int64(s.estRate))
	}
}

// ageCCOnIdle discounts congestion state after a long idle gap,
// before the first fresh ACK can correct it. Without this a trunk
// resuming after a route change bursts at the stale estimate's
// pacing and inflight cap into what may now be a slow link.
func (s *udpSession) ageCCOnIdle(now time.Time) {
	if s.lastRTTAt.IsZero() || now.Sub(s.lastRTTAt) <= ccMinRTTWindow {
		return
	}
	s.ccStartup = false
	// cwnd is stale in both modes: discounting only the rate
	// estimate left a multi-megabyte window (and AIMD pacing
	// at cwnd/srtt) to burst into a possibly slower path.
	if s.cwnd > 64<<10 {
		s.cwnd = 64 << 10
	}
	// ssthresh and srtt are equally stale: a multi-megabyte
	// ssthresh lets slow start double cwnd per RTT back to the
	// old window before any queueing signal, and a tiny stale
	// srtt makes AIMD pacing cwnd/srtt a ceiling-rate burst.
	// Clamp both; fresh samples re-raise them.
	if s.ssthresh > 64<<10 {
		s.ssthresh = 64 << 10
	}
	if s.srtt < 100*time.Millisecond {
		s.srtt = 100 * time.Millisecond
	}
	s.rttvar = 0
	if s.estRate > 512<<10 {
		// Discount the estimate to a probe rate in
		// both modes: it also sizes the writer batch
		// and the retransmit budget, so a stale
		// estimate bursts there even when AIMD pacing
		// itself runs off cwnd and srtt.
		s.estRate = 512 << 10
	}
	if cfg.udpCCDelay && s.estRate > 0 {
		// Clear the propagation baseline so startup gain
		// cannot multiply the discounted estimate before a
		// fresh sample re-proves the path: pacing at a
		// stale 1MiB/s into a slow link is the post-idle
		// burst.
		s.minRTT = 0
		s.minRTTAt = time.Time{}
		s.ccTroughCur = 0
		s.ccTroughPrev = 0
		s.ccTroughAt = time.Time{}
		s.ccTroughHighSince = time.Time{}
		s.ccEstPeak = 0
		s.ccEstPeakAt = time.Time{}
		s.estPeakAt = now.Add(-ccEstRateWindow - time.Second)
		s.lastSample = 0
		s.resetAckWin()
	}
	if cap := s.urgentTokenCap(); s.urgentTokens > cap {
		s.urgentTokens = cap
	}
	if burst := s.droppableBurst(); s.droppableTokens > burst {
		s.droppableTokens = burst
	}
	// Mark the aging done; the next RTT sample re-baselines.
	s.lastRTTAt = now
	s.publishRateHint()
}

// releaseSendSegment drops a segment's parked reference, if
// it holds one.
func (s *udpSession) releaseSendSegment(seg sendSegment) {
	if seg.parked && s.mux != nil {
		s.mux.writer.releaseParkedGen(seg.sid, seg.id.gen)
	}
}

// appendMuxChunk queues one writer data/control batch into the
// send buffer with per-frame incarnation identity. Frames whose
// incarnation was already replaced are dropped here; survivors
// are rechecked at packetization, since the buffer can wait
// behind pacing and window limits while a sid is reused.
// Each segment holds a parked reference for its generation,
// so sid churn behind a withheld ACK cannot evict the
// generation and fail the parked DATA/FIN tail closed.
// releaseGatheredChunk ends the writer's gathered-WIN
// count for a chunk the session actor has taken
// custody of. From here the credit is visible through
// the actor's own queues: queued packets, held shed
// credit, or send-buffer segments.
func (s *udpSession) releaseGatheredChunk(chunk muxCtrlChunk) {
	if s.mux == nil || chunk.winGathered <= 0 {
		return
	}
	// Only the tagged count ends here. Scanning the
	// chunk for WIN frames and releasing that many
	// units cleared gathered credit belonging to a
	// different batch whenever an untagged or already
	// released chunk carried WIN frames, making the
	// other batch's credit invisible to winWaiting.
	s.mux.writer.releaseWinGathered(chunk.winGathered,
		chunk.winGatheredCredit)
}

func (s *udpSession) appendMuxChunk(chunk muxCtrlChunk) {
	s.releaseGatheredChunk(chunk)
	if s.sendSegBytes != len(s.sendBuf) {
		// Bytes entered the buffer without segment tracking;
		// cover them as one committed segment so frame
		// offsets stay aligned with the buffer. Reply
		// charges on the covered segments move to the
		// cover segment: the bytes still go out, so
		// their custody must settle at packetization,
		// not strand with the discarded tracking.
		var covered []*natCharge
		for _, seg := range s.sendSegs {
			s.releaseSendSegment(seg)
			covered = append(covered, seg.charges...)
		}
		s.sendSegs = nil
		s.sendSegBytes = 0
		if len(s.sendBuf) > 0 {
			s.sendSegs = append(s.sendSegs,
				sendSegment{n: len(s.sendBuf), committed: true,
					charges: covered})
			s.sendSegBytes = len(s.sendBuf)
		} else {
			for _, charge := range covered {
				charge.refund()
			}
		}
	}
	data, ids, charges := s.revalidateCtrlPayloadCharges(
		chunk.data, chunk.ids, chunk.charges)
	if len(data) == 0 {
		return
	}
	frames, rest, ok := splitMuxFrames(data)
	if !ok || len(rest) > 0 {
		// Not frame-aligned: preserve the bytes as one
		// committed segment rather than dropping stream
		// data, with their reply charges in custody.
		s.sendBuf = append(s.sendBuf, data...)
		s.sendSegs = append(s.sendSegs, sendSegment{
			n: len(data), committed: true, charges: charges})
		s.sendSegBytes += len(data)
		return
	}
	s.sendBuf = append(s.sendBuf, data...)
	for i, f := range frames {
		var id essentialIdentity
		if i < len(ids) {
			id = ids[i]
		}
		var charge *natCharge
		if i < len(charges) {
			charge = charges[i]
		}
		seg := sendSegment{n: 2 + len(f), id: id,
			charges: []*natCharge{charge}}
		if len(f) >= 8 {
			seg.sid = binary.BigEndian.Uint32(f[0:4])
		}
		if id.gen != 0 && s.mux != nil {
			s.mux.writer.noteParkedGen(seg.sid, id.gen)
			seg.parked = true
		}
		s.sendSegs = append(s.sendSegs, seg)
		s.sendSegBytes += 2 + len(f)
	}
}

// dropStaleSendSegments splices uncommitted frames overlapping
// the first limit send-buffer bytes whose incarnation has been
// replaced, and ASSOCIATE replies that waited in the buffer
// past the queue-age bound: packetization is the final
// emission check, so a reply held behind pacing or the
// window drops here with its charge refunded instead of
// refreshing its destination stale. It reports whether
// anything was dropped, so the caller recomputes its packet
// size against the shorter buffer.
func (s *udpSession) dropStaleSendSegments(limit int) bool {
	if len(s.sendSegs) == 0 || limit <= 0 {
		return false
	}
	if s.sendSegBytes > len(s.sendBuf) {
		// Tracking no longer describes the buffer:
		// cover the bytes as one committed segment,
		// carrying reply charges with it, rather
		// than splicing at wrong offsets or
		// stranding custody.
		var covered []*natCharge
		for _, seg := range s.sendSegs {
			s.releaseSendSegment(seg)
			covered = append(covered, seg.charges...)
		}
		s.sendSegs = nil
		s.sendSegBytes = 0
		if len(s.sendBuf) > 0 {
			s.sendSegs = append(s.sendSegs,
				sendSegment{n: len(s.sendBuf),
					committed: true, charges: covered})
			s.sendSegBytes = len(s.sendBuf)
		} else {
			for _, charge := range covered {
				charge.refund()
			}
		}
		return false
	}
	type span struct{ idx, off, n int }
	var stale []span
	var fail []*muxStream
	now := time.Now()
	if s.mux != nil {
		s.mux.mu.Lock()
		s.mux.writer.mu.Lock()
	}
	off := 0
	for i, seg := range s.sendSegs {
		if off >= limit {
			break
		}
		if !seg.committed && off+seg.n <= len(s.sendBuf) {
			drop := false
			if s.mux != nil && seg.n >= 10 {
				frame := s.sendBuf[off+2 : off+seg.n]
				if isStale, kill := s.mux.ctrlStaleLocked(frame, seg.id); isStale {
					drop = true
					if kill != nil {
						fail = append(fail, kill)
					}
				}
			}
			if !drop {
				for _, charge := range seg.charges {
					if charge.aged(now) {
						drop = true
						statInc("assoc_queue_age_drop")
						break
					}
				}
			}
			if drop {
				stale = append(stale, span{i, off, seg.n})
			}
		}
		off += seg.n
	}
	if s.mux != nil {
		s.mux.writer.mu.Unlock()
		s.mux.mu.Unlock()
	}
	for _, stream := range fail {
		s.mux.killStream(stream, true)
	}
	if len(stale) == 0 {
		return false
	}
	for i := len(stale) - 1; i >= 0; i-- {
		sp := stale[i]
		s.releaseSendSegment(s.sendSegs[sp.idx])
		for _, charge := range s.sendSegs[sp.idx].charges {
			charge.refund()
		}
		s.sendBuf = append(s.sendBuf[:sp.off], s.sendBuf[sp.off+sp.n:]...)
		s.sendSegs = append(s.sendSegs[:sp.idx], s.sendSegs[sp.idx+1:]...)
		s.sendSegBytes -= sp.n
		statInc("udp_mux_data_stale_drop")
	}
	return true
}

// consumeSendSegments advances segment tracking after n send
// buffer bytes were packetized, returning the reply charges
// the packet carries. A partially consumed frame is
// committed: its remainder can no longer be spliced out, so
// its parked reference is released either way. Reply charges
// travel with the packet and commit at its first successful
// wire send, not at packetization: the packet may still drop
// pre-wire and wait for retransmit, and committing here
// refreshed the destination for a reply that had not gone
// out. The age check before packetization has already
// dropped any reply past its bound.
func (s *udpSession) consumeSendSegments(n int) []*natCharge {
	var charges []*natCharge
	for n > 0 && len(s.sendSegs) > 0 {
		seg := &s.sendSegs[0]
		charges = append(charges, seg.charges...)
		seg.charges = nil
		if seg.n > n {
			seg.n -= n
			seg.committed = true
			s.releaseSendSegment(*seg)
			seg.parked = false
			s.sendSegBytes -= n
			return charges
		}
		s.releaseSendSegment(*seg)
		n -= seg.n
		s.sendSegBytes -= seg.n
		s.sendSegs = s.sendSegs[1:]
	}
	if len(s.sendSegs) == 0 {
		s.sendSegBytes = 0
	}
	return charges
}

// earlyExpired reports whether the early-data window
// has closed: 3 seconds from the hello and at most
// 2 seconds after the reply was sent, whichever bound
// is tighter.
func (s *udpSession) earlyExpired(now time.Time) bool {
	if now.Sub(s.helloTime) > 3*time.Second {
		return true
	}
	return !s.replyTime.IsZero() &&
		now.Sub(s.replyTime) > 2*time.Second
}

func (s *udpSession) trySend() {
	now := time.Now()
	s.ageCCOnIdle(now)
	for len(s.sendBuf) > 0 || (s.finQueued && !s.finSent) {
		if s.nextSeq >= seqCeiling {
			s.close()
			return
		}
		hardCap := ccInflightHardCap(s.estRate, s.srtt)
		if s.ccStartup && s.estRate > 0 && s.srtt > 0 {
			if want := int(s.estRate *
				s.srtt.Seconds() * 2.5); want > hardCap {
				hardCap = want
			}
			if hardCap > 32<<20 {
				hardCap = 32 << 20
			}
		}
		if len(s.unacked) >= ccPacketHardCap(s.estRate, s.srtt) ||
			s.inflight >= hardCap {
			return
		}
		chunkLen := len(s.sendBuf)
		fin := false
		if chunkLen == 0 {
			fin = true
		} else if chunkLen > udpDataMax {
			chunkLen = udpDataMax
		}
		if chunkLen > hardCap-s.inflight {
			chunkLen = hardCap - s.inflight
		}
		// The advertised rwnd is a hard cap, including rwnd=0; the
		// only exception is a 1-byte persist probe armed by tick.
		probe := s.persistProbe && s.peerRwnd == 0 && chunkLen > 0 && s.inflight == 0
		if probe {
			chunkLen = 1
		} else {
			window := int(s.cwnd)
			if int(s.peerRwnd) < window {
				window = int(s.peerRwnd)
			}
			if cfg.udpCCDelay {
				if cap := s.ccInflightCapNow(time.Now()); cap < window {
					window = cap
				}
			}
			if chunkLen > 0 && s.inflight >= window {
				return
			}
			if chunkLen > window-s.inflight && window > s.inflight {
				chunkLen = window - s.inflight
			}
		}
		// Drop stale-incarnation frames this packet would
		// touch, then recompute against the shorter buffer.
		if chunkLen > 0 && s.dropStaleSendSegments(chunkLen) {
			continue
		}
		wireLen := paddedWireLen(24 + chunkLen)
		if !s.validated && s.bytesSent.Load()+int64(wireLen) > 3*s.bytesRecv.Load() {
			return // amplification cap; queued until validated
		}
		early := !s.fsProven
		if early {
			// Early acceptance covers DATA only: a FIN
			// sealed under the early keys is not acted
			// on by the peer, so it waits for FS proof
			// instead of consuming the FIN sequence.
			if fin {
				return
			}
			// Early s2c only on the terms session setup
			// recorded: fresh nonce plus valid ticket.
			if !s.canSendEarly || s.earlyDgramsOut >= earlyMaxDgrams ||
				s.earlyBytesOut+chunkLen > earlyMaxBytes ||
				s.earlyExpired(now) {
				return // pause until FS proof
			}
		}
		if !s.pacerTake(wireLen) {
			s.schedulePaceWake(wireLen)
			return
		}
		if !udpGlobalBucket.tryTake(wireLen) {
			s.pacerTokens += float64(wireLen)
			return
		}
		if probe {
			s.persistProbe = false
		}
		data := append([]byte{}, s.sendBuf[:chunkLen]...)
		s.sendBuf = s.sendBuf[chunkLen:]
		charges := s.consumeSendSegments(chunkLen)
		prefix, sendTs := s.dataPrefix()
		ptData := append(prefix, data...)
		seq := s.nextSeq
		s.nextSeq++
		keys := &s.sk.s2c
		if early {
			keys = &s.sk.earlyS2C
			s.earlyBytesOut += chunkLen
			s.earlyDgramsOut++
		}
		typ := byte(udpDATA)
		if fin {
			typ = udpFIN
			s.finSent = true
		}
		wire := s.sealDatagram(keys, typ, seq, ptData)
		if chunkLen > 0 {
			s.noteWireRatio(len(wire), chunkLen)
		}
		pkt := &udpPkt{seq: seq, data: data, fin: fin, wire: wire, sendTs: sendTs, firstSent: now, early: early, charges: charges}
		s.unacked[seq] = pkt
		s.inflight += chunkLen
		if s.sendRaw(wire, s.peer) {
			s.markSent(pkt, now)
		} else {
			// Packet stays unacked for retransmit, which charges
			// again; refund this attempt's buckets. sentAt stays
			// zero so no ACK can claim it before it is sent.
			udpGlobalBucket.refund(wireLen)
			s.pacerTokens += float64(wireLen)
		}
	}
}

const (
	urgentMaxPkts = 128
	urgentMaxByt  = 64 << 10
)

// muxCtrlDroppable reports whether every frame in a packed
// control payload is WIN, PING, or PONG: shed WIN credit is
// held and re-granted once urgent volume drains (see
// noteShedWin), and PING/PONG are keepalives, so all three
// may be shed under pressure instead of closing the
// session. Only SYNACK/SYNFAIL/RST are essential state;
// treating a shed PING as essential marked essential frames
// waiting when none were held in retry, raising every
// waiting gate and charge floor for a frame that was
// simply dropped.
func muxCtrlDroppable(payload []byte) bool {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 || len(frames) == 0 {
		return false
	}
	for _, f := range frames {
		if f[4] != muxWIN && f[4] != muxPING && f[4] != muxPONG {
			return false
		}
	}
	return true
}

// hasEssentialCtrl reports whether a packed control payload
// carries an essential SYNACK/SYNFAIL/RST frame.
func hasEssentialCtrl(payload []byte) bool {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return false
	}
	for _, f := range frames {
		if len(f) >= 8 {
			switch f[4] {
			case muxSYNACK, muxSYNFAIL, muxRST:
				return true
			}
		}
	}
	return false
}

// droppablePayloadBytes is the length-prefixed payload
// bytes of the WIN/PING/PONG frames in a packed control
// payload.
func droppablePayloadBytes(payload []byte) int {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return 0
	}
	n := 0
	for _, f := range frames {
		if len(f) >= 8 && (f[4] == muxWIN || f[4] == muxPING ||
			f[4] == muxPONG) {
			n += 2 + len(f)
		}
	}
	return n
}

// droppableShareCharge is the droppable share-bucket
// charge for one control packet: the whole wire length
// when the packet carries any WIN/PING/PONG frame, mixed with
// essential frames or not, and zero otherwise. Charging
// only the droppable payload bytes of a mixed packet let
// its padding and prefix overhead bypass the share, so a
// small WIN frame riding an essential frame cost a
// fraction of the same WIN frame sent alone.
func droppableShareCharge(payload []byte, wireLen int) int {
	if droppablePayloadBytes(payload) > 0 {
		return wireLen
	}
	return 0
}

// splitDroppableCtrl separates the WIN/PING/PONG frames of a
// packed control payload from the rest, preserving order and
// incarnation identity in both halves. mixed reports whether
// both halves are non-empty.
func splitDroppableCtrl(payload []byte, ids []essentialIdentity) (
	kept []byte, keptIDs []essentialIdentity,
	shed []byte, shedIDs []essentialIdentity, mixed bool) {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return payload, ids, nil, nil, false
	}
	for i, f := range frames {
		var id essentialIdentity
		if i < len(ids) {
			id = ids[i]
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f)))
		if f[4] == muxWIN || f[4] == muxPING || f[4] == muxPONG {
			shed = append(shed, lb[:]...)
			shed = append(shed, f...)
			shedIDs = append(shedIDs, id)
		} else {
			kept = append(kept, lb[:]...)
			kept = append(kept, f...)
			keptIDs = append(keptIDs, id)
		}
	}
	return kept, keptIDs, shed, shedIDs,
		len(kept) > 0 && len(shed) > 0
}

// shedWinEntry is WIN credit held for re-grant, bound to the
// stream incarnation that earned it: sids are reused, and
// credit re-granted to a later incarnation is window the new
// stream was never promised.
type shedWinEntry struct {
	credit uint32
	queue  *outQueue
	gen    uint64
}

// noteShedWin records WIN credit from a shed frame for re-grant.
// The credit was already consumed from grantPending when the WIN
// was gathered, so dropping it here loses it permanently and a
// sender stopped at a zero window stalls with nothing to earn a
// later grant. Actor goroutine only.
func (s *udpSession) noteShedWin(frame []byte, queue *outQueue) {
	s.noteShedWinGen(frame, queue, 0)
}

func (s *udpSession) noteShedWinGen(frame []byte, queue *outQueue, gen uint64) {
	if len(frame) < 12 || frame[4] != muxWIN || s.mux == nil {
		return
	}
	sid := binary.BigEndian.Uint32(frame[0:4])
	credit := binary.BigEndian.Uint32(frame[8:12])
	if credit == 0 {
		return
	}
	// Identity comes from the gathered frame, never from a sid
	// lookup at shed time: the sid may have been reused between
	// gather and shed, and looking it up would bind the old
	// stream's credit to the new incarnation. The lookup is
	// only a fallback for frames gathered without identity.
	q := queue
	if q == nil {
		s.mux.writer.mu.Lock()
		q = s.mux.writer.queues[sid]
		if q != nil && gen == 0 {
			gen = q.gen
		}
		s.mux.writer.mu.Unlock()
	}
	if q == nil {
		return // stream already gone; credit dies with it
	}
	if s.shedWin == nil {
		s.shedWin = map[uint32]shedWinEntry{}
	}
	if _, exists := s.shedWin[sid]; !exists && len(s.shedWin) >= muxMaxStreams {
		// Bound the map: entries for dead incarnations are
		// pruned first. Live streams number at most
		// muxMaxStreams, so a pruned map always has room for
		// a live stream's credit; churned sids cannot grow
		// it without bound while urgent volume stays high.
		s.mux.writer.mu.Lock()
		for id, e := range s.shedWin {
			if s.mux.writer.queues[id] != e.queue {
				delete(s.shedWin, id)
			}
		}
		s.mux.writer.mu.Unlock()
		if len(s.shedWin) >= muxMaxStreams {
			return
		}
	}
	e := s.shedWin[sid]
	if e.queue != q || (gen != 0 && e.gen != 0 && e.gen != gen) {
		e = shedWinEntry{queue: q, gen: gen}
	} else if e.gen == 0 {
		e.gen = gen
	}
	if uint64(e.credit)+uint64(credit) > 0xffffffff {
		e.credit = 0xffffffff
	} else {
		e.credit += credit
	}
	s.shedWin[sid] = e
}

func (s *udpSession) noteShedWinPayload(payload []byte, ids []essentialIdentity) {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return
	}
	for i, f := range frames {
		var q *outQueue
		var gen uint64
		if i < len(ids) {
			q = ids[i].queue
			gen = ids[i].gen
			if q == nil && ids[i].stream != nil {
				q = ids[i].stream.outQ
			}
		}
		s.noteShedWinGen(f, q, gen)
	}
}

// synackRetryPending reports whether a SYNACK for this sid is
// held in essential retry. WIN credit for the same incarnation
// must stay held until that SYNACK is actually queued: a WIN
// emitted first is credit the peer cannot attribute to a
// stream it has not been told about, and the credit is lost.
func (s *udpSession) synackRetryPending(sid uint32, queue *outQueue) bool {
	for k, e := range s.essentialRetry {
		if k.sid != sid || k.typ != muxSYNACK {
			continue
		}
		if queue == nil || k.queue == nil || k.queue == queue ||
			(e.stream != nil && e.stream.outQ == queue) {
			return true
		}
	}
	return false
}

// flushShedWin re-grants held WIN credit once urgent volume has
// drained below half the bound, so the re-grant is not shed
// again immediately. Held credit owed the WIN first turn
// re-grants at the half bound as well: its packet crosses
// the half bound once, and waiting for volume to drain
// deadlocks it against the gated retransmission that
// cannot progress until the WIN packet sends. Called
// from tick.
func (s *udpSession) flushShedWin() {
	if len(s.shedWin) == 0 || s.mux == nil || s.finSent {
		return
	}
	if (s.urgentPkts >= urgentMaxPkts/2 ||
		s.urgentByt >= urgentMaxByt/2) &&
		!s.shedWinFirstTurn() {
		return
	}
	for sid, e := range s.shedWin {
		// Ordering: WIN must never overtake its SYNACK. If
		// the SYNACK is still pending in the writer or held
		// in essential retry, keep the credit held.
		if s.synackRetryPending(sid, e.queue) {
			continue
		}
		s.mux.writer.mu.Lock()
		synackPending := s.mux.writer.synackHeldLocked(sid, e.queue)
		stale := s.mux.writer.genStaleLocked(sid, e.gen) ||
			s.mux.writer.identityDeadLocked(essentialIdentity{queue: e.queue})
		s.mux.writer.mu.Unlock()
		if stale {
			// Credit from a superseded incarnation dies
			// with it, even while the sid is vacant.
			delete(s.shedWin, sid)
			continue
		}
		if synackPending {
			continue
		}
		// Re-grant only to the incarnation that earned the
		// credit, checked and applied under one lock hold; a
		// reused sid's new stream starts from its own
		// promised window.
		s.mux.writer.enqueueWinIfQueue(sid, e.queue, e.credit)
		delete(s.shedWin, sid)
	}
	if len(s.shedWin) == 0 {
		s.shedWin = nil
	}
}

// ccExemptShare is the share of the effective rate that
// all pacing-exempt lanes together may spend sustained:
// essential and droppable control, retransmits, and
// standalone ACK/STATUS/RST datagrams are all gated on
// and charged in full to one aggregate bucket refilling
// at this share, so their combination cannot exceed the
// refill or consume every refill increment ahead of new
// data. Two thirds for the exempt lanes leaves at least
// a third of the effective rate to accumulate for data,
// while recovery and credit return still progress at the
// aggregate share.
const ccExemptShare = 2.0 / 3.0

// urgentRefillRate is the aggregate exempt bucket refill
// rate: the exempt share of the effective rate, floored
// at the same share of one maximum datagram per second
// so recovery and credit return always progress on a
// collapsed estimate without a fixed control lane above
// a slow link's rate.
func (s *udpSession) urgentRefillRate() float64 {
	rate := s.effectiveRate() * s.wireFactor() * ccExemptShare
	if floor := udpMaxDatagram * ccExemptShare; rate < floor {
		rate = floor
	}
	return rate
}

// urgentTokenCap is the shared exempt bucket burst bound scaled
// to the effective rate: a fixed 64KiB burst is half a second
// of a 128KiB/s link dumped ahead of data. Before any rate
// measurement exists the burst is the initial window, enough
// for stream setup; once an implied or estimated rate exists
// the cap is a pacing burst of the exempt refill rate, so a
// measured slow path does not keep the setup burst. The cap
// floor (exemptCapFloor) stays above the highest waiting
// gate and the raised ACK charge floor, so ACK charges are
// never identically zero at slow rates and a full bucket
// always admits a gated maximum-size packet above its
// reserve, droppable packets included.
func (s *udpSession) urgentTokenCap() float64 {
	if s.estRate <= 0 && s.srtt <= 0 {
		return 16 << 10
	}
	cap := ccPaceBurst(s.urgentRefillRate())
	if floor := exemptCapFloor(); cap < floor {
		cap = floor
	}
	if cap > urgentMaxByt {
		cap = urgentMaxByt
	}
	return cap
}

// ccDroppableShare is the share of the effective rate that
// droppable urgent transmissions may spend sustained,
// first transmissions and retransmissions alike. The
// aggregate exempt bucket refills at two thirds of the
// effective rate, and droppable packets are picked ahead
// of new data, so a packed droppable stream could skim
// the aggregate refill ahead of data and recovery.
// Bounding the lane to half the effective rate leaves at
// least a sixth of the effective rate inside the
// aggregate share for essential control and
// retransmissions, while credit return still progresses
// at the share rate.
const ccDroppableShare = 0.5

// droppableRate is the droppable lane refill rate: the
// share of the effective rate, floored at the same share
// of one maximum datagram per second.
func (s *udpSession) droppableRate() float64 {
	rate := s.effectiveRate() * s.wireFactor() * ccDroppableShare
	if floor := udpMaxDatagram * ccDroppableShare; rate < floor {
		rate = floor
	}
	return rate
}

// droppableBurst is the droppable lane bucket size: the
// share of the pacing burst at the effective rate, bounded
// to [one maximum datagram, 32KiB], so a full bucket admits
// at least one packed droppable packet but cannot dump a
// large burst ahead of data on a fast link.
func (s *udpSession) droppableBurst() float64 {
	burst := ccPaceBurst(s.effectiveRate()) * ccDroppableShare
	if burst < udpMaxDatagram {
		burst = udpMaxDatagram
	}
	if burst > 32<<10 {
		burst = 32 << 10
	}
	return burst
}

func (s *udpSession) urgentRefill(now time.Time) {
	// Refill at the exempt share of the effective rate,
	// floored at that share of one maximum datagram per
	// second, so credit return still flows on a collapsed
	// estimate without a fixed control lane on a slow
	// link. Before any measurement the probe rate
	// (initial window over initial RTO) applies through
	// the effective rate.
	rate := s.urgentRefillRate()
	cap := s.urgentTokenCap()
	if !s.urgentLast.IsZero() {
		s.urgentTokens += now.Sub(s.urgentLast).Seconds() * rate
		if s.urgentTokens > cap {
			s.urgentTokens = cap
		}
	} else {
		s.urgentTokens = cap
	}
	s.urgentLast = now
	// The droppable share bucket refills alongside, at its
	// share of the effective rate with its burst clamped,
	// so sustained droppable traffic is share-bound even
	// while the aggregate bucket has tokens.
	burst := s.droppableBurst()
	if !s.droppableLast.IsZero() {
		s.droppableTokens += now.Sub(s.droppableLast).Seconds() *
			s.droppableRate()
		if s.droppableTokens > burst {
			s.droppableTokens = burst
		}
	} else {
		s.droppableTokens = burst
	}
	s.droppableLast = now
}

// essentialIdentity is the incarnation a frame belongs to.
// All nil means no incarnation existed when the frame was
// created; any incarnation appearing later under the sid
// makes it stale. gen is that incarnation's generation (the
// sid generation at creation for unbound frames); a
// superseded generation stays stale after the replacing
// incarnation leaves, which occupant checks alone cannot
// express.
type essentialIdentity struct {
	stream  *muxStream
	pending *muxPending
	queue   *outQueue
	gen     uint64
}

// muxCtrlChunk is one writer batch (control or data lane)
// plus the incarnation identity of each frame, in frame order.
// parked means the chunk holds one parkedGen reference per
// stamped frame, released by its final holder once the
// frames are emitted, dropped, or re-parked.
type muxCtrlChunk struct {
	data   []byte
	ids    []essentialIdentity
	parked bool
	// winGathered and winGatheredCredit are the
	// gathered WIN frames this chunk carries, counted
	// in the writer's waiting-credit total until the
	// session actor takes custody of the chunk.
	winGathered       int
	winGatheredCredit int64
	// onSent carries frame completion callbacks with
	// the chunk. Custody passes to the session actor
	// with the chunk, and the callbacks fire only once
	// the actor has appended or queued it: firing at
	// channel hand-off let stream completion tear the
	// stream down while its FIN still waited for the
	// actor, where a sid reuse could then splice the
	// FIN out of the send buffer as stale.
	onSent []func()
	// charges carries each frame's ASSOCIATE reply
	// charge in frame order, parallel to ids. A frame
	// dropped from the chunk refunds its charge; a
	// surviving frame's charge passes to its send
	// segment and commits at packetization.
	charges []*natCharge
}

// chargeAt returns the charge for frame i, or nil
// when the chunk carries none for it.
func (c muxCtrlChunk) chargeAt(i int) *natCharge {
	if i < len(c.charges) {
		return c.charges[i]
	}
	return nil
}

// refundCharges refunds every charge in the chunk:
// the chunk was dropped before any frame reached
// the wire.
func (c muxCtrlChunk) refundCharges() {
	for _, charge := range c.charges {
		charge.refund()
	}
}

// sendSegment is one length-prefixed mux frame inside the
// session send buffer. committed marks a frame whose first
// bytes already left in an earlier packet: its remainder must
// follow, or the peer's frame stream desynchronizes.
type sendSegment struct {
	n         int // bytes still in sendBuf, length prefix included
	sid       uint32
	id        essentialIdentity
	committed bool
	// parked means the segment holds a parkedGen reference
	// for its frame, released when the segment is consumed,
	// committed by partial packetization, or spliced out.
	parked bool
	// charges are the ASSOCIATE reply charges in
	// custody with this segment. They commit when
	// packetization first consumes the segment, and
	// refund when it is spliced out stale or
	// queue-aged, or still buffered at actor exit.
	// A segment covering untracked bytes may carry
	// several frames' charges.
	charges []*natCharge
}

type essentialKey struct {
	sid     uint32
	typ     byte
	stream  *muxStream
	pending *muxPending
	queue   *outQueue
	gen     uint64
}

func (id essentialIdentity) key(sid uint32, typ byte) essentialKey {
	return essentialKey{sid: sid, typ: typ, stream: id.stream, pending: id.pending, queue: id.queue, gen: id.gen}
}

// ctrlStaleLocked reports whether a frame's incarnation has
// been replaced under its sid. Caller holds
// trunk.mu and writer.mu, so the check is atomic with sid reuse
// (creation and publication insert under trunk.mu). A SYNACK
// whose stream is still live but whose queue identity no longer
// matches cannot be delivered as gathered; the stream is
// returned so the caller can fail it honestly with an RST
// instead of dropping the SYNACK silently. A SYNACK with a live
// stream and no queue identity is deliverable: the stream
// identity alone proves the incarnation.
func (t *muxTrunk) ctrlStaleLocked(frame []byte, id essentialIdentity) (bool, *muxStream) {
	if len(frame) < 8 {
		return false, nil
	}
	sid := binary.BigEndian.Uint32(frame[0:4])
	switch frame[4] {
	case muxSYNACK, muxRST, muxSYNFAIL, muxWIN, muxDATA, muxFIN:
		// Superseded generation or tombstoned identity:
		// stale permanently, including while the sid is
		// vacant between incarnations. Occupant checks
		// below only cover frames without a stamp or a
		// remembered identity.
		if t.writer.genStaleLocked(sid, id.gen) ||
			t.writer.identityDeadLocked(id) {
			if frame[4] == muxSYNACK && id.stream != nil &&
				t.streams[sid] == id.stream {
				// The stream is live but its SYNACK
				// cannot be delivered as gathered;
				// fail it honestly.
				return true, id.stream
			}
			return true, nil
		}
	}
	switch frame[4] {
	case muxSYNACK:
		if id.stream != nil {
			if t.streams[sid] != id.stream {
				return true, nil
			}
			if id.queue != nil && t.writer.queues[sid] != id.queue {
				return true, id.stream
			}
			return false, nil
		}
		if id.queue != nil {
			return t.writer.queues[sid] != id.queue, nil
		}
		return t.streams[sid] != nil || t.pending[sid] != nil ||
			t.writer.queues[sid] != nil, nil
	case muxRST, muxSYNFAIL:
		return t.writer.essentialStaleLocked(sid, id.stream, id.pending, id.gen), nil
	case muxWIN, muxDATA, muxFIN:
		if id.queue != nil {
			if q := t.writer.queues[sid]; q != nil {
				return q != id.queue, nil
			}
			// The queue is unregistered. That alone is not
			// staleness: normal completion unregisters the
			// queue once the gathered DATA/FIN tail leaves
			// it, while the tail still waits in the writer
			// pending batch or the session send buffer.
			// Dropping the tail here loses the FIN with no
			// RST in its place and the peer hangs. Apart
			// from a superseded generation or tombstone
			// (checked above), the frame is stale only
			// when a new incarnation has taken the sid: a
			// live stream bound to a different queue, or a
			// pending stream. A live
			// stream whose own queue this is (identity
			// known from queue creation, before or after
			// writer registration) is the same incarnation.
			if s := t.streams[sid]; s != nil {
				return s.outQ != id.queue, nil
			}
			return t.pending[sid] != nil, nil
		}
		if id.stream != nil {
			return t.streams[sid] != id.stream || t.pending[sid] != nil, nil
		}
		if id.pending != nil {
			return t.pending[sid] != id.pending, nil
		}
		// No incarnation existed when the frame was gathered;
		// any incarnation now under the sid is a reuse the
		// frame must not act on.
		return t.streams[sid] != nil || t.pending[sid] != nil ||
			t.writer.queues[sid] != nil, nil
	}
	return false, nil
}

// revalidateCtrlPayload drops frames whose incarnation was
// replaced between writer gather and actor emit. Gather-time
// validation alone leaves that window open: a chunk can sit in
// the actor channel while the sid is reused, and emitting the
// old RST/SYNACK/WIN then acts on the new stream. Streams that
// are live but undeliverable are failed honestly after the
// locks are released.
func (s *udpSession) revalidateCtrlPayload(payload []byte, ids []essentialIdentity) ([]byte, []essentialIdentity) {
	kept, keptIDs, _ := s.revalidateCtrlPayloadCharges(
		payload, ids, nil)
	return kept, keptIDs
}

// revalidateCtrlPayloadCharges is revalidateCtrlPayload
// carrying each frame's ASSOCIATE reply charge: a frame
// dropped as stale, or a reply that waited past the
// queue-age bound in the actor channel, refunds its
// charge; surviving charges stay in frame order.
func (s *udpSession) revalidateCtrlPayloadCharges(
	payload []byte, ids []essentialIdentity,
	charges []*natCharge) ([]byte, []essentialIdentity,
	[]*natCharge) {
	if len(payload) == 0 {
		return payload, ids, charges
	}
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return payload, ids, charges
	}
	chargeAt := func(i int) *natCharge {
		if i < len(charges) {
			return charges[i]
		}
		return nil
	}
	// Mark first, rebuild only when something drops:
	// the common case copies nothing.
	var staleAt []bool
	var fail []*muxStream
	now := time.Now()
	if s.mux != nil {
		s.mux.mu.Lock()
		s.mux.writer.mu.Lock()
	}
	for i, f := range frames {
		var id essentialIdentity
		if i < len(ids) {
			id = ids[i]
		}
		if s.mux != nil {
			if stale, kill := s.mux.ctrlStaleLocked(f, id); stale {
				statInc("udp_mux_ctrl_stale_drop")
				if staleAt == nil {
					staleAt = make([]bool, len(frames))
				}
				staleAt[i] = true
				if kill != nil {
					fail = append(fail, kill)
				}
				continue
			}
		}
		if chargeAt(i).aged(now) {
			statInc("assoc_queue_age_drop")
			if staleAt == nil {
				staleAt = make([]bool, len(frames))
			}
			staleAt[i] = true
		}
	}
	if s.mux != nil {
		s.mux.writer.mu.Unlock()
		s.mux.mu.Unlock()
	}
	for _, stream := range fail {
		s.mux.killStream(stream, true)
	}
	if staleAt == nil {
		return payload, ids, charges
	}
	var kept []byte
	var keptIDs []essentialIdentity
	var keptCharges []*natCharge
	for i, f := range frames {
		if staleAt[i] {
			chargeAt(i).refund()
			continue
		}
		var id essentialIdentity
		if i < len(ids) {
			id = ids[i]
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(f)))
		kept = append(kept, lb[:]...)
		kept = append(kept, f...)
		keptIDs = append(keptIDs, id)
		keptCharges = append(keptCharges, chargeAt(i))
	}
	return kept, keptIDs, keptCharges
}

// essentialInFlightKey identifies one in-flight essential
// frame by exact bytes and incarnation: identical RST bytes
// for a reused sid must not suppress the new incarnation.
type essentialInFlightKey struct {
	frame string
	id    essentialIdentity
}

type essentialRetryEntry struct {
	frame   []byte
	queue   *outQueue // SYNACK incarnation guard
	stream  *muxStream
	pending *muxPending
	gen     uint64
	first   time.Time
	// parked means the entry holds a parkedGen reference
	// for its generation, released when the entry leaves
	// the retry map for any reason.
	parked bool
}

// Three essential types per stream slot bounds live entries;
// churned sids evict oldest-first by type priority.
const essentialRetryCap = 3 * muxMaxStreams
const essentialRetryDeadline = 30 * time.Second

// noteEssentialRetry holds shed essential frames for retry
// from tick. A shed SYNACK/RST/SYNFAIL dropped outright leaves
// a zombie: the stream lives or dies locally while the peer
// waits in the opposite state forever. Entries coalesce per
// sid+type+incarnation (latest frame wins, earliest deadline
// kept) and the map is bounded; overflow evicts the oldest
// RST, whose stream is already dead locally, before any
// SYNACK. Identity comes from the writer chunk, never from a
// sid lookup at shed time: the sid may have been reused
// between gather and shed, and looking it up would bind the
// old frame to the new incarnation. Each entry holds a
// parked reference for its generation: the incarnation is
// usually already ended, so without it sid churn past the
// generation cap evicts the entry and the retry fails
// closed as stale, leaving the peer stream with no close.
func (s *udpSession) noteEssentialRetry(payload []byte) {
	s.noteEssentialRetryIDs(payload, nil)
}

// deleteEssentialRetry removes one retry entry and releases
// its parked reference. Every removal goes through here so
// the reference count stays paired with the map.
func (s *udpSession) deleteEssentialRetry(key essentialKey) {
	e, ok := s.essentialRetry[key]
	if !ok {
		return
	}
	delete(s.essentialRetry, key)
	if e.parked && s.mux != nil {
		s.mux.writer.releaseParkedGen(key.sid, e.gen)
	}
}

func (s *udpSession) noteEssentialRetryIDs(payload []byte, ids []essentialIdentity) {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return
	}
	now := time.Now()
	for i, f := range frames {
		if len(f) < 8 {
			continue
		}
		switch f[4] {
		case muxSYNACK, muxSYNFAIL, muxRST:
		default:
			continue
		}
		sid := binary.BigEndian.Uint32(f[0:4])
		var id essentialIdentity
		if i < len(ids) {
			id = ids[i]
		}
		key := id.key(sid, f[4])
		if s.essentialRetry == nil {
			s.essentialRetry = map[essentialKey]essentialRetryEntry{}
		}
		q, stream, pending := id.queue, id.stream, id.pending
		if e, exists := s.essentialRetry[key]; exists {
			e.frame = append([]byte{}, f...)
			e.queue = q
			e.stream = stream
			e.pending = pending
			e.gen = id.gen
			s.essentialRetry[key] = e
			continue
		}
		if len(s.essentialRetry) >= essentialRetryCap {
			evicted := false
			for _, typ := range []byte{muxRST, muxSYNFAIL, muxSYNACK} {
				for i, k := range s.essentialRetryOrder {
					if k.typ == typ {
						evictEntry := s.essentialRetry[k]
						s.deleteEssentialRetry(k)
						s.essentialRetryOrder = append(
							s.essentialRetryOrder[:i], s.essentialRetryOrder[i+1:]...)
						if typ == muxSYNACK && s.mux != nil &&
							evictEntry.stream != nil {
							// Losing a SYNACK silently
							// zombifies the stream; kill
							// it honestly so an RST
							// replaces the SYNACK.
							s.mux.killStream(evictEntry.stream, true)
						}
						evicted = true
						break
					}
				}
				if evicted {
					break
				}
			}
			if !evicted {
				continue
			}
		}
		entry := essentialRetryEntry{
			frame: append([]byte{}, f...), queue: q,
			stream: stream, pending: pending, gen: id.gen, first: now,
		}
		if id.gen != 0 && s.mux != nil {
			s.mux.writer.noteParkedGen(sid, id.gen)
			entry.parked = true
		}
		s.essentialRetry[key] = entry
		s.essentialRetryOrder = append(s.essentialRetryOrder, key)
	}
}

// seedEssentialStamps expands a packet-level stamp into
// per-frame stamps before one frame is pruned, so the
// remaining frames keep the earliest time the packet
// already held instead of losing it with the pruned one.
func seedEssentialStamps(pkt *udpPkt) {
	if pkt.essentialStamps != nil || pkt.essentialFirst.IsZero() {
		return
	}
	pkt.essentialStamps = map[essentialInFlightKey]time.Time{}
	for _, f := range pkt.essentialFrames {
		pkt.essentialStamps[f] = pkt.essentialFirst
	}
}

// recomputeEssentialFirst resets the packet stamp to the
// earliest surviving per-frame stamp, or zero when none
// survive.
func recomputeEssentialFirst(pkt *udpPkt) {
	pkt.essentialFirst = time.Time{}
	for _, first := range pkt.essentialStamps {
		if pkt.essentialFirst.IsZero() ||
			first.Before(pkt.essentialFirst) {
			pkt.essentialFirst = first
		}
	}
}

// setEssentialStamp records first for one frame on one
// packet, keeping the earliest stamp that frame holds.
func setEssentialStamp(pkt *udpPkt, key essentialInFlightKey,
	first time.Time) {
	if first.IsZero() {
		return
	}
	seedEssentialStamps(pkt)
	if pkt.essentialStamps == nil {
		pkt.essentialStamps = map[essentialInFlightKey]time.Time{}
	}
	if cur, ok := pkt.essentialStamps[key]; !ok ||
		first.Before(cur) {
		pkt.essentialStamps[key] = first
	}
	recomputeEssentialFirst(pkt)
}

// clearEssentialStamp prunes one frame's stamp from one
// packet. The frame stays in essentialFrames for
// in-flight accounting; only its deadline is gone.
func clearEssentialStamp(pkt *udpPkt, key essentialInFlightKey) {
	if pkt.essentialFirst.IsZero() {
		return
	}
	seedEssentialStamps(pkt)
	delete(pkt.essentialStamps, key)
	recomputeEssentialFirst(pkt)
}

// stampEssentialDeadline records first, the original
// shed time of an essential frame, on every unacked
// packet carrying that exact frame for that incarnation,
// keeping the earliest stamp a packet already holds.
func (s *udpSession) stampEssentialDeadline(frame []byte,
	id essentialIdentity, first time.Time) {
	want := essentialInFlightKey{frame: string(frame), id: id}
	for _, pkt := range s.unacked {
		for _, f := range pkt.essentialFrames {
			if f == want {
				setEssentialStamp(pkt, want, first)
			}
		}
	}
}

// transferEssentialStamp moves a retry entry's shed time
// onto every unacked packet carrying its exact frame and
// removes the entry: admission, including an owed WIN
// packet bypassing the duplicate barrier, supersedes the
// retry entry, and deleting it without the transfer lost
// the deadline. It reports whether an entry was present.
func (s *udpSession) transferEssentialStamp(
	key essentialKey) bool {
	e, ok := s.essentialRetry[key]
	if !ok {
		return false
	}
	s.stampEssentialDeadline(e.frame, essentialIdentity{
		stream: e.stream, pending: e.pending,
		queue: e.queue, gen: e.gen,
	}, e.first)
	s.deleteEssentialRetry(key)
	return true
}

// coalesceEssentialStamps transfers retry stamps to the
// in-flight copies a duplicate essential payload
// coalesces behind, removing the entries. The deadline
// then lives on the packets that can still deliver the
// frame, at the earliest shed time, instead of in a
// retry entry that would flush a second copy after the
// in-flight one is acknowledged.
func (s *udpSession) coalesceEssentialStamps(
	payload []byte, ids []essentialIdentity) {
	for _, f := range essentialFramesOf(payload, ids) {
		if len(f.frame) >= 8 {
			s.transferEssentialStamp(f.id.key(
				binary.BigEndian.Uint32(
					[]byte(f.frame[0:4])), f.frame[4]))
		}
	}
}

// pruneDeliveredEssentialStamps clears the deadline of
// an essential frame an acknowledgement just delivered,
// on every other packet still carrying it, and removes a
// retry entry for the exact delivered frame. A duplicate
// copy still behind an acknowledgement hole must not
// close the session at the shed deadline for state the
// peer already received, and a held copy must not be
// flushed again after delivery.
func (s *udpSession) pruneDeliveredEssentialStamps(
	delivered []essentialInFlightKey) {
	for _, f := range delivered {
		for _, pkt := range s.unacked {
			clearEssentialStamp(pkt, f)
		}
		if len(f.frame) >= 8 {
			key := f.id.key(
				binary.BigEndian.Uint32(
					[]byte(f.frame[0:4])), f.frame[4])
			if e, ok := s.essentialRetry[key]; ok &&
				string(e.frame) == f.frame {
				s.deleteEssentialRetry(key)
			}
		}
	}
	if len(delivered) > 0 {
		s.syncEssentialWaiting()
	}
}

// pruneSupersededEssentialStamps clears the deadline of
// an essential frame whose incarnation has been
// superseded while its packet waits behind an
// acknowledgement hole. The frame must never be sent to
// the new incarnation, so its shed deadline must not
// close the session for the live streams either. A live
// stream whose SYNACK cannot be delivered as gathered is
// failed honestly, as in the retry queue prune.
func (s *udpSession) pruneSupersededEssentialStamps() {
	if s.mux == nil {
		return
	}
	var fail []*muxStream
	s.mux.mu.Lock()
	s.mux.writer.mu.Lock()
	for _, pkt := range s.unacked {
		if pkt.essentialFirst.IsZero() {
			continue
		}
		seedEssentialStamps(pkt)
		for f := range pkt.essentialStamps {
			stale, kill := s.mux.ctrlStaleLocked(
				[]byte(f.frame), f.id)
			if stale {
				delete(pkt.essentialStamps, f)
				statInc("udp_mux_ctrl_essential_stale_drop")
				if kill != nil {
					fail = append(fail, kill)
				}
			}
		}
		recomputeEssentialFirst(pkt)
	}
	s.mux.writer.mu.Unlock()
	s.mux.mu.Unlock()
	for _, stream := range fail {
		s.mux.killStream(stream, true)
	}
}

// flushEssentialRetry re-queues shed essential frames once
// urgent volume drains, and closes the session honestly when
// an essential frame could not be queued and acknowledged
// within the deadline from its original shed, whether it
// is still held here or already unpacked into an unacked
// packet: the peer is not acknowledging stream state, and
// keeping the session half-alive is the zombie this queue
// exists to avoid. Called from tick.
func (s *udpSession) flushEssentialRetry() {
	now := time.Now()
	// Superseded stamps prune before the deadline check:
	// a frame for a replaced incarnation is irrelevant
	// state, and its deadline closing the session would
	// punish the live streams for a frame that must
	// never be sent.
	s.pruneSupersededEssentialStamps()
	// An essential frame flushed into an unacked packet
	// keeps its original shed deadline on that packet.
	// Checking only the retry map lost the deadline at
	// admission, so a frame shed near the deadline and
	// then held behind an acknowledgement hole rode
	// for a fresh interval while other traffic
	// progressed around the hole.
	for _, pkt := range s.unacked {
		if !pkt.essentialFirst.IsZero() &&
			now.Sub(pkt.essentialFirst) > essentialRetryDeadline {
			statInc("udp_mux_ctrl_essential_retry_timeout")
			s.close()
			return
		}
	}
	if len(s.essentialRetry) == 0 {
		s.syncEssentialWaiting()
		return
	}
	s.syncEssentialWaiting()
	// Prune stale incarnations before the deadline check: a
	// frame for a replaced incarnation is irrelevant state,
	// and letting its deadline close the whole session punishes
	// the live streams for a frame that must never be sent.
	// A live stream whose SYNACK cannot be delivered as
	// gathered is failed honestly instead of dropped silently.
	if s.mux != nil {
		var fail []*muxStream
		s.mux.mu.Lock()
		s.mux.writer.mu.Lock()
		for key, e := range s.essentialRetry {
			stale, kill := s.mux.ctrlStaleLocked(e.frame, essentialIdentity{
				stream: e.stream, pending: e.pending, queue: e.queue, gen: e.gen,
			})
			if stale {
				s.deleteEssentialRetry(key)
				statInc("udp_mux_ctrl_essential_stale_drop")
				if kill != nil {
					fail = append(fail, kill)
				}
			}
		}
		s.mux.writer.mu.Unlock()
		s.mux.mu.Unlock()
		for _, stream := range fail {
			s.mux.killStream(stream, true)
		}
		kept := s.essentialRetryOrder[:0]
		seen := map[essentialKey]bool{}
		for _, key := range s.essentialRetryOrder {
			if _, ok := s.essentialRetry[key]; ok && !seen[key] {
				kept = append(kept, key)
				seen[key] = true
			}
		}
		s.essentialRetryOrder = kept
		if len(s.essentialRetry) == 0 {
			s.syncEssentialWaiting()
			return
		}
	}
	for _, key := range s.essentialRetryOrder {
		if e, ok := s.essentialRetry[key]; ok &&
			now.Sub(e.first) > essentialRetryDeadline {
			statInc("udp_mux_ctrl_essential_retry_timeout")
			s.close()
			return
		}
	}
	// Control sequenced after the session FIN can never be
	// acknowledged, so entries are not queued past it; they
	// stay for the deadline above, which closes the session
	// honestly if the graceful close does not complete first.
	if s.finSent {
		return
	}
	// At half the urgent bound the flush normally waits
	// for volume to drain. The exception is a SYNACK
	// entry blocking held WIN credit owed the first
	// turn: that credit cannot re-grant ahead of its
	// SYNACK, its packet is the one the gated
	// retransmission waits for, and volume cannot drain
	// while both wait, so one blocking SYNACK entry
	// flushes across the half bound and every other
	// entry stays behind it. One entry bounds the
	// exception to the packet the owed turn needs: a
	// supply of blocking entries for other streams does
	// not amplify urgent volume past the half bound in
	// a single flush.
	halfBound := s.urgentPkts >= urgentMaxPkts/2 ||
		s.urgentByt >= urgentMaxByt/2
	if halfBound && !s.shedWinFirstTurn() {
		return
	}
	// Bounded FIFO flush: at most 32 entries or 16KiB per
	// tick, in original shed order, so a full retry map
	// cannot burst hundreds of pacing-exempt packets at once
	// when urgent volume drains. Survivors keep their order
	// and deadlines for the next tick.
	//
	// The flush also takes only a per-tick share of the
	// exempt bucket: at most a third of the bucket cap in
	// wire bytes, and only the tokens above the fair
	// reserve for each competing lane still waiting
	// unserved: the maximum-size WIN gate while WIN credit
	// waits, the maximum-size retransmission gate while a
	// retransmission waits (gated fast and persist
	// attempts included), and the ACK gate while an ACK
	// waits. Running first in tick with only the entry
	// bound, the flush spent every refill increment down
	// to the essential floor each tick, so tokens never
	// accumulated to the retransmission or WIN gates while
	// essential churn lasted. With the reserves held,
	// those lanes progress on the refill the flush leaves
	// behind and a send in that lane serves the turn that
	// lets the next flush spend below its reserve; a
	// PING/PONG or data send serves no WIN turn, and a
	// data retransmission serves no WIN turn either. With
	// no competing lane waiting, the share alone bounds
	// the flush, so essential progress never depends on
	// another lane sending.
	s.urgentRefill(now)
	budget := s.urgentTokenCap() / 3
	if min := float64(paddedWireLen(24)); budget < min {
		budget = min
	}
	reserve := 0.0
	if s.winWaiting() &&
		(!s.winTurnValid() || s.winFirstTurnOwed()) {
		// An owed WIN first turn leaves the packed WIN
		// gate affordable even when an earlier WIN
		// packet served a turn: spending to the
		// retransmission gate on every tick kept a
		// maximum-size WIN packet below its gate while
		// the gated retransmission waited for that
		// WIN send.
		reserve = ackExemptFloorWaiting()
	}
	if s.retxCompetingWaiting(now) &&
		(!s.retxTurnValid() || s.dueUngatedRetx(now)) &&
		s.droppableRetxGateMax() > reserve {
		reserve = s.droppableRetxGateMax()
	}
	if r := s.flushStandaloneReserve(
		s.ackReserveEssential(), true); r > reserve {
		reserve = r
	}
	if r := s.flushStandaloneReserve(
		s.statusReserveEssential(), true); r > reserve {
		reserve = r
	}
	if r := s.protectedRetxReserve(); r > reserve {
		// The flush leaves the protected gate
		// affordable even when a served turn released
		// the wider retransmission reserve.
		reserve = r
	}
	if reserve > 0 {
		if avail := s.urgentTokens - reserve; avail < budget {
			budget = avail
		}
	}
	if budget < float64(paddedWireLen(24)) {
		if s.essentialFlushServed {
			s.armEssentialFlushDebt()
		}
		return
	}
	order := append([]essentialKey{}, s.essentialRetryOrder...)
	if halfBound {
		blocking := order[:0]
		for _, key := range order {
			if key.typ != muxSYNACK {
				continue
			}
			held, ok := s.shedWin[key.sid]
			if !ok {
				continue
			}
			// The SYNACK must block the held credit
			// itself, same incarnation, not merely
			// share its stream id: a stale SYNACK
			// for a superseded incarnation does not
			// earn the half-bound exception.
			e := s.essentialRetry[key]
			if held.queue != nil && e.queue != nil &&
				held.queue != e.queue {
				continue
			}
			if held.gen != 0 && e.gen != 0 &&
				held.gen != e.gen {
				continue
			}
			blocking = append(blocking, key)
			break
		}
		order = blocking
	}
	flushed, flushedBytes, flushedWire := 0, 0, 0
	admitted := false
	for _, key := range order {
		if flushed >= 32 || flushedBytes >= 16<<10 {
			break
		}
		e, ok := s.essentialRetry[key]
		if !ok {
			continue
		}
		if s.mux != nil {
			// Incarnation guard for every essential type: a
			// reused sid's new stream must not receive the
			// old incarnation's SYNACK, RST, or SYNFAIL.
			s.mux.mu.Lock()
			s.mux.writer.mu.Lock()
			stale, kill := s.mux.ctrlStaleLocked(e.frame, essentialIdentity{
				stream: e.stream, pending: e.pending, queue: e.queue, gen: e.gen,
			})
			s.mux.writer.mu.Unlock()
			s.mux.mu.Unlock()
			if stale {
				s.deleteEssentialRetry(key)
				statInc("udp_mux_ctrl_essential_stale_drop")
				if kill != nil {
					s.mux.killStream(kill, true)
				}
				continue
			}
		}
		if wire := paddedWireLen(24 + 2 + len(e.frame)); float64(flushedWire+wire) > budget {
			break
		} else {
			flushedWire += wire
		}
		// The chunk takes its own parked reference before
		// the entry releases its one, so the generation
		// stays guarded across the hand-off; a re-shed
		// notes a fresh entry reference before the chunk
		// reference is released.
		parked := e.gen != 0 && s.mux != nil
		if parked {
			s.mux.writer.noteParkedGen(key.sid, e.gen)
		}
		s.deleteEssentialRetry(key)
		flushed++
		flushedBytes += len(e.frame) + 2
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(e.frame)))
		chunk := append(append([]byte{}, lb[:]...), e.frame...)
		// queueMuxCtrlChunk re-notes the frame if it sheds
		// again, with this incarnation identity, preserving
		// the original deadline through the merge below.
		if s.queueMuxCtrlChunkFrom(muxCtrlChunk{data: chunk, parked: parked, ids: []essentialIdentity{{
			stream: e.stream, pending: e.pending, queue: e.queue, gen: e.gen,
		}}}, true) {
			admitted = true
		}
		if re, ok := s.essentialRetry[key]; ok && re.first.After(e.first) {
			re.first = e.first
			s.essentialRetry[key] = re
		}
		// The original shed time follows the frame into
		// whichever unacked packet now carries it: the
		// packet this flush just admitted, or an earlier
		// packet the frame coalesced behind as an exact
		// duplicate. Without the stamp, admission or
		// coalescing dropped the deadline and the frame
		// could stay unacknowledged for a fresh interval
		// past it, one repack at a time.
		s.stampEssentialDeadline(e.frame, essentialIdentity{
			stream: e.stream, pending: e.pending,
			queue: e.queue, gen: e.gen,
		}, e.first)
	}
	if admitted {
		// Each admitted flush packet counted its own
		// age contribution in queueMuxCtrlChunkFrom,
		// so a batch ages by its packets, not once
		// per batch.
		// The flush consumes the fair-served turns only
		// once a packet was attempted on the wire; a
		// flush whose frames all shed again or dropped
		// before the wire spends no turn. The ACK/STATUS
		// served turns are owned by the gated lanes they
		// release, so the flush spends them only when no
		// gated lane waits for them.
		// WIN/retransmission turns are spent only when
		// the flush actually spent to their gates; a
		// flush admitted purely above the reserves
		// steals neither lane's alternation.
		if s.urgentTokens <= s.winGate() {
			s.essentialFairServedWin = false
		}
		if s.urgentTokens <= s.droppableRetxGateMax() {
			s.essentialFairServedRetx = false
		}
		if !s.gatedLaneWaiting() {
			s.consumeControlTurns()
		}
		s.essentialFlushServed = false
		s.essentialFlushDebt = false
		s.essentialFlushDebtRetx = false
	} else if s.essentialFlushServed &&
		len(s.essentialRetry) > 0 {
		// The flush attempted and admitted nothing
		// while a competing lane has served since the
		// last admission: the flush is owed the next
		// turn, and other lanes leave its gate
		// affordable until it admits a packet.
		s.armEssentialFlushDebt()
	}
	// Rebuild order from survivors.
	kept := s.essentialRetryOrder[:0]
	seen := map[essentialKey]bool{}
	for _, key := range s.essentialRetryOrder {
		if _, ok := s.essentialRetry[key]; ok && !seen[key] {
			kept = append(kept, key)
			seen[key] = true
		}
	}
	s.essentialRetryOrder = kept
	s.syncEssentialWaiting()
}

// essentialFramesOf extracts exact essential frames with
// their incarnation identities from a packed control payload.
func essentialFramesOf(payload []byte, ids []essentialIdentity) []essentialInFlightKey {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return nil
	}
	var out []essentialInFlightKey
	for i, f := range frames {
		if len(f) >= 8 {
			switch f[4] {
			case muxRST, muxSYNFAIL, muxSYNACK:
				var id essentialIdentity
				if i < len(ids) {
					id = ids[i]
				}
				out = append(out, essentialInFlightKey{frame: string(f), id: id})
			}
		}
	}
	return out
}

// essentialCtrlDuplicate reports whether every essential frame
// in payload is already carried byte-for-byte by an unacked
// urgent packet, so queueing it again adds a pacing-exempt
// packet for state the peer is already being told. Exact-byte
// matching is incarnation-aware: a new stream's SYNACK window
// or RST does not coalesce behind the old incarnation's
// packet. The in-flight index makes the check O(frames), not
// O(unacked x frames) under churn. WIN/PING/PONG frames
// do not block coalescing; WIN credit is held by the caller.
func (s *udpSession) essentialCtrlDuplicate(payload []byte, ids []essentialIdentity) bool {
	frames, rest, ok := splitMuxFrames(payload)
	if !ok || len(rest) > 0 {
		return false
	}
	essential := 0
	for i, f := range frames {
		if len(f) < 8 {
			return false
		}
		switch f[4] {
		case muxWIN, muxPING, muxPONG:
			continue
		case muxRST, muxSYNFAIL, muxSYNACK:
		default:
			return false
		}
		essential++
		var id essentialIdentity
		if i < len(ids) {
			id = ids[i]
		}
		if s.essentialInFlight[essentialInFlightKey{frame: string(f), id: id}] == 0 {
			return false
		}
	}
	return essential > 0
}

// queueMuxCtrl sends one writer batch of length-prefixed mux
// control frames as udpMuxCtrl packets: whole frames packed into
// datagrams of at most udpDataMax payload bytes, in the reliable
// sequence space, exempt from pacing and the inflight window with
// bounded debt. Unacked urgent volume is bounded in wire
// bytes; WIN/PING/PONG frames are shed at the bound (WIN
// credit held for re-grant), and shed essential frames are
// held for retry rather than dropped into zombie stream
// state.
// Before FS proof the frames ride the byte stream instead, so
// early SYNACK/SYNFAIL keep the early-DATA path: udpMuxCtrl is
// FS-only.
func (s *udpSession) queueMuxCtrl(chunk []byte) {
	s.queueMuxCtrlChunk(muxCtrlChunk{data: chunk})
}

func (s *udpSession) queueMuxCtrlChunk(mc muxCtrlChunk) {
	s.queueMuxCtrlChunkFrom(mc, false)
}

// queueMuxCtrlChunkFrom is queueMuxCtrlChunk with the
// essential-retry barrier bypassed for frames the retry
// flush itself is re-queueing. It reports whether any
// packet was attempted on the wire; a packet shed at a
// gate or dropped before the wire does not count.
func (s *udpSession) queueMuxCtrlChunkFrom(mc muxCtrlChunk, fromRetry bool) bool {
	// A parked chunk's references cover the frames until
	// they are emitted, dropped, or re-parked in essential
	// retry, shed-WIN credit, or send-buffer segments,
	// each of which notes its own reference first.
	if mc.parked && s.mux != nil {
		defer s.mux.writer.releaseChunkParked(mc)
	}
	chunk := mc.data
	if s.finSent {
		s.releaseGatheredChunk(mc)
		mc.refundCharges()
		// The peer's cumulative ACK stops at the FIN; a control
		// packet sequenced after it would never be acknowledged
		// and would wedge the graceful close.
		statInc("udp_mux_ctrl_after_fin_drop")
		return false
	}
	// A chunk carrying reply charges rides the data
	// lane: datagram payload is not control, and the
	// send-buffer segment path is where its custody
	// settles at the wire send. The writer partitions
	// datagrams there already; this keeps any charged
	// chunk out of the urgent lane's shed paths,
	// which hold no custody for it.
	hasCharge := false
	for _, charge := range mc.charges {
		if charge != nil {
			hasCharge = true
			break
		}
	}
	if hasCharge {
		s.appendMuxChunk(mc)
		s.trySend()
		return false
	}
	if !s.fsProven {
		// Revalidate incarnations at emit time on this path
		// too: the byte stream is still an emit, and a stale
		// RST/SYNACK/WIN acts on a reused sid exactly as it
		// would in a control packet. Identity is carried
		// into the send buffer, so a reuse while the bytes
		// wait for packetization still drops them.
		// appendMuxChunk ends the gathered-WIN count for
		// this chunk; releasing it here as well counted
		// the same frames twice and could clear the count
		// of another batch the writer still holds, making
		// its WIN credit invisible to winWaiting.
		s.appendMuxChunk(mc)
		s.trySend()
		return false
	}
	s.releaseGatheredChunk(mc)
	mc.winGathered, mc.winGatheredCredit = 0, 0
	frames, rest, ok := splitMuxFrames(chunk)
	if !ok || len(rest) > 0 {
		mc.refundCharges()
		statInc("udp_mux_ctrl_bad_chunk")
		return false
	}
	now := time.Now()
	s.ageCCOnIdle(now)
	s.urgentRefill(now)
	var payload []byte
	var payloadIDs []essentialIdentity
	// WIN frames still ahead in this chunk, so a
	// keepalive-only packet packed ahead of them cannot
	// skim the share and aggregate buckets first.
	winRemaining := 0
	for _, frame := range frames {
		if len(frame) >= 8 && frame[4] == muxWIN {
			winRemaining++
		}
	}
	attemptedAny := false
	flush := func() bool {
		if len(payload) == 0 {
			return true
		}
		droppable := muxCtrlDroppable(payload)
		// Charge wire bytes (prefix, headers, padding), not
		// payload: the bound and rate bucket describe what
		// goes on the wire.
		wireLen := paddedWireLen(24 + len(payload))
		// Share-bucket charge for this packet: the whole
		// wire length whenever it carries droppable
		// frames, mixed with essential frames or not.
		dropCharge := droppableShareCharge(payload, wireLen)
		// Reserve droppable spending leaves behind: one
		// maximum datagram normally, and while essential
		// frames wait in retry enough for the smallest
		// essential packet above the reserve floor, so
		// WIN progress cannot skim the refill increments
		// the essential gate needs. The droppable share
		// refill is below the aggregate refill, so tokens
		// still accumulate to a larger essential gate
		// between WIN packets.
		owedWin := s.owedWinPacket(payload)
		dropReserve := float64(udpMaxDatagram)
		if s.essentialWaiting {
			dropReserve = droppableReserveWaiting()
		}
		if r := s.owedWinStandaloneReserve(
			s.ackReserve(), wireLen, owedWin); r > dropReserve {
			// A waiting ACK keeps its gate affordable:
			// droppable progress leaves it behind instead
			// of skimming the refill increments it waits
			// for, whatever the packet size. The ACK
			// sends from that refill and WIN progress
			// resumes behind it.
			dropReserve = r
		}
		if r := s.owedWinStandaloneReserve(
			s.statusReserve(), wireLen, owedWin); r > dropReserve {
			dropReserve = r
		}
		if r := s.protectedRetxReserve(); r > dropReserve {
			// A protected retransmission keeps its
			// gate affordable against droppable first
			// transmissions, WIN and keepalive alike:
			// a smallest packet spending down to the
			// plain reserve otherwise repeats at the
			// protected gate on every refill cycle.
			dropReserve = r
		}
		// Once WIN has served its turn for the gated
		// episode, droppable progress leaves a waiting
		// retransmission gate affordable instead of
		// skimming below it packet after packet. The
		// WIN packet owed the next episode's first turn
		// is exempt: a maximum-size packet leaving that
		// gate needs more than the bucket cap, and the
		// gated retransmission cannot progress until
		// this packet sends.
		if payloadHasWin(payload) && !s.winFirstTurnOwed() &&
			(s.winTurnValid() || s.droppableRetxWinServed) &&
			s.retxCompetingWaiting(now) &&
			s.droppableRetxGateMax() > dropReserve {
			dropReserve = s.droppableRetxGateMax()
		}
		keepaliveOnly := dropCharge > 0 && !payloadHasWin(payload) &&
			(winRemaining > 0 || s.winWaiting() ||
				s.retxCompetingWaiting(now))
		// A WIN-carrying first transmission does not shed
		// behind the droppable retransmission hold until
		// a WIN packet has reached the wire against the
		// hold: gated retransmissions leave its gate
		// affordable, and its send releases one of them.
		// Shedding it behind the hold while
		// retransmissions were exempt from its reserve
		// deadlocked credit return behind a
		// retransmission supply. Once WIN has served
		// against the hold, further WIN packets shed
		// behind it again (and the reserve above rises to
		// the retransmission gate), so the share refill
		// reaches the waiting retransmission instead of
		// being skimmed by a WIN supply. The flush
		// spending the served turn does not reopen the
		// exemption: the retransmission, not another WIN
		// packet, is next. When that retransmission has
		// served and the next gated packet is share-gated
		// behind a WIN first turn, the owed WIN packet
		// does not shed: held credit re-granted by tick
		// and shed again here at full buckets, while the
		// gated packet waits for the WIN send, is a
		// deadlock across the two episodes.
		retxHold := s.droppableRetxWaiting &&
			(!payloadHasWin(payload) || s.droppableRetxWinServed) &&
			!(payloadHasWin(payload) && s.winFirstTurnOwed())
		if !owedWin {
			if r := s.flushDebtReserve(); r > dropReserve {
				dropReserve = r
			}
		}
		// essentialRemainderStopped re-applies the
		// duplicate, barrier, and reserve checks to an
		// essential remainder whose WIN frames did not
		// survive with it: shed at a gate, or dropped
		// as a superseded incarnation at revalidation.
		// The packet entered those checks as a WIN
		// packet, owed or not: the owed exemptions, the
		// plain standalone reserves, and the skipped
		// WIN-gate reserve all belong to the WIN frame,
		// and a remainder sending on them laundered
		// essential frames past the barrier and the
		// reserves on every repeat while no WIN credit
		// ever sent. While an owed turn still waits,
		// the remainder queues behind it.
		essentialRemainderStopped := func() bool {
			if !hasEssentialCtrl(payload) {
				return false
			}
			if s.essentialCtrlDuplicate(payload, payloadIDs) {
				statInc("udp_mux_ctrl_essential_coalesced")
				s.coalesceEssentialStamps(payload, payloadIDs)
				s.noteShedWinPayload(payload, payloadIDs)
				s.syncEssentialWaiting()
				payload, payloadIDs = nil, nil
				return true
			}
			// Droppable frames surviving beside the
			// essential remainder revalidate against
			// the droppable gates on their own terms:
			// the packet entered carrying the owed
			// WIN exemptions, and a PING or a second
			// WIN frame riding the remainder past
			// the share gate, the retransmission
			// hold, or half the urgent bound spends
			// the turn the stale WIN frame never
			// served. Frames that fail shed here,
			// WIN credit held, and the essential
			// remainder continues alone.
			if dropCharge > 0 && !s.owedWinPacket(payload) {
				dropRes := float64(udpMaxDatagram)
				if s.essentialWaiting {
					dropRes = droppableReserveWaiting()
				}
				if r := s.ackReserve(); r > dropRes {
					dropRes = r
				}
				if r := s.statusReserve(); r > dropRes {
					dropRes = r
				}
				if r := s.protectedRetxReserve(); r > dropRes {
					dropRes = r
				}
				if r := s.flushDebtReserve(); r > dropRes {
					dropRes = r
				}
				if payloadHasWin(payload) &&
					!s.winFirstTurnOwed() &&
					(s.winTurnValid() ||
						s.droppableRetxWinServed) &&
					s.retxCompetingWaiting(now) &&
					s.droppableRetxGateMax() > dropRes {
					dropRes = s.droppableRetxGateMax()
				}
				if (s.droppableRetxWaiting &&
					(!payloadHasWin(payload) ||
						s.droppableRetxWinServed)) ||
					(!payloadHasWin(payload) &&
						(winRemaining > 0 ||
							s.winWaiting())) ||
					s.urgentTokens < float64(wireLen)+dropRes ||
					s.droppableTokens < float64(dropCharge) ||
					!s.shareFirstAllowedWin(dropCharge,
						payloadHasWin(payload)) ||
					s.urgentPkts >= urgentMaxPkts/2 ||
					s.urgentByt+wireLen > urgentMaxByt/2 {
					if kept, keptIDs, shed, shedIDs, mixed :=
						splitDroppableCtrl(payload,
							payloadIDs); mixed {
						statInc("udp_mux_ctrl_urgent_shed")
						s.noteShedWinPayload(shed, shedIDs)
						payload, payloadIDs = kept, keptIDs
						wireLen = paddedWireLen(
							24 + len(payload))
						dropCharge = 0
					}
				}
			}
			if s.urgentPkts >= urgentMaxPkts ||
				s.urgentByt+wireLen > urgentMaxByt {
				statInc("udp_mux_ctrl_essential_shed")
				s.noteShedWinPayload(payload, payloadIDs)
				s.noteEssentialRetryIDs(payload, payloadIDs)
				s.syncEssentialWaiting()
				payload, payloadIDs = nil, nil
				return true
			}
			if !fromRetry && (len(s.essentialRetry) > 0 ||
				s.winFirstTurnOwed()) {
				statInc("udp_mux_ctrl_essential_shed")
				s.noteShedWinPayload(payload, payloadIDs)
				s.noteEssentialRetryIDs(payload, payloadIDs)
				s.syncEssentialWaiting()
				payload, payloadIDs = nil, nil
				return true
			}
			reserve := ackExemptFloor()
			ackRes, statusRes := s.ackReserve(), s.statusReserve()
			if !payloadHasWin(payload) {
				ackRes = s.ackReserveEssential()
				statusRes = s.statusReserveEssential()
			}
			ackRes = s.flushStandaloneReserve(ackRes, fromRetry)
			statusRes = s.flushStandaloneReserve(
				statusRes, fromRetry)
			if ackRes > reserve {
				reserve = ackRes
			}
			if statusRes > reserve {
				reserve = statusRes
			}
			if !payloadHasWin(payload) && s.winWaiting() &&
				(!s.winTurnValid() || s.winFirstTurnOwed()) &&
				s.winGate() > reserve {
				reserve = s.winGate()
			}
			if s.droppableRetxWaiting &&
				s.droppableRetxGateMax() > reserve {
				reserve = s.droppableRetxGateMax()
			}
			if r := s.protectedRetxReserve(); r > reserve {
				reserve = r
			}
			if !fromRetry {
				if r := s.flushDebtReserve(); r > reserve {
					reserve = r
				}
				if r := s.owedWinReserve(); r > reserve {
					reserve = r
				}
			}
			if s.urgentTokens < float64(wireLen)+reserve {
				statInc("udp_mux_ctrl_essential_shed")
				s.noteShedWinPayload(payload, payloadIDs)
				s.noteEssentialRetryIDs(payload, payloadIDs)
				s.syncEssentialWaiting()
				payload, payloadIDs = nil, nil
				return true
			}
			return false
		}
		if droppable && (retxHold || keepaliveOnly ||
			s.urgentTokens < float64(wireLen)+dropReserve ||
			s.droppableTokens < float64(dropCharge) ||
			!s.shareFirstAllowedWin(dropCharge, payloadHasWin(payload)) ||
			(!owedWin && (s.urgentPkts >= urgentMaxPkts/2 ||
				s.urgentByt+wireLen > urgentMaxByt/2))) {
			// Rate bound, not just unacked bound: ACKs freeing
			// the unacked cap must not let each writer pass
			// dump another pacing-exempt batch ahead of data.
			// Droppable frames also stop at half the unacked
			// bound, reserving the rest for essential state:
			// a WIN/PING/PONG flood filling the whole bound
			// sheds every SYNACK/RST behind it to retry, and
			// the
			// retry deadline then closes the session.
			// Droppable frames may only spend tokens above a
			// one-maximum-datagram retransmit reserve:
			// small WIN/PING/PONG packets otherwise
			// skim each refill increment as it arrives, so
			// tokens
			// never accumulate to the size a retransmission
			// needs and loss recovery starves under a steady
			// keepalive or credit-return stream. The share
			// bucket additionally bounds sustained droppable
			// traffic to its share of the effective rate, so
			// it cannot skim the full exempt refill ahead of
			// data. Shed WIN credit is held for re-grant once
			// tokens rise above the reserve and the share
			// refills.
			statInc("udp_mux_ctrl_urgent_shed")
			s.noteShedWinPayload(payload, payloadIDs)
			payload, payloadIDs = nil, nil
			return true
		}
		if !droppable {
			// A mixed payload must not let its droppable
			// frames ride the essential lane past the
			// droppable bounds: when spending the whole
			// packet would cross the retransmit reserve,
			// the droppable share, or half the unacked
			// bound, or a droppable retransmission or
			// shed essential frame is waiting for those
			// refills, shed the WIN/PING/PONG frames here,
			// WIN credit held for re-grant, and let the
			// essential frames proceed alone. The packet
			// carrying the owed WIN first turn is exempt
			// from the waiting-lane split and the half
			// bound: splitting it shed the owed WIN frame
			// on every essential churn cycle while the
			// gated retransmission waited for that send,
			// so neither lane progressed. When the
			// bounds pass, the whole wire length is
			// charged to the share bucket below.
			mixedReserve := float64(udpMaxDatagram)
			ackRes := s.owedWinStandaloneReserve(
				s.ackReserve(), wireLen, owedWin)
			statusRes := s.owedWinStandaloneReserve(
				s.statusReserve(), wireLen, owedWin)
			if !payloadHasWin(payload) {
				ackRes = s.ackReserveEssential()
				statusRes = s.statusReserveEssential()
			}
			ackRes = s.flushStandaloneReserve(ackRes, fromRetry)
			statusRes = s.flushStandaloneReserve(
				statusRes, fromRetry)
			if ackRes > mixedReserve {
				mixedReserve = ackRes
			}
			if statusRes > mixedReserve {
				mixedReserve = statusRes
			}
			if !payloadHasWin(payload) && s.winWaiting() &&
				(!s.winTurnValid() || s.winFirstTurnOwed()) &&
				s.winGate() > mixedReserve {
				mixedReserve = s.winGate()
			}
			if !owedWin && !fromRetry {
				if r := s.flushDebtReserve(); r > mixedReserve {
					mixedReserve = r
				}
				if r := s.owedWinReserve(); r > mixedReserve {
					mixedReserve = r
				}
			}
			owedSplit := false
			if ((s.droppableRetxWaiting || s.essentialWaiting) &&
				dropCharge > 0 && !owedWin) || keepaliveOnly ||
				s.urgentTokens < float64(wireLen)+mixedReserve ||
				s.droppableTokens < float64(dropCharge) ||
				(!owedWin && (s.urgentPkts >= urgentMaxPkts/2 ||
					s.urgentByt+wireLen > urgentMaxByt/2)) {
				if kept, keptIDs, shed, shedIDs, mixed :=
					splitDroppableCtrl(payload, payloadIDs); mixed {
					statInc("udp_mux_ctrl_urgent_shed")
					s.noteShedWinPayload(shed, shedIDs)
					payload, payloadIDs = kept, keptIDs
					if len(payload) == 0 {
						payload, payloadIDs = nil, nil
						return true
					}
					wireLen = paddedWireLen(24 + len(payload))
					dropCharge = 0
					// The WIN frames shed here, so the
					// essential remainder is not the
					// owed packet and keeps the
					// duplicate, barrier, and reserve
					// checks below. A remainder split
					// from the owed packet queues
					// behind the owed turn even with
					// an empty retry queue: sending
					// it ahead on every cycle pinned
					// the bucket below the owed gate
					// and the gated retransmission
					// gate behind it.
					owedSplit = owedWin
					owedWin = s.owedWinPacket(payload)
				}
			}
			// Essential control is rate-bounded too: it
			// spends only above the ACK charge floor,
			// leaving that reserve behind so a WIN packet
			// and a maximum-size retransmission stay
			// affordable after it. Driving the bucket
			// negative instead let essential churn
			// re-spend each refill increment at the debt
			// threshold, so tokens never accumulated to
			// either gated lane's gate and credit return
			// and loss recovery stalled for as long as
			// the churn lasted. Duplicates of an unacked
			// RST/SYNFAIL/SYNACK for the same sid coalesce
			// into the packet already in flight, and
			// essential frames below the gate shed to the
			// retry queue instead of queueing: a peer
			// withholding ACKs must not be able to kill
			// the session through urgent overflow alone,
			// and a shed SYNACK/RST/SYNFAIL must not
			// zombie the stream either. While frames wait
			// in retry, droppable first transmissions
			// spend only above this gate and
			// retransmissions leave the full floor
			// behind, so refill reaches this gate.
			if !owedWin &&
				s.essentialCtrlDuplicate(payload, payloadIDs) {
				statInc("udp_mux_ctrl_essential_coalesced")
				s.coalesceEssentialStamps(payload, payloadIDs)
				s.noteShedWinPayload(payload, payloadIDs)
				s.syncEssentialWaiting()
				payload, payloadIDs = nil, nil
				return true
			}
			// Barrier: while essential frames wait in
			// retry, a new essential first transmission
			// queues behind them instead of spending the
			// refill increments the retry flush, WIN
			// credit return, and retransmissions are
			// waiting to accumulate. Without it, essential
			// churn arriving between ticks bypassed the
			// retry flush share bound entirely and skimmed
			// every increment at the essential gate, below
			// the other lanes' gates. The retry flush
			// itself bypasses the barrier, as does the
			// one packet carrying the owed WIN first
			// turn: queueing it behind the retry queue
			// shed its WIN frame on every churn cycle
			// while the gated retransmission waited for
			// that send, and the essential frames riding
			// it proceed with it once per episode. An
			// essential remainder split from that packet
			// queues behind the owed turn instead.
			if !owedWin && !fromRetry &&
				(len(s.essentialRetry) > 0 || owedSplit) &&
				hasEssentialCtrl(payload) {
				statInc("udp_mux_ctrl_essential_shed")
				s.noteShedWinPayload(payload, payloadIDs)
				s.noteEssentialRetryIDs(payload, payloadIDs)
				s.syncEssentialWaiting()
				payload, payloadIDs = nil, nil
				return true
			}
			// The essential reserve rises to a waiting
			// ACK gate or a waiting droppable
			// retransmission gate, so small essential
			// packets arriving in a churn cannot skim
			// the refill increments either lane waits
			// for, whatever their size.
			essentialReserve := ackExemptFloor()
			ackResE := s.owedWinStandaloneReserve(
				s.ackReserve(), wireLen, owedWin)
			statusResE := s.owedWinStandaloneReserve(
				s.statusReserve(), wireLen, owedWin)
			if !payloadHasWin(payload) {
				ackResE = s.ackReserveEssential()
				statusResE = s.statusReserveEssential()
			}
			ackResE = s.flushStandaloneReserve(
				ackResE, fromRetry)
			statusResE = s.flushStandaloneReserve(
				statusResE, fromRetry)
			if ackResE > essentialReserve {
				essentialReserve = ackResE
			}
			if statusResE > essentialReserve {
				essentialReserve = statusResE
			}
			// Small essential packets must not skim below
			// the waiting WIN gate either: at the floor
			// reserve alone, essential churn spent every
			// refill increment at its own gate and WIN
			// credit never reached the larger gate. A
			// packet carrying WIN is the WIN lane itself.
			if !payloadHasWin(payload) && s.winWaiting() &&
				(!s.winTurnValid() || s.winFirstTurnOwed()) &&
				s.winGate() > essentialReserve {
				essentialReserve = s.winGate()
			}
			// The owed WIN packet does not leave the
			// gated retransmission's gate affordable:
			// that packet cannot progress until this
			// send, and a maximum-size mixed packet
			// above that reserve needs more than the
			// bucket cap.
			if !owedWin && s.droppableRetxWaiting &&
				s.droppableRetxGateMax() > essentialReserve {
				essentialReserve = s.droppableRetxGateMax()
			}
			if r := s.protectedRetxReserve(); r > essentialReserve {
				essentialReserve = r
			}
			if !owedWin && !fromRetry {
				if r := s.flushDebtReserve(); r > essentialReserve {
					essentialReserve = r
				}
				if r := s.owedWinReserve(); r > essentialReserve {
					essentialReserve = r
				}
			}
			if s.urgentTokens < float64(wireLen)+essentialReserve {
				statInc("udp_mux_ctrl_essential_shed")
				s.noteShedWinPayload(payload, payloadIDs)
				s.noteEssentialRetryIDs(payload, payloadIDs)
				s.syncEssentialWaiting()
				payload, payloadIDs = nil, nil
				return true
			}
		}
		if s.urgentPkts >= urgentMaxPkts || s.urgentByt+wireLen > urgentMaxByt {
			// Overflow sheds, droppable or essential: closing
			// here made ACK-withholding a session kill switch
			// reachable by ordinary stream churn. Essential
			// frames retry from tick.
			statInc("udp_mux_ctrl_urgent_shed")
			s.noteShedWinPayload(payload, payloadIDs)
			s.noteEssentialRetryIDs(payload, payloadIDs)
			s.syncEssentialWaiting()
			payload, payloadIDs = nil, nil
			return true
		}
		// Revalidate incarnations under lock at emit time,
		// after the shed decisions (shed frames keep their
		// identity for retry, where they are revalidated
		// again) and before the packet is queued: gather-time
		// validation cannot see a sid reused while the chunk
		// waited for the actor.
		winBeforeRevalidate := payloadHasWin(payload)
		payload, payloadIDs = s.revalidateCtrlPayload(payload, payloadIDs)
		if len(payload) == 0 {
			s.syncEssentialWaiting()
			payload, payloadIDs = nil, nil
			return true
		}
		wireLen = paddedWireLen(24 + len(payload))
		dropCharge = droppableShareCharge(payload, wireLen)
		// Revalidation can drop the essential frames of a
		// mixed packet as stale, leaving a droppable
		// packet the earlier mixed gate never checked as
		// droppable-only. Recheck the droppable bounds
		// against the surviving payload: shed the
		// WIN/PING/PONG frames, credit held, and let any
		// surviving essential frames proceed alone.
		owedWin = s.owedWinPacket(payload)
		// A WIN frame dropped here as stale takes the
		// WIN packet's gate terms with it, owed or not:
		// the essential remainder is rechecked on its
		// own terms before it may spend.
		if winBeforeRevalidate && !payloadHasWin(payload) &&
			essentialRemainderStopped() {
			return true
		}
		recheckReserve := dropReserve
		if owedWin && !muxCtrlDroppable(payload) {
			// A surviving mixed owed packet already
			// passed the essential gate above its
			// reserve; rechecking it against the
			// droppable reserve shed its WIN frames
			// in the token window essential churn
			// leaves behind.
			recheckReserve = ackExemptFloor()
		}
		if dropCharge > 0 && ((s.droppableRetxWaiting &&
			(!payloadHasWin(payload) || s.droppableRetxWinServed) &&
			!owedWin) ||
			(!payloadHasWin(payload) &&
				(winRemaining > 0 || s.winWaiting())) ||
			s.urgentTokens < float64(wireLen)+recheckReserve ||
			s.droppableTokens < float64(dropCharge) ||
			!s.shareFirstAllowedWin(dropCharge, payloadHasWin(payload)) ||
			(!owedWin && (s.urgentPkts >= urgentMaxPkts/2 ||
				s.urgentByt+wireLen > urgentMaxByt/2))) {
			kept, keptIDs, shed, shedIDs, mixed :=
				splitDroppableCtrl(payload, payloadIDs)
			statInc("udp_mux_ctrl_urgent_shed")
			if mixed {
				s.noteShedWinPayload(shed, shedIDs)
				payload, payloadIDs = kept, keptIDs
				wireLen = paddedWireLen(24 + len(payload))
				dropCharge = 0
				if owedWin && essentialRemainderStopped() {
					return true
				}
			} else {
				s.noteShedWinPayload(payload, payloadIDs)
				payload, payloadIDs = nil, nil
				return true
			}
		}
		s.urgentTokens -= float64(wireLen)
		s.droppableTokens -= float64(dropCharge)
		if s.nextSeq >= seqCeiling {
			s.close()
			return false
		}
		seq := s.nextSeq
		s.nextSeq++
		prefix, sendTs := s.dataPrefix()
		ptData := append(prefix, payload...)
		wire := s.sealDatagram(&s.sk.s2c, udpMuxCtrl, seq, ptData)
		pkt := &udpPkt{
			seq: seq, data: payload, wire: wire, sendTs: sendTs,
			firstSent: now, urgent: true, urgentWire: len(wire),
			essentialFrames: essentialFramesOf(payload, payloadIDs),
		}
		s.unacked[seq] = pkt
		s.inflight += len(payload)
		s.urgentPkts++
		s.urgentByt += len(wire)
		if s.essentialInFlight == nil {
			s.essentialInFlight = map[essentialInFlightKey]int{}
		}
		for _, f := range pkt.essentialFrames {
			s.essentialInFlight[f]++
			// Queued essential state supersedes any retry
			// entry for the same sid+type+incarnation.
			// The entry's original shed time transfers to
			// this packet (and any older copy) at the
			// earliest stamp held, on every admission:
			// deleting the entry alone lost the deadline
			// whenever admission bypassed the retry
			// flush, as the owed WIN packet does.
			if len(f.frame) >= 8 {
				s.transferEssentialStamp(f.id.key(
					binary.BigEndian.Uint32([]byte(f.frame[0:4])), f.frame[4]))
			}
		}
		if len(pkt.essentialFrames) > 0 {
			s.syncEssentialWaiting()
		}
		payload, payloadIDs = nil, nil
		// Charge order: amplification, global, pacer. On an
		// amplification or global drop the packet stays unacked
		// and the retransmit timer sends it; sentAt stays zero
		// so it is due immediately. The exempt charge above is
		// refunded on those pre-wire drops: the packet was
		// never attempted, and its retransmission charges
		// again when it goes out, so keeping the first charge
		// bills one wire packet twice and can pin the bucket
		// below the gate its own retry must pass. A write
		// error keeps the charge, like the pacer debt below:
		// the packet was attempted and holds its place in
		// the essential reserve accounting. The amplification
		// allowance is reserved here, not merely checked: a
		// check followed by the reservation inside the send
		// let a racing sender spend the allowance between
		// the two, and that pre-wire drop was then billed
		// as a write attempt, exempt charge and turns
		// included.
		refundExempt := func() {
			s.urgentTokens += float64(wireLen)
			if cap := s.urgentTokenCap(); s.urgentTokens > cap {
				s.urgentTokens = cap
			}
			s.droppableTokens += float64(dropCharge)
			if burst := s.droppableBurst(); s.droppableTokens > burst {
				s.droppableTokens = burst
			}
		}
		if len(wire) == 0 ||
			!s.reserveAmp(len(wire), s.validated) {
			if len(wire) > 0 {
				statInc("udp_amplification_drop")
			}
			refundExempt()
			return true
		}
		if !udpGlobalBucket.tryTake(len(wire)) {
			s.refundAmp(len(wire))
			refundExempt()
			return true
		}
		s.pacerTakeUrgent(len(wire))
		attemptedAny = true
		// One attempted exempt-bucket packet is one
		// competing serve against gated
		// retransmissions, whatever lanes it carries:
		// essential, WIN, keepalive, mixed, and retry
		// flush packets all age every waiting episode
		// once per packet, weighted by wire length.
		s.noteRetxWaitingAge(len(wire))
		s.noteProtectedCompetingServe(len(wire))
		if payloadHasWin(pkt.data) {
			s.protectedWinServed = true
		}
		if hasEssentialCtrl(pkt.data) {
			s.protectedEssentialServed = true
		}
		if !fromRetry && dropCharge > 0 {
			// Only a gated droppable/WIN packet spends
			// the ACK/STATUS served turn; an
			// essential-only packet is not its
			// beneficiary and must not clear it.
			s.consumeControlTurns()
		}
		if dropCharge > 0 {
			s.shareFirstServed = true
			s.shareRetxServed = false
		}
		if payloadHasWin(pkt.data) {
			// WIN credit attempted on the wire serves
			// the WIN turn that lets the next retry
			// flush or retransmission spend below its
			// WIN reserve once: the charge is kept and
			// retransmission carries the packet if the
			// write fails. Admission shed at a gate, a
			// keepalive packet, and a packet dropped
			// before the wire serve nothing. The age
			// contribution for this packet was
			// counted above.
			s.markWinServedCounted(false, len(wire))
		} else if !fromRetry {
			// The retry flush consumes the turn once
			// for its whole share-bounded batch, in
			// flushEssentialRetry; other lanes consume
			// it with the one packet that spent below
			// the gate.
			s.consumeWinTurn()
		}
		if _, err := s.conn.WriteToUDP(wire, s.peer); err != nil {
			s.refundAmp(len(wire))
			udpGlobalBucket.refund(len(wire))
			return true
		}
		s.markSent(pkt, now)
		return true
	}
	// SYNACK positions in this chunk, so a WIN that precedes
	// its SYNACK in the chunk is held instead of emitted first.
	synackInChunk := map[uint32]bool{}
	for _, frame := range frames {
		if len(frame) >= 8 && frame[4] == muxSYNACK {
			synackInChunk[binary.BigEndian.Uint32(frame[0:4])] = true
		}
	}
	seenSynack := map[uint32]bool{}
	for i, frame := range frames {
		if !isMuxCtrlFrame(frame) {
			statInc("udp_mux_ctrl_bad_chunk")
			return attemptedAny
		}
		var id essentialIdentity
		if i < len(mc.ids) {
			id = mc.ids[i]
		}
		encLen := 2 + len(frame)
		if encLen > udpDataMax {
			// Control frames are small by construction; one that
			// cannot fit a datagram whole is a writer bug, and
			// splitting it would break the whole-frame rule.
			statInc("udp_mux_ctrl_bad_chunk")
			return attemptedAny
		}
		if (frame[4] == muxWIN || frame[4] == muxPING ||
			frame[4] == muxPONG) &&
			!(frame[4] == muxWIN && s.winFirstTurnOwed()) &&
			(s.urgentPkts >= urgentMaxPkts/2 ||
				s.urgentByt+paddedWireLen(24+len(payload)+encLen) > urgentMaxByt/2) {
			// Shed droppable credit/keepalive frames at half
			// the urgent bound, reserving the rest for
			// essential frames in this and later batches.
			// WIN credit is held for re-grant, not lost.
			// A WIN frame carrying the owed first turn
			// packs instead: its one packet crosses the
			// half bound, and shedding it here held the
			// credit against a gated retransmission
			// that cannot progress until it sends.
			statInc("udp_mux_ctrl_urgent_shed")
			s.noteShedWinGen(frame, id.queue, id.gen)
			if frame[4] == muxWIN {
				winRemaining--
			}
			continue
		}
		// While essential frames or held WIN credit wait,
		// pack droppable frames only up to the budget
		// currently available instead of filling a
		// maximum-size packet that then sheds whole for
		// want of the full share charge. A packed WIN
		// packet needing the entire share burst could
		// starve behind small packets skimming the share
		// refill; budget-sized packets let the credit
		// that is waiting progress in the packets the
		// refill can actually afford, serving the turn
		// the essential deadline depends on.
		if len(payload) > 0 && muxCtrlDroppable(payload) &&
			(frame[4] == muxWIN || frame[4] == muxPING || frame[4] == muxPONG) &&
			(s.essentialWaiting || len(s.shedWin) > 0 ||
				s.winFirstTurnOwed()) {
			reserve := float64(udpMaxDatagram)
			if s.essentialWaiting {
				reserve = droppableReserveWaiting()
			}
			// The packing reserve is bounded so the
			// budget split can emit a smallest packet:
			// a waiting ACK and STATUS together reserve
			// the whole bucket cap, and an uncapped
			// packing reserve made the available budget
			// zero, so frames packed to a maximum-size
			// packet that shed whole instead of
			// splitting. An owed WIN packet packs
			// against the capped standalone reserve its
			// gate actually faces.
			owedPack := s.owedWinPacket(payload) ||
				(frame[4] == muxWIN && s.winFirstTurnOwed())
			if r := s.owedWinStandaloneReserve(
				s.ackReserve(), paddedWireLen(24),
				owedPack); r > reserve {
				reserve = r
			}
			if r := s.owedWinStandaloneReserve(
				s.statusReserve(), paddedWireLen(24),
				owedPack); r > reserve {
				reserve = r
			}
			if !s.winFirstTurnOwed() {
				if r := s.flushDebtReserve(); r > reserve {
					reserve = r
				}
			}
			if r := s.protectedRetxReserve(); r > reserve {
				reserve = r
			}
			if cap := s.urgentTokenCap() -
				float64(paddedWireLen(24)); reserve > cap {
				reserve = cap
			}
			avail := s.droppableTokens
			if a := s.urgentTokens - reserve; a < avail {
				avail = a
			}
			if float64(paddedWireLen(24+len(payload)+encLen)) > avail &&
				avail >= float64(paddedWireLen(24)) {
				if !flush() {
					return attemptedAny
				}
			}
		}
		if len(payload)+encLen > udpDataMax {
			if !flush() {
				return attemptedAny
			}
		}
		if frame[4] == muxWIN {
			sid := binary.BigEndian.Uint32(frame[0:4])
			q := id.queue
			if q == nil && id.stream != nil {
				q = id.stream.outQ
			}
			// Hold WIN credit until its SYNACK has actually
			// been queued: a SYNACK shed to retry by an
			// earlier payload or chunk, or still ahead in
			// this chunk, must not be overtaken.
			if s.synackRetryPending(sid, q) ||
				(synackInChunk[sid] && !seenSynack[sid]) {
				statInc("udp_mux_ctrl_win_held_synack")
				s.noteShedWinGen(frame, q, id.gen)
				winRemaining--
				continue
			}
		}
		if frame[4] == muxSYNACK {
			seenSynack[binary.BigEndian.Uint32(frame[0:4])] = true
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(frame)))
		payload = append(payload, lb[:]...)
		payload = append(payload, frame...)
		payloadIDs = append(payloadIDs, id)
		if frame[4] == muxWIN {
			winRemaining--
		}
	}
	flush()
	return attemptedAny
}

func (s *udpSession) proveFS() {
	if s.fsProven {
		return
	}
	s.fsProven = true
	s.fsProvenAtom.Store(true)
	s.validated = true
	s.sk.earlyC2S.zeroize()
	s.sk.earlyS2C.zeroize()
	s.sk.hello.zeroize()
	// Re-seal still-unacked early DATA packets under the
	// FS key and resend, in seq order. FIN waits for FS
	// proof, so no early packet carries it.
	var seqs []uint64
	for seq, pkt := range s.unacked {
		if pkt.early {
			seqs = append(seqs, seq)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for _, seq := range seqs {
		pkt := s.unacked[seq]
		prefix, sendTs := s.dataPrefix()
		pkt.sendTs = sendTs
		ptData := append(prefix, pkt.data...)
		typ := byte(udpDATA)
		if pkt.fin {
			typ = udpFIN
		}
		pkt.wire = s.sealDatagram(&s.sk.s2c, typ, pkt.seq, ptData)
		pkt.early = false
		// Through the pacer and global bucket like any retransmit; on
		// a pacing drop the packet stays due and the timer resends it.
		if s.pacerTake(len(pkt.wire)) {
			if !udpGlobalBucket.tryTake(len(pkt.wire)) {
				s.pacerTokens += float64(len(pkt.wire))
			} else if s.sendRaw(pkt.wire, s.peer) {
				s.markSent(pkt, time.Now())
				pkt.retries++
			} else {
				udpGlobalBucket.refund(len(pkt.wire))
				s.pacerTokens += float64(len(pkt.wire))
			}
		}
	}
	statInc("udp_fs_proven")
}

// openDatagram tries FS keys first, then early keys when still allowed.
// Returns ptData and whether it was early.
func (s *udpSession) openDatagram(typ byte, seq uint64, ct []byte) ([]byte, bool, bool) {
	if pt, err := openWith(s.sk, &s.sk.c2s, 0, typ, seq, ct); err == nil {
		return pt, false, true
	}
	if !s.fsProven && !s.sk.earlyC2S.retired.Load() {
		if pt, err := openWith(s.sk, &s.sk.earlyC2S, 0, typ, seq, ct); err == nil {
			return pt, true, true
		}
	}
	return nil, false, false
}

// parsePtData parses a session datagram plaintext: padding
// after the data is zero bytes, verified here. The UDP hello
// plaintext is the shaped-padding exception and uses
// parseHelloPtData.
func parsePtData(pt []byte) ([]byte, bool) {
	if len(pt) < 2 {
		return nil, false
	}
	dlen := int(binary.BigEndian.Uint16(pt[0:2]))
	if 2+dlen > len(pt) || len(pt)-2-dlen > 512 {
		return nil, false
	}
	for _, b := range pt[2+dlen:] {
		if b != 0 {
			return nil, false
		}
	}
	return pt[2 : 2+dlen], true
}

func parseHelloPtData(pt []byte) ([]byte, bool) {
	if len(pt) < 2 {
		return nil, false
	}
	dlen := int(binary.BigEndian.Uint16(pt[0:2]))
	if 2+dlen > len(pt) {
		return nil, false
	}
	return pt[2 : 2+dlen], true
}

// ctrlFresh reports whether a control counter is strictly newer than
// any seen for its type. Counter 0 is never sent and never fresh,
// for any control type. With record set, a fresh counter is
// remembered.
func (s *udpSession) ctrlFresh(typ byte, counter uint64, record bool) bool {
	if counter == 0 {
		return false
	}
	if last, ok := s.lastCtrlSeq[typ]; ok && counter <= last {
		return false
	}
	if record {
		if s.lastCtrlSeq == nil {
			s.lastCtrlSeq = map[byte]uint64{}
		}
		s.lastCtrlSeq[typ] = counter
	}
	return true
}

// incomingSeqAtCeiling reports whether an incoming
// sequence has reached its ceiling: the stream sequence
// for DATA/FIN/mux-control, the control counter for
// control and datagram types. The ceiling value is never
// sent, so a receiver rejects it rather than opening,
// crediting, or recording it, on the same terms a TCP
// receiver closes rather than opening a record at the
// ceiling.
func incomingSeqAtCeiling(typ byte, seq uint64) bool {
	switch typ {
	case udpDATA, udpFIN, udpMuxCtrl:
		return seq >= seqCeiling
	case udpACK, udpSTATUS, udpRST, udpCHALLENGE,
		udpPATHRESP, udpUDPDG:
		return seq&((1<<56)-1) >= ctrlSeqCeiling
	}
	return false
}

// dataSeqAcceptable reports whether onDataSeq would
// accept this DATA/FIN sequence for delivery or parking,
// without mutating receiver state. Amplification credit,
// liveness, early-data budget, and the piggyback
// acknowledgement are granted only for accepted
// datagrams: crediting first let a replayed datagram
// past the reorder cap, or sequenced after the FIN,
// re-earn credit and refresh liveness on every replay
// because it was never parked to deduplicate against.
func (s *udpSession) dataSeqAcceptable(seq uint64,
	streamLen int, fin bool) bool {
	if s.recvFIN && seq > s.recvFINSeq {
		return false
	}
	for finSeq := range s.pendingFIN {
		if seq > finSeq {
			return false
		}
	}
	if seq == s.expect {
		return true
	}
	if seq < s.expect {
		return false
	}
	if len(s.pending)+len(s.pendingFIN)+
		len(s.pendingCtrl) >= udpPendingMax {
		return false
	}
	if !fin && s.pendingBytes+streamLen > s.recvCap() {
		return false
	}
	return true
}

func (s *udpSession) handleDatagram(ev udpEvent) {
	pkt := ev.pkt
	if len(pkt) < 64 || len(pkt) > udpMaxDatagram {
		return
	}
	if !bytes.Equal(pkt[:16], s.sid) {
		return
	}
	typ := pkt[16]
	seq := binary.BigEndian.Uint64(pkt[17:25])
	ct := pkt[25:]

	samePeer := ev.addr.IP.Equal(s.peer.IP) && ev.addr.Port == s.peer.Port
	if !samePeer {
		s.handleMigration(ev, typ, seq, ct)
		return
	}

	pt, early, ok := s.openDatagram(typ, seq, ct)
	if !ok {
		statInc("udp_bad_datagram")
		return
	}
	data, ok := parsePtData(pt)
	if !ok {
		return
	}
	// Activity and amplification credit count accepted bytes only:
	// authenticated, length-valid, and not a replay. Crediting before
	// dedup would let a replayed datagram inflate the amplification
	// allowance and refresh session liveness indefinitely. FS proof
	// is deferred until ACK fields in this datagram have been
	// processed, so the FS resend does not duplicate covered packets.
	// Only a well-formed, fresh, mode-appropriate datagram that is
	// accepted for processing proves FS keys: a malformed,
	// duplicate, wrong-mode, or unknown-type datagram may be a
	// captured packet replayed by a presenter who holds no keys,
	// so it fails without proving anything.
	fsDatagram := !early
	credit := func() {
		s.lastSeen = time.Now()
		s.lastActivity.Store(time.Now().UnixNano())
		s.bytesRecv.Add(int64(len(pkt)))
	}
	if early {
		// Early acceptance is DATA-only, only when the hello was
		// accepted for early delivery, within byte/datagram/time
		// bounds. Byte accounting counts stream bytes, excluding the
		// 24-byte acknowledgement prefix, and is charged after dedup
		// in the DATA branch so replays do not burn the budget.
		if typ != udpDATA || !s.earlyAccept || s.earlyExpired(time.Now()) ||
			len(data) < 24 ||
			s.earlyDgramsIn >= earlyMaxDgrams || s.earlyBytesIn+len(data)-24 > earlyMaxBytes {
			statInc("udp_early_drop")
			return
		}
	}
	// CHALLENGE is server-to-client and PATHRESP is
	// meaningful only from a migration candidate: from
	// the peer both are wrong-direction, earning no
	// amplification credit and no liveness. A PATHRESP
	// that answers the standing challenge is the one
	// exception to leaving its counter unrecorded: it
	// is an authenticated response to that challenge
	// arriving from an address other than the
	// candidate, so its counter is consumed here and
	// a relayed copy of the same datagram presented
	// from the candidate address afterwards reads as
	// a replay instead of proving that path. A later
	// response carries a fresh counter.
	if typ == udpCHALLENGE || typ == udpPATHRESP {
		if typ == udpPATHRESP && fsDatagram &&
			seq>>56 == uint64(udpPATHRESP) &&
			seq&((1<<56)-1) < ctrlSeqCeiling &&
			len(data) == 16 &&
			s.pathRespMatchesCandidate(data) {
			counter := seq & ((1 << 56) - 1)
			if s.ctrlFresh(udpPATHRESP, counter, true) {
				statInc("udp_pathresp_wrong_candidate_drop")
			}
		}
		statInc("udp_wrong_direction_drop")
		return
	}
	// Sequence ceilings are never sent. An FS datagram
	// at or past its ceiling closes the session rather
	// than being opened, credited, or recorded, as a
	// TCP receiver closes at the record ceiling. An
	// early datagram at the ceiling is dropped without
	// credit: it proves no FS keys, and a captured
	// copy must not kill the session.
	if incomingSeqAtCeiling(typ, seq) {
		statInc("udp_seq_ceiling_drop")
		if fsDatagram {
			s.close()
		}
		return
	}

	// Control datagrams carry (type<<56)|counter seqs and must be
	// strictly fresh per type; replays are dropped. Payload length is
	// validated before freshness is recorded, so a malformed datagram
	// cannot burn a counter.
	switch typ {
	case udpACK, udpSTATUS, udpRST, udpCHALLENGE, udpPATHRESP:
		if seq>>56 != uint64(typ) {
			statInc("udp_bad_datagram")
			return
		}
		validLen := false
		switch typ {
		case udpACK:
			validLen = len(data) == 24
		case udpSTATUS:
			validLen = len(data) == 1 && data[0] == 0
		case udpRST:
			validLen = len(data) <= 1
		case udpCHALLENGE, udpPATHRESP:
			validLen = len(data) == 16
		}
		if !validLen {
			statInc("udp_bad_datagram")
			return
		}
		counter := seq & ((1 << 56) - 1)
		if !s.ctrlFresh(typ, counter, true) {
			statInc("udp_control_replay_drop")
			return
		}
		credit()
	}

	switch typ {
	case udpMuxCtrl:
		// Out-of-band mux control: reliable seq space, immediate
		// dispatch. Early datagrams never reach here (early
		// acceptance is DATA-only above), so this is FS-only by
		// construction; a data hole ahead of it must not park
		// SYN/WIN/RST in the byte-stream pending queue.
		if s.mode != modeUDPMux || s.mux == nil {
			return
		}
		if len(data) < 24 || len(data) > 24+udpDataMax {
			statInc("udp_bad_datagram")
			return
		}
		// Control sequenced after the session FIN (arrived or
		// parked) must not act: a SYN there would dial after the
		// peer half-closed and its SYNACK could never be acked.
		afterFIN := s.recvFIN && seq > s.recvFINSeq
		if !afterFIN {
			for finSeq := range s.pendingFIN {
				if seq > finSeq {
					afterFIN = true
					break
				}
			}
		}
		if afterFIN {
			statInc("udp_mux_ctrl_after_fin_drop")
			s.sendACK()
			return
		}
		frames, ok := parseMuxCtrlFrames(data[24:], true)
		if !ok {
			// A DATA/FIN/UDPDG frame, a server-only frame type,
			// or a malformed length prefix out of band is a
			// protocol violation, like a bad frame in the byte
			// stream. Nothing is dispatched.
			statInc("udp_mux_ctrl_violation")
			s.mux.killSession()
			return
		}
		// Dedup before processing the piggyback ACK, so a replayed
		// datagram cannot move sender state or re-dispatch frames.
		if seq < s.expect || s.pending[seq] != nil || s.pendingFIN[seq] || s.pendingCtrl[seq] {
			if time.Since(s.dupAckLast) >= 10*time.Millisecond {
				s.dupAckLast = time.Now()
				s.sendACK()
			}
			return
		}
		if seq != s.expect &&
			(len(s.pending)+len(s.pendingFIN)+len(s.pendingCtrl) >= udpPendingMax ||
				len(s.pendingCtrl) >= 256) {
			// Beyond the reorder cap: do not dispatch what cannot
			// be deduplicated or SACKed; the sender retransmits.
			s.sendACK()
			return
		}
		credit()
		sendTs := binary.BigEndian.Uint32(data[0:4])
		ackNext := binary.BigEndian.Uint64(data[4:12])
		sack := binary.BigEndian.Uint64(data[12:20])
		rwnd := binary.BigEndian.Uint32(data[20:24])
		s.lastEchoTs = sendTs
		s.onAck(ackNext, sack, rwnd, 0)
		if fsDatagram {
			s.proveFS()
		}
		if seq > s.maxSeen {
			s.maxSeen = seq
		}
		if s.pendingCtrl == nil {
			s.pendingCtrl = map[uint64]bool{}
		}
		s.pendingCtrl[seq] = true
		// Dispatch before draining parked seqs: a SYN in this
		// packet must be demultiplexed before DATA parked behind
		// it for the same stream. The marker then advances
		// expect through drainParked.
		for _, frame := range frames {
			if !s.mux.handleFrame(frame) {
				statInc("udp_mux_protocol_violation")
				s.mux.killSession()
				return
			}
		}
		s.drainParked()
		s.sendACK()
		s.trySend()
	case udpDATA, udpFIN:
		if s.mode != modeUDPStream && s.mode != modeUDPMux {
			return
		}
		if len(data) < 24 || len(data) > 24+udpDataMax || (typ == udpFIN && len(data) != 24) {
			return
		}
		// Dedup before processing the piggyback ACK, so a replayed
		// datagram cannot move sender state. Duplicate ACK replies
		// are rate-limited.
		if seq < s.expect || s.pending[seq] != nil || s.pendingFIN[seq] || s.pendingCtrl[seq] {
			if time.Since(s.dupAckLast) >= 10*time.Millisecond {
				s.dupAckLast = time.Now()
				s.sendACK()
			}
			return
		}
		if early && seq > s.expect+256 {
			// Early bytes far ahead of the hole would park and
			// burn the early budget, starving the in-order early
			// data behind them. Drop without credit or charge;
			// the sender resends under FS keys.
			statInc("udp_early_drop")
			return
		}
		if !s.dataSeqAcceptable(seq, len(data)-24,
			typ == udpFIN) {
			// Past the reorder cap or after the FIN:
			// never parked, so a replay would re-earn
			// amplification credit, liveness, early
			// budget, and piggyback acknowledgement
			// processing on every copy if credited
			// before acceptance. Answer with a
			// rate-limited ACK only.
			statInc("udp_data_reorder_drop")
			if time.Since(s.dupAckLast) >= 10*time.Millisecond {
				s.dupAckLast = time.Now()
				s.sendACK()
			}
			return
		}
		credit()
		if early {
			s.earlyDgramsIn++
			s.earlyBytesIn += len(data) - 24
		}
		sendTs := binary.BigEndian.Uint32(data[0:4])
		ackNext := binary.BigEndian.Uint64(data[4:12])
		sack := binary.BigEndian.Uint64(data[12:20])
		rwnd := binary.BigEndian.Uint32(data[20:24])
		if !early {
			// Piggyback fields of early DATA are ignored.
			s.lastEchoTs = sendTs
			s.onAck(ackNext, sack, rwnd, 0)
		}
		if fsDatagram {
			s.proveFS()
		}
		streamBytes := append([]byte{}, data[24:]...)
		immediate := s.onDataSeq(seq, streamBytes, typ == udpFIN)
		s.ackCount++
		if immediate || s.ackCount >= 2 {
			s.sendACK()
		} else if s.ackDeadline.IsZero() {
			// ACK at least every 2 DATA datagrams or 10ms.
			s.ackDeadline = time.Now().Add(10 * time.Millisecond)
		}
		s.trySend()
	case udpACK:
		ackNext := binary.BigEndian.Uint64(data[0:8])
		sack := binary.BigEndian.Uint64(data[8:16])
		rwnd := binary.BigEndian.Uint32(data[16:20])
		echoTs := binary.BigEndian.Uint32(data[20:24])
		s.onAck(ackNext, sack, rwnd, echoTs)
		if fsDatagram {
			s.proveFS()
		}
		s.trySend()
	case udpSTATUS:
		if fsDatagram {
			s.proveFS()
		}
		// Client STATUS request: data is exactly one zero byte. Dial
		// if early dial was not accepted, and (re)send the dial
		// result, rate-limited.
		resend := func(code byte) {
			if time.Since(s.statusRepLast) >= 50*time.Millisecond {
				s.statusRepLast = time.Now()
				s.sendStatus(code)
			}
		}
		if s.mode == modeUDPDgram || s.mode == modeUDPMux {
			// No session-level target: STATUS 0 confirms the
			// session; per-stream results ride SYNACK/SYNFAIL.
			resend(statusOK)
			return
		}
		if s.dialed {
			resend(statusOK)
			return
		}
		if s.dialing {
			return
		}
		if s.statusCode >= 0 {
			resend(byte(s.statusCode))
			return
		}
		target := s.earlyTarget
		if len(target) == 0 {
			// udp-stream has no empty-target form: the
			// ASSOCIATE carriers are mux, udp-mux, single,
			// and udp-dgram. Success here would blackhole
			// stream data behind a session with no dial.
			s.statusCode = statusGeneral
			resend(statusGeneral)
			return
		}
		host, port, consumed, ok := parseAddr(target)
		if ok && consumed == len(target) && port >= 1 && port <= 65535 {
			s.startDial(host, port)
		} else {
			s.statusCode = statusGeneral
			resend(statusGeneral)
		}
	case udpUDPDG:
		if s.mode != modeUDPDgram || s.nat == nil {
			return
		}
		if seq>>56 != uint64(udpUDPDG) {
			return
		}
		// Duplicate suppression below is window-based, so
		// this path does not use ctrlFresh; counter 0 is
		// still never fresh and proves nothing.
		if seq&((1<<56)-1) == 0 {
			return
		}
		if _, port, consumed, ok := parseAddr(data); !ok ||
			port < 1 || port > 65535 ||
			consumed >= len(data) ||
			len(data) > s.nat.maxData {
			return
		}
		if s.dgramSeen[seq] || (s.dgramMaxSeq > 1024 && seq <= s.dgramMaxSeq-1024) {
			return
		}
		s.markDgramSeen(seq)
		// Record the counter high-water mark on
		// acceptance: without it, this datagram
		// replayed from another address read as a
		// fresh migration trigger and squatted the
		// candidate slot. Same-peer delivery still
		// deduplicates by the seen set, so reordered
		// datagrams below the mark are not dropped.
		if s.lastCtrlSeq == nil {
			s.lastCtrlSeq = map[byte]uint64{}
		}
		if counter := seq & ((1 << 56) - 1); counter > s.lastCtrlSeq[udpUDPDG] {
			s.lastCtrlSeq[udpUDPDG] = counter
		}
		credit()
		if fsDatagram {
			s.proveFS()
		}
		s.nat.handle(append([]byte{}, data...))
	case udpRST:
		s.close()
	case udpPATHRESP:
		// Only meaningful from a candidate address; ignore from peer.
	default:
		statInc("udp_bad_datagram")
	}
}

// markDgramSeen records one ASSOCIATE sequence in the
// duplicate-suppression window and prunes entries the
// window has passed: a sequence more than 1024 behind
// the highest seen is dropped by the window check
// itself, so keeping it only grows the set. Both the
// peer path and the migration stash mark through here,
// so suppressed triggers from unproven addresses
// cannot grow the set without bound while no peer
// datagram arrives to prune it.
func (s *udpSession) markDgramSeen(seq uint64) {
	if s.dgramSeen == nil {
		s.dgramSeen = map[uint64]bool{}
	}
	s.dgramSeen[seq] = true
	if seq > s.dgramMaxSeq {
		s.dgramMaxSeq = seq
	}
	if len(s.dgramSeen) > 2048 {
		for k := range s.dgramSeen {
			if k+1024 < s.dgramMaxSeq {
				delete(s.dgramSeen, k)
			}
		}
	}
}

// stashCandidateUDPDG records one consumed ASSOCIATE
// trigger for delivery after migration. The sequence is
// marked seen whether or not the payload fits the
// stash, so a replay of a consumed trigger forwards
// nothing after the path is proven; only a candidate's
// own datagrams are stashed, since only its proof would
// deliver them.
func (s *udpSession) stashCandidateUDPDG(seq uint64,
	data []byte, stash bool) {
	if s.dgramSeen[seq] {
		return
	}
	s.markDgramSeen(seq)
	if stash && len(s.candidateUDPDG) < 8 {
		s.candidateUDPDG = append(s.candidateUDPDG,
			append([]byte{}, data...))
	}
}

// stashCandidateRST records a consumed RST trigger and
// its position among the stashed datagrams, so only
// datagrams that preceded the close are forwarded when
// the candidate path is proven. The first RST stands:
// a later one does not move the position past
// datagrams that followed the first close.
func (s *udpSession) stashCandidateRST() {
	if !s.candidateRST {
		s.candidateRST = true
		s.candidateRSTStash = len(s.candidateUDPDG)
	}
}

func (s *udpSession) clearCandidateStash() {
	s.candidateRST = false
	s.candidateRSTStash = 0
	s.candidateUDPDG = nil
}

// recordSuppressedTrigger keeps one exact RST/UDPDG
// trigger suppressed by another address's candidate
// slot, without advancing any high-water mark or seen
// set. An exact re-presentation records nothing twice;
// past the cap the oldest record is dropped as
// ordinary loss, and records expire so a stale trigger
// cannot earn a challenge long after it was sent.
func (s *udpSession) recordSuppressedTrigger(typ byte,
	seq uint64, addr *net.UDPAddr, data []byte, pktLen int) {
	now := time.Now()
	kept := s.migSuppressed[:0]
	for _, rec := range s.migSuppressed {
		if now.Before(rec.expires) {
			kept = append(kept, rec)
		}
	}
	s.migSuppressed = kept
	for _, rec := range s.migSuppressed {
		if rec.typ == typ && rec.seq == seq &&
			migAddrKey(rec.addr) == migAddrKey(addr) {
			return
		}
	}
	if len(s.migSuppressed) >= migSuppressedCap {
		// Evict the oldest datagram before any RST:
		// a dropped datagram is ordinary loss, a
		// dropped close leaves the session standing.
		evict := -1
		for i, rec := range s.migSuppressed {
			if rec.typ == udpUDPDG {
				evict = i
				break
			}
		}
		if evict < 0 {
			if typ == udpUDPDG {
				// Every record is a close; the
				// incoming datagram drops
				// instead of evicting one.
				return
			}
			evict = 0
		}
		s.migSuppressed = append(
			s.migSuppressed[:evict],
			s.migSuppressed[evict+1:]...)
	}
	s.migSuppressed = append(s.migSuppressed,
		migSuppressedTrigger{
			typ: typ, seq: seq, addr: addr,
			data:    append([]byte{}, data...),
			pktLen:  pktLen,
			expires: now.Add(20 * time.Second),
		})
	statInc("udp_migration_suppressed_recorded")
}

// adoptSuppressedFor moves the suppressed triggers of
// the address that just became the candidate into the
// candidate stash, in the order they were suppressed,
// so they are applied once when its path is proven
// instead of earning a second challenge afterwards.
// Other addresses' records stand for the next vacancy.
// Caller has just cleared the stash for the new
// candidate.
func (s *udpSession) adoptSuppressedFor(addr *net.UDPAddr) {
	now := time.Now()
	kept := s.migSuppressed[:0]
	for _, rec := range s.migSuppressed {
		if !now.Before(rec.expires) {
			continue
		}
		if migAddrKey(rec.addr) != migAddrKey(addr) {
			kept = append(kept, rec)
			continue
		}
		if rec.typ == udpRST {
			s.stashCandidateRST()
		} else if rec.typ == udpUDPDG {
			s.stashCandidateUDPDG(rec.seq, rec.data, true)
		}
		if s.lastCtrlSeq == nil {
			s.lastCtrlSeq = map[byte]uint64{}
		}
		if counter := rec.seq & ((1 << 56) - 1); counter > s.lastCtrlSeq[rec.typ] {
			s.lastCtrlSeq[rec.typ] = counter
		}
		if s.migCtrlTriggers == nil {
			s.migCtrlTriggers = map[byte]migCtrlTrigger{}
		}
		s.migCtrlTriggers[rec.typ] = migCtrlTrigger{
			counter: rec.seq & ((1 << 56) - 1),
			addr:    migAddrKey(rec.addr),
		}
	}
	s.migSuppressed = kept
}

// promoteSuppressedTrigger issues the deferred
// challenge for the oldest suppressed RST/UDPDG
// trigger once no candidate stands, on the same terms
// as a trigger that arrives at a free slot: the
// challenge is no larger than the datagram that
// earned it, the trigger is consumed and stashed only
// now, and the candidate window runs from this
// challenge. A datagram already delivered on the peer
// path earns nothing and is dropped from the record.
func (s *udpSession) promoteSuppressedTrigger() bool {
	now := time.Now()
	kept := s.migSuppressed[:0]
	for _, rec := range s.migSuppressed {
		if now.Before(rec.expires) {
			kept = append(kept, rec)
		}
	}
	s.migSuppressed = kept
	if s.candidateAddr != nil || len(s.migSuppressed) == 0 ||
		now.Sub(s.lastChallenge) < time.Second {
		return false
	}
	rec := s.migSuppressed[0]
	if rec.typ == udpUDPDG && s.dgramSeen[rec.seq] {
		s.migSuppressed = popFront(s.migSuppressed)
		return s.promoteSuppressedTrigger()
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return false
	}
	wire := s.sealDatagram(&s.sk.s2c, udpCHALLENGE,
		s.nextCtrlSeq(udpCHALLENGE), nonce)
	if len(wire) > rec.pktLen {
		s.migSuppressed = popFront(s.migSuppressed)
		return false
	}
	s.candidateAddr = rec.addr
	s.candidateNonce = nonce
	s.challengeTries = 1
	s.candidateTriggerLen = rec.pktLen
	s.candidateExpiry = now.Add(10 * time.Second)
	s.lastChallenge = now
	s.clearCandidateStash()
	s.adoptSuppressedFor(rec.addr)
	if s.sendChallenge(wire, rec.addr, rec.pktLen) {
		statInc("udp_challenge_sent")
	}
	statInc("udp_migration_suppressed_promoted")
	return true
}

// rechallengeTick re-sends the standing challenge on
// the tick while the candidate window stands, at the
// same one-second spacing and three-try cap as a
// re-presented trigger. Candidate state commits
// before the send, so a challenge the global or
// control bucket drops, or the path loses, otherwise
// consumes the trigger with no retry: a reliable
// trigger is re-presented by retransmission, but a
// consumed RST or ASSOCIATE datagram is not, and its
// migration would wait out the candidate window and
// lose the close or datagram. The same nonce is
// re-sent, no larger than the datagram that earned
// it.
func (s *udpSession) rechallengeTick(now time.Time) {
	if s.candidateAddr == nil || s.candidateNonce == nil ||
		s.challengeTries >= 3 ||
		s.candidateTriggerLen <= 0 ||
		!now.Before(s.candidateExpiry) ||
		now.Sub(s.lastChallenge) < time.Second {
		return
	}
	wire := s.sealDatagram(&s.sk.s2c, udpCHALLENGE,
		s.nextCtrlSeq(udpCHALLENGE), s.candidateNonce)
	if len(wire) > s.candidateTriggerLen {
		return
	}
	s.lastChallenge = now
	s.challengeTries++
	if s.sendChallenge(wire, s.candidateAddr,
		s.candidateTriggerLen) {
		statInc("udp_challenge_sent")
	}
}

// pathRespMatchesCandidate reports whether data is
// the nonce of the standing, unexpired migration
// challenge. Acceptance additionally requires the
// datagram to arrive from the candidate address
// itself; a matching response from any other address
// consumes its counter without moving the peer, so
// the same datagram cannot be relayed in from the
// candidate address as path proof.
func (s *udpSession) pathRespMatchesCandidate(data []byte) bool {
	return s.candidateAddr != nil &&
		time.Now().Before(s.candidateExpiry) &&
		subtle.ConstantTimeCompare(data,
			s.candidateNonce) == 1
}

func (s *udpSession) handleMigration(ev udpEvent, typ byte, seq uint64, ct []byte) {
	// Only FS-key datagrams can trigger a challenge; replayed early or
	// duplicate datagrams buy nothing.
	pt, err := openWith(s.sk, &s.sk.c2s, 0, typ, seq, ct)
	if err != nil {
		return
	}
	data, ok := parsePtData(pt)
	if !ok {
		return
	}
	// A sequence at its ceiling is never sent and buys
	// no candidate, challenge, credit, or migration
	// from an unproven address. It does not close the
	// session either: the presenter is not the peer.
	if incomingSeqAtCeiling(typ, seq) {
		statInc("udp_seq_ceiling_drop")
		return
	}
	// An expired candidate is cleared, so the same or another address
	// can be challenged again instead of being blocked forever.
	if s.candidateAddr != nil && !time.Now().Before(s.candidateExpiry) {
		s.candidateAddr = nil
		s.candidateNonce = nil
		s.challengeTries = 0
		s.candidateTriggerLen = 0
		s.clearCandidateStash()
	}
	// A suppressed RST/UDPDG trigger earns its deferred
	// challenge at the first vacancy, ahead of a new
	// trigger: it was sent earlier and the peer will
	// not resend it. An exact re-presentation of the
	// recorded trigger is that promotion, not a second
	// trigger to process against the new candidate.
	if typ != udpPATHRESP && s.candidateAddr == nil &&
		len(s.migSuppressed) > 0 {
		exact := false
		for _, rec := range s.migSuppressed {
			if rec.typ == typ && rec.seq == seq &&
				migAddrKey(rec.addr) == migAddrKey(ev.addr) {
				exact = true
				break
			}
		}
		if s.promoteSuppressedTrigger() && exact &&
			s.candidateAddr != nil &&
			migAddrKey(s.candidateAddr) == migAddrKey(ev.addr) {
			return
		}
	}
	if typ == udpPATHRESP {
		if seq>>56 != uint64(udpPATHRESP) || len(data) != 16 {
			return
		}
		counter := seq & ((1 << 56) - 1)
		if !s.ctrlFresh(udpPATHRESP, counter, false) {
			return
		}
		if s.pathRespMatchesCandidate(data) &&
			!(ev.addr.IP.Equal(s.candidateAddr.IP) &&
				ev.addr.Port == s.candidateAddr.Port) {
			// An authenticated answer to the standing
			// challenge from an address other than the
			// candidate consumes its counter, so a
			// relayed copy of this datagram from the
			// candidate address reads as a replay. The
			// candidate stands for a fresh response.
			if s.lastCtrlSeq == nil {
				s.lastCtrlSeq = map[byte]uint64{}
			}
			s.lastCtrlSeq[udpPATHRESP] = counter
			statInc("udp_pathresp_wrong_candidate_drop")
			return
		}
		if s.candidateAddr != nil && ev.addr.IP.Equal(s.candidateAddr.IP) &&
			ev.addr.Port == s.candidateAddr.Port &&
			s.pathRespMatchesCandidate(data) {
			newIP := remoteIP(ev.addr)
			// Move the per-IP session charge first, but only
			// if the destination is below the per-IP cap.
			// countedIP is read and written only under udpMu:
			// the close path decrements it under the same
			// lock from arbitrary goroutines. This move is
			// plain counters, so rolling it back cannot fail;
			// moving the trunk first and rolling it back on a
			// cap refusal could strand the trunk's queued and
			// admission accounting on the new address when
			// the rollback itself was refused by the old
			// address's budgets, while the session kept
			// sending to the old peer.
			udpMu.Lock()
			if s.sidKey != "" && udpSessions[s.sidKey] != s {
				// Already closed and uncharged; moving the
				// charge now would leak it.
				udpMu.Unlock()
				return
			}
			prevCounted := s.countedIP
			if ipKey(s.countedIP) != ipKey(newIP) {
				if udpPerIP[ipKey(newIP)] >= udpPerIPCap {
					udpMu.Unlock()
					statInc("udp_migration_cap_drop")
					return
				}
				oldKey := ipKey(s.countedIP)
				udpPerIP[oldKey]--
				if udpPerIP[oldKey] <= 0 {
					delete(udpPerIP, oldKey)
				}
				udpPerIP[ipKey(newIP)]++
				s.countedIP = newIP
			}
			udpMu.Unlock()
			rollbackCounted := func() {
				if ipKey(prevCounted) == ipKey(newIP) {
					return
				}
				udpMu.Lock()
				// If the session closed meanwhile, the close
				// path already decremented the new charge;
				// rolling back would double-count.
				if (s.sidKey == "" || udpSessions[s.sidKey] == s) &&
					ipKey(s.countedIP) == ipKey(newIP) {
					udpPerIP[ipKey(newIP)]--
					if udpPerIP[ipKey(newIP)] <= 0 {
						delete(udpPerIP, ipKey(newIP))
					}
					udpPerIP[ipKey(prevCounted)]++
					s.countedIP = prevCounted
				}
				udpMu.Unlock()
			}
			// Then move the trunk: setClientIP checks the
			// destination address's queued and admission
			// budgets and moves nothing when they cannot
			// take this trunk's promises. Migration must not
			// concentrate sessions or reservations past the
			// destination caps.
			if s.mux != nil && !s.mux.setClientIP(newIP) {
				rollbackCounted()
				return
			}
			if s.closedFlag.Load() {
				rollbackCounted()
				return
			}
			s.lastCtrlSeq[udpPATHRESP] = counter
			s.peer = ev.addr
			s.clientIP = newIP
			s.helloMu.Lock()
			s.peerIP = newIP
			s.peerPort = ev.addr.Port
			s.helloMu.Unlock()
			if s.nat != nil {
				s.nat.setClientIP(newIP)
			}
			if s.mux != nil && s.mux.nat != nil {
				s.mux.nat.setClientIP(newIP)
			}
			s.candidateAddr = nil
			s.candidateNonce = nil
			s.challengeTries = 0
			s.candidateTriggerLen = 0
			// Settle the exempt refill at the measured
			// rate before the estimate reset below
			// raises the bucket cap and refill to the
			// probe rate for the elapsed interval.
			s.urgentRefill(time.Now())
			// A measured rate below the probe rate
			// (initial window over initial RTO) carries
			// over as the ceiling until fresh samples
			// prove the new path: resetting it raised
			// the exempt cap and refill, pacing, and
			// the droppable share to the probe rate on
			// every migration, and repeated migrations
			// with ACKs withheld kept the session at
			// probe refill indefinitely on a path
			// already measured slow. A measured rate at
			// or above the probe rate resets to the
			// probe, so a fast path cannot burst into
			// a slower one either. Fresh delivery
			// samples grow a carried-over estimate at
			// the usual bounded rate.
			measuredRate := 0.0
			if s.estRate > 0 || s.srtt > 0 {
				measuredRate = s.effectiveRate()
			}
			s.cwnd = 16 << 10
			s.ssthresh = 2 << 20
			s.srtt = 0
			s.rttvar = 0
			s.rto = time.Second
			s.minRTT = 0
			s.minRTTAt = time.Time{}
			s.ccTroughCur = 0
			s.ccTroughPrev = 0
			s.ccTroughAt = time.Time{}
			s.ccTroughHighSince = time.Time{}
			s.ccEstPeak = 0
			s.ccEstPeakAt = time.Time{}
			if measuredRate > 0 && measuredRate < 16<<10 {
				if s.estRate <= 0 {
					s.estPeakAt = time.Now()
				}
				s.estRate = measuredRate
			} else {
				s.estRate = 0
				s.estPeakAt = time.Time{}
			}
			s.resetAckWin()
			s.lastDelayCut = time.Time{}
			// The exempt balance carries over: seeding
			// it to the ACK need minted the deficit on
			// every migration. The migration ACK below
			// charges the existing balance, bounded to
			// one packet of debt, instead of waiting
			// out the gate refill at the floor rate
			// before credit progress resumes. The
			// droppable share balance carries over on
			// the same terms, clamped to the burst at
			// the rate that survives the reset:
			// resetting it to zero left a maximum-size
			// share gate seconds of slow refill away,
			// past the gated lanes' deadlines, and the
			// clamp keeps repeated migrations from
			// minting share tokens past the burst.
			s.urgentLast = time.Now()
			if burst := s.droppableBurst(); s.droppableTokens > burst {
				s.droppableTokens = burst
			}
			s.droppableLast = time.Now()
			s.validated = true
			s.lastSeen = time.Now()
			s.lastActivity.Store(time.Now().UnixNano())
			// Amplification accounting is per-address:
			// the new peer starts from its own
			// PATHRESP, not from credit the old
			// address earned or bytes sent to it.
			s.bytesRecv.Store(int64(len(ev.pkt)))
			s.bytesSent.Store(0)
			s.publishRateHint()
			s.proveFS()
			s.sendMigrationACK()
			statInc("udp_peer_migrated")
			// ASSOCIATE datagrams consumed as
			// triggers are delivered now that the
			// path is proven, once and in order;
			// their sequences were marked seen at
			// stash time, so a replay from the new
			// peer forwards nothing twice. Only
			// datagrams that preceded a stashed RST
			// are delivered: one stashed after the
			// close was sent after it and forwards
			// nothing.
			stashed := s.candidateUDPDG
			rst := s.candidateRST
			if rst && s.candidateRSTStash < len(stashed) {
				stashed = stashed[:s.candidateRSTStash]
			}
			s.clearCandidateStash()
			// The proven candidate won the slot:
			// suppressed triggers from other
			// addresses were presented against a
			// peer that has now moved, and earn no
			// deferred challenge against it.
			s.migSuppressed = nil
			if s.nat != nil {
				for _, dg := range stashed {
					s.nat.handle(dg)
				}
			}
			if rst {
				// The RST that triggered this migration
				// was consumed as a trigger; apply it
				// now that the path is proven. The
				// datagrams forwarded above preceded
				// it, so the NAT table drains their
				// setup and queued writes before it
				// closes instead of refunding them.
				if len(stashed) > 0 {
					s.natFlushOnClose.Store(true)
				}
				s.close()
			}
		}
		return
	}
	// Freshness applies to every type: data seq must not be a replay,
	// control counters must advance. A datagram that already issued
	// a challenge is consumed: replaying it from another address,
	// or after candidate expiry, buys no second challenge.
	// Remembering only the last trigger let two captured
	// datagrams alternate, re-squatting the candidate slot
	// and re-earning credit. The one exception is the same
	// candidate re-presenting its trigger while its
	// candidate window stands: a lost CHALLENGE is
	// recovered by the client's ordinary retransmission
	// of that datagram, bounded by the challenge rate
	// and try cap below, with the same challenge nonce.
	sameCandidateEarly := s.candidateAddr != nil &&
		ev.addr.IP.Equal(s.candidateAddr.IP) &&
		ev.addr.Port == s.candidateAddr.Port &&
		time.Now().Before(s.candidateExpiry)
	// Reliable types share one sequence space, so a
	// trigger record under any of them consumes the
	// sequence: a DATA trigger replayed as FIN or
	// MUXCTRL at the same sequence is the same consumed
	// sequence, not a fresh trigger.
	triggerAddr, triggerSeen := s.migTriggers[migTriggerKey{typ, seq}]
	if !triggerSeen && (typ == udpDATA || typ == udpFIN ||
		typ == udpMuxCtrl) {
		for _, other := range []byte{udpDATA, udpFIN, udpMuxCtrl} {
			if addr, ok := s.migTriggers[migTriggerKey{other, seq}]; ok {
				triggerAddr, triggerSeen = addr, true
				break
			}
		}
	}
	rechallenge := triggerSeen && sameCandidateEarly &&
		triggerAddr == migAddrKey(ev.addr) &&
		s.migTriggers[migTriggerKey{typ, seq}] == triggerAddr
	if triggerSeen && !rechallenge {
		statInc("udp_migration_replay_drop")
		return
	}
	// The trigger must also be well-formed for this
	// session's mode, on the same terms the peer path
	// accepts it: a malformed or wrong-mode datagram
	// creates no candidate and earns no challenge.
	switch typ {
	case udpDATA, udpFIN, udpMuxCtrl:
		if typ == udpMuxCtrl {
			if s.mode != modeUDPMux || s.mux == nil ||
				len(data) < 24 || len(data) > 24+udpDataMax {
				return
			}
			if _, ok := parseMuxCtrlFrames(data[24:], true); !ok {
				return
			}
		} else {
			if s.mode != modeUDPStream && s.mode != modeUDPMux {
				return
			}
			if len(data) < 24 || len(data) > 24+udpDataMax ||
				(typ == udpFIN && len(data) != 24) {
				return
			}
		}
		if !rechallenge && (seq < s.expect || s.pending[seq] != nil || s.pendingFIN[seq] || s.pendingCtrl[seq]) {
			return
		}
		// The trigger must be acceptable on the peer
		// path's terms too: a sequence past the
		// reorder cap or after the FIN is never
		// parked there, and letting it squat the
		// candidate slot here would let replays of
		// a datagram the receiver cannot accept
		// block a genuine migration. A same-candidate
		// re-challenge is exempt: the datagram already
		// earned this candidate, and its sequence may
		// since have been delivered on the old path.
		if rechallenge {
		} else if typ == udpMuxCtrl {
			if seq != s.expect &&
				(len(s.pending)+len(s.pendingFIN)+
					len(s.pendingCtrl) >= udpPendingMax ||
					len(s.pendingCtrl) >= 256) {
				return
			}
			if s.recvFIN && seq > s.recvFINSeq {
				return
			}
			for finSeq := range s.pendingFIN {
				if seq > finSeq {
					return
				}
			}
		} else if !s.dataSeqAcceptable(seq, len(data)-24,
			typ == udpFIN) {
			return
		}
	case udpACK, udpSTATUS, udpRST, udpUDPDG:
		counter := seq & ((1 << 56) - 1)
		// A control trigger re-presented by the same
		// candidate is a re-challenge on the same terms
		// as a reliable-sequence trigger: its counter
		// was consumed when the first challenge issued.
		// The exact record must match: a counter consumed
		// on the peer path, or suppressed from another
		// address, is not this candidate's trigger, and
		// its replay buys no re-challenge. The counter
		// need not sit at the high-water mark: a
		// promoted suppressed trigger can sit below a
		// mark another presentation advanced, and its
		// exact record is still this candidate's.
		if rec, ok := s.migCtrlTriggers[typ]; ok &&
			sameCandidateEarly && counter != 0 &&
			rec.counter == counter &&
			rec.addr == migAddrKey(ev.addr) {
			rechallenge = true
		}
		if seq>>56 != uint64(typ) ||
			(!rechallenge && !s.ctrlFresh(typ, counter, false)) {
			return
		}
		switch typ {
		case udpACK:
			if len(data) != 24 {
				return
			}
		case udpSTATUS:
			if len(data) != 1 || data[0] != 0 {
				return
			}
		case udpRST:
			if len(data) > 1 {
				return
			}
		case udpUDPDG:
			if s.mode != modeUDPDgram || s.nat == nil ||
				(!rechallenge && s.dgramSeen[seq]) {
				return
			}
			if _, port, consumed, ok := parseAddr(data); !ok ||
				port < 1 || port > 65535 ||
				consumed >= len(data) ||
				len(data) > s.nat.maxData {
				return
			}
		}
	default:
		return
	}
	now := time.Now()
	sameCandidate := s.candidateAddr != nil &&
		ev.addr.IP.Equal(s.candidateAddr.IP) && ev.addr.Port == s.candidateAddr.Port
	// Challenge issuance is bounded per session: one
	// candidate at a time for a ten-second window, at
	// most one challenge a second and three tries per
	// candidate, each challenge no larger than the
	// datagram that triggered it, and the stored
	// reliable-sequence trigger records capped below.
	// A trigger flood from rotating addresses buys no
	// more than that.
	// A suppressed control trigger is consumed through
	// its counter, so replaying it after the suppression
	// lifts buys no challenge. Reliable-sequence triggers
	// are not consumed: a genuine retransmission may
	// still need to trigger migration later.
	consumeSuppressed := func() {
		// An RST or ASSOCIATE datagram suppressed
		// from a non-candidate address is not
		// consumed: the peer will not resend it, and
		// advancing the high-water mark or the seen
		// set here lost it once the standing
		// candidate expired. The exact trigger is
		// recorded instead and earns its challenge
		// when the slot frees; only then is it
		// consumed and stashed.
		if !sameCandidate &&
			(typ == udpRST || typ == udpUDPDG) {
			s.recordSuppressedTrigger(typ, seq,
				ev.addr, data, len(ev.pkt))
			return
		}
		if typ == udpACK || typ == udpSTATUS ||
			typ == udpRST || typ == udpUDPDG {
			if counter := seq & ((1 << 56) - 1); counter > s.lastCtrlSeq[typ] {
				s.lastCtrlSeq[typ] = counter
			}
			if sameCandidate {
				// The standing candidate's own
				// suppressed trigger stays eligible
				// for re-challenge once spacing
				// lifts; a trigger suppressed from
				// another address is consumed with
				// no record, so becoming the
				// candidate later cannot revive it.
				if s.migCtrlTriggers == nil {
					s.migCtrlTriggers = map[byte]migCtrlTrigger{}
				}
				s.migCtrlTriggers[typ] = migCtrlTrigger{
					counter: seq & ((1 << 56) - 1),
					addr:    migAddrKey(ev.addr),
				}
			}
		}
		// A suppressed RST from the standing candidate
		// is consumed like any other, so it is stashed
		// on the same terms as one that issued the
		// challenge: the peer will not resend it, and
		// dropping it here loses the close when the
		// earlier challenge proves the path. An RST
		// from another address stashes nothing; it is
		// not the candidate whose proof would apply it.
		if typ == udpRST && sameCandidate {
			s.stashCandidateRST()
		}
		// A suppressed ASSOCIATE datagram from the
		// standing candidate is consumed on the same
		// terms and stashed for delivery when its
		// path is proven.
		if typ == udpUDPDG && sameCandidate {
			s.stashCandidateUDPDG(seq, data, true)
		}
	}
	if s.candidateAddr != nil && now.Before(s.candidateExpiry) && !sameCandidate {
		// An existing candidate is not clobbered by another address.
		consumeSuppressed()
		return
	}
	if now.Sub(s.lastChallenge) < time.Second {
		consumeSuppressed()
		return
	}
	if sameCandidate && s.challengeTries >= 3 {
		consumeSuppressed()
		return
	}
	nonce := s.candidateNonce
	if !sameCandidate || nonce == nil {
		nonce = make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return
		}
	}
	wire := s.sealDatagram(&s.sk.s2c, udpCHALLENGE, s.nextCtrlSeq(udpCHALLENGE), nonce)
	// The candidate address is unproven: never answer with more bytes
	// than the datagram that triggered the challenge. Checked
	// before committing candidate state, so a too-small trigger
	// cannot squat or extend the candidate slot by replay.
	if len(wire) > len(ev.pkt) {
		return
	}
	if !sameCandidate {
		s.candidateAddr = ev.addr
		s.candidateNonce = nonce
		s.challengeTries = 0
		s.candidateExpiry = now.Add(10 * time.Second)
		s.clearCandidateStash()
		// Earlier suppressed triggers from this
		// address precede the current one in the
		// stash, so order against a stashed RST
		// is the order they were sent.
		s.adoptSuppressedFor(ev.addr)
	} else if s.candidateNonce == nil {
		s.candidateNonce = nonce
	}
	if typ == udpRST {
		s.stashCandidateRST()
	}
	if typ == udpUDPDG {
		// The triggering datagram is consumed as a
		// trigger and not forwarded from the
		// unproven address; stash it for delivery
		// once PATHRESP proves the candidate.
		s.stashCandidateUDPDG(seq, data, true)
	}
	// The candidate window runs from the first
	// challenge and is not extended by re-challenges:
	// extending it on every attempt let a candidate
	// hold the slot past the window the try cap and
	// rate limit were sized for.
	s.lastChallenge = now
	s.challengeTries++
	s.candidateTriggerLen = len(ev.pkt)
	// No amplification credit is recorded for the
	// trigger: credit is per-address, and this
	// datagram's allowance covers only the challenge
	// sent back to its own address (see sendChallenge).
	// Only reliable-sequence triggers need stored
	// records; control triggers are consumed through
	// their counter high-water mark below, so they
	// cannot evict reliable records from the bounded
	// store.
	if typ == udpDATA || typ == udpFIN || typ == udpMuxCtrl {
		if s.migTriggers == nil {
			s.migTriggers = map[migTriggerKey]string{}
		}
		key := migTriggerKey{typ, seq}
		if _, exists := s.migTriggers[key]; !exists {
			// One order entry per record: a
			// re-challenge appending a duplicate
			// let eviction delete the record while
			// its duplicate still stood in the
			// order, and the replay then read as a
			// fresh trigger.
			s.migTriggers[key] = migAddrKey(ev.addr)
			s.migTriggerOrder = append(s.migTriggerOrder, key)
			if len(s.migTriggerOrder) > 128 {
				delete(s.migTriggers, s.migTriggerOrder[0])
				s.migTriggerOrder = popFront(s.migTriggerOrder)
			}
		}
	}
	// Control triggers are consumed as migration signals; recording
	// their counter keeps a replay from passing freshness later,
	// and the exact record keeps this candidate's trigger
	// distinguishable from any other consumed counter.
	if typ == udpACK || typ == udpSTATUS || typ == udpRST || typ == udpUDPDG {
		if counter := seq & ((1 << 56) - 1); counter > s.lastCtrlSeq[typ] {
			s.lastCtrlSeq[typ] = counter
		}
		if s.migCtrlTriggers == nil {
			s.migCtrlTriggers = map[byte]migCtrlTrigger{}
		}
		s.migCtrlTriggers[typ] = migCtrlTrigger{
			counter: seq & ((1 << 56) - 1),
			addr:    migAddrKey(ev.addr),
		}
	}
	if s.sendChallenge(wire, ev.addr, len(ev.pkt)) {
		statInc("udp_challenge_sent")
	}
}

// retransmitBudget bounds one tick's retransmit burst. With a rate
// estimate the budget is ~20ms of rate (two ticks' worth at the
// 10ms tick), so recovery cannot dump multiples of line rate into
// the bottleneck queue. The floor is capped at that same rate
// budget: a 50ms-of-rate floor per 10ms tick is 5x line rate,
// and a fixed datagram floor is worse on slow links. Without an
// estimate the implied rate is cwnd/srtt, scaled the same way;
// with neither, the budget is a few datagrams, not a fixed burst
// into an unmeasured path. The tick loop always lets the first
// due packet out, so a small budget still makes progress.
func retransmitBudget(cwnd, estRate float64, srtt time.Duration) int {
	rate := estRate
	if rate <= 0 && srtt > 0 && cwnd > 0 {
		rate = cwnd / rateSRTT(srtt).Seconds()
	}
	if rate <= 0 {
		b := int(cwnd) / 2
		if b > 4*udpMaxDatagram {
			b = 4 * udpMaxDatagram
		}
		if b < udpMaxDatagram {
			b = udpMaxDatagram
		}
		return b
	}
	b := int(rate * 0.02)
	if cwnd > 0 && int(cwnd)/2 < b {
		b = int(cwnd) / 2
	}
	if b > 256<<10 {
		b = 256 << 10
	}
	if b < 1 {
		b = 1
	}
	return b
}

func (s *udpSession) tick() {
	now := time.Now()
	if s.candidateAddr != nil && !now.Before(s.candidateExpiry) {
		s.candidateAddr = nil
		s.candidateNonce = nil
		s.challengeTries = 0
		s.candidateTriggerLen = 0
		s.clearCandidateStash()
	}
	// A suppressed RST/UDPDG trigger earns its deferred
	// challenge when the slot frees, without waiting
	// for the peer to resend a datagram it already
	// sent once.
	s.promoteSuppressedTrigger()
	// A standing challenge the buckets dropped or the
	// path lost is re-sent on the tick: its trigger
	// may be a consumed RST/ASSOCIATE datagram the
	// peer never re-presents.
	s.rechallengeTick(now)
	// Discount stale congestion state on the tick as
	// well as on send: a retransmit burst after an idle
	// gap must not run at the pre-idle estimate just
	// because no new data arrived to trigger the send
	// path first.
	s.ageCCOnIdle(now)
	// Retransmission-waiting holds persist across ticks
	// until served or acknowledged; only acknowledged
	// packets are pruned here. Clearing the droppable
	// hold on tick let first transmissions and fast or
	// persist retransmissions skim ahead before the
	// retransmit pass could re-gate the waiting packet.
	s.refreshRetxWaiting()
	// Graceful mux half-close completes once the server FIN is
	// acked, before essential-retry deadlines are enforced:
	// stream state queued behind a completed close is moot,
	// and a retry deadline must not preempt the graceful path.
	if s.mode == modeUDPMux && s.recvFIN && s.finSent && len(s.unacked) == 0 {
		s.close()
		return
	}
	// Essential state first: shed WIN credit must never be
	// re-granted ahead of a shed SYNACK for the same stream.
	s.flushEssentialRetry()
	s.flushShedWin()
	s.publishRateHint()
	if !s.fsProven && now.Sub(s.helloTime) > 5*time.Second {
		statInc("udp_no_fs_proof")
		s.close()
		return
	}
	if now.Sub(s.lastSeen) > 120*time.Second &&
		now.Sub(time.Unix(0, s.lastActivity.Load())) > 120*time.Second {
		s.close()
		return
	}
	if !s.ackDeadline.IsZero() && now.After(s.ackDeadline) {
		s.sendACK()
	}
	if s.statusWaiting && !s.statusDeadline.IsZero() &&
		now.After(s.statusDeadline) {
		s.sendStatus(s.statusPendingCode)
	}
	s.syncControlTurns()
	// Retransmission timers; oldest unacked past budget kills the stream
	// rather than splicing over the hole. Every due packet is resent,
	// in seq order, each with its own backed-off RTO (cap x16).
	var seqs []uint64
	for seq := range s.unacked {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	// attempted records the packets this tick already
	// retransmitted or gated, so the persist probe below
	// does not retransmit the oldest a second time in
	// the same tick.
	attempted := map[uint64]bool{}
	if len(seqs) > 0 {
		oldest := s.unacked[seqs[0]]
		// Retry budget is measured from first transmission;
		// retransmits do not reset it.
		if now.Sub(oldest.firstSent) > 30*time.Second && oldest.retries > 0 {
			s.sendRST(statusTimeout)
			s.close()
			return
		}
		sentAny := false
		// Due control packets retransmit ahead of due data within
		// the burst budget: credit return delayed behind a bulk
		// retransmit burst stalls the peer's writer.
		sort.SliceStable(seqs, func(i, j int) bool {
			return s.unacked[seqs[i]].urgent && !s.unacked[seqs[j]].urgent
		})
		// Bound the retransmit burst per tick: every due packet at
		// once dumps up to the whole unacked window (urgent pacer
		// debt included) into the bottleneck queue in one instant.
		// The rest stay due for the next 10ms tick. The
		// age-protected head is exempt from the break: on a
		// delayed tick a supply of due packets ahead of it
		// spent the whole budget and the break never reached
		// it, tick after tick, defeating the protection. One
		// protected packet over the budget is bounded, and
		// its buckets still charge in full.
		burstBudget := retransmitBudget(s.cwnd, s.estRate, s.srtt)
		burstBytes := 0
		protectedSeq, _, hasProtected := s.protectedRetx()
		for _, seq := range seqs {
			pkt := s.unacked[seq]
			rto := s.rto
			for i := 0; i < pkt.retries && i < 4; i++ {
				rto *= 2
			}
			// A packet whose retransmission was already
			// selected and gated (fast, persist, tail, or
			// droppable priority) is attempted again as
			// soon as refill affords it, instead of
			// holding its priority hold until the RTO.
			if now.Sub(pkt.sentAt) > rto || s.retxWaiting[seq] {
				if burstBytes > 0 &&
					burstBytes+len(pkt.wire) > burstBudget &&
					!(hasProtected && seq == protectedSeq) {
					if hasProtected &&
						s.retxWaiting[protectedSeq] {
						// Keep scanning for the
						// protected head; every
						// other packet stays due
						// for the next tick.
						continue
					}
					break
				}
				attempted[seq] = true
				if s.retransmit(pkt) {
					sentAny = true
					burstBytes += len(pkt.wire)
				}
			}
		}
		if sentAny {
			s.onLoss(true)
		} else if s.srtt > 0 && now.Sub(oldest.sentAt) > 2*s.srtt && oldest.retries == 0 &&
			len(s.unacked) == 1 {
			// Tail-loss probe.
			attempted[seqs[0]] = true
			s.retransmit(oldest)
		}
	}
	// Persist probe: with rwnd=0 and data queued, probe once per RTO
	// (retransmit the oldest unacked, or arm a 1-byte send) so a lost
	// window update cannot deadlock the stream. A retransmission
	// attempt of that packet earlier in this same tick is the
	// probe: attempting it again here sent it twice per tick,
	// charging both buckets and the retry count twice.
	if s.peerRwnd == 0 && (len(s.sendBuf) > 0 || (s.finQueued && !s.finSent)) &&
		now.Sub(s.lastPersist) >= s.rto {
		s.lastPersist = now
		if len(seqs) > 0 {
			// seqs is urgent-first after the retransmit sort;
			// the persist probe must be the oldest unacked
			// datagram, not a control packet.
			oldestSeq := seqs[0]
			for _, seq := range seqs {
				if seq < oldestSeq {
					oldestSeq = seq
				}
			}
			if !attempted[oldestSeq] {
				s.retransmit(s.unacked[oldestSeq])
			}
		} else {
			s.persistProbe = true
		}
	}
	// FIN arrived but the hole never filled.
	if len(s.pendingFIN) > 0 && !s.finArrivedAt.IsZero() &&
		now.Sub(s.finArrivedAt) > 4*s.rto {
		s.sendRST(statusTimeout)
		s.close()
		return
	}
	// Flush deliver queue into the target writer when it drains.
	if s.targetWriter != nil && len(s.deliverQueue) > 0 {
		remaining := s.deliverQueue[:0]
		for _, item := range s.deliverQueue {
			select {
			case s.targetWriter <- item:
				// Still counted in deliverBytes until written.
			default:
				remaining = append(remaining, item)
			}
		}
		s.deliverQueue = remaining
	}
	s.trySend()
}

func (s *udpSession) run() {
	if s.runDone != nil {
		defer close(s.runDone)
	}
	defer s.close()
	defer func() {
		// Refund replies still queued at actor exit;
		// later enqueues refuse under the same mutex
		// and refund at the caller.
		s.natReplyMu.Lock()
		s.natReplyClosed = true
		if s.natReplies != nil {
		drain:
			for {
				select {
				case reply := <-s.natReplies:
					reply.charge.refund()
				default:
					break drain
				}
			}
		}
		s.natReplyMu.Unlock()
		// Replies still in the send buffer never
		// reached packetization: refund their
		// charges. The actor owns the segments, so
		// this settles them exactly once here.
		for _, seg := range s.sendSegs {
			for _, charge := range seg.charges {
				charge.refund()
			}
		}
		// Replies packetized into packets that never
		// reached the wire refund the same way; a
		// packet that did reach it committed its
		// charges at that send and carries none.
		for _, pkt := range s.unacked {
			for _, charge := range pkt.charges {
				charge.refund()
			}
		}
	}()
	// Early dial only for a fresh nonce with a valid ticket.
	// A replayed or cookie-only hello establishes the FS
	// session with no dial and no early send; the dial
	// then happens on the FS STATUS request.
	if s.mode == modeUDPStream && len(s.earlyTarget) > 0 && s.canDialEarly {
		if host, port, consumed, ok := parseAddr(s.earlyTarget); ok && consumed == len(s.earlyTarget) && port >= 1 && port <= 65535 {
			s.startDial(host, port)
		} else {
			s.statusCode = statusGeneral
			s.sendStatus(statusGeneral)
		}
	}
	if s.mode == modeUDPDgram || s.mode == modeUDPMux {
		s.statusCode = statusOK
		s.sendStatus(statusOK)
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	s.paceTimer = time.NewTimer(time.Hour)
	if !s.paceTimer.Stop() {
		<-s.paceTimer.C
	}
	defer s.paceTimer.Stop()
	for {
		// Accept target chunks only while sender buffer has room.
		var chunkCh chan []byte
		var muxCh chan muxCtrlChunk
		if len(s.sendBuf)+s.inflight < 2<<20 {
			if s.heldChunk == nil {
				chunkCh = s.targetChunks
			}
			// Mux frames queue FIFO in sendBuf once accepted, so
			// accepting megabytes ahead of the wire defeats the
			// writer's DRR interleaving: an interactive frame
			// waits behind the whole queued bulk transfer. Only
			// pull the next writer batch when the send buffer is
			// near drained, bounded by a slice of the estimated
			// rate so fast links still keep the pipe full.
			feedCap := 256 << 10
			if cfg.udpCCDelay && s.estRate > 0 {
				// Pull the next batch only once the send buffer
				// has drained on slow links: every queued byte
				// is delay ahead of an interactive frame, and
				// the writer batch plus inflight already cover
				// the pipe. Fast links keep a deep feed.
				feedCap = int(s.estRate * 0.1)
				if s.estRate < 200<<10 {
					feedCap = 0
				}
				if feedCap > 256<<10 {
					feedCap = 256 << 10
				}
			}
			if len(s.sendBuf) <= feedCap {
				muxCh = s.muxOut
			}
		}
		var drainedCh chan struct{}
		if s.mux != nil && s.muxFinPending {
			drainedCh = s.mux.drained
		}
		select {
		case <-drainedCh:
			s.muxFinPending = false
			s.mux.kill()
			s.finQueued = true
			s.trySend()
		case ev := <-s.inbox:
			s.handleDatagram(ev)
		case chunk := <-chunkCh:
			s.sendBuf = append(s.sendBuf, chunk...)
			s.trySend()
		case chunk := <-muxCh:
			s.appendMuxChunk(chunk)
			if chunk.parked && s.mux != nil {
				s.mux.writer.releaseChunkParked(chunk)
			}
			s.trySend()
			for _, cb := range chunk.onSent {
				cb()
			}
		case chunk := <-s.muxCtrlOut:
			// Control lane is never feed-gated: queueing it
			// behind the send buffer is the delay it exists
			// to avoid.
			s.queueMuxCtrlChunk(chunk)
			for _, cb := range chunk.onSent {
				cb()
			}
		case err := <-s.targetDone:
			if errors.Is(err, io.EOF) {
				// The read pump queues chunks before signalling EOF,
				// but select may deliver EOF while chunks still sit
				// in the buffered channel. Drain them first: FIN
				// must never overtake target data.
			drain:
				for {
					select {
					case chunk := <-s.targetChunks:
						s.sendBuf = append(s.sendBuf, chunk...)
					default:
						break drain
					}
				}
				s.finQueued = true
			} else {
				select {
				case <-s.done:
					return
				default:
					s.sendRST(statusGeneral)
					return
				}
			}
			s.trySend()
		case reply := <-s.natReplies:
			if reply.charge.aged(time.Now()) {
				reply.charge.refund()
				statInc("assoc_queue_age_drop")
				continue
			}
			wire := s.sealDatagram(&s.sk.s2c, udpUDPDG, s.nextCtrlSeq(udpUDPDG), reply.data)
			sent := false
			if len(wire) <= udpMaxDatagram && s.ampOK(len(wire)) && udpGlobalBucket.tryTake(len(wire)) {
				if s.sendRaw(wire, s.peer) {
					sent = true
				} else {
					udpGlobalBucket.refund(len(wire))
				}
			}
			if sent {
				reply.charge.commit()
			} else {
				reply.charge.refund()
			}
		case r := <-s.dialResults:
			s.onDialResult(r)
		case code := <-s.rstCh:
			s.sendRST(code)
			return
		case <-ticker.C:
			s.tick()
		case <-s.paceTimer.C:
			s.trySend()
		case <-s.done:
			return
		}
	}
}

// ---- UDP session registry + hello handling ----

var udpMu sync.Mutex
var udpSessions = map[string]*udpSession{}
var udpPerIP = map[string]int{}

func udpSessionClose(s *udpSession) {
	udpMu.Lock()
	if udpSessions[s.sidKey] == s {
		delete(udpSessions, s.sidKey)
		key := ipKey(s.countedIP)
		udpPerIP[key]--
		if udpPerIP[key] <= 0 {
			delete(udpPerIP, key)
		}
	}
	udpMu.Unlock()
}

// udpPacketWriter is the write side of the UDP socket, as used by
// hello handling and session sends.
type udpPacketWriter interface {
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
}

func handleUDPHello(conn udpPacketWriter, addr *net.UDPAddr, pkt []byte) {
	if !handshakeBuckets.allow(ipKey(remoteIP(addr))) {
		statInc("udp_hello_rate_limited")
		return
	}
	handleUDPHelloChecked(conn, addr, pkt)
}

// handleUDPHelloChecked is handleUDPHello for a hello
// whose rate-limit token was already taken before it
// entered the hello queue.
func handleUDPHelloChecked(conn udpPacketWriter, addr *net.UDPAddr, pkt []byte) {
	clientIP := remoteIP(addr)
	if len(pkt) < udpHelloMinLen || len(pkt) > udpMaxDatagram {
		return
	}
	if pkt[0] != wireVer {
		// Silent on the wire, logged rate-limited for
		// the operator, as on the TCP path, but only
		// for a complete tag-valid hello: the version
		// byte of arbitrary or crafted datagrams is
		// not evidence of a mismatched client, and
		// logging it as one misleads the operator.
		if padLen, padOK := decodeHelloPadLen(pkt); padOK {
			helloLen := helloFixedLen + padLen + helloTagLen
			if helloLen+25 <= len(pkt) &&
				pkt[helloLen+16] == udpHELLO &&
				binary.BigEndian.Uint64(
					pkt[helloLen+17:helloLen+25]) <= 1 &&
				genuineVersionMismatch(pkt[:helloLen],
					transportUDP) {
				logRL("udp_hs_version", logWarn, time.Minute,
					"udp hello with wire version %#x rejected (this server speaks %#x; both ends must run a release with the same wire version)", pkt[0], wireVer)
			}
		}
		statInc("udp_hello_reject")
		return
	}
	helloPadLen, padOK := decodeHelloPadLen(pkt)
	helloLen := helloFixedLen + helloPadLen + helloTagLen
	if !padOK || helloLen+25 > len(pkt) {
		statInc("udp_hello_reject")
		return
	}
	hi, ok := parseHello(pkt[:helloLen])
	if !ok || hi.helloC[1] != transportUDP {
		statInc("udp_hello_reject")
		return
	}
	// Total hello length is bounded by the datagram limits
	// checked above, so a peer drawing from a
	// PSK-independent distribution is accepted across the
	// whole common range.
	if hi.helloC[2] == modeUDPMux && !cfg.muxOn {
		statInc("udp_hello_reject")
		return
	}
	sid := pkt[helloLen : helloLen+16]
	helloSeq := binary.BigEndian.Uint64(pkt[helloLen+17 : helloLen+25])
	if pkt[helloLen+16] != udpHELLO || helloSeq > 1 {
		statInc("udp_hello_reject")
		return
	}
	sidKey := string(sid)

	// Open the hello target first: the cookie is bound to mode and
	// target, and the nonce is recorded only after AEAD validation.
	// The first hello seals at seq 0; a cookie-retry hello seals
	// the shorter plaintext at seq 1 with expiry|cookie as the
	// last 36 bytes. The datagram total stays in the common UDP
	// hello range either way. The seq field alone selects
	// the form: seq 0 opens the whole ciphertext at
	// sequence 0, seq 1 strips the last 36 bytes and opens
	// the remainder at sequence 1, and there is no trial
	// fallback to the other form. A datagram whose seal
	// does not match its seq field is dropped, so an
	// appended cookie on a captured seq-0 hello, or a
	// flipped seq field on either form, opens nothing.
	mode := hi.helloC[2]
	earlyC2S, earlyS2C, helloKeys := deriveEarlyKeys(hi.psk, hi.helloC)
	earlyC2S.zeroize()
	earlyS2C.zeroize()
	shell := &sessionKeys{transport: transportUDP, mode: mode, sid: append([]byte{}, sid...)}
	ct := pkt[helloLen+25:]
	cookieForm := helloSeq == 1
	var pt []byte
	var err error
	if cookieForm {
		if len(ct) < 36 {
			helloKeys.zeroize()
			statInc("udp_hello_reject")
			return
		}
		pt, err = openWith(shell, &helloKeys, 0,
			udpHELLO, 1, ct[:len(ct)-36])
	} else {
		pt, err = openWith(shell, &helloKeys, 0, udpHELLO, 0, ct)
	}
	helloKeys.zeroize()
	if err != nil {
		statInc("udp_hello_reject")
		return
	}
	targetData, ok := parseHelloPtData(pt)
	if !ok {
		statInc("udp_hello_reject")
		return
	}
	targetData = append([]byte{}, targetData...)
	// Datagram and mux modes have no hello target:
	// destinations arrive per datagram or per SYN. A
	// non-empty target is a protocol violation, refused
	// before any cookie is issued against it or session
	// state is created, rather than stored unused where
	// a repeated-hello comparison or a later mode path
	// could act on it.
	if (mode == modeUDPDgram || mode == modeUDPMux) &&
		len(targetData) > 0 {
		statInc("udp_hello_reject")
		return
	}

	// A repeated hello for a live session earns a reply
	// resend only now, after the whole datagram has
	// authenticated: matching the plaintext nonce and
	// ephemeral alone let a crafted datagram with a
	// garbage tail and a spoofed source draw the cached
	// reply as reflection. Amplification credit belongs
	// to the peer address and port that earned it, and a
	// repeated hello earns no credit: a resend is charged
	// against the requesting peer's own allowance, so a
	// different source, which has earned none, draws no
	// resend on the original peer's credit. The cap is
	// lifted only for the validated peer address itself.
	udpMu.Lock()
	existing := udpSessions[sidKey]
	udpMu.Unlock()
	if existing != nil {
		if existing.mode == mode &&
			bytes.Equal(existing.helloNonce, hi.nonce) &&
			bytes.Equal(existing.ephC, hi.ephC) &&
			(existing.helloC == nil ||
				bytes.Equal(existing.helloC, hi.helloC)) &&
			bytes.Equal(existing.earlyTarget, targetData) {
			existing.helloMu.Lock()
			replyLen := int64(len(existing.replyDgram))
			// Only the current peer address earns a
			// resend: after migration the hello
			// address is a former peer, and answering
			// there sends the cached reply to an
			// address the session no longer uses.
			samePeer := existing.peerPort == addr.Port &&
				existing.peerIP == clientIP
			validated := samePeer &&
				(existing.fsProvenAtom.Load() ||
					existing.cookieValid)
			// The allowance is reserved atomically
			// before the write: a session send racing
			// this resend must not spend the same
			// uncharged total.
			if samePeer && existing.resendCnt < 10 &&
				time.Since(existing.lastResend) >= 100*time.Millisecond &&
				existing.reserveAmp(int(replyLen), validated) {
				if resendBuckets.allow(ipKey(clientIP)) &&
					udpGlobalBucket.tryTake(int(replyLen)) {
					if _, err := conn.WriteToUDP(existing.replyDgram, addr); err == nil {
						existing.resendCnt++
						existing.lastResend = time.Now()
						statInc("udp_hello_resend")
					} else {
						udpGlobalBucket.refund(int(replyLen))
						existing.refundAmp(int(replyLen))
					}
				} else {
					existing.refundAmp(int(replyLen))
				}
			}
			existing.helloMu.Unlock()
		} else {
			statInc("udp_sid_collision")
		}
		return
	}

	// Ticket and cookie validation come before any
	// ephemeral work: a captured hello replayed for a
	// RETRY answer, or dropped for a stale cookie, must
	// not pay server ephemeral generation and a shared
	// secret computation it will never use. The client
	// ephemeral is still validated before a cookie is
	// issued against it, below.
	ticketValid := validTicket(hi.ticket, hi.psk, clientIP, mode)
	// An invalid cookie beside a valid ticket is ignored:
	// the ticket path proceeds, the peer stays
	// unvalidated, and no issuance record is consumed.
	// Without a valid ticket it is dropped below, with
	// no RETRY, so a stale cookie cannot loop.
	cookieValid := false
	if cookieForm {
		expiry := binary.BigEndian.Uint32(pkt[len(pkt)-36 : len(pkt)-32])
		cookieValid = validCookie(hi.psk, clientIP, addr.Port, hi.nonce, hi.ephC, sid, mode, targetData, expiry, pkt[len(pkt)-32:])
	}
	if !ticketValid && !cookieValid {
		if cookieForm {
			// A cookie that does not validate buys nothing; the
			// client drops it and retries with a fresh hello.
			statInc("udp_hello_reject")
			return
		}
		// RETRY: no session state and no dial. The nonce
		// issuance is bound against this address, the
		// first to present the hello, so a cookie obtained
		// by replaying the hello from another address does
		// not make the nonce fresh there; the retry from
		// this address remains fresh. The binding is
		// reserved before the send so a racing cookie
		// presentation finds it, and rolled back when
		// the RETRY does not reach the wire, so an
		// unsent cookie cannot burn the nonce. The total
		// is drawn from the common range and capped at
		// the hello length; shaped padding fills past
		// the cookie.
		// Validate the client ephemeral before any
		// RETRY cookie is issued against it: a
		// low-order ephemeral can never complete the
		// handshake, and issuing a cookie first burned
		// the nonce issuance binding on a hello that
		// was bound to fail at session setup.
		if !validateClientEph(hi.ephC) {
			statInc("udp_hello_reject")
			return
		}
		identity := pskFingerprint(hi.psk)
		// Draw the padding before reserving the issuance
		// binding, so a failed draw burns nothing.
		retryLen, drawErr := retryTotalLenErr(len(pkt))
		var retryPad []byte
		if drawErr == nil {
			var ones int
			ones, drawErr = serverPadOnesErr()
			if drawErr == nil {
				retryPad, drawErr = shapedPadErr(
					retryLen-61, ones)
			}
		}
		if drawErr != nil {
			statInc("udp_hello_reject")
			return
		}
		reserved, staged := nonceCache.recordRetryIssuedStaged(
			hi.nonce, identity, clientIP)
		expiry, cookie := makeCookie(hi.psk, clientIP, addr.Port, hi.nonce, hi.ephC, sid, mode, targetData)
		retry := make([]byte, retryLen)
		copy(retry[0:16], sid)
		retry[16] = udpRETRY
		binary.BigEndian.PutUint32(retry[25:29], expiry)
		copy(retry[29:61], cookie)
		copy(retry[61:], retryPad)
		sent := false
		if udpGlobalBucket.tryTake(len(retry)) {
			if _, err := conn.WriteToUDP(retry, addr); err == nil {
				sent = true
				statInc("udp_retry_sent")
			} else {
				udpGlobalBucket.refund(len(retry))
			}
		}
		if sent {
			// The overflow tombstone commits only
			// now that the RETRY reached the wire.
			nonceCache.commitStagedIssuance(staged)
		} else {
			if reserved {
				nonceCache.unrecordRetryIssued(hi.nonce,
					identity, clientIP)
			}
			nonceCache.rollbackStagedIssuance(staged)
		}
		return
	}

	// Draw the reply padding before admission records
	// the nonce, so a failed draw burns nothing.
	replyPadLen, drawErr := replyPadLenForUDPErr(len(pkt))
	var replyPad []byte
	if drawErr == nil {
		var ones int
		ones, drawErr = serverPadOnesErr()
		if drawErr == nil {
			replyPad, drawErr = shapedPadErr(replyPadLen, ones)
		}
	}
	if drawErr != nil {
		statInc("udp_hello_reject")
		return
	}

	priv, ephS, ephErr := genEphemeralErr()
	if ephErr != nil {
		statInc("udp_hello_reject")
		return
	}
	shared, sharedOK := x25519Shared(priv, hi.ephC)
	clear(priv)
	if !sharedOK {
		statInc("udp_hello_reject")
		return
	}
	defer clear(shared)
	markEphValidated(hi.ephC)

	sk := deriveKeys(hi.psk, hi.helloC, ephS, append([]byte{}, sid...), shared)

	if !reserveCounter(&globalStreams, globalStreamCap) {
		sk.zeroizeAll()
		statInc("udp_session_cap_drop")
		return
	}
	udpMu.Lock()
	if udpSessions[sidKey] != nil {
		udpMu.Unlock()
		globalStreams.Add(-1)
		sk.zeroizeAll()
		statInc("udp_sid_collision")
		return
	}
	if len(udpSessions) >= udpSessionCap || udpPerIP[ipKey(clientIP)] >= udpPerIPCap {
		udpMu.Unlock()
		globalStreams.Add(-1)
		sk.zeroizeAll()
		statInc("udp_session_cap_drop")
		return
	}
	udpPerIP[ipKey(clientIP)]++
	// Admission has succeeded (AEAD validated above, caps passed, sid
	// claimed below under this lock): only now record the nonce, so a
	// rejected session never burns it. A valid cookie consumes
	// the issuance record for this address; any other
	// presentation is fresh only when the nonce was never
	// seen from any address.
	identity := pskFingerprint(hi.psk)
	nonceState := nonceSeen
	if cookieValid {
		nonceState = nonceCache.checkAndRecordCookieState(
			hi.nonce, identity, clientIP)
	} else if cookieForm && ticketValid {
		// Invalid cookie beside a valid ticket: the
		// cookie is ignored, so its issuance record
		// is preserved for the address it was issued
		// to rather than consumed by this ticket
		// presentation.
		nonceState = nonceCache.checkAndRecordPreservingIssued(
			hi.nonce, identity)
	} else {
		nonceState, _ = nonceCache.checkAndRecordState(
			hi.nonce, identity)
	}
	freshNonce := nonceState == nonceFresh
	if cookieValid && !ticketValid && nonceState == nonceSeen {
		// A cookie is single-use: a consumed cookie with
		// no valid ticket establishes no session. A live
		// session's duplicate hello is answered by the
		// reply-resend path before this point. Unknown
		// freshness from a full cache is different, and
		// so is an issuance bound to another address
		// (the client address changed between the first
		// hello and the cookie retry): the session
		// establishes with no early acceptance, no
		// early dial, and no ticket minted, exactly as
		// a ticket hello does when the cache is full,
		// and unvalidated unless the presentation
		// consumed the cookie exactly once below.
		udpPerIP[ipKey(clientIP)]--
		if udpPerIP[ipKey(clientIP)] <= 0 {
			delete(udpPerIP, ipKey(clientIP))
		}
		udpMu.Unlock()
		globalStreams.Add(-1)
		sk.zeroizeAll()
		statInc("udp_cookie_replay_drop")
		return
	}
	earlyAccepted := ticketValid && freshNonce
	// Early dial exists in udp-stream mode only, on a
	// fresh nonce with a valid ticket. A cookie proves
	// routability of the presenting address only: a
	// captured hello replayed after its nonce expires,
	// or to a restarted server, earns a fresh RETRY
	// cookie from any address, so a cookie must not
	// authorize dialing the hello target or sending
	// early DATA before FS proof. The cookie still
	// establishes the session and lifts the
	// amplification cap on its single consumption; the
	// dial then happens on the FS STATUS request.
	// Early server-to-client DATA follows the ticket
	// terms in udp-stream and udp-mux, so an early
	// SYNACK or SYNFAIL rides the byte stream under
	// the early keys within the early bounds.
	// udp-dgram has no early data at all.
	canDialEarly := mode == modeUDPStream && earlyAccepted
	canSendEarly := earlyAccepted &&
		(mode == modeUDPStream || mode == modeUDPMux)
	// A cookie lifts the amplification cap only when
	// this presentation is the one that consumes it
	// exactly once: a fresh nonce, or unknown
	// freshness from a full cache whose consumption
	// was recorded. A consumed cookie replayed beside
	// a valid ticket establishes on the ticket's
	// terms, inside the cap, since the routability
	// proof was already spent by the first
	// presentation and a replay must not lift the cap
	// again. An issuance bound to another address and
	// an unknown presentation whose consumption the
	// saturated filter could not record establish
	// inside the cap as well: the first was issued
	// against a different address, and the second
	// would read unknown on every repeat.
	cookieAmp := cookieValid && cookieValidates(nonceState)

	reply := buildReplyWithPad(hi.psk, hi.helloC, sid, ephS,
		clientIP, earlyAccepted, freshNonce, replyPad)
	// Reply datagram is sid || reply, where the reply carries its
	// own shaped padding within the amplification cap.
	replyDgram := make([]byte, 0, 16+len(reply))
	replyDgram = append(replyDgram, sid...)
	replyDgram = append(replyDgram, reply...)

	s := &udpSession{
		sid: append([]byte{}, sid...), sidKey: sidKey, sk: sk,
		mode: mode, clientIP: clientIP, countedIP: clientIP, peer: addr, conn: conn,
		helloNonce: append([]byte{}, hi.nonce...), ephC: append([]byte{}, hi.ephC...),
		helloC:     append([]byte{}, hi.helloC...),
		replyDgram: replyDgram,
		helloIP:    clientIP, helloPort: addr.Port,
		peerIP: clientIP, peerPort: addr.Port,
		inbox:        make(chan udpEvent, 256),
		targetChunks: make(chan []byte, 8),
		targetDone:   make(chan error, 1),
		natReplies:   make(chan natReply, 16),
		dialResults:  make(chan dialResult, 1),
		rstCh:        make(chan byte, 1),
		// Unbuffered: buffered batches are standing queue ahead
		// of interactive frames on a slow link; the actor pulls
		// a batch only when the send buffer has drained.
		muxOut:     make(chan muxCtrlChunk),
		muxCtrlOut: make(chan muxCtrlChunk),
		done:       make(chan struct{}),
		runDone:    make(chan struct{}),
		onClose:    udpSessionClose,
		// A cookie this presentation consumes exactly
		// once proves routability; a ticket alone, a
		// consumed cookie replayed beside one, an
		// issuance bound to another address, and an
		// unrecorded saturated presentation do not
		// lift the amplification cap until FS proof.
		// The cookieValid field carries the same
		// verdict for the reply-resend path.
		validated:    cookieAmp,
		helloTime:    time.Now(),
		lastSeen:     time.Now(),
		statusCode:   -1,
		earlyTarget:  targetData,
		earlyAccept:  earlyAccepted,
		canDialEarly: canDialEarly,
		canSendEarly: canSendEarly,
		cookieValid:  cookieAmp,
		nextSeq:      1,
		unacked:      map[uint64]*udpPkt{},
		cwnd:         16 << 10,
		ssthresh:     2 << 20,
		rto:          time.Second,
		peerRwnd:     256 << 10,
		pacerLast:    time.Now(),
		expect:       1,
		pending:      map[uint64][]byte{},
		pendingFIN:   map[uint64]bool{},
		pendingCtrl:  map[uint64]bool{},
		dgramSeen:    map[uint64]bool{},
		lastCtrlSeq:  map[byte]uint64{},
	}
	s.bytesRecv.Store(int64(len(pkt)))
	s.lastActivity.Store(time.Now().UnixNano())
	s.nat = newNATTable(clientIP, udpMaxDatagram-25-16-2, nil)
	s.nat.sendCharged = func(addrEncoded, payload []byte,
		charge *natCharge) bool {
		data := append(append([]byte{}, addrEncoded...), payload...)
		s.natReplyMu.Lock()
		defer s.natReplyMu.Unlock()
		if s.natReplyClosed {
			return false
		}
		select {
		case s.natReplies <- natReply{data: data, charge: charge}:
			return true
		default:
			return false
		}
	}
	if mode == modeUDPMux {
		// The hello target is unused in mux mode; streams dial via
		// SYN frames under the same caps and policies as TCP mux.
		trunk := &muxTrunk{
			sk: sk, clientIP: clientIP, helloTime: s.helloTime,
			streams:    map[uint32]*muxStream{},
			pending:    map[uint32]*muxPending{},
			dead:       make(chan struct{}),
			drained:    make(chan struct{}),
			udpOut:     s.muxOut,
			udpCtrlOut: s.muxCtrlOut,
			onKill:     s.close,
			dialGate: func() bool {
				return s.fsProvenAtom.Load() || s.earlyAccept
			},
		}
		trunk.initIPAccounting(clientIP)
		trunk.writer = &muxWriter{
			trunk: trunk, winPending: map[uint32]uint32{},
			queues: map[uint32]*outQueue{}, wake: make(chan struct{}, 1),
			deficits: map[uint32]int{}, synackPending: map[uint32]bool{},
		}
		trunk.nat = newNATTable(clientIP, muxFrameMaxData, nil)
		trunk.nat.sendCharged = func(addrEncoded, payload []byte,
			charge *natCharge) bool {
			data := append(append([]byte{}, addrEncoded...), payload...)
			return trunk.writer.enqueueControlCustody(
				muxEncode(0, muxUDPDG, 0, data), charge)
		}
		s.mux = trunk
		go trunk.writer.run()
	}
	udpSessions[sidKey] = s
	udpMu.Unlock()

	s.replyTime = time.Now()
	if s.reserveAmp(len(replyDgram), cookieAmp) {
		if udpGlobalBucket.tryTake(len(replyDgram)) {
			if _, err := conn.WriteToUDP(replyDgram, addr); err != nil {
				udpGlobalBucket.refund(len(replyDgram))
				s.refundAmp(len(replyDgram))
			}
		} else {
			s.refundAmp(len(replyDgram))
		}
	}
	statInc("udp_hello_ok")
	go s.run()
}

func udpWorker(queue chan udpEvent, helloQueue chan udpEvent) {
	for ev := range queue {
		routeUDPPacket(ev)
	}
}

// validSessionDatagramShape reports whether a datagram
// has the plaintext shape of a client-to-server session
// datagram: a known type and a sequence or counter in
// the range a sender emits. It is checked before queue
// and inbox admission, so garbage aimed at a plaintext
// session id is dropped without AEAD or session work.
// Authentication still happens in the session actor;
// this only removes datagrams no sender produces.
func validSessionDatagramShape(pkt []byte) bool {
	if len(pkt) < 64 || len(pkt) > udpMaxDatagram {
		return false
	}
	typ := pkt[16]
	seq := binary.BigEndian.Uint64(pkt[17:25])
	switch typ {
	case udpDATA, udpFIN, udpMuxCtrl:
		return seq >= 1 && seq < seqCeiling
	case udpACK, udpRST, udpPATHRESP, udpUDPDG, udpSTATUS:
		counter := seq & ((1 << 56) - 1)
		return seq>>56 == uint64(typ) &&
			counter >= 1 && counter < ctrlSeqCeiling
	}
	return false
}

// enqueueUDPSessionPacket admits a session datagram to
// the routing queue: shape first, then the per-source
// rate bucket, so a flood from one address cannot fill
// the queue with datagrams that would only be refused
// or dropped as unknown after taking a slot.
func enqueueUDPSessionPacket(queue chan udpEvent,
	ev udpEvent) bool {
	if !validSessionDatagramShape(ev.pkt) {
		statInc("udp_shape_drop")
		return false
	}
	if !sessionPacketBuckets.allow(
		ipKey(remoteIP(ev.addr))) {
		statInc("udp_session_packet_rate_limited")
		return false
	}
	select {
	case queue <- ev:
		return true
	default:
		statInc("udp_queue_drop")
		return false
	}
}

// routeUDPPacket delivers one queued datagram to its
// session inbox. A datagram from an address other
// than the session peer is bounded by the non-peer
// bucket for that session and source before it takes
// an inbox slot: legitimate non-peer traffic is a
// migration trigger and its response, while an
// unauthenticated sender that knows the plaintext
// session id could otherwise fill the inbox and make
// the actor spend AEAD work on every datagram.
func routeUDPPacket(ev udpEvent) bool {
	if len(ev.pkt) < 16 {
		statInc("udp_unknown_sid_drop")
		return false
	}
	udpMu.Lock()
	s := udpSessions[string(ev.pkt[:16])]
	udpMu.Unlock()
	if s == nil {
		statInc("udp_unknown_sid_drop")
		return false
	}
	s.helloMu.Lock()
	samePeer := s.peerPort == ev.addr.Port &&
		s.peerIP == remoteIP(ev.addr)
	s.helloMu.Unlock()
	if !samePeer && !nonPeerBuckets.allow(
		string(ev.pkt[:16])+"\x00"+
			ipKey(remoteIP(ev.addr))) {
		statInc("udp_nonpeer_rate_limited")
		return false
	}
	select {
	case s.inbox <- ev:
		return true
	default:
		statInc("udp_inbox_drop")
		return false
	}
}

func udpHelloWorker(conn *net.UDPConn, queue chan udpEvent) {
	for ev := range queue {
		handleUDPHelloChecked(conn, ev.addr, ev.pkt)
	}
}

// enqueueUDPHello rate-limits a hello before it takes a
// queue slot: checking only in the worker let a flood
// from one address fill the queue and drop legitimate
// hellos behind it before any limit applied.
func enqueueUDPHello(queue chan udpEvent, ev udpEvent) bool {
	if !handshakeBuckets.allow(ipKey(remoteIP(ev.addr))) {
		statInc("udp_hello_rate_limited")
		return false
	}
	select {
	case queue <- ev:
		return true
	default:
		statInc("udp_hello_queue_drop")
		return false
	}
}

// isUDPHello reports whether a datagram is shaped like a
// session hello (as opposed to a session packet routed by
// sid). Every UDP mode must be listed here or its hellos
// fall through to sid routing and drop. The version byte
// is not part of the shape: a hello from a peer speaking
// another wire version must reach hello handling, which
// logs the mismatch rate-limited and drops it, instead of
// falling through to sid routing where the log line was
// unreachable. A datagram naming a live session sid is
// routed to that session first, so a session packet whose
// sid happens to match the hello shape is not stolen.
func isUDPHello(pkt []byte) bool {
	return len(pkt) >= udpHelloMinLen && len(pkt) <= udpMaxDatagram &&
		pkt[1] == transportUDP &&
		(pkt[2] == modeUDPStream || pkt[2] == modeUDPDgram || pkt[2] == modeUDPMux)
}

func udpLoop(conn *net.UDPConn) {
	queue := make(chan udpEvent, 4096)
	helloQueue := make(chan udpEvent, 128)
	// One dispatcher: parallel workers scramble datagram order into
	// session inboxes, and control counters then arrive out of order
	// and are dropped as replays. Routing is a map lookup plus a
	// non-blocking send, cheap enough for a single goroutine.
	go udpWorker(queue, helloQueue)
	for i := 0; i < 32; i++ {
		go udpHelloWorker(conn, helloQueue)
	}
	buf := make([]byte, 2048)
	backoff := 5 * time.Millisecond
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			logRL("udpread", logWarn, 10*time.Second, "udp read error: %v", err)
			time.Sleep(backoff)
			if backoff < time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Millisecond
		if n > udpMaxDatagram {
			statInc("udp_oversize_drop")
			continue
		}
		isHello := isUDPHello(buf[:n])
		if isHello && n >= 16 {
			udpMu.Lock()
			_, live := udpSessions[string(buf[:16])]
			udpMu.Unlock()
			isHello = !live
		}
		if !isHello && !validSessionDatagramShape(buf[:n]) {
			statInc("udp_shape_drop")
			continue
		}
		pkt := append([]byte{}, buf[:n]...)
		ev := udpEvent{pkt: pkt, addr: addr}
		if isHello {
			enqueueUDPHello(helloQueue, ev)
		} else {
			enqueueUDPSessionPacket(queue, ev)
		}
	}
}

// ---- main ----

// explicitConfigPath distinguishes an unset -config
// (auto-discovery) from an explicitly empty one: the
// empty value is an operator error, not a request to
// discover whatever file sits beside the binary.
func explicitConfigPath(fs *flag.FlagSet,
	value string) (string, error) {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			set = true
		}
	})
	if set && strings.TrimSpace(value) == "" {
		return "", errors.New("-config path is empty")
	}
	return value, nil
}

// parseServerFlags parses the command line without
// echoing any argument value: the flag package names
// an unknown flag and quotes an invalid flag value in
// its own error, so its output is discarded and only
// a redacted error plus the usage of the known flags
// is printed. Help prints that usage and reports
// itself through the help result.
func parseServerFlags(args []string,
	output io.Writer) (configPath string,
	showVersion, help bool, err error) {
	fs := flag.NewFlagSet("specter-server",
		flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	versionFlag := fs.Bool("version", false,
		"print version and exit")
	configFlag := fs.String("config", "",
		"path to JSON config file (default: specter-server.json beside the binary, if present)")
	if perr := fs.Parse(args); perr != nil {
		fs.SetOutput(output)
		if errors.Is(perr, flag.ErrHelp) {
			fs.Usage()
			return "", false, true, nil
		}
		fmt.Fprintln(output,
			"invalid arguments (redacted)")
		fs.Usage()
		return "", false, false,
			errors.New("invalid arguments (redacted)")
	}
	resolved, rerr := explicitConfigPath(fs,
		*configFlag)
	if rerr != nil {
		fmt.Fprintln(output, rerr)
		return "", false, false, rerr
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(output,
			"unexpected arguments (%d, redacted)\n",
			fs.NArg())
		fs.SetOutput(output)
		fs.Usage()
		return "", false, false, fmt.Errorf(
			"unexpected arguments (%d, redacted)",
			fs.NArg())
	}
	return resolved, *versionFlag, false, nil
}

func main() {
	configPath, showVersion, help, err :=
		parseServerFlags(os.Args[1:], os.Stderr)
	if err != nil {
		os.Exit(2)
	}
	if help {
		return
	}
	if showVersion {
		fmt.Println("specter-server", version)
		return
	}
	log.SetFlags(log.LstdFlags)
	cfg = parseConfig(configPath)
	initBlockedPrefixes()
	ticketKey = make([]byte, 32)
	cookieKey = make([]byte, 32)
	if _, err := rand.Read(ticketKey); err != nil {
		log.Fatalf("rand: %v", err)
	}
	if _, err := rand.Read(cookieKey); err != nil {
		log.Fatalf("rand: %v", err)
	}
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, ia := range ifaces {
			if ipnet, ok := ia.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipnet.IP); ok {
					localAddrs = append(localAddrs, ip.Unmap())
				}
			}
		}
	}
	if cfg.udpGlobalMbps > 0 {
		rate := cfg.udpGlobalMbps * 1e6 / 8
		burst := rate * 0.010
		if burst < 64<<10 {
			burst = 64 << 10
		}
		udpGlobalBucket = &tokenBucket{tokens: burst, last: time.Now(), rate: rate, burst: burst}
	}
	if !cfg.blockPrivate {
		log.Printf("warn: private/LAN destination blocking is off: clients can reach private/LAN addresses through this server")
	}
	if !cfg.muxOn {
		log.Printf("warn: mux is off: mux and udp-mux clients will be refused")
	}
	logf(logInfo, "specter-server %s starting transport=%s mux=%v block_private=%v psks=%d",
		version, cfg.transport, cfg.muxOn, cfg.blockPrivate, len(cfg.psks))
	go statReport()

	// A listen spelling carrying secret-shaped
	// material (a full IPv6 form can encode it) is
	// never echoed into a fatal log line, and the
	// resolver error, which quotes the address, is
	// dropped with it.
	listenForLog := cfg.listen
	if strippedHexRun(cfg.listen) >= 32 {
		listenForLog = "(redacted)"
	}
	if cfg.transport == "udp" || cfg.transport == "both" {
		uaddr, err := net.ResolveUDPAddr("udp", cfg.listen)
		if err != nil {
			if listenForLog == "(redacted)" {
				log.Fatalf("resolve listen %s: invalid address", listenForLog)
			}
			log.Fatalf("resolve listen: %v", err)
		}
		uconn, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			if listenForLog == "(redacted)" {
				log.Fatalf("udp listen %s: bind failed", listenForLog)
			}
			log.Fatalf("udp listen %s: %v", listenForLog, err)
		}
		_ = uconn.SetReadBuffer(4 << 20)
		_ = uconn.SetWriteBuffer(4 << 20)
		logf(logInfo, "udp listening on %s", uconn.LocalAddr())
		go udpLoop(uconn)
	}
	if cfg.transport == "udp" {
		select {}
	}
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		if listenForLog == "(redacted)" {
			log.Fatalf("tcp listen %s: bind failed", listenForLog)
		}
		log.Fatalf("tcp listen %s: %v", listenForLog, err)
	}
	logf(logInfo, "tcp listening on %s", ln.Addr())

	totalSem := make(chan struct{}, 1024)
	unauthSem := make(chan struct{}, 256)
	var unauthMu sync.Mutex
	unauthPerIP := map[string]int{}
	backoff := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			logRL("accept", logWarn, 10*time.Second, "accept error: %v", err)
			time.Sleep(backoff)
			if backoff < time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Millisecond
		clientIP := remoteIP(c.RemoteAddr())
		if !handshakeBuckets.allow(ipKey(clientIP)) {
			statInc("tcp_hs_rate_limited")
			c.Close()
			continue
		}
		select {
		case totalSem <- struct{}{}:
		default:
			statInc("tcp_conn_cap_drop")
			c.Close()
			continue
		}
		select {
		case unauthSem <- struct{}{}:
		default:
			<-totalSem
			statInc("tcp_unauth_cap_drop")
			c.Close()
			continue
		}
		key := ipKey(clientIP)
		unauthMu.Lock()
		if unauthPerIP[key] >= 32 {
			unauthMu.Unlock()
			<-unauthSem
			<-totalSem
			statInc("tcp_unauth_cap_drop")
			c.Close()
			continue
		}
		unauthPerIP[key]++
		unauthMu.Unlock()

		var releaseOnce sync.Once
		releaseUnauth := func() {
			releaseOnce.Do(func() {
				<-unauthSem
				unauthMu.Lock()
				unauthPerIP[key]--
				if unauthPerIP[key] <= 0 {
					delete(unauthPerIP, key)
				}
				unauthMu.Unlock()
			})
		}
		statInc("tcp_accept")
		go func() {
			defer func() { <-totalSem }()
			defer releaseUnauth()
			handleTCP(c, releaseUnauth)
		}()
	}
}
