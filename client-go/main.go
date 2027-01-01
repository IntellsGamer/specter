// Specter client (Go): SOCKS5 -> Specter v4 protocol.
// Config: config.json next to the executable (or argv path). Env overrides:
// SPECTER_SERVER/PORT/PSK/TRANSPORT/MUX, SPECTER_SOCKS_LISTEN/USER/PASS,
// SPECTER_UDP_MBPS/UDP_CC, SPECTER_LOG, SPECTER_STRICT_CONFIG.
package main

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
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

var errSeqExhausted = errors.New("sequence space exhausted")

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
	udpHello    = 1
	udpRetry    = 2
	udpData     = 3
	udpAck      = 4
	udpFIN      = 5
	udpRST      = 6
	udpChall    = 7
	udpPathResp = 8
	udpUDPDG    = 9
	udpStatus   = 10
	// udpMuxCtrl carries whole mux control frames out of band in
	// modeUDPMux. It shares the reliable DATA sequence space (ACK,
	// SACK and retransmission apply unchanged) but the receiver
	// dispatches the frames immediately instead of queueing them
	// behind a data-sequence hole in the byte stream.
	udpMuxCtrl = 11
)

const (
	muxFrameHdr      = 8
	muxMaxFrame      = 8192
	muxMaxStreams    = 256
	muxInitWin       = 1 << 20
	muxMinWin        = 64 << 10
	muxMaxWin        = 16 << 20
	muxMaxCredit     = 32 << 20
	muxTrunkQueueCap = 64 << 20
	// muxRecvBudget is the share of the trunk queue cap
	// receive windows may promise in aggregate; the
	// remainder is headroom inside the cap.
	muxRecvBudget   = muxTrunkQueueCap - muxTrunkQueueCap/16
	muxStreamOutCap = 256 << 10
	singleMaxData   = 16384
	maxPad          = 512
	maxQueueChunks  = 4096
	udpMaxTotal     = 1280
	udpHdrLen       = 25
	udpDataPrefix   = 24
	udpMaxChunk     = 1200
	// udpReadQCap is the per-session receive memory
	// bound the delivery and reorder queues share.
	// The advertised window starts at
	// udpRecvCapBase and scales with proven receive
	// BDP toward this bound, so a fast long path is
	// not capped at a fixed window over its RTT.
	udpReadQCap    = 16 << 20
	udpRecvCapBase = 2 << 20
	udpPendingMax  = 16384
	earlyMaxBytes  = 16 << 10
	earlyMaxDgrams = 64
	dialTimeout    = 10 * time.Second
	statusTimeout  = 12 * time.Second
)

// maxPayloadForMode is the record data cap for a TCP mode.
func maxPayloadForMode(mode byte) int {
	if mode == modeMux {
		return muxMaxFrame
	}
	return singleMaxData
}

// recordWireCap is the largest acceptable sealed record body length
// (plaintext 3+maxPayload+maxPad plus the AEAD tag).
func recordWireCap(mode byte) int { return 3 + maxPayloadForMode(mode) + maxPad + 16 }

func clampStatus(code byte) byte {
	if code < 1 || code > 6 {
		return 1
	}
	return code
}

// randRead is the randomness source for handshake,
// padding, and seed draws. A failure is returned to the
// caller, which fails that connection or trunk: panicking
// in a connection goroutine would take down every session
// the process serves, and a predictable fallback would
// silently weaken the draw.
var randRead = rand.Read

func randSeed() (uint64, error) {
	var b [8]byte
	if _, err := randRead(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

// randOddID draws the random odd stream-id counter start
// for a trunk.
func randOddID() (uint32, error) {
	var b [4]byte
	if _, err := randRead(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]) | 1, nil
}

const (
	logError = iota
	logWarn
	logInfo
	logDebug
)

// Clients default to info so the console shows access logs; the
// server default stays warn.
var logLevel = logInfo

func initLog() {
	if v, ok := os.LookupEnv("SPECTER_LOG"); ok &&
		strings.TrimSpace(v) == "" {
		log.Fatal("SPECTER_LOG is set but empty")
	}
	level, clean := normalizeEnumValue(os.Getenv("SPECTER_LOG"))
	if !clean {
		log.Fatalf("SPECTER_LOG must be error|warn|info|debug")
	}
	switch level {
	case "", "info":
		logLevel = logInfo
	case "warn":
		logLevel = logWarn
	case "error":
		logLevel = logError
	case "debug":
		logLevel = logDebug
	default:
		log.Fatalf("SPECTER_LOG must be error|warn|info|debug")
	}
}

func logf(level int, format string, args ...any) {
	if level <= logLevel {
		log.Printf(format, args...)
	}
}

// warnConfigf prints a startup configuration warning
// regardless of SPECTER_LOG. The level governs routine
// operational logging; a warning that the config is
// accessible beyond its owner, that a hostname leaks to
// the local resolver, that an environment variable was
// ignored, that a migration could not be written, or
// that the SOCKS listener is unauthenticated on a
// non-loopback address names a state the operator has
// to act on, and SPECTER_LOG=error must not silence it.
// The server prints its configuration warnings the same
// way.
func warnConfigf(format string, args ...any) {
	log.Printf(format, args...)
}

type Config struct {
	Server            string  `json:"server"`
	Port              int     `json:"port"`
	Psk               string  `json:"psk"`
	Transport         string  `json:"transport"`
	Mux               string  `json:"mux"`
	MuxTrunks         int     `json:"mux_trunks"`
	EarlyReply        bool    `json:"early_reply"`
	SocksListen       string  `json:"socks_listen"`
	SocksUser         string  `json:"socks_user"`
	SocksPass         string  `json:"socks_pass"`
	AllowInsecureBind bool    `json:"allow_insecure_bind"`
	ServerIP          string  `json:"server_ip"`
	IdleTimeoutSec    int     `json:"idle_timeout_sec"`
	UdpMbps           float64 `json:"udp_mbps"`
	UdpCC             string  `json:"udp_cc"`
}

var (
	cfg     Config
	cfgPath string
	psk     []byte
)

// parseClientArgs returns the config path argument, if
// any. At most one path is accepted, "--" separates it
// from options, and an unknown option is an error rather
// than a path or a silently ignored flag. Version and
// help are handled by main through clientCommand, never
// as a config path here. Argument values are never
// echoed in the error: a credential pasted where a flag
// or path belongs must not reach the log.
func parseClientArgs(args []string) (string, bool, error) {
	var path string
	literal := false
	for _, a := range args {
		if a == "" || strings.ContainsRune(a, 0) {
			return "", false, errors.New("invalid argument")
		}
		if !literal && a == "--" {
			literal = true
			continue
		}
		if !literal && strings.HasPrefix(a, "-") {
			return "", false,
				errors.New("unknown argument (redacted)")
		}
		if path != "" {
			return "", false,
				errors.New("unexpected extra argument (redacted)")
		}
		path = a
	}
	return path, path != "", nil
}

// clientCommand returns "version" or "help" when the
// arguments ask for one, and "" otherwise. The bare
// words count only as the sole argument; the flag
// spellings count alone or beside one config path, in
// either order, as the usage line shows, so
// "config.json --version" prints the version instead
// of refusing the flag. A flag after "--" is a literal
// path, and any other shape falls through to
// parseClientArgs and its error.
func clientCommand(args []string) string {
	if len(args) == 1 {
		switch args[0] {
		case "-version", "--version", "version":
			return "version"
		case "-help", "--help", "-h", "help":
			return "help"
		}
		return ""
	}
	if len(args) != 2 {
		return ""
	}
	for i, a := range args {
		other := args[1-i]
		if other == "" || other == "--" ||
			strings.HasPrefix(other, "-") ||
			strings.ContainsRune(other, 0) {
			continue
		}
		switch a {
		case "-version", "--version":
			return "version"
		case "-help", "--help", "-h":
			return "help"
		}
	}
	return ""
}

func configFilePath() (string, bool) {
	exe, exeErr := os.Executable()
	path, explicit, err := resolveConfigPath(
		os.Args[1:], exe, exeErr)
	if err != nil {
		log.Fatal(err)
	}
	return path, explicit
}

// resolveConfigPath picks the explicit config path, or
// the default beside the executable. A failed executable
// lookup is an error, never a fall back to a config in
// the working directory: whatever directory the client
// happens to start in must not supply its configuration.
func resolveConfigPath(args []string, exe string,
	exeErr error) (string, bool, error) {
	path, explicit, err := parseClientArgs(args)
	if err != nil {
		return "", false, err
	}
	if explicit {
		return path, true, nil
	}
	if exeErr != nil {
		return "", false, fmt.Errorf(
			"cannot locate the executable for the default config: %w",
			exeErr)
	}
	if exe == "" {
		return "", false, errors.New(
			"cannot locate the executable for the default config")
	}
	path = defaultConfigPath(exe)
	if path == "" {
		return "", false, errors.New(
			"cannot resolve the executable symlink for the default config")
	}
	return path, false, nil
}

// defaultConfigPath is config.json beside the resolved
// executable: a symlinked executable reads the config
// beside its target, the same place a symlinked script
// reads its config, not beside whichever link launched
// it. The invoked path is never consulted, so a link
// planted in a writable directory cannot redirect the
// default config (or the dummy created there) into that
// directory. When resolution fails and the executable
// path itself is a symlink, there is no default path:
// falling back to the link's directory would redirect
// the default config, and the dummy created there, into
// exactly the directory the resolution exists to avoid.
// A non-link executable whose path cannot be resolved
// (a deleted binary, an unsearchable ancestor) keeps
// its own directory, which names the same place through
// the path as written. The executable directory is a
// stored name: on Windows a trailing-dot component in
// it is that directory, never its stripped sibling, so
// the result is put in literal-safe form.
func defaultConfigPath(exe string) string {
	if exe == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	} else if fi, lerr := os.Lstat(exe); lerr == nil &&
		fi.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	// Split and join without cleaning: a ".." after a
	// link in the executable path resolves against the
	// link target, and a cleaned path would name the
	// config beside a different directory.
	return winLiteralSafeForm(
		lexicalJoin(lexicalParentDir(exe), "config.json"))
}

// configDefaults are the built-in defaults for every config key
// that has one, as raw JSON values. server and psk have no default
// and are never filled in.
var configDefaults = map[string]string{
	"port":                "43117",
	"transport":           `"auto"`,
	"mux":                 `"auto"`,
	"mux_trunks":          "4",
	"early_reply":         "false",
	"socks_listen":        `"127.0.0.1:10867"`,
	"socks_user":          `""`,
	"socks_pass":          `""`,
	"allow_insecure_bind": "false",
	"server_ip":           `""`,
	"idle_timeout_sec":    "180",
	"udp_mbps":            "400",
	"udp_cc":              `"delay"`,
}

var errDuplicateConfigKey = errors.New("duplicate config key")

// safeConfigKeyName is the form of a config key that
// may appear in an error: a known key only. Any other
// spelling is named only as redacted, however short
// or plain it looks: a credential split into short
// chunks in key position is still a credential, and
// echoing one chunk per error would reassemble it in
// the log.
func safeConfigKeyName(key string) string {
	switch key {
	case "server", "port", "psk", "transport", "mux",
		"mux_trunks", "early_reply", "socks_listen",
		"socks_user", "socks_pass",
		"allow_insecure_bind", "server_ip",
		"idle_timeout_sec", "udp_mbps", "udp_cc":
		return strconv.Quote(key)
	}
	return "<redacted>"
}

// scrubSecrets replaces every occurrence of each
// non-empty secret in s with a redaction marker, so an
// error text that embeds a configured address or path
// cannot carry it into the log. A configured value may
// itself be a credential pasted into the wrong field,
// and a config path may be one pasted where a path
// belongs, so neither is ever quoted at startup.
// Exact-string replacement alone is not enough for a
// path: an error may quote a derived path (the ticket
// cache beside the config), the parent directory, a
// single component carrying a credential chunk, or
// the same path with the other separator. Each
// secret therefore also scrubs its separator-flipped
// form, every parent prefix, and every component
// long enough to carry a chunk, longest first so a
// prefix is not left half-scrubbed.
func scrubSecrets(s string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		variants := []string{secret,
			strings.ReplaceAll(secret, "/", `\`),
			strings.ReplaceAll(secret, `\`, "/")}
		// Parent prefixes and components, split on
		// either separator.
		parts := strings.FieldsFunc(secret,
			func(r rune) bool { return r == '/' || r == '\\' })
		for i := 1; i < len(parts); i++ {
			variants = append(variants,
				strings.Join(parts[:i], "/"),
				strings.Join(parts[:i], `\`))
			if strings.HasPrefix(secret, "/") ||
				strings.HasPrefix(secret, `\`) {
				variants = append(variants,
					"/"+strings.Join(parts[:i], "/"),
					`\`+strings.Join(parts[:i], `\`))
			}
		}
		for _, part := range parts {
			// Short components are ordinary names
			// (tmp, etc, a drive letter); scrubbing
			// them would mangle unrelated text.
			// A component of eight or more can
			// carry a credential chunk.
			if len(part) >= 8 {
				variants = append(variants, part)
			}
		}
		if len(parts) > 1 {
			// A derived sibling path shares the
			// parent and the filename stem with a
			// different extension; scrub that
			// prefix so the stem does not stand.
			base := parts[len(parts)-1]
			if dot := strings.LastIndex(base, "."); dot > 0 {
				stem := base[:dot]
				parent := parts[:len(parts)-1]
				variants = append(variants,
					strings.Join(parent, "/")+"/"+stem,
					strings.Join(parent, `\`)+`\`+stem)
				if strings.HasPrefix(secret, "/") ||
					strings.HasPrefix(secret, `\`) {
					variants = append(variants,
						"/"+strings.Join(parent, "/")+"/"+stem,
						`\`+strings.Join(parent, `\`)+`\`+stem)
				}
			}
		}
		slices.SortFunc(variants,
			func(a, b string) int { return len(b) - len(a) })
		for _, v := range variants {
			if v != "" {
				s = strings.ReplaceAll(s, v, "<redacted>")
			}
		}
	}
	return s
}

// parseConfigFields decodes a config object preserving each
// value's original JSON, rejecting a non-object document,
// duplicate keys, and trailing data. Duplicate keys are
// rejected rather than resolved last-wins so the value the
// loader reads and the value migration carries can never
// diverge.
func parseConfigFields(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("config is not a JSON object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("config key is not a string")
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("%w %s", errDuplicateConfigKey,
				safeConfigKeyName(key))
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		fields[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	// More reports false before a stray } or ], so trailing
	// data is detected by requiring EOF, not by More.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, errors.New("trailing data after config object")
		}
		return nil, err
	}
	return fields, nil
}

// cleanConfigString reports whether a config string can
// be encoded, resolved or sent as written: no control
// characters, which would crash an encode or truncate
// at a C boundary instead of failing as a config error.
func cleanConfigString(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// normalizeEnumValue lower-cases an enum value in its
// exact spelling. Padding is never trimmed away: a
// padded value is invalid as written, from the
// environment exactly as from the file, the same
// exact-spelling rule the server applies to the shared
// enum names, so a shared environment cannot start
// this client on a value the server refuses.
func normalizeEnumValue(s string) (string, bool) {
	if !cleanConfigString(s) ||
		strings.TrimSpace(s) != s {
		return "", false
	}
	return strings.ToLower(s), true
}

// rawStringHasLoneSurrogate reports whether a JSON string
// token carries an unpaired surrogate escape. Decoding
// alone would replace it with U+FFFD, silently reading a
// different value than the one written.
func rawStringHasLoneSurrogate(raw json.RawMessage) bool {
	s := string(raw)
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		i++
		if s[i] != 'u' || i+4 >= len(s) {
			continue
		}
		v, err := strconv.ParseUint(s[i+1:i+5], 16, 32)
		if err != nil {
			continue
		}
		i += 4
		if v >= 0xD800 && v <= 0xDBFF {
			if i+6 < len(s) && s[i+1] == '\\' &&
				s[i+2] == 'u' {
				w, err := strconv.ParseUint(
					s[i+3:i+7], 16, 32)
				if err == nil && w >= 0xDC00 &&
					w <= 0xDFFF {
					i += 6
					continue
				}
			}
			return true
		}
		if v >= 0xDC00 && v <= 0xDFFF {
			return true
		}
	}
	return false
}

// decodeConfigString decodes one present config string
// value, refusing a lone surrogate escape and control
// characters.
func decodeConfigString(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil ||
		rawStringHasLoneSurrogate(raw) ||
		!cleanConfigString(s) {
		return "", false
	}
	return s, true
}

// parseSocksListen validates a SOCKS listen address as
// host:port with a plain decimal port. A service name, a
// signed or padded port, an empty host, or an unbracketed
// host carrying a colon is a config error, not an address
// to launder through the resolver.
func parseSocksListen(s string) (string, int, error) {
	if !cleanConfigString(s) {
		return "", 0, errors.New("socks_listen must be host:port")
	}
	host, portText, ok := strings.Cut(s, ":")
	// Cut splits at the first colon; the port is taken
	// from the last colon so a bracketed IPv6 host keeps
	// its colons.
	if i := strings.LastIndex(s, ":"); i >= 0 {
		host, portText, ok = s[:i], s[i+1:], true
	}
	if !ok || host == "" || utf8.RuneCountInString(host) > 255 {
		return "", 0, errors.New("socks_listen must be host:port")
	}
	for _, r := range host {
		if unicode.IsSpace(r) {
			return "", 0,
				errors.New("socks_listen must be host:port")
		}
	}
	if strings.HasPrefix(host, "[") ||
		strings.HasSuffix(host, "]") {
		if !strings.HasPrefix(host, "[") ||
			!strings.HasSuffix(host, "]") || len(host) <= 2 {
			return "", 0,
				errors.New("socks_listen must be host:port")
		}
		inner := host[1 : len(host)-1]
		ip := net.ParseIP(inner)
		if ip == nil || !strings.Contains(inner, ":") {
			return "", 0,
				errors.New("socks_listen must be host:port")
		}
		host = inner
	} else if strings.ContainsAny(host, "[]:") {
		return "", 0, errors.New("socks_listen must be host:port")
	}
	port, err := parseDecimalInt(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0,
			errors.New("socks_listen port must be 1..65535")
	}
	return host, port, nil
}

// isLoopbackHost reports whether a socks_listen host is
// a loopback address as spelled: a loopback IP literal,
// or "localhost" in any case resolving only to loopback
// addresses. Any other hostname is not loopback, however
// it resolves, because the answer can change between
// this check and the bind.
func isLoopbackHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if !strings.EqualFold(host, "localhost") {
		return false
	}
	addrs, err := net.LookupIP(host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, addr := range addrs {
		if !addr.IsLoopback() {
			return false
		}
	}
	return true
}

// parseDecimalInt reads an integer written as plain
// decimal digits, with no sign, padding or underscores.
func parseDecimalInt(s string) (int, error) {
	if s == "" || len(s) > 10 {
		return 0, errors.New("not a plain decimal integer")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("not a plain decimal integer")
		}
	}
	return strconv.Atoi(s)
}

// parsePlainDecimalFloat reads a number in the exact
// JSON number spelling the server accepts for the same
// shared variable: no leading plus, leading zeros,
// surrounding space, bare fraction point, underscores,
// hexadecimal form, or nan/inf spellings.
func parsePlainDecimalFloat(s string) (float64, error) {
	if len(s) == 0 || !exactNumberSpelling(s, true) {
		return 0, errors.New("not a plain decimal number")
	}
	return strconv.ParseFloat(s, 64)
}

// exactNumberSpelling reports whether s is a JSON
// number literal: an optional minus, an integer part
// with no leading zeros, and, when fraction is set, an
// optional fraction and exponent.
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

// serverUnset reports whether a server value is an
// unset placeholder, including the dummy config's
// documentation-range address: it is never a routable
// server, so a real PSK from the environment must not
// turn the dummy config into a target.
func serverUnset(s string) bool {
	return s == "" || s == "YOUR_SERVER_IP" ||
		s == "REPLACE_ME" || s == "203.0.113.10"
}

// serverIPPlaceholder reports whether a server_ip value
// is the dummy config's documentation-range placeholder
// address, in either its plain or IPv4-mapped spelling.
// Copied into server_ip it is still a placeholder, not a
// dial target: it must not complete a placeholder server
// or override a real one. Other documentation-range
// addresses are ordinary IP literals here; only the
// placeholder the dummy and the example carry is unset.
func serverIPPlaceholder(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil &&
		ip.Equal(net.ParseIP("203.0.113.10"))
}

// configMissingParts reports which of the effective
// server and PSK are still unset placeholders, so the
// first-run message can name the one the user has not
// filled in yet instead of claiming both are missing
// after one was edited. A placeholder server with a
// real server_ip is complete: the dial target is the
// server_ip, and the placeholder name is never used.
// pskPlaceholder reports whether a PSK value is one
// of the exact unset placeholder spellings the dummy
// and example configs carry. A prefix match would
// also exempt a value that merely starts with the
// placeholder text, hiding a malformed key behind
// the first-run message instead of refusing it.
func pskPlaceholder(s string) bool {
	switch s {
	case "REPLACE_WITH_64_HEX_CHARS",
		"REPLACE_WITH_64_HEX_CHARS_FROM_SERVER":
		return true
	}
	return false
}

func configMissingParts(server, serverIP, psk string) (bool, bool) {
	return serverUnset(server) &&
			(serverIP == "" ||
				serverIPPlaceholder(serverIP)),
		strings.TrimSpace(psk) == "" ||
			pskPlaceholder(psk)
}

func configMissing(server, serverIP, psk string) bool {
	serverMissing, pskMissing :=
		configMissingParts(server, serverIP, psk)
	return serverMissing || pskMissing
}

// validServerValue reports whether a server value is a
// usable host or an unset placeholder. The value is a
// bare host in one canonical spelling: an IP literal
// (an IPv6 literal may carry a zone), or a DNS name of
// letter-digit-hyphen labels with at most one trailing
// root dot. Bracketed, host:port, URL, userinfo and
// path spellings are invalid, as are the numeric forms
// some resolvers read as an IPv4 address (a single
// number, fewer than four parts, hex or leading-zero
// parts): carrying an ambiguous spelling into the dial
// address or the ticket key would name a different
// endpoint than the one written. A non-ASCII name is
// written in punycode. An invalid value is invalid even
// when an override masks it.
func validServerValue(s string) bool {
	if serverUnset(s) {
		return true
	}
	if !cleanConfigString(s) || len(s) == 0 ||
		len(s) > 254 {
		return false
	}
	host := s
	if i := strings.LastIndex(host, "%"); i >= 0 {
		// A zone suffix is valid only on an IPv6
		// literal, and names an interface in plain
		// characters.
		zone := host[i+1:]
		ip := net.ParseIP(host[:i])
		if ip == nil || ip.To4() != nil || zone == "" {
			return false
		}
		for j := 0; j < len(zone); j++ {
			c := zone[j]
			if c != '-' && c != '_' && c != '.' &&
				(c < 'a' || c > 'z') &&
				(c < 'A' || c > 'Z') &&
				(c < '0' || c > '9') {
				return false
			}
		}
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	allNumeric := true
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		numeric := true
		if len(label) > 2 && label[0] == '0' &&
			(label[1] == 'x' || label[1] == 'X') {
			// A hex part is a numeric address part
			// to resolvers that read one.
			hex := true
			for i := 2; i < len(label); i++ {
				c := label[i]
				if (c < '0' || c > '9') &&
					(c < 'a' || c > 'f') &&
					(c < 'A' || c > 'F') {
					hex = false
					break
				}
			}
			if hex {
				continue
			}
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= '0' && c <= '9':
			case c == '-' ||
				(c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z'):
				numeric = false
			default:
				return false
			}
		}
		if !numeric {
			allNumeric = false
		}
	}
	// A name of numeric labels only is an address
	// spelling, not a DNS name: the canonical dotted
	// quad was accepted above, and every other numeric
	// form is ambiguous between resolvers.
	return !allNumeric
}

// validPSKValue reports whether a PSK value is 64 hex
// characters or an unset placeholder. The all-zero key
// is refused: it is a publicly known value, never a
// generated secret, so accepting it would run the
// session under a key anyone can reproduce.
func validPSKValue(s string) bool {
	text := strings.TrimSpace(s)
	if text == "" || pskPlaceholder(s) {
		return true
	}
	if pskPlaceholder(text) {
		// A padded placeholder is not the exact
		// unset spelling: it is a malformed value,
		// not the first-run placeholder.
		return false
	}
	if len(text) != 64 {
		return false
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		return false
	}
	for _, b := range raw {
		if b != 0 {
			return true
		}
	}
	return false
}

// normalizeConfigValue validates one present config value
// against the same domain the loader accepts, without any
// environment override, and returns the JSON the migrated
// file should carry. A null defaulted key normalizes to
// its default and enum values normalize to canonical
// form; an explicit zero, empty string, or wrong type
// for a key whose default is neither zero nor empty is
// invalid, never silently replaced by a different
// effective value. Any invalid value is an error:
// migration must preserve it untouched rather than
// rewrite it into a different value, and the loader
// refuses it even when an environment override masks it.
func normalizeConfigValue(key string, raw json.RawMessage) (json.RawMessage, error) {
	invalid := func() (json.RawMessage, error) {
		// The value itself is not echoed: it may be a
		// malformed credential field.
		return nil, fmt.Errorf("config key %s has an invalid value",
			safeConfigKeyName(key))
	}
	if string(raw) == "null" {
		if def, ok := configDefaults[key]; ok {
			return json.RawMessage(def), nil
		}
		return invalid()
	}
	switch key {
	case "server", "psk", "socks_user", "socks_pass":
		s, ok := decodeConfigString(raw)
		if !ok {
			return invalid()
		}
		if key == "server" && !validServerValue(s) {
			return invalid()
		}
		if key == "psk" && !validPSKValue(s) {
			return invalid()
		}
		if (key == "socks_user" || key == "socks_pass") &&
			len(s) > 255 {
			// The SOCKS5 username/password subnegotiation
			// carries each credential in a one-byte
			// length field, so a longer credential can
			// never be presented; carrying it forward
			// would leave authentication that no client
			// can pass.
			return invalid()
		}
		return raw, nil
	case "transport", "mux", "udp_cc":
		s, ok := decodeConfigString(raw)
		if !ok {
			return invalid()
		}
		s, _ = normalizeEnumValue(s)
		valid := map[string][]string{
			"transport": {"tcp", "udp", "auto"},
			"mux":       {"on", "off", "auto"},
			"udp_cc":    {"delay", "aimd"},
		}[key]
		for _, v := range valid {
			if s == v {
				return json.RawMessage(strconv.Quote(s)), nil
			}
		}
		return invalid()
	case "socks_listen":
		s, ok := decodeConfigString(raw)
		if !ok {
			return invalid()
		}
		if _, _, err := parseSocksListen(s); err != nil {
			return invalid()
		}
		return raw, nil
	case "server_ip":
		s, ok := decodeConfigString(raw)
		if !ok {
			return invalid()
		}
		if s != "" && (strings.Contains(s, "%") ||
			net.ParseIP(s) == nil ||
			serverIPPlaceholder(s)) {
			return invalid()
		}
		return raw, nil
	case "early_reply", "allow_insecure_bind":
		if string(raw) == "true" || string(raw) == "false" {
			return raw, nil
		}
		return invalid()
	case "port", "mux_trunks", "idle_timeout_sec":
		n, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil {
			return invalid()
		}
		ranges := map[string][2]int64{
			"port":             {1, 65535},
			"mux_trunks":       {1, 8},
			"idle_timeout_sec": {10, 86400},
		}[key]
		if n < ranges[0] || n > ranges[1] {
			return invalid()
		}
		return raw, nil
	case "udp_mbps":
		f, err := strconv.ParseFloat(string(raw), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return invalid()
		}
		if f < 1 || f > 10000 {
			return invalid()
		}
		return raw, nil
	}
	return nil, fmt.Errorf("unknown config key %s",
		safeConfigKeyName(key))
}

// validateConfigFileValues checks every value present
// in the config file against its domain, before any
// environment override is applied. An invalid present
// value is fatal even when an override would mask it for
// this start: the file stays invalid for a later start
// without the override, and migration must never carry
// it forward as a repaired value. Unset placeholders for
// server and psk are the one exception, so a dummy file
// can be bypassed by a complete environment.
func validateConfigFileValues(
	fields map[string]json.RawMessage) error {
	for key, raw := range fields {
		if _, err := normalizeConfigValue(key, raw); err != nil {
			return err
		}
		if key == "psk" && string(raw) != "null" {
			s, _ := decodeConfigString(raw)
			if !validPSKValue(s) {
				return fmt.Errorf(
					"config key %s has an invalid value",
					safeConfigKeyName(key))
			}
		}
	}
	cred := func(key string) string {
		raw, ok := fields[key]
		if !ok || string(raw) == "null" {
			return ""
		}
		s, _ := decodeConfigString(raw)
		return s
	}
	if (cred("socks_user") == "") != (cred("socks_pass") == "") {
		return errors.New(
			"socks_user and socks_pass must be set together")
	}
	return nil
}

// applyConfigDefaults fills cfg fields for defaulted
// keys that are missing or null in the file. A present
// non-null value was already validated as written, so
// no zero or empty form is replaced here.
func applyConfigDefaults(fields map[string]json.RawMessage) {
	unset := func(key string) bool {
		raw, ok := fields[key]
		return !ok || string(raw) == "null"
	}
	if unset("port") {
		cfg.Port = 43117
	}
	if unset("transport") {
		cfg.Transport = "auto"
	}
	if unset("mux") {
		cfg.Mux = "auto"
	}
	if unset("mux_trunks") {
		cfg.MuxTrunks = 4
	}
	if unset("socks_listen") {
		cfg.SocksListen = "127.0.0.1:10867"
	}
	if unset("idle_timeout_sec") {
		cfg.IdleTimeoutSec = 180
	}
	if unset("udp_mbps") {
		cfg.UdpMbps = 400
	}
	if unset("udp_cc") {
		cfg.UdpCC = "delay"
	}
}

// dummyConfigContent is the first-run config both
// clients write: only the keys the user must fill in,
// with the shared mux value both clients read the same
// way. Zero and empty forms of the other defaulted keys
// are never written, since both clients refuse them.
func dummyConfigContent() []byte {
	out, _ := json.MarshalIndent(map[string]any{
		"server":    "203.0.113.10",
		"port":      43117,
		"psk":       "REPLACE_WITH_64_HEX_CHARS_FROM_SERVER",
		"transport": "auto",
		"mux":       "auto",
	}, "", "  ")
	return append(out, '\n')
}

// migrateConfigFile rewrites the config file once, filling every
// missing or null defaulted key with its built-in default.
// Valid values already in the file are carried over
// as their original JSON. A complete file is left untouched,
// and a file that does not parse or carries an invalid value
// is never overwritten. It reports whether the file was
// rewritten.
func migrateConfigFile(path string, data []byte) (bool, error) {
	fields, err := parseConfigFields(data)
	if err != nil {
		return false, err
	}
	changed := false
	for key, raw := range fields {
		normalized, err := normalizeConfigValue(key, raw)
		if err != nil {
			return false, err
		}
		if string(normalized) != string(raw) {
			fields[key] = normalized
			changed = true
		}
	}
	for key, def := range configDefaults {
		if _, ok := fields[key]; !ok {
			fields[key] = json.RawMessage(def)
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	out, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return false, err
	}
	out = append(out, '\n')
	if len(out) > 1<<20 {
		// The rewritten file must stay inside the read
		// bound, or the next start would refuse the
		// config this migration produced.
		return false, errors.New(
			"migrated config would exceed 1 MiB; not rewriting")
	}
	// Rewrite the resolved target so a symlinked config stays a
	// symlink, and refuse when the file changed since it was
	// read so a concurrent edit is never clobbered with stale
	// contents. The identity and contents are rechecked
	// immediately before the rename to narrow the window in
	// which a concurrent edit or a swapped path could be
	// clobbered; a portable atomic compare-and-rename does
	// not exist, so a change inside that final window can
	// still be lost. The rewritten file is never more
	// readable than the original: it contains the PSK, so
	// the temp file is created restricted before any config
	// bytes land in it (owner-only mode, or on Windows with
	// the original owner, group, DACL and mandatory label
	// applied at creation, refusing the rewrite when they
	// cannot be preserved). Creating it restricted matters:
	// a temp file created under the directory ACL and
	// restricted afterwards could already have been opened
	// by a directory grantee, and that handle would keep
	// its access after the restriction.
	target, err := resolveLinkTarget(path)
	if err != nil {
		return false, errors.New("config is not a regular file; not rewriting")
	}
	// The parent identity is captured before the rewrite
	// read and bound through temp creation and publish,
	// so a parent flipped to a link naming another
	// directory at any point after this capture refuses
	// the rewrite instead of publishing into that
	// directory.
	bound, err := captureParentIdentity(target)
	if err != nil {
		return false, errors.New("config is not a regular file; not rewriting")
	}
	// The identity comes from the handle the contents were
	// read from, not a pathname stat a swap could answer
	// for a different file.
	read, err := readRegularFileFull(target, 1<<20, false)
	if err != nil || !bytes.Equal(read.data, data) ||
		!read.info.Mode().IsRegular() {
		return false, errors.New("config changed since it was read; not rewriting")
	}
	before := read.info
	mode := before.Mode().Perm()&0600 | 0400
	tmp, finalize, err := createMigratedTemp(
		target, before, mode, bound)
	if err != nil {
		return false, err
	}
	defer tmp.cleanup()
	tmpInfo, err := tmp.file.Stat()
	if err != nil {
		tmp.deleteCreated()
		_ = tmp.file.Close()
		return false, err
	}
	if _, err := tmp.file.Write(out); err != nil {
		_ = tmp.file.Close()
		return false, err
	}
	if err := tmp.file.Sync(); err != nil {
		_ = tmp.file.Close()
		return false, err
	}
	if finalize != nil {
		if err := finalize(tmp.file); err != nil {
			_ = tmp.file.Close()
			return false, err
		}
	}
	if err := tmp.file.Close(); err != nil {
		return false, err
	}
	cur, err := readRegularFileFull(target, 1<<20, false)
	if err != nil || !bytes.Equal(cur.data, data) ||
		!os.SameFile(before, cur.info) ||
		cur.info.Size() != before.Size() ||
		!cur.info.ModTime().Equal(before.ModTime()) {
		return false, errors.New("config changed since it was read; not rewriting")
	}
	if resolved, err := resolveLinkTarget(path); err != nil ||
		resolved != target {
		return false, errors.New("config changed since it was read; not rewriting")
	}
	if err := replaceMigratedFile(tmp, target,
		tmpInfo, before); err != nil {
		return false, err
	}
	syncParentDir(target)
	return true, nil
}

// configAccessProblem reports the broad-access problem
// with a present config file, if any, and whether it is
// fatal. The check applies to every present config,
// wherever the PSK comes from and even before one is
// set: a replaceable config can redirect a PSK to
// another server or weaken the settings around it, and
// a file the user is about to put a PSK into must not
// already be broadly accessible when they do. A check
// that cannot be made is fatal under strict mode rather
// than a silent pass.
func configAccessProblem(path string, present bool,
	read regularFileRead, strict bool) (string, bool) {
	if !present {
		return "", false
	}
	if read.checkErr != nil {
		return fmt.Sprintf(
			"cannot verify who can access config %s: %v",
			path, read.checkErr), strict
	}
	if read.broad {
		return fmt.Sprintf(
			"config %s is accessible or replaceable "+
				"beyond its owner; restrict it and its "+
				"parent directory to the owner", path), strict
	}
	return "", false
}

// validateSocksCredentials refuses a credential the
// SOCKS5 username/password subnegotiation cannot carry:
// each length is one byte, so a credential over 255
// bytes (padding included, counted in bytes rather than
// characters) can never be presented by a client, and
// accepting it would report authentication on a
// non-loopback bind that nobody can actually pass.
func validateSocksCredentials(user, pass string) error {
	if len(user) > 255 {
		return errors.New(
			"socks_user exceeds 255 bytes, the most " +
				"SOCKS5 authentication can carry")
	}
	if len(pass) > 255 {
		return errors.New(
			"socks_pass exceeds 255 bytes, the most " +
				"SOCKS5 authentication can carry")
	}
	return nil
}

// specterEnvSetButEmpty reports whether an environment
// variable is set to a value that counts as empty for
// its setting. The SOCKS credentials are taken exactly
// as written in the file and in the environment alike,
// so a whitespace-only credential is a set credential
// in both, and only a truly empty value is the
// set-but-empty error. Every other setting keeps the
// whitespace-only spelling as that error, since
// trimming it would silently fall back to the file.
func specterEnvSetButEmpty(name, value string) bool {
	if name == "SPECTER_SOCKS_USER" ||
		name == "SPECTER_SOCKS_PASS" {
		return value == ""
	}
	return strings.TrimSpace(value) == ""
}

// envNameCarriesHexSecret reports whether the suffix
// of an unknown SPECTER_* name carries material no
// setting name carries: a long digit run, a long or
// many-segmented spelling, or hex material as in a
// credential pasted after a setting word or split
// into underscore-separated chunks beside one, where
// the separators would otherwise break the hex run
// into pieces short enough to echo one warning at a
// time. Such a name is not echoed into the warning;
// a plain misspelling of a setting word still is.
func envNameCarriesHexSecret(suffix string) bool {
	if len(suffix) > 24 {
		return true
	}
	segments := 0
	inSegment := false
	digits := 0
	for i := 0; i < len(suffix); i++ {
		if suffix[i] == '_' {
			inSegment = false
			digits = 0
			continue
		}
		if !inSegment {
			segments++
			inSegment = true
		}
		if '0' <= suffix[i] && suffix[i] <= '9' {
			digits++
			if digits >= 3 {
				return true
			}
		} else {
			digits = 0
		}
	}
	if segments > 3 {
		return true
	}
	stripped := strings.ReplaceAll(suffix, "_", "")
	run := 0
	hexOnly := len(stripped) > 0
	for i := 0; i < len(stripped); i++ {
		c := stripped[i]
		if ('0' <= c && c <= '9') ||
			('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F') {
			run++
			if run >= 8 {
				return true
			}
			continue
		}
		hexOnly = false
		run = 0
	}
	return hexOnly && len(stripped) >= 6
}

// unknownSpecterEnv names SPECTER_* variables no
// component reads, so a misspelled setting is visible
// instead of silently falling back to defaults. Names
// only: values may be credentials. Server variables are
// known because both may share one environment. A name
// carrying characters no setting name carries is not
// echoed, so a crafted environment cannot inject log
// lines through it. A name carrying hex material is a
// credential pasted where a name belongs and is not
// echoed either. Environment names are
// case-insensitive on Windows, where a case variant of
// a known name is honored by lookup, so it is known
// there and must not be warned about as ignored.
func unknownSpecterEnv(environ []string) []string {
	return unknownSpecterEnvFor(environ,
		runtime.GOOS == "windows")
}

func unknownSpecterEnvFor(environ []string,
	foldCase bool) []string {
	knownNames := []string{
		"SPECTER_SERVER", "SPECTER_PORT", "SPECTER_PSK",
		"SPECTER_PSK_FILE", "SPECTER_LISTEN",
		"SPECTER_TRANSPORT", "SPECTER_MUX",
		"SPECTER_BLOCK_PRIVATE", "SPECTER_LOG",
		"SPECTER_STATS_SEC", "SPECTER_UDP_CC",
		"SPECTER_UDP_MBPS", "SPECTER_UDP_GLOBAL_MBPS",
		"SPECTER_SOCKS_LISTEN", "SPECTER_SOCKS_USER",
		"SPECTER_SOCKS_PASS", "SPECTER_STRICT_CONFIG",
	}
	known := map[string]bool{}
	for _, name := range knownNames {
		known[name] = true
	}
	isKnown := func(name string) bool {
		if known[name] {
			return true
		}
		if foldCase {
			for _, k := range knownNames {
				if strings.EqualFold(name, k) {
					return true
				}
			}
		}
		return false
	}
	var unknown []string
	seen := map[string]bool{}
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		prefix := strings.HasPrefix(name, "SPECTER_")
		if foldCase && len(name) >= len("SPECTER_") {
			prefix = strings.EqualFold(
				name[:len("SPECTER_")], "SPECTER_")
		}
		if !prefix || isKnown(name) || seen[name] {
			continue
		}
		// The name is written to the log verbatim, so
		// only plain variable-name characters may
		// pass, and the list is deduplicated and
		// capped so a flooded environment cannot
		// bury startup output.
		plain := len(name) > len("SPECTER_") &&
			len(name) <= 128
		for i := 0; plain && i < len(name); i++ {
			c := name[i]
			plain = c == '_' ||
				('A' <= c && c <= 'Z') ||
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

func loadConfig() {
	for _, name := range unknownSpecterEnv(os.Environ()) {
		warnConfigf(
			"warning: unknown environment variable %s ignored",
			name)
	}
	// SPECTER_STRICT_CONFIG is a security knob: anything
	// other than 0 or 1 is fatal instead of silently
	// disabling strict mode.
	if v, ok := os.LookupEnv("SPECTER_STRICT_CONFIG"); ok &&
		v != "0" && v != "1" {
		log.Fatal("SPECTER_STRICT_CONFIG must be 0 or 1")
	}
	// An environment variable set to an empty value is an
	// error, never a silent fallback to the config file.
	for _, name := range []string{
		"SPECTER_SERVER", "SPECTER_PORT", "SPECTER_PSK",
		"SPECTER_TRANSPORT", "SPECTER_MUX", "SPECTER_SOCKS_LISTEN",
		"SPECTER_SOCKS_USER", "SPECTER_SOCKS_PASS",
		"SPECTER_UDP_MBPS", "SPECTER_UDP_CC", "SPECTER_LOG",
		"SPECTER_STRICT_CONFIG",
	} {
		if v, ok := os.LookupEnv(name); ok &&
			specterEnvSetButEmpty(name, v) {
			log.Fatalf("%s is set but empty", name)
		}
	}
	cfg = Config{}
	var explicitPath bool
	cfgPath, explicitPath = configFilePath()
	// The config path is never quoted: it may be a
	// credential pasted where a path belongs, and the
	// errors below embed it.
	fatalConfig := func(err error) {
		log.Fatalf("config file: %s",
			scrubSecrets(err.Error(), cfgPath))
	}
	// Presence first, then read through the regular-file
	// opener, both walking every component: following the
	// path with a plain stat or open could connect to a
	// pipe or block on a device a link was swapped to, and
	// a dangling link is a present but unreadable config,
	// never a missing one to replace with a dummy.
	var data []byte
	var err error
	var configRead regularFileRead
	configPresent, serr := pathPresent(cfgPath)
	if serr != nil {
		fatalConfig(serr)
	}
	if configPresent {
		// The broad-access verdict is established from
		// the same handle the bytes are read from, with
		// the parent directories held during the walk,
		// so a swapped path cannot substitute a
		// different file for the check.
		configRead, err = readRegularFileFull(cfgPath, 1<<20, true)
		data = configRead.data
		if err != nil {
			fatalConfig(err)
		}
	} else if explicitPath {
		// A named config file must exist: silently
		// running on environment values, or planting a
		// dummy at a mistyped path, would hide the
		// mistake. Only the default path may be absent.
		log.Fatal("config file not found")
	} else {
		err = os.ErrNotExist
	}
	var configData []byte
	if err == nil {
		configData = data
		// Shape errors are fatal at load, not only refused
		// by migration: duplicate keys are ambiguous about
		// which value was meant, a non-object document is
		// not a config, and trailing data must not be
		// silently carried or dropped by a later rewrite.
		if !utf8.Valid(data) {
			log.Fatal("config file: not valid UTF-8")
		}
		fields, err := parseConfigFields(data)
		if err != nil {
			fatalConfig(err)
		}
		// Every present value is validated as written,
		// before environment overrides: an invalid value
		// masked by an override is fatal now, not on a
		// later start without it.
		if err := validateConfigFileValues(fields); err != nil {
			fatalConfig(err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			fatalConfig(err)
		}
		if _, err := dec.Token(); err != io.EOF {
			log.Fatal("config file: trailing data after JSON object")
		}
		applyConfigDefaults(fields)
		// The check runs on every platform: mode and
		// owner on Unix, owner and DACL on Windows,
		// including write, delete, WRITE_DAC and
		// WRITE_OWNER grants and every traversed parent
		// directory. It applies to every present
		// config, wherever the PSK comes from.
		strict := os.Getenv("SPECTER_STRICT_CONFIG") == "1"
		if msg, fatal := configAccessProblem(cfgPath,
			configPresent, configRead,
			strict); msg != "" {
			msg = scrubSecrets(msg, cfgPath)
			if fatal {
				log.Fatal(msg)
			}
			warnConfigf("warning: %s", msg)
		}
	} else if !os.IsNotExist(err) {
		fatalConfig(err)
	}
	if configData == nil {
		applyConfigDefaults(nil)
	}
	if v := os.Getenv("SPECTER_SERVER"); v != "" {
		cfg.Server = v
	}
	if v := os.Getenv("SPECTER_PORT"); v != "" {
		if !cleanConfigString(v) ||
			!exactNumberSpelling(v, false) {
			log.Fatal("SPECTER_PORT: not a plain decimal integer")
		}
		n, err := parseDecimalInt(v)
		if err != nil {
			log.Fatalf("SPECTER_PORT: %v", err)
		}
		cfg.Port = n
	}
	if v := os.Getenv("SPECTER_PSK"); v != "" {
		cfg.Psk = v
	}
	if v := os.Getenv("SPECTER_TRANSPORT"); v != "" {
		cfg.Transport = v
	}
	if v := os.Getenv("SPECTER_MUX"); v != "" {
		cfg.Mux = v
	}
	if v := os.Getenv("SPECTER_SOCKS_LISTEN"); v != "" {
		cfg.SocksListen = v
	}
	if v := os.Getenv("SPECTER_SOCKS_USER"); v != "" {
		cfg.SocksUser = v
	}
	if v := os.Getenv("SPECTER_SOCKS_PASS"); v != "" {
		cfg.SocksPass = v
	}
	if v := os.Getenv("SPECTER_UDP_MBPS"); v != "" {
		if !cleanConfigString(v) {
			log.Fatal("SPECTER_UDP_MBPS must be a number 1..10000 (Mbit/s)")
		}
		f, err := parsePlainDecimalFloat(v)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) ||
			f < 1 || f > 10000 {
			log.Fatal("SPECTER_UDP_MBPS must be a number 1..10000 (Mbit/s)")
		}
		cfg.UdpMbps = f
	}
	if !validServerValue(cfg.Server) {
		log.Fatal("config server is not a valid host")
	}
	if !cleanConfigString(cfg.Psk) {
		log.Fatal("config psk contains invalid characters")
	}
	var enumClean bool
	cfg.Transport, enumClean = normalizeEnumValue(cfg.Transport)
	if !enumClean ||
		(cfg.Transport != "tcp" && cfg.Transport != "udp" && cfg.Transport != "auto") {
		log.Fatal(`transport must be "tcp", "udp" or "auto"`)
	}
	cfg.Mux, enumClean = normalizeEnumValue(cfg.Mux)
	if !enumClean {
		log.Fatal(`mux must be "on", "off" or "auto"`)
	}
	if cfg.Mux == "auto" {
		cfg.Mux = "on" // shared-file value; v4 has no network-selected fallback
	}
	if cfg.Mux != "on" && cfg.Mux != "off" {
		log.Fatal(`mux must be "on", "off" or "auto"`)
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		log.Fatal("port must be 1..65535")
	}
	if cfg.MuxTrunks < 1 || cfg.MuxTrunks > 8 {
		log.Fatal("mux_trunks must be 1..8")
	}
	if _, _, err := parseSocksListen(cfg.SocksListen); err != nil {
		log.Fatalf("socks_listen: %v", err)
	}
	if cfg.IdleTimeoutSec < 10 || cfg.IdleTimeoutSec > 86400 {
		log.Fatal("idle_timeout_sec must be 10..86400")
	}
	if math.IsNaN(cfg.UdpMbps) || math.IsInf(cfg.UdpMbps, 0) ||
		cfg.UdpMbps < 1 || cfg.UdpMbps > 10000 {
		log.Fatal("udp_mbps must be 1..10000 (true Mbit/s ceiling)")
	}
	cfg.UdpCC, enumClean = normalizeEnumValue(cfg.UdpCC)
	if v := os.Getenv("SPECTER_UDP_CC"); v != "" {
		cfg.UdpCC, enumClean = normalizeEnumValue(v)
	}
	if !enumClean || (cfg.UdpCC != "delay" && cfg.UdpCC != "aimd") {
		log.Fatal("udp_cc / SPECTER_UDP_CC must be delay|aimd")
	}
	udpCCDelayCached.Store(cfg.UdpCC == "delay")
	if cfg.SocksPass != "" && cfg.SocksUser == "" {
		log.Fatal("socks_pass set without socks_user: authentication would be off")
	}
	if cfg.SocksUser != "" && cfg.SocksPass == "" {
		log.Fatal("socks_user set with empty socks_pass")
	}
	if !cleanConfigString(cfg.SocksUser) ||
		!cleanConfigString(cfg.SocksPass) {
		log.Fatal("socks credentials contain invalid characters")
	}
	if err := validateSocksCredentials(
		cfg.SocksUser, cfg.SocksPass); err != nil {
		log.Fatal(err)
	}
	if cfg.ServerIP != "" &&
		(strings.Contains(cfg.ServerIP, "%") ||
			net.ParseIP(cfg.ServerIP) == nil) {
		log.Fatal("server_ip must be an IP literal")
	}
	if serverIPPlaceholder(cfg.ServerIP) {
		log.Fatal("server_ip is the placeholder address 203.0.113.10; fill in the real server address")
	}
	serverMissing, pskMissing := configMissingParts(
		cfg.Server, cfg.ServerIP, cfg.Psk)
	if serverMissing || pskMissing {
		wrote := false
		var dummyErr error
		if !configPresent {
			// Created owner-only at creation, never
			// under a broad directory ACL or mode: the
			// user is about to put a PSK into it.
			wrote, dummyErr = createDummyConfig(cfgPath,
				dummyConfigContent())
		}
		var msg string
		switch {
		case wrote && dummyErr == nil:
			msg = "I wrote a dummy config.json next to the app — fill in server/port/psk and run me again."
		case wrote:
			msg = fmt.Sprintf("I wrote a dummy config.json next to the app, but could not restrict it to your account (%s) — restrict it before putting a PSK in it, then fill in server/port/psk and run me again.", scrubSecrets(dummyErr.Error(), cfgPath))
		case dummyErr != nil:
			msg = fmt.Sprintf("No server/key set, and I could not write a dummy config.json (%s) — create one with server/port/psk and run me again.", scrubSecrets(dummyErr.Error(), cfgPath))
		case serverMissing && pskMissing:
			msg = "No server/key set — fill in server/port/psk in config.json and run me again."
		case serverMissing:
			msg = "No server set — fill in server (and port if needed) in config.json and run me again."
		default:
			msg = "No key set — fill in psk in config.json and run me again."
		}
		notifyUser("Specter", msg)
		log.Fatal(msg)
	}
	b, err := hex.DecodeString(strings.TrimSpace(cfg.Psk))
	if err != nil || len(b) != 32 || !validPSKValue(cfg.Psk) {
		log.Fatal("psk must be 64 hex chars and not all zero")
	}
	psk = b
	if net.ParseIP(cfg.Server) == nil && cfg.ServerIP == "" {
		// The value is not quoted: a credential
		// pasted into the server field is a
		// hostname-shaped string and must not
		// reach the log through this warning.
		warnConfigf("server is a hostname: it resolves via the local resolver (leak/poison risk); prefer an IP literal or set server_ip")
	}
	// The config parsed and validated; fill in any missing keys
	// on disk so the file shows the full effective configuration.
	if configData != nil {
		if migrated, err := migrateConfigFile(cfgPath, configData); err != nil {
			warnConfigf("warning: could not update config file with missing keys: %s",
				scrubSecrets(err.Error(), cfgPath))
		} else if migrated {
			logf(logInfo, "config file updated: missing keys filled with defaults")
		}
	}
}

func serverDialAddr() string {
	host := cfg.Server
	if cfg.ServerIP != "" {
		host = cfg.ServerIP
	}
	return net.JoinHostPort(host, strconv.Itoa(cfg.Port))
}

func idleTimeout() time.Duration { return time.Duration(cfg.IdleTimeoutSec) * time.Second }

// Ticket cache: memory plus a 0600 file next to the config, keyed by
// server, transport, and mode (tickets are MAC'd over the mode, so a
// ticket issued for one mode never verifies for another).
//
// ticketMu guards only the memory map and the dirty flag; it is
// never held across file IO. Opening the cache file can block if
// the path is swapped for a named pipe between the type check
// and the open, and that must not stall every handshake behind
// the lock: memory hits stay available, and at most the one
// goroutine doing the IO waits. File persistence is serialized
// separately by ticketFileMu, taken with TryLock so a blocked
// or busy persister never blocks a save either; the dirty flag
// makes the active persister pick up tickets saved while it
// was writing.
var ticketMu sync.Mutex
var ticketMem = map[string][]byte{}

// ticketDeleted holds eviction tombstones: keys whose
// ticket an authenticated reply refused to renew, mapped
// to the time the tombstone expires. The tombstone keeps
// the merge from resurrecting the evicted ticket from
// the cache file and keeps loadTicket from presenting it
// again; a fresh ticket for the key clears it. It
// expires once the evicted ticket could no longer be
// fresh (issued at most five seconds in the future,
// fresh for 120 seconds, both judged in whole seconds,
// so the last fresh instant can fall just under 126
// seconds after the eviction), so a tombstone whose persist
// keeps failing does not retry forever, and a fresh
// ticket another process saved for the key after the
// eviction is not blocked or merged away indefinitely.
var ticketDeleted = map[string]time.Time{}

// ticketDeletedBound is the issued-at bound of each
// tombstone: the merge deletes a stored entry for the
// key only when its issued-at is at or before the
// bound, so a fresher ticket another process saved
// after the eviction survives the merge instead of
// being deleted by a tombstone that predates it. The
// bound is the evicted ticket's issued-at when this
// process held it, and the latest issued-at a ticket
// fresh at the eviction could carry otherwise.
var ticketDeletedBound = map[string]int64{}

// ticketDeletedHashes is the identity set of each
// tombstone: hashes of the exact tickets evicted for
// the key. Issued-at alone cannot tell two distinct
// tickets minted in the same second apart (a ticket
// bound to a changed client address differs only in
// its MAC), and a bound-only tombstone deleted the
// distinct ticket a concurrent hello had just cached,
// blocked it from loading, and let a delayed save
// overwrite it. With identities recorded, the
// tombstone blocks only the tickets actually evicted;
// the issued-at bound remains the fallback for a
// tombstone recorded with no identity, and the point
// past which a fresh mint clears the tombstone.
var ticketDeletedHashes = map[string]map[[32]byte]struct{}{}

// ticketTombstoneInfo is one tombstone as the persist
// merge consumes it: the issued-at bound and the
// evicted identities, when recorded.
type ticketTombstoneInfo struct {
	bound  int64
	hashes map[[32]byte]struct{}
}

// ticketIdentityHash is one ticket's identity for
// eviction and ordering: the hash of its exact bytes.
func ticketIdentityHash(t []byte) [32]byte {
	return sha256.Sum256(t)
}

// ticketOrderCompare orders two tickets by issued-at,
// then by identity hash. Two distinct tickets minted
// in the same second have no recoverable mint order,
// and ordering them by identity makes concurrent saves
// and merges converge on the same one instead of the
// last writer winning by arrival.
func ticketOrderCompare(a, b []byte) int {
	if ia, ib := ticketIssuedAt(a), ticketIssuedAt(b); ia != ib {
		if ia < ib {
			return -1
		}
		return 1
	}
	ha, hb := ticketIdentityHash(a), ticketIdentityHash(b)
	return bytes.Compare(ha[:], hb[:])
}

// ticketTombstoneEvicts reports whether a tombstone
// removes this exact ticket from the merged cache.
// With identities recorded only an evicted ticket is
// removed; a distinct ticket, even one minted in the
// same second, survives. A bound-only tombstone
// removes entries issued at or before its bound, and
// a stored entry issued after the bound is a fresher
// ticket another process saved after the eviction.
func ticketTombstoneEvicts(info ticketTombstoneInfo,
	t []byte) bool {
	if len(info.hashes) > 0 {
		if _, boundOnly := info.hashes[[32]byte{}]; !boundOnly {
			_, evicted := info.hashes[ticketIdentityHash(t)]
			return evicted
		}
	}
	return ticketIssuedAt(t) <= info.bound
}

// mergeTicketCacheEntries merges a memory snapshot and
// the live tombstones into the stored cache entries.
// A stored entry ordering after the snapshot's ticket
// is the fresher one, saved by another process since,
// and is kept instead of overwritten by the older
// ticket this process holds; distinct tickets minted
// in the same second order by identity, so two
// processes merging the same pair keep the same one.
// An entry a tombstone evicts never wins that ordering
// and never survives it either: a stored evicted
// ticket ordering after a distinct same-second
// snapshot ticket must not displace it and then be
// deleted itself, leaving neither in the file, and an
// evicted snapshot ticket must not displace a distinct
// stored one the same way.
func mergeTicketCacheEntries(m map[string]string,
	snapshot map[string][]byte,
	deleted map[string]ticketTombstoneInfo) {
	for k, v := range snapshot {
		info, tombstoned := deleted[k]
		if tombstoned && ticketTombstoneEvicts(info, v) {
			continue
		}
		if stored, ok := decodeTicketEntry(m[k]); ok &&
			!(tombstoned &&
				ticketTombstoneEvicts(info, stored)) &&
			ticketOrderCompare(stored, v) > 0 {
			continue
		}
		m[k] = base64.StdEncoding.EncodeToString(v)
	}
	for k, info := range deleted {
		if stored, ok := decodeTicketEntry(m[k]); ok &&
			!ticketTombstoneEvicts(info, stored) {
			continue
		}
		delete(m, k)
	}
}

// ticketTombstoneTTL outlives the evicted ticket's
// whole freshness window at its boundary: a ticket
// issued five whole seconds in the future stays fresh
// while now-issued is at most 120 whole seconds, which
// can end just under 126 seconds after the eviction
// instant, so a 125-second tombstone could be pruned
// while the evicted ticket was still presentable.
const ticketTombstoneTTL = 126 * time.Second

// ticketIssuedAt is a ticket's issued-at field, in
// seconds since the Unix epoch.
func ticketIssuedAt(t []byte) int64 {
	if len(t) < 4 {
		return 0
	}
	return int64(binary.BigEndian.Uint32(t[0:4]))
}

// pruneTicketTombstonesLocked drops expired tombstones
// and their issued-at bounds. Caller holds ticketMu.
func pruneTicketTombstonesLocked(now time.Time) {
	for k, until := range ticketDeleted {
		if !now.Before(until) {
			delete(ticketDeleted, k)
			delete(ticketDeletedBound, k)
			delete(ticketDeletedHashes, k)
		}
	}
	for k := range ticketDeletedBound {
		if _, ok := ticketDeleted[k]; !ok {
			delete(ticketDeletedBound, k)
		}
	}
	for k := range ticketDeletedHashes {
		if _, ok := ticketDeleted[k]; !ok {
			delete(ticketDeletedHashes, k)
		}
	}
}

// clearTicketTombstoneLocked drops one tombstone and
// its bound and identities. Caller holds ticketMu.
func clearTicketTombstoneLocked(key string) {
	delete(ticketDeleted, key)
	delete(ticketDeletedBound, key)
	delete(ticketDeletedHashes, key)
}

// recordTicketTombstoneLocked records an eviction:
// the bound only ever moves forward, identities
// accumulate (bounded; past the bound the tombstone
// falls back to bound-only blocking rather than
// growing without limit), and the expiry extends to
// cover the latest eviction. A nil identity records a
// bound-only tombstone. Caller holds ticketMu.
func recordTicketTombstoneLocked(key string,
	bound int64, identity []byte, now time.Time) {
	if until := now.Add(ticketTombstoneTTL); until.After(
		ticketDeleted[key]) {
		ticketDeleted[key] = until
	}
	if bound > ticketDeletedBound[key] {
		ticketDeletedBound[key] = bound
	}
	if identity == nil {
		// Bound-only marker: deleting the set let a
		// later identity record revive identity mode
		// with only itself recorded, resurrecting
		// distinct tickets at or under the bound.
		ticketDeletedHashes[key] = map[[32]byte]struct{}{
			{}: {},
		}
		return
	}
	hashes := ticketDeletedHashes[key]
	if _, boundOnly := hashes[[32]byte{}]; boundOnly {
		return
	}
	if hashes == nil {
		hashes = map[[32]byte]struct{}{}
		ticketDeletedHashes[key] = hashes
	}
	if len(hashes) >= 64 {
		// Past the identity bound the tombstone
		// blocks by issued-at alone: bounded memory
		// over same-second distinction, at a rate
		// of evictions no handshake flow reaches
		// inside one tombstone window. The zero
		// hash marks that fallback so a later
		// eviction cannot revive identity mode
		// with only its own identity recorded.
		ticketDeletedHashes[key] = map[[32]byte]struct{}{
			{}: {},
		}
		return
	}
	hashes[ticketIdentityHash(identity)] = struct{}{}
}

var ticketDirty bool
var ticketRetryScheduled bool

// ticketPrunePending records that a persist pruned
// expired entries or tombstones from memory but the
// write that would prune them from the cache file has
// not succeeded yet. Without it, the retry after a
// failed write snapshots an already-pruned memory,
// finds nothing to write, and clears the dirty flag
// with the expired residue still on disk. It clears
// only on a successful write. ticketPruneBackoff paces
// retries whose only remaining work is that prune, so
// a permanent write failure retries at a bounded rate
// instead of spinning on an already-expired deadline.
var ticketPrunePending bool
var ticketPruneBackoff time.Duration

// ticketPersistWarned latches the persistence-failure
// warning for one failure episode, so a permanent
// failure is reported once instead of on every retry
// and a later success can report the recovery.
var ticketPersistWarned bool
var ticketFileMu sync.Mutex

// ticketFresh reports whether a ticket is inside its
// validity window: issued at most 120 seconds ago, not
// dated more than 5 seconds in the future, reserved bytes
// zero, and not the all-zero absent ticket. An expired
// ticket is never presented, saved or merged forward:
// presenting it would hand a bearer token to the network
// for no benefit, since the server will refuse it.
func ticketFresh(t []byte) bool {
	if len(t) != 24 {
		return false
	}
	if t[20] != 0 || t[21] != 0 || t[22] != 0 || t[23] != 0 {
		return false
	}
	zero := true
	for _, b := range t {
		if b != 0 {
			zero = false
			break
		}
	}
	if zero {
		return false
	}
	issued := int64(binary.BigEndian.Uint32(t[0:4]))
	now := time.Now().Unix()
	return issued <= now+5 && now-issued <= 120
}

// canonicalTicketHost returns the host spelling the
// ticket cache key carries. Spellings that name the
// same endpoint share one entry: a DNS name is
// case-insensitive and a trailing root dot names the
// same name, and an IP literal has one canonical text
// form however it was written, including the
// IPv4-mapped form of an IPv4 address. A zone suffix
// stays as written, since it selects the interface the
// address is reached through.
func canonicalTicketHost(host string) string {
	if i := strings.LastIndex(host, "%"); i >= 0 {
		if ip := net.ParseIP(host[:i]); ip != nil {
			return ip.String() + host[i:]
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func ticketKey(transport, mode byte) string {
	// The ticket MAC also covers the PSK fingerprint, so the cache key
	// does too: rotating the PSK must not resurrect a stale ticket.
	// The host is the effective dial target: with server_ip set,
	// the ticket was issued by that address, and keying by the
	// server name alone would present it to a different
	// server_ip under the same name.
	fp := sha256.Sum256(psk)
	host := cfg.Server
	if cfg.ServerIP != "" {
		host = cfg.ServerIP
	}
	return net.JoinHostPort(canonicalTicketHost(host),
		strconv.Itoa(cfg.Port)) +
		"/" + strconv.Itoa(int(transport)) + "/" + strconv.Itoa(int(mode)) +
		"/" + hex.EncodeToString(fp[:8])
}
func ticketFile() string {
	// Split and join without cleaning: a ".." after a
	// link in the config path resolves against the link
	// target during traversal, and a cleaned path would
	// place the cache beside a different directory.
	return lexicalJoin(lexicalParentDir(cfgPath),
		".specter-tickets.json")
}

// parseTicketCache decodes the cache object, refusing a
// non-object document, duplicate keys, non-string values,
// invalid UTF-8 and trailing data. A duplicate key is
// ambiguous about which ticket was meant, so the cache is
// unrecoverable as a whole rather than resolved last-wins,
// the same verdict both clients reach.
func parseTicketCache(data []byte) (map[string]string, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("ticket cache is not valid UTF-8")
	}
	fields, err := parseConfigFields(data)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(fields))
	for key, raw := range fields {
		// A null value is not a ticket string: the
		// decoder would leave the empty string, a
		// spelling no client writes, and the entry
		// would merge forward as if it were one.
		if string(raw) == "null" {
			return nil, errors.New(
				"ticket cache is not a JSON object of ticket strings")
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, errors.New(
				"ticket cache is not a JSON object of ticket strings")
		}
		m[key] = value
	}
	return m, nil
}

// decodeTicketEntry reads one stored ticket in its
// canonical base64 form only. A spelling a lenient decoder
// would accept, such as embedded line breaks or excess
// padding, is not the form either client writes, and
// presenting a ticket read from it would let the two
// clients disagree about the same cache file.
func decodeTicketEntry(value string) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || !ticketFresh(raw) ||
		base64.StdEncoding.EncodeToString(raw) != value {
		return nil, false
	}
	return raw, true
}

// ticketTombstoneBoundLocked is a tombstone's
// issued-at bound, derived from its expiry when none
// was recorded. Caller holds ticketMu.
func ticketTombstoneBoundLocked(key string) int64 {
	bound, ok := ticketDeletedBound[key]
	if !ok {
		// The expiry is the eviction instant plus
		// ticketTombstoneTTL; the latest issued-at
		// fresh at that instant is five whole
		// seconds past it.
		bound = ticketDeleted[key].Unix() -
			int64(ticketTombstoneTTL/time.Second) + 5
	}
	return bound
}

// ticketTombstoneBlocksLocked reports whether a live
// tombstone for key blocks this exact ticket. With
// identities recorded only an evicted ticket is
// blocked, whenever it was issued: a distinct ticket
// minted in the same second was not refused and
// stands. A bound-only tombstone blocks at or before
// its issued-at bound, and past the bound a ticket is
// a fresher mint the tombstone does not cover.
// Caller holds ticketMu.
func ticketTombstoneBlocksLocked(key string,
	t []byte) bool {
	if _, deleted := ticketDeleted[key]; !deleted {
		return false
	}
	if hashes := ticketDeletedHashes[key]; len(hashes) > 0 {
		if _, boundOnly := hashes[[32]byte{}]; !boundOnly {
			_, blocked := hashes[ticketIdentityHash(t)]
			return blocked
		}
	}
	return ticketIssuedAt(t) <=
		ticketTombstoneBoundLocked(key)
}

// scheduleTicketPrune records expired or malformed
// cache residue a load found, in memory or in the
// file, and schedules the write that prunes it. The
// residue is never presented, but leaving it on disk
// until some later save happens to write keeps dead
// bearer tokens in the file for no benefit; the prune
// stays pending until a write succeeds, on the same
// terms as a persist that pruned its own snapshot.
func scheduleTicketPrune() {
	ticketMu.Lock()
	ticketPrunePending = true
	ticketDirty = true
	ticketMu.Unlock()
	scheduleTicketRetry()
}

func loadTicket(transport, mode byte) []byte {
	key := ticketKey(transport, mode)
	ticketMu.Lock()
	pruneTicketTombstonesLocked(time.Now())
	residue := false
	if t, ok := ticketMem[key]; ok {
		if ticketFresh(t) &&
			!ticketTombstoneBlocksLocked(key, t) {
			ticketMu.Unlock()
			return append([]byte(nil), t...)
		}
		residue = !ticketFresh(t)
		clear(t)
		delete(ticketMem, key)
	}
	ticketMu.Unlock()
	if residue {
		scheduleTicketPrune()
	}
	// A cache readable beyond its owner has already exposed
	// its tickets; they are not presented from it. The
	// next save replaces it with a restricted file holding
	// only this process's fresh entries. The parent chain
	// counts as well: a cache in a directory someone else
	// can replace entries in may be a link they planted,
	// and its target is not presented from either.
	read, err := readRegularFileFull(ticketFile(), 64<<10, true)
	if err != nil || read.broad || read.checkErr != nil {
		if err != nil && read.info != nil &&
			read.info.Size() > 64<<10 {
			scheduleTicketPrune()
		}
		if read.broad || read.checkErr != nil {
			// Exposed or unverifiable entries are
			// residue too: schedule the write that
			// drops and replaces them where
			// replacement is allowed, instead of
			// leaving them until a later save.
			scheduleTicketPrune()
		}
		return make([]byte, 24)
	}
	m, err := parseTicketCache(read.data)
	if err != nil {
		scheduleTicketPrune()
		return make([]byte, 24)
	}
	for _, value := range m {
		if _, ok := decodeTicketEntry(value); !ok {
			scheduleTicketPrune()
			break
		}
	}
	raw, ok := decodeTicketEntry(m[key])
	if !ok {
		return make([]byte, 24)
	}
	ticketMu.Lock()
	defer ticketMu.Unlock()
	pruneTicketTombstonesLocked(time.Now())
	if ticketTombstoneBlocksLocked(key, raw) {
		return make([]byte, 24)
	}
	if _, deleted := ticketDeleted[key]; deleted &&
		ticketIssuedAt(raw) >
			ticketTombstoneBoundLocked(key) {
		// Issued past the tombstone's bound: a fresh
		// ticket for the key clears the tombstone. A
		// distinct ticket at or before the bound
		// stands beside it instead: clearing here
		// would let the merge resurrect the evicted
		// ticket from the cache file.
		clearTicketTombstoneLocked(key)
	}
	// A save may have landed while the file was being read;
	// the memory entry is newer than the file snapshot and
	// must not be overwritten with the stale ticket.
	if t, ok := ticketMem[key]; ok && ticketFresh(t) {
		return append([]byte(nil), t...)
	}
	ticketMem[key] = raw
	return append([]byte(nil), raw...)
}

// saveTicket caches a minted ticket unless a fresher
// one is already held or a live tombstone covers it:
// concurrent hellos complete out of order, and a delayed
// reply carrying the older ticket must not overwrite
// the newer ticket another hello saved meanwhile, nor
// resurrect a ticket an authenticated reply refused to
// renew. A ticket issued past the tombstone's bound is
// a fresh mint and clears the tombstone.
func saveTicket(t []byte, transport, mode byte) {
	if !ticketFresh(t) {
		return
	}
	key := ticketKey(transport, mode)
	ticketMu.Lock()
	pruneTicketTombstonesLocked(time.Now())
	if ticketTombstoneBlocksLocked(key, t) {
		ticketMu.Unlock()
		return
	}
	if held, ok := ticketMem[key]; ok &&
		ticketFresh(held) &&
		ticketOrderCompare(held, t) > 0 {
		ticketMu.Unlock()
		return
	}
	ticketMem[key] = append([]byte(nil), t...)
	if _, deleted := ticketDeleted[key]; deleted &&
		ticketIssuedAt(t) >
			ticketTombstoneBoundLocked(key) {
		// A fresh mint past the bound clears the
		// tombstone; a distinct ticket at or before
		// it stands beside the tombstone, which
		// still has an evicted ticket to keep out
		// of the merge.
		clearTicketTombstoneLocked(key)
	}
	ticketDirty = true
	ticketMu.Unlock()
	persistTickets()
}

// forgetTicket evicts the cached ticket for a
// transport/mode. The eviction is persisted as a
// tombstone so the merge cannot resurrect it from the
// cache file.
func forgetTicket(transport, mode byte) {
	forgetTicketPresented(nil, transport, mode)
}

// forgetTicketPresented evicts the ticket one hello
// presented after its authenticated reply carried no
// fresh ticket: the reply proves that ticket earned no
// renewal, so keeping it would replay a bearer token
// the server has already seen. Only the presented
// ticket is evicted, by exact identity: a distinct
// ticket another hello saved while this one was in
// flight is not the ticket that was refused, even one
// minted in the same second, and a hello that
// presented no ticket proves nothing about a ticket
// cached since. The tombstone records the presented
// ticket's identity and issued-at bound, so the merge
// still removes that ticket from the cache file
// without touching a distinct one. A nil presented
// ticket evicts whatever is held, for callers with no
// hello identity to guard on.
func forgetTicketPresented(presented []byte,
	transport, mode byte) {
	key := ticketKey(transport, mode)
	ticketMu.Lock()
	now := time.Now()
	pruneTicketTombstonesLocked(now)
	if presented != nil {
		if !ticketFresh(presented) &&
			bytes.Equal(presented, make([]byte, 24)) {
			// A cold hello presented no ticket; its
			// reply refuses nothing that is cached.
			ticketMu.Unlock()
			return
		}
		if t, ok := ticketMem[key]; ok &&
			bytes.Equal(t, presented) {
			clear(t)
			delete(ticketMem, key)
		}
		recordTicketTombstoneLocked(key,
			ticketIssuedAt(presented), presented, now)
		ticketDirty = true
		ticketMu.Unlock()
		persistTickets()
		return
	}
	bound := now.Unix() + 5
	var identity []byte
	if t, ok := ticketMem[key]; ok {
		bound = ticketIssuedAt(t)
		identity = append([]byte(nil), t...)
		clear(t)
		delete(ticketMem, key)
	}
	recordTicketTombstoneLocked(key, bound, identity, now)
	ticketDirty = true
	ticketMu.Unlock()
	persistTickets()
}

// ticketWorkDeadlineLocked is the last moment the
// dirty work can still change the cache file: the
// latest expiry among the fresh tickets held and the
// live tombstones. Past it, a retry can only prune,
// so retries are scheduled against this deadline
// instead of a fixed interval that could land after
// the tickets they were meant to persist expired.
// Caller holds ticketMu.
func ticketWorkDeadlineLocked(now time.Time) time.Time {
	deadline := now
	for _, t := range ticketMem {
		if ticketFresh(t) {
			until := time.Unix(ticketIssuedAt(t)+120, 0)
			if until.After(deadline) {
				deadline = until
			}
		}
	}
	for _, until := range ticketDeleted {
		if until.After(deadline) {
			deadline = until
		}
	}
	return deadline
}

// ticketRetryDelay is how long a failed persist waits
// before its background retry: the usual interval,
// shortened so the retry lands by the work deadline
// while the tickets are still fresh, and never
// negative once only the final prune remains.
func ticketRetryDelay(now, deadline time.Time) time.Duration {
	delay := 2 * time.Second
	if until := deadline.Sub(now); until < delay {
		delay = until
	}
	if delay < 0 {
		return 0
	}
	return delay
}

// ticketPersistBudget bounds one persistTickets call:
// saves arriving during a write are picked up by the
// same persister, but a steady stream of saves must
// not keep the calling goroutine persisting without
// limit. Past the budget the dirty flag stays set and
// a background retry takes over.
var ticketPersistBudget = 5 * time.Second

// persistTickets writes the memory cache merged into the cache
// file, unless another goroutine is already persisting, in
// which case that persister observes the dirty flag and writes
// the newer snapshot itself. It loops while saves keep
// arriving during a write, bounded by ticketPersistBudget,
// and re-checks after releasing the
// file lock so a save that raced the final dirty check is not
// left unpersisted until the next save.
func persistTickets() {
	started := time.Now()
	for {
		if !ticketFileMu.TryLock() {
			return
		}
		for {
			ticketMu.Lock()
			if !ticketDirty {
				ticketMu.Unlock()
				break
			}
			// Prune before clearing the dirty flag:
			// expired entries and tombstones are
			// counted first, so a persist whose
			// whole snapshot expired while writes
			// kept failing still writes once to
			// prune the cache file instead of
			// clearing dirty and leaving expired
			// tickets on disk. The prune is recorded
			// as pending until a write succeeds:
			// the memory entries are already gone,
			// so a retry after a failed write would
			// otherwise snapshot nothing, clear
			// dirty, and leave the residue on disk.
			snapshot := make(map[string][]byte, len(ticketMem))
			pruned := 0
			for k, v := range ticketMem {
				if ticketFresh(v) {
					snapshot[k] = append([]byte(nil), v...)
				} else {
					clear(v)
					delete(ticketMem, k)
					pruned++
				}
			}
			tombstones := len(ticketDeleted)
			pruneTicketTombstonesLocked(time.Now())
			pruned += tombstones - len(ticketDeleted)
			deleted := make(map[string]ticketTombstoneInfo,
				len(ticketDeleted))
			for k := range ticketDeleted {
				hashes := ticketDeletedHashes[k]
				if _, ok := snapshot[k]; ok &&
					len(hashes) == 0 {
					// A bound-only tombstone beside
					// a held ticket has nothing to
					// remove the merge would not
					// overwrite anyway. With
					// identities recorded it still
					// rides along: the held ticket
					// may be a distinct same-second
					// ticket, and the file may still
					// hold the evicted one.
					continue
				}
				info := ticketTombstoneInfo{
					bound: ticketTombstoneBoundLocked(k),
				}
				if len(hashes) > 0 {
					info.hashes = make(
						map[[32]byte]struct{},
						len(hashes))
					for h := range hashes {
						info.hashes[h] = struct{}{}
					}
				}
				deleted[k] = info
			}
			if pruned > 0 {
				ticketPrunePending = true
			}
			prunePending := ticketPrunePending
			ticketDirty = false
			ticketMu.Unlock()
			if len(snapshot) == 0 && len(deleted) == 0 &&
				!prunePending {
				continue
			}
			written := writeTicketFile(snapshot, deleted)
			for _, v := range snapshot {
				clear(v)
			}
			if !written {
				// The write failed (lock contention, a
				// swapped path, a full disk): restore
				// the dirty flag and retry in the
				// background while the tickets are
				// still fresh, instead of waiting for
				// a next save that may come after
				// they expire. The failure is
				// reported once per episode: a
				// permanent cause (a replaceable
				// parent, a hardlinked cache) must
				// not stay silent while every save
				// quietly fails to persist.
				ticketMu.Lock()
				ticketDirty = true
				warn := !ticketPersistWarned
				ticketPersistWarned = true
				ticketMu.Unlock()
				if warn {
					// The cache path derives from
					// the config path and is never
					// quoted: a component of it may
					// carry a credential chunk.
					logf(logWarn, "ticket cache could not be written; tickets stay in memory and persistence retries until the cache is written")
				}
				ticketFileMu.Unlock()
				scheduleTicketRetry()
				return
			}
			ticketMu.Lock()
			recovered := ticketPersistWarned
			ticketPersistWarned = false
			// The write merged and pruned the cache
			// file, so any prune obligation it
			// carried is discharged; the dirty flag
			// clears with it unless newer work
			// arrived during the write.
			ticketPrunePending = false
			ticketPruneBackoff = 0
			overBudget := ticketDirty &&
				time.Since(started) >= ticketPersistBudget
			ticketMu.Unlock()
			if recovered {
				logf(logInfo, "ticket cache written")
			}
			if overBudget {
				// Saves kept arriving past the
				// budget: hand the remaining
				// dirty work to a background
				// retry instead of keeping this
				// goroutine persisting.
				ticketFileMu.Unlock()
				scheduleTicketRetry()
				return
			}
		}
		ticketFileMu.Unlock()
		ticketMu.Lock()
		dirty := ticketDirty
		ticketMu.Unlock()
		if !dirty {
			return
		}
		if time.Since(started) >= ticketPersistBudget {
			scheduleTicketRetry()
			return
		}
	}
}

// scheduleTicketRetry arranges one background retry of a
// failed persist. At most one retry is outstanding, it is
// bound to the cache file that failed, and it is timed
// against the dirty work's deadline so the retry lands
// while the tickets are still fresh. Once that work has
// expired and only a pending prune remains, retries
// continue at a doubling interval capped at a minute
// until a write succeeds and discharges the prune: the
// expired residue stays on disk until then, but a
// permanent write failure must not spin on an expired
// deadline.
func scheduleTicketRetry() {
	file := ticketFile()
	ticketMu.Lock()
	if ticketRetryScheduled {
		ticketMu.Unlock()
		return
	}
	ticketRetryScheduled = true
	now := time.Now()
	deadline := ticketWorkDeadlineLocked(now)
	delay := ticketRetryDelay(now, deadline)
	if !deadline.After(now) && ticketPrunePending {
		if ticketPruneBackoff < 2*time.Second {
			ticketPruneBackoff = 2 * time.Second
		}
		delay = ticketPruneBackoff
		ticketPruneBackoff *= 2
		if ticketPruneBackoff > time.Minute {
			ticketPruneBackoff = time.Minute
		}
	}
	ticketMu.Unlock()
	go func() {
		time.Sleep(delay)
		ticketMu.Lock()
		ticketRetryScheduled = false
		dirty := ticketDirty
		ticketMu.Unlock()
		if dirty && ticketFile() == file {
			persistTickets()
		}
	}()
}

// pruneTicketCache bounds the stored cache well under the
// 64 KiB read cap: an unbounded map eventually exceeds it,
// the read then fails, and the next save silently loses
// every stored ticket. Tickets are short-lived, so dropping
// entries past the bound is safe, but entries held in memory
// (the keys this process is actively using) are dropped
// last so eviction does not lose a live ticket while stale
// entries for other servers or rotated keys remain.
func pruneTicketCache(m map[string]string, keep map[string][]byte) {
	// Expired and malformed entries go first: merging them
	// forward only keeps dead bearer tokens on disk.
	for k, v := range m {
		if _, ok := decodeTicketEntry(v); !ok {
			delete(m, k)
		}
	}
	// Bound both the entry count and the encoded size, so
	// long keys cannot push the file past the read cap.
	// The size is the JSON encoding itself, escapes
	// included: a key full of characters the encoder
	// writes as \uXXXX sequences is several times its
	// decoded length on disk, and estimating from the
	// decoded length let such a cache prune to a size
	// the marshal then refused, failing every save.
	entrySize := func(k, v string) int {
		encodedKey, _ := json.Marshal(k)
		encodedValue, _ := json.Marshal(v)
		return len(encodedKey) + len(encodedValue) + 2
	}
	size := 2
	for k, v := range m {
		size += entrySize(k, v)
	}
	for len(m) > 128 || size > 48<<10 {
		evicted := false
		for k := range m {
			if _, ok := keep[k]; !ok {
				size -= entrySize(k, m[k])
				delete(m, k)
				evicted = true
				break
			}
		}
		if !evicted {
			for k := range m {
				size -= entrySize(k, m[k])
				delete(m, k)
				break
			}
		}
	}
}

// ticketTarget resolves the cache file a save replaces. A
// symlinked cache file is followed to its target, which is
// what gets replaced, so the link itself survives the save
// the same way it survives a load. A dangling link, or a
// link to anything but a regular file, refuses the save:
// the merge read of a dangling link looks like an absent
// cache, and writing through it would create or overwrite
// whatever the link was pointed at.
func ticketTarget() (string, bool) {
	target := ticketFile()
	present, err := pathPresent(target)
	if err != nil {
		return "", false
	}
	if !present {
		return target, true
	}
	resolved, err := resolveLinkTarget(target)
	if err != nil {
		return "", false
	}
	f, err := openRegularFile(resolved)
	if err != nil {
		return "", false
	}
	_ = f.Close()
	return resolved, true
}

// writeTicketFile persists the snapshot merged into the
// cache file and reports whether the file was written, so
// the caller can keep the dirty flag on failure. The
// read-merge-write cycle runs under a lock file beside
// the cache, so two client processes sharing one cache
// cannot merge from the same snapshot and lose each
// other's tickets. A cache that cannot be read for the
// merge is left untouched instead of being overwritten
// with only this process's entries, except a corrupt or
// oversized regular file owned by the current user: its
// entries are unrecoverable, replacing it by rename
// removes only the caller's own entry (including in a
// sticky directory, where a pre-planted file owned by
// anyone else is refused untouched), and the restricted
// replacement holds only fresh entries.
func writeTicketFile(snapshot map[string][]byte,
	deleted map[string]ticketTombstoneInfo) bool {
	for attempt := 0; attempt < 3; attempt++ {
		// A parent chain someone else can replace
		// entries in refuses the save outright, before
		// the cache link is followed, a lock file is
		// created, or a temp file is planted: in such
		// a directory the cache name may be a link
		// planted at a victim file, and replacing its
		// target would overwrite that file with the
		// ticket cache. The link's own parent chain
		// and the resolved target's are both checked,
		// so a narrow target directory does not excuse
		// a replaceable link, or the reverse.
		if broad, err := parentChainBroadlyAccessible(
			ticketFile()); err != nil || broad {
			return false
		}
		target, ok := ticketTarget()
		if !ok {
			return false
		}
		if broad, err := parentChainBroadlyAccessible(
			target); err != nil || broad {
			return false
		}
		// The parent identity is captured before the
		// lock and bound through the merge read, temp
		// creation and publish, so a parent flipped
		// to a link naming another directory at any
		// point after this capture refuses the save
		// instead of publishing into that directory.
		bound, err := captureParentIdentity(target)
		if err != nil {
			return false
		}
		release, ok := acquireFileLock(lexicalJoin(
			lexicalParentDir(target),
			".specter-tickets.lock"))
		if !ok {
			return false
		}
		// The link may have been repointed while the lock
		// was taken; only proceed under the lock that
		// belongs to the current target, in the parent
		// directory the identity was captured from.
		current, ok := ticketTarget()
		currentBound, boundErr :=
			captureParentIdentity(target)
		if !ok || current != target || boundErr != nil ||
			!bound.equal(currentBound) {
			release()
			if !ok || boundErr != nil {
				return false
			}
			continue
		}
		written := writeTicketFileLocked(
			snapshot, deleted, target, bound)
		release()
		return written
	}
	return false
}

func writeTicketFileLocked(snapshot map[string][]byte,
	deleted map[string]ticketTombstoneInfo,
	target string, bound parentIdentity) bool {
	// Rechecked under the lock: a parent that became
	// replaceable since the pre-lock check refuses the
	// save instead of publishing through it. This also
	// covers the absent-cache case, where there is no
	// file verdict to carry the parent verdict.
	if broad, err := parentChainBroadlyAccessible(
		ticketFile()); err != nil || broad {
		return false
	}
	if broad, err := parentChainBroadlyAccessible(
		target); err != nil || broad {
		return false
	}
	m := map[string]string{}
	var before os.FileInfo
	var beforeData []byte
	discard := false
	read, err := readRegularFileFull(target, 64<<10, true)
	if err == nil {
		parsed, parseErr := parseTicketCache(read.data)
		if parseErr != nil {
			if !ownedRegularFile(target, read.info) {
				return false
			}
			m = map[string]string{}
			beforeData = read.data
			before = read.info
			discard = true
		} else {
			m = parsed
			beforeData = read.data
			before = read.info
			if read.broad || read.checkErr != nil {
				if !ownedRegularFile(target, read.info) {
					return false
				}
				// The existing cache was accessible beyond
				// its owner, so its entries are treated
				// as exposed and dropped; the restricted
				// replacement holds only this process's
				// fresh tickets.
				m = map[string]string{}
			}
		}
	} else if os.IsNotExist(err) {
		// No cache yet; the publish verifies the target
		// is still absent under the held parent.
	} else if read.info != nil &&
		read.info.Size() > 64<<10 &&
		ownedRegularFile(target, read.info) {
		// Oversized past the read cap: a cache this
		// client wrote is bounded well under the cap,
		// so the entries are unrecoverable either way.
		beforeData = read.data
		before = read.info
		discard = true
	} else {
		return false
	}
	mergeTicketCacheEntries(m, snapshot, deleted)
	pruneTicketCache(m, snapshot)
	out, err := json.Marshal(m)
	if err != nil || len(out) > 64<<10 {
		return false
	}
	// The temp file is created restricted (owner-only mode,
	// or a current-user DACL applied at creation on
	// Windows): a temp file created under the directory
	// ACL and restricted afterwards could already have
	// been opened by a directory grantee, and that handle
	// would keep its access to the ticket bytes.
	tmp, err := createTicketTemp(
		lexicalParentDir(target), bound)
	if err != nil {
		return false
	}
	defer tmp.cleanup()
	tmpInfo, err := tmp.file.Stat()
	if err != nil {
		tmp.deleteCreated()
		_ = tmp.file.Close()
		return false
	}
	if _, err := tmp.file.Write(out); err != nil {
		_ = tmp.file.Close()
		return false
	}
	if err := tmp.file.Sync(); err != nil {
		_ = tmp.file.Close()
		return false
	}
	if err := tmp.file.Close(); err != nil {
		return false
	}
	// Recheck the merge source immediately before the
	// rename. The lock excludes cooperating processes; a
	// writer that ignores it, or a swapped target, is
	// refused here instead of clobbered, leaving the
	// dirty flag set for a later save to merge again. A
	// change inside the final window before the rename
	// can still be lost, as with config migration.
	if broad, err := parentChainBroadlyAccessible(
		ticketFile()); err != nil || broad {
		return false
	}
	if broad, err := parentChainBroadlyAccessible(
		target); err != nil || broad {
		return false
	}
	if before != nil {
		cur, err := readRegularFileFull(target, 64<<10, true)
		// A discarded oversized cache fails the re-read
		// at the cap the same way, and no prefix of it
		// was read to compare: identity, size and
		// modification time bind the replacement to
		// the file that was judged owned and
		// unrecoverable, and a file that shrank back
		// under the cap fails the size check. Every
		// other merge source compares its full bytes.
		oversized := discard && before.Size() > 64<<10
		if err != nil && !(oversized && cur.info != nil &&
			cur.info.Size() > 64<<10) {
			return false
		}
		if cur.info == nil ||
			(!oversized &&
				!bytes.Equal(cur.data, beforeData)) ||
			!os.SameFile(before, cur.info) ||
			cur.info.Size() != before.Size() ||
			!cur.info.ModTime().Equal(before.ModTime()) {
			return false
		}
	}
	// With no prior cache, publishTicketTemp verifies the
	// target is still absent under the held parent, and
	// that the target path still resolves to the parent
	// held since temp creation.
	if err := publishTicketTemp(tmp, target,
		tmpInfo, before); err != nil {
		return false
	}
	syncParentDir(target)
	return true
}

type keySet struct {
	// mu guards the early/hello fields: retireEarly runs on the
	// receive path while seals/opens on other goroutines may still
	// be reading them. Callers snapshot the AEAD+IV pair under the
	// lock and use the snapshot after unlocking, so retirement can
	// never nil an AEAD between a nil check and its use.
	mu         sync.RWMutex
	c2s, s2c   cipher.AEAD
	c2sIV      []byte
	s2cIV      []byte
	earlyC2S   cipher.AEAD
	earlyC2SIV []byte
	earlyS2C   cipher.AEAD
	earlyS2CIV []byte
	hello      cipher.AEAD
	helloIV    []byte
	earlyRaw   [][]byte
	fsRaw      [][]byte
}

// hkdfExtract is HKDF-Extract with SHA-256: HMAC with
// the salt as key over the input keying material. The
// caller owns the returned PRK and clears it.
func hkdfExtract(secret, salt []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(secret)
	return mac.Sum(nil)
}

// hkdfExpand is HKDF-Expand with SHA-256, written out
// so every intermediate block is cleared after use
// instead of lingering in a reader's buffers. The
// returned key or IV is the caller's to clear.
func hkdfExpand(prk []byte, info string, n int) []byte {
	infoBytes := []byte(info)
	defer clear(infoBytes)
	out := make([]byte, 0, n)
	var t []byte
	for counter := byte(1); len(out) < n; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(infoBytes)
		mac.Write([]byte{counter})
		clear(t)
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	clear(t)
	// Exact-size copy: a sliced IV would retain the
	// rest of its HKDF block in the backing array,
	// beyond what clearing the IV reaches.
	exact := append([]byte(nil), out[:n]...)
	clear(out)
	return exact
}

func mustAEAD(key []byte) cipher.AEAD {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return a
}

func earlyKeys(helloC, nonce []byte) (c2s, s2c, hello cipher.AEAD, c2sIV, s2cIV, helloIV []byte, raw [][]byte) {
	// EHK is a 32B HKDF output used as the PRK for the label expands.
	h := sha256.Sum256(helloC)
	prk := hkdfExtract(psk, nonce)
	ehk := hkdfExpand(prk,
		"specter-v4 early"+string(h[:]), 32)
	clear(prk)
	raw = append(raw, ehk)
	mk := func(label string) (cipher.AEAD, []byte) {
		k := hkdfExpand(ehk, label+" key", 32)
		iv := hkdfExpand(ehk, label+" iv", 12)
		raw = append(raw, k, iv)
		return mustAEAD(k), iv
	}
	c2s, c2sIV = mk("early c2s")
	s2c, s2cIV = mk("early s2c")
	hello, helloIV = mk("hello")
	return
}

func deriveFSKeys(helloC, ephS, sid, shared []byte, ks *keySet) {
	thInput := append([]byte("specter-v4"), helloC...)
	thInput = append(thInput, ephS...)
	thInput = append(thInput, sid...)
	th := sha256.Sum256(thInput)
	ikm := append(append([]byte(nil), shared...), psk...)
	prk := hkdfExtract(ikm, th[:])
	mk := func(label string) (cipher.AEAD, []byte) {
		k := hkdfExpand(prk, label+" key", 32)
		iv := hkdfExpand(prk, label+" iv", 12)
		ks.fsRaw = append(ks.fsRaw, k, iv)
		return mustAEAD(k), iv
	}
	ks.c2s, ks.c2sIV = mk("c2s")
	ks.s2c, ks.s2cIV = mk("s2c")
	clear(ikm)
	clear(prk)
}

func (ks *keySet) retireEarly() {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, b := range ks.earlyRaw {
		clear(b)
	}
	ks.earlyRaw = nil
	ks.earlyC2S, ks.earlyS2C, ks.hello = nil, nil, nil
	ks.earlyC2SIV, ks.earlyS2CIV, ks.helloIV = nil, nil, nil
}

// earlySnapshot returns the early AEAD+IV pair for a direction, or
// nil AEAD once retired. The IV is copied so retirement clearing the
// retained slice cannot mutate an in-flight seal/open.
func (ks *keySet) earlySnapshot(send bool) (cipher.AEAD, []byte) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if send {
		if ks.earlyC2S == nil {
			return nil, nil
		}
		return ks.earlyC2S, append([]byte(nil), ks.earlyC2SIV...)
	}
	if ks.earlyS2C == nil {
		return nil, nil
	}
	return ks.earlyS2C, append([]byte(nil), ks.earlyS2CIV...)
}

func (ks *keySet) hasEarlyS2C() bool {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.earlyS2C != nil
}

func (ks *keySet) helloSnapshot() (cipher.AEAD, []byte) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if ks.hello == nil {
		return nil, nil
	}
	return ks.hello, append([]byte(nil), ks.helloIV...)
}

// sealEarlyC2S seals under the early client-to-server
// key with the retirement check atomic with sealing:
// the read lock is held across the seal, so retireEarly
// either runs first (and this returns nil) or waits
// for the seal to finish. A snapshot taken before
// retirement and sealed after it would put new early
// data on the wire under retired keys.
func (ks *keySet) sealEarlyC2S(
	dst []byte, seq uint64, pt, ad []byte) []byte {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if ks.earlyC2S == nil {
		return nil
	}
	return sealWithIV(ks.earlyC2S, dst, ks.earlyC2SIV,
		seq, pt, ad)
}

// sealHello is sealEarlyC2S for the hello key: a cookie
// hello not yet built when the keys retire is not
// built.
func (ks *keySet) sealHello(
	dst []byte, seq uint64, pt, ad []byte) []byte {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if ks.hello == nil {
		return nil
	}
	return sealWithIV(ks.hello, dst, ks.helloIV, seq, pt, ad)
}

// sealHelloRecord is sealHello for the TCP early
// record form.
func (ks *keySet) sealHelloRecord(
	dst []byte, seq uint64, mode, typ byte,
	data []byte, rng *uint64) []byte {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if ks.hello == nil {
		return nil
	}
	return sealRecord(dst, ks.hello, ks.helloIV, seq,
		mode, typ, data, rng)
}

// openEarlyS2C opens under the early server-to-client
// key with the same atomicity: try runs under the read
// lock, so a datagram cannot be accepted under early
// keys after retirement has completed.
func (ks *keySet) openEarlyS2C(
	try func(cipher.AEAD, []byte) ([]byte, error)) ([]byte, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if ks.earlyS2C == nil {
		return nil, errors.New("early keys retired")
	}
	return try(ks.earlyS2C, ks.earlyS2CIV)
}

// retireFS clears retained FS key material. AEAD objects hold their own
// copies and IV slices may still be referenced by in-flight seals, so
// fields are not nilled here; dropping references is left to the owner.
func (ks *keySet) retireFS() {
	for _, b := range ks.fsRaw {
		clear(b)
	}
	clear(ks.c2sIV)
	clear(ks.s2cIV)
	ks.fsRaw = nil
}

// Handshake wire sizes: the hello is a 79-byte fixed part plus
// shaped padding, then a 16-byte tag. The reply is a 60-byte body
// plus a 16-byte tag, then shaped padding.
const (
	helloFixedLen = 79
	helloTagLen   = 16
	replyBodyLen  = 60
	replyFixedLen = 76
	// maxHelloTarget bounds the target bytes carried in a UDP hello
	// plaintext (a domain target is the longest form).
	maxHelloTarget = 259
)

// Accepted handshake padding ranges. Lengths and one-bit ratios
// are drawn per connection from the full range, independent of
// the PSK, so repeated hellos do not expose a per-deployment
// distribution an observer could link across client addresses.
const (
	helloPadMin = 16
	helloPadMax = 590
	replyPadMin = 16
	replyPadMax = 590
	udpHelloMin = 576
	udpHelloMax = 1214
	padOnesMin  = 400 // one bits per thousand
	padOnesMax  = 600
)

// randIntn returns a uniform value in [0, n). n must be
// positive.
func randIntn(n int) (int, error) {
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

// drawInRange returns a uniform value in [lo, hi].
func drawInRange(lo, hi int) (int, error) {
	n, err := randIntn(hi - lo + 1)
	if err != nil {
		return 0, err
	}
	return lo + n, nil
}

func helloPadLen() (int, error) {
	return drawInRange(helloPadMin, helloPadMax)
}

// padOnes draws the one-bit ratio for one pad. A fixed
// ratio would be measurable from a single hello's padding.
func padOnes() (int, error) {
	return drawInRange(padOnesMin, padOnesMax)
}

// shapedPad returns n random bytes whose one-bit ratio
// sits within about two percent of onesPermille/1000. The
// padding is never a run of zero bytes. Bit selection uses
// a splitmix generator seeded from the pad bytes
// themselves: one batched random read per pad, never a
// random read per flipped bit.
func shapedPad(n, onesPermille int) ([]byte, error) {
	if n <= 0 {
		return nil, nil
	}
	pad := make([]byte, n)
	if _, err := randRead(pad); err != nil {
		return nil, err
	}
	rngState := uint64(n) ^ 0x9e3779b97f4a7c15
	for i := 0; i < n && i < 8; i++ {
		rngState = rngState<<8 | uint64(pad[i])
	}
	fastIntn := func(m int) int {
		if m <= 1 {
			return 0
		}
		return int(splitmix(&rngState) % uint64(m))
	}
	bits := n * 8
	target := (bits*onesPermille + 500) / 1000
	// Jitter the target by up to one percent of the bits so the
	// ratio is near the drawn value without being exact.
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
	// count reaches the target.
	for ones != target {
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
		if need == 0 {
			break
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
	return pad, nil
}

func popcount8(b byte) int {
	n := 0
	for b != 0 {
		n += int(b & 1)
		b >>= 1
	}
	return n
}

type helloState struct {
	helloC    []byte
	tag       []byte
	priv      []byte
	nonce     []byte
	ks        *keySet
	transport byte
	mode      byte
	// presentedTicket records whether the hello carried a
	// cached ticket rather than the zero ticket. Early
	// acceptance requires a presented ticket, so a cold
	// hello neither sends early data under the early keys
	// nor accepts an early-accepted reply.
	presentedTicket bool
	// presentedTicketBytes is the ticket the hello
	// carried, kept so a reply with no fresh ticket
	// evicts that ticket by identity rather than
	// whatever a concurrent hello cached meanwhile.
	presentedTicketBytes []byte
	// udpHelloTotal is the datagram length drawn for the first UDP
	// hello; the cookie-retry hello reuses it. Zero until drawn.
	udpHelloTotal int
	// Cached sealed hello datagrams. Retransmissions resend these
	// byte-identically: rebuilding would seal fresh shaped padding
	// under the same early hello key and seq, reusing the AEAD
	// nonce with different plaintext. helloDG1 is the sealed
	// cookie-retry form without the appended expiry|cookie, which
	// travels outside the AEAD and may differ per RETRY.
	helloDG0 []byte
	helloDG1 []byte
}

func makeHello(transport, mode byte) (*helloState, error) {
	priv := make([]byte, 32)
	if _, err := randRead(priv); err != nil {
		clear(priv)
		return nil, err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		clear(priv)
		return nil, err
	}
	// The padding length is drawn from the full accepted
	// range, independent of the PSK. The widest draw still
	// leaves room in a udpHelloMax datagram for the tag,
	// sid, header, AEAD tag, a longest-form target and the
	// appended expiry|cookie, so no cap is needed:
	// 79+590+16+16+9+16+36+2+259 = 1023 <= 1214.
	helloPad, err := helloPadLen()
	if err != nil {
		clear(priv)
		return nil, err
	}
	nonce := make([]byte, 16)
	if _, err := randRead(nonce); err != nil {
		clear(priv)
		return nil, err
	}
	// Fixed part: ver|transport|mode, the padding length masked
	// with nonce[0:2], two random bytes, nonce, ephemeral, ticket.
	// Shaped padding follows; the tag and the transcript cover the
	// fixed part and the padding together.
	helloC := make([]byte, 0, helloFixedLen+helloPad)
	helloC = append(helloC, wireVer, transport, mode)
	masked := uint16(helloPad) ^ binary.BigEndian.Uint16(nonce[0:2])
	var mb [2]byte
	binary.BigEndian.PutUint16(mb[:], masked)
	helloC = append(helloC, mb[:]...)
	rnd := make([]byte, 2)
	if _, err := randRead(rnd); err != nil {
		clear(priv)
		return nil, err
	}
	helloC = append(helloC, rnd...)
	helloC = append(helloC, nonce...)
	helloC = append(helloC, pub...)
	ticket := loadTicket(transport, mode)
	presentedTicket := !bytes.Equal(ticket, make([]byte, 24))
	helloC = append(helloC, ticket...)
	ones, err := padOnes()
	if err != nil {
		clear(priv)
		return nil, err
	}
	pad, err := shapedPad(helloPad, ones)
	if err != nil {
		clear(priv)
		return nil, err
	}
	helloC = append(helloC, pad...)
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 client-hello"))
	mac.Write(helloC)
	tag := mac.Sum(nil)[:16]
	ks := &keySet{}
	ks.earlyC2S, ks.earlyS2C, ks.hello, ks.earlyC2SIV, ks.earlyS2CIV, ks.helloIV, ks.earlyRaw =
		earlyKeys(helloC, nonce)
	return &helloState{helloC: helloC, tag: tag, priv: priv, nonce: nonce, ks: ks, transport: transport, mode: mode, presentedTicket: presentedTicket, presentedTicketBytes: ticket}, nil
}

// discard clears the ephemeral private key. Callers defer it so the key
// is cleared when the hello is abandoned; it is a no-op after a
// successful verifyReply, which discards the key itself.
func (h *helloState) discard() {
	clear(h.priv)
	h.priv = nil
}

// replyPadLen reads the padding length from a reply body:
// ver|ephS(32)|ticket(24)|earlyAccepted(1)|padLenMasked(2), where
// the mask is ephS[0:2]. The value is only trusted after the reply
// tag verifies; before that it is a length hint for framing.
func replyPadLen(reply []byte) int {
	return int(binary.BigEndian.Uint16(reply[58:60]) ^
		binary.BigEndian.Uint16(reply[1:3]))
}

// verifyReply checks the 76-byte reply body|tag and derives the FS
// keys. It returns the early-accepted flag and the number of
// padding bytes that follow the tag on the wire.
func (h *helloState) verifyReply(replyTag, sid []byte) (bool, int, error) {
	if h.priv == nil {
		return false, 0, errors.New("hello already consumed")
	}
	// A reply that fails length, version, or tag checks may be forged
	// and racing the genuine reply, so it must not destroy the
	// ephemeral key: the caller may still accept the real reply.
	if len(replyTag) != replyFixedLen {
		return false, 0, fmt.Errorf("bad reply length %d", len(replyTag))
	}
	reply, tag := replyTag[:replyBodyLen], replyTag[replyBodyLen:]
	// The tag verifies before any reply field is
	// judged, version included: an unauthenticated
	// reply gets the same verdict whatever its bytes
	// claim, so a forged reply cannot probe which
	// fields the client would have accepted.
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("specter-v4 server-hello"))
	mac.Write(h.helloC)
	mac.Write(sid)
	mac.Write(reply)
	if !hmac.Equal(mac.Sum(nil)[:16], tag) {
		return false, 0, errors.New("bad reply tag (wrong PSK?)")
	}
	if reply[0] != wireVer {
		return false, 0, errors.New("bad reply version")
	}
	// The pad length is tagged, but its range is still checked
	// before any pad bytes are consumed: an inflated length
	// would stall or desync the record stream. On UDP the
	// amplification cap may cut the draw below the minimum,
	// so only the maximum binds there.
	padLen := replyPadLen(reply)
	if padLen > replyPadMax ||
		(h.transport == transportTCP && padLen < replyPadMin) {
		return false, 0, fmt.Errorf("reply pad length %d outside accepted range", padLen)
	}
	// Early acceptance requires a fresh nonce and a
	// valid presented ticket, and a fresh nonce earns a
	// newly minted ticket in the reply. Early accepted
	// on a cold hello that presented the zero ticket,
	// with a zero ticket in the reply, or with nonzero
	// reserved bytes, is a reply no correct server
	// sends; the tag verified, so it is genuine but
	// contradictory and no later reply can complete
	// this hello. A minted ticket outside the local
	// freshness window is clock disagreement between
	// the endpoints, not a contradiction: the session
	// proceeds and the ticket is simply not saved or
	// presented again.
	if reply[57] == 1 &&
		(!h.presentedTicket ||
			bytes.Equal(reply[33:57], make([]byte, 24)) ||
			reply[53] != 0 || reply[54] != 0 ||
			reply[55] != 0 || reply[56] != 0) {
		h.discard()
		return false, 0, errors.New("early accepted without a fresh ticket")
	}
	ephS := reply[1:33]
	shared, err := curve25519.X25519(h.priv, ephS)
	if err != nil {
		// The tag verified, so this reply is genuine but unusable;
		// no later reply can complete this hello.
		h.discard()
		return false, 0, fmt.Errorf("bad server ephemeral: %w", err)
	}
	if subtle.ConstantTimeCompare(shared, make([]byte, 32)) == 1 {
		clear(shared)
		h.discard()
		return false, 0, errors.New("zero shared secret")
	}
	deriveFSKeys(h.helloC, ephS, sid, shared, h.ks)
	clear(shared)
	h.discard()
	if ticketFresh(reply[33:57]) {
		saveTicket(reply[33:57], h.transport, h.mode)
	} else {
		// A zero ticket is the no-mint outcome, and a
		// minted ticket outside the local freshness
		// window is not saved either way: the session
		// proceeds, and the presented ticket is
		// evicted instead of replayed on the next
		// hello. Only that ticket: a fresher ticket
		// a concurrent hello cached meanwhile was
		// not refused by this reply.
		forgetTicketPresented(h.presentedTicketBytes,
			h.transport, h.mode)
	}
	clear(h.presentedTicketBytes)
	return reply[57] == 1, padLen, nil
}

func nonceFor(iv []byte, seq uint64) []byte {
	n := append([]byte(nil), iv...)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= b[i]
	}
	return n
}

// sealWithIV and openWithIV clear the nonce copy after
// use; the nonce carries the IV, so a lingering copy is
// key material. Snapshot IV copies are the caller's to
// clear the same way.
func sealWithIV(aead cipher.AEAD, dst, iv []byte,
	seq uint64, pt, ad []byte) []byte {
	nonce := nonceFor(iv, seq)
	defer clear(nonce)
	return aead.Seal(dst, nonce, pt, ad)
}

func openWithIV(aead cipher.AEAD, iv []byte,
	seq uint64, body, ad []byte) ([]byte, error) {
	nonce := nonceFor(iv, seq)
	defer clear(nonce)
	return aead.Open(nil, nonce, body, ad)
}

// Control datagram seq fields encode (type<<56)|counter so nonce/AD seq
// spaces never collide across types. Decryption always uses the seq field
// as-is. The counter is never masked: allocation stops at ctrlSeqCeiling
// and terminates the session instead of wrapping into another type's
// space or reusing a nonce.
func controlSeq(typ byte, counter uint64) uint64 {
	switch typ {
	case udpAck, udpStatus, udpChall, udpPathResp, udpRST, udpUDPDG:
		return uint64(typ)<<56 | counter
	}
	return counter
}

func adFor(transport, mode, dir, typ byte, seq uint64, sid []byte) []byte {
	ad := make([]byte, 0, 23+len(sid))
	ad = append(ad, "specter-v4"...)
	ad = append(ad, wireVer, transport, mode, dir, typ)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	ad = append(ad, b[:]...)
	ad = append(ad, sid...)
	return ad
}

func splitmix(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func padLen(total int, rng *uint64) int {
	step := 256
	if total < 1024 {
		step = 64
	} else if total < 4096 {
		step = 128
	}
	jitter := int(splitmix(rng) % uint64(step))
	target := ((total + jitter + step - 1) / step) * step
	if target < total {
		target = total
	}
	pad := target - total
	if pad > maxPad {
		pad = maxPad
	}
	return pad
}

// expectedPadLen is the mean padding padLen draws for
// a pre-padding total, before any caller cap. The
// draw takes two values: rounding total plus a
// uniform jitter below the bucket step up to a step
// multiple pads to the next multiple for most
// jitters and one step past it for the rest, and
// the mean of that distribution is step-1 at every
// total, not step/2. Pricing the mean at step/2
// undercharges every small packet by about half a
// step, which is most of its wire cost.
func expectedPadLen(total float64) float64 {
	step := 256.0
	if total < 1024 {
		step = 64
	} else if total < 4096 {
		step = 128
	}
	// Two-point distribution: pad a with count ca of
	// step jitters, pad a+step with the rest. The
	// caller cap is applied by expectedWireLen,
	// which needs the points, not just the mean.
	a, ca := padPoints(total, step)
	return (a*ca + (a+step)*(step-ca)) / step
}

// padPoints returns the lower padding value padLen
// can draw for total and how many of the step
// jitter values draw it; the remaining jitters draw
// one step more.
func padPoints(total, step float64) (float64, float64) {
	r := math.Mod(total, step)
	if r == 0 {
		return 0, 1
	}
	// Jitter at most step-r rounds to the next
	// multiple; the r-1 larger jitters round one
	// multiple past it. A fractional total (a
	// smoothed packet size) interpolates the
	// counts the same way.
	return step - r, step - r + 1
}

// expectedWireLen is the mean sealed length for a
// pre-padding total under a padding cap and a wire
// ceiling: the two-point padding distribution with
// each point capped, so a total near the ceiling,
// where the upper point truncates, prices below
// total plus the uncapped mean.
func expectedWireLen(total, padCap, wireCap float64) float64 {
	step := 256.0
	if total < 1024 {
		step = 64
	} else if total < 4096 {
		step = 128
	}
	a, ca := padPoints(total, step)
	wire := func(pad float64) float64 {
		if pad > padCap {
			pad = padCap
		}
		w := total + pad
		if wireCap > 0 && w > wireCap {
			w = wireCap
		}
		return w
	}
	return (wire(a)*ca + wire(a+step)*(step-ca)) / step
}

// sealRecord seals one TCP record. Full records (data at the mode cap)
// carry no padding; smaller records get bucket padding capped at maxPad.
func sealRecord(dst []byte, aead cipher.AEAD, iv []byte, seq uint64, mode, typ byte, data []byte, rng *uint64) []byte {
	ptLen := 3 + len(data)
	pad := 0
	if len(data) < maxPayloadForMode(mode) {
		pad = padLen(2+ptLen+16, rng)
	}
	ptLen += pad
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(ptLen+16))
	dst = append(dst, hdr[:]...)
	pt := make([]byte, 0, ptLen)
	pt = append(pt, typ, byte(len(data)>>8), byte(len(data)))
	pt = append(pt, data...)
	pt = append(pt, make([]byte, pad)...)
	return sealWithIV(aead, dst, iv, seq, pt, adFor(transportTCP, mode, 0, 0, seq, nil))
}

// sealedRecordLen estimates the wire size of a record carrying dataLen
// bytes, using the maximum padding, for batch budgeting.
func sealedRecordLen(mode byte, dataLen int) int {
	pad := maxPad
	if dataLen >= maxPayloadForMode(mode) {
		pad = 0
	}
	return 2 + 3 + dataLen + pad + 16
}

// frameWireCharge is the batch-budget charge for one
// mux frame on its carrier. A TCP trunk seals each
// frame as its own record, so the worst-case padding
// estimate stands: the same charge prices DRR
// deficit, where a mean charge lets small frames
// overspend their share. A UDP trunk length-prefixes
// frames into the reliable session stream and
// coalesces them into datagrams, so a frame costs
// its length plus the prefix, scaled by the datagram
// wire ratio; charging worst-case record padding per
// frame there left a third to a half of every batch
// empty.
func frameWireCharge(udp bool, frameLen int) int {
	if !udp {
		return sealedRecordLen(modeMux, frameLen)
	}
	return (frameLen + 2) * udpMaxTotal / udpMaxChunk
}

func openRecordPt(body []byte, aead cipher.AEAD, iv []byte, seq uint64, mode byte) (byte, []byte, error) {
	pt, err := openWithIV(aead, iv, seq, body, adFor(transportTCP, mode, 1, 0, seq, nil))
	if err != nil {
		return 0, nil, err
	}
	if len(pt) < 3 {
		return 0, nil, errors.New("short record plaintext")
	}
	dlen := int(binary.BigEndian.Uint16(pt[1:3]))
	if dlen > maxPayloadForMode(mode) {
		return 0, nil, errors.New("record dlen exceeds mode cap")
	}
	if 3+dlen > len(pt) {
		return 0, nil, errors.New("record dlen overflow")
	}
	pad := pt[3+dlen:]
	if len(pad) > maxPad {
		return 0, nil, errors.New("record padding exceeds cap")
	}
	for _, b := range pad {
		if b != 0 {
			return 0, nil, errors.New("nonzero record padding")
		}
	}
	return pt[0], pt[3 : 3+dlen], nil
}

func parseAddr(b []byte) (atyp byte, host string, port int, n int, err error) {
	if len(b) < 1 {
		return 0, "", 0, 0, errors.New("empty addr")
	}
	atyp = b[0]
	switch atyp {
	case 1:
		if len(b) < 7 {
			return 0, "", 0, 0, errors.New("short ipv4 addr")
		}
		host, port, n = net.IP(b[1:5]).String(), int(binary.BigEndian.Uint16(b[5:7])), 7
	case 3:
		if len(b) < 2 || len(b) < 4+int(b[1]) {
			return 0, "", 0, 0, errors.New("short domain addr")
		}
		l := int(b[1])
		host, port, n = string(b[2:2+l]), int(binary.BigEndian.Uint16(b[2+l:4+l])), 4+l
	case 4:
		if len(b) < 19 {
			return 0, "", 0, 0, errors.New("short ipv6 addr")
		}
		host, port, n = net.IP(b[1:17]).String(), int(binary.BigEndian.Uint16(b[17:19])), 19
	default:
		return 0, "", 0, 0, fmt.Errorf("bad atyp %d", atyp)
	}
	return atyp, host, port, n, nil
}

// formatTarget renders the full target for the client console access
// log. Redaction is a server-side concern; the client console belongs
// to the user running it.
func formatTarget(addr []byte) string {
	_, host, port, _, err := parseAddr(addr)
	if err != nil {
		return "?"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func closeWrite(c net.Conn) {
	type cw interface{ CloseWrite() error }
	if w, ok := c.(cw); ok {
		_ = w.CloseWrite()
		return
	}
	_ = c.Close()
}

type stream interface {
	io.Reader
	io.Writer
	Close() error
	CloseWrite() error
}

type statusError struct{ code byte }

func (e *statusError) Error() string { return fmt.Sprintf("target status %d", e.code) }

func statusCode(err error) byte {
	var se *statusError
	if errors.As(err, &se) {
		return clampStatus(se.code)
	}
	return 1
}

func pumpBoth(app net.Conn, st stream, initial []byte) {
	done := make(chan struct{}, 2)
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	touch := func() { lastActivity.Store(time.Now().UnixNano()) }
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				touch()
				if _, werr := app.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		closeWrite(app)
		done <- struct{}{}
	}()
	go func() {
		if len(initial) > 0 {
			if _, err := st.Write(initial); err != nil {
				_ = st.Close()
				done <- struct{}{}
				return
			}
		}
		br := bufio.NewReaderSize(app, 64<<10)
		buf := make([]byte, 64<<10)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				touch()
				for br.Buffered() > 0 && n < len(buf) {
					m, _ := br.Read(buf[n:])
					if m == 0 {
						break
					}
					n += m
				}
				if _, werr := st.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				if err == io.EOF {
					_ = st.CloseWrite()
				} else {
					_ = st.Close()
				}
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
	// Wait for the other direction, but only force teardown after a full
	// idle timeout with no activity in either direction.
	finished := 1
	for finished < 2 {
		select {
		case <-done:
			finished++
		case <-time.After(5 * time.Second):
			if time.Since(time.Unix(0, lastActivity.Load())) > idleTimeout() {
				goto teardown
			}
		}
	}
teardown:
	_ = app.Close()
	// Flush queued DATA+FIN before closing; a clean FIN/FIN exchange
	// must not turn into an RST that discards buffered peer data.
	if g, ok := st.(interface{ CloseGraceful() error }); ok {
		_ = g.CloseGraceful()
	} else {
		_ = st.Close()
	}
	for finished < 2 {
		<-done
		finished++
	}
}

var _ atomic.Int64

// --- single-stream TCP session ---

func dialServerTCP() (net.Conn, error) {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.Dial("tcp", serverDialAddr())
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return c, nil
}

type singleConn struct {
	conn         net.Conn
	br           *bufio.Reader
	ks           *keySet
	wmu          sync.Mutex
	sendSeq      uint64
	recvSeq      uint64
	rng          uint64
	readBuf      []byte
	pending      [][]byte
	pendingBytes int
	// pendingDG holds datagrams that arrived before
	// STATUS, before any handler was registered. They
	// are delivered on registration instead of dropped.
	pendingDG      [][]byte
	pendingDGBytes int
	eof            bool
	finSent        atomic.Bool
	closed         atomic.Bool
	dgMu           sync.Mutex
	dgHandler      func([]byte)
	onDead         func()
	deadOnce       sync.Once
	lastActivity   atomic.Int64
	deadline       time.Time // establishment deadline override
}

func (s *singleConn) touch() { s.lastActivity.Store(time.Now().UnixNano()) }

func (s *singleConn) setDGHandler(h func([]byte)) {
	s.dgMu.Lock()
	s.dgHandler = h
	pending := s.pendingDG
	s.pendingDG = nil
	s.pendingDGBytes = 0
	s.dgMu.Unlock()
	if h != nil {
		for _, dg := range pending {
			h(dg)
		}
	}
}

// bufferPreStatusDG holds a datagram that arrived
// before STATUS for delivery once a handler registers,
// bounded like the pre-STATUS data buffer. With a
// handler already registered it delivers directly.
func (s *singleConn) bufferPreStatusDG(data []byte) error {
	s.dgMu.Lock()
	h := s.dgHandler
	if h == nil {
		if len(s.pendingDG) >= 256 ||
			s.pendingDGBytes+len(data) > 2<<20 {
			s.dgMu.Unlock()
			return errors.New(
				"pre-STATUS datagrams exceed cap")
		}
		s.pendingDG = append(s.pendingDG, data)
		s.pendingDGBytes += len(data)
	}
	s.dgMu.Unlock()
	if h != nil {
		h(data)
	}
	return nil
}

func (s *singleConn) getDGHandler() func([]byte) {
	s.dgMu.Lock()
	defer s.dgMu.Unlock()
	return s.dgHandler
}

func (s *singleConn) setOnDead(f func()) {
	s.dgMu.Lock()
	s.onDead = f
	s.dgMu.Unlock()
	if s.closed.Load() && f != nil {
		s.deadOnce.Do(f)
	}
}

// idleWatchdog keeps the read deadline at lastActivity+idleTimeout so
// activity in either direction (including upload-only) holds the
// session, while a fully idle session still expires.
func (s *singleConn) idleWatchdog() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for range tick.C {
		if s.closed.Load() {
			return
		}
		last := time.Unix(0, s.lastActivity.Load())
		_ = s.conn.SetReadDeadline(last.Add(idleTimeout()))
	}
}

func (s *singleConn) readRecord() (byte, []byte, error) {
	if s.recvSeq >= seqCeiling {
		return 0, nil, errSeqExhausted
	}
	if !s.deadline.IsZero() {
		_ = s.conn.SetReadDeadline(s.deadline)
	} else {
		last := time.Unix(0, s.lastActivity.Load())
		_ = s.conn.SetReadDeadline(last.Add(idleTimeout()))
	}
	var hdr [2]byte
	if _, err := io.ReadFull(s.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	ln := int(binary.BigEndian.Uint16(hdr[:]))
	if ln < 16+3 || ln > recordWireCap(modeSingle) {
		return 0, nil, fmt.Errorf("bad record length %d", ln)
	}
	body := make([]byte, ln)
	if _, err := io.ReadFull(s.br, body); err != nil {
		return 0, nil, err
	}
	// TCP single mode has no early server-to-client data:
	// every record after the reply, STATUS and DATA alike,
	// must open under the FS keys. A record sealed under
	// the early keys fails here and closes the session
	// instead of being buffered for delivery.
	typ, data, err := openRecordPt(body, s.ks.s2c, s.ks.s2cIV, s.recvSeq, modeSingle)
	if err != nil {
		return 0, nil, errors.New("record decrypt failed")
	}
	// Record shape is validated here so every consumer
	// sees the same verdict: an unknown type, a FIN
	// carrying payload, an oversized RST payload, or a
	// STATUS that is not one byte closes the session
	// instead of being ignored by one path and acted
	// on by another.
	switch typ {
	case recData, recUDPDG:
	case recFIN:
		if len(data) != 0 {
			return 0, nil, errors.New("FIN with payload")
		}
	case recRST:
		if len(data) > 1 {
			return 0, nil, errors.New("RST payload too large")
		}
	case recStatus:
		if len(data) != 1 {
			return 0, nil, errors.New("bad STATUS length")
		}
	default:
		return 0, nil, fmt.Errorf("unknown record type %d", typ)
	}
	s.recvSeq++
	if typ != recData || len(data) > 0 {
		s.touch()
	}
	return typ, data, nil
}

func (s *singleConn) sendRecord(typ byte, data []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.sendRecordLocked(typ, data)
}

func (s *singleConn) sendRecordLocked(typ byte, data []byte) error {
	if s.closed.Load() {
		return errors.New("closed")
	}
	if s.sendSeq >= seqCeiling {
		_ = s.conn.Close()
		return errSeqExhausted
	}
	out := sealRecord(nil, s.ks.c2s, s.ks.c2sIV, s.sendSeq, modeSingle, typ, data, &s.rng)
	s.sendSeq++
	_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.conn.Write(out)
	if err == nil && (typ != recData || len(data) > 0) {
		s.touch()
	}
	return err
}

func (s *singleConn) Read(p []byte) (int, error) {
	for len(s.readBuf) == 0 {
		if len(s.pending) > 0 {
			s.readBuf = s.pending[0]
			s.pendingBytes -= len(s.readBuf)
			s.pending = popFront(s.pending)
			continue
		}
		if s.eof {
			return 0, io.EOF
		}
		typ, data, err := s.readRecord()
		if err != nil {
			return 0, err
		}
		switch typ {
		case recData:
			if len(data) > 0 {
				s.readBuf = data
			}
		case recFIN:
			s.eof = true
			return 0, io.EOF
		case recRST:
			s.eof = true
			return 0, errors.New("reset by server")
		case recUDPDG:
			if h := s.getDGHandler(); h != nil {
				h(data)
			}
		default:
			// STATUS after establishment is ignored.
			// Unknown types never reach here:
			// readRecord refuses them.
		}
	}
	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

func (s *singleConn) Write(p []byte) (int, error) {
	if s.finSent.Load() {
		return 0, errors.New("write after FIN")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.finSent.Load() || s.closed.Load() {
		return 0, errors.New("write after FIN")
	}
	total := 0
	for len(p) > 0 {
		out := make([]byte, 0, 64<<10)
		for len(p) > 0 && len(out) < 48<<10 {
			if s.sendSeq >= seqCeiling {
				_ = s.conn.Close()
				return total, errSeqExhausted
			}
			n := len(p)
			if n > singleMaxData {
				n = singleMaxData
			}
			out = sealRecord(out, s.ks.c2s, s.ks.c2sIV, s.sendSeq, modeSingle, recData, p[:n], &s.rng)
			s.sendSeq++
			p = p[n:]
			total += n
		}
		_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := s.conn.Write(out); err != nil {
			return total, err
		}
		s.touch()
	}
	return total, nil
}

func (s *singleConn) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.finSent.Load() || s.closed.Load() {
		return nil
	}
	s.finSent.Store(true)
	return s.sendRecordLocked(recFIN, nil)
}

// CloseGraceful sends FIN if not sent, then closes without RST. Writes
// are synchronous in single mode, so nothing is queued to flush.
func (s *singleConn) CloseGraceful() error {
	if !s.finSent.Load() && !s.closed.Load() {
		_ = s.CloseWrite()
	}
	return s.closeConn()
}

func (s *singleConn) closeConn() error {
	if s.closed.Swap(true) {
		return nil
	}
	err := s.conn.Close()
	s.ks.retireEarly()
	s.ks.retireFS()
	s.dgMu.Lock()
	onDead := s.onDead
	s.dgMu.Unlock()
	if onDead != nil {
		s.deadOnce.Do(onDead)
	}
	return err
}

func (s *singleConn) Close() error {
	if s.closed.Load() {
		return nil
	}
	if !s.finSent.Load() {
		// Best-effort RST without blocking behind a stuck Write. The
		// goroutine owns the lock/unlock pair either way.
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.wmu.Lock()
			defer s.wmu.Unlock()
			if !s.closed.Load() && s.ks.c2s != nil && s.sendSeq < seqCeiling {
				out := sealRecord(nil, s.ks.c2s, s.ks.c2sIV, s.sendSeq, modeSingle, recRST, nil, &s.rng)
				s.sendSeq++
				_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = s.conn.Write(out)
			}
		}()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
	}
	return s.closeConn()
}

// establishSingle dials a single-mode session. target is atyp+addr+port, or
// empty for an associate-only session. Waits for STATUS unless waitStatus
// is false (not used for honest replies).
func establishSingle(target []byte) (*singleConn, error) {
	c, err := dialServerTCP()
	if err != nil {
		return nil, err
	}
	h, err := makeHello(transportTCP, modeSingle)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	defer h.discard()
	seed, err := randSeed()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	s := &singleConn{conn: c, br: bufio.NewReaderSize(c, 64<<10), ks: h.ks,
		rng: seed}
	s.touch()
	// Hello + early target record in one write (0-RTT dial when ticket valid).
	out := append(append([]byte(nil), h.helloC...), h.tag...)
	out = h.ks.sealHelloRecord(out, 0, modeSingle, recData, target, &s.rng)
	if out == nil {
		_ = c.Close()
		return nil, errors.New("hello keys retired")
	}
	_ = c.SetWriteDeadline(time.Now().Add(dialTimeout))
	if _, err := c.Write(out); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(statusTimeout))
	reply := make([]byte, replyFixedLen)
	if _, err := io.ReadFull(s.br, reply); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("handshake reply: %w", err)
	}
	earlyAccepted, replyPad, err := h.verifyReply(reply, nil)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	// Shaped padding follows the reply tag; consume it before the
	// record stream starts.
	if _, err := io.CopyN(io.Discard, s.br, int64(replyPad)); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("handshake reply padding: %w", err)
	}
	// The early and hello keys have no further use on
	// TCP: the early record is sent, and no early
	// server-to-client data exists in single mode.
	h.ks.retireEarly()
	if earlyAccepted {
		// FS proof right after the reply: an empty DATA record under
		// FS keys, so a download-only session is not held at the
		// early cap. Receivers ignore empty DATA as zero bytes.
		if err := s.sendRecord(recData, nil); err != nil {
			_ = c.Close()
			return nil, err
		}
	} else {
		// Target resent under FS keys is itself the FS proof.
		if err := s.sendRecord(recData, target); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	// Wait for STATUS, buffering any FS data that races ahead of it.
	deadline := time.Now().Add(statusTimeout)
	s.deadline = deadline
	defer func() { s.deadline = time.Time{} }()
	for {
		typ, data, err := s.readRecord()
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("waiting for target status: %w", err)
		}
		switch typ {
		case recStatus:
			if len(data) != 1 {
				_ = c.Close()
				return nil, errors.New("bad STATUS length")
			}
			if data[0] != 0 {
				_ = c.Close()
				return nil, &statusError{code: clampStatus(data[0])}
			}
			s.ks.retireEarly()
			s.touch()
			go s.idleWatchdog()
			return s, nil
		case recData:
			if len(data) > 0 {
				if s.pendingBytes+len(data) > 2<<20 || len(s.pending) >= maxQueueChunks {
					_ = c.Close()
					return nil, errors.New("pre-STATUS data exceeds cap")
				}
				s.pending = append(s.pending, data)
				s.pendingBytes += len(data)
			}
		case recFIN, recRST:
			_ = c.Close()
			return nil, &statusError{code: 1}
		case recUDPDG:
			// No handler can be registered yet, so
			// the datagram is held for registration
			// instead of dropped.
			if err := s.bufferPreStatusDG(data); err != nil {
				_ = c.Close()
				return nil, err
			}
		default:
			_ = c.Close()
			return nil, fmt.Errorf(
				"unknown record type %d", typ)
		}
	}
}

// --- mux trunk ---

type dgSink interface {
	deliverDG([]byte)
	carrierDead()
}

type muxStream struct {
	trunk *muxTrunk
	id    uint32

	mu         sync.Mutex
	changed    chan struct{}
	inQ        [][]byte
	inBytes    int
	readBuf    []byte
	recvFIN    bool
	dead       bool
	outQ       [][]byte
	outBytes   int
	outFIN     bool
	finSent    bool
	finFlushed bool // FIN batch actually written to the trunk socket
	credit     int64
	recvTgt    int64
	// recvCeil is the acceptance ceiling for inbound
	// DATA: queued bytes plus credit already granted
	// to the sender and not yet earned back. Decay
	// shrinks recvTgt, the window charged to the
	// promised sum, toward its target immediately by
	// the unused part of the window, while recvCeil
	// keeps accepting data sent against credit
	// granted before the shrink; withholding earned
	// credit and the decay clock then lower recvCeil
	// toward recvTgt, so a trickle or idle sender's
	// unused credit expires over time instead of
	// holding the ceiling at the consumption rate.
	// Zero means recvTgt (streams built without it).
	recvCeil int64
	// ceilPromised is the sender window actually
	// granted: the initial window plus growth credit,
	// less credit withheld on grants and less what
	// the decay clock retires. No negative WIN exists
	// to recall granted credit, so inbound data is
	// parked up to ceilPromised instead of resetting
	// an honest stream for using credit it was given.
	// The promised sum charges the larger of recvTgt
	// and ceilPromised until withholding or the decay
	// clock retires the promise: shrinking recvTgt
	// alone must not free budget for other streams to
	// promise against, or the sum of parkable windows
	// passes the trunk queue cap and an honest burst
	// inside granted credit is refused at the cap.
	ceilPromised int64
	// chargedWin is the amount currently charged to
	// the trunk promised sum for this stream: the
	// larger of recvTgt and ceilPromised while
	// recvCounted stands.
	chargedWin int64
	// recvCounted marks the stream's window as
	// charged to the trunk promised-window sum.
	recvCounted bool
	growthRead  int64 // totalRead at the last window growth
	growthAt    time.Time
	// decayTarget is the receive window a trickle or
	// fair-share decay is shrinking toward by
	// withholding earned credit and by the decay
	// clock; zero means no decay in progress.
	// receivedSince and lastAssess pace the
	// assessment, recvRate is its last measured
	// received rate, decayCarry carries the scaled
	// fractional remainder of withholding across
	// grants so tiny reads cannot evade it, and
	// decayCeilAt is when the ceiling clock last
	// applied (or anchored) for the standing target.
	decayTarget int64
	decayCarry  int64
	decayCeilAt time.Time
	// decayStale marks a decay target set before an
	// idle gap: the rate that shaped it describes
	// the period before the gap, so the first
	// assessment after resumed traffic may raise or
	// clear it on sustained rate instead of only
	// ever moving it down.
	decayStale    bool
	receivedSince int64
	lastAssess    time.Time
	recvRate      float64
	consumed      int64 // bytes delivered since last WIN grant
	grantTmr      *time.Timer
	totalRead     int64
	totalWritten  int64
	openRes       chan byte
	openDone      bool
	synSent       bool
	deficit       int
	sentFrames    int // DATA/FIN frames written; 0 = new stream
	lastRead      atomic.Int64
	lastWrite     atomic.Int64
	// Bulk-rate sampling for pool selection, updated by bulkStreams.
	bulkPrevTotal   int64
	bulkPrevWritten int64
	bulkPrevAt      time.Time
}

func (s *muxStream) notifyLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// fairRecvTgt is one stream's fair share of the trunk
// queue budget: the budget less a headroom reserve,
// divided by the live stream count with a floor of
// four, capped at the maximum window and floored at
// the minimum. The divisor floor keeps a lone stream
// from promising itself the whole budget, and the
// reserve keeps the sum of fair windows inside the
// queue cap, so a sender obeying its credit is never
// reset for trunk queue overflow by windows this
// client granted: four streams at the old fixed
// quarter share promised exactly the whole 64MiB cap,
// and the next in-credit DATA frame past a full queue
// killed its stream.
func (t *muxTrunk) fairRecvTgt() int64 {
	n := t.liveStreams.Load()
	// Divide by active streams while the sweep's
	// count is fresh: idle streams hold only their
	// decayed minimum promise, which the growth
	// claim charges against the budget, so counting
	// them again in the divisor shrank a lone bulk
	// stream beside a crowd of idle ones to a
	// fraction of its share. A stale count falls
	// back to the live count.
	if at := t.activeStreamsAt.Load(); at != 0 &&
		time.Since(time.Unix(0, at)) < 30*time.Second {
		if active := t.activeStreams.Load(); active > 0 &&
			active < n {
			n = active
		}
	}
	if n < 4 {
		n = 4
	}
	fair := int64(muxRecvBudget) / n
	if fair > muxMaxWin {
		fair = muxMaxWin
	}
	if fair < muxMinWin {
		fair = muxMinWin
	}
	return fair
}

// initialRecvWin is the receive window a new stream
// promises the sender, given n live streams including
// the new one. It is at most the initial window and at
// most the fair share at that count, and it leaves the
// minimum window for every stream slot still free:
// a fair share computed only from the current count
// lets early streams promise the full initial window
// each, so the promised sum passes the queue budget
// long before the count reaches the point where the
// fair share shrinks below the initial window, and
// in-credit DATA then overflows the trunk queue. The
// promised sum of streams already open is charged
// against the same budget, and autotune growth claims
// against the same bound, so the floor here is always
// covered by the reserve earlier windows left.
func (t *muxTrunk) initialRecvWin(n int64) int64 {
	win := int64(muxInitWin)
	div := n
	if div < 4 {
		div = 4
	}
	if fair := int64(muxRecvBudget) / div; fair < win {
		win = fair
	}
	future := int64(muxMaxStreams) - n
	if future < 0 {
		future = 0
	}
	avail := int64(muxRecvBudget) -
		t.promisedRecv.Load() - future*int64(muxMinWin)
	if avail < win {
		win = avail
	}
	if win < muxMinWin {
		win = muxMinWin
	}
	return win
}

// ceilLocked is the inbound acceptance ceiling,
// never below the charged window. Caller holds s.mu.
func (s *muxStream) ceilLocked() int64 {
	if s.recvCeil < s.recvTgt {
		return s.recvTgt
	}
	return s.recvCeil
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

// syncChargedLocked moves the promised sum to the
// larger of recvTgt and ceilPromised: budget returns
// only as the promise itself retires, never when the
// charged window alone shrinks under it. Caller
// holds s.mu.
func (s *muxStream) syncChargedLocked() {
	if !s.recvCounted {
		return
	}
	want := s.recvTgt
	if s.ceilPromised > want {
		want = s.ceilPromised
	}
	if want != s.chargedWin {
		s.trunk.promisedRecv.Add(want - s.chargedWin)
		s.chargedWin = want
	}
}

// shrinkTgtLocked lowers the window toward target
// immediately, by at most the unused part of the
// window: queued bytes stay charged, and the
// acceptance ceiling is untouched, so data sent
// against credit granted before the shrink still
// lands. The promised sum follows only where the
// granted promise has already retired to the new
// window. Caller holds s.mu.
func (s *muxStream) shrinkTgtLocked(target int64) {
	if target < int64(s.inBytes) {
		target = int64(s.inBytes)
	}
	if s.recvTgt > target {
		s.recvCeil = s.ceilLocked()
		s.recvTgt = target
	}
	s.syncChargedLocked()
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
	floor := s.decayTarget
	if int64(s.inBytes) > floor {
		floor = int64(s.inBytes)
	}
	if !s.decayStale {
		s.shrinkTgtLocked(floor)
	}
	if s.recvTgt > floor {
		floor = s.recvTgt
	}
	ceil := s.ceilLocked()
	promised := s.promisedLocked()
	if promised <= floor {
		s.decayCeilAt = now
		return
	}
	// The clock retires the granted promise with the
	// ceiling, by the same halving of each excess
	// over the floor, and the promised sum follows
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
		s.recvCeil = newCeil
	}
	if s.ceilPromised > newPromised {
		s.ceilPromised = newPromised
	}
	s.syncChargedLocked()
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

// grantLocked turns earned-but-ungranted credit
// (s.consumed) into the WIN grant to send, applying
// decay withholding and autotune growth. Caller holds
// s.mu and has decided a grant is due; the returned
// grant may be smaller than the earned credit, never
// larger except by a growth step. Decay shrinks the
// charged window toward its target immediately by
// the unused part, so a trickle sender does not hold
// its share of the promised sum at the consumption
// rate; credit already granted stays usable through
// the acceptance ceiling, which withholding earned
// credit and the decay clock lower toward the
// charged window.
func (s *muxStream) grantLocked(now time.Time) int64 {
	grant := s.consumed
	s.consumed = 0
	if s.dead {
		// The promised window was released at
		// teardown; a grant racing it must not move
		// recvTgt or the promised sum again. Both
		// callers discard a dead stream's grant.
		return 0
	}
	if s.recvFIN {
		// The sender is done: withholding credit
		// from a closing stream only delays its
		// teardown.
		s.decayTarget = 0
		s.decayCarry = 0
		s.decayCeilAt = time.Time{}
		s.decayStale = false
		return grant
	}
	fair := s.trunk.fairRecvTgt()
	// Assessment, at most once a second: a window far
	// above the fair share, or one whose sender uses
	// only a small slice of it per second, decays
	// toward the lower of half the window and the
	// fair share. The target only moves down while
	// decay runs, so the promised sum shrinks
	// monotonically; renewed activity does not disarm
	// it, and the rate floor shapes a newly set target
	// only, keeping an active stream a window far
	// above its BDP. A target set before an idle gap
	// is the exception: it was shaped by the rate
	// before the gap, so the first assessment on
	// resumed traffic may raise or clear it when the
	// sustained rate proves the window is filling a
	// path, instead of halving grants toward a stale
	// target long after bulk resumed.
	if s.lastAssess.IsZero() {
		s.lastAssess = now
		s.receivedSince = 0
	} else if elapsed := now.Sub(s.lastAssess); elapsed > 10*time.Second {
		// No grant for an idle interval: the
		// counters describe the period before the
		// gap, not a trickle second, so assessing
		// decay on the first grant after it
		// withholds credit from a restarting
		// sender on stale evidence. Restart the
		// assessment window and mark any standing
		// decay target stale for the assessment
		// that follows resumed traffic.
		s.receivedSince = 0
		s.recvRate = 0
		s.lastAssess = now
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
		if s.promisedLocked() > fair &&
			(s.decayTarget == 0 || fair < s.decayTarget) {
			s.decayTarget = fair
			s.decayStale = true
		}
	} else if elapsed >= time.Second {
		s.recvRate = float64(s.receivedSince) /
			elapsed.Seconds()
		// The assessment judges the promised window,
		// the window the sender actually holds, not
		// the charged window or ceiling decay may
		// already have shrunk below it.
		ceil := s.promisedLocked()
		var desired int64
		switch {
		case ceil > muxMinWin &&
			s.recvRate < float64(ceil)/2:
			desired = ceil / 2
			floor := int64(2 * s.recvRate)
			if rtt := s.trunk.grantRTT(now); rtt > 0 {
				if bdp := int64(4 * s.recvRate *
					rtt.Seconds()); bdp > floor {
					floor = bdp
				}
			}
			if desired < floor {
				desired = floor
			}
			if desired > fair {
				desired = fair
			}
		case ceil > fair:
			desired = fair
		}
		if s.decayStale &&
			s.recvRate*2 >= float64(ceil) &&
			ceil <= fair {
			// Sustained rate uses at least half
			// the window per second: the window
			// is filling a path, and the stale
			// target has no claim left.
			s.decayTarget = 0
			s.decayCarry = 0
			desired = 0
		}
		if desired > 0 {
			if desired < muxMinWin {
				desired = muxMinWin
			}
			if desired < ceil &&
				(s.decayTarget == 0 ||
					desired < s.decayTarget ||
					s.decayStale) {
				// A stale target rises to the
				// rate-floored desired value;
				// a current one only moves down.
				s.decayTarget = desired
			} else if s.decayStale &&
				desired >= ceil {
				s.decayTarget = 0
				s.decayCarry = 0
			}
		}
		s.decayStale = false
		s.receivedSince = 0
		s.lastAssess = now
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
		s.shrinkTgtLocked(s.decayTarget)
	}
	s.decayCeilLocked(now)
	if s.decayTarget > 0 && s.promisedLocked() > s.decayTarget &&
		grant > 0 {
		withhold := s.promisedLocked() - s.decayTarget
		if withhold > grant {
			withhold = grant
		}
		// Withholding is a smooth share of the earned
		// grant by measured rate (decayShareMilli):
		// the whole grant at trickle rates, half at
		// bulk rates. A bulk sender on a long path
		// reads as a trickle against its autotuned
		// window, and withholding every earned byte
		// would drain its credit and stall it at the
		// capped rate; the half floor shrinks the
		// window while credit keeps flowing. The
		// share is carried fractionally across
		// grants, in thousandths, so tiny reads
		// cannot evade it.
		scaled := grant*decayShareMilli(s.recvRate, s.decayStale) +
			s.decayCarry
		if cap := scaled / 1000; withhold > cap {
			withhold = cap
		}
		s.decayCarry = scaled % 1000
		promised := s.promisedLocked()
		if promised-withhold < int64(s.inBytes) {
			withhold = promised - int64(s.inBytes)
		}
		if withhold > 0 {
			// Withholding first retires promise
			// standing above the ceiling; only
			// the remainder lowers the ceiling
			// itself, never below queued bytes.
			if drop := withhold -
				(promised - s.ceilLocked()); drop > 0 {
				s.recvCeil = s.ceilLocked() - drop
			}
			grant -= withhold
			// Withheld credit recalls sender
			// window, so the promise follows it
			// down and the promised sum returns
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
			if floor := s.recvTgt - withhold; floor > s.decayTarget {
				s.shrinkTgtLocked(floor)
			} else {
				s.shrinkTgtLocked(s.decayTarget)
			}
			s.syncChargedLocked()
		}
	}
	if s.decayTarget > 0 && s.promisedLocked() <= s.decayTarget {
		s.decayTarget = 0
		s.decayCarry = 0
		s.decayCeilAt = time.Time{}
		s.decayStale = false
		// Regrowth needs fresh sustained demand,
		// not activity accumulated while shrinking.
		s.growthRead = s.totalRead
		s.growthAt = now
		s.receivedSince = 0
		s.lastAssess = now
	}
	// Autotune growth: the queue drained while bulk is
	// flowing, so the application is keeping up and
	// the window paces the sender. Growth needs half
	// the current target drained since the last
	// growth, so the target at most doubles per
	// half-target of reads. It is capped at the fair
	// share and at a few BDPs of the measured read
	// rate (a window far above rate*RTT only promises
	// credit the sender cannot clock; a
	// window-limited stream reads at recvTgt/RTT, so
	// the BDP cap sits above the doubling step and
	// never binds its growth), floored at the minimum
	// window so a small BDP still caps growth instead
	// of leaving the fair share as the only ceiling
	// for the decay assessment to halve back from,
	// and never runs while decay does: regrowth
	// between withholding grants would undo the
	// monotonic shrink.
	if s.decayTarget == 0 &&
		len(s.inQ) == 0 && len(s.readBuf) == 0 &&
		s.recvTgt < muxMaxWin &&
		s.totalRead-s.growthRead >= s.recvTgt/2 &&
		s.trunk.queued.Load() < muxTrunkQueueCap {
		if !s.growthAt.IsZero() &&
			now.Sub(s.growthAt) > 10*time.Second {
			// The anchor predates an idle or
			// trickle stretch: a rate averaged
			// over it understates resumed bulk
			// by the length of the stretch, so
			// the BDP cap would pin the window
			// near the floor for as long again.
			// Re-anchor here; growth then needs
			// half the target drained at the
			// resumed rate, which bulk proves
			// in well under a second.
			s.growthRead = s.totalRead
			s.growthAt = now
		} else {
			capTgt := fair
			if rtt := s.trunk.grantRTT(now); rtt > 0 &&
				!s.growthAt.IsZero() {
				if dt := now.Sub(s.growthAt).Seconds(); dt > 0 {
					rate := float64(s.totalRead-s.growthRead) / dt
					bdpCap := int64(4 * rate * rtt.Seconds())
					if bdpCap < muxMinWin {
						bdpCap = muxMinWin
					}
					if bdpCap < capTgt {
						capTgt = bdpCap
					}
				}
			}
			newTgt := s.recvTgt * 2
			if newTgt > capTgt {
				newTgt = capTgt
			}
			if newTgt > s.recvTgt {
				// Claim the growth against the
				// promised budget, leaving the
				// minimum window for every free
				// stream slot: growth to the fair
				// share alone lets early streams
				// promise the whole budget, and
				// later opens at the floor then
				// push the promised sum past the
				// queue cap, resetting streams
				// for in-credit DATA. The claim
				// and stream admission share
				// promisedMu, so the bound holds
				// however they race. The reserve
				// alone must not pin an active
				// stream at the minimum while
				// incumbents hold windows they
				// are not using, so growth may
				// spend the reserve down to half
				// the fair share, but only within
				// the headroom the queue cap
				// leaves after the minimum for
				// every free slot: spending it
				// against the budget alone lets
				// the promised sum plus those
				// future minimums pass the cap,
				// and the admissions that follow
				// then promise past it. The claim
				// is measured from the charged
				// promise, not recvTgt: growth
				// back up to a promise still
				// standing costs no budget, and
				// growth past it claims only the
				// excess.
				s.trunk.promisedMu.Lock()
				if s.recvCounted {
					free := int64(muxMaxStreams) -
						s.trunk.liveStreams.Load()
					if free < 0 {
						free = 0
					}
					promised := s.trunk.promisedRecv.Load()
					avail := int64(muxRecvBudget) -
						promised -
						free*int64(muxMinWin)
					maxTgt := s.chargedWin + avail
					if floorTgt := fair / 2; maxTgt < floorTgt {
						headroomTgt := s.chargedWin +
							int64(muxTrunkQueueCap) -
							promised -
							free*int64(muxMinWin)
						if headroomTgt > maxTgt {
							maxTgt = headroomTgt
						}
						if maxTgt > floorTgt {
							maxTgt = floorTgt
						}
					}
					if newTgt > maxTgt {
						newTgt = maxTgt
					}
				}
				if newTgt > s.recvTgt {
					// Growth back toward a
					// promise decay shrank the
					// window below grants no new
					// credit: the sender already
					// holds it. Only growth past
					// the promise grants, and the
					// ceiling rises to accept what
					// the sender may already send.
					if promised := s.promisedLocked(); newTgt > promised {
						grant += newTgt - promised
						s.ceilPromised = newTgt
					}
					if newTgt > s.ceilLocked() {
						s.recvCeil = newTgt
					}
					s.recvTgt = newTgt
					s.syncChargedLocked()
					s.growthRead = s.totalRead
					s.growthAt = now
				}
				s.trunk.promisedMu.Unlock()
			}
		}
	}
	return grant
}

// muxIdleWindowAfter is how long a stream must be
// quiet in both directions before admission pressure
// may decay its receive window.
const muxIdleWindowAfter = 10 * time.Second

// reclaimIdleWindows decays idle streams' receive
// windows without waiting for their next grant: a
// stream that burst to a maxed window and then went
// quiet otherwise holds that share of the promised
// budget indefinitely, since decay assessment runs
// only on grants the idle stream never makes, and a
// new bulk stream stays at the minimum window the
// incumbents left it. The window shrinks
// immediately toward the minimum by its unused part,
// never below queued bytes, and the acceptance
// ceiling and granted promise decay on the clock
// toward the fair share, anchored when the stream
// went idle, so unused credit does not stand at its
// granted size through the idle stretch and the
// promised sum returns only the retired part; the
// fair share is recorded as a
// stale decay target, so a stream that wakes is
// withheld toward its fair share, at most half its
// earned credit until sustained rate judges the
// target, rather than punished down to the minimum
// in usable credit. The sweep also runs the ceiling
// clock for an active stream with a decay target
// standing whose grants are too rare to apply it.
// Admission and the keepalive tick run the sweep
// rate-limited; the snapshot is taken under the
// trunk lock and each stream is then judged under
// its own lock, with activity rechecked there, so a
// stream that woke between the snapshot and its turn
// keeps its window.
func (t *muxTrunk) reclaimIdleWindows(now time.Time) int64 {
	t.mu.Lock()
	streams := make([]*muxStream, 0, len(t.streams))
	for _, s := range t.streams {
		streams = append(streams, s)
	}
	t.mu.Unlock()
	var active int64
	for _, s := range streams {
		last := s.lastRead.Load()
		if written := s.lastWrite.Load(); written > last {
			last = written
		}
		// Active means recent activity or standing
		// demand: queued bytes either way, or credit
		// earned and not yet granted. A zero
		// timestamp with none of those is no
		// evidence of activity at all; counting it
		// active forever shrank the fair share
		// beside streams that never moved, and
		// exempted their windows from decay.
		s.mu.Lock()
		demand := s.inBytes > 0 || s.outBytes > 0 ||
			s.consumed > 0
		s.mu.Unlock()
		if demand ||
			(last != 0 &&
				now.Sub(time.Unix(0, last)) <
					muxIdleWindowAfter) {
			active++
		}
	}
	t.activeStreams.Store(active)
	t.activeStreamsAt.Store(now.UnixNano())
	fair := t.fairRecvTgt()
	var freed int64
	for _, s := range streams {
		s.mu.Lock()
		last := s.lastRead.Load()
		if written := s.lastWrite.Load(); written > last {
			last = written
		}
		demand := s.inBytes > 0 || s.outBytes > 0 ||
			s.consumed > 0
		idle := !demand &&
			(last == 0 ||
				now.Sub(time.Unix(0, last)) >=
					muxIdleWindowAfter)
		if s.dead || s.recvFIN {
			s.mu.Unlock()
			continue
		}
		if !idle {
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
		if s.recvTgt <= muxMinWin &&
			s.promisedLocked() <= fair {
			s.mu.Unlock()
			continue
		}
		// Immediate shrink takes the unused part of
		// the window, floored at the minimum window
		// and at the queued bytes the sender already
		// filled. The promised sum moves only with
		// the promise the clock below retires.
		floor := int64(muxMinWin)
		if int64(s.inBytes) > floor {
			floor = int64(s.inBytes)
		}
		chargedBefore := s.chargedWin
		decayed := false
		if s.recvTgt > floor {
			s.recvCeil = s.ceilLocked()
			s.recvTgt = floor
			s.syncChargedLocked()
			decayed = true
		}
		if fair < s.promisedLocked() &&
			(s.decayTarget == 0 || fair < s.decayTarget) {
			s.decayTarget = fair
			decayed = true
		}
		if s.decayTarget > 0 && s.decayTarget < s.promisedLocked() {
			// A target standing from before the idle
			// gap is judged on resumed rate, not
			// treated as current evidence.
			s.decayStale = true
			decayed = true
			// The ceiling clock runs from when the
			// stream went idle, not from this
			// sweep: a first sweep an hour into the
			// idle stretch applies the hour, so the
			// ceiling a waking sender can burst
			// against is already near its fair
			// share.
			if s.decayCeilAt.IsZero() {
				if last == 0 {
					// No activity stamp: the
					// idle stretch is at least
					// the idle window, so the
					// clock starts that far
					// back instead of at the
					// epoch.
					s.decayCeilAt = now.Add(
						-muxIdleWindowAfter)
				} else {
					s.decayCeilAt = time.Unix(0, last).
						Add(muxIdleWindowAfter)
				}
			}
			s.decayCeilLocked(now)
		}
		if s.chargedWin < chargedBefore {
			freed += chargedBefore - s.chargedWin
		}
		if decayed {
			// Regrowth and reassessment need fresh
			// demand, not activity from before the
			// idle stretch.
			s.receivedSince = 0
			s.recvRate = 0
			s.lastAssess = now
			s.growthRead = s.totalRead
			s.growthAt = now
		}
		s.mu.Unlock()
	}
	return freed
}

// sweepIdleWindows runs reclaimIdleWindows at most
// once a second however many admissions ask, so a
// burst of opens does not rescan every stream.
func (t *muxTrunk) sweepIdleWindows(now time.Time) {
	for {
		last := t.lastIdleSweep.Load()
		if last != 0 &&
			now.UnixNano()-last < int64(time.Second) {
			return
		}
		if t.lastIdleSweep.CompareAndSwap(
			last, now.UnixNano()) {
			break
		}
	}
	t.reclaimIdleWindows(now)
}

func (s *muxStream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if len(s.readBuf) == 0 && len(s.inQ) > 0 {
			s.readBuf = s.inQ[0]
			s.inQ = popFront(s.inQ)
		}
		if len(s.readBuf) > 0 {
			// Return everything already queued that
			// fits, not one frame-sized chunk: the
			// pump reads with a 64KiB buffer, and a
			// chunk-at-a-time return made it cycle
			// per frame and earned credit back in
			// frame-sized pieces. Nothing waits for
			// more to arrive.
			n := copy(p, s.readBuf)
			s.readBuf = s.readBuf[n:]
			for n < len(p) && len(s.inQ) > 0 {
				chunk := s.inQ[0]
				m := copy(p[n:], chunk)
				n += m
				if m == len(chunk) {
					s.inQ = popFront(s.inQ)
				} else {
					s.readBuf = chunk[m:]
					s.inQ = popFront(s.inQ)
				}
			}
			s.inBytes -= n
			s.trunk.queued.Add(-int64(n))
			s.consumed += int64(n)
			s.totalRead += int64(n)
			s.lastRead.Store(time.Now().UnixNano())
			grant := int64(0)
			// Grant in 16KiB quanta: a peer writer sending in
			// small bursts waits on credit return each cycle, so
			// a large quantum turns into burst-then-stall. WIN
			// overhead stays proportional (~0.5% of download).
			// grantLocked applies decay withholding and
			// autotune growth to the earned credit.
			if s.consumed >= 16<<10 || (len(s.inQ) == 0 && len(s.readBuf) == 0 && s.consumed >= 8<<10) {
				grant = s.grantLocked(time.Now())
			}
			if s.consumed > 0 && s.grantTmr == nil && !s.dead {
				s.grantTmr = time.AfterFunc(2*time.Millisecond, func() {
					s.mu.Lock()
					s.grantTmr = nil
					g := s.grantLocked(time.Now())
					dead := s.dead
					s.mu.Unlock()
					if g > 0 && !dead {
						s.trunk.sendWINFor(s.id, uint32(g), s)
					}
				})
			}
			dead := s.dead
			s.mu.Unlock()
			if grant > 0 && !dead {
				s.trunk.sendWINFor(s.id, uint32(grant), s)
			}
			return n, nil
		}
		if s.recvFIN {
			s.mu.Unlock()
			return 0, io.EOF
		}
		if s.dead {
			s.mu.Unlock()
			return 0, errors.New("stream closed")
		}
		ch := s.changed
		s.mu.Unlock()
		<-ch
	}
}

func (s *muxStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		s.mu.Lock()
		for !s.dead && !s.outFIN && (s.credit <= 0 || s.outBytes >= muxStreamOutCap ||
			len(s.outQ) >= maxQueueChunks) {
			ch := s.changed
			s.mu.Unlock()
			<-ch
			s.mu.Lock()
		}
		if s.dead {
			s.mu.Unlock()
			return total, errors.New("stream closed")
		}
		if s.outFIN || s.finSent {
			s.mu.Unlock()
			return total, errors.New("write after FIN")
		}
		n := len(p)
		if n > muxMaxFrame-muxFrameHdr {
			n = muxMaxFrame - muxFrameHdr
		}
		if int64(n) > s.credit {
			n = int(s.credit)
		}
		if room := muxStreamOutCap - s.outBytes; n > room {
			n = room
		}
		s.credit -= int64(n)
		chunk := append([]byte(nil), p[:n]...)
		s.outQ = append(s.outQ, chunk)
		s.outBytes += n
		s.totalWritten += int64(n)
		s.lastWrite.Store(time.Now().UnixNano())
		s.mu.Unlock()
		s.trunk.wakeWriter()
		p = p[n:]
		total += n
	}
	return total, nil
}

func (s *muxStream) CloseWrite() error {
	s.mu.Lock()
	if !s.outFIN && !s.dead {
		s.outFIN = true
		s.notifyLocked()
	}
	s.mu.Unlock()
	s.trunk.wakeWriter()
	return nil
}

func (s *muxStream) Close() error {
	s.trunk.killStream(s, true)
	return nil
}

// CloseGraceful flushes queued DATA+FIN through the trunk writer before
// removing the stream. RST is sent only if the flush did not complete;
// a clean FIN/FIN exchange emits no RST.
func (s *muxStream) CloseGraceful() error {
	t := s.trunk
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		return nil
	}
	s.outFIN = true
	s.notifyLocked()
	s.mu.Unlock()
	t.wakeWriter()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		flushed := s.finFlushed && len(s.outQ) == 0
		dead := s.dead
		ch := s.changed
		s.mu.Unlock()
		if flushed || dead || t.dead.Load() || time.Now().After(deadline) {
			break
		}
		select {
		case <-ch:
		case <-time.After(50 * time.Millisecond):
		}
	}
	s.mu.Lock()
	flushed := s.finFlushed && len(s.outQ) == 0
	s.mu.Unlock()
	t.killStream(s, !flushed)
	return nil
}

// killLocal marks the stream dead, refunds queued bytes, wakes pumps.
// Returns true if this call performed the transition.
func (s *muxStream) killLocal(openCode byte) bool {
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		return false
	}
	s.dead = true
	if s.grantTmr != nil {
		s.grantTmr.Stop()
		s.grantTmr = nil
	}
	refund := int64(s.inBytes)
	if s.recvCounted {
		s.recvCounted = false
		charged := s.chargedWin
		if charged == 0 {
			charged = s.recvTgt
			if s.ceilPromised > charged {
				charged = s.ceilPromised
			}
		}
		s.chargedWin = 0
		s.trunk.promisedRecv.Add(-charged)
	}
	s.inQ = nil
	s.readBuf = nil
	s.inBytes = 0
	s.outQ = nil
	s.outBytes = 0
	if !s.openDone {
		s.openDone = true
		select {
		case s.openRes <- openCode:
		default:
		}
	}
	s.notifyLocked()
	s.mu.Unlock()
	if refund != 0 {
		s.trunk.queued.Add(-refund)
	}
	return true
}

func (s *muxStream) pushInbound(data []byte, fin bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead || s.recvFIN {
		return false
	}
	if len(data) > 0 {
		// Data inside credit already granted parks
		// up to the promised ceiling even when the
		// decay clock has lowered the acceptance
		// ceiling below it: the sender cannot be
		// recalled, and resetting it for an honest
		// burst loses the stream. Past the promised
		// ceiling, or past the trunk queue cap that
		// bounds total parked bytes, the frame is
		// over-credit and refused as before.
		limit := s.ceilLocked()
		if s.ceilPromised > limit {
			limit = s.ceilPromised
		}
		if int64(s.inBytes+len(data)) > limit+(16<<10) ||
			s.trunk.queued.Load()+int64(len(data)) > muxTrunkQueueCap {
			return false
		}
		// Coalesce into a small tail chunk so tiny-frame floods cannot
		// amplify queue memory; chunk count is capped regardless.
		if n := len(s.inQ); n > 0 && len(s.inQ[n-1]) < 4096 &&
			len(s.inQ[n-1])+len(data) <= muxMaxFrame {
			s.inQ[n-1] = append(s.inQ[n-1], data...)
		} else {
			if len(s.inQ) >= maxQueueChunks {
				return false
			}
			s.inQ = append(s.inQ, append([]byte(nil), data...))
		}
		s.inBytes += len(data)
		s.receivedSince += int64(len(data))
		s.trunk.queued.Add(int64(len(data)))
	}
	if fin {
		s.recvFIN = true
	}
	s.notifyLocked()
	return true
}

// ctrlItem is one queued control frame with its incarnation
// identity. stream is the stream the frame belongs to;
// absent marks a frame created when no stream existed under
// the sid. The writer drops the frame if the sid has been
// reused since, so a parked RST cannot kill a new attempt.
type ctrlItem struct {
	frame  []byte
	stream *muxStream
	absent bool
	// fromRetry marks an essential frame returning from
	// the retry queue. New essential frames queue behind
	// a retry frame that still cannot be queued, so they
	// cannot spend the space it is waiting for or pass
	// it on the wire. retrySince is when an essential
	// frame was first queued or parked; the essential
	// deadline runs from then through every custody
	// (control queue, writer pending batch, parked RST
	// queue, retry queue), so no custody stops its clock.
	fromRetry  bool
	retrySince time.Time
	// dgNote is the admission custody of an ASSOCIATE
	// datagram frame, settled at emission: dropped
	// and rolled back past the queue-age bound,
	// refreshed at the wire send.
	dgNote *dgNote
}

type winEntry struct {
	credit uint64
	stream *muxStream
}

type muxTrunk struct {
	conn    net.Conn // TCP carrier; nil for UDP mux
	br      *bufio.Reader
	ks      *keySet
	sendSeq uint64
	recvSeq uint64
	rng     uint64
	udp     *udpSession // reliable-UDP carrier (modeUDPMux); nil for TCP

	mu       sync.Mutex
	streams  map[uint32]*muxStream
	order    []uint32
	rrCursor uint32
	nextID   uint32

	queued atomic.Int64
	// liveStreams counts registered streams without
	// taking the trunk lock on the grant path, where
	// the stream lock is already held: the fair share
	// of the trunk queue budget divides by it.
	liveStreams atomic.Int64
	// activeStreams is the idle sweep's count of
	// streams active within the idle window, and
	// activeStreamsAt when it was taken: the fair
	// share divides by active streams while the
	// count is fresh, so a crowd of idle streams
	// does not shrink a bulk stream's share to the
	// floor. The promised-sum claim still bounds
	// every growth, so the larger share cannot
	// promise past the queue budget.
	activeStreams   atomic.Int64
	activeStreamsAt atomic.Int64
	// promisedRecv is the sum of live streams'
	// charged windows, each the larger of its window
	// and its granted promise: credit senders may
	// park against the trunk queue at any time.
	// Initial windows are admitted against it; decay
	// moves it only as promises retire, growth claims
	// only past a standing promise, and teardown
	// releases the charged amount. promisedMu
	// serializes admission and growth claims against
	// it, so growth past half the fair share leaves
	// the minimum window reserved for every free
	// stream slot inside the queue budget however
	// opens and grants race, and no growth claim
	// takes the sum itself past that budget.
	promisedRecv atomic.Int64
	promisedMu   sync.Mutex
	// lastIdleSweep rate-limits the idle-window sweep
	// admission runs, so a burst of opens does not
	// rescan and relock every stream per open.
	lastIdleSweep atomic.Int64
	control       chan ctrlItem
	controlMu     sync.Mutex // serializes reserve check + enqueue
	rstPending    map[uint32]ctrlItem
	// rstPendingOrder is the park order of rstPending,
	// so the writer takes a bounded prefix in FIFO order
	// and the rest stay parked under the cap instead of
	// moving wholesale into writer custody. Guarded by
	// controlMu.
	rstPendingOrder []uint32
	// essentialRetry holds SYN/RST frames shed at the
	// urgent bound, coalesced per sid, type and
	// incarnation, in shed order. Guarded by controlMu.
	essentialRetry      map[essentialRetryKey]ctrlItem
	essentialRetryOrder []essentialRetryKey
	// essentialQueued mirrors the essential frames still
	// in the control channel, which the writer cannot
	// inspect in place: without the mirror a frame queued
	// behind a full pending batch could pass the
	// essential deadline with no custody ever judging
	// it. Entries leave the mirror as the writer drains
	// the channel. rstDrained records when a reset
	// incarnation last reached writer custody, so a
	// duplicate reset queued before that drain does not
	// expire the trunk after its first copy was taken.
	// Both are guarded by controlMu.
	essentialQueued []ctrlItem
	rstDrained      map[essentialRetryKey]time.Time
	wake            chan struct{}
	dead            atomic.Bool
	lastMeaningful  atomic.Int64
	lastActivity    atomic.Int64 // last non-PING frame either direction
	lastPing        atomic.Int64
	pingOutstanding atomic.Int64 // timestamp of the PING awaiting its PONG, 0 if none

	winMu      sync.Mutex
	winPending map[uint32]winEntry
	// winCursor is the last sid served WIN credit, so
	// a WIN share smaller than the pending set rotates
	// through sids instead of serving whichever subset
	// map iteration happens to visit first each pass.
	// Guarded by winMu.
	winCursor uint32

	rstMu     sync.Mutex
	rstWindow time.Time
	rstCount  int

	rttMu   sync.Mutex
	rttLast time.Duration
	rttMin  time.Duration
	// rttMinAt is when a sample last confirmed
	// rttMin: a lifetime minimum otherwise sizes
	// grants and seeds the tuner from a route the
	// trunk no longer uses.
	rttMinAt time.Time
	rttEMA   time.Duration

	// writeBufLevel mirrors the write tuner's proven
	// socket-buffer level for batch sizing, and
	// writeBufProvenAt when that level was last
	// proven: batch decay runs from the proving
	// window, not the last write, so a trickle write
	// spaced past the idle restart cannot hold a
	// level no bulk window has proven since and size
	// the first resumed batch from it. The batch
	// rate peak and writeLastAt are touched only by
	// the writer goroutine; writeLastAt is when the
	// writer last handed a batch to the kernel, the
	// decay anchor only until a proven level exists.
	writeBufLevel    atomic.Int64
	writeBufProvenAt atomic.Int64
	writeLastAt      time.Time
	// Tuner mirrors for the periodic trunk log: the
	// write counters beside the read level, clamp,
	// and counters, so a collapsed trunk shows which
	// direction is pinned and why (no probe, probe
	// and shrink, baseline expiry, or a dipping or
	// missing wire counter).
	bufGrows       atomic.Int64
	bufShrinks     atomic.Int64
	bufApplyFails  atomic.Int64
	bufProbes      atomic.Int64
	bufExpiries    atomic.Int64
	bufReseedBlock atomic.Int64
	bufWireDips    atomic.Int64
	bufWireMissing atomic.Int64
	readBufLevel   atomic.Int64
	readBufClamp   atomic.Int64
	// readBufMinRTT and writeBufMinRTT mirror the
	// tuners' propagation baselines in nanoseconds
	// for grant sizing: bulk traffic sends no PING,
	// so the PING minimum expires two minutes into
	// a transfer and the grant BDP cap would lose
	// its RTT term exactly while bulk runs. The
	// tuner baselines are maintained under bulk
	// from platform samples and the route probe.
	readBufMinRTT  atomic.Int64
	writeBufMinRTT atomic.Int64
	// readBufMinRTTAt and writeBufMinRTTAt are when
	// each direction last mirrored its baseline, so
	// grant sizing takes the freshest direction's
	// baseline instead of whichever is checked
	// first: an idle direction's stale baseline,
	// from a route the trunk no longer uses, must
	// not size grants against a path that is gone.
	readBufMinRTTAt  atomic.Int64
	writeBufMinRTTAt atomic.Int64
	readBufGrows     atomic.Int64
	readBufShrinks   atomic.Int64
	readBufFails     atomic.Int64
	readBufProbes    atomic.Int64
	readBufExpiries  atomic.Int64
	readBufReseed    atomic.Int64
	readBufDips      atomic.Int64
	readBufMissing   atomic.Int64
	batchRatePeak    float64
	batchRateAt      time.Time

	dgMu     sync.Mutex
	dgSinks  map[dgSink]bool
	dgByDest map[string]dgDestEntry
	dgGen    uint64
}

type dgDestEntry struct {
	sink dgSink
	seen time.Time
	// held counts carrier packets still unacked that
	// carry a datagram for this destination under the
	// entry's current custody generation; staleHeld
	// counts the same for earlier generations whose
	// packets were still unacked when the destination
	// was re-admitted, and staleGen is the oldest such
	// generation. Backlog acceptance is not the wire
	// send: pacing, window, and loss recovery can hold
	// a packet past the five-second margin between the
	// routing entry and the server destination, so an
	// entry with either count standing does not expire
	// and cannot be claimed by another association
	// until the last such packet is acked, when the
	// entry refreshes again. The counts are separate
	// so an ack for an earlier generation releases
	// only its own hold: carrying that hold in held
	// left it pinned forever once re-admission changed
	// the sink the release was checked against.
	held      int
	staleHeld int
	staleGen  uint64
	// domain marks a destination named by domain: its
	// replies arrive addressed by the resolved IP, which
	// the client does not know, so the entry matches a
	// reply by port alone. An IP entry matches only its
	// exact canonical address.
	domain bool
	port   int
	// tombstone marks an entry whose association ended
	// while the server destination may still be live:
	// it counts toward the destination cap and blocks
	// conflicting claims until expiry, but routes no
	// replies. Re-admitting the same destination
	// reuses its slot.
	tombstone bool
	// pending counts admitted datagrams whose custody
	// has not settled; committed records that one of
	// them reached the wire. Every note settles its
	// pending count exactly once, on commit, release,
	// or undo, so a successful datagram closes its
	// chain and the next admission snapshots a fresh
	// base instead of joining a chain that never ends
	// and whose admission refresh a later dropped
	// datagram could then keep standing. The base
	// fields snapshot the entry before the pending
	// chain began, so undoing every note in the chain
	// restores it exactly instead of resurrecting a
	// phantom.
	pending       int
	committed     bool
	gen           uint64
	baseExisted   bool
	baseTombstone bool
	baseSink      dgSink
	baseSeen      time.Time
}

// popFront drops a queue's head entry and zeroes it
// in the backing array: a plain reslice keeps every
// evicted entry reachable from the array the queue
// keeps appending to, pinning chunks and frames the
// queue already served.
func popFront[T any](q []T) []T {
	if len(q) == 0 {
		return q
	}
	var zero T
	q[0] = zero
	return q[1:]
}

// dropAt removes one queue entry the same way,
// zeroing the duplicated tail the shift leaves.
func dropAt[T any](q []T, i int) []T {
	copy(q[i:], q[i+1:])
	var zero T
	q[len(q)-1] = zero
	return q[:len(q)-1]
}

func muxFrame(sid uint32, typ, flags byte, data []byte) []byte {
	f := make([]byte, muxFrameHdr+len(data))
	binary.BigEndian.PutUint32(f[0:4], sid)
	f[4] = typ
	f[5] = flags
	binary.BigEndian.PutUint16(f[6:8], uint16(len(data)))
	copy(f[muxFrameHdr:], data)
	return f
}

// appendMuxFrame appends a mux frame with the u16 length prefix used
// to carry frames over the reliable UDP byte stream (modeUDPMux).
func appendMuxFrame(dst, frame []byte) []byte {
	dst = append(dst, byte(len(frame)>>8), byte(len(frame)))
	return append(dst, frame...)
}

// readMuxFrame reads one length-prefixed mux frame from a reliable
// byte stream. Lengths outside [muxFrameHdr, muxMaxFrame] are fatal
// to the carrier: the stream cannot be resynchronized.
func readMuxFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	ln := int(binary.BigEndian.Uint16(hdr[:]))
	if ln < muxFrameHdr || ln > muxMaxFrame {
		return nil, fmt.Errorf("bad mux frame length %d", ln)
	}
	frame := make([]byte, ln)
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func (t *muxTrunk) wakeWriter() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// controlQueueCap bounds queued control frames. Datagram frames may
// use only part of it, reserving the rest for essential frames (SYN,
// RST) so an ASSOCIATE flood on a stalled trunk cannot starve or kill
// stream setup.
const (
	controlQueueCap  = 128
	controlDGMaxFill = 96
)

// sendControl queues a control frame, reporting whether it was queued.
// Overflow never kills the trunk: PING/PONG/UDPDG are droppable, and a
// dropped essential frame fails only its own operation (the caller
// checks the result where it matters, e.g. SYN). Droppable frames may
// fill only controlDGMaxFill slots; the reserve check and the enqueue
// are atomic under controlMu so concurrent senders cannot all pass the
// check at 95/96 and consume the essential reserve.
func (t *muxTrunk) sendControl(frame []byte) bool {
	return t.sendControlItem(ctrlItem{frame: frame})
}

func (t *muxTrunk) sendControlFor(frame []byte, stream *muxStream) bool {
	return t.sendControlItem(ctrlItem{frame: frame, stream: stream})
}

func (t *muxTrunk) sendControlItem(item ctrlItem) bool {
	frame := item.frame
	if t.dead.Load() {
		return false
	}
	if len(frame) >= muxFrameHdr &&
		(frame[4] == muxSYN || frame[4] == muxRST) &&
		item.retrySince.IsZero() {
		item.retrySince = time.Now()
	}
	droppable := len(frame) >= muxFrameHdr &&
		(frame[4] == muxUDPDG || frame[4] == muxPING || frame[4] == muxPONG)
	t.controlMu.Lock()
	if t.dead.Load() {
		// Rechecked under the lock kill clears the
		// queues under, so a frame racing teardown
		// cannot resurrect a mirror entry no writer
		// will drain.
		t.controlMu.Unlock()
		return false
	}
	if droppable && len(t.control) >= controlDGMaxFill {
		t.controlMu.Unlock()
		return false
	}
	select {
	case t.control <- item:
		if len(frame) >= muxFrameHdr &&
			(frame[4] == muxSYN || frame[4] == muxRST) {
			t.essentialQueued = append(
				t.essentialQueued, item)
		}
		t.controlMu.Unlock()
		t.wakeWriter()
		return true
	default:
		t.controlMu.Unlock()
		if !droppable {
			logf(logWarn, "mux control queue full, dropping frame")
		}
		return false
	}
}

// rstPendingCap bounds RSTs waiting for control-queue space. Beyond it
// the trunk is torn down instead of silently leaving server streams
// lingering with no reset ever sent.
const rstPendingCap = 8192

// sendRST queues a reset for whatever incarnation currently
// holds sid, capturing its identity now; with no stream it
// records the absence. Either way the writer drops it if the
// sid is reused before emission.
func (t *muxTrunk) sendRST(sid uint32) {
	t.mu.Lock()
	stream := t.streams[sid]
	t.mu.Unlock()
	t.sendRSTItem(ctrlItem{
		frame:  muxFrame(sid, muxRST, 0, nil),
		stream: stream, absent: stream == nil,
	})
}

func (t *muxTrunk) sendRSTFor(s *muxStream) {
	t.sendRSTItem(ctrlItem{frame: muxFrame(s.id, muxRST, 0, nil), stream: s})
}

// sendRSTItem queues a stream reset, or parks it in
// rstPending for the writer to emit as soon as queue space
// frees. A dropped RST is never silently forgotten, and a
// parked RST keeps its incarnation identity and its
// essential deadline stamp: parking behind churn is still
// waiting to reach the wire.
func (t *muxTrunk) sendRSTItem(item ctrlItem) {
	if t.dead.Load() {
		return
	}
	if item.retrySince.IsZero() {
		item.retrySince = time.Now()
	}
	if t.sendControlItem(item) {
		return
	}
	sid := binary.BigEndian.Uint32(item.frame[0:4])
	t.controlMu.Lock()
	if t.dead.Load() {
		// The trunk died while the frame was being
		// queued; parking it now would resurrect a
		// backlog no writer will drain.
		t.controlMu.Unlock()
		return
	}
	if t.rstPending == nil {
		t.rstPending = map[uint32]ctrlItem{}
	}
	if prev, exists := t.rstPending[sid]; len(t.rstPending) >= rstPendingCap && !exists {
		t.controlMu.Unlock()
		logf(logWarn, "mux RST backlog overflow, killing trunk")
		t.kill()
		return
	} else if !exists {
		t.rstPendingOrder = append(t.rstPendingOrder, sid)
	} else if prev.retrySince.Before(item.retrySince) {
		// A duplicate reset does not refresh the
		// deadline: the peer has been owed a reset
		// for this sid since the first park.
		item.retrySince = prev.retrySince
	}
	t.rstPending[sid] = item
	t.controlMu.Unlock()
	t.wakeWriter()
}

// takePendingRSTs takes at most limit parked RSTs, in
// park order, for the writer loop. The rest stay parked:
// draining the whole backlog into writer custody would
// let a fresh backlog refill to the cap behind it, so
// the held total would exceed the bound and a sid could
// be held in both places at once.
func (t *muxTrunk) takePendingRSTs(limit int) []ctrlItem {
	if limit <= 0 {
		return nil
	}
	t.controlMu.Lock()
	defer t.controlMu.Unlock()
	var frames []ctrlItem
	for len(frames) < limit && len(t.rstPendingOrder) > 0 {
		sid := t.rstPendingOrder[0]
		t.rstPendingOrder = popFront(t.rstPendingOrder)
		item, ok := t.rstPending[sid]
		if !ok {
			continue
		}
		delete(t.rstPending, sid)
		frames = append(frames, item)
	}
	if len(t.rstPendingOrder) == 0 {
		t.rstPendingOrder = nil
	}
	return frames
}

// essentialRetryCap bounds SYN/RST frames held for retry
// at the urgent bound. Two essential types per stream slot
// cover every live stream; the third slot absorbs resets
// for sids no stream holds any more. Overflow evicts the
// oldest RST first, whose stream is already gone locally,
// and an evicted SYN fails its own open instead of
// leaving the stream waiting on a frame that will never
// be sent.
const essentialRetryCap = 3 * muxMaxStreams

// essentialRetryDeadline bounds how long an essential
// frame may wait to reach the carrier, in any custody:
// control queue, writer pending batch, parked RST queue,
// or essential retry queue. Past it the peer is not
// acknowledging urgent volume, or local churn has kept
// the frame from the wire that long, and the trunk is
// closed rather than kept half-alive with stream state
// the peer never received.
const essentialRetryDeadline = 30 * time.Second

type essentialRetryKey struct {
	sid    uint32
	typ    byte
	stream *muxStream
	absent bool
}

func essentialRetryKeyOf(item ctrlItem) (essentialRetryKey, bool) {
	if len(item.frame) < muxFrameHdr ||
		(item.frame[4] != muxSYN && item.frame[4] != muxRST) {
		return essentialRetryKey{}, false
	}
	return essentialRetryKey{
		sid:    binary.BigEndian.Uint32(item.frame[0:4]),
		typ:    item.frame[4],
		stream: item.stream,
		absent: item.absent,
	}, true
}

// parkEssentialRetry holds essential frames the urgent
// bound shed, coalescing duplicates per sid, type and
// incarnation: the latest frame wins and the earliest
// shed time is kept, so a duplicate cannot extend the
// deadline. A shed SYN/RST is never dropped silently and
// never kills the trunk by itself; the writer retries it
// as urgent space frees on ACK.
func (t *muxTrunk) parkEssentialRetry(items []ctrlItem) {
	now := time.Now()
	var evictedSYN []*muxStream
	t.controlMu.Lock()
	if t.dead.Load() {
		// As in sendRSTItem: a shed frame racing trunk
		// teardown must not resurrect the retry queue
		// the teardown just cleared.
		t.controlMu.Unlock()
		return
	}
	if t.essentialRetry == nil {
		t.essentialRetry = map[essentialRetryKey]ctrlItem{}
	}
	for _, item := range items {
		key, ok := essentialRetryKeyOf(item)
		if !ok {
			continue
		}
		item.fromRetry = true
		if item.retrySince.IsZero() {
			item.retrySince = now
		}
		if prev, exists := t.essentialRetry[key]; exists {
			if prev.retrySince.Before(item.retrySince) {
				item.retrySince = prev.retrySince
			}
			t.essentialRetry[key] = item
			continue
		}
		for len(t.essentialRetry) >= essentialRetryCap {
			evicted := false
			for _, typ := range []byte{muxRST, muxSYN} {
				for i, k := range t.essentialRetryOrder {
					if k.typ != typ {
						continue
					}
					old := t.essentialRetry[k]
					delete(t.essentialRetry, k)
					t.essentialRetryOrder = dropAt(
						t.essentialRetryOrder, i)
					if typ == muxSYN && old.stream != nil {
						evictedSYN = append(evictedSYN,
							old.stream)
					}
					evicted = true
					break
				}
				if evicted {
					break
				}
			}
			if !evicted {
				break
			}
		}
		if len(t.essentialRetry) >= essentialRetryCap {
			continue
		}
		t.essentialRetry[key] = item
		t.essentialRetryOrder = append(
			t.essentialRetryOrder, key)
	}
	t.controlMu.Unlock()
	for _, s := range evictedSYN {
		// The SYN was never queued, so the peer holds
		// no state for it and no RST is owed.
		t.killStream(s, false)
	}
	t.wakeWriter()
}

// retryExpired reports whether any essential frame held
// in items has waited past the essential deadline since
// it was first queued or parked. The writer applies it
// to frames already in its custody as well as to the
// parked queues: taking a frame into the pending batch,
// or leaving it parked behind churn, must not stop its
// deadline clock.
func retryExpired(items []ctrlItem, now time.Time) bool {
	for _, item := range items {
		if len(item.frame) >= muxFrameHdr &&
			(item.frame[4] == muxSYN ||
				item.frame[4] == muxRST) &&
			!item.retrySince.IsZero() &&
			now.Sub(item.retrySince) >
				essentialRetryDeadline {
			return true
		}
	}
	return false
}

// rstPendingExpired reports whether a parked RST has
// waited past the essential deadline. A stale reset,
// whose sid a new incarnation has claimed, does not
// expire the trunk: it must never be sent, and dropping
// it is the correct outcome however long it waited.
func (t *muxTrunk) rstPendingExpired(now time.Time) bool {
	t.controlMu.Lock()
	var expired []ctrlItem
	for _, item := range t.rstPending {
		if retryExpired([]ctrlItem{item}, now) {
			expired = append(expired, item)
		}
	}
	t.controlMu.Unlock()
	for _, item := range expired {
		if !t.ctrlStale(item) {
			return true
		}
	}
	return false
}

// noteControlDrained removes one essential frame from
// the queued mirror as the writer takes it from the
// control channel into its own custody, where the
// pending-batch deadline check judges it. The match is
// by frame identity, incarnation and stamp, so duplicate
// resets each keep their own mirror entry.
func (t *muxTrunk) noteControlDrained(item ctrlItem) {
	if len(item.frame) < muxFrameHdr ||
		(item.frame[4] != muxSYN && item.frame[4] != muxRST) {
		return
	}
	t.controlMu.Lock()
	defer t.controlMu.Unlock()
	for i, queued := range t.essentialQueued {
		if len(queued.frame) == len(item.frame) &&
			&queued.frame[0] == &item.frame[0] &&
			queued.stream == item.stream &&
			queued.absent == item.absent &&
			queued.retrySince.Equal(item.retrySince) {
			t.essentialQueued = dropAt(
				t.essentialQueued, i)
			break
		}
	}
	if item.frame[4] == muxRST {
		if key, ok := essentialRetryKeyOf(item); ok {
			if t.rstDrained == nil {
				t.rstDrained = map[essentialRetryKey]time.Time{}
			}
			t.rstDrained[key] = time.Now()
		}
	}
}

// controlQueuedExpired reports whether an essential
// frame still in the control channel has waited past
// the essential deadline. A stale frame does not expire
// the trunk, and neither does a duplicate reset whose
// incarnation already reached writer custody after the
// duplicate was queued: that copy is coalesced there,
// and the reset obligation is already being served.
func (t *muxTrunk) controlQueuedExpired(now time.Time) bool {
	t.controlMu.Lock()
	var expired []ctrlItem
	for _, item := range t.essentialQueued {
		if !retryExpired([]ctrlItem{item}, now) {
			continue
		}
		if item.frame[4] == muxRST {
			if key, ok := essentialRetryKeyOf(item); ok {
				if drained, seen := t.rstDrained[key]; seen &&
					!drained.Before(item.retrySince) {
					continue
				}
			}
		}
		expired = append(expired, item)
	}
	for key, drained := range t.rstDrained {
		if now.Sub(drained) > essentialRetryDeadline {
			delete(t.rstDrained, key)
		}
	}
	t.controlMu.Unlock()
	for _, item := range expired {
		if !t.ctrlStale(item) {
			return true
		}
	}
	return false
}

// takeEssentialRetry takes at most limit frames from
// the retry queue in shed order for the writer loop,
// dropping frames whose incarnation has been replaced.
// The rest stay parked under the cap and their shed
// times, instead of moving wholesale into writer
// custody where a fresh queue could refill behind them
// and the same frame could be held in both places.
// expired reports a surviving frame past the retry
// deadline, including one beyond the take limit: the
// deadline applies to the whole queue, not only to
// the prefix the writer had room for.
func (t *muxTrunk) takeEssentialRetry(limit int) (
	items []ctrlItem, expired bool) {
	t.controlMu.Lock()
	order := t.essentialRetryOrder
	held := t.essentialRetry
	t.essentialRetryOrder = nil
	t.essentialRetry = nil
	t.controlMu.Unlock()
	now := time.Now()
	var kept []essentialRetryKey
	for _, key := range order {
		item, ok := held[key]
		if !ok || t.ctrlStale(item) {
			delete(held, key)
			continue
		}
		if retryExpired([]ctrlItem{item}, now) {
			expired = true
		}
		if len(items) < limit {
			items = append(items, item)
			delete(held, key)
			continue
		}
		kept = append(kept, key)
	}
	if len(kept) > 0 {
		t.controlMu.Lock()
		if t.dead.Load() {
			// Checked under controlMu, the lock kill
			// clears the queues under: a check before
			// the lock could pass, lose the race with
			// teardown, and re-park the kept frames
			// into a dead trunk no writer will drain.
			t.controlMu.Unlock()
			return items, expired
		}
		// Frames parked while the take was being
		// judged stay behind the kept prefix, in
		// shed order; a kept key re-parked in the
		// meantime coalesces to the parked copy,
		// whose shed time is the earlier of the two.
		for _, key := range kept {
			if t.essentialRetry == nil {
				t.essentialRetry = map[essentialRetryKey]ctrlItem{}
			}
			if prev, exists := t.essentialRetry[key]; exists {
				if held[key].retrySince.Before(prev.retrySince) {
					prev.retrySince = held[key].retrySince
					t.essentialRetry[key] = prev
				}
				continue
			}
			t.essentialRetry[key] = held[key]
		}
		t.essentialRetryOrder = append(kept,
			t.essentialRetryOrder...)
		// The order may now name a coalesced key
		// twice; the take above skips a key whose
		// entry was already taken, so the duplicate
		// is inert.
		t.controlMu.Unlock()
	}
	return items, expired
}

// essentialRetryPending reports whether essential frames
// are still held for retry.
func (t *muxTrunk) essentialRetryPending() bool {
	t.controlMu.Lock()
	defer t.controlMu.Unlock()
	return len(t.essentialRetry) > 0
}

// ctrlStale reports whether a queued frame's incarnation has
// been replaced by sid reuse. Stream-bound frames (SYN, WIN,
// DATA, FIN) with no recorded incarnation are stale: emitting
// them would apply them to whatever stream currently holds the
// sid. RST is the exception in one direction only: a reset for
// a removed stream whose sid is still unclaimed must still go
// out to clear the peer's state, so it is stale only once a
// different incarnation has claimed the sid.
func (t *muxTrunk) ctrlStale(item ctrlItem) bool {
	f := item.frame
	if len(f) < muxFrameHdr {
		return false
	}
	sid := binary.BigEndian.Uint32(f[0:4])
	t.mu.Lock()
	cur := t.streams[sid]
	t.mu.Unlock()
	switch f[4] {
	case muxSYN, muxWIN, muxDATA, muxFIN:
		return item.stream == nil || cur != item.stream
	case muxRST:
		if item.absent {
			return cur != nil
		}
		return item.stream != nil && cur != nil && cur != item.stream
	}
	return false
}

// filterStaleItems drops frames whose incarnation is no longer
// current. The writer revalidates every gathered batch with it
// immediately before handing frames to the carrier, so a sid
// reused while a batch was gathering or waiting for carrier
// space cannot receive the previous incarnation's frames. The
// writer is the only emitter, so validation followed by
// enqueue in the same goroutine also orders the frames ahead
// of any SYN gathered later for the new incarnation.
func (t *muxTrunk) filterStaleItems(items []ctrlItem) []ctrlItem {
	kept := items[:0]
	for _, item := range items {
		if !t.ctrlStale(item) {
			kept = append(kept, item)
		} else {
			item.dgNote.undo()
		}
	}
	return kept
}

// sendWIN grants credit to the incarnation currently holding
// sid, capturing its identity now; with no such stream the
// credit is dropped rather than parked for a future reuse.
func (t *muxTrunk) sendWIN(sid uint32, credit uint32) {
	t.mu.Lock()
	stream := t.streams[sid]
	t.mu.Unlock()
	if stream != nil {
		t.sendWINFor(sid, credit, stream)
	}
}

// sendWINFor parks credit for one stream incarnation. The
// incarnation check and the merge are atomic against sid
// reuse (t.mu held across winMu; no path takes t.mu while
// holding winMu): credit re-queued after the stream died and
// its sid was reused is dropped, and a stale merge cannot
// replace the new incarnation's pending entry.
func (t *muxTrunk) sendWINFor(sid uint32, credit uint32, stream *muxStream) {
	if credit == 0 || stream == nil || t.dead.Load() {
		return
	}
	t.mu.Lock()
	if t.streams[sid] != stream {
		t.mu.Unlock()
		return
	}
	t.winMu.Lock()
	if t.winPending == nil {
		t.winPending = map[uint32]winEntry{}
	}
	e := t.winPending[sid]
	if e.stream != stream {
		// Credit earned by a previous incarnation must not
		// merge into the new stream's entry.
		e = winEntry{stream: stream}
	}
	e.credit += uint64(credit)
	if e.credit > muxMaxCredit {
		e.credit = muxMaxCredit
	}
	t.winPending[sid] = e
	t.winMu.Unlock()
	t.mu.Unlock()
	t.wakeWriter()
}

// winSidsLocked returns pending WIN sids in sorted
// order rotated to start just past the last sid
// served, wrapping around. Caller holds winMu.
func (t *muxTrunk) winSidsLocked() []uint32 {
	sids := make([]uint32, 0, len(t.winPending))
	for sid := range t.winPending {
		sids = append(sids, sid)
	}
	slices.Sort(sids)
	start := slices.IndexFunc(sids,
		func(sid uint32) bool { return sid > t.winCursor })
	if start <= 0 {
		return sids
	}
	rotated := append([]uint32{}, sids[start:]...)
	return append(rotated, sids[:start]...)
}

// kill tears the trunk down exactly once. The CAS (not sync.Once)
// matters: closing the UDP carrier fires its onDead callback, which
// is this same kill, reentrantly on the same goroutine. Once.Do
// would deadlock there and leak every stream and DG sink; the CAS
// makes the reentrant call a no-op while the outer call completes
// the cleanup.
func (t *muxTrunk) kill() {
	if !t.dead.CompareAndSwap(false, true) {
		return
	}
	t.mu.Lock()
	streams := make([]*muxStream, 0, len(t.streams))
	for _, s := range t.streams {
		streams = append(streams, s)
	}
	t.streams = map[uint32]*muxStream{}
	t.order = nil
	t.mu.Unlock()
	t.winMu.Lock()
	t.winPending = map[uint32]winEntry{}
	t.winMu.Unlock()
	t.controlMu.Lock()
	t.rstPending = nil
	t.rstPendingOrder = nil
	t.essentialRetry = nil
	t.essentialRetryOrder = nil
	t.essentialQueued = nil
	t.rstDrained = nil
	t.controlMu.Unlock()
	for _, s := range streams {
		s.killLocal(1)
	}
	t.dgMu.Lock()
	sinks := make([]dgSink, 0, len(t.dgSinks))
	for sink := range t.dgSinks {
		sinks = append(sinks, sink)
	}
	t.dgSinks = map[dgSink]bool{}
	t.dgByDest = map[string]dgDestEntry{}
	t.dgMu.Unlock()
	for _, sink := range sinks {
		sink.carrierDead()
	}
	t.wakeWriter()
	if t.conn != nil {
		_ = t.conn.Close()
	}
	if t.udp != nil {
		_ = t.udp.Close()
	}
}

func (t *muxTrunk) lookupStream(sid uint32) *muxStream {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.streams[sid]
}

// removeStream unregisters a stream without touching its local state.
func (t *muxTrunk) removeStream(s *muxStream) {
	t.mu.Lock()
	if cur, ok := t.streams[s.id]; ok && cur == s {
		delete(t.streams, s.id)
		t.liveStreams.Add(-1)
		for i, id := range t.order {
			if id == s.id {
				t.order = dropAt(t.order, i)
				break
			}
		}
	}
	t.mu.Unlock()
	// Only this incarnation's pending credit is discarded; an
	// entry already parked by a new stream reusing the sid
	// belongs to that stream.
	t.winMu.Lock()
	if e, ok := t.winPending[s.id]; ok && e.stream == s {
		delete(t.winPending, s.id)
	}
	t.winMu.Unlock()
}

func (t *muxTrunk) killStream(s *muxStream, sendRST bool) {
	t.removeStream(s)
	wasLive := s.killLocal(1)
	if sendRST && wasLive && !t.dead.Load() {
		t.sendRSTFor(s)
	}
}

func (t *muxTrunk) streamCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.streams)
}

// bulkStreams counts streams actively moving bulk data, by recent
// delivered rate rather than lifetime total: a stream that once
// downloaded 64KiB and now trickles must not mark its trunk busy
// forever, and a fresh bulk stream on a slow link must register
// within a second or two. The queued-byte counter only sees
// undrained inbound bytes, which the application drains instantly
// on localhost, so rate sampling is what sees a saturated trunk.
func (t *muxTrunk) bulkStreams() int {
	t.mu.Lock()
	streams := make([]*muxStream, 0, len(t.streams))
	for _, s := range t.streams {
		streams = append(streams, s)
	}
	t.mu.Unlock()
	now := time.Now()
	n := 0
	for _, s := range streams {
		s.mu.Lock()
		total, written, out := s.totalRead, s.totalWritten, s.outBytes
		rate := 0.0
		if !s.bulkPrevAt.IsZero() {
			if dt := now.Sub(s.bulkPrevAt).Seconds(); dt > 0.05 {
				// Both directions: an upload stream drains its
				// outQ to the writer as fast as credit allows,
				// so queued bytes alone never see it.
				rate = float64(total-s.bulkPrevTotal) / dt
				if wr := float64(written-s.bulkPrevWritten) / dt; wr > rate {
					rate = wr
				}
				s.bulkPrevTotal, s.bulkPrevWritten, s.bulkPrevAt = total, written, now
			}
		} else {
			s.bulkPrevTotal, s.bulkPrevWritten, s.bulkPrevAt = total, written, now
			// First sample: a stream already past 64KiB with
			// activity in the last second is provisionally
			// bulk; the next sample replaces this with a real
			// rate.
			if (total >= 64<<10 && now.Sub(time.Unix(0, s.lastRead.Load())) < time.Second) ||
				(written >= 64<<10 && now.Sub(time.Unix(0, s.lastWrite.Load())) < time.Second) {
				rate = 64 << 10
			}
		}
		s.mu.Unlock()
		// 32KiB/s is most of a 400kbit/s line; below that a
		// stream is not saturating anything worth avoiding.
		if rate >= 32<<10 || out >= 64<<10 {
			n++
		}
	}
	return n
}

const (
	writerBatchCap = 64 << 10 // largest UDP mux writer batch;
	// batchCap() shrinks it on slow or unproven links
	writerBatchCapTCP = 16 << 10 // TCP trunk: one batch handed to the
	// kernel is at most ~0.33s at 400kbit/s, not 1.3s
	writerCtrlShare  = 16 << 10
	writerDRRQuantum = 4096
)

// batchCap bounds one writer batch by carrier. On UDP mux the batch
// queues FIFO in the session backlog, so it is sized to ~50ms of the
// estimated rate (clamped) instead of a fixed large batch that stands
// as queue ahead of interactive streams on a slow link. The rate is
// peak-held with a one-second decay: the delivery estimate dips
// between ACK bursts on a jittery path, and sizing each batch to the
// instant dip collapses the batch to the floor, which starves the
// session of backlog and makes the next estimate dip further. A real
// rate drop still reaches the batch within about a second.
func (t *muxTrunk) batchCap() int {
	if t.udp != nil {
		t.udp.mu.Lock()
		r := t.udp.ccBwEstLocked()
		if r <= 0 {
			// Post-idle probe: size batches to the aged
			// estimate, not the pre-estimate default.
			r = t.udp.agedBw
		}
		t.udp.mu.Unlock()
		if r == 0 {
			// A zero estimate is a probe rate, not an
			// unknown one: before the first estimate a
			// maximum batch would gather a 64KiB FIFO
			// backlog ahead of interactive streams on
			// a path that has proved nothing yet, about
			// 1.3s at 400kbit/s. The floor batch still
			// makes progress and the estimate rises
			// with the first acknowledgements.
			t.batchRatePeak, t.batchRateAt = 0, time.Time{}
			return 2 << 10
		}
		now := time.Now()
		if !t.batchRateAt.IsZero() && t.batchRatePeak > 0 {
			held := t.batchRatePeak *
				math.Exp(-now.Sub(t.batchRateAt).Seconds())
			if held > r {
				r = held
			}
		}
		if r > 0 {
			t.batchRatePeak, t.batchRateAt = r, now
			// Clamp in float space first: a huge estimate must
			// not overflow int on 32-bit builds.
			capF := r * 0.05
			if capF < 2<<10 {
				capF = 2 << 10
			}
			if capF > 64<<10 {
				capF = 64 << 10
			}
			return int(capF)
		}
		return 2 << 10
	}
	// TCP: one batch handed to the kernel is at most a
	// quarter of the proven write buffer, so control
	// gathered on the next pass enters the kernel queue
	// behind at most that much bulk, while a proven fast
	// path still hands over large batches. A slow path
	// keeps the floor batch. The proven level decays
	// over a long idle gap, matching the tuner's own
	// idle decay, so the first batch after the gap is
	// not sized from a level the path proved long ago.
	// Decay runs from the last proving window, not
	// the last write: a trickle write every couple of
	// seconds would otherwise reset the decay clock
	// forever and the first bulk batch after it would
	// gather at the stale level's size.
	level := int(t.writeBufLevel.Load())
	if provenAt := t.writeBufProvenAt.Load(); provenAt > 0 {
		level = trunkBufIdleDecayLevel(level,
			time.Since(time.Unix(0, provenAt)))
	} else if !t.writeLastAt.IsZero() {
		level = trunkBufIdleDecayLevel(level,
			time.Since(t.writeLastAt))
	}
	if level > 64<<10 {
		if cap := level / 4; cap < 64<<10 {
			return cap
		}
		return 64 << 10
	}
	return writerBatchCapTCP
}

// tuneTrunkTCP bounds a mux trunk's kernel queues. Autotuned buffers
// can hold seconds of bulk data on a slow link, and every new stream's
// SYN/DATA waits behind it in TCP order; writer priority cannot
// overtake bytes already in the kernel queue. Buffers start at 16KiB
// (Linux doubles the request, so ~32KiB effective, ~0.65s at
// 400kbit/s) and trunkBufTuner grows them only when the measured
// trunk rate proves the link is fast. The receive window clamp
// starts at the floor level's usable window and tracks the read
// level from there: setting SO_RCVBUF locks out receive
// autotuning on Linux, so without the clamp the advertised
// window stays at its initial value however far the tuner grows
// the buffer, and the peer's send window caps the trunk near
// the floor window per RTT on a long path.
func tuneTrunkTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetWriteBuffer(16 << 10)
		_ = tc.SetReadBuffer(16 << 10)
		_ = setWindowClamp(c, trunkWindowClamp(16<<10))
	}
}

// trunkWindowClamp is the advertised-window ceiling for
// a read level: the usable window, five quarters of the
// request, under the doubled effective buffer where the
// kernel doubles it. The ceiling level admits about
// 1.25MiB of window.
func trunkWindowClamp(level int) int {
	return level + level/4
}

// trunkBufWant sizes the socket buffer request to ~250ms of the
// measured rate, clamped. Comparing the rate against what the
// current buffer can clock at an assumed RTT self-caps on long
// paths: the starting buffer clocks ~110KB/s at 185ms RTT, below
// any growth threshold derived from a shorter assumed RTT, so
// the buffer never grew and throughput stayed at buffer/RTT.
// Rate-proportional sizing always can grow: the effective buffer
// (Linux doubles the request) holds ~500ms of rate, above the
// BDP of any path under 500ms RTT, so each level proves the
// next. A 400kbit/s link measures 50KB/s and stays at the floor.
// The ceiling is a 1MiB request: at 185ms RTT the usable window
// it admits clocks several MB/s, well past the BDP of a
// multi-Mbit path, so the socket buffer stops being the cap
// once the tuner has grown it there.
func trunkBufWant(rate float64) int {
	return trunkBufWantRTT(rate, 0)
}

// trunkBufWantRTT adds the propagation delay to the sizing,
// capped so the usable window holds the BDP plus about
// 50ms of queue, not two whole BDPs. Both directions
// divide by the usable-window ratio: five quarters where
// the kernel doubles the request and the advertised
// window is clamped to five quarters of the read level,
// one where the whole request is the usable window. A
// write level sized by the doubled effective buffer
// (dividing by two) admits a rate whose next want
// quantizes a level down, the smaller level admits
// less, and the coupled read/write pair oscillates or
// collapses toward the floor even though each direction
// looks stable alone. Rate alone self-caps on a long
// path, and a full-BDP request overshoots into a queue
// the next low window then shrinks away; the queue cap
// plus the jump and saturation probe below still prove
// growth at any RTT, while a demand-limited rate on a
// genuinely slow path, whose min-RTT excludes its own
// queueing, stays near the floor because its BDP is
// small: 50KB/s at 185ms is a 9KiB BDP, under the floor.
func trunkBufWantRTT(rate float64, minRTT time.Duration) int {
	return trunkBufWantFactor(rate, minRTT, 2)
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

// trunkSuspectExcess is the excess over the baseline
// that arms route-lengthening evidence: a tenth of
// the baseline plus 25ms, bounded to [30ms, 50ms].
// A flat 50ms threshold left a dead band on short
// baselines, where a lengthening inside it neither
// armed the suspect or probe evidence nor passed
// the growth gate, and the level pinned at the
// floor under the link rate indefinitely. The
// exemptions overlap instead: this threshold, the
// window-capped growth exemption, and the queue
// allowance all cover the same moderate excess.
func trunkSuspectExcess(baseline time.Duration) time.Duration {
	excess := baseline/10 + 25*time.Millisecond
	if excess < 30*time.Millisecond {
		excess = 30 * time.Millisecond
	}
	if excess > 50*time.Millisecond {
		excess = 50 * time.Millisecond
	}
	return excess
}

// trunkUsableRatio is the usable window per unit of
// request level for a platform factor: five quarters
// where the kernel doubles the request, the whole
// request where it does not.
func trunkUsableRatio(factor int) float64 {
	if factor >= 2 {
		return 1.25
	}
	return 1
}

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

// trunkBufWantRead sizes the read request by the usable
// window, not the effective buffer: the advertised window
// is clamped to five quarters of the request where the
// kernel doubles it, so dividing by two sized the window
// to about five eighths of rate*(minRTT+50ms). In closed
// loop that window caps the measured rate below the rate
// that sized it, the next want shrinks a level, the smaller
// window caps the rate further, and the level collapses
// toward the floor until a probe excursion restarts the
// cycle. Dividing by five quarters makes the clamped
// window itself hold the BDP plus about 50ms of queue, so
// the rate a level admits sizes a want at or above that
// level and the fixed point is stable. Where the kernel
// does not double the request the whole request is the
// usable window and the divisor is one.
func trunkBufWantRead(rate float64, minRTT time.Duration,
	factor int) int {
	return trunkBufWantDiv(rate, minRTT,
		trunkUsableRatio(factor))
}

// trunkBufWantFactor is the write sizing, by the same
// usable-window ratio as the read sizing; see
// trunkBufWantRTT.
func trunkBufWantFactor(rate float64, minRTT time.Duration,
	factor int) int {
	return trunkBufWantDiv(rate, minRTT,
		trunkUsableRatio(factor))
}

func trunkBufWantDiv(rate float64, minRTT time.Duration,
	div float64) int {
	if div <= 0 {
		div = 1
	}
	want := int(rate * 0.25)
	if minRTT > 0 {
		// The sizing allowance is 35ms of queue
		// past the BDP, and the want settles at
		// the nearest level, not the next one
		// up: rounding up through quarter steps
		// stood 70-220ms of clean standing queue
		// past the allowance the sizing meant to
		// hold. A level a step under the want
		// still clocks the BDP plus most of the
		// allowance, so the fixed point does not
		// cap the rate it sized from. Sizing
		// never goes under the floor; only the
		// proven-slow drain steps there.
		want = int(rate * (minRTT + 35*time.Millisecond).Seconds() /
			div)
	}
	best := trunkBufMin
	for _, level := range trunkBufLevels {
		if level < trunkBufMin {
			continue
		}
		if level >= want {
			if level-want < want-best {
				best = level
			}
			return best
		}
		best = level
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

// trunkInfoSample is one platform TCP-info reading: the
// propagation baseline, a recent RTT sample, and cumulative
// acknowledged and received byte counts. The baseline is a
// lifetime minimum on Linux and Windows, so it can never
// rise when a route lengthens; the recent sample is what
// lets a stale baseline expire. A zero RTT or a false OK
// flag means the platform reported nothing usable there.
type trunkInfoSample struct {
	minRTT     time.Duration
	recentRTT  time.Duration
	acked      uint64
	ackedOK    bool
	received   uint64
	receivedOK bool
}

// parseWindowsTCPInfo decodes a TCP_INFO_v1 buffer as
// returned by SIO_TCP_INFO version 1. Field offsets in
// the 64-bit layout: RttUs 20, MinRttUs 24, BytesInFlight
// 28, BytesOut 48, BytesIn 56, BytesRetrans 68. The
// acknowledged count is an estimate (bytes out, less
// retransmitted and in-flight bytes) and can dip when a
// burst queues; the tuner never rebases its wire anchor
// to such a dip.
func parseWindowsTCPInfo(buf []byte) trunkInfoSample {
	var sample trunkInfoSample
	if len(buf) < 72 {
		return sample
	}
	us := func(off int) time.Duration {
		v := binary.LittleEndian.Uint32(buf[off : off+4])
		if v == 0 || v >= uint32(time.Hour/time.Microsecond) {
			return 0
		}
		return time.Duration(v) * time.Microsecond
	}
	sample.recentRTT = us(20)
	sample.minRTT = us(24)
	bytesOut := binary.LittleEndian.Uint64(buf[48:56])
	inFlight := uint64(binary.LittleEndian.Uint32(buf[28:32]))
	retrans := uint64(binary.LittleEndian.Uint32(buf[68:72]))
	if bytesOut >= inFlight+retrans {
		sample.acked = bytesOut - inFlight - retrans
		sample.ackedOK = true
	}
	sample.received = binary.LittleEndian.Uint64(buf[56:64])
	sample.receivedOK = true
	return sample
}

// trunkBufTuner adapts one direction's trunk socket buffer. Slow
// links keep a small kernel queue so new streams are not stuck
// behind seconds of bulk; fast links grow for throughput. The
// read buffer is sized by read rate and the write buffer by
// write rate, never both from one. The first window after
// traffic starts, or after an idle gap, is a warmup window:
// bytes handed to an empty kernel buffer measure its fill,
// not the path, so that window cannot prove growth. A window
// spanning an idle gap measures demand, not capacity, so it
// resets without shrinking; shrinking needs several
// consecutive low windows.
type trunkBufTuner struct {
	write      bool
	start      time.Time
	last       time.Time
	bytes      int64
	level      int
	lowWindows int
	// warm is set once a warmup window has closed since
	// traffic started or resumed after an idle gap.
	warm bool
	// minRTT is the smallest propagation sample seen, from
	// platform TCP info or the trunk PING/PONG probe, and
	// minRTTAt when a sample last confirmed it. A baseline
	// no sample has confirmed for 30 seconds is stale: a
	// route change to a longer path must not leave the
	// BDP sizing working from the old propagation delay.
	minRTT   time.Duration
	minRTTAt time.Time
	// recentMin is the smallest recent RTT sample seen
	// since recent samples stopped confirming the
	// baseline. Expiry itself uses the current sample
	// on an unloaded window, so a stale minimum from
	// an earlier transient cannot become the baseline
	// or hold expiry to a value the path has moved
	// past.
	recentMin time.Duration
	// lifeMinRTT is the smallest lifetime-minimum
	// sample ever reported, from platform TCP info or
	// the PING/PONG probe minimum. After the baseline
	// expires upward on a lengthened route, the same
	// lifetime minimum keeps being reported, and only
	// a sample below every previous one, or a recent
	// sample confirming the lower value, may pull the
	// baseline back down.
	lifeMinRTT time.Duration
	// lifeAuditAt is when the last shortening audit
	// drained one level against a baseline standing
	// far above the lifetime minimum. A route that
	// returns short behind its own standing queue,
	// or a baseline jitter ratcheted up, is
	// indistinguishable from a legitimately long
	// route in any one window; only the drain step
	// separates them, so it repeats on a slow clock
	// while the gap stands.
	lifeAuditAt time.Time
	// lifeAuditDrain marks a drain chain the audit
	// started, so its verdicts keep draining past
	// the stale baseline's allowance and sizing
	// want while the sample stands far above the
	// lifetime minimum.
	lifeAuditDrain bool
	// excessAuditAt is when the last stable-excess
	// audit drained one level against a level at
	// its sizing want standing in stable excess
	// past the allowance: quantization queue and
	// an allowance-sized lengthening are identical
	// in every standing observable, so the drain
	// step repeats on a slow clock while the
	// excess stands.
	excessAuditAt time.Time
	// excessAuditDrain marks the audit's drain
	// step, so its verdict regrows promptly when
	// the sample fell with the window instead of
	// gating the drained level under the link.
	excessAuditDrain bool
	// swingUntil marks sample evidence swinging
	// between the baseline and deep excess at a
	// held rate: other traffic crossing the
	// bottleneck, whose phases each read as a
	// stable excess the share step chases.
	swingUntil time.Time
	// swingDeepUntil marks the deep sample-range
	// swing, where route steps also chase phases.
	swingDeepUntil time.Time
	// peakRate and peakLevel record the highest
	// mature rate and the level it stood at, so
	// suppression keys to the rate a returned
	// excursion was judged at even when the
	// verdict window measured a collapsed phase.
	peakRate  float64
	peakLevel int
	// baselineUpAt is when the baseline last expired
	// upward; the audit waits well past it, so a
	// freshly learned lengthening is not drained
	// against before it has stood.
	baselineUpAt time.Time
	// basePeak is the largest baseline held: a
	// baseline fallen far from it while the level
	// and sample stand is a route shortening
	// emerging from behind its queue, which the
	// shortening audit drains instead of expiring
	// the baseline to the queued sample.
	basePeak time.Duration
	// auditFromLevel and auditRate record the
	// level and rate a flap audit step drained
	// from: regrowth past the drained level at
	// the audit rate restands the queue the step
	// removed, while a rate that fell with the
	// step is the long route the regrowth serves.
	auditFromLevel int
	auditRate      float64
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
	drainSample     time.Duration
	drainCount      int
	routeInvalid    bool
	deepFromLevel   int
	deepRate        float64
	sampleMin       time.Duration
	sampleMinAt     time.Time
	routeVerdictAt  time.Time
	growAt          time.Time
	baselineShiftAt time.Time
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
	// shareProved records that the last share step
	// bought rate: the next step then earns a far
	// shorter cadence, since the queue's shape is
	// already proven and each step is buying share
	// or route window the verdict gate holds back.
	shareProved bool
	// shareFloorFailed records a share step from
	// the floor that bought nothing: the floor
	// window is then proven queue on a slow link,
	// not share other traffic holds, and the
	// proven-slow drain may step under it.
	shareFloorFailed bool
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
	// overshootReturn latches a mature overshoot
	// verdict on the standing probe step across
	// the young windows that follow it: their
	// understated rate and raw want cannot
	// re-judge the step, and counting them as
	// bought windows held the excursion the
	// mature window had already returned.
	overshootReturn bool
	// probeProveWindows counts mature windows at
	// the quantized want with an allowance sample,
	// the persistence that proves a probe level
	// no shrink can return.
	probeProveWindows int
	// probeBoughtWindows counts mature windows
	// where a probe step's rate stands materially
	// past the rate it was tried at while the
	// sizing want sits under the level it reached:
	// the step bought rate the nearest-level want
	// does not credit, so the level is proven by
	// response and held, not returned.
	probeBoughtWindows int
	// heldLevel and heldRate record a level a
	// probe step proved by buying rate, held as a
	// sizing floor while that rate stands: the
	// nearest-level want from the capped rate
	// rounds under it, and returning the step
	// seals the rate under the link. It is a
	// floor only, not a queue verdict, so route
	// and drain evidence still judge the sample.
	heldLevel int
	heldRate  float64
	// provenAt and provenLevel anchor idle decay to
	// the last window that proved the standing level,
	// not to the last byte: a trickle spaced just
	// past the idle-gap restart would otherwise reset
	// the decay clock forever and keep a level no
	// bulk window has proven since.
	provenAt    time.Time
	provenLevel int
	// probeMinRTT supplies the trunk's PING/PONG minimum
	// RTT when platform TCP info reports none, and
	// probeRecentRTT its latest PING/PONG round trip.
	probeMinRTT    func() time.Duration
	probeRecentRTT func() time.Duration
	// wireBase and wireAt anchor the wire-byte rate
	// between window closes: acknowledged bytes for the
	// write direction, received bytes for the read
	// direction, so kernel-buffer movement in either
	// direction never counts as path capacity.
	wireBase uint64
	wireAt   time.Time
	wireSeen bool
	// wireDipSince is when the wire counter first
	// read below its anchor: a dip that outlasts
	// the baseline RTT is a new anchor, not a
	// transient estimate, and holding the old one
	// freezes growth and shrink alike.
	wireDipSince time.Time
	// factor is the effective-to-requested buffer ratio
	// the apply readback last reported (Linux doubles
	// the request; other platforms do not), and
	// maxLevel a readback-proven ceiling the kernel
	// clamped to, so a refused level is not retried
	// every window. The ceiling expires and is
	// re-probed, so a raised system limit does not
	// leave growth capped for the life of the trunk.
	// Zero factor means unmeasured and sizing assumes
	// the Linux doubling.
	factor     int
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
	// rate is the last proven window rate, for batch
	// sizing, and want the level it sized; clampLevel
	// is the window clamp last verified on the socket.
	// The counters record resize and evidence outcomes
	// so a collapsed trunk's mode is visible in the
	// trunk log: whether it never probes, probes and
	// shrinks, loses its baseline to expiry, or is
	// held by a dipping or missing wire counter.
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

const (
	trunkBufMin = 16 << 10
	trunkBufMax = 1 << 20
)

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

// apply sets the socket buffer to level and returns the
// level the socket actually took. A setsockopt success is
// not proof: kernels clamp the request to a system ceiling
// silently, and a tuner believing the requested level
// sizes batches and growth ratios from a buffer that does
// not exist. The readback (SO_SNDBUF/SO_RCVBUF) is the
// effective size; dividing by the platform factor gives
// the request the kernel honored. A clamped growth records
// the ceiling so later windows stop asking past it until
// it expires and is re-probed, and a failed apply keeps
// the old level. A read resize also moves the
// advertised-window clamp to the honored level, growth
// and shrink alike: on Linux SO_RCVBUF alone locks out
// receive autotuning and leaves the advertised window at
// its initial value, so a grown buffer the peer may never
// fill proves nothing. The buffer and the clamp move as
// one resize: growth sets the buffer first and shrink
// sets the clamp first, so the advertised window never
// exceeds the buffer behind it, and a failure partway
// rolls the part that moved back to the standing level
// instead of leaving the pair mismatched under a level
// the tuner does not claim. A failed resize is retried
// after a backoff, not on every window.
func (b *trunkBufTuner) apply(c net.Conn, level int) int {
	return b.applyAt(c, level, time.Now())
}

func (b *trunkBufTuner) applyAt(c net.Conn, level int,
	now time.Time) int {
	if c == nil {
		b.synced = true
		b.applyRetryAt, b.applyBackoff = time.Time{}, 0
		if !b.write {
			b.clampLevel = trunkWindowClamp(level)
		}
		return level
	}
	if now.Before(b.applyRetryAt) {
		return b.level
	}
	fail := func() int {
		// A partway failure may leave the buffer
		// and clamp mismatched despite the rollback
		// attempt, so the standing level is no
		// longer known to match the socket: mark it
		// unsynced and the next window close past
		// the backoff re-applies the standing pair
		// even when the want equals the level.
		b.synced = false
		b.applyFails++
		if b.applyBackoff < time.Second {
			b.applyBackoff = time.Second
		} else if b.applyBackoff < 30*time.Second {
			b.applyBackoff *= 2
			if b.applyBackoff > 30*time.Second {
				b.applyBackoff = 30 * time.Second
			}
		}
		b.applyRetryAt = now.Add(b.applyBackoff)
		return b.level
	}
	succeed := func(got int) int {
		b.synced = true
		b.applyRetryAt, b.applyBackoff = time.Time{}, 0
		if !b.write {
			b.clampLevel = trunkWindowClamp(got)
		}
		return got
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return fail()
	}
	setBuf := func(size int) error {
		if b.write {
			return tc.SetWriteBuffer(size)
		}
		return tc.SetReadBuffer(size)
	}
	// rollback restores the standing buffer and clamp
	// after a partway failure. The standing pair is
	// the safe state in both directions: its window
	// is backed by its buffer.
	rollback := func() {
		_ = setBuf(b.level)
		if !b.write {
			_ = setWindowClamp(c,
				trunkWindowClamp(b.level))
		}
	}
	clampMoved := false
	if !b.write && level < b.level {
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
	if actual, factor, ok := trunkBufActual(c, b.write); ok &&
		actual > 0 && factor >= 1 {
		b.factor = factor
		if honored := actual / factor; honored < level {
			got = trunkBufLevelDown(honored)
			if level > b.level && got <= b.level {
				// Growth clamped at or below the
				// standing level: remember the
				// ceiling instead of re-asking
				// every window, until it expires
				// and is re-probed. A clamped
				// growth is a proven ceiling, not
				// a failed apply: the resize
				// landed at the standing level
				// and the pair stays synced.
				b.maxLevel = b.level
				b.maxLevelAt = now
				got = b.level
			} else if level > b.level {
				// Only a refused growth proves a
				// ceiling. A shrink readback
				// below its target proves nothing
				// about how far the kernel would
				// let the buffer grow later, and
				// recording it capped every later
				// growth at the shrunken level
				// for the life of the trunk.
				b.maxLevel = got
				b.maxLevelAt = now
			}
		}
	}
	if !b.write &&
		!setWindowClamp(c, trunkWindowClamp(got)) {
		rollback()
		return fail()
	}
	return succeed(got)
}

// wireBound bounds the measured rate by wire movement:
// bytes acknowledged (write) or received (read) since
// the anchor. The bound applies on every window, not
// only once the anchor spans an RTT: on a path longer
// than the 200ms window most windows close with a young
// anchor, and leaving those unbounded counted the
// kernel fill a growth had just opened as path rate,
// growing the buffer again on fill alone while the
// wire rate never moved. A young anchor bounds by its
// delta over a full RTT, which understates a steady
// wire rate rather than overstating it, and the anchor
// is not rebased until it spans an RTT, so the delta
// keeps accumulating toward the true rate instead of
// restarting the understatement every window. A counter
// that moved backwards (an estimate subtracting queued
// bytes, as on Darwin and Windows, dips when a burst
// queues) or went missing cannot prove growth: its
// wire bound is zero, and leaving the window unbounded
// counted kernel fill as path rate and grew the buffer
// on fill alone. Such a window also does not count as
// low, since the bound says nothing about demand; the
// anchor is kept while the dip is younger than the
// baseline RTT, so the recovery window is bounded by
// the whole delta over the whole span instead of
// reading as a false rate jump, and rebased once a dip
// outlasts that RTT: an estimate that stays below its
// anchor under a standing queue is the new counter
// value, and holding the old anchor froze the level for
// as long as the queue stood. Growth proof is required
// whenever the sample came from the socket query or a
// counter was seen before; a supplied sizing simulation
// with neither keeps the app-rate proof. The bound is
// taken before the baseline and ambiguity judgments so
// they judge the wire rate, not an app rate that
// jitter or kernel fill can move across the ambiguous
// band in one window; a young or unproven bound still
// understates or says nothing, so those judgments
// additionally wait for a mature proof.
func (b *trunkBufTuner) wireBound(sample trunkInfoSample,
	rate float64, now time.Time, queried bool) (float64,
	bool, bool) {
	wire, wireOK := sample.received, sample.receivedOK
	if b.write {
		wire, wireOK = sample.acked, sample.ackedOK
	}
	wireYoung := false
	wireProof := true
	if wireOK {
		switch {
		case !b.wireSeen:
			// First counter reading anchors only:
			// this window has no wire bound, so it
			// cannot prove growth.
			b.wireBase, b.wireAt, b.wireSeen = wire, now, true
			b.wireDipSince = time.Time{}
			wireYoung = true
			wireProof = false
		case wire < b.wireBase:
			// Estimate dip: keep the anchor while
			// the dip is young, rebase a stale one.
			b.wireDips++
			wireProof = false
			if b.wireDipSince.IsZero() {
				b.wireDipSince = now
			} else if now.Sub(b.wireDipSince) >
				b.minRTT {
				b.wireBase, b.wireAt = wire, now
				b.wireDipSince = time.Time{}
				wireYoung = true
			}
		case now.After(b.wireAt):
			b.wireDipSince = time.Time{}
			age := now.Sub(b.wireAt)
			span := age
			if b.minRTT > span {
				span = b.minRTT
			}
			wireRate := float64(wire-b.wireBase) /
				span.Seconds()
			if wireRate < rate {
				rate = wireRate
			}
			wireYoung = age < b.minRTT
			if age >= b.minRTT {
				b.wireBase, b.wireAt = wire, now
			}
		default:
			wireProof = false
		}
	} else if queried || b.wireSeen {
		b.wireMissing++
		wireProof = false
	}
	return rate, wireYoung, wireProof
}

// observe folds n bytes moved in this direction into the
// tuner. Platform TCP info is read only when a window
// closes, in observeAt, not on every record.
func (b *trunkBufTuner) observe(c net.Conn, n int) {
	b.observeAt(c, n, time.Now(), trunkInfoSample{})
}

// observeAt is observe with the clock and TCP-info sample
// supplied, so the window arithmetic is testable without a
// live socket. It resizes the buffer toward the BDP sizing
// of the measured rate. Growth is immediate on proof;
// shrink requires four consecutive low windows. The window
// is 200ms, just over one long-path RTT, so a
// buffer-limited direction proves its rate within about
// one RTT instead of holding the starting window for
// several.
//
// The first window after traffic starts or resumes is a
// warmup window and cannot prove growth: on a slow link
// the first writes fill the empty kernel buffer at once
// and measure that fill, not the path, so a 50KB/s link
// would otherwise jump on its first window. The second
// window measures ACK-clocked movement. For the write
// direction the acknowledged-byte rate between window
// closes also bounds the measured rate, so bytes merely
// queued in the kernel never count as path capacity.
//
// When the measured rate clocks the current level more
// than four times a second and the measured BDP nears
// the usable window, the buffer is the cap, not the
// link: the usable window is roughly five quarters of
// the request once per-buffer overhead is counted, so
// that ratio means the path RTT is under ~312ms and every
// RTT moves a full window. Growth then jumps four levels
// at once instead of one level per window: from the 16KiB
// floor at 185ms RTT (usable ~20KiB per RTT, ~110KB/s)
// the first proving window jumps to 64KiB and the next to
// 256KiB, whose usable window clocks ~1.7MB/s at that
// RTT. A 400kbit/s link measures 50KB/s, a ratio of three
// against the floor, and never jumps. On longer paths the
// BDP sizing and the saturation probe below carry the
// growth the ratio cannot prove.
func (b *trunkBufTuner) observeAt(c net.Conn, n int,
	now time.Time, sample trunkInfoSample) {
	if b.level == 0 {
		b.level = trunkBufMin
	}
	if b.start.IsZero() || (!b.last.IsZero() &&
		now.Sub(b.last) > 2*time.Second) {
		// First traffic, or the first after an idle
		// gap in this direction: restart the window
		// here and warm up again. Counting the gap
		// would dilute the rate and read as a low
		// window the path never proved, and the
		// resumed burst fills the kernel buffer
		// like the first one did. Decay runs from
		// the last window that proved the level,
		// not from the last byte: traffic spaced
		// just past this restart threshold, a
		// trickle every couple of seconds, would
		// otherwise reset the decay clock on every
		// burst and hold a level no bulk window has
		// proven since, and resetting the baseline
		// confirmation clock the same way would
		// keep a stale baseline from ever expiring.
		// The warmup window still cannot expire the
		// baseline, so a queued first sample after
		// the gap is safe without restarting that
		// clock. Low windows, probe suppression, and
		// a queue verdict stand across the gap:
		// clearing them let bursts spaced past the
		// restart threshold ratchet the level up,
		// each burst too short to return its probe
		// excursion and the next re-probing it under
		// a fresh suppression clock. A resumed rate
		// far past the suppression rate bypasses it
		// where it stands, and BDP-want growth is
		// never suppressed, so a genuine bulk resume
		// still grows. Saturation and route-change
		// evidence restart, since the warmup window
		// proves none of it.
		if !b.last.IsZero() && b.level > trunkBufMin {
			anchor, anchorLevel := b.last, b.level
			if !b.provenAt.IsZero() && b.provenLevel > 0 {
				anchor, anchorLevel =
					b.provenAt, b.provenLevel
			}
			if decayed := trunkBufIdleDecayLevel(
				anchorLevel, now.Sub(anchor)); decayed < b.level {
				if got := b.applyAt(c, decayed, now); got < b.level {
					b.level = got
					b.shrinks++
					b.satWindows = 0
					b.deepSatWindows = 0
				}
			}
		}
		b.start = now
		b.bytes = 0
		b.warm = false
		b.wireSeen = false
		b.rate = 0
		b.recentMin = 0
		b.satWindows = 0
		b.deepSatWindows = 0
		b.deepChain = false
		b.suspectWindows = 0
		b.downWindows = 0
		b.excessWindows = 0
		b.routeFromLevel = 0
		b.routeRate = 0
		b.routeRecent = 0
		b.routeDelta = 0
		b.routeWindows = 0
		b.routeAt = time.Time{}
		b.suspectMin = 0
		b.driftWindows = 0
		b.drainPending = false
		b.drainRate = 0
		b.routeRearm = false
		b.routeRearmDir = 0
		b.routeRearms = 0
		b.shareFromLevel = 0
		b.shareRate = 0
		b.wireDipSince = time.Time{}
		if b.minRTT == 0 && b.probeMinRTT != nil {
			// Seed the baseline from the probe so
			// the warmup window can scale to the
			// path RTT before any platform sample.
			if probe := b.probeMinRTT(); probe > 0 {
				b.minRTT, b.minRTTAt = probe, now
				if b.lifeMinRTT == 0 ||
					probe < b.lifeMinRTT {
					b.lifeMinRTT = probe
				}
			}
		}
	}
	b.last = now
	b.bytes += int64(n)
	elapsed := now.Sub(b.start)
	// The window is 200ms, just over one long-path RTT.
	// A warmup window scales to the known RTT (capped
	// at a second): on a 700ms path a 200ms warmup
	// closes before the first ACK clocking can prove
	// anything, and the window after it still measures
	// the fill draining rather than the path.
	window := 200 * time.Millisecond
	if !b.warm && b.minRTT > window {
		window = b.minRTT
		if window > time.Second {
			window = time.Second
		}
	}
	if elapsed < window {
		return
	}
	rate := float64(b.bytes) / elapsed.Seconds()
	b.start, b.bytes = now, 0
	if !b.synced {
		// Land the standing level on the socket
		// once, buffer and clamp together, so a
		// failed initial setup is retried here
		// instead of standing for the life of the
		// trunk while the want equals the floor.
		if got := b.applyAt(c, b.level, now); got != b.level {
			b.level = got
		}
	}
	queried := false
	if sample.minRTT == 0 && c != nil {
		sample = trunkTCPInfo(c)
		queried = true
	}
	if sample.minRTT == 0 && b.probeMinRTT != nil {
		sample.minRTT = b.probeMinRTT()
		if sample.recentRTT == 0 && b.probeRecentRTT != nil {
			sample.recentRTT = b.probeRecentRTT()
		}
	}
	hadWire := b.wireSeen
	rate, wireYoung, wireProof := b.wireBound(sample,
		rate, now, queried)
	// A mature wire proof is the only rate evidence
	// the baseline judgments below may act on: a
	// young anchor understates a steady rate by its
	// age over the RTT, which pushes the sample
	// product under the ambiguous band and reads a
	// standing queue as a lengthened route, and an
	// unproven window says nothing about the rate
	// at all. Suspect evidence holds across such
	// windows instead of counting or clearing. The
	// first counter reading only anchors, so the
	// app rate is the evidence that window has and
	// the persistence rules judge it as before.
	mature := wireProof && !wireYoung ||
		!hadWire && b.wireSeen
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
	// near the usable window, wide enough for rate
	// and sample jitter and a smoothed sample
	// lagging the queue it reports: below it the
	// window is not full and no queue of this
	// buffer's making stands, above it the sample
	// exceeds what a full window can explain, and
	// inside it queue and a lengthened route capped
	// by the same window are indistinguishable in
	// one window. Inside the band expiry and shrink
	// both wait for the route probe below, which
	// steps the level and reads whether the sample
	// moves with the window. A stale-low baseline
	// is the safe direction meanwhile: sizing stays
	// smaller and the saturation probe still grows
	// a capped buffer.
	factor := b.factor
	if factor < 1 {
		// Unmeasured: assume the Linux doubling
		// until an apply readback reports the
		// platform factor.
		factor = 2
	}
	suspectSample := sample.recentRTT
	if suspectSample == 0 && sample.minRTT > b.minRTT {
		suspectSample = sample.minRTT
	}
	if b.minRTT > b.basePeak {
		b.basePeak = b.minRTT
	}
	usableNow := trunkUsableRatio(factor) *
		float64(b.level)
	// fullRatio is the sample product over the usable
	// window: a window standing full in its own queue
	// sits at one, and jitter in either factor or a
	// lagging smoothed sample moves it around one.
	// The ambiguous band spans that movement; near
	// it, suspect evidence needs far longer
	// persistence, since a queue the jitter keeps
	// pushing just outside the band is still the
	// likelier reading than a route change.
	fullRatio := 0.0
	if usableNow > 0 && suspectSample > 0 {
		fullRatio = rate * suspectSample.Seconds() /
			usableNow
	}
	ambiguousFull := b.minRTT > 0 && suspectSample > 0 &&
		fullRatio > 0.80 && fullRatio <= 1.15
	nearFull := fullRatio > 0.60 && fullRatio <= 1.90
	loaded := b.minRTT > 0 &&
		rate*b.minRTT.Seconds() > usableNow
	if mature && rate > b.peakRate {
		b.peakRate = rate
		b.peakLevel = b.level
	}
	if mature && sample.recentRTT > 0 {
		if b.sampleMin == 0 ||
			sample.recentRTT <= b.sampleMin ||
			now.Sub(b.sampleMinAt) > 8*time.Second {
			b.sampleMin = sample.recentRTT
			b.sampleMinAt = now
		}
		if b.minRTT > 0 && b.sampleMin > 0 &&
			(b.sampleMin <= b.minRTT+
				trunkBaselineBand(b.minRTT) &&
				suspectSample > b.minRTT+
					100*time.Millisecond &&
				b.queueRate > 0 &&
				rate*(b.minRTT+35*time.Millisecond).Seconds()/
					trunkUsableRatio(factor) <
					float64(b.level)*0.50 ||
				suspectSample-b.sampleMin >
					2*time.Second &&
					b.queueRate > 0 &&
					rate < b.queueRate*0.20) {
			b.swingUntil = now.Add(60 * time.Second)
			if suspectSample-b.sampleMin >
				2*time.Second {
				b.swingDeepUntil = b.swingUntil
			}
		}
	}
	// sampleMinConfirms is a recent sample minimum
	// confirming the baseline while the standing
	// sample is in excess: positive jitter over a
	// path the minimum still reaches.
	sampleMinConfirms := b.minRTT > 0 &&
		b.sampleMin > 0 &&
		now.Sub(b.sampleMinAt) <= 8*time.Second &&
		b.sampleMin <=
			b.minRTT+125*time.Millisecond &&
		suspectSample-b.sampleMin >
			75*time.Millisecond &&
		suspectSample >
			b.minRTT+trunkBaselineBand(b.minRTT)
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
	queueGateStanding := !b.queueUntil.IsZero() &&
		now.Before(b.queueUntil) && b.queueLevel > 0 &&
		b.level <= trunkBufLevelUp(b.queueLevel)
	// A small excess over the baseline at a bulk rate
	// is queue-shaped even when a probe excursion has
	// enlarged the level enough for the BDP to fit
	// inside it, so it does not expire the baseline
	// either; a large excess, or any excess at a low
	// rate where the sizing consequence is negligible,
	// is learned outside the ambiguous band.
	expiryOK := func(excess time.Duration) bool {
		// Near a full window the ordinary expiry
		// clock does not expire either: a queue
		// sample never confirms the baseline, so
		// that clock is always stale there, and one
		// jitter window outside the band would
		// expire to the queued sample with no
		// persistence at all. Suspect persistence
		// and the route probe judge that range.
		return mature && !loaded && !ambiguousFull &&
			!nearFull && !queueGateStanding &&
			(rate < 32<<10 || excess > 100*time.Millisecond) &&
			// The candidate must be a delay the
			// standing window can clock at the
			// rate: a sample product past the
			// usable window is queue other
			// traffic holds, however far past
			// the near-full band it pushes the
			// product, and expiring to it
			// ratchets the baseline through
			// that queue once the gate lapses.
			(rate < 32<<10 || usableNow <= 0 ||
				rate*(b.minRTT+excess).Seconds() <=
					usableNow*1.10)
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
	routeSuspect := b.minRTT > 0 && suspectSample > 0 &&
		(suspectSample-b.minRTT > 50*time.Millisecond ||
			suspectSample-b.minRTT >
				trunkSuspectExcess(b.minRTT) &&
				fullRatio > 0.20 && fullRatio < 0.60 &&
				b.minRTT <= 120*time.Millisecond &&
				b.level <= 32<<10 && !b.deepChain &&
				b.deepSatWindows == 0) &&
		suspectSample >
			b.minRTT+trunkBaselineBand(b.minRTT) &&
		// Below the near-full band the window
		// holds no queue of its own. Above it
		// the sample product past the window is
		// as consistent with other traffic's
		// queue as with a lengthened route, and
		// only a level far past the sizing want
		// (demand-limited, where the window
		// cannot explain the sample at all)
		// suspects by persistence; the rest is
		// the route probe's separation.
		(fullRatio <= 0.60 || fullRatio > 1.60 &&
			rate*(b.minRTT+
				50*time.Millisecond).Seconds()/
				trunkUsableRatio(factor) <
				float64(b.level)*0.65) && !loaded
	// The downward threshold is half the confirmation
	// band: queueing only adds delay, so a sustained
	// sample that far under the baseline proves the
	// baseline stale-high even inside the band, and
	// waiting for a sample past the whole band left
	// within-band shortening unlearned while
	// confirmation refreshed the expiry clock.
	downSuspect := b.minRTT > 0 && sample.recentRTT > 0 &&
		sample.recentRTT <
			b.minRTT-trunkBaselineBand(b.minRTT)/2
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
		newLifeLow := b.lifeMinRTT == 0 ||
			sample.minRTT < b.lifeMinRTT
		if newLifeLow {
			b.lifeMinRTT = sample.minRTT
		}
		recentConfirms := sample.recentRTT > 0 &&
			sample.recentRTT <=
				sample.minRTT+
					trunkBaselineBand(sample.minRTT)/2
		if b.minRTT == 0 ||
			(sample.minRTT < b.minRTT &&
				(newLifeLow || recentConfirms)) {
			if b.minRTT > 0 &&
				sample.minRTT*2 < b.minRTT {
				b.baselineShiftAt = now
			}
			b.minRTT, b.minRTTAt, b.recentMin =
				sample.minRTT, now, 0
			acceptedLower = true
		} else if sample.minRTT < b.minRTT {
			b.reseedBlocked++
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
		if b.lifeMinRTT > 0 && to < b.lifeMinRTT &&
			sample.minRTT >= b.lifeMinRTT {
			to = b.lifeMinRTT
		}
		if to > b.minRTT && b.minRTT > 0 &&
			b.shareFromLevel > 0 &&
			b.shareFromLevel <= trunkBufMin &&
			b.lifeMinRTT > 0 &&
			to > b.lifeMinRTT+50*time.Millisecond {
			// A floor share step stands behind
			// this sample: expiring the baseline
			// up through the cross queue it
			// bought share in ratchets it.
			return
		}
		if b.minRTT > 0 && (to > b.minRTT*2 ||
			to*2 < b.minRTT) {
			// A baseline moving by more than a
			// factor of two is a different path:
			// sizing against the new one applies
			// at once, uncapped by the old
			// baseline's verdict.
			b.baselineShiftAt = now
		}
		if to > b.minRTT {
			b.baselineUpAt = now
			b.excessAuditDrain = false
		}
		b.minRTT, b.minRTTAt, b.recentMin = to, now, 0
		b.suspectWindows, b.downWindows = 0, 0
		b.suspectMin, b.driftWindows = 0, 0
		b.drainPending, b.drainRate = false, 0
		b.drainSample, b.drainCount = 0, 0
		b.routeInvalid = false
		b.excessWindows = 0
		b.routeFromLevel = 0
		b.routeRate = 0
		b.routeRecent = 0
		b.routeDelta = 0
		b.routeWindows = 0
		b.routeAt = time.Time{}
		// A queue verdict judged the old baseline's
		// window; the learned baseline is new
		// evidence its gate does not explain. A
		// verdict that learns the baseline sets a
		// fresh gate after expiring.
		b.queueUntil = time.Time{}
		b.queueRate = 0
		b.queueLevel = 0
		b.queueRecent = 0
		b.queueDrain = false
		b.queueCap = false
		b.expiries++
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
		b.suspectWindows, b.downWindows = 0, 0
		b.suspectMin, b.driftWindows = 0, 0
		b.drainPending, b.drainRate = false, 0
		b.excessWindows = 0
		b.routeFromLevel = 0
		b.routeRate = 0
		b.routeRecent = 0
		b.routeDelta = 0
		b.routeWindows = 0
		b.routeAt = time.Time{}
		b.queueUntil = time.Time{}
		b.queueRate = 0
		b.queueLevel = 0
		b.queueRecent = 0
		b.queueDrain = false
		b.queueCap = false
		routeSuspect = false
	} else if routeSuspect && b.warm && mature &&
		!queueGateStanding &&
		b.routeFromLevel == 0 && !b.drainPending {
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
		if b.suspectMin == 0 ||
			suspectSample >
				b.suspectMin+trunkBaselineBand(b.minRTT) ||
			suspectSample <
				b.suspectMin-trunkBaselineBand(b.minRTT)/2 {
			b.suspectWindows = 0
			b.suspectMin = suspectSample
		} else if suspectSample < b.suspectMin {
			b.suspectMin = suspectSample
		}
		b.suspectWindows++
		if b.suspectWindows > 1 &&
			suspectSample == b.suspectMin {
			// A sample standing still is a route,
			// not jitter flicker: it counts
			// double toward persistence.
			b.suspectWindows++
		}
		b.downWindows = 0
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
			time.Millisecond / b.minRTT)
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
		} else if suspectSample == b.suspectMin &&
			now.Sub(b.minRTTAt) > 30*time.Second &&
			suspectNeeded > 4 {
			suspectNeeded = 4
		}
		if b.suspectWindows >= suspectNeeded {
			expireBaseline(b.suspectMin)
		}
	} else if downSuspect && b.warm && mature &&
		b.routeFromLevel == 0 && !b.drainPending {
		b.downWindows++
		if sample.recentRTT == b.downLast {
			b.downWindows++
		}
		b.downLast = sample.recentRTT
		b.suspectWindows = 0
		// A sample under the baseline persists
		// before expiring it down: jitter around a
		// standing queue dips under the baseline
		// for a few windows, while a shortened
		// route stands still and counts double.
		downNeeded := int(2400 *
			time.Millisecond / b.minRTT)
		if downNeeded < 6 {
			downNeeded = 6
		}
		if downNeeded > 12 {
			downNeeded = 12
		}
		if b.downWindows >= downNeeded {
			if b.lifeAuditDrain && b.lifeMinRTT > 0 &&
				sample.recentRTT >
					b.lifeMinRTT+50*time.Millisecond {
				// The audit drain step's sample
				// fell under the baseline but
				// still stands past the lifetime
				// minimum's allowance: it is
				// queue still standing, not the
				// shortened route's propagation
				// delay, and expiring to it
				// seals the chain at the queued
				// sample. Drain again instead.
				b.drainPending = true
				b.drainRate = rate
				b.downWindows = 0
			} else {
				expireBaseline(sample.recentRTT)
			}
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
			b.suspectWindows = 0
			b.suspectMin = 0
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
				b.suspectWindows -= 2
				if b.suspectWindows < 0 {
					b.suspectWindows = 0
				}
				if b.suspectWindows == 0 {
					b.suspectMin = 0
				}
			} else if !nearFull {
				b.suspectWindows = 0
				b.suspectMin = 0
			}
		}
		if !downSuspect {
			b.downWindows = 0
		}
	}
	if acceptedLower || routeSuspect || downSuspect {
		// Fast expiry above, or evidence still
		// accumulating: the ordinary branches below
		// must not confirm the standing baseline
		// from a sample that contradicts it.
	} else if sample.minRTT >
		b.minRTT+trunkBaselineBand(b.minRTT) &&
		b.minRTT > 0 && b.warm &&
		expiryOK(sample.minRTT-b.minRTT) &&
		now.Sub(b.minRTTAt) > 30*time.Second {
		// The minimum sample itself moved up past the
		// stale baseline (a current-sample platform
		// such as Darwin): re-seed from it.
		expireBaseline(sample.minRTT)
	} else if sample.recentRTT > 0 && b.minRTT > 0 {
		// Only a recent sample confirms the baseline.
		// The platform minimum is a lifetime minimum
		// on Linux and Windows: after a route change
		// to a longer path it keeps reporting the old
		// propagation delay forever, so confirming
		// from it would pin the BDP sizing to a path
		// that no longer exists. A baseline no recent
		// sample has confirmed for 30 seconds expires
		// to the smallest recent sample seen since
		// confirmation stopped.
		if sample.recentRTT <=
			b.minRTT+trunkBaselineBand(b.minRTT) {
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
			if b.warm && rate < 32<<10 && !loaded &&
				!ambiguousFull &&
				sample.recentRTT > b.minRTT+
					trunkBaselineBand(b.minRTT)/2 {
				if b.recentMin == 0 ||
					sample.recentRTT < b.recentMin {
					b.recentMin = sample.recentRTT
				}
				b.driftWindows++
				b.minRTTAt = now
				if b.driftWindows >= 10 {
					expireBaseline(b.recentMin)
				}
			} else {
				b.driftWindows = 0
				b.minRTTAt, b.recentMin = now, 0
			}
		} else {
			if b.recentMin == 0 ||
				sample.recentRTT < b.recentMin {
				b.recentMin = sample.recentRTT
			}
			// Expiry takes the current sample on
			// a mature unloaded window, bounded
			// by the smallest sample since
			// confirmation stopped plus the
			// confirmation band: a stable
			// lengthened route expires to its
			// sample in one step, while a
			// jittered sample standing above
			// every recent minimum by more than
			// the band is a jitter peak, and
			// expiring to the peak ratchets the
			// baseline through the jitter. The
			// bound is not the minimum itself:
			// that can be a stale transient the
			// path has moved past, and expiring
			// to it restarts the 30-second
			// clock short of the route.
			// A warmup window never expires the
			// baseline; its sample can carry the
			// resumed burst's queue.
			if b.warm &&
				expiryOK(sample.recentRTT-b.minRTT) &&
				now.Sub(b.minRTTAt) > 30*time.Second {
				to := sample.recentRTT
				if bound := b.recentMin +
					trunkBaselineBand(b.minRTT); bound < to {
					to = bound
				}
				expireBaseline(to)
			}
		}
	} else if sample.minRTT > 0 &&
		sample.minRTT <=
			b.minRTT+trunkBaselineBand(b.minRTT) &&
		sample.minRTT >=
			b.minRTT-trunkBaselineBand(b.minRTT) &&
		sample.recentRTT == 0 {
		// No recent sample on this platform: a
		// minimum near the baseline confirms it. A
		// minimum far below it is the stale lifetime
		// value a rejected reseed just refused, and
		// confirming from it would restart the expiry
		// clock on the old route.
		b.minRTTAt = now
	}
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
	if b.routeFromLevel > 0 {
		verdictSpan := 10 * time.Second
		if span := 12 * b.routeRecent; span > verdictSpan {
			verdictSpan = span
		}
		switch {
		case now.Sub(b.routeAt) > verdictSpan:
			b.routeFromLevel = 0
			b.routeRate = 0
			b.routeRecent = 0
			b.routeDelta = 0
			b.routeWindows = 0
			b.routeAt = time.Time{}
		case b.warm && wireProof && !wireYoung &&
			sample.recentRTT > 0 && b.routeRate > 0:
			b.routeWindows++
			b.routeSum += sample.recentRTT
			b.routeRateSum += rate
			if b.routeMin == 0 ||
				sample.recentRTT < b.routeMin {
				b.routeMin = sample.recentRTT
			}
			if sample.recentRTT > b.routeMax {
				b.routeMax = sample.recentRTT
			}
			// Mature windows are spaced by about
			// the baseline RTT, the anchor span,
			// so the verdict waits about two
			// route RTTs of mature windows rather
			// than a fixed count that stretches
			// a drain chain over tens of seconds
			// on a long baseline.
			spacing := b.minRTT
			if spacing < 200*time.Millisecond {
				spacing = 200 * time.Millisecond
			}
			needed := int(2 * b.routeRecent / spacing)
			if needed < 2 {
				needed = 2
			}
			if needed > 5 {
				needed = 5
			}
			if b.routeRecent > b.minRTT+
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
			if b.routeMax == b.routeMin &&
				b.routeWindows >= 3 {
				needed = 3
			}
			if b.routeRecent > b.minRTT+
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
			if b.routeWindows >= 3 &&
				b.routeWindows < needed &&
				b.routeRate > 0 {
				// A sample that already moved
				// with the step by most of the
				// expected queue change is queue
				// proof now: the long persistence
				// above guards expiry to a flat
				// sample, and waiting it out
				// stands a depression queue at
				// the stepped level for seconds
				// after the drain already proved
				// itself. The verdict below still
				// judges expiry by its flat and
				// stability tests, which a moved
				// sample fails.
				delta := float64(b.routeDelta)
				if delta < 0 {
					delta = -delta
				}
				expected := time.Duration(delta /
					b.routeRate *
					float64(time.Second))
				moved := sample.recentRTT -
					b.routeRecent
				if b.routeDelta < 0 &&
					moved < -expected/2 ||
					b.routeDelta > 0 &&
						moved > expected/2 {
					needed = b.routeWindows
				}
			}
			if b.routeWindows >= needed {
				delta := float64(b.routeDelta)
				if delta < 0 {
					delta = -delta
				}
				expected := time.Duration(delta /
					b.routeRate *
					float64(time.Second))
				moved := sample.recentRTT -
					b.routeRecent
				avgSample := b.routeSum /
					time.Duration(b.routeWindows)
				avgRate := b.routeRateSum /
					float64(b.routeWindows)
				movedAvg := avgSample - b.routeRecent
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
					b.routeMax-b.routeMin <= rangeTol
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
					b.routeRecent-b.minRTT <=
						4*expected
				queueMoved := b.routeDelta > 0 &&
					(moved > expected/2 ||
						movedAvg > expected/2) ||
					b.routeDelta < 0 &&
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
				queueStrong := b.routeDelta > 0 &&
					moved > expected*3/4 ||
					b.routeDelta < 0 &&
						moved < -expected*3/4
				// The rate thresholds sit inside
				// the finer step's cap change: one
				// level moves the cap by at most a
				// quarter, and a step crossing the
				// link rate moves it by less, so a
				// threshold at the full step ratio
				// is a rate movement the step
				// itself can almost never prove.
				rateMoved := b.routeDelta > 0 &&
					avgRate >= b.routeRate*1.10 ||
					b.routeDelta < 0 &&
						avgRate <= b.routeRate*0.90
				// A sample drifting in the queue
				// direction inside the flat
				// tolerance is a smoothed sample
				// still lagging the step, not a
				// route standing still: wait for
				// it to settle or cross the queue
				// threshold instead of expiring
				// the baseline to the lagging
				// value.
				driftQueue := b.routeDelta > 0 &&
					movedAvg > flatTol/4 ||
					b.routeDelta < 0 &&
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
					b.routeMax-b.routeMin <= rangeTol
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
				if b.routeRecent < toCandidate {
					toCandidate = b.routeRecent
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
				// at the drained level.
				// The allowance step expires only
				// a moderate lengthening: a deep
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
				allowanceStep := b.routeDelta < 0 &&
					rateMoved && productConsistent &&
					b.routeMax-b.routeMin <=
						tightRange-movedAvg &&
					movedAvg < 0 &&
					movedAvg >= -75*time.Millisecond &&
					toCandidate <= b.minRTT*135/100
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
						b.routeMax-b.routeMin <= tightRange
				b.routeVerdictAt = now
				// Consecutive drain verdicts at an
				// unmoved sample: the second drain
				// landing on the same sample the
				// first judged, at a lower level,
				// is the separation the first
				// verdict's allowance queue denied.
				secondDrain := false
				if b.routeDelta < 0 &&
					avgSample > b.minRTT+
						50*time.Millisecond ||
					b.routeDelta < 0 &&
						avgSample < b.minRTT-
							50*time.Millisecond {
					unmoved := trunkBaselineBand(
						b.minRTT) / 4
					if unmoved < 10*time.Millisecond {
						unmoved = 10 * time.Millisecond
					}
					if b.drainCount > 0 &&
						avgSample <= b.drainSample+unmoved &&
						avgSample >= b.drainSample-unmoved {
						b.drainCount++
					} else {
						b.drainCount = 1
					}
					b.drainSample = avgSample
					secondDrain = b.drainCount >= 2
				}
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
				sampleRange := b.routeMax - b.routeMin
				rising := sample.recentRTT >=
					b.routeMax-rangeTol/4 &&
					movedAvg > sampleRange/2
				falling := sample.recentRTT <=
					b.routeMin+rangeTol/4 &&
					movedAvg < -sampleRange/2
				inconclusive := sampleRange >
					75*time.Millisecond &&
					(rising || falling) &&
					(avgSample > b.minRTT+
						150*time.Millisecond ||
						avgSample < b.minRTT-
							75*time.Millisecond) &&
					b.routeRearms < 3 &&
					!(queueStrong && b.routeDelta > 0) &&
					!(b.routeDelta > 0 && rising &&
						avgRate >= b.routeRate*0.85)
				switch {
				case inconclusive:
					b.routeRearm = true
					b.routeRearmDir = -1
					if b.routeDelta > 0 ||
						rising && avgRate <
							b.routeRate*0.85 {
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
						b.routeRearmDir = 1
					}
					if falling {
						b.routeRearmDir = -1
					}
					b.routeRearms++
					b.excessWindows = 0
					b.routeFromLevel = 0
					b.routeRate = 0
					b.routeRecent = 0
					b.routeDelta = 0
					b.routeWindows = 0
					b.routeAt = time.Time{}
				case (flat || rateMoved && sampleStable ||
					allowanceStep) &&
					(!driftQueue || allowanceStep) &&
					(!queueMoved || allowanceStep):
					to := avgSample
					if b.routeRecent < to {
						to = b.routeRecent
					}
					// The step proved the
					// level, so a later
					// shrink is ordinary,
					// not a probe return.
					b.probeFromLevel = 0
					b.probeRate = 0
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
					// A down step whose rate fell
					// materially less than the
					// window ratio, while still
					// falling, is other traffic
					// expanding into the freed
					// queue: a saturated lengthened
					// route's rate falls with its
					// window, and a demand-limited
					// one's rate does not fall at
					// all. The smoothed sample can
					// stand flat across such a step
					// while it lags the queue the
					// step drained, so flatness
					// alone expires the baseline
					// through that queue. The
					// verdict gates as queue
					// instead, and share steps buy
					// the window back.
					rateHeldCross := b.routeDelta < 0 &&
						b.routeFromLevel > 0 &&
						avgRate < b.routeRate*0.95 &&
						avgRate > b.routeRate*
							float64(b.level)/
							float64(b.routeFromLevel)*
							1.10
					expiryUpOK := sensitiveOrStable &&
						productConsistent &&
						!rateHeldCross &&
						to >= b.minRTT+
							50*time.Millisecond &&
						(to > b.minRTT+
							55*time.Millisecond ||
							b.routeMax-b.routeMin <=
								10*time.Millisecond) &&
						(to >= b.minRTT*115/100 ||
							allowanceStep ||
							secondDrain ||
							rateMoved && sampleStable &&
								b.routeMax-b.routeMin <=
									tightRange) &&
						!(sampleMinConfirms &&
							b.sampleMin <= b.minRTT+
								trunkBaselineBand(
									b.minRTT) &&
							b.sampleMinAt.After(
								b.routeAt))
					if expiryUpOK ||
						to < b.minRTT*85/100 {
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
						{
							// The step proved
							// the propagation
							// delay, and
							// the level
							// regrows to
							// the sizing
							// want at the
							// learned
							// baseline,
							// whose queue
							// allowance
							// excess would
							// re-arm the
							// probe at
							// once and
							// drain again
							// in a cycle.
							// Gate
							// re-probing
							// at that want
							// and its
							// allowance
							// sample; a
							// rate collapse
							// or sample
							// jump past
							// the gate is
							// new evidence
							// and re-arms
							// it.
							b.queueUntil =
								now.Add(5 * time.Minute)
							b.queueRate = avgRate
							b.queueLevel =
								trunkBufWantFactor(
									avgRate, to, factor)
							b.queueRecent =
								to + 50*time.Millisecond
							b.queueDrain = false
							b.queueCap = false
							if b.queueUntil.After(
								b.probeSuppressUntil) {
								b.probeSuppressUntil =
									b.queueUntil
								if avgRate >
									b.probeSuppressRate {
									b.probeSuppressRate =
										avgRate
								}
								if b.queueLevel >
									b.probeSuppressLevel {
									b.probeSuppressLevel =
										b.queueLevel
								}
							}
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
						if b.lifeAuditDrain &&
							b.routeDelta < 0 &&
							b.lifeMinRTT > 0 &&
							avgSample <
								b.minRTT-
									trunkBaselineBand(b.minRTT)/2 &&
							avgSample >
								b.lifeMinRTT+
									50*time.Millisecond &&
							avgRate >=
								b.routeRate*0.75 &&
							b.level > trunkBufMin {
							// The audit drain
							// step's sample
							// fell under the
							// baseline at a
							// held rate and
							// still stands
							// past the
							// lifetime
							// minimum's
							// allowance: a
							// shortened route
							// is emerging
							// from behind
							// its queue, and
							// gating here
							// regrows the
							// queue the step
							// drained. Drain
							// again instead.
							b.drainPending = true
							b.drainRate = avgRate
							b.routeFromLevel = 0
							b.routeRate = 0
							b.routeRecent = 0
							b.routeDelta = 0
							b.routeWindows = 0
							b.routeAt = time.Time{}
							break
						}
						gate := 5 * time.Minute
						if b.routeDelta < 0 &&
							avgRate > 0 &&
							time.Duration(
								trunkUsableRatio(factor)*
									float64(trunkBufWantFactor(
										avgRate, b.minRTT,
										factor))/avgRate*
									float64(time.Second))-
								b.minRTT >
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
						if b.routeDelta < 0 &&
							rateMoved && sampleStable &&
							avgSample > b.minRTT+
								50*time.Millisecond {
							// A drain verdict at a
							// stable sample past the
							// baseline confirms on a
							// short gate: the next
							// drain verdict at the same
							// sample expires it.
							gate = time.Minute
						}
						if b.excessAuditDrain {
							// The audit separated
							// quantization queue:
							// regrow promptly
							// instead of gating
							// the drained level
							// under the link for
							// the long gate.
							gate = 10 * time.Second
							b.excessAuditDrain = false
						}
						b.queueCap = gate == 10*time.Second ||
							avgSample >
								b.minRTT+50*time.Millisecond &&
								(!stepSensitive ||
									!productConsistent)
						b.queueDrain =
							b.level > trunkBufMin
						b.queueUntil = now.Add(gate)
						b.queueRate = avgRate
						b.queueLevel = b.level
						b.queueRecent = avgSample
						b.queueWant = trunkBufWantFactor(
							avgRate, b.minRTT, factor)
						b.queueFromLevel =
							b.routeFromLevel
						b.queueSince = now
						b.queueFloorHeld =
							avgRate >= b.routeRate*0.90 &&
								avgRate <= b.routeRate*1.10
						b.queueFromDrain =
							b.routeDelta < 0
						if gate == 10*time.Second {
							b.queueUntil = time.Time{}
							b.queueLevel = 0
							b.queueRate = 0
							b.queueRecent = 0
							b.queueCap = false
							b.queueDrain = false
							b.heldLevel =
								b.routeFromLevel
							b.heldRate = b.routeRate
							b.probeSuppressUntil =
								time.Time{}
							b.probeSuppressRate = 0
							b.probeSuppressLevel = 0
						}
						if avgRate >= b.routeRate*0.90 &&
							b.queueUntil.After(
								b.probeSuppressUntil) {
							b.probeSuppressUntil =
								b.queueUntil
							if avgRate >
								b.probeSuppressRate {
								b.probeSuppressRate =
									avgRate
							}
							if b.queueLevel >
								b.probeSuppressLevel {
								b.probeSuppressLevel =
									b.queueLevel
							}
						}
						b.routeFromLevel = 0
						b.routeRate = 0
						b.routeRecent = 0
						b.routeDelta = 0
						b.routeWindows = 0
						b.routeAt = time.Time{}
					}
				case queueMoved &&
					(!rateMoved || queueStrong) ||
					b.routeWindows >= needed &&
						avgSample <= b.minRTT+
							50*time.Millisecond &&
						b.routeMax-b.routeMin <= rangeTol ||
					b.routeWindows >= needed+5:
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
					wantRawVerdict := rate * (b.minRTT +
						50*time.Millisecond).Seconds() /
						trunkUsableRatio(factor)
					if queueMoved &&
						(!rateMoved || queueStrong) &&
						b.routeDelta < 0 &&
						b.level > trunkBufMin &&
						rate >= b.routeRate*0.75 &&
						(sample.recentRTT >
							b.minRTT+50*time.Millisecond &&
							float64(b.level) >
								wantRawVerdict ||
							sample.recentRTT <
								b.minRTT-trunkBaselineBand(b.minRTT)/2 ||
							b.lifeAuditDrain &&
								b.lifeMinRTT > 0 &&
								sample.recentRTT >
									b.lifeMinRTT+
										50*time.Millisecond ||
							b.routeInvalid &&
								sample.recentRTT <
									b.minRTT &&
								float64(b.level) <
									wantRawVerdict &&
								rate >=
									b.routeRate*0.90) {
						b.drainPending = true
						b.drainRate = avgRate
						b.routeFromLevel = 0
						b.routeRate = 0
						b.routeRecent = 0
						b.routeDelta = 0
						b.routeWindows = 0
						b.routeAt = time.Time{}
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
					if b.level > trunkBufMin &&
						b.routeRate*(b.minRTT+
							50*time.Millisecond).Seconds()/
							trunkUsableRatio(factor) >=
							float64(b.level)/2 &&
						avgRate > 0 &&
						time.Duration(
							trunkUsableRatio(factor)*
								float64(trunkBufWantFactor(
									avgRate, b.minRTT,
									factor))/avgRate*
								float64(time.Second))-
							b.minRTT >
							75*time.Millisecond {
						gate = 2 * time.Minute
					}
					if b.routeDelta < 0 &&
						rateMoved && sampleStable &&
						!queueMoved &&
						avgSample > b.minRTT+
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
						!(avgSample <= b.minRTT+
							50*time.Millisecond &&
							b.routeMax-b.routeMin <=
								rangeTol)
					if timeoutVerdict &&
						sampleRange <=
							75*time.Millisecond &&
						avgSample > b.minRTT+
							400*time.Millisecond &&
						gate > time.Minute {
						gate = time.Minute
					}
					expiredDown := sample.recentRTT <
						b.minRTT-trunkBaselineBand(
							b.minRTT) &&
						b.minRTT-sample.recentRTT >
							100*time.Millisecond &&
						(b.level <= trunkBufMin ||
							rate < b.routeRate*0.90 ||
							secondDrain ||
							!queueMoved)
					if expiredDown {
						expireBaseline(
							sample.recentRTT)
					}
					b.queueUntil = now.Add(gate)
					b.queueRate = avgRate
					b.queueLevel = b.level
					b.queueRecent = avgSample
					b.queueWant = trunkBufWantFactor(
						avgRate, b.minRTT, factor)
					b.queueFromLevel = b.routeFromLevel
					b.queueSince = now
					b.queueFloorHeld =
						avgRate >= b.routeRate*0.90 &&
							avgRate <= b.routeRate*1.10
					b.queueFromDrain = b.routeDelta < 0
					if b.excessAuditDrain {
						b.excessAuditDrain = false
						b.queueUntil = time.Time{}
						b.queueLevel = 0
						b.queueRate = 0
						b.queueRecent = 0
						b.queueCap = false
						b.queueDrain = false
						b.heldLevel = b.routeFromLevel
						b.heldRate = b.routeRate
						b.probeSuppressUntil =
							time.Time{}
						b.probeSuppressRate = 0
						b.probeSuppressLevel = 0
					}
					if timeoutVerdict && !expiredDown &&
						sampleRange <=
							75*time.Millisecond &&
						avgSample > b.minRTT+
							150*time.Millisecond &&
						avgRate < b.routeRate*0.85 {
						// Key invalid evidence to
						// the pre-step window: the
						// transition collapsed the
						// rate or carried the
						// sample far past where
						// the step was taken, and
						// keying to the verdict
						// averages seals that
						// collapse inside the gate.
						if b.routeRate > b.queueRate {
							b.queueRate = b.routeRate
						}
						if b.routeRecent > 0 &&
							avgSample > b.routeRecent {
							b.queueRecent =
								b.routeRecent
						}
					}
					b.queueDrain =
						b.level > trunkBufMin &&
							!expiredDown
					// A baseline learned down
					// sizes the want correctly,
					// so the gate spaces
					// re-probing without
					// capping regrowth to the
					// drained level under the
					// link rate.
					b.queueCap = !expiredDown
					if !expiredDown &&
						avgSample <= b.minRTT+
							50*time.Millisecond &&
						b.routeRate > 0 &&
						avgRate < b.routeRate*0.90 {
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
						if wantLevel :=
							trunkBufWantFactor(
								b.routeRate,
								b.minRTT,
								factor); wantLevel >
							b.level {
							b.queueLevel =
								wantLevel
							b.queueRate =
								b.routeRate
							b.queueRecent =
								time.Duration(
									trunkUsableRatio(factor) *
										float64(wantLevel) /
										b.routeRate *
										float64(time.Second))
							b.queueCap = false
							b.queueDrain = true
							b.queueWant = wantLevel
							b.queueSince = now
							b.queueUntil = now.Add(
								2 * time.Minute)
						}
					}
					if until := now.Add(
						10 * time.Minute); until.After(
						b.probeSuppressUntil) &&
						b.heldLevel != b.routeFromLevel {
						b.probeSuppressUntil =
							until
						if supRate := avgRate; supRate >
							b.probeSuppressRate {
							b.probeSuppressRate =
								supRate
						}
						if b.routeRate >
							b.probeSuppressRate {
							b.probeSuppressRate =
								b.routeRate
						}
						if b.peakRate >
							b.probeSuppressRate {
							b.probeSuppressRate =
								b.peakRate
						}
						if b.queueLevel >
							b.probeSuppressLevel {
							b.probeSuppressLevel =
								b.queueLevel
						}
						if b.peakLevel >
							b.probeSuppressLevel {
							b.probeSuppressLevel =
								b.peakLevel
						}
					}
					if b.routeDelta > 0 &&
						b.routeFromLevel <=
							trunkBufMin &&
						b.level > trunkBufMin &&
						avgRate <= 100_000 &&
						b.routeRate >= avgRate*0.90 &&
						(queueStrong ||
							movedAvg > expected/2) &&
						avgSample > b.minRTT+
							150*time.Millisecond &&
						!expiredDown {
						// An up step from the
						// floor that proved
						// queue gates at the
						// floor: a slow
						// link's floor window
						// already queues, and
						// dwelling a level
						// above it between
						// probes held the
						// larger queue for
						// half the cycle. The
						// want caps at the
						// floor and the
						// ordinary shrink
						// returns the level
						// there; forcing it
						// in the verdict
						// collapsed routes
						// that had lengthened
						// behind the step.
						b.queueUntil = now.Add(
							10 * time.Minute)
						// The verdict rate
						// scales to the floor
						// level it now gates:
						// keying it to the
						// stepped level read
						// the return's own
						// rate drop as invalid
						// evidence and
						// re-armed the probe
						// in a fast cycle.
						b.queueRate = avgRate *
							float64(trunkBufMin) /
							float64(b.level)
						b.queueLevel = trunkBufMin
						// The verdict sample
						// scales to the floor
						// the same way, so a
						// sample standing past
						// the floor queue is
						// invalid evidence
						// instead of hiding
						// under the stepped
						// level's sample.
						b.queueRecent = b.minRTT +
							time.Duration(
								float64(avgSample-
									b.minRTT)*
									float64(trunkBufMin)/
									float64(b.level))
						b.queueDrain = false
						b.queueCap = true
						b.queueWant = trunkBufMin
						b.queueSince = now
						b.probeSuppressUntil =
							b.queueUntil
						if avgRate >
							b.probeSuppressRate {
							b.probeSuppressRate =
								avgRate
						}
						if b.level >
							b.probeSuppressLevel {
							b.probeSuppressLevel =
								b.level
						}
					}
					b.routeFromLevel = 0
					b.routeRate = 0
					b.routeRecent = 0
					b.routeDelta = 0
					b.routeWindows = 0
					b.routeAt = time.Time{}
				}
			}
		}
	}
	b.rate = rate
	// Both directions size by the usable window; see
	// trunkBufWantRTT. wantRaw is the unquantized
	// sizing: a want that quantizes back to the
	// standing level from below it is not proof the
	// level is earned, and the deep tier and the
	// probe-return rule both judge by the raw value.
	want := trunkBufWantFactor(rate, b.minRTT, factor)
	if !b.write {
		want = trunkBufWantRead(rate, b.minRTT, factor)
	}
	wantRaw := rate * 0.25
	if b.minRTT > 0 {
		wantRaw = rate * (b.minRTT +
			35*time.Millisecond).Seconds() /
			trunkUsableRatio(factor)
	}
	if b.minRTT > 0 &&
		(wantRaw < float64(b.level) ||
			suspectSample == b.minRTT &&
				b.level >= 524288) &&
		!(queueGateStanding && b.queueCap &&
			!sampleMinConfirms &&
			suspectSample > b.minRTT) &&
		(sampleMinConfirms ||
			suspectSample > b.minRTT+50*time.Millisecond+
				trunkBaselineBand(b.minRTT) ||
			want < b.level &&
				suspectSample > b.minRTT+
					trunkBaselineBand(b.minRTT) &&
				suspectSample-b.minRTT > b.minRTT/2 &&
				fullRatio > 0.75 ||
			want <= b.level &&
				suspectSample <= b.minRTT+
					trunkBaselineBand(b.minRTT) &&
				wantRaw >= float64(b.level)*0.85 &&
				fullRatio > 0.75) {
		// Nearest-level sizing at the narrower
		// allowance is the settled want only
		// where a queue verdict has proven the
		// standing queue clean: there it holds
		// the queue the verdict drained to.
		// Everywhere else it undershoots the
		// window the rate clocks: a coupled
		// pair sized under its own cap shrank
		// in steps, a lengthened route's want
		// rounded back under the level serving
		// it, and positive jitter, whose sample
		// minimum confirms the baseline while
		// the mean stands in excess, pinned
		// under the link rate. Sizing there
		// rounds up at the wider allowance, so
		// the level a rate admits sizes a want
		// at or above itself; the verdict
		// drain then settles it to the nearest
		// want once the queue is proven.
		raw50 := rate * (b.minRTT +
			50*time.Millisecond).Seconds() /
			trunkUsableRatio(factor)
		want = trunkBufLevelUp(int(raw50) - 1)
		if want < trunkBufMin {
			want = trunkBufMin
		}
	}
	// Shrink hysteresis inside the confirmation
	// band: a level whose raw want at the wider
	// allowance fits inside it stands, instead
	// of shrinking to the nearest level and
	// probing back at a rate that never changed.
	if b.minRTT > 0 && want < b.level &&
		b.level > trunkBufMin && b.probeFromLevel == 0 &&
		suspectSample <= b.minRTT+
			trunkBaselineBand(b.minRTT) {
		raw50 := rate * (b.minRTT +
			50*time.Millisecond).Seconds() /
			trunkUsableRatio(factor)
		if raw50 > float64(trunkBufLevelDown(b.level-1)) &&
			raw50 <= float64(b.level) {
			want = b.level
		}
	}
	if b.minRTT > 0 && wantRaw >= float64(b.level) &&
		!sampleMinConfirms &&
		suspectSample > b.minRTT+50*time.Millisecond+
			trunkBaselineBand(b.minRTT) &&
		(b.queueUntil.IsZero() ||
			now.After(b.queueUntil)) {
		// A raw want reaching the level under a
		// sample past the allowance and its band
		// is not the clean fixed point nearest
		// sizing settles: the excess is jitter or
		// a lengthened route the window caps, and
		// rounding the want back to the level
		// pins the rate under it with no probe
		// able to fire past the standing excess.
		// Sizing growth rounds up there; a queue
		// verdict standing over the excess keeps
		// the nearest want it judged.
		if up := trunkBufLevelUp(int(wantRaw)); up > want {
			want = up
		}
	}
	if b.heldLevel > 0 {
		if mature && (rate < b.heldRate*0.75 ||
			// A rate fallen a few percent under
			// the bought rate while the sample
			// stands past the allowance and its
			// band is a route that lengthened
			// after the step proved the level:
			// the bought fixed point stood at
			// that rate inside the band, and
			// holding the floor there sealed the
			// lengthened path under its link
			// rate with no probe able to fire.
			rate < b.heldRate*0.97 &&
				b.minRTT > 0 && suspectSample >
				b.minRTT+50*time.Millisecond+
					trunkBaselineBand(b.minRTT) ||
			b.level <= b.heldLevel &&
				b.minRTT > 0 && suspectSample >
				b.minRTT+300*time.Millisecond+
					trunkBaselineBand(b.minRTT)) {
			// The bought rate fell away or the
			// sample deepened past what the
			// step proved: the floor releases
			// and ordinary sizing and drain
			// judge the level again.
			b.heldLevel = 0
			b.heldRate = 0
		} else if rate >= b.heldRate*0.90 && want < b.heldLevel {
			want = b.heldLevel
		}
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
	queueStanding := !b.queueUntil.IsZero() &&
		now.Before(b.queueUntil) && b.queueLevel > 0 &&
		b.queueRate > 0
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
	scaledQueueRate := b.queueRate
	if queueStanding && b.level < b.queueLevel {
		scaledQueueRate = b.queueRate *
			float64(b.level) / float64(b.queueLevel)
	}
	queueSampleUpper := b.queueRecent*5/4 +
		trunkBaselineBand(b.minRTT)
	if queueStanding && b.queueRecent > b.minRTT {
		if scaled := b.minRTT + time.Duration(
			float64(b.queueRecent-b.minRTT)*
				float64(b.level)/
				float64(b.queueLevel)) +
			trunkBaselineBand(b.minRTT); scaled >
			queueSampleUpper {
			queueSampleUpper = scaled
		}
	}
	if allowance := b.minRTT + 50*time.Millisecond +
		trunkBaselineBand(b.minRTT); allowance >
		queueSampleUpper {
		queueSampleUpper = allowance
	}
	// windowCapped is a rate the standing window
	// itself caps: the BDP nears the usable window
	// and the sample stands inside the queue
	// allowance, so no standing queue past the
	// allowance explains the rate and a larger
	// window is the only way the rate can rise.
	windowCapped := b.minRTT > 0 && usableNow > 0 &&
		suspectSample > 0 &&
		(suspectSample <= b.minRTT+50*time.Millisecond ||
			sampleMinConfirms) &&
		rate*b.minRTT.Seconds() >= 0.75*usableNow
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
		(b.level <= trunkBufLevelUp(b.queueLevel) ||
			float64(b.level) <= float64(want)*1.25) &&
		rate >= scaledQueueRate*0.75 &&
		(b.queueRecent == 0 || suspectSample == 0 ||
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
	// A sample sustained past the verdict sample by
	// more than the band is invalid evidence even
	// at a held rate: the verdict never judged that
	// sample, and gating on it held a lengthened
	// route under a verdict reached before the
	// lengthening. A jitter minimum confirming the
	// baseline exempts it.
	sampleJumpInvalid := b.queueRecent > 0 &&
		!sampleMinConfirms &&
		(b.level <= b.queueLevel ||
			b.level <= trunkBufLevelUp(b.queueLevel) &&
				(b.queueRate >= 200_000 &&
					rate < b.queueRate*0.95 ||
					suspectSample > b.queueRecent*2)) &&
		suspectSample > b.queueRecent+
			trunkBaselineBand(b.minRTT) &&
		(b.queueRecent <= b.minRTT ||
			suspectSample > b.minRTT+time.Duration(
				float64(b.queueRecent-b.minRTT)*
					float64(b.level)/
					float64(b.queueLevel))+
				trunkBaselineBand(b.minRTT))
	stableInvalid := suspectSample > b.minRTT+
		150*time.Millisecond &&
		b.level > trunkBufMin &&
		b.sampleMin > 0 &&
		suspectSample-b.sampleMin <=
			10*time.Millisecond &&
		fullRatio > 0.80 && fullRatio <= 1.10 &&
		rate >= b.queueRate*0.95 &&
		wantRaw < float64(b.level)*0.75
	stableRateFall := now.After(b.swingUntil) &&
		b.level <= b.queueLevel &&
		(rate < b.queueRate*0.90 ||
			b.level < trunkBufMin &&
				rate < b.queueRate*0.95) &&
		suspectSample >= b.queueRecent-
			30*time.Millisecond &&
		b.sampleMin > 0 &&
		suspectSample-b.sampleMin <=
			60*time.Millisecond &&
		(wantRaw < float64(b.level)*0.65 ||
			wantRaw < float64(b.level)*0.95 &&
				wantRaw > float64(b.level)*0.90 ||
			b.level < trunkBufMin)
	rawQueueInvalid := queueStanding && mature &&
		suspectSample >= b.minRTT+50*time.Millisecond &&
		(scaledInvalid ||
			sampleJumpInvalid ||
			// A moderate rate fall with the
			// sample standing past the verdict
			// sample is a route that lengthened
			// behind the gate by less than the
			// collapse thresholds: the verdict
			// level caps the rate under the
			// verdict rate while the sample
			// rises, which neither the queue it
			// judged nor jitter at a held rate
			// explains.
			rate < b.queueRate*0.95 &&
				suspectSample > b.queueRecent+
					trunkBaselineBand(b.minRTT)/2 ||
			stableRateFall ||
			// A stable sample deep past the
			// baseline at a full window whose
			// raw want sits far under the level
			// is a lengthened route the verdict
			// judged as queue: the sample stands
			// at its minimum, so no queue is
			// building or swinging, and gating
			// it seals the stale baseline.
			stableInvalid)
	if rawQueueInvalid {
		if b.queueInvalidWindows == 0 ||
			suspectSample < b.queueInvalidMin-
				trunkBaselineBand(b.minRTT) ||
			suspectSample > b.queueInvalidMax+
				trunkBaselineBand(b.minRTT) {
			b.queueInvalidWindows = 0
			b.queueInvalidMin = suspectSample
			b.queueInvalidMax = suspectSample
		}
		if suspectSample < b.queueInvalidMin {
			b.queueInvalidMin = suspectSample
		}
		if suspectSample > b.queueInvalidMax {
			b.queueInvalidMax = suspectSample
		}
		b.queueInvalidWindows++
	} else if mature {
		b.queueInvalidWindows = 0
		b.queueInvalidMin = 0
		b.queueInvalidMax = 0
	}
	invalidNeeded := 3
	if b.minRTT > 0 &&
		(suspectSample > b.minRTT+700*time.Millisecond ||
			rate < scaledQueueRate*0.6 ||
			sampleJumpInvalid && !scaledInvalid ||
			rawQueueInvalid && !scaledInvalid &&
				!stableInvalid && !stableRateFall) {
		invalidNeeded = int(6000 *
			time.Millisecond / b.minRTT)
		if invalidNeeded < 8 {
			invalidNeeded = 8
		}
		if invalidNeeded > 32 {
			invalidNeeded = 32
		}
	}
	if b.queueRate > 0 && rate < b.queueRate/4 &&
		suspectSample > b.minRTT+500*time.Millisecond {
		// A rate collapsed past a quarter of the
		// verdict rate under deep excess is not a
		// swing the gate explains: the long
		// persistence above stands a depression
		// queue at its full depth for seconds
		// before the separating step may drain
		// it. About a second of mature windows
		// separates the collapse from a burst
		// gap; the step verdict still judges
		// queue against route by the sample's
		// response.
		fast := int(1000 * time.Millisecond / b.minRTT)
		if fast < 3 {
			fast = 3
		}
		if fast > 8 {
			fast = 8
		}
		if invalidNeeded > fast {
			invalidNeeded = fast
		}
	}
	queueInvalid := rawQueueInvalid &&
		b.queueInvalidWindows >= invalidNeeded
	// Inside the gate's level keying, only invalid
	// evidence re-arms the route probe: a sample or
	// rate swing past the explained bounds is as
	// consistent with other traffic moving across
	// the bottleneck as with a route change, and
	// arming on the swing alone re-probed every
	// swing. A level that escaped the keying, or
	// no standing verdict, arms as before.
	queueGateBlocks := queueStanding &&
		(b.level <= trunkBufLevelUp(b.queueLevel) ||
			float64(b.level) <= float64(want)*1.25)
	// The cap never holds the want under the sizing
	// want at a level the window itself caps: the
	// verdict level is then the rate's ceiling, the
	// want sized by the capped rate already reaches
	// past it, and capping there pinned the path
	// under its link rate for the gate's span.
	queueCapWant := queueExplained && b.queueCap &&
		!windowCapped &&
		b.level <= b.queueLevel
	if queueCapWant && want > b.queueLevel {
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
		want = b.queueLevel
	}
	if queueCapWant && want < b.queueLevel &&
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
		floorLevel := b.queueLevel
		if b.queueWant > 0 &&
			(b.queueFloorHeld ||
				suspectSample > b.minRTT+
					150*time.Millisecond &&
					(rate < b.queueRate*0.90 ||
						rate >= b.queueRate*0.97 &&
							b.queueLevel >
								b.queueWant*5/4)) {
			floorLevel = b.queueWant
			if b.queueFromLevel > 0 &&
				b.queueFromLevel < floorLevel {
				floorLevel = b.queueFromLevel
			}
			if floorLevel > b.queueLevel {
				floorLevel = b.queueLevel
			}
		}
		if want < floorLevel {
			want = floorLevel
		}
	}
	regrowRaised := false
	if queueCapWant && mature && b.level < b.queueLevel &&
		now.After(b.swingUntil) &&
		rate < b.queueRate*0.90 &&
		rate >= scaledQueueRate*0.90 &&
		want < b.queueLevel {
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
		// not cycle on every low window. Only a
		// mature window proves the drop: a young
		// anchor understates a held rate by its
		// age over the RTT, and regrowing on it
		// restored the excursion queue the drain
		// had just removed at the same rate.
		want = b.queueLevel
		regrowRaised = true
		b.queueWant = b.queueLevel
		b.queueFromLevel = b.queueLevel
	}
	b.want = want
	// Jump and probe growth past the BDP want needs
	// saturation evidence, not merely a fast rate: the
	// usable window is roughly five quarters of the
	// request where the kernel doubles it (the whole
	// request where it does not), so a buffer-capped
	// direction measures a BDP near that usable
	// window, while a demand-limited rate whose BDP
	// sits well under it is already served by the
	// standing level. Without the evidence a constant
	// 300KB/s at 185ms on a sufficient 64KiB level
	// jumped to 256KiB, shrank back over eight low
	// windows, and jumped again forever, holding a
	// queue peak near 1.7s at a rate that never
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
	// Young-anchor and unproven windows hold both
	// counts, neither
	// advancing nor clearing them, because their
	// bound understates or cannot prove the rate;
	// only a mature proven window speaks, and a
	// warmup window proves nothing either way.
	bdp := rate * b.minRTT.Seconds()
	usable := trunkUsableRatio(factor) * float64(b.level)
	saturated := b.minRTT == 0 || bdp > 0.92*usable
	weakSaturated := b.minRTT > 0 && !saturated &&
		bdp > 0.75*usable && want <= b.level
	deepRatio := 0.0
	if usable > 0 {
		deepRatio = bdp / usable
	}
	deepSaturated := b.minRTT > 0 && !saturated &&
		deepRatio > 0.32 && want <= b.level &&
		wantRaw < float64(b.level)
	probeSuppressed := now.Before(b.probeSuppressUntil) &&
		rate <= b.probeSuppressRate*2 &&
		(b.level <= b.probeSuppressLevel ||
			rate <= b.probeSuppressRate*1.25) &&
		// A saturated window whose raw sizing want
		// reaches the level, with the sample inside
		// its allowance, shortly after the baseline
		// expired upward is a fixed point the
		// window caps at the drained level, not a
		// returned excursion: suppression there
		// seals the level under the link rate for
		// its whole span. Without the expiry the
		// same shape is the clean fixed point a
		// returned probe already judged, and
		// exempting it re-probed that point on
		// every return cycle.
		!(saturated && wantRaw >= float64(b.level) &&
			!b.queueCap &&
			suspectSample <= b.minRTT+50*time.Millisecond &&
			!b.baselineUpAt.IsZero()) &&
		// An excess past the confirmation band at
		// a rate fallen under the suppression rate
		// is a route that lengthened after the
		// probe returned: the clean fixed point
		// the suppression judged stood at that
		// rate inside the band, and sealing the
		// level there pins the lengthened path
		// under its link rate for the whole span.
		// Jitter at a held rate does not bypass.
		!(b.minRTT > 0 &&
			suspectSample >= b.minRTT+
				trunkBaselineBand(b.minRTT) &&
			rate < b.probeSuppressRate*0.97 &&
			wantRaw >= float64(b.level)*0.9 &&
			fullRatio > 0.80 && fullRatio <= 1.25)
	deepRequired := 10
	switch {
	case deepRatio <= 0.48:
		spacing := b.minRTT
		if spacing < 200*time.Millisecond {
			spacing = 200 * time.Millisecond
		}
		persist := 180 * time.Second
		if b.deepChain {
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
	case want == b.level && b.level > trunkBufMin:
		deepRequired = 30
		if !b.deepChain {
			deepRequired = 600
		}
	}
	if b.warm && !wireYoung && wireProof {
		if weakSaturated {
			b.satWindows++
		} else {
			b.satWindows = 0
		}
		if deepSaturated && !probeSuppressed {
			b.deepSatWindows++
		} else if !deepSaturated ||
			deepRatio <= 0.48 {
			b.deepSatWindows = 0
		}
	}
	// A deep chain continues only where the rate
	// rose with the step it reached: a demand-
	// limited rate stands still across the
	// excursion, and re-probing it on the chain
	// persistence stacked a second excursion on
	// the first before its return could judge it.
	deepQualified := deepSaturated &&
		b.deepSatWindows >= deepRequired &&
		(!b.deepChain || b.deepFromLevel == 0 ||
			rate > b.deepRate*1.05)
	// A raw want reaching the level at a full
	// window inside the allowance is saturation
	// evidence the BDP ratio misses when the
	// baseline understates the path: the ratio
	// scales with the stale baseline, while the
	// raw want already credits the allowance the
	// sample stands in. The probe step separates
	// the window-capped pin from the clean fixed
	// point by its rate response.
	rawWantProbe := b.minRTT > 0 &&
		wantRaw >= float64(b.level) &&
		fullRatio > 0.80 && fullRatio <= 1.25 &&
		suspectSample <= b.minRTT+50*time.Millisecond+
			trunkBaselineBand(b.minRTT)
	probeSaturated := saturated || b.satWindows >= 3 ||
		deepQualified || rawWantProbe
	if !now.Before(b.probeSuppressUntil) {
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
		b.probeSuppressUntil = time.Time{}
		b.probeSuppressRate = 0
		b.probeSuppressLevel = 0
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
	// down where the want already reaches the level,
	// does not reach half of it, or the ceiling
	// leaves no room up: a level at its want holding
	// excess queue is overshot or sized by a
	// stale-high baseline, and stepping it up only
	// deepens the queue the probe is meant to judge,
	// while the down step drains it and its response
	// separates queue from route as surely as
	// growing does. While a saturation probe return
	// is pending and the want sits under the level,
	// the return shrink resolves the excursion and
	// the route probe does not stack on it; where
	// the want reaches the level no shrink can
	// return it, or a standing verdict was
	// invalidated and the shrink holds for the
	// route probe, a far longer ambiguous excess
	// preempts the pending return with the drain
	// step instead of deadlocking against it. Jump
	// and saturation growth wait on an ambiguous
	// excess, so the two probes never stack on the
	// same evidence. While a route probe stands,
	// shrink holds, so the response is the step's
	// alone.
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
	// attributes a standing excess sample to the
	// window it opened: the sample product clocks
	// at the usable window, which is the probe's
	// own queue, not route evidence.
	deepOwnQueue := b.deepChain &&
		b.deepFromLevel > 0 &&
		rate >= b.deepRate*0.98 &&
		suspectSample > b.minRTT+50*time.Millisecond &&
		fullRatio <= 1.05 &&
		rate*suspectSample.Seconds() <= usableNow*1.05
	if deepOwnQueue && fullRatio >= 0.97 &&
		queueStanding && b.queueLevel != b.level {
		// The chain reached the link rate: hold
		// the level it reached instead of draining
		// the queue the escape opened.
		b.queueUntil = now.Add(10 * time.Minute)
		b.queueRate = rate
		b.queueLevel = b.level
		b.queueRecent = suspectSample
		b.queueDrain = false
		b.queueCap = true
	}
	ambiguousExcess := b.minRTT > 0 &&
		suspectSample > 0 && !deepOwnQueue &&
		(suspectSample-b.minRTT > 50*time.Millisecond ||
			suspectSample-b.minRTT >=
				50*time.Millisecond &&
				(queueInvalid ||
					b.sampleMin > 0 &&
						suspectSample-b.sampleMin <=
							10*time.Millisecond)) &&
		(suspectSample-b.minRTT > 75*time.Millisecond ||
			queueInvalid ||
			b.queueUntil.IsZero() ||
			now.After(b.queueUntil.Add(time.Minute))) &&
		(suspectSample >
			b.minRTT+trunkBaselineBand(b.minRTT) ||
			wantRaw >= float64(b.level)*0.9) &&
		(fullRatio > 0.80 ||
			b.heldLevel >= b.level &&
				b.heldLevel > 0 &&
				fullRatio > 0.65) &&
		fullRatio <= 1.90
	// Jump and saturation growth also wait on any
	// standing excess near a full window, not only
	// the ambiguous band: jitter flickering the
	// product outside the band otherwise lets an
	// excursion stack on the queue the route probe
	// is judging.
	queueStandingSample := b.minRTT > 0 &&
		suspectSample-b.minRTT > 35*time.Millisecond &&
		nearFull && !deepOwnQueue &&
		// A raw want reaching the level inside
		// the allowance and its band is the
		// window-capped lengthening shape, not
		// a standing queue to wait on: blocking
		// the probe there pins the rate under
		// the link while the route evidence
		// sits inside the band. The step's rate
		// response separates the two.
		!(wantRaw >= float64(b.level)*0.95 &&
			suspectSample <= b.minRTT+
				50*time.Millisecond+
				trunkBaselineBand(b.minRTT))
	// A jump-scale step whose rate rose far less
	// than the step, with the sizing want far
	// under the level it reached, overshot the
	// demand or link rate: the partial rise is
	// the step reaching that rate, not proof
	// the level serves it, and the excursion is
	// pending return however far past the
	// probe rate the partial rise stands. A
	// finer step keeps the ordinary pending
	// bound, where a partial rise can be the
	// bought share or depressed cap the hold
	// below serves. Only a mature window
	// judges it: a young anchor understates
	// the rate and the raw want by its age
	// over the RTT, reading every jump-scale
	// step as an overshoot before the mature
	// rate arrives; the verdict then latches
	// across the young windows after it, whose
	// bought count would otherwise resurrect
	// the excursion between mature lows.
	if b.probeFromLevel == 0 {
		b.overshootReturn = false
	}
	if mature && b.probeFromLevel > 0 &&
		b.level > b.probeFromLevel*3/2 &&
		b.probeRate > 0 &&
		rate < b.probeRate*float64(b.level)/
			float64(b.probeFromLevel)*0.85 &&
		wantRaw < float64(b.level)*0.62 {
		b.overshootReturn = true
	}
	overshootPending := b.overshootReturn &&
		b.probeFromLevel > 0 &&
		b.level > b.probeFromLevel*3/2
	// A held floor under the level at its held
	// rate is a judged return to the serving
	// level: the excess sample is the excursion
	// queue the return drains, not route
	// evidence holding the shrink.
	heldReturn := b.heldLevel > 0 &&
		b.heldLevel < b.level &&
		rate >= b.heldRate*0.90
	probePending := b.probeFromLevel > 0 &&
		b.level > b.probeFromLevel &&
		(rate <= b.probeRate*1.25 || overshootPending)
	probeBlock := probePending && want < b.level &&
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
	floorSuppressed := b.level <= trunkBufMin &&
		now.Before(b.probeSuppressUntil) &&
		rate >= b.probeSuppressRate*0.90 &&
		!b.routeRearm &&
		!(queueInvalid && b.level <= trunkBufMin)
	// Share-probe verdict: a step up under a stable
	// window-capped excess either bought rate,
	// proving other traffic holds the rest of the
	// queue and the larger window earns its share,
	// or it did not, and the excursion returns
	// under a long share suppression. Success
	// rekeys the queue verdict at the level the
	// step reached, so its floor holds the share
	// and the route probe does not drain it back.
	if b.shareFromLevel > 0 && b.warm && wireProof &&
		!wireYoung {
		if rate >= b.shareRate*1.05 {
			b.shareProveWindows++
		} else {
			b.shareProveWindows = 0
		}
		switch {
		case b.level <= b.shareFromLevel:
			b.shareFromLevel = 0
			b.shareRate = 0
			b.shareProveWindows = 0
		case b.shareProveWindows >= 3:
			b.queueUntil = now.Add(5 * time.Minute)
			b.queueRate = rate
			b.queueLevel = b.level
			b.queueRecent = suspectSample
			b.queueWant = b.level
			b.queueFromLevel = b.level
			b.queueSince = now
			b.queueCap = true
			b.queueDrain = false
			b.probeFromLevel = 0
			b.probeRate = 0
			b.shareFromLevel = 0
			b.shareRate = 0
			b.shareProveWindows = 0
			b.shareProved = true
			b.shareFloorFailed = false
		case now.Sub(b.shareAt) > 12*time.Second:
			b.shareSuppressUntil =
				now.Add(5 * time.Minute)
			if b.shareFromLevel <= trunkBufMin {
				b.shareFloorFailed = true
			}
			b.shareFromLevel = 0
			b.shareRate = 0
			b.shareProveWindows = 0
			b.shareProved = false
		}
	}
	// A share probe qualifies only under a queue
	// verdict that has stood stable at its level
	// while the sizing want sits well under that
	// level: the window is full by the sample, the
	// baseline is already judged correct, and the
	// rate is depressed under what the baseline
	// sizing expects, which is the signature of a
	// queue other traffic holds most of, or of a
	// route that lengthened behind the verdict
	// gate, whose window the stale sizing want
	// caps at the same shape. Stable excess at
	// any depth qualifies: capping the excess, or
	// flooring the want ratio, sealed exactly the
	// deep cases, where the share had already
	// collapsed furthest and a demand-limited
	// lengthening pinned under demand for the
	// gate's whole span. The cadence bounds how
	// fast share can be bought, scaled by the
	// excess depth and by proof: a deep stable
	// excess is not jitter flicker, and a step
	// that already bought rate has proven the
	// queue's shape, so neither waits out the
	// shallow cadence. A step that buys nothing
	// suppresses the next for minutes, which is
	// what bounds the queue tax.
	shareExcess := suspectSample - b.minRTT
	shareSpacing := 20 * time.Second
	if shareExcess > 250*time.Millisecond {
		shareSpacing = 8 * time.Second
	}
	if shareExcess > 500*time.Millisecond {
		shareSpacing = 5 * time.Second
	}
	if b.shareProved && shareExcess > 250*time.Millisecond {
		// Proof shortens the cadence only in deep
		// excess: at ordinary depth the eager
		// cadence churned the probe against
		// swinging cross traffic, whose steps
		// buy rate on every swing without the
		// queue's shape being proven stable.
		proved := 8 * time.Second
		if shareExcess > 500*time.Millisecond {
			proved = 4 * time.Second
		}
		if shareSpacing > proved {
			shareSpacing = proved
		}
	}
	shareDrainWait := 90 * time.Second
	if shareExcess > 250*time.Millisecond {
		shareDrainWait = 8 * time.Second
	}
	if shareExcess > 500*time.Millisecond {
		shareDrainWait = 5 * time.Second
	}
	// The want-ratio floor bounds how far share
	// climbs past the sizing want, scaled by the
	// excess depth: a shallow excess stops near
	// the want, where the queue tax of the next
	// step outweighs the share it buys, while a
	// deep excess, where share has collapsed
	// furthest or the route lengthened behind
	// the gate, climbs far past it. No floor at
	// all climbed to fair-share parity and
	// stood most of a second of queue.
	shareWantFloor := 0.55
	if shareExcess > 250*time.Millisecond {
		shareWantFloor = 0.35
	}
	if shareExcess > 500*time.Millisecond {
		shareWantFloor = 0.17
	}
	if b.shareProved &&
		shareExcess > 250*time.Millisecond {
		shareDrainWait = shareSpacing
	}
	shareFullCap := 1.15
	if shareExcess > 250*time.Millisecond {
		shareFullCap = 1.25
	}
	// A level under the floor was drained there by
	// a queue verdict; stepping back up from it is
	// regrowth, not a floor share step.
	floorShare := b.level == trunkBufMin
	shareQualified := mature && queueStanding && b.queueCap &&
		now.After(b.swingUntil) &&
		shareExcess > 75*time.Millisecond &&
		!sampleMinConfirms &&
		!(b.heldLevel >= b.level && b.heldLevel > 0 &&
			rate >= b.heldRate*0.90) &&
		// A probe step that already bought rate
		// is judged at its level before share
		// stacks another step on it.
		!(b.probeFromLevel > 0 &&
			b.level > b.probeFromLevel &&
			rate >= b.probeRate*1.02 &&
			want < b.level) &&
		(!b.queueFromDrain ||
			now.Sub(b.queueSince) >= shareDrainWait) &&
		b.shareFromLevel == 0 &&
		(!probePending ||
			shareExcess > 250*time.Millisecond ||
			now.Sub(b.queueSince) >= 20*time.Second) &&
		!b.queueSince.IsZero() &&
		(now.Sub(b.queueSince) >= shareSpacing ||
			b.level < b.queueLevel &&
				suspectSample >= b.queueRecent-
					trunkBaselineBand(b.minRTT)/2) &&
		(b.shareAt.IsZero() ||
			now.Sub(b.shareAt) >= shareSpacing) &&
		now.After(b.shareSuppressUntil) &&
		b.level <= trunkBufLevelUp(b.queueLevel) &&
		b.level > trunkBufMin &&
		b.level <= 65536 &&
		wantRaw < float64(b.level)*0.85 &&
		wantRaw > float64(b.level)*shareWantFloor &&
		fullRatio > 0.80 && fullRatio <= shareFullCap &&
		shareExcess > 50*time.Millisecond &&
		rate >= scaledQueueRate*0.90 &&
		// A rate collapsed far under the verdict
		// rate is a link-rate fall, not share to
		// buy: stepping up there grows the
		// depression queue the shrink is draining.
		rate >= b.queueRate/2 &&
		suspectSample <= queueSampleUpper &&
		// The excess must stand stable: a sample
		// far past its recent minimum is a queue
		// still building or swinging across the
		// bottleneck, and stepping up there buys
		// queue, not share. A stable cross queue
		// stands at its minimum.
		(b.sampleMin == 0 ||
			suspectSample-b.sampleMin <=
				75*time.Millisecond)
	// A proven share verdict standing inside its
	// sample bound is not route evidence: the
	// sample rising with each share step reads as
	// invalid evidence behind the gate, and the
	// route probe's drain chain then collapses
	// the share the steps bought, in a cycle.
	shareStanding := b.shareProved && queueStanding &&
		suspectSample <= queueSampleUpper &&
		rate >= b.queueRate/2
	// A held level standing at its bought rate is
	// not route evidence either: the excess is
	// the allowance and stale-baseline margin the
	// probe step already separated by buying
	// rate, and draining it cycles against the
	// floor that holds it.
	heldProven := b.heldLevel > 0 &&
		b.level <= b.heldLevel &&
		rate >= b.heldRate*0.90 &&
		wantRaw >= float64(b.level)*0.80 &&
		suspectSample <= b.minRTT+b.minRTT/2+
			50*time.Millisecond+
			trunkBaselineBand(b.minRTT)
	boughtStanding := b.probeFromLevel > 0 &&
		b.level > b.probeFromLevel &&
		!overshootPending &&
		rate >= b.probeRate*1.02 &&
		want < b.level &&
		suspectSample <= b.minRTT+b.minRTT/2+
			50*time.Millisecond+
			trunkBaselineBand(b.minRTT)
	heldStanding := heldProven || boughtStanding ||
		// A level at its sizing want with the
		// raw want reaching it, standing in
		// allowance excess at a full window, is
		// the clean fixed point: draining it
		// pins the rate under the link at the
		// drained level. A shortened route
		// hiding there stands in deeper excess
		// or a want far under the level, and
		// still arms.
		want >= b.level &&
			wantRaw >= float64(b.level)*0.85 &&
			fullRatio > 0.80 && fullRatio <= 1.10 &&
			// A rate fallen from the verdict or
			// suppression rate is a lengthening
			// the step must separate, not the
			// clean fixed point standing.
			rate >= b.queueRate*0.97 &&
			rate >= b.probeSuppressRate*0.97 &&
			suspectSample <= b.minRTT+
				150*time.Millisecond+
				trunkBaselineBand(b.minRTT)
	if queueInvalid && b.queueRecent > 0 &&
		suspectSample > b.queueRecent+
			trunkBaselineBand(b.minRTT) {
		// Invalid evidence with the sample past
		// the verdict sample is not the fixed
		// point the hold proved: the route
		// lengthened behind the gate after the
		// step bought its rate, and holding the
		// level sealed the stale baseline for
		// the gate's whole span.
		heldStanding = false
	}
	if b.warm && !wireYoung && wireProof {
		if ambiguousExcess &&
			!(heldReturn && !deepOwnQueue) &&
			!floorSuppressed &&
			(now.After(b.swingUntil) ||
				b.level <= 32768 ||
				b.sampleMin <= b.minRTT+
					trunkBaselineBand(b.minRTT) &&
					suspectSample-b.sampleMin >=
						480*time.Millisecond &&
					rate < b.queueRate*0.90) &&
			!shareStanding &&
			(!heldStanding ||
				boughtStanding &&
					suspectSample >= b.minRTT+
						50*time.Millisecond) &&
			(!queueGateBlocks || queueInvalid) &&
			b.routeFromLevel == 0 && !probeBlock {
			b.excessWindows++
			if probePending && want >= b.level &&
				suspectSample <= b.minRTT+
					trunkBaselineBand(b.minRTT) &&
				b.excessWindows >= 3 {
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
				b.probeFromLevel = 0
				b.probeRate = 0
				b.excessWindows = 0
			}
		} else if queueGateBlocks && !queueInvalid ||
			probeBlock || floorSuppressed ||
			heldStanding || heldReturn || shareStanding ||
			suspectSample <= b.minRTT+50*time.Millisecond ||
			!ambiguousExcess &&
				!(suspectSample-b.minRTT >
					50*time.Millisecond &&
					suspectSample > b.minRTT+
						trunkBaselineBand(b.minRTT)) {
			// An excess sample whose product a
			// rate measurement mismatch pushed
			// just past the band holds the count:
			// the excess stands, only its band
			// arithmetic flickered.
			b.excessWindows = 0
		}
	}
	routeRaised := false
	routeShrinkRaised := false
	routeTarget := 0
	routeRaiseRate := rate
	routeRaiseRecent := suspectSample
	if queueStanding && b.queueCap &&
		now.After(b.swingUntil) &&
		b.level <= trunkBufMin && b.level > 6<<10 &&
		b.routeFromLevel == 0 && b.warm && !wireYoung &&
		wireProof && !b.queueSince.IsZero() &&
		now.Sub(b.queueSince) >= 10*time.Second &&
		!b.shareProved &&
		suspectSample > b.minRTT+120*time.Millisecond &&
		suspectSample < b.minRTT+700*time.Millisecond &&
		wantRaw < float64(b.level)*0.75 &&
		fullRatio <= 1.10 &&
		rate >= scaledQueueRate*0.90 &&
		suspectSample <= queueSampleUpper {
		// Proven-slow floor drain: a queue verdict
		// standing at the floor with deep excess
		// and a sizing want far under the floor
		// proves the floor window itself queues
		// hundreds of milliseconds on a slow link.
		// Step one finer level under the floor;
		// the verdict rekeys there if the sample
		// falls with the window, and the drain
		// repeats while excess stands. Sizing
		// alone never goes under the floor, so a
		// path that speeds up regrows through the
		// ordinary want and saturation probe, and
		// a demand-limited fixed point whose
		// sample stands in its allowance never
		// drains. A sample product past the
		// usable window is queue other traffic
		// holds or a lengthened route, where the
		// floor window is share or BDP the drain
		// would surrender, so it never drains
		// there either. The step goes straight
		// to the level the rate sizes at a
		// 100ms allowance: one finer level per
		// verdict span spent the probe budget
		// walking the floor down in steps the
		// standing excess already predicted.
		routeTarget = trunkBufLevelDown(int(rate *
			(b.minRTT + 100*time.Millisecond).Seconds() /
			trunkUsableRatio(factor)))
		if routeTarget < 6<<10 {
			routeTarget = 6 << 10
		}
		if up := trunkBufLevelDown(b.level - 1); routeTarget > up {
			routeTarget = up
		}
		want = routeTarget
		routeShrinkRaised = true
	}
	if b.drainPending && b.warm && !wireYoung &&
		wireProof && b.routeFromLevel == 0 &&
		!routeShrinkRaised &&
		(b.lifeAuditDrain ||
			!heldProven && !boughtStanding) {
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
		b.drainPending = false
		if rate >= b.drainRate*0.88 &&
			b.level > trunkBufMin &&
			sample.recentRTT > 0 {
			routeTarget = trunkBufLevelDown(
				b.level * 3 / 4)
			if sample.recentRTT >= b.minRTT &&
				!(b.lifeAuditDrain &&
					b.lifeMinRTT > 0 &&
					sample.recentRTT >
						b.lifeMinRTT+
							50*time.Millisecond &&
					float64(b.level) < wantRaw*0.9) {
				// Stop at the sizing want: a
				// step past it overshoots to a
				// level the window caps, where
				// suppression then pins the
				// rate. A want standing at the
				// level does not cancel the
				// step while excess stands;
				// the raw want's level bounds
				// that case.
				if b.want <= b.level &&
					routeTarget < b.want &&
					suspectSample <= b.minRTT+
						150*time.Millisecond+
						trunkBaselineBand(b.minRTT) {
					routeTarget = b.want
				} else if wantRawDrain := rate *
					(b.minRTT +
						50*time.Millisecond).Seconds() /
					trunkUsableRatio(factor); routeTarget <
					trunkBufLevelDown(
						int(wantRawDrain)) {
					routeTarget = trunkBufLevelDown(
						int(wantRawDrain))
				}
			}
			if routeTarget < b.level {
				want = routeTarget
				routeShrinkRaised = true
				routeRaiseRecent = sample.recentRTT
			}
		}
		b.drainRate = 0
	}
	if b.queueDrain && !b.queueUntil.IsZero() &&
		!now.Before(b.queueUntil) && b.warm &&
		b.heldLevel < b.level &&
		!wireYoung && wireProof && !heldProven &&
		!boughtStanding &&
		b.routeFromLevel == 0 && !routeShrinkRaised &&
		b.level > trunkBufMin &&
		b.level <= trunkBufLevelUp(b.queueLevel) &&
		rate >= b.queueRate*0.88 &&
		suspectSample > b.minRTT+50*time.Millisecond &&
		fullRatio > 0.80 &&
		!(want >= b.level && fullRatio > 1.25) {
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
		routeTarget = trunkBufLevelDown(b.level - 1)
		want = routeTarget
		routeShrinkRaised = true
		routeRaiseRecent = suspectSample
		b.queueUntil = time.Time{}
		b.queueRate = 0
		b.queueLevel = 0
		b.queueRecent = 0
		b.queueDrain = false
		b.queueCap = false
		b.excessWindows = 0
	}
	if b.lifeMinRTT == 0 ||
		(b.minRTT <= b.lifeMinRTT*5/4+25*time.Millisecond &&
			suspectSample <= b.minRTT+100*time.Millisecond) {
		// The drain chain ends when the baseline
		// is back near the lifetime minimum and
		// the excess it was draining has cleared;
		// a baseline that fell back while the
		// level and its queue stand keeps the
		// chain armed.
		b.lifeAuditDrain = false
	}
	// Shortening audit: a baseline standing far
	// above the lifetime minimum may be a route
	// that returned short behind its standing
	// queue, or jitter the baseline ratcheted
	// through; either stands at a full window with
	// a sample no ordinary rule can separate from
	// a legitimately long route, and a queue gate
	// renewed there held the long route's queue
	// indefinitely. One drain step on a slow clock
	// separates them: a shortened route's sample
	// falls with the window and the verdict chain
	// learns it down, a long route's sample stands
	// and regrowth restores the level. The step
	// preempts a standing gate, whose verdict
	// judged the old sample, not this question.
	// Deep saturation does not gate the audit: a
	// baseline far above the lifetime minimum
	// sizes the want so the standing rate always
	// reads deep-saturated against it, and gating
	// on that sealed the audit shut.
	// The interval scales only mildly with the
	// baseline: a baseline far above the lifetime
	// minimum is exactly the stale-high case, and
	// scaling the clock by it in full stretched
	// the shortening learn past minutes of
	// standing queue, while a fixed short clock
	// taxed a legitimately long route's tail with
	// drain and regrowth cycles.
	auditInterval := 75*time.Second + b.minRTT*50
	if auditInterval > 140*time.Second {
		auditInterval = 140 * time.Second
	}
	// A route that shortened back under its own
	// queue stands in deep excess at a full window
	// with the sizing want far under the level the
	// long route proved, and a history of baseline
	// movement: the baseline still stands far above
	// the lifetime minimum, or it expired up and
	// fell back while the level stayed. The sample
	// cannot fall under the baseline while the
	// window stands, so no suspect or reseed
	// separates it, and the audit interval set by
	// an earlier flat verdict on the long route
	// must not hold the queue for minutes. The
	// drain step bypasses the interval and repeats
	// on a short clock while the shape stands; the
	// verdict chain still learns the baseline only
	// as the sample falls with the window at a
	// held rate, and a legitimately long route,
	// whose want stands at its level, never takes
	// the step.
	baselineStale := b.lifeMinRTT > 0 &&
		b.minRTT > b.lifeMinRTT*5/4+25*time.Millisecond
	// The flap shape is a baseline far above the
	// lifetime minimum standing in moderate excess
	// at a full window, or a baseline fallen from
	// its peak with the sample still far past the
	// lifetime minimum: a route that shortened
	// back under its queue, at any link rate and
	// flap depth. One finer level per short clock
	// separates it from a legitimately long route,
	// whose sample stands while the verdict chain
	// regrows the level; a shortened route's
	// sample falls with the window at a held rate
	// and the chain drains further.
	lifeWantRaw := rate *
		(b.lifeMinRTT + 50*time.Millisecond).Seconds() /
		trunkUsableRatio(factor)
	// The audit gate is divergence plus standing
	// queue, rate-scaled: the baseline stands far
	// past the lifetime minimum, the sample stands
	// far past it too (queue the baseline cannot
	// explain if the route returned short), and
	// the level stands well past what the lifetime
	// minimum sizes at the proven rate. No absolute
	// rate floor: a slow link flaps the same shape
	// at smaller windows, and its clock scales by
	// the sample instead. The drain step's answer
	// separates the shapes: a shortened route's
	// sample falls at a held rate and the chain
	// drains on, a long route's rate falls and
	// regrowth restores the level.
	flapClock := 2 * suspectSample
	if flapClock < 500*time.Millisecond {
		flapClock = 500 * time.Millisecond
	}
	if flapClock > 4*time.Second {
		flapClock = 4 * time.Second
	}
	flapAudit := b.lifeMinRTT > 0 && rate > 0 &&
		fullRatio > 0.70 && fullRatio <= 1.35 &&
		(baselineStale &&
			float64(b.level) > wantRaw*1.08 &&
			suspectSample > b.minRTT+50*time.Millisecond &&
			suspectSample <= b.minRTT+250*time.Millisecond &&
			(b.minRTT > 5*b.lifeMinRTT/2 &&
				!b.baselineUpAt.IsZero() &&
				now.Sub(b.baselineUpAt) < 60*time.Second ||
				float64(b.level) > wantRaw*1.15) ||
			baselineStale &&
				suspectSample > b.lifeMinRTT+100*time.Millisecond &&
				(suspectSample < b.minRTT-25*time.Millisecond ||
					b.basePeak > b.minRTT+50*time.Millisecond) ||
			// A baseline that already fell back
			// near the lifetime minimum while the
			// level regrew to the floor stands in
			// the same shape with no stale
			// baseline left to key on: sizing
			// never goes under the floor, the
			// stable-excess audit needs a level
			// past it, and probe suppression
			// judged on the long route blocks the
			// excess evidence that would earn a
			// queue verdict there, so the floor
			// window's queue stands for the
			// suppression span. The fallen peak
			// is the flap history, and a raw want
			// far under the floor separates the
			// standing queue from a serving
			// level; the drain step's verdict
			// regrows it if the rate falls.
			b.level <= trunkBufMin &&
				b.basePeak > b.minRTT+50*time.Millisecond &&
				suspectSample > b.lifeMinRTT+100*time.Millisecond &&
				suspectSample > b.minRTT+50*time.Millisecond &&
				float64(b.level) > wantRaw*3/2 ||
			baselineStale && b.lifeAuditDrain &&
				!b.baselineUpAt.IsZero() &&
				now.Sub(b.baselineUpAt) > 30*time.Second &&
				suspectSample > b.lifeMinRTT+100*time.Millisecond &&
				suspectSample <= b.minRTT+50*time.Millisecond &&
				float64(b.level) > lifeWantRaw*3/2 &&
				(b.minRTT <= 450*time.Millisecond ||
					float64(b.level) < wantRaw*0.9) ||
			// Held-rate drain chain: a step that
			// held its rate at a level still past
			// the sizing want is queue proof and
			// the chain drains on the flap clock.
			// At or under the want the rate held
			// because the window still covers
			// the BDP the baseline sizes;
			// draining further cuts into it, and
			// a sample falling under the baseline
			// there is the shortened-route
			// evidence the other arms judge.
			b.lifeAuditDrain &&
				b.auditFromLevel > b.level &&
				b.auditRate > 0 &&
				rate >= b.auditRate*0.97 &&
				float64(b.level) > wantRaw &&
				suspectSample > b.lifeMinRTT+120*time.Millisecond &&
				float64(b.level) > lifeWantRaw*5/4) &&
		(b.lifeAuditAt.IsZero() ||
			now.Sub(b.lifeAuditAt) > flapClock) &&
		(b.routeVerdictAt.IsZero() ||
			now.Sub(b.routeVerdictAt) > 10*time.Second ||
			// A drain step that held its rate is
			// queue proof: the chain continues on
			// the flap clock instead of waiting
			// out a verdict dwell judged on the
			// old sample. A long route's step
			// drops the rate and the dwell holds.
			b.lifeAuditDrain &&
				b.auditFromLevel > b.level &&
				b.auditRate > 0 &&
				rate >= b.auditRate*0.97)
	if (baselineStale || flapAudit) &&
		(flapAudit || b.lifeAuditAt.IsZero() ||
			now.Sub(b.lifeAuditAt) > auditInterval) &&
		(flapAudit || b.baselineUpAt.IsZero() ||
			now.Sub(b.baselineUpAt) > 90*time.Second) &&
		(flapAudit ||
			suspectSample > b.minRTT+50*time.Millisecond) &&
		b.warm && !wireYoung && wireProof &&
		b.routeFromLevel == 0 &&
		!routeShrinkRaised &&
		(b.level > trunkBufMin || flapAudit && b.level > 6<<10) &&
		suspectSample > 0 &&
		!b.deepChain &&
		rate > 0 {
		b.lifeAuditAt = now
		b.lifeAuditDrain = true
		if flapAudit {
			b.auditFromLevel = b.level
			b.auditRate = rate
		}
		routeTarget = trunkBufLevelDown(b.level - 1)
		if flapAudit && b.level <= trunkBufMin {
			// At the floor one finer step lands
			// on a level the verdict regrows
			// before the chain can drain again;
			// step to three quarters so the
			// queue actually clears.
			routeTarget = trunkBufLevelDown(b.level * 3 / 4)
		}
		want = routeTarget
		routeShrinkRaised = true
		routeRaiseRecent = suspectSample
		b.queueUntil = time.Time{}
		b.queueRate = 0
		b.queueLevel = 0
		b.queueRecent = 0
		b.queueDrain = false
		b.queueCap = false
		b.excessWindows = 0
	}
	// Stable-excess audit: a level at its sizing
	// want standing in stable excess past the
	// allowance and its band is either quantization
	// queue on the baseline route or a route that
	// lengthened by about the allowance, and no
	// standing evidence separates them: rate and
	// sample are identical either way, so the hold
	// that keeps the clean fixed point from drain
	// cycles also seals the lengthened baseline
	// forever. One drain step on a slow clock
	// separates them: the queue sample falls with
	// the window and regrowth restores the level,
	// the lengthened sample stands and the verdict
	// expires the baseline to it. A proven share
	// verdict standing inside its sample bound has
	// already separated them: the excess is queue
	// other traffic holds, and draining the level
	// the share step bought surrenders the share
	// and expires the baseline through that queue.
	if heldStanding && !shareStanding &&
		!routeShrinkRaised &&
		b.routeFromLevel == 0 && b.warm &&
		!wireYoung && wireProof && mature &&
		b.level > trunkBufMin &&
		want >= b.level &&
		suspectSample > b.minRTT+35*time.Millisecond+
			trunkBaselineBand(b.minRTT) &&
		fullRatio > 0.80 && fullRatio <= 1.10 &&
		b.sampleMin > 0 &&
		suspectSample-b.sampleMin <= 10*time.Millisecond &&
		(b.excessAuditAt.IsZero() ||
			now.Sub(b.excessAuditAt) > 240*time.Second) &&
		(b.routeVerdictAt.IsZero() ||
			now.Sub(b.routeVerdictAt) > 60*time.Second) {
		b.excessAuditAt = now
		b.excessAuditDrain = true
		routeTarget = trunkBufLevelDown(b.level - 1)
		want = routeTarget
		routeShrinkRaised = true
		routeRaiseRecent = suspectSample
		b.excessWindows = 0
	}
	excessNeeded := 3
	if probePending && !boughtStanding && b.minRTT > 0 {
		excessNeeded = int(3000 *
			time.Millisecond / b.minRTT)
		if excessNeeded < 8 {
			excessNeeded = 8
		}
		if excessNeeded > 15 {
			excessNeeded = 15
		}
	}
	// Route probes dwell after a verdict, so traffic
	// swinging across the bottleneck cannot re-arm
	// a probe on every swing; invalid evidence
	// behind the verdict is not dwell-bound.
	routeDwell := !b.routeVerdictAt.IsZero() &&
		(now.Sub(b.routeVerdictAt) < 20*time.Second &&
			!queueInvalid ||
			sampleMinConfirms &&
				b.sampleMinAt.After(
					b.routeVerdictAt) &&
				now.Sub(b.routeVerdictAt) <
					60*time.Second)
	if (b.excessWindows >= excessNeeded || b.routeRearm) &&
		now.After(b.swingDeepUntil) &&
		(now.After(b.swingUntil) ||
			b.level <= 32768 ||
			b.sampleMin <= b.minRTT+
				trunkBaselineBand(b.minRTT) &&
				suspectSample-b.sampleMin >=
					480*time.Millisecond &&
				rate < b.queueRate*0.90) &&
		b.warm && !wireYoung && wireProof &&
		b.routeFromLevel == 0 && !routeShrinkRaised &&
		(!routeDwell || b.routeRearm) &&
		!floorSuppressed &&
		(!heldStanding ||
			boughtStanding &&
				suspectSample >= b.minRTT+
					50*time.Millisecond) {
		b.excessWindows = 0
		if b.routeRearm {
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
			dir := b.routeRearmDir
			b.routeRearm = false
			b.routeRearmDir = 0
			if dir < 0 && b.level > trunkBufMin {
				routeTarget = trunkBufLevelDown(
					b.level - 1)
				if suspectSample > b.minRTT+
					300*time.Millisecond {
					if down := trunkBufLevelDown(
						b.level * 3 / 4); down <
						routeTarget {
						routeTarget = down
					}
				}
				want = routeTarget
				routeShrinkRaised = true
			} else if dir > 0 &&
				b.level < trunkBufMax &&
				(b.maxLevel == 0 ||
					b.maxLevel > b.level) {
				routeTarget = trunkBufLevelUp(b.level)
				if want < routeTarget {
					want = routeTarget
				}
				routeRaised = true
			}
		} else {
			b.routeRearms = 0
		}
		if !routeRaised && !routeShrinkRaised {
			sampleJumpHeld := sampleJumpInvalid &&
				b.queueRate > 0 &&
				rate >= b.queueRate*0.90 &&
				b.level > trunkBufMin
			// A rate collapsed far under the
			// verdict rate with deep excess
			// standing is a link-rate fall: the
			// separating step is down, draining
			// the depression queue, never up
			// into it. A lengthened route behind
			// the gate separates on the down
			// step too, by a sample that stands
			// still while the window falls.
			deepCollapse := queueInvalid &&
				b.queueRate > 0 &&
				rate < b.queueRate/4 &&
				suspectSample > b.minRTT+
					250*time.Millisecond &&
				b.level > trunkBufMin
			if deepCollapse {
				routeTarget = trunkBufLevelDown(
					b.level * 3 / 4)
				want = routeTarget
				routeShrinkRaised = true
			} else if suspectSample > b.minRTT+
				700*time.Millisecond &&
				b.level > trunkBufMin {
				// Excess that deep is a depression
				// queue, not an allowance: one
				// level per verdict span, itself
				// spaced by the queued sample,
				// stretches the drain over tens
				// of seconds while the queue
				// stands. Halving separates the
				// same evidence in one span.
				routeTarget = trunkBufLevelDown(
					b.level / 2)
				want = routeTarget
				routeShrinkRaised = true
			} else if want < b.level &&
				wantRaw >= float64(b.level)*0.85 &&
				fullRatio > 0.80 && fullRatio <= 1.10 &&
				suspectSample <= b.minRTT+
					50*time.Millisecond+
					trunkBaselineBand(b.minRTT) &&
				!queueInvalid {
				// The raw want reaching the level
				// inside allowance excess at a
				// full window is the sizing fixed
				// point: a step up stacks queue
				// the verdict drains back, a step
				// down pins the rate under the
				// link, and neither separates a
				// route the sample already
				// stands at. Past the allowance
				// the sample is route evidence
				// the up step separates: the raw
				// want still reaches the level
				// there because the sizing
				// allowance is smaller than the
				// excess, and holding the level
				// pins the rate the lengthened
				// route caps.
				routeTarget = b.level
			} else if want == b.level &&
				(b.level > trunkBufMin ||
					b.level >= 10240 &&
						b.level < trunkBufMin) &&
				(suspectSample < b.minRTT+
					120*time.Millisecond ||
					b.level <= trunkBufMin &&
						suspectSample < b.minRTT+
							250*time.Millisecond) &&
				fullRatio <= 1.25 {
				// A want reaching the level
				// separates downward: the excess
				// is the allowance queue over a
				// lengthened route, and stepping
				// up expires the baseline to
				// route plus queue instead of
				// the route the drained sample
				// stands at.
				routeTarget = trunkBufLevelDown(b.level - 1)
				want = routeTarget
				routeShrinkRaised = true
			} else if (want >= b.level*3/4 && want < b.level ||
				queueInvalid && !sampleJumpHeld &&
					(b.level > trunkBufMin ||
						suspectSample < b.minRTT+
							120*time.Millisecond ||
						rate >= b.queueRate*0.90)) &&
				b.level < trunkBufMax &&
				(b.maxLevel == 0 || b.maxLevel > b.level) {
				routeTarget = trunkBufLevelUp(b.level)
				if want < routeTarget {
					want = routeTarget
				}
				routeRaised = true
			} else if want >= b.level && fullRatio > 1.25 {
				// A want reaching the level under
				// a sample product past the usable
				// window is jitter delay over a
				// serving level: the sample stands
				// at its mean while a drain step
				// drops the rate with the window,
				// separating nothing and walking
				// the level under the link rate a
				// verdict gate at a time. No step.
			} else if b.level > trunkBufMin ||
				b.level >= 8192 &&
					rate < b.queueRate*0.90 &&
					suspectSample >= b.minRTT+
						120*time.Millisecond {
				routeTarget = trunkBufLevelDown(b.level - 1)
				want = routeTarget
				routeShrinkRaised = true
			} else if b.level < trunkBufMax &&
				(b.maxLevel == 0 || b.maxLevel > b.level) {
				// At the floor there is no down step:
				// the up step is the only probe a
				// slow link's standing queue admits.
				routeTarget = trunkBufLevelUp(b.level)
				if want < routeTarget {
					want = routeTarget
				}
				routeRaised = true
			}
		}
	}
	routeActive := b.routeFromLevel > 0
	// Jump, saturation probe, and share steps judge
	// by the measured rate against the level and
	// sample: a young anchor understates that rate
	// by construction, reading a serving level as
	// share-collapsed or deep-saturated and stepping
	// into its standing queue. Only mature windows
	// raise those steps; sizing growth a young
	// bound still proves proceeds below.
	if mature && saturated && !heldReturn &&
		!probeSuppressed && !routeActive &&
		!routeRaised && !routeShrinkRaised &&
		!queueStandingSample &&
		// Near the sizing fixed point under a
		// queue verdict the jump excursion is
		// capped back to the sizing want below,
		// preempting the one-level probe that
		// separates the drained level from the
		// link rate: the probe step stands there.
		!(queueStanding &&
			wantRaw >= float64(b.level)*0.9) &&
		rate > 4*float64(b.level) && want < b.level*4 {
		want = b.level * 4
		if cap := trunkBufLevelUp(int(wantRaw)); want > cap &&
			(rate < 5*float64(b.level) ||
				b.level >= 65536 &&
					wantRaw < float64(b.level)*1.10 ||
				suspectSample > b.minRTT+
					trunkBaselineBand(b.minRTT) ||
				!b.baselineShiftAt.IsZero() &&
					now.Sub(b.baselineShiftAt) <
						10*time.Second) {
			// The jump never opens past the
			// window the measured rate sizes:
			// a wire rate overstated by a
			// draining queue otherwise jumps
			// multiples past the path BDP and
			// the drain back pins the level
			// under the link.
			want = cap
		}
		if wantRaw >= float64(b.level)*0.85 &&
			(rate < 5*float64(b.level) ||
				b.level >= 65536 &&
					wantRaw < float64(b.level)*1.10 ||
				suspectSample > b.minRTT+
					trunkBaselineBand(b.minRTT) ||
				!b.baselineShiftAt.IsZero() &&
					now.Sub(b.baselineShiftAt) <
						10*time.Second) {
			// Near the sizing fixed point the
			// jump steps one finer level, not
			// fourfold: a nearest-level want
			// serving the link rate sits under
			// a quarter of that rate on a long
			// path, so the rate ratio alone
			// read the settled level as a ramp
			// start and opened seconds of
			// queue when suppression lapsed.
			// A ramp whose steps buy rate
			// continues at jump scale through
			// the probe chain below.
			if up := trunkBufLevelUp(b.level); want > up {
				want = up
			}
		}
		if want > trunkBufMax {
			want = trunkBufMax
		}
	}
	// Saturation probe for longer paths, where the ratio
	// above cannot fire: when the measured BDP already
	// nears the usable window, the measured rate is
	// buffer-capped and understates the path, so BDP
	// sizing alone creeps one level per window toward a
	// BDP that grows with every level. The probe raises
	// the want at most one level past the standing
	// level, however far the BDP want already reaches:
	// doubling a want that quantization had already
	// raised a level probed two levels past the proof,
	// and the overshoot shrank back through the level
	// the rate had actually proven. The shrink path
	// returns the buffer if the next windows do not
	// prove the probe, and the shrink suppresses an
	// immediate re-probe at the same rate.
	// The probe is counted where it lands, in the
	// growth branch below, not where it is raised:
	// a raised want the wire bound or a failed
	// resize then refuses never probed anything.
	probeRaised := routeRaised
	// The 100ms floor keeps a short path's probe
	// excursion, and its queue, from buying nothing:
	// BDP sizing already grows there. A deep-tier
	// probe is the exception, because a depressed
	// rate just under that floor quantizes its raw
	// want back to the level and pins there, and
	// its step is one finer level under the longest
	// persistence the tiers ask.
	deepOnlyProbe := deepQualified && !saturated &&
		b.satWindows < 3
	if mature && probeSaturated &&
		!(heldReturn && !deepQualified) &&
		!probeSuppressed &&
		!routeActive && !routeRaised &&
		!routeShrinkRaised && !queueStandingSample &&
		// A step that already bought rate is
		// judged at the level it reached before
		// another probe stacks on it: the deep
		// tier re-probed a serving level whose
		// bought verdict had not yet persisted,
		// and the route drain then collapsed it.
		// A full-step rise is the chain ramp
		// and still probes.
		!(b.probeFromLevel > 0 &&
			b.level > b.probeFromLevel &&
			rate >= b.probeRate*1.02 &&
			rate < b.probeRate*1.20 &&
			want < b.level) &&
		!(heldProven && suspectSample > b.minRTT) &&
		!(wireYoung && b.heldLevel >= b.level &&
			b.heldLevel > 0 &&
			rate < b.heldRate*0.90) &&
		(b.minRTT >= 100*time.Millisecond ||
			deepOnlyProbe || rawWantProbe) &&
		want < b.level*2 &&
		(saturated || want <= b.level) {
		want *= 2
		if want > b.level*2 {
			want = b.level * 2
		}
		// A probe step whose rate rose by about
		// the whole step proves the window still
		// caps the rate: the ramp continues at
		// jump scale instead of re-proving one
		// finer level per window. A partial rise
		// is demand or link the step reached, and
		// the level it reached is held by the
		// bought-rate verdict below.
		chainFull := b.probeFromLevel > 0 &&
			b.level > b.probeFromLevel &&
			rate >= b.probeRate*1.20 &&
			// The rise is judged against the
			// step that bought it: a partial
			// rise across a jump-scale step is
			// the step reaching demand or the
			// link rate, and chaining on it
			// stacks a second excursion on the
			// first before its return can
			// judge it.
			rate >= b.probeRate*float64(b.level)/
				float64(b.probeFromLevel)*0.92 &&
			suspectSample <= b.minRTT+
				150*time.Millisecond+
				trunkBaselineBand(b.minRTT)
		if chainFull && wantRaw >= float64(b.level) &&
			!queueStanding &&
			now.After(b.probeSuppressUntil) &&
			b.baselineUpAt.IsZero() {
			// Jump-scale chain only on a clean
			// ramp: under a verdict or suppression
			// the step that bought rate is near
			// the serving level, and quadrupling
			// stands a queue the hold then seals.
			// The step is not capped to the raw
			// sizing want: a window-capped rate
			// sizes a raw want near the standing
			// level by construction, the longer
			// the path the nearer, so that cap
			// throttled the chain back to one
			// finer level per window exactly
			// where the rate ratio cannot carry
			// the jump. The proportional rate
			// rise across the previous step is
			// the proof the window still caps
			// the rate; the next window judges
			// the larger step the same way, and
			// a step that stops buying rate
			// returns under suppression.
			want = b.level * 4
		} else if wantRaw >= float64(b.level)*0.80 {
			// Near the sizing fixed point the
			// probe steps one finer level, not a
			// doubling: doubling a want that
			// already reaches the level opened a
			// whole second BDP of queue on a long
			// path, and the return shrink cycled
			// it. Far under the fixed point the
			// doubling ramp stands.
			if up := trunkBufLevelUp(b.level); want > up {
				want = up
			}
		}
		if !saturated && b.satWindows < 3 {
			// A deep-tier probe steps one finer
			// level, not a doubling: its evidence
			// is the weakest, and a demand-limited
			// rate in this range returns from a
			// small excursion under suppression
			// instead of a doubled queue. A
			// depressed rate re-earns the next
			// step on the same evidence.
			if up := trunkBufLevelUp(b.level); want != up {
				want = up
			}
		}
		if want > trunkBufMax {
			want = trunkBufMax
		}
		if b.warm && want > b.level {
			probeRaised = true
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
	if !shareQualified && floorShare && mature &&
		shareExcess > 40*time.Millisecond &&
		shareExcess <= 100*time.Millisecond &&
		wantRaw > float64(b.level)*0.90 &&
		wantRaw < float64(b.level)*1.3 &&
		rate*b.minRTT.Seconds() > float64(b.level)*0.93 &&
		fullRatio > 0.80 && fullRatio <= 1.15 &&
		(b.shareAt.IsZero() ||
			now.Sub(b.shareAt) >= 60*time.Second) &&
		now.After(b.shareSuppressUntil) &&
		b.shareFromLevel == 0 {
		// Floor share without a queue verdict: a
		// full window at the floor standing in
		// stable moderate excess, sized at its
		// want, is share other traffic holds; the
		// excess is too shallow for a queue
		// verdict to arm, so the share probe is
		// the only separation. A clean slow link
		// at the floor reads part-full and its
		// want sits far under the level, so it
		// does not take the step. One step only:
		// climbing further from the floor without
		// a queue verdict ratchets the baseline
		// through the cross queue.
		shareQualified = true
		b.shareSuppressUntil = now.Add(10 * time.Minute)
	}
	if shareQualified && !routeActive && !routeRaised &&
		!routeShrinkRaised {
		if up := trunkBufLevelUp(b.level); up > b.level {
			want = up
			shareRaised = true
			probeRaised = true
		}
	}
	// The jump and the probe stack on the same evidence,
	// so combined growth is capped at four times the
	// level per window however they combine: the next
	// window re-proves the rate at the new level before
	// it grows again, which bounds the kernel queue a
	// misread rate can open ahead of interactive
	// streams. A readback-proven kernel ceiling caps
	// growth the same way.
	if want > b.level*4 {
		want = b.level * 4
	}
	if want > trunkBufMax {
		want = trunkBufMax
	}
	if routeActive && want > b.level {
		want = b.level
	}
	if want > b.level &&
		b.lifeMinRTT > 0 &&
		b.minRTT <= b.lifeMinRTT+50*time.Millisecond &&
		b.auditFromLevel > b.level &&
		!b.lifeAuditAt.IsZero() &&
		now.Sub(b.lifeAuditAt) < 60*time.Second &&
		float64(want) > lifeWantRaw*5/4 {
		// Regrowing past the lifetime want in a
		// jump restands the queue the drain
		// removed, at a larger level than it
		// started from. One finer level at a
		// time re-proves the rate instead.
		want = trunkBufLevelUp(b.level)
	}
	if b.lifeAuditDrain && want > b.level &&
		suspectSample > 0 &&
		(suspectSample <
			b.minRTT-trunkBaselineBand(b.minRTT)/2 ||
			baselineStale &&
				!b.baselineUpAt.IsZero() &&
				now.Sub(b.baselineUpAt) > 30*time.Second &&
				suspectSample > b.lifeMinRTT+
					100*time.Millisecond &&
				suspectSample <= b.minRTT+50*time.Millisecond &&
				float64(b.level) > lifeWantRaw*3/2 &&
				(b.minRTT > 5*b.lifeMinRTT/2 &&
					float64(b.level) < wantRaw*0.9 ||
					b.minRTT <= 450*time.Millisecond &&
						b.auditFromLevel > b.level &&
						rate >= b.auditRate*0.97)) {
		// The audit drain step's sample fell under
		// the baseline, or stands inside its
		// allowance while far past the lifetime
		// minimum at a level far past the level
		// that minimum sizes: regrowing to the
		// stale baseline's want before the verdict
		// chain drains further restands the queue
		// the step removed and seals the shortened
		// route behind it again.
		want = b.level
	}
	if want > b.level && !routeRaised && !shareRaised &&
		!regrowRaised &&
		!windowCapped && !probeSaturated &&
		suspectSample > b.minRTT+
			trunkBaselineBand(b.minRTT) &&
		wantRaw < float64(b.level)*1.1 {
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
		want = b.level
	}
	if queueStanding && !routeRaised && !shareRaised &&
		!(probeRaised &&
			suspectSample <= b.minRTT+50*time.Millisecond) &&
		want > b.level && want > b.want {
		// Jump growth does not excursion
		// past the sizing want a queue verdict
		// already judged while that verdict stands;
		// the route and saturation probes' own
		// steps are the exceptions, arming only on
		// evidence the verdict does not explain,
		// and capping the saturation step sealed a
		// saturated fixed point under the link
		// rate at the expiry gate's level. BDP-want
		// growth itself proceeds, including past
		// the verdict level where the window caps
		// the rate there, but a rate swing other
		// traffic causes does not jump the level
		// multiples past its want into the queue
		// the verdict measured. The cap is growth
		// only: a route down-step whose target sits
		// between the sizing want and the level is
		// a shrink the verdict does not explain,
		// and clamping it back to the level sealed
		// the depression queue it was draining.
		want = b.want
		if !b.queueCap && b.queueLevel > want {
			// Regrowth to the verdict level is
			// sizing, not an excursion past it.
			want = b.queueLevel
		}
		if want < b.level {
			want = b.level
		}
	}
	// A held level standing at its bought rate
	// does not shrink under the sizing want or a
	// queue cap below it: the probe step already
	// separated the excess by buying rate, and
	// shrinking back pins the rate it bought.
	if mature && b.heldLevel >= b.level &&
		!b.excessAuditDrain && !b.lifeAuditDrain &&
		!routeShrinkRaised &&
		b.heldLevel > 0 && want < b.level &&
		rate >= b.heldRate*0.90 &&
		suspectSample <= b.minRTT+300*time.Millisecond+
			trunkBaselineBand(b.minRTT) {
		want = b.level
	}
	if b.maxLevel > 0 &&
		(b.maxLevelAt.IsZero() ||
			now.Sub(b.maxLevelAt) > time.Minute) {
		// A proven ceiling expires and is re-probed:
		// a system limit raised after the clamp, or a
		// clamp read during a transient, must not cap
		// growth for the life of the trunk. The
		// re-probe is one setsockopt; a ceiling still
		// standing is recorded again with a fresh
		// deadline.
		b.maxLevel = 0
		b.maxLevelAt = time.Time{}
	}
	if b.maxLevel > 0 && want > b.maxLevel &&
		b.maxLevel >= b.level {
		want = b.maxLevel
	}
	if probeRaised && !routeRaised && want <= b.want {
		// Growth the sizing want already asks for
		// is not a probe excursion and leaves no
		// pending return.
		probeRaised = false
	}
	if b.probeFromLevel > 0 && b.level > b.probeFromLevel &&
		!overshootPending && !routeShrinkRaised &&
		(!routeActive || queueStanding &&
			suspectSample <= b.minRTT+b.minRTT/2+
				50*time.Millisecond+
				trunkBaselineBand(b.minRTT)) &&
		(rate >= b.probeRate*1.02 ||
			b.level > b.probeFromLevel*5/4 &&
				rate >= b.probeRate*0.98 &&
				wantRaw >= float64(b.level)*0.62) &&
		want < b.level &&
		suspectSample <= b.minRTT+b.minRTT/2+
			50*time.Millisecond+
			trunkBaselineBand(b.minRTT) {
		// The probe step bought rate the sizing
		// want does not credit: nearest-level
		// sizing from the capped rate rounds back
		// under the level that serves the path,
		// and returning the step seals the rate
		// under the link for the suppression span.
		// Hold the level while the bought rate
		// stands, and once it persists record it
		// as the sizing floor the response proved.
		// A step that buys nothing returns and
		// suppresses as before.
		b.probeBoughtWindows++
		want = b.level
		// Only a mature window records the
		// floor and clears the probe: a young
		// anchor understates the rate and the
		// raw want by its age over the RTT,
		// and recording there cleared the step
		// evidence the chain verdict judges by
		// at a long RTT, where most windows
		// are young, for a floor sized by the
		// understated rate.
		if mature && b.probeBoughtWindows >= 3 {
			// A jump-scale step that bought
			// rate while its raw want sits
			// far under the level it reached
			// proved the serving level the
			// want sizes, not the excursion
			// level: recording the excursion
			// as the floor held its queue
			// standing and cycled the route
			// probe against it. The floor is
			// the raw sizing want, and the
			// level returns to it.
			b.heldLevel = b.level
			if b.level > b.probeFromLevel*3/2 &&
				wantRaw < float64(b.level)*0.85 &&
				int(wantRaw) < b.level {
				b.heldLevel = int(wantRaw)
				if b.heldLevel < trunkBufMin {
					b.heldLevel = trunkBufMin
				}
				want = b.heldLevel
			}
			b.heldRate = rate
			b.probeFromLevel = 0
			b.probeRate = 0
			b.probeBoughtWindows = 0
			b.shareFromLevel = 0
			b.shareRate = 0
			b.shareProveWindows = 0
			b.routeFromLevel = 0
			b.routeRate = 0
			b.drainPending = false
		}
	} else if mature && (b.probeFromLevel == 0 ||
		rate < b.probeRate*0.98) {
		// Young-anchor windows understate the
		// rate by construction and neither prove
		// nor reset the bought count.
		b.probeBoughtWindows = 0
	}
	wasWarm := b.warm
	b.warm = true
	if !wasWarm {
		// Warmup window: the fill burst proves
		// nothing in either direction. The baseline
		// and wire anchors above still update, so
		// the first proving window is measured
		// against them.
		return
	}
	switch {
	case want > b.level && !wireProof:
		// No wire proof this window: a first counter
		// reading, a dip, or a missing counter. The
		// app rate may be kernel fill, so it cannot
		// prove growth, and it does not count as a
		// low window either. The level and the low
		// count stand until a bounded window speaks.
	case want > b.level:
		// A young-anchor bound understates the rate,
		// so a want above the level despite it is
		// proven growth and is not gated. A failed
		// resize retries after its backoff instead
		// of on every window.
		b.provenAt, b.provenLevel = now, b.level
		if !now.Before(b.applyRetryAt) {
			if got := b.applyAt(c, want, now); got > b.level {
				if routeRaised {
					b.routeFromLevel = b.level
					b.routeRate = routeRaiseRate
					b.routeRecent = routeRaiseRecent
					b.routeMin = routeRaiseRecent
					b.routeMax = routeRaiseRecent
					b.routeSum = 0
					b.routeRateSum = 0
					b.routeDelta = int(
						trunkUsableRatio(factor) *
							float64(got-b.level))
					b.routeWindows = 0
					b.routeAt = now
				} else if b.probeFromLevel > 0 &&
					b.level > b.probeFromLevel &&
					wantRaw >= float64(b.level) {
					// The standing level is
					// proven by its raw want:
					// the probe that reached
					// it is no longer pending
					// a verdict, and a later
					// shrink is ordinary.
					b.probeFromLevel = 0
					b.probeRate = 0
				}
				if probeRaised {
					b.probeFromLevel = b.level
					b.probeRate = rate
					b.overshootReturn = false
					b.probeProveWindows = 0
					b.probeBoughtWindows = 0
					b.lowWindows = 0
					if shareRaised {
						b.shareAt = now
						b.shareFromLevel = b.level
						b.shareProveWindows = 0
						// Judge the step
						// against the verdict
						// rate scaled to this
						// level, not a jittered
						// landing window: a low
						// window at the step
						// would let ordinary
						// jitter prove share
						// the step never bought.
						b.shareRate = rate
						if b.queueLevel > 0 {
							if scaled := b.queueRate *
								float64(b.level) /
								float64(b.queueLevel); scaled >
								b.shareRate {
								b.shareRate = scaled
							}
						}
					}
					if deepOnlyProbe {
						b.deepFromLevel = b.level
						b.deepRate = rate
					}
					b.probes++
				}
				b.deepChain = probeRaised &&
					deepOnlyProbe
				b.growAt = now
				b.level = got
				b.grows++
				b.satWindows = 0
				b.deepSatWindows = 0
				b.provenAt, b.provenLevel = now, got
			}
		}
		b.lowWindows = 0
	case want < b.level && wireYoung:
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
	case want < b.level && !wireProof:
		// A dip or missing counter bounds nothing
		// about demand, so it neither shrinks nor
		// clears the low count.
	case want < b.level && !routeShrinkRaised && routeSuspect:
		// The want is sized by a baseline the
		// recent sample contradicts: counting
		// these windows as low halves the level
		// toward the floor on stale arithmetic
		// while the route evidence accumulates.
		// The count stands until the baseline
		// expires or the excess clears.
	case want < b.level && !routeShrinkRaised &&
		routeActive:
		// A route probe stands: shrink holds so the
		// response is the step's alone, pending
		// saturation return included, since the
		// route step itself records one.
	case want < b.level &&
		(!routeShrinkRaised || !b.lifeAuditDrain) &&
		b.shareFromLevel > 0 &&
		b.level > b.shareFromLevel &&
		now.Sub(b.shareAt) < 12*time.Second:
		// A share probe is being judged: the want
		// sits under the stepped level by
		// construction, and counting those windows
		// as low returns the step before the rate
		// response can prove or refuse it.
	case want < b.level && !routeShrinkRaised &&
		!heldReturn &&
		(!probePending || queueInvalid) &&
		ambiguousExcess &&
		(!queueExplained || queueInvalid):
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
	case want < b.level && !routeShrinkRaised && probePending &&
		b.level > b.probeFromLevel*5/4 &&
		(!mature || wantRaw >= float64(b.level)*0.62 &&
			rate >= b.probeRate*0.98) &&
		!b.growAt.IsZero() &&
		now.Sub(b.growAt) < 6*time.Second &&
		suspectSample <= b.minRTT+
			trunkBaselineBand(b.minRTT) &&
		rate > b.probeRate*0.45:
		// A probe step under a sample confirming
		// the baseline is still being judged:
		// young-anchor windows understate the
		// bought rate by construction, and
		// counting them as low returned the step
		// before the mature bought verdict could
		// hold the level it serves.
	case want < b.level && deepSaturated &&
		!overshootPending &&
		!probeSuppressed && !routeShrinkRaised &&
		!ambiguousExcess &&
		(!probePending || rate > b.probeRate*1.05 ||
			deepOwnQueue) &&
		(!b.deepChain || b.deepFromLevel == 0 ||
			rate >= b.deepRate*0.98):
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
		// An overshoot excursion reads as deep
		// evidence by construction, its BDP a
		// small fraction of the window it
		// opened, and holding its shrink for
		// that evidence stands the excursion
		// for the tier's whole persistence.
	case want < b.level:
		b.lowWindows++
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
		if !b.provenAt.IsZero() &&
			now.Sub(b.provenAt) < 6*time.Second &&
			b.provenLevel >= b.level {
			lowNeeded = 30
		}
		if b.probeFromLevel > 0 &&
			b.level > b.probeFromLevel &&
			(rate <= b.probeRate*1.25 ||
				overshootPending) {
			lowNeeded = 2
		}
		if !probePending && !routeShrinkRaised &&
			!b.growAt.IsZero() &&
			now.Sub(b.growAt) < 10*time.Second &&
			(b.baselineShiftAt.IsZero() ||
				now.Sub(b.baselineShiftAt) >
					30*time.Second) &&
			lowNeeded < 50 {
			// Resize dwell after growth: traffic
			// swinging across the bottleneck does
			// not shrink a level it just grew.
			lowNeeded = 50
		}
		if heldReturn {
			// Returning to a held floor under
			// the level is a judged return,
			// not a demand dip: the bought
			// verdict already separated the
			// serving level from the
			// excursion, and dwell there
			// stands the excursion queue.
			lowNeeded = 2
		}
		if routeShrinkRaised {
			lowNeeded = 0
		}
		if b.lowWindows >= lowNeeded &&
			!now.Before(b.applyRetryAt) {
			// Shrink to the want, at most halving
			// per shrink: a rate dip (credit pause,
			// ACK burst gap) must not collapse a
			// proven buffer straight to the floor
			// and restart the ramp, which is the
			// grow/shrink oscillation a long path
			// otherwise settles into. Four more low
			// windows shrink again. A route
			// down-step shrinks one finer level.
			// An overshoot excursion returns
			// straight to the sizing want: the
			// level was never proven, and
			// halving back through it stands
			// its queue for another return
			// cycle at a rate already judged.
			// The landing is the raw sizing
			// want, unquantized: the ladder
			// steps around it can land under
			// the level that clocks the judged
			// rate or a whole step past it
			// standing queue, while the raw
			// want is the BDP plus the sizing
			// allowance at that rate.
			target := want
			if overshootPending && b.minRTT > 0 &&
				int(wantRaw) < b.level {
				target = int(wantRaw)
				if target < trunkBufMin {
					target = trunkBufMin
				}
			}
			if half := b.level / 2; target < half &&
				!overshootPending &&
				(b.baselineShiftAt.IsZero() ||
					now.Sub(b.baselineShiftAt) >
						30*time.Second) {
				target = half
			}
			if routeShrinkRaised {
				target = routeTarget
			}
			fromLevel := b.level
			if got := b.applyAt(c, target, now); got < b.level {
				if routeShrinkRaised {
					b.routeFromLevel = fromLevel
					b.routeRate = routeRaiseRate
					b.routeRecent = routeRaiseRecent
					b.routeMin = routeRaiseRecent
					b.routeMax = routeRaiseRecent
					b.routeSum = 0
					b.routeRateSum = 0
					b.routeDelta = int(
						trunkUsableRatio(factor) *
							float64(got-fromLevel))
					b.routeWindows = 0
					b.routeAt = now
					b.routeInvalid = queueInvalid
					b.probeFromLevel = 0
					b.probeRate = 0
					b.probes++
				}
				b.level = got
				// A shrink back to the level a
				// probe grew from, at about the
				// probe's rate, is the probe's
				// negative result: suppress far
				// longer than an ordinary shrink
				// so constant demand does not
				// cycle. An overshoot excursion
				// returning to its sizing want
				// lands at a level no window has
				// judged, which can undershoot
				// the serving level when the
				// judged rate lagged the rate
				// the excursion reached, so it
				// keeps the ordinary cooldown
				// and the next probe re-earns
				// the step from the landing.
				// Suppression is keyed to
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
				deepRateRaising := b.deepChain &&
					b.deepFromLevel > 0 &&
					rate > b.deepRate*1.05
				if b.probeFromLevel > 0 &&
					got <= b.probeFromLevel &&
					rate <= b.probeRate*1.25 &&
					!deepRateRaising {
					suppress = 10 * time.Minute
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
					if b.probeRate > suppressRate {
						suppressRate = b.probeRate
					}
					b.probeFromLevel = 0
					b.probeRate = 0
				}
				if overshootPending {
					// The landing is the
					// serving level the
					// judged rate sizes:
					// hold it while that
					// rate stands, so the
					// excursion queue still
					// draining through the
					// sample does not arm a
					// route drain against
					// the level that serves
					// the rate.
					b.heldLevel = got
					b.heldRate = rate
					// The excursion queue
					// still draining through
					// the sample is explained
					// by the step that opened
					// it, not route evidence
					// against the landing:
					// gate the route probe
					// at the landing while
					// the sample settles, or
					// its drain step seals
					// the level under the
					// rate under suppression.
					b.queueUntil = now.Add(
						2 * time.Minute)
					b.queueRate = rate
					b.queueLevel = got
					b.queueRecent = suspectSample
					b.queueCap = true
					b.queueDrain = false
					b.queueWant = got
					b.queueFromLevel = fromLevel
					b.queueSince = now
					b.queueFloorHeld = true
					b.queueFromDrain = false
					b.probeFromLevel = 0
					b.probeRate = 0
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
						b.probeSuppressUntil) {
						b.probeSuppressUntil =
							until
						b.probeSuppressRate =
							suppressRate
						b.probeSuppressLevel =
							fromLevel
					} else if fromLevel >
						b.probeSuppressLevel {
						b.probeSuppressLevel =
							fromLevel
					}
				}
				b.shrinks++
				b.satWindows = 0
				if !deepRateRaising {
					b.deepSatWindows = 0
					b.deepChain = false
				}
				b.provenAt, b.provenLevel = now, got
			}
			b.lowWindows = 0
		}
	default:
		// The standing level is proven by this
		// window: decay runs from here. An unproven
		// window (dip or missing counter) does not
		// refresh the decay anchor.
		b.lowWindows = 0
		if wireProof {
			b.provenAt, b.provenLevel = now, b.level
			if mature && suspectSample <=
				b.minRTT+trunkBaselineBand(
					b.minRTT)+50*time.Millisecond {
				b.probeProveWindows++
			} else if mature {
				b.probeProveWindows = 0
			}
			if mature && b.probeFromLevel > 0 &&
				b.level > b.probeFromLevel &&
				(wantRaw >= float64(b.level) ||
					rate > b.probeRate*1.25 ||
					b.probeProveWindows >= 8) {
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
				// want. Only a mature window
				// proves it: a young rate past
				// the probe rate is the anchor
				// filling toward the mature
				// rate, and clearing there lost
				// the step evidence the chain
				// and return verdicts judge by.
				b.probeFromLevel = 0
				b.probeRate = 0
				b.probeProveWindows = 0
			}
		}
	}
}

// writerLoop emits batches of at most 64KiB on the wire, counting
// padding, control frames and WINs. Control/WIN share is bounded while
// stream data is waiting so ASSOCIATE floods cannot starve CONNECT
// data; stream data is served by deficit round-robin with a persistent
// cursor over the trunk's stream order. The batch is a frame list:
// TCP trunks seal each frame as a record, UDP trunks length-prefix
// the frames into the reliable session stream.
func (t *muxTrunk) writerLoop() {
	if t.ks != nil {
		defer t.ks.retireFS()
	}
	var pendingControl []ctrlItem
	// pendingData holds gathered DATA/FIN/UDPDG frames waiting
	// for carrier backlog space, each with its incarnation so
	// frames for a stream removed (and possibly replaced)
	// while waiting are dropped instead of delivered to the
	// sid's new incarnation.
	var pendingData []ctrlItem
	// winOwed marks held WIN credit that a blocked
	// essential emission, or the droppable half bound,
	// kept from the urgent queue on an earlier pass. The
	// next pass queues one WIN packet ahead of essential
	// retry, exempt from the half bound, so essential
	// churn taking every freed urgent slot cannot hold
	// credit return indefinitely. Queueing the WIN
	// packet ends the owed state; essential frames then
	// take the following slots in turn.
	winOwed := false
	// smallCursor is the last established small-queue
	// stream the priority lane served, so a share
	// smaller than the small set rotates through it
	// instead of re-serving the same streams every
	// batch while later ones wait.
	var smallCursor uint32
	// dgDebt is datagram overshoot past the quarter
	// share still owed to bulk: a first datagram
	// frame larger than the share gathers whole, so
	// a lone datagram is never held, and the excess
	// is repaid from later gathers' datagram share
	// while bulk waits. Without the debt the
	// first-frame exemption repeats every gather
	// and oversize datagrams take most of a small
	// batch beside bulk indefinitely.
	dgDebt := 0
	tuner := trunkBufTuner{write: true, level: trunkBufMin,
		probeMinRTT: t.pingMinRTT, probeRecentRTT: t.lastRTT}
	charge := func(frameLen int) int {
		return frameWireCharge(t.udp != nil, frameLen)
	}
	for !t.dead.Load() {
		// Control/WIN frames and stream data are batched separately
		// so a UDP carrier can send control urgently (exempt from
		// data pacing) while data stays paced. Frame order within
		// the byte stream is preserved: control is written first,
		// as before.
		var batch []ctrlItem
		var ctrlBatch []ctrlItem
		batchBytes := 0
		var finStreams []*muxStream
		// Is stream data waiting? That bounds the control share.
		t.mu.Lock()
		snapshot := make([]*muxStream, 0, len(t.order))
		for _, id := range t.order {
			if s := t.streams[id]; s != nil {
				snapshot = append(snapshot, s)
			}
		}
		t.mu.Unlock()
		dataWaiting := false
		for _, s := range snapshot {
			s.mu.Lock()
			if !s.dead && s.synSent && (len(s.outQ) > 0 || (s.outFIN && !s.finSent)) {
				dataWaiting = true
			}
			s.mu.Unlock()
			if dataWaiting {
				break
			}
		}
		if pendingData != nil {
			dataWaiting = true
			for _, item := range pendingData {
				batchBytes += len(item.frame) + 2
			}
		}
		batchCap := t.batchCap()
		ctrlBudget := batchCap
		if dataWaiting {
			// Control share never exceeds half the batch, so a
			// small rate-adaptive batchCap still leaves room
			// for stream DATA.
			ctrlBudget = writerCtrlShare
			if half := batchCap / 2; ctrlBudget > half {
				ctrlBudget = half
			}
			if ctrlBudget < muxFrameHdr+8 {
				ctrlBudget = muxFrameHdr + 8
			}
		}
		ctrlBytes := 0
		sealItem := func(item ctrlItem) {
			frame := item.frame
			// UDPDG is datagram payload, not control: it stays
			// in the paced data lane so an ASSOCIATE flood
			// cannot bypass congestion control.
			if len(frame) >= muxFrameHdr && frame[4] != muxDATA &&
				frame[4] != muxFIN && frame[4] != muxUDPDG {
				ctrlBatch = append(ctrlBatch, item)
			} else {
				batch = append(batch, item)
			}
			batchBytes += charge(len(frame))
			if len(frame) < muxFrameHdr || frame[4] != muxPING {
				t.lastActivity.Store(time.Now().UnixNano())
			}
		}
		sealFrame := func(frame []byte, stream *muxStream) {
			sealItem(ctrlItem{frame: frame, stream: stream})
		}
		// Essential frames shed at the urgent bound go
		// first, ahead of parked RSTs and new control,
		// so a later frame cannot pass one still
		// waiting for urgent space. One past the retry
		// deadline closes the trunk: the peer has not
		// acknowledged urgent volume for that long.
		// The deadline is judged on frames already in
		// writer custody too: a retry frame the batch
		// budget left pending keeps its shed time, and
		// custody must not stop its clock. Custody
		// transfers are bounded by the pending room,
		// so the parked queues keep their caps and
		// their remaining frames instead of refilling
		// behind an unbounded writer backlog.
		custodyExpired := t.rstPendingExpired(time.Now()) ||
			t.controlQueuedExpired(time.Now())
		for _, item := range pendingControl {
			if custodyExpired {
				break
			}
			if retryExpired([]ctrlItem{item}, time.Now()) &&
				!t.ctrlStale(item) {
				custodyExpired = true
				break
			}
		}
		if custodyExpired {
			logf(logWarn, "mux essential frame could not be queued for %v, killing trunk",
				essentialRetryDeadline)
			t.kill()
			return
		}
		room := controlQueueCap - len(pendingControl)
		if room < 0 {
			room = 0
		}
		if retry, expired := t.takeEssentialRetry(room); expired {
			logf(logWarn, "mux essential frame could not be queued for %v, killing trunk",
				essentialRetryDeadline)
			t.kill()
			return
		} else if len(retry) > 0 {
			room -= len(retry)
			pendingControl = append(retry, pendingControl...)
		}
		// Parked RSTs (control queue was full when they
		// were issued) go ahead of new control so resets
		// are not starved by datagram floods, but behind
		// frames already pending: prepending each fresh
		// backlog ahead of the pending tail would starve
		// that tail under a sustained reset flood.
		if rsts := t.takePendingRSTs(room); len(rsts) > 0 {
			pendingControl = append(pendingControl, rsts...)
		}
		// Drain the control channel, then partition: essential
		// frames (SYN/RST and other control) ahead of droppable
		// UDPDG, so a datagram flood cannot starve CONNECT.
		for len(pendingControl) < controlQueueCap {
			select {
			case f := <-t.control:
				t.noteControlDrained(f)
				pendingControl = append(pendingControl, f)
			default:
				goto drained
			}
		}
	drained:
		{
			var essential, dg []ctrlItem
			// Duplicate resets for one incarnation
			// coalesce to the first in custody, as in
			// the parked and retry queues: a duplicate
			// left behind churn after the first reset
			// reached the wire must not expire the
			// trunk on its deadline stamp.
			type rstKey struct {
				sid    uint32
				stream *muxStream
				absent bool
			}
			seenRST := map[rstKey]bool{}
			for _, item := range pendingControl {
				f := item.frame
				if len(f) >= muxFrameHdr && f[4] == muxRST {
					key := rstKey{
						sid: binary.BigEndian.
							Uint32(f[0:4]),
						stream: item.stream,
						absent: item.absent,
					}
					if seenRST[key] {
						continue
					}
					seenRST[key] = true
				}
				if len(f) >= muxFrameHdr && f[4] == muxUDPDG {
					dg = append(dg, item)
				} else {
					essential = append(essential, item)
				}
			}
			pendingControl = append(essential, dg...)
		}
		dgBudget := batchCap
		if dataWaiting {
			dgBudget = batchCap / 4
			if dgBudget < 1500 {
				dgBudget = 1500
			}
			// Overshoot debt repays at an eighth
			// of the batch per gather beside bulk,
			// not the floored budget: the floor
			// exists so one ordinary datagram fits
			// a small batch, and repaying at the
			// quarter share clears an oversize
			// frame's excess in one gather, while
			// the batch that carried it served
			// bulk only in its remainder, so the
			// datagram share over the cycle still
			// stands near half.
			if dgDebt > 0 && pendingData == nil {
				dgDebt -= batchCap / 8
				if dgDebt < 0 {
					dgDebt = 0
				}
			}
		} else {
			dgDebt = 0
		}
		dgBytes := 0
		// Held WIN credit reserves one frame of the
		// control share. At an aged low rate the share
		// fits a single essential frame, so essential
		// churn gathering first every pass left the
		// credit held indefinitely and the peer's writer
		// starved of credit return. One essential frame
		// still gathers first; the reserve only stops
		// later frames from spending the WIN slot, and
		// the WIN gathering below may exceed the share
		// by that one frame when the share fits only
		// one frame at all.
		winEst := charge(muxFrameHdr + 4)
		t.winMu.Lock()
		winHeld := len(t.winPending) > 0
		t.winMu.Unlock()
		// Control frames, bounded share; leftovers stay queued.
		for {
			if len(pendingControl) == 0 {
				break
			}
			item := pendingControl[0]
			f := item.frame
			if t.ctrlStale(item) {
				pendingControl = popFront(pendingControl)
				continue
			}
			if pendingData != nil &&
				len(f) >= muxFrameHdr && f[4] == muxUDPDG {
				// Datagram payload rides the data
				// lane, and a data batch is already
				// waiting for backlog space: the
				// frame stays queued for the next
				// data batch instead of gathering
				// into a batch that cannot be
				// emitted behind the pending one.
				// Essential frames ahead of it in
				// the partition have already
				// gathered, so stopping here holds
				// only datagram payload.
				break
			}
			if len(f) >= muxFrameHdr && f[4] == muxUDPDG &&
				dgBytes > 0 && dgBytes+len(f) > dgBudget {
				break
			}
			if len(f) >= muxFrameHdr && f[4] == muxUDPDG &&
				dataWaiting && dgDebt > 0 {
				// Overshoot from an earlier oversize
				// frame is still owed: datagrams wait
				// while bulk spends the gathers that
				// repay it. A datagram with no bulk
				// waiting never waits on the debt.
				break
			}
			if len(f) >= muxFrameHdr && f[4] == muxWIN && len(f) == muxFrameHdr+4 {
				sid := binary.BigEndian.Uint32(f[0:4])
				t.sendWINFor(sid, binary.BigEndian.Uint32(f[muxFrameHdr:]), item.stream)
				pendingControl = popFront(pendingControl)
				continue
			}
			est := charge(len(f))
			if ctrlBytes > 0 && (ctrlBytes+est > ctrlBudget || batchBytes+est > batchCap) {
				break
			}
			if winHeld && ctrlBytes > 0 &&
				ctrlBytes+est+winEst > ctrlBudget {
				break
			}
			if winHeld && len(f) >= muxFrameHdr &&
				f[4] == muxUDPDG &&
				(ctrlBytes+est+winEst > ctrlBudget ||
					batchBytes+est+winEst > batchCap) {
				// Datagram payload does not spend the
				// reserved WIN slot either: a flood
				// gathering one large frame per pass
				// would hold the credit the same way.
				break
			}
			pendingControl = popFront(pendingControl)
			sealItem(item)
			ctrlBytes += est
			if len(f) >= muxFrameHdr && f[4] == muxUDPDG {
				dgBytes += len(f)
				if dataWaiting && len(f) > dgBudget {
					dgDebt += len(f) - dgBudget
				}
			}
			if t.udp == nil && len(f) >= muxFrameHdr &&
				f[4] == muxSYN && item.stream != nil {
				// Mark the incarnation the SYN belongs to,
				// never the stream a sid lookup finds now:
				// after reuse that would flag the new stream
				// SYN-sent while its own SYN is still queued,
				// letting its DATA gather ahead of the SYN.
				// On UDP the mark waits until the urgent
				// queue accepts the SYN: a SYN shed to
				// essential retry has not been sent, and
				// its DATA must not gather ahead of it.
				s := item.stream
				s.mu.Lock()
				s.synSent = true
				s.notifyLocked()
				s.mu.Unlock()
			}
		}
		// WINs coalesced per sid, same bounded share; leftovers stay in
		// winPending for the next batch. The first WIN frame
		// may exceed the control share and the batch estimate
		// by that one frame when essential frames or pending
		// data already spent a share too small for it: credit
		// return progresses one frame per pass against churn
		// instead of waiting for a pass with room to spare.
		t.winMu.Lock()
		winSids := t.winSidsLocked()
		t.winMu.Unlock()
		winGathered := 0
		for _, sid := range winSids {
			est := charge(muxFrameHdr + 4)
			if ctrlBytes > 0 && (ctrlBytes+est > ctrlBudget || batchBytes+est > batchCap) &&
				winGathered > 0 {
				// Rotation resumes at the first
				// sid the share cut off, not past
				// the last one served: a cut sid
				// later sids overtook would
				// otherwise rotate to the back
				// every pass.
				t.winMu.Lock()
				t.winCursor = sid - 1
				t.winMu.Unlock()
				break
			}
			t.winMu.Lock()
			e := t.winPending[sid]
			delete(t.winPending, sid)
			t.winMu.Unlock()
			c := e.credit
			if c > muxMaxCredit {
				c = muxMaxCredit
			}
			if c == 0 {
				continue
			}
			item := ctrlItem{frame: muxFrame(sid, muxWIN, 0, nil), stream: e.stream}
			if t.ctrlStale(item) {
				continue
			}
			var d [4]byte
			binary.BigEndian.PutUint32(d[:], uint32(c))
			item.frame = muxFrame(sid, muxWIN, 0, d[:])
			sealItem(item)
			ctrlBytes += est
			winGathered++
			t.winMu.Lock()
			t.winCursor = sid
			t.winMu.Unlock()
		}
		// Deficit round-robin over the persistent stream order,
		// starting at the cursor left by the previous batch.
		t.mu.Lock()
		order := append([]uint32(nil), t.order...)
		streamsByID := make(map[uint32]*muxStream, len(order))
		for _, id := range order {
			if s := t.streams[id]; s != nil {
				streamsByID[id] = s
			}
		}
		cursor := t.rrCursor
		t.mu.Unlock()
		start := 0
		for i, id := range order {
			if id == cursor {
				start = i
				break
			}
		}
		rotated := make([]uint32, 0, len(order))
		rotated = append(rotated, order[start:]...)
		rotated = append(rotated, order[:start]...)
		// New-stream priority: streams that have not sent a DATA
		// frame yet go first, so a fresh request is not stuck
		// behind bulk DRR data in the writer queue.
		// Established small-queue priority follows: a stream
		// whose whole queued backlog is at most one DRR
		// quantum (or a bare FIN) is interactive traffic,
		// not bulk, and plain DRR order left it behind one
		// oversize bulk frame per rate-sized batch, so on a
		// slow link it waited a batch per bulk stream ahead
		// of it. The lane is bounded to half the batch
		// while bulk waits and rotates through the small
		// set, so small-queue refills cannot starve bulk.
		var fresh, small, rest []uint32
		backlogged := 0
		for _, id := range rotated {
			s := streamsByID[id]
			isFresh, isSmall := false, false
			if s != nil {
				s.mu.Lock()
				isFresh = s.synSent && s.sentFrames == 0 && len(s.outQ) > 0
				isSmall = s.synSent && s.sentFrames > 0 && !s.dead &&
					s.deficit > -writerDRRQuantum &&
					((s.outBytes > 0 &&
						s.outBytes <= writerDRRQuantum) ||
						(len(s.outQ) == 0 && s.outFIN &&
							!s.finSent))
				if s.synSent && !s.dead &&
					(len(s.outQ) > 0 ||
						s.outFIN && !s.finSent) {
					backlogged++
				}
				s.mu.Unlock()
			}
			switch {
			case isFresh:
				fresh = append(fresh, id)
			case isSmall:
				small = append(small, id)
			default:
				rest = append(rest, id)
			}
		}
		for i, id := range small {
			if id == smallCursor && i+1 < len(small) {
				rotatedSmall := append([]uint32{},
					small[i+1:]...)
				small = append(rotatedSmall, small[:i+1]...)
				break
			}
		}
		rotated = append(fresh, small...)
		rotated = append(rotated, rest...)
		freshSet := make(map[uint32]bool, len(fresh))
		for _, id := range fresh {
			freshSet[id] = true
		}
		smallSet := make(map[uint32]bool, len(small))
		for _, id := range small {
			smallSet[id] = true
		}
		establishedWaiting := len(small)+len(rest) > 0
		freshBytes := 0
		smallBytes := 0
		smallServed := map[uint32]int{}
		// The small lane's per-stream share of one
		// batch is at most twice the fair share:
		// half the batch beside many bulk streams
		// let one refilling small queue take
		// several times its fair share every
		// gather, while beside one bulk stream the
		// half-batch bound still governs.
		smallPerStream := batchCap / 2
		if backlogged > 0 {
			if fair2 := 2 * batchCap / backlogged; fair2 < smallPerStream {
				smallPerStream = fair2
			}
		}
		if smallPerStream < 128 {
			smallPerStream = 128
		}
		// Frames are capped near the DRR quantum so bulk
		// interleaves finely with interactive streams.
		frameDataCap := writerDRRQuantum - muxFrameHdr
		var lastServed uint32
		served := false
		servedEstablished := false
		// Fair-share accrual: every backlogged stream
		// earns an equal share of this batch's data
		// budget per round, visited or not. Accruing
		// a quantum per round paid far above the fair
		// share beside many streams, and a stream
		// whose lane spend was capped below the
		// quantum banked the difference gather after
		// gather, then dumped full batches ahead of
		// bulk at several times its fair share.
		// Credit caps at a quantum past one share, so
		// an unserved stream banks at most about one
		// frame of priority, and bulk order is
		// deficit order, stable in rotation order, so
		// truncation falls on the streams that have
		// taken most and the next gather serves the
		// ones it cut off. Rounds repeat within the
		// gather while credit accumulates toward a
		// frame, so a share below the quantum delays
		// a bulk frame by rounds, not by gathers.
		dataBudget := batchCap - batchBytes
		if dataBudget <= 0 {
			dataBudget = batchCap
		}
		share := dataBudget
		if backlogged > 0 {
			share = dataBudget / backlogged
		}
		if share < 64 {
			share = 64
		}
		rounds := 0
		for pendingData == nil && (batchBytes < batchCap || (dataWaiting && !served)) {
			rounds++
			progress := false
			// Later rounds accrue a share of the
			// room left, not the whole batch
			// again: a round that only fills
			// truncation room must not pay every
			// stream another full share to bank.
			roundShare := share
			if rounds > 1 && backlogged > 0 {
				roundShare = (batchCap - batchBytes) / backlogged
				if roundShare < 64 {
					roundShare = 64
				}
				if roundShare > share {
					roundShare = share
				}
			}
			creditCap := writerDRRQuantum + roundShare
			deficits := make(map[uint32]int, len(rotated))
			for _, id := range rotated {
				s := streamsByID[id]
				if s == nil {
					continue
				}
				s.mu.Lock()
				switch {
				case s.dead || !s.synSent:
					s.deficit = 0
				case len(s.outQ) == 0 &&
					!(s.outFIN && !s.finSent):
					if s.deficit > 0 {
						s.deficit = 0
					}
				default:
					s.deficit += roundShare
					if s.deficit > creditCap {
						s.deficit = creditCap
					}
				}
				deficits[id] = s.deficit
				s.mu.Unlock()
			}
			sortedRest := append([]uint32(nil), rest...)
			slices.SortStableFunc(sortedRest,
				func(a, b uint32) int {
					return deficits[b] - deficits[a]
				})
			rotated = append(append(
				append([]uint32{}, fresh...),
				small...), sortedRest...)
			for _, id := range rotated {
				s := streamsByID[id]
				if s == nil {
					continue
				}
				// Fresh-stream priority is bounded to half the
				// batch when established streams are also
				// waiting, so a flood of new streams cannot
				// starve bulk indefinitely. The small-queue
				// lane is bounded the same way while bulk
				// waits. The two lanes together are bounded
				// to three quarters of the batch while bulk
				// waits: each lane's own half bound lets
				// fresh churn plus small refills jointly
				// fill the whole batch gather after gather,
				// and the bulk first-frame exemption below
				// never fires once the batch stands full,
				// so bulk share falls to zero under churn.
				if freshSet[id] && establishedWaiting && freshBytes >= batchCap/2 {
					continue
				}
				if smallSet[id] && len(rest) > 0 &&
					smallBytes >= batchCap/2 {
					continue
				}
				if (freshSet[id] || smallSet[id]) &&
					len(rest) > 0 &&
					freshBytes+smallBytes >= 3*batchCap/4 {
					continue
				}
				s.mu.Lock()
				if s.dead || !s.synSent {
					s.deficit = 0
					s.mu.Unlock()
					continue
				}
				if len(s.outQ) == 0 && !(s.outFIN && !s.finSent) {
					// A drained queue forfeits
					// saved credit but not debt:
					// forgiving a negative
					// deficit on drain makes
					// borrowed priority free
					// every time the queue
					// empties.
					if s.deficit > 0 {
						s.deficit = 0
					}
					s.mu.Unlock()
					continue
				}
				for s.deficit > 0 && batchBytes < batchCap {
					// Fresh frames are size-capped to half the
					// batch while established streams wait, so
					// one fresh frame cannot consume the whole
					// batch ahead of them. Small-queue frames
					// are sliced to the lane share left,
					// record overhead included, while bulk
					// waits.
					fdc := frameDataCap
					if freshSet[id] && establishedWaiting && fdc > batchCap/2 {
						fdc = batchCap / 2
					}
					if (freshSet[id] || smallSet[id]) &&
						len(rest) > 0 {
						// Slice to the combined lane
						// share left, so one lane frame
						// cannot spend past the three
						// quarter bound the skip above
						// enforces between frames.
						room := 3*batchCap/4 - freshBytes -
							smallBytes -
							(charge(muxFrameHdr) - muxFrameHdr)
						if room < 0 {
							room = 0
						}
						if fdc > room {
							fdc = room
						}
						if fdc <= 0 && len(s.outQ) > 0 {
							break
						}
					}
					if smallSet[id] && len(rest) > 0 {
						room := batchCap/2 - smallBytes -
							(charge(muxFrameHdr) - muxFrameHdr)
						if per := smallPerStream -
							smallServed[id]; per < room {
							room = per
						}
						if room < 0 {
							room = 0
						}
						if fdc > room {
							fdc = room
						}
						if fdc <= 0 && len(s.outQ) > 0 {
							break
						}
					}
					// Lane frames slice to the credit
					// standing: priority is order, not
					// bytes past the fair share, and a
					// lane frame larger than the credit
					// would borrow against gathers the
					// accrual has not paid for. Bulk
					// frames wait for a full quantum of
					// credit instead of slicing into
					// small records whose padding eats
					// the batch.
					if (freshSet[id] || smallSet[id]) &&
						len(s.outQ) > 0 {
						if room := s.deficit - muxFrameHdr; fdc > room {
							fdc = room
						}
						if fdc <= 0 {
							break
						}
					}
					// Slice to the batch room left,
					// record overhead included, so a
					// frame the worst-case padding
					// estimate truncates still fills
					// the batch instead of leaving a
					// quarter of it empty gather after
					// gather. The first-frame
					// exemptions below keep their
					// overshoot when no room stands.
					if room := batchCap - batchBytes -
						charge(muxFrameHdr); room < fdc && len(s.outQ) > 0 {
						if room >= 128 {
							fdc = room
						} else if served &&
							(freshSet[id] || servedEstablished) {
							break
						} else if room > 0 {
							// A small batch cap
							// slices the first
							// frame to the room
							// standing instead
							// of exempting a
							// whole frame past
							// the cap.
							fdc = room
						}
					}
					// Size the next merged frame before popping.
					frameData := 0
					if len(s.outQ) > 0 {
						for _, c := range s.outQ {
							frameData += len(c)
							if frameData >= fdc {
								frameData = fdc
								break
							}
						}
					}
					est := charge(muxFrameHdr + frameData)
					// First DATA frame and first established
					// frame always fit, even if control/fresh
					// already filled the nominal cap.
					if batchBytes+est > batchCap && served &&
						(freshSet[id] || servedEstablished) {
						break
					}
					if muxFrameHdr+frameData > s.deficit && frameData > 0 {
						break
					}
					var frame []byte
					if len(s.outQ) > 0 {
						chunk := s.outQ[0]
						s.outQ = popFront(s.outQ)
						if len(chunk) > fdc {
							s.outQ = append([][]byte{chunk[fdc:]}, s.outQ...)
							chunk = chunk[:fdc]
						}
						s.outBytes -= len(chunk)
						for len(chunk) < fdc && len(s.outQ) > 0 {
							next := s.outQ[0]
							room := fdc - len(chunk)
							if len(next) > room {
								chunk = append(chunk, next[:room]...)
								s.outQ[0] = next[room:]
								s.outBytes -= room
								break
							}
							chunk = append(chunk, next...)
							s.outQ = popFront(s.outQ)
							s.outBytes -= len(next)
						}
						flags := byte(0)
						if s.outFIN && len(s.outQ) == 0 {
							flags = 1
							s.finSent = true
							finStreams = append(finStreams, s)
						}
						frame = muxFrame(s.id, muxDATA, flags, chunk)
					} else {
						s.finSent = true
						finStreams = append(finStreams, s)
						frame = muxFrame(s.id, muxFIN, 0, nil)
					}
					s.deficit -= len(frame)
					s.sentFrames++
					s.notifyLocked()
					s.mu.Unlock()
					if freshSet[id] {
						freshBytes += est
					} else if smallSet[id] {
						// The lane does not spend the
						// first-established exemption:
						// the first bulk frame still
						// fits past the cap beside it.
						smallBytes += est
						smallServed[id] += len(frame)
						smallCursor = id
					} else {
						servedEstablished = true
					}
					sealFrame(frame, s)
					lastServed = id
					served = true
					progress = true
					s.mu.Lock()
					if s.dead || (len(s.outQ) == 0 && !(s.outFIN && !s.finSent)) {
						break
					}
				}
				s.mu.Unlock()
			}
			if !progress {
				// Credit may still be accumulating
				// toward a frame: a fair share far
				// below the quantum needs many
				// rounds to reach one, and sleeping
				// with data waiting would idle the
				// trunk for a wake that may not
				// come. The bound covers the
				// smallest share reaching a quantum.
				if !served && dataWaiting && rounds < 128 {
					continue
				}
				break
			}
		}
		if served {
			// Cursor resumes after the last stream served.
			t.mu.Lock()
			for i, id := range t.order {
				if id == lastServed {
					t.rrCursor = t.order[(i+1)%len(t.order)]
					break
				}
			}
			t.mu.Unlock()
		}
		if len(batch) == 0 && len(ctrlBatch) == 0 && pendingData == nil {
			select {
			case <-t.wake:
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		// Revalidate incarnations at emission: streams may have
		// died and their sids been reused while this batch was
		// gathering. Essential frames enqueue to the carrier
		// before this batch's data, so a SYN always precedes
		// its stream's DATA in carrier sequence order.
		ctrlBatch = t.filterStaleItems(ctrlBatch)
		// ASSOCIATE datagrams past the queue-age bound,
		// or whose routing entry no longer stands, drop
		// here with their admission rolled back instead
		// of reaching the wire stale. Datagrams ride
		// the data batch, not the control batch, so
		// both batches are judged; a datagram that
		// then waits in pendingData is judged again
		// at its emission attempt below.
		ctrlBatch = t.prepareDGItems(ctrlBatch, time.Now())
		batch = t.filterStaleItems(batch)
		batch = t.prepareDGItems(batch, time.Now())
		if len(batch) == 0 {
			finStreams = nil
		}
		if len(batch) == 0 && len(ctrlBatch) == 0 &&
			pendingData == nil {
			// Emission checks dropped everything
			// gathered; writing an empty batch
			// would hand the carrier a zero-length
			// write for traffic that never went out.
			continue
		}
		if t.udp != nil {
			if len(ctrlBatch) > 0 {
				// Essential frames first, retry frames
				// ahead of new ones; droppable WIN/PING/
				// PONG may be shed under urgent pressure
				// (WIN credit is re-queued, never lost).
				// An essential frame the urgent bound
				// sheds parks in essential retry instead
				// of killing the trunk and every stream
				// on it, and new essential frames queue
				// behind a retry frame that still cannot
				// be queued.
				var retryEssential, newEssential []ctrlItem
				var droppableFrames []ctrlItem
				for _, item := range ctrlBatch {
					frame := item.frame
					switch {
					case frame[4] == muxSYN ||
						frame[4] == muxRST:
						if item.fromRetry {
							retryEssential = append(
								retryEssential, item)
						} else {
							newEssential = append(
								newEssential, item)
						}
					default:
						droppableFrames = append(
							droppableFrames, item)
					}
				}
				framesBytes := func(items []ctrlItem) []byte {
					var buf []byte
					for _, item := range items {
						buf = appendMuxFrame(buf, item.frame)
					}
					return buf
				}
				hasWin := func(items []ctrlItem) bool {
					for _, item := range items {
						if item.frame[4] == muxWIN {
							return true
						}
					}
					return false
				}
				if winOwed && hasWin(droppableFrames) {
					// The owed WIN packet queues
					// ahead of essential retry this
					// pass. Only WIN frames take
					// the turn; PING/PONG stay in
					// the droppable lane behind
					// essential frames as usual.
					var winFrames, rest []ctrlItem
					for _, item := range droppableFrames {
						if item.frame[4] == muxWIN {
							winFrames = append(
								winFrames, item)
						} else {
							rest = append(rest, item)
						}
					}
					queued, err := t.udp.writeUrgentOwedWin(
						framesBytes(winFrames))
					if err != nil &&
						!errors.Is(err, errUrgentFull) {
						logf(logWarn, "udp mux trunk write failed (last RTT %v): %v", t.lastRTT(), err)
						t.kill()
						return
					}
					if queued > 0 {
						winOwed = false
					}
					// Frames past the queued prefix
					// return to held credit; the
					// owed state survives only
					// while no WIN packet queued.
					t.requeueWinFrames(winFrames, queued)
					droppableFrames = rest
				}
				blocked := false
				if len(retryEssential) > 0 {
					b, err := t.emitEssential(
						retryEssential)
					if err != nil {
						logf(logWarn, "udp mux trunk write failed (last RTT %v): %v", t.lastRTT(), err)
						t.kill()
						return
					}
					blocked = b
				}
				if len(newEssential) > 0 {
					retryWaiting := blocked ||
						t.essentialRetryPending()
					if !retryWaiting {
						for _, item := range pendingControl {
							if item.fromRetry {
								retryWaiting = true
								break
							}
						}
					}
					if retryWaiting {
						t.parkEssentialRetry(
							newEssential)
						blocked = true
					} else if b, err := t.emitEssential(
						newEssential); err != nil {
						logf(logWarn, "udp mux trunk write failed (last RTT %v): %v", t.lastRTT(), err)
						t.kill()
						return
					} else {
						blocked = b
					}
				}
				if blocked {
					// Urgent space frees on ACK, not
					// on writer wake: re-queue WIN
					// credit and back off instead of
					// busy-looping gather/requeue.
					// Credit kept from the queue by
					// the blocked essential emission
					// is owed the next turn.
					if hasWin(droppableFrames) {
						winOwed = true
					}
					t.requeueWinFrames(
						droppableFrames, 0)
					time.Sleep(10 * time.Millisecond)
				} else if len(droppableFrames) > 0 {
					if queued, err := t.udp.WriteUrgent(framesBytes(droppableFrames)); err != nil {
						if errors.Is(err, errUrgentFull) {
							// Only frames past the queued prefix
							// come back; re-queueing accepted
							// WINs would grant credit twice.
							// WIN credit the half bound
							// shed is owed the next turn
							// the same way.
							off := 0
							for _, item := range droppableFrames {
								if off >= queued &&
									item.frame[4] == muxWIN {
									winOwed = true
								}
								if off < queued {
									t.commitDGItems(
										[]ctrlItem{item},
										time.Now())
								} else {
									// Shed past the
									// queued prefix:
									// the admission
									// rolls back.
									item.dgNote.undo()
								}
								off += len(item.frame) + 2
							}
							t.requeueWinFrames(droppableFrames, queued)
							// Urgent space frees on ACK, not on
							// writer wake: back off instead of
							// busy-looping gather/requeue.
							time.Sleep(10 * time.Millisecond)
						} else {
							logf(logWarn, "udp mux trunk write failed (last RTT %v): %v", t.lastRTT(), err)
							t.kill()
							return
						}
					} else {
						t.commitDGItems(droppableFrames,
							time.Now())
						if hasWin(droppableFrames) {
							winOwed = false
						}
					}
				}
			}
			if len(batch) > 0 {
				if pendingData == nil {
					pendingData = batch
				} else {
					// A data batch gathered while
					// one is already pending
					// merges behind it in order
					// instead of being dropped
					// with the pass that
					// gathered it.
					pendingData = append(
						pendingData, batch...)
				}
				finStreams = nil
			}
			if pendingData != nil {
				// The batch may have waited behind a full
				// backlog while control (including a SYN
				// reusing a sid in it) went out urgently:
				// drop frames whose incarnation ended
				// instead of delivering them to the new
				// stream behind its SYN.
				pendingData = t.filterStaleItems(pendingData)
				// A datagram that waited in the
				// pending batch past the queue-age
				// bound, or whose routing entry no
				// longer stands, drops at this
				// emission attempt with its
				// admission rolled back. Judging
				// only at gather time let the
				// backlog wait age it past the
				// bound unchecked.
				pendingData = t.prepareDGItems(
					pendingData, time.Now())
				if len(pendingData) == 0 {
					pendingData = nil
				}
			}
			if pendingData != nil {
				buf := make([]byte, 0, batchBytes)
				var notes []*dgNote
				for _, item := range pendingData {
					buf = appendMuxFrame(buf, item.frame)
					if item.dgNote != nil {
						notes = append(notes,
							item.dgNote)
					}
				}
				// Custody travels into the carrier
				// packets: acceptance here only queues
				// them, and pacing, window, or loss
				// recovery can delay the wire send
				// past the expiry margin. Each packet
				// holds the routing entries until it
				// is acked.
				ok, err := t.udp.tryWriteNotes(buf, notes)
				if err != nil {
					for _, item := range pendingData {
						item.dgNote.undo()
					}
					logf(logWarn, "udp mux trunk write failed (last RTT %v): %v", t.lastRTT(), err)
					t.kill()
					return
				}
				if !ok {
					// Backlog full: keep the batch
					// pending, its datagram
					// admissions unrefreshed, and
					// loop back to gather control
					// instead of parking the writer
					// behind bulk data. The routing
					// entry refreshes only when
					// the batch reaches the carrier
					// below, so a refused attempt
					// cannot align its expiry with
					// a send that never happened.
					select {
					case <-t.wake:
					case <-time.After(5 * time.Millisecond):
					}
					continue
				}
				// Backlog acceptance is not the
				// wire send: the carrier packets
				// hold the entries, commit them
				// when a packet actually sends,
				// and refresh them at the ack. A
				// failed send refreshes nothing.
				// Only FINs actually written count as flushed.
				finStreams = nil
				for _, item := range pendingData {
					if item.stream != nil && len(item.frame) >= muxFrameHdr &&
						(item.frame[4] == muxFIN ||
							(item.frame[4] == muxDATA && item.frame[5]&1 != 0)) {
						finStreams = append(finStreams, item.stream)
					}
				}
				pendingData = nil
			}
		} else {
			wire := make([]byte, 0, batchCap)
			items := append(ctrlBatch, batch...)
			// Only FINs actually written count as flushed.
			finStreams = nil
			for _, item := range items {
				if item.stream != nil && len(item.frame) >= muxFrameHdr &&
					(item.frame[4] == muxFIN ||
						(item.frame[4] == muxDATA && item.frame[5]&1 != 0)) {
					finStreams = append(finStreams, item.stream)
				}
			}
			recordEnds := make([]int, len(items))
			for i, item := range items {
				frame := item.frame
				if t.sendSeq >= seqCeiling {
					for _, held := range items {
						held.dgNote.undo()
					}
					t.kill()
					return
				}
				wire = sealRecord(wire, t.ks.c2s, t.ks.c2sIV, t.sendSeq, modeMux, recData, frame, &t.rng)
				t.sendSeq++
				recordEnds[i] = len(wire)
			}
			// Datagram entries hold against expiry
			// while the batch write blocks: the
			// refresh lands at completion, at or
			// after the server receipt that
			// refreshes its destination, and the
			// hold keeps the entry unclaimable
			// throughout instead of expiring it
			// under a write still in flight.
			for _, item := range items {
				item.dgNote.hold()
			}
			_ = t.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			n, err := t.conn.Write(wire)
			if err != nil {
				// A partial write still put the
				// fully written records on the
				// wire: their datagram custody
				// releases like a completed write,
				// and only the records past the
				// written prefix roll back.
				now := time.Now()
				for i, item := range items {
					if recordEnds[i] <= n {
						item.dgNote.release(now)
					} else {
						item.dgNote.unhold()
						item.dgNote.undo()
					}
				}
				logf(logWarn, "mux trunk write failed (last RTT %v): %v", t.lastRTT(), err)
				t.kill()
				return
			}
			now := time.Now()
			for _, item := range items {
				item.dgNote.release(now)
			}
			tuner.observe(t.conn, len(wire))
			t.writeLastAt = time.Now()
			if tuner.provenLevel > 0 &&
				!tuner.provenAt.IsZero() {
				t.writeBufLevel.Store(
					int64(tuner.provenLevel))
				t.writeBufProvenAt.Store(
					tuner.provenAt.UnixNano())
			} else {
				t.writeBufLevel.Store(
					int64(tuner.level))
			}
			t.writeBufMinRTT.Store(
				int64(tuner.minRTT))
			t.writeBufMinRTTAt.Store(
				time.Now().UnixNano())
			t.bufGrows.Store(int64(tuner.grows))
			t.bufShrinks.Store(int64(tuner.shrinks))
			t.bufApplyFails.Store(int64(tuner.applyFails))
			t.bufProbes.Store(int64(tuner.probes))
			t.bufExpiries.Store(int64(tuner.expiries))
			t.bufReseedBlock.Store(
				int64(tuner.reseedBlocked))
			t.bufWireDips.Store(int64(tuner.wireDips))
			t.bufWireMissing.Store(
				int64(tuner.wireMissing))
		}
		for _, s := range finStreams {
			s.mu.Lock()
			s.finFlushed = true
			s.notifyLocked()
			s.mu.Unlock()
		}
	}
}

func (t *muxTrunk) lastRTT() time.Duration {
	t.rttMu.Lock()
	defer t.rttMu.Unlock()
	return t.rttLast
}

// pingMinRTT is the smallest PING/PONG round trip the
// trunk has measured recently, the tuner's propagation
// baseline where platform TCP info reports none. The
// first PING goes out as the FS proof right after the
// reply, so a sample normally exists before bulk
// traffic starts. A minimum no sample has confirmed
// for two minutes is stale and reports zero: tuner
// seeding from a route the trunk no longer uses is
// worse than sizing without it until the next
// sample lands. Grant sizing uses grantRTT, which
// does not evaporate under bulk.
func (t *muxTrunk) pingMinRTT() time.Duration {
	t.rttMu.Lock()
	defer t.rttMu.Unlock()
	if !t.rttMinAt.IsZero() &&
		time.Since(t.rttMinAt) > 2*time.Minute {
		return 0
	}
	return t.rttMin
}

// grantRTT is the propagation delay grant sizing
// caps its BDP term by. PINGs go out only on an
// idle trunk, so the PING minimum expires two
// minutes into bulk and the cap lost its RTT term
// for the rest of the transfer, leaving the fair
// share as the only ceiling. The tuner baselines
// are maintained under bulk and stand first, the
// freshest direction's baseline ahead of an idle
// direction's stale one; a fresh PING minimum
// stands where no tuner baseline exists; past
// that, the retained PING minimum decays with
// age, its effective value growing a tenth per
// minute unconfirmed to at most fourfold, so the
// cap loosens as the route evidence ages instead
// of vanishing at a cliff.
func (t *muxTrunk) grantRTT(now time.Time) time.Duration {
	readRTT, writeRTT := t.readBufMinRTT.Load(),
		t.writeBufMinRTT.Load()
	readAt, writeAt := t.readBufMinRTTAt.Load(),
		t.writeBufMinRTTAt.Load()
	// A tuner baseline unconfirmed past the same
	// freshness bound the PING minimum uses is
	// stale evidence: fresher PING evidence below
	// outranks it, and with none it decays with
	// age on the same scale instead of sizing
	// grants from a route that may have moved.
	fresh := func(at int64) bool {
		return at == 0 || now.UnixNano()-at <=
			int64(2*time.Minute)
	}
	if readRTT > 0 && writeRTT > 0 {
		if writeAt > readAt && fresh(writeAt) {
			return time.Duration(writeRTT)
		}
		if fresh(readAt) {
			return time.Duration(readRTT)
		}
	} else if readRTT > 0 && fresh(readAt) {
		return time.Duration(readRTT)
	} else if writeRTT > 0 && fresh(writeAt) {
		return time.Duration(writeRTT)
	}
	t.rttMu.Lock()
	defer t.rttMu.Unlock()
	if t.rttMin <= 0 {
		stale, staleAt := readRTT, readAt
		if writeAt > readAt {
			stale, staleAt = writeRTT, writeAt
		}
		if stale <= 0 {
			return 0
		}
		age := time.Duration(now.UnixNano() -
			staleAt)
		scale := 1 + age.Minutes()/10
		if scale > 4 {
			scale = 4
		}
		return time.Duration(float64(stale) * scale)
	}
	if t.rttMinAt.IsZero() {
		return t.rttMin
	}
	age := now.Sub(t.rttMinAt)
	if age <= 2*time.Minute {
		return t.rttMin
	}
	scale := 1 + age.Minutes()/10
	if scale > 4 {
		scale = 4
	}
	return time.Duration(float64(t.rttMin) * scale)
}

// noteRTTSample records one PING/PONG round trip. A
// sample at or near the standing minimum confirms it;
// a sample far above a minimum unconfirmed for 30
// seconds expires it to the current sample, so a
// lengthened route is learned instead of the lifetime
// minimum sizing grants from the old path forever. A
// sample far above a freshly confirmed minimum is
// queueing and leaves the minimum standing.
func (t *muxTrunk) noteRTTSample(rtt time.Duration,
	now time.Time) {
	t.rttMu.Lock()
	defer t.rttMu.Unlock()
	t.rttLast = rtt
	switch {
	case t.rttMin == 0 || rtt < t.rttMin:
		t.rttMin, t.rttMinAt = rtt, now
	case rtt <= t.rttMin+trunkBaselineBand(t.rttMin):
		t.rttMinAt = now
	case !t.rttMinAt.IsZero() &&
		now.Sub(t.rttMinAt) > 30*time.Second:
		t.rttMin, t.rttMinAt = rtt, now
	}
	if t.rttEMA == 0 {
		t.rttEMA = rtt
	} else {
		t.rttEMA = (t.rttEMA*7 + rtt) / 8
	}
}

// sendPingAt queues a PING stamped with now and records
// it as the outstanding PING: only a PONG echoing that
// exact stamp is a timing sample, so an unsolicited or
// stale PONG cannot move the RTT estimate. A PING that
// does not queue leaves no outstanding stamp behind.
func (t *muxTrunk) sendPingAt(now time.Time) bool {
	stamp := now.UnixNano()
	var d [8]byte
	binary.BigEndian.PutUint64(d[:], uint64(stamp))
	t.pingOutstanding.Store(stamp)
	if !t.sendControl(muxFrame(0, muxPING, 0, d[:])) {
		t.pingOutstanding.CompareAndSwap(stamp, 0)
		return false
	}
	return true
}

func (t *muxTrunk) keepaliveLoop() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for range tick.C {
		if t.dead.Load() {
			return
		}
		// PING only when the trunk has been idle 25s in both
		// directions, and at most once per 25s while it stays idle.
		now := time.Now()
		// The window sweep runs on the tick, not only
		// at admission: an idle or trickle stream's
		// ceiling decays on the clock whether or not
		// a new stream arrives to ask for its share.
		t.sweepIdleWindows(now)
		// Zombie trunk: no meaningful inbound frame for a full
		// idle timeout (PONGs count, so a live peer answering
		// PINGs is never killed). Outbound activity alone does
		// not prove the peer is alive.
		if lm := t.lastMeaningful.Load(); lm != 0 &&
			now.Sub(time.Unix(0, lm)) > idleTimeout() {
			logf(logWarn, "mux trunk idle timeout, killing")
			t.kill()
			return
		}
		last := t.lastMeaningful.Load()
		if a := t.lastActivity.Load(); a > last {
			last = a
		}
		if now.Sub(time.Unix(0, last)) < 25*time.Second ||
			now.Sub(time.Unix(0, t.lastPing.Load())) < 25*time.Second {
			continue
		}
		// Record the attempt only when the PING queues: a
		// droppable-queue drop must not delay the next
		// keepalive by a full interval.
		if !t.sendPingAt(now) {
			continue
		}
		t.lastPing.Store(now.UnixNano())
		t.rttMu.Lock()
		logf(logInfo, "mux trunk RTT last=%v min=%v ema=%v streams=%d queued=%d bufLevel=%d bufGrow=%d bufShrink=%d bufApplyFail=%d bufProbe=%d bufExpiry=%d bufReseedBlock=%d bufWireDip=%d bufWireMissing=%d readBufLevel=%d readBufClamp=%d readBufGrow=%d readBufShrink=%d readBufFail=%d readBufProbe=%d readBufExpiry=%d readBufReseedBlock=%d readBufWireDip=%d readBufWireMissing=%d",
			t.rttLast, t.rttMin, t.rttEMA, t.streamCount(), t.queued.Load(),
			t.writeBufLevel.Load(), t.bufGrows.Load(),
			t.bufShrinks.Load(), t.bufApplyFails.Load(),
			t.bufProbes.Load(), t.bufExpiries.Load(),
			t.bufReseedBlock.Load(), t.bufWireDips.Load(),
			t.bufWireMissing.Load(), t.readBufLevel.Load(),
			t.readBufClamp.Load(), t.readBufGrows.Load(),
			t.readBufShrinks.Load(), t.readBufFails.Load(),
			t.readBufProbes.Load(), t.readBufExpiries.Load(),
			t.readBufReseed.Load(), t.readBufDips.Load(),
			t.readBufMissing.Load())
		t.rttMu.Unlock()
	}
}

func (t *muxTrunk) rstAllowed() bool {
	t.rstMu.Lock()
	defer t.rstMu.Unlock()
	now := time.Now()
	if now.Sub(t.rstWindow) > time.Second {
		t.rstWindow = now
		t.rstCount = 0
	}
	t.rstCount++
	return t.rstCount <= 100
}

// handleSynack applies a SYNACK to a stream. Returns false if the frame
// is malformed and the stream must be reset. Duplicate SYNACKs after
// establishment are ignored; credit granted by WINs that raced ahead
// is preserved on top of the initial window.
func (t *muxTrunk) handleSynack(s *muxStream, data []byte) bool {
	if len(data) != 4 {
		return false
	}
	initWin := int64(binary.BigEndian.Uint32(data))
	if initWin > muxMaxCredit {
		initWin = muxMaxCredit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.openDone {
		return true // duplicate: ignore, never reset credit
	}
	s.credit += initWin
	if s.credit > muxMaxCredit {
		s.credit = muxMaxCredit
	}
	s.openDone = true
	select {
	case s.openRes <- 0:
	default:
	}
	s.notifyLocked()
	return true
}

func (t *muxTrunk) readLoop() {
	defer t.kill()
	if t.lastMeaningful.Load() == 0 {
		t.lastMeaningful.Store(time.Now().UnixNano())
	}
	if t.udp != nil {
		// The session enforces its own idle timeout and kill; a
		// dead session surfaces here as a read error.
		for {
			frame, err := readMuxFrame(t.udp)
			if err != nil {
				if !t.dead.Load() {
					logf(logWarn, "udp mux trunk read failed (last RTT %v): %v", t.lastRTT(), err)
				}
				return
			}
			if !t.handleFrame(frame) {
				return
			}
		}
	}
	readTuner := trunkBufTuner{write: false, level: trunkBufMin,
		probeMinRTT: t.pingMinRTT, probeRecentRTT: t.lastRTT}
	for {
		// Idle deadline anchored at the last meaningful inbound frame;
		// empty DATA does not refresh it.
		if t.recvSeq >= seqCeiling {
			return
		}
		last := time.Unix(0, t.lastMeaningful.Load())
		_ = t.conn.SetReadDeadline(last.Add(idleTimeout()))
		var hdr [2]byte
		if _, err := io.ReadFull(t.br, hdr[:]); err != nil {
			if !t.dead.Load() {
				logf(logWarn, "mux trunk read failed (last RTT %v): %v", t.lastRTT(), err)
			}
			return
		}
		ln := int(binary.BigEndian.Uint16(hdr[:]))
		if ln < 16+3 || ln > recordWireCap(modeMux) {
			logf(logWarn, "mux trunk bad record length %d", ln)
			return
		}
		body := make([]byte, ln)
		if _, err := io.ReadFull(t.br, body); err != nil {
			return
		}
		typ, frame, err := openRecordPt(body, t.ks.s2c, t.ks.s2cIV, t.recvSeq, modeMux)
		if err != nil {
			logf(logWarn, "mux trunk record decrypt failed")
			return
		}
		t.recvSeq++
		readTuner.observe(t.conn, ln+2)
		t.readBufLevel.Store(int64(readTuner.level))
		t.readBufClamp.Store(int64(readTuner.clampLevel))
		t.readBufMinRTT.Store(int64(readTuner.minRTT))
		t.readBufMinRTTAt.Store(time.Now().UnixNano())
		t.readBufGrows.Store(int64(readTuner.grows))
		t.readBufShrinks.Store(int64(readTuner.shrinks))
		t.readBufFails.Store(int64(readTuner.applyFails))
		t.readBufProbes.Store(int64(readTuner.probes))
		t.readBufExpiries.Store(int64(readTuner.expiries))
		t.readBufReseed.Store(
			int64(readTuner.reseedBlocked))
		t.readBufDips.Store(int64(readTuner.wireDips))
		t.readBufMissing.Store(
			int64(readTuner.wireMissing))
		if typ != recData || len(frame) < muxFrameHdr {
			logf(logWarn, "mux trunk bad record type %d", typ)
			return
		}
		if !t.handleFrame(frame) {
			return
		}
	}
}

// handleFrame dispatches one mux frame. It returns false when the
// frame is malformed at trunk level and the carrier must be torn
// down; stream-level problems reset only that stream. Only a
// valid frame refreshes the idle deadline: a malformed length,
// bad flags, an unknown or wrong-direction type, or a fixed-size
// frame with the wrong payload length earns no liveness credit,
// and empty DATA never does.
func (t *muxTrunk) handleFrame(frame []byte) bool {
	{
		if len(frame) < muxFrameHdr {
			logf(logWarn, "mux trunk malformed frame length")
			return false
		}
		sid := binary.BigEndian.Uint32(frame[0:4])
		ftyp, flags := frame[4], frame[5]
		dlen := int(binary.BigEndian.Uint16(frame[6:8]))
		if muxFrameHdr+dlen != len(frame) || dlen > muxMaxFrame-muxFrameHdr {
			logf(logWarn, "mux trunk malformed frame length")
			return false
		}
		data := frame[muxFrameHdr:]
		if flags&^1 != 0 || (flags != 0 && ftyp != muxDATA) {
			if sid == 0 {
				logf(logWarn, "mux trunk bad flags on sid 0")
				return false
			}
			// Bad flags reset the stream, not the trunk.
			if t.rstAllowed() {
				t.mu.Lock()
				s := t.streams[sid]
				t.mu.Unlock()
				if s != nil {
					t.killStream(s, true)
				} else {
					t.sendRST(sid)
				}
			}
			return true
		}
		meaningful := func() {
			t.lastMeaningful.Store(time.Now().UnixNano())
		}
		switch ftyp {
		case muxPING:
			if sid != 0 {
				logf(logWarn, "mux trunk PING on nonzero sid")
				return false
			}
			if len(data) != 8 {
				logf(logWarn, "mux trunk malformed PING length")
				return false
			}
			meaningful()
			t.sendControl(muxFrame(0, muxPONG, 0, data))
		case muxPONG:
			if sid != 0 || len(data) != 8 {
				logf(logWarn, "mux trunk malformed PONG")
				return false
			}
			meaningful()
			sent := int64(binary.BigEndian.Uint64(data))
			rtt := time.Duration(time.Now().UnixNano() - sent)
			// Only the outstanding PING's echo is a
			// timing sample; an unsolicited, stale or
			// repeated PONG is ignored for timing.
			if rtt >= 0 &&
				t.pingOutstanding.CompareAndSwap(sent, 0) {
				t.noteRTTSample(rtt, time.Now())
			}
		case muxUDPDG:
			if sid != 0 {
				logf(logWarn, "mux trunk UDPDG on nonzero sid")
				return false
			}
			if t.deliverDG(data) {
				meaningful()
			}
		case muxSYNACK, muxSYNFAIL, muxWIN, muxDATA, muxFIN, muxRST:
			if sid == 0 {
				logf(logWarn, "mux trunk stream frame on sid 0")
				return false
			}
			// Fixed-size payloads are judged with the
			// stream lookup, so a malformed frame for
			// an unknown stream earns no credit
			// either. A malformed WIN or SYNACK
			// resets a known stream and is ignored
			// for an unknown sid; a malformed
			// SYNFAIL on a known stream closes the
			// trunk; a non-empty FIN resets the
			// stream, with an RST for an unknown sid;
			// a non-empty RST resets a known stream
			// with an RST reply and is ignored for
			// an unknown sid.
			switch ftyp {
			case muxWIN:
				if len(data) != 4 {
					if s := t.lookupStream(sid); s != nil {
						t.killStream(s, true)
					}
					return true
				}
			case muxSYNACK:
				if len(data) != 4 {
					if s := t.lookupStream(sid); s != nil {
						t.killStream(s, true)
					}
					return true
				}
			case muxSYNFAIL:
				if len(data) != 1 {
					if s := t.lookupStream(sid); s != nil {
						logf(logWarn, "mux trunk malformed SYNFAIL length")
						return false
					}
					return true
				}
			case muxFIN:
				if len(data) != 0 {
					if s := t.lookupStream(sid); s != nil {
						t.killStream(s, true)
					} else if t.rstAllowed() {
						t.sendRST(sid)
					}
					return true
				}
			case muxRST:
				if len(data) != 0 {
					if s := t.lookupStream(sid); s != nil {
						t.killStream(s, true)
					}
					return true
				}
			}
			s := t.lookupStream(sid)
			if s == nil {
				// A frame naming an unknown stream
				// is not meaningful activity: it
				// does not refresh the idle
				// deadline.
				if (ftyp == muxDATA || ftyp == muxFIN) && t.rstAllowed() {
					t.sendRST(sid)
				}
				return true
			}
			switch ftyp {
			case muxSYNACK:
				meaningful()
				if !t.handleSynack(s, data) {
					t.killStream(s, true)
				}
			case muxSYNFAIL:
				meaningful()
				code := clampStatus(data[0])
				t.removeStream(s)
				s.killLocal(code)
			case muxWIN:
				meaningful()
				s.mu.Lock()
				s.credit += int64(binary.BigEndian.Uint32(data))
				if s.credit > muxMaxCredit {
					s.credit = muxMaxCredit
				}
				s.notifyLocked()
				s.mu.Unlock()
			case muxDATA:
				if len(data) == 0 && flags == 0 {
					return true
				}
				if s.pushInbound(data, flags&1 != 0) {
					meaningful()
				} else {
					s.mu.Lock()
					dead := s.dead
					s.mu.Unlock()
					if !dead {
						t.killStream(s, true)
					}
				}
			case muxFIN:
				meaningful()
				if !s.pushInbound(nil, true) {
					// Repeated FIN is ignored; DATA-after-FIN already RSTs.
					s.mu.Lock()
					already := s.recvFIN || s.dead
					s.mu.Unlock()
					if !already {
						t.killStream(s, true)
					}
				}
			case muxRST:
				meaningful()
				t.killStream(s, false)
			}
		default:
			if sid == 0 {
				logf(logWarn, "mux trunk unknown frame type %d on sid 0", ftyp)
				return false
			}
			if t.rstAllowed() {
				t.mu.Lock()
				s := t.streams[sid]
				t.mu.Unlock()
				if s != nil {
					t.killStream(s, true)
				} else {
					t.sendRST(sid)
				}
			}
		}
	}
	return true
}

// registerDG attaches an ASSOCIATE sink. A trunk that is already
// dead (or dies before registration lands) reports carrierDead
// immediately instead of leaving the association blackholed.
func (t *muxTrunk) registerDG(sink dgSink) bool {
	t.dgMu.Lock()
	if t.dead.Load() {
		t.dgMu.Unlock()
		sink.carrierDead()
		return false
	}
	t.dgSinks[sink] = true
	t.dgMu.Unlock()
	if t.dead.Load() {
		// Died between registration and here; kill() may already
		// have drained the sink set without seeing this sink.
		t.unregisterDG(sink)
		sink.carrierDead()
		return false
	}
	return true
}

func (t *muxTrunk) unregisterDG(sink dgSink) {
	t.dgMu.Lock()
	delete(t.dgSinks, sink)
	for k, v := range t.dgByDest {
		if v.sink == sink && !v.tombstone {
			// The server destination may outlive
			// the association: tombstone the entry
			// so it keeps its cap slot and blocks
			// conflicting claims until expiry,
			// instead of freeing the slot while
			// the server table still holds it.
			v.tombstone = true
			v.pending = 0
			v.committed = false
			t.dgByDest[k] = v
		}
	}
	t.dgMu.Unlock()
}

const (
	// dgDestCap matches the server NAT table's
	// destination cap for the trunk: admissions past
	// it could only strand at the server while their
	// routing entries blocked conflicting destinations
	// here for the full entry expiry.
	dgDestCap = 64
	// The routing entry outlives the server NAT
	// destination's 120-second idle expiry by a few
	// seconds: a reply queued at the server just
	// before that expiry refreshes the destination
	// there, and the entry must still be live when
	// the queued reply reaches the client.
	dgDestExpiry = 125 * time.Second
	// dgQueueMaxAge bounds how long an admitted
	// datagram may wait in the writer queues before
	// it reaches the wire. The routing entry refreshes
	// at admission so a reply can never arrive ahead
	// of it, but the server refreshes its destination
	// when the datagram is accepted there: a datagram
	// queued past the five-second margin between the
	// two expiries would leave the server destination
	// live after the routing entry expired, and a
	// reply to it could then be delivered to another
	// association that claimed the destination. Past
	// the bound the datagram is dropped at emission
	// and its admission rolled back, so no refresh
	// stands for a datagram that never went out; at
	// emission inside the bound the entry refreshes
	// again, aligning its expiry with the wire send.
	// On the UDP carrier emission is backlog
	// acceptance, whose wire send can still lag past
	// the margin, so the carrier packets hold the
	// entry against expiry until acked and refresh
	// it at the ack.
	dgQueueMaxAge = 5 * time.Second
)

// dgNote is custody of one admitted ASSOCIATE
// destination record, travelling with its datagram
// through the writer queues: the writer drops the
// datagram and rolls the record back when it waited
// past dgQueueMaxAge or its entry no longer stands,
// and refreshes the entry when the datagram reaches
// the wire. Settlement is exactly once per note: the
// first commit, release, or undo closes its pending
// count, and later calls settle nothing again, so a
// commit followed by an undo, a double undo, or a
// stale note settling against a re-admitted entry
// cannot move another note's pending count or mark
// another generation committed. Holds are separate
// from settlement: one note may ride several carrier
// packets, each holding and releasing in turn, while
// its pending count settles only on the first of
// them. The settled fields and holds are guarded by
// the trunk dgMu, which every note method takes.
type dgNote struct {
	trunk   *muxTrunk
	key     string
	sink    dgSink
	notedAt time.Time
	gen     uint64
	holds   int
	settled bool
	// settledOK records a success settlement, so a
	// later undo is a no-op while a later release
	// still drops its hold and refreshes at the ack.
	settledOK bool
}

// settleSuccessLocked closes the note's pending count
// on success, exactly once. Only a standing entry of
// the note's own generation and sink takes the
// pending decrement and the commit mark: a tombstone
// already closed the chain at teardown, and a
// re-admitted entry belongs to a newer generation
// whose chain this note must not settle.
func (n *dgNote) settleSuccessLocked(entry *dgDestEntry) {
	if n.settled {
		return
	}
	n.settled = true
	n.settledOK = true
	if entry != nil && entry.gen == n.gen &&
		entry.sink == n.sink && !entry.tombstone {
		if entry.pending > 0 {
			entry.pending--
		}
		entry.committed = true
	}
}

// dropHoldLocked releases one counted hold from the
// bucket its generation owns in entry: the current
// generation's held, or an earlier generation's
// staleHeld. It reports whether a bucket actually
// dropped, so a release with no counted hold, or one
// whose hold was counted in an entry incarnation
// that has since been replaced, touches nothing.
func (n *dgNote) dropHoldLocked(entry *dgDestEntry) bool {
	if n.holds <= 0 {
		return false
	}
	n.holds--
	if entry.gen == n.gen {
		if entry.held > 0 {
			entry.held--
			return true
		}
		return false
	}
	if entry.staleHeld > 0 && entry.staleGen != 0 &&
		n.gen >= entry.staleGen {
		entry.staleHeld--
		if entry.staleHeld == 0 {
			entry.staleGen = 0
		}
		return true
	}
	return false
}

// hold pins the routing entry against expiry while
// one carrier packet carrying the datagram is unacked.
// Backlog acceptance only queues the packet; its wire
// send, and the server destination refresh that
// follows, can lag acceptance by more than the margin
// between the two expiries. The hold lands in the
// bucket its generation owns: held for the entry's
// current generation, staleHeld for an earlier one
// whose packet is only now packetized, so the ack
// releases the same bucket however re-admission
// interleaves with packetization.
func (n *dgNote) hold() {
	if n == nil {
		return
	}
	t := n.trunk
	t.dgMu.Lock()
	defer t.dgMu.Unlock()
	entry, present := t.dgByDest[n.key]
	if !present {
		return
	}
	if entry.gen == n.gen {
		entry.held++
	} else {
		if entry.staleHeld == 0 ||
			n.gen < entry.staleGen {
			entry.staleGen = n.gen
		}
		entry.staleHeld++
	}
	n.holds++
	t.dgByDest[n.key] = entry
}

// release drops one packet's hold when it is acked
// and refreshes the entry from then: the server
// accepted the datagram no later than the ack, so
// the entry outlives the server destination by the
// margin again. The hold drops from its own
// generation's bucket even when re-admission has
// since changed the entry's sink, and that refresh
// also moves the base snapshot a rollback would
// restore, so undoing the newer chain cannot
// resurrect an expiry the ack already extended.
// Pending settlement and the commit mark stay bound
// to the note's own generation and sink.
func (n *dgNote) release(now time.Time) {
	if n == nil {
		return
	}
	t := n.trunk
	t.dgMu.Lock()
	defer t.dgMu.Unlock()
	entry, present := t.dgByDest[n.key]
	if !present {
		n.settleSuccessLocked(nil)
		if n.holds > 0 {
			n.holds--
		}
		return
	}
	dropped := n.dropHoldLocked(&entry)
	n.settleSuccessLocked(&entry)
	if dropped || (entry.gen == n.gen &&
		entry.sink == n.sink) {
		if now.After(entry.seen) {
			entry.seen = now
		}
		if entry.gen != n.gen && entry.baseExisted &&
			now.After(entry.baseSeen) {
			entry.baseSeen = now
		}
	}
	t.dgByDest[n.key] = entry
}

// unhold drops one hold without refreshing, for a
// carrier write that failed: the admission then rolls
// back through undo on the usual terms. The hold
// drops from its own generation's bucket, and a
// second unhold with no counted hold drops nothing.
// A hold is only provisional evidence: when the last
// hold drops with no pending note and no wire- or
// ack-proven commit, the chain rolls back here,
// since the undo that deferred to the hold has
// already settled and will not run again.
func (n *dgNote) unhold() {
	if n == nil {
		return
	}
	t := n.trunk
	t.dgMu.Lock()
	defer t.dgMu.Unlock()
	if entry, present := t.dgByDest[n.key]; present {
		dropped := n.dropHoldLocked(&entry)
		if dropped && entry.gen == n.gen &&
			entry.pending == 0 && !entry.committed &&
			entry.held == 0 && !entry.tombstone {
			t.rollbackDGChainLocked(n.key, entry)
			return
		}
		t.dgByDest[n.key] = entry
	} else if n.holds > 0 {
		n.holds--
	}
}

// rollbackDGChainLocked restores the base snapshot
// under a chain that settled with no proven commit,
// or deletes the entry when there was no base. An
// earlier generation's stale hold keeps the slot as
// a tombstone until its ack, as in undo. Caller
// holds dgMu.
func (t *muxTrunk) rollbackDGChainLocked(
	key string, cur dgDestEntry) {
	if !cur.baseExisted {
		if cur.staleHeld > 0 {
			// An earlier generation's packet is
			// still unacked and may yet refresh
			// the server destination: keep the
			// slot as a tombstone until its ack
			// releases the stale hold and the
			// entry then ages out, instead of
			// freeing the destination under it.
			cur.tombstone = true
			cur.baseExisted = false
			cur.baseSink = nil
			t.dgByDest[key] = cur
			return
		}
		delete(t.dgByDest, key)
		return
	}
	cur.sink = cur.baseSink
	cur.seen = cur.baseSeen
	cur.tombstone = cur.baseTombstone
	cur.baseExisted = false
	cur.baseSink = nil
	t.dgByDest[key] = cur
}

// commit refreshes the entry when the carrier packet
// carrying the datagram reaches the wire, not when it
// is packetized: a failed send must not refresh a
// destination for a datagram that never went out.
// The refresh and the pending settlement are bound
// to the note's own generation and sink: a stale
// commit against a re-admitted entry, even by the
// same sink, must not refresh that entry or mark its
// chain committed, or rolling the newer chain back
// would leave a phantom standing. A retransmit may
// commit again and refresh again, but settles the
// pending count only once; a commit after an undo
// settles and refreshes nothing.
func (n *dgNote) commit(now time.Time) {
	if n == nil {
		return
	}
	t := n.trunk
	t.dgMu.Lock()
	defer t.dgMu.Unlock()
	entry, present := t.dgByDest[n.key]
	if !present {
		n.settleSuccessLocked(nil)
		return
	}
	if n.settled && !n.settledOK {
		return
	}
	n.settleSuccessLocked(&entry)
	if entry.gen == n.gen && entry.sink == n.sink &&
		!entry.tombstone && now.After(entry.seen) {
		entry.seen = now
	}
	t.dgByDest[n.key] = entry
}

// undo rolls the admission back when the datagram
// fails to send or is dropped at emission. Custody is
// chain-aware: several admissions of one destination
// share a generation, and the base entry is restored
// only when the last pending note settles with no
// commit in the chain. Restoring each note's own
// snapshot in order resurrected the entry after every
// datagram had been dropped. Settlement is exactly
// once and generation-bound: a double undo, an undo
// after a commit or release, and a stale undo against
// a re-admitted entry settle nothing again, so none
// of them can spend another note's pending count or
// restore a base under a newer chain.
func (n *dgNote) undo() {
	if n == nil {
		return
	}
	t := n.trunk
	t.dgMu.Lock()
	defer t.dgMu.Unlock()
	if n.settled {
		return
	}
	n.settled = true
	cur, present := t.dgByDest[n.key]
	if !present || cur.gen != n.gen || cur.pending == 0 {
		return
	}
	cur.pending--
	// A carrier packet of this generation still in
	// flight is provisional, not a commit: its ack
	// or wire send proves the chain through release
	// or commit, and a failed write rolls the chain
	// back through unhold. Marking the chain
	// committed on the hold alone left the entry
	// standing for its full expiry when every packet
	// then failed, with no wire traffic behind it.
	if cur.pending > 0 || cur.committed ||
		cur.held > 0 {
		t.dgByDest[n.key] = cur
		return
	}
	t.rollbackDGChainLocked(n.key, cur)
}

// canonicalDGDest renders one datagram address as the
// key replies are matched by. IP literals canonicalize
// to one form however they were written: an IPv4-mapped
// IPv6 destination, a domain-form IP literal, and the
// plain IPv4 form are the same destination, and the
// server answers all of them from the unmapped address.
// A domain name canonicalizes case-insensitively with
// one trailing root dot stripped. A destination the
// server would drop without forwarding — port zero, an
// empty or invalid domain name — does not canonicalize,
// so it is refused before it can hold a demultiplexing
// slot no reply will ever match.
func canonicalDGDest(addr []byte) (key string,
	domain bool, port int, ok bool) {
	atyp, host, port, n, err := parseAddr(addr)
	if err != nil || n != len(addr) || port < 1 {
		return "", false, 0, false
	}
	if atyp == 3 {
		if ip := net.ParseIP(host); ip == nil {
			name := strings.TrimSuffix(
				strings.ToLower(host), ".")
			if !validDGDomain(host) {
				return "", false, 0, false
			}
			return "d\x00" + name + "\x00" +
				strconv.Itoa(port), true, port, true
		}
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false, 0, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	return "i\x00" + ip.String() + "\x00" +
		strconv.Itoa(port), false, port, true
}

// validDGDomain applies the server's domain-name rules
// (SPEC Section 8) so a name the server would refuse to
// resolve is refused locally on the same terms.
func validDGDomain(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(
		strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' ||
				c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' ||
				c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// noteDest admits one outbound datagram destination for
// sink and records it before the datagram is sent, so a
// reply can never arrive ahead of its routing entry.
// Replies on a mux trunk are not tagged per association:
// a reply is identified only by its source address, and
// a domain destination's replies carry the resolved IP,
// which the client cannot predict. Admission therefore
// refuses a destination whose replies could be confused
// with another association's live destination on the
// same trunk: the same canonical IP and port, or any
// pairing at one port where either side is a domain
// name, since the name may resolve to the other side's
// address. The refused datagram is dropped locally
// rather than forwarded into a reply the client would
// have to drop or misdeliver; it succeeds once the
// conflicting destination expires or its association
// ends. A new destination at the destination cap is
// likewise refused while the standing entries are
// live, rather than evicting one: the server
// destination behind an evicted entry stays live,
// and another association claiming it would receive
// the evicted association's replies. The returned
// custody rolls the record back when the datagram
// then fails to send or is dropped
// at emission past the queue-age bound, and refreshes
// it at the wire send. A sink that is not registered
// on the trunk — never attached, already torn down,
// or drained by trunk death — is refused: recording a
// destination for it would block conflicting
// destinations and route replies to an association
// that no longer exists.
func (t *muxTrunk) noteDest(sink dgSink,
	addr []byte) (bool, func()) {
	admitted, note := t.noteDestCustody(sink, addr)
	if !admitted {
		return false, nil
	}
	return true, note.undo
}

func (t *muxTrunk) noteDestCustody(sink dgSink,
	addr []byte) (bool, *dgNote) {
	key, domain, port, ok := canonicalDGDest(addr)
	if !ok {
		return false, nil
	}
	t.dgMu.Lock()
	defer t.dgMu.Unlock()
	if !t.dgSinks[sink] {
		return false, nil
	}
	now := time.Now()
	for k, v := range t.dgByDest {
		if (now.Sub(v.seen) > dgDestExpiry &&
			v.held == 0 && v.staleHeld == 0) ||
			(!v.tombstone && !t.dgSinks[v.sink] &&
				v.held == 0 && v.staleHeld == 0) {
			delete(t.dgByDest, k)
			continue
		}
		if v.sink == sink || v.port != port {
			continue
		}
		if k == key && v.tombstone {
			// Re-admitting a tombstoned
			// destination reuses its slot.
			continue
		}
		if domain || v.domain || k == key {
			return false, nil
		}
	}
	prev, existed := t.dgByDest[key]
	if !existed && len(t.dgByDest) >= dgDestCap {
		// At the cap a new destination is refused
		// while the standing entries are live; only
		// expired entries, pruned above, free a slot.
		// Evicting a live entry, even this sink's
		// own oldest, frees its destination for
		// another association to claim while the
		// server destination behind it is still
		// live, and a reply to the evicted
		// association's traffic then delivers to
		// the claimant. The evicting datagram
		// itself would also strand at the server
		// cap, whose table still holds the evicted
		// destination.
		return false, nil
	}
	entry := dgDestEntry{
		sink: sink, seen: now, domain: domain, port: port}
	if existed {
		if prev.pending > 0 && !prev.tombstone {
			// Join the pending chain: its base
			// snapshot, commit state, and both
			// hold buckets stand.
			entry.held = prev.held
			entry.staleHeld = prev.staleHeld
			entry.staleGen = prev.staleGen
			entry.pending = prev.pending
			entry.committed = prev.committed
			entry.gen = prev.gen
			entry.baseExisted = prev.baseExisted
			entry.baseTombstone = prev.baseTombstone
			entry.baseSink = prev.baseSink
			entry.baseSeen = prev.baseSeen
		} else {
			// A fresh chain: every hold still
			// standing belongs to an earlier
			// generation, so it moves to
			// staleHeld, where its ack releases
			// it by generation even though the
			// sink may have changed. Carrying
			// it in held pinned the entry
			// forever, because the release was
			// checked against the new sink.
			t.dgGen++
			entry.gen = t.dgGen
			entry.staleHeld = prev.held + prev.staleHeld
			entry.staleGen = prev.staleGen
			if prev.staleHeld == 0 && prev.held > 0 {
				entry.staleGen = prev.gen
			}
			if entry.staleHeld == 0 {
				entry.staleGen = 0
			}
			entry.baseExisted = true
			entry.baseTombstone = prev.tombstone
			entry.baseSink = prev.sink
			entry.baseSeen = prev.seen
		}
	} else {
		t.dgGen++
		entry.gen = t.dgGen
	}
	entry.pending++
	t.dgByDest[key] = entry
	return true, &dgNote{
		trunk: t, key: key, sink: sink, notedAt: now,
		gen: entry.gen,
	}
}

// prepareDGItems drops admitted datagrams that waited
// past the queue-age bound, rolling their admission
// back so no refresh stands for a datagram that never
// went out, and datagrams whose routing entry no
// longer stands for their sink and generation
// (expired and claimed by another association, torn
// down, or re-admitted since): sending one would
// elicit a reply the client would deliver to the
// wrong association or drop after the server
// refreshed its destination.
func (t *muxTrunk) prepareDGItems(items []ctrlItem,
	now time.Time) []ctrlItem {
	kept := items[:0]
	for _, item := range items {
		if item.dgNote == nil {
			kept = append(kept, item)
			continue
		}
		if now.Sub(item.dgNote.notedAt) > dgQueueMaxAge {
			item.dgNote.undo()
			continue
		}
		t.dgMu.Lock()
		entry, present := t.dgByDest[item.dgNote.key]
		t.dgMu.Unlock()
		if !present || entry.sink != item.dgNote.sink ||
			entry.gen != item.dgNote.gen ||
			entry.tombstone {
			item.dgNote.undo()
			continue
		}
		kept = append(kept, item)
	}
	return kept
}

// commitDGItems refreshes the routing entry of each
// admitted datagram in a batch that reached the wire,
// aligning its expiry with the send rather than the
// earlier admission. Carrier backlog acceptance is not
// a wire send: on the UDP carrier the packets hold the
// entry until acked, the send itself commits it, and
// the ack refreshes it again, so a backlog delay past
// the expiry margin cannot free the destination for
// another association while the server destination
// behind the datagram is live.
func (t *muxTrunk) commitDGItems(items []ctrlItem,
	now time.Time) {
	for _, item := range items {
		item.dgNote.commit(now)
	}
}

// deliverDG reports whether the datagram address parsed
// with a non-empty payload after it, within the mux
// frame data cap; a malformed address, an empty payload,
// or an address-plus-payload over that cap is not a valid
// frame, refreshes no destination, and is delivered
// nowhere. A reply is
// delivered only when exactly one association could own
// it: an exact canonical IP match, or a live domain
// destination at the reply's port, whose resolved
// address the reply may carry. Admission keeps those
// candidates to one association; a reply matching none,
// or somehow matching two, is dropped rather than
// delivered to the wrong association. That holds when
// the trunk carries a single association too: an
// unmatched reply may be a stale reply to a destination
// an earlier association held on this trunk, and the
// sole current association never sent to its source.
// Delivery refreshes the matched destination, so reply
// traffic alone keeps the routing entry live on the
// same terms the server keeps the NAT destination.
// When an exact match and a domain destination at the
// port both match, only the exact entry refreshes:
// the reply is that destination's, and refreshing the
// domain entry on traffic it did not earn would hold
// its port block past its own traffic. Several domain
// destinations of one association at the port match
// ambiguously, so none of them refreshes on the
// reply: refreshing all would hold every one past
// its own traffic on a reply only one of them earned.
func (t *muxTrunk) deliverDG(data []byte) bool {
	if len(data) > muxMaxFrame-muxFrameHdr {
		return false
	}
	_, _, _, n, err := parseAddr(data)
	if err != nil || n >= len(data) {
		return false
	}
	key, domain, port, ok := canonicalDGDest(data[:n])
	if !ok {
		return false
	}
	t.dgMu.Lock()
	now := time.Now()
	candidates := map[dgSink]bool{}
	var matched []string
	for k, v := range t.dgByDest {
		if (now.Sub(v.seen) > dgDestExpiry &&
			v.held == 0 && v.staleHeld == 0) ||
			(!v.tombstone && !t.dgSinks[v.sink] &&
				v.held == 0 && v.staleHeld == 0) {
			delete(t.dgByDest, k)
			continue
		}
		if v.tombstone || v.port != port {
			continue
		}
		if k == key || (v.domain && !domain) {
			candidates[v.sink] = true
			matched = append(matched, k)
		}
	}
	var sink dgSink
	if len(candidates) == 1 {
		for s := range candidates {
			sink = s
		}
		exactEntry, exact := t.dgByDest[key]
		exact = exact && !exactEntry.tombstone
		for _, k := range matched {
			if exact && k != key {
				continue
			}
			if !exact && len(matched) > 1 {
				continue
			}
			if entry := t.dgByDest[k]; entry.sink == sink &&
				!entry.tombstone {
				entry.seen = now
				entry.committed = true
				t.dgByDest[k] = entry
			}
		}
	}
	t.dgMu.Unlock()
	if sink != nil {
		sink.deliverDG(data)
	}
	return true
}

func createTrunk() (*muxTrunk, error) {
	c, err := dialServerTCP()
	if err != nil {
		return nil, err
	}
	tuneTrunkTCP(c)
	h, err := makeHello(transportTCP, modeMux)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	defer h.discard()
	out := append(append([]byte(nil), h.helloC...), h.tag...)
	_ = c.SetWriteDeadline(time.Now().Add(dialTimeout))
	if _, err := c.Write(out); err != nil {
		_ = c.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(c, 64<<10)
	_ = c.SetReadDeadline(time.Now().Add(statusTimeout))
	reply := make([]byte, replyFixedLen)
	if _, err := io.ReadFull(br, reply); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("mux handshake reply: %w", err)
	}
	_, replyPad, err := h.verifyReply(reply, nil)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	// Shaped padding follows the reply tag; consume it before the
	// record stream starts.
	if _, err := io.CopyN(io.Discard, br, int64(replyPad)); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("mux handshake reply padding: %w", err)
	}
	h.ks.retireEarly()
	nextID, err := randOddID()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	seed, err := randSeed()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	t := &muxTrunk{
		conn: c, br: br, ks: h.ks,
		streams:    map[uint32]*muxStream{},
		nextID:     nextID,
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{},
		rng:        seed,
	}
	t.lastMeaningful.Store(time.Now().UnixNano())
	t.lastActivity.Store(time.Now().UnixNano())
	go t.writerLoop()
	go t.readLoop()
	go t.keepaliveLoop()
	// FS proof immediately after the reply: the server kills a mux
	// trunk with no FS record within 5s of the hello, and a trunk
	// created for ASSOCIATE may otherwise sit idle past that.
	t.sendPingAt(time.Now())
	return t, nil
}

// createUDPTrunk establishes one persistent reliable-UDP session in
// modeUDPMux and carries the mux frame layer over it. Hello, ticket,
// cookie, early-data bounds and the FS proof are exactly the
// udp-stream rules (establishUDP); SYN frames are only sent after
// the session is established, so no dial happens on replayed or
// unauthenticated data. A server without mode 0x05 silently drops
// the hello and establishment fails with the handshake timeout;
// there is no fallback to another mode.
func createUDPTrunk() (*muxTrunk, error) {
	u, err := establishUDP(modeUDPMux, nil, nil)
	if err != nil {
		return nil, err
	}
	nextID, err := randOddID()
	if err != nil {
		u.kill(err)
		return nil, err
	}
	seed, err := randSeed()
	if err != nil {
		u.kill(err)
		return nil, err
	}
	t := &muxTrunk{
		udp:        u,
		streams:    map[uint32]*muxStream{},
		nextID:     nextID,
		control:    make(chan ctrlItem, controlQueueCap),
		wake:       make(chan struct{}, 1),
		winPending: map[uint32]winEntry{},
		dgSinks:    map[dgSink]bool{},
		dgByDest:   map[string]dgDestEntry{},
		rng:        seed,
	}
	t.lastMeaningful.Store(time.Now().UnixNano())
	t.lastActivity.Store(time.Now().UnixNano())
	// A dead session kills the trunk and its streams; the pool
	// replaces it lazily on the next open.
	u.setOnDead(t.kill)
	u.setSpaceWake(t.wakeWriter)
	u.setMuxCtrlHandler(func(frames [][]byte) {
		for _, frame := range frames {
			if !t.handleFrame(frame) {
				t.kill()
				return
			}
		}
	})
	go t.writerLoop()
	go t.readLoop()
	go t.keepaliveLoop()
	t.sendPingAt(time.Now())
	return t, nil
}

var poolMu sync.Mutex
var pool []*muxTrunk

var udpPoolMu sync.Mutex
var udpPool []*muxTrunk
var udpPoolCreating int

// trunkPool is one carrier's lazy trunk pool. The TCP pool keeps its
// historical globals; both pools share the selection logic.
type trunkPool struct {
	mu       *sync.Mutex
	trunks   *[]*muxTrunk
	creating *int
	create   func() (*muxTrunk, error)
}

var tcpTrunkPool = &trunkPool{mu: &poolMu, trunks: &pool, creating: &poolCreating, create: createTrunk}
var udpTrunkPool = &trunkPool{mu: &udpPoolMu, trunks: &udpPool, creating: &udpPoolCreating, create: createUDPTrunk}

// poolCreating counts trunk creations in flight. A slot is reserved
// under poolMu before the handshake starts, so concurrent cold opens
// cannot each create a trunk past the configured cap.
var poolCreating int

var (
	errTrunkFull = errors.New("mux stream cap reached")
	errTrunkDead = errors.New("mux trunk died")
)

func getTrunk() (*muxTrunk, error) {
	return getTrunkExcluding(nil, false)
}

func getUDPTrunk() (*muxTrunk, error) {
	return udpTrunkPool.getExcluding(nil, false)
}

// getTrunkExcluding picks the least-loaded live trunk not in exclude,
// lazily creating a new one when all live trunks are busy (or forceNew
// is set) and the pool is below the configured cap. poolMu is never
// held across the handshake; a creation slot is reserved under it
// first, and callers that find every slot taken by in-flight creations
// wait briefly and re-evaluate instead of overshooting the cap.
func getTrunkExcluding(exclude map[*muxTrunk]bool, forceNew bool) (*muxTrunk, error) {
	return tcpTrunkPool.getExcluding(exclude, forceNew)
}

func (p *trunkPool) getExcluding(exclude map[*muxTrunk]bool, forceNew bool) (*muxTrunk, error) {
	waitDeadline := time.Now().Add(statusTimeout)
	for {
		t, err, wait := p.getOnce(exclude, forceNew)
		if !wait {
			return t, err
		}
		if time.Now().After(waitDeadline) {
			return nil, errTrunkFull
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func getTrunkOnce(exclude map[*muxTrunk]bool, forceNew bool) (*muxTrunk, error, bool) {
	return tcpTrunkPool.getOnce(exclude, forceNew)
}

func (p *trunkPool) getOnce(exclude map[*muxTrunk]bool, forceNew bool) (*muxTrunk, error, bool) {
	p.mu.Lock()
	live := (*p.trunks)[:0]
	for _, t := range *p.trunks {
		if !t.dead.Load() {
			live = append(live, t)
		}
	}
	*p.trunks = live
	// Metrics are sampled once per trunk per scan: bulkStreams
	// walks and locks every stream, so calling it inside the
	// comparison made selection quadratic in trunk count.
	type metrics struct {
		bulk, streams int
		queued        int64
	}
	var best *muxTrunk
	var bestM metrics
	allBusy := true
	considered := 0
	for _, t := range *p.trunks {
		if exclude[t] {
			continue
		}
		considered++
		m := metrics{bulk: t.bulkStreams(), streams: t.streamCount(), queued: t.queued.Load()}
		if m.streams < 16 && m.queued <= 1<<20 && m.bulk == 0 {
			allBusy = false
		}
		if best == nil || m.bulk < bestM.bulk ||
			(m.bulk == bestM.bulk && m.streams < bestM.streams) ||
			(m.bulk == bestM.bulk && m.streams == bestM.streams && m.queued < bestM.queued) {
			best, bestM = t, m
		}
	}
	if considered == 0 {
		allBusy = true
	}
	slots := len(*p.trunks) + *p.creating
	wantNew := forceNew || best == nil || (allBusy && slots < cfg.MuxTrunks) ||
		(bestM.streams >= muxMaxStreams && slots < cfg.MuxTrunks)
	if !wantNew {
		p.mu.Unlock()
		if bestM.streams >= muxMaxStreams {
			return nil, errTrunkFull, false
		}
		return best, nil, false
	}
	if slots >= cfg.MuxTrunks {
		creating := *p.creating
		p.mu.Unlock()
		if best != nil && bestM.streams < muxMaxStreams {
			return best, nil, false
		}
		if creating > 0 {
			// Every slot is an in-flight creation; wait for one to
			// land (or fail) rather than exceeding the cap.
			return nil, nil, true
		}
		return nil, errTrunkFull, false
	}
	*p.creating++
	p.mu.Unlock()
	t, err := p.create()
	p.mu.Lock()
	*p.creating--
	if err == nil {
		*p.trunks = append(*p.trunks, t)
	}
	p.mu.Unlock()
	if err != nil {
		if best != nil && !best.dead.Load() && best.streamCount() < muxMaxStreams {
			return best, nil, false
		}
		return nil, err, false
	}
	return t, nil, false
}

func (t *muxTrunk) openStream(target []byte, wait bool) (*muxStream, error) {
	// Admission pressure decays idle windows first,
	// so a new stream is not sized against shares
	// quiet incumbents are no longer using.
	t.sweepIdleWindows(time.Now())
	t.mu.Lock()
	if t.dead.Load() {
		t.mu.Unlock()
		return nil, errTrunkDead
	}
	if len(t.streams) >= muxMaxStreams {
		t.mu.Unlock()
		return nil, errTrunkFull
	}
	var id uint32
	for {
		id = t.nextID
		t.nextID++
		if t.nextID == 0 {
			t.nextID = 1
		}
		if id != 0 {
			if _, taken := t.streams[id]; !taken {
				break
			}
		}
	}
	// Admission claims its window under promisedMu,
	// the same lock growth claims under, so a racing
	// grant cannot spend the reserve this admission
	// is leaving for the slots still free.
	t.promisedMu.Lock()
	initWin := t.initialRecvWin(int64(len(t.streams) + 1))
	s := &muxStream{
		trunk: t, id: id, changed: make(chan struct{}),
		recvTgt: initWin, recvCeil: initWin,
		ceilPromised: initWin,
		chargedWin:   initWin,
		recvCounted:  true,
		openRes:      make(chan byte, 1),
	}
	// Idle is measured from admission until traffic
	// moves either stamp, so a new stream is not
	// swept as quiet since the epoch.
	admittedAt := time.Now().UnixNano()
	s.lastRead.Store(admittedAt)
	s.lastWrite.Store(admittedAt)
	t.streams[id] = s
	t.liveStreams.Add(1)
	t.promisedRecv.Add(initWin)
	t.promisedMu.Unlock()
	t.order = append(t.order, id)
	t.mu.Unlock()
	// A window below the fixed initial window is
	// advertised as a u32 trailer after the target
	// address in the SYN; no trailer means the fixed
	// initial window, which is also the only form a
	// peer that predates the trailer accepts.
	synData := target
	if initWin < muxInitWin {
		synData = make([]byte, len(target)+4)
		copy(synData, target)
		binary.BigEndian.PutUint32(
			synData[len(target):], uint32(initWin))
	}
	if !t.sendControlFor(muxFrame(id, muxSYN, 0, synData), s) {
		// SYN could not be queued: fail only this open (the caller
		// retries on another trunk), never the whole trunk.
		t.killStream(s, false)
		return nil, errTrunkFull
	}
	if t.dead.Load() {
		t.killStream(s, false)
		return nil, errTrunkDead
	}
	if !wait {
		go func() {
			select {
			case code := <-s.openRes:
				if code != 0 {
					t.killStream(s, false)
				}
			case <-time.After(statusTimeout):
				t.killStream(s, true)
			}
		}()
		return s, nil
	}
	select {
	case code := <-s.openRes:
		if code != 0 {
			if t.dead.Load() {
				return nil, errTrunkDead
			}
			return nil, &statusError{code: clampStatus(code)}
		}
		return s, nil
	case <-time.After(statusTimeout):
		t.killStream(s, true)
		return nil, &statusError{code: 6}
	}
}

// openMuxStream retries on another or a new trunk when the chosen trunk
// is full or dies during open. Target-level failures (SYNFAIL,
// timeout) are not retried.
func openMuxStream(target []byte, wait bool) (*muxStream, error) {
	return openMuxStreamPool(tcpTrunkPool, target, wait)
}

func openUDPMuxStream(target []byte, wait bool) (*muxStream, error) {
	return openMuxStreamPool(udpTrunkPool, target, wait)
}

func openMuxStreamPool(p *trunkPool, target []byte, wait bool) (*muxStream, error) {
	exclude := map[*muxTrunk]bool{}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		t, err := p.getExcluding(exclude, attempt > 0)
		if err != nil {
			if lastErr != nil && (errors.Is(err, errTrunkFull) || errors.Is(err, errTrunkDead)) {
				return nil, lastErr
			}
			return nil, err
		}
		s, err := t.openStream(target, wait)
		if err == nil {
			return s, nil
		}
		lastErr = err
		if !errors.Is(err, errTrunkFull) && !errors.Is(err, errTrunkDead) {
			return nil, err
		}
		exclude[t] = true
	}
	return nil, lastErr
}

// --- UDP session (reliable stream + datagram modes) ---

// udpCCDelayCached is resolved once at startup in loadConfig (config
// udp_cc, overridden by SPECTER_UDP_CC, validated there). The hot
// paths must not re-read the environment or fatal mid-session.
var udpCCDelayCached atomic.Bool

func init() { udpCCDelayCached.Store(true) }

func udpCCDelay() bool { return udpCCDelayCached.Load() }

func udpCeiling() float64 {
	// The validated startup value only: re-reading the
	// environment here used a wider grammar than the
	// startup parse and could fatal mid-session on a
	// value startup had already judged.
	return cfg.UdpMbps * 1e6 / 8
}

type udpPkt struct {
	seq       uint64
	data      []byte
	fin       bool
	sealed    []byte
	sentAt    time.Time
	firstSent time.Time
	retries   int
	early     bool
	// urgent marks packets carrying only mux control frames (WIN,
	// SYN, RST, PING, PONG) as udpMuxCtrl datagrams. They bypass
	// the pacer and inflight window with bounded debt, like
	// retransmits, and the receiver dispatches them out of band
	// instead of queueing behind a data hole: credit return paced
	// by the data congestion controller starves the peer's writer
	// between WINs, and the upstream delivery-rate estimate during
	// a download reflects only tiny WIN traffic, so pacing them
	// is self-throttling.
	urgent bool
	// essential urgent packets (SYN/RST) are never deferred by the
	// urgent rate limiter; WIN/PING/PONG are droppable/coalescible.
	essential bool
	// dropByt is the length-prefixed droppable-frame payload in
	// an urgent packet. A packet carrying both essential and
	// droppable frames charges the droppable share for this
	// portion instead of escaping it behind the essential flag.
	dropByt int
	// win marks an urgent packet carrying at least one WIN
	// frame. Credit return is the droppable traffic the
	// reserves protect; a PING or PONG send does not serve
	// the turn a waiting WIN packet is owed.
	win bool
	// urgentWire is the on-wire length charged to the
	// urgent bound for an urgent packet: the sealed
	// datagram length, not the frame payload, so the
	// bound holds on the wire. It is fixed at allocation
	// from the maximum sealed length for the payload,
	// since sealing happens later and its padding is
	// drawn then.
	urgentWire int
	// sendTs is the wire timestamp of the latest seal, used to tie
	// an ACK echo to a packet actually sent.
	sendTs uint32
	// ctrlDelivered marks a received udpMuxCtrl packet parked in
	// pending purely for dedup/SACK: its frames were dispatched
	// out of band and contribute no byte-stream data.
	ctrlDelivered bool
	// dgNotes is the ASSOCIATE routing custody of the
	// datagrams in this packet's batch: each note holds
	// its routing entry against expiry while the packet
	// is unacked and refreshes it when the packet is
	// acked. A batch spanning several packets carries
	// its notes on every one, so the entry stays held
	// until the whole batch is acked.
	dgNotes []*dgNote
}

// rateChunk is one counted acked chunk in the seed interval.
type rateChunk struct {
	at    time.Time
	bytes int
}

type udpSession struct {
	conn  *net.UDPConn
	ks    *keySet
	sid   []byte
	mode  byte
	rng   uint64
	rngMu sync.Mutex

	mu       sync.Mutex
	changed  chan struct{}
	nextSeq  uint64
	unacked  map[uint64]*udpPkt
	unackByt int
	// seqOrder holds allocated seqs in allocation (increasing)
	// order so sendLoop iterates in order without sorting the
	// unacked map under the mutex every tick. orderHead prunes
	// the acked prefix; SACK-acked holes are skipped by map miss.
	seqOrder  []uint64
	orderHead int
	// backlogByt/Pkts count allocated-but-unsent data only. The
	// write backlog bound applies to these, never to inflight
	// unacked bytes: counting inflight made the cap collapse
	// whenever BDP exceeded it (any RTT over ~100ms at the old
	// bwEst*0.1 cap) and parked the mux writer behind ACKs.
	backlogByt  int
	backlogPkts int
	inflightByt int // sent, unacked, incl. prefix
	urgentByt   int // unacked urgent wire bytes (bounded)
	urgentPkts  int
	maxSentSeq  uint64 // highest seq actually transmitted
	expect      uint64
	pending     map[uint64]*udpPkt
	pendByt     int
	readQ       [][]byte
	readByt     int
	// Proven in-order receive rate, for scaling
	// the advertised receive window.
	recvRate     float64
	recvRateAt   time.Time
	recvWinBytes int
	recvWinStart time.Time
	recvFIN      bool
	finHole      time.Time // FIN parked behind a hole since
	finSeq       uint64
	dead         bool
	deadErr      error
	finQueued    bool

	ackNextRemote uint64
	rwndRemote    uint32
	dupAcks       int
	lastAckNext   uint64
	fastRetxFor   uint64
	retxNow       map[uint64]bool

	cwnd        float64
	ssthresh    float64
	srtt        time.Duration
	rttvar      time.Duration
	recoverySeq uint64
	tokens      float64
	lastPace    time.Time
	ceiling     float64
	// Time-based aggregate budget for all pacing-exempt
	// traffic: urgent control (essential and droppable) and
	// retransmits share one bucket, so the lanes cannot each
	// spend a full pacing rate and flood the bottleneck in
	// combination. A per-pass byte budget is not a rate
	// limit: wake-triggered passes can run back to back and
	// dump the whole bound into a slow modem queue at once.
	exemptTokens float64
	exemptLast   time.Time
	// Droppable urgent traffic, first transmissions,
	// retransmissions, and the droppable portion of mixed
	// packets alike, has its own share of the pacing rate
	// on top of the aggregate exempt bucket, so a packed
	// droppable stream cannot skim every refill increment
	// ahead of new data.
	droppableTokens float64
	droppableLast   time.Time
	lastTailProbe   time.Time
	// Alternation state for the exempt lanes: a droppable
	// packet sent while a retransmit waits lets that
	// retransmit spend past the droppable reserve once.
	// Essential control may overdraw only once every lane
	// waiting against it has had a send of its own: a data
	// or PING send does not serve the turn a waiting WIN
	// packet is owed, and a WIN send does not serve a
	// waiting data packet. Without alternation a
	// continuous stream in one lane either skims every
	// refill increment ahead of the others or, once the
	// reserve gate blocks it, starves behind an endless
	// queue in the lane it was protecting.
	droppableReserveServed bool
	essentialDroppableDone bool
	essentialRetxDone      bool
	essentialDataDone      bool
	// essentialTurnFor is the protected droppable packet
	// (the oldest queued droppable packet, first
	// transmission or due retransmission) against which
	// essential control
	// has already spent its one turn. Further essential
	// first transmissions wait until that packet sends, so
	// a stream of small essential packets cannot skim every
	// refill increment above the reserve while a maximum
	// droppable packet waits for a full bucket and a full
	// share bucket. The turn resets when the protected
	// packet changes, so each droppable packet alternates
	// with one essential send instead of starving behind
	// essential churn or starving it in return.
	essentialTurnFor uint64
	// winTurnFor is the waiting WIN packet against which
	// other droppable-carrying packets have already spent
	// their one turn. A maximum WIN packet needs both
	// buckets near full, so small PING/PONG packets in
	// the first-transmission and retransmission lanes
	// alternating with each other could skim every refill
	// increment below its gates indefinitely. One turn
	// per WIN packet bounds that skim; further droppable
	// packets send only from surplus above the WIN
	// packet's allocation, so credit return has a bounded
	// deadline while keepalives still progress in turn.
	winTurnFor uint64

	// Delay-based congestion state (see ccSampleLocked).
	minRTT     time.Duration // min RTT in the current window
	minRTTPrev time.Duration // min RTT in the previous window
	minRTTAt   time.Time     // start of the current minRTT window
	// Minimum RTT sample over a short recent window,
	// two windows like the baseline: the trough shape
	// separates a standing queue, whose trough stays
	// inflated, from positive jitter, whose trough
	// returns to the propagation baseline between
	// delayed samples.
	ccMinSample     time.Duration
	ccMinSamplePrev time.Duration
	ccMinSampleAt   time.Time
	// Fast trough: the minimum sample over a short
	// recent time span (at least the last few
	// samples on a sparse path), so a queue building
	// now lifts it within a fraction of an RTT while
	// jitter's low samples keep it at propagation. A
	// time-constant rise toward standing samples
	// creeps up through positive jitter instead,
	// since most samples sit above it. The slow
	// trough above is the stable shape the route
	// suspect judges; this one is the queueing
	// verdict's signal.
	ccTroughFast   time.Duration
	ccTroughFastAt time.Time
	ccTroughRing   [64]ccTroughSample
	ccTroughHead   int
	ccTroughCount  int
	// When baseline rotation first deferred to a
	// standing queue; rotation resumes once the
	// memory bound passes, so a lengthened route
	// still re-baselines.
	ccMinRTTFrozenSince time.Time
	// Last sample at which queueing stood; baseline
	// rotation defers while it is recent, since the
	// rotation instant itself may land in a drain
	// trough of a queue that stood all window.
	ccQueueStoodAt time.Time
	// Route-lengthening suspect: when the trough
	// first stood far above the baseline, the
	// trough and baseline it armed at, and when
	// the baseline last re-based to a trough. A
	// trough that stands far above the baseline
	// while pacing drain and the inflight cap do
	// not move it is a lengthened route (or a
	// queue other traffic holds); re-basing to
	// the trough in seconds keeps the cap and
	// pacing from sealing against the stale
	// baseline while rotation deferral runs.
	ccSuspectSince  time.Time
	ccSuspectTrough time.Duration
	ccSuspectBase   time.Duration
	// ccSuspectFast records that the armed suspect
	// saw a collapsed rate: delivery estimates
	// fluctuate around the collapse line, and
	// re-judging the arming threshold on each
	// sample would clear and re-arm the suspect
	// forever without its span ever elapsing.
	ccSuspectFast bool
	ccRebaseAt    time.Time
	// Peak delivery estimate and when it was
	// proven, for judging a delivered-rate
	// collapse against the rate the path served
	// before the trough stood in excess.
	ccBwPeak   float64
	ccBwPeakAt time.Time
	// Peak candidate: an estimate above the peak
	// must hold near its value for a couple of
	// round trips before it records as proven, so
	// a delivery burst cannot install a peak
	// normal delivery then reads as collapsed
	// against.
	ccPeakCand   float64
	ccPeakCandAt time.Time
	// Recent delivered rate from valid estimate
	// intervals, for capping pacing in deep trough
	// excess where the estimate may still stand at
	// a rate the path collapsed away from.
	ccDelivered float64
	// Recovery probe after a re-baseline that
	// found the estimate collapsed far under the
	// proven peak: pacing probes at the full gain
	// until the estimate recovers toward the peak
	// or the deadline passes. Separate from the
	// suspect peak, which resets at the re-base
	// so an absorbed queue cannot re-arm it.
	ccRecoverPeak  float64
	ccRecoverUntil time.Time
	// Absorption chain: the baseline and proven
	// peak when a suspect first re-based, and how
	// many re-bases the chain has taken. The first
	// re-base may absorb a full route lengthening;
	// later ones in the same chain are capped in
	// total, so a standing queue other traffic
	// holds cannot ratchet the baseline upward a
	// step at a time. The chain clears when the
	// trough falls below the chain baseline.
	ccAbsorbBase  time.Duration
	ccAbsorbPeak  float64
	ccAbsorbSteps int
	// Sealed share probe: the trough excess stood
	// stable past the drain with the estimate
	// collapsed against the proven peak, and
	// re-basing alone cannot restore the rate
	// (the absorption cap or the re-base interval
	// binds). Pacing probes above the estimate
	// and the inflight cap floors at the ACK
	// clock scaled by the probe gain, so the
	// window can grow back toward the share the
	// stale baseline sealed off, bounded by a
	// queue-bytes ceiling in the suspect judge.
	ccSealedProbe bool
	// Probe verdict state: when the sealed probe
	// armed, the cap window and trough it armed at.
	// Growing the window separates a lengthened
	// route, whose trough stands while the window
	// grows, from a queue other traffic holds,
	// whose trough rises by the window growth
	// priced at the proven peak. Absorption past
	// the lifetime minimum plus a band needs that
	// route verdict; without it the baseline stays
	// near the lifetime minimum and a fair window
	// floor holds the share instead.
	ccProbeSince      time.Time
	ccProbeWin0       float64
	ccProbeFlight0    float64
	ccProbeGrew       float64
	ccProbeJudgeAt    time.Time
	ccProbeTrough0    time.Duration
	ccProbeBlockUntil time.Time
	ccRouteVerdict    bool
	// Fair window hold after a queue verdict: the
	// window floor that holds a usable share
	// beside cross traffic without absorbing its
	// queue into the baseline, and when it ends.
	ccFairWin      float64
	ccFairWinUntil time.Time
	// ACK clock gap: the smoothed spacing of
	// acked chunks. Batched or deferred ACKs clock
	// the window in bursts, so the inflight cap
	// and pacing burst must cover the gap or
	// delivery serializes behind it.
	ccAckGap       time.Duration
	ccAckChunkAt   time.Time
	ccAckGapSeenAt time.Time
	// ccLifeMinRTT is the smallest baseline the
	// session has held, and ccBasePeak the largest:
	// a baseline standing far above the lifetime
	// minimum, or one that has fallen far from its
	// peak while a queue stands, may be absorbing
	// its own queue after a route shortening.
	ccLifeMinRTT time.Duration
	ccBasePeak   time.Duration
	// Drain probe state: a bounded span of drain
	// pacing and a reduced cap that separates a
	// queue the sender holds from a route that
	// genuinely lengthened, whose trough does not
	// move under the drain. A moved trough
	// re-bases the baseline down and the probe
	// repeats; an unmoved trough suppresses it.
	ccDrainUntil    time.Time
	ccDrainTrough   time.Duration
	ccDrainCapTime  time.Duration
	ccDrainNextAt   time.Time
	ccDrainSuppress time.Time
	bwEst           float64   // bytes/sec, ACK delivery-rate estimate
	bwEstAt         time.Time // when bwEst last rose to a new peak
	// Rise-rate bound for the estimate: the base it
	// may rise a probe gain past, and when that
	// window started.
	bwRiseBase float64
	bwRiseAt   time.Time
	// ccAckPktBytes is the smoothed acked bytes per
	// packet, prefix included. The wire cost of a
	// packet is mostly fixed overhead and padding,
	// so the ratio pacing must clear to deliver at
	// the estimate depends on packet size: near
	// unity for maximum-size packets, well above
	// it for small ones.
	ccAckPktBytes float64
	// ccProbeBoost multiplies the probe gain while
	// delivery keeps proving the pacing limit with
	// no queue standing: the estimate is then
	// sealed by pacing, not by the path, and a
	// fixed gain ramps it over tens of round trips
	// on a long path. It decays once a queue
	// stands past the target.
	ccProbeBoost   float64
	ccProbeBoostAt time.Time
	agedBw         float64   // discounted pre-idle rate; bounds the post-idle probe until bwEst re-seeds
	agedBase       float64   // pre-discount rate the aged bound derives from
	agedSince      time.Time // start of the idle span the discount measures
	agedAcked      int       // fresh acked bytes toward lifting the aged bound
	agedAckedAt    time.Time // first chunk of the current aged accumulation
	agedLiftAt     time.Time // last aged-bound increase from proven delivery
	agedEpisode    bool      // idle aging already applied; retained until fresh delivery re-seeds
	rateBytes      int       // acked bytes accumulated for the next estimate
	rateSince      time.Time
	rateLastAt     time.Time // last acked-byte sample in the rate interval
	// Counted chunks in the seed interval, oldest first.
	// The interval slides over the most recent minimum
	// window of counted bytes, so older accumulation does
	// not dilute a later bulk seed.
	rateChunks []rateChunk
	// Bytes in the chunk that started the seed interval
	// and was not counted in it.
	rateStartBytes int
	// Last valid sample time when a Karn-ambiguous chunk
	// paused the seed interval; zero when not paused.
	ratePausedAt time.Time
	// Earliest effective seed-interval anchor after a Karn
	// pause resumes: sliding the counted window must not
	// move the anchor past it and compress the interval
	// below the span the counted bytes accumulated over.
	// Retained through the chunk that completes the seed
	// window and cleared only when the interval resets, so
	// the completing chunk cannot clear its own bound and
	// seed from the compressed post-pause spacing alone.
	rateKarnBound time.Time
	lastDelayAt   time.Time // last RTT-inflation cwnd cut
	lastLossAt    time.Time // last lossEventLocked, to avoid compounding cuts
	lastRTTAt     time.Time // when the last fresh RTT sample landed

	ackDue        time.Time
	ackFirstDue   time.Time // first time the pending ACK became due
	ackDeferUntil time.Time // deferred ACK sends no earlier than this
	ackCapUntil   time.Time // frozen deferral cap deadline
	ackPending    bool
	dataSinceAck  int
	lastEchoTs    uint32
	maxSeen       uint64

	statusCh    chan byte
	ctrlSeq     uint64
	ctrlWriteMu sync.Mutex      // serializes control allocate+write so counters reach the wire in order
	ctrlSeen    map[byte]uint64 // last accepted control counter per type
	dgSeen      map[uint64]bool
	dgMaxSeen   uint64
	earlyBytes  int
	earlyDgrams int
	dgMu        sync.Mutex
	dgHandler   func([]byte)
	// muxCtrlHandler dispatches out-of-band mux control frames
	// (udpMuxCtrl) on the receive goroutine. ctrlDispatchMu
	// serializes handler registration/replay against live
	// dispatch so frames cannot be appended to pendingCtrl after
	// registration drained it, or overtake the replayed batch.
	muxCtrlHandler func([][]byte)
	pendingCtrl    [][]byte
	ctrlDispatchMu sync.Mutex
	// spaceWake nudges the mux writer when backlog space frees.
	spaceWake  func()
	onDead     func()
	deadOnce   sync.Once
	earlyUntil time.Time
	// earlyAccepted records whether the handshake
	// reply authorized early server-to-client data.
	// A RETRY cookie the client presented proves
	// address ownership for the hello; it does not
	// authorize early DATA in any mode. Without an
	// early-accepted reply, early-key datagrams are
	// dropped, with FS retransmission recovering
	// the bytes.
	earlyAccepted bool
	flipped       bool
	lastRecv      time.Time
	lastSend      time.Time
	wake          chan struct{}

	lastDupAck   time.Time
	lastChall    time.Time
	lastPersist  time.Time
	statusReqSeq uint64
}

// urgentWireLen is the maximum on-wire length seal
// produces for an urgent packet carrying payloadLen frame
// bytes: session id, type and sequence header, the data
// prefix, the two-byte plaintext length, the AEAD tag and
// the largest padding padLen can draw for that total,
// capped at one maximum datagram and floored at the
// minimum datagram size. Charging the payload alone let
// unacked urgent volume exceed its bound on the wire by
// the per-packet overhead.
func urgentWireLen(payloadLen int) int {
	total := udpHdrLen + 2 + udpDataPrefix + payloadLen + 16
	if total >= udpMaxTotal {
		return total
	}
	step := 256
	if total < 1024 {
		step = 64
	} else if total < 4096 {
		step = 128
	}
	// padLen rounds total plus a jitter below step up to
	// a step multiple, so its padding stays below
	// 2*step-1.
	wire := total + 2*step - 2
	if wire > total+maxPad {
		wire = total + maxPad
	}
	if wire > udpMaxTotal {
		wire = udpMaxTotal
	}
	if wire < 64 {
		wire = 64
	}
	return wire
}

// allocLocked registers a packet in the unacked set and the ordered
// seq list, updating backlog/urgent accounting. Caller holds u.mu
// and has already checked the sequence ceiling.
func (u *udpSession) allocLocked(p *udpPkt) {
	u.unacked[p.seq] = p
	u.seqOrder = append(u.seqOrder, p.seq)
	u.unackByt += len(p.data)
	if p.urgent {
		if len(p.sealed) > 0 {
			p.urgentWire = len(p.sealed)
		} else {
			p.urgentWire = urgentWireLen(len(p.data))
		}
		u.urgentByt += p.urgentWire
		u.urgentPkts++
	} else if p.sentAt.IsZero() {
		u.backlogByt += len(p.data)
		u.backlogPkts++
	}
}

// pruneOrderLocked drops the acked prefix of seqOrder.
func (u *udpSession) pruneOrderLocked() {
	for u.orderHead < len(u.seqOrder) && u.seqOrder[u.orderHead] < u.ackNextRemote {
		u.orderHead++
	}
	if u.orderHead > 1024 && u.orderHead*2 >= len(u.seqOrder) {
		u.seqOrder = append([]uint64(nil), u.seqOrder[u.orderHead:]...)
		u.orderHead = 0
	}
}

func (u *udpSession) setMuxCtrlHandler(h func([][]byte)) {
	u.ctrlDispatchMu.Lock()
	defer u.ctrlDispatchMu.Unlock()
	u.dgMu.Lock()
	u.muxCtrlHandler = h
	pending := u.pendingCtrl
	u.pendingCtrl = nil
	u.dgMu.Unlock()
	if h != nil && len(pending) > 0 {
		h(pending)
	}
}

// dispatchMuxCtrl delivers control frames to the registered
// handler, or buffers them bounded for replay at registration.
// The handler check and the buffer append are atomic against
// registration: checking first and appending later could strand
// frames in pendingCtrl after registration already drained it.
// Overflow with essential frames (SYNACK/SYNFAIL/RST) kills the
// session rather than silently dropping stream state.
func (u *udpSession) dispatchMuxCtrl(frames [][]byte) {
	u.ctrlDispatchMu.Lock()
	defer u.ctrlDispatchMu.Unlock()
	u.dgMu.Lock()
	h := u.muxCtrlHandler
	if h == nil {
		if len(u.pendingCtrl)+len(frames) <= 256 {
			u.pendingCtrl = append(u.pendingCtrl, frames...)
			u.dgMu.Unlock()
			return
		}
		essential := false
		for _, f := range frames {
			if len(f) >= muxFrameHdr &&
				(f[4] == muxSYNACK || f[4] == muxSYNFAIL || f[4] == muxRST) {
				essential = true
			}
		}
		u.dgMu.Unlock()
		if essential {
			u.kill(errors.New("mux control pending overflow"))
		}
		return
	}
	u.dgMu.Unlock()
	h(frames)
}

func (u *udpSession) setSpaceWake(f func()) {
	u.dgMu.Lock()
	u.spaceWake = f
	u.dgMu.Unlock()
}

func (u *udpSession) wakeSpace() {
	u.dgMu.Lock()
	f := u.spaceWake
	u.dgMu.Unlock()
	if f != nil {
		f()
	}
}

func (u *udpSession) notifyLocked() {
	close(u.changed)
	u.changed = make(chan struct{})
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

// nextCtrlSeq allocates a monotonic control counter. Every control
// datagram (ACK, STATUS, RST, PATHRESP, UDPDG) draws from this one
// counter; the type is encoded in the high seq byte at seal time.
// At the counter ceiling it kills the session and returns 0, which
// seal refuses, so no datagram is sent with a wrapped counter.
func (u *udpSession) nextCtrlSeq() uint64 {
	u.mu.Lock()
	if u.ctrlSeq+1 >= ctrlSeqCeiling {
		u.mu.Unlock()
		u.kill(errSeqExhausted)
		return 0
	}
	u.ctrlSeq++
	seq := u.ctrlSeq
	u.mu.Unlock()
	return seq
}

func (u *udpSession) setDGHandler(h func([]byte)) {
	u.dgMu.Lock()
	u.dgHandler = h
	u.dgMu.Unlock()
}

func (u *udpSession) setOnDead(f func()) {
	u.dgMu.Lock()
	u.onDead = f
	u.dgMu.Unlock()
	u.mu.Lock()
	dead := u.dead
	u.mu.Unlock()
	if dead && f != nil {
		u.deadOnce.Do(f)
	}
}

func (u *udpSession) getDGHandler() func([]byte) {
	u.dgMu.Lock()
	defer u.dgMu.Unlock()
	return u.dgHandler
}

// chargeControlDatagram charges a standalone control datagram
// (STATUS request, RST) to both token buckets like an ACK, so
// re-requests cannot ride free beside the aggregate budget and
// elicit uncharged server control in return.
func (u *udpSession) chargeControlDatagram(n int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	rate := u.paceRateLocked()
	u.tokens -= float64(n)
	if floor := ccDebtFloor(rate); u.tokens < floor {
		u.tokens = floor
	}
	u.exemptTokens -= float64(n)
	reserve := ccEssentialReserve(ccExemptBurst(rate, u.cwnd))
	if u.exemptTokens < -reserve {
		u.exemptTokens = -reserve
	}
}

func (u *udpSession) sendRST(code byte) {
	u.ctrlWriteMu.Lock()
	defer u.ctrlWriteMu.Unlock()
	dg := u.seal(udpRST, u.nextCtrlSeq(), []byte{code}, false)
	if _, err := u.conn.Write(dg); err == nil {
		u.chargeControlDatagram(len(dg))
	}
}

// sendStatusRequest asks the server to dial (when early was not
// accepted) and to (re)send STATUS. Payload is a single zero byte.
func (u *udpSession) sendStatusRequest() {
	u.ctrlWriteMu.Lock()
	dg := u.seal(udpStatus, u.nextCtrlSeq(), []byte{0}, false)
	_, err := u.conn.Write(dg)
	u.ctrlWriteMu.Unlock()
	if err == nil {
		u.chargeControlDatagram(len(dg))
		u.mu.Lock()
		u.lastSend = time.Now()
		u.mu.Unlock()
	}
}

func (u *udpSession) seal(typ byte, seq uint64, data []byte, early bool) []byte {
	if seq == 0 || len(data) > udpMaxTotal-udpHdrLen-16-2 ||
		((typ == udpData || typ == udpFIN || typ == udpMuxCtrl) &&
			len(data) > udpDataPrefix+udpMaxChunk) {
		return nil
	}
	seq = controlSeq(typ, seq)
	pt := make([]byte, 0, 2+len(data)+64)
	pt = append(pt, byte(len(data)>>8), byte(len(data)))
	pt = append(pt, data...)
	total := udpHdrLen + len(pt) + 16
	if total < udpMaxTotal {
		u.rngMu.Lock()
		pad := padLen(total, &u.rng)
		u.rngMu.Unlock()
		if pad > maxPad {
			pad = maxPad
		}
		if total+pad > udpMaxTotal {
			pad = udpMaxTotal - total
		}
		if total+pad < 64 {
			pad = 64 - total
		}
		pt = append(pt, make([]byte, pad)...)
	}
	out := make([]byte, 0, udpHdrLen+len(pt)+16)
	out = append(out, u.sid...)
	out = append(out, typ)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	out = append(out, b[:]...)
	ad := adFor(transportUDP, u.mode, 0, typ, seq, u.sid)
	if early {
		return u.ks.sealEarlyC2S(out, seq, pt, ad)
	}
	if u.ks.c2s == nil {
		return nil
	}
	return sealWithIV(u.ks.c2s, out, u.ks.c2sIV, seq, pt, ad)
}

func (u *udpSession) open(dg []byte) (typ byte, seq uint64, data []byte, early bool, err error) {
	if len(dg) < 64 || len(dg) > udpMaxTotal {
		return 0, 0, nil, false, errors.New("bad datagram size")
	}
	if !bytes.Equal(dg[:16], u.sid) {
		return 0, 0, nil, false, errors.New("sid mismatch")
	}
	typ = dg[16]
	seq = binary.BigEndian.Uint64(dg[17:25])
	body := dg[udpHdrLen:]
	try := func(aead cipher.AEAD, iv []byte) ([]byte, error) {
		pt, err := openWithIV(aead, iv, seq, body,
			adFor(transportUDP, u.mode, 1, typ, seq, u.sid))
		if err != nil {
			return nil, err
		}
		if len(pt) < 2 {
			return nil, errors.New("short pt")
		}
		dlen := int(binary.BigEndian.Uint16(pt[:2]))
		// Largest legal data: full datagram minus header, tag, dlen.
		if dlen > udpMaxTotal-udpHdrLen-16-2 {
			return nil, errors.New("dlen exceeds datagram cap")
		}
		if (typ == udpData || typ == udpFIN || typ == udpMuxCtrl) && dlen > udpDataPrefix+udpMaxChunk {
			return nil, errors.New("data dlen exceeds chunk cap")
		}
		if 2+dlen > len(pt) {
			return nil, errors.New("dlen overflow")
		}
		pad := pt[2+dlen:]
		if len(pad) > maxPad {
			return nil, errors.New("padding exceeds cap")
		}
		for _, b := range pad {
			if b != 0 {
				return nil, errors.New("nonzero padding")
			}
		}
		return pt[2 : 2+dlen], nil
	}
	if u.ks.s2c != nil {
		if data, err = try(u.ks.s2c, u.ks.s2cIV); err == nil {
			return typ, seq, data, false, nil
		}
	}
	// Early acceptance is DATA only, bounded to 16 KiB of stream
	// bytes (excluding the 24-byte prefix) and 64 datagrams.
	// The bound is only peeked here, never charged: charging
	// at open time would let a duplicate, a datagram after
	// FIN, a wrong-mode datagram or one dropped beyond the
	// reorder cap burn the budget before dedup judges it.
	// handleDatagram charges the budget at its acceptance
	// point, under the session lock.
	if typ == udpData && u.earlyAccepted &&
		time.Now().Before(u.earlyUntil) {
		if data, err = u.ks.openEarlyS2C(try); err == nil {
			streamBytes := len(data) - udpDataPrefix
			if streamBytes < 0 {
				streamBytes = 0
			}
			u.mu.Lock()
			over := u.earlyDgrams >= earlyMaxDgrams ||
				u.earlyBytes+streamBytes > earlyMaxBytes
			u.mu.Unlock()
			if over {
				return 0, 0, nil, false, errors.New("early data exceeds receiver cap")
			}
			return typ, seq, data, true, nil
		}
	}
	return 0, 0, nil, false, errors.New("datagram decrypt failed")
}

func (u *udpSession) rtoLocked() time.Duration {
	if u.srtt == 0 {
		return time.Second
	}
	rto := u.srtt + 4*u.rttvar
	if rto < 250*time.Millisecond {
		rto = 250 * time.Millisecond
	}
	if rto > 3*time.Second {
		rto = 3 * time.Second
	}
	return rto
}

func (u *udpSession) lossEventLocked() {
	if u.ackNextRemote <= u.recoverySeq {
		return
	}
	u.recoverySeq = u.nextSeq
	u.lastLossAt = time.Now()
	u.cwnd /= 2
	// Floors scale to the aged estimate while it bounds the
	// post-idle probe: fixed floors would re-expand the
	// window past the probe on a slow link after one loss.
	cwndFloor := float64(16 << 10)
	ssthreshFloor := float64(64 << 10)
	if u.agedBw > 0 && u.ccBwEstLocked() <= 0 {
		if f := u.agedBw * 0.1; f < ssthreshFloor {
			ssthreshFloor = f
		}
		if ssthreshFloor < ccMinWindow {
			ssthreshFloor = ccMinWindow
		}
		if cwndFloor > ssthreshFloor {
			cwndFloor = ssthreshFloor
		}
	}
	if u.cwnd < cwndFloor {
		u.cwnd = cwndFloor
	}
	// ssthresh at the halved cwnd traps recovery in AIMD crawl
	// (one MSS per RTT) long after the loss epoch; keep headroom
	// so slow start can re-probe toward the pre-loss window.
	u.ssthresh = u.cwnd * 1.5
	if u.ssthresh < ssthreshFloor {
		u.ssthresh = ssthreshFloor
	}
}

// Delay-based congestion control, BBR-lite/Vegas hybrid:
//
//   - minRTT is the propagation baseline: the minimum RTT over two
//     consecutive 10s windows, so one queue-inflated sample after a
//     window rotation cannot poison the baseline.
//   - bwEst is the bottleneck rate estimated from ACK delivery rate.
//     It rises instantly to a higher sample and decays toward a
//     lower one with a time constant of several srtt; samples taken
//     over a stall (loss recovery, app-limited) are discarded rather
//     than dragging the estimate down.
//   - The inflight cap must not bind below the real BDP on fast
//     links: srtt there is dominated by host delay (sender tick,
//     delayed ACK), not queueing, so a cap of bwEst*minRTT would
//     starve the pipe and freeze bwEst at the capped rate. While
//     srtt stays within the queue target of minRTT, the cap uses
//     srtt with a probing gain, so delivery rate can keep growing.
//     Once queueing is detected, the cap drops to BDP plus the
//     queue target, bounding queueing delay near the target.
//   - Queueing is judged by the trough sample, not
//     srtt: positive jitter inflates srtt by its mean
//     while the trough returns to propagation between
//     delayed samples, and a standing queue holds the
//     trough itself inflated. Judging by srtt against
//     a variance allowance drained pacing and cut the
//     window against jitter delay no drain can remove,
//     sealing throughput at a fraction of the link
//     once the jitter mean passed the allowance cap.
//   - A trough standing far above the baseline that
//     pacing drain does not move, with the delivered
//     rate collapsed against its proven peak, is a
//     lengthened route: the baseline re-bases to the
//     trough in seconds instead of deferring rotation
//     for minutes while the inflight cap, sized from
//     the stale baseline, spirals the estimate down.
//   - When the trough exceeds minRTT+25ms, cwnd is
//     cut toward BDP + 25ms of queue, at most once
//     per minRTT and never compounding a loss cut
//     inside the same srtt. Loss still halves cwnd.
//   - Slow start exits on the delay signal, not only on loss.
//   - Pacing gain falls with trough excess, probing
//     above the estimate with no queue present and
//     draining below it as the queue stands past the
//     target, so the estimate can grow on fast links
//     and the queue empties on slow ones.
const (
	ccQueueTarget  = 25 * time.Millisecond
	ccMinRTTWindow = 10 * time.Second
	// ccMinSampleWindow is the trough window for the
	// queueing shape check. It is short so a queue
	// building now lifts the trough within a few
	// hundred milliseconds instead of hiding behind
	// a pre-queue minimum for seconds, and long
	// enough that a slow link still clocks several
	// samples into it for the jitter trough to show.
	ccMinSampleWindow = 300 * time.Millisecond
	// ccMinRTTMemory bounds how long baseline
	// rotation defers to a standing queue before a
	// lengthened route re-baselines anyway. It is
	// long: a queue that outlives it ratchets the
	// baseline and stands blind, while a lengthened
	// route only paces against a stale baseline
	// until the memory passes.
	ccMinRTTMemory = 5 * time.Minute
	ccInflightGain = 1.25 // probing headroom while no queueing
	// ccWireRatio is the wire cost of a maximum-size
	// datagram per payload byte. The delivery
	// estimate counts payload bytes and the pacer
	// charges wire bytes, so a pacing gain under
	// this ratio delivers under the estimate and no
	// sample can prove more: a long path, whose
	// probe gain scales down toward unity, seals
	// far under the link. The probe gain floor sits
	// above the ratio plus ACK-window dilution; the
	// inflight cap bounds the queue it can build.
	ccWireRatio      = float64(udpMaxTotal) / float64(udpMaxChunk)
	ccProbeGainFloor = 1.15
	ccPaceProbe      = 1.25
	ccPaceDrain      = 0.9
	ccFloorBytes     = 4 << 10
	ccMinWindow      = 4 * (udpMaxChunk + udpDataPrefix)
	// ccSeedChunk is half a minimum window: the inflight plus
	// backlog a sender must still hold for an acked chunk
	// below a minimum window to count as capacity-limited
	// delivery rather than app-limited demand.
	ccSeedChunk = ccMinWindow / 2
	// ccProbeWindow bounds cwnd and ssthresh after idle aging:
	// regrowth starts from a bounded probe, not the stale window.
	ccProbeWindow = 64 << 10
	// ccSeedMaxRate caps the first delivery-rate estimate. A
	// compressed ACK burst can make the first interval look far
	// faster than the bottleneck; later samples may still double
	// the estimate per interval, so a fast link is found quickly.
	ccSeedMaxRate = 2 << 20
)

type ccTroughSample struct {
	at  time.Time
	rtt time.Duration
}

// ccMinRTTLocked is the effective propagation baseline.
func (u *udpSession) ccMinRTTLocked() time.Duration {
	return u.ccMinRTTAtLocked(time.Now())
}

// ccMinRTTAtLocked ages the baseline: the previous window's minimum
// expires one window after rotation, and a baseline with no sample
// for two windows is stale (route may have changed while idle) and
// reports 0 until a fresh sample re-seeds it, rather than pinning
// caps and cuts to a dead path's propagation delay.
func (u *udpSession) ccMinRTTAtLocked(now time.Time) time.Duration {
	if !u.minRTTAt.IsZero() {
		age := now.Sub(u.minRTTAt)
		if age > 2*ccMinRTTWindow {
			return 0
		}
		if age <= ccMinRTTWindow && u.minRTTPrev > 0 &&
			(u.minRTT == 0 || u.minRTTPrev < u.minRTT) {
			return u.minRTTPrev
		}
		return u.minRTT
	}
	if u.minRTTPrev > 0 && (u.minRTT == 0 || u.minRTTPrev < u.minRTT) {
		return u.minRTTPrev
	}
	return u.minRTT
}

// ccRecentMinLocked is the trough RTT sample over the
// recent window, or 0 with no fresh sample.
func (u *udpSession) ccRecentMinLocked(now time.Time) time.Duration {
	if u.ccMinSampleAt.IsZero() {
		return 0
	}
	age := now.Sub(u.ccMinSampleAt)
	if age > 2*ccMinSampleWindow {
		return 0
	}
	if age <= ccMinSampleWindow && u.ccMinSamplePrev > 0 &&
		(u.ccMinSample == 0 || u.ccMinSamplePrev < u.ccMinSample) {
		return u.ccMinSamplePrev
	}
	return u.ccMinSample
}

// ccTroughLocked is the fast trough when fresh,
// else the slow trough window's minimum.
func (u *udpSession) ccTroughLocked(
	now time.Time) time.Duration {
	if u.ccTroughFast > 0 &&
		now.Sub(u.ccTroughFastAt) <= 2*time.Second {
		return u.ccTroughFast
	}
	return u.ccRecentMinLocked(now)
}

// ccTroughExcessLocked is the trough sample's
// excess over the baseline, or -1 with no fresh
// trough or baseline. It is the queue estimate:
// jitter moves srtt, a standing queue moves the
// trough.
func (u *udpSession) ccTroughExcessLocked(
	now time.Time) time.Duration {
	minRTT := u.ccMinRTTAtLocked(now)
	trough := u.ccTroughLocked(now)
	if minRTT <= 0 || trough <= 0 {
		return -1
	}
	return trough - minRTT
}

// ccJitterAllowanceLocked scales the queueing
// threshold to the sample spread: on a sparse or
// jittery path the trough minimum over a short
// window sits above propagation by a slice of the
// jitter, and srtt standing far above the trough
// is that jitter's shape. Half the spread, capped,
// absorbs it without blinding detection to a
// standing queue, whose spread is its oscillation.
func (u *udpSession) ccJitterAllowanceLocked(
	now time.Time) time.Duration {
	trough := u.ccTroughLocked(now)
	if trough <= 0 || u.srtt <= trough {
		return 0
	}
	allowance := (u.srtt - trough) / 2
	if allowance > 25*time.Millisecond {
		allowance = 25 * time.Millisecond
	}
	// The allowance scales with the baseline: on a
	// short path a flat 25ms blinds the verdict to
	// a queue several times the propagation delay,
	// rotation then installs queue-inflated samples
	// as the baseline, and the queue stands behind
	// the baseline it absorbed into.
	if minRTT := u.ccMinRTTAtLocked(now); minRTT > 0 &&
		allowance > minRTT/4 {
		allowance = minRTT / 4
	}
	return allowance
}

// ccQueueingLocked reports whether the trough shows
// queueing beyond the target, as opposed to jitter
// or host delay. With no fresh trough it falls back
// to the srtt shape: excess past the target and a
// capped variance allowance.
func (u *udpSession) ccQueueingLocked() bool {
	return u.ccQueueingAtLocked(time.Now())
}

func (u *udpSession) ccQueueingAtLocked(now time.Time) bool {
	minRTT := u.ccMinRTTAtLocked(now)
	if minRTT <= 0 {
		return false
	}
	if excess := u.ccTroughExcessLocked(now); excess >= 0 {
		return excess > ccQueueTarget+
			u.ccJitterAllowanceLocked(now)
	}
	allowance := 2 * u.rttvar
	if allowance > 150*time.Millisecond {
		allowance = 150 * time.Millisecond
	}
	return u.srtt > minRTT+ccQueueTarget+allowance
}

// ccAbsorbCapLocked is the total baseline rise one
// absorption chain may take without a route
// verdict: the baseline may stand at most a band
// above the lifetime minimum, so a standing queue
// cannot ratchet it upward a step at a time, each
// step resetting the excess the next step absorbs.
// A larger rise needs the sealed probe's verdict
// that the trough stands while the window grows;
// the verdict re-bases directly and does not spend
// this budget. The budget scales with delivered
// share through the probe: a share other traffic
// holds earns a fair window floor, not baseline.
func (u *udpSession) ccAbsorbCapLocked() time.Duration {
	if u.ccRouteVerdict {
		cap := 2 * u.ccAbsorbBase
		if cap < 500*time.Millisecond {
			cap = 500 * time.Millisecond
		}
		return cap
	}
	life := u.ccLifeMinRTT
	if life <= 0 || life > u.ccAbsorbBase {
		life = u.ccAbsorbBase
	}
	cap := life + 100*time.Millisecond - u.ccAbsorbBase
	if cap < 0 {
		cap = 0
	}
	return cap
}

// ccProbeWinLocked is the sealed probe's window
// target: the cap window it armed at, grown by
// half per round trip up to the proven peak's BDP
// at the trough it armed on. The growth is what
// the verdict judges: a lengthened route serves
// the larger window at the same trough, a queue
// prices it into a rising trough.
func (u *udpSession) ccProbeWinLocked(now time.Time) float64 {
	if !u.ccSealedProbe || u.ccProbeWin0 <= 0 {
		return 0
	}
	peak := u.ccAbsorbPeak
	if peak <= 0 {
		peak = u.ccBwPeak
	}
	win := u.ccProbeWin0
	if u.srtt > 0 && !u.ccProbeSince.IsZero() {
		steps := now.Sub(u.ccProbeSince).Seconds() /
			u.srtt.Seconds()
		if steps > 6 {
			steps = 6
		}
		if steps > 0 {
			win *= math.Pow(1.5, steps)
		}
	}
	if peak > 0 && u.ccProbeTrough0 > 0 {
		if cap := peak * u.ccProbeTrough0.Seconds(); win > cap {
			win = cap
		}
	}
	return win
}

// ccProbeCeilingLocked reports whether sealed share
// probing may grow the window: the trough's rise
// over the chain baseline, priced at the proven
// peak rate, stays under a queue-bytes ceiling.
// Pricing at the peak rather than the collapsed
// estimate keeps the ceiling a bound on queue
// bytes even as the estimate spirals, and the
// floor lets a slow link probe against a cross
// queue whose delay alone dwarfs the target.
func (u *udpSession) ccProbeCeilingLocked(
	trough time.Duration) bool {
	peak := u.ccAbsorbPeak
	if peak <= 0 {
		peak = u.ccBwPeak
	}
	if peak <= 0 || u.ccAbsorbBase <= 0 {
		return false
	}
	rise := trough - u.ccAbsorbBase
	if rise < 0 {
		rise = 0
	}
	limit := float64(128 << 10)
	if peak > 200_000 && u.ccDelivered > 0 &&
		u.ccDelivered*4 < peak {
		// A share collapsed under a quarter of a
		// fast proven peak stands behind a cross
		// queue whose priced rise passes the
		// plain ceiling before the probe can arm,
		// and the estimate then spirals to the
		// floor. The deeper ceiling still bounds
		// the queue bytes the probe can stand.
		limit = 192 << 10
	}
	return rise.Seconds()*peak <= limit
}

// ccRouteSuspectLocked arms and judges the
// lengthened-route suspect on each fresh sample.
// The trough standing above the baseline is
// queue-shaped while pacing drain can move it: a
// trough falling toward the baseline re-arms the
// suspect at the lower value, so a draining queue
// never re-bases the baseline through itself. A
// trough standing still past the drain, with the
// window the stale baseline admits delivering well
// under the proven peak rate, is a route that
// lengthened (or a queue other traffic holds at
// the same shape): the baseline re-bases toward
// the trough, the window regrows to the new BDP,
// and the chain cap bounds how much baseline rise
// repeated steps may absorb before the rate must
// recover toward the chain peak. The suspect arms
// on any stable excess past the queue target once
// the rate has collapsed: the cap and drain pacing
// already bind there, so a higher arming threshold
// leaves a dead band where the estimate spirals
// against a baseline the path no longer has and
// nothing ever re-bases it. Without a collapse the
// threshold stays far above the target and the
// clock stays slow, so a queue other traffic holds
// is absorbed a step at a time instead of at once.
// When re-basing is capped or waiting out its
// interval and the rate is still collapsed, the
// sealed share probe grows the window instead,
// under a queue-bytes ceiling.
func (u *udpSession) ccRouteSuspectLocked(now time.Time) {
	minRTT := u.ccMinRTTAtLocked(now)
	// The slow trough is the stable shape: the
	// fast trough's rise toward a standing queue
	// would arm the suspect on queue the drain is
	// already judging.
	trough := u.ccRecentMinLocked(now)
	if minRTT <= 0 || trough <= 0 {
		u.ccSuspectSince = time.Time{}
		u.ccSealedProbe = false
		return
	}
	if u.ccLifeMinRTT == 0 || minRTT < u.ccLifeMinRTT {
		u.ccLifeMinRTT = minRTT
	}
	excess := trough - minRTT
	peakRef := u.ccBwPeak
	if u.ccAbsorbPeak > peakRef {
		peakRef = u.ccAbsorbPeak
	}
	// Collapse is judged on delivery as well as
	// the estimate: the decay guard holds the
	// estimate at the peak while the cap sized
	// from a stale baseline throttles delivery
	// under it, and that delivery shortfall is
	// the seal the suspect must arm on.
	collapsed := peakRef > 0 &&
		(u.ccBwEstLocked() < peakRef*17/20 ||
			(u.ccDelivered > 0 &&
				u.ccDelivered < peakRef*93/100))
	// The chain clears when the trough falls
	// below the chain baseline: the route
	// shortened past where absorption began and
	// a later lengthening starts a fresh chain.
	// Recovery of the rate, or the trough
	// oscillating down to an already absorbed
	// baseline, does not clear it, or each
	// absorbed step of a standing cross queue
	// would clear the cap that bounds the next
	// and ratchet without limit.
	if u.ccAbsorbBase > 0 && trough < u.ccAbsorbBase {
		u.ccAbsorbBase = 0
		u.ccAbsorbPeak = 0
		u.ccAbsorbSteps = 0
		u.ccSealedProbe = false
		peakRef = u.ccBwPeak
		collapsed = peakRef > 0 &&
			(u.ccBwEstLocked() < peakRef*17/20 ||
				(u.ccDelivered > 0 &&
					u.ccDelivered < peakRef*93/100))
	}
	threshold := minRTT / 3
	if threshold < 60*time.Millisecond {
		threshold = 60 * time.Millisecond
	}
	if collapsed || u.ccSuspectFast {
		threshold = ccQueueTarget +
			u.ccJitterAllowanceLocked(now)
	}
	if excess <= threshold || !u.ccQueueingAtLocked(now) {
		u.ccSuspectSince = time.Time{}
		u.ccSuspectFast = false
		u.ccSealedProbe = false
		return
	}
	if collapsed && u.ccDelivered*2 < peakRef {
		// The fast clock is for a rate sealed far
		// under the proven peak. A share that was
		// never proven higher, as with cross
		// traffic present from the start, buys
		// share on the slow clock instead of
		// absorbing the standing queue at once.
		u.ccSuspectFast = true
	}
	if collapsed && peakRef > 0 &&
		u.ccDelivered > 0 &&
		u.ccDelivered < peakRef*17/20 &&
		excess > 75*time.Millisecond &&
		u.srtt-trough <= 35*time.Millisecond {
		// Delivery well under the peak at a stable
		// deep excess with low spread is sealed by
		// the stale baseline or held by other
		// traffic; either way the probe verdict,
		// not a slow absorption clock, separates
		// them, and waiting tens of seconds lets
		// the estimate spiral to the sealed share.
		u.ccSuspectFast = true
	}
	if u.ccFairWin > 0 && collapsed &&
		excess > ccQueueTarget {
		// The queue verdict's fair window renews
		// while the excess and collapse stand.
		u.ccFairWinUntil = now.Add(30 * time.Second)
	}
	if collapsed && minRTT <= 300*time.Millisecond &&
		excess <= 100*time.Millisecond &&
		u.ccBwEstLocked() <= peakRef*21/20 &&
		u.srtt-trough <= 25*time.Millisecond {
		// Sealed share at a moderate stable
		// excess on a short baseline: the slow
		// clock leaves delivery sealed under
		// the proven peak for tens of seconds
		// while the window the stale baseline
		// admits clocks under it. Low spread
		// separates a cross queue from jitter,
		// whose trough excess is bunching, not
		// share to buy. An estimate standing
		// above the proven peak is not sealed
		// by the window it sizes: the excess
		// is then this sender's own queue, as
		// a shortened route leaves behind an
		// estimate ACK bunching inflated, and
		// absorbing it installs that queue as
		// the baseline. The chain cap bounds
		// absorption.
		u.ccSuspectFast = true
	}
	if collapsed && u.ccAbsorbBase <= 0 {
		u.ccAbsorbBase = minRTT
		u.ccAbsorbPeak = peakRef
		u.ccAbsorbSteps = 0
	}
	// A probe already growing the window is judged
	// by the trough's answer to that growth. The
	// window target grows by half a round trip at
	// a time; after a few round trips the trough
	// rise priced against the growth at the proven
	// peak separates the shapes: a lengthened
	// route's trough stands (rise near zero), a
	// queue's trough rises by about the growth
	// over the peak rate. The route verdict
	// re-bases past the absorption budget and
	// restores window and estimate to the proven
	// peak's BDP; the queue verdict ends the
	// probe, rolls the baseline back inside the
	// budget, and holds a fair window floor
	// instead of absorbing. A deadline bounds the
	// probe either way, so a sealed rate cannot
	// sit behind it for tens of seconds.
	if u.ccSealedProbe {
		win := u.ccProbeWinLocked(now)
		if win > u.cwnd {
			u.cwnd = win
			if u.cwnd > 64<<20 {
				u.cwnd = 64 << 20
			}
		}
		if u.ssthresh < u.cwnd {
			u.ssthresh = u.cwnd
		}
		if trough < u.ccProbeTrough0-
			max(25*time.Millisecond, excess/4) ||
			(!collapsed && peakRef > 0 &&
				u.ccDelivered >= peakRef*93/100) {
			// The queue drained or the rate
			// recovered under the probe: no
			// verdict is needed.
			u.ccSealedProbe = false
			u.ccSuspectSince = time.Time{}
			u.ccSuspectFast = false
			return
		}
		judgeSpan := 4 * u.srtt
		if judgeSpan < 2*time.Second {
			judgeSpan = 2 * time.Second
		}
		if judgeSpan > 8*time.Second {
			judgeSpan = 8 * time.Second
		}
		deadline := 10 * u.srtt
		if deadline < 5*time.Second {
			deadline = 5 * time.Second
		}
		if deadline > 20*time.Second {
			deadline = 20 * time.Second
		}
		elapsed := now.Sub(u.ccProbeSince)
		// Judge on actual inflight growth, not the
		// window target: pacing and the ACK clock
		// lag the target, and pricing growth that
		// has not flown yet understates the queue
		// rise it should have caused.
		grew := float64(u.inflightByt) - u.ccProbeFlight0
		if peakRef > 0 && grew > u.ccProbeWin0/4 &&
			elapsed >= judgeSpan/2 &&
			u.ccProbeJudgeAt.IsZero() {
			// The trough answers flight growth a
			// round trip later: packets just sent
			// have not queued yet, and the trough
			// still samples the smaller window.
			// Record the growth and judge the
			// trough after it has flown.
			lag := 2 * u.srtt
			if lag < time.Second {
				lag = time.Second
			}
			if lag > 4*time.Second {
				lag = 4 * time.Second
			}
			u.ccProbeGrew = grew
			u.ccProbeJudgeAt = now.Add(lag)
		}
		if peakRef > 0 && u.ccProbeGrew > 0 &&
			!u.ccProbeJudgeAt.IsZero() &&
			!now.Before(u.ccProbeJudgeAt) {
			grew = u.ccProbeGrew
			rise := trough - u.ccProbeTrough0
			priced := time.Duration(grew / peakRef *
				float64(time.Second))
			ratio := 0.0
			if priced > 0 {
				ratio = float64(rise) / float64(priced)
			}
			if ratio <= 0.35 {
				target := trough -
					15*time.Millisecond
				if target < minRTT {
					target = minRTT
				}
				u.minRTTPrev, u.minRTT, u.minRTTAt =
					target, target, now
				u.ccMinRTTFrozenSince = time.Time{}
				u.ccQueueStoodAt = time.Time{}
				u.ccSuspectSince = time.Time{}
				u.ccSuspectFast = false
				u.ccSealedProbe = false
				u.ccRouteVerdict = false
				u.ccRebaseAt = now
				u.ccAbsorbBase = target
				u.ccAbsorbPeak = peakRef
				u.ccAbsorbSteps = 0
				u.ccFairWin = 0
				u.ccFairWinUntil = time.Time{}
				u.lastDelayAt = time.Time{}
				if u.bwEst < peakRef*17/20 {
					u.bwEst = peakRef * 17 / 20
				}
				u.ccRecoverPeak = peakRef
				u.ccRecoverUntil =
					now.Add(30 * time.Second)
				if bdp := peakRef *
					target.Seconds(); u.cwnd < bdp {
					u.cwnd = bdp
					if u.cwnd > 64<<20 {
						u.cwnd = 64 << 20
					}
				}
				if u.ssthresh < u.cwnd {
					u.ssthresh = u.cwnd
				}
				return
			}
			if ratio >= 0.6 || elapsed >= deadline {
				u.ccSealedProbe = false
				u.ccSuspectSince = time.Time{}
				u.ccSuspectFast = false
				u.ccProbeBlockUntil =
					now.Add(30 * time.Second)
				life := u.ccLifeMinRTT
				if life <= 0 {
					life = u.ccAbsorbBase
				}
				if life > 0 &&
					minRTT > life+100*time.Millisecond {
					rolled := life +
						100*time.Millisecond
					u.minRTTPrev, u.minRTT,
						u.minRTTAt =
						rolled, rolled, now
					u.ccAbsorbBase = rolled
					u.ccAbsorbPeak = peakRef
					u.ccAbsorbSteps = 0
				}
				if life > 0 {
					u.ccFairWin = peakRef *
						(life + ccQueueTarget).
							Seconds() * 3 / 4
					u.ccFairWinUntil =
						now.Add(60 * time.Second)
				}
				if u.ccDelivered > 0 &&
					u.bwEst > u.ccDelivered*23/20 {
					u.bwEst = u.ccDelivered
				}
				if u.ccFairWin > 0 &&
					u.cwnd > u.ccFairWin*5/4 {
					u.cwnd = u.ccFairWin * 5 / 4
					u.ssthresh = u.cwnd
				}
				return
			}
		}
		if elapsed >= deadline {
			// The window could not grow enough
			// to judge (a cwnd or rwnd bound
			// outside the probe): end the probe
			// and let the suspect re-arm on its
			// span instead of holding it open.
			u.ccSealedProbe = false
			u.ccSuspectSince = now
			u.ccSuspectTrough = trough
			u.ccSuspectBase = minRTT
			u.ccProbeBlockUntil =
				now.Add(10 * time.Second)
		}
		return
	}
	if u.ccSuspectSince.IsZero() ||
		u.ccSuspectBase != minRTT ||
		trough < u.ccSuspectTrough-
			max(25*time.Millisecond, excess/4) ||
		trough > u.ccSuspectTrough+
			max(25*time.Millisecond, excess/8) {
		// A trough still rising is a queue still
		// building, as after a link-rate collapse:
		// re-arm at the higher value instead of
		// re-basing through the depression queue
		// once the span passes. A lengthened
		// route's trough stands still.
		u.ccSuspectSince = now
		u.ccSuspectTrough = trough
		u.ccSuspectBase = minRTT
		return
	}
	span := 30 * time.Second
	interval := 60 * time.Second
	if u.ccSuspectFast {
		span = 4 * u.srtt
		if span < time.Second {
			span = time.Second
		}
		if span > 4*time.Second {
			span = 4 * time.Second
		}
		if excess > time.Second {
			// A trough seconds above the baseline
			// is not a queue drain pacing is about
			// to move, and waiting out the full
			// span lets the estimate spiral before
			// the probe can arm.
			span = time.Second
		}
		interval = 10 * time.Second
	}
	if now.Sub(u.ccSuspectSince) < span {
		return
	}
	// Re-base toward the trough less a small
	// slice, capped by the chain total. The trough
	// carries the standing queue slice the cap
	// admits on top of the baseline, so absorbing
	// it whole stands that slice again above the
	// new baseline and the next cycle ratchets
	// from there. Leaving the whole queue target
	// out instead leaves that excess standing
	// permanently: pacing gain at the target is
	// under unity at a long baseline, delivery
	// seals at the collapsed estimate, and the
	// recovery gate above it never arms. A small
	// slice keeps gain above unity while the
	// excess drains. The previous
	// window minimum goes with it: keeping it
	// would hold the stale baseline in effect for
	// another window through the two-window
	// minimum.
	if u.ccAbsorbBase <= 0 {
		u.ccAbsorbBase = minRTT
		u.ccAbsorbPeak = peakRef
		u.ccAbsorbSteps = 0
	}
	target := trough - 15*time.Millisecond
	if capBase := u.ccAbsorbBase +
		u.ccAbsorbCapLocked(); target > capBase {
		target = capBase
	}
	intervalOK := u.ccRebaseAt.IsZero() ||
		now.Sub(u.ccRebaseAt) >= interval
	// An estimate well above delivery is inflated
	// by a burst, and the standing trough is then
	// likely this sender's own queue: absorbing it
	// installs the queue as the baseline, and
	// probing grows it. A sealed share's estimate
	// tracks its delivery, since both are
	// proportional to the collapsed rate. Deep
	// excess probes regardless: there the estimate
	// stands above delivery because the window
	// the stale baseline admits is the seal. A
	// spread between srtt and the trough past the
	// queue target and a small oscillation is
	// jitter, not a standing queue or a lengthened
	// route, and absorbing its trough installs
	// jitter delay as the baseline. Delivery near
	// the proven peak with a modest excess is a
	// share already bought, not a seal, and
	// absorbing further only stands more queue.
	// Delivery under three fifths of the peak
	// with an excess modest against the baseline
	// cannot be the cap sealing either: the cap
	// window clocked by the trough would still
	// serve most of the peak, so the shortfall is
	// share other traffic holds, and a first
	// absorption step or probe there buys share
	// only by standing more queue.
	inflated := u.ccDelivered > 0 &&
		u.ccBwEstLocked() > u.ccDelivered*23/20
	shareHeld := u.ccAbsorbSteps == 0 &&
		u.ccAbsorbPeak > 0 &&
		u.ccDelivered*5 < u.ccAbsorbPeak*3 &&
		excess <= 150*time.Millisecond &&
		excess*5 < minRTT
	// Delivery under a quarter of the peak with a
	// deep but bounded excess is a share other
	// traffic holds, at any step of the chain:
	// absorbing it installs the cross queue as
	// the baseline and the queue stands at the
	// absorbed allowance. A lengthening that deep
	// delivers more of the peak through the stale
	// window, and one deeper still passes the
	// excess bound.
	deepShare := u.ccAbsorbPeak > 0 &&
		u.ccDelivered*4 < u.ccAbsorbPeak &&
		excess > 350*time.Millisecond &&
		excess <= 500*time.Millisecond
	// Arm the sealed probe when absorption cannot
	// restore the rate: the trough stands past the
	// absorption budget, or a share gate blocks
	// the re-base. The probe grows the window and
	// its verdict, not the excess shape, decides
	// between re-basing and a fair window hold.
	// Arming restores the estimate toward the
	// proven peak and the window to the cap the
	// stale baseline admits, so AIMD regrowth from
	// a cut ssthresh does not seal the probe.
	budgetCapped := trough-15*time.Millisecond >
		u.ccAbsorbBase+u.ccAbsorbCapLocked()+
			10*time.Millisecond
	armProbe := func() {
		u.ccSealedProbe = true
		u.ccProbeSince = now
		u.ccProbeTrough0 = trough
		win0 := u.ccBwEstLocked() *
			(minRTT + ccQueueTarget).Seconds()
		if win0 <= 0 && peakRef > 0 {
			win0 = peakRef *
				(minRTT + ccQueueTarget).Seconds() / 2
		}
		u.ccProbeWin0 = win0
		u.ccProbeFlight0 = float64(u.inflightByt)
		u.ccProbeGrew = 0
		u.ccProbeJudgeAt = time.Time{}
		u.ccSuspectTrough = trough
		u.ccSuspectBase = minRTT
		if peakRef > 0 && u.bwEst < peakRef*3/4 {
			u.bwEst = peakRef * 3 / 4
		}
		if win0 > u.cwnd {
			u.cwnd = win0
			if u.cwnd > 64<<20 {
				u.cwnd = 64 << 20
			}
		}
		if u.ssthresh < u.cwnd {
			u.ssthresh = u.cwnd
		}
	}
	if collapsed && peakRef > 0 &&
		u.srtt-trough <= 35*time.Millisecond &&
		!now.Before(u.ccProbeBlockUntil) &&
		(budgetCapped || shareHeld || deepShare) {
		armProbe()
		return
	}
	if target > minRTT+10*time.Millisecond && intervalOK &&
		!budgetCapped &&
		(!inflated ||
			(excess > 75*time.Millisecond &&
				excess <= 150*time.Millisecond)) &&
		u.srtt-trough <= 35*time.Millisecond &&
		!(u.ccAbsorbPeak > 0 &&
			u.ccDelivered*25 >= u.ccAbsorbPeak*23 &&
			excess <= 300*time.Millisecond) &&
		!(u.ccAbsorbPeak > 0 &&
			u.ccDelivered*4 < u.ccAbsorbPeak &&
			excess < 100*time.Millisecond) &&
		!shareHeld && !deepShare {
		// Delivery collapsed past a quarter of the
		// peak with only a modest excess standing
		// is a depression queue draining at the
		// new link rate, not a lengthened route or
		// a deep cross queue: absorbing it installs
		// the queue as the baseline and it stands
		// at the absorbed allowance instead of
		// draining to the target.
		u.minRTTPrev, u.minRTT, u.minRTTAt = target, target, now
		u.ccMinRTTFrozenSince = time.Time{}
		u.ccQueueStoodAt = time.Time{}
		u.ccSuspectSince = time.Time{}
		u.ccSuspectFast = false
		u.ccSealedProbe = false
		u.ccRebaseAt = now
		u.ccAbsorbSteps++
		u.lastDelayAt = time.Time{}
		if bw := u.ccBwEstLocked(); bw > 0 {
			if peakRef > bw*2 {
				// The estimate spiralled far under
				// the proven peak while the suspect
				// span elapsed. Restore it to half
				// the peak at the re-base: pacing
				// and the cap are proportional to
				// it, and regrowing from the sealed
				// rate at a probe gain a round trip
				// takes tens of seconds at a long
				// delay. Half the peak is a rate the
				// path recently proved, and delivery
				// samples decay it again if the path
				// no longer serves it.
				u.bwEst = peakRef / 2
				bw = peakRef / 2
				u.ccRecoverPeak = peakRef
				u.ccRecoverUntil = now.Add(30 * time.Second)
			}
			// Regrow the window to the new BDP at
			// once: cwnd was cut toward the stale
			// baseline's BDP, and AIMD regrowth
			// from there takes many round trips
			// at the longer delay. The peak is
			// retained, not reset to the standing
			// estimate: the chain cap and the
			// probe ceiling are what bound an
			// absorbed queue now, and resetting
			// the peak would blind the collapse
			// test the share probe arms on.
			if bdp := bw * target.Seconds(); u.cwnd < bdp {
				u.cwnd = bdp
				if u.cwnd > 64<<20 {
					u.cwnd = 64 << 20
				}
			}
			if u.ssthresh < u.cwnd {
				u.ssthresh = u.cwnd
			}
		}
		return
	}
	// Re-basing cannot restore the rate now: the
	// budget is spent, the interval has not
	// elapsed, or a gate blocks it. Probe the
	// window instead and let its verdict decide.
	if collapsed && peakRef > 0 &&
		u.srtt-trough <= 35*time.Millisecond &&
		!now.Before(u.ccProbeBlockUntil) {
		armProbe()
	}
}

// ccDrainProbeLocked arms and judges the repeating
// drain that separates a standing queue the sender
// holds from a lengthened route. After a shortening,
// the baseline tracks the trough down only as far
// as the queue drains, and the cap sized from that
// baseline admits the queue again: baseline and
// queue stand in a cycle pacing drain alone does
// not break, since the gain interpolation reaches
// unity at the excess the cycle stands at. The
// signature is delivery near the proven peak with
// a trough excess standing and a baseline far
// above the lifetime minimum, or fallen far from
// its peak. A bounded drain span cuts pacing and
// the cap toward the lower baseline; a trough that
// falls with it is queue, the baseline re-bases
// down to the trough, and the probe repeats until
// the excess clears. A trough that does not move
// is route delay, and the probe suppresses itself
// instead of taxing a lengthened path repeatedly.
func (u *udpSession) ccDrainProbeLocked(now time.Time) {
	minRTT := u.ccMinRTTAtLocked(now)
	if minRTT > 0 {
		if u.ccLifeMinRTT == 0 || minRTT < u.ccLifeMinRTT {
			u.ccLifeMinRTT = minRTT
		}
		if minRTT > u.ccBasePeak {
			u.ccBasePeak = minRTT
		}
	}
	trough := u.ccTroughLocked(now)
	if !u.ccDrainUntil.IsZero() && !now.Before(u.ccDrainUntil) {
		moved := trough > 0 &&
			trough <= u.ccDrainTrough-25*time.Millisecond
		u.ccDrainUntil = time.Time{}
		u.ccDrainTrough = 0
		u.ccDrainCapTime = 0
		if moved {
			target := trough - 15*time.Millisecond
			if target < 10*time.Millisecond {
				target = 10 * time.Millisecond
			}
			if minRTT <= 0 || target < minRTT {
				u.minRTTPrev, u.minRTT, u.minRTTAt =
					target, target, now
				u.ccMinRTTFrozenSince = time.Time{}
				u.ccQueueStoodAt = time.Time{}
				if target < u.ccLifeMinRTT ||
					u.ccLifeMinRTT == 0 {
					u.ccLifeMinRTT = target
				}
			}
			u.ccDrainNextAt = now.Add(u.srtt)
		} else {
			u.ccDrainSuppress = now.Add(20 * time.Second)
		}
		return
	}
	if minRTT <= 0 || trough <= 0 || u.bwEst <= 0 ||
		!u.ccDrainUntil.IsZero() ||
		now.Before(u.ccDrainSuppress) ||
		now.Before(u.ccDrainNextAt) {
		return
	}
	excess := trough - minRTT
	peak := u.ccBwPeak
	if peak < u.bwEst {
		peak = u.bwEst
	}
	fellFromPeak := u.ccBasePeak > minRTT+75*time.Millisecond
	if excess <= 50*time.Millisecond ||
		!fellFromPeak ||
		u.ccDelivered < peak*4/5 ||
		u.inflightByt+u.backlogByt < ccMinWindow {
		return
	}
	span := 2 * u.srtt
	if span < time.Second {
		span = time.Second
	}
	if span > 5*time.Second {
		span = 5 * time.Second
	}
	u.ccDrainUntil = now.Add(span)
	u.ccDrainTrough = trough
	capBase := minRTT - 125*time.Millisecond
	if u.ccLifeMinRTT > 0 && capBase < u.ccLifeMinRTT {
		capBase = u.ccLifeMinRTT
	}
	if capBase < 25*time.Millisecond {
		capBase = 25 * time.Millisecond
	}
	u.ccDrainCapTime = capBase + ccQueueTarget
}

// ccBwEstLocked is the rate estimate clamped to the configured
// ceiling: ACK compression or a manipulated ACK stream must not
// push pacing/backlog math past the ceiling the user configured.
func (u *udpSession) ccBwEstLocked() float64 {
	bw := u.bwEst
	if u.ceiling > 0 && bw > u.ceiling {
		bw = u.ceiling
	}
	if bw < 0 || math.IsNaN(bw) || math.IsInf(bw, 0) {
		return 0
	}
	return bw
}

// rateSRTT floors an RTT used for implied-rate math. A
// millisecond-scale sample otherwise implies a cwnd/RTT rate
// orders of magnitude above the path, and every bound scaled
// from it inherits the inflation.
const rateSRTTFloor = 10 * time.Millisecond

func rateSRTT(rtt time.Duration) time.Duration {
	if rtt < rateSRTTFloor {
		return rateSRTTFloor
	}
	return rtt
}

// clearAgedLocked ends an idle-aging episode.
func (u *udpSession) clearAgedLocked() {
	u.agedBw = 0
	u.agedBase = 0
	u.agedSince = time.Time{}
	u.agedAcked = 0
	u.agedAckedAt = time.Time{}
	u.agedLiftAt = time.Time{}
	u.agedEpisode = false
}

// resetRateIntervalLocked starts a fresh seed interval
// anchored at a chunk acked at now: the anchor bytes are
// proven volume but were delivered over an unknown prior
// interval, so they are not counted in the rate.
func (u *udpSession) resetRateIntervalLocked(now time.Time, ackedBytes int) {
	u.rateBytes = 0
	u.rateSince = now
	u.rateLastAt = now
	u.rateChunks = nil
	u.rateStartBytes = ackedBytes
	u.ratePausedAt = time.Time{}
	u.rateKarnBound = time.Time{}
}

// agedDiscountLocked discounts a pre-idle rate by idle length:
// halved per idle window past the first, capped at the probe
// rate and the configured ceiling.
func (u *udpSession) agedDiscountLocked(base float64, idle time.Duration) float64 {
	if base <= 0 {
		return 0
	}
	halvings := float64(idle-ccMinRTTWindow) / float64(ccMinRTTWindow)
	if halvings < 0 {
		halvings = 0
	}
	if halvings > 10 {
		halvings = 10
	}
	aged := base / math.Pow(2, halvings)
	if cap := float64(ccProbeWindow) / 0.1; aged > cap {
		aged = cap
	}
	if u.ceiling > 0 && aged > u.ceiling {
		aged = u.ceiling
	}
	return aged
}

// agedProbeLocked is the probe window for an aged rate: 100ms
// of it, bounded to [ccMinWindow, ccProbeWindow].
func agedProbeLocked(aged float64) float64 {
	probe := float64(ccProbeWindow)
	if aged > 0 {
		probe = aged * 0.1
		if probe < ccMinWindow {
			probe = ccMinWindow
		}
		if probe > ccProbeWindow {
			probe = ccProbeWindow
		}
	}
	return probe
}

// ageCCLocked drops congestion state proven stale by a long gap
// with no RTT sample: route and bottleneck may both have changed
// while idle, and pacing/caps from the old estimate would dump a
// stale-rate burst into the new path before the first ACK corrects
// it. The probe that replaces it scales to the aged estimate:
// the pre-idle rate (delivery estimate, or cwnd/srtt in AIMD
// mode) discounted by idle length and capped at the probe rate,
// never a fixed window paced at a fixed rate that a slow link
// would take seconds to drain. cwnd and ssthresh restart at
// 100ms of the aged rate, pacing follows it until the estimate
// re-seeds from fresh delivery, and the RTT baseline (srtt,
// rttvar, minRTT) is cleared so no stale propagation delay
// steers pacing, queueing detection, or the RTO. Further idle
// windows before fresh delivery re-seeds the estimate keep
// discounting the retained pre-idle rate by the total idle
// span instead of re-deriving it from cleared state, so the
// bound neither freezes at the first discount nor jumps.
// Reports whether aging happened, so a fresh sample in the
// same call can re-seed srtt from itself instead of blending
// with the stale value.
func (u *udpSession) ageCCLocked(now time.Time) bool {
	if u.lastRTTAt.IsZero() || now.Sub(u.lastRTTAt) <= ccMinRTTWindow {
		return false
	}
	if u.agedEpisode && u.ccBwEstLocked() <= 0 {
		// Aging already applied for this idle episode and no
		// fresh delivery has re-seeded the estimate since.
		// Re-deriving the rate from the cleared estimate
		// would drop the aged bound, and deriving it from
		// cwnd over a lone RTT sample would inflate it.
		// Instead the retained pre-idle rate is discounted
		// by the total idle span: the bound only shrinks
		// as the path stays unobserved, and the probe
		// window shrinks with it.
		if u.agedBase > 0 && !u.agedSince.IsZero() {
			if aged := u.agedDiscountLocked(u.agedBase,
				now.Sub(u.agedSince)); aged < u.agedBw {
				u.agedBw = aged
			}
			probe := agedProbeLocked(u.agedBw)
			if u.cwnd > probe {
				u.cwnd = probe
			}
			if u.ssthresh > probe {
				u.ssthresh = probe
			}
		}
		// Proven-delivery accumulation since the episode
		// began survives the discount step: slow delivery
		// proving itself over more than one idle window
		// must still seed or lift, from its own bounded
		// interval, instead of restarting on every step.
		// The discount step is not a lift, so it must not
		// stamp the lift-spacing clock: a proven chunk
		// arriving in the same call that discounts, and
		// every such chunk one idle window apart, would
		// otherwise always fail the spacing check against
		// the discount stamp and the bound could never
		// lift. Spacing runs from the last proven lift.
		u.srtt = 0
		u.rttvar = 0
		u.minRTT = 0
		u.minRTTPrev = 0
		u.minRTTAt = time.Time{}
		u.ccSuspectSince = time.Time{}
		u.ccSuspectFast = false
		u.ccSealedProbe = false
		u.ccAbsorbBase, u.ccAbsorbPeak = 0, 0
		u.ccAbsorbSteps = 0
		u.ccBwPeak, u.ccBwPeakAt = 0, time.Time{}
		u.lastRTTAt = now
		if rate := u.paceRateLocked(); rate > 0 {
			if burst := paceBurst(rate); u.tokens > burst {
				u.tokens = burst
			}
			if burst := ccExemptBurst(rate, u.cwnd); u.exemptTokens > burst {
				u.exemptTokens = burst
			}
			if burst := ccDroppableBurst(rate); u.droppableTokens > burst {
				u.droppableTokens = burst
			}
		}
		return true
	}
	idle := now.Sub(u.lastRTTAt)
	base := u.ccBwEstLocked()
	if base <= 0 && u.srtt > 0 && u.cwnd > 0 {
		base = u.cwnd / rateSRTT(u.srtt).Seconds()
	}
	aged := u.agedDiscountLocked(base, idle)
	u.agedBw = aged
	u.agedBase = base
	u.agedSince = u.lastRTTAt
	u.agedAcked = 0
	u.agedAckedAt = time.Time{}
	// Aging is not a lift: leave the lift-spacing clock
	// clear so the first proven window can lift at once,
	// including one arriving in the call that ages.
	u.agedLiftAt = time.Time{}
	u.agedEpisode = true
	u.bwEst = 0
	u.bwEstAt = time.Time{}
	u.rateBytes = 0
	u.rateSince = time.Time{}
	u.rateLastAt = time.Time{}
	u.rateChunks = nil
	u.rateStartBytes = 0
	u.ratePausedAt = time.Time{}
	u.rateKarnBound = time.Time{}
	probe := agedProbeLocked(aged)
	if u.cwnd > probe {
		u.cwnd = probe
	}
	u.ssthresh = probe
	u.srtt = 0
	u.rttvar = 0
	u.minRTT = 0
	u.minRTTPrev = 0
	u.minRTTAt = time.Time{}
	u.ccSuspectSince = time.Time{}
	u.ccSuspectFast = false
	u.ccSealedProbe = false
	u.ccAbsorbBase, u.ccAbsorbPeak = 0, 0
	u.ccAbsorbSteps = 0
	u.ccBwPeak, u.ccBwPeakAt = 0, time.Time{}
	u.lastRTTAt = now
	// Token balances accumulated at the stale rate are part of
	// the burst: clamp them to the probe's burst sizes.
	if rate := u.paceRateLocked(); rate > 0 {
		if burst := paceBurst(rate); u.tokens > burst {
			u.tokens = burst
		}
		if burst := ccExemptBurst(rate, u.cwnd); u.exemptTokens > burst {
			u.exemptTokens = burst
		}
		if burst := ccDroppableBurst(rate); u.droppableTokens > burst {
			u.droppableTokens = burst
		}
	}
	return true
}

// ccSeedCapLocked bounds the first delivery-rate estimate:
// sustained delivery cannot exceed roughly the window clocked
// by the RTT, so a compressed first ACK burst must not seed
// above twice the window (cwnd, floored at a minimum window)
// over the effective RTT (the larger of srtt and the sample,
// floored at 10ms), nor above an absolute seed cap when the
// RTT is tiny, nor above twice the aged bound before
// delivery proves it. The doubling bound on later samples
// then lets a genuinely fast link raise the estimate within
// a few intervals.
func (u *udpSession) ccSeedCapLocked(rtt time.Duration, now time.Time) float64 {
	effRTT := u.srtt
	if rtt > effRTT {
		effRTT = rtt
	}
	if effRTT <= 0 {
		effRTT = u.ccMinRTTAtLocked(now)
	}
	if effRTT <= 0 {
		effRTT = 100 * time.Millisecond
	}
	window := u.cwnd
	if window < ccMinWindow {
		window = ccMinWindow
	}
	seedCap := 2 * window / rateSRTT(effRTT).Seconds()
	if seedCap > ccSeedMaxRate {
		seedCap = ccSeedMaxRate
	}
	if u.agedBw > 0 && seedCap > 2*u.agedBw {
		seedCap = 2 * u.agedBw
	}
	return seedCap
}

// ccSampleLocked folds one RTT sample (0 when none, e.g. Karn) and
// the bytes acked since the last call into the delay-based state.
// Called with u.mu held.
func (u *udpSession) ccSampleLocked(rtt time.Duration, ackedBytes int, now time.Time) {
	// Aging and lastRTTAt run in both modes: AIMD cwnd is
	// equally stale after idle, and without lastRTTAt the
	// send loop's aging never fires in AIMD mode.
	aged := u.ageCCLocked(now)
	// An acked chunk below a minimum window with little
	// inflight or backlogged behind it is app-limited: it
	// measures demand, not capacity, so it cannot by itself
	// prove delivery for seeding or lifting an aged bound,
	// whatever its exact size. Chunks from a backlogged
	// sender are ACK clocking on a slow link and do
	// accumulate, and a full minimum window acked at once is
	// proven volume on its own.
	appLimited := ackedBytes > 0 && ackedBytes < ccMinWindow &&
		u.inflightByt+u.backlogByt < ccSeedChunk
	if rtt > 0 {
		// While an aged bound stands, only proven delivery
		// refreshes the idle clock. Unproven trickle with a
		// valid RTT sample otherwise restarts the clock on
		// every chunk and freezes the discount at its first
		// step, however long the path stays unproven.
		// Proven delivery is a minimum window of counted
		// bytes completed by a chunk that is not
		// app-limited: an app-limited completing chunk,
		// however small the shortfall behind it, measures
		// demand and proves nothing on its own.
		proven := ackedBytes == 0 || !u.agedEpisode ||
			u.ccBwEstLocked() > 0 ||
			(!appLimited && u.agedAcked+ackedBytes >= ccMinWindow)
		if proven {
			u.lastRTTAt = now
		}
		if aged {
			u.srtt = rtt
			u.rttvar = rtt / 2
		}
	}
	if !udpCCDelay() {
		// AIMD has no delivery estimate to re-seed, so fresh
		// delivery lifts the aged probe bound gradually:
		// acked bytes accumulate across ACKs (a normal ACK
		// clocks less than a minimum window), and each
		// minimum window proven, at most once per RTT,
		// doubles the bound. Dropping the bound on the
		// first minimum window would let one coalesced ACK
		// jump pacing from the aged rate to cwnd over a
		// tiny RTT sample; doubling keeps pacing within
		// twice the proven bound until it reaches the
		// implied cwnd/RTT rate, where it lifts entirely.
		// Only proven delivery lifts: at least a minimum
		// window acked with valid RTT samples, completed by
		// a sample that is not app-limited. App-limited
		// bytes accumulate toward the window but an
		// app-limited completing chunk never lifts.
		// Karn-ambiguous chunks do not accumulate toward
		// the lift, and partial or app-limited chunks
		// neither lift early nor restart the idle discount
		// from the current bound, which would freeze it
		// instead of letting it keep discounting from the
		// original base. Lift spacing runs from the last
		// proven lift, never from a discount step, so
		// proven windows spaced one idle window apart lift
		// every time instead of always arriving in the
		// call that restamps the spacing clock.
		if u.agedEpisode && ackedBytes > 0 {
			if rtt > 0 {
				if u.agedAcked == 0 {
					u.agedAckedAt = now
				}
				u.agedAcked += ackedBytes
				if u.agedAcked > 2*ccMinWindow {
					u.agedAcked = 2 * ccMinWindow
				}
			}
			spacing := rateSRTT(u.srtt)
			if rtt > 0 && !appLimited &&
				u.agedAcked >= ccMinWindow &&
				(u.agedLiftAt.IsZero() ||
					now.Sub(u.agedLiftAt) >= spacing) {
				// Accumulation that arrived far below
				// the aged bound measures demand
				// spacing, not capacity, however much
				// is still held behind it: retain the
				// bound instead of doubling it, matching
				// the delay-mode seed rule for the same
				// pattern. Retention is decided by the
				// measured rate against the bound alone,
				// so the outcome does not cliff at any
				// held-bytes threshold. The discount
				// keeps deepening from the original
				// idle start until the measured rate is
				// near the discounted bound. The
				// accumulation restarts so the next
				// proven window is measured from its
				// own span instead of the retained
				// demand span.
				if u.agedBw > 0 &&
					!u.agedAckedAt.IsZero() &&
					now.After(u.agedAckedAt) &&
					float64(u.agedAcked)/
						now.Sub(u.agedAckedAt).Seconds() <
						u.agedBw/2 {
					u.agedAcked = 0
					u.agedAckedAt = time.Time{}
					u.agedLiftAt = now
					if !u.agedSince.IsZero() {
						u.lastRTTAt = u.agedSince
					}
					return
				}
				u.agedAcked = 0
				u.agedAckedAt = time.Time{}
				u.agedLiftAt = now
				if u.agedBw <= 0 {
					u.clearAgedLocked()
				} else {
					u.agedBw *= 2
					if probe := agedProbeLocked(u.agedBw); u.ssthresh < probe {
						u.ssthresh = probe
					}
					effRTT := u.srtt
					if effRTT <= 0 {
						effRTT = 100 * time.Millisecond
					}
					implied := u.cwnd / rateSRTT(effRTT).Seconds()
					if u.agedBw >= implied ||
						(u.ceiling > 0 && u.agedBw >= u.ceiling) {
						u.clearAgedLocked()
					} else {
						// Proven delivery restarts the
						// discount from the lifted bound.
						u.agedBase = u.agedBw
						u.agedSince = now
					}
				}
			}
		}
		return
	}
	if rtt > 0 {
		// Trough sample over the recent window.
		switch {
		case u.ccMinSampleAt.IsZero() ||
			now.Sub(u.ccMinSampleAt) > 2*ccMinSampleWindow:
			u.ccMinSamplePrev, u.ccMinSample = 0, rtt
			u.ccMinSampleAt = now
		case now.Sub(u.ccMinSampleAt) > ccMinSampleWindow:
			u.ccMinSamplePrev, u.ccMinSample = u.ccMinSample, rtt
			u.ccMinSampleAt = now
		case rtt < u.ccMinSample:
			u.ccMinSample = rtt
		}
		// Fast trough: minimum over a short recent
		// span scaled to srtt, at least the last
		// eight samples so a sparse path's jitter
		// trough still shows.
		u.ccTroughRing[u.ccTroughHead] =
			ccTroughSample{at: now, rtt: rtt}
		u.ccTroughHead =
			(u.ccTroughHead + 1) % len(u.ccTroughRing)
		if u.ccTroughCount < len(u.ccTroughRing) {
			u.ccTroughCount++
		}
		span := u.srtt / 8
		if span < 30*time.Millisecond {
			span = 30 * time.Millisecond
		}
		if span > 75*time.Millisecond {
			span = 75 * time.Millisecond
		}
		u.ccTroughFast = rtt
		for i := 0; i < u.ccTroughCount; i++ {
			idx := (u.ccTroughHead - 1 - i +
				len(u.ccTroughRing)) %
				len(u.ccTroughRing)
			sample := u.ccTroughRing[idx]
			if i >= 8 && now.Sub(sample.at) > span {
				break
			}
			if sample.rtt < u.ccTroughFast {
				u.ccTroughFast = sample.rtt
			}
		}
		u.ccTroughFastAt = now
		if u.ccQueueingAtLocked(now) {
			u.ccQueueStoodAt = now
		}
		if u.minRTTAt.IsZero() || now.Sub(u.minRTTAt) > 2*ccMinRTTWindow {
			// First sample, or the baseline went stale over an
			// idle gap: re-seed from this sample alone.
			u.minRTTPrev, u.minRTT, u.minRTTAt = 0, rtt, now
			u.ccMinRTTFrozenSince = time.Time{}
		} else if now.Sub(u.minRTTAt) > ccMinRTTWindow {
			// Rotate windows; the previous minimum stays in
			// effect while the new window collects samples.
			// Rotation defers while a queue stands in the
			// trough: rotating then installs queue-inflated
			// samples as the baseline, queueing detection
			// goes blind, and the queue stands for good.
			// The deferral is bounded, so a lengthened
			// route re-baselines once the memory passes.
			standing := !u.ccQueueStoodAt.IsZero() &&
				now.Sub(u.ccQueueStoodAt) <= ccMinRTTWindow
			if standing && (u.ccMinRTTFrozenSince.IsZero() ||
				now.Sub(u.ccMinRTTFrozenSince) <= ccMinRTTMemory) {
				if u.ccMinRTTFrozenSince.IsZero() {
					u.ccMinRTTFrozenSince = now
				}
				u.minRTTAt = now
				if rtt < u.minRTT {
					u.minRTT = rtt
				}
			} else {
				u.minRTTPrev, u.minRTT, u.minRTTAt = u.minRTT, rtt, now
				u.ccMinRTTFrozenSince = time.Time{}
			}
		} else if rtt < u.minRTT {
			u.minRTT = rtt
		}
		u.ccRouteSuspectLocked(now)
		u.ccDrainProbeLocked(now)
	}
	// Delivery-rate estimate over intervals of at least 5ms so ACK
	// compression on fast links does not produce wild spikes.
	if ackedBytes > 0 {
		// Track the ACK clock gap: batched or
		// deferred ACKs arrive in bursts spaced by
		// the grid, and the cap and pacing burst
		// size from it. A gap only counts beside a
		// chunk large enough to be a batch, so a
		// sparse trickle does not install its
		// spacing as a grid.
		if !u.ccAckChunkAt.IsZero() &&
			ackedBytes >= 8192 {
			gap := now.Sub(u.ccAckChunkAt)
			if gap > 2*time.Millisecond &&
				gap < 2*time.Second {
				if gap > u.ccAckGap {
					u.ccAckGap += (gap - u.ccAckGap) / 2
				} else {
					u.ccAckGap += (gap - u.ccAckGap) / 8
				}
				u.ccAckGapSeenAt = now
			}
		}
		u.ccAckChunkAt = now
		// Only proven delivery may seed the first estimate,
		// at startup and while an aged bound stands alike:
		// at least a minimum window of counted bytes acked
		// with valid RTT samples, completed by a chunk
		// that is not app-limited. App-limited bytes count
		// toward the accumulation, matching agedAcked, so
		// mixed app-limited and backlogged delivery seeds
		// once a backlogged chunk completes it; an
		// app-limited completing chunk never seeds or
		// clears an aged bound on its own. Karn-ambiguous
		// chunks neither count bytes nor stretch the
		// interval. Once an estimate exists, SACK/Karn
		// delivery still updates it; the guards in the
		// sample switch below keep app-limited and
		// stall-spanning samples from decaying it.
		agedSeed := u.agedEpisode && u.bwEst == 0
		if u.agedEpisode && rtt > 0 {
			if u.agedAcked == 0 {
				u.agedAckedAt = now
			}
			u.agedAcked += ackedBytes
			if u.agedAcked > 2*ccMinWindow {
				u.agedAcked = 2 * ccMinWindow
			}
		}
		seeding := u.bwEst == 0
		provenSeed := rtt > 0 && !appLimited &&
			(!agedSeed || u.agedAcked >= ccMinWindow)
		var gap time.Duration
		if !u.rateLastAt.IsZero() {
			gap = now.Sub(u.rateLastAt)
		}
		switch {
		case seeding && rtt == 0:
			// Karn-ambiguous bytes stay out of the seed
			// interval and pause its clock: accumulation
			// from valid samples is retained, and the
			// span until the next valid acked chunk is
			// excluded when that chunk lands, so a long
			// ambiguous gap cannot dilute the seed. With
			// no accumulation the interval restarts at
			// this chunk.
			if u.rateBytes == 0 {
				// The ambiguous chunk anchors the next
				// interval but does not count as
				// accumulation.
				u.resetRateIntervalLocked(now, ackedBytes)
			} else if u.ratePausedAt.IsZero() {
				u.ratePausedAt = u.rateLastAt
			}
		case u.rateSince.IsZero():
			// Seed the interval; these bytes were delivered
			// over an unknown prior interval and must not
			// be counted.
			u.resetRateIntervalLocked(now, ackedBytes)
		case seeding && ackedBytes >= ccMinWindow &&
			!(u.agedEpisode && u.agedBw > 0) &&
			u.ratePausedAt.IsZero() &&
			gap > max(4*u.srtt, 500*time.Millisecond) &&
			u.inflightByt+u.backlogByt < ccSeedChunk &&
			u.rateBytes < ccSeedChunk &&
			u.rateStartBytes < ccMinWindow:
			// A lone minimum window after a long gap with
			// nothing behind it and no substantial
			// accumulation before it spans an idle span,
			// not delivery spacing: seeding from it
			// collapses the estimate to the idle rate.
			// It starts a fresh interval instead, so a
			// repeated minimum window seeds at its
			// spacing rate and prompt bulk seeds from
			// its own span. Substantial accumulation is
			// retained across the gap and counts when
			// this chunk completes it. While an aged
			// bound stands the chunk seeds instead,
			// floored against the bound below, so the
			// outcome does not cliff at the backlog
			// threshold between resetting and seeding
			// at the idle rate.
			u.resetRateIntervalLocked(now, ackedBytes)
		default:
			// Valid delivery accumulates across ACK gaps
			// of any size, whatever the chunk size and
			// whether the sender was app-limited or
			// backlogged: on a slow link the ACK spacing
			// is the delivery rate, and resetting the
			// accumulation on a spaced, app-limited, or
			// near-minimum-window chunk leaves the
			// estimate unseeded and pacing at a bound
			// far above the proven rate. The interval
			// slides over the most recent minimum window
			// of counted bytes, so accumulation older
			// than that does not dilute a later bulk
			// seed measured from its own span.
			if seeding && !u.ratePausedAt.IsZero() {
				shift := now.Sub(u.ratePausedAt)
				// Bound the shifted anchor: excluding the
				// ambiguous span must not let the sliding
				// window move the anchor to the resume
				// chunk and compress counted bytes that
				// accumulated over the pre-pause span into
				// a near-zero interval. The effective
				// anchor stays at the shifted original
				// anchor, so the seed interval keeps the
				// elapsed span the counted bytes
				// accumulated over. The bound is retained
				// through the chunk that completes the
				// seed window, app-limited accumulation
				// and the backlogged crossing chunk
				// alike, and clears only when the
				// interval resets after a sample: clearing
				// it on the crossing chunk would seed
				// from the compressed post-pause spacing
				// alone.
				anchor := u.rateSince
				if !u.rateKarnBound.IsZero() &&
					u.rateKarnBound.Before(anchor) {
					anchor = u.rateKarnBound
				}
				u.rateKarnBound = anchor.Add(shift)
				u.rateSince = u.rateSince.Add(shift)
				for i := range u.rateChunks {
					u.rateChunks[i].at =
						u.rateChunks[i].at.Add(shift)
				}
				u.ratePausedAt = time.Time{}
			}
			u.rateBytes += ackedBytes
			if seeding {
				u.rateChunks = append(u.rateChunks,
					rateChunk{at: now, bytes: ackedBytes})
				// Slide only once the retained
				// interval can complete a sample:
				// sliding at a steady fast ACK
				// clock pins the span at one
				// minimum window over the rate,
				// under the sample window
				// forever, and the estimate
				// never seeds.
				for len(u.rateChunks) > 1 &&
					u.rateBytes-u.rateChunks[0].bytes >= ccMinWindow &&
					(now.Sub(u.rateChunks[0].at) >=
						5*time.Millisecond ||
						u.ccTroughExcessLocked(now) >
							250*time.Millisecond ||
						u.srtt-u.ccTroughLocked(now) >
							25*time.Millisecond ||
						(u.srtt > 50*time.Millisecond &&
							u.ccMinRTTAtLocked(now) <
								100*time.Millisecond)) {
					dropped := u.rateChunks[0]
					u.rateBytes -= dropped.bytes
					u.rateSince = dropped.at
					u.rateStartBytes = dropped.bytes
					u.rateChunks = popFront(u.rateChunks)
				}
			}
			u.rateLastAt = now
		}
		// A tiny window must not seed the first estimate: a
		// control frame acked on an idle session measures
		// demand, not capacity. Keep accumulating until
		// the interval proves a minimum window of counted
		// bytes, completed by a chunk that is not
		// app-limited. The anchor chunk does not count
		// toward the window, and app-limited bytes alone
		// never complete it. The seed rate is the counted
		// bytes over the sliding accumulation interval,
		// bounded below by the Karn anchor bound when one
		// stands.
		effectiveSince := u.rateSince
		if !u.rateKarnBound.IsZero() &&
			u.rateKarnBound.Before(effectiveSince) {
			effectiveSince = u.rateKarnBound
		}
		seedReady := u.rateBytes >= ccMinWindow
		if iv := now.Sub(effectiveSince); iv >= 5*time.Millisecond &&
			u.rateBytes > 0 &&
			(u.bwEst > 0 || (provenSeed && seedReady)) {
			// The first estimate counts bytes from
			// earlier chunks across the retained
			// interval plus at most one proven
			// window of the completing chunk,
			// however large it is: a coalesced ACK
			// chunk acking many windows over the
			// accumulation interval, including one
			// resuming after a Karn pause, proves a
			// minimum window delivered in that span,
			// not the whole chunk at that spacing,
			// while steady fast delivery across the
			// interval counts in full. Later
			// samples may double the estimate per
			// interval toward a faster rate.
			numerator := u.rateBytes
			if seeding && numerator > ccMinWindow {
				// Bytes counted in earlier
				// chunks prove their spacing
				// over the interval; the
				// completing instant proves at
				// most one minimum window.
				// Counting a bunched completing
				// chunk whole scales the seed
				// with the chunk size, while
				// capping the whole numerator
				// understates steady fast
				// delivery across the retained
				// interval.
				numerator = 0
				for _, ch := range u.rateChunks {
					if ch.at.Before(now) {
						numerator += ch.bytes
					}
				}
				if ackedBytes < ccMinWindow {
					numerator += ackedBytes
				} else {
					numerator += ccMinWindow
				}
				if numerator > u.rateBytes {
					numerator = u.rateBytes
				}
				if numerator < ccMinWindow {
					numerator = ccMinWindow
				}
				if u.ccTroughExcessLocked(now) >
					250*time.Millisecond ||
					u.srtt-u.ccTroughLocked(now) >
						25*time.Millisecond ||
					(u.srtt > 30*time.Millisecond &&
						u.ccMinRTTAtLocked(now) <
							150*time.Millisecond) {
					// Under a deep trough
					// excess or wide jitter
					// spread the counted
					// bytes crossed a queue
					// other traffic holds or
					// arrived bunched; seeding
					// at the full counted rate
					// paces into that queue and
					// absorbs its delay into
					// the baseline.
					numerator = ccMinWindow
				}
			}
			inst := float64(numerator) / iv.Seconds()
			acked := u.rateBytes
			agedBound := 0.0
			if agedSeed {
				agedBound = u.agedBw
			}
			// A seed completing at a rate far below
			// the aged bound is demand spacing, a
			// lower bound on capacity rather than
			// the capacity, however much is still
			// held behind it. Seeding from it
			// collapses pacing far below the aged
			// bound, and flooring the seed to the
			// bound instead installs a fictitious
			// estimate that stall-spanning samples
			// then cannot decay. Retain the aged
			// bound and the counted interval
			// instead: pacing stays at the aged
			// bound, the idle discount keeps
			// deepening, and a later completion at
			// a rate near the discounted bound
			// seeds from the retained span.
			// Retention is decided by the measured
			// rate against the bound alone, so the
			// outcome does not cliff at any
			// held-bytes threshold.
			deferSeed := agedBound > 0 && inst < agedBound/2
			// A rise sample over a short interval
			// measures ACK bunching, not capacity:
			// jitter-delayed ACKs release together
			// and a few milliseconds of release can
			// carry an srtt of delivery. Keep
			// accumulating until the interval is a
			// meaningful fraction of srtt, so the
			// rise is proven over the clock that
			// delivered it. Seeds and decay samples
			// keep the short interval.
			riseIv := u.srtt / 2
			if riseIv < 5*time.Millisecond {
				riseIv = 5 * time.Millisecond
			}
			if riseIv > 250*time.Millisecond {
				riseIv = 250 * time.Millisecond
			}
			deferRise := u.bwEst > 0 && inst > u.bwEst && iv < riseIv
			if !deferSeed && !deferRise {
				u.resetRateIntervalLocked(now, ackedBytes)
			}
			// ACK-compression sanity: a burst of ACKs released
			// together measures the burst, not the bottleneck.
			// The sample cannot exceed the ceiling and cannot
			// more than double the estimate in one interval;
			// the minimum sample interval above bounds how
			// compressed a burst can look.
			if u.ceiling > 0 && inst > u.ceiling {
				inst = u.ceiling
			}
			if u.bwEst > 0 && inst > 2*u.bwEst {
				inst = 2 * u.bwEst
			}
			if u.bwEst > 0 && inst > u.bwEst {
				// Rise at most a probe gain per
				// srtt: ACK bunching otherwise
				// doubles the estimate every few
				// milliseconds, far past any
				// capacity the pacer probed. The
				// window floors at 50ms, not
				// 100ms: on a fast path the longer
				// floor held the ramp to a gain
				// step per 100ms however much
				// delivery proved. Queueing does not
				// block the rise: a queue standing
				// in the trough while delivery
				// proves past the estimate is
				// capacity the estimate has not
				// learned yet, and blocking the
				// rise there pinned pacing and
				// the cap under a fast path for
				// as long as jitter kept the
				// verdict standing. The gain bound
				// and the rise-interval deferral
				// above are what bunching must
				// pass, queue or not.
				window := u.srtt
				if window < 50*time.Millisecond {
					window = 50 * time.Millisecond
				}
				if u.bwRiseAt.IsZero() ||
					now.Sub(u.bwRiseAt) >= window {
					u.bwRiseBase = u.bwEst
					u.bwRiseAt = now
				}
				// The rise bound is the delivery the
				// probe pacing can clock: probe gain
				// over the wire ratio, floored at the
				// fixed probe. A bound under the
				// pacing the boost arms would discard
				// delivery the pacer itself proved.
				riseGain := u.ccProbeGainLocked(now) /
					u.ccWireRatioLocked()
				if riseGain < ccPaceProbe {
					riseGain = ccPaceProbe
				}
				if cap := u.bwRiseBase * riseGain; inst > cap {
					inst = cap
				}
			}
			if u.bwEst == 0 {
				if seedCap := u.ccSeedCapLocked(rtt, now); inst > seedCap {
					inst = seedCap
				}
			}
			if !deferSeed && !deferRise &&
				!(iv > 4*u.srtt &&
					iv > 500*time.Millisecond &&
					u.inflightByt+u.backlogByt < ccSeedChunk) &&
				(acked >= ccMinWindow ||
					u.inflightByt+u.backlogByt >=
						ccMinWindow) {
				if u.ccDelivered <= 0 {
					u.ccDelivered = inst
				} else {
					u.ccDelivered +=
						(inst - u.ccDelivered) / 2
				}
			}
			switch {
			case deferSeed:
				// Demand spacing retained the aged
				// bound and the counted interval
				// above, and the idle clock is not
				// refreshed, so the discount keeps
				// deepening while only demand arrives.
				if !u.agedSince.IsZero() {
					u.lastRTTAt = u.agedSince
				}
			case deferRise:
				// Interval retained above until it
				// spans enough of the ACK clock to
				// prove a rise.

			case u.bwEst > 0 && iv > 4*u.srtt && iv > 500*time.Millisecond &&
				u.inflightByt+u.backlogByt < ccSeedChunk:
				// Interval spans a stall/idle gap in either
				// direction with nothing held behind it:
				// discard, it measures neither capacity
				// nor its absence. With work backlogged
				// the long interval is the pacer
				// serializing at a collapsed estimate:
				// below a few kilobytes a second the ACK
				// spacing itself passes this bound, and
				// discarding every such sample freezes
				// pacing at the collapsed rate however
				// much bulk waits. The sample is then
				// the delivery clock that lets the
				// estimate climb back. The first seed is
				// exempt either way: steady slow delivery
				// takes this long to accumulate a
				// minimum window, and discarding it
				// leaves the estimate unseeded while
				// cwnd grows.
			case inst < u.bwEst && acked < ccMinWindow &&
				u.inflightByt+u.backlogByt < ccMinWindow:
				// App-limited: too little was in flight for
				// delivery to say anything about capacity.
				// Decaying here punishes interactive use and
				// the next bulk burst starts from a collapsed
				// estimate.
			case u.bwEst == 0 || inst > u.bwEst:
				// Track upward instantly; probing gains in the
				// cap and pacer keep delivery above the old
				// estimate until the real bottleneck is found.
				u.bwEst = inst
				u.bwEstAt = now
			case u.ccSealedProbe:
				// A collapsed rate with the probe
				// armed: delivery is sealed by the
				// stale baseline or held by other
				// traffic, not proven capacity, and
				// decaying the estimate toward it
				// spirals pacing down before the
				// probe verdict resolves it. The
				// probe deadline bounds the hold;
				// a queue verdict resets the
				// estimate to delivery.
			case inst < u.bwEst/2 &&
				u.ccTroughExcessLocked(now) >
					100*time.Millisecond:
				// Delivery well under the estimate
				// with a deep trough queue standing:
				// the link rate fell, or the estimate
				// inflated on a delivery burst, and
				// the max-filter hold below would
				// pace at the old rate into the
				// depression queue for its whole
				// span, seconds at a long srtt.
				// Decay on an srtt time constant
				// instead. A pacing-limited sample
				// sits near the estimate, so the
				// spiral the hold guards against
				// does not arm here.
				tau := u.srtt
				if tau < 100*time.Millisecond {
					tau = 100 * time.Millisecond
				}
				alpha := 1 - math.Exp(
					-iv.Seconds()/tau.Seconds())
				u.bwEst += (inst - u.bwEst) * alpha
			case !u.ccSealedProbe && u.ccDelivered > 0 &&
				u.bwEst > u.ccDelivered*21/20 &&
				inst < u.bwEst &&
				u.ccMinRTTAtLocked(now) >= 100*time.Millisecond &&
				u.srtt-u.ccTroughLocked(now) > 40*time.Millisecond &&
				u.ccTroughExcessLocked(now) > 0 &&
				u.ccTroughExcessLocked(now) <= 250*time.Millisecond:
				// Estimate inflated past delivery
				// while pacing still injects above
				// delivery and a queue stands: ACK
				// bunching under jitter reads as
				// capacity, the drain-gain floor
				// paces above the link, and the
				// max-filter hold below keeps the
				// inflated estimate standing in its
				// own queue until the baseline
				// absorbs it. Decay toward the
				// sample on a short time constant;
				// a sealed share probe is exempt,
				// since there delivery is window-
				// limited, not capacity-limited.
				tau := 2 * u.srtt
				if tau < 100*time.Millisecond {
					tau = 100 * time.Millisecond
				}
				alpha := 1 - math.Exp(
					-iv.Seconds()/tau.Seconds())
				u.bwEst += (inst - u.bwEst) * alpha
			case !u.ccSealedProbe && u.ccDelivered > 0 &&
				u.bwEst > u.ccDelivered*11/10 &&
				inst < u.bwEst &&
				u.ccBwPeak > 0 &&
				u.ccDelivered >= u.ccBwPeak*4/5 &&
				u.ccBasePeak >
					u.ccMinRTTAtLocked(now)+
						50*time.Millisecond &&
				u.ccTroughExcessLocked(now) >
					60*time.Millisecond+u.ccSerialLocked() &&
				u.paceRateAtLocked(now)/
					u.ccWireRatioLocked() > inst*21/20:
				// The estimate stands a tenth above
				// delivery, a queue stands past
				// twice the target, and pacing still
				// injects above the sample: the
				// excess is queue this sender's own
				// pacing refills, as a shortened
				// route or a cross queue leaves
				// behind an estimate the path no
				// longer serves. The max-filter hold
				// below would keep the estimate, and
				// the queue with it, cycling. Decay
				// toward the sample on a round-trip
				// time constant; a sealed share probe
				// is exempt, since there delivery is
				// window-limited, not capacity.
				tau := u.srtt
				if tau < 100*time.Millisecond {
					tau = 100 * time.Millisecond
				}
				alpha := 1 - math.Exp(
					-iv.Seconds()/tau.Seconds())
				u.bwEst += (inst - u.bwEst) * alpha
			case !u.ccSealedProbe && u.ccAbsorbPeak > 0 &&
				u.ccDelivered > 0 &&
				u.ccDelivered*4 < u.ccAbsorbPeak &&
				inst < u.bwEst &&
				u.ccLifeMinRTT > 0 &&
				u.ccMinRTTAtLocked(now) >
					u.ccLifeMinRTT+75*time.Millisecond &&
				u.ccTroughExcessLocked(now) >
					100*time.Millisecond &&
				u.ccTroughExcessLocked(now) <=
					500*time.Millisecond:
				// A share other traffic holds deep:
				// delivery is window-limited by the
				// cap the estimate sizes, so decaying
				// at the usual rate spirals cap and
				// pacing to the floor before the
				// share probe can arm. Decay on a
				// long time constant instead, so the
				// window stands while the probe
				// judges the excess.
				tau := 10 * u.srtt
				if tau < time.Second {
					tau = time.Second
				}
				alpha := 1 - math.Exp(
					-iv.Seconds()/tau.Seconds())
				u.bwEst += (inst - u.bwEst) * alpha
			case now.Sub(u.bwEstAt) < max(8*u.srtt, 500*time.Millisecond):
				// Max-filter hold: a lower delivery sample taken
				// while pacing or the inflight cap limits sending
				// (drain pacing is 0.9x the estimate) is a lower
				// bound, not the bottleneck rate. Decaying toward
				// it spirals: pace below estimate, delivery
				// follows, estimate follows delivery down. Hold
				// the peak for several srtt; a real rate drop
				// still decays after the hold expires.
			case iv > 4*u.srtt && iv > 500*time.Millisecond &&
				u.inflightByt+u.backlogByt < ccSeedChunk:
				// The interval spans a stall (loss recovery or
				// app-limited) with nothing held behind it,
				// not bottleneck delivery. A low sample here
				// would collapse pacing and starve
				// retransmission; discard it. A backlogged
				// sender's long interval is its delivery
				// clock at a collapsed rate and decays or
				// rises by the cases around this one.
			case u.ccTroughExcessLocked(now) > ccQueueTarget &&
				u.bwEst <= inst*23/20 &&
				inst >= u.paceRateAtLocked(now)/u.ccWireRatioLocked()*17/20 &&
				(u.paceRateAtLocked(now)/u.ccWireRatioLocked() <= inst ||
					u.bwEst <= inst*21/20 ||
					(u.ccAbsorbBase > 0 &&
						u.ccAbsorbBase <=
							300*time.Millisecond) ||
					(u.ccAbsorbBase == 0 &&
						u.ccMinRTTAtLocked(now) <=
							300*time.Millisecond) ||
					u.ccTroughExcessLocked(now) >
						150*time.Millisecond ||
					u.srtt-u.ccTroughLocked(now) >
						50*time.Millisecond ||
					(u.ccBwPeak > 0 &&
						u.ccDelivered <
							u.ccBwPeak*17/20)):
				// Delivery at the pacing rate with a
				// queue standing is pacing- or
				// cap-limited, not capacity-limited:
				// it proves the path serves at least
				// the paced rate, and decaying the
				// estimate toward it spirals, since
				// pacing and the cap are both
				// proportional to the estimate. The
				// hold needs pacing at or under
				// delivery, or an estimate within a
				// twentieth of it: an estimate a
				// seventh above delivery, as ACK
				// bunching leaves it, paces above
				// the link at drain gain, and
				// holding it there stands the queue
				// indefinitely instead of draining
				// it. That estimate decays below,
				// while delivery stands near the
				// proven peak and the queue is this
				// sender's own, behind a long stale
				// baseline a shortened route left.
				// Delivery collapsed under the peak,
				// excess far past the target, or a
				// short baseline is a sealed share or a
				// queue other traffic holds: decaying
				// there spirals the cap against the
				// stale baseline and arms absorption
				// of that queue. A real rate drop
				// delivers well under the pacing
				// rate and still decays above.
			default:
				// Decay toward the sample with a time constant
				// of several srtt, not per sample: per-sample
				// decay on a fast link (samples every few ms)
				// drags the estimate down within tens of ms.
				tau := 5 * u.srtt
				if tau < 250*time.Millisecond {
					tau = 250 * time.Millisecond
				}
				alpha := 1 - math.Exp(-iv.Seconds()/tau.Seconds())
				u.bwEst += (inst - u.bwEst) * alpha
			}
			// Probe boost: delivery at or above the
			// estimate with no queue past the target
			// and work still held behind it means
			// pacing, not the path, sets the rate.
			// Grow the probe multiplier a step per
			// round trip so a cold start on a long
			// path, or a rate sealed far under a
			// proven peak, ramps in a few round
			// trips instead of a fixed gain's tens.
			// A queue standing past twice the target
			// decays it back toward unity on the
			// same clock, so the boost cannot hold
			// a standing queue at its equilibrium.
			if u.bwEst > 0 && u.srtt > 0 &&
				(u.ccProbeBoostAt.IsZero() ||
					now.Sub(u.ccProbeBoostAt) >= u.srtt) {
				excess := u.ccTroughExcessLocked(now) -
					u.ccSerialLocked()
				switch {
				case excess <= 10*time.Millisecond &&
					inst > u.bwEst &&
					u.inflightByt+u.backlogByt >=
						ccMinWindow &&
					u.ccMinRTTAtLocked(now) >=
						450*time.Millisecond:
					if u.ccProbeBoost < 1 {
						u.ccProbeBoost = 1
					}
					u.ccProbeBoost *= 1.18
					boostCap := 2.2
					if u.ccMinRTTAtLocked(now) <=
						1100*time.Millisecond {
						boostCap = 1.4
					}
					if u.ccProbeBoost > boostCap {
						u.ccProbeBoost = boostCap
					}
					u.ccProbeBoostAt = now
				case excess > 10*time.Millisecond &&
					u.ccProbeBoost > 1:
					u.ccProbeBoost /= 2
					if u.ccProbeBoost < 1 {
						u.ccProbeBoost = 1
					}
					u.ccProbeBoostAt = now
				}
			}
		}
	}
	if u.bwEst > 0 {
		// Fresh delivery has re-seeded the estimate; the
		// aged probe bound no longer applies.
		u.clearAgedLocked()
		// Track the proven peak for the route
		// suspect's collapse test. The peak expires
		// after a minute without a new one, so a
		// rate the path served long ago does not
		// judge a queue standing now, unless an
		// absorption chain is judging a collapse
		// against it: expiring it mid-chain would
		// blind the share probe and the chain cap.
		if bw := u.ccBwEstLocked(); bw > 0 &&
			(u.ccDelivered <= 0 ||
				bw <= u.ccDelivered*23/20) &&
			u.ccTroughExcessLocked(now) <= 2*ccQueueTarget {
			// An estimate far above delivered rate,
			// or proven only while a deep queue
			// stands, is a burst artifact, not a
			// proven peak: recording it would make
			// normal delivery read as a collapse
			// and arm the suspect against the queue
			// the burst itself built. A candidate
			// above the peak must also hold near
			// its value for a couple of round trips
			// before it records.
			switch {
			case u.ccBwPeakAt.IsZero() ||
				(now.Sub(u.ccBwPeakAt) > time.Minute &&
					u.ccAbsorbBase <= 0):
				u.ccBwPeak, u.ccBwPeakAt = bw, now
				u.ccPeakCand = 0
			case bw > u.ccBwPeak:
				if u.ccPeakCand <= 0 ||
					bw < u.ccPeakCand*19/20 ||
					bw > u.ccPeakCand*5/4 {
					u.ccPeakCand, u.ccPeakCandAt = bw, now
				} else if now.Sub(u.ccPeakCandAt) >=
					2*u.srtt {
					u.ccBwPeak, u.ccBwPeakAt = bw, now
					u.ccPeakCand = 0
				}
			}
		}
	}
	minRTT := u.ccMinRTTAtLocked(now)
	if u.srtt == 0 || minRTT == 0 || !u.ccQueueingAtLocked(now) {
		// No queueing: let ssthresh recover toward the proven
		// window so an old cut does not trap growth in AIMD
		// crawl indefinitely.
		if ackedBytes > 0 && u.cwnd >= u.ssthresh {
			u.ssthresh += float64(ackedBytes)
			if max := u.cwnd * 1.25; u.ssthresh > max {
				u.ssthresh = max
			}
		}
		return
	}
	// Delay cuts require a fresh RTT sample. SACK-only ACKs
	// (rtt==0, Karn or hole-stalled ackNext) carry a stale srtt;
	// cutting on it repeatedly spirals cwnd on old information.
	if rtt <= 0 {
		return
	}
	// Slow start exits on delay: queueing is already building.
	if u.cwnd < u.ssthresh {
		u.ssthresh = u.cwnd
	}
	// RTT-inflation backoff, at most once per minRTT (once per srtt
	// would take seconds to drain a slow link's queue), and never
	// compounding a loss cut from the same srtt.
	if now.Sub(u.lastDelayAt) < minRTT || now.Sub(u.lastLossAt) < u.srtt {
		return
	}
	u.lastDelayAt = now
	// Cut cwnd toward BDP plus the target queue, by at most half
	// in one step and never below the minimum window. The cut
	// target respects the same ACK-clock floor as the inflight
	// cap where that floor applies: cutting below
	// bwEst*srtt*0.9 throttles delivery to cut/srtt, the
	// estimate follows delivery down, and the next cut lands
	// lower still.
	bw := u.ccBwEstLocked()
	var cut float64
	if bw > 0 {
		cut = bw * u.ccCapTimeLocked(now, minRTT).Seconds()
		if floor := u.ccCapFloorLocked(now, minRTT, bw); cut < floor {
			cut = floor
		}
	} else {
		queue := u.cwnd * (1 - float64(minRTT)/float64(u.srtt))
		cut = u.cwnd - queue + float64(ccFloorBytes)
	}
	if cut < u.cwnd/2 {
		cut = u.cwnd / 2
	}
	if cut < float64(u.ccMinWindowLocked()) {
		cut = float64(u.ccMinWindowLocked())
	}
	if cut < u.cwnd {
		u.cwnd = cut
		// ssthresh keeps BDP headroom above the cut so regrowth
		// is not trapped below the pipe size.
		floor := cut
		if bw > 0 {
			if bdp := bw * minRTT.Seconds(); floor < bdp {
				floor = bdp
			}
		}
		if u.ssthresh > floor {
			u.ssthresh = floor
		}
		if u.ssthresh < ccMinWindow {
			u.ssthresh = ccMinWindow
		}
	}
}

// ccInflightCapLocked returns the inflight cap in bytes, or 0 when
// no rate estimate exists yet. While queueing, the cap is BDP plus
// the target queue. Otherwise it is based on srtt (which includes
// host delay) with probing gain, so it never binds below the rate
// the link is already delivering.
// clampCapBytes converts a float byte count to int with a hard
// ceiling, safe on 32-bit builds and against absurd estimates.
func clampCapBytes(f float64) int {
	if math.IsNaN(f) || f <= 0 {
		return 0
	}
	if f > 64<<20 {
		f = 64 << 20
	}
	return int(f)
}

// ccCapFloorLocked is the ACK-clock floor for the
// inflight cap and the delay cut: 90% of what the
// current srtt clocks at the estimate, on a
// host-delay path where propagation sits under the
// queue target and srtt inflation is demux or
// delayed ACK, not bottleneck queue. A cap sized
// from the baseline alone there throttles delivery
// to cap/srtt, the estimate follows delivery down,
// and the next cap lands lower still. On a path
// with real propagation delay the cap stays BDP
// plus the target even in deep excess: the route
// suspect re-bases a stale baseline in seconds,
// and a floor scaled to srtt would stand the deep
// queue it is meant to drain.
func (u *udpSession) ccCapFloorLocked(now time.Time,
	minRTT time.Duration, bw float64) float64 {
	if u.ccSealedProbe {
		// Sealed probe: the cap floors at the
		// probe's growing window target, priced
		// from the proven peak rather than the
		// collapsed estimate, so the window can
		// grow past the share the stale baseline
		// admitted and the verdict can judge the
		// trough's answer. The probe deadline
		// bounds the queue this can stand.
		if win := u.ccProbeWinLocked(now); win > 0 {
			return win
		}
	}
	if u.ccFairWin > 0 && now.Before(u.ccFairWinUntil) {
		// Queue verdict hold: the fair window
		// floor keeps the share the probe proved
		// without absorbing the cross queue.
		return u.ccFairWin
	}
	if minRTT > ccQueueTarget {
		return 0
	}
	return bw * u.srtt.Seconds() * 0.9
}

// ccMinWindowLocked is the minimum send window at
// the smoothed packet size: a few packets, not a
// fixed bulk window. A fixed minimum window of
// acked bytes stands many times the BDP of a
// small-packet flow on a slow link and queues
// behind itself however well pacing behaves.
func (u *udpSession) ccMinWindowLocked() int {
	if u.ccAckPktBytes <= 0 {
		return ccMinWindow
	}
	win := int(8 * u.ccAckPktBytes)
	if win < 512 {
		win = 512
	}
	if win > ccMinWindow {
		win = ccMinWindow
	}
	return win
}

// noteAckPktBytesLocked folds the acked bytes per
// data packet into the smoothed packet size the
// wire ratio derives from. A shift in packet size
// moves it within a few ACKs, so a small-packet
// phase does not leave a bulk ratio standing, or
// the reverse.
func (u *udpSession) noteAckPktBytesLocked(perPkt float64) {
	if perPkt <= 0 {
		return
	}
	if perPkt > udpMaxChunk+udpDataPrefix {
		perPkt = udpMaxChunk + udpDataPrefix
	}
	if u.ccAckPktBytes <= 0 {
		u.ccAckPktBytes = perPkt
		return
	}
	u.ccAckPktBytes += (perPkt - u.ccAckPktBytes) / 4
}

// ccWireRatioLocked is the expected wire bytes per
// acked byte at the smoothed packet size: fixed
// header, prefix, and tag, plus the mean bucket
// padding the seal draws. The estimate counts
// acked bytes and the pacer charges wire bytes, so
// a pacing gain under this ratio delivers under
// the estimate and no sample can prove more. At
// maximum-size packets the ratio sits near unity;
// at small packets the fixed cost dominates and
// the ratio passes 1.6, where a gain floor sized
// for bulk packets seals delivery far under the
// link and the estimate follows it down.
func (u *udpSession) ccWireRatioLocked() float64 {
	acked := u.ccAckPktBytes
	if acked <= 0 {
		acked = udpMaxChunk + udpDataPrefix
	}
	payload := acked - udpDataPrefix
	if payload < 1 {
		payload = 1
	}
	total := float64(udpHdrLen+2+udpDataPrefix) + payload + 16
	wire := total
	if total < udpMaxTotal {
		// Exact mean of the seal's padding draw,
		// capped at maxPad and at one datagram.
		// The mean draw is a full bucket step
		// less one, so an estimate at half a
		// step underprices small packets enough
		// that the probe floor seals delivery
		// under the estimate and it decays to
		// the pacing floor.
		wire = expectedWireLen(total, maxPad, udpMaxTotal)
	}
	ratio := wire / acked
	if ratio < 1 {
		ratio = 1
	}
	return ratio
}

// ccSerialLocked is one packet's serialization time
// at the estimate, capped. On a slow link a single
// maximum-size packet serializes for longer than
// the queue target, and every RTT sample carries
// that time above a baseline learned on a faster
// path: judging the excess raw reads permanent
// queueing, drains pacing under the link, and the
// estimate follows delivery down to a fraction of
// it. Excess verdicts that steer gain and decay
// net it out; the baseline itself is untouched.
func (u *udpSession) ccSerialLocked() time.Duration {
	bw := u.ccBwEstLocked()
	if bw <= 0 {
		return 0
	}
	acked := u.ccAckPktBytes
	if acked <= 0 {
		acked = udpMaxChunk + udpDataPrefix
	}
	ser := time.Duration(acked / bw * float64(time.Second))
	if ser > 150*time.Millisecond {
		ser = 150 * time.Millisecond
	}
	return ser
}

// ccProbeGainLocked is the pacing probe gain above
// the estimate. It scales down with baseline delay:
// a pacing change reaches the trough one round trip
// later, so a fixed gain builds (gain-1)*minRTT of
// queue before the verdict can answer it. The floor
// clears the wire ratio plus a dilution margin at
// any baseline: stepping the floor down toward the
// ratio on a long path left delivery at or under
// the estimate there, so no sample could prove
// more and a cold start ramped at a few percent a
// round trip for minutes. The margin narrows with
// baseline delay, since the queue a margin builds
// before the trough answers grows with it, but it
// never reaches the ratio itself. Drain pacing
// past a standing excess still interpolates down
// from the probe gain, so the floor does not hold
// a queue a shortened route leaves. While delivery
// keeps proving the pacing limit with no queue
// standing, the boost multiplier grows the gain
// further; the queueing cap and the excess
// interpolation bound the queue it can build.
func (u *udpSession) ccProbeGainLocked(
	now time.Time) float64 {
	probe := ccPaceProbe
	minRTT := u.ccMinRTTAtLocked(now)
	if minRTT > 0 {
		if g := 1 + float64(ccQueueTarget)/
			float64(minRTT); g < probe {
			probe = g
		}
	}
	margin := 0.10
	if minRTT > 0 {
		margin = float64(ccQueueTarget) /
			float64(minRTT) * 0.75
		if margin > 0.10 {
			margin = 0.10
		}
		if margin < 0.002 {
			margin = 0.002
		}
	}
	if floor := u.ccWireRatioLocked() * (1 + margin); probe < floor {
		probe = floor
	}
	floor := ccProbeGainFloor
	if minRTT > 900*time.Millisecond {
		floor = 1.05
	} else if minRTT > 450*time.Millisecond {
		floor = 1.10
	}
	if probe < floor {
		probe = floor
	}
	if u.ccProbeBoost > 1 {
		probe *= u.ccProbeBoost
	}
	return probe
}

// ccCapTimeLocked is the window time the inflight
// cap and delay cut size from while queueing: the
// baseline plus the queue target plus half the
// spread between srtt and the trough. Sizing from
// the baseline alone (minRTT+target) throttles
// delivery to cap/srtt whenever srtt stands far
// above the baseline for reasons the trough does
// not carry, jitter spread above all: packets
// delayed by jitter occupy the window for srtt.
// Admitting the whole spread, though, lets a
// cross queue whose bursts swing the sample stand
// a window sized to its peaks, and the queue
// grows into the allowance. Half the spread keeps
// jitter occupancy clocked without pricing the
// window at the swing peak. A standing queue with
// no spread sizes to minRTT+target as before.
func (u *udpSession) ccCapTimeLocked(now time.Time,
	minRTT time.Duration) time.Duration {
	capTime := minRTT + ccQueueTarget
	if excess := u.ccTroughExcessLocked(now); excess > ccQueueTarget &&
		u.srtt > 0 {
		// Half the spread, capped: the full
		// spread prices the window at the swing
		// peak of an oscillating queue, and the
		// queue grows into the allowance.
		spread := (u.srtt - u.ccTroughLocked(now)) / 2
		if spread > 50*time.Millisecond {
			spread = 50 * time.Millisecond
		}
		if spread > 0 {
			capTime += spread
		}
	}
	// Batched ACKs clock the window in bursts: the
	// cap admits the ACK gap's worth of window so
	// delivery does not serialize behind the grid.
	if gap := u.ccAckGapLocked(now); gap > 0 {
		capTime += gap * 3 / 4
	}
	return capTime
}

func (u *udpSession) ccInflightCapLocked() int {
	return u.ccInflightCapAtLocked(time.Now())
}

func (u *udpSession) ccInflightCapAtLocked(now time.Time) int {
	minRTT := u.ccMinRTTAtLocked(now)
	bw := u.ccBwEstLocked()
	if !udpCCDelay() || bw <= 0 || minRTT <= 0 {
		return 0
	}
	if u.ccQueueingAtLocked(now) {
		cap := bw * u.ccCapTimeLocked(now, minRTT).Seconds()
		if floor := u.ccCapFloorLocked(now, minRTT, bw); cap < floor {
			cap = floor
		}
		if !u.ccDrainUntil.IsZero() &&
			now.Before(u.ccDrainUntil) &&
			u.ccDrainCapTime > 0 {
			if drain := bw * u.ccDrainCapTime.Seconds(); cap > drain {
				cap = drain
			}
		}
		add := 2 * (udpMaxChunk + udpDataPrefix)
		if u.ccAckPktBytes > 0 {
			add = int(2 * u.ccAckPktBytes)
		}
		return clampCapBytes(cap) + add
	}
	eff := u.srtt
	if eff < minRTT {
		eff = minRTT
	}
	if gap := u.ccAckGapLocked(now); gap > 0 {
		// The ACK grid stretches the clock the
		// window turns on; the cap admits it.
		eff += gap * 3 / 4
	}
	// While the probe boost stands, the cap admits
	// the window the boosted pacing clocks: a cap
	// at the fixed gain would bind delivery under
	// the pacing proof and seal the ramp the boost
	// exists to open. The queueing branch above
	// still bounds the window once a queue stands.
	gain := ccInflightGain
	if u.ccProbeBoost > 1 &&
		u.ccMinRTTAtLocked(now) > 1100*time.Millisecond {
		gain *= min(u.ccProbeBoost, 1.4)
	}
	return clampCapBytes(bw*eff.Seconds()*gain) + ccFloorBytes
}

// paceRateLocked is the pacing rate in bytes/sec, capped by the
// configured ceiling. With a rate estimate it probes above the
// estimate while no queue is present and drains below it while
// queueing; a fixed gain above the bottleneck would grow the queue
// without bound on a slow link. Before any estimate exists it falls
// back to cwnd/minRTT (propagation RTT, not queue-inflated srtt).
func (u *udpSession) paceRateLocked() float64 {
	return u.paceRateAtLocked(time.Now())
}

func (u *udpSession) paceRateAtLocked(now time.Time) float64 {
	rate := u.ceiling
	if !udpCCDelay() {
		// Legacy AIMD pacing: cwnd over smoothed RTT. With no
		// RTT baseline (startup, or aged out over an idle gap)
		// pace from the window over an assumed 100ms RTT rather
		// than at the ceiling.
		effRTT := u.srtt
		if effRTT <= 0 {
			effRTT = 100 * time.Millisecond
		}
		if r := u.cwnd / rateSRTT(effRTT).Seconds(); r < rate {
			rate = r
		}
	} else if bw := u.ccBwEstLocked(); bw > 0 {
		// Gain falls with trough excess, from probe
		// at no queue through unity at the target to
		// drain past twice it, instead of flipping
		// between probe and drain at the verdict:
		// the flip overshoots the queue on every
		// probe phase, most on a long path where
		// the trough lags the queue it reports.
		// Jitter spread trims the gain further
		// while a queue stands past the target: the
		// estimate under jitter reads ACK bunching
		// as capacity, and probing a full gain past
		// an inflated estimate builds the queue the
		// trough then judges.
		probe := u.ccProbeGainLocked(now)
		// Gain is wire bytes per acked byte, so the
		// drain gain scales with the wire ratio: an
		// absolute drain under the ratio paces small
		// packets at a fraction of the estimate,
		// and the queue cycle at a long baseline
		// spends most of each round trip there.
		ratio := u.ccWireRatioLocked()
		drain := ccPaceDrain * ratio
		if u.ccRecoverPeak > 0 &&
			bw < u.ccRecoverPeak*17/20 &&
			now.Before(u.ccRecoverUntil) &&
			u.ccTroughExcessLocked(now) <= ccQueueTarget {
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
			probe = ccPaceProbe * ratio
		}
		gain := probe
		if u.ccSealedProbe {
			// Sealed share probe: drain pacing is
			// what sealed the share, and the excess
			// it would drain is not this sender's
			// queue to drain. Probe at the full
			// gain; the suspect judge's queue
			// ceiling ends the probe.
		} else if excess := u.ccTroughExcessLocked(now); excess >= 0 {
			// Net out one packet's serialization:
			// on a slow link it alone passes the
			// queue target and would hold gain at
			// drain under the link for good.
			if bw*2 < u.ccBwPeak {
				excess -= u.ccSerialLocked()
			}
			if excess < 0 {
				excess = 0
			}
			frac := float64(excess) /
				float64(2*ccQueueTarget)
			if frac > 1 {
				frac = 1
			}
			gain -= (probe - drain) * frac
			if spread := u.srtt -
				u.ccTroughLocked(now); spread > 0 &&
				excess > ccQueueTarget {
				// The trim applies only with a queue
				// standing past the target: spread
				// alone is jitter occupancy the cap
				// already admits, and trimming for it
				// drains pacing under the link for as
				// long as the jitter lasts. With a
				// queue standing, spread past the
				// trough is delivery bunching the
				// estimate reads as capacity, and
				// probing past it builds the queue
				// the trough then judges.
				frac := float64(spread) /
					float64(200*time.Millisecond)
				if frac > 1 {
					frac = 1
				}
				gain -= 0.25 * ratio * frac
			}
			if gain < 0.85*ratio {
				gain = 0.85 * ratio
			}
		} else if u.ccQueueingAtLocked(now) {
			gain = drain
		}
		if !u.ccDrainUntil.IsZero() &&
			now.Before(u.ccDrainUntil) && gain > drain {
			// Drain probe span: pace under the
			// estimate so a queue this sender
			// holds falls with the window.
			gain = drain
		}
		if r := bw * gain; r < rate {
			rate = r
		}
		// In trough excess past a few queue
		// targets, pacing also caps near the
		// delivered rate: after a link-rate
		// collapse or a route shortening the
		// estimate stands above the rate the
		// queue is serving while it decays, and
		// pacing a drain gain of that estimate
		// into the standing queue holds it in a
		// cycle, the trough verdict chasing a
		// queue the pacer itself refills. The
		// same holds beside cross traffic, where
		// the estimate reads a share the queue
		// no longer serves. Delivery is the rate
		// the queue is actually serving. The cap
		// sits above delivery, not under it: a
		// lengthened route's delivered rate is
		// cap-limited, and pacing under it seals
		// delivery at the collapsed rate the
		// re-baseline is about to lift, and the
		// sealed share probe is exempt outright.
		if u.ccDelivered > 0 && !u.ccSealedProbe &&
			bw > u.ccDelivered*21/20 &&
			u.ccBwPeak > 0 &&
			u.ccDelivered >= u.ccBwPeak*4/5 &&
			u.ccBasePeak >
				u.ccMinRTTAtLocked(now)+
					50*time.Millisecond &&
			(u.ccTroughExcessLocked(now) >
				100*time.Millisecond ||
				(u.ccMinRTTAtLocked(now) > 0 &&
					u.srtt-u.ccMinRTTAtLocked(now) >
						175*time.Millisecond)) {
			if r := u.ccDelivered * 1.12 *
				u.ccWireRatioLocked(); r < rate {
				rate = r
			}
		}
	} else if u.agedBw > 0 {
		// Post-idle probe: pace at the aged estimate until
		// fresh delivery re-seeds bwEst. Falling through to
		// cwnd/minRTT here would let the first fresh RTT
		// sample (possibly tiny) unbound pacing before any
		// delivery rate is proven.
		if u.agedBw < rate {
			rate = u.agedBw
		}
	} else if minRTT := u.ccMinRTTAtLocked(now); minRTT > 0 {
		if r := u.cwnd / rateSRTT(minRTT).Seconds(); r < rate {
			rate = r
		}
	} else {
		// No estimate and no baseline (startup, or both aged out
		// over an idle gap): pace from the probe window over an
		// assumed 100ms RTT instead of dumping at the ceiling
		// until the first sample lands.
		if r := u.cwnd / 0.1; r < rate {
			rate = r
		}
	}
	// In AIMD mode the aged estimate caps pacing the same way
	// until a fresh estimate exists; the scaled probe window
	// alone would pace at its floor size over 100ms even when
	// the aged rate is far below that.
	if u.agedBw > 0 && u.ccBwEstLocked() <= 0 && rate > u.agedBw {
		rate = u.agedBw
	}
	// Progress floor: one packet per second. A larger fixed
	// floor would itself exceed a slow link's rate and stand as
	// queue; one packet per second still clocks ACKs that let
	// the estimate recover if it has collapsed.
	if floor := float64(udpMaxChunk + udpDataPrefix); rate < floor {
		rate = floor
		if u.ceiling > 0 && rate > u.ceiling {
			rate = u.ceiling
		}
	}
	return rate
}

// paceBurst is the token-bucket burst for a pacing rate: ~10ms of
// rate, bounded to [2 packets, 256KiB]. The floor is small because
// a large burst floor is itself a queue on a slow link; the cap is
// large because a small one throttles a fast link between sender
// ticks.
func paceBurst(rate float64) float64 {
	burst := rate * 0.010
	if burst > 256<<10 {
		burst = 256 << 10
	}
	if floor := float64(2 * (udpMaxChunk + udpDataPrefix)); burst < floor {
		burst = floor
	}
	return burst
}

// ccAckGapLocked is the fresh ACK clock gap, capped:
// a stale gap describes a grid the path may no
// longer impose.
func (u *udpSession) ccAckGapLocked(now time.Time) time.Duration {
	if u.ccAckGap <= 0 || u.ccAckGapSeenAt.IsZero() ||
		now.Sub(u.ccAckGapSeenAt) > 5*time.Second {
		return 0
	}
	if u.ccAckGap > 500*time.Millisecond {
		return 500 * time.Millisecond
	}
	return u.ccAckGap
}

// paceBurstLocked is the pacing burst for this
// session: the plain burst, widened to cover the
// ACK clock gap. Batched ACKs open the window in
// one burst; a token bucket capped at ten
// milliseconds of rate then serializes the refill
// over another round trip and delivery halves
// behind the grid, however large the window is.
func (u *udpSession) paceBurstLocked(now time.Time,
	rate float64) float64 {
	burst := paceBurst(rate)
	if gap := u.ccAckGapLocked(now); gap > 10*time.Millisecond {
		if wide := rate * gap.Seconds() / 2; wide > burst {
			burst = wide
		}
		if burst > 256<<10 {
			burst = 256 << 10
		}
	}
	return burst
}

// ccExemptShare is the share of the pacing rate that all
// pacing-exempt lanes together may spend sustained:
// essential and droppable control and retransmits draw from
// one aggregate bucket refilling at this share, so their
// combination cannot consume every pacing refill increment
// ahead of new data. Bounding only the droppable lane left
// droppable plus retransmit traffic summing to the full
// pacing rate, pinning the pacing bucket at its debt floor
// and starving data indefinitely. Two thirds for the
// exempt lanes leaves at least a third of each refill to
// accumulate for data, while recovery and credit return
// still progress at the aggregate share.
const ccExemptShare = 2.0 / 3.0

// ccBudgetRate is the refill rate for the aggregate
// pacing-exempt token bucket: the exempt share of the
// pacing rate, floored at the same share of one packet per
// second so recovery and credit return always progress. A
// fixed floor far above a slow link's pacing rate would let
// exempt traffic dump multiples of the bottleneck rate
// into its queue.
func ccBudgetRate(rate float64) float64 {
	budget := rate * ccExemptShare
	if floor := float64(udpMaxChunk+udpDataPrefix) * ccExemptShare; budget < floor {
		return floor
	}
	return budget
}

// ccRetxBurst is the retransmit token-bucket burst: ~50ms of the
// pacing rate, bounded to [2 packets, 256KiB] and to half the
// window when that is smaller. Scaling with the rate keeps a
// mass-loss burst from standing as a large fixed queue on a
// slow link; refill at ccBudgetRate still clocks recovery at
// the pacing rate after the initial packets.
func ccRetxBurst(rate, cwnd float64) float64 {
	burst := rate * 0.05
	if burst > 256<<10 {
		burst = 256 << 10
	}
	if floor := float64(2 * (udpMaxChunk + udpDataPrefix)); burst < floor {
		burst = floor
	}
	if half := cwnd / 2; half >= float64(udpMaxChunk+udpDataPrefix) && burst > half {
		burst = half
	}
	return burst
}

// ccExemptBurst is the aggregate pacing-exempt bucket size:
// the larger of the urgent-control burst and the retransmit
// burst, shared by every exempt lane instead of granted to
// each. Mass loss and a control flood together therefore
// burst no more than either would alone.
func ccExemptBurst(rate, cwnd float64) float64 {
	burst := paceBurst(rate)
	if rb := ccRetxBurst(rate, cwnd); rb > burst {
		burst = rb
	}
	return burst
}

// ccEssentialReserve is the slice of the aggregate exempt
// bucket that only essential control (SYN/RST) may spend:
// droppable control and retransmits stop at the reserve, so
// a WIN/PONG flood or mass loss cannot leave stream setup
// and teardown with no budget. Essential packets may also
// overdraw the bucket by the reserve; the debt is repaid by
// refill before any other exempt lane proceeds, keeping the
// sustained aggregate within the refill rate.
func ccEssentialReserve(burst float64) float64 {
	reserve := burst / 2
	if floor := float64(udpMaxChunk + udpDataPrefix); reserve < floor {
		reserve = floor
	}
	if reserve > 32<<10 {
		reserve = 32 << 10
	}
	return reserve
}

// ccRetransmitReserve is the slice above the essential
// reserve that droppable control must leave for
// retransmits: up to one maximum datagram, scaled to half
// the non-essential share on a slow link where the whole
// bucket is only a few packets. Without it a steady
// droppable stream skims each refill increment as it
// arrives, the bucket never rises above the essential
// reserve, and loss recovery starves behind keepalive or
// credit-return traffic.
func ccRetransmitReserve(burst, reserve float64) float64 {
	margin := (burst - reserve) / 2
	if margin > udpMaxTotal {
		margin = udpMaxTotal
	}
	if margin < 0 {
		margin = 0
	}
	return margin
}

// ccDroppableShare is the share of the pacing rate that
// droppable urgent traffic may spend sustained, first
// transmissions, retransmissions, and the droppable portion
// of mixed essential packets alike.
// Droppable packets are picked ahead of new data and of
// retransmits, so a packed droppable stream could skim
// refill increments ahead of both. Bounding the lane to
// half the pacing rate leaves the other half to accumulate
// for data and, within the aggregate exempt share, at
// least a sixth of the pacing rate for essential control
// and retransmits, while credit return still progresses
// at the share rate.
const ccDroppableShare = 0.5

// ccDroppableRate is the droppable lane refill rate: the
// droppable share of the pacing rate, floored at the same
// share of one packet per second.
func ccDroppableRate(rate float64) float64 {
	share := rate * ccDroppableShare
	if floor := float64(udpMaxChunk+udpDataPrefix) * ccDroppableShare; share < floor {
		return floor
	}
	return share
}

// ccDroppableBurst is the droppable lane bucket size: the
// share of the pacing burst, bounded to [one maximum
// datagram, 32KiB], so a full bucket admits at least one
// packed droppable packet but cannot dump a large burst
// ahead of data on a fast link.
func ccDroppableBurst(rate float64) float64 {
	burst := paceBurst(rate) * ccDroppableShare
	if burst < udpMaxTotal {
		burst = udpMaxTotal
	}
	if burst > 32<<10 {
		burst = 32 << 10
	}
	return burst
}

// ccAckExemptFloor is the exempt-bucket level a
// retransmit or essential packet must leave behind while
// a droppable packet waits, and below which a pending ACK
// is deferred while a competing lane waits: the essential
// reserve, the retransmit reserve above it, and one
// maximum datagram for a droppable packet. Leaving only
// the essential reserve lets the lanes ahead of a
// droppable packet pin the bucket below its gate, so WIN
// credit return can never afford to send between them.
func ccAckExemptFloor(burst, reserve float64) float64 {
	return reserve + ccRetransmitReserve(burst, reserve) + udpMaxTotal
}

// ccDebtFloor bounds pacer debt forgiven for exempt packets:
// ~50ms of the pacing rate, between one packet and 64KiB, so a
// slow link's new data is not starved refilling a fixed debt
// many times its rate.
func ccDebtFloor(rate float64) float64 {
	debt := rate * 0.05
	if debt < float64(udpMaxChunk+udpDataPrefix) {
		debt = float64(udpMaxChunk + udpDataPrefix)
	}
	if debt > 64<<10 {
		debt = 64 << 10
	}
	return -debt
}

// contiguousAckCapLocked is the highest ackNext the sender state
// may advance to: one past the highest seq such that every seq
// below it has actually been transmitted (or already acked away).
// An urgent packet can be transmitted past unsent backlog; an ACK
// claiming the whole span must not move ackNextRemote past the
// unsent hole, or the genuine ACK that follows reads as stale and
// the backlog packets are never deleted, retransmitting until the
// retry budget kills the session.
func (u *udpSession) contiguousAckCapLocked() uint64 {
	cap := u.maxSentSeq + 1
	for _, seq := range u.seqOrder[u.orderHead:] {
		if seq < u.ackNextRemote {
			continue
		}
		if seq >= cap {
			break
		}
		if p := u.unacked[seq]; p != nil && p.sentAt.IsZero() {
			return seq
		}
	}
	return cap
}

func (u *udpSession) processAckLocked(ackNext uint64, sack uint64, rwnd uint32, echoTs uint32) {
	// Never ack unsent data: ackNext is clamped to the contiguous
	// transmitted prefix. Clamping to nextSeq (the allocation
	// counter) let a manipulated or buggy ACK delete backlog
	// packets that had never reached the wire, silently discarding
	// stream bytes; clamping only to maxSentSeq+1 still let an
	// urgent packet sent past the backlog poison ackNextRemote.
	rawAckNext := ackNext
	if cap := u.contiguousAckCapLocked(); ackNext > cap {
		ackNext = cap
	}
	if ackNext < u.ackNextRemote {
		// Stale ACK (reordered piggyback): its rwnd and SACK describe
		// an older receiver state and must not move sender state.
		return
	}
	// rwnd=0 is a real signal (receiver buffer full), not "unknown".
	// Clamp to the receiver buffer cap this protocol advertises;
	// an unclamped rwnd overflows int window math on 32-bit and
	// defeats flow control on any build.
	if rwnd > udpReadQCap {
		rwnd = udpReadQCap
	}
	// A duplicate ACK (no cumulative advance, nothing newly acked
	// via SACK) may reopen the window but must not shrink it: its
	// rwnd reading is not tied to newly freed receiver space.
	newlyAcked := ackNext > u.ackNextRemote
	if !newlyAcked && sack != 0 {
		for i := 0; i < 64 && !newlyAcked; i++ {
			if sack&(1<<uint(i)) != 0 {
				if p, ok := u.unacked[ackNext+1+uint64(i)]; ok && !p.sentAt.IsZero() {
					newlyAcked = true
				}
			}
		}
	}
	if newlyAcked || rwnd > u.rwndRemote {
		u.rwndRemote = rwnd
	}
	// A duplicate ACK counts toward fast retransmit
	// only with SACK bits set: later packets arriving
	// past the hole are the loss evidence, while a
	// bare repeated ACK is as likely a window update
	// or a reordered piggyback.
	if ackNext == u.ackNextRemote && sack != 0 &&
		len(u.unacked) > 0 {
		if p, ok := u.unacked[ackNext]; ok && !p.sentAt.IsZero() {
			u.dupAcks++
			if u.dupAcks >= 3 && u.fastRetxFor != ackNext {
				u.fastRetxFor = ackNext
				u.retxNow[ackNext] = true
				u.lossEventLocked()
			}
		}
	} else if ackNext > u.ackNextRemote {
		u.dupAcks = 0
	}
	// SACK hole with at least 3 later packets: fast retransmit.
	if sack != 0 {
		bits := 0
		for i := 0; i < 64; i++ {
			if sack&(1<<uint(i)) != 0 {
				bits++
			}
		}
		if bits >= 3 && u.fastRetxFor != ackNext {
			if p, ok := u.unacked[ackNext]; ok && !p.sentAt.IsZero() {
				u.fastRetxFor = ackNext
				u.retxNow[ackNext] = true
				u.lossEventLocked()
			}
		}
	}
	ackedBytes := 0
	ackedPkts := 0
	ackedRetransmitted := false
	var echoPkt *udpPkt
	for seq, p := range u.unacked {
		if p.sentAt.IsZero() || seq > u.maxSentSeq {
			continue // unsent backlog can never be acked
		}
		// Cumulative deletion uses the clamped ackNext; SACK bits
		// are relative to the wire ackNext, so an urgent packet
		// acked past an unsent hole is still retired.
		acked := seq < ackNext
		if !acked && seq > rawAckNext && seq-rawAckNext <= 64 {
			acked = sack&(1<<uint(seq-rawAckNext-1)) != 0
		}
		if !acked && seq < rawAckNext && seq >= ackNext && !p.sentAt.IsZero() && p.urgent {
			// Urgent packet inside the claimed span but past the
			// unsent hole: it was transmitted and dispatched out
			// of band, so the claim can retire it. Data packets
			// in the span stay until genuinely acked in order.
			acked = true
		}
		if acked {
			ackedBytes += len(p.data) + udpDataPrefix
			// Every acked packet counts in the
			// packet-size average, urgent control
			// and FIN included: they seal at the
			// same per-packet wire cost, and a
			// stream of small WIN packets beside
			// bulk data otherwise leaves a bulk
			// ratio standing over traffic whose
			// real ratio is far higher.
			ackedPkts++
			u.unackByt -= len(p.data)
			u.inflightByt -= len(p.data) + udpDataPrefix
			if u.inflightByt < 0 {
				u.inflightByt = 0
			}
			if p.urgent {
				wire := p.urgentWire
				if wire <= 0 {
					wire = urgentWireLen(len(p.data))
				}
				u.urgentByt -= wire
				if u.urgentByt < 0 {
					u.urgentByt = 0
				}
				u.urgentPkts--
			}
			if p.retries > 0 {
				ackedRetransmitted = true
			}
			if echoTs != 0 && p.sendTs == echoTs && p.retries == 0 {
				if echoPkt == nil || p.sentAt.After(echoPkt.sentAt) {
					echoPkt = p
				}
			}
			delete(u.unacked, seq)
			delete(u.retxNow, seq)
			now := time.Now()
			for _, note := range p.dgNotes {
				note.release(now)
			}
			p.dgNotes = nil
		}
	}
	var rttSample time.Duration
	if ackNext > u.ackNextRemote {
		u.ackNextRemote = ackNext
		// The echo must tie to a packet actually sent and acked
		// by this ACK, and the sample is that packet's local
		// age. A free-floating echoTs let the peer fabricate
		// near-zero or inflated RTTs and steer minRTT, pacing
		// and delay cuts at will. Karn's rule also applies: no
		// sample when any acked segment was retransmitted.
		if echoPkt != nil && !ackedRetransmitted {
			rtt := time.Since(echoPkt.sentAt)
			if rtt > 0 && rtt < 10*time.Second {
				rttSample = rtt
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
			}
		}
	}
	// Acked bytes count toward the delivery-rate estimate and cwnd
	// growth even when ackNext is stalled behind a hole (SACK) or
	// Karn suppresses the RTT sample; discarding them during loss
	// recovery collapses the estimate exactly when it is needed.
	// cwnd itself is not clamped to the inflight cap: the cap is
	// enforced as a send window, and clamping cwnd to it would
	// freeze probing at the capped rate.
	if ackedPkts > 0 {
		u.noteAckPktBytesLocked(
			float64(ackedBytes) / float64(ackedPkts))
	}
	if ackedBytes > 0 || rttSample > 0 {
		u.ccSampleLocked(rttSample, ackedBytes, time.Now())
	}
	if ackedBytes > 0 {
		if u.cwnd < u.ssthresh {
			u.cwnd += float64(ackedBytes)
		} else if u.cwnd > 0 {
			u.cwnd += float64(ackedBytes) * 1200 / u.cwnd
		}
		if u.cwnd > 64<<20 {
			u.cwnd = 64 << 20
		}
	}
	u.pruneOrderLocked()
	u.notifyLocked()
	if ackedBytes > 0 {
		u.wakeSpace()
	}
}

// noteRecvBytesLocked folds in-order delivered
// bytes into the proven receive-rate estimate.
func (u *udpSession) noteRecvBytesLocked(n int, now time.Time) {
	if n <= 0 {
		return
	}
	if u.recvWinStart.IsZero() {
		u.recvWinStart = now
	}
	u.recvWinBytes += n
	span := now.Sub(u.recvWinStart)
	if span < 20*time.Millisecond {
		return
	}
	inst := float64(u.recvWinBytes) / span.Seconds()
	if inst > u.recvRate {
		u.recvRate = inst
	} else {
		u.recvRate += (inst - u.recvRate) / 4
	}
	u.recvRateAt = now
	u.recvWinBytes = 0
	u.recvWinStart = now
}

// recvCapLocked is the advertised-window ceiling:
// base plus twice the proven receive BDP, under
// the receive memory bound. The effective RTT
// floors at 100ms so autotuning still steps up
// from a rate proven under the standing window. A
// stale proof decays back toward the base.
func (u *udpSession) recvCapLocked() int {
	return u.recvCapAtLocked(time.Now())
}

func (u *udpSession) recvCapAtLocked(now time.Time) int {
	capBytes := udpRecvCapBase
	if u.recvRate > 0 && !u.recvRateAt.IsZero() &&
		now.Sub(u.recvRateAt) < 5*time.Second {
		eff := u.srtt
		if minRTT := u.ccMinRTTAtLocked(now); minRTT > eff {
			eff = minRTT
		}
		if eff < 100*time.Millisecond {
			eff = 100 * time.Millisecond
		}
		// A unidirectional flow earns no RTT sample:
		// samples tie to data this side sent, and a
		// download-only session sends only ACKs the
		// peer does not acknowledge. The same holds
		// once the last sample is stale, when the
		// route may have lengthened since. Sizing
		// the window from the 100ms floor then caps
		// delivery near a fifth of a long path's
		// BDP. With a fresh proven receive rate and
		// no fresh RTT, floor the effective RTT at
		// 500ms: the sender's own inflight cap still
		// bounds queueing, and the receive memory
		// bound below caps what the larger window
		// can park here.
		if u.lastRTTAt.IsZero() ||
			now.Sub(u.lastRTTAt) > 5*time.Second {
			if eff < 500*time.Millisecond {
				eff = 500 * time.Millisecond
			}
		}
		if want := udpRecvCapBase +
			int(u.recvRate*eff.Seconds()*2); want > capBytes {
			capBytes = want
		}
	}
	if capBytes > udpReadQCap {
		capBytes = udpReadQCap
	}
	return capBytes
}

func (u *udpSession) ackDataLocked() []byte {
	var sack uint64
	for i := 0; i < 64; i++ {
		if _, ok := u.pending[u.expect+1+uint64(i)]; ok {
			sack |= 1 << uint(i)
		}
	}
	rwnd := u.recvCapLocked() - u.pendByt - u.readByt
	if rwnd < 0 {
		rwnd = 0
	}
	d := make([]byte, 20)
	binary.BigEndian.PutUint64(d[0:8], u.expect)
	binary.BigEndian.PutUint64(d[8:16], sack)
	binary.BigEndian.PutUint32(d[16:20], uint32(rwnd))
	return append(d, byte(u.lastEchoTs>>24), byte(u.lastEchoTs>>16), byte(u.lastEchoTs>>8), byte(u.lastEchoTs))
}

// ackDatagramBytes is the worst-case sealed size of an
// ACK datagram: header, length prefix, 24-byte ACK
// payload, and tag total 67 bytes, and bucket padding
// with jitter seals it to 128 or 192 bytes. Deferral
// and share-interval math use the worst case so a
// jitter-padded ACK never spends past the level the
// gate admitted; the charge after sending uses the
// actual sealed length.
const ackDatagramBytes = 192

// dataWindowLocked is the new-data window the sender loop
// selects against: min(cwnd, rwnd, inflight cap), with the
// minimum-window floor while rwnd allows it, and whether a
// persist probe is due while the window is closed. ACK
// contention mirrors the same selection, so data the
// window cannot admit yet does not defer an ACK.
func (u *udpSession) dataWindowLocked(now time.Time) (int, bool) {
	window := clampCapBytes(u.cwnd)
	if int(u.rwndRemote) < window {
		window = int(u.rwndRemote)
	}
	if cap := u.ccInflightCapAtLocked(now); cap > 0 && cap < window {
		window = cap
	}
	if minWin := u.ccMinWindowLocked(); window > 0 &&
		window < minWin &&
		int(u.rwndRemote) >= minWin {
		window = minWin
	}
	persist := window == 0 && u.inflightByt == 0 &&
		now.Sub(u.lastPersist) > u.rtoLocked()
	return window, persist
}

// ackCompetingLocked reports the bucket levels waiting
// lanes need an ACK charge to leave behind: exemptNeed is
// the exempt-bucket level the most demanding waiting
// exempt packet needs to stay affordable, dataNeed the
// pacing-bucket level a waiting data packet needs. The
// needs are the waiting packets' own gates, not a fixed
// floor: a small PING packet that stays affordable after
// the charge is not contention, and an essential
// retransmit due for its gate competes like any other
// retransmit. First transmissions behind an unsent
// essential packet are held by that packet, not by the
// buckets, so they do not compete with the ACK; the
// essential packet itself does. Only the oldest droppable
// first transmission and the oldest essential first
// transmission compete, since both lanes send in
// allocation order, and data competes only while the
// send window would admit it: data held by a closed
// rwnd or a full window is not bucket contention, and
// deferring the ACK for it would stall the credit return
// that reopens the window.
func (u *udpSession) ackCompetingLocked(now time.Time,
	burst, reserve float64) (exemptNeed, dataNeed float64,
	exempt, data bool) {
	var barrierSeq, droppableFirstSeq, winFirstSeq uint64
	for _, seq := range u.seqOrder[u.orderHead:] {
		p := u.unacked[seq]
		if p == nil || !p.sentAt.IsZero() || !p.urgent {
			continue
		}
		if p.essential && barrierSeq == 0 {
			barrierSeq = seq
		}
		if !p.essential && (barrierSeq == 0 || seq < barrierSeq) {
			if droppableFirstSeq == 0 {
				droppableFirstSeq = seq
			}
			if p.win && winFirstSeq == 0 {
				winFirstSeq = seq
			}
		}
	}
	// A queued WIN packet sends ahead of older non-WIN
	// droppable packets, so it is the droppable packet
	// whose gate an ACK charge must leave affordable.
	if winFirstSeq != 0 {
		droppableFirstSeq = winFirstSeq
	}
	window, persist := u.dataWindowLocked(now)
	inflight := u.inflightByt
	droppableNeed := func(p *udpPkt) float64 {
		// A droppable packet sends from a full bucket
		// or leaving both reserves behind, whichever
		// level is lower.
		need := p.droppableWireEstimate() + reserve +
			ccRetransmitReserve(burst, reserve)
		if need > burst {
			need = burst
		}
		return need
	}
	rto := u.rtoLocked()
	for _, seq := range u.seqOrder[u.orderHead:] {
		p := u.unacked[seq]
		if p == nil {
			continue
		}
		if p.sentAt.IsZero() {
			if barrierSeq != 0 && seq > barrierSeq &&
				!p.essential {
				continue
			}
			switch {
			case p.urgent && p.essential:
				if seq != barrierSeq {
					continue
				}
				// Essential control may overdraw by
				// the reserve; it stays affordable
				// while the bucket holds its wire
				// size minus the reserve.
				exempt = true
				if need := p.wireEstimate() - reserve; need > exemptNeed {
					exemptNeed = need
				}
				if p.dropByt > 0 {
					if need := droppableNeed(p); need > exemptNeed {
						exemptNeed = need
					}
				}
			case p.urgent:
				if seq != droppableFirstSeq {
					continue
				}
				exempt = true
				if need := droppableNeed(p); need > exemptNeed {
					exemptNeed = need
				}
			default:
				if inflight+len(p.data)+udpDataPrefix > window &&
					!(inflight == 0 && window > 0) && !persist {
					continue
				}
				inflight += len(p.data) + udpDataPrefix
				persist = false
				data = true
				if need := p.wireEstimate(); need > dataNeed {
					dataNeed = need
				}
			}
			continue
		}
		backoff := rto << min(p.retries, 4)
		if !u.retxNow[seq] && now.Sub(p.sentAt) <= backoff {
			continue
		}
		exempt = true
		if p.urgent && p.dropByt > 0 {
			if need := droppableNeed(p); need > exemptNeed {
				exemptNeed = need
			}
		} else if need := reserve + 1; need > exemptNeed {
			// A retransmit, essential ones included,
			// spends only above the essential reserve.
			exemptNeed = need
		}
	}
	return exemptNeed, dataNeed, exempt, data
}

// ackDeferCapLocked bounds how long a pending ACK is
// deferred, measured from when it first became due: at
// least one ACK datagram per half the exempt refill rate,
// so a deferred ACK stream spends at most half the refill
// and the buckets keep growing toward the waiting lanes'
// gates, and at least the time the buckets need to refill
// to those gates at their refill rates, so a lane that
// needs a full bucket is not pinned below its gate by ACK
// charges. The bound is capped at five share intervals,
// the time the exempt refill needs to replace one maximum
// datagram: past that the ACK sends anyway, so credit
// return always progresses, a continuous competing stream
// cannot silence ACKs, and a deficit left by a collapsed
// rate estimate cannot defer an ACK for the whole refill
// of a bucket sized for the old rate. The buckets still
// net-refill at at least nine tenths of the exempt refill
// across a capped deferral, so waiting gates are reached
// in bounded cycles instead of never.
func (u *udpSession) ackDeferCapLocked(exemptNeed, dataNeed float64,
	exemptCompeting, dataCompeting bool) time.Duration {
	share, gate := u.ackDeferPartsLocked(exemptNeed, dataNeed,
		exemptCompeting, dataCompeting)
	if gate > share {
		share = gate
	}
	if cap := 5 * u.ackShareIntervalLocked(); share > cap {
		share = cap
	}
	return share
}

// ackShareIntervalLocked is one ACK datagram per half the
// exempt refill rate, floored at 5ms. The interval is
// also capped by the round trip and by the proven
// receive rate: the exempt refill derives from the
// upload estimate, and at its pacing floor the share
// interval stretches to hundreds of milliseconds,
// clocking the peer's download window at a fraction
// of the path however fast data is arriving. An ACK
// at least every quarter round trip, and often
// enough to clock one ACK per two received packets
// at the proven receive rate, keeps credit return
// proportional to the flow it serves; the charge
// still lands in both buckets, so a competing lane's
// gate refill bound in ackDeferPartsLocked is what
// protects it, not ACK starvation.
func (u *udpSession) ackShareIntervalLocked() time.Duration {
	budget := ccBudgetRate(u.paceRateLocked())
	share := time.Duration(float64(ackDatagramBytes) /
		(budget / 2) * float64(time.Second))
	if u.srtt > 0 {
		cap := u.srtt / 4
		if cap < 10*time.Millisecond {
			cap = 10 * time.Millisecond
		}
		if cap > 250*time.Millisecond {
			cap = 250 * time.Millisecond
		}
		if share > cap {
			share = cap
		}
	}
	if u.recvRate > 0 && !u.recvRateAt.IsZero() &&
		time.Since(u.recvRateAt) < 5*time.Second {
		// One ACK per two maximum packets at the
		// proven receive rate.
		need := time.Duration(float64(2*udpMaxChunk) /
			u.recvRate * float64(time.Second))
		if share > need {
			share = need
		}
	}
	if share < 5*time.Millisecond {
		share = 5 * time.Millisecond
	}
	return share
}

// ackDeferPartsLocked splits the deferral bound into the
// share interval, measured from when the ACK first became
// due, and the gate refill time, measured from now. The
// ready time is recomputed on every attempt and anchored
// at the first-due time plus the cap, so a deferral
// computed for a deficit that has since shrunk or cleared
// expires instead of holding the ACK for the stale bound,
// while repeated attempts cannot push the cap forward.
func (u *udpSession) ackDeferPartsLocked(exemptNeed, dataNeed float64,
	exemptCompeting, dataCompeting bool) (share, gate time.Duration) {
	rate := u.paceRateLocked()
	budget := ccBudgetRate(rate)
	share = u.ackShareIntervalLocked()
	raise := func(deficit, refill float64) {
		if deficit <= 0 || refill <= 0 {
			return
		}
		if d := time.Duration(deficit / refill *
			float64(time.Second)); d > gate {
			gate = d
		}
	}
	if exemptCompeting {
		raise(exemptNeed-u.exemptTokens, budget)
	}
	if dataCompeting {
		raise(dataNeed-u.tokens, rate)
	}
	burst := ccExemptBurst(rate, u.cwnd)
	reserve := ccEssentialReserve(burst)
	raise(-reserve+ackDatagramBytes-u.exemptTokens, budget)
	raise(ccDebtFloor(rate)+ackDatagramBytes-u.tokens, rate)
	return share, gate
}

// clampBucketDebtLocked bounds bucket debt at the floors
// for the current pacing rate. Debt incurred while the
// rate estimate was high is sized for that rate; if the
// estimate collapses, repaying it at the collapsed refill
// stalls every exempt lane and the ACK stream for tens of
// seconds and deepens the collapse. Clamping to the
// current floors bounds the stall to the current bucket
// scale, and sustained spending stays within the current
// refill rates from there.
func (u *udpSession) clampBucketDebtLocked(rate float64) {
	if floor := ccDebtFloor(rate); u.tokens < floor {
		u.tokens = floor
	}
	reserve := ccEssentialReserve(ccExemptBurst(rate, u.cwnd))
	if u.exemptTokens < -reserve {
		u.exemptTokens = -reserve
	}
	if burst := ccDroppableBurst(rate); u.droppableTokens < -burst {
		u.droppableTokens = -burst
	}
}

func (u *udpSession) sendAck() { u.sendAckMode(false) }

// sendAckForce sends an ACK without the competing-lane
// deferral, for the handshake proof that must reach the
// peer before the sender loop starts.
func (u *udpSession) sendAckForce() { u.sendAckMode(true) }

func (u *udpSession) sendAckMode(force bool) {
	u.ctrlWriteMu.Lock()
	u.mu.Lock()
	if u.dead {
		u.mu.Unlock()
		u.ctrlWriteMu.Unlock()
		return
	}
	if !force {
		// An ACK charge that would spend a bucket
		// below a waiting lane's own gate, or below
		// either bucket's debt floor, is deferred
		// and coalesced instead: ACKs are
		// cumulative, so delaying one loses nothing,
		// while charging it pins the bucket below
		// the waiting lane's gate for as long as
		// the ACK stream runs faster than the
		// refill, and an ACK stream with no lane
		// waiting still spends real wire bytes the
		// aggregate budget must count. A charge
		// that leaves every waiting gate affordable
		// is not contention and sends at once. The
		// deferral is bounded from when the ACK first
		// became due, so the ACK still sends if the
		// competing lane cannot progress, and a ready
		// time computed for a larger deficit does not
		// hold it after that deficit shrinks.
		now := time.Now()
		rate := u.paceRateLocked()
		u.clampBucketDebtLocked(rate)
		burst := ccExemptBurst(rate, u.cwnd)
		reserve := ccEssentialReserve(burst)
		exemptNeed, dataNeed, exemptCompeting, dataCompeting :=
			u.ackCompetingLocked(now, burst, reserve)
		if (exemptCompeting &&
			u.exemptTokens-ackDatagramBytes < exemptNeed) ||
			(dataCompeting &&
				u.tokens-ackDatagramBytes < dataNeed) ||
			u.exemptTokens-ackDatagramBytes < -reserve ||
			u.tokens-ackDatagramBytes < ccDebtFloor(rate) {
			if u.ackFirstDue.IsZero() {
				u.ackFirstDue = now
			}
			share, gate := u.ackDeferPartsLocked(exemptNeed,
				dataNeed, exemptCompeting, dataCompeting)
			// Freeze the cap deadline at the first
			// deferral: recomputing it from the current
			// rate lets a mid-deferral estimate collapse
			// slide the cap out to the floor value.
			if u.ackCapUntil.IsZero() {
				u.ackCapUntil = u.ackFirstDue.Add(5 * share)
			}
			until := u.ackFirstDue.Add(share)
			if g := now.Add(gate); g.After(until) {
				until = g
			}
			if until.After(u.ackCapUntil) {
				until = u.ackCapUntil
			}
			u.ackDeferUntil = until
			if now.Before(u.ackDeferUntil) {
				u.ackPending = true
				u.ackDue = now.Add(5 * time.Millisecond)
				u.notifyLocked()
				u.mu.Unlock()
				u.ctrlWriteMu.Unlock()
				return
			}
		}
	}
	if u.ctrlSeq+1 >= ctrlSeqCeiling {
		u.mu.Unlock()
		u.ctrlWriteMu.Unlock()
		u.kill(errSeqExhausted)
		return
	}
	u.ctrlSeq++
	seq := u.ctrlSeq
	data := u.ackDataLocked()
	u.ackPending = false
	u.ackFirstDue = time.Time{}
	u.ackDeferUntil = time.Time{}
	u.ackCapUntil = time.Time{}
	u.dataSinceAck = 0
	u.mu.Unlock()
	dg := u.seal(udpAck, seq, data, false)
	_, err := u.conn.Write(dg)
	u.ctrlWriteMu.Unlock()
	u.mu.Lock()
	if err == nil {
		u.lastSend = time.Now()
		// ACKs share the bottleneck with data and exempt
		// traffic, so charge the whole datagram to both
		// token buckets like an exempt packet, into
		// debt down to each bucket's debt floor.
		// Capping the charge at empty forgave every ACK
		// past the first bucketful: an ACK stream could
		// put many times the exempt refill rate on the
		// wire while the buckets sat at zero counting
		// none of it. The debt floors bound the burst
		// the charge can create, the deferral above
		// bounds the sustained ACK rate once a floor
		// is reached, and refill repays the debt
		// before the lanes it was charged against
		// proceed, so the aggregate stays within the
		// refill rates plus one bounded burst.
		rate := u.paceRateLocked()
		u.tokens -= float64(len(dg))
		if floor := ccDebtFloor(rate); u.tokens < floor {
			u.tokens = floor
		}
		u.exemptTokens -= float64(len(dg))
		reserve := ccEssentialReserve(ccExemptBurst(rate, u.cwnd))
		if u.exemptTokens < -reserve {
			u.exemptTokens = -reserve
		}
	} else if !u.dead {
		// The ACK never reached the wire; keep it pending so the
		// sender retries instead of waiting for new data to
		// trigger one.
		u.ackPending = true
		u.ackDue = time.Now().Add(10 * time.Millisecond)
	}
	u.mu.Unlock()
}

func (u *udpSession) scheduleAckLocked(immediate bool) {
	if !u.ackPending || u.ackFirstDue.IsZero() {
		u.ackFirstDue = time.Now()
	}
	u.ackPending = true
	if immediate {
		u.ackDue = time.Now()
		// Wake the sender now; ACKs gated on its 5ms tick throttle
		// the peer's congestion window growth on bulk receive.
		select {
		case u.wake <- struct{}{}:
		default:
		}
	} else if u.ackDue.IsZero() || time.Now().Add(10*time.Millisecond).Before(u.ackDue) {
		// ACK at least every 2 DATA datagrams (caller) or 10ms.
		u.ackDue = time.Now().Add(10 * time.Millisecond)
	}
	u.notifyLocked()
}

func (u *udpSession) kill(err error) {
	u.mu.Lock()
	if u.dead {
		u.mu.Unlock()
		return
	}
	u.dead = true
	u.deadErr = err
	// Unacked packets will never be acked now; release
	// their routing holds so no entry stays pinned by
	// a dead carrier. The refresh runs from the kill,
	// after any send the server may still accept.
	var notes []*dgNote
	for _, p := range u.unacked {
		notes = append(notes, p.dgNotes...)
		p.dgNotes = nil
	}
	select {
	case u.statusCh <- 1:
	default:
	}
	u.notifyLocked()
	u.mu.Unlock()
	now := time.Now()
	for _, note := range notes {
		note.release(now)
	}
	_ = u.conn.Close()
	u.ks.retireEarly()
	u.ks.retireFS()
	u.dgMu.Lock()
	onDead := u.onDead
	u.dgMu.Unlock()
	if onDead != nil {
		u.deadOnce.Do(onDead)
	}
}

func (u *udpSession) recvLoop() {
	buf := make([]byte, 2048)
	for {
		_ = u.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := u.conn.Read(buf)
		if err != nil {
			u.mu.Lock()
			dead := u.dead
			idle := time.Since(u.lastRecv) > idleTimeout()
			u.mu.Unlock()
			if dead {
				return
			}
			if idle {
				u.kill(errors.New("udp idle timeout"))
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			u.kill(err)
			return
		}
		if !u.handleDatagram(append([]byte(nil), buf[:n]...)) {
			return
		}
	}
}

// deliverContiguousLocked moves the contiguous pending prefix into
// readQ, skipping out-of-band control markers. Delivery stops at
// the readQ cap (backpressure via rwnd); bytes are never dropped
// and a hole is never skipped. Returns true on FIN delivery.
func (u *udpSession) deliverContiguousLocked() bool {
	immediate := false
	for !u.recvFIN {
		p, ok := u.pending[u.expect]
		if !ok {
			break
		}
		if len(p.data) > 0 && u.readByt+len(p.data) > udpReadQCap {
			break
		}
		delete(u.pending, u.expect)
		u.pendByt -= len(p.data)
		u.expect++
		if len(p.data) > 0 {
			u.noteRecvBytesLocked(len(p.data), time.Now())
			u.readQ = append(u.readQ, p.data)
			u.readByt += len(p.data)
		}
		if p.fin {
			u.recvFIN = true
			u.finHole = time.Time{}
			u.finSeq = 0
			for s, q := range u.pending {
				u.pendByt -= len(q.data)
				delete(u.pending, s)
			}
			immediate = true
		}
	}
	if u.finSeq != 0 && u.expect > u.finSeq {
		u.finHole = time.Time{}
		u.finSeq = 0
	}
	return immediate
}

// parseMuxCtrlFrames splits a udpMuxCtrl payload (after the 24-byte
// prefix) into whole mux frames. Only control frame types for
// the direction are legal out of band: SYN is client-to-server,
// SYNACK/SYNFAIL are server-to-client, and DATA/FIN/UDPDG stay
// in the byte stream. The whole payload must be consumed by
// whole frames whose inner length matches the length prefix.
func parseMuxCtrlFrames(payload []byte, inbound bool) ([][]byte, bool) {
	var frames [][]byte
	for len(payload) > 0 {
		if len(payload) < 2 {
			return nil, false
		}
		ln := int(binary.BigEndian.Uint16(payload[:2]))
		if ln < muxFrameHdr || ln > muxMaxFrame || 2+ln > len(payload) {
			return nil, false
		}
		frame := payload[2 : 2+ln]
		if muxFrameHdr+int(binary.BigEndian.Uint16(frame[6:8])) != ln {
			return nil, false
		}
		if inbound {
			switch frame[4] {
			case muxRST, muxSYNACK, muxSYNFAIL, muxPING, muxPONG, muxWIN:
			default:
				return nil, false
			}
		} else {
			switch frame[4] {
			case muxSYN, muxRST, muxPING, muxPONG, muxWIN:
			default:
				return nil, false
			}
		}
		frames = append(frames, append([]byte(nil), frame...))
		payload = payload[2+ln:]
	}
	return frames, len(frames) > 0
}

// handleDatagram processes one authenticated datagram. Returns false
// when the session is finished (RST). Also used to replay datagrams
// buffered before the hello reply arrived.
func (u *udpSession) handleDatagram(dg []byte) bool {
	typ, seq, data, early, err := u.open(dg)
	if err != nil {
		return true
	}
	// Incoming sequence ceilings, as on the TCP record
	// path: a stream seq at or past the ceiling, or a
	// control counter at or past its ceiling, is rejected
	// before freshness, dedup, budget or credit state can
	// be moved by it. The sender terminates before the
	// ceiling, so such a datagram is never legitimate
	// session traffic.
	switch typ {
	case udpData, udpFIN, udpMuxCtrl:
		if seq >= seqCeiling {
			return true
		}
	case udpAck, udpStatus, udpRST, udpChall, udpUDPDG:
		if seq&((1<<56)-1) >= ctrlSeqCeiling {
			return true
		}
	}
	// Control freshness: monotonic counter per type, type bits must
	// match. Replayed control datagrams are dropped.
	switch typ {
	case udpAck, udpStatus, udpRST, udpChall:
		if byte(seq>>56) != typ {
			return true
		}
		// Payload length is validated before the counter is recorded,
		// so a malformed datagram cannot burn a freshness slot.
		switch typ {
		case udpAck:
			if len(data) != 24 {
				return true
			}
		case udpStatus:
			if len(data) != 1 {
				return true
			}
		case udpRST:
			if len(data) > 1 {
				return true
			}
		case udpChall:
			if len(data) != 16 {
				return true
			}
		}
		counter := seq & ((1 << 56) - 1)
		u.mu.Lock()
		if counter <= u.ctrlSeen[typ] {
			u.mu.Unlock()
			return true
		}
		u.ctrlSeen[typ] = counter
		u.mu.Unlock()
	case udpData, udpFIN:
		if (u.mode != modeUDPStream && u.mode != modeUDPMux) ||
			seq == 0 || seq>>56 != 0 ||
			len(data) < udpDataPrefix ||
			(typ == udpFIN && len(data) != udpDataPrefix) {
			return true
		}
	case udpMuxCtrl:
		if early || u.mode != modeUDPMux ||
			seq == 0 || seq>>56 != 0 ||
			len(data) < udpDataPrefix {
			return true
		}
	case udpUDPDG:
		if u.mode != modeUDPDgram ||
			byte(seq>>56) != udpUDPDG ||
			seq&((1<<56)-1) == 0 {
			return true
		}
		// The address form is judged before dedup and
		// credit, as on the mux carrier: a malformed
		// datagram must not burn its counter, refresh
		// liveness or retire the early keys for a
		// payload the delivery path would drop anyway.
		if _, host, port, n, err := parseAddr(data); err != nil ||
			host == "" || port < 1 || n >= len(data) {
			return true
		}
	default:
		// Hello, retry, path-response and unknown types
		// are not session datagrams.
		return true
	}
	// Liveness and FS proof credit only an accepted,
	// fresh datagram: a malformed, wrong-mode, duplicate
	// or replayed datagram must not refresh the idle
	// deadline or retire the early keys. Each case below
	// credits at its acceptance point.
	creditLocked := func() {
		u.lastRecv = time.Now()
		if !early && u.ks.hasEarlyS2C() {
			// First accepted FS datagram retires
			// the early keys.
			u.ks.retireEarly()
		}
	}
	u.mu.Lock()
	switch typ {
	case udpMuxCtrl:
		// Out-of-band mux control: reliable seq space, immediate
		// dispatch. A data hole ahead of it must not park WIN /
		// SYNACK / RST in the byte-stream pending queue.
		frames, ok := parseMuxCtrlFrames(data[udpDataPrefix:], true)
		if !ok {
			// A frame type not legal on this lane, or a
			// malformed length prefix, is a protocol
			// violation: nothing from the datagram is
			// dispatched and the session closes, on the
			// same terms the server applies.
			u.mu.Unlock()
			u.kill(errors.New("malformed mux control datagram"))
			return false
		}
		sendTs := binary.BigEndian.Uint32(data[0:4])
		ackNext := binary.BigEndian.Uint64(data[4:12])
		sack := binary.BigEndian.Uint64(data[12:20])
		rwnd := binary.BigEndian.Uint32(data[20:24])
		_, inPending := u.pending[seq]
		dup := seq < u.expect || inPending
		// Control sequenced after the session FIN,
		// delivered or parked, must not dispatch: a
		// SYNACK or WIN there acts on a half-closed
		// trunk whose cumulative ACK can never cover
		// it, on the same terms the server applies.
		if dup || u.recvFIN ||
			(u.finSeq != 0 && seq > u.finSeq) {
			if time.Since(u.lastDupAck) >= 10*time.Millisecond {
				u.lastDupAck = time.Now()
				u.scheduleAckLocked(true)
			}
			u.notifyLocked()
			u.mu.Unlock()
			return true
		}
		if len(u.pending) >= udpPendingMax && seq != u.expect {
			// Beyond the reorder cap: do not dispatch what we
			// cannot dedup/SACK; sender retransmits.
			u.scheduleAckLocked(true)
			u.notifyLocked()
			u.mu.Unlock()
			return true
		}
		creditLocked()
		u.lastEchoTs = sendTs
		u.processAckLocked(ackNext, sack, rwnd, 0)
		if seq > u.maxSeen {
			u.maxSeen = seq
		}
		u.pending[seq] = &udpPkt{seq: seq, ctrlDelivered: true}
		u.deliverContiguousLocked()
		u.scheduleAckLocked(true)
		u.notifyLocked()
		u.mu.Unlock()
		u.dispatchMuxCtrl(frames)
	case udpData, udpFIN:
		sendTs := binary.BigEndian.Uint32(data[0:4])
		ackNext := binary.BigEndian.Uint64(data[4:12])
		sack := binary.BigEndian.Uint64(data[12:20])
		rwnd := binary.BigEndian.Uint32(data[20:24])
		payload := data[udpDataPrefix:]
		// Dedup first: a duplicate, a datagram after FIN,
		// or one dropped beyond the reorder cap must not
		// reprocess its piggyback ACK or earn liveness
		// or FS-proof credit; only an accepted datagram
		// does.
		_, inPending := u.pending[seq]
		dup := seq < u.expect || inPending
		// A parked FIN bounds the stream the same way a
		// delivered one does: DATA sequenced after it
		// is never delivered, so it earns no credit,
		// no piggyback ACK processing, and no pending
		// slot a replay could use to crowd out the
		// gap fill ahead of the FIN.
		afterFIN := u.recvFIN ||
			(u.finSeq != 0 && seq > u.finSeq)
		accepted := !dup && !afterFIN &&
			(seq == u.expect || len(u.pending) < udpPendingMax &&
				u.pendByt+len(payload) <= udpReadQCap)
		if accepted && early {
			// The early budget is charged here, at
			// acceptance and under the lock, so a
			// duplicate or dropped early datagram
			// cannot burn it. The bound is judged
			// again at the charge: the peek at open
			// time is not the accounting.
			if u.earlyDgrams >= earlyMaxDgrams ||
				u.earlyBytes+len(payload) > earlyMaxBytes {
				accepted = false
			} else {
				u.earlyDgrams++
				u.earlyBytes += len(payload)
			}
		}
		if accepted {
			creditLocked()
			if !early {
				// Early acceptance covers DATA only:
				// the piggyback ACK fields and the
				// echo timestamp in an early datagram
				// are not acted on, so early-key
				// traffic cannot retire sent data,
				// move the receive window, or steer
				// RTT sampling.
				u.lastEchoTs = sendTs
				u.processAckLocked(ackNext, sack, rwnd, 0)
			}
			if seq > u.maxSeen {
				u.maxSeen = seq
			}
		}
		immediate := false
		dupAck := false
		switch {
		case dup:
			dupAck = true
		case afterFIN:
			// DATA after FIN, delivered or parked,
			// is never delivered.
			dupAck = true
		case accepted:
			u.pending[seq] = &udpPkt{seq: seq, data: append([]byte(nil), payload...), fin: typ == udpFIN}
			u.pendByt += len(payload)
			if typ == udpFIN && seq > u.expect {
				if u.finHole.IsZero() {
					u.finHole = time.Now()
				}
				if u.finSeq == 0 || seq < u.finSeq {
					u.finSeq = seq
				}
				// Anything already parked beyond
				// this FIN is discarded now, not
				// held against the reorder cap
				// until the FIN delivers.
				for s, q := range u.pending {
					if s > u.finSeq {
						u.pendByt -= len(q.data)
						delete(u.pending, s)
					}
				}
			}
			if seq > u.expect {
				immediate = true // gap
			}
		default:
			immediate = true // dropped beyond cap; SACK still reports
		}
		if u.deliverContiguousLocked() {
			immediate = true
		}
		u.dataSinceAck++
		if dupAck {
			// Rate-limit duplicate-triggered ACKs.
			if time.Since(u.lastDupAck) >= 10*time.Millisecond {
				u.lastDupAck = time.Now()
				u.scheduleAckLocked(true)
			}
		} else if immediate || u.dataSinceAck >= 2 {
			u.scheduleAckLocked(true)
		} else {
			u.scheduleAckLocked(false)
		}
		u.notifyLocked()
		u.mu.Unlock()
	case udpAck:
		creditLocked()
		u.processAckLocked(binary.BigEndian.Uint64(data[0:8]),
			binary.BigEndian.Uint64(data[8:16]),
			binary.BigEndian.Uint32(data[16:20]),
			binary.BigEndian.Uint32(data[20:24]))
		u.mu.Unlock()
	case udpStatus:
		creditLocked()
		code := data[0]
		if code != 0 {
			code = clampStatus(code)
		}
		select {
		case u.statusCh <- code:
		default:
		}
		u.mu.Unlock()
		// FS proof immediately on STATUS, even with no app data.
		u.sendAck()
	case udpRST:
		creditLocked()
		code := byte(1)
		if len(data) == 1 {
			code = clampStatus(data[0])
		}
		select {
		case u.statusCh <- code:
		default:
		}
		u.mu.Unlock()
		u.kill(&statusError{code: code})
		return false
	case udpChall:
		creditLocked()
		// Answer only from the pinned peer (connected socket) and at
		// most once per second; freshness was checked above.
		if time.Since(u.lastChall) < time.Second {
			u.mu.Unlock()
			return true
		}
		u.lastChall = time.Now()
		nonce := append([]byte(nil), data...)
		u.mu.Unlock()
		u.ctrlWriteMu.Lock()
		dg := u.seal(udpPathResp, u.nextCtrlSeq(), nonce, false)
		_, _ = u.conn.Write(dg)
		u.ctrlWriteMu.Unlock()
	case udpUDPDG:
		counter := seq & ((1 << 56) - 1)
		// Dedup window is 1024 counters behind the highest seen;
		// anything at or below that floor is rejected as ancient.
		if u.dgMaxSeen > 1024 && counter <= u.dgMaxSeen-1024 {
			u.mu.Unlock()
			return true
		}
		if u.dgSeen[counter] {
			u.mu.Unlock()
			return true
		}
		creditLocked()
		u.dgSeen[counter] = true
		if counter > u.dgMaxSeen {
			u.dgMaxSeen = counter
			if u.dgMaxSeen > 1024 {
				for s := range u.dgSeen {
					if s <= u.dgMaxSeen-1024 {
						delete(u.dgSeen, s)
					}
				}
			}
		}
		u.mu.Unlock()
		if h := u.getDGHandler(); h != nil {
			h(data)
		}
	default:
		u.mu.Unlock()
	}
	return true
}

// exemptAllowedLocked reports whether one pacing-exempt
// packet may spend from the aggregate bucket.
// Non-essential packets stop at the essential reserve.
// The essential form reports whether any of the reserve
// or its bounded overdraw remains; the sender loop gates
// a first essential transmission on its wire size and on
// the waiting lanes instead, so the debt after the packet
// stays within the reserve.
func (u *udpSession) exemptAllowedLocked(essentialFirst bool, reserve float64) bool {
	if essentialFirst {
		return u.exemptTokens > -reserve
	}
	return u.exemptTokens > reserve
}

// exemptDroppableAllowedLocked reports whether a droppable
// urgent packet of about wire bytes may spend from the
// aggregate bucket: it must leave the essential reserve
// plus the retransmit reserve behind, so a steady droppable
// stream cannot skim refill increments ahead of loss
// recovery. A full bucket is the exception: waiting gains
// no tokens there, and the refill increments after the
// spend reach the retransmit lane first because the
// droppable gate stays closed until the reserves refill.
func (u *udpSession) exemptDroppableAllowedLocked(reserve, burst, wire float64) bool {
	if u.exemptTokens >= burst {
		return true
	}
	return u.exemptTokens-wire >=
		reserve+ccRetransmitReserve(burst, reserve)
}

// wireEstimate is the sealed size estimate used by the exempt
// gates before a packet is sealed. It charges the same
// maximum on-wire length as the urgent bound: a fixed
// padding allowance undercharges mid-size and large packets,
// whose padding draw can reach several hundred bytes, and
// lets the exempt lanes spend tokens the sealed datagram
// then exceeds. A retransmit already sealed reports its size.
func (p *udpPkt) wireEstimate() float64 {
	if len(p.sealed) > 0 {
		return float64(len(p.sealed))
	}
	return float64(urgentWireLen(len(p.data)))
}

// droppableWireEstimate is the droppable share estimate of
// an urgent packet: the whole wire estimate for any packet
// carrying droppable frames, droppable-only or mixed with
// essential frames, and zero for essential-only and data
// packets. Charging a mixed packet only its droppable
// payload share would let the prefix and padding overhead
// of a small WIN frame ride the essential lane at a
// fraction of its wire cost.
func (p *udpPkt) droppableWireEstimate() float64 {
	if !p.urgent || p.dropByt <= 0 {
		return 0
	}
	return p.wireEstimate()
}

// droppableShareCharge is the droppable share bucket charge
// for a sealed urgent packet: the whole sealed length for
// any packet carrying droppable frames.
func (p *udpPkt) droppableShareCharge(sealedLen int) float64 {
	if !p.urgent || p.dropByt <= 0 {
		return 0
	}
	return float64(sealedLen)
}

// laneTurns is the alternation state between the exempt
// lanes, snapshotted before a sender pass so a failed
// write can roll back the turns its packet tentatively
// served or consumed.
type laneTurns struct {
	droppableReserveServed bool
	essentialDroppableDone bool
	essentialRetxDone      bool
	essentialDataDone      bool
	essentialTurnFor       uint64
	winTurnFor             uint64
}

func (u *udpSession) laneTurnsLocked() laneTurns {
	return laneTurns{
		droppableReserveServed: u.droppableReserveServed,
		essentialDroppableDone: u.essentialDroppableDone,
		essentialRetxDone:      u.essentialRetxDone,
		essentialDataDone:      u.essentialDataDone,
		essentialTurnFor:       u.essentialTurnFor,
		winTurnFor:             u.winTurnFor,
	}
}

func (u *udpSession) setLaneTurnsLocked(t laneTurns) {
	u.droppableReserveServed = t.droppableReserveServed
	u.essentialDroppableDone = t.essentialDroppableDone
	u.essentialRetxDone = t.essentialRetxDone
	u.essentialDataDone = t.essentialDataDone
	u.essentialTurnFor = t.essentialTurnFor
	u.winTurnFor = t.winTurnFor
}

// sendTransition is one selected packet's effect on the
// lane alternation state. Selection applies it tentatively
// so later packets in the same pass gate against it; if
// the write fails, the pass restores the snapshot and
// replays only the transitions of packets that reached
// the wire, so a served turn is never credited to a
// packet that was not sent.
type sendTransition struct {
	serveDroppable    bool
	retxSend          bool
	essentialLane     int // 1 droppable, 2 retransmit, 3 data
	essentialFirst    bool
	essentialTurnFor  uint64
	winTurnFor        uint64
	fastRetx          bool
	persistProbe      bool
	tailProbe         bool
	prevLastPersist   time.Time
	prevLastTailProbe time.Time
}

func (u *udpSession) applySendTransitionLocked(tr sendTransition) {
	if tr.serveDroppable {
		u.droppableReserveServed = true
	}
	// A WIN retransmission both retransmits and serves the
	// reserve turn for the next retransmission; it must not
	// consume the turn it just served.
	if tr.retxSend && !tr.serveDroppable {
		u.droppableReserveServed = false
	}
	switch tr.essentialLane {
	case 1:
		u.essentialDroppableDone = true
	case 2:
		u.essentialRetxDone = true
	case 3:
		u.essentialDataDone = true
	}
	if tr.essentialFirst {
		u.essentialDroppableDone = false
		u.essentialRetxDone = false
		u.essentialDataDone = false
		if tr.essentialTurnFor != 0 {
			u.essentialTurnFor = tr.essentialTurnFor
		}
	}
	if tr.winTurnFor != 0 {
		u.winTurnFor = tr.winTurnFor
	}
}

func (u *udpSession) sendLoop() {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-u.wake:
		}
		u.mu.Lock()
		if u.dead {
			u.mu.Unlock()
			return
		}
		now := time.Now()
		if u.ks.hasEarlyS2C() && now.After(u.earlyUntil) {
			u.ks.retireEarly()
		}
		// Retry budget: first-sent age of the oldest unacked segment;
		// retransmits do not reset it.
		var oldest *udpPkt
		for _, seq := range u.seqOrder[u.orderHead:] {
			if p := u.unacked[seq]; p != nil && !p.firstSent.IsZero() {
				oldest = p
				break
			}
		}
		if oldest != nil && now.Sub(oldest.firstSent) > 30*time.Second && oldest.retries > 0 {
			u.mu.Unlock()
			u.sendRST(1)
			u.kill(errors.New("udp retry budget exhausted"))
			return
		}
		// FIN parked behind a hole older than 4*RTO: reset rather
		// than splice or hang. A parked FIN whose expect sequence is
		// already buffered is behind local backpressure (readQ cap),
		// not a network hole; that never resets.
		if !u.recvFIN && u.finSeq > u.expect {
			if _, buffered := u.pending[u.expect]; buffered {
				u.finHole = time.Time{}
			} else if u.finHole.IsZero() {
				u.finHole = now
			}
		}
		if !u.finHole.IsZero() && !u.recvFIN && now.Sub(u.finHole) > 4*u.rtoLocked() {
			u.mu.Unlock()
			u.sendRST(1)
			u.kill(errors.New("udp FIN behind unfilled hole"))
			return
		}
		needAck := u.ackPending && !now.Before(u.ackDue)
		u.ageCCLocked(now)
		// Pacer refill at the estimated bottleneck rate.
		rate := u.paceRateLocked()
		burst := u.paceBurstLocked(now, rate)
		u.tokens += rate * now.Sub(u.lastPace).Seconds()
		if u.tokens > burst {
			u.tokens = burst
		}
		u.lastPace = now
		// All pacing-exempt traffic shares one aggregate
		// bucket refilling at the exempt share of the
		// pacing rate (floored at that share of one packet
		// per second, so recovery and credit return never
		// stall outright), with a burst scaled to the rate
		// and bounded by the window. Separate per-lane
		// buckets would each refill at the full rate,
		// letting urgent control, essential control, and
		// retransmits flood the bottleneck in combination
		// and starve new data; mass loss must not dump
		// every unacked packet at once either.
		exemptRate := ccBudgetRate(rate)
		exemptBurst := ccExemptBurst(rate, u.cwnd)
		essentialReserve := ccEssentialReserve(exemptBurst)
		if u.exemptLast.IsZero() {
			u.exemptTokens = exemptBurst
		} else {
			u.exemptTokens += exemptRate * now.Sub(u.exemptLast).Seconds()
			if u.exemptTokens > exemptBurst {
				u.exemptTokens = exemptBurst
			}
		}
		u.exemptLast = now
		// Droppable urgent traffic also spends from a
		// share bucket refilling at half the pacing rate,
		// on top of the aggregate bucket: the aggregate
		// refill alone would let a packed droppable
		// stream, picked ahead of retransmits and new
		// data, skim the exempt share.
		droppableBurst := ccDroppableBurst(rate)
		if u.droppableLast.IsZero() {
			u.droppableTokens = droppableBurst
		} else {
			u.droppableTokens += ccDroppableRate(rate) *
				now.Sub(u.droppableLast).Seconds()
			if u.droppableTokens > droppableBurst {
				u.droppableTokens = droppableBurst
			}
		}
		u.droppableLast = now
		u.clampBucketDebtLocked(rate)
		// Pick packets in priority order: fast retransmits,
		// urgent control, RTO retransmits, then new data within
		// min(cwnd, rwnd, inflight cap). Iteration follows the
		// allocation-ordered seq list; no per-tick sort.
		inflight := u.inflightByt
		window, persistProbe := u.dataWindowLocked(now)
		rto := u.rtoLocked()
		var fastRetx, urgentDue, rtoRetx, newData []*udpPkt
		var persistPkt *udpPkt
		for _, seq := range u.seqOrder[u.orderHead:] {
			p := u.unacked[seq]
			if p == nil {
				continue
			}
			switch {
			case u.retxNow[seq]:
				// The flag is cleared only when the packet is
				// actually sent; a pacer drop must not consume it.
				fastRetx = append(fastRetx, p)
			case p.sentAt.IsZero() && p.urgent:
				urgentDue = append(urgentDue, p)
			case p.sentAt.IsZero():
				if inflight+len(p.data)+udpDataPrefix <= window ||
					(inflight == 0 && window > 0) || persistProbe {
					newData = append(newData, p)
					inflight += len(p.data) + udpDataPrefix
					if persistProbe {
						persistProbe = false
						persistPkt = p
					}
				}
			default:
				backoff := rto << min(p.retries, 4)
				if now.Sub(p.sentAt) > backoff {
					rtoRetx = append(rtoRetx, p)
				}
			}
		}
		toSend := make([]*udpPkt, 0, len(fastRetx)+len(urgentDue)+len(rtoRetx)+len(newData))
		toSend = append(toSend, fastRetx...)
		toSend = append(toSend, urgentDue...)
		toSend = append(toSend, rtoRetx...)
		toSend = append(toSend, newData...)
		// Tail-loss probe: single transmitted unacked packet, probe
		// at 2*SRTT. Never probes an unsent packet, and never while
		// rwnd is closed (the persist probe covers that case).
		var tailProbe *udpPkt
		if len(toSend) == 0 && len(u.unacked) == 1 && oldest != nil &&
			!oldest.sentAt.IsZero() && u.rwndRemote > 0 && u.srtt > 0 &&
			now.Sub(oldest.sentAt) > 2*u.srtt &&
			now.Sub(u.lastTailProbe) > rto {
			tailProbe = oldest
			toSend = append(toSend, oldest)
		}
		type sendItem struct {
			p          *udpPkt
			dg         []byte
			first      bool
			exempt     bool
			droppable  float64 // droppable share charge, for rollback
			prevSentAt time.Time
			transition sendTransition
			// notes snapshots the packet's routing
			// custody under the lock: the write
			// loop runs unlocked, and teardown
			// clears the packet's slice under the
			// lock while a pass is in flight.
			notes []*dgNote
		}
		var dgrams []sendItem
		pacerBlocked := false
		// Pacer debt floor: exempt packets always go out, but
		// debt beyond the floor is forgiven instead of deducted,
		// so retransmit/urgent bursts cannot starve new data
		// for seconds while tokens refill from deep negative.
		debtFloor := ccDebtFloor(rate)
		spaceFreed := false
		// Ordering barrier: the lowest unsent essential
		// control packet (SYN/RST) holds back first
		// transmissions allocated after it. The writer queues
		// essential control before the data gathered with it,
		// so sequence order is frame order; without the
		// barrier an aggregate-budget deferral of the SYN
		// packet would let paced DATA for the new stream
		// reach the wire first. Retransmissions already
		// transmitted once are not held.
		var barrierSeq uint64
		for _, seq := range u.seqOrder[u.orderHead:] {
			if p := u.unacked[seq]; p != nil && p.urgent &&
				p.essential && p.sentAt.IsZero() {
				barrierSeq = seq
				break
			}
		}
		// Waiting lanes in this pass reserve room in the
		// aggregate bucket against the lanes picked ahead
		// of them. A queued droppable first transmission,
		// share-affordable or not, and a share-affordable
		// droppable retransmission reserve the droppable
		// floor against every retransmit, fast and RTO
		// alike: retransmits would otherwise skim every
		// refill increment down to the essential reserve
		// while the share bucket refills, so the aggregate
		// bucket never reaches the level a droppable WIN
		// packet needs and credit return starves behind
		// loss recovery, whichever retransmit timer fired.
		// Droppable, retransmit, and data packets reserve
		// against essential control the same way, so a
		// continuous essential stream cannot overdraw
		// the bucket and keep every other lane below
		// its gate. Packets held by the essential
		// barrier do not reserve against it: they
		// cannot send until the essential queue ahead
		// of them drains, so reserving for them would
		// deadlock that queue. At the pacing floor a
		// maximum essential packet leaving the reserve
		// behind needs more than the whole burst cap,
		// so a WIN packet behind the barrier reserving
		// the reserve would hold the essential packet
		// forever while the barrier holds the WIN
		// packet. Once the essential packet sends,
		// the WIN packet is no longer barrier-held
		// and reserves against the next essential
		// packet normally. Alternation state clears
		// when a lane it protects is no longer
		// waiting, so a served turn cannot be spent
		// by a later, unrelated queue. The protected
		// droppable packet is the oldest queued
		// droppable first transmission, or the oldest
		// due droppable retransmission when no first
		// transmission waits: essential control gets
		// one turn against it, and droppable first
		// transmissions get one turn against a waiting
		// retransmission, regardless of packet sizes,
		// so small packets in either lane cannot skim
		// the refill increments a maximum packet in
		// the other lane needs to become affordable.
		droppableWaiting, retxWaiting := false, false
		droppableQueued, droppableRetxWaiting := false, false
		essentialWaiting, dataWaiting := false, false
		// The oldest waiting WIN packet, first
		// transmission or due retransmission, droppable-
		// only or mixed, is protected: droppable packets
		// send in WIN-first order within each lane, and
		// other droppable-carrying packets get one turn
		// against it before they must leave its whole
		// allocation in both buckets. Allocation order
		// alone let older small PING/PONG retransmissions
		// and a continuing PING/PONG first-transmission
		// supply alternate turns with each other, each
		// skimming refill increments below the near-full
		// buckets a maximum WIN packet needs, for as long
		// as the supply lasted.
		var winSeq uint64
		var winWire float64
		var winFirstSeq, winRetxSeq uint64
		var nonWinFirstSeq, nonWinRetxSeq uint64
		var droppableFirstSeq, droppableRetxSeq uint64
		noteWin := func(p *udpPkt) {
			if p.win && p.dropByt > 0 &&
				(winSeq == 0 || p.seq < winSeq) {
				winSeq = p.seq
				winWire = p.droppableWireEstimate()
			}
		}
		for _, p := range toSend {
			barrierHeld := barrierSeq != 0 &&
				p.seq > barrierSeq && p.sentAt.IsZero()
			switch {
			case p.urgent && !p.essential:
				// Essential control and retransmits
				// reserve against a queued droppable
				// packet even before its share bucket
				// affords it, so neither bucket is
				// skimmed back down while the share
				// refill arrives.
				if barrierHeld {
					continue
				}
				droppableQueued = true
				noteWin(p)
				if p.sentAt.IsZero() {
					if p.win {
						if winFirstSeq == 0 ||
							p.seq < winFirstSeq {
							winFirstSeq = p.seq
						}
					} else if nonWinFirstSeq == 0 ||
						p.seq < nonWinFirstSeq {
						nonWinFirstSeq = p.seq
					}
				} else {
					droppableRetxWaiting = true
					if p.win {
						if winRetxSeq == 0 ||
							p.seq < winRetxSeq {
							winRetxSeq = p.seq
						}
					} else if nonWinRetxSeq == 0 ||
						p.seq < nonWinRetxSeq {
						nonWinRetxSeq = p.seq
					}
				}
				if u.droppableTokens >=
					p.droppableWireEstimate() {
					droppableWaiting = true
				}
			case p.urgent && p.essential && p.sentAt.IsZero():
				essentialWaiting = true
				// A mixed WIN packet at the barrier can
				// send next and is protected like a
				// droppable-only WIN packet. Behind the
				// barrier it cannot send yet, so it does
				// not reserve against the barrier packet.
				if p.seq == barrierSeq {
					noteWin(p)
				}
			case !p.sentAt.IsZero():
				// Data and essential retransmits alike
				// spend above the essential reserve
				// and reserve against essential
				// control and the droppable floor. A
				// mixed retransmission also waits in
				// the droppable lane: it charges the
				// share bucket and orders with the
				// other droppable retransmissions.
				retxWaiting = true
				if p.urgent && p.dropByt > 0 {
					droppableRetxWaiting = true
					noteWin(p)
					if p.win {
						if winRetxSeq == 0 ||
							p.seq < winRetxSeq {
							winRetxSeq = p.seq
						}
					} else if nonWinRetxSeq == 0 ||
						p.seq < nonWinRetxSeq {
						nonWinRetxSeq = p.seq
					}
					if u.droppableTokens >=
						p.droppableWireEstimate() {
						droppableWaiting = true
					}
				}
			case !p.urgent && p.sentAt.IsZero() && !barrierHeld:
				dataWaiting = true
			}
		}
		// Droppable lanes send WIN packets ahead of older
		// non-WIN packets, allocation order within each
		// class, so a protected WIN packet is never held
		// behind the small packets its reserve blocks.
		droppableFirstSeq = nonWinFirstSeq
		if winFirstSeq != 0 {
			droppableFirstSeq = winFirstSeq
		}
		droppableRetxSeq = nonWinRetxSeq
		if winRetxSeq != 0 {
			droppableRetxSeq = winRetxSeq
		}
		anyRetxWaiting := retxWaiting || droppableRetxWaiting
		// The protected packet is the waiting WIN packet
		// when one waits, else the oldest queued
		// droppable packet, first transmission or
		// retransmission: a turn spent while both wait
		// counts against both, so the turn does not
		// reset when the first transmission sends and
		// the retransmission is still waiting.
		protectedDroppableSeq := winSeq
		if protectedDroppableSeq == 0 {
			protectedDroppableSeq = droppableFirstSeq
			if droppableRetxSeq != 0 &&
				(protectedDroppableSeq == 0 ||
					droppableRetxSeq < protectedDroppableSeq) {
				protectedDroppableSeq = droppableRetxSeq
			}
		}
		if !anyRetxWaiting {
			u.droppableReserveServed = false
		}
		if !essentialWaiting || !droppableQueued {
			u.essentialDroppableDone = false
		}
		if !essentialWaiting || !retxWaiting {
			u.essentialRetxDone = false
		}
		if !essentialWaiting || !dataWaiting {
			u.essentialDataDone = false
		}
		turnsBefore := u.laneTurnsLocked()
		// essentialAllowed is the aggregate gate for a
		// first essential transmission of about wire
		// bytes. The charge may overdraw the bucket by
		// at most the essential reserve, measured after
		// the packet, so essential debt is bounded by
		// the reserve itself rather than the reserve
		// plus a packet. While a droppable, retransmit,
		// or data lane waits and has not had a send of
		// its own since essential control started
		// waiting, the packet must instead leave that
		// lane's gate affordable: the droppable floor
		// for a share-affordable droppable packet, the
		// essential reserve for any other waiting
		// lane. Each lane's turn is its own: a data
		// or PING send does not serve a waiting WIN
		// packet, so alternating data and essential
		// sends cannot pin credit return below its
		// gate.
		essentialAllowed := func(wire float64) bool {
			if (droppableQueued && !u.essentialDroppableDone) ||
				(retxWaiting && !u.essentialRetxDone) ||
				(dataWaiting && !u.essentialDataDone) {
				if droppableWaiting &&
					!u.essentialDroppableDone {
					return u.exemptTokens-wire >=
						ccAckExemptFloor(exemptBurst,
							essentialReserve)
				}
				return u.exemptTokens-wire > essentialReserve
			}
			return u.exemptTokens-wire >= -essentialReserve
		}
		// winGateAllows reports whether a droppable-
		// carrying packet other than the protected WIN
		// packet may spend from the buckets while that
		// WIN packet waits: once per WIN packet as its
		// turn, and after that only from surplus that
		// leaves the WIN packet's share charge and its
		// aggregate gate both affordable. The WIN packet
		// therefore reaches its gates within one small
		// packet's refill of the buckets filling, however
		// large the competing droppable supply is.
		winGateAllows := func(p *udpPkt, wire float64) bool {
			if winSeq == 0 || p.seq == winSeq {
				return true
			}
			// The turn is spent only while the WIN
			// packet cannot send yet; once its gates
			// are affordable, competing packets send
			// only from surplus so they cannot push it
			// back below its gates.
			winAffordable := u.droppableTokens >= winWire &&
				u.exemptDroppableAllowedLocked(
					essentialReserve, exemptBurst, winWire)
			if u.winTurnFor != winSeq && !winAffordable {
				return true
			}
			if u.droppableTokens-wire < winWire {
				return false
			}
			after := u.exemptTokens - p.wireEstimate()
			return after >= exemptBurst ||
				after-winWire >= essentialReserve+
					ccRetransmitReserve(exemptBurst,
						essentialReserve)
		}
		for _, p := range toSend {
			essentialFirst := p.urgent && p.sentAt.IsZero() && p.essential
			exempt := p.urgent || !p.sentAt.IsZero()
			// Droppable control respects the share bucket and
			// the aggregate reserves on retransmission as
			// well as first transmission: a droppable packet
			// that escapes both lanes by being retransmitted
			// can skim the exempt share indefinitely. It is
			// deferred until both lanes afford it, never
			// blocking essential control, which is gated
			// only by the aggregate reserve.
			droppableOnly := p.urgent && !p.essential
			mixed := p.urgent && p.essential && p.dropByt > 0
			if barrierSeq != 0 && p.seq > barrierSeq &&
				p.sentAt.IsZero() && !essentialFirst {
				continue
			}
			if essentialFirst && p.seq != barrierSeq {
				// Essential first transmissions send
				// in allocation order: a small RST
				// packet behind a maximum essential
				// barrier packet, spending each
				// refill increment the barrier packet
				// needs to reach its gate, would hold
				// the barrier, and every first
				// transmission behind it, indefinitely
				// under essential churn.
				continue
			}
			if essentialFirst && protectedDroppableSeq != 0 &&
				protectedDroppableSeq != p.seq &&
				u.essentialTurnFor == protectedDroppableSeq {
				// Essential control has had its turn
				// against the protected droppable
				// packet; further essential packets
				// wait until it sends, so small
				// essential packets cannot skim the
				// refill above the reserve while a
				// maximum droppable packet waits for
				// both buckets to fill.
				continue
			}
			if droppableOnly {
				// Droppable first transmissions send in
				// WIN-first allocation order, and a
				// droppable retransmit waits behind a
				// queued droppable first transmission: a small
				// PING or PONG packet, first or
				// retransmitted, spending share and
				// aggregate refill increments ahead of
				// a packed WIN packet keeps the WIN
				// packet below both its gates for as
				// long as the small packets keep
				// arriving. The waiting first
				// transmission sends once both buckets
				// refill to it, serves the reserve,
				// and the retransmit then proceeds in
				// turn instead of starving behind an
				// endless first-transmission queue.
				// Once the reserve is served, further
				// droppable first transmissions wait
				// for that retransmit turn: a stream
				// of small PING/PONG first
				// transmissions, each affordable long
				// before a maximum WIN retransmission
				// reaches both its gates, would
				// otherwise skim the share bucket on
				// every cycle and the retransmission
				// would never become affordable.
				// The oldest non-WIN packet in each lane
				// may still take the one turn against a
				// waiting WIN packet, or send from
				// surplus above its allocation; the WIN
				// gate below decides. A WIN packet itself
				// is never held by the reserve turn or by
				// older non-WIN packets in either lane.
				winCandidate := winSeq != 0 && p.seq != winSeq &&
					((p.sentAt.IsZero() && p.seq == nonWinFirstSeq) ||
						(!p.sentAt.IsZero() && p.seq == nonWinRetxSeq))
				if p.sentAt.IsZero() &&
					((p.seq != droppableFirstSeq && !winCandidate) ||
						(!p.win && u.droppableReserveServed &&
							anyRetxWaiting)) {
					continue
				}
				if !p.sentAt.IsZero() && !p.win &&
					droppableFirstSeq != 0 &&
					!u.droppableReserveServed && !winCandidate {
					continue
				}
				// Droppable retransmissions also send in
				// allocation order within their class: a
				// small PING/PONG retransmission spending
				// share and aggregate refill ahead of a
				// maximum WIN retransmission keeps the
				// WIN packet below both gates on every
				// cycle.
				if !p.sentAt.IsZero() && droppableRetxSeq != 0 &&
					p.seq != droppableRetxSeq && !winCandidate {
					continue
				}
				// Droppable control leaves the retransmit
				// reserve as well as the essential reserve,
				// and spends from its share bucket. The
				// packet is sealed only once admitted, so
				// its ACK snapshot stays fresh while queued.
				wire := p.droppableWireEstimate()
				if u.droppableTokens < wire ||
					!u.exemptDroppableAllowedLocked(
						essentialReserve, exemptBurst, wire) ||
					!winGateAllows(p, wire) {
					continue
				}
			} else if mixed && p.sentAt.IsZero() {
				// Essential frames packed with droppable
				// frames do not carry the droppable
				// payload past its lanes: the packet is
				// admitted on the essential aggregate gate
				// and the droppable share gate for its
				// whole wire length, and both buckets are
				// charged below. An overdraw bound instead
				// of the share gate let a mixed packet
				// spend a full share bucket it did not
				// hold, pinning the bucket in debt ahead
				// of a waiting WIN packet. Essential-only
				// packets are never gated by the share.
				// The share burst floor is one maximum
				// datagram, so the packet always becomes
				// affordable within one refill.
				dropWire := p.droppableWireEstimate()
				if !essentialAllowed(p.wireEstimate()) ||
					u.droppableTokens < dropWire ||
					!winGateAllows(p, dropWire) {
					continue
				}
			} else if mixed && !p.sentAt.IsZero() {
				// A mixed packet retransmission is gated
				// like a droppable-only retransmission:
				// the whole wire length against the share
				// bucket, the aggregate reserves left
				// behind, and the waiting WIN packet's
				// allocation. Gating it on the essential
				// reserve alone, with only its droppable
				// payload share charged, let WIN credit
				// packed with essential frames ride the
				// essential lane at a fraction of its
				// wire cost on every retransmission cycle
				// and skim refill increments ahead of a
				// droppable-only WIN packet. It also
				// orders with the droppable lane: behind
				// a queued droppable first transmission
				// until the reserve is served, and in
				// allocation order within its class,
				// except for the one turn against a
				// waiting WIN packet.
				winCandidate := winSeq != 0 && p.seq != winSeq &&
					p.seq == nonWinRetxSeq
				if !p.win && droppableFirstSeq != 0 &&
					!u.droppableReserveServed && !winCandidate {
					continue
				}
				if droppableRetxSeq != 0 &&
					p.seq != droppableRetxSeq && !winCandidate {
					continue
				}
				dropWire := p.droppableWireEstimate()
				if u.droppableTokens < dropWire ||
					!u.exemptDroppableAllowedLocked(
						essentialReserve, exemptBurst, dropWire) ||
					!winGateAllows(p, dropWire) {
					continue
				}
			} else if essentialFirst && !essentialAllowed(p.wireEstimate()) {
				continue
			} else if exempt && !essentialFirst &&
				!u.exemptAllowedLocked(false, essentialReserve) {
				// Aggregate budget exhausted (down to the
				// essential reserve, or past its debt bound
				// for essential packets): the packet stays
				// queued for the next tick, never shed.
				continue
			}
			if !droppableOnly && !essentialFirst && p.dropByt == 0 &&
				!p.sentAt.IsZero() &&
				(droppableWaiting || droppableFirstSeq != 0 ||
					winSeq != 0) &&
				!u.droppableReserveServed {
				// Every retransmit, fast, RTO, tail
				// probe, and essential alike, leaves
				// the droppable gate affordable while
				// a droppable packet waits: the
				// essential reserve, the retransmit
				// reserve above it, and one maximum
				// datagram for a droppable packet. On
				// a slow link that floor exceeds the
				// whole bucket, so the retransmit
				// waits for the waiting droppable
				// packet to send from a full bucket;
				// that send serves the reserve, and
				// the retransmit proceeds in the same
				// pass when it is picked after urgent
				// control, or the next pass when it is
				// picked ahead of it, instead of
				// waiting behind an endless droppable
				// queue.
				if u.exemptTokens-p.wireEstimate() <
					ccAckExemptFloor(exemptBurst, essentialReserve) {
					continue
				}
			}
			if p.sealed == nil {
				typ := byte(udpData)
				if p.fin {
					typ = udpFIN
				}
				if p.urgent {
					typ = udpMuxCtrl
				}
				u.mu.Unlock()
				data := u.dataWithPrefix(p)
				u.mu.Lock()
				if u.dead {
					u.mu.Unlock()
					return
				}
				p.sealed = u.seal(typ, p.seq, data, false)
				if p.sealed == nil {
					continue
				}
			}
			// Retransmits and urgent control packets are exempt
			// from pacing: a collapsed rate estimate must not
			// starve loss recovery or credit return, either of
			// which stalls the stream. A pacer-blocked data
			// packet does not stop the loop.
			if pacerBlocked && !exempt {
				continue
			}
			if !exempt && u.tokens < float64(len(p.sealed)) {
				pacerBlocked = true
				continue
			}
			u.tokens -= float64(len(p.sealed))
			if exempt && u.tokens < debtFloor {
				u.tokens = debtFloor
			}
			if exempt {
				u.exemptTokens -= float64(len(p.sealed))
			}
			// The droppable share is charged for droppable
			// first transmissions, droppable
			// retransmissions, and the droppable portion
			// of mixed packets; the aggregate bucket above
			// is charged the whole packet in every case.
			dropCharge := p.droppableShareCharge(len(p.sealed))
			u.droppableTokens -= dropCharge
			transition := sendTransition{
				fastRetx:          u.retxNow[p.seq],
				persistProbe:      p == persistPkt,
				tailProbe:         p == tailProbe,
				prevLastPersist:   u.lastPersist,
				prevLastTailProbe: u.lastTailProbe,
			}
			delete(u.retxNow, p.seq)
			if p == persistPkt {
				u.lastPersist = now
			}
			if p == tailProbe {
				u.lastTailProbe = now
				u.lossEventLocked()
			}
			item := sendItem{p: p, dg: p.sealed, first: p.sentAt.IsZero(),
				exempt: exempt, droppable: dropCharge,
				prevSentAt: p.sentAt}
			// Alternation turns: a droppable first
			// send serves the reserve a waiting
			// retransmit was holding for it, and
			// that retransmit consumes the turn. A
			// PING or PONG send does not serve the
			// reserve while a WIN packet still
			// waits behind it. Each lane waiting
			// against essential control is served
			// only by a send in that lane, and the
			// essential send consumes every turn and
			// spends its one turn against the
			// protected droppable packet. Each lane
			// therefore progresses in turn against a
			// continuous stream in another lane
			// instead of starving or skimming
			// indefinitely. The transition is
			// recorded on the item so a failed write
			// rolls the turn back with the packet.
			// A WIN-carrying send serves the reserve in
			// every form it can take: droppable-only first
			// transmission, mixed essential+WIN first
			// transmission, and WIN retransmission.
			// Serving only the droppable-only first form
			// let mixed WIN churn, or a WIN retransmission
			// supply, keep the reserve unserved forever:
			// on a slow link the droppable floor exceeds
			// the whole exempt burst, so data and
			// essential retransmissions could never leave
			// it affordable and starved to the retry
			// deadline. A non-WIN droppable first send
			// serves only when no WIN packet waits.
			if anyRetxWaiting &&
				((droppableOnly && item.first &&
					(p.win || winSeq == 0)) ||
					(p.urgent && p.win && p.dropByt > 0)) {
				transition.serveDroppable = true
			}
			transition.retxSend = !item.first
			if winSeq != 0 && p.seq != winSeq &&
				p.urgent && p.dropByt > 0 {
				transition.winTurnFor = winSeq
			}
			if essentialWaiting {
				switch {
				case droppableOnly:
					if p.win || winSeq == 0 {
						transition.essentialLane = 1
					}
				case !item.first:
					transition.essentialLane = 2
				case !p.urgent:
					transition.essentialLane = 3
				}
			}
			if essentialFirst {
				transition.essentialFirst = true
				transition.essentialTurnFor = protectedDroppableSeq
			}
			item.transition = transition
			u.applySendTransitionLocked(transition)
			if !p.sentAt.IsZero() {
				p.retries++
			} else {
				// First transmission: backlog -> inflight.
				if !p.urgent {
					u.backlogByt -= len(p.data)
					u.backlogPkts--
					spaceFreed = true
				}
				u.inflightByt += len(p.data) + udpDataPrefix
				if p.seq > u.maxSentSeq {
					u.maxSentSeq = p.seq
				}
			}
			if p.firstSent.IsZero() {
				p.firstSent = now
			}
			p.sentAt = now
			item.notes = p.dgNotes
			dgrams = append(dgrams, item)
		}
		keepalive := now.Sub(u.lastSend) > 25*time.Second
		u.mu.Unlock()
		if spaceFreed {
			u.wakeSpace()
		}
		// Packets are marked sent before the write so the loop
		// above can batch; a failed write must roll that back,
		// or the packet counts as inflight, burns pacer tokens,
		// and only retransmits after RTO despite never reaching
		// the wire. Lane turns roll back the same way: the
		// alternation state returns to the pass snapshot and
		// only the transitions of packets that reached the
		// wire replay, so a failed droppable send does not
		// serve a retransmit turn and a failed essential send
		// does not consume one.
		sentAny := false
		var failed, succeeded []sendItem
		for _, item := range dgrams {
			if _, err := u.conn.Write(item.dg); err != nil {
				failed = append(failed, item)
			} else {
				sentAny = true
				succeeded = append(succeeded, item)
				// Routing custody commits at the
				// wire send, not at packetization:
				// a failed send above refreshes no
				// destination, and the retransmit
				// commits when it goes out.
				now := time.Now()
				for _, note := range item.notes {
					note.commit(now)
				}
			}
		}
		if len(failed) > 0 {
			u.mu.Lock()
			u.setLaneTurnsLocked(turnsBefore)
			for _, item := range succeeded {
				u.applySendTransitionLocked(item.transition)
			}
			for _, item := range failed {
				p := item.p
				if u.unacked[p.seq] != p {
					continue
				}
				u.tokens += float64(len(item.dg))
				if item.exempt {
					u.exemptTokens += float64(len(item.dg))
				}
				u.droppableTokens += item.droppable
				if item.transition.fastRetx {
					u.retxNow[p.seq] = true
				}
				if item.transition.persistProbe {
					u.lastPersist = item.transition.prevLastPersist
				}
				if item.transition.tailProbe {
					u.lastTailProbe = item.transition.prevLastTailProbe
				}
				if item.first {
					p.sentAt = time.Time{}
					p.firstSent = time.Time{}
					u.inflightByt -= len(p.data) + udpDataPrefix
					if u.inflightByt < 0 {
						u.inflightByt = 0
					}
					if !p.urgent {
						u.backlogByt += len(p.data)
						u.backlogPkts++
					}
				} else {
					p.sentAt = item.prevSentAt
					if p.retries > 0 {
						p.retries--
					}
				}
			}
			u.notifyLocked()
			u.mu.Unlock()
		}
		if sentAny {
			u.mu.Lock()
			u.lastSend = now
			u.mu.Unlock()
		}
		if needAck || keepalive {
			u.sendAck()
		}
	}
}

func (u *udpSession) dataWithPrefix(p *udpPkt) []byte {
	u.mu.Lock()
	ack := u.ackDataLocked()
	p.sendTs = uint32(time.Now().UnixMilli())
	ts := p.sendTs
	u.mu.Unlock()
	d := make([]byte, 0, udpDataPrefix+len(p.data))
	var tsb [4]byte
	binary.BigEndian.PutUint32(tsb[:], ts)
	d = append(d, tsb[:]...)
	d = append(d, ack[:20]...)
	d = append(d, p.data...)
	return d
}

func (u *udpSession) Read(p []byte) (int, error) {
	for {
		u.mu.Lock()
		if len(u.readQ) > 0 {
			n := copy(p, u.readQ[0])
			u.readQ[0] = u.readQ[0][n:]
			u.readByt -= n
			if len(u.readQ[0]) == 0 {
				u.readQ = popFront(u.readQ)
			}
			// Resume delivery that was held at the readQ cap and
			// reopen the advertised window.
			moved := false
			for !u.recvFIN {
				q, ok := u.pending[u.expect]
				if !ok || (len(q.data) > 0 && u.readByt+len(q.data) > udpReadQCap) {
					break
				}
				delete(u.pending, u.expect)
				u.pendByt -= len(q.data)
				u.expect++
				if len(q.data) > 0 {
					u.readQ = append(u.readQ, q.data)
					u.readByt += len(q.data)
				}
				if q.fin {
					u.recvFIN = true
					u.finHole = time.Time{}
					u.finSeq = 0
					for s, r := range u.pending {
						u.pendByt -= len(r.data)
						delete(u.pending, s)
					}
				}
				moved = true
			}
			if moved {
				u.scheduleAckLocked(true)
			}
			u.mu.Unlock()
			return n, nil
		}
		if u.recvFIN {
			u.mu.Unlock()
			return 0, io.EOF
		}
		if u.dead {
			err := u.deadErr
			u.mu.Unlock()
			if err == nil {
				err = errors.New("udp session closed")
			}
			return 0, err
		}
		ch := u.changed
		u.mu.Unlock()
		<-ch
	}
}

func (u *udpSession) Write(p []byte) (int, error) {
	return u.write(p, false)
}

var errUrgentFull = errors.New("urgent control backlog full")

const (
	urgentMaxPkts = 128
	urgentMaxByt  = 64 << 10
)

// WriteUrgent queues whole mux control frames (length-prefixed) as
// udpMuxCtrl packets: exempt from pacing and the inflight window,
// dispatched out of band by the receiver. Unacked urgent volume is
// bounded in on-wire bytes (header, prefix, tag and padding
// included), and droppable frames (WIN/PING/PONG) may fill only
// half the bound: credit grants arrive on a short timer per
// stream, faster than the droppable share refills on a slow
// link, so an unbounded droppable lane fills every urgent slot
// with small WIN packets and the next SYN/RST has nowhere to
// queue. The reserved half is essential headroom. Frames shed
// at either bound report errUrgentFull; the caller coalesces
// droppable credit and parks essential frames for retry. The
// returned count is bytes actually queued, including on error:
// frames in that prefix must not be re-queued by the caller, or
// WIN credit is granted twice. Essential and droppable frames are
// never packed into one packet: a mixed packet would either carry
// droppable payload past the droppable share and reserves behind
// the essential flag, or hold essential frames behind the
// droppable lanes. Frame order is preserved across the split.
func (u *udpSession) WriteUrgent(p []byte) (int, error) {
	return u.writeUrgent(p, false)
}

// writeUrgentOwedWin queues WIN frames that are owed a
// turn against essential churn: the first WIN packet may
// fill the full urgent bound instead of stopping at the
// droppable half, so a freed slot goes to credit return
// once before essential retry takes the following slots.
// The full bound still applies, and later packets in the
// same call stop at the half bound as usual, so the
// exemption covers one packet per owed turn.
func (u *udpSession) writeUrgentOwedWin(p []byte) (int, error) {
	return u.writeUrgent(p, true)
}

func (u *udpSession) writeUrgent(p []byte, owedWin bool) (int, error) {
	frames, ok := parseMuxCtrlFrames(p, false)
	if !ok {
		return 0, errors.New("bad urgent control frames")
	}
	queued := 0
	owedUsed := false
	// Pack whole frames into packets; never split a frame.
	var pkt []byte
	essential := false
	win := false
	flush := func() error {
		if len(pkt) == 0 {
			return nil
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.dead {
			return errors.New("udp session closed")
		}
		if u.finQueued {
			// A packet sequenced after the FIN is
			// discarded by the receiver; refuse it
			// here instead of queueing dead bytes.
			return errors.New("write after FIN")
		}
		wire := urgentWireLen(len(pkt))
		if essential || (owedWin && win && !owedUsed) {
			if u.urgentPkts >= urgentMaxPkts ||
				u.urgentByt+wire > urgentMaxByt {
				return errUrgentFull
			}
		} else if u.urgentPkts >= urgentMaxPkts/2 ||
			u.urgentByt+wire > urgentMaxByt/2 {
			return errUrgentFull
		}
		if owedWin && win {
			owedUsed = true
		}
		if u.nextSeq >= seqCeiling {
			return errSeqExhausted
		}
		seq := u.nextSeq
		u.nextSeq++
		dropByt := 0
		if !essential {
			dropByt = len(pkt)
		}
		u.allocLocked(&udpPkt{seq: seq, data: pkt, urgent: true,
			essential: essential, dropByt: dropByt, win: win})
		u.notifyLocked()
		queued += len(pkt)
		pkt, essential, win = nil, false, false
		return nil
	}
	for _, frame := range frames {
		enc := appendMuxFrame(nil, frame)
		frameEssential := frame[4] == muxSYN || frame[4] == muxRST
		if len(pkt) > 0 && (frameEssential != essential ||
			len(pkt)+len(enc) > udpMaxChunk) {
			if err := flush(); err != nil {
				if errors.Is(err, errSeqExhausted) {
					// The ceiling value is
					// never sent; the sender
					// terminates the session
					// instead of sealing it.
					u.kill(errSeqExhausted)
				}
				return queued, err
			}
		}
		if len(pkt) == 0 {
			essential = frameEssential
		}
		if frame[4] == muxWIN {
			win = true
		}
		pkt = append(pkt, enc...)
	}
	if err := flush(); err != nil {
		if errors.Is(err, errSeqExhausted) {
			u.kill(errSeqExhausted)
		}
		return queued, err
	}
	return queued, nil
}

// emitEssential queues essential frames on the UDP
// carrier. Frames past the queued prefix shed at the
// urgent bound park in essential retry and blocked
// reports true; they are never dropped and the shed
// alone never kills the trunk. A queued SYN marks its
// incarnation SYN-sent, which is what lets the writer
// gather that stream's DATA on the next pass.
func (t *muxTrunk) emitEssential(items []ctrlItem) (
	blocked bool, err error) {
	var buf []byte
	for _, item := range items {
		buf = appendMuxFrame(buf, item.frame)
	}
	queued, err := t.udp.WriteUrgent(buf)
	off := 0
	var shed []ctrlItem
	for _, item := range items {
		encLen := len(item.frame) + 2
		if off < queued {
			if item.frame[4] == muxSYN &&
				item.stream != nil {
				s := item.stream
				s.mu.Lock()
				s.synSent = true
				s.notifyLocked()
				s.mu.Unlock()
			}
		} else {
			shed = append(shed, item)
		}
		off += encLen
	}
	if err != nil && errors.Is(err, errUrgentFull) {
		t.parkEssentialRetry(shed)
		return true, nil
	}
	return false, err
}

// requeueWinFrames returns WIN credit from ctrlBatch frames at or
// after the queued byte offset (length-prefixed sizes) to the
// coalescing map. Frames inside the queued prefix were accepted
// by WriteUrgent and must not be granted again.
func (t *muxTrunk) requeueWinFrames(ctrlBatch []ctrlItem, queued int) {
	off := 0
	resumed := false
	for _, item := range ctrlBatch {
		frame := item.frame
		encLen := len(frame) + 2
		if off >= queued && frame[4] == muxWIN && len(frame) == muxFrameHdr+4 {
			sid := binary.BigEndian.Uint32(frame[0:4])
			t.sendWINFor(sid, binary.BigEndian.Uint32(frame[muxFrameHdr:]), item.stream)
			if !resumed {
				// Rotation resumes at the first
				// shed sid: gathering already
				// advanced the cursor past it,
				// and leaving the cursor there
				// would serve every later sid
				// before the shed credit is
				// gathered again.
				resumed = true
				t.winMu.Lock()
				t.winCursor = sid - 1
				t.winMu.Unlock()
			}
		}
		off += encLen
	}
}

// backlogCapLocked bounds unsent data backlog. It must cover at
// least one BDP of queueing headroom plus a writer batch, or the
// writer parks behind ACKs on any path whose BDP exceeds a fixed
// slice of the rate estimate. Inflight bytes are not counted.
func (u *udpSession) backlogCapLocked() int {
	if u.mode != modeUDPMux {
		return 2 << 20
	}
	capF := float64(256 << 10)
	bw := u.ccBwEstLocked()
	if bw <= 0 {
		bw = u.agedBw
	}
	if udpCCDelay() && bw > 0 {
		capF = bw * 0.1
		if bdp := float64(u.ccInflightCapLocked()); capF < bdp {
			capF = bdp
		}
		if capF < 32<<10 {
			capF = 32 << 10
		}
		if capF > 256<<10 {
			capF = 256 << 10
		}
	}
	return int(capF)
}

// tryWrite queues a whole data batch without blocking, reporting
// false (allocating nothing) when the backlog bound would be
// exceeded. The mux writer uses it so a full backlog never parks
// control gathering; it retries when space frees.
func (u *udpSession) tryWrite(p []byte) (bool, error) {
	return u.tryWriteNotes(p, nil)
}

// tryWriteNotes is tryWrite carrying ASSOCIATE routing
// custody: every packet the batch packetizes into holds
// each note's routing entry until that packet is acked,
// so backlog acceptance cannot start the entry's expiry
// ahead of a wire send pacing or loss recovery delays.
func (u *udpSession) tryWriteNotes(p []byte,
	notes []*dgNote) (bool, error) {
	u.mu.Lock()
	if u.dead {
		u.mu.Unlock()
		return false, errors.New("udp session closed")
	}
	if u.finQueued {
		u.mu.Unlock()
		return false, errors.New("write after FIN")
	}
	if u.backlogByt > 0 && u.backlogByt+len(p) > u.backlogCapLocked() {
		u.mu.Unlock()
		return false, nil
	}
	if u.backlogPkts >= 1024 {
		u.mu.Unlock()
		return false, nil
	}
	// The whole batch allocates or none of it does, so
	// the ceiling is judged for the batch up front: a
	// batch whose last chunk would reach the ceiling
	// terminates the session instead of queueing a
	// prefix the peer can never see completed.
	chunks := (len(p) + udpMaxChunk - 1) / udpMaxChunk
	if chunks > 0 && u.nextSeq+uint64(chunks) > seqCeiling {
		u.mu.Unlock()
		u.kill(errSeqExhausted)
		return false, errSeqExhausted
	}
	defer u.mu.Unlock()
	for len(p) > 0 {
		n := len(p)
		if n > udpMaxChunk {
			n = udpMaxChunk
		}
		seq := u.nextSeq
		u.nextSeq++
		u.allocLocked(&udpPkt{seq: seq,
			data:    append([]byte(nil), p[:n]...),
			dgNotes: notes})
		for _, note := range notes {
			note.hold()
		}
		p = p[n:]
	}
	u.notifyLocked()
	return true, nil
}

func (u *udpSession) write(p []byte, urgent bool) (int, error) {
	if urgent {
		return u.WriteUrgent(p)
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > udpMaxChunk {
			n = udpMaxChunk
		}
		u.mu.Lock()
		for !u.dead && !u.finQueued &&
			(u.backlogPkts >= 1024 || (u.backlogByt > 0 && u.backlogByt+n > u.backlogCapLocked())) {
			ch := u.changed
			u.mu.Unlock()
			<-ch
			u.mu.Lock()
		}
		if u.dead {
			u.mu.Unlock()
			return total, errors.New("udp session closed")
		}
		if u.finQueued {
			u.mu.Unlock()
			return total, errors.New("write after FIN")
		}
		if u.nextSeq >= seqCeiling {
			u.mu.Unlock()
			u.kill(errSeqExhausted)
			return total, errSeqExhausted
		}
		seq := u.nextSeq
		u.nextSeq++
		u.allocLocked(&udpPkt{seq: seq, data: append([]byte(nil), p[:n]...)})
		u.notifyLocked()
		u.mu.Unlock()
		p = p[n:]
		total += n
	}
	return total, nil
}

func (u *udpSession) CloseWrite() error {
	u.mu.Lock()
	if u.dead || u.finQueued {
		u.mu.Unlock()
		return nil
	}
	if u.nextSeq >= seqCeiling {
		u.mu.Unlock()
		u.kill(errSeqExhausted)
		return errSeqExhausted
	}
	defer u.mu.Unlock()
	u.finQueued = true
	seq := u.nextSeq
	u.nextSeq++
	u.allocLocked(&udpPkt{seq: seq, fin: true})
	u.notifyLocked()
	return nil
}

// CloseGraceful queues FIN and waits briefly for it to be ACKed,
// without sending RST.
func (u *udpSession) CloseGraceful() error {
	_ = u.CloseWrite()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		done := u.dead || len(u.unacked) == 0
		ch := u.changed
		u.mu.Unlock()
		if done {
			break
		}
		select {
		case <-ch:
		case <-time.After(50 * time.Millisecond):
		}
	}
	u.kill(errors.New("closed"))
	return nil
}

func (u *udpSession) Close() error {
	u.mu.Lock()
	dead := u.dead
	u.mu.Unlock()
	if !dead {
		u.sendRST(0)
	}
	u.kill(errors.New("closed"))
	return nil
}

func (u *udpSession) sendDG(data []byte) error {
	if len(data)+udpHdrLen+16+2 > udpMaxTotal {
		return errDatagramTooLarge
	}
	u.ctrlWriteMu.Lock()
	defer u.ctrlWriteMu.Unlock()
	u.mu.Lock()
	dead := u.dead
	u.mu.Unlock()
	if dead {
		return errors.New("udp session closed")
	}
	// UDPDG draws from the shared control counter, like
	// every other control type: the receiver's dedup
	// window is measured in those counter units.
	seq := u.nextCtrlSeq()
	if seq == 0 {
		return errSeqExhausted
	}
	dg := u.seal(udpUDPDG, seq, data, false)
	_, err := u.conn.Write(dg)
	return err
}

// buildHelloDatagram builds the hello datagram at a total length
// drawn from the accepted UDP hello range. The first hello seals
// under the hello key at seq 0; a cookie-retry hello (same nonce,
// cookie appended, shorter plaintext) seals at seq 1 so two
// different plaintexts never share a key+seq, and reuses the total
// drawn for the first hello.
func buildHelloDatagram(h *helloState, sid []byte, mode byte, target, cookie []byte) ([]byte, error) {
	// Once the early keys are retired (reply proof, close),
	// neither a fresh seal nor a cached datagram may go
	// out again.
	helloAEAD, helloIV := h.ks.helloSnapshot()
	defer clear(helloIV)
	if helloAEAD == nil {
		return nil, errors.New("hello keys retired")
	}
	if len(target) > maxHelloTarget {
		// Over the longest target form the hello total
		// would leave the accepted range; fail honestly
		// instead of drawing an over-cap total.
		return nil, errors.New("hello target too long")
	}
	if mode != modeUDPStream && len(target) > 0 {
		// Only the stream mode dials the hello target.
		// Mux streams dial by SYN frame and datagram
		// sessions have no session target, so a target
		// here would be carried unused in the hello;
		// refuse it instead of sealing it.
		return nil, errors.New("hello target not allowed in this mode")
	}
	seq := uint64(0)
	if cookie != nil {
		seq = 1
		if h.helloDG1 != nil {
			return append(append([]byte(nil), h.helloDG1...), cookie...), nil
		}
	} else if h.helloDG0 != nil {
		return append([]byte(nil), h.helloDG0...), nil
	}
	if h.udpHelloTotal == 0 {
		// Draw from the part of the accepted range that
		// fits the hello, its tag, the sid and header,
		// the AEAD tag, a longest-form target and the
		// appended expiry|cookie. Reserving the longest
		// target form regardless of the actual target
		// keeps the draw's lower bound, and so the total
		// length distribution, independent of the target
		// length: drawing against the actual target made
		// the minimum total leak it whenever the need
		// exceeded the range minimum. The plaintext
		// padding absorbs the difference. The widest
		// hello padding draw keeps that part non-empty
		// even for a longest-form target.
		need := len(h.helloC) + helloTagLen + 16 + 9 + 16 + 36 + 2 +
			max(maxHelloTarget, len(target))
		lo := max(udpHelloMin, need)
		hi := udpHelloMax
		total, err := drawInRange(lo, hi)
		if err != nil {
			return nil, err
		}
		h.udpHelloTotal = total
	}
	// The total stays the same with or without the appended
	// expiry|cookie; the plaintext padding absorbs the difference.
	ptLen := h.udpHelloTotal - len(h.helloC) - helloTagLen - 16 - 9 - 16 - len(cookie)
	pt := make([]byte, 0, ptLen)
	pt = append(pt, byte(len(target)>>8), byte(len(target)))
	pt = append(pt, target...)
	ones, err := padOnes()
	if err != nil {
		return nil, err
	}
	pad, err := shapedPad(ptLen-len(pt), ones)
	if err != nil {
		return nil, err
	}
	pt = append(pt, pad...)
	out := append(append([]byte(nil), h.helloC...), h.tag...)
	out = append(out, sid...)
	out = append(out, udpHello)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	out = append(out, b[:]...)
	out = h.ks.sealHello(out, seq, pt,
		adFor(transportUDP, mode, 0, udpHello, seq, sid))
	if out == nil {
		return nil, errors.New("hello keys retired")
	}
	if cookie != nil {
		h.helloDG1 = append([]byte(nil), out...)
		out = append(out, cookie...)
	} else {
		h.helloDG0 = append([]byte(nil), out...)
	}
	return out, nil
}

// parseRetryForHello validates a RETRY datagram for a hello of
// helloLen bytes. The total is bounded to the accepted UDP hello
// range truncated at the hello length: RETRY is unauthenticated,
// so an arbitrary length is a watermark channel and a stall
// lever.
func parseRetryForHello(dg, sid []byte, helloLen int) ([]byte, bool) {
	if len(dg) < udpHelloMin || len(dg) > min(udpHelloMax, helloLen) {
		return nil, false
	}
	return parseRetry(dg, sid)
}

// parseRetry validates a RETRY datagram: 128..1280 bytes, sid
// match, type 2, zero seq, plausible expiry. The padding after the
// cookie is shaped random bytes and is not inspected. It returns
// the expiry||cookie bytes to append to the hello.
func parseRetry(dg, sid []byte) ([]byte, bool) {
	if len(dg) < 128 || len(dg) > udpMaxTotal ||
		!bytes.Equal(dg[:16], sid) || dg[16] != udpRetry {
		return nil, false
	}
	for _, b := range dg[17:25] {
		if b != 0 {
			return nil, false
		}
	}
	expiry := int64(binary.BigEndian.Uint32(dg[25:29]))
	now := time.Now().Unix()
	// The server is authoritative for expiry; the client
	// window only rejects implausible values, with skew
	// tolerance both ways so a fast client clock cannot
	// make every cookie unacceptable.
	if expiry < now-120 || expiry > now+120 {
		return nil, false
	}
	return append([]byte(nil), dg[25:61]...), true
}

// queueEarlyData registers first-flight data in the
// session's unacked set and returns the datagrams to
// write now. With a presented ticket, packets within
// the early byte and datagram bounds are sealed under
// the early keys and sent before the reply. On a cold
// hello the server cannot deliver early DATA (a cookie
// permits dialing, not DATA delivery), so the packets
// stay in backlog unsealed instead of exposing the
// first bytes under the early keys for no benefit.
// Data past an early bound likewise stays in backlog:
// reaching a bound pauses that remainder until FS keys
// are proven, it does not discard stream bytes. The
// sender transmits backlog under FS keys once the reply
// arrives, in sequence order behind the early packets.
func queueEarlyData(u *udpSession, earlyData []byte,
	presentedTicket bool) [][]byte {
	data := earlyData
	var datagrams [][]byte
	earlyBytes, earlyDgrams := 0, 0
	for len(data) > 0 {
		early := presentedTicket &&
			earlyBytes < earlyMaxBytes &&
			earlyDgrams < earlyMaxDgrams
		n := len(data)
		if n > udpMaxChunk {
			n = udpMaxChunk
		}
		if early && n > earlyMaxBytes-earlyBytes {
			n = earlyMaxBytes - earlyBytes
		}
		u.mu.Lock()
		if u.nextSeq >= seqCeiling {
			u.mu.Unlock()
			u.kill(errSeqExhausted)
			break
		}
		seq := u.nextSeq
		u.nextSeq++
		p := &udpPkt{seq: seq,
			data:  append([]byte(nil), data[:n]...),
			early: early}
		u.allocLocked(p)
		u.mu.Unlock()
		data = data[n:]
		if !early {
			continue
		}
		earlyBytes += n
		earlyDgrams++
		prefix := make([]byte, udpDataPrefix)
		p.sendTs = uint32(time.Now().UnixMilli())
		binary.BigEndian.PutUint32(prefix[0:4], p.sendTs)
		binary.BigEndian.PutUint64(prefix[4:12], 1)
		binary.BigEndian.PutUint32(prefix[20:24], 1<<20)
		dg := u.seal(udpData, seq, append(prefix, p.data...), true)
		p.sealed = dg
		u.mu.Lock()
		p.sentAt = time.Now()
		p.firstSent = p.sentAt
		u.backlogByt -= len(p.data)
		u.backlogPkts--
		u.inflightByt += len(p.data) + udpDataPrefix
		if seq > u.maxSentSeq {
			u.maxSentSeq = seq
		}
		u.mu.Unlock()
		datagrams = append(datagrams, dg)
	}
	return datagrams
}

// establishUDP runs hello/RETRY/reply, sends bounded early data when given,
// then waits for STATUS in both modes.
func establishUDP(mode byte, target, earlyData []byte) (*udpSession, error) {
	host := cfg.Server
	if cfg.ServerIP != "" {
		host = cfg.ServerIP
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	// Bulk receive arrives in pacer bursts; the default socket buffer
	// drops datagrams the receive loop has not drained yet.
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
	h, err := makeHello(transportUDP, mode)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	defer h.discard()
	sid := make([]byte, 16)
	if _, err := randRead(sid); err != nil {
		_ = conn.Close()
		return nil, err
	}
	seed, err := randSeed()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	u := &udpSession{
		conn: conn, ks: h.ks, sid: sid, mode: mode,
		changed: make(chan struct{}), nextSeq: 1, expect: 1,
		unacked: map[uint64]*udpPkt{}, pending: map[uint64]*udpPkt{},
		retxNow: map[uint64]bool{}, dgSeen: map[uint64]bool{},
		ctrlSeen: map[byte]uint64{},
		cwnd:     16 << 10, ssthresh: 2 << 20, rwndRemote: 256 << 10,
		ceiling: udpCeiling(), tokens: 16 << 10, lastPace: time.Now(),
		statusCh: make(chan byte, 1), wake: make(chan struct{}, 1),
		earlyUntil: time.Now().Add(3 * time.Second),
		lastRecv:   time.Now(), lastSend: time.Now(),
		rng: seed,
	}
	hello, err := buildHelloDatagram(h, sid, mode, target, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	deadline := time.Now().Add(statusTimeout)
	var cookie []byte
	var cookieSince time.Time
	cookieTries := 0   // cookie-hello writes since the cookie was accepted
	retryAccepted := 0 // total RETRY cookies accepted this handshake
	var lastHelloWrite time.Time
	nextHelloWrite := time.Now()
	earlySent := false
	earlyAccepted := false
	// Datagrams that arrive before the reply (STATUS, early DATA)
	// cannot be opened until FS keys exist; buffer and replay them.
	var preReply [][]byte
	// A failed cookie-hello rebuild aborts the handshake
	// with that error instead of pacing retransmissions
	// of a hello that can no longer be built.
	var helloErr error
	buf := make([]byte, 2048)
	// process handles one handshake datagram, reporting whether it was
	// the verified reply. RETRY handling is deliberately cheap and
	// never sleeps: hello-write pacing lives in the write schedule,
	// not in the read path, so a flood of spoofed exact-format RETRYs
	// queued ahead of the real reply is drained at line speed instead
	// of one datagram per pacing interval.
	process := func(dg []byte) bool {
		// RETRY: sid || type=2 || seq0 || expiry u32 || cookie32 || pad.
		// Exact format only, and bound how many cookies one handshake
		// will accept: a spoofed RETRY must not kill or amplify the
		// handshake. A different cookie may replace the current one
		// only after it has had a fair chance (NAT rebind: the server
		// answers the new source address with a fresh RETRY).
		if c, ok := parseRetryForHello(dg, sid, len(hello)); ok {
			accept := retryAccepted < 16 && (cookie == nil ||
				(!bytes.Equal(c, cookie) && cookieTries >= 2 &&
					time.Since(cookieSince) > 500*time.Millisecond))
			if accept {
				dg, err := buildHelloDatagram(h, sid, mode,
					target, c)
				if err != nil {
					helloErr = err
					return false
				}
				hello = dg
				cookie = c
				cookieSince = time.Now()
				cookieTries = 0
				retryAccepted++
				// Cookie hello goes out promptly, still paced at
				// least 100ms after the previous hello write.
				if t := lastHelloWrite.Add(100 * time.Millisecond); t.Before(nextHelloWrite) {
					nextHelloWrite = t
				}
			}
			return false
		}
		if len(dg) < 17 || !bytes.Equal(dg[:16], sid) {
			return false
		}
		// Reply: sid || body60 || tag16 || shaped padding, total
		// exactly 92+padLen. The masked padLen is checked against
		// the datagram length before verification so a reply with
		// a mismatched total cannot consume the hello. A FIN
		// datagram shares byte 16 with the reply version, so a
		// failed tag check falls through to pre-reply buffering.
		if dg[16] == wireVer && len(dg) >= 16+replyFixedLen &&
			len(dg) == 16+replyFixedLen+replyPadLen(dg[16:16+replyBodyLen]) {
			if accepted, _, err := h.verifyReply(dg[16:16+replyFixedLen], sid); err == nil {
				earlyAccepted = accepted
				u.earlyAccepted = accepted
				return true
			}
		}
		if len(preReply) < 64 && len(dg) <= udpMaxTotal {
			preReply = append(preReply, append([]byte(nil), dg...))
		}
		return false
	}
handshake:
	for {
		if time.Now().After(deadline) {
			_ = conn.Close()
			return nil, errors.New("udp handshake timeout (UDP blocked, wrong PSK, or server wire version mismatch? both ends must run the same 4.x wire version)")
		}
		if !time.Now().Before(nextHelloWrite) {
			// Pace hello writes: a flood of bogus RETRY datagrams
			// must not turn into a flood of hello datagrams.
			if _, err := conn.Write(hello); err != nil {
				_ = conn.Close()
				return nil, err
			}
			lastHelloWrite = time.Now()
			nextHelloWrite = lastHelloWrite.Add(250 * time.Millisecond)
			if cookie != nil {
				cookieTries++
				if cookieTries > 8 {
					// The cookie hello is getting no reply (bogus
					// cookie, or the server dropped it): fall back
					// to the seq-0 hello and allow a fresh RETRY
					// to be accepted.
					cookie = nil
					cookieTries = 0
					dg, err := buildHelloDatagram(h, sid,
						mode, target, nil)
					if err != nil {
						_ = conn.Close()
						return nil, err
					}
					hello = dg
				}
			}
		}
		if !earlySent && len(earlyData) > 0 && (mode == modeUDPStream || mode == modeUDPMux) {
			earlySent = true
			for _, dg := range queueEarlyData(u, earlyData,
				h.presentedTicket) {
				_, _ = conn.Write(dg)
			}
		}
		// Wait for the next datagram or the next scheduled hello
		// write, whichever comes first.
		readBy := nextHelloWrite
		if deadline.Before(readBy) {
			readBy = deadline
		}
		_ = conn.SetReadDeadline(readBy)
		n, err := conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = conn.Close()
			return nil, err
		}
		if process(buf[:n]) {
			break handshake
		}
		if helloErr != nil {
			_ = conn.Close()
			return nil, helloErr
		}
		// Drain whatever else is already queued (bounded burst) so
		// spoofed RETRYs ahead of the reply cannot meter it out one
		// pacing interval at a time. The bound keeps a continuous
		// flood from starving hello retransmits and the deadline.
		burstEnd := time.Now().Add(50 * time.Millisecond)
		for time.Now().Before(burstEnd) {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
			n, err := conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				_ = conn.Close()
				return nil, err
			}
			if process(buf[:n]) {
				break handshake
			}
			if helloErr != nil {
				_ = conn.Close()
				return nil, helloErr
			}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	u.flipped = true
	// Early acceptance is bounded by hello+3s and at
	// most reply+2s, whichever is tighter; a slow reply
	// does not extend it.
	if until := time.Now().Add(2 * time.Second); until.Before(u.earlyUntil) {
		u.earlyUntil = until
	}
	u.lastRecv = time.Now()
	// Re-seal unacked early packets under FS keys; sender retransmits
	// them. First-sent age is kept for the retry budget.
	u.mu.Lock()
	for _, p := range u.unacked {
		if p.early {
			p.early = false
			p.sealed = nil
			if !p.sentAt.IsZero() {
				// Back to backlog until re-sent under FS keys.
				p.sentAt = time.Time{}
				u.inflightByt -= len(p.data) + udpDataPrefix
				u.backlogByt += len(p.data)
				u.backlogPkts++
			}
		}
	}
	u.mu.Unlock()
	// Replay anything that raced ahead of the reply (STATUS, early
	// DATA) now that FS keys exist.
	for _, dg := range preReply {
		if !u.handleDatagram(dg) {
			code := byte(1)
			select {
			case code = <-u.statusCh:
			default:
			}
			return nil, &statusError{code: clampStatus(code)}
		}
	}
	// FS proof immediately after the reply, even with no app data:
	// this lifts the early cap and the 5s kill on the server.
	u.sendAckForce()
	if !earlyAccepted {
		// No early dial happened; ask for dial + STATUS under FS.
		u.sendStatusRequest()
	}
	go u.recvLoop()
	go u.sendLoop()
	// Wait for STATUS in both modes, re-requesting periodically so a
	// lost STATUS (or lost request) recovers.
	for {
		select {
		case code := <-u.statusCh:
			if code != 0 {
				u.kill(&statusError{code: clampStatus(code)})
				return nil, &statusError{code: clampStatus(code)}
			}
			return u, nil
		case <-time.After(500 * time.Millisecond):
			if time.Now().After(deadline) {
				u.kill(errors.New("udp status timeout"))
				return nil, &statusError{code: 6}
			}
			u.sendStatusRequest()
		}
	}
}

// --- SOCKS5 front end ---

func socksReply(c net.Conn, rep byte, bnd net.Addr) {
	out := []byte{5, rep, 0}
	if ua, ok := bnd.(*net.UDPAddr); ok && ua != nil {
		if ip4 := ua.IP.To4(); ip4 != nil {
			out = append(out, 1)
			out = append(out, ip4...)
		} else {
			out = append(out, 4)
			out = append(out, ua.IP.To16()...)
		}
		out = append(out, byte(ua.Port>>8), byte(ua.Port))
	} else {
		out = append(out, 1, 0, 0, 0, 0, 0, 0)
	}
	_, _ = c.Write(out)
}

func establishStream(target, earlyData []byte) (stream, error) {
	switch cfg.Transport {
	case "tcp":
		if cfg.Mux == "off" {
			return establishSingle(target)
		}
		return openMuxStream(target, true)
	case "udp":
		if cfg.Mux == "off" {
			return establishUDP(modeUDPStream, target, earlyData)
		}
		return openUDPMuxStream(target, true)
	default: // auto: race TCP leg vs UDP leg, first success wins
		type res struct {
			st  stream
			err error
		}
		ch := make(chan res, 2)
		go func() {
			var st stream
			var err error
			if cfg.Mux == "off" {
				st, err = establishSingle(target)
			} else {
				st, err = openMuxStream(target, true)
			}
			ch <- res{st, err}
		}()
		go func() {
			var st stream
			var err error
			if cfg.Mux == "off" {
				st, err = establishUDP(modeUDPStream, target, earlyData)
			} else {
				st, err = openUDPMuxStream(target, true)
			}
			ch <- res{st, err}
		}()
		var firstErr error
		for i := 0; i < 2; i++ {
			r := <-ch
			if r.err == nil {
				go func() {
					if loser := <-ch; loser.st != nil {
						_ = loser.st.Close()
					}
				}()
				return r.st, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
		}
		return nil, firstErr
	}
}

type tokenBucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	tokens float64
	last   time.Time
}

func newTokenBucket(rate float64) *tokenBucket {
	return &tokenBucket{rate: rate, tokens: 256 << 10, last: time.Now()}
}

// allow consumes n tokens if available; excess datagrams are dropped
// (UDP semantics) rather than queued.
func (b *tokenBucket) allow(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += b.rate * now.Sub(b.last).Seconds()
	if b.tokens > 256<<10 {
		b.tokens = 256 << 10
	}
	b.last = now
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

// refund returns tokens allow consumed for a datagram
// that was then dropped for a reason other than pacing
// (oversize, a full droppable queue, no pinned client),
// so dropped traffic cannot drain the bucket and pace
// out datagrams that would have been forwarded.
func (b *tokenBucket) refund(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens += float64(n)
	if b.tokens > 256<<10 {
		b.tokens = 256 << 10
	}
}

type dgAssoc struct {
	relay      *net.UDPConn
	control    net.Conn
	controlIP  net.IP
	mu         sync.Mutex
	clientAddr *net.UDPAddr
	send       func([]byte, *dgNote) error
	// noteDest admits a destination on a shared mux
	// trunk before sending and returns its custody,
	// which travels with the datagram to emission;
	// nil on carriers the association owns outright.
	noteDest  func([]byte) (bool, *dgNote)
	closed    atomic.Bool
	outBucket *tokenBucket
	inBucket  *tokenBucket
}

// carrierDead surfaces carrier failure: the association is torn down
// visibly instead of blackholing datagrams.
func (a *dgAssoc) carrierDead() {
	if a.closed.Swap(true) {
		return
	}
	_ = a.relay.Close()
	if a.control != nil {
		_ = a.control.Close()
	}
}

func (a *dgAssoc) deliverDG(data []byte) {
	_, _, _, n, err := parseAddr(data)
	if err != nil || n >= len(data) {
		// An empty payload after the address is
		// dropped, never forwarded as a zero-length
		// datagram to the client.
		return
	}
	a.mu.Lock()
	dst := a.clientAddr
	a.mu.Unlock()
	if dst == nil {
		return
	}
	if a.inBucket != nil && !a.inBucket.allow(len(data)) {
		return
	}
	out := append([]byte{0, 0, 0}, data...)
	_, _ = a.relay.WriteToUDP(out, dst)
}

func (a *dgAssoc) setSend(send func([]byte, *dgNote) error,
	noteDest func([]byte) (bool, *dgNote)) {
	a.mu.Lock()
	a.send = send
	a.noteDest = noteDest
	a.mu.Unlock()
}

func (a *dgAssoc) run() {
	buf := make([]byte, 65536)
	for !a.closed.Load() {
		n, src, err := a.relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if a.controlIP != nil && !src.IP.Equal(a.controlIP) {
			continue
		}
		if n < 4 || buf[2] != 0 { // FRAG must be 0
			continue
		}
		payload := buf[3:n]
		_, _, _, an, err := parseAddr(payload)
		if err != nil || an >= len(payload) {
			// An empty payload after the address is
			// dropped: it forwards nothing, pins
			// nothing, and spends no pacing tokens.
			continue
		}
		a.mu.Lock()
		send, note := a.send, a.noteDest
		pinned := a.clientAddr
		a.mu.Unlock()
		if send == nil {
			continue
		}
		// Pin the full IP:port of the first forwarded datagram.
		// Datagrams from any other source (including the same IP on
		// another port) are ignored, so replies cannot be hijacked
		// by overwriting the return address. The pin is taken only
		// after a datagram is successfully forwarded: an oversized
		// or paced-out datagram from a wrong port must not pin the
		// association and lock out the legitimate source.
		if pinned != nil && (pinned.Port != src.Port || !pinned.IP.Equal(src.IP)) {
			continue
		}
		// Per-association pacing at the UDP ceiling, all carriers.
		if a.outBucket != nil && !a.outBucket.allow(len(payload)) {
			continue
		}
		// On a shared mux trunk the destination is
		// admitted before sending: a destination whose
		// replies could be confused with another
		// association's is dropped here, with its
		// pacing tokens refunded and nothing pinned,
		// instead of forwarded into a reply that could
		// only be dropped or misdelivered.
		var dgCustody *dgNote
		if note != nil {
			admitted, custody := note(payload[:an])
			if !admitted {
				if a.outBucket != nil {
					a.outBucket.refund(len(payload))
				}
				continue
			}
			dgCustody = custody
		}
		if err := send(append([]byte(nil), payload...),
			dgCustody); err != nil {
			dgCustody.undo()
			if !errors.Is(err, errDatagramTooLarge) && !errors.Is(err, errDatagramDropped) {
				a.carrierDead()
				return
			}
			// The datagram was dropped, not
			// forwarded: its pacing tokens return
			// to the bucket.
			if a.outBucket != nil {
				a.outBucket.refund(len(payload))
			}
			continue
		}
		if pinned == nil {
			a.mu.Lock()
			if a.clientAddr == nil {
				a.clientAddr = src
			}
			a.mu.Unlock()
		}
	}
}

var errDatagramTooLarge = errors.New("datagram too large")

// errDatagramDropped reports a datagram dropped by a full droppable
// queue. It is not a carrier failure and must not pin the association.
var errDatagramDropped = errors.New("datagram dropped")

type carrierResult struct {
	teardown func()
	send     func([]byte, *dgNote) error
	note     func([]byte) (bool, *dgNote)
}

type dgSinkFuncs struct {
	deliver  func([]byte)
	dead     func()
	deadOnce sync.Once
}

// Pointer receiver: sinks are map keys and must be hashable by identity.
func (s *dgSinkFuncs) deliverDG(data []byte) { s.deliver(data) }
func (s *dgSinkFuncs) carrierDead()          { s.deadOnce.Do(s.dead) }

// carrierRace tracks which ASSOCIATE carrier won an auto race. A
// loser's death (including its teardown) never tears down the
// association; a winner that died before being declared still does.
type carrierRace struct {
	mu     sync.Mutex
	winner string
	dead   map[string]bool
	assoc  *dgAssoc
}

func (r *carrierRace) onDead(kind string) func() {
	return func() {
		r.mu.Lock()
		r.dead[kind] = true
		isWinner := r.winner == kind
		r.mu.Unlock()
		if isWinner {
			r.assoc.carrierDead()
		}
	}
}

func (r *carrierRace) declare(kind string) {
	r.mu.Lock()
	r.winner = kind
	alreadyDead := r.dead[kind]
	r.mu.Unlock()
	if alreadyDead {
		r.assoc.carrierDead()
	}
}

// raceCarriers runs both carrier setups concurrently; the first
// success wins and the loser is torn down when it lands.
func raceCarriers(assoc *dgAssoc, setup func(kind string, onDead func()) (carrierResult, error)) (carrierResult, error) {
	race := &carrierRace{dead: map[string]bool{}, assoc: assoc}
	type res struct {
		kind string
		cr   carrierResult
		err  error
	}
	ch := make(chan res, 2)
	for _, kind := range []string{"tcp", "udp"} {
		go func(kind string) {
			cr, err := setup(kind, race.onDead(kind))
			ch <- res{kind, cr, err}
		}(kind)
	}
	var firstErr error
	for i := 0; i < 2; i++ {
		r := <-ch
		if r.err == nil {
			race.declare(r.kind)
			go func() {
				if loser := <-ch; loser.err == nil && loser.cr.teardown != nil {
					loser.cr.teardown()
				}
			}()
			return r.cr, nil
		}
		if firstErr == nil {
			firstErr = r.err
		}
	}
	return carrierResult{}, firstErr
}

// setupCarrierKind establishes one ASSOCIATE carrier ("tcp" honoring
// the mux setting, or "udp") without wiring its send path into assoc;
// the caller does that for the winning carrier only.
func setupCarrierKind(assoc *dgAssoc, kind string, onDead func()) (carrierResult, error) {
	if kind == "udp" && cfg.Mux == "off" {
		u, err := establishUDP(modeUDPDgram, nil, nil)
		if err != nil {
			return carrierResult{}, err
		}
		u.setDGHandler(assoc.deliverDG)
		u.setOnDead(onDead)
		return carrierResult{teardown: func() { _ = u.Close() },
			send: func(data []byte, _ *dgNote) error {
				return u.sendDG(data)
			}}, nil
	}
	if cfg.Mux == "off" {
		s, err := establishSingle(nil)
		if err != nil {
			return carrierResult{}, err
		}
		s.setDGHandler(assoc.deliverDG)
		s.setOnDead(onDead)
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := s.Read(buf); err != nil {
					onDead()
					return
				}
			}
		}()
		return carrierResult{
			teardown: func() { _ = s.Close() },
			send: func(data []byte, _ *dgNote) error {
				if len(data) > singleMaxData {
					return errDatagramTooLarge
				}
				return s.sendRecord(recUDPDG, data)
			},
		}, nil
	}
	// Mux on either carrier: ASSOCIATE rides UDPDG frames on a pooled
	// trunk (TCP mux or UDP mux).
	var t *muxTrunk
	var err error
	if kind == "udp" {
		t, err = getUDPTrunk()
	} else {
		t, err = getTrunk()
	}
	if err != nil {
		return carrierResult{}, err
	}
	sink := &dgSinkFuncs{deliver: assoc.deliverDG, dead: onDead}
	if !t.registerDG(sink) {
		return carrierResult{}, errTrunkDead
	}
	return carrierResult{
		teardown: func() { t.unregisterDG(sink) },
		send: func(data []byte, note *dgNote) error {
			if len(data) > muxMaxFrame-muxFrameHdr {
				return errDatagramTooLarge
			}
			if t.dead.Load() {
				return errors.New("trunk dead")
			}
			if !t.sendControlItem(ctrlItem{
				frame:  muxFrame(0, muxUDPDG, 0, data),
				dgNote: note,
			}) {
				return errDatagramDropped
			}
			return nil
		},
		note: func(addr []byte) (bool, *dgNote) {
			return t.noteDestCustody(sink, addr)
		},
	}, nil
}

// setupCarrier establishes the ASSOCIATE carrier and wires it to assoc.
// In auto transport the TCP carrier (mux or single) races the UDP
// carrier, first success wins, loser is torn down. Returns a teardown
// func.
func setupCarrier(assoc *dgAssoc) (func(), error) {
	var cr carrierResult
	var err error
	switch cfg.Transport {
	case "udp":
		cr, err = setupCarrierKind(assoc, "udp", assoc.carrierDead)
	case "tcp":
		cr, err = setupCarrierKind(assoc, "tcp", assoc.carrierDead)
	default:
		cr, err = raceCarriers(assoc, func(kind string, onDead func()) (carrierResult, error) {
			return setupCarrierKind(assoc, kind, onDead)
		})
	}
	if err != nil {
		return nil, err
	}
	assoc.setSend(cr.send, cr.note)
	return cr.teardown, nil
}

func handleAssociate(app net.Conn) {
	var bindIP net.IP
	if ta, ok := app.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsUnspecified() {
		bindIP = ta.IP
	} else {
		bindIP = net.ParseIP("127.0.0.1")
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		socksReply(app, 1, nil)
		return
	}
	defer relay.Close()
	var controlIP net.IP
	if ta, ok := app.RemoteAddr().(*net.TCPAddr); ok {
		controlIP = ta.IP
	}
	assoc := &dgAssoc{relay: relay, control: app, controlIP: controlIP,
		outBucket: newTokenBucket(udpCeiling()), inBucket: newTokenBucket(udpCeiling())}
	logf(logInfo, "udp associate from %s", app.RemoteAddr())
	if cfg.EarlyReply {
		socksReply(app, 0, relay.LocalAddr())
		teardownCh := make(chan func(), 1)
		go func() {
			td, err := setupCarrier(assoc)
			if err != nil {
				logf(logWarn, "associate carrier failed: %v", err)
				assoc.closed.Store(true)
				_ = relay.Close()
				teardownCh <- func() {}
				return
			}
			teardownCh <- td
		}()
		go assoc.run()
		buf := make([]byte, 1024)
		for {
			if _, err := app.Read(buf); err != nil {
				break
			}
		}
		assoc.closed.Store(true)
		td := <-teardownCh
		td()
		return
	}
	teardown, err := setupCarrier(assoc)
	if err != nil {
		logf(logWarn, "associate carrier failed: %v", err)
		socksReply(app, statusCode(err), nil)
		return
	}
	defer teardown()
	socksReply(app, 0, relay.LocalAddr())
	go assoc.run()
	buf := make([]byte, 1024)
	for {
		if _, err := app.Read(buf); err != nil {
			break
		}
	}
	assoc.closed.Store(true)
}

func handleConnect(app net.Conn, target []byte) {
	logf(logInfo, "connect %s", formatTarget(target))
	if cfg.EarlyReply {
		socksReply(app, 0, nil)
		type res struct {
			st  stream
			err error
		}
		ch := make(chan res, 1)
		go func() {
			st, err := establishStream(target, nil)
			ch <- res{st, err}
		}()
		// The establishment result is always consumed; abandoning the
		// wait closes the eventual stream instead of orphaning it.
		abandon := func() {
			go func() {
				if r := <-ch; r.st != nil {
					_ = r.st.Close()
				}
			}()
		}
		// Buffer app bytes while establishment runs.
		var buffered []byte
		buf := make([]byte, 64<<10)
		var st stream
		for st == nil {
			select {
			case r := <-ch:
				if r.err != nil {
					logf(logWarn, "connect %s failed: %v", formatTarget(target), r.err)
					return
				}
				st = r.st
			default:
				_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, err := app.Read(buf)
				if n > 0 {
					buffered = append(buffered, buf[:n]...)
					if len(buffered) > 1<<20 {
						_ = app.Close()
						abandon()
						return
					}
				}
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					abandon()
					return
				}
			}
		}
		_ = app.SetReadDeadline(time.Time{})
		pumpBoth(app, st, buffered)
		return
	}
	st, err := establishStream(target, nil)
	if err != nil {
		logf(logWarn, "connect %s failed: %v", formatTarget(target), err)
		socksReply(app, statusCode(err), nil)
		return
	}
	socksReply(app, 0, nil)
	pumpBoth(app, st, nil)
}

func handle(app net.Conn) {
	defer app.Close()
	_ = app.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(app)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	has := func(m byte) bool {
		for _, x := range methods {
			if x == m {
				return true
			}
		}
		return false
	}
	if cfg.SocksUser != "" {
		if !has(2) {
			_, _ = app.Write([]byte{5, 0xff})
			return
		}
		_, _ = app.Write([]byte{5, 2})
		ah := make([]byte, 2)
		if _, err := io.ReadFull(br, ah); err != nil || ah[0] != 1 {
			return
		}
		user := make([]byte, int(ah[1]))
		if _, err := io.ReadFull(br, user); err != nil {
			return
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(br, pl); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(br, pass); err != nil {
			return
		}
		uh := sha256.Sum256(user)
		ph := sha256.Sum256(pass)
		euh := sha256.Sum256([]byte(cfg.SocksUser))
		eph := sha256.Sum256([]byte(cfg.SocksPass))
		ok := subtle.ConstantTimeCompare(uh[:], euh[:]) &
			subtle.ConstantTimeCompare(ph[:], eph[:])
		if ok != 1 {
			_, _ = app.Write([]byte{1, 1})
			return
		}
		_, _ = app.Write([]byte{1, 0})
	} else {
		if !has(0) {
			_, _ = app.Write([]byte{5, 0xff})
			return
		}
		_, _ = app.Write([]byte{5, 0})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		return
	}
	cmd, atyp := req[1], req[3]
	var addr []byte
	switch atyp {
	case 1:
		addr = make([]byte, 1+4+2)
		addr[0] = 1
		if _, err := io.ReadFull(br, addr[1:]); err != nil {
			return
		}
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(br, lb); err != nil {
			return
		}
		addr = make([]byte, 1+1+int(lb[0])+2)
		addr[0] = 3
		addr[1] = lb[0]
		if _, err := io.ReadFull(br, addr[2:]); err != nil {
			return
		}
	case 4:
		addr = make([]byte, 1+16+2)
		addr[0] = 4
		if _, err := io.ReadFull(br, addr[1:]); err != nil {
			return
		}
	default:
		socksReply(app, 8, nil)
		return
	}
	_ = app.SetDeadline(time.Time{})
	// Any pipelined app bytes sit in br; wrap so pumps see them first.
	conn := &bufferedConn{Conn: app, br: br}
	switch cmd {
	case 1:
		handleConnect(conn, addr)
	case 3:
		handleAssociate(conn)
	default:
		socksReply(app, 7, nil)
	}
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.br.Read(p) }
func (c *bufferedConn) CloseWrite() error {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return c.Conn.Close()
}

func main() {
	// Version and help print and exit without loading
	// a config, alone or beside one config path.
	switch clientCommand(os.Args[1:]) {
	case "version":
		fmt.Println("specter-client", version)
		return
	case "help":
		fmt.Println("usage: specter-client [config.json] [--version | --help]")
		return
	}
	initLog()
	loadConfig()
	host, _, _ := parseSocksListen(cfg.SocksListen)
	loopback := isLoopbackHost(host)
	if !loopback && cfg.SocksUser == "" {
		if !cfg.AllowInsecureBind {
			log.Fatal("socks_listen is not loopback and no socks_user is set; set socks_user/socks_pass or allow_insecure_bind")
		}
		warnConfigf("warning: SOCKS listening on a non-loopback address without authentication")
	}
	ln, err := net.Listen("tcp", cfg.SocksListen)
	if err != nil {
		log.Fatalf("listen: %s",
			scrubSecrets(err.Error(), cfg.SocksListen))
	}
	// Configured addresses are not quoted at startup:
	// a credential pasted into an address field is
	// address-shaped and must not reach the log.
	logf(logInfo, "specter-client %s transport %s mux %s trunks %d",
		version, cfg.Transport, cfg.Mux, cfg.MuxTrunks)
	sem := make(chan struct{}, 512)
	backoff := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err != nil {
			logf(logWarn, "accept: %v", err)
			time.Sleep(backoff)
			if backoff < time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Millisecond
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				handle(c)
			}()
		default:
			_ = c.Close()
		}
	}
}
