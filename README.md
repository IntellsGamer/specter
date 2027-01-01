# Specter

A tiny obfuscated TCP/UDP relay protocol: a Go server plus Go and Python
SOCKS5 clients. Obfuscation here means bucket padding, no QUIC
fingerprint, and silent close on bad input — not protocol mimicry; there
is no TLS cover, and a network that blocks unknown protocols outright
will block Specter too. Point any SOCKS-capable app (v2ray, browsers, curl) at the
local client and it rides to the server inside Specter's framing. The
full wire protocol is specified in [docs/SPEC.md](docs/SPEC.md).

**Version 4.1.0 (wire break was 4.0.0).** The wire version is `0x05` only.
Servers silently reject `0x03`/`0x04` hellos and clients never fall back to
an older mode: the mode is chosen by client configuration and authenticated
in the handshake, never negotiated down by the network. Upgrading
across the wire break requires both ends: a 4.x client cannot talk to
a 3.x server or vice versa. The 4.1.0 handshake (padded hello/reply
with PSK-independent size distributions) also requires both ends
on 4.1.0+: a 4.1.0 client cannot talk to a 4.0.x server or vice
versa, and the `udp-mux` mode
added in 4.1.0 likewise needs a 4.1.0+ server (an older server
silently rejects it and the client fails honestly, with no fallback).
A version mismatch therefore looks like a handshake timeout on the
client. When the hello's wire-version byte itself differs, the
server may log the rejected version, rate-limited, on both TCP and
UDP — but only for a complete hello whose tag verifies under a
configured PSK, so the line is authenticated evidence that a
PSK-holding peer (or a replay of its captured hello) presented
another wire version, never a reaction to arbitrary traffic.
Its absence proves nothing: the rate limit can suppress the
genuine entry, and a hello that never reaches the server logs
nothing, so a missing line does not distinguish a version
mismatch from a blocked port. A
4.0.x/4.1.0 mismatch speaks the same wire version with different
hello framing, so it fails parsing or authentication silently and
cannot be logged as a version mismatch; it looks like a timeout
in the server log as well.

**Downloads:** see [Releases](https://github.com/IntellsGamer/specter/releases):

- Client: `specter-client-darwin-amd64`, `specter-client-darwin-arm64`,
  `specter-client-linux-amd64`, `specter-client-linux-arm64`,
  `specter-client-windows-amd64.exe`, `specter-client-windows-arm64.exe`
- Server: `specter-server-linux-amd64`, `specter-server-linux-arm64`

Verify a downloaded binary against the SHA-256 digest published
with its release before running it (`sha256sum <file>` on Linux,
`shasum -a 256 <file>` on macOS, `Get-FileHash <file>` in
PowerShell); a digest that does not match the release page means
the file is not the released binary — do not run it.

The server is **Linux-only**: only Linux server builds are
provided and supported, and the server's config/PSK trust
checks assume Linux filesystem and ACL semantics. The Go
client is provided for Linux, macOS, and Windows; the Python
client is portable where its dependencies run. Windows and
macOS client behavior beyond compilation and the checks
stated in this document should not be read as server support
on those platforms.

Run the client once and it writes a dummy `config.json` at its
default location — beside the resolved Go client binary, beside
the real `client.py` for the Python client (a symlinked client
reads and writes beside its target, never beside the link; if
the Go client's executable symlink cannot be resolved, startup
fails rather than falling back to the link's directory), and
never in the working directory — created
restricted to your account (with a popup when a display is
present) — fill in your server details. The dummy's server address
is `203.0.113.10`, a documentation-range placeholder, with a
placeholder PSK: both are recognized as unset, the client refuses
to dial the placeholder address even after only the PSK has been
edited (the message then names the server as the missing piece,
and vice versa), and a complete environment
configuration can bypass the dummy instead. The placeholder
address copied into `server_ip` is refused the same way in the
Go client, in its plain and IPv4-mapped spellings: it neither
completes a placeholder `server` nor overrides a real one. The
Python client treats any non-empty `server_ip` as completing
the config and dials it, placeholder included, so do not carry
that value across clients. Other documentation-range addresses
are ordinary literals in both. If the directory is
replaceable beyond its owner (group/other-writable without sticky
protection, or the Windows equivalent), the dummy is refused rather
than left swappable: create the config manually in a private
directory instead and pass its path explicitly.

> **Warning:** Specter has real forward secrecy (X25519 + HKDF per
> connection) and authenticated frames, but it is NOT independently audited.
> Use WireGuard / Trojan for anything that needs a certified guarantee.

> **Warning — what the PSK means:** anyone holding the PSK can make the
> server connect to anything the server can reach. Since 4.0.0, private,
> loopback, link-local and other non-public target ranges are **blocked by
> default** (`SPECTER_BLOCK_PRIVATE=on`); set it to `off` only if you
> deliberately want LAN/localhost targets, and understand that every PSK
> holder then has that reach too. Issue per-client PSKs (below) if more
> than one person uses the server.

## Layout

```
specter/
├── server/                  # Go relay server (stdlib + x/crypto/x/sys)
│   ├── main.go
│   ├── go.mod / go.sum
│   └── env.example          # server env vars; optional JSON config too
├── client-go/               # Go SOCKS5 client (use this)
├── client/                  # Python SOCKS5 client (legacy, portable)
│   ├── client.py
│   └── config.example.json
├── docs/SPEC.md             # full wire protocol specification
├── primtest/                # primitive test vectors (Go + Python)
├── specter-server.service   # hardened systemd unit
├── .gitignore               # keeps configs/keys/tickets out of git
├── LICENSE                  # MIT
└── README.md
```

## How it works

```
app → SOCKS5 127.0.0.1:10867 → [Specter/TCP or /UDP] → server → target
```

1. The app makes a normal SOCKS5 `CONNECT` (IPv4 / domain / IPv6) or
   `UDP ASSOCIATE` to the client.
2. The client opens (or reuses) a Specter session to the server and streams
   both directions as authenticated records/datagrams.
3. The server verifies, dials the target itself (domain names are resolved
   server-side, never by the client), and relays.

### Modes

| Mode | Transport | Shape | Use |
|------|-----------|-------|-----|
| `mux` | TCP | One trunk connection carries up to 256 streams, with per-stream credit flow control | Go client default |
| `single` | TCP | One session per SOCKS connection | `mux:"off"`, Python client |
| `udp-mux` | UDP | The mux frame layer over one persistent reliable-UDP session: many streams, no per-connection handshake or slow-start | `transport:"udp"`, `mux:"on"` (Go client) |
| `udp-stream` | UDP | Reliable ordered byte stream to one TCP target, retransmit + congestion control both directions | `transport:"udp"`, `mux:"off"` |
| `udp-dgram` | UDP | Unreliable per-packet datagram relay | UDP ASSOCIATE with `mux:"off"` over UDP (in `auto`, raced against the single-stream TCP carrier) |

Client `transport` is `tcp`, `udp`, or `auto` (default; races a TCP leg
against a UDP leg and keeps the first that establishes, tearing the
loser down). Both legs may dial the target, so the target can see two
connections with one closed immediately — pick a transport explicitly
if that matters. There is no fallback to an older protocol version in
any mode — if the handshake fails, the connection fails.

With mux, the client keeps a small pool of trunks (`mux_trunks`, default 4,
range 1–8), created lazily as load grows. Each stream is pinned to one
trunk for its whole life, so one lossy trunk stalls only its own streams
instead of everything. That holds on both carriers: TCP trunks are record
connections, UDP trunks are persistent reliable-UDP sessions carrying the
same mux frames. In `auto` with mux on, the race is TCP mux against
UDP mux; with mux off, single against `udp-stream`.

> **Warning — server mux off breaks a default client.** Client
> `mux:"auto"` is only a shared-file alias for `mux:"on"`; it is
> not a fallback that discovers a non-mux server. A server with
> `SPECTER_MUX=off` (or `"mux": false`) refuses both mux
> carriers (TCP mux and udp-mux) — the server warns at startup
> that mux is off and mux clients will be refused — so a Go
> client left at the
> default `mux:"auto"` — or set to `mux:"on"` — cannot connect at
> all, on either transport, and the failure looks like a handshake
> timeout. There is no network-selected downgrade. To use a
> mux-off server, set `mux:"off"` in every Go client config (the
> Python client never muxes and is unaffected).

| Server `SPECTER_MUX` | Client `mux` | `transport:"tcp"` | `transport:"udp"` | `transport:"auto"` |
|---|---|---|---|---|
| `on` (default) | `auto`/`on` (default `auto`) | TCP mux | udp-mux | races TCP mux vs udp-mux |
| `on` (default) | `off` | single | udp-stream (CONNECT); udp-dgram (ASSOCIATE) | races single vs udp-stream (CONNECT) |
| `off` | `auto`/`on` | refused — no connection | refused — no connection | both legs refused — no connection |
| `off` | `off` | single | udp-stream (CONNECT); udp-dgram (ASSOCIATE) | races single vs udp-stream (CONNECT) |

The server's own `SPECTER_TRANSPORT` (`tcp`/`udp`/`both`) further
limits which legs can establish at all; it does not change the
mux rule above. UDP ASSOCIATE with `mux:"off"` uses a
single-stream session over TCP or a udp-dgram session over UDP
(in `auto`, those two carriers race), so ASSOCIATE still works
against a mux-off server only when the client is also mux-off
(or is the Python client).

## Wire format (v4)

All integers big-endian. The PSK is a 32-byte long-term key used for
handshake authentication and as key-schedule input — never directly as a
traffic key. Stealing the PSK later does not decrypt past sessions (the
retained raw copies of both ephemeral private keys and the shared
secret are overwritten after key derivation; AEAD cipher state
derived from the session keys cannot be wiped and is dropped
instead). ChaCha20-Poly1305 everywhere.

### Handshake

Handshake sizes are drawn per connection from distributions common
to every PSK, so the sizes an observer samples do not depend on the
PSK and cannot by themselves link a deployment across client
addresses. "Uniform" here is always uniform over a conditional
range, never over one fixed interval for every handshake: the
UDP hello total's lower bound rises with the hello padding draw
(`need`, below), a RETRY total is truncated at the triggering
hello's length, and a UDP reply pad draw is truncated by the
amplification cap (non-binding for a conforming hello, below).
Acceptance ranges are wider than draw ranges — a receiver frames
a hello pad up to the 1024-byte cap and accepts UDP hello totals
from 576 to the 1280-byte datagram cap — so an accepted size
outside a draw range is not by itself evidence about the sender's
PSK either. Within those conditions: hello
padding and reply padding are each uniform in 16–590 bytes, the UDP
hello datagram total is uniform in `[max(576, need), 1214]` (where
`need` is the smallest total that fits the hello, its tag, the
session id and header, the AEAD tag, a longest-form target, and
the appended expiry and cookie, reserving the longest target
form regardless of the actual target so the total length
distribution does not leak the target length), and a RETRY total
is uniform in 576–1214
truncated at the hello length. The padding one-bit ratio target is
drawn per packet (per connection for the hello and reply pads) from
400–600 permille, so no fixed per-PSK ratio is measurable from a
handful of pads either. Handshake padding is shaped padding: random
bytes bit-adjusted so the fraction of one bits sits within about
0.02 of the drawn target, never an all-zero run. DATA chunking
still uses the 1200-byte cap. Exact ranges and acceptance bounds
are in SPEC Section 3.1.

Client hello (`95 + padLen` bytes, `padLen` uniform in 16–590):

```
helloC = ver(0x05) | transport | mode | padLenMasked(2) | random(2) |
         nonce(16) | ephC(32) | ticket(24) | shapedPad(padLen)
padLenMasked = padLen XOR nonce[0:2] (big-endian)
tag = HMAC-SHA256(PSK, "specter-v4 client-hello" || helloC)[0:16]
```

`helloC` is `79 + padLen` bytes; the tag, transcript hash, and
early keys cover all of it, padding included. The server frames
the hello from the masked `padLen` (above 1024 is invalid framing)
and does not range-check it against any per-PSK range: padding
length is not authenticated shape, and a peer drawing from the
common distribution is never rejected for leaving a narrower
range. On UDP the server likewise accepts hello totals from 576
to the 1280-byte datagram cap.

Server reply (`76 + padLen` bytes on TCP; on UDP prefixed with
the 16-byte session id, `92 + padLen` bytes total exactly):

```
reply = ver(0x05) | ephS(32) | ticket'(24) | earlyAccepted(1) | padLenMasked(2)
padLenMasked = padLen XOR ephS[0:2] (big-endian)
tag = HMAC-SHA256(PSK, "specter-v4 server-hello" || helloC || sid || reply)[0:16]
wire = reply | tag(16) | shapedPad(padLen)
```

The reply body is 60 bytes and the tag covers the body only, not
the shaped padding after it. `padLen` is drawn uniformly from
16–590; on UDP the draw is additionally capped so the whole reply
datagram stays within three times the hello datagram length (for
a conforming hello of at least 576 bytes that cap is above the
draw range and does not bind). On UDP the hello datagram total is
drawn as above, the cookie-retry hello reuses that same total
with a 36-byte-shorter AEAD plaintext (the appended
expiry and cookie take the room), and the hello plaintext padding
is shaped padding, not zero padding. Hello retransmissions resend
the cached sealed datagram byte-identically; rebuilding would
reuse the AEAD nonce under the same hello key and sequence. A
RETRY datagram is variable-length too: drawn uniformly from
576–1214 truncated at the hello length so it never amplifies,
with shaped padding after the cookie; clients accept only totals
in that truncated range for their hello, and range-check the
reply `padLen` against 16–590 on TCP (only the 590 maximum on
UDP, where the amplification cap may cut a draw below the
minimum) before consuming padding. Pad content is unauthenticated
and not inspected.

(`sid` here is the 16-byte session id on UDP and zero bytes on TCP —
`sidOrEmpty` in the spec; the transcript hash below uses the same
convention.) The client verifies the reply tag — a MITM without the PSK cannot complete
the handshake. Low-order X25519 points are rejected on both sides before
anything is dialed; on UDP the server validates the client ephemeral
before issuing any RETRY cookie, so a low-order ephemeral earns no
cookie and leaves no issuance record.

**Plaintext handshake fields and residual linkability.** The
handshake is authenticated, not encrypted. Every field below
travels in plaintext and is visible to any observer of the
handshake, in addition to the packet sizes, timing, and the
endpoint addresses themselves:

- Client hello: `ver`, `transport`, `mode`, `padLenMasked`,
  `random`, `nonce`, `ephC`, `ticket`, the shaped padding, and
  the 16-byte hello tag. On UDP also `sid`, the datagram type
  and sequence fields, and — in the cookie-retry form — the
  plaintext `expiry` and `cookie` appended after the ciphertext.
  (The hello target and early data ride inside AEAD ciphertext;
  their lengths are shaped by the padding, not hidden outright.)
- Server reply: `ver`, `ephS`, `ticket'`, `earlyAccepted`,
  `padLenMasked`, the 16-byte reply tag, and the shaped padding;
  on UDP the `sid` prefix as well.
- RETRY (UDP): `sid`, type, sequence, `expiry`, `cookie`, and
  the shaped padding.

The ticket fields make consecutive sessions **deterministically
chainable** by a passive observer, and the common padding
distributions do not prevent this: the reply to one handshake
carries a fresh `ticket'` in plaintext, the client caches it and
presents that same value as `ticket` in its next hello (while it
stays fresh, up to its 120-second validity), and
`earlyAccepted` in the next reply confirms in plaintext whether
a valid ticket was presented. An observer who sees both
handshakes therefore links them as the same client returning to
the same server — across a change of client address or port as
well, since the chain is the ticket value itself, not the
address it was issued to — and can follow the chain for as long
as each session mints the ticket the next one presents. What the
common distributions buy is narrower: sampled sizes and padding
ratios carry no PSK identity, so they do not link a deployment
across addresses for an observer who cannot already chain
tickets (for example one who sees only cold hellos, or only one
side of each handshake). Specter does not provide unlinkability
between a client's successive sessions against an observer of
the handshake path; treat session chaining by ticket as a known
property, not an anomaly.

### Keys

```
TH  = SHA256("specter-v4" || helloC || ephS || sid)
PRK = HKDF-Extract(salt=TH, IKM=X25519(shared) || PSK)
keys = HKDF-Expand(PRK, "c2s key"/"c2s iv"/"s2c key"/"s2c iv")
```

The transcript hash binds version, transport, mode, both ephemerals and
the session id into every key. Directions use separate keys and IVs, so a
record reflected back at its sender cannot decrypt. Nonces are counters
(`IV XOR seq`), never transmitted and never reused under the same key.
Counters never wrap: a session is terminated instead of sealing at
or past its ceiling — 2^63 for TCP record and UDP stream sequences,
2^55 for the UDP control counter, so the last usable values are
one below each ceiling.
Associated data binds version, transport, mode, direction, frame type,
sequence number and session id.

**Per-client PSKs:** `SPECTER_PSK` (or the PSK file) may hold a
comma-separated list. The server trial-verifies the hello tag against all
of them and derives the session from the matched one. Holders of different
PSKs cannot read or forge each other's traffic, including early data.
With a single shared PSK, every holder can still decrypt and forge other
holders' *early* data (below) and actively MITM their handshakes — forward
secrecy protects recorded post-handshake traffic against later PSK
compromise, not against a current holder. Issue distinct PSKs per person.

### Early data (0-RTT) and tickets

Single-stream and UDP modes send the target in the first flight (on
UDP, first data can ride along when the application has already sent
bytes; on the SOCKS path that is usually just the target), under
early keys derived from the PSK and the hello.
Early keys have no forward secrecy, so they are bounded hard:

- Dialed/sent early only when the hello nonce is **fresh** (never seen)
  **and** the client presents a valid server-issued **ticket**. A
  **RETRY cookie** is narrower still: it proves return routability,
  establishes the session, and lifts the amplification cap on its
  single consumption, but it never authorizes an early dial, early
  server-to-client data, or delivery of the client's early data in
  any mode; dialing waits for forward-secret proof. It never authorizes
  pre-proof SYN dialing in udp-mux — that requires a fresh nonce
  with a valid ticket, or forward-secret proof; on those same
  ticket terms an early SYNACK or SYNFAIL rides the udp-mux byte
  stream as early server-to-client data within the early bounds,
  and a standalone ACK is owed for accepted early data there —
  and in udp-dgram
  and TCP mux modes the early flag is informational only, with no
  early dial or data behind it. Tickets are presented in the hello, refreshed in the
  reply to a fresh-nonce hello (a replayed hello's reply carries
  the all-zero ticket instead, so a replay cannot harvest a fresh
  one; a reply carrying a minted ticket spends the nonce once any
  of its bytes reaches the wire — a partial TCP write counts as
  written, and only a zero-byte write failure rolls the nonce
  back — even if proof then fails, so one captured hello mints at most
  one ticket), valid 120 s, and bound to the exact client address and
  mode. A
  ticket is a **plaintext bearer token**: it travels unencrypted in
  hello and reply, so an observer learns it — alone it grants no
  access without the PSK, but it does let that observer chain
  this session to the next one that presents it (see "Plaintext
  handshake fields and residual linkability" above), and even
  with the PSK it only skips the
  RETRY round trip, from the same egress IP (NAT-mates share that
  binding), for the same mode, for 120 s. It is not a credential;
  a cookie is bound to the PSK, the client address and port, the
  hello nonce and ephemeral, the session id, the mode, and the
  target, expires 60 s after issue, and is single-use: a consumed
  cookie without a valid ticket establishes no second session,
  and beside a valid ticket it establishes on the ticket's terms
  with the peer unvalidated, so the replay does not lift the
  amplification cap a second time (a live session's duplicate
  hello still gets the reply resend);
  it never authorizes an early dial, delivery of the
  client's early data, or pre-proof mux SYN dialing. A replay of a
  hello whose nonce the server has already recorded never re-dials
  the target and early data is never re-delivered: within the
  nonce-cache window (130 s) the nonce is not fresh, after it the
  captured ticket has expired (120 s validity, per-boot ticket and
  cookie keys, so restarts invalidate both too). The exact cache
  holds 262,144 records, and unconsumed RETRY issuance records are
  capped at three quarters of it, reserving the rest for consumed
  nonces so a flood of first hellos cannot occupy every slot.
  Overflow leaves a Bloom-filter tombstone instead of no record:
  three partitioned filters track consumed nonces, issued nonces,
  and issued nonce+address bindings separately, each rotating in
  65 s generations so a tombstone stands between 130 s and 195 s
  and then expires, and none survives a restart. A presentation
  that overflows the exact cache reads unknown-freshness for that
  presentation — not fresh, no early acceptance or early dial, no
  new ticket, but the session still establishes and dials after
  FS proof — while its tombstone makes a later replay read seen
  rather than unknown again. A RETRY issued past the exact or
  issuance cap likewise leaves issued and binding tombstones, so
  its cookie presentation reads unknown even if the exact cache
  has room by then, never fresh. A cookie presentation whose
  nonce reads consumed, with no valid ticket, establishes
  nothing; one whose issuance tombstone names another address
  establishes unvalidated with no early dial and consumes the
  nonce for the first address too where the consumption can
  be recorded. A cookie lifts the amplification cap only
  when its presentation consumes it exactly once — a fresh
  nonce, or an unknown nonce whose consumption was recorded.
  Tombstones are probabilistic and adds per generation are capped
  at the exact-cache size, bounding saturation: past the cap a
  presentation leaves no tombstone and reads unknown, as a full
  cache did without tombstones, and a cookie presentation in
  that state establishes unvalidated on every repeat, so the
  amplification cap holds. Saturation never launders a
  nonce into freshness: a nonce refused as unknown because
  the exact cache or a tombstone generation was saturated
  does not become fresh when the cache later drains within
  the ticket and cookie validity window — a repeat
  presentation inside that window still reads not fresh,
  with no early dial, no minted ticket and no cookie lift
  earned from the drain alone. A false positive never grants
  freshness or an early dial; it can only withhold early
  acceptance, or make a cookie-only presentation read consumed
  and establish nothing, at a bounded rate (about a tenth of a
  percent per generation at the add cap). The saturation
  epoch mark (130 s from the refused recording) survives
  Bloom rotation and a still-full exact cache: a presentation
  that records its tombstone only after rotation freed room
  still reads unknown-saturated and earns no cookie lift,
  since it may be the nonce whose recording saturation
  refused. A tombstone is
  committed only for a presentation whose response actually
  reaches the wire or is otherwise admitted: a RETRY or reply
  that fails before any byte is sent does not burn the nonce.
  Presenters racing one staged issuance share the staged
  record, which commits when any presenter's RETRY reaches
  the wire and drops when every write has failed; merely
  observing it commits nothing. No path makes a
  recorded or tombstoned nonce fresh again or authorizes a
  second early dial.
  A captured hello carrying the all-zero absent ticket is no
  exception: the zero ticket is simply invalid, never a wildcard,
  so replaying that hello can never become early-accepted by
  waiting — on TCP it establishes at most an FS session with no
  early dial, and on UDP it draws at most a RETRY and cannot be
  turned into the cookie-retry form without the PSK. The session is
  established under forward-secret keys and dialing waits for the
  client to re-send under FS keys. Answering a hello with RETRY
  records its nonce as issued to the presenting IP address (the
  cookie itself also binds the port), so a
  captured hello replayed from another IP cannot combine with
  a cookie issued to the replaying IP to dial early — a cookie
  never authorizes an early dial at all, including after the
  nonce record expires or the server restarts; the cookie
  retry is fresh only from the IP that first presented the
  hello. (If a captured hello reaches the server from the replaying
  IP before the original client's does, that first presentation
  binds the issuance there, indistinguishable from the client
  appearing at a new address.) Clock disagreement between the
  endpoints can make a ticket unpresentable and lose 0-RTT, but it
  does not fail the session: a reply ticket outside the client's
  local validity window is simply not cached or presented. A cold client
  with no ticket pays one extra RTT once, then steady-state 0-RTT.
  Neither client seals early UDP DATA on a cold hello: both
  send the target in the hello (and the TCP early target
  record), but application DATA is queued unsealed — in the
  Go client's backlog, in the Python client's output buffer —
  and sent under FS keys after the reply, unless the hello
  presented a locally fresh ticket. A RETRY cookie alone does
  not unlock it, since a cookie never authorizes delivery of
  the client's early data, and an `earlyAccepted` reply to a
  cold hello is rejected as contradictory by both clients.
  Early retransmission is byte-identical and window-bound at
  every sender (Python re-sends only inside hello+3 s, Go sends
  early datagrams once in the handshake, and the server
  retransmits early data only while its early window is still
  open and before FS proof; past that gate unacknowledged
  early data is re-sealed under FS keys instead).
  Early acceptance covers data only — early ACK/status/datagram/reset/
  FIN/mux-control frames are not acted on, and neither are the
  piggyback ACK fields or echo timestamp inside an accepted early
  DATA datagram, so early-key traffic cannot retire sent data,
  move the receive window, or steer RTT sampling. A standalone ACK is
  FS-sealed only and doubles as the proof sent right after the
  reply; before FS proof the server sends one only to acknowledge
  accepted early DATA inside the early window, so a malformed,
  duplicate, or replayed datagram cannot draw FS-sealed traffic to
  an unproven peer or retire early keys. A FIN waits for
  forward-secret proof instead of being sealed under early keys.
- Caps: at most 16 KiB / 64 datagrams of early data each direction,
  inside one time window that closes at the earlier of 3 s from the
  hello and 2 s after the reply is sent or processed — neither bound
  extends the other, the clocks are local and unsynchronized, and
  early data arriving after the receiver's window closes is dropped
  and recovered under FS keys, not delivered late. Then the sender
  pauses until forward-secret keys are proven; first-flight
  data past a bound waits in backlog for FS transmission,
  in order, rather than being discarded at the bound. No FS
  proof within 5 s of the hello kills the session, so an attacker dropping
  FS packets cannot pin a session on early keys.
- On the first FS packet, early and hello keys are retired (retained
  raw key copies overwritten, further use barred, AEAD state dropped
  rather than wiped) and early packets are rejected outright. Unacked
  early data is re-sent under FS keys.

### TCP records

```
len u16 | AEAD(type u8 | dlen u16 | data | zero pad)
```

Max payload 8 KiB per record in mux mode, 16 KiB single-stream. Full
records carry no padding; short tail records are padded up to a size
bucket (64/128/256 B steps plus jitter). Receivers accept at most
512 bytes of zero padding on any record, full records included, and
reject non-zero padding. Reads are coalesced, so bulk
overhead is small — padding exists to blur small-message sizes, not to
make every record the same size. Measured on loopback (counting proxy,
bulk transfer, wire bytes vs payload):

| Mode | 4.0.0 down | 4.0.0 up | 3.5.1 |
|------|-----------|----------|-------|
| mux | +0.6% | +0.4% | ≈ +51% |
| single | +0.3% | +0.3% | ≈ +35% |

Loopback numbers isolate framing/padding cost; on a real path, TCP/IP
headers and retransmissions add their own share. Record types cover
data, FIN/RST half-close, dial status, and UDP-associate datagrams.

Mux frames ride one per record: `sid u32 | type u8 | flags u8 | dlen u16 |
data`, with SYN/SYNACK/SYNFAIL/DATA/FIN/RST/WIN/PING/PONG/UDPDG types.
Flow control is credit-based from byte zero (at most 1 MiB initial
window per stream per direction — the server may admit a smaller
one under aggregate pressure, advertised in SYNACK, and the client
advertises a smaller one in a SYN trailer when its trunk's
promised windows leave less than the full window for a new stream,
with no trailer meaning the full window and the server clamping
the advertised value to the 64 KiB minimum and 1 MiB maximum —
exact-byte grants, and autotuning: up to 16 MiB client-side,
fair-share budget-limited on both sides, server-side across trunk,
client address, and global demand and client-side against the
trunk queue budget with a minimum window reserved for every free
stream slot, so a first stream cannot take the whole budget while
others are pending, while growth may still spend that reserve
down to half the fair share within the queue cap's headroom
after those future minimums, and decay and admission sweeps
shrink an idle or trickle window toward its fair share by
its unused part, so maxed incumbents cannot pin a new bulk
stream at the minimum; the budget charges the larger of
the window and the credit already promised to the sender,
and that charge returns only as the promise retires —
withholding earned credit (the whole grant at trickle
rates, half at bulk rates, smooth between) and a decay
clock halving the excess over its target every ten seconds
lower both the acceptance ceiling and the promised window
toward the charged window, so a trickle or idle sender's
unused credit expires in tens of seconds instead of
standing at its granted size, and its budget share is
re-spent only once the promise it backed has retired.
Data parked against a promised window stays bounded by
that promise and the promised sum stays inside the queue
cap, so streams bursting credit they were granted park
instead of resetting each other). The fair-share denominator
counts active and pending demand, not idle incumbents: one bulk
stream beside hundreds of idle ones is not divided down to the
minimum window by streams that are not sending. Grant
assessment judges demand as it stands when the grant is
assessed: actively sending or pending streams count toward
the fair share a window is decayed or grown toward, idle
incumbents neither dilute an active stream's share nor
earn growth, and a resumed stream is judged on its
sustained resumed rate, not on demand recorded before its
idle gap.
Writer batches are small and rate-sized: on TCP trunks both the
server and the Go client size the batch at a quarter of the proven
write-buffer level, floored at 16 KiB and capped at 64 KiB; on UDP
trunks both size the batch to about 50 ms of the estimated rate,
peak-held with a one-second decay so an acknowledgement-burst dip
does not collapse it, clamped to [2 KiB, 64 KiB], and both use the
2 KiB floor while no estimate stands (the Go client sizes to its
aged post-idle estimate when one stands), so an unproven path never
gathers a maximum batch ahead of interactive streams.
Control/WIN shares are bounded (server: at most half and a
quarter of the batch respectively),
pending WIN credit rotates across stream ids in both writers so a
share smaller than the pending set cannot re-serve the same streams
every gather, and stream data is scheduled by deficit round-robin:
every backlogged stream accrues an equal share of the
batch's data budget on every gather, served or not, capped
at about one quantum past a share, so a stream a gather's
control, WIN or priority shares leave unserved keeps its
accrued share into the next gather instead of restarting
behind the streams that were served, no stream banks
credit gather after gather to dump full batches ahead of
bulk at several times its fair share. The fairness statement
is a long-horizon one, not a per-gather or short-window bound:
for streams that stay continuously backlogged with comparable
demand, over a horizon long enough that one quantum and one
batch are small against each stream's accrued share (many
gathers, not a handful), cumulative DRR service holds each
such stream within about a fifth (±20%) of its fair share of
the data budget. No such bound holds over a single gather or
a short run of gathers — control, WIN, and priority shares,
frame-size quantization (a share below one frame), streams
joining, leaving, or going idle, and the priority lane can
each move a stream well past a fifth of fair share over short
horizons, and the accrued deficit, not the ±20% figure, is
what guarantees an unserved backlogged stream its turn over
successive gathers. Accrual rounds repeat within a gather
while the batch still has room a backlogged frame or a
room-sized slice of one can fill, large bulk queues
accruing in the rounds too, so a share below one frame
beside many streams delays a frame by rounds, not by
gathers, and the batch fills instead of truncating. In
the server writer a DATA head too large for the batch
room left slices to that room at its credit standing, so
a maximum frame on a rate-sized batch fills the batch
instead of moving only a guarantee slice per gather.
Frame charges are carrier-aware: TCP charges worst-case
sealed-record padding, while UDP charges the length-prefixed
frame scaled by the datagram wire ratio, matching carrier
coalescing — charging UDP gathers at TCP padding left batches
half empty beside small frames.
An established stream whose whole queue is at most one
quantum is served ahead of bulk within a bounded half-batch share in
both writers, charged to its accrued credit, so interactive
traffic does not wait a batch per bulk stream on a slow
link, while the accrued deficit guarantees bulk progress
across gathers even when one gather's priority share
leaves it unserved.
An aged oversize UDP-associate frame that waited beside backlogged
bulk may take one turn past the control share per gather while the
batch is at most half full; that turn does not consume the WIN
reserve, and the first pending WIN still rides the same batch.
In the server writer, priority-lane DATA slices to the credit
standing and to a per-stream share of twice the batch's fair
share (batch over backlogged streams, floored at 16 bytes)
counted across the lane and DRR service together while bulk
waits, so a queue refilling one small frame per gather cannot
take that frame whole at several times its share; queued-large
streams are exempt from that share cap in DRR service, and
with no bulk waiting the lane is work-conserving. The bulk
guarantee slice is one fair share of the batch among the
bulk queues it rotates over, capped at a quarter of the
batch beside a large bulk queue, and the priority and DRR
shares leave that slice's room open: counting every
backlogged stream in the slice denominator let fresh
streams churning through the lane shrink it to its floor
while filling the batch, collapsing bulk share for as
long as the churn lasted. Debt from a
guarantee frame stands and is repaid by accrual instead of
being forgiven when priority shares filled the batch, so the
guarantee rotates instead of re-serving the same queue.
TCP trunk socket buffers start at 16 KiB requested per direction
and adapt per direction over 200 ms windows. On Linux the
advertised receive window clamp (TCP_WINDOW_CLAMP) starts at
the floor usable window (20,480 bytes) and tracks the read
level at five quarters of the request, to about 1.25 MiB at
the ceiling level, growth and shrink alike: setting SO_RCVBUF
locks out receive autotuning, so the buffer alone would leave
the advertised window at its initial value and cap a long path
near the floor window per RTT however far the buffer grows.
The first window after a start or an idle gap over two seconds
is a warmup window
(scaled to the known RTT, capped at one second) that changes
nothing, because completions in it measure the kernel queue
filling, not the link. Later windows grow the level only on
proven rate, bounded by wire movement where the platform reports
it — acknowledged bytes for writes, received bytes for reads —
never by kernel-buffer movement alone; the bound applies on
every window, with a wire anchor younger than the RTT bounding
by its delta over a full RTT, so fill a growth just opened
cannot prove the next growth on a long path; that young-anchor
bound gates growth only, and shrink waits for a mature anchor
at any RTT, since windows close on a young anchor before one
closes mature on a long path and the bound understates a
steady rate by the anchor age over the RTT. The
write and read levels are both sized so the usable window
holds about the bandwidth-delay product plus a queue allowance
over the usable-window ratio (five quarters where the kernel
doubles the request) — sizing
the read request by the effective buffer instead would make
the window cap the measured rate below the rate that sized it
and collapse the level in closed loop (rate × minimum RTT from
platform TCP info; the Go client also falls back to its trunk
PING/PONG samples), to at most 1 MiB requested. The two
tuners no longer size alike: the server keeps rate ×
(minimum RTT + 50 ms) rounded up to the next level, while the
Go client sizes at rate × (minimum RTT + 35 ms) to the
nearest level (never under the 16 KiB floor by sizing alone),
because rounding up through the finer steps stood far more
queue than the allowance meant to hold. Nearest sizing is
only the settled want where it does not undershoot the window
the rate clocks: in the undershoot shapes — a raw want under
the level with the sample minimum confirming the baseline, or
excess past the allowance and its band, or a full window
whose raw want nearly reaches the level — the client instead
rounds up at the wider 50 ms allowance, so the level a rate
admits sizes a want at or above itself, and a queue verdict
standing over the excess keeps the nearest want it judged.
Shrink has the matching hysteresis: inside the confirmation
band, a level whose raw 50 ms want fits inside it (past the
next level down, at most the level) stands instead of
shrinking to the nearest level and probing back at an
unchanged rate. A
buffer-limited direction may jump, and a long path may probe
at most one doubling past the standing level, only with
saturation evidence: a measured BDP past 92% of the usable
window is the strong mark, past 75% on three consecutive
mature windows the weak mark, and past about 34% the deep mark
for a rate depressed further under the window cap, judged by
the raw unquantized want so a want quantizing back to the
level it just reached does not pin there. Deep persistence
scales with the depression — ten mature windows past 60% with
the want under the level or at the floor, thirty in the
quantization trap at a level a deep probe reached or
between 55% and 60%, forty down to 48%, far longer at a
settled level no deep probe reached, and minutes of mature
windows between about 34% and 48%, where a depressed cap is
indistinguishable in one window from a genuinely slow path
at the same rate — and its probe steps
one finer level instead of doubling, including just under
the 100 ms probe floor where only the deep tier may probe.
Jump
and probe combined grow the level at most fourfold per
window. A shrink suppresses re-probing for 30 seconds, or,
when it returns a probe the next windows did not prove, ten
minutes on the client and five minutes on the server;
suppression is keyed to the level shrunk from as
well as about the shrink rate, so demand oscillating past
the rate bypass does not re-probe on every swing, while
BDP-want growth is never suppressed, and a resumed rate at
twice the suppression rate bypasses it. Only its deadline
clears it; baseline expiry and an idle gap do not. An idle
gap neither dilutes the next burst nor counts as a low window,
and low windows, suppression, and a queue verdict counted
before it stand after it, so bursts spaced past the restart
cannot ratchet the level by discarding shrink evidence at
every pause; a short gap keeps
the level, while a long one decays it by halving per 30 seconds
of idle, buffer, window clamp, and writer batch together, so
the first resumed burst does not queue behind a level proven
before the gap. Shrink otherwise requires four consecutive
proven low windows (two for a probe the next windows do not
prove) and shrinks to the want, at most halving per shrink;
a level proven within the last few seconds requires far
longer, so bulk alternating with a trickle on a two-second
square wave does not shrink and regrow the level every
cycle, while a durable demand drop still shrinks once the
proof is stale.
A level proven by its raw want, by a rate well past the
probe's, or by the quantized want standing at the level with
an allowance sample persisting clears a pending probe
return, so a later shrink is ordinary and no pending return
stands forever against the want. A raw want barely past the
level does not grow into standing excess, where rate jitter
crossing a quantization boundary would open queue the route
probe then drains in a cycle, unless the standing window
itself caps the rate inside the queue allowance or
saturation persistence proves it: a route lengthened by
less than the allowance leaves the raw want barely past
the level at every level, and capping growth there would
pin the path under its link rate with no probe able to
fire. Resizes are
verified by reading the effective buffer back, so a kernel
clamp on growth is recorded as a ceiling instead of being
believed as the requested level; the ceiling expires and is
re-probed rather than capping the trunk for its whole life.
The read buffer and its window clamp move as one resize —
growth sets the buffer first, shrink the clamp first, and a
failure partway rolls back to the standing pair instead of
claiming the level — a failed resize retries after a doubling
backoff rather than every window, and the standing level is
applied once on the first window close so a failed initial
buffer or clamp setup is retried instead of standing.
Platform semantics differ: Linux doubles the request into the
effective buffer and reports a lifetime-minimum RTT with exact
acknowledged/received counters; Windows honors the request as
the effective size, reports a lifetime minimum and a recent RTT
through SIO_TCP_INFO, and its acknowledged count is an estimate
that can dip when a burst queues; macOS honors the request,
reports only current and smoothed RTT, and its acknowledged
count is likewise an estimate; a platform reporting no wire
byte counters at all cannot prove growth, so its level stays
at the floor rather than counting kernel fill as capacity. A
dipping estimate keeps its wire anchor while the dip is
younger than the baseline RTT and rebases it once the dip
outlasts that RTT, so a standing queue cannot freeze the
level on an anchor the estimate no longer reaches.
A lifetime-minimum baseline is
confirmed only by recent samples and expires to the current
recent sample after 30 seconds unconfirmed on a mature
window outside the ambiguous band below — never on a warmup
window, never near a full window (a distinct, wider band
than the ambiguous one: the product below past 60% and at
most 190% of the usable window, against the ambiguous
band's past 80% and at most 115%) where the queue sample
never confirms it, and never to a stale minimum from an
earlier transient — so a route change to a longer path does
not pin sizing to the old delay, while queueing delay the
buffer itself holds does not ratchet the baseline up. Every
judgment in this paragraph reads the wire-bounded rate,
never the raw application rate, and only mature wire proof
advances it: application jitter alone otherwise flickers a
full window in and out of the band. That ambiguous band is a
window standing full by the recent sample (the wire-bounded
rate times the sample past 80% and at most 115% of the
usable window — not the wider 60–190% near-full band above,
which gates ordinary expiry and confirmation, while this
narrower band is where queue and a lengthened route are
indistinguishable): a slow link whose floor window
exceeds its BDP stands in queue the window itself holds,
and its sample is indistinguishable in one window from a
lengthened route capped by the same window, so expiry and
shrink both wait there for a route probe, and jump and
saturation growth wait on any standing excess near a full
window, so the probes never stack on the same evidence. An
excess inside the confirmation band at a saturated want is
ambiguous too, since on a long baseline the band is wider
than the queue allowance and a shortened route's standing
queue sits inside it. There is no dead band between the
two judgments: an excess reaching roughly the confirmation
band plus 25 ms arms route judgment on the same
persistence as a larger excess, and the exemptions that
let sizing growth past a standing gate overlap that
arming instead of leaving a gap between them, so a route
lengthened by an amount the allowance and the band would
each excuse on their own is still separated from queue
by a step instead of standing unlearned at either
threshold.
While a saturation probe return is
pending and the want sits under the level, the return
shrink is exempt from the excess hold and resolves the
excursion; where the want reaches the level no shrink can
return it, and a far longer ambiguous excess preempts the
pending return with the drain step instead of deadlocking
against it, unless the sample inside the band at the want
proves the level is the sizing want standing in its
allowance and clears the return.
The probe steps the level one finer level — up where the
want reaches three quarters of the level but not the level
itself, or where a standing
queue verdict was invalidated below, down where the want
already reaches the level or does not reach three quarters
of it —
and reads the response over about two route RTTs of mature
windows, judging the verdict windows' average sample and
rate so one jittered window does not decide it: queue
delay moves with the window, route delay stands still
while the rate moves past jitter or demand is met, and a
sample drifting in the queue direction inside the flat
tolerance waits to settle instead of expiring the
baseline to the lagging value. Rate movement alone is not
a route verdict — the sample must also stand still, since
other traffic draining across the step moves the rate and
collapses the sample together — and upward expiry needs a
step whose expected queue movement is sensitive to the
excess it judges, since a small step beside a large queue
other traffic holds stands still under either. A flat
sample inside the queue allowance past the baseline does
not expire it up, and excess magnitude alone does not refuse
expiry past the allowance where the step separates route
from queue. A down step whose sample falls with the
window at a held rate drains further only while queue
stands past the sizing allowance beyond the raw want, or
the sample sits under the baseline: a sample
inside the allowance at the want is the want standing as
sized, and draining it further would overshoot a clean
path to a level the window caps, from which regrowth
repeats the probe cycle, while a route shortened under
its standing queue is indistinguishable from that queue
while the window stands full, and only the periodic drain
step learns it; the drain step likewise stops at the raw
sizing want unless the baseline is proven stale-high. A
drained
sample far under the baseline that cannot drain further
expires the baseline down to it.
A route verdict expires the baseline, down as well as up,
and recovery is BDP-want growth, gated at the sizing want
and its allowance sample so the allowance excess does not
re-arm the probe in a cycle. A queue verdict gates expiry
and re-probing near the level and sample it was reached
at, with its rate and the queue part of its sample scaled
to the standing level — five minutes, or two minutes
where regrowth to the sizing want would stand in excess
past the allowance and its quantization, with probe
suppression to ten minutes. Explained is keyed to level
and sample, with no upper rate bound, so regrowth to the
want raising the rate past the verdict rate does not
dissolve the verdict and re-arm the probe against the
level it just judged; while it explains the window the
want does not regrow past the level it landed on, except
where the window itself caps the rate there, where the
cap never holds the want under the sizing want. Jump and
saturation growth do not excursion past the sizing want
while a verdict stands, so a rate swing other traffic
causes does not jump the level multiples past its want
into the queue the verdict measured. Neither suspect
persistence nor the ordinary expiry clock expires the
baseline through a standing gate at its level, however far
other traffic pushes the sample product. A mature rate
collapse under the scaled verdict rate with excess
standing is new evidence the verdict does not explain —
a young wire anchor understating a steady rate is not —
and a severe collapse, or a sample far past any route the
baseline could expire to, persists about six seconds of
mature windows first, so other traffic swinging across
the bottleneck does not re-probe on every swing; inside
the gate's level keying only that invalid evidence
re-arms the probe. The shrink holds, the probe re-arms
up, and a route that lengthened behind the gate is
learned within seconds instead of collapsing the level
for the gate's span. A verdict whose queue was never
separated from a shortened route schedules one drain
step at its expiry when the window still stands full with
excess past the allowance, instead of regrowing into the
queue and re-probing the same step; a sample inside the
allowance is the want standing as sized and does not
drain. A queue verdict reached at the floor level gates
there on the same terms on the server: a slow link whose
floor window holds its queue cannot drain below the floor
to prove the verdict, so the gate stands at the floor
instead of dissolving for want of a lower level, and expiry
and re-probing wait behind it until its deadline or invalid
evidence. The client has finer levels under the floor
(6, 8, 10, 12, and 14 KiB) for one proven-slow drain: a
queue verdict standing at or under the floor for at least
ten seconds, excess past 120 ms but under 700 ms, a raw
want under three quarters of the level, a sample product
inside the usable window, and no sample swing standing
steps in one move to the level the rate sizes at a 100 ms
allowance, at most one finer level down and never under
6 KiB, repeating while the excess stands; sizing alone
never goes under the floor, so a path that speeds up
regrows through the ordinary want. A verdict whose sample was still moving
monotonically across a large range when it fell due is
inconclusive — the probe armed mid-transition and
separated nothing — so it steps again from the settled
sample instead of gating on its own collapsed rate and
travelling sample, bounded so a swinging sample cannot
ratchet the level; a verdict reached only by waiting out
its span likewise keys invalid evidence to the pre-step
rate and sample and gates shorter the larger the excess
it leaves standing. The verdict floor gates at the
smaller of the verdict level and the verdict's sizing
want or pre-step level where the rate held across the
step, so a judged excursion is not floored back up to
its own standing queue at full rate, and regrows to the
verdict level where the shrink dropped the rate in step
with the level. Under a stable window-capped excess a
queue verdict already judged, a slow share probe steps
one level up: a sustained rate rise proves other traffic
holds the rest of the queue and rekeys the verdict at
the larger level, while no rise suppresses the next
share probe for minutes, and a drain verdict's chain is
never masked by a share step. The share bounds differ by
endpoint. On the client, stable excess at any depth
qualifies above the floor up to 64 KiB: excess past 75 ms,
the sample within 75 ms of its recent minimum, the raw
want under 85% of the level but past a depth-scaled floor
of it (0.55, 0.35 past 250 ms of excess, 0.17 past
500 ms), and a full-window product at most 1.15, or 1.25
in deep excess; cadence is 20 seconds, 8 past 250 ms, 5
past 500 ms (a step that already bought rate re-earns in
8 or 4 seconds in deep excess), and a drain verdict's
chain waits 90, 8, or 5 seconds by the same depths before
share may step. On the server the ordinary share bounds
stand (excess at most 250 ms, raw want past 60% of the
level, product at most 1.15, rate at least 90% of the
scaled verdict rate, above the floor), and a deep tier
relaxes them for a collapse past those bounds: excess to
2500 ms, raw want past 15% of the level, product to 1.35,
rate at least 70% of the scaled verdict rate, and the
floor level allowed, entered when excess passes 250 ms or
the raw want falls to 45% of the level; a deep step that
bought rate chains the next on a 5-second cadence instead
of 20, at most three deep steps per episode. A client
probe step that bought rate is likewise held instead of
returned: at least 2% past the rate it was tried at for
three mature windows (or a step past five quarters of its
level holding 98% of that rate with the raw want past 62%
of the level) records the level as a sizing floor while
that rate stands, releasing when the mature rate falls
under 75% of the bought rate, or a few percent under it
with excess past the allowance and its band, or the sample
deepens past 300 ms of excess. At the floor, probe
suppression holds the route probe while the judged rate
stands, so a slow link dwells at the floor instead of
cycling one level up into its own queue; a collapsed
rate is new evidence and arms as before. The mirror
case is audited the other way: when
the lifetime minimum stands far below the baseline, a
shortening the standing queue may be hiding is not left
to the verdict's expiry alone — a drain step audits it,
so a route that shortened under its queue is learned
rather than gated at the stale-high baseline. That
divergence shape — baseline far above the lifetime
minimum, sample standing at or past the baseline at a
full window, sizing want under the level — drains in
bounded steps on a short clock while it stands, bypassing
spacing an earlier verdict on the long route set, because
the sample cannot fall under the baseline while the
window stands. The drain is a probe, not a verdict: a
genuinely long route's sample stands as the level steps
down and regrowth restores it, a shortened route's sample
falls with the window at a held rate and the drain
continues, and a level whose want reaches it is not
drained on divergence alone. Two further
audits separate shapes no standing evidence can: on the
client, a level at its sizing want in stable excess past
the 35 ms allowance and its band, full-window product
inside 1.10 and the sample within 10 ms of its minimum,
drains one level at most every 240 seconds — quantization
queue falls with the window and regrows, a route
lengthened by about the allowance stands and expires the
baseline; on the server, a queue verdict whose share steps
have bought rate stably for 90 seconds at a moderate
excess (past 100 ms, at most 300 ms) drains one level at
most every ten minutes, so a route that lengthened behind
the gate is learned instead of share steps buying window
forever. A server sample standing full by its product
(90–110% of the usable window) counts as window-capped
growth evidence out to 75 ms of excess, past the 50 ms
allowance.
Consecutive drain verdicts at an unmoved sample
expire the baseline to that sample on the second verdict
instead of re-arming the gate lower, a drain verdict at a
stable excess sample confirms on a short gate, and a
sample sustained past the verdict sample by more than the
confirmation band is invalid evidence at a held rate too.
A baseline moving by more than a factor of two sizes at
once. A recent sample minimum confirming the baseline
under a mean excess is positive jitter and does not block
growth; an expiry that jitter helped earn is re-confirmed
against the lifetime minimum before it stands as the new
baseline, so a jitter peak the lifetime minimum still
contradicts does not become the sizing delay, and the
audit runs against that minimum rather than against the
sample that proposed the expiry. On the client an upward
expiry must also be product-consistent — the verdict rate
times the candidate baseline at most 1.10 times the usable
window, since a candidate the standing window cannot clock
at that rate carries queue or jitter the window does not
hold — and a down step whose rate fell, but materially
less than the window ratio (past 1.10 times the scaled
rate, under 95% of the pre-step rate), gates as queue
instead of expiring, since other traffic expanding into
the freed queue holds the rate up while the sample lags.
Route probes dwell
after a verdict so swinging
cross-traffic does not resize on every swing, and a
deep-tier chain whose rate rose attributes its standing
excess sample to the queue it opened. Outside the band, a recent sample over
50 ms above the baseline past its confirmation band is a
lengthened route and expires the baseline within a few
windows once the excess stands still — a sample still rising
is a queue building, and one falling far is a queue draining
through a lagging sample, and either restarts the count
instead of expiring the baseline to a queued value; near a
full window the excess persists far longer first, scaled to
mature-window spacing, and the stale-confirmation shortcut
does not apply there, while near-full windows (the wider
60–190% band, not only the ambiguous-full 80–115% band)
decay the count rather than holding it across band flickers — with
low windows held while the excess stands, instead of
collapsing the level against the stale baseline;
sustained recent samples below the baseline expire it
downward to the recent sample, learning a route shortened
above the lifetime minimum, and drift inside the
confirmation band is learned the same way downward, and
upward on unloaded low-rate windows where no queue of this
buffer's making stands. Server tuner
counters in the stats summary are per direction, with the
direction last
(`mux_trunk_buf_grow_read`, `mux_trunk_buf_probe_write`,
`mux_trunk_buf_level_<bytes>_read`, and likewise shrink,
apply_fail, baseline_expiry, reseed_blocked, wire_dip,
wire_missing, and probe_weak_sat); a probe counts only when
its resize lands, and a kernel-clamped growth records a
ceiling, not an apply failure. A
long-RTT path is therefore not capped near the starting buffer
per RTT, while a bulk stream cannot starve interactive ones or
a new stream behind seconds of kernel queue, and a slow target
cannot block the trunk. FIN is a real half-close in both directions; errors RST the
stream, not the trunk. The client PINGs an idle trunk every 25 s
(empty DATA frames do not count as activity for idle purposes and
cannot keep a trunk or stream alive; NAT survival; the server
only ever replies PONG, and malformed
PING/PONG handling follows the SPEC Section 7.1 table — ignored by
the server where the table says so, not a blanket trunk violation)
and tracks RTT from the reply. Grant sizing does not lose
its BDP cap when that PING minimum expires two minutes into
bulk: it takes the freshest direction's tuner baseline
maintained under bulk first, then a fresh PING minimum,
then the retained minimum decayed with age. UDP sessions without a mux layer
keep alive with an ACK datagram on the same idle interval instead.

### UDP

Datagrams are 64 to 1280 bytes: `sid(16) | type u8 | seq u64 | AEAD(...)`,
with plaintext `dlen u16 | data | zero pad`. Receivers drop a
datagram with non-zero padding or padding over 512 bytes; the
1280-byte total cap does not widen that bound.
`udp-stream` is a reliable ordered stream: cumulative + selective ACKs,
retransmission with Jacobson/Karels RTO, fast retransmit, congestion
window with pacing, and FIN/RST semantics — both directions. Holes are
filled by retransmission or the stream is reset; bytes are never spliced
across a gap. Control datagrams (ACK, STATUS, CHALLENGE, PATHRESP,
RST, UDPDG) carry `(type << 56) | counter` from one shared counter
per session and direction; a re-sent STATUS or repeated STATUS
request is a new datagram with a fresh counter, never a
byte-identical resend, which the receiver would discard as a
replay (UDPDG counters are duplicate suppression only, with a
window below the highest seen). Sessions can roam to a new client address only after a
challenge/response proves the FS keys from that address; replayed packets
cannot move a session. A candidate address is challenged at
most once per second per session and at most 3 times, each
re-challenge re-sending the same nonce under a fresh counter
(the server re-sends on its own tick too, so a challenge the
rate buckets drop or the path loses does not consume a
trigger the client will not re-present, such as an RST or
ASSOCIATE datagram stashed for proof — stashed datagrams
ahead of a stashed RST are forwarded, and their destination
setup and queued writes settle, before the close applies);
the candidate expires 10 s after the first challenge, and
re-challenges do not extend that expiry. A different address
cannot replace a live candidate, and after expiry a new
candidacy starts fresh (SPEC Section 9.7). A PATHRESP that
answers the standing challenge from any address other than
the candidate is rejected and consumes its counter, so the
same datagram relayed in from the candidate address reads
as a replay. Session datagrams are shape-checked and
rate-bounded per source before queue admission, and
datagrams from a non-peer address are rate-bounded per
session and source before they take an inbox slot, so a
plaintext session id alone cannot flood session work.

`udp-mux` runs that same reliable session as a trunk: DATA/FIN/UDPDG
mux frames ride the byte stream length-prefixed (`len u16 | frame`),
with the same frame types, credit flow control, half-close and UDPDG
ASSOCIATE datagrams as TCP mux. Control frames (SYN/SYNACK/SYNFAIL/
WIN/PING/PONG/RST) ride out of band in MUXCTRL datagrams (type 11) in
the same reliable sequence space — ACK, SACK and retransmission apply
unchanged — but are dispatched immediately instead of queueing behind
a data hole or bulk backlog, and are exempt from data pacing
within a bounded aggregate budget, so credit return cannot be
starved by the congestion controller it feeds. Essential
SYNACK/SYNFAIL/RST shed under pressure
retry from a bounded queue (768 entries) with incarnation checks at
emission, so a reused stream id never receives stale state and
overflow never kills the trunk; an undeliverable SYNACK fails its
stream honestly instead of leaving a zombie, and WIN credit is held
until its SYNACK is emitted. A shed essential frame carries a
30-second deadline from its original shed: coalescing a duplicate
keeps the earliest shed time, and on the server the deadline is
preserved through flush admission into an unacknowledged packet
and through coalescing behind an earlier packet carrying the same
frame, until the packet is acknowledged; a frame still
unacknowledged past the deadline closes the session instead of
leaving stream state half-delivered. The client applies the same
30-second deadline from the original shed, earliest time kept on
coalescing, checked as retry entries are flushed; past it the
trunk is closed. The client mirrors this with its own
essential set (SYN and RST): its WIN credit must not push
unacknowledged MUXCTRL volume past the half bound (64 datagrams /
32 KiB on-wire, of the 128-datagram / 64 KiB bound) — at or above
either half, credit is held and coalesced for re-grant, with a
single owed WIN first-turn packet allowed to cross
once so a gated retransmission can progress — and essential SYN/RST
frames that cannot be sequenced at once shed to a bounded,
incarnation-checked retry queue instead of being silently dropped,
queueing new essential frames behind waiting entries; overflow
fails the affected stream, never the trunk. Pacing-exempt lanes (control,
retransmissions, standalone ACKs, server STATUS/RST) share one
aggregate budget at both ends refilling at two thirds of the
rate — the effective rate estimate on the server, floored at
853 B/s, the pacing rate on the client, floored at 816 B/s —
and droppable WIN/PING/PONG additionally spend from a share
bucket refilling at half the rate (floored at 640 B/s server,
612 B/s client; burst clamped to [1280 B, 32 KiB]), first
transmissions and retransmissions alike, so they cannot skim
the refill ahead of data or starve retransmissions. On the
server, essential control needs its wire length plus 2560
bytes in the bucket and never drives it negative; while
essential frames wait in retry, WIN/PING/PONG need wire length
plus 2688 bytes and retransmissions wire length plus 2560
bytes. Standalone ACK (128 bytes) and STATUS/RST (64 bytes)
datagrams gate on their wire length above a 2560-byte floor,
raised to 3968 bytes while essential frames wait and to
3840 bytes while a WIN first turn is owed, and charge
in full, so their sustained rate is bounded by the aggregate
refill together with every other exempt lane: below the gate
an ACK is deferred and coalesced for the refill time of the
actual deficit; a deferred STATUS retries from the tick at
its refill deadline, and a deferred RST drops with no
waiting state latched. A write error keeps the charge but
serves no turn. While an ACK waits, every other lane
leaves its full need affordable (2688 bytes, or 2816 while
a STATUS also waits and cross-floors its charge, or 4096
while essential frames wait, or 4224 with both), and never
spends the
served turn a gated lane is waiting for: that turn is
owned by the WIN/retransmission lanes it releases, and
only their sends consume it. Waiting WIN
credit and a deferred STATUS get the same deadline
protection on the server: until WIN has served a turn, every
other lane — essential, droppable, and mixed first transmissions
and retransmissions of any size, ACK charges included — leaves
the WIN gate affordable (2560 bytes, or 3968 while essential
frames wait), and a waiting STATUS/RST keeps its full need
(2624 bytes, or 2752 while an ACK also waits and
cross-floors its charge, or 4032 while essential frames
wait, or 4160 with both, with the same served-turn release)
affordable against
the same lanes, so small packets cannot skim every refill
increment below either gate. A served WIN turn is measured
against the total credit waiting when it was served (held,
pending, gathered, queued, and send-buffer credit): the
bypass goes stale only when that total later exceeds the
snapshot, not on any arrival, and the first packet that
spends below the gate consumes it, so the bypass cannot be
skimmed behind repeatedly. The server
bucket cap floor is 4224 bytes,
above that raised charge floor and the highest waiting gate
(3968 bytes for a maximum-size droppable packet), so a full
bucket admits an ACK in either state and every maximum-size
gate stays reachable. New essential frames queue behind the
retry queue, whose per-tick flush takes at most a third of
the bucket cap and leaves each waiting lane's gate affordable
until that lane is served — 3968 bytes for waiting WIN
credit, 3840 for a waiting retransmission (gated fast and
persist attempts included), the full need for a waiting
ACK (4096 bytes, 4224 with a STATUS also waiting) or
STATUS (4032 bytes, 4160 with an ACK also waiting) — so the
lanes alternate instead of the flush skimming every refill
increment. Alternation is owed in both directions: once a
competing lane (WIN, retransmission, ACK, or STATUS) has
reached the wire while essential frames wait and a flush
then cannot admit a packet, the flush is owed the next turn
and every other lane leaves the 4096-byte flush gate
affordable until it admits one packet, with one
retransmission allowed below that reserve per arming since a
maximum-size retransmission cannot leave it affordable under
the bucket cap. Small WIN and retransmission supply
alternating at their low gates therefore cannot pin the
bucket below the flush gate until the retry deadline. Age
protection bounds the remaining cycles: between the
standalone lanes, once STATUS has served against a waiting
ACK (or ACK against a waiting STATUS), the supplier gets no
second turn — its floor rises to the waiting lane's full
cross-floored need until that lane sends — so STATUS supply
cannot keep skimming at its lower cross need while flush
debt pins the ACK need above it. A gated retransmission
likewise ages: every gated episode ages in parallel,
byte-weighted by competing packets attempted on the wire
— WIN, ACK, STATUS, other retransmissions, flush
admissions, essential first sends, one contribution per
packet, all refill-bounded, so supply attempts alone
cannot inflate the count and maximum-size supply cannot
stretch eligibility past the threshold volume. Each
competing packet contributes its wire length in
128-byte units, rounded up, and after sixteen units
served against its episode — sixteen smallest packets,
two maximum packets, or a mix crossing sixteen units
at a different byte total — a packet is
protection-eligible, so a whole gated pool becomes
eligible within that one bounded volume instead of one
aging phase per packet. Eligibility spends nothing:
protected turns serialize in gated order, one packet at
a time, each with its aggregate gate lowered to its wire
length plus the smallest packet, sequence-order and
share gates waived, but both buckets still charged in
full. A droppable protected turn needs a non-negative
share balance, so total share debt never exceeds one
maximum packet and refill repays it before the next
protected turn; every other spender meanwhile leaves
the protected gate affordable. Between protected turns,
competing first-transmission and standalone lanes waiting
for the refill serve a ration of it first — 512 bytes,
rising to 2048 while WIN credit or essential retry waits
unserved — so the pool drain and the lanes it bypasses
share the refill instead of the drain taking all of it,
and a maximum-size packet cannot be passed forever by
small lanes fitting their lower gates while sustained
rates stay refill-bound. Credit owed a WIN first turn
is distinct from a WIN frame a protected packet itself
carries, held shed credit, re-granted pending credit,
and credit the writer has gathered into a batch it
still holds alike, and that owed packet interleaves ahead
of the next protected turn instead of waiting out the
ration: it needs one smallest packet of share credit
past the balance a protected turn leaves, so a
WIN-carrying pool taking a turn whenever the balance
repaid reset it short of that gate on every cycle.
The interleave releases when the owed packet sends,
when no credit waits for it, on a sent FIN, or at the
full urgent bound, where no WIN packet can queue
until acknowledgements drain volume. A waiting ACK or
STATUS reserve against that one owed packet is capped
at the standalone charge floor, since both standalone
needs can sit at the bucket cap while essential frames
wait and alternating supply re-arms each reserve ahead
of it: the owed packet may spend the reserve down to
that floor, the level a standalone serve leaves, for
one packet. The same one-packet cap applies to the
essential flush packet that clears flush debt, whose
budget is otherwise the bucket minus the full
standalone reserve. A served ACK or STATUS turn
survives deferral of the next supply datagram on
either standalone lane until a gated lane spends it
or the competing lane drains, so alternating supply
cannot re-arm the full reserve ahead of the flush or
the owed packet on every cycle. A WIN-carrying
retransmission is not exempt from the ordinary share
and reserve gates while distinct WIN credit is owed
and waiting, including after shed credit re-grants to
the writer and before its chunk reaches the session:
at a share burst of one maximum packet it would
otherwise spend the whole share bucket in the tick
and the owed chunk would shed behind it every tick. Only a
WIN packet attempted on the wire serves
the WIN turn and only a retransmission serves the
retransmission turn; a PING/PONG or data send, and a packet
shed or dropped before the wire, serve nothing. A gated
droppable retransmission holds priority across ticks until
it is served or acknowledged: non-WIN droppable first
transmissions shed behind it, a WIN first transmission sends
and serves the turn that releases one gated retransmission
below the WIN gate (a gated retransmission is never exempt
from that reserve while WIN can serve; while unacked urgent
volume sits at its half bound (64 datagrams or 32 KiB on-wire)
and the WIN first transmission
and essential flush wait for that volume to drain, the
retransmission does not reserve a gate those lanes cannot use
at any bucket level — at the slow-rate cap the reserve made a
maximum-size retransmission need 5248 bytes against a
4224-byte cap and stranded every lane — and the
acknowledgements it elicits drain the volume), other retransmissions and essential
control leave its gate affordable (2560 bytes, or 3840 while
essential frames wait), and a keepalive-only packet sheds
behind waiting WIN credit. Droppable retransmissions spend the
share bucket in sequence order: while an older droppable packet
is gated, a smaller later one does not skim the share refill it
is accumulating toward. The share bucket also alternates
between droppable first transmissions and droppable
retransmissions: after one send on either side against the
other lane waiting, further sends on that side leave the
waiting lane's share gate affordable. A WIN packet is exempt
from that share gate until one reaches the wire against the
gated retransmission — its send is what makes a maximum-size
retransmission reachable under the WIN reserve — and that
served state stands until the retransmission hold drains,
even if the essential flush spends the served WIN turn or new
credit makes it stale, so the retransmission is never
stranded above the bucket cap and no further WIN packet
re-waives the gate to skim the share refill. The owed WIN turn
is per retransmission episode: when one gated droppable
retransmission sends while another remains gated, the next
episode is owed its own WIN first packet — exempt from the
retransmission hold and from the packed-WIN reserve, with
other lanes leaving 3840 bytes affordable for a maximum-size
mixed packet carrying that turn — so two maximum-size
retransmissions and re-granted shed WIN credit cannot cycle
with neither lane able to progress. That packet sends however
it is packed: mixed with essential frames it does not shed
its WIN frames behind the hold or the essential retry queue,
queue behind the retry barrier, or coalesce behind a
duplicate essential frame, and held shed credit owed the
turn re-grants and crosses half the urgent bound (64 datagrams /
32 KiB on-wire) once, with one SYNACK entry blocking that credit
flushing across the half bound ahead of it, since unacked
volume cannot drain while the gated retransmission waits
for the WIN send. The full urgent bound and the token and
share gates still apply. The owed state is a latch pair — a
droppable retransmission on the wire arms it, a droppable
first transmission on the wire clears it, and either latch
clears when its lane drains — so it can be armed before WIN
credit waits, and one droppable first send ends it, in
practice the owed WIN packet, since the hold sheds non-WIN
droppable first transmissions behind it. A WIN supply still
cannot skim the refill behind it.
The exemptions belong to the WIN frames themselves: an
essential remainder whose WIN frames shed at a gate, or drop
as a superseded incarnation at emission, queues behind the
owed turn instead of sending on the exemptions, so a stale
WIN frame cannot launder essential frames past the barrier
on every repeat while the gated retransmission waits. While
essential frames, held WIN credit, or an owed WIN turn
wait, packed droppable frames are split to the budget
currently available instead of filling a maximum-size packet
that then sheds whole for want of the full share charge;
the packing reserve is bounded so the split can always
emit a smallest packet, and an owed packed WIN packet
splits against the capped reserve above, and
pending WIN credit rotates across stream ids so a share smaller
than the pending set does not always serve the same streams
first. A packet carrying WIN/PING/PONG,
mixed with essential frames or not, charges its whole wire
length to the droppable share, on the client as on the server
(the reference client splits essential and droppable frames
into separate packets before packing, so mixed packets are a
server-side shape; the client gate still charges any mixed
packet whole).
On the client, the oldest waiting WIN packet (first transmission
or due retransmission, droppable-only or mixed) is protected the
same way: droppable packets send WIN-first within each lane, and
other droppable-carrying packets get one turn against that WIN
packet, after which they send only from surplus that leaves its
share charge and aggregate gate both affordable, so alternating
small PING/PONG first transmissions and retransmissions cannot
skim the refill below a maximum WIN packet's gates indefinitely.
Every retransmission leaves the droppable
floor (essential plus retransmit reserves plus one maximum
datagram, 3116 bytes at the floor rate) behind while a queued
droppable first transmission or a share-affordable droppable
retransmission waits, and a droppable first send then lets the
next retransmission spend past it once while further droppable
first transmissions wait for that retransmission turn;
droppable first transmissions send in WIN-first allocation
order, essential first transmissions in allocation order, and a
droppable retransmission waits behind a queued droppable first
transmission, so small PING/PONG or RST
packets cannot skim both buckets ahead of a packed WIN packet
or a maximum essential barrier packet. Essential control gets
one turn against the oldest queued droppable packet and then
waits until it sends, and may overdraw to at most its reserve
below empty (reserve floored at 1224 bytes), but only after
every waiting droppable, retransmission, and data lane has
had a send of its own — a data or PING send does not serve a
waiting WIN packet — and packets held behind an essential
packet's ordering barrier do not reserve against it, so a
maximum essential packet and the WIN packet behind it both
progress at the floor rate. Lane turns are credited only to
packets that reach the wire; a failed write rolls them back
with the packet. Bucket debt is clamped to the floors for
the current rate, so debt sized for a higher estimate does
not stall the lanes after the estimate collapses. The client
ACK seals to 128 or 192 bytes (bucket padding with jitter on
a 67-byte total) and is charged in full at its actual sealed
length to both the pacing and exempt buckets, into debt down
to each bucket's debt floor; deferral and share-interval math
use the 192-byte worst case. An ACK whose charge would spend
a bucket below a waiting lane's own gate (essential
retransmissions included) or below a debt floor is deferred
and coalesced, bounded by the true refill time for the actual
deficit, by one ACK per half the exempt refill rate — that
share interval is floored (5 ms) so a high pacing rate does
not shrink it toward zero; about 471 ms at the floor rate —
and by five such share intervals
from when the ACK first became due (about 2.35 s at the floor
rate). The cap deadline is frozen at the first deferral, so
a rate estimate collapsing mid-deferral cannot slide it
outward; the ready time inside that cap is recomputed on
every attempt so a stale bound expires instead of holding
the ACK, and repeated attempts cannot push the cap forward. An ACK stream
therefore cannot escape the aggregate budget, pin a waiting
WIN packet, or be silenced by a collapsed rate estimate,
while a charge that leaves every waiting gate affordable, and
data the send window cannot admit yet, are not contention and
the ACK sends at once. Stream-id
reuse is generation-checked with bounded tombstones, so a stale
tail stays stale even after the reusing incarnation exits; a
generation is never evicted while live, pending, queued, or
parked (essential-retry entries and send-buffer tails hold
theirs), so churn cannot strand a parked RST or FIN, and a SYN
that cannot take a generation fails with SYNFAIL instead. MUXCTRL is
FS-keys only; before FS proof, control frames ride the byte
stream within the early-data bounds. One warm
session carries every stream, so opening a connection costs a SYN
frame instead of a handshake plus slow-start. The hello target is
unused; streams dial via SYN under the same caps and address policy
as TCP mux, and only after FS proof or valid-ticket early acceptance,
so a replay of an already-recorded hello never re-dials (SPEC
Section 5.3 states the exact bound). A dead session kills its streams;
the pool replaces it lazily.

Congestion control on reliable-UDP sessions is delay-based by default
(`SPECTER_UDP_CC=delay` on the server, `udp_cc` in the client config,
overridable by the same env var). Loss-based AIMD alone fills a slow
link's modem buffer until RTT inflates to seconds and throughput
oscillates; delay mode instead tracks a windowed minimum RTT (10 s) as
the propagation baseline — rotation and rise defer while a
queue stands, bounded by a five-minute memory at both ends,
so queue-inflated samples do not ratchet the baseline blind
and a lengthened route still re-baselines — and estimates
bottleneck rate from ACK delivery rate, max-filtered, a
rise proven over a meaningful fraction of the smoothed RTT
and at most a probe gain per smoothed RTT so ACK bunching
behind jitter cannot inflate the estimate. Queueing itself
is judged by the trough sample, not the smoothed RTT, and
the two ends judge it differently. On the client the trough
is the minimum over a slow 300 ms window and a fast ring of
the last 64 samples spanning srtt/8 clamped to 30–75 ms
(at least the last eight samples): positive jitter inflates
the smoothed RTT while the trough returns to propagation
between delayed samples, and a standing queue holds the
trough itself inflated, so queueing is trough excess past
25 ms plus min((srtt − trough)/2, 25 ms) of jitter spread.
A slow trough standing past max(60 ms, minRTT/3) over the
baseline that drain pacing does not move is a lengthened
route: with the estimate collapsed under 85% of its proven
peak (the peak expiring after 60 s) it re-baselines to the
trough after a stable span of 4×srtt clamped to 1–4 s, at
most every 10 s; with no collapse it re-baselines on a
30 s stable span at most every 60 s, buying the new
baseline a step at a time. Repeated steps form one
absorption chain with a bounded total rise from the
baseline where the chain began, cleared only when the
trough falls below that starting baseline, so a standing
cross-traffic queue cannot ratchet the baseline without
limit step by step. The client's estimate rise is
not blocked by queueing — delivery proving past the
estimate under a standing trough is capacity not yet
learned — bounded by the probe gain over a window floored
at 50 ms; a delivery sample under half the estimate with
trough excess past 100 ms decays the estimate on a
max(srtt, 100 ms) time constant instead of holding the old
rate into the depression queue. Its inflight cap and delay
cut size from srtt less the trough excess past 25 ms,
floored at minRTT + 25 ms, so jitter spread the trough
does not carry does not throttle delivery under the
estimate; pacing gain is 1 + 25 ms/minRTT capped at 1.25
with no queue, falling to 0.9 at 50 ms of trough excess,
trimmed up to 0.25 further by jitter spread and floored at
0.85, restored to the full 1.25 probe while recovering
under a proven peak with no queue standing, and capped at
1.25× the delivered rate in trough excess past 250 ms.
On the server the trough is the smallest sample of the
current and previous epochs (an epoch is srtt clamped to
200 ms–1 s): a fresh trough within max(25 ms, minRTT/10)
of the baseline confirms no standing queue, so the delay
cut and the estimate-rise ban both stand down however far
the smoothed RTT sits past the baseline, and baseline rise
is capped at the trough. A trough past that band for at
least 2 s with the estimate under 0.6 of its recent peak
re-baselines toward the trough less the queue the standing
inflight explains at the peak rate, capped at three
quarters of the excess. A trough that keeps standing
stable past the drain escalates on a slower clock instead
of waiting only on the five-minute memory: with no
collapse it still re-baselines a bounded step at a time,
the absorbed queue share capped and the total absorbed
delay over the lowest recent baseline bounded on both the
re-baseline and the ordinary baseline-rise paths, so cross
traffic cannot be absorbed into the baseline without
limit; a trough still rising or falling re-arms the
suspect instead of re-baselining through a building or
draining queue, and the five-minute memory is the outer
bound. A collapsed estimate under a confirming
trough probes: the inflight cap doubles, cwnd grows at
slow-start pace, the estimate may rise 2× per window
instead of a probe gain, and pacing takes the startup
gain, since a cap sized by the collapsed estimate can
prove no more than the collapsed rate. Otherwise the
server caps inflight near estimated BDP plus a small queue
allowance (25 ms on short paths, none on long ones; floor
of a few datagrams, never the old flat 16 KiB that alone
was 320 ms of queue at 400 kb/s), paces at the estimated
rate (probing gain while no queue stands, at the estimate
while one does, so the queue drains), and cuts window and
estimate when smoothed RTT inflates past the baseline by
more than max(25 ms, minRTT/10) plus a capped jitter
allowance from the RTT variance, before loss, exiting slow
start on that signal; the client cuts its window toward
the cap time above on its trough verdict the same way.
Loss still halves the window. Startup probing is bounded but
real: from the first seed until a queue verdict, loss, or idle
period ends it, the server paces at probe gain 2 with a doubled
inflight-cap gain and estimate rise up to 2× per smoothed RTT
while no queue stands, and the client applies a bounded probe
boost on long-baseline paths, so cold long-RTT paths ramp in
seconds rather than minutes. Probe-gain floors clear the
measured wire/payload ratio at both ends — small packets carry
the same per-datagram overhead as full ones, and a payload-only
estimate paced in wire bytes would spiral down on small-packet
traffic. The client's ratio is computed for its smoothed
acked-packet size itself, not assumed from full datagrams:
the fixed header, prefix, and tag plus the mean bucket
padding a datagram of that size draws, over the acked
bytes, bounded by the padding and datagram caps and never
under one. The server applies the matching correction the
other way: a bounded wire factor, one for full datagrams
and rising as the recent byte-weighted wire/payload ratio
grows on small packets, scales its payload-rate budgets
(pacing and the pacing-exempt lanes) to the wire bytes
they must pay for, bounded so a run of tiny packets cannot
inflate budgets without limit and never past the
configured ceiling. A long ACK interval with work still backlogged is the
delivery clock, not idle time, and is never discarded as such:
at a collapsed pacing rate that spacing is the only evidence
that can raise the estimate again. The advertised receive
window scales with proven BDP; with a fresh receive rate but no
RTT sample, or one stale past 5 s (unidirectional transfer
earns the receiver no RTT samples), effective RTT is floored
(500 ms client, 1 s server) rather than assumed short. The first
rate seed is bounded against ACK compression (at most twice the
window per effective RTT and at most 2 MiB/s), its numerator is
one proven minimum window however large the completing chunk —
`min(rateBytes, 4896)` over the interval on the client,
`min(counted, 4800)` over the interval on the server — and it
needs that minimum window of proven delivery, four datagrams
either way, acked with
valid RTT samples and completed by a non-app-limited sample;
tiny or app-trickle chunks accumulate toward that minimum
without resetting the estimate or the post-idle discount,
but app-limited bytes alone never seed or clear the aged
bound, mixed app-limited and backlogged delivery accumulates
as one proven stream, and Karn-ambiguous spans count
neither bytes nor interval time, with the seed interval
anchor bounded and retained through the crossing chunk so
excluding the span cannot compress counted bytes into the
post-pause spacing. On the server, an app-limited chunk or a
completing chunk after an idle gap over max(4×srtt, 500 ms)
whose interval was unbacklogged or is dominated by the gap
restarts the interval instead of seeding at the collapsed idle
rate. On the client, a seed completing below half the aged
bound does not seed, however much is still held behind it:
the aged bound and the counted interval are retained, pacing
stays at the bound, and the idle discount keeps deepening
until a completion near the discounted bound seeds from the
retained span. The AIMD aged-bound lift retains the bound
the same way instead of doubling it, restarting its
accumulation so the next proven window is measured from its
own span. Post-idle congestion state ages to a
small probe window with fresh
RTT baselines in either CC mode, the AIMD aged bound doubles
per proven minimum window with spacing measured from the last
proven lift rather than from a discount step, and
retransmit/urgent budgets scale with the pacing rate down to
their shares of one datagram per second, so fixed floors never
flood a slow link. Server admission reserves
future-minimum headroom that initial top-ups and autotune cannot
consume, so early streams cannot starve later minimum windows, and
trickle/idle autotuned windows decay. This is all
per session: N udp-mux trunks run N independent controllers, so on a
very slow link use few trunks (`mux_trunks: 1` or `2`).
`SPECTER_UDP_CC=aimd` (or `"udp_cc": "aimd"`) selects loss-based
AIMD window growth. It is **not** a clean legacy escape hatch
that restores an older sender wholesale: several current
mechanisms stay active in AIMD mode, so AIMD traffic is still
paced, aged, and lane-bounded as below. Each endpoint selects
its own mode for what it sends; the two ends need not match.

| Mechanism | `delay` (default) | `aimd` |
|---|---|---|
| Window growth / cut | Delay verdict (trough excess) plus loss halving | Loss-based AIMD only; no delay cut |
| Delivery-rate estimate | Tracked; sizes pacing, inflight cap, writer batch, retransmit budget | Not used for pacing or an inflight cap; on the server a discounted estimate still sizes the writer batch and retransmit budget |
| Pacing bound | Estimate × gain (probe/drain, jitter-trimmed) | `cwnd / srtt` (100 ms assumed RTT before a sample), still ceiling-capped |
| Aged-rate pacing bound (client) | Post-idle pacing held at the aged rate until fresh delivery re-seeds the estimate | Retained: the aged rate caps pacing until proven delivery lifts it (doubling per proven minimum window, at most once per RTT) |
| Post-idle aging | Congestion state ages to a small probe window; RTT baselines re-seed | Retained at both ends: cwnd/ssthresh and the rate estimate are discounted after a long idle gap (server also floors srtt), so resuming traffic does not burst at the stale window |
| Pacing-exempt lanes | Control, retransmissions, standalone ACKs, server STATUS/RST share the aggregate exempt budget; droppable WIN/PING/PONG also spend the share bucket | Retained unchanged: the out-of-band control lane and the exempt/share budgets stay in both modes |
| Seed / lift proof rules | Proven-delivery minimum window, app-limited and Karn-ambiguous spans excluded | Retained for lifting the aged bound on the client |

The Python client accepts `udp_cc` for
config compatibility but always runs AIMD window behavior.
Receivers ACK every second data datagram or
after 10 ms (Python: 25 ms), whichever comes first. Full constants:
SPEC Section 9.4.

Return routability: a cold client (no valid ticket) first gets a
RETRY cookie and must echo it before the server allocates session
state or dials; the issuance records the hello nonce against the
presenting IP, so the echo is fresh only from that IP (the cookie
itself binds the port as well, so a port rebind needs a new cookie
for the new port; SPEC Section 3.5). RETRY is unauthenticated, so
both clients bound cookie acceptance during one handshake: at most
16 cookies are accepted in total, and a different cookie replaces
the current one only after the current cookie has had at least two
cookie-hello writes and more than 500 ms since it was accepted, so
a stream of spoofed RETRYs cannot keep displacing a cookie that
has not had a fair chance to answer.
Until a peer is **validated** — by presenting a valid cookie or by
proving the forward-secret keys; a ticket alone does not validate —
total server-to-client bytes to that address and port (reply, data,
ACKs, status, resets, challenges and NAT replies combined, no lane
exempt) are capped at 3× the credited bytes received from it: a
bounded ratio, not zero amplification. Credit is earned only by
authenticated, length-valid datagrams that are actually processed
or buffered; replays, duplicates, malformed datagrams, and early
data dropped because early acceptance did not hold earn none, and
credit or validation earned at one address or port authorizes no
sends to another, migration candidates included. Credit and
charges are actual wire lengths, shaped padding included: the hello
counts once at its drawn total (repeated hellos add none), the
reply is charged at its actual length inside the same cumulative
cap, and a RETRY is capped at the length of the hello that
triggered it, at most 1:1 reflection per triggering datagram.
Returning clients with a ticket skip the cookie exchange and keep
0-RTT, still inside the cap until they prove the FS keys.

`SPECTER_UDP_MBPS` is a pacing ceiling in **true Mbit/s** (default 400).
Note the semantics change from 3.x, where the same variable was
effectively MiB/s: a tuned value of `100` now means 100 Mbit/s, about
8.4× less than before. `SPECTER_UDP_GLOBAL_MBPS` (default 1600) caps total
server UDP egress across sessions.

## Run the server

The server is configured by environment variables (see
`server/env.example`, a template that is never loaded itself), by
an optional JSON config file, or both. Those are the only config
locations: with `-config path` the file at that path is used and
must exist (a relative path resolves against the working
directory, and a missing explicit file is a startup error, never a
fallback); without it, `specter-server.json` beside the resolved
binary is used when present (a symlinked binary discovers beside
its target, not beside the link, and an executable symlink
that cannot be resolved is a startup error rather than a
fall back to the link's directory) and its use is logged. The
working directory is
never searched for a default config, so a stray config there cannot
silently shadow the operator's configuration. The server never
creates a config file unasked: with no file present it runs on
environment variables and defaults alone. The config read is bounded
at 64 KiB (65536 bytes): a larger file is a startup error, and a
migration rewrite that would expand the file past that bound is
refused with a warning, leaving the original byte-identical, rather
than writing a file the next start would refuse as too large.

The server's flags are `-config path` (above) and `-version`,
which prints `specter-server <version>` and exits without
loading a config; `-h` and `-help` print the flag usage and
exit the same way. The double-hyphen spellings (`--config`,
`--version`, `--help`) and the `-config=path` form are accepted
as well. Positional arguments are an error, including beside
`-version`, and an explicitly empty `-config` value is an error
even beside `-version`: only a flag-only invocation prints the
version or the usage.

A config file writable by group or others — by mode bits or by
an ACL grant to a named user or group — is refused however it
was named: anyone who can write it could disable private-range
blocking or swap the PSK. In the server's POSIX ACL verdict, a
named-user grant to root, to the file's owner, or to the server's
effective user is not access beyond the owner — root already holds
it, and the other two are the owner and the reader itself, as on a
root-owned file the service account reads only through that entry
— while group grants count whoever the group is, the root group
included, owning-group and named-group entries alike, at their
stored permission bits even when the ACL mask currently suppresses
them. Trust is judged before the config or PSK file is opened for
reading: ancestors, symlink components, owner, and mode are
checked first, an untrusted path is refused without opening
whatever it currently names, and the file then opened must be the
inode those checks judged. The same refusal applies on a
filesystem whose ACLs do not map onto the POSIX mask and
other mode bits — NFS, CIFS/SMB, FUSE and virtiofs, 9p, ZFS,
NTFS, overlayfs (whose upper filesystem decides what an ACL
grant means, and may not surface it through the overlay), and
foreign filesystems with a synthesized mode — on a
filesystem type not known to map its ACLs that way, and where
the ACL interface is unsupported outside a filesystem with no
ACL mechanism at all, openable or not: a clean mode and a clean
POSIX ACL xattr cannot prove that an unmapped ACL grant does
not allow group or others to read or write the file, so the
check fails closed. The availability cost is deliberate: a
config or PSK file on such a filesystem, an unknown type
included, is refused even when its grants are in fact private,
and must move to a known local filesystem (or arrive as a
systemd credential) instead; naming it with `-config`
explicitly does not bypass this refusal. However a config or
PSK file is named — auto-discovered, named with `-config`,
named by `psk_file` or `SPECTER_PSK_FILE`, or installed as the
systemd credential — the resolved file must be regular, owned
by root or the server user, and not group/world-writable by
mode or ACL; every ancestor directory of the link and its target —
including the parents of every symlink traversed to reach
it — must be owned by root or the server user and must not let others
replace entries in it (a sticky directory owned by root or the
server user, which still protects another owner's file from
replacement, does not count for its group/other mode write or
for the owning-group and other ACL entries that merely mirror
those mode bits, but a named-user or named-group POSIX ACL
write grant on it still counts at the server where the ACL can
be read, in a parent directory and an ancestor alike, and so
does an NFSv4 ACL, whose delete-child grant the sticky bit
does not bound and the POSIX ACL record does not describe —
and on a filesystem that can carry such an ACL, an ancestor
that cannot be opened for reading to check for one fails
closed; an execute-only ancestor with no group/other write
bit, such as mode 0711, cannot replace entries and passes,
while a non-sticky write-and-execute ancestor that cannot be
opened for reading, such as mode 0733, is refused, and a
sticky execute-only ancestor, such as mode 1733, is judged by
its mode bits and filesystem class alone: its POSIX ACL
cannot be read through the search-only handle, so a named
grant there is not separately judged, the sticky bit bounding
replacement of the trusted child entry in the meantime. The
immediate parent is stricter: a sticky execute-only parent
with the group write bit set, such as mode 1733, fails closed
as unreadable, because that bit is the ACL mask a named write
grant would be effective through and a named grantee there
can plant entries beside the file, which the sticky bit does
not bound; a sticky execute-only parent without the group
write bit, such as mode 1711, passes on its mode, since no
named write grant is effective through a mask with no write
bit. The remedy for the refused parent is a readable parent
directory or no group write bit,
an ancestor on a filesystem whose ACLs do not map onto the
POSIX mask and other mode bits, or of an unknown type, fails
the check closed whatever its mode bits show, openable
or not and sticky or not — an overlayfs ancestor alone is
the exception: it is judged on whether the trusted child
entry on the path can be replaced (its owner, mode bits,
the sticky bit over that child, and the ACL record the
overlay surfaces, a present NFSv4 ACL included), instead of
failing closed on the filesystem class alone — an
execute-only overlayfs ancestor still fails closed sticky
or not, since the NFSv4 presence check needs a readable
handle, while a readable one is judged by that check; that
readable verdict trusts the ACL record the overlay surfaces,
so a grant on the upper filesystem the overlay does not
surface cannot be seen through it, and where that residual
matters the remedy is the same move to a known local
filesystem, with no separate opt-out switch — so a file
whose parent and file sit on a known local filesystem is
not refused for the container root above them, while an
overlayfs parent and an overlayfs file still fail closed —
and a directory that cannot be opened
or stat'ed fails the check closed), and the file identity is
re-checked after loading so a symlink swapped mid-read is
refused. A dangling symlink beside the resolved binary is
treated as a discovered config and refused loudly, never
silently skipped as if no file existed. Naming a file with
`-config` explicitly relaxes none of the ownership,
ancestor-directory, group/world-writable or
unverifiable-filesystem checks above: a file owned by anyone
other than root or the account running the server is refused,
explicit path or not, because its owner can rewrite or
re-permit it whatever its current mode says. The systemd
credential is not exempt either; it passes the same checks
because systemd installs it into the service's private
credentials directory on tmpfs, owned by the service user
under root-owned ancestors. What auto-discovery adds is the
PSK-access refusal: an auto-discovered config containing a
PSK must be mode 0600 (no group/world access by mode or ACL),
and a group/world-accessible PSK file named by one is refused,
where an explicitly named config or PSK file only draws a
warning for that readability (below). The placeholder PSK
is not a PSK for this refusal: it is a publicly known dummy
value — the all-zero key or an exact placeholder spelling,
`REPLACE_WITH_64_HEX_CHARS` or
`REPLACE_WITH_64_HEX_CHARS_FROM_SERVER` (a `REPLACE` prefix on
any other value, a real key included, is not a placeholder, and
neither is a padded spelling: surrounding whitespace makes the
value neither placeholder nor valid key) —
so a group/world-readable
auto-discovered config
whose only PSK value is the placeholder is not refused for
that readability alone, and draws no readable-PSK warning
either; a list mixing a placeholder with a real key is not
placeholder-only and keeps both. Readability is judged on
every raw config value as written, not only the decoded
`psk` string: under `psk` itself, any non-placeholder
secret wrapped in an array or object, split across several
plain object keys, whitespace-encoded, carried in nested
or repeated container structure, or spelled as a
non-string scalar counts as a PSK standing in the file.
Under a wrong key, a long hex or token value or a
non-empty container under `listen`, `transport`, or any
other scalar key counts the same way, and short fragments
under several keys are summed and judged in aggregate,
fail-closed once the aggregate is secret-sized — hex,
token, digit, and whitespace fragments and repeated empty
containers each total across keys, so splitting material
across keys does not evade the check merely by keeping
each fragment under its per-value threshold. That is a
bound, not a proof that every encoding is caught:
fragments whose aggregate stays under the bound are not
by themselves judged material, so the refusal and the
warning are a guard against a readable secret standing in
the file, not a guarantee that no split encoding can hide
in one. Either way the verdict applies even under an
environment override. The exemption is narrow: an empty
or null value, an exact placeholder (a short placeholder
list included), an empty container, a short array of
exact placeholders, and a single-entry object wrapping a
placeholder are exempt on the same terms; anything more
structured under `psk` is judged as material. The placeholder is judged as the
invalid value below, fatal when effective and inert when
an environment or credential PSK source overrides it, and
the readability refusal applies once a real PSK stands in
the file.

Environment variables override config file values, key by key;
a recognized server variable set to an empty value is fatal
rather than a silent fallback to the file, while the other
component's variables are ignored. Configuration parsing is
strict: unknown and duplicate config keys are fatal (a
duplicate stays fatal even when an environment override masks
the duplicated key), JSON nesting deeper than 10000 levels is
fatal as a document-shape error on the same terms — including
nesting inside a value an environment override masks, so an
override cannot make a deeply nested value inert or eligible
for verbatim preservation — and an invalid present value — malformed,
wrong type, out of range, or
an empty string for a non-PSK key — is fatal when it is the
effective value. A number literal outside float64 range
(`1e999`) is an invalid value for its key on these terms,
nested inside an invalid value included, not a document
shape error: masked by an override it is preserved verbatim,
and effective it is fatal scoped to its key, while an
unknown key beside it stays fatal either way. A typo can no longer silently enable a
transport you meant to disable or resurrect a dangerous
default. When an environment (or credential) override makes an
invalid file value inert for that start, the override is logged
and the original value is preserved verbatim — as its exact
raw JSON — if a migration rewrite actually occurs, never
rewritten as a default or a zero value: it stays fatal,
not dangerous, on a later start without the override, and
preservation does not make it valid. The qualifications
matter: migration runs only when keys are missing or `null`,
so a complete file is left untouched and the invalid value
simply remains; a refused rewrite (hardlink, changed file,
unpinned identity, expansion past the read bound, a
temporary/ACL/owner/mode preservation failure, a read-only
directory) leaves the original byte-identical with a warning
and the defaults in memory, so no defaults were filled in on
disk either; and an invalid environment override itself is
fatal before any migration, with no rewrite. Unknown keys,
duplicate keys (nested duplicates included), nesting deeper
than 10000 levels, trailing data,
and a non-object document are not invalid values eligible
for override preservation — they stay fatal even when a key
is overridden. Setting both `psk` and `psk_file` non-empty
is invalid as a pair and is preserved verbatim the same way
when an environment PSK source makes the pair inert and a
rewrite otherwise runs; valid present values, by contrast,
may be written back in decoded form. A placeholder PSK is an
invalid value on these terms, not an unset one: effective, it
is fatal and no migration runs; made inert by an environment
or credential PSK source, it is preserved verbatim if a
migration rewrite otherwise runs, and removing that source
makes it fatal again rather than migrated away; inert in
an auto-discovered config, it also does not trigger the
PSK-access readability refusal above, since no secret
stands in the file to protect. An
existing config file that is missing keys is auto-migrated
once, after the whole configuration validates: the missing keys
are filled with their defaults and the file is rewritten
atomically as pretty JSON, preserving existing values, the file
mode — permission bits plus setuid, setgid, and sticky bits,
with the one exception that a `0000` mode is rewritten as
`0600` rather than preserved — the owner, and the access ACL.
Extended attributes other than the access ACL are not carried
across the rewrite. The migrated file always
carries both PSK keys, `psk` and `psk_file`, with the unused
one empty: an empty value means unset, so the pair as migrated
is not the both-set error below, which takes both keys
non-empty. Where the filesystem
supports it the temporary file is created unnamed and linked
into the directory only once it holds its final owner, ACL,
mode, and content, so no grantee of an inherited ACL can open
it by name before that ACL is stripped and keep the descriptor
for the content written afterwards. On the named fallback —
filesystems without unnamed creation — the temporary file is
reachable by name from the moment it exists, so it is not
stripped and used: if it is not owner-only, or carries any
inherited ACL grant beyond the owner, masked grants included,
the rewrite is refused before any content is written and the
still-empty temporary file is removed, because a grantee who
opened it in that window would keep the descriptor and
stripping the ACL afterwards would not revoke it. A named
temporary file that passes that check then takes its final
owner and ACL before its mode is widened to the final mode —
widening first would unmask an inherited default ACL's named
entries — so the content never sits under wider access than
the file it replaces. An inherited NFSv4 ACL that cannot be
stripped from an unnamed temporary file likewise refuses the
rewrite. If preserving the owner, mode, or ACL fails, the rewrite is
aborted and startup warns and continues with in-memory defaults
(group preservation is best-effort only when the process is not a
member of the file's group and neither the ACL nor the mode
makes the group security-relevant; where it does, a group
preservation failure aborts the rewrite like any other). A complete file is left untouched,
and a file that fails to parse, or whose effective values fail
to validate, is never rewritten.
Migration rechecks the file's identity and contents immediately
before the rename and refuses to overwrite a file that changed
since it was read, and an aborted rewrite empties its
temporary file by descriptor and removes its pathname only
while that pathname still names the temporary inode it
created, never a replacement swapped in under the same name;
a temporary file moved to another name before cleanup is
emptied the same way, so its content does not survive there.
There is no portable atomic compare-and-rename, so a change
inside that final window can still be lost — a bounded
residual, narrowed to the moment before the rename.

When a config or PSK file is refused or warned about as
accessible beyond its owner, the fix is to restrict the file
and its parent directory, not to bypass the check: set the
file to mode 0600 and its parent to 0700 (`chmod 600` /
`chmod 700`), remove ACL grants beyond the owner (`setfacl -b`
on Linux, `chmod -N` on macOS, `icacls <file> /inheritance:r
/grant:r <user>:F` on Windows), and make sure the owner is the
account that runs the server or client (or root, for the server).
A file on a filesystem whose ACLs cannot be verified — NFS, SMB,
FUSE, exFAT, overlayfs, a macOS volume with ignore-ownership
enabled or a non-APFS/HFS volume, or an unknown filesystem type —
cannot be fixed by mode bits or ACL edits at all, and naming it
explicitly does not help: on overlayfs in particular (the usual
container root filesystem) `chmod` and `setfacl` through the
overlay cannot prove what the upper filesystem grants, so do not
try to remediate in place, and do not reach into the overlay's
upper directory directly. Move or bind-mount the config and PSK
files and their parent directory onto a known local filesystem
(APFS/HFS without
ignore-ownership on macOS; a tmpfs mount qualifies, which is why
the systemd credentials directory is unaffected): in the server
and the Go client an overlayfs ancestor above that parent, the
container root included, is judged on whether it can replace
the trusted child entry on the path and does not by itself
refuse the file, while the Python client still counts an
overlayfs ancestor as accessible beyond its owner. Or drop the
JSON config file and configure by environment variables with the
PSK supplied as a systemd credential instead. A leftover migration temporary file
(`.specter-server.json.tmp-*` beside a server config,
`.config-*.tmp` beside a client config) after a crash holds a
copy of the config, PSK included: delete it, and rotate the
PSK if the directory it sat in was accessible to anyone else.

```bash
export SPECTER_PSK="$(openssl rand -hex 32)"   # 64 hex chars, keep secret!
export SPECTER_LISTEN=":43117"                 # optional, TCP+UDP, dual-stack
export SPECTER_TRANSPORT=both                  # tcp | udp | both
(cd server && go build -o ../specter-server .)
./specter-server
```

| Variable | Config key | Default | Meaning |
|----------|------------|---------|---------|
| `SPECTER_PSK` | `psk` | — | 64 hex chars; comma-separated list = per-client PSKs |
| `SPECTER_PSK_FILE` | `psk_file` | — | Read PSK(s) from this file instead (see below) |
| `SPECTER_LISTEN` | `listen` | `:43117` | Listen address, TCP+UDP same port (port 1–65535) |
| `SPECTER_TRANSPORT` | `transport` | `both` | `tcp`, `udp`, or `both` |
| `SPECTER_MUX` | `mux` | `on` | `off` refuses mux and udp-mux trunks, so a default (`mux:"auto"`/`"on"`) Go client cannot connect at all — set `mux:"off"` in every Go client too; then single-stream (including ASSOCIATE), udp-stream, and udp-dgram ASSOCIATE still work (matrix under Modes) |
| `SPECTER_BLOCK_PRIVATE` | `block_private` | `on` | Block non-public target ranges; `off` allows LAN/localhost targets |
| `SPECTER_LOG` | `log` | `warn` | `error` \| `warn` \| `info` \| `debug` |
| `SPECTER_STATS_SEC` | `stats_sec` | `300` | Counters summary interval, seconds (5–86400) |
| `SPECTER_UDP_CC` | `udp_cc` | `delay` | UDP congestion control: `delay` (delay-based) or `aimd` (loss-based window growth; pacing, post-idle aging, aged-rate bound, and exempt lanes retained — see the per-mode matrix in the UDP section) |
| `SPECTER_UDP_MBPS` | `udp_mbps` | `400` | Per-session UDP pacing ceiling, true Mbit/s (1–10000) |
| `SPECTER_UDP_GLOBAL_MBPS` | `udp_global_mbps` | `1600` | Total server UDP egress ceiling, Mbit/s (0–100000; `0` disables the global ceiling) |

Those eleven keys are the whole config file schema; any other key
is fatal. A string value that decodes lossily — invalid UTF-8
bytes or a lone surrogate escape — is an invalid value, never
silently repaired:
in particular a `psk_file` containing a lone surrogate escape
(`"\ud800"`) or invalid UTF-8 does not decode to the replacement
character and name a different path — it is fatal when
effective and preserved byte for byte when an environment PSK
source overrides it, while a valid surrogate pair and a literal
replacement character are not lossy. Invalid bytes outside a
string are a syntax error and fatal either way; both clients
are stricter and refuse a config file that is not valid UTF-8
as a whole. `psk_file` must be empty
(unset) or a clean path string: no NUL or control characters,
not whitespace-only, and padding is not trimmed into a
different path. In JSON, `mux` and `block_private` take a boolean (or
exactly `"on"`/`"off"`, case-insensitive; padded or quoted
spellings such as `" on "` or `"true"` are fatal when effective,
never migrated into a clean boolean), `stats_sec` an integer, `udp_mbps` and
`udp_global_mbps` numbers (numeric keys also accept numeric
strings in exact JSON number spelling, such as `"250"`; padded
spellings are invalid), and the rest strings. Enum values
(`transport`, `log`, `udp_cc`) are case-insensitive in their
exact spelling: padding around an enum, in the file or the
environment, is invalid rather than trimmed, the same
exact-spelling rule as `mux`/`block_private`, numeric strings,
and `listen`. An all-zero PSK is an invalid present value for
override and migration classification as well as a load
failure, not a well-formed key that merely fails later.
Whitespace around commas in a PSK list, and around the PSK
file's contents, remains accepted. A missing or `null`
defaulted key takes its default; an explicit `0` is a present value,
never a request for the default, and is fatal for every numeric key
except `udp_global_mbps`, where `0` disables the global ceiling.
The same ranges apply to the environment variables. For example, a
`specter-server.json` beside the binary with just
`{"psk_file": "psk.txt", "listen": ":43117"}` is a complete
starting point: the first start fills in every other key with its
default, and `./specter-server -config /etc/specter/server.json`
points at a file elsewhere. A relative `psk_file` in a config file
always resolves beside that config file — beside the symlink
itself when the config path is a symlink, not beside its target,
and beside the binary for an auto-discovered config — never
against the working directory; a relative `SPECTER_PSK_FILE`, by
contrast, resolves against the working directory, since no config
file anchors it. A `psk_file` value made inert by an environment
PSK source is never read for its contents, but the file it
names is still judged on the effective file's access verdict,
bound to the opened inode: owner, symlink components,
ancestors, writable mode or ACL, and an unverifiable
filesystem refuse it however the config was named, group/world
readability by mode or ACL refuses an auto-discovered config
and warns otherwise, and a wrapped, control-char, or otherwise
unverifiable value (one naming no clean path spelling) is
refused for an auto-discovered config and warned about
otherwise rather than silently inert. A named file that does
not exist holds no secret and is not judged. The effective
listen address is parsed as `host:port` without trimming, in
its exact spelling: the host is empty (dual-stack wildcard)
or a canonical IP literal, brackets belonging only to an
IPv6 literal — a bracketed empty or IPv4 host, hostnames,
zone suffixes, and IPv4-in-IPv6 forms are refused, never
resolved or normalized — and the port is a plain decimal
integer with no sign and
no leading zeros (service names are not accepted either).
Padding around the value is never trimmed away: a padded
environment value is a startup error, and a padded file value
is an invalid value like any other — fatal when effective,
preserved verbatim with a warning when an environment
override makes it inert for that start. An unrecognized
`SPECTER_*` variable is warned about by name and ignored, as
in both clients; recognized client variables are not warned
about. In the server and the Go client the warning is
capped: at most 32 names, names over 128 characters not
echoed, only plain variable-name characters echoed — a name
that could forge a log line is omitted, never quoted raw —
a name carrying hex material (a hex suffix, or a long hex
run inside it, joined or separator-split, as in a
credential pasted where a name belongs) is omitted the
same way, and values never logged,
so a crafted environment cannot inject log lines or a
misplaced credential through the warning. The same
redaction terms apply at the Go client, and a
secret-shaped config or PSK path — credential material
standing where a path belongs, joined or split by
separators or across path components — is refused or
reported only as redacted at both ends, never echoed;
configured addresses and paths are likewise never quoted
raw in startup or fatal logs. The Python
client warns about every plain-named unrecognized variable,
with no count or length cap, on the same name-only terms.
Because the recognized names include the client variables, one
environment shared by the server and a client applies the
shared names to both (see the client configuration section
for the collisions that follow); give each component its own
environment unless that sharing is intended.

PSK sources: exactly one environment source may be set —
`SPECTER_PSK`, `SPECTER_PSK_FILE`, or the systemd credential
`$CREDENTIALS_DIRECTORY/specter-psk` (`LoadCredential`) — and it
overrides the config file's `psk`/`psk_file` as a whole (the
override is logged). Setting more than one environment source
is fatal, as is setting both `psk` and `psk_file` non-empty in
the config file with no environment source set (the migrated
file carries both keys with the unused one empty, above);
there is no silent
precedence within a source. An empty `CREDENTIALS_DIRECTORY`, a
credentials directory without the `specter-psk` credential, and
an empty credential are all fatal rather than a fallthrough to
the config file. At most 64 PSKs, and a duplicate PSK is
fatal from every source. An explicitly empty `-config` value
is fatal; only an unset flag auto-discovers. A PSK file writable by group
or others (mode or ACL) is refused — anyone who can write it
can replace the credential — and a PSK file owned by anyone
other than root or the account running the server is refused
however it was named, explicitly included, the systemd
credential included (above), while group/world readability
draws a loud warning, since some deployments share the file
with a service group (a group/world-accessible PSK file named
by an auto-discovered config is refused instead). An explicitly named config file
containing a PSK that is group/world-readable likewise draws a
warning (an auto-discovered one is refused, above); its owner
is still checked either way. Prefer a
file or credential over the env var: environment variables are
visible to same-user processes via `/proc`.

### systemd

`specter-server.service` in the repo root is a hardened unit
(`DynamicUser`, `LoadCredential`, strict filesystem/namespace/device
restrictions, no capabilities). Install:

```bash
sudo install -m755 specter-server /usr/local/bin/
sudo install -d -m700 /etc/specter
openssl rand -hex 32 | sudo tee /etc/specter/psk >/dev/null
sudo chmod 600 /etc/specter/psk
sudo install -m644 specter-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now specter-server
```

Port 43117 is unprivileged, so the unit needs no `CAP_NET_BIND_SERVICE`.
If you need LAN targets, uncomment `SPECTER_BLOCK_PRIVATE=off` in the unit
and re-read the PSK warning at the top of this file. The unit sets
`SPECTER_LISTEN` and `SPECTER_TRANSPORT` in the environment, which
override those keys in any JSON config, and its `LoadCredential` PSK
overrides a config `psk`/`psk_file`; with no `-config` argument a
`specter-server.json` beside the binary (`/usr/local/bin/`) is
auto-discovered under the checks above. Under `ProtectSystem=strict`
with `DynamicUser`, the one-time config migration rewrite cannot
write beside the binary or into a root-owned `/etc/specter`, so it
warns and the defaults stay in memory; the unit file's comments
cover the options for running with a JSON config. The
fail-closed ACL checks apply under `DynamicUser` unchanged: a
config or PSK file on an unverifiable or unknown filesystem
type is refused even when root-owned and mode 0600, because
its grants cannot be proven private, while the
`LoadCredential` PSK on the credentials tmpfs is unaffected.

### Server hardening notes

Unauthenticated handshakes have a 10 s absolute deadline from
connection acceptance — covering the hello read, the reply write,
and the forward-secret proof — and their own concurrency budget,
held until that proof (a hello tag alone can be a captured hello
replayed without the ephemeral), so idle-connection floods cannot
starve real clients. An early-accepted TCP target dial starts while
the proof record is read; STATUS still waits for the proof.
Caches and queues have hard caps, in full in SPEC Section 13:
nonce cache 262144 entries / 130 s, DNS cache 10000 entries / 60 s
with 1024 concurrent lookups, 1024 concurrent TCP connections,
4096 UDP sessions (256 per per-address key, below), 4096 streams,
8192 target connections, 256 concurrent dials, 64 MiB queued
globally (18 MiB per trunk, 24 MiB per key), 256 streams and 64
pending per trunk, 128 queued control frames per trunk, and
rate-bucket maps of at most 10000 keys each (further keys share
one overflow bucket, so key flooding cannot reset a victim's
allowance). Token-bucket rate limits apply per per-address key
and globally: handshakes burst 240, refill 80/s per key, with
caps of 256 concurrent unauthenticated handshakes globally and
32 per key; target dials burst 300, refill 60/s per key and burst
1500, refill 300/s globally; reply resends burst 20, refill 5/s
per key. Server mux flow-control grants are batched in 64 KiB
quanta (client: 16 KiB). The server logs target hostnames at
debug level only, never at warn/info.
**Per-address keying, exactly:** IPv4-mapped forms are unmapped,
an IPv4 client keys on its exact address, and an IPv6 client keys
on its whole /64 prefix (first 64 bits, host bits ignored). That
one key drives every per-address limit above — handshake, dial,
and resend buckets, unauthenticated and UDP-session counts, and
queued-byte/admission accounting — so rotating source addresses
inside one /64 earns no fresh allowance; the whole /64 shares
one bucket. Rotating across distinct /64 prefixes does earn a
fresh allowance per prefix, so only the global budgets bound a
source that controls many prefixes; if you expose the server on
IPv6 and that is not enough, add firewall prefix rules upstream.
Tickets and cookies are the exception: they bind the exact
address (cookies the port as well), so a ticket issued to one
address in a /64 does not verify from another address in it.

## Run the client

Two clients, same `config.json`, same SOCKS5 on `127.0.0.1:10867` by
default. The default config location is beside the resolved
client itself — beside the Go binary's target, beside the real
`client.py` for the Python client, never beside a symlink that
launched either one — and the working directory is never
searched for a default config, so launching from elsewhere
cannot pick up a stray file. An explicitly passed config path
is used as given (relative paths resolve against the working
directory), must exist, and is never replaced by a dummy; the
dummy is created only at the default location, only when no
file is there. `client/config.example.json` is a template to
copy and edit, never a file either client loads by default:

```bash
cp client/config.example.json client/config.json
# edit client/config.json: server, port, psk, transport
# the Python client reads it there by default; for the Go
# client, copy it beside the resolved binary or pass its
# path explicitly
```

**Go client (fast, use this):** download the `specter-client-*` binary for
your platform, put it next to `config.json`, run it (double-click works on
Windows). Or build: `(cd client-go && go build -o ../specter-client .)`.
It takes at most one config path (`--` separates it from options):
`specter-client [config.json] [--version | --help]`.
Version and help print and exit without loading a config: the bare
words `version` and `help` count only as the sole argument, while the
flag spellings `-version`, `--version`, `-help`, `--help`, and `-h`
count alone or beside one config path in either order, so
`specter-client config.json --version` prints the version instead of
refusing the flag. A flag after `--` is a literal path, and any other
option is an error rather than a silently ignored flag.

**Python client (legacy, portable, slower):** `client/client.py` — same
config file at the same kind of default location (beside the
script), with one change: it speaks single-stream TCP and UDP modes
and has **no mux at all** — neither TCP mux nor UDP mux — and no trunk
pool. The shipped Python client reports version 4.1.0 and
implements the current 4.1.0 handshake, so it interoperates with
a 4.1.0 server in its non-mux modes; it is frozen from this
release onward and will not be updated for later protocol
changes, so a later wire change can leave it unable to
interoperate. The `mux` key means the same in the shared file for both
clients: `"on"` and `"auto"` select mux in the Go client and
single-stream (with a warning) in the Python client, `"off"`
selects single-stream in both, so one file serves either client.
Mux writer batches, trunk-buffer tuning, WIN rotation, grant
decay, and delay-based congestion control are Go-implementation
behavior and do not apply to it — it always runs AIMD window
behavior.
Config, ticket, path-safety, and wire-format rules are
shared in intent, with the differences stated where they
apply below: the macOS ACL entry and rights modeling, the
sticky-directory POSIX ACL grant (mode-equivalent entries
included), POSIX ACL record completeness, the accepted
`server` spellings, the placeholder `server_ip`, the all-zero
PSK, ticket cache key canonicalization, ticket merge and
retry timing, the eviction tombstone lifetime, which
warnings `SPECTER_LOG=error` silences, and cache eviction
order are not identical between the two clients,
and neither client should be read as a byte-for-byte
reference for the other in those corners. Packaged frozen (for
example as a one-file executable), the default config and
ticket cache anchor beside the resolved executable, never
inside a temporary extraction directory; pass an explicit
config path when a packaging cannot guarantee that anchor.
Uses `cryptography` if installed (fast AEAD and
constant-time X25519), else a pure-Python fallback (browsing only; the
pure-Python X25519 ladder is not constant-time, though low-order points
are rejected either way — do not use that path on a machine with
untrusted local users, the ladder timing is a local side channel).

```bash
python3 client/client.py [path/to/config.json] [--version | --help]
```

The Python client takes at most one config path (`--` separates
it from options; version and help act only as the sole
argument, in the spellings `-version`, `--version`, and
`version`, and `-h`, `--help`, and `help` respectively — the
`-help` spelling the Go client accepts is not one of them).
Its values are validated strictly: the PSK must be
exactly 64 hex characters, `server` and SOCKS credentials reject
whitespace and control characters, and `port`/`udp_mbps` accept
plain decimal only (no underscores, `nan`, or `inf`).

### Client configuration

Config parsing is strict in both clients: malformed JSON, a
non-object document, trailing data after the object, unknown
fields, wrong types and out-of-range values are fatal, not
silently ignored, and every invalid value present in the file
is fatal whether or not an environment override masks it, so a
masked typo cannot wait for a later start without the override
to take effect. The unset placeholders for `server` and `psk`
are the one exception, so a dummy file can be bypassed by a
complete environment: the placeholder server address
`203.0.113.10` (documentation range, also the address in
`config.example.json`) and the placeholder PSK are treated as
unset and are never dialed or used as a credential — with no
environment replacement the client stops and asks for the config
to be filled in, rather than connecting to the placeholder. The
placeholder address in `server_ip` is refused as a value in the
Go client rather than treated as unset, and the Python client
accepts and dials it, as noted above. Both clients read the same file the same
way in the respects that follow: a `null` defaulted key means unset, and an explicit zero,
empty string, or wrong type for a key whose default is neither
zero nor empty is fatal in both, never silently replaced by a
different effective value. The config read is bounded at 1 MiB in both clients. A
config path that is not a regular file is refused rather than
opened, and a dangling symlink is a present but unreadable
config, never a missing one replaced with a dummy. A file that
fails to parse or validate is left byte-identical. A present
config file that is accessible or replaceable beyond its
owner draws a warning in both clients, wherever the PSK comes
from and even before one is set — an environment-only PSK
does not exempt a world-writable config, and neither does
having no PSK yet, since a file about to receive one must not
already be broadly accessible (`SPECTER_STRICT_CONFIG=1`
makes it fatal; the variable accepts only `0` or `1`). The check runs
on every platform and covers more than readability: on Unix,
group/other access bits and ACL grants (POSIX ACLs on Linux
and extended ACLs on macOS in both clients, read from the
held handle; a non-local, ignore-ownership, or
non-APFS/HFS macOS volume fails closed, and both clients
traverse execute-only ancestors search-only. On a Unix that
is neither Linux nor macOS, neither client has an interface
here to read platform ACLs, so the verdict fails closed
unconditionally: a present config counts as accessible
beyond its owner (a warning, fatal under
`SPECTER_STRICT_CONFIG=1`) whatever its mode bits show, and
a file the client would auto-create — the dummy config, a
migration temp, the ticket cache and its lock — is refused
instead of created unchecked; an execute-only ancestor
there may also fail traversal outright rather than pass
search-only. Two macOS ACL
details differ: audit and alarm entries are skipped by the
Go client and fail closed as unmodeled in the Python
client, as does any entry type the Python client does not
model, while the Go client also fails closed on rights
bits outside its modeled set where the Python client can
only probe the rights it models; a filesystem whose
ACLs mode bits cannot bound, such as NFS/CIFS, FUSE,
virtiofs, 9p, ZFS, NTFS, overlayfs, or a filesystem with a
synthesized mode, an unknown filesystem type in either client, a
present NFSv4 ACL the POSIX record does not describe (on a
filesystem that can carry an NFSv4 ACL, an unsupported NFSv4
interface proves nothing and only an absent answer clears it,
and an execute-only directory on such a filesystem — an
overlayfs immediate parent included, an overlayfs ancestor in
the Go client excepted as below —
or the caller's own execute-only directory whose latent ACL
grants cannot be read, fails closed — with one split: in the Go
client on Linux a sticky ancestor holding a trusted child is
exempt from that unreadable-ACL failure, since a latent or
effective POSIX grant there cannot replace that child, while
the Python client applies no sticky exemption and fails closed
on the caller's own execute-only directory, sticky or not; the
immediate parent is stricter in the Go client on Linux, as at
the server: a sticky execute-only parent with the group write
bit set, such as mode 1730 or 1733, counts as accessible
beyond its owner whoever owns it, since that bit is the ACL
mask a named write grant would be effective through and a
named grantee there can plant entries beside the file, which
the sticky bit does not bound, while a sticky execute-only
parent without the group write bit, such as mode 1711, and a
sticky execute-only ancestor pass on their mode when owned by
someone else; the caller's own execute-only directory — owner
bits without read, such as mode 1111, since an own mode 1711
directory is readable by its owner and judged on its ACL
record — still fails closed in the Go client, since its
latent ACL grants cannot be read), and
an ACL that cannot be read or an unsupported ACL interface
outside a filesystem with no ACL mechanism at all fail
closed). Overlayfs is
unverifiable in both clients exactly as at the server for the
file and its immediate parent: the upper
filesystem decides what grants apply and an upper whose ACLs do
not map onto the POSIX mask and other bits is not reliably
surfaced through the overlay, so a clean mode and a clean POSIX
ACL record there cannot prove a config or ticket file private,
and neither `chmod` nor `setfacl` through the overlay clears the
verdict. An existing config on overlayfs therefore counts as
accessible beyond its owner (a warning, fatal under
`SPECTER_STRICT_CONFIG=1`), naming it explicitly does not bypass
that verdict, and a file the client would auto-create there —
the dummy config, a migration temp, the ticket cache — is
refused instead; move the config and its parent directory onto
a known local filesystem
(a tmpfs mount qualifies) or bind-mount one there. An overlayfs
ancestor above that parent is the one exception, in the Go
client on Linux as at the server: it is judged on whether it
can replace the trusted child entry on the path — owner, mode
bits, the sticky bit over that child, and the ACL record the
overlay surfaces — instead of failing closed on the filesystem
class alone, an execute-only overlayfs ancestor excepted: it
fails closed sticky or not, since the NFSv4 presence check
needs a readable handle, so the container root above a bind-mounted config
directory does not by itself make the config broadly
accessible. The Python client applies no such exception and
counts an overlayfs ancestor as accessible beyond its owner,
as it does an ancestor on any other unverifiable filesystem in
both clients. A POSIX ACL grant
tightened only by the ACL mask counts as a grant: the group
mode bits are the mask, so a later `chmod` of those bits
unmasks it, and removing the ACL entry, not `chmod` alone, is
the remediation. Record completeness is judged strictly by
the Go client and the server: a POSIX ACL record missing an
entry every such ACL carries — owner, owning group, or
other, or a mask beside a named entry — is malformed and
fails closed there, while the Python client's parser does
not require those entries and can clear an incomplete
record that carries no grant entry. A hardlinked config or ticket file counts as
accessible beyond its owner, since the other name sits in a
directory the walk never judged and a rewrite by rename would
leave the old bytes behind at that name; temp and dummy files
are verified to have exactly one link before they are
published or reported. An owner other
than you or root — checked the same way for an explicitly passed
config path as for the default location, since naming a file does
not make another owner's file safe to trust — and every traversed directory — the parent,
ancestors, the parents of every symlink traversed, and
link-target ancestors — that is group/other-writable, a
sticky writable directory passing only when both its owner
and the child entry's owner are trusted — the sticky bit
bounds mode-bit deletion and replacement, and with it, in
the Go client on Linux and at the server, the owning-group
and other ACL entries that merely mirror those mode write
bits, in the parent directory as in an ancestor holding a
trusted child: a sticky parent at mode 1777 passes with no
ACL record and with a record whose group and other entries
mirror that mode, and only a write entry the mode does not
mirror, or a named grant, counts there. The Python client
excuses no mirrored entry: a group or other ACL write entry
counts in a sticky parent and ancestor alike, so the same
1777 parent with a present ACL record is broadly accessible
there and not in the Go client. A symlink
owned by another user inside a trusted, non-writable parent
cannot be repointed by its owner and does not broaden the
Go client's chain; the same link inside a sticky writable
parent can be removed and replaced by its owner and does,
and the server refuses a foreign-owned symlink component
outright. A config path spelled with a trailing slash names
a directory and is refused rather than loaded through. What a
named-user or named-group POSIX ACL write grant does under
the sticky bit differs by component: at the server it counts
in a parent directory and an ancestor alike; in the Python
client it counts in both places as well; in the Go client on
Linux it counts on the parent directory, which can plant
entries beside the final component, but not in a sticky
ancestor holding a trusted child, whose entry that grant
cannot replace. An NFSv4 ACL delete-child grant, an
unverifiable filesystem — an overlayfs ancestor in the Go
client and at the server excepted, as above — and a foreign
directory or child
owner still count under a sticky directory in every
component (on macOS an
ancestor's extended ACL is judged on the rights that can
replace the child entry — delete, delete-child, re-ACL,
ownership, generic-all — so an add-file or generic-write
grant there, which cannot replace the child, does not by
itself make the config broadly accessible, while the same
grant on the parent does; both clients judge it this way);
on Windows, the
owner and the
DACL — read, write, delete, `WRITE_DAC` and `WRITE_OWNER`
grants to anyone but you or a privileged principal (Everyone,
Users, Authenticated Users, a specific other user, or no DACL
at all), plus every traversed directory and link, including
link parents a hop left behind and write-data, delete, or
re-ACL grants on the links themselves (a write grant on a
link can retarget it); in both clients the mandatory
integrity label counts as well — a label below medium
integrity, or one without the no-write-up policy, is
accessible beyond its owner, since a lower-integrity process
running as the same user could then reach the object through
the owner grant, and a malformed label, an unknown label
policy, or more than one applicable label fails closed,
while no label at all is the implicit medium label and an
inherit-only label does not apply to the object itself.
The verdict is established from the
same handle the config was read from, with the parent
directories held during the walk, so a swapped path cannot
substitute a different file for the check, and a check that
cannot be made is fatal under strict mode rather than a
silent pass. A recognized client environment
variable set to an empty value is fatal in both clients, never a
silent fallback to the file, while the other component's
variables are ignored. Remediation for a broad-access
warning is the same as for the server, above: restrict the
file and its parent directory to the owner, remove ACL grants
beyond the owner, and move the config and its parent directory
off a filesystem whose
ACLs cannot be verified — overlayfs included, where mode and ACL
edits through the overlay cannot clear the check for the file or
its parent, though an overlayfs ancestor alone needs no move in
the Go client — rather than
disabling strict mode.

An existing config file that is missing keys is auto-migrated
once, after it parses and validates: every missing key that has a
default is filled with that default and the file is rewritten
atomically as pretty JSON, preserving the values already present,
so the defaults are visible in the file. `server` and `psk` have
no defaults and are never filled in. Migration runs only once
the effective config is complete: a file still carrying
placeholder `server` or `psk` values, with no environment
replacement, stops at the fill-in message and is not migrated
on that start, the dummy included. When a complete
environment bypasses those placeholders, migration fills the
missing defaults and preserves the placeholder values verbatim
in the file; removing the environment replacement returns the
file to the fill-in message rather than to a migrated default
server or PSK. A complete file is left
untouched, apart from canonicalizing enum values to their
lowercase form in the same rewrite; a padded enum value is
invalid in the Go client, in the file exactly as in the
environment, the same exact-spelling rule the server
applies, while the Python client still trims it. The filled
`mux` default is `"auto"` from both clients; it reads as mux
in the Go client and single-stream in the Python client, so
migration
by either client never changes the other's behavior, and the
first-run dummy config carries the same `"mux": "auto"` with
only `server`, `port`, `psk`, `transport`, and `mux` present.
An invalid present value is fatal at load in both clients,
masked by an override or not, and migration likewise refuses
to carry one forward — every present key is judged, the
non-defaulted `server` and `psk` and unknown keys included,
however complete the file is, so a value that cannot be
encoded back out (a lone surrogate escape, for example) is
refused instead of being left in place as nothing-to-do —
leaving the file byte-identical with a
warning rather than rewriting it into a different value. A
hardlinked config is not migrated: replacement would leave
the old bytes, PSK included, at the other name.

Migration rewrites a symlinked config's target and refuses to
overwrite a file that changed since it was read, rechecking
identity and contents immediately before publishing; a change
inside that final window can still be lost, since no portable
atomic compare-and-rename exists. A migration whose rewritten
output would exceed the 1 MiB read bound is refused with the
original untouched, rather than producing a config the next
start would reject. The temporary file is
created restricted before any config bytes land in it in both
clients, so the PSK never sits in a wider-access temp file —
including one a directory grantee opened before a later
restriction could be applied, since that handle would keep its
access. On Unix both clients leave the rewritten file
owner-only, capped from the original mode as
`(original & 0600) | 0400`: group and world access and
execute and the special bits (setuid, setgid, sticky) are
dropped — the server's migration preserves the full mode,
special bits included, and the clients deliberately do not —
owner read is always present, owner write is preserved only
when the original had it, and the original inode's ACLs are
not carried over. Both clients also refuse the rewrite when
replacement would change the owner, which covers a
root-owned config run as an ordinary user and a user-owned
config run under sudo or as root alike: the file is left
unmigrated with a warning rather than handed to a different
owner. If applying that capped mode to the
temporary fails, the migration is refused with the original
untouched rather than publishing a wider mode than the
original had. On Windows both clients create the temporary
file with the original owner, group, DACL and mandatory label
already applied, with the DACL-protected and SACL-protected
bits set on the copied descriptor so neither ACL takes
inherited entries the original did not have, carry the
file attributes over (read-only, hidden, system, archive,
temporary, not-content-indexed, sparse, and encryption or
compression where the volume supports them), and publish with
`ReplaceFile` without its merge-error-ignore flags, so the
original's audit SACL, security resource attributes, named
streams and remaining attributes are merged by the system or
the migration fails. A config whose attributes describe a
cloud placeholder or another state a replacement cannot
reproduce, carry an attribute bit outside the known set the
migration plan understands, or whose security cannot be
preserved, refuses the
migration — original untouched, warning only — so the
rewritten file is never readable by directory grantees who
could not read the original. Preservation is verified exactly
before any config bytes are written: owner, group, DACL, and
mandatory label of the temp file must equal the copied
descriptor's, presence, defaulted state, and the protected
bits of a present DACL or SACL included — an unprotected temp
file with entries equal at check time would still take
inherited entries from a later parent ACL change while it
holds the PSK — since two different
grants can both be broad and a null DACL replaced by an
inherited one is a different descriptor, not a preserved one.
Cleanup handles are reopened by walking every component
without following a final link, so an intermediate component
swapped to a junction is never followed into whatever it
names. Config and ticket files on
Windows are walked component by component: every directory
component is opened as a reparse point under the verified
prefix and held without delete sharing, and a junction or
symlink at any depth — not only the final component — is
expanded from its reparse data and rechecked before the next
component is opened, so an intermediate junction resolving to
a UNC named-pipe share is refused without ever connecting to
it, and a link naming a UNC root the walk is not already on
is refused before that root is opened: following a planted
link must not contact an SMB server the user never named,
while an explicitly named UNC config path and a hop within
the same share remain allowed. A symlink's reparse flags are
judged with its substitute name, never the print name: only
a symlink whose flags carry the relative bit resolves a
relative substitute name against the link's verified prefix,
the bit must agree with the target spelling, and an unknown
flag bit fails closed. A non-relative symlink substitute
must be absolute in an accepted form (NT namespace,
long-path, UNC, or drive-absolute); a relative or
drive-relative substitute without the relative flag is
refused, not reinterpreted beside the link. A junction or
mount point has no relative form, so a relative target there
is refused as well. A component ending in a dot or space is
judged by the form it arrived in, in both clients: an
ordinary path typed with such a component follows Win32
normalization, so it names the stripped sibling exactly as
the spelling denotes, while a stored component — in a
long-path or NT form, a link target, or a
filesystem-derived directory such as the working directory,
the script directory, or the executable directory — is
opened literally and never silently mapped to its stripped
sibling, so `\\?\C:\dir.\config.json` is that directory, not
`C:\dir`, including for a dummy config created there.
Device-namespace paths, UNC named-pipe shares
(`\\host\pipe\…` and `\\host\IPC$\…` for every host, including
`localhost`, in plain and long-path form, and reached by
escaping above a share root), reserved device names (`CON`,
`CONIN$`, `CONOUT$`, `COM0`–`COM9`, `LPT0`–`LPT9` and friends,
with extensions or alternate-data-stream suffixes) and a link
swapped to a pipe or device are likewise refused. Both
clients keep a ticket cache (`.specter-tickets.json` beside the
config) keyed by
the effective server endpoint — the pinned
`server_ip` when one is set, the configured `server` otherwise,
with the port — plus transport, mode, and PSK fingerprint, so
changing `server_ip`, `server`, or `port` never presents a ticket
issued by a different endpoint. The key form is the same, but
the host part is canonicalized only in the Go client: there,
equivalent spellings share one entry, DNS names comparing
case-insensitively with one trailing root dot stripped
(`Example.COM.` is `example.com`) and IP literals taking their
canonical text form, with an IPv4-mapped IPv6 address
equivalent to the IPv4 address. The Python client keys by the
host spelling as written, so equivalent spellings split into
separate entries there, and an entry the Go client saved under
the canonical spelling is found by the Python client only when
the configured spelling already is that canonical form; the
reverse holds for a non-canonical spelling the Python client
saved. A zone suffix on `server` (the field that accepts one
in the Go client; `server_ip` refuses one in both) stays part
of the endpoint identity and is not stripped in either.
Canonicalization is cache-key equivalence only; the ticket
itself still binds the exact client address and mode, never a
hostname. The cache
is written the same restricted way — and the
restriction is verified before ticket bytes land, so a volume
that cannot carry it refuses the save — merged under a
`.specter-tickets.lock` lock file so two client processes
cannot lose each other's tickets; a broad lock file owned
by anyone but you is refused untouched on Windows rather
than having its DACL reset. The parent directory identity
is captured before the merge and held from temp creation
through publish and cleanup, so a parent flipped to a link
or junction naming another directory refuses the save
instead of publishing or cleaning up into that directory.
Expired tickets are never
presented, persisted or merged forward in either client; a
cache readable beyond its owner is not presented from, and
its entries are dropped rather than merged forward. The next
save replaces such a cache with a restricted file holding
only fresh entries only when replacement is otherwise
allowed — the cache is the caller's own single-link regular
file under a parent chain that passes the checks below; a
foreign-owned or hardlinked broad cache, a dangling cache
symlink, and a cache under a replaceable parent are left
untouched instead, and the save stays dirty and retries. A
dangling cache symlink is never written through. A cache that cannot be read for
the merge is likewise left untouched, with one exception in
both clients: a corrupt, oversized, or `null` cache that is a
regular file owned by the current user with a single link has
unrecoverable entries, so the save discards them and replaces
it by rename over the caller's own entry — including in a
sticky directory — with a restricted file holding only fresh
entries. A cache owned by anyone else, or a hardlinked cache
corrupt or not, is refused untouched instead: replacement
would leave the old bytes behind at the other name, so the
save stays dirty and retries in the background while the
ticket is still fresh instead of waiting for the next save,
as any failed ticket save does. When an authenticated reply
refuses to renew a ticket, the eviction is persisted so the
merge cannot resurrect it from the cache file; in the Go
client only the presented ticket is evicted, by identity and
issued-at, so a fresher ticket a concurrent hello cached
meanwhile stands, a cold hello evicts nothing, and a delayed
save of an older ticket neither overwrites a fresher cached
one nor resurrects an evicted one. That eviction tombstone
expires after 126 seconds in the Go client — past the last
instant the evicted ticket could still be fresh, which whole-
second freshness judging can place just under 126 seconds
after the eviction — and after 125 seconds in the Python
client, which can therefore prune it up to about a second
before that last fresh instant at the boundary. Either way a
fresh ticket another process saved for the same key is not
blocked indefinitely, and a ticket issued past the
tombstone's bound clears it; a distinct same-second ticket
does not. The merge itself is order aware
in the Go client: tickets order by issued-at, then by
identity hash, so distinct same-second tickets converge
on the same one across saves and merges, a stored entry
ordering after the saving process's ticket for the same
key is kept rather than overwritten by the older one, and
a tombstone deletes only the exact evicted ticket when
its identity was recorded — a distinct ticket, even one
minted in the same second, survives the merge and
presentation beside the tombstone, and an evicted ticket
never displaces it by ordering after it and then being
deleted itself; a tombstone recorded with no identity
deletes a stored entry issued at or before its bound
(the evicted ticket's issued-at, or the latest issued-at
a ticket fresh at the eviction could carry), so a fresher
ticket another process saved after the eviction survives
both the merge and presentation. The Python client's merge is not
issued-at aware: its snapshot overwrites the stored entry
and its tombstone deletes the key whatever the stored
entry's issued-at, until the tombstone expires. A failed
persist retries in the background against the dirty work's
deadline in the Go client — the retry is timed to land
while the tickets are still fresh, one persist call is
bounded so a steady stream of saves cannot keep its
goroutine writing without limit, and past the deadline only
the final prune remains, retried at a bounded doubling
interval (2 seconds, doubling to a one-minute cap) until a write
succeeds — while the Python client retries on a fixed
2-second interval until its tickets and tombstones expire.
Neither client runs a periodic prune timer: expired entries are
pruned when a save or a retry writes, not on a schedule of
their own, and in the Go client a load that finds expired,
malformed, exposed or unverifiable residue marks the prune
pending and schedules that write instead of leaving the
residue until a later save. Every save that writes prunes before it bounds:
expired and malformed entries read from the file, expired
entries and tombstones held in memory, and evicted keys are
dropped rather than merged forward. A Go persist whose whole
snapshot expired while writes kept failing still writes to
prune the file instead of leaving expired tickets on disk: the
prune stays pending until that write succeeds, since the
retry's memory snapshot is already pruned and would otherwise
clear dirty with the residue on disk. The Python client has no
pending-prune state: a persist whose snapshot and tombstones
have all expired writes nothing, so expired residue stays in
the file until a later save with fresh entries or a live
tombstone writes and prunes it in the merge. The
stored cache is then bounded to
128 entries and a 48 KiB encoded-size bound under the 64 KiB
read cap, evicting entries the saving process does not hold
first; both clients measure the exact encoded JSON size,
escapes included, and differ in eviction order — sorted
key order in the Python client, map order in the Go client.

| Field | Default | Meaning |
|-------|---------|---------|
| `server` | — | Server IP or hostname (IP literal recommended, see below) |
| `server_ip` | — | Pin the server address, skipping local DNS entirely |
| `port` | `43117` | Server port, 1–65535 |
| `psk` | — | 64 hex chars, must match one of the server's PSKs |
| `transport` | `auto` | `tcp`, `udp`, or `auto` (race). **Warning:** `auto` races both legs and both may dial the target, so the target can see two connections with one closed immediately; pick `tcp` or `udp` explicitly if duplicate dials matter |
| `mux` | `auto` | Go client: `on` and `auto` = mux trunks (TCP and UDP carriers, no network-selected fallback — against a `SPECTER_MUX=off` server this cannot connect at all; use `off` there); `off` = single-stream / udp-stream for CONNECT, and for UDP ASSOCIATE a single-stream session over TCP or a udp-dgram session over UDP (`auto` races those two carriers). Python never muxes and uses those same non-mux carriers, with a warning for `on`/`auto`, so one file serves either client |
| `mux_trunks` | `4` | Go client trunk pool size per carrier, 1–8 (ignored by Python) |
| `udp_cc` | `delay` | UDP congestion control: `delay` or `aimd` (retained mechanisms per the UDP-section matrix); `SPECTER_UDP_CC` env overrides. Python accepts it but always runs AIMD window behavior |
| `udp_mbps` | `400` | Client UDP pacing ceiling, true Mbit/s, 1–10000 (see semantics warning above) |
| `early_reply` | `false` | Optimistic SOCKS success before dial result (see below) |
| `socks_listen` | `127.0.0.1:10867` | SOCKS5 listen address |
| `socks_user` / `socks_pass` | — | Require SOCKS5 username/password auth (RFC 1929) |
| `allow_insecure_bind` | `false` | Allow non-loopback SOCKS bind without auth |
| `idle_timeout_sec` | `180` | Relay idle timeout, seconds, 10–86400 |

A missing or `null` defaulted key takes its default; an explicit
`0` for `port`, `mux_trunks`, `udp_mbps`, or `idle_timeout_sec` is
outside its range and fatal in both clients, never a request for
the default. The same ranges apply to the environment variables.

Env vars override the file: `SPECTER_SERVER`, `SPECTER_PORT`,
`SPECTER_PSK`, `SPECTER_TRANSPORT`, `SPECTER_MUX`, `SPECTER_SOCKS_LISTEN`,
`SPECTER_SOCKS_USER`, `SPECTER_SOCKS_PASS`, `SPECTER_UDP_MBPS`,
`SPECTER_UDP_CC`, `SPECTER_LOG` (plus `SPECTER_STRICT_CONFIG=1`, above).
`SPECTER_PORT` takes the exact plain decimal spelling only — no
sign, no leading zeros, no padding, no fraction or exponent
(`43117`, not `+43117`, `043117`, ` 43117`, or `43117.0`) — and the
value must still land in 1–65535. The SOCKS credentials are taken
exactly as written in the file and in the environment alike in the
Go client, so a whitespace-only `socks_user`/`socks_pass` pair is a
set credential in both; only a truly empty environment value is the
set-but-empty error for those two names, while every other
recognized name keeps the whitespace-only spelling as that error.
An unrecognized `SPECTER_*` variable is warned about by name
and ignored by the server and both clients, so a typo
cannot silently leave the intended setting at its default.
Names of the other component's variables are recognized and
not warned about. In the server and the Go client the
warning is capped: at most 32 names are warned about, a name
longer than 128 characters is not echoed, only plain
variable-name characters are echoed at all — a name that
could forge a log line is omitted, never quoted raw — a
name carrying hex material (a hex suffix, or a long hex run
inside it, counted across underscore, dot, and space
separators so a split credential cannot evade the check, as
in a credential pasted where a name belongs)
is omitted the same way at both ends, and values are
never logged.
Startup and fatal logs likewise never quote configured
server, listen, or SOCKS addresses or config/PSK file paths
raw, since a credential pasted into any of those fields
would otherwise land in the log; a secret-shaped config
or PSK path, joined or split by separators or across path
components, is refused or reported only as redacted on
the same terms at the server and in the Go client. On
Windows, environment names are case-insensitive: a
case variant of a known name (`specter_psk`, `Specter_Port`)
is honored by lookup in the Go client and is recognized,
not warned about as ignored, while an unrecognized name is
warned about in the spelling it was set with. The Python
client warns about
every plain-named unrecognized variable, with no count or
length cap, on the same name-only terms. That recognition
is what lets one environment serve both components, but the
shared names then apply to both, and several do not mean the
same thing on each side: `SPECTER_TRANSPORT=both` is fatal
to a client and `auto` is fatal to the server, so only `tcp`
or `udp` starts both; `SPECTER_MUX=auto` is fatal to the
server, which takes only `on` or `off`; a comma-separated
`SPECTER_PSK` list is fatal to a client, which takes exactly
one PSK, while a single shared PSK overrides every client's
file PSK; `SPECTER_UDP_MBPS` sets the server's per-session
egress ceiling and the Go client's pacing ceiling at once,
in the same exact JSON number spelling on both sides
(`400`, `4e2`, `400.0`; not `+400`, `0400`, or `400.`);
`SPECTER_UDP_CC` and `SPECTER_LOG` set both sides (the
Python client still runs AIMD window behavior, and the log defaults
differ); a padded enum value on a shared name
(`SPECTER_TRANSPORT`, `SPECTER_MUX`, `SPECTER_UDP_CC`,
`SPECTER_LOG`) is fatal to the server and to the Go client
alike, never trimmed on either side, while the Python
client still trims it. The unshared names do not cross
over either:
`SPECTER_PSK_FILE`, `SPECTER_LISTEN`, `SPECTER_BLOCK_PRIVATE`,
`SPECTER_STATS_SEC`, and `SPECTER_UDP_GLOBAL_MBPS` do nothing
for a client, and `SPECTER_SERVER`, `SPECTER_PORT`,
`SPECTER_SOCKS_*`, and `SPECTER_STRICT_CONFIG` do nothing for
the server — in particular `SPECTER_PORT` does not move the
server's listen port and `SPECTER_LISTEN` does not move the
client's. Give the server and each client separate
environments unless every one of those collisions is
intended.
Note
`SPECTER_UDP_MBPS` here is the client pacing ceiling in true Mbit/s —
the same 8.4× semantics change from 3.x described in the UDP section.
Keep your real `config.json` out of version control: it contains the
PSK. The repo `.gitignore` covers, at any level and in any
letter-case spelling, every JSON file under any name — a
config passed by explicit path may be named arbitrarily, so
`config.json`, any other `*config*.json` copy, and a
`prod.json` alike stay out, suffix copies included, as does
the same config copied or converted under another
configuration format (`*.yaml`, `*.yml`, `*.toml`, `*.ini`,
`*.cfg`, `*.conf`, `*.config`, `*.properties`, `*.xml`, suffix copies
such as `config.yaml.copy` and `config.ini2` included, while a
longer extension that merely starts with those letters, such as
`main.init.go`, stays trackable); any file whose
name contains `specter-tickets`, `specter-ticket`,
`specter_tickets`, or `specter_ticket`, which covers the
ticket cache `.specter-tickets.json`, its
`.specter-tickets.lock` lock file, their temporaries, and
every backup or copy of them under any suffix or prefix,
and any `*.ticket` file; the bare `config`, `ticket`, and
`tickets` names with their digit, hash, and copy suffixes
(`config2`, `ticket-deadbeef`, `config copy`,
`Copy of ticket`), while source names that merely start
with those words (`config_test.go`, `ticket-foo.go`) stay
trackable; any file whose name contains
`psk`, `secret`, `token`, `password`, `passwd`, `api-key`,
`api_key`, or `apikey` in any
letter case, and key files (`*.key`, `*.pem`, `*.p12`,
`*.pfx`, `*.der`, `*.p8`, `*.asc`, `*.gpg`, `*.pgp`,
`*.keystore`, `*.jks`, `*.kdbx`, `*.ovpn`, `*.p7` and
`*.p7b`/`*.p7c`/`*.p7m`/`*.p7s` and their kin, `*.pkcs8`,
`*.keyring`, suffix copies
included, a plain `key`
file, `id_rsa*` and friends); the plain-text and bare
secret-bearing names `secret.txt`, `credentials` and
`credential` (with `.`/`-`/`_`/digit suffixes), `private`,
`keys`, `auth`, `private-key.txt`, `private_key.txt`,
`privatekey` and `privatekey.txt`, the credential-store
names `.git-credentials`, `git-credentials`, and their
underscore and concatenated spellings, separator-led
config and credentials names (`specter-config`,
`foo-config`, `aws-credentials`, suffix copies included),
preshared and shared keys (`preshared-key`, `shared-key`,
and separator-led `*-key` names generally), extensionless
secret-bearing compound names (`config-backup`,
`ticket-cache`, `keyfile`, `passphrase`, and `masterkey`,
with their `-`/`_`/space separator and concatenated
spellings and suffix copies, while source under those stems
such as `keyfile.go` and `passphrase_test.go` stays
trackable), seed and
mnemonic files (`seed.txt`, `mnemonic.txt`, `seed-phrase`,
`recovery-phrase`, `backup-codes`), vault and wallet files
(`vault`, `wallet`), histories (`history`, `.bash_history`,
the shortened `.hist` form, shell session directories such as
`.bash_sessions/` and `.zsh_sessions/` and `*.session`
files, and the other shell and tool history names), bearer, OTP
and TOTP, JWT, OAuth, htpasswd and passwd, and truststore
names, and encrypted or key-set extensions (`*.enc`,
`*.jwk`, `*.encrypted`, `*.cipher`, certificate and
related containers), with ordinary source under those
stems (`specter-config.go`, `seed.go`, `vault.go`,
`history.go`, `secret_test.go`) staying trackable,
`config.txt`,
`config.md`, `ticket.txt`, `tickets.txt`, `ticket.md`,
`tickets.md`, `pass.txt`, and `pass.md`, with their copy
forms (`pass copy`, `Copy of pass.txt`) and suffix copies
included — deliberately not every `.txt` or `.md` file, so
notes under other names stay trackable, and ordinary
source under those stems (`auth.go`, `private.go`,
`pass.go`, `privatekey.go`, `git-credentials.go`) stays
trackable with it;
secret-bearing containers and credential files (`*.db`,
`*.sqlite`, `*.sqlite3`, `*.plist`, `*.ppk`, `*.cnf`,
`*.tfstate`, `*.tfvars`, `*.tfplan`, `*.sst`, `*.dbtmp`,
`*.leveldb` and the LevelDB directory files `CURRENT`,
`LOCK`, `MANIFEST-*`, and `LOG`, `*.dat`, `*.bin`, `*.dump`, `*.hcl`,
`*.reg`, `*.hjson`, `*.props`, `*.settings`, `auth.txt`, and
bare, dotfile, or underscore `netrc` (`_netrc` included),
`hgrc` and `.hg/`, `direnv`/`.direnv`, `.envrc`, `pgpass`,
`npmrc`, `dockercfg`, and `pypirc`, suffix copies included,
while a longer extension such as `database.md` or
`registry.go` stays trackable); virtual-machine, key-store,
database, and package containers (`*.vmdk`, `*.qcow2`,
`*.vhd`, `*.vhdx`, `*.ova`, `*.ovf`, `*.img`, `*.kdb`,
`*.keytab`, `*.jceks`, `*.pkcs12`, `*.age`, `*.keychain`,
`*.mobileprovision`, `*.mdb`, `*.accdb`, `*.ldb`, `*.wal`,
`*.journal`, `*.ear`, `*.nupkg`, `*.whl`, `*.gem`, `*.msix`,
`*.appx`), credential directories (`.ssh/`, `ssh/`,
`.gnupg/`, `gnupg/`, `.aws/`, `aws/`, `.kube/`, `kube/`),
and 8.3 aliases of the secret-bearing names (`ENV~1`,
`CREDEN~1`, `CONFIG~1`, `TICKET~2`, and their kin);
migration and editor temporaries and
backups (`.config-*`, `.#*`, `#*#`, `.specter-server.json.tmp-*`,
`*.tmp`, `*.temp`, `*.bak*`, `*.orig`, `*.old`, `*.save`,
`*.backup`, `*.bkp`, `*.rej`, `*~`,
`*.swp`, `*.swo`, `*.swx`, `thumbs.db`, `desktop.ini`,
`.DS_Store`); env files in any letter case (`.env*`, `.ENV*`, `env`,
`env.*`, `env-*`, `env_*`, a digit suffix such as `env2`,
`*.env`, `envrc*`, `*.envrc`, and their case variants); crash dumps
(`core`, `core.*`, `*.core`, `vgcore.*`,
`*.dmp`, `*.mdmp`, `*.hprof`), which can carry key material
from process memory; and
built binaries including release-style names with hyphen or
underscore platform suffixes
(`specter-server`, `specter-client`, `specter-server-*`,
`specter-client-*`, `specter-server_*`, `specter-client_*`,
the bare underscore forms `specter_server` and
`specter_client` with their `-`/`_` separator suffixes
(`specter_server-*`, `specter_client-*`,
`specter_server_*`, `specter_client_*`),
digit and `.copy` copies of any of them, and their
trailing-dot, trailing-space, alternate-data-stream, and
log-test spellings (`specter_server.`, `specter_client`
with a trailing space, `specter_server:stream`,
`specter_client.log_test.go`), while source under those
stems (`specter_server.go`, `specter_server_test.go`,
`specter_client.go`, `specter_client_test.go`) stays
trackable,
versioned release names such as
`specter-v4.1.0-linux-amd64` and `specter_4.1.0_linux_amd64`,
and the bare platform forms `specter-linux-*`,
`specter-darwin-*`, `specter-windows-*` and their kin,
the architecture-only and further-system forms
(`specter-amd64`, `specter-arm64`, `specter-x86_64`,
`specter_android`, `specter-ios`, `specter-plan9`,
`specter-solaris`, `specter_freebsd`, and their kin, with
either separator)
— so `specter-client_linux_amd64` and `specter-linux-amd64`
stay out — `*.exe`,
`*.dll`, `*.so`, `*.dylib`), the plain names a bare build
leaves behind (`specter` at the root, `server/server`,
`client-go/client-go`, `main`, `a.out`), test binaries and
build artifacts (`*.test`, `*.o`, `*.a`, `*.obj`, `*.lib`,
`*.pdb`, `*.dSYM/`, `*.out`, `__pycache__/`, `*.pyc`,
coverage and profile output, while coverage source and
documentation — `coverage.go`, `coverage_test.go`, and
`coverage.md` — stay trackable, as do source and
documentation under the LevelDB and history stems above
(`current.go`, `lock.go`, `manifest.md`, `log.go`,
`hist.go`, `envrc.go`));
and archives and installable packages (`*.zip`, `*.tar`,
`*.tgz`, `*.gz`, `*.bz2`, `*.xz`, `*.zst`, `*.lz4`,
`*.lzma`, `*.7z`, `*.rar`, `*.cab`, `*.jar`, `*.war`,
`*.iso`, `*.dmg`, `*.br`, `*.Z`, `*.tbz`, `*.tlz`,
`*.arj`, `*.ace`, `*.lzh`, `*.sit`, `*.deb`, `*.rpm`,
`*.msi`, `*.pkg`, `*.apk`, `*.aab`, `*.appimage`, `*.snap`,
`*.flatpak`, compound forms ending in a listed suffix
included, plus the renamed `*.zipx`, numbered
split-archive parts such as `config.7z.001`, and suffix
copies of any of them such as `archive.zip.copy`), since
an archive of a config
directory carries the PSK and tickets inside it; systemd
unit files of every type (`*.service`, `*.socket`,
`*.timer`, `*.mount`, `*.target`, `*.path`) and their
drop-in directories (`*.service.d/` and kin, everything
under them with or without a `.conf` suffix), the checked-in
`specter-server.service` staying trackable by exact path;
launcher scripts and desktop entries (`run.sh`, `run.ps1`,
`run.bat`, `run.cmd`, `start.sh`, `start.ps1`, `start.bat`,
`start.cmd`, `*.desktop`); and office exports (`*.doc`,
`*.docx`, `*.docm`, `*.xls`, `*.xlsx`, `*.xlsm`, `*.ppt`,
`*.pptx`, `*.pptm`, `*.odt`, `*.ods`, `*.odp`, `*.rtf`,
`*.csv`, `*.pdf`), macro-enabled forms included, while
ordinary source under those stems (`path.go`, `target.go`,
`timer.go`, `csv.go`, `pdf.go`) stays trackable. Trailing-dot,
trailing-space, and alternate-data-stream spellings of these
names stay out as well — `archive.zip` with a trailing space,
`specter-server` with a trailing dot, and
`capture.pcap:stream` name the same contents under Win32
normalization and stream naming. Logs and
traffic captures (`*.log`, `*.pcap`, `*.pcapng`, `*.cap`,
`*.har`, `*.trace`, `*.etl`, suffix and
rotation copies included, but not a Go test source such as
`server.log_test.go` or `session.log_test.go`) stay out on the
same terms; the log-test un-ignore is re-asserted against
every family above, combined suffix copies included, so
`.env.log_test.go`, `config.json.log_test.go`,
`archive.zip.log_test.go`, `archive.zip2.log_test.go`,
`capture.pcap2.log_test.go`, `key:stream.log_test.go`,
`specter-server.log_test.go`, and
`specter_server.log_test.go`
stay ignored as copies under a source-looking suffix. The
checked-in examples (`client/config.example.json` and
`server/env.example`) are explicitly un-ignored by path —
verified with `git check-ignore`, which reports neither as
ignored, while a copy of either is ignored, and an
example-named file at any other path stays ignored, since a
filled-in copy carries a real PSK. A check-ignore matrix
test in the Go client covers these families in their plain,
suffix-copy, trailing-dot, trailing-space,
alternate-data-stream and log-test spellings, with the
examples and ordinary source as must-track cases.
Still check before committing a config or PSK file placed under a
name none of them cover.

`server` is a bare host in one canonical spelling in the Go
client: an IP
literal — an IPv6 literal may carry a zone suffix naming an
interface in plain characters, and a zone is valid only
there — or a DNS name of letter-digit-hyphen labels with at
most one trailing root dot, punycode-encoded when non-ASCII.
`server_ip` is narrower: a bare IP literal with no zone
suffix and no DNS name, in both clients; a zone belongs in
`server`, where it stays part of the endpoint identity.
Bracketed, `host:port`, URL, userinfo, and path
spellings are invalid in the Go client, as are the ambiguous numeric forms some
resolvers read as an IPv4 address (a single number, fewer than
four parts, hex or leading-zero parts, a name of numeric labels
only that is not the canonical dotted quad): carrying an
ambiguous spelling into the dial address or the ticket key
would name a different endpoint than the one written, and an
invalid value is invalid even when an override masks it. The
Python client's `server` check is narrower: it refuses
whitespace, control characters, brackets, slashes, and a name
over 253 characters, but accepts spellings the Go client
refuses — underscores, empty or hyphen-edged labels, a colon
or `@`, the ambiguous numeric forms above, and a zone suffix
on a non-IPv6 value among them — and carries the spelling as
written into resolution and its ticket key, so a value only
the Python client accepts can name a different endpoint, or
no endpoint, in the Go client. Write `server` in the Go
client's spelling when one file serves both. The all-zero PSK
differs the same way: the Go client refuses it as a publicly
known value, the Python client accepts it as 64 hex
characters.
If `server` is a hostname it is resolved by your local resolver, which
leaks the name and can be poisoned; the client warns about this at
startup. Prefer an IP literal, or set `server_ip` to pin the address.
(Target hostnames from your apps are different: those are always sent to
the server unresolved and resolved there.)

### SOCKS behavior

- **Honest replies (changed in 4.0.0).** SOCKS success now means the
  server actually dialed the target: the client waits for the mux
  SYNACK/SYNFAIL, the single-stream status, or the UDP dial status, and
  maps failures to real REP codes (refused, host unreachable,
  not-allowed for private-blocked targets, timeout). Earlier versions
  answered success optimistically before the tunnel was up, which turned
  dial failures into mysterious resets. The cost is about one RTT plus
  server dial time before the reply. Set `"early_reply": true` to restore
  the old optimistic behavior if your app prefers it.
- **UDP ASSOCIATE** works in both clients. Datagrams ride the mux trunk,
  the single-stream session, or a UDP datagram session depending on
  transport, so it works even where UDP to the server is blocked.
  With `mux:"off"` (and in the Python client, which never muxes),
  ASSOCIATE uses a single-stream session over TCP or a udp-dgram
  session over UDP; `transport:"auto"` races those two carriers. The
  server keeps a per-association NAT table (64 destinations max, counted
  against the global target budget, private ranges blocked like TCP
  targets; a blocked address literal or invalid hostname is
  refused before the dial rate charge, the association
  pacing charge, and the destination slot, while a name
  that resolves only to blocked addresses keeps its
  charge for the resolution work) and rate-limits each
  association at the UDP ceiling, so datagram floods
  cannot bypass flow control; only a datagram
  that reaches the wire — forwarded toward the destination or
  sent as a reply toward the client — stays charged to that
  allowance, so empty, oversize, blocked, or over-cap drops burn
  nothing, a datagram charged while its destination was
  being set up is refunded if setup fails, a pending or write
  queue drops it, the table closes, or the destination write
  fails, and a reply dropped after queueing — aged past five
  seconds at emission, shed, or lost with its carrier — is
  refunded exactly once and refreshes no destination. Reply
  charges commit at the first successful wire send, not at
  packetization into the reliable session: a packet dropped
  pre-wire and queued for retransmit has refreshed nothing.
  On a TCP carrier a partial write charges by the bytes
  written: records the write reached commit, records past
  the written prefix refund. The client's own ASSOCIATE pacing
  bucket follows the same rule: tokens for a datagram then
  dropped — oversize, a
  full droppable queue, no pinned client — are refunded, so
  dropped traffic cannot pace out datagrams that would have
  been forwarded. Empty-payload datagrams are dropped in both
  directions, client side included (an empty reply is not
  relayed, and an address-only datagram forwards nothing, pins
  nothing, and spends no pacing tokens); an empty datagram is
  not meaningful activity, refreshes no session, stream, or NAT
  destination idle timer, and is not forward-secret proof. Datagrams too large for
  their carrier are dropped, not fragmented (payload caps, address
  encoding aside: about 1.2 KB on the udp-dgram carrier, about 8 KB on
  a mux trunk of either carrier, about 16 KB single-stream) — QUIC's
  PMTU discovery adapts; there is no
  Specter-layer fragmentation. Note the 1280-byte datagram cap is the
  IPv6 minimum MTU, so it is safe there; on IPv4 paths with a smaller
  PMTU (some tunnels/VPNs) datagrams can be IP-fragmented at the
  network layer, which some middleboxes drop.
  **Mux ASSOCIATE isolation:** on a mux trunk (TCP or UDP carrier)
  all associations sharing that trunk share one server NAT table, and
  replies are not tagged per association — they are routed by
  destination. The Go client admits a destination only when its
  replies cannot be confused with another association's live
  destination on the trunk: spellings canonicalize first (an
  IPv4-mapped IPv6 literal, a domain-form IP literal, and the
  plain IPv4 form are one destination, as are domain spellings
  differing only in case or a trailing root dot), and a datagram
  to the same canonical address and port another association
  holds — or to any destination at a port where either side is a
  domain name, since the name may resolve to the other side's
  address and its replies carry the resolved IP — is dropped
  locally before sending instead of forwarded into a reply that
  could only be dropped or misdelivered. It succeeds once the
  conflicting destination expires (125 s idle for the client's
  routing entry) or its association ends, and a reply matching
  no live destination is dropped rather than delivered to the
  trunk's sole association, which may never have sent to its
  source. If that refusal is in your way, give each app its own
  trunk: run separate client instances (own
  `socks_listen` port, e.g. `127.0.0.1:10867` and `127.0.0.1:10868`,
  each with `"mux_trunks": 1`), or set `"mux": "off"` so each
  association owns its session and NAT table. Server-side, spelling
  aliases of one destination share one NAT entry and one global
  target charge, and a destination expires 120 s after its last
  wire traffic in either direction — a dropped or merely queued
  datagram does not refresh it, a destination that never
  carried wire traffic expires shortly after creation, and on
  the udp-mux carrier the client's routing entry is held
  against expiry while the packet carrying its datagram is
  unacknowledged, so a backlog delay cannot free the
  destination for another association ahead of the server;
  that hold is generation-bound, so a packet still
  unacknowledged across a tombstone re-admission releases
  only its own stale hold at the ack and the entry then
  ages out normally, and each admission settles exactly
  once so a success closes its custody chain. A datagram
  admission's commit is provisional until its carrier
  reaches the wire or is acknowledged: unholding a failed
  carrier clears that provisional commit with the hold, so
  the admission rolls back on the usual terms, and only a
  wire- or acknowledgement-proven commit stands as a
  refresh of the routing entry. The client's
  routing table matches the server cap at 64 destinations:
  a new destination at the cap is refused locally while the
  standing entries are live (only an expired entry frees a
  slot), since evicting a live entry would let another
  association claim that
  destination into the still-live server NAT entry and take
  the first association's replies.
- **Auth and bind.** With `socks_user` set, only username/password auth is
  accepted; setting `socks_pass` without `socks_user` (or an empty
  password) is a fatal config error, never silently unauthenticated.
  Either credential over 255 bytes (the RFC 1929 length limit) is
  likewise fatal at load.
  Binding SOCKS to a non-loopback address without auth is
  refused unless `allow_insecure_bind` is set — an open SOCKS proxy
  hands your PSK-backed egress to anyone who can reach it.
  Loopback is judged by spelling in both clients: a loopback
  IP literal (an IPv4-mapped form such as `::ffff:127.0.0.1`
  counts) or the name `localhost` in any case resolving only
  to loopback; `localhost.`, `127.1`, and `0177.0.0.1` do
  not count, whatever the resolver would do with them. The port is plain decimal in both clients —
  leading zeros read as decimal, service names, signs, and
  padding are refused — and an IPv6 host needs brackets with
  no zone suffix.

v2ray outbound example:

```json
{ "protocol": "socks", "settings": { "servers": [{ "address": "127.0.0.1", "port": 10867 }] } }
```

## Observability

The server and both clients log to stderr.
`SPECTER_LOG=error|warn|info|debug` (clients default `info` so the
console shows access logs; server defaults `warn`). Nothing secret
(no keys, no PSKs) is ever logged. Startup configuration
warnings print even at `error` in the server and the Go
client — a config or PSK file accessible beyond its owner,
private blocking off, mux off on the server (mux and udp-mux
clients will be refused), an unknown environment variable, a
hostname `server` leaking to the local resolver, a migration
that could not be written, an unauthenticated non-loopback
SOCKS listener — since each names a state the operator has to
act on; routine operational warnings still follow the level.
The Python client's warnings follow the level, `error`
included, so those same states are silent there at `error`.

- `warn`: configuration warnings (world-readable PSK file,
  private blocking off, server mux off), failed connects,
  carrier failures. Repeated
  noise is rate-limited with a suppressed count.
- `info`: startup line, periodic counters summary, and a client
  access log with the full target.
- `debug`: the same plus internal detail. The server logs target
  hostnames at debug only; clients log the full target in their own
  console at info.

## Why it looks the way it does

- **TCP, not QUIC** — survives networks that fingerprint and drop QUIC;
  UDP mode exists for paths where it is treated better.
- **Silent close on bad tag** — scanners see a dead port, not an error.
- **Bucket-padded records, coalesced bulk** — small messages are blurred,
  bulk pays a few percent overhead at most (loopback table above)
  instead of a fixed-size-cell tax.
- **Small static binaries / one Python file** — almost no dependencies to rot.

## License

MIT — see [LICENSE](LICENSE). Do what you want, don't blame us.
