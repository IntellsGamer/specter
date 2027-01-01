# Specter wire protocol specification

Version 4.1.0. Wire version byte `0x05`.

This document specifies the wire format and protocol rules for
implementations of Specter 4.x. All multi-byte integers are big-endian
unless stated otherwise. `||` denotes concatenation. Sizes are in bytes.

The Go server and Go client are the reference implementations. The
shipped Python client reports version 4.1.0 and implements the
current 4.1.0 handshake, so it interoperates with a 4.1.0 server
in its non-mux modes; it is frozen from this release onward and
will not be updated for later protocol changes, so a later wire
change can leave it unable to interoperate. Where this document
mentions it, the mention describes its frozen behavior as a
difference from the reference implementations, never a normative
requirement or a reference to copy. The reference server is
Linux-only: only Linux server builds are provided and supported,
and its config/PSK trust checks assume Linux filesystem and ACL
semantics; the reference client is provided for Linux, macOS,
and Windows. Configuration file and
environment schemas are not wire rules and are specified with the
implementations instead: the server keys and environment variables in
`server/env.example` and the README's server section, the client keys,
defaults, and environment variables in `client/config.example.json`
and the README's client configuration section.

## 1. Overview

Specter is a relay protocol between a client and a server. The client
requests connections to target addresses; the server dials targets and
relays bytes (TCP targets) or datagrams (UDP targets). Both endpoints
share a pre-shared key (PSK) of 32 bytes, configured out of band. The
PSK is used for handshake authentication and as key-schedule input; it
is never used directly as a traffic key.

A server may be configured with a list of PSKs (per-client PSKs). The
server trial-verifies the client hello tag against every configured
PSK, without early exit, and derives the session from the matched PSK.
A client is configured with a single PSK. Where an implementation
reads a JSON config file, duplicate keys in that file are fatal in
every implementation, never resolved last-wins, and the file is
left byte-identical. In the reference server, JSON nesting deeper
than 10000 levels is likewise fatal as a document-shape error,
including nesting inside a value an environment override masks:
an override cannot make a deeply nested value inert or eligible
for verbatim preservation during migration. A string value that decodes lossily —
invalid UTF-8 bytes, or a lone surrogate escape — is an
invalid value, never a silently repaired one, since a lenient
decoder would replace the lossy part with U+FFFD and the value
read would not be the value written: a path-valued key such as
the server's `psk_file` must not name a different file than the
one written. It is fatal when effective. Where an
implementation preserves an invalid value byte for byte under
an environment override (the server does; the clients refuse a
file that is not valid UTF-8 as a whole and validate every
value as written), the lossy value is preserved on the same
terms as any other invalid value. Invalid bytes outside a
string are a syntax error and fatal either way. A valid
surrogate pair and a literal U+FFFD are not lossy.

All traffic encryption uses ChaCha20-Poly1305 AEAD. Key agreement uses
X25519. Hashing uses SHA-256 and HMAC-SHA256. Key derivation uses HKDF
with SHA-256.

Every value this specification calls random — ephemeral private
keys, hello nonces and the hello `random` field, UDP session ids,
the mux stream-id counter start, ticket and cookie keys, migration
challenge nonces, handshake padding lengths, ratios and bytes, and
the seeds for record-padding jitter — is drawn from a
cryptographically secure random source (the operating system
CSPRNG or an equivalent), never from a time-seeded or otherwise
predictable generator. A draw that fails is fatal to the operation
that needed it: the handshake, session, challenge, or connection
is abandoned rather than continued with a predictable, zero, or
reused value. Deterministic expansion (for example bit adjustment
of shaped padding, or jitter from a CSPRNG-drawn seed) is permitted
only downstream of such a draw, never as a substitute for one.

## 2. Modes and transports

Each session has a transport byte and a mode byte, both carried in the
client hello and authenticated by the hello tag. The mode is selected
by client configuration; it is never negotiated or changed by network
input.

| Transport | Value |
|-----------|-------|
| TCP       | 0x01  |
| UDP       | 0x02  |

| Mode       | Value | Transport | Description |
|------------|-------|-----------|-------------|
| mux        | 0x01  | TCP       | One trunk connection carrying many streams |
| single     | 0x02  | TCP       | One session per target connection |
| udp-stream | 0x03  | UDP       | Reliable ordered byte stream to one TCP target |
| udp-dgram  | 0x04  | UDP       | Unreliable datagram relay with per-datagram addresses |
| udp-mux    | 0x05  | UDP       | Mux frame layer (Section 7) over one persistent reliable-UDP session (Section 9.8) |

Only the five combinations above are valid. Any other combination is
invalid input (Section 13). A server may refuse mux and udp-mux
sessions by configuration (`SPECTER_MUX=off` in the reference server);
refusal is silent, like other invalid hellos. That refusal covers
the mux carriers only: single, udp-stream, and udp-dgram sessions
still work, so UDP ASSOCIATE remains available over single mode
(empty target, Section 6.2) and udp-dgram mode (Section 12) with
mux off.

That refusal is not discoverable by the client and there is no
fallback: in the reference client `mux:"auto"` is a shared-file
alias for `mux:"on"`, not a network-selected downgrade, so a
default client (`mux:"auto"`) or a `mux:"on"` client cannot
connect to a mux-off server at all, on either transport, and the
failure presents as a handshake timeout. The working
combinations are:

| Server mux | Client `mux` | TCP | UDP | Client `transport:"auto"` |
|---|---|---|---|---|
| on (default) | `auto`/`on` (default `auto`) | mux | udp-mux | races mux vs udp-mux |
| on (default) | `off` | single | udp-stream / udp-dgram | races single vs udp-stream |
| off | `auto`/`on` | refused | refused | both legs refused |
| off | `off` | single | udp-stream / udp-dgram | races single vs udp-stream |

A mux-off server therefore requires `mux:"off"` in every Go
client configuration; the Python client never muxes and is
unaffected. The server's transport setting (`tcp`/`udp`/`both`)
further limits which legs can establish and does not change
this rule.

Target addresses are encoded as `atyp(1) || addr || port(u16)`:

| atyp | addr form |
|------|-----------|
| 1    | IPv4 address, 4 bytes |
| 3    | domain name: length byte `n` (1–255), then `n` bytes |
| 4    | IPv6 address, 16 bytes |

`port` is a u16 in network byte order. Any other `atyp` value is
invalid. An empty target is encoded as zero bytes where this
specification says the target is empty. Where an address is the
whole field (hello/early target), trailing bytes after
the address are invalid and the request is refused (SYNFAIL/RST or
STATUS general), never ignored; where an address prefixes a payload
(UDPDG), everything after the address is payload. SYN data is the
address plus an optional u32 initial-window trailer (Section 7.3);
any other trailing length is invalid on the same terms. Port 0 is
invalid for a dial target.

## 3. Handshake

### 3.1 Client hello

Handshake sizes and padding shape are drawn per connection from
distributions common to every PSK. No handshake size or padding
shape is derived from the PSK: a per-PSK range or ratio is narrow
enough that a few dozen samples estimate its endpoints, mean, or
ratio and link the same deployment across client addresses, while
a common distribution converges to the common mean and carries
no PSK identity. "Uniform" is uniform over a conditional range,
never one fixed interval for every handshake: the UDP hello
total's lower bound rises with the hello padding draw (`need`
below), the RETRY total is truncated at the triggering hello's
length, and the UDP reply padding draw is truncated by the
amplification cap of Section 3.2. Acceptance ranges are wider
than draw ranges (the 1024-byte hello framing cap, UDP hello
totals of 576–1280, the waived UDP reply-pad minimum), so an
accepted size outside a draw range carries no PSK identity
either. Each value below is drawn uniformly from its
inclusive conditional range, independently of the PSK in use:

| Field | Draw range |
|-------|------------|
| hello padding length | 16–590 |
| reply padding length | 16–590 (Section 3.2 for the UDP cap) |
| UDP hello datagram total | `[max(576, need), 1214]`, where `need` is the smallest total that fits the hello, its tag, the sid and header, the AEAD tag, a longest-form target (259 bytes, reserved regardless of the actual target), and the appended expiry and cookie (Section 9.3) |
| RETRY datagram total | 576–1214, truncated at the hello length (Section 3.5) |
| padding one-bit ratio target | 400–600 permille, drawn per packet (per connection for the hello and reply pads) |

The handshake is authenticated, not encrypted. Every field
below travels in plaintext, in addition to packet sizes, timing,
and endpoint addresses:

- Client hello: `ver`, `transport`, `mode`, `padLenMasked`,
  `random`, `nonce`, `ephC`, `ticket`, shaped padding, and the
  hello tag; on UDP also `sid`, the datagram type and sequence
  fields, and in the cookie-retry form the plaintext `expiry`
  and `cookie` after the ciphertext (Section 9.3). The hello
  target and early data are inside AEAD ciphertext.
- Server reply: `ver`, `ephS`, `ticket'`, `earlyAccepted`,
  `padLenMasked`, the reply tag, and shaped padding; on UDP the
  `sid` prefix as well (Section 3.2).
- RETRY: `sid`, type, sequence, `expiry`, `cookie`, and shaped
  padding (Section 3.5).

Residual linkability follows from the ticket fields: a reply
carries a fresh `ticket'` in plaintext, the client presents that
same value as `ticket` in its next hello while it stays fresh
(Section 3.4), and `earlyAccepted` confirms in plaintext
whether a valid ticket was presented. A passive observer of
both handshakes therefore chains consecutive sessions of the
same client deterministically — across a change of client
address or port, since the chain is the ticket value, not the
address it was issued to — for as long as each session mints
the ticket the next presents. The common distributions remove
PSK identity from sampled sizes and padding ratios only; they
do not provide unlinkability between successive sessions
against an observer of the handshake path.
Stream data is chunked at the 1200-byte cap of Section 9.1; no
handshake value alters DATA chunking.

Handshake padding is shaped padding: random bytes bit-adjusted so
the fraction of one bits sits within about 0.02 of the drawn
ratio target. It is never an all-zero run. The sender
constructs it to that ratio; a receiver does not verify the ratio
(the hello padding is authenticated by the hello tag, and the
reply and RETRY padding is not inspected).

The client hello body `helloC` is a 79-byte fixed prefix followed
by `padLen` bytes of shaped padding, where `padLen` is drawn
uniformly from 16–590:

| Field        | Size | Value |
|--------------|------|-------|
| ver          | 1    | 0x05 |
| transport    | 1    | Section 2 |
| mode         | 1    | Section 2 |
| padLenMasked | 2    | `padLen XOR u16(nonce[0:2])`, big-endian |
| random       | 2    | random; no protocol meaning, it only varies the hello bytes (and therefore the transcript) between otherwise identical hellos |
| nonce        | 16   | random, unique per hello |
| ephC         | 32   | client X25519 ephemeral public key |
| ticket       | 24   | Section 3.4, or 24 zero bytes if none |
| shapedPad    | padLen | shaped padding (above) |

The hello tag is appended:

```
tagC = HMAC-SHA256(PSK, "specter-v4 client-hello" || helloC)[0:16]
```

`helloC` is `79 + padLen` bytes and the complete hello is
`helloC || tagC`, `95 + padLen` bytes. The tag, the transcript
hash, and the early keys all cover the full `helloC`, padding
included. A receiver frames the hello from `padLenMasked` (a
decoded `padLen` above 1024 is invalid framing) and does not
range-check `padLen` against any per-PSK range after the tag
matches: padding length is not authenticated shape, the sender
draw range above is a sender rule, and the receiver bound is the
1024-byte framing cap.

On TCP, the client sends the complete hello first. In single mode it
must then send one early record (Section 6.3). In mux mode it sends
no early record and waits for the server reply before sending stream
frames. `earlyAccepted` has one global definition in every mode
(Section 5.3): it is 1 exactly when the hello nonce is fresh and a
valid ticket was presented; it never reports nonce freshness alone.
In mux modes there is no early data to deliver (Section 5.3 lists
what the flag authorizes per mode).

On UDP, the hello is sent as a HELLO datagram (Section 9.3).

### 3.2 Server reply

The server reply body `reply` is 60 bytes:

| Field         | Size | Value |
|---------------|------|-------|
| ver           | 1    | 0x05 |
| ephS          | 32   | server X25519 ephemeral public key |
| ticket'       | 24   | fresh ticket (Section 3.4), or 24 zero bytes when no ticket is minted (below) |
| earlyAccepted | 1    | 0x00 or 0x01 (Section 5.3) |
| padLenMasked  | 2    | `padLen XOR u16(ephS[0:2])`, big-endian |

The reply tag and then `padLen` bytes of shaped padding
(Section 3.1) are appended:

```
tagS = HMAC-SHA256(PSK, "specter-v4 server-hello" || helloC || sidOrEmpty || reply)[0:16]
```

`sidOrEmpty` is the 16-byte session id on UDP and zero bytes on TCP.
The tag covers the 60-byte body only, not the padding after it.
The complete reply is `reply || tagS || shapedPad`, `76 + padLen`
bytes. `padLen` is drawn uniformly from 16–590. On TCP the reply
is sent as-is; the client reads the 76-byte
body and tag, verifies the tag, and then discards `padLen`
padding bytes before the record stream starts. On UDP the reply
is sent as `sid(16) || reply || tagS || shapedPad`, `92 + padLen`
bytes total, exactly; the padding draw is uniform over the range
truncated so the whole reply datagram stays within three times
the hello datagram length, never clamped onto the cap (the cap
wins over the 16-byte minimum if it is lower; for a conforming
hello of at least 576 bytes the cap is above 590 and does not
bind). A UDP
datagram whose total is not exactly `92 + padLen` for its masked
`padLen` is not a reply. The reply datagram has no type, seq,
or AEAD nonce field of its own: byte 16 is the version byte
(0x05, the same value as the FIN datagram type) and the bytes
where a sealed datagram carries its seq are the start of
`ephS`, so a reply is distinguished from a FIN only by that
exact total and the tag check, never by parsing a seq out of
it. The AEAD nonce rule of Section 5.1 applies to sealed
datagrams only. A re-sent reply (Section 9.3) is the identical
wire bytes — same ephemeral, ticket, and padding — so it
mints no second ticket and consumes no nonce or counter.

The client verifies `tagS` before using or judging any reply field,
the version byte included, rejects
a reply whose `ver` is not 0x05 even if the tag verifies, and
range-checks `padLen` against 16–590 before
consuming any padding (on UDP only the 590 maximum binds, since
the amplification cap may cut the draw below the minimum). The pad
content itself is unauthenticated and not inspected; an on-path
rewriter can watermark it, which the length check bounds but
does not eliminate. On UDP the
client additionally binds the reply to the server address it sent
the hello to: datagrams from any other source address or port are
ignored before tag verification (both clients use a
connected UDP socket, so the kernel enforces this), and the pinned
server address never moves for the life of the session (Section
9.7). A reply that verifies but arrives from an unpinned source is
not accepted, so an off-path sender cannot inject a reply even with
a captured one.
`earlyAccepted` is exactly 0x00 or 0x01; any other value is treated
as 0x00. The server mints `ticket'` only when the hello nonce is
fresh (Section 5.3): a reply to a replayed or otherwise non-fresh
hello carries the all-zero ticket instead, so a replay cannot
harvest a fresh ticket for a later early dial. Once any byte of
a reply carrying a minted ticket has been written, the nonce
record stands even if forward-secret proof then fails: a partial
TCP write counts as written, and rollback is only for a reply
whose write failed with zero bytes reaching the wire and whose
record no other presentation has since observed, so one captured
hello can mint at most one ticket. (A UDP reply is one datagram;
there is no partial form.) The zero
ticket is never valid when presented back (Section 3.4). The
client caches a non-zero `ticket'` for use in later hellos to the
same server, and never caches, persists, or presents the zero
ticket. The client's local ticket validity window (Section 3.4)
governs caching and presentation only: an authenticated reply is
not rejected, and `earlyAccepted` is not disregarded, solely
because `ticket'` falls outside that window on the client's clock.
Clock disagreement can therefore lose 0-RTT on later hellos, since
such a ticket is not cached or presented while outside the window,
but it does not fail the session the reply establishes. A zero
`ticket'`, or one with nonzero reserved bytes, beside
`earlyAccepted` 1 remains a contradictory reply and is rejected,
as is `earlyAccepted` 1 in reply to a cold hello that presented
the zero ticket: early acceptance requires a presented ticket,
so no correct server sends it and both clients reject
the reply rather than act on it.
Because the ticket MAC covers the mode and the PSK
fingerprint, the cache is keyed by the effective server endpoint,
transport, mode, and PSK fingerprint; a ticket issued for one mode
or PSK never verifies for another. The endpoint part of the key is
the address the hello is actually sent to: the pinned address
(`server_ip` in the reference client config) when one is set, the
configured server address otherwise, in either case with the port.
Changing the pinned address, the configured address, or the port
therefore selects a different cache entry: a ticket issued by one
endpoint is never presented to another, even when both are reached
under the same configured name or share a PSK. The host part of
the key is canonicalized only in the Go reference client, so
equivalent spellings of one endpoint share an entry there: DNS
names compare case-insensitively with one trailing root dot
stripped, IP literals take their canonical text form, and an
IPv4-mapped IPv6 address is equivalent to the IPv4 address.
The frozen Python client keys by the host spelling as
written, so equivalent spellings split into separate entries
there, and the two clients share an entry only when the
configured spelling already is the Go client's canonical
form. A
zone suffix on the configured server address remains part of
the endpoint identity as written and is not stripped in
either; the
pinned address (`server_ip`) accepts no zone suffix in
either client.
Canonicalization is cache-key equivalence only; it does not make
the ticket MAC bind a hostname, and the ticket still binds the
exact client address and mode (Section 3.4).

### 3.3 Ephemeral validation

Both sides validate the peer ephemeral: an X25519 error or an all-zero
shared secret aborts the handshake before any target is dialed.
On UDP the server validates the client ephemeral before any
RETRY cookie is issued against it: after the hello tag, the
AEAD target, and the mode's target shape check out, it
computes the shared secret, and a hello carrying a low-order
ephemeral is dropped with no cookie issued, no issuance
record left, and no freshness consumed. On TCP the shared
secret is likewise checked before the nonce is recorded and
before the reply.
The retained raw copies of the ephemeral private keys and the
shared secret are overwritten after key derivation. That
overwrite covers raw bytes the implementation holds; AEAD
cipher state derived from the resulting keys is not wiped
(Section 14).

### 3.4 Tickets

A ticket is 24 bytes:

| Field    | Size | Value |
|----------|------|-------|
| issuedAt | 4    | issue time, u32, seconds since the Unix epoch |
| mac      | 16   | truncated HMAC (below) |
| reserved | 4    | zero |

```
mac = HMAC-SHA256(ticketKey,
        "ticket" || issuedAt || pskFingerprint || clientIP || mode)[0:16]
pskFingerprint = SHA256(PSK)[0:8]
```

`ticketKey` is a random key generated per server boot; tickets do not
survive a server restart. A ticket is valid when its MAC verifies, its
reserved bytes are zero, its age is at most 120 seconds, it is not
dated more than 5 seconds in the future, and it matches the client
address and mode it was issued for. `clientIP` in the MAC is the
address in its unmapped byte form: 4 bytes for IPv4 (including
IPv4-mapped IPv6, which is unmapped first) and 16 bytes for IPv6,
with no length prefix; the variable length is unambiguous because
`mode` is the final byte and the preceding fields are fixed-size.
That binding is to the exact address: for IPv6 the full 16 bytes
enter the MAC, so a ticket issued to one address in a /64 does not
verify from another address in the same /64 (the /64 aggregation of
Section 13 applies to rate and accounting limits, not to ticket or
cookie binding; cookies likewise bind the exact address, and the
port as well). The client sends 24 zero bytes when it holds no
ticket. The all-zero ticket is simply absent, never a wildcard or a
special valid value: its `issuedAt` is the epoch, so it fails the
age check (and its MAC does not verify), and it is treated exactly
like any other invalid ticket. In particular a replayed captured
hello carrying the zero ticket can never become early-accepted by
waiting: on TCP it establishes at most an FS session with
`earlyAccepted` 0, with no early dial and no early-data delivery,
however old the nonce-cache entry is; on UDP in sequence-0 form it
draws at most a RETRY (Section 3.5), allocates no session and dials
nothing, and the replaying party cannot turn it into the
sequence-1 cookie form without the PSK, because that form is
re-sealed under the hello key at a different sequence with a
shorter plaintext. Only a fresh hello from a PSK holder presenting
a valid ticket can early-dial in general; a valid cookie
never early-dials in any mode (Section 5.3).

**A ticket is a plaintext bearer token.** It travels unencrypted in
the client hello and in the server reply, so any observer of either
handshake learns it. What capture buys, precisely: it lets the
observer chain this session to the next session that presents
the minted ticket, and onward while the chain continues
(Section 3.1) — that linkability needs no PSK. For access, a
ticket alone authenticates nothing and gains nothing without
the PSK, because
early acceptance also requires a hello tag and early-data AEAD under
keys derived from the PSK (Sections 3.1, 5.3). A captor who also
holds the PSK (for example another holder of a shared PSK, or anyone
who later obtains it within the ticket's 120-second life) can present
the captured ticket in its own hello and get early acceptance without
paying the RETRY round trip — but only from the same client address
the ticket was issued to, for the same mode, and only until it
expires or the server restarts. Address binding is by IP only, not
port, so every host behind the same NAT egress address shares that
binding: a ticket captured from one NAT-mate is presentable by
another NAT-mate who holds the PSK. Tickets are not single-use; the
same ticket may be presented in many hellos until it expires, each
still requiring a fresh nonce for early acceptance. Treat a ticket
as a short-lived routability hint, never as a credential.
A client that persists tickets to disk (both clients
keep `.specter-tickets.json` beside the config, in the same
key form, with the host canonicalization split above) treats the cache
file as credential-adjacent: it is created restricted to the
owner, with the restriction verified before ticket bytes are
written, merged under a lock so concurrent client processes
cannot lose each other's entries, and a cache that cannot be
read for the merge is left untouched rather than overwritten,
with one exception in both clients: a corrupt,
oversized, or `null` cache that is a regular file owned by the
current user with a single link has unrecoverable entries, so
the save discards them and replaces it by rename over the
caller's own entry — including in a sticky directory, where a
cache owned by anyone else is refused untouched — with a
restricted file holding only fresh entries. A hardlinked
cache, corrupt or not, is likewise refused untouched, since
replacement would leave the old tickets behind at the other
name; the save stays dirty and retries in the background
while the tickets are still fresh. The client applies the
same validity window before presenting
a cached ticket as the server does on receipt: a ticket older
than 120 seconds, dated more than 5 seconds in the future, with
nonzero reserved bytes, or all zero is treated as absent and is
not persisted or merged forward. A cache file accessible beyond
its owner is not presented from, and its entries are dropped
rather than merged forward. The next save replaces such a
cache with a restricted file holding only fresh entries only
when replacement is otherwise allowed — the cache is the
caller's own single-link regular file under a parent chain
that passes the replacement checks; a foreign-owned or
hardlinked broad cache, a dangling cache symlink, and a cache
under a replaceable parent are left untouched instead, with
the save staying dirty and retrying. An
authenticated reply that carries no fresh ticket evicts the
ticket that hello presented, persisted so the merge cannot
resurrect it; in the Go reference client the eviction is by
the presented ticket's exact identity, so a distinct ticket
a concurrent hello cached meanwhile stands even when both
were minted in the same second (a ticket bound to a changed
client address differs only in its MAC), a cold
hello that presented no ticket evicts nothing, and a delayed
save of an older ticket neither overwrites a fresher cached
one nor resurrects an evicted one. Tickets order by
issued-at, then by identity hash, so distinct same-second
tickets converge on the same one across saves and merges
instead of the last writer winning by arrival.
That eviction tombstone expires after 126 seconds in the Go
reference client, past the last instant the evicted ticket
could still be fresh (issued at most 5 seconds in the future,
fresh for 120 seconds, both judged in whole seconds, so that
instant can fall just under 126 seconds after the eviction),
and after 125 seconds in the frozen Python client, which
can therefore prune it up to about a second before that last
fresh instant at the boundary. Either way, a fresh ticket another process saved for
the same key is not blocked or merged away indefinitely, and
a ticket issued past the tombstone's bound clears it; a
distinct same-second ticket does not. In
the Go reference client the merge is order aware: a
stored entry ordering after the saving process's ticket for
the same key is kept rather than overwritten by the older
one, and a tombstone deletes only the exact evicted ticket
when its identity was recorded — a distinct ticket, even
one minted in the same second, survives the merge and
presentation beside the tombstone, which only a ticket
issued past its bound (the evicted ticket's issued-at, or
the latest issued-at a ticket fresh at the eviction could
carry) clears; a tombstone recorded with no identity
deletes a stored entry issued at or before its bound.
Its failed
persists also retry against the dirty work's deadline,
timed to land while the tickets are still fresh, with one
persist call bounded so a steady stream of saves cannot
keep its goroutine writing without limit. The frozen
Python client's merge is not issued-at aware — its
snapshot overwrites the stored entry and its tombstone
deletes the key whatever the stored entry's issued-at,
until the tombstone expires — and it retries a failed
persist on a fixed 2-second interval until its tickets and
tombstones expire. Neither client runs a periodic
prune timer: expired entries are pruned when a save or a retry
writes, not on a schedule of their own, and in the Go
reference client a load that finds expired, malformed,
exposed or unverifiable residue marks the prune pending and
schedules that write instead of leaving the residue until a
later save. Every
save that writes prunes before it bounds: expired and malformed
entries read from the file, expired entries and expired
tombstones held in memory, and evicted keys are dropped rather
than merged forward, including entries the saving process does
not hold. In the Go reference client a persist whose whole
snapshot expired while writes kept failing still writes to
prune the file rather than clearing its dirty state and leaving
expired tickets on disk: the prune stays pending until a write
succeeds — the memory entries are already pruned, so a retry
that only re-snapshotted memory would find nothing and clear
dirty with the residue still on disk — and retries of a
prune-only remainder continue at a doubling interval (2 seconds
to a one-minute cap) until that write lands. The frozen
Python client has no pending-prune state: a persist whose
snapshot and tombstones have all expired writes nothing, so
expired residue stays in the file until a later save with fresh
entries or a live tombstone writes and prunes it in the merge.
The prune never resurrects an evicted ticket. The
stored cache is bounded on every save in both clients to at
most 128 entries and a 48 KiB encoded-size bound, well under
the 64 KiB read cap, so a cache merged from many endpoints
cannot grow past what the next start will read; entries the
saving process holds are evicted last. Both clients measure
the exact encoded JSON size, escapes included — a key whose
characters expand several-fold under `\uXXXX` escaping is
charged its encoded length, not its decoded one — and differ
in eviction order, sorted key order in the Python client
and map order in the Go client, so the surviving set past the
bound can differ between clients even though both stay
inside it. On
Windows, the cache, its lock file and the config file are
reached by walking every path component: an intermediate
junction or symlink resolving to a named-pipe share or device
is refused before it is opened, exactly as a final-component
link is.

### 3.5 RETRY cookie (UDP)

A UDP client that presents no valid ticket is first answered with a
RETRY datagram. The server allocates no session state and
dials no target in response to such a hello. It does record the
hello nonce in the nonce cache (Section 5.3) as issued to the
presenting IP address: the cookie retry is fresh only from that
same IP, and a cookie never authorizes an early dial in any
case, so a captured hello replayed from another IP cannot
combine with a cookie issued to the replaying IP to dial
early, including after nonce expiry or a server restart. The
issuance record binds the IP only; the cookie itself
binds the port as well (below).

The RETRY datagram is plaintext (no session keys exist yet):

```
offset 0–15   sid(16)
offset 16     type = RETRY (2)
offset 17–24  seq u64 = 0
offset 25–28  expiry u32
offset 29–60  cookie(32)
offset 61–end shaped pad (Section 3.1)
```

The total length is variable: drawn uniformly from 576–1214
(Section 3.1) truncated at the length of the
hello datagram that triggered it, so a RETRY never amplifies
and no probability mass piles onto exactly the hello length. A
replayed captured hello can therefore elicit a RETRY of at most
the hello length (1214 bytes at most) toward a spoofed source:
1:1 reflection, bounded by the per-address handshake rate
limit, not amplification. Note the RETRY header
layout differs from the HELLO layout (Section 9.3): there is no
helloC/tagC prefix, so the type byte is at offset 16, not
`111 + padLen`. The client accepts a RETRY only when the sid
matches its hello, the type is 2, the sequence is 0, the total
length lies in that same truncated range for its hello, the
expiry is within 120 seconds of the client clock in either
direction, and it arrives from the
pinned server address; anything else is ignored, so a forged RETRY
can at most cause one wasted cookie round trip, never a dial.
The padding content is not inspected. One acceptance detail
differs: the Python client also ignores an all-zero cookie,
which no server issues, while the Go client accepts it into
the bounded acceptance below and lets the server's cookie
check refuse it.
Acceptance is bounded in both clients, since RETRY is
unauthenticated: at most 16 cookies are accepted during one
handshake, and a different cookie replaces the current one only
after the current cookie has had at least two cookie-hello writes
and more than 500 ms since it was accepted, so a stream of spoofed
RETRYs cannot keep displacing a cookie that has not had a fair
chance to answer (a NAT rebind still replaces it once that chance
has passed). The
cookie is

```
cookie = HMAC-SHA256(cookieKey,
  "cookie" || pskFingerprint || clientIP || clientPort(u16) ||
  nonce || ephC || sid || mode || SHA256(target)[0:16] || expiry)
```

under a server-held cookie key generated per server boot, like
the ticket key, so cookies do not survive a restart either;
`expiry` is 60 seconds after issue.
`clientIP` is the 4- or 16-byte address form with IPv4-mapped IPv6
addresses unmapped, in both the ticket and cookie formulas. For
modes with an empty target (udp-dgram and udp-mux), `target` is
zero bytes; a non-empty hello target in those modes is refused
after AEAD validation, before any cookie or session state. So
`SHA256(target)` is the hash
of the empty string; the cookie then binds address, port, nonce,
ephemeral, sid, and mode, but no destination — there is none to
bind, and per-destination policy still applies at dial/forward time. The client re-sends the HELLO datagram with
`expiry(u32) || cookie(32)` appended after the hello AEAD ciphertext;
the total datagram size is the same drawn total as the first hello
(Section 9.3), with the AEAD plaintext 36 bytes shorter. The
re-sent hello is sealed
with sequence number 1 under the hello key (Section 5.2); the first
hello uses sequence number 0. The server verifies the cookie and its
expiry before allocating state on the cookie path; the one
exception is a hello that also presents a valid ticket, where
an invalid cookie is ignored and state is allocated on the
ticket path instead, with the peer unvalidated (Section 5.2).
A valid cookie proves return
routability for the purposes of Sections 5.3 and 11; it does not
by itself prove hello freshness and never authorizes an early
dial, early server-to-client data, or early DATA delivery.
Early dialing requires a fresh nonce and a valid ticket
(Section 5.3); a cookie-only session dials after FS proof.
Freshness of the cookie presentation itself still matters for
consumption and the amplification lift: the nonce must either be
unseen, or have been recorded only as a RETRY issuance to the same
IP that now presents the cookie. A cookie presented from any
other IP or port does not verify and, without a valid ticket,
establishes nothing. The cookie is single-use: a cookie-form
hello whose nonce record is already consumed, without a valid
ticket, is dropped with no session state. A nonce record that
is still only a RETRY issuance, but bound to a different IP
than the one presenting a valid cookie for that address, is
not a consumed record: the presentation consumes it and
establishes an FS session with no early dial and no ticket
minted, with the peer unvalidated until FS proof, and a
second presentation then reads consumed where the
consumption could be recorded. Beside a valid
ticket it establishes on the ticket's terms, with the peer
unvalidated, since the routability proof was already spent by
the first presentation and a replay must not lift the
amplification cap again. A duplicate hello
for a live session is answered by the reply-resend path
instead, and a cookie whose nonce cannot be recorded because
the cache is full, or whose issuance overflowed into a
tombstone (Section 5.3), is not consumed but unknown, and
establishes an FS session with no early dial and no ticket
minted, with the peer validated by the cookie only when
that presentation's consumption was recorded; when the
consumed filter is at its add cap and the consumption
cannot be recorded, the presentation establishes
unvalidated, so a repeat presentation reading unknown
again lifts no amplification cap. A cookie never
authorizes an early dial, early server-to-client data,
delivery of the client's early DATA, or pre-FS-proof
udp-mux SYN dialing in any mode. The cookie is
bound to the client port as well as the IP: if a NAT rebinds the
source port between the first hello and the retry hello, the cookie
does not verify and the retry hello is silently rejected, with no
RETRY in answer. The client detects the unanswered cookie hello
after a bounded number of retransmissions or a bounded wait,
discards the cookie, and re-sends the same sequence-0 hello — the
same nonce, ephemeral, and session id, not a fresh hello — which
draws a new RETRY bound to the new port, and then presents that
cookie in the sequence-1 form. A port-only rebind from the same IP
therefore keeps the nonce fresh under the issuance record for
consumption and amplification purposes, but the new cookie still
authorizes no early dial. If the IP changed as well, the
new cookie still proves return routability and the session is
established, but the nonce is not fresh, so there is no early dial
and dialing waits for FS proof. No session state is held while a
cookie hello goes unanswered; each rebind costs the bounded
detection wait plus a further RETRY round trip, and the handshake
completes once the source address and port are stable through
that exchange.

## 4. Key schedule

### 4.1 Session keys

```
TH  = SHA256("specter-v4" || helloC || ephS || sidOrEmpty)
PRK = HKDF-Extract(salt=TH, IKM=shared || PSK)
```

`shared` is the X25519 shared secret. `sidOrEmpty` is as in
Section 3.2. Session keys and IVs are HKDF-Expand outputs of `PRK`:

| Label     | Size |
|-----------|------|
| "c2s key" | 32   |
| "c2s iv"  | 12   |
| "s2c key" | 32   |
| "s2c iv"  | 12   |

`c2s` keys protect client-to-server traffic; `s2c` keys protect
server-to-client traffic. These are the forward-secret (FS) keys.
HKDF-Expand uses the label bytes exactly as shown as the `info`
parameter, with no length prefix or terminator; the same convention
applies to every label in this section.

### 4.2 Early keys

Early keys protect first-flight data sent before the server reply is
processed:

```
earlyPRK0 = HKDF-Extract(salt=nonce, IKM=PSK)
EHK = HKDF-Expand(PRK=earlyPRK0,
        info="specter-v4 early" || SHA256(helloC), length=32)
```

That is, `EHK` is an HKDF-Expand output, not a raw Extract PRK, and
it is then used as the PRK for a second HKDF-Expand stage with these
labels:

| Label           | Size | Use |
|-----------------|------|-----|
| "early c2s key" | 32   | early client-to-server data |
| "early c2s iv"  | 12   | |
| "early s2c key" | 32   | early server-to-client data |
| "early s2c iv"  | 12   | |
| "hello key"     | 32   | hello datagram / early record |
| "hello iv"      | 12   | |

## 5. AEAD usage, early data, and replay rules

### 5.1 Nonces and associated data

The AEAD nonce for a message is `IV XOR seq`, where `seq` is a u64
encoded big-endian into the low 8 bytes of the 12-byte IV. On TCP,
`seq` is a per-direction record counter starting at 0. On UDP, `seq`
is the datagram sequence number (Section 9).

Associated data is exactly:

```
AD = "specter-v4"(10) || ver(1) || transport(1) || mode(1) || dir(1)
     || type(1) || seq u64 || sidOrEmpty
```

`ver` is 0x05. `dir` is 0 for client-to-server and 1 for
server-to-client. `sidOrEmpty` is the 16-byte session id on UDP and
zero bytes on TCP, for every message class. The `type` byte and `seq`
per message class:

| Message class | Key | dir | type | seq |
|---------------|-----|-----|------|-----|
| UDP HELLO (first / cookie-retry) | hello | 0 | 1 (HELLO) | 0 / 1 |
| TCP single early record | hello | 0 | 0 | 0 |
| TCP record (single or mux, FS) | FS c2s/s2c | 0 / 1 | 0 (record type is inside the plaintext) | per-direction record counter from 0 |
| UDP early DATA | early c2s/s2c | 0 / 1 | 3 (DATA) | stream sequence (Section 9.1) |
| UDP datagram (FS) | FS c2s/s2c | 0 / 1 | datagram type value (Section 9.1) | wire seq field as sent |

There is no early record in mux mode and no early datagram type other
than DATA.

A given key and sequence number pair must never seal two different
plaintexts. Retransmissions are byte-identical copies of the original
ciphertext. Re-sealing unacknowledged early data under FS keys after
the reply uses a different key and is permitted.

Sequence exhaustion: counters never wrap. The ceilings are
2^63 for the TCP per-direction record counter and the UDP
stream sequence, and 2^55 for the UDP control counter (one
bit below the type-bit collision at 2^56). The ceiling value
itself is never sent: the last usable values are 2^63−1 and
2^55−1 respectively, and a sender whose next sequence would
reach its ceiling MUST terminate the session (close the
trunk or send RST, as applicable) instead of sealing that
message, establishing a fresh session with fresh keys if it
still needs one. A TCP receiver likewise closes rather than
opening a record at the ceiling. Wrapping, masking the
counter back into range, or reusing a sequence under the
same key is a protocol violation. At any achievable send
rate these bounds are unreachable in a session's lifetime; the rule
exists so the behavior is defined rather than accidental.

### 5.2 Hello sealing

The UDP hello datagram payload and the TCP single-mode early record are
sealed under the hello key. The first hello uses sequence number 0. A
cookie-retry hello (Section 3.5) uses sequence number 1. On UDP
the datagram's `seq` field alone selects the form, and there is
exactly one opening attempt: `seq` 0 opens the whole ciphertext
at sequence 0, `seq` 1 strips the last 36 bytes as the appended
`expiry || cookie` and opens the remainder at sequence 1, and
any other `seq` value is dropped. The server must not trial-open
the other form when the selected one fails, and must not strip a
cookie and then retry sequence 0. A datagram whose seal does not
match its `seq` field is therefore dropped: appending a cookie
to a captured sequence-0 hello breaks the sequence-0 tag, and
flipping the `seq` field on either form selects a slicing and
sequence the ciphertext was never sealed under. The cookie is
validated only for the sequence-1 form, after opening, because
the cookie binds the target inside the plaintext. An invalid
cookie beside a valid ticket is ignored: the hello proceeds on
the ticket path, the peer is not validated by the cookie, and
no RETRY issuance record is consumed. An invalid cookie with
no valid ticket is dropped with no RETRY and no session state,
so a stale or misbound cookie cannot loop; after a bounded wait
the client discards the cookie and re-sends the same sequence-0
hello to draw a new RETRY (Section 3.5).

The hello plaintext (UDP) is `dlen u16 || data || shaped pad`,
where `data` is the target address (udp-stream) or empty
(udp-dgram, udp-mux) and the shaped padding (Section 3.1) fills
the datagram to its drawn total (Section 9.3). It is not zero
padding: the receiver accepts any padding bytes after the data,
since the AEAD tag already authenticates them, and rejects only a
`dlen` that overruns the plaintext. The TCP early record
plaintext is the record plaintext of Section 6.1
(`type || dlen u16 || data || zero pad`, type DATA); there the
padding is zero bytes and a receiver rejects non-zero padding, as
for other records.

### 5.3 Early acceptance

Early data is data sent under early or hello keys before FS keys are
proven. The server acts on an early target (dials it), accepts early
client data, and sends early server-to-client data only when both
conditions hold:

1. the hello nonce is fresh: it has not been seen before; and
2. the client presents a valid ticket.

A RETRY cookie never substitutes for the ticket here: on its single
consumption it only establishes the session and lifts the
amplification cap (Section 3.5). It never authorizes an early dial,
early acceptance of client data, or early server-to-client data.

`earlyAccepted` in the server reply has one global definition, in
every mode and on both transports: it is 1 exactly when the hello
nonce is fresh **and** a valid ticket was presented, and 0 otherwise
(in particular, a valid RETRY cookie alone never sets it, and nonce
freshness alone never sets it). What the flag authorizes depends on
the mode:

| Mode | `earlyAccepted`=1 authorizes |
|------|------------------------------|
| single (TCP) | acting on the early record's target and delivering its DATA |
| udp-stream | early dial and delivery of early DATA datagrams |
| mux (TCP) | nothing; SYN frames arrive inside FS records, so FS proof precedes any dial by construction. Flag is informational |
| udp-mux | acting on SYN frames received before FS proof; there is no early data in mux modes |
| udp-dgram | nothing; no early data exists, flag is informational only |

A valid cookie (UDP only) proves return routability, establishes
the session, and lifts the amplification cap on its single
consumption, but does not set `earlyAccepted` and never authorizes
an early dial, early server-to-client data, or delivery of the
client's early DATA in any mode; the client re-sends its early
DATA under FS keys and dialing waits for FS proof. Only
`earlyAccepted`=1 or FS proof authorizes dialing. When neither condition set holds, the early target and
early data are not acted on; the session is still established, and
the client sends the target and data again under FS keys after the
reply. On UDP, dialing then waits for the client's FS-sealed STATUS
request (Section 9.5); on TCP single mode the client re-sends the
target as the first FS DATA record (Section 6.3). There is no
STATUS-request message on TCP.

Early acceptance on both transports requires a fresh nonce and a
valid ticket (Section 5.3). The no-re-dial bound is exactly this,
and no stronger claim is made: once a hello's nonce has been
recorded by a server, a replay of that hello to the same server
never causes a second early dial and early data is never
re-delivered — within the nonce-cache window (130 seconds from
first sight, same server boot) `earlyAccepted` is 0 and the early
record is not acted on; after the cache entry expires, the ticket
in a captured hello has also expired (120-second validity, shorter
than the cache window), and tickets and cookies do not survive a
server restart (per-boot keys), so a captured hello cannot
early-dial again on that server; it establishes an FS session only,
and the attacker cannot read or inject FS traffic, or trigger the
post-reply dial, without the ephemeral private key. A captured
hello whose first presentation to a server is the replay itself is
not a re-dial and is not excluded: it is indistinguishable from the
original client appearing at a new address (below), and the same
applies across distinct server instances, whose per-boot ticket and
cookie keys in any case reject each other's tickets and cookies. On UDP, answering a hello with RETRY records its nonce
as issued to the presenting IP (Section 3.5), so a captured
hello replayed from another IP cannot combine with a cookie
issued to the replaying IP to dial early; such a presentation
establishes at most an FS session, and `earlyAccepted` stays 0. The
remaining bound is first presentation: if a captured hello reaches
the server from the replaying IP before the original client's
hello does, the issuance binds to the replaying IP, which is
indistinguishable from the original client appearing at a new
address. A same-PSK presenter can likewise consume another client's
early-dial freshness by presenting first; the session still works
after FS proof.

Early acceptance covers DATA only. Early ACK, STATUS, UDPDG, RST,
FIN and MUXCTRL messages are not acted on, and neither are the
piggyback ACK fields or the echo timestamp inside an accepted
early DATA datagram: early-key traffic cannot retire sent data,
move the receive window, or steer RTT sampling. MUXCTRL is sealed under
FS keys only, in both directions, and a sender pauses a FIN until
FS keys are proven instead of sealing it under early keys.

**Early data has no forward secrecy, stated plainly.** Early and
hello keys derive from the PSK and public hello fields only, so
anyone who holds the PSK — at capture time or obtained later — can
decrypt recorded early data and forge early data indistinguishable
from the client's. With per-client PSKs that exposure is limited to
the holder of that one PSK; with a shared PSK, every holder can read
and forge every other holder's early data, including target
addresses. This is the price of 0-RTT and is why early data is
bounded (Section 5.4) and why nothing sensitive beyond the target
and first application bytes should be sent early. FS traffic is not
affected: it additionally requires the ephemeral secret.

The server records a hello nonce in its nonce cache only after the
hello tag, ephemeral, and AEAD validation succeed; a RETRY answer
records the nonce as issued to the presenting IP. The exact cache
retains nonces for 130 seconds and holds at most 262144 entries,
and unconsumed RETRY issuance records are capped at three
quarters of that (196608), reserving the remaining slots for
consumed nonces so a flood of first hellos cannot occupy every
slot and leave the records that stop cookie replay with nowhere
to go. Freshness requires a successful exact recording, and a
full cache is a third state beside fresh and seen: unknown. A
presentation whose unseen nonce cannot be recorded — ticket,
cookie-only, or any TCP hello — is not fresh: no early
acceptance, no early dial, a zero ticket in the reply, and
the session is still established to dial after FS proof. A
valid cookie in that state validates the peer only when
the presentation's consumption was recorded, so the cookie
single-use rule of Section 3.5 drops only a cookie whose
nonce reads consumed, never one whose freshness is merely
unknown, and an unknown presentation the saturated filter
could not record establishes unvalidated on every repeat.
Overflow is not unrecorded, however: it leaves a Bloom-filter
tombstone, partitioned by record kind into three filters —
consumed nonces, issued nonces, and issued nonce+address
bindings — so the kinds keep their different verdicts. A
non-cookie presentation that overflows leaves a consumed
tombstone and reads unknown for that presentation; a later
replay reads seen. A RETRY issuance past the exact cap or the
issuance cap is still answered, and leaves issued and binding
tombstones: its cookie presentation reads unknown even if the
exact cache has room by then (recording the consumption
exactly when it does), never fresh, and a replay from another
address cannot add its own binding beside the first one. A
cookie presentation that hits a consumed tombstone reads seen
and, without a valid ticket, establishes nothing; one that
hits an issuance tombstone without the matching binding
tombstone reads issued to another address, establishes
unvalidated with no early dial, and consumes the nonce for
the first address too where the consumption can be
recorded. Each filter rotates in generations of half the
cache window (65 seconds, three generations), so a tombstone
stands between one and one and a half windows — 130 to
195 seconds, past ticket and cookie validity — and then
expires; no tombstone survives a restart. Adds per generation
are capped at the exact-cache size, bounding saturation:
past the cap a presentation leaves no tombstone and reads
unknown, the verdict a full cache gave without tombstones,
rather than the filter filling toward all bits set and
reading every later nonce as seen. Saturation never
launders a nonce into freshness: a nonce refused as
unknown because the exact cache or a tombstone generation
was saturated does not become fresh when the cache later
drains within the ticket and cookie validity window — a
repeat presentation inside that window still reads not
fresh, with no early acceptance, no early dial, no minted
ticket and no cookie lift earned from the drain alone. The
saturation epoch mark (reference: 130 s from the refused
recording) survives Bloom rotation and a still-full exact
cache alike: a presentation whose tombstone records only
after rotation freed room, or whose exact record lands only
after space freed, still reads unknown-saturated and earns
no cookie lift while the mark stands, since it may be the
nonce whose recording saturation refused. A tombstone is
probabilistic evidence, not an exact record, and a false
positive never grants freshness, early acceptance, or an
early dial; it can only withhold early acceptance or, for a
cookie-only presentation reading consumed, drop establishment,
at a bounded rate — about a tenth of a percent per generation
at the add cap in the reference sizing. A lookup consults
all three generations of a filter, so a filter with every
generation at the cap reads a fresh key as present about
three tenths of a percent of the time, and a verdict
consulting two such filters (consumed or issued) about six
tenths; a verdict requiring both an issued hit and its
address-binding hit multiplies the two filters' rates
instead of adding them. A tombstone is
committed only for a presentation whose response actually
reaches the wire or is otherwise admitted: a RETRY or reply
that fails before any byte is sent does not burn the nonce
through a tombstone that cannot be rolled back. Presenters
racing one staged issuance share the staged record, which
commits when any presenter's RETRY reaches the wire and
drops when every presenter's write has failed; a
presentation that merely observed the staged record
commits nothing, since it earned no early acceptance on
it. What overflow never does
is make a recorded or tombstoned nonce fresh again or
authorize a second early dial. Cache entries and tombstones
are keyed by a hash of the nonce and the matched PSK's
fingerprint only, not the client address — the binding
partition additionally hashes the presenting IP — so the same
nonce under the same PSK is one entry from any address. A
ticket or TCP presentation is fresh only when the nonce was
never seen; a cookie presentation is fresh only when the
nonce was never seen or was recorded solely as a RETRY
issuance to the presenting IP, and either presentation
consumes the record.

### 5.4 Early bounds and retirement

Each direction, early data is bounded to at most 16 KiB of stream
bytes (the 24-byte reliability prefix is not counted) and 64
datagrams (UDP), and by one time window with two bounds, whichever
closes first in that direction: 3 seconds from the hello, and
2 seconds after the reply is sent (server-to-client) or processed
(client-to-server). The 3-second bound is not a sending allowance
that outlives the 2-second bound, nor the reverse: a sender must
not seal or send new early data after the earlier of the two, and
a receiver accepts early DATA only while both bounds are still
open at arrival. The clocks are local and unsynchronized — the
client measures from sending the hello, the server from receiving
it, and each side measures the reply bound from its own sending or
processing of the reply — so early data sealed inside the sender's
window can still arrive after the receiver's window has closed.
Such data is dropped, not delivered late, and is recovered by FS
retransmission (below); the window bounds exposure, it does not
guarantee delivery. The one exception is the TCP single-mode early
record (Section 6.3), which is not retransmitted under FS keys on
the same connection: a late early record closes that connection
and the client recovers by opening a new session. A sender that
reaches a bound pauses until FS keys are proven: data past
the byte or datagram bound waits in backlog for FS
transmission, in sequence order, and is not discarded at
the bound. If
the server receives no FS-sealed message within 5 seconds of the
hello, it terminates the session; this applies on TCP (single and
mux) as well as UDP, and the early record alone does not count as
FS proof.

What a cold client sends early is a sender choice within
those bounds, and both clients make the same one.
Both send the target in the hello itself, and on TCP single
mode both send the early target record with no ticket
presented. On UDP, neither seals early DATA on a cold hello:
application DATA is queued unsealed — in the Go client's
unacked backlog, in the Python client's output buffer — and
transmitted under FS keys once the reply arrives, since a
cookie authorizes neither dialing nor DATA delivery, and exposing the
first bytes under the early keys would buy nothing. Only a
presented ticket unlocks bounded early DATA in either
client — a locally fresh, non-zero ticket latched at hello
time, whose server-side validity the client cannot know, so
a presented ticket the server rejects (address changed,
cache full) still exposes that early DATA to the
drop-and-resend path. Presenting a RETRY cookie does not
unlock early DATA in either client: a cookie never permits an
early dial, early server-to-client data, delivery of the
client's early DATA, or pre-proof SYN dialing in any mode. A standalone ACK is
never early in either client: it is sealed under FS keys
only, sent immediately after the reply as proof, and an
ACK arriving under early keys is dropped and proves
nothing, as is the piggyback prefix of early DATA (below).
The server side is guarded the same way: before FS proof, a
standalone FS-sealed ACK is owed only for accepted early DATA
inside the early window; any other pre-proof trigger waits or
coalesces rather than drawing FS-sealed traffic to an unproven
peer, and a malformed, duplicate, or replayed FS datagram
neither proves FS nor retires the early keys.
Retransmission of an early datagram is byte-identical and
is not new early data, but the window still governs it at
every sender: the frozen Python client re-sends an
unacknowledged early datagram only inside the hello+3 s
bound and re-seals it under FS keys after the reply, the
Go client sends its early datagrams once during the
handshake and re-seals the unacknowledged ones under FS
keys after the reply, and the server retransmits an early
server-to-client datagram byte-identically only while its
early window is still open — before the earlier of hello+3 s
and reply+2 s, while early sending remains permitted for
that session, and only until FS proof retires the early
keys. Past that gate the server does not retransmit under
early keys at all; the packet is re-sealed under FS keys
after proof and recovered by the ordinary retransmission
timer, and a receiver drops any early copy that arrives
after its own window closes.

The server counts an FS-sealed datagram or record as FS proof
only when it is accepted as a message of its type: the AEAD
verifies under the FS keys, the length and payload shape for the
type validate (for example an ACK is exactly 24 bytes, a STATUS
request exactly one zero byte, a DATA/FIN/MUXCTRL payload carries
the 24-byte reliability prefix within the chunk cap, and padding
is within the Section 9.1 bound), the type is legal in that
mode and direction (a CHALLENGE or PATHRESP from the established
peer, or a UDPDG whose payload is not a valid ASSOCIATE
datagram, is not), and, for control datagrams, the counter is
fresh; a duplicate DATA/MUXCTRL sequence likewise proves
nothing. A malformed, wrong-mode, unknown-type, or replayed
FS-sealed datagram is
dropped without proving anything: it does not retire the early
keys, does not validate the peer for the amplification cap
(Section 11), does not refresh session liveness, and does not
stop the 5-second proof deadline; the session still dies at that
deadline if no well-formed FS message arrives. The same holds on
TCP, where the proof record must open under the FS keys and parse
as a record of a type legal in the mode; on a mux trunk it must
additionally be a frame that counts as activity (Section 7.5),
so an empty DATA frame or a frame for an unknown stream is not
proof there. The
reference client sends proof immediately after the reply, per mode,
even when it has no application data: on UDP (all modes) an FS-sealed
ACK datagram; on TCP mux a PING frame inside an FS record; on TCP
single the first FS DATA record (the re-sent target, or empty DATA
when the target was early-accepted). An implementation must send
*some* FS-sealed message within the 5-second deadline or the server
terminates the session; an idle trunk is not exempt.

On the first FS message, early and hello keys are retired:
their retained raw key copies are overwritten, further use
is barred, and messages sealed under them are rejected,
including retransmissions of
early datagrams still in flight; such data is recovered by FS
retransmission instead. A sender must never seal a new datagram
under a retired or zeroized early or hello key: retirement and
the validity check are atomic with sealing, a cookie hello not
yet built when the keys retire is not built or sent, and only a
previously sealed hello datagram may be resent, byte-identical. Unacknowledged early data is re-sent under
FS keys reusing its original sequence numbers; the first new FS data
continues after the highest early sequence number sent. If early
data was not accepted (`earlyAccepted` 0), its sequence numbers are
still the ones re-sent under FS keys, so the receiver sees one
continuous sequence space either way. Sequence numbers delivered
under early keys are recorded in the receiver's delivered set before
the FS transition and are treated as duplicates when re-sent under
FS keys; early delivery and FS delivery share one receiver sequence
state, so no stream byte is delivered to the target twice across the
transition. The piggyback acknowledgement prefix of early DATA is
ignored: it acknowledges nothing, because the peer has sent no FS
data yet.

## 6. TCP record layer

### 6.1 Record format

```
record = len u16 || AEAD(plaintext)
plaintext = type(1) || dlen u16 || data || zero pad
```

`len` is the number of bytes following the length field, including the
16-byte AEAD tag. `dlen` is the length of `data`. Padding bytes are
zero; a receiver rejects a record with non-zero padding.

| Type   | Value | Use |
|--------|-------|-----|
| DATA   | 0x01  | single: stream bytes; mux: one mux frame |
| FIN    | 0x02  | half-close (single mode) |
| RST    | 0x03  | abort (single mode) |
| STATUS | 0x04  | dial result, 1-byte code, server-to-client only (Section 10) |
| UDPDG  | 0x05  | ASSOCIATE datagram (Section 12) |

Maximum `data` length (`dlen`) is 8192 in mux mode and 16384 in single
mode. Padding is at most 512 bytes. The plaintext body
(`3 + dlen + pad`) is therefore at most `3 + 8192 + 512` in mux mode
and `3 + 16384 + 512` in single mode; receivers enforce these caps
before allocating. A record whose `dlen` exceeds the mode maximum is
invalid even if padding allowance would cover the excess.

Records are variable-length. Padding is bucket padding, not
fixed-size cells: record sizes still vary with payload size, blurred
to a bucket step, and bulk records are near-exact-fit. The receiver
rule is only: padding is zero bytes and at most 512 bytes. Sender
bucketing is an implementation choice within those bounds. The reference implementations send full records with no
padding and pad shorter records so the total length reaches a bucket
step: 64-byte steps below 1 KiB, 128-byte steps below 4 KiB, 256-byte
steps at and above 4 KiB, plus a jitter of 0 to step-1 bytes.

Sequence numbers increment per record per direction, starting at 0,
under the FS keys. A decryption failure closes the connection. Empty
DATA records are ignored; they do not by themselves keep a session
alive indefinitely.

### 6.2 Single mode

The first FS DATA record from the client carries the target address,
unless the target was already accepted from the early record
(Section 6.3), in which case that DATA record (empty, or carrying
stream bytes) is the FS proof. STATUS is server-to-client only: a
client-to-server STATUS record is not a legal record type in that
direction, is not FS proof, and closes the connection; in
particular, a STATUS record as the first FS record after early
acceptance releases neither the server's STATUS nor any target
bytes, and an early-dialed connection is closed unused. The
server's first FS record is a STATUS record with
the dial result code; there is no early server-to-client data on TCP,
so no target bytes precede STATUS. Every record the client reads
after the reply, STATUS and DATA alike, must open under the FS
keys: a record sealed under the early keys is a protocol
violation that closes the session, never buffered for delivery
after STATUS. If STATUS reports failure, the
client discards any buffered application bytes and reports the
failure; nothing was relayed. Subsequent DATA records carry stream
bytes in both directions.

FIN is a half-close: the receiver stops reading from the sender and
half-closes its side toward the peer; data in the opposite direction
continues. FIN and STATUS records carry exactly the data defined for
them (FIN empty, STATUS 1 byte); RST data is empty or a single
reason-code byte. Only a record in its well-formed shape
counts as activity for the idle deadline: an empty FIN and
an empty or single-byte RST do, a FIN with payload and an
RST with a longer payload do not, on either end. DATA
records may be empty and are then ignored.
UDPDG records carry a datagram (Section 12). A record with an
undefined type closes the connection. RST aborts the session in both
directions. DATA after a received FIN is never delivered and closes
the session. A clean FIN/FIN termination does not emit RST, and
queued data is flushed before FIN.

For ASSOCIATE over single mode, the target is empty; the server
replies STATUS ok without dialing and then serves UDPDG records
(Section 12).

### 6.3 Early record (single mode)

The client must send exactly one early record immediately after the
hello, sealed under the hello key with sequence number 0, type DATA
(AD type byte 0, Section 5.1), `data` equal to the target address
(empty for ASSOCIATE). The server reads it before any FS record; a
missing, undecryptable, or non-DATA early record closes the
connection, and so does a late one: an early record that arrives
after the Section 5.4 early window has closed (the earlier of
3 seconds from the hello and 2 seconds after the reply) is not
acted on, is not recovered by an FS re-send on the same
connection, and closes the connection without dialing, even if
the 5-second FS proof deadline has not yet passed. Recovery is a
new session. The server dials on it only under the conditions of
Section 5.3. When it does, the dial starts as soon as the early
record is read, concurrently with reading the FS proof record;
STATUS and any target bytes still wait for the proof, and a dialed
connection is closed unused if the proof never arrives. Otherwise
the client sends the target again as the first FS DATA record after
the reply, and the server waits for that record before dialing or
sending STATUS.

### 6.4 Mux mode

Every record is type DATA and carries exactly one mux frame
(Section 7). Record sequence numbers and padding follow Section 6.1
with the mux maximum.

## 7. Mux frames

Mux frames are carried two ways: one frame per TCP record in mux mode
(Section 6.4), or length-prefixed over the reliable byte stream in
udp-mux mode (Section 9.8). Frame format and stream semantics in this
section are identical on both carriers; "trunk" means either carrier.

### 7.1 Frame format

```
frame = sid u32 || type(1) || flags(1) || dlen u16 || data
```

`sid` is the stream id; 0 is reserved for trunk-level frames. `dlen`
is the length of `data`. The arithmetic, once: a frame is at most
8192 bytes total on either carrier (one TCP mux record's data cap,
Section 6.1; the udp-mux length-prefix bound, Section 9.8), so
`dlen` is at most 8192 − 8 = 8184. A frame claiming `dlen` above
8184, or whose carrier length does not equal 8 + `dlen`, is invalid
per the table below.

| Type    | Value | sid    | data |
|---------|-------|--------|------|
| SYN     | 1     | stream | target address, optional initial window u32 trailer |
| DATA    | 2     | stream | stream bytes |
| FIN     | 3     | stream | empty |
| RST     | 4     | stream | empty |
| SYNACK  | 5     | stream | initial window, u32 |
| SYNFAIL | 6     | stream | reason code, 1 byte (Section 10) |
| PING    | 7     | 0      | 8-byte timestamp |
| PONG    | 8     | 0      | echo of PING data |
| WIN     | 9     | stream | credit grant, u32 |
| UDPDG   | 10    | 0      | ASSOCIATE datagram (Section 12) |

`flags` bit 0 is FIN-on-DATA, valid only on DATA frames: the DATA
frame is the last data in that direction, equivalent to DATA
followed by FIN. All other flag bits must be zero, and bit 0 must be
zero on non-DATA frames.

FIN and RST frames carry no data. PING data is 8 bytes; PONG echoes it
at the same length. WIN data length is exactly 4. SYNACK data length
is exactly 4; SYNFAIL data length is exactly 1, and reason codes are
clamped to the defined range (Section 10) before use.

Invalid frames are handled per level. "Reset stream" means the
receiver kills that stream (or pending stream) and sends RST for
its `sid` (rate-limited, Section 7.4); "close trunk" means the
whole trunk/session is torn down. Checks apply in this order:
carrier/frame length first, then flags, then type-and-`sid`
placement, then payload shape; where a row below distinguishes a
known stream from an unknown `sid`, that distinction is part of
the rule, not an implementation detail. The two directions differ
for unknown and direction-forbidden types, deliberately: the
server treats any frame type a client may not send as a trunk
violation, while the client resets only the named stream so one
bad frame cannot kill unrelated streams. Every violation class
is listed for both directions; "ignored" and "dropped" both leave
the trunk up and act on nothing.

| Violation | Server receiving | Client receiving |
|-----------|------------------|------------------|
| frame shorter than 8 bytes, `dlen` not matching the frame length, or frame over the 8192-byte carrier bound | close trunk | close trunk |
| invalid flags, `sid` = 0 | close trunk | close trunk |
| invalid flags, `sid` ≠ 0 | reset stream (RST for an unknown `sid`) | reset stream (RST for an unknown `sid`, rate-limited; over the RST rate the frame is ignored) |
| unknown type, `sid` = 0 | close trunk | close trunk |
| unknown type, `sid` ≠ 0 | close trunk | reset stream |
| SYNACK/SYNFAIL from the client (any `sid`, any payload length) | close trunk | — (the client is the sender) |
| SYN from the server | — (the server is the sender) | `sid` = 0: close trunk; `sid` ≠ 0: reset stream |
| SYN with a malformed target address | RST for that `sid`, no dial, trunk stays up | as SYN from the server, above |
| stream-only type (SYN/DATA/FIN/RST/WIN/SYNACK/SYNFAIL) on `sid` 0 | close trunk, except WIN, which is ignored | close trunk (WIN included) |
| trunk-only type (PING/PONG/UDPDG) on `sid` ≠ 0 | close trunk, except PONG, which is ignored | close trunk (PONG included) |
| DATA payload over the frame data cap (8184) | reset stream; silently dropped if the stream is unknown | close trunk (frame length check, before dispatch) |
| FIN with non-empty payload | reset stream; silently dropped, with no RST, if the stream is unknown | reset stream; RST for an unknown `sid` |
| RST with non-empty payload | stream/pending torn down with no RST reply, payload ignored; unknown `sid` ignored | reset stream (RST reply sent); unknown `sid` ignored |
| WIN payload length ≠ 4 | ignored, any `sid` | `sid` = 0: close trunk; known stream: reset stream; unknown `sid`: ignored |
| SYNFAIL payload length ≠ 1 | close trunk (direction-forbidden type, above) | `sid` = 0 or known stream: close trunk; unknown `sid`: ignored |
| SYNACK payload length ≠ 4 | close trunk (direction-forbidden type, above) | `sid` = 0: close trunk; known stream: reset stream (a malformed duplicate SYNACK included); unknown `sid`: ignored |
| PING payload length ≠ 8 | `sid` = 0: ignored, no PONG sent; `sid` ≠ 0: close trunk | close trunk, any `sid` |
| PONG payload length ≠ 8 | ignored, any `sid` | close trunk, any `sid` |
| UDPDG payload over the frame data cap (8184) | dropped, trunk stays up (`sid` ≠ 0: close trunk, above) | close trunk (frame length check, before dispatch); a within-cap UDPDG whose address-plus-payload exceeds the association payload cap is dropped by the association layer, trunk stays up |
| UDPDG with a malformed address, or an address with no payload after it | dropped, trunk stays up; not meaningful activity and not FS proof | dropped, trunk stays up; not meaningful activity |
| frame type not legal on the MUXCTRL lane for that direction (Section 9.8), or malformed MUXCTRL length prefix | close session, nothing from the datagram dispatched | close session, nothing from the datagram dispatched |

One gate precedes the table on the udp-mux carrier: before
forward-secret proof, and without early acceptance, non-SYN
frames are dropped before dispatch rather than judged by the
rows above, so pre-proof traffic cannot act on streams, earn
credit, or count as activity; a cookie alone does not lift
that gate for SYN dialing either (Section 5.3). For legal
MUXCTRL types, the inner frame's payload shape is then judged
by this table.

Frames for an unknown `sid` that are otherwise well-formed: DATA and
FIN are answered with RST (rate-limited); RST, WIN, SYNACK, and
SYNFAIL for unknown ids are ignored. A frame naming an unknown
stream is not meaningful activity and does not refresh the idle
deadline (Section 7.5). The malformed-payload rows
above state their own unknown-`sid` handling where it differs
(FIN, WIN, SYNACK, and SYNFAIL in particular), and those rows win
over this paragraph.

### 7.2 Stream establishment

Stream ids are owned by the client: only the client allocates them
and only the client sends SYN; the server never initiates a stream
and must not allocate ids. The reference client starts each trunk's
counter at a random odd value and increments by one per allocation,
skipping 0 (after wrap from 2^32−1 the counter resumes at 1) and any
id currently in use on that trunk, then sends SYN with the target
address. Ids are unique per trunk, not globally: the same id on two
trunks names two unrelated streams, and all stream state is scoped
to the trunk. Ids are therefore not reused on a trunk until the
counter wraps the full 32-bit space; there is no shorter quarantine,
and a receiver must not assume an id stays retired after its stream
ends. Collision handling is defined, not negotiated: a SYN naming
an id the server already holds (live or pending) resets that id —
the existing stream is killed and the new SYN is not dialed — so a
client that reuses an id early loses both streams. The UDP session
id (Section 9.1) is a separate namespace: 16 random bytes chosen by
the client per session; a hello whose session id collides with a
different existing session is rejected (Section 9.3). The server
dials the target and replies SYNACK (with its initial receive window)
or SYNFAIL (with a reason code). SYNACK is ordered before any DATA,
FIN, or WIN frame for the same stream; WIN credit for a stream is
held until its SYNACK has been emitted. A SYNACK that cannot be
delivered fails the stream honestly (RST and cleanup) rather than
leaving it pending. Queued control and data frames are bound to the
stream incarnation that produced them and are revalidated at
emission: a frame from a previous incarnation of a reused id is
dropped, never delivered to the new stream. Retained generation
state is bounded (4096 entries per trunk on the reference
server), but a generation is never evicted while its incarnation
is live or pending, while a queued frame carries it, or while a
parked frame holds it — gathered batches, session essential-retry
entries, and send-buffer segments all hold their generation, with
the gathered reference noted under the same lock eviction runs
under as the frame leaves its queue — so
churn through other ids cannot strand a parked RST, SYNFAIL, or
DATA/FIN tail; a SYN that cannot take a generation is answered
SYNFAIL rather than displacing a live or parked entry. An unbound
essential frame that cannot take a generation at that bound
carries an identity token (at most 4096) that the next incarnation
under the id supersedes, so it still goes stale on reuse; the
superseded mark lives on the token itself, so eviction of the
bounded tombstone set cannot resurrect the frame, and
unreferenced tokens are pruned at the bound (marked dead, so a
frame parked outside the writer queues fails closed) before a
new frame is dropped past it and the peer fails by timeout. (A packet already
sealed into the reliable sequence space retransmits as-is; dropping
it would leave a permanent sequence hole.) A duplicate SYN for a live or
pending stream id resets that stream id. A second SYNACK for an
established stream is ignored.

Data sent by the client before SYNACK is parked by the server. The
client's pre-SYNACK sending allowance is the guaranteed minimum
initial window, 64 KiB (Section 7.3): the admitted initial window
is only known from SYNACK and may be that minimum, so a client
must not send more than 64 KiB of DATA for a stream before its
SYNACK arrives, however it is framed, and those bytes count
against the SYNACK window once it arrives. The server parks the
full 64 KiB for a pending stream, subject only to the aggregate
queued-byte caps of Section 7.3 (its inbound queue holds at most
1024 chunks after coalescing, which 64 KiB cannot reach), and at
most 64 streams per trunk may be pending at once. Sending past
the pre-SYNACK allowance, or past the SYNACK window plus granted
WIN credit after it, resets the stream. Parked data is delivered
to the target in order once the stream is established; on SYNFAIL
or RST it is discarded.

At most 256 client-initiated streams per trunk are open at once (the
server never initiates streams). A client may maintain a pool of trunks (default 4,
configurable 1 to 8), creating trunks lazily and pinning each stream
to one trunk for its lifetime; streams never migrate between trunks.

### 7.3 Flow control

Flow control is credit-based from byte zero. The initial window is
at most 1 MiB in each direction: the server's is carried in SYNACK
and the client's is carried in the SYN trailer when it is below
1 MiB. A SYN with no trailer means a 1 MiB client window; the
server clamps an advertised value to the range from the 64 KiB
minimum to 1 MiB and seeds its sending credit with the result, so
a client can promise less than the fixed window but never more.
Under aggregate pressure the reference
server admits a smaller initial window (minimum 64 KiB, or SYNFAIL
when even that does not fit its outstanding-window budget), so a
client must use the SYNACK value, clamped to the 32 MiB credit cap,
rather than assuming 1 MiB. Before SYNACK the client's credit for
the stream is the 64 KiB minimum initial window and no more
(Section 7.2). A sender must not send more DATA bytes than its
current credit for the stream; partial sends are permitted. Data
parked before SYNACK counts against the initial window: when
SYNACK arrives, the client's remaining credit is the SYNACK value
minus the bytes already sent before it, plus any WIN credit
granted since.

The receiver grants credit with WIN frames for the exact number of
bytes consumed, batched (reference: client at 16 KiB consumed, 8 KiB
when the queue empties, or after 2 ms; server at 64 KiB consumed or
after 5 ms; batching granularity is implementation-defined and must
not delay grants past queue-empty). Consumption is counted when bytes leave the receiver's inbound
queue toward the target (server side) or are delivered to the
application (client side), not when they arrive. The inbound queue
cap is the current window plus 16 KiB of slack, so a sender that
obeys credit is never reset for inbound queue overflow; the
queued-bytes caps (below) can still reset a stream under
aggregate pressure from many streams. The target window autotunes
upward from the initial window, at most doubling per growth step,
when the receiver has drained at least half the current
target window since the last growth and (server side) global queued
bytes are below half the global cap. The reference client ceiling is
16 MiB; the reference server additionally reserves growth against
outstanding-window budgets (16 MiB inbound / 2 MiB outbound per trunk,
16 MiB / 8 MiB per per-address key (Section 13), 48 MiB / 16 MiB global), so a server
window can stop well below 16 MiB when many streams share a trunk, an
address, or the server. Initial windows are the minimum of the 1 MiB
initial window and fair shares of those budgets across trunk, address,
and global demand (divisor floors 16 / 16 / 48 inbound, 8 / 32 / 64
outbound), and autotune growth is capped at the current fair share, so
a stream that starts first cannot take the whole budget while others
are pending. Initial top-ups, autotune growth, and outbound regrowth
may not consume a future-minimum headroom (reference: 32 minimum
stream slots at address/global scope, and at trunk scope while that
many stream slots remain), so early streams at their fair share
cannot make a later stream's 64 KiB minimum fail. Inbound and
outbound admission are independent dimensions: filling one never
vetoes the other's minimum. A large autotuned
window whose sender uses only a small slice of it decays
toward its target immediately by its unused part, so even a
trickle sender's charged window shrinks to its fair share
and frees its reservation within an assessment instead of
at the consumption rate, and idle windows decay without
waiting for admission pressure. Withholding is a smooth
share of earned credit by measured rate (reference: the whole
grant at trickle rates, half at bulk rates, smooth between
8 KiB/s and 64 KiB/s, carried fractionally across grants so
tiny frames cannot evade it): a bulk sender, whose rate a
long path caps near the starting socket buffer per RTT so it
reads as a trickle against its autotuned window, keeps at
least half its credit flowing and is not stalled at the
capped rate while the reservation shrinks, and no fixed
threshold makes a sender just under it decay twice as fast
as one just over it. Each assessment measures only bytes
received since the previous assessment, on every branch, so
bulk bytes assessed once cannot be re-read as a fresh rate
after the sender drops to a trickle. Decay is assessed against
a persistent
target — the lower of half the window and the fair/headroom cap
for a trickle, the fair/headroom cap for an active stream over
it — with a newly assessed target floored at about two seconds
of the measured received rate and at least four BDPs at the
trunk's proven propagation delay (and at the minimum initial
window), so an active stream keeps a window far above its BDP;
the rate floor shapes a newly set target only and never raises a
target already standing. Autotune growth is likewise capped at
the fair share and at about four BDPs of the measured rate, and
decay does not withhold from a stream whose sender has finished.
Decay persists until the window reaches its target regardless of
sender activity, the target only moves down while decay runs, and
the reservation only shrinks while it runs; renewed activity does
not disarm it or regrow the window past the target, and regrowth
after decay completes needs fresh sustained demand rather than
activity accumulated while shrinking. Decay and reclaim
shrink the window by its unused part, never below
queued bytes, while an acceptance ceiling of queued bytes
plus credit already granted and unused keeps accepting data
sent against that credit. The budget charges the larger of
the window and the promised window (credit already granted
less withholding and decay-clock retirement), and the
charge returns only as the promise retires: withholding
earned-but-ungranted credit and a decay clock (reference:
the excess over its target halves every ten seconds,
applied on grants and on reclaim sweeps, anchored when an
idle stream went quiet, never below queued bytes or the
window) lower both the ceiling and the promised window
toward the window, so a trickle or idle sender's unused
credit expires in tens of seconds instead of standing at
its granted size until consumption withholds it, and its
budget share is re-spent only once the promise it backed
has retired. Growth claims only the excess over the
standing promise. Data parked against a promised window
is bounded by that promise and the promised sum stays
inside the queue cap, so streams bursting credit they
were granted park instead of resetting each other; credit
granted before a promise retired on the decay clock is
expired credit, as with any unused-credit expiry.
Idle reclaim (reference:
after 10 s quiet) shrinks the window immediately toward the
minimum/queued floor — the reservation follows the
promised window down as it retires — but records the fair share, not the
minimum, as the decay target that persists through renewed
activity, so a stream that wakes is withheld toward its fair
share rather than punished down to the minimum in usable
credit; the decay target, the reservation, and the sender's
promised credit are three different quantities and are not
conflated. The first grant
after an idle interval starts no new decay assessment on the
stale counters from before the gap — the assessment window
restarts — while a decay already running keeps withholding,
and idle reclaim bounds the reservation while the stream sits
quiet. Fair-share excess is current demand rather than stale
rate evidence: a window above its fair share records that
share as a stale decay target on resume, withholding at most
half until sustained rate judges it, so bursting under a
second and idling past the gap cannot evade decay forever.
The client applies the same resume rule. This admission
accounting is server-side. The client's receive window is
admitted against the same kind of budget on its trunk queue
cap (the cap less a headroom reserve): a new stream's initial
window is at most 1 MiB and at most the fair share at the live
count, reduced further so the promised sum of live windows
plus the 64 KiB minimum for every free stream slot stays
inside the budget, and floored at that minimum so admission
stays open to the stream cap. A fair share from the current
count alone would let early streams promise 1 MiB each until
the promised sum passed the budget. The initial window below
1 MiB is advertised in the SYN trailer above; growth and
decay then move the window toward the fair share. Its grants
follow the same decay and fair-share discipline against its
trunk queue cap: growth is capped at a fair share of that cap (the cap
less a headroom reserve, divided by the live stream count
with a floor of four, so the sum of fair windows stays
inside the cap) and claimed against the same promised
budget as admission, leaving the 64 KiB minimum for every
free stream slot, with admission and growth claims
serialized so the bound holds however they race. That
reserve must not pin an active stream at the minimum
while incumbents hold windows they are not using, so
growth may spend the reserve down to half the fair
share, but only within the headroom the queue cap
leaves after the minimum for every free slot: spending
it against the budget alone lets the promised sum plus
those future minimums pass the cap, and the admissions
that follow then promise past it. Admission also runs
a rate-limited idle sweep (reference: after 10 s quiet
in both directions) that shrinks an idle window
immediately by its unused part toward the minimum and
records the fair share as a stale decay target, with
the same acceptance ceiling and promised-window charge
as the server, so the idle share returns as its promise
retires instead of holding incumbency until a grant it
never makes, and is never re-spent while the old promise
still parks. A
growth anchor from before an idle or trickle stretch
re-anchors on the first grant after bulk resumes instead
of diluting the measured rate over the stretch. A window
above its fair share, or one whose sender uses only a
small slice of it, decays toward
the lower of half the window and the fair share immediately
by its unused part, withholding earned-but-ungranted credit
at the same smooth rate share and running the same ceiling
clock as the server to lower the acceptance ceiling toward
it, with the same rate/BDP floor and monotonic target. The
propagation delay in that floor and in the growth cap does
not evaporate under bulk: PINGs go out only on an idle
trunk, so the client's PING minimum expires two minutes
into a transfer, and the cap takes the freshest direction's
tuner baseline maintained under bulk first, a fresh PING
minimum where no
tuner baseline exists, and past that the retained PING
minimum decayed with age (reference: its effective value
growing a tenth per minute unconfirmed, to at most
fourfold), so the cap loosens as the route evidence ages
instead of vanishing at a cliff. Without
it, four streams at a fixed quarter share promised exactly
the whole trunk queue cap and the next in-credit DATA frame
past a full queue reset its stream.
Under admission pressure the server reclaims the unused
part of charged windows and outbound queue space above queued
bytes, from the requesting trunk and same-address trunks only
(bounded, rotating, rate-limited scans; other tenants are never
stripped for one address's failed SYN); the acceptance
ceiling then decays toward the charged window as above, and
outbound caps regrow with activity. SYNFAIL emission is rate-bounded per trunk (reference:
100/s); excess failed SYNs fail by client timeout. Address migration moves reservations, queued-byte charges,
and demand atomically under the admission lock, or not at all when the
destination address is over budget. Growth is granted as
extra WIN credit on top of exact-consumed grants. Autotune is a
receiver-local choice within those bounds — a sender must simply
honor whatever credit it is granted and must not assume growth.
Total credit outstanding for a stream is clamped to 32 MiB at both
ends; grants that would exceed the clamp are truncated, not an
error. Credit grants for unknown
stream ids are ignored, and a reused stream id inherits no credit,
timers, or queue state from its previous incarnation.

Per-stream queued data is capped (256 KiB outbound per stream at the
writer; inbound at the window plus 16 KiB slack). Queues are capped
by chunk count as well as bytes. Overflow resets the offending stream,
not the trunk. The reference server caps queued data at 18 MiB per
trunk, 24 MiB per per-address key (Section 13) across trunks, and 64 MiB globally,
partitioned by direction and reserved at stream admission;
a stream that would exceed a cap is reset. The reference client caps
its trunk queue at 64 MiB.

Writer batches are rate-sized in the reference implementations.
On a TCP trunk both the reference server and the reference client
size the batch at a quarter of the proven write-buffer level,
floored at 16 KiB and capped at 64 KiB. On udp-mux both size the
batch to about 50 ms of the estimated rate, peak-held with a
one-second decay, clamped to [2 KiB, 64 KiB]; while no estimate
stands both use the 2 KiB floor (a zero estimate is a probe rate,
not an unknown one; the client uses about 50 ms of the aged
post-idle estimate when one stands). Overshoot is bounded —
at most half a batch plus one maximum frame — so a guaranteed
bulk frame always makes progress. Control and WIN frames have
bounded shares of each batch (at most half and a quarter
respectively in the reference server) so that stream data cannot
be starved indefinitely. Pending WIN credit rotates across stream
ids in both reference writers: pending sids are served in sorted
order rotated past the last sid served, and when a gather's WIN
share cuts off part of the pending set, rotation resumes at the
first share-cut sid rather than past the last one served, so a
cut-off sid is not rotated to the back by every gather. An aged
oversize UDPDG frame — one that already waited a gather beside
backlogged bulk because it could not fit the control share — may
take one turn past that share per gather, only while the batch is
at most half full; the turn does not consume the WIN reserve, and
the first pending WIN frame still rides the same batch past the
batch cap, so a sustained datagram supply cannot starve credit
return one aged frame per gather. Stream data is scheduled by
deficit round-robin (4 KiB quantum) with bounded priority for new
streams and for established streams whose whole queue is at
most one quantum (reference: at most half a batch while bulk
waits, rotating through the small set, in both writers), so
interactive traffic does not wait one oversize bulk frame per
rate-sized batch behind every bulk stream on a slow link while
bulk still progresses. Every backlogged stream accrues an
equal share of the batch's data budget on every gather,
served or not, capped at about one quantum past a share:
a stream a gather's control, WIN or priority shares leave
unserved keeps its accrued deficit into the next gather
rather than restarting behind the streams that were
served, no stream banks credit gather after gather to
dump full batches ahead of bulk at several times its fair
share. The fairness figure is a long-horizon bound, not a
per-gather or short-window one: for streams continuously
backlogged with comparable demand, over a horizon long enough
that one quantum and one batch are small against each
stream's accrued share (many gathers, not a handful),
cumulative DRR service holds each such stream within about a
fifth (reference: ±20%) of its fair share of the data budget.
No such bound holds over a single gather or a short run:
control, WIN, and priority shares, frame-size quantization,
streams joining, leaving, or going idle, and the priority
lane can each move a stream well past a fifth of fair share
over short horizons. The accrued deficit, not the ±20%
figure, guarantees bulk progress across gathers even when one
gather's priority share leaves it unserved. Accrual rounds repeat within a gather while
the batch still has room a backlogged frame or a
room-sized slice of one can fill, large bulk queues
accruing in the rounds too, later
rounds accruing a share of the room left, so a share
below one frame beside many streams delays a frame by
rounds, not by gathers, and the batch fills instead of
truncating to a guaranteed frame. In the reference
server writer a DATA head too large for the batch room
left slices to that room at its credit standing (slice
floor 128 payload bytes), so a maximum frame on a
rate-sized batch fills the batch instead of moving
only a guarantee slice per gather. Frame charges are
carrier-aware at both reference ends: TCP charges worst-case
sealed-record padding, UDP charges the length-prefixed frame
scaled by the datagram wire ratio, matching carrier
coalescing. The fair-share window denominator counts active
and pending demand, not idle incumbents. Grant assessment
judges demand as it stands when the grant is assessed:
streams actively sending or pending admission count toward
the fair share a window is decayed or grown toward, while
idle incumbents neither dilute an active stream's share nor
earn growth, and a stream that resumes is judged on its
sustained resumed rate rather than on demand recorded
before its idle gap. Priority-lane service
is charged to the stream's accrued credit. In the reference
server writer, priority-lane DATA slices to the credit
standing and to a per-stream share of twice the batch's
fair share (reference: 2 × batchCap / backlogged streams,
floored at 16 bytes) counted across the lane and DRR
service together while bulk waits, the remainder requeueing
at the head; a non-large stream's DRR service slices to
the same share, queued-large streams are exempt from the
share cap in DRR service, a SYNACK head is exempt from the
credit slice so setup is never queued behind debt (beside
bulk it serves only through the lane), and with no bulk
waiting the lane is work-conserving. The bulk guarantee
slice is one fair share of the batch among the bulk
queues it rotates over (reference: batchCap over the
large bulk queues, or over all bulk queues when none is
large, floored at 64 bytes, capped at 1 KiB and at a
quarter of the batch beside a large bulk queue), and the
priority and DRR shares leave that slice's room open
while a large bulk queue waits: counting every
backlogged stream in the slice denominator let fresh
streams churning through the lane shrink it to its floor
while filling the batch, collapsing bulk share for as
long as the churn lasted. Debt from a guarantee
frame stands, guarantee frames included, and is repaid by
accrual while the guarantee rotates, instead of being
forgiven when priority shares filled the batch. The Python
client has no mux writer and
none of these batch numbers apply to it.
TCP trunk socket buffers start at 16 KiB requested in each
direction and adapt per direction over 200 ms windows. On
Linux the advertised receive window clamp (TCP_WINDOW_CLAMP)
starts at the floor usable window (reference: 20,480 bytes)
and tracks the read level at five quarters of the request, to
about 1.25 MiB at the ceiling level, on growth and shrink
alike, and a clamp failure fails the read resize: setting
SO_RCVBUF locks out receive autotuning, so the buffer alone
leaves the advertised window at its initial value and caps a
long path near the floor window per RTT however far the
buffer grows. Platforms without the option resize the buffer
alone. The first window after a start or after an idle gap
over two seconds in
that direction is a warmup window, scaled to the known RTT and
capped at one second, and changes nothing: write completions in
it measure the kernel queue filling from empty, not the link, so
a slow path whose queue accepts a full buffer at once would
otherwise read several times its real rate. Only the next
window, clocked by ACKs or by arrivals, proves a rate growth may
follow. Where the platform reports cumulative wire counters, the
measured rate is bounded by acknowledged bytes (write) or
received bytes (read) since an anchor, on every window: an
anchor younger than one RTT bounds by its delta over a full RTT
and is not rebased until it spans an RTT, so windows closing
inside a long RTT are never unbounded and kernel fill a growth
just opened cannot prove the next growth. The young-anchor
bound gates growth only and shrink waits for a mature anchor
at any RTT: windows close on a young anchor before one closes
mature on a long path, and the bound understates a steady
rate by the anchor age over the RTT, so counting those
windows as low would shrink a proven level on arithmetic
rather than on the path. A counter estimate
that dips when a burst queues neither bounds the window nor
rebases the anchor. The proven rate sizes both the write
level and the read level so the usable window holds about
the bandwidth-delay product plus a queue allowance over
the usable-window ratio
(reference: five quarters, 1.25, where the kernel doubles
the request and the advertised window is clamped to five
quarters of the read level, one where it does not). The
reference endpoints size differently: the server keeps
rate × (minimum RTT + 50 ms) rounded up to the next level,
while the client sizes at rate × (minimum RTT + 35 ms) to
the nearest level, never under the floor by sizing alone,
since rounding up through the finer steps stood far more
queue than the allowance meant to hold. Nearest sizing is
the client's settled want only where it does not undershoot
the window the rate clocks: where the raw want sits under
the level (or the sample stands at the baseline at a level
of at least 512 KiB) and the shape is a sample minimum
confirming the baseline, excess past 50 ms plus the
confirmation band, a full window (product past 75%) with
excess past the band and past half the baseline, or a full
window inside the band whose raw want reaches 85% of the
level — and no queue verdict with its cap standing over
unconfirmed excess — the client rounds up at the wider
50 ms allowance instead, so the level a rate admits sizes
a want at or above itself; a raw want reaching the level
under excess past 50 ms plus the band likewise rounds up
unless a queue verdict stands over that excess. Shrink has
the matching hysteresis on the client: inside the
confirmation band, a level past the floor whose raw 50 ms
want fits inside it (past the next level down, at most the
level) stands instead of shrinking to the nearest level
and probing back at an unchanged rate. A write
level sized by the effective-to-requested factor instead
admits a rate whose next want quantizes a level down, and
the coupled pair oscillates or collapses toward the floor.
Sizing the read request by the effective buffer instead makes
the window cap the measured rate below the rate that sized it,
so the level collapses in closed loop. Sizing is clamped to
[16 KiB, 1 MiB] requested at both ends (the client's
proven-slow drain below steps under the floor to 6 KiB;
sizing alone never does); both reference endpoints
apply the BDP term where a minimum RTT is available — platform
TCP info at either end, and at the client its trunk PING/PONG
samples where the platform reports none — and fall back to a
250 ms-of-rate term where it does not, so a long-RTT path is not
self-capped by rate-only sizing at either end. Jump and probe
growth past the BDP want requires saturation evidence, the
measured BDP nearing the usable window (reference marks: past
92% of the usable window is strong saturation; past 75% on
three consecutive mature windows is weak saturation; past
about 34% is the deep tier for a rate depressed further
under the window cap, judged by the raw unquantized want so
a want quantizing back to the level it just reached does
not pin there, with persistence scaled by the depression
(reference: ten mature windows past 60% with the want under
the level or at the floor, thirty in the quantization trap
at a level a deep probe reached or between 55% and 60%,
forty down to 48%, far longer at a settled level no deep
probe reached, and minutes of mature windows between about
34% and 48%, where a depressed cap is indistinguishable in
one window from a genuinely slow path at the same rate),
and its probe steps one finer level rather than
doubling, including just under the 100 ms probe floor where
only the deep tier may probe): when the measured rate
also clocks the current level more than four times per second
the level may jump fourfold (the path is buffer-limited, not
link-limited), and on a path of at least about 100 ms minimum RTT
a saturation probe may raise the want at most one doubling past
the standing level, however far the BDP want already reaches;
jump and probe combined grow the level at most fourfold in any
one window, however the rules stack, and the next window
re-proves the rate at the new level before it grows again. A
shrink suppresses jump and probe for a cooldown (reference:
30 s, or, when the shrink returns a probe the next
windows did not prove, ten minutes on the client and five
minutes on the server), keyed to the level shrunk from as well
as about the shrink rate, so demand oscillating past the rate
bypass does not re-probe on every swing and a constant
demand-limited rate does not cycle the level; only the
deadline clears it — baseline expiry and an idle gap do
not — BDP-want growth is not suppressed, and a resumed rate
at twice the suppression rate bypasses it. An idle gap resets that
direction's measurement rather than diluting it, while low
windows, suppression, and a queue verdict counted before it
stand after it, so bursts spaced past the restart cannot
ratchet the level by discarding shrink evidence at every
pause; a short gap keeps the level,
while a long one decays it by halving per 30 seconds of idle,
buffer, window clamp, and writer batch together, so the first
resumed burst does not queue behind a level proven before the
gap. Shrink otherwise requires four consecutive proven low
windows after traffic resumes (reference: two for a probe the
next windows do not prove) and shrinks to the want, at most
halving per shrink; a level proven within the last few
seconds requires far longer (reference: thirty low windows
while the proof is under six seconds old), so bulk
alternating with a trickle on a two-second square wave does
not shrink and regrow the level every cycle, while a durable
demand drop still shrinks once the proof is stale. A level proven by its raw want, by a rate
well past the probe's, or by the quantized want standing at
the level with an allowance sample persisting (reference:
eight mature windows) clears a pending probe return, so a
later shrink is ordinary and no pending return stands forever
against the want. A raw want barely past the level
(reference: under 110% of it) does not grow into standing
excess, where rate jitter crossing a quantization boundary
would open queue the route probe then drains in a cycle,
unless the standing window itself caps the rate inside the
queue allowance (reference: BDP past three quarters of the
usable window, sample within the allowance) or saturation
persistence proves it: a route lengthened by less than the
allowance leaves the raw want barely past the level at every
level, and capping growth there would pin the path under its
link rate with no probe able to fire. A resize is
verified by reading the effective buffer back
(SO_SNDBUF/SO_RCVBUF): a kernel clamp on growth is recorded as
a ceiling and the tuner believes the honored level, not the
requested one; a shrink readback records no ceiling, and a
recorded ceiling expires (reference: one minute) and is
re-probed instead of capping growth for the life of the trunk.
The read buffer and its window clamp move as one resize:
growth sets the buffer first and shrink sets the clamp first,
so the advertised window never exceeds the buffer behind it,
and a failure partway rolls the part that moved back to the
standing pair instead of claiming the level. A failed resize
retries after a doubling backoff (reference: one second to a
30-second ceiling) rather than on every window, and the
standing level is applied once on the first window close, so a
failed initial buffer or clamp setup is retried instead of
standing for the life of the trunk while the want equals the
floor.
Platform
semantics differ and are not interchangeable: Linux doubles the
request into the effective buffer and TCP_INFO reports a
lifetime-minimum RTT, a smoothed RTT, and exact
acknowledged/received counters; Windows honors the request as
the effective size and SIO_TCP_INFO version 1 reports a lifetime
minimum, a recent RTT, and byte counters from which the
acknowledged count is estimated; macOS honors the request and
TCP_CONNECTION_INFO reports current and smoothed RTT with an
estimated acknowledged count; a platform reporting no wire
byte counters at all cannot prove growth, so its level stays
at the floor rather than counting kernel fill as capacity. A
dipping estimate keeps its wire anchor while the dip is
younger than the baseline RTT and rebases it once the dip
outlasts that RTT, so a standing queue cannot freeze the
level on an anchor the estimate no longer reaches.
A lifetime-minimum baseline is
confirmed only by recent samples and expires to the current
recent sample after 30 seconds unconfirmed, on a mature
window outside the ambiguous band below — never on a warmup
window, never near a full window (the near-full band,
reference: the product below past 60% and at most 190% of
the usable window — a distinct, wider band than the
ambiguous-full band below) where the
queue sample never confirms it, and never to a stale minimum
from an earlier transient: a window-full recent sample
carries queueing delay the buffer itself holds, and expiring
on it would ratchet the baseline up to the queued RTT, the
larger baseline sizing a larger queue in turn. Every judgment
in this paragraph reads the wire-bounded rate, never the raw
application rate, and only mature wire proof (a counter span
of an RTT, or the first anchoring reading under the
persistence rules) advances it: application jitter alone
otherwise flickers a full window in and out of the band.
That ambiguous-full band is a window standing full by the
recent sample (the wire-bounded rate times the sample near
the usable window, reference: past 80% and at most 115% of
it). It is narrower than, and must not be conflated with,
the near-full band above (past 60% and at most 190%), which
gates ordinary expiry and baseline confirmation, and with
the ambiguous-excess judgment used for route probing (past
80% and at most 190%): a slow
link whose floor window exceeds its BDP stands in queue the
window itself holds, and its sample is indistinguishable in
one window from a lengthened route capped by the same
window, so expiry and shrink both wait there for a route
probe, and jump and saturation growth wait on any standing
excess near a full window, so the probes never stack on the
same evidence. An excess inside the confirmation band at a
saturated want (reference: raw want at least 90% of the
level) is ambiguous too, since on a long baseline the band
is wider than the queue allowance and a shortened route's
standing queue sits inside it; a demand-limited want there
does not probe. There is no dead band between the two
judgments: an excess reaching roughly the confirmation
band plus 25 ms arms route judgment on the same
persistence as a larger excess, and the exemptions that
let sizing growth past a standing gate overlap that
arming instead of leaving a gap between them, so a route
lengthened by an amount the allowance and the band would
each excuse on their own is still separated from queue
by a step instead of standing unlearned at either
threshold. While a saturation probe return is pending
and the want sits under the level, the return shrink is
exempt from the excess hold and resolves the excursion;
where the want reaches the level no shrink can return it,
and a far longer ambiguous excess (reference: about three
seconds of mature windows, eight to fifteen) preempts the
pending return with the drain step instead of deadlocking
against it, unless the sample inside the confirmation band
at the want proves the level is the sizing want standing in
its allowance and clears the return. The probe steps the
level one finer level — up where the want reaches three
quarters of the level but not the level itself, or where a
standing queue verdict was invalidated below, down where
the want already reaches the level, does not reach three
quarters of it, or the ceiling leaves no room up — and reads the
response over about two route RTTs of mature windows,
judging the verdict windows' average sample and rate so one
jittered window does not decide it: queue delay moves with
the window by about the usable change over the rate (a move
past three quarters of it is queue proof even if the rate
jittered), route delay stands still while the rate moves
past jitter or demand is met, and a sample drifting in the
queue direction inside the flat tolerance waits to settle
instead of expiring the baseline to the lagging value. Rate
movement alone is not a route verdict — the sample must also
stand still within jitter, since other traffic draining
across the step moves the rate and collapses the sample
together — and upward expiry needs a step whose expected
queue movement is sensitive to the excess it judges
(reference: at least 20 ms, and the excess at most four
times the expected movement), since a small step beside a
large queue other traffic holds stands still under either;
an insensitive flat step gates as a queue verdict instead. A
flat sample inside the queue allowance past the baseline
does not expire it up, and excess magnitude alone does not
refuse expiry past the allowance where the step separates
route from queue. A down step whose sample falls with
the window at a held rate drains further (reference: to
about three quarters of the level per step) only while queue
stands past the sizing allowance beyond the raw want, or
the sample sits under the baseline: a sample inside the
allowance at the want is the want standing as sized, and
draining it further would overshoot a clean path to a level
the window caps, from which regrowth repeats the probe
cycle, while a route shortened under its standing queue is
indistinguishable from that queue while the window stands
full, and only the periodic drain step learns it; the drain
step likewise stops at the raw sizing want unless the
baseline is proven stale-high. A drained sample far under
the baseline
(reference: past the confirmation band and 100 ms) that
cannot drain further expires the baseline down to it. A route verdict expires the baseline, down as
well as up, and recovery is BDP-want growth, gated at the
sizing want and its allowance sample so the allowance
excess does not re-arm the probe in a cycle. A queue verdict
gates expiry and re-probing near the level and sample it was
reached at, with its rate and the queue part of its sample
scaled to the standing level, for a cooldown (reference:
five minutes, or two minutes where regrowth to the sizing
want would stand in excess past the allowance and its
quantization, reference predicted excess past 75 ms, with
probe suppression to ten minutes). Explained is keyed to
level and sample, with no upper rate bound and no lower
sample bound, so regrowth to the want raising the rate past
the verdict rate does not dissolve the verdict and re-arm
the probe against the level it just judged, and a sample
falling under the verdict sample is a queue easing; while it
explains the window the want does not regrow past the level
it landed on, except where the window itself caps the rate
there, where the cap never holds the want under the sizing
want, so sizing by a stale-high baseline does not regrow the
queue the verdict drained or escape the gate's keying; a
level at or under the sizing want is explained at any gate
level. Jump and saturation growth do not excursion past the
sizing want while a verdict stands. Neither suspect
persistence nor the ordinary expiry clock expires the
baseline through a standing gate at its level. A mature rate
under the scaled verdict rate (reference: under 90%) with
excess standing is new evidence the verdict does not
explain — a young wire anchor understating a steady rate is
not — and a severe collapse (reference: under 60%), or a
sample far past any route the baseline could expire to
(reference: past the baseline plus 700 ms), persists about
six seconds of mature windows first, so other traffic
swinging across the bottleneck does not re-probe on every
swing; inside the gate's level keying only that invalid
evidence re-arms the probe. The shrink holds however far
under the level the stale want sits, the probe re-arms up,
and a route that lengthened behind the gate is learned
within seconds instead of collapsing the level for the
gate's span. A verdict whose queue was never separated from
a shortened route schedules one drain step at its expiry
when the window still stands full at about the verdict rate
with excess past the allowance, instead of regrowing into
the queue and re-probing the same step; a sample inside the
allowance is the want standing as sized and does not drain.
A queue verdict reached at the floor level gates there on
the same terms on the server: a slow link whose floor
window holds its queue cannot drain below the floor to
prove the verdict, so the gate stands at the floor instead
of dissolving for want of a lower level, and expiry and
re-probing wait behind it until its deadline or invalid
evidence. The client carries finer levels under the floor
(reference: 6, 8, 10, 12, and 14 KiB) for one proven-slow
drain: a queue verdict with its cap standing at a level at
or under the floor and past 6 KiB for at least ten seconds,
excess past 120 ms but under 700 ms, raw want under 75% of
the level, full-window product at most 1.10, rate at least
90% of the scaled verdict rate, sample inside the verdict's
explained bound, no proven share step standing, and no
sample swing standing steps in one move to the level the
rate sizes at a 100 ms allowance, at most one finer level
down and never under 6 KiB, repeating while the excess
stands and rekeying the verdict there if the sample falls
with the window; sizing alone never goes under the floor,
so a path that speeds up regrows through the ordinary want
and saturation probe, and a demand-limited fixed point
whose sample stands in its allowance never drains. A
verdict whose sample was still moving monotonically
across a large range when it fell due is inconclusive —
the probe armed mid-transition and separated nothing —
so it steps again from the settled sample instead of
gating on its own collapsed rate and travelling sample,
bounded so a swinging sample cannot ratchet the level;
a verdict reached only by waiting out its span likewise
keys invalid evidence to the pre-step rate and sample
and gates shorter the larger the excess it leaves
standing. The verdict floor gates at the smaller of the
verdict level and the verdict's sizing want or pre-step
level where the rate held across the step, so a judged
excursion is not floored back up to its own standing
queue at full rate, and regrows to the verdict level
where the shrink dropped the rate in step with the
level. Under a stable window-capped excess a queue
verdict already judged, a slow share probe steps one
level up: a sustained rate rise proves other traffic
holds the rest of the queue and rekeys the verdict at
the larger level, while no rise suppresses the next
share probe for minutes, and a drain verdict's chain is
never masked by a share step. The share bounds differ by
endpoint. On the client, stable excess at any depth
qualifies above the floor up to 64 KiB: excess past 75 ms,
the sample within 75 ms of its recent minimum, no sample
minimum confirming the baseline, the raw want under 85% of
the level but past a depth-scaled floor of it (reference:
0.55, 0.35 past 250 ms of excess, 0.17 past 500 ms), a
full-window product past 0.80 and at most 1.15, or 1.25
past 250 ms of excess, rate at least 90% of the scaled
verdict rate and at least half the verdict rate, the sample
inside the verdict's explained bound, and no
swing standing; cadence is 20 s, 8 s past 250 ms, 5 s past
500 ms, a step that already bought rate re-earning in 8 s
or 4 s in deep excess, and a drain verdict's chain waits
90 s, 8 s, or 5 s by the same depths before share may step.
On the server the ordinary share bounds stand (excess past
50 ms and at most 250 ms, raw want under 85% and past 60%
of the level, product past 0.80 and at most 1.15, rate at
least 90% of the scaled verdict rate, level above the
floor, 20 s cadence, 90 s after a drain verdict), and a
deep tier relaxes them for a collapse past those bounds:
excess to 2500 ms, raw want past 15% of the level, product
to 1.35, rate at least 70% of the scaled verdict rate, and
the floor level allowed, entered when excess passes 250 ms
or the raw want falls to 45% of the level, with a verdict
standing at least 60 s where no cap verdict stands, the
90 s drain-verdict wait standing in the deep tier too; a deep
step that bought rate (the share verdict's sustained rise)
chains the next on a 5 s cadence, at most three deep steps
per episode, the count resetting after ten minutes or when
the excess clears. A client probe step that bought rate is
likewise held instead of returned: at least 2% past the
rate it was tried at for three mature windows with the
want under the level — or a step past five quarters of its
level holding at least 98% of that rate with the raw want
past 62% of the level — records the level as a sizing floor
at the bought rate while that rate stands (the want floored
there while the rate holds at least 90% of it), releasing
on a mature rate under 75% of the bought rate, under 97%
with excess past 50 ms plus the confirmation band, or a
sample past 300 ms of excess plus the band; a step that
buys nothing returns and suppresses as above. At the floor, probe
suppression holds the route probe while the judged rate
stands, so a slow link dwells at the floor instead of
cycling one level up into its own queue; a collapsed
rate is new evidence and arms as before. The mirror
case is audited the other way: when the lifetime
minimum stands far below the baseline, a shortening the
standing queue may be hiding is not left to the verdict's
expiry alone — a drain step audits it, so a route that
shortened under its queue is learned rather than gated at
the stale-high baseline. That divergence shape — baseline
far above the lifetime minimum, sample standing at or past
the baseline at a full window, sizing want under the level —
drains in bounded steps on a short clock while it stands,
bypassing spacing an earlier verdict on the long route set,
because the sample cannot fall under the baseline while the
window stands and no standing evidence separates the sealed
queue from the long route. The drain is a probe, not a
verdict: a genuinely long route's sample stands as the level
steps down and regrowth restores it, a shortened route's
sample falls with the window at a held rate and the drain
continues, and a level whose want reaches it is not drained
on divergence alone. Two further audits separate shapes
no standing evidence can. On the client, a level the hold
rules judge standing, its want reaching it, in stable
excess past the 35 ms allowance
plus the confirmation band, full-window product past 0.80
and at most 1.10, the sample within 10 ms of its minimum,
and no verdict inside 60 s drains one finer level at most
every 240 s: quantization queue falls with the window and
regrowth restores the level promptly, a route lengthened
by about the allowance stands and the verdict expires the
baseline to it. On the server, a queue verdict whose share
steps have bought rate stably for at least 90 s (the
verdict itself standing at least 20 s, no share step or
chain in flight) at a moderate excess past 100 ms and at
most 300 ms with product past 0.80 and at most 1.35 drains
one finer level at most every ten minutes, so a route that
lengthened behind the gate is learned instead of share
steps buying window forever, bounded to moderate excess so
a deep cross-traffic queue is not expired into the
baseline. A server sample standing full by its product
(reference: 90–110% of the usable window) counts as
window-capped growth evidence out to 75 ms of excess, past
the 50 ms allowance: at the floor, or past a probe rate by
a quarter, with the sample past the confirmation band and
the want at most the level, it probes on saturation terms
even inside suppression a quarter past its rate.
Consecutive drain verdicts at an
unmoved sample expire the
baseline to that sample on the second verdict instead of
re-arming the gate at a lower level, and a drain verdict at
a stable sample past the baseline confirms on a short gate
(reference: one minute) so the confirmation is prompt. A
sample sustained past the verdict sample by more than the
confirmation band, past the sample the verdict predicts at
the standing level, is invalid evidence at a held rate as
well as on a rate collapse, and its probe steps down where
the rate held. A baseline moving by more than a factor of
two sizes at once, uncapped by a verdict the old baseline
produced and exempt from resize dwell. The smallest recent
sample of the last few seconds confirming the baseline
while the mean sample stands in excess is positive jitter:
the mean excess alone does not block growth to the sizing
want, and an expiry that jitter helped earn is
re-confirmed against the lifetime minimum before it stands
as the new baseline, so a jitter peak the lifetime minimum
still contradicts does not become the sizing delay — the
audit runs against that minimum, not against the sample
that proposed the expiry. On the client an upward expiry
must also be product-consistent: the verdict rate times
the candidate baseline (the smaller of the verdict average
and the pre-step sample) at most 1.10 times the usable
window, since a candidate the standing window cannot clock
at that rate carries queue or jitter the window does not
hold, however flat the sample stood across the step; and a
down step whose average rate fell under 95% of the pre-step
rate but past 1.10 times that rate scaled by the level
ratio gates as queue instead of expiring, since other
traffic expanding into the freed queue holds the rate up
while the smoothed sample lags the queue the step drained,
where a saturated lengthened route's rate falls with its
window and a demand-limited one's does not fall at all.
Route probes dwell after a
verdict (reference:
20 seconds, a minute under jitter confirmation) so traffic
swinging across the bottleneck does not resize the level
on every swing. A deep-tier chain whose rate rose with its
step attributes a standing excess sample the window clocks
at its usable size to the queue it opened, not to the
route, and shrinking such a chain does not suppress the
escape it was making.
Outside the band, a recent sample over 50 ms above the
baseline past its confirmation band is a lengthened route:
the baseline expires to it within a few windows (reference:
three) once the excess stands still — a sample still rising
is a queue building, and one falling far is a queue draining
through a lagging smoothed sample, and either restarts the
count instead of expiring the baseline to a queued value.
Near a full window persistence alone never expires the
baseline: cross-traffic queue and jitter around a standing
queue are indistinguishable from a lengthened route there,
so the route probe separates them; suspect expiry is for
samples the window cannot explain, or far past it with a
want well under the level. The count persists about
2.4 seconds of mature windows (three to twelve by spacing,
shorter far past the window), the stale-confirmation
shortcut does not apply, and near-full windows decay the
count rather than holding it across band flickers — low
windows do not count while the excess stands, and the level
does not collapse against the stale baseline. Sustained
recent samples below the baseline expire it downward on a
similar count, an exactly stable sample counting double,
learning a route shortened above
the lifetime minimum, which the reseed rule alone refuses,
and drift inside the confirmation band is learned the same
way downward, and upward on unloaded low-rate windows where
no queue of this buffer's making stands. Reference server tuner counters are per direction,
with the direction last
(`mux_trunk_buf_grow_read`, `mux_trunk_buf_probe_write`,
`mux_trunk_buf_level_<bytes>_read`, and likewise shrink,
apply_fail, baseline_expiry, reseed_blocked, wire_dip,
wire_missing, and probe_weak_sat); a probe counts only when
its resize lands, and a kernel-clamped growth records a
ceiling, not an apply failure. A long-RTT path is therefore
not capped at the starting buffer divided by the RTT for more
than the first few windows,
while a slow link, whose rate never clocks the starting level,
keeps the small buffer so kernel queues cannot hold seconds of
bulk data ahead of a new stream.

### 7.4 Half-close and teardown

Each stream direction ends independently. Local end-of-file queues FIN
at the tail of the outbound queue, after all queued data. A received
FIN is delivered after queued inbound data, then the local side is
half-closed. A second FIN is ignored. DATA after a received FIN resets
the stream. Empty DATA is ignored. DATA for an unknown stream id is
answered with RST, rate-limited to 100 per second per trunk.

A local error sends RST and tears the stream down. RST discards queued
data in both directions. Trunk failure tears down all its streams and
pending dials. A clean FIN/FIN termination does not emit RST.

### 7.5 Keepalive

Immediately after the reply, the client sends one PING as its
forward-secret proof record (Section 5.4), so an idle trunk is not
killed by the proof deadline before its first stream. After that,
the client sends PING only when the trunk has been idle for
25 seconds, with 8 bytes of timestamp data; the server replies
PONG echoing the data. Idle here, and for the idle-close timers
below, counts meaningful activity only. At the server, a mux
frame counts as activity — refreshing the trunk idle deadline
and, as the first FS record, proving FS keys — only when it is
well-formed and acts on something live: a SYN with a valid
target address, DATA/FIN/RST/WIN naming an existing stream or
pending dial (DATA after a received FIN does not count), a
well-formed PING or PONG, or a UDPDG with a valid destination
and a non-empty payload. An empty DATA frame (or empty DATA
record), a malformed frame (a FIN or RST carrying a
payload included), a frame naming an unknown stream, a
SYN or UDPDG with an invalid target, and an empty-payload UDPDG
count as neither activity nor FS proof, so invalid traffic
cannot keep an idle trunk alive or stand in for proof; a flood
of empty DATA frames closes the trunk instead (reference: more
than 1000 in a second at the server), and empty DATA does not
refresh a stream's idle clock either. PING/PONG and keepalive
ACKs refresh the trunk or UDP session they keep alive, never an
individual stream; and outbound activity alone does not prove
the peer alive, so the client's trunk idle close is anchored at
the last meaningful inbound frame, PONGs included. A stream's
idle clock is refreshed by activity on that stream in either
direction (data delivered toward the target or read from it,
FIN, WIN credit), not by trunk keepalive or by other streams.
PING is client-initiated and PONG is only its reply: the server
never originates PING and never answers a PONG, and a PONG received
by the client that matches no outstanding PING is ignored for
timing purposes. Malformed PING/PONG handling is exactly the table
in Section 7.1, which is the normative statement — in particular a
non-zero `sid` PONG and a PING/PONG whose data length is not 8 are
ignored by the server (no PONG is sent) and close the trunk at the
client, while a non-zero `sid` PING closes the trunk at either end.
There is no broader "any malformed PING/PONG is a trunk violation"
rule. On UDP sessions without a mux layer (udp-stream, udp-dgram)
there are no PING/PONG frames; the 25-second idle keepalive there
is an ACK datagram instead. PING/PONG frames never consume a UDP
control counter (Section 9.1): on the udp-mux carrier they consume
the stream sequence number of the MUXCTRL datagram carrying them.

Reference timers, in one place (values are implementation choices
unless a section above makes them normative; peers must not depend
on exact values, only on the bounds):

| Timer | Value | Where |
|-------|-------|-------|
| FS proof deadline | 5 s from hello | Section 5.4 |
| Early data window | earlier of 3 s from hello and 2 s after reply; 16 KiB / 64 datagrams | Section 5.4 |
| Ticket validity | 120 s (+5 s future skew) | Section 3.4 |
| Nonce cache retention | 130 s | Section 5.3 |
| RETRY cookie expiry | 60 s | Section 3.5 |
| Handshake completion (server) | 10 s | Section 13 |
| Mux PING when trunk idle | 25 s without meaningful activity (empty DATA does not count) | this section |
| UDP session keepalive | 25 s idle: mux PING in udp-mux, ACK datagram in udp-stream/udp-dgram | this section |
| Trunk idle close | 180 s at the server, and the client default (`idle_timeout_sec` may set the client's own close shorter or longer, but never extends the server's 180 s); client anchored at last meaningful inbound frame | this section |
| UDP session idle close (server) | 120 s without accepted authenticated activity (replays and malformed datagrams do not refresh it); keepalive ACKs refresh the session, not streams | Section 9.8 |
| Stream idle timeout | 180 s, activity on that stream in either direction; trunk keepalive does not refresh it | this section |
| ASSOCIATE destination expiry | 120 s with no wire traffic in either direction at the server (shortly after creation if it never carried any); 125 s for the client's mux routing entry, held while its carrier packet is unacknowledged | Section 12 |
| Migration candidate lifetime | 10 s from the first challenge (re-challenges do not extend it), ≤3 challenges per candidate, ≤1/s per session | Section 9.7 |
| STATUS re-request (client) | every 500 ms until STATUS | Section 9.5 |
| STATUS resend rate limit (server) | once per 50 ms | Sections 9.5, 9.8 |
| Reply resend (repeated hello) | ≤1 per 100 ms, ≤10 per session | Section 9.3 |
| Delayed ACK | every 2 DATA or 10 ms | Section 9.4 |
| RTO | Jacobson, clamped [250 ms, 3 s], initial 1 s | Section 9.4 |
| Retry budget / FIN-with-hole reset | 30 s / 4×RTO | Section 9.4 |

The client's `idle_timeout_sec` is a client-local close timer
only. Setting it above the server's caps does not keep a session
alive longer: the server still closes a trunk or stream idle for
180 seconds and a UDP session idle for 120 seconds, whatever the
client configured, and keepalive traffic that refreshes the
trunk or session does not refresh an individual stream's idle
clock. A client that wants a longer-lived idle stream must
generate meaningful activity on that stream itself; a larger
`idle_timeout_sec` only delays the client's own teardown after
the server has already closed its side.

## 8. Address encoding

Target and datagram addresses use the encoding of Section 2:
`atyp(1) || addr || port(u16)`. Domain-name targets are resolved by
the server. Before resolution the server validates the name with
exactly these rules (a name that fails is a resolution failure,
status code 4, never a dial):

- total length 1–253 bytes as written, the optional trailing
  root dot included in the count;
- labels separated by `.`, each label 1–63 bytes — empty labels are
  invalid, so a leading dot, consecutive dots, a lone dot, and a
  trailing dot followed by another dot all fail;
- one optional trailing root dot is stripped before label checks, so
  `example.com.` is valid and equivalent to `example.com`: the
  canonical form for validation, resolution caching, and lookup
  coalescing is the lowercased name with that one root dot
  stripped, so the two spellings share one cache and flight entry
  rather than resolving as different names;
- label bytes are ASCII letters, digits, hyphen, and underscore only;
  a label must not start or end with a hyphen (underscore may appear
  anywhere, including first and last);
- case is preserved on the wire and in validation; resolution is
  case-insensitive as usual for DNS. This root-dot equivalence is
  a property of target domain names only: it does not make a
  trailing-dot spelling a loopback listen address, and it is
  unrelated to trailing-dot components in filesystem paths,
  which are literal names, never stripped siblings;
- no IDNA processing: non-ASCII bytes fail validation, so
  internationalized names must arrive already punycode-encoded
  (`xn--…`) from the application; the server neither encodes nor
  decodes them. The server dials resolved IP literals only. The
retained resolved list is bounded per family — at most 32 IPv4 and
32 IPv6 addresses, interleaved IPv4-first in resolver order within
each family — so a long list from one family cannot crowd the other
out of the retained set. Address policy is applied to every retained
address first, and only then is the allowed list truncated (to 4
addresses for TCP dialing, tried in order, so the dial set can hold
both families; the first allowed address for UDP ASSOCIATE); if all
retained addresses are blocked, the dial fails with code 2
(Section 10). The policy is rechecked at connect time on the literal
being dialed. A destination refused without resolution — a
blocked address literal or an invalid hostname — is refused
before the dial rate charge, so it burns no dial allowance;
a name that resolves only to blocked addresses keeps its
charge, since the resolution work happened under it and
refunding it would make that work unrate-limited.

With private blocking on (the default), blocked destinations are:
loopback, private (RFC 1918 and unique-local), link-local unicast
and multicast, multicast, unspecified, and the prefixes
0.0.0.0/8, 100.64.0.0/10, 192.0.0.0/24, 192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15, 240.0.0.0/4,
2001:db8::/32, 64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, 2001::/32,
2001:20::/28, 2001:2::/48, and ::/96. IPv4-mapped IPv6 addresses are
unmapped before the check. The server's own listen endpoint is
always blocked, even with private blocking off, and the check
matches the actual listen socket exactly: the destination port
must be the listen port, and the destination address must be an
address that socket is bound to — a specific listen address
matches only itself (another interface address at the same port
is not the listen socket and is not blocked by this rule), an
IPv4 wildcard listen matches every local IPv4 address, loopback
aliases included, and no IPv6 address, and a dual-stack wildcard
listen (including an empty listen host, which binds
the dual-stack wildcard) matches every local address of either
family, loopback included. No destination can therefore be
dialed back into the server itself. That always-on rule is
port-specific: with private blocking off, an own interface
address at some other port, or a non-listen interface address at
the listen port under a specific listen address, is an ordinary
destination. With blocking on, every own interface address is
additionally blocked on all ports (and most such addresses are
already blocked as loopback, private, or link-local above).

## 9. UDP wire format

### 9.1 Datagram format

```
datagram = sid(16) || type(1) || seq u64 || AEAD(plaintext)
plaintext = dlen u16 || data || zero pad
```

The header is 25 bytes. Total datagram size is at most 1280 bytes and
at least 64 bytes. `dlen` is the length of `data`; padding is zero
bytes and at most 512 bytes, both verified by the receiver, which
drops a datagram with non-zero padding or padding over 512 bytes
(the same receiver bound as TCP records, Section 6.1; the
1280-byte total cap does not widen it, so a short `data` cannot be
padded out to a near-maximum datagram). Sender bucketing is an
implementation choice within those bounds: the reference server
pads to the next 64-byte step, both clients bucket-pad
with jitter as in Section 6.1, and a datagram already at the
1280-byte cap carries no padding. Stream data is chunked at 1200 bytes of payload per
datagram. The HELLO datagram (Section 9.3), the
RETRY datagram (Section 3.5), and the UDP server reply
(Section 3.2) have their own layouts with shaped padding instead
of this form.

| Type     | Value | Use |
|----------|-------|-----|
| HELLO    | 1     | session establishment (Section 9.3) |
| RETRY    | 2     | cookie challenge (Section 3.5) |
| DATA     | 3     | stream bytes with reliability prefix |
| ACK      | 4     | acknowledgement |
| FIN      | 5     | end of stream direction |
| RST      | 6     | abort session |
| CHALLENGE| 7     | address migration challenge |
| PATHRESP | 8     | migration response |
| UDPDG    | 9     | ASSOCIATE datagram (udp-dgram mode) |
| STATUS   | 10    | dial result / status request |
| MUXCTRL  | 11    | mux control frames, out of band (udp-mux, Section 9.8) |

For DATA, FIN and MUXCTRL, `seq` is the stream sequence number: the
hello uses sequence 0 and data sequence numbers start at 1,
incrementing per datagram. FIN consumes a sequence number. HELLO
(seq 0, or 1 for the cookie retry, Section 3.5) and the plaintext
RETRY (seq 0) are the only other forms; neither uses the control
counter below, and mux PING/PONG frames are not datagram types at
all (Section 7.5).

For ACK, STATUS, CHALLENGE, PATHRESP, RST, and UDPDG, `seq` is
`(type << 56) | counter`, where `counter` comes from one monotonic
counter per session and per direction — the client's counter and
the server's counter are independent — shared across all six
control types, starting at 1 and incrementing by one per control
datagram sent; this keeps AEAD nonces unique across types. The
counter never resets or reuses a value within a session, and the
sender terminates the session before it would reach 2^55
(Section 5.1) rather than letting it approach the type bits.
Every control datagram that is sent again — a re-sent STATUS, a
repeated STATUS request, a repeated CHALLENGE, a deferred ACK sent
at last — is a new datagram with a fresh counter value, never a
byte-identical resend of the earlier one: byte-identical
retransmission applies to stream-sequence datagrams (DATA, FIN,
MUXCTRL), whose duplicate suppression is by stream sequence, and
would be discarded as a replay here.

Receivers decrypt using the `seq` field as received. Counter 0 is
never sent and never fresh, for any of the six control types
including UDPDG: a control datagram carrying it is dropped and
proves nothing — it is not FS proof (Section 5.4), does not
validate the peer for the amplification cap, and does not refresh
session liveness. For ACK,
STATUS, CHALLENGE, PATHRESP, and RST the receiver tracks the
highest counter recorded per type, starting from 0 as the
no-counter-recorded value: a datagram whose counter is not
greater than the highest already recorded for its type is a replay
and is not acted on again, even though counters of other types in
between have advanced the shared counter past it. The counter is
recorded only after the AEAD verifies and the datagram's length
and payload shape for its type validate, so a malformed or
undecryptable datagram cannot burn a counter value or block the
genuine datagram behind it. UDPDG is the exception: its counters
are used for duplicate suppression only (Section 9.6), with a
window below the highest seen rather than monotonic freshness, so
an out-of-order UDPDG inside that window is still delivered; the
window is measured in shared-counter units, so intervening control
datagrams of other types consume window span without being
duplicates of anything. RST sequence numbers come from the same
shared control counter in both directions.
Datagrams shorter than 64 bytes total are dropped on receive.

### 9.2 Reliability payloads (udp-stream)

DATA plaintext data begins with a 24-byte prefix:

| Field   | Size | Value |
|---------|------|-------|
| sendTs  | 4    | sender timestamp, milliseconds, u32 |
| ackNext | 8    | next expected sequence from peer, u64 |
| sack    | 8    | selective acknowledgement mask, u64 |
| rwnd    | 4    | receive window, bytes, u32 |

followed by stream bytes. FIN carries the same 24-byte prefix and no
stream bytes. MUXCTRL carries the same 24-byte prefix followed by
whole length-prefixed mux control frames (Section 9.8); the frame
bytes after the prefix are at most 1200, as for DATA stream bytes.

ACK plaintext data is 24 bytes:

| Field   | Size | Value |
|---------|------|-------|
| ackNext | 8    | next expected sequence, u64 |
| sack    | 8    | selective acknowledgement mask, u64 |
| rwnd    | 4    | receive window, bytes, u32 |
| echoTs  | 4    | latest received sendTs, echoed |

In the sack mask, bit `i` indicates receipt of sequence
`ackNext + 1 + i`. `ackNext` values beyond the highest sent sequence
are clamped, and acknowledgement fields whose `ackNext` is older
than the newest already processed are ignored entirely, including
their `rwnd` and sack mask: a stale ACK describes an older
receiver state and moves no sender state. A duplicate ACK — one
that neither advances `ackNext` nor acknowledges any new bytes,
by cumulative ACK or by sack — may reopen the window but must
not shrink it: its `rwnd` is applied only when it is larger than
the current window, so a reordered ACK carrying a small `rwnd`
cannot pin the sender at that small window, while a window
update that acknowledges nothing new can still unblock it. An
ACK that advances cumulative state or acknowledges new bytes
carries a fresh window reading and may shrink `rwnd`, including
to 0. `rwnd` is clamped to the receiver buffer cap
of the endpoint applying it: at most 16 MiB in the
reference client and at most 64 MiB in the reference
server. The initial
`ackNext` is 1 (the hello consumed sequence 0). When FIN at sequence
`f` is delivered, `ackNext` advances to `f + 1`; a buffered FIN
behind a hole is reported in the sack mask like buffered data.

A `rwnd` of 0 is respected: the sender stops sending new data, but
sends a persist probe — one retransmission of the oldest
unacknowledged datagram, or one new datagram if none is
unacknowledged — at most once per RTO while data is queued and the
window stays closed, so a lost window-opening ACK cannot deadlock
the stream. FIN may still be sent when the window is closed.

### 9.3 Hello datagram

The total length `T` is drawn once per handshake, uniformly from
`[max(576, need), 1214]` (Section 3.1), and both forms use that
same total. Let `H = len(helloC) = 79 + padLen` with `padLen`
uniform in 16–590. `need = H + 95 + 259` is the smallest
total that still leaves room for the tag, sid, header, AEAD tag,
a longest-form target, and the appended expiry and cookie. The
longest target form is reserved regardless of the actual
target, so the draw range and the total length distribution are
independent of the target length; the plaintext padding absorbs
the difference. The widest padding draw needs 1023 bytes, so
the range is never empty for a protocol-admissible target. Byte
offsets (0-based, ranges inclusive):

Initial hello (seq 0, no cookie):

| Offset | Size | Field |
|--------|------|-------|
| 0–H-1     | H      | helloC |
| H–H+15    | 16     | tagC |
| H+16–H+31 | 16     | sid |
| H+32      | 1      | type = HELLO (1) |
| H+33–H+40 | 8      | seq u64 = 0 |
| H+41–T-1  | T-H-41 | AEAD ciphertext: `T-H-57` bytes plaintext + 16-byte tag |

Cookie-retry hello (seq 1, after RETRY, Section 3.5):

| Offset | Size | Field |
|--------|------|-------|
| 0–H-1     | H      | helloC (identical to the initial hello) |
| H–H+15    | 16     | tagC |
| H+16–H+31 | 16     | sid (identical) |
| H+32      | 1      | type = HELLO (1) |
| H+33–H+40 | 8      | seq u64 = 1 |
| H+41–T-37 | T-H-77 | AEAD ciphertext: `T-H-93` bytes plaintext + 16-byte tag |
| T-36–T-33 | 4      | expiry u32, plaintext, copied from the RETRY |
| T-32–T-1  | 32     | cookie, plaintext, copied from the RETRY |

The expiry and cookie sit **after** the ciphertext, in plaintext;
they are not part of the AEAD plaintext or associated data. The
ciphertext boundary moves: the retry plaintext is 36 bytes shorter
so the total stays `T`. A receiver decides which form it has from
the seq field alone (0 or 1; any other value is dropped) and slices
the ciphertext accordingly before opening it. The receiver frames
`helloC` from the masked `padLen` in its fixed prefix
(Section 3.1), which fixes `H` and therefore every later offset.

The AEAD plaintext is `dlen u16 || data || shaped pad`
(Section 5.2), padded inside the plaintext to the length above.
The data is the target address (udp-stream) or empty (udp-dgram,
udp-mux), sealed under the hello key.

Hello retransmissions resend that form's cached sealed datagram
byte-identically. The cookie-retry form is a distinct seal under
sequence 1 with a 36-byte-shorter plaintext at the same total
length (Sections 3.5, 5.2), built once and likewise resent
byte-identically: rebuilding either form would seal fresh shaped
padding under the same hello key and sequence, reusing the AEAD
nonce with different plaintext. Once the session closes or the early keys retire,
neither form is sent again: the cached datagrams are dropped
and no fresh seal is made under the retired hello key. The hello total (576–1214 bytes) can IP-fragment on
paths with a smaller MTU; there is no shrink-and-retry fallback,
since the server drops totals below 576 bytes.

Early DATA datagrams under the early client-to-server key, sequence
1 and above, may follow immediately, subject to Section 5.

The server reply follows Section 3.2. A hello datagram whose total
is below 576 bytes or above the 1280-byte datagram cap is
dropped; within that bound the total is not range-checked
against any per-PSK range.
A repeated hello that
matches an existing session exactly — same mode, nonce,
ephemeral, session id, hello transcript where present, and early
target — may be answered with a byte-identical re-sent reply, at
most once per 100 ms and at most 10 times per session, and
subject to the per-address handshake rate limit, a global resend
bucket, and the amplification cap (Section 11); repeated hellos
do not add amplification receive credit beyond the first hello.
The resend goes only to the session's exact current peer
address and port — the hello address until migration moves it,
after which the original hello address is a former peer and
earns no resend; a replay from any other source earns no
resend either, and the amplification cap is lifted only for
that same current peer once forward-secret proof or a valid
cookie stands. There
is no unauthenticated reply-resend path. A session id
colliding with a different existing session causes the hello to be
rejected.

### 9.4 Reliability rules (udp-stream)

Delivery is ordered and gap-free in both directions. Bytes are never
delivered across a sequence gap. A gap is filled by retransmission, or
the session is reset: when the oldest unacknowledged datagram exceeds
a 30-second retry budget (measured from its first transmission), or
when a FIN has been received with a hole older than 4 times the
current retransmission timeout (RTO).

Sender rules:

- Unacknowledged data is capped (reference server: the larger
  of 2 MiB and 1.5× the estimated bandwidth-delay product, at
  most 32 MiB, with the datagram count scaled likewise between
  1024 and 65536, so a fast long path is not capped under its
  delivery rate by a fixed window); backpressure is applied to
  the local stream when full.
- Retransmissions are byte-identical (Section 5.1). Pacing-exempt
  traffic (retransmissions, out-of-band control, standalone
  ACKs, and server STATUS/RST datagrams) draws from one
  aggregate token bucket, gated on and charged in full to
  it, so the exempt lanes together cannot exceed its
  refill; the global and aggregate control buckets bound
  their total rate as well. Reference-server numbers: the
  bucket refills at two thirds of the effective rate
  estimate, floored at
  853 B/s (two thirds of one maximum datagram per second),
  leaving at least a third of the effective rate to
  accumulate for new data, with a rate-scaled burst cap of
  [4224 bytes, 64 KiB]. Essential control is admitted only
  when tokens cover its wire length plus 2560 bytes, and
  never drives the bucket negative; below that gate it sheds
  to the bounded retry queue, and while frames wait there a
  new essential first transmission queues behind them
  instead of bypassing the retry flush. The per-tick retry
  flush takes at most a third of the bucket cap in wire
  bytes and only the tokens above each waiting lane's gate
  until that lane is served: 3968 bytes for waiting WIN
  credit, 3840 bytes for a waiting retransmission (a gated
  fast, persist, or tail-probe attempt counts, RTO-due or
  not), and the full need for a waiting ACK (4096 bytes,
  4224 with a STATUS also waiting) or STATUS (4032 bytes,
  4160 with an ACK also waiting), so those lanes progress
  in turn. Alternation is owed in both directions: once a
  competing lane (WIN, retransmission, ACK, or STATUS) has
  reached the wire while essential frames wait and a flush
  then cannot admit a packet, the flush is owed the next
  turn and every other lane leaves the 4096-byte flush gate
  affordable until it admits one packet, with one
  retransmission allowed below that reserve per arming
  since a maximum-size retransmission cannot leave it
  affordable under the bucket cap, so small WIN and
  retransmission supply alternating at their low gates
  cannot pin the bucket below the flush gate until the
  retry deadline. Age protection bounds the remaining
  cycles in the reference server: once STATUS has served
  against a waiting ACK, or ACK against a waiting STATUS,
  the supplier's floor rises to the waiting lane's full
  cross-floored need until that lane sends, so neither
  standalone lane can be skimmed past repeatedly; and
  every gated retransmission episode ages in parallel,
  byte-weighted by competing packets attempted on the
  wire, one contribution per packet: each packet
  contributes its wire length in 128-byte units, rounded
  up. After sixteen units served against its episode
  (sixteen smallest packets, two maximum packets, or a
  mix crossing sixteen units at a different byte total)
  a packet is protection-eligible, so a whole gated pool
  becomes eligible within that one bounded volume. Protected
  turns serialize in gated order, one packet at a time,
  each with its aggregate gate lowered to its wire length
  plus the smallest packet, sequence-order and share gates
  waived, both buckets still charged in full. A droppable
  protected turn requires a non-negative share balance, so
  share debt never exceeds one maximum packet and refill
  repays it before the next protected turn; every other
  spender leaves the protected gate affordable. Between
  protected turns, competing first-transmission and
  standalone lanes waiting for the refill serve a ration
  of it first, 512 bytes, rising to 2048 while WIN credit
  or essential retry waits unserved, so sustained rates
  remain refill-bound and the bypassed lanes share the
  refill with the drain. Credit owed a WIN first turn,
  held shed credit, re-granted pending credit, and
  credit gathered into a writer batch still held alike,
  is distinct from a WIN frame a protected packet itself
  carries, and that owed packet interleaves ahead of the
  next protected turn instead of waiting out the ration:
  it needs one smallest packet of share credit past the
  balance a protected turn leaves, so a WIN-carrying pool
  taking a turn whenever the balance repaid reset it
  short of that gate on every cycle. The interleave
  releases when the owed packet sends, when no credit
  waits for it, on a sent FIN, or at the full urgent
  bound, where no WIN packet can queue until
  acknowledgements drain volume. A waiting ACK or STATUS
  reserve against that one owed packet is capped at the
  standalone charge floor, since both standalone needs
  can sit at the bucket cap while essential frames wait
  and alternating supply re-arms each reserve ahead of
  it: the owed packet may spend the reserve down to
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
  and the owed chunk would shed behind it every tick.
  The
  ACK/STATUS
  served turn is owned by the gated lanes it releases
  (WIN credit and retransmissions): every other lane
  leaves the full need affordable and never spends that
  turn while a gated
  lane waits for it, and only a gated lane's send consumes
  it. Only a WIN packet attempted on the wire
  serves the WIN turn and only a retransmission serves the
  retransmission turn; a PING/PONG or data send, and a
  packet shed or dropped before the wire, serve nothing,
  and a flush whose packets all shed or drop before the
  wire spends no served turn. While
  essential frames wait in retry, droppable control
  (WIN/PING/PONG) is admitted only when tokens cover its
  wire length plus 2688 bytes (2560 plus the 128-byte
  smallest essential packet), retransmissions only when
  tokens cover their wire length plus 2560 bytes, and the
  ACK/STATUS/RST charge floor below rises to 3968 bytes,
  the maximum-size droppable gate, so refill reaches the
  essential and competing gates instead of being skimmed by
  the other lanes. Otherwise droppable control and
  retransmissions leave 1280 bytes (one maximum datagram)
  above their wire length. Droppable control also spends
  from a share bucket refilling at half the effective rate
  estimate, floored at 640 B/s, with burst clamped to
  [1280 B, 32 KiB]; any packet carrying WIN/PING/PONG
  frames, droppable-only or mixed with essential frames,
  first transmission or retransmission, is charged its
  whole wire length to that share bucket, and a gated
  droppable retransmission holds priority across ticks
  until it is served or acknowledged: non-WIN droppable
  first transmissions shed behind it, a WIN first
  transmission sends and serves the turn that releases one
  gated retransmission below the WIN gate, other
  retransmissions and
  essential control leave its gate affordable (2560 bytes,
  or 3840 bytes while essential frames wait), and the tick
  retransmit pass attempts it again as soon as refill
  affords it. Droppable retransmissions spend the share bucket
  in sequence order: while an older droppable packet is gated,
  a smaller later one must not skim the share refill increments
  the older packet is accumulating toward its charge, so a
  maximum-size packet reaches its share charge however large
  the supply of small later packets is. The share bucket
  itself alternates between droppable first transmissions
  and droppable retransmissions: after one first send
  against a waiting droppable retransmission, further
  droppable first transmissions leave that retransmission's
  share gate affordable, and after one droppable
  retransmission against waiting WIN credit, further
  droppable retransmissions leave a smallest WIN packet's
  share charge affordable, so neither supply skims every
  share refill increment ahead of the other lane. A WIN
  packet is exempt from that share gate until one reaches
  the wire against the gated retransmission, since its send
  is what makes a maximum-size retransmission reachable
  under the WIN reserve; that served state stands until the
  retransmission hold drains, even if the essential flush
  spends the served WIN turn or new credit makes it stale,
  so the retransmission is never stranded above the bucket
  cap and no further WIN packet re-waives the gate to skim
  the share refill. The owed WIN turn is per retransmission
  episode: when one gated droppable retransmission sends
  while another remains gated, the next episode is owed its
  own WIN first packet, exempt from the retransmission hold
  and from the packed-WIN reserve with other lanes leaving
  3840 bytes affordable for a maximum-size mixed packet
  carrying that turn, so two maximum-size retransmissions
  and re-granted shed WIN credit cannot cycle with neither
  lane able to progress. The owed state is a latch pair, not
  a queue: a droppable retransmission reaching the wire sets
  the retransmission-served latch and clears the
  first-served latch, a droppable first transmission
  reaching the wire does the reverse, and the turn is owed
  exactly while a droppable retransmission remains gated
  with the first latch set and the second clear. Either
  latch can therefore be armed before the competing lane
  waits — a retransmission served before any WIN credit
  arrives still owes the next gated episode its WIN packet
  once credit waits — and each latch clears when its lane
  drains (no gated droppable retransmission, or no waiting
  WIN credit), so a drained episode leaves no owed turn for
  a later one. One droppable first send ends the owed
  state, WIN-carrying or not; in practice the hold sheds
  non-WIN droppable first transmissions behind it, so the
  send that ends it is the owed WIN packet.
  That packet sends however it is packed: mixed with
  essential frames it does not shed its WIN frames behind
  the hold or the essential retry queue, queue behind the
  retry barrier, or coalesce behind a duplicate essential
  frame, and held shed credit owed the turn re-grants and
  crosses half the urgent bound (64 datagrams / 32 KiB on-wire,
  of 128 datagrams / 64 KiB) once, with
  one SYNACK entry blocking that credit flushing across the
  half bound ahead of it, since unacked volume cannot
  drain while the gated retransmission waits for the WIN
  send. The full urgent bound and the token and share
  gates still apply. The exemptions belong to the WIN
  frames themselves: an essential remainder whose WIN
  frames shed at a gate, or drop as a superseded
  incarnation at emission, queues behind the owed turn
  instead of sending on the exemptions, so a stale WIN
  frame cannot launder essential frames past the barrier
  on every repeat while the gated retransmission waits.
  A keepalive-only packet
  likewise sheds behind waiting WIN credit instead of skimming
  the share bucket ahead of it. While essential frames, held
  WIN credit, or an owed WIN turn wait, packed droppable
  frames are split to the budget currently available (the
  lesser of the share tokens and the aggregate tokens above
  the waiting lanes' reserve, bounded so the split can
  always emit a smallest packet; an owed packed WIN packet
  splits against the capped reserve above)
  instead of filling a maximum-size packet that then sheds
  whole for want of the full share charge, so waiting credit
  progresses in the packets the refill can actually afford;
  pending WIN credit also rotates across stream ids, so a WIN
  share smaller than the pending set does not always serve the
  same streams first. On a first transmission that fails
  the droppable bounds (or while a droppable retransmission
  or shed essential frame waits) the WIN/PING/PONG frames
  are shed, WIN credit held for re-grant, and the essential
  frames proceed alone, except the one packet carrying the
  owed WIN first turn above; a mixed retransmission waits
  for the bounded refill rather than shedding. Standalone ACK
  (128 bytes on the wire) and STATUS/RST (64 bytes)
  datagrams gate on their wire length above a 2560-byte
  floor (3968 bytes while essential frames wait, 3840
  bytes while a WIN first turn is owed; the floors take
  the maximum, never the sum, when both states hold) and
  charge in full, so their sustained rate is bounded by
  the aggregate refill and their volume cannot pin the
  bucket below the gated lanes. Below the gate an ACK is
  deferred and coalesced for the refill time of the actual
  deficit; a deferred STATUS is retried from the tick at
  its refill deadline, and a deferred RST is dropped with
  no waiting state latched, the session teardown standing
  and the peer recovering by timeout or a fresh hello. A
  write error on any of the three keeps the charge but
  serves no turn, since nothing reached the wire. While an ACK waits,
  retransmissions, essential and droppable control, and
  the essential retry flush leave the ACK full need
  affordable (2688 bytes, or 2816 bytes while a STATUS
  also waits and cross-floors its charge, or 4096 bytes
  while essential frames wait, or 4224 bytes with both),
  and an ACK attempted on the wire while a
  gated lane waits serves a turn releasing the reserve for
  one bounded bypass, so the lanes alternate. Waiting
  WIN credit and a deferred STATUS/RST have the same deadline
  protection: until WIN has served a turn, every other lane —
  essential, droppable, and mixed first transmissions and
  retransmissions of any size, ACK charges included — leaves
  the WIN gate affordable (2560 bytes, or 3968 bytes while
  essential frames wait), and a waiting STATUS/RST keeps its
  full need (2624 bytes, or 2752 bytes while an ACK also
  waits and cross-floors its charge, or 4032 bytes while
  essential frames wait, or 4160 bytes with both, with
  the same served-turn release)
  affordable against the same lanes, so small packets cannot
  skim every refill increment below either gate and neither
  credit return nor the STATUS/RST datagram starves behind a
  continuing supply of small exempt packets. A served WIN turn
  is measured against the total credit waiting when it was
  served — held shed credit, pending and gathered writer
  credit, WIN frames in the writer control queue, and credit
  already in the send buffer: the bypass goes stale only
  when that total later exceeds the snapshot, so credit
  arriving while other credit leaves does not stale it, and
  the first packet that spends below the WIN gate consumes it (the
  essential retry flush consumes it once for its whole
  share-bounded batch), so one served turn cannot be skimmed
  behind repeatedly; after WIN serves, droppable progress in
  turn leaves a waiting retransmission gate affordable. The
  gated droppable retransmission is never exempt from the WIN
  reserve: it leaves the WIN gate affordable until WIN serves
  its turn, and the WIN first transmission that serves the turn
  does not shed behind the retransmission hold, so the lanes
  alternate instead of deadlocking or draining the bucket to
  the plain floor on every tick. One state suspends the reserve:
  while unacknowledged urgent volume sits at its half bound
  (64 datagrams or 32 KiB on-wire), the
  essential flush and the WIN first transmission wait for that
  volume to drain and cannot serve at any bucket level, so a
  retransmission does not reserve their gate — at the slow-rate
  cap a maximum-size retransmission plus the 3968-byte gate needs
  5248 bytes against the 4224-byte cap, and reserving it would
  strand every lane, since no served packet would age the waiting
  pool either. The retransmission instead leaves the plain
  essential floor affordable, and the acknowledgements it elicits
  drain the volume that holds the other lanes. An owed WIN first
  turn, which may cross the half bound, keeps its reserve. On the client, a WIN-carrying
  send serves the retransmit reserve turn in every form
  (droppable-only first transmission, mixed essential+WIN first
  transmission, WIN retransmission), so mixed WIN churn cannot
  keep the reserve unserved while data and essential
  retransmissions wait below a floor larger than the burst. The
  pacer budgets full wire length
  including header, tag, and padding. Before any rate
  estimate exists, the server exempt budget is 16 KiB and
  refills at two thirds of the probe rate: two thirds of
  the 16 KiB initial window over the 1 s initial RTO, about
  10.7 KiB/s. The burst cap floor of 4224 bytes keeps two
  smallest packets above the raised charge floor, so a
  full bucket admits an ACK in either state and the
  3968-byte maximum-size droppable gate stays reachable
  within the cap. Implied
  `cwnd / srtt` rates floor `srtt` at 10 ms, so a millisecond
  timestamp sample cannot inflate pacing or exempt-bucket
  scaling on a slow path.
- RTT estimation: the receiver echoes the latest `sendTs` it has
  accepted in `echoTs`. A sample is taken only when an ACK newly
  advances `ackNext`, the echoed `sendTs` identifies a datagram
  that ACK newly acknowledges, and none of the datagrams that ACK
  newly acknowledges was retransmitted (Karn's rule): an echo
  naming no newly acknowledged datagram, or any retransmission
  among them, takes no sample, so a free-floating or ambiguous
  echo cannot fabricate one. The first sample sets
  `srtt = sample`, `rttvar = sample / 2`; later samples update
  `rttvar = 3/4 rttvar + 1/4 |srtt - sample|` and
  `srtt = 7/8 srtt + 1/8 sample`. `RTO = srtt + 4 rttvar`, clamped
  to [250 ms, 3 s]; the initial RTO before any sample is 1 s.
  Retransmission timers use the RTO multiplied by 2 per retry of
  that datagram, capped at x16. All unacknowledged datagrams whose
  timers have expired are retransmitted, not only the oldest.
- A duplicate ACK is an ACK that does not advance `ackNext` while
  data above `ackNext` is unacknowledged and its sack mask is
  non-zero; duplicate counting is independent of sack progress.
  Fast retransmit fires on 3 duplicate ACKs or a SACK hole with at
  least 3 later datagrams acknowledged, at most once per hole per
  RTO. Duplicate-ACK counting and the `rwnd` update are separate:
  a duplicate ACK's `rwnd` may reopen the window but never shrink
  it, an ACK acknowledging new bytes may shrink it, and a stale
  ACK, whose `ackNext` is behind the newest already processed,
  has its `rwnd` ignored entirely (Section 9.2).
- Tail-loss probe: when exactly one datagram is unacknowledged and
  2 times the smoothed RTT passes without acknowledgement, it is
  retransmitted once; the probe counts as a retry for the 30-second
  budget and as a loss event. Only datagrams actually transmitted
  are probed.
- Congestion window starts at 16 KiB with `ssthresh` 2 MiB. In slow
  start (`cwnd < ssthresh`) each ACK grows `cwnd` by the newly
  acknowledged byte count; above `ssthresh`, by
  `1200 * ackedBytes / cwnd` (AIMD). On loss, `ssthresh` becomes
  `max(cwnd / 2, 16 KiB)` and `cwnd` becomes `ssthresh` (fast
  retransmit) or 16 KiB (RTO loss), at most once per window of data.
  The send window is the minimum of congestion window, peer `rwnd`,
  the unacknowledged cap, and (in delay mode, below) the inflight
  cap. Sending is paced by a token bucket checked before each write,
  at a rate no greater than the configured ceiling. Reference-server
  burst: about 5 ms of rate clamped to [2 datagrams, 256 KiB] in
  delay mode; about 10 ms clamped to [1280 B, 64 KiB] in AIMD mode.
- Congestion control beyond the rules above is
  implementation-defined: it is not negotiated on the wire, peers
  must interoperate regardless of each other's algorithm, and no
  receiver may depend on sender pacing for correctness. The
  invariants every implementation must keep are the caps in this
  section (unacknowledged bytes/datagrams, pacing ceiling, global
  egress), retransmission correctness, and the amplification cap.
  The reference algorithm, delay-based by default
  (`SPECTER_UDP_CC=delay`; client config `udp_cc`, overridden by the
  same env var), is a BBR-lite/Vegas hybrid per session:
  - Baseline: windowed minimum RTT over 10 s (1 ms floor; a stale
    baseline rises gradually toward fresh samples after the window
    so route changes re-baseline). Rotation and rise defer while
    queueing stands (reference: queueing within the last window,
    deferral bounded by a five-minute memory at both ends), so
    queue-inflated samples do not ratchet the baseline through a
    standing queue and blind queueing detection, while a
    lengthened route still re-baselines once the memory passes.
    Both ends also re-baseline from the trough in seconds, on
    different terms. Client: a slow-trough excess past
    max(60 ms, minRTT/3) standing stable (a trough moving past
    max(25 ms, excess/4) down or max(25 ms, excess/8) up re-arms
    the suspect) re-baselines to the trough — after a span of
    4×srtt clamped to [1 s, 4 s], at most every 10 s, when the
    estimate stands under 85% of its proven peak (the peak
    expiring after 60 s without a new one), and after a 30 s
    span, at most every 60 s, with no collapse, so a stable
    excess other traffic holds buys the new baseline a step at
    a time; the window regrows to the new BDP and the peak
    resets to the standing estimate, a peak more than twice it
    kept 30 s as a recovery reference. Repeated steps form one
    absorption chain with a bounded total rise from the
    baseline where the chain began, so a standing cross-traffic
    queue cannot ratchet the baseline without limit step by
    step; the chain clears only when the trough falls below
    that starting baseline, not when a step is absorbed or the
    rate recovers partway. Server: a trough past
    the baseline band (below) for at least 2 s, at most once a
    second, with the estimate under 0.6 of its recent peak
    (peak memory two minutes) re-baselines toward the trough
    less the queue the standing inflight explains at the peak
    rate, that queue estimate capped at three quarters of the
    excess. A trough that keeps standing stable past the drain
    escalates on a slower clock instead of waiting only on the
    five-minute memory: with no collapse it still re-baselines
    a bounded step at a time, the absorbed queue share capped
    and the total absorbed delay over the lowest recent
    baseline bounded on both the re-baseline and the ordinary
    baseline-rise paths, so cross traffic cannot be absorbed
    into the baseline without limit either. A trough still
    rising (a queue building) or falling (a queue draining)
    re-arms the suspect instead of re-baselining through it,
    baseline rise is capped at the trough, and
    the five-minute memory remains the outer bound. Each
    server re-baseline counts `udp_cc_rebaseline` in the stats
    summary.
  - Queueing shape: judged by the trough sample, differently
    at each end. Client: the trough is the minimum over a slow
    300 ms window (current and previous, fresh for twice that)
    and a fast ring of the last 64 samples spanning srtt/8
    clamped to [30 ms, 75 ms], at least the last eight samples,
    the fast trough standing while fresh within 2 s; queueing
    is trough excess past 25 ms plus a jitter allowance of
    min((srtt − trough)/2, 25 ms), falling back to smoothed-RTT
    excess past 25 ms plus twice the RTT variance capped at
    150 ms only with no fresh trough. Positive jitter inflates
    the smoothed RTT while the trough returns to propagation
    between delayed samples, and a standing queue holds the
    trough itself inflated. Server: the trough is the smallest
    sample of the current and previous epochs (an epoch is
    srtt clamped to [200 ms, 1 s]); a trough fresh within
    max(4×srtt, 1 s) and within the baseline band
    max(25 ms, minRTT/10) of the baseline confirms no standing
    queue, so neither the delay cut nor the estimate-rise ban
    applies however far the smoothed RTT sits past the
    baseline, and baseline rise does not install a sample past
    the trough while it confirms. Without that confirmation
    the server shape is smoothed-RTT excess past
    max(25 ms, minRTT/10) plus twice the RTT variance capped
    at 150 ms, and the delay cut scales toward baseline plus
    target plus allowance.
  - Rate estimate: bottleneck delivery rate from ACK clocking —
    newly acknowledged bytes over windows clamped to [5 ms, 50 ms],
    app-limited and idle-spanning windows skipped, max-filtered
    upward (a delivered rate is proven capacity; lower samples do
    not decay a peak younger than 2 s, then decay toward the sample
    at ×0.85 per window on the server), clamped to the pacing
    ceiling. A rise
    must be proven over an interval of half the smoothed RTT
    clamped to [5 ms, 250 ms] (shorter rise samples keep
    accumulating) at both ends, so ACK bunching
    behind jitter cannot inflate the estimate. The rise bound
    and its queueing terms differ: the client rises at most a
    probe gain (×1.25) per window of max(srtt, 50 ms) and
    queueing does not block the rise, since delivery proving
    past the estimate under a standing trough is capacity not
    yet learned and blocking it pinned pacing under a fast
    path while jitter kept the verdict standing; the server
    rises at most ×1.25 per window of max(srtt, 100 ms), does
    not rise while its queueing shape stands (a confirming
    trough lifts that ban), and rises at most ×2 per window
    while the estimate stands collapsed under 0.6 of its
    recent peak with a confirming trough or a re-baseline
    inside 10 s. On the client a delivery sample under half
    the estimate with trough excess past 100 ms decays the
    estimate toward the sample on a max(srtt, 100 ms) time
    constant, ahead of its max-filter hold, so pacing does not
    stand at the old rate into a depression queue; otherwise
    lower samples hold for max(8×srtt, 500 ms) and then decay
    on a max(5×srtt, 250 ms) time constant. Fast
    retransmit loss does not decay the estimate at either end;
    on the server RTO loss trims it ×0.85.
  - Startup, wire units, and backlog clocking: from the first
    seed until a queue verdict, loss, or idle period ends
    startup, the server paces with probe gain 2, doubles the
    inflight-cap gain (hard cap at most 2.5× the estimated BDP
    and 32 MiB), and lets the estimate rise at most 2× per
    smoothed RTT while no queue stands; the client applies a
    bounded probe boost on long-baseline paths (cap 1.4 to
    1100 ms baseline, 2.2 above, decaying when trough excess
    past serialization exceeds 10 ms). Probe-gain floors clear
    the measured wire/payload ratio — small packets carry the
    same per-datagram prefix, header, tag, and mean padding as
    full ones, so a payload-only estimate paced in wire bytes
    would otherwise spiral — with the server floor at 1.15 and
    the client floor scaled by its smoothed acked-packet size.
    The client's ratio is computed for that smoothed size
    itself, not assumed from full datagrams: the fixed header,
    prefix, and tag plus the mean bucket padding a datagram of
    that size draws, over the acked bytes, bounded by the
    padding and datagram caps and never under one, so a
    small-packet stream's floor rises with its true wire cost
    instead of sealing delivery under the estimate. The server
    applies the matching correction the other way: a bounded
    wire factor, one for full datagrams and rising as the
    recent byte-weighted wire/payload ratio grows on small
    packets, scales its payload-rate budgets (pacing and the
    pacing-exempt lanes) to the wire bytes they must pay for,
    bounded so a run of tiny packets cannot inflate budgets
    without limit and never past the configured ceiling.
    A long ACK interval is not discarded as idle while inflight
    plus backlog shows work waiting: at a collapsed pacing
    rate the ACK spacing is the delivery clock, and discarding
    it seals the estimate at the pacing floor. The advertised
    receive window scales with proven BDP at both ends; when
    the receive rate is fresh but no RTT sample exists or the
    sample is stale past 5 s (unidirectional transfer earns
    the receiver no RTT samples of its own), effective RTT is
    floored (500 ms client, 1 s server) instead of assuming a
    short path and capping the window near 1 MB/s of BDP.
  - Inflight cap (reference server): `estimatedRate * (minRTT +
    queue)` plus a floor, where `queue` is 25 ms on
    short-baseline paths and 0 when minRTT exceeds 25 ms, the
    floor is 10 ms of estimated rate clamped to [1–2 datagrams,
    16 KiB], the cap never goes below 4 datagrams (4800 bytes)
    and never above the unacknowledged hard cap above. Before any
    estimate exists the cap is 32 KiB, bounding slow start's
    first flight. A collapsed estimate (under 0.6 of its
    recent peak) under a confirming trough doubles that cap,
    still at most the unacknowledged hard cap, and cwnd grows
    at slow-start pace while it stands, since a cap sized by
    the collapsed estimate clocked by a longer propagation
    delay delivers exactly the collapsed rate and no sample
    can prove more. The reference client computes its cap
    differently: before any estimate exists it applies no
    inflight cap; while queueing, the cap is
    `estimatedRate * capTime`, where capTime is srtt less the
    trough excess past 25 ms, floored at minRTT + 25 ms (with
    a floor of 90% of `estimatedRate * srtt` when minRTT is at
    most 25 ms), plus
    two maximum chunks with prefixes (2448 bytes), so jitter
    spread the trough does not carry does not throttle
    delivery under the estimate while a standing queue with
    no spread sizes to minRTT + 25 ms as before; while not
    queueing, it is `estimatedRate * max(srtt, minRTT) * 1.25`
    plus 4096 bytes; either form is clamped to 64 MiB before
    the added floor. Congestion control is implementation-defined
    on the wire, so the two formulas need not match.
  - Pacing: estimated rate times a gain — server 2.89 while
    srtt stands within 25 ms of the baseline (startup
    probing), 1.25 normally, 1.0 while queueing stands
    unconfirmed by the trough, and the 2.89 startup gain again
    while the estimate stands collapsed under 0.6 of its
    recent peak with a confirming trough or a re-baseline
    inside 10 s; client gain 1 + 25 ms/minRTT capped at 1.25
    with no trough excess, falling linearly to 0.9 at 50 ms
    of trough excess, trimmed up to 0.25 further as jitter
    spread (srtt − trough) reaches 200 ms and floored at
    0.85, the full 1.25 probe restored while the estimate
    stands under 85% of a recovery peak inside 30 s with
    trough excess at most 25 ms, and pacing capped at 1.25×
    the delivered rate (an EWMA of proven delivery samples)
    in trough excess past 250 ms — so
    the bottleneck queue drains, ceiling-capped, with a
    one-datagram-per-second floor so a collapsed estimate can still
    clock ACKs without a fixed-rate floor flooding a slow link.
    Burst is about 5 ms of rate (server) or 10 ms (client), clamped
    to [2 datagrams, 256 KiB]. The first rate-estimate seed is bounded
    against ACK compression at both reference endpoints (at most
    twice the current window per effective RTT floored at 10 ms,
    and at most 2 MiB/s), then grows
    by the usual per-interval bound. Its numerator is one proven
    minimum window however large the completing chunk: on the
    reference client `min(rateBytes, 4896)` over the accumulation
    interval, on the reference server `min(counted, 4800)` over
    its interval, so a coalesced chunk cannot scale the seed with
    its size. Slow but steady delivery still
    seeds: both reference endpoints accumulate proven acknowledged
    bytes across ACK gaps (each gap at most the 10 s idle window)
    whatever the chunk size, and seed from those bytes over the
    bounded accumulation interval, capped like any seed. On the
    reference client, a seed completing below half the aged rate
    bound (`inst < agedBw/2`) does not seed at all, however much
    is still held (inflight plus backlog) behind it: retention
    follows the measured rate against the bound alone, with no
    held-bytes cliff. The aged bound and the counted interval
    are retained, pacing stays at the aged bound, and the idle
    discount keeps deepening, until a completion at a rate near
    the discounted bound seeds from the retained span. The AIMD
    aged-bound lift retains the bound the same way: an
    accumulation arriving below half the aged bound does not
    double it, and its accumulation restarts so the next proven
    window is measured from its own span. After an idle
    gap both reference endpoints age congestion state in either CC
    mode: the reference client discounts the aged rate bound by
    halving per 10 s of idle past the first 10 s (at most 10
    halvings), measured from the original idle start so repeated
    idle windows keep discounting rather than freezing; cwnd and
    ssthresh reset to a probe window of 100 ms of the aged rate
    clamped to [4896 bytes, 64 KiB], pacing stays bounded by the
    aged rate, and the bound doubles per 4896 acknowledged bytes
    proven, at most once per RTT, until it reaches the implied
    cwnd/RTT rate (RTT floored at 10 ms) or the ceiling. Lift
    spacing is measured from the last proven lift, never from
    an idle-discount step, so proven windows spaced one idle
    window apart lift every time. Proven
    delivery, for seeding (at startup and after idle alike),
    lifting, and resetting the discount
    base alike, is at least 4896 bytes acknowledged with valid
    RTT samples (Karn-ambiguous or SACK-only chunks never count)
    completed by a non-app-limited sample — app-limited meaning
    an acknowledged chunk under 4896 bytes with inflight plus
    backlog under 2448 bytes. Tiny chunks from a backlogged
    sender accumulate toward the minimum instead of resetting
    the estimate, and partial, Karn, or app-limited trickle
    chunks never reset the discount base, clear the aged
    bound, or refresh the idle clock, so the discount keeps
    deepening while only trickle arrives. On the reference
    client the accumulation counts app-limited and backlogged
    valid-RTT bytes alike toward the same 4896, so a mixed
    pattern proves delivery as one stream instead of splitting
    into a refresh that never proves, subject to the aged-bound
    retention rule above;
    pure app trickle still cannot seed or lift, and an
    app-limited completing chunk of any size seeds, lifts,
    and clears nothing: only a non-app-limited completion
    of the counted minimum proves delivery. The seed
    interval slides over
    the most recent 4896 counted bytes, so bulk after trickle
    seeds from its own span, near-proven accumulation is
    retained across gaps rather than discarded at a size
    cliff, and the interval-starting anchor chunk contributes
    at most the counted bytes toward the proven minimum, so
    it cannot dilute or inflate the seed beyond counted
    delivery. Karn-ambiguous spans are excluded from the
    interval entirely: they count no bytes and do not stretch
    it, and the effective anchor after a Karn pause is
    bounded at the shifted original anchor — retained
    through the crossing chunk that completes the minimum,
    clearing only when the interval resets after a sample —
    so excluding the span cannot compress the counted
    bytes into the post-pause spacing or inflate the seed
    beyond the elapsed accumulation span. The reference
    server accumulates
    proven delivery the same way with its own minimum window:
    at least 4800 counted bytes acked with valid RTT samples,
    completed by a non-app-limited sample (app-limited meaning
    a chunk under 4800 bytes with inflight plus send-buffer
    backlog under 2400 bytes), the interval sliding over the
    most recent 4800 counted bytes and the interval-starting
    chunk uncounted; an app-limited chunk after a gap over
    max(4×srtt, 500 ms), and a completing chunk after such a
    gap whose interval was anchored or filled by unbacklogged
    delivery or is dominated by the gap (the gap longer than
    the span accumulated before it), restart the interval
    instead of seeding at the collapsed demand or idle rate —
    backlog behind the completing chunk does not rescue such
    an interval, while proven accumulation whose span the gap
    does not dominate, such as spacing between backlogged
    minimum windows, is retained and seeds across the gap;
    its Karn anchor
    is bounded at the shifted original anchor until 4800
    proven post-pause bytes are counted, and app-limited
    bytes neither clear that bound nor seed. Once seeded, SACK
    and Karn delivery still update the server estimate, with
    app-limited and stall-spanning samples discarded rather
    than decaying it. The server
    discounts to a probe rate with the propagation baseline cleared
    so startup gain cannot multiply it. srtt/rttvar/minRTT re-seed
    from fresh samples at both ends.
    The shared pacing-exempt token bucket (retransmissions,
    urgent control, standalone ACKs, server STATUS/RST)
    refills on the reference server at two thirds of the
    effective rate estimate, floored at 853 B/s (about
    10.7 KiB/s probe refill before any estimate), with a
    rate-scaled burst bounded to [4224 bytes, 64 KiB]
    (16 KiB before any estimate), so recovery progresses
    on slow links without fixed floors overrunning them,
    at least a third of the effective rate accumulates for
    new data, and the exempt lanes, ACK/STATUS/RST
    included, cannot sum past the bound. The server gates
    and charge floors are as above: essential wire length
    plus 2560 bytes and never negative; while essential
    frames wait in retry, droppable wire length plus 2688
    bytes, retransmit wire length plus 2560 bytes, and the
    ACK (128 bytes) / STATUS/RST (64 bytes) gate at wire
    length above a 3968-byte floor instead of 2560 bytes,
    charged in full, with the retry flush share-bounded
    per tick and per-lane reserves as above. Droppable
    transmissions at both endpoints,
    first transmissions and retransmissions alike, additionally
    spend from a share bucket (burst clamped to
    [1280 B, 32 KiB]) refilling at half the rate — half the
    effective rate estimate floored at 640 B/s on the server,
    half the pacing rate floored at 612 B/s on the client —
    so packed or retransmitted droppable control cannot skim
    the pacing share or the full exempt refill ahead of data.
    A mixed essential-plus-droppable packet charges the share
    its whole wire length at both endpoints (the reference
    client splits essential and droppable frames before
    packing, so mixed packets are a server-side shape; its
    gate still charges any mixed packet whole), first transmission
    and retransmission alike: charging only the droppable
    payload share would let the prefix and padding overhead of
    a small WIN frame ride the essential lane at a fraction of
    its wire cost.
    On the reference client the shared exempt bucket refills
    at two thirds of the pacing rate, floored at 816 B/s, and
    the droppable share at half the pacing rate, leaving at
    least a sixth of the pacing rate within the exempt share
    for essential control and retransmits. Droppable control
    leaves the essential reserve plus a retransmit reserve
    (up to one maximum datagram, scaled to the bucket) behind,
    unless the bucket is full. While a queued droppable first
    transmission or a share-affordable droppable
    retransmission waits, every retransmission — fast, RTO,
    tail-probe, and essential alike — leaves the droppable
    floor behind: the essential reserve plus the retransmit
    reserve plus one maximum datagram, 3116 bytes at the floor
    rate (1224 + 612 + 1280); a droppable first send then
    serves that reserve, the next retransmission may spend
    past the floor once, and further droppable first
    transmissions wait for that retransmission turn, so the
    lanes alternate instead of one starving behind the other
    (at the floor rate the floor exceeds the whole bucket, so
    the droppable packet sends from a full bucket first).
    The oldest waiting WIN packet, first transmission or due
    retransmission, droppable-only or mixed, is protected:
    droppable packets send WIN-first within each lane
    (allocation order within each class; a mixed WIN packet
    behind an essential ordering barrier does not reserve
    against the barrier packet, since it cannot send yet), and
    other droppable-carrying packets get one turn against that
    WIN packet, spent only while it cannot send yet, after
    which they send only from surplus that leaves its share
    charge and aggregate gate both affordable. A maximum WIN
    packet therefore reaches its gates within one small
    packet's refill of the buckets filling, however large the
    competing droppable supply is, instead of alternating
    small PING/PONG first transmissions and retransmissions
    skimming every refill increment below its near-full-bucket
    gates. Essential first transmissions send in allocation
    order and a droppable retransmission waits
    behind a queued droppable first transmission until that
    send serves the reserve, so small PING/PONG or RST
    packets, first or retransmitted, cannot skim the share
    and aggregate buckets ahead of a packed WIN packet or a
    maximum essential barrier packet. Essential control gets
    one turn against the oldest queued droppable packet,
    first transmission or due retransmission, and then waits
    until that packet sends, regardless of essential packet
    size, so small essential packets cannot skim every refill
    increment above the reserve while a maximum droppable
    packet waits for both buckets to fill; a mixed
    essential-plus-droppable packet spends the same turn and
    is gated on the droppable share for its whole wire length
    like a droppable-only packet, rather than overdrawing the
    share bucket it does not hold. A first essential
    transmission may overdraw the bucket to at most the
    essential reserve below empty (tokens minus wire length
    at least `-reserve`; the reserve is half the burst
    clamped to [1224 bytes, 32 KiB]), but while a droppable,
    retransmission, or data lane waits unserved it must
    instead leave that lane's gate affordable — the droppable
    floor for a share-affordable droppable packet, above the
    essential reserve otherwise. Each waiting lane's turn is
    served only by a send in that lane, and a PING/PONG send
    does not serve a waiting WIN packet, so alternating data
    or PING sends with essential sends cannot pin credit
    return below its gate. Lane turns are credited only to
    packets that reach the wire: a failed write rolls the
    alternation state back to the pass snapshot and replays
    only the successful packets' transitions. Bucket debt is
    clamped to the floors for the current pacing rate, so
    debt sized for a higher rate estimate does not stall the
    lanes for the old bucket's refill time after the estimate
    collapses. Packets held behind an essential packet's
    ordering barrier do not reserve against it: at the floor
    rate a maximum essential packet leaving the reserve
    behind needs 2504 bytes from a 2448-byte burst cap, and
    the barrier-held WIN packet cannot serve a turn, so
    reserving for it would deadlock both; once the essential
    packet sends, the WIN packet reserves against the next
    essential packet normally. The client standalone ACK
    seals to 128 or 192 bytes on the wire (bucket padding
    with jitter on a 67-byte total) and is charged in full
    at its actual sealed length to both the pacing bucket
    and the exempt bucket, into debt
    down to each bucket's debt floor (the pacing debt floor
    and the essential reserve below empty respectively), so
    an ACK stream cannot escape the aggregate budget past the
    first bucketful. An ACK whose charge would spend a bucket
    below a waiting lane's own gate — the oldest droppable
    first transmission's full-bucket or reserves level, a
    retransmission's reserve level with essential
    retransmissions included, the oldest essential packet's
    overdraw level, or a window-admissible data packet's wire
    size — or below either debt floor is deferred and
    coalesced. Data the send window cannot admit yet, such as
    data held by a closed rwnd, is not contention. Deferral
    and share-interval math use the 192-byte worst-case sealed
    length. The deferral bound is the true refill time for the
    actual deficit at the bucket refill rates and at least one
    ACK datagram per half the exempt refill rate — that share
    interval is floored (reference: 5 ms) so a high pacing
    rate does not shrink it toward zero — about 471 ms
    at the floor rate, 5.625 ms at a 102400 B/s pacing rate,
    capped at five such share intervals from when the ACK
    first became due (about 2.35 s at the floor rate). The cap
    deadline is frozen at the first deferral, so a rate
    estimate collapsing mid-deferral cannot slide it outward.
    The ready time inside that cap is recomputed on every
    attempt, so a bound computed for a
    deficit that has since shrunk expires instead of holding
    the ACK, and repeated attempts cannot push the cap
    forward; past the bound the ACK sends anyway, so credit
    return always progresses and a collapsed rate estimate
    cannot silence ACKs. A charge that leaves every waiting
    gate affordable is not contention and sends at once.
  - Delay cut: on the server, when the queueing shape above
    stands unconfirmed by the trough and inflight exceeds the
    estimated BDP, `cwnd` and the rate
    estimate are multiplied by
    `clamp((minRTT+25ms+allowance)/srtt, 0.5, 0.95)` with the
    variance allowance above, at most once per max(srtt, 20 ms),
    never in the srtt after a loss event, with a 4-datagram
    cwnd floor. On the client, a trough queueing verdict on a
    fresh RTT sample cuts `cwnd` toward
    `estimatedRate * capTime` (the cap time above, with the
    same 90% ACK-clock floor on short-baseline paths), by at
    most half in one step and never under a four-chunk minimum
    window, at most once per minRTT and never compounding a
    loss cut inside the same srtt; the estimate itself is not
    cut. Slow start exits (`ssthresh = cwnd`) on either
    signal. Loss handling is otherwise unchanged.
  - Aggregation: all of this is per session. A pool of N udp-mux
    trunks runs N independent controllers, so aggregate inflight,
    pacing, and standing queue scale with trunk count; the
    per-session pacing ceiling likewise applies per trunk, bounded
    server-side only by the global egress ceiling. Operators on
    very slow links should use few trunks.
  With `SPECTER_UDP_CC=aimd` (or `"udp_cc": "aimd"`) window
  growth is loss-based AIMD and the delay cut and delay
  inflight cap are disabled, with pacing bounded by
  `cwnd / srtt` and burst about 10 ms of rate clamped to
  [1280 B, 64 KiB] on the reference server. AIMD is not a
  clean legacy escape hatch: current pacing, aging, and lane
  mechanisms remain active, per this matrix (mirrored in the
  README):

  | Mechanism | `delay` (default) | `aimd` |
  |---|---|---|
  | Window growth / cut | Delay verdict plus loss halving | Loss-based AIMD only; no delay cut |
  | Delivery-rate estimate | Tracked; sizes pacing, inflight cap, writer batch, retransmit budget | Not used for pacing or an inflight cap; on the reference server a discounted estimate still sizes the writer batch and retransmit budget |
  | Pacing bound | Estimate × gain | `cwnd / srtt` (100 ms assumed RTT before a sample), ceiling-capped |
  | Aged-rate pacing bound (reference client) | Post-idle pacing held at the aged rate until re-seed | Retained: aged rate caps pacing until proven delivery lifts it (doubling per proven minimum window, at most once per RTT) |
  | Post-idle aging | Probe window, baselines re-seed | Retained at both reference ends: cwnd/ssthresh and rate estimate discounted after a long idle gap (server also floors srtt) |
  | Pacing-exempt lanes | Aggregate exempt budget plus droppable share bucket | Retained unchanged in both modes |
  | Seed / lift proof rules | Proven-delivery minimum, app-limited/Karn spans excluded | Retained for lifting the aged bound on the reference client |

  Each endpoint selects its own mode for what it sends; the
  two ends need not match. Delay mode applies to every
  reliable-UDP session (udp-stream, udp-mux, and the datagram
  carrier's reliable side where present). The Python client
  accepts `udp_cc` for config compatibility and always runs
  AIMD window behavior.

Receiver rules:

- Out-of-order datagrams are buffered up to a per-implementation cap;
  excess is dropped and reported via SACK, never answered with RST.
  Reference caps: server 8192 datagrams / a receive window
  scaling with proven receive BDP from 512 KiB to 64 MiB,
  Go client 16384 datagrams / a receive window scaling
  with proven receive BDP from 2 MiB to 16 MiB, Python
  client 4096 datagrams / 2 MiB.
  Duplicate datagrams and gaps trigger an immediate ACK,
  rate-limited for duplicates. When a FIN-with-hole resolves, its
  hole timer is cleared.
- Piggybacked acknowledgement fields are processed only after
  duplicate suppression.
- MUXCTRL datagrams (udp-mux only, Section 9.8) share this sequence
  space, acknowledgement, SACK and retransmission machinery, but
  their frames are dispatched immediately on receipt, ahead of any
  data-sequence hole. The receiver parks a marker at the MUXCTRL
  sequence for duplicate suppression and SACK reporting; the marker
  contributes no stream bytes, and `ackNext` advances past it once
  the sequences before it are contiguous. A MUXCTRL datagram beyond
  the receiver's reorder cap is dropped without dispatch (the sender
  retransmits it); a duplicate is never re-dispatched.
- Delayed ACK: every second data datagram or after 10 ms (reference
  Python client: 25 ms); immediate ACK on gap, duplicate, or FIN.
- The delivery queue is capped at 64 MiB in the reference
  server and 16 MiB in the Go client; overflow resets the session.
  Received data is never silently dropped mid-stream.
- DATA after a received FIN is never delivered. FIN is retransmitted
  until acknowledged and half-closes its direction.

The configured pacing ceiling is expressed in true Mbit/s
(`SPECTER_UDP_MBPS`, default 400). Each side enforces its own
configured ceiling on what it sends; a client's configured value is
never trusted or used as server-side enforcement. A server-wide
egress ceiling (`SPECTER_UDP_GLOBAL_MBPS`, default 1600) bounds total
UDP egress across sessions.

### 9.5 STATUS datagrams

STATUS plaintext data is 1 byte: a result code (Section 10). The
server sends STATUS under FS keys as soon as a udp-stream or
udp-dgram session's dial resolves, success or failure (for udp-mux,
STATUS 0 confirms session establishment; per-stream results ride
SYNACK/SYNFAIL), and re-sends it
in response to a client STATUS request, rate-limited. The client
accepts and buffers a STATUS that arrives before the hello reply. When
early acceptance did not dial the target (Section 5.3), the client
requests dialing with an FS-sealed STATUS datagram whose data is
exactly the single byte `0x00` after the reply, re-sent every 500 ms
until STATUS arrives, and the server dials then. A client STATUS
datagram with any other payload (including a target address) is
ignored; the target comes only from the hello. A dial failure may also be
reported by RST whose data is empty or a single reason-code byte
(Section 10).

The first STATUS the client accepts is final: the server's result
is latched and re-sends carry the identical code, so later STATUS
datagrams are ignored. The client waits for STATUS before
reporting connection success to the application, unless optimistic
reply is configured. Datagrams that
arrive before the reply (STATUS above all) are buffered raw from the
pinned server address only, capped at 64 datagrams (Go client) or
64 datagrams / 128 KiB (Python client), and replayed through normal
processing once FS keys exist; excess is dropped.

### 9.6 udp-dgram mode

UDPDG datagrams carry `atyp || addr || port || payload` in both
directions (Section 12). Sequence numbers are used for duplicate
suppression only: a receiver remembers counters within a 1024-wide
window below the highest seen and rejects duplicates and any counter
at or below `highest - 1024`. There is no ordering, retransmission,
or congestion control beyond pacing and size caps. STATUS follows
Section 9.5; the session has no single target.

### 9.7 Address migration

A session is bound to the client address it was established from.
Datagrams from a new address are considered only if they decrypt under
FS keys and carry a fresh sequence number (filling a hole or above the
highest seen); this freshness rule applies to all datagram types.
Replayed or old datagrams from a new address are dropped silently and
do not replace an existing migration candidate.

On a qualifying datagram from a new address, that address becomes
the migration candidate and the server sends a CHALLENGE datagram
(FS-sealed, 16-byte random nonce as its whole data) to it, at most
once per second per session and at most 3 challenges per candidate.
A further qualifying datagram from the same candidate address
re-challenges it: the same nonce is re-sent under a fresh
control counter, never a new nonce, and each challenge —
including one the global or control bucket then drops, or
whose write fails, since the candidate state commits before
the send — counts against the 3 and restarts the 1-second
spacing. A trigger suppressed by the spacing, the count, or
a live different candidate is consumed if it is a control
datagram (its counter is recorded, so replaying it after the
suppression lifts buys no challenge); a reliable-sequence
trigger is not consumed that way. The exception is an RST
or an ASSOCIATE datagram suppressed from an address that is
not the standing candidate: consuming it would lose the
close or the datagram for good, since the peer does not
resend either, so the exact trigger is instead recorded
un-consumed in a bounded, expiring record (the reference
server holds eight for twenty seconds, no high-water mark
or seen set advanced) and earns its deferred challenge
when the candidate slot frees, ahead of a new trigger; it
is consumed and stashed only then, and applied once on
proof like any other stashed trigger. A proven migration
discards other addresses' records. A datagram that did issue
a challenge is remembered: replaying it from another
address, or after the candidate window closes, buys no
second challenge, but the same candidate re-presenting its
trigger while its window stands is the re-challenge above —
a lost CHALLENGE is recovered by the client's ordinary
retransmission of that datagram, with the same nonce, under
the same spacing and count bounds. The server also re-sends
the standing challenge on its own tick under the same
spacing and count, sized against the datagram that earned
it: candidate state commits before the send, so a challenge
the global or control bucket drops, or the path loses,
otherwise consumes its trigger with no retry, and a consumed
RST or ASSOCIATE trigger is never re-presented. Trigger records bind the
exact candidate address that presented the trigger: a
re-challenge is that address re-presenting its own trigger,
never a later candidate replaying an earlier candidate's
datagram, and reliable types share one sequence space, so a
sequence consumed as a DATA trigger is consumed as FIN and
MUXCTRL too. Reliable-sequence triggers
(DATA, FIN, MUXCTRL) are remembered in a bounded FIFO of at
most 128 entries per session, one slot per trigger, oldest
evicted first; control triggers are consumed through per-type
counter high-water marks and occupy no FIFO slot, with the
exact consumed datagram (counter and candidate address)
remembered per type so a counter consumed on the peer path
or suppressed from another address cannot be replayed as
the standing candidate's trigger. Eviction
does not by itself make an old sequence fresh: receiver
sequence state, delivered/pending/FIN bounds, and control
counters still apply to any replay. A control trigger is
consumed as a trigger and not applied from the unproven
address, but an RST or an ASSOCIATE datagram (udp-dgram mode)
from the standing candidate — whether it issued the challenge
or was suppressed by spacing or count — is stashed and applied
once, in order, when PATHRESP proves the candidate: the peer
will not resend a consumed counter from the new address, so
dropping it would lose the close or the datagram, and applying
it before proof would let an unproven address inject either.
The ASSOCIATE stash is bounded (the reference server holds
eight datagrams; past the bound is ordinary UDP loss), each
stashed sequence is recorded seen at stash time so a replay
after migration forwards nothing twice, and a trigger from an
address that is not the candidate stashes nothing. Order is
kept against a stashed RST: only datagrams that preceded the
close are forwarded when the path is proven, and one stashed
after it forwards nothing. Forwarding precedes the close in
effect as well as order: destination setup and queued writes
for the forwarded datagrams settle (bounded) before the NAT
table closes under the RST, instead of the close draining
and refunding datagrams it was ordered after. The seen set itself is pruned to
the duplicate-suppression window on the stash path as on the
peer path, so suppressed triggers cannot grow it without
bound. Bulk
traffic continues to the old address. An unexpired candidate
is not replaced
by a different address. Its expiry is 10 seconds from the
first challenge and is not extended by re-challenges, so a
candidate cannot hold the slot past that window however the
3 challenges are spaced; a PATHRESP at or after expiry does
not move the session. After expiry the candidate and its challenge
count are cleared and a later qualifying datagram, from the
same or another address, may start a new candidacy with a
fresh nonce. Per-address session accounting follows the
peer: on migration the old address count is decremented and the new
one incremented. The client answers with PATHRESP echoing the nonce
under FS keys from the candidate address; only a fresh PATHRESP
with a matching nonce before expiry, arriving from the
candidate address itself, moves the session peer address,
and congestion window and RTT estimates reset. A PATHRESP
that answers the standing challenge but arrives from any
other address, the established peer included, is rejected
and consumes its counter, so the same datagram relayed in
from the candidate address afterwards reads as a replay
rather than proving that path; a later answer carries a
fresh counter. The exempt-bucket
balance carries over and the confirming ACK charges it exactly
once instead of waiting for the gate, bounded to one smallest
packet of debt: it charges only from a non-negative balance, and
a migration confirming while that debt is unpaid defers its ACK
to the tick retry, so repeated migrations cannot mint exempt
tokens or skim a waiting lane's reserve by more than one packet
per migration at the challenge rate; the droppable share balance
carries over on the same terms, clamped to the share burst
at the rate that survives the reset, so a maximum-size
share gate stays reachable at a slow refill rate and
repeated migrations cannot mint share tokens past the
burst. A measured rate estimate below the
probe rate carries over as a ceiling until fresh samples prove
the new path faster (bounded growth), rather than resetting to
the probe rate on every migration; an estimate at or above the
probe rate still resets to the probe rate. The client never
moves its pinned server address on its own; if the server address
changes, the client re-establishes the session.

### 9.8 udp-mux mode

A udp-mux session is a reliable ordered byte stream with exactly the
datagram format, reliability, congestion control, migration and
amplification rules of Sections 9.1–9.7, carrying mux frames
(Section 7) instead of one target's bytes. Each frame is prefixed
with its total length:

```
len u16 || frame        (len counts the frame only, 8..8192)
```

A length outside [8, 8192] is a protocol violation and closes the
session, since the byte stream cannot resynchronize. Frame data is
capped at 8184 bytes, as on the TCP carrier. The hello target is
unused (empty); streams are established by SYN frames and dialed
under the same caps, rate limits and address policy as TCP mux.
Ticket rules are unchanged from udp-stream; RETRY-cookie rules
are unchanged: a cookie never permits early dialing, early
server-to-client data, or pre-proof SYN dialing in any mode —
only `earlyAccepted`=1
(a fresh nonce with a valid ticket) or FS proof does
(Section 5.3).

Mux control frames ride out of band in MUXCTRL datagrams (type 11)
once FS keys are proven, so credit and stream-state frames are
never queued behind a data-sequence hole or a bulk byte-stream
backlog: client-to-server SYN, RST, WIN, PING and PONG;
server-to-client SYNACK, SYNFAIL, WIN, PING, PONG and RST. DATA,
FIN and UDPDG frames stay in the byte stream. A MUXCTRL payload is
the 24-byte reliability prefix (Section 9.2) followed by whole
length-prefixed frames (`len u16 || frame`, at most 1200 frame
bytes per datagram; a frame is never split across datagrams). Any
other frame type in MUXCTRL, a frame type sent by the wrong side,
or a malformed length prefix is a protocol violation and closes
the session; nothing from that datagram is dispatched. MUXCTRL is
FS-only: it is never sent or accepted under early keys, so control
frames generated before FS proof (an early SYNACK or SYNFAIL) ride
the byte stream as early DATA within the Section 5.4 bounds, and
the sender switches to MUXCTRL once FS proof lands. Senders exempt
MUXCTRL from pacing and the inflight window within the aggregate
pacing-exempt budget of Section 9.4,
with unacknowledged MUXCTRL volume bounded (reference: 128
datagrams / 64 KiB on-wire, header, prefix, tag, and padding
included; droppable frames such as WIN, PING, and PONG stop at
the half bound, 64 datagrams / 32 KiB on-wire, reserving the rest
for essential frames, apart from the single owed WIN first-turn
packet of Section 9.4, and at either bound they are shed or
coalesced, WIN credit is held for re-grant, and
essential SYNACK/SYNFAIL/RST frames shed to a bounded retry queue
(reference: 768 entries, three per stream slot, oldest RST then
SYNFAIL then SYNACK evicted, an evicted SYNACK killing its stream
honestly) rather than failing the trunk or queueing without limit;
retry entries carry their stream incarnation and are dropped, never
delivered, if the stream id has been reused, and shed WIN credit is
re-granted only after any held SYNACK for that stream), and
retransmit due MUXCTRL ahead of due data. A shed essential frame
carries a 30-second deadline from its original shed (reference):
coalescing a duplicate into a retry entry keeps the earliest shed
time, and at the server the deadline is preserved through flush
admission into an unacknowledged packet and through coalescing
behind an earlier packet carrying the same frame, until that
packet is acknowledged; a frame still unacknowledged past the
deadline closes the session rather than leaving stream state
half-delivered. In the reference server,
essential stream state bypasses the writer's control-gather spacing
behind pending data, with a reserved WIN/PING/PONG share riding
the same
gather so sustained essential traffic cannot starve credit return
or keepalive replies; essential retry flush is bounded per tick in
shed order. While essential frames or held WIN credit wait, the
reference server packs droppable frames only up to the budget
currently available instead of filling a maximum-size packet
that then sheds whole for want of the full share charge
(Section 9.4). Essential coalescing and in-flight duplicate
suppression are incarnation-specific on both endpoints, and queued
or parked client SYN/RST/WIN frames carry incarnation identity so
a reused stream id never receives stale state. A sender does not
sequence MUXCTRL after its FIN: the peer's cumulative ACK stops at
the FIN, so such a packet could never be acknowledged.

The same bounds apply at the client, with its own essential set.
Client essential frames are SYN and RST; WIN, PING, and PONG are
droppable there as at the server. Unacknowledged MUXCTRL volume is
bounded at the client as at the server (reference: 128 datagrams /
64 KiB on-wire), and droppable WIN credit must not push that
unacknowledged volume past its half bound (64 datagrams / 32 KiB
on-wire): at or above either half, new WIN credit is held and
coalesced for re-grant instead of being sequenced, so credit
return cannot crowd out the essential
frames and retransmissions that drain the volume. The one exception
is a single owed WIN first-turn packet (Section 9.4), which may
cross the half bound once so a gated retransmission waiting on that
WIN send can progress; the full bound and the token and share
gates still apply, and further WIN waits for acknowledgements to
drain volume below the half bound. Client essential SYN and RST
frames that cannot be sequenced at once — bound reached, pacing
gate closed — are not silently dropped: they shed to a bounded
essential retry queue, incarnation-checked at emission exactly as
at the server, flushed in shed order within the pacing-exempt
budget, and a new essential frame queues behind waiting retry
entries instead of bypassing them. The client applies the same
30-second deadline from the original shed, earliest shed time
kept on coalescing, checked as retry entries are flushed; past
it the trunk is closed rather than kept half-alive with stream
state the peer never received. Overflow of that queue fails
the affected stream honestly (a shed SYN that is evicted fails its
stream rather than leaving it pending forever; an evicted RST
leaves the peer to recover by timeout or a later frame), and never
tears down the trunk. Held WIN credit is re-granted only after any
held SYN for that stream has been emitted, mirroring the server's
SYNACK ordering.

Pre-FS-proof frames, exactly: mux frames can only arrive early as
the stream bytes of early DATA datagrams. Such datagrams are
delivered to the frame demultiplexer only under early acceptance
(fresh nonce plus valid ticket, Section 5.3); in every other case —
no ticket, stale nonce, or a valid RETRY cookie without a ticket —
early DATA datagrams are dropped whole, before demultiplexing, so
their SYN frames are never seen, queued, or answered. A cookie
authorizes session establishment and amplification validation, never
pre-FS SYN dialing. Frames that are delivered early are processed
normally: SYN dials (subject to caps and address policy), DATA for a
pending stream parks under Section 7.2, and SYNACK/SYNFAIL may be
sent back under early keys within the early bounds. As defense in
depth, a SYN that reaches the demultiplexer while neither FS proof
nor early acceptance holds is answered SYNFAIL (general) and not
dialed or queued. Early bounds (Section 5.4) count the frame-stream
bytes of early DATA datagrams — length prefixes and frame headers
included, the 24-byte reliability prefix excluded — against the
16 KiB / 64-datagram caps and the Section 5.4 time window (earlier
of 3 seconds from the hello and 2 seconds after the reply), in each
direction. The client
learns from `earlyAccepted` in the reply whether its early frames
were acted on: if 0, it re-sends the same frame-stream bytes under
FS keys reusing the same stream sequence numbers (Section 5.4), and
the server's shared delivered-set deduplicates anything that did
arrive early, so no SYN is dialed twice. The reference client sends
no early frames at all: it establishes the session, proves FS keys,
and only then sends SYN, so a cold trunk costs one handshake round
trip and a warm trunk costs none. A replay of a hello whose nonce
the server has already recorded never re-dials (Section 5.3 states
the exact bound, including the first-presentation case).

STATUS follows Section 9.5 with an empty target: the server sends
STATUS 0 as soon as the session is established (before any SYN),
and re-sends it, rate-limited to once per 50 ms, in response to a
client STATUS request (exactly one zero byte). STATUS 0 in udp-mux
means only "session established"; it never reports a target dial,
and per-stream results ride SYNACK/SYNFAIL. A client that sends a
STATUS request before FS proof gets no dial from it; the request
itself, if FS-sealed and well-formed (exactly one zero byte, fresh
counter), is FS proof, and a malformed one proves nothing
(Section 5.4). Keepalive is the mux
PING/PONG of Section 7.5 plus the UDP session idle rules; session
failure tears down all its streams and associations, and a client
pool replaces the session lazily. UDP ASSOCIATE rides UDPDG frames
(Section 12), one NAT table per session.

## 10. Status and reason codes

STATUS records, STATUS datagrams, and SYNFAIL reasons use one code
space:

| Code | Meaning |
|------|---------|
| 0 | ok |
| 1 | general failure |
| 2 | not allowed (target address blocked by policy) |
| 3 | network unreachable |
| 4 | host unreachable / name resolution failure |
| 5 | connection refused |
| 6 | timeout |

A received code outside 0–6 is clamped before use: the reference
client maps any code below 1 or above 6 to 1 (general failure) when
reporting a failure, so an out-of-range code can never be mistaken
for success. Senders must only emit 0–6.

## 11. Amplification cap

Until a UDP peer is validated, total server-to-client bytes to that
peer are bounded by 3 times the bytes received from it: the server
must not send a datagram that would make cumulative sent bytes
exceed 3× cumulative credited received bytes. This is a bound on
the ratio, not a promise that 3× is always available — rate limits,
early bounds, and pacing may send less, and it is a bound, not zero
amplification: an unvalidated peer can still elicit up to three
bytes per credited byte, which is why the handshake rate limit
also applies. A peer here is one destination address and port:
credit earned from one address or port does not authorize sends to
another, and validation does not transfer across a port change.
Received bytes earn credit only when a datagram is accepted into
the session: authenticated (AEAD verifies), length-valid, not a
replay or duplicate, and actually processed or buffered for
delivery. Undecryptable, malformed, duplicate, replayed, or
dropped-without-processing datagrams — including early DATA
dropped because early acceptance did not hold — earn no credit, so
replaying captured datagrams cannot inflate the allowance. Credit
and charges are the actual wire lengths, shaped padding included:
the hello counts once at its actual drawn total (Section 9.3),
repeated hellos add no credit, and the reply is charged at its
actual `92 + padLen` length (Section 3.2). That reply length is
also capped within three times the hello datagram on its own
(Section 3.2), but that per-datagram cap is not an allowance: the
cumulative bound governs, and reply, early data, STATUS, and ACKs
together must fit inside it. A RETRY is sent before any session
exists, is charged against no session credit, and is capped at
the length of the hello that triggered it (Section 3.5), so each
RETRY is at most 1:1 reflection of its triggering datagram;
repeated spoofed hellos can each elicit one, bounded by the
per-address handshake rate limit, not by this cap. That rate limit
is charged before a hello takes a queue slot, so a flood cannot
fill the handshake queue with datagrams that will only be refused
afterwards. A reply resend is charged to, and sent to, the
session's current peer address and port; a resend request arriving
from any other address earns no resend on the original peer's
allowance.
Credit is cumulative for the session's unvalidated phase and is not
refunded. Sent bytes count every datagram type at full actual wire
length: reply, DATA, ACK, STATUS, RST, CHALLENGE, and NAT replies,
including retransmissions and reply resends; no lane — essential
retry, STATUS/RST, or reply resend included — bypasses the cap.
A peer becomes validated by presenting a valid RETRY cookie
whose presentation consumes it exactly once — a fresh
nonce, or one whose freshness is unknown because the nonce
cache is full and whose consumption was recorded — or by
FS proof (Section 5.4); a ticket alone does not validate,
neither does an issuance bound to another address or an
unknown presentation the saturated consumed filter could
not record, and neither does a consumed cookie replayed
beside a valid ticket, so a ticket early dial still sends
its early data
inside the cap. The
datagram that itself carries the valid cookie or the FS proof
validates the peer on receipt, after verification; sends after
that point are outside the cap, sends before it were not. Stream
data beyond the cap stays queued in the sender buffer (bounded by
the 2 MiB unacknowledged cap) rather than sent, and control beyond
the cap is deferred or dropped under its own rules rather than
sent over it; NAT replies beyond the cap are dropped, not queued.
Address migration does not move validation: a candidate address is
an unvalidated peer, bulk traffic keeps going to the old address,
and a CHALLENGE to the candidate is never larger than the datagram
that triggered it and is bounded by the challenge rate and count
limits of Section 9.7, until a valid PATHRESP validates the new
address. Amplification credit is per peer address: a completed
migration resets the received/sent accounting to the new address,
and DATA earns credit only when accepted (within the reorder cap,
before FIN, not a replay); replays past the cap earn at most a
rate-limited ACK.

## 12. UDP ASSOCIATE

A client may relay UDP datagrams for an application (SOCKS5 UDP
ASSOCIATE) over four carriers:

- mux mode: UDPDG frames on a TCP trunk (sid 0);
- udp-mux mode: UDPDG frames on a UDP session trunk (sid 0);
- single mode: UDPDG records, with an empty target (Section 6.2);
- udp-dgram mode: UDPDG datagrams (Section 9.6).

In all carriers the payload is `atyp || addr || port || payload`. On
the mux carrier, UDPDG frames use sid 0 and are demultiplexed by
frame type alone: one NAT table exists per trunk, shared by every
association the client runs over that trunk, and replies are not
tagged per association. A reply is identified only by its source
address, and a domain destination's replies carry the resolved
IP, which the client cannot predict — resolving the name
locally is not equivalent, since the server's resolution is
the one that decides where the datagram went. The reference
client therefore admits a mux destination only when its
replies cannot be confused with another association's live
destination on the same trunk: destinations canonicalize first
(an IPv4-mapped IPv6 literal, a domain-form IP literal, and the
plain IPv4 form are one destination; a domain name is
case-insensitive with one trailing root dot stripped), and a
datagram is refused locally, before sending, when another
association holds the same canonical address and port, or any
destination at the same port where either side is a domain
name, since the name may resolve to the other side's address.
The refused datagram succeeds once the conflicting destination
expires; an ended association's destination tombstones until
expiry, keeping its cap slot and blocking conflicting claims
while the server destination may still be live, though
re-admitting that same destination reuses its slot. A reply is delivered only
when exactly one association could own it — an exact canonical
IP match, or a live domain destination at the reply's port —
and delivery refreshes that destination's routing entry, so
reply traffic alone keeps it live. A reply matching several
domain destinations of one association at its port, with no
exact match, still delivers to that association but refreshes
none of them: only one earned the refresh, and refreshing all
would hold each past its own traffic. A reply matching no live
destination is dropped even when the trunk carries a single
association: it may be a stale reply to a destination an
earlier association held on that trunk, and the sole current
association never sent to its source. The client's routing
entry expires 125 seconds after its last traffic, a few
seconds past the server destination expiry below, so a reply
queued at the server just before that expiry still finds its
entry when it reaches the client. Admission records the
destination before sending, so a reply can never arrive ahead
of its entry, but the entry refreshes again at the wire send:
a datagram that waits in the writer queues past five seconds —
the margin between the two expiries — drops at emission with
its admission rolled back, since the server would otherwise
refresh its destination long after admission and hold it past
the routing entry for another association to claim, and a
queued-then-dropped datagram leaves no refresh standing.
Admission custody is chain-aware: several admissions of one
destination settle together, restoring the entry that stood
before the chain only when every note rolls back with no
commit among them. Each note settles exactly once, on its
commit, acknowledgement release, or rollback, so a
successful datagram closes its chain and the next
admission snapshots a fresh base. A note's commit is
provisional until its carrier reaches the wire or is
acknowledged: unholding a failed carrier clears that
provisional commit with the hold, so the admission rolls
back on the usual terms, and only a wire- or
acknowledgement-proven commit stands as a refresh of the
routing entry; a double rollback, a
rollback after success, and a stale settlement against a
re-admitted entry settle nothing again and move no other
note's pending count. On the TCP carrier the entry holds
against expiry while the batch write blocks and refreshes
at completion. On the udp-mux carrier, backlog acceptance
is not the wire send: the carrier packets hold the routing
entry against expiry while unacknowledged, the packet's
actual send commits it, and the acknowledgement refreshes
it again, so a failed send refreshes nothing and the entry
cannot expire and free the destination for another
association while the server destination behind a late
send is still live. Holds are generation-bound: a packet
still unacknowledged when its association ends and the
destination is re-admitted, even by another association,
carries its hold as a stale hold of the earlier
generation, the entry prunes only when both current and
stale holds reach zero, and the old acknowledgement
releases only its own stale hold, refreshing the entry
and the base a rollback would restore, without settling
or committing the newer chain. A server reply refresh is capped at
its queue-age bound, so a blocked carrier write cannot
extend the destination past the client's entry.
The routing table holds at most 64 destinations, matching the
server NAT cap: a new destination at the cap is refused
locally while the standing entries are live, and only an
expired entry frees a slot. Evicting a live entry would free
its destination for another association to claim into the
still-live server NAT entry, and the first association's
replies would then deliver to the claimant.
Single-mode and
udp-dgram associations each own their session and NAT table
and need no such admission.

The server maintains a NAT table per association (per trunk, on mux)
mapping destination addresses to connected UDP sockets, keyed
by the same canonical form: spelling aliases of one destination
share one entry, one destination slot, and one global target
charge, while a domain name and the address it resolves to stay
separate entries, since resolution is not known at key time and
may change. Destination
names are resolved by the server; address policy (Section 8) applies
to resolved addresses, and a datagram whose destination is blocked,
unresolvable, or over a cap is silently dropped — ASSOCIATE has no
per-datagram error reply. At most 64 destinations per table are
held; a destination expires 120 seconds after its last traffic
in either direction, and the expiry deadline is that instant
itself, not a fresh window from whenever the reply pump last
woke. Only a datagram that reaches the wire — outbound toward
the destination, or as a reply toward the client — refreshes
that instant: queue acceptance is not traffic the peer can
observe, and a datagram dropped for a cap, pacing, size, or a
full queue, or queued then dropped, never reaches the peer;
refreshing on it would keep the destination alive past the
client's routing entry, so later replies would arrive with no
entry to route them by. A datagram or reply that waits in a
queue past five seconds drops instead of going out stale, on
the same margin as the client, and expiry does not reap a
destination under a queued write still inside that bound.
The destination write itself completes by that bound from
queue acceptance, so its refresh cannot land past the
margin either. A destination that never carries wire
traffic in either direction — its queued datagrams all
dropped or failed — expires shortly after creation instead
of holding its slot for the full idle window on the
creation stamp; a later datagram recreates it.
Replies
carry the source as an IP-literal address in the same
encoding, unmapped; a domain destination's replies are addressed
by its resolved IP, not by the name.

Maximum payload per datagram, by carrier (address encoding not
counted): mux 8165 bytes, single 16365 bytes, udp-dgram 1218 bytes.
These are the carrier data cap minus the largest address encoding
(19 bytes, IPv6): 8184 − 19, 16384 − 19, and for udp-dgram
1280 − 25 header − 16 tag − 2 dlen − 19. With a shorter address
encoding the payload may use the saved bytes up to the carrier cap.
Larger datagrams are dropped, not fragmented; empty payloads are
dropped in both directions, at the client as at the server: an
empty client datagram creates no destination and is not
forwarded, an address-only datagram forwards nothing, pins
nothing, and spends no pacing tokens, and an empty reply
datagram from a destination is not relayed to the client and
does not refresh that destination's idle expiry. Neither empty
form consumes the association allowance below, counts as
meaningful activity, refreshes a session, stream, or NAT
destination idle timer, or stands as forward-secret proof; an
address-only UDPDG is malformed for ASSOCIATE purposes even
when its address parses (Section 7.1).

Each association is rate-limited by a token bucket at the configured
UDP ceiling, shared between inbound and outbound datagrams (one
bucket, not one per direction; reference burst is 10 ms of the
ceiling clamped to [8 KiB, 64 KiB], charged at wire size including
address and framing overhead). Only a datagram that reaches
the wire, forwarded toward the destination or sent as a reply
toward the client, stays charged: gathering or queueing a
reply settles neither its charge nor its destination refresh:
both commit at the first successful wire send, not at
packetization into the reliable session, so a packet dropped
pre-wire and queued for retransmit has refreshed nothing,
and every drop after queueing — age at
emission, a stale or shed frame, a carrier failure — refunds
the charge exactly once. On a TCP carrier a partial write
charges by the bytes written: records the write reached
commit, records past the written prefix refund, and a
single-record reply commits when any byte of it reached the
wire. A
datagram dropped for an empty or oversize payload, a blocked or
unresolvable destination, a destination/pending/write-queue cap,
or a closed table burns no allowance; a destination refused
without resolution, a blocked address literal or an invalid
hostname, is refused before the pacing charge, the
destination slot, and the global target charge, on the same
terms as the dial rate charge (Section 8), so a burst of
such datagrams cannot pace out or crowd out datagrams that
would have been forwarded. A datagram charged
while its destination was being set up is refunded when setup
fails (dial rate or admission, resolution, blocked destination,
dial error), when a pending or write queue drops it, when the
table closes under it, or when the destination write fails; a
reply dropped at the queue or on send is likewise refunded.
The client's ASSOCIATE pacing bucket follows the same rule:
tokens consumed for a datagram then dropped — oversize, a full
droppable queue, no pinned client — are refunded, so dropped
traffic cannot drain the bucket and pace out datagrams that
would have been forwarded. Excess datagrams are dropped.
Replies have no priority over other traffic on the carrier and are
subject to the same pacing and, on UDP, the amplification cap
(Section 11). NAT destinations count against the server's global
target budget and are released on expiry or association close.
Carrier failure terminates the association; datagrams are not
silently blackholed.

## 13. Error behavior

Invalid input is handled without protocol error messages:

- A hello with a wire version other than 0x05, an invalid
  transport/mode combination, a bad tag, or an invalid ephemeral is
  silently dropped (UDP) or the connection is closed (TCP). The
  reference server may log a differing wire-version byte,
  rate-limited (at most once per minute per transport), on both
  transports — but only for a complete hello whose tag verifies
  under a configured PSK, with a transport/mode combination valid
  for that transport and framing that parses to its exact length.
  The presence of that log line is therefore authenticated
  evidence that a PSK-holding peer (or a replay of its captured
  hello) presented another wire version; arbitrary or crafted
  traffic carrying a foreign version byte is never logged as a
  version mismatch. Its absence proves nothing: the rate limit
  can suppress the genuine entry, and a hello that never reaches
  the server logs nothing, so a missing line does not distinguish
  a version mismatch from a blocked port. A same-version framing
  mismatch (Section 15) fails parsing or authentication and is
  not distinguishable as a version mismatch in the log.
- A record or datagram that fails AEAD decryption, exceeds size caps,
  has non-zero padding, or violates frame rules closes the connection
  or session, or resets the affected stream where Section 7 defines
  stream-level handling. Shaped handshake padding (hello, reply,
  RETRY, and the UDP hello plaintext, Sections 3.1 and 5.2) is the
  exception: it is not zero padding and its content is not checked
  beyond the length rules of those sections.
- No plaintext error text is sent at any stage. Dial outcomes are
  reported only through STATUS and SYNFAIL codes inside the encrypted
  channel.

Session limits enforced by the server include: handshake completion
within 10 seconds of connection acceptance — one absolute deadline
covering the hello read, the reply write, and the FS proof, with the
unauthenticated-handshake slot held until that proof, since a hello
tag alone can be a captured hello replayed without the ephemeral —
at most 1024 concurrent TCP connections, 256 concurrent
unauthenticated handshakes globally and 32 per per-address key
(below), 4096 UDP sessions globally and 256 per per-address key,
and global budgets for streams (4096), queued bytes (64 MiB),
target connections (8192), and concurrent dials (256). Excess
work is refused with a STATUS or SYNFAIL code, or dropped on UDP.
At most 64 PSKs may be configured, and a duplicate PSK is
refused from every source. An explicitly empty `-config`
value is fatal; only an unset flag auto-discovers.

Per-address limits key on a per-address key derived from the
client address exactly as follows: IPv4-mapped IPv6 forms are
unmapped first; an IPv4 address keys on the exact address; an
IPv6 address keys on its first 64 bits — the whole /64 prefix,
host bits ignored. Every per-address limit uses that one key:
the handshake, dial, and reply-resend rate buckets; the
unauthenticated-handshake count (32) and the UDP session count
(256); and the queued-byte and admission-reservation accounting
(24 MiB queued per key, Section 7.3). Rotating source addresses
inside one IPv6 /64 therefore earns no fresh allowance — the
whole /64 shares one bucket and one set of counts — while
rotating across distinct /64 prefixes (or distinct IPv4
addresses) does, so only the global budgets bound an attacker
who controls many prefixes. Ticket and cookie binding are not
per-address limits and do not use this key: they bind the exact
address (Section 3.4), so a ticket does not verify from another
address in its /64 even though that address shares the rate
allowance. Address migration re-keys session accounting to the
new address's key, subject to that key's caps.

Other enforced caps, for completeness (reference server unless a
client bound is named; per-address means per per-address key,
above): nonce cache 262144 entries / 130 s with unconsumed
RETRY issuance capped at three quarters of it and partitioned
Bloom tombstones standing 130–195 s past overflow, adds per
65-second generation capped at the cache size (Section 5.3);
migration reliable-trigger memory 128 entries per session
(Section 9.7); early
data 16 KiB / 64 datagrams and the earlier of 3 s from the hello
and 2 s after the reply, per direction (Section 5.4); hello
padding receiver framing bound 1024 bytes, reply padding at
most 590 bytes (16-byte minimum on TCP only), record and
datagram zero padding at most 512 bytes (Sections 3.1, 3.2,
6.1, 9.1); mux 256
streams per trunk, 64 pending streams, 64 KiB parked per pending
stream before SYNACK in at most 1024 queue chunks (Section 7.2),
256 KiB outbound queue per stream, 4096 chunks
per queue, 18 MiB queued per trunk / 24 MiB per per-address key /
64 MiB global queued, admission reservations 16 MiB inbound /
2 MiB outbound per trunk, 16 MiB / 8 MiB per key, 48 MiB / 16 MiB
global, 128 control frames queued per trunk of which droppable
frames may fill at most 64, 4096 retained stream generations per
trunk, RST and SYNFAIL emission at most 100/s per trunk, empty
DATA flood over 1000/s closes the trunk; UDP unacknowledged
data capped at the larger of 2 MiB and 1.5× the estimated
bandwidth-delay product, at most 32 MiB, with the datagram
count scaled likewise between 1024 and 65536 (Section 9.4),
delivery queue 64 MiB, out-of-order
(reorder) cap 8192 datagrams / an advertised receive window
(`rwnd`) scaling with proven receive BDP from 512 KiB to
64 MiB at the reference server (the Go client's window
scales from 2 MiB to 16 MiB),
unacknowledged MUXCTRL
128 datagrams / 64 KiB, UDPDG duplicate-suppression window 1024
counter units, aggregate server control datagrams 4 MiB/s with a
256 KiB burst, plus the configured per-session and global UDP
ceilings; ASSOCIATE 64 destinations per table, 8 pending
datagrams / 32 KiB per destination while it resolves, 32 queued
writes per destination, 120 s idle expiry (Section 12); DNS
cache 10000 entries / 60 s, 1024 concurrent lookups, retained
resolved list 32 addresses per family and dial set 4 (Section 8);
handshake rate burst 240 refill 80/s per key, dial rate burst
300 refill 60/s per key and burst 1500 refill 300/s globally,
reply-resend rate burst 20 refill 5/s per key (and at most 10
resends per session, Section 9.3), session-datagram queue
admission burst 16384 refill 65536/s per source key after a
plaintext shape check, and non-peer datagrams to one
session burst 64 refill 32/s per session and source key
before inbox admission, each rate-bucket map holding
at most 10000 keys with further keys sharing one overflow bucket
until a full bucket is evicted, so key flooding cannot reset a
victim's allowance; config file read bound 64 KiB at the server
and 1 MiB at both clients.

Client transport selection `auto` is a client-side race, not a wire
feature: the client starts a TCP leg and a UDP leg concurrently,
keeps the first that completes establishment, and tears the loser
down. The legs depend on the request and the mux setting. For a
stream (CONNECT) with mux on, TCP mux races udp-mux; with mux off,
single races udp-stream. For UDP ASSOCIATE with mux on, a TCP mux
trunk races a udp-mux trunk and the winner carries UDPDG frames
(Section 12); with mux off, a single-mode session with an empty
target races a udp-dgram session. A leg that fails does not fail
the request while the other leg can still succeed; the request
fails only when both legs fail. For CONNECT both legs may dial
the target, so the target can see two connections, one of which
is closed immediately; applications with non-idempotent first
bytes should pick a transport explicitly. For ASSOCIATE the loser
may have created a session and NAT state at the server, which its
teardown releases; datagrams are sent only on the winning
carrier.

## 14. Security properties

- Session keys are derived from an ephemeral X25519 exchange bound to
  the full handshake transcript and the PSK. Compromise of the PSK
  after a session does not decrypt that session's FS traffic.
- Directions use separate keys and IVs; a message reflected to its
  sender does not decrypt.
- Associated data binds version, transport, mode, direction, type,
  sequence number, and session id to every ciphertext.
- Early data has no forward secrecy and is bounded as specified in
  Section 5.4. Replay protection rests on the nonce cache plus
  ticket expiry as specified in Section 5.3, with the one bounded
  UDP cookie exception stated there.
- Zeroization covers the retained raw copies of key material
  the implementation holds (ephemeral private keys, shared
  secret, and derived key bytes), overwritten when the keys
  retire. IV copies are not uniformly overwritten, and AEAD
  cipher state derived from those keys is not wiped; both are
  dropped and live until garbage collection. Retirement bars
  further sealing or opening under the retired keys whether
  or not the cipher state has been collected.
- Holders of different PSKs cannot decrypt or forge each other's
  traffic, including early data.
- Handshake sizes and padding shape are drawn from distributions
  common to every PSK (Section 3.1), so sampled hello, reply, and
  RETRY sizes and padding ratios do not link connections to one
  PSK or deployment across client addresses. That is the limit
  of the property: the plaintext handshake fields listed in
  Section 3.1 remain visible, and the ticket chain — `ticket'`
  minted in one reply, presented as `ticket` in the next hello,
  with `earlyAccepted` confirming valid presentation — lets a
  passive observer of the handshake path deterministically link
  a client's successive sessions, across address changes, for as
  long as the chain continues. Traffic volume and timing are
  not hidden either.
- Reference-implementation log redaction is at parity across
  the server and the Go client: a secret-shaped config or PSK
  path — credential material standing where a path belongs,
  joined or split by separators or across path components —
  is refused or reported only as redacted, never echoed, and
  an unrecognized `SPECTER_*` environment name carrying hex
  material, joined or separator-split, is omitted from the
  unknown-variable warning on the same terms at both ends,
  with values never logged. Configured addresses and paths
  are likewise never quoted raw in startup or fatal logs.
- Reference-implementation file handling: the server judges trust
  before opening its config or PSK file for reading — ancestors,
  symlink components, owner, and mode first, an untrusted path
  refused without opening whatever it currently names, and the
  file then opened required to be the inode those checks judged.
  In its POSIX ACL verdict a named-user grant to root, to the
  file's owner, or to the server's effective user is not access
  beyond the owner, while group grants count whoever the group
  is, the root group included, owning-group and named-group
  entries alike, at their stored permission bits even when the
  ACL mask currently suppresses them; an incomplete POSIX ACL
  record, missing the owner, owning-group, or other entry or
  a mask beside a named entry, is malformed and fails closed
  at the server and in the Go client, while the Python
  client's parser does not require those entries. An
  overlayfs ancestor directory is judged at the server and
  in the Go client on whether it can replace the trusted
  child entry on the path — owner, mode bits, the sticky
  bit over that child, and the ACL record the overlay
  surfaces — instead of failing closed on the filesystem
  class alone; an execute-only overlayfs ancestor fails
  closed sticky or not, since the NFSv4 presence check
  needs a readable handle and a delete-child grant from
  the upper filesystem is bounded by neither mode nor
  sticky bit, while a readable one is judged by that
  check itself. That readable verdict trusts the ACL
  record the overlay surfaces: a grant on the upper
  filesystem the overlay does not surface cannot be seen
  through it, so where that residual matters the remedy
  is the same move to a known local filesystem, with no
  separate opt-out switch. The file itself and its immediate parent on
  overlayfs, and an ancestor on any other unverifiable
  filesystem, still fail closed, and the Python client
  counts an overlayfs ancestor as accessible beyond its
  owner. On a Unix
  that is neither Linux nor macOS, neither client can read
  platform ACLs here and the broad-access verdict fails
  closed unconditionally, refusing auto-created files
  instead of creating them unchecked. On Windows both clients'
  broad-access verdict includes the mandatory integrity label: a
  label below medium integrity or without the no-write-up policy
  is accessible beyond its owner, a malformed label, an unknown
  label policy, or more than one applicable label fails closed,
  and no label is the implicit medium label. Both clients'
  Windows config migration creates its temp file with the
  original owner, group, DACL, and mandatory label applied and
  the DACL-protected and SACL-protected bits set on the copied
  descriptor, and verifies that descriptor exactly, the
  protected bits of a present DACL or SACL included, before any
  config bytes are written.

## 15. Versioning and compatibility

Wire version 0x05 is the only wire version defined by this
specification. (The wire version byte is not the release version:
releases 4.0.0 and later all speak wire 0x05.) Earlier wire versions
(0x03, 0x04) are silently rejected; there is no version negotiation
and no automatic fallback. Client and server must both implement
wire version 0x05 to interoperate. The mode and
transport are authenticated in the hello, so a session cannot be
moved to a different mode by network input. The padded
handshake with PSK-independent size distributions (Section 3.1)
was added in 4.1.0 under the same wire
version byte: a 4.1.0 client and a pre-4.1.0 server (or vice versa)
do not interoperate, because the padded hello/reply framing differs;
both ends must be 4.1.0 or later. That mismatch is silent on the
wire and in the server log: it presents as a handshake timeout,
not as a logged version rejection, because the version byte
matches and only framing or authentication fails. The SYN
initial-window trailer (Section 7.3) is likewise a same-version
addition: a peer that predates it parses the target address and
finds four trailing bytes it does not accept, so it answers that
stream with RST and dials nothing for it. The reset is
per-stream — the trunk and its other streams are unaffected, and
no SYNFAIL is owed — and a SYN with no trailer, the only form such
a peer accepts, means the fixed 1 MiB initial window there as
here. The udp-mux mode (0x05) was added in 4.1.0: a
pre-4.1.0 server treats it as an invalid combination and silently
drops the hello, and the client must fail that connection honestly
rather than falling back to another mode on its own.

## Appendix A. Test vectors

Deterministic vectors for the key schedule, AEAD construction, and
hello layout. These are KDF/AEAD/framing vectors, not a full
handshake transcript: `shared` and the ephemerals are fixed inputs,
not a real X25519 exchange, and ticket/cookie issuance (which needs
server-held keys and time) is not covered. All values hex, lowercase.

Inputs:

```
PSK          = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
transport    = 02 (UDP), mode = 05 (udp-mux)
random       = 0304
nonce        = 101112131415161718191a1b1c1d1e1f
ephC         = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
ticket       = 24 zero bytes
ephS         = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
shared       = 606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
sid          = 808182838485868788898a8b8c8d8e8f
```

The hello below uses a fixed `padLen` of 128 (inside the common
16–590 draw range of Section 3.1; the vector fixes the draw so
the bytes are deterministic), so
`padLenMasked = 128 XOR 0x1011 = 0x1091`, and its shaped padding
is the fixed 128 bytes at the end of `helloC` (one-bit ratio
0.507). `helloC` is 207 bytes; with the tag, the complete hello
is 223 bytes.

Hello layout (Section 3.1) and tag:

```
helloC = 05020510910304101112131415161718191a1b1c1d1e1f202122232425262728
         292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000000000000000
         0000000000000000000000000000007da4b8b25f9098ce32ef2491b1953c0fe
         37c31bde6aa9588215c2b9e803f6ff3acc4ffa27f661f94afb25cae224494c39
         0d5e83cdda6e10eef2b4b32866556dbd0d9362b30c8c312120765007c5eda83f
         d5cfdc9d89116b4c938b2167831a863718977c1db7e8c852cd6cc7a519d06b78
         e23b4d81e69dec84ed92b7b85aa2dcf
tagC   = 69ebbc6ddc1b2bd65b705d49c4da04e1
```

Session keys (Section 4.1):

```
TH      = 3ba6d92bcc1b66c4209bd4f843ea7a881519644a00ba1e1170fe100ea7f847cc
PRK     = 4ed924cfefd1a3d3c1bbcd5369d43990970815d645f2e69e361f7f8a9dc34a3f
c2s key = 13f35af23b7da73ceb0af854552aeb2850c828c2053627ca9f317bbacf7a1520
c2s iv  = cacf99a98847f134a6c1c82e
s2c key = 4d9186eefcfdbddc211d703c0204043163c9d32aae9975b2344fe37f78c0da33
s2c iv  = 8809310aa53193cde9b9466e
```

Early keys (Section 4.2):

```
SHA256(helloC) = d436600067a9914e8fb67db2c340748ff58c5c9bd7e58f279fc691f1a1ce788d
EHK            = 95adf3fb6ef6b4bde19a54625f11ab20c0c11a1f545944a00e238e66781de03d
early c2s key  = 0e5b84fe18787c699c2fc29a851672a414c02276b1a6d5bb91f4a0368f9346b7
early c2s iv   = ddae8c9dc9f8b24bbc9b4b98
early s2c key  = 7756b65b36696be518f58e9e3b8784316d9824571c8b50c594c58cff1390ddca
early s2c iv   = 0ef4866b2db82f5487e67e5c
hello key      = 6ab347822ec87e8e0d5e4632cfcc94af09d4de2a708479b807e8c7ba58cad4b0
hello iv       = b9abbfb11a20057b8723adcd
```

AEAD: FS client-to-server DATA datagram, type 3, seq 1. The `data`
is 24 zero bytes (reliability prefix) followed by ASCII `hello`
(29 bytes); the AEAD plaintext is `dlen u16 || data || zero pad`
(Section 9.1) with `dlen` = 29, padded with 56 zero bytes so the
total datagram is 128 bytes (25 header + 87 plaintext + 16 tag, the
64-byte bucket rule). ChaCha20-Poly1305, nonce = c2s iv XOR seq
(Section 5.1):

```
plaintext  = 001d || 24 zero bytes || 68656c6c6f ("hello")
             || 56 zero bytes                      (87 bytes)
AD         = 737065637465722d763405020500030000000000000001
             808182838485868788898a8b8c8d8e8f
AEAD nonce = cacf99a98847f134a6c1c82f
ciphertext = 687c450bcf697df897e2de8804d8b022be47d7849f5797d39bd8df90f2d02
             1a75b3716688810372f4c228e37cf2b796c39f30f282cc5874379fe1dfe3b
             d2c9c6af69024abd4b3130b05ee736c83cbd78907a0e200d8bc68b04a3846
             6f88fe66bcf7de5643d709a
```

AEAD: initial UDP hello sealing, type 1 (HELLO), seq 0, empty target,
at a fixed total `T` of 633 (inside the common
`[max(576, need), 1214]` draw range of Section 9.3). The plaintext
is 369 bytes: `dlen` 0 plus 367 bytes of shaped padding
(Sections 5.2 and 9.3); for this vector the padding bytes are the
128-byte hello padding above repeated and truncated to 367 bytes.
Sealed under the hello key, the ciphertext is 385 bytes; first 32
and last 16 bytes:

```
AD            = 737065637465722d763405020500010000000000000000
                808182838485868788898a8b8c8d8e8f
AEAD nonce    = b9abbfb11a20057b8723adcd
ciphertext[0:32]    = 45a1e75fc9295f3486e78a6b8483137fe8050fcd6ccdd17bba02b12ddb08b2ab
ciphertext[369:385] = 961cfe05aa3c89742c8406bc1d3f5ee6
```

Framing: a mux DATA frame, sid 0x01020304, flags FIN (0x01), payload
ASCII `hi` (Section 7.1); and a domain address encoding for
`example.com:443` (Section 8):

```
mux frame = 01020304 02 01 0002 6869
address   = 03 0b 6578616d706c652e636f6d 01bb
```
