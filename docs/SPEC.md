# Specter wire protocol specification

Version 4.0.0. Wire version byte `0x05`.

This document specifies the wire format and protocol rules for
implementations of Specter 4.x. All multi-byte integers are big-endian
unless stated otherwise. `||` denotes concatenation. Sizes are in bytes.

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
A client is configured with a single PSK.

All traffic encryption uses ChaCha20-Poly1305 AEAD. Key agreement uses
X25519. Hashing uses SHA-256 and HMAC-SHA256. Key derivation uses HKDF
with SHA-256.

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

Only the four combinations above are valid. Any other combination is
invalid input (Section 13).

Target addresses are encoded as `atyp(1) || addr || port(u16)`:

| atyp | addr form |
|------|-----------|
| 1    | IPv4 address, 4 bytes |
| 3    | domain name: length byte `n` (1–255), then `n` bytes |
| 4    | IPv6 address, 16 bytes |

`port` is a u16 in network byte order. Any other `atyp` value is
invalid. An empty target is encoded as zero bytes where this
specification says the target is empty.

## 3. Handshake

### 3.1 Client hello

The client hello body `helloC` is 79 bytes:

| Field        | Size | Value |
|--------------|------|-------|
| ver          | 1    | 0x05 |
| transport    | 1    | Section 2 |
| mode         | 1    | Section 2 |
| clientRandom | 4    | random |
| nonce        | 16   | random, unique per hello |
| ephC         | 32   | client X25519 ephemeral public key |
| ticket       | 24   | Section 3.4, or 24 zero bytes if none |

The hello tag is appended:

```
tagC = HMAC-SHA256(PSK, "specter-v4 client-hello" || helloC)[0:16]
```

The complete hello is `helloC || tagC`, 95 bytes.

On TCP, the client sends the 95-byte hello first. In single mode it may
then send one early record (Section 6.3). In mux mode it sends no early
record and waits for the server reply before sending stream frames.

On UDP, the hello is sent as a HELLO datagram (Section 9.3).

### 3.2 Server reply

The server reply body is 58 bytes:

| Field         | Size | Value |
|---------------|------|-------|
| ver           | 1    | 0x05 |
| ephS          | 32   | server X25519 ephemeral public key |
| ticket'       | 24   | fresh ticket (Section 3.4) |
| earlyAccepted | 1    | 0x00 or 0x01 (Section 5.3) |

The reply tag is appended:

```
tagS = HMAC-SHA256(PSK, "specter-v4 server-hello" || helloC || sidOrEmpty || reply)[0:16]
```

`sidOrEmpty` is the 16-byte session id on UDP and zero bytes on TCP.
The complete reply is `reply || tagS`, 74 bytes. On TCP it is sent
as-is. On UDP it is sent as `sid(16) || reply || tagS || pad`, padded
with random bytes to a total of 576 bytes.

The client verifies `tagS` before using any reply field. The client
caches `ticket'` for use in later hellos to the same server.

### 3.3 Ephemeral validation

Both sides validate the peer ephemeral: an X25519 error or an all-zero
shared secret aborts the handshake before any target is dialed.
Ephemeral private keys and the shared secret are zeroized after key
derivation.

### 3.4 Tickets

A ticket is 24 bytes:

| Field    | Size | Value |
|----------|------|-------|
| issuedAt | 4    | issue time, u32, seconds |
| mac      | 16   | truncated HMAC (below) |
| reserved | 4    | zero |

```
mac = HMAC-SHA256(ticketKey,
        "ticket" || issuedAt || pskFingerprint || clientIP || mode)[0:16]
pskFingerprint = SHA256(PSK)[0:8]
```

`ticketKey` is a random key generated per server boot; tickets do not
survive a server restart. A ticket is valid when its MAC verifies, its
age is at most 120 seconds, it is not dated more than 5 seconds in the
future, and it matches the client address and mode it was issued for.
The client sends 24 zero bytes when it holds no ticket.

### 3.5 RETRY cookie (UDP)

A UDP client that presents no valid ticket is first answered with a
stateless RETRY datagram. The server allocates no session state and
dials no target in response to such a hello.

The RETRY datagram is plaintext (no session keys exist yet):

```
sid(16) || type=RETRY(1) || seq u64 (=0) || expiry u32 || cookie(32) || pad
```

padded to a total of 576 bytes. The cookie is

```
cookie = HMAC-SHA256(cookieKey,
  "cookie" || clientIP || clientPort(u16) || nonce || ephC || sid ||
  mode || SHA256(target)[0:16] || expiry)
```

under a server-held cookie key; `expiry` is 60 seconds after issue.
`clientIP` is the 4- or 16-byte address form with IPv4-mapped IPv6
addresses unmapped, in both the ticket and cookie formulas. The client re-sends the HELLO datagram with
`expiry(u32) || cookie(32)` appended after the hello AEAD ciphertext;
the total datagram size remains 576 bytes. The re-sent hello is sealed
with sequence number 1 under the hello key (Section 5.2); the first
hello uses sequence number 0. The server verifies the cookie and its
expiry before allocating state. A valid cookie proves return
routability for the purposes of Sections 5.3 and 11.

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

### 4.2 Early keys

Early keys protect first-flight data sent before the server reply is
processed:

```
EHK = HKDF(IKM=PSK, salt=nonce, info="specter-v4 early" || SHA256(helloC), length=32)
```

`EHK` is used as the PRK for HKDF-Expand with these labels:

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

Associated data is:

```
AD = "specter-v4" || ver || transport || mode || dir || type || seq u64 || sidOrEmpty
```

`dir` is 0 for client-to-server and 1 for server-to-client. For TCP
records, `type` is 0 (the record type is inside the plaintext). For
UDP datagrams, `type` is the datagram type value.

A given key and sequence number pair must never seal two different
plaintexts. Retransmissions are byte-identical copies of the original
ciphertext. Re-sealing unacknowledged early data under FS keys after
the reply uses a different key and is permitted.

### 5.2 Hello sealing

The UDP hello datagram payload and the TCP single-mode early record are
sealed under the hello key. The first hello uses sequence number 0. A
cookie-retry hello (Section 3.5) uses sequence number 1. The server
attempts sequence 0 first; if that fails and a valid cookie is
present, it attempts sequence 1.

### 5.3 Early acceptance

Early data is data sent under early or hello keys before FS keys are
proven. The server acts on an early target (dials it) and sends early
server-to-client data only when both conditions hold:

1. the hello nonce is fresh: it has not been seen before; and
2. the client presents a valid ticket or a valid RETRY cookie, or the
   transport is TCP (where a fresh nonce alone suffices).

`earlyAccepted` in the server reply reports whether early DATA will
be delivered: on TCP it is set when the nonce is fresh; on UDP it is
set only when the nonce is fresh and a valid ticket was presented. A
valid cookie permits early dialing and early server-to-client data
but does not set `earlyAccepted`; the client re-sends its early DATA
under FS keys. When neither condition set holds, the early target and
early data are not acted on; the session is still established, and
the client sends the target and data again under FS keys after the
reply. Dialing then waits for the client's FS-sealed STATUS request
(Sections 6.3, 9.5).

A replayed hello therefore never re-dials a target and early data is
never re-delivered or re-sent. This holds after ticket expiry and
after server restart.

Early acceptance covers DATA only. Early ACK, STATUS, UDPDG, and RST
messages are not acted on.

The server records a hello nonce in its nonce cache only after the
hello tag, ephemeral, and AEAD validation succeed. The cache retains
nonces for 130 seconds and holds at most 262144 entries; when full,
early acceptance is refused and the handshake proceeds without it.
Cache entries are keyed by nonce and client identity.

### 5.4 Early bounds and retirement

Each direction, early data is bounded to at most 16 KiB, 64 datagrams
(UDP), and 3 seconds. A sender that reaches a bound pauses until FS
keys are proven. If the server receives no FS-sealed message within
5 seconds of the hello, it terminates the session.

The client sends an FS-sealed ACK immediately after processing the UDP
reply or STATUS, even when it has no application data to send. The
server counts any FS-sealed datagram or record as FS proof.

On the first FS message, early and hello keys are zeroized and
messages sealed under them are rejected. Unacknowledged early data is
re-sent under FS keys.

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
| STATUS | 0x04  | dial result, 1-byte code (Section 10) |
| UDPDG  | 0x05  | ASSOCIATE datagram (Section 12) |

Maximum `data` length (`dlen`) is 8192 in mux mode and 16384 in single
mode. Padding is at most 512 bytes. The plaintext body
(`3 + dlen + pad`) is therefore at most `3 + 8192 + 512` in mux mode
and `3 + 16384 + 512` in single mode; receivers enforce these caps
before allocating. A record whose `dlen` exceeds the mode maximum is
invalid even if padding allowance would cover the excess.

Full records carry no padding. Shorter records are padded so the total
plaintext length reaches a bucket step: 64-byte steps below 1 KiB,
128-byte steps below 4 KiB, 256-byte steps at and above 4 KiB, plus a
jitter of 0 to step-1 bytes. Padding never exceeds the 512-byte cap.

Sequence numbers increment per record per direction, starting at 0,
under the FS keys. A decryption failure closes the connection. Empty
DATA records are ignored; they do not by themselves keep a session
alive indefinitely.

### 6.2 Single mode

The first FS DATA record from the client carries the target address,
unless the target was already accepted from the early record
(Section 6.3). The server's first FS record is a STATUS record with
the dial result code. Subsequent DATA records carry stream bytes in
both directions.

FIN is a half-close: the receiver stops reading from the sender and
half-closes its side toward the peer; data in the opposite direction
continues. RST aborts the session in both directions. DATA after a
received FIN is never delivered. A clean FIN/FIN termination does not
emit RST, and queued data is flushed before FIN.

For ASSOCIATE over single mode, the target is empty; the server
replies STATUS ok without dialing and then serves UDPDG records
(Section 12).

### 6.3 Early record (single mode)

The client may send one early record immediately after the hello,
sealed under the hello key with sequence number 0, type DATA, `data`
equal to the target address. The server dials on it only under the
conditions of Section 5.3. Otherwise the client sends the target as
the first FS DATA record after the reply.

### 6.4 Mux mode

Every record is type DATA and carries exactly one mux frame
(Section 7). Record sequence numbers and padding follow Section 6.1
with the mux maximum.

## 7. Mux frames

### 7.1 Frame format

```
frame = sid u32 || type(1) || flags(1) || dlen u16 || data
```

`sid` is the stream id; 0 is reserved for trunk-level frames. `dlen`
is the length of `data` and must not exceed 8192 minus the 8-byte
frame header within the record payload budget.

| Type    | Value | sid    | data |
|---------|-------|--------|------|
| SYN     | 1     | stream | target address |
| DATA    | 2     | stream | stream bytes |
| FIN     | 3     | stream | empty |
| RST     | 4     | stream | empty |
| SYNACK  | 5     | stream | initial window, u32 |
| SYNFAIL | 6     | stream | reason code, 1 byte (Section 10) |
| PING    | 7     | 0      | 8-byte timestamp |
| PONG    | 8     | 0      | echo of PING data |
| WIN     | 9     | stream | credit grant, u32 |
| UDPDG   | 10    | 0      | ASSOCIATE datagram (Section 12) |

`flags` bit 0 is FIN-on-DATA: the DATA frame is the last data in that
direction, equivalent to DATA followed by FIN. All other flag bits
must be zero. A frame with invalid flags for a non-zero `sid` resets
that stream; invalid trunk-level frames close the trunk.

FIN and RST frames carry no data. PING data is 8 bytes; PONG echoes it
at the same length. WIN for `sid` 0 or with a data length other than 4
is invalid. SYNACK data length is exactly 4; SYNFAIL data length is
exactly 1, and reason codes are clamped to the defined range
(Section 10) before use.

### 7.2 Stream establishment

The client allocates stream ids from a random starting point, skipping
0 and ids in use, and sends SYN with the target address. The server
dials the target and replies SYNACK (with its initial receive window)
or SYNFAIL (with a reason code). SYNACK is ordered before any DATA,
FIN, or WIN frame for the same stream. A duplicate SYN for a live or
pending stream id resets that stream id. A second SYNACK for an
established stream is ignored.

Data sent by the client before SYNACK is parked by the server, bounded
by the initial window in bytes, at most 1024 chunks, and at most 64
pending streams per trunk. Parked data is delivered to the target in
order once the stream is established; on SYNFAIL or RST it is
discarded.

At most 256 streams per trunk are open at once in each direction of
allocation. A client may maintain a pool of trunks (default 4,
configurable 1 to 8), creating trunks lazily and pinning each stream
to one trunk for its lifetime; streams never migrate between trunks.

### 7.3 Flow control

Flow control is credit-based from byte zero. The initial window is
1 MiB in each direction: the server's is carried in SYNACK, the
client's is fixed at 1 MiB. A sender must not send more DATA bytes
than its current credit for the stream; partial sends are permitted.

The receiver grants credit with WIN frames for the exact number of
bytes consumed, batched at 64 KiB, when its queue empties, or after
5 ms. The target window autotunes upward, doubling to at most 16 MiB,
when the receiver drains and the sender is credit-limited. Total
credit for a stream is clamped to 32 MiB. Credit grants for unknown
stream ids are ignored, and a reused stream id inherits no credit,
timers, or queue state from its previous incarnation.

Per-stream queued data is capped (256 KiB outbound per stream at the
writer; inbound at the window plus 16 KiB slack). Queues are capped
by chunk count as well as bytes. Overflow resets the offending stream,
not the trunk. Trunk-global queued data is capped at 64 MiB; a stream
that would exceed the cap is reset.

Writer batches are at most 64 KiB on the wire, including padding,
control frames, and WIN frames. Control frames have bounded priority
so that stream data cannot be starved indefinitely; scheduling across
streams is round-robin with a persistent cursor.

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

The client sends PING every 25 seconds on an idle trunk. The trunk
read deadline is 180 seconds, refreshed by any record. Stream idle
timeouts consider activity in either direction.

## 8. Address encoding

Target and datagram addresses use the encoding of Section 2:
`atyp(1) || addr || port(u16)`. Domain-name targets are resolved by
the server. The server dials resolved IP literals only and applies
address policy to every resolved address; if all resolved addresses
are blocked, the dial fails with code 2 (Section 10).

## 9. UDP wire format

### 9.1 Datagram format

```
datagram = sid(16) || type(1) || seq u64 || AEAD(plaintext)
plaintext = dlen u16 || data || zero pad
```

The header is 25 bytes. Total datagram size is at most 1280 bytes and
at least 64 bytes. `dlen` is the length of `data`; padding is zero
bytes, verified by the receiver, sized in 64-byte bucket steps as in
Section 6.1. Stream data is chunked at 1200 bytes of payload per
datagram.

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

For DATA and FIN, `seq` is the stream sequence number: the hello uses
sequence 0 and data sequence numbers start at 1, incrementing per
datagram. FIN consumes a sequence number. For ACK, STATUS, CHALLENGE,
PATHRESP, and RST, `seq` is `(type << 56) | counter`, where `counter`
is a per-sender monotonic counter; this keeps AEAD nonces unique
across types. Receivers decrypt using the `seq` field as received and
track control sequence numbers monotonically per type class: replayed
or out-of-order control datagrams are not acted on again. RST sequence
numbers come from the same monotonic control counter.

### 9.2 Reliability payloads (udp-stream)

DATA plaintext data begins with a 24-byte prefix:

| Field   | Size | Value |
|---------|------|-------|
| sendTs  | 4    | sender timestamp, milliseconds, u32 |
| ackNext | 8    | next expected sequence from peer, u64 |
| sack    | 8    | selective acknowledgement mask, u64 |
| rwnd    | 4    | receive window, bytes, u32 |

followed by stream bytes. FIN carries the same 24-byte prefix and no
stream bytes.

ACK plaintext data is 24 bytes:

| Field   | Size | Value |
|---------|------|-------|
| ackNext | 8    | next expected sequence, u64 |
| sack    | 8    | selective acknowledgement mask, u64 |
| rwnd    | 4    | receive window, bytes, u32 |
| echoTs  | 4    | latest received sendTs, echoed |

In the sack mask, bit `i` indicates receipt of sequence
`ackNext + 1 + i`. `ackNext` values beyond the highest sent sequence
are clamped. A `rwnd` of 0 is respected: the sender stops sending new
data until a non-zero window is advertised.

### 9.3 Hello datagram

```
helloC(79) || tagC(16) || sid(16) || type=HELLO(1) || seq u64 (=0) || AEAD(plaintext) [|| expiry u32 || cookie(32)]
```

The total size is 576 bytes, padded inside the AEAD plaintext. The
plaintext data is the target address (udp-stream) or empty
(udp-dgram), sealed under the hello key. A cookie-retry hello appends
the expiry and cookie after the ciphertext and is sealed with
sequence 1 (Sections 3.5, 5.2); the total remains 576 bytes.

Early DATA datagrams under the early client-to-server key, sequence
1 and above, may follow immediately, subject to Section 5.

The server reply follows Section 3.2. A repeated hello that matches an
existing session (same nonce, ephemeral, and session id) and verifies
against the tag may be answered with a re-sent reply, at most once per
100 ms and at most 10 times, rate-limited per source. There is no
unauthenticated reply-resend path. A session id colliding with a
different existing session causes the hello to be rejected.

### 9.4 Reliability rules (udp-stream)

Delivery is ordered and gap-free in both directions. Bytes are never
delivered across a sequence gap. A gap is filled by retransmission, or
the session is reset: when the oldest unacknowledged datagram exceeds
a 30-second retry budget (measured from its first transmission), or
when a FIN has been received with a hole older than 4 times the
current retransmission timeout (RTO).

Sender rules:

- Unacknowledged data is capped at 2 MiB and 1024 datagrams;
  backpressure is applied to the local stream when full.
- Retransmissions are byte-identical (Section 5.1).
- RTO follows Jacobson/Karels estimation, clamped to [250 ms, 3 s],
  with exponential backoff (x2) per retry. RTT samples follow Karn's
  rule: retransmitted datagrams do not produce samples.
- Fast retransmit on 3 duplicate ACKs or a SACK hole with at least 3
  later datagrams acknowledged.
- Tail-loss probe after 2 times the smoothed RTT without
  acknowledgement.
- Congestion window starts at 16 KiB, grows in slow start, and halves
  at most once per window on loss (AIMD). The send window is the
  minimum of congestion window, peer `rwnd`, and the unacknowledged
  cap. Sending is paced by a token bucket checked before each write,
  at a rate no greater than the configured ceiling and no greater than
  congestion window divided by smoothed RTT, with burst at most the
  smaller of 64 KiB and rate times 10 ms.

Receiver rules:

- Out-of-order datagrams are buffered up to 256 datagrams and 512 KiB;
  excess is dropped and reported via SACK. Duplicate datagrams and
  gaps trigger an immediate ACK, rate-limited for duplicates.
- Piggybacked acknowledgement fields are processed only after
  duplicate suppression.
- Delayed ACK: every second data datagram or after 25 ms; immediate
  ACK on gap, duplicate, or FIN.
- The delivery queue is capped at 2 MiB; overflow resets the session.
  Received data is never silently dropped mid-stream.
- DATA after a received FIN is never delivered. FIN is retransmitted
  until acknowledged and half-closes its direction.

The configured pacing ceiling is expressed in true Mbit/s
(`SPECTER_UDP_MBPS`, default 400). A server-wide egress ceiling
(`SPECTER_UDP_GLOBAL_MBPS`, default 1600) bounds total UDP egress
across sessions.

### 9.5 STATUS datagrams

STATUS plaintext data is 1 byte: a result code (Section 10). The
server sends STATUS under FS keys as soon as a udp-stream or
udp-dgram session's dial resolves, success or failure, and re-sends it
in response to a client STATUS request, rate-limited. The client
accepts and buffers a STATUS that arrives before the hello reply. When
early acceptance did not dial the target (Section 5.3), the client
requests dialing with an FS-sealed STATUS datagram whose data is the
single byte `0x00` after the reply, re-sent every 500 ms until STATUS
arrives, and the server dials then. A dial failure may also be
reported by RST whose data is empty or a single reason-code byte
(Section 10).

The client waits for STATUS before reporting connection success to the
application, unless optimistic reply is configured.

### 9.6 udp-dgram mode

UDPDG datagrams carry `atyp || addr || port || payload` in both
directions (Section 12). Sequence numbers are used for duplicate
suppression only (window 1024); there is no ordering, retransmission,
or congestion control beyond pacing and size caps. STATUS follows
Section 9.5; the session has no single target.

### 9.7 Address migration

A session is bound to the client address it was established from.
Datagrams from a new address are considered only if they decrypt under
FS keys and carry a fresh sequence number (filling a hole or above the
highest seen); this freshness rule applies to all datagram types.
Replayed or old datagrams from a new address are dropped silently and
do not replace an existing migration candidate.

On a qualifying datagram from a new address, the server sends a
CHALLENGE datagram (FS-sealed, containing a random 16-byte nonce) to
the new address, at most once per second per session, with bounded
retries. Bulk traffic continues to the old address. The client answers
with PATHRESP echoing the nonce under FS keys from the new address;
only then does the session peer address move, and congestion window
and RTT estimates reset.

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

Codes outside this range are clamped to the defined range before use.

## 11. Amplification cap

Until a UDP peer is validated, total server-to-client bytes to that
peer are capped at 3 times the bytes received from it. The cap counts
all datagram types: DATA, ACK, STATUS, RST, CHALLENGE, and NAT
replies. A peer becomes validated by presenting a valid RETRY cookie
or by FS proof (Section 5.4). Target data beyond the cap is queued, at
most 256 KiB, rather than sent.

## 12. UDP ASSOCIATE

A client may relay UDP datagrams for an application (SOCKS5 UDP
ASSOCIATE) over three carriers:

- mux mode: UDPDG frames on a trunk (sid 0);
- single mode: UDPDG records, with an empty target (Section 6.2);
- udp-dgram mode: UDPDG datagrams (Section 9.6).

In all carriers the payload is `atyp || addr || port || payload`. The
server maintains a NAT table per association mapping destination
addresses to connected UDP sockets. Destination names are resolved by
the server; address policy (code 2, Section 10) applies to resolved
addresses. At most 64 destinations per association are held; idle
destinations expire after 120 seconds. Replies carry the source
address in the same encoding. Datagrams exceeding the carrier size
budget are dropped, not fragmented.

Each association is rate-limited by a token bucket at the configured
UDP ceiling. NAT destinations count against the server's global target
budget and are released on expiry or association close. Carrier
failure terminates the association; datagrams are not silently
blackholed.

## 13. Error behavior

Invalid input is handled without protocol error messages:

- A hello with a wire version other than 0x05, an invalid
  transport/mode combination, a bad tag, or an invalid ephemeral is
  silently dropped (UDP) or the connection is closed (TCP).
- A record or datagram that fails AEAD decryption, exceeds size caps,
  has non-zero padding, or violates frame rules closes the connection
  or session, or resets the affected stream where Section 7 defines
  stream-level handling.
- No plaintext error text is sent at any stage. Dial outcomes are
  reported only through STATUS and SYNFAIL codes inside the encrypted
  channel.

Session limits enforced by the server include: handshake completion
within 10 seconds of connection acceptance, at most 4096 UDP sessions
globally and 256 per client address, and global budgets for streams
(4096), queued bytes (64 MiB), target connections (8192), and
concurrent dials (256). Excess work is refused with a STATUS or
SYNFAIL code, or dropped on UDP.

## 14. Security properties

- Session keys are derived from an ephemeral X25519 exchange bound to
  the full handshake transcript and the PSK. Compromise of the PSK
  after a session does not decrypt that session's FS traffic.
- Directions use separate keys and IVs; a message reflected to its
  sender does not decrypt.
- Associated data binds version, transport, mode, direction, type,
  sequence number, and session id to every ciphertext.
- Early data has no forward secrecy and is bounded as specified in
  Section 5.4. Replayed hellos do not re-dial targets or re-deliver
  early data (Section 5.3).
- Holders of different PSKs cannot decrypt or forge each other's
  traffic, including early data.

## 15. Versioning and compatibility

Wire version 0x05 is the only version defined by this specification.
Earlier wire versions (0x03, 0x04) are silently rejected; there is no
version negotiation and no automatic fallback. Client and server must
both implement wire version 0x05 to interoperate. The mode and
transport are authenticated in the hello, so a session cannot be
moved to a different mode by network input.
