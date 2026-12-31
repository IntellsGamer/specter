#!/usr/bin/env python3
"""Specter v4 client (Python): SOCKS5 -> Specter AEAD protocol.

Modes: TCP single-stream, UDP reliable stream, UDP datagram relay
(UDP ASSOCIATE). SOCKS5 CONNECT and UDP ASSOCIATE are served; BIND
is refused. No mux; the mode byte is chosen by config only and is
authenticated in the handshake, never negotiated by the network.
Config: config.json next to this file (see config.example.json), or
  python3 client.py other.json
Env overrides: SPECTER_SERVER/PORT/PSK/TRANSPORT/MUX/SOCKS_USER/
  SPECTER_SOCKS_PASS/SPECTER_SOCKS_LISTEN/SPECTER_UDP_MBPS/
  SPECTER_UDP_CC/SPECTER_LOG/SPECTER_STRICT_CONFIG. The config
  file is shared with the Go client: mux "on"/"auto" mean mux
  there and single-stream here (with a warning), mux "off"
  means single-stream in both.
AEAD/X25519: uses `cryptography` if installed, else embedded pure-Python
fallback (the pure-Python X25519 ladder is not constant-time).
Not audited crypto.

Wire summary (v4, version byte 0x05):
  helloC = ver|transport|mode|padLenMasked(2)|random(2)|nonce(16)|
           ephC(32)|ticket(24)|shapedPad(padLen)
  tagC   = HMAC-SHA256(PSK, "specter-v4 client-hello"|helloC)[:16]
  reply  = ver|ephS(32)|ticket'(24)|earlyAccepted(1)|padLenMasked(2),
           tagS appended (16), then shapedPad(padLen)
  TH     = SHA256("specter-v4"|helloC|ephS|sidOrEmpty)
  PRK    = HKDF-Extract(salt=TH, IKM=shared|PSK); per-direction key/iv labels
  nonce  = IV XOR seq (u64be in low 8 bytes); AD binds ver/transport/mode/
           direction/type/seq/sid.
"""
import base64
import errno
import hashlib
import hmac
import ipaddress
import json
import math
import os
import random
import secrets
import select
import socket
import stat as statmod
import struct
import sys
import threading
import time

VERSION = "4.1.0"
WIRE_VER = 0x05
DEFAULT_PORT = 43117

TR_TCP, TR_UDP = 0x01, 0x02
MODE_MUX, MODE_SINGLE, MODE_UDP_STREAM, MODE_UDP_DGRAM = 0x01, 0x02, 0x03, 0x04

# TCP record types (inside plaintext)
REC_DATA, REC_FIN, REC_RST, REC_STATUS, REC_UDPDG = 1, 2, 3, 4, 5
# UDP datagram types (header)
DG_HELLO, DG_RETRY, DG_DATA, DG_ACK, DG_FIN, DG_RST = 1, 2, 3, 4, 5, 6
DG_CHALLENGE, DG_PATHRESP, DG_UDPDG, DG_STATUS = 7, 8, 9, 10

# Sequence ceilings: terminate before the sequence space can wrap or
# reuse a nonce. Unreachable in practice; exhaustion is a clean close.
SEQ_CEILING = 1 << 63
CTRL_SEQ_CEILING = 1 << 55

MAX_TCP_DATA = 16384
MAX_PAD = 512
MAX_TCP_PT = 3 + MAX_TCP_DATA + MAX_PAD  # type|dlen|data|pad body cap
MAX_TCP_TOTAL = 2 + MAX_TCP_PT + 16
UDP_MAX_TOTAL = 1280
UDP_MIN_TOTAL = 64
UDP_HDR = 16 + 1 + 8
MAX_UDP_DATA = UDP_MAX_TOTAL - UDP_HDR - 2 - 16  # pt data budget: 1237
DATA_PREFIX = 4 + 8 + 8 + 4  # sendTs|ackNext|sack|rwnd
MAX_UDP_STREAM = 1200  # stream bytes per datagram
HELLO_FIXED = 79   # hello fixed part, before shaped padding
HELLO_TAG = 16
# Accepted handshake padding ranges. Lengths and one-bit ratios are
# drawn per connection from the full range, independent of the PSK,
# so repeated hellos do not expose a per-deployment distribution.
HELLO_PAD_MIN, HELLO_PAD_MAX = 16, 590
REPLY_PAD_MIN, REPLY_PAD_MAX = 16, 590
UDP_HELLO_MIN, UDP_HELLO_MAX = 576, 1214
PAD_ONES_MIN, PAD_ONES_MAX = 400, 600  # one bits per thousand
REPLY_BODY = 60    # reply body, before tag and shaped padding
REPLY_FIXED = 76   # reply body + tag, before shaped padding
MAX_HELLO_TARGET = 259  # longest target form (domain) in a UDP hello
EARLY_MAX_BYTES = 16 * 1024
EARLY_MAX_DGRAMS = 64
EARLY_MAX_SEC = 3.0
UNACKED_MAX_BYTES = 2 * 1024 * 1024
UNACKED_MAX_PKTS = 1024
PENDING_MAX_PKTS = 4096
PENDING_MAX_BYTES = 2 * 1024 * 1024
APP_QUEUE_MAX_BYTES = 2 * 1024 * 1024
APP_QUEUE_MAX_CHUNKS = 4096
PRE_REPLY_MAX_PKTS = 64
PRE_REPLY_MAX_BYTES = 128 * 1024
# Worst-case sealed ACK length: the 67-byte datagram
# bucket-pads to 128 or 192 bytes, never in between.
ACK_WIRE_MAX = 192
DG_DEST_MAX = 64
DG_DEST_TTL = 120.0

LOG_LEVELS = {"error": 0, "warn": 1, "info": 2, "debug": 3}
_log_level = LOG_LEVELS.get(os.environ.get("SPECTER_LOG", "info").strip().lower(), 2)


_log_lock = threading.Lock()
_log_windows = {}


def log(level, msg):
    if LOG_LEVELS[level] > _log_level:
        return
    if level in ("warn", "error"):
        # Rate-limit repeated warnings so a flood cannot fill the log.
        key = (level, msg[:64])
        now = time.monotonic()
        with _log_lock:
            if len(_log_windows) > 256:
                _log_windows.clear()
            start, count = _log_windows.get(key, (now, 0))
            if now - start >= 5.0:
                start, count = now, 0
            count += 1
            _log_windows[key] = (start, count)
            if count > 10:
                if count == 11:
                    msg = msg + " (further repeats suppressed for 5s)"
                else:
                    return
    print("specter %s %s" % (level, msg), file=sys.stderr, flush=True)


def _zeroize(obj):
    """Best-effort overwrite of key material held in bytearrays."""
    if isinstance(obj, dict):
        for v in obj.values():
            _zeroize(v)
    elif isinstance(obj, bytearray):
        for i in range(len(obj)):
            obj[i] = 0


# ---------------- config ----------------

class Config:
    pass


CFG = None  # set in main(); import must stay side-effect free for tests

_ALLOWED_KEYS = {
    "server", "port", "psk", "transport", "mux", "mux_trunks", "early_reply",
    "socks_listen", "socks_user", "socks_pass", "allow_insecure_bind",
    "server_ip", "idle_timeout_sec", "udp_mbps", "udp_cc",
}

# Built-in defaults for every config key that has one. server and
# psk have no default and are never filled in. The mux default is
# "auto", the value both clients read the same way in a shared
# file: mux in the Go client, single-stream here. Migrating in
# "off" would silently disable mux for the Go client, and "on"
# must not be fatal here.
_CONFIG_DEFAULTS = {
    "port": DEFAULT_PORT,
    "transport": "auto",
    "mux": "auto",
    "mux_trunks": 4,
    "early_reply": False,
    "socks_listen": "127.0.0.1:10867",
    "socks_user": "",
    "socks_pass": "",
    "allow_insecure_bind": False,
    "server_ip": "",
    "idle_timeout_sec": 180,
    "udp_mbps": 400,
    "udp_cc": "delay",
}


# Every SPECTER_* variable either client or the server
# reads. Both may share one environment, so a server
# variable is known here even though this client ignores
# it; anything else under the prefix is a misspelling
# that would otherwise fall back to defaults silently.
_KNOWN_SPECTER_ENV = frozenset((
    "SPECTER_SERVER", "SPECTER_PORT", "SPECTER_PSK",
    "SPECTER_TRANSPORT", "SPECTER_MUX",
    "SPECTER_SOCKS_LISTEN", "SPECTER_SOCKS_USER",
    "SPECTER_SOCKS_PASS", "SPECTER_UDP_MBPS",
    "SPECTER_UDP_CC", "SPECTER_LOG",
    "SPECTER_STRICT_CONFIG", "SPECTER_PSK_FILE",
    "SPECTER_LISTEN", "SPECTER_BLOCK_PRIVATE",
    "SPECTER_STATS_SEC", "SPECTER_UDP_GLOBAL_MBPS",
))


def _warn_unknown_specter_env(environ):
    """Warn about SPECTER_* variables no component
    reads, by name only: a value may be a credential.
    A name whose suffix is not a plain setting name is
    not echoed at all, so a crafted environment cannot
    inject log lines or terminal escapes through it."""
    for name in sorted(environ):
        if not name.startswith("SPECTER_") \
                or name in _KNOWN_SPECTER_ENV:
            continue
        suffix = name[len("SPECTER_"):]
        if not suffix or not all(
                c == "_" or c.isascii() and c.isalnum()
                for c in suffix):
            continue
        log("warn", "unknown environment variable %s "
                    "ignored" % name)


def _object_no_duplicates(pairs):
    """object_pairs_hook that refuses duplicate keys instead of
    resolving them last-wins: which of two values for one key
    was meant is ambiguous, so the config is invalid."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate config key %r" % key)
        obj[key] = value
    return obj


_CONFIG_MAX_BYTES = 1 << 20


def _reserved_device_stem(component):
    """True when one path component names a Windows device
    once the extension and trailing dots or spaces that
    Win32 normalization strips are removed."""
    stem = component.rstrip(". ").split(".", 1)[0].rstrip(". ")
    stem = stem.upper()
    if stem in ("CON", "PRN", "AUX", "NUL", "CLOCK$",
                "CONIN$", "CONOUT$"):
        return True
    return (len(stem) == 4 and stem[:3] in ("COM", "LPT")
            and stem[3] in "0123456789¹²³")


def _has_surrogate(text):
    return any(0xD800 <= ord(c) <= 0xDFFF for c in text)


def _clean_config_string(value):
    """True for a config string that can be encoded,
    resolved or sent as written: no lone surrogates, NUL
    or other control characters."""
    return isinstance(value, str) \
        and not _has_surrogate(value) \
        and not any(ord(c) < 0x20 or ord(c) == 0x7F
                    for c in value)


def _valid_server_value(value):
    """True for a usable server host or an unset
    placeholder. Whitespace, control characters, or a
    name longer than a DNS name is invalid even when an
    override masks it. The value is a bare host, never a
    bracketed literal or a path: brackets and slashes
    belong to host:port and URL spellings, and carrying
    them into the dial address or the ticket key would
    name a different endpoint."""
    if value in ("", "YOUR_SERVER_IP", "REPLACE_ME"):
        return True
    return _clean_config_string(value) \
        and len(value) <= 253 \
        and not any(c.isspace() for c in value) \
        and not any(c in "[]/\\" for c in value)


def _valid_psk_value(value):
    """True for 64 hex characters or an unset
    placeholder."""
    if not _clean_config_string(value):
        return False
    text = value.strip()
    if not text or text.startswith("REPLACE"):
        return True
    return len(text) == 64 and all(
        c in "0123456789abcdefABCDEF" for c in text)


def _config_value_invalid(key, value):
    """True when one present config value is outside the
    domain both clients accept for its key, without any
    environment override. A null defaulted key is unset
    and valid; an explicit zero, empty string, or wrong
    type for a key whose default is neither zero nor
    empty is invalid, never silently replaced by a
    different effective value."""
    if value is None:
        return key not in _CONFIG_DEFAULTS
    if key == "server":
        return not _valid_server_value(value)
    if key == "psk":
        return not _valid_psk_value(value)
    if key in ("socks_user", "socks_pass"):
        return not _clean_config_string(value) \
            or len(value.encode("utf-8")) > 255
    if key in ("transport", "mux", "udp_cc"):
        if not _clean_config_string(value):
            return True
        valid = {"transport": ("tcp", "udp", "auto"),
                 "mux": ("on", "off", "auto"),
                 "udp_cc": ("delay", "aimd")}[key]
        return value.strip().lower() not in valid
    if key == "socks_listen":
        if not _clean_config_string(value):
            return True
        try:
            parse_listen(value)
        except SystemExit:
            return True
        return False
    if key == "server_ip":
        if not _clean_config_string(value):
            return True
        if not value:
            return False
        if "%" in value:
            return True
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return True
        return False
    if key in ("early_reply", "allow_insecure_bind"):
        return not isinstance(value, bool)
    if key in ("port", "mux_trunks", "idle_timeout_sec"):
        if isinstance(value, bool) \
                or not isinstance(value, int):
            return True
        low, high = {"port": (1, 65535),
                     "mux_trunks": (1, 8),
                     "idle_timeout_sec": (10, 86400)}[key]
        return not low <= value <= high
    if key == "udp_mbps":
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)):
            return True
        return not 1 <= value <= 10000 \
            or not math.isfinite(value)
    return True


def _validate_config_file_values(cfg):
    """Refuse every invalid value present in the config
    file, before any environment override is applied: an
    invalid value masked by an override is fatal now,
    not on a later start without it, and migration must
    never carry it forward as a repaired value. Unset
    placeholders for server and psk are the one
    exception, so a dummy file can be bypassed by a
    complete environment."""
    for key, value in cfg.items():
        if _config_value_invalid(key, value):
            _fatal("config key %r has an invalid value" % key)
    user = cfg.get("socks_user") or ""
    password = cfg.get("socks_pass") or ""
    if bool(user) != bool(password):
        _fatal("socks_user and socks_pass must be set "
               "together")


def _check_windows_components(path, components):
    for component in components:
        if component in ("", ".", ".."):
            continue
        if ":" in component or _reserved_device_stem(component):
            raise OSError("not a regular file: %s" % path)


def _check_unc_components(path, components):
    # components are server, share, then the file path. The
    # pipe and IPC shares are the named-pipe namespace for
    # every host, including localhost and IP literals,
    # never a file share.
    if len(components) < 3 or not components[0] \
            or not components[1]:
        raise OSError("not a regular file: %s" % path)
    share = components[1].rstrip(". ").split(".", 1)[0]
    share = share.rstrip(". ").upper()
    if share in ("PIPE", "PIPE$", "IPC$"):
        raise OSError("not a regular file: %s" % path)
    _check_windows_components(path, components)


def _reject_windows_device_path(path):
    """Refuse a Windows device-namespace, named-pipe or
    reserved-device path before any open: opening one can
    connect to a named pipe or block on a device instead of
    reading a file. Ordinary drive, UNC file-share and
    long-path forms pass."""
    if not path or "\x00" in path or _has_surrogate(path):
        raise OSError("not a regular file: %s" % path)
    p = path.replace("/", "\\")
    lower = p.lower()
    if lower.startswith("\\\\.\\") or lower.startswith("\\??\\"):
        raise OSError("not a regular file: %s" % path)
    if lower.startswith("\\\\?\\"):
        components = p[4:].split("\\")
        if len(components) >= 2 and len(components[0]) == 2 \
                and components[0][1] == ":" \
                and components[0][0].isalpha():
            _check_windows_components(path, components[1:])
            return
        if len(components) >= 3 \
                and components[0].upper() == "UNC":
            _check_unc_components(path, components[1:])
            return
        raise OSError("not a regular file: %s" % path)
    if p.startswith("\\\\"):
        _check_unc_components(path, p[2:].split("\\"))
        return
    components = p.split("\\")
    if len(components) >= 2 and len(components[0]) == 2 \
            and components[0][1] == ":" \
            and components[0][0].isalpha():
        # Drive-absolute form. A drive-relative form keeps
        # its colon in the first component and is refused
        # by the component check below.
        _check_windows_components(path, components[1:])
        return
    _check_windows_components(path, components)


# Component-wise Windows path traversal, mirroring the Go
# client. Opening a full path with
# FILE_FLAG_OPEN_REPARSE_POINT only protects the final
# component: an intermediate junction or symlink is
# followed by the system, so a directory component that
# resolves to a UNC named-pipe share would connect to the
# pipe before any final-component check runs. Traversal
# opens one component at a time under a verified prefix,
# reads each reparse target from the link itself, splices
# the remaining components onto the target, and rechecks
# the result before opening the next component. Verified
# directory handles stay open, without delete sharing, so
# a verified directory cannot be swapped for a junction
# while the walk is in progress.

def _split_win_comps(s):
    return [c for c in s.split("\\") if c]


def _normalize_win_component(path, comp, long):
    """The literal name to open for one component. A
    long-path component is literal: a trailing dot or
    space is part of the name and must survive to the
    open, or a sibling entry would be opened instead. An
    ordinary component is normalized the way Win32
    normalizes it, by stripping trailing dots and spaces,
    so the name checked is the name opened."""
    if comp in (".", ".."):
        return comp
    if ":" in comp or _reserved_device_stem(comp):
        raise OSError("not a regular file: %s" % path)
    if not long:
        comp = comp.rstrip(". ")
        if not comp:
            raise OSError("not a regular file: %s" % path)
    return comp


def _check_win_server_share(path, server, share, long=False):
    """Validate a UNC server/share pair and return the
    pair to open: both names normalized for an ordinary
    path, both literal for a long path. Normalizing the
    share alone left an ordinary server name carrying a
    trailing dot or space to be opened in long-path
    form, naming a different root than the ordinary
    spelling denotes."""
    if server in ("", ".", "..") or share in ("", ".", "..") \
            or not server.rstrip(". "):
        raise OSError("not a regular file: %s" % path)
    stem = share.rstrip(". ").split(".", 1)[0].rstrip(". ")
    if stem.upper() in ("PIPE", "PIPE$", "IPC$"):
        raise OSError("not a regular file: %s" % path)
    _check_windows_components(path, [server, share])
    return (_normalize_win_component(path, server, long),
            _normalize_win_component(path, share, long))


def _parse_windows_path(path, literal_components=False):
    """Classify a Windows path without opening anything.
    Device-namespace, named-pipe and drive-relative forms
    raise OSError. Components are returned in the literal
    form to open, normalized according to the form of the
    path they came from, and a long path keeps its prefix
    in the root so every candidate built from it is opened
    literally. literal_components is for a path read back
    from the filesystem (a reparse target), whose
    components name entries as stored: a trailing dot or
    space there is part of the name in every form, not
    Win32 spelling to normalize away."""
    if not path or "\x00" in path or _has_surrogate(path):
        raise OSError("not a regular file: %s" % path)
    p = path.replace("/", "\\")
    lower = p.lower()
    if lower.startswith("\\\\.\\") or lower.startswith("\\??\\"):
        raise OSError("not a regular file: %s" % path)
    parts = {"root": "", "server": "", "share": "",
             "comps": [], "relative": False, "rooted": False,
             "long": False}

    def normalized(comps, long):
        return [_normalize_win_component(path, c, long)
                for c in comps]

    if lower.startswith("\\\\?\\"):
        parts["long"] = True
        comps = _split_win_comps(p[4:])
        if comps and len(comps[0]) == 2 and comps[0][1] == ":" \
                and comps[0][0].isascii() \
                and comps[0][0].isalpha():
            parts["root"] = "\\\\?\\%s:\\" % comps[0][0].upper()
            parts["comps"] = normalized(comps[1:], True)
            return parts
        if len(comps) >= 3 and comps[0].upper() == "UNC":
            parts["server"], parts["share"] = \
                _check_win_server_share(
                    path, comps[1], comps[2], True)
            parts["root"] = "\\\\?\\UNC\\%s\\%s\\" % (
                parts["server"], parts["share"])
            parts["comps"] = normalized(comps[3:], True)
            return parts
        raise OSError("not a regular file: %s" % path)
    if p.startswith("\\\\"):
        comps = _split_win_comps(p[2:])
        if len(comps) < 2:
            raise OSError("not a regular file: %s" % path)
        parts["server"], parts["share"] = \
            _check_win_server_share(
                path, comps[0], comps[1], literal_components)
        parts["root"] = _win_literal_safe_form(
            "\\\\%s\\%s\\" % (parts["server"], parts["share"]))
        parts["comps"] = normalized(
            comps[2:], literal_components)
        return parts
    if len(p) >= 2 and p[1] == ":" and p[0].isascii() \
            and p[0].isalpha():
        if len(p) < 3 or p[2] != "\\":
            raise OSError("not a regular file: %s" % path)
        parts["root"] = p[0].upper() + ":\\"
        parts["comps"] = normalized(
            _split_win_comps(p[3:]), literal_components)
        return parts
    if p.startswith("\\"):
        parts["rooted"] = True
        parts["comps"] = normalized(
            _split_win_comps(p[1:]), literal_components)
        return parts
    parts["relative"] = True
    parts["comps"] = normalized(
        _split_win_comps(p), literal_components)
    return parts


def _win_to_long_form(path):
    """The long-path form of an absolute drive or UNC
    path, unconditionally. Already-long, device and
    relative forms are returned unchanged."""
    lower = path.lower()
    if lower.startswith("\\\\?\\") \
            or lower.startswith("\\\\.\\"):
        return path
    if len(path) >= 3 and path[1] == ":" \
            and path[0].isascii() and path[0].isalpha() \
            and path[2] == "\\":
        return "\\\\?\\" + path
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return path


def _win_has_literal_suffix(path):
    """True when a component of path ends in a dot or
    space that is part of a stored name rather than a
    dot component: opening such a path in ordinary form
    would strip the suffix and reach a sibling entry."""
    for comp in path.replace("/", "\\").split("\\"):
        if comp not in ("", ".", "..") \
                and comp[-1] in ". ":
            return True
    return False


def _win_literal_safe_form(path):
    """path in a form that opens the entries it names:
    an absolute path carrying a trailing-dot or
    trailing-space component is put in long-path form,
    where the component is literal, however the path was
    assembled. A literal component can reach an ordinary
    prefix when a link hop changes the root form, when a
    stored name is joined under a resolved parent, or
    when a filesystem-derived directory (the working
    directory, the script directory) is spelled in
    ordinary form."""
    if _win_has_literal_suffix(path):
        return _win_to_long_form(path)
    return path


def _win_long_path_form(path):
    """The form to open an absolute drive or UNC path in:
    long-path form when it approaches the legacy path
    length limit, so opening it does not fail on length
    alone, and whenever a component ends in a dot or
    space, so the literal entry is opened instead of its
    stripped sibling. Shorter paths without such a
    component and relative forms are returned unchanged.
    Callers pass paths whose components have already been
    validated; an ordinary component was normalized when
    it was parsed, so a trailing suffix here came from a
    literal source and must be preserved."""
    if sum(2 if ord(c) > 0xFFFF else 1 for c in path) >= 240 \
            or _win_has_literal_suffix(path):
        return _win_to_long_form(path)
    return path


def _traverse_windows_path(path, cwd, follow_final, ops):
    """Walk path one component at a time through ops:
    open_root(root), open_component(parent, prefix, comp,
    final) returning a dict with handle/reparse/directory/
    target, and close(handle). cwd supplies the root and
    starting components for a relative or rooted path.
    Every directory and link traversed stays open in the
    result, tagged with the access kind that matters for
    it, so a permission verdict covers link parents and
    link targets' parents as well as the final chain: a
    directory holding the final file or a traversed link
    is a parent, any other traversed directory is an
    ancestor, and a traversed link itself is a link. The
    caller closes the result."""
    parts = _parse_windows_path(path)
    queue = list(parts["comps"])
    root, server, share = parts["root"], parts["server"], \
        parts["share"]
    if parts["relative"] or parts["rooted"]:
        # The working directory is a stored name, not
        # spelling: a trailing-dot component in it is the
        # directory itself, never its stripped sibling.
        cwd_parts = _parse_windows_path(
            _win_literal_safe_form(cwd))
        if cwd_parts["relative"] or cwd_parts["rooted"]:
            raise OSError("not a regular file: %s" % path)
        root = cwd_parts["root"]
        server, share = cwd_parts["server"], cwd_parts["share"]
        if parts["relative"]:
            queue = list(cwd_parts["comps"]) + queue
    root_handle = ops["open_root"](root)
    root_kind = _ACE_ANCESTOR
    stack = []  # [name, handle, kind] verified directories
    retained = []  # [handle, kind] traversed links and dirs
    above_share = False

    def cleanup():
        for _name, handle, _kind in stack:
            ops["close"](handle)
        for handle, _kind in retained:
            ops["close"](handle)
        if root_handle is not None:
            ops["close"](root_handle)

    def prefix():
        if above_share:
            return "\\\\" + server + "\\"
        # A literal component under an ordinary root
        # (a link hop changed the root form) is opened
        # in long-path form, never as its sibling.
        return _win_literal_safe_form(
            root + "".join(
                name + "\\" for name, _h, _k in stack))

    def parent_handle():
        return stack[-1][1] if stack else root_handle

    def mark_parent():
        nonlocal root_kind
        if stack:
            stack[-1][2] = _ACE_PARENT
        else:
            root_kind = _ACE_PARENT

    def retain_stack():
        for _name, handle, kind in stack:
            retained.append([handle, kind])
        stack.clear()

    def result(handle, resolved, in_dirs):
        dirs = [root_handle]
        dir_kinds = [root_kind]
        # Resolved and directory paths are handed back
        # for later opens (temp creation, publish,
        # cleanup), so they keep a form that names the
        # same entries when reopened.
        dir_paths = [_win_literal_safe_form(root)]
        p = root
        for name, handle_, kind in stack:
            p += name + "\\"
            dirs.append(handle_)
            dir_kinds.append(kind)
            dir_paths.append(_win_literal_safe_form(p))
        return {"handle": handle,
                "resolved": _win_literal_safe_form(resolved),
                "dirs": dirs, "dir_kinds": dir_kinds,
                "dir_paths": dir_paths,
                "retained": retained,
                "parent": parent_handle(),
                "handle_in_dirs": in_dirs}

    hops = 0
    try:
        for _step in range(4096):
            if not queue:
                if above_share:
                    raise OSError(
                        "not a regular file: %s" % path)
                if stack:
                    return result(
                        stack[-1][1],
                        prefix().rstrip("\\"), True)
                resolved = root if not share \
                    else root.rstrip("\\")
                return result(root_handle, resolved, True)
            comp = queue.pop(0)
            if comp == ".":
                continue
            if comp == "..":
                if stack:
                    _name, handle, kind = stack.pop()
                    retained.append([handle, kind])
                elif share and not above_share:
                    # Above the share root the next
                    # component names a share again, and
                    # is checked as one.
                    retained.append([root_handle, root_kind])
                    root_handle = None
                    above_share = True
                continue
            if above_share:
                # A share component carrying a literal
                # suffix keeps it, and the root is rebuilt
                # in long-path form so the share opened is
                # the share named, not its sibling.
                literal = root.lower().startswith(
                    "\\\\?\\") or _win_has_literal_suffix(comp)
                server, share = _check_win_server_share(
                    path, server, comp, literal)
                if literal:
                    root = "\\\\?\\UNC\\%s\\%s\\" % (
                        server, share)
                else:
                    root = "\\\\%s\\%s\\" % (server, share)
                root_handle = ops["open_root"](root)
                root_kind = _ACE_ANCESTOR
                above_share = False
                continue
            final = not queue
            pfx = prefix()
            if _win_has_literal_suffix(comp):
                pfx = _win_to_long_form(pfx)
            res = ops["open_component"](
                parent_handle(), pfx, comp, final)
            if final and not follow_final:
                mark_parent()
                return result(res["handle"],
                              prefix() + comp, False)
            if res.get("reparse"):
                # The directory holding the link can have
                # the link replaced; the link itself can be
                # retargeted, deleted or re-ACL'd. Both stay
                # in the verdict.
                mark_parent()
                retained.append(
                    [res["handle"], _ACE_LINK])
                hops += 1
                if hops > 40:
                    raise OSError(
                        "too many symbolic links: %s" % path)
                target = _parse_windows_path(
                    res["target"], literal_components=True)
                if target["relative"]:
                    queue = list(target["comps"]) + queue
                elif target["rooted"]:
                    retain_stack()
                    queue = list(target["comps"]) + queue
                else:
                    # A link naming a UNC root the walk
                    # is not already on would make the
                    # client contact that SMB server
                    # merely by following a planted link.
                    # Only a root the user named (or the
                    # working directory supplied) may open
                    # a network share; a hop within the
                    # same share contacts nothing new.
                    if target["server"] and not (
                            target["server"].lower()
                            == (server or "").lower()
                            and target["share"].lower()
                            == (share or "").lower()):
                        raise OSError(
                            "not a regular file: %s" % path)
                    retain_stack()
                    if root_handle is not None:
                        retained.append(
                            [root_handle, root_kind])
                    root = target["root"]
                    server = target["server"]
                    share = target["share"]
                    root_handle = None
                    root_handle = ops["open_root"](root)
                    root_kind = _ACE_ANCESTOR
                    above_share = False
                    queue = list(target["comps"]) + queue
                continue
            if final:
                mark_parent()
                return result(res["handle"],
                              prefix() + comp, False)
            if not res.get("directory"):
                ops["close"](res["handle"])
                raise OSError("not a regular file: %s" % path)
            stack.append(
                [comp, res["handle"], _ACE_ANCESTOR])
    except BaseException:
        cleanup()
        raise
    cleanup()
    raise OSError("too many symbolic links: %s" % path)


def _is_broad_sid(sid):
    """True for a SID naming a group whose membership is
    effectively everyone who can log on or reach the
    machine, rather than a specific user or a deliberately
    chosen group."""
    if sid in ("S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-5-2",
               "S-1-5-4", "S-1-5-7", "S-1-5-11",
               "S-1-5-32-545", "S-1-5-32-546"):
        return True
    return sid.startswith("S-1-5-21-") and (
        sid.endswith("-513") or sid.endswith("-515"))


# DACL entry types that grant nothing themselves: deny,
# audit and alarm entries, and the system entries that
# label or restrict rather than grant. A type outside
# this set and the allow set has unknown semantics, so
# a relevant mask on one is treated as a grant to an
# unidentified trustee; an empty entry (no relevant
# mask) grants nothing whatever its type.
_ACE_NON_GRANTING_TYPES = frozenset((
    1, 2, 3, 6, 7, 8, 10, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21))
_ACE_ALLOW_TYPES = frozenset((0, 5, 9, 11))


def _ace_grants_broad_read(ace_type, mask, sid):
    """True when one DACL entry grants file-data read
    access to a broad group, or carries a read mask
    under a type whose semantics are unknown."""
    read_bits = 0x00000001 | 0x80000000 | 0x10000000
    if not mask & read_bits:
        return False
    if ace_type in _ACE_ALLOW_TYPES:
        return _is_broad_sid(sid)
    return ace_type not in _ACE_NON_GRANTING_TYPES


def _trusted_sid(sid, current_sid):
    """True for the current user, a principal that can
    already read any file on the machine, or a placeholder
    that resolves to the file owner."""
    if sid and current_sid and sid == current_sid:
        return True
    return sid in (
        "S-1-5-18",      # LocalSystem
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-3-0",       # CREATOR OWNER
        "S-1-3-4",       # OWNER RIGHTS
        # TrustedInstaller service SID.
        "S-1-5-80-956008885-3418522649-1831038044"
        "-1853292631-2271478464")


def _owner_insecure(owner_sid, current_sid):
    """True when the owner is someone other than the
    current user or a privileged principal. An owner can
    always rewrite the DACL, so a narrow DACL under
    another user's ownership is not protection."""
    return not _trusted_sid(owner_sid, current_sid)


# Access kinds for the strict-config check, mirroring the
# Go client: the file itself, its parent directory (where
# entries can be planted or replaced), ancestors above the
# parent (where the child directory can be replaced), and
# a traversed link itself (where write access can retarget
# the link even when its parent directory is narrow).
_ACE_FILE = "file"
_ACE_PARENT = "parent"
_ACE_ANCESTOR = "ancestor"
_ACE_LINK = "link"


def _ace_grants_insecure_access(ace_type, ace_flags, mask,
                                sid, current_sid, kind):
    """True when one DACL entry grants access that matters
    for the given kind to a trustee other than the current
    user or a privileged principal: broad groups and a
    specific other user or group alike, covering write,
    delete, WRITE_DAC and WRITE_OWNER as well as read.
    Only entries applying to the object itself count;
    deny entries are not netted against allow entries.
    An unidentified trustee, and an entry type whose
    semantics are unknown, are treated as insecure when
    the mask carries relevant access."""
    if ace_type in _ACE_NON_GRANTING_TYPES:
        return False
    if ace_flags & 0x08:  # INHERIT_ONLY_ACE
        return False
    if kind == _ACE_PARENT:
        bits = (0x00000002 | 0x00000004 | 0x00000010
                | 0x00000040 | 0x00000100 | 0x00010000
                | 0x00040000 | 0x00080000 | 0x02000000
                | 0x10000000 | 0x40000000)
    elif kind == _ACE_ANCESTOR:
        bits = (0x00000040 | 0x00010000 | 0x00040000
                | 0x00080000 | 0x02000000 | 0x10000000)
    elif kind == _ACE_LINK:
        # Write-data and append-data grants on a symlink
        # or junction allow its reparse target to be
        # rewritten, so a write grant on the link itself
        # is a retarget grant, unlike write access on an
        # ancestor directory, which only plants entries
        # beside the child.
        bits = (0x00000002 | 0x00000004 | 0x00000010
                | 0x00000100 | 0x00010000 | 0x00040000
                | 0x00080000 | 0x02000000 | 0x10000000
                | 0x40000000)
    else:
        bits = (0x00000001 | 0x00000002 | 0x00000004
                | 0x00000010 | 0x00000100 | 0x00010000
                | 0x00040000 | 0x00080000 | 0x02000000
                | 0x10000000 | 0x40000000 | 0x80000000)
    if not mask & bits:
        return False
    if ace_type not in _ACE_ALLOW_TYPES:
        return True
    return not sid or not _trusted_sid(sid, current_sid)


def _sid_string(data, offset, limit=None):
    """Render the binary SID at offset in data, or None
    when it does not fit before limit."""
    if limit is None:
        limit = len(data)
    if offset < 0 or offset + 8 > limit or limit > len(data):
        return None
    revision = data[offset]
    count = data[offset + 1]
    end = offset + 8 + 4 * count
    if end > limit:
        return None
    authority = int.from_bytes(data[offset + 2:offset + 8], "big")
    parts = ["S", str(revision), str(authority)]
    for i in range(count):
        start = offset + 8 + 4 * i
        parts.append(str(int.from_bytes(
            data[start:start + 4], "little")))
    return "-".join(parts)


# Mandatory integrity levels carried by a label ACE
# trustee SID (S-1-16-<rid>) and the label policy bits in
# its mask. An object with no label ACE carries the
# implicit medium level with the no-write-up policy, so
# only a label that weakens that default is insecure: a
# level below medium lets a lower-integrity process
# running as the same user reach the object through the
# owner grant in its DACL, and a policy without
# no-write-up lets such a process write to it. Unknown
# policy bits and a trustee that is not a well-formed
# integrity SID fail closed.
_INTEGRITY_MEDIUM = 8192
_LABEL_NO_WRITE_UP = 0x1
_LABEL_NO_READ_UP = 0x2
_LABEL_NO_EXECUTE_UP = 0x4


def _mandatory_label_insecure(mask, sid):
    """True when one mandatory label weakens the implicit
    medium label: an unknown policy bit, no no-write-up
    policy, a trustee that is not an integrity SID, or a
    level below medium."""
    if mask & ~(_LABEL_NO_WRITE_UP | _LABEL_NO_READ_UP
                | _LABEL_NO_EXECUTE_UP):
        return True
    if not mask & _LABEL_NO_WRITE_UP:
        return True
    if not sid or not sid.startswith("S-1-16-"):
        return True
    rid_text = sid[len("S-1-16-"):]
    if not rid_text or any(c not in "0123456789"
                            for c in rid_text):
        return True
    rid_text = rid_text.lstrip("0") or "0"
    if len(rid_text) > 10:
        return True
    rid = int(rid_text)
    if rid > 0xFFFFFFFF:
        return True
    return rid < _INTEGRITY_MEDIUM


def _sd_label_insecure(sd):
    """True when the SACL of a self-relative security
    descriptor carries an insecure mandatory label, as
    returned by a LABEL_SECURITY_INFORMATION query. No
    SACL is the implicit medium label and passes. A
    malformed SACL or entry, an entry that is not a
    label, or more than one applicable label fails
    closed as insecure: the query asks for the label
    alone, so anything else is a descriptor this check
    cannot bound. An inherit-only label does not apply
    to the object itself; entries created under it carry
    the label on their own descriptors, where this check
    sees it."""
    if len(sd) < 20:
        return True
    control = struct.unpack_from("<H", sd, 2)[0]
    if not control & 0x8000:  # SE_SELF_RELATIVE
        return True
    sacl_offset = struct.unpack_from("<I", sd, 12)[0]
    if not control & 0x0010 or sacl_offset == 0:
        return False  # SE_SACL_PRESENT unset: no label
    if sacl_offset + 8 > len(sd):
        return True
    acl_size = struct.unpack_from("<H", sd, sacl_offset + 2)[0]
    if acl_size < 8 or sacl_offset + acl_size > len(sd):
        return True
    ace_count = struct.unpack_from("<H", sd, sacl_offset + 4)[0]
    offset = sacl_offset + 8
    labels = 0
    for _ in range(ace_count):
        # The entry must lie wholly inside the SACL: its
        # mask and trustee are read only from its declared
        # bytes, and a malformed entry fails closed
        # whatever its mask claims.
        if offset + 8 > sacl_offset + acl_size:
            return True
        ace_type = sd[offset]
        ace_flags = sd[offset + 1]
        ace_size = struct.unpack_from("<H", sd, offset + 2)[0]
        if ace_size < 8 \
                or offset + ace_size > sacl_offset + acl_size:
            return True
        if ace_type != 17:  # SYSTEM_MANDATORY_LABEL_ACE_TYPE
            return True
        mask = struct.unpack_from("<I", sd, offset + 4)[0]
        sid_offset = offset + 8
        # The trustee SID must fit inside its own entry
        # and be a well-formed SID: revision 1, at most
        # 15 subauthorities, none spilling past the entry.
        if ace_size < 16 or sd[sid_offset] != 1 \
                or sd[sid_offset + 1] > 15 \
                or ace_size < 16 + 4 * sd[sid_offset + 1]:
            return True
        sid = _sid_string(sd, sid_offset, offset + ace_size)
        if sid is None:
            return True
        if not ace_flags & 0x08:  # INHERIT_ONLY_ACE
            labels += 1
            if labels > 1 \
                    or _mandatory_label_insecure(mask, sid):
                return True
        offset += ace_size
    return False


def _sd_broadly_accessible(sd, current_sid=None, kind=_ACE_FILE):
    """True when a self-relative security descriptor shows
    access beyond the owner for the given kind: a null
    DACL, an owner other than the current user or a
    privileged principal, an allow entry granting
    relevant access to anyone else, or an insecure
    mandatory integrity label in the SACL. A descriptor
    whose owner or DACL cannot be parsed raises
    ValueError so the caller can fail closed instead of
    assuming narrow access; a malformed label is broad."""
    if len(sd) < 20:
        raise ValueError("short security descriptor")
    control = struct.unpack_from("<H", sd, 2)[0]
    if not control & 0x8000:  # SE_SELF_RELATIVE
        raise ValueError("security descriptor not self-relative")
    owner_offset = struct.unpack_from("<I", sd, 4)[0]
    if owner_offset:
        owner = _sid_string(sd, owner_offset)
        if owner is None:
            raise ValueError("bad owner SID")
        if current_sid is not None:
            if _owner_insecure(owner, current_sid):
                return True
        elif _is_broad_sid(owner):
            return True
    elif current_sid is not None:
        raise ValueError("security descriptor has no owner")
    dacl_offset = struct.unpack_from("<I", sd, 16)[0]
    if not control & 0x0004 or dacl_offset == 0:
        return True  # SE_DACL_PRESENT unset: null DACL
    if dacl_offset + 8 > len(sd):
        raise ValueError("bad DACL offset")
    acl_size = struct.unpack_from("<H", sd, dacl_offset + 2)[0]
    if acl_size < 8 or dacl_offset + acl_size > len(sd):
        raise ValueError("bad DACL size")
    ace_count = struct.unpack_from("<H", sd, dacl_offset + 4)[0]
    offset = dacl_offset + 8
    for _ in range(ace_count):
        if offset + 8 > len(sd):
            raise ValueError("short ACE")
        ace_type = sd[offset]
        ace_flags = sd[offset + 1]
        ace_size = struct.unpack_from("<H", sd, offset + 2)[0]
        if ace_size < 8 \
                or offset + ace_size > dacl_offset + acl_size:
            raise ValueError("bad ACE size")
        mask = struct.unpack_from("<I", sd, offset + 4)[0]
        sid_offset = offset + 8
        sid = None
        if ace_type in (5, 11):
            if ace_size < 12:
                raise ValueError("short object ACE")
            flags = struct.unpack_from("<I", sd, offset + 8)[0]
            sid_offset += 4
            if flags & 0x1:
                sid_offset += 16
            if flags & 0x2:
                sid_offset += 16
            # Flag bits beyond the two GUID-presence bits
            # change where the SID sits in ways this
            # parser does not model; the trustee stays
            # unidentified rather than misparsed.
            if flags & ~0x3:
                sid_offset = offset + ace_size
        # The SID must fit inside its own entry, not spill
        # into the next one. An entry too short to hold
        # one is an unidentified trustee, not a parse
        # failure, and grants nothing when its mask is
        # empty of relevant access.
        if sid_offset < offset + ace_size:
            sid = _sid_string(
                sd, sid_offset, offset + ace_size)
        if _ace_grants_insecure_access(
                ace_type, ace_flags, mask, sid,
                current_sid, kind):
            return True
        offset += ace_size
    return _sd_label_insecure(sd)


def _dacl_broadly_readable(sd):
    return _sd_broadly_accessible(sd)


def _sd_components(sd):
    """(control, owner, group, sacl, dacl) of a
    self-relative security descriptor for exact
    comparison, or None when it cannot be parsed within
    its bounds. An absent ACL is None; a present empty
    ACL is its header bytes, a different value."""
    if len(sd) < 20:
        return None
    control = struct.unpack_from("<H", sd, 2)[0]
    if not control & 0x8000:  # SE_SELF_RELATIVE
        return None
    parts = []
    for offset_field in (4, 8):
        offset = struct.unpack_from(
            "<I", sd, offset_field)[0]
        if not offset:
            parts.append(None)
            continue
        sid = _sid_string(sd, offset)
        if sid is None:
            return None
        parts.append(sid)
    for offset_field, present_bit in ((12, 0x0010),
                                      (16, 0x0004)):
        offset = struct.unpack_from(
            "<I", sd, offset_field)[0]
        if not control & present_bit or not offset:
            parts.append(None)
            continue
        if offset + 8 > len(sd):
            return None
        acl_size = struct.unpack_from(
            "<H", sd, offset + 2)[0]
        if acl_size < 8 or offset + acl_size > len(sd):
            return None
        parts.append(sd[offset:offset + acl_size])
    # Owner/group defaulted, DACL/SACL present and
    # defaulted, DACL/SACL protected: the control bits
    # that change what the parts mean. A protected bit
    # only carries meaning beside a present ACL: an
    # absent SACL is the implicit mandatory label and
    # an absent DACL is a null DACL, and the filesystem
    # does not preserve a protected bit for either, so
    # comparing it would refuse every migration of a
    # file with no explicit label. The migration copy
    # forces both protected bits on the descriptor it
    # creates the temp file with; for a present ACL the
    # bit must read back set, or the temp file would
    # take inherited entries from a later parent ACL
    # change while it holds the config.
    judged = control & 0x003F
    if parts[2] is not None:
        judged |= control & 0x2000  # SE_SACL_PROTECTED
    if parts[3] is not None:
        judged |= control & 0x1000  # SE_DACL_PROTECTED
    return (judged, parts[0], parts[1],
            parts[2], parts[3])


def _sd_equal(a, b):
    """True when two security descriptors carry the same
    owner, group, DACL and SACL (the mandatory label
    rides in the SACL), presence and defaulted state
    included. A broad/not-broad verdict is not enough
    for migration: a temp file everyone can read and a
    source one named user can read are both broad, and
    writing the PSK into the temp would widen access."""
    left = _sd_components(a)
    return left is not None and left == _sd_components(b)


def _sd_owner_sid(sd):
    """The owner SID of a self-relative security
    descriptor, or None when it has none or cannot be
    parsed within the descriptor bounds."""
    if len(sd) < 20:
        return None
    control = struct.unpack_from("<H", sd, 2)[0]
    if not control & 0x8000:  # SE_SELF_RELATIVE
        return None
    owner_offset = struct.unpack_from("<I", sd, 4)[0]
    if not owner_offset:
        return None
    return _sid_string(sd, owner_offset)


# Windows file attribute bits used by the migration plan.
_WIN_ATTR_READONLY = 0x00000001
_WIN_ATTR_HIDDEN = 0x00000002
_WIN_ATTR_SYSTEM = 0x00000004
_WIN_ATTR_DIRECTORY = 0x00000010
_WIN_ATTR_ARCHIVE = 0x00000020
_WIN_ATTR_DEVICE = 0x00000040
_WIN_ATTR_NORMAL = 0x00000080
_WIN_ATTR_TEMPORARY = 0x00000100
_WIN_ATTR_SPARSE = 0x00000200
_WIN_ATTR_REPARSE = 0x00000400
_WIN_ATTR_COMPRESSED = 0x00000800
_WIN_ATTR_OFFLINE = 0x00001000
_WIN_ATTR_NOT_INDEXED = 0x00002000
_WIN_ATTR_ENCRYPTED = 0x00004000
_WIN_ATTR_INTEGRITY = 0x00008000
_WIN_ATTR_VIRTUAL = 0x00010000
_WIN_ATTR_NO_SCRUB = 0x00020000
_WIN_ATTR_RECALL_OPEN = 0x00040000
_WIN_ATTR_PINNED = 0x00080000
_WIN_ATTR_UNPINNED = 0x00100000
_WIN_ATTR_RECALL_DATA = 0x00400000


def _windows_attr_plan(attrs):
    """Map the attributes of the file being migrated to
    (creation flags, basic attributes to apply after the
    content is written, make-sparse flag). Attributes that
    describe a cloud placeholder or another state a plain
    replacement cannot reproduce raise OSError instead of
    being dropped."""
    refuse = (_WIN_ATTR_DIRECTORY | _WIN_ATTR_DEVICE
              | _WIN_ATTR_REPARSE | _WIN_ATTR_OFFLINE
              | _WIN_ATTR_INTEGRITY | _WIN_ATTR_VIRTUAL
              | _WIN_ATTR_NO_SCRUB | _WIN_ATTR_RECALL_OPEN
              | _WIN_ATTR_PINNED | _WIN_ATTR_UNPINNED
              | _WIN_ATTR_RECALL_DATA)
    if attrs & refuse or (attrs & _WIN_ATTR_ENCRYPTED
                          and attrs & _WIN_ATTR_COMPRESSED):
        raise OSError("config file attributes %#x cannot be "
                      "preserved; not rewriting" % attrs)
    create_keep = (_WIN_ATTR_HIDDEN | _WIN_ATTR_SYSTEM
                   | _WIN_ATTR_ARCHIVE | _WIN_ATTR_TEMPORARY
                   | _WIN_ATTR_NOT_INDEXED | _WIN_ATTR_ENCRYPTED
                   | _WIN_ATTR_COMPRESSED)
    create_flags = attrs & create_keep or _WIN_ATTR_NORMAL
    basic_keep = (_WIN_ATTR_READONLY | _WIN_ATTR_HIDDEN
                  | _WIN_ATTR_SYSTEM | _WIN_ATTR_ARCHIVE
                  | _WIN_ATTR_TEMPORARY | _WIN_ATTR_NOT_INDEXED)
    basic_attrs = attrs & basic_keep or _WIN_ATTR_NORMAL
    return create_flags, basic_attrs, bool(attrs & _WIN_ATTR_SPARSE)


def _parse_reparse_target(data, link_path):
    """Parse a REPARSE_DATA_BUFFER read from a symlink or
    junction handle and return the target as a path the
    next hop can open. A target in the device namespace is
    returned as-is so the device-path check refuses it
    before any open. Other reparse types raise OSError."""
    if len(data) < 16:
        raise OSError("short reparse data")
    tag = struct.unpack_from("<I", data, 0)[0]
    if tag == 0xA000000C:  # IO_REPARSE_TAG_SYMLINK
        header_len = 20
    elif tag == 0xA0000003:  # IO_REPARSE_TAG_MOUNT_POINT
        header_len = 16
    else:
        raise OSError("not a regular file: %s" % link_path)
    if len(data) < header_len:
        raise OSError("short reparse data")
    # The declared reparse data length bounds every field
    # after the 8-byte header; bytes past it are not part
    # of the target however long the buffer is.
    declared = struct.unpack_from("<H", data, 4)[0]
    if declared < header_len - 8 or 8 + declared > len(data):
        raise OSError("bad reparse target")
    sub_off, sub_len = struct.unpack_from("<HH", data, 8)
    start = header_len + sub_off
    end = start + sub_len
    if sub_len == 0 or sub_len % 2 or end > 8 + declared:
        raise OSError("bad reparse target")
    try:
        target = data[start:end].decode("utf-16-le")
    except UnicodeDecodeError:
        raise OSError("bad reparse target")
    if "\x00" in target or any(
            0xD800 <= ord(c) <= 0xDFFF for c in target):
        # An embedded NUL would truncate the path at the
        # next CreateFileW, opening a different file than
        # the one that was checked; a lone surrogate has
        # no valid encoding at all.
        raise OSError("bad reparse target")
    # An NT-namespace or long-path target is literal: a
    # trailing dot or space in a component is part of the
    # name. Returning it in ordinary form would let Win32
    # normalization strip that and open a sibling entry,
    # so it is returned in long form with its identity
    # intact. Prefix matching is case-insensitive, as the
    # namespace itself is.
    lower = target.lower()
    if lower.startswith("\\??\\unc\\"):
        return "\\\\?\\UNC\\" + target[len("\\??\\UNC\\"):]
    if lower.startswith("\\??\\"):
        rest = target[len("\\??\\"):]
        if len(rest) >= 3 and rest[1] == ":" \
                and rest[0].isascii() and rest[0].isalpha() \
                and rest[2] == "\\":
            return "\\\\?\\" + rest
        return target
    if lower.startswith("\\\\?\\"):
        return target
    if target.startswith("\\\\") or (
            len(target) >= 3 and target[1] == ":"
            and target[2] == "\\"):
        # A stored absolute target names entries as
        # stored, in ordinary spelling included: a
        # trailing-dot component is preserved in
        # long-path form instead of stripped to a sibling.
        return _win_literal_safe_form(target)
    if len(target) >= 2 and target[1] == ":":
        raise OSError("not a regular file: %s" % link_path)
    # Rooted and relative targets are returned as written;
    # the traversal splices them onto the verified prefix
    # and parses their components literally, as stored.
    return target


_WIN_DLLS = None
_WIN_DLLS_LOCK = threading.Lock()


def _win_dlls():
    """Load kernel32/advapi32/user32 once, with
    use_last_error so ctypes.get_last_error() reports the
    error from the call that just failed, and with full
    prototypes so 64-bit handles and pointers are never
    truncated to a default int."""
    global _WIN_DLLS
    if _WIN_DLLS is not None:
        return _WIN_DLLS
    with _WIN_DLLS_LOCK:
        if _WIN_DLLS is not None:
            return _WIN_DLLS
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        vp = ctypes.c_void_p
        u32 = ctypes.c_uint32
        i32 = ctypes.c_int32
        kernel32.CreateFileW.restype = vp
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p, u32, u32, vp, u32, u32, vp]
        kernel32.CloseHandle.restype = i32
        kernel32.CloseHandle.argtypes = [vp]
        kernel32.DeviceIoControl.restype = i32
        kernel32.DeviceIoControl.argtypes = [
            vp, u32, vp, u32, vp, u32,
            ctypes.POINTER(u32), vp]
        kernel32.GetFileInformationByHandle.restype = i32
        kernel32.GetFileInformationByHandle.argtypes = [vp, vp]
        kernel32.GetFileInformationByHandleEx.restype = i32
        kernel32.GetFileInformationByHandleEx.argtypes = [
            vp, i32, vp, u32]
        kernel32.GetFileType.restype = u32
        kernel32.GetFileType.argtypes = [vp]
        kernel32.SetFileInformationByHandle.restype = i32
        kernel32.SetFileInformationByHandle.argtypes = [
            vp, i32, vp, u32]
        kernel32.ReplaceFileW.restype = i32
        kernel32.ReplaceFileW.argtypes = [
            ctypes.c_wchar_p, ctypes.c_wchar_p,
            ctypes.c_wchar_p, u32, vp, vp]
        kernel32.LocalFree.restype = vp
        kernel32.LocalFree.argtypes = [vp]
        kernel32.GetCurrentProcess.restype = vp
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.DuplicateHandle.restype = i32
        kernel32.DuplicateHandle.argtypes = [
            vp, vp, vp, ctypes.POINTER(vp), u32, i32, u32]
        advapi32.GetSecurityInfo.restype = u32
        advapi32.GetSecurityInfo.argtypes = [
            vp, i32, u32, vp, vp, vp, vp, ctypes.POINTER(vp)]
        advapi32.SetSecurityDescriptorControl.restype = i32
        advapi32.SetSecurityDescriptorControl.argtypes = [
            vp, ctypes.c_uint16, ctypes.c_uint16]
        advapi32.SetSecurityInfo.restype = u32
        advapi32.SetSecurityInfo.argtypes = [
            vp, i32, u32, vp, vp, vp, vp]
        advapi32.GetSecurityDescriptorLength.restype = u32
        advapi32.GetSecurityDescriptorLength.argtypes = [vp]
        advapi32.OpenProcessToken.restype = i32
        advapi32.OpenProcessToken.argtypes = [
            vp, u32, ctypes.POINTER(vp)]
        advapi32.GetTokenInformation.restype = i32
        advapi32.GetTokenInformation.argtypes = [
            vp, i32, vp, u32, ctypes.POINTER(u32)]
        advapi32.ConvertSidToStringSidW.restype = i32
        advapi32.ConvertSidToStringSidW.argtypes = [
            vp, ctypes.POINTER(ctypes.c_wchar_p)]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = i32
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            ctypes.c_wchar_p, u32, ctypes.POINTER(vp),
            ctypes.POINTER(u32)]
        user32.MessageBoxW.restype = i32
        user32.MessageBoxW.argtypes = [
            vp, ctypes.c_wchar_p, ctypes.c_wchar_p, u32]
        _WIN_DLLS = (kernel32, advapi32, user32)
        return _WIN_DLLS


def _win_error():
    import ctypes
    return ctypes.WinError(ctypes.get_last_error())


def _win_current_sid():
    """The current process user's SID as a string."""
    import ctypes
    kernel32, advapi32, _user32 = _win_dlls()
    token = ctypes.c_void_p()
    # TOKEN_QUERY
    if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x8,
            ctypes.byref(token)):
        raise _win_error()
    try:
        size = ctypes.c_uint32()
        # TokenUser; first call reports the buffer size.
        advapi32.GetTokenInformation(
            token, 1, None, 0, ctypes.byref(size))
        if size.value < ctypes.sizeof(ctypes.c_void_p) + 8 \
                or size.value > 65536:
            raise OSError("cannot read current user SID")
        buf = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(
                token, 1, buf, size.value, ctypes.byref(size)):
            raise _win_error()
        if size.value < ctypes.sizeof(ctypes.c_void_p) + 8 \
                or size.value > len(buf):
            raise OSError("cannot read current user SID")
        # TOKEN_USER starts with the SID pointer, which
        # must point inside the returned buffer, and the
        # whole SID it names must fit there too: the
        # conversion call reads the sub-authority count
        # and every sub-authority behind the pointer.
        sid_ptr = ctypes.c_void_p.from_buffer_copy(
            buf.raw[:ctypes.sizeof(ctypes.c_void_p)]).value
        base = ctypes.addressof(buf)
        if not sid_ptr or not base <= sid_ptr \
                <= base + size.value - 8:
            raise OSError("cannot read current user SID")
        sid_offset = sid_ptr - base
        if _sid_string(buf.raw, sid_offset,
                       size.value) is None:
            raise OSError("cannot read current user SID")
        text = ctypes.c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(
                ctypes.c_void_p(sid_ptr), ctypes.byref(text)):
            raise _win_error()
        try:
            return text.value
        finally:
            kernel32.LocalFree(
                ctypes.cast(text, ctypes.c_void_p))
    finally:
        kernel32.CloseHandle(token)


def _win_user_only_sd():
    """A protected security descriptor granting the current
    user full access and nobody else. Returns (sd, sid);
    the caller LocalFrees sd."""
    import ctypes
    _kernel32, advapi32, _user32 = _win_dlls()
    sid = _win_current_sid()
    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "D:P(A;;FA;;;" + sid + ")", 1,
            ctypes.byref(sd), None):
        raise _win_error()
    return sd, sid


def _win_sd_bytes(handle, info):
    """Read a security descriptor from an open handle as
    bytes. info is the SECURITY_INFORMATION mask."""
    import ctypes
    kernel32, advapi32, _user32 = _win_dlls()
    sd = ctypes.c_void_p()
    rc = advapi32.GetSecurityInfo(
        ctypes.c_void_p(handle), 1, info,
        None, None, None, None, ctypes.byref(sd))
    if rc:
        raise OSError(rc, "cannot read file ACL")
    try:
        if not sd.value:
            raise OSError("cannot read file ACL")
        length = advapi32.GetSecurityDescriptorLength(sd)
        if not length or length > (1 << 20):
            raise OSError("cannot read file ACL")
        return ctypes.string_at(sd.value, length)
    finally:
        kernel32.LocalFree(sd)


def _win_handle_broadly_accessible(handle, kind, current_sid):
    """Broad-access verdict for one open handle, from its
    owner, DACL and mandatory integrity label. A label
    below medium, or without the no-write-up policy,
    lets a lower-integrity process running as the same
    user reach the object through the owner grant, so it
    is broad; no label is the implicit medium label. A
    file with a hard link count other than one is broad:
    another name for the same file sits in a directory
    this walk never judged, and a rewrite by replacement
    would leave the old bytes behind at that name."""
    if kind == _ACE_FILE \
            and _win_file_attributes(handle).links != 1:
        return True
    # OWNER | DACL | LABEL
    data = _win_sd_bytes(handle, 0x1 | 0x4 | 0x10)
    try:
        return _sd_broadly_accessible(data, current_sid, kind)
    except ValueError as e:
        raise OSError("cannot parse file ACL: %s" % e)


def _win_reset_dacl(handle, sd):
    """Replace the DACL of an open handle with the DACL
    of a self-relative security descriptor, protected
    from inheriting directory entries. The handle must
    carry WRITE_DAC."""
    import ctypes
    _kernel32, advapi32, _user32 = _win_dlls()
    length = advapi32.GetSecurityDescriptorLength(sd)
    if not length or length > (1 << 20):
        raise OSError("cannot read file ACL")
    raw = ctypes.string_at(sd.value, length)
    if len(raw) < 20:
        raise OSError("cannot parse file ACL")
    control = struct.unpack_from("<H", raw, 2)[0]
    dacl_offset = struct.unpack_from("<I", raw, 16)[0]
    if not control & 0x8000 or not dacl_offset \
            or dacl_offset + 8 > len(raw):
        raise OSError("cannot parse file ACL")
    # SE_FILE_OBJECT; DACL | PROTECTED_DACL.
    rc = advapi32.SetSecurityInfo(
        ctypes.c_void_p(handle), 1, 0x4 | 0x80000000,
        None, None,
        ctypes.c_void_p(sd.value + dacl_offset), None)
    if rc:
        raise OSError(rc, "cannot reset file ACL")


def _win_create_file(path, access, share=0x1 | 0x2 | 0x4,
                     disposition=3, flags=0x00200000 | 0x02000000,
                     security=None):
    """CreateFileW, by default with
    FILE_FLAG_OPEN_REPARSE_POINT: the handle names the
    object at path itself, never the target of a link
    swapped in after a check, so a link to a pipe or device
    is inspected instead of connected to. security is a
    security-descriptor pointer value or None."""
    import ctypes
    if "\x00" in path or _has_surrogate(path):
        raise OSError("not a regular file: %s" % path)
    for value in (access, share, disposition, flags):
        if isinstance(value, bool) \
                or not isinstance(value, int) \
                or not 0 <= value <= 0xFFFFFFFF:
            raise OSError("invalid file access parameters")
    if security is not None and (
            isinstance(security, bool)
            or not isinstance(security, int)
            or security <= 0):
        raise OSError("invalid security descriptor")
    kernel32, _advapi32, _user32 = _win_dlls()
    security_arg = None
    if security is not None:
        class _SecurityAttributes(ctypes.Structure):
            _fields_ = [("length", ctypes.c_uint32),
                        ("descriptor", ctypes.c_void_p),
                        ("inherit", ctypes.c_int32)]

        attrs = _SecurityAttributes(
            length=ctypes.sizeof(_SecurityAttributes),
            descriptor=security, inherit=0)
        security_arg = ctypes.byref(attrs)
    handle = kernel32.CreateFileW(
        _win_long_path_form(path), access, share,
        security_arg, disposition, flags, None)
    if not handle or handle == ctypes.c_void_p(-1).value:
        raise _win_error()
    return handle


def _win_reparse_target(handle, link_path):
    """Read the target of the symlink or junction named by
    an open reparse-point handle. The target is read from
    the link itself; resolving it through the filesystem
    would follow it into whatever it points at."""
    import ctypes
    kernel32, _advapi32, _user32 = _win_dlls()
    buf = ctypes.create_string_buffer(16 * 1024)
    returned = ctypes.c_uint32()
    # FSCTL_GET_REPARSE_POINT
    if not kernel32.DeviceIoControl(
            ctypes.c_void_p(handle), 0x000900A8, None, 0,
            ctypes.cast(buf, ctypes.c_void_p), len(buf),
            ctypes.byref(returned), None):
        raise _win_error()
    if returned.value > len(buf):
        raise OSError("bad reparse data")
    return _parse_reparse_target(buf.raw[:returned.value],
                                 link_path)


def _win_file_attributes(handle):
    import ctypes

    class _Info(ctypes.Structure):
        # BY_HANDLE_FILE_INFORMATION packs its FILETIME
        # fields at 4-byte alignment.
        _pack_ = 4
        _fields_ = [("attrs", ctypes.c_uint32),
                    ("created", ctypes.c_uint64),
                    ("accessed", ctypes.c_uint64),
                    ("written", ctypes.c_uint64),
                    ("volume", ctypes.c_uint32),
                    ("size_high", ctypes.c_uint32),
                    ("size_low", ctypes.c_uint32),
                    ("links", ctypes.c_uint32),
                    ("index_high", ctypes.c_uint32),
                    ("index_low", ctypes.c_uint32)]

    info = _Info()
    kernel32, _advapi32, _user32 = _win_dlls()
    if not kernel32.GetFileInformationByHandle(
            ctypes.c_void_p(handle), ctypes.byref(info)):
        raise _win_error()
    return info


# FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL |
# SYNCHRONIZE
_WIN_DIR_ACCESS = 0x20 | 0x80 | 0x20000 | 0x100000


def _win_close(handle):
    import ctypes
    if handle:
        kernel32, _advapi32, _user32 = _win_dlls()
        kernel32.CloseHandle(ctypes.c_void_p(handle))


def _win_close_result(res, keep_handle=False):
    if res is None:
        return
    if not keep_handle and not res["handle_in_dirs"]:
        _win_close(res["handle"])
    for handle in reversed(res["dirs"]):
        if keep_handle and res["handle_in_dirs"] \
                and handle == res["handle"]:
            continue
        _win_close(handle)
    for handle, _kind in reversed(res.get("retained", [])):
        _win_close(handle)


def _win_traverse(path, access, share=0x1 | 0x2 | 0x4,
                  disposition=3, flags=0, security=None,
                  follow_final=True, degraded=None):
    """Walk path component by component. Every intermediate
    directory is opened as a reparse point under the
    verified prefix and held without delete sharing; a
    junction or symlink at any depth is expanded from its
    reparse data and rechecked, so an intermediate link to
    a UNC pipe share is refused before it is opened.
    degraded, when given, is a one-element list set when a
    directory could be traversed but not inspected."""
    kernel32, _advapi32, _user32 = _win_dlls()

    def open_dir(candidate):
        try:
            return _win_create_file(
                candidate, _WIN_DIR_ACCESS, share=0x1 | 0x2,
                disposition=3,
                flags=0x00200000 | 0x02000000)
        except OSError as e:
            if e.errno != 5:  # ERROR_ACCESS_DENIED
                raise
            if degraded is not None:
                degraded[0] = True
            return _win_create_file(
                candidate, 0x20 | 0x80 | 0x100000,
                share=0x1 | 0x2, disposition=3,
                flags=0x00200000 | 0x02000000)

    def open_root(root):
        handle = open_dir(root)
        try:
            info = _win_file_attributes(handle)
            if info.attrs & 0x400 or not info.attrs & 0x10:
                raise OSError("not a regular file: %s" % path)
            import ctypes
            if kernel32.GetFileType(
                    ctypes.c_void_p(handle)) != 1:
                raise OSError("not a regular file: %s" % path)
        except BaseException:
            _win_close(handle)
            raise
        return handle

    def open_component(parent, prefix, comp, final):
        candidate = prefix + comp
        if final:
            handle = _win_create_file(
                candidate, access, share=share,
                disposition=disposition,
                flags=flags | 0x00200000 | 0x02000000,
                security=security)
        else:
            handle = open_dir(candidate)
        try:
            info = _win_file_attributes(handle)
            res = {"handle": handle,
                   "directory": bool(info.attrs & 0x10),
                   "reparse": bool(info.attrs & 0x400)}
            if res["reparse"] and not (
                    final and not follow_final):
                res["target"] = _win_reparse_target(
                    handle, candidate)
            return res
        except BaseException:
            _win_close(handle)
            raise

    ops = {"open_root": open_root,
           "open_component": open_component,
           "close": _win_close}
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""
    return _traverse_windows_path(path, cwd, follow_final, ops)


def _win_validate_regular(handle, path):
    import ctypes
    kernel32, _advapi32, _user32 = _win_dlls()
    info = _win_file_attributes(handle)
    if info.attrs & (0x400 | 0x10):
        raise OSError("not a regular file: %s" % path)
    if kernel32.GetFileType(ctypes.c_void_p(handle)) != 1:
        raise OSError("not a regular file: %s" % path)


def _win_traverse_dir(directory, degraded=None):
    """Walk to a directory, expanding links at every depth.
    The caller closes the result."""
    res = _win_traverse(
        directory, _WIN_DIR_ACCESS, share=0x1 | 0x2,
        disposition=3, follow_final=True, degraded=degraded)
    try:
        info = _win_file_attributes(res["handle"])
        if not info.attrs & 0x10 or info.attrs & 0x400:
            raise OSError("not a directory: %s" % directory)
        import ctypes
        kernel32, _advapi32, _user32 = _win_dlls()
        if kernel32.GetFileType(
                ctypes.c_void_p(res["handle"])) != 1:
            raise OSError("not a directory: %s" % directory)
    except BaseException:
        _win_close_result(res)
        raise
    return res


def _win_join(directory, name):
    if directory.endswith("\\"):
        return directory + name
    return directory + "\\" + name


def _win_stat_handle(handle):
    """fstat identity of an open handle, through a
    duplicated handle so the original stays owned by its
    traversal."""
    import ctypes
    import msvcrt
    kernel32, _advapi32, _user32 = _win_dlls()
    dup = ctypes.c_void_p()
    proc = kernel32.GetCurrentProcess()
    # DUPLICATE_SAME_ACCESS
    if not kernel32.DuplicateHandle(
            proc, ctypes.c_void_p(handle), proc,
            ctypes.byref(dup), 0, 0, 0x2):
        raise _win_error()
    if not dup.value:
        raise OSError("cannot duplicate handle")
    try:
        fd = msvcrt.open_osfhandle(
            dup.value, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except BaseException:
        _win_close(dup.value)
        raise
    try:
        st = os.fstat(fd)
        return (st.st_dev, st.st_ino, st.st_mtime_ns,
                st.st_size)
    finally:
        os.close(fd)


def _win_open_regular_fd(path, access=0x80000000):
    """Open a regular file on Windows without ever following
    a link into a pipe or device at any depth: components
    are walked one at a time, links are expanded from
    their reparse data and rechecked, and the final handle
    must be a disk file."""
    import msvcrt
    res = _win_traverse(path, access, follow_final=True)
    try:
        _win_validate_regular(res["handle"], path)
        fd = msvcrt.open_osfhandle(
            res["handle"],
            os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except BaseException:
        _win_close_result(res)
        raise
    _win_close_result(res, keep_handle=True)
    return fd


def _win_resolve_link_target(path):
    """Return the file a symlinked or junction path points
    at, expanding every component from its reparse data.
    A path that is not a link resolves to itself."""
    res = _win_traverse(path, 0x80000000, follow_final=True)
    try:
        return res["resolved"]
    finally:
        _win_close_result(res)


def _win_set_basic_attrs(handle, attrs):
    """Set the basic file attributes on an open handle
    (FileBasicInfo); zero timestamps leave times unchanged."""
    import ctypes

    class _Basic(ctypes.Structure):
        _fields_ = [("created", ctypes.c_int64),
                    ("accessed", ctypes.c_int64),
                    ("written", ctypes.c_int64),
                    ("changed", ctypes.c_int64),
                    ("attrs", ctypes.c_uint32),
                    ("reserved", ctypes.c_uint32)]

    info = _Basic(attrs=attrs)
    kernel32, _advapi32, _user32 = _win_dlls()
    if not kernel32.SetFileInformationByHandle(
            ctypes.c_void_p(handle), 0, ctypes.byref(info),
            ctypes.sizeof(info)):
        raise _win_error()


def _win_create_temp_with_security(directory, prefix,
                                   sd_value, create_flags,
                                   expected_parent=None):
    """Create a temp file in directory with the given
    security descriptor applied at creation. The directory
    is walked component by component and held while the
    temp file is created under it, so an intermediate
    junction to a pipe share is refused and a verified
    directory cannot be swapped mid-creation. When
    expected_parent is given, the walked directory must
    still be that directory: the same path spelling can
    reach a different directory holding a hard link to
    the file being rewritten. Returns (handle, tmp_path)."""
    dir_res = _win_traverse_dir(directory)
    try:
        if expected_parent is not None \
                and _win_handle_identity(
                    dir_res["handle"]) \
                != tuple(expected_parent):
            raise OSError(
                "config parent directory changed since "
                "it was read; not rewriting")
        for _attempt in range(100):
            tmp_path = _win_join(
                dir_res["resolved"],
                prefix + secrets.token_hex(8) + ".tmp")
            # GENERIC_READ | GENERIC_WRITE, with DELETE
            # where the copied DACL grants it so an
            # unpublished temp file can be removed by
            # handle; a DACL without it retries without,
            # and cleanup falls back to the identity-
            # checked path. Sharing is full so a scrub
            # handle can be reopened and publish can
            # verify the file while it is held; the
            # security descriptor applied at creation,
            # not the sharing mode, keeps other accounts
            # out. CREATE_NEW.
            for access in (0x80000000 | 0x40000000 | 0x10000,
                           0x80000000 | 0x40000000):
                try:
                    handle = _win_create_file(
                        tmp_path, access,
                        share=0x1 | 0x2 | 0x4, disposition=1,
                        flags=create_flags | 0x02000000,
                        security=sd_value)
                    if _win_file_attributes(handle).links != 1:
                        _win_delete_handle(handle)
                        _win_close(handle)
                        raise OSError(
                            "temp file cannot be restricted "
                            "to the owner")
                    return handle, tmp_path
                except OSError as e:
                    if e.errno in (80, 183):  # exists
                        break
                    if e.errno == 5 \
                            and access & 0x10000:
                        continue
                    raise
        raise OSError("cannot create temp file")
    finally:
        _win_close_result(dir_res)


def _win_handle_identity(handle):
    """Identity of the file or directory an open handle
    names, as a tagged tuple compared whole. The
    FileIdInfo form carries a 64-bit volume serial
    number and a 128-bit file identifier, so two
    volumes that share the legacy 32-bit serial number,
    or two files whose legacy 64-bit index collides on
    a filesystem with wider identifiers, do not compare
    equal. A filesystem that cannot answer FileIdInfo
    falls back to the legacy volume serial and file
    index, tagged so the two forms never compare equal
    to each other."""
    import ctypes
    kernel32, _advapi32, _user32 = _win_dlls()
    buf = ctypes.create_string_buffer(24)
    # FileIdInfo: volume serial (8), file id (16).
    if kernel32.GetFileInformationByHandleEx(
            ctypes.c_void_p(handle), 18, buf, len(buf)):
        raw = buf.raw
        return (1,
                int.from_bytes(raw[0:8], "little"),
                int.from_bytes(raw[8:16], "little"),
                int.from_bytes(raw[16:24], "little"))
    info = _win_file_attributes(handle)
    return (2, info.volume,
            (info.index_high << 32) | info.index_low, 0)


def _win_reopen_scrub(tmp_path, tmp_ident):
    """Reopen a created temp file with full sharing,
    verified against the created identity, as the scrub
    handle cleanup empties the file through even after
    its name was swapped or moved. The path is walked
    component by component without following a final
    link: opening the full path directly would follow an
    intermediate component swapped to a junction, into
    whatever directory or share it names, before the
    identity check could refuse it. Returns the handle,
    or None when the reopen cannot be verified, in
    which case cleanup falls back to the
    identity-checked path."""
    res = None
    # GENERIC_READ | GENERIC_WRITE, with DELETE where
    # the copied DACL grants it: a DACL that denies
    # DELETE must not also deny the scrub reopen, or an
    # unpublished temp file that cannot be deleted
    # keeps its bytes as well. OPEN_EXISTING.
    for access in (0x80000000 | 0x40000000 | 0x10000,
                   0x80000000 | 0x40000000):
        try:
            res = _win_traverse(
                tmp_path, access,
                share=0x1 | 0x2 | 0x4, disposition=3,
                follow_final=False)
            break
        except OSError as e:
            if e.errno != 5 or not access & 0x10000:
                return None
    if res is None:
        return None
    try:
        _win_validate_regular(res["handle"], tmp_path)
        if _win_handle_identity(res["handle"]) \
                != tuple(tmp_ident):
            raise OSError("temp file changed")
    except OSError:
        _win_close_result(res)
        return None
    handle = res["handle"]
    _win_close_result(res, keep_handle=True)
    return handle


def _win_scrub_handle(handle):
    """Empty the file a scrub handle names, clearing a
    read-only attribute first, so a temp file moved to
    another name before cleanup does not survive there
    with its bytes."""
    import ctypes
    if not handle:
        return
    kernel32, _advapi32, _user32 = _win_dlls()
    try:
        _win_set_basic_attrs(handle, _WIN_ATTR_NORMAL)
    except OSError:
        pass
    if kernel32.SetFilePointer(
            ctypes.c_void_p(handle), 0, None, 0) \
            != 0xFFFFFFFF:
        kernel32.SetEndOfFile(ctypes.c_void_p(handle))


def _win_create_migrated_temp(target, ident,
                             parent_ident=None):
    """Create the migration temp file carrying the verified
    config file's owner, group, DACL and mandatory label
    from the moment it is created, so config bytes are
    never written under wider access than the original.
    A config owned by another principal, a system account
    included, is not rewritten: the replacement could not
    carry that owner, and silently changing it is worse
    than leaving the file unmigrated for the caller to
    warn about. Returns (fd, tmp_path, basic_attrs,
    tmp_ident, scrub_handle, target_ident), where
    target_ident is the wide identity of the verified
    config file for the publish check; any failure
    raises OSError and leaves the original untouched."""
    import ctypes
    import msvcrt
    kernel32, advapi32, _user32 = _win_dlls()
    # GENERIC_READ | READ_CONTROL, walked component by
    # component with the directories held.
    res = _win_traverse(target, 0x80000000 | 0x20000,
                        follow_final=True)
    try:
        src_handle = res["handle"]
        _win_validate_regular(src_handle, target)
        if _win_stat_handle(src_handle) != ident:
            raise OSError("config changed since it was read; "
                          "not rewriting")
        target_ident = _win_handle_identity(src_handle)
        if parent_ident is None \
                or _win_handle_identity(res["parent"]) \
                != tuple(parent_ident):
            raise OSError(
                "config parent directory changed since "
                "it was read; not rewriting")
        attrs = _win_file_attributes(src_handle).attrs
        create_flags, basic_attrs, sparse = \
            _windows_attr_plan(attrs)
        sid = _win_current_sid()
        sd = ctypes.c_void_p()
        # OWNER | GROUP | DACL | LABEL
        rc = advapi32.GetSecurityInfo(
            ctypes.c_void_p(src_handle), 1,
            0x1 | 0x2 | 0x4 | 0x10, None, None, None, None,
            ctypes.byref(sd))
        if rc:
            raise OSError(rc, "cannot read config ACL")
        try:
            # The owner judged is the owner in the copied
            # descriptor itself, the one the temp file
            # will be created with: a separate owner read
            # could pass while the copied descriptor
            # carries another principal the creation
            # cannot assign.
            length = advapi32.GetSecurityDescriptorLength(sd)
            copied = ctypes.string_at(sd.value, length) \
                if length else b""
            if _sd_owner_sid(copied) != sid:
                raise OSError(
                    "config file owner cannot be preserved; "
                    "not rewriting")
            # The copied DACL and label are complete as
            # read; protect them from inheriting directory
            # entries the original did not have.
            # SE_DACL_PROTECTED | SE_SACL_PROTECTED
            if not advapi32.SetSecurityDescriptorControl(
                    sd, 0x1000 | 0x2000, 0x1000 | 0x2000):
                raise _win_error()
            parent = res["dir_paths"][-1]
            handle, tmp_path = _win_create_temp_with_security(
                parent, ".config-", sd.value, create_flags,
                expected_parent=parent_ident)
            tmp_ident = None
            scrub = None
            try:
                tmp_ident = _win_handle_identity(handle)
                if sparse:
                    returned = ctypes.c_uint32()
                    # FSCTL_SET_SPARSE
                    if not kernel32.DeviceIoControl(
                            ctypes.c_void_p(handle), 0x000900C4,
                            None, 0, None, 0,
                            ctypes.byref(returned), None):
                        raise _win_error()
                # Verify the attributes that protect the
                # content at rest actually took effect on
                # this volume before any content is written.
                tmp_attrs = _win_file_attributes(handle).attrs
                at_rest = (_WIN_ATTR_ENCRYPTED
                           | _WIN_ATTR_COMPRESSED
                           | _WIN_ATTR_SPARSE)
                if tmp_attrs & at_rest != attrs & at_rest:
                    raise OSError(
                        "config file attributes cannot be "
                        "preserved; not rewriting")
                # A volume that cannot carry the copied
                # security must not leave the temp file
                # under different access than the
                # original while it holds the PSK. The
                # comparison is exact, owner, group,
                # DACL and label included: two different
                # grants can both be broad, and a null
                # DACL replaced by an inherited one is a
                # different descriptor, not a preserved
                # one.
                length = advapi32.GetSecurityDescriptorLength(
                    sd)
                expected = ctypes.string_at(sd.value, length) \
                    if length else b""
                if not _sd_equal(
                        expected,
                        _win_sd_bytes(
                            handle, 0x1 | 0x2 | 0x4 | 0x10)):
                    raise OSError(
                        "config file access cannot be "
                        "preserved; not rewriting")
                scrub = _win_reopen_scrub(tmp_path, tmp_ident)
                fd = msvcrt.open_osfhandle(
                    handle,
                    os.O_RDWR | getattr(os, "O_BINARY", 0))
                handle = None
                return fd, tmp_path, basic_attrs, tmp_ident, \
                    scrub, target_ident
            except BaseException:
                if scrub is not None:
                    _win_scrub_handle(scrub)
                    _win_delete_handle(scrub)
                    _win_close(scrub)
                if handle is not None:
                    _win_delete_handle(handle)
                    _win_close(handle)
                _win_remove_temp(tmp_path, tmp_ident)
                raise
        finally:
            kernel32.LocalFree(sd)
    finally:
        _win_close_result(res)


def _win_verify_identity(res, path, ident):
    _win_validate_regular(res["handle"], path)
    # The wide identity alone, without timestamps: the
    # temp file's mtime legitimately moves while it is
    # written.
    if ident is None or _win_handle_identity(
            res["handle"]) != tuple(ident):
        raise OSError("%s changed since it was checked" % path)


def _win_replace_file(tmp_path, target, tmp_ident=None,
                      target_ident=None, parent_ident=None,
                      published=None):
    """Publish the migration temp file over the config file
    with ReplaceFile, which merges the original file's
    attributes and ACLs onto the replacement. Both paths
    are walked and identity-checked first, the temp file
    and its target must sit in the same held directory,
    the directory the config was read from when
    parent_ident is given, and the verified directories
    are held without delete sharing across the publish,
    so an intermediate junction cannot be swapped in
    between the check and the replace and a repointed
    parent link cannot rename the temp file into a
    directory it was never created in, nor publish over
    a hard link to the same inode in another directory.
    The published entry is identity-checked again
    afterwards, so a swap inside the final window is
    reported instead of silently accepted; published,
    when a list is given, records that the replace
    itself happened before that check, so the caller
    does not run temp cleanup against an entry planted
    at the temp name after publishing. The
    merge-error-ignore flags are not used."""
    kernel32, _advapi32, _user32 = _win_dlls()
    tmp_res = _win_traverse(
        tmp_path, 0x80 | 0x20000 | 0x10000,
        follow_final=False)
    try:
        _win_verify_identity(tmp_res, tmp_path, tmp_ident)
        if _win_file_attributes(tmp_res["handle"]).links != 1:
            raise OSError(
                "temp file changed since it was written; "
                "not rewriting")
        target_res = _win_traverse(
            target, 0x80 | 0x20000, follow_final=False)
        try:
            _win_verify_identity(
                target_res, target, target_ident)
            # A hardlinked target keeps its old bytes at
            # the other name after replacement, PSK
            # included, in a directory this walk never
            # judged.
            if _win_file_attributes(
                    target_res["handle"]).links != 1:
                raise OSError(
                    "config file access cannot be "
                    "preserved; not rewriting")
            if _win_handle_identity(tmp_res["parent"]) \
                    != _win_handle_identity(
                        target_res["parent"]) \
                    or (parent_ident is not None
                        and _win_handle_identity(
                            target_res["parent"])
                        != tuple(parent_ident)):
                raise OSError(
                    "temp file parent changed since it "
                    "was written; not rewriting")
            _win_close(tmp_res["handle"])
            tmp_res["handle"] = None
            _win_close(target_res["handle"])
            target_res["handle"] = None
            if not kernel32.ReplaceFileW(
                    _win_long_path_form(target_res["resolved"]),
                    _win_long_path_form(tmp_res["resolved"]),
                    None, 0, None, None):
                raise _win_error()
            if published is not None:
                published.append(True)
            published_res = _win_traverse(
                target_res["resolved"],
                0x80 | 0x20000, follow_final=False)
            try:
                _win_verify_identity(
                    published_res, target, tmp_ident)
            finally:
                _win_close_result(published_res)
        finally:
            _win_close_result(target_res)
    finally:
        _win_close_result(tmp_res)


def _win_delete_retryable(err_no):
    """True when a failed temp-file delete open or
    disposition is worth retrying: another process
    briefly holding the file without delete sharing (a
    scanner or indexer pass over a just-written temp
    file) surfaces as a sharing, lock, or access-denied
    failure that clears on its own. Any other failure
    is final, so cleanup never spins on a real refusal."""
    # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION,
    # ERROR_LOCK_VIOLATION.
    return err_no in (5, 32, 33)


def _win_delete_handle(handle):
    """Delete the file named by an open handle, clearing a
    read-only attribute first. The handle itself is the
    identity, so cleanup of a file whose identity could
    not be recorded still removes exactly the file that
    was created and nothing a swapped path names. A
    transient sharing, lock, or access-denied failure is
    retried a bounded number of times: a single attempt
    would leave the temp file behind whenever another
    process held it briefly without delete sharing.
    Returns True when the disposition was set."""
    import ctypes
    if not handle:
        return False
    kernel32, _advapi32, _user32 = _win_dlls()
    try:
        _win_set_basic_attrs(handle, _WIN_ATTR_NORMAL)
    except OSError:
        pass
    # FileDispositionInfoEx: delete, POSIX semantics,
    # ignore read-only.
    flags = ctypes.c_uint32(0x1 | 0x2 | 0x10)
    for attempt in range(10):
        if kernel32.SetFileInformationByHandle(
                ctypes.c_void_p(handle), 21,
                ctypes.byref(flags), ctypes.sizeof(flags)):
            return True
        if not _win_delete_retryable(
                ctypes.get_last_error()) \
                or attempt == 9:
            return False
        time.sleep(min(0.01 * (1 << attempt), 0.1))
    return False


def _win_remove_temp(path, ident=None):
    """Remove a temp file that was not published, but only
    when the path still names the exact file that was
    created: a path swapped or replanted after publishing
    is left alone. Removal is by handle, clearing a
    read-only attribute first. The DELETE open retries
    transient sharing failures, and a copied DACL that
    denies DELETE to its owner is reset to owner-only
    through the owner's WRITE_DAC right, after the
    identity and owner are verified, so the temp file
    does not survive undeletable with its bytes."""
    if not path or ident is None:
        return
    dacl_reset = False
    for attempt in range(10):
        try:
            # DELETE plus attribute access only.
            res = _win_traverse(
                path, 0x10000 | 0x100 | 0x80,
                follow_final=False)
        except OSError as e:
            if e.errno == 5 and not dacl_reset:
                dacl_reset = True
                if _win_reset_temp_dacl(path, ident):
                    continue
                return
            if not _win_delete_retryable(e.errno) \
                    or attempt == 9:
                return
            time.sleep(min(0.01 * (1 << attempt), 0.1))
            continue
        try:
            try:
                _win_verify_identity(res, path, ident)
            except OSError:
                return
            _win_delete_handle(res["handle"])
            return
        finally:
            _win_close_result(res)


def _win_reset_temp_dacl(path, ident):
    """Reset the DACL of the exact temp file at path to
    owner-only, so a copied DACL denying DELETE does not
    leave it undeletable. The file is reached by walking
    every component, its identity must still be the
    created file, and its owner must be the current user
    exactly: another owner's file is left untouched.
    Returns True when the DACL was reset."""
    try:
        # WRITE_DAC | READ_CONTROL |
        # FILE_READ_ATTRIBUTES. The owner holds
        # WRITE_DAC implicitly even when the DACL
        # grants no DELETE.
        res = _win_traverse(
            path, 0x40000 | 0x20000 | 0x80,
            follow_final=False)
    except OSError:
        return False
    sd = None
    try:
        _win_verify_identity(res, path, ident)
        if _sd_owner_sid(_win_sd_bytes(
                res["handle"], 0x1)) \
                != _win_current_sid():
            return False
        sd, _sid = _win_user_only_sd()
        _win_reset_dacl(res["handle"], sd)
        return True
    except OSError:
        return False
    finally:
        if sd is not None:
            kernel32, _advapi32, _user32 = _win_dlls()
            kernel32.LocalFree(sd)
        _win_close_result(res)


def _win_traversal_broadly_accessible(res, handle,
                                      include_parent=True):
    """Verdict for a traversed file from its own handle and
    every held handle the walk passed through: directories
    holding the file or a traversed link under the parent
    rules, other traversed directories, link targets'
    parents and the links themselves under the replacement
    rules."""
    sid = _win_current_sid()
    if _win_handle_broadly_accessible(handle, _ACE_FILE, sid):
        return True
    if not include_parent:
        return False
    for dir_handle, kind in zip(res["dirs"], res["dir_kinds"]):
        if _win_handle_broadly_accessible(
                dir_handle, kind, sid):
            return True
    for held, kind in res.get("retained", []):
        if _win_handle_broadly_accessible(held, kind, sid):
            return True
    return False


def _win_dir_traversal_broadly_accessible(res):
    """Verdict for a traversed directory that entries will
    be created in: the directory itself under the parent
    rules, everything the walk passed through under the
    kind recorded for it. The final directory is the
    result handle; it is also the last held directory
    only when the walk ended on a root or a directory it
    had already entered, so it is checked explicitly
    whenever it is not already in that list."""
    sid = _win_current_sid()
    dirs = res["dirs"]
    if not res.get("handle_in_dirs"):
        if _win_handle_broadly_accessible(
                res["handle"], _ACE_PARENT, sid):
            return True
    for i, (dir_handle, kind) in enumerate(
            zip(dirs, res["dir_kinds"])):
        if res.get("handle_in_dirs") \
                and i == len(dirs) - 1:
            kind = _ACE_PARENT
        if _win_handle_broadly_accessible(
                dir_handle, kind, sid):
            return True
    for held, kind in res.get("retained", []):
        if _win_handle_broadly_accessible(held, kind, sid):
            return True
    return False


def _win_config_broadly_accessible(path):
    """True when the config file is accessible or
    replaceable beyond its owner, established from handles
    reached by walking every component."""
    degraded = [False]
    res = _win_traverse(path, 0x80 | 0x20000,
                        follow_final=True, degraded=degraded)
    try:
        _win_validate_regular(res["handle"], path)
        broad = _win_traversal_broadly_accessible(
            res, res["handle"], True)
        if degraded[0]:
            raise OSError(
                "a directory on the path could not be inspected")
        return broad
    finally:
        _win_close_result(res)


def _owner_insecure_unix(st):
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    return st.st_uid != geteuid() and st.st_uid != 0


def _posix_acl_broad(data, write_only, owner_uid=None,
                     euid=None):
    """True when a POSIX access ACL grants access beyond
    the owner: any permission for a file, write
    permission for a directory. Named-user, group and
    other entries count at their stored permission bits,
    except a named-user grant to root, to the owner, or
    to the effective user: root already holds every
    access, the owner is not beyond itself, and the
    effective user's grant is the access this process
    itself was given, as on a root-owned file the
    account may read only through that entry. Group
    grants still count whoever the group is, the root
    group included: a group can hold other accounts.
    The mask entry does not clear a named or group
    grant: the group mode bits are the mask, so a later
    chmod of those bits unmasks the grant without
    touching the ACL, and a grant tightened only by the
    mask is latent rather than removed. Unparsable data
    raises OSError so the caller can fail closed."""
    if len(data) < 4:
        raise OSError("cannot parse file ACL")
    version = struct.unpack_from("<I", data, 0)[0]
    if version != 2 or (len(data) - 4) % 8:
        raise OSError("cannot parse file ACL")
    entries = []
    seen = set()
    named = set()
    for offset in range(4, len(data), 8):
        tag, perm, ident = struct.unpack_from(
            "<HHI", data, offset)
        if perm & ~0o7:
            raise OSError("cannot parse file ACL")
        if tag not in (0x01, 0x02, 0x04, 0x08, 0x10, 0x20):
            # An entry type this parser does not model
            # has an effect that cannot be bounded here,
            # whatever its permission bits show.
            raise OSError("cannot parse file ACL")
        if tag not in (0x02, 0x08):
            # A repeated singleton entry (owner, owning
            # group, mask, other) is a second reading
            # that could contradict the first.
            if tag in seen:
                raise OSError("cannot parse file ACL")
            seen.add(tag)
        else:
            # A repeated named entry for one user or
            # group is the same contradiction.
            if (tag, ident) in named:
                raise OSError("cannot parse file ACL")
            named.add((tag, ident))
        entries.append((tag, perm, ident))
    for tag, perm, ident in entries:
        if tag == 0x01:  # ACL_USER_OBJ, the owner
            continue
        if tag == 0x10:  # the mask itself grants nothing
            continue
        if tag == 0x02 and ident in (0, owner_uid, euid):
            # Named user root, owner, or effective user.
            continue
        if write_only:
            if perm & 0o2:
                return True
        elif perm & 0o7:
            return True
    return False


# Filesystem ACL classes for the Linux statfs type,
# mirroring the Go clients. A mapped filesystem describes
# every ACL grant through the POSIX access ACL xattr. A
# mode-only filesystem has no ACL grants beyond its mode
# bits. Overlayfs is unverifiable: the upper filesystem
# decides what grants apply, and an upper whose ACLs do
# not map onto the POSIX mask and other bits is not
# reliably surfaced through the overlay xattrs, so a
# clean mode and a clean POSIX record cannot prove the
# file private. An explicit config there is broadly
# accessible (fatal only under strict mode), and
# auto-created files there refuse.
# Everything else is unverifiable: its ACLs either do not
# map onto the POSIX mask and other bits (a grant there
# can allow access a private-looking mode denies, and the
# POSIX ACL xattr does not describe it), or the type is
# not known to map, so a clean mode cannot prove the file
# is private and the verdict fails closed. Network and
# host-shared filesystems carry the server or host ACL
# model, a userspace filesystem carries whatever model
# its daemon implements, and a filesystem with no owner
# or ACL storage synthesizes the mode from mount options,
# so a private-looking mode there proves nothing either.
_ACL_MAPPED_FS_TYPES = frozenset((
    0xEF53,      # ext2/ext3/ext4
    0x58465342,  # XFS
    0x9123683E,  # Btrfs
    0x01021994,  # tmpfs
    0xF2F52010,  # F2FS
    0x3153464A,  # JFS
    0x52654973,  # ReiserFS
    0x3434,      # NILFS2
    0x24051905,  # UBIFS
    0x72B6,      # JFFS2
    0x7461636F,  # OCFS2
    0x01161970,  # GFS2
    0x00C36400,  # CephFS
    0x0BD00BD0,  # Lustre
    0xCA451A4E,  # bcachefs
))
# Filesystem types with no ACL mechanism at all, where
# the mode bits are the whole access model and an
# unsupported POSIX ACL xattr therefore clears the ACL
# verdict instead of failing it closed.
_ACL_MODE_ONLY_FS_TYPES = frozenset((
    0x858458F6,  # ramfs
    0x73717368,  # SquashFS
    0xE0F5E1E2,  # EROFS
    0x28CD3D45,  # cramfs
    0x7275,      # romfs
    0x9660,      # ISO9660
))
_statfs_funcs = None
_statfs_unavailable = False


def _unix_fs_type(fd=None, path=None):
    """The Linux filesystem type of an open fd or a path,
    from statfs, or None on a platform without the Linux
    type values. A Linux statfs that cannot be made
    raises OSError so the caller can fail closed. The
    buffer is larger than any Linux struct statfs and
    only its first word, the type, is read."""
    global _statfs_funcs, _statfs_unavailable
    if not sys.platform.startswith("linux"):
        return None
    if _statfs_unavailable:
        raise OSError("cannot verify filesystem type")
    if _statfs_funcs is None:
        try:
            import ctypes
            libc = None
            for library in (None, "libc.so.6"):
                try:
                    candidate = ctypes.CDLL(
                        library, use_errno=True)
                    candidate.fstatfs
                    candidate.statfs
                except (OSError, AttributeError):
                    continue
                libc = candidate
                break
            if libc is None:
                raise OSError("cannot verify filesystem type")
            fstatfs = libc.fstatfs
            fstatfs.restype = ctypes.c_int
            fstatfs.argtypes = [ctypes.c_int,
                                ctypes.c_void_p]
            statfs = libc.statfs
            statfs.restype = ctypes.c_int
            statfs.argtypes = [ctypes.c_char_p,
                               ctypes.c_void_p]
            _statfs_funcs = (ctypes, fstatfs, statfs)
        except (ImportError, OSError, AttributeError):
            _statfs_unavailable = True
            raise OSError("cannot verify filesystem type")
    ctypes, fstatfs, statfs = _statfs_funcs
    buf = ctypes.create_string_buffer(256)
    if fd is not None:
        if isinstance(fd, bool) or not isinstance(fd, int) \
                or fd < 0:
            raise OSError("cannot verify filesystem type")
        rc = fstatfs(fd, buf)
    else:
        raw = os.fsencode(path)
        if b"\x00" in raw:
            raise OSError("cannot verify filesystem type")
        rc = statfs(raw, buf)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    word = ctypes.c_long.from_buffer_copy(
        buf.raw[:ctypes.sizeof(ctypes.c_long)]).value
    return word & 0xFFFFFFFF


# Mapped filesystem types that can also carry an NFSv4
# ACL the POSIX record does not describe: CephFS and
# Lustre. A readable handle answers the NFSv4 presence
# check, and only an absent answer clears it there; an
# execute-only directory cannot answer it, so it is not
# cleared by mode bits alone.
_ACL_NFS4_CAPABLE_FS_TYPES = frozenset((
    0x00C36400,  # CephFS
    0x0BD00BD0,  # Lustre
))


def _unix_acl_unmapped(fd=None, path=None, st=None):
    """True when an execute-only directory's ACL cannot
    be bounded by its mode bits, or its filesystem type
    cannot be verified on a platform where the check
    applies. Mode bits bound effective grants but not a
    latent named grant the mask holds at zero, which a
    later chmod of the group bits unmasks; when the
    directory is the caller's own that chmod is an
    ordinary operation on it, so a mapped type is not
    cleared for it. When another owner holds it,
    unmasking takes that owner's chmod and the owner
    can already replace entries, so the mode verdict
    stands. A mapped type that can carry an NFSv4 ACL
    is never cleared here, and neither is an unlisted
    type, which is not known to map."""
    try:
        fs_type = _unix_fs_type(fd=fd, path=path)
    except OSError:
        return True
    if fs_type in _ACL_NFS4_CAPABLE_FS_TYPES:
        return True
    if fs_type in _ACL_MAPPED_FS_TYPES:
        if st is None or not hasattr(os, "geteuid"):
            return True
        return st.st_uid == os.geteuid()
    return fs_type not in _ACL_MODE_ONLY_FS_TYPES


# Extended ACL permission values on Darwin. Read and
# write share values between files and directories
# (list/add-file, execute/search, append/add-subdirectory).
_DARWIN_ACL_READ = 2
_DARWIN_ACL_WRITE = 4
_DARWIN_ACL_EXECUTE = 8
_DARWIN_ACL_DELETE = 16
_DARWIN_ACL_APPEND = 32
_DARWIN_ACL_DELETE_CHILD = 64
_DARWIN_ACL_WRITE_ATTRS = 256
_DARWIN_ACL_WRITE_EXTATTRS = 1024
_DARWIN_ACL_WRITE_SECURITY = 4096
_DARWIN_ACL_CHANGE_OWNER = 8192
# Generic rights expand to the specific rights above, so
# a generic grant counts for every access it covers even
# when no specific permission is set beside it.
_DARWIN_ACL_GENERIC_ALL = 1 << 21
_DARWIN_ACL_GENERIC_EXECUTE = 1 << 22
_DARWIN_ACL_GENERIC_WRITE = 1 << 23
_DARWIN_ACL_GENERIC_READ = 1 << 24
_darwin_acl_lib = None
_darwin_acl_unavailable = False


def _darwin_acl_allow_broad(perms, write_only, parent=True):
    """True when one Darwin extended-ACL allow entry
    grants access that matters: any data, delete or
    re-ACL access for a file, entry-replacing access for
    a directory. Deny entries are not netted against
    allow entries by the caller. For a directory that is
    only an ancestor of the final entry, add-file,
    add-subdirectory, attribute writes and generic write
    do not replace the child entry on the path, so only
    delete, delete-child, re-ACL, ownership and generic
    all grants count; the final entry's parent is judged
    on the full entry-planting set."""
    if write_only and not parent:
        relevant = (_DARWIN_ACL_DELETE,
                    _DARWIN_ACL_DELETE_CHILD,
                    _DARWIN_ACL_WRITE_SECURITY,
                    _DARWIN_ACL_CHANGE_OWNER,
                    _DARWIN_ACL_GENERIC_ALL)
    elif write_only:
        relevant = (_DARWIN_ACL_WRITE, _DARWIN_ACL_DELETE,
                    _DARWIN_ACL_APPEND,
                    _DARWIN_ACL_DELETE_CHILD,
                    _DARWIN_ACL_WRITE_ATTRS,
                    _DARWIN_ACL_WRITE_EXTATTRS,
                    _DARWIN_ACL_WRITE_SECURITY,
                    _DARWIN_ACL_CHANGE_OWNER,
                    _DARWIN_ACL_GENERIC_ALL,
                    _DARWIN_ACL_GENERIC_WRITE)
    else:
        relevant = (_DARWIN_ACL_READ, _DARWIN_ACL_WRITE,
                    _DARWIN_ACL_EXECUTE, _DARWIN_ACL_DELETE,
                    _DARWIN_ACL_APPEND,
                    _DARWIN_ACL_DELETE_CHILD,
                    _DARWIN_ACL_WRITE_ATTRS,
                    _DARWIN_ACL_WRITE_EXTATTRS,
                    _DARWIN_ACL_WRITE_SECURITY,
                    _DARWIN_ACL_CHANGE_OWNER,
                    _DARWIN_ACL_GENERIC_ALL,
                    _DARWIN_ACL_GENERIC_EXECUTE,
                    _DARWIN_ACL_GENERIC_WRITE,
                    _DARWIN_ACL_GENERIC_READ)
    return any(perm in perms for perm in relevant)


def _darwin_volume_carries_acls(ctypes, lib, fd):
    """True only for a local APFS or HFS volume without
    ignore-ownership. On any other volume an absent
    extended ACL proves nothing: a foreign filesystem
    synthesizes ownership and mode from mount options,
    ignore-ownership makes every local account the
    owner in effect, and a network volume carries the
    server ACL model, so a private-looking mode and a
    missing ACL there can still leave the file readable
    by everyone. The statfs record is read from the
    held fd; its flags word sits at offset 64 and the
    filesystem type name at offset 72."""
    buf = ctypes.create_string_buffer(4096)
    if lib.fstatfs(fd, buf) != 0:
        return False
    flags = struct.unpack_from("<I", buf.raw, 64)[0]
    kind = buf.raw[72:88].split(b"\x00", 1)[0]
    return kind in (b"apfs", b"hfs") \
        and flags & 0x1000 \
        and not flags & 0x200000


def _darwin_acl_broad(fd, write_only, st=None, parent=True):
    """ACL verdict for an open Darwin fd, from its
    extended ACL. Mode bits do not bound these grants, so
    an allow entry for anyone but the file owner is
    broad; an inherit-only entry does not apply to the
    object itself. No extended ACL at all is the normal
    state of a file that was never given one and is not
    broad. An ACL that cannot be read or parsed for any
    other reason raises OSError so the caller can fail
    closed."""
    global _darwin_acl_lib, _darwin_acl_unavailable
    if fd is None or isinstance(fd, bool) \
            or not isinstance(fd, int) or fd < 0:
        raise OSError("cannot read file ACL")
    if _darwin_acl_unavailable:
        raise OSError("cannot read file ACL")
    if _darwin_acl_lib is None:
        try:
            import ctypes
            lib = None
            for library in (None, "libSystem.B.dylib"):
                try:
                    candidate = ctypes.CDLL(
                        library, use_errno=True)
                    candidate.acl_get_fd_np
                    candidate.acl_get_entry
                    candidate.acl_get_tag_type
                    candidate.acl_get_permset
                    candidate.acl_get_perm_np
                    candidate.acl_get_flagset_np
                    candidate.acl_get_flag_np
                    candidate.acl_get_qualifier
                    candidate.acl_free
                    candidate.mbr_uid_to_uuid
                    candidate.fstatfs
                except (OSError, AttributeError):
                    continue
                lib = candidate
                break
            if lib is None:
                raise OSError("cannot read file ACL")
            vp = ctypes.c_void_p
            lib.acl_get_fd_np.restype = vp
            lib.acl_get_fd_np.argtypes = [ctypes.c_int,
                                          ctypes.c_int]
            lib.acl_get_entry.restype = ctypes.c_int
            lib.acl_get_entry.argtypes = [
                vp, ctypes.c_int, ctypes.POINTER(vp)]
            lib.acl_get_tag_type.restype = ctypes.c_int
            lib.acl_get_tag_type.argtypes = [
                vp, ctypes.POINTER(ctypes.c_int)]
            lib.acl_get_permset.restype = ctypes.c_int
            lib.acl_get_permset.argtypes = [
                vp, ctypes.POINTER(vp)]
            lib.acl_get_perm_np.restype = ctypes.c_int
            lib.acl_get_perm_np.argtypes = [vp, ctypes.c_int]
            lib.acl_get_flagset_np.restype = ctypes.c_int
            lib.acl_get_flagset_np.argtypes = [
                vp, ctypes.POINTER(vp)]
            lib.acl_get_flag_np.restype = ctypes.c_int
            lib.acl_get_flag_np.argtypes = [vp, ctypes.c_int]
            lib.acl_get_qualifier.restype = vp
            lib.acl_get_qualifier.argtypes = [vp]
            lib.acl_free.restype = ctypes.c_int
            lib.acl_free.argtypes = [vp]
            lib.mbr_uid_to_uuid.restype = ctypes.c_int
            lib.mbr_uid_to_uuid.argtypes = [ctypes.c_uint32,
                                            vp]
            lib.fstatfs.restype = ctypes.c_int
            lib.fstatfs.argtypes = [ctypes.c_int, vp]
            _darwin_acl_lib = (ctypes, lib)
        except (ImportError, OSError, AttributeError):
            _darwin_acl_unavailable = True
            raise OSError("cannot read file ACL")
    ctypes, lib = _darwin_acl_lib
    if not _darwin_volume_carries_acls(ctypes, lib, fd):
        # A volume that does not carry macOS ACLs with
        # ownership intact fails closed before the ACL
        # is even read: no ACL there is not privacy.
        raise OSError("cannot read file ACL")

    def fail():
        err = ctypes.get_errno()
        raise OSError(err or errno.EIO,
                      "cannot read file ACL")

    # An entry for the owner, for root, or for the
    # effective user itself is not a grant beyond the
    # owner: root already holds every access, and the
    # effective user's grant is the access this process
    # itself was given, as on a root-owned file the
    # account may read only through that entry.
    trusted_uuids = set()
    trust_uids = [0]
    if st is not None:
        trust_uids.append(st.st_uid)
    if hasattr(os, "geteuid"):
        trust_uids.append(os.geteuid())
    for uid in trust_uids:
        buf = ctypes.create_string_buffer(16)
        if lib.mbr_uid_to_uuid(uid, buf) == 0:
            trusted_uuids.add(buf.raw)
    ctypes.set_errno(0)
    # ACL_TYPE_EXTENDED
    acl = lib.acl_get_fd_np(fd, 256)
    if not acl:
        # ENOENT here means the object has no extended
        # ACL, the ordinary state of a config file that
        # was never given one; mode and owner checks
        # elsewhere still apply. Any other error means
        # the ACL state is unknown and fails closed.
        if ctypes.get_errno() == errno.ENOENT:
            return False
        fail()
    try:
        entry_id = 0  # ACL_FIRST_ENTRY, then ACL_NEXT_ENTRY
        for _entry in range(10000):
            entry = ctypes.c_void_p()
            ctypes.set_errno(0)
            # 1: an entry, 0: no (more) entries, -1: error.
            rc = lib.acl_get_entry(
                acl, entry_id, ctypes.byref(entry))
            if rc == 0:
                return False
            if rc < 0:
                fail()
            entry_id = -1
            if not entry.value:
                raise OSError("cannot parse file ACL")
            tag = ctypes.c_int()
            if lib.acl_get_tag_type(
                    entry, ctypes.byref(tag)) != 0:
                fail()
            if tag.value == 2:  # ACL_EXTENDED_DENY
                continue
            if tag.value != 1:  # ACL_EXTENDED_ALLOW
                # An entry type this parser does not
                # model has an effect that cannot be
                # bounded here, whatever permissions
                # it carries.
                raise OSError("cannot parse file ACL")
            flagset = ctypes.c_void_p()
            if lib.acl_get_flagset_np(
                    entry, ctypes.byref(flagset)) != 0 \
                    or not flagset.value:
                fail()
            # ACL_ENTRY_ONLY_INHERIT: the entry applies to
            # children, not to this object. A child created
            # under it is judged by its own ACL.
            only_inherit = lib.acl_get_flag_np(flagset, 256)
            if only_inherit < 0:
                fail()
            if only_inherit:
                continue
            permset = ctypes.c_void_p()
            if lib.acl_get_permset(
                    entry, ctypes.byref(permset)) != 0 \
                    or not permset.value:
                fail()
            perms = set()
            for perm in (_DARWIN_ACL_READ, _DARWIN_ACL_WRITE,
                         _DARWIN_ACL_EXECUTE,
                         _DARWIN_ACL_DELETE,
                         _DARWIN_ACL_APPEND,
                         _DARWIN_ACL_DELETE_CHILD,
                         _DARWIN_ACL_WRITE_ATTRS,
                         _DARWIN_ACL_WRITE_EXTATTRS,
                         _DARWIN_ACL_WRITE_SECURITY,
                         _DARWIN_ACL_CHANGE_OWNER,
                         _DARWIN_ACL_GENERIC_ALL,
                         _DARWIN_ACL_GENERIC_EXECUTE,
                         _DARWIN_ACL_GENERIC_WRITE,
                         _DARWIN_ACL_GENERIC_READ):
                granted = lib.acl_get_perm_np(permset, perm)
                if granted < 0:
                    fail()
                if granted:
                    perms.add(perm)
            if not _darwin_acl_allow_broad(perms, write_only,
                                           parent):
                continue
            qualifier = lib.acl_get_qualifier(entry)
            if not qualifier:
                return True  # unidentified trustee
            try:
                trustee = ctypes.string_at(qualifier, 16)
            finally:
                lib.acl_free(qualifier)
            if trustee in trusted_uuids:
                continue
            return True
        raise OSError("cannot parse file ACL")
    finally:
        lib.acl_free(acl)


def _unix_acl_broad(fd, write_only, st=None, parent=True):
    """ACL verdict for an open Unix fd. A filesystem whose
    ACLs mode bits cannot bound is broad whatever the
    mode and POSIX ACL xattr show, and an NFSv4 ACL that
    is present but not parsed here is broad rather than
    cleared by a synthesized or absent POSIX ACL. A
    filesystem with no POSIX ACL xattr reports no ACL; an
    unsupported xattr clears the verdict only on a
    filesystem with no ACL mechanism at all, and a
    present but unreadable or unparsable ACL raises
    OSError. On Darwin the extended ACL is read directly;
    on a Unix with neither interface the verdict cannot
    be established and is broad."""
    if sys.platform == "darwin":
        return _darwin_acl_broad(fd, write_only, st, parent)
    if not sys.platform.startswith("linux"):
        return True
    try:
        fs_type = _unix_fs_type(fd=fd)
    except OSError:
        return True
    if fs_type not in _ACL_MAPPED_FS_TYPES \
            and fs_type not in _ACL_MODE_ONLY_FS_TYPES:
        return True
    getxattr = getattr(os, "getxattr", None)
    if getxattr is None:
        return True
    try:
        # A present NFSv4 ACL, even an empty one, is not
        # parsed here and is broad rather than cleared.
        # On a filesystem that can carry one, an
        # unsupported NFSv4 xattr proves nothing either:
        # only an absent answer clears it there.
        getxattr(fd, "system.nfs4_acl")
        return True
    except OSError as e:
        if e.errno in (getattr(errno, "EOPNOTSUPP", -1),
                       getattr(errno, "ENOTSUP", -2)):
            if fs_type in _ACL_NFS4_CAPABLE_FS_TYPES:
                return True
        elif e.errno != errno.ENODATA:
            raise
    try:
        data = getxattr(fd, "system.posix_acl_access")
    except OSError as e:
        if e.errno == errno.ENODATA:
            return False
        if e.errno in (getattr(errno, "EOPNOTSUPP", -1),
                       getattr(errno, "ENOTSUP", -2)):
            return fs_type not in _ACL_MODE_ONLY_FS_TYPES
        raise
    # The owner comes from the same held fd as the ACL
    # record, so a named-user grant to the owner, to
    # root, or to this process is judged as the access
    # it is rather than a grant beyond the owner.
    owner_uid = st.st_uid if st is not None else None
    if owner_uid is None:
        try:
            owner_uid = os.fstat(fd).st_uid
        except OSError:
            owner_uid = None
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    return _posix_acl_broad(data, write_only, owner_uid, euid)


def _unix_dir_broad(fd, st, execute_only=False, path=None,
                    parent=True, child_owner_insecure=False):
    """True when a traversed Unix directory lets someone
    beyond its owner replace entries in it: another
    user's directory, group/other write without the
    sticky bit, or an ACL write grant. The sticky bit
    protects an entry owned by the effective user or
    root from deletion by others in a writable
    directory, parent and ancestor alike, so a sticky
    group- or world-writable directory is safe only
    when the child entry traversed through it is also
    owned by the effective user or root: an entry owned
    by another user can be removed by that user from a
    sticky directory and replaced at will. A directory
    owned by another user is broad whatever the sticky
    bit says, since its owner can delete any entry in
    it. An execute-only directory cannot be
    opened for reading. On Linux its ACL cannot be read
    from the search-only fd either, so it is judged by
    its mode bits and filesystem class, with a latent
    masked grant on the caller's own directory failing
    closed. Darwin
    mode bits bound no ACL grant, so the extended ACL is
    read from the search fd and an unreadable one is
    broad; the same fail-closed verdict applies on a
    Unix whose ACLs cannot be inspected at all."""
    if _owner_insecure_unix(st):
        return True
    if st.st_mode & 0o022 and (
            not st.st_mode & statmod.S_ISVTX
            or child_owner_insecure):
        return True
    if execute_only:
        if sys.platform == "darwin":
            try:
                return _darwin_acl_broad(fd, True, st, parent)
            except OSError:
                return True
        if not sys.platform.startswith("linux"):
            return True
        return _unix_acl_unmapped(fd=fd, path=path, st=st)
    return _unix_acl_broad(fd, True, st, parent)


def _unix_open_dir(name, dir_fd=None, follow=False):
    """Open a directory for traversal, returning (fd,
    execute_only). A directory the caller may traverse
    but not read is held through a search-only open, so
    known entries under it can still be reached and
    judged without listing it; the held fd still binds
    the directory identity and serves as the dir_fd for
    the next component."""
    # O_NONBLOCK beside O_DIRECTORY: a FIFO swapped in
    # for the directory between the entry check and this
    # open must refuse, never block, on a platform whose
    # directory flag is missing as much as one with it.
    base = (getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0))
    if not follow:
        base |= getattr(os, "O_NOFOLLOW", 0)
    kwargs = {}
    if dir_fd is not None:
        kwargs["dir_fd"] = dir_fd
    try:
        return os.open(name, os.O_RDONLY | base, **kwargs), \
            False
    except PermissionError:
        flags = [getattr(os, attr, 0)
                 for attr in ("O_PATH", "O_SEARCH", "O_EXEC")]
        if sys.platform == "darwin" and not any(flags):
            # O_SEARCH (O_EXEC | O_DIRECTORY) where the
            # Python build does not expose it. A kernel
            # without it refuses the open, and the original
            # permission error stands.
            flags.append(0x40000000 | 0x100000)
        for flag in flags:
            if flag:
                try:
                    return os.open(name, flag | base,
                                   **kwargs), True
                except OSError as e:
                    if e.errno in (errno.EINVAL,
                                   getattr(errno, "ENOTSUP",
                                           -1)):
                        continue
                    raise
        raise


def _unix_file_broad(fd, st):
    # A hard link count other than one is broad: another
    # name for the same inode sits in a directory this
    # walk never judged, and a rewrite by rename would
    # leave the old bytes behind at that name.
    if st.st_mode & 0o077 or _owner_insecure_unix(st) \
            or st.st_nlink != 1:
        return True
    return _unix_acl_broad(fd, False, st)


def _fd_identity(fd):
    """(device, inode) of an open fd. When fstat itself
    fails, the fd is statted through its proc or dev
    entry, which names the same open file, so cleanup
    of a file whose identity could not be recorded the
    usual way can still tell the created entry from a
    swapped one instead of leaving it behind."""
    try:
        st = os.fstat(fd)
        return st.st_dev, st.st_ino
    except OSError:
        pass
    for prefix in ("/proc/self/fd/", "/dev/fd/"):
        try:
            st = os.stat(prefix + str(fd))
            return st.st_dev, st.st_ino
        except OSError:
            continue
    raise OSError("cannot establish file identity")


def _unix_traverse(path, mode):
    """Walk a Unix path one component at a time through
    directory fds, expanding every symlink from its own
    target and evaluating each traversed directory:
    lexical parents, link parents and link targets'
    parents alike. The directory holding the final entry
    is judged as its parent; every other traversed
    directory is judged as an ancestor, which on Darwin
    narrows the ACL grants that count to those that can
    replace the child entry on the path. mode is "open"
    (final regular file fd), "parent" (parent directory
    fd and final name, for creating or renaming the
    final entry),
    "dir" (final directory fd) or "chain" (verdict only,
    final file mode excluded). Returns a dict with fd,
    name, st, broad and check_error; a check that could
    not be made is reported in check_error instead of
    failing the walk. The caller closes fd."""
    if not path or "\x00" in path:
        raise OSError("not a regular file: %s" % path)
    if mode in ("open", "parent") and len(path) > 1 \
            and path.endswith("/"):
        raise OSError("not a regular file: %s" % path)
    if os.open not in os.supports_dir_fd \
            or os.stat not in os.supports_dir_fd \
            or os.readlink not in os.supports_dir_fd:
        return _unix_traverse_fallback(path, mode)
    if path.startswith("/"):
        queue = path.split("/")
    else:
        queue = os.getcwd().split("/") + path.split("/")
    broad = False
    check_err = None
    # Directory verdicts are deferred until the walk
    # knows which directory holds the final entry: that
    # one is the parent, the rest are ancestors, and a
    # directory reached again in the parent role is
    # upgraded. Each check holds a duplicate descriptor
    # so the verdict stays bound to the traversed inode
    # after the walk closes its own handle.
    checks = {}

    def evaluate(fn, fd, st):
        nonlocal broad, check_err
        try:
            if fn(fd, st):
                broad = True
        except OSError as e:
            if check_err is None:
                check_err = e

    def record(parent, child_st=None,
               child_insecure=False):
        nonlocal check_err
        fd, st, execute_only = stack[-1]
        ident = (st.st_dev, st.st_ino)
        if child_st is not None:
            child_insecure = child_insecure or \
                _owner_insecure_unix(child_st)
        held = checks.get(ident)
        if held is not None:
            held[3] = held[3] or parent
            held[4] = held[4] or child_insecure
            if held[2] and not execute_only:
                try:
                    dup = os.dup(fd)
                except OSError as e:
                    if check_err is None:
                        check_err = e
                    return
                if held[0] is not None:
                    os.close(held[0])
                held[0] = dup
                held[1] = st
                held[2] = execute_only
            return
        try:
            dup = os.dup(fd)
        except OSError as e:
            if check_err is None:
                check_err = e
            dup = None
        checks[ident] = [dup, st, execute_only, parent,
                         child_insecure]

    def finish(result):
        for fd, st, execute_only, parent, child_insecure \
                in list(checks.values()):
            if fd is None:
                continue
            try:
                evaluate(
                    lambda held, held_st, eo=execute_only,
                    par=parent, ci=child_insecure:
                    _unix_dir_broad(
                        held, held_st, eo, parent=par,
                        child_owner_insecure=ci),
                    fd, st)
            finally:
                os.close(fd)
        checks.clear()
        result["broad"] = broad
        result["check_error"] = check_err
        return result

    def open_root():
        fd, execute_only = _unix_open_dir("/")
        try:
            return fd, os.fstat(fd), execute_only
        except BaseException:
            os.close(fd)
            raise

    stack = [open_root()]
    hops = 0
    try:
        while queue:
            comp = queue.pop(0)
            if comp in ("", "."):
                continue
            if comp == "..":
                if len(stack) > 1:
                    os.close(stack.pop()[0])
                continue
            final = not any(c not in ("", ".") for c in queue)
            if final and mode == "parent":
                # The entry about to be created or renamed
                # over is judged by its current owner when
                # one is already there: a foreign entry
                # squatting the name in a sticky writable
                # directory can be removed and replaced by
                # its owner at will. A missing entry is
                # recorded with a trusted child owner, for
                # a file about to be created there; an
                # entry that cannot be statted fails
                # closed the same way.
                try:
                    child_st = os.stat(
                        comp, dir_fd=stack[-1][0],
                        follow_symlinks=False)
                except FileNotFoundError:
                    record(True)
                except OSError:
                    record(True, child_insecure=True)
                else:
                    record(True, child_st)
                parent_fd = stack.pop()[0]
                for held in stack:
                    os.close(held[0])
                stack = []
                return finish({"fd": parent_fd, "name": comp,
                               "st": None})
            try:
                st = os.stat(comp, dir_fd=stack[-1][0],
                             follow_symlinks=False)
            except FileNotFoundError:
                if final and mode == "chain":
                    record(True)
                    break
                raise
            # The directory holding the final entry is
            # its parent, unless that entry is a link
            # being followed: replacing the link needs
            # delete rights there, while planting entries
            # beside the target is judged at the target's
            # own parent.
            record(final and mode != "dir" and not (
                statmod.S_ISLNK(st.st_mode)
                and mode != "parent"), st)
            if statmod.S_ISLNK(st.st_mode):
                # A link owned by another user can be
                # deleted by that user even in a sticky
                # directory, then replaced.
                if _owner_insecure_unix(st):
                    broad = True
                hops += 1
                if hops > 40:
                    raise OSError(
                        errno.ELOOP,
                        "too many symbolic links: %s" % path)
                target = os.readlink(comp, dir_fd=stack[-1][0])
                if target.startswith("/"):
                    for held in stack:
                        os.close(held[0])
                    stack = [open_root()]
                queue = target.split("/") + queue
                continue
            if final and mode == "chain":
                break
            if final and mode == "open":
                if not statmod.S_ISREG(st.st_mode):
                    raise OSError(
                        "not a regular file: %s" % path)
                fd = os.open(
                    comp,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=stack[-1][0])
                try:
                    opened = os.fstat(fd)
                    if (opened.st_dev, opened.st_ino) != \
                            (st.st_dev, st.st_ino) \
                            or not statmod.S_ISREG(
                                opened.st_mode):
                        raise OSError(
                            "not a regular file: %s" % path)
                    evaluate(_unix_file_broad, fd, opened)
                    # The directory this entry was opened
                    # from, recorded before the walk closes
                    # it: a hard link to the same inode in
                    # a different directory passes every
                    # file-identity check, so callers that
                    # later rewrite the entry bind to this
                    # parent as well.
                    try:
                        parent_ident = _fd_identity(stack[-1][0])
                    except OSError:
                        parent_ident = None
                except BaseException:
                    os.close(fd)
                    raise
                for held in stack:
                    os.close(held[0])
                stack = []
                return finish(
                    {"fd": fd, "name": comp, "st": opened,
                     "parent_ident": parent_ident})
            if not statmod.S_ISDIR(st.st_mode):
                raise OSError("not a directory: %s" % path)
            fd, execute_only = _unix_open_dir(
                comp, dir_fd=stack[-1][0])
            try:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) != \
                        (st.st_dev, st.st_ino) \
                        or not statmod.S_ISDIR(opened.st_mode):
                    raise OSError(
                        "not a directory: %s" % path)
            except BaseException:
                os.close(fd)
                raise
            stack.append((fd, opened, execute_only))
            if final and mode == "dir":
                dir_fd = stack.pop()[0]
                for held in stack:
                    os.close(held[0])
                stack = []
                return finish({"fd": dir_fd, "name": comp,
                               "st": opened})
            if final:
                raise OSError("not a regular file: %s" % path)
        if mode == "dir":
            dir_fd, dir_st, _eo = stack.pop()
            for held in stack:
                os.close(held[0])
            stack = []
            return finish({"fd": dir_fd, "name": "",
                           "st": dir_st})
        if mode == "chain":
            return finish({"fd": None, "name": "",
                           "st": None})
        raise OSError("not a regular file: %s" % path)
    finally:
        for held in stack:
            try:
                os.close(held[0])
            except OSError:
                pass
        for held in list(checks.values()):
            if held[0] is None:
                continue
            try:
                os.close(held[0])
            except OSError:
                pass
        checks.clear()


def _unix_traverse_fallback(path, mode):
    """Path-based walk for a Unix without dir_fd support:
    the lexical and resolved ancestor chains are both
    evaluated, which covers link parents and targets'
    parents without holding directory fds."""
    broad = False
    check_err = None
    chains = set()
    for candidate in (os.path.abspath(path),
                      os.path.realpath(path)):
        directory = os.path.dirname(candidate)
        while True:
            chains.add(directory)
            up = os.path.dirname(directory)
            if up == directory:
                break
            directory = up
    if mode == "dir":
        chains.add(os.path.abspath(path))
        chains.add(os.path.realpath(path))
    # The resolved final entry's parent is judged as the
    # parent; the lexical parent of a final link and
    # every other directory in either chain are
    # ancestors. Without dir_fd support the two chains
    # cannot be told apart beyond that, so a directory
    # that is the resolved parent keeps the parent role
    # even where it also appears as an ancestor.
    parents = set()
    if mode != "dir":
        parents.add(os.path.dirname(
            os.path.realpath(path)))
    # The final entry's owner judges its parent the same
    # way the held-fd walk judges it; a missing entry is
    # a trusted child, an unstattable one is not.
    child_insecure = False
    if mode != "dir":
        try:
            child_insecure = _owner_insecure_unix(
                os.lstat(path))
        except FileNotFoundError:
            pass
        except OSError:
            child_insecure = True
    for directory in chains:
        parent = directory in parents
        try:
            fd, execute_only = _unix_open_dir(
                directory, follow=True)
            try:
                if _unix_dir_broad(
                        fd, os.fstat(fd), execute_only,
                        parent=parent,
                        child_owner_insecure=(
                            child_insecure and parent)):
                    broad = True
            finally:
                os.close(fd)
        except PermissionError:
            # No search-only open on this platform: judge
            # the execute-only directory by its mode bits
            # and filesystem type, by path.
            try:
                st = os.stat(directory)
                if not statmod.S_ISDIR(st.st_mode):
                    raise OSError(
                        "not a directory: %s" % directory)
                if _unix_dir_broad(
                        None, st, True, path=directory,
                        parent=parent,
                        child_owner_insecure=(
                            child_insecure and parent)):
                    broad = True
            except OSError as e:
                if check_err is None:
                    check_err = e
        except OSError as e:
            if check_err is None:
                check_err = e
    if mode == "chain":
        return {"fd": None, "name": "", "st": None,
                "broad": broad, "check_error": check_err}
    if mode == "parent":
        directory = os.path.dirname(os.path.abspath(path))
        fd, _execute_only = _unix_open_dir(
            directory, follow=True)
        return {"fd": fd,
                "name": os.path.basename(path),
                "st": None, "broad": broad,
                "check_error": check_err}
    if mode == "dir":
        fd, _execute_only = _unix_open_dir(path, follow=True)
        try:
            st = os.fstat(fd)
        except BaseException:
            os.close(fd)
            raise
        return {"fd": fd, "name": "", "st": st,
                "broad": broad, "check_error": check_err}
    fd = os.open(path, os.O_RDONLY
                 | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode):
            raise OSError("not a regular file: %s" % path)
        try:
            if _unix_file_broad(fd, st):
                broad = True
        except OSError as e:
            if check_err is None:
                check_err = e
        try:
            parent_st = os.stat(
                os.path.dirname(os.path.realpath(path)))
            parent_ident = (parent_st.st_dev,
                            parent_st.st_ino)
        except OSError:
            parent_ident = None
    except BaseException:
        os.close(fd)
        raise
    return {"fd": fd, "name": os.path.basename(path),
            "st": st, "broad": broad,
            "check_error": check_err,
            "parent_ident": parent_ident}


def _parent_chain_broadly_accessible(path):
    """True when any directory traversed to reach path on
    Unix, link parents and link targets' parents
    included, lets someone beyond its owner replace
    entries in it."""
    res = _unix_traverse(path, "chain")
    if res["check_error"] is not None:
        raise res["check_error"]
    return res["broad"]


def _config_broadly_accessible(path):
    """True when the config file is accessible or
    replaceable beyond its owner: mode, owner, ACL and
    every traversed directory on Unix; owner, DACL and
    every traversed directory on Windows."""
    if os.name == "nt":
        return _win_config_broadly_accessible(path)
    res = _unix_traverse(path, "open")
    try:
        if res["check_error"] is not None:
            raise res["check_error"]
        return res["broad"]
    finally:
        os.close(res["fd"])


def _config_broadly_readable(path):
    return _config_broadly_accessible(path)


def _open_regular(path):
    """Open path without blocking on a FIFO or device swapped
    in after a stat check; the opened file must be regular."""
    if os.name == "nt":
        return os.fdopen(_win_open_regular_fd(path),
                         encoding="utf-8")
    return os.fdopen(_unix_traverse(path, "open")["fd"],
                     encoding="utf-8")


def _read_config_bytes(path, parent_ident=None, limit=None):
    """Read the config file through the regular-file opener,
    bounded at the same limit the Go client uses, and
    establish the broad-access verdict from the same
    handle (and held parent directories on Windows), so a
    swapped path cannot substitute a different file for
    the check. Returns (data, fstat, broad, check_error);
    check_error is None when the verdict was established.
    When parent_ident is a list, the identity of the
    directory the entry was opened from is appended to
    it (None when it could not be established), so a
    later rewrite can bind to that parent and not only
    to the file inode, which a hard link elsewhere
    shares. A caller passing its own limit gets at most
    limit + 1 bytes back, truncated, with the fstat still
    naming the whole file, and judges the size itself;
    without one, a file past the config limit raises."""
    broad = False
    check_err = None
    res = None
    degraded = [False]
    if os.name == "nt":
        import msvcrt
        res = _win_traverse(
            path, 0x80000000 | 0x20000, follow_final=True,
            degraded=degraded)
        try:
            _win_validate_regular(res["handle"], path)
            if parent_ident is not None:
                try:
                    parent_ident.append(
                        _win_handle_identity(
                            res["parent"]))
                except OSError:
                    parent_ident.append(None)
            fd = msvcrt.open_osfhandle(
                res["handle"],
                os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except BaseException:
            _win_close_result(res)
            raise
    else:
        # The verdict is established from the same walk
        # that opens the file, so the directories checked
        # are the directories traversed to this inode.
        walked = _unix_traverse(path, "open")
        fd = walked["fd"]
        broad = walked["broad"]
        check_err = walked["check_error"]
        if parent_ident is not None:
            parent_ident.append(
                walked.get("parent_ident"))
    try:
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode):
            raise OSError("not a regular file: %s" % path)
        cap = _CONFIG_MAX_BYTES if limit is None else limit
        chunks = []
        remaining = cap + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if limit is None and len(data) > cap:
            raise OSError("config file %s exceeds %d bytes"
                          % (path, cap))
        try:
            if os.name == "nt":
                broad = _win_traversal_broadly_accessible(
                    res, res["handle"], True)
                if degraded[0]:
                    raise OSError(
                        "a directory on the path could not "
                        "be inspected")
            # On Unix the verdict came with the walk above.
        except OSError as e:
            check_err = e
        return data, st, broad, check_err
    finally:
        os.close(fd)
        if res is not None:
            # The fd owned the final handle; only the
            # directory handles remain to close.
            res["handle"] = None
            _win_close_result(res)


def _parse_config_bytes(data):
    """Parse config JSON bytes, refusing duplicate keys and
    NaN/Infinity literals (not JSON, and they would migrate
    back into the file)."""
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_object_no_duplicates,
        parse_constant=lambda s: (_ for _ in ()).throw(
            ValueError(s)))


def _path_present(path):
    """True when path names an existing object, counting a
    dangling link as present. On Windows every component
    is walked without following a final link, so an
    intermediate junction to a pipe share is refused
    rather than statted through."""
    if os.name == "nt":
        try:
            res = _win_traverse(path, 0x80, follow_final=False)
        except OSError as e:
            if e.errno in (2, 3):  # not found / path not found
                return False
            raise
        _win_close_result(res)
        return True
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    return True


def _resolve_config_target(path):
    """The file a migration rewrites: the target of a
    symlinked config, so the link itself stays a link. On
    Windows each hop is resolved from reparse data, never
    by following the link into whatever it points at."""
    if os.name == "nt":
        return _win_resolve_link_target(path)
    return os.path.realpath(path)


def _migrate_config(path, cfg):
    """Rewrite the config file once, filling every missing or null
    defaulted key with its built-in default and preserving the
    values already present. cfg is the object as parsed from the
    file, before nulls are dropped for validation, so the
    changed-since-read check compares like with like and a
    normalized file is left untouched on later runs. A complete
    file is left untouched. Returns True iff the file was
    rewritten. The write is atomic (restricted temp file in
    the same directory, then rename; ReplaceFile on
    Windows)."""
    # Every present value is judged, the non-defaulted
    # server and psk and any unknown key included, and
    # before the nothing-to-do return: an invalid value
    # (a lone surrogate escape in any string, say) is
    # never carried forward into a rewritten file, and
    # a complete file carrying one is refused rather
    # than reported as already migrated.
    for key, value in cfg.items():
        if _config_value_invalid(key, value):
            raise OSError(
                "config %s has an invalid value; not rewriting"
                % key)
    fill = {k: v for k, v in _CONFIG_DEFAULTS.items()
            if cfg.get(k) is None}
    # Enum values are canonicalized to their trimmed
    # lowercase form in the same rewrite, so both clients
    # leave the same file behind.
    canonical = {}
    for key in ("transport", "mux", "udp_cc"):
        value = cfg.get(key)
        if isinstance(value, str) \
                and not _has_surrogate(value):
            norm = value.strip().lower()
            if norm != value \
                    and not _config_value_invalid(key, value):
                canonical[key] = norm
    if not fill and not canonical:
        return False
    for key, value in cfg.items():
        if key not in _CONFIG_DEFAULTS or value is None:
            continue
        # An invalid defaulted value is never carried
        # forward as a migrated value, even when an
        # environment override masks it for this start.
        # The file is left untouched instead.
        if _config_value_invalid(key, value):
            raise OSError(
                "config %s has an invalid value; not rewriting"
                % key)
    merged = dict(cfg)
    merged.update(fill)
    merged.update(canonical)
    try:
        out_len = len(json.dumps(
            merged, indent=2, sort_keys=True).encode("utf-8")) + 1
    except RecursionError:
        raise OSError("config is nested too deeply; not rewriting")
    except UnicodeEncodeError:
        raise OSError("config is not valid UTF-8; not rewriting")
    if out_len > _CONFIG_MAX_BYTES:
        # The rewritten file must stay inside the read
        # bound, or the next start would refuse the config
        # this migration produced.
        raise OSError(
            "migrated config would exceed %d bytes; not rewriting"
            % _CONFIG_MAX_BYTES)
    # Rewrite the resolved target so a symlinked config stays a
    # symlink, and refuse when the file changed since it was
    # read so a concurrent edit is never clobbered. The temp
    # file is created restricted (owner-only mode capped
    # like the Go client; on Windows with the original
    # owner, group, DACL and mandatory label applied at
    # creation), and migration is refused when that cannot
    # be done.
    target = _resolve_config_target(path)
    parent_out = []
    try:
        data, before, _broad, _check_err = \
            _read_config_bytes(target, parent_out)
        if _parse_config_bytes(data) != cfg:
            raise OSError("config changed since it was read; "
                          "not rewriting")
    except (ValueError, RecursionError, UnicodeDecodeError):
        raise OSError("config changed since it was read; not rewriting")
    # The rewrite binds to the directory the config was
    # read from as well as to the file itself: file
    # identity alone is shared by every hard link to the
    # inode, so a parent path that flips to another
    # directory holding such a link would otherwise pass
    # every check and publish there, leaving the entry
    # that was read unmigrated.
    parent_ident = parent_out[0] if parent_out else None
    if parent_ident is None:
        raise OSError(
            "config parent directory identity could not "
            "be verified; not rewriting")
    if os.name != "nt":
        geteuid = getattr(os, "geteuid", None)
        if geteuid is not None and before.st_uid != geteuid():
            # The replacement would carry the effective
            # user's ownership, not the original owner's;
            # leave the file unmigrated for the caller to
            # warn about instead of changing its owner.
            raise OSError(
                "config file owner cannot be preserved; "
                "not rewriting")
    mode = before.st_mode & 0o777
    ident = (before.st_dev, before.st_ino, before.st_mtime_ns,
             before.st_size)
    fd = None
    tmp = None
    tmp_ident = None
    basic_attrs = None
    parent_fd = None
    final_name = None
    published = []
    scrub_fd = None
    scrub_handle = None
    target_ident = None
    try:
        if os.name == "nt":
            fd, tmp, basic_attrs, tmp_ident, scrub_handle, \
                target_ident = _win_create_migrated_temp(
                    target, ident, parent_ident)
        else:
            # The temp file is created and renamed through
            # the held parent directory fd, so a swapped
            # parent path cannot redirect it, and that fd
            # must be the directory the config was read
            # from, not a flipped parent holding a hard
            # link to the same inode.
            walked = _unix_traverse(target, "parent")
            parent_fd = walked["fd"]
            final_name = walked["name"]
            if _fd_identity(parent_fd) != tuple(parent_ident):
                raise OSError(
                    "config parent directory changed since "
                    "it was read; not rewriting")
            for _attempt in range(100):
                tmp = ".config-%s.tmp" % secrets.token_hex(8)
                try:
                    fd = os.open(
                        tmp,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_CLOEXEC", 0),
                        0o600, dir_fd=parent_fd)
                    break
                except FileExistsError:
                    continue
            else:
                raise OSError("cannot create temp file")
            # Record the temp identity before anything
            # else can fail, so cleanup can remove exactly
            # this entry on every failure path; when the
            # fstat itself fails the identity is recovered
            # through the fd entry before re-raising.
            try:
                st = os.fstat(fd)
            except OSError:
                try:
                    tmp_ident = _fd_identity(fd) + (0, 0)
                except OSError:
                    tmp_ident = None
                raise
            tmp_ident = (st.st_dev, st.st_ino,
                         st.st_mtime_ns, st.st_size)
            # Keep the temp file owner-only while it holds
            # the PSK, whatever the final mode is, and
            # verify mode, owner and ACL on the fd before
            # any content is written.
            os.fchmod(fd, 0o600)
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) != tmp_ident[:2]:
                raise OSError(
                    "temp file changed since it was created")
            if _unix_file_broad(fd, st):
                raise OSError(
                    "config temp file cannot be restricted "
                    "to the owner")
            # A duplicate descriptor held from creation,
            # so cleanup can empty the created file even
            # after its entry was swapped or moved and
            # unlink by name can no longer reach it.
            scrub_fd = os.dup(fd)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None  # the file object owns it now
            json.dump(merged, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            if os.name == "nt":
                # Final attributes (read-only, hidden, ...)
                # on the temp handle before it is published.
                import msvcrt
                _win_set_basic_attrs(
                    msvcrt.get_osfhandle(f.fileno()), basic_attrs)
            else:
                # Final mode on the temp fd before rename,
                # capped owner-only like the Go client: a
                # pathname chmod after rename could widen a
                # swapped-in file. A failure refuses the
                # migration, original untouched, rather
                # than publishing the temp file's wider
                # creation mode in place of a capped one.
                os.fchmod(f.fileno(), (mode & 0o600) | 0o400)
            os.fsync(f.fileno())
        # Re-check identity, contents and the symlink target
        # immediately before publishing, narrowing the
        # window in which a concurrent edit or repointed
        # symlink could be clobbered. A change inside the
        # final window can still be lost; no portable
        # atomic compare-and-rename exists.
        now_parent = []
        try:
            now_data, now, _b, _e = _read_config_bytes(
                target, now_parent)
            unchanged = (
                now_data == data
                and (now.st_dev, now.st_ino, now.st_mtime_ns,
                     now.st_size) == ident
                and now_parent
                and now_parent[0] is not None
                and tuple(now_parent[0]) == tuple(parent_ident)
                and _resolve_config_target(path) == target)
        except OSError:
            unchanged = False
        if not unchanged:
            raise OSError("config changed since it was read; "
                          "not rewriting")
        if os.name == "nt":
            _win_replace_file(
                tmp, target, tmp_ident, target_ident,
                parent_ident=parent_ident,
                published=published)
            if published:
                # The temp entry no longer exists as a
                # temp file; anything later planted at
                # its name is not cleanup's to remove.
                tmp = None
        else:
            # The temp entry must still name the file that
            # was written and the final entry the file that
            # was read; a swapped entry is refused instead
            # of renamed into place.
            st = os.stat(tmp, dir_fd=parent_fd,
                         follow_symlinks=False)
            if not statmod.S_ISREG(st.st_mode) \
                    or st.st_nlink != 1 \
                    or (st.st_dev, st.st_ino) != tmp_ident[:2]:
                raise OSError(
                    "temp file changed since it was written")
            st = os.stat(final_name, dir_fd=parent_fd,
                         follow_symlinks=False)
            if not statmod.S_ISREG(st.st_mode) \
                    or st.st_nlink != 1 \
                    or (st.st_dev, st.st_ino) != ident[:2]:
                raise OSError("config changed since it was read; "
                              "not rewriting")
            os.replace(tmp, final_name, src_dir_fd=parent_fd,
                       dst_dir_fd=parent_fd)
            # Publishing consumed the temp entry. Clear
            # it before verifying, so a swap reported by
            # the check below does not send cleanup after
            # an entry planted at the temp name in the
            # meantime, hard link to the published file
            # included.
            tmp = None
            published.append(True)
            # The published entry must be the file that
            # was written; a swap inside the final window
            # is reported instead of silently accepted.
            st = os.stat(final_name, dir_fd=parent_fd,
                         follow_symlinks=False)
            if not statmod.S_ISREG(st.st_mode) \
                    or (st.st_dev, st.st_ino) != tmp_ident[:2]:
                raise OSError(
                    "published config identity could not "
                    "be verified")
        tmp = None
        if os.name != "nt":
            try:
                os.fsync(parent_fd)
            except OSError:
                pass
    except RecursionError:
        raise OSError("config is nested too deeply; not rewriting")
    except UnicodeEncodeError:
        raise OSError("config is not valid UTF-8; not rewriting")
    finally:
        # The temp fd is closed on every path that did not
        # hand it to the file object, and an unpublished
        # temp file is removed.
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if not published:
            # Empty the created file by descriptor or
            # handle either way: a temp entry swapped or
            # moved before cleanup leaves the created
            # file somewhere unlink by name cannot reach,
            # and its PSK bytes must not survive there.
            if scrub_fd is not None:
                try:
                    os.ftruncate(scrub_fd, 0)
                    os.fsync(scrub_fd)
                except OSError:
                    pass
            if scrub_handle is not None:
                _win_scrub_handle(scrub_handle)
                _win_delete_handle(scrub_handle)
        if scrub_fd is not None:
            try:
                os.close(scrub_fd)
            except OSError:
                pass
        if scrub_handle is not None:
            _win_close(scrub_handle)
        if tmp is not None and not published:
            if os.name == "nt":
                _win_remove_temp(tmp, tmp_ident)
            else:
                # Only remove the exact file that was
                # created; a swapped or replanted entry is
                # left alone.
                try:
                    st = os.stat(tmp, dir_fd=parent_fd,
                                 follow_symlinks=False)
                    if statmod.S_ISREG(st.st_mode) \
                            and tmp_ident is not None \
                            and (st.st_dev, st.st_ino) \
                            == tmp_ident[:2]:
                        os.unlink(tmp, dir_fd=parent_fd)
                except OSError:
                    pass
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass
    return True


def _fatal(msg):
    raise SystemExit("Specter: " + msg)


def _check_type(name, val, types):
    if not isinstance(types, tuple):
        types = (types,)
    if isinstance(val, bool) and bool not in types:
        _fatal("config %s has wrong type" % name)
    if not isinstance(val, types):
        _fatal("config %s has wrong type" % name)
    return val


def _check_clean_string(name, val):
    """A config string that will be encoded, resolved or
    sent: no lone surrogates, NUL or other control
    characters, which would crash an encode or truncate
    at a C boundary instead of failing as a config
    error."""
    if _has_surrogate(val) or any(
            ord(c) < 0x20 or ord(c) == 0x7F for c in val):
        _fatal("config %s contains invalid characters" % name)
    return val


def _parse_decimal_int(name, val):
    """An integer written as plain decimal digits, with
    no sign, padding or underscores. Python's int() also
    accepts those forms, which would silently read a
    different value than written; a padded or quoted
    port is a config error, not a number to launder."""
    if isinstance(val, bool):
        _fatal("config %s has wrong type" % name)
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        if val and val.isascii() and val.isdigit() \
                and len(val) <= 10:
            return int(val, 10)
    _fatal("config %s must be a number" % name)


def _notify(title, msg):
    try:
        if os.name == "nt":
            _kernel32, _advapi32, user32 = _win_dlls()
            user32.MessageBoxW(None, msg, title, 0x40)
            return
        if sys.platform == "darwin":
            import subprocess
            subprocess.run(["osascript", "-e",
                            'display dialog "%s" with title "%s" buttons {"OK"}'
                            % (msg, title)], timeout=30)
            return
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            import shutil
            import subprocess
            if shutil.which("zenity"):
                subprocess.run(["zenity", "--info", "--title=" + title,
                                "--text=" + msg], timeout=30)
                return
    except Exception:
        pass
    print("%s: %s" % (title, msg))


def _write_all(fd, content):
    view = memoryview(content)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _win_dummy_parent_name(target, cwd):
    """Split a Windows dummy-config target into the
    parent directory to walk and the final name to
    create, without cleaning: a trailing-dot directory
    in a long-path target stays literal, a name with a
    trailing dot or space stays literal only in that
    form, and a bare name is created in the working
    directory as stored, trailing-dot component
    included, never in its stripped sibling."""
    p = target.replace("/", "\\")
    if "\\" in p:
        directory, _sep, name = p.rpartition("\\")
        if directory.endswith(":"):
            directory += "\\"
        if not directory:
            directory = "\\"
    else:
        directory, name = _win_literal_safe_form(cwd), p
    long = p.lower().startswith("\\\\?\\")
    name = _normalize_win_component(target, name, long)
    if name in ("", ".", ".."):
        raise OSError("not a regular file: %s" % target)
    return directory, name


def _create_dummy_config(target, content,
                         parent_ident=None):
    """Create the first-run dummy config restricted to the
    owner at creation, verified before the content lands,
    in a parent directory held open through the fill and
    itself not accessible or replaceable beyond its owner,
    so the file the user is about to put a PSK into never
    sits under broad access. A dummy that cannot be
    created that way is refused and removed, never left
    behind broad. Returns (True, None) on success and
    raises OSError otherwise."""
    if os.name == "nt":
        import msvcrt
        kernel32, _advapi32, _user32 = _win_dlls()
        directory, name = _win_dummy_parent_name(
            target, os.getcwd())
        sd, sid = _win_user_only_sd()
        try:
            degraded = [False]
            dir_res = _win_traverse_dir(directory, degraded)
            try:
                if degraded[0] or \
                        _win_dir_traversal_broadly_accessible(
                            dir_res):
                    raise OSError(
                        "dummy config parent directory is "
                        "accessible or replaceable beyond "
                        "its owner")
                if parent_ident is not None \
                        and _win_handle_identity(
                            dir_res["handle"]) \
                        != tuple(parent_ident):
                    raise OSError(
                        "dummy config parent directory "
                        "changed since it was checked")
                # A literal final name under a parent that
                # resolved to ordinary form (a link hop
                # changed the root form) is created in
                # long-path form, never as its sibling.
                full = _win_literal_safe_form(
                    _win_join(dir_res["resolved"], name))
                # GENERIC_READ | GENERIC_WRITE | DELETE,
                # so a dummy that cannot be restricted or
                # written is removed by its own handle.
                handle = _win_create_file(
                    full,
                    0x80000000 | 0x40000000 | 0x10000,
                    share=0,
                    disposition=1,
                    flags=0x80 | 0x02000000,
                    security=sd.value)
                ident = None
                try:
                    # Identity first, so every later
                    # failure can remove exactly this
                    # entry; a failure to record it still
                    # removes by handle below.
                    ident = _win_handle_identity(handle)
                    _win_validate_regular(handle, target)
                    if _win_handle_broadly_accessible(
                            handle, _ACE_FILE, sid):
                        raise OSError(
                            "dummy config cannot be "
                            "restricted to the owner")
                    fd = msvcrt.open_osfhandle(
                        handle,
                        os.O_RDWR
                        | getattr(os, "O_BINARY", 0))
                    handle = None
                    try:
                        _write_all(fd, content)
                        os.fsync(fd)
                        st = os.fstat(fd)
                        if not statmod.S_ISREG(st.st_mode) \
                                or _win_handle_identity(
                                    msvcrt.get_osfhandle(fd)) \
                                != ident \
                                or st.st_size != len(content):
                            raise OSError(
                                "dummy config identity "
                                "could not be verified")
                        if _win_handle_broadly_accessible(
                                msvcrt.get_osfhandle(fd),
                                _ACE_FILE, sid):
                            raise OSError(
                                "dummy config cannot be "
                                "restricted to the owner")
                    finally:
                        os.close(fd)
                    # The path must still name the file
                    # that was created and verified, reached
                    # by walking every component without
                    # following a final link; a swapped
                    # entry is refused and left alone.
                    check = _win_traverse(
                        full, 0x80 | 0x20000,
                        follow_final=False)
                    try:
                        _win_verify_identity(
                            check, target, ident)
                        if _win_handle_identity(
                                check["parent"]) \
                                != _win_handle_identity(
                                    dir_res["handle"]):
                            raise OSError(
                                "dummy config parent "
                                "directory changed since "
                                "it was checked")
                    finally:
                        _win_close_result(check)
                except BaseException:
                    if handle is not None:
                        _win_delete_handle(handle)
                        _win_close(handle)
                    if ident is not None:
                        _win_remove_temp(full, ident)
                    raise
            finally:
                _win_close_result(dir_res)
        finally:
            kernel32.LocalFree(sd)
        return True, None
    walked = _unix_traverse(target, "parent")
    parent_fd = walked["fd"]
    try:
        if walked["check_error"] is not None:
            raise walked["check_error"]
        if walked["broad"]:
            raise OSError(
                "dummy config parent directory is accessible "
                "or replaceable beyond its owner")
        if parent_ident is not None \
                and _fd_identity(parent_fd) \
                != tuple(parent_ident):
            raise OSError(
                "dummy config parent directory changed "
                "since it was checked")
        fd = os.open(walked["name"],
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0),
                     0o600, dir_fd=parent_fd)
        ident = None
        closed = False
        scrub_fd = None
        try:
            try:
                st = os.fstat(fd)
            except OSError:
                # Recover the identity through the fd
                # entry so the cleanup below removes the
                # dummy that was just created instead of
                # leaving it behind unidentified.
                try:
                    ident = _fd_identity(fd)
                except OSError:
                    ident = None
                raise
            ident = (st.st_dev, st.st_ino)
            if not statmod.S_ISREG(st.st_mode):
                raise OSError(
                    "dummy config identity could not be "
                    "verified")
            # A duplicate descriptor held from creation,
            # so cleanup can empty the created file even
            # after its entry was swapped or moved.
            scrub_fd = os.dup(fd)
            os.fchmod(fd, 0o600)
            st = os.fstat(fd)
            geteuid = getattr(os, "geteuid", None)
            if (st.st_dev, st.st_ino) != ident \
                    or statmod.S_IMODE(st.st_mode) != 0o600 \
                    or (geteuid is not None
                        and st.st_uid != geteuid()) \
                    or _unix_file_broad(fd, st):
                raise OSError(
                    "dummy config cannot be restricted "
                    "to the owner")
            _write_all(fd, content)
            os.fsync(fd)
            st = os.fstat(fd)
            if not statmod.S_ISREG(st.st_mode) \
                    or (st.st_dev, st.st_ino) != ident \
                    or st.st_size != len(content) \
                    or statmod.S_IMODE(st.st_mode) != 0o600 \
                    or _unix_file_broad(fd, st):
                raise OSError(
                    "dummy config cannot be restricted "
                    "to the owner")
            closed = True
            os.close(fd)
            # The entry must still name the file that was
            # created and verified; a swapped entry is
            # refused and left alone, never unlinked or
            # reported as the dummy. The scrub descriptor
            # stays open across the check so a created
            # file moved to another name can still be
            # emptied by descriptor in the cleanup below.
            st = os.stat(walked["name"], dir_fd=parent_fd,
                         follow_symlinks=False)
            if not statmod.S_ISREG(st.st_mode) \
                    or st.st_nlink != 1 \
                    or (st.st_dev, st.st_ino) != ident \
                    or statmod.S_IMODE(st.st_mode) != 0o600:
                raise OSError(
                    "dummy config identity could not be "
                    "verified")
            if scrub_fd is not None:
                os.close(scrub_fd)
                scrub_fd = None
        except BaseException:
            if ident is None and not closed:
                try:
                    ident = _fd_identity(fd)
                except OSError:
                    ident = None
            if scrub_fd is not None:
                try:
                    os.ftruncate(scrub_fd, 0)
                    os.fsync(scrub_fd)
                except OSError:
                    pass
                os.close(scrub_fd)
            if not closed:
                os.close(fd)
            if ident is not None:
                try:
                    st = os.stat(
                        walked["name"], dir_fd=parent_fd,
                        follow_symlinks=False)
                    if (st.st_dev, st.st_ino) == ident:
                        os.unlink(walked["name"],
                                  dir_fd=parent_fd)
                except OSError:
                    pass
            raise
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
        return True, None
    finally:
        os.close(parent_fd)


def _first_run(target, present=False, server_missing=True,
               psk_missing=True):
    wrote = False
    dummy_err = None
    if target and not present:
        content = (json.dumps(
            {"server": "203.0.113.10", "port": DEFAULT_PORT,
             "transport": "auto", "mux": "auto",
             "psk": "REPLACE_WITH_64_HEX_CHARS_FROM_SERVER"},
            indent=2) + "\n").encode("utf-8")
        try:
            wrote, dummy_err = _create_dummy_config(
                target, content)
        except OSError as e:
            dummy_err = e
    if wrote and dummy_err is None:
        msg = ("I wrote a dummy config.json at %s - fill in "
               "server/port/psk and run me again." % target)
    elif wrote:
        msg = ("I wrote a dummy config.json at %s, but could "
               "not restrict it to your account (%s) - "
               "restrict it before putting a PSK in it, then "
               "fill in server/port/psk and run me again."
               % (target, dummy_err))
    elif dummy_err is not None:
        msg = ("No server/key set, and I could not write a "
               "dummy config.json (%s) - create one with "
               "server/port/psk and run me again." % dummy_err)
    elif server_missing and psk_missing:
        msg = ("No server/key set - fill in server/port/psk "
               "in config.json and run me again.")
    elif server_missing:
        msg = ("No server set - fill in server (and port "
               "if needed) in config.json and run me again.")
    else:
        msg = ("No key set - fill in psk in config.json "
               "and run me again.")
    _notify("Specter", msg)
    _fatal(msg)


def _default_config_path(script=None):
    """config.json beside the real script file. A
    symlinked script resolves to its target first, the
    same way an executable path resolves, so the config
    is read from beside the client itself rather than
    beside whichever link launched it."""
    return os.path.join(
        os.path.dirname(os.path.realpath(
            __file__ if script is None else script)),
        "config.json")


def load_config(argv):
    global _log_level
    arg_path = None
    literal = False
    for a in argv:
        if not isinstance(a, str) or not a or "\x00" in a:
            _fatal("invalid argument")
        if not literal and a == "--":
            literal = True
            continue
        if not literal and a.startswith("-"):
            _fatal("unknown argument: %s" % a)
        if arg_path is not None:
            _fatal("unexpected extra argument: %s" % a)
        arg_path = a
    default_path = _default_config_path()
    if os.name == "nt":
        # The script directory is a stored name: a
        # trailing-dot component in it is that directory,
        # never its stripped sibling, for the read and
        # for a dummy created beside the script alike.
        default_path = _win_literal_safe_form(default_path)
    path = arg_path or default_path
    cfg = {}
    raw_cfg = {}
    cfg_from_file = False
    # Presence first, then read through the regular-file
    # opener, bounded, both walking every component:
    # following the path with a plain stat or open could
    # connect to a pipe or block on a device a link was
    # swapped to, and a dangling link is a present but
    # unreadable config, never a missing one to replace
    # with a dummy.
    try:
        present = _path_present(path)
    except (OSError, ValueError) as e:
        _fatal("cannot read config file %s: %s." % (path, e))
    config_broad = False
    config_check_err = None
    if present:
        try:
            # The verdict comes from the same handle the
            # bytes are read from, so a swapped path cannot
            # substitute a different file for the check.
            data, _st, config_broad, config_check_err = \
                _read_config_bytes(path)
            cfg = _parse_config_bytes(data)
        except RecursionError:
            # Deeply nested JSON exhausts the parser stack;
            # that is a config error, not a crash.
            _fatal("cannot parse %s (must be valid JSON)." % path)
        except ValueError as e:
            if str(e).startswith("duplicate config key"):
                _fatal("%s in %s." % (e, path))
            _fatal("cannot parse %s (must be valid JSON)." % path)
        except UnicodeDecodeError:
            _fatal("cannot parse %s (must be valid JSON)." % path)
        except OSError as e:
            _fatal("cannot read config file %s: %s." % (path, e))
        cfg_from_file = True
        if not isinstance(cfg, dict):
            _fatal("config must be a JSON object.")
        unknown = sorted(set(cfg) - _ALLOWED_KEYS)
        if unknown:
            _fatal("unknown config key(s): %s" % ", ".join(unknown))
        raw_cfg = dict(cfg)
        # Every present value is validated as written,
        # before environment overrides: an invalid value
        # masked by an override is fatal now, not on a
        # later start without it.
        _validate_config_file_values(cfg)
        # A null value for a defaulted key means unset: it reads
        # as the default and migration writes that default into
        # the file once. Any other value is taken as written and
        # validated below, so an explicit zero, empty string or
        # boolean in a numeric field is an error, never silently
        # replaced by a different effective value.
        for key in _CONFIG_DEFAULTS:
            if cfg.get(key) is None:
                cfg.pop(key, None)
    elif arg_path:
        _fatal("config file not found: %s" % arg_path)

    c = Config()
    c.config_path = path
    env = os.environ
    _warn_unknown_specter_env(env)
    # An environment variable set to an empty value is an
    # error, never a silent fallback to the config file.
    for name in ("SPECTER_SERVER", "SPECTER_PORT", "SPECTER_PSK",
                 "SPECTER_TRANSPORT", "SPECTER_MUX",
                 "SPECTER_SOCKS_LISTEN", "SPECTER_SOCKS_USER",
                 "SPECTER_SOCKS_PASS", "SPECTER_UDP_MBPS",
                 "SPECTER_UDP_CC", "SPECTER_LOG",
                 "SPECTER_STRICT_CONFIG"):
        if name in env and not env[name].strip():
            _fatal("%s is set but empty." % name)
    # SPECTER_STRICT_CONFIG is a security knob: anything
    # other than 0 or 1 is fatal instead of silently
    # disabling strict mode.
    if env.get("SPECTER_STRICT_CONFIG") not in (None, "0", "1"):
        _fatal("SPECTER_STRICT_CONFIG must be 0 or 1.")
    c.server = env.get("SPECTER_SERVER") or cfg.get("server", "")
    _check_type("server", c.server, str)
    _check_clean_string("server", c.server)
    if c.server != c.server.strip() \
            or any(c.isspace() for c in c.server) \
            or len(c.server) > 253 \
            or any(ch in "[]/\\" for ch in c.server):
        _fatal("config server is not a valid host")
    raw_psk = env.get("SPECTER_PSK") or cfg.get("psk", "")
    _check_type("psk", raw_psk, str)
    # Trimming plain spaces is accepted, but a control
    # character is never laundered away by the trim: the
    # value as written is invalid, from the environment
    # exactly as from the file.
    _check_clean_string("psk", raw_psk)
    # The dummy config's example server is an unset
    # placeholder, not a target, however the PSK arrived:
    # editing only the PSK, or supplying one from the
    # environment, does not complete a file whose server
    # was never filled in. A real server_ip beside the
    # placeholder is complete, since the dial target is
    # the server_ip and the placeholder is never used.
    server_ip_raw = cfg.get("server_ip", "") or ""
    _check_type("server_ip", server_ip_raw, str)
    server_missing = (
        c.server in ("", "YOUR_SERVER_IP", "REPLACE_ME",
                     "203.0.113.10")
        and not server_ip_raw.strip())
    psk_missing = (not raw_psk.strip()
                   or raw_psk.strip().startswith("REPLACE"))
    # The first-run dummy is written only after every
    # other value has validated: planting a config file
    # on a start that then fails on an unrelated
    # environment or file value would leave a dummy
    # behind for a mistake that was never about the
    # missing server or key. An unset PSK is not judged
    # as hex here; the first-run message names it.
    psk_text = raw_psk.strip()
    if server_missing or psk_missing:
        c.psk = b""
    elif len(psk_text) != 64 or not all(
            c in "0123456789abcdefABCDEF" for c in psk_text):
        _fatal("psk is not valid hex (need 64 hex chars).")
    else:
        c.psk = bytes.fromhex(psk_text)
    # Validate the config file's access whenever one was
    # read, wherever the PSK comes from and even before
    # one is set: a file copy of the PSK is still on
    # disk when the environment overrides it, the file
    # still controls the server and bind settings when
    # the PSK comes only from the environment, and a
    # file the user is about to put a PSK into must not
    # already be broadly accessible when they do. The
    # check covers read, write, delete
    # and re-ACL grants, the owner, and every traversed
    # directory, on every platform, and a check that
    # cannot be made is fatal under strict mode rather
    # than a silent pass.
    if cfg_from_file:
        strict = env.get("SPECTER_STRICT_CONFIG") == "1"
        if config_check_err is not None:
            msg = ("cannot verify who can access config file "
                   "%s: %s" % (path, config_check_err))
            if strict:
                _fatal(msg)
            log("warn", msg)
        elif config_broad:
            msg = ("config file %s is accessible or "
                   "replaceable beyond its owner; restrict "
                   "it and its parent directory to the owner"
                   % path)
            if strict:
                _fatal(msg)
            log("warn", msg)

    # The config port is a JSON number; a quoted or padded
    # string there is fatal even when the environment
    # overrides it, so an invalid file value is never
    # laundered into an effective one or carried through
    # migration. The environment value is text by nature
    # and is trimmed before the same digit check.
    if "port" in cfg:
        _check_type("port", cfg["port"], int)
        if not 1 <= cfg["port"] <= 65535:
            _fatal("port must be 1..65535.")
    if env.get("SPECTER_PORT"):
        _check_clean_string("port", env["SPECTER_PORT"])
        port = _parse_decimal_int(
            "port", env["SPECTER_PORT"].strip())
    else:
        port = cfg.get("port", DEFAULT_PORT)
    if not 1 <= port <= 65535:
        _fatal("port must be 1..65535.")
    c.port = port

    c.transport = (env.get("SPECTER_TRANSPORT")
                   or cfg.get("transport", "auto"))
    _check_type("transport", c.transport, str)
    _check_clean_string("transport", c.transport)
    c.transport = c.transport.strip().lower()
    if c.transport not in ("tcp", "udp", "auto"):
        _fatal('transport must be "tcp", "udp" or "auto".')

    # Python has no mux. The shared config semantics: "on" and
    # "auto" select mux in the Go client and single-stream here,
    # "off" selects single-stream in both. Neither value is fatal
    # here, so one file serves both clients.
    mux = env.get("SPECTER_MUX") or cfg.get("mux", "auto")
    _check_type("mux", mux, str)
    _check_clean_string("mux", mux)
    mux = mux.strip().lower()
    if mux not in ("off", "auto", "on"):
        _fatal('mux must be "off", "auto" or "on".')
    if mux in ("on", "auto"):
        log("warn", "mux=%s: Python client has no mux, using "
                    "single-stream" % mux)
    c.mux = mux
    c.mux_trunks = cfg.get("mux_trunks", 4)
    _check_type("mux_trunks", c.mux_trunks, int)
    if not 1 <= c.mux_trunks <= 8:
        _fatal("mux_trunks must be 1..8 (ignored by Python client).")

    c.early_reply = cfg.get("early_reply", False)
    _check_type("early_reply", c.early_reply, bool)
    c.allow_insecure_bind = cfg.get("allow_insecure_bind", False)
    _check_type("allow_insecure_bind", c.allow_insecure_bind, bool)

    c.socks_listen = env.get("SPECTER_SOCKS_LISTEN") or cfg.get(
        "socks_listen", "127.0.0.1:10867")
    _check_type("socks_listen", c.socks_listen, str)
    _check_clean_string("socks_listen", c.socks_listen)
    parse_listen(c.socks_listen)
    c.socks_user = env.get("SPECTER_SOCKS_USER") or cfg.get("socks_user", "")
    c.socks_pass = env.get("SPECTER_SOCKS_PASS") or cfg.get("socks_pass", "")
    _check_type("socks_user", c.socks_user, str)
    _check_type("socks_pass", c.socks_pass, str)
    _check_clean_string("socks_user", c.socks_user)
    _check_clean_string("socks_pass", c.socks_pass)
    if c.socks_user and not c.socks_pass:
        _fatal("socks_user set but socks_pass empty.")
    if c.socks_pass and not c.socks_user:
        _fatal("socks_pass set but socks_user empty (auth would be off).")
    if len(c.socks_user.encode()) > 255 or len(c.socks_pass.encode()) > 255:
        _fatal("socks_user/socks_pass too long (max 255 bytes).")

    c.server_ip = cfg.get("server_ip", "") or ""
    _check_type("server_ip", c.server_ip, str)
    if c.server_ip:
        if "%" in c.server_ip:
            _fatal("server_ip is not an IP literal.")
        try:
            ipaddress.ip_address(c.server_ip)
        except ValueError:
            _fatal("server_ip is not an IP literal.")

    c.idle_timeout = cfg.get("idle_timeout_sec", 180)
    _check_type("idle_timeout_sec", c.idle_timeout, int)
    if not 10 <= c.idle_timeout <= 86400:
        _fatal("idle_timeout_sec must be 10..86400.")

    udp_mbps = env.get("SPECTER_UDP_MBPS") or cfg.get("udp_mbps", 400)
    if isinstance(udp_mbps, bool) \
            or not isinstance(udp_mbps, (int, float, str)):
        _fatal("udp_mbps must be a number.")
    if isinstance(udp_mbps, str):
        _check_clean_string("udp_mbps", udp_mbps)
        text = udp_mbps.strip()
        # Plain decimal notation only: float() would also
        # accept underscores, "nan" and "inf".
        body = text[1:] if text[:1] in ("+", "-") else text
        mantissa, _e, exponent = body.lower().partition("e")
        digits = mantissa.replace(".", "", 1)
        exp_digits = exponent[1:] \
            if exponent[:1] in ("+", "-") else exponent
        if not digits.isascii() or not digits.isdigit() \
                or (exponent and (not exp_digits.isascii()
                                  or not exp_digits.isdigit())) \
                or len(text) > 32:
            _fatal("udp_mbps must be a number.")
        udp_mbps = text
    try:
        c.udp_mbps = float(udp_mbps)
    except (TypeError, ValueError, OverflowError):
        _fatal("udp_mbps must be a number.")
    if not math.isfinite(c.udp_mbps) \
            or not 1 <= c.udp_mbps <= 10000:
        _fatal("udp_mbps must be 1..10000 (true Mbit/s ceiling).")

    # Accepted for config compatibility with the Go client; the Python
    # client's congestion control is the legacy AIMD behavior either way.
    udp_cc = env.get("SPECTER_UDP_CC") or cfg.get("udp_cc", "delay")
    _check_type("udp_cc", udp_cc, str)
    _check_clean_string("udp_cc", udp_cc)
    udp_cc = udp_cc.strip().lower()
    if udp_cc not in ("delay", "aimd"):
        _fatal('udp_cc must be "delay" or "aimd".')
    c.udp_cc = udp_cc

    _check_clean_string("log", env.get("SPECTER_LOG", "info"))
    lvl = env.get("SPECTER_LOG", "info").strip().lower()
    if lvl not in LOG_LEVELS:
        _fatal("SPECTER_LOG must be error|warn|info|debug.")
    _log_level = LOG_LEVELS[lvl]
    if server_missing or psk_missing:
        _first_run(path, present, server_missing,
                   psk_missing)
    # A hostname server is warned about once, at load:
    # resolution repeats later, but the leak is a fact
    # about the configured server, and the latch keeps
    # the resolve path from repeating it.
    if not c.server_ip:
        try:
            ipaddress.ip_address(c.server)
        except ValueError:
            with _resolve_lock:
                _resolve_warned.add(c.server)
            log("warn", "server hostname %r resolves via "
                "the local resolver (leak/poison risk); "
                "prefer an IP literal or server_ip"
                % c.server)
    # The config parsed and validated; fill in any missing keys on
    # disk so the file shows the full effective configuration. A
    # file that did not parse never reaches this point.
    if cfg_from_file:
        try:
            if _migrate_config(path, raw_cfg):
                log("info", "config %s updated: missing keys filled "
                            "with defaults" % path)
        except OSError as e:
            log("warn", "could not update config %s with missing "
                        "keys: %s" % (path, e))
    return c


def parse_listen(s):
    _check_type("socks_listen", s, str)
    _check_clean_string("socks_listen", s)
    host, sep, port = s.rpartition(":")
    if not sep or not host or host != host.strip() \
            or any(c.isspace() for c in host) \
            or len(host) > 255:
        _fatal("socks_listen must be host:port.")
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")
                and len(host) > 2):
            _fatal("socks_listen must be host:port.")
        host = host[1:-1]
        # A zone suffix names an interface, not an
        # address either client binds the same way; it is
        # refused here exactly as in server_ip.
        if "%" in host:
            _fatal("socks_listen must be host:port.")
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            _fatal("socks_listen must be host:port.")
    elif "[" in host or "]" in host or ":" in host:
        # An unbracketed colon in the host is an IPv6
        # literal without its brackets; the last colon
        # is not a host/port separator for it.
        _fatal("socks_listen must be host:port.")
    port = _parse_decimal_int("socks_listen port", port)
    if not 1 <= port <= 65535:
        _fatal("socks_listen port must be 1..65535.")
    return host, port


def is_loopback_host(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        # An IPv4-mapped IPv6 loopback binds the same
        # loopback address; judge the mapped form by
        # the address it maps, as the Go client does.
        mapped = getattr(ip, "ipv4_mapped", None)
        return ip.is_loopback or (
            mapped is not None and mapped.is_loopback)
    # Only "localhost", in any case, may name loopback:
    # a trailing dot or any other hostname is a bind
    # the user did not spell as an address, and what it
    # resolves to can change between this check and
    # the bind. Even localhost counts only if every
    # resolved address is loopback.
    if host.lower() != "localhost":
        return False
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC,
                                   socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    if not infos:
        return False
    for _fam, _t, _p, _c, sockaddr in infos:
        try:
            if not ipaddress.ip_address(sockaddr[0]).is_loopback:
                return False
        except ValueError:
            return False
    return True


# ---------------- crypto primitives ----------------

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as _C20P
    from cryptography.exceptions import InvalidTag as _InvalidTag
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey as _XPriv, X25519PublicKey as _XPub)
    from cryptography.hazmat.primitives import serialization as _ser

    def aead_seal(key, nonce, pt, aad):
        try:
            return _C20P(bytes(key)).encrypt(
                nonce, pt, aad if aad else None)
        finally:
            _zeroize(nonce)

    def aead_open(key, nonce, ct, aad):
        try:
            return _C20P(bytes(key)).decrypt(
                nonce, ct, aad if aad else None)
        except _InvalidTag:
            raise ValueError("bad tag")
        finally:
            _zeroize(nonce)

    def x25519_exchange(priv32, pub32):
        pub = bytearray(pub32)
        pub[31] &= 0x7F  # mask u-coordinate top bit
        try:
            shared = _XPriv.from_private_bytes(bytes(priv32)).exchange(
                _XPub.from_public_bytes(bytes(pub)))
        except Exception:
            raise ValueError("bad peer ephemeral")
        if shared == b"\x00" * 32:
            raise ValueError("low-order peer ephemeral")
        return shared

    def x25519_pub(priv32):
        return _XPriv.from_private_bytes(bytes(priv32)).public_key().public_bytes(
            _ser.Encoding.Raw, _ser.PublicFormat.Raw)

    CRYPTO_IMPL = "cryptography"
except ImportError:
    def _rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def _qr(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl(x[d], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl(x[b], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl(x[d], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl(x[b], 7)

    def _block(key, nonce12, ctr):
        st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
        st += list(struct.unpack("<8I", key)) + [ctr & 0xFFFFFFFF]
        st += list(struct.unpack("<3I", nonce12))
        w = st[:]
        for _ in range(10):
            _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13)
            _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
            _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12)
            _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
        return struct.pack("<16I", *[((a + b) & 0xFFFFFFFF)
                                      for a, b in zip(st, w)])

    def _xor(key, nonce12, data, ctr=1):
        out = bytearray()
        while data:
            ks = _block(key, nonce12, ctr)
            ctr += 1
            n = min(len(ks), len(data))
            out += bytes(a ^ b for a, b in zip(data[:n], ks))
            data = data[n:]
        return bytes(out)

    _P130 = (1 << 130) - 5

    def _mac(msg, key32):
        r = int.from_bytes(key32[:16], "little") & 0xFFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
        s = int.from_bytes(key32[16:], "little")
        acc = 0
        for i in range(0, len(msg), 16):
            blk = msg[i:i + 16]
            acc = ((acc + (int.from_bytes(blk, "little")
                           + (1 << (8 * len(blk))))) * r) % _P130
        return ((acc + s) % (1 << 128)).to_bytes(16, "little")

    def _pad16(m):
        return m + (b"\x00" * (-len(m) % 16))

    def aead_seal(key, nonce, pt, aad):
        try:
            ct = _xor(key, nonce, pt, 1)
            m = (_pad16(aad) + _pad16(ct)
                 + struct.pack("<Q", len(aad))
                 + struct.pack("<Q", len(ct)))
            return ct + _mac(m, _block(key, nonce, 0)[:32])
        finally:
            _zeroize(nonce)

    def aead_open(key, nonce, blob, aad):
        try:
            if len(blob) < 16:
                raise ValueError("short")
            ct, tag = blob[:-16], blob[-16:]
            m = (_pad16(aad) + _pad16(ct)
                 + struct.pack("<Q", len(aad))
                 + struct.pack("<Q", len(ct)))
            if not hmac.compare_digest(
                    _mac(m, _block(key, nonce, 0)[:32]), tag):
                raise ValueError("bad tag")
            return _xor(key, nonce, ct, 1)
        finally:
            _zeroize(nonce)

    _P25519 = 2 ** 255 - 19
    _A24 = 121665

    def _clamp(k):
        b = bytearray(k)
        b[0] &= 248
        b[31] &= 127
        b[31] |= 64
        return int.from_bytes(bytes(b), "little")

    def _x25519_raw(priv32, pub32):
        k = _clamp(priv32)
        u = int.from_bytes(pub32, "little") & ((1 << 255) - 1)  # mask top bit
        x1, x2, z2, x3, z3 = u, 1, 0, u, 1
        swap = 0
        for t in range(255, -1, -1):
            kt = (k >> t) & 1
            swap ^= kt
            if swap:
                x2, x3 = x3, x2
                z2, z3 = z3, z2
            swap = kt
            A = (x2 + z2) % _P25519
            AA = (A * A) % _P25519
            B = (x2 - z2) % _P25519
            BB = (B * B) % _P25519
            E = (AA - BB) % _P25519
            C = (x3 + z3) % _P25519
            D = (x3 - z3) % _P25519
            DA = (D * A) % _P25519
            CB = (C * B) % _P25519
            x3 = pow((DA + CB) % _P25519, 2, _P25519)
            z3 = (x1 * pow((DA - CB) % _P25519, 2, _P25519)) % _P25519
            x2 = (AA * BB) % _P25519
            z2 = (E * ((AA + _A24 * E) % _P25519)) % _P25519
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        return ((x2 * pow(z2, _P25519 - 2, _P25519)) % _P25519).to_bytes(32, "little")

    def x25519_exchange(priv32, pub32):
        shared = _x25519_raw(priv32, pub32)
        if shared == b"\x00" * 32:
            raise ValueError("low-order peer ephemeral")
        return shared

    def x25519_pub(priv32):
        return _x25519_raw(priv32, (9).to_bytes(32, "little"))

    CRYPTO_IMPL = "pure-python"


# ---------------- key schedule / wire helpers ----------------

def hkdf_extract(salt, ikm):
    # Bytearray so the caller can zeroize the PRK. The
    # digest bytes it is copied from are immutable and
    # cannot be overwritten; that copy is transient.
    return bytearray(
        hmac.new(salt, ikm, hashlib.sha256).digest())


def hkdf_expand(prk, info, out_len):
    # Intermediate blocks are bytearrays zeroized after
    # use, and the output is exact-size so an IV does
    # not retain the rest of its HKDF block.
    out = bytearray()
    t = bytearray()
    for i in range(1, (out_len + 31) // 32 + 1):
        mac = hmac.new(prk, None, hashlib.sha256)
        mac.update(t)
        mac.update(info)
        mac.update(bytes((i,)))
        block = bytearray(mac.digest())
        _zeroize(t)
        t = block
        out += t[:out_len - len(out)]
    _zeroize(t)
    return out


def hkdf(ikm, salt, info, out_len=32):
    prk = hkdf_extract(salt, ikm)
    try:
        return hkdf_expand(prk, info, out_len)
    finally:
        _zeroize(prk)


def _draw(lo, hi):
    """Uniform integer in [lo, hi], drawn fresh per connection."""
    return lo + secrets.randbelow(hi - lo + 1)


def shaped_pad(n, ones_permille):
    """n random bytes whose one-bit ratio sits within about two
    percent of ones_permille/1000. Never a run of zero bytes.
    Bit selection uses a PRNG seeded from the pad bytes: one
    batched random read per pad, never one per flipped bit."""
    if n <= 0:
        return b""
    pad = bytearray(os.urandom(n))
    rng = random.Random(int.from_bytes(pad[:8], "big") ^ n)
    bits = n * 8
    target = (bits * ones_permille + 500) // 1000
    # Jitter the target by up to one percent of the bits so the
    # ratio is near the drawn value without being exact.
    jitter = bits // 100
    if jitter:
        target += rng.randrange(2 * jitter + 1) - jitter
    target = max(0, min(bits, target))
    ones = sum(bin(b).count("1") for b in pad)
    while ones != target:
        want_one = ones < target
        need = abs(target - ones)
        pos = [i for i in range(bits)
               if ((pad[i // 8] >> (i % 8)) & 1 == 1) != want_one]
        rng.shuffle(pos)
        need = min(need, len(pos))
        if not need:
            break
        for i in pos[:need]:
            pad[i // 8] ^= 1 << (i % 8)
        ones += need if want_one else -need
    # Break up any run of four or more zero bytes, compensating
    # the one-bit count elsewhere so the ratio stays in band.
    i = 0
    while i < n:
        if pad[i] != 0:
            i += 1
            continue
        j = i
        while j < n and pad[j] == 0:
            j += 1
        for k in range(i + 3, j, 4):
            pad[k] = 1 << rng.randrange(8)
            ones += 1
            for _ in range(64):
                idx = rng.randrange(n)
                if idx != k and bin(pad[idx]).count("1") >= 2:
                    for bit in range(8):
                        if pad[idx] & (1 << bit):
                            pad[idx] &= ~(1 << bit)
                            ones -= 1
                            break
                    break
        i = j
    return bytes(pad)


def build_hello(psk, transport, mode, nonce, eph_pub, ticket):
    # Padding length and one-bit ratio are drawn per connection
    # from the full accepted range, independent of the PSK. The
    # widest draw still leaves room in a UDP_HELLO_MAX datagram
    # for the tag, sid, header, AEAD tag, a longest-form target
    # and the appended expiry|cookie, so no cap is needed:
    # 79+590+16+16+9+16+36+2+259 = 1023 <= 1214.
    hello_pad = _draw(HELLO_PAD_MIN, HELLO_PAD_MAX)
    ones = _draw(PAD_ONES_MIN, PAD_ONES_MAX)
    # Fixed part: ver|transport|mode, the padding length masked
    # with nonce[0:2], two random bytes, nonce, ephemeral, ticket.
    # Shaped padding follows; the tag and the transcript cover the
    # fixed part and the padding together.
    masked = hello_pad ^ int.from_bytes(nonce[0:2], "big")
    hello_c = (bytes((WIRE_VER, transport, mode))
               + masked.to_bytes(2, "big") + os.urandom(2) + nonce
               + eph_pub + ticket
               + shaped_pad(hello_pad, ones))
    assert len(hello_c) == HELLO_FIXED + hello_pad
    tag = hmac.new(psk, b"specter-v4 client-hello" + hello_c,
                   hashlib.sha256).digest()[:16]
    return hello_c, tag


def reply_pad_len(reply):
    """Padding length from a reply body: the last two bytes hold it
    masked with ephS[0:2]. Only trusted after the tag verifies;
    before that it is a length hint for framing."""
    return (int.from_bytes(reply[58:60], "big")
            ^ int.from_bytes(reply[1:3], "big"))


def verify_reply(psk, hello_c, sid, reply, tag_s,
                 presented_ticket=True):
    """reply = ver|ephS|ticket'|earlyAccepted|padLenMasked (60B).
    Returns (ephS, ticket, early, pad_len), where pad_len counts the
    padding bytes that follow the tag on the wire."""
    if len(reply) != REPLY_BODY:
        raise ValueError("bad reply")
    # The tag verifies before any reply field is judged,
    # version included: an unauthenticated reply gets the
    # same verdict whatever its bytes claim, so a forged
    # reply cannot probe which fields would be accepted.
    want = hmac.new(psk, b"specter-v4 server-hello" + hello_c + (sid or b"")
                    + reply, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(want, tag_s):
        raise ValueError("bad reply tag")
    if reply[0] != WIRE_VER:
        raise ValueError("bad reply version")
    # The pad length is tagged, but its range is still checked
    # before any pad bytes are consumed: an inflated length
    # would stall or desync the record stream. On UDP the
    # amplification cap may cut the draw below the minimum,
    # so only the maximum binds there.
    pad_len = reply_pad_len(reply)
    if pad_len > REPLY_PAD_MAX \
            or (not sid and pad_len < REPLY_PAD_MIN):
        raise ValueError("reply pad length outside accepted range")
    # Only 0x01 means accepted; any other value is treated
    # as not accepted, never as truthy.
    early = 1 if reply[57] == 1 else 0
    # Early acceptance requires a fresh nonce and a
    # valid presented ticket, and a fresh nonce earns a
    # newly minted ticket in the reply. Early accepted
    # on a cold hello that presented the zero ticket,
    # with a zero ticket in the reply, or with nonzero
    # reserved bytes, is a reply no correct server
    # sends and is rejected, not acted on. A minted
    # ticket outside the local freshness window is
    # clock disagreement between the endpoints, not a
    # contradiction: the session proceeds and the
    # ticket is simply not saved or presented again.
    if early and (not presented_ticket
                  or reply[33:57] == b"\x00" * 24
                  or reply[53:57] != b"\x00" * 4):
        raise ValueError(
            "early accepted without a fresh ticket")
    return reply[1:33], reply[33:57], early, pad_len


def derive_fs(psk, hello_c, eph_s, sid, shared):
    th = bytearray(hashlib.sha256(
        b"specter-v4" + hello_c + eph_s + (sid or b"")).digest())
    ikm = bytearray(shared)
    ikm += psk
    prk = hkdf_extract(th, ikm)
    _zeroize(ikm)
    keys = {
        "th": th,
        "c2s_key": hkdf_expand(prk, b"c2s key", 32),
        "c2s_iv": hkdf_expand(prk, b"c2s iv", 12),
        "s2c_key": hkdf_expand(prk, b"s2c key", 32),
        "s2c_iv": hkdf_expand(prk, b"s2c iv", 12),
    }
    _zeroize(prk)
    return keys


def derive_early(psk, hello_c, nonce):
    ehk = hkdf(psk, nonce,
               b"specter-v4 early"
               + hashlib.sha256(hello_c).digest(), 32)
    keys = {
        "early_c2s_key": hkdf_expand(ehk, b"early c2s key", 32),
        "early_c2s_iv": hkdf_expand(ehk, b"early c2s iv", 12),
        "early_s2c_key": hkdf_expand(ehk, b"early s2c key", 32),
        "early_s2c_iv": hkdf_expand(ehk, b"early s2c iv", 12),
        "hello_key": hkdf_expand(ehk, b"hello key", 32),
        "hello_iv": hkdf_expand(ehk, b"hello iv", 12),
    }
    _zeroize(ehk)
    return keys


def make_ad(transport, mode, direction, typ, seq, sid):
    return (b"specter-v4" + bytes((WIRE_VER, transport, mode, direction, typ))
            + struct.pack(">Q", seq) + (sid or b""))


def make_nonce(iv, seq):
    # Bytearray: the nonce carries the IV, and the AEAD
    # wrappers zeroize it after use.
    b = bytearray(iv)
    s = struct.pack(">Q", seq)
    for i in range(8):
        b[4 + i] ^= s[i]
    return b


class SplitMix:
    def __init__(self, seed=None):
        self.state = (struct.unpack(">Q", os.urandom(8))[0]
                      if seed is None else seed) & 0xFFFFFFFFFFFFFFFF

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return z ^ (z >> 31)

    def below(self, n):
        return self.next() % n if n > 1 else 0


def bucket_pad_len(total, max_total, rng, full=False):
    """Zero-pad length so total lands on a size bucket.

    The jitter is drawn first and the sum rounded up to
    the step, so the sealed total is a step multiple:
    a 67-byte ACK seals to 128 or 192 bytes, never to a
    length in between that only ACKs produce."""
    if full or total >= max_total:
        return 0
    step = 64 if total < 1024 else 128 if total < 4096 else 256
    jitter = rng.below(step)
    target = ((total + jitter + step - 1) // step) * step
    if target < total:
        target = total
    return max(0, min(target, max_total, total + MAX_PAD) - total)


# Ticket cache: key -> 24B ticket, in memory and in
# .specter-tickets.json beside the config. The key covers
# the effective endpoint (the pinned server address when
# one is set, the configured server otherwise), port,
# transport, mode and PSK fingerprint, in the same form
# the Go client uses, so both clients share cache
# entries: tickets are MAC'd over mode and PSK
# fingerprint, and a ticket issued by one endpoint must
# not be presented to another.
_ticket_lock = threading.Lock()
_tickets = {}
# Eviction tombstones: keys whose ticket an
# authenticated reply refused to renew, mapped to the
# time the tombstone expires. The tombstone keeps the
# merge from resurrecting the evicted ticket from the
# cache file and keeps get_ticket from presenting it
# again; a fresh ticket for the key clears it. It
# expires once the evicted ticket could no longer be
# fresh (issued at most five seconds in the future,
# fresh for 120 seconds), so a tombstone whose persist
# keeps failing does not retry forever, and a fresh
# ticket another process saved for the key after the
# eviction is not blocked or merged away indefinitely.
_ticket_deleted = {}
_TICKET_TOMBSTONE_TTL = 125
_ticket_dirty = False
_ticket_persist_lock = threading.Lock()
_ticket_retry_scheduled = False
_ticket_retry_timer = None
# Latches the persistence-failure warning so a retry
# loop against an unwritable cache does not repeat it;
# a later successful save clears it and is logged.
_ticket_persist_warned = False
_TICKET_CACHE_MAX = 64 * 1024


def _prune_ticket_tombstones_locked(now=None):
    """Drop expired eviction tombstones. The caller holds
    _ticket_lock."""
    if now is None:
        now = time.time()
    for key, until in list(_ticket_deleted.items()):
        if until <= now:
            del _ticket_deleted[key]


def _ticket_key(transport, mode):
    fp = hashlib.sha256(CFG.psk).digest()[:8]
    server = getattr(CFG, "server_ip", "") or CFG.server
    host = "[%s]" % server if ":" in server \
        and not server.startswith("[") else server
    return "%s:%d/%d/%d/%s" % (
        host, CFG.port, transport, mode, fp.hex())


def _ticket_file_path():
    config_path = getattr(CFG, "config_path", None)
    if not config_path:
        return None
    parent = os.path.dirname(config_path)
    if not parent:
        return ".specter-tickets.json"
    return os.path.join(parent, ".specter-tickets.json")


def _ticket_fresh(ticket):
    """True inside the ticket validity window: issued at
    most 120 seconds ago, not dated more than 5 seconds in
    the future, reserved bytes zero, not the absent
    ticket. An expired ticket is never presented:
    presenting it would hand a bearer token to the network
    for no benefit, since the server will refuse it."""
    if len(ticket) != 24 or ticket == b"\x00" * 24:
        return False
    if ticket[20:] != b"\x00" * 4:
        return False
    issued = struct.unpack(">I", ticket[0:4])[0]
    now = int(time.time())
    return issued <= now + 5 and now - issued <= 120


def _decode_ticket_entry(value):
    # Canonical base64 only: a spelling a lenient decoder
    # would accept, such as excess padding, is not the
    # form either client writes, and presenting a ticket
    # read from it would let the two clients disagree
    # about the same cache file.
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return None
    if base64.b64encode(raw).decode("ascii") != value:
        return None
    return raw if _ticket_fresh(raw) else None


def _owned_ticket_cache(path, st):
    """True when st describes a regular file owned by the
    current user with a single link, so replacing it by
    rename removes only the caller's own entry, including
    in a sticky directory, and leaves no old bytes behind
    at another name. Ownership by a privileged principal
    does not count: the entry must be the caller's own.
    Any check that cannot be made is False, so the cache
    is refused untouched."""
    if st is None or not statmod.S_ISREG(st.st_mode) \
            or st.st_nlink != 1:
        return False
    if os.name != "nt":
        geteuid = getattr(os, "geteuid", None)
        return geteuid is not None \
            and st.st_uid == geteuid()
    import msvcrt
    res = None
    fd = None
    try:
        # FILE_READ_ATTRIBUTES | READ_CONTROL, shared for
        # read, write and delete, reached by walking every
        # component: the verdict binds to the file the
        # path still names, not to a swapped entry.
        res = _win_traverse(path, 0x80 | 0x20000,
                            share=0x1 | 0x2 | 0x4,
                            follow_final=True)
        _win_validate_regular(res["handle"], path)
        if _win_file_attributes(res["handle"]).links != 1:
            return False
        if _sd_owner_sid(_win_sd_bytes(
                res["handle"], 0x1)) != _win_current_sid():
            return False
        fd = msvcrt.open_osfhandle(
            res["handle"],
            os.O_RDONLY | getattr(os, "O_BINARY", 0))
        res["handle"] = None
        held = os.fstat(fd)
        return statmod.S_ISREG(held.st_mode) and (
            held.st_dev, held.st_ino, held.st_size,
            held.st_mtime_ns) == (
            st.st_dev, st.st_ino, st.st_size,
            st.st_mtime_ns)
    except OSError:
        return False
    finally:
        if fd is not None:
            os.close(fd)
        if res is not None:
            _win_close_result(res)


def _read_ticket_cache(path, for_merge=False):
    """Read the cache file for a load or a merge. Returns
    (fresh entries, raw bytes, stat, exposed); the last
    three are None/False when no cache exists. A cache
    accessible beyond its owner, hardlinked included, is
    exposed: its entries are dropped rather than
    presented or merged forward. A cache that cannot be
    read or parsed raises OSError and is left untouched
    by the caller, with one merge-only exception: a
    corrupt, oversized or null cache that is a regular
    file owned by the current user with a single link
    has unrecoverable entries, so the merge discards
    them and the restricted replacement holds only fresh
    entries. A cache owned by anyone else, or hardlinked,
    is refused untouched even then. The raw bytes of an
    oversized cache are its first bytes past the cap, so
    the publish recheck binds the replacement to the
    file that was judged."""
    if not _path_present(path):
        return {}, None, None, False
    data, st, broad, check_err = _read_config_bytes(
        path, limit=_TICKET_CACHE_MAX)
    unrecoverable = None
    obj = None
    if len(data) > _TICKET_CACHE_MAX \
            or st.st_size > _TICKET_CACHE_MAX:
        unrecoverable = "ticket cache exceeds %d bytes" \
            % _TICKET_CACHE_MAX
    else:
        try:
            obj = json.loads(
                data.decode("utf-8"),
                object_pairs_hook=_object_no_duplicates,
                parse_constant=lambda s: (_ for _ in ()).throw(
                    ValueError(s)))
        except (ValueError, UnicodeDecodeError,
                RecursionError):
            unrecoverable = "ticket cache is not valid JSON"
        else:
            if not isinstance(obj, dict) or any(
                    not isinstance(v, str)
                    for v in obj.values()):
                unrecoverable = (
                    "ticket cache is not a JSON object "
                    "of ticket strings")
    if unrecoverable is not None:
        if for_merge and _owned_ticket_cache(path, st):
            return {}, data, st, True
        raise OSError(unrecoverable)
    if broad or check_err is not None:
        return {}, data, st, True
    entries = {k: v for k, v in obj.items()
               if _decode_ticket_entry(v) is not None}
    return entries, data, st, False


def _load_ticket_from_file(key):
    path = _ticket_file_path()
    if path is None:
        return None
    try:
        entries, _data, _st, exposed = \
            _read_ticket_cache(path)
    except (OSError, ValueError) as e:
        log("warn", "could not read ticket cache %s: %s"
            % (path, e))
        return None
    if exposed:
        log("warn", "ticket cache %s is accessible beyond "
            "its owner; its tickets are not presented"
            % path)
        return None
    return _decode_ticket_entry(entries.get(key))


def get_ticket(transport, mode):
    key = _ticket_key(transport, mode)
    with _ticket_lock:
        _prune_ticket_tombstones_locked()
        if key in _ticket_deleted:
            return b"\x00" * 24
        ticket = _tickets.get(key)
        if ticket is not None and not _ticket_fresh(ticket):
            del _tickets[key]
            ticket = None
        if ticket is not None:
            return ticket
    # File IO runs outside the memory lock so a slow or
    # swapped cache path cannot stall every handshake.
    ticket = _load_ticket_from_file(key)
    if ticket is None:
        return b"\x00" * 24
    with _ticket_lock:
        _prune_ticket_tombstones_locked()
        if key in _ticket_deleted:
            return b"\x00" * 24
        held = _tickets.get(key)
        if held is not None and _ticket_fresh(held):
            return held
        _tickets[key] = ticket
        return ticket


def put_ticket(ticket, transport, mode):
    global _ticket_dirty
    if not _ticket_fresh(ticket):
        return
    key = _ticket_key(transport, mode)
    with _ticket_lock:
        _prune_ticket_tombstones_locked()
        _tickets[key] = bytes(ticket)
        _ticket_deleted.pop(key, None)
        _ticket_dirty = True
    _persist_tickets()


def forget_ticket(transport, mode):
    """Evict the cached ticket after an authenticated
    reply carried no fresh ticket: the reply proves the
    presented ticket earned no renewal, so keeping it
    would replay a bearer token the server has already
    seen. Persisted as a tombstone so the merge cannot
    resurrect it from the cache file."""
    global _ticket_dirty
    key = _ticket_key(transport, mode)
    with _ticket_lock:
        now = time.time()
        _prune_ticket_tombstones_locked(now)
        _tickets.pop(key, None)
        _ticket_deleted[key] = now + _TICKET_TOMBSTONE_TTL
        _ticket_dirty = True
    _persist_tickets()


def record_reply_ticket(ticket, transport, mode):
    """Apply an authenticated reply's ticket outcome: a
    fresh ticket replaces the cached one; a zero or
    non-fresh ticket is the no-mint outcome and evicts
    the cached ticket instead of leaving it to replay."""
    if _ticket_fresh(ticket):
        put_ticket(ticket, transport, mode)
    else:
        forget_ticket(transport, mode)


def _parent_chain_broad(path):
    """True when a directory traversed to reach path lets
    someone beyond its owner replace entries in it, on
    either platform. A check that cannot be made raises
    OSError."""
    if os.name != "nt":
        return _parent_chain_broadly_accessible(path)
    directory, _name = _win_dummy_parent_name(
        path, os.getcwd())
    degraded = [False]
    res = _win_traverse_dir(directory, degraded)
    try:
        return bool(degraded[0]) or \
            _win_dir_traversal_broadly_accessible(res)
    finally:
        _win_close_result(res)


def _ticket_target(cache_path):
    """The file a save replaces: the target of a symlinked
    cache, so the link itself survives. A dangling link
    refuses the save rather than creating whatever it
    points at."""
    if not _path_present(cache_path):
        return cache_path
    target = _resolve_config_target(cache_path)
    if not _path_present(target):
        raise OSError("ticket cache link target does not "
                      "exist; not writing through it")
    return target


def _win_verify_held_identity(res, path, ident,
                              parent_ident):
    """Verify a traversed entry still is the held file
    in the held parent directory: same identity, one
    link, and the traversal parent is the directory
    captured before creation or locking. A junction
    swap that redirects the path to another directory
    or file fails here instead of being locked or
    published through."""
    _win_verify_identity(res, path, ident)
    if _win_file_attributes(res["handle"]).links != 1:
        raise OSError("%s changed since it was checked"
                      % path)
    if parent_ident is not None \
            and _win_handle_identity(res["parent"]) \
            != tuple(parent_ident):
        raise OSError(
            "%s parent directory changed since it was "
            "checked" % path)


def _acquire_ticket_lock(target):
    """Take the cross-process lock beside the cache so
    two clients cannot merge from the same snapshot and
    lose each other's tickets. Returns a release
    callable; contention past a short wait, a
    hardlinked lock file, a broad lock file that cannot
    be tightened under the current user's exact
    ownership, and any check failure raise OSError for
    the caller to log and retry."""
    parent = os.path.dirname(target)
    lock_path = os.path.join(
        parent, ".specter-tickets.lock") if parent \
        else ".specter-tickets.lock"
    if os.name == "nt":
        import msvcrt
        # The parent directory is walked and held, the
        # lock file is created restricted under the
        # resolved directory or opened as a reparse
        # point so a final link is inspected rather
        # than followed, and after the byte lock is
        # taken the path is walked again and must still
        # name the held file in the held parent: a
        # junction swap cannot redirect the lock to
        # another directory or file.
        directory, name = _win_dummy_parent_name(
            lock_path, os.getcwd())
        degraded = [False]
        dir_res = _win_traverse_dir(directory, degraded)
        sd = None
        fd = None
        try:
            if degraded[0] or \
                    _win_dir_traversal_broadly_accessible(
                        dir_res):
                raise OSError(
                    "ticket cache parent directory is "
                    "accessible or replaceable beyond "
                    "its owner")
            parent_ident = _win_handle_identity(
                dir_res["handle"])
            resolved = _win_join(dir_res["resolved"], name)
            sd, sid = _win_user_only_sd()
            # GENERIC_READ | GENERIC_WRITE |
            # READ_CONTROL | WRITE_DAC |
            # FILE_READ_ATTRIBUTES, shared for read/write
            # but not delete. WRITE_DAC lets a broad DACL
            # under the current user's ownership be reset
            # below instead of refusing the lock forever.
            access = 0x80000000 | 0x40000000 \
                | 0x20000 | 0x40000 | 0x80
            try:
                handle = _win_create_file(
                    resolved, access, share=0x1 | 0x2,
                    disposition=1,
                    flags=0x00200000 | 0x02000000,
                    security=sd.value)
            except OSError as e:
                if e.errno not in (80, 183):
                    raise
                try:
                    handle = _win_create_file(
                        resolved, access, share=0x1 | 0x2,
                        disposition=3,
                        flags=0x00200000 | 0x02000000)
                except OSError as denied:
                    if denied.errno != 5:
                        raise
                    # A narrow DACL may grant read/write
                    # without WRITE_DAC. Proceed without
                    # it; resetting a broad DACL will
                    # then fail and refuse.
                    handle = _win_create_file(
                        resolved, access & ~0x40000,
                        share=0x1 | 0x2,
                        disposition=3,
                        flags=0x00200000 | 0x02000000)
            try:
                # A newly created lock file is verified
                # exactly like an existing one: on a
                # volume that cannot carry the creation
                # DACL it would otherwise sit broadly
                # accessible with no check at all.
                _win_validate_regular(handle, resolved)
                # A hardlinked lock file is another name
                # for a different file: resetting its
                # DACL or locking it would act on that
                # file, so it is refused before any DACL
                # reset below.
                if _win_file_attributes(handle).links != 1:
                    raise OSError(
                        "ticket cache lock is not a "
                        "single regular file")
                if _win_handle_broadly_accessible(
                        handle, _ACE_FILE, sid):
                    # Reset a broad DACL only when the
                    # handle's owner is the current user
                    # exactly. The broad verdict alone
                    # does not say whether it came from
                    # the DACL or the owner, and resetting
                    # another owner's DACL would modify
                    # that file before the owner check
                    # refused it; a privileged owner's
                    # broad lock file is refused untouched
                    # the same way.
                    if _sd_owner_sid(_win_sd_bytes(
                            handle, 0x1)) != sid:
                        raise OSError(
                            "ticket cache lock file is "
                            "accessible beyond its owner; "
                            "refusing it untouched")
                    _win_reset_dacl(handle, sd)
                    if _win_handle_broadly_accessible(
                            handle, _ACE_FILE, sid):
                        raise OSError(
                            "ticket cache lock file is "
                            "accessible beyond its owner; "
                            "refusing it untouched")
                ident = _win_handle_identity(handle)
                fd = msvcrt.open_osfhandle(
                    handle, os.O_RDWR
                    | getattr(os, "O_BINARY", 0))
                handle = None
            finally:
                if handle is not None:
                    _win_close(handle)
            for _attempt in range(50):
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.01)
            else:
                raise OSError("ticket cache lock is held "
                              "by another process")
            verify_res = _win_traverse(
                lock_path, 0x80 | 0x20000,
                follow_final=False)
            try:
                _win_verify_held_identity(
                    verify_res, lock_path, ident,
                    parent_ident)
            finally:
                _win_close_result(verify_res)
        except BaseException:
            if fd is not None:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(
                        fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
                os.close(fd)
            _win_close_result(dir_res)
            if sd is not None:
                kernel32, _advapi32, _user32 = _win_dlls()
                kernel32.LocalFree(sd)
            raise
        released = []

        def release_win():
            if released:
                return
            released.append(True)
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            os.close(fd)
            _win_close_result(dir_res)
            kernel32, _advapi32, _user32 = _win_dlls()
            kernel32.LocalFree(sd)

        return release_win
    import fcntl
    walked = _unix_traverse(lock_path, "parent")
    parent_fd = walked["fd"]
    fd = None
    try:
        if walked["check_error"] is not None:
            raise walked["check_error"]
        if walked["broad"]:
            raise OSError(
                "ticket cache parent directory is "
                "accessible or replaceable beyond its owner")
        fd = os.open(walked["name"],
                     os.O_RDWR | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0),
                     0o600, dir_fd=parent_fd)
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode) \
                or st.st_nlink != 1:
            raise OSError("ticket cache lock is not a "
                          "single regular file")
        # A lock file owned by another user is refused
        # before any mode tightening, because tightening
        # or locking it would act on that user's file. A
        # broad mode under the effective user's ownership
        # is tightened before locking.
        if _owner_insecure_unix(st):
            raise OSError(
                "ticket cache lock file is accessible "
                "beyond its owner; refusing it untouched")
        if statmod.S_IMODE(st.st_mode) & 0o077:
            os.fchmod(fd, 0o600)
            st = os.fstat(fd)
        if _unix_file_broad(fd, st):
            raise OSError(
                "ticket cache lock file is accessible "
                "beyond its owner; refusing it untouched")
        for _attempt in range(50):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX
                            | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.01)
        else:
            raise OSError("ticket cache lock is held by "
                          "another process")
        entry = os.stat(walked["name"], dir_fd=parent_fd,
                        follow_symlinks=False)
        if (entry.st_dev, entry.st_ino) != \
                (st.st_dev, st.st_ino) \
                or entry.st_nlink != 1:
            raise OSError("ticket cache lock changed "
                          "while it was taken")
    except BaseException:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)
        raise
    released = []

    def release_unix():
        if released:
            return
        released.append(True)
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)
        os.close(parent_fd)

    return release_unix


def _prune_ticket_entries(merged, keep):
    """Bound the stored cache well under the read cap.
    Expired and malformed entries were dropped on read;
    entries this process holds are evicted last. The
    size is the encoded JSON size, escapes included:
    a key read from the file can carry characters that
    expand several-fold when written back, and counting
    characters instead of encoded bytes let such a key
    push the written cache past the read cap, failing
    every later save."""
    def size():
        if not merged:
            return 2
        return 2 + sum(
            len(json.dumps(k)) + len(json.dumps(v)) + 2
            for k, v in merged.items()) \
            + 2 * (len(merged) - 1)

    while len(merged) > 128 or size() > 48 * 1024:
        candidates = sorted(k for k in merged
                            if k not in keep) \
            or sorted(merged)
        if not candidates:
            break
        del merged[candidates[0]]


def _ticket_source_unchanged(target, before, before_st):
    if before is None:
        if _path_present(target):
            raise OSError("ticket cache appeared while "
                          "it was being saved; not "
                          "overwriting it")
        return
    # A discarded corrupt or oversized cache re-reads
    # through the same merge verdict; identity, size,
    # modification time and the bytes (the truncated
    # prefix past the cap) still bind the replacement to
    # the file that was judged owned and unrecoverable.
    _entries, data, st, _exposed = \
        _read_ticket_cache(target, for_merge=True)
    if os.name != "nt" and st is not None \
            and st.st_nlink != 1:
        raise OSError("ticket cache is hardlinked; "
                      "not rewriting")
    if data != before or st is None or (
            st.st_dev, st.st_ino, st.st_size,
            st.st_mtime_ns) != (
            before_st.st_dev, before_st.st_ino,
            before_st.st_size, before_st.st_mtime_ns):
        raise OSError("ticket cache changed while it was "
                      "being saved; not overwriting it")


def _ticket_parent_identity(target):
    """Identity of the directory holding the ticket cache
    target, captured before the lock is taken and bound
    through the merge read and the publish: a parent path
    flipped to a link naming another directory after the
    capture refuses the save instead of publishing into
    that directory, where a hard link to the same cache
    inode would pass every file-identity check while the
    entry that was read keeps its old tickets."""
    if os.name == "nt":
        directory, _name = _win_dummy_parent_name(
            target, os.getcwd())
        res = _win_traverse_dir(directory)
        try:
            return _win_handle_identity(res["handle"])
        finally:
            _win_close_result(res)
    walked = _unix_traverse(target, "parent")
    try:
        return _fd_identity(walked["fd"])
    finally:
        os.close(walked["fd"])


def _publish_ticket_cache(target, content, before,
                          before_st, parent_ident=None):
    """Publish the merged cache restricted to the owner:
    the temp file is created restricted and verified
    before ticket bytes land in it, then renamed over
    the target under the held parent. A hardlinked
    cache is refused: replacement would leave the old
    tickets behind at the other name, in a directory
    this walk never judged, while the cache name moved
    on to fresh tickets. The merge source is rechecked
    immediately before the rename, and the held parent
    must still be the directory captured before the
    lock when parent_ident is given."""
    if before_st is not None and os.name != "nt" \
            and before_st.st_nlink != 1:
        raise OSError("ticket cache is hardlinked; "
                      "not rewriting")
    if os.name == "nt":
        import msvcrt
        if before is None and not _path_present(target):
            _create_dummy_config(
                target, content,
                parent_ident=parent_ident)
            return
        directory, name = _win_dummy_parent_name(
            target, os.getcwd())
        sd, sid = _win_user_only_sd()
        handle = None
        tmp_path = None
        tmp_ident = None
        published = False
        dir_res = None
        try:
            # The parent is walked, judged and held
            # before the temp file is created, and its
            # identity binds temp creation and publish:
            # a junction swap cannot redirect either
            # into another directory.
            degraded = [False]
            dir_res = _win_traverse_dir(directory,
                                        degraded)
            if degraded[0] or \
                    _win_dir_traversal_broadly_accessible(
                        dir_res):
                raise OSError(
                    "ticket cache parent directory is "
                    "accessible or replaceable beyond "
                    "its owner")
            held_parent = _win_handle_identity(
                dir_res["handle"])
            if parent_ident is not None \
                    and held_parent != tuple(parent_ident):
                raise OSError(
                    "ticket cache parent directory "
                    "changed since it was checked")
            parent_ident = held_parent
            handle, tmp_path = \
                _win_create_temp_with_security(
                    directory, ".specter-tickets-",
                    sd.value, 0x80,
                    expected_parent=parent_ident)
            tmp_ident = _win_handle_identity(handle)
            if _win_handle_broadly_accessible(
                    handle, _ACE_FILE, sid):
                raise OSError(
                    "ticket cache temp file cannot be "
                    "restricted to the owner")
            fd = msvcrt.open_osfhandle(
                handle, os.O_RDWR
                | getattr(os, "O_BINARY", 0))
            handle = None
            try:
                _write_all(fd, content)
                os.fsync(fd)
                if _win_handle_broadly_accessible(
                        msvcrt.get_osfhandle(fd),
                        _ACE_FILE, sid):
                    raise OSError(
                        "ticket cache temp file cannot "
                        "be restricted to the owner")
            finally:
                os.close(fd)
            # Before publish, the temp path must still
            # name the created file in the held parent,
            # and the target directory path must still
            # resolve to that parent. Both traversals
            # stay held across the rename.
            tmp_res = _win_traverse(
                tmp_path, 0x80 | 0x20000,
                follow_final=False)
            try:
                _win_verify_held_identity(
                    tmp_res, tmp_path, tmp_ident,
                    parent_ident)
                degraded = [False]
                again_res = _win_traverse_dir(
                    directory, degraded)
                try:
                    if degraded[0] or \
                            _win_handle_identity(
                                again_res["handle"]) \
                            != parent_ident or \
                            _win_dir_traversal_broadly_accessible(
                                again_res):
                        raise OSError(
                            "ticket cache parent "
                            "directory changed since "
                            "it was checked")
                    _ticket_source_unchanged(
                        target, before, before_st)
                    if before is not None:
                        # A hardlinked cache keeps its
                        # old tickets at the other name
                        # after replacement.
                        target_res = _win_traverse(
                            target, 0x80 | 0x20000,
                            follow_final=False)
                        try:
                            _win_validate_regular(
                                target_res["handle"], target)
                            if _win_handle_identity(
                                    target_res["parent"]) \
                                    != parent_ident:
                                raise OSError(
                                    "ticket cache parent "
                                    "directory changed "
                                    "since it was checked")
                            if _win_file_attributes(
                                    target_res["handle"]
                                    ).links != 1:
                                raise OSError(
                                    "ticket cache is "
                                    "hardlinked; not "
                                    "rewriting")
                        finally:
                            _win_close_result(target_res)
                    full = _win_join(
                        dir_res["resolved"], name)
                    kernel32, _advapi32, _user32 = \
                        _win_dlls()
                    # MOVEFILE_REPLACE_EXISTING |
                    # MOVEFILE_WRITE_THROUGH. The temp
                    # file's owner-only descriptor
                    # travels with it; no access is
                    # merged from the replaced cache.
                    if not kernel32.MoveFileExW(
                            _win_long_path_form(
                                tmp_res["resolved"]),
                            _win_long_path_form(full),
                            0x1 | 0x8):
                        raise _win_error()
                    published = True
                    # The published entry must be the
                    # created temp file; a swap inside
                    # the final window is reported
                    # instead of silently accepted.
                    published_res = _win_traverse(
                        full, 0x80 | 0x20000,
                        follow_final=False)
                    try:
                        _win_verify_held_identity(
                            published_res, target,
                            tmp_ident, parent_ident)
                    finally:
                        _win_close_result(published_res)
                finally:
                    _win_close_result(again_res)
            finally:
                _win_close_result(tmp_res)
        finally:
            if handle is not None:
                _win_delete_handle(handle)
                _win_close(handle)
            if not published and tmp_path is not None:
                _win_remove_temp(tmp_path, tmp_ident)
            _win_close_result(dir_res)
            kernel32, _advapi32, _user32 = _win_dlls()
            kernel32.LocalFree(sd)
        return
    walked = _unix_traverse(target, "parent")
    parent_fd = walked["fd"]
    fd = None
    scrub_fd = None
    tmp_name = None
    tmp_ident = None
    published = False
    try:
        if walked["check_error"] is not None:
            raise walked["check_error"]
        if walked["broad"]:
            raise OSError(
                "ticket cache parent directory is "
                "accessible or replaceable beyond its owner")
        if parent_ident is not None \
                and _fd_identity(parent_fd) \
                != tuple(parent_ident):
            raise OSError(
                "ticket cache parent directory changed "
                "since it was checked")
        for _attempt in range(100):
            tmp_name = ".specter-tickets-%s.tmp" \
                % secrets.token_hex(8)
            try:
                fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                    0o600, dir_fd=parent_fd)
                break
            except FileExistsError:
                continue
        if fd is None:
            raise OSError("cannot create ticket cache "
                          "temp file")
        st = os.fstat(fd)
        tmp_ident = (st.st_dev, st.st_ino)
        scrub_fd = os.dup(fd)
        os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode) \
                or st.st_nlink != 1 \
                or statmod.S_IMODE(st.st_mode) != 0o600 \
                or _unix_file_broad(fd, st):
            raise OSError(
                "ticket cache temp file cannot be "
                "restricted to the owner")
        _write_all(fd, content)
        os.fsync(fd)
        st = os.fstat(fd)
        if st.st_size != len(content) \
                or st.st_nlink != 1 \
                or statmod.S_IMODE(st.st_mode) != 0o600 \
                or _unix_file_broad(fd, st):
            raise OSError(
                "ticket cache temp file cannot be "
                "restricted to the owner")
        os.close(fd)
        fd = None
        _ticket_source_unchanged(target, before, before_st)
        # The rename binds to the held parent; the target
        # path must still resolve to that same parent, or
        # a flipped parent link would publish into a
        # directory the cache was never read from.
        again = _unix_traverse(target, "parent")
        try:
            if again["check_error"] is not None:
                raise again["check_error"]
            if again["broad"] or again["name"] != \
                    walked["name"] or _fd_identity(
                        again["fd"]) != _fd_identity(
                        parent_fd):
                raise OSError(
                    "ticket cache parent directory "
                    "changed while it was being saved")
        finally:
            os.close(again["fd"])
        # The entry in the held parent must still be the
        # cache that was read, single-linked, or still
        # absent when none was read: an entry swapped in
        # under the held parent after the source recheck
        # is refused instead of renamed over, so a
        # hardlinked replacement cannot leave its old
        # tickets behind at another name.
        try:
            entry = os.stat(walked["name"],
                            dir_fd=parent_fd,
                            follow_symlinks=False)
        except FileNotFoundError:
            entry = None
        if before_st is None:
            if entry is not None:
                raise OSError(
                    "ticket cache appeared while it was "
                    "being saved; not overwriting it")
        elif entry is None \
                or not statmod.S_ISREG(entry.st_mode) \
                or (entry.st_dev, entry.st_ino) != (
                    before_st.st_dev, before_st.st_ino) \
                or entry.st_nlink != 1:
            raise OSError(
                "ticket cache changed while it was "
                "being saved; not overwriting it")
        os.rename(tmp_name, walked["name"],
                  src_dir_fd=parent_fd,
                  dst_dir_fd=parent_fd)
        published = True
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
    finally:
        if scrub_fd is not None:
            if not published:
                try:
                    os.ftruncate(scrub_fd, 0)
                    os.fsync(scrub_fd)
                except OSError:
                    pass
            os.close(scrub_fd)
        if fd is not None:
            os.close(fd)
        if not published and tmp_name is not None \
                and tmp_ident is not None:
            try:
                entry = os.stat(tmp_name, dir_fd=parent_fd,
                                follow_symlinks=False)
                if (entry.st_dev, entry.st_ino) == tmp_ident:
                    os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def _write_ticket_file(snapshot, deleted=()):
    """Merge the snapshot into the cache file under the
    lock file. A parent chain someone else can replace
    entries in refuses the save before the cache link is
    followed or a lock or temp file is planted. A cache
    that cannot be read for the merge is left untouched
    instead of being overwritten with only this
    process's entries, except a corrupt, oversized or
    null regular file owned by the current user with a
    single link: its entries are unrecoverable, replacing
    it by rename removes only the caller's own entry
    (including in a sticky directory, where a cache owned
    by anyone else is refused untouched), and the
    restricted replacement holds only fresh entries.
    Raises OSError on any failure; the caller logs it and
    keeps the dirty flag for a background retry."""
    cache_path = _ticket_file_path()
    if cache_path is None:
        return
    for _attempt in range(3):
        if _parent_chain_broad(cache_path):
            raise OSError(
                "ticket cache parent directory is "
                "accessible or replaceable beyond its owner")
        target = _ticket_target(cache_path)
        if _parent_chain_broad(target):
            raise OSError(
                "ticket cache parent directory is "
                "accessible or replaceable beyond its owner")
        # The parent identity is captured before the
        # lock and bound through the merge read and the
        # publish, so a parent flipped to a link naming
        # another directory at any point after this
        # capture refuses the save instead of publishing
        # into that directory.
        bound_parent = _ticket_parent_identity(target)
        release = _acquire_ticket_lock(target)
        try:
            if _ticket_target(cache_path) != target \
                    or _ticket_parent_identity(target) \
                    != bound_parent:
                continue
            if _parent_chain_broad(cache_path) \
                    or _parent_chain_broad(target):
                raise OSError(
                    "ticket cache parent directory is "
                    "accessible or replaceable beyond "
                    "its owner")
            entries, before, before_st, _exposed = \
                _read_ticket_cache(target, for_merge=True)
            merged = dict(entries)
            for key, ticket in snapshot.items():
                merged[key] = base64.b64encode(
                    ticket).decode("ascii")
            # Evicted keys leave the merged cache even
            # when the file still holds them.
            for key in deleted:
                merged.pop(key, None)
            _prune_ticket_entries(merged, set(snapshot))
            content = json.dumps(
                merged, sort_keys=True).encode("utf-8")
            if len(content) > _TICKET_CACHE_MAX:
                raise OSError("ticket cache exceeds %d "
                              "bytes" % _TICKET_CACHE_MAX)
            _publish_ticket_cache(
                target, content, before, before_st,
                parent_ident=bound_parent)
            return
        finally:
            release()
    raise OSError("ticket cache target kept changing "
                  "while it was being saved")


def _schedule_ticket_retry(path):
    global _ticket_retry_scheduled, _ticket_retry_timer
    with _ticket_lock:
        if _ticket_retry_scheduled:
            return
        _ticket_retry_scheduled = True
        timer = threading.Timer(2.0, _ticket_retry,
                                args=(path,))
        timer.daemon = True
        _ticket_retry_timer = timer
    timer.start()


def _ticket_retry(path):
    global _ticket_retry_scheduled, _ticket_retry_timer
    with _ticket_lock:
        _ticket_retry_scheduled = False
        _ticket_retry_timer = None
        dirty = _ticket_dirty
    # Bound to the cache file that failed: a config
    # change in between does not redirect the retry.
    if dirty and _ticket_file_path() == path:
        _persist_tickets()


def _persist_tickets():
    """Write the memory cache merged into the cache file.
    A failed save is logged and retried in the
    background while the tickets are still fresh and
    the eviction tombstones are still live, never
    silently dropped; once both have expired there is
    nothing left to persist and the retry stops."""
    global _ticket_dirty, _ticket_persist_warned
    path = _ticket_file_path()
    if path is None:
        # No cache file is configured yet; the dirty
        # flag stays set so a ticket or eviction recorded
        # now is still persisted once a cache path
        # exists, instead of being dropped here.
        with _ticket_lock:
            _prune_ticket_tombstones_locked()
        return
    while True:
        if not _ticket_persist_lock.acquire(
                blocking=False):
            return
        try:
            while True:
                with _ticket_lock:
                    if not _ticket_dirty:
                        # Nothing new to persist: a
                        # clean persist must not rewrite
                        # the cache or re-apply a live
                        # eviction tombstone to a fresh
                        # ticket another process saved
                        # for that key after the eviction
                        # was already persisted.
                        return
                    snapshot = {}
                    for key, ticket in list(
                            _tickets.items()):
                        if _ticket_fresh(ticket):
                            snapshot[key] = bytes(ticket)
                        else:
                            del _tickets[key]
                    _prune_ticket_tombstones_locked()
                    deleted = {key for key in _ticket_deleted
                               if key not in snapshot}
                    _ticket_dirty = False
                if not snapshot and not deleted:
                    return
                try:
                    _write_ticket_file(snapshot, deleted)
                except Exception as e:
                    with _ticket_lock:
                        _ticket_dirty = True
                        warn = not _ticket_persist_warned
                        _ticket_persist_warned = True
                    if warn:
                        log("warn", "could not save ticket "
                            "cache %s: %s" % (path, e))
                    _schedule_ticket_retry(path)
                    return
                with _ticket_lock:
                    recovered = _ticket_persist_warned
                    _ticket_persist_warned = False
                    clean = not _ticket_dirty
                if recovered:
                    log("info", "ticket cache %s written"
                        % path)
                if clean:
                    return
        finally:
            _ticket_persist_lock.release()
        # A save that raced the final dirty check is not
        # left unpersisted until the next save.
        with _ticket_lock:
            if not _ticket_dirty:
                return


# ---------------- server resolution ----------------

_resolve_lock = threading.Lock()
_resolve_cache = {}
# Hostnames already warned about: resolution repeats
# on every cache expiry and every failed lookup, but
# the warning is a startup fact about the configured
# server, not a per-connection event.
_resolve_warned = set()


def resolve_server(socktype):
    """Returns list of (family, sockaddr). Warns on local DNS resolution."""
    host = CFG.server_ip or CFG.server
    key = (host, CFG.port, socktype)
    now = time.monotonic()
    with _resolve_lock:
        hit = _resolve_cache.get(key)
        if hit and now - hit[0] < 300:
            return hit[1]
    is_ip = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip = False
    if not is_ip and not CFG.server_ip:
        with _resolve_lock:
            warn = host not in _resolve_warned
            _resolve_warned.add(host)
        if warn:
            log("warn", "server hostname %r resolves via the local resolver "
                "(leak/poison risk); prefer an IP literal or server_ip" % host)
    infos = socket.getaddrinfo(host, CFG.port, socket.AF_UNSPEC, socktype)
    out, seen = [], set()
    for fam, _t, _p, _c, sockaddr in infos:
        if (fam, sockaddr) not in seen:
            seen.add((fam, sockaddr))
            out.append((fam, sockaddr))
    if not out:
        raise OSError("cannot resolve server")
    with _resolve_lock:
        _resolve_cache[key] = (now, out)
    return out


def connect_tcp_server(timeout=10):
    last = None
    for fam, sockaddr in resolve_server(socket.SOCK_STREAM):
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(sockaddr)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return s
        except OSError as e:
            last = e
            s.close()
    raise last or OSError("connect failed")


def connect_udp_server():
    fam, sockaddr = resolve_server(socket.SOCK_DGRAM)[0]
    s = socket.socket(fam, socket.SOCK_DGRAM)
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
        except OSError:
            pass
    s.connect(sockaddr)
    return s


def recvn(sock, n):
    b = b""
    while len(b) < n:
        ch = sock.recv(n - len(b))
        if not ch:
            raise EOFError
        b += ch
    return b


def target_bytes(atyp, addr, port):
    return bytes((atyp,)) + addr + port


# ---------------- TCP single-stream session ----------------

class TCPSession:
    """One v4 single-mode (or ASSOCIATE-carrier) TCP session."""

    def __init__(self, target):
        """target: atyp+addr+port bytes, or b'' for ASSOCIATE carrier."""
        self.target = target
        self.sock = None
        self.buf = bytearray()
        self.send_lock = threading.Lock()
        # Leaf lock around AEAD use of the session keys, so
        # close() cannot zeroize a key mid-seal or mid-open.
        self._crypto_lock = threading.Lock()
        self.send_seq = 0
        self.recv_seq = 0
        self.keys = None
        self.early_accepted = 0
        self.status = None
        from collections import deque
        self.pending = deque()  # records read while waiting for STATUS
        self.pending_bytes = 0
        self.rng = SplitMix()
        self.closed = False
        self.last_activity = time.monotonic()
        self.proof_sent = False
        self.fin_sent = False

    def _touch(self):
        self.last_activity = time.monotonic()

    def _read_exact(self, n, deadline=None):
        while len(self.buf) < n:
            now = time.monotonic()
            idle_left = self.last_activity + CFG.idle_timeout - now
            wait = idle_left
            if deadline is not None:
                wait = min(wait, deadline - now)
            if wait <= 0:
                raise socket.timeout("session idle/deadline exceeded")
            # select() instead of a socket timeout so the sender thread's
            # sendall is not governed by the reader's wait budget.
            r, _w, _x = select.select([self.sock], [], [], wait)
            if not r:
                continue  # re-check activity/deadline; send may have run
            ch = self.sock.recv(65536)
            if not ch:
                raise EOFError
            self.buf += ch
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _seal_record(self, key, iv, seq, typ, data, full=False):
        if len(data) > MAX_TCP_DATA:
            raise ValueError("record data too large")
        pt = bytes((typ,)) + struct.pack(">H", len(data)) + data
        total = 2 + len(pt) + 16
        # Full records are never padded.
        full = full or len(data) >= MAX_TCP_DATA
        pt += b"\x00" * bucket_pad_len(total, MAX_TCP_TOTAL, self.rng, full)
        ad = make_ad(TR_TCP, MODE_SINGLE, 0, 0, seq, b"")
        with self._crypto_lock:
            if self.closed:
                raise OSError("session closed")
            ct = aead_seal(key, make_nonce(iv, seq), pt, ad)
        return struct.pack(">H", len(ct)) + ct

    def handshake(self):
        nonce = os.urandom(16)
        eph_priv = bytearray(os.urandom(32))
        eph_pub = x25519_pub(eph_priv)
        presented = get_ticket(TR_TCP, MODE_SINGLE)
        hello_c, tag = build_hello(CFG.psk, TR_TCP, MODE_SINGLE,
                                   nonce, eph_pub, presented)
        early = derive_early(CFG.psk, hello_c, nonce)
        try:
            self.sock = connect_tcp_server(timeout=10)
            self.sock.settimeout(15)
            early_rec = self._seal_record(early["hello_key"],
                                          early["hello_iv"],
                                          0, REC_DATA, self.target)
            self.sock.sendall(hello_c + tag + early_rec)
            self._touch()
            deadline = time.monotonic() + 15
            rep = self._read_exact(REPLY_FIXED, deadline=deadline)
            eph_s, ticket, self.early_accepted, pad_len = verify_reply(
                CFG.psk, hello_c, b"", rep[:REPLY_BODY], rep[REPLY_BODY:],
                presented != b"\x00" * 24)
            # Shaped padding follows the reply tag; consume it
            # before the record stream starts.
            if pad_len:
                self._read_exact(pad_len, deadline=deadline)
            record_reply_ticket(ticket, TR_TCP, MODE_SINGLE)
            shared = bytearray(x25519_exchange(eph_priv, eph_s))
            try:
                self.keys = derive_fs(CFG.psk, hello_c, eph_s, b"", shared)
            finally:
                _zeroize(shared)
        finally:
            _zeroize(early)
            _zeroize(eph_priv)
        if not self.early_accepted:
            # Early target was not acted on; resend under FS keys (seq 0).
            # This FS record is also the FS proof.
            self.send_record(REC_DATA, self.target)
            self.proof_sent = True
        else:
            # FS proof immediately, even with no app data: an empty DATA
            # record forwards zero bytes and lifts the early-data cap.
            self.send_record(REC_DATA, b"")
            self.proof_sent = True
        self.sock.settimeout(CFG.idle_timeout)
        self._touch()
        return self

    def wait_status(self, timeout=12):
        deadline = time.monotonic() + timeout
        while self.status is None:
            if time.monotonic() >= deadline:
                raise socket.timeout("STATUS deadline exceeded")
            # Wire records only: DATA arriving before STATUS is queued
            # in pending for the relay, and must not be re-read here.
            typ, data = self.read_record(deadline=deadline, wire_only=True)
            if typ == REC_STATUS:
                code = data[0] if data else 1
                self.status = code if 0 <= code <= 6 else 1
            else:
                if (len(self.pending) >= APP_QUEUE_MAX_CHUNKS
                        or self.pending_bytes + len(data)
                        > APP_QUEUE_MAX_BYTES):
                    raise ValueError("pre-STATUS buffering cap exceeded")
                self.pending.append((typ, data))
                self.pending_bytes += len(data)
        return self.status

    def send_record(self, typ, data, full=False):
        with self.send_lock:
            if self.closed:
                raise OSError("session closed")
            if self.fin_sent and typ == REC_DATA and data:
                raise OSError("DATA after FIN")
            if self.send_seq >= SEQ_CEILING:
                self.close()
                raise OSError("sequence space exhausted")
            wire = self._seal_record(self.keys["c2s_key"], self.keys["c2s_iv"],
                                     self.send_seq, typ, data, full)
            self.send_seq += 1
            if typ == REC_FIN:
                self.fin_sent = True
            self.sock.sendall(wire)
            if data or typ in (REC_FIN, REC_RST, REC_UDPDG):
                self._touch()

    def send_data(self, data):
        """Coalesced burst: split into max records, one sendall."""
        wires = []
        with self.send_lock:
            if self.closed:
                raise OSError("session closed")
            if self.fin_sent:
                raise OSError("DATA after FIN")
            off = 0
            while off < len(data):
                if self.send_seq >= SEQ_CEILING:
                    self.close()
                    raise OSError("sequence space exhausted")
                chunk = data[off:off + MAX_TCP_DATA]
                wires.append(self._seal_record(
                    self.keys["c2s_key"], self.keys["c2s_iv"], self.send_seq,
                    REC_DATA, chunk, full=(len(chunk) == MAX_TCP_DATA)))
                self.send_seq += 1
                off += len(chunk)
            self.sock.sendall(b"".join(wires))
            if data:
                self._touch()

    def read_record(self, deadline=None, wire_only=False):
        if self.pending and not wire_only:
            typ, data = self.pending.popleft()
            self.pending_bytes -= len(data)
            return typ, data
        while True:
            if self.recv_seq >= SEQ_CEILING:
                self.close()
                raise OSError("sequence space exhausted")
            ln = struct.unpack(">H", self._read_exact(2, deadline))[0]
            # ln = AEAD body: pt (3+dlen+pad) + 16B tag.
            if ln < 3 + 16 or ln > MAX_TCP_PT + 16:
                raise ValueError("bad record length")
            ct = self._read_exact(ln, deadline)
            ad = make_ad(TR_TCP, MODE_SINGLE, 1, 0, self.recv_seq, b"")
            with self._crypto_lock:
                if self.closed:
                    raise OSError("session closed")
                pt = aead_open(self.keys["s2c_key"],
                               make_nonce(self.keys["s2c_iv"],
                                          self.recv_seq),
                               ct, ad)
            self.recv_seq += 1
            if len(pt) < 3 or len(pt) > MAX_TCP_PT:
                raise ValueError("bad record body")
            typ = pt[0]
            dlen = struct.unpack(">H", pt[1:3])[0]
            if dlen > MAX_TCP_DATA or dlen > len(pt) - 3:
                raise ValueError("bad dlen")
            pad = pt[3 + dlen:]
            if len(pad) > MAX_PAD or any(pad):
                raise ValueError("bad record padding")
            data = pt[3:3 + dlen]
            if typ not in (REC_DATA, REC_FIN, REC_RST, REC_STATUS,
                           REC_UDPDG):
                raise ValueError("unknown record type")
            if typ == REC_FIN and dlen:
                raise ValueError("FIN with payload")
            if typ == REC_RST and dlen > 1:
                raise ValueError("RST payload too large")
            if typ == REC_STATUS and dlen != 1:
                raise ValueError("bad STATUS length")
            if typ == REC_DATA and not data:
                # Empty DATA is not activity and is never delivered; the
                # idle deadline in _read_exact keeps running across it.
                continue
            self._touch()
            return typ, data

    def close(self):
        # Shut the socket down first so blocked senders and
        # readers wake, then zeroize under the crypto lock:
        # a seal or open already in flight finishes with the
        # real key, and any later one refuses above instead
        # of running under a zeroed key. Idempotent.
        self.closed = True
        if self.sock is not None:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
        if self.keys is not None:
            with self._crypto_lock:
                _zeroize(self.keys)


def relay_tcp(app, sess):
    """Bidirectional relay with half-close propagation."""
    # Idle is governed by session activity in either direction (see
    # TCPSession.last_activity), not by the app socket alone: an
    # upload-only or download-only transfer must not be cut.
    app.settimeout(None)
    done = {"up": threading.Event(), "down": threading.Event()}

    def watchdog():
        while not (done["up"].is_set() and done["down"].is_set()):
            if time.monotonic() - sess.last_activity > CFG.idle_timeout:
                sess.close()
                try:
                    app.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return
            time.sleep(1.0)
    threading.Thread(target=watchdog, daemon=True).start()

    def pump_up():
        try:
            while True:
                data = app.recv(65536)
                if not data:
                    sess.send_record(REC_FIN, b"")
                    break
                sess.send_data(data)
        except (OSError, EOFError, ValueError):
            try:
                sess.send_record(REC_RST, b"")
            except (OSError, ValueError):
                pass
            sess.close()
        finally:
            done["up"].set()

    def pump_down():
        try:
            while True:
                typ, data = sess.read_record()
                if typ == REC_DATA:
                    if data:  # empty DATA ignored, never spins
                        app.sendall(data)
                elif typ == REC_FIN:
                    try:
                        app.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    break
                elif typ == REC_RST:
                    sess.close()
                    try:
                        app.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    break
                elif typ == REC_STATUS:
                    if sess.status is None:
                        code = data[0] if data else 1
                        sess.status = code if 0 <= code <= 6 else 1
                    if sess.status != 0:
                        sess.close()
                        try:
                            app.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        break
                # UDPDG on a CONNECT session: ignore
        except (OSError, EOFError, ValueError):
            try:
                app.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        finally:
            done["down"].set()

    threading.Thread(target=pump_up, daemon=True).start()
    threading.Thread(target=pump_down, daemon=True).start()
    done["up"].wait()
    done["down"].wait()
    sess.close()


# ---------------- UDP session (stream + datagram modes) ----------------

class _Pkt:
    __slots__ = ("seq", "typ", "data", "wire", "early", "sent_at",
                 "first_sent", "retries", "deadline", "send_ts")

    def __init__(self, seq, typ, data):
        self.seq, self.typ, self.data = seq, typ, data
        self.wire = None
        self.early = False
        self.sent_at = 0.0
        self.first_sent = 0.0
        self.retries = 0
        self.deadline = 0.0
        self.send_ts = None


class UDPSession:
    """Reliable ordered stream (MODE_UDP_STREAM) or datagram relay
    (MODE_UDP_DGRAM). No gap-skip: holes are retransmitted or the
    session dies with RST, never spliced."""

    def __init__(self, mode, target, on_data=None, on_eof=None,
                 on_dgram=None, on_rst=None):
        if mode != MODE_UDP_STREAM and target:
            # Only the stream mode dials the hello target;
            # a datagram session has no session target, so
            # a target here would be carried unused in the
            # hello. Refuse it instead of sealing it.
            raise ValueError(
                "hello target only in UDP stream mode")
        self.mode = mode
        self.target = target
        self.on_data = on_data or (lambda b: None)
        self.on_eof = on_eof or (lambda: None)
        self.on_dgram = on_dgram or (lambda b: None)
        self.on_rst = on_rst or (lambda: None)
        self.sock = None
        self.peer = None
        self.sid = os.urandom(16)
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        # Leaf lock around AEAD use of the session keys, so
        # zeroizing them cannot interleave with a seal or
        # open. Lock order: cond/lock or _hello_lock first,
        # then this lock, never reverse.
        self._crypto_lock = threading.Lock()
        self._closed = False  # close() cleanup has run
        self._keys_zeroized = False
        # Set under the crypto lock when the early keys are
        # zeroized (retirement or close), and checked inside
        # the same lock by every early/hello seal and open:
        # a seal that loses the race refuses instead of
        # running under an all-zero key.
        self._early_zeroized = False
        self.dead = threading.Event()
        self.reply_event = threading.Event()
        self.status_event = threading.Event()
        self.status = None
        self.keys = None
        self.early_accepted = 0
        self.rng = SplitMix()
        # sender state
        self.out_buf = bytearray()
        self.fin_pending = False
        self.fin_sent = False
        self.next_seq = 1
        self.unacked = {}
        self.unacked_bytes = 0
        # The shared control counter starts at 1; counter
        # 0 is never sent and never accepted.
        self.ack_counter = 1
        self.presented_ticket = False
        self.cookie_presented = False
        self.early_sent_bytes = 0
        self.early_sent_dgrams = 0
        # receiver state
        self.expect = 1
        self.pending = {}
        self.pending_bytes = 0
        self.recv_fin = False
        self.echo_ts = 0
        self.ack_due_at = None
        self.ack_count = 0
        self.seen_dgram = set()  # UDPDG counters inside the dedup window
        self.max_dgram_counter = 0
        self.last_ctrl_seq = {}  # type -> highest control counter seen
        self.fin_hole_since = None
        self.last_dup_ack_at = 0.0
        self.last_challenge_at = 0.0
        self.status_requested_at = 0.0
        self.cookie_sent_at = 0.0
        self.pre_reply = []  # raw datagrams buffered until FS keys exist
        self.pre_reply_bytes = 0
        self.app_queued = None  # callable -> bytes queued toward the app
        self.last_activity = time.monotonic()
        self.ack_deferred_since = None
        self.assoc_tokens = 65536.0
        self.assoc_token_at = time.monotonic()
        # congestion / RTT
        self.cwnd = 16384.0
        self.ssthresh = float(UNACKED_MAX_BYTES)
        self.peer_rwnd = 1024 * 1024
        self.srtt = None
        self.rttvar = None
        self.rto = 1.0
        self.last_ack_at = time.monotonic()
        self.last_probe_at = 0.0
        self.last_persist_at = 0.0
        self.last_loss_at = 0.0
        self.dup_acks = 0
        self.fast_retx_for = 0
        self.last_ack_next = 1
        self.tokens = 65536.0
        self.last_token_at = time.monotonic()
        self.last_send_at = time.monotonic()
        self.last_recv_at = time.monotonic()
        self.early_recv_bytes = 0
        self.early_recv_dgrams = 0
        self.early_retired = False
        self.reply_at = None
        self.cookie = None  # (expiry, cookie bytes)
        self.cookie_deadline = 0.0  # fallback time for the current cookie
        self.cookie_since = 0.0  # when the current cookie was accepted
        self.cookie_tries = 0  # cookie-hello writes since acceptance
        self.cookie_accepted = 0  # total RETRY cookies accepted
        self.last_hello_at = 0.0
        self.hello_started = None
        self.hello_total = None  # drawn hello datagram length
        # Cached sealed hello datagrams, resent byte-identically:
        # rebuilding would seal fresh shaped padding under the
        # same early hello key and seq, reusing the AEAD nonce
        # with different plaintext. _hello_dg1 excludes the
        # appended expiry|cookie, which travels outside the AEAD.
        # _hello_lock makes building and caching each form
        # single-flight and keeps cookie transitions atomic with
        # the datagram they select: the start, send and receive
        # threads all reach _send_hello concurrently, and the
        # cookie must not flip mid-seal or between building a
        # datagram and putting it on the wire. It is re-entrant
        # because _send_hello holds it across the send while
        # _hello_datagram takes it to build. Lock order is
        # self.lock/cond first, then _hello_lock, never reverse.
        self._hello_lock = threading.RLock()
        self._hello_dg0 = None
        self._hello_dg1 = None

    # -- handshake --
    def _hello_datagram(self):
        # First hello seals under the hello key at seq 0. The cookie-retry
        # hello has a different (shorter) plaintext, so it seals at seq 1:
        # two different plaintexts never share a key+seq pair. Both forms
        # share the total drawn per connection from the accepted UDP
        # hello range; the plaintext padding absorbs the appended
        # expiry|cookie. The whole build runs under _hello_lock with
        # the cookie snapshotted once, so concurrent callers seal at
        # most once per form and a cookie transition cannot store a
        # datagram under the wrong form.
        with self._hello_lock:
            if self._closed or self.dead.is_set() \
                    or self._early_zeroized \
                    or self._keys_zeroized:
                # Closed, or the early keys retired: neither
                # a fresh seal nor a cached datagram may go
                # out again.
                raise ValueError("session closed")
            cookie = self.cookie
            if cookie and self._hello_dg1 is not None:
                return (self._hello_dg1
                        + struct.pack(">I", cookie[0]) + cookie[1])
            if not cookie and self._hello_dg0 is not None:
                return self._hello_dg0
            seq = 1 if cookie else 0
            header = (self.hello_c + self.hello_tag + self.sid
                      + bytes((DG_HELLO,)) + struct.pack(">Q", seq))
            drew_total = self.hello_total is None
            try:
                if drew_total:
                    # Draw from the part of the accepted range that
                    # fits the hello, its tag, the sid and header,
                    # the AEAD tag, a longest-form target and the
                    # appended expiry|cookie. Reserving the
                    # longest target form regardless of the
                    # actual target keeps the total length
                    # distribution independent of the target
                    # length; the plaintext padding absorbs the
                    # difference. The widest hello padding draw
                    # keeps that part non-empty even for a
                    # longest-form target.
                    if len(self.target) > MAX_HELLO_TARGET:
                        raise ValueError("target exceeds the longest "
                                         "hello target form")
                    need = (len(header) + 16 + 36 + 2
                            + MAX_HELLO_TARGET)
                    lo = max(UDP_HELLO_MIN, need)
                    if lo > UDP_HELLO_MAX:
                        raise ValueError("hello does not fit the "
                                         "accepted datagram range")
                    self.hello_total = _draw(lo, UDP_HELLO_MAX)
                cookie_len = 36 if cookie else 0
                pt_len = self.hello_total - len(header) - 16 - cookie_len
                pad_len = pt_len - 2 - len(self.target)
                if pad_len < 0:
                    raise ValueError("hello total too small for target")
                pt = (struct.pack(">H", len(self.target)) + self.target
                      + shaped_pad(pad_len,
                                   _draw(PAD_ONES_MIN, PAD_ONES_MAX)))
                ad = make_ad(TR_UDP, self.mode, 0, DG_HELLO, seq,
                             self.sid)
                with self._crypto_lock:
                    if self._keys_zeroized or self._early_zeroized:
                        # Closed, or the early keys retired
                        # after a reply while this cookie hello
                        # was still unbuilt: never seal the
                        # target under a zeroed hello key.
                        raise ValueError("early keys retired")
                    ct = aead_seal(self.early["hello_key"],
                                   make_nonce(self.early["hello_iv"],
                                              seq),
                                   pt, ad)
                dg = header + ct
                if len(dg) + cookie_len != self.hello_total:
                    raise ValueError("hello datagram length mismatch")
            except BaseException:
                # Nothing was cached or sent, so no nonce was used
                # on the wire. Drop a total drawn by this attempt
                # so a retry redraws instead of repeating a total
                # that cannot be built; a total an earlier form
                # already used stays, since that form's cached
                # datagram is tied to it.
                if drew_total:
                    self.hello_total = None
                raise
            if cookie:
                self._hello_dg1 = dg
                dg += struct.pack(">I", cookie[0]) + cookie[1]
            else:
                self._hello_dg0 = dg
            return dg

    def start(self):
        fam, sockaddr = resolve_server(socket.SOCK_DGRAM)[0]
        self.sock = socket.socket(fam, socket.SOCK_DGRAM)
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
            except OSError:
                pass
        self.peer = sockaddr
        self.nonce = os.urandom(16)
        self.eph_priv = bytearray(os.urandom(32))
        eph_pub = x25519_pub(self.eph_priv)
        ticket = get_ticket(TR_UDP, self.mode)
        self.presented_ticket = ticket != b"\x00" * 24
        self.hello_c, self.hello_tag = build_hello(
            CFG.psk, TR_UDP, self.mode, self.nonce, eph_pub,
            ticket)
        self.early = derive_early(CFG.psk, self.hello_c, self.nonce)
        self.hello_started = time.monotonic()
        self.sock.settimeout(0.25)
        self.recv_thread = threading.Thread(target=self._recv_loop,
                                            daemon=True)
        self.recv_thread.start()
        threading.Thread(target=self._send_loop, daemon=True).start()
        self._send_hello()
        return self

    def _send_hello(self):
        # Build and send under _hello_lock so the wire order
        # matches cookie transitions: a seq-0 hello built before
        # a RETRY cannot land after the cookie hello, and the
        # fallback seq-0 hello cannot be overtaken by a stale
        # cookie hello. The socket timeout bounds the send.
        with self._hello_lock:
            if self._closed or self.dead.is_set() \
                    or self.reply_event.is_set() \
                    or self._early_zeroized:
                # The handshake already resolved (reply), the
                # session died, or the early keys retired: a
                # hello built now could only seal under
                # retired early keys, and a cached one has
                # nowhere useful to go.
                return
            cookie = self.cookie
            try:
                self.sock.sendto(self._hello_datagram(), self.peer)
            except OSError:
                pass
            except ValueError as e:
                if self.dead.is_set() or self.reply_event.is_set():
                    return
                # A target over the longest hello form can
                # never build; fail honestly instead of
                # retrying the same build until timeout.
                log("warn", "hello build failed: %s" % e)
                self.status = 1  # general failure
                self.dead.set()
                self.status_event.set()
                return
            except Exception as e:
                # A failed build cached and sent nothing; leave
                # last_hello_at stale so the retransmit loop
                # retries instead of this thread dying.
                log("warn", "hello build failed, will retry: %s" % e)
                return
            self.last_hello_at = time.monotonic()
            self.last_send_at = self.last_hello_at
            if cookie:
                self.cookie_presented = True
                self.cookie_tries += 1
                if not self.cookie_sent_at:
                    self.cookie_sent_at = self.last_hello_at

    def wait_status(self, timeout=12):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.status_event.wait(0.1):
                return self.status
            if self.dead.is_set():
                return self.status
        return None

    def _set_dead_locked(self):
        """Mark the session dead and wake cond waiters (the
        send loop, a queue_data call blocked on the cap) at
        once instead of leaving them to their wait timeout.
        Caller must hold self.lock. Cleanup (socket, key
        zeroizing) stays with close(), which runs even when
        the session is already dead."""
        self.dead.set()
        self.cond.notify_all()

    def _zeroize_early(self):
        """Zeroize the early keys and bar every later early
        or hello seal/open, atomically with the seals and
        opens that check the flag under the crypto lock.
        The cached sealed hellos are dropped under the hello
        lock, so a retransmit racing retirement either
        completes before it or sends nothing."""
        with self._hello_lock:
            self._hello_dg0 = None
            self._hello_dg1 = None
            with self._crypto_lock:
                self._early_zeroized = True
                if getattr(self, "early", None) is not None:
                    _zeroize(self.early)

    # -- sealing --
    def _ack_fields(self):
        sack = 0
        for i in range(64):
            if self.expect + 1 + i in self.pending:
                sack |= 1 << i
        queued = 0
        if self.app_queued is not None:
            try:
                queued = self.app_queued()
            except Exception:
                queued = 0
        rwnd = max(0, PENDING_MAX_BYTES - self.pending_bytes - queued)
        return self.expect, sack, rwnd

    def _next_ctrl_seq_locked(self, typ):
        """Monotonic control counter shared by
        ACK/STATUS/RST/PATHRESP/UDPDG.
        Caller must hold self.lock. At the ceiling the session is
        marked dead and None returned; _seal/_send_raw refuse it, so
        no datagram is sent with a wrapped counter."""
        if self.ack_counter >= CTRL_SEQ_CEILING:
            self._set_dead_locked()
            return None
        seq = (typ << 56) | self.ack_counter
        self.ack_counter += 1
        return seq

    def _seal(self, typ, seq, data, early=False, pad_to=None):
        if seq is None or len(data) > MAX_UDP_DATA:
            return None
        if typ in (DG_DATA, DG_FIN) and len(data) > \
                DATA_PREFIX + MAX_UDP_STREAM:
            return None
        pt = struct.pack(">H", len(data)) + data
        if pad_to:
            # Padding never exceeds the accepted cap or
            # the datagram cap, whatever pad_to asks for.
            pad = min(MAX_PAD,
                      UDP_MAX_TOTAL - UDP_HDR - 16 - len(pt),
                      pad_to - UDP_HDR - 16 - len(pt))
            pt += b"\x00" * max(0, pad)
        else:
            total = UDP_HDR + len(pt) + 16
            # Full-size datagrams are never padded.
            full = len(data) >= MAX_UDP_STREAM + DATA_PREFIX
            pt += b"\x00" * bucket_pad_len(total, UDP_MAX_TOTAL, self.rng,
                                           full)
        ad = make_ad(TR_UDP, self.mode, 0, typ, seq, self.sid)
        with self._crypto_lock:
            if self._keys_zeroized or (early
                                       and self._early_zeroized):
                # close() has run, or the early keys retired:
                # never seal under a zeroed key. _send_raw
                # drops a None datagram, and an unacked early
                # packet is re-sealed under FS keys instead.
                return None
            if early:
                key = self.early["early_c2s_key"]
                iv = self.early["early_c2s_iv"]
            else:
                if self.keys is None:
                    raise ValueError("FS keys not established yet")
                key, iv = self.keys["c2s_key"], self.keys["c2s_iv"]
            ct = aead_seal(key, make_nonce(iv, seq), pt, ad)
        return (self.sid + bytes((typ,)) + struct.pack(">Q", seq) + ct)

    def _send_raw(self, dg, addr=None):
        if dg is None:
            return False
        try:
            self.sock.sendto(dg, addr or self.peer)
            self.last_send_at = time.monotonic()
            return True
        except OSError:
            return False

    def _send_ack_locked(self, force=False):
        # ACKs are FS-only: early acceptance is DATA-only, and an early
        # ACK proves nothing. Before the reply there is nothing to send.
        # force sends without the pacing gate, for the
        # handshake proof after the reply; the charge
        # still applies.
        if not self.keys:
            self.ack_due_at = None
            self.ack_count = 0
            self.ack_deferred_since = None
            return False
        # An ACK is egress like any other datagram: it
        # gates on the pacing bucket at its worst-case
        # sealed length and charges the actual length, so
        # a stream of duplicate or clocking ACKs cannot
        # spend past the pacing ceiling uncounted. Below
        # the gate the ACK is deferred and coalesced to
        # the refill time, bounded so credit return still
        # progresses when the bucket stays empty: past
        # the bound one ACK sends and charges into debt,
        # which the refill then repays before new data.
        now = time.monotonic()
        self._refill_tokens(now)
        if not force and self.tokens < ACK_WIRE_MAX:
            if self.ack_deferred_since is None:
                self.ack_deferred_since = now
            if now - self.ack_deferred_since < 0.1:
                self.ack_due_at = min(
                    now + self._token_wait(ACK_WIRE_MAX, now),
                    self.ack_deferred_since + 0.1)
                self.cond.notify_all()
                return False
        if self.mode != MODE_UDP_STREAM:
            # keepalive / FS proof for datagram sessions
            data = struct.pack(">QQII", 1, 0, PENDING_MAX_BYTES, 0)
        else:
            ack_next, sack, rwnd = self._ack_fields()
            data = struct.pack(
                ">QQII", ack_next, sack, rwnd, self.echo_ts)
        seq = self._next_ctrl_seq_locked(DG_ACK)
        dg = self._seal(DG_ACK, seq, data)
        if dg is not None:
            self.tokens -= len(dg)
            # Bound the debt one ACK stream can leave:
            # past the floor the deferral above, not a
            # deeper hole, bounds the sustained rate.
            floor = -min(65536.0, max(
                float(MAX_UDP_STREAM + DATA_PREFIX),
                self._pacing_rate() * 0.05))
            if self.tokens < floor:
                self.tokens = floor
        sent = self._send_raw(dg)
        self.ack_due_at = None
        self.ack_count = 0
        self.ack_deferred_since = None
        return sent

    def _send_status_request_locked(self):
        """Ask the server to dial (early not accepted) / resend STATUS."""
        if not self.keys:
            return
        seq = self._next_ctrl_seq_locked(DG_STATUS)
        self._send_raw(self._seal(DG_STATUS, seq, b"\x00"))
        self.status_requested_at = time.monotonic()

    def _request_ack_locked(self, immediate):
        if immediate:
            self._send_ack_locked()
        else:
            self.ack_count += 1
            if self.ack_count >= 2:
                self._send_ack_locked()
            elif self.ack_due_at is None:
                self.ack_due_at = time.monotonic() + 0.025
                # Wake the send loop so its wait ends at the
                # ACK deadline, not at its safety cap.
                self.cond.notify_all()

    # -- public sender API --
    def queue_data(self, data):
        # Append in cap-sized slices: waiting only until
        # the total is below the cap and then appending a
        # whole chunk overshot the cap by up to the chunk.
        with self.cond:
            view = memoryview(data)
            while view:
                while (len(self.out_buf) + self.unacked_bytes
                       >= UNACKED_MAX_BYTES
                       and not self.dead.is_set()):
                    self.cond.wait(0.5)
                if self.dead.is_set():
                    raise OSError("session dead")
                if self.fin_sent:
                    # Data packetized now would land after
                    # the FIN on the wire. Data queued while
                    # FIN is only pending still goes first:
                    # packetizing drains out_buf before FIN.
                    raise OSError("DATA after FIN")
                room = (UNACKED_MAX_BYTES - len(self.out_buf)
                        - self.unacked_bytes)
                take = min(room, len(view))
                self.out_buf += view[:take]
                view = view[take:]
                self.last_activity = time.monotonic()
                self.cond.notify_all()

    def queue_fin(self):
        with self.cond:
            self.fin_pending = True
            self.last_activity = time.monotonic()
            self.cond.notify_all()

    def send_dgram(self, payload):
        """payload = atyp+addr+port||datagram. Oversize/over-rate dropped
        (datagram semantics); pacing is the configured UDP ceiling."""
        if len(payload) > MAX_UDP_DATA or self.dead.is_set() or not self.keys:
            return False
        with self.lock:
            now = time.monotonic()
            rate = CFG.udp_mbps * 1e6 / 8.0
            burst = min(65536.0, max(4096.0, rate * 0.01))
            self.assoc_tokens = min(
                burst, self.assoc_tokens
                + (now - self.assoc_token_at) * rate)
            self.assoc_token_at = now
            cost = UDP_HDR + 2 + len(payload) + 16
            if self.assoc_tokens < cost:
                return False
            # UDPDG draws from the shared control counter,
            # like every other control type: the
            # receiver's dedup window is measured in
            # those counter units.
            seq = self._next_ctrl_seq_locked(DG_UDPDG)
            if seq is None:
                return False
            self.assoc_tokens -= cost
            dg = self._seal(DG_UDPDG, seq, payload)
            self.last_activity = now
        return self._send_raw(dg)

    def close(self, send_rst=False):
        # Cleanup runs exactly once, even when the session
        # is already dead: the send loop marks a completed
        # FIN exchange, an idle timeout and a retry-budget
        # exhaustion dead and stops, and the socket close
        # and key zeroizing still have to happen here. An
        # RST is only sent for a session that was not
        # already dead.
        with self.cond:
            if self._closed:
                return
            self._closed = True
            was_dead = self.dead.is_set()
            self._set_dead_locked()
            self.pre_reply = []
            self.pre_reply_bytes = 0
        # Drop the cached sealed hellos under the hello
        # lock: a retransmit racing close either completes
        # before this or sends nothing.
        with self._hello_lock:
            self._hello_dg0 = None
            self._hello_dg1 = None
        self.status_event.set()
        if send_rst and not was_dead and self.keys \
                and self.sock is not None:
            try:
                with self.lock:
                    seq = self._next_ctrl_seq_locked(DG_RST)
                    dg = self._seal(DG_RST, seq, b"\x01")
                self._send_raw(dg)
            except Exception:
                pass
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        # Zeroize under the crypto lock: a seal or open in
        # flight finishes with the real key first, and the
        # flag makes every later seal refuse instead of
        # running under a zeroed key.
        with self._crypto_lock:
            self._keys_zeroized = True
            self._early_zeroized = True
            if self.keys is not None:
                _zeroize(self.keys)
            if getattr(self, "early", None) is not None:
                _zeroize(self.early)
            if getattr(self, "eph_priv", None):
                _zeroize(self.eph_priv)

    # -- sender loop --
    def _pacing_rate(self):
        ceiling = (CFG.udp_mbps if CFG is not None else 400) \
            * 1e6 / 8.0
        if self.srtt:
            return min(ceiling, self.cwnd / self.srtt)
        return ceiling

    def _refill_tokens(self, now):
        rate = self._pacing_rate()
        burst = min(65536.0, max(4096.0, rate * 0.01))
        self.tokens = min(burst, self.tokens
                          + (now - self.last_token_at) * rate)
        self.last_token_at = now

    def _take_tokens(self, cost, now, reserve=0):
        """Spend cost from the pacing bucket, leaving
        reserve tokens behind for a waiting lane whose
        gate the refill is accumulating toward: a smaller
        packet must not skim the increments a larger
        waiting packet needs to reach its cost."""
        self._refill_tokens(now)
        if self.tokens >= cost + reserve:
            self.tokens -= cost
            return True
        return False

    def _token_wait(self, cost, now):
        """Seconds until the pacing bucket holds cost tokens,
        after a failed _take_tokens at now. Lets the send
        loop sleep until pacing actually allows the next
        packet instead of polling for it."""
        rate = self._pacing_rate()
        if rate <= 0 or self.tokens >= cost:
            return 0.0
        return (cost - self.tokens) / rate

    def _packetize_locked(self, now, budget=64, reserve=0):
        # Bounded per call: sealing and sending a whole token
        # burst under cond stalls ACK processing and app
        # queueing behind it. Return value tells the caller
        # how to wait: 0.0 when the budget ran out with work
        # remaining (release cond and retry at once), a
        # positive pacing wait when the token bucket is the
        # blocker, or None when progress is event-driven
        # (ACK, reply, queueing, close all notify).
        sent = 0
        while not self.dead.is_set():
            if sent >= budget:
                if self.out_buf or (self.fin_pending
                                    and not self.fin_sent):
                    return 0.0
                return None
            if self.out_buf:
                typ = DG_DATA
            elif self.fin_pending and not self.fin_sent:
                typ = DG_FIN
            else:
                return
            if len(self.unacked) >= UNACKED_MAX_PKTS:
                return
            inflight = self.unacked_bytes
            window = min(self.cwnd, float(self.peer_rwnd),
                         float(UNACKED_MAX_BYTES))
            room = int(window - inflight)
            # rwnd=0 is respected for DATA, except a
            # one-byte persist probe at most once per RTO
            # when nothing is in flight, so a lost window
            # reopening cannot stall the stream forever
            # and the probe itself does not spend the
            # closed window on a full chunk. With data in
            # flight the probe is a retransmission of the
            # oldest unacknowledged datagram instead. FIN
            # may still go out so a half-close is not
            # stuck behind a closed window.
            persist_probe = (typ == DG_DATA and self.peer_rwnd == 0
                             and not self.unacked
                             and now - self.last_persist_at
                             >= self.rto)
            if typ == DG_DATA and room <= 0 and not persist_probe:
                return
            if inflight > 0 and room < 256 and typ == DG_DATA:
                return
            early = self.keys is None
            if early:
                # Early acceptance is DATA-only; FIN waits for FS keys.
                if typ != DG_DATA:
                    return
                # Without a presented ticket the server
                # cannot deliver early DATA (a cookie
                # permits dialing, not DATA delivery), so
                # sending it would expose the first bytes
                # under early keys for no benefit; buffer
                # until FS keys arrive instead. The same
                # buffering applies past the early window.
                if (not self.presented_ticket
                        or self.hello_started is None
                        or self.early_sent_bytes >= EARLY_MAX_BYTES
                        or self.early_sent_dgrams >= EARLY_MAX_DGRAMS
                        or now - self.hello_started > EARLY_MAX_SEC):
                    return  # buffered until FS keys arrive
            chunk_len = 0
            if typ == DG_DATA:
                if persist_probe:
                    chunk_len = 1
                else:
                    chunk_len = min(
                        len(self.out_buf), MAX_UDP_STREAM,
                        room if room > 0 else MAX_UDP_STREAM)
                if early:
                    chunk_len = min(chunk_len,
                                    EARLY_MAX_BYTES - self.early_sent_bytes)
                if chunk_len <= 0:
                    return
            if self.next_seq >= SEQ_CEILING:
                self._set_dead_locked()
                return
            cost = UDP_HDR + 2 + DATA_PREFIX + chunk_len + 16
            if not self._take_tokens(cost, now, reserve):
                return self._token_wait(cost + reserve, now)
            data = bytes(self.out_buf[:chunk_len])
            del self.out_buf[:chunk_len]
            pkt = _Pkt(self.next_seq, typ, data)
            self.next_seq += 1
            if typ == DG_FIN:
                self.fin_sent = True
            self.unacked[pkt.seq] = pkt
            self.unacked_bytes += len(data) + DATA_PREFIX
            self._transmit_locked(pkt, now, early)
            sent += 1
            if persist_probe:
                self.last_persist_at = now
            self.cond.notify_all()

    def _transmit_locked(self, pkt, now, early=None):
        """First transmission of a packet: seal once and cache the wire
        bytes. Every retransmission resends pkt.wire byte-identically;
        re-sealing the same seq with a fresh prefix/padding under the
        same key would reuse the AEAD nonce with different plaintext."""
        if early is None:
            early = self.keys is None
        if pkt.wire is not None:
            self._retransmit_locked(pkt, now)
            return
        ack_next, sack, rwnd = self._ack_fields()
        send_ts = int(now * 1000) & 0xFFFFFFFF
        data = (struct.pack(">IQQI", send_ts, ack_next, sack, rwnd)
                + pkt.data)
        pkt.wire = self._seal(pkt.typ, pkt.seq, data, early=early)
        pkt.early = early
        pkt.send_ts = send_ts
        pkt.sent_at = now
        if not pkt.first_sent:
            pkt.first_sent = now
            if early:
                self.early_sent_bytes += len(pkt.data)
                self.early_sent_dgrams += 1
        pkt.deadline = now + self.rto * (2 ** min(pkt.retries, 4))
        self._send_raw(pkt.wire)

    def _retransmit_locked(self, pkt, now):
        if pkt.wire is None:
            return
        # Karn eligibility is read from the packet's own
        # retry count when it is acknowledged, so no
        # separate timestamp set is kept or cleared.
        pkt.sent_at = now
        pkt.deadline = now + self.rto * (2 ** min(pkt.retries, 4))
        self._send_raw(pkt.wire)

    def _loss_event_locked(self, now):
        if now - self.last_loss_at < (self.srtt or 0.25):
            return
        self.last_loss_at = now
        self.ssthresh = max(self.cwnd / 2.0, 16384.0)
        self.cwnd = self.ssthresh

    def _send_wait_locked(self, now, hint=None):
        """How long the send loop may sleep on cond. Only
        timers that are actually live contribute a deadline:
        a stale one (the hello retransmit time after the
        reply, the idle deadline before STATUS, a keepalive
        whose send keeps failing) must not clamp the wait
        to a millisecond and spin the loop. A deadline
        already past at this point means its action ran
        this iteration and could not progress, so it backs
        off to the next future deadline or the half-second
        safety cap instead of polling. Event-driven
        progress (queueing, ACK and rwnd updates, reply,
        FIN, close) notifies cond and wakes the wait early.
        hint is a pacing wait from packetizing or a
        token-blocked retransmission."""
        deadlines = []
        if hint:
            deadlines.append(now + hint)
        if self.ack_due_at:
            deadlines.append(self.ack_due_at)
        if not self.reply_event.is_set():
            deadlines.append(self.last_hello_at + 0.15)
            if self.hello_started is not None:
                deadlines.append(self.hello_started + 8)
            if self.cookie and self.cookie_deadline:
                deadlines.append(self.cookie_deadline)
        if self.keys and not self.status_event.is_set():
            deadlines.append(self.status_requested_at + 0.5)
        if not self.early_retired and self.reply_at is not None:
            deadlines.append(self.reply_at + 2)
        if self.fin_hole_since is not None:
            deadlines.append(self.fin_hole_since + 4 * self.rto)
        if self.mode == MODE_UDP_STREAM:
            for pkt in self.unacked.values():
                if pkt.wire is not None:
                    deadlines.append(pkt.deadline)
            if len(self.unacked) == 1 and self.srtt:
                oldest = self.unacked[min(self.unacked)]
                if oldest.wire is not None \
                        and now - oldest.first_sent <= 30:
                    deadlines.append(max(
                        self.last_ack_at + 2 * self.srtt,
                        self.last_probe_at + self.srtt))
            if self.out_buf and self.peer_rwnd == 0:
                deadlines.append(
                    self.last_persist_at + self.rto)
        if self.keys:
            deadlines.append(self.last_send_at + 25)
        if self.status_event.is_set() and CFG is not None:
            deadlines.append(self.last_activity + CFG.idle_timeout)
        future = [d - now for d in deadlines if d > now]
        return min([0.5] + future)

    def _retransmit_due_locked(self, now):
        """Send due retransmissions, the persist probe
        and the tail-loss probe before any new data is
        packetized, so new data cannot spend the pacing
        bucket or the window ahead of loss recovery.
        Returns (wait_hint, reserve, exhausted): reserve
        is the cost of the first due packet the bucket
        could not afford, which packetizing must leave
        behind while the refill accumulates toward it,
        and exhausted reports the retry budget ending
        the session. A token-blocked due packet also
        holds back later due packets in the same pass,
        so a smaller later packet cannot skim the
        refill the earlier one is waiting for."""
        wait_hint = None
        reserve = 0
        sent = set()
        oldest_seq = min(self.unacked) if self.unacked else None
        persist_due = (self.peer_rwnd == 0 and self.out_buf
                       and now - self.last_persist_at
                       >= self.rto)
        for pkt in list(self.unacked.values()):
            if pkt.wire is None:
                if self.keys is None:
                    continue  # FS seal impossible pre-reply
                cost = len(pkt.data) + 64
                if self._take_tokens(cost, now):
                    self._transmit_locked(pkt, now, early=False)
                    if self.peer_rwnd == 0 \
                            and pkt.seq == oldest_seq:
                        self.last_persist_at = now
                    sent.add(pkt.seq)
                    continue
                reserve = cost
                wait_hint = self._token_wait(cost, now)
                break
            rto_due = now >= pkt.deadline
            persist = persist_due and pkt.seq == oldest_seq
            if not rto_due and not persist:
                continue
            if pkt.early and self.keys is None \
                    and (self.hello_started is None
                         or now - self.hello_started
                         > EARLY_MAX_SEC):
                # Past the early window an early datagram
                # is not sent again; it is re-sealed under
                # FS keys after the reply.
                continue
            if now - pkt.first_sent > 30:
                log("warn", "udp stream retry budget "
                    "exhausted, closing")
                self._send_rst_locked()
                self._set_dead_locked()
                self.on_rst()
                return wait_hint, reserve, True
            if not self._take_tokens(len(pkt.wire), now):
                reserve = len(pkt.wire)
                wait_hint = self._token_wait(
                    len(pkt.wire), now)
                break
            pkt.retries += 1
            if rto_due:
                self._loss_event_locked(now)
            if self.peer_rwnd == 0 and pkt.seq == oldest_seq:
                # The oldest retransmission while the
                # window is closed is the persist probe,
                # whether its own timer or the persist
                # timer sent it.
                self.last_persist_at = now
            self._retransmit_locked(pkt, now)
            sent.add(pkt.seq)
        # Tail-loss probe (byte-identical): only with a
        # single packet in flight, before its RTO timer,
        # and never while the window is closed, where the
        # persist probe covers it. It counts as a
        # retransmission for the retry budget and as a
        # loss event, so probing cannot extend a dead
        # stream, and it charges the pacing bucket like
        # any other retransmission.
        if not reserve and len(self.unacked) == 1 \
                and self.srtt and self.peer_rwnd > 0 \
                and now - self.last_ack_at > 2 * self.srtt \
                and now - self.last_probe_at > self.srtt:
            oldest = self.unacked[min(self.unacked)]
            if (oldest.seq not in sent
                    and oldest.wire is not None
                    and now < oldest.deadline
                    and now - oldest.first_sent <= 30
                    and not (oldest.early
                             and self.keys is None
                             and (self.hello_started is None
                                  or now - self.hello_started
                                  > EARLY_MAX_SEC))):
                if self._take_tokens(len(oldest.wire), now):
                    self.last_probe_at = now
                    oldest.retries += 1
                    self._loss_event_locked(now)
                    self._retransmit_locked(oldest, now)
                else:
                    reserve = len(oldest.wire)
                    wait_hint = self._token_wait(
                        len(oldest.wire), now)
        return wait_hint, reserve, False

    def _send_loop(self):
        while not self.dead.is_set():
            with self.cond:
                now = time.monotonic()
                # hello retransmit every 150ms until reply
                if not self.reply_event.is_set():
                    if now - self.hello_started > 8:
                        self._set_dead_locked()
                        self.status_event.set()
                        break
                    # Cookie state is read and changed under
                    # _hello_lock, atomically with the hello it
                    # selects, so a RETRY landing concurrently
                    # cannot be cleared unseen or overtaken.
                    with self._hello_lock:
                        if (self.cookie and self.cookie_deadline
                                and now >= self.cookie_deadline):
                            # Cookie hello went unanswered by
                            # its deadline: the cookie may be
                            # bogus (RETRY is unauthenticated).
                            # Drop it and restart from a seq-0
                            # hello, allowing a fresh RETRY to
                            # be accepted. The accepted-cookie
                            # total is not reset, so a stream
                            # of bogus cookies cannot starve
                            # the handshake past its bound.
                            self.cookie = None
                            self.cookie_sent_at = 0.0
                            self.cookie_deadline = 0.0
                            self.cookie_since = 0.0
                            self.cookie_tries = 0
                            self._send_hello()
                        elif now - self.last_hello_at >= 0.15:
                            self._send_hello()
                # STATUS lost/reordered: re-request periodically until it
                # arrives (server resends on request).
                if (self.keys and not self.status_event.is_set()
                        and now - self.status_requested_at > 0.5):
                    self._send_status_request_locked()
                # Early keys retire 2s after the reply even if no FS
                # datagram has arrived yet.
                if (not self.early_retired and self.reply_at is not None
                        and now - self.reply_at > 2):
                    self.early_retired = True
                    self._zeroize_early()
                wait_hint = None
                if self.mode == MODE_UDP_STREAM:
                    # FIN with a hole older than 4*RTO: RST, never splice.
                    if (self.fin_hole_since is not None
                            and now - self.fin_hole_since > 4 * self.rto):
                        log("warn", "udp FIN with hole older than 4*RTO, "
                            "closing")
                        self._send_rst_locked()
                        self._set_dead_locked()
                        self.on_rst()
                        break
                    # Retransmissions first, then new data
                    # packetized behind the reserve a
                    # token-blocked retransmission or a
                    # pending ACK is accumulating toward.
                    wait_hint, reserve, exhausted = \
                        self._retransmit_due_locked(now)
                    if exhausted:
                        break
                    if self.ack_due_at:
                        reserve = max(reserve, ACK_WIRE_MAX)
                    hint = self._packetize_locked(
                        now, reserve=reserve)
                    if hint == 0.0:
                        wait_hint = 0.0
                    elif hint is not None:
                        wait_hint = hint if wait_hint is None \
                            else min(wait_hint, hint)
                    if self.ack_due_at and now >= self.ack_due_at:
                        self._send_ack_locked()
                # both FINs exchanged and acked: session complete
                if (self.mode == MODE_UDP_STREAM and self.recv_fin
                        and self.fin_sent and not self.unacked
                        and not self.out_buf):
                    self._set_dead_locked()
                    break
                # keepalive + idle. Activity in either direction (app
                # data queued, authenticated data/datagrams received)
                # resets idle; keepalive ACKs do not.
                if (self.keys and now - self.last_send_at > 25
                        and not self.dead.is_set()):
                    self._send_ack_locked()
                if (self.status_event.is_set()
                        and now - self.last_activity > CFG.idle_timeout):
                    self._set_dead_locked()
                    self.on_rst()
                    break
                # Packetize budget exhausted with work left
                # (hint 0.0): release cond and retry at once
                # so ACK processing and app queueing
                # interleave with the burst instead of
                # waiting behind it. Otherwise sleep until
                # the next live timer is due; queued or
                # unacked data alone is not a reason to poll,
                # since ACK, rwnd, reply, FIN and close all
                # notify. The half-second cap inside
                # _send_wait_locked is a safety net for any
                # missed notify.
                if wait_hint != 0.0:
                    self.cond.wait(
                        self._send_wait_locked(now, wait_hint))

    def _send_rst_locked(self):
        if self.keys:
            try:
                seq = self._next_ctrl_seq_locked(DG_RST)
                self._send_raw(self._seal(DG_RST, seq, b"\x01"))
            except Exception:
                pass

    # -- receiver --
    def _process_ack_locked(self, ack_next, sack, rwnd, echo_ts, now):
        # Clamp to what has actually been sent: ackNext is the peer's
        # next-expected seq, so it can be at most next_seq.
        ack_next = max(1, min(ack_next, self.next_seq))
        # A stale ACK (ackNext behind what we have already seen) must
        # not move rwnd or any other sender state: its fields describe
        # an older receiver state than the one already applied.
        if ack_next < self.last_ack_next:
            return
        sacked = set()
        for i in range(64):
            if sack & (1 << i) and ack_next + 1 + i < self.next_seq:
                sacked.add(ack_next + 1 + i)
        # A duplicate ACK (no cumulative advance, nothing
        # newly acked through SACK) may reopen the window
        # but must not shrink it: its rwnd reading is not
        # tied to newly freed receiver space.
        newly_acked = ack_next > self.last_ack_next or any(
            seq in self.unacked for seq in sacked)
        new_rwnd = min(max(rwnd, 0), UNACKED_MAX_BYTES)
        if newly_acked or new_rwnd > self.peer_rwnd:
            if new_rwnd != self.peer_rwnd:
                self.peer_rwnd = new_rwnd
                # A window reopening with nothing acked is
                # the only event that unblocks packetizing;
                # wake the send loop instead of leaving it
                # to poll.
                self.cond.notify_all()
        acked = 0
        echo_pkt = None
        acked_retransmitted = False
        for seq in list(self.unacked):
            if seq < ack_next or seq in sacked:
                pkt = self.unacked.pop(seq)
                self.unacked_bytes -= len(pkt.data) + DATA_PREFIX
                acked += len(pkt.data) + DATA_PREFIX
                if pkt.retries > 0:
                    acked_retransmitted = True
                elif echo_ts and pkt.send_ts == echo_ts \
                        and (echo_pkt is None
                             or pkt.sent_at > echo_pkt.sent_at):
                    echo_pkt = pkt
        if acked:
            self.last_ack_at = now
            if self.cwnd < self.ssthresh:
                self.cwnd = min(self.cwnd + acked, UNACKED_MAX_BYTES)
            else:
                self.cwnd = min(
                    self.cwnd + float(MAX_UDP_STREAM) * acked / self.cwnd,
                    UNACKED_MAX_BYTES)
            self.cond.notify_all()
        # Duplicate-ACK counting keys on ackNext alone: SACK progress
        # above a hole does not reset it, because the hole is exactly
        # what the duplicate ACKs are reporting.
        cumulative_advance = ack_next > self.last_ack_next
        if cumulative_advance:
            self.dup_acks = 0
            self.fast_retx_for = 0
        elif (ack_next == self.last_ack_next and ack_next in self.unacked
                and (ack_next > 1 or sack)):
            self.dup_acks += 1
            if self.dup_acks >= 3 and self.fast_retx_for != ack_next:
                self.fast_retx_for = ack_next
                self.dup_acks = 0
                self._loss_event_locked(now)
                # Fast retransmit via the send loop (paced, identical).
                self.unacked[ack_next].deadline = now
                self.cond.notify_all()
        self.last_ack_next = max(self.last_ack_next, ack_next)
        # SACK hole fast retransmit: >=3 sacked above a hole
        if sacked and self.unacked:
            for seq in sorted(self.unacked):
                above = sum(1 for s in sacked if s > seq)
                if above >= 3:
                    pkt = self.unacked[seq]
                    if now - pkt.sent_at > (self.srtt or 0.25):
                        self._loss_event_locked(now)
                        pkt.deadline = now
                        self.cond.notify_all()
                    break
        # RTT sample only on a cumulative advance whose
        # echoed timestamp ties to a packet this ACK
        # newly acknowledged, and only when no packet it
        # acknowledged was retransmitted (Karn). A
        # free-floating echo would let the peer fabricate
        # the sample, and a SACK-only or duplicate ACK
        # proves no new round trip. The sample is the
        # tied packet's local age, bounded to the same
        # range the timestamp difference allowed.
        if cumulative_advance and echo_pkt is not None \
                and not acked_retransmitted:
            sample = now - echo_pkt.sent_at
            if 0 < sample < 10.0:
                if self.srtt is None:
                    self.srtt = sample
                    self.rttvar = sample / 2
                else:
                    err = abs(self.srtt - sample)
                    self.rttvar = 0.75 * self.rttvar + 0.25 * err
                    self.srtt = 0.875 * self.srtt + 0.125 * sample
                self.rto = min(3.0, max(0.25, self.srtt + 4 * self.rttvar))
                # The pacing rate derives from srtt; wake a
                # send loop sleeping out a pacing wait so it
                # recomputes against the new rate.
                self.cond.notify_all()

    def _dup_ack_locked(self, now):
        # Duplicate/gap ACKs are rate-limited so a replay flood cannot
        # turn this client into an ACK reflector.
        if now - self.last_dup_ack_at >= 0.005:
            self.last_dup_ack_at = now
            self._send_ack_locked()
        elif self.ack_due_at is None:
            self.ack_due_at = now + 0.025
            self.cond.notify_all()

    def _deliver_locked(self, seq, typ, data, now):
        """Returns list of (typ, data) to deliver in order. DATA after
        FIN is never delivered; pending-queue overflow drops the
        datagram and SACKs what is held, never RSTs the session."""
        out = []
        if self.recv_fin or seq < self.expect or seq in self.pending:
            self._dup_ack_locked(now)
            return out
        if seq > self.expect:
            if (len(self.pending) >= PENDING_MAX_PKTS
                    or self.pending_bytes + len(data)
                    > PENDING_MAX_BYTES):
                # Beyond the pending cap: drop and report the held set
                # via SACK; the sender retransmits once the hole fills.
                self._dup_ack_locked(now)
                return out
            self.pending[seq] = (typ, data)
            self.pending_bytes += len(data)
            if typ == DG_FIN and self.fin_hole_since is None:
                self.fin_hole_since = now
            self._dup_ack_locked(now)  # gap: SACK promptly
            return out
        # in order
        cur_typ, cur_data = typ, data
        while True:
            out.append((cur_typ, cur_data))
            self.expect += 1
            if cur_typ == DG_FIN:
                self.recv_fin = True
                self.fin_hole_since = None
                # Wake the send loop at once: with our FIN
                # already acked, this transition completes
                # the session, and nothing else notifies.
                self.cond.notify_all()
                # Anything buffered past FIN is discarded, never spliced
                # into the stream after EOF.
                self.pending.clear()
                self.pending_bytes = 0
                break
            nxt = self.pending.pop(self.expect, None)
            if nxt is None:
                break
            self.pending_bytes -= len(nxt[1])
            cur_typ, cur_data = nxt
        if not any(t == DG_FIN for t, _d in self.pending.values()):
            self.fin_hole_since = None
        self._request_ack_locked(immediate=(out[-1][0] == DG_FIN))
        return out

    def _handle_reply(self, dg):
        """Returns True iff dg is a tag-verified hello reply:
        sid|body60|tag16|shaped padding, total exactly 92+padLen.
        The reply type byte equals DG_FIN, so callers distinguish by
        that exact length plus this tag check; a FIN falls through
        on failure."""
        if len(dg) < 16 + REPLY_FIXED:
            return False
        if len(dg) != 16 + REPLY_FIXED + reply_pad_len(dg[16:16 + REPLY_BODY]):
            return False
        try:
            eph_s, ticket, early_acc, _pad_len = verify_reply(
                CFG.psk, self.hello_c, self.sid,
                dg[16:16 + REPLY_BODY], dg[16 + REPLY_BODY:16 + REPLY_FIXED],
                self.presented_ticket)
        except ValueError:
            return False
        with self.lock:
            if self.keys is not None or self.dead.is_set():
                # Verified retransmit, or the session died
                # (and close() may already have zeroized the
                # ephemeral) while the reply was in flight:
                # nothing to derive into a dead session.
                return True
            try:
                shared = bytearray(x25519_exchange(self.eph_priv, eph_s))
            except ValueError:
                return False
            try:
                self.keys = derive_fs(CFG.psk, self.hello_c, eph_s,
                                      self.sid, shared)
            finally:
                _zeroize(shared)
                _zeroize(self.eph_priv)
            self.early_accepted = early_acc
            self.reply_at = time.monotonic()
            self.last_recv_at = self.reply_at
            # Unacked early packets are re-sealed under FS keys (same seq,
            # different key). first_sent is preserved: the retry budget
            # ages from the original first transmission. The
            # early send timestamp is dropped, so an ACK for
            # the early delivery cannot tie an RTT sample to
            # a packet that is about to be sent again.
            for pkt in self.unacked.values():
                if pkt.early:
                    pkt.wire = None
                    pkt.retries = 0
                    pkt.send_ts = None
            # FS proof immediately, even with no app data, so the server
            # lifts the early s2c cap instead of stalling the download.
            self._send_ack_locked(force=True)
            if not early_acc:
                # Early target was not acted on; ask the server to dial.
                self._send_status_request_locked()
            self.cond.notify_all()
        record_reply_ticket(ticket, TR_UDP, self.mode)
        self.reply_event.set()
        log("debug", "udp reply early_accepted=%d" % early_acc)
        return True

    def _ctrl_fresh_locked(self, typ, seq):
        """Monotonic control-seq freshness. Caller holds the lock; a
        fresh seq is recorded, a replay/stale seq returns False."""
        if seq >> 56 != typ:
            return False
        counter = seq & ((1 << 56) - 1)
        if counter <= self.last_ctrl_seq.get(typ, 0):
            return False
        self.last_ctrl_seq[typ] = counter
        return True

    def _handle_retry(self, dg, addr, seq, now):
        # RETRY is plaintext and unauthenticated: accept only from the
        # pinned peer, only pre-reply, with exact shape and a sane
        # expiry. It never moves the peer. A bogus cookie is detected
        # by the cookie hello going unanswered (see _send_loop).
        if addr != self.peer or self.reply_event.is_set():
            return
        # Total bounded to the accepted hello range truncated at
        # the hello length: RETRY is unauthenticated, so an
        # arbitrary length is a watermark channel and a stall
        # lever. The padding content after the cookie is not
        # inspected.
        if seq != 0 or not self.hello_total:
            return
        lo = min(UDP_HELLO_MIN, self.hello_total)
        hi = min(UDP_HELLO_MAX, self.hello_total)
        if not lo <= len(dg) <= hi:
            return
        expiry = struct.unpack(">I", dg[25:29])[0]
        wall = int(time.time())
        if not wall - 120 <= expiry <= wall + 120:
            return
        cookie = dg[29:61]
        if cookie == b"\x00" * 32:
            return
        # Set and send under _hello_lock so the cookie hello is
        # built and put on the wire atomically with the state
        # change; a concurrent retransmit either precedes it
        # entirely or sends the cookie form.
        with self._hello_lock:
            if self.reply_event.is_set() or self.dead.is_set():
                # The reply (and early-key retirement) or
                # close raced the checks above: a cookie
                # accepted now would seal its hello under
                # zeroized early keys.
                return
            # RETRY is unauthenticated, so acceptance is
            # bounded in total: a stream of distinct bogus
            # cookies must not starve the handshake until
            # it times out. A different cookie may replace
            # the current one only after it has had a fair
            # chance (a NAT rebind makes the server answer
            # the new source address with a fresh RETRY,
            # and the cookie bound to the old address will
            # never verify from the new one).
            if self.cookie_accepted >= 16:
                return
            if self.cookie is not None and (
                    (expiry, cookie) == self.cookie
                    or self.cookie_tries < 2
                    or now - self.cookie_since <= 0.5):
                return
            self.cookie = (expiry, cookie)
            self.cookie_sent_at = 0.0
            self.cookie_deadline = now + 1.0
            self.cookie_since = now
            self.cookie_tries = 0
            self.cookie_accepted += 1
            if now - self.last_hello_at > 0.05:
                self._send_hello()

    def _recv_loop(self):
        while not self.dead.is_set():
            try:
                dg, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            deliveries = self._handle_datagram(dg, addr, time.monotonic())
            for dtyp, ddata in deliveries:
                if dtyp == DG_DATA:
                    if ddata:
                        self.on_data(ddata)
                elif dtyp == DG_FIN:
                    self.on_eof()
                elif dtyp == DG_UDPDG:
                    self.on_dgram(ddata)

    def _buffer_pre_reply_locked(self, dg, addr, typ):
        """Buffer one unauthenticated datagram that beat
        the reply, for replay once FS keys exist. The
        buffer is capped, duplicates of a datagram
        already held take no second slot, and a STATUS
        datagram evicts the oldest non-STATUS entry
        when the cap is reached: nothing in the buffer
        is authenticated yet, so a flood of spoofed or
        repeated datagrams from the pinned address must
        not be able to fill every slot ahead of the
        STATUS the buffer exists to preserve. Caller
        must hold self.lock."""
        if any(held == dg for held, _addr in self.pre_reply):
            return
        while (len(self.pre_reply) >= PRE_REPLY_MAX_PKTS
               or self.pre_reply_bytes + len(dg)
               > PRE_REPLY_MAX_BYTES):
            if typ != DG_STATUS:
                return
            for i, (held, _addr) in enumerate(self.pre_reply):
                if len(held) <= 16 or held[16] != DG_STATUS:
                    self.pre_reply_bytes -= len(held)
                    del self.pre_reply[i]
                    break
            else:
                return
        self.pre_reply.append((dg, addr))
        self.pre_reply_bytes += len(dg)

    def _handle_datagram(self, dg, addr, now):
        """Process one datagram; returns deliveries for the callbacks.
        Source validation: the peer is pinned at start and never moves.
        Datagrams from any other address are dropped, fresh FS or not;
        if the server address changes, the session fails and a new
        hello is made to the new address instead of migrating."""
        if self.dead.is_set():
            # Nothing is delivered after RST or session death, including
            # datagrams buffered before the reply and replayed after an
            # RST in the same buffer.
            return []
        if len(dg) < UDP_MIN_TOTAL or len(dg) > UDP_MAX_TOTAL:
            return []
        if dg[:16] != self.sid:
            return []
        if self.peer is not None and addr != self.peer:
            return []
        # Hello reply is sid|ver(0x05)|... and DG_FIN is also 5. A reply
        # is 92+padLen bytes with a valid tag; anything else with
        # type byte 5 is a FIN and falls through to AEAD processing.
        if dg[16] == WIRE_VER and len(dg) >= 16 + REPLY_FIXED \
                and addr == self.peer:
            if self._handle_reply(dg):
                # Replay anything buffered before the reply (STATUS can
                # arrive before it), now that FS keys exist.
                with self.lock:
                    buffered, self.pre_reply = self.pre_reply, []
                    self.pre_reply_bytes = 0
                deliveries = []
                for bdg, baddr in buffered:
                    deliveries += self._handle_datagram(bdg, baddr, now)
                return deliveries
        typ = dg[16]
        seq = struct.unpack(">Q", dg[17:25])[0]
        if typ == DG_RETRY:
            self._handle_retry(dg, addr, seq, now)
            return []
        if typ not in (DG_DATA, DG_ACK, DG_FIN, DG_RST, DG_CHALLENGE,
                       DG_UDPDG, DG_STATUS):
            return []
        if typ in (DG_DATA, DG_FIN) and self.mode != MODE_UDP_STREAM:
            return []
        if typ == DG_UDPDG and self.mode != MODE_UDP_DGRAM:
            return []
        if typ in (DG_ACK, DG_RST, DG_CHALLENGE, DG_STATUS, DG_UDPDG):
            if seq >> 56 != typ:
                return []
        elif seq >> 56:
            return []
        # Incoming sequence ceilings, as on the TCP record
        # path: a stream seq at or past the ceiling, or a
        # control counter at or past its ceiling, is
        # rejected before freshness, dedup, budget or
        # credit state can be moved by it. The sender
        # terminates before the ceiling, so such a
        # datagram is never legitimate session traffic.
        if typ in (DG_DATA, DG_FIN):
            if seq >= SEQ_CEILING:
                return []
        elif (seq & ((1 << 56) - 1)) >= CTRL_SEQ_CEILING:
            return []
        # AEAD datagram: FS first, then early (DATA-only, pinned peer,
        # bounded, retired on first FS datagram).
        pt = None
        used_early = False
        ad = make_ad(TR_UDP, self.mode, 1, typ, seq, self.sid)
        # Opens run under the crypto lock so close() or
        # early-key retirement cannot zeroize a key
        # mid-open; after close() the keys are zeroized
        # and nothing opens.
        with self._crypto_lock:
            if not self._keys_zeroized and self.keys is not None:
                try:
                    pt = aead_open(self.keys["s2c_key"],
                                   make_nonce(self.keys["s2c_iv"], seq),
                                   dg[UDP_HDR:], ad)
                except ValueError:
                    pt = None
            if pt is None and typ == DG_DATA and addr == self.peer \
                    and not self.early_retired \
                    and not self._early_zeroized \
                    and not self._keys_zeroized:
                # Early data is accepted only inside the
                # tighter of hello+3s and reply+2s, and
                # once the reply is known only when it was
                # accepted or a cookie was presented (a
                # cookie permits early server-to-client
                # data without setting the accepted flag).
                early_ok = (
                    self.early_recv_dgrams < EARLY_MAX_DGRAMS
                    and self.hello_started is not None
                    and now - self.hello_started <= EARLY_MAX_SEC
                    and (self.reply_at is None
                         or (now - self.reply_at <= 2
                             and (self.early_accepted
                                  or self.cookie_presented))))
                if early_ok:
                    try:
                        pt = aead_open(
                            self.early["early_s2c_key"],
                            make_nonce(self.early["early_s2c_iv"], seq),
                            dg[UDP_HDR:], ad)
                        used_early = True
                    except ValueError:
                        pt = None
        if pt is None:
            # FS datagram that beat the reply (STATUS above all): buffer
            # it raw and replay once keys exist. Pinned peer only, capped.
            if self.keys is None and addr == self.peer:
                with self.lock:
                    self._buffer_pre_reply_locked(dg, addr, typ)
            return []
        if len(pt) < 2:
            return []
        dlen = struct.unpack(">H", pt[:2])[0]
        if dlen > MAX_UDP_DATA or dlen > len(pt) - 2:
            return []
        # Stream datagrams carry at most the chunk cap
        # past the prefix; a larger dlen would make the
        # data/padding boundary ambiguous against the
        # datagram cap.
        if typ in (DG_DATA, DG_FIN) and dlen > \
                DATA_PREFIX + MAX_UDP_STREAM:
            return []
        pad = pt[2 + dlen:]
        if len(pad) > MAX_PAD or any(pad):
            return []
        data = pt[2:2 + dlen]
        # Payload shape is validated before any freshness counter is
        # recorded, so a malformed datagram cannot burn a control
        # sequence number and lock out the legitimate one behind it.
        if typ in (DG_DATA, DG_FIN):
            if len(data) < DATA_PREFIX:
                return []
            if typ == DG_FIN and len(data) != DATA_PREFIX:
                return []
        elif typ == DG_ACK and len(data) != 24:
            return []
        elif typ == DG_STATUS and len(data) != 1:
            return []
        elif typ == DG_RST and len(data) > 1:
            return []
        elif typ == DG_CHALLENGE and len(data) != 16:
            return []
        elif typ == DG_UDPDG:
            # The address form is judged before dedup and
            # credit: a malformed datagram must not burn
            # its counter, refresh liveness or retire the
            # early keys for a payload the delivery path
            # would drop anyway.
            try:
                atyp, addr, port, nxt = parse_addr_bytes(data)
            except ValueError:
                return []
            if port == b"\x00\x00" or nxt >= len(data) \
                    or (atyp == 3 and not addr[1:]):
                return []
        deliveries = []
        with self.lock:
            if typ in (DG_DATA, DG_FIN):
                fresh = (seq >= self.expect and seq not in self.pending
                         and not self.recv_fin)
                # Accepted means delivered or parked; a
                # duplicate, a datagram after FIN, or one
                # dropped beyond the pending cap earns no
                # liveness or FS-proof credit and does not
                # burn the early budget.
                accepted = fresh and (
                    seq == self.expect
                    or (len(self.pending) < PENDING_MAX_PKTS
                        and self.pending_bytes
                        + len(data) - DATA_PREFIX
                        <= PENDING_MAX_BYTES))
            elif typ == DG_UDPDG:
                # Dedup window of 1024 counters behind the highest
                # seen; anything older is rejected as ancient, so a
                # replay cannot re-enter once it leaves the window.
                counter = seq & ((1 << 56) - 1)
                fresh = (counter > 0
                         and counter not in self.seen_dgram
                         and counter + 1024 > self.max_dgram_counter)
                accepted = fresh
            else:
                fresh = self._ctrl_fresh_locked(typ, seq)
                accepted = fresh
            if used_early:
                if not accepted:
                    return []
                stream_len = max(0, len(data) - DATA_PREFIX)
                if self.early_recv_bytes + stream_len \
                        > EARLY_MAX_BYTES:
                    return []
                self.early_recv_bytes += stream_len
                self.early_recv_dgrams += 1
            # Liveness and FS proof credit only an
            # accepted, fresh datagram: a malformed,
            # duplicate or replayed datagram must not
            # refresh the idle deadline or retire the
            # early keys.
            if accepted:
                if not used_early and self.keys is not None:
                    if not self.early_retired:
                        self.early_retired = True
                        self._zeroize_early()
                self.last_recv_at = now
            if typ in (DG_DATA, DG_FIN):
                send_ts, ack_next, sack, rwnd = struct.unpack(
                    ">IQQI", data[:DATA_PREFIX])
                # Dedup before piggyback ACK: a duplicate's ack fields
                # are stale and must not drive dupACK/fast-retransmit.
                if accepted:
                    self.echo_ts = send_ts
                    self._process_ack_locked(ack_next, sack, rwnd, 0, now)
                    if typ == DG_FIN or len(data) > DATA_PREFIX:
                        self.last_activity = now
                deliveries = self._deliver_locked(
                    seq, typ, data[DATA_PREFIX:], now)
            elif typ == DG_ACK:
                if fresh:
                    ack_next, sack, rwnd, echo = struct.unpack(
                        ">QQII", data[:24])
                    self._process_ack_locked(ack_next, sack, rwnd,
                                             echo, now)
            elif typ == DG_STATUS:
                if fresh:
                    if not self.status_event.is_set():
                        code = data[0]
                        self.status = code if 0 <= code <= 6 else 1
                        self.status_event.set()
                    # FS proof after STATUS as well as after the reply.
                    self._send_ack_locked()
            elif typ == DG_RST:
                if fresh:
                    if not self.status_event.is_set():
                        # RST before STATUS is a failed connect, never
                        # success, whatever reason byte it carries.
                        code = data[0] if data else 1
                        self.status = code if 1 <= code <= 6 else 1
                        self.status_event.set()
                    self._set_dead_locked()
                    self.on_rst()
            elif typ == DG_CHALLENGE:
                # Answered only from the pinned peer, rate-limited.
                if fresh and now - self.last_challenge_at >= 1.0:
                    self.last_challenge_at = now
                    pseq = self._next_ctrl_seq_locked(DG_PATHRESP)
                    self._send_raw(self._seal(DG_PATHRESP, pseq, data),
                                   addr=addr)
            elif typ == DG_UDPDG:
                if fresh:
                    counter = seq & ((1 << 56) - 1)
                    self.seen_dgram.add(counter)
                    if counter > self.max_dgram_counter:
                        self.max_dgram_counter = counter
                        floor = counter - 1024
                        self.seen_dgram = {
                            c for c in self.seen_dgram if c > floor}
                    self.last_activity = now
                    deliveries = [(typ, data)]
        return deliveries


# ---------------- SOCKS5 front end ----------------

def socks_reply(app, rep, bnd_host="0.0.0.0", bnd_port=0):
    try:
        ip = ipaddress.ip_address(bnd_host)
    except ValueError:
        ip = ipaddress.ip_address("0.0.0.0")
    if ip.version == 6:
        app.sendall(b"\x05" + bytes((rep, 0, 4)) + ip.packed
                    + struct.pack(">H", bnd_port))
    else:
        app.sendall(b"\x05" + bytes((rep, 0, 1)) + ip.packed
                    + struct.pack(">H", bnd_port))


def parse_addr_bytes(data, off=0):
    """Parse atyp+addr+port at off. Returns (atyp, addr_bytes, port, next)."""
    if off >= len(data):
        raise ValueError("short addr")
    atyp = data[off]
    if atyp == 1:
        addr, end = data[off + 1:off + 5], off + 5
    elif atyp == 3:
        if off + 1 >= len(data):
            raise ValueError("short addr")
        ln = data[off + 1]
        addr, end = data[off + 1:off + 2 + ln], off + 2 + ln
    elif atyp == 4:
        addr, end = data[off + 1:off + 17], off + 17
    else:
        raise ValueError("bad atyp")
    if len(data) < end + 2:
        raise ValueError("short addr")
    return atyp, addr, data[end:end + 2], end + 2


def describe_target(atyp, addr, port):
    # Full target in the client console; redaction is server-side only.
    p = struct.unpack(">H", port)[0]
    if atyp == 3:
        host = addr[1:].decode("utf-8", "replace")
    elif atyp in (1, 4):
        host = str(ipaddress.ip_address(addr))
    else:
        host = "?"
    return "%s:%d" % (host, p)


class AppWriter:
    """Queue-backed writer with byte/chunk caps and real backpressure:
    data() blocks the UDP receiver when the queue is full instead of
    dropping bytes (dropping would splice the stream). The queued byte
    count also feeds the advertised rwnd, so the server slows down
    before this queue fills."""

    def __init__(self, app):
        from collections import deque
        self.app = app
        self.q = deque()
        self.queued = 0
        self.cond = threading.Condition()
        self.gate = threading.Event()  # opened once SOCKS reply is sent
        self.aborted = threading.Event()
        self.done = threading.Event()
        self.eof_queued = False
        self.put_waiters = 0
        self.producers = 0  # data() calls in flight, incl. not yet queued
        self.sent_bytes = 0
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def open(self):
        self.gate.set()

    def abort(self):
        """Discard queued data and stop. Used on RST: queued bytes are
        not drained as a clean EOF."""
        self.aborted.set()
        self.gate.set()
        with self.cond:
            self.q.clear()
            self.queued = 0
            self.cond.notify_all()

    def queued_bytes(self):
        with self.cond:
            return self.queued

    def _run(self):
        try:
            self.gate.wait()
            if self.aborted.is_set():
                return
            while True:
                with self.cond:
                    while not self.q and not self.aborted.is_set():
                        self.cond.wait(0.5)
                    if self.aborted.is_set():
                        return
                    item = self.q.popleft()
                    if item is not None:
                        self.queued -= len(item)
                    elif self.q or self.put_waiters or self.producers:
                        # Data is still arriving ahead of the EOF
                        # marker (a producer blocked on a full
                        # queue, or one in flight that has not
                        # queued yet): keep the marker last
                        # until every producer has landed.
                        # Queued data ahead of the marker is
                        # sent at once; only an otherwise empty
                        # queue waits, and producer landing and
                        # abort both notify, so the wait is not
                        # a poll (the timeout is a safety net).
                        self.q.append(None)
                        self.cond.notify_all()
                        if len(self.q) == 1:
                            self.cond.wait(0.5)
                        continue
                    self.cond.notify_all()
                if item is None:
                    try:
                        self.app.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    return
                try:
                    self.app.sendall(item)
                except OSError:
                    self.abort()
                    return
                with self.cond:
                    self.sent_bytes += len(item)
                    self.cond.notify_all()
        finally:
            self.done.set()
            with self.cond:
                self.cond.notify_all()

    def _put(self, item):
        size = len(item)
        with self.cond:
            # An item larger than the byte cap can never
            # fit beside anything; admit it into an empty
            # queue instead of waiting forever.
            while not self.aborted.is_set() and not self.done.is_set() and (
                    len(self.q) >= APP_QUEUE_MAX_CHUNKS
                    or (self.queued > 0
                        and self.queued + size > APP_QUEUE_MAX_BYTES)):
                self.put_waiters += 1
                try:
                    self.cond.wait(0.5)
                finally:
                    self.put_waiters -= 1
            if self.aborted.is_set() or self.done.is_set():
                return
            if self.eof_queued and self.q and self.q[-1] is None:
                # Keep the EOF marker behind data that was already in
                # flight when the session ended.
                self.q.insert(len(self.q) - 1, item)
            else:
                self.q.append(item)
            self.queued += size
            self.cond.notify_all()

    def data(self, b):
        if not b:
            return
        # Register before queueing so finish()/EOF can account for a
        # producer that is in flight but not yet visible in the queue.
        with self.cond:
            self.producers += 1
        try:
            self._put(b)
        finally:
            with self.cond:
                self.producers -= 1
                self.cond.notify_all()

    def finish(self):
        """Queue EOF behind everything already queued. Never blocks:
        the marker bypasses the queue caps. The writer emits EOF only
        after in-flight producers land. No-op after abort."""
        with self.cond:
            if (not self.eof_queued and not self.done.is_set()
                    and not self.aborted.is_set()):
                self.eof_queued = True
                self.q.append(None)
                self.cond.notify_all()

    def eof(self):
        self.finish()

    def wait_drained(self, no_progress_timeout=30.0):
        """Wait until queued bytes reach the app and EOF is sent.
        Bounded: if the app makes no progress for the timeout, abort
        and shut the socket down so a blocked sendall cannot hang."""
        last_sent = -1
        last_progress = time.monotonic()
        while self.thread.is_alive():
            with self.cond:
                sent = self.sent_bytes
            now = time.monotonic()
            if sent != last_sent:
                last_sent = sent
                last_progress = now
            elif now - last_progress > no_progress_timeout:
                self.abort()
                try:
                    self.app.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                break
            self.thread.join(0.1)
        self.thread.join(5)


def relay_udp_stream(app, sess, writer, reader_started):
    """Reader thread app->session; writer fed by session callbacks."""
    app.settimeout(None)  # idle is session-activity based, either way
    def reader():
        try:
            while not sess.dead.is_set():
                data = app.recv(65536)
                if not data:
                    sess.queue_fin()
                    break
                sess.queue_data(data)
        except OSError:
            sess.close(send_rst=True)
    if not reader_started:
        threading.Thread(target=reader, daemon=True).start()
    # Wait until the session dies or the app goes away, then drain
    # whatever is still queued toward the app before EOF: closing the
    # app socket under a slow reader would truncate the tail.
    while not sess.dead.is_set():
        if not writer.thread.is_alive():
            break
        time.sleep(0.1)
    sess.close()
    recv_thread = getattr(sess, "recv_thread", None)
    if recv_thread is not None and recv_thread is not threading.current_thread():
        # Let an in-flight delivery land in the writer queue first. A
        # receiver blocked on a full queue is covered by the writer's
        # EOF-marker ordering, so this join stays bounded.
        recv_thread.join(5)
    writer.finish()
    writer.wait_drained()


def make_udp_stream(app, target):
    writer = AppWriter(app)
    # The app socket is touched only once this session is the
    # selected/established carrier. A leg that loses an auto race, or
    # fails before STATUS, must not shut the app down from under the
    # winning carrier (or under the SOCKS error reply). An RST seen
    # before arming is latched: arming afterwards aborts immediately,
    # so an established session still discards instead of draining.
    rst_lock = threading.Lock()
    rst_state = {"armed": False, "seen": False}

    def abort_app():
        try:
            app.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def on_rst():
        # RST discards queued data in both directions; it is an abort,
        # not a clean EOF after draining the queue.
        writer.abort()
        with rst_lock:
            rst_state["seen"] = True
            armed = rst_state["armed"]
        if armed:
            abort_app()

    def arm_rst():
        with rst_lock:
            rst_state["armed"] = True
            seen = rst_state["seen"]
        if seen:
            writer.abort()
            abort_app()

    sess = UDPSession(MODE_UDP_STREAM, target, on_data=writer.data,
                      on_eof=writer.eof, on_rst=on_rst)
    sess.app_queued = writer.queued_bytes
    return sess, writer, arm_rst


def connect_via(app, atyp, addr, port):
    target = target_bytes(atyp, addr, port)
    log("info", "connect %s" % describe_target(atyp, addr, port))
    if CFG.transport == "tcp":
        sess = TCPSession(target).handshake()
        if CFG.early_reply:
            socks_reply(app, 0)
        else:
            code = sess.wait_status()
            socks_reply(app, code if code is not None else 1)
            if code != 0:
                sess.close()
                return
        relay_tcp(app, sess)
        return
    if CFG.transport == "udp":
        sess, writer, arm_rst = make_udp_stream(app, target)
        sess.start()
        # pinned UDP: read app data early (bounded early flight), but the
        # SOCKS reply still waits for STATUS unless early_reply.
        reader_started = False
        if not CFG.early_reply:
            app.settimeout(None)
            def early_reader():
                try:
                    while not sess.dead.is_set():
                        data = app.recv(65536)
                        if not data:
                            sess.queue_fin()
                            break
                        sess.queue_data(data)
                except OSError:
                    sess.close(send_rst=True)
            threading.Thread(target=early_reader, daemon=True).start()
            reader_started = True
            code = sess.wait_status()
            socks_reply(app, code if code is not None else 1)
            if code != 0:
                writer.abort()
                sess.close()
                return
            arm_rst()
            writer.open()
        else:
            socks_reply(app, 0)
            arm_rst()
            writer.open()
        relay_udp_stream(app, sess, writer, reader_started)
        return
    # auto: race TCP single vs UDP stream; first STATUS-ok wins.
    if CFG.early_reply:
        socks_reply(app, 0)
    result = {}
    lock = threading.Lock()
    done = threading.Event()

    def claim(kind, obj):
        with lock:
            if "win" in result:
                return False
            result["win"] = (kind, obj)
            done.set()
            return True

    def tcp_try():
        try:
            sess = TCPSession(target).handshake()
            if not CFG.early_reply:
                code = sess.wait_status()
                if code != 0:
                    sess.close()
                    return
            if not claim("tcp", sess):
                sess.close()
        except (OSError, EOFError, ValueError):
            pass

    def udp_try():
        try:
            sess, writer, arm_rst = make_udp_stream(app, target)
            sess.start()
            if not CFG.early_reply:
                code = sess.wait_status()
                if code != 0:
                    writer.abort()
                    sess.close()
                    return
            if not claim("udp", (sess, writer, arm_rst)):
                writer.abort()
                sess.close()
        except (OSError, EOFError, ValueError):
            pass

    threading.Thread(target=tcp_try, daemon=True).start()
    threading.Thread(target=udp_try, daemon=True).start()
    if not done.wait(13):
        if not CFG.early_reply:
            socks_reply(app, 6)
        return
    kind, obj = result["win"]
    if not CFG.early_reply:
        socks_reply(app, 0)
    if kind == "tcp":
        relay_tcp(app, obj)
    else:
        sess, writer, arm_rst = obj
        arm_rst()
        writer.open()
        relay_udp_stream(app, sess, writer, reader_started=False)


def associate_via(app, peer_ip):
    """UDP ASSOCIATE over single-mode UDPDG records (tcp) or a
    udp-dgram session (udp). Auto races both carriers."""
    log("info", "udp associate")
    carriers = []
    if CFG.transport in ("tcp", "auto"):
        carriers.append("tcp")
    if CFG.transport in ("udp", "auto"):
        carriers.append("udp")
    result = {}
    lock = threading.Lock()
    done = threading.Event()
    # relay socket first so callbacks can send replies
    listen_host, _ = parse_listen(CFG.socks_listen)
    fam = socket.AF_INET6 if ":" in listen_host else socket.AF_INET
    relay = socket.socket(fam, socket.SOCK_DGRAM)
    relay.bind((listen_host, 0))
    relay.settimeout(0.5)
    bnd_host, bnd_port = relay.getsockname()[:2]
    client_addr = [None]
    dead = threading.Event()
    # Destination table: capped, expiring. Replies are forwarded only
    # for destinations the client actually sent to.
    dests = {}
    dests_lock = threading.Lock()

    def note_dest(dest):
        now = time.monotonic()
        with dests_lock:
            for k in [k for k, exp in dests.items() if exp <= now]:
                del dests[k]
            if dest not in dests and len(dests) >= DG_DEST_MAX:
                return False
            dests[dest] = now + DG_DEST_TTL
            return True

    def dest_known(dest):
        now = time.monotonic()
        with dests_lock:
            exp = dests.get(dest)
            if exp is not None and exp > now:
                dests[dest] = now + DG_DEST_TTL
                return True
            dests.pop(dest, None)
            # A hostname destination's replies come back addressed by
            # resolved IP, which cannot match the noted name exactly.
            return any(k[:1] == b"\x03" and e > now
                       for k, e in dests.items())

    def on_dgram(payload):
        # payload = atyp+addr+port||datagram -> SOCKS UDP header
        if client_addr[0] is None:
            return
        try:
            _a, _addr, _p, nxt = parse_addr_bytes(payload)
        except ValueError:
            return
        if not dest_known(payload[:nxt]):
            return
        hdr = b"\x00\x00\x00" + payload[:nxt]
        try:
            relay.sendto(hdr + payload[nxt:], client_addr[0])
        except OSError:
            pass

    def claim(kind, obj):
        with lock:
            if "win" in result:
                return False
            result["win"] = (kind, obj)
            done.set()
            return True

    def tcp_try():
        try:
            sess = TCPSession(b"").handshake()
            code = sess.wait_status()
            if code != 0:
                sess.close()
                return
            if not claim("tcp", sess):
                sess.close()
        except (OSError, EOFError, ValueError):
            pass

    def udp_try():
        try:
            sess = UDPSession(MODE_UDP_DGRAM, b"", on_dgram=on_dgram,
                              on_rst=lambda: dead.set())
            sess.start()
            code = sess.wait_status()
            if code != 0:
                sess.close()
                return
            if not claim("udp", sess):
                sess.close()
        except (OSError, EOFError, ValueError):
            pass

    for kind in carriers:
        threading.Thread(target=tcp_try if kind == "tcp" else udp_try,
                         daemon=True).start()
    if not done.wait(13):
        socks_reply(app, 6)
        relay.close()
        return
    kind, sess = result["win"]
    socks_reply(app, 0, bnd_host, bnd_port)

    def control_watch():
        try:
            app.settimeout(None)
            while app.recv(4096):
                pass
        except OSError:
            pass
        dead.set()
    threading.Thread(target=control_watch, daemon=True).start()

    def tcp_down():
        try:
            while not dead.is_set():
                typ, data = sess.read_record()
                if typ == REC_UDPDG:
                    on_dgram(data)
                elif typ in (REC_FIN, REC_RST):
                    break
        except (OSError, EOFError, ValueError):
            pass
        dead.set()
    if kind == "tcp":
        threading.Thread(target=tcp_down, daemon=True).start()

    # Per-association pacing at the UDP ceiling (TCP carrier included;
    # the UDP carrier paces inside send_dgram).
    pace = {"tokens": 65536.0, "at": time.monotonic()}

    def pace_ok(cost):
        now = time.monotonic()
        rate = CFG.udp_mbps * 1e6 / 8.0
        burst = min(65536.0, max(4096.0, rate * 0.01))
        pace["tokens"] = min(burst, pace["tokens"]
                             + (now - pace["at"]) * rate)
        pace["at"] = now
        if pace["tokens"] < cost:
            return False
        pace["tokens"] -= cost
        return True

    try:
        while not dead.is_set():
            try:
                dg, src = relay.recvfrom(65535)
            except socket.timeout:
                # Carrier death surfaces as association failure, never a
                # silent blackhole.
                if kind == "udp" and sess.dead.is_set():
                    break
                if kind == "tcp" and sess.closed:
                    break
                continue
            except OSError:
                break
            if src[0] != peer_ip:
                continue
            if client_addr[0] is not None and src != client_addr[0]:
                continue  # pinned to the first sender
            if len(dg) < 4 or dg[2] != 0:  # RSV + FRAG must be 0
                continue
            payload = dg[3:]
            try:
                _a, _addr, _p, nxt = parse_addr_bytes(payload)
            except ValueError:
                continue
            if not note_dest(payload[:nxt]):
                continue  # destination table full
            client_addr[0] = src
            if kind == "tcp":
                if len(payload) > MAX_TCP_DATA:
                    continue  # oversize dropped, documented
                if not pace_ok(len(payload) + 64):
                    continue  # over-rate dropped (datagram semantics)
                try:
                    sess.send_record(REC_UDPDG, payload)
                except (OSError, ValueError):
                    break
            else:
                sess.send_dgram(payload)  # oversize/over-rate dropped
    finally:
        dead.set()
        sess.close(send_rst=(kind == "udp"))
        relay.close()


def handle(app, peer):
    try:
        app.settimeout(10)  # SOCKS phase deadline
        if recvn(app, 1) != b"\x05":
            return
        nmethods = recvn(app, 1)[0]
        methods = recvn(app, nmethods) if nmethods else b""
        if CFG.socks_user:
            if b"\x02" not in methods:
                app.sendall(b"\x05\xff")
                return
            app.sendall(b"\x05\x02")
            if recvn(app, 1) != b"\x01":
                return
            ulen = recvn(app, 1)[0]
            user = recvn(app, ulen) if ulen else b""
            plen = recvn(app, 1)[0]
            pw = recvn(app, plen) if plen else b""
            user_ok = hmac.compare_digest(user, CFG.socks_user.encode())
            pass_ok = hmac.compare_digest(pw, CFG.socks_pass.encode())
            ok = user_ok and pass_ok
            app.sendall(b"\x01\x00" if ok else b"\x01\x01")
            if not ok:
                return
        else:
            if b"\x00" not in methods:
                app.sendall(b"\x05\xff")
                return
            app.sendall(b"\x05\x00")
        ver, cmd, _rsv, atyp = recvn(app, 4)
        if ver != 5:
            return
        if atyp == 1:
            addr = recvn(app, 4)
        elif atyp == 3:
            ln = recvn(app, 1)[0]
            addr = bytes((ln,)) + recvn(app, ln)
        elif atyp == 4:
            addr = recvn(app, 16)
        else:
            socks_reply(app, 8)
            return
        port = recvn(app, 2)
        app.settimeout(CFG.idle_timeout)
        app.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if cmd == 1:
            connect_via(app, atyp, addr, port)
        elif cmd == 3:
            associate_via(app, peer[0])
        else:
            socks_reply(app, 7)
    except (OSError, EOFError, ValueError) as e:
        log("debug", "socks handle ended: %r" % (e,))
    finally:
        try:
            app.close()
        except OSError:
            pass


def main(argv=None):
    global CFG
    argv = list(sys.argv[1:] if argv is None else argv)
    # Version and help are commands only as the sole
    # argument; alongside a config path they are an error
    # or a path, never a silent override of it.
    if len(argv) == 1 and argv[0] in (
            "--version", "-version", "version"):
        print("specter-client %s (python, %s)" % (VERSION, CRYPTO_IMPL))
        return 0
    if len(argv) == 1 and argv[0] in ("--help", "-h", "help"):
        print("usage: client.py [config.json] [--version]")
        return 0
    CFG = load_config(argv)
    host, port = parse_listen(CFG.socks_listen)
    if not is_loopback_host(host) and not CFG.socks_user:
        if not CFG.allow_insecure_bind:
            _fatal("socks_listen %s is not loopback and no socks_user is "
                   "set; set socks_user/socks_pass or allow_insecure_bind"
                   % CFG.socks_listen)
        log("warn", "SOCKS listening on non-loopback %s WITHOUT auth"
            % CFG.socks_listen)
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    srv = socket.socket(fam, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        try:
            srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except OSError:
            pass
    srv.bind((host, port))
    srv.listen(128)
    log("info", "specter %s [%s] socks5 %s:%d -> %s:%d (%s)"
        % (VERSION, CRYPTO_IMPL, host, port, CFG.server, CFG.port,
           CFG.transport))
    sem = threading.BoundedSemaphore(256)
    backoff = 0.005
    while True:
        try:
            app, peer = srv.accept()
            backoff = 0.005
        except OSError as e:
            log("warn", "accept error: %r" % (e,))
            time.sleep(backoff)
            backoff = min(backoff * 2, 1.0)
            continue
        if not sem.acquire(blocking=False):
            log("warn", "connection cap reached, dropping")
            app.close()
            continue

        def run(app=app, peer=peer):
            try:
                handle(app, peer)
            finally:
                sem.release()
        threading.Thread(target=run, daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
