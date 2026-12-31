#!/usr/bin/env python3
"""Unit tests for the Python client's handshake shaping, cached
hello concurrency and config migration.
Run: python3 -m unittest test_client -v (from client/)."""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import random
import socket
import stat
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "specter_client",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "client.py"))
client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(client)

PSK = bytes([0xAB]) * 32


def make_udp_session(target=b"\x03\x04a.b\x00P"):
    s = client.UDPSession(client.MODE_UDP_STREAM, target)
    s.nonce = os.urandom(16)
    s.hello_c, s.hello_tag = client.build_hello(
        PSK, client.TR_UDP, s.mode, s.nonce, os.urandom(32), bytes(24))
    s.early = client.derive_early(PSK, s.hello_c, s.nonce)
    return s


def hello_seq(s, dg):
    off = len(s.hello_c) + client.HELLO_TAG + 16 + 1
    return struct.unpack(">Q", dg[off:off + 8])[0]


class HelloTest(unittest.TestCase):
    def test_hello_padding_shaped_and_tagged(self):
        sizes = set()
        for _ in range(32):
            nonce = os.urandom(16)
            hello_c, tag = client.build_hello(
                PSK, client.TR_TCP, client.MODE_SINGLE, nonce,
                os.urandom(32), bytes(24))
            pad = len(hello_c) - client.HELLO_FIXED
            sizes.add(len(hello_c))
            self.assertTrue(client.HELLO_PAD_MIN <= pad
                            <= client.HELLO_PAD_MAX)
            masked = (int.from_bytes(hello_c[3:5], "big")
                      ^ int.from_bytes(hello_c[7:9], "big"))
            self.assertEqual(masked, pad)
            want = hmac.new(PSK, b"specter-v4 client-hello" + hello_c,
                            hashlib.sha256).digest()[:16]
            self.assertEqual(tag, want)
            padding = hello_c[client.HELLO_FIXED:]
            ones = sum(bin(b).count("1") for b in padding)
            ratio = ones * 1000 // (pad * 8)
            self.assertTrue(370 <= ratio <= 630)
        self.assertGreaterEqual(len(sizes), 16)

    def test_hello_padding_not_bound_to_psk(self):
        # One PSK, many connections: lengths span the full
        # accepted range instead of a per-PSK sub-range, and the
        # one-bit ratio varies per connection too.
        pads = []
        ratios = []
        for _ in range(128):
            hello_c, _ = client.build_hello(
                PSK, client.TR_TCP, client.MODE_SINGLE, os.urandom(16),
                os.urandom(32), bytes(24))
            pad = len(hello_c) - client.HELLO_FIXED
            pads.append(pad)
            ones = sum(bin(b).count("1")
                       for b in hello_c[client.HELLO_FIXED:])
            ratios.append(ones * 1000 // (pad * 8))
        self.assertLess(min(pads), 100)
        self.assertGreater(max(pads), 400)
        self.assertLess(min(ratios), 460)
        self.assertGreater(max(ratios), 540)

    def test_reply_pad_len_decode(self):
        hello_c, _ = client.build_hello(
            PSK, client.TR_TCP, client.MODE_SINGLE, os.urandom(16),
            os.urandom(32), bytes(24))

        def verify(pad_len, sid=b""):
            eph_s = os.urandom(32)
            masked = pad_len ^ int.from_bytes(eph_s[0:2], "big")
            ticket = struct.pack(">I", int(time.time())) \
                + bytes(16) + bytes(4)
            reply = (bytes((client.WIRE_VER,)) + eph_s + ticket
                     + b"\x01" + masked.to_bytes(2, "big"))
            tag = hmac.new(PSK, b"specter-v4 server-hello" + hello_c
                           + sid + reply, hashlib.sha256).digest()[:16]
            return client.verify_reply(PSK, hello_c, sid, reply, tag)

        _eph, _ticket, early, pad_len = verify(200)
        self.assertEqual((early, pad_len), (1, 200))
        # The full accepted range binds, not a per-PSK sub-range.
        self.assertEqual(verify(client.REPLY_PAD_MAX)[3],
                         client.REPLY_PAD_MAX)
        self.assertEqual(verify(client.REPLY_PAD_MIN)[3],
                         client.REPLY_PAD_MIN)
        with self.assertRaises(ValueError):
            verify(client.REPLY_PAD_MAX + 1)
        with self.assertRaises(ValueError):
            verify(client.REPLY_PAD_MIN - 1)
        # UDP amplification cap may cut below the minimum.
        self.assertEqual(verify(0, sid=bytes(16))[3], 0)

    def test_early_accepted_only_one_means_accepted(self):
        hello_c, _ = client.build_hello(
            PSK, client.TR_TCP, client.MODE_SINGLE, os.urandom(16),
            os.urandom(32), bytes(24))
        for byte, want in ((0, 0), (1, 1), (2, 0), (255, 0)):
            eph_s = os.urandom(32)
            masked = 200 ^ int.from_bytes(eph_s[0:2], "big")
            ticket = struct.pack(">I", int(time.time())) \
                + bytes(16) + bytes(4)
            reply = (bytes((client.WIRE_VER,)) + eph_s + ticket
                     + bytes((byte,)) + masked.to_bytes(2, "big"))
            tag = hmac.new(PSK, b"specter-v4 server-hello" + hello_c
                           + reply, hashlib.sha256).digest()[:16]
            early = client.verify_reply(PSK, hello_c, b"", reply, tag)[2]
            self.assertEqual(early, want)

    def test_reply_tag_verified_before_version(self):
        # An unauthenticated reply gets the tag verdict
        # whatever its version byte claims; the version
        # is judged only after the tag verifies.
        hello_c, _ = client.build_hello(
            PSK, client.TR_TCP, client.MODE_SINGLE,
            os.urandom(16), os.urandom(32), bytes(24))
        eph_s = os.urandom(32)
        masked = 200 ^ int.from_bytes(eph_s[0:2], "big")
        ticket = struct.pack(">I", int(time.time())) \
            + bytes(16) + bytes(4)
        reply = (bytes((client.WIRE_VER + 1,)) + eph_s
                 + ticket + b"\x00"
                 + masked.to_bytes(2, "big"))
        with self.assertRaisesRegex(ValueError, "bad reply tag"):
            client.verify_reply(
                PSK, hello_c, b"", reply, bytes(16))
        tag = hmac.new(
            PSK, b"specter-v4 server-hello" + hello_c
            + reply, hashlib.sha256).digest()[:16]
        with self.assertRaisesRegex(
                ValueError, "bad reply version"):
            client.verify_reply(PSK, hello_c, b"", reply, tag)

    def test_early_ticket_clock_skew_not_fatal(self):
        # Early accepted with a minted ticket dated
        # outside the local freshness window is clock
        # disagreement: the reply verifies and early
        # stands, and the ticket is not saved. A zero
        # ticket or nonzero reserved bytes still refuse.
        hello_c, _ = client.build_hello(
            PSK, client.TR_TCP, client.MODE_SINGLE,
            os.urandom(16), os.urandom(32), bytes(24))

        def verify(ticket):
            eph_s = os.urandom(32)
            masked = 200 ^ int.from_bytes(
                eph_s[0:2], "big")
            reply = (bytes((client.WIRE_VER,)) + eph_s
                     + ticket + b"\x01"
                     + masked.to_bytes(2, "big"))
            tag = hmac.new(
                PSK, b"specter-v4 server-hello" + hello_c
                + reply, hashlib.sha256).digest()[:16]
            return client.verify_reply(
                PSK, hello_c, b"", reply, tag)

        for age in (-3600, 3600):
            ticket = struct.pack(
                ">I", int(time.time()) - age) \
                + b"\x42" * 16 + bytes(4)
            _eph, got, early, _pad = verify(ticket)
            self.assertEqual((got, early), (ticket, 1))
            self.assertFalse(client._ticket_fresh(got))
        with self.assertRaises(ValueError):
            verify(bytes(24))
        reserved = bytearray(
            struct.pack(">I", int(time.time()))
            + b"\x42" * 16 + bytes(4))
        reserved[23] = 1
        with self.assertRaises(ValueError):
            verify(bytes(reserved))


class UDPHelloTest(unittest.TestCase):
    def _session(self, psk, target):
        s = client.UDPSession(client.MODE_UDP_STREAM, target)
        s.nonce = os.urandom(16)
        s.hello_c, s.hello_tag = client.build_hello(
            psk, client.TR_UDP, s.mode, s.nonce, os.urandom(32), bytes(24))
        s.early = client.derive_early(psk, s.hello_c, s.nonce)
        return s

    def test_datagram_total_in_range_cookie_same_total(self):
        target = bytes([3]) + bytes(client.MAX_HELLO_TARGET - 1)
        for _ in range(48):
            s = self._session(os.urandom(32), target)
            pad = len(s.hello_c) - client.HELLO_FIXED
            self.assertTrue(client.HELLO_PAD_MIN <= pad
                            <= client.HELLO_PAD_MAX)
            first = s._hello_datagram()
            self.assertTrue(client.UDP_HELLO_MIN <= len(first)
                            <= client.UDP_HELLO_MAX)
            s.cookie = (int(time.time()) + 60, os.urandom(32))
            retry = s._hello_datagram()
            self.assertEqual(len(retry), len(first))

    def test_retry_variable_totals(self):
        # Totals are bounded to the accepted range truncated at
        # the hello length; arbitrary lengths are rejected.
        lo = client.UDP_HELLO_MIN
        hi = client.UDP_HELLO_MAX

        def session():
            s = client.UDPSession(client.MODE_UDP_STREAM, b"")
            s.peer = ("127.0.0.1", 43117)
            s.hello_total = hi
            s.last_hello_at = time.monotonic()
            return s

        for total in (lo, (lo + hi) // 2, hi):
            s = session()
            dg = bytearray(b"\xAB" * total)
            dg[0:16] = s.sid
            dg[16] = client.DG_RETRY
            dg[17:25] = bytes(8)
            struct.pack_into(">I", dg, 25, int(time.time()) + 60)
            s._handle_retry(bytes(dg), s.peer, 0, time.monotonic())
            self.assertIsNotNone(s.cookie, "total %d rejected" % total)
        for total, seq in ((128, 0), (lo - 1, 0), (hi + 1, 0),
                           ((lo + hi) // 2, 1)):
            s = session()
            dg = bytearray(b"\xAB" * total)
            dg[0:16] = s.sid
            dg[16] = client.DG_RETRY
            dg[17:25] = struct.pack(">Q", seq)
            struct.pack_into(">I", dg, 25, int(time.time()) + 60)
            s._handle_retry(bytes(dg), s.peer, seq, time.monotonic())
            self.assertIsNone(s.cookie,
                              "total %d seq %d accepted" % (total, seq))

    def test_overlong_target_rejected(self):
        # A target past the longest hello form must not
        # stretch the hello length distribution.
        target = bytes([3]) + bytes(client.MAX_HELLO_TARGET)
        s = self._session(os.urandom(32), target)
        with self.assertRaises(ValueError):
            s._hello_datagram()

    def test_retry_expiry_skew_boundary(self):
        # Expiry compares in whole seconds: exactly 120
        # seconds out in either direction is accepted.
        total = client.UDP_HELLO_MAX
        for delta in (-120, 120):
            s = client.UDPSession(client.MODE_UDP_STREAM, b"")
            s.peer = ("127.0.0.1", 43117)
            s.hello_total = total
            s.last_hello_at = time.monotonic()
            dg = bytearray(b"\xAB" * total)
            dg[0:16] = s.sid
            dg[16] = client.DG_RETRY
            dg[17:25] = bytes(8)
            struct.pack_into(">I", dg, 25,
                             int(time.time()) + delta)
            s._handle_retry(bytes(dg), s.peer, 0,
                            time.monotonic())
            self.assertIsNotNone(s.cookie,
                                 "delta %d rejected" % delta)

    def test_cookie_replacement_after_fair_chance(self):
        # A different cookie replaces the current one
        # only after the current cookie has had a fair
        # chance (NAT rebind), and total acceptance is
        # bounded so bogus cookies cannot starve the
        # handshake.
        total = client.UDP_HELLO_MAX
        s = client.UDPSession(client.MODE_UDP_STREAM, b"")
        s.peer = ("127.0.0.1", 43117)
        s.hello_total = total
        now = time.monotonic()
        # No hello is built or sent in this test.
        s.last_hello_at = now + 100

        def retry(cookie_byte, at):
            dg = bytearray(b"\xAB" * total)
            dg[0:16] = s.sid
            dg[16] = client.DG_RETRY
            dg[17:25] = bytes(8)
            struct.pack_into(
                ">I", dg, 25, int(time.time()) + 60)
            dg[29:61] = bytes([cookie_byte]) * 32
            s._handle_retry(bytes(dg), s.peer, 0, at)

        retry(1, now)
        self.assertEqual(s.cookie[1], bytes([1]) * 32)
        # Too soon, and too few cookie-hello writes.
        retry(2, now + 0.1)
        self.assertEqual(s.cookie[1], bytes([1]) * 32)
        s.cookie_tries = 2
        retry(2, now + 0.4)
        self.assertEqual(s.cookie[1], bytes([1]) * 32)
        # Fair chance given: the fresh cookie wins and
        # its fallback deadline restarts.
        retry(2, now + 0.6)
        self.assertEqual(s.cookie[1], bytes([2]) * 32)
        self.assertEqual(s.cookie_deadline, now + 1.6)
        self.assertEqual(s.cookie_tries, 0)
        # The same cookie again is not a replacement.
        s.cookie_tries = 2
        retry(2, now + 1.2)
        self.assertEqual(s.cookie_accepted, 2)
        # Total acceptance is bounded.
        s.cookie_accepted = 16
        s.cookie = None
        retry(3, now + 2.0)
        self.assertIsNone(s.cookie)


class HelloConcurrencyTest(unittest.TestCase):
    def _counting_seal(self):
        real = client.aead_seal
        calls = []
        lock = threading.Lock()

        def seal(key, nonce, pt, ad):
            with lock:
                calls.append(nonce)
            time.sleep(0.02)  # widen any race window
            return real(key, nonce, pt, ad)

        return calls, mock.patch.object(client, "aead_seal", seal)

    def _run_concurrent(self, fn, n=16):
        barrier = threading.Barrier(n)
        results, errors = [], []

        def worker():
            try:
                barrier.wait(timeout=5)
                results.append(fn())
            except BaseException as e:  # noqa: BLE001 - reported below
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertFalse(any(t.is_alive() for t in threads),
                         "deadlock: worker still running")
        self.assertEqual(errors, [])
        return results

    def test_concurrent_first_hello_seals_once(self):
        s = make_udp_session()
        calls, patcher = self._counting_seal()
        with patcher:
            results = self._run_concurrent(s._hello_datagram)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(hello_seq(s, results[0]), 0)

    def test_concurrent_cookie_hello_seals_once(self):
        s = make_udp_session()
        first = s._hello_datagram()
        s.cookie = (int(time.time()) + 60, bytes([7]) * 32)
        calls, patcher = self._counting_seal()
        with patcher:
            results = self._run_concurrent(s._hello_datagram)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(hello_seq(s, results[0]), 1)
        self.assertEqual(len(results[0]), len(first))
        # Dropping the cookie returns the original seq-0 bytes.
        s.cookie = None
        self.assertEqual(s._hello_datagram(), first)

    def test_cookie_flip_mid_build_does_not_poison_cache(self):
        # Even if cookie state changed mid-seal, the datagram is
        # cached under the form it was built for.
        s = make_udp_session()
        real_pad = client.shaped_pad
        flipped = []

        def pad(n, ones):
            if not flipped:
                flipped.append(True)
                s.cookie = (int(time.time()) + 60, bytes([9]) * 32)
            return real_pad(n, ones)

        with mock.patch.object(client, "shaped_pad", pad):
            dg0 = s._hello_datagram()
        self.assertEqual(hello_seq(s, dg0), 0)
        self.assertIsNone(s._hello_dg1)
        dg1 = s._hello_datagram()  # cookie now set
        self.assertEqual(hello_seq(s, dg1), 1)
        self.assertEqual(len(dg1), len(dg0))
        s.cookie = None
        self.assertEqual(s._hello_datagram(), dg0)

    def test_failed_build_caches_nothing_and_retries(self):
        s = make_udp_session()
        with mock.patch.object(client, "aead_seal",
                               side_effect=ValueError("boom")):
            with self.assertRaises(ValueError):
                s._hello_datagram()
        self.assertIsNone(s._hello_dg0)
        self.assertIsNone(s.hello_total)  # redrawn on retry
        dg0 = s._hello_datagram()
        self.assertEqual(hello_seq(s, dg0), 0)
        total = s.hello_total
        s.cookie = (int(time.time()) + 60, bytes([3]) * 32)
        with mock.patch.object(client, "aead_seal",
                               side_effect=ValueError("boom")):
            with self.assertRaises(ValueError):
                s._hello_datagram()
        self.assertIsNone(s._hello_dg1)
        self.assertEqual(s.hello_total, total)  # tied to dg0
        dg1 = s._hello_datagram()
        self.assertEqual(hello_seq(s, dg1), 1)
        self.assertEqual(len(dg1), len(dg0))

    def test_concurrent_send_and_retry_wire_order(self):
        s = make_udp_session()
        s.peer = ("127.0.0.1", 43117)
        sent = []
        sent_lock = threading.Lock()

        class FakeSock:
            def sendto(self, dg, addr):
                time.sleep(0.001)
                with sent_lock:
                    sent.append(dg)
                return len(dg)

        s.sock = FakeSock()
        s._send_hello()  # establishes hello_total
        s.last_hello_at = time.monotonic() - 1
        retry = bytearray(b"\xAB" * s.hello_total)
        retry[0:16] = s.sid
        retry[16] = client.DG_RETRY
        retry[17:25] = bytes(8)
        struct.pack_into(">I", retry, 25, int(time.time()) + 60)
        calls, patcher = self._counting_seal()
        with patcher:
            def work(i):
                if i == 0:
                    s._handle_retry(bytes(retry), s.peer, 0,
                                    time.monotonic())
                else:
                    s._send_hello()
            barrier = threading.Barrier(16)
            errors = []

            def worker(i):
                try:
                    barrier.wait(timeout=5)
                    work(i)
                except BaseException as e:  # noqa: BLE001
                    errors.append(e)

            threads = [threading.Thread(target=worker, args=(i,))
                       for i in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            self.assertFalse(any(t.is_alive() for t in threads))
            self.assertEqual(errors, [])
            s._send_hello()  # ensure the cookie form went out
        seqs = [hello_seq(s, dg) for dg in sent]
        self.assertIn(1, seqs)
        # No seq-0 hello lands after the first cookie hello, each
        # form is byte-identical, and seq 1 was sealed once.
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(len({dg for dg in sent
                              if hello_seq(s, dg) == 0}), 1)
        self.assertEqual(len({dg for dg in sent
                              if hello_seq(s, dg) == 1}), 1)
        self.assertEqual(len(calls), 1)


class ConfigMigrationTest(unittest.TestCase):
    def _write(self, content):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        self.addCleanup(os.unlink, path)
        return path

    def _clean_env(self):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("SPECTER_")}
        return mock.patch.dict(os.environ, env, clear=True)

    def test_v3_config_migrates_on_load(self):
        old = {"mux": "off", "psk": "ab" * 32,
               "server": "198.51.100.7", "transport": "udp"}
        path = self._write(json.dumps(old))
        with self._clean_env():
            cfg = client.load_config([path])
        self.assertEqual(cfg.transport, "udp")
        with open(path, encoding="utf-8") as f:
            fields = json.load(f)
        for key in client._CONFIG_DEFAULTS:
            self.assertIn(key, fields)
        for key, value in old.items():
            self.assertEqual(fields[key], value)
        self.assertEqual(fields["port"], 43117)
        self.assertEqual(fields["socks_listen"], "127.0.0.1:10867")

    def test_complete_config_untouched(self):
        complete = {"server": "203.0.113.10", "port": 43117,
                    "psk": "ab" * 32, "transport": "auto", "mux": "off",
                    "mux_trunks": 4, "early_reply": False,
                    "socks_listen": "127.0.0.1:10867", "socks_user": "",
                    "socks_pass": "", "allow_insecure_bind": False,
                    "server_ip": "", "idle_timeout_sec": 180,
                    "udp_mbps": 400, "udp_cc": "delay"}
        content = json.dumps(complete, separators=(",", ":"))
        path = self._write(content)
        self.assertFalse(client._migrate_config(path, complete))
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    def test_values_preserved(self):
        old = {"server": "198.51.100.7", "psk": "cd" * 32, "port": 12345,
               "udp_mbps": 12.5, "socks_user": "alice",
               "early_reply": True}
        path = self._write(json.dumps(old))
        self.assertTrue(client._migrate_config(path, dict(old)))
        with open(path, encoding="utf-8") as f:
            fields = json.load(f)
        for key, value in old.items():
            self.assertEqual(fields[key], value)

    def test_migration_symlink_and_stale(self):
        old = {"server": "203.0.113.10", "psk": "ab" * 32}
        target = self._write(json.dumps(old))
        link = target + ".link"
        os.symlink(target, link)
        self.assertTrue(client._migrate_config(link, dict(old)))
        self.assertTrue(os.path.islink(link))
        with open(target, encoding="utf-8") as f:
            self.assertIn("mux", json.load(f))
        # A file changed since it was read is never clobbered.
        stale = {"server": "203.0.113.11", "psk": "cd" * 32}
        path = self._write(json.dumps(old))
        with self.assertRaises(OSError):
            client._migrate_config(path, stale)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f), old)

    def test_shared_mux_semantics(self):
        # mux=on (Go client value) and a missing mux both load
        # here as single-stream; migration writes "auto", which
        # the Go client reads as mux on.
        for body in ({"mux": "on"}, {}):
            cfg_body = {"server": "198.51.100.7", "psk": "ab" * 32}
            cfg_body.update(body)
            path = self._write(json.dumps(cfg_body))
            with self._clean_env():
                cfg = client.load_config([path])
            self.assertIn(cfg.mux, ("on", "auto"))
            with open(path, encoding="utf-8") as f:
                fields = json.load(f)
            self.assertIn(fields["mux"], ("on", "auto"))

    def test_hello_retransmit_byte_identical(self):
        s = client.UDPSession(client.MODE_UDP_STREAM, b"\x03\x04a.b\x00P")
        s.nonce = os.urandom(16)
        s.hello_c, s.hello_tag = client.build_hello(
            PSK, client.TR_UDP, s.mode, s.nonce, os.urandom(32),
            bytes(24))
        s.early = client.derive_early(PSK, s.hello_c, s.nonce)
        first = s._hello_datagram()
        for _ in range(4):
            self.assertEqual(s._hello_datagram(), first)
        s.cookie = (int(time.time()) + 60, bytes([1]) * 32)
        retry_a = s._hello_datagram()
        s.cookie = (int(time.time()) + 61, bytes([2]) * 32)
        retry_b = s._hello_datagram()
        self.assertEqual(retry_a[:-36], retry_b[:-36])
        s.cookie = None
        self.assertEqual(s._hello_datagram(), first)

    def test_null_values_normalize_once_then_untouched(self):
        body = {"server": "198.51.100.7", "psk": "ab" * 32,
                "port": None, "transport": None, "mux": None,
                "mux_trunks": None, "early_reply": None,
                "socks_listen": None, "socks_user": None,
                "socks_pass": None, "allow_insecure_bind": None,
                "server_ip": None, "idle_timeout_sec": None,
                "udp_mbps": None, "udp_cc": None}
        path = self._write(json.dumps(body))
        with self._clean_env():
            cfg = client.load_config([path])
        self.assertEqual(cfg.port, 43117)
        self.assertEqual(cfg.transport, "auto")
        self.assertFalse(cfg.allow_insecure_bind)
        with open(path, encoding="utf-8") as f:
            fields = json.load(f)
        for key, default in client._CONFIG_DEFAULTS.items():
            self.assertEqual(fields[key], default, key)
        with open(path, "rb") as f:
            content = f.read()
        mtime = os.stat(path).st_mtime_ns
        # Second startup: complete file, no rewrite, no warning
        # path taken (migration reports nothing to do).
        self.assertFalse(client._migrate_config(path, fields))
        with self._clean_env():
            client.load_config([path])
        with open(path, "rb") as f:
            self.assertEqual(f.read(), content)
        self.assertEqual(os.stat(path).st_mtime_ns, mtime)

    def test_invalid_values_fatal_and_file_preserved(self):
        # Explicit zero, empty or wrong-typed values are errors,
        # never silently replaced by a default, and the file is
        # left exactly as written.
        base = {"server": "203.0.113.10", "psk": "ab" * 32}
        bad = [
            {"port": 0}, {"port": False}, {"port": 65536},
            {"mux_trunks": 0}, {"mux_trunks": False},
            {"idle_timeout_sec": 0}, {"idle_timeout_sec": False},
            {"udp_mbps": 0}, {"udp_mbps": False},
            {"transport": ""}, {"transport": 123},
            {"mux": ""}, {"mux": "bogus"},
            {"socks_listen": ""}, {"socks_listen": "no-port"},
            {"udp_cc": ""}, {"udp_cc": "bogus"},
            {"early_reply": 0}, {"early_reply": "yes"},
            {"allow_insecure_bind": 1},
            {"server_ip": "not-an-ip"},
            {"socks_user": "alice"},  # pass missing
            {"socks_pass": "secret"},  # user missing
            {"server": None}, {"psk": None},
        ]
        for extra in bad:
            with self.subTest(extra=extra):
                body = dict(base)
                body.update(extra)
                content = json.dumps(body)
                path = self._write(content)
                with self._clean_env():
                    with self.assertRaises(SystemExit):
                        client.load_config([path])
                with open(path, encoding="utf-8") as f:
                    self.assertEqual(f.read(), content)

    def test_migration_temp_owner_only_and_mode_capped(self):
        old = {"server": "203.0.113.10", "psk": "ab" * 32}
        path = self._write(json.dumps(old))
        os.chmod(path, 0o640)
        seen = {}
        real_replace = os.replace

        def replace(src, dst, **kw):
            seen["temp_mode"] = stat.S_IMODE(os.stat(
                src, dir_fd=kw.get("src_dir_fd")).st_mode)
            return real_replace(src, dst, **kw)

        with mock.patch.object(client.os, "replace", replace):
            self.assertTrue(client._migrate_config(path, dict(old)))
        # The temp file holding the PSK was owner-only at rename
        # time; the final mode is capped owner-only, set on the
        # temp fd before rename, never by pathname after it.
        self.assertEqual(seen["temp_mode"], 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_migration_socks_credential_over_255_refused(self):
        # A credential over the one-byte SOCKS5 length
        # limit can never be presented; migration leaves
        # the file byte-identical instead of carrying it
        # forward, even though an environment override
        # could mask it for one start.
        old = {"server": "203.0.113.10", "psk": "ab" * 32,
               "socks_user": "u" * 256,
               "socks_pass": "secret"}
        content = json.dumps(old)
        path = self._write(content)
        with self.assertRaises(OSError):
            client._migrate_config(path, dict(old))
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    @unittest.skipIf(os.name == "nt", "dir_fd rename is Unix")
    def test_migration_moved_temp_scrubbed(self):
        # A temp file moved to another name before
        # publish is emptied by descriptor in cleanup,
        # so its PSK bytes do not survive wherever it
        # went, and the original config is untouched.
        old = {"server": "203.0.113.10", "psk": "ab" * 32}
        content = json.dumps(old)
        path = self._write(content)
        moved = os.path.join(os.path.dirname(path), "moved.tmp")

        def replace(src, dst, **kw):
            os.rename(src, "moved.tmp",
                      src_dir_fd=kw.get("src_dir_fd"),
                      dst_dir_fd=kw.get("dst_dir_fd"))
            raise OSError("publish failed")

        with mock.patch.object(client.os, "replace", replace):
            with self.assertRaises(OSError):
                client._migrate_config(path, dict(old))
        self.assertEqual(os.path.getsize(moved), 0)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    def test_migration_concurrent_edit_not_clobbered(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            old = {"server": "203.0.113.10", "psk": "ab" * 32}
            with open(path, "w", encoding="utf-8") as f:
                f.write(json.dumps(old))
            edited = json.dumps({"server": "198.51.100.9",
                                 "psk": "cd" * 32})
            real_dump = json.dump

            def dump(obj, f, **kw):
                # A concurrent edit lands after the stale check,
                # while the temp file is being written.
                with open(path, "w", encoding="utf-8") as g:
                    g.write(edited)
                st = os.stat(path)
                os.utime(path, ns=(st.st_atime_ns,
                                   st.st_mtime_ns + 1000000))
                return real_dump(obj, f, **kw)

            with mock.patch.object(client.json, "dump", dump):
                with self.assertRaises(OSError):
                    client._migrate_config(path, dict(old))
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), edited)
            self.assertEqual(os.listdir(d), ["config.json"])

    def test_parse_error_never_overwritten(self):
        broken = '{"server": '
        path = self._write(broken)
        with self._clean_env():
            with self.assertRaises(SystemExit):
                client.load_config([path])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), broken)

    def test_duplicate_keys_fatal_and_file_preserved(self):
        # Duplicate keys are refused, never resolved last-wins,
        # even when an environment override would mask the
        # duplicated key; the file is left byte-identical.
        content = ('{"server": "203.0.113.10", "psk": "%s", '
                   '"port": 43117, "port": 43118}' % ("ab" * 32))
        path = self._write(content)
        with self._clean_env():
            with mock.patch.dict(os.environ,
                                 {"SPECTER_PORT": "43119"}):
                with self.assertRaises(SystemExit):
                    client.load_config([path])
        with open(path, "rb") as f:
            self.assertEqual(f.read(), content.encode())

    def test_strict_config_env_validated(self):
        # A security knob set to anything but 0 or 1 is fatal,
        # never a silent disable.
        path = self._write(json.dumps(
            {"server": "203.0.113.10", "psk": "ab" * 32}))
        for value in ("", "true", "yes", "2"):
            with self._clean_env():
                with mock.patch.dict(
                        os.environ,
                        {"SPECTER_STRICT_CONFIG": value}):
                    with self.assertRaises(SystemExit):
                        client.load_config([path])

    def test_deeply_nested_config_is_config_error(self):
        # Deeply nested JSON exhausts the parser stack; it
        # must surface as a config error with the file left
        # untouched, never as a RecursionError crash.
        content = ('{"server": ' + "[" * 5000 + "]" * 5000
                   + ', "psk": "%s"}' % ("ab" * 32))
        path = self._write(content)
        with self._clean_env():
            with self.assertRaises(SystemExit):
                client.load_config([path])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)
        with self.assertRaises(OSError):
            client._migrate_config(path, {})
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    def test_windows_device_paths_rejected(self):
        for path in (r"\\.\pipe\evil", r"\\?\pipe\evil",
                     r"\??\pipe\evil", r"C:\dir\NUL",
                     r"C:\dir\com1.json", r"config.json:stream",
                     "CON",
                     # UNC named-pipe shares, every host form
                     r"\\localhost\pipe\evil",
                     r"\\LOCALHOST\PIPE\evil",
                     "//localhost/pipe/evil",
                     r"\\127.0.0.1\pipe\evil",
                     r"\\server\pipe\evil",
                     r"\\localhost\pipe.\evil",
                     r"\\localhost\IPC$\evil",
                     r"\\?\UNC\localhost\pipe\evil",
                     r"\\?\GLOBALROOT\Device\NamedPipe\evil",
                     # Console devices, extensions and streams
                     r"C:\dir\CONIN$", r"C:\dir\conout$.txt",
                     r"C:\dir\CONIN$::$DATA", "CONIN$", "conout$",
                     r"C:\CONIN$\config.json",
                     r"C:\dir\COM0", "C:\\dir\\COM¹",
                     r"C:\dir:stream\config.json",
                     r"C:config.json",
                     r"\\server\share\CONIN$",
                     r"\\?\C:\dir\AUX"):
            with self.assertRaises(OSError, msg=path):
                client._reject_windows_device_path(path)
        for path in (r"C:\dir\config.json",
                     r"C:\pipe\config.json",
                     r"\\server\share\config.json",
                     r"\\localhost\C$\dir\config.json",
                     r"\\?\C:\dir\config.json",
                     r"\\?\UNC\server\share\config.json",
                     r"C:\dir\console.json",
                     "config.json"):
            client._reject_windows_device_path(path)

    def test_oversized_config_refused_and_preserved(self):
        # The config read is bounded at the same limit as the
        # Go client, at load and at migration re-read.
        body = {"server": "203.0.113.10", "psk": "ab" * 32,
                "socks_user": "x" * (client._CONFIG_MAX_BYTES)}
        content = json.dumps(body)
        path = self._write(content)
        with self._clean_env():
            with self.assertRaises(SystemExit):
                client.load_config([path])
        with self.assertRaises(OSError):
            client._migrate_config(path, {"server": "x"})
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    def test_dangling_symlink_config_refused(self):
        # A dangling link is a present but unreadable config,
        # never a missing one replaced with a dummy.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            missing = os.path.join(d, "missing.json")
            try:
                os.symlink(missing, path)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self._clean_env():
                with self.assertRaises(SystemExit):
                    client.load_config([path])
            self.assertFalse(os.path.exists(missing))
            self.assertTrue(os.path.islink(path))

    def test_migration_failure_leaks_no_fd(self):
        # A failure after the temp file is created closes
        # its fd and removes the temp file.
        old = {"server": "203.0.113.10", "psk": "ab" * 32}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write(json.dumps(old))

            def fd_count():
                return len(os.listdir("/proc/self/fd"))

            if not os.path.isdir("/proc/self/fd"):
                self.skipTest("no /proc/self/fd")
            before = fd_count()
            with mock.patch.object(
                    client.os, "fdopen",
                    side_effect=OSError("fdopen failed")):
                with self.assertRaises(OSError):
                    client._migrate_config(path, dict(old))
            self.assertEqual(fd_count(), before)
            self.assertEqual(os.listdir(d), ["config.json"])
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), old)

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_strict_config_broad_mode_fatal(self):
        path = self._write(json.dumps(
            {"server": "203.0.113.10", "psk": "ab" * 32}))
        os.chmod(path, 0o644)
        self.assertTrue(client._config_broadly_readable(path))
        with self._clean_env():
            with mock.patch.dict(
                    os.environ, {"SPECTER_STRICT_CONFIG": "1"}):
                with self.assertRaises(SystemExit):
                    client.load_config([path])
        os.chmod(path, 0o600)
        self.assertFalse(client._config_broadly_readable(path))

    def test_dacl_broadly_readable_parse(self):
        def sid_bytes(*parts):
            # revision, count, authority (6 bytes BE), RIDs
            out = bytes((1, len(parts) - 2)) \
                + parts[1].to_bytes(6, "big")
            for rid in parts[2:]:
                out += rid.to_bytes(4, "little")
            return out

        everyone = sid_bytes(1, 1, 0)
        user = sid_bytes(1, 5, 21, 1, 2, 3, 1001)
        other = sid_bytes(1, 5, 21, 1, 2, 3, 1002)
        me = "S-1-5-21-1-2-3-1001"

        def descriptor(aces, present=True, owner=user):
            acl = struct.pack("<BBHHH", 2, 0, 8 + sum(
                len(a) for a in aces), len(aces), 0) \
                + b"".join(aces)
            header = struct.pack(
                "<BBHIIII", 1, 0, 0x8004 if present else 0x8000,
                20, 0, 0, 20 + len(owner) if present else 0)
            return header + owner + acl

        def ace(ace_type, mask, sid, flags=0):
            body = struct.pack("<I", mask) + sid
            return struct.pack("<BBH", ace_type, flags,
                               4 + len(body)) + body

        broad = client._sd_broadly_accessible
        self.assertTrue(broad(
            descriptor([ace(0, 0x1, everyone)]), me))
        self.assertFalse(broad(
            descriptor([ace(0, 0x10000000, user)]), me))
        self.assertFalse(broad(
            descriptor([ace(1, 0x10000000, everyone)]), me))
        # Write, WRITE_DAC and WRITE_OWNER grants count,
        # to broad groups and to a specific other user.
        for mask in (0x2, 0x40000, 0x80000, 0x10000):
            self.assertTrue(broad(
                descriptor([ace(0, mask, everyone)]), me))
            self.assertTrue(broad(
                descriptor([ace(0, mask, other)]), me))
        # Another owner can rewrite the DACL whatever it
        # says; a privileged owner cannot widen access.
        self.assertTrue(broad(
            descriptor([ace(0, 0x10000000, user)],
                       owner=other), me))
        self.assertFalse(broad(
            descriptor([ace(0, 0x10000000, user)],
                       owner=sid_bytes(1, 5, 32, 544)), me))
        # Parent and ancestor kinds use their own masks.
        self.assertTrue(broad(
            descriptor([ace(0, 0x2, everyone)]), me,
            client._ACE_PARENT))
        self.assertFalse(broad(
            descriptor([ace(0, 0x1, everyone)]), me,
            client._ACE_PARENT))
        self.assertFalse(broad(
            descriptor([ace(0, 0x4, everyone)]), me,
            client._ACE_ANCESTOR))
        self.assertTrue(broad(
            descriptor([ace(0, 0x40, other)]), me,
            client._ACE_ANCESTOR))
        # Write access on a link retargets it, so it is
        # broad for the link kind even though the same
        # grant on an ancestor directory is not; read
        # access on a link reaches nothing.
        self.assertFalse(broad(
            descriptor([ace(0, 0x2, everyone)]), me,
            client._ACE_ANCESTOR))
        for mask in (0x2, 0x4, 0x10, 0x100, 0x40000000,
                     0x10000):
            self.assertTrue(broad(
                descriptor([ace(0, mask, other)]), me,
                client._ACE_LINK))
        self.assertFalse(broad(
            descriptor([ace(0, 0x1, everyone)]), me,
            client._ACE_LINK))
        # The owner SID is read within descriptor bounds.
        self.assertEqual(
            client._sd_owner_sid(descriptor([])), me)
        self.assertIsNone(client._sd_owner_sid(b"\x01\x00"))
        # Inherit-only entries do not apply to the object.
        self.assertFalse(broad(
            descriptor([ace(0, 0x10000000, everyone,
                            flags=0x8)]), me))
        # No DACL at all grants everyone full access.
        self.assertTrue(broad(
            descriptor([], present=False), me))
        with self.assertRaises(ValueError):
            broad(b"\x01\x00", me)
        # A SID spilling past its ACE into the next entry
        # is unidentified, hence insecure, never parsed
        # from the neighbouring bytes.
        truncated = struct.pack(
            "<BBH", 0, 0, 12) + struct.pack("<I", 0x1) \
            + user[:4]
        self.assertTrue(broad(
            descriptor([truncated, ace(0, 0x1, user)]), me))
        # An entry type whose semantics are unknown is
        # not a free pass: with a relevant mask it is
        # broad whoever it names, with an empty mask it
        # grants nothing, and inherit-only still does
        # not apply to the object. Known deny, audit and
        # label entries grant nothing themselves.
        self.assertTrue(broad(
            descriptor([ace(99, 0x1, user)]), me))
        self.assertTrue(broad(
            descriptor([ace(4, 0x1, user)]), me))
        self.assertFalse(broad(
            descriptor([ace(99, 0, everyone)]), me))
        self.assertFalse(broad(
            descriptor([ace(99, 0x1, everyone,
                            flags=0x8)]), me))
        for ace_type in (1, 2, 6, 10, 12, 17, 18, 19,
                         20, 21):
            self.assertFalse(broad(
                descriptor([ace(ace_type, 0x10000000,
                                everyone)]), me))
        # An empty entry, too short to hold a SID, is an
        # unidentified trustee when its mask grants and
        # nothing when it does not.
        def empty_ace(ace_type, mask):
            return struct.pack("<BBHI", ace_type, 0, 8, mask)

        self.assertTrue(broad(
            descriptor([empty_ace(0, 0x1)]), me))
        self.assertTrue(broad(
            descriptor([empty_ace(99, 0x1)]), me))
        self.assertFalse(broad(
            descriptor([empty_ace(0, 0)]), me))
        self.assertFalse(broad(
            descriptor([empty_ace(99, 0)]), me))
        # Object-entry flag bits beyond the GUID-presence
        # bits leave the trustee unidentified rather than
        # parsed from the wrong offset.
        object_ace = struct.pack(
            "<BBHII", 5, 0, 12 + len(user), 0x1, 0x4) + user
        self.assertTrue(broad(descriptor([object_ace]), me))

    def test_mandatory_label_broad_access(self):
        # A mandatory label below medium, or without the
        # no-write-up policy, is broad; the implicit
        # medium label and explicit medium or higher
        # labels with the policy pass. Malformed or
        # unexpected SACL entries fail closed as broad.
        def sid_bytes(revision, authority, *rids):
            out = bytes((revision, len(rids))) \
                + authority.to_bytes(6, "big")
            for rid in rids:
                out += rid.to_bytes(4, "little")
            return out

        user = sid_bytes(1, 5, 21, 1, 2, 3, 1001)
        me = "S-1-5-21-1-2-3-1001"

        def ace(ace_type, mask, sid, flags=0):
            body = struct.pack("<I", mask) + sid
            return struct.pack(
                "<BBH", ace_type, flags, 4 + len(body)) + body

        def label(mask, rid, flags=0):
            return ace(17, mask, sid_bytes(1, 16, rid), flags)

        def acl(aces, count=None, size=None):
            body = b"".join(aces)
            return struct.pack(
                "<BBHHH", 2, 0,
                8 + len(body) if size is None else size,
                len(aces) if count is None else count, 0) + body

        def descriptor(sacl=None, sacl_offset=None):
            dacl = acl([ace(0, 0x10000000, user)])
            control = 0x8004 | (0x0010 if sacl is not None
                                else 0)
            if sacl_offset is None:
                sacl_offset = 20 + len(user) + len(dacl) \
                    if sacl is not None else 0
            header = struct.pack(
                "<BBHIIII", 1, 0, control, 20, 0, sacl_offset,
                20 + len(user))
            return header + user + dacl + (sacl or b"")

        no_write_up = client._LABEL_NO_WRITE_UP
        no_read_up = client._LABEL_NO_READ_UP
        no_execute_up = client._LABEL_NO_EXECUTE_UP
        many_rids = bytes((1, 16)) + (16).to_bytes(6, "big") \
            + (8192).to_bytes(4, "little") + b"\x00" * 60
        cases = [
            ("absent", descriptor(), False),
            ("present empty", descriptor(acl([])), False),
            ("medium", descriptor(acl([
                label(no_write_up, 8192)])), False),
            ("medium no read up", descriptor(acl([
                label(no_write_up | no_read_up, 8192)])),
             False),
            ("medium all policies", descriptor(acl([
                label(no_write_up | no_read_up
                      | no_execute_up, 8192)])), False),
            ("high", descriptor(acl([
                label(no_write_up, 12288)])), False),
            ("low", descriptor(acl([
                label(no_write_up, 4096)])), True),
            ("just below medium", descriptor(acl([
                label(no_write_up, 8191)])), True),
            ("untrusted", descriptor(acl([
                label(no_write_up, 0)])), True),
            ("medium no policy", descriptor(acl([
                label(0, 8192)])), True),
            ("medium read policy only", descriptor(acl([
                label(no_read_up, 8192)])), True),
            ("medium execute policy only", descriptor(acl([
                label(no_execute_up, 8192)])), True),
            ("unknown policy bit", descriptor(acl([
                label(no_write_up | 0x8, 8192)])), True),
            ("not an integrity sid", descriptor(acl([
                ace(17, no_write_up,
                    sid_bytes(1, 5, 18))])), True),
            ("extra rid", descriptor(acl([
                ace(17, no_write_up,
                    sid_bytes(1, 16, 8192, 1))])), True),
            ("no rid", descriptor(acl([
                ace(17, no_write_up,
                    sid_bytes(1, 16))])), True),
            ("bad revision", descriptor(acl([
                ace(17, no_write_up,
                    sid_bytes(2, 16, 8192))])), True),
            ("too many subauthorities", descriptor(acl([
                ace(17, no_write_up, many_rids)])), True),
            ("truncated sid", descriptor(acl([
                struct.pack("<BBHI", 17, 0, 12, no_write_up)
                + sid_bytes(1, 16, 8192)[:4]])), True),
            ("empty label entry", descriptor(acl([
                struct.pack("<BBHI", 17, 0, 8, no_write_up)])),
             True),
            ("non label entry", descriptor(acl([
                ace(2, 0, user)])), True),
            ("inherit only non label", descriptor(acl([
                ace(2, 0, user, flags=0x8)])), True),
            ("two labels", descriptor(acl([
                label(no_write_up, 8192),
                label(no_write_up, 8192)])), True),
            ("inherit only low", descriptor(acl([
                label(no_write_up, 4096, flags=0x8)])), False),
            ("medium plus inherit only low",
             descriptor(acl([
                 label(no_write_up, 8192),
                 label(no_write_up, 4096, flags=0x8)])),
             False),
            ("inherit only malformed", descriptor(acl([
                struct.pack("<BBHI", 17, 0x8, 8,
                            no_write_up)])), True),
            ("ace size past acl", descriptor(acl([
                struct.pack("<BBHI", 17, 0, 100, no_write_up)
                + sid_bytes(1, 16, 8192)])), True),
            ("ace count past acl", descriptor(acl(
                [label(no_write_up, 8192)], count=2)), True),
            ("acl size past descriptor", descriptor(acl(
                [label(no_write_up, 8192)], size=999)), True),
            ("acl size too small", descriptor(acl(
                [label(no_write_up, 8192)], size=4)), True),
            ("sacl offset past descriptor", descriptor(
                acl([label(no_write_up, 8192)]),
                sacl_offset=9999), True),
        ]
        for name, sd, want in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    client._sd_broadly_accessible(sd, me), want)
        # The handle verdict queries the label alongside
        # the owner and DACL, so a low label on an
        # otherwise owner-only file is broad.
        queries = []

        def sd_bytes(handle, info):
            queries.append(info)
            return descriptor(acl([label(no_write_up, 4096)]))

        with mock.patch.object(
                client, "_win_file_attributes",
                return_value=mock.Mock(links=1)), \
                mock.patch.object(
                    client, "_win_sd_bytes", sd_bytes):
            self.assertTrue(client._win_handle_broadly_accessible(
                7, client._ACE_FILE, me))
        self.assertEqual(queries, [0x1 | 0x4 | 0x10])
        with mock.patch.object(
                client, "_win_file_attributes",
                return_value=mock.Mock(links=1)), \
                mock.patch.object(
                    client, "_win_sd_bytes",
                    return_value=descriptor()):
            self.assertFalse(
                client._win_handle_broadly_accessible(
                    7, client._ACE_FILE, me))

    def test_traversal_intermediate_junction_to_pipe(self):
        # An intermediate junction to a UNC pipe share is
        # refused before the pipe path is ever opened.
        cases = [
            (r"C:\dir\link\config.json",
             {r"C:\dir\link": r"\\host\pipe\evil"}),
            (r"\\server\share\link\config.json",
             {r"\\server\share\link":
              r"\\server\share\..\pipe\evil"}),
            (r"\\server\share\dir\link\config.json",
             {r"\\server\share\dir\link":
              r"..\..\pipe\evil"}),
            (r"C:\dir\config.json",
             {r"C:\dir\config.json": r"\\host\IPC$\evil"}),
        ]
        for path, links in cases:
            opened = []
            roots = []

            def open_root(root):
                roots.append(root)
                return root

            def open_component(parent, prefix, comp, final):
                candidate = prefix + comp
                opened.append(candidate)
                if candidate in links:
                    return {"handle": candidate,
                            "reparse": True,
                            "directory": True,
                            "target": links[candidate]}
                return {"handle": candidate,
                        "reparse": False,
                        "directory": not final}

            ops = {"open_root": open_root,
                   "open_component": open_component,
                   "close": lambda handle: None}
            with self.assertRaises(OSError, msg=path):
                client._traverse_windows_path(
                    path, "C:\\", True, ops)
            for candidate in opened + roots:
                self.assertNotIn("\\pipe\\", candidate.lower())
                self.assertNotIn("\\ipc$\\", candidate.lower())

    def test_traversal_intermediate_junction_resolves(self):
        # A junction to a UNC share is refused before its
        # root is opened: following a planted link must
        # not contact an SMB server the user never named.
        links = {r"C:\link": r"\\server\share\real"}
        roots = []

        def open_component(parent, prefix, comp, final):
            candidate = prefix + comp
            if candidate in links:
                return {"handle": candidate, "reparse": True,
                        "directory": True,
                        "target": links[candidate]}
            return {"handle": candidate, "reparse": False,
                    "directory": not final}

        def open_root(root):
            roots.append(root)
            return root

        ops = {"open_root": open_root,
               "open_component": open_component,
               "close": lambda handle: None}
        with self.assertRaises(OSError):
            client._traverse_windows_path(
                r"C:\link\config.json", "C:\\", True, ops)
        self.assertFalse(any(
            root.lower().startswith("\\\\server\\")
            for root in roots))

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_parent_writable_config_broad(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o700)
            path = os.path.join(d, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write(json.dumps(
                    {"server": "203.0.113.10",
                     "psk": "ab" * 32}))
            os.chmod(path, 0o600)
            self.assertFalse(
                client._config_broadly_accessible(path))
            os.chmod(d, 0o770)
            self.assertTrue(
                client._config_broadly_accessible(path))
            with self._clean_env():
                with mock.patch.dict(
                        os.environ,
                        {"SPECTER_STRICT_CONFIG": "1"}):
                    with self.assertRaises(SystemExit):
                        client.load_config([path])

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_dummy_config_restricted(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            wrote, err = client._create_dummy_config(
                path, b"{}\n")
            self.assertTrue(wrote)
            self.assertIsNone(err)
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with self.assertRaises(OSError):
                client._create_dummy_config(path, b"other")
            with open(path, "rb") as f:
                self.assertEqual(f.read(), b"{}\n")

    @unittest.skipIf(os.name == "nt",
                     "sticky directory semantics are Unix")
    def test_dummy_preplanted_sticky_refused(self):
        # A pre-planted dummy config in a sticky directory
        # is refused untouched, never overwritten.
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o777 | stat.S_ISVTX)
            try:
                path = os.path.join(d, "config.json")
                with open(path, "wb") as f:
                    f.write(b"planted")
                os.chmod(path, 0o666)
                with self.assertRaises(OSError):
                    client._create_dummy_config(
                        path, b"{}\n")
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), b"planted")
            finally:
                os.chmod(d, 0o700)

    def test_long_path_literal_identity(self):
        # A long-path component with a trailing dot or
        # space is a distinct entry; the candidate opened
        # must carry the long prefix and the literal name,
        # never the normalized sibling. An ordinary path
        # normalizes the way Win32 does.
        def walk(path):
            opened = []

            def open_component(parent, prefix, comp, final):
                candidate = prefix + comp
                opened.append(candidate)
                return {"handle": candidate, "reparse": False,
                        "directory": not final}

            ops = {"open_root": lambda root: "root:" + root,
                   "open_component": open_component,
                   "close": lambda handle: None}
            res = client._traverse_windows_path(
                path, "C:\\", True, ops)
            return opened, res

        opened, res = walk(r"\\?\C:\dir.\config.json.")
        self.assertEqual(opened, [r"\\?\C:\dir.",
                                  r"\\?\C:\dir.\config.json."])
        self.assertEqual(res["resolved"],
                         r"\\?\C:\dir.\config.json.")
        opened, res = walk(r"\\?\UNC\server\share\dir \config.json")
        self.assertEqual(
            opened[-1],
            r"\\?\UNC\server\share\dir \config.json")
        opened, res = walk(r"C:\dir.\config.json.")
        self.assertEqual(opened, [r"C:\dir", r"C:\dir\config.json"])
        # An ordinary UNC server name normalizes like
        # the share and the components: a trailing dot
        # or space there does not switch the root to
        # long-path form. The long-path form keeps both
        # names literal.
        opened, res = walk(r"\\server.\share.\config.json")
        self.assertEqual(
            opened, [r"\\server\share\config.json"])
        self.assertEqual(res["resolved"],
                         r"\\server\share\config.json")
        opened, res = walk(r"\\server \share\config.json")
        self.assertEqual(opened, [r"\\server\share\config.json"])
        opened, res = walk(
            r"\\?\UNC\server.\share.\config.json")
        self.assertEqual(
            opened, [r"\\?\UNC\server.\share.\config.json"])
        self.assertEqual(
            res["resolved"],
            r"\\?\UNC\server.\share.\config.json")
        with self.assertRaises(OSError):
            client._parse_windows_path(
                r"\\?\UNC\...\share\config.json")
        # A lowercase drive letter is the same volume.
        opened, res = walk(r"c:\dir\config.json")
        self.assertEqual(opened[-1], r"C:\dir\config.json")
        # Root-only paths resolve to the root itself.
        _opened, res = walk("C:\\")
        self.assertEqual(res["resolved"], "C:\\")
        self.assertTrue(res["handle_in_dirs"])
        _opened, res = walk(r"\\server\share")
        self.assertEqual(res["resolved"], r"\\server\share")
        # Surrogates and volume-GUID forms are refused in
        # any case, never truncated or reinterpreted.
        for path in ("C:\\dir\\config\ud800.json",
                     r"\\?\Volume{12345678-1234-1234-1234-"
                     r"123456789abc}\config.json",
                     r"\\?\volume{12345678-1234-1234-1234-"
                     r"123456789abc}\config.json"):
            with self.assertRaises(OSError, msg=path):
                client._parse_windows_path(path)

    def test_win_long_path_form_over_260(self):
        # A validated absolute path approaching the legacy
        # length limit is opened in long-path form; short,
        # relative and already-long forms are unchanged.
        deep = "C:\\" + "\\".join(["d" * 40] * 8) \
            + "\\config.json"
        self.assertGreater(len(deep), 260)
        self.assertEqual(client._win_long_path_form(deep),
                         "\\\\?\\" + deep)
        unc = "\\\\server\\share\\" + "\\".join(
            ["d" * 40] * 8) + "\\config.json"
        self.assertGreater(len(unc), 260)
        self.assertEqual(
            client._win_long_path_form(unc),
            "\\\\?\\UNC\\server\\share\\"
            + unc.split("\\", 4)[4])
        self.assertEqual(
            client._win_long_path_form(r"C:\dir\config.json"),
            r"C:\dir\config.json")
        self.assertEqual(
            client._win_long_path_form("\\\\?\\" + deep),
            "\\\\?\\" + deep)
        relative = "\\".join(["d" * 40] * 8)
        self.assertEqual(
            client._win_long_path_form(relative), relative)
        # A short path carrying a literal trailing-dot or
        # trailing-space component is also opened in
        # long-path form, never as its stripped sibling.
        self.assertEqual(
            client._win_long_path_form(r"C:\real\dir.\config.json"),
            r"\\?\C:\real\dir.\config.json")
        self.assertEqual(
            client._win_long_path_form(
                r"\\server\share.\config.json"),
            r"\\?\UNC\server\share.\config.json")
        self.assertEqual(
            client._win_literal_safe_form(r"C:\dir\..\config.json"),
            r"C:\dir\..\config.json")

    def test_win_literal_suffix_survives_link_hop(self):
        # A literal component from a long-path origin, a
        # stored relative target and a stored absolute
        # target all keep their identity when a link hop
        # changes the root form: the candidate opened and
        # the resolved path handed back carry the
        # long-path prefix, never the stripped sibling.
        def walk(path, links, cwd="C:\\"):
            opened = []

            def open_component(parent, prefix, comp, final):
                candidate = prefix + comp
                opened.append(candidate)
                if candidate in links:
                    return {"handle": candidate,
                            "reparse": True,
                            "directory": True,
                            "target": links[candidate]}
                return {"handle": candidate,
                        "reparse": False,
                        "directory": not final}

            ops = {"open_root": lambda root: "root:" + root,
                   "open_component": open_component,
                   "close": lambda handle: None}
            res = client._traverse_windows_path(
                path, cwd, True, ops)
            return opened, res

        opened, res = walk(
            r"\\?\C:\link\dir.\config.json",
            {r"\\?\C:\link": r"C:\real"})
        self.assertEqual(
            opened[-1], r"\\?\C:\real\dir.\config.json")
        self.assertEqual(
            res["resolved"], r"\\?\C:\real\dir.\config.json")
        self.assertIn("\\\\?\\C:\\real\\dir.\\",
                      res["dir_paths"])
        opened, res = walk(
            r"C:\dir\link\config.json",
            {r"C:\dir\link": r"real.\sub"})
        self.assertEqual(
            opened[-1], r"\\?\C:\dir\real.\sub\config.json")
        opened, res = walk(
            r"C:\link\config.json",
            {r"C:\link": r"D:\real.\sub"})
        self.assertEqual(
            opened[-1], r"\\?\D:\real.\sub\config.json")
        # A relative path from a trailing-dot working
        # directory resolves inside that directory.
        opened, res = walk(
            "config.json", {}, cwd=r"C:\work.")
        self.assertEqual(
            opened[-1], r"\\?\C:\work.\config.json")
        # Escaping above a share root into a literal
        # share keeps the share identity.
        opened, res = walk(
            r"\\?\UNC\server\share\..\share.\config.json",
            {})
        self.assertEqual(
            res["resolved"],
            r"\\?\UNC\server\share.\config.json")

    def test_win_dummy_parent_name_literal(self):
        # Dummy creation splits the target without
        # cleaning: a long-path trailing-dot directory
        # and name stay literal, a bare name lands in the
        # working directory as stored, and an ordinary
        # trailing-dot name follows Win32 normalization.
        self.assertEqual(
            client._win_dummy_parent_name(
                r"\\?\C:\dir.\config.json.", "C:\\"),
            (r"\\?\C:\dir.", "config.json."))
        self.assertEqual(
            client._win_dummy_parent_name(
                r"\\?\UNC\server\share.\config.json", "C:\\"),
            (r"\\?\UNC\server\share.", "config.json"))
        self.assertEqual(
            client._win_dummy_parent_name(
                "config.json", r"C:\work."),
            (r"\\?\C:\work.", "config.json"))
        self.assertEqual(
            client._win_dummy_parent_name(
                r"C:\dir\config.json.", "C:\\"),
            (r"C:\dir", "config.json"))
        self.assertEqual(
            client._win_dummy_parent_name(
                r"\\?\C:\config.json", "C:\\"),
            ("\\\\?\\C:\\", "config.json"))
        with self.assertRaises(OSError):
            client._win_dummy_parent_name(
                "\\\\?\\C:\\dir.\\", "C:\\")

    def test_win_replace_requires_same_parent(self):
        # Publish refuses when the temp file and target
        # sit in different held directories, and verifies
        # the published entry is the temp file afterwards.
        def traversal(resolved, parent):
            return {"handle": "h:" + resolved,
                    "resolved": resolved, "dirs": [],
                    "dir_kinds": [], "dir_paths": [],
                    "retained": [], "parent": parent,
                    "handle_in_dirs": False}

        replaced = []
        kernel = mock.Mock()
        kernel.ReplaceFileW.side_effect = (
            lambda *args: replaced.append(args) or 1)
        tmp_res = traversal(r"C:\dir\.config-1.tmp", "p1")
        target_res = traversal(r"C:\other\config.json", "p2")
        published = traversal(r"C:\dir\config.json", "p1")
        identities = {"p1": (1, 10, 0, 0),
                      "p2": (1, 20, 0, 0)}
        one_link = mock.Mock(links=1)
        with mock.patch.object(
                client, "_win_dlls",
                return_value=(kernel, None, None)), \
                mock.patch.object(
                    client, "_win_traverse",
                    side_effect=[tmp_res, target_res]), \
                mock.patch.object(
                    client, "_win_file_attributes",
                    return_value=one_link), \
                mock.patch.object(
                    client, "_win_verify_identity"), \
                mock.patch.object(
                    client, "_win_handle_identity",
                    side_effect=lambda h: identities[h]), \
                mock.patch.object(client, "_win_close"), \
                mock.patch.object(
                    client, "_win_close_result"):
            with self.assertRaises(OSError):
                client._win_replace_file(
                    r"C:\dir\.config-1.tmp",
                    r"C:\other\config.json",
                    (1, 1, 0, 0), (1, 2, 0, 0))
        self.assertEqual(replaced, [])
        target_res = traversal(r"C:\dir\config.json", "p1")
        verified = []
        with mock.patch.object(
                client, "_win_dlls",
                return_value=(kernel, None, None)), \
                mock.patch.object(
                    client, "_win_traverse",
                    side_effect=[tmp_res, target_res,
                                 published]), \
                mock.patch.object(
                    client, "_win_file_attributes",
                    return_value=one_link), \
                mock.patch.object(
                    client, "_win_verify_identity",
                    side_effect=lambda res, path, ident:
                    verified.append((path, ident))), \
                mock.patch.object(
                    client, "_win_handle_identity",
                    side_effect=lambda h: identities[h]), \
                mock.patch.object(client, "_win_close"), \
                mock.patch.object(
                    client, "_win_close_result"):
            client._win_replace_file(
                r"C:\dir\.config-1.tmp",
                r"C:\dir\config.json",
                (1, 1, 0, 0), (1, 2, 0, 0))
        self.assertEqual(len(replaced), 1)
        self.assertEqual(verified[-1],
                         (r"C:\dir\config.json", (1, 1, 0, 0)))

    def test_win_dir_traversal_checks_final_directory(self):
        # The directory entries will be created in is the
        # result handle, not the last held directory,
        # unless the walk ended on the root itself; both
        # forms are judged under the parent rules.
        checked = []

        def verdict(handle, kind, sid):
            checked.append((handle, kind))
            return handle == "final"

        res = {"handle": "final", "handle_in_dirs": False,
               "dirs": ["root", "containing"],
               "dir_kinds": [client._ACE_ANCESTOR,
                             client._ACE_PARENT],
               "retained": []}
        with mock.patch.object(
                client, "_win_current_sid",
                return_value="S-1-5-21-1-2-3-1001"), \
                mock.patch.object(
                    client,
                    "_win_handle_broadly_accessible",
                    side_effect=verdict):
            self.assertTrue(
                client._win_dir_traversal_broadly_accessible(
                    res))
        self.assertEqual(checked,
                         [("final", client._ACE_PARENT)])
        checked.clear()
        res = {"handle": "root", "handle_in_dirs": True,
               "dirs": ["root"],
               "dir_kinds": [client._ACE_ANCESTOR],
               "retained": []}

        def verdict_root(handle, kind, sid):
            checked.append((handle, kind))
            return False

        with mock.patch.object(
                client, "_win_current_sid",
                return_value="S-1-5-21-1-2-3-1001"), \
                mock.patch.object(
                    client,
                    "_win_handle_broadly_accessible",
                    side_effect=verdict_root):
            self.assertFalse(
                client._win_dir_traversal_broadly_accessible(
                    res))
        self.assertEqual(checked,
                         [("root", client._ACE_PARENT)])

    def test_win_create_file_parameter_bounds(self):
        # Access parameters outside the 32-bit fields the
        # call carries are refused before any native call.
        for kwargs in ({"access": -1},
                       {"access": 1 << 32},
                       {"access": True},
                       {"access": 0, "share": -1},
                       {"access": 0, "security": 0}):
            with self.assertRaises(OSError):
                client._win_create_file(
                    r"C:\dir\config.json", **kwargs)

    def test_traversal_retains_link_parents(self):
        # Every directory and link the walk passes through
        # stays in the result with its access kind, so the
        # strict verdict covers the link's parent and the
        # target's parents, not only the final chain.
        links = {r"C:\broad\link": r"D:\safe\real"}

        def open_component(parent, prefix, comp, final):
            candidate = prefix + comp
            if candidate in links:
                return {"handle": candidate, "reparse": True,
                        "directory": True,
                        "target": links[candidate]}
            return {"handle": candidate, "reparse": False,
                    "directory": not final}

        ops = {"open_root": lambda root: "root:" + root,
               "open_component": open_component,
               "close": lambda handle: None}
        res = client._traverse_windows_path(
            r"C:\broad\link\config.json", "C:\\", True, ops)
        self.assertEqual(res["resolved"],
                         r"D:\safe\real\config.json")
        dirs = dict(zip(res["dirs"], res["dir_kinds"]))
        self.assertEqual(dirs[r"D:\safe\real"],
                         client._ACE_PARENT)
        self.assertEqual(dirs[r"D:\safe"],
                         client._ACE_ANCESTOR)
        retained = dict(res["retained"])
        self.assertEqual(retained[r"C:\broad"],
                         client._ACE_PARENT)
        self.assertEqual(retained[r"C:\broad\link"],
                         client._ACE_LINK)
        self.assertEqual(retained["root:C:\\"],
                         client._ACE_ANCESTOR)

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_unix_symlink_ancestor_broad(self):
        # Real paths: a symlink into a group-writable
        # ancestor, a group-writable link parent and a
        # group-writable ancestor are all broad; a sticky
        # writable ancestor protecting the owner's entries
        # is not.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)

            def make_config(directory):
                os.makedirs(directory)
                path = os.path.join(directory, "config.json")
                with open(path, "w", encoding="utf-8") as f:
                    f.write(json.dumps(
                        {"server": "203.0.113.10",
                         "psk": "ab" * 32}))
                os.chmod(path, 0o600)
                return path

            broad_anc = os.path.join(base, "broad")
            real = os.path.join(broad_anc, "real")
            path = make_config(real)
            os.chmod(real, 0o700)
            os.chmod(broad_anc, 0o770)
            self.assertTrue(
                client._config_broadly_accessible(path))
            safe = os.path.join(base, "safe")
            os.makedirs(safe)
            os.chmod(safe, 0o700)
            link = os.path.join(safe, "link")
            os.symlink(real, link)
            via_link = os.path.join(link, "config.json")
            self.assertTrue(
                client._config_broadly_accessible(via_link))
            with self._clean_env():
                with mock.patch.dict(
                        os.environ,
                        {"SPECTER_STRICT_CONFIG": "1"}):
                    with self.assertRaises(SystemExit):
                        client.load_config([via_link])

            safe_real = os.path.join(base, "safe-real")
            safe_path = make_config(safe_real)
            os.chmod(safe_real, 0o700)
            self.assertFalse(
                client._config_broadly_accessible(safe_path))
            broad_parent = os.path.join(base, "broad-parent")
            os.makedirs(broad_parent)
            os.chmod(broad_parent, 0o770)
            link2 = os.path.join(broad_parent, "link")
            os.symlink(safe_real, link2)
            self.assertTrue(client._config_broadly_accessible(
                os.path.join(link2, "config.json")))

            sticky = os.path.join(base, "sticky")
            sticky_real = os.path.join(sticky, "real")
            sticky_path = make_config(sticky_real)
            os.chmod(sticky_real, 0o700)
            os.chmod(sticky, 0o1777)
            self.assertFalse(
                client._config_broadly_accessible(sticky_path))
            link3 = os.path.join(safe, "link3")
            os.symlink(sticky_real, link3)
            self.assertFalse(client._config_broadly_accessible(
                os.path.join(link3, "config.json")))

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_strict_config_env_psk_still_checked(self):
        # Strict mode validates the config file even when
        # the PSK comes only from the environment, and
        # when the environment overrides a file PSK.
        for body in ({"server": "203.0.113.10"},
                     {"server": "203.0.113.10",
                      "psk": "cd" * 32}):
            path = self._write(json.dumps(body))
            os.chmod(path, 0o644)
            with self._clean_env():
                with mock.patch.dict(os.environ, {
                        "SPECTER_PSK": "ab" * 32,
                        "SPECTER_STRICT_CONFIG": "1"}):
                    with self.assertRaises(SystemExit):
                        client.load_config([path])

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_dummy_config_broad_parent_refused(self):
        # A dummy is never left in a replaceable parent:
        # group/other-writable without the sticky bit, or
        # reached through a link into one. A sticky parent
        # protecting the owner's entries is accepted.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            for mode in (0o770, 0o777):
                directory = os.path.join(
                    base, "d%o" % mode)
                os.makedirs(directory)
                os.chmod(directory, mode)
                path = os.path.join(directory, "config.json")
                with self.assertRaises(OSError):
                    client._create_dummy_config(path, b"{}\n")
                self.assertFalse(os.path.exists(path))
            broad = os.path.join(base, "broad")
            os.makedirs(broad)
            os.chmod(broad, 0o777)
            link = os.path.join(base, "link")
            os.symlink(broad, link)
            path = os.path.join(link, "config.json")
            with self.assertRaises(OSError):
                client._create_dummy_config(path, b"{}\n")
            self.assertFalse(
                os.path.exists(os.path.join(broad,
                                            "config.json")))
            sticky = os.path.join(base, "sticky")
            os.makedirs(sticky)
            os.chmod(sticky, 0o1777)
            path = os.path.join(sticky, "config.json")
            wrote, err = client._create_dummy_config(
                path, b"{}\n")
            self.assertTrue(wrote)
            self.assertIsNone(err)
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_sticky_parent_foreign_child_broad(self):
        # The sticky bit protects only entries owned by
        # the effective user or root: a foreign entry
        # squatting the name in a sticky writable
        # directory can be removed and replaced by its
        # owner, so the parent verdict is broad for a
        # dummy creation and for a ticket cache alike,
        # while a missing entry (about to be created
        # under the effective user) stays trusted.
        if os.name == "nt":
            self.skipTest("Unix sticky semantics")
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            sticky = os.path.join(base, "sticky")
            os.makedirs(sticky)
            os.chmod(sticky, 0o1777)
            path = os.path.join(sticky, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("squatted")
            os.chmod(path, 0o600)

            def foreign_file(st):
                return stat.S_ISREG(st.st_mode)

            # ACL verdicts are isolated out: this test
            # judges mode bits and entry ownership only.
            with mock.patch.object(
                    client, "_owner_insecure_unix",
                    foreign_file), \
                    mock.patch.object(
                        client, "_unix_acl_broad",
                        return_value=False):
                self.assertTrue(
                    client._parent_chain_broad(path))
                with self.assertRaisesRegex(
                        OSError, "parent directory"):
                    client._create_dummy_config(
                        path, b"{}\n")
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "squatted")
            os.unlink(path)
            with mock.patch.object(
                    client, "_owner_insecure_unix",
                    foreign_file), \
                    mock.patch.object(
                        client, "_unix_acl_broad",
                        return_value=False):
                self.assertFalse(
                    client._parent_chain_broad(path))

    def test_posix_acl_broad_parse(self):
        def acl(entries):
            data = struct.pack("<I", 2)
            for tag, perm in entries:
                data += struct.pack("<HHI", tag, perm, 1000)
            return data

        user_obj, named, group_obj, group, mask, other = \
            0x01, 0x02, 0x04, 0x08, 0x10, 0x20
        broad = client._posix_acl_broad
        self.assertFalse(broad(acl([(user_obj, 6), (mask, 0)]),
                               False))
        self.assertTrue(broad(
            acl([(user_obj, 6), (named, 4), (mask, 4)]), False))
        # A named grant masked to nothing is latent, not
        # removed: a later chmod of the group bits
        # unmasks it.
        self.assertTrue(broad(
            acl([(user_obj, 6), (named, 7), (mask, 0)]), False))
        self.assertTrue(broad(
            acl([(user_obj, 7), (group, 2), (mask, 7)]), True))
        self.assertFalse(broad(
            acl([(user_obj, 7), (group, 5), (mask, 7)]), True))
        self.assertTrue(broad(
            acl([(user_obj, 7), (other, 2)]), True))
        with self.assertRaises(OSError):
            broad(b"\x02\x00", False)
        with self.assertRaises(OSError):
            broad(acl([(0x40, 7)]), False)
        # An unknown entry type cannot be bounded here
        # whatever its permissions show, and neither can
        # a repeated singleton entry or permission bits
        # outside rwx.
        with self.assertRaises(OSError):
            broad(acl([(user_obj, 6), (0x40, 0)]), False)
        with self.assertRaises(OSError):
            broad(acl([(mask, 0), (mask, 7)]), False)
        with self.assertRaises(OSError):
            broad(acl([(other, 0), (other, 4)]), False)
        with self.assertRaises(OSError):
            broad(acl([(user_obj, 0o10)]), False)

        def acl_ident(entries):
            data = struct.pack("<I", 2)
            for tag, perm, ident in entries:
                data += struct.pack("<HHI", tag, perm, ident)
            return data

        # A named-user grant to root, the owner or the
        # effective user is not beyond the owner; a
        # named-group grant is, the root group included.
        for ident in (0, 1000, 1001):
            self.assertFalse(broad(
                acl_ident([(user_obj, 6, 0xFFFFFFFF),
                           (named, 6, ident),
                           (mask, 6, 0xFFFFFFFF),
                           (other, 0, 0xFFFFFFFF)]),
                False, owner_uid=1000, euid=1001))
        self.assertTrue(broad(
            acl_ident([(named, 4, 1002)]),
            False, owner_uid=1000, euid=1001))
        self.assertTrue(broad(
            acl_ident([(group, 4, 0)]),
            False, owner_uid=1000, euid=1001))

    def test_masked_invalid_config_values_fatal(self):
        # Every present file value is validated as
        # written, so an invalid value an environment
        # override would mask is still fatal, and explicit
        # zero/empty forms are invalid where null means
        # unset.
        for cfg in ({"port": "43117"}, {"port": 0},
                    {"transport": ""},
                    {"mux": "sometimes"},
                    {"mux_trunks": 0},
                    {"idle_timeout_sec": 180.5},
                    {"udp_mbps": "400"},
                    {"socks_listen": "::1:1080"},
                    {"socks_listen": "127.0.0.1:http"},
                    {"server_ip": "fe80::1%eth0"},
                    {"server": "bad host"},
                    {"psk": "abcd"},
                    {"socks_user": "u"},
                    {"early_reply": 1}):
            with self.assertRaises(SystemExit):
                client._validate_config_file_values(cfg)
        for cfg in ({"port": None, "transport": None,
                     "mux": "auto"},
                    {"server": "REPLACE_ME",
                     "psk": "REPLACE_WITH_X"},
                    {"socks_listen": "[::1]:1080",
                     "server_ip": "::1"}):
            client._validate_config_file_values(cfg)

    def test_sd_equal_exact_components(self):
        def sd(owner_sub, dacl_aces, control=0x8004):
            sid = struct.pack("<BB", 1, 1) + b"\x00" * 5 \
                + b"\x05" + struct.pack("<I", owner_sub)
            acl = struct.pack("<BBHHH", 2, 0, 8, 0, 0)
            if dacl_aces is not None:
                body = b""
                for mask, sub in dacl_aces:
                    ace_sid = struct.pack("<BB", 1, 1) \
                        + b"\x00" * 5 + b"\x05" \
                        + struct.pack("<I", sub)
                    body += struct.pack(
                        "<BBHI", 0, 0, 8 + len(ace_sid), mask) \
                        + ace_sid
                acl = struct.pack(
                    "<BBHHH", 2, 0, 8 + len(body),
                    len(dacl_aces), 0) + body
            # Owner at 20, group absent, sacl absent,
            # dacl after the owner SID.
            header = struct.pack(
                "<BBHIIII", 1, 0, control, 20, 0, 0,
                20 + len(sid) if dacl_aces is not None else 0)
            return header + sid + (acl if dacl_aces is not None
                                   else b"")

        named = sd(1001, [(0x1, 1002)])
        everyone = sd(1001, [(0x1, 0)])
        self.assertTrue(client._sd_equal(named, named))
        # Both DACLs are broad; they are not the same.
        self.assertFalse(client._sd_equal(named, everyone))
        # A null DACL is not an empty DACL.
        self.assertFalse(client._sd_equal(
            sd(1001, None, control=0x8000), sd(1001, [])))
        self.assertFalse(client._sd_equal(named, b"short"))
        # A protected bit beside an absent ACL carries
        # no meaning and is not preserved by the
        # filesystem: the migration copy forces both
        # protected bits, and a file with no explicit
        # label must still compare equal to its copy.
        self.assertTrue(client._sd_equal(
            sd(1001, [(0x1, 1002)], control=0x8004),
            sd(1001, [(0x1, 1002)],
               control=0x8004 | 0x2000)))
        self.assertTrue(client._sd_equal(
            sd(1001, None, control=0x8000),
            sd(1001, None, control=0x8000 | 0x3000)))
        # Beside a present DACL the protected bit is
        # judged: an unprotected copy would take
        # inherited entries the source does not have.
        self.assertFalse(client._sd_equal(
            sd(1001, [(0x1, 1002)], control=0x8004 | 0x1000),
            sd(1001, [(0x1, 1002)], control=0x8004)))
        # The owner is judged exactly.
        self.assertFalse(client._sd_equal(
            sd(1001, [(0x1, 1002)]), sd(1002, [(0x1, 1002)])))

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_hardlinked_config_broad(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o700)
            path = os.path.join(d, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{}")
            os.chmod(path, 0o600)
            self.assertFalse(
                client._config_broadly_accessible(path))
            try:
                os.link(path, os.path.join(d, "other.json"))
            except OSError:
                self.skipTest("hard links unavailable")
            self.assertTrue(
                client._config_broadly_accessible(path))

    @unittest.skipIf(os.name == "nt", "POSIX ACLs are Unix")
    def test_posix_acl_live_file_broad(self):
        # A named-user ACL grant on a real file is broad
        # even though the owner mode is owner-only.
        if not hasattr(os, "setxattr"):
            self.skipTest("no setxattr")
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{}")
            os.chmod(path, 0o600)
            self.assertFalse(
                client._config_broadly_accessible(path))
            data = struct.pack("<I", 2) + b"".join(
                struct.pack("<HHI", tag, perm, uid)
                for tag, perm, uid in (
                    (0x01, 6, 0xFFFFFFFF),
                    (0x02, 4, 12345),
                    (0x04, 0, 0xFFFFFFFF),
                    (0x10, 4, 0xFFFFFFFF),
                    (0x20, 0, 0xFFFFFFFF)))
            try:
                os.setxattr(path, "system.posix_acl_access",
                            data)
            except OSError:
                self.skipTest("POSIX ACLs unsupported here")
            self.assertTrue(
                client._config_broadly_accessible(path))

    @unittest.skipIf(os.name == "nt", "statfs types are Unix")
    def test_unmapped_fs_acl_fails_closed(self):
        # NFS and CIFS/SMB ACL grants are not bounded by
        # mode bits or the POSIX ACL xattr, so a private
        # mode on such a filesystem is broad, a statfs
        # failure is broad, and a present but unparsed
        # NFSv4 ACL is broad.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{}")
            os.chmod(path, 0o600)
            self.assertFalse(
                client._config_broadly_accessible(path))
            for fs_type in (0x6969, 0xFF534D42,
                            0xFE534D42, 0x517B):
                with mock.patch.object(
                        client, "_unix_fs_type",
                        return_value=fs_type):
                    self.assertTrue(
                        client._config_broadly_accessible(
                            path))
            with mock.patch.object(
                    client, "_unix_fs_type",
                    side_effect=OSError("statfs failed")):
                self.assertTrue(
                    client._config_broadly_accessible(path))
            fd = os.open(path, os.O_RDONLY)
            try:
                def getxattr(_fd, name):
                    if name == "system.nfs4_acl":
                        return b"\x00" * 16
                    raise OSError(61, "no data")

                with mock.patch.object(
                        client, "_unix_fs_type",
                        return_value=0x01021994), \
                        mock.patch.object(
                            os, "getxattr",
                            side_effect=getxattr):
                    self.assertTrue(
                        client._unix_acl_broad(fd, False))
            finally:
                os.close(fd)

    @unittest.skipUnless(
        client.sys.platform.startswith("linux"),
        "statfs types are Linux")
    def test_unmapped_fs_types_and_eopnotsupp(self):
        # FUSE, virtiofs, 9p, ZFS, NTFS and filesystems
        # with synthesized modes carry ACL models the
        # POSIX xattr does not describe, so each is broad
        # whatever the mode shows. An unsupported POSIX
        # ACL xattr fails closed except on a filesystem
        # with no ACL mechanism at all, an unreadable
        # NFSv4 ACL raises instead of clearing, and a
        # present but empty one is broad.
        import errno as errno_mod
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{}")
            os.chmod(path, 0o600)
            for fs_type in (0x65735546, 0x76697274,
                            0x01021997, 0x2FC12FC1,
                            0x5346544E, 0x2011BAB0, 0x4D44,
                            0x5346414F, 0x73757245,
                            0x00C0FFEE, 0x482B):
                with mock.patch.object(
                        client, "_unix_fs_type",
                        return_value=fs_type):
                    self.assertTrue(
                        client._config_broadly_accessible(
                            path), hex(fs_type))
            fd = os.open(path, os.O_RDONLY)
            try:
                def unsupported(_fd, name):
                    raise OSError(
                        errno_mod.EOPNOTSUPP, "unsupported")

                for fs_type, broad in (
                        (0x01021994, True),   # tmpfs
                        (0xEF53, True),       # ext4
                        (0x12345678, True),   # unknown
                        (0x858458F6, False)):  # ramfs
                    with mock.patch.object(
                            client, "_unix_fs_type",
                            return_value=fs_type), \
                            mock.patch.object(
                                os, "getxattr",
                                side_effect=unsupported):
                        self.assertEqual(
                            client._unix_acl_broad(fd, False),
                            broad, hex(fs_type))

                def absent(_fd, name):
                    raise OSError(errno_mod.ENODATA, "none")

                # An absent ACL clears only a filesystem
                # known to map its ACLs; overlayfs and an
                # unknown type fail closed on the same
                # answer.
                for fs_type, broad in (
                        (0xEF53, False),      # ext4
                        (0x794C7630, True),   # overlayfs
                        (0x12345678, True),   # unknown
                        (0x7366746E, True)):  # NTFS3
                    with mock.patch.object(
                            client, "_unix_fs_type",
                            return_value=fs_type), \
                            mock.patch.object(
                                os, "getxattr",
                                side_effect=absent):
                        self.assertEqual(
                            client._unix_acl_broad(fd, False),
                            broad, hex(fs_type))

                def nfs4_unreadable(_fd, name):
                    if name == "system.nfs4_acl":
                        raise OSError(
                            errno_mod.EACCES, "denied")
                    raise OSError(errno_mod.ENODATA, "none")

                with mock.patch.object(
                        client, "_unix_fs_type",
                        return_value=0x01021994), \
                        mock.patch.object(
                            os, "getxattr",
                            side_effect=nfs4_unreadable):
                    with self.assertRaises(OSError):
                        client._unix_acl_broad(fd, False)

                def nfs4_empty(_fd, name):
                    if name == "system.nfs4_acl":
                        return b""
                    raise OSError(errno_mod.ENODATA, "none")

                with mock.patch.object(
                        client, "_unix_fs_type",
                        return_value=0x01021994), \
                        mock.patch.object(
                            os, "getxattr",
                            side_effect=nfs4_empty):
                    self.assertTrue(
                        client._unix_acl_broad(fd, False))
            finally:
                os.close(fd)

    def test_darwin_acl_allow_verdict(self):
        # A Darwin extended-ACL allow entry is broad for
        # data, delete and re-ACL access on a file and
        # for entry-replacing access on a directory;
        # read-only directory access is not replacement.
        allow = client._darwin_acl_allow_broad
        self.assertTrue(allow({client._DARWIN_ACL_READ},
                              False))
        self.assertTrue(allow(
            {client._DARWIN_ACL_WRITE_SECURITY}, False))
        self.assertFalse(allow(set(), False))
        self.assertTrue(allow(
            {client._DARWIN_ACL_DELETE_CHILD}, True))
        self.assertTrue(allow({client._DARWIN_ACL_APPEND},
                              True))
        self.assertFalse(allow({client._DARWIN_ACL_READ},
                               True))
        self.assertFalse(allow(
            {client._DARWIN_ACL_EXECUTE}, True))
        # Generic rights count for the access they
        # expand to, even with no specific bit beside
        # them.
        self.assertTrue(allow(
            {client._DARWIN_ACL_GENERIC_READ}, False))
        self.assertFalse(allow(
            {client._DARWIN_ACL_GENERIC_READ}, True))
        self.assertTrue(allow(
            {client._DARWIN_ACL_GENERIC_WRITE}, True))
        self.assertTrue(allow(
            {client._DARWIN_ACL_GENERIC_ALL}, True))
        self.assertTrue(allow(
            {client._DARWIN_ACL_GENERIC_EXECUTE}, False))

    def test_darwin_acl_entry_loop(self):
        # The entry loop follows the library return
        # convention (1 entry, 0 no more, -1 error), an
        # allow grant to a trustee other than the owner
        # is broad, and the same grant to the owner is
        # not.
        import ctypes
        owner = b"\x01" * 16
        other = b"\x02" * 16
        qualifier = ctypes.create_string_buffer(other, 16)

        class FakeLib:
            def __init__(self):
                self.entries = 0

            def acl_get_fd_np(self, fd, acl_type):
                return 4242

            def acl_get_entry(self, acl, entry_id, entry_p):
                self.entries += 1
                if self.entries > 1:
                    return 0
                ctypes.cast(
                    entry_p,
                    ctypes.POINTER(ctypes.c_void_p))[0] = 12345
                return 1

            def acl_get_tag_type(self, entry, tag_p):
                ctypes.cast(
                    tag_p,
                    ctypes.POINTER(ctypes.c_int))[0] = 1
                return 0

            def acl_get_flagset_np(self, entry, flagset_p):
                ctypes.cast(
                    flagset_p,
                    ctypes.POINTER(ctypes.c_void_p))[0] = 999
                return 0

            def acl_get_flag_np(self, flagset, flag):
                return 0

            def acl_get_permset(self, entry, permset_p):
                ctypes.cast(
                    permset_p,
                    ctypes.POINTER(ctypes.c_void_p))[0] = 888
                return 0

            def acl_get_perm_np(self, permset, perm):
                return 1 if perm == client._DARWIN_ACL_READ \
                    else 0

            def acl_get_qualifier(self, entry):
                return ctypes.addressof(qualifier)

            def acl_free(self, ptr):
                return 0

            def mbr_uid_to_uuid(self, uid, buf):
                ctypes.memmove(buf, owner, 16)
                return 0

            def fstatfs(self, fd, buf):
                record = bytearray(4096)
                struct.pack_into("<I", record, 64, 0x1000)
                record[72:76] = b"apfs"
                ctypes.memmove(buf, bytes(record), 4096)
                return 0

        st = mock.Mock(st_uid=501)
        saved = (client._darwin_acl_lib,
                 client._darwin_acl_unavailable)
        try:
            client._darwin_acl_lib = (ctypes, FakeLib())
            client._darwin_acl_unavailable = False
            self.assertTrue(
                client._darwin_acl_broad(3, False, st))
            qualifier.value = owner
            client._darwin_acl_lib = (ctypes, FakeLib())
            self.assertFalse(
                client._darwin_acl_broad(3, False, st))
        finally:
            client._darwin_acl_lib, \
                client._darwin_acl_unavailable = saved

    def test_darwin_no_acl_is_normal(self):
        # A file with no extended ACL is the ordinary
        # state of a config that was never given one:
        # acl_get_fd_np reports it as ENOENT and the
        # verdict is not broad, while any other error
        # still fails closed. That clearance holds only
        # on a local APFS/HFS volume without
        # ignore-ownership; on a foreign, network or
        # ignore-ownership volume an absent ACL proves
        # nothing and the verdict fails closed. An entry
        # of unknown type raises whatever permissions
        # it carries.
        import ctypes
        import errno as errno_mod

        class FakeLib:
            def __init__(self, err=None, tag=99, perm=0,
                         fstype=b"apfs", flags=0x1000):
                self.err = err
                self.tag = tag
                self.perm = perm
                self.fstype = fstype
                self.flags = flags
                self.entries = 0

            def acl_get_fd_np(self, fd, acl_type):
                if self.err is not None:
                    ctypes.set_errno(self.err)
                    return None
                return 4242

            def acl_get_entry(self, acl, entry_id, entry_p):
                self.entries += 1
                if self.entries > 1:
                    return 0
                ctypes.cast(
                    entry_p,
                    ctypes.POINTER(ctypes.c_void_p))[0] = 12345
                return 1

            def acl_get_tag_type(self, entry, tag_p):
                ctypes.cast(
                    tag_p,
                    ctypes.POINTER(ctypes.c_int))[0] = self.tag
                return 0

            def acl_get_flagset_np(self, entry, flagset_p):
                ctypes.cast(
                    flagset_p,
                    ctypes.POINTER(ctypes.c_void_p))[0] = 999
                return 0

            def acl_get_flag_np(self, flagset, flag):
                return 0

            def acl_get_permset(self, entry, permset_p):
                ctypes.cast(
                    permset_p,
                    ctypes.POINTER(ctypes.c_void_p))[0] = 888
                return 0

            def acl_get_perm_np(self, permset, perm):
                return 1 if perm == self.perm else 0

            def acl_get_qualifier(self, entry):
                return None

            def acl_free(self, ptr):
                return 0

            def mbr_uid_to_uuid(self, uid, buf):
                return 0

            def fstatfs(self, fd, buf):
                record = bytearray(4096)
                struct.pack_into(
                    "<I", record, 64, self.flags)
                record[72:72 + len(self.fstype)] = \
                    self.fstype
                ctypes.memmove(buf, bytes(record), 4096)
                return 0

        st = mock.Mock(st_uid=501)
        saved = (client._darwin_acl_lib,
                 client._darwin_acl_unavailable)
        try:
            client._darwin_acl_unavailable = False
            client._darwin_acl_lib = (
                ctypes, FakeLib(err=errno_mod.ENOENT))
            self.assertFalse(
                client._darwin_acl_broad(3, False, st))
            for fstype, flags in (
                    (b"exfat", 0x1000),       # foreign
                    (b"apfs", 0x1000 | 0x200000),
                    (b"apfs", 0),             # not local
                    (b"nfs", 0)):             # network
                client._darwin_acl_lib = (
                    ctypes,
                    FakeLib(err=errno_mod.ENOENT,
                            fstype=fstype, flags=flags))
                with self.assertRaises(OSError):
                    client._darwin_acl_broad(3, False, st)
            client._darwin_acl_lib = (
                ctypes, FakeLib(err=errno_mod.EIO))
            with self.assertRaises(OSError):
                client._darwin_acl_broad(3, False, st)
            client._darwin_acl_lib = (ctypes, FakeLib())
            with self.assertRaises(OSError):
                client._darwin_acl_broad(3, False, st)
            client._darwin_acl_lib = (
                ctypes,
                FakeLib(perm=client._DARWIN_ACL_READ))
            with self.assertRaises(OSError):
                client._darwin_acl_broad(3, False, st)
        finally:
            client._darwin_acl_lib, \
                client._darwin_acl_unavailable = saved

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_execute_only_darwin_acl_fails_closed(self):
        # Darwin mode bits bound no ACL grant, so an
        # execute-only directory whose extended ACL
        # cannot be read is broad, and a readable grant
        # is broad whatever the mode shows.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o711)
            st = os.stat(base)
            fd = os.open(base, os.O_RDONLY)
            try:
                with mock.patch.object(
                        client.sys, "platform", "darwin"), \
                        mock.patch.object(
                            client, "_darwin_acl_broad",
                            side_effect=OSError("unreadable")):
                    self.assertTrue(client._unix_dir_broad(
                        fd, st, execute_only=True))
                with mock.patch.object(
                        client.sys, "platform", "darwin"), \
                        mock.patch.object(
                            client, "_darwin_acl_broad",
                            return_value=True):
                    self.assertTrue(client._unix_dir_broad(
                        fd, st, execute_only=True))
                with mock.patch.object(
                        client.sys, "platform", "darwin"), \
                        mock.patch.object(
                            client, "_darwin_acl_broad",
                            return_value=False):
                    self.assertFalse(client._unix_dir_broad(
                        fd, st, execute_only=True))
            finally:
                os.close(fd)

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_execute_only_ancestor_traversal(self):
        # An execute-only ancestor is traversed without
        # reading it: 0711 grants no replacement and the
        # config loads under strict mode, while 0733
        # grants group/other write and is broad. The
        # read-open failure is simulated so the test does
        # not depend on the test runner's privileges.
        if not hasattr(os, "O_PATH") \
                and not hasattr(os, "O_SEARCH"):
            self.skipTest("no search-only directory open")
        real_open = os.open

        def make_config(base, mode):
            directory = os.path.join(base, "xonly")
            os.makedirs(directory)
            path = os.path.join(directory, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(
                    {"server": "198.51.100.7",
                     "port": 43117, "transport": "tcp",
                     "mux": "off", "mux_trunks": 4,
                     "early_reply": False,
                     "socks_listen": "127.0.0.1:10867",
                     "socks_user": "", "socks_pass": "",
                     "allow_insecure_bind": False,
                     "server_ip": "",
                     "idle_timeout_sec": 180,
                     "udp_mbps": 400, "udp_cc": "delay",
                     "psk": "ab" * 32}, f)
            os.chmod(path, 0o600)
            os.chmod(directory, mode)
            return path

        def guarded_open(name, flags, mode=0o777,
                         dir_fd=None):
            search_only = flags & (
                getattr(os, "O_PATH", 0)
                | getattr(os, "O_SEARCH", 0))
            if name == "xonly" and not search_only:
                raise PermissionError(
                    13, "permission denied", name)
            if dir_fd is None:
                return real_open(name, flags, mode)
            return real_open(name, flags, mode,
                             dir_fd=dir_fd)

        for mode, broad in ((0o711, False), (0o733, True),
                            (0o111, False), (0o333, True)):
            with tempfile.TemporaryDirectory() as base:
                os.chmod(base, 0o700)
                path = make_config(base, mode)
                try:
                    with mock.patch.object(
                            os, "open",
                            side_effect=guarded_open):
                        self.assertEqual(
                            client._config_broadly_accessible(
                                path), broad)
                        with self._clean_env():
                            with mock.patch.dict(
                                    os.environ, {
                                        "SPECTER_STRICT_CONFIG":
                                        "1"}):
                                if broad:
                                    with self.assertRaises(
                                            SystemExit):
                                        client.load_config(
                                            [path])
                                else:
                                    cfg = client.load_config(
                                        [path])
                                    self.assertEqual(
                                        cfg.port, 43117)
                finally:
                    os.chmod(os.path.dirname(path), 0o700)

    def test_hostile_config_values_clean_error(self):
        base = {"server": "203.0.113.10", "psk": "ab" * 32}
        bad = [
            {"idle_timeout_sec": 10 ** 400},
            {"udp_mbps": 10 ** 400},
            {"udp_mbps": "1_0"}, {"udp_mbps": "nan"},
            {"udp_mbps": "inf"}, {"port": "1_0"},
            {"port": "43117x"}, {"port": "43117"},
            {"port": " 43117 "}, {"port": "+43117"},
            {"port": 43117.0},
            {"socks_user": "alice\ud800",
             "socks_pass": "secret"},
            {"socks_pass": "secret\ud800",
             "socks_user": "alice"},
            {"server": "host name"},
            {"server": "host\ud800"},
            {"server": "x" * 300},
            {"psk": "ab " * 21 + "a"},
            {"socks_listen": "[::1]extra:1080"},
            {"socks_listen": "127.0.0.1:1_0"},
            {"socks_listen": "127.0.0.1: 1080"},
            {"socks_listen": "127.0.0.1:1080 "},
            {"socks_listen": "127.0.0.1:+1080"},
            {"socks_listen": "127.0.0.1: 1080x"},
        ]
        for extra in bad:
            with self.subTest(extra=extra):
                body = dict(base)
                body.update(extra)
                content = json.dumps(body)
                path = self._write(content)
                with self._clean_env():
                    with self.assertRaises(SystemExit):
                        client.load_config([path])
                with open(path, encoding="utf-8") as f:
                    self.assertEqual(f.read(), content)
        path = self._write(json.dumps(base))
        for env in ({"SPECTER_PORT": "1_0"},
                    {"SPECTER_PORT": "+43117"},
                    {"SPECTER_UDP_MBPS": "nan"},
                    {"SPECTER_PSK": "ab " * 21 + "a"},
                    {"SPECTER_SERVER": "host name"}):
            with self.subTest(env=env):
                with self._clean_env():
                    with mock.patch.dict(os.environ, env):
                        with self.assertRaises(SystemExit):
                            client.load_config([path])
        # A quoted config port stays fatal under an
        # environment override, and the file is preserved.
        body = dict(base, port="43117")
        content = json.dumps(body)
        path = self._write(content)
        with self._clean_env():
            with mock.patch.dict(
                    os.environ, {"SPECTER_PORT": "43117"}):
                with self.assertRaises(SystemExit):
                    client.load_config([path])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    def test_argv_handling(self):
        for argv in ([""], ["a.json", "b.json"], ["--bogus"],
                     ["a\x00b.json"], [123]):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit):
                    client.load_config(argv)
        # After "--" a dash-led name is a path, and a
        # version flag beside a path is not a command.
        with self.assertRaises(SystemExit):
            client.load_config(["--", "-missing.json"])
        self.assertEqual(client.main(["--version"]), 0)
        with self.assertRaises(SystemExit):
            client.main(["-missing.json", "--version"])

    def test_migration_boolean_values_preserved(self):
        # Explicit false booleans are values, not missing
        # keys to fill or clean up.
        old = {"server": "203.0.113.10", "psk": "ab" * 32,
               "early_reply": False,
               "allow_insecure_bind": False}
        path = self._write(json.dumps(old))
        self.assertTrue(client._migrate_config(path, dict(old)))
        with open(path, encoding="utf-8") as f:
            fields = json.load(f)
        self.assertIs(fields["early_reply"], False)
        self.assertIs(fields["allow_insecure_bind"], False)
        self.assertFalse(client._migrate_config(path, fields))

    def test_migration_output_too_large_refused(self):
        pad = "x" * (client._CONFIG_MAX_BYTES - 200)
        content = json.dumps(
            {"server": "203.0.113.10", "psk": "ab" * 32,
             "socks_user": pad})
        self.assertLessEqual(
            len(content), client._CONFIG_MAX_BYTES)
        path = self._write(content)
        with self.assertRaises(OSError):
            client._migrate_config(
                path, json.loads(content))
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    @unittest.skipIf(os.name == "nt", "uid ownership is Unix")
    def test_migration_other_owner_not_rewritten(self):
        # A config owned by another principal is left
        # unmigrated rather than rewritten under the
        # effective user's ownership; loading still works
        # and only warns about the skipped update.
        old = {"server": "198.51.100.7", "psk": "ab" * 32}
        content = json.dumps(old)
        path = self._write(content)
        other_uid = os.stat(path).st_uid + 1
        with mock.patch.object(os, "geteuid",
                               return_value=other_uid):
            with self.assertRaises(OSError):
                client._migrate_config(path, dict(old))
            with self._clean_env():
                cfg = client.load_config([path])
            self.assertEqual(cfg.port, 43117)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_dummy_cleanup_on_write_failure(self):
        # A dummy that cannot be written is removed, not
        # left behind for the user to fill in.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            with mock.patch.object(
                    client, "_write_all",
                    side_effect=OSError("write failed")):
                with self.assertRaises(OSError):
                    client._create_dummy_config(path, b"{}\n")
            self.assertFalse(os.path.exists(path))
            self.assertEqual(os.listdir(base), [])

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_dummy_swap_after_close_refused(self):
        # A dummy entry swapped after the fill is not
        # reported as created, and the swapped entry is
        # left alone rather than unlinked.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            real_close = os.close
            swapped = []

            def swapping_close(fd):
                real_close(fd)
                if not swapped and os.path.exists(path):
                    swapped.append(True)
                    os.rename(
                        path, os.path.join(base, "moved"))
                    with open(path, "w",
                              encoding="utf-8") as f:
                        f.write("swapped")
                    os.chmod(path, 0o644)

            with mock.patch.object(
                    os, "close", side_effect=swapping_close):
                with self.assertRaises(OSError):
                    client._create_dummy_config(path, b"{}\n")
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "swapped")

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_migration_publish_swap_reported(self):
        # A final entry swapped inside the publish window
        # is reported by the post-publish identity check
        # instead of silently accepted as the migration.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            cfg = {"server": "203.0.113.10",
                   "psk": "ab" * 32}
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            os.chmod(path, 0o600)
            real_replace = os.replace

            def swapping_replace(src, dst, src_dir_fd=None,
                                 dst_dir_fd=None):
                real_replace(src, dst,
                             src_dir_fd=src_dir_fd,
                             dst_dir_fd=dst_dir_fd)
                os.unlink(dst, dir_fd=dst_dir_fd)
                fd = os.open(
                    dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o644, dir_fd=dst_dir_fd)
                try:
                    os.write(fd, b"swapped")
                finally:
                    os.close(fd)

            with mock.patch.object(
                    os, "replace",
                    side_effect=swapping_replace):
                with self.assertRaises(OSError):
                    client._migrate_config(path, dict(cfg))

    @unittest.skipIf(os.name == "nt", "hard links are Unix")
    def test_migration_parent_flip_hardlink_refused(self):
        # The parent directory is replaced by another
        # directory holding a hard link to the same
        # config inode after the config is read. File
        # identity and contents still match, so only the
        # parent binding refuses publishing into the
        # flipped directory and leaving the read entry
        # unmigrated.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            dir_a = os.path.join(base, "a")
            dir_b = os.path.join(base, "b")
            os.mkdir(dir_a)
            os.mkdir(dir_b)
            cfg = {"server": "203.0.113.10",
                   "psk": "ab" * 32}
            content = json.dumps(cfg)
            path = os.path.join(dir_a, "config.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(path, 0o600)
            try:
                os.link(path, os.path.join(dir_b,
                                           "config.json"))
            except OSError:
                self.skipTest("no hard links")
            real_read = client._read_config_bytes
            flipped = []

            def flipping_read(target, parent_ident=None):
                result = real_read(target, parent_ident)
                if not flipped:
                    flipped.append(True)
                    os.rename(dir_a,
                              os.path.join(base, "a-old"))
                    os.rename(dir_b, dir_a)
                return result

            with mock.patch.object(
                    client, "_read_config_bytes",
                    side_effect=flipping_read):
                with self.assertRaises(OSError):
                    client._migrate_config(path, dict(cfg))
            # Neither entry was rewritten and no temp
            # file was left in the flipped directory.
            for entry in (path, os.path.join(
                    base, "a-old", "config.json")):
                with open(entry, encoding="utf-8") as f:
                    self.assertEqual(f.read(), content)
            self.assertEqual(os.listdir(dir_a),
                             ["config.json"])

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_migration_publish_swap_temp_not_cleaned(self):
        # After publishing, an entry planted at the temp
        # name (here a hard link to the published file)
        # is not temp cleanup's to remove, even when the
        # post-publish swap check then fails.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            cfg = {"server": "203.0.113.10",
                   "psk": "ab" * 32}
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            os.chmod(path, 0o600)
            real_replace = os.replace

            def swapping_replace(src, dst, src_dir_fd=None,
                                 dst_dir_fd=None):
                real_replace(src, dst,
                             src_dir_fd=src_dir_fd,
                             dst_dir_fd=dst_dir_fd)
                os.link(dst, src, src_dir_fd=dst_dir_fd,
                        dst_dir_fd=src_dir_fd)
                os.unlink(dst, dir_fd=dst_dir_fd)
                fd = os.open(
                    dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o644, dir_fd=dst_dir_fd)
                try:
                    os.write(fd, b"swapped")
                finally:
                    os.close(fd)

            with mock.patch.object(
                    os, "replace",
                    side_effect=swapping_replace):
                with self.assertRaises(OSError):
                    client._migrate_config(path, dict(cfg))
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "swapped")
            temps = [name for name in os.listdir(base)
                     if name.endswith(".tmp")]
            self.assertEqual(len(temps), 1)
            with open(os.path.join(base, temps[0]),
                      encoding="utf-8") as f:
                self.assertEqual(json.load(f)["port"], 43117)

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_dummy_fstat_failure_not_left(self):
        # When the fstat that records the dummy identity
        # fails, the identity is recovered through the fd
        # and the created dummy is removed, not left.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            real_fstat = os.fstat
            failed = []

            def failing_fstat(fd):
                st = real_fstat(fd)
                if stat.S_ISREG(st.st_mode) and not failed:
                    failed.append(True)
                    raise OSError("fstat failed")
                return st

            with mock.patch.object(
                    os, "fstat", side_effect=failing_fstat):
                with self.assertRaises(OSError):
                    client._create_dummy_config(path, b"{}\n")
            self.assertTrue(failed)
            self.assertFalse(os.path.exists(path))
            self.assertEqual(os.listdir(base), [])

    @unittest.skipIf(os.name == "nt", "mode bits are Unix")
    def test_migration_temp_fstat_failure_not_left(self):
        # The same recovery covers the migration temp
        # file: a failed identity fstat leaves neither
        # the temp file nor a rewritten config.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            cfg = {"server": "203.0.113.10",
                   "psk": "ab" * 32}
            content = json.dumps(cfg)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(path, 0o600)
            real_fstat = os.fstat
            regular = []

            def failing_fstat(fd):
                st = real_fstat(fd)
                if stat.S_ISREG(st.st_mode):
                    regular.append(fd)
                    # First regular fstat is the config
                    # read; the temp identity is next.
                    if len(regular) == 2:
                        raise OSError("fstat failed")
                return st

            with mock.patch.object(
                    os, "fstat", side_effect=failing_fstat):
                with self.assertRaises(OSError):
                    client._migrate_config(path, dict(cfg))
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), content)
            self.assertEqual(os.listdir(base),
                             ["config.json"])

    def test_socks_padded_credential_rejected(self):
        # Credentials compare exactly: a 255-byte
        # credential authenticates, and the same
        # credential padded out to 255 bytes with NULs
        # or spaces does not.
        old_cfg = client.CFG

        def auth(cfg_user, cfg_pass, user, password):
            cfg = client.Config()
            cfg.socks_user = cfg_user
            cfg.socks_pass = cfg_pass
            cfg.idle_timeout = 10
            client.CFG = cfg
            server, peer = socket.socketpair()
            thread = threading.Thread(
                target=client.handle, args=(server, peer),
                daemon=True)
            thread.start()
            try:
                peer.settimeout(5)
                peer.sendall(b"\x05\x01\x02")
                self.assertEqual(client.recvn(peer, 2),
                                 b"\x05\x02")
                peer.sendall(
                    b"\x01" + bytes((len(user),)) + user
                    + bytes((len(password),)) + password)
                return client.recvn(peer, 2)
            finally:
                peer.close()
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())

        try:
            self.assertEqual(
                auth("u" * 255, "p" * 255,
                     b"u" * 255, b"p" * 255),
                b"\x01\x00")
            self.assertEqual(
                auth("alice", "secret",
                     b"alice" + b"\x00" * 250, b"secret"),
                b"\x01\x01")
            self.assertEqual(
                auth("alice", "secret", b"alice",
                     b"secret" + b" " * 249),
                b"\x01\x01")
        finally:
            client.CFG = old_cfg

    def test_ticket_expiry(self):
        def ticket(age):
            issued = int(time.time()) - age
            return struct.pack(">I", issued) \
                + b"\x42" * 16 + b"\x00" * 4

        self.assertTrue(client._ticket_fresh(ticket(0)))
        self.assertTrue(client._ticket_fresh(ticket(120)))
        self.assertFalse(client._ticket_fresh(ticket(121)))
        self.assertFalse(client._ticket_fresh(ticket(-60)))
        self.assertFalse(client._ticket_fresh(b"\x00" * 24))
        reserved = bytearray(ticket(0))
        reserved[23] = 1
        self.assertFalse(client._ticket_fresh(bytes(reserved)))
        # An expired ticket is neither stored nor presented.
        old_cfg = client.CFG
        try:
            client.CFG = client.Config()
            client.CFG.server = "203.0.113.10"
            client.CFG.port = 43117
            client.CFG.psk = b"\xab" * 32
            client._tickets.clear()
            client.put_ticket(ticket(3600), 1, 2)
            self.assertEqual(
                client.get_ticket(1, 2), b"\x00" * 24)
            fresh = ticket(0)
            client.put_ticket(fresh, 1, 2)
            self.assertEqual(client.get_ticket(1, 2), fresh)
        finally:
            client.CFG = old_cfg
            client._tickets.clear()

    def test_windows_attr_plan(self):
        create, basic, sparse = client._windows_attr_plan(
            client._WIN_ATTR_HIDDEN | client._WIN_ATTR_ARCHIVE
            | client._WIN_ATTR_READONLY)
        self.assertEqual(create, client._WIN_ATTR_HIDDEN
                         | client._WIN_ATTR_ARCHIVE)
        self.assertEqual(basic, create
                         | client._WIN_ATTR_READONLY)
        self.assertFalse(sparse)
        create, basic, sparse = client._windows_attr_plan(
            client._WIN_ATTR_ENCRYPTED | client._WIN_ATTR_SPARSE)
        self.assertEqual(create, client._WIN_ATTR_ENCRYPTED)
        self.assertTrue(sparse)
        for attrs in (client._WIN_ATTR_OFFLINE,
                      client._WIN_ATTR_RECALL_OPEN,
                      client._WIN_ATTR_ENCRYPTED
                      | client._WIN_ATTR_COMPRESSED):
            with self.assertRaises(OSError):
                client._windows_attr_plan(attrs)

    def test_parse_reparse_target(self):
        def buffer(tag, target):
            encoded = target.encode("utf-16-le")
            header_len = 20 if tag == 0xA000000C else 16
            names = encoded + encoded
            head = struct.pack("<IHH", tag, header_len - 8
                               + len(names), 0)
            head += struct.pack("<HHHH", 0, len(encoded),
                                len(encoded), len(encoded))
            if tag == 0xA000000C:
                head += struct.pack("<I", 0)
            return head + names

        # A junction to the pipe namespace resolves to a UNC
        # pipe path, which the device check then refuses.
        # NT-namespace targets keep literal identity in
        # long form, whatever the prefix case.
        target = client._parse_reparse_target(
            buffer(0xA0000003, r"\??\UNC\localhost\pipe\evil"),
            r"C:\dir\config.json")
        self.assertEqual(
            target, r"\\?\UNC\localhost\pipe\evil")
        with self.assertRaises(OSError):
            client._reject_windows_device_path(target)
        target = client._parse_reparse_target(
            buffer(0xA0000003, r"\??\unc\localhost\pipe\evil"),
            r"C:\dir\config.json")
        self.assertEqual(
            target, r"\\?\UNC\localhost\pipe\evil")
        target = client._parse_reparse_target(
            buffer(0xA000000C, r"\??\C:\dir\CONIN$"),
            r"C:\dir\config.json")
        self.assertEqual(target, r"\\?\C:\dir\CONIN$")
        with self.assertRaises(OSError):
            client._reject_windows_device_path(target)
        # A trailing dot in an NT target is part of the
        # name, not normalization to strip.
        target = client._parse_reparse_target(
            buffer(0xA0000003, r"\??\C:\dir.\config.json"),
            r"C:\link")
        self.assertEqual(target, r"\\?\C:\dir.\config.json")
        # Relative and rooted targets are returned as
        # written for the traversal to splice.
        target = client._parse_reparse_target(
            buffer(0xA000000C, r"real\config.json"),
            r"C:\dir\config.json")
        self.assertEqual(target, r"real\config.json")
        with self.assertRaises(OSError):
            client._parse_reparse_target(
                buffer(0xA0000019, r"C:\dir\config.json"),
                r"C:\dir\config.json")
        # An embedded NUL would truncate the target at the
        # next CreateFileW; a lone surrogate has no valid
        # encoding. Both are refused, not repaired.
        with self.assertRaises(OSError):
            client._parse_reparse_target(
                buffer(0xA000000C, "C:\\dir\\config.json\x00x"),
                r"C:\dir\config.json")
        encoded = b"\x00\xd8"  # lone high surrogate
        names = encoded + encoded
        head = struct.pack("<IHH", 0xA000000C, 12 + len(names), 0)
        head += struct.pack("<HHHH", 0, len(encoded),
                            len(encoded), len(encoded))
        head += struct.pack("<I", 0)
        with self.assertRaises(OSError):
            client._parse_reparse_target(
                head + names, r"C:\dir\config.json")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no mkfifo")
    def test_fifo_config_refused(self):
        d = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, d)
        path = os.path.join(d, "config.json")
        os.mkfifo(path)
        self.addCleanup(os.unlink, path)
        with self._clean_env():
            with self.assertRaises(SystemExit):
                client.load_config([path])


class _FakeSock:
    def __init__(self):
        self.sent = []
        self.closed = False
        self.shutdowns = []

    def sendto(self, dg, addr):
        self.sent.append(dg)
        return len(dg)

    def shutdown(self, how):
        self.shutdowns.append(how)

    def close(self):
        self.closed = True


class _FakeApp:
    def __init__(self):
        self.events = []
        self.sent_event = threading.Event()

    def sendall(self, data):
        self.events.append(("data", bytes(data)))
        self.sent_event.set()

    def shutdown(self, how):
        self.events.append(("shutdown", how))


class CondFinZeroizeTest(unittest.TestCase):
    def _cfg(self, **kw):
        old = client.CFG
        cfg = client.Config()
        cfg.idle_timeout = kw.get("idle_timeout", 180)
        cfg.udp_mbps = kw.get("udp_mbps", 400)
        client.CFG = cfg
        self.addCleanup(setattr, client, "CFG", old)
        return cfg

    def _keys(self):
        return {"c2s_key": bytearray(b"K" * 32),
                "c2s_iv": bytearray(b"I" * 12),
                "s2c_key": bytearray(b"S" * 32),
                "s2c_iv": bytearray(b"J" * 12)}

    def _assert_zeroed(self, mapping):
        for value in mapping.values():
            self.assertEqual(bytes(value), bytes(len(value)))

    def test_udp_close_after_dead_zeroizes_and_closes(self):
        # A completed FIN exchange (and the other terminal
        # send-loop paths) mark the session dead first;
        # close() must still close the socket and zeroize,
        # without sending an RST for a dead session.
        s = make_udp_session()
        s.keys = self._keys()
        s.eph_priv = bytearray(b"E" * 32)
        s.sock = _FakeSock()
        s.peer = ("127.0.0.1", 43117)
        s.dead.set()
        s.close(send_rst=True)
        self._assert_zeroed(s.keys)
        self._assert_zeroed(s.early)
        self.assertEqual(bytes(s.eph_priv), bytes(32))
        self.assertTrue(s.sock.closed)
        self.assertEqual(s.sock.sent, [])
        self.assertTrue(s.status_event.is_set())
        s.close()  # idempotent
        self.assertIsNone(s._seal(client.DG_ACK, 1 << 56, b"x" * 24))
        with self.assertRaises(ValueError):
            s._hello_datagram()

    def test_udp_fin_completion_then_close_zeroizes(self):
        self._cfg()
        s = make_udp_session()
        s.keys = self._keys()
        s.eph_priv = bytearray(b"E" * 32)
        s.sock = _FakeSock()
        s.peer = ("127.0.0.1", 43117)
        s.hello_started = time.monotonic()
        s.reply_event.set()
        s.status_event.set()
        s.recv_fin = True
        s.fin_sent = True
        thread = threading.Thread(target=s._send_loop, daemon=True)
        thread.start()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertTrue(s.dead.is_set())
        s.close()
        self._assert_zeroed(s.keys)
        self._assert_zeroed(s.early)
        self.assertTrue(s.sock.closed)

    def test_udp_close_sends_rst_once_then_zeroizes(self):
        s = make_udp_session()
        s.keys = self._keys()
        s.sock = _FakeSock()
        s.peer = ("127.0.0.1", 43117)
        s.close(send_rst=True)
        self.assertEqual(len(s.sock.sent), 1)
        self.assertEqual(s.sock.sent[0][16], client.DG_RST)
        self._assert_zeroed(s.keys)
        s.close(send_rst=True)
        self.assertEqual(len(s.sock.sent), 1)

    def test_tcp_close_zeroizes_idempotent(self):
        sess = client.TCPSession(b"")
        sess.keys = self._keys()
        sess.sock = _FakeSock()
        sess.close()
        sess.close()
        self._assert_zeroed(sess.keys)
        self.assertTrue(sess.sock.closed)
        self.assertEqual(sess.sock.shutdowns, [socket.SHUT_RDWR] * 2)
        with self.assertRaises(OSError):
            sess.send_record(client.REC_FIN, b"")

    def test_send_wait_ignores_stale_deadlines(self):
        self._cfg()
        s = make_udp_session()
        s.keys = self._keys()
        now = 10000.0
        s.reply_event.set()
        # STATUS still pending: the hello retransmit time,
        # the idle deadline and the early-retire time are
        # all long past and must not clamp the wait to a
        # millisecond; the next live timer is the STATUS
        # re-request.
        s.last_hello_at = now - 100
        s.hello_started = now - 100
        s.status_requested_at = now - 0.2
        s.last_activity = now - 10000
        s.last_send_at = now
        s.reply_at = now - 100
        s.out_buf = bytearray(b"x")
        s.peer_rwnd = 0
        s.last_persist_at = now
        self.assertAlmostEqual(s._send_wait_locked(now), 0.3)
        self.assertAlmostEqual(s._send_wait_locked(now, 0.03), 0.03)
        # Queued/unacked data waits for the retransmit
        # deadline, not a fixed short poll.
        s.status_event.set()
        pkt = client._Pkt(1, client.DG_DATA, b"x")
        pkt.wire = b"w"
        pkt.first_sent = now
        pkt.deadline = now + 0.2
        s.unacked = {1: pkt}
        self.assertAlmostEqual(s._send_wait_locked(now), 0.2)

    def test_packetize_token_blocked_returns_pacing_wait(self):
        self._cfg(udp_mbps=1)
        s = make_udp_session()
        s.keys = self._keys()
        s.sock = _FakeSock()
        s.peer = ("127.0.0.1", 43117)
        s.hello_started = time.monotonic()
        s.out_buf = bytearray(b"x" * client.MAX_UDP_STREAM)
        s.cwnd = float(client.UNACKED_MAX_BYTES)
        s.peer_rwnd = client.UNACKED_MAX_BYTES
        s.tokens = 0.0
        now = time.monotonic()
        s.last_token_at = now
        with s.cond:
            hint = s._packetize_locked(now)
        self.assertIsNotNone(hint)
        self.assertGreater(hint, 0.005)
        self.assertEqual(len(s.out_buf), client.MAX_UDP_STREAM)
        self.assertEqual(s.next_seq, 1)
        self.assertEqual(s.unacked, {})

    def _sender_session(self, now):
        self._cfg(udp_mbps=1)
        s = make_udp_session()
        s.keys = self._keys()
        s.sock = _FakeSock()
        s.peer = ("127.0.0.1", 43117)
        s.hello_started = now
        s.cwnd = float(client.UNACKED_MAX_BYTES)
        s.peer_rwnd = client.UNACKED_MAX_BYTES
        s.last_token_at = now
        return s

    def test_retransmit_before_packetize_reserve(self):
        # A due retransmission spends the bucket ahead of
        # new data, and while it is token-blocked new
        # data leaves its full cost in reserve instead of
        # skimming the refill with a smaller packet.
        now = time.monotonic()
        s = self._sender_session(now)
        pkt = client._Pkt(1, client.DG_DATA, b"x" * 1200)
        pkt.wire = b"w" * 1280
        pkt.first_sent = pkt.sent_at = now - 1
        pkt.deadline = now
        s.unacked = {1: pkt}
        s.unacked_bytes = 1200 + client.DATA_PREFIX
        s.next_seq = 2
        s.out_buf = bytearray(b"y" * 1200)
        s.tokens = 1280.0
        with s.cond:
            _wait, reserve, exhausted = \
                s._retransmit_due_locked(now)
            self.assertFalse(exhausted)
            self.assertEqual(reserve, 0)
            self.assertEqual(s.sock.sent, [pkt.wire])
            self.assertEqual(s.tokens, 0.0)
            s._packetize_locked(now, reserve=reserve)
        self.assertEqual(len(s.out_buf), 1200)
        self.assertEqual(s.next_seq, 2)
        # Blocked retransmission: the reserve holds the
        # refill even against a small new packet, and
        # packetizing resumes above the reserve.
        s.sock.sent = []
        pkt.deadline = now
        s.out_buf = bytearray(b"y" * 10)
        s.tokens = 1000.0
        with s.cond:
            _wait, reserve, _exhausted = \
                s._retransmit_due_locked(now)
            self.assertEqual(reserve, 1280)
            self.assertEqual(s.sock.sent, [])
            s._packetize_locked(now, reserve=reserve)
            self.assertEqual(bytes(s.out_buf), b"y" * 10)
            self.assertEqual(s.tokens, 1000.0)
            s.tokens = 1280.0 + 77
            s._packetize_locked(now, reserve=reserve)
        self.assertEqual(bytes(s.out_buf), b"")
        self.assertGreaterEqual(s.tokens, 1280.0)

    def test_rtt_echo_tied_to_acked_packet_karn(self):
        now = time.monotonic()

        def session(specs):
            s = make_udp_session()
            s.next_seq = max(seq for seq, _ts, _r, _age
                             in specs) + 1
            for seq, send_ts, retries, age in specs:
                pkt = client._Pkt(seq, client.DG_DATA,
                                  b"x" * 10)
                pkt.wire = b"w" * 128
                pkt.send_ts = send_ts
                pkt.retries = retries
                pkt.first_sent = pkt.sent_at = now - age
                s.unacked[seq] = pkt
            s.unacked_bytes = len(specs) * (
                10 + client.DATA_PREFIX)
            return s

        # Tied echo on a cumulative advance samples the
        # acknowledged packet's local age.
        s = session([(1, 111, 0, 0.2)])
        with s.lock:
            s._process_ack_locked(2, 0, 100000, 111, now)
        self.assertAlmostEqual(s.srtt, 0.2)
        # A free-floating echo samples nothing.
        s = session([(1, 111, 0, 0.2)])
        with s.lock:
            s._process_ack_locked(2, 0, 100000, 999, now)
        self.assertIsNone(s.srtt)
        # SACK-only progress samples nothing.
        s = session([(2, 222, 0, 0.2), (3, 333, 0, 0.2)])
        s.last_ack_next = 2
        with s.lock:
            s._process_ack_locked(2, 1, 100000, 333, now)
        self.assertIsNone(s.srtt)
        self.assertIn(2, s.unacked)
        # Any retransmitted packet in the acknowledged
        # span suppresses the sample (Karn).
        s = session([(1, 111, 1, 0.2), (2, 222, 0, 0.2)])
        with s.lock:
            s._process_ack_locked(3, 0, 100000, 222, now)
        self.assertIsNone(s.srtt)
        # An age outside the bound samples nothing.
        s = session([(1, 111, 0, 11.0)])
        with s.lock:
            s._process_ack_locked(2, 0, 100000, 111, now)
        self.assertIsNone(s.srtt)

    def test_ack_charged_and_deferred(self):
        now = time.monotonic()
        s = self._sender_session(now)
        s.tokens = 1000.0
        s.last_token_at = time.monotonic()
        with s.lock:
            self.assertTrue(s._send_ack_locked())
        self.assertEqual(len(s.sock.sent), 1)
        self.assertAlmostEqual(
            s.tokens, 1000.0 - len(s.sock.sent[0]), delta=5)
        # Below the gate the ACK defers coalesced, then
        # sends past the bound charging into debt.
        s.sock.sent = []
        s.tokens = 0.0
        s.last_token_at = time.monotonic()
        s.ack_count = 2
        with s.lock:
            self.assertFalse(s._send_ack_locked())
        self.assertEqual(s.sock.sent, [])
        self.assertIsNotNone(s.ack_due_at)
        self.assertIsNotNone(s.ack_deferred_since)
        s.ack_deferred_since -= 0.2
        s.tokens = 0.0
        s.last_token_at = time.monotonic()
        with s.lock:
            self.assertTrue(s._send_ack_locked())
        self.assertEqual(len(s.sock.sent), 1)
        self.assertAlmostEqual(
            s.tokens, -len(s.sock.sent[0]), delta=5)
        self.assertIsNone(s.ack_due_at)
        self.assertIsNone(s.ack_deferred_since)
        # A forced ACK (the handshake proof) sends at
        # once below the gate, still charged.
        s.sock.sent = []
        s.tokens = 0.0
        s.last_token_at = time.monotonic()
        with s.lock:
            self.assertTrue(s._send_ack_locked(force=True))
        self.assertEqual(len(s.sock.sent), 1)
        self.assertLess(s.tokens, 0)

    def test_persist_probe_one_byte_per_rto(self):
        now = time.monotonic()
        s = self._sender_session(now)
        s.peer_rwnd = 0
        s.rto = 0.5
        s.out_buf = bytearray(b"x" * 5000)
        s.tokens = 65536.0
        # Inside one RTO of the last probe: nothing.
        s.last_persist_at = now - 0.25
        with s.cond:
            s._packetize_locked(now)
        self.assertEqual(s.sock.sent, [])
        self.assertEqual(len(s.out_buf), 5000)
        # Due: exactly one byte of new data, however
        # much is queued behind the closed window.
        s.last_persist_at = now - 0.5
        with s.cond:
            s._packetize_locked(now)
        self.assertEqual(len(s.sock.sent), 1)
        self.assertEqual(len(s.unacked[1].data), 1)
        self.assertEqual(len(s.out_buf), 4999)
        self.assertEqual(s.last_persist_at, now)
        # With the probe in flight the next probe is a
        # retransmission of it, once per RTO, and is not
        # a loss event.
        pkt = s.unacked[1]
        pkt.deadline = now + 10
        cwnd = s.cwnd
        with s.cond:
            s._retransmit_due_locked(now + 0.25)
            self.assertEqual(len(s.sock.sent), 1)
            s._retransmit_due_locked(now + 0.5)
        self.assertEqual(len(s.sock.sent), 2)
        self.assertEqual(s.sock.sent[0], s.sock.sent[1])
        self.assertEqual(pkt.retries, 1)
        self.assertEqual(s.cwnd, cwnd)
        self.assertEqual(s.last_persist_at, now + 0.5)

    def test_pre_reply_buffer_status_priority(self):
        s = make_udp_session()
        s.peer = ("127.0.0.1", 43117)
        s.sock = _FakeSock()
        s.hello_started = time.monotonic()

        def dg(typ, seq):
            return (s.sid + bytes((typ,))
                    + struct.pack(">Q", seq)
                    + bytes([seq & 0xFF]) * 39)

        with s.lock:
            for seq in range(1, client.PRE_REPLY_MAX_PKTS + 1):
                s._buffer_pre_reply_locked(
                    dg(client.DG_DATA, seq), s.peer,
                    client.DG_DATA)
            # A duplicate takes no second slot, and a
            # further non-STATUS datagram is dropped at
            # the cap.
            s._buffer_pre_reply_locked(
                dg(client.DG_DATA, 1), s.peer, client.DG_DATA)
            s._buffer_pre_reply_locked(
                dg(client.DG_DATA, 999), s.peer,
                client.DG_DATA)
            self.assertEqual(
                len(s.pre_reply), client.PRE_REPLY_MAX_PKTS)
            # STATUS evicts the oldest non-STATUS entry.
            status = dg(client.DG_STATUS, 7)
            s._buffer_pre_reply_locked(
                status, s.peer, client.DG_STATUS)
        self.assertEqual(
            len(s.pre_reply), client.PRE_REPLY_MAX_PKTS)
        held = [held for held, _addr in s.pre_reply]
        self.assertIn(status, held)
        self.assertNotIn(dg(client.DG_DATA, 1), held)
        self.assertEqual(
            s.pre_reply_bytes,
            sum(len(held) for held in held))
        # The same datagram arriving twice before the
        # reply is buffered once through the full path.
        s2 = make_udp_session()
        s2.peer = ("127.0.0.1", 43117)
        s2.sock = _FakeSock()
        s2.hello_started = time.monotonic()
        raw = (s2.sid + bytes((client.DG_DATA,))
               + struct.pack(">Q", 1) + b"\x00" * 39)
        now = time.monotonic()
        self.assertEqual(
            s2._handle_datagram(raw, s2.peer, now), [])
        self.assertEqual(
            s2._handle_datagram(raw, s2.peer, now), [])
        self.assertEqual(len(s2.pre_reply), 1)

    def _waiter(self, sess):
        woke = threading.Event()

        def wait():
            with sess.cond:
                sess.cond.wait(2)
            woke.set()

        thread = threading.Thread(target=wait, daemon=True)
        thread.start()
        time.sleep(0.05)
        return thread, woke

    def test_rwnd_reopen_and_ack_due_notify(self):
        s = make_udp_session()
        s.peer_rwnd = 0
        s.next_seq = 2
        s.last_ack_next = 1
        thread, woke = self._waiter(s)
        with s.lock:
            s._process_ack_locked(1, 0, 100000, 0, time.monotonic())
        thread.join(timeout=1)
        self.assertTrue(woke.is_set())
        self.assertEqual(s.peer_rwnd, 100000)

        s2 = make_udp_session()
        thread, woke = self._waiter(s2)
        with s2.lock:
            s2._request_ack_locked(False)
        thread.join(timeout=1)
        self.assertTrue(woke.is_set())
        self.assertIsNotNone(s2.ack_due_at)

    def test_dup_ack_rwnd_may_grow_not_shrink(self):
        # A duplicate ACK (no cumulative advance, nothing
        # newly acked through SACK) may reopen the window
        # but must not shrink it; an ACK that newly acks
        # data may move it either way.
        s = make_udp_session()
        s.peer_rwnd = 100000
        s.next_seq = 5
        s.last_ack_next = 2
        for seq in (2, 3):
            s.unacked[seq] = client._Pkt(
                seq, client.DG_DATA, b"x" * 10)
        s.unacked_bytes = 2 * (10 + client.DATA_PREFIX)
        now = time.monotonic()
        with s.lock:
            s._process_ack_locked(2, 0, 1000, 0, now)
            self.assertEqual(s.peer_rwnd, 100000)
            s._process_ack_locked(2, 0, 200000, 0, now)
            self.assertEqual(s.peer_rwnd, 200000)
            # SACK newly acks seq 3: the smaller rwnd is
            # tied to freed receiver space and applies.
            s._process_ack_locked(2, 1, 5000, 0, now)
            self.assertEqual(s.peer_rwnd, 5000)
            self.assertNotIn(3, s.unacked)
            # Cumulative advance likewise.
            s._process_ack_locked(3, 0, 4000, 0, now)
            self.assertEqual(s.peer_rwnd, 4000)

    def test_queue_data_after_fin_sent(self):
        s = make_udp_session()
        s.fin_sent = True
        s.queue_data(b"")  # empty queueing stays a no-op
        with self.assertRaises(OSError):
            s.queue_data(b"x")
        self.assertEqual(bytes(s.out_buf), b"")
        # FIN only pending: queued data still packetizes
        # ahead of the FIN.
        s2 = make_udp_session()
        s2.fin_pending = True
        s2.queue_data(b"abc")
        self.assertEqual(bytes(s2.out_buf), b"abc")

    def test_cookie_hello_after_early_retire_refuses(self):
        # The cookie form was never built before the reply
        # retired (zeroized) the early keys: building it now
        # would seal the target under an all-zero hello key,
        # and the cached seq-0 datagram must not go out
        # again either. Both forms refuse and the caches are
        # dropped.
        s = make_udp_session()
        first = s._hello_datagram()
        self.assertTrue(first)
        s.early_retired = True
        s._zeroize_early()
        self.assertIsNone(s._hello_dg0)
        s.cookie = (int(time.time()) + 60, bytes([5]) * 32)
        with self.assertRaises(ValueError):
            s._hello_datagram()
        self.assertIsNone(s._hello_dg1)
        s.cookie = None
        with self.assertRaises(ValueError):
            s._hello_datagram()
        # Early DATA seals refuse the same way.
        self.assertIsNone(s._seal(client.DG_DATA, 1, b"x" * 24,
                                  early=True))

    def test_cached_hello_after_close_not_sent(self):
        # A cached sealed hello is not resent after close,
        # and close drops the caches.
        s = make_udp_session()
        s.peer = ("127.0.0.1", 43117)
        s.sock = _FakeSock()
        s._send_hello()
        self.assertEqual(len(s.sock.sent), 1)
        s.close()
        self.assertIsNone(s._hello_dg0)
        self.assertIsNone(s._hello_dg1)
        s._send_hello()
        self.assertEqual(len(s.sock.sent), 1)
        with self.assertRaises(ValueError):
            s._hello_datagram()

    def test_retry_after_reply_and_retire_sends_nothing(self):
        # A RETRY racing the reply: once the reply landed and
        # the early keys retired, the cookie is not accepted
        # and no hello is sealed or sent, and the established
        # status is not clobbered by a stale hello send.
        s = make_udp_session()
        s.peer = ("127.0.0.1", 43117)
        s.sock = _FakeSock()
        s._send_hello()
        self.assertEqual(len(s.sock.sent), 1)
        s.reply_event.set()
        s.status = 0
        s.early_retired = True
        s._zeroize_early()
        retry = bytearray(b"\xAB" * s.hello_total)
        retry[0:16] = s.sid
        retry[16] = client.DG_RETRY
        retry[17:25] = bytes(8)
        struct.pack_into(">I", retry, 25, int(time.time()) + 60)
        s.last_hello_at = time.monotonic() - 1
        s._handle_retry(bytes(retry), s.peer, 0, time.monotonic())
        self.assertIsNone(s.cookie)
        self.assertEqual(len(s.sock.sent), 1)
        s.cookie = (int(time.time()) + 60, bytes([6]) * 32)
        s._send_hello()
        self.assertEqual(len(s.sock.sent), 1)
        self.assertEqual(s.status, 0)
        self.assertFalse(s.dead.is_set())

    def test_recv_fin_notifies_cond(self):
        # With our FIN already acked, the peer FIN completes
        # the session; the send loop must wake on the
        # transition, not on its wait timeout.
        s = make_udp_session()
        thread, woke = self._waiter(s)
        with s.lock:
            out = s._deliver_locked(1, client.DG_FIN, b"",
                                    time.monotonic())
        self.assertEqual(out, [(client.DG_FIN, b"")])
        thread.join(timeout=1)
        self.assertTrue(woke.is_set())
        self.assertTrue(s.recv_fin)

    def test_queue_data_blocked_wakes_on_dead(self):
        s = make_udp_session()
        s.out_buf = bytearray(client.UNACKED_MAX_BYTES)
        errors = []

        def queue():
            try:
                s.queue_data(b"x")
            except OSError as e:
                errors.append(e)

        thread = threading.Thread(target=queue, daemon=True)
        thread.start()
        time.sleep(0.05)
        self.assertTrue(thread.is_alive())
        with s.cond:
            s._set_dead_locked()
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)


class AppWriterQueueTest(unittest.TestCase):
    def test_empty_queue_eof(self):
        app = _FakeApp()
        writer = client.AppWriter(app)
        writer.finish()
        writer.open()
        writer.wait_drained(no_progress_timeout=2)
        self.assertEqual(app.events, [("shutdown", socket.SHUT_WR)])

    def test_queued_data_ahead_of_eof_sent_without_defer_wait(self):
        app = _FakeApp()
        writer = client.AppWriter(app)
        writer.data(b"abc")
        with writer.cond:
            writer.producers += 1  # a producer still in flight
        writer.finish()
        start = time.monotonic()
        writer.open()
        self.assertTrue(app.sent_event.wait(1))
        # Queued data is not held behind the deferred EOF.
        self.assertLess(time.monotonic() - start, 0.04)
        self.assertEqual(app.events, [("data", b"abc")])
        with writer.cond:
            writer.producers -= 1
            writer.cond.notify_all()
        writer.wait_drained(no_progress_timeout=2)
        self.assertEqual(app.events, [("data", b"abc"),
                                      ("shutdown", socket.SHUT_WR)])

    def test_producer_only_eof_waits_for_producer(self):
        app = _FakeApp()
        writer = client.AppWriter(app)
        with writer.cond:
            writer.producers += 1
        writer.finish()
        writer.open()
        time.sleep(0.1)
        self.assertEqual(app.events, [])
        with writer.cond:
            writer.producers -= 1
            writer.cond.notify_all()
        writer.wait_drained(no_progress_timeout=2)
        self.assertEqual(app.events, [("shutdown", socket.SHUT_WR)])


class EarlyAndControlTest(unittest.TestCase):
    def _cfg(self):
        old = client.CFG
        cfg = client.Config()
        cfg.idle_timeout = 180
        cfg.udp_mbps = 400
        client.CFG = cfg
        self.addCleanup(setattr, client, "CFG", old)
        return cfg

    def test_control_counter_starts_at_one(self):
        s = make_udp_session()
        with s.lock:
            first = s._next_ctrl_seq_locked(client.DG_ACK)
            second = s._next_ctrl_seq_locked(client.DG_STATUS)
        self.assertEqual(first, (client.DG_ACK << 56) | 1)
        self.assertEqual(second, (client.DG_STATUS << 56) | 2)
        with s.lock:
            # Counter 0 is never accepted, counter 1 is
            # fresh once, and a replay is not fresh again.
            self.assertFalse(s._ctrl_fresh_locked(
                client.DG_ACK, client.DG_ACK << 56))
            self.assertTrue(s._ctrl_fresh_locked(
                client.DG_ACK, (client.DG_ACK << 56) | 1))
            self.assertFalse(s._ctrl_fresh_locked(
                client.DG_ACK, (client.DG_ACK << 56) | 1))

    def _packetize_session(self, presented, hello_age=0.0):
        self._cfg()
        s = make_udp_session()
        s.sock = _FakeSock()
        s.peer = ("127.0.0.1", 43117)
        now = time.monotonic()
        s.hello_started = now - hello_age
        s.presented_ticket = presented
        s.out_buf = bytearray(b"hello")
        s.cwnd = float(client.UNACKED_MAX_BYTES)
        s.peer_rwnd = client.UNACKED_MAX_BYTES
        s.tokens = 65536.0
        s.last_token_at = now
        with s.cond:
            s._packetize_locked(now)
        return s

    def test_early_data_only_with_presented_ticket(self):
        # Without a ticket early DATA cannot be delivered,
        # so it stays buffered for FS keys.
        s = self._packetize_session(presented=False)
        self.assertEqual(s.sock.sent, [])
        self.assertEqual(bytes(s.out_buf), b"hello")
        # With a ticket it goes out early, inside the
        # hello+3s window only.
        s = self._packetize_session(presented=True)
        self.assertEqual(len(s.sock.sent), 1)
        self.assertTrue(s.unacked[1].early)
        s = self._packetize_session(presented=True,
                                    hello_age=4.0)
        self.assertEqual(s.sock.sent, [])
        self.assertEqual(bytes(s.out_buf), b"hello")

    def _early_datagram(self, s):
        data = struct.pack(">IQQI", 0, 1, 0, 1024) + b"hi"
        pt = struct.pack(">H", len(data)) + data
        pt += b"\x00" * (87 - len(pt))
        ad = client.make_ad(client.TR_UDP, s.mode, 1,
                            client.DG_DATA, 1, s.sid)
        ct = client.aead_seal(
            s.early["early_s2c_key"],
            client.make_nonce(s.early["early_s2c_iv"], 1),
            pt, ad)
        return s.sid + bytes((client.DG_DATA,)) \
            + struct.pack(">Q", 1) + ct

    def _early_session(self, now, hello_age, reply_age=None,
                       accepted=0, cookie=False):
        s = make_udp_session()
        s.peer = ("127.0.0.1", 43117)
        s.sock = _FakeSock()
        s.hello_started = now - hello_age
        s.keys = {"c2s_key": bytearray(b"K" * 32),
                  "c2s_iv": bytearray(b"I" * 12),
                  "s2c_key": bytearray(b"S" * 32),
                  "s2c_iv": bytearray(b"J" * 12)}
        if reply_age is not None:
            s.reply_at = now - reply_age
            s.early_accepted = accepted
            s.cookie_presented = cookie
        return s

    def test_early_receive_window_and_acceptance(self):
        now = time.monotonic()
        # Past hello+3s, even before any reply.
        s = self._early_session(now, hello_age=4.0)
        self.assertEqual(s._handle_datagram(
            self._early_datagram(s), s.peer, now), [])
        # Reply known, not accepted, no cookie presented.
        s = self._early_session(now, hello_age=1.0,
                                reply_age=0.5, accepted=0)
        self.assertEqual(s._handle_datagram(
            self._early_datagram(s), s.peer, now), [])
        # A presented cookie permits early s2c data
        # without the accepted flag.
        s = self._early_session(now, hello_age=1.0,
                                reply_age=0.5, accepted=0,
                                cookie=True)
        self.assertEqual(s._handle_datagram(
            self._early_datagram(s), s.peer, now),
            [(client.DG_DATA, b"hi")])
        # Accepted, but past reply+2s.
        s = self._early_session(now, hello_age=2.9,
                                reply_age=2.5, accepted=1)
        self.assertEqual(s._handle_datagram(
            self._early_datagram(s), s.peer, now), [])

    def test_hello_and_retry_seq_forms(self):
        s = make_udp_session()
        s.peer = ("127.0.0.1", 43117)
        s.sock = _FakeSock()
        first = s._hello_datagram()
        self.assertEqual(hello_seq(s, first), 0)
        s.cookie = (int(time.time()) + 60, bytes([7]) * 32)
        self.assertEqual(hello_seq(s, s._hello_datagram()), 1)
        # A RETRY is only the seq-0 form; any other seq is
        # ignored rather than selecting a cookie form.
        s2 = make_udp_session()
        s2.peer = ("127.0.0.1", 43117)
        s2.sock = _FakeSock()
        s2._hello_datagram()
        now = time.monotonic()
        s2.last_hello_at = now
        for seq, want_cookie in ((1, False), (0, True)):
            retry = bytearray(b"\xAB" * s2.hello_total)
            retry[0:16] = s2.sid
            retry[16] = client.DG_RETRY
            retry[17:25] = struct.pack(">Q", seq)
            struct.pack_into(">I", retry, 25,
                             int(time.time()) + 60)
            s2._handle_retry(bytes(retry), s2.peer, seq, now)
            self.assertEqual(s2.cookie is not None,
                             want_cookie)


class ConfigRegressionTest(unittest.TestCase):
    def _write(self, content):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        self.addCleanup(os.unlink, path)
        return path

    def _env(self, **extra):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("SPECTER_")}
        env.update(extra)
        return mock.patch.dict(os.environ, env, clear=True)

    def test_nested_duplicate_keys_fatal_when_overridden(self):
        # A duplicate inside a nested value is fatal even
        # when an environment override masks that key.
        content = ('{"server": "198.51.100.7", "psk": "%s", '
                   '"transport": {"x": 1, "x": 2}}'
                   % ("ab" * 32))
        path = self._write(content)
        with self._env(SPECTER_TRANSPORT="tcp"):
            with self.assertRaises(SystemExit):
                client.load_config([path])
        content = ('{"server": "198.51.100.7", '
                   '"server": "198.51.100.8", "psk": "%s"}'
                   % ("ab" * 32))
        path = self._write(content)
        with self._env(SPECTER_SERVER="198.51.100.9"):
            with self.assertRaises(SystemExit):
                client.load_config([path])

    def test_dummy_server_not_completed_by_env_psk(self):
        dummy = json.dumps(
            {"server": "203.0.113.10", "port": 43117,
             "transport": "auto", "mux": "off",
             "psk": "REPLACE_WITH_64_HEX_CHARS_FROM_SERVER"})
        path = self._write(dummy)
        with self._env(SPECTER_PSK="ab" * 32):
            with self.assertRaises(SystemExit):
                client.load_config([path])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), dummy)
        # A complete environment still bypasses the dummy.
        with self._env(SPECTER_PSK="ab" * 32,
                       SPECTER_SERVER="198.51.100.7"):
            cfg = client.load_config([path])
        self.assertEqual(cfg.server, "198.51.100.7")
        self.assertEqual(cfg.config_path, path)
        # Editing only the PSK in the file does not
        # complete the placeholder server either.
        edited = json.dumps(
            {"server": "203.0.113.10", "port": 43117,
             "transport": "auto", "mux": "off",
             "psk": "ab" * 32})
        path = self._write(edited)
        with self._env():
            with self.assertRaises(SystemExit):
                client.load_config([path])
        # A real server_ip beside the placeholder is
        # complete: the placeholder is never dialed.
        pinned = json.dumps(
            {"server": "203.0.113.10", "port": 43117,
             "transport": "auto", "mux": "off",
             "server_ip": "198.51.100.7",
             "psk": "ab" * 32})
        path = self._write(pinned)
        with self._env():
            cfg = client.load_config([path])
        self.assertEqual(cfg.server_ip, "198.51.100.7")

    def test_control_characters_not_strip_laundered(self):
        body = {"server": "198.51.100.7", "psk": "ab" * 32,
                "mux": "off"}
        path = self._write(json.dumps(body))
        for extra in ({"SPECTER_PSK": "\t" + "ab" * 32},
                      {"SPECTER_PSK": "ab" * 32 + "\n"},
                      {"SPECTER_TRANSPORT": "\ntcp"},
                      {"SPECTER_MUX": "\toff"},
                      {"SPECTER_UDP_CC": "delay\r"}):
            with self.subTest(extra=extra):
                with self._env(**extra):
                    with self.assertRaises(SystemExit):
                        client.load_config([path])
        # The same value in the file is invalid even when
        # the environment masks it.
        body["transport"] = "\ttcp"
        path = self._write(json.dumps(body))
        with self._env(SPECTER_TRANSPORT="udp"):
            with self.assertRaises(SystemExit):
                client.load_config([path])
        # Plain-space trimming still works.
        body["transport"] = " tcp "
        path = self._write(json.dumps(body))
        with self._env():
            cfg = client.load_config([path])
        self.assertEqual(cfg.transport, "tcp")

    def test_dummy_written_only_after_env_validation(self):
        # A first run with an unrelated invalid
        # environment value fails on that value and
        # plants no dummy config.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base, 0o700)
            path = os.path.join(base, "config.json")
            created = []
            def create(target, content):
                created.append(target)
                return True, None
            for extra in (
                    {"SPECTER_TRANSPORT": "sctp"},
                    {"SPECTER_PORT": "abc"},
                    {"SPECTER_LOG": "loud"},
                    {"SPECTER_SOCKS_LISTEN": "bad"},
                    {"SPECTER_SOCKS_USER": "alice"},
                    {"SPECTER_UDP_CC": "cubic"}):
                with self.subTest(extra=extra):
                    with self._env(**extra):
                        with mock.patch.object(
                                client, "_default_config_path",
                                return_value=path), \
                                mock.patch.object(
                                    client,
                                    "_create_dummy_config",
                                    side_effect=create):
                            with self.assertRaises(SystemExit):
                                client.load_config([])
                    self.assertEqual(created, [])
            # With the environment clean, the dummy is
            # written and named as the problem.
            with self._env():
                with mock.patch.object(
                        client, "_default_config_path",
                        return_value=path), \
                        mock.patch.object(
                            client, "_create_dummy_config",
                            side_effect=create):
                    with self.assertRaises(SystemExit):
                        client.load_config([])
            self.assertEqual(created, [path])

    def test_bracketed_or_slashed_server_refused(self):
        for server in ("[::1]", "example.com/path",
                       "example.com\\path"):
            with self.subTest(server=server):
                with self.assertRaises(SystemExit):
                    client._validate_config_file_values(
                        {"server": server})
                body = {"server": "198.51.100.7",
                        "psk": "ab" * 32, "mux": "off"}
                path = self._write(json.dumps(body))
                with self._env(SPECTER_SERVER=server):
                    with self.assertRaises(SystemExit):
                        client.load_config([path])
        with self.assertRaises(SystemExit):
            client.parse_listen("[fe80::1%eth0]:1080")
        self.assertEqual(
            client.parse_listen("[::1]:1080"), ("::1", 1080))

    def test_hostname_warning_latched(self):
        cfg = client.Config()
        cfg.server = "host.invalid"
        cfg.server_ip = ""
        cfg.port = 43117
        warnings = []
        client._resolve_warned.discard("host.invalid")
        client._resolve_cache.clear()
        with mock.patch.object(client, "CFG", cfg), \
                mock.patch.object(
                    client.socket, "getaddrinfo",
                    side_effect=OSError("no such host")), \
                mock.patch.object(
                    client, "log",
                    side_effect=lambda level, msg:
                        warnings.append((level, msg))):
            for _ in range(3):
                with self.assertRaises(OSError):
                    client.resolve_server(socket.SOCK_STREAM)
        self.assertEqual(len(warnings), 1)

    def test_default_config_beside_real_script(self):
        base = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, base)
        real_dir = os.path.join(base, "real")
        link_dir = os.path.join(base, "link")
        os.mkdir(real_dir)
        os.mkdir(link_dir)
        self.addCleanup(os.rmdir, real_dir)
        self.addCleanup(os.rmdir, link_dir)
        script = os.path.join(real_dir, "client.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write("")
        self.addCleanup(os.unlink, script)
        link = os.path.join(link_dir, "client.py")
        try:
            os.symlink(script, link)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.addCleanup(os.unlink, link)
        self.assertEqual(
            client._default_config_path(link),
            os.path.join(os.path.realpath(real_dir),
                         "config.json"))


class DarwinAncestorTest(unittest.TestCase):
    def test_ancestor_acl_grants(self):
        allow = client._darwin_acl_allow_broad
        for perm in (client._DARWIN_ACL_WRITE,
                     client._DARWIN_ACL_APPEND,
                     client._DARWIN_ACL_WRITE_ATTRS,
                     client._DARWIN_ACL_WRITE_EXTATTRS,
                     client._DARWIN_ACL_GENERIC_WRITE):
            self.assertTrue(allow({perm}, True, parent=True))
            self.assertFalse(allow({perm}, True,
                                   parent=False))
        for perm in (client._DARWIN_ACL_DELETE,
                     client._DARWIN_ACL_DELETE_CHILD,
                     client._DARWIN_ACL_WRITE_SECURITY,
                     client._DARWIN_ACL_CHANGE_OWNER,
                     client._DARWIN_ACL_GENERIC_ALL):
            self.assertTrue(allow({perm}, True,
                                  parent=False))

    @unittest.skipIf(os.name == "nt", "unix traversal")
    def test_traverse_marks_only_final_parent(self):
        base = tempfile.mkdtemp()
        sub = os.path.join(base, "sub")
        os.mkdir(sub)
        path = os.path.join(sub, "config.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write("{}")
        self.addCleanup(os.rmdir, base)
        self.addCleanup(os.rmdir, sub)
        self.addCleanup(os.unlink, path)
        seen = {}

        def record(fd, st, execute_only=False, path=None,
                   parent=True, child_owner_insecure=False):
            seen[(st.st_dev, st.st_ino)] = parent
            return False

        with mock.patch.object(client, "_unix_dir_broad",
                               record):
            res = client._unix_traverse(path, "open")
            os.close(res["fd"])
        sub_st = os.stat(sub)
        base_st = os.stat(base)
        self.assertTrue(seen[(sub_st.st_dev, sub_st.st_ino)])
        self.assertFalse(
            seen[(base_st.st_dev, base_st.st_ino)])


class OwnQAClientTest(unittest.TestCase):
    def _session(self):
        s = make_udp_session()
        s.peer = ("127.0.0.1", 43117)
        s.sock = _FakeSock()
        s.keys = {"c2s_key": bytearray(b"K" * 32),
                  "c2s_iv": bytearray(b"I" * 12),
                  "s2c_key": bytearray(b"S" * 32),
                  "s2c_iv": bytearray(b"J" * 12)}
        s.last_recv_at = 1000.0
        return s

    def _dg(self, s, typ, seq, data, pad=0):
        pt = struct.pack(">H", len(data)) + data
        pt += b"\x00" * pad
        if 25 + len(pt) + 16 < 64:
            pt += b"\x00" * (64 - 25 - len(pt) - 16)
        ad = client.make_ad(client.TR_UDP, s.mode, 1,
                            typ, seq, s.sid)
        ct = client.aead_seal(
            s.keys["s2c_key"],
            client.make_nonce(s.keys["s2c_iv"], seq),
            pt, ad)
        return s.sid + bytes((typ,)) \
            + struct.pack(">Q", seq) + ct

    def test_oversize_data_and_padding_rejected(self):
        s = self._session()
        prefix = struct.pack(">IQQI", 0, 1, 0, 1024)
        # One byte past the chunk cap: rejected, no
        # liveness or FS-proof credit.
        big = prefix + b"x" * (client.MAX_UDP_STREAM + 1)
        self.assertEqual(s._handle_datagram(
            self._dg(s, client.DG_DATA, 1, big),
            s.peer, 2000.0), [])
        self.assertEqual(s.last_recv_at, 1000.0)
        self.assertFalse(s.early_retired)
        # Padding past the cap is rejected the same way.
        self.assertEqual(s._handle_datagram(
            self._dg(s, client.DG_DATA, 1, prefix + b"hi",
                     pad=client.MAX_PAD + 1),
            s.peer, 2000.0), [])
        self.assertEqual(s.last_recv_at, 1000.0)
        self.assertFalse(s.early_retired)
        # Exactly at the chunk cap is accepted.
        full = prefix + b"x" * client.MAX_UDP_STREAM
        got = s._handle_datagram(
            self._dg(s, client.DG_DATA, 1, full),
            s.peer, 2000.0)
        self.assertEqual(
            got, [(client.DG_DATA,
                   b"x" * client.MAX_UDP_STREAM)])
        self.assertEqual(s.last_recv_at, 2000.0)
        self.assertTrue(s.early_retired)

    def test_credit_only_accepted_fresh(self):
        s = self._session()
        # Malformed ACK payload earns nothing.
        seq = (client.DG_ACK << 56) | 1
        s._handle_datagram(
            self._dg(s, client.DG_ACK, seq, b"\x00" * 10),
            s.peer, 2000.0)
        self.assertEqual(s.last_recv_at, 1000.0)
        self.assertFalse(s.early_retired)
        # Fresh ACK credits and retires early keys.
        ack = self._dg(s, client.DG_ACK, seq, b"\x00" * 24)
        s._handle_datagram(ack, s.peer, 2000.0)
        self.assertEqual(s.last_recv_at, 2000.0)
        self.assertTrue(s.early_retired)
        # Its replay earns nothing.
        s.last_recv_at = 1000.0
        s._handle_datagram(ack, s.peer, 3000.0)
        self.assertEqual(s.last_recv_at, 1000.0)
        # Duplicate DATA earns nothing.
        prefix = struct.pack(">IQQI", 0, 1, 0, 1024)
        dg = self._dg(s, client.DG_DATA, 1, prefix + b"hi")
        s._handle_datagram(dg, s.peer, 2000.0)
        self.assertEqual(s.last_recv_at, 2000.0)
        s.last_recv_at = 1000.0
        s._handle_datagram(dg, s.peer, 3000.0)
        self.assertEqual(s.last_recv_at, 1000.0)

    def test_incoming_seq_ceiling_rejected(self):
        s = self._session()
        prefix = struct.pack(">IQQI", 0, 1, 0, 1024)
        got = s._handle_datagram(
            self._dg(s, client.DG_DATA, client.SEQ_CEILING,
                     prefix + b"hi"),
            s.peer, 2000.0)
        self.assertEqual(got, [])
        self.assertEqual(s.last_recv_at, 1000.0)
        self.assertFalse(s.early_retired)
        seq = (client.DG_ACK << 56) | client.CTRL_SEQ_CEILING
        s._handle_datagram(
            self._dg(s, client.DG_ACK, seq, b"\x00" * 24),
            s.peer, 2000.0)
        self.assertEqual(s.last_recv_at, 1000.0)
        self.assertFalse(s.early_retired)

    def test_malformed_udpdg_no_credit(self):
        s = self._session()
        s.mode = client.MODE_UDP_DGRAM
        seq = (client.DG_UDPDG << 56) | 7
        got = s._handle_datagram(
            self._dg(s, client.DG_UDPDG, seq, b"\x09\x01\x02"),
            s.peer, 2000.0)
        self.assertEqual(got, [])
        self.assertEqual(s.last_recv_at, 1000.0)
        self.assertFalse(s.early_retired)
        # The counter was not burned: the same counter
        # with a valid address form is accepted.
        good = b"\x01\x7f\x00\x00\x01\x00\x35x"
        got = s._handle_datagram(
            self._dg(s, client.DG_UDPDG, seq, good),
            s.peer, 2000.0)
        self.assertEqual(got, [(client.DG_UDPDG, good)])
        self.assertEqual(s.last_recv_at, 2000.0)

    def test_ack_padding_buckets(self):
        class Rng:
            def __init__(self, value):
                self.value = value

            def below(self, n):
                return self.value % n

        # A 67-byte ACK seals to 128 or 192 bytes only.
        totals = set()
        for jitter in range(64):
            pad = client.bucket_pad_len(67, 1280, Rng(jitter))
            totals.add(67 + pad)
        self.assertEqual(totals, {128, 192})
        # Other totals land on step multiples too.
        for total in (100, 500, 2000, 5000):
            for jitter in (0, 1, 63, 127, 255):
                pad = client.bucket_pad_len(
                    total, 65535, Rng(jitter))
                step = 64 if total < 1024 else \
                    128 if total < 4096 else 256
                self.assertEqual((total + pad) % step, 0)

    def test_hello_target_mode_guard(self):
        with self.assertRaises(ValueError):
            client.UDPSession(client.MODE_UDP_DGRAM,
                              b"\x01\x7f\x00\x00\x01\x00\x50")
        client.UDPSession(client.MODE_UDP_DGRAM, b"")
        client.UDPSession(client.MODE_UDP_STREAM,
                          b"\x01\x7f\x00\x00\x01\x00\x50")

    def test_hkdf_rfc5869_and_zeroizable(self):
        ikm = b"\x0b" * 22
        salt = bytes(range(13))
        info = bytes(range(0xF0, 0xFA))
        prk = client.hkdf_extract(salt, ikm)
        self.assertIsInstance(prk, bytearray)
        okm = client.hkdf_expand(prk, info, 42)
        self.assertIsInstance(okm, bytearray)
        self.assertEqual(bytes(okm), bytes.fromhex(
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"))
        # The nonce carries the IV and is zeroized by
        # the AEAD wrapper after use.
        nonce = client.make_nonce(bytearray(b"I" * 12), 7)
        client.aead_seal(bytearray(b"K" * 32), nonce,
                         b"x", b"ad")
        self.assertEqual(bytes(nonce), b"\x00" * 12)

    def test_win_held_identity_mismatch(self):
        # A junction swap changes the file or parent
        # identity; verification must refuse both.
        res = {"handle": 11, "parent": 22}
        attrs = mock.Mock(links=1)
        with mock.patch.object(
                client, "_win_verify_identity"), \
                mock.patch.object(
                    client, "_win_file_attributes",
                    return_value=attrs), \
                mock.patch.object(
                    client, "_win_handle_identity",
                    return_value=(1, 2, 0, 0)):
            client._win_verify_held_identity(
                res, "lock", (9, 9, 0, 0), (1, 2, 0, 0))
            with self.assertRaises(OSError):
                client._win_verify_held_identity(
                    res, "lock", (9, 9, 0, 0), (3, 4, 0, 0))
            # The wide identity words and the form tag
            # both bind: a legacy-form identity never
            # matches a FileIdInfo one.
            with self.assertRaises(OSError):
                client._win_verify_held_identity(
                    res, "lock", (9, 9, 0, 0), (1, 2, 0, 1))
            with self.assertRaises(OSError):
                client._win_verify_held_identity(
                    res, "lock", (9, 9, 0, 0), (2, 2, 0, 0))
        with mock.patch.object(
                client, "_win_verify_identity",
                side_effect=OSError("changed")):
            with self.assertRaises(OSError):
                client._win_verify_held_identity(
                    res, "tmp", (9, 9, 0, 0), (1, 2, 0, 0))

    def test_win_reset_dacl(self):
        # The DACL is taken from the self-relative
        # descriptor at its recorded offset and set
        # protected on the handle.
        raw = bytearray(28)
        struct.pack_into("<H", raw, 2, 0x8000)
        struct.pack_into("<I", raw, 16, 20)
        advapi = mock.Mock()
        advapi.GetSecurityDescriptorLength.return_value = \
            len(raw)
        advapi.SetSecurityInfo.return_value = 0
        sd = mock.Mock(value=0x1000)
        with mock.patch.object(
                client, "_win_dlls",
                return_value=(None, advapi, None)), \
                mock.patch("ctypes.string_at",
                           return_value=bytes(raw)):
            client._win_reset_dacl(7, sd)
        args = advapi.SetSecurityInfo.call_args[0]
        self.assertEqual(args[0].value, 7)
        self.assertEqual(args[1], 1)
        self.assertEqual(args[2], 0x4 | 0x80000000)
        self.assertEqual(args[3:5], (None, None))
        self.assertEqual(args[5].value, 0x1000 + 20)
        self.assertIsNone(args[6])
        # A descriptor without a DACL offset refuses
        # instead of resetting to a null DACL.
        struct.pack_into("<I", raw, 16, 0)
        with mock.patch.object(
                client, "_win_dlls",
                return_value=(None, advapi, None)), \
                mock.patch("ctypes.string_at",
                           return_value=bytes(raw)):
            with self.assertRaises(OSError):
                client._win_reset_dacl(7, sd)


class TicketCacheTest(unittest.TestCase):
    def setUp(self):
        self.old_cfg = client.CFG
        self.dir = tempfile.mkdtemp()
        os.chmod(self.dir, 0o700)
        cfg = client.Config()
        cfg.server = "198.51.100.7"
        cfg.port = 43117
        cfg.psk = PSK
        cfg.server_ip = ""
        cfg.config_path = os.path.join(self.dir,
                                       "config.json")
        client.CFG = cfg
        client._tickets.clear()
        client._ticket_deleted.clear()
        client._ticket_dirty = False
        self.cache = os.path.join(self.dir,
                                  ".specter-tickets.json")

    def tearDown(self):
        timer = client._ticket_retry_timer
        if timer is not None:
            timer.cancel()
        client._ticket_retry_timer = None
        client._ticket_retry_scheduled = False
        client._ticket_dirty = False
        client._tickets.clear()
        client._ticket_deleted.clear()
        client.CFG = self.old_cfg
        for name in os.listdir(self.dir):
            os.unlink(os.path.join(self.dir, name))
        os.rmdir(self.dir)

    def _ticket(self, fill):
        return struct.pack(">I", int(time.time())) \
            + bytes([fill]) * 16 + b"\x00" * 4

    def test_persistence_roundtrip_restricted(self):
        ticket = self._ticket(1)
        client.put_ticket(ticket, client.TR_UDP,
                          client.MODE_UDP_STREAM)
        self.assertTrue(os.path.exists(self.cache))
        self.assertEqual(
            stat.S_IMODE(os.stat(self.cache).st_mode), 0o600)
        self.assertTrue(os.path.exists(os.path.join(
            self.dir, ".specter-tickets.lock")))
        client._tickets.clear()
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            ticket)

    def test_noncanonical_base64_entry_refused(self):
        # Excess padding is a spelling neither client
        # writes; the entry is dropped, not presented.
        ticket = self._ticket(3)
        encoded = base64.b64encode(ticket).decode("ascii")
        self.assertEqual(
            client._decode_ticket_entry(encoded), ticket)
        for value in (encoded + "=", encoded + "==",
                      encoded[:16] + "\n" + encoded[16:]):
            self.assertIsNone(
                client._decode_ticket_entry(value))

    def test_persist_warning_latched_until_recovery(self):
        ticket = self._ticket(4)
        client._ticket_persist_warned = False
        self.addCleanup(
            setattr, client, "_ticket_persist_warned", False)
        warnings = []
        with mock.patch.object(
                client, "_write_ticket_file",
                side_effect=OSError("unwritable")), \
                mock.patch.object(
                    client, "_schedule_ticket_retry"), \
                mock.patch.object(
                    client, "log",
                    side_effect=lambda level, msg:
                        warnings.append((level, msg))):
            client.put_ticket(ticket, client.TR_TCP,
                              client.MODE_SINGLE)
            client._persist_tickets()
        self.assertEqual(
            [level for level, _msg in warnings], ["warn"])
        self.assertTrue(client._ticket_persist_warned)
        # A later successful save clears the latch and
        # is logged once.
        infos = []
        with mock.patch.object(
                client, "_write_ticket_file"), \
                mock.patch.object(
                    client, "log",
                    side_effect=lambda level, msg:
                        infos.append((level, msg))):
            client._persist_tickets()
        self.assertFalse(client._ticket_persist_warned)
        self.assertEqual(
            [level for level, _msg in infos], ["info"])

    def test_key_covers_server_ip(self):
        client.CFG.server_ip = "198.51.100.1"
        ticket = self._ticket(2)
        client.put_ticket(ticket, client.TR_TCP,
                          client.MODE_SINGLE)
        client.CFG.server_ip = "198.51.100.2"
        self.assertEqual(
            client.get_ticket(client.TR_TCP,
                              client.MODE_SINGLE),
            b"\x00" * 24)
        client.CFG.server_ip = "198.51.100.1"
        self.assertEqual(
            client.get_ticket(client.TR_TCP,
                              client.MODE_SINGLE),
            ticket)
        # The key names the effective endpoint only, in
        # the Go client's form: renaming the configured
        # server under the same pinned address keeps the
        # entry, and the pinned address is the host part.
        client.CFG.server = "example.com"
        self.assertEqual(
            client.get_ticket(client.TR_TCP,
                              client.MODE_SINGLE),
            ticket)
        self.assertTrue(client._ticket_key(
            client.TR_TCP, client.MODE_SINGLE).startswith(
                "198.51.100.1:%d/" % client.CFG.port))

    def test_hardlinked_cache_not_presented_or_replaced(self):
        # A hardlinked cache is not presented and not
        # replaced: replacement would leave the old
        # tickets behind at the other name. The save
        # stays dirty until the extra link is removed
        # and a save lands.
        old = self._ticket(3)
        client.put_ticket(old, client.TR_UDP,
                          client.MODE_UDP_STREAM)
        other = os.path.join(self.dir, "other.json")
        os.link(self.cache, other)
        with open(other, "rb") as f:
            old_bytes = f.read()
        client._tickets.clear()
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            b"\x00" * 24)
        new = self._ticket(4)
        client.put_ticket(new, client.TR_UDP,
                          client.MODE_UDP_STREAM)
        self.assertTrue(client._ticket_dirty)
        for path in (self.cache, other):
            with open(path, "rb") as f:
                self.assertEqual(f.read(), old_bytes)
        os.unlink(other)
        client.put_ticket(self._ticket(5), client.TR_UDP,
                          client.MODE_UDP_STREAM)
        self.assertFalse(client._ticket_dirty)
        client._tickets.clear()
        self.assertNotEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            b"\x00" * 24)

    def test_publish_hardlinked_cache_refused(self):
        if os.name == "nt":
            self.skipTest("Unix hard link semantics")
        with open(self.cache, "wb") as f:
            f.write(b"{}")
        os.chmod(self.cache, 0o600)
        other = os.path.join(self.dir, "other.json")
        os.link(self.cache, other)
        before_st = os.stat(self.cache)
        with self.assertRaisesRegex(OSError, "hardlinked"):
            client._publish_ticket_cache(
                self.cache, b'{"x": "y"}', b"{}", before_st)
        for path in (self.cache, other):
            with open(path, "rb") as f:
                self.assertEqual(f.read(), b"{}")

    def test_broad_cache_not_presented(self):
        ticket = self._ticket(5)
        key = client._ticket_key(client.TR_UDP,
                                 client.MODE_UDP_STREAM)
        with open(self.cache, "w", encoding="utf-8") as f:
            json.dump({key: base64.b64encode(
                ticket).decode("ascii")}, f)
        os.chmod(self.cache, 0o644)
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            b"\x00" * 24)

    def test_save_failure_logged_dirty_and_retried(self):
        ticket = self._ticket(6)
        with mock.patch.object(
                client, "_write_ticket_file",
                side_effect=OSError("disk full")), \
                mock.patch.object(client, "log") as log:
            client.put_ticket(ticket, client.TR_UDP,
                              client.MODE_UDP_STREAM)
        self.assertTrue(any(
            "could not save ticket cache" in str(call)
            for call in log.call_args_list))
        self.assertTrue(client._ticket_dirty)
        self.assertTrue(client._ticket_retry_scheduled)
        timer = client._ticket_retry_timer
        if timer is not None:
            timer.cancel()
        client._ticket_retry_timer = None
        client._ticket_retry_scheduled = False
        # The background retry path persists once the
        # failure clears, without another save.
        client._persist_tickets()
        self.assertFalse(client._ticket_dirty)
        client._tickets.clear()
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            ticket)

    def test_unreadable_owned_cache_replaced(self):
        # A corrupt, oversized or null cache owned by the
        # current user is replaced with the restricted
        # cache holding only fresh entries: its entries
        # are unrecoverable, and leaving it would block
        # persistence until it is removed by hand.
        for name, content in (
                ("corrupt", b"{not json"),
                ("oversized",
                 b"x" * (client._TICKET_CACHE_MAX + 1)),
                ("null", b"null")):
            with self.subTest(name=name):
                with open(self.cache, "wb") as f:
                    f.write(content)
                os.chmod(self.cache, 0o600)
                ticket = self._ticket(7)
                client.put_ticket(
                    ticket, client.TR_UDP,
                    client.MODE_UDP_STREAM)
                self.assertFalse(client._ticket_dirty)
                if os.name != "nt":
                    self.assertEqual(
                        stat.S_IMODE(
                            os.stat(self.cache).st_mode),
                        0o600)
                with open(self.cache,
                          encoding="utf-8") as f:
                    stored = json.load(f)
                self.assertEqual(stored, {
                    client._ticket_key(
                        client.TR_UDP,
                        client.MODE_UDP_STREAM):
                    base64.b64encode(ticket).decode(
                        "ascii")})

    @unittest.skipIf(os.name == "nt",
                     "sticky directory semantics are Unix")
    def test_sticky_squatting_cache_replaced(self):
        # A corrupt cache owned by the current user in a
        # sticky directory is replaced by rename over the
        # caller's own entry, restricted, even when the
        # planted bytes sat under a broad mode.
        os.chmod(self.dir, 0o777 | stat.S_ISVTX)
        try:
            with open(self.cache, "wb") as f:
                f.write(b"planted, not json")
            os.chmod(self.cache, 0o666)
            ticket = self._ticket(11)
            client.put_ticket(ticket, client.TR_UDP,
                              client.MODE_UDP_STREAM)
            self.assertFalse(client._ticket_dirty)
            self.assertEqual(
                stat.S_IMODE(os.stat(self.cache).st_mode),
                0o600)
            with open(self.cache, encoding="utf-8") as f:
                stored = json.load(f)
            self.assertEqual(stored, {
                client._ticket_key(
                    client.TR_UDP, client.MODE_UDP_STREAM):
                base64.b64encode(ticket).decode("ascii")})
            # Oversized owned cache is replaced the same
            # way in the sticky directory.
            with open(self.cache, "wb") as f:
                f.write(b"x" * (70 * 1024))
            os.chmod(self.cache, 0o600)
            second = self._ticket(12)
            client.put_ticket(second, client.TR_TCP,
                              client.MODE_SINGLE)
            self.assertFalse(client._ticket_dirty)
            with open(self.cache, encoding="utf-8") as f:
                stored = json.load(f)
            self.assertEqual(
                stored[client._ticket_key(
                    client.TR_TCP, client.MODE_SINGLE)],
                base64.b64encode(second).decode("ascii"))
        finally:
            os.chmod(self.dir, 0o700)

    def test_hardlinked_corrupt_cache_refused(self):
        # A hardlinked corrupt cache names another file as
        # well; it is refused untouched and the save stays
        # dirty.
        with open(self.cache, "wb") as f:
            f.write(b"corrupt")
        os.chmod(self.cache, 0o600)
        other = os.path.join(self.dir, "other.json")
        try:
            os.link(self.cache, other)
        except OSError:
            self.skipTest("hardlinks unavailable")
        with mock.patch.object(client, "log"):
            client.put_ticket(self._ticket(13),
                              client.TR_UDP,
                              client.MODE_UDP_STREAM)
        self.assertTrue(client._ticket_dirty)
        for path in (self.cache, other):
            with open(path, "rb") as f:
                self.assertEqual(f.read(), b"corrupt")

    def test_not_owned_corrupt_cache_refused(self):
        # A corrupt cache that is not the current user's
        # own single-link regular file is refused
        # untouched and the save stays dirty.
        if os.name != "nt":
            import types
            st = types.SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600, st_nlink=1,
                st_uid=os.geteuid() + 1)
            self.assertFalse(
                client._owned_ticket_cache(self.cache, st))
            st.st_uid = os.geteuid()
            st.st_nlink = 2
            self.assertFalse(
                client._owned_ticket_cache(self.cache, st))
        with open(self.cache, "wb") as f:
            f.write(b"not json")
        os.chmod(self.cache, 0o600)
        with mock.patch.object(
                client, "_owned_ticket_cache",
                return_value=False), \
                mock.patch.object(client, "log"):
            client.put_ticket(self._ticket(14),
                              client.TR_UDP,
                              client.MODE_UDP_STREAM)
        self.assertTrue(client._ticket_dirty)
        with open(self.cache, "rb") as f:
            self.assertEqual(f.read(), b"not json")

    def test_zero_ticket_reply_evicts_cached(self):
        old = self._ticket(8)
        client.put_ticket(old, client.TR_UDP,
                          client.MODE_UDP_STREAM)
        other = self._ticket(9)
        client.put_ticket(other, client.TR_TCP,
                          client.MODE_SINGLE)
        # The no-mint reply outcome evicts instead of
        # leaving the old ticket to replay.
        client.record_reply_ticket(
            b"\x00" * 24, client.TR_UDP,
            client.MODE_UDP_STREAM)
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            b"\x00" * 24)
        with open(self.cache, encoding="utf-8") as f:
            stored = json.load(f)
        self.assertNotIn(client._ticket_key(
            client.TR_UDP, client.MODE_UDP_STREAM), stored)
        self.assertIn(client._ticket_key(
            client.TR_TCP, client.MODE_SINGLE), stored)
        # A later save does not resurrect the evicted
        # entry through the merge.
        client.put_ticket(self._ticket(10), client.TR_TCP,
                          client.MODE_SINGLE)
        with open(self.cache, encoding="utf-8") as f:
            stored = json.load(f)
        self.assertNotIn(client._ticket_key(
            client.TR_UDP, client.MODE_UDP_STREAM), stored)
        # A fresh ticket clears the tombstone.
        fresh = self._ticket(11)
        client.record_reply_ticket(
            fresh, client.TR_UDP, client.MODE_UDP_STREAM)
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            fresh)

    def test_ticket_tombstone_expiry(self):
        # A tombstone removes the evicted ticket from the
        # cache file while it is live, then expires: a
        # fresh ticket saved for the key afterwards loads
        # again instead of being blocked indefinitely.
        key = client._ticket_key(client.TR_UDP,
                                 client.MODE_UDP_STREAM)
        evicted = self._ticket(21)
        with open(self.cache, "w", encoding="utf-8") as f:
            json.dump({key: base64.b64encode(
                evicted).decode("ascii")}, f)
        os.chmod(self.cache, 0o600)
        before = time.time()
        client.forget_ticket(client.TR_UDP,
                             client.MODE_UDP_STREAM)
        after = time.time()
        self.assertGreaterEqual(
            client._ticket_deleted[key],
            before + client._TICKET_TOMBSTONE_TTL)
        self.assertLessEqual(
            client._ticket_deleted[key],
            after + client._TICKET_TOMBSTONE_TTL)
        self.assertEqual(client._TICKET_TOMBSTONE_TTL, 125)
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            b"\x00" * 24)
        with open(self.cache, encoding="utf-8") as f:
            self.assertNotIn(key, json.load(f))
        # Expire the tombstone and plant a fresh ticket
        # for the key, as another process would after
        # renewal.
        client._ticket_deleted[key] = time.time() - 1
        fresh = self._ticket(22)
        with open(self.cache, "w", encoding="utf-8") as f:
            json.dump({key: base64.b64encode(
                fresh).decode("ascii")}, f)
        os.chmod(self.cache, 0o600)
        self.assertEqual(
            client.get_ticket(client.TR_UDP,
                              client.MODE_UDP_STREAM),
            fresh)
        self.assertNotIn(key, client._ticket_deleted)
        # Saving prunes expired tombstones for other keys
        # as well as clearing its own.
        other = client._ticket_key(client.TR_TCP,
                                   client.MODE_SINGLE)
        client._ticket_deleted[other] = time.time() - 1
        client.put_ticket(self._ticket(23), client.TR_UDP,
                          client.MODE_UDP_STREAM)
        self.assertNotIn(other, client._ticket_deleted)
        self.assertNotIn(key, client._ticket_deleted)

    def test_ticket_tombstone_retry_terminates(self):
        # A live tombstone whose persist cannot succeed
        # stays dirty and retries; once it expires, the
        # retry clears instead of holding the dirty flag
        # and retrying forever.
        key = client._ticket_key(client.TR_UDP,
                                 client.MODE_UDP_STREAM)
        client._ticket_deleted[key] = time.time() + 60
        client._ticket_dirty = True
        with mock.patch.object(
                client, "_write_ticket_file",
                side_effect=OSError("disk full")) as write, \
                mock.patch.object(client, "log"):
            client._persist_tickets()
            self.assertTrue(client._ticket_dirty)
            self.assertTrue(client._ticket_retry_scheduled)
            timer = client._ticket_retry_timer
            if timer is not None:
                timer.cancel()
            client._ticket_retry_timer = None
            client._ticket_retry_scheduled = False
            # The tombstone expires before the retry
            # fires: the retry makes no further write
            # attempt and schedules nothing.
            client._ticket_deleted[key] = time.time() - 1
            calls = write.call_count
            client._ticket_retry(self.cache)
            self.assertEqual(write.call_count, calls)
        self.assertFalse(client._ticket_dirty)
        self.assertEqual(client._ticket_deleted, {})
        self.assertFalse(client._ticket_retry_scheduled)

    def test_clean_persist_does_not_reapply_eviction(self):
        # An eviction already persisted stays persisted: a
        # later clean persist neither rewrites the cache
        # nor re-applies the live tombstone to a fresh
        # ticket another process saved for the key.
        old = self._ticket(31)
        client.put_ticket(old, client.TR_UDP,
                          client.MODE_UDP_STREAM)
        client.forget_ticket(client.TR_UDP,
                             client.MODE_UDP_STREAM)
        self.assertFalse(client._ticket_dirty)
        key = client._ticket_key(client.TR_UDP,
                                 client.MODE_UDP_STREAM)
        fresh = self._ticket(32)
        with open(self.cache, "w", encoding="utf-8") as f:
            json.dump({key: base64.b64encode(
                fresh).decode("ascii")}, f)
        os.chmod(self.cache, 0o600)
        with mock.patch.object(
                client, "_write_ticket_file") as write:
            client._persist_tickets()
        write.assert_not_called()
        with open(self.cache, encoding="utf-8") as f:
            self.assertIn(key, json.load(f))

    def test_dirty_eviction_without_cache_path_kept(self):
        # An eviction recorded while no cache path is
        # configured keeps the dirty flag, so it is still
        # persisted once a cache path exists instead of
        # being dropped.
        old = self._ticket(33)
        client.put_ticket(old, client.TR_UDP,
                          client.MODE_UDP_STREAM)
        config_path = client.CFG.config_path
        client.CFG.config_path = ""
        try:
            client.forget_ticket(client.TR_UDP,
                                 client.MODE_UDP_STREAM)
            self.assertTrue(client._ticket_dirty)
        finally:
            client.CFG.config_path = config_path
        client.put_ticket(self._ticket(34), client.TR_TCP,
                          client.MODE_SINGLE)
        self.assertFalse(client._ticket_dirty)
        with open(self.cache, encoding="utf-8") as f:
            stored = json.load(f)
        self.assertNotIn(client._ticket_key(
            client.TR_UDP, client.MODE_UDP_STREAM), stored)
        self.assertIn(client._ticket_key(
            client.TR_TCP, client.MODE_SINGLE), stored)

    def test_publish_parent_identity_bound(self):
        # The publish is bound to the parent directory
        # captured before the lock: a different parent
        # identity refuses it and leaves the cache
        # untouched, the captured one publishes.
        with open(self.cache, "wb") as f:
            f.write(b"{}")
        os.chmod(self.cache, 0o600)
        before_st = os.stat(self.cache)
        bound = client._ticket_parent_identity(self.cache)
        wrong = bound[:-1] + (bound[-1] + 1,)
        with self.assertRaisesRegex(
                OSError, "parent directory changed"):
            client._publish_ticket_cache(
                self.cache, b'{"x": "y"}', b"{}",
                before_st, parent_ident=wrong)
        with open(self.cache, "rb") as f:
            self.assertEqual(f.read(), b"{}")
        client._publish_ticket_cache(
            self.cache, b'{"x": "y"}', b"{}",
            before_st, parent_ident=bound)
        with open(self.cache, "rb") as f:
            self.assertEqual(f.read(), b'{"x": "y"}')

    def test_publish_entry_hardlinked_after_read(self):
        # A cache that gains a hard link after the merge
        # read is refused at publish, so its old tickets
        # do not survive at the other name.
        if os.name == "nt":
            self.skipTest("Unix hard link semantics")
        with open(self.cache, "wb") as f:
            f.write(b"{}")
        os.chmod(self.cache, 0o600)
        before_st = os.stat(self.cache)
        other = os.path.join(self.dir, "other.json")
        os.link(self.cache, other)
        with self.assertRaisesRegex(
                OSError, "hardlinked|changed"):
            client._publish_ticket_cache(
                self.cache, b'{"x": "y"}', b"{}",
                before_st)
        for path in (self.cache, other):
            with open(path, "rb") as f:
                self.assertEqual(f.read(), b"{}")

    def test_win_remove_temp_retries_and_resets_dacl(self):
        # A transient sharing failure on the DELETE open
        # retries instead of leaving the temp file, and a
        # DACL denying DELETE is reset through the
        # owner's WRITE_DAC right before retrying.
        res = {"handle": 7}
        denied = OSError(32, "sharing violation")
        with mock.patch.object(
                client, "_win_traverse",
                side_effect=[denied, denied, res]) as trav, \
                mock.patch.object(
                    client, "_win_verify_identity"), \
                mock.patch.object(
                    client, "_win_delete_handle") as delete, \
                mock.patch.object(
                    client, "_win_close_result"), \
                mock.patch("time.sleep"):
            client._win_remove_temp("temp", (1, 2))
        self.assertEqual(trav.call_count, 3)
        delete.assert_called_once_with(7)
        denied = OSError(5, "access denied")
        with mock.patch.object(
                client, "_win_traverse",
                side_effect=[denied, res]) as trav, \
                mock.patch.object(
                    client, "_win_reset_temp_dacl",
                    return_value=True) as reset, \
                mock.patch.object(
                    client, "_win_verify_identity"), \
                mock.patch.object(
                    client, "_win_delete_handle") as delete, \
                mock.patch.object(
                    client, "_win_close_result"):
            client._win_remove_temp("temp", (1, 2))
        reset.assert_called_once_with("temp", (1, 2))
        self.assertEqual(trav.call_count, 2)
        delete.assert_called_once_with(7)

    def test_early_accepted_without_fresh_ticket(self):
        hello_c = b"hello"
        sid = bytes(16)

        def reply(ticket, early):
            body = bytes((client.WIRE_VER,)) + bytes(32) \
                + ticket + bytes((early,)) + b"\x00\x00"
            # Masked pad length: ephS is zero, so the
            # stored value is the length itself.
            body = body[:58] + struct.pack(">H", 200)
            tag = hmac.new(
                PSK, b"specter-v4 server-hello" + hello_c
                + sid + body, hashlib.sha256).digest()[:16]
            return body, tag

        body, tag = reply(b"\x00" * 24, 1)
        with self.assertRaises(ValueError):
            client.verify_reply(PSK, hello_c, sid, body, tag)
        body, tag = reply(b"\x00" * 24, 0)
        _eph, ticket, early, _pad = client.verify_reply(
            PSK, hello_c, sid, body, tag)
        self.assertEqual((ticket, early), (b"\x00" * 24, 0))
        body, tag = reply(self._ticket(12), 1)
        _eph, _ticket, early, _pad = client.verify_reply(
            PSK, hello_c, sid, body, tag)
        self.assertEqual(early, 1)


class ParityAndTraceTest(unittest.TestCase):
    """Seeded property traces and cross-client parity
    checks for the Python client. The mux scheduler
    traces (owed WIN, essential retry, lane aging) are
    Go-only: this client has no mux, so the traceable
    sender here is the single-stream UDP session."""

    def _cfg(self):
        old = client.CFG
        cfg = client.Config()
        cfg.idle_timeout = 180
        cfg.udp_mbps = 10000
        client.CFG = cfg
        self.addCleanup(setattr, client, "CFG", old)
        return cfg

    def _session(self):
        self._cfg()
        s = make_udp_session()
        s.keys = {"c2s_key": bytearray(b"K" * 32),
                  "c2s_iv": bytearray(b"I" * 12),
                  "s2c_key": bytearray(b"S" * 32),
                  "s2c_iv": bytearray(b"J" * 12)}
        s.sock = _FakeSock()
        s.peer = ("127.0.0.1", 43117)
        s.rng = client.SplitMix(0x5EED)
        s.hello_started = time.monotonic()
        s.tokens = 65536.0
        s.last_token_at = s.hello_started
        return s

    def test_unknown_specter_env_warns_names_only(self):
        env = {"SPECTER_SERVER": "198.51.100.7",
               "SPECTER_LISTEN": ":43117",
               "SPECTER_BOGUS": "secret-value",
               "SPECTER_ALSO_BOGUS": "x",
               # Names that could inject log lines or
               # terminal escapes are not echoed at all.
               "SPECTER_FOO\nBAR": "x",
               "SPECTER_\x1b[31mRED": "x",
               "SPECTER_": "x",
               "SPECTER_FOO-BAR": "x",
               "OTHER": "y"}
        with mock.patch.object(client, "log") as log:
            client._warn_unknown_specter_env(env)
        warned = [call.args[1] for call in log.call_args_list]
        self.assertEqual(
            warned,
            ["unknown environment variable "
             "SPECTER_ALSO_BOGUS ignored",
             "unknown environment variable "
             "SPECTER_BOGUS ignored"])
        self.assertNotIn("secret-value", " ".join(warned))

    def test_migration_lone_surrogate_refused(self):
        # A lone surrogate escape in a non-defaulted key
        # is invalid however complete the file is, and
        # migration never carries it into a rewrite.
        for cfg in ({"server": "bad\ud800host",
                     "psk": "ab" * 32},
                    {"server": "198.51.100.7",
                     "psk": "ab" * 31 + "\udfff"}):
            fd, path = tempfile.mkstemp(suffix=".json")
            self.addCleanup(os.unlink, path)
            content = json.dumps(cfg)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            with self.assertRaises(OSError):
                client._migrate_config(path, dict(cfg))
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), content)

    @unittest.skipIf(os.name == "nt", "Unix mode path")
    def test_migration_final_fchmod_failure_refused(self):
        old = {"server": "198.51.100.7", "psk": "ab" * 32}
        fd, path = tempfile.mkstemp(suffix=".json")
        self.addCleanup(os.unlink, path)
        content = json.dumps(old)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        real_fchmod = os.fchmod
        calls = []

        def flaky_fchmod(fd_, mode):
            calls.append(mode)
            if len(calls) > 1:
                raise OSError("fchmod refused")
            return real_fchmod(fd_, mode)

        with mock.patch.object(os, "fchmod", flaky_fchmod):
            with self.assertRaises(OSError):
                client._migrate_config(path, dict(old))
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), content)

    def test_loopback_spelling_parity(self):
        self.assertTrue(client.is_loopback_host("127.0.0.1"))
        self.assertTrue(client.is_loopback_host("::1"))
        self.assertTrue(
            client.is_loopback_host("::ffff:127.0.0.1"))
        self.assertFalse(
            client.is_loopback_host("::ffff:192.0.2.1"))
        # The localhost name counts in any case; other
        # spellings do not name loopback.
        for host in ("localhost.", "127.1", "0177.0.0.1"):
            self.assertFalse(client.is_loopback_host(host),
                             host)
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6,
                  "", ("127.0.0.1", 0))]
        with mock.patch.object(socket, "getaddrinfo",
                               return_value=infos):
            self.assertTrue(
                client.is_loopback_host("localhost"))

    def test_ticket_prune_encoded_size(self):
        # Keys whose JSON encoding expands several-fold
        # are pruned by encoded size, so the written
        # cache stays inside the bound the prune claims.
        merged = {"é" * 9000: "AAAA",
                  "a": "AAAA"}
        client._prune_ticket_entries(merged, set())
        self.assertLessEqual(
            len(json.dumps(merged, sort_keys=True)
                .encode("utf-8")),
            48 * 1024)
        many = {"k%d" % i: "AAAA" for i in range(300)}
        client._prune_ticket_entries(many, {"k299"})
        self.assertLessEqual(len(many), 128)
        self.assertIn("k299", many)

    def test_seeded_trace_delayed_drain_age_churn_fault(self):
        rng = random.Random(20261231)
        s = self._session()
        now = s.hello_started
        s.cwnd = 4096.0
        s.peer_rwnd = 8192
        s.rto = 0.5
        stream = bytes(rng.randrange(256)
                       for _ in range(60000))
        queued = 0
        acked_upto = 1  # next seq the oracle has acked
        inbound = {}
        packetized = {}
        delivered = bytearray()
        expect = 1
        fin_seq = 400
        for step in range(400):
            now += rng.choice((0.0, 0.01, 0.05, 0.2))
            action = rng.randrange(5)
            with s.cond:
                if action == 0 and queued < len(stream):
                    take = min(len(stream) - queued,
                               rng.randrange(1, 5000))
                    s.out_buf += stream[queued:queued + take]
                    queued += take
                elif action == 1:
                    # Delayed, duplicated and reordered
                    # ACKs: cumulative point moves only
                    # forward in the oracle.
                    acked_upto = max(
                        acked_upto,
                        min(s.next_seq,
                            acked_upto + rng.randrange(4)))
                    sack = 0
                    for i in range(8):
                        if rng.random() < 0.3:
                            sack |= 1 << i
                    s._process_ack_locked(
                        acked_upto, sack,
                        rng.choice((0, 4096, 8192, 65536)),
                        0, now)
                    s.peer_rwnd = max(s.peer_rwnd, 8192)
                elif action == 2:
                    # Faulty inbound delivery: duplicates
                    # and reordering against an oracle
                    # receiver.
                    seq = rng.randrange(1, fin_seq)
                    if seq not in inbound:
                        inbound[seq] = bytes(
                            (seq % 251,)) * (seq % 97 + 1)
                    out = s._deliver_locked(
                        seq, client.DG_DATA, inbound[seq],
                        now)
                    for _typ, data in out:
                        self.assertEqual(
                            data, inbound[expect])
                        delivered += data
                        expect += 1
                elif action == 3 and s.unacked:
                    # Age oracle: a retransmission keeps
                    # the wire bytes and first_sent, and
                    # its deadline is the backed-off RTO
                    # from this attempt.
                    pkt = s.unacked[rng.choice(
                        sorted(s.unacked))]
                    wire, first = pkt.wire, pkt.first_sent
                    pkt.retries += 1
                    s._retransmit_locked(pkt, now)
                    self.assertEqual(pkt.wire, wire)
                    self.assertEqual(pkt.first_sent, first)
                    self.assertAlmostEqual(
                        pkt.deadline,
                        now + s.rto * 2 ** min(
                            pkt.retries, 4))
                s._packetize_locked(now, budget=8)
                for seq, pkt in s.unacked.items():
                    packetized.setdefault(seq, pkt.data)
            # Invariants after every step, whatever the
            # trace did: accounting is exact, sequence
            # numbers are contiguous from 1, buffered
            # plus unacked bytes are the queued stream
            # suffix, and the receiver oracle agrees.
            self.assertEqual(
                s.unacked_bytes,
                sum(len(p.data) + client.DATA_PREFIX
                    for p in s.unacked.values()))
            self.assertLessEqual(
                len(s.unacked), client.UNACKED_MAX_PKTS)
            self.assertEqual(s.expect, expect)
            self.assertEqual(
                s.pending_bytes,
                sum(len(d) for _t, d in s.pending.values()))
            sent = b"".join(
                packetized[seq]
                for seq in sorted(packetized))
            self.assertEqual(sent, stream[:len(sent)])
            self.assertEqual(
                bytes(s.out_buf),
                stream[len(sent):queued])
        # Drain: ack everything, packetize the rest.
        for _ in range(200):
            with s.cond:
                s._process_ack_locked(
                    s.next_seq, 0, 1 << 20, 0, now)
                s.cwnd = float(client.UNACKED_MAX_BYTES)
                s.peer_rwnd = client.UNACKED_MAX_BYTES
                s.tokens = 65536.0
                s.last_token_at = now
                s._packetize_locked(now, budget=64)
            if not s.out_buf and not s.unacked:
                break
            now += 0.01
        self.assertEqual(bytes(s.out_buf), b"")
        self.assertEqual(s.unacked, {})
        # FIN delivery ends the stream; later data is
        # never spliced in after it.
        with s.lock:
            out = []
            for seq in range(expect, fin_seq):
                if seq not in inbound:
                    inbound[seq] = bytes(
                        (seq % 251,)) * (seq % 97 + 1)
                out += s._deliver_locked(
                    seq, client.DG_DATA, inbound[seq], now)
            out += s._deliver_locked(
                fin_seq, client.DG_FIN, b"", now)
            self.assertEqual(out[-1][0], client.DG_FIN)
            self.assertEqual(
                s._deliver_locked(
                    fin_seq + 1, client.DG_DATA, b"x", now),
                [])

    def test_seeded_client_padding_trace(self):
        # The client's own seeded RNG: same seed, same
        # bucket trace, every total on a bucket step.
        traces = []
        for _ in range(2):
            rng = client.SplitMix(42)
            traces.append([
                client.bucket_pad_len(total, 1280, rng)
                for total in range(64, 1280, 37)])
        self.assertEqual(traces[0], traces[1])
        for total, pad in zip(range(64, 1280, 37),
                              traces[0]):
            self.assertGreaterEqual(pad, 0)
            self.assertLessEqual(total + pad, 1280)
            self.assertLessEqual(pad, client.MAX_PAD)


if __name__ == "__main__":
    unittest.main()
