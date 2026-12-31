#!/usr/bin/env python3
"""Unit tests for the Python client's handshake shaping and config
migration. Run: python3 -m unittest test_client -v (from client/)."""
import hashlib
import hmac
import importlib.util
import json
import os
import struct
import tempfile
import time
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "specter_client",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "client.py"))
client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(client)

PSK = bytes([0xAB]) * 32


class ProfileTest(unittest.TestCase):
    def test_exact_profile_for_known_psk(self):
        self.assertEqual(client.profile_for_psk(PSK), {
            "hello_pad_min": 30, "hello_pad_span": 256,
            "reply_pad_min": 16, "reply_pad_span": 349,
            "udp_hello_min": 634, "udp_hello_span": 290,
            "ones_permille": 483, "first_chunk": 1062,
        })

    def test_profile_variance_and_bounds(self):
        seen = set()
        for _ in range(64):
            p = client.profile_for_psk(os.urandom(32))
            seen.add(tuple(sorted(p.items())))
            self.assertTrue(16 <= p["hello_pad_min"] <= 79)
            self.assertTrue(192 <= p["hello_pad_span"] <= 511)
            self.assertTrue(16 <= p["reply_pad_min"] <= 79)
            self.assertTrue(192 <= p["reply_pad_span"] <= 511)
            self.assertTrue(576 <= p["udp_hello_min"] <= 703)
            self.assertTrue(256 <= p["udp_hello_span"] <= 511)
            self.assertTrue(400 <= p["ones_permille"] <= 600)
            self.assertTrue(768 <= p["first_chunk"] <= 1200)
        self.assertGreaterEqual(len(seen), 60)


class HelloTest(unittest.TestCase):
    def test_hello_padding_shaped_and_tagged(self):
        profile = client.profile_for_psk(PSK)
        sizes = set()
        for _ in range(32):
            nonce = os.urandom(16)
            hello_c, tag = client.build_hello(
                PSK, client.TR_TCP, client.MODE_SINGLE, nonce,
                os.urandom(32), bytes(24))
            pad = len(hello_c) - client.HELLO_FIXED
            sizes.add(len(hello_c))
            self.assertTrue(profile["hello_pad_min"] <= pad
                            <= profile["hello_pad_min"]
                            + profile["hello_pad_span"])
            masked = (int.from_bytes(hello_c[3:5], "big")
                      ^ int.from_bytes(hello_c[7:9], "big"))
            self.assertEqual(masked, pad)
            want = hmac.new(PSK, b"specter-v4 client-hello" + hello_c,
                            hashlib.sha256).digest()[:16]
            self.assertEqual(tag, want)
            padding = hello_c[client.HELLO_FIXED:]
            ones = sum(bin(b).count("1") for b in padding)
            ratio = ones * 1000 // (pad * 8)
            self.assertTrue(abs(ratio - profile["ones_permille"]) <= 30)
        self.assertGreaterEqual(len(sizes), 16)

    def test_reply_pad_len_decode(self):
        hello_c, _ = client.build_hello(
            PSK, client.TR_TCP, client.MODE_SINGLE, os.urandom(16),
            os.urandom(32), bytes(24))
        eph_s = os.urandom(32)
        masked = 200 ^ int.from_bytes(eph_s[0:2], "big")
        reply = (bytes((client.WIRE_VER,)) + eph_s + bytes(24)
                 + b"\x01" + masked.to_bytes(2, "big"))
        tag = hmac.new(PSK, b"specter-v4 server-hello" + hello_c + reply,
                       hashlib.sha256).digest()[:16]
        got_eph, _ticket, early, pad_len = client.verify_reply(
            PSK, hello_c, b"", reply, tag)
        self.assertEqual((got_eph, early, pad_len), (eph_s, 1, 200))


class UDPHelloTest(unittest.TestCase):
    def _session(self, psk, target):
        s = client.UDPSession(client.MODE_UDP_STREAM, target)
        s.profile = client.profile_for_psk(psk)
        s.nonce = os.urandom(16)
        s.hello_c, s.hello_tag = client.build_hello(
            psk, client.TR_UDP, s.mode, s.nonce, os.urandom(32), bytes(24))
        s.early = client.derive_early(psk, s.hello_c, s.nonce)
        return s

    def test_datagram_total_in_range_cookie_same_total(self):
        target = bytes([3]) + bytes(client.MAX_HELLO_TARGET - 1)
        for _ in range(48):
            psk = os.urandom(32)
            profile = client.profile_for_psk(psk)
            s = self._session(psk, target)
            pad = len(s.hello_c) - client.HELLO_FIXED
            self.assertTrue(profile["hello_pad_min"] <= pad
                            <= profile["hello_pad_min"]
                            + profile["hello_pad_span"])
            first = s._hello_datagram()
            self.assertTrue(profile["udp_hello_min"] <= len(first)
                            <= profile["udp_hello_min"]
                            + profile["udp_hello_span"])
            s.cookie = (int(time.time()) + 60, os.urandom(32))
            retry = s._hello_datagram()
            self.assertEqual(len(retry), len(first))

    def test_retry_variable_totals(self):
        # Totals are bounded to the profile range truncated at
        # the hello length; arbitrary lengths are rejected.
        psk = bytes([0xAB]) * 32
        profile = client.profile_for_psk(psk)
        lo = profile["udp_hello_min"]
        hi = lo + profile["udp_hello_span"]

        def session():
            s = client.UDPSession(client.MODE_UDP_STREAM, b"")
            s.peer = ("127.0.0.1", 43117)
            s.profile = profile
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
               "server": "203.0.113.10", "transport": "udp"}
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
            cfg_body = {"server": "203.0.113.10", "psk": "ab" * 32}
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
        s.profile = client.profile_for_psk(PSK)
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

    def test_parse_error_never_overwritten(self):
        broken = '{"server": '
        path = self._write(broken)
        with self._clean_env():
            with self.assertRaises(SystemExit):
                client.load_config([path])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), broken)


if __name__ == "__main__":
    unittest.main()
