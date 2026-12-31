package main

import (
	"net/netip"
	"testing"
)

func TestNonceRollbackOwnershipTouched(t *testing.T) {
	nc := &nonceCacheT{m: map[[32]byte]nonceRecord{}}
	n := []byte{1, 2, 3}
	fresh, owner := nc.checkAndRecordOwned(n, []byte("id"))
	if !fresh || owner == 0 {
		t.Fatal("first record must be fresh with owner")
	}
	if nc.checkAndRecord(n, []byte("id")) {
		t.Fatal("second presentation must not be fresh")
	}
	nc.unrecordOwned(n, []byte("id"), owner)
	if nc.checkAndRecord(n, []byte("id")) {
		t.Fatal("rollback after a later presentation must not free the nonce")
	}
	m := []byte{4, 5, 6}
	fresh, owner = nc.checkAndRecordOwned(m, []byte("id"))
	if !fresh {
		t.Fatal("untouched record must be fresh")
	}
	nc.unrecordOwned(m, []byte("id"), owner+1)
	if nc.checkAndRecord(m, []byte("id")) {
		t.Fatal("wrong owner must not roll back")
	}
}

func TestCookieBoundToPSK(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	nonce, ephC, sid := make([]byte, 16), make([]byte, 32), make([]byte, 16)
	target := []byte{1, 1, 2, 3, 4, 0, 80}
	expiry, cookie := makeCookie([]byte("psk-a"), ip, 12345,
		nonce, ephC, sid, modeUDPStream, target)
	if validCookie([]byte("psk-b"), ip, 12345, nonce, ephC, sid,
		modeUDPStream, target, expiry, cookie) {
		t.Fatal("cookie must not validate under another PSK")
	}
}

func TestUnknownSpecterEnv(t *testing.T) {
	got := unknownSpecterEnv([]string{
		"SPECTER_PSK=x", "SPECTER_BLOCK_PRIVAT=off",
		"SPECTER_SOCKS_LISTEN=127.0.0.1:1080", "PATH=/bin",
	})
	if len(got) != 1 || got[0] != "SPECTER_BLOCK_PRIVAT" {
		t.Fatalf("unknown env = %v", got)
	}
}

func TestEnvNumericSpelling(t *testing.T) {
	for _, s := range []string{"+5", "005", " 5", "5 ", "1e2x", "NaN"} {
		if _, ok := parseMbps(s, 0, 100000); ok {
			t.Fatalf("parseMbps accepted %q", s)
		}
	}
	if _, ok := parseMbps("400.5", 1, 10000); !ok {
		t.Fatal("parseMbps rejected a plain decimal")
	}
}
