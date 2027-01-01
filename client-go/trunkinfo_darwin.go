//go:build darwin

package main

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// trunkTCPInfo reads the connection's RTT samples and
// byte counters from TCP_CONNECTION_INFO. There is no
// lifetime minimum: Rttcur is the latest sample, from
// which the tuner keeps its own baseline, and Srtt is
// the smoothed recent estimate that confirms or expires
// it. The acknowledged count is an estimate (bytes
// transmitted, less retransmitted bytes and bytes still
// in the send buffer) and can dip when a burst queues;
// the tuner never rebases its wire anchor to such a dip.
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
		info, err := unix.GetsockoptTCPConnectionInfo(
			int(fd), unix.IPPROTO_TCP,
			unix.TCP_CONNECTION_INFO)
		if err != nil {
			return
		}
		ms := func(v uint32) time.Duration {
			if v == 0 ||
				v >= uint32(time.Hour/time.Millisecond) {
				return 0
			}
			return time.Duration(v) * time.Millisecond
		}
		// Rttcur is the current sample, not a
		// lifetime minimum: reporting it as one
		// lets a queue-inflated sample expire the
		// baseline upward. The tuner derives its
		// baseline from the recent samples and the
		// ping probe minimum instead.
		sample.recentRTT = ms(info.Srtt)
		if sample.recentRTT == 0 {
			sample.recentRTT = ms(info.Rttcur)
		}
		queued := uint64(info.Snd_sbbytes)
		if info.Txbytes >= info.Txretransmitbytes+queued {
			sample.acked = info.Txbytes -
				info.Txretransmitbytes - queued
			sample.ackedOK = true
		}
		sample.received = info.Rxbytes
		sample.receivedOK = true
	})
	return sample
}

// trunkBufActual reads back the effective socket buffer
// size. The request is honored as the effective size
// (no doubling), so the factor is one.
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
	return size, 1, true
}

// setWindowClamp has no equivalent option on this
// platform; the read resize stands on its own.
func setWindowClamp(c net.Conn, clamp int) bool {
	return true
}
