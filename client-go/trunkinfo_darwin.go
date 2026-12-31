//go:build darwin

package main

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// trunkTCPInfo reads the connection's smoothed RTT and
// an acknowledged byte estimate from
// TCP_CONNECTION_INFO: bytes transmitted, less
// retransmitted bytes and bytes still in the send
// buffer. The smoothed RTT is not a minimum; the tuner
// keeps the smallest sample it has seen as its
// propagation baseline. Either field is zero when the
// query fails or reports nothing usable.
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
		rttMs := info.Srtt
		if info.Rttcur > 0 &&
			(rttMs == 0 || info.Rttcur < rttMs) {
			rttMs = info.Rttcur
		}
		if rttMs > 0 &&
			rttMs < uint32(time.Hour/time.Millisecond) {
			sample.minRTT = time.Duration(rttMs) *
				time.Millisecond
		}
		queued := uint64(info.Snd_sbbytes)
		if info.Txbytes >= info.Txretransmitbytes+queued {
			sample.acked = info.Txbytes -
				info.Txretransmitbytes - queued
			sample.ackedOK = true
		}
	})
	return sample
}
