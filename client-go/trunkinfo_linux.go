//go:build linux

package main

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// trunkTCPInfo reads the connection's minimum RTT and
// acknowledged byte count from TCP_INFO. Either field
// is zero when the kernel does not report it.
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
		info, err := unix.GetsockoptTCPInfo(int(fd),
			unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		if info.Min_rtt > 0 &&
			info.Min_rtt < uint32(time.Hour/time.Microsecond) {
			sample.minRTT = time.Duration(info.Min_rtt) *
				time.Microsecond
		}
		sample.acked = info.Bytes_acked
		sample.ackedOK = true
	})
	return sample
}
