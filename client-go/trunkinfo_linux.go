//go:build linux

package main

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// trunkTCPInfo reads the connection's RTT samples and
// byte counters from TCP_INFO. Min_rtt is a lifetime
// minimum; Rtt is the smoothed recent estimate the tuner
// confirms or expires the baseline against. Bytes_acked
// and Bytes_received are exact cumulative wire counters.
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
		us := func(v uint32) time.Duration {
			if v == 0 ||
				v >= uint32(time.Hour/time.Microsecond) {
				return 0
			}
			return time.Duration(v) * time.Microsecond
		}
		sample.minRTT = us(info.Min_rtt)
		sample.recentRTT = us(info.Rtt)
		sample.acked = info.Bytes_acked
		sample.ackedOK = true
		sample.received = info.Bytes_received
		sample.receivedOK = true
	})
	return sample
}

// trunkBufActual reads back the effective socket buffer
// size. Linux doubles the request for per-buffer
// overhead, so the effective size is twice the request
// the kernel honored and the factor is two.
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
	return size, 2, true
}

// setWindowClamp sets TCP_WINDOW_CLAMP, the ceiling the
// advertised receive window may grow to, and reads it
// back: a setsockopt success the kernel then adjusted
// would leave the advertised window at a size the tuner
// does not claim. It tracks the read level on every
// resize, growth and shrink alike, so the window the
// peer may fill always matches the buffer the tuner
// has proven: SO_RCVBUF alone locks out receive
// autotuning and leaves the advertised window at its
// initial value.
func setWindowClamp(c net.Conn, clamp int) bool {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return false
	}
	var setErr error
	got := 0
	_ = raw.Control(func(fd uintptr) {
		setErr = unix.SetsockoptInt(int(fd),
			unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, clamp)
		if setErr == nil {
			got, setErr = unix.GetsockoptInt(int(fd),
				unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
		}
	})
	return setErr == nil && got == clamp
}
