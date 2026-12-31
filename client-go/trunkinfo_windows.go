//go:build windows

package main

import (
	"encoding/binary"
	"net"

	"golang.org/x/sys/windows"
)

// sioTCPInfo is SIO_TCP_INFO, _WSAIORW(IOC_VENDOR, 39).
const sioTCPInfo = 0xD8000027

// trunkTCPInfo reads the connection's RTT samples and
// byte counters from SIO_TCP_INFO version 1. MinRttUs is
// a lifetime minimum; RttUs is the recent estimate the
// tuner confirms or expires the baseline against.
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
		var version [4]byte
		binary.LittleEndian.PutUint32(version[:], 1)
		var buf [256]byte
		var returned uint32
		if err := windows.WSAIoctl(
			windows.Handle(fd), sioTCPInfo,
			&version[0], uint32(len(version)),
			&buf[0], uint32(len(buf)),
			&returned, nil, 0); err != nil {
			return
		}
		if int(returned) > len(buf) {
			returned = uint32(len(buf))
		}
		sample = parseWindowsTCPInfo(buf[:returned])
	})
	return sample
}

// trunkBufActual reads back the effective socket buffer
// size. Windows honors the request as the effective size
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
	opt := windows.SO_RCVBUF
	if write {
		opt = windows.SO_SNDBUF
	}
	size := 0
	var getErr error
	_ = raw.Control(func(fd uintptr) {
		size, getErr = windows.GetsockoptInt(
			windows.Handle(fd), windows.SOL_SOCKET, opt)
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
