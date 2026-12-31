//go:build windows

package main

import (
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/sys/windows"
)

// sioTCPInfo is SIO_TCP_INFO, _WSAIORW(IOC_VENDOR, 39).
const sioTCPInfo = 0xD8000027

// trunkTCPInfo reads the connection's minimum RTT and
// an acknowledged byte estimate from SIO_TCP_INFO
// version 1: bytes out, less retransmitted bytes and
// bytes still in flight. Either field is zero when the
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
		// TCP_INFO_v1 field offsets: MinRttUs,
		// BytesInFlight, BytesOut, BytesRetrans.
		if returned < 80 {
			return
		}
		minRttUs := binary.LittleEndian.Uint32(buf[28:32])
		if minRttUs > 0 &&
			minRttUs < uint32(time.Hour/time.Microsecond) {
			sample.minRTT = time.Duration(minRttUs) *
				time.Microsecond
		}
		bytesOut := binary.LittleEndian.Uint64(buf[56:64])
		inFlight := uint64(
			binary.LittleEndian.Uint32(buf[32:36]))
		retrans := uint64(
			binary.LittleEndian.Uint32(buf[76:80]))
		if bytesOut >= inFlight+retrans {
			sample.acked = bytesOut - inFlight - retrans
			sample.ackedOK = true
		}
	})
	return sample
}
