//go:build !linux && !windows && !darwin

package main

import "net"

// trunkTCPInfo has no platform query on this system;
// the tuner falls back to the trunk's PING/PONG RTT
// samples and byte-rate windows.
func trunkTCPInfo(c net.Conn) trunkInfoSample {
	return trunkInfoSample{}
}

// trunkBufActual has no readback on this system; the
// tuner trusts a successful resize request.
func trunkBufActual(c net.Conn, write bool) (int, int, bool) {
	return 0, 0, false
}

// setWindowClamp has no equivalent option on this
// platform; the read resize stands on its own.
func setWindowClamp(c net.Conn, clamp int) bool {
	return true
}
