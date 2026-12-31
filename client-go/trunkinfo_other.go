//go:build !linux && !windows && !darwin

package main

import "net"

// trunkTCPInfo has no platform query on this system;
// the tuner falls back to the trunk's PING/PONG
// minimum RTT and byte-rate windows.
func trunkTCPInfo(c net.Conn) trunkInfoSample {
	return trunkInfoSample{}
}
