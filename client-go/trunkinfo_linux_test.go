//go:build linux

package main

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The tuner's resize lands on the actual socket: after
// shaped 185ms windows the kernel send and receive
// buffers read back above the floor request, and
// TCP_INFO reports a min-RTT and acknowledged count.
func TestTrunkBufTunerAppliesToSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type accepted struct {
		c   net.Conn
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-ch
	if server.err != nil {
		t.Fatal(server.err)
	}
	defer server.c.Close()
	tuneTrunkTCP(client)
	bufSize := func(opt int) int {
		t.Helper()
		raw, err := client.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		_ = raw.Control(func(fd uintptr) {
			size, err = unix.GetsockoptInt(int(fd),
				unix.SOL_SOCKET, opt)
		})
		if err != nil {
			t.Fatal(err)
		}
		return size
	}
	// Linux doubles the request for per-buffer overhead.
	if got := bufSize(unix.SO_SNDBUF); got != 2*trunkBufMin {
		t.Fatalf("send buffer %d, want floor %d", got, 2*trunkBufMin)
	}
	if got := bufSize(unix.SO_RCVBUF); got != 2*trunkBufMin {
		t.Fatalf("receive buffer %d, want floor %d", got,
			2*trunkBufMin)
	}
	// Exchange a byte so TCP_INFO has an RTT sample.
	if _, err := client.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	if _, err := server.c.Read(one); err != nil {
		t.Fatal(err)
	}
	if _, err := server.c.Write(one); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(one); err != nil {
		t.Fatal(err)
	}
	sample := trunkTCPInfo(client)
	if sample.minRTT <= 0 || !sample.ackedOK {
		t.Fatalf("TCP_INFO sample %+v, want min-RTT and acked",
			sample)
	}
	// Shaped 185ms windows grow both directions, and
	// the kernel buffers follow the tuner level.
	for _, write := range []bool{true, false} {
		tn := trunkBufTuner{write: write, level: trunkBufMin}
		now := time.Now()
		for i := 0; i < 4; i++ {
			rate := float64(tn.level) * 5 / 4 / 0.185
			now = now.Add(250 * time.Millisecond)
			tn.start = now.Add(-250 * time.Millisecond)
			tn.bytes = int64(rate * 0.25)
			tn.last = now
			tn.observeAt(client, 0, now, trunkInfoSample{
				minRTT: 185 * time.Millisecond})
		}
		if tn.level <= trunkBufMin {
			t.Fatalf("write=%v: level stuck at floor", write)
		}
		opt := unix.SO_RCVBUF
		if write {
			opt = unix.SO_SNDBUF
		}
		if got := bufSize(opt); got <= 2*trunkBufMin {
			t.Fatalf("write=%v: socket buffer %d did not grow "+
				"past floor %d (tuner level %d)",
				write, got, 2*trunkBufMin, tn.level)
		}
	}
}

// The advertised-window clamp tracks the read level on
// the actual socket, growth and shrink alike, starting
// at the floor usable window: SO_RCVBUF alone locks
// out receive autotuning and would leave the window
// the peer may fill at its initial value however far
// the buffer grows.
func TestWindowClampTracksReadLevel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type accepted struct {
		c   net.Conn
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-ch
	if server.err != nil {
		t.Fatal(server.err)
	}
	defer server.c.Close()
	tuneTrunkTCP(client)
	clamp := func() int {
		t.Helper()
		raw, err := client.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		v := 0
		_ = raw.Control(func(fd uintptr) {
			v, err = unix.GetsockoptInt(int(fd),
				unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := clamp(); got != 20_480 {
		t.Fatalf("initial clamp=%d, want 20480", got)
	}
	tn := trunkBufTuner{write: false, level: trunkBufMin}
	for _, level := range []int{
		256 << 10, 64 << 10, trunkBufMin, 1 << 20,
	} {
		if got := tn.apply(client, level); got != level {
			t.Fatalf("apply read %d returned %d", level, got)
		}
		tn.level = level
		if got, want := clamp(), trunkWindowClamp(level); got != want {
			t.Fatalf("level %d clamp=%d, want %d",
				level, got, want)
		}
	}
}
