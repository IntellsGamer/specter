package main

import (
	"math/rand"
	"testing"
)

// The hello and address parsers face unauthenticated network input;
// they must never panic on arbitrary bytes.
func FuzzParseHello(f *testing.F) {
	f.Add(make([]byte, 95))
	f.Add([]byte{0x05, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseHello(b)
	})
}

func FuzzParseAddr(f *testing.F) {
	f.Add([]byte{1, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187})
	f.Add([]byte{4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80})
	f.Fuzz(func(t *testing.T, b []byte) {
		host, port, consumed, ok := parseAddr(b)
		if ok {
			if consumed > len(b) || consumed <= 0 {
				t.Fatalf("consumed %d out of range for len %d", consumed, len(b))
			}
			if port < 0 || port > 65535 {
				t.Fatalf("port %d out of range", port)
			}
			if host == "" {
				t.Fatal("empty host on ok parse")
			}
		}
	})
}

// SACK mask property: bit i is set iff expect+1+i is buffered (data or
// FIN), for arbitrary expect values and pending sets.
func TestSackMaskProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for trial := 0; trial < 2000; trial++ {
		expect := uint64(rng.Intn(1 << 40))
		s := &udpSession{
			expect:     expect,
			pending:    map[uint64][]byte{},
			pendingFIN: map[uint64]bool{},
		}
		for i := 0; i < rng.Intn(80); i++ {
			seq := expect + uint64(rng.Intn(80))
			if rng.Intn(4) == 0 {
				s.pendingFIN[seq] = true
			} else {
				s.pending[seq] = []byte{1}
			}
		}
		ackNext, sack, _ := s.ackFields()
		if ackNext != expect {
			t.Fatalf("ackNext %d != expect %d", ackNext, expect)
		}
		for i := uint64(0); i < 64; i++ {
			seq := expect + 1 + i
			_, inPending := s.pending[seq]
			want := inPending || s.pendingFIN[seq]
			got := sack&(1<<i) != 0
			if got != want {
				t.Fatalf("trial %d expect %d bit %d: got %v want %v", trial, expect, i, got, want)
			}
		}
	}
}
