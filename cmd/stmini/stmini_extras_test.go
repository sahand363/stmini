package main

import (
	"io"
	"net"
	"testing"
)

func TestParseFriendPorts(t *testing.T) {
	ps, err := parseFriendPorts("8443, 2083,2083 2087")
	if err != nil || portsCSV(ps) != "2083,2087,8443" {
		t.Fatalf("got %v %v", ps, err)
	}
	for _, bad := range []string{"80", "70000", "abc"} {
		if _, err := parseFriendPorts(bad); err == nil {
			t.Fatalf("%q should be rejected", bad)
		}
	}
}

func TestReservedPorts(t *testing.T) {
	for _, p := range []int{24101, 24555, 28005, 32010} {
		if !isReservedPort(p) {
			t.Fatalf("%d should be reserved", p)
		}
	}
	for _, p := range []int{2083, 8443, 24000, 33000} {
		if isReservedPort(p) {
			t.Fatalf("%d should be free to give", p)
		}
	}
}

func TestCarrierPortsPerFriend(t *testing.T) {
	if carrierPortFor(0, 0) != 24101 || carrierPortFor(0, 4) != 24105 || carrierPortFor(1, 0) != 24111 {
		t.Fatal("unexpected carrier layout")
	}
}

func TestCountingConn(t *testing.T) {
	a, b := net.Pipe()
	wrapped, done := wrapClientForAccounting(a, "peer-x", "2083")
	go func() {
		_, _ = b.Write([]byte("hello"))
		buf := make([]byte, 3)
		_, _ = io.ReadFull(b, buf)
		_ = b.Close()
	}()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(wrapped, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	done()
	snap := trafficSnapshot("peer-x")
	if snap.Up != 5 || snap.Down != 3 || len(snap.Ports) != 1 || snap.Ports[0].Port != 2083 {
		t.Fatalf("unexpected snapshot %+v", snap)
	}
}
