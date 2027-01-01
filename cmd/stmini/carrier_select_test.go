package main

import (
	"io"
	"net"
	"testing"
)

func testNode() ServerPeer {
	p := ServerPeer{ID: "node-x", IP: "198.51.100.7", Running: true}
	for _, m := range methodCatalogue {
		p.Tunnels = append(p.Tunnels, TunnelConfig{ID: m.ID, Name: m.Name, Security: m.Security, Implemented: true, Enabled: true, ForwardPorts: "2083,8443"})
	}
	return p
}

func TestCarrierOrderAutoPrefersHealthyLowLatency(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	recordProbeHealth("node-x", 10, false, 0)
	recordProbeHealth("node-x", 1, true, 40)
	recordProbeHealth("node-x", 8, true, 45)
	recordProbeHealth("node-x", 24, true, 400)
	order := carrierOrder(p, "2083")
	if len(order) != 5 {
		t.Fatalf("want 5 candidates, got %d", len(order))
	}
	first := map[int]bool{order[0].ID: true, order[1].ID: true}
	if !first[1] || !first[8] {
		t.Fatalf("near-best healthy methods should come first, got %v %v", order[0].ID, order[1].ID)
	}
	if order[4].ID != 10 {
		t.Fatalf("failing method should be last, got %d", order[4].ID)
	}
	if order[2].ID != 24 {
		t.Fatalf("RAW is fallback-only and should follow the other healthy methods, got %d", order[2].ID)
	}
}

func TestCarrierOrderPinModes(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	p.PortModes = map[string]PortMode{"2083": {Mode: "pin", Method: 28}, "8443": {Mode: "pin_fallback", Method: 24}}
	if o := carrierOrder(p, "2083"); len(o) != 1 || o[0].ID != 28 {
		t.Fatalf("pin should give only method 28, got %+v", o)
	}
	o := carrierOrder(p, "8443")
	if len(o) != 5 || o[0].ID != 24 {
		t.Fatalf("pin_fallback should start with 24 then the rest, got %d first=%d", len(o), o[0].ID)
	}
	if o := carrierOrder(p, "9999"); len(o) != 0 {
		t.Fatalf("unknown port should have no carriers")
	}
}

func TestWarmSetIncludesPinned(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	p.WarmCount = 1
	p.PortModes = map[string]PortMode{"2083": {Mode: "pin", Method: 28}}
	recordProbeHealth("node-x", 8, true, 10)
	w := warmSetOf(p)
	if !w[8] || !w[28] || len(w) != 2 {
		t.Fatalf("unexpected warm set %v", w)
	}
}

func TestAttemptConnHoldsCloseUntilReply(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	st := &carryState{}
	ac := newAttemptConn(a, st)
	_ = ac.Close() // forwarder gave up before using the client
	go func() { _, _ = b.Write([]byte("x")) }()
	buf := make([]byte, 1)
	ac2 := newAttemptConn(a, st)
	if _, err := ac2.Read(buf); err != nil {
		t.Fatalf("client must still be open for the next carrier: %v", err)
	}
	// Reading the client alone does not commit the attempt: no reply yet, so
	// the next carrier may still take the connection.
	_ = ac2.Close()
	go func() { _, _ = b.Write([]byte("y")) }()
	if _, err := ac2.Read(buf); err != nil {
		t.Fatalf("close before any reply must not close the client: %v", err)
	}
	go func() { _, _ = io.ReadFull(b, make([]byte, 2)) }()
	if _, err := ac2.Write([]byte("ok")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = ac2.Close()
	if _, err := a.Read(buf); err == nil {
		t.Fatal("close after a reply must close the client")
	}
}

func TestRawUsedWhenNothingElseHealthy(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	for _, id := range []int{1, 8, 10, 28} {
		recordProbeHealth("node-x", id, false, 0)
	}
	recordProbeHealth("node-x", 24, true, 5)
	if o := carrierOrder(p, "2083"); o[0].ID != 24 {
		t.Fatalf("RAW should carry traffic when it is the only healthy method, got %d", o[0].ID)
	}
}

func TestAutoSpreadsOverNearBest(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	recordProbeHealth("node-x", 1, true, 3)
	recordProbeHealth("node-x", 8, true, 1)
	recordProbeHealth("node-x", 10, false, 0)
	recordProbeHealth("node-x", 28, false, 0)
	recordProbeHealth("node-x", 24, true, 1)
	seen := map[int]int{}
	for i := 0; i < 200; i++ {
		seen[carrierOrder(p, "2083")[0].ID]++
	}
	if seen[1] == 0 || seen[8] == 0 || seen[24] != 0 {
		t.Fatalf("expected spread over WSS and QUIC only, got %v", seen)
	}
}

func TestUDPPrefersQUICRegardlessOfPin(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	p.PortModes = map[string]PortMode{"2083": {Mode: "pin", Method: 10}}
	if m, ok := udpMethodFor(p, "2083"); !ok || m.ID != 8 {
		t.Fatalf("UDP should use QUIC, got %d", m.ID)
	}
	recordProbeHealth("node-x", 8, false, 0)
	if m, _ := udpMethodFor(p, "2083"); m.ID != 8 {
		t.Fatalf("UDP must stay on QUIC (no TCP fallback), got %d", m.ID)
	}
}

func TestQUICFragmentationOn(t *testing.T) {
	if !quicAllowDatagramFragmentation.Load() {
		t.Fatal("datagram fragmentation must be on for full-size UDP")
	}
}

func TestQUICObfsRoundTripHidesHeader(t *testing.T) {
	key := quicObfsKey([]byte("token-derived-key"))
	pkt := make([]byte, 1250)
	pkt[0], pkt[1], pkt[2], pkt[3], pkt[4] = 0xc3, 0, 0, 0, 1
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	enc := make([]byte, len(pkt))
	quicObfsXOR(key, salt, enc, pkt)
	if enc[0] == 0xc3 && enc[4] == 1 {
		t.Fatal("QUIC header still visible")
	}
	dec := make([]byte, len(pkt))
	quicObfsXOR(key, salt, dec, enc)
	if string(dec) != string(pkt) {
		t.Fatal("round trip failed")
	}
}
