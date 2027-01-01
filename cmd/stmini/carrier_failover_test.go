package main

// v0.1.8: carrier failover on stalled carriers, health only from real data,
// stall penalties, carrier socket options.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// withFakeCarriers replaces the real carriers for one test.
func withFakeCarriers(t *testing.T, f func(client net.Conn, peer ServerPeer, tc TunnelConfig, port string)) {
	t.Helper()
	orig, origTO, origSetup := carrierForward, carrierFirstByteTimeout, carrierSetupTimeout
	carrierForward = f
	carrierFirstByteTimeout = 300 * time.Millisecond
	carrierSetupTimeout = 600 * time.Millisecond
	t.Cleanup(func() { carrierForward, carrierFirstByteTimeout, carrierSetupTimeout = orig, origTO, origSetup })
}

// failoverNode: 10 is the best healthy method, 01 the next (not near-best),
// the rest failing, so the order is 10, 01, ...
func failoverNode(t *testing.T) ServerPeer {
	t.Helper()
	forgetPeerHealth("node-x")
	t.Cleanup(func() { forgetPeerHealth("node-x") })
	p := testNode()
	recordProbeHealth("node-x", 10, true, 10)
	recordProbeHealth("node-x", 1, true, 100)
	for _, id := range []int{8, 24, 28} {
		recordProbeHealth("node-x", id, false, 0)
	}
	if o := carrierOrder(p, "2083"); o[0].ID != 10 || o[1].ID != 1 {
		t.Fatalf("unexpected order %d %d", o[0].ID, o[1].ID)
	}
	return p
}

func healthOf(id int) methodHealth {
	healthMu.Lock()
	defer healthMu.Unlock()
	return *healthLocked("node-x", id)
}

// blackHole reads the client and never answers, like a carrier whose path
// drops everything after the handshake. It returns when the client side
// fails (the attempt was abandoned) or closes.
func blackHole(client net.Conn) {
	buf := make([]byte, 1024)
	for {
		if _, err := client.Read(buf); err != nil {
			return
		}
	}
}

// echoReply answers "re:" + the first request, then echoes until EOF.
func echoReply(client net.Conn) {
	defer client.Close()
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	if err != nil {
		return
	}
	if _, err := client.Write(append([]byte("re:"), buf[:n]...)); err != nil {
		return
	}
	_, _ = io.Copy(client, client)
}

func TestCarryConnectionFailsOverOnStallAndReplays(t *testing.T) {
	p := failoverNode(t)
	var triedMu sync.Mutex
	var tried []int
	withFakeCarriers(t, func(client net.Conn, _ ServerPeer, tc TunnelConfig, _ string) {
		defer client.Close()
		triedMu.Lock()
		tried = append(tried, tc.ID)
		triedMu.Unlock()
		if tc.ID == 10 {
			blackHole(client)
			return
		}
		echoReply(client)
	})
	user, entry := net.Pipe()
	defer user.Close()
	done := make(chan struct{})
	go func() { carryConnection(entry, p, p.Tunnels[0], "2083"); close(done) }()

	start := time.Now()
	if _, err := user.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = user.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 8)
	if _, err := io.ReadFull(user, got); err != nil {
		t.Fatalf("no reply after failover: %v (tried %v)", err, tried)
	}
	if string(got) != "re:hello" {
		t.Fatalf("the request must be replayed unchanged on the next carrier, got %q", got)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("failover took %s", d)
	}
	_ = user.Close()
	<-done
	triedMu.Lock()
	defer triedMu.Unlock()
	if len(tried) != 2 || tried[0] != 10 || tried[1] != 1 {
		t.Fatalf("want attempts [10 1], got %v", tried)
	}
	if h := healthOf(10); h.Healthy || !h.penalized(time.Now()) {
		t.Fatalf("stalled method must be failed and penalized: %+v", h)
	}
	if h := healthOf(1); !h.Healthy || time.Since(h.LastOK) > time.Second {
		t.Fatalf("method that answered must be healthy: %+v", h)
	}
	// A passing probe does not bring the stalled method back to Auto.
	recordProbeHealth("node-x", 10, true, 5)
	if o := carrierOrder(p, "2083"); o[0].ID != 1 {
		t.Fatalf("next connection must avoid the stalled method, got %d first", o[0].ID)
	}
	if !carrierPenalized("node-x", 10) || recentlyHealthy("node-x", 10, time.Minute) {
		t.Fatal("penalized method must not count as recently healthy")
	}
	healthMu.Lock()
	cur := portCurrent["node-x|2083"]
	healthMu.Unlock()
	if cur != 1 {
		t.Fatalf("port's current method should be 1, got %d", cur)
	}
}

func TestCarryConnectionNoOKWithoutReply(t *testing.T) {
	p := failoverNode(t)
	before := healthOf(10).LastOK
	var tries atomic.Int32
	withFakeCarriers(t, func(client net.Conn, _ ServerPeer, tc TunnelConfig, _ string) {
		defer client.Close()
		tries.Add(1)
		blackHole(client) // stream opened, data taken, nothing back
	})
	user, entry := net.Pipe()
	done := make(chan struct{})
	go func() { carryConnection(entry, p, p.Tunnels[0], "2083"); close(done) }()
	_, _ = user.Write([]byte("GET /"))
	time.Sleep(50 * time.Millisecond)
	_ = user.Close() // client gives up before the stall timeout
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("carryConnection did not return after the client left")
	}
	if tries.Load() != 1 {
		t.Fatalf("client left: no retry expected, got %d attempts", tries.Load())
	}
	if h := healthOf(10); !h.LastOK.Equal(before) {
		t.Fatal("a connection that got no reply must not mark its method alive")
	}
}

func TestCarryConnectionLastCandidateKeepsWaiting(t *testing.T) {
	forgetPeerHealth("node-x")
	t.Cleanup(func() { forgetPeerHealth("node-x") })
	p := testNode()
	p.PortModes = map[string]PortMode{"2083": {Mode: "pin", Method: 10}}
	withFakeCarriers(t, func(client net.Conn, _ ServerPeer, tc TunnelConfig, _ string) {
		defer client.Close()
		buf := make([]byte, 16)
		n, _ := client.Read(buf)
		time.Sleep(600 * time.Millisecond) // slower than the stall timeout
		_, _ = client.Write(buf[:n])
	})
	user, entry := net.Pipe()
	defer user.Close()
	go carryConnection(entry, p, p.Tunnels[0], "2083")
	_, _ = user.Write([]byte("slow"))
	_ = user.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(user, got); err != nil || string(got) != "slow" {
		t.Fatalf("pinned (only) carrier must not be abandoned: %q %v", got, err)
	}
	time.Sleep(50 * time.Millisecond)
	if h := healthOf(10); !h.Healthy {
		t.Fatalf("a late reply marks the method alive again: %+v", h)
	}
}

func TestCarryConnectionDialFailureMovesOn(t *testing.T) {
	p := failoverNode(t)
	withFakeCarriers(t, func(client net.Conn, _ ServerPeer, tc TunnelConfig, _ string) {
		defer client.Close()
		if tc.ID == 10 {
			return // could not dial
		}
		echoReply(client)
	})
	user, entry := net.Pipe()
	defer user.Close()
	go carryConnection(entry, p, p.Tunnels[0], "2083")
	_, _ = user.Write([]byte("x"))
	_ = user.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(user, got); err != nil || !bytes.Equal(got, []byte("re:x")) {
		t.Fatalf("got %q %v", got, err)
	}
	if h := healthOf(10); h.Healthy {
		t.Fatal("undialable method must be marked failed")
	}
}

func TestCarryConnectionQuickEndWithoutReplyPenalizedWhenOtherAnswers(t *testing.T) {
	p := failoverNode(t)
	withFakeCarriers(t, func(client net.Conn, _ ServerPeer, tc TunnelConfig, _ string) {
		defer client.Close()
		if tc.ID == 10 {
			_, _ = client.Read(make([]byte, 16)) // took the request, then broke
			return
		}
		echoReply(client)
	})
	user, entry := net.Pipe()
	defer user.Close()
	go carryConnection(entry, p, p.Tunnels[0], "2083")
	_, _ = user.Write([]byte("abc"))
	_ = user.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 6)
	if _, err := io.ReadFull(user, got); err != nil || string(got) != "re:abc" {
		t.Fatalf("got %q %v", got, err)
	}
	time.Sleep(50 * time.Millisecond)
	if !carrierPenalized("node-x", 10) {
		t.Fatal("method that broke while another answered must be penalized")
	}
}

func TestStallPenaltyEscalatesAndForgets(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	recordCarrierStall("node-x", 10)
	h := healthOf(10)
	if d := time.Until(h.StallUntil); d < stallPenaltyBase-time.Second || d > stallPenaltyBase {
		t.Fatalf("first penalty %s", d)
	}
	recordCarrierStall("node-x", 10) // same burst: counted once
	if healthOf(10).Stalls != 1 {
		t.Fatal("a stall confirmed again while penalized must not escalate")
	}
	healthMu.Lock()
	healthLocked("node-x", 10).StallUntil = time.Now().Add(-time.Second)
	healthMu.Unlock()
	recordCarrierStall("node-x", 10)
	if h := healthOf(10); h.Stalls != 2 || time.Until(h.StallUntil) < 2*stallPenaltyBase-time.Second {
		t.Fatalf("second stall should double the penalty: %+v", h)
	}
	healthMu.Lock()
	hh := healthLocked("node-x", 10)
	hh.StallUntil = time.Now().Add(-time.Second)
	hh.LastStall = time.Now().Add(-stallForgetAfter - time.Minute)
	healthMu.Unlock()
	recordCarrierStall("node-x", 10)
	if healthOf(10).Stalls != 1 {
		t.Fatal("old stalls must be forgotten")
	}
	recordCarrierUse("node-x", 10, true)
	if !carrierPenalized("node-x", 10) {
		t.Fatal("a reply does not lift the penalty early")
	}
}

func TestDiscoveryOrderPutsPenalizedLast(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	order := sortedTunnelIndices(p.Tunnels)
	firstID := p.Tunnels[order[0]].ID
	recordCarrierStall("node-x", firstID)
	got := carrierDiscoveryOrder("node-x", order, p.Tunnels)
	if len(got) != len(order) || p.Tunnels[got[len(got)-1]].ID != firstID || p.Tunnels[got[0]].ID == firstID {
		t.Fatalf("penalized method %d should be tried last: %v", firstID, got)
	}
}

func TestAbandonedAttemptReleasesClient(t *testing.T) {
	user, entry := net.Pipe()
	defer user.Close()
	st := &carryState{}
	ac := newAttemptConn(entry, st)
	readErr := make(chan error, 1)
	go func() {
		_, err := ac.Read(make([]byte, 8)) // blocked in a client read
		readErr <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if !ac.abandon() {
		t.Fatal("abandon before any reply must succeed")
	}
	if err := <-readErr; !errors.Is(err, errAttemptAbandoned) {
		t.Fatalf("abandoned attempt must fail its reads, got %v", err)
	}
	if _, err := ac.Write([]byte("late")); !errors.Is(err, errAttemptAbandoned) {
		t.Fatal("abandoned attempt must not write to the client")
	}
	_ = ac.Close() // no-op
	ac2 := newAttemptConn(entry, st)
	go func() { _, _ = user.Write([]byte("next")) }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(ac2, buf); err != nil || string(buf) != "next" {
		t.Fatalf("next attempt must read the client normally: %q %v", buf, err)
	}
}

func TestCarrierSocketOptions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(200 * time.Millisecond)
			_ = c.Close()
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	enableCarrierKeepAlive(c)
	if runtime.GOOS != "linux" {
		return
	}
	d, err := tcpUserTimeoutOf(c.(*net.TCPConn))
	if err != nil || d != carrierUserTimeout {
		t.Fatalf("TCP_USER_TIMEOUT = %s (%v), want %s", d, err, carrierUserTimeout)
	}
}

func TestCarryConnectionSetupStallMovesOn(t *testing.T) {
	p := failoverNode(t)
	release := make(chan struct{})
	defer close(release)
	withFakeCarriers(t, func(client net.Conn, _ ServerPeer, tc TunnelConfig, _ string) {
		defer client.Close()
		if tc.ID == 10 {
			<-release // handshake swallowed by the path: never gets ready
			blackHole(client)
			return
		}
		echoReply(client)
	})
	user, entry := net.Pipe()
	defer user.Close()
	go carryConnection(entry, p, p.Tunnels[0], "2083")
	go func() { _, _ = user.Write([]byte("q")) }()
	_ = user.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(user, got); err != nil || string(got) != "re:q" {
		t.Fatalf("got %q %v", got, err)
	}
	time.Sleep(50 * time.Millisecond)
	if h := healthOf(10); h.Healthy || !h.penalized(time.Now()) {
		t.Fatalf("a method that never got ready while another answered must be penalized: %+v", h)
	}
}

// holeProxy relays TCP to backend until hole is set; then it swallows every
// byte in both directions and keeps the sockets open, like a filtered path
// that lets connections stand but delivers nothing.
func holeProxy(t *testing.T, backend string, hole *atomic.Bool) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	pump := func(dst, src net.Conn) {
		buf := make([]byte, 16*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 && !hole.Load() {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", backend)
			if err != nil {
				_ = c.Close()
				continue
			}
			t.Cleanup(func() { _ = c.Close(); _ = b.Close() })
			go pump(b, c)
			go pump(c, b)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// Real REALITY carrier (pooled smux session) through a path that starts
// swallowing traffic: connections move to the next method within seconds and
// REALITY is penalized.
func TestCarryConnectionRealityBlackHoleFailover(t *testing.T) {
	peer, tc, echoPort, _ := setupRealityTestEnv(t)
	var hole atomic.Bool
	via := tc
	via.ListenPort = holeProxy(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), &hole)
	other := TunnelConfig{ID: 1, Name: "WSS", Security: 90, Implemented: true, Enabled: true, ForwardPorts: via.ForwardPorts}
	port := strconv.Itoa(echoPort)

	stateMu.Lock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peer.ID {
			appCfg.Servers[i].Tunnels = []TunnelConfig{via, other}
		}
	}
	stateMu.Unlock()
	node := peer
	node.Tunnels = []TunnelConfig{via, other}
	forgetPeerHealth(peer.ID)
	t.Cleanup(func() { forgetPeerHealth(peer.ID) })
	recordProbeHealth(peer.ID, 28, true, 5)
	recordProbeHealth(peer.ID, 1, true, 200)

	var otherUsed atomic.Int32
	withFakeCarriers(t, func(client net.Conn, p ServerPeer, tc TunnelConfig, port string) {
		if tc.ID == 28 {
			forwardRealityTraffic(client, p, tc, port)
			return
		}
		otherUsed.Add(1)
		defer client.Close()
		target, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			return
		}
		carrierPipe(closeWriteConn{target}, client, "")
	})
	addr := startCarrierEntry(t, func(c net.Conn, p ServerPeer, tc TunnelConfig, port string) {
		carryConnection(c, p, tc, port)
	}, node, via, port)

	carrierEchoRoundTrip(t, addr, 512*1024)
	if otherUsed.Load() != 0 {
		t.Fatal("healthy REALITY should carry the first connection")
	}
	if h := healthOf2(peer.ID, 28); !h.Healthy || time.Since(h.LastOK) > 5*time.Second {
		t.Fatalf("REALITY should be alive after real data: %+v", h)
	}

	hole.Store(true)
	start := time.Now()
	carrierEchoRoundTrip(t, addr, 64*1024)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("failover took %s", d)
	}
	if otherUsed.Load() != 1 {
		t.Fatalf("the stalled connection should have moved to method 01 (used %d)", otherUsed.Load())
	}
	if !carrierPenalized(peer.ID, 28) {
		t.Fatal("REALITY must be penalized after the stall")
	}
	carrierEchoRoundTrip(t, addr, 64*1024)
	if otherUsed.Load() != 2 {
		t.Fatal("the next connection must go straight to method 01")
	}
	// The abandoned REALITY attempt (stuck waiting for the stream's status on
	// the dead session, then redialing) is detached from the client and ends
	// on its own timeouts; carryConnection does not wait for it.
}

func healthOf2(peerID string, id int) methodHealth {
	healthMu.Lock()
	defer healthMu.Unlock()
	return *healthLocked(peerID, id)
}

func TestPinFallbackSkipsPenalizedPin(t *testing.T) {
	forgetPeerHealth("node-x")
	defer forgetPeerHealth("node-x")
	p := testNode()
	p.PortModes = map[string]PortMode{"2083": {Mode: "pin_fallback", Method: 24}, "8443": {Mode: "pin", Method: 24}}
	if o := carrierOrder(p, "2083"); o[0].ID != 24 {
		t.Fatalf("pin_fallback starts on its pin, got %d", o[0].ID)
	}
	recordCarrierStall("node-x", 24)
	if o := carrierOrder(p, "2083"); o[0].ID == 24 || len(o) != 5 {
		t.Fatalf("pin_fallback must not start on a penalized pin, got %d", o[0].ID)
	}
	if o := carrierOrder(p, "8443"); len(o) != 1 || o[0].ID != 24 {
		t.Fatal("a hard pin stays on its method")
	}
}
