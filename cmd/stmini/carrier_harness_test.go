package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// Shared harness for the carrier tests (copied from Sahand Tunnel).
func setupCarrierTestEnv(t *testing.T, methodID int) (ServerPeer, TunnelConfig, int) {
	t.Helper()
	peer, _ := setupWSSTestEnv(t)

	stateMu.RLock()
	certPEM, keyPEM, pin := appCfg.TLSCertPEM, appCfg.TLSKeyPEM, appCfg.CertPin
	stateMu.RUnlock()
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	stateMu.Lock()
	origCert := localCert
	localCert = cert
	stateMu.Unlock()
	t.Cleanup(func() {
		stateMu.Lock()
		localCert = origCert
		stateMu.Unlock()
	})

	echoPort, stopEcho := startLocalTCPEchoTarget(t)
	t.Cleanup(stopEcho)

	var tc TunnelConfig
	found := false
	for _, c := range peer.Tunnels {
		if c.ID == methodID {
			tc = c
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("method %d not in default tunnels", methodID)
	}
	tc.Enabled = true
	tc.ListenPort = allocateFreeTCPPort(t)
	tc.ForwardPorts = strconv.Itoa(echoPort)
	tc.CertPin = pin
	tc.SpeedLimitMBps = ""
	return peer, tc, echoPort
}

// startCarrierEntry runs a loopback entry listener that hands every accepted
// client to fwd (the method's forward*Traffic).
func startCarrierEntry(t *testing.T, fwd func(net.Conn, ServerPeer, TunnelConfig, string), peer ServerPeer, tc TunnelConfig, targetPort string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("entry listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go fwd(c, peer, tc, targetPort)
		}
	}()
	return ln.Addr().String()
}

// carrierEchoRoundTrip pushes size random bytes through the tunnel to the echo
// target while concurrently reading the echo back, then half-closes and
// expects a clean EOF after exactly the same bytes.
func carrierEchoRoundTrip(t *testing.T, addr string, size int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if err == nil {
			err = conn.(*net.TCPConn).CloseWrite()
		}
		writeErr <- err
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echo: %v (got %d/%d bytes)", err, len(got), size)
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("write: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), size)
	}
}

// carrierExpectRefused expects the tunnel to close the client without relaying.
func carrierExpectRefused(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = conn.Write([]byte("should-not-be-relayed"))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if n > 0 {
		t.Fatalf("expected refusal, but %d bytes were relayed: %q", n, buf[:n])
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("expected the tunnel to close the connection, got timeout")
	}
}

func carrierRandomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func carrierForgedSyncJSON(t *testing.T, peer ServerPeer, tc TunnelConfig) []byte {
	t.Helper()
	pkt := carrierBuildSyncPacket(peer, tc, 1)
	pkt.PeerID = "forged-peer-id"
	raw, err := json.Marshal(pkt)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---------------------------------------------------------------------------
// Method 02 — gRPC
// ---------------------------------------------------------------------------
