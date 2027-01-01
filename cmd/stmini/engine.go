package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type sharedThrottleBucket struct {
	mu               sync.Mutex
	bytesLimitPerSec int64
	bytesSentThisSec int64
	lastSecStart     time.Time
}

type throttledWriter struct {
	w       io.Writer
	counter *uint64
	bucket  *sharedThrottleBucket
}

var (
	discoveryMu     sync.Mutex
	discoveryCancel = make(map[string]chan struct{})

	engineMu          sync.Mutex
	activeListeners   = make(map[string][]net.Listener)
	activePacketConns = make(map[string][]net.PacketConn)

	sharedBuckets   = make(map[int64]*sharedThrottleBucket)
	sharedBucketsMu sync.Mutex

	appRxBytes uint64
	appTxBytes uint64
)

func newThrottledWriter(w io.Writer, counter *uint64, mbPerSec float64) io.Writer {
	limit := int64(mbPerSec * 1024.0 * 1024.0)
	if limit <= 0 {
		return &throttledWriter{w: w, counter: counter, bucket: nil}
	}
	sharedBucketsMu.Lock()
	b, ok := sharedBuckets[limit]
	if !ok {
		b = &sharedThrottleBucket{
			bytesLimitPerSec: limit,
			lastSecStart:     time.Now(),
		}
		sharedBuckets[limit] = b
	}
	sharedBucketsMu.Unlock()
	return &throttledWriter{w: w, counter: counter, bucket: b}
}

func parseSpeedLimit(raw string) float64 {
	val, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || val < 0 {
		return 0
	}
	return val
}

func (t *throttledWriter) Write(p []byte) (int, error) {
	if t.bucket == nil || t.bucket.bytesLimitPerSec <= 0 {
		n, err := t.w.Write(p)
		if n > 0 {
			atomic.AddUint64(t.counter, uint64(n))
		}
		return n, err
	}
	total := 0
	for len(p) > 0 {
		t.bucket.mu.Lock()
		now := time.Now()
		if now.Sub(t.bucket.lastSecStart) >= 250*time.Millisecond {
			t.bucket.bytesSentThisSec = 0
			t.bucket.lastSecStart = now
		}
		windowLimit := t.bucket.bytesLimitPerSec / 4
		if windowLimit < 16384 {
			windowLimit = 16384
		}
		avail := windowLimit - t.bucket.bytesSentThisSec
		if avail <= 0 {
			t.bucket.mu.Unlock()
			time.Sleep(15 * time.Millisecond)
			continue
		}
		chunk := int64(len(p))
		if chunk > avail {
			chunk = avail
		}
		if chunk > 32768 {
			chunk = 32768
		}
		t.bucket.bytesSentThisSec += chunk
		t.bucket.mu.Unlock()

		n, err := t.w.Write(p[:chunk])
		total += n
		if n > 0 {
			atomic.AddUint64(t.counter, uint64(n))
		}
		if err != nil {
			return total, err
		}
		p = p[chunk:]
	}
	return total, nil
}

func enableKeepAlive(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(20 * time.Second)
		_ = tcp.SetNoDelay(true)
	}
}

func verifyCertPin(rawCerts [][]byte, expectedPin string) error {
	expectedPin = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(expectedPin, ":", "")))
	if expectedPin == "" {
		return nil
	}
	if len(rawCerts) == 0 {
		return errors.New("no peer certificate presented")
	}
	sum := sha256.Sum256(rawCerts[0])
	actualPin := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actualPin, expectedPin) {
		return fmt.Errorf("certificate pin mismatch")
	}
	return nil
}

// pinVerifyConnection returns a tls VerifyConnection callback that enforces the
// SHA-256 certificate pin of the peer's leaf certificate (empty pin = no check,
// matching verifyCertPin semantics for legacy pairings).
func pinVerifyConnection(pin string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		raw := make([][]byte, 0, len(cs.PeerCertificates))
		for _, c := range cs.PeerCertificates {
			raw = append(raw, c.Raw)
		}
		return verifyCertPin(raw, pin)
	}
}

// peerPin picks the per-tunnel pin first, then the peer-wide pin.
func peerPin(peer ServerPeer, tc TunnelConfig) string {
	if pin := strings.TrimSpace(tc.CertPin); pin != "" {
		return pin
	}
	return strings.TrimSpace(peer.RemoteCertPin)
}

func parsePortList(raw string) []string {
	var res []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if strings.Contains(p, ":") {
			segs := strings.Split(p, ":")
			p = segs[len(segs)-1]
		}
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
			res = append(res, strconv.Itoa(n))
		}
	}
	return res
}

func formatConnectionInitiator(localRole, direction string) string {
	if localRole == "master" {
		if direction == "outbound" {
			return "Master → Agent"
		}
		return "Agent → Master"
	}
	if direction == "outbound" {
		return "Agent → Master"
	}
	return "Master → Agent"
}

func shouldBindEntryPorts() bool {
	stateMu.RLock()
	role := appCfg.Role
	stateMu.RUnlock()
	return role != "agent"
}

func stopAllServerListeners(peerID string) {
	resetPortStatus(peerID)
	stopWSSPeerResources(peerID)
	stopQUICPeerResources(peerID)
	stopNoiseStealthPeerResources(peerID)
	stopSahandRawPeerResources(peerID)

	engineMu.Lock()
	defer engineMu.Unlock()
	if list, ok := activeListeners[peerID]; ok {
		for _, ln := range list {
			_ = ln.Close()
		}
		delete(activeListeners, peerID)
	}
	if pList, ok := activePacketConns[peerID]; ok {
		for _, pc := range pList {
			_ = pc.Close()
		}
		delete(activePacketConns, peerID)
	}
}

// listenerSyncMu serialises syncServerListeners. Callers run concurrently (panel
// save, discovery loop, every incoming parity sync on the agent); unserialised,
// two runs interleaved stop/bind, the loser failed to bind ("address in use") and
// then overwrote activeListeners, orphaning the winner's listeners. Those kept
// serving a stale TunnelConfig (e.g. Enabled=false) forever and could no longer be
// closed or rebound.
var listenerSyncMu sync.Mutex

func shortPeerID(id string) string {
	if len(id) > 6 {
		return id[:6]
	}
	return id
}

// Coalesced asynchronous resync for the panel save handlers: the HTTP request
// returns as soon as the config is saved. At most one resync per peer waits;
// it binds from the config current when it starts (syncServerListeners always
// re-reads it under listenerSyncMu), so later saves are covered by it and the
// listenerSyncMu serialisation (orphaned-listener fix) is kept.
var (
	resyncPendingMu sync.Mutex
	resyncPending   = map[string]bool{}
)

func scheduleListenerResync(peer ServerPeer) {
	resyncPendingMu.Lock()
	if resyncPending[peer.ID] {
		resyncPendingMu.Unlock()
		return
	}
	resyncPending[peer.ID] = true
	resyncPendingMu.Unlock()
	go func() {
		listenerSyncMu.Lock()
		defer listenerSyncMu.Unlock()
		resyncPendingMu.Lock()
		delete(resyncPending, peer.ID)
		resyncPendingMu.Unlock()
		syncServerListenersLocked(peer)
	}()
}

func syncServerListeners(peer ServerPeer) {
	waitStart := time.Now()
	listenerSyncMu.Lock()
	defer listenerSyncMu.Unlock()
	if w := time.Since(waitStart); w >= time.Second {
		log.Printf("listener resync for peer %s waited %dms for a concurrent resync", shortPeerID(peer.ID), w.Milliseconds())
	}
	syncServerListenersLocked(peer)
}

// syncServerListenersLocked does the work; caller holds listenerSyncMu.
func syncServerListenersLocked(peer ServerPeer) {

	// A caller's snapshot may be older than the config a concurrent run applied;
	// always bind from the current config of this peer when it is known.
	stateMu.RLock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peer.ID {
			peer = appCfg.Servers[i]
			break
		}
	}
	stateMu.RUnlock()

	syncStart := time.Now()
	stopAllServerListeners(peer.ID)
	stopDur := time.Since(syncStart)

	var bound []net.Listener
	var boundUDP []net.PacketConn
	tunnels := normalizeTunnels(peer.Tunnels)
	bindEntries := shouldBindEntryPorts()
	// Carrier listeners only on the remote node: the master always dials the
	// node, so on the Iran server only the forwarded ports and the panel are
	// open. STMINI_MASTER_CARRIERS=1 restores the old behaviour.
	startCarriers := !bindEntries || os.Getenv("STMINI_MASTER_CARRIERS") == "1"
	carrierBind := map[int]error{}

	// Per-method start timing (logged only when a resync is slow).
	var slowParts []string
	lastID, lastStart := 0, time.Now()
	markStart := func(id int) {
		if lastID != 0 {
			if d := time.Since(lastStart); d >= 100*time.Millisecond {
				slowParts = append(slowParts, fmt.Sprintf("%02d=%dms", lastID, d.Milliseconds()))
			}
		}
		lastID, lastStart = id, time.Now()
	}
	defer func() {
		markStart(0)
		if total := time.Since(syncStart); total >= time.Second {
			log.Printf("listener resync for peer %s took %dms (stop %dms) slow: %s",
				shortPeerID(peer.ID), total.Milliseconds(), stopDur.Milliseconds(), strings.Join(slowParts, " "))
		}
	}()

	for _, tun := range tunnels {
		tc := tun
		markStart(tc.ID)
		if !tc.Implemented {
			continue
		}

		// Method 24 (SAHAND-RAW): Raw Packet Tunnel Engine (RFC 793 Framing + X25519/ChaCha20-Poly1305 + ARQ + Mux)
		if tc.ID == 24 {
			if startCarriers {
				pConn, err := startSahandRawServer(peer, tc)
				if err == nil && pConn != nil {
					boundUDP = append(boundUDP, pConn)
				}
				carrierBind[tc.ID] = err
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := listenEntry(peer.ID, targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 01 (WSS): Standards-compliant RFC 6455 WebSocket Secure Server & Upgrader
		if tc.ID == 1 {
			if startCarriers {
				ln, err := startWSSServerListener(peer, tc)
				if err == nil {
					bound = append(bound, ln)
				}
				carrierBind[tc.ID] = err
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := listenEntry(peer.ID, targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 10 (Noise TCP Stealth): Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s with obfuscated length headers
		if tc.ID == 10 {
			if startCarriers {
				ln, err := startNoiseStealthServerListener(peer, tc)
				if err == nil {
					bound = append(bound, ln)
				}
				carrierBind[tc.ID] = err
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := listenEntry(peer.ID, targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 28 (REALITY, experimental): xtls/reality server on its own port;
		// unauthenticated connections are forwarded to reality_dest.
		if tc.ID == 28 {
			if startCarriers {
				ln, err := startRealityServerListener(peer, tc)
				if err == nil {
					bound = append(bound, ln)
				}
				carrierBind[tc.ID] = err
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				for _, fp := range parsePortList(tc.ForwardPorts) {
					targetPort := fp
					if entryLn, err := listenEntry(peer.ID, targetPort); err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		if tc.ID == 8 && startCarriers {
			carrierBind[tc.ID] = registerQUICPeerListener(peer, tc)
		}

		listenAddr := fmt.Sprintf("0.0.0.0:%d", tc.ListenPort)
		// Remaining generic listener: the TCP/TLS fallback of 08 (QUIC). Every
		// other method returns above with its own server; a slot reaching
		// this point without a driver (should not happen) binds nothing.
		if tc.ID != 8 {
			continue
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{localCert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   quicTCPFallbackALPN,
		}
		if startCarriers {
			ln, err := tls.Listen("tcp", listenAddr, tlsCfg)
			if err == nil {
				bound = append(bound, ln)
				go acceptTunnelServerLoop(ln, peer.ID, tc)
			} else if carrierBind[tc.ID] == nil {
				carrierBind[tc.ID] = err
			}
		}

		// Engine 2: Bind local forwarding entry ports ONLY on the Entry Server (Master) when Traffic Tunnel toggle is ON
		if tc.Enabled && peer.IP != "" && bindEntries {
			forwardPorts := parsePortList(tc.ForwardPorts)
			for _, fp := range forwardPorts {
				targetPort := fp
				entryLn, err := listenEntry(peer.ID, targetPort)
				if err == nil {
					bound = append(bound, entryLn)
					go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
				}
			}
		}
	}

	// UDP of each forwarded port: one UDP-capable carrier per port (pinned,
	// else the healthiest of 08, 24, 10), independent of which method bound TCP.
	if peer.IP != "" && bindEntries {
		seen := map[string]bool{}
		for _, t := range tunnels {
			if !t.Enabled || !t.Implemented {
				continue
			}
			for _, fp := range parsePortList(t.ForwardPorts) {
				if seen[fp] {
					continue
				}
				seen[fp] = true
				if ut, ok := udpMethodFor(peer, fp); ok {
					if pc := startUDPEntry(peer, ut, fp); pc != nil {
						boundUDP = append(boundUDP, pc)
						setBoundUDPMethod(peer.ID, fp, ut.ID)
					}
				}
			}
		}
	}

	if startCarriers {
		recordCarrierBind(peer.ID, tunnels, carrierBind)
	}

	engineMu.Lock()
	activeListeners[peer.ID] = bound
	activePacketConns[peer.ID] = boundUDP
	engineMu.Unlock()
}

func acceptTunnelServerLoop(ln net.Listener, peerID string, tc TunnelConfig) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		enableCarrierKeepAlive(conn)
		go handleIncomingTunnelConn(conn, peerID, tc)
	}
}

func handleIncomingTunnelConn(conn net.Conn, peerID string, tc TunnelConfig) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// Only the TCP fallback of 08 is served by this generic listener; it uses
	// binary framing (tunnel_binframe.go). The text/HTTP CONNECT path of the
	// removed method 04 is gone.
	if tc.ID == 8 {
		handleBinaryTunnelConn(conn, peerID, tc)
	}
}

func acceptTrafficEntryLoop(ln net.Listener, peer ServerPeer, tc TunnelConfig, targetPort string) {
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		enableKeepAlive(client)
		go handleTrafficEntryClient(client, peer, tc, targetPort)
	}
}

func handleTrafficEntryClient(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	client, done := wrapClientForAccounting(client, peer.ID, targetPort)
	defer done()
	stateMu.RLock()
	isMaster := appCfg.Role == "master"
	stateMu.RUnlock()
	if isMaster {
		carryConnection(client, peer, tc, targetPort)
		return
	}
	forwardOverMethod(client, peer, tc, targetPort)
}

func recordLifelineEvent(peer *ServerPeer, mID int, mName string, port int, sec int, lat int64, dir, initiator string) {
	nowStr := formatMasterTimestamp(masterNow())
	if len(peer.RecentLifelines) > 0 {
		top := &peer.RecentLifelines[0]
		if top.MethodID == mID && top.Port == port && top.Direction == dir {
			if lat > 1 {
				top.LatencyMS = lat
			}
			top.Initiator = initiator
			return
		}
	}
	ev := LifelineEvent{
		MethodID:    mID,
		MethodName:  mName,
		Port:        port,
		Security:    sec,
		LatencyMS:   lat,
		Direction:   dir,
		Initiator:   initiator,
		ConnectedAt: nowStr,
	}
	history := []LifelineEvent{ev}
	for _, old := range peer.RecentLifelines {
		if len(history) >= 20 {
			break
		}
		history = append(history, old)
	}
	peer.RecentLifelines = history
}

// detachTunnels gives srv its own Tunnels backing array (and GREFRP copies)
// before an in-place write under stateMu. ServerPeer values handed to
// listeners and goroutines share the old array and read it without the lock;
// copy-on-write keeps those readers race-free.
func detachTunnels(srv *ServerPeer) {
	if srv == nil {
		return
	}
	ts := append([]TunnelConfig(nil), srv.Tunnels...)
	srv.Tunnels = ts
}

// tunnelEnabled reports whether method id is enabled (Traffic Tunnel on) and
// implemented in srv's config. Caller holds stateMu.
func tunnelEnabled(srv *ServerPeer, id int) bool {
	if srv == nil || id <= 0 {
		return false
	}
	for i := range srv.Tunnels {
		if srv.Tunnels[i].ID == id {
			return srv.Tunnels[i].Enabled && srv.Tunnels[i].Implemented
		}
	}
	return false
}

// clearActiveIfDisabled clears the active method when it is no longer enabled
// (disabled in the panel, or synced disabled from the master) and reports
// whether it did. Caller holds stateMu and should then restart discovery so an
// enabled method takes over.
func clearActiveIfDisabled(srv *ServerPeer) bool {
	if srv == nil || srv.ActiveMethodID <= 0 || tunnelEnabled(srv, srv.ActiveMethodID) {
		return false
	}
	srv.ActiveMethodID = 0
	srv.ActiveMethod = ""
	srv.ActivePort = 0
	srv.ActiveSecurity = 0
	srv.ActiveLatencyMS = 0
	srv.ActiveDirection = ""
	srv.LastInboundAt = 0
	if srv.Running {
		srv.Status = "TESTING"
	}
	return true
}

// inboundMaySetActive decides whether an inbound connection over methodID may
// become the active method. A disabled method never does. On the master the
// active method is chosen only by the master's own outbound probes: the master
// carries the traffic (entry ports bind only there), and before, the agent's
// probes and syncs (agent→master still working) kept re-marking the master
// active on a method the master could no longer reach, so it never failed over.
// An inbound connection on the master only records that the agent is alive
// (LastInboundAt), which also wakes a scheduled retry.
func inboundMaySetActive(srv *ServerPeer, role string, methodID int) bool {
	if role == "master" || isManualOnlyMethod(methodID) {
		return false // manual-only slots (31–33) never become the active method
	}
	return tunnelEnabled(srv, methodID)
}

func markPeerConnectedInbound(peerID, remoteIP string, methodID, port int, latencyMS int64) {
	stateMu.Lock()
	defer stateMu.Unlock()

	initiator := formatConnectionInitiator(appCfg.Role, "inbound")
	testedStr := formatMasterClockSec(masterNow())

	for i := range appCfg.Servers {
		srv := &appCfg.Servers[i]
		if srv.ID == peerID || srv.IP == remoteIP || len(appCfg.Servers) == 1 {
			if !inboundMaySetActive(srv, appCfg.Role, methodID) {
				if appCfg.Role == "master" && tunnelEnabled(srv, methodID) {
					srv.LastInboundAt = time.Now().Unix()
				}
				break
			}
			srv.Status = "CONNECTED"
			srv.Running = true
			srv.NextRetryAt = ""
			srv.ActiveDirection = "inbound"
			srv.ActiveInitiator = initiator
			srv.LastInboundAt = time.Now().Unix()
			for _, m := range methodCatalogue {
				if m.ID == methodID {
					srv.ActiveMethodID = m.ID
					srv.ActiveMethod = m.Name
					srv.ActivePort = port
					srv.ActiveSecurity = m.Security
					if latencyMS > 1 || srv.ActiveLatencyMS == 0 {
						srv.ActiveLatencyMS = latencyMS
					}
					recordLifelineEvent(srv, m.ID, m.Name, port, m.Security, srv.ActiveLatencyMS, "inbound", initiator)
					break
				}
			}
			detachTunnels(srv)
			for j := range srv.Tunnels {
				if srv.Tunnels[j].ID == methodID {
					srv.Tunnels[j].LastDiscovery = MethodResult{
						MethodID:  methodID,
						Success:   true,
						Direction: "inbound",
						LatencyMS: srv.ActiveLatencyMS,
						TestedAt:  testedStr,
					}
					break
				}
			}
			_ = saveConfig(configPath(), appCfg)
			break
		}
	}
}

func processIncomingSync(localPeerID, remoteIP string, pkt SyncPacket) SyncResponse {
	stateMu.Lock()
	defer stateMu.Unlock()

	matched := false
	for i := range appCfg.Servers {
		if localPeerID != "" && appCfg.Servers[i].ID == localPeerID {
			matched = true
			break
		}
	}
	if !matched {
		return SyncResponse{OK: false}
	}

	if appCfg.Role == "agent" && pkt.MasterUnix > 0 {
		appCfg.MasterClockDelta = pkt.MasterUnix - time.Now().Unix()
		appCfg.MasterTZOffsetSec = pkt.MasterTZOff
		if pkt.MasterTZName != "" {
			appCfg.MasterTZName = pkt.MasterTZName
		}
	}

	var resp SyncResponse
	resp.OK = true
	if appCfg.Role == "agent" {
		resp.CarrierBusy = localCarrierBusyFor(localPeerID)
	}
	resp.NodeID = appCfg.NodeID
	resp.CertPin = appCfg.CertPin
	resp.MasterSigningPublicKey = appCfg.MasterSigningPublicKey
	resp.MasterNoiseStaticPublicKey = appCfg.MasterNoiseStaticPublicKey
	resp.AgentSigningPublicKey = appCfg.AgentSigningPublicKey
	resp.AgentNoiseStaticPublicKey = appCfg.AgentNoiseStaticPublicKey
	if appCfg.Role == "master" {
		now := time.Now()
		zName, zOff := now.Zone()
		resp.MasterUnix = now.Unix()
		resp.MasterTZName = zName
		resp.MasterTZOff = zOff
	}

	initiator := formatConnectionInitiator(appCfg.Role, "inbound")

	for i := range appCfg.Servers {
		srv := &appCfg.Servers[i]
		// Match strictly on the peer identity the caller's transport has
		// authenticated. No IP-only or single-server wildcard matching: an
		// unauthenticated sender must never be able to rewrite pins/keys.
		if localPeerID != "" && srv.ID == localPeerID {
			if pkt.CertPin != "" {
				srv.RemoteCertPin = pkt.CertPin
			}
			if _, err := decodeHexExact(pkt.AgentNoiseStaticPublicKey, 32); err == nil {
				srv.AgentNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(pkt.AgentNoiseStaticPublicKey))
			}
			if _, err := decodeHexExact(pkt.AgentSigningPublicKey, 32); err == nil {
				srv.AgentSigningPublicKey = strings.ToLower(strings.TrimSpace(pkt.AgentSigningPublicKey))
			}
			if _, err := decodeHexExact(pkt.MasterNoiseStaticPublicKey, 32); err == nil && srv.MasterNoiseStaticPublicKey == "" {
				srv.MasterNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(pkt.MasterNoiseStaticPublicKey))
			}
			if appCfg.Role == "agent" && acceptSyncedTunnelCount(len(pkt.Tunnels)) && pkt.ConfigVersion >= srv.ConfigVersion {
				srv.Tunnels = normalizeTunnels(pkt.Tunnels)
				srv.ConfigVersion = pkt.ConfigVersion
				srv.SyncState = "synced"
				go syncServerListeners(*srv)
				if clearActiveIfDisabled(srv) && srv.Running {
					go startDiscoveryLoop(srv.ID)
				}
			}
			srv.SyncState = "synced"
			if !inboundMaySetActive(srv, appCfg.Role, pkt.MethodID) {
				// sync over a disabled method, or the master (which picks its
				// active method itself): keys/config applied, active unchanged
				if appCfg.Role == "master" && tunnelEnabled(srv, pkt.MethodID) {
					srv.LastInboundAt = time.Now().Unix()
				}
				resp.ConfigVersion = srv.ConfigVersion
				resp.Tunnels = srv.Tunnels
				_ = saveConfig(configPath(), appCfg)
				break
			}
			srv.Status = "CONNECTED"
			srv.Running = true
			srv.NextRetryAt = ""
			srv.ActiveDirection = "inbound"
			srv.ActiveInitiator = initiator
			srv.LastInboundAt = time.Now().Unix()
			if pkt.LatencyMS > 0 {
				srv.ActiveLatencyMS = pkt.LatencyMS
			}
			for _, m := range methodCatalogue {
				if m.ID == pkt.MethodID {
					srv.ActiveMethodID = m.ID
					srv.ActiveMethod = m.Name
					if pkt.Port > 0 {
						srv.ActivePort = pkt.Port
					} else {
						srv.ActivePort = m.DefaultPort
					}
					srv.ActiveSecurity = m.Security
					recordLifelineEvent(srv, m.ID, m.Name, srv.ActivePort, m.Security, srv.ActiveLatencyMS, "inbound", initiator)
					break
				}
			}
			resp.ConfigVersion = srv.ConfigVersion
			resp.Tunnels = srv.Tunnels
			_ = saveConfig(configPath(), appCfg)
			break
		}
	}
	return resp
}

func probeSingleMethod(peer ServerPeer, tc TunnelConfig) MethodResult {
	res := MethodResult{
		MethodID:  tc.ID,
		Direction: "outbound",
		TestedAt:  formatMasterClockSec(masterNow()),
	}

	if !tc.Implemented {
		res.Success = false
		res.ErrorReason = "Driver not implemented"
		return res
	}
	if strings.TrimSpace(peer.IP) == "" {
		res.Success = false
		res.ErrorReason = "Remote IP missing"
		return res
	}

	stateMu.RLock()
	localNodeID := appCfg.NodeID
	stateMu.RUnlock()

	switch tc.ID {
	case 1:
		res = probeWSS(peer, tc, localNodeID)
	case 8:
		res = probeQUIC(peer, tc, localNodeID)
	case 10:
		res = probeNoiseStealth(peer, tc, localNodeID)
	case 24:
		res = probeSahandRaw(peer, tc, localNodeID)
	case 28:
		res = probeReality(peer, tc, localNodeID)
	default:
		res.Success = false
		res.ErrorReason = "Driver not implemented"
	}
	res.TestedAt = formatMasterClockSec(masterNow())
	recordProbeHealth(peer.ID, tc.ID, res.Success, res.LatencyMS)
	return res
}

func pushParitySyncOverMethod(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	switch tc.ID {
	case 28:
		return pushRealityParitySync(peer, tc, latencyMS)
	case 24:
		return pushSahandRawParitySync(peer, tc, latencyMS)
	case 1:
		return pushWSSParitySync(peer, tc, latencyMS)
	case 10:
		return pushNoiseStealthParitySync(peer, tc, latencyMS)
	case 8:
		if pushQUICParitySync(peer, tc, latencyMS) {
			return true
		}
		return pushQUICTCPFallbackParitySync(peer, tc, latencyMS)
	}

	// Every method in the catalogue has its own sync path above; the old
	// generic HTTP text sync (only used by the removed method 04) is gone.
	return false
}

func applySyncResponseToPeer(peerID string, resp SyncResponse) {
	isMasterResp, acceptedVer := false, 0
	stateMu.Lock()
	if appCfg.Role == "agent" && resp.MasterUnix > 0 {
		appCfg.MasterClockDelta = resp.MasterUnix - time.Now().Unix()
		appCfg.MasterTZOffsetSec = resp.MasterTZOff
		if resp.MasterTZName != "" {
			appCfg.MasterTZName = resp.MasterTZName
		}
	}
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			if appCfg.Role == "agent" && acceptSyncedTunnelCount(len(resp.Tunnels)) && resp.ConfigVersion >= appCfg.Servers[i].ConfigVersion {
				appCfg.Servers[i].Tunnels = normalizeTunnels(resp.Tunnels)
				appCfg.Servers[i].ConfigVersion = resp.ConfigVersion
				go syncServerListeners(appCfg.Servers[i])
				if clearActiveIfDisabled(&appCfg.Servers[i]) && appCfg.Servers[i].Running {
					go startDiscoveryLoop(appCfg.Servers[i].ID)
				}
			}
			if resp.CertPin != "" {
				appCfg.Servers[i].RemoteCertPin = resp.CertPin
			}
			if _, err := decodeHexExact(resp.AgentNoiseStaticPublicKey, 32); err == nil {
				appCfg.Servers[i].AgentNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(resp.AgentNoiseStaticPublicKey))
			}
			if _, err := decodeHexExact(resp.AgentSigningPublicKey, 32); err == nil {
				appCfg.Servers[i].AgentSigningPublicKey = strings.ToLower(strings.TrimSpace(resp.AgentSigningPublicKey))
			}
			if _, err := decodeHexExact(resp.MasterNoiseStaticPublicKey, 32); err == nil && appCfg.Servers[i].MasterNoiseStaticPublicKey == "" {
				appCfg.Servers[i].MasterNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(resp.MasterNoiseStaticPublicKey))
			}
			appCfg.Servers[i].SyncState = "synced"
			_ = saveConfig(configPath(), appCfg)
			if appCfg.Role == "master" && resp.OK {
				isMasterResp = true
				acceptedVer = resp.ConfigVersion
			}
			break
		}
	}
	stateMu.Unlock()
	if isMasterResp {
		handleRemoteCarrierBusy(peerID, resp.CarrierBusy)
		noteSyncAccepted(peerID, acceptedVer)
	}
}

// carrierDiscoveryOrder moves methods in a data-stall penalty (they pass
// probes but carried no replies for real traffic) behind the others, so
// discovery does not pick one as the active method while another answers.
func carrierDiscoveryOrder(peerID string, order []int, tunnels []TunnelConfig) []int {
	out := make([]int, 0, len(order))
	var late []int
	for _, idx := range order {
		if carrierPenalized(peerID, tunnels[idx].ID) {
			late = append(late, idx)
			continue
		}
		out = append(out, idx)
	}
	return append(out, late...)
}

func sortedTunnelIndices(tunnels []TunnelConfig) []int {
	order := make([]int, 0, len(tunnels))
	for i := range tunnels {
		// Only methods whose Traffic Tunnel is enabled are candidates for the
		// active method: before, discovery could pick (and the panel then showed)
		// a disabled method because every method's server listener keeps running.
		if !tunnels[i].Enabled || !tunnels[i].Implemented {
			continue
		}
		// Experimental manual-only slots (31–33) carry their own Forwarding
		// Ports but are never picked as the active method.
		if isManualOnlyMethod(tunnels[i].ID) {
			continue
		}
		order = append(order, i)
	}
	sort.SliceStable(order, func(i, j int) bool {
		if tunnels[order[i]].Security != tunnels[order[j]].Security {
			return tunnels[order[i]].Security > tunnels[order[j]].Security
		}
		return tunnels[order[i]].ID < tunnels[order[j]].ID
	})
	return order
}

func switchNextMethod(peerID string) (bool, string, error) {
	stateMu.RLock()
	localRole := appCfg.Role
	var peerSnapshot *ServerPeer
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			cp := appCfg.Servers[i]
			peerSnapshot = &cp
			break
		}
	}
	stateMu.RUnlock()

	if peerSnapshot == nil {
		return false, "", errors.New("server not found")
	}

	tunnelsSnapshot := make([]TunnelConfig, len(peerSnapshot.Tunnels))
	copy(tunnelsSnapshot, peerSnapshot.Tunnels)
	order := sortedTunnelIndices(tunnelsSnapshot)

	startPos := 0
	if peerSnapshot.ActiveMethodID > 0 {
		for pos, idx := range order {
			if tunnelsSnapshot[idx].ID == peerSnapshot.ActiveMethodID {
				startPos = (pos + 1) % len(order)
				break
			}
		}
	}

	testedResults := make(map[int]MethodResult)
	var chosenCandidate *TunnelConfig
	var chosenResult MethodResult

	for step := 0; step < len(order); step++ {
		pos := (startPos + step) % len(order)
		tc := tunnelsSnapshot[order[pos]]

		if peerSnapshot.ActiveMethodID > 0 && tc.ID == peerSnapshot.ActiveMethodID {
			continue
		}
		if !tc.Implemented {
			continue
		}

		res := probeSingleMethod(*peerSnapshot, tc)
		testedResults[tc.ID] = res

		if res.Success {
			if pushParitySyncOverMethod(*peerSnapshot, tc, res.LatencyMS) {
				chosen := tc
				chosenCandidate = &chosen
				chosenResult = res
				break
			}
		}
		time.Sleep(time.Duration(70+randomIntN(90)) * time.Millisecond)
	}

	stateMu.Lock()
	var updatedPeer *ServerPeer
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			updatedPeer = &appCfg.Servers[i]
			break
		}
	}
	if updatedPeer == nil {
		stateMu.Unlock()
		return false, "", errors.New("server not found")
	}

	detachTunnels(updatedPeer)
	for i := range updatedPeer.Tunnels {
		if r, ok := testedResults[updatedPeer.Tunnels[i].ID]; ok {
			updatedPeer.Tunnels[i].LastDiscovery = r
		}
	}

	if chosenCandidate != nil {
		initiator := formatConnectionInitiator(localRole, "outbound")
		updatedPeer.Running = true
		updatedPeer.Status = "CONNECTED"
		updatedPeer.ActiveMethodID = chosenCandidate.ID
		updatedPeer.ActiveMethod = chosenCandidate.Name
		updatedPeer.ActivePort = chosenCandidate.ListenPort
		updatedPeer.ActiveSecurity = chosenCandidate.Security
		updatedPeer.ActiveLatencyMS = chosenResult.LatencyMS
		updatedPeer.ActiveDirection = "outbound"
		updatedPeer.ActiveInitiator = initiator
		updatedPeer.NextRetryAt = ""
		updatedPeer.SyncState = "synced"
		recordLifelineEvent(updatedPeer, chosenCandidate.ID, chosenCandidate.Name, chosenCandidate.ListenPort, chosenCandidate.Security, chosenResult.LatencyMS, "outbound", initiator)
		_ = saveConfig(configPath(), appCfg)
		stateMu.Unlock()

		ensureLivenessMonitorRunning(peerID)
		msg := fmt.Sprintf("Switched to Method %02d (%s %d%%) on port %d",
			chosenCandidate.ID, chosenCandidate.Name, chosenCandidate.Security, chosenCandidate.ListenPort)
		return true, msg, nil
	}

	_ = saveConfig(configPath(), appCfg)
	curName := updatedPeer.ActiveMethod
	stateMu.Unlock()

	if curName != "" {
		return false, fmt.Sprintf("No other method responded; stayed on %s", curName), nil
	}
	return false, "No working method responded", nil
}

func ensureLivenessMonitorRunning(peerID string) {
	discoveryMu.Lock()
	_, exists := discoveryCancel[peerID]
	discoveryMu.Unlock()
	if !exists {
		startDiscoveryLoop(peerID)
	}
}

func isPeerAlreadyConnected(peerID string) bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			return appCfg.Servers[i].Status == "CONNECTED" && appCfg.Servers[i].ActiveMethodID > 0
		}
	}
	return false
}

// discoveryRetryDelay is the wait after a discovery round in which no enabled
// method answered. It used to be 10–30 min from the first failed round, so after
// a short outage of every method the panel stayed on "RETRY SCHEDULED" (and the
// master had no active method) for up to 30 min after the network came back.
// Now: ~1, ~2, ~4 min, then the old 10–30 min (all with jitter).
func discoveryRetryDelay(failedRounds int) time.Duration {
	switch {
	case failedRounds <= 1:
		return time.Duration(60+randomIntN(31)) * time.Second
	case failedRounds == 2:
		return time.Duration(120+randomIntN(61)) * time.Second
	case failedRounds == 3:
		return time.Duration(240+randomIntN(121)) * time.Second
	}
	return time.Duration(10+randomIntN(21)) * time.Minute
}

func peerLastInboundAt(peerID string) int64 {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			return appCfg.Servers[i].LastInboundAt
		}
	}
	return 0
}

func startDiscoveryLoop(peerID string) {
	ensureCarrierMonitor(peerID)
	// The remote node never dials the master (the master has no carrier
	// ports since v0.1.6); it only answers. Its status follows inbound syncs.
	stateMu.RLock()
	agentSide := appCfg.Role == "agent"
	stateMu.RUnlock()
	if agentSide && os.Getenv("STMINI_MASTER_CARRIERS") != "1" {
		return
	}
	discoveryMu.Lock()
	if ch, ok := discoveryCancel[peerID]; ok {
		close(ch)
	}
	stopCh := make(chan struct{})
	discoveryCancel[peerID] = stopCh
	discoveryMu.Unlock()

	go func() {
		failedRounds := 0 // consecutive discovery rounds in which no enabled method answered
		// The first round of a master always probes: a CONNECTED status and
		// active method read from config.json (or left from before the node
		// restarted) prove nothing about the carrier now. Before v0.1.8 the
		// master skipped discovery for a persisted CONNECTED peer.
		firstRound := true
		for {
			select {
			case <-stopCh:
				return
			default:
			}

			stateMu.Lock()
			localRole := appCfg.Role
			var peer *ServerPeer
			for i := range appCfg.Servers {
				if appCfg.Servers[i].ID == peerID {
					peer = &appCfg.Servers[i]
					break
				}
			}
			if peer == nil || !peer.Running {
				stateMu.Unlock()
				return
			}

			alreadyConnected := peer.Status == "CONNECTED" && peer.ActiveMethodID > 0
			if firstRound && localRole == "master" {
				alreadyConnected = false
			}
			firstRound = false
			if !alreadyConnected {
				peer.Status = "TESTING"
				peer.NextRetryAt = ""
			}
			peerSnapshot := *peer
			tunnelsSnapshot := make([]TunnelConfig, len(peer.Tunnels))
			copy(tunnelsSnapshot, peer.Tunnels)
			stateMu.Unlock()

			if !alreadyConnected {
				order := carrierDiscoveryOrder(peerID, sortedTunnelIndices(tunnelsSnapshot), tunnelsSnapshot)
				results := make(map[int]MethodResult, 30)
				var bestCandidate *TunnelConfig
				var bestResult MethodResult

				for _, idx := range order {
					select {
					case <-stopCh:
						return
					default:
					}
					if isPeerAlreadyConnected(peerID) {
						break
					}
					tc := tunnelsSnapshot[idx]
					res := probeSingleMethod(peerSnapshot, tc)
					results[tc.ID] = res

					if res.Success {
						chosen := tc
						bestCandidate = &chosen
						bestResult = res
						break
					}
					if tc.Implemented {
						time.Sleep(time.Duration(90+randomIntN(140)) * time.Millisecond)
					}
				}

				stateMu.Lock()
				var updatedPeer *ServerPeer
				for i := range appCfg.Servers {
					if appCfg.Servers[i].ID == peerID {
						updatedPeer = &appCfg.Servers[i]
						break
					}
				}
				if updatedPeer == nil || !updatedPeer.Running {
					stateMu.Unlock()
					return
				}

				detachTunnels(updatedPeer)
				for i := range updatedPeer.Tunnels {
					if r, ok := results[updatedPeer.Tunnels[i].ID]; ok {
						updatedPeer.Tunnels[i].LastDiscovery = r
					}
				}

				if updatedPeer.Status == "CONNECTED" && updatedPeer.ActiveMethodID > 0 && bestCandidate == nil {
					_ = saveConfig(configPath(), appCfg)
					stateMu.Unlock()
				} else if bestCandidate == nil {
					failedRounds++
					retryDuration := discoveryRetryDelay(failedRounds)
					nextRetry := masterNow().Add(retryDuration)
					updatedPeer.Status = "RETRY SCHEDULED"
					updatedPeer.ActiveMethodID = 0
					updatedPeer.ActiveMethod = ""
					updatedPeer.ActivePort = 0
					updatedPeer.NextRetryAt = formatMasterClock(nextRetry)
					_ = saveConfig(configPath(), appCfg)
					stateMu.Unlock()

					retryTicker := time.NewTicker(5 * time.Second)
					deadline := time.Now().Add(retryDuration)
					inboundAtStart := peerLastInboundAt(peerID)
					for time.Now().Before(deadline) {
						select {
						case <-stopCh:
							retryTicker.Stop()
							return
						case <-retryTicker.C:
							// connected meanwhile, or (master) the agent reached us
							// over an enabled method: retry discovery now
							if isPeerAlreadyConnected(peerID) || peerLastInboundAt(peerID) != inboundAtStart {
								deadline = time.Now()
							}
						}
					}
					retryTicker.Stop()
					continue
				} else {
					failedRounds = 0
					initiator := formatConnectionInitiator(localRole, "outbound")
					updatedPeer.Status = "CONNECTED"
					updatedPeer.ActiveMethodID = bestCandidate.ID
					updatedPeer.ActiveMethod = bestCandidate.Name
					updatedPeer.ActivePort = bestCandidate.ListenPort
					updatedPeer.ActiveSecurity = bestCandidate.Security
					updatedPeer.ActiveLatencyMS = bestResult.LatencyMS
					updatedPeer.ActiveDirection = "outbound"
					updatedPeer.ActiveInitiator = initiator
					updatedPeer.NextRetryAt = ""
					recordLifelineEvent(updatedPeer, bestCandidate.ID, bestCandidate.Name, bestCandidate.ListenPort, bestCandidate.Security, bestResult.LatencyMS, "outbound", initiator)
					peerCopy := *updatedPeer
					_ = saveConfig(configPath(), appCfg)
					stateMu.Unlock()

					_ = pushParitySyncOverMethod(peerCopy, *bestCandidate, bestResult.LatencyMS)
					go syncServerListeners(peerCopy)
				}
			}

			for {
				jitterWait := time.Duration(65+randomIntN(45)) * time.Second
				timer := time.NewTimer(jitterWait)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case <-timer.C:
				}

				stateMu.RLock()
				var curPeer *ServerPeer
				for i := range appCfg.Servers {
					if appCfg.Servers[i].ID == peerID {
						cp := appCfg.Servers[i]
						curPeer = &cp
						break
					}
				}
				stateMu.RUnlock()

				if curPeer == nil || !curPeer.Running {
					return
				}

				// The master carries the traffic (entry ports bind only there), so it
				// always checks its active method itself; recent inbound activity from
				// the agent does not prove the master→agent direction still works.
				// The agent (remote node) does not need its own probe while the
				// master keeps reaching it: the master's checks run every 3-5 min.
				if localRole != "master" && time.Now().Unix()-curPeer.LastInboundAt < 420 {
					continue
				}

				// The active method carried requests but brought no replies back
				// while another method answered (carryConnection): it is failing
				// for real traffic even if a small probe still passes. (When every
				// method is penalized there is nothing better to switch to.)
				if localRole == "master" && carrierPenalized(peerID, curPeer.ActiveMethodID) &&
					carrierHasUnpenalized(*curPeer, curPeer.ActiveMethodID) {
					stateMu.Lock()
					for i := range appCfg.Servers {
						if appCfg.Servers[i].ID == peerID {
							log.Printf("peer %s: active method %02d carries no data (stalled connections); looking for another enabled method",
								shortPeerID(peerID), curPeer.ActiveMethodID)
							appCfg.Servers[i].Status = "TESTING"
							appCfg.Servers[i].ActiveMethodID = 0
							appCfg.Servers[i].ActiveMethod = ""
							break
						}
					}
					stateMu.Unlock()
					break
				}

				// Real data over the active method (a reply reached a client;
				// opening a stream is not enough) or a carrier-monitor probe
				// proved it alive recently: no extra probe (fewer handshakes).
				if localRole == "master" && recentlyHealthy(peerID, curPeer.ActiveMethodID, recentOKSkipsLivenessFor) {
					continue
				}

				var activeTun *TunnelConfig
				for i := range curPeer.Tunnels {
					if curPeer.Tunnels[i].ID == curPeer.ActiveMethodID {
						t := curPeer.Tunnels[i]
						activeTun = &t
						break
					}
				}
				if activeTun == nil || !activeTun.Enabled || !activeTun.Implemented {
					stateMu.Lock()
					for i := range appCfg.Servers {
						if appCfg.Servers[i].ID == peerID {
							if clearActiveIfDisabled(&appCfg.Servers[i]) {
								_ = saveConfig(configPath(), appCfg)
							}
							break
						}
					}
					stateMu.Unlock()
					break
				}
				chk := probeSingleMethod(*curPeer, *activeTun)
				if chk.Success {
					stateMu.Lock()
					for i := range appCfg.Servers {
						if appCfg.Servers[i].ID == peerID {
							appCfg.Servers[i].ActiveLatencyMS = chk.LatencyMS
							break
						}
					}
					stateMu.Unlock()
					continue
				}

				stateMu.Lock()
				stillInboundAlive := false
				for i := range appCfg.Servers {
					if appCfg.Servers[i].ID == peerID {
						if localRole != "master" && time.Now().Unix()-appCfg.Servers[i].LastInboundAt < 240 {
							stillInboundAlive = true
						} else {
							log.Printf("peer %s: active method %02d failed its health check (%s); looking for another enabled method",
								shortPeerID(peerID), activeTun.ID, chk.ErrorReason)
							appCfg.Servers[i].Status = "TESTING"
							appCfg.Servers[i].ActiveMethodID = 0
							appCfg.Servers[i].ActiveMethod = ""
						}
						break
					}
				}
				stateMu.Unlock()
				if !stillInboundAlive {
					break
				}
			}
		}
	}()
}

func stopDiscoveryLoop(peerID string) {
	discoveryMu.Lock()
	if ch, ok := discoveryCancel[peerID]; ok {
		close(ch)
		delete(discoveryCancel, peerID)
	}
	discoveryMu.Unlock()
}
