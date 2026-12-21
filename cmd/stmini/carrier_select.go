package main

// Carrier selection (STmini v0.1.1)
//
// Every method carries the same forwarded ports. For each new connection the
// master picks a carrier from the health table:
//
//   auto          best healthy method; new connections are spread over the
//                 healthy methods whose latency is close to the best one
//   pin           always the chosen method
//   pin_fallback  the chosen method, then auto
//
// A connection whose carrier cannot be dialed is retried on the next
// candidate before the user's client ever sees an error.
//
// Health: the `warm` best methods of a node are checked every few minutes
// (only when no real traffic proved them alive), the others rarely. Probe
// intervals are randomized so the checks form no fixed pattern.

import (
	"encoding/json"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultWarmCount = 2

	warmOKMin, warmOKMax     = 180 * time.Second, 300 * time.Second // warm and healthy, idle
	warmBadMin, warmBadMax   = 45 * time.Second, 90 * time.Second   // warm but failing
	coldMin, coldMax         = 20 * time.Minute, 40 * time.Minute   // not warm
	nearBestFactor           = 1.3
	nearBestSlackMS          = 20
	maxCarrierAttempts       = 3
	carrierMonitorTick       = 5 * time.Second
	recentOKSkipsLivenessFor = 200 * time.Second
)

// fallbackOnly methods are used by Auto only when no other method is
// healthy (or when a port is pinned to them). SAHAND-RAW is meant for networks
// where normal connections struggle, and in its UDP fallback mode long
// transfers were not reliable in testing.
var dbgCarrier = os.Getenv("STMINI_DEBUG_CARRIER") == "1"

var fallbackOnly = map[int]bool{24: true}

// PortMode is how one forwarded port chooses its carrier.
type PortMode struct {
	Mode   string `json:"mode"`             // auto | pin | pin_fallback
	Method int    `json:"method,omitempty"` // for pin / pin_fallback
}

type methodHealth struct {
	Known     bool
	Healthy   bool
	LatencyMS int64
	LastOK    time.Time
	LastCheck time.Time
	Fails     int
	jitter    float64
	checking  bool
	conns     int64
}

var (
	healthMu    sync.Mutex
	healthTable = map[string]map[int]*methodHealth{}
	portCurrent = map[string]int{} // "peer|port" -> method of the latest connection

	monitorMu      sync.Mutex
	monitorRunning = map[string]bool{}
)

func healthLocked(peerID string, id int) *methodHealth {
	m := healthTable[peerID]
	if m == nil {
		m = map[int]*methodHealth{}
		healthTable[peerID] = m
	}
	h := m[id]
	if h == nil {
		h = &methodHealth{jitter: rand.Float64()}
		m[id] = h
	}
	return h
}

// recordProbeHealth stores the result of any probe (discovery, liveness,
// ping button, carrier monitor). Called from probeSingleMethod.
func recordProbeHealth(peerID string, id int, ok bool, latencyMS int64) {
	if peerID == "" || id <= 0 {
		return
	}
	healthMu.Lock()
	defer healthMu.Unlock()
	h := healthLocked(peerID, id)
	now := time.Now()
	h.Known = true
	h.LastCheck = now
	h.jitter = rand.Float64()
	if ok {
		h.Healthy = true
		h.Fails = 0
		h.LastOK = now
		if latencyMS > 0 {
			if h.LatencyMS <= 0 {
				h.LatencyMS = latencyMS
			} else {
				h.LatencyMS = (h.LatencyMS*2 + latencyMS) / 3
			}
		}
	} else {
		h.Fails++
		h.Healthy = false
	}
}

// recordCarrierUse marks a method alive (ok) or failed after a real
// connection attempt.
func recordCarrierUse(peerID string, id int, ok bool) {
	healthMu.Lock()
	defer healthMu.Unlock()
	h := healthLocked(peerID, id)
	h.Known = true
	if ok {
		h.Healthy = true
		h.Fails = 0
		h.LastOK = time.Now()
	} else {
		h.Healthy = false
		h.Fails++
		h.LastCheck = time.Now()
		h.jitter = rand.Float64()
	}
}

func recentlyHealthy(peerID string, id int, within time.Duration) bool {
	healthMu.Lock()
	defer healthMu.Unlock()
	h := healthTable[peerID][id]
	return h != nil && h.Healthy && time.Since(h.LastOK) < within
}

func forgetPeerHealth(peerID string) {
	healthMu.Lock()
	delete(healthTable, peerID)
	for k := range portCurrent {
		if len(k) > len(peerID) && k[:len(peerID)+1] == peerID+"|" {
			delete(portCurrent, k)
		}
	}
	healthMu.Unlock()
}

func warmCountOf(p ServerPeer) int {
	if p.WarmCount < 1 || p.WarmCount > len(methodCatalogue) {
		return defaultWarmCount
	}
	return p.WarmCount
}

func usableTunnels(p ServerPeer) []TunnelConfig {
	var out []TunnelConfig
	for _, t := range p.Tunnels {
		if t.Enabled && t.Implemented {
			out = append(out, t)
		}
	}
	return out
}

type rankedMethod struct {
	tc  TunnelConfig
	h   methodHealth
	has bool
}

// rankMethods orders methods: healthy (by latency), unknown (by security),
// failing (fewest fails first). Caller holds healthMu.
func rankMethodsLocked(peerID string, tunnels []TunnelConfig) []rankedMethod {
	out := make([]rankedMethod, 0, len(tunnels))
	for _, t := range tunnels {
		r := rankedMethod{tc: t}
		if h := healthTable[peerID][t.ID]; h != nil {
			r.h, r.has = *h, true
		}
		out = append(out, r)
	}
	class := func(r rankedMethod) int {
		switch {
		case r.has && r.h.Known && r.h.Healthy && !fallbackOnly[r.tc.ID]:
			return 0
		case r.has && r.h.Known && r.h.Healthy:
			return 1 // healthy, but only used when the others are not
		case !r.has || !r.h.Known:
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		ca, cb := class(a), class(b)
		if ca != cb {
			return ca < cb
		}
		switch ca {
		case 0, 1:
			if a.h.LatencyMS != b.h.LatencyMS {
				return a.h.LatencyMS < b.h.LatencyMS
			}
		case 3:
			if a.h.Fails != b.h.Fails {
				return a.h.Fails < b.h.Fails
			}
		}
		return a.tc.Security > b.tc.Security
	})
	return out
}

// warmSetOf returns the methods kept warm: the N best plus any pinned method.
func warmSetOf(p ServerPeer) map[int]bool {
	healthMu.Lock()
	ranked := rankMethodsLocked(p.ID, usableTunnels(p))
	healthMu.Unlock()
	warm := map[int]bool{}
	n := warmCountOf(p)
	for i, r := range ranked {
		if i < n {
			warm[r.tc.ID] = true
		}
	}
	for _, pm := range p.PortModes {
		if pm.Mode != "auto" && pm.Method > 0 {
			warm[pm.Method] = true
		}
	}
	return warm
}

func tunnelCarriesPort(t TunnelConfig, port string) bool {
	for _, fp := range parsePortList(t.ForwardPorts) {
		if fp == port {
			return true
		}
	}
	return false
}

// carrierOrder lists the methods to try, in order, for a new connection on port.
func carrierOrder(p ServerPeer, port string) []TunnelConfig {
	var tunnels []TunnelConfig
	byID := map[int]TunnelConfig{}
	for _, t := range usableTunnels(p) {
		if tunnelCarriesPort(t, port) {
			tunnels = append(tunnels, t)
			byID[t.ID] = t
		}
	}
	if len(tunnels) == 0 {
		return nil
	}
	mode := p.PortModes[port]
	if mode.Mode == "pin" {
		if t, ok := byID[mode.Method]; ok {
			return []TunnelConfig{t}
		}
		// pinned method disabled: fall through to auto rather than drop traffic
	}

	healthMu.Lock()
	ranked := rankMethodsLocked(p.ID, tunnels)
	healthMu.Unlock()

	// Spread new connections over the healthy methods near the best latency.
	var near []TunnelConfig
	var rest []TunnelConfig
	if len(ranked) > 0 && ranked[0].has && ranked[0].h.Healthy {
		best := ranked[0].h.LatencyMS
		limit := int64(float64(best)*nearBestFactor) + nearBestSlackMS
		bestFallbackOnly := fallbackOnly[ranked[0].tc.ID]
		for _, r := range ranked {
			if r.has && r.h.Healthy && r.h.LatencyMS <= limit && fallbackOnly[r.tc.ID] == bestFallbackOnly {
				near = append(near, r.tc)
			} else {
				rest = append(rest, r.tc)
			}
		}
		rand.Shuffle(len(near), func(i, j int) { near[i], near[j] = near[j], near[i] })
	} else {
		for _, r := range ranked {
			rest = append(rest, r.tc)
		}
	}
	order := append(near, rest...)

	if mode.Mode == "pin_fallback" || mode.Mode == "pin" {
		if t, ok := byID[mode.Method]; ok {
			out := []TunnelConfig{t}
			for _, o := range order {
				if o.ID != t.ID {
					out = append(out, o)
				}
			}
			return out
		}
	}
	return order
}

// attemptConn lets a forwarder fail to dial without closing the user's
// connection: until the forwarder reads or writes the client, Close is held
// back so the next carrier can be tried.
type attemptConn struct {
	net.Conn
	used  atomic.Bool
	onUse func()
}

func (a *attemptConn) markUsed() {
	if !a.used.Swap(true) && a.onUse != nil {
		a.onUse()
	}
}

func (a *attemptConn) Read(p []byte) (int, error) {
	a.markUsed()
	return a.Conn.Read(p)
}

func (a *attemptConn) Write(p []byte) (int, error) {
	a.markUsed()
	return a.Conn.Write(p)
}

func (a *attemptConn) Close() error {
	if a.used.Load() {
		return a.Conn.Close()
	}
	return nil
}

func (a *attemptConn) CloseWrite() error {
	a.markUsed()
	if cw, ok := a.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func forwardOverMethod(client net.Conn, peer ServerPeer, tc TunnelConfig, port string) {
	switch tc.ID {
	case 8:
		forwardQUICTraffic(client, peer, tc, port)
	case 10:
		forwardNoiseStealthTraffic(client, peer, tc, port)
	case 24:
		forwardSahandRawTraffic(client, peer, tc, port)
	case 28:
		forwardRealityTraffic(client, peer, tc, port)
	default:
		forwardWSSTraffic(client, peer, tc, port)
	}
}

// carryConnection forwards one accepted entry connection, trying up to
// maxCarrierAttempts carriers. Master only.
func carryConnection(client net.Conn, peer ServerPeer, binder TunnelConfig, port string) {
	stateMu.RLock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peer.ID {
			peer = appCfg.Servers[i]
			break
		}
	}
	stateMu.RUnlock()

	order := carrierOrder(peer, port)
	if dbgCarrier {
		ids := []int{}
		for _, o := range order {
			ids = append(ids, o.ID)
		}
		log.Printf("DBG carry port %s order %v", port, ids)
	}
	if len(order) == 0 {
		// Not a managed node port (or no enabled method lists it): the
		// method that bound the port carries it, as before.
		order = []TunnelConfig{binder}
	}
	tries := 0
	for _, tc := range order {
		if tries >= maxCarrierAttempts {
			break
		}
		tries++
		methodID := tc.ID
		ac := &attemptConn{Conn: client, onUse: func() {
			healthMu.Lock()
			portCurrent[peer.ID+"|"+port] = methodID
			healthMu.Unlock()
		}}
		healthMu.Lock()
		h := healthLocked(peer.ID, tc.ID)
		h.conns++
		healthMu.Unlock()

		forwardOverMethod(ac, peer, tc, port)

		healthMu.Lock()
		h.conns--
		healthMu.Unlock()
		if ac.used.Load() {
			recordCarrierUse(peer.ID, tc.ID, true)
			return
		}
		if dbgCarrier {
			log.Printf("DBG carrier %d failed for port %s", tc.ID, port)
		}
		recordCarrierUse(peer.ID, tc.ID, false)
	}
	_ = client.Close()
}

// ---------------------------------------------------------------------------
// Monitor
// ---------------------------------------------------------------------------

func between(lo, hi time.Duration, j float64) time.Duration {
	return lo + time.Duration(float64(hi-lo)*j)
}

func ensureCarrierMonitor(peerID string) {
	stateMu.RLock()
	role := appCfg.Role
	stateMu.RUnlock()
	if role != "master" {
		return
	}
	monitorMu.Lock()
	if monitorRunning[peerID] {
		monitorMu.Unlock()
		return
	}
	monitorRunning[peerID] = true
	monitorMu.Unlock()
	go carrierMonitor(peerID)
}

func carrierMonitor(peerID string) {
	defer func() {
		monitorMu.Lock()
		delete(monitorRunning, peerID)
		monitorMu.Unlock()
	}()
	// Let the first discovery round fill the table before probing on our own.
	time.Sleep(time.Duration(5+rand.IntN(6)) * time.Second)
	t := time.NewTicker(carrierMonitorTick)
	defer t.Stop()
	for range t.C {
		var peer ServerPeer
		found := false
		stateMu.RLock()
		for i := range appCfg.Servers {
			if appCfg.Servers[i].ID == peerID {
				peer, found = appCfg.Servers[i], true
				break
			}
		}
		stateMu.RUnlock()
		if !found {
			forgetPeerHealth(peerID)
			return
		}
		if !peer.Running || peer.IP == "" {
			continue
		}
		if udpCarrierStale(peer) {
			go syncServerListeners(peer)
		}
		warm := warmSetOf(peer)
		now := time.Now()
		var due []TunnelConfig
		healthMu.Lock()
		for _, tc := range usableTunnels(peer) {
			h := healthLocked(peerID, tc.ID)
			if h.checking {
				continue
			}
			var wait time.Duration
			ref := h.LastCheck
			switch {
			case !h.Known:
				wait = 0
			case warm[tc.ID] && h.Healthy:
				if h.LastOK.After(ref) {
					ref = h.LastOK
				}
				wait = between(warmOKMin, warmOKMax, h.jitter)
			case warm[tc.ID]:
				wait = between(warmBadMin, warmBadMax, h.jitter)
			case !h.Healthy && h.Fails <= 2:
				// a cold method that just failed: look again soon, then back off
				wait = between(time.Duration(h.Fails)*time.Minute, time.Duration(h.Fails)*2*time.Minute, h.jitter)
			default:
				wait = between(coldMin, coldMax, h.jitter)
			}
			if now.Sub(ref) >= wait {
				h.checking = true
				due = append(due, tc)
			}
		}
		healthMu.Unlock()
		// One probe per tick keeps the pattern quiet; the rest wait a tick.
		if len(due) > 1 {
			healthMu.Lock()
			for _, tc := range due[1:] {
				healthLocked(peerID, tc.ID).checking = false
			}
			healthMu.Unlock()
			due = due[:1]
		}
		for _, tc := range due {
			_ = probeSingleMethod(peer, tc) // records into the health table
			healthMu.Lock()
			healthLocked(peerID, tc.ID).checking = false
			healthMu.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

type MethodHealthView struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Warm      bool   `json:"warm"`
	Known     bool   `json:"known"`
	Healthy   bool   `json:"healthy"`
	LatencyMS int64  `json:"latency_ms"`
	LastOKSec int64  `json:"last_ok_sec"` // seconds ago, -1 = never
	Conns     int64  `json:"conns"`
	// Carrier port on the remote node and, when that node reported it taken
	// by another program, the same port in RemoteBusyPort.
	Port           int `json:"port"`
	RemoteBusyPort int `json:"remote_busy_port,omitempty"`
}

type PortModeView struct {
	Mode    string `json:"mode"`
	Method  int    `json:"method,omitempty"`
	Current int    `json:"current,omitempty"`
}

func methodHealthViews(p ServerPeer) []MethodHealthView {
	warm := warmSetOf(p)
	busy := remoteBusyFor(p.ID)
	healthMu.Lock()
	defer healthMu.Unlock()
	var out []MethodHealthView
	for _, t := range p.Tunnels {
		v := MethodHealthView{ID: t.ID, Name: t.Name, Enabled: t.Enabled && t.Implemented, Warm: warm[t.ID], LastOKSec: -1, Port: t.ListenPort}
		if bp, ok := busy[t.ID]; ok && bp == t.ListenPort {
			v.RemoteBusyPort = bp
		}
		if h := healthTable[p.ID][t.ID]; h != nil {
			v.Known, v.Healthy, v.LatencyMS, v.Conns = h.Known, h.Healthy, h.LatencyMS, h.conns
			if !h.LastOK.IsZero() {
				v.LastOKSec = int64(time.Since(h.LastOK).Seconds())
			}
		}
		out = append(out, v)
	}
	return out
}

func portModeViews(p ServerPeer, ports []int) map[string]PortModeView {
	healthMu.Lock()
	defer healthMu.Unlock()
	out := map[string]PortModeView{}
	for _, port := range ports {
		k := strconv.Itoa(port)
		pm := p.PortModes[k]
		if pm.Mode == "" {
			pm.Mode = "auto"
		}
		out[k] = PortModeView{Mode: pm.Mode, Method: pm.Method, Current: portCurrent[p.ID+"|"+k]}
	}
	return out
}

func handlePortMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID string `json:"server_id"`
		Port     int    `json:"port"`
		Mode     string `json:"mode"`
		Method   int    `json:"method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	switch req.Mode {
	case "auto":
		req.Method = 0
	case "pin", "pin_fallback":
		if _, ok := methodByID(req.Method); !ok {
			http.Error(w, "unknown method", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "mode must be auto, pin or pin_fallback", http.StatusBadRequest)
		return
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	for i := range appCfg.Servers {
		srv := &appCfg.Servers[i]
		if srv.ID != req.ServerID {
			continue
		}
		owns := false
		for _, p := range nodePorts(*srv) {
			if p == req.Port {
				owns = true
			}
		}
		if !owns {
			http.Error(w, "port is not forwarded for this node", http.StatusBadRequest)
			return
		}
		k := strconv.Itoa(req.Port)
		if srv.PortModes == nil {
			srv.PortModes = map[string]PortMode{}
		}
		if req.Mode == "auto" {
			delete(srv.PortModes, k)
		} else {
			srv.PortModes[k] = PortMode{Mode: req.Mode, Method: req.Method}
		}
		_ = saveConfig(configPath(), appCfg)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	http.Error(w, "node not found", http.StatusNotFound)
}

func handleWarmCount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID  string `json:"server_id"`
		WarmCount int    `json:"warm_count"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.WarmCount < 1 || req.WarmCount > len(methodCatalogue) {
		http.Error(w, "warm_count must be 1-5", http.StatusBadRequest)
		return
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == req.ServerID {
			appCfg.Servers[i].WarmCount = req.WarmCount
			_ = saveConfig(configPath(), appCfg)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
	}
	http.Error(w, "node not found", http.StatusNotFound)
}

// udpMethodFor returns the method that carries UDP for port. Only the QUIC
// carrier (08) is used: it is real UDP end to end (obfuscated so DPI does not
// see QUIC) and keeps a proper per-client session, which QUIC-based inbounds
// such as Hysteria2 need. There is deliberately no TCP fallback: when UDP is
// blocked between the servers, forwarded UDP fails visibly instead of
// silently riding TCP. Port pins do not change this.
func udpMethodFor(p ServerPeer, port string) (TunnelConfig, bool) {
	for _, t := range usableTunnels(p) {
		if t.ID == 8 && tunnelCarriesPort(t, port) {
			return t, true
		}
	}
	return TunnelConfig{}, false
}

var (
	boundUDPMu     sync.Mutex
	boundUDPMethod = map[string]int{} // "peer|port" -> method carrying its UDP
)

func setBoundUDPMethod(peerID, port string, id int) {
	boundUDPMu.Lock()
	boundUDPMethod[peerID+"|"+port] = id
	boundUDPMu.Unlock()
}

// udpCarrierStale reports whether some port's UDP should move to another
// method (for example QUIC went down, or came back).
func udpCarrierStale(p ServerPeer) bool {
	boundUDPMu.Lock()
	defer boundUDPMu.Unlock()
	for _, port := range nodePorts(p) {
		k := strconv.Itoa(port)
		want, ok := udpMethodFor(p, k)
		if !ok {
			continue
		}
		if cur, bound := boundUDPMethod[p.ID+"|"+k]; bound && cur != want.ID {
			return true
		}
	}
	return false
}

func startUDPEntry(peer ServerPeer, tc TunnelConfig, port string) net.PacketConn {
	switch tc.ID {
	case 8:
		return startQUICUDPEntryForwarder(peer, tc, port)
	case 24:
		return startSahandRawUDPEntryForwarder(peer, tc, port)
	case 10:
		return startNoiseStealthUDPEntryForwarder(peer, tc, port)
	}
	return nil
}
