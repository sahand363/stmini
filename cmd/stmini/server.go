package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	sessionsMu sync.Mutex
	sessions   = make(map[string]Session)

	loginMu       sync.Mutex
	loginAttempts = make(map[string][]time.Time)

	analyticsMu   sync.Mutex
	analyticsData AnalyticsStore
)

func readPhysicalNetCounters() (uint64, uint64) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return atomic.LoadUint64(&appRxBytes), atomic.LoadUint64(&appTxBytes)
	}
	var totalRx, totalTx uint64
	lines := strings.Split(string(data), "\n")
	for _, line := range lines[2:] {
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "lo" ||
			strings.HasPrefix(iface, "tun") ||
			strings.HasPrefix(iface, "tap") ||
			strings.HasPrefix(iface, "wg") ||
			strings.HasPrefix(iface, "sahand-gre") ||
			strings.HasPrefix(iface, "gre") ||
			strings.HasPrefix(iface, "docker") ||
			strings.HasPrefix(iface, "veth") ||
			strings.HasPrefix(iface, "br-") {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 == nil && err2 == nil {
			totalRx += rx
			totalTx += tx
		}
	}
	return totalRx, totalTx
}

func loadAnalytics() {
	analyticsMu.Lock()
	defer analyticsMu.Unlock()

	raw, err := os.ReadFile(analyticsPath())
	if err == nil {
		_ = json.Unmarshal(raw, &analyticsData)
	}
	curRx, curTx := readPhysicalNetCounters()
	analyticsData.LastRawRx = curRx
	analyticsData.LastRawTx = curTx
	ensure30DaysLocked()
}

func ensure30DaysLocked() {
	now := masterNow()
	byDate := make(map[string]DailyUsage, len(analyticsData.Days))
	for _, d := range analyticsData.Days {
		byDate[d.Date] = d
	}
	days := make([]DailyUsage, 0, 30)
	for i := 29; i >= 0; i-- {
		dateStr := now.AddDate(0, 0, -i).Format("2006-01-02")
		if existing, ok := byDate[dateStr]; ok {
			days = append(days, existing)
		} else {
			days = append(days, DailyUsage{Date: dateStr, RxBytes: 0, TxBytes: 0})
		}
	}
	analyticsData.Days = days
}

func sampleAnalyticsTick() {
	analyticsMu.Lock()
	defer analyticsMu.Unlock()

	ensure30DaysLocked()
	curRx, curTx := readPhysicalNetCounters()
	var deltaRx, deltaTx uint64
	if curRx >= analyticsData.LastRawRx && analyticsData.LastRawRx > 0 {
		deltaRx = curRx - analyticsData.LastRawRx
	}
	if curTx >= analyticsData.LastRawTx && analyticsData.LastRawTx > 0 {
		deltaTx = curTx - analyticsData.LastRawTx
	}
	analyticsData.LastRawRx = curRx
	analyticsData.LastRawTx = curTx

	today := masterNow().Format("2006-01-02")
	for i := range analyticsData.Days {
		if analyticsData.Days[i].Date == today {
			analyticsData.Days[i].RxBytes += deltaRx
			analyticsData.Days[i].TxBytes += deltaTx
			break
		}
	}

	if raw, err := json.MarshalIndent(analyticsData, "", "  "); err == nil {
		_ = os.WriteFile(analyticsPath(), raw, 0600)
	}
}

// STmini carrier ports: each node (peer) gets a block of 10 starting at
// carrierBasePort; method i of the catalogue (index 0..4) listens on
// carrierBasePort + slot*10 + index + 1, e.g. 24101..24105 for the first
// node, 24111..24115 for the second. This stays below the Linux ephemeral
// range (32768-60999) and away from Sahand Tunnel's 28xxx/32xxx ports.
const (
	carrierBasePort = 24100
	carrierSlotSize = 10
	maxPeerSlots    = 90
)

func carrierPortFor(slot, catalogueIndex int) int {
	return carrierBasePort + slot*carrierSlotSize + catalogueIndex + 1
}

func allocateNonCollidingTunnelsForNewPeer(existing []ServerPeer, peerID, remoteIP string) []TunnelConfig {
	usedListenPorts := make(map[int]bool)
	for _, srv := range existing {
		for _, t := range srv.Tunnels {
			if t.ListenPort > 0 {
				usedListenPorts[t.ListenPort] = true
			}
		}
	}
	slot := 0
	for ; slot < maxPeerSlots; slot++ {
		conflict := false
		for idx := range methodCatalogue {
			p := carrierPortFor(slot, idx)
			if usedListenPorts[p] || !localPortFree(p) {
				conflict = true
				break
			}
		}
		if !conflict {
			break
		}
	}
	tunnels := defaultTunnelsForServer()
	for i := range tunnels {
		tunnels[i].ListenPort = carrierPortFor(slot, i)
		tunnels[i].ForwardPorts = ""
		// Every method carries the same node ports so the automatic
		// rotation moves traffic between them.
		tunnels[i].Enabled = true
	}
	return tunnels
}

func runServer() error {
	cfg, exists, err := loadExistingConfig(configPath())
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("configuration file does not exist; run the installer first")
	}
	if cfg.Role != "master" && cfg.Role != "agent" {
		return errors.New("invalid role in configuration")
	}
	if cfg.NodeID == "" {
		return errors.New("node ID is missing from configuration")
	}
	if cfg.PanelPort < 1024 || cfg.PanelPort > 65535 {
		return errors.New("invalid panel port in configuration")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = fmt.Sprintf(":%d", cfg.PanelPort)
	}
	if cfg.AdminUsername == "" || cfg.AdminSalt == "" || cfg.AdminHash == "" {
		return errors.New("administrator credentials are missing")
	}

	if changed, err := ensureCryptoMaterial(&cfg); err != nil {
		return err
	} else if changed {
		_ = saveConfig(configPath(), cfg)
	}

	stateMu.Lock()
	appCfg = cfg
	stateMu.Unlock()

	loadAnalytics()
	startSTminiBackground()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			sampleAnalyticsTick()
		}
	}()

	for _, srv := range cfg.Servers {
		syncServerListeners(srv)
		if srv.Running {
			startDiscoveryLoop(srv.ID)
		}
	}

	distFS, err := fs.Sub(webAssets, "web/dist")
	if err != nil {
		return fmt.Errorf("frontend assets are missing: %w", err)
	}
	assetFS, err := fs.Sub(distFS, "assets")
	if err != nil {
		return fmt.Errorf("frontend assets directory is missing: %w", err)
	}
	assetServer := http.FileServer(http.FS(assetFS))

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", handleHealth)
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/logout", requireAuth(handleLogout))
	mux.HandleFunc("/api/v1/node", requireAuth(handleNode))
	mux.HandleFunc("/api/v1/state", requireAuth(handleState))
	mux.HandleFunc("/api/v1/servers", requireAuth(handleServers))
	mux.HandleFunc("/api/v1/servers/action", requireAuth(handleServerAction))
	mux.HandleFunc("/api/v1/tunnels", requireAuth(handleTunnelsUpdate))
	mux.HandleFunc("/api/v1/tunnels/ports", requireAuth(handleBatchPortsUpdate))
	mux.HandleFunc("/api/v1/tunnels/ping", requireAuth(handleTunnelPing))
	mux.HandleFunc("/api/v1/analytics", requireAuth(handleAnalytics))
	registerSTminiRoutes(mux)

	mux.HandleFunc("/assets/", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.StripPrefix("/assets/", assetServer).ServeHTTP(w, r)
	}))
	mux.HandleFunc("/", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		handleDashboard(w, r, distFS)
	}))

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("%s %s starting on %s", AppName, AppVersion, cfg.ListenAddr)
	if cfg.PanelURL != "" {
		log.Printf("Public panel: %s", cfg.PanelURL)
	} else {
		log.Printf("Panel is available on port %d (HTTP mode)", cfg.PanelPort)
	}
	return server.ListenAndServe()
}

func handleNode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	stateMu.RLock()
	fp, _ := ComputeSigningKeyFingerprint(appCfg.MasterSigningPublicKey)
	info := NodeInfo{
		AppVersion:                  AppVersion,
		Role:                        appCfg.Role,
		NodeID:                      appCfg.NodeID,
		Status:                      "online",
		PanelURL:                    appCfg.PanelURL,
		MasterSigningPublicKey:      appCfg.MasterSigningPublicKey,
		MasterNoiseStaticPublicKey:  appCfg.MasterNoiseStaticPublicKey,
		MasterSigningKeyFingerprint: fp,
		AgentSigningPublicKey:       appCfg.AgentSigningPublicKey,
		AgentNoiseStaticPublicKey:   appCfg.AgentNoiseStaticPublicKey,
	}
	stateMu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(info)
}

// boundedHealth runs a runtime-health query (it shells out to systemctl, which
// blocks while systemd reloads, e.g. right after Method 25's GRE unit is
// written) for at most 1.5 s. On timeout it returns the last result for key
// (or zero) and lets the query finish in the background to refresh the cache,
// so GET /api/v1/state never stalls the panel.
var (
	healthCacheMu sync.Mutex
	healthCache   = map[string]any{}
	healthRunning = map[string]chan any{}
)

func boundedHealth(key string, query func() any, zero any) any {
	healthCacheMu.Lock()
	ch, running := healthRunning[key]
	if !running {
		ch = make(chan any, 1)
		healthRunning[key] = ch
		go func() {
			v := query()
			healthCacheMu.Lock()
			healthCache[key] = v
			delete(healthRunning, key)
			healthCacheMu.Unlock()
			ch <- v
		}()
	}
	healthCacheMu.Unlock()
	select {
	case v := <-ch:
		ch <- v // let other waiters on the same run see it too
		return v
	case <-time.After(1500 * time.Millisecond):
		healthCacheMu.Lock()
		defer healthCacheMu.Unlock()
		if v, ok := healthCache[key]; ok {
			return v
		}
		return zero
	}
}

func handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mTime := formatMasterClock(masterNow())

	stateMu.RLock()
	serversCopy := make([]ServerPeer, len(appCfg.Servers))
	for i, srv := range appCfg.Servers {
		srvCopy := srv
		tunnelsCopy := make([]TunnelConfig, len(srv.Tunnels))
		copy(tunnelsCopy, srv.Tunnels)
		srvCopy.Tunnels = tunnelsCopy
		serversCopy[i] = srvCopy
	}
	role := appCfg.Role
	nodeID := appCfg.NodeID
	mSignPub := appCfg.MasterSigningPublicKey
	mNoisePub := appCfg.MasterNoiseStaticPublicKey
	aSignPub := appCfg.AgentSigningPublicKey
	aNoisePub := appCfg.AgentNoiseStaticPublicKey
	trustedMasterSignPub := appCfg.TrustedMasterSigningPublicKey
	stateMu.RUnlock()

	mFP, _ := ComputeSigningKeyFingerprint(mSignPub)
	if mFP == "" && trustedMasterSignPub != "" {
		mFP, _ = ComputeSigningKeyFingerprint(trustedMasterSignPub)
	}

	payload := struct {
		AppVersion                  string                `json:"app_version"`
		Role                        string                `json:"role"`
		NodeID                      string                `json:"node_id"`
		ServerTime                  string                `json:"server_time"`
		MasterSigningPublicKey      string                `json:"master_signing_public_key,omitempty"`
		MasterNoiseStaticPublicKey  string                `json:"master_noise_static_public_key,omitempty"`
		MasterSigningKeyFingerprint string                `json:"master_signing_key_fingerprint,omitempty"`
		AgentSigningPublicKey       string                `json:"agent_signing_public_key,omitempty"`
		AgentNoiseStaticPublicKey   string                `json:"agent_noise_static_public_key,omitempty"`
		Servers                     []ServerPeer          `json:"servers"`
		Catalogue                   []MethodCatalogueItem `json:"catalogue"`
	}{
		AppVersion:                  AppVersion,
		Role:                        role,
		NodeID:                      nodeID,
		ServerTime:                  mTime,
		MasterSigningPublicKey:      mSignPub,
		MasterNoiseStaticPublicKey:  mNoisePub,
		MasterSigningKeyFingerprint: mFP,
		AgentSigningPublicKey:       aSignPub,
		AgentNoiseStaticPublicKey:   aNoisePub,
		Servers:                     serversCopy,
		Catalogue:                   methodCatalogue,
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func handleServers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name                 string `json:"name"`
		IP                   string `json:"ip"`
		Token                string `json:"token"`
		MasterKeyFingerprint string `json:"master_key_fingerprint"`
		Ports                string `json:"ports"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	stateMu.Lock()
	role := appCfg.Role
	if role == "master" {
		name := strings.TrimSpace(req.Name)
		ip := strings.TrimSpace(req.IP)
		if name == "" || ip == "" {
			stateMu.Unlock()
			http.Error(w, "server name and agent IP are required", http.StatusBadRequest)
			return
		}
		peerID, _ := randomHex(8)
		peerSecret, err := randomHex(32)
		if err != nil {
			stateMu.Unlock()
			http.Error(w, "could not generate peer secret", http.StatusInternalServerError)
			return
		}
		var nodePortList []int
		if strings.TrimSpace(req.Ports) != "" {
			ps, perr := parseNodePorts(req.Ports)
			if perr == nil {
				perr = validateNodePortsLocked(peerID, ps)
			}
			if perr != nil {
				stateMu.Unlock()
				http.Error(w, perr.Error(), http.StatusConflict)
				return
			}
			nodePortList = ps
		}
		tunnels := allocateNonCollidingTunnelsForNewPeer(appCfg.Servers, peerID, ip)
		for i := range tunnels {
			tunnels[i].ForwardPorts = portsCSV(nodePortList)
		}

		peer := ServerPeer{
			ID:                         peerID,
			Name:                       name,
			IP:                         ip,
			PeerSecret:                 peerSecret,
			MasterSigningPublicKey:     appCfg.MasterSigningPublicKey,
			MasterNoiseStaticPublicKey: appCfg.MasterNoiseStaticPublicKey,
			ConfigVersion:              1,
			SyncState:                  "synced",
			Status:                     "WAITING",
			Running:                    true,
			RecentLifelines:            []LifelineEvent{},
			Tunnels:                    tunnels,
		}
		tok, err := generatePeerToken(appCfg, peer)
		if err != nil {
			stateMu.Unlock()
			http.Error(w, "could not generate token", http.StatusInternalServerError)
			return
		}
		peer.Token = tok
		appCfg.Servers = append(appCfg.Servers, peer)
		_ = saveConfig(configPath(), appCfg)
		stateMu.Unlock()

		syncServerListeners(peer)
		// Start looking for the remote node right away; discovery backs
		// off on its own until the join command has been run there.
		startDiscoveryLoop(peer.ID)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(peer)
		return
	}

	ip := strings.TrimSpace(req.IP)
	rawToken := strings.TrimSpace(req.Token)
	if ip == "" || rawToken == "" {
		stateMu.Unlock()
		http.Error(w, "master IP and connection token are required", http.StatusBadRequest)
		return
	}

	var prevPeerID string
	if len(appCfg.Servers) > 0 {
		prevPeerID = appCfg.Servers[0].ID
	}

	fpToVerify := strings.TrimSpace(req.MasterKeyFingerprint)
	if fpToVerify == "" {
		if appCfg.TrustedMasterSigningPublicKey != "" {
			fpToVerify, _ = ComputeSigningKeyFingerprint(appCfg.TrustedMasterSigningPublicKey)
		} else if tp, pErr := parseAndValidateToken(rawToken); pErr == nil {
			fpToVerify, _ = ComputeSigningKeyFingerprint(tp.MasterSigningPublicKey)
		}
	}

	peer, err := VerifyAndEstablishInitialTrust(&appCfg, ip, rawToken, fpToVerify)
	if err != nil {
		stateMu.Unlock()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	stateMu.Unlock()

	if prevPeerID != "" && prevPeerID != peer.ID {
		stopDiscoveryLoop(prevPeerID)
		listenerSyncMu.Lock()
		stopAllServerListeners(prevPeerID)
		listenerSyncMu.Unlock()
	}
	syncServerListeners(peer)
	startDiscoveryLoop(peer.ID)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(peer)
}

func handleServerAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID string `json:"server_id"`
		Action   string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if req.Action == "next_method" {
		stateMu.RLock()
		role := appCfg.Role
		stateMu.RUnlock()
		if role != "master" {
			http.Error(w, "only master can switch methods", http.StatusForbidden)
			return
		}
		switched, msg, err := switchNextMethod(req.ServerID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			OK       bool   `json:"ok"`
			Switched bool   `json:"switched"`
			Message  string `json:"message"`
		}{
			OK:       true,
			Switched: switched,
			Message:  msg,
		})
		return
	}

	stateMu.Lock()
	idx := -1
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == req.ServerID {
			idx = i
			break
		}
	}
	if idx < 0 {
		stateMu.Unlock()
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}

	switch req.Action {
	case "play":
		appCfg.Servers[idx].Running = true
		appCfg.Servers[idx].Status = "TESTING"
		appCfg.Servers[idx].ActiveMethodID = 0
		appCfg.Servers[idx].ActiveMethod = ""
		appCfg.Servers[idx].NextRetryAt = ""
		peer := appCfg.Servers[idx]
		_ = saveConfig(configPath(), appCfg)
		stateMu.Unlock()
		syncServerListeners(peer)
		startDiscoveryLoop(peer.ID)

	case "pause":
		appCfg.Servers[idx].Running = false
		appCfg.Servers[idx].Status = "PAUSED"
		appCfg.Servers[idx].NextRetryAt = ""
		peerID := appCfg.Servers[idx].ID
		_ = saveConfig(configPath(), appCfg)
		stateMu.Unlock()
		stopDiscoveryLoop(peerID)

	case "regen_token":
		if appCfg.Role != "master" {
			stateMu.Unlock()
			http.Error(w, "only master can generate tokens", http.StatusForbidden)
			return
		}
		newSecret, sErr := randomHex(32)
		if sErr != nil {
			stateMu.Unlock()
			http.Error(w, "failed to generate peer secret", http.StatusInternalServerError)
			return
		}
		appCfg.Servers[idx].PeerSecret = newSecret
		appCfg.Servers[idx].ConfigVersion++
		tok, err := generatePeerToken(appCfg, appCfg.Servers[idx])
		if err != nil {
			stateMu.Unlock()
			http.Error(w, "failed to generate token", http.StatusInternalServerError)
			return
		}
		appCfg.Servers[idx].Token = tok
		_ = saveConfig(configPath(), appCfg)
		stateMu.Unlock()

	case "delete":
		peerID := appCfg.Servers[idx].ID
		appCfg.Servers = append(appCfg.Servers[:idx], appCfg.Servers[idx+1:]...)
		_ = saveConfig(configPath(), appCfg)
		stateMu.Unlock()
		stopDiscoveryLoop(peerID)
		listenerSyncMu.Lock()
		stopAllServerListeners(peerID)
		listenerSyncMu.Unlock()
		resetTraffic(peerID)

	default:
		stateMu.Unlock()
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func handleTunnelPing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID string `json:"server_id"`
		MethodID int    `json:"method_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	stateMu.RLock()
	var peerSnapshot *ServerPeer
	var tcSnapshot *TunnelConfig
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == req.ServerID {
			cp := appCfg.Servers[i]
			peerSnapshot = &cp
			for j := range cp.Tunnels {
				if cp.Tunnels[j].ID == req.MethodID {
					tc := cp.Tunnels[j]
					tcSnapshot = &tc
					break
				}
			}
			break
		}
	}
	stateMu.RUnlock()

	if peerSnapshot == nil || tcSnapshot == nil {
		http.Error(w, "server or tunnel method not found", http.StatusNotFound)
		return
	}

	res := probeSingleMethod(*peerSnapshot, *tcSnapshot)

	stateMu.Lock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == req.ServerID {
			detachTunnels(&appCfg.Servers[i])
			for j := range appCfg.Servers[i].Tunnels {
				if appCfg.Servers[i].Tunnels[j].ID == req.MethodID {
					appCfg.Servers[i].Tunnels[j].LastDiscovery = res
					break
				}
			}
			if res.Success && appCfg.Servers[i].ActiveMethodID == req.MethodID {
				appCfg.Servers[i].ActiveLatencyMS = res.LatencyMS
			}
			_ = saveConfig(configPath(), appCfg)
			break
		}
	}
	stateMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		OK     bool         `json:"ok"`
		Result MethodResult `json:"result"`
	}{
		OK:     true,
		Result: res,
	})
}

func handleTunnelsUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID string       `json:"server_id"`
		Tunnel   TunnelConfig `json:"tunnel"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	stateMu.Lock()
	if appCfg.Role != "master" {
		stateMu.Unlock()
		http.Error(w, "tunnels are read-only on agent nodes", http.StatusForbidden)
		return
	}

	sIdx := -1
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == req.ServerID {
			sIdx = i
			break
		}
	}
	if sIdx < 0 {
		stateMu.Unlock()
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}

	srv := &appCfg.Servers[sIdx]
	for i := range srv.Tunnels {
		if srv.Tunnels[i].ID == req.Tunnel.ID {
			prevDiscovery := srv.Tunnels[i].LastDiscovery
			updated := req.Tunnel
			if updated.ListenPort < 1024 || updated.ListenPort > 65535 {
				updated.ListenPort = srv.Tunnels[i].ListenPort
			}
			if strings.TrimSpace(updated.SpeedLimitMBps) == "" {
				updated.SpeedLimitMBps = "0"
			}
			updated.Name = srv.Tunnels[i].Name
			updated.Security = srv.Tunnels[i].Security
			updated.TrafficType = srv.Tunnels[i].TrafficType
			updated.Implemented = srv.Tunnels[i].Implemented
			updated.LastDiscovery = prevDiscovery
			// Forwarded ports are shared by every method and edited only
			// through /api/v1/servers/ports.
			updated.ForwardPorts = srv.Tunnels[i].ForwardPorts
			detachTunnels(srv)
			srv.Tunnels[i] = updated
			if srv.ActiveMethodID == updated.ID {
				srv.ActivePort = updated.ListenPort
			}
			break
		}
	}

	srv.ConfigVersion++
	srv.SyncState = "pending_sync"
	if tok, err := generatePeerToken(appCfg, *srv); err == nil {
		srv.Token = tok
	}
	// An active method that is no longer enabled is cleared, and discovery is
	// restarted so an enabled method takes over (also when nothing is active).
	rediscover := clearActiveIfDisabled(srv) || (srv.Running && srv.ActiveMethodID == 0)
	newVer := srv.ConfigVersion
	newToken := srv.Token
	peerCopy := *srv
	_ = saveConfig(configPath(), appCfg)
	stateMu.Unlock()

	// Listener resync and parity sync run in the background so the save
	// returns at once (see scheduleListenerResync).
	scheduleListenerResync(peerCopy)
	if rediscover {
		startDiscoveryLoop(peerCopy.ID)
	}
	go func() {
		for _, tc := range peerCopy.Tunnels {
			if tc.Implemented {
				if pushParitySyncOverMethod(peerCopy, tc, peerCopy.ActiveLatencyMS) {
					return
				}
			}
		}
	}()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		OK            bool   `json:"ok"`
		ConfigVersion int    `json:"config_version"`
		Token         string `json:"token"`
	}{
		OK:            true,
		ConfigVersion: newVer,
		Token:         newToken,
	})
}

type batchPortItem struct {
	ID           int    `json:"id"`
	ListenPort   int    `json:"listen_port"`
	ForwardPorts string `json:"forward_ports,omitempty"`
}

func handleBatchPortsUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID string          `json:"server_id"`
		Items    []batchPortItem `json:"items"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	stateMu.Lock()
	if appCfg.Role != "master" {
		stateMu.Unlock()
		http.Error(w, "ports can only be edited on the master node", http.StatusForbidden)
		return
	}

	sIdx := -1
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == req.ServerID {
			sIdx = i
			break
		}
	}
	if sIdx < 0 {
		stateMu.Unlock()
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}

	byID := make(map[int]batchPortItem, len(req.Items))
	for _, item := range req.Items {
		byID[item.ID] = item
	}

	srv := &appCfg.Servers[sIdx]
	detachTunnels(srv)
	for i := range srv.Tunnels {
		tid := srv.Tunnels[i].ID
		if upd, ok := byID[tid]; ok {
			if upd.ListenPort >= 1024 && upd.ListenPort <= 65535 {
				srv.Tunnels[i].ListenPort = upd.ListenPort
				if srv.ActiveMethodID == tid {
					srv.ActivePort = upd.ListenPort
				}
			}
		}
	}

	srv.ConfigVersion++
	srv.SyncState = "pending_sync"
	if tok, err := generatePeerToken(appCfg, *srv); err == nil {
		srv.Token = tok
	}
	// An active method that is no longer enabled is cleared, and discovery is
	// restarted so an enabled method takes over (also when nothing is active).
	rediscover := clearActiveIfDisabled(srv) || (srv.Running && srv.ActiveMethodID == 0)
	newVer := srv.ConfigVersion
	newToken := srv.Token
	peerCopy := *srv
	_ = saveConfig(configPath(), appCfg)
	stateMu.Unlock()

	// Listener resync and parity sync run in the background so the save
	// returns at once (see scheduleListenerResync).
	scheduleListenerResync(peerCopy)
	if rediscover {
		startDiscoveryLoop(peerCopy.ID)
	}
	go func() {
		for _, tc := range peerCopy.Tunnels {
			if tc.Implemented {
				if pushParitySyncOverMethod(peerCopy, tc, peerCopy.ActiveLatencyMS) {
					return
				}
			}
		}
	}()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		OK            bool   `json:"ok"`
		ConfigVersion int    `json:"config_version"`
		Token         string `json:"token"`
	}{
		OK:            true,
		ConfigVersion: newVer,
		Token:         newToken,
	})
}

func handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sampleAnalyticsTick()
	analyticsMu.Lock()
	days := make([]DailyUsage, len(analyticsData.Days))
	copy(days, analyticsData.Days)
	analyticsMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Days []DailyUsage `json:"days"`
	}{Days: days})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	// Only trust X-Forwarded-Proto from a local reverse proxy (e.g. Caddy on
	// 127.0.0.1); a remote client must not be able to spoof it.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"status":"ok"}`)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	peerIP := net.ParseIP(host)
	if peerIP == nil {
		return "unknown"
	}
	if peerIP.IsLoopback() {
		forwarded := r.Header.Get("X-Forwarded-For")
		if forwarded != "" {
			candidate := strings.TrimSpace(strings.Split(forwarded, ",")[0])
			if ip := net.ParseIP(candidate); ip != nil {
				return ip.String()
			}
		}
	}
	return peerIP.String()
}

func allowLogin(ip string) bool {
	loginMu.Lock()
	defer loginMu.Unlock()

	now := time.Now()
	recent := make([]time.Time, 0)
	for _, t := range loginAttempts[ip] {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 5 {
		loginAttempts[ip] = recent
		return false
	}
	recent = append(recent, now)
	loginAttempts[ip] = recent

	for key, attempts := range loginAttempts {
		if key == ip {
			continue
		}
		active := false
		for _, attempt := range attempts {
			if now.Sub(attempt) < 10*time.Minute {
				active = true
				break
			}
		}
		if !active {
			delete(loginAttempts, key)
		}
	}
	return true
}

func createSession() (string, error) {
	token, err := randomHex(32)
	if err != nil {
		return "", err
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()

	now := time.Now()
	for key, session := range sessions {
		if now.After(session.ExpiresAt) {
			delete(sessions, key)
		}
	}
	sessions[token] = Session{ExpiresAt: now.Add(sessionTTL)}
	return token, nil
}

func validSession(r *http.Request) bool {
	cookie, err := r.Cookie("stmini_session")
	if err != nil {
		return false
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()

	session, ok := sessions[cookie.Value]
	if !ok {
		return false
	}
	if time.Now().After(session.ExpiresAt) {
		delete(sessions, cookie.Value)
		return false
	}
	return true
}

func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !validSession(r) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if validSession(r) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, renderLoginHTML(panelLang()))
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ip := clientIP(r)
	if !allowLogin(ip) {
		http.Error(w, "too many login attempts; try again later", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	cfg, _, err := loadExistingConfig(configPath())
	if err != nil {
		http.Error(w, "configuration error", http.StatusInternalServerError)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(cfg.AdminUsername)) == 1
	passOK := verifyPassword(password, cfg.AdminSalt, cfg.AdminHash)
	if !userOK || !passOK {
		time.Sleep(500 * time.Millisecond)
		http.Error(w, "invalid username or password", http.StatusUnauthorized)
		return
	}

	token, err := createSession()
	if err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	secure := isHTTPS(r)
	http.SetCookie(w, &http.Cookie{
		Name: "stmini_session", Value: token, Path: "/",
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
		Expires: time.Now().Add(sessionTTL), MaxAge: int(sessionTTL.Seconds()),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if cookie, err := r.Cookie("stmini_session"); err == nil {
		sessionsMu.Lock()
		delete(sessions, cookie.Value)
		sessionsMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name: "stmini_session", Value: "", Path: "/",
		HttpOnly: true, Secure: isHTTPS(r),
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func handleDashboard(w http.ResponseWriter, r *http.Request, dist fs.FS) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		http.Error(w, "dashboard frontend is unavailable", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(index)
}

const loginHTML = `<!DOCTYPE html>
<html lang="{{LANG}}" dir="{{DIR}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1MTIiIGhlaWdodD0iNTEyIiB2aWV3Qm94PSIwIDAgNTEyIDUxMiI+CiAgPGRlZnM+CiAgICA8bGluZWFyR3JhZGllbnQgaWQ9ImJnIiB4MT0iMCIgeTE9IjAiIHgyPSIwIiB5Mj0iMSI+CiAgICAgIDxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iIzRjMWQ5NSIvPgogICAgICA8c3RvcCBvZmZzZXQ9IjEiIHN0b3AtY29sb3I9IiMwZDBhMTQiLz4KICAgIDwvbGluZWFyR3JhZGllbnQ+CiAgICA8bGluZWFyR3JhZGllbnQgaWQ9Im10IiB4MT0iMCIgeTE9IjAiIHgyPSIwIiB5Mj0iMSI+CiAgICAgIDxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iIzhiNWNmNiIvPgogICAgICA8c3RvcCBvZmZzZXQ9IjEiIHN0b3AtY29sb3I9IiMyMzFhMzYiLz4KICAgIDwvbGluZWFyR3JhZGllbnQ+CiAgICA8cmFkaWFsR3JhZGllbnQgaWQ9Imdsb3ciIGN4PSIwLjUiIGN5PSIwLjg1IiByPSIwLjciPgogICAgICA8c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiNmYWY1ZmYiLz4KICAgICAgPHN0b3Agb2Zmc2V0PSIwLjQ1IiBzdG9wLWNvbG9yPSIjYzA4NGZjIi8+CiAgICAgIDxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iIzZiMjFhOCIvPgogICAgPC9yYWRpYWxHcmFkaWVudD4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjUxMiIgaGVpZ2h0PSI1MTIiIHJ4PSIxMTIiIGZpbGw9InVybCgjYmcpIi8+CiAgPHBhdGggZD0iTTQwIDQxMiBMMTc2IDIxMCBMMjE0IDI1MiBMMjgyIDEyMCBMNDcyIDQxMiBaIiBmaWxsPSJ1cmwoI210KSIvPgogIDxwYXRoIGQ9Ik0yODIgMTIwIEwzMjIgMTgyIEwzMDAgMTcyIEwyODQgMTkyIEwyNjIgMTY2IEwyNDYgMTkwIFoiIGZpbGw9IiNlZGU5ZmUiLz4KICA8cGF0aCBkPSJNMTc2IDIxMCBMMTk2IDI0MCBMMTg0IDIzNiBMMTc0IDI1MCBMMTYyIDIzMCBaIiBmaWxsPSIjZWRlOWZlIiBvcGFjaXR5PSIwLjg1Ii8+CiAgPHBhdGggZD0iTTE3NiA0MTIgVjM0NiBhODAgODAgMCAwIDEgMTYwIDAgVjQxMiBaIiBmaWxsPSIjMDIwNjE3Ii8+CiAgPHBhdGggZD0iTTE5OCA0MTIgVjM1MCBhNTggNTggMCAwIDEgMTE2IDAgVjQxMiBaIiBmaWxsPSJ1cmwoI2dsb3cpIi8+CiAgPHJlY3QgeD0iNDAiIHk9IjQwOCIgd2lkdGg9IjQzMiIgaGVpZ2h0PSI4IiByeD0iNCIgZmlsbD0iI2MwODRmYyIgb3BhY2l0eT0iMC45Ii8+Cjwvc3ZnPgo=">
<title>STmini - Login</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0d0a14;color:#efeaf7;font-family:Vazirmatn,Tahoma,Arial,sans-serif}
.card{width:min(420px,92%);padding:34px;background:#151020;border:1px solid #2a2140;border-radius:18px}
h1{margin:0 0 8px;font-size:25px}
p{color:#a89cc0;margin-bottom:26px}
label{display:block;margin:16px 0 7px;color:#d6cde6;font-size:14px}
input{width:100%;padding:13px;border-radius:9px;border:1px solid #3a2d55;background:#110c1a;color:white;font-size:15px}
button{width:100%;margin-top:24px;padding:13px;border:0;border-radius:9px;background:#8b5cf6;color:white;font-weight:bold;font-size:15px;cursor:pointer}
.small{margin-top:20px;text-align:center;font-size:12px;color:#8a80a0}
</style>
</head>
<body>
<div class="card">
<img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1MTIiIGhlaWdodD0iNTEyIiB2aWV3Qm94PSIwIDAgNTEyIDUxMiI+CiAgPGRlZnM+CiAgICA8bGluZWFyR3JhZGllbnQgaWQ9ImJnIiB4MT0iMCIgeTE9IjAiIHgyPSIwIiB5Mj0iMSI+CiAgICAgIDxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iIzRjMWQ5NSIvPgogICAgICA8c3RvcCBvZmZzZXQ9IjEiIHN0b3AtY29sb3I9IiMwZDBhMTQiLz4KICAgIDwvbGluZWFyR3JhZGllbnQ+CiAgICA8bGluZWFyR3JhZGllbnQgaWQ9Im10IiB4MT0iMCIgeTE9IjAiIHgyPSIwIiB5Mj0iMSI+CiAgICAgIDxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iIzhiNWNmNiIvPgogICAgICA8c3RvcCBvZmZzZXQ9IjEiIHN0b3AtY29sb3I9IiMyMzFhMzYiLz4KICAgIDwvbGluZWFyR3JhZGllbnQ+CiAgICA8cmFkaWFsR3JhZGllbnQgaWQ9Imdsb3ciIGN4PSIwLjUiIGN5PSIwLjg1IiByPSIwLjciPgogICAgICA8c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiNmYWY1ZmYiLz4KICAgICAgPHN0b3Agb2Zmc2V0PSIwLjQ1IiBzdG9wLWNvbG9yPSIjYzA4NGZjIi8+CiAgICAgIDxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iIzZiMjFhOCIvPgogICAgPC9yYWRpYWxHcmFkaWVudD4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjUxMiIgaGVpZ2h0PSI1MTIiIHJ4PSIxMTIiIGZpbGw9InVybCgjYmcpIi8+CiAgPHBhdGggZD0iTTQwIDQxMiBMMTc2IDIxMCBMMjE0IDI1MiBMMjgyIDEyMCBMNDcyIDQxMiBaIiBmaWxsPSJ1cmwoI210KSIvPgogIDxwYXRoIGQ9Ik0yODIgMTIwIEwzMjIgMTgyIEwzMDAgMTcyIEwyODQgMTkyIEwyNjIgMTY2IEwyNDYgMTkwIFoiIGZpbGw9IiNlZGU5ZmUiLz4KICA8cGF0aCBkPSJNMTc2IDIxMCBMMTk2IDI0MCBMMTg0IDIzNiBMMTc0IDI1MCBMMTYyIDIzMCBaIiBmaWxsPSIjZWRlOWZlIiBvcGFjaXR5PSIwLjg1Ii8+CiAgPHBhdGggZD0iTTE3NiA0MTIgVjM0NiBhODAgODAgMCAwIDEgMTYwIDAgVjQxMiBaIiBmaWxsPSIjMDIwNjE3Ii8+CiAgPHBhdGggZD0iTTE5OCA0MTIgVjM1MCBhNTggNTggMCAwIDEgMTE2IDAgVjQxMiBaIiBmaWxsPSJ1cmwoI2dsb3cpIi8+CiAgPHJlY3QgeD0iNDAiIHk9IjQwOCIgd2lkdGg9IjQzMiIgaGVpZ2h0PSI4IiByeD0iNCIgZmlsbD0iI2MwODRmYyIgb3BhY2l0eT0iMC45Ii8+Cjwvc3ZnPgo=" alt="" width="64" height="64" style="display:block;margin:0 auto 12px;border-radius:14px">
<h1>STmini</h1>
<p>{{SUB}}</p>
<form method="post" action="/login">
<label>{{USER}}</label>
<input name="username" autocomplete="username" required>
<label>{{PASS}}</label>
<input name="password" type="password" autocomplete="current-password" required>
<button type="submit">{{BTN}}</button>
</form>
<div class="small">{{SMALL}}</div>
</div>
</body>
</html>`

func renderLoginHTML(lang string) string {
	t := map[string]string{
		"{{LANG}}": "en", "{{DIR}}": "ltr",
		"{{SUB}}": "Sign in to your tunnel server.", "{{USER}}": "Username", "{{PASS}}": "Password",
		"{{BTN}}": "Sign in", "{{SMALL}}": "Lightweight multi-transport tunnel",
	}
	if lang == "fa" {
		t = map[string]string{
			"{{LANG}}": "fa", "{{DIR}}": "rtl",
			"{{SUB}}": "ورود به پنل سرور تونل", "{{USER}}": "نام کاربری", "{{PASS}}": "رمز عبور",
			"{{BTN}}": "ورود", "{{SMALL}}": "تونل سبک چندروشی",
		}
	}
	out := loginHTML
	for k, v := range t {
		out = strings.ReplaceAll(out, k, v)
	}
	return out
}

// localPortFree reports whether nothing on this server listens on port
// (TCP and UDP). Used before handing a port to a node or a carrier.
func localPortFree(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}
