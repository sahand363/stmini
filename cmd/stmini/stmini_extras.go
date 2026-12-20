package main

// STmini additions on top of the Sahand Tunnel engine:
//   - friend ports: one port list per friend (peer), carried by all five
//     methods so the automatic rotation moves its traffic;
//   - port checks: every port is checked before it is handed out, and the
//     panel shows whether each port is really bound;
//   - traffic accounting per friend and per port (upload/download, today,
//     this month, total, live speed);
//   - system stats (server CPU/RAM and STmini's own usage);
//   - the one-line join command for the friend's server and `stmini join`.

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const installScriptURL = "https://raw.githubusercontent.com/sahand363/stmini/main/install.sh"

// ---------------------------------------------------------------------------
// Friend ports
// ---------------------------------------------------------------------------

// reservedPorts are never handed to a friend: STmini's own carrier block and
// Sahand Tunnel's default ranges (it may run on the same server).
func isReservedPort(p int) bool {
	switch {
	case p >= carrierBasePort && p < carrierBasePort+carrierSlotSize*maxPeerSlots:
		return true
	case p >= 28001 && p <= 28999: // Sahand Tunnel carrier (engine 1)
		return true
	case p >= 32001 && p <= 32999: // Sahand Tunnel default forward ports (engine 2)
		return true
	}
	return false
}

// parseFriendPorts turns "2083, 2087,8443" into a sorted, de-duplicated list.
func parseFriendPorts(csv string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.FieldsFunc(csv, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || p < 1024 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q (allowed 1024-65535)", part)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > 64 {
		return nil, errors.New("at most 64 ports per friend")
	}
	sort.Ints(out)
	return out, nil
}

func portsCSV(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

// friendPorts returns the ports a peer currently carries (method 01's list;
// every method carries the same list).
func friendPorts(srv ServerPeer) []int {
	for _, t := range srv.Tunnels {
		if t.ID == methodCatalogue[0].ID {
			ps, _ := parseFriendPorts(t.ForwardPorts)
			return ps
		}
	}
	return nil
}

// validateFriendPortsLocked checks ports for peerID against every other
// friend, the carrier ports, Sahand Tunnel's ranges and the live socket table.
// Ports the peer already owns are accepted even though STmini itself holds them.
// Caller holds stateMu.
func validateFriendPortsLocked(peerID string, ports []int) error {
	own := map[int]bool{}
	others := map[int]string{}
	carriers := map[int]bool{}
	for _, srv := range appCfg.Servers {
		for _, t := range srv.Tunnels {
			carriers[t.ListenPort] = true
		}
		for _, p := range friendPorts(srv) {
			if srv.ID == peerID {
				own[p] = true
			} else {
				others[p] = srv.Name
			}
		}
	}
	var problems []string
	for _, p := range ports {
		switch {
		case others[p] != "":
			problems = append(problems, fmt.Sprintf("%d is already given to %s", p, others[p]))
		case carriers[p] || isReservedPort(p):
			problems = append(problems, fmt.Sprintf("%d is reserved for tunnel carriers (STmini or Sahand Tunnel)", p))
		case p == appCfg.PanelPort:
			problems = append(problems, fmt.Sprintf("%d is the panel port", p))
		case !own[p] && !localPortFree(p):
			problems = append(problems, fmt.Sprintf("%d is in use on this server", p))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// applyFriendPortsLocked writes the list to all methods of the peer and bumps
// the config version so the agent picks it up on the next sync.
func applyFriendPortsLocked(srv *ServerPeer, ports []int) {
	detachTunnels(srv)
	csv := portsCSV(ports)
	for i := range srv.Tunnels {
		srv.Tunnels[i].ForwardPorts = csv
	}
	srv.ConfigVersion++
	srv.SyncState = "pending_sync"
	if tok, err := generatePeerToken(appCfg, *srv); err == nil {
		srv.Token = tok
	}
}

// pushFriendConfig sends the new config to the friend's server right away
// over the first method that answers (normally the active one).
func pushFriendConfig(peer ServerPeer) {
	order := make([]TunnelConfig, 0, len(peer.Tunnels))
	for _, tc := range peer.Tunnels {
		if tc.ID == peer.ActiveMethodID {
			order = append([]TunnelConfig{tc}, order...)
		} else {
			order = append(order, tc)
		}
	}
	for _, tc := range order {
		if tc.Implemented && pushParitySyncOverMethod(peer, tc, peer.ActiveLatencyMS) {
			return
		}
	}
}

func handleFriendPorts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID string `json:"server_id"`
		Ports    string `json:"ports"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	ports, err := parseFriendPorts(req.Ports)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	stateMu.Lock()
	if appCfg.Role != "master" {
		stateMu.Unlock()
		http.Error(w, "ports are managed on the Iran (master) server", http.StatusForbidden)
		return
	}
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
	if err := validateFriendPortsLocked(req.ServerID, ports); err != nil {
		stateMu.Unlock()
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	applyFriendPortsLocked(&appCfg.Servers[idx], ports)
	peer := appCfg.Servers[idx]
	_ = saveConfig(configPath(), appCfg)
	stateMu.Unlock()

	scheduleListenerResync(peer)
	go pushFriendConfig(peer)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "ports": ports})
}

// handlePortCheck answers "is this port free?" for the panel before saving.
func handlePortCheck(w http.ResponseWriter, r *http.Request) {
	ports, err := parseFriendPorts(r.URL.Query().Get("ports"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	stateMu.RLock()
	err = validateFriendPortsLocked(r.URL.Query().Get("server_id"), ports)
	stateMu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

// ---------------------------------------------------------------------------
// Entry-port binding status
// ---------------------------------------------------------------------------

var (
	portStatusMu sync.Mutex
	portStatus   = map[string]map[string]string{} // peerID -> port -> "ok" | "busy"
)

// listenEntry binds a friend port on the master. Every method tries the same
// ports; the first bind wins, so a later failure only counts when no method
// managed to bind it.
func listenEntry(peerID, port string) (net.Listener, error) {
	ln, err := net.Listen("tcp", "0.0.0.0:"+port)
	portStatusMu.Lock()
	m := portStatus[peerID]
	if m == nil {
		m = map[string]string{}
		portStatus[peerID] = m
	}
	if err == nil {
		m[port] = "ok"
	} else if m[port] != "ok" {
		m[port] = "busy"
	}
	portStatusMu.Unlock()
	return ln, err
}

func resetPortStatus(peerID string) {
	portStatusMu.Lock()
	delete(portStatus, peerID)
	portStatusMu.Unlock()
}

func portStatusFor(peerID string) map[string]string {
	portStatusMu.Lock()
	defer portStatusMu.Unlock()
	out := map[string]string{}
	for k, v := range portStatus[peerID] {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// Traffic accounting
// ---------------------------------------------------------------------------

type portCounter struct {
	up, down atomic.Uint64 // up = client -> friend server, down = back to client
}

type TrafficDay struct {
	Date string `json:"date"`
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

type PortTraffic struct {
	Port int    `json:"port"`
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

type PeerTraffic struct {
	ID        string        `json:"id"`
	Up        uint64        `json:"up"`
	Down      uint64        `json:"down"`
	TodayUp   uint64        `json:"today_up"`
	TodayDown uint64        `json:"today_down"`
	MonthUp   uint64        `json:"month_up"`
	MonthDown uint64        `json:"month_down"`
	UpBps     uint64        `json:"up_bps"`
	DownBps   uint64        `json:"down_bps"`
	Conns     int64         `json:"conns"`
	Ports     []PortTraffic `json:"ports"`
}

type trafficStoreFile struct {
	Peers map[string]struct {
		Ports map[string][2]uint64 `json:"ports"` // port -> [up, down] (lifetime)
		Days  []TrafficDay         `json:"days"`
	} `json:"peers"`
}

type peerTrafficState struct {
	ports    map[int]*portCounter
	baseUp   map[int]uint64 // lifetime totals loaded from disk
	baseDown map[int]uint64
	days     []TrafficDay
	lastUp   uint64 // for day/rate deltas
	lastDown uint64
	upBps    uint64
	downBps  uint64
	conns    atomic.Int64
}

var (
	trafficMu sync.Mutex
	traffic   = map[string]*peerTrafficState{}
)

func trafficPath() string { return filepath.Join(filepath.Dir(configPath()), "traffic.json") }

func trafficFor(peerID string) *peerTrafficState {
	st := traffic[peerID]
	if st == nil {
		st = &peerTrafficState{ports: map[int]*portCounter{}, baseUp: map[int]uint64{}, baseDown: map[int]uint64{}}
		traffic[peerID] = st
	}
	return st
}

func counterFor(peerID string, port int) (*portCounter, *peerTrafficState) {
	trafficMu.Lock()
	defer trafficMu.Unlock()
	st := trafficFor(peerID)
	c := st.ports[port]
	if c == nil {
		c = &portCounter{}
		st.ports[port] = c
	}
	return c, st
}

// countingConn counts bytes of one client connection on a friend port.
type countingConn struct {
	net.Conn
	c *portCounter
}

func (cc *countingConn) Read(p []byte) (int, error) {
	n, err := cc.Conn.Read(p)
	if n > 0 {
		cc.c.up.Add(uint64(n))
	}
	return n, err
}

func (cc *countingConn) Write(p []byte) (int, error) {
	n, err := cc.Conn.Write(p)
	if n > 0 {
		cc.c.down.Add(uint64(n))
	}
	return n, err
}

func (cc *countingConn) CloseWrite() error {
	if cw, ok := cc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return cc.Conn.Close()
}

// wrapClientForAccounting is called for every client accepted on a friend port.
func wrapClientForAccounting(client net.Conn, peerID, port string) (net.Conn, func()) {
	p, _ := strconv.Atoi(port)
	c, st := counterFor(peerID, p)
	st.conns.Add(1)
	return &countingConn{Conn: client, c: c}, func() { st.conns.Add(-1) }
}

func totalsLocked(st *peerTrafficState) (up, down uint64) {
	for p, c := range st.ports {
		up += c.up.Load() + st.baseUp[p]
		down += c.down.Load() + st.baseDown[p]
	}
	for p := range st.baseUp {
		if st.ports[p] == nil {
			up += st.baseUp[p]
			down += st.baseDown[p]
		}
	}
	return
}

func loadTraffic() {
	raw, err := os.ReadFile(trafficPath())
	if err != nil {
		return
	}
	var f trafficStoreFile
	if json.Unmarshal(raw, &f) != nil {
		return
	}
	trafficMu.Lock()
	defer trafficMu.Unlock()
	for id, pf := range f.Peers {
		st := trafficFor(id)
		for ps, v := range pf.Ports {
			p, _ := strconv.Atoi(ps)
			st.baseUp[p] = v[0]
			st.baseDown[p] = v[1]
		}
		st.days = pf.Days
		st.lastUp, st.lastDown = totalsLocked(st)
	}
}

func saveTrafficLocked() {
	f := trafficStoreFile{Peers: map[string]struct {
		Ports map[string][2]uint64 `json:"ports"`
		Days  []TrafficDay         `json:"days"`
	}{}}
	for id, st := range traffic {
		ports := map[string][2]uint64{}
		all := map[int]bool{}
		for p := range st.ports {
			all[p] = true
		}
		for p := range st.baseUp {
			all[p] = true
		}
		for p := range all {
			var u, d uint64
			if c := st.ports[p]; c != nil {
				u, d = c.up.Load(), c.down.Load()
			}
			ports[strconv.Itoa(p)] = [2]uint64{u + st.baseUp[p], d + st.baseDown[p]}
		}
		f.Peers[id] = struct {
			Ports map[string][2]uint64 `json:"ports"`
			Days  []TrafficDay         `json:"days"`
		}{ports, st.days}
	}
	if raw, err := json.Marshal(f); err == nil {
		tmp := trafficPath() + ".tmp"
		if os.WriteFile(tmp, raw, 0600) == nil {
			_ = os.Rename(tmp, trafficPath())
		}
	}
}

// trafficTick runs every 2 s: live speed, day buckets; saves every 60 s.
func trafficLoop() {
	const tick = 2 * time.Second
	t := time.NewTicker(tick)
	defer t.Stop()
	n := 0
	for range t.C {
		today := masterNow().Format("2006-01-02")
		trafficMu.Lock()
		for _, st := range traffic {
			up, down := totalsLocked(st)
			du, dd := up-st.lastUp, down-st.lastDown
			if up < st.lastUp || down < st.lastDown {
				du, dd = 0, 0
			}
			st.lastUp, st.lastDown = up, down
			st.upBps = du / uint64(tick/time.Second)
			st.downBps = dd / uint64(tick/time.Second)
			if len(st.days) == 0 || st.days[len(st.days)-1].Date != today {
				st.days = append(st.days, TrafficDay{Date: today})
				if len(st.days) > 62 {
					st.days = st.days[len(st.days)-62:]
				}
			}
			st.days[len(st.days)-1].Up += du
			st.days[len(st.days)-1].Down += dd
		}
		n++
		if n%30 == 0 {
			saveTrafficLocked()
		}
		trafficMu.Unlock()
	}
}

func trafficSnapshot(peerID string) PeerTraffic {
	trafficMu.Lock()
	defer trafficMu.Unlock()
	out := PeerTraffic{ID: peerID}
	st := traffic[peerID]
	if st == nil {
		return out
	}
	out.Up, out.Down = totalsLocked(st)
	out.UpBps, out.DownBps = st.upBps, st.downBps
	out.Conns = st.conns.Load()
	now := masterNow()
	today, month := now.Format("2006-01-02"), now.Format("2006-01")
	for _, d := range st.days {
		if d.Date == today {
			out.TodayUp, out.TodayDown = d.Up, d.Down
		}
		if strings.HasPrefix(d.Date, month) {
			out.MonthUp += d.Up
			out.MonthDown += d.Down
		}
	}
	all := map[int]bool{}
	for p := range st.ports {
		all[p] = true
	}
	for p := range st.baseUp {
		all[p] = true
	}
	for p := range all {
		pt := PortTraffic{Port: p, Up: st.baseUp[p], Down: st.baseDown[p]}
		if c := st.ports[p]; c != nil {
			pt.Up += c.up.Load()
			pt.Down += c.down.Load()
		}
		out.Ports = append(out.Ports, pt)
	}
	sort.Slice(out.Ports, func(i, j int) bool { return out.Ports[i].Port < out.Ports[j].Port })
	return out
}

func resetTraffic(peerID string) {
	trafficMu.Lock()
	delete(traffic, peerID)
	saveTrafficLocked()
	trafficMu.Unlock()
}

// ---------------------------------------------------------------------------
// System stats
// ---------------------------------------------------------------------------

type SystemStats struct {
	CPUPct      float64 `json:"cpu_pct"`
	Cores       int     `json:"cores"`
	MemTotal    uint64  `json:"mem_total"`
	MemUsed     uint64  `json:"mem_used"`
	Load1       float64 `json:"load1"`
	UptimeSec   uint64  `json:"uptime_sec"`
	AppCPUPct   float64 `json:"app_cpu_pct"`
	AppRSS      uint64  `json:"app_rss"`
	AppHeap     uint64  `json:"app_heap"`
	AppThreads  int     `json:"app_goroutines"`
	AppUptime   int64   `json:"app_uptime_sec"`
	ActiveConns int64   `json:"active_conns"`
}

var (
	sysMu        sync.Mutex
	sysLast      SystemStats
	appStartedAt = time.Now()
)

func readCPUTotals() (idle, total uint64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		fields := strings.Fields(sc.Text())
		for i, v := range fields[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			total += n
			if i == 3 || i == 4 { // idle + iowait
				idle += n
			}
		}
	}
	return
}

func readSelfCPUTicks() uint64 {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	s := string(raw)
	if i := strings.LastIndexByte(s, ')'); i >= 0 {
		s = s[i+2:]
	}
	f := strings.Fields(s)
	if len(f) < 13 {
		return 0
	}
	u, _ := strconv.ParseUint(f[11], 10, 64)
	k, _ := strconv.ParseUint(f[12], 10, 64)
	return u + k
}

func readMem() (total, used, rss uint64) {
	if f, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(f)
		var avail uint64
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 2 {
				continue
			}
			v, _ := strconv.ParseUint(fs[1], 10, 64)
			switch fs[0] {
			case "MemTotal:":
				total = v * 1024
			case "MemAvailable:":
				avail = v * 1024
			}
		}
		f.Close()
		if total > avail {
			used = total - avail
		}
	}
	if f, err := os.Open("/proc/self/status"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "VmRSS:") {
				fs := strings.Fields(sc.Text())
				if len(fs) >= 2 {
					v, _ := strconv.ParseUint(fs[1], 10, 64)
					rss = v * 1024
				}
			}
		}
		f.Close()
	}
	return
}

// systemLoop samples every 3 s; reading /proc is cheap (no extra libraries).
func systemLoop() {
	const clkTck = 100.0 // USER_HZ on Linux
	idle0, total0 := readCPUTotals()
	self0 := readSelfCPUTicks()
	t0 := time.Now()
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for range t.C {
		idle1, total1 := readCPUTotals()
		self1 := readSelfCPUTicks()
		t1 := time.Now()
		var s SystemStats
		if dt := total1 - total0; dt > 0 && total1 >= total0 {
			s.CPUPct = 100 * float64(dt-(idle1-idle0)) / float64(dt)
		}
		if el := t1.Sub(t0).Seconds(); el > 0 && self1 >= self0 {
			s.AppCPUPct = 100 * float64(self1-self0) / clkTck / el / float64(runtime.NumCPU())
		}
		idle0, total0, self0, t0 = idle1, total1, self1, t1
		s.Cores = runtime.NumCPU()
		s.MemTotal, s.MemUsed, s.AppRSS = readMem()
		if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
			if f := strings.Fields(string(raw)); len(f) > 0 {
				s.Load1, _ = strconv.ParseFloat(f[0], 64)
			}
		}
		if raw, err := os.ReadFile("/proc/uptime"); err == nil {
			if f := strings.Fields(string(raw)); len(f) > 0 {
				v, _ := strconv.ParseFloat(f[0], 64)
				s.UptimeSec = uint64(v)
			}
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		s.AppHeap = ms.HeapAlloc
		s.AppThreads = runtime.NumGoroutine()
		s.AppUptime = int64(time.Since(appStartedAt).Seconds())
		trafficMu.Lock()
		for _, st := range traffic {
			s.ActiveConns += st.conns.Load()
		}
		trafficMu.Unlock()
		sysMu.Lock()
		sysLast = s
		sysMu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// Dashboard API: system + traffic + port status in one call
// ---------------------------------------------------------------------------

type FriendView struct {
	ID          string            `json:"id"`
	Ports       []int             `json:"ports"`
	PortStatus  map[string]string `json:"port_status"`
	Traffic     PeerTraffic       `json:"traffic"`
	JoinCommand string            `json:"join_command,omitempty"`
}

func masterPublicHost(r *http.Request) string {
	stateMu.RLock()
	pub := strings.TrimSpace(appCfg.PublicIP)
	stateMu.RUnlock()
	if pub != "" {
		return pub
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}

func buildJoinCommand(masterHost, fingerprint, token string) string {
	return fmt.Sprintf("bash <(curl -fsSL %s) join %s %s %s", installScriptURL, masterHost, fingerprint, token)
}

func handleDashboardStats(w http.ResponseWriter, r *http.Request) {
	sysMu.Lock()
	sys := sysLast
	sysMu.Unlock()

	host := masterPublicHost(r)
	stateMu.RLock()
	role := appCfg.Role
	fp, _ := ComputeSigningKeyFingerprint(appCfg.MasterSigningPublicKey)
	type peerInfo struct {
		id, token string
		ports     []int
	}
	var peers []peerInfo
	for _, srv := range appCfg.Servers {
		peers = append(peers, peerInfo{srv.ID, srv.Token, friendPorts(srv)})
	}
	stateMu.RUnlock()

	var friends []FriendView
	for _, p := range peers {
		fv := FriendView{ID: p.id, Ports: p.ports, PortStatus: portStatusFor(p.id), Traffic: trafficSnapshot(p.id)}
		if role == "master" && p.token != "" && fp != "" {
			fv.JoinCommand = buildJoinCommand(host, fp, p.token)
		}
		friends = append(friends, fv)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"system": sys, "friends": friends, "version": AppVersion})
}

func handleTrafficReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ServerID string `json:"server_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.ServerID == "" {
		http.Error(w, "server_id required", http.StatusBadRequest)
		return
	}
	resetTraffic(req.ServerID)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func registerSTminiRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/stats", requireAuth(handleDashboardStats))
	mux.HandleFunc("/api/v1/servers/ports", requireAuth(handleFriendPorts))
	mux.HandleFunc("/api/v1/ports/check", requireAuth(handlePortCheck))
	mux.HandleFunc("/api/v1/traffic/reset", requireAuth(handleTrafficReset))
}

func startSTminiBackground() {
	loadTraffic()
	go trafficLoop()
	go systemLoop()
}

// ---------------------------------------------------------------------------
// `stmini join <master-ip> <fingerprint> <token>` (run by install.sh on the
// friend's server): pins the master key and stores the pairing; the service
// then connects on its own.
// ---------------------------------------------------------------------------

func runJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 3 {
		return errors.New("usage: stmini join <master-ip-or-host> <master-key-fingerprint> <stm1.token>")
	}
	host, fp, token := fs.Arg(0), fs.Arg(1), fs.Arg(2)
	ip := host
	if net.ParseIP(ip) == nil {
		addrs, err := net.LookupIP(host)
		if err != nil || len(addrs) == 0 {
			return fmt.Errorf("cannot resolve master host %q", host)
		}
		ip = addrs[0].String()
	}
	cfg, exists, err := loadExistingConfig(configPath())
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("STmini is not initialised on this server; run the installer")
	}
	if cfg.Role != "agent" {
		return errors.New("this server is a master; join is only for the friend (agent) server")
	}
	peer, err := VerifyAndEstablishInitialTrust(&cfg, ip, token, fp)
	if err != nil {
		return err
	}
	fmt.Printf("Paired with master %s (peer %s). Ports: %s\n", ip, shortPeerID(peer.ID), portsCSV(friendPorts(peer)))
	return nil
}
