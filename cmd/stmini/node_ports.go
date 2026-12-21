package main

import (
	"log"
	"sort"
	"sync"
	"time"
)

// Carrier ports live on the remote node only (v0.1.6). The node reports the
// carrier ports it could not bind (taken by another program) in every sync
// response; the master then moves that method to a spare port of the node's
// block and pushes the new config. The panel shows what is still busy.

var (
	carrierBusyMu sync.Mutex
	// node side: peerID (the master) -> methodID -> port that failed to bind
	localCarrierBusy = map[string]map[int]int{}
	// master side: peerID (the node) -> methodID -> port the node reported busy
	remoteCarrierBusy = map[string]map[int]int{}
	// master side: ports a node already reported busy, never tried again
	remoteTriedBusy = map[string]map[int]bool{}
)

// recordCarrierBind is called on the node after a listener resync.
func recordCarrierBind(peerID string, tunnels []TunnelConfig, binds map[int]error) {
	busy := map[int]int{}
	for _, tc := range tunnels {
		if err, ok := binds[tc.ID]; ok && err != nil && tc.Enabled {
			busy[tc.ID] = tc.ListenPort
			log.Printf("carrier port %d for method %02d is not available on this server: %v", tc.ListenPort, tc.ID, err)
		}
	}
	carrierBusyMu.Lock()
	localCarrierBusy[peerID] = busy
	carrierBusyMu.Unlock()
}

func localCarrierBusyFor(peerID string) map[int]int {
	carrierBusyMu.Lock()
	defer carrierBusyMu.Unlock()
	src := localCarrierBusy[peerID]
	if len(src) == 0 {
		return nil
	}
	out := make(map[int]int, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// remoteBusyFor is what the panel shows: methodID -> busy port on the node.
func remoteBusyFor(peerID string) map[int]int {
	carrierBusyMu.Lock()
	defer carrierBusyMu.Unlock()
	out := map[int]int{}
	for k, v := range remoteCarrierBusy[peerID] {
		out[k] = v
	}
	return out
}

// spareCarrierPorts lists the free ports of a node's 10-port block that no
// method uses: base+6..base+9 (base itself is skipped; for slot 0 it is the
// panel port).
func spareCarrierPorts(tunnels []TunnelConfig) []int {
	if len(tunnels) == 0 {
		return nil
	}
	first := tunnels[0].ListenPort
	for _, t := range tunnels {
		if t.ListenPort > 0 && t.ListenPort < first {
			first = t.ListenPort
		}
	}
	if first < carrierBasePort+1 {
		return nil
	}
	base := carrierBasePort + ((first-carrierBasePort)/carrierSlotSize)*carrierSlotSize
	used := map[int]bool{}
	for _, t := range tunnels {
		used[t.ListenPort] = true
	}
	var out []int
	for p := base + 1; p < base+carrierSlotSize; p++ {
		if !used[p] {
			out = append(out, p)
		}
	}
	return out
}

// handleRemoteCarrierBusy runs on the master with a node's report. It moves
// each busy method to a spare port it has not tried yet and pushes the change.
func handleRemoteCarrierBusy(peerID string, busy map[int]int) {
	carrierBusyMu.Lock()
	remoteCarrierBusy[peerID] = map[int]int{}
	tried := remoteTriedBusy[peerID]
	if tried == nil {
		tried = map[int]bool{}
		remoteTriedBusy[peerID] = tried
	}
	for m, p := range busy {
		remoteCarrierBusy[peerID][m] = p
		tried[p] = true
	}
	triedCopy := map[int]bool{}
	for p := range tried {
		triedCopy[p] = true
	}
	carrierBusyMu.Unlock()
	if len(busy) == 0 {
		return
	}

	stateMu.Lock()
	if appCfg.Role != "master" {
		stateMu.Unlock()
		return
	}
	var srv *ServerPeer
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			srv = &appCfg.Servers[i]
			break
		}
	}
	if srv == nil {
		stateMu.Unlock()
		return
	}
	changed := false
	detachTunnels(srv)
	for i := range srv.Tunnels {
		tc := &srv.Tunnels[i]
		p, ok := busy[tc.ID]
		if !ok || p != tc.ListenPort {
			continue // already moved, or report is stale
		}
		for _, cand := range spareCarrierPorts(srv.Tunnels) {
			if triedCopy[cand] {
				continue
			}
			log.Printf("node %s: carrier port %d (method %02d) is busy there; moving it to %d", shortPeerID(peerID), p, tc.ID, cand)
			tc.ListenPort = cand
			if srv.ActiveMethodID == tc.ID {
				srv.ActivePort = cand
			}
			triedCopy[cand] = true
			changed = true
			break
		}
	}
	if !changed {
		stateMu.Unlock()
		return
	}
	srv.ConfigVersion++
	srv.SyncState = "pending_sync"
	if tok, err := generatePeerToken(appCfg, *srv); err == nil {
		srv.Token = tok
	}
	peerCopy := *srv
	_ = saveConfig(configPath(), appCfg)
	stateMu.Unlock()

	go func() {
		for _, tc := range peerCopy.Tunnels {
			if tc.Implemented && tc.Enabled {
				if _, bad := busy[tc.ID]; bad {
					continue
				}
				if pushParitySyncOverMethod(peerCopy, tc, peerCopy.ActiveLatencyMS) {
					return
				}
			}
		}
	}()
}

var (
	busyCheckMu      sync.Mutex
	busyCheckedVer   = map[string]int{}
	busyCheckPending = map[string]bool{}
)

// noteSyncAccepted runs on the master after a node answered a sync. When the
// node has just taken a new config version, it binds its carriers right after
// answering, so ask again shortly to learn which carrier ports were busy.
func noteSyncAccepted(peerID string, ver int) {
	busyCheckMu.Lock()
	if busyCheckedVer[peerID] >= ver || busyCheckPending[peerID] {
		busyCheckMu.Unlock()
		return
	}
	busyCheckPending[peerID] = true
	busyCheckMu.Unlock()
	go func() {
		time.Sleep(10 * time.Second)
		pushSyncToNode(peerID)
		busyCheckMu.Lock()
		busyCheckedVer[peerID] = ver
		busyCheckPending[peerID] = false
		busyCheckMu.Unlock()
	}()
}

// pushSyncToNode sends one config sync over the first method that answers.
func pushSyncToNode(peerID string) bool {
	stateMu.RLock()
	var peer ServerPeer
	found := false
	for _, s := range appCfg.Servers {
		if s.ID == peerID {
			peer, found = s, true
			break
		}
	}
	stateMu.RUnlock()
	if !found || !peer.Running {
		return false
	}
	busy := remoteBusyFor(peerID)
	// Healthy methods first: a busy port may belong to a program that
	// accepts the connection and never answers.
	tunnels := append([]TunnelConfig(nil), peer.Tunnels...)
	healthMu.Lock()
	ok := map[int]bool{}
	for id, h := range healthTable[peerID] {
		ok[id] = h != nil && h.Healthy
	}
	healthMu.Unlock()
	sort.SliceStable(tunnels, func(i, j int) bool { return ok[tunnels[i].ID] && !ok[tunnels[j].ID] })
	for _, tc := range tunnels {
		if !tc.Implemented || !tc.Enabled {
			continue
		}
		if p, bad := busy[tc.ID]; bad && p == tc.ListenPort {
			continue
		}
		if pushParitySyncOverMethod(peer, tc, peer.ActiveLatencyMS) {
			return true
		}
	}
	return false
}

// busyCheckLoop re-asks every node about its carrier ports every ~10 minutes
// (one small sync), so a port taken later by another program shows up.
func busyCheckLoop() {
	time.Sleep(90 * time.Second)
	for {
		stateMu.RLock()
		role := appCfg.Role
		var ids []string
		for _, s := range appCfg.Servers {
			if s.Running {
				ids = append(ids, s.ID)
			}
		}
		stateMu.RUnlock()
		if role == "master" {
			for _, id := range ids {
				pushSyncToNode(id)
			}
		}
		time.Sleep(time.Duration(540+randomIntN(120)) * time.Second)
	}
}
