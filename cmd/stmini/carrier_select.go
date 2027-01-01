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
// candidate before the user's client ever sees an error. Since v0.1.8 the
// same holds for a carrier that dials fine but brings nothing back: when the
// client sent data and no reply byte arrived within carrierFirstByteTimeout,
// the attempt is abandoned and the bytes the client sent so far are replayed
// on the next candidate (nothing has reached the client yet, so this is
// invisible to it). A method is marked alive only when real data came back
// over it, never merely because a stream could be opened.
//
// Health: the `warm` best methods of a node are checked every few minutes
// (only when no real traffic proved them alive), the others rarely. Probe
// intervals are randomized so the checks form no fixed pattern.

import (
	"encoding/json"
	"errors"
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

	// A forwarded connection keeps at most this many client bytes for a
	// replay on another carrier until the first reply arrives; past it the
	// connection stays on its carrier whatever happens.
	carrierReplayMaxBytes = 256 * 1024
	carrierWatchTick      = 250 * time.Millisecond

	// A method that took a connection's request but brought no reply while
	// another method answered the same request is kept out of Auto for
	// stallPenaltyBase, doubling on each repeat up to stallPenaltyMax. Probes
	// do not lift it (small probes pass on paths that black-hole real
	// traffic); it expires by time. Repeats older than stallForgetAfter no
	// longer count.
	stallPenaltyBase = 2 * time.Minute
	stallPenaltyMax  = 30 * time.Minute
	stallForgetAfter = 30 * time.Minute
)

// carrierFirstByteTimeout is how long a forwarded connection may wait for the
// first reply byte after its client sent data before the carrier counts as
// stalled. STMINI_FIRST_BYTE_TIMEOUT (seconds, 2-60) overrides the default.
var carrierFirstByteTimeout = firstByteTimeoutFromEnv()

// carrierSetupTimeout bounds how long a carrier may take to get ready (dial,
// handshake, stream open: until it first reads the client) before the next
// candidate is tried. It covers a pooled session or a path that swallows the
// handshake, where each carrier's own dial timeouts add up to 20 s or more.
// It is longer than a healthy QUIC attempt that falls back to TLS over TCP.
var carrierSetupTimeout = carrierFirstByteTimeout + 2*time.Second

func firstByteTimeoutFromEnv() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("STMINI_FIRST_BYTE_TIMEOUT")); err == nil && v >= 2 && v <= 60 {
		return time.Duration(v) * time.Second
	}
	return 8 * time.Second
}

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
	// Data stalls: the method took a request and brought nothing back while
	// another method answered (see recordCarrierStall).
	Stalls     int
	LastStall  time.Time
	StallUntil time.Time
}

// penalized reports whether Auto keeps the method out because of data stalls.
func (h *methodHealth) penalized(now time.Time) bool {
	return h != nil && now.Before(h.StallUntil)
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
// connection attempt. ok must mean that real data came back over the method
// (the first reply byte reached the client): opening a stream or finishing
// a handshake is not enough, because filtered paths often let those through
// and then drop everything else. ok does not lift a data-stall penalty.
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

// recordCarrierStall records a confirmed data failure: the method carried a
// connection's request but no reply, and the same request then got a reply
// over another method (or the method stalled while another answered). The
// method is marked failed and kept out of Auto for a while.
func recordCarrierStall(peerID string, id int) {
	if peerID == "" || id <= 0 {
		return
	}
	healthMu.Lock()
	h := healthLocked(peerID, id)
	now := time.Now()
	h.Known = true
	h.Healthy = false
	h.LastCheck = now
	h.jitter = rand.Float64()
	if h.penalized(now) {
		// Several connections of one burst confirm the same stall: count it once.
		healthMu.Unlock()
		return
	}
	h.Fails++
	if now.Sub(h.LastStall) > stallForgetAfter {
		h.Stalls = 0
	}
	h.Stalls++
	h.LastStall = now
	pen := stallPenaltyBase
	for i := 1; i < h.Stalls && pen < stallPenaltyMax; i++ {
		pen *= 2
	}
	if pen > stallPenaltyMax {
		pen = stallPenaltyMax
	}
	h.StallUntil = now.Add(pen)
	stalls := h.Stalls
	healthMu.Unlock()
	log.Printf("peer %s: method %02d carried no data back (stall %d); auto uses other methods for %s",
		shortPeerID(peerID), id, stalls, pen.Round(time.Second))
}

// carrierHasUnpenalized reports whether p has an enabled method (other than
// except) that is not in a data-stall penalty.
func carrierHasUnpenalized(p ServerPeer, except int) bool {
	healthMu.Lock()
	defer healthMu.Unlock()
	now := time.Now()
	for _, t := range usableTunnels(p) {
		if t.ID != except && !isManualOnlyMethod(t.ID) && !healthTable[p.ID][t.ID].penalized(now) {
			return true
		}
	}
	return false
}

// carrierPenalized reports whether method id of peerID is in a data-stall
// penalty.
func carrierPenalized(peerID string, id int) bool {
	healthMu.Lock()
	defer healthMu.Unlock()
	return healthTable[peerID][id].penalized(time.Now())
}

func recentlyHealthy(peerID string, id int, within time.Duration) bool {
	healthMu.Lock()
	defer healthMu.Unlock()
	h := healthTable[peerID][id]
	return h != nil && h.Healthy && !h.penalized(time.Now()) && time.Since(h.LastOK) < within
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
// failing or stall-penalized (fewest fails first). Caller holds healthMu.
func rankMethodsLocked(peerID string, tunnels []TunnelConfig) []rankedMethod {
	out := make([]rankedMethod, 0, len(tunnels))
	now := time.Now()
	for _, t := range tunnels {
		r := rankedMethod{tc: t}
		if h := healthTable[peerID][t.ID]; h != nil {
			r.h, r.has = *h, true
			if h.penalized(now) {
				r.h.Healthy = false // a passing probe does not lift a stall penalty
			}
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
		// pin_fallback: a pinned method in a data-stall penalty is failing for
		// real traffic, so the connection starts on the auto order instead of
		// waiting for it to stall again.
		if t, ok := byID[mode.Method]; ok && !(mode.Mode == "pin_fallback" && carrierPenalized(p.ID, t.ID)) {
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

// errAttemptAbandoned is what an abandoned carrier attempt sees on the client
// connection from then on. It is not net.ErrClosed on purpose: the pipes
// treat it as a failure and tear their carrier stream down at once.
var errAttemptAbandoned = errors.New("carrier attempt abandoned")

// carryState is shared by the carrier attempts of one client connection.
type carryState struct {
	mu        sync.Mutex
	replay    []byte // client bytes read so far, kept until the first reply
	overflow  bool   // more than carrierReplayMaxBytes before a reply: no replay
	replied   bool   // a reply byte reached the client
	clientEOF bool   // the client closed or failed before any reply
}

// attemptConn is the client connection as one carrier attempt sees it. Until
// a reply byte has been written to the client the attempt is not committed:
// Close and CloseWrite are held back, and the bytes the forwarder reads from
// the client are kept so that carryConnection can abandon the attempt and
// replay them on the next carrier.
type attemptConn struct {
	net.Conn
	st      *carryState
	onReply func() // first reply byte of the connection, over this attempt

	used        atomic.Bool // committed: Close/CloseWrite reach the client
	replied     atomic.Bool
	abandoned   atomic.Bool
	readStarted atomic.Bool  // the carrier is set up and reads the client
	firstReq    atomic.Int64 // unix nanos of the first client byte handed over
	started     time.Time

	readMu  sync.Mutex
	pending []byte // replay still to hand to this attempt
}

func newAttemptConn(client net.Conn, st *carryState) *attemptConn {
	a := &attemptConn{Conn: client, st: st, started: time.Now()}
	st.mu.Lock()
	if !st.replied && len(st.replay) > 0 {
		a.pending = append([]byte(nil), st.replay...)
	}
	st.mu.Unlock()
	return a
}

func (a *attemptConn) state() *carryState {
	if a.st == nil {
		a.st = &carryState{}
	}
	return a.st
}

func (a *attemptConn) noteRequest() {
	a.firstReq.CompareAndSwap(0, time.Now().UnixNano())
}

func (a *attemptConn) Read(p []byte) (int, error) {
	a.readStarted.Store(true)
	a.readMu.Lock()
	defer a.readMu.Unlock()
	if a.abandoned.Load() {
		return 0, errAttemptAbandoned
	}
	if len(a.pending) > 0 {
		n := copy(p, a.pending)
		a.pending = a.pending[n:]
		a.noteRequest()
		return n, nil
	}
	n, err := a.Conn.Read(p)
	st := a.state()
	st.mu.Lock()
	if !st.replied && !st.overflow && n > 0 {
		if len(st.replay)+n > carrierReplayMaxBytes {
			st.overflow, st.replay = true, nil
		} else {
			st.replay = append(st.replay, p[:n]...)
		}
	}
	abandoned := a.abandoned.Load()
	if err != nil && !st.replied && !abandoned {
		st.clientEOF = true
	}
	overflow := st.overflow
	st.mu.Unlock()
	if abandoned {
		return 0, errAttemptAbandoned // the bytes stay in the replay
	}
	if overflow {
		a.used.Store(true)
	}
	if n > 0 {
		a.noteRequest()
	}
	return n, err
}

func (a *attemptConn) Write(p []byte) (int, error) {
	if len(p) > 0 && !a.replied.Load() {
		st := a.state()
		st.mu.Lock()
		if a.abandoned.Load() {
			st.mu.Unlock()
			return 0, errAttemptAbandoned
		}
		first := !st.replied
		st.replied, st.replay = true, nil
		st.mu.Unlock()
		a.replied.Store(true)
		a.used.Store(true)
		if first && a.onReply != nil {
			a.onReply()
		}
	} else if a.abandoned.Load() {
		return 0, errAttemptAbandoned
	}
	return a.Conn.Write(p)
}

func (a *attemptConn) Close() error {
	if a.used.Load() && !a.abandoned.Load() {
		return a.Conn.Close()
	}
	return nil
}

// CloseWrite passes the carrier's end of stream on only once the attempt is
// committed; before that carryConnection decides what the client sees.
func (a *attemptConn) CloseWrite() error {
	if !a.used.Load() || a.abandoned.Load() {
		return nil
	}
	if cw, ok := a.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (a *attemptConn) SetDeadline(t time.Time) error {
	if a.abandoned.Load() {
		return nil
	}
	return a.Conn.SetDeadline(t)
}

func (a *attemptConn) SetReadDeadline(t time.Time) error {
	if a.abandoned.Load() {
		return nil
	}
	return a.Conn.SetReadDeadline(t)
}

func (a *attemptConn) SetWriteDeadline(t time.Time) error {
	if a.abandoned.Load() {
		return nil
	}
	return a.Conn.SetWriteDeadline(t)
}

// abandon detaches the attempt from the client when nothing reached the client
// yet and the client bytes are all in the replay. It waits for a client read in
// flight to return (its bytes go to the replay) and reports whether the next
// carrier can take over.
func (a *attemptConn) abandon() bool {
	st := a.state()
	st.mu.Lock()
	if st.replied || st.overflow {
		st.mu.Unlock()
		return false
	}
	a.abandoned.Store(true)
	st.mu.Unlock()
	_ = a.Conn.SetReadDeadline(time.Now())
	a.readMu.Lock() // wait for a client read in flight
	a.readMu.Unlock()
	_ = a.Conn.SetReadDeadline(time.Time{})
	return true
}

// stalled reports whether the attempt is stuck: the client sent data over it
// and no reply came back within carrierFirstByteTimeout (a data stall), or
// the carrier did not get ready within carrierSetupTimeout (setup).
func (a *attemptConn) stalled(now time.Time) (stall, setup bool) {
	if a.replied.Load() {
		return false, false
	}
	if t := a.firstReq.Load(); t != 0 {
		return now.Sub(time.Unix(0, t)) >= carrierFirstByteTimeout, false
	}
	if !a.readStarted.Load() && !a.started.IsZero() && now.Sub(a.started) >= carrierSetupTimeout {
		return true, true
	}
	return false, false
}

// carrierForward, when set, runs the carrier attempts of carryConnection
// instead of forwardOverMethod (tests stand in for the real carriers).
var carrierForward func(client net.Conn, peer ServerPeer, tc TunnelConfig, port string)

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
//
// An attempt ends the connection once a reply byte reached the client. It
// moves on to the next carrier when the carrier could not be dialed (marked
// failed), when it ended without a reply while the client was still there,
// or when it stalled: the client sent data and no reply came within
// carrierFirstByteTimeout, or the carrier did not get ready within
// carrierSetupTimeout (marked failed at once; abandoned and replayed when
// another candidate is left). A method that brought no reply is
// penalized (recordCarrierStall) once another method answers the same
// connection, which proves that the carrier, not the target, was at fault.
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
	if len(order) > maxCarrierAttempts {
		order = order[:maxCarrierAttempts]
	}
	forward := carrierForward
	if forward == nil {
		forward = forwardOverMethod
	}
	st := &carryState{}
	var suspects []int // methods that took this connection's request and brought nothing back
	for i, tc := range order {
		last := i == len(order)-1
		methodID := tc.ID
		prior := append([]int(nil), suspects...)
		ac := newAttemptConn(client, st)
		ac.onReply = func() {
			recordCarrierUse(peer.ID, methodID, true)
			healthMu.Lock()
			portCurrent[peer.ID+"|"+port] = methodID
			healthMu.Unlock()
			for _, id := range prior {
				if id != methodID {
					recordCarrierStall(peer.ID, id)
				}
			}
		}
		healthMu.Lock()
		h := healthLocked(peer.ID, tc.ID)
		h.conns++
		healthMu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			forward(ac, peer, tc, port)
			healthMu.Lock()
			h.conns--
			healthMu.Unlock()
		}()

		if watchCarrierAttempt(ac, done, last, peer.ID, methodID, port) {
			// Stalled and abandoned. The old attempt is detached from the
			// client (its reads and writes fail, Close is a no-op) and unwinds
			// on its own; the next carrier takes the replay right away.
			suspects = append(suspects, methodID)
			continue
		}

		st.mu.Lock()
		replied, overflow, clientEOF := st.replied, st.overflow, st.clientEOF
		st.mu.Unlock()
		switch {
		case replied || overflow:
			// committed: the forwarder has closed the client
			_ = client.Close()
			return
		case clientEOF:
			// the client gave up before any reply: nothing to judge
			_ = client.Close()
			return
		case ac.firstReq.Load() == 0:
			// the carrier ended before it took a single client byte (dial or
			// handshake failure, or it ended at once)
			if dbgCarrier {
				log.Printf("DBG carrier %d failed for port %s", tc.ID, port)
			}
			recordCarrierUse(peer.ID, tc.ID, false)
		default:
			// request sent, carrier ended without a reply: the target may have
			// refused it, or the carrier broke. Judged by the next attempt.
			if dbgCarrier {
				log.Printf("DBG carrier %d ended without reply for port %s", tc.ID, port)
			}
			suspects = append(suspects, methodID)
		}
	}
	_ = client.Close()
}

// watchCarrierAttempt waits for the attempt to finish. When the attempt
// stalls (see attemptConn.stalled) the method is marked failed; unless this
// is the last candidate the attempt is then abandoned and it returns true,
// so the next carrier takes the replay.
func watchCarrierAttempt(ac *attemptConn, done <-chan struct{}, last bool, peerID string, methodID int, port string) bool {
	t := time.NewTicker(carrierWatchTick)
	defer t.Stop()
	for {
		select {
		case <-done:
			return false
		case now := <-t.C:
			if ac.replied.Load() {
				t.Stop()
				<-done // committed: nothing more to watch
				return false
			}
			stall, setup := ac.stalled(now)
			if !stall {
				continue
			}
			recordCarrierUse(peerID, methodID, false)
			if dbgCarrier {
				log.Printf("DBG carrier %d stalled for port %s (setup=%v)", methodID, port, setup)
			}
			if !last && ac.abandon() {
				return true
			}
			t.Stop()
			<-done // no other carrier left (or already committed): let it run
			return false
		}
	}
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
	// Seconds left of a data-stall penalty (the method carried requests but
	// no replies); 0 = none.
	StalledSec int64 `json:"stalled_sec,omitempty"`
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
			if now := time.Now(); h.penalized(now) {
				v.Healthy = false
				v.StalledSec = int64(h.StallUntil.Sub(now).Seconds()) + 1
			}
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
