package main

// Socket options for carrier connections between the two servers (v0.1.8).
//
// A carrier socket whose peer vanished (node restarted, NAT entry dropped,
// path black-holed by a filter) must die quickly instead of hanging until the
// kernel gives up on retransmissions (~15 min by default), with unacknowledged
// bytes stuck in Send-Q:
//
//   - TCP keepalive: first probe after carrierKeepAliveIdle of silence, then
//     every carrierKeepAliveInterval, carrierKeepAliveCount probes.
//   - TCP_USER_TIMEOUT (Linux): sent data that stays unacknowledged for
//     carrierUserTimeout closes the socket. Keepalive alone does not cover
//     this case because the kernel sends no keepalive probes while data is
//     waiting for an ACK.
//
// Only carrier sockets get these settings; the users' own client sockets and
// the node's local target sockets keep enableKeepAlive.

import (
	"net"
	"time"
)

const (
	carrierKeepAliveIdle     = 15 * time.Second
	carrierKeepAliveInterval = 5 * time.Second
	carrierKeepAliveCount    = 3
	carrierUserTimeout       = 30 * time.Second
)

// enableCarrierKeepAlive applies the carrier socket options to c, which may
// be a *net.TCPConn or a TLS connection over one. Other conns are left alone.
func enableCarrierKeepAlive(c net.Conn) {
	if w, ok := c.(interface{ NetConn() net.Conn }); ok { // *tls.Conn, uTLS
		c = w.NetConn()
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcp.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     carrierKeepAliveIdle,
		Interval: carrierKeepAliveInterval,
		Count:    carrierKeepAliveCount,
	})
	_ = tcp.SetNoDelay(true)
	setTCPUserTimeout(tcp, carrierUserTimeout)
}
