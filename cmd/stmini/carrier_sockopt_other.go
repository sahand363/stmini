//go:build !linux

package main

import (
	"errors"
	"net"
	"time"
)

// TCP_USER_TIMEOUT is Linux-only; elsewhere keepalive alone applies.
func setTCPUserTimeout(_ *net.TCPConn, _ time.Duration) {}

func tcpUserTimeoutOf(_ *net.TCPConn) (time.Duration, error) {
	return 0, errors.New("TCP_USER_TIMEOUT not supported on this platform")
}
