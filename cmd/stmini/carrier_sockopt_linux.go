//go:build linux

package main

import (
	"net"
	"syscall"
	"time"
)

// tcpUserTimeoutOpt is TCP_USER_TIMEOUT (18) from linux/tcp.h; the syscall
// package does not export it on every architecture.
const tcpUserTimeoutOpt = 0x12

func setTCPUserTimeout(tcp *net.TCPConn, d time.Duration) {
	rc, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	ms := int(d / time.Millisecond)
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeoutOpt, ms)
	})
}

// tcpUserTimeoutOf reads TCP_USER_TIMEOUT back (tests).
func tcpUserTimeoutOf(tcp *net.TCPConn) (time.Duration, error) {
	rc, err := tcp.SyscallConn()
	if err != nil {
		return 0, err
	}
	var ms int
	var gErr error
	if err := rc.Control(func(fd uintptr) {
		ms, gErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeoutOpt)
	}); err != nil {
		return 0, err
	}
	return time.Duration(ms) * time.Millisecond, gErr
}
