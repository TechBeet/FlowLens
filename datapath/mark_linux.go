//go:build linux

package main

import (
	"net"
	"net/netip"
	"syscall"
	"time"
)

const dialTimeout = 10 * time.Second

// dialOrigin connects to the real origin with SO_MARK set to FlowLensMark
// so the fwmark policy rule routes the lookup through BypassTable — the
// anti-loop guarantee that keeps the data plane's own upstream traffic
// out of its own TUN.
func dialOrigin(addr netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{
		Timeout: dialTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var opErr error
			if err := c.Control(func(fd uintptr) {
				opErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, FlowLensMark)
			}); err != nil {
				return err
			}
			return opErr
		},
	}
	return d.Dial("tcp", addr.String())
}
