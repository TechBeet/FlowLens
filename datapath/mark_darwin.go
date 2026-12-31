//go:build darwin

package main

import (
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const dialTimeout = 10 * time.Second

// boundIfIndex pins origin dials to the physical uplink interface so
// they can never re-enter the TUN device (macOS' equivalent of the
// Linux fwmark bypass). Set by installRoutes before any flow dials.
var boundIfIndex int

// dialOrigin connects to the real origin, bound to the physical
// interface by index (IP_BOUND_IF / IPV6_BOUND_IF).
func dialOrigin(addr netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{
		Timeout: dialTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			if boundIfIndex == 0 {
				return nil
			}
			level := syscall.IPPROTO_IP
			option := unix.IP_BOUND_IF
			if !addr.Addr().Is4() {
				level = syscall.IPPROTO_IPV6
				option = unix.IPV6_BOUND_IF
			}
			var opErr error
			if err := c.Control(func(fd uintptr) {
				opErr = syscall.SetsockoptInt(int(fd), level, option, boundIfIndex)
			}); err != nil {
				return err
			}
			return opErr
		},
	}
	return d.Dial("tcp", addr.String())
}
