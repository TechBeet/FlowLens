// Route-takeover and anti-loop decisions for the TUN data plane.
//
// Everything here is a pure function: no syscalls, no gVisor imports,
// so it compiles and unit-tests on every platform (including the
// Windows stub build). The linux/darwin mains execute the command
// vectors these functions construct.
package main

import (
	"fmt"
	"net"
)

// FlowLensMark is the fwmark / socket mark that identifies packets the
// data plane itself originates (its real-origin dials). Marked packets
// must bypass the TUN default route or every upstream connection the
// data plane makes would be routed straight back into itself — the
// capture self-loop this project already fought on Windows.
const FlowLensMark = 0x464c0001 // "FL" + 1

// BypassTable is the routing table that holds the pre-TUN default route
// on Linux (installed before the TUN default is added).
const BypassTable = 100

// ShouldBypass reports whether a packet carrying pktMark is data-plane
// origin traffic that must leave via the real interface.
func ShouldBypass(pktMark uint32) bool {
	return pktMark == FlowLensMark
}

// LinuxRouteCommands returns the ip(8) argv vectors that install the
// anti-loop machinery, in order:
//
//  1. remember the current default route (one-shot read, handled by the
//     caller) and clone it into BypassTable;
//  2. add an fwmark rule sending FlowLensMark lookups to BypassTable
//     ahead of the main table;
//  3. (caller) point the default route at the TUN device last.
//
// The caller captures the existing default via `ip -j route show default`
// before calling this and skips step 1 when none exists (first boot on a
// machine with no default route). The TUN default itself is the caller's
// step because it owns the device.
func LinuxRouteCommands(currentDefault string) [][]string {
	cmds := [][]string{}
	if currentDefault != "" {
		// Clone the original default into the bypass table verbatim
		// (the caller passes the single route's full argv words, e.g.
		// ["default", "via", "192.168.1.1", "dev", "eth0"]).
		clone := append([]string{"route", "add"}, splitRouteWords(currentDefault)...)
		clone = append(clone, "table", fmt.Sprint(BypassTable))
		cmds = append(cmds, clone)
	}
	cmds = append(cmds, []string{
		"rule", "add",
		"fwmark", fmt.Sprint(FlowLensMark),
		"table", fmt.Sprint(BypassTable),
		"priority", "100",
	})
	return cmds
}

// LinuxTeardownCommands removes what LinuxRouteCommands added (best
// effort, order reversed).
func LinuxTeardownCommands() [][]string {
	return [][]string{
		{"rule", "del", "fwmark", fmt.Sprint(FlowLensMark), "table", fmt.Sprint(BypassTable), "priority", "100"},
	}
}

// LinuxDnsBypassCommands pins every non-loopback nameserver to the
// original gateway so name resolution survives the default-route
// takeover: the plane forwards TCP only, so a UDP/53 packet that enters
// the TUN is dropped and every lookup black-holes. origDefault is the
// single `ip route show default` line captured before the swap; when it
// carries no gateway (or there is no default at all) on-link
// nameservers are already reachable through their connected routes and
// nothing is needed.
func LinuxDnsBypassCommands(origDefault string, nameservers []string) [][]string {
	gw, dev := routeViaDev(origDefault)
	if dev == "" {
		return nil
	}
	var cmds [][]string
	for _, server := range nameservers {
		ip := net.ParseIP(server)
		if ip == nil || ip.IsLoopback() {
			continue // systemd-resolved stubs sit on lo and are unaffected
		}
		if ip.To4() != nil {
			gwIP := net.ParseIP(gw)
			if gwIP == nil || gwIP.To4() == nil {
				// No IPv4 gateway to route through; a connected /32
				// (or no IPv4 DNS at all) already bypasses the default.
				continue
			}
			cmds = append(cmds, []string{"route", "add", server + "/32", "via", gw, "dev", dev})
			continue
		}
		// IPv6: the inet default line only carries the v4 gateway, so
		// pin by device (on-link / link-local nameservers resolve;
		// anything further needs a v6 default line — best effort).
		cmds = append(cmds, []string{"-6", "route", "add", server + "/128", "dev", dev})
	}
	return cmds
}

// LinuxDnsBypassTeardown converts the install vectors into their `del`
// counterparts (route add → route del), preserving order.
func LinuxDnsBypassTeardown(install [][]string) [][]string {
	out := make([][]string, 0, len(install))
	for _, args := range install {
		del := make([]string, len(args))
		copy(del, args)
		for i, a := range del {
			if a == "add" {
				del[i] = "del"
				break
			}
		}
		out = append(out, del)
	}
	return out
}

// routeViaDev extracts the gateway and device from one `ip route` line,
// e.g. "default via 192.168.1.1 dev eth0 proto dhcp metric 100".
func routeViaDev(line string) (gw, dev string) {
	words := splitRouteWords(line)
	for i := 0; i+1 < len(words); i++ {
		switch words[i] {
		case "via":
			gw = words[i+1]
		case "dev":
			dev = words[i+1]
		}
	}
	return gw, dev
}

// splitRouteWords splits a `ip route` line into its argv words.
func splitRouteWords(line string) []string {
	var words []string
	cur := make([]rune, 0, len(line))
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range line {
		if r == ' ' || r == '\t' {
			flush()
			continue
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// DarwinBoundIfArgs returns the setsockopt argv shape for pinning an
// outbound socket to the physical interface (IP_BOUND_IF): the loopback
// and the TUN device itself must never carry the data plane's own
// upstream dials.
func DarwinBoundIfArgs(level, option string, ifIndex int) []string {
	return []string{level, option, fmt.Sprint(ifIndex)}
}

// DarwinRouteCommands returns the route(8) argv vectors that shadow the
// default route with split defaults (/1 pairs for IPv4 and IPv6) pointing
// at the TUN. Longer prefixes win over the machine's real default
// without deleting it, so shutdown only has to remove the four adds.
func DarwinRouteCommands(tunName string) [][]string {
	return darwinRouteCommands("add", tunName)
}

// DarwinTeardownCommands removes what DarwinRouteCommands added.
func DarwinTeardownCommands(tunName string) [][]string {
	return darwinRouteCommands("del", tunName)
}

func darwinRouteCommands(verb, tunName string) [][]string {
	return [][]string{
		{verb, "-net", "0.0.0.0/1", "-interface", tunName},
		{verb, "-net", "128.0.0.0/1", "-interface", tunName},
		{verb, "-inet6", "::/1", "-interface", tunName},
		{verb, "-inet6", "8000::/1", "-interface", tunName},
	}
}

// IsLoopbackOrSelfInterface reports whether an interface name is one the
// data plane must never bind its upstream sockets to.
func IsLoopbackOrSelfInterface(name, tunName string) bool {
	return name == "lo" || name == "lo0" || name == tunName
}
