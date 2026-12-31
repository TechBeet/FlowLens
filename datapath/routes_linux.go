//go:build linux

// Route takeover and TUN bring-up on Linux via ip(8). The anti-loop
// clone + fwmark rule come from the pure functions in route.go; this
// file only executes them and restores everything on shutdown.
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
)

// readDefaultRoute returns the current default route as one `ip route`
// line ("" when the machine has no default route yet).
func readDefaultRoute() (string, error) {
	out, err := exec.Command("ip", "-o", "route", "show", "default").Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return "", nil // ip(8) exits 1 when nothing matches
		}
		return "", fmt.Errorf("read default route: %w", err)
	}
	line := strings.TrimSpace(string(out))
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	return line, nil
}

// bringUpTun marks the TUN interface administratively up so packets can
// flow through it.
func bringUpTun(name string) error {
	return run("ip", "link", "set", "dev", name, "up")
}

// resolvServers lists the nameservers from /etc/resolv.conf (one level
// of `include` is not followed; the standard files are flat).
func resolvServers() []string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

// installRoutes performs the default-route takeover and returns the
// restore function. Order matters: the bypass clone + fwmark rule must
// exist before the main default moves to the TUN, so the data plane's
// own dials are never blackholed mid-swap. DNS bypass routes join them
// while the original gateway is still installed (UDP is not forwarded
// by the plane, so nameservers must never fall into the TUN).
func installRoutes(tunName string) (func(), error) {
	orig, err := readDefaultRoute()
	if err != nil {
		return nil, err
	}
	for _, args := range LinuxRouteCommands(orig) {
		if err := run("ip", args...); err != nil {
			return nil, err
		}
	}
	dnsCmds := LinuxDnsBypassCommands(orig, resolvServers())
	for _, args := range dnsCmds {
		if err := run("ip", args...); err != nil {
			// Best effort: a host without usable DNS bypass routes still
			// captures fine; lookups to a via-gateway nameserver may fail
			// until shutdown restores them (they are not installed).
			log.Printf("dns bypass route %v: %v", args, err)
		}
	}
	// Bypass every DNS packet (UDP and TCP port 53) around the TUN. The
	// netstack does not forward UDP, so a nameserver reached through the
	// default route — including systemd-resolved's upstream queries when
	// resolv.conf points at 127.0.0.53 — would be blackholed and every
	// lookup would hang until clients time out. Marking them FlowLensMark
	// sends them to BypassTable (the pre-TUN default) via the fwmark rule
	// installRoutes already installed. Best effort like the host routes.
	dnsMarkArgs := func(verb string) [][]string {
		var out [][]string
		for _, proto := range []string{"udp", "tcp"} {
			out = append(out, []string{
				"-t", "mangle", verb, "OUTPUT",
				"-p", proto, "--dport", "53",
				"-j", "MARK", "--set-mark", fmt.Sprint(FlowLensMark),
			})
		}
		return out
	}
	for _, args := range dnsMarkArgs("-A") {
		if err := run("iptables", args...); err != nil {
			log.Printf("dns mark bypass %v: %v", args, err)
		}
	}
	dnsMarkCmds := dnsMarkArgs("-D")
	if orig != "" {
		if err := run("ip", append([]string{"route", "del"}, splitRouteWords(orig)...)...); err != nil {
			return nil, err
		}
	}
	if err := run("ip", "route", "add", "default", "dev", tunName); err != nil {
		return nil, err
	}

	return func() {
		// Best effort: any failure leaves a log line at most, the
		// commands are idempotent enough to retry by hand.
		if err := run("ip", "route", "del", "default", "dev", tunName); err != nil {
			log.Printf("route restore: %v", err)
		}
		for _, args := range LinuxTeardownCommands() {
			if err := run("ip", args...); err != nil {
				log.Printf("route restore: %v", err)
			}
		}
		if err := run("ip", "route", "flush", "table", fmt.Sprint(BypassTable)); err != nil {
			log.Printf("route restore: %v", err)
		}
		for _, args := range LinuxDnsBypassTeardown(dnsCmds) {
			if err := run("ip", args...); err != nil {
				log.Printf("dns bypass restore: %v", err)
			}
		}
		for _, args := range dnsMarkCmds {
			if err := run("iptables", args...); err != nil {
				log.Printf("dns mark bypass restore: %v", err)
			}
		}
		if orig != "" {
			if err := run("ip", append([]string{"route", "add"}, splitRouteWords(orig)...)...); err != nil {
				log.Printf("route restore: %v", err)
			}
		}
	}, nil
}
