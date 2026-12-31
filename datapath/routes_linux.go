//go:build linux

// Route takeover and TUN bring-up on Linux via ip(8). The anti-loop
// clone + fwmark rule come from the pure functions in route.go; this
// file only executes them and restores everything on shutdown.
package main

import (
	"fmt"
	"log"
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

// installRoutes performs the default-route takeover and returns the
// restore function. Order matters: the bypass clone + fwmark rule must
// exist before the main default moves to the TUN, so the data plane's
// own dials are never blackholed mid-swap.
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
		if orig != "" {
			if err := run("ip", append([]string{"route", "add"}, splitRouteWords(orig)...)...); err != nil {
				log.Printf("route restore: %v", err)
			}
		}
	}, nil
}
