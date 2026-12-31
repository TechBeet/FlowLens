//go:build darwin

// Route takeover and TUN bring-up on macOS. The default route is
// shadowed with split defaults (0.0.0.0/1 + 128.0.0.0/1 and their IPv6
// twins) pointing at the TUN: longer prefixes win over the existing
// default without ever deleting it, so teardown is just deleting the
// four adds. Origin dials stay on the physical interface via
// IP_BOUND_IF (see mark_darwin.go).
package main

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
)

// readDefaultInterface returns the uplink interface of the current
// default route ("route -n get default" → "interface: en0").
func readDefaultInterface() (string, error) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return "", fmt.Errorf("route get default: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "interface:")), nil
		}
	}
	return "", fmt.Errorf("route get default: no interface field in output")
}

// bringUpTun marks the utun interface administratively up.
func bringUpTun(name string) error {
	return run("ifconfig", name, "up")
}

// installRoutes shadows the default route with split defaults via the
// TUN and pins origin dials to the physical interface. Returns the
// restore function.
func installRoutes(tunName string) (func(), error) {
	physIf, err := readDefaultInterface()
	if err != nil {
		return nil, err
	}
	ifi, err := net.InterfaceByName(physIf)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", physIf, err)
	}
	boundIfIndex = ifi.Index

	for _, args := range DarwinRouteCommands(tunName) {
		if err := run("route", args...); err != nil {
			return nil, err
		}
	}
	log.Printf("split defaults installed via %q, dial interface %s (index %d)",
		tunName, physIf, boundIfIndex)

	return func() {
		for _, args := range DarwinTeardownCommands(tunName) {
			if err := run("route", args...); err != nil {
				log.Printf("route restore: %v", err)
			}
		}
	}, nil
}
