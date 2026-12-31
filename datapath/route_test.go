package main

import "testing"

func TestShouldBypassOnlyForFlowLensMark(t *testing.T) {
	if !ShouldBypass(FlowLensMark) {
		t.Fatal("FlowLensMark must bypass")
	}
	if ShouldBypass(0) {
		t.Fatal("unmarked packets must go through the TUN")
	}
	if ShouldBypass(FlowLensMark + 1) {
		t.Fatal("foreign marks must not bypass")
	}
}

func TestLinuxRouteCommandsIncludeMarkRule(t *testing.T) {
	cmds := LinuxRouteCommands("default via 192.168.1.1 dev eth0")
	if len(cmds) != 2 {
		t.Fatalf("got %d commands, want 2", len(cmds))
	}
	clone := cmds[0]
	// route add default via 192.168.1.1 dev eth0 table 100
	if clone[0] != "route" || clone[1] != "add" {
		t.Fatalf("clone argv %v", clone)
	}
	joined := joinWords(clone)
	for _, want := range []string{"default", "via", "192.168.1.1", "dev", "eth0", "table", "100"} {
		if !containsWord(clone, want) {
			t.Fatalf("clone missing %q: %s", want, joined)
		}
	}
	rule := cmds[1]
	for _, want := range []string{"rule", "add", "fwmark", "table", "priority", "100"} {
		if !containsWord(rule, want) {
			t.Fatalf("rule missing %q: %v", want, rule)
		}
	}
}

func TestLinuxRouteCommandsWithoutExistingDefault(t *testing.T) {
	cmds := LinuxRouteCommands("")
	if len(cmds) != 1 {
		t.Fatalf("got %d commands, want only the fwmark rule", len(cmds))
	}
	if cmds[0][0] != "rule" {
		t.Fatalf("argv %v", cmds[0])
	}
}

func TestLinuxTeardownRemovesTheRule(t *testing.T) {
	cmds := LinuxTeardownCommands()
	if len(cmds) != 1 || cmds[0][0] != "rule" || cmds[0][1] != "del" {
		t.Fatalf("teardown %v", cmds)
	}
}

func TestLinuxDnsBypassPinsServersToGateway(t *testing.T) {
	cmds := LinuxDnsBypassCommands(
		"default via 172.20.0.1 dev eth0 proto dhcp metric 100",
		[]string{"1.1.1.1", "8.8.8.8", "127.0.0.53", "not-an-ip"},
	)
	// Loopback + garbage must be skipped; the two real v4 servers pin
	// /32 host routes through the original gateway.
	if len(cmds) != 2 {
		t.Fatalf("got %d commands, want 2: %v", len(cmds), cmds)
	}
	for _, server := range []string{"1.1.1.1", "8.8.8.8"} {
		joined := joinWords(cmds[0])
		_ = joined
		found := false
		for _, c := range cmds {
			if containsWord(c, server+"/32") {
				found = true
				for _, want := range []string{"route", "add", "via", "172.20.0.1", "dev", "eth0"} {
					if !containsWord(c, want) {
						t.Fatalf("%s route missing %q: %v", server, want, c)
					}
				}
			}
		}
		if !found {
			t.Fatalf("no bypass route for %s: %v", server, cmds)
		}
	}
}

func TestLinuxDnsBypassSkipsWithoutGateway(t *testing.T) {
	// A connected default ("default dev eth0") needs no via-gateway
	// bypass: nameservers are reachable through connected routes that
	// the takeover never touches.
	if cmds := LinuxDnsBypassCommands("default dev eth0", []string{"1.1.1.1"}); cmds != nil {
		t.Fatalf("expected no bypass, got %v", cmds)
	}
	if cmds := LinuxDnsBypassCommands("", []string{"1.1.1.1"}); cmds != nil {
		t.Fatalf("expected no bypass without a default route, got %v", cmds)
	}
	// IPv6 nameservers pin by device even from an inet (v4) default line.
	cmds := LinuxDnsBypassCommands("default via 172.20.0.1 dev eth0", []string{"2001:4860:4860::8888"})
	if len(cmds) != 1 || cmds[0][0] != "-6" || !containsWord(cmds[0], "2001:4860:4860::8888/128") {
		t.Fatalf("v6 bypass %v", cmds)
	}
}

func TestLinuxDnsBypassTeardownFlipsAddToDel(t *testing.T) {
	install := [][]string{
		{"route", "add", "1.1.1.1/32", "via", "172.20.0.1", "dev", "eth0"},
		{"-6", "route", "add", "2001:db8::1/128", "dev", "eth0"},
	}
	del := LinuxDnsBypassTeardown(install)
	if len(del) != 2 {
		t.Fatalf("got %d commands, want 2", len(del))
	}
	for i, c := range del {
		if !containsWord(c, "del") {
			t.Fatalf("teardown[%d] has no del: %v", i, c)
		}
		if containsWord(c, "add") {
			t.Fatalf("teardown[%d] still adds: %v", i, c)
		}
	}
	// The input must not be mutated (install vectors stay reusable).
	if !containsWord(install[0], "add") {
		t.Fatalf("install vector mutated: %v", install[0])
	}
}

func TestSplitRouteWords(t *testing.T) {
	got := splitRouteWords("default   via 10.0.0.1\tdev eth0")
	want := []string{"default", "via", "10.0.0.1", "dev", "eth0"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestDarwinBoundIfArgs(t *testing.T) {
	args := DarwinBoundIfArgs("IPPROTO_IP", "IP_BOUND_IF", 6)
	joined := joinWords(args)
	if joined != "IPPROTO_IP IP_BOUND_IF 6" {
		t.Fatalf("args %q", joined)
	}
}

func TestIsLoopbackOrSelfInterface(t *testing.T) {
	for _, name := range []string{"lo", "lo0", "fl0"} {
		if !IsLoopbackOrSelfInterface(name, "fl0") {
			t.Fatalf("%q must be excluded", name)
		}
	}
	if IsLoopbackOrSelfInterface("eth0", "fl0") {
		t.Fatal("real interfaces must be allowed")
	}
}

func joinWords(ws []string) string {
	out := ""
	for i, w := range ws {
		if i > 0 {
			out += " "
		}
		out += w
	}
	return out
}

func containsWord(ws []string, want string) bool {
	for _, w := range ws {
		if w == want {
			return true
		}
	}
	return false
}
