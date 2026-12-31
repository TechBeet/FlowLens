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
