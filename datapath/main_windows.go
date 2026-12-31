//go:build windows

// Command flowlens-datapath: the gVisor TUN data plane targets Linux
// and macOS only (spec complete-optional-scope, tasks 3+4Go). Windows
// capture keeps using the netfilter2 driver + MITM engine, so this
// binary exists purely so `go build ./...` succeeds on Windows
// workstations.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr,
		"flowlens-datapath: the gVisor TUN data plane is only supported on Linux and macOS; "+
			"Windows capture uses the netfilter2 driver + MITM engine.")
	os.Exit(1)
}
