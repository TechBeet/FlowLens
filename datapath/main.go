// Command flowlens-datapath is the Go user-space data plane for FlowLens
// (ADR 0013). It creates a TUN virtual NIC, runs gVisor netstack as a
// transparent proxy (terminating TCP for arbitrary destination ports and
// dialing the real origin), and streams per-flow byte streams + five-tuple
// metadata to the Rust service over IPC.
package main

import (
	"fmt"
	"log"
	"net/netip"

	wtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	gtun "gvisor.dev/gvisor/pkg/tcpip/link/tun"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	tunName = "flowlens0"
	tunMTU  = 1500

	// Tun IP assigned to the interface (client traffic is routed here).
	tunIP    = "10.0.0.1"
	tunPrefix = 24

	nicID tcpip.NICID = 1
)

func main() {
	dev, err := wtun.CreateTUN(tunName, tunMTU)
	if err != nil {
		log.Fatalf("create TUN %q: %v", tunName, err)
	}
	name, _ := dev.Name()
	log.Printf("created TUN device %q (MTU %d)", name, tunMTU)

	// Build a gVisor stack with an IP medium backed by the TUN device.
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	link := gtun.New(dev)
	if err := s.CreateNIC(nicID, link); err != nil {
		log.Fatalf("create NIC: %v", err)
	}

	addr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	protoAddr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   addr,
			PrefixLen: tunPrefix,
		},
	}
	if err := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
		log.Fatalf("add protocol address: %v", err)
	}

	// Subnet route so the stack accepts traffic to the 10.0.0.0/24 prefix.
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         nicID,
		},
	})

	parsed, _ := netip.ParsePrefix(tunIP + "/24")
	_ = parsed
	fmt.Printf("gVisor stack ready on %s/%d\n", tunIP, tunPrefix)

	// TODO(M9-1): install default-route takeover + anti-loop, register a TCP
	// forwarder (transparent proxy), and stream flows to the Rust service.
}
