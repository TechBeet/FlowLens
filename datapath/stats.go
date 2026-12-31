// Inbound-protocol policy and drop counters for the v1 data plane.
//
// Spec complete-optional-scope: TCP flows are forwarded through gVisor;
// UDP is explicitly dropped and counted (v1 picks the simple strategy —
// no per-flow mapping yet); ICMP is explicitly rejected (dropped before
// it ever reaches the stack, so no echo reply can loop back through the
// TUN). All of this is pure logic, unit-tested on every platform.
package main

import (
	"sync/atomic"
)

// Stats holds the v1 policy counters.
type Stats struct {
	UDPDropped   atomic.Uint64
	ICMPDropped  atomic.Uint64
	OtherDropped atomic.Uint64
	TCPForwarded atomic.Uint64
}

// InboundVerdict is what the TUN read pump does with one IP packet.
type InboundVerdict int

const (
	// VerdictInject hands the packet to the gVisor stack.
	VerdictInject InboundVerdict = iota
	// VerdictDropCount drops the packet and bumps the matching counter.
	VerdictDropCount
)

// ClassifyInbound decides the fate of one raw IP packet (IPv4 or IPv6)
// read from the TUN. Anything that is not TCP is dropped in v1: UDP per
// the explicit drop strategy, ICMP per the explicit reject strategy,
// everything else (GRE, ESP, …) because the v1 scope is TCP capture.
func (s *Stats) ClassifyInbound(raw []byte) InboundVerdict {
	proto, ok := ipProtocol(raw)
	if !ok {
		s.OtherDropped.Add(1)
		return VerdictDropCount
	}
	switch proto {
	case 6: // TCP
		return VerdictInject
	case 17: // UDP
		s.UDPDropped.Add(1)
		return VerdictDropCount
	case 1, 58: // ICMPv4 / ICMPv6
		s.ICMPDropped.Add(1)
		return VerdictDropCount
	default:
		s.OtherDropped.Add(1)
		return VerdictDropCount
	}
}

// ipProtocol extracts the next-header / protocol field from a raw IP
// packet, handling both IPv4 (version nibble 4) and IPv6 (version
// nibble 6). Malformed packets report !ok and count as "other".
func ipProtocol(raw []byte) (uint8, bool) {
	if len(raw) < 1 {
		return 0, false
	}
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 10 { // version(1)+tos(1)+len(2)+id(2)+frag(2)+ttl(1)+proto(1)
			return 0, false
		}
		return raw[9], true
	case 6:
		if len(raw) < 7 { // version(1)+tc/fl(3)+len(2)+next(1)
			return 0, false
		}
		return raw[6], true
	default:
		return 0, false
	}
}

// IPProtocolOf is the exported helper used by tests and diagnostics.
func IPProtocolOf(raw []byte) (uint8, bool) { return ipProtocol(raw) }
