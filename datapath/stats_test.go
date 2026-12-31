package main

import "testing"

func ipv4Packet(proto uint8) []byte {
	// Minimal IPv4 header (20 bytes): version/IHL, TOS, total length,
	// id, flags/frag, TTL, protocol, checksum, src, dst.
	p := make([]byte, 20)
	p[0] = 0x45
	p[2], p[3] = 0, 20 // total length
	p[8] = 64          // TTL
	p[9] = proto       // protocol
	return p
}

func ipv6Packet(next uint8) []byte {
	// Minimal IPv6 header (40 bytes): version/tc/flow, payload length,
	// next header, hop limit, src, dst.
	p := make([]byte, 40)
	p[0] = 0x60
	p[6] = next
	p[7] = 64
	return p
}

func TestClassifyInboundInjectsOnlyTCP(t *testing.T) {
	var s Stats
	if v := s.ClassifyInbound(ipv4Packet(6)); v != VerdictInject {
		t.Fatal("IPv4 TCP must be injected")
	}
	if v := s.ClassifyInbound(ipv6Packet(6)); v != VerdictInject {
		t.Fatal("IPv6 TCP must be injected")
	}
	if s.TCPForwarded.Load() != 0 {
		t.Fatal("classification must not bump the forward counter (the pump does)")
	}
}

func TestClassifyInboundDropsAndCountsUDP(t *testing.T) {
	var s Stats
	for i := 0; i < 3; i++ {
		if v := s.ClassifyInbound(ipv4Packet(17)); v != VerdictDropCount {
			t.Fatal("UDP must be dropped in v1")
		}
	}
	if s.UDPDropped.Load() != 3 {
		t.Fatalf("UDP counter %d, want 3", s.UDPDropped.Load())
	}
	if v := s.ClassifyInbound(ipv6Packet(17)); v != VerdictDropCount {
		t.Fatal("IPv6 UDP must be dropped too")
	}
	if s.UDPDropped.Load() != 4 {
		t.Fatalf("UDP counter %d, want 4", s.UDPDropped.Load())
	}
}

func TestClassifyInboundRejectsICMPExplicitly(t *testing.T) {
	var s Stats
	if v := s.ClassifyInbound(ipv4Packet(1)); v != VerdictDropCount {
		t.Fatal("ICMPv4 must be rejected")
	}
	if v := s.ClassifyInbound(ipv6Packet(58)); v != VerdictDropCount {
		t.Fatal("ICMPv6 must be rejected")
	}
	if s.ICMPDropped.Load() != 2 {
		t.Fatalf("ICMP counter %d, want 2", s.ICMPDropped.Load())
	}
}

func TestClassifyInboundCountsUnknownProtocols(t *testing.T) {
	var s Stats
	if v := s.ClassifyInbound(ipv4Packet(47)); v != VerdictDropCount { // GRE
		t.Fatal("unknown protocol must be dropped")
	}
	if s.OtherDropped.Load() != 1 {
		t.Fatalf("other counter %d", s.OtherDropped.Load())
	}
}

func TestClassifyInboundCountsMalformedPackets(t *testing.T) {
	var s Stats
	if v := s.ClassifyInbound(nil); v != VerdictDropCount {
		t.Fatal("empty packet must be dropped")
	}
	if v := s.ClassifyInbound([]byte{0x45}); v != VerdictDropCount { // truncated v4
		t.Fatal("truncated packet must be dropped")
	}
	if v := s.ClassifyInbound([]byte{0x30}); v != VerdictDropCount { // bad version
		t.Fatal("bad version must be dropped")
	}
	if s.OtherDropped.Load() != 3 {
		t.Fatalf("other counter %d, want 3", s.OtherDropped.Load())
	}
}

func TestIPProtocolOf(t *testing.T) {
	if proto, ok := IPProtocolOf(ipv4Packet(6)); !ok || proto != 6 {
		t.Fatalf("v4 proto %d ok %v", proto, ok)
	}
	if proto, ok := IPProtocolOf(ipv6Packet(58)); !ok || proto != 58 {
		t.Fatalf("v6 proto %d ok %v", proto, ok)
	}
	if _, ok := IPProtocolOf([]byte{0x00}); ok {
		t.Fatal("garbage must not parse")
	}
}
