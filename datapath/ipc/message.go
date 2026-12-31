package ipc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Roles exchanged in HELLO.
const (
	RoleService  uint8 = 1
	RoleDatapath uint8 = 2
)

// Flow directions for MsgData.
const (
	DirClientToOrigin uint8 = 0 // TUN client -> real origin
	DirOriginToClient uint8 = 1 // real origin -> TUN client
)

// FLOW_CLOSE reasons.
const (
	ReasonNormal uint8 = 0
	ReasonEOF    uint8 = 1
	ReasonError  uint8 = 2
	ReasonReset  uint8 = 3
)

// ERROR codes.
const (
	CodeVersionMismatch uint16 = 1
)

// Transport protocols carried in FLOW_OPEN.
const (
	ProtoTCP uint8 = 6
	ProtoUDP uint8 = 17
)

// EndpointSize is the fixed wire size of an endpoint address block:
// family(1) + addr(16) + port(2).
const EndpointSize = 19

// FlowOpenSize is the fixed FLOW_OPEN payload size: flow_id(8) +
// protocol(1) + client(19) + origin(19) = 47 bytes.
const FlowOpenSize = 47

// Endpoint is one side of an intercepted flow. IPv4 addresses live in
// the first four bytes with family 4; the remaining bytes are zero.
type Endpoint struct {
	Family uint8 // 4 or 6
	Addr   [16]byte
	Port   uint16
}

// EndpointFromAddrPort converts a netip.AddrPort into the wire form
// (IPv4-mapped IPv6 addresses are unmapped first).
func EndpointFromAddrPort(ap netip.AddrPort) Endpoint {
	addr := ap.Addr().Unmap()
	var e Endpoint
	copy(e.Addr[:], addr.AsSlice())
	if addr.Is4() {
		e.Family = 4
	} else {
		e.Family = 6
	}
	e.Port = ap.Port()
	return e
}

// AddrPort converts back to netip.AddrPort (for dialing the origin).
func (e Endpoint) AddrPort() netip.AddrPort {
	if e.Family == 4 {
		var a [4]byte
		copy(a[:], e.Addr[:4])
		return netip.AddrPortFrom(netip.AddrFrom4(a), e.Port)
	}
	return netip.AddrPortFrom(netip.AddrFrom16(e.Addr), e.Port)
}

func (e Endpoint) marshal(dst []byte) {
	dst[0] = e.Family
	copy(dst[1:17], e.Addr[:])
	binary.BigEndian.PutUint16(dst[17:19], e.Port)
}

func parseEndpoint(src []byte) (Endpoint, error) {
	if len(src) < EndpointSize {
		return Endpoint{}, errors.New("ipc: short endpoint block")
	}
	var e Endpoint
	e.Family = src[0]
	if e.Family != 4 && e.Family != 6 {
		return Endpoint{}, fmt.Errorf("ipc: bad address family %d", e.Family)
	}
	copy(e.Addr[:], src[1:17])
	e.Port = binary.BigEndian.Uint16(src[17:19])
	return e, nil
}

// Hello is the first frame on a fresh connection (datapath -> service).
type Hello struct {
	Role uint8
	Name string
}

// Marshal encodes the HELLO payload.
func (h Hello) Marshal() []byte {
	out := make([]byte, 1+len(h.Name))
	out[0] = h.Role
	copy(out[1:], h.Name)
	return out
}

// ParseHello decodes a HELLO payload.
func ParseHello(p []byte) (Hello, error) {
	if len(p) < 1 {
		return Hello{}, errors.New("ipc: short HELLO")
	}
	return Hello{Role: p[0], Name: string(p[1:])}, nil
}

// HelloAck acknowledges the handshake (status 0 = ok).
type HelloAck struct {
	Status uint8
}

// Marshal encodes the HELLO_ACK payload.
func (a HelloAck) Marshal() []byte { return []byte{a.Status} }

// ParseHelloAck decodes a HELLO_ACK payload.
func ParseHelloAck(p []byte) (HelloAck, error) {
	if len(p) < 1 {
		return HelloAck{}, errors.New("ipc: short HELLO_ACK")
	}
	return HelloAck{Status: p[0]}, nil
}

// FlowOpen announces a newly intercepted flow.
type FlowOpen struct {
	FlowID   uint64
	Protocol uint8 // ProtoTCP / ProtoUDP
	Client   Endpoint
	Origin   Endpoint
}

// Marshal encodes the fixed 47-byte FLOW_OPEN payload.
func (f FlowOpen) Marshal() []byte {
	out := make([]byte, FlowOpenSize)
	binary.BigEndian.PutUint64(out[0:8], f.FlowID)
	out[8] = f.Protocol
	f.Client.marshal(out[9 : 9+EndpointSize])
	f.Origin.marshal(out[9+EndpointSize : FlowOpenSize])
	return out
}

// ParseFlowOpen decodes a FLOW_OPEN payload.
func ParseFlowOpen(p []byte) (FlowOpen, error) {
	if len(p) != FlowOpenSize {
		return FlowOpen{}, fmt.Errorf("ipc: FLOW_OPEN size %d, want %d", len(p), FlowOpenSize)
	}
	var f FlowOpen
	f.FlowID = binary.BigEndian.Uint64(p[0:8])
	f.Protocol = p[8]
	var err error
	if f.Client, err = parseEndpoint(p[9 : 9+EndpointSize]); err != nil {
		return FlowOpen{}, err
	}
	if f.Origin, err = parseEndpoint(p[9+EndpointSize:]); err != nil {
		return FlowOpen{}, err
	}
	return f, nil
}

// Data is one payload chunk of a flow.
type Data struct {
	FlowID    uint64
	Direction uint8
	Bytes     []byte
}

// Marshal encodes a DATA payload (9-byte prefix + bytes).
func (d Data) Marshal() []byte {
	out := make([]byte, 9+len(d.Bytes))
	binary.BigEndian.PutUint64(out[0:8], d.FlowID)
	out[8] = d.Direction
	copy(out[9:], d.Bytes)
	return out
}

// ParseData decodes a DATA payload; Bytes aliases the input slice.
func ParseData(p []byte) (Data, error) {
	if len(p) < 9 {
		return Data{}, errors.New("ipc: short DATA")
	}
	return Data{
		FlowID:    binary.BigEndian.Uint64(p[0:8]),
		Direction: p[8],
		Bytes:     p[9:],
	}, nil
}

// FlowClose tears a flow down.
type FlowClose struct {
	FlowID uint64
	Reason uint8
}

// Marshal encodes the 9-byte FLOW_CLOSE payload.
func (f FlowClose) Marshal() []byte {
	out := make([]byte, 9)
	binary.BigEndian.PutUint64(out[0:8], f.FlowID)
	out[8] = f.Reason
	return out
}

// ParseFlowClose decodes a FLOW_CLOSE payload.
func ParseFlowClose(p []byte) (FlowClose, error) {
	if len(p) != 9 {
		return FlowClose{}, fmt.Errorf("ipc: FLOW_CLOSE size %d, want 9", len(p))
	}
	return FlowClose{
		FlowID: binary.BigEndian.Uint64(p[0:8]),
		Reason: p[8],
	}, nil
}

// ErrorMsg carries a protocol-level failure.
type ErrorMsg struct {
	Code    uint16
	Message string
}

// Marshal encodes the ERROR payload (code + UTF-8 message).
func (e ErrorMsg) Marshal() []byte {
	out := make([]byte, 2+len(e.Message))
	binary.BigEndian.PutUint16(out[0:2], e.Code)
	copy(out[2:], e.Message)
	return out
}

// ParseError decodes an ERROR payload.
func ParseError(p []byte) (ErrorMsg, error) {
	if len(p) < 2 {
		return ErrorMsg{}, errors.New("ipc: short ERROR")
	}
	return ErrorMsg{
		Code:    binary.BigEndian.Uint16(p[0:2]),
		Message: string(p[2:]),
	}, nil
}
