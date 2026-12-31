// Package ipc implements the FLDP framed protocol between the Rust
// service and this Go data plane (spec complete-optional-scope,
// "数据面 IPC 契约"): a 12-byte big-endian header — magic "FLDP" |
// version u16 | type u8 | flags u8 | length u32 — followed by `length`
// payload bytes. One Unix domain socket multiplexes every message of
// every flow, keyed by flow_id.
package ipc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Version is the wire version both sides must agree on in HELLO.
	Version uint16 = 1

	// HeaderSize is the fixed frame header length in bytes.
	HeaderSize = 12

	// MaxPayload bounds a single frame; anything larger is a protocol
	// error and the connection must be torn down.
	MaxPayload = 1 << 20 // 1 MiB
)

// MsgType enumerates the frame types of the contract.
type MsgType uint8

const (
	MsgHello     MsgType = 1  // datapath -> service, role + name
	MsgHelloAck  MsgType = 2  // service -> datapath, status
	MsgFlowOpen  MsgType = 10 // new intercepted flow
	MsgData      MsgType = 11 // payload chunk of a flow
	MsgFlowClose MsgType = 12 // flow teardown
	MsgError     MsgType = 13 // protocol error (code 1 = version mismatch)
)

// Frame is one decoded protocol frame.
type Frame struct {
	Type    MsgType
	Flags   uint8
	Payload []byte
}

// Protocol errors surfaced to the caller.
var (
	ErrBadMagic      = errors.New("ipc: bad magic (not an FLDP stream)")
	ErrVersion       = errors.New("ipc: version mismatch")
	ErrPayloadTooBig = errors.New("ipc: payload exceeds 1 MiB")
)

// Encode writes one frame to w. Payloads above MaxPayload are refused
// before any byte hits the wire.
func Encode(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayload {
		return ErrPayloadTooBig
	}
	var hdr [HeaderSize]byte
	copy(hdr[0:4], "FLDP")
	binary.BigEndian.PutUint16(hdr[4:6], Version)
	hdr[6] = uint8(f.Type)
	hdr[7] = f.Flags
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(f.Payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("ipc: write header: %w", err)
	}
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); err != nil {
			return fmt.Errorf("ipc: write payload: %w", err)
		}
	}
	return nil
}

// Read reads exactly one frame from r (header and payload are read with
// io.ReadFull, so partial frames block rather than desynchronize).
// ErrVersion is returned when the peer speaks a different wire version;
// the caller must answer with MsgError{CodeVersionMismatch} and close.
func Read(r io.Reader) (Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if string(hdr[0:4]) != "FLDP" {
		return Frame{}, ErrBadMagic
	}
	if v := binary.BigEndian.Uint16(hdr[4:6]); v != Version {
		return Frame{}, fmt.Errorf("%w: got %d want %d", ErrVersion, v, Version)
	}
	length := binary.BigEndian.Uint32(hdr[8:12])
	if length > MaxPayload {
		return Frame{}, ErrPayloadTooBig
	}
	frame := Frame{Type: MsgType(hdr[6]), Flags: hdr[7]}
	if length > 0 {
		frame.Payload = make([]byte, length)
		if _, err := io.ReadFull(r, frame.Payload); err != nil {
			return Frame{}, fmt.Errorf("ipc: read payload: %w", err)
		}
	}
	return frame, nil
}
