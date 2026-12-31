package ipc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	payload := []byte("hello flowlens")
	var buf bytes.Buffer
	if err := Encode(&buf, Frame{Type: MsgData, Payload: payload}); err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := Read(&buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.Type != MsgData || got.Flags != 0 || !bytes.Equal(got.Payload, payload) {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestHeaderLayoutIsBigEndianTwelveBytes(t *testing.T) {
	var buf bytes.Buffer
	if err := Encode(&buf, Frame{Type: MsgFlowClose, Payload: make([]byte, 9)}); err != nil {
		t.Fatalf("encode: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) != HeaderSize+9 {
		t.Fatalf("wire size %d, want %d", len(raw), HeaderSize+9)
	}
	if string(raw[0:4]) != "FLDP" {
		t.Fatalf("magic %q", raw[0:4])
	}
	if v := binary.BigEndian.Uint16(raw[4:6]); v != Version {
		t.Fatalf("version %d", v)
	}
	if raw[6] != uint8(MsgFlowClose) {
		t.Fatalf("type %d", raw[6])
	}
	if v := binary.BigEndian.Uint32(raw[8:12]); v != 9 {
		t.Fatalf("length %d", v)
	}
}

// A stream that delivers one byte at a time must still assemble whole
// frames (io.ReadFull semantics).
func TestReadHandlesFragmentedInput(t *testing.T) {
	var full bytes.Buffer
	if err := Encode(&full, Frame{Type: MsgHello, Payload: Hello{Role: RoleDatapath, Name: "datapath"}.Marshal()}); err != nil {
		t.Fatalf("encode: %v", err)
	}
	raw := full.Bytes()
	for chunk := 1; chunk <= len(raw); chunk++ {
		r := &oneByteReader{data: raw, chunk: chunk}
		got, err := Read(r)
		if err != nil {
			t.Fatalf("chunk=%d read: %v", chunk, err)
		}
		if got.Type != MsgHello {
			t.Fatalf("chunk=%d type %d", chunk, got.Type)
		}
	}
}

// Multiple frames back to back must decode without leftover desync.
func TestReadHandlesCoalescedFrames(t *testing.T) {
	var buf bytes.Buffer
	frames := []Frame{
		{Type: MsgFlowOpen, Payload: sampleFlowOpen().Marshal()},
		{Type: MsgData, Payload: Data{FlowID: 7, Direction: DirClientToOrigin, Bytes: []byte("abc")}.Marshal()},
		{Type: MsgFlowClose, Payload: FlowClose{FlowID: 7, Reason: ReasonEOF}.Marshal()},
	}
	for _, f := range frames {
		if err := Encode(&buf, f); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}
	for i, want := range frames {
		got, err := Read(&buf)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if got.Type != want.Type {
			t.Fatalf("frame %d type %d, want %d", i, got.Type, want.Type)
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("%d bytes left over", buf.Len())
	}
}

func TestReadRejectsBadMagic(t *testing.T) {
	junk := bytes.Repeat([]byte{'x'}, HeaderSize)
	if _, err := Read(bytes.NewReader(junk)); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("err %v, want ErrBadMagic", err)
	}
}

func TestReadRejectsVersionMismatch(t *testing.T) {
	raw := make([]byte, HeaderSize)
	copy(raw[0:4], "FLDP")
	binary.BigEndian.PutUint16(raw[4:6], 99) // future version
	if _, err := Read(bytes.NewReader(raw)); !errors.Is(err, ErrVersion) {
		t.Fatalf("err %v, want ErrVersion", err)
	}
}

func TestReadRejectsOversizePayload(t *testing.T) {
	raw := make([]byte, HeaderSize)
	copy(raw[0:4], "FLDP")
	binary.BigEndian.PutUint16(raw[4:6], Version)
	binary.BigEndian.PutUint32(raw[8:12], MaxPayload+1)
	if _, err := Read(bytes.NewReader(raw)); !errors.Is(err, ErrPayloadTooBig) {
		t.Fatalf("err %v, want ErrPayloadTooBig", err)
	}
}

func TestEncodeRejectsOversizePayload(t *testing.T) {
	err := Encode(io.Discard, Frame{Type: MsgData, Payload: make([]byte, MaxPayload+1)})
	if !errors.Is(err, ErrPayloadTooBig) {
		t.Fatalf("err %v, want ErrPayloadTooBig", err)
	}
}

func TestFlowOpenWireSizeAndRoundTrip(t *testing.T) {
	f := sampleFlowOpen()
	raw := f.Marshal()
	if len(raw) != FlowOpenSize {
		t.Fatalf("payload %d bytes, want %d", len(raw), FlowOpenSize)
	}
	got, err := ParseFlowOpen(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got != f {
		t.Fatalf("round trip mismatch: %+v != %+v", got, f)
	}
}

func TestDataFlowCloseRoundTrip(t *testing.T) {
	d := Data{FlowID: 42, Direction: DirOriginToClient, Bytes: []byte("secret-bytes")}
	back, err := ParseData(d.Marshal())
	if err != nil {
		t.Fatalf("parse data: %v", err)
	}
	if back.FlowID != d.FlowID || back.Direction != d.Direction || !bytes.Equal(back.Bytes, d.Bytes) {
		t.Fatalf("data mismatch: %+v", back)
	}

	fc := FlowClose{FlowID: 42, Reason: ReasonReset}
	backFC, err := ParseFlowClose(fc.Marshal())
	if err != nil {
		t.Fatalf("parse close: %v", err)
	}
	if backFC != fc {
		t.Fatalf("close mismatch: %+v", backFC)
	}
}

func TestEndpointAddrPortRoundTrip(t *testing.T) {
	v4 := netip.MustParseAddrPort("203.0.113.7:443")
	e4 := EndpointFromAddrPort(v4)
	if e4.Family != 4 || e4.Port != 443 {
		t.Fatalf("v4 endpoint %+v", e4)
	}
	if e4.AddrPort() != v4 {
		t.Fatalf("v4 back %v", e4.AddrPort())
	}

	v6 := netip.MustParseAddrPort("[2001:db8::1]:8080")
	e6 := EndpointFromAddrPort(v6)
	if e6.Family != 6 || e6.Port != 8080 {
		t.Fatalf("v6 endpoint %+v", e6)
	}
	if e6.AddrPort() != v6 {
		t.Fatalf("v6 back %v", e6.AddrPort())
	}
}

func TestHelloErrorMessages(t *testing.T) {
	h := Hello{Role: RoleService, Name: "flowlens-svc"}
	back, err := ParseHello(h.Marshal())
	if err != nil || back != h {
		t.Fatalf("hello %+v err %v", back, err)
	}

	e := ErrorMsg{Code: CodeVersionMismatch, Message: "version mismatch"}
	backE, err := ParseError(e.Marshal())
	if err != nil || backE != e {
		t.Fatalf("error %+v err %v", backE, err)
	}
}

func TestParseFlowOpenRejectsWrongSize(t *testing.T) {
	if _, err := ParseFlowOpen(make([]byte, FlowOpenSize-1)); err == nil {
		t.Fatal("want size error")
	}
}

// oneByteReader hands out at most `chunk` bytes per Read to exercise
// fragmentation paths.
type oneByteReader struct {
	data  []byte
	chunk int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := r.chunk
	if n > len(p) {
		n = len(p)
	}
	if n > len(r.data) {
		n = len(r.data)
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

func sampleFlowOpen() FlowOpen {
	var f FlowOpen
	f.FlowID = 0x0102030405060708
	f.Protocol = ProtoTCP
	f.Client = EndpointFromAddrPort(netip.MustParseAddrPort("192.0.2.10:51514"))
	f.Origin = EndpointFromAddrPort(netip.MustParseAddrPort("198.51.100.20:443"))
	return f
}
