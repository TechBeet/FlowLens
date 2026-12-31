//go:build linux || darwin

// The gVisor-backed data plane: raw IP packets come in over the TUN,
// a netstack terminates arbitrary-port TCP flows through tcp.Forwarder,
// each flow is classified on its first client bytes — TLS records are
// tunneled to the Rust service (which terminates TLS via the MITM
// listener, no origin dial here), plaintext is dialed out to the real
// origin (marked/bound so it can never re-enter the TUN) and mirrored
// to the service over FLDP.
//
// Spec complete-optional-scope, tasks 3+4Go+5: this file owns stack
// assembly, the per-flow pumps, flow classification and the IPC link;
// platform-specific pieces (socket marks, route takeover, main) live
// next to it.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"flowlens-datapath/ipc"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID           = tcpip.NICID(1)
	maxInFlightSYNs = 1024
	ioBufferSize    = 64 << 10
	linkQueueLen    = 1024

	// virtioNetHdrLen is sizeof(struct virtio_net_hdr); the TUN was opened
	// with IFF_VNET_HDR, so every Write must carry this prefix and pass it
	// as the offset argument (wireguard-go's handleGRO rejects smaller).
	virtioNetHdrLen = 12
)

// tunDevice is the slice of the wireguard-go tun.Device this plane
// uses; kept narrow so tests can fake the device.
type tunDevice interface {
	Read(bufs [][]byte, sizes []int, offset int) (int, error)
	Write(bufs [][]byte, offset int) (int, error)
	BatchSize() int
	Close() error
}

// ipcLink serializes FLDP frames onto the shared Unix socket. One mutex
// covers every sender because a frame must never interleave with
// another on the wire.
type ipcLink struct {
	conn net.Conn
	mu   sync.Mutex
}

func (l *ipcLink) send(f ipc.Frame) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return ipc.Encode(l.conn, f)
}

func (l *ipcLink) sendFlowOpen(f ipc.FlowOpen) error {
	return l.send(ipc.Frame{Type: ipc.MsgFlowOpen, Payload: f.Marshal()})
}

func (l *ipcLink) sendData(flowID uint64, direction uint8, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	return l.send(ipc.Frame{Type: ipc.MsgData, Payload: ipc.Data{
		FlowID:    flowID,
		Direction: direction,
		Bytes:     payload,
	}.Marshal()})
}

func (l *ipcLink) sendFlowClose(flowID uint64, reason uint8) error {
	return l.send(ipc.Frame{Type: ipc.MsgFlowClose, Payload: ipc.FlowClose{
		FlowID: flowID,
		Reason: reason,
	}.Marshal()})
}

// dataPlane ties the netstack, the TUN device and the IPC link together.
type dataPlane struct {
	stack     *stack.Stack
	link      *channel.Endpoint
	dev       tunDevice
	ipc       *ipcLink
	stats     *Stats
	nextID    atomic.Uint64
	rxLogged  atomic.Bool
	synLogged atomic.Bool
	logf      func(format string, args ...any)

	// Per-flow channels carrying service → datapath frames (DATA o→c and
	// FLOW_CLOSE for tunnel-mode TLS flows). Guarded by inboundMu.
	inboundMu sync.Mutex
	inbound   map[uint64]chan ipc.Frame
}

// registerFlow arms the service-frame receiver for one flow. The returned
// channel is closed by unregisterFlow, which also drops the routing entry.
func (dp *dataPlane) registerFlow(flowID uint64) <-chan ipc.Frame {
	ch := make(chan ipc.Frame, 16)
	dp.inboundMu.Lock()
	defer dp.inboundMu.Unlock()
	if dp.inbound == nil {
		dp.inbound = make(map[uint64]chan ipc.Frame)
	}
	dp.inbound[flowID] = ch
	return ch
}

func (dp *dataPlane) unregisterFlow(flowID uint64) {
	dp.inboundMu.Lock()
	defer dp.inboundMu.Unlock()
	if ch, ok := dp.inbound[flowID]; ok {
		delete(dp.inbound, flowID)
		close(ch)
	}
}

// deliver routes a service DATA/FLOW_CLOSE frame to its flow. Frames for
// unknown flows (raced with a local close) are dropped.
func (dp *dataPlane) deliver(frame ipc.Frame, flowID uint64) {
	dp.inboundMu.Lock()
	ch := dp.inbound[flowID]
	dp.inboundMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- frame:
	default:
		// Receiver is gone or backed up beyond 16 frames; the flow will be
		// torn down by its own timeout/error path.
		dp.logf("flow %d: inbound frame dropped (channel full/closed)", flowID)
	}
}

// dumpStatsLoop logs every non-zero counter in the gVisor stats tree
// every interval. When curl times out with zero reply bytes these lines
// show where the stack dropped the SYN (checksum, malformed header,
// disabled NIC, ...) without needing a debugger on the runner.
func dumpStatsLoop(ctx context.Context, s *stack.Stack, interval time.Duration, logf func(string, ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st := s.Stats()
			var out []string
			// Root must be addressable: StatCounter.Value() has a pointer
			// receiver, so every CanAddr check below depends on it.
			walkStatCounter(reflect.ValueOf(&st).Elem(), "", &out)
			if len(out) > 0 {
				logf("stack stats: %v", out)
			}
		}
	}
}

// walkStatCounter depth-first collects non-zero counters as path=value.
// StatCounter leaves expose Value() uint64 on their address; plain
// integers are included too so nested multicounter fields show up.
func walkStatCounter(v reflect.Value, prefix string, out *[]string) {
	// StatCounter is a struct leaf whose Value() lives on the address:
	// check for that BEFORE recursing into fields, otherwise the only
	// field is unexported and every counter reads as zero.
	if v.CanAddr() {
		if m := v.Addr().MethodByName("Value"); m.IsValid() {
			res := m.Call(nil)
			if len(res) == 1 && res[0].Kind() == reflect.Uint64 && res[0].Uint() > 0 {
				*out = append(*out, fmt.Sprintf("%s=%d", prefix, res[0].Uint()))
			}
			return
		}
	}
	switch v.Kind() {
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			if t.Field(i).PkgPath != "" {
				continue // unexported
			}
			name := t.Field(i).Name
			if prefix == "" {
				walkStatCounter(v.Field(i), name, out)
			} else {
				walkStatCounter(v.Field(i), prefix+"."+name, out)
			}
		}
	case reflect.Ptr:
		if !v.IsNil() {
			walkStatCounter(v.Elem(), prefix, out)
		}
	default:
		if v.CanUint() && v.Uint() > 0 {
			*out = append(*out, fmt.Sprintf("%s=%d", prefix, v.Uint()))
		} else if v.CanInt() && v.Int() > 0 {
			*out = append(*out, fmt.Sprintf("%s=%d", prefix, v.Int()))
		}
	}
}

// newStack builds the netstack: IPv4 + IPv6 with TCP transport only.
// The inbound pump has already dropped UDP/ICMP/other by policy, so no
// other transport protocol handler is registered.
func newStack(link *channel.Endpoint) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	_ = s.CreateNIC(nicID, link)
	// Forwarder mode: no local addresses are bound; spoofing lets SYN-ACKs
	// carry the origin's address back to the real client.
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	// Catch-all egress so replies toward any client address leave via the
	// single NIC (into the TUN) instead of failing route lookup.
	s.SetRouteTable([]tcpip.Route{
		{Destination: netip.MustParsePrefix("0.0.0.0/0"), NIC: nicID},
		{Destination: netip.MustParsePrefix("::/0"), NIC: nicID},
	})
	return s
}

// newTCPForwarder terminates every inbound TCP flow and hands the
// established endpoint to handleFlow.
func (dp *dataPlane) newTCPForwarder(s *stack.Stack) *tcp.Forwarder {
	return tcp.NewForwarder(s, 0 /* default rcvWnd */, maxInFlightSYNs, func(req *tcp.ForwarderRequest) {
		id := req.ID()
		var q waiter.Queue
		ep, terr := req.CreateEndpoint(&q)
		if terr != nil {
			// Handshake failed before the SYN-ACK exchange (reply-route
			// lookup or passive handshake setup): RST and forget. Log the
			// tcpip.Error so CI can see WHY the client never completes.
			dp.logf("forwarder: CreateEndpoint %v -> %v failed: %v", id.Remote, id.Local, terr)
			req.Complete(true)
			return
		}
		req.Complete(false)
		go dp.handleFlow(ep, &q, id)
	})
}

// handleFlow dials the real origin (marked/bound to bypass the TUN),
// announces the flow over IPC and pumps both directions until either
// side ends.
func (dp *dataPlane) handleFlow(ep tcpip.Endpoint, q *waiter.Queue, id stack.TransportEndpointID) {
	flowID := dp.nextID.Add(1)
	// gvisor's TransportEndpointID is stack-perspective: Local = the SYN's
	// destination (the real origin), Remote = its source (the local client).
	origin := id.Local

	dp.stats.TCPForwarded.Add(1)
	if err := dp.ipc.sendFlowOpen(ipc.FlowOpen{
		FlowID:   flowID,
		Protocol: ipc.ProtoTCP,
		Client:   ipc.EndpointFromAddrPort(id.Remote),
		Origin:   ipc.EndpointFromAddrPort(origin),
	}); err != nil {
		dp.logf("flow %d: ipc FLOW_OPEN failed: %v", flowID, err)
		ep.Close()
		return
	}
	frames := dp.registerFlow(flowID)
	defer dp.unregisterFlow(flowID)
	dp.logf("flow %d: open %v -> %v", flowID, id.Remote, origin)

	// Classify on the first client bytes: TLS record → tunnel mode (the
	// service terminates TLS via the MITM listener, the datapath never
	// dials the origin), anything else → plaintext with a real dial.
	first, gotFirst, err := readFirstClientData(ep, q, firstDataTimeout)
	if err != nil {
		dp.logf("flow %d: first client read failed: %v", flowID, err)
		_ = dp.ipc.sendFlowClose(flowID, ipc.ReasonError)
		ep.Close()
		return
	}
	if gotFirst && looksLikeTLS(first) {
		dp.logf("flow %d: tls tunnel mode (%d first bytes)", flowID, len(first))
		dp.handleTunnelFlow(flowID, ep, q, first, frames)
		return
	}

	conn, err := dialOrigin(origin)
	if err != nil {
		dp.logf("flow %d: dial %v failed: %v", flowID, origin, err)
		_ = dp.ipc.sendFlowClose(flowID, ipc.ReasonError)
		ep.Close()
		return
	}
	defer conn.Close()
	defer ep.Close()

	// The classified first chunk was read above: mirror it and forward it
	// to the origin here (the pumps below only handle subsequent bytes).
	if gotFirst && len(first) > 0 {
		if err := dp.ipc.sendData(flowID, ipc.DirClientToOrigin, first); err != nil {
			dp.logf("flow %d: ipc DATA (first c->o) failed: %v", flowID, err)
		}
		if err := writeFull(conn, first); err != nil {
			dp.logf("flow %d: first origin write failed: %v", flowID, err)
			_ = dp.ipc.sendFlowClose(flowID, ipc.ReasonError)
			return
		}
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		closeErr error
		closeEOF bool
	)
	record := func(err error, eof bool) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil && closeErr == nil {
			closeErr = err
		}
		if eof {
			closeEOF = true
		}
	}

	wg.Add(2)
	go func() { // client (TUN) -> origin
		defer wg.Done()
		eof, err := dp.pumpEpToConn(flowID, ep, q, conn)
		record(err, eof)
	}()
	go func() { // origin -> client (TUN)
		defer wg.Done()
		eof, err := dp.pumpConnToEp(flowID, conn, ep, q)
		record(err, eof)
	}()
	wg.Wait()

	reason := uint8(ipc.ReasonNormal)
	switch {
	case closeErr != nil:
		reason = ipc.ReasonError
		// gVisor's tcpip errors intentionally do not implement error, so
		// errors.As needs an interface target; narrow to the concrete type
		// afterwards (the same pattern isPeerEOF uses).
		var te tcpip.Error
		if errors.As(closeErr, &te) {
			if _, ok := te.(*tcpip.ErrConnectionReset); ok {
				reason = ipc.ReasonReset
			}
		}
	case closeEOF:
		reason = ipc.ReasonEOF
	}
	if err := dp.ipc.sendFlowClose(flowID, reason); err != nil {
		dp.logf("flow %d: ipc FLOW_CLOSE failed: %v", flowID, err)
	}
}

// handleTunnelFlow runs a TLS flow in tunnel mode: client bytes are only
// mirrored to the service (which feeds them to the MITM listener), and
// origin-direction bytes come back from the service as DATA(o→c) frames
// written into the client endpoint. The datapath never dials the origin.
func (dp *dataPlane) handleTunnelFlow(
	flowID uint64,
	ep tcpip.Endpoint,
	q *waiter.Queue,
	first []byte,
	frames <-chan ipc.Frame,
) {
	defer ep.Close()

	if len(first) > 0 {
		if err := dp.ipc.sendData(flowID, ipc.DirClientToOrigin, first); err != nil {
			dp.logf("flow %d: ipc DATA (tunnel first c->o) failed: %v", flowID, err)
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // client -> service (mirror only; no origin connection)
		defer wg.Done()
		eof, err := dp.pumpEpToConn(flowID, ep, q, nil)
		reason := uint8(ipc.ReasonNormal)
		switch {
		case err != nil:
			reason = ipc.ReasonError
			// tcpip errors are not Go errors; errors.As needs an
			// interface target, then narrow to the concrete type.
			var te tcpip.Error
			if errors.As(err, &te) {
				if _, ok := te.(*tcpip.ErrConnectionReset); ok {
					reason = ipc.ReasonReset
				}
			}
		case eof:
			reason = ipc.ReasonEOF
		}
		// Client side is done: tell the service to close its MITM tunnel.
		if serr := dp.ipc.sendFlowClose(flowID, reason); serr != nil {
			dp.logf("flow %d: ipc FLOW_CLOSE failed: %v", flowID, serr)
		}
	}()
	go func() { // service -> client (DATA o→c / FLOW_CLOSE)
		defer wg.Done()
		we, wake := waiter.NewChannelEntry(waiter.EventOut | waiter.EventHUp | waiter.EventErr)
		q.EventRegister(&we)
		defer q.EventUnregister(&we)
		for frame := range frames {
			switch frame.Type {
			case ipc.MsgData:
				d, derr := ipc.ParseData(frame.Payload)
				if derr != nil {
					dp.logf("flow %d: bad DATA frame: %v", flowID, derr)
					return
				}
				if d.Direction != ipc.DirOriginToClient || len(d.Bytes) == 0 {
					continue
				}
				if werr := writeEp(ep, wake, d.Bytes); werr != nil && !isClosedForSend(werr) {
					dp.logf("flow %d: client write failed: %v", flowID, werr)
					return
				}
			case ipc.MsgFlowClose:
				// The service finished the MITM side: half-close the
				// client's write direction so it sees the server's EOF.
				if serr := ep.Shutdown(tcpip.ShutdownWrite); serr != nil {
					dp.logf("flow %d: client shutdown failed: %v", flowID, serr)
				}
				return
			}
		}
		// Channel closed by unregister (peer gone): make sure the client
		// does not hang waiting for more server bytes.
		_ = ep.Shutdown(tcpip.ShutdownWrite)
	}()
	wg.Wait()
}

// firstDataTimeout bounds how long classification waits for the client's
// first bytes. After it fires the flow is treated as plaintext (dial the
// origin) so a silent client still gets its connection established.
const firstDataTimeout = 5 * time.Second

// readFirstClientData waits for the client's first bytes (up to timeout)
// and returns them for classification. It accumulates until at least two
// bytes are available — a single byte cannot be told apart from a TLS
// record header split mid-way. ok=false means no usable data (timeout or
// immediate peer EOF); the caller then falls back to plaintext dialing.
func readFirstClientData(ep tcpip.Endpoint, q *waiter.Queue, timeout time.Duration) (data []byte, ok bool, err error) {
	we, wake := waiter.NewChannelEntry(waiter.EventIn | waiter.EventHUp | waiter.EventErr)
	q.EventRegister(&we)
	defer q.EventUnregister(&we)

	deadline := time.After(timeout)
	var sb bytes.Buffer
	for {
		sb.Reset()
		res, rerr := ep.Read(&sb, tcpip.ReadOptions{})
		if rerr == nil && res.Count > 0 {
			data = append(data[:0], sb.Bytes()...)
			if len(data) >= 2 {
				return data, true, nil
			}
			// Single byte: wait briefly for the rest of the header.
			select {
			case <-wake:
				continue
			case <-time.After(500 * time.Millisecond):
				return data, true, nil
			}
		}
		if rerr != nil && isWouldBlock(rerr) {
			select {
			case <-wake:
				continue
			case <-deadline:
				return nil, false, nil
			}
		}
		if rerr != nil && isPeerEOF(rerr) {
			// Client closed before saying anything: no data to classify.
			return nil, false, nil
		}
		if rerr != nil {
			return nil, false, fmt.Errorf("tcp read: %s", rerr)
		}
		if res.Count == 0 {
			select {
			case <-wake:
				continue
			case <-deadline:
				return nil, false, nil
			}
		}
	}
}

// looksLikeTLS reports whether the client's first bytes are a TLS record:
// content type handshake/change_cipher_spec/alert/application_data with a
// 0x03 major version. Plaintext HTTP never starts that way. The rule is
// mirrored exactly in the Rust service (flowlens-core tun::looks_like_tls)
// so both sides classify the same flow identically.
func looksLikeTLS(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	switch b[0] {
	case 0x14, 0x15, 0x16, 0x17:
		return b[1] == 0x03
	default:
		return false
	}
}

// pumpEpToConn copies endpoint data (client -> origin) to the socket.
// A client FIN surfaces as ErrClosedForReceive once the receive queue
// drains; that half-closes the origin's write side so the origin still
// gets EOF after any queued bytes flush. A nil conn means tunnel mode:
// bytes are only mirrored to the service (no origin connection exists).
func (dp *dataPlane) pumpEpToConn(flowID uint64, ep tcpip.Endpoint, q *waiter.Queue, conn net.Conn) (bool, error) {
	we, wake := waiter.NewChannelEntry(waiter.EventIn | waiter.EventHUp | waiter.EventErr)
	q.EventRegister(&we)
	defer q.EventUnregister(&we)

	var sb bytes.Buffer
	for {
		sb.Reset()
		res, err := ep.Read(&sb, tcpip.ReadOptions{})
		if err != nil {
			if isWouldBlock(err) {
				<-wake
				continue
			}
			if isPeerEOF(err) {
				if conn != nil {
					halfCloseWrite(conn)
				}
				return true, nil
			}
			// tcpip.Error only implements fmt.Stringer, not error.
			return false, fmt.Errorf("tcp read: %s", err)
		}
		if res.Count == 0 {
			<-wake
			continue
		}
		if err := dp.ipc.sendData(flowID, ipc.DirClientToOrigin, sb.Bytes()); err != nil {
			dp.logf("flow %d: ipc DATA (c->o) failed: %v", flowID, err)
		}
		if conn != nil {
			if err := writeFull(conn, sb.Bytes()); err != nil {
				return false, err
			}
		}
	}
}

// pumpConnToEp copies origin data (origin -> client) into the endpoint.
// Origin EOF half-closes the client's write side; queued data keeps
// draining over the TUN until gVisor has delivered it all.
func (dp *dataPlane) pumpConnToEp(flowID uint64, conn net.Conn, ep tcpip.Endpoint, q *waiter.Queue) (bool, error) {
	we, wake := waiter.NewChannelEntry(waiter.EventOut | waiter.EventHUp | waiter.EventErr)
	q.EventRegister(&we)
	defer q.EventUnregister(&we)

	buf := make([]byte, ioBufferSize)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if err := dp.ipc.sendData(flowID, ipc.DirOriginToClient, buf[:n]); err != nil {
				dp.logf("flow %d: ipc DATA (o->c) failed: %v", flowID, err)
			}
			if werr := writeEp(ep, wake, buf[:n]); werr != nil {
				if isClosedForSend(werr) {
					// Client already shut its read side; nothing left to do.
					return true, nil
				}
				return false, werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if serr := ep.Shutdown(tcpip.ShutdownWrite); serr != nil {
					dp.logf("flow %d: client shutdown failed: %v", flowID, serr)
				}
				return true, nil
			}
			return false, err
		}
	}
}

// writeEp writes the whole slice into the endpoint, parking on
// writability whenever the send buffer is full.
func writeEp(ep tcpip.Endpoint, wake <-chan struct{}, data []byte) error {
	r := bytes.NewReader(data)
	for r.Len() > 0 {
		_, err := ep.Write(r, tcpip.WriteOptions{})
		switch {
		case err == nil:
			continue
		case isWouldBlock(err):
			<-wake
		default:
			// tcpip.Error only implements fmt.Stringer, not error.
			return fmt.Errorf("tcp write: %s", err)
		}
	}
	return nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func halfCloseWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

func isWouldBlock(err tcpip.Error) bool {
	_, ok := err.(*tcpip.ErrWouldBlock)
	return ok
}

// isPeerEOF reports the endpoint-side equivalent of io.EOF: the client
// sent FIN and the receive queue is drained.
func isPeerEOF(err tcpip.Error) bool {
	_, ok := err.(*tcpip.ErrClosedForReceive)
	return ok
}

func isClosedForSend(err error) bool {
	var te tcpip.Error
	if !errors.As(err, &te) {
		return false
	}
	_, ok := te.(*tcpip.ErrClosedForSend)
	return ok
}

// pumpInbound reads raw IP packets from the TUN, applies the v1 policy
// (TCP in, UDP/ICMP/other dropped and counted) and injects the rest.
func (dp *dataPlane) pumpInbound(ctx context.Context) {
	batch := dp.dev.BatchSize()
	if batch < 1 {
		batch = 1
	}
	bufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 64<<10)
	}
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := dp.dev.Read(bufs, sizes, 0)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			dp.logf("tun read: %v", err)
			return
		}
		for i := 0; i < n; i++ {
			raw := bufs[i][:sizes[i]]
			if !dp.rxLogged.Swap(true) {
				dp.logf("tun rx: first packet %d bytes ipver=%d", sizes[i], raw[0]>>4)
			}
			// One line for the first IPv4 TCP segment (curl's SYN): proves
			// client SYNs reach the inject path, not just IPv6 noise.
			if raw[0]>>4 == 4 && len(raw) > 20 && raw[9] == 6 && dp.synLogged.CompareAndSwap(false, true) {
				dp.logf("tun rx: first ipv4 tcp segment %d bytes", len(raw))
			}
			if dp.stats.ClassifyInbound(raw) != VerdictInject {
				continue
			}
			proto := header.IPv4ProtocolNumber
			if raw[0]>>4 == 6 {
				proto = header.IPv6ProtocolNumber
			}
			// MakeWithData copies, so the reusable TUN read buffer is safe.
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			dp.link.InjectInbound(proto, pkt)
		}
	}
}

// pumpOutbound drains the stack's outbound queue back into the TUN.
// Destinations are real client addresses on this host, so the kernel
// delivers them locally and they never re-enter the stack.
func (dp *dataPlane) pumpOutbound(ctx context.Context) {
	for {
		pkt := dp.link.ReadContext(ctx)
		if pkt == nil {
			return
		}
		// ToView() copies headerOffset..end, i.e. the pushed IP/TCP headers
		// PLUS payload. pkt.Data() only spans the payload (dataOffset skips
		// headers) and would drop header-only segments such as SYN-ACK/RST
		// (zero payload -> silently discarded, client hangs forever).
		view := pkt.ToView()
		pkt.DecRef()
		if view.Size() == 0 {
			view.Release()
			continue
		}
		// wireguard-go's tun opened with IFF_VNET_HDR: Write demands
		// offset >= virtioNetHdrLen(12) with a 12-byte virtio_net_hdr
		// prefix (all-zero = no offload); offset=0 fails "invalid offset"
		// and tears down this pump, blackholing every later segment.
		wbuf := make([]byte, virtioNetHdrLen+view.Size())
		copy(wbuf[virtioNetHdrLen:], view.AsSlice())
		view.Release()
		_, err := dp.dev.Write([][]byte{wbuf}, virtioNetHdrLen)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			dp.logf("tun write: %v", err)
			return
		}
	}
}
