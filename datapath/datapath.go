//go:build linux || darwin

// The gVisor-backed data plane: raw IP packets come in over the TUN,
// a netstack terminates arbitrary-port TCP flows through tcp.Forwarder,
// each flow is dialed out to the real origin (marked/bound so it can
// never re-enter the TUN) and mirrored to the Rust service over FLDP.
//
// Spec complete-optional-scope, tasks 3+4Go: this file owns stack
// assembly, the per-flow pumps and the IPC link; platform-specific
// pieces (socket marks, route takeover, main) live next to it.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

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
	stack  *stack.Stack
	link   *channel.Endpoint
	dev    tunDevice
	ipc    *ipcLink
	stats  *Stats
	nextID atomic.Uint64
	logf   func(format string, args ...any)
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
			// Handshake failed client-side: RST and forget.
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
	origin := id.Remote // Remote = destination of the client's SYN = the real origin

	dp.stats.TCPForwarded.Add(1)
	if err := dp.ipc.sendFlowOpen(ipc.FlowOpen{
		FlowID:   flowID,
		Protocol: ipc.ProtoTCP,
		Client:   ipc.EndpointFromAddrPort(id.Local),
		Origin:   ipc.EndpointFromAddrPort(origin),
	}); err != nil {
		dp.logf("flow %d: ipc FLOW_OPEN failed: %v", flowID, err)
		ep.Close()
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
		var rst *tcpip.ErrConnectionReset
		if errors.As(closeErr, &rst) {
			reason = ipc.ReasonReset
		}
	case closeEOF:
		reason = ipc.ReasonEOF
	}
	if err := dp.ipc.sendFlowClose(flowID, reason); err != nil {
		dp.logf("flow %d: ipc FLOW_CLOSE failed: %v", flowID, err)
	}
}

// pumpEpToConn copies endpoint data (client -> origin) to the socket.
// A client FIN surfaces as ErrClosedForReceive once the receive queue
// drains; that half-closes the origin's write side so the origin still
// gets EOF after any queued bytes flush.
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
				halfCloseWrite(conn)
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
		if err := writeFull(conn, sb.Bytes()); err != nil {
			return false, err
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
	var e *tcpip.ErrClosedForSend
	return errors.As(err, &e)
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
		var sb bytes.Buffer
		_, _ = pkt.Data().ReadTo(&sb, false)
		pkt.DecRef()
		if sb.Len() == 0 {
			continue
		}
		if _, err := dp.dev.Write([][]byte{sb.Bytes()}, 0); err != nil {
			if ctx.Err() != nil {
				return
			}
			dp.logf("tun write: %v", err)
			return
		}
	}
}
