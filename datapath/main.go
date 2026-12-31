//go:build linux || darwin

// Command flowlens-datapath is the Go user-space data plane for FlowLens
// (ADR 0013, spec complete-optional-scope task 4Go). It creates a TUN
// virtual NIC, runs gVisor netstack as a transparent proxy (terminating
// TCP for arbitrary destination ports and dialing the real origin),
// takes over the default route with an anti-loop bypass, and streams
// per-flow byte streams + five-tuple metadata to the Rust service over
// the FLDP Unix socket.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"flowlens-datapath/ipc"

	wtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const helloTimeout = 5 * time.Second

func main() {
	socket := flag.String("socket", "", "FLDP unix socket path (required)")
	tun := flag.String("tun", "flowlens0", "TUN device name")
	mtu := flag.Int("mtu", 1500, "TUN device MTU")
	flag.Parse()
	if *socket == "" {
		fmt.Fprintln(os.Stderr, "flowlens-datapath: -socket is required")
		flag.Usage()
		os.Exit(2)
	}

	if err := runMain(*socket, *tun, *mtu); err != nil {
		log.Fatalf("flowlens-datapath: %v", err)
	}
}

func runMain(socketPath, tunName string, mtu int) error {
	// 1. TUN device.
	dev, err := wtun.CreateTUN(tunName, mtu)
	if err != nil {
		return fmt.Errorf("create TUN %q: %w", tunName, err)
	}
	defer dev.Close()
	actualName, err := dev.Name()
	if err != nil || actualName == "" {
		actualName = tunName
	}
	if err := bringUpTun(actualName); err != nil {
		return fmt.Errorf("bring up TUN: %w", err)
	}
	log.Printf("TUN %q is up (MTU %d)", actualName, mtu)

	// 2. IPC handshake with the Rust service before any traffic flows.
	link, err := dialIPC(socketPath)
	if err != nil {
		return err
	}
	serviceGone := make(chan error, 1)

	// 3. Stack + pumps. Route takeover happens last so no packet enters
	//    the TUN before someone is reading it.
	linkEP := channel.New(linkQueueLen, uint32(mtu), "")
	dp := &dataPlane{
		link:  linkEP,
		dev:   dev,
		ipc:   link,
		stats: &Stats{},
		logf:  log.Printf,
	}
	go readServiceFrames(link, dp, serviceGone)
	s := newStack(linkEP)
	fwd := dp.newTCPForwarder(s)
	// Wrap the forwarder handler: HandlePacket silently declines (returns
	// false) on bad checksum / non-SYN segments and the stack then RSTs
	// by default. Logging every verdict shows whether client SYNs are
	// even reaching the forwarder.
	fwdHandler := fwd.HandlePacket
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		handled := fwdHandler(id, pkt)
		dp.logf("tcp handler: %v->%v handled=%v", id.Remote, id.Local, handled)
		return handled
	})

	ctx, cancel := context.WithCancel(context.Background())
	var pumps sync.WaitGroup
	pumps.Add(2)
	go func() { defer pumps.Done(); dp.pumpInbound(ctx) }()
	go func() { defer pumps.Done(); dp.pumpOutbound(ctx) }()
	// Non-zero gVisor counters every 5s: silent in-stack drops become
	// visible in the service log when the e2e curl times out.
	go dumpStatsLoop(ctx, s, 5*time.Second, dp.logf)

	// 4. Default-route takeover (platform specific, anti-loop included).
	restoreRoutes, err := installRoutes(actualName)
	if err != nil {
		cancel()
		pumps.Wait()
		return fmt.Errorf("route takeover: %w", err)
	}
	log.Printf("default route now points at %q (anti-loop bypass active)", actualName)

	// 5. Wait for SIGINT/SIGTERM or a dead IPC link, then unwind in the
	//    reverse order: routes first (traffic stops entering the TUN),
	//    then the pumps, the device and the socket.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("received %v, shutting down", sig)
	case err := <-serviceGone:
		log.Printf("service link closed: %v, shutting down", err)
	}
	restoreRoutes()
	cancel()
	// Closing the device unblocks the inbound pump's Read; the outbound
	// pump exits on ctx.
	_ = dev.Close()
	pumps.Wait()
	return nil
}

// dialIPC connects to the service socket and completes the FLDP
// handshake: datapath HELLO -> service HELLO_ACK (or ERROR).
func dialIPC(socketPath string) (*ipcLink, error) {
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("dial IPC %s: %w", socketPath, err)
	}
	link := &ipcLink{conn: conn}
	if err := link.send(ipc.Frame{
		Type:    ipc.MsgHello,
		Payload: ipc.Hello{Role: ipc.RoleDatapath, Name: "flowlens-datapath"}.Marshal(),
	}); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send HELLO: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(helloTimeout))
	frame, err := ipc.Read(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("handshake read: %w", err)
	}
	switch frame.Type {
	case ipc.MsgHelloAck:
		ack, err := ipc.ParseHelloAck(frame.Payload)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("bad HELLO_ACK: %w", err)
		}
		if ack.Status != 0 {
			conn.Close()
			return nil, fmt.Errorf("handshake rejected (status %d)", ack.Status)
		}
	case ipc.MsgError:
		msg, _ := ipc.ParseError(frame.Payload)
		conn.Close()
		return nil, fmt.Errorf("handshake error %d: %s", msg.Code, msg.Message)
	default:
		conn.Close()
		return nil, fmt.Errorf("unexpected handshake frame type %d", frame.Type)
	}
	_ = conn.SetReadDeadline(time.Time{})
	log.Printf("IPC handshake complete (%s)", socketPath)
	return link, nil
}

// readServiceFrames reads the service side of the socket: DATA(o→c) and
// FLOW_CLOSE frames route to their flow's inbound channel (tunnel-mode
// TLS flows), ERROR means the capture pipeline is gone so the main
// goroutine shuts everything down.
func readServiceFrames(link *ipcLink, dp *dataPlane, gone chan<- error) {
	for {
		frame, err := ipc.Read(link.conn)
		if err != nil {
			gone <- fmt.Errorf("read frame: %w", err)
			return
		}
		switch frame.Type {
		case ipc.MsgError:
			msg, _ := ipc.ParseError(frame.Payload)
			gone <- fmt.Errorf("service ERROR %d: %s", msg.Code, msg.Message)
			return
		case ipc.MsgData:
			d, derr := ipc.ParseData(frame.Payload)
			if derr != nil {
				gone <- fmt.Errorf("bad DATA frame: %w", derr)
				return
			}
			dp.deliver(frame, d.FlowID)
		case ipc.MsgFlowClose:
			fc, ferr := ipc.ParseFlowClose(frame.Payload)
			if ferr != nil {
				gone <- fmt.Errorf("bad FLOW_CLOSE frame: %w", ferr)
				return
			}
			dp.deliver(frame, fc.FlowID)
		default:
			log.Printf("ignoring unexpected service frame type %d", frame.Type)
		}
	}
}

// run executes a system command and wraps any failure with its output.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s",
			name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
