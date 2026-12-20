// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package bypass

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
)

const bypassNICID tcpip.NICID = 1

type tcpBypassStack struct {
	ctx    context.Context
	cancel context.CancelFunc
	logf   logger.Logf
	tundev *tstun.Wrapper
	netMon *netmon.Monitor
	rules  *ruleManager

	ipstack *stack.Stack
	linkEP  *channel.Endpoint
	wg      sync.WaitGroup
}

func newTCPBypassStack(parentCtx context.Context, logf logger.Logf, tundev *tstun.Wrapper, netMon *netmon.Monitor, rules *ruleManager) (*tcpBypassStack, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		ClockResolution:    500 * time.Microsecond,
	})

	// Use CUBIC + SACK without RACK (matches Tailscale's Windows netstack tuning).
	cubic := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cubic)
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	recovery := tcpip.TCPRecovery(0)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery)

	const (
		minBuf = 4 << 10
		defBuf = 512 << 10
		maxBuf = 4 << 20
	)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{Min: minBuf, Default: defBuf, Max: maxBuf})
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{Min: minBuf, Default: defBuf, Max: maxBuf})

	mtu := uint32(tstun.DefaultTUNMTU())
	ep := channel.New(4096, mtu, "")
	if err := s.CreateNIC(bypassNICID, ep); err != nil {
		cancel()
		s.Close()
		return nil, fmt.Errorf("bypass tcp CreateNIC: %v", err)
	}
	if err := s.SetPromiscuousMode(bypassNICID, true); err != nil {
		cancel()
		s.Close()
		return nil, fmt.Errorf("bypass tcp SetPromiscuousMode: %v", err)
	}
	if err := s.SetSpoofing(bypassNICID, true); err != nil {
		cancel()
		s.Close()
		return nil, fmt.Errorf("bypass tcp SetSpoofing: %v", err)
	}

	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFromSlice(make([]byte, 4)), tcpip.MaskFromBytes(make([]byte, 4)))
	v6Sub, _ := tcpip.NewSubnet(tcpip.AddrFromSlice(make([]byte, 16)), tcpip.MaskFromBytes(make([]byte, 16)))
	s.SetRouteTable([]tcpip.Route{
		{Destination: v4Sub, NIC: bypassNICID},
		{Destination: v6Sub, NIC: bypassNICID},
	})

	tb := &tcpBypassStack{
		ctx:     ctx,
		cancel:  cancel,
		logf:    logf,
		tundev:  tundev,
		netMon:  netMon,
		rules:   rules,
		ipstack: s,
		linkEP:  ep,
	}

	fwd := tcp.NewForwarder(s, defBuf, 4096, tb.handleTCPForwarderRequest)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	tb.wg.Add(1)
	go tb.pumpOutboundToTun()
	return tb, nil
}

func (tb *tcpBypassStack) injectFromTun(raw []byte, ipVer uint8) {
	if len(raw) == 0 || tb.ctx.Err() != nil {
		return
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(cp),
	})
	var proto tcpip.NetworkProtocolNumber
	if ipVer == 4 {
		proto = header.IPv4ProtocolNumber
	} else {
		proto = header.IPv6ProtocolNumber
	}
	tb.linkEP.InjectInbound(proto, pb)
	pb.DecRef()
}

func (tb *tcpBypassStack) pumpOutboundToTun() {
	defer tb.wg.Done()
	for {
		pkt := tb.linkEP.ReadContext(tb.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		raw := v.AsSlice()
		if len(raw) > 0 {
			_ = tb.tundev.InjectInboundCopy(raw)
		}
		v.Release()
		pkt.DecRef()
	}
}

func (tb *tcpBypassStack) handleTCPForwarderRequest(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		r.Complete(true)
		return
	}
	dstIP = dstIP.Unmap()
	dst := netip.AddrPortFrom(dstIP, id.LocalPort)

	go func() {
		target := dst
		// Redirect TCP DNS to direct physical upstream DNS if targeted at Tailscale MagicDNS.
		if (dstIP == tsaddr.TailscaleServiceIP() || dstIP == tsaddr.TailscaleServiceIPv6()) && dst.Port() == 53 {
			servers := tb.rules.get().DNSServers()
			if len(servers) > 0 {
				target = servers[0]
			}
		}

		dialCtx, cancel := context.WithTimeout(tb.ctx, 10*time.Second)
		defer cancel()

		network := "tcp4"
		if target.Addr().Is6() {
			network = "tcp6"
		}
		d := netns.FromDialer(tb.logf, tb.netMon, &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		})
		remoteConn, err := d.DialContext(dialCtx, network, target.String())
		if err != nil {
			tb.logf("[v1] bypass: tcp dial %s failed: %v", target, err)
			r.Complete(true)
			return
		}
		if tc, ok := remoteConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}

		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			_ = remoteConn.Close()
			r.Complete(true)
			return
		}
		r.Complete(false)

		ep.SocketOptions().SetKeepAlive(true)
		localConn := gonet.NewTCPConn(&wq, ep)
		defer localConn.Close()
		defer remoteConn.Close()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(remoteConn, localConn)
			if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		_, _ = io.Copy(localConn, remoteConn)
		_ = localConn.CloseWrite()
		wg.Wait()
	}()
}

func (tb *tcpBypassStack) Close() {
	tb.cancel()
	tb.linkEP.Close()
	tb.ipstack.Close()
	tb.wg.Wait()
}
