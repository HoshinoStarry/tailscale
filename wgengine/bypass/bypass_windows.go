// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package bypass

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

type tcpFlowKey struct {
	src netip.AddrPort
	dst netip.AddrPort
}

type flowDecision struct {
	bypass    bool
	expiresAt time.Time
}

// Router implements mihomo-style process-based split-tunneling inside tailscaled
// on Windows. Packets from matched processes (e.g. NetEase UU Remote / GameViewer)
// are intercepted before WireGuard encryption and sent out directly through the
// physical default network interface via tailscaled's WFP-permitted sockets.
type Router struct {
	ctx    context.Context
	cancel context.CancelFunc
	logf   logger.Logf
	tundev *tstun.Wrapper
	netMon *netmon.Monitor

	rules  *ruleManager
	finder *processFinder
	tcp    *tcpBypassStack
	udp    *udpNAT

	tcpMu    sync.RWMutex
	tcpFlows map[tcpFlowKey]flowDecision

	udpMu    sync.RWMutex
	udpPorts map[netip.AddrPort]flowDecision
}

// New creates and starts a Windows process-based bypass router attached to tundev.
func New(parentCtx context.Context, logf logger.Logf, tundev *tstun.Wrapper, netMon *netmon.Monitor) (*Router, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	rules := newRuleManager(logf)
	tcpStack, err := newTCPBypassStack(ctx, logf, tundev, netMon, rules)
	if err != nil {
		cancel()
		return nil, err
	}
	udpStack := newUDPNAT(ctx, logf, tundev, netMon, rules)

	r := &Router{
		ctx:      ctx,
		cancel:   cancel,
		logf:     logf,
		tundev:   tundev,
		netMon:   netMon,
		rules:    rules,
		finder:   newProcessFinder(),
		tcp:      tcpStack,
		udp:      udpStack,
		tcpFlows: make(map[tcpFlowKey]flowDecision, 256),
		udpPorts: make(map[netip.AddrPort]flowDecision, 256),
	}

	go r.maintenanceLoop()
	logf("bypass: Windows process split-tunnel router active (rules=%s)", rules.filePath)
	return r, nil
}

func (r *Router) maintenanceLoop() {
	reloadTick := time.NewTicker(3 * time.Second)
	gcTick := time.NewTicker(30 * time.Second)
	defer reloadTick.Stop()
	defer gcTick.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-reloadTick.C:
			if r.rules.reload() {
				// Clear negative caches so newly added rules apply immediately.
				r.clearNegativeCaches()
			}
		case <-gcTick.C:
			r.gcCaches()
		}
	}
}

func (r *Router) clearNegativeCaches() {
	r.tcpMu.Lock()
	for k, v := range r.tcpFlows {
		if !v.bypass {
			delete(r.tcpFlows, k)
		}
	}
	r.tcpMu.Unlock()

	r.udpMu.Lock()
	for k, v := range r.udpPorts {
		if !v.bypass {
			delete(r.udpPorts, k)
		}
	}
	r.udpMu.Unlock()
}

func (r *Router) gcCaches() {
	now := time.Now()
	r.tcpMu.Lock()
	for k, v := range r.tcpFlows {
		if now.After(v.expiresAt) {
			delete(r.tcpFlows, k)
		}
	}
	r.tcpMu.Unlock()

	r.udpMu.Lock()
	for k, v := range r.udpPorts {
		if now.After(v.expiresAt) {
			delete(r.udpPorts, k)
		}
	}
	r.udpMu.Unlock()
}

func isTailscaleInternalAddr(ip netip.Addr) bool {
	return tsaddr.CGNATRange().Contains(ip) || tsaddr.TailscaleULARange().Contains(ip)
}

func isMagicDNS(dst netip.AddrPort) bool {
	return dst.Port() == 53 && (dst.Addr() == tsaddr.TailscaleServiceIP() || dst.Addr() == tsaddr.TailscaleServiceIPv6())
}

// InterceptOutbound is installed as tstun.Wrapper.PreFilterPacketOutboundToWireGuardBypassIntercept.
// Returning filter.DropSilently indicates the packet has been intercepted and
// handled via the direct physical bypass path.
func (r *Router) InterceptOutbound(p *packet.Parsed, _ *tstun.Wrapper) filter.Response {
	if r == nil || r.ctx.Err() != nil {
		return filter.Accept
	}
	if p.IPVersion != 4 && p.IPVersion != 6 {
		return filter.Accept
	}
	if p.IPProto != ipproto.TCP && p.IPProto != ipproto.UDP {
		return filter.Accept
	}

	dstAddr := p.Dst.Addr()
	magicDNS := isMagicDNS(p.Dst)

	// Always keep traffic to Tailscale peers (100.64.0.0/10, fd7a:115c:a1e0::/48)
	// inside Tailscale, except MagicDNS queries from bypassed apps which we
	// inspect for public domain bypass.
	if isTailscaleInternalAddr(dstAddr) && !magicDNS {
		return filter.Accept
	}

	rs := r.rules.get()
	if rs == nil {
		return filter.Accept
	}

	switch p.IPProto {
	case ipproto.TCP:
		return r.handleTCP(p, rs, magicDNS)
	case ipproto.UDP:
		return r.handleUDP(p, rs, magicDNS)
	default:
		return filter.Accept
	}
}

func (r *Router) handleTCP(p *packet.Parsed, rs *RuleSet, magicDNS bool) filter.Response {
	key := tcpFlowKey{src: p.Src, dst: p.Dst}
	now := time.Now()

	r.tcpMu.RLock()
	dec, found := r.tcpFlows[key]
	r.tcpMu.RUnlock()

	if found && now.Before(dec.expiresAt) {
		if !dec.bypass {
			return filter.Accept
		}
		// Refresh expiry periodically without taking a write lock on every packet.
		if p.TCPFlags&(packet.TCPFin|packet.TCPRst) != 0 {
			r.tcpMu.Lock()
			r.tcpFlows[key] = flowDecision{bypass: true, expiresAt: now.Add(15 * time.Second)}
			r.tcpMu.Unlock()
		} else if dec.expiresAt.Sub(now) < 4*time.Minute {
			r.tcpMu.Lock()
			r.tcpFlows[key] = flowDecision{bypass: true, expiresAt: now.Add(5 * time.Minute)}
			r.tcpMu.Unlock()
		}
		r.tcp.injectFromTun(p.Buffer(), p.IPVersion)
		return filter.DropSilently
	}

	// Only perform process table lookup on new TCP connections (SYN without ACK).
	// Established flows not in our bypass cache belong to WireGuard.
	if (p.TCPFlags & packet.TCPSynAck) != packet.TCPSyn {
		return filter.Accept
	}

	// Fast path: destination CIDR match (e.g. China mainland IP or LAN subnet)
	// avoids Windows process table lookup altogether.
	bypass := !magicDNS && rs.MatchCIDR(p.Dst.Addr())
	var matchedProc string
	if !bypass {
		_, fullPath, baseName, ok := r.finder.findProcess(ipproto.TCP, p.Src, p.Dst)
		if ok && rs.MatchProcess(fullPath, baseName) {
			bypass = true
			matchedProc = baseName
		}
	}

	ttl := 30 * time.Second
	if bypass {
		ttl = 5 * time.Minute
		if matchedProc != "" {
			r.logf("bypass: TCP %s -> %s (proc=%s)", p.Src, p.Dst, matchedProc)
		} else {
			r.logf("[v1] bypass: TCP %s -> %s (cidr)", p.Src, p.Dst)
		}
	}
	r.tcpMu.Lock()
	r.tcpFlows[key] = flowDecision{bypass: bypass, expiresAt: now.Add(ttl)}
	r.tcpMu.Unlock()

	if !bypass {
		return filter.Accept
	}
	r.tcp.injectFromTun(p.Buffer(), p.IPVersion)
	return filter.DropSilently
}

func (r *Router) handleUDP(p *packet.Parsed, rs *RuleSet, magicDNS bool) filter.Response {
	// If this is a MagicDNS query matching a configured DOMAIN-SUFFIX (e.g. uu.163.com),
	// resolve via direct physical DNS regardless of calling process (handles Windows Dnscache/svchost).
	if magicDNS {
		payload := p.Payload()
		names := extractDNSQueryNames(payload)
		if len(names) > 0 {
			allMatchedDomain := true
			for _, n := range names {
				if !rs.MatchDomain(n) {
					allMatchedDomain = false
					break
				}
			}
			if allMatchedDomain {
				cp := make([]byte, len(payload))
				copy(cp, payload)
				r.udp.handleDNSBypass(p.Src, p.Dst, cp)
				return filter.DropSilently
			}
		}
	}

	now := time.Now()
	bypass := !magicDNS && rs.MatchCIDR(p.Dst.Addr())

	if !bypass {
		r.udpMu.RLock()
		dec, found := r.udpPorts[p.Src]
		r.udpMu.RUnlock()

		if found && now.Before(dec.expiresAt) {
			bypass = dec.bypass
		} else {
			_, fullPath, baseName, ok := r.finder.findProcess(ipproto.UDP, p.Src, p.Dst)
			if ok && rs.MatchProcess(fullPath, baseName) {
				bypass = true
				r.logf("bypass: UDP %s -> %s (%s)", p.Src, p.Dst, baseName)
			}
			ttl := 3 * time.Second
			if bypass {
				ttl = 20 * time.Second
			}
			r.udpMu.Lock()
			r.udpPorts[p.Src] = flowDecision{bypass: bypass, expiresAt: now.Add(ttl)}
			r.udpMu.Unlock()
		}
	}

	if !bypass {
		return filter.Accept
	}

	payload := p.Payload()
	cp := make([]byte, len(payload))
	copy(cp, payload)

	if magicDNS {
		if !shouldBypassDNSQuery(cp) {
			// Keep .ts.net / Tailnet internal DNS inside Tailscale MagicDNS.
			return filter.Accept
		}
		r.udp.handleDNSBypass(p.Src, p.Dst, cp)
		return filter.DropSilently
	}

	r.udp.handlePacket(p.Src, p.Dst, cp)
	return filter.DropSilently
}

// Close shuts down the bypass router and releases all sockets and goroutines.
func (r *Router) Close() {
	if r == nil {
		return
	}
	r.cancel()
	r.udp.Close()
	r.tcp.Close()
}
