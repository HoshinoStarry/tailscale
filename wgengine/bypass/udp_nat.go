// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package bypass

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
)

const (
	udpSessionIdleTimeout = 2 * time.Minute
	udpMaxPacketBuf       = 65535
)

type udpSession struct {
	origSrc    netip.AddrPort
	pc         net.PacketConn
	lastActive atomic.Int64 // unix nano
	closeOnce  sync.Once
}

func (s *udpSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *udpSession) close() {
	s.closeOnce.Do(func() {
		_ = s.pc.Close()
	})
}

// udpNAT implements a mihomo-style Full-Cone (Endpoint-Independent Mapping)
// UDP NAT bound to the physical default network interface via netns.Listener.
type udpNAT struct {
	ctx    context.Context
	cancel context.CancelFunc
	logf   logger.Logf
	tundev *tstun.Wrapper
	netMon *netmon.Monitor
	rules  *ruleManager

	ipID atomic.Uint32

	mu       sync.RWMutex
	sessions map[netip.AddrPort]*udpSession
}

func newUDPNAT(parentCtx context.Context, logf logger.Logf, tundev *tstun.Wrapper, netMon *netmon.Monitor, rules *ruleManager) *udpNAT {
	ctx, cancel := context.WithCancel(parentCtx)
	u := &udpNAT{
		ctx:      ctx,
		cancel:   cancel,
		logf:     logf,
		tundev:   tundev,
		netMon:   netMon,
		rules:    rules,
		sessions: make(map[netip.AddrPort]*udpSession, 64),
	}
	go u.gcLoop()
	return u
}

func (u *udpNAT) gcLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-u.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-udpSessionIdleTimeout).UnixNano()
			var expired []*udpSession
			u.mu.Lock()
			for k, s := range u.sessions {
				if s.lastActive.Load() < cutoff {
					delete(u.sessions, k)
					expired = append(expired, s)
				}
			}
			u.mu.Unlock()
			for _, s := range expired {
				s.close()
			}
		}
	}
}

// handlePacket sends a UDP packet from an excluded local process out through
// the physical default network interface. payload must be owned by caller.
func (u *udpNAT) handlePacket(src, dst netip.AddrPort, payload []byte) {
	sess, err := u.getOrCreateSession(src)
	if err != nil {
		u.logf("[v1] bypass: udp listen failed for %s: %v", src, err)
		return
	}
	sess.touch()
	raddr := net.UDPAddrFromAddrPort(dst)
	if _, err := sess.pc.WriteTo(payload, raddr); err != nil {
		// Socket may have been invalidated by interface change; drop session so next packet recreates it.
		u.removeSession(src, sess)
	}
}

func (u *udpNAT) getOrCreateSession(src netip.AddrPort) (*udpSession, error) {
	u.mu.RLock()
	if s, ok := u.sessions[src]; ok {
		u.mu.RUnlock()
		return s, nil
	}
	u.mu.RUnlock()

	network := "udp4"
	if src.Addr().Is6() {
		network = "udp6"
	}
	lc := netns.Listener(u.logf, u.netMon)
	pc, err := lc.ListenPacket(u.ctx, network, ":0")
	if err != nil {
		return nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(4 << 20)
		_ = uc.SetWriteBuffer(4 << 20)
	}

	sess := &udpSession{
		origSrc: src,
		pc:      pc,
	}
	sess.touch()

	u.mu.Lock()
	if existing, ok := u.sessions[src]; ok {
		u.mu.Unlock()
		sess.close()
		return existing, nil
	}
	u.sessions[src] = sess
	u.mu.Unlock()

	go u.readLoop(sess)
	return sess, nil
}

func (u *udpNAT) removeSession(src netip.AddrPort, sess *udpSession) {
	u.mu.Lock()
	if cur, ok := u.sessions[src]; ok && cur == sess {
		delete(u.sessions, src)
	}
	u.mu.Unlock()
	sess.close()
}

func (u *udpNAT) readLoop(sess *udpSession) {
	defer u.removeSession(sess.origSrc, sess)
	buf := make([]byte, udpMaxPacketBuf)
	for {
		n, addr, err := sess.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		sess.touch()
		ua, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		remoteAP := ua.AddrPort()
		remoteAP = netip.AddrPortFrom(remoteAP.Addr().Unmap(), remoteAP.Port())
		u.injectUDPReply(remoteAP, sess.origSrc, buf[:n])
	}
}

// shouldBypassDNSQuery inspects a raw UDP DNS query to MagicDNS and returns
// true if the query is for a public domain that should be resolved via direct
// physical upstream DNS instead of the remote exit node.
func shouldBypassDNSQuery(payload []byte) bool {
	names := extractDNSQueryNames(payload)
	if len(names) == 0 {
		return false
	}
	for _, name := range names {
		// Keep Tailscale MagicDNS internal names (.ts.net, single-label hostnames, reverse CGNAT) inside Tailscale.
		if strings.HasSuffix(name, ".ts.net") ||
			strings.HasSuffix(name, ".beta.tailscale.net") ||
			strings.HasSuffix(name, ".in-addr.arpa") ||
			strings.HasSuffix(name, ".ip6.arpa") ||
			!strings.Contains(name, ".") {
			return false
		}
	}
	return true
}

func extractDNSQueryNames(payload []byte) []string {
	var msg dns.Msg
	if err := msg.Unpack(payload); err != nil || len(msg.Question) == 0 {
		return nil
	}
	names := make([]string, 0, len(msg.Question))
	for _, q := range msg.Question {
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// handleDNSBypass forwards a UDP DNS query from an excluded process to direct
// physical upstream DNS and injects the reply back as originating from origDst (100.100.100.100:53).
func (u *udpNAT) handleDNSBypass(origSrc, origDst netip.AddrPort, payload []byte) {
	go func() {
		servers := u.rules.get().DNSServers()
		if len(servers) == 0 {
			return
		}
		for _, srv := range servers {
			resp, err := u.exchangeDNS(srv, payload)
			if err != nil || len(resp) == 0 {
				continue
			}
			u.injectUDPReply(origDst, origSrc, resp)
			return
		}
	}()
}

func (u *udpNAT) exchangeDNS(srv netip.AddrPort, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(u.ctx, 3*time.Second)
	defer cancel()
	network := "udp4"
	if srv.Addr().Is6() {
		network = "udp6"
	}
	d := netns.FromDialer(u.logf, u.netMon, &net.Dialer{Timeout: 3 * time.Second})
	conn, err := d.DialContext(ctx, network, srv.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (u *udpNAT) injectUDPReply(src, dst netip.AddrPort, payload []byte) {
	if dst.Addr().Is4() && src.Addr().Is4() {
		id := uint16(u.ipID.Add(1))
		h := packet.UDP4Header{
			IP4Header: packet.IP4Header{
				IPProto: ipproto.UDP,
				IPID:    id,
				Src:     src.Addr(),
				Dst:     dst.Addr(),
			},
			SrcPort: src.Port(),
			DstPort: dst.Port(),
		}
		pkt := packet.Generate(&h, payload)
		u.injectIPv4MaybeFragment(pkt)
		return
	}
	if dst.Addr().Is6() && src.Addr().Is6() {
		id := u.ipID.Add(1)
		h := packet.UDP6Header{
			IP6Header: packet.IP6Header{
				IPProto: ipproto.UDP,
				IPID:    id,
				Src:     src.Addr(),
				Dst:     dst.Addr(),
			},
			SrcPort: src.Port(),
			DstPort: dst.Port(),
		}
		pkt := packet.Generate(&h, payload)
		_ = u.tundev.InjectInboundCopy(pkt)
	}
}

// injectIPv4MaybeFragment injects an IPv4 packet into Wintun, fragmenting it
// according to RFC 791 if it exceeds Wintun's MTU (1280 bytes). This prevents
// large external UDP video streaming packets (e.g. 1400B) from being dropped.
func (u *udpNAT) injectIPv4MaybeFragment(pkt []byte) {
	mtu := int(tstun.DefaultTUNMTU())
	if len(pkt) <= mtu || len(pkt) < 20 {
		_ = u.tundev.InjectInboundCopy(pkt)
		return
	}
	frags := fragmentIPv4Packet(pkt, mtu)
	for _, f := range frags {
		_ = u.tundev.InjectInboundCopy(f)
	}
}

func fragmentIPv4Packet(pkt []byte, mtu int) [][]byte {
	const hdrLen = 20
	if len(pkt) <= mtu || mtu < hdrLen+8 {
		return [][]byte{pkt}
	}
	maxChunk := ((mtu - hdrLen) / 8) * 8
	data := pkt[hdrLen:]
	var frags [][]byte
	for off := 0; off < len(data); off += maxChunk {
		end := off + maxChunk
		more := true
		if end >= len(data) {
			end = len(data)
			more = false
		}
		chunk := data[off:end]
		frag := make([]byte, hdrLen+len(chunk))
		copy(frag[:hdrLen], pkt[:hdrLen])
		copy(frag[hdrLen:], chunk)

		// Total length
		binary.BigEndian.PutUint16(frag[2:4], uint16(len(frag)))
		// Flags + Fragment Offset (in 8-byte blocks)
		flagsOff := uint16(off / 8)
		if more {
			flagsOff |= 0x2000 // MF (More Fragments)
		}
		binary.BigEndian.PutUint16(frag[6:8], flagsOff)
		// Recompute IPv4 header checksum
		binary.BigEndian.PutUint16(frag[10:12], 0)
		binary.BigEndian.PutUint16(frag[10:12], ipv4HeaderChecksum(frag[:hdrLen]))
		frags = append(frags, frag)
	}
	return frags
}

func ipv4HeaderChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (u *udpNAT) Close() {
	u.cancel()
	u.mu.Lock()
	sessions := make([]*udpSession, 0, len(u.sessions))
	for k, s := range u.sessions {
		delete(u.sessions, k)
		sessions = append(sessions, s)
	}
	u.mu.Unlock()
	for _, s := range sessions {
		s.close()
	}
}
