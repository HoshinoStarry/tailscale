// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package bypass

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
)

func TestRuleMatching(t *testing.T) {
	rs := parseRules(defaultRulesContent, t.Logf)

	if !rs.MatchProcess(`C:\Program Files\Netease\GameViewer\bin\GameViewerServer.exe`, "GameViewerServer.exe") {
		t.Fatalf("expected GameViewerServer.exe under GameViewer dir to match")
	}
	if !rs.MatchProcess(`D:\Custom\GameViewer.exe`, "gameviewer.exe") {
		t.Fatalf("expected case-insensitive PROCESS-NAME match")
	}
	if rs.MatchProcess(`C:\Program Files\Google\Chrome\Application\chrome.exe`, "chrome.exe") {
		t.Fatalf("did not expect chrome.exe to match")
	}
	if !rs.MatchDomain("api.uu.163.com") {
		t.Fatalf("expected api.uu.163.com to match DOMAIN-SUFFIX")
	}
	if !rs.MatchDomain("uu.163.com.") {
		t.Fatalf("expected trailing-dot uu.163.com. to match")
	}
	if !rs.MatchDomain("www.gov.cn") {
		t.Fatalf("expected .cn domain to match")
	}
	if rs.MatchDomain("google.com") {
		t.Fatalf("did not expect google.com to match")
	}
	if !rs.MatchCIDR(netip.MustParseAddr("192.168.1.1")) {
		t.Fatalf("expected RFC1918 192.168.1.1 to match CIDR")
	}
	if rs.MatchCIDR(netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("did not expect 8.8.8.8 to match default LAN CIDRs")
	}
}

func TestExternalCIDRAndDomainFiles(t *testing.T) {
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cn-cidrs.txt")
	domFile := filepath.Join(dir, "cn-domains.txt")

	if err := os.WriteFile(cidrFile, []byte("# comment\n39.182.0.0/16\n240e::/18\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(domFile, []byte("bilibili.com\nfull:ntp.aliyun.com\nregexp:^.+\\.mihayo\\.akamaized\\.net$\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rules := "CIDR-FILE," + cidrFile + "\nDOMAIN-FILE," + domFile + "\n"
	rs := parseRules(rules, t.Logf)

	if !rs.MatchCIDR(netip.MustParseAddr("39.182.10.142")) {
		t.Fatalf("expected 39.182.10.142 to match CIDR-FILE")
	}
	if !rs.MatchCIDR(netip.MustParseAddr("240e:1234::1")) {
		t.Fatalf("expected IPv6 240e:1234::1 to match CIDR-FILE")
	}
	if rs.MatchCIDR(netip.MustParseAddr("35.206.195.210")) {
		t.Fatalf("did not expect 35.206.195.210 to match CN CIDR-FILE")
	}
	if !rs.MatchDomain("www.bilibili.com") {
		t.Fatalf("expected www.bilibili.com to match DOMAIN-FILE suffix")
	}
	if !rs.MatchDomain("ntp.aliyun.com") {
		t.Fatalf("expected ntp.aliyun.com to match full: rule")
	}
	if rs.MatchDomain("sub.ntp.aliyun.com") {
		t.Fatalf("did not expect sub.ntp.aliyun.com to match full: rule")
	}
	if !rs.MatchDomain("cdn.mihayo.akamaized.net") {
		t.Fatalf("expected regex rule to match")
	}
	if rs.MatchDomain("youtube.com") {
		t.Fatalf("did not expect youtube.com to match")
	}
}

func TestDNSBypassClassification(t *testing.T) {
	makeQuery := func(name string) []byte {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	if !shouldBypassDNSQuery(makeQuery("uu.163.com")) {
		t.Fatalf("expected public domain uu.163.com to bypass MagicDNS")
	}
	if shouldBypassDNSQuery(makeQuery("tm1801-server.tail1234.ts.net")) {
		t.Fatalf("expected .ts.net domain to stay in MagicDNS")
	}
	if shouldBypassDNSQuery(makeQuery("tm1801-server")) {
		t.Fatalf("expected single-label tailnet hostname to stay in MagicDNS")
	}
}

func TestFragmentIPv4Packet(t *testing.T) {
	payload := make([]byte, 1400)
	for i := range payload {
		payload[i] = byte(i)
	}
	h := packet.UDP4Header{
		IP4Header: packet.IP4Header{
			IPProto: ipproto.UDP,
			IPID:    0x1234,
			Src:     netip.MustParseAddr("1.2.3.4"),
			Dst:     netip.MustParseAddr("100.66.94.61"),
		},
		SrcPort: 12345,
		DstPort: 54321,
	}
	pkt := packet.Generate(&h, payload)
	frags := fragmentIPv4Packet(pkt, 1280)
	if len(frags) != 2 {
		t.Fatalf("expected 2 fragments for %d-byte packet at MTU 1280, got %d", len(pkt), len(frags))
	}
	if len(frags[0]) != 20+1256 {
		t.Fatalf("unexpected frag0 len: %d", len(frags[0]))
	}
	flags0 := binary.BigEndian.Uint16(frags[0][6:8])
	if flags0&0x2000 == 0 || flags0&0x1fff != 0 {
		t.Fatalf("unexpected frag0 flags/offset: 0x%04x", flags0)
	}
	flags1 := binary.BigEndian.Uint16(frags[1][6:8])
	if flags1&0x2000 != 0 || (flags1&0x1fff)*8 != 1256 {
		t.Fatalf("unexpected frag1 flags/offset: 0x%04x", flags1)
	}
	for i, f := range frags {
		if c := ipv4HeaderChecksum(f[:20]); c != 0 {
			t.Fatalf("frag %d invalid ipv4 checksum residual: 0x%04x", i, c)
		}
	}
}
