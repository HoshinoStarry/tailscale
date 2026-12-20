// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package bypass

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"tailscale.com/types/logger"
)

const defaultRulesFileWindows = `C:\ProgramData\Tailscale\bypass-rules.txt`

const defaultRulesContent = `# Tailscale process-based split-tunnel bypass rules (mihomo-style).
# Changes are automatically reloaded every few seconds without restarting Tailscale.
#
# Supported rules (case-insensitive):
#   PROCESS-PATH,<path-prefix>   Bypass all executables under a directory or matching path prefix
#   PROCESS-NAME,<exe-name>      Bypass a specific executable name
#   PROCESS-NAME-REGEX,<regex>   Bypass executable names matching regex
#   DOMAIN-SUFFIX,<domain>       Resolve matching domains via direct domestic DNS (handles Windows Dnscache/svchost)
#   CIDR,<ip/prefix>             Bypass traffic to a specific destination CIDR
#   DNS,<ip:port>                Upstream DNS for bypassed processes (default: 223.5.5.5:53, 119.29.29.29:53)
#
# NetEase UU Remote (GameViewer)
PROCESS-PATH,C:\Program Files\Netease\GameViewer\
PROCESS-NAME,GameViewer.exe
PROCESS-NAME,GameViewerService.exe
PROCESS-NAME,GameViewerServer.exe
PROCESS-NAME,GameViewerHealthd.exe
PROCESS-NAME,GameViewerLauncher.exe
PROCESS-NAME,uuyc-cli.exe
PROCESS-NAME,uuyc-mux.exe

# NetEase / UU Remote domains (resolved via direct DNS even when queried by Windows Dnscache)
DOMAIN-SUFFIX,uu.163.com
DOMAIN-SUFFIX,gameviewer.163.com
DOMAIN-SUFFIX,netease.com
DOMAIN-SUFFIX,163.com
DOMAIN-SUFFIX,126.net
DOMAIN-SUFFIX,nie.netease.com

# Upstream direct DNS for bypassed apps (resolves domestic CDN / nearest relay)
DNS,223.5.5.5:53
DNS,119.29.29.29:53
`

// RuleSet holds compiled mihomo-style bypass rules.
type RuleSet struct {
	processNames      map[string]struct{}
	processPathPrefix []string
	processRegex      []*regexp.Regexp
	domainSuffixes    []string
	cidrs             []netip.Prefix
	dnsServers        []netip.AddrPort
}

func (rs *RuleSet) MatchDomain(name string) bool {
	if rs == nil || len(rs.domainSuffixes) == 0 {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return false
	}
	for _, suf := range rs.domainSuffixes {
		if name == suf || strings.HasSuffix(name, "."+suf) {
			return true
		}
	}
	return false
}

func (rs *RuleSet) MatchProcess(fullPath, baseName string) bool {
	if rs == nil {
		return false
	}
	if baseName != "" {
		lowerName := strings.ToLower(baseName)
		if _, ok := rs.processNames[lowerName]; ok {
			return true
		}
		for _, re := range rs.processRegex {
			if re.MatchString(baseName) {
				return true
			}
		}
	}
	if fullPath != "" {
		norm := normalizePath(fullPath)
		for _, prefix := range rs.processPathPrefix {
			if strings.HasPrefix(norm, prefix) {
				return true
			}
		}
	}
	return false
}

func (rs *RuleSet) MatchCIDR(dst netip.Addr) bool {
	if rs == nil || !dst.IsValid() {
		return false
	}
	for _, p := range rs.cidrs {
		if p.Contains(dst) {
			return true
		}
	}
	return false
}

func (rs *RuleSet) DNSServers() []netip.AddrPort {
	if rs != nil && len(rs.dnsServers) > 0 {
		return rs.dnsServers
	}
	return defaultDNSServers
}

var defaultDNSServers = []netip.AddrPort{
	netip.MustParseAddrPort("223.5.5.5:53"),
	netip.MustParseAddrPort("119.29.29.29:53"),
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "/", `\`)
	return strings.ToLower(p)
}

func parseRules(content string, logf logger.Logf) *RuleSet {
	rs := &RuleSet{
		processNames: make(map[string]struct{}),
	}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}
		kind, val, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		kind = strings.ToUpper(strings.TrimSpace(kind))
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		// Strip optional trailing ",DIRECT" if user copies directly from Clash/mihomo rules.
		if v, _, hasExtra := strings.Cut(val, ","); hasExtra {
			val = strings.TrimSpace(v)
		}
		switch kind {
		case "PROCESS-NAME":
			rs.processNames[strings.ToLower(val)] = struct{}{}
		case "PROCESS-PATH":
			rs.processPathPrefix = append(rs.processPathPrefix, normalizePath(val))
		case "PROCESS-NAME-REGEX":
			re, err := regexp.Compile("(?i)" + val)
			if err != nil {
				logf("bypass: invalid PROCESS-NAME-REGEX %q: %v", val, err)
				continue
			}
			rs.processRegex = append(rs.processRegex, re)
		case "DOMAIN-SUFFIX":
			suf := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(val, "."), "."))
			if suf != "" {
				rs.domainSuffixes = append(rs.domainSuffixes, suf)
			}
		case "CIDR", "IP-CIDR", "IP-CIDR6":
			pfx, err := netip.ParsePrefix(val)
			if err != nil {
				logf("bypass: invalid CIDR %q: %v", val, err)
				continue
			}
			rs.cidrs = append(rs.cidrs, pfx)
		case "DNS":
			ap, err := netip.ParseAddrPort(val)
			if err != nil {
				if addr, err2 := netip.ParseAddr(val); err2 == nil {
					ap = netip.AddrPortFrom(addr, 53)
				} else {
					logf("bypass: invalid DNS %q: %v", val, err)
					continue
				}
			}
			rs.dnsServers = append(rs.dnsServers, ap)
		}
	}
	return rs
}

type ruleManager struct {
	logf     logger.Logf
	filePath string

	mu      sync.RWMutex
	rules   *RuleSet
	modTime time.Time
	size    int64
}

func newRuleManager(logf logger.Logf) *ruleManager {
	path := os.Getenv("TS_BYPASS_RULES_FILE")
	if path == "" {
		path = defaultRulesFileWindows
	}
	rm := &ruleManager{
		logf:     logf,
		filePath: path,
	}
	rm.ensureDefaultFile()
	rm.reload()
	return rm
}

func (rm *ruleManager) ensureDefaultFile() {
	if _, err := os.Stat(rm.filePath); err == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(rm.filePath), 0o755); err != nil {
		rm.logf("bypass: mkdir %q: %v", filepath.Dir(rm.filePath), err)
		return
	}
	if err := os.WriteFile(rm.filePath, []byte(defaultRulesContent), 0o644); err != nil {
		rm.logf("bypass: write default rules %q: %v", rm.filePath, err)
		return
	}
	rm.logf("bypass: created default rules file at %s", rm.filePath)
}

func (rm *ruleManager) reload() (changed bool) {
	fi, err := os.Stat(rm.filePath)
	if err != nil {
		rm.mu.Lock()
		if rm.rules == nil {
			rm.rules = parseRules(defaultRulesContent, rm.logf)
			changed = true
		}
		rm.mu.Unlock()
		return changed
	}

	rm.mu.RLock()
	same := rm.rules != nil && fi.ModTime().Equal(rm.modTime) && fi.Size() == rm.size
	rm.mu.RUnlock()
	if same {
		return false
	}

	data, err := os.ReadFile(rm.filePath)
	if err != nil {
		rm.logf("bypass: read rules %q: %v", rm.filePath, err)
		return false
	}
	rs := parseRules(string(data), rm.logf)
	rm.mu.Lock()
	rm.rules = rs
	rm.modTime = fi.ModTime()
	rm.size = fi.Size()
	rm.mu.Unlock()
	rm.logf("bypass: loaded rules from %s (names=%d, paths=%d, regex=%d, domains=%d, cidrs=%d, dns=%d)",
		rm.filePath, len(rs.processNames), len(rs.processPathPrefix), len(rs.processRegex), len(rs.domainSuffixes), len(rs.cidrs), len(rs.DNSServers()))
	return true
}

func (rm *ruleManager) get() *RuleSet {
	rm.mu.RLock()
	rs := rm.rules
	rm.mu.RUnlock()
	return rs
}
