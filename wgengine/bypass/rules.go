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

	"github.com/gaissmai/bart"
	"tailscale.com/types/logger"
)

const (
	defaultRulesFileWindows     = `C:\ProgramData\Tailscale\bypass-rules.txt`
	defaultCNCIDRsFileWindows   = `C:\ProgramData\Tailscale\cn-cidrs.txt`
	defaultCNDomainsFileWindows = `C:\ProgramData\Tailscale\cn-domains.txt`
)

const defaultRulesContent = `# Tailscale split-tunnel bypass rules (mihomo-style).
# Changes to this file or referenced CIDR-FILE / DOMAIN-FILE are reloaded automatically.
#
# Supported rules (case-insensitive):
#   PROCESS-PATH,<path-prefix>   Bypass all executables under a directory or matching path prefix
#   PROCESS-NAME,<exe-name>      Bypass a specific executable name
#   PROCESS-NAME-REGEX,<regex>   Bypass executable names matching regex
#   DOMAIN,<exact-domain>        Resolve exact domain via direct domestic DNS
#   DOMAIN-SUFFIX,<domain>       Resolve matching domain suffix via direct domestic DNS
#   DOMAIN-FILE,<file-path>      Load bulk domain list (v2ray direct-list.txt / plain domains)
#   CIDR,<ip/prefix>             Bypass traffic to a specific destination CIDR
#   CIDR-FILE,<file-path>        Load bulk IPv4/IPv6 CIDR list (e.g. China geoip cn.list)
#   DNS,<ip:port>                Upstream DNS for bypassed traffic (default: 223.5.5.5:53, 119.29.29.29:53)

# --- NetEase UU Remote (GameViewer) ---
PROCESS-PATH,C:\Program Files\Netease\GameViewer\
PROCESS-NAME,GameViewer.exe
PROCESS-NAME,GameViewerService.exe
PROCESS-NAME,GameViewerServer.exe
PROCESS-NAME,GameViewerHealthd.exe
PROCESS-NAME,GameViewerLauncher.exe
PROCESS-NAME,uuyc-cli.exe
PROCESS-NAME,uuyc-mux.exe

# --- Private / LAN subnets (covers non-directly-connected routers, modems, VLANs) ---
CIDR,10.0.0.0/8
CIDR,172.16.0.0/12
CIDR,192.168.0.0/16
CIDR,169.254.0.0/16
CIDR,fc00::/7
CIDR,fe80::/10

# --- China Mainland IP & Domain bypass (direct domestic traffic, overseas stays on Exit Node) ---
CIDR-FILE,C:\ProgramData\Tailscale\cn-cidrs.txt
DOMAIN-FILE,C:\ProgramData\Tailscale\cn-domains.txt
DOMAIN-SUFFIX,cn
DOMAIN-SUFFIX,uu.163.com
DOMAIN-SUFFIX,gameviewer.163.com
DOMAIN-SUFFIX,netease.com
DOMAIN-SUFFIX,163.com
DOMAIN-SUFFIX,126.net
DOMAIN-SUFFIX,nie.netease.com

# --- Direct domestic upstream DNS ---
DNS,223.5.5.5:53
DNS,119.29.29.29:53
`

// RuleSet holds compiled mihomo-style bypass rules using O(1)-class lookup structures.
type RuleSet struct {
	processNames      map[string]struct{}
	processPathPrefix []string
	processRegex      []*regexp.Regexp

	domainFullSet   map[string]struct{}
	domainSuffixSet map[string]struct{}
	domainRegex     []*regexp.Regexp

	cidrTable *bart.Table[struct{}]
	cidrCount int

	dnsServers []netip.AddrPort

	// External files referenced by CIDR-FILE / DOMAIN-FILE for hot-reload tracking.
	watchedFiles map[string]fileStamp
}

type fileStamp struct {
	exists  bool
	modTime time.Time
	size    int64
}

func statStamp(path string) fileStamp {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{
		exists:  true,
		modTime: fi.ModTime(),
		size:    fi.Size(),
	}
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

// MatchDomain checks exact domains, O(labels) domain suffixes, and optional regexes.
func (rs *RuleSet) MatchDomain(name string) bool {
	if rs == nil {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return false
	}
	if _, ok := rs.domainFullSet[name]; ok {
		return true
	}
	if len(rs.domainSuffixSet) > 0 {
		cur := name
		for {
			if _, ok := rs.domainSuffixSet[cur]; ok {
				return true
			}
			idx := strings.IndexByte(cur, '.')
			if idx < 0 {
				break
			}
			cur = cur[idx+1:]
		}
	}
	for _, re := range rs.domainRegex {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// MatchCIDR performs an ultra-fast BART longest-prefix lookup (~15ns).
func (rs *RuleSet) MatchCIDR(dst netip.Addr) bool {
	if rs == nil || rs.cidrTable == nil || !dst.IsValid() {
		return false
	}
	_, ok := rs.cidrTable.Lookup(dst.Unmap())
	return ok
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
		processNames:    make(map[string]struct{}),
		domainFullSet:   make(map[string]struct{}),
		domainSuffixSet: make(map[string]struct{}),
		cidrTable:       new(bart.Table[struct{}]),
		watchedFiles:    make(map[string]fileStamp),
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
		// Strip optional trailing ",DIRECT" if copied from Clash/mihomo rules.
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
		case "DOMAIN":
			dom := strings.ToLower(strings.TrimSuffix(val, "."))
			if dom != "" {
				rs.domainFullSet[dom] = struct{}{}
			}
		case "DOMAIN-SUFFIX":
			suf := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(val, "."), "."))
			if suf != "" {
				rs.domainSuffixSet[suf] = struct{}{}
			}
		case "DOMAIN-FILE":
			rs.loadDomainFile(val, logf)
		case "CIDR", "IP-CIDR", "IP-CIDR6":
			pfx, err := netip.ParsePrefix(val)
			if err != nil {
				logf("bypass: invalid CIDR %q: %v", val, err)
				continue
			}
			rs.cidrTable.Insert(pfx.Masked(), struct{}{})
			rs.cidrCount++
		case "CIDR-FILE":
			rs.loadCIDRFile(val, logf)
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

func (rs *RuleSet) loadCIDRFile(path string, logf logger.Logf) {
	rs.watchedFiles[path] = statStamp(path)
	f, err := os.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			logf("bypass: open CIDR-FILE %q: %v", path, err)
		}
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexAny(line, " \t#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		// Allow Clash-style "IP-CIDR,1.0.1.0/24" lines as well as bare CIDRs.
		if strings.HasPrefix(strings.ToUpper(line), "IP-CIDR") {
			if _, rest, ok := strings.Cut(line, ","); ok {
				line = strings.TrimSpace(rest)
				if c, _, ok2 := strings.Cut(line, ","); ok2 {
					line = strings.TrimSpace(c)
				}
			}
		}
		pfx, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		rs.cidrTable.Insert(pfx.Masked(), struct{}{})
		rs.cidrCount++
	}
}

func (rs *RuleSet) loadDomainFile(path string, logf logger.Logf) {
	rs.watchedFiles[path] = statStamp(path)
	f, err := os.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			logf("bypass: open DOMAIN-FILE %q: %v", path, err)
		}
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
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
		// Strip optional v2ray attribute tags like "@cn"
		if idx := strings.Index(line, " @"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		switch {
		case strings.HasPrefix(line, "full:"):
			dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line[len("full:"):]), "."))
			if dom != "" {
				rs.domainFullSet[dom] = struct{}{}
			}
		case strings.HasPrefix(line, "domain:"):
			suf := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(line[len("domain:"):]), "."), "."))
			if suf != "" {
				rs.domainSuffixSet[suf] = struct{}{}
			}
		case strings.HasPrefix(line, "regexp:"):
			expr := strings.TrimSpace(line[len("regexp:"):])
			if re, err := regexp.Compile("(?i)" + expr); err == nil {
				rs.domainRegex = append(rs.domainRegex, re)
			}
		case strings.HasPrefix(line, "keyword:"):
			// Skip rare keyword rules to avoid linear scans on hot DNS path.
			continue
		default:
			suf := strings.TrimPrefix(line, "+.")
			suf = strings.TrimPrefix(suf, "*.")
			suf = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(suf), "."), "."))
			if suf != "" {
				rs.domainSuffixSet[suf] = struct{}{}
			}
		}
	}
}

type ruleManager struct {
	logf     logger.Logf
	filePath string

	mu        sync.RWMutex
	rules     *RuleSet
	mainStamp fileStamp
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

func (rm *ruleManager) needsReload(curMain fileStamp) bool {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	if rm.rules == nil {
		return true
	}
	if curMain != rm.mainStamp {
		return true
	}
	for p, old := range rm.rules.watchedFiles {
		if statStamp(p) != old {
			return true
		}
	}
	return false
}

func (rm *ruleManager) reload() (changed bool) {
	curMain := statStamp(rm.filePath)
	if !rm.needsReload(curMain) {
		return false
	}

	var content string
	if curMain.exists {
		data, err := os.ReadFile(rm.filePath)
		if err != nil {
			rm.logf("bypass: read rules %q: %v", rm.filePath, err)
			return false
		}
		content = string(data)
	} else {
		content = defaultRulesContent
	}

	t0 := time.Now()
	rs := parseRules(content, rm.logf)
	rm.mu.Lock()
	rm.rules = rs
	rm.mainStamp = curMain
	rm.mu.Unlock()
	rm.logf("bypass: loaded rules from %s in %v (names=%d, paths=%d, domainFull=%d, domainSuffix=%d, domainRegex=%d, cidrs=%d, dns=%d)",
		rm.filePath, time.Since(t0).Round(time.Millisecond),
		len(rs.processNames), len(rs.processPathPrefix),
		len(rs.domainFullSet), len(rs.domainSuffixSet), len(rs.domainRegex),
		rs.cidrCount, len(rs.DNSServers()))
	return true
}

func (rm *ruleManager) get() *RuleSet {
	rm.mu.RLock()
	rs := rm.rules
	rm.mu.RUnlock()
	return rs
}
