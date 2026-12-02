package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

const diagSchemaVersion = 1

var diagProbeDomains = []string{
	"chatgpt.com",
	"api.openai.com",
	"ws.chatgpt.com",
	"ab.chatgpt.com",
	"auth.openai.com",
	"claude.ai",
	"api.anthropic.com",
	"daily-cloudcode-pa.googleapis.com",
}

type diagInput struct {
	AppVersion string          `json:"appVersion,omitempty"`
	UserNote   string          `json:"userNote,omitempty"`
	Contact    string          `json:"contact,omitempty"`
	UIState    json.RawMessage `json:"uiState,omitempty"`
	RelayDiag  json.RawMessage `json:"relayDiag,omitempty"`
}

type diagDNSResult struct {
	Host  string   `json:"host"`
	IPs   []string `json:"ips,omitempty"`
	Error string   `json:"error,omitempty"`
}

type diagAdapter struct {
	Name    string `json:"name"`
	Up      bool   `json:"up"`
	VPNLike bool   `json:"vpnLike,omitempty"`
	HasIPv4 bool   `json:"hasIpv4,omitempty"`
	HasIPv6 bool   `json:"hasIpv6,omitempty"`
	Flags   string `json:"flags,omitempty"`
}

type diagListener struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

type diagProcess struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Kind  string `json:"kind"` // "ai" | "guard" | "vpn" | "wsl"
}

type diagSocket struct {
	Process     string `json:"process"`
	Proto       string `json:"proto"` // "tcp" | "udp"
	LocalPort   int    `json:"localPort,omitempty"`
	RemoteClass string `json:"remoteClass"` // "guard-ingress" | "guard-proxy" | "loopback" | "fake-ip" | "private" | "external"
	RemoteAddr  string `json:"remoteAddr,omitempty"`
	RemotePort  int    `json:"remotePort,omitempty"`
	State       string `json:"state,omitempty"`
	MatchedHost string `json:"matchedHost,omitempty"`
}

type diagDNSCacheEntry struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Data string `json:"data"`
}

type diagHostsInfo struct {
	Path            string   `json:"path,omitempty"`
	Readable        bool     `json:"readable"`
	HasGuardBlock   bool     `json:"hasGuardBlock"`
	GuardEntryCount int      `json:"guardEntryCount,omitempty"`
	ReparsePoint    bool     `json:"reparsePoint,omitempty"`
	Conflicts       []string `json:"conflicts,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type diagProxyEnv struct {
	Process map[string]string `json:"process,omitempty"`
	User    map[string]string `json:"user,omitempty"`
	Machine map[string]string `json:"machine,omitempty"`
}

type diagPlatformInfo struct {
	OSVersion       string              `json:"osVersion,omitempty"`
	Hosts           *diagHostsInfo      `json:"hosts,omitempty"`
	Listeners       []diagListener      `json:"listeners,omitempty"`
	WinINetProxy    map[string]string   `json:"wininetProxy,omitempty"`
	WinHTTPProxy    string              `json:"winhttpProxy,omitempty"`
	ScutilProxy     map[string]string   `json:"scutilProxy,omitempty"`
	ScutilDNS       []string            `json:"scutilDns,omitempty"`
	DNSServers      []string            `json:"dnsServers,omitempty"`
	DNSCacheAI      []diagDNSCacheEntry `json:"dnsCacheAi,omitempty"`
	EnvProxy        diagProxyEnv        `json:"envProxy,omitempty"`
	WSLDetected     bool                `json:"wslDetected,omitempty"`
	HelpersPresent  map[string]bool     `json:"helpersPresent,omitempty"`
	Processes       []diagProcess       `json:"processes,omitempty"`
	AISockets       []diagSocket        `json:"aiSockets,omitempty"`
	ActivitySummary any                 `json:"activitySummary,omitempty"`
	Notes           []string            `json:"notes,omitempty"`
}

type diagReport struct {
	SchemaVersion int              `json:"schemaVersion"`
	GeneratedAt   string           `json:"generatedAt"`
	Platform      string           `json:"platform"`
	Arch          string           `json:"arch"`
	AppVersion    string           `json:"appVersion,omitempty"`
	UserNote      string           `json:"userNote,omitempty"`
	Contact       string           `json:"contact,omitempty"`
	Findings      []string         `json:"findings"`
	UIState       json.RawMessage  `json:"uiState,omitempty"`
	RelayDiag     json.RawMessage  `json:"relayDiag,omitempty"`
	DNSResolve    []diagDNSResult  `json:"dnsResolve"`
	Adapters      []diagAdapter    `json:"adapters"`
	System        diagPlatformInfo `json:"system"`
}

type diagCommandResult struct {
	State      string `json:"state"` // "collected" | "sent" | "error"
	ReportID   string `json:"reportId,omitempty"`
	Detail     string `json:"detail,omitempty"`
	ReportJSON string `json:"reportJson,omitempty"`
	Rc         int    `json:"rc"`
}

var (
	credsInURLPattern      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/?#]+)@`)
	sensitiveTokenPattern  = regexp.MustCompile(`(?i)((?:^|[?&;#/\s])[a-z0-9_-]*(?:key|token|auth|pass|passwd|password|pwd|secret)=)([^&#;\s/]*)`)
	wininetProxySepPattern = regexp.MustCompile(`(?i);(?:(?:https?|socks[45]?|ftp)=|[a-z][a-z0-9+.-]*://)`)
)

func redactSensitiveTokens(s string) string {
	return sensitiveTokenPattern.ReplaceAllString(s, `${1}redacted`)
}

func isPortDigits(s string) bool {
	if len(s) == 0 || len(s) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

func looksLikeUnclosedCreds(seg, rest string) bool {
	restEnd := strings.IndexAny(rest, "/?# \t\r\n")
	if restEnd < 0 {
		restEnd = len(rest)
	}
	if !strings.Contains(rest[:restEnd], "@") {
		return false
	}
	tail := strings.TrimSpace(seg)
	if eq := strings.IndexByte(tail, '='); eq >= 0 {
		before := tail[:eq]
		token := before
		if ws := strings.LastIndexAny(before, " \t"); ws >= 0 {
			token = before[ws+1:]
		}
		if !strings.ContainsAny(before, "/?#@") && !strings.ContainsAny(token, ":") {
			tail = tail[eq+1:]
		}
	}
	if idx := strings.Index(tail, "://"); idx >= 0 {
		tail = tail[idx+3:]
	}
	if strings.ContainsAny(tail, "@/ ?#\t\r\n") {
		return false
	}
	colon := strings.LastIndexByte(tail, ':')
	if colon < 0 {
		return false
	}
	if !isPortDigits(tail[colon+1:]) {
		return true
	}
	hostPart := tail[:colon]
	return !strings.ContainsAny(hostPart, ".[]") && !strings.EqualFold(hostPart, "localhost")
}

func splitWinINetProxyEntries(s string) []string {
	matches := wininetProxySepPattern.FindAllStringIndex(s, -1)
	if len(matches) == 0 {
		return []string{s}
	}
	var parts []string
	last := 0
	for _, m := range matches {
		pos := m[0]
		if looksLikeUnclosedCreds(s[last:pos], s[pos+1:]) {
			continue
		}
		parts = append(parts, s[last:pos])
		last = pos + 1
	}
	parts = append(parts, s[last:])
	return parts
}

func sanitizeSingleProxyEntry(s string) string {
	if s == "" {
		return ""
	}
	prefix := ""
	val := s
	if eq := strings.IndexByte(s, '='); eq >= 0 {
		before := s[:eq]
		token := before
		if ws := strings.LastIndexAny(before, " \t"); ws >= 0 {
			token = before[ws+1:]
		}
		if !strings.ContainsAny(before, "/?#@") && !strings.ContainsAny(token, ":") && !sensitiveTokenPattern.MatchString(s[:eq+1]) {
			prefix = s[:eq+1]
			val = s[eq+1:]
		}
	}
	if u, err := url.Parse(val); err == nil && u.Scheme != "" && u.Host != "" {
		if u.User != nil {
			u.User = url.User("redacted")
		}
		return prefix + redactSensitiveTokens(u.String())
	}
	val = credsInURLPattern.ReplaceAllString(val, `${1}redacted@`)
	authEnd := strings.IndexAny(val, "/?#")
	if authEnd < 0 {
		authEnd = len(val)
	}
	if at := strings.LastIndex(val[:authEnd], "@"); at >= 0 {
		start := strings.LastIndexAny(val[:at], " \t") + 1
		val = val[:start] + "redacted@" + val[at+1:]
	}
	return prefix + redactSensitiveTokens(val)
}

func sanitizeProxyValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	parts := splitWinINetProxyEntries(s)
	if len(parts) > 1 {
		for i, part := range parts {
			parts[i] = sanitizeSingleProxyEntry(part)
		}
		return strings.Join(parts, ";")
	}
	return sanitizeSingleProxyEntry(s)
}

func truncateText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func isVPNLikeName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{
		"utun", "tun", "tap", "wg", "wireguard", "wintun", "openvpn",
		"tailscale", "zerotier", "happ", "sing-box", "singbox", "nekobox",
		"clash", "v2ray", "xray", "amnezia", "warp", "cloudflare", "vpn", "ppp",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func classifyProcessKind(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return ""
	}
	for _, kw := range []string{"ai exit guard", "aiexitguard", "guard-core", "local.aiexitguard"} {
		if strings.Contains(lower, kw) {
			return "guard"
		}
	}
	for _, kw := range []string{"vmmem", "wsl"} {
		if strings.Contains(lower, kw) {
			return "wsl"
		}
	}
	for _, kw := range []string{
		"codex", "claude", "antigravity", "language_server_windows", "language_server_macos", "t3 code", "cursor",
	} {
		if strings.Contains(lower, kw) {
			return "ai"
		}
	}
	for _, kw := range []string{
		"happ", "v2ray", "sing-box", "singbox", "clash", "nekobox", "nekoray",
		"xray", "wireguard", "openvpn", "amnezia", "warp-svc", "cloudflare-warp",
		"outline", "hiddify", "flclash", "mihomo", "proxifier", "proxycap",
	} {
		if strings.Contains(lower, kw) {
			return "vpn"
		}
	}
	return ""
}

func classifyRemoteAddr(ipStr string, port int) string {
	addr, err := netip.ParseAddr(strings.Trim(ipStr, "[]"))
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr == netip.MustParseAddr(ingressIP) && port == 443 {
		return "guard-ingress"
	}
	if addr.IsLoopback() && port == 39178 {
		return "guard-proxy"
	}
	if addr.IsLoopback() {
		return "loopback"
	}
	// RFC 2544 benchmark range 198.18.0.0/15 — commonly used by sing-box/Clash/v2rayN/Happ Fake-IP TUN!
	fakePrefix := netip.MustParsePrefix("198.18.0.0/15")
	if fakePrefix.Contains(addr) {
		return "fake-ip"
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return "private"
	}
	return "external"
}

func collectEnvProxy() map[string]string {
	keys := []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL",
	}
	out := map[string]string{}
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			out[k] = sanitizeProxyValue(v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func probeAIDNS(ctx context.Context) []diagDNSResult {
	out := make([]diagDNSResult, len(diagProbeDomains))
	type item struct {
		idx int
		res diagDNSResult
	}
	ch := make(chan item, len(diagProbeDomains))
	for i, host := range diagProbeDomains {
		go func(i int, host string) {
			c, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			addrs, err := net.DefaultResolver.LookupHost(c, host)
			if err != nil {
				ch <- item{i, diagDNSResult{Host: host, Error: describe(err)}}
				return
			}
			sort.Strings(addrs)
			ch <- item{i, diagDNSResult{Host: host, IPs: addrs}}
		}(i, host)
	}
	for range diagProbeDomains {
		it := <-ch
		out[it.idx] = it.res
	}
	return out
}

func collectNetAdapters() []diagAdapter {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []diagAdapter
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		up := iface.Flags&net.FlagUp != 0
		if !up {
			continue
		}
		addrs, _ := iface.Addrs()
		hasV4, hasV6 := false, false
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if ipnet.IP.To4() != nil {
					hasV4 = true
				} else if ipnet.IP.To16() != nil {
					hasV6 = true
				}
			}
		}
		out = append(out, diagAdapter{
			Name:    iface.Name,
			Up:      up,
			VPNLike: isVPNLikeName(iface.Name),
			HasIPv4: hasV4,
			HasIPv6: hasV6,
			Flags:   iface.Flags.String(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func computeDiagFindings(rep *diagReport) []string {
	seen := map[string]bool{}
	var out []string
	add := func(tag string) {
		if tag == "" || seen[tag] {
			return
		}
		seen[tag] = true
		out = append(out, tag)
	}

	if rep.Platform == "windows" {
		if rep.System.Hosts != nil {
			if !rep.System.Hosts.Readable {
				add("hosts_unreadable")
			} else if !rep.System.Hosts.HasGuardBlock {
				add("hosts_missing_guard_block")
			}
			if len(rep.System.Hosts.Conflicts) > 0 {
				add("hosts_conflicting_entries")
			}
			if rep.System.Hosts.ReparsePoint {
				add("hosts_reparse_point")
			}
		}
		for _, d := range rep.DNSResolve {
			if d.Host == "chatgpt.com" || d.Host == "api.openai.com" || d.Host == "claude.ai" {
				hasIngress := false
				for _, ip := range d.IPs {
					if ip == ingressIP || strings.EqualFold(ip, "::ffff:"+ingressIP) {
						hasIngress = true
					}
				}
				if len(d.IPs) > 0 && !hasIngress {
					add("dns_not_loopback:" + d.Host + "=" + d.IPs[0])
				}
			}
		}
		if rep.System.WinINetProxy["ProxyEnable"] == "1" {
			add("wininet_proxy_enabled")
		}
		if rep.System.WinINetProxy["AutoConfigURL"] != "" {
			add("wininet_pac_enabled")
		}
		if rep.System.WinHTTPProxy != "" && !strings.Contains(strings.ToLower(rep.System.WinHTTPProxy), "direct access") && !strings.Contains(strings.ToLower(rep.System.WinHTTPProxy), "прямой доступ") {
			add("winhttp_proxy_set")
		}
		has39178, has443Guard, other443 := false, false, false
		for _, l := range rep.System.Listeners {
			if l.Port == 39178 {
				has39178 = true
			}
			if l.Port == 443 {
				if l.Address == ingressIP {
					has443Guard = true
				} else if l.Address == "0.0.0.0" || l.Address == "::" {
					other443 = true
				}
			}
		}
		if !has39178 {
			add("local_proxy_39178_not_listening")
		}
		if !has443Guard {
			add("ingress_443_not_listening")
		}
		if other443 {
			add("port_443_wildcard_listener")
		}
	}

	if rep.Platform == "darwin" {
		if rep.System.ScutilProxy["HTTPEnable"] == "1" || rep.System.ScutilProxy["HTTPSEnable"] == "1" || rep.System.ScutilProxy["SOCKSEnable"] == "1" {
			add("macos_system_proxy_enabled")
		}
	}

	if len(rep.System.EnvProxy.Process) > 0 || len(rep.System.EnvProxy.User) > 0 || len(rep.System.EnvProxy.Machine) > 0 {
		add("env_proxy_set")
	}
	if rep.System.WSLDetected {
		add("wsl_running")
	}
	for _, a := range rep.Adapters {
		if a.VPNLike {
			add("vpn_adapter_active")
			break
		}
	}
	for _, p := range rep.System.Processes {
		if p.Kind == "vpn" {
			add("vpn_process:" + strings.ToLower(p.Name))
		}
	}
	for _, s := range rep.System.AISockets {
		switch s.RemoteClass {
		case "fake-ip":
			add("ai_socket_via_vpn_fake_ip:" + s.Process)
		case "external":
			if s.RemotePort == 443 {
				add("ai_socket_direct_443:" + s.Process)
			}
		case "loopback":
			if s.RemotePort != 0 && s.RemotePort != 443 && s.RemotePort != 39178 {
				add(fmt.Sprintf("ai_socket_other_local_proxy:%s:%d", s.Process, s.RemotePort))
			}
		}
	}
	if len(rep.RelayDiag) > 0 {
		var rd desktopDiagSnapshot
		if json.Unmarshal(rep.RelayDiag, &rd) == nil {
			if rd.IngressListening && rd.Ingress.Accepted == 0 {
				add("ingress_zero_connections")
			}
			if rd.Ingress.EmptySNI > 0 {
				add("ingress_empty_sni")
			}
			if rd.Ingress.UnmappedSNI > 0 {
				add("ingress_unmapped_sni:" + strings.Join(rd.Ingress.UnmappedHosts, ","))
			}
			if rd.Ingress.ConnectRejected > 0 {
				add("ingress_connect_rejected")
			}
		}
	}
	return out
}

func collectDiagnosticReport(ctx context.Context, input diagInput) diagReport {
	collectCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	var dnsRes []diagDNSResult
	var adapters []diagAdapter
	var sysInfo diagPlatformInfo

	doneDNS := make(chan struct{})
	doneNet := make(chan struct{})
	doneSys := make(chan struct{})
	go func() { defer close(doneDNS); dnsRes = probeAIDNS(collectCtx) }()
	go func() { defer close(doneNet); adapters = collectNetAdapters() }()
	go func() { defer close(doneSys); sysInfo = collectPlatformDiagnostics(collectCtx) }()
	<-doneDNS
	<-doneNet
	<-doneSys

	if sysInfo.EnvProxy.Process == nil {
		sysInfo.EnvProxy.Process = collectEnvProxy()
	}

	rep := diagReport{
		SchemaVersion: diagSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Platform:      runtime.GOOS,
		Arch:          runtime.GOARCH,
		AppVersion:    truncateText(input.AppVersion, 64),
		UserNote:      truncateText(input.UserNote, 2000),
		Contact:       truncateText(input.Contact, 120),
		UIState:       input.UIState,
		RelayDiag:     input.RelayDiag,
		DNSResolve:    dnsRes,
		Adapters:      adapters,
		System:        sysInfo,
	}
	rep.Findings = computeDiagFindings(&rep)
	if rep.Findings == nil {
		rep.Findings = []string{}
	}
	return rep
}

func uploadDiagnosticReport(ctx context.Context, rep diagReport, reportBytes []byte) diagCommandResult {
	return uploadDiagnosticReportToURLs(ctx, rep, reportBytes, storeBaseURLs())
}

func uploadDiagnosticReportToURLs(ctx context.Context, rep diagReport, reportBytes []byte, urls []string) diagCommandResult {
	envelope := map[string]any{
		"platform":   rep.Platform,
		"appVersion": rep.AppVersion,
		"userNote":   rep.UserNote,
		"contact":    rep.Contact,
		"findings":   rep.Findings,
		"report":     json.RawMessage(reportBytes),
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return diagCommandResult{State: "error", Detail: "Не удалось сериализовать отчёт.", ReportJSON: string(reportBytes), Rc: 1}
	}
	var lastErr error
	var lastStatus int
	var lastStatusText string
	var lastBody []byte
	for idx, base := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/diagnostics", bytes.NewReader(body))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "AI-Exit-Guard/"+rep.AppVersion)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if ctx.Err() != nil {
				break
			}
			continue
		}
		lastStatus = resp.StatusCode
		lastStatusText = resp.Status
		lastBody = respBody
		if resp.StatusCode >= 500 && idx+1 < len(urls) {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		break
	}
	if lastStatus == 0 {
		detail := "Не удалось связаться с сервером диагностики. Можно сохранить или скопировать отчёт вручную."
		if lastErr != nil && ctx.Err() != nil {
			detail = "Отправка отчёта отменена."
		}
		return diagCommandResult{
			State:      "error",
			Detail:     detail,
			ReportJSON: string(reportBytes),
			Rc:         1,
		}
	}
	if lastStatus != http.StatusCreated && lastStatus != http.StatusOK {
		detail := fmt.Sprintf("Сервер ответил %s", lastStatusText)
		var parsedErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(lastBody, &parsedErr) == nil && parsedErr.Error != "" {
			detail = parsedErr.Error
		}
		return diagCommandResult{
			State:      "error",
			Detail:     detail,
			ReportJSON: string(reportBytes),
			Rc:         1,
		}
	}
	var parsed struct {
		ReportID string `json:"reportId"`
	}
	if err := json.Unmarshal(lastBody, &parsed); err != nil || parsed.ReportID == "" {
		return diagCommandResult{
			State:      "error",
			Detail:     "Некорректный ответ сервера диагностики.",
			ReportJSON: string(reportBytes),
			Rc:         1,
		}
	}
	return diagCommandResult{
		State:      "sent",
		ReportID:   parsed.ReportID,
		ReportJSON: string(reportBytes),
		Rc:         0,
	}
}

func diagCommand(ctx context.Context, action string) int {
	var input diagInput
	if raw, err := io.ReadAll(io.LimitReader(os.Stdin, 256*1024)); err == nil {
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
		if len(trimmed) > 0 {
			_ = json.Unmarshal(trimmed, &input)
		}
	}
	rep := collectDiagnosticReport(ctx, input)
	pretty, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(diagCommandResult{State: "error", Detail: err.Error(), Rc: 1})
		return 1
	}

	var out diagCommandResult
	switch action {
	case "collect":
		out = diagCommandResult{State: "collected", ReportJSON: string(pretty), Rc: 0}
	case "send":
		out = uploadDiagnosticReport(ctx, rep, pretty)
	default:
		fmt.Fprintln(os.Stderr, "unknown diag action:", action)
		return 2
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return 1
	}
	return out.Rc
}
