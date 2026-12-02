package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestSanitizeProxyValueStripsCredentials(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"http://alice:s3cr3t@1.2.3.4:8080", "http://redacted@1.2.3.4:8080"},
		{"socks5://user:p@ss@proxy.local:1080", "socks5://redacted@proxy.local:1080"},
		{"http=bob:pass@127.0.0.1:7890;https=carol:pw@127.0.0.1:7890", "http=redacted@127.0.0.1:7890;https=redacted@127.0.0.1:7890"},
		{"http=http://alice:s3cr3t@1.2.3.4:8080;https=https://bob:pw@5.6.7.8:8443", "http=http://redacted@1.2.3.4:8080;https=https://redacted@5.6.7.8:8443"},
		{"http://alice:s3cr3t@1.2.3.4:8080;https://bob:pw@5.6.7.8:8443", "http://redacted@1.2.3.4:8080;https://redacted@5.6.7.8:8443"},
		{"https://pac.example.com/proxy.pac?token=tok123&key=k456&mode=auto", "https://pac.example.com/proxy.pac?token=redacted&key=redacted&mode=auto"},
		{"https://pac.example.com/proxy.pac?apikey=ak789&passwd=pw1&pwd=pw2#token=fragtok&client_secret=csec", "https://pac.example.com/proxy.pac?apikey=redacted&passwd=redacted&pwd=redacted#token=redacted&client_secret=redacted"},
		{"https://pac.example.com/auth=myauth/pass=mypw/password=mypw2/secret=mysec/proxy.pac?api_key=sk-1", "https://pac.example.com/auth=redacted/pass=redacted/password=redacted/secret=redacted/proxy.pac?api_key=redacted"},
		{"http://alice:p;ass@1.2.3.4:8080", "http://redacted@1.2.3.4:8080"},
		{"socks5://user:p@ss;123@proxy.local:1080", "socks5://redacted@proxy.local:1080"},
		{"http=bob:p;w@127.0.0.1:7890;https=carol:s;ec@127.0.0.1:7890", "http=redacted@127.0.0.1:7890;https=redacted@127.0.0.1:7890"},
		{"http://user:a;http=fake@1.2.3.4:8080", "http://redacted@1.2.3.4:8080"},
		{"http://alice:1234;http=fake@1.2.3.4:8080", "http://redacted@1.2.3.4:8080"},
		{"alice:p=ass@1.2.3.4:8080", "redacted@1.2.3.4:8080"},
		{"Proxy Server(s) :  http=bob:pass@1.2.3.4:8080;https=carol:pw@5.6.7.8:8080", "Proxy Server(s) :  http=redacted@1.2.3.4:8080;https=redacted@5.6.7.8:8080"},
		{"127.0.0.1:10808", "127.0.0.1:10808"},
		{"", ""},
	}
	for _, tc := range cases {
		got := sanitizeProxyValue(tc.in)
		if got != tc.want {
			t.Errorf("sanitizeProxyValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
		for _, secret := range []string{"s3cr3t", "bob", "carol", "p@ss", "tok123", "k456", "myauth", "mypw", "mysec", "sk-1", "ak789", "pw1", "pw2", "fragtok", "csec", "p;ass", "p;w", "s;ec", "fake", "p=ass"} {
			if strings.Contains(got, secret) {
				t.Errorf("sanitizeProxyValue(%q) leaked secret %q: %q", tc.in, secret, got)
			}
		}
	}
}

func TestClassifyRemoteAddr(t *testing.T) {
	if got := classifyRemoteAddr("127.0.0.2", 443); got != "guard-ingress" {
		t.Fatalf("got %q, want guard-ingress", got)
	}
	if got := classifyRemoteAddr("127.0.0.1", 39178); got != "guard-proxy" {
		t.Fatalf("got %q, want guard-proxy", got)
	}
	if got := classifyRemoteAddr("127.0.0.1", 10808); got != "loopback" {
		t.Fatalf("got %q, want loopback", got)
	}
	if got := classifyRemoteAddr("198.18.0.42", 443); got != "fake-ip" {
		t.Fatalf("got %q, want fake-ip", got)
	}
	if got := classifyRemoteAddr("104.18.32.47", 443); got != "external" {
		t.Fatalf("got %q, want external", got)
	}
}

func TestComputeDiagFindingsWindowsCodexScenarios(t *testing.T) {
	relayJSON, _ := json.Marshal(desktopDiagSnapshot{
		IngressListening: true,
		Ingress: ingressSnapshot{
			Accepted:      0,
			UnmappedSNI:   1,
			UnmappedHosts: []string{"codex-edge.openai.com"},
		},
	})
	rep := diagReport{
		Platform:  "windows",
		RelayDiag: relayJSON,
		DNSResolve: []diagDNSResult{
			{Host: "chatgpt.com", IPs: []string{"198.18.0.5"}},
			{Host: "api.openai.com", IPs: []string{"127.0.0.2"}},
		},
		Adapters: []diagAdapter{
			{Name: "Happ TUN", Up: true, VPNLike: true},
		},
		System: diagPlatformInfo{
			Hosts: &diagHostsInfo{
				Readable:      true,
				HasGuardBlock: false,
			},
			WinINetProxy: map[string]string{"ProxyEnable": "1"},
			WSLDetected:  true,
			Listeners:    []diagListener{{Address: "127.0.0.1", Port: 39178}},
			AISockets: []diagSocket{
				{Process: "codex", Proto: "tcp", RemoteClass: "fake-ip", RemotePort: 443},
				{Process: "codex", Proto: "tcp", RemoteClass: "loopback", RemotePort: 10808},
			},
		},
	}
	findings := computeDiagFindings(&rep)
	for _, want := range []string{
		"hosts_missing_guard_block",
		"dns_not_loopback:chatgpt.com=198.18.0.5",
		"wininet_proxy_enabled",
		"ingress_443_not_listening",
		"wsl_running",
		"vpn_adapter_active",
		"ai_socket_via_vpn_fake_ip:codex",
		"ai_socket_other_local_proxy:codex:10808",
		"ingress_zero_connections",
		"ingress_unmapped_sni:codex-edge.openai.com",
	} {
		if !slices.Contains(findings, want) {
			t.Errorf("missing expected finding %q in %v", want, findings)
		}
	}
}

func TestUploadDiagnosticReport(t *testing.T) {
	var received map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/diagnostics" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true,"reportId":"DBG-A1B2C3"}`))
	}))
	defer srv.Close()

	t.Setenv("AI_GUARD_STORE_URL", srv.URL)
	rep := diagReport{
		SchemaVersion: diagSchemaVersion,
		Platform:      "windows",
		AppVersion:    "1.2.3",
		UserNote:      "Codex empty connections",
		Contact:       "@tester",
		Findings:      []string{"vpn_adapter_active"},
	}
	raw, _ := json.Marshal(rep)
	res := uploadDiagnosticReport(context.Background(), rep, raw)
	if res.State != "sent" || res.ReportID != "DBG-A1B2C3" || res.Rc != 0 {
		t.Fatalf("unexpected upload result: %+v", res)
	}
	if received["platform"] != "windows" || received["userNote"] != "Codex empty connections" {
		t.Fatalf("unexpected payload sent to server: %+v", received)
	}
}

func TestUploadDiagnosticReportFailover(t *testing.T) {
	fail500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer fail500.Close()
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true,"reportId":"DBG-FALLBACK"}`))
	}))
	defer okSrv.Close()

	rep := diagReport{SchemaVersion: diagSchemaVersion, Platform: "darwin", AppVersion: "1.0.0", Findings: []string{}}
	raw, _ := json.Marshal(rep)

	// Failover on 5xx.
	res := uploadDiagnosticReportToURLs(context.Background(), rep, raw, []string{fail500.URL, okSrv.URL})
	if res.State != "sent" || res.ReportID != "DBG-FALLBACK" || res.Rc != 0 {
		t.Fatalf("5xx failover failed: %+v", res)
	}
	// Failover on network error.
	res2 := uploadDiagnosticReportToURLs(context.Background(), rep, raw, []string{"http://127.0.0.1:1", okSrv.URL})
	if res2.State != "sent" || res2.ReportID != "DBG-FALLBACK" || res2.Rc != 0 {
		t.Fatalf("network failover failed: %+v", res2)
	}
}

func TestIngressAllowedAcceptsAISubdomainsRejectsSharedGoogle(t *testing.T) {
	for _, allow := range []string{
		"api.openai.com",
		"chatgpt.com",
		"ws.chatgpt.com",
		"realtime.chatgpt.com",
		"codex-edge.openai.com",
		"claude.ai",
		"api.anthropic.com",
		"generativelanguage.googleapis.com",
	} {
		if !ingressAllowed(allow) {
			t.Errorf("expected ingressAllowed(%q) = true", allow)
		}
	}
	for _, deny := range []string{
		"example.org",
		"accounts.google.com",
		"oauth2.googleapis.com",
		"github.com",
		"notopenai.com",
	} {
		if ingressAllowed(deny) {
			t.Errorf("expected ingressAllowed(%q) = false", deny)
		}
	}
}
