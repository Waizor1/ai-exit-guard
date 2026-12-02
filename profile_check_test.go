package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestSavedProfileMeasurement(t *testing.T) {
	good := profileMeasurement{"192.0.2.19", "DE"}
	for _, tc := range []struct {
		want     string
		expected string
		rows     []profileMeasurement
	}{
		{"ok", good.IP, []profileMeasurement{good, good}},
		{"changed", "192.0.2.20", []profileMeasurement{good}},
		{"inconsistent", "", []profileMeasurement{good, {"192.0.2.20", "DE"}}},
		{"inconsistent", "", []profileMeasurement{good, {good.IP, "NL"}}},
		{"unavailable", good.IP, []profileMeasurement{good, {}}},
		{"unavailable", good.IP, []profileMeasurement{{good.IP, "XX"}}},
	} {
		got := summarizeProfile(tc.rows, tc.expected)
		if got.Status != tc.want || (tc.want == "ok" || tc.want == "changed") && got.profileMeasurement != good {
			t.Fatalf("%s: %#v", tc.want, got)
		}
	}
}
func TestSavedProfileChecksOnlySelectedHostsThroughProxy(t *testing.T) {
	for _, service := range []string{"Claude", "ChatGPT", "Antigravity", ""} {
		t.Run("service-"+service, func(t *testing.T) {
			var mu sync.Mutex
			seen := map[string]bool{}
			p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "CONNECT" {
					t.Errorf("unexpected method %s", r.Method)
				}
				mu.Lock()
				seen[r.Host] = true
				mu.Unlock()
				w.WriteHeader(http.StatusProxyAuthRequired)
			}))
			defer p.Close()
			u, _ := url.Parse(p.URL)
			port, _ := strconv.Atoi(u.Port())
			ep := proxySpec{Scheme: "http", Host: u.Hostname(), Port: port, User: "user", Password: "secret"}
			input, _ := json.Marshal(profileRequest{Endpoint: ep, Service: service})
			var out bytes.Buffer
			if n := profileCheckCommand(context.Background(), bytes.NewReader(input), &out); n != 0 {
				t.Fatal(n)
			}
			if out.String() != "{\"IP\":\"\",\"Country\":\"\",\"Status\":\"unavailable\"}\n" {
				t.Fatal("unexpected response or credentials exposed")
			}
			want := []string{}
			for _, target := range targets {
				if service == "" || serviceForHost(target.host) == service {
					want = append(want, target.host)
				}
			}
			if service == "Antigravity" {
				want = []string{"accounts.google.com", "ip123.in"}
			}
			mu.Lock()
			defer mu.Unlock()
			if len(want) != len(seen) {
				t.Fatal("unexpected proxy destinations", seen)
			}
			for _, h := range want {
				if !seen[h+":443"] {
					t.Fatal("missing destination", h)
				}
			}
		})
	}
}

func TestGoogleProfileIdentity(t *testing.T) {
	const validTrace = "h=www.cloudflare.com\nip=1.1.1.1\nloc=US"
	for _, tc := range []struct {
		name, identity, trace, country, wantIP, errorText string
		wantPrimary, wantFallback                         bool
	}{
		{"IP123 preferred", `{"ip":"8.8.8.8"}`, validTrace, "DE", "8.8.8.8", "", true, false},
		{"IP123 unavailable", "", validTrace, "DE", "1.1.1.1", "", false, true},
		{"invalid primary identity", `{"ip":"10.0.0.1"}`, validTrace, "DE", "1.1.1.1", "", false, true},
		{"unexpected trace host", "", "h=example.org\nip=1.1.1.1", "DE", "", "внешний IP", false, true},
		{"private trace IP", "", "h=www.cloudflare.com\nip=127.0.0.1", "DE", "", "внешний IP", false, true},
		{"absent Google region", "", validTrace, "XX", "1.1.1.1", "Google не сообщил страну", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fallback bool
			var primaryRequests int
			client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				var body string
				code := http.StatusOK
				switch {
				case r.URL.Host == googleHost && r.URL.Path == "/ServiceLogin":
					body = `<input name="region" value="` + tc.country + `">`
				case r.URL.Host == "ip123.in" && r.URL.Path == "/api/v2/ip.json":
					primaryRequests++
					body = tc.identity
					if body == "" {
						code = http.StatusServiceUnavailable
					}
				case r.URL.Host == fallbackIdentityHost && r.URL.Path == "/cdn-cgi/trace":
					body, fallback = tc.trace, true
				default:
					t.Errorf("unexpected request to %s", r.URL)
					code = http.StatusForbidden
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			row, primary, err := measureGoogle(context.Background(), client)
			if primaryRequests != 1 {
				t.Fatalf("IP123 identity requests = %d", primaryRequests)
			}
			if row.IP != tc.wantIP || primary != tc.wantPrimary || fallback != tc.wantFallback {
				t.Fatalf("row=%+v primary=%v fallback=%v", row, primary, fallback)
			}
			if tc.country != "XX" && row.Country != tc.country {
				t.Fatalf("lost verified Google country %q", tc.country)
			}
			if tc.errorText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errorText) {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil || row.Country != tc.country {
				t.Fatalf("Google country = %q, err=%v", row.Country, err)
			}
			if tc.wantFallback && summarizeProfile([]profileMeasurement{row}, "8.8.8.8").Status != "changed" {
				t.Fatal("fallback identity bypassed the saved IP pin")
			}
		})
	}
}
func TestGoogleFallbackUsesConfiguredTunnel(t *testing.T) {
	seen := make(chan string, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			t.Errorf("method = %s", r.Method)
		}
		seen <- r.Host
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	c := (proxySpec{Scheme: "http", Host: u.Hostname(), Port: port}).probeClient()
	defer c.CloseIdleConnections()
	if _, _, err := measureGoogle(context.Background(), c); err == nil {
		t.Fatal("refused upstream accepted")
	}
	close(seen)
	hosts := map[string]int{}
	for host := range seen {
		hosts[host]++
	}
	for _, h := range []string{googleHost, "ip123.in", fallbackIdentityHost} {
		if hosts[h+":443"] != 1 {
			t.Fatalf("unexpected CONNECT destinations %v", hosts)
		}
	}
	if aiHost(fallbackIdentityHost) {
		t.Fatal("diagnostic fallback became a relay destination")
	}
}

func TestSavedSingleProfilePreservesPartialEvidence(t *testing.T) {
	for _, tc := range []struct {
		row    profileMeasurement
		status string
	}{
		{profileMeasurement{Country: "RU"}, "unavailable"},
		{profileMeasurement{IP: "8.8.8.8"}, "changed"},
		{profileMeasurement{IP: "1.1.1.1"}, "unavailable"},
	} {
		r := summarizeProfile([]profileMeasurement{tc.row}, "1.1.1.1")
		if r.profileMeasurement != tc.row || r.Status != tc.status {
			t.Fatal(r)
		}
	}
}

func TestSummarizePrecheck(t *testing.T) {
	de := profileMeasurement{"192.0.2.10", "DE"}
	nl := profileMeasurement{"192.0.2.20", "NL"}
	us := profileMeasurement{"192.0.2.30", "US"}

	for _, tc := range []struct {
		name         string
		measurements map[string][]profileMeasurement
		expected     string
		wantStatus   string
		wantIP       string
		wantCountry  string
		wantServices map[string]string
	}{
		{
			name: "all ok",
			measurements: map[string][]profileMeasurement{
				"Claude":      {de, de},
				"ChatGPT":     {de, de},
				"Antigravity": {de},
			},
			wantStatus:   "ok",
			wantIP:       de.IP,
			wantCountry:  de.Country,
			wantServices: map[string]string{"Claude": "ok", "ChatGPT": "ok", "Antigravity": "ok"},
		},
		{
			name: "prefers Claude then ChatGPT then Antigravity for top-level IP and country",
			measurements: map[string][]profileMeasurement{
				"Claude":      {de, de},
				"ChatGPT":     {nl, nl},
				"Antigravity": {us},
			},
			wantStatus:   "ok",
			wantIP:       de.IP,
			wantCountry:  de.Country,
			wantServices: map[string]string{"Claude": "ok", "ChatGPT": "ok", "Antigravity": "ok"},
		},
		{
			name: "partial where Antigravity fails",
			measurements: map[string][]profileMeasurement{
				"Claude":      {de, de},
				"ChatGPT":     {de, de},
				"Antigravity": {{}},
			},
			wantStatus:   "partial",
			wantIP:       de.IP,
			wantCountry:  de.Country,
			wantServices: map[string]string{"Claude": "ok", "ChatGPT": "ok", "Antigravity": "fail"},
		},
		{
			name: "partial falls back to ChatGPT when Claude fails",
			measurements: map[string][]profileMeasurement{
				"Claude":      {{}, {}},
				"ChatGPT":     {nl, nl},
				"Antigravity": {us},
			},
			wantStatus:   "partial",
			wantIP:       nl.IP,
			wantCountry:  nl.Country,
			wantServices: map[string]string{"Claude": "fail", "ChatGPT": "ok", "Antigravity": "ok"},
		},
		{
			name: "partial falls back to Antigravity when others fail",
			measurements: map[string][]profileMeasurement{
				"Claude":      {{}, {}},
				"ChatGPT":     {{de.IP, "XX"}, {de.IP, "XX"}},
				"Antigravity": {us},
			},
			wantStatus:   "partial",
			wantIP:       us.IP,
			wantCountry:  us.Country,
			wantServices: map[string]string{"Claude": "fail", "ChatGPT": "fail", "Antigravity": "ok"},
		},
		{
			name: "all fail",
			measurements: map[string][]profileMeasurement{
				"Claude":      {{}, {}},
				"ChatGPT":     {{de.IP, "XX"}, {de.IP, "XX"}},
				"Antigravity": {{}},
			},
			wantStatus:   "fail",
			wantIP:       "",
			wantCountry:  "",
			wantServices: map[string]string{"Claude": "fail", "ChatGPT": "fail", "Antigravity": "fail"},
		},
		{
			name: "expected IP mismatch returns changed",
			measurements: map[string][]profileMeasurement{
				"Claude":      {nl, nl},
				"ChatGPT":     {nl, nl},
				"Antigravity": {nl},
			},
			expected:     de.IP,
			wantStatus:   "fail",
			wantIP:       nl.IP,
			wantCountry:  nl.Country,
			wantServices: map[string]string{"Claude": "changed", "ChatGPT": "changed", "Antigravity": "changed"},
		},
		{
			name: "inconsistent service hosts",
			measurements: map[string][]profileMeasurement{
				"Claude":      {de, nl},
				"ChatGPT":     {nl, nl},
				"Antigravity": {nl},
			},
			wantStatus:   "partial",
			wantIP:       nl.IP,
			wantCountry:  nl.Country,
			wantServices: map[string]string{"Claude": "inconsistent", "ChatGPT": "ok", "Antigravity": "ok"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := summarizePrecheck(tc.measurements, tc.expected)
			if got.Status != tc.wantStatus || got.IP != tc.wantIP || got.Country != tc.wantCountry {
				t.Fatalf("got status=%q ip=%q country=%q, want status=%q ip=%q country=%q", got.Status, got.IP, got.Country, tc.wantStatus, tc.wantIP, tc.wantCountry)
			}
			if len(got.Services) != len(tc.wantServices) {
				t.Fatalf("services len=%d, want %d: %#v", len(got.Services), len(tc.wantServices), got.Services)
			}
			for svc, wantSvcStatus := range tc.wantServices {
				if got.Services[svc].Status != wantSvcStatus {
					t.Fatalf("service %s status=%q, want %q (%#v)", svc, got.Services[svc].Status, wantSvcStatus, got.Services[svc])
				}
			}
		})
	}
}

func TestRunPrecheck(t *testing.T) {
	makeClient := func(claudeIP, claudeLoc, chatgptIP, chatgptLoc, googleIP, googleLoc string, failGoogle, failAll bool, claudeSecondIP string) *http.Client {
		return &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			if failAll {
				return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			switch r.URL.Host {
			case "claude.ai":
				body := "h=claude.ai\nip=" + claudeIP + "\nloc=" + claudeLoc + "\n"
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			case "api.anthropic.com":
				ip := claudeIP
				if claudeSecondIP != "" {
					ip = claudeSecondIP
				}
				body := "h=api.anthropic.com\nip=" + ip + "\nloc=" + claudeLoc + "\n"
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			case "chatgpt.com", "api.openai.com":
				body := "h=" + r.URL.Host + "\nip=" + chatgptIP + "\nloc=" + chatgptLoc + "\n"
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			case googleHost:
				if failGoogle {
					return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				body := `<input name="region" value="` + googleLoc + `">`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			case "ip123.in":
				if failGoogle {
					return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				body := `{"ip":"` + googleIP + `"}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			case fallbackIdentityHost:
				return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(""))}, nil
			default:
				t.Errorf("unexpected host %s", r.URL.Host)
				return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
		})}
	}

	t.Run("all ok", func(t *testing.T) {
		client := makeClient("192.0.2.10", "DE", "192.0.2.10", "DE", "192.0.2.10", "DE", false, false, "")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "ok" || report.IP != "192.0.2.10" || report.Country != "DE" || report.ElapsedMs < 0 {
			t.Fatalf("unexpected report: %#v", report)
		}
		for _, svc := range services {
			if got := report.Services[svc]; got.Status != "ok" || got.IP != "192.0.2.10" || got.Country != "DE" || got.Detail != "" {
				t.Fatalf("service %s: %#v", svc, got)
			}
		}
	})

	t.Run("partial where Antigravity fails", func(t *testing.T) {
		client := makeClient("192.0.2.10", "DE", "192.0.2.10", "DE", "", "", true, false, "")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "partial" || report.IP != "192.0.2.10" || report.Country != "DE" {
			t.Fatalf("unexpected report: %#v", report)
		}
		if report.Services["Claude"].Status != "ok" || report.Services["ChatGPT"].Status != "ok" {
			t.Fatalf("expected Claude and ChatGPT ok: %#v", report.Services)
		}
		if ag := report.Services["Antigravity"]; ag.Status != "fail" || ag.Detail == "" {
			t.Fatalf("expected Antigravity fail with detail: %#v", ag)
		}
	})

	t.Run("all fail", func(t *testing.T) {
		client := makeClient("", "", "", "", "", "", false, true, "")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "fail" || report.IP != "" || report.Country != "" {
			t.Fatalf("unexpected report: %#v", report)
		}
		for _, svc := range services {
			if got := report.Services[svc]; got.Status != "fail" || got.Detail == "" {
				t.Fatalf("service %s: %#v", svc, got)
			}
		}
	})

	t.Run("expected IP mismatch returns changed", func(t *testing.T) {
		client := makeClient("192.0.2.99", "NL", "192.0.2.99", "NL", "192.0.2.99", "NL", false, false, "")
		report := runPrecheck(context.Background(), client, "192.0.2.10")
		if report.Status != "fail" || report.IP != "192.0.2.99" || report.Country != "NL" {
			t.Fatalf("unexpected report: %#v", report)
		}
		for _, svc := range services {
			if got := report.Services[svc]; got.Status != "changed" || got.IP != "192.0.2.99" || got.Country != "NL" {
				t.Fatalf("service %s: %#v", svc, got)
			}
		}
	})

	t.Run("inconsistent Claude hosts", func(t *testing.T) {
		client := makeClient("192.0.2.10", "DE", "192.0.2.20", "NL", "192.0.2.20", "NL", false, false, "192.0.2.11")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "partial" || report.IP != "192.0.2.20" || report.Country != "NL" {
			t.Fatalf("unexpected report: %#v", report)
		}
		if cl := report.Services["Claude"]; cl.Status != "inconsistent" || cl.Detail == "" {
			t.Fatalf("expected inconsistent Claude: %#v", cl)
		}
	})

	t.Run("unsupported country RU fails all services while preserving IP and country", func(t *testing.T) {
		client := makeClient("192.0.2.50", "RU", "192.0.2.50", "RU", "192.0.2.50", "RU", false, false, "")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "fail" || report.IP != "192.0.2.50" || report.Country != "RU" {
			t.Fatalf("unexpected report: %#v", report)
		}
		for _, svc := range services {
			got := report.Services[svc]
			if got.Status != "unsupported" || got.IP != "192.0.2.50" || got.Country != "RU" || got.Detail != "страна не поддерживается" {
				t.Fatalf("service %s: %#v", svc, got)
			}
		}
	})

	t.Run("unsupported country UA fails all services", func(t *testing.T) {
		client := makeClient("192.0.2.51", "UA", "192.0.2.51", "UA", "192.0.2.51", "UA", false, false, "")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "fail" || report.IP != "192.0.2.51" || report.Country != "UA" {
			t.Fatalf("unexpected report: %#v", report)
		}
		for _, svc := range services {
			if got := report.Services[svc]; got.Status != "unsupported" || got.Detail != "страна не поддерживается" {
				t.Fatalf("service %s: %#v", svc, got)
			}
		}
	})

	t.Run("partial country support MD ok for Claude/ChatGPT unsupported for Antigravity", func(t *testing.T) {
		client := makeClient("192.0.2.52", "MD", "192.0.2.52", "MD", "192.0.2.52", "MD", false, false, "")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "partial" || report.IP != "192.0.2.52" || report.Country != "MD" {
			t.Fatalf("unexpected report: %#v", report)
		}
		if report.Services["Claude"].Status != "ok" || report.Services["ChatGPT"].Status != "ok" {
			t.Fatalf("expected Claude and ChatGPT ok: %#v", report.Services)
		}
		if ag := report.Services["Antigravity"]; ag.Status != "unsupported" || ag.Country != "MD" || ag.Detail != "страна не поддерживается" {
			t.Fatalf("expected Antigravity unsupported: %#v", ag)
		}
	})

	t.Run("partial country support VE ok for Antigravity unsupported for Claude/ChatGPT", func(t *testing.T) {
		client := makeClient("192.0.2.53", "VE", "192.0.2.53", "VE", "192.0.2.53", "VE", false, false, "")
		report := runPrecheck(context.Background(), client, "")
		if report.Status != "partial" || report.IP != "192.0.2.53" || report.Country != "VE" {
			t.Fatalf("unexpected report: %#v", report)
		}
		if report.Services["Antigravity"].Status != "ok" {
			t.Fatalf("expected Antigravity ok: %#v", report.Services)
		}
		for _, svc := range []string{"Claude", "ChatGPT"} {
			if got := report.Services[svc]; got.Status != "unsupported" || got.Country != "VE" || got.Detail != "страна не поддерживается" {
				t.Fatalf("expected %s unsupported: %#v", svc, got)
			}
		}
	})
}

func TestPrecheckCommandInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"malformed json", "{not-json"},
		{"oversized", strings.Repeat(" ", 8193)},
		{"invalid scheme", `{"Scheme":"ftp","Host":"192.0.2.1","Port":8080}`},
		{"missing host", `{"Scheme":"http","Host":"","Port":8080}`},
		{"invalid port", `{"Scheme":"http","Host":"192.0.2.1","Port":0}`},
		{"password without user", `{"Scheme":"http","Host":"192.0.2.1","Port":8080,"Password":"secret"}`},
		{"local guard port", `{"Scheme":"http","Host":"127.0.0.1","Port":39178}`},
		{"invalid expected ip", `{"Scheme":"http","Host":"192.0.2.1","Port":8080,"Expected":"not-an-ip"}`},
		{"private expected ip", `{"Scheme":"http","Host":"192.0.2.1","Port":8080,"Expected":"127.0.0.1"}`},
		{"ambiguous wrapper and flat fields", `{"Host":"192.0.2.1","Endpoint":{"Scheme":"http","Host":"192.0.2.2","Port":8080}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if rc := precheckCommand(context.Background(), strings.NewReader(tc.input), &out); rc != 2 {
				t.Fatalf("rc=%d, want 2 (out=%q)", rc, out.String())
			}
			if out.Len() != 0 {
				t.Fatalf("expected empty output on rc 2, got %q", out.String())
			}
		})
	}
}

func TestPrecheckCommandThroughProxy(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		name := "flat-spec"
		if wrapped {
			name = "wrapped-endpoint"
		}
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			seen := map[string]bool{}
			p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "CONNECT" {
					t.Errorf("unexpected method %s", r.Method)
				}
				mu.Lock()
				seen[r.Host] = true
				mu.Unlock()
				w.WriteHeader(http.StatusProxyAuthRequired)
			}))
			defer p.Close()

			u, _ := url.Parse(p.URL)
			port, _ := strconv.Atoi(u.Port())
			ep := proxySpec{Scheme: "http", Host: u.Hostname(), Port: port, User: "proxy-user", Password: "proxy-secret"}
			var input []byte
			if wrapped {
				input, _ = json.Marshal(struct {
					Endpoint proxySpec
					Expected string
				}{Endpoint: ep, Expected: "192.0.2.10"})
			} else {
				input, _ = json.Marshal(struct {
					proxySpec
					Expected string
				}{proxySpec: ep, Expected: "192.0.2.10"})
			}

			var out bytes.Buffer
			if rc := precheckCommand(context.Background(), bytes.NewReader(input), &out); rc != 0 {
				t.Fatalf("rc=%d, want 0", rc)
			}
			raw := out.String()
			if strings.Contains(raw, "proxy-user") || strings.Contains(raw, "proxy-secret") {
				t.Fatalf("credentials leaked in output: %q", raw)
			}
			if strings.Count(raw, "\n") != 1 {
				t.Fatalf("expected single JSON line, got %q", raw)
			}

			var report precheckReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatalf("invalid json %q: %v", raw, err)
			}
			if report.Status != "fail" || report.IP != "" || report.Country != "" || report.ElapsedMs < 0 {
				t.Fatalf("unexpected report: %#v", report)
			}
			for _, svc := range services {
				got, ok := report.Services[svc]
				if !ok || got.Status != "fail" || !strings.Contains(got.Detail, "логин или пароль") {
					t.Fatalf("service %s: %#v", svc, got)
				}
			}

			mu.Lock()
			defer mu.Unlock()
			wantHosts := []string{"claude.ai", "api.anthropic.com", "chatgpt.com", "api.openai.com", googleHost, identityHost}
			if len(seen) != len(wantHosts) {
				t.Fatalf("unexpected proxy destinations %v", seen)
			}
			for _, h := range wantHosts {
				if !seen[h+":443"] {
					t.Fatalf("missing destination %s in %v", h, seen)
				}
			}
		})
	}
}
