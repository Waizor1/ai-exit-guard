package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func tlsClientForServer(srv *httptest.Server) *http.Client {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func TestReputationCacheHitIPChangeAndForceRefresh(t *testing.T) {
	var mu sync.Mutex
	currentIP := "198.51.100.10"
	currentCountry := "DE"
	currentClaudeTrust := 91.0
	currentChatGPTTrust := 84.0
	currentRisk := 7.0
	counts := map[string]int{}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ip := currentIP
		country := currentCountry
		claudeTrust := currentClaudeTrust
		chatgptTrust := currentChatGPTTrust
		risk := currentRisk
		counts[r.Host+r.URL.Path]++
		mu.Unlock()

		switch {
		case r.Host == "ip123.in" && r.URL.Path == "/api/v2/ip.json":
			fmt.Fprintf(w, `{"ip":%q}`, ip)
		case r.Host == "ip123.in" && r.URL.Path == "/api/v2/ai_trust":
			fmt.Fprintf(w, `{"code":0,"data":{"claude":{"trust_score":%.1f},"chatgpt":{"trust_score":%.1f}}}`, claudeTrust, chatgptTrust)
		case r.Host == "ip123.in" && r.URL.Path == "/api/v2/search_ip_page":
			qIP := r.URL.Query().Get("ip")
			fmt.Fprintf(w, `{"code":0,"data":{"ip":%q,"fraud_score":%.1f}}`, qIP, risk)
		case r.Host == "ipinfo.io":
			reqIP := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/json")
			fmt.Fprintf(w, `{"ip":%q,"country":%q,"org":"AS64500 Example Net","privacy":{"hosting":true}}`, reqIP, country)
		case r.URL.Path == "/cdn-cgi/trace":
			fmt.Fprintf(w, "h=%s\nip=%s\nloc=%s\n", r.Host, ip, country)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), reputationCacheFilename)
	runOnce := func(cache *reputationCache, force bool) map[string]result {
		client := tlsClientForServer(srv)
		defer client.CloseIdleConnections()
		c := checker{
			ctx:             context.Background(),
			client:          client,
			cache:           cache,
			forceReputation: force,
		}
		c.trace = func(ctx context.Context, address string) ([]byte, error) {
			b, _, err := get(ctx, client, address)
			return b, err
		}
		out := map[string]result{}
		for r := range c.results() {
			out[r.Host] = r
		}
		return out
	}

	// 1. Cold cache: measures IP123 + IPinfo and saves atomically to disk.
	cache1 := newReputationCache(cachePath)
	res1 := runOnce(cache1, false)
	for _, tgt := range targets {
		r := res1[tgt.host]
		if r.IP != "198.51.100.10" || r.AssessmentIP != "198.51.100.10" || r.Status != "green" || !r.InfoChecked || r.Country != "DE" || !valid(r.Risk) || *r.Risk != 7.0 {
			t.Fatalf("cold run %s: %+v", tgt.host, r)
		}
		if r.Network != "AS64500 Example Net" || !reflect.DeepEqual(r.Signals, []string{"Hosting"}) {
			t.Fatalf("cold run %s metadata: net=%q signals=%v", tgt.host, r.Network, r.Signals)
		}
	}

	// Verify file persisted with 0600 perms (Unix).
	st, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("cache file missing: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatalf("cache file mode = %o, want 0600", st.Mode().Perm())
	}

	// 2. Warm reload from disk with unchanged IP: MUST make 0 calls to ip123.in and ipinfo.io!
	mu.Lock()
	counts = map[string]int{}
	mu.Unlock()

	cache2 := newReputationCache(cachePath)
	res2 := runOnce(cache2, false)
	mu.Lock()
	for key, n := range counts {
		if strings.HasPrefix(key, "ip123.in") || strings.HasPrefix(key, "ipinfo.io") || strings.HasPrefix(key, "ipwho.is") || strings.HasPrefix(key, "api.ip.sb") {
			mu.Unlock()
			t.Fatalf("cache hit made unexpected reputation/geo request %q (%d times)", key, n)
		}
	}
	for _, tgt := range targets {
		if counts[tgt.host+"/cdn-cgi/trace"] != 1 {
			mu.Unlock()
			t.Fatalf("expected fresh trace for %s, got %v", tgt.host, counts)
		}
	}
	mu.Unlock()

	for _, tgt := range targets {
		r := res2[tgt.host]
		if r.IP != "198.51.100.10" || r.AssessmentIP != "198.51.100.10" || r.Status != "green" || !r.InfoChecked || r.Country != "DE" || r.TraceCountry != "DE" || !valid(r.Risk) || *r.Risk != 7.0 {
			t.Fatalf("cached run %s: %+v", tgt.host, r)
		}
	}

	// 3. IP changes -> cache MISS -> fresh IP123 & IPinfo measurement -> caches new IP (including red/amber thresholds).
	mu.Lock()
	currentIP = "203.0.113.20"
	currentCountry = "NL"
	currentClaudeTrust = 20.0  // red (<= 100/3)
	currentChatGPTTrust = 50.0 // amber (<= 200/3)
	currentRisk = 42.0
	counts = map[string]int{}
	mu.Unlock()

	res3 := runOnce(cache2, false)
	mu.Lock()
	if counts["ip123.in/api/v2/ip.json"] == 0 || counts["ip123.in/api/v2/ai_trust"] == 0 || counts["ip123.in/api/v2/search_ip_page"] == 0 || counts["ipinfo.io/203.0.113.20/json"] == 0 {
		mu.Unlock()
		t.Fatalf("IP change did not re-measure reputation: %v", counts)
	}
	mu.Unlock()
	if res3["claude.ai"].Status != "red" || res3["chatgpt.com"].Status != "amber" || res3["claude.ai"].Country != "NL" {
		t.Fatalf("IP change classification wrong: claude=%+v chatgpt=%+v", res3["claude.ai"], res3["chatgpt.com"])
	}

	// 4. Subsequent check on new IP -> cache HIT with 0 ip123/ipinfo calls, exact red/amber status & details preserved.
	mu.Lock()
	counts = map[string]int{}
	mu.Unlock()
	res4 := runOnce(newReputationCache(cachePath), false)
	mu.Lock()
	for key := range counts {
		if strings.HasPrefix(key, "ip123.in") || strings.HasPrefix(key, "ipinfo.io") {
			mu.Unlock()
			t.Fatalf("second run on new IP queried %q: %v", key, counts)
		}
	}
	mu.Unlock()
	if res4["claude.ai"].Status != "red" || res4["claude.ai"].Detail != "Высокий риск IP123" ||
		res4["chatgpt.com"].Status != "amber" || res4["chatgpt.com"].Detail != "Средняя оценка доверия" ||
		!valid(res4["claude.ai"].Risk) || *res4["claude.ai"].Risk != 42.0 {
		t.Fatalf("cached red/amber mismatch: claude=%+v chatgpt=%+v", res4["claude.ai"], res4["chatgpt.com"])
	}

	// 5. Force refresh bypasses cache and updates stored reputation.
	mu.Lock()
	currentClaudeTrust = 95.0
	currentChatGPTTrust = 96.0
	currentRisk = 3.0
	currentCountry = "FR"
	counts = map[string]int{}
	mu.Unlock()

	res5 := runOnce(cache2, true)
	mu.Lock()
	if counts["ip123.in/api/v2/ai_trust"] == 0 || counts["ipinfo.io/203.0.113.20/json"] == 0 {
		mu.Unlock()
		t.Fatalf("force refresh did not call ip123/ipinfo: %v", counts)
	}
	mu.Unlock()
	if res5["claude.ai"].Status != "green" || res5["claude.ai"].Country != "FR" || *res5["claude.ai"].Risk != 3.0 {
		t.Fatalf("force refresh result: %+v", res5["claude.ai"])
	}

	// 6. Non-forced run after force refresh uses updated cache with 0 ip123/ipinfo calls.
	mu.Lock()
	counts = map[string]int{}
	mu.Unlock()
	res6 := runOnce(newReputationCache(cachePath), false)
	mu.Lock()
	for key := range counts {
		if strings.HasPrefix(key, "ip123.in") || strings.HasPrefix(key, "ipinfo.io") {
			mu.Unlock()
			t.Fatalf("post-force cached run queried %q: %v", key, counts)
		}
	}
	mu.Unlock()
	if res6["claude.ai"].Status != "green" || res6["claude.ai"].Country != "FR" || *res6["claude.ai"].Risk != 3.0 {
		t.Fatalf("post-force cached result mismatch: %+v", res6["claude.ai"])
	}
}

func TestReputationCacheNeverCachesIncompleteFailedOrSplit(t *testing.T) {
	cases := []struct {
		name           string
		trustIP        string
		omitTrust      bool
		failRisk       bool
		omitCountry    bool
		failAllGeo     bool
	}{
		{name: "split exit", trustIP: "198.51.100.99"},
		{name: "missing trust score", trustIP: "198.51.100.10", omitTrust: true},
		{name: "missing risk score", trustIP: "198.51.100.10", failRisk: true},
		{name: "missing info country", trustIP: "198.51.100.10", omitCountry: true},
		{name: "all geo failed", trustIP: "198.51.100.10", failAllGeo: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Host == "ip123.in" && r.URL.Path == "/api/v2/ip.json":
					fmt.Fprintf(w, `{"ip":%q}`, tc.trustIP)
				case r.Host == "ip123.in" && r.URL.Path == "/api/v2/ai_trust":
					if tc.omitTrust {
						fmt.Fprint(w, `{"code":0,"data":{"chatgpt":{"trust_score":90}}}`)
					} else {
						fmt.Fprint(w, `{"code":0,"data":{"claude":{"trust_score":90},"chatgpt":{"trust_score":90}}}`)
					}
				case r.Host == "ip123.in" && r.URL.Path == "/api/v2/search_ip_page":
					if tc.failRisk {
						http.Error(w, "unavailable", http.StatusForbidden)
						return
					}
					fmt.Fprintf(w, `{"code":0,"data":{"ip":%q,"fraud_score":5}}`, r.URL.Query().Get("ip"))
				case r.Host == "ipinfo.io":
					if tc.failAllGeo {
						http.Error(w, "rate limited", http.StatusTooManyRequests)
						return
					}
					if tc.omitCountry {
						fmt.Fprint(w, `{"ip":"198.51.100.10","org":"AS64500"}`)
						return
					}
					fmt.Fprint(w, `{"ip":"198.51.100.10","country":"DE","org":"AS64500"}`)
				case r.Host == "ipwho.is" || r.Host == "api.ip.sb":
					http.Error(w, "unavailable", http.StatusForbidden)
				case r.URL.Path == "/cdn-cgi/trace":
					fmt.Fprintf(w, "h=%s\nip=198.51.100.10\nloc=DE\n", r.Host)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			cachePath := filepath.Join(t.TempDir(), reputationCacheFilename)
			cache := newReputationCache(cachePath)
			client := tlsClientForServer(srv)
			defer client.CloseIdleConnections()
			c := checker{
				ctx:    context.Background(),
				client: client,
				cache:  cache,
			}
			c.trace = func(ctx context.Context, address string) ([]byte, error) {
				b, _, err := get(ctx, client, address)
				return b, err
			}
			var final result
			for r := range c.resultsFor([]target{{"claude.ai", "claude"}}) {
				final = r
			}
			if final.IP != "198.51.100.10" {
				t.Fatalf("case %q trace failed unexpectedly: %+v", tc.name, final)
			}
			if tc.trustIP != "198.51.100.10" && final.Status != "split" {
				t.Fatalf("case %q expected split status, got %+v", tc.name, final)
			}
			if tc.failRisk && final.Risk != nil {
				t.Fatalf("case %q expected nil risk, got %+v", tc.name, final)
			}
			if tc.failAllGeo && final.InfoChecked {
				t.Fatalf("case %q expected InfoChecked=false, got %+v", tc.name, final)
			}

			if _, ok := cache.GetTarget("198.51.100.10", "claude"); ok {
				t.Fatalf("case %q unexpectedly cached incomplete/split entry", tc.name)
			}
			if _, ok := newReputationCache(cachePath).GetTarget("198.51.100.10", "claude"); ok {
				t.Fatalf("case %q persisted incomplete/split entry to disk", tc.name)
			}
		})
	}
}

func TestCheckGoogleCacheHitIPChangeAndUnverifiedNotCached(t *testing.T) {
	var mu sync.Mutex
	currentIP := "198.51.100.55"
	currentCountry := "DE"
	currentRisk := 4.0
	failIP123IP := false
	counts := map[string]int{}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ip := currentIP
		country := currentCountry
		risk := currentRisk
		failPrimary := failIP123IP
		counts[r.Host+r.URL.Path]++
		mu.Unlock()

		switch {
		case r.Host == googleHost && r.URL.Path == "/ServiceLogin":
			fmt.Fprintf(w, `<input name="region" value="%s">`, country)
		case r.Host == fallbackIdentityHost && r.URL.Path == "/cdn-cgi/trace":
			fmt.Fprintf(w, "h=%s\nip=%s\nloc=%s\n", fallbackIdentityHost, ip, country)
		case r.Host == "ip123.in" && r.URL.Path == "/api/v2/ip.json":
			if failPrimary {
				http.Error(w, "down", http.StatusForbidden)
				return
			}
			fmt.Fprintf(w, `{"ip":%q}`, ip)
		case r.Host == "ip123.in" && r.URL.Path == "/api/v2/search_ip_page":
			fmt.Fprintf(w, `{"code":0,"data":{"ip":%q,"fraud_score":%.1f}}`, r.URL.Query().Get("ip"), risk)
		case r.Host == "ipinfo.io":
			reqIP := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/json")
			fmt.Fprintf(w, `{"ip":%q,"country":%q,"org":"AS64500 Google Route"}`, reqIP, country)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), reputationCacheFilename)
	cache := newReputationCache(cachePath)
	probe := tlsClientForServer(srv)
	defer probe.CloseIdleConnections()
	direct := tlsClientForServer(srv)
	defer direct.CloseIdleConnections()

	// 1. If IP123 fails verification (primary == false), Antigravity MUST NOT cache the IP.
	mu.Lock()
	failIP123IP = true
	mu.Unlock()
	rUnverified := checkGoogleWithClients(context.Background(), probe, direct, cache, false)
	if rUnverified.Status != "google" || rUnverified.AssessmentIP != "" {
		t.Fatalf("unexpected unverified google result: %+v", rUnverified)
	}
	if _, ok := cache.GetGoogle(currentIP); ok {
		t.Fatal("unverified Antigravity IP was cached")
	}

	// 2. Full verified run populates cache.
	mu.Lock()
	failIP123IP = false
	counts = map[string]int{}
	mu.Unlock()
	r1 := checkGoogleWithClients(context.Background(), probe, direct, cache, false)
	if r1.Status != "google" || r1.IP != "198.51.100.55" || r1.AssessmentIP != "198.51.100.55" || !valid(r1.Risk) || *r1.Risk != 4.0 || !r1.InfoChecked || r1.Country != "DE" {
		t.Fatalf("first google check failed: %+v", r1)
	}

	// 3. Second check on unchanged IP -> cache HIT with 0 calls to ip123.in and ipinfo.io!
	mu.Lock()
	counts = map[string]int{}
	mu.Unlock()
	r2 := checkGoogleWithClients(context.Background(), probe, direct, newReputationCache(cachePath), false)
	mu.Lock()
	if counts[googleHost+"/ServiceLogin"] != 1 || counts[fallbackIdentityHost+"/cdn-cgi/trace"] != 1 {
		mu.Unlock()
		t.Fatalf("expected googleRegion + cloudflare trace on cached check, got %v", counts)
	}
	for key := range counts {
		if strings.HasPrefix(key, "ip123.in") || strings.HasPrefix(key, "ipinfo.io") {
			mu.Unlock()
			t.Fatalf("cached Antigravity check queried %q: %v", key, counts)
		}
	}
	mu.Unlock()
	if r2.Status != "google" || r2.AssessmentIP != "198.51.100.55" || !valid(r2.Risk) || *r2.Risk != 4.0 || r2.Country != "DE" || !r2.InfoChecked {
		t.Fatalf("cached google check mismatch: %+v", r2)
	}

	// 4. IP changes -> cache MISS -> calls ip123.in & ipinfo.io and caches new IP.
	mu.Lock()
	currentIP = "203.0.113.77"
	currentCountry = "NL"
	currentRisk = 11.0
	counts = map[string]int{}
	mu.Unlock()
	r3 := checkGoogleWithClients(context.Background(), probe, direct, cache, false)
	mu.Lock()
	if counts["ip123.in/api/v2/ip.json"] == 0 || counts["ip123.in/api/v2/search_ip_page"] == 0 || counts["ipinfo.io/203.0.113.77/json"] == 0 {
		mu.Unlock()
		t.Fatalf("IP change did not re-verify Antigravity: %v", counts)
	}
	mu.Unlock()
	if r3.IP != "203.0.113.77" || r3.AssessmentIP != "203.0.113.77" || r3.Country != "NL" || *r3.Risk != 11.0 {
		t.Fatalf("IP change google result: %+v", r3)
	}

	// 5. forceReputation=true refreshes even when IP is cached.
	mu.Lock()
	currentRisk = 2.0
	counts = map[string]int{}
	mu.Unlock()
	r4 := checkGoogleWithClients(context.Background(), probe, direct, cache, true)
	mu.Lock()
	if counts["ip123.in/api/v2/ip.json"] == 0 || counts["ip123.in/api/v2/search_ip_page"] == 0 || counts["ipinfo.io/203.0.113.77/json"] == 0 {
		mu.Unlock()
		t.Fatalf("forced Antigravity check skipped refresh: %v", counts)
	}
	mu.Unlock()
	if !valid(r4.Risk) || *r4.Risk != 2.0 {
		t.Fatalf("forced Antigravity risk not refreshed: %+v", r4)
	}
}

func TestGeneralRiskFallbackViaProxy(t *testing.T) {
	var directCalls, proxyCalls int
	direct := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		directCalls++
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("blocked")), Header: make(http.Header)}, nil
	})}
	upstream := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		proxyCalls++
		if r.URL.Host != "ip123.in" || r.URL.Path != "/api/v2/search_ip_page" || r.URL.Query().Get("ip") != "198.51.100.10" {
			t.Fatalf("unexpected proxy risk URL %s", r.URL)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"code":0,"data":{"ip":"198.51.100.10","fraud_score":12}}`)),
			Header:     make(http.Header),
		}, nil
	})}

	c := checker{ctx: context.Background(), client: direct, upstream: upstream}
	got := c.general("198.51.100.10")
	if got.err != nil || !valid(got.value) || *got.value != 12.0 {
		t.Fatalf("expected risk 12 via proxy fallback, got %+v", got)
	}
	if directCalls != 1 || proxyCalls != 1 {
		t.Fatalf("expected 1 direct + 1 proxy call, got direct=%d proxy=%d", directCalls, proxyCalls)
	}
}

func TestEnrichmentMultiStrategyFallback(t *testing.T) {
	t.Run("ipinfo direct fails -> ipinfo via proxy succeeds", func(t *testing.T) {
		direct := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		})}
		upstream := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "ipinfo.io" {
				t.Fatalf("expected ipinfo.io via proxy first, got %s", r.URL.Host)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"ip":"198.51.100.10","country":"NL","org":"AS64500 Proxy"}`)),
				Header:     make(http.Header),
			}, nil
		})}
		var e enrichment
		e.lookupWithFallback(context.Background(), direct, upstream, "198.51.100.10")
		if e.err != nil || e.info.Country != "NL" || e.info.Org != "AS64500 Proxy" {
			t.Fatalf("unexpected enrichment: info=%+v err=%v", e.info, e.err)
		}
	})

	t.Run("ipinfo fails -> ipwho.is succeeds with IP validation", func(t *testing.T) {
		direct := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "ipwho.is" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"ip":"198.51.100.10","success":true,"country_code":"de","connection":{"org":"Hetzner Online"}}`)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		})}
		var e enrichment
		e.lookupWithFallback(context.Background(), direct, nil, "198.51.100.10")
		if e.err != nil || e.info.Country != "DE" || e.info.Org != "Hetzner Online" {
			t.Fatalf("unexpected ipwho.is fallback: info=%+v err=%v", e.info, e.err)
		}
	})

	t.Run("ipwho.is mismatched IP or success=false rejected -> api.ip.sb succeeds", func(t *testing.T) {
		for _, badWhois := range []string{
			`{"ip":"8.8.8.8","success":true,"country_code":"US","connection":{"org":"Spoofed"}}`,
			`{"ip":"198.51.100.10","success":false,"country_code":"DE","connection":{"org":"Failed"}}`,
		} {
			direct := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Host {
				case "ipinfo.io":
					return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
				case "ipwho.is":
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(badWhois)), Header: make(http.Header)}, nil
				case "api.ip.sb":
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"ip":"198.51.100.10","country_code":"FR","organization":"Scaleway"}`)),
						Header:     make(http.Header),
					}, nil
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
				}
			})}
			var e enrichment
			e.lookupWithFallback(context.Background(), direct, nil, "198.51.100.10")
			if e.err != nil || e.info.Country != "FR" || e.info.Org != "Scaleway" {
				t.Fatalf("expected api.ip.sb fallback for %s: info=%+v err=%v", badWhois, e.info, e.err)
			}
		}
	})

	t.Run("api.ip.sb mismatched IP rejected", func(t *testing.T) {
		direct := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "api.ip.sb" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"ip":"8.8.8.8","country_code":"US","organization":"Wrong"}`)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		})}
		var e enrichment
		e.lookupWithFallback(context.Background(), direct, nil, "198.51.100.10")
		if e.err == nil {
			t.Fatalf("mismatched api.ip.sb IP was accepted: %+v", e.info)
		}
	})
}

func TestTrustAtResilientRecoversAndHonorsAuthAndCancel(t *testing.T) {
	origBackoffs := trustRetryBackoffs
	trustRetryBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 15 * time.Millisecond}
	defer func() { trustRetryBackoffs = origBackoffs }()

	t.Run("recovers after connection-close mismatch on first attempt", func(t *testing.T) {
		var ipCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/ip.json":
				n := ipCalls.Add(1)
				if n == 1 {
					// Force first != second failure on Attempt 1.
					w.Header().Set("Connection", "close")
				}
				fmt.Fprint(w, `{"ip":"198.51.100.10"}`)
			case "/ai_trust":
				fmt.Fprint(w, `{"code":0,"data":{"claude":{"trust_score":88},"chatgpt":{"trust_score":91}}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		got := trustAtResilient(context.Background(), srv.Client(), srv.URL)
		if got.err != nil || got.ip != "198.51.100.10" || !valid(got.scores["claude"].Score) || *got.scores["claude"].Score != 88 {
			t.Fatalf("trustAtResilient did not recover: %+v", got)
		}
		if ipCalls.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", ipCalls.Load())
		}
	})

	t.Run("stops immediately on errProxyAuth", func(t *testing.T) {
		var calls atomic.Int32
		client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, errProxyAuth
		})}
		got := trustAtResilient(context.Background(), client, "https://ip123.in/api/v2")
		if !errors.Is(got.err, errProxyAuth) || calls.Load() != 1 {
			t.Fatalf("expected immediate stop on errProxyAuth, got calls=%d err=%v", calls.Load(), got.err)
		}
	})

	t.Run("stops on context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int32
		client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			cancel()
			return nil, errors.New("boom")
		})}
		got := trustAtResilient(ctx, client, "https://ip123.in/api/v2")
		if got.err == nil || calls.Load() != 1 {
			t.Fatalf("expected stop after cancel, got calls=%d err=%v", calls.Load(), got.err)
		}
	})
}

func TestCloneClientHTTP11PreservesProxyAndForcesTCP4(t *testing.T) {
	var dialedNetwork string
	proxyURL := &url.URL{Scheme: "http", Host: "127.0.0.1:39178"}
	base := &http.Client{
		Timeout: 9 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			Proxy:             http.ProxyURL(proxyURL),
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialedNetwork = network
				return nil, errors.New("stop")
			},
		},
	}
	cloned := cloneClientHTTP11(base, true)
	if cloned == base {
		t.Fatal("expected distinct cloned client")
	}
	tr := cloned.Transport.(*http.Transport)
	if tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 {
		t.Fatalf("expected HTTP/1.1 forced, got ForceAttemptHTTP2=%v TLSNextProto=%v", tr.ForceAttemptHTTP2, tr.TLSNextProto)
	}
	if tr.Proxy == nil {
		t.Fatal("lost upstream Proxy")
	}
	gotProxy, err := tr.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "ip123.in"}})
	if err != nil || gotProxy.String() != proxyURL.String() {
		t.Fatalf("proxy mismatch: %v %v", gotProxy, err)
	}
	_, _ = tr.DialContext(context.Background(), "tcp", "ip123.in:443")
	if dialedNetwork != "tcp4" {
		t.Fatalf("expected tcp4 dial, got %q", dialedNetwork)
	}

	// Custom non-*http.Transport RoundTripper must be returned as-is.
	custom := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("mock")
	})}
	if cloneClientHTTP11(custom, true) != custom {
		t.Fatal("custom RoundTripper client should not be cloned")
	}
}

func TestGoogleExitIPThirdFallbackIpify(t *testing.T) {
	client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "ip123.in", fallbackIdentityHost:
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		case thirdIdentityHost:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ip":"198.51.100.88"}`)), Header: make(http.Header)}, nil
		default:
			t.Fatalf("unexpected host %s", r.URL.Host)
			return nil, nil
		}
	})}
	ip, primary, err := googleExitIP(context.Background(), client)
	if err != nil || primary || ip != "198.51.100.88" {
		t.Fatalf("expected ipify fallback 198.51.100.88, got ip=%q primary=%v err=%v", ip, primary, err)
	}
}

func TestReputationCacheEvictionPersistenceConcurrencyAndEnv(t *testing.T) {
	t.Run("env paths and force flag", func(t *testing.T) {
		t.Setenv("AI_GUARD_CACHE_DIR", "off")
		t.Setenv("AI_GUARD_VAULT_DIR", "/tmp/vault")
		if got := defaultReputationCache(); got != nil {
			t.Fatal("expected nil cache when AI_GUARD_CACHE_DIR=off")
		}
		dir := t.TempDir()
		t.Setenv("AI_GUARD_CACHE_DIR", dir)
		path, disabled := defaultReputationCachePath()
		if disabled || path != filepath.Join(dir, reputationCacheFilename) {
			t.Fatalf("cache dir path = %q disabled=%v", path, disabled)
		}
		t.Setenv("AI_GUARD_CACHE_DIR", "")
		t.Setenv("AI_GUARD_VAULT_DIR", dir)
		path, disabled = defaultReputationCachePath()
		if disabled || path != filepath.Join(dir, reputationCacheFilename) {
			t.Fatalf("vault dir path = %q disabled=%v", path, disabled)
		}
		t.Setenv("AI_GUARD_FORCE_REPUTATION", "1")
		if !forceReputationFromEnv() {
			t.Fatal("AI_GUARD_FORCE_REPUTATION=1 not respected")
		}
		t.Setenv("AI_GUARD_FORCE_REPUTATION", "0")
		if forceReputationFromEnv() {
			t.Fatal("AI_GUARD_FORCE_REPUTATION=0 unexpectedly true")
		}
	})

	t.Run("cap at 256 IPs evicting oldest and atomic disk persistence", func(t *testing.T) {
		cachePath := filepath.Join(t.TempDir(), reputationCacheFilename)
		cache := newReputationCache(cachePath)
		baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		tick := 0
		cache.now = func() time.Time {
			tick++
			return baseTime.Add(time.Duration(tick) * time.Second)
		}

		// Insert 260 distinct public IPs across 198.51.100.x and 203.0.113.x.
		ips := make([]string, 0, 260)
		for i := 1; i <= 200; i++ {
			ips = append(ips, fmt.Sprintf("198.51.100.%d", i))
		}
		for i := 1; i <= 60; i++ {
			ips = append(ips, fmt.Sprintf("203.0.113.%d", i))
		}
		for _, ip := range ips {
			cache.PutTarget(ip, "claude", 85, 5, "DE", "AS64500", []string{"Hosting"})
		}

		reloaded := newReputationCache(cachePath)
		if len(reloaded.entries) != maxCachedReputationIPs {
			t.Fatalf("reloaded entries = %d, want %d", len(reloaded.entries), maxCachedReputationIPs)
		}
		// The 4 oldest IPs must be evicted; the remaining 256 must hit.
		for i, ip := range ips {
			_, ok := reloaded.GetTarget(ip, "claude")
			want := i >= 4
			if ok != want {
				t.Fatalf("ip[%d]=%s present=%v, want %v", i, ip, ok, want)
			}
		}
	})

	t.Run("concurrent reads and writes are race-free", func(t *testing.T) {
		cachePath := filepath.Join(t.TempDir(), reputationCacheFilename)
		cache := newReputationCache(cachePath)
		var wg sync.WaitGroup
		for i := 1; i <= 16; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ip := fmt.Sprintf("198.51.100.%d", idx)
				cache.PutTarget(ip, "claude", 90, 4, "DE", "AS64500", []string{"Hosting"})
				cache.PutTarget(ip, "chatgpt", 82, 4, "DE", "AS64500", []string{"Hosting"})
				cache.PutGoogle(ip, 4, "DE", "AS64500", []string{"Hosting"})
				if hit, ok := cache.GetTarget(ip, "claude"); !ok || hit.Country != "DE" {
					t.Errorf("missing claude entry for %s", ip)
				}
				if hit, ok := cache.GetGoogle(ip); !ok || !hit.VerifiedIP123 {
					t.Errorf("missing google entry for %s", ip)
				}
			}(i)
		}
		wg.Wait()
	})
}

func TestResultIncompleteClassification(t *testing.T) {
	trust, risk := 90.0, 5.0
	completeClaude := result{
		Host:         "claude.ai",
		IP:           "198.51.100.10",
		AssessmentIP: "198.51.100.10",
		Status:       "green",
		TraceCountry: "DE",
		Country:      "DE",
		InfoChecked:  true,
		Trust:        &trust,
		Risk:         &risk,
	}
	if resultIncomplete(completeClaude, "Claude") {
		t.Fatal("complete Claude marked incomplete")
	}
	completeGoogle := result{
		Host:         googleHost,
		IP:           "198.51.100.10",
		AssessmentIP: "198.51.100.10",
		Status:       "google",
		TraceCountry: "DE",
		Country:      "DE",
		InfoChecked:  true,
		Risk:         &risk,
	}
	if resultIncomplete(completeGoogle, "Antigravity") {
		t.Fatal("complete Antigravity marked incomplete")
	}
	// Definitive auth error and split exit are not retried as incomplete.
	if resultIncomplete(result{Host: "claude.ai", Detail: "Проверка домена: прокси отклонил логин или пароль"}, "Claude") {
		t.Fatal("auth error marked incomplete")
	}
	if resultIncomplete(result{Host: "claude.ai", IP: "198.51.100.10", TraceCountry: "DE", AssessmentIP: "198.51.100.99", Status: "split"}, "Claude") {
		t.Fatal("split exit marked incomplete")
	}
	// Missing fields ARE incomplete.
	for name, mutate := range map[string]func(*result){
		"missing IP":           func(r *result) { r.IP = "" },
		"missing TraceCountry": func(r *result) { r.TraceCountry = "" },
		"missing AssessmentIP": func(r *result) { r.AssessmentIP = "" },
		"missing Risk":         func(r *result) { r.Risk = nil },
		"missing Trust":        func(r *result) { r.Trust = nil },
		"missing InfoChecked":  func(r *result) { r.InfoChecked = false },
	} {
		v := completeClaude
		mutate(&v)
		if !resultIncomplete(v, "Claude") {
			t.Errorf("%s was not marked incomplete", name)
		}
	}
}

func TestGoogleRegionResilientHTTP11Retry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			http.Error(w, "temporary overload", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, `<input name="region" value="DE">`)
	}))
	defer srv.Close()

	client := tlsClientForServer(srv)
	defer client.CloseIdleConnections()
	country, err := googleRegionResilient(context.Background(), client)
	if err != nil || country != "DE" || calls.Load() != 2 {
		t.Fatalf("expected HTTP/1.1 retry recovery, got country=%q calls=%d err=%v", country, calls.Load(), err)
	}
}

func TestDiagnosticProbeHostsDoNotBecomeRelayDestinations(t *testing.T) {
	for _, host := range []string{fallbackIdentityHost, thirdIdentityHost, "ipinfo.io", "ipwho.is", "api.ip.sb"} {
		if !isDiagnosticProbeHost(host) {
			t.Fatalf("diagnostic probe host %s not allowed in probeClient", host)
		}
		if aiHost(host) {
			t.Fatalf("diagnostic probe host %s leaked into aiHost", host)
		}
		req := httptest.NewRequest("CONNECT", "http://localhost", nil)
		req.Host = host + ":443"
		w := httptest.NewRecorder()
		(proxySpec{Scheme: "http", Host: "127.0.0.1", Port: 1}).ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("relay accepted diagnostic probe host %s with status %d", host, w.Code)
		}
	}
}

func TestCloneClientHTTP11NegotiatesHTTP11AgainstH2Server(t *testing.T) {
	origBackoffs := trustRetryBackoffs
	trustRetryBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 15 * time.Millisecond}
	defer func() { trustRetryBackoffs = origBackoffs }()

	var h2Hits, h1Hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 {
			h2Hits.Add(1)
			http.Error(w, "h2 broken", http.StatusBadGateway)
			return
		}
		if r.ProtoMajor != 1 {
			t.Errorf("unexpected proto %s", r.Proto)
			http.Error(w, "bad proto", http.StatusBadRequest)
			return
		}
		if r.TLS != nil && r.TLS.NegotiatedProtocol != "" && r.TLS.NegotiatedProtocol != "http/1.1" {
			t.Errorf("HTTP/1.1 fallback negotiated unexpected ALPN %q", r.TLS.NegotiatedProtocol)
		}
		h1Hits.Add(1)
		switch r.URL.Path {
		case "/ip.json":
			fmt.Fprint(w, `{"ip":"198.51.100.10"}`)
		case "/ai_trust":
			fmt.Fprint(w, `{"code":0,"data":{"claude":{"trust_score":91},"chatgpt":{"trust_score":89}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	base := srv.Client()
	base.Transport.(*http.Transport).ForceAttemptHTTP2 = true

	// Step 1: Verify base client negotiates HTTP/2 first (populating NextProtos with "h2").
	resp, err := base.Get(srv.URL + "/ip.json")
	if err != nil {
		t.Fatalf("base H2 request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || h2Hits.Load() == 0 {
		t.Fatalf("expected base client to negotiate H2 and hit 502, got status=%d h2Hits=%d", resp.StatusCode, h2Hits.Load())
	}

	// Step 2: cloneClientHTTP11 MUST force ALPN "http/1.1" and succeed against the same H2 server.
	h1 := cloneClientHTTP11(base, false)
	defer h1.CloseIdleConnections()
	tr := h1.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || !reflect.DeepEqual(tr.TLSClientConfig.NextProtos, []string{"http/1.1"}) {
		t.Fatalf("cloneClientHTTP11 NextProtos = %v, want [http/1.1]", tr.TLSClientConfig)
	}
	resp2, err := h1.Get(srv.URL + "/ip.json")
	if err != nil {
		t.Fatalf("cloned HTTP/1.1 client failed against H2 server: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || resp2.ProtoMajor != 1 || h1Hits.Load() == 0 {
		t.Fatalf("expected HTTP/1.1 200 recovery, got status=%d proto=%s h1Hits=%d", resp2.StatusCode, resp2.Proto, h1Hits.Load())
	}

	// Step 3: End-to-end trustAtResilient recovers from H2 failure via HTTP/1.1 fallback.
	h2Hits.Store(0)
	h1Hits.Store(0)
	got := trustAtResilient(context.Background(), base, srv.URL)
	if got.err != nil || got.ip != "198.51.100.10" || !valid(got.scores["claude"].Score) || *got.scores["claude"].Score != 91 {
		t.Fatalf("trustAtResilient failed to recover via HTTP/1.1: %+v", got)
	}
	if h2Hits.Load() == 0 || h1Hits.Load() < 2 {
		t.Fatalf("expected H2 attempts then HTTP/1.1 recovery, got h2=%d h1=%d", h2Hits.Load(), h1Hits.Load())
	}
}

func TestCheckGoogleDualStackParallelCacheAndEarlyMeasuring(t *testing.T) {
	var mu sync.Mutex
	cfIP := "2606:4700:4700::1111" // IPv6 from Cloudflare
	ip123IP := "198.51.100.55"     // IPv4 from IP123
	regionDelay := 120 * time.Millisecond
	var regionDone atomic.Bool
	var ip123StartedBeforeRegionDone atomic.Bool
	counts := map[string]int{}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.Host+r.URL.Path]++
		curCF := cfIP
		curIP123 := ip123IP
		delay := regionDelay
		mu.Unlock()

		switch {
		case r.Host == googleHost && r.URL.Path == "/ServiceLogin":
			time.Sleep(delay)
			regionDone.Store(true)
			fmt.Fprint(w, `<input name="region" value="DE">`)
		case r.Host == fallbackIdentityHost && r.URL.Path == "/cdn-cgi/trace":
			fmt.Fprintf(w, "h=%s\nip=%s\nloc=DE\n", fallbackIdentityHost, curCF)
		case r.Host == "ip123.in" && r.URL.Path == "/api/v2/ip.json":
			if !regionDone.Load() {
				ip123StartedBeforeRegionDone.Store(true)
			}
			fmt.Fprintf(w, `{"ip":%q}`, curIP123)
		case r.Host == "ip123.in" && r.URL.Path == "/api/v2/search_ip_page":
			time.Sleep(40 * time.Millisecond)
			fmt.Fprintf(w, `{"code":0,"data":{"ip":%q,"fraud_score":5}}`, r.URL.Query().Get("ip"))
		case r.Host == "ipinfo.io":
			reqIP := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/json")
			fmt.Fprintf(w, `{"ip":%q,"country":"DE","org":"AS64500 DualStack"}`, reqIP)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), reputationCacheFilename)
	cache := newReputationCache(cachePath)
	probe := tlsClientForServer(srv)
	defer probe.CloseIdleConnections()
	direct := tlsClientForServer(srv)
	defer direct.CloseIdleConnections()

	// 1. Cold dual-stack run: prefers IPv4 (198.51.100.55) over Cloudflare IPv6, runs IP123 in parallel with region,
	// emits early "measuring" observation, and stamps r.Checked AFTER measurement completes.
	var observations []result
	before := time.Now().UTC().Truncate(time.Second)
	r1 := checkGoogleObserved(context.Background(), probe, direct, cache, false, func(obs result) {
		observations = append(observations, obs)
	})
	if r1.Status != "google" || r1.IP != "198.51.100.55" || r1.AssessmentIP != "198.51.100.55" || !valid(r1.Risk) || *r1.Risk != 5 || r1.Country != "DE" {
		t.Fatalf("dual-stack cold run failed: %+v", r1)
	}
	if !ip123StartedBeforeRegionDone.Load() {
		t.Fatal("ip123 primary check waited for googleRegion instead of running in parallel")
	}
	if len(observations) == 0 || observations[0].Status != "measuring" || observations[0].IP != "198.51.100.55" {
		t.Fatalf("expected early measuring observation for 198.51.100.55, got %+v", observations)
	}
	checkedAt, err := time.Parse(time.RFC3339, r1.Checked)
	if err != nil || checkedAt.Before(before) {
		t.Fatalf("unexpected r.Checked=%q (before=%v, err=%v)", r1.Checked, before, err)
	}

	// 2. Warm dual-stack run: Cloudflare returns IPv6, IP123 returns cached IPv4 -> cache HIT with 0 risk/geo calls!
	mu.Lock()
	counts = map[string]int{}
	regionDelay = 10 * time.Millisecond
	mu.Unlock()
	r2 := checkGoogleWithClients(context.Background(), probe, direct, newReputationCache(cachePath), false)
	mu.Lock()
	riskCalls := counts["ip123.in/api/v2/search_ip_page"]
	geoCalls := counts["ipinfo.io/198.51.100.55/json"]
	mu.Unlock()
	if r2.Status != "google" || r2.IP != "198.51.100.55" || r2.AssessmentIP != "198.51.100.55" || riskCalls != 0 || geoCalls != 0 {
		t.Fatalf("warm dual-stack check failed cache hit: r=%+v riskCalls=%d geoCalls=%d", r2, riskCalls, geoCalls)
	}

	// 3. Genuine IPv4-vs-IPv4 split MUST NOT be masked by cached ip123IP.
	mu.Lock()
	cfIP = "203.0.113.99"
	ip123IP = "198.51.100.55"
	mu.Unlock()
	r3 := checkGoogleWithClients(context.Background(), probe, direct, cache, false)
	if r3.IP != "203.0.113.99" || r3.AssessmentIP != "198.51.100.55" {
		t.Fatalf("IPv4 split was masked by cache: %+v", r3)
	}
}

func TestPhaseTimeoutBoundsAndSingleAttemptRetries(t *testing.T) {
	origTrustBudget := trustPhaseBudget
	origBackoffs := trustRetryBackoffs
	origGenBudget := generalPhaseBudget
	origGenAttempt := generalAttemptBudget
	origEnrichBudget := enrichmentPhaseBudget
	origEnrichAttempt := enrichmentAttemptBudget
	defer func() {
		trustPhaseBudget = origTrustBudget
		trustRetryBackoffs = origBackoffs
		generalPhaseBudget = origGenBudget
		generalAttemptBudget = origGenAttempt
		enrichmentPhaseBudget = origEnrichBudget
		enrichmentAttemptBudget = origEnrichAttempt
	}()

	// 1. Verify strategies 1..3 in trustAtResilient do NOT run inner retryOnce (2 + 1 + 1 + 1 = 5 calls, not 8).
	trustPhaseBudget = 5 * time.Second
	trustRetryBackoffs = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond}
	var ipCalls atomic.Int32
	srv502 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip.json" {
			ipCalls.Add(1)
		}
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer srv502.Close()
	got := trustAtResilient(context.Background(), srv502.Client(), srv502.URL)
	if got.err == nil || ipCalls.Load() != 5 {
		t.Fatalf("expected 5 ip.json calls (2 on strategy 0 + 1 each on strategies 1..3), got %d (err=%v)", ipCalls.Load(), got.err)
	}

	// 2. Verify blackhole timeout caps on trustAtResilient, checker.general, and enrichment.lookupWithFallback.
	trustPhaseBudget = 220 * time.Millisecond
	generalPhaseBudget = 220 * time.Millisecond
	generalAttemptBudget = 70 * time.Millisecond
	enrichmentPhaseBudget = 220 * time.Millisecond
	enrichmentAttemptBudget = 60 * time.Millisecond

	blackhole := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer blackhole.Close()
	client := tlsClientForServer(blackhole)
	defer client.CloseIdleConnections()

	start := time.Now()
	if tr := trustAtResilient(context.Background(), client, "https://ip123.in/api/v2"); tr.err == nil {
		t.Fatal("blackhole trust unexpectedly succeeded")
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Fatalf("trustAtResilient exceeded phase budget: %v", d)
	}

	c := checker{ctx: context.Background(), client: client, upstream: client}
	start = time.Now()
	if rr := c.general("198.51.100.10"); rr.err == nil {
		t.Fatal("blackhole general unexpectedly succeeded")
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Fatalf("checker.general exceeded phase budget: %v", d)
	}

	var e enrichment
	start = time.Now()
	e.lookupWithFallback(context.Background(), client, client, "198.51.100.10")
	if e.err == nil {
		t.Fatal("blackhole enrichment unexpectedly succeeded")
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Fatalf("enrichment.lookupWithFallback exceeded phase budget: %v", d)
	}
}

func TestReputationCacheRejectsNaNAndInf(t *testing.T) {
	cache := newReputationCache("")
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.1, 100.1} {
		cache.PutTarget("198.51.100.10", "claude", bad, 5, "DE", "AS64500", nil)
		cache.PutTarget("198.51.100.10", "claude", 90, bad, "DE", "AS64500", nil)
		cache.PutGoogle("198.51.100.10", bad, "DE", "AS64500", nil)
	}
	if _, ok := cache.GetTarget("198.51.100.10", "claude"); ok {
		t.Fatal("NaN/Inf target entry was accepted into cache")
	}
	if _, ok := cache.GetGoogle("198.51.100.10"); ok {
		t.Fatal("NaN/Inf google entry was accepted into cache")
	}
	// Corrupt in-memory trust score with NaN -> GetTarget must reject it.
	risk := 5.0
	cache.entries["198.51.100.11"] = &cachedReputation{
		IP:          "198.51.100.11",
		Trust:       map[string]float64{"claude": math.NaN()},
		Risk:        &risk,
		Country:     "DE",
		InfoChecked: true,
	}
	if _, ok := cache.GetTarget("198.51.100.11", "claude"); ok {
		t.Fatal("GetTarget returned NaN trust score")
	}
}

func TestProxyRefusalFailsFastWithClearRussianMessage(t *testing.T) {
	// 1. formatGoogleRegionErr checks isProxyRefusal BEFORE *url.Error.
	socksErr := &url.Error{Op: "Get", URL: "https://accounts.google.com/ServiceLogin", Err: errors.New("SOCKS authentication method")}
	formatted := formatGoogleRegionErr(socksErr)
	if !strings.Contains(formatted.Error(), "авторизации SOCKS") {
		t.Fatalf("formatGoogleRegionErr(SOCKS auth) = %q, want SOCKS auth message", formatted)
	}

	// 2. checker.run MUST NOT retry c.trace on SOCKS auth refusal.
	var traceCalls atomic.Int32
	c := checker{
		ctx:      context.Background(),
		viaLocal: true,
		trace: func(ctx context.Context, addr string) ([]byte, error) {
			traceCalls.Add(1)
			return nil, socksErr
		},
	}
	r := c.run(target{"claude.ai", "claude"})
	if traceCalls.Load() != 1 || !strings.Contains(r.Detail, "авторизации SOCKS") {
		t.Fatalf("checker.run retried on SOCKS auth refusal: calls=%d detail=%q", traceCalls.Load(), r.Detail)
	}

	// 3. verifyTargets fails immediately on SOCKS5 auth-method refusal (0xff) with 1 connection per host.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				var hello [3]byte
				_, _ = io.ReadFull(c, hello[:])
				_, _ = c.Write([]byte{5, 0xff})
			}(conn)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(p, "%d", &port)
	spec := proxySpec{Scheme: "socks5", Host: h, Port: port, User: "u", Password: "p"}
	_, err = verifyTargets(context.Background(), spec, []target{{"claude.ai", "claude"}, {"api.anthropic.com", "claude"}})
	if err == nil || !strings.Contains(err.Error(), "авторизации SOCKS") {
		t.Fatalf("verifyTargets SOCKS refusal = %v, want Russian SOCKS auth message", err)
	}
	if conns.Load() != 2 {
		t.Fatalf("verifyTargets retried SOCKS refusal: conns=%d, want 2", conns.Load())
	}
}
