// AI Exit Guard diagnostic. Outbound anonymous HTTPS GETs only.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const api = "https://ip123.in/api/v2"

type target struct{ host, product string }

var targets = []target{{"claude.ai", "claude"}, {"api.anthropic.com", "claude"}, {"chatgpt.com", "chatgpt"}, {"api.openai.com", "chatgpt"}}

type result struct {
	Host, IP, AssessmentIP, Status, Detail, RiskDetail, Checked string
	TraceCountry, Country, Network, InfoDetail                  string
	Signals                                                     []string
	Trust, Risk                                                 *float64
	InfoChecked, InfoUnavailable                                bool
}
type trustResult struct {
	ip     string
	scores map[string]struct {
		Score *float64 `json:"trust_score"`
	}
	err error
}
type envelope struct {
	Code *int
	Data json.RawMessage
}

func unpack(b []byte, into any) error {
	var e envelope
	if json.Unmarshal(b, &e) != nil || e.Code == nil || *e.Code != 0 || len(e.Data) == 0 {
		return errors.New("формат ответа IP123 изменился")
	}
	return json.Unmarshal(e.Data, into)
}
func newClient() *http.Client {
	tr := &http.Transport{ForceAttemptHTTP2: true, DialContext: (&net.Dialer{Timeout: 7 * time.Second}).DialContext, TLSHandshakeTimeout: 6 * time.Second, ResponseHeaderTimeout: 7 * time.Second}
	return &http.Client{Transport: tr, Timeout: 11 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func isStdTransport(c *http.Client) bool {
	if c == nil {
		return false
	}
	_, ok := c.Transport.(*http.Transport)
	return ok
}

// cloneClientHTTP11 creates a fresh HTTP/1.1 client preserving the base client's
// Proxy and DialContext (never bypassing an upstream proxy), optionally forcing
// IPv4 ("tcp4") dialing to work around broken IPv6 paths and dual-stack splits.
// When base uses a custom non-*http.Transport RoundTripper (e.g. unit test mocks),
// base is returned directly.
func cloneClientHTTP11(base *http.Client, ipv4Only bool) *http.Client {
	if base == nil {
		base = newClient()
	}
	var src *http.Transport
	if base.Transport == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			src = dt
		}
	} else if t, ok := base.Transport.(*http.Transport); ok {
		src = t
	}
	if src == nil {
		return base
	}
	tr := src.Clone()
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	} else {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	if ipv4Only {
		origDial := tr.DialContext
		if origDial == nil {
			origDial = (&net.Dialer{Timeout: 7 * time.Second}).DialContext
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "tcp" || network == "tcp6" {
				if h, _, err := net.SplitHostPort(addr); err == nil {
					if ip, parseErr := netip.ParseAddr(h); parseErr != nil || !ip.Is6() {
						network = "tcp4"
					}
				} else {
					network = "tcp4"
				}
			}
			return origDial(ctx, network, addr)
		}
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       base.Timeout,
		CheckRedirect: base.CheckRedirect,
	}
}

func isProxyRefusal(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "proxy refused tunnel") ||
		strings.Contains(msg, "SOCKS authentication method") ||
		strings.Contains(msg, "SOCKS tunnel") ||
		strings.Contains(msg, "SOCKS reply")
}

func isTransientProbeError(err error) bool {
	if err == nil || errors.Is(err, errProxyAuth) || isProxyRefusal(err) {
		return false
	}
	var status probeStatus
	if errors.As(err, &status) {
		return status.retryable()
	}
	var netErr net.Error
	return transientNetworkError(err) || (errors.As(err, &netErr) && netErr.Temporary())
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}

func isIPv4(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Unmap().Is4()
}

func isIPv6(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Unmap().Is6()
}
func get(ctx context.Context, c *http.Client, addr string) ([]byte, net.Conn, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil, nil, err
	}
	q := req.URL.Query()
	q.Set("_", strconv.FormatInt(time.Now().UnixNano(), 10))
	req.URL.RawQuery = q.Encode()
	req.Header.Set("Cache-Control", "no-cache, no-store")
	var conn net.Conn
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { conn = i.Conn }}))
	r, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		status := probeStatus{code: r.StatusCode, retryAfter: r.Header.Get("Retry-After") != ""}
		if status.retryable() {
			// Let a small gateway response finish so IP123 can reuse the verified connection.
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 65537))
		}
		return nil, nil, status
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if len(b) > 65536 {
		return nil, nil, errors.New("слишком большой ответ")
	}
	return b, conn, err
}

const probeRetryDelay = 350 * time.Millisecond

var errGatewayTimeout = errors.New("HTTP 504")

type probeStatus struct {
	code       int
	retryAfter bool
}

func (s probeStatus) Error() string { return fmt.Sprintf("HTTP %d", s.code) }

func (s probeStatus) retryable() bool {
	return !s.retryAfter && (s.code == http.StatusBadGateway || s.code == http.StatusServiceUnavailable || s.code == http.StatusGatewayTimeout)
}

func transientNetworkError(err error) bool {
	var netErr net.Error
	return errors.Is(err, errGatewayTimeout) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || (errors.As(err, &netErr) && netErr.Timeout())
}

// Only callers performing read-only probes or opening a new tunnel may retry.
// No model request or established stream is replayed.
func retryNetworkOnce[T any](ctx context.Context, attempt func() (T, error)) (T, error) {
	return retryOnce(ctx, attempt, transientNetworkError)
}

func retryOnce[T any](ctx context.Context, attempt func() (T, error), retryable func(error) bool) (T, error) {
	if err := ctx.Err(); err != nil {
		var zero T
		return zero, err
	}
	value, err := attempt()
	if err == nil {
		return value, nil
	}
	if !retryable(err) || ctx.Err() != nil {
		return value, err
	}
	timer := time.NewTimer(probeRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return value, ctx.Err()
	case <-timer.C:
	}
	if ctx.Err() != nil {
		return value, ctx.Err()
	}
	return attempt()
}

func probeBody(ctx context.Context, c *http.Client, addr string) ([]byte, error) {
	body, _, err := probeGET(ctx, c, addr, strings.HasPrefix(addr, api+"/"))
	return body, err
}

func probeGET(ctx context.Context, c *http.Client, addr string, ip123 bool) ([]byte, net.Conn, error) {
	var conn net.Conn
	body, err := retryOnce(ctx, func() ([]byte, error) {
		b, active, e := get(ctx, c, addr)
		conn = active
		return b, e
	}, func(err error) bool {
		if errors.Is(err, errProxyAuth) || isProxyRefusal(err) {
			return false
		}
		var status probeStatus
		if errors.As(err, &status) {
			return status.retryable() && (ip123 || status.code == http.StatusGatewayTimeout)
		}
		var temporary net.Error
		return transientNetworkError(err) || (ip123 && errors.As(err, &temporary) && temporary.Temporary())
	})
	return body, conn, err
}

func canonical(raw string) (string, error) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return "", errors.New("внешний IP отсутствует")
	}
	return ip.Unmap().String(), nil
}
func traceExit(b []byte, host string) (string, string, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			if _, duplicate := fields[k]; duplicate {
				return "", "", errors.New("неоднозначный ответ trace")
			}
			fields[k] = strings.TrimSpace(v)
		}
	}
	if fields["h"] != host {
		return "", "", errors.New("домен не подтвердил trace")
	}
	ip, err := canonical(fields["ip"])
	return ip, fields["loc"], err
}
func trustAt(ctx context.Context, c *http.Client, base string) trustResult {
	return trustAtWithRetry(ctx, c, base, true)
}

func trustAtWithRetry(ctx context.Context, c *http.Client, base string, retry bool) (v trustResult) {
	fetch := func(addr string) ([]byte, net.Conn, error) {
		if retry {
			return probeGET(ctx, c, addr, true)
		}
		return get(ctx, c, addr)
	}
	b, first, err := fetch(base + "/ip.json")
	if err != nil {
		v.err = err
		return
	}
	var who struct{ IP string }
	if err = json.Unmarshal(b, &who); err != nil {
		v.err = err
		return
	}
	if v.ip, err = canonical(who.IP); err != nil {
		v.err = err
		return
	}
	b, second, err := fetch(base + "/ai_trust")
	if err != nil {
		v.err = err
		return
	}
	if first == nil || first != second {
		v.err = errors.New("IP123 сменил соединение во время проверки")
		return
	}
	v.err = unpack(b, &v.scores)
	return
}

var (
	trustPhaseBudget   = 25 * time.Second
	trustRetryBackoffs = []time.Duration{
		400 * time.Millisecond,
		1000 * time.Millisecond,
		1800 * time.Millisecond,
	}
)

func trustAtResilient(ctx context.Context, baseClient *http.Client, baseURL string) trustResult {
	phaseCtx, cancel := context.WithTimeout(ctx, trustPhaseBudget)
	defer cancel()
	res := trustAtWithRetry(phaseCtx, baseClient, baseURL, true)
	if res.err == nil || errors.Is(res.err, errProxyAuth) || isProxyRefusal(res.err) || phaseCtx.Err() != nil {
		return res
	}
	strategies := []struct {
		backoff  time.Duration
		ipv4Only bool
	}{
		{trustRetryBackoffs[0], false},
		{trustRetryBackoffs[1], true},
		{trustRetryBackoffs[2], true},
	}
	for _, st := range strategies {
		if !sleepWithContext(phaseCtx, st.backoff) {
			return res
		}
		client := cloneClientHTTP11(baseClient, st.ipv4Only)
		attempt := trustAtWithRetry(phaseCtx, client, baseURL, false)
		if client != baseClient {
			client.CloseIdleConnections()
		}
		res = attempt
		if res.err == nil || errors.Is(res.err, errProxyAuth) || isProxyRefusal(res.err) || phaseCtx.Err() != nil {
			return res
		}
	}
	return res
}
func valid(n *float64) bool { return n != nil && *n >= 0 && *n <= 100 }
func decodeRisk(b []byte, ip string) (*float64, error) {
	var data struct {
		IP   string
		Risk *float64 `json:"fraud_score"`
	}
	if err := unpack(b, &data); err != nil {
		return nil, err
	}
	returned, err := canonical(data.IP)
	if err != nil || returned != ip {
		return nil, errors.New("IP в ответе IP123 отличается")
	}
	if !valid(data.Risk) {
		return nil, errors.New("общая оценка отсутствует")
	}
	return data.Risk, nil
}
func describe(err error) string {
	if errors.Is(err, errProxyAuth) {
		return "прокси отклонил логин или пароль"
	}
	if errors.Is(err, errGatewayTimeout) {
		return "тайм-аут"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "ошибка DNS"
	}
	var e net.Error
	if errors.As(err, &e) && e.Timeout() {
		return "тайм-аут"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "соединение закрыто"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "сброс соединения"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "соединение отклонено"
	}
	var cert x509.UnknownAuthorityError
	if errors.As(err, &cert) {
		return "ошибка сертификата"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "SOCKS authentication method"):
		return "прокси отклонил метод авторизации SOCKS"
	case strings.Contains(msg, "SOCKS tunnel"), strings.Contains(msg, "SOCKS reply"):
		return "прокси не открыл SOCKS-туннель"
	case strings.Contains(msg, "proxy refused tunnel"):
		return "прокси отклонил туннель"
	}
	var u *url.Error
	if errors.As(err, &u) {
		return "ошибка HTTPS"
	}
	return msg
}
func applyTrustScore(r *result, s *float64) {
	r.Trust = s
	switch {
	case *s <= 100.0/3:
		r.Status = "red"
		r.Detail = "Высокий риск IP123"
	case *s <= 200.0/3:
		r.Status = "amber"
		r.Detail = "Средняя оценка доверия"
	default:
		r.Status = "green"
		r.Detail = "Высокая оценка доверия"
	}
}

func classify(r *result, p string, t trustResult) {
	r.AssessmentIP = t.ip
	if t.err != nil {
		r.Status = "unknown"
		r.Detail = "IP123: " + describe(t.err)
		return
	}
	if r.IP != t.ip {
		r.Status = "split"
		r.Detail = "IP123 оценил другой выход"
		return
	}
	s := t.scores[p].Score
	if !valid(s) {
		r.Status = "unknown"
		r.Detail = "Trust Score отсутствует"
		return
	}
	applyTrustScore(r, s)
}

type riskReport struct {
	value *float64
	err   error
}
type checker struct {
	ctx             context.Context
	client          *http.Client
	trace           func(context.Context, string) ([]byte, error)
	upstream        *http.Client
	observed        func(result)
	viaLocal        bool
	cache           *reputationCache
	forceReputation bool
	once            sync.Once
	trust           trustResult
	onceIPv4        sync.Once
	trustIPv4       trustResult
	risk            sync.Map
}

func (c *checker) trustClient() (*http.Client, bool) {
	if c.upstream != nil {
		return c.upstream, false
	}
	if c.viaLocal {
		tc := newClient()
		tc.Transport.(*http.Transport).Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: localProxy})
		return tc, true
	}
	if c.client != nil {
		if src, ok := c.client.Transport.(*http.Transport); ok {
			return &http.Client{
				Transport:     src.Clone(),
				Timeout:       c.client.Timeout,
				CheckRedirect: c.client.CheckRedirect,
			}, true
		}
		return c.client, false
	}
	return newClient(), true
}

var (
	generalPhaseBudget   = 25 * time.Second
	generalAttemptBudget = 6 * time.Second
)

func (c *checker) queryRisk(ctx context.Context, client *http.Client, address, ip string) riskReport {
	attemptCtx, cancel := context.WithTimeout(ctx, generalAttemptBudget)
	defer cancel()
	b, _, err := get(attemptCtx, client, address)
	if err != nil {
		return riskReport{err: err}
	}
	value, err := decodeRisk(b, ip)
	return riskReport{value, err}
}

func (c *checker) general(ip string) riskReport {
	raw, _ := c.risk.LoadOrStore(ip, sync.OnceValue(func() riskReport {
		phaseCtx, cancel := context.WithTimeout(c.ctx, generalPhaseBudget)
		defer cancel()
		address := api + "/search_ip_page?ip=" + url.QueryEscape(ip)
		// Strategy 1: direct client.
		var res riskReport
		if c.client != nil {
			res = c.queryRisk(phaseCtx, c.client, address, ip)
			if res.err == nil || phaseCtx.Err() != nil {
				return res
			}
		}
		// Strategy 2: via upstream proxy (bypasses direct ISP blocks or rate-limits).
		proxyAuthFailed := false
		if c.upstream != nil {
			r2 := c.queryRisk(phaseCtx, c.upstream, address, ip)
			if r2.err == nil {
				return r2
			}
			if res.err == nil {
				res = r2
			}
			if errors.Is(r2.err, errProxyAuth) || isProxyRefusal(r2.err) {
				proxyAuthFailed = true
			}
			if phaseCtx.Err() != nil {
				return res
			}
		}
		// Strategy 3: fresh HTTP/1.1 IPv4-only direct client.
		if c.client != nil && isStdTransport(c.client) {
			h1 := cloneClientHTTP11(c.client, true)
			defer h1.CloseIdleConnections()
			if r3 := c.queryRisk(phaseCtx, h1, address, ip); r3.err == nil {
				return r3
			}
			if phaseCtx.Err() != nil {
				return res
			}
		}
		// Strategy 4: fresh HTTP/1.1 IPv4-only upstream proxy client.
		if c.upstream != nil && !proxyAuthFailed && isStdTransport(c.upstream) {
			h1Proxy := cloneClientHTTP11(c.upstream, true)
			defer h1Proxy.CloseIdleConnections()
			if r4 := c.queryRisk(phaseCtx, h1Proxy, address, ip); r4.err == nil {
				return r4
			}
		}
		return res
	}))
	return raw.(func() riskReport)()
}

// Use the same macOS TLS client for every domain probe and ignore personal curl settings.
func systemTrace(parent context.Context, address string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 48*time.Second)
	defer cancel()
	curl := "/usr/bin/curl"
	if runtime.GOOS == "windows" {
		curl = filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe")
	}
	probe := exec.CommandContext(ctx, curl, "--disable", "--noproxy", "*", "--fail",
		"--silent", "--connect-timeout", "5", "--max-time", "10", "--retry", "3",
		"--retry-all-errors", "--retry-delay", "1", "--max-filesize", "65536",
		"--header", "Cache-Control: no-store", address+"?_="+strconv.FormatInt(time.Now().UnixNano(), 10))
	body, err := probe.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 28 {
			return nil, errors.New("тайм-аут")
		}
		return nil, errors.New("домен не ответил на проверку")
	}
	if len(body) > 65536 {
		return nil, errors.New("слишком большой ответ")
	}
	return body, nil
}

// Prefer the native network stack. Retry only this host; never borrow another host's exit.
func installedTrace(ctx context.Context, address string) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	binary := filepath.Join(filepath.Dir(exe), "../Helpers/TraceProbe")
	bounded, cancel := context.WithTimeout(ctx, 47*time.Second)
	defer cancel()
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		body, commandErr := exec.CommandContext(bounded, binary, address).Output()
		if commandErr == nil {
			if _, _, err := traceExit(body, u.Hostname()); err == nil {
				return body, nil
			}
		}
		if errors.Is(commandErr, os.ErrNotExist) {
			break
		}
		if bounded.Err() != nil {
			return nil, bounded.Err()
		}
	}
	return systemTrace(bounded, address)
}

func (c *checker) saveTargetToCache(product string, r result) {
	if c.cache == nil || r.IP == "" || r.AssessmentIP != r.IP {
		return
	}
	if r.Status != "green" && r.Status != "amber" && r.Status != "red" {
		return
	}
	if !valid(r.Trust) || !valid(r.Risk) || !r.InfoChecked || !validCountry(r.Country) {
		return
	}
	c.cache.PutTarget(r.IP, product, *r.Trust, *r.Risk, r.Country, r.Network, r.Signals)
}

func (c *checker) run(dst target) (r result) {
	r.Host = dst.host
	r.Status = "unknown"

	traceURL := "https://" + dst.host + "/cdn-cgi/trace"
	b, err := c.trace(c.ctx, traceURL)
	if c.viaLocal && err != nil && !errors.Is(err, errProxyAuth) && !isProxyRefusal(err) && c.ctx.Err() == nil {
		// Retry an unanswered request on the same route. A returned address is always evaluated.
		b, err = c.trace(c.ctx, traceURL)
	}
	r.Checked = time.Now().Format(time.RFC3339)
	if err == nil {
		r.IP, r.TraceCountry, err = traceExit(b, dst.host)
	}
	if err != nil {
		r.Detail = "Проверка домена: " + describe(err)
		return
	}
	if c.cache != nil && !c.forceReputation {
		if hit, ok := c.cache.GetTarget(r.IP, dst.product); ok {
			applyCachedTarget(&r, dst.product, hit)
			return
		}
	}
	if c.observed != nil {
		observation := r
		observation.Status = "measuring"
		c.observed(observation)
	}
	risk := make(chan riskReport, 1)
	go func(ip string) { risk <- c.general(ip) }(r.IP)
	c.once.Do(func() {
		tc, closeTC := c.trustClient()
		if closeTC {
			defer tc.CloseIdleConnections()
		}
		c.trust = trustAtResilient(c.ctx, tc, api)
	})
	trust := c.trust
	if trust.err == nil && isIPv4(r.IP) && isIPv6(trust.ip) && c.ctx.Err() == nil {
		c.onceIPv4.Do(func() {
			tc, closeTC := c.trustClient()
			h1v4 := cloneClientHTTP11(tc, true)
			if closeTC && h1v4 != tc {
				tc.CloseIdleConnections()
			}
			if h1v4 != tc || closeTC {
				defer h1v4.CloseIdleConnections()
			}
			v4Ctx, v4Cancel := context.WithTimeout(c.ctx, 12*time.Second)
			defer v4Cancel()
			c.trustIPv4 = trustAtWithRetry(v4Ctx, h1v4, api, false)
		})
		if c.trustIPv4.err == nil && c.trustIPv4.ip != "" {
			trust = c.trustIPv4
		}
	}
	classify(&r, dst.product, trust)
	x := <-risk
	r.Risk = x.value
	if x.err != nil {
		r.RiskDetail = describe(x.err)
	}
	return
}

type networkInfo struct {
	Country, Org, IP string
	Anycast          *bool
	Privacy          *struct{ VPN, Proxy, Tor, Relay, Hosting *bool }
}

func (n networkInfo) signals() []string {
	var labels []string
	if n.Anycast != nil && *n.Anycast {
		labels = append(labels, "Anycast")
	}
	if p := n.Privacy; p != nil {
		for _, flag := range []struct {
			name  string
			value *bool
		}{{"VPN", p.VPN}, {"Proxy", p.Proxy}, {"Tor", p.Tor}, {"Relay", p.Relay}, {"Hosting", p.Hosting}} {
			if flag.value != nil && *flag.value {
				labels = append(labels, flag.name)
			}
		}
	}
	return labels
}

var (
	errGeoUnavailable       = errors.New("сервис геолокации временно недоступен")
	enrichmentPhaseBudget   = 18 * time.Second
	enrichmentAttemptBudget = 4 * time.Second
)

func decodeInfo(b []byte, requested string) (networkInfo, error) {
	var info networkInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return networkInfo{}, err
	}
	ip, err := canonical(info.IP)
	if err != nil || ip != requested {
		return networkInfo{}, errors.New("IPinfo вернул другой адрес")
	}
	info.Country = strings.ToUpper(strings.TrimSpace(info.Country))
	info.Org = strings.TrimSpace(info.Org)
	if !validCountry(info.Country) {
		return networkInfo{}, errors.New("нет сведений о стране")
	}
	return info, nil
}

func decodeIPWhois(b []byte, requested string) (networkInfo, error) {
	var raw struct {
		IP          string `json:"ip"`
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
		Connection  struct {
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return networkInfo{}, err
	}
	if !raw.Success {
		return networkInfo{}, errGeoUnavailable
	}
	ip, err := canonical(raw.IP)
	if err != nil || ip != requested {
		return networkInfo{}, errors.New("ipwho.is вернул другой адрес")
	}
	country := strings.ToUpper(strings.TrimSpace(raw.CountryCode))
	if !validCountry(country) {
		return networkInfo{}, errors.New("нет сведений о стране")
	}
	org := strings.TrimSpace(raw.Connection.Org)
	if org == "" {
		org = strings.TrimSpace(raw.Connection.ISP)
	}
	return networkInfo{IP: ip, Country: country, Org: org}, nil
}

func decodeIPSB(b []byte, requested string) (networkInfo, error) {
	var raw struct {
		IP              string `json:"ip"`
		CountryCode     string `json:"country_code"`
		Organization    string `json:"organization"`
		ISP             string `json:"isp"`
		ASNOrganization string `json:"asn_organization"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return networkInfo{}, err
	}
	ip, err := canonical(raw.IP)
	if err != nil || ip != requested {
		return networkInfo{}, errors.New("api.ip.sb вернул другой адрес")
	}
	country := strings.ToUpper(strings.TrimSpace(raw.CountryCode))
	if !validCountry(country) {
		return networkInfo{}, errors.New("нет сведений о стране")
	}
	org := strings.TrimSpace(raw.Organization)
	if org == "" {
		org = strings.TrimSpace(raw.ISP)
	}
	if org == "" {
		org = strings.TrimSpace(raw.ASNOrganization)
	}
	return networkInfo{IP: ip, Country: country, Org: org}, nil
}

type enrichment struct {
	once        sync.Once
	info        networkInfo
	err         error
	unavailable bool
}

func fetchEnrichment(parentCtx context.Context, client *http.Client, endpoint, ip string, decode func([]byte, string) (networkInfo, error)) (networkInfo, bool, error) {
	ctx, cancel := context.WithTimeout(parentCtx, enrichmentAttemptBudget)
	defer cancel()
	body, err := probeBody(ctx, client, endpoint)
	if err != nil {
		return networkInfo{}, true, err
	}
	info, err := decode(body, ip)
	if err != nil {
		return networkInfo{}, errors.Is(err, errGeoUnavailable), err
	}
	return info, false, nil
}

func (e *enrichment) lookup(ctx context.Context, client *http.Client, ip string) {
	e.lookupWithFallback(ctx, client, nil, ip)
}

func (e *enrichment) lookupWithFallback(ctx context.Context, directClient, upstreamClient *http.Client, ip string) {
	phaseCtx, cancel := context.WithTimeout(ctx, enrichmentPhaseBudget)
	defer cancel()
	var firstErr error
	allUnavailable := true
	attempted := false
	proxyAuthFailed := false

	try := func(client *http.Client, isUpstream bool, endpoint string, decode func([]byte, string) (networkInfo, error)) bool {
		if client == nil || phaseCtx.Err() != nil {
			return false
		}
		if isUpstream && proxyAuthFailed {
			return false
		}
		attempted = true
		info, unavail, err := fetchEnrichment(phaseCtx, client, endpoint, ip, decode)
		if err == nil {
			e.info, e.err, e.unavailable = info, nil, false
			return true
		}
		if firstErr == nil {
			firstErr = err
		}
		if !unavail {
			allUnavailable = false
		}
		if isUpstream && (errors.Is(err, errProxyAuth) || isProxyRefusal(err)) {
			proxyAuthFailed = true
		}
		return false
	}

	ipinfoURL := "https://ipinfo.io/" + ip + "/json"
	// Strategy 1: ipinfo.io via direct client.
	if try(directClient, false, ipinfoURL, decodeInfo) {
		return
	}
	// Strategy 2: ipinfo.io via upstream proxy (avoids ISP blocks and home-IP 429s).
	if try(upstreamClient, true, ipinfoURL, decodeInfo) {
		return
	}
	// Strategy 3: ipwho.is (via upstream proxy first when available, else direct).
	ipwhoisURL := "https://ipwho.is/" + ip
	if try(upstreamClient, true, ipwhoisURL, decodeIPWhois) {
		return
	}
	if try(directClient, false, ipwhoisURL, decodeIPWhois) {
		return
	}
	// Strategy 4: api.ip.sb (via upstream proxy first when available, else direct).
	ipsbURL := "https://api.ip.sb/geoip/" + ip
	if try(upstreamClient, true, ipsbURL, decodeIPSB) {
		return
	}
	if try(directClient, false, ipsbURL, decodeIPSB) {
		return
	}

	if firstErr == nil {
		firstErr = phaseCtx.Err()
		if firstErr == nil {
			firstErr = errors.New("нет сведений о сети")
		}
	}
	e.err = firstErr
	e.unavailable = attempted && allUnavailable
}

func (e *enrichment) apply(r *result) {
	r.InfoChecked = e.err == nil
	r.InfoUnavailable = e.unavailable
	if e.err != nil {
		r.InfoDetail = describe(e.err)
		return
	}
	r.Country, r.Network, r.Signals = e.info.Country, e.info.Org, e.info.signals()
}

func (c *checker) results() <-chan result {
	return c.resultsFor(targets)
}
func (c *checker) resultsFor(selected []target) <-chan result {
	out := make(chan result, 2*len(selected))
	var wg sync.WaitGroup
	var cached sync.Map
	if c.upstream != nil {
		c.observed = func(r result) { out <- r }
	}
	for _, t := range selected {
		wg.Add(1)
		go func(t target) {
			defer wg.Done()
			r := c.run(t)
			if r.IP == "" || r.InfoChecked {
				out <- r
				return
			}
			out <- r
			raw, _ := cached.LoadOrStore(r.IP, &enrichment{})
			e := raw.(*enrichment)
			e.once.Do(func() { e.lookupWithFallback(c.ctx, c.client, c.upstream, r.IP) })
			e.apply(&r)
			c.saveTargetToCache(t.product, r)
			out <- r
		}(t)
	}
	go func() { wg.Wait(); close(out) }()
	return out
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "mcp-dns":
			os.Exit(runMCPDNS(ctx))
		case "system-dns":
			os.Exit(runSystemDNS(ctx))
		case "proxy-profile-check":
			os.Exit(profileCheckCommand(ctx, os.Stdin, os.Stdout))
		case "proxy-precheck":
			os.Exit(precheckCommand(ctx, os.Stdin, os.Stdout))
		case "filter-run", "filter-on", "filter-off", "filter-refresh", "filter-pause", "filter-resume":
			if err := filterCommand(ctx, os.Args[1]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "system-hosts":
			for _, h := range mappedHosts {
				fmt.Println(h)
			}
			return
		case "ingress-bootstrap", "ingress-worker":
			if err := systemIngress(ctx, os.Args[1]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
	}
	if len(os.Args) == 2 && (os.Args[1] == "t3-runtime" || os.Args[1] == "t3-path") && runtime.GOOS == "darwin" {
		var path string
		var err error
		if os.Args[1] == "t3-path" {
			path, _, err = installedAntigravity()
		} else {
			path, err = checkedAntigravity(ctx)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "Guard:", err)
			os.Exit(1)
		}
		fmt.Println(path)
		return
	}
	if len(os.Args) == 2 && strings.HasPrefix(os.Args[1], "antigravity-") {
		os.Exit(antigravityCommand(ctx, strings.TrimPrefix(os.Args[1], "antigravity-")))
	}
	if len(os.Args) == 3 && strings.HasPrefix(os.Args[1], "app-update-") {
		os.Exit(appUpdateCommand(ctx, strings.TrimPrefix(os.Args[1], "app-update-"), os.Args[2]))
	}
	if len(os.Args) >= 2 && strings.HasPrefix(os.Args[1], "store-") {
		arg := ""
		if len(os.Args) >= 3 {
			arg = os.Args[2]
		}
		os.Exit(storeCommand(ctx, strings.TrimPrefix(os.Args[1], "store-"), arg))
	}
	if len(os.Args) == 2 && strings.HasPrefix(os.Args[1], "diag-") {
		os.Exit(diagCommand(ctx, strings.TrimPrefix(os.Args[1], "diag-")))
	}
	if len(os.Args) == 2 && runtime.GOOS == "darwin" && (os.Args[1] == "t3-protect" || os.Args[1] == "t3-migrate" || os.Args[1] == "t3-antigravity-ready") {
		home, homeErr := os.UserHomeDir()
		exe, exeErr := os.Executable()
		if homeErr != nil || exeErr != nil {
			os.Exit(1)
		}
		if err := restoreT3Routes(filepath.Join(home, ".t3", "userdata", "settings.json"), filepath.Dir(exe), os.Args[1] == "t3-antigravity-ready"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("Проверка настроек провайдеров T3 завершена.")
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "system-profile" {
		if writeSystemProfile(os.Stdout, runtime.GOOS) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "desktop-relay" {
		os.Exit(desktopRelay(ctx, os.Stdin, os.Stdout))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "activity" {
		if activityCommand(ctx, os.Getenv("AI_GUARD_ACTIVITY_SOCKET")) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "proxy-check" || os.Args[1] == "proxy-serve" || os.Args[1] == "proxy-monitor") {
		os.Exit(proxyCommand(ctx, os.Args[1]))
	}
	c := checker{
		ctx:             ctx,
		client:          newClient(),
		trace:           installedTrace,
		cache:           defaultReputationCache(),
		forceReputation: forceReputationFromEnv(),
	}
	if len(os.Args) == 2 && (os.Args[1] == "routed" || os.Args[1] == "local-routed") {
		c.viaLocal = true
		c.trace = func(ctx context.Context, addr string) ([]byte, error) {
			if os.Args[1] == "local-routed" {
				client := newClient()
				defer client.CloseIdleConnections()
				client.Transport.(*http.Transport).Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: localProxy})
				b, _, err := get(ctx, client, addr)
				return b, err
			}
			// Measure the effective system route, including its PAC selection, as seen by URLSession.
			exe, err := os.Executable()
			if err != nil {
				return nil, err
			}
			deadline, cancel := context.WithTimeout(ctx, 19*time.Second)
			defer cancel()
			return exec.CommandContext(deadline, filepath.Join(filepath.Dir(exe), "../Helpers/TraceProbe"), addr).Output()
		}
	}
	os.Exit(c.emit())
}

func (c *checker) emit() int {
	defer c.client.CloseIdleConnections()
	enc := json.NewEncoder(os.Stdout)
	for r := range c.results() {
		if err := enc.Encode(r); err != nil {
			return 1
		}
	}
	return 0
}
