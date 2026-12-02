package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const googleHost = "accounts.google.com"

// The IP123 assessment is Guard's own identity probe, not AI traffic. It must
// leave through the same common exit as the service probes, so the relay
// accepts it even though no service owns the host.
const identityHost = "ip123.in"

var services = []string{"Claude", "ChatGPT", "Antigravity"}

type individualProxy struct {
	Endpoint proxySpec
	Expected string
}
type proxyPlan struct {
	Common       proxySpec
	Profiles     map[string]individualProxy
	CommonPaused bool
}

func (p proxyPlan) valid() bool {
	if !p.Common.valid() {
		return false
	}
	for k, v := range p.Profiles {
		if k != "Claude" && k != "ChatGPT" && k != "Antigravity" {
			return false
		}
		if _, err := canonical(v.Expected); err != nil || !v.Endpoint.valid() {
			return false
		}
	}
	return true
}
func (p proxyPlan) activeEndpoint(service string) (proxySpec, bool) {
	if individual, ok := p.Profiles[service]; ok {
		return individual.Endpoint, true
	}
	return p.Common, !p.CommonPaused
}

func serviceForHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range claudeDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return "Claude"
		}
	}
	for _, d := range openAIDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return "ChatGPT"
		}
	}
	if aiHost(host) {
		return "Antigravity"
	}
	return ""
}

type serviceRelay struct {
	mu         sync.RWMutex
	routes     map[string]proxySpec
	identity   proxySpec
	identityOK bool
	activity   *liveFlows
	proxyOnly  bool
}

func sameEndpoint(a, b proxySpec) bool {
	return a.Scheme == b.Scheme && a.Host == b.Host && a.Port == b.Port && a.User == b.User && a.Password == b.Password
}

func isIdentityHost(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), identityHost)
}

func (r *serviceRelay) configure(p proxyPlan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.routes == nil {
		r.routes = make(map[string]proxySpec)
	}
	for _, name := range services {
		ep, active := p.activeEndpoint(name)
		old, ok := r.routes[name]
		if !active {
			if ok {
				old.gate.set(time.Time{})
				delete(r.routes, name)
			}
			continue
		}
		if ok && sameEndpoint(ep, old) {
			continue
		}
		if ok {
			old.gate.set(time.Time{})
		}
		ep.gate = &relayGate{}
		if r.proxyOnly {
			ep.gate.proxyOnly()
		}
		ep.flows = r.activity
		r.routes[name] = ep
	}
	// The identity probe follows the common endpoint, never an individual
	// profile: it answers "what does IP123 think this machine's exit is".
	// Its gate stays open in every mode so the check can run before the
	// kill-switch grants service leases; it carries no AI traffic.
	shared := p.Common
	shared.flows = r.activity
	if !sameEndpoint(shared, r.identity) {
		if r.identity.gate != nil {
			r.identity.gate.set(time.Time{})
		}
		shared.gate = &relayGate{}
		r.identity = shared
	}
	if r.identity.gate == nil {
		r.identity.gate = &relayGate{}
	}
	r.identityOK = !p.CommonPaused && shared.Host != ""
	if r.identityOK {
		r.identity.gate.proxyOnly()
	} else {
		r.identity.gate.set(time.Time{})
	}
}
func (r *serviceRelay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.routes {
		s.gate.set(time.Time{})
	}
	if r.identity.gate != nil {
		r.identity.gate.set(time.Time{})
	}
	r.identityOK = false
}
func (r *serviceRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if servePAC(w, req) {
		return
	}
	host, port, e := net.SplitHostPort(req.Host)
	if req.Method != "CONNECT" || e != nil || port != "443" || !validHostname(host) {
		http.Error(w, "Destination outside AI route", 403)
		return
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	r.mu.RLock()
	identity, identityOK := r.identity, r.identityOK
	service := serviceForHost(host)
	s, ok := r.routes[service]
	r.mu.RUnlock()
	if isIdentityHost(host) {
		if !identityOK || identity.gate == nil {
			http.Error(w, "Common proxy is paused", http.StatusServiceUnavailable)
			return
		}
		identity.ServeHTTP(w, req)
		return
	}
	if service == "" {
		http.Error(w, "Destination outside AI route", 403)
		return
	}
	if !ok {
		r.activity.record(host, "blocked")
		http.Error(w, "Common proxy is paused", http.StatusServiceUnavailable)
		return
	}
	s.ServeHTTP(w, req)
}
func (r *serviceRelay) control(line string) string {
	payload, hasDeadlines := strings.CutPrefix(line, "mode guarded ")
	if line == "mode proxy-only" || line == "mode guarded" || hasDeadlines {
		var deadlines map[string]int64
		if hasDeadlines && json.Unmarshal([]byte(payload), &deadlines) != nil {
			return "ERROR"
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		enabled := line == "mode proxy-only"
		if enabled == r.proxyOnly && !hasDeadlines {
			return "READY"
		}
		r.proxyOnly = enabled
		for service, route := range r.routes {
			if r.proxyOnly {
				route.gate.proxyOnly()
			} else {
				route.gate.set(time.Unix(deadlines[service], 0))
			}
		}
		return "READY"
	}
	verb, arg, _ := strings.Cut(line, " ")
	if verb == "config" {
		var next proxyPlan
		if json.Unmarshal([]byte(arg), &next) != nil || !next.valid() {
			return "ERROR"
		}
		r.configure(next)
		return "READY"
	}
	if verb == "0" {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.proxyOnly {
			return "OPEN"
		}
		for _, s := range r.routes {
			s.gate.set(time.Time{})
		}
		return "CLOSED"
	}
	deadline, err := strconv.ParseInt(arg, 10, 64)
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.routes[verb]
	if err != nil || !slices.Contains(services, verb) {
		return "ERROR"
	}
	if !ok {
		return "CLOSED"
	}
	// Diagnostics queued before a mode change must not close a working tunnel.
	if r.proxyOnly {
		return "OPEN"
	}
	if s.gate.set(time.Unix(deadline, 0)) {
		return "OPEN"
	}
	return "CLOSED"
}

var regionField = regexp.MustCompile(`(?i)<input\b[^>]*\bname=["']region["'][^>]*\bvalue=["']([A-Z]{2})["']`)

func googleRegion(ctx context.Context, upstream *http.Client) (string, error) {
	c := *upstream
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.Scheme != "https" || req.URL.Host != googleHost {
			return errors.New("unexpected sign-in redirect")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://accounts.google.com/ServiceLogin?hl=en", nil)
	if err != nil {
		return "", err
	}
	res, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusGatewayTimeout {
		return "", errGatewayTimeout
	}
	if res.StatusCode != 200 {
		return "", fmt.Errorf("Google HTTP %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 3<<20))
	if err != nil {
		return "", err
	}
	match := regionField.FindSubmatch(b)
	if len(match) != 2 || strings.EqualFold(string(match[1]), "XX") {
		return "", errors.New("Google не сообщил страну")
	}
	return strings.ToUpper(string(match[1])), nil
}

const (
	fallbackIdentityHost = "www.cloudflare.com"
	thirdIdentityHost    = "api.ipify.org"
)

// Allow both bounded HTTP attempts to finish even if the first hits its 11-second timeout.
const googleMeasurementTimeout = 24 * time.Second

func isTransientGoogleError(err error) bool {
	if isTransientProbeError(err) {
		return true
	}
	if err == nil {
		return false
	}
	msg := err.Error()
	return msg == "Google HTTP 502" || msg == "Google HTTP 503" || msg == "Google HTTP 504"
}

func googleRegionResilient(ctx context.Context, probe *http.Client) (string, error) {
	country, err := retryNetworkOnce(ctx, func() (string, error) { return googleRegion(ctx, probe) })
	if err != nil && !errors.Is(err, errProxyAuth) && !isProxyRefusal(err) && ctx.Err() == nil && isTransientGoogleError(err) && isStdTransport(probe) {
		h1 := cloneClientHTTP11(probe, false)
		defer h1.CloseIdleConnections()
		if c2, err2 := googleRegion(ctx, h1); err2 == nil {
			return c2, nil
		} else if errors.Is(err2, errProxyAuth) {
			return "", err2
		}
	}
	return country, err
}

func formatGoogleRegionErr(err error) error {
	if errors.Is(err, errProxyAuth) {
		return errProxyAuth
	}
	if isProxyRefusal(err) {
		if strings.Contains(err.Error(), "SOCKS authentication method") {
			return errors.New("Прокси отклонил метод авторизации SOCKS. Проверьте логин, пароль и протокол.")
		}
		return fmt.Errorf("Проверка страны Google: %s.", describe(err))
	}
	// URL errors may contain a redirect URL or private upstream address.
	var requestError *url.Error
	if errors.As(err, &requestError) {
		if requestError.Timeout() {
			return errors.New("Истекло время проверки страны Google.")
		}
		return errors.New("Не удалось открыть страницу входа Google через прокси.")
	}
	return fmt.Errorf("Проверка страны Google: %w", err)
}

func googleExitIPPrimary(ctx context.Context, probe *http.Client) (string, error) {
	fetch := func(client *http.Client) (string, error) {
		primary, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		body, _, err := get(primary, client, api+"/ip.json")
		if err != nil {
			return "", err
		}
		var who struct{ IP string }
		if err := json.Unmarshal(body, &who); err != nil {
			return "", err
		}
		return canonical(who.IP)
	}
	ip, err := fetch(probe)
	if err == nil || errors.Is(err, errProxyAuth) || isProxyRefusal(err) || ctx.Err() != nil {
		return ip, err
	}
	if isStdTransport(probe) && isTransientProbeError(err) {
		h1 := cloneClientHTTP11(probe, false)
		defer h1.CloseIdleConnections()
		if ip2, err2 := fetch(h1); err2 == nil {
			return ip2, nil
		} else if errors.Is(err2, errProxyAuth) {
			return "", err2
		}
	}
	return "", err
}

func googleExitIPCloudflare(ctx context.Context, probe *http.Client) (ip string, traceInvalid bool, err error) {
	body, err := probeBody(ctx, probe, "https://"+fallbackIdentityHost+"/cdn-cgi/trace")
	if err != nil {
		return "", false, err
	}
	ip, _, err = traceExit(body, fallbackIdentityHost)
	if err != nil {
		return "", true, err
	}
	return ip, false, nil
}

func googleExitIPIpify(ctx context.Context, probe *http.Client) (string, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	body, err := probeBody(attemptCtx, probe, "https://"+thirdIdentityHost+"?format=json")
	if err != nil {
		return "", err
	}
	var who struct{ IP string }
	if err := json.Unmarshal(body, &who); err != nil {
		return "", err
	}
	return canonical(who.IP)
}

func shouldFallbackToIpify(probe *http.Client, err error) bool {
	if err == nil {
		return false
	}
	var status probeStatus
	if errors.As(err, &status) {
		if status.code == http.StatusForbidden && !isStdTransport(probe) {
			return false
		}
		return true
	}
	return true
}

func googleExitIP(ctx context.Context, probe *http.Client) (ip string, fromIP123 bool, err error) {
	// Reserve time for independent identity sources even when IP123 stalls.
	ip, err = googleExitIPPrimary(ctx, probe)
	if errors.Is(err, errProxyAuth) {
		return "", false, errProxyAuth
	}
	if err == nil && ip != "" {
		return ip, true, nil
	}
	cfIP, traceInvalid, cfErr := googleExitIPCloudflare(ctx, probe)
	if errors.Is(cfErr, errProxyAuth) {
		return "", false, errProxyAuth
	}
	if cfErr == nil && cfIP != "" {
		return cfIP, false, nil
	}
	if !traceInvalid && !isProxyRefusal(cfErr) && shouldFallbackToIpify(probe, cfErr) && ctx.Err() == nil {
		if ip3, err3 := googleExitIPIpify(ctx, probe); err3 == nil && ip3 != "" {
			return ip3, false, nil
		} else if errors.Is(err3, errProxyAuth) {
			return "", false, errProxyAuth
		}
	}
	return "", false, cfErr
}

// Google supplies the country. Both identity sources use the same proxy transport.
func measureGoogle(parent context.Context, probe *http.Client) (profileMeasurement, bool, error) {
	ctx, cancel := context.WithTimeout(parent, googleMeasurementTimeout)
	defer cancel()
	type regionResult struct {
		country string
		err     error
	}
	regions := make(chan regionResult, 1)
	go func() {
		country, err := googleRegionResilient(ctx, probe)
		regions <- regionResult{country, err}
	}()
	ip, primary, err := googleExitIP(ctx, probe)
	region := <-regions
	row := profileMeasurement{IP: ip, Country: region.country}
	if errors.Is(err, errProxyAuth) || errors.Is(region.err, errProxyAuth) {
		return row, primary, errProxyAuth
	}
	if region.err != nil {
		return row, primary, formatGoogleRegionErr(region.err)
	}
	if err != nil {
		return row, primary, errors.New("IP123 и Cloudflare не подтвердили внешний IP через прокси.")
	}
	return row, primary, nil
}

const monitorCycleTimeout = 75 * time.Second

func checkGoogle(ctx context.Context, ep proxySpec, cache *reputationCache, forceReputation bool) result {
	return checkGoogleWithObserver(ctx, ep, cache, forceReputation, nil)
}

func checkGoogleWithObserver(ctx context.Context, ep proxySpec, cache *reputationCache, forceReputation bool, observed func(result)) result {
	probe := ep.probeClient()
	defer probe.CloseIdleConnections()
	direct := newClient()
	defer direct.CloseIdleConnections()
	return checkGoogleObserved(ctx, probe, direct, cache, forceReputation, observed)
}

func checkGoogleWithClients(ctx context.Context, probe, direct *http.Client, cache *reputationCache, forceReputation bool) result {
	return checkGoogleObserved(ctx, probe, direct, cache, forceReputation, nil)
}

func checkGoogleObserved(ctx context.Context, probe, direct *http.Client, cache *reputationCache, forceReputation bool, observed func(result)) (r result) {
	r = result{Host: googleHost, Status: "unknown"}
	defer func() {
		r.Checked = time.Now().UTC().Format(time.RFC3339)
	}()
	var primary bool
	var assessmentIP string

	emitMeasuring := func(ip, traceCountry string) {
		if observed == nil || ip == "" {
			return
		}
		observed(result{
			Host:         googleHost,
			IP:           ip,
			TraceCountry: traceCountry,
			Status:       "measuring",
			Checked:      time.Now().UTC().Format(time.RFC3339),
		})
	}

	if cache != nil && !forceReputation {
		mCtx, cancel := context.WithTimeout(ctx, googleMeasurementTimeout)
		defer cancel()
		type regionResult struct {
			country string
			err     error
		}
		regions := make(chan regionResult, 1)
		go func() {
			country, err := googleRegionResilient(mCtx, probe)
			regions <- regionResult{country, err}
		}()

		// Probe Cloudflare trace and check cache immediately in parallel with googleRegionResilient.
		cfIP, traceInvalid, cfErr := googleExitIPCloudflare(mCtx, probe)
		if errors.Is(cfErr, errProxyAuth) {
			cancel()
			r.Detail = errProxyAuth.Error()
			return r
		}
		if cfErr == nil && cfIP != "" {
			if hit, ok := cache.GetGoogle(cfIP); ok {
				emitMeasuring(cfIP, "")
				region := <-regions
				cancel()
				r.TraceCountry, r.IP = region.country, cfIP
				if errors.Is(region.err, errProxyAuth) {
					r.Detail = errProxyAuth.Error()
					return r
				}
				if region.err != nil {
					r.Detail = formatGoogleRegionErr(region.err).Error()
					return r
				}
				applyCachedGoogle(&r, hit)
				return r
			}
		}

		// Cache miss: verify IP via IP123 in parallel with <-regions using a fresh bounded sub-context.
		var ip123IP string
		var ip123Err error
		if !isProxyRefusal(cfErr) {
			ip123Ctx, cancelIP123 := context.WithTimeout(ctx, 10*time.Second)
			ip123IP, ip123Err = googleExitIPPrimary(ip123Ctx, probe)
			cancelIP123()
		}
		if errors.Is(ip123Err, errProxyAuth) {
			cancel()
			r.IP = cfIP
			r.Detail = errProxyAuth.Error()
			return r
		}

		var ip string
		switch {
		case ip123Err == nil && ip123IP != "":
			// Prefer IP123's IPv4 over Cloudflare's IPv6 on dual-stack exits (matching measureGoogle),
			// as well as when Cloudflare failed or matched IP123.
			preferIP123 := cfErr != nil || cfIP == "" || cfIP == ip123IP || (isIPv6(cfIP) && isIPv4(ip123IP))
			if preferIP123 {
				ip = ip123IP
				assessmentIP = ip123IP
				primary = true
				if hit, ok := cache.GetGoogle(ip123IP); ok {
					emitMeasuring(ip, "")
					region := <-regions
					cancel()
					r.TraceCountry, r.IP = region.country, ip
					if errors.Is(region.err, errProxyAuth) {
						r.Detail = errProxyAuth.Error()
						return r
					}
					if region.err != nil {
						r.Detail = formatGoogleRegionErr(region.err).Error()
						return r
					}
					applyCachedGoogle(&r, hit)
					return r
				}
			} else {
				ip = cfIP
				assessmentIP = ip123IP
				primary = false
			}
		case cfErr == nil && cfIP != "":
			ip = cfIP
		case !traceInvalid && !isProxyRefusal(cfErr) && shouldFallbackToIpify(probe, cfErr) && ctx.Err() == nil:
			ipifyCtx, cancelIpify := context.WithTimeout(ctx, 6*time.Second)
			ip3, err3 := googleExitIPIpify(ipifyCtx, probe)
			cancelIpify()
			if err3 == nil && ip3 != "" {
				ip = ip3
			} else if errors.Is(err3, errProxyAuth) {
				cancel()
				r.Detail = errProxyAuth.Error()
				return r
			}
		}

		if ip != "" {
			emitMeasuring(ip, "")
		}
		region := <-regions
		cancel()
		r.TraceCountry, r.IP = region.country, ip
		if errors.Is(region.err, errProxyAuth) {
			r.Detail = errProxyAuth.Error()
			return r
		}
		if region.err != nil {
			r.Detail = formatGoogleRegionErr(region.err).Error()
			return r
		}
		if ip == "" {
			if isProxyRefusal(cfErr) {
				r.Detail = formatGoogleRegionErr(cfErr).Error()
				return r
			}
			r.Detail = "IP123 и Cloudflare не подтвердили внешний IP через прокси."
			return r
		}
		if r.TraceCountry != "" {
			emitMeasuring(r.IP, r.TraceCountry)
		}
	} else {
		row, okPrimary, err := measureGoogle(ctx, probe)
		r.TraceCountry, r.IP = row.Country, row.IP
		if err != nil {
			r.Detail = err.Error()
			return r
		}
		primary = okPrimary
		if primary {
			assessmentIP = row.IP
		}
		emitMeasuring(r.IP, r.TraceCountry)
	}

	r.AssessmentIP = assessmentIP
	c := checker{ctx: ctx, client: direct, upstream: probe}
	var risk riskReport
	var info enrichment
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		risk = c.general(r.IP)
	}()
	go func() {
		defer wg.Done()
		info.lookupWithFallback(ctx, direct, probe, r.IP)
	}()
	wg.Wait()

	r.Risk = risk.value
	if risk.err != nil {
		r.RiskDetail = describe(risk.err)
	}
	info.apply(&r)
	r.Status = "google"
	if cache != nil && primary && r.IP != "" && r.AssessmentIP == r.IP && valid(r.Risk) && r.InfoChecked && validCountry(r.Country) {
		cache.PutGoogle(r.IP, *r.Risk, r.Country, r.Network, r.Signals)
	}
	return r
}

func monitorPlan(ctx context.Context, p proxyPlan, writer io.Writer) int {
	enc := json.NewEncoder(writer)
	return collectPlanWithCache(ctx, p, defaultReputationCache(), forceReputationFromEnv(), func(r result) error { return enc.Encode(r) })
}

func collectPlan(ctx context.Context, p proxyPlan, emit func(result) error) int {
	return collectPlanWithCache(ctx, p, nil, false, emit)
}

func collectPlanWithCache(ctx context.Context, p proxyPlan, cache *reputationCache, forceReputation bool, emit func(result) error) int {
	ctx, cancel := context.WithTimeout(ctx, monitorCycleTimeout)
	defer cancel()
	out := make(chan result, 16)
	var wg sync.WaitGroup
	// Share IP123 trust and IPinfo lookups for services using the same endpoint.
	groups := map[proxySpec][]target{}
	for _, t := range targets {
		ep, active := p.activeEndpoint(serviceForHost(t.host))
		if !active {
			continue
		}
		groups[ep] = append(groups[ep], t)
	}
	for ep, ts := range groups {
		wg.Add(1)
		go func(ep proxySpec, ts []target) {
			defer wg.Done()
			probe := ep.probeClient()
			defer probe.CloseIdleConnections()
			c := checker{
				ctx:             ctx,
				upstream:        probe,
				client:          newClient(),
				viaLocal:        true,
				cache:           cache,
				forceReputation: forceReputation,
			}
			defer c.client.CloseIdleConnections()
			c.trace = func(ctx context.Context, addr string) ([]byte, error) { b, _, e := get(ctx, probe, addr); return b, e }
			for v := range c.resultsFor(ts) {
				out <- v
			}
		}(ep, ts)
	}
	if ep, active := p.activeEndpoint("Antigravity"); active {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out <- checkGoogleWithObserver(ctx, ep, cache, forceReputation, func(r result) { out <- r })
		}()
	}
	go func() { wg.Wait(); close(out) }()
	failed := 0
	for v := range out {
		if emit(v) != nil {
			failed = 1
		}
	}
	return failed
}

func servePlan(ctx context.Context, p proxyPlan, input *bufio.Scanner, ln net.Listener, activity *liveFlows) int {
	r := &serviceRelay{activity: activity}
	r.configure(p)
	defer r.close()
	server := &http.Server{Handler: r, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 32768}
	go func() { <-ctx.Done(); server.Close() }()
	fmt.Println("READY")
	go func() {
		defer server.Close()
		defer r.close()
		for input.Scan() {
			reply := r.control(input.Text())
			fmt.Println(reply)
			if reply == "ERROR" {
				return
			}
		}
	}()
	if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
		return 1
	}
	return 0
}
