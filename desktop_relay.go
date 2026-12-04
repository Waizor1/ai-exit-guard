package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed windows/regions.json
var regionData []byte

var advisoryRetryCooldown = 5 * time.Minute

type desktopConfig struct {
	proxyPlan
	Expected                   string
	AllowGoogleCountryMismatch bool
	DetailedStatus             bool
	ProxyOnly                  bool
}

func (c desktopConfig) pin(service string) string {
	if p, ok := c.Profiles[service]; ok {
		return p.Expected
	}
	return c.Expected
}

// Each Windows status is also the lease decision. Only a successful reading
// has an empty reason; the UI cannot independently relax a closed route.
type desktopRoute struct {
	Until        int64
	Reason       string
	HighRisk     bool
	IP           string `json:",omitempty"`
	Country      string `json:",omitempty"`
	TraceCountry string `json:",omitempty"`
	Network      string `json:",omitempty"`
	Trust        string `json:",omitempty"`
	Risk         string `json:",omitempty"`
	Detail       string `json:",omitempty"`
	RiskDetail   string `json:",omitempty"`
	InfoDetail   string `json:",omitempty"`
}

func routeMeta(r result) (ip, country, traceCountry, network, trust, risk string) {
	ip, country, traceCountry, network = r.IP, r.Country, r.TraceCountry, r.Network
	if valid(r.Trust) {
		trust = fmt.Sprintf("%.1f", *r.Trust)
	}
	if valid(r.Risk) {
		risk = fmt.Sprintf("%.1f", *r.Risk)
	}
	return
}

// HighRisk describes affirmative evidence about this route for the advisory UI.
func (c desktopConfig) highRisk(r result, countries map[string]string) bool {
	service := serviceForHost(r.Host)
	if r.IP != "" && r.IP != c.pin(service) || r.Status == "red" {
		return true
	}
	if r.IP != "" && r.AssessmentIP == r.IP && ((valid(r.Risk) && *r.Risk > 66) || (valid(r.Trust) && *r.Trust <= 100.0/3)) {
		return true
	}
	if countries[service] == "" {
		return false
	}
	return r.TraceCountry != "" && !isProtectedCountry(service, r.TraceCountry, countries) ||
		r.InfoChecked && r.Country != "" && !isProtectedCountry(service, r.Country, countries)
}

func (c desktopConfig) refusal(r result, countries map[string]string, now time.Time) string {
	service := serviceForHost(r.Host)
	switch {
	case r.IP == "":
		if strings.Contains(r.Detail, "логин или пароль") || strings.Contains(r.Detail, "авторизации SOCKS") {
			return "Не подошёл логин или пароль прокси. Проверьте настройки прокси."
		}
		if strings.Contains(r.Detail, "тайм-аут") {
			return "Прокси не ответил. Проверьте интернет или повторите проверку позже."
		}
		return "Не удалось проверить выход. Проверьте подключение прокси."
	case r.IP != c.pin(service):
		return "Прокси сменил IP. Проверьте закреплённый адрес."
	case r.Status == "red":
		return "IP123 отметил высокий риск для сервиса."
	case r.IP != r.AssessmentIP:
		if strings.HasPrefix(r.Detail, "IP123:") {
			return "Прокси работает, но сервис проверки репутации временно не ответил."
		}
		return "IP123 не подтвердил закреплённый IP."
	case !valid(r.Risk):
		return "Нет оценки риска для этого IP."
	case *r.Risk > 33:
		return "Риск этого IP выше допустимого."
	case (!r.InfoChecked && !r.InfoUnavailable) || (r.InfoChecked && r.Country == "") || r.TraceCountry == "":
		return "Не удалось подтвердить страну выхода."
	}
	bothSupported := (!r.InfoChecked || isProtectedCountry(service, r.Country, countries)) && isProtectedCountry(service, r.TraceCountry, countries)
	source := "Сервис"
	if service == "Antigravity" {
		source = "Google"
	}
	switch {
	case !bothSupported:
		return fmt.Sprintf("Страна недоступна (%s: %s, IPinfo: %s).", source, r.TraceCountry, r.Country)
	case r.InfoChecked && r.Country != r.TraceCountry && !(service == "Antigravity" && c.AllowGoogleCountryMismatch):
		return fmt.Sprintf("Страны различаются (%s: %s, IPinfo: %s).", source, r.TraceCountry, r.Country)
	case service == "Antigravity" && r.Host == googleHost && r.Status == "google":
		return ""
	case service != "Antigravity" && r.Status == "green" && valid(r.Trust) && *r.Trust > 200.0/3:
		return ""
	default:
		return "Проверка сервиса не подтвердила доступ."
	}
}

// A failed lookup is not evidence that an already approved IP changed.
// Keep only the remainder of an existing lease. Never grant one on missing data.
func (c desktopConfig) temporaryReading(r result, service string, countries map[string]string, now time.Time) bool {
	if (r.IP != "" && r.IP != c.pin(service)) || (r.AssessmentIP != "" && r.AssessmentIP != c.pin(service)) {
		return false
	}
	if r.Status == "red" || r.Status == "amber" || r.Status == "split" || (valid(r.Risk) && *r.Risk > 33) || (valid(r.Trust) && *r.Trust <= 200.0/3) {
		return false
	}
	for _, country := range []string{r.Country, r.TraceCountry} {
		if country != "" && !isProtectedCountry(service, country, countries) {
			return false
		}
	}
	return r.Country == "" || r.TraceCountry == "" || r.Country == r.TraceCountry || (service == "Antigravity" && c.AllowGoogleCountryMismatch)
}

func (c desktopConfig) report(output io.Writer, state map[string]desktopRoute) {
	if c.DetailedStatus {
		json.NewEncoder(output).Encode(state)
		return
	}
	// Older Windows clients read only lease deadlines.
	leases := make(map[string]int64, len(state))
	for service, route := range state {
		leases[service] = route.Until
	}
	json.NewEncoder(output).Encode(leases)
}

func resultIncomplete(r result, service string) bool {
	if strings.Contains(r.Detail, "логин или пароль") || strings.Contains(r.Detail, "авторизации SOCKS") {
		return false
	}
	if r.IP == "" || r.TraceCountry == "" {
		return true
	}
	if r.Status == "split" {
		return false
	}
	if r.AssessmentIP == "" || !valid(r.Risk) || !r.InfoChecked || !validCountry(r.Country) {
		return true
	}
	if service == "Antigravity" {
		return r.Status != "google"
	}
	return !valid(r.Trust)
}

func hostsForService(service string) []string {
	if service == "Antigravity" {
		return []string{googleHost}
	}
	var group []string
	for _, t := range targets {
		if serviceForHost(t.host) == service {
			group = append(group, t.host)
		}
	}
	return group
}

func tryRenewDesktopService(c desktopConfig, service string, rows map[string]result, countries map[string]string, relay *serviceRelay, state map[string]desktopRoute, output io.Writer, now time.Time) bool {
	if c.ProxyOnly || service == "" {
		return false
	}
	if _, active := c.activeEndpoint(service); !active {
		return false
	}
	group := hostsForService(service)
	if len(group) == 0 {
		return false
	}
	until := now.Add(maxLease)
	var ip, country, traceCountry, network, trust, risk, detail, riskDetail, infoDetail string
	for _, host := range group {
		hr, ok := rows[host]
		if !ok || c.refusal(hr, countries, now) != "" {
			return false
		}
		checked, err := time.Parse(time.RFC3339, hr.Checked)
		if err != nil || checked.After(now) || !checked.Add(maxLease).After(now) {
			return false
		}
		if end := checked.Add(maxLease); end.Before(until) {
			until = end
		}
		mIP, mCountry, mTrace, mNet, mTrust, mRisk := routeMeta(hr)
		if ip == "" && mIP != "" {
			ip = mIP
		}
		if country == "" && mCountry != "" {
			country = mCountry
		}
		if traceCountry == "" && mTrace != "" {
			traceCountry = mTrace
		}
		if network == "" && mNet != "" {
			network = mNet
		}
		if trust == "" && mTrust != "" {
			trust = mTrust
		}
		if risk == "" && mRisk != "" {
			risk = mRisk
		}
		if detail == "" && hr.Detail != "" {
			detail = hr.Detail
		}
		if riskDetail == "" && hr.RiskDetail != "" {
			riskDetail = hr.RiskDetail
		}
		if infoDetail == "" && hr.InfoDetail != "" {
			infoDetail = hr.InfoDetail
		}
	}
	if relay.control(fmt.Sprintf("%s %d", service, until.Unix())) == "OPEN" {
		open := desktopRoute{Until: until.Unix(), IP: ip, Country: country, TraceCountry: traceCountry, Network: network, Trust: trust, Risk: risk, Detail: detail, RiskDetail: riskDetail, InfoDetail: infoDetail}
		if state[service] != open {
			state[service] = open
			c.report(output, state)
		}
		return true
	}
	return false
}

func refreshDesktop(ctx context.Context, c desktopConfig, relay *serviceRelay, countries map[string]string, state map[string]desktopRoute, output io.Writer) {
	refreshDesktopWithCache(ctx, c, relay, countries, state, output, nil, false)
}

func refreshDesktopWithCache(ctx context.Context, c desktopConfig, relay *serviceRelay, countries map[string]string, state map[string]desktopRoute, output io.Writer, cache *reputationCache, forceReputation bool) bool {
	ctx, cancel := context.WithTimeout(ctx, monitorCycleTimeout)
	defer cancel()
	rows := map[string]result{}
	collectPlanWithCache(ctx, c.proxyPlan, cache, forceReputation, func(r result) error {
		service := serviceForHost(r.Host)
		rows[r.Host] = r
		now := time.Now()
		// Some checks emit an initial measurement before reputation is available.
		// A changed exit or a red reading must revoke the *previous* lease now.
		reason := c.refusal(r, countries, now)
		if !c.ProxyOnly && reason != "" && !c.temporaryReading(r, service, countries, now) {
			relay.control(service + " 0")
			ip, country, traceCountry, network, trust, risk := routeMeta(r)
			closed := desktopRoute{Reason: reason, HighRisk: c.highRisk(r, countries), IP: ip, Country: country, TraceCountry: traceCountry, Network: network, Trust: trust, Risk: risk, Detail: r.Detail, RiskDetail: r.RiskDetail, InfoDetail: r.InfoDetail}
			if state[service] != closed {
				state[service] = closed
				c.report(output, state)
			}
			return nil
		}
		// Renew a healthy service's lease as soon as all of its hosts pass,
		// without waiting for unrelated slow or stalled services to finish.
		if reason == "" {
			tryRenewDesktopService(c, service, rows, countries, relay, state, output, now)
		}
		return nil
	})

	incomplete := false
	for _, service := range services {
		if _, active := c.activeEndpoint(service); !active {
			if !c.ProxyOnly {
				relay.control(service + " 0")
			}
			state[service] = desktopRoute{Reason: "Общий прокси на паузе."}
			continue
		}
		group := hostsForService(service)
		now := time.Now()
		until := now.Add(maxLease)
		reason := ""
		temporary := true
		highRisk := false
		var ip, country, traceCountry, network, trust, risk, detail, riskDetail, infoDetail string
		for _, host := range group {
			r := rows[host]
			if resultIncomplete(r, service) {
				incomplete = true
			}
			mIP, mCountry, mTrace, mNet, mTrust, mRisk := routeMeta(r)
			if ip == "" && mIP != "" {
				ip = mIP
			}
			if country == "" && mCountry != "" {
				country = mCountry
			}
			if traceCountry == "" && mTrace != "" {
				traceCountry = mTrace
			}
			if network == "" && mNet != "" {
				network = mNet
			}
			if trust == "" && mTrust != "" {
				trust = mTrust
			}
			if risk == "" && mRisk != "" {
				risk = mRisk
			}
			if detail == "" && r.Detail != "" {
				detail = r.Detail
			}
			if riskDetail == "" && r.RiskDetail != "" {
				riskDetail = r.RiskDetail
			}
			if infoDetail == "" && r.InfoDetail != "" {
				infoDetail = r.InfoDetail
			}
			checked, err := time.Parse(time.RFC3339, r.Checked)
			finding := c.refusal(r, countries, now)
			if finding == "" && (err != nil || checked.After(now) || !checked.Add(maxLease).After(now)) {
				finding = "Срок проверки истёк. Ожидаем новый результат."
			}
			if finding != "" {
				high := c.highRisk(r, countries)
				if reason == "" || (high && !highRisk) {
					reason = finding
				}
				highRisk = highRisk || high
				temporary = temporary && c.temporaryReading(r, service, countries, now)
				until = time.Time{}
				continue
			}
			if end := checked.Add(maxLease); end.Before(until) {
				until = end
			}
		}
		if !c.ProxyOnly && reason != "" && temporary && state[service].Until > now.Unix() {
			// An explicit change was already revoked in the callback above.
			// The timer in relayGate independently enforces the original deadline.
			continue
		}
		state[service] = desktopRoute{Reason: reason, HighRisk: highRisk, IP: ip, Country: country, TraceCountry: traceCountry, Network: network, Trust: trust, Risk: risk, Detail: detail, RiskDetail: riskDetail, InfoDetail: infoDetail}
		if c.ProxyOnly {
			// In advisory mode a measurement must never alter the live tunnel.
			if reason == "" {
				state[service] = desktopRoute{Until: until.Unix(), IP: ip, Country: country, TraceCountry: traceCountry, Network: network, Trust: trust, Risk: risk, Detail: detail, RiskDetail: riskDetail, InfoDetail: infoDetail}
			}
		} else if relay.control(fmt.Sprintf("%s %d", service, until.Unix())) == "OPEN" {
			state[service] = desktopRoute{Until: until.Unix(), IP: ip, Country: country, TraceCountry: traceCountry, Network: network, Trust: trust, Risk: risk, Detail: detail, RiskDetail: riskDetail, InfoDetail: infoDetail}
		}
	}
	c.report(output, state)
	return incomplete
}

// Status updates and connection snapshots share a private, line-oriented pipe.
type desktopOutput struct {
	sync.Mutex
	writer io.Writer
}

func (o *desktopOutput) Write(b []byte) (int, error) {
	o.Lock()
	defer o.Unlock()
	return o.writer.Write(b)
}

type desktopDiagSnapshot struct {
	StartedAt        int64                   `json:"startedAt"`
	ProxyOnly        bool                    `json:"proxyOnly"`
	CommonScheme     string                  `json:"commonScheme,omitempty"`
	IndividualRoutes map[string]bool         `json:"individualRoutes,omitempty"`
	IngressListening bool                    `json:"ingressListening"`
	Ingress          ingressSnapshot         `json:"ingress"`
	Flows            []flowEvent             `json:"flows,omitempty"`
	Services         map[string]desktopRoute `json:"services,omitempty"`
}

func desktopRelay(parent context.Context, input io.Reader, output io.Writer) int {
	startedAt := time.Now().Unix()
	sc := bufio.NewScanner(input)
	var c desktopConfig
	if !sc.Scan() || json.Unmarshal(bytes.TrimPrefix(sc.Bytes(), []byte{0xef, 0xbb, 0xbf}), &c) != nil || !c.valid() {
		return 2
	}
	if _, err := canonical(c.Expected); err != nil && (!c.ProxyOnly || c.Expected != "") {
		return 2
	}
	var countries map[string]string
	if json.Unmarshal(regionData, &countries) != nil {
		return 2
	}
	ln, err := net.Listen("tcp4", localProxy)
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ingStats := &ingressStats{}
	ingressListening := false
	if runtime.GOOS == "windows" {
		local, err := net.Listen("tcp4", net.JoinHostPort(ingressIP, "443"))
		if err != nil {
			ln.Close()
			return 3
		}
		ingressListening = true
		go func() { defer cancel(); _ = serveIngressWithStats(ctx, local, localProxy, ingStats) }()
	}
	output = &desktopOutput{writer: output}
	relay := &serviceRelay{activity: &liveFlows{peers: map[string]string{}, recordEvents: true}}
	relay.configure(c.proxyPlan)
	defer relay.close()
	srv := &http.Server{Handler: relay, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 32768}
	go func() { defer cancel(); _ = srv.Serve(ln) }()
	defer srv.Close()
	check := make(chan struct{}, 1)
	state := map[string]desktopRoute{}
	var stateMu sync.Mutex
	individual := map[string]bool{}
	for name := range c.Profiles {
		individual[name] = true
	}
	go func() {
		for sc.Scan() {
			cmd := sc.Text()
			if cmd == "activity" {
				data, _ := json.Marshal(relay.activity.desktopSnapshot())
				fmt.Fprintf(output, "FLOWS %s\n", data)
			} else if cmd == "diag" {
				stateMu.Lock()
				svcCopy := make(map[string]desktopRoute, len(state))
				for k, v := range state {
					svcCopy[k] = v
				}
				stateMu.Unlock()
				snap := desktopDiagSnapshot{
					StartedAt:        startedAt,
					ProxyOnly:        c.ProxyOnly,
					CommonScheme:     c.Common.Scheme,
					IndividualRoutes: individual,
					IngressListening: ingressListening,
					Ingress:          ingStats.snapshot(),
					Flows:            relay.activity.desktopSnapshot(),
					Services:         svcCopy,
				}
				data, _ := json.Marshal(snap)
				fmt.Fprintf(output, "DIAG %s\n", data)
			} else if cmd == "check" {
				select {
				case check <- struct{}{}:
				default:
				}
			}
		}
		cancel()
	}()
	if c.ProxyOnly {
		relay.control("mode proxy-only")
	}
	fmt.Fprintln(output, "READY")
	cache := defaultReputationCache()
	const maxAdvisoryRetries = 3
	retryDelays := []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second}
	retryIdx := 0
	manual := false
	waitingForCheck := c.ProxyOnly
	for ctx.Err() == nil {
		if waitingForCheck {
			select {
			case <-ctx.Done():
				return 0
			case <-check:
				manual = true
				waitingForCheck = false
				retryIdx = 0
			}
		}
		nextCheck := time.Now().Add(90 * time.Second)
		stateMu.Lock()
		nextState := make(map[string]desktopRoute, len(state))
		for k, v := range state {
			nextState[k] = v
		}
		stateMu.Unlock()
		forceRep := manual || forceReputationFromEnv()
		incomplete := refreshDesktopWithCache(ctx, c, relay, countries, nextState, output, cache, forceRep)
		stateMu.Lock()
		state = nextState
		stateMu.Unlock()
		if manual {
			fmt.Fprintln(output, "CHECKED")
			manual = false
		}
		if incomplete {
			var delay time.Duration
			if c.ProxyOnly && retryIdx >= maxAdvisoryRetries {
				delay = advisoryRetryCooldown
			} else {
				delay = retryDelays[min(retryIdx, len(retryDelays)-1)]
				retryIdx++
				if !c.ProxyOnly {
					if until := time.Until(nextCheck); until < delay {
						delay = max(5*time.Second, until)
					}
				}
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0
			case <-timer.C:
				continue
			case <-check:
				timer.Stop()
				manual = true
				retryIdx = 0
				continue
			}
		}
		retryIdx = 0
		if c.ProxyOnly {
			waitingForCheck = true
			continue
		}
		timer := time.NewTimer(max(5*time.Second, time.Until(nextCheck)))
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		case <-check:
			timer.Stop()
			manual = true
		}
	}
	return 0
}
