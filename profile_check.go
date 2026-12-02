package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

type profileRequest struct {
	Endpoint          proxySpec
	Service, Expected string
}
type profileMeasurement struct{ IP, Country string }
type profileResult struct {
	profileMeasurement
	Status string
}

type precheckRequest struct {
	proxySpec
	Endpoint *proxySpec
	Expected string
}

type precheckServiceResult struct {
	Status  string `json:"status"` // "ok" | "fail" | "changed" | "inconsistent" | "unsupported"
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

var (
	precheckCountriesOnce sync.Once
	precheckCountries     map[string]string
)

func loadPrecheckCountries() map[string]string {
	precheckCountriesOnce.Do(func() {
		var m map[string]string
		if json.Unmarshal(regionData, &m) == nil {
			precheckCountries = m
		}
	})
	return precheckCountries
}

type precheckReport struct {
	Status    string                           `json:"status"` // "ok" (all 3 ok), "partial" (some ok), "fail" (none ok)
	IP        string                           `json:"ip,omitempty"`
	Country   string                           `json:"country,omitempty"`
	Services  map[string]precheckServiceResult `json:"services"`
	ElapsedMs int64                            `json:"elapsedMs"`
}

const (
	profileTraceTimeout   = 10 * time.Second
	profileGoogleTimeout  = 15 * time.Second
	precheckTraceTimeout  = 8 * time.Second
	precheckGoogleTimeout = 10 * time.Second
)

func validCountry(country string) bool {
	return len(country) == 2 && country[0] >= 'A' && country[0] <= 'Z' && country[1] >= 'A' && country[1] <= 'Z' && country != "XX"
}

func measureProfileDetail(ctx context.Context, client *http.Client, host string) (profileMeasurement, error) {
	if host == googleHost {
		row, _, err := measureGoogle(ctx, client)
		return row, err
	}
	body, err := probeBody(ctx, client, "https://"+host+"/cdn-cgi/trace")
	if err != nil {
		return profileMeasurement{}, err
	}
	ip, country, err := traceExit(body, host)
	if err != nil {
		return profileMeasurement{}, err
	}
	return profileMeasurement{ip, country}, nil
}

func measureProfile(ctx context.Context, client *http.Client, host string) profileMeasurement {
	row, _ := measureProfileDetail(ctx, client, host)
	return row
}

func summarizeProfile(rows []profileMeasurement, expected string) profileResult {
	report := profileResult{Status: "unavailable"}
	for i, row := range rows {
		if row.IP == "" || !validCountry(row.Country) {
			if len(rows) == 1 {
				report.profileMeasurement = row
				if row.IP != "" && expected != "" && row.IP != expected {
					report.Status = "changed"
				}
				return report
			}
			return profileResult{Status: "unavailable"}
		}
		if i > 0 && report.profileMeasurement != row {
			return profileResult{Status: "inconsistent"}
		}
		report.profileMeasurement = row
	}
	if len(rows) > 0 {
		report.Status = "ok"
		if expected != "" && report.IP != expected {
			report.Status = "changed"
		}
	}
	return report
}

func summarizePrecheck(measurements map[string][]profileMeasurement, expected string) precheckReport {
	report := precheckReport{
		Services: make(map[string]precheckServiceResult, len(services)),
	}
	countries := loadPrecheckCountries()
	okCount := 0
	for _, name := range services {
		res := summarizeProfile(measurements[name], expected)
		svc := precheckServiceResult{Status: "fail"}
		switch res.Status {
		case "ok":
			svc.IP = res.IP
			svc.Country = res.Country
			if len(countries) > 0 && !isProtectedCountry(name, res.Country, countries) {
				svc.Status = "unsupported"
				svc.Detail = "страна не поддерживается"
			} else {
				svc.Status = "ok"
				okCount++
			}
		case "changed":
			svc.Status = "changed"
			svc.IP = res.IP
			if validCountry(res.Country) {
				svc.Country = res.Country
			}
		case "inconsistent":
			svc.Status = "inconsistent"
		}
		report.Services[name] = svc
	}
	switch {
	case okCount == len(services):
		report.Status = "ok"
	case okCount > 0:
		report.Status = "partial"
	default:
		report.Status = "fail"
	}
	for _, want := range []string{"ok", "unsupported", "changed"} {
		for _, name := range services {
			svc := report.Services[name]
			if svc.Status == want && svc.IP != "" {
				report.IP = svc.IP
				report.Country = svc.Country
				return report
			}
		}
	}
	return report
}

func runPrecheck(parent context.Context, probe *http.Client, expected string) precheckReport {
	start := time.Now()
	totalCtx, cancelTotal := context.WithTimeout(parent, precheckGoogleTimeout)
	defer cancelTotal()
	traceCtx, cancelTrace := context.WithTimeout(totalCtx, precheckTraceTimeout)
	defer cancelTrace()

	type probeSlot struct {
		service string
		host    string
		row     profileMeasurement
		err     error
	}
	slots := make([]probeSlot, 0, len(targets)+1)
	for _, t := range targets {
		if svc := serviceForHost(t.host); svc != "" {
			slots = append(slots, probeSlot{service: svc, host: t.host})
		}
	}
	slots = append(slots, probeSlot{service: "Antigravity", host: googleHost})

	var wg sync.WaitGroup
	for i := range slots {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx := traceCtx
			if slots[idx].host == googleHost {
				ctx = totalCtx
			}
			slots[idx].row, slots[idx].err = measureProfileDetail(ctx, probe, slots[idx].host)
		}(i)
	}
	wg.Wait()

	measurements := make(map[string][]profileMeasurement, len(services))
	errs := make(map[string]error, len(services))
	for _, slot := range slots {
		measurements[slot.service] = append(measurements[slot.service], slot.row)
		if slot.err != nil {
			if errs[slot.service] == nil || errors.Is(slot.err, errProxyAuth) {
				errs[slot.service] = slot.err
			}
		}
	}

	report := summarizePrecheck(measurements, expected)
	for _, name := range services {
		svc := report.Services[name]
		switch svc.Status {
		case "fail":
			if err := errs[name]; err != nil {
				svc.Detail = describe(err)
			} else if len(measurements[name]) > 0 {
				svc.Detail = "страна не определена"
			}
		case "changed":
			if err := errs[name]; err != nil {
				svc.Detail = describe(err)
			}
		case "inconsistent":
			svc.Detail = "выходы различаются"
		}
		report.Services[name] = svc
	}
	report.ElapsedMs = time.Since(start).Milliseconds()
	return report
}

func precheckCommand(parent context.Context, input io.Reader, output io.Writer) int {
	const limit = 8192
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	var req precheckRequest
	if err != nil || len(data) > limit || json.Unmarshal(data, &req) != nil {
		return 2
	}
	spec := req.proxySpec
	if req.Endpoint != nil {
		if spec != (proxySpec{}) {
			return 2
		}
		spec = *req.Endpoint
	}
	if !spec.valid() {
		return 2
	}
	if req.Expected != "" {
		req.Expected, err = canonical(req.Expected)
		if err != nil {
			return 2
		}
	}
	probe := spec.probeClient()
	defer probe.CloseIdleConnections()
	report := runPrecheck(parent, probe, req.Expected)
	if json.NewEncoder(output).Encode(report) != nil {
		return 1
	}
	return 0
}

func profileCheckCommand(parent context.Context, input io.Reader, output io.Writer) int {
	const limit = 8192
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	var req profileRequest
	if err != nil || len(data) > limit || json.Unmarshal(data, &req) != nil || !req.Endpoint.valid() {
		return 2
	}
	if req.Expected != "" {
		req.Expected, err = canonical(req.Expected)
		if err != nil {
			return 2
		}
	}
	var hosts []string
	if req.Service == "Antigravity" {
		hosts = []string{googleHost}
	} else {
		for _, t := range targets {
			if req.Service == "" || req.Service == serviceForHost(t.host) {
				hosts = append(hosts, t.host)
			}
		}
	}
	if len(hosts) == 0 {
		return 2
	}
	timeout := profileTraceTimeout
	if req.Service == "Antigravity" {
		timeout = profileGoogleTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	probe := req.Endpoint.probeClient()
	defer probe.CloseIdleConnections()
	rows := make([]profileMeasurement, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host string) {
			defer wg.Done()
			rows[idx] = measureProfile(ctx, probe, host)
		}(i, h)
	}
	wg.Wait()
	if json.NewEncoder(output).Encode(summarizeProfile(rows, req.Expected)) != nil {
		return 1
	}
	return 0
}
