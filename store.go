package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	primaryStoreBaseURL  = "https://pay.vectra-pro.net/api/v1/guard"
	fallbackStoreBaseURL = "https://api-app.vectra-pro.net/v1/guard"
)

type storeCatalogReport struct {
	State    string         `json:"state"` // "live" | "soon" | "error"
	Products []storeProduct `json:"products,omitempty"`
	Detail   string         `json:"detail,omitempty"`
	Rc       int            `json:"rc"`
}

type storeProduct struct {
	ID          string           `json:"id"` // "proxy" | "vectra_card" | "claude_account" | "partner:*"
	Kind        string           `json:"kind,omitempty"`
	Title       string           `json:"title"`
	Subtitle    string           `json:"subtitle"`
	Description string           `json:"description,omitempty"`
	Icon        string           `json:"icon,omitempty"`
	Badge       string           `json:"badge,omitempty"`
	Available   bool             `json:"available"`
	PriceLabel  string           `json:"priceLabel,omitempty"`
	PricesRub   map[string]int64 `json:"pricesRub,omitempty"`
	Countries   []string         `json:"countries,omitempty"`
	AmountsUSD  []int            `json:"amountsUsd,omitempty"`
	Months      []int            `json:"months,omitempty"`
	BundleLabel string           `json:"bundleLabel,omitempty"`
}

type storeOrderReport struct {
	State      string          `json:"state"` // "pending" | "paid" | "expired" | "soon" | "error"
	OrderID    string          `json:"orderId,omitempty"`
	PaymentURL string          `json:"paymentUrl,omitempty"`
	Item       *storePurchased `json:"item,omitempty"`
	Detail     string          `json:"detail,omitempty"`
	Rc         int             `json:"rc"`
}

type storePurchased struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"` // "proxy" | "vectra_card" | "claude_account"
	Title          string `json:"title"`
	Country        string `json:"country,omitempty"`
	ExpiresAt      string `json:"expiresAt,omitempty"`
	ProxyLine      string `json:"proxyLine,omitempty"`
	CardNumber     string `json:"cardNumber,omitempty"`
	CardExp        string `json:"cardExp,omitempty"`
	CardCVC        string `json:"cardCvc,omitempty"`
	BillingAddress string `json:"billingAddress,omitempty"`
	AmountUSD      int    `json:"amountUsd,omitempty"`
	AccountEmail   string `json:"accountEmail,omitempty"`
	AccountPass    string `json:"accountPass,omitempty"`
	BindService    string `json:"bindService,omitempty"`
	OrderID        string `json:"orderId,omitempty"`
	Renewable      bool   `json:"renewable,omitempty"`
	Reloadable     bool   `json:"reloadable,omitempty"`
}

type storeCardOtp struct {
	Code      string `json:"code"`
	Merchant  string `json:"merchant"`
	CreatedAt string `json:"createdAt"`
}

type storeCardEvent struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Merchant  string  `json:"merchant"`
	AmountUSD float64 `json:"amountUsd,omitempty"`
	Currency  string  `json:"currency"`
	Status    string  `json:"status"`
	CreatedAt string  `json:"createdAt"`
}

type storeCardStateReport struct {
	OK         bool             `json:"ok"`
	OrderID    string           `json:"orderId,omitempty"`
	Reloadable bool             `json:"reloadable"`
	BalanceUSD float64          `json:"balanceUsd"`
	Status     string           `json:"status,omitempty"`
	LastFour   string           `json:"lastFour,omitempty"`
	LatestOtp  *storeCardOtp    `json:"latestOtp,omitempty"`
	Events     []storeCardEvent `json:"events,omitempty"`
	Detail     string           `json:"detail,omitempty"`
	Rc         int              `json:"rc"`
}

type storeAuthStartReport struct {
	SessionID     string `json:"sessionId,omitempty"`
	AuthURL       string `json:"authUrl,omitempty"`
	ExpiresInSecs int    `json:"expiresInSecs,omitempty"`
	Detail        string `json:"detail,omitempty"`
	Rc            int    `json:"rc"`
}

type storeAuthPollReport struct {
	State        string `json:"state"` // "pending" | "authenticated" | "expired" | "error"
	Token        string `json:"token,omitempty"`
	VectraUserID int64  `json:"vectraUserId,omitempty"`
	DisplayName  string `json:"displayName,omitempty"`
	Detail       string `json:"detail,omitempty"`
	Rc           int    `json:"rc"`
}

type storeMeReport struct {
	Authenticated bool   `json:"authenticated"`
	VectraUserID  int64  `json:"vectraUserId,omitempty"`
	DisplayName   string `json:"displayName,omitempty"`
	Detail        string `json:"detail,omitempty"`
	Rc            int    `json:"rc"`
}

type storePurchasesReport struct {
	VectraUserID int64            `json:"vectraUserId,omitempty"`
	DisplayName  string           `json:"displayName,omitempty"`
	Items        []storePurchased `json:"items,omitempty"`
	Unauthorized bool             `json:"unauthorized,omitempty"`
	Detail       string           `json:"detail,omitempty"`
	Rc           int              `json:"rc"`
}

type storeClaimReport struct {
	OK      bool   `json:"ok"`
	Claimed int    `json:"claimed"`
	Detail  string `json:"detail,omitempty"`
	Rc      int    `json:"rc"`
}

func isValidStoreBaseURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		host := strings.ToLower(u.Hostname())
		return host == "127.0.0.1" || host == "localhost"
	default:
		return false
	}
}

func storeBaseURLs() []string {
	if custom := strings.TrimSpace(os.Getenv("AI_GUARD_STORE_URL")); custom != "" && isValidStoreBaseURL(custom) {
		return []string{strings.TrimRight(custom, "/")}
	}
	return []string{primaryStoreBaseURL, fallbackStoreBaseURL}
}

func storeBaseURL() string {
	return storeBaseURLs()[0]
}

func storeAuthToken() string {
	return strings.TrimSpace(os.Getenv("GUARD_STORE_TOKEN"))
}

func isValidStoreID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// storeDoRequest tries the geo-split Vectra Pay edge first and transparently fails over
// to api-app.vectra-pro.net on network error, timeout, or 5xx (for idempotent requests)
// so Russian and EU users stay resilient even if one edge hiccups.
func storeDoRequest(ctx context.Context, method, path string, payload []byte, timeout time.Duration) (int, []byte, error) {
	return storeDoRequestWithURLs(ctx, storeBaseURLs(), method, path, payload, timeout)
}

func storeDoRequestWithURLs(ctx context.Context, urls []string, method, path string, payload []byte, timeout time.Duration) (int, []byte, error) {
	token := storeAuthToken()
	idempotent := method == http.MethodGet || method == http.MethodHead
	var lastErr error
	var lastStatus int
	var lastBody []byte

	for idx, base := range urls {
		var bodyReader io.Reader
		if payload != nil {
			bodyReader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, bodyReader)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "AI-Exit-Guard")
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := (&http.Client{Timeout: timeout}).Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		lastStatus = resp.StatusCode
		lastBody = body
		if idempotent && resp.StatusCode >= 500 && idx+1 < len(urls) {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		return resp.StatusCode, body, nil
	}
	if lastStatus > 0 {
		return lastStatus, lastBody, nil
	}
	return 0, nil, lastErr
}

func defaultStoreProducts() []storeProduct {
	return []storeProduct{
		{
			ID:        "proxy",
			Title:     "Чистый прокси",
			Subtitle:  "Статический IP без скачков и банов",
			Available: false,
			Countries: []string{"Нидерланды", "Германия", "США", "Финляндия", "Великобритания", "Сингапур", "Япония"},
			Months:    []int{1, 3},
		},
		{
			ID:         "vectra_card",
			Title:      "Карта Vectra Pay",
			Subtitle:   "Пополняемая 3DS-карта · коды прямо в Guard",
			Available:  false,
			AmountsUSD: []int{5, 20, 50, 100, 200},
		},
		{
			ID:          "claude_account",
			Title:       "Аккаунт Claude",
			Subtitle:    "Пройден паспортный KYC · родная почта",
			Available:   false,
			BundleLabel: "Добавить личный IP",
		},
	}
}

func storeFetchCatalog(ctx context.Context) storeCatalogReport {
	status, body, err := storeDoRequest(ctx, http.MethodGet, "/catalog", nil, 8*time.Second)
	if err != nil || status != http.StatusOK {
		return storeCatalogReport{State: "soon", Products: defaultStoreProducts(), Rc: 0}
	}
	var parsed struct {
		Products []storeProduct `json:"products"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Products) == 0 {
		return storeCatalogReport{State: "soon", Products: defaultStoreProducts(), Rc: 0}
	}
	anyLive := false
	for _, p := range parsed.Products {
		if p.Available {
			anyLive = true
			break
		}
	}
	state := "soon"
	if anyLive {
		state = "live"
	}
	return storeCatalogReport{State: state, Products: parsed.Products, Rc: 0}
}

func storeCreateOrder(ctx context.Context, payload []byte) storeOrderReport {
	status, body, err := storeDoRequest(ctx, http.MethodPost, "/orders", payload, 15*time.Second)
	if err != nil {
		return storeOrderReport{State: "soon", Detail: "Сервис оплаты скоро заработает.", Rc: 1}
	}
	if status == http.StatusNotFound || status == http.StatusServiceUnavailable {
		var errBody struct {
			State  string `json:"state"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(body, &errBody) == nil {
			if detail := strings.TrimSpace(errBody.Detail); detail != "" {
				st := strings.TrimSpace(errBody.State)
				if st == "" {
					st = "soon"
				}
				return storeOrderReport{State: st, Detail: detail, Rc: 1}
			}
		}
		return storeOrderReport{State: "soon", Detail: "Сервис оплаты скоро заработает.", Rc: 1}
	}
	if status != http.StatusOK && status != http.StatusCreated {
		var errBody struct {
			Detail string `json:"detail"`
		}
		if json.Unmarshal(body, &errBody) == nil {
			if detail := strings.TrimSpace(errBody.Detail); detail != "" {
				return storeOrderReport{State: "error", Detail: detail, Rc: 1}
			}
		}
		return storeOrderReport{State: "error", Detail: fmt.Sprintf("Сервер ответил HTTP %d", status), Rc: 1}
	}
	var report storeOrderReport
	if err := json.Unmarshal(body, &report); err != nil || report.OrderID == "" {
		return storeOrderReport{State: "error", Detail: "Некорректный ответ сервера оплаты.", Rc: 1}
	}
	if report.State == "" {
		report.State = "pending"
	}
	report.Rc = 0
	return report
}

func storePollOrder(ctx context.Context, orderID string) storeOrderReport {
	cleanID := strings.TrimSpace(orderID)
	if !isValidStoreID(cleanID) {
		return storeOrderReport{State: "error", Detail: "Некорректный номер заказа.", Rc: 1}
	}
	status, body, err := storeDoRequest(ctx, http.MethodGet, "/orders/"+url.PathEscape(cleanID), nil, 15*time.Second)
	if err != nil {
		return storeOrderReport{State: "error", Detail: err.Error(), Rc: 1}
	}
	if status != http.StatusOK {
		var errBody struct {
			Detail string `json:"detail"`
		}
		if json.Unmarshal(body, &errBody) == nil {
			if detail := strings.TrimSpace(errBody.Detail); detail != "" {
				return storeOrderReport{State: "error", Detail: detail, Rc: 1}
			}
		}
		return storeOrderReport{State: "error", Detail: fmt.Sprintf("Сервер ответил HTTP %d", status), Rc: 1}
	}
	var report storeOrderReport
	if err := json.Unmarshal(body, &report); err != nil || report.State == "" {
		return storeOrderReport{State: "error", Detail: "Некорректный статус заказа.", Rc: 1}
	}
	report.OrderID = cleanID
	report.Rc = 0
	return report
}

func storeSwitchProtocol(ctx context.Context, payload []byte) storeOrderReport {
	var req struct {
		OrderID  string `json:"orderId"`
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		return storeOrderReport{State: "error", Detail: "Некорректные параметры смены протокола.", Rc: 1}
	}
	cleanID := strings.TrimSpace(req.OrderID)
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if !isValidStoreID(cleanID) || (proto != "socks5" && proto != "http") {
		return storeOrderReport{State: "error", Detail: "Некорректный заказ или протокол.", Rc: 1}
	}
	bodyBytes, _ := json.Marshal(map[string]string{"protocol": proto})
	status, body, err := storeDoRequest(ctx, http.MethodPost, "/orders/"+url.PathEscape(cleanID)+"/protocol", bodyBytes, 30*time.Second)
	if err != nil {
		return storeOrderReport{State: "error", Detail: err.Error(), Rc: 1}
	}
	var report storeOrderReport
	if err := json.Unmarshal(body, &report); err != nil {
		return storeOrderReport{State: "error", Detail: fmt.Sprintf("Сервер ответил HTTP %d", status), Rc: 1}
	}
	if status != http.StatusOK || report.Item == nil {
		if report.Detail == "" {
			report.Detail = "Не удалось переключить протокол."
		}
		report.State = "error"
		report.Rc = 1
		return report
	}
	report.OrderID = cleanID
	report.Rc = 0
	return report
}

func storeAuthStart(ctx context.Context) storeAuthStartReport {
	status, body, err := storeDoRequest(ctx, http.MethodPost, "/auth/start", []byte("{}"), 12*time.Second)
	if err != nil {
		return storeAuthStartReport{Detail: "Не удалось начать вход через Vectra ID.", Rc: 1}
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return storeAuthStartReport{Detail: fmt.Sprintf("Сервер входа ответил HTTP %d", status), Rc: 1}
	}
	var rep storeAuthStartReport
	if err := json.Unmarshal(body, &rep); err != nil || rep.SessionID == "" || rep.AuthURL == "" {
		return storeAuthStartReport{Detail: "Некорректный ответ сервера входа.", Rc: 1}
	}
	rep.Rc = 0
	return rep
}

func storeAuthPoll(ctx context.Context, sessionID string) storeAuthPollReport {
	cleanID := strings.TrimSpace(sessionID)
	if !isValidStoreID(cleanID) {
		return storeAuthPollReport{State: "error", Detail: "Некорректная сессия входа.", Rc: 1}
	}
	status, body, err := storeDoRequest(ctx, http.MethodGet, "/auth/poll/"+url.PathEscape(cleanID), nil, 12*time.Second)
	if err != nil {
		return storeAuthPollReport{State: "error", Detail: err.Error(), Rc: 1}
	}
	if status != http.StatusOK {
		return storeAuthPollReport{State: "error", Detail: fmt.Sprintf("HTTP %d", status), Rc: 1}
	}
	var rep storeAuthPollReport
	if err := json.Unmarshal(body, &rep); err != nil || rep.State == "" {
		return storeAuthPollReport{State: "error", Detail: "Некорректный статус входа.", Rc: 1}
	}
	rep.Rc = 0
	return rep
}

func storeGetMe(ctx context.Context) storeMeReport {
	if storeAuthToken() == "" {
		return storeMeReport{Authenticated: false, Rc: 0}
	}
	status, body, err := storeDoRequest(ctx, http.MethodGet, "/me", nil, 10*time.Second)
	if err != nil {
		return storeMeReport{Authenticated: false, Detail: err.Error(), Rc: 1}
	}
	if status == http.StatusUnauthorized {
		return storeMeReport{Authenticated: false, Detail: "unauthorized", Rc: 0}
	}
	if status != http.StatusOK {
		return storeMeReport{Authenticated: false, Detail: fmt.Sprintf("HTTP %d", status), Rc: 1}
	}
	var rep storeMeReport
	if err := json.Unmarshal(body, &rep); err != nil {
		return storeMeReport{Authenticated: false, Detail: err.Error(), Rc: 1}
	}
	rep.Authenticated = rep.VectraUserID > 0
	rep.Rc = 0
	return rep
}

func storeFetchPurchases(ctx context.Context) storePurchasesReport {
	if storeAuthToken() == "" {
		return storePurchasesReport{Unauthorized: true, Detail: "unauthorized", Rc: 1}
	}
	status, body, err := storeDoRequest(ctx, http.MethodGet, "/me/purchases", nil, 15*time.Second)
	if err != nil {
		return storePurchasesReport{Detail: err.Error(), Rc: 1}
	}
	if status == http.StatusUnauthorized {
		return storePurchasesReport{Unauthorized: true, Detail: "unauthorized", Rc: 1}
	}
	if status != http.StatusOK {
		return storePurchasesReport{Detail: fmt.Sprintf("HTTP %d", status), Rc: 1}
	}
	var rep storePurchasesReport
	if err := json.Unmarshal(body, &rep); err != nil {
		return storePurchasesReport{Detail: err.Error(), Rc: 1}
	}
	rep.Rc = 0
	return rep
}

func storeClaimOrders(ctx context.Context, payload []byte) storeClaimReport {
	if storeAuthToken() == "" {
		return storeClaimReport{OK: false, Detail: "unauthorized", Rc: 1}
	}
	status, body, err := storeDoRequest(ctx, http.MethodPost, "/me/claim", payload, 15*time.Second)
	if err != nil {
		return storeClaimReport{OK: false, Detail: err.Error(), Rc: 1}
	}
	if status != http.StatusOK {
		return storeClaimReport{OK: false, Detail: fmt.Sprintf("HTTP %d", status), Rc: 1}
	}
	var rep storeClaimReport
	if err := json.Unmarshal(body, &rep); err != nil {
		return storeClaimReport{OK: false, Detail: err.Error(), Rc: 1}
	}
	rep.Rc = 0
	return rep
}

func storeGetCardState(ctx context.Context, orderID string) storeCardStateReport {
	cleanID := strings.TrimSpace(orderID)
	if !isValidStoreID(cleanID) {
		return storeCardStateReport{Detail: "Некорректный идентификатор карты.", Rc: 1}
	}
	status, body, err := storeDoRequest(ctx, http.MethodGet, "/cards/"+url.PathEscape(cleanID)+"/state", nil, 10*time.Second)
	if err != nil {
		return storeCardStateReport{Detail: err.Error(), Rc: 1}
	}
	if status != http.StatusOK {
		var errBody struct {
			Detail string `json:"detail"`
		}
		if json.Unmarshal(body, &errBody) == nil && strings.TrimSpace(errBody.Detail) != "" {
			return storeCardStateReport{Detail: strings.TrimSpace(errBody.Detail), Rc: 1}
		}
		return storeCardStateReport{Detail: fmt.Sprintf("Сервер ответил HTTP %d", status), Rc: 1}
	}
	var rep storeCardStateReport
	if err := json.Unmarshal(body, &rep); err != nil {
		return storeCardStateReport{Detail: "Некорректный ответ состояния карты.", Rc: 1}
	}
	rep.Rc = 0
	return rep
}

func normalizeDigisellerCode(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' || c == '_' {
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return "", false
		}
		b.WriteByte(c)
	}
	clean := b.String()
	return clean, len(clean) == 16
}

func storeRedeemCode(ctx context.Context, rawCode string) storeOrderReport {
	cleanCode, ok := normalizeDigisellerCode(rawCode)
	if !ok {
		return storeOrderReport{State: "error", Detail: "Код Digiseller должен состоять из 16 латинских букв и цифр.", Rc: 1}
	}
	payload, _ := json.Marshal(map[string]string{"uniqueCode": cleanCode})
	status, body, err := storeDoRequest(ctx, http.MethodPost, "/digiseller/redeem", payload, 35*time.Second)
	if err != nil {
		return storeOrderReport{State: "error", Detail: err.Error(), Rc: 1}
	}
	if status != http.StatusOK && status != http.StatusCreated {
		var errBody struct {
			Detail string `json:"detail"`
		}
		if json.Unmarshal(body, &errBody) == nil && strings.TrimSpace(errBody.Detail) != "" {
			return storeOrderReport{State: "error", Detail: strings.TrimSpace(errBody.Detail), Rc: 1}
		}
		return storeOrderReport{State: "error", Detail: fmt.Sprintf("Сервер ответил HTTP %d", status), Rc: 1}
	}
	var report storeOrderReport
	if err := json.Unmarshal(body, &report); err != nil || report.Item == nil {
		return storeOrderReport{State: "error", Detail: "Не удалось активировать код покупки.", Rc: 1}
	}
	report.Rc = 0
	return report
}

func storeLogout(ctx context.Context) storeClaimReport {
	if storeAuthToken() == "" {
		return storeClaimReport{OK: true, Rc: 0}
	}
	_, _, _ = storeDoRequest(ctx, http.MethodPost, "/auth/logout", []byte("{}"), 8*time.Second)
	return storeClaimReport{OK: true, Rc: 0}
}

func readArgOrStdin(arg string) []byte {
	if strings.TrimSpace(arg) == "-" {
		if stdinBytes, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20)); err == nil {
			return stdinBytes
		}
	}
	return []byte(arg)
}

func storeCommand(ctx context.Context, action, arg string) int {
	var out any
	switch action {
	case "catalog":
		out = storeFetchCatalog(ctx)
	case "order":
		out = storeCreateOrder(ctx, readArgOrStdin(arg))
	case "poll":
		out = storePollOrder(ctx, arg)
	case "switch-protocol":
		out = storeSwitchProtocol(ctx, readArgOrStdin(arg))
	case "card-state":
		out = storeGetCardState(ctx, arg)
	case "redeem":
		out = storeRedeemCode(ctx, arg)
	case "auth-start":
		out = storeAuthStart(ctx)
	case "auth-poll":
		out = storeAuthPoll(ctx, arg)
	case "me":
		out = storeGetMe(ctx)
	case "purchases":
		out = storeFetchPurchases(ctx)
	case "claim":
		out = storeClaimOrders(ctx, readArgOrStdin(arg))
	case "logout":
		out = storeLogout(ctx)
	default:
		fmt.Fprintln(os.Stderr, "unknown store action:", action)
		return 2
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}
