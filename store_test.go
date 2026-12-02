package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestStoreCatalogFallbackSoon(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	t.Setenv("AI_GUARD_STORE_URL", srv.URL)
	rep := storeFetchCatalog(context.Background())
	if rep.State != "soon" || rep.Rc != 0 || len(rep.Products) != 3 {
		t.Fatalf("unexpected fallback catalog: %+v", rep)
	}
}

func TestStoreCatalogLiveAndOrderFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/catalog":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"products": []storeProduct{{ID: "proxy", Title: "Чистый прокси", Available: true, PriceLabel: "490 ₽"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/orders":
			_ = json.NewEncoder(w).Encode(storeOrderReport{
				State:      "pending",
				OrderID:    "ord_123",
				PaymentURL: "https://pay.vectra-pro.net/pay/ord_123",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/orders/ord_123":
			_ = json.NewEncoder(w).Encode(storeOrderReport{
				State: "paid",
				Item: &storePurchased{
					ID:        "item_1",
					Kind:      "proxy",
					Title:     "Нидерланды",
					Country:   "NL",
					ProxyLine: "socks5://u:p@nl1.example:1080",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("AI_GUARD_STORE_URL", srv.URL)

	cat := storeFetchCatalog(context.Background())
	if cat.State != "live" || len(cat.Products) != 1 || !cat.Products[0].Available {
		t.Fatalf("expected live catalog, got %+v", cat)
	}
	ord := storeCreateOrder(context.Background(), []byte(`{"productId":"proxy","country":"Нидерланды","months":1}`))
	if ord.Rc != 0 || ord.OrderID != "ord_123" || ord.PaymentURL == "" {
		t.Fatalf("unexpected order response: %+v", ord)
	}
	polled := storePollOrder(context.Background(), "ord_123")
	if polled.Rc != 0 || polled.State != "paid" || polled.Item == nil || polled.Item.ProxyLine == "" {
		t.Fatalf("unexpected poll response: %+v", polled)
	}
}

func TestStoreCatalogPricesRub(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"products": []storeProduct{{
				ID:         "proxy",
				Title:      "Чистый прокси",
				Available:  true,
				PriceLabel: "от 490 ₽",
				PricesRub:  map[string]int64{"1": 490, "3": 1290, "6": 2390},
				Months:     []int{1, 3, 6},
			}},
		})
	}))
	defer srv.Close()
	t.Setenv("AI_GUARD_STORE_URL", srv.URL)

	cat := storeFetchCatalog(context.Background())
	if cat.State != "live" || len(cat.Products) != 1 {
		t.Fatalf("unexpected catalog: %+v", cat)
	}
	prices := cat.Products[0].PricesRub
	if prices["1"] != 490 || prices["3"] != 1290 || prices["6"] != 2390 {
		t.Fatalf("unexpected pricesRub: %+v", prices)
	}
}

func TestStoreCreateOrderErrorDetail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		detail string
	}{
		{"conflict", http.StatusConflict, "Нет свободных прокси в выбранной стране."},
		{"bad_request", http.StatusBadRequest, "Выбран недопустимый срок аренды."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"detail": tc.detail})
			}))
			defer srv.Close()
			t.Setenv("AI_GUARD_STORE_URL", srv.URL)

			rep := storeCreateOrder(context.Background(), []byte(`{"productId":"proxy"}`))
			if rep.Rc != 1 || rep.State != "error" || rep.Detail != tc.detail {
				t.Fatalf("expected localized detail %q, got %+v", tc.detail, rep)
			}
		})
	}
}

func TestStoreBaseURLValidation(t *testing.T) {
	cases := []struct {
		env  string
		want string
	}{
		{"https://custom.vectra-pro.net/api/", "https://custom.vectra-pro.net/api"},
		{"http://127.0.0.1:8080/guard/", "http://127.0.0.1:8080/guard"},
		{"http://localhost:9000/api", "http://localhost:9000/api"},
		{"http://evil.example.com/api", primaryStoreBaseURL},
		{"http://127.0.0.1.evil.example/api", primaryStoreBaseURL},
		{"file:///etc/passwd", primaryStoreBaseURL},
		{"", primaryStoreBaseURL},
	}
	for _, tc := range cases {
		t.Setenv("AI_GUARD_STORE_URL", tc.env)
		if got := storeBaseURL(); got != tc.want {
			t.Fatalf("AI_GUARD_STORE_URL=%q: got %q, want %q", tc.env, got, tc.want)
		}
	}
}

func TestReadArgOrStdin(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStdin := os.Stdin
	os.Stdin = r
	defer func() {
		os.Stdin = origStdin
		r.Close()
	}()

	payload := `{"productId":"proxy","months":3}`
	if _, err := w.WriteString(payload); err != nil {
		t.Fatal(err)
	}
	w.Close()

	got := string(readArgOrStdin("-"))
	if got != payload {
		t.Fatalf("readArgOrStdin(-) = %q, want %q", got, payload)
	}
	if direct := string(readArgOrStdin(`{"ok":true}`)); direct != `{"ok":true}` {
		t.Fatalf("readArgOrStdin(literal) = %q", direct)
	}
}

func TestStoreIDValidationAndIdempotent5xxFailover(t *testing.T) {
	for _, valid := range []string{"ord_123", "550e8400-e29b-41d4-a716-446655440000", "A-Z_0-9"} {
		if !isValidStoreID(valid) {
			t.Errorf("isValidStoreID(%q) = false, want true", valid)
		}
	}
	for _, bad := range []string{"", "../admin", "ord/123", "ord.123", "ord%2f1", "a b", "ord?x=1", strings.Repeat("a", 129)} {
		if isValidStoreID(bad) {
			t.Errorf("isValidStoreID(%q) = true, want false", bad)
		}
		if rep := storePollOrder(context.Background(), bad); rep.Rc == 0 || rep.State != "error" {
			t.Errorf("storePollOrder(%q) unexpectedly accepted: %+v", bad, rep)
		}
		if rep := storeAuthPoll(context.Background(), bad); rep.Rc == 0 || rep.State != "error" {
			t.Errorf("storeAuthPoll(%q) unexpectedly accepted: %+v", bad, rep)
		}
	}

	var fallbackHits int
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"detail":"err"}`))
	}))
	defer srv500.Close()
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srvOK.Close()

	// GET fails over on 5xx.
	status, _, err := storeDoRequestWithURLs(context.Background(), []string{srv500.URL, srvOK.URL}, http.MethodGet, "/catalog", nil, 0)
	if err != nil || status != http.StatusOK || fallbackHits != 1 {
		t.Fatalf("GET 5xx failover failed: status=%d hits=%d err=%v", status, fallbackHits, err)
	}
	// POST MUST NOT fail over on 5xx (non-idempotent).
	fallbackHits = 0
	status, _, err = storeDoRequestWithURLs(context.Background(), []string{srv500.URL, srvOK.URL}, http.MethodPost, "/orders", []byte(`{}`), 0)
	if err != nil || status != http.StatusInternalServerError || fallbackHits != 0 {
		t.Fatalf("POST unexpectedly retried on 5xx: status=%d hits=%d err=%v", status, fallbackHits, err)
	}
}
