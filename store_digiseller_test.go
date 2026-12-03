package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
)

func TestStoreCardsAndDigisellerRedeem(t *testing.T) {
	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/cards/ord_card_1/state":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":         true,
				"orderId":    "ord_card_1",
				"reloadable": true,
				"balanceUsd": 72.5,
				"status":     "active",
				"lastFour":   "4321",
				"latestOtp": map[string]any{
					"code":      "482910",
					"merchant":  "ANTHROPIC",
					"createdAt": "2026-12-03T00:00:00Z",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/digiseller/redeem":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read redeem body: %v", err)
			}
			var req map[string]string
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Fatalf("decode redeem body: %v", err)
			}
			if req["uniqueCode"] != "ABCD1234EFGH5678" {
				t.Fatalf("expected normalized uniqueCode %q, got %q", "ABCD1234EFGH5678", req["uniqueCode"])
			}
			_ = json.NewEncoder(w).Encode(storeOrderReport{
				State:   "paid",
				OrderID: "ord_digi_1",
				Item: &storePurchased{
					ID:        "item_digi_1",
					Kind:      "proxy",
					Title:     "Прокси · Нидерланды (Plati)",
					Country:   "Нидерланды",
					ProxyLine: "socks5://digi_u:digi_p@198.51.100.88:1080",
					OrderID:   "ord_digi_1",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("AI_GUARD_STORE_URL", srv.URL)

	ctx := context.Background()

	// 1. Card state decoding & traversal protection.
	cs := storeGetCardState(ctx, "ord_card_1")
	if cs.Rc != 0 || !cs.OK || !cs.Reloadable || cs.BalanceUSD != 72.5 || cs.LastFour != "4321" {
		t.Fatalf("unexpected card state: %+v", cs)
	}
	if cs.LatestOtp == nil || cs.LatestOtp.Code != "482910" || cs.LatestOtp.Merchant != "ANTHROPIC" {
		t.Fatalf("unexpected card latestOtp: %+v", cs.LatestOtp)
	}
	if badCS := storeGetCardState(ctx, "../bad"); badCS.Rc != 1 {
		t.Fatalf("expected Rc=1 for traversal card id, got %+v", badCS)
	}

	// 2. Digiseller code normalization + local invalid-code rejection with zero HTTP hits.
	beforeHits := httpHits.Load()
	for _, invalid := range []string{"", "SHORT123", "ABCD-1234-EFGH-567!", "ABCD1234EFGH56789"} {
		bad := storeRedeemCode(ctx, invalid)
		if bad.Rc != 1 {
			t.Fatalf("expected Rc=1 for invalid code %q, got %+v", invalid, bad)
		}
	}
	if httpHits.Load() != beforeHits {
		t.Fatalf("expected zero HTTP hits on invalid Digiseller codes, got %d", httpHits.Load()-beforeHits)
	}

	okRed := storeRedeemCode(ctx, "ABCD-1234 EFGH_5678")
	if okRed.Rc != 0 || okRed.Item == nil || okRed.Item.ProxyLine != "socks5://digi_u:digi_p@198.51.100.88:1080" {
		t.Fatalf("unexpected redeem result: %+v", okRed)
	}

	// 3. Default store products include new vectra_card amounts [5, 20, 50, 100, 200].
	var cardAmounts []int
	for _, p := range defaultStoreProducts() {
		if p.ID == "vectra_card" {
			cardAmounts = p.AmountsUSD
			break
		}
	}
	wantAmounts := []int{5, 20, 50, 100, 200}
	if !reflect.DeepEqual(cardAmounts, wantAmounts) {
		t.Fatalf("vectra_card default AmountsUSD = %v, want %v", cardAmounts, wantAmounts)
	}
}
