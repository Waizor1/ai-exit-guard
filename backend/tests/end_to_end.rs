use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use guard_store::config::{AntilopayConfig, Config, PlategaConfig, ProxyCheapConfig, RollyPayConfig};
use guard_store::{build_state, routes};
use hmac::{Hmac, Mac};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashSet;
use tempfile::TempDir;
use tower::ServiceExt;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn send_json(
    app: &axum::Router,
    method_str: &str,
    uri: &str,
    body: Option<Value>,
    auth_bearer: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method_str).uri(uri);
    if let Some(tok) = auth_bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    (status, val)
}

fn test_config(
    db_path: &str,
    pc_url: String,
    ap_url: String,
    rapira_url: String,
    priv_b64: String,
    pub_b64: String,
) -> Config {
    Config {
        bind_addr: "127.0.0.1:0".into(),
        database_url: format!("sqlite://{db_path}?mode=rwc"),
        public_base_url: "https://api-app.vectra-pro.net".into(),
        checkout_public_base_url: None,
        dry_run: false,
        payload_secret: "test_payload_secret_key_with_at_least_32_bytes_001".into(),
        payload_secret_old: vec![],
        admin_token: "adm_secret_token".into(),
        internal_token: "int_secret_token".into(),
        rapira_url,
        fx_refresh_secs: 300,
        fx_max_age_secs: 3600,
        fx_max_jump_pct: 25.0,
        fx_buffer_pct: 2.0,
        proxy_price_1m_rub: 490,
        proxy_price_3m_rub: 1290,
        proxy_price_6m_rub: 2490,
        proxy_min_margin_pct: 15.0,
        card_markup_pct: 12.0,
        card_issue_fee_usd: 3.0,
        claude_account_rub: 1490,
        claude_account_cost_usd: 6.0,
        claude_ip_bundle_rub: 400,
        claude_default_country: "US".into(),
        order_ttl_secs: 1800,
        proxy_cheap: Some(ProxyCheapConfig {
            base_url: pc_url,
            api_key: "pc_key".into(),
            api_secret: "pc_sec".into(),
            plan_id: "standard".into(),
        }),
        cyberyozh: None,
        supplier_low_balance_usd: 20.0,
        antilopay: Some(AntilopayConfig {
            base_url: ap_url,
            project_id: "proj_guard".into(),
            secret_id: "sec_guard".into(),
            private_key: priv_b64,
            callback_public_key: pub_b64,
            allowed_callback_ips: HashSet::new(),
            min_charge_rub: 50,
            product_name: "Цифровые услуги Vectra".into(),
            fallback_email: "noemail@vectra-pro.net".into(),
            gateway_cost_pct: 0.0,
        }),
        platega: None,
        rollypay: None,
        telegram_api_base: "https://api.telegram.org".into(),
        telegram_bot_token: None,
        telegram_admin_chat_id: None,
    }
}

#[tokio::test]
async fn end_to_end_proxy_card_claude_and_internal_rpc() {
    let mock = MockServer::start().await;

    // 1. Rapira mock
    Mock::given(method("GET"))
        .and(path("/rapira"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"symbol": "USDT/RUB", "askPrice": 86.57}]
        })))
        .mount(&mock)
        .await;

    // 2. Proxy-Cheap mocks
    Mock::given(method("GET"))
        .and(path("/account/balance"))
        .and(header("X-Api-Key", "pc_key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"balance": 120.0})))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "serviceId": "static-residential-ipv4",
            "countries": ["KZ", "US", "NL", "DE"],
            "isps": {
                "NL": [
                    {"id": "isp_lumina", "label": "Lumina Broadband"},
                    {"id": "isp_liberty", "label": "Liberty Global"}
                ],
                "US": [
                    {"id": "isp_comcast", "label": "Comcast"}
                ]
            },
            "periods": {"months": [1, 3, 6]},
            "metadata": {"availability": {"countries": {"NL": 212, "US": 500, "DE": 99, "KZ": 40}}}
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4/price"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "finalPrice": 3.59,
            "currency": "USD"
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4/execute"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "pc-order-001",
            "periodInMonths": "1",
            "totalPrice": "3.59"
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/orders/pc-order-001/proxies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": 9001,
            "status": "ACTIVE",
            "authentication": {"username": "u_clean", "password": "p!secret"},
            "connection": {
                "publicIp": "185.10.20.30",
                "connectIp": "185.10.20.30",
                "httpPort": 8080,
                "socks5Port": 1080
            },
            "expiresAt": "2027-01-02T00:00:00Z",
            "metadata": {"ispName": "Liberty Global"}
        }])))
        .mount(&mock)
        .await;

    // 3. Antilopay mock + RSA keypair
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = RsaPublicKey::from(&priv_key);
    let priv_b64 = B64.encode(priv_key.to_pkcs8_der().unwrap().as_bytes());
    let pub_b64 = B64.encode(pub_key.to_public_key_der().unwrap().as_bytes());

    Mock::given(method("POST"))
        .and(path("/ap/payment/create"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "code": 0,
            "payment_id": "ap_pay_777",
            "payment_url": "https://pay.antilopay.com/qr/777"
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/ap/payment/check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "code": 0,
            "status": "PENDING",
            "original_amount": 490
        })))
        .mount(&mock)
        .await;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("test.db");
    let cfg = test_config(
        db_path.to_str().unwrap(),
        mock.uri(),
        format!("{}/ap", mock.uri()),
        format!("{}/rapira", mock.uri()),
        priv_b64,
        pub_b64,
    );

    let state = build_state(cfg).await.unwrap();
    state.fx.refresh().await.unwrap();
    state.suppliers.refresh_catalog().await.unwrap();
    let app = routes::build_router(state.clone());

    // Step A: Catalog reflects live proxies (top countries first!) while cards/claude are still false.
    let (st, cat) = send_json(&app, "GET", "/v1/guard/catalog", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let products = cat["products"].as_array().unwrap();
    assert_eq!(products[0]["id"], "proxy");
    assert_eq!(products[0]["available"], true);
    let countries = products[0]["countries"].as_array().unwrap();
    assert_eq!(countries[0], "Нидерланды");
    assert_eq!(countries[1], "Германия");
    assert_eq!(countries[2], "США");
    assert_eq!(countries[3], "Казахстан");
    assert_eq!(products[1]["available"], false);
    assert_eq!(products[2]["available"], false);

    // Step B: Create Proxy order with Russian country name
    let (st, created) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy", "country": "Нидерланды", "months": 1})),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let order_id = created["orderId"].as_str().unwrap().to_string();
    assert!(order_id.starts_with("ord_"));

    // Step C: Start Antilopay payment from hosted checkout
    let (st, pay_res) = send_json(
        &app,
        "POST",
        &format!("/v1/guard/checkout/{order_id}/pay"),
        Some(json!({"provider": "antilopay"})),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pay_res["payment_url"], "https://pay.antilopay.com/qr/777");

    // Step D: Deliver signed Antilopay webhook
    let wh_body = serde_json::to_vec(&json!({
        "order_id": order_id,
        "payment_id": "ap_pay_777",
        "status": "SUCCESS",
        "original_amount": 490
    }))
    .unwrap();
    let sig = SigningKey::<Sha256>::new(priv_key.clone()).sign(&wh_body);
    let wh_req = Request::builder()
        .method("POST")
        .uri("/v1/guard/webhooks/antilopay")
        .header("content-type", "application/json")
        .header("x-apay-callback", B64.encode(sig.to_bytes()))
        .body(Body::from(wh_body))
        .unwrap();
    let wh_resp = app.clone().oneshot(wh_req).await.unwrap();
    assert_eq!(wh_resp.status(), StatusCode::OK);

    // Wait briefly for async fulfillment task to finish
    let mut final_order = json!({});
    for _ in 0..20 {
        let (st, o) = send_json(&app, "GET", &format!("/v1/guard/orders/{order_id}"), None, None).await;
        assert_eq!(st, StatusCode::OK);
        final_order = o;
        if final_order["state"] == "paid" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(final_order["state"], "paid");
    assert_eq!(final_order["item"]["kind"], "proxy");
    assert_eq!(final_order["item"]["country"], "Нидерланды");
    assert_eq!(
        final_order["item"]["proxyLine"],
        "socks5://u%5Fclean:p%21secret@185.10.20.30:1080"
    );

    // Step E: Admin loads 1 Vectra card & 1 Claude account -> catalog flips available: true!
    let (st, _) = send_json(
        &app,
        "POST",
        "/v1/guard/admin/inventory/cards",
        Some(json!({
            "items": [{
                "card_number": "4815000011119042",
                "card_exp": "09/29",
                "card_cvc": "419",
                "billing_address": "131 Continental Dr, Newark, DE 19713",
                "amount_usd": 20
            }]
        })),
        Some("adm_secret_token"),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        "POST",
        "/v1/guard/admin/inventory/claude-accounts",
        Some(json!({
            "items": [{
                "account_email": "claude.user@example.com",
                "account_pass": "StrongPass#42"
            }]
        })),
        Some("adm_secret_token"),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (_, cat2) = send_json(&app, "GET", "/v1/guard/catalog", None, None).await;
    assert_eq!(cat2["products"][1]["available"], true);
    assert_eq!(cat2["products"][2]["available"], true);

    // Step F: Claude account + bundled IP fulfillment sets bindService = "Claude"
    let (st, claude_ord) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "claude_account", "withProxy": true})),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let claude_oid = claude_ord["orderId"].as_str().unwrap().to_string();
    state.db.mark_order_paid(&claude_oid).await.unwrap();
    state.fulfill_order(&claude_oid).await.unwrap();
    let (_, claude_done) =
        send_json(&app, "GET", &format!("/v1/guard/orders/{claude_oid}"), None, None).await;
    assert_eq!(claude_done["state"], "paid");
    assert_eq!(claude_done["item"]["accountEmail"], "claude.user@example.com");
    assert_eq!(claude_done["item"]["accountPass"], "StrongPass#42");
    assert_eq!(claude_done["item"]["bindService"], "Claude");
    assert!(claude_done["item"]["proxyLine"].as_str().unwrap().starts_with("socks5://"));

    // Step G: Vectra Pay Internal Proxy RPC — auth + RU/EN/ZH catalog + idempotent order replay!
    let (st_unauth, _) = send_json(&app, "GET", "/internal/v1/proxy/catalog", None, None).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let (st, icat) = send_json(
        &app,
        "GET",
        "/internal/v1/proxy/catalog",
        None,
        Some("int_secret_token"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let icountries = icat["countries"].as_array().unwrap();
    assert_eq!(icountries[0]["iso2"], "NL");
    assert_eq!(icountries[0]["name_ru"], "Нидерланды");
    assert_eq!(icountries[0]["name_en"], "Netherlands");
    assert_eq!(icountries[0]["name_zh"], "荷兰");

    let (st1, r1) = send_json(
        &app,
        "POST",
        "/internal/v1/proxy/orders",
        Some(json!({"reference": "dg_order_idem_99", "country": "NL", "months": 1})),
        Some("int_secret_token"),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(r1["status"], "completed");
    assert_eq!(r1["supplier_order_id"], "pc-order-001");

    // Replaying the exact same `reference` must return the cached completed order cleanly.
    let (st2, r2) = send_json(
        &app,
        "POST",
        "/internal/v1/proxy/orders",
        Some(json!({"reference": "dg_order_idem_99", "country": "NL", "months": 1})),
        Some("int_secret_token"),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(r2["status"], "completed");
    assert_eq!(r2["proxy"]["public_ip"], "185.10.20.30");
}

#[tokio::test]
async fn diagnostics_submit_telegram_and_admin_lookup() {
    let mock = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/rapira"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"symbol": "USDT/RUB", "askPrice": 86.57}]
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/botTEST_TOKEN/sendDocument"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&mock)
        .await;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("diag.db");
    let mut cfg = test_config(
        db_path.to_str().unwrap(),
        mock.uri(),
        mock.uri(),
        format!("{}/rapira", mock.uri()),
        String::new(),
        String::new(),
    );
    cfg.proxy_cheap = None;
    cfg.antilopay = None;
    cfg.telegram_api_base = mock.uri();
    cfg.telegram_bot_token = Some("TEST_TOKEN".into());
    cfg.telegram_admin_chat_id = Some("-100123456".into());

    let state = build_state(cfg).await.unwrap();
    let app = routes::build_router(state);

    let (st, created) = send_json(
        &app,
        "POST",
        "/v1/guard/diagnostics",
        Some(json!({
            "platform": "windows",
            "appVersion": "0.9.5",
            "userNote": "В активных подключениях пусто при работе Codex",
            "contact": "@user123",
            "findings": ["vpn_adapter_active", "ingress_zero_connections"],
            "report": {
                "schemaVersion": 1,
                "platform": "windows",
                "system": {"osVersion": "Windows 11 Pro 24H2"}
            }
        })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(created["ok"], true);
    let report_id = created["reportId"].as_str().unwrap().to_string();
    assert!(report_id.starts_with("DBG-"));

    // Unauthenticated admin request must be rejected.
    let (st_unauth, _) = send_json(&app, "GET", "/v1/guard/admin/diagnostics", None, None).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    // Admin list returns summary.
    let (st_list, list) = send_json(
        &app,
        "GET",
        "/v1/guard/admin/diagnostics",
        None,
        Some("adm_secret_token"),
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    let reports = list["reports"].as_array().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["report_id"], report_id);
    assert_eq!(reports[0]["telegram_sent"], 1);

    // Admin detail returns parsed full report.
    let (st_det, det) = send_json(
        &app,
        "GET",
        &format!("/v1/guard/admin/diagnostics/{report_id}"),
        None,
        Some("adm_secret_token"),
    )
    .await;
    assert_eq!(st_det, StatusCode::OK);
    assert_eq!(det["telegram_sent"], true);
    assert_eq!(det["contact"], "@user123");
    assert_eq!(det["report"]["system"]["osVersion"], "Windows 11 Pro 24H2");
}

#[tokio::test]
async fn socks5_protocol_switch_proxy_renewal_and_gateway_failover() {
    let mock = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/rapira"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"symbol": "USDT/RUB", "askPrice": 86.50}]
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/account/balance"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"balance": 100.0})))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "serviceId": "static-residential-ipv4",
            "countries": ["NL"],
            "isps": {"NL": [{"id": "isp_1", "label": "Liberty Global"}]},
            "periods": {"months": [1, 3]},
            "metadata": {"availability": {"countries": {"NL": 50}}}
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4/price"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "finalPrice": 3.59
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4/execute"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "pc-order-http",
            "totalPrice": "3.59"
        })))
        .mount(&mock)
        .await;

    // Initial order returns HTTP-only (like real Proxy-Cheap static-residential-ipv4).
    Mock::given(method("GET"))
        .and(path("/orders/pc-order-http/proxies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": 2707018,
            "status": "ACTIVE",
            "countryCode": "NL",
            "authentication": {"username": "u_socks", "password": "p_secret"},
            "connection": {
                "publicIp": "51.146.72.242",
                "connectIp": "51.146.72.242",
                "httpPort": 45447,
                "socks5Port": null
            },
            "expiresAt": "2027-01-02T12:00:00Z",
            "metadata": {"ispName": "Liberty Global"}
        }])))
        .mount(&mock)
        .await;

    // Automatic change-protocol -> SOCKS5.
    Mock::given(method("POST"))
        .and(path("/proxies/2707018/change-protocol"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&mock)
        .await;

    // Re-fetch proxy after change-protocol / extend-period returns SOCKS5 port and updated expiry.
    Mock::given(method("GET"))
        .and(path("/proxies/2707018"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 2707018,
            "status": "ACTIVE",
            "countryCode": "NL",
            "authentication": {"username": "u_socks", "password": "p_secret"},
            "connection": {
                "publicIp": "51.146.72.242",
                "connectIp": "51.146.72.242",
                "httpPort": null,
                "socks5Port": 55447
            },
            "expiresAt": "2027-02-02T12:00:00Z",
            "metadata": {"ispName": "Liberty Global"}
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/proxies/2707018/period-extension-price"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "finalPrice": 3.59
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/proxies/2707018/extend-period"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orderId": "pc-ext-777",
            "finalPrice": 3.59,
            "expiresAt": "2027-02-02T12:00:00Z"
        })))
        .mount(&mock)
        .await;

    // Antilopay fails with 502 -> Platega succeeds automatically on semantic "sbp" failover!
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = RsaPublicKey::from(&priv_key);
    let priv_b64 = B64.encode(priv_key.to_pkcs8_der().unwrap().as_bytes());
    let pub_b64 = B64.encode(pub_key.to_public_key_der().unwrap().as_bytes());

    Mock::given(method("POST"))
        .and(path("/ap/payment/create"))
        .respond_with(ResponseTemplate::new(502).set_body_string("bad gateway"))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/pl/transaction/process"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "transactionId": "pl_tx_901",
            "redirect": "https://pay.platega.io/tx/901"
        })))
        .mount(&mock)
        .await;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("renew.db");
    let mut cfg = test_config(
        db_path.to_str().unwrap(),
        mock.uri(),
        format!("{}/ap", mock.uri()),
        format!("{}/rapira", mock.uri()),
        priv_b64,
        pub_b64,
    );
    cfg.checkout_public_base_url = Some("https://pay.vectra-pro.net/guard".into());
    cfg.platega = Some(PlategaConfig {
        base_url: format!("{}/pl", mock.uri()),
        merchant_id: "m_1".into(),
        secret: "s_1".into(),
        payment_method: Some(2),
        min_charge_rub: 100,
        gateway_cost_pct: 8.0,
    });

    let state = build_state(cfg).await.unwrap();
    state.fx.refresh().await.unwrap();
    state.suppliers.refresh_catalog().await.unwrap();
    let app = routes::build_router(state.clone());

    // 1. Order uses branded pay.vectra-pro.net/guard URL.
    let (st, ord) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy", "country": "NL", "months": 1})),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let oid = ord["orderId"].as_str().unwrap().to_string();
    assert_eq!(
        ord["paymentUrl"],
        format!("https://pay.vectra-pro.net/guard/{oid}")
    );

    // 2. Checkout JSON info returns clean semantic methods (no internal provider names).
    let (st_info, info) = send_json(&app, "GET", &format!("/v1/guard/checkout/{oid}/info"), None, None).await;
    assert_eq!(st_info, StatusCode::OK);
    let method_ids: Vec<&str> = info["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(method_ids.contains(&"sbp"));
    assert!(method_ids.contains(&"card"));

    // 3. Semantic "sbp" automatically fails over from broken Antilopay (502) -> Platega (200)!
    let (st_pay, pay_res) = send_json(
        &app,
        "POST",
        &format!("/v1/guard/checkout/{oid}/pay"),
        Some(json!({"method": "sbp"})),
        None,
    )
    .await;
    assert_eq!(st_pay, StatusCode::OK);
    assert_eq!(pay_res["payment_url"], "https://pay.platega.io/tx/901");

    // 4. Fulfill order -> HTTP proxy is automatically switched to SOCKS5!
    state.db.mark_order_paid(&oid).await.unwrap();
    state.fulfill_order(&oid).await.unwrap();
    let (_, done) = send_json(&app, "GET", &format!("/v1/guard/orders/{oid}"), None, None).await;
    assert_eq!(done["state"], "paid");
    assert_eq!(done["item"]["orderId"], oid);
    assert_eq!(done["item"]["renewable"], true);
    assert!(
        done["item"]["proxyLine"]
            .as_str()
            .unwrap()
            .starts_with("socks5://")
            && done["item"]["proxyLine"]
                .as_str()
                .unwrap()
                .ends_with("@51.146.72.242:55447")
    );

    // 5. Public proxy_renew extends exact same IP without issuing a new address!
    let (st_ren, ren_ord) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy_renew", "renewOrderId": oid, "months": 1})),
        None,
    )
    .await;
    assert_eq!(st_ren, StatusCode::CREATED);
    let ren_oid = ren_ord["orderId"].as_str().unwrap().to_string();
    state.db.mark_order_paid(&ren_oid).await.unwrap();
    state.fulfill_order(&ren_oid).await.unwrap();
    let (_, ren_done) =
        send_json(&app, "GET", &format!("/v1/guard/orders/{ren_oid}"), None, None).await;
    assert_eq!(ren_done["state"], "paid");
    assert_eq!(ren_done["item"]["expiresAt"], "02.02.2027");
    assert_eq!(ren_done["item"]["proxyLine"], done["item"]["proxyLine"]);

    // 6. Internal Vectra Pay extend quote + idempotent extend RPC!
    let (st_iq, iq) = send_json(
        &app,
        "POST",
        "/internal/v1/proxy/extend/quote",
        Some(json!({"proxy_id": "2707018", "months": 1})),
        Some("int_secret_token"),
    )
    .await;
    assert_eq!(st_iq, StatusCode::OK);
    assert_eq!(iq["cost_usd"], 3.59);

    let (st_ie1, ie1) = send_json(
        &app,
        "POST",
        "/internal/v1/proxy/extend",
        Some(json!({"reference": "dg_renew_idem_1", "proxy_id": "2707018", "months": 1, "country": "NL"})),
        Some("int_secret_token"),
    )
    .await;
    assert_eq!(st_ie1, StatusCode::OK);
    assert_eq!(ie1["status"], "completed");
    assert_eq!(ie1["proxy"]["supplier_proxy_id"], "2707018");
    assert_eq!(ie1["proxy"]["expires_at"], "2027-02-02T12:00:00Z");

    // Replaying same reference returns cached result idempotently.
    let (st_ie2, ie2) = send_json(
        &app,
        "POST",
        "/internal/v1/proxy/extend",
        Some(json!({"reference": "dg_renew_idem_1", "proxy_id": "2707018", "months": 1, "country": "NL"})),
        Some("int_secret_token"),
    )
    .await;
    assert_eq!(st_ie2, StatusCode::OK);
    assert_eq!(ie2["supplier_order_id"], ie1["supplier_order_id"]);

    // 7. Vectra ID device-link auth -> claim prior guest order -> unified /me/purchases recovery!
    let (st_as, auth_start) = send_json(&app, "POST", "/v1/guard/auth/start", None, None).await;
    assert_eq!(st_as, StatusCode::CREATED);
    let sid = auth_start["sessionId"].as_str().unwrap().to_string();
    assert!(auth_start["authUrl"]
        .as_str()
        .unwrap()
        .starts_with("https://pay.vectra-pro.net/guard/auth?session="));

    let (st_ap, _) = send_json(
        &app,
        "POST",
        "/internal/v1/auth/approve",
        Some(json!({"session_id": sid, "vectra_user_id": 77742, "display_name": "@waizor"})),
        Some("int_secret_token"),
    )
    .await;
    assert_eq!(st_ap, StatusCode::OK);

    let (st_poll, poll) = send_json(&app, "GET", &format!("/v1/guard/auth/poll/{sid}"), None, None).await;
    assert_eq!(st_poll, StatusCode::OK);
    assert_eq!(poll["state"], "authenticated");
    assert_eq!(poll["vectraUserId"], 77742);
    let user_token = poll["token"].as_str().unwrap().to_string();
    assert!(user_token.starts_with("grd_"));

    // Claim both original + renewed guest order -> /me/purchases deduplicates same supplier_proxy_id!
    let (st_cl, cl) = send_json(
        &app,
        "POST",
        "/v1/guard/me/claim",
        Some(json!({"orderIds": [oid, ren_oid]})),
        Some(&user_token),
    )
    .await;
    assert_eq!(st_cl, StatusCode::OK);
    assert_eq!(cl["claimed"], 2);

    let (st_me, me_p) = send_json(&app, "GET", "/v1/guard/me/purchases", None, Some(&user_token)).await;
    assert_eq!(st_me, StatusCode::OK);
    let recovered = me_p["items"].as_array().unwrap();
    // Both original and renewed share proxy_id 2707018 -> deduplicated to 1 active item with latest expiry!
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0]["expiresAt"], "02.02.2027");
    assert_eq!(recovered[0]["renewable"], true);
}

#[tokio::test]
async fn hardening_async_fulfill_recovery_bind_service_pricing_and_security() {
    let mock = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/rapira"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"symbol": "USDT/RUB", "askPrice": 86.50}]
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/account/balance"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"balance": 200.0})))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "serviceId": "static-residential-ipv4",
            "countries": ["NL", "US"],
            "isps": {"NL": [{"id": "isp_1", "label": "Liberty Global"}]},
            "periods": {"months": [1, 3, 6]},
            "metadata": {"availability": {"countries": {"NL": 50, "US": 50}}}
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4/price"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "finalPrice": 3.59
        })))
        .mount(&mock)
        .await;

    // Delay Proxy-Cheap execute by 400ms to prove GET /orders/{id} does NOT block on fulfillment!
    Mock::given(method("POST"))
        .and(path("/v2/order/static-residential-ipv4/execute"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(400))
                .set_body_json(json!({
                    "id": "pc-order-async",
                    "totalPrice": "3.59"
                })),
        )
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/orders/pc-order-async/proxies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": 310001,
            "status": "ACTIVE",
            "countryCode": "NL",
            "authentication": {"username": "u_async", "password": "p_async"},
            "connection": {
                "publicIp": "51.10.20.30",
                "connectIp": "51.10.20.30",
                "httpPort": 8080,
                "socks5Port": 1080
            },
            "expiresAt": "2027-03-01T00:00:00Z",
            "metadata": {"ispName": "Liberty Global"}
        }])))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/proxies/310001/period-extension-price"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "finalPrice": 3.59
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/proxies/310001/extend-period"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orderId": "pc-ext-async",
            "finalPrice": 3.59,
            "expiresAt": "2027-04-01T00:00:00Z"
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/proxies/310001/change-protocol"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/proxies/310001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 310001,
            "status": "ACTIVE",
            "countryCode": "NL",
            "authentication": {"username": "u_async", "password": "p_async"},
            "connection": {
                "publicIp": "51.10.20.30",
                "connectIp": "51.10.20.30",
                "httpPort": 8080,
                "socks5Port": null
            },
            "expiresAt": "2027-04-01T00:00:00Z",
            "metadata": {"ispName": "Liberty Global"}
        })))
        .mount(&mock)
        .await;

    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = RsaPublicKey::from(&priv_key);
    let priv_b64 = B64.encode(priv_key.to_pkcs8_der().unwrap().as_bytes());
    let pub_b64 = B64.encode(pub_key.to_public_key_der().unwrap().as_bytes());

    Mock::given(method("POST"))
        .and(path("/ap/payment/create"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "code": 0,
            "payment_id": "ap_async_1",
            "payment_url": "https://pay.antilopay.com/qr/async1"
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/ap/payment/check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "code": 0,
            "status": "SUCCESS",
            "original_amount": 490
        })))
        .mount(&mock)
        .await;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("harden.db");
    let mut cfg = test_config(
        db_path.to_str().unwrap(),
        mock.uri(),
        format!("{}/ap", mock.uri()),
        format!("{}/rapira", mock.uri()),
        priv_b64,
        pub_b64,
    );
    cfg.checkout_public_base_url = Some("https://pay.vectra-pro.net/guard".into());
    let mut allowed_ips = HashSet::new();
    allowed_ips.insert("10.20.30.40".parse().unwrap());
    cfg.antilopay.as_mut().unwrap().allowed_callback_ips = allowed_ips;
    cfg.rollypay = Some(RollyPayConfig {
        base_url: format!("{}/rp", mock.uri()),
        api_key: "rp_k".into(),
        signing_secret: "rp_whsec_999".into(),
        terminal_id: None,
        min_charge_rub: 100,
        gateway_cost_pct: 1.0,
    });

    let state = build_state(cfg).await.unwrap();
    state.fx.refresh().await.unwrap();
    state.suppliers.refresh_catalog().await.unwrap();
    let app = routes::build_router(state.clone());

    // 1. Public /health must NOT leak supplier USD balances.
    let (st_h, health) = send_json(&app, "GET", "/v1/guard/health", None, None).await;
    assert_eq!(st_h, StatusCode::OK);
    assert!(health.get("proxy_cheap_balance_usd").is_none());
    assert!(health.get("cyberyozh_balance_usd").is_none());

    // 2. Catalog exposes exact pricesRub for proxy (1/3/6), vectra_card (20/100/200), claude_account (base/withProxy).
    let (st_c, cat) = send_json(&app, "GET", "/v1/guard/catalog", None, None).await;
    assert_eq!(st_c, StatusCode::OK);
    let prods = cat["products"].as_array().unwrap();
    assert_eq!(prods[0]["months"], json!([1, 3, 6]));
    assert_eq!(prods[0]["pricesRub"]["1"], 490);
    assert_eq!(prods[0]["pricesRub"]["3"], 1290);
    assert_eq!(prods[0]["pricesRub"]["6"], 2490);
    assert!(prods[1]["pricesRub"]["20"].as_i64().unwrap() > 0);
    assert!(prods[1]["pricesRub"]["100"].as_i64().unwrap() > 0);
    assert!(prods[1]["pricesRub"]["200"].as_i64().unwrap() > 0);
    assert_eq!(prods[2]["pricesRub"]["base"], 1490);
    assert_eq!(prods[2]["pricesRub"]["withProxy"], 1890);

    // 3. Invalid bindService is rejected with 400.
    let (st_bad_bs, _) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy", "country": "NL", "months": 1, "bindService": "BogusAI"})),
        None,
    )
    .await;
    assert_eq!(st_bad_bs, StatusCode::BAD_REQUEST);

    // 4. Async fulfillment via GET /orders/{id} + bindService propagation!
    let (st_ord, ord) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy", "country": "NL", "months": 1, "bindService": "ChatGPT"})),
        None,
    )
    .await;
    assert_eq!(st_ord, StatusCode::CREATED);
    let oid = ord["orderId"].as_str().unwrap().to_string();

    let (st_pay, _) = send_json(
        &app,
        "POST",
        &format!("/v1/guard/checkout/{oid}/pay"),
        Some(json!({"provider": "antilopay"})),
        None,
    )
    .await;
    assert_eq!(st_pay, StatusCode::OK);

    // First GET /orders/{id} triggers Antilopay check -> marks paid_pending_fulfillment & spawns fulfill_order,
    // returning immediately (<300ms despite 400ms supplier delay) with state="pending"!
    let started = std::time::Instant::now();
    let (st_p1, p1) = send_json(&app, "GET", &format!("/v1/guard/orders/{oid}"), None, None).await;
    let elapsed = started.elapsed();
    assert_eq!(st_p1, StatusCode::OK);
    assert_eq!(p1["state"], "pending");
    assert_eq!(p1["detail"], "Оплата получена, выдаём заказ…");
    assert!(
        elapsed < std::time::Duration::from_millis(350),
        "GET /orders blocked synchronously for {elapsed:?}"
    );

    // Poll until background fulfillment completes; verify bindService == "ChatGPT".
    let mut done = json!({});
    for _ in 0..30 {
        let (_, o) = send_json(&app, "GET", &format!("/v1/guard/orders/{oid}"), None, None).await;
        if o["state"] == "paid" {
            done = o;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(done["state"], "paid");
    assert_eq!(done["item"]["bindService"], "ChatGPT");

    // 5. Ownership check on proxy_renew and switch_order_protocol!
    let (st_as, auth_start) = send_json(&app, "POST", "/v1/guard/auth/start", None, None).await;
    assert_eq!(st_as, StatusCode::CREATED);
    let sid = auth_start["sessionId"].as_str().unwrap().to_string();
    let _ = send_json(
        &app,
        "POST",
        "/internal/v1/auth/approve",
        Some(json!({"session_id": sid, "vectra_user_id": 55501, "display_name": "@owner"})),
        Some("int_secret_token"),
    )
    .await;
    let (_, poll_auth) = send_json(&app, "GET", &format!("/v1/guard/auth/poll/{sid}"), None, None).await;
    let owner_token = poll_auth["token"].as_str().unwrap().to_string();
    let _ = send_json(
        &app,
        "POST",
        "/v1/guard/me/claim",
        Some(json!({"orderIds": [oid]})),
        Some(&owner_token),
    )
    .await;

    // Unauthenticated renew & protocol switch on owned order -> 403 Forbidden.
    let (st_unauth_ren, _) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy_renew", "renewOrderId": oid, "months": 1})),
        None,
    )
    .await;
    assert_eq!(st_unauth_ren, StatusCode::FORBIDDEN);

    let (st_unauth_sw, _) = send_json(
        &app,
        "POST",
        &format!("/v1/guard/orders/{oid}/protocol"),
        Some(json!({"protocol": "http"})),
        None,
    )
    .await;
    assert_eq!(st_unauth_sw, StatusCode::FORBIDDEN);

    // Authenticated owner succeeds & preserves bindService == "ChatGPT"!
    let (st_own_ren, own_ren) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy_renew", "renewOrderId": oid, "months": 1})),
        Some(&owner_token),
    )
    .await;
    assert_eq!(st_own_ren, StatusCode::CREATED);
    let ren_oid = own_ren["orderId"].as_str().unwrap().to_string();
    state.db.mark_order_paid(&ren_oid).await.unwrap();
    state.fulfill_order(&ren_oid).await.unwrap();
    let (_, ren_done) = send_json(&app, "GET", &format!("/v1/guard/orders/{ren_oid}"), None, None).await;
    assert_eq!(ren_done["state"], "paid");
    assert_eq!(ren_done["item"]["bindService"], "ChatGPT");

    let (st_own_sw, sw_res) = send_json(
        &app,
        "POST",
        &format!("/v1/guard/orders/{oid}/protocol"),
        Some(json!({"protocol": "http"})),
        Some(&owner_token),
    )
    .await;
    assert_eq!(st_own_sw, StatusCode::OK);
    assert_eq!(sw_res["item"]["bindService"], "ChatGPT");

    // 6. CyberYozh order is cleanly rejected by proxy_renew and switch_order_protocol.
    let cy_oid = "ord_cyberyozh_test_1";
    state
        .db
        .create_guard_order(cy_oid, "proxy", r#"{"country_iso2":"NL","months":1}"#, 600, 5.39, 86.5, None, None, 1800)
        .await
        .unwrap();
    let cy_enc = state.cipher.encrypt_str(r#"{"id":"i1","kind":"proxy","title":"t"}"#).unwrap();
    state
        .db
        .mark_order_fulfilled(cy_oid, "cyberyozh", Some("cy_1"), Some("99999"), &cy_enc)
        .await
        .unwrap();
    let (st_cy_ren, _) = send_json(
        &app,
        "POST",
        "/v1/guard/orders",
        Some(json!({"productId": "proxy_renew", "renewOrderId": cy_oid, "months": 1})),
        None,
    )
    .await;
    assert_eq!(st_cy_ren, StatusCode::BAD_REQUEST);
    let (st_cy_sw, _) = send_json(
        &app,
        "POST",
        &format!("/v1/guard/orders/{cy_oid}/protocol"),
        Some(json!({"protocol": "http"})),
        None,
    )
    .await;
    assert_eq!(st_cy_sw, StatusCode::BAD_REQUEST);

    // 7. Stuck `fulfilling` crash recovery + double-buy protection for proxy_renew.
    let stuck_oid = "ord_stuck_fulfill_1";
    state
        .db
        .create_guard_order(stuck_oid, "proxy", r#"{"country_iso2":"NL","months":1}"#, 490, 3.59, 86.5, None, None, 1800)
        .await
        .unwrap();
    state.db.mark_order_paid(stuck_oid).await.unwrap();
    assert!(state.db.claim_order_for_fulfillment(stuck_oid).await.unwrap());
    state
        .db
        .record_supplier_order(stuck_oid, "proxy_cheap", "pc-order-async")
        .await
        .unwrap();
    let old_ts = (chrono::Utc::now() - chrono::Duration::seconds(120)).to_rfc3339();
    sqlx::query("UPDATE guard_orders SET updated_at = ? WHERE order_id = ?")
        .bind(&old_ts)
        .bind(stuck_oid)
        .execute(state.db.pool())
        .await
        .unwrap();

    guard_store::worker::reconcile_once(&state).await;
    let recovered_row = state.db.get_guard_order(stuck_oid).await.unwrap().unwrap();
    assert_eq!(recovered_row.state, "fulfilled");

    // Double-extend protection: proxy_renew with supplier_order_id already recorded must NOT extend again.
    let dup_ren_oid = "ord_dup_renew_1";
    state
        .db
        .create_guard_order(
            dup_ren_oid,
            "proxy_renew",
            r#"{"country_iso2":"NL","months":1,"renew_proxy_id":"310001"}"#,
            490,
            3.59,
            86.5,
            None,
            None,
            1800,
        )
        .await
        .unwrap();
    state.db.mark_order_paid(dup_ren_oid).await.unwrap();
    state
        .db
        .record_supplier_order(dup_ren_oid, "proxy_cheap", "pc-ext-unknown-no-proxies")
        .await
        .unwrap();
    state.fulfill_order(dup_ren_oid).await.unwrap();
    let dup_row = state.db.get_guard_order(dup_ren_oid).await.unwrap().unwrap();
    assert_eq!(dup_row.state, "needs_review");

    // 8. reserved_proxy_usd excludes claude_account where with_proxy == false.
    let base_reserved = state.db.reserved_proxy_usd().await.unwrap();
    state
        .db
        .create_guard_order(
            "ord_claude_noproxy",
            "claude_account",
            r#"{"country_iso2":"US","with_proxy":false}"#,
            1490,
            6.0,
            86.5,
            None,
            None,
            1800,
        )
        .await
        .unwrap();
    let after_noproxy = state.db.reserved_proxy_usd().await.unwrap();
    assert!((after_noproxy - base_reserved).abs() < 1e-6);

    state
        .db
        .create_guard_order(
            "ord_claude_withproxy",
            "claude_account",
            r#"{"country_iso2":"US","with_proxy":true}"#,
            1890,
            9.59,
            86.5,
            None,
            None,
            1800,
        )
        .await
        .unwrap();
    let after_withproxy = state.db.reserved_proxy_usd().await.unwrap();
    assert!((after_withproxy - (base_reserved + 9.59)).abs() < 1e-6);

    // 9. Antilopay webhook IP allowlist fail-closed & rightmost XFF check.
    let ap_body = serde_json::to_vec(&json!({
        "order_id": "ord_nonexistent",
        "status": "SUCCESS",
        "original_amount": 490
    }))
    .unwrap();
    let ap_sig = B64.encode(SigningKey::<Sha256>::new(priv_key.clone()).sign(&ap_body).to_bytes());
    // Missing IP header -> 403
    let r_noip = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/guard/webhooks/antilopay")
                .header("x-apay-callback", &ap_sig)
                .body(Body::from(ap_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_noip.status(), StatusCode::FORBIDDEN);
    // Spoofed leftmost allowed IP -> 403
    let r_spoof = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/guard/webhooks/antilopay")
                .header("x-forwarded-for", "10.20.30.40, 203.0.113.99")
                .header("x-apay-callback", &ap_sig)
                .body(Body::from(ap_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_spoof.status(), StatusCode::FORBIDDEN);
    // Rightmost allowed IP -> 200
    let r_goodip = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/guard/webhooks/antilopay")
                .header("x-forwarded-for", "203.0.113.99, 10.20.30.40")
                .header("x-apay-callback", &ap_sig)
                .body(Body::from(ap_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_goodip.status(), StatusCode::OK);

    // 10. RollyPay webhook verifies amount (>= order.amount_rub) and timestamp freshness.
    let rp_oid = "ord_rp_underpay_1";
    state
        .db
        .create_guard_order(rp_oid, "proxy", r#"{"country_iso2":"NL","months":1}"#, 490, 3.59, 86.5, None, None, 1800)
        .await
        .unwrap();
    let rp_body = serde_json::to_vec(&json!({
        "order_id": rp_oid,
        "payment_id": "rp_1",
        "status": "paid",
        "amount": "100.00"
    }))
    .unwrap();
    let rp_ts = chrono::Utc::now().timestamp().to_string();
    let mut mac = Hmac::<Sha256>::new_from_slice(b"rp_whsec_999").unwrap();
    mac.update(rp_ts.as_bytes());
    mac.update(b".");
    mac.update(&rp_body);
    let rp_sig = hex::encode(mac.finalize().into_bytes());
    let r_rp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/guard/webhooks/rollypay")
                .header("x-timestamp", &rp_ts)
                .header("x-signature", &rp_sig)
                .body(Body::from(rp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_rp.status(), StatusCode::OK);
    let rp_row = state.db.get_guard_order(rp_oid).await.unwrap().unwrap();
    assert_eq!(rp_row.state, "needs_review");
    assert_eq!(rp_row.failure_reason.as_deref(), Some("rollypay_underpaid"));

    // 11. checkout_page sanitizes query values before Redirect::temporary (no CRLF/non-ASCII panic).
    let r_chk = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/guard/checkout/ord_safe_1?returned=1%0d%0aEvil:1&paid=%D0%B4%D0%B0&failed=ok_1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_chk.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        r_chk.headers().get("location").unwrap().to_str().unwrap(),
        "https://pay.vectra-pro.net/guard/ord_safe_1?failed=ok_1"
    );

    // 12. POST /v1/guard/orders rate limit (max 20/hr/IP).
    for i in 0..20 {
        let req = Request::builder()
            .method("POST")
            .uri("/v1/guard/orders")
            .header("content-type", "application/json")
            .header("x-real-ip", "198.51.100.77")
            .body(Body::from(
                json!({"productId": "proxy", "country": "NL", "months": 1}).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "order #{i} should succeed");
    }
    let req_21 = Request::builder()
        .method("POST")
        .uri("/v1/guard/orders")
        .header("content-type", "application/json")
        .header("x-real-ip", "198.51.100.77")
        .body(Body::from(
            json!({"productId": "proxy", "country": "NL", "months": 1}).to_string(),
        ))
        .unwrap();
    let resp_21 = app.clone().oneshot(req_21).await.unwrap();
    assert_eq!(resp_21.status(), StatusCode::TOO_MANY_REQUESTS);
}
