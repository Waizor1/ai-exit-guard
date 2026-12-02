use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use guard_store::config::{AntilopayConfig, Config, ProxyCheapConfig};
use guard_store::{build_state, routes};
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
