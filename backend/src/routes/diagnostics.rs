use crate::fulfill::AppState;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use tracing::warn;

const MAX_DIAG_PAYLOAD_BYTES: usize = 200 * 1024;
const RATE_LIMIT_WINDOW_SECS: i64 = 3600;
const RATE_LIMIT_MAX_PER_HOUR: i64 = 15;

#[derive(Debug, Deserialize)]
pub struct SubmitDiagnosticRequest {
    pub platform: Option<String>,
    #[serde(rename = "appVersion")]
    pub app_version: Option<String>,
    #[serde(rename = "userNote")]
    pub user_note: Option<String>,
    pub contact: Option<String>,
    pub findings: Option<Vec<String>>,
    pub report: Value,
}

#[derive(Debug, Serialize)]
pub struct SubmitDiagnosticResponse {
    pub ok: bool,
    #[serde(rename = "reportId")]
    pub report_id: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

fn generate_report_id() -> String {
    let mut bytes = [0u8; 3];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("DBG-{}", hex::encode_upper(bytes))
}

/// Extract client IP from trusted reverse-proxy headers (`X-Real-IP` first, else rightmost
/// non-empty `X-Forwarded-For` entry) and hash it for rate limiting. Never trusts spoofable
/// `CF-Connecting-IP` or leftmost `X-Forwarded-For`.
fn client_ip_hash(headers: &HeaderMap) -> Option<String> {
    let ip = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .or_else(|| {
            let xff = headers.get("x-forwarded-for")?.to_str().ok()?;
            for part in xff.rsplit(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                return trimmed.parse::<IpAddr>().ok();
            }
            None
        })?;
    let mut hasher = Sha256::new();
    hasher.update(ip.to_string().as_bytes());
    let digest = hex::encode(hasher.finalize());
    Some(digest[..16].to_string())
}

fn clean_opt(raw: Option<String>, max_chars: usize) -> Option<String> {
    raw.map(|s| s.trim().chars().take(max_chars).collect::<String>())
        .filter(|s| !s.is_empty())
}

fn build_telegram_caption(
    report_id: &str,
    platform: &str,
    app_version: &str,
    user_note: Option<&str>,
    contact: Option<&str>,
    findings: &[String],
    report: &Value,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "🛠 AI Exit Guard · Баг-репорт {report_id}\nПлатформа: {platform} · Версия: {app_version}"
    ));
    if let Some(os_ver) = report
        .get("system")
        .and_then(|s| s.get("osVersion"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("ОС: {}", os_ver.chars().take(100).collect::<String>()));
    }
    if let Some(c) = contact {
        lines.push(format!("Контакт: {c}"));
    }
    if let Some(note) = user_note {
        let trimmed: String = note.chars().take(350).collect();
        lines.push(format!("Описание: {trimmed}"));
    }
    if !findings.is_empty() {
        let top: Vec<&str> = findings.iter().take(10).map(String::as_str).collect();
        lines.push(format!("Сигналы:\n• {}", top.join("\n• ")));
    } else {
        lines.push("Сигналы: явных аномалий не отмечено".to_string());
    }
    lines.join("\n")
}

pub async fn submit_diagnostic(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SubmitDiagnosticRequest>,
) -> impl IntoResponse {
    if !req.report.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "report must be a JSON object"})),
        );
    }

    let ip_hash = client_ip_hash(&headers);
    if let Some(ref h) = ip_hash {
        match state
            .db
            .count_recent_diagnostics_by_ip_hash(h, RATE_LIMIT_WINDOW_SECS)
            .await
        {
            Ok(n) if n >= RATE_LIMIT_MAX_PER_HOUR => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({"error": "Слишком много отчётов за последний час. Попробуйте позже."})),
                );
            }
            Err(e) => warn!(error = %e, "diagnostic rate limit check failed"),
            _ => {}
        }
    }

    let platform = clean_opt(req.platform, 32)
        .unwrap_or_else(|| "unknown".to_string())
        .to_lowercase();
    let app_version = clean_opt(req.app_version, 64).unwrap_or_else(|| "unknown".to_string());
    let user_note = clean_opt(req.user_note, 2000);
    let contact = clean_opt(req.contact, 120);
    let findings: Vec<String> = req
        .findings
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().chars().take(140).collect::<String>())
        .filter(|s| !s.is_empty())
        .take(40)
        .collect();

    let payload_json = match serde_json::to_string_pretty(&req.report) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid report json: {e}")})),
            );
        }
    };
    if payload_json.len() > MAX_DIAG_PAYLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "Отчёт слишком большой."})),
        );
    }
    let findings_json = serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_string());

    let mut report_id = generate_report_id();
    let mut created_at = None;
    for _ in 0..4 {
        match state
            .db
            .insert_diagnostic_report(
                &report_id,
                &platform,
                &app_version,
                user_note.as_deref(),
                contact.as_deref(),
                &findings_json,
                &payload_json,
                ip_hash.as_deref(),
            )
            .await
        {
            Ok(ts) => {
                created_at = Some(ts);
                break;
            }
            Err(_) => {
                report_id = generate_report_id();
            }
        }
    }
    let Some(created_at) = created_at else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "Не удалось сохранить диагностику."})),
        );
    };

    let caption = build_telegram_caption(
        &report_id,
        &platform,
        &app_version,
        user_note.as_deref(),
        contact.as_deref(),
        &findings,
        &req.report,
    );
    let filename = format!("guard-diag-{report_id}-{platform}.json");
    if state
        .notify_admin_document(&filename, payload_json.as_bytes(), &caption)
        .await
    {
        let _ = state.db.mark_diagnostic_telegram_sent(&report_id).await;
    }

    (
        StatusCode::CREATED,
        Json(json!(SubmitDiagnosticResponse {
            ok: true,
            report_id,
            created_at,
        })),
    )
}
