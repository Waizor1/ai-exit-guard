use crate::crypto::sha256_hex;
use axum::http::HeaderMap;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_RATE_LIMIT_KEYS: usize = 10_000;

/// Extract the client IP from trusted reverse-proxy headers.
///
/// Walks `X-Forwarded-For` headers right-to-left (starting from the LAST header appended by Caddy),
/// skipping any IPs listed in `trusted_proxies` (e.g. geo-split edge proxies `185.4.65.6` and
/// `38.244.215.38` when Caddy has `trusted_proxies static ...`), and returns the rightmost
/// non-trusted IP. Any malformed token fails closed (`None`) and never falls back to `X-Real-IP`.
/// Falls back to `X-Real-IP` ONLY when `X-Forwarded-For` is completely absent.
pub fn extract_client_ip_with_trusted(
    headers: &HeaderMap,
    trusted_proxies: &HashSet<IpAddr>,
) -> Option<IpAddr> {
    let xff_headers: Vec<_> = headers.get_all("x-forwarded-for").into_iter().collect();
    if !xff_headers.is_empty() {
        let mut last_trusted: Option<IpAddr> = None;
        for hdr in xff_headers.into_iter().rev() {
            let xff = hdr.to_str().ok()?;
            for part in xff.rsplit(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let ip = trimmed.parse::<IpAddr>().ok()?;
                if trusted_proxies.contains(&ip) {
                    last_trusted = Some(ip);
                    continue;
                }
                return Some(ip);
            }
        }
        // If X-Forwarded-For was present but empty/malformed, return None (never fall back to X-Real-IP).
        return last_trusted;
    }

    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
}

pub fn extract_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    static EMPTY: std::sync::OnceLock<HashSet<IpAddr>> = std::sync::OnceLock::new();
    extract_client_ip_with_trusted(headers, EMPTY.get_or_init(HashSet::new))
}

/// Stable rate-limit bucket for an incoming request.
/// Missing or unparseable IPs share the `"unknown"` bucket so rate limits never fail open.
pub fn client_ip_bucket_with_trusted(
    headers: &HeaderMap,
    trusted_proxies: &HashSet<IpAddr>,
) -> String {
    match extract_client_ip_with_trusted(headers, trusted_proxies) {
        Some(ip) => sha256_hex(&ip.to_string())[..16].to_string(),
        None => "unknown".to_string(),
    }
}

pub fn client_ip_bucket(headers: &HeaderMap) -> String {
    match extract_client_ip(headers) {
        Some(ip) => sha256_hex(&ip.to_string())[..16].to_string(),
        None => "unknown".to_string(),
    }
}

/// Hard-capped sliding-window per-key rate limiter.
/// Atomically checks and increments under a single mutex lock (no TOCTOU).
#[derive(Clone)]
pub struct BoundedRateLimiter {
    window: Duration,
    max_requests: usize,
    max_keys: usize,
    inner: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl BoundedRateLimiter {
    pub fn new(window: Duration, max_requests: usize, max_keys: usize) -> Self {
        Self {
            window,
            max_requests,
            max_keys: max_keys.max(1),
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Atomically check whether `key` is within its quota and record the request if allowed.
    /// Returns `true` if allowed, `false` if rate-limited.
    pub fn check_and_record(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(q) = map.get_mut(key) {
            prune_deque(q, now, self.window);
            if q.len() >= self.max_requests {
                return false;
            }
            q.push_back(now);
            return true;
        }

        if map.len() >= self.max_keys {
            // First pass: drop expired entries across all keys.
            map.retain(|_, q| {
                prune_deque(q, now, self.window);
                !q.is_empty()
            });
        }

        if map.len() >= self.max_keys {
            // Second pass: evict oldest least-recently-used keys (10% batch, min 1).
            let evict_count = (self.max_keys / 10).max(1);
            let mut by_last: Vec<(String, Instant)> = map
                .iter()
                .map(|(k, q)| (k.clone(), q.back().copied().unwrap_or(now)))
                .collect();
            by_last.sort_by_key(|(_, ts)| *ts);
            for (k, _) in by_last.into_iter().take(evict_count) {
                map.remove(&k);
            }
        }

        let mut q = VecDeque::with_capacity(self.max_requests.min(16));
        q.push_back(now);
        map.insert(key.to_string(), q);
        true
    }
}

/// Hard-capped per-key cooldown gate (e.g. throttling outbound payment status checks per order).
#[derive(Clone)]
pub struct BoundedCooldown {
    cooldown: Duration,
    max_keys: usize,
    inner: Arc<Mutex<HashMap<String, Instant>>>,
}

impl BoundedCooldown {
    pub fn new(cooldown: Duration, max_keys: usize) -> Self {
        Self {
            cooldown,
            max_keys: max_keys.max(1),
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns `true` if the cooldown has elapsed (and records the new timestamp),
    /// or `false` if called within the cooldown window.
    pub fn try_acquire(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(last) = map.get_mut(key) {
            if now.duration_since(*last) < self.cooldown {
                return false;
            }
            *last = now;
            return true;
        }

        if map.len() >= self.max_keys {
            map.retain(|_, ts| now.duration_since(*ts) < self.cooldown);
        }

        if map.len() >= self.max_keys {
            let evict_count = (self.max_keys / 10).max(1);
            let mut by_ts: Vec<(String, Instant)> =
                map.iter().map(|(k, ts)| (k.clone(), *ts)).collect();
            by_ts.sort_by_key(|(_, ts)| *ts);
            for (k, _) in by_ts.into_iter().take(evict_count) {
                map.remove(&k);
            }
        }

        map.insert(key.to_string(), now);
        true
    }
}

fn prune_deque(q: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&front) = q.front() {
        if now.duration_since(front) >= window {
            q.pop_front();
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn xff_takes_precedence_over_spoofed_x_real_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("10.20.30.40"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("10.20.30.40, 203.0.113.99"),
        );
        assert_eq!(
            extract_client_ip(&headers),
            Some("203.0.113.99".parse().unwrap())
        );

        // Multiple X-Forwarded-For headers: rightmost entry of LAST header wins.
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.5"),
        );
        assert_eq!(
            extract_client_ip(&headers),
            Some("198.51.100.5".parse().unwrap())
        );
    }

    #[test]
    fn malformed_xff_does_not_fall_back_to_x_real_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("10.20.30.40"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        assert_eq!(extract_client_ip(&headers), None);
    }

    #[test]
    fn missing_ip_buckets_to_unknown() {
        let headers = HeaderMap::new();
        assert_eq!(extract_client_ip(&headers), None);
        assert_eq!(client_ip_bucket(&headers), "unknown");
    }

    #[test]
    fn skips_trusted_edge_proxies_right_to_left() {
        let mut trusted = HashSet::new();
        trusted.insert("185.4.65.6".parse().unwrap());
        trusted.insert("38.244.215.38".parse().unwrap());

        let mut h1 = HeaderMap::new();
        h1.insert(
            "x-forwarded-for",
            HeaderValue::from_static("95.134.19.87, 185.4.65.6"),
        );
        assert_eq!(
            extract_client_ip_with_trusted(&h1, &trusted),
            Some("95.134.19.87".parse().unwrap())
        );

        let mut h2 = HeaderMap::new();
        h2.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.44, 38.244.215.38"),
        );
        assert_eq!(
            extract_client_ip_with_trusted(&h2, &trusted),
            Some("203.0.113.44".parse().unwrap())
        );

        // Distinct users behind the same Moscow edge proxy get distinct rate-limit buckets.
        assert_ne!(
            client_ip_bucket_with_trusted(&h1, &trusted),
            client_ip_bucket_with_trusted(&h2, &trusted)
        );
    }

    #[test]
    fn rate_limiter_enforces_hard_cap_and_quota() {
        let rl = BoundedRateLimiter::new(Duration::from_secs(60), 2, 5);
        assert!(rl.check_and_record("k1"));
        assert!(rl.check_and_record("k1"));
        assert!(!rl.check_and_record("k1"));

        for i in 0..20 {
            assert!(rl.check_and_record(&format!("other_{i}")));
        }
        let len = rl.inner.lock().unwrap().len();
        assert!(len <= 5, "map exceeded hard cap: {len}");
    }
}
