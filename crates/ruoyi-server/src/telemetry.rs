//! 轻量遥测：请求计数 / 延迟分位 / 错误计数 / 按路径统计，并支持可选的 OTLP/HTTP JSON 导出。
//!
//! 当配置 `OTEL_EXPORTER_OTLP_ENDPOINT`（如 `http://127.0.0.1:4318`）时，每个请求结束
//! 会异步向 `{endpoint}/v1/traces` 发送一条 OTLP JSON span（best-effort，不阻塞响应）。

use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_SAMPLES: usize = 2048;

pub struct Metrics {
    pub requests_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub started_at: String,
    pub otel_endpoint: String,
    latencies_ms: Mutex<VecDeque<u64>>,
    by_path: Mutex<HashMap<String, u64>>,
    by_status: Mutex<HashMap<String, u64>>,
    client: reqwest::Client,
}

impl Metrics {
    pub fn new(otel_endpoint: String) -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            started_at: ruoyi_core::time::now_string(),
            otel_endpoint,
            latencies_ms: Mutex::new(VecDeque::with_capacity(MAX_SAMPLES)),
            by_path: Mutex::new(HashMap::new()),
            by_status: Mutex::new(HashMap::new()),
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(3))
                .build()
                .unwrap_or_default(),
        }
    }

    /// 记录一次请求并（若配置了 OTLP 端点）异步导出 span。
    pub fn record(&self, method: &str, path: &str, status: u16, elapsed_ms: u64) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        if status >= 400 {
            self.errors_total.fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut lat = self.latencies_ms.lock();
            if lat.len() >= MAX_SAMPLES {
                lat.pop_front();
            }
            lat.push_back(elapsed_ms);
        }
        {
            let key = format!("{method} {path}");
            *self.by_path.lock().entry(key).or_insert(0) += 1;
            *self.by_status.lock().entry(status.to_string()).or_insert(0) += 1;
        }
        if !self.otel_endpoint.is_empty() {
            let endpoint = self.otel_endpoint.clone();
            let client = self.client.clone();
            let now_ns = (chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)) as u128;
            let start_ns = now_ns.saturating_sub(elapsed_ms as u128 * 1_000_000);
            let payload = json!({
                "resourceSpans": [{
                    "resource": { "attributes": [
                        { "key": "service.name", "value": { "stringValue": "ruoyi" } }
                    ]},
                    "scopeSpans": [{
                        "scope": { "name": "ruoyi-server", "version": env!("CARGO_PKG_VERSION") },
                        "spans": [{
                            "traceId": format!("{:032x}", (now_ns & 0xffff_ffff_ffff_ffff) ^ (elapsed_ms as u128 + 1)),
                            "spanId": format!("{:016x}", (now_ns & 0xffff_ffff_ffff) ^ 0x5a5a),
                            "name": format!("{method} {path}"),
                            "kind": 2,
                            "startTimeUnixNano": start_ns.to_string(),
                            "endTimeUnixNano": now_ns.to_string(),
                            "attributes": [
                                { "key": "http.method", "value": { "stringValue": method } },
                                { "key": "http.route", "value": { "stringValue": path } },
                                { "key": "http.status_code", "value": { "intValue": status.to_string() } }
                            ],
                            "status": { "code": if status >= 500 { 2 } else if status >= 400 { 1 } else { 0 } }
                        }]
                    }]
                }]
            });
            tokio::spawn(async move {
                let url = format!("{}/v1/traces", endpoint.trim_end_matches('/'));
                let _ = client.post(&url).json(&payload).send().await;
            });
        }
    }

    fn percentile(sorted: &[u64], p: f64) -> u64 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    pub fn snapshot(&self) -> Value {
        let mut lat: Vec<u64> = self.latencies_ms.lock().iter().copied().collect();
        lat.sort_unstable();
        let avg = if lat.is_empty() {
            0.0
        } else {
            lat.iter().sum::<u64>() as f64 / lat.len() as f64
        };
        json!({
            "service": "ruoyi",
            "version": env!("CARGO_PKG_VERSION"),
            "startedAt": self.started_at,
            "requestsTotal": self.requests_total.load(Ordering::Relaxed),
            "errorsTotal": self.errors_total.load(Ordering::Relaxed),
            "latencyMs": {
                "count": lat.len(),
                "avg": (avg * 100.0).round() / 100.0,
                "p50": Self::percentile(&lat, 0.50),
                "p95": Self::percentile(&lat, 0.95),
                "p99": Self::percentile(&lat, 0.99),
                "max": lat.last().copied().unwrap_or(0)
            },
            "byPath": self.by_path.lock().clone(),
            "byStatus": self.by_status.lock().clone(),
            "otel": {
                "enabled": !self.otel_endpoint.is_empty(),
                "endpoint": self.otel_endpoint,
                "protocol": "OTLP/HTTP JSON (/v1/traces)"
            }
        })
    }
}
