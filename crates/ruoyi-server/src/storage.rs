//! 对象存储（S3/MinIO 兼容，AWS SigV4 签名）：附件/聊天上传的远端存储后端。
//!
//! 配置（全部为环境变量）：
//! - `RUOYI_S3_ENDPOINT`（如 `http://127.0.0.1:9000` 或 `https://s3.example.com`）
//! - `RUOYI_S3_BUCKET`
//! - `RUOYI_S3_ACCESS_KEY`
//! - `RUOYI_S3_SECRET_KEY`
//! - `RUOYI_S3_REGION`（默认 `us-east-1`）
//! - `RUOYI_S3_PREFIX`（默认 `ruoyi/`）
//! - `RUOYI_S3_PATH_STYLE`（默认 `true`，MinIO 需 path-style）
//!
//! 未配置时全部走本地 `data_dir`（保持原有行为）；配置后附件上传同时写 S3，下载/预览优先读 S3 并回退本地。

use hmac::{Hmac, Mac};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_ts;
use serde_json::{Value, json};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub prefix: String,
    pub path_style: bool,
}

pub fn from_env() -> Option<S3Config> {
    let endpoint = std::env::var("RUOYI_S3_ENDPOINT")
        .ok()?
        .trim()
        .trim_end_matches('/')
        .to_string();
    let bucket = std::env::var("RUOYI_S3_BUCKET").ok()?.trim().to_string();
    let access_key = std::env::var("RUOYI_S3_ACCESS_KEY")
        .ok()?
        .trim()
        .to_string();
    let secret_key = std::env::var("RUOYI_S3_SECRET_KEY")
        .ok()?
        .trim()
        .to_string();
    if endpoint.is_empty() || bucket.is_empty() || access_key.is_empty() || secret_key.is_empty() {
        return None;
    }
    let region = std::env::var("RUOYI_S3_REGION")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "us-east-1".into());
    let prefix = std::env::var("RUOYI_S3_PREFIX")
        .ok()
        .unwrap_or_else(|| "ruoyi/".into());
    let path_style = std::env::var("RUOYI_S3_PATH_STYLE")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);
    Some(S3Config {
        endpoint,
        bucket,
        access_key,
        secret_key,
        region,
        prefix,
        path_style,
    })
}

pub fn status() -> Value {
    match from_env() {
        Some(c) => json!({
            "mode": "s3",
            "endpoint": c.endpoint,
            "bucket": c.bucket,
            "region": c.region,
            "prefix": c.prefix,
            "pathStyle": c.path_style
        }),
        None => {
            json!({ "mode": "local", "hint": "未配置 RUOYI_S3_*，附件与上传文件保存在本地 data_dir" })
        }
    }
}

fn uri_encode_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn encode_key(key: &str) -> String {
    key.trim_start_matches('/')
        .split('/')
        .map(uri_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

struct Signed {
    url: String,
    headers: Vec<(String, String)>,
}

fn sign(
    cfg: &S3Config,
    method: &str,
    key: &str,
    payload: &[u8],
    content_type: Option<&str>,
) -> Signed {
    let host = cfg
        .endpoint
        .split("://")
        .nth(1)
        .unwrap_or(&cfg.endpoint)
        .trim_end_matches('/')
        .to_string();
    let scheme = cfg.endpoint.split("://").next().unwrap_or("http");
    let encoded_key = encode_key(key);
    let canonical_uri = if cfg.path_style {
        format!("/{}/{}", cfg.bucket, encoded_key)
    } else {
        format!("/{encoded_key}")
    };
    let url = if cfg.path_style {
        format!("{}://{}/{}/{}", scheme, host, cfg.bucket, encoded_key)
    } else {
        format!("{}://{}.{}/{}", scheme, cfg.bucket, host, encoded_key)
    };
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), host.clone()),
        ("x-amz-content-sha256".into(), payload_hash.clone()),
        ("x-amz-date".into(), amz_date.clone()),
    ];
    if let Some(ct) = content_type {
        headers.push(("content-type".into(), ct.to_string()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String = headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed_headers: String = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac(
        format!("AWS4{}", cfg.secret_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac(&k_date, cfg.region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key
    );
    let mut out_headers: Vec<(String, String)> = headers
        .into_iter()
        .filter(|(k, _)| k != "host")
        .map(|(k, v)| {
            let name = match k.as_str() {
                "x-amz-content-sha256" => "x-amz-content-sha256".to_string(),
                "x-amz-date" => "x-amz-date".to_string(),
                "content-type" => "content-type".to_string(),
                other => other.to_string(),
            };
            (name, v)
        })
        .collect();
    out_headers.push(("authorization".into(), auth));
    Signed {
        url,
        headers: out_headers,
    }
}

fn object_key(cfg: &S3Config, rel: &str) -> String {
    let rel = rel.trim_start_matches('/');
    if cfg.prefix.is_empty() {
        rel.to_string()
    } else {
        format!(
            "{}{}",
            cfg.prefix
                .trim_end_matches('/')
                .trim_start_matches('/')
                .to_string()
                + "/",
            rel
        )
    }
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())
}

/// 上传对象（rel 为相对键，如 `artifacts/1/xxx.png`）。未配置 S3 时直接返回 Ok(false)。
pub async fn put(rel: &str, data: &[u8], content_type: &str) -> Result<bool, String> {
    let Some(cfg) = from_env() else {
        return Ok(false);
    };
    let key = object_key(&cfg, rel);
    let signed = sign(&cfg, "PUT", &key, data, Some(content_type));
    let mut req = client()?.put(&signed.url).body(data.to_vec());
    for (k, v) in signed.headers {
        req = req.header(&k, &v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("S3 PUT 请求失败: {e}"))?;
    if resp.status().is_success() {
        Ok(true)
    } else {
        let code = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        Err(format!(
            "S3 PUT 返回 HTTP {code}: {}",
            crate::context::truncate_bytes(&text, 200)
        ))
    }
}

/// 读取对象；未配置 S3 返回 Ok(None)；对象不存在（404）返回 Ok(None)。
pub async fn get(rel: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(cfg) = from_env() else {
        return Ok(None);
    };
    let key = object_key(&cfg, rel);
    let signed = sign(&cfg, "GET", &key, b"", None);
    let mut req = client()?.get(&signed.url);
    for (k, v) in signed.headers {
        req = req.header(&k, &v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("S3 GET 请求失败: {e}"))?;
    if resp.status().as_u16() == 404 {
        return Ok(None);
    }
    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        return Err(format!("S3 GET 返回 HTTP {code}"));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("S3 GET 读取失败: {e}"))?;
    Ok(Some(bytes.to_vec()))
}

/// 删除对象（best-effort）。
pub async fn delete(rel: &str) -> Result<bool, String> {
    let Some(cfg) = from_env() else {
        return Ok(false);
    };
    let key = object_key(&cfg, rel);
    let signed = sign(&cfg, "DELETE", &key, b"", None);
    let mut req = client()?.delete(&signed.url);
    for (k, v) in signed.headers {
        req = req.header(&k, &v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("S3 DELETE 请求失败: {e}"))?;
    if resp.status().is_success() || resp.status().as_u16() == 404 {
        Ok(true)
    } else {
        Err(format!("S3 DELETE 返回 HTTP {}", resp.status().as_u16()))
    }
}

#[allow(dead_code)]
fn _now() -> i64 {
    now_ts()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> S3Config {
        S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            bucket: "ruoyi".into(),
            access_key: "minioadmin".into(),
            secret_key: "minioadmin".into(),
            region: "us-east-1".into(),
            prefix: "ruoyi/".into(),
            path_style: true,
        }
    }

    #[test]
    fn sigv4_signature_format_and_key() {
        let c = cfg();
        let s = sign(
            &c,
            "PUT",
            "ruoyi/artifacts/1/a b.png",
            b"hello",
            Some("image/png"),
        );
        assert!(
            s.url
                .starts_with("http://127.0.0.1:9000/ruoyi/ruoyi/artifacts/1/a%20b.png")
        );
        let auth = s
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1
            .clone();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=minioadmin/"));
        assert!(auth.contains("/us-east-1/s3/aws4_request"));
        assert!(auth.contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date"));
        assert!(auth.contains("Signature="));
        assert_eq!(object_key(&c, "/artifacts/x"), "ruoyi/artifacts/x");
        // 同一输入签名确定
        let s2 = sign(
            &c,
            "PUT",
            "ruoyi/artifacts/1/a b.png",
            b"hello",
            Some("image/png"),
        );
        let auth2 = s2
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1
            .clone();
        // 仅时间可能跨秒，比较签名部分长度与结构
        assert_eq!(auth.split("Signature=").nth(1).unwrap().len(), 64);
        assert_eq!(auth2.split("Signature=").nth(1).unwrap().len(), 64);
    }
}
