//! MITM 记录代理：HTTP 正向代理 + HTTPS 中间人解密（rcgen 动态签发叶证书 + tokio-rustls），
//! 捕获的请求/响应写入 `biz_traffic`（source = `mitm_http` / `mitm_https`）。
//!
//! 用法：`POST /business/proxypool/mitm/start` 启动本地代理；客户端信任 `GET /business/tls/ca.pem`
//! 导出的 CA 后将代理指向 `http://127.0.0.1:<port>`。

use crate::state::{AppState, RunningProxy};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::ApiError;
use ruoyi_core::time::now_string;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct HttpReq {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// 读取或生成 MITM CA（持久化在 `data/mitm/ca.pem` 与 `ca.key.pem`）。
pub fn ensure_ca(state: &AppState) -> Result<(String, String), ApiError> {
    {
        let cert = state.mitm.ca_pem.lock().clone();
        let key = state.mitm.ca_key_pem.lock().clone();
        if let (Some(c), Some(k)) = (cert, key) {
            return Ok((c, k));
        }
    }
    let ca_dir = state.config.data_dir.join("mitm");
    let cert_path = ca_dir.join("ca.pem");
    let key_path = ca_dir.join("ca.key.pem");
    if cert_path.exists() && key_path.exists() {
        let cert = std::fs::read_to_string(&cert_path).unwrap_or_default();
        let key = std::fs::read_to_string(&key_path).unwrap_or_default();
        if !cert.is_empty() && !key.is_empty() {
            *state.mitm.ca_pem.lock() = Some(cert.clone());
            *state.mitm.ca_key_pem.lock() = Some(key.clone());
            return Ok((cert, key));
        }
    }
    let ca_key = rcgen::KeyPair::generate()
        .map_err(|e| ApiError::error(format!("生成 MITM CA 密钥失败: {e}")))?;
    let mut params = rcgen::CertificateParams::new(vec!["ruoyi MITM CA".to_string()])
        .map_err(|e| ApiError::error(format!("构造 CA 参数失败: {e}")))?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ruoyi MITM CA");
    let ca_cert = params
        .self_signed(&ca_key)
        .map_err(|e| ApiError::error(format!("签发 MITM CA 失败: {e}")))?;
    let cert_pem = ca_cert.pem();
    let key_pem = ca_key.serialize_pem();
    let _ = std::fs::create_dir_all(&ca_dir);
    let _ = std::fs::write(&cert_path, cert_pem.as_bytes());
    let _ = std::fs::write(&key_path, key_pem.as_bytes());
    *state.mitm.ca_pem.lock() = Some(cert_pem.clone());
    *state.mitm.ca_key_pem.lock() = Some(key_pem.clone());
    Ok((cert_pem, key_pem))
}

/// 为指定主机动态签发由 MITM CA 签名的叶证书（带缓存）。
pub fn leaf_for_host(state: &AppState, host: &str) -> Result<(String, String), ApiError> {
    if let Some(v) = state.mitm.leaf_cache.lock().get(host) {
        return Ok(v.clone());
    }
    let (ca_pem, ca_key_pem) = ensure_ca(state)?;
    let ca_key = rcgen::KeyPair::from_pem(&ca_key_pem)
        .map_err(|e| ApiError::error(format!("加载 CA 私钥失败: {e}")))?;
    let ca_params = rcgen::CertificateParams::from_ca_cert_pem(&ca_pem)
        .map_err(|e| ApiError::error(format!("解析 CA 证书失败: {e}")))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| ApiError::error(format!("重建 CA 证书失败: {e}")))?;
    let leaf_key = rcgen::KeyPair::generate()
        .map_err(|e| ApiError::error(format!("生成叶证书密钥失败: {e}")))?;
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()])
        .map_err(|e| ApiError::error(format!("构造叶证书参数失败: {e}")))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, host);
    let leaf = params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .map_err(|e| ApiError::error(format!("签发叶证书失败: {e}")))?;
    let cert_pem = leaf.pem();
    let key_pem = leaf_key.serialize_pem();
    state
        .mitm
        .leaf_cache
        .lock()
        .insert(host.to_string(), (cert_pem.clone(), key_pem.clone()));
    Ok((cert_pem, key_pem))
}

fn server_tls_config(cert_pem: &str, key_pem: &str) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing private key".to_string())?;
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(cfg))
}

fn resolve_task(state: &AppState, headers: &[(String, String)]) -> i64 {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("x-ruoyi-task") {
            if let Ok(id) = v.trim().parse::<i64>() {
                if id > 0 {
                    return id;
                }
            }
        }
    }
    state
        .db
        .query_i64(
            "SELECT COALESCE((SELECT task_id FROM biz_task ORDER BY task_id DESC LIMIT 1), 1)",
            &[],
        )
        .unwrap_or(1)
}

async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<HttpReq>, String> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await.map_err(|e| e.to_string())?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("eof before headers complete".into());
        }
        buf.push(byte[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err("request headers too large".into());
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(Some(HttpReq {
        method,
        target,
        headers,
        body,
    }))
}

async fn forward_and_record(
    req: &HttpReq,
    scheme: &str,
    host: &str,
    state: &AppState,
    source: &str,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let url = if req.target.starts_with("http://") || req.target.starts_with("https://") {
        req.target.clone()
    } else {
        format!("{scheme}://{host}{}", req.target)
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| e.to_string())?;
    let method = reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|e| e.to_string())?;
    let mut builder = client.request(method, &url);
    for (k, v) in &req.headers {
        let lk = k.to_lowercase();
        if matches!(
            lk.as_str(),
            "proxy-connection"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "host"
                | "accept-encoding"
        ) {
            continue;
        }
        builder = builder.header(k, v);
    }
    builder = builder.header("Host", host);
    if !req.body.is_empty() {
        builder = builder.body(req.body.clone());
    }
    let resp = builder.send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let mut headers = Vec::new();
    for (k, v) in resp.headers().iter() {
        let lk = k.as_str().to_lowercase();
        if matches!(
            lk.as_str(),
            "transfer-encoding" | "connection" | "content-length" | "content-encoding"
        ) {
            continue;
        }
        headers.push((k.as_str().to_string(), v.to_str().unwrap_or("").to_string()));
    }
    let full = resp.bytes().await.map_err(|e| e.to_string())?.to_vec();

    // 落库流量记录（正文截断 64KB，哈希按全量）
    let task_id = resolve_task(state, &req.headers);
    let host_only = host.split(':').next().unwrap_or(host);
    let path = if let Some(rest) = url.split("://").nth(1) {
        match rest.find('/') {
            Some(i) => rest[i..].split('?').next().unwrap_or("/").to_string(),
            None => "/".to_string(),
        }
    } else {
        "/".to_string()
    };
    let body_for_store = String::from_utf8_lossy(&full[..full.len().min(64 * 1024)]).to_string();
    let req_body_for_store =
        String::from_utf8_lossy(&req.body[..req.body.len().min(64 * 1024)]).to_string();
    let _ = state.db.insert(
        "biz_traffic",
        &[
            ("task_id", json!(task_id)),
            ("session", json!("mitm")),
            ("method", json!(req.method)),
            ("url", json!(url)),
            ("host", json!(host_only)),
            ("path", json!(path)),
            ("status_code", json!(status)),
            ("req_headers", json!(req.headers)),
            ("req_body", json!(req_body_for_store)),
            ("resp_headers", json!(headers)),
            ("resp_body", json!(body_for_store)),
            ("resp_sha256", json!(sha256_hex(&full))),
            ("elapsed_ms", json!(0)),
            ("source", json!(source)),
            ("create_time", json!(now_string())),
        ],
    );
    Ok((status, headers, full))
}

async fn write_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "OK",
    };
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    w.write_all(out.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    w.write_all(body).await.map_err(|e| e.to_string())?;
    w.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn handle_conn(stream: TcpStream, state: AppState) {
    let mut reader = tokio::io::BufReader::new(stream);
    let first =
        match tokio::time::timeout(Duration::from_secs(15), read_http_request(&mut reader)).await {
            Ok(Ok(Some(r))) => r,
            _ => return,
        };
    if first.method.eq_ignore_ascii_case("CONNECT") {
        let host_port = first.target.clone();
        let host_only = host_port.split(':').next().unwrap_or("").to_string();
        let mut s = reader.into_inner();
        if s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let (cert_pem, key_pem) = match leaf_for_host(&state, &host_only) {
            Ok(v) => v,
            Err(_) => return,
        };
        let cfg = match server_tls_config(&cert_pem, &key_pem) {
            Ok(c) => c,
            Err(_) => return,
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(s)).await {
            Ok(Ok(t)) => t,
            _ => return,
        };
        let mut tr = tokio::io::BufReader::new(tls);
        loop {
            let req =
                match tokio::time::timeout(Duration::from_secs(20), read_http_request(&mut tr))
                    .await
                {
                    Ok(Ok(Some(r))) => r,
                    _ => break,
                };
            match forward_and_record(&req, "https", &host_port, &state, "mitm_https").await {
                Ok((status, headers, body)) => {
                    if write_response(&mut tr, status, &headers, &body)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    let body = json!({ "error": e }).to_string().into_bytes();
                    let h = vec![("content-type".to_string(), "application/json".to_string())];
                    let _ = write_response(&mut tr, 502, &h, &body).await;
                    break;
                }
            }
        }
    } else {
        let mut s = reader.into_inner();
        let host = first
            .target
            .split("://")
            .nth(1)
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        match forward_and_record(&first, "http", &host, &state, "mitm_http").await {
            Ok((status, headers, body)) => {
                let _ = write_response(&mut s, status, &headers, &body).await;
            }
            Err(e) => {
                let body = json!({ "error": e }).to_string().into_bytes();
                let h = vec![("content-type".to_string(), "application/json".to_string())];
                let _ = write_response(&mut s, 502, &h, &body).await;
            }
        }
    }
}

/// 启动 MITM 记录代理（`port = 0` 时随机端口）。
pub fn start_proxy(state: &AppState, port: u16) -> Result<Value, ApiError> {
    if let Some(r) = state.mitm.running.lock().as_ref() {
        return Ok(
            json!({ "running": true, "addr": r.addr, "proxyUrl": format!("http://{}", r.addr), "note": "MITM 代理已在运行" }),
        );
    }
    ensure_ca(state)?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let bind_addr = format!("127.0.0.1:{port}");
    let std_listener = std::net::TcpListener::bind(&bind_addr)
        .map_err(|e| ApiError::error(format!("MITM 代理监听失败 {bind_addr}: {e}")))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| ApiError::error(e.to_string()))?;
    let listener =
        TcpListener::from_std(std_listener).map_err(|e| ApiError::error(e.to_string()))?;
    let local = listener
        .local_addr()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
                Ok(Ok((stream, _))) => {
                    let s = st.clone();
                    tokio::spawn(async move {
                        handle_conn(stream, s).await;
                    });
                }
                Ok(Err(_)) => break,
                Err(_) => continue,
            }
        }
    });
    let addr = local.to_string();
    *state.mitm.running.lock() = Some(RunningProxy {
        addr: addr.clone(),
        stop,
    });
    Ok(json!({
        "running": true,
        "addr": addr,
        "proxyUrl": format!("http://{addr}"),
        "caCertPath": state.config.data_dir.join("mitm").join("ca.pem").display().to_string()
    }))
}

pub fn stop_proxy(state: &AppState) -> bool {
    if let Some(r) = state.mitm.running.lock().take() {
        r.stop.store(true, Ordering::SeqCst);
        true
    } else {
        false
    }
}

pub fn proxy_status(state: &AppState) -> Value {
    let running = state.mitm.running.lock().as_ref().map(|r| r.addr.clone());
    let ca_ready = state.mitm.ca_pem.lock().is_some()
        || state.config.data_dir.join("mitm").join("ca.pem").exists();
    json!({
        "running": running.is_some(),
        "addr": running,
        "proxyUrl": running.as_ref().map(|a| format!("http://{a}")),
        "caReady": ca_ready,
        "leafCacheSize": state.mitm.leaf_cache.lock().len()
    })
}
