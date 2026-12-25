//! C2 出口配置（direct / ssh / manual）与 TCP 回连接收器（回连接收 + 留证）。
//! 移植并对齐 `Pojun-main/server/c2_relay.go`、`listener/listener.go`、`server/listeners_api.go`。
//!
//! 设计边界（对齐 Pojun）：
//! - 监听器负责「接住连接 + 留证据」，不做交互式 shell 管理器（交互式接管由 Bash nc/socat 完成）。
//! - 绑定 `0.0.0.0`（外部目标可回连），支持端口 `0` 自动分配临时端口，固定端口限 `1024-65535`。
//! - 每会话捕获上限 64KB 预览、每监听器保留上限 2000 会话，超限淘汰最老会话防内存膨胀。
//! - `direct` 回连地址取本机出口网卡 IP；`ssh`/`manual` 取公网中转机地址（`ssh` 复用平台 SSH 反向隧道能力）。

use crate::state::{AppState, ListenerHandle, ListenerSessionRecord};
use parking_lot::Mutex;
use ruoyi_core::time::now_string;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

pub const MAX_CAPTURE_PER_SESSION: usize = 64 * 1024;
pub const MAX_SESSIONS_PER_LISTENER: usize = 2000;
pub const MIN_FIXED_PORT: u16 = 1024;

const K_MODE: &str = "c2_relay_mode";
const K_HOST: &str = "c2_relay_host";
const K_SSH: &str = "c2_relay_ssh";
const K_PASS: &str = "c2_relay_pass";
const K_KEY: &str = "c2_relay_key";
const K_IFACE: &str = "c2_relay_iface";

#[derive(Clone, Debug)]
pub struct C2RelayConfig {
    pub mode: String,
    pub host: String,
    pub ssh: String,
    pub pass: String,
    pub key: String,
    pub iface: String,
}

impl Default for C2RelayConfig {
    fn default() -> Self {
        Self {
            mode: "direct".into(),
            host: String::new(),
            ssh: String::new(),
            pass: String::new(),
            key: String::new(),
            iface: String::new(),
        }
    }
}

pub fn load_c2_config(state: &AppState) -> C2RelayConfig {
    let get = |k: &str| state.db.config_by_key(k).ok().flatten().unwrap_or_default();
    let mode = get(K_MODE).trim().to_lowercase();
    C2RelayConfig {
        mode: if matches!(mode.as_str(), "ssh" | "manual") {
            mode
        } else {
            "direct".into()
        },
        host: get(K_HOST),
        ssh: get(K_SSH),
        pass: get(K_PASS),
        key: get(K_KEY),
        iface: get(K_IFACE),
    }
}

pub fn public_c2_config(cfg: &C2RelayConfig) -> Value {
    json!({
        "mode": cfg.mode,
        "host": cfg.host,
        "ssh": cfg.ssh,
        "key": cfg.key,
        "iface": cfg.iface,
        "has_pass": !cfg.pass.is_empty(),
    })
}

fn set_config_value(
    state: &AppState,
    key: &str,
    name: &str,
    val: &str,
    actor: &str,
) -> Result<(), String> {
    let now = now_string();
    state
        .db
        .execute(
            "INSERT INTO sys_config (config_name, config_key, config_value, config_type, create_by, create_time, update_by, update_time, remark) \
             VALUES (?, ?, ?, 'N', ?, ?, ?, ?, '') \
             ON CONFLICT (config_key) DO UPDATE SET config_value = EXCLUDED.config_value, update_by = EXCLUDED.update_by, update_time = EXCLUDED.update_time",
            &[json!(name), json!(key), json!(val), json!(actor), json!(now), json!(actor), json!(now)],
        )
        .map_err(|e| format!("保存 {key} 失败: {e}"))?;
    Ok(())
}

/// 保存 C2 出口配置：未提供的字段保持不变；`mode` 只接受 direct/ssh/manual；`password` 传 `""` 清空。
pub fn save_c2_config(state: &AppState, patch: &Value, actor: &str) -> Result<Value, String> {
    if let Some(mv) = patch.get("mode") {
        let m = mv.as_str().unwrap_or("").trim().to_lowercase();
        if !matches!(m.as_str(), "direct" | "ssh" | "manual") {
            return Err("mode 只允许 direct/ssh/manual".into());
        }
        set_config_value(state, K_MODE, "C2 出口模式", &m, actor)?;
    }
    for (field, key, label) in [
        ("host", K_HOST, "C2 中转机公网地址"),
        ("ssh", K_SSH, "C2 中转机 SSH"),
        ("password", K_PASS, "C2 中转机 SSH 密码"),
        ("key", K_KEY, "C2 中转机 SSH 私钥路径"),
        ("iface", K_IFACE, "C2 出口网卡"),
    ] {
        if let Some(v) = patch.get(field).filter(|v| !v.is_null()) {
            let s = v.as_str().unwrap_or("");
            set_config_value(state, key, label, s, actor)?;
        }
    }
    Ok(public_c2_config(&load_c2_config(state)))
}

/// 取本机出口 IPv4（指定网卡时优先取该网卡非回环 IPv4，否则用 UDP 路由源地址查询——不发包）。
pub fn local_ip_for(iface: &str) -> String {
    if !iface.trim().is_empty() {
        if let Some(ip) = interface_ipv4(iface.trim()) {
            return ip;
        }
    }
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if !addr.ip().is_unspecified() && !addr.ip().is_loopback() {
                    return addr.ip().to_string();
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

fn interface_ipv4(iface: &str) -> Option<String> {
    // Linux: ip -4 -o addr show dev <iface>；其他平台回退 None 走 UDP 默认路由。
    let out = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", iface])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    for tok in text.split_whitespace() {
        if let Some((ip, _)) = tok.split_once('/') {
            if ip != "127.0.0.1" && !ip.is_empty() && ip.parse::<std::net::Ipv4Addr>().is_ok() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// 解析回连参数 `connect_back`（`mode` / `lhost` / `lport` / `via`），SSH 模式下同步确保反向隧道已启动。
pub async fn resolve_connect_back(
    state: &AppState,
    local_port: u16,
    explicit_mode: &str,
    explicit_cb: &str,
    remote_port: u16,
) -> (C2RelayConfig, Value, String) {
    let cfg = load_c2_config(state);
    let mode = {
        let m = explicit_mode.trim().to_lowercase();
        if m.is_empty() { cfg.mode.clone() } else { m }
    };
    let cb_port = if remote_port > 0 {
        remote_port
    } else {
        local_port
    };
    match mode.as_str() {
        "manual" => {
            if !explicit_cb.trim().is_empty() {
                let stripped = explicit_cb
                    .trim()
                    .rsplit_once("://")
                    .map(|(_, rest)| rest)
                    .unwrap_or(explicit_cb.trim());
                let mut explicit_lport = None;
                let lhost = stripped
                    .rsplit_once(':')
                    .map(|(h, port)| {
                        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                            explicit_lport = port.parse::<u16>().ok().filter(|p| *p > 0);
                            h
                        } else {
                            stripped
                        }
                    })
                    .unwrap_or(stripped)
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let out_port = if remote_port > 0 {
                    remote_port
                } else {
                    explicit_lport.unwrap_or(cb_port)
                };
                return (
                    cfg,
                    json!({"mode": "manual", "lhost": lhost, "lport": out_port, "via": format!("手工转发 {explicit_cb}")}),
                    explicit_cb.trim().to_string(),
                );
            }
            let host = if cfg.host.trim().is_empty() {
                "127.0.0.1".to_string()
            } else {
                cfg.host.trim().to_string()
            };
            (
                cfg,
                json!({"mode": "manual", "lhost": host, "lport": cb_port, "via": format!("中转 {host}（手工转发）")}),
                format!("{host}:{cb_port}"),
            )
        }
        "ssh" => {
            let (host, via, tunnel_note) =
                resolve_ssh_endpoint(state, &cfg, local_port, cb_port).await;
            (
                cfg,
                json!({"mode": "ssh", "lhost": host, "lport": cb_port, "via": via}),
                tunnel_note,
            )
        }
        _ => {
            let ip = local_ip_for(&cfg.iface);
            let lport = if remote_port > 0 {
                remote_port
            } else {
                local_port
            };
            (
                cfg,
                json!({"mode": "direct", "lhost": ip, "lport": lport, "via": "本机出口网卡直连"}),
                format!("{ip}:{lport}"),
            )
        }
    }
}

/// 解析 SSH 中继出口地址并启动平台托管的 SSH 反向隧道。
async fn resolve_ssh_endpoint(
    state: &AppState,
    cfg: &C2RelayConfig,
    local_port: u16,
    cb_port: u16,
) -> (String, String, String) {
    // 优先使用 C2 出口配置的 ssh（user@host[:port]），否则回退平台已配置的激活 SSH 跳板。
    if !cfg.ssh.trim().is_empty() {
        let target = cfg.ssh.trim();
        let relay_host = target
            .rsplit('@')
            .next()
            .unwrap_or(target)
            .split(':')
            .next()
            .unwrap_or(target)
            .to_string();
        // 若已存在激活的 biz_egress_ssh 记录则交由平台隧道管理器启动；否则仅给出提示，隧道需外部建立。
        let pub_host = if cfg.host.trim().is_empty() {
            relay_host
        } else {
            cfg.host.trim().to_string()
        };
        let active = active_egress_id(state);
        if active > 0 {
            let note = start_platform_reverse_tunnel(state, active, local_port, cb_port).await;
            return (
                pub_host.clone(),
                format!("SSH 中转机 {target} · {note}"),
                format!("{pub_host}:{cb_port} (隧道: {note})"),
            );
        }
        return (
            pub_host,
            format!("SSH 中继 {target}（请确认已建立 ssh -R 反向隧道或在 SSH 出口页配置跳板）"),
            format!("127.0.0.1:{local_port} (SSH 中继未托管: {target})"),
        );
    }
    let active = active_egress_id(state);
    if active > 0 {
        let row = state
            .db
            .query_one(
                "SELECT host, username FROM biz_egress_ssh WHERE egress_id = ?",
                &[json!(active)],
            )
            .ok()
            .flatten();
        if let Some(r) = row {
            let host = r["host"].as_str().unwrap_or("127.0.0.1").to_string();
            let user = r["username"].as_str().unwrap_or("ops").to_string();
            let note = start_platform_reverse_tunnel(state, active, local_port, cb_port).await;
            return (
                host.clone(),
                format!("SSH 跳板 {user}@{host}:{cb_port} · {note}"),
                format!("{host}:{cb_port}"),
            );
        }
    }
    (
        "127.0.0.1".into(),
        "未配置激活 SSH 跳板，仅本机可达".into(),
        format!("127.0.0.1:{local_port} (未配置激活 SSH 跳板，仅本机可达)"),
    )
}

fn active_egress_id(state: &AppState) -> i64 {
    state
        .db
        .config_by_key("biz.egress.active")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
}

async fn start_platform_reverse_tunnel(
    state: &AppState,
    egress_id: i64,
    local_port: u16,
    remote_port: u16,
) -> String {
    match crate::capabilities::tunnel_start(state, egress_id, "reverse", local_port, remote_port)
        .await
    {
        Ok(v) if v["ok"] == true => "反向隧道已启动".to_string(),
        Ok(v) => format!(
            "隧道未启动：{}",
            v["error"]
                .as_str()
                .or_else(|| v["hints"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|x| x.as_str()))
                .unwrap_or("环境缺少 ssh/sshpass")
        ),
        Err(e) => format!("隧道错误：{e}"),
    }
}

pub fn validate_listener_name(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 64 {
        return Err("名称须为 1-64 字符".into());
    }
    for ch in n.chars() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')) {
            return Err("名称只允许字母数字与 -_.".into());
        }
    }
    Ok(())
}

pub struct ListenerStartParams {
    pub name: String,
    pub port: u16,
    pub mode: String,
    pub callback_addr: String,
    pub remote_port: u16,
    pub task_id: i64,
    pub actor: String,
}

fn snapshot_sessions(handle: &ListenerHandle) -> Vec<Value> {
    let mut list = handle.sessions.lock().clone();
    list.reverse(); // 最新会话在前
    list.into_iter().map(|s| s.to_json()).collect()
}

fn listener_summary_json(name: &str, h: &ListenerHandle) -> Value {
    let sessions = h.sessions.lock();
    let total = sessions.len();
    let open_count = sessions.iter().filter(|s| s.open).count();
    drop(sessions);
    json!({
        "name": name,
        "port": h.port,
        "addr": format!("127.0.0.1:{}", h.port),
        "bindAddr": format!("0.0.0.0:{}", h.port),
        "startedAt": h.started_at,
        "started_at": h.started_at,
        "mode": h.mode,
        "callbackAddr": h.callback,
        "connectBack": h.connect_back,
        "connect_back": h.connect_back,
        "running": true,
        "sessions": total,
        "openSessions": open_count,
    })
}

/// 启动 TCP 回连接收器（共享给 HTTP 路由与 `listener_start` 工具）。
pub async fn start_callback_listener(
    state: &AppState,
    params: ListenerStartParams,
) -> Result<Value, String> {
    let name = {
        let n = params.name.trim();
        if n.is_empty() {
            format!(
                "listener-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..6]
            )
        } else {
            n.to_string()
        }
    };
    validate_listener_name(&name)?;
    if state.listeners.get(&name).is_some() {
        return Err(format!("listener {name} 已在运行"));
    }
    let port = params.port;
    if port != 0 && port < MIN_FIXED_PORT {
        return Err(format!(
            "端口须为 {MIN_FIXED_PORT}-65535（0=自动分配临时端口；低端口绑定需特权，请走端口转发）"
        ));
    }
    let listener = TcpListener::bind(("0.0.0.0", port))
        .await
        .map_err(|e| format!("监听失败: {e}"))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let explicit_mode = params.mode.trim().to_lowercase();
    if !explicit_mode.is_empty() && !matches!(explicit_mode.as_str(), "direct" | "manual" | "ssh") {
        return Err("mode 仅支持 direct/manual/ssh".into());
    }
    let mode_label = if explicit_mode.is_empty() {
        load_c2_config(state).mode
    } else {
        explicit_mode.clone()
    };
    let (_, cb, resolved_cb) = resolve_connect_back(
        state,
        local_port,
        &explicit_mode,
        &params.callback_addr,
        params.remote_port,
    )
    .await;
    let callback_str = if params.callback_addr.trim().is_empty() {
        resolved_cb
    } else {
        params.callback_addr.trim().to_string()
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(false);
    let started_at = now_string();
    let handle = ListenerHandle {
        port: local_port,
        stop: stop.clone(),
        cancel: cancel_tx,
        accept_task: Arc::new(std::sync::Mutex::new(None)),
        started_at: started_at.clone(),
        mode: mode_label.clone(),
        callback: callback_str.clone(),
        connect_back: cb.clone(),
        sessions: Arc::new(Mutex::new(Vec::new())),
    };
    let summary = listener_summary_json(&name, &handle);
    state.listeners.insert(&name, handle.clone());

    let sessions_arc = handle.sessions.clone();
    let cancel_base = handle.cancel.subscribe();
    let stop_base = stop.clone();
    let db_for_accept = state.db.clone();
    let name_for_task = name.clone();

    let jh = tokio::spawn(async move {
        let mut accept_cancel = cancel_base;
        loop {
            if *accept_cancel.borrow() || stop_base.load(Ordering::SeqCst) {
                break;
            }
            tokio::select! {
                _ = accept_cancel.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { break };
                    if *accept_cancel.borrow() || stop_base.load(Ordering::SeqCst) {
                        drop(stream);
                        break;
                    }
                    let session_id = uuid::Uuid::new_v4().simple().to_string();
                    let now = now_string();
                    let remote = peer.to_string();
                    {
                        let mut vec = sessions_arc.lock();
                        if vec.len() >= MAX_SESSIONS_PER_LISTENER {
                            let drop_idx = vec
                                .iter()
                                .position(|s| !s.open)
                                .unwrap_or(0);
                            vec.remove(drop_idx);
                        }
                        vec.push(ListenerSessionRecord {
                            id: session_id.clone(),
                            remote: remote.clone(),
                            connected_at: now.clone(),
                            last_active: now.clone(),
                            bytes_in: 0,
                            preview_bytes: Vec::new(),
                            open: true,
                        });
                    }
                    let db_row_id = db_for_accept
                        .insert(
                            "biz_listener_session",
                            &[
                                ("listener", json!(name_for_task)),
                                ("remote_addr", json!(remote)),
                                ("local_port", json!(local_port)),
                                ("preview", json!("")),
                                ("bytes", json!(0)),
                                ("create_time", json!(now)),
                            ],
                        )
                        .unwrap_or(0);
                    let sess_list = sessions_arc.clone();
                    let mut conn_cancel = accept_cancel.clone();
                    let conn_stop = stop_base.clone();
                    let sid = session_id.clone();
                    let db_conn = db_for_accept.clone();
                    tokio::spawn(async move {
                        let mut stream = stream;
                        let mut buf = vec![0u8; 4096];
                        loop {
                            if *conn_cancel.borrow() || conn_stop.load(Ordering::SeqCst) {
                                break;
                            }
                            tokio::select! {
                                _ = conn_cancel.changed() => break,
                                read_res = tokio::time::timeout(Duration::from_millis(1500), stream.read(&mut buf)) => {
                                    match read_res {
                                        Ok(Ok(0)) => break,
                                        Ok(Ok(n)) => {
                                            let mut vec = sess_list.lock();
                                            if let Some(rec) = vec.iter_mut().find(|r| r.id == sid) {
                                                rec.last_active = now_string();
                                                rec.bytes_in = rec.bytes_in.saturating_add(n as u64);
                                                let remaining = MAX_CAPTURE_PER_SESSION.saturating_sub(rec.preview_bytes.len());
                                                let take = n.min(remaining);
                                                rec.preview_bytes.extend_from_slice(&buf[..take]);
                                            } else {
                                                break;
                                            }
                                        }
                                        Ok(Err(_)) => break,
                                        Err(_) => continue,
                                    }
                                }
                            }
                        }
                        // 收尾：标记离线并回写最终捕获字节量到 DB（保留历史行）
                        let (preview, bytes) = {
                            let mut vec = sess_list.lock();
                            match vec.iter_mut().find(|r| r.id == sid) {
                                Some(rec) => {
                                    rec.open = false;
                                    (String::from_utf8_lossy(&rec.preview_bytes).to_string(), rec.bytes_in)
                                }
                                None => (String::new(), 0),
                            }
                        };
                        if db_row_id > 0 {
                            let _ = db_conn.execute(
                                "UPDATE biz_listener_session SET preview = ?, bytes = ? WHERE session_id = ?",
                                &[json!(preview.chars().take(8000).collect::<String>()), json!(bytes as i64), json!(db_row_id)],
                            );
                        }
                        drop(stream);
                    });
                }
            }
        }
    });

    if let Ok(mut slot) = handle.accept_task.lock() {
        *slot = Some(jh);
    }

    if params.task_id > 0 {
        crate::engine::record_activity(
            state,
            params.task_id,
            "listener_started",
            &params.actor,
            &format!("启动 listener {name}（0.0.0.0:{local_port}，{mode_label}）"),
            json!({ "name": name, "port": local_port, "mode": mode_label, "connectBack": cb }),
        );
    }

    Ok(json!({
        "name": name,
        "port": local_port,
        "started_at": started_at,
        "addr": format!("127.0.0.1:{local_port}"),
        "bindAddr": format!("0.0.0.0:{local_port}"),
        "localConnect": format!("127.0.0.1:{local_port}"),
        "mode": summary["mode"],
        "callbackAddr": callback_str,
        "connect_back": cb,
        "connectBack": cb,
        "note": format!("监听已启动（0.0.0.0:{local_port}）。触发目标回连时请以 connect_back 的 lhost/lport 为准；回连后用 listener_sessions 查看会话，交互式操作可用 Bash 的 nc/socat 连 127.0.0.1:{local_port}。"),
    }))
}

/// 停止回连接收器并返回最终会话快照（所有会话标记为已断开，监听端口已关闭）。
pub async fn stop_callback_listener(state: &AppState, name: &str) -> Result<Vec<Value>, String> {
    let trimmed = name.trim();
    match state.listeners.remove(trimmed) {
        Some(h) => {
            h.stop.store(true, Ordering::SeqCst);
            let _ = h.cancel.send(true);
            let task_handle = h.accept_task.lock().ok().and_then(|mut slot| slot.take());
            if let Some(jh) = task_handle {
                jh.abort();
                let _ = jh.await;
            }
            let mut vec = h.sessions.lock();
            for rec in vec.iter_mut() {
                rec.open = false;
            }
            let mut snap = vec.clone();
            drop(vec);
            snap.reverse();
            Ok(snap.into_iter().map(|s| s.to_json()).collect())
        }
        None => Err(format!("监听器 {trimmed} 不存在或未在运行")),
    }
}

/// 运行中监听器的会话快照；若已停止则从数据库读取历史记录。
pub fn listener_sessions(state: &AppState, name: &str, limit: i64) -> Option<Vec<Value>> {
    let trimmed = name.trim();
    if let Some(h) = state.listeners.get(trimmed) {
        let mut s = snapshot_sessions(&h);
        let lim = if limit > 0 { limit as usize } else { 200 }.min(s.len());
        s.truncate(lim);
        return Some(s);
    }
    let rows = state
        .db
        .query_json(
            "SELECT session_id AS id, remote_addr AS remote, create_time AS connected_at, bytes AS bytes_in, preview, create_time AS createTime FROM biz_listener_session WHERE listener = ? ORDER BY session_id DESC LIMIT ?",
            &[json!(trimmed), json!(limit.max(1))],
        )
        .unwrap_or_default();
    if rows.is_empty() {
        None
    } else {
        Some(
            rows.into_iter()
                .map(|r| {
                    json!({
                        "id": r["id"],
                        "remote": r["remote"],
                        "remoteAddr": r["remote"],
                        "connected_at": r["connected_at"],
                        "createTime": r["createTime"],
                        "bytes_in": r["bytes_in"],
                        "bytes": r["bytes_in"],
                        "preview": r["preview"],
                        "open": false,
                    })
                })
                .collect(),
        )
    }
}

/// 全部运行中监听器的摘要列表（按名称排序）。
pub fn list_running_listeners(state: &AppState) -> Vec<Value> {
    let mut running = state.listeners.list();
    running.sort_by(|a, b| a.0.cmp(&b.0));
    running
        .iter()
        .map(|(name, h)| listener_summary_json(name, h))
        .collect()
}
