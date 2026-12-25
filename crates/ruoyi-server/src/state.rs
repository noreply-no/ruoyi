//! 服务运行态：数据库、配置、验证码、登录会话、Agent 总线与运行期锁。

use parking_lot::Mutex;
use ruoyi_core::config::AppConfig;
use ruoyi_harness::AgentBus;
use ruoyi_store::db::{Db, StoreError, decode_model};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::time::Instant;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub config: Arc<AppConfig>,
    pub captcha: Arc<CaptchaStore>,
    pub tokens: Arc<TokenStore>,
    pub bus: Arc<AgentBus>,
    pub started_at: Instant,
    pub started_time: String,
    /// 正在运行的任务 ID 集合（防止同一任务并发运行）
    pub running_tasks: Arc<Mutex<std::collections::HashSet<i64>>>,
    /// 运行计数器（供缓存监控展示）
    pub counters: Arc<Counters>,
    /// 自主任务引擎注册表（后台 planner/worker 调度）
    pub engine: Arc<EngineRegistry>,
    /// LLM 多通道池运行态（轮询 / 熔断冷却）
    pub llm_pool: Arc<LlmPoolState>,
    /// LLM 出站并发闸门（对齐 共享限速：避免并发请求打爆中转/上游返回 provider_error）
    pub llm_sem: Arc<tokio::sync::Semaphore>,
    /// MFA 二次验证挑战票据（短时有效）
    pub mfa: Arc<MfaChallenges>,
    /// MITM 记录代理运行态（CA、叶证书缓存、监听句柄）
    pub mitm: Arc<MitmState>,
    /// 回连 listener 注册表
    pub listeners: Arc<ListenerRegistry>,
    /// mihomo（Clash）子进程句柄
    pub mihomo: Arc<MihomoProc>,
    /// 遥测指标（请求计数/延迟/错误 + 可选 OTLP 导出）
    pub telemetry: Arc<crate::telemetry::Metrics>,
    /// Program Profile 限速（task_id -> 上次请求毫秒时间戳）
    pub rate_limit: Arc<Mutex<HashMap<i64, i64>>>,
    /// Program Profile 并发（task_id -> 当前在途请求数）
    pub inflight: Arc<Mutex<HashMap<i64, usize>>>,
    /// 实时日志环形缓冲（供 /business/logs/recent 与前端轮询）
    pub logs: Arc<LogRing>,
    /// MCP 启动健康检查是否已触发
    pub mcp_health_started: Arc<AtomicBool>,
    /// 宿主环境体检缓存（30 秒）
    pub hostenv_cache: Arc<Mutex<Option<(Instant, serde_json::Value)>>>,
    /// SSH 隧道子进程（egress_id -> 进程与元数据）
    pub tunnels: Arc<Mutex<HashMap<i64, TunnelEntry>>>,
    /// 对话流式输出停止标记（task_id -> cancel flag）
    pub chat_jobs: Arc<Mutex<HashMap<i64, Arc<AtomicBool>>>>,
    /// 运行期系统配置覆盖（sys_config 键值快照，设置页保存后即时更新）
    pub settings: Arc<Mutex<HashMap<String, String>>>,
    /// 漏洞情报同步取消标记
    pub vulnintel_cancel: Arc<AtomicBool>,
    /// 漏洞情报同步运行态：是否在跑 / 当前阶段 / 开始时间（unix 秒）
    pub vulnintel_running: Arc<AtomicBool>,
    pub vulnintel_phase: Arc<Mutex<String>>,
    pub vulnintel_started_at: Arc<AtomicU64>,
    /// 引擎并发队列（等待空闲槽位的任务 ID，FIFO）
    pub engine_queue: Arc<Mutex<Vec<i64>>>,
    /// 当前实例标识（任务租约 lease_owner，用于跨实例接棒恢复判定）
    pub instance_id: String,
    /// 后台调度循环是否已启动
    pub scheduler_started: Arc<AtomicBool>,
    /// 登录失败限速（key=user 或 ip:ip，value=最近失败时间戳列表）
    pub login_rl: Arc<Mutex<HashMap<String, Vec<i64>>>>,
    /// OIDC 登录 state → 过期时间戳
    pub oidc_states: Arc<Mutex<HashMap<String, i64>>>,
    /// OIDC discovery 缓存（过期时间戳, 文档）
    pub oidc_disc: Arc<Mutex<Option<(i64, serde_json::Value)>>>,
    /// stdio MCP 长连接池（跨工具调用复用子进程会话）
    pub mcp_pool: Arc<crate::mcp::McpPool>,
}

pub struct TunnelEntry {
    pub child: tokio::process::Child,
    pub meta: serde_json::Value,
}

impl AppState {
    /// 尝试占用一个任务级并发槽位；超过 `max_concurrent` 返回 false。
    pub fn try_acquire_slot(&self, task_id: i64, max_concurrent: i64) -> bool {
        if max_concurrent <= 0 {
            return true;
        }
        let mut map = self.inflight.lock();
        let cur = map.get(&task_id).copied().unwrap_or(0);
        if cur as i64 >= max_concurrent {
            return false;
        }
        map.insert(task_id, cur + 1);
        true
    }

    pub fn release_slot(&self, task_id: i64) {
        let mut map = self.inflight.lock();
        if let Some(v) = map.get_mut(&task_id) {
            if *v > 0 {
                *v -= 1;
            }
        }
    }

    pub fn new(db: Db, config: AppConfig) -> Self {
        let tier = ruoyi_babeltele::Tier::parse(&config.babeltele_tier)
            .unwrap_or(ruoyi_babeltele::Tier::L2);
        let otel_endpoint = config.otel_endpoint.clone();
        let db = Arc::new(db);
        let tokens = Arc::new(TokenStore::new(db.clone()));
        let mut settings_map: HashMap<String, String> = HashMap::new();
        if let Ok(rows) = db.query_json(
            "SELECT config_key AS k, config_value AS v FROM sys_config",
            &[],
        ) {
            for r in rows {
                if let (Some(k), Some(v)) = (r["k"].as_str(), r["v"].as_str()) {
                    settings_map.insert(k.to_string(), crate::secret::decrypt(&config, v));
                }
            }
        }
        Self {
            db: db.clone(),
            config: Arc::new(config),
            captcha: Arc::new(CaptchaStore::default()),
            tokens,
            bus: Arc::new(AgentBus::new(tier)),
            started_at: Instant::now(),
            started_time: ruoyi_core::time::now_string(),
            running_tasks: Arc::new(Mutex::new(std::collections::HashSet::new())),
            counters: Arc::new(Counters::default()),
            engine: Arc::new(EngineRegistry::new()),
            llm_pool: Arc::new(LlmPoolState::new()),
            mfa: Arc::new(MfaChallenges::default()),
            mitm: Arc::new(MitmState::new()),
            listeners: Arc::new(ListenerRegistry::default()),
            mihomo: Arc::new(MihomoProc::default()),
            telemetry: Arc::new(crate::telemetry::Metrics::new(otel_endpoint)),
            rate_limit: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            logs: {
                let ring = Arc::new(LogRing::default());
                // 启动恢复：把最近 100 条持久化日志塞回环形缓冲（重启后日志页仍有历史上下文）
                if let Ok(mut rows) = db.query_json(
                    "SELECT log_id AS id, level, target, message, create_time AS ct FROM biz_app_log ORDER BY log_id DESC LIMIT 100",
                    &[],
                ) {
                    rows.reverse();
                    let restored: Vec<(i64, String, String, String, String)> = rows
                        .iter()
                        .map(|r| {
                            (
                                r["id"].as_i64().unwrap_or(0),
                                r["level"].as_str().unwrap_or("info").to_string(),
                                r["target"].as_str().unwrap_or("").to_string(),
                                r["message"].as_str().unwrap_or("").to_string(),
                                r["ct"].as_str().unwrap_or("").to_string(),
                            )
                        })
                        .collect();
                    ring.restore(&restored);
                }
                ring
            },
            mcp_health_started: Arc::new(AtomicBool::new(false)),
            hostenv_cache: Arc::new(Mutex::new(None)),
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            chat_jobs: Arc::new(Mutex::new(HashMap::new())),
            settings: Arc::new(Mutex::new(settings_map)),
            vulnintel_cancel: Arc::new(AtomicBool::new(false)),
            vulnintel_running: Arc::new(AtomicBool::new(false)),
            vulnintel_phase: Arc::new(Mutex::new(String::new())),
            vulnintel_started_at: Arc::new(AtomicU64::new(0)),
            engine_queue: Arc::new(Mutex::new(Vec::new())),
            instance_id: format!("inst-{}", uuid::Uuid::new_v4().simple()),
            scheduler_started: Arc::new(AtomicBool::new(false)),
            login_rl: Arc::new(Mutex::new(HashMap::new())),
            oidc_states: Arc::new(Mutex::new(HashMap::new())),
            oidc_disc: Arc::new(Mutex::new(None)),
            llm_sem: Arc::new(tokio::sync::Semaphore::new(2)),
            mcp_pool: Arc::new(crate::mcp::McpPool::new()),
        }
    }
}

#[derive(Default)]
pub struct Counters {
    pub logins: AtomicU64,
    pub requests: AtomicU64,
    pub task_runs: AtomicU64,
}

/// 实时日志环形缓冲（最多 3000 条，对齐 logSink）：
/// 保留最近日志供 SSE 回放与 `/business/logs/recent`，并通过 `pending` 队列异步落库
/// 到 `biz_app_log`；重启时从库中恢复最近 100 条作为历史上下文。
#[derive(Default)]
pub struct LogRing {
    inner: Mutex<std::collections::VecDeque<serde_json::Value>>,
    pending: Mutex<std::collections::VecDeque<serde_json::Value>>,
    seq: AtomicU64,
}

impl LogRing {
    pub const CAP: usize = 3000;

    fn build_entry(
        seq: u64,
        level: &str,
        target: &str,
        message: &str,
        db_id: i64,
    ) -> serde_json::Value {
        let now = ruoyi_core::time::now_string();
        // 响应/日志中不得出现 GitHub Actions 运行器绝对路径
        let message = crate::redact::sanitize_text(message);
        // tag 优先取 target（task:1 → task-1），target 为空时尝试消息前缀 [tag]
        let tag = if target.trim().is_empty() {
            message
                .strip_prefix('[')
                .and_then(|r| r.split_once(']'))
                .map(|(t, _)| t.trim().to_string())
                .unwrap_or_default()
        } else {
            target.trim().replace(':', "-")
        };
        serde_json::json!({
            "seq": seq,
            "dbId": db_id,
            "level": level,
            "target": target,
            "tag": tag,
            "message": message,
            "text": message,
            "time": now,
            "ts": now,
        })
    }

    pub fn push(&self, level: &str, target: &str, message: &str) {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let entry = Self::build_entry(seq, level, target, message, 0);
        {
            let mut q = self.inner.lock();
            q.push_back(entry.clone());
            while q.len() > Self::CAP {
                q.pop_front();
            }
        }
        let mut p = self.pending.lock();
        p.push_back(entry);
        while p.len() > 4000 {
            p.pop_front();
        }
    }

    /// 启动时从 `biz_app_log` 恢复最近日志（rows 为按时间升序的 (log_id, level, target, message, create_time)）。
    pub fn restore(&self, rows: &[(i64, String, String, String, String)]) {
        let mut q = self.inner.lock();
        for (log_id, level, target, message, _ctime) in rows {
            let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let entry = Self::build_entry(seq, level, target, message, *log_id);
            q.push_back(entry);
        }
        while q.len() > Self::CAP {
            q.pop_front();
        }
    }

    /// 回填落库后的 db_id（供历史分页游标使用）。
    pub fn set_db_id(&self, seq: u64, db_id: i64) {
        let mut q = self.inner.lock();
        for v in q.iter_mut().rev() {
            if v["seq"].as_u64() == Some(seq) {
                v["dbId"] = serde_json::json!(db_id);
                break;
            }
        }
    }

    /// 取出最多 `max` 条尚未落库的日志（供调度循环批量持久化）。
    pub fn drain_pending(&self, max: usize) -> Vec<serde_json::Value> {
        let mut p = self.pending.lock();
        let n = p.len().min(max);
        p.drain(..n).collect()
    }
    pub fn pending_len(&self) -> usize {
        self.pending.lock().len()
    }
    pub fn list(&self, since: u64, limit: usize) -> Vec<serde_json::Value> {
        let q = self.inner.lock();
        let mut out: Vec<serde_json::Value> = q
            .iter()
            .filter(|v| v["seq"].as_u64().unwrap_or(0) > since)
            .cloned()
            .collect();
        if out.len() > limit {
            out = out.split_off(out.len() - limit);
        }
        out
    }
    pub fn last_seq(&self) -> u64 {
        self.seq.load(std::sync::atomic::Ordering::SeqCst)
    }
}

// ==================== MITM 记录代理运行态 ====================

pub struct RunningProxy {
    pub addr: String,
    pub stop: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct MitmState {
    pub ca_pem: Mutex<Option<String>>,
    pub ca_key_pem: Mutex<Option<String>>,
    /// host -> (leaf_cert_pem, leaf_key_pem)
    pub leaf_cache: Mutex<HashMap<String, (String, String)>>,
    pub running: Mutex<Option<RunningProxy>>,
}

impl MitmState {
    pub fn new() -> Self {
        Self::default()
    }
}

// ==================== 回连 listener 注册表 ====================

/// 单个回连会话的实时记录（preview_bytes 上限 64KB，防数据泵灌爆内存）。
#[derive(Clone, Debug)]
pub struct ListenerSessionRecord {
    pub id: String,
    pub remote: String,
    pub connected_at: String,
    pub last_active: String,
    pub bytes_in: u64,
    pub preview_bytes: Vec<u8>,
    pub open: bool,
}

impl ListenerSessionRecord {
    pub fn to_json(&self) -> serde_json::Value {
        let preview = String::from_utf8_lossy(&self.preview_bytes).to_string();
        serde_json::json!({
            "id": self.id,
            "remote": self.remote,
            "connected_at": self.connected_at,
            "last_active": self.last_active,
            "bytes_in": self.bytes_in,
            "preview": preview,
            "open": self.open,
            // 兼容 ruoyi 既有 camelCase 字段
            "sessionId": self.id,
            "remoteAddr": self.remote,
            "bytes": self.bytes_in,
            "createTime": self.connected_at,
        })
    }
}

#[derive(Clone)]
pub struct ListenerHandle {
    pub port: u16,
    pub stop: Arc<AtomicBool>,
    /// 关闭通知（停止监听器时立即唤醒 accept 与各会话读任务释放连接）
    pub cancel: tokio::sync::watch::Sender<bool>,
    /// accept 循环 JoinHandle：停止时先 abort 并 await，确保监听 socket 同步关闭后再返回。
    pub accept_task: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    pub started_at: String,
    /// direct | manual | ssh
    pub mode: String,
    /// 解析后的回连地址字符串（兼容字段）
    pub callback: String,
    /// 结构化回连参数 { mode, lhost, lport, via }
    pub connect_back: serde_json::Value,
    pub sessions: Arc<Mutex<Vec<ListenerSessionRecord>>>,
}

#[derive(Default)]
pub struct ListenerRegistry {
    inner: Mutex<HashMap<String, ListenerHandle>>,
}

impl ListenerRegistry {
    pub fn insert(&self, name: &str, handle: ListenerHandle) {
        self.inner.lock().insert(name.to_string(), handle);
    }
    pub fn get(&self, name: &str) -> Option<ListenerHandle> {
        self.inner.lock().get(name).cloned()
    }
    pub fn remove(&self, name: &str) -> Option<ListenerHandle> {
        self.inner.lock().remove(name)
    }
    pub fn list(&self) -> Vec<(String, ListenerHandle)> {
        self.inner
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

// ==================== mihomo 子进程 ====================

#[derive(Default)]
pub struct MihomoProc {
    pub child: Mutex<Option<tokio::process::Child>>,
}

// ==================== 自主任务引擎注册表 ====================

/// 单个任务的后台运行控制句柄。
#[derive(Clone)]
pub struct EngineHandle {
    pub stop: Arc<AtomicBool>,
    pub pause: Arc<AtomicBool>,
    pub phase: Arc<Mutex<String>>,
}

#[derive(Default)]
pub struct EngineRegistry {
    inner: Mutex<HashMap<i64, EngineHandle>>,
}

impl EngineRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 尝试启动任务：若该任务已在运行则返回错误。
    pub fn try_start(&self, task_id: i64) -> Result<EngineHandle, String> {
        let mut map = self.inner.lock();
        // 清理已结束（stop 被置位且不在运行）的句柄由引擎结束时 remove；这里直接判断存在性
        if map.contains_key(&task_id) {
            return Err("任务引擎已在运行中".into());
        }
        let handle = EngineHandle {
            stop: Arc::new(AtomicBool::new(false)),
            pause: Arc::new(AtomicBool::new(false)),
            phase: Arc::new(Mutex::new("starting".into())),
        };
        map.insert(task_id, handle.clone());
        Ok(handle)
    }

    pub fn get(&self, task_id: i64) -> Option<EngineHandle> {
        self.inner.lock().get(&task_id).cloned()
    }

    pub fn remove(&self, task_id: i64) {
        self.inner.lock().remove(&task_id);
    }

    pub fn running_count(&self) -> usize {
        self.inner.lock().len()
    }

    pub fn running_ids(&self) -> Vec<i64> {
        self.inner.lock().keys().copied().collect()
    }

    pub fn stop(&self, task_id: i64) -> bool {
        if let Some(h) = self.inner.lock().get(&task_id) {
            h.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            h.pause.store(false, std::sync::atomic::Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    pub fn set_pause(&self, task_id: i64, paused: bool) -> bool {
        if let Some(h) = self.inner.lock().get(&task_id) {
            h.pause.store(paused, std::sync::atomic::Ordering::SeqCst);
            true
        } else {
            false
        }
    }
}

// ==================== LLM 多通道池运行态 ====================

/// 单通道健康状态（对齐原版 llmpool：确定性硬错误立即熔断，瞬时错误连续 3 次熔断，
/// 冷却阶梯 1 分钟 → 5 分钟 → 30 分钟）。
#[derive(Default, Clone, Debug)]
pub struct LlmProfileHealth {
    /// 连续瞬时失败次数（硬错误会立即计入熔断，不累积在这里）
    pub fails: u32,
    /// 累计熔断次数（决定冷却阶梯）
    pub trips: u32,
    /// 冷却截止时间戳（Unix 秒，0=未冷却）
    pub open_until: i64,
    pub last_error: String,
    pub last_at: i64,
}

impl LlmProfileHealth {
    pub fn is_open(&self, now: i64) -> bool {
        self.open_until > now
    }
}

/// 熔断冷却阶梯（秒）：第 1 次 1 分钟，第 2 次 5 分钟，之后 30 分钟。
pub fn llm_cooldown_ladder(trips: u32) -> i64 {
    match trips {
        0 | 1 => 60,
        2 => 300,
        _ => 1800,
    }
}

#[derive(Default)]
pub struct LlmPoolState {
    pub rr: AtomicUsize,
    /// profile_id -> 健康状态
    pub fail: Mutex<HashMap<i64, LlmProfileHealth>>,
}

impl LlmPoolState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn next_start(&self, len: usize) -> usize {
        if len == 0 {
            0
        } else {
            self.rr.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % len
        }
    }
    pub fn is_cooling(&self, profile_id: i64) -> bool {
        let map = self.fail.lock();
        map.get(&profile_id)
            .map(|h| h.is_open(ruoyi_core::time::now_ts()))
            .unwrap_or(false)
    }
    /// 冷却剩余秒数（0=未冷却）。
    pub fn cooldown_secs(&self, profile_id: i64) -> i64 {
        let now = ruoyi_core::time::now_ts();
        let map = self.fail.lock();
        map.get(&profile_id)
            .map(|h| (h.open_until - now).max(0))
            .unwrap_or(0)
    }
    /// 读取健康快照（供通道池状态接口展示）。
    pub fn health(&self, profile_id: i64) -> LlmProfileHealth {
        self.fail
            .lock()
            .get(&profile_id)
            .cloned()
            .unwrap_or_default()
    }
    pub fn record_success(&self, profile_id: i64) {
        self.fail.lock().remove(&profile_id);
    }
    /// 记录一次失败；返回本次触发的冷却秒数（未熔断返回 None）。
    /// `hard=true`：认证/权限/额度等确定性硬错误，首次即熔断；
    /// `hard=false`：超时/5xx/限流等瞬时错误，连续 3 次才熔断。
    pub fn record_failure(&self, profile_id: i64, hard: bool, err: &str) -> Option<i64> {
        let now = ruoyi_core::time::now_ts();
        let mut map = self.fail.lock();
        let entry = map.entry(profile_id).or_default();
        entry.last_error = err.chars().take(300).collect();
        entry.last_at = now;
        if entry.open_until <= now {
            entry.open_until = 0;
        }
        entry.fails += 1;
        if hard || entry.fails >= 3 {
            entry.trips += 1;
            let secs = llm_cooldown_ladder(entry.trips);
            entry.open_until = now + secs;
            entry.fails = 0;
            return Some(secs);
        }
        None
    }
    pub fn reset(&self) {
        self.fail.lock().clear();
        self.rr.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

// ==================== MFA 挑战票据 ====================

#[derive(Default)]
pub struct MfaChallenges {
    inner: Mutex<HashMap<String, (i64, i64)>>,
}

impl MfaChallenges {
    pub fn issue(&self, user_id: i64) -> String {
        let token = format!("mfa-{}", uuid::Uuid::new_v4().simple());
        let expire = ruoyi_core::time::now_ts() + 300;
        self.inner.lock().insert(token.clone(), (user_id, expire));
        token
    }
    pub fn take(&self, token: &str) -> Option<i64> {
        let now = ruoyi_core::time::now_ts();
        let mut map = self.inner.lock();
        map.retain(|_, (_, exp)| *exp > now);
        map.remove(token).map(|(uid, _)| uid)
    }
}

/// 图形验证码存储：uuid -> (code, expire_ts)。
#[derive(Default)]
pub struct CaptchaStore {
    inner: Mutex<HashMap<String, (String, i64)>>,
}

impl CaptchaStore {
    pub fn issue(&self, code: &str) -> String {
        let uuid = uuid::Uuid::new_v4().simple().to_string();
        let expire = ruoyi_core::time::now_ts() + 300;
        self.inner
            .lock()
            .insert(uuid.clone(), (code.to_string(), expire));
        uuid
    }

    pub fn verify(&self, uuid: &str, code: &str) -> bool {
        let now = ruoyi_core::time::now_ts();
        let mut map = self.inner.lock();
        map.retain(|_, (_, exp)| *exp > now);
        match map.remove(uuid.trim()) {
            Some((expected, exp)) if exp > now => expected.eq_ignore_ascii_case(code.trim()),
            _ => false,
        }
    }

    pub fn keys(&self) -> Vec<String> {
        let now = ruoyi_core::time::now_ts();
        let mut map = self.inner.lock();
        map.retain(|_, (_, exp)| *exp > now);
        map.keys().cloned().collect()
    }

    pub fn value(&self, key: &str) -> Option<String> {
        self.inner.lock().get(key).map(|(c, _)| c.clone())
    }

    pub fn clear(&self) {
        self.inner.lock().clear();
    }

    pub fn remove(&self, key: &str) -> bool {
        self.inner.lock().remove(key).is_some()
    }
}

/// 登录会话信息（对应若依 `login_tokens:<tokenId>` 缓存）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub token_id: String,
    pub user_id: i64,
    pub user_name: String,
    pub nick_name: String,
    pub dept_id: i64,
    pub dept_name: String,
    pub ipaddr: String,
    pub login_location: String,
    pub browser: String,
    pub os: String,
    pub login_time: String,
    pub expire_at: i64,
    #[serde(skip_serializing)]
    pub token: String,
}

/// 登录会话存储：落 PostgreSQL `sys_session` 表，后端在 GitHub Actions 接棒/重启后
/// 前端持有的 JWT 仍然有效（无需重新登录）。
pub struct TokenStore {
    db: Arc<Db>,
}

const SESSION_COLS: &str = "token_id AS tokenId, user_id AS userId, user_name AS userName, nick_name AS nickName, dept_id AS deptId, dept_name AS deptName, ipaddr, login_location AS loginLocation, browser, os, login_time AS loginTime, expire_at AS expireAt, token";

impl TokenStore {
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    pub fn insert(&self, session: SessionInfo) -> Result<(), StoreError> {
        // 同一 token_id 覆盖写入
        let _ = self.db.delete_where(
            "sys_session",
            "token_id = ?",
            &[serde_json::json!(session.token_id)],
        );
        self.db.insert(
            "sys_session",
            &[
                ("token_id", serde_json::json!(session.token_id)),
                ("user_id", serde_json::json!(session.user_id)),
                ("user_name", serde_json::json!(session.user_name)),
                ("nick_name", serde_json::json!(session.nick_name)),
                ("dept_id", serde_json::json!(session.dept_id)),
                ("dept_name", serde_json::json!(session.dept_name)),
                ("ipaddr", serde_json::json!(session.ipaddr)),
                ("login_location", serde_json::json!(session.login_location)),
                ("browser", serde_json::json!(session.browser)),
                ("os", serde_json::json!(session.os)),
                ("login_time", serde_json::json!(session.login_time)),
                ("expire_at", serde_json::json!(session.expire_at)),
                ("token", serde_json::json!(session.token)),
            ],
        )?;
        Ok(())
    }

    fn decode(row: serde_json::Value) -> Option<SessionInfo> {
        decode_model::<SessionInfo>(row, &[]).ok()
    }

    pub fn get(&self, token_id: &str) -> Option<SessionInfo> {
        let now = ruoyi_core::time::now_ts();
        let _ = self
            .db
            .delete_where("sys_session", "expire_at <= ?", &[serde_json::json!(now)]);
        let row = self
            .db
            .query_one(
                &format!(
                    "SELECT {SESSION_COLS} FROM sys_session WHERE token_id = ? AND expire_at > ?"
                ),
                &[serde_json::json!(token_id), serde_json::json!(now)],
            )
            .ok()
            .flatten()?;
        Self::decode(row)
    }

    pub fn remove(&self, token_id: &str) -> Option<SessionInfo> {
        let existing = self.get(token_id);
        let _ = self.db.delete_where(
            "sys_session",
            "token_id = ?",
            &[serde_json::json!(token_id)],
        );
        existing
    }

    pub fn remove_by_user(&self, user_id: i64) -> usize {
        let n = self
            .db
            .query_i64(
                "SELECT COUNT(*) FROM sys_session WHERE user_id = ?",
                &[serde_json::json!(user_id)],
            )
            .unwrap_or(0) as usize;
        let _ = self
            .db
            .delete_where("sys_session", "user_id = ?", &[serde_json::json!(user_id)]);
        n
    }

    pub fn list(&self) -> Vec<SessionInfo> {
        let now = ruoyi_core::time::now_ts();
        let _ = self
            .db
            .delete_where("sys_session", "expire_at <= ?", &[serde_json::json!(now)]);
        let rows = self
            .db
            .query_json(&format!("SELECT {SESSION_COLS} FROM sys_session WHERE expire_at > ? ORDER BY login_time DESC"), &[serde_json::json!(now)])
            .unwrap_or_default();
        rows.into_iter().filter_map(Self::decode).collect()
    }

    pub fn keys(&self) -> Vec<String> {
        self.list().into_iter().map(|s| s.token_id).collect()
    }

    pub fn clean_expired(&self) -> usize {
        let now = ruoyi_core::time::now_ts();
        let n = self
            .db
            .query_i64(
                "SELECT COUNT(*) FROM sys_session WHERE expire_at <= ?",
                &[serde_json::json!(now)],
            )
            .unwrap_or(0) as usize;
        let _ = self
            .db
            .delete_where("sys_session", "expire_at <= ?", &[serde_json::json!(now)]);
        n
    }

    pub fn clear(&self) -> usize {
        let n = self.db.count("sys_session", "", &[]).unwrap_or(0) as usize;
        let _ = self.db.delete_where("sys_session", "1=1", &[]);
        n
    }
}
