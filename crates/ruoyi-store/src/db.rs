//! PostgreSQL 访问层（外部远程数据库）。
//!
//! 设计目标：让 GitHub Actions 这类无状态、会「接棒」的运行环境把全部业务数据落在远程
//! PostgreSQL 中，本地不保存任何状态。特性：
//! - **专用数据库工作线程**：同步 `postgres` 驱动内部会创建 tokio 运行时，不能直接在
//!   axum/tokio 运行时线程里调用；所有数据库操作通过通道投递到独立 OS 线程执行，调用方
//!   阻塞等待结果（对上层保持同步 API，axum handler / CLI / 测试均可直接调用）；
//! - 自动重连：远程数据库空闲断连后，工作线程在下一次操作自动重连并重试一次；
//! - 业务 SQL 继续使用 `?` 占位符与 camelCase 别名，由 [`pg_sql`] 自动改写为 `$n` 与
//!   带双引号的别名（PostgreSQL 未加引号的标识符会被折叠为小写）；
//! - 通用 CRUD 使用 `RETURNING <pk>` 取回自增主键；
//! - `init_schema` 幂等建表，`seed_all` 幂等写入种子并重置序列。

use bytes::BytesMut;
use native_tls::TlsConnector;
use postgres::types::{IsNull, ToSql, Type, to_sql_checked};
use postgres::{Client, NoTls, Row};
use postgres_native_tls::MakeTlsConnector;
use serde_json::{Map, Value, json};
use std::any::Any;
use std::error::Error;
use std::sync::mpsc::{SyncSender, sync_channel};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("postgres error: {0}")]
    Postgres(#[from] postgres::Error),
    #[error("tls error: {0}")]
    Tls(#[from] native_tls::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Other(String),
}

/// 统一参数包装：JSON 值 -> PostgreSQL 参数（布尔以 0/1 存入 BIGINT 列）。
#[derive(Debug, Clone)]
pub struct SqlParam(pub Value);

impl ToSql for SqlParam {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
        match &self.0 {
            Value::Null => Ok(IsNull::Yes),
            Value::Bool(b) => match ty.name() {
                "text" | "varchar" | "bpchar" | "name" | "unknown" => b.to_string().to_sql(ty, out),
                _ => (*b as i64).to_sql(ty, out),
            },
            Value::Number(n) => match ty.name() {
                "text" | "varchar" | "bpchar" | "name" | "unknown" => n.to_string().to_sql(ty, out),
                "float4" => (n.as_f64().unwrap_or(0.0) as f32).to_sql(ty, out),
                "float8" | "numeric" => n.as_f64().unwrap_or(0.0).to_sql(ty, out),
                _ => {
                    if let Some(i) = n.as_i64() {
                        i.to_sql(ty, out)
                    } else {
                        n.as_f64().unwrap_or(0.0).to_sql(ty, out)
                    }
                }
            },
            Value::String(s) => s.to_sql(ty, out),
            other => other.to_string().to_sql(ty, out),
        }
    }
    fn accepts(_ty: &Type) -> bool {
        true
    }
    to_sql_checked!();
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_sql_type_keyword(ident: &str) -> bool {
    matches!(
        ident.to_ascii_uppercase().as_str(),
        "BIGINT"
            | "INTEGER"
            | "INT"
            | "SMALLINT"
            | "TEXT"
            | "VARCHAR"
            | "CHAR"
            | "DOUBLE"
            | "PRECISION"
            | "NUMERIC"
            | "DECIMAL"
            | "REAL"
            | "BOOLEAN"
            | "BOOL"
            | "TIMESTAMP"
            | "DATE"
            | "JSON"
            | "JSONB"
            | "BYTEA"
    )
}

/// 将业务 SQL 改写为 PostgreSQL 方言：
/// 1. `?` 占位符（字符串字面量之外）依次替换为 `$1, $2, ...`；
/// 2. `AS camelCaseAlias` 改写为 `AS "camelCaseAlias"`（PostgreSQL 未加引号会转小写）。
pub fn pg_sql(sql: &str) -> String {
    // 第一步：? -> $n
    let mut step1 = String::with_capacity(sql.len() + 16);
    let mut n = 0usize;
    let mut in_str = false;
    for ch in sql.chars() {
        if ch == '\'' {
            in_str = !in_str;
            step1.push(ch);
        } else if ch == '?' && !in_str {
            n += 1;
            step1.push_str(&format!("${n}"));
        } else {
            step1.push(ch);
        }
    }
    // 第二步：camelCase 别名加双引号
    let chars: Vec<char> = step1.chars().collect();
    let mut out = String::with_capacity(step1.len() + 16);
    let mut i = 0usize;
    let mut in_str = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            in_str = !in_str;
            out.push(c);
            i += 1;
            continue;
        }
        if !in_str
            && (c == 'A' || c == 'a')
            && i + 1 < chars.len()
            && (chars[i + 1] == 'S' || chars[i + 1] == 's')
            && (i == 0 || !is_ident_char(chars[i - 1]))
            && (i + 2 >= chars.len() || !is_ident_char(chars[i + 2]))
        {
            let mut j = i + 2;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            let start = j;
            while j < chars.len() && is_ident_char(chars[j]) {
                j += 1;
            }
            if j > start {
                let ident: String = chars[start..j].iter().collect();
                if ident.chars().any(|x| x.is_ascii_uppercase()) && !is_sql_type_keyword(&ident) {
                    out.extend(&chars[i..start]);
                    out.push('"');
                    out.push_str(&ident);
                    out.push('"');
                    i = j;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// 表 -> 自增主键列（用于 `INSERT ... RETURNING`）。复合主键表返回 None。
pub fn pk_of(table: &str) -> Option<&'static str> {
    Some(match table {
        "sys_dept" => "dept_id",
        "sys_user" => "user_id",
        "sys_role" => "role_id",
        "sys_menu" => "menu_id",
        "sys_post" => "post_id",
        "sys_dict_type" => "dict_id",
        "sys_dict_data" => "dict_code",
        "sys_config" => "config_id",
        "sys_notice" => "notice_id",
        "sys_oper_log" => "oper_id",
        "sys_logininfor" => "info_id",
        "sys_job" => "job_id",
        "sys_gen_table" => "table_id",
        "biz_task" => "task_id",
        "biz_goal" => "goal_id",
        "biz_intent" => "intent_id",
        "biz_asset" => "asset_id",
        "biz_finding" => "finding_id",
        "biz_evidence" => "evidence_id",
        "biz_scope" => "scope_id",
        "biz_scope_violation" => "violation_id",
        "biz_intercept_rule" => "rule_id",
        "biz_asset_intercept_rule" => "rule_id",
        "biz_task_category" => "category_id",
        "biz_agent" => "agent_id",
        "biz_llm_profile" => "profile_id",
        "biz_conversation" => "conversation_id",
        "biz_conversation_message" => "message_id",
        "biz_harness_run" => "run_id",
        "biz_report" => "report_id",
        "biz_babel_message" => "message_id",
        "biz_token_usage" => "usage_id",
        "biz_artifact" => "artifact_id",
        "biz_traffic" => "traffic_id",
        "biz_finding_traffic" => "binding_id",
        "biz_intercept_pending" => "pending_id",
        "biz_credential" => "credential_id",
        "biz_constraint" => "constraint_id",
        "biz_program_profile" => "profile_id",
        "biz_company" => "company_id",
        "biz_company_scope" => "scope_id",
        "biz_task_template" => "template_id",
        "biz_activity" => "activity_id",
        "biz_finding_retest" => "retest_id",
        "biz_llm_call" => "call_id",
        "biz_skill" => "skill_id",
        "biz_mcp_server" => "server_id",
        "biz_custom_tool" => "tool_id",
        "biz_notify_channel" => "channel_id",
        "biz_notify_delivery" => "delivery_id",
        "biz_app_log" => "log_id",
        "biz_vuln_intel" => "intel_id",
        "biz_knowledge" => "knowledge_id",
        "biz_proxy" => "proxy_id",
        "biz_egress_ssh" => "egress_id",
        "biz_listener_session" => "session_id",
        "biz_c2_listener" => "listener_id",
        "biz_c2_session" => "session_id",
        "biz_c2_task" => "task_id",
        "biz_payload_build" => "build_id",
        "biz_oast_hit" => "hit_id",
        "biz_tls_cert" => "cert_id",
        "biz_host_job" => "job_id",
        "biz_update_history" => "update_id",
        "biz_graph_node" => "node_id",
        "biz_graph_edge" => "edge_id",
        "biz_task_hint" => "hint_id",
        "biz_tool_audit" => "audit_id",
        "biz_lateral_event" => "event_id",
        "biz_task_job" => "job_id",
        "biz_asset_quarantine" => "quarantine_id",
        "biz_task_relation" => "relation_id",
        "biz_report_version" => "version_id",
        "biz_cleanup_log" => "cleanup_id",
        "biz_webshell" => "webshell_id",
        "biz_side_question" => "question_id",
        "biz_agent_trigger" => "trigger_id",
        "biz_agent_prompt_version" => "version_id",
        "biz_skill_usage" => "usage_id",
        "biz_webshell_audit" => "audit_id",
        "biz_nuclei_template" => "template_id",
        "biz_kb_retrieval_log" => "log_id",
        "sys_api_token" => "token_id",
        "biz_config_audit" => "audit_id",
        _ => return None,
    })
}

/// 所有带自增序列的表（种子写入显式 ID 后需要重置序列）。
pub const SERIAL_TABLES: &[(&str, &str)] = &[
    ("sys_dept", "dept_id"),
    ("sys_user", "user_id"),
    ("sys_role", "role_id"),
    ("sys_menu", "menu_id"),
    ("sys_post", "post_id"),
    ("sys_dict_type", "dict_id"),
    ("sys_dict_data", "dict_code"),
    ("sys_config", "config_id"),
    ("sys_notice", "notice_id"),
    ("sys_oper_log", "oper_id"),
    ("sys_logininfor", "info_id"),
    ("sys_job", "job_id"),
    ("sys_gen_table", "table_id"),
    ("biz_task", "task_id"),
    ("biz_goal", "goal_id"),
    ("biz_intent", "intent_id"),
    ("biz_asset", "asset_id"),
    ("biz_finding", "finding_id"),
    ("biz_evidence", "evidence_id"),
    ("biz_scope", "scope_id"),
    ("biz_scope_violation", "violation_id"),
    ("biz_intercept_rule", "rule_id"),
    ("biz_agent", "agent_id"),
    ("biz_llm_profile", "profile_id"),
    ("biz_conversation", "conversation_id"),
    ("biz_conversation_message", "message_id"),
    ("biz_harness_run", "run_id"),
    ("biz_report", "report_id"),
    ("biz_babel_message", "message_id"),
    ("biz_token_usage", "usage_id"),
    ("biz_artifact", "artifact_id"),
    ("biz_traffic", "traffic_id"),
    ("biz_finding_traffic", "binding_id"),
    ("biz_intercept_pending", "pending_id"),
    ("biz_credential", "credential_id"),
    ("biz_constraint", "constraint_id"),
    ("biz_program_profile", "profile_id"),
    ("biz_company", "company_id"),
    ("biz_company_scope", "scope_id"),
    ("biz_task_template", "template_id"),
    ("biz_activity", "activity_id"),
    ("biz_finding_retest", "retest_id"),
    ("biz_llm_call", "call_id"),
    ("biz_skill", "skill_id"),
    ("biz_mcp_server", "server_id"),
    ("biz_custom_tool", "tool_id"),
    ("biz_notify_channel", "channel_id"),
    ("biz_notify_delivery", "delivery_id"),
    ("biz_app_log", "log_id"),
    ("biz_vuln_intel", "intel_id"),
    ("biz_knowledge", "knowledge_id"),
    ("biz_proxy", "proxy_id"),
    ("biz_egress_ssh", "egress_id"),
    ("biz_listener_session", "session_id"),
    ("biz_c2_listener", "listener_id"),
    ("biz_c2_session", "session_id"),
    ("biz_c2_task", "task_id"),
    ("biz_payload_build", "build_id"),
    ("biz_oast_hit", "hit_id"),
    ("biz_tls_cert", "cert_id"),
    ("biz_host_job", "job_id"),
    ("biz_update_history", "update_id"),
    ("biz_graph_node", "node_id"),
    ("biz_graph_edge", "edge_id"),
    ("biz_task_hint", "hint_id"),
    ("biz_tool_audit", "audit_id"),
    ("biz_lateral_event", "event_id"),
    ("biz_task_job", "job_id"),
    ("biz_asset_quarantine", "quarantine_id"),
    ("biz_task_relation", "relation_id"),
    ("biz_report_version", "version_id"),
    ("biz_cleanup_log", "cleanup_id"),
    ("biz_webshell", "webshell_id"),
    ("biz_side_question", "question_id"),
    ("biz_agent_trigger", "trigger_id"),
    ("biz_agent_prompt_version", "version_id"),
    ("biz_skill_usage", "usage_id"),
    ("biz_webshell_audit", "audit_id"),
    ("biz_nuclei_template", "template_id"),
    ("biz_kb_retrieval_log", "log_id"),
    ("sys_api_token", "token_id"),
    ("biz_config_audit", "audit_id"),
];

type DbResult = Result<Box<dyn Any + Send>, StoreError>;
type DbFunc = Box<dyn Fn(&mut Client) -> DbResult + Send + 'static>;

struct DbJob {
    func: DbFunc,
    reply: SyncSender<DbResult>,
}

/// PostgreSQL 数据库句柄（线程安全，可在 tokio 运行时内直接调用）。
///
/// 内部为小型连接池：默认 4 个专用工作线程（各持一条 PostgreSQL 连接），按轮询投递任务，
/// 可用环境变量 `RUOYI_DB_POOL_SIZE`（1..16）调整；单条 SQL 仍为自动提交、无跨语句事务。
pub struct Db {
    senders: Vec<SyncSender<DbJob>>,
    next: std::sync::atomic::AtomicUsize,
}

impl Db {
    /// 连接 PostgreSQL 并执行幂等建表。
    pub fn connect(dsn: &str) -> Result<Self, StoreError> {
        Self::connect_with_ssl(dsn, false)
    }

    /// 连接 PostgreSQL（可跳过 TLS 证书校验，供自签证书环境使用）。
    pub fn connect_with_ssl(dsn: &str, ssl_accept_invalid: bool) -> Result<Self, StoreError> {
        let pool = std::env::var("RUOYI_DB_POOL_SIZE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4)
            .clamp(1, 16);
        let mut senders = Vec::with_capacity(pool);
        for i in 0..pool {
            let (job_tx, job_rx) = sync_channel::<DbJob>(64);
            let dsn_owned = dsn.to_string();
            std::thread::Builder::new()
                .name(format!("ruoyi-pg-{i}"))
                .spawn(move || db_worker(dsn_owned, ssl_accept_invalid, job_rx))
                .map_err(|e| StoreError::Other(format!("启动数据库工作线程失败: {e}")))?;
            senders.push(job_tx);
        }
        let db = Self {
            senders,
            next: std::sync::atomic::AtomicUsize::new(0),
        };
        db.init_schema()?;
        Ok(db)
    }

    fn open_client(dsn: &str, accept_invalid: bool) -> Result<Client, StoreError> {
        let lower = dsn.to_lowercase();
        let use_tls = !lower.contains("sslmode=disable");
        if use_tls {
            let mut builder = TlsConnector::builder();
            if accept_invalid {
                builder.danger_accept_invalid_certs(true);
                builder.danger_accept_invalid_hostnames(true);
            }
            let connector = MakeTlsConnector::new(builder.build()?);
            Ok(Client::connect(dsn, connector)?)
        } else {
            Ok(Client::connect(dsn, NoTls)?)
        }
    }

    /// 把闭包投递到数据库工作线程执行，并阻塞等待结果。
    fn run_job<T: Send + 'static>(
        &self,
        func: impl Fn(&mut Client) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (reply_tx, reply_rx) = sync_channel::<DbResult>(1);
        let job = DbJob {
            func: Box::new(move |client| {
                let value = func(client)?;
                Ok(Box::new(value) as Box<dyn Any + Send>)
            }),
            reply: reply_tx,
        };
        {
            let idx =
                self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.senders.len();
            self.senders[idx]
                .send(job)
                .map_err(|_| StoreError::Other("数据库工作线程已退出".into()))?;
        }
        let boxed = reply_rx
            .recv()
            .map_err(|_| StoreError::Other("数据库工作线程无响应".into()))??;
        boxed
            .downcast::<T>()
            .map(|v| *v)
            .map_err(|_| StoreError::Other("数据库返回类型转换失败".into()))
    }

    pub fn init_schema(&self) -> Result<(), StoreError> {
        self.execute_batch(crate::schema::SCHEMA_SQL)?;
        self.execute_batch(crate::schema::MIGRATIONS_SQL)
    }

    /// 测试用：重建 public schema（会清空所有表）。
    pub fn reset_schema(&self) -> Result<(), StoreError> {
        self.execute_batch("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;")?;
        self.init_schema()
    }

    pub fn execute(&self, sql: &str, params: &[Value]) -> Result<u64, StoreError> {
        let sql = pg_sql(sql);
        let ps: Vec<SqlParam> = params.iter().cloned().map(SqlParam).collect();
        self.run_job(move |c| {
            let refs: Vec<&(dyn ToSql + Sync)> =
                ps.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            Ok(c.execute(sql.as_str(), &refs)?)
        })
    }

    pub fn execute_batch(&self, sql: &str) -> Result<(), StoreError> {
        let sql = sql.to_string();
        self.run_job(move |c| {
            c.batch_execute(&sql)?;
            Ok(())
        })
    }

    pub fn query_json(&self, sql: &str, params: &[Value]) -> Result<Vec<Value>, StoreError> {
        let sql = pg_sql(sql);
        let ps: Vec<SqlParam> = params.iter().cloned().map(SqlParam).collect();
        self.run_job(move |c| {
            let refs: Vec<&(dyn ToSql + Sync)> =
                ps.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            let rows = c.query(sql.as_str(), &refs)?;
            Ok(rows.iter().map(row_to_json).collect())
        })
    }

    pub fn query_one(&self, sql: &str, params: &[Value]) -> Result<Option<Value>, StoreError> {
        Ok(self.query_json(sql, params)?.into_iter().next())
    }

    pub fn query_i64(&self, sql: &str, params: &[Value]) -> Result<i64, StoreError> {
        let sql = pg_sql(sql);
        let ps: Vec<SqlParam> = params.iter().cloned().map(SqlParam).collect();
        self.run_job(move |c| {
            let refs: Vec<&(dyn ToSql + Sync)> =
                ps.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            let row = c.query_one(sql.as_str(), &refs)?;
            Ok(scalar_i64(&row, 0))
        })
    }

    pub fn query_f64(&self, sql: &str, params: &[Value]) -> Result<f64, StoreError> {
        let sql = pg_sql(sql);
        let ps: Vec<SqlParam> = params.iter().cloned().map(SqlParam).collect();
        self.run_job(move |c| {
            let refs: Vec<&(dyn ToSql + Sync)> =
                ps.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            let row = c.query_one(sql.as_str(), &refs)?;
            Ok(scalar_f64(&row, 0))
        })
    }

    pub fn count(&self, table: &str, where_sql: &str, params: &[Value]) -> Result<i64, StoreError> {
        let sql = if where_sql.trim().is_empty() {
            format!("SELECT COUNT(*) FROM {table}")
        } else {
            format!("SELECT COUNT(*) FROM {table} WHERE {where_sql}")
        };
        self.query_i64(&sql, params)
    }

    /// 通用插入，返回自增主键（复合主键表返回 0）。
    pub fn insert(&self, table: &str, cols: &[(&str, Value)]) -> Result<i64, StoreError> {
        let names: Vec<String> = cols.iter().map(|(c, _)| (*c).to_string()).collect();
        let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("${i}")).collect();
        let pk = pk_of(table).map(|s| s.to_string());
        let mut sql = format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            names.join(", "),
            placeholders.join(", ")
        );
        if let Some(ref pk) = pk {
            sql.push_str(&format!(" RETURNING {pk}"));
        }
        let ps: Vec<SqlParam> = cols.iter().map(|(_, v)| SqlParam(v.clone())).collect();
        self.run_job(move |c| {
            let refs: Vec<&(dyn ToSql + Sync)> =
                ps.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            if pk.is_some() {
                let row = c.query_one(sql.as_str(), &refs)?;
                Ok(scalar_i64(&row, 0))
            } else {
                c.execute(sql.as_str(), &refs)?;
                Ok(0)
            }
        })
    }

    /// 通用按主键更新，返回受影响行数。
    pub fn update(
        &self,
        table: &str,
        id_col: &str,
        id: i64,
        cols: &[(&str, Value)],
    ) -> Result<u64, StoreError> {
        if cols.is_empty() {
            return Ok(0);
        }
        let sets: Vec<String> = cols
            .iter()
            .enumerate()
            .map(|(i, (c, _))| format!("{c} = ${}", i + 1))
            .collect();
        let sql = format!(
            "UPDATE {table} SET {} WHERE {id_col} = ${}",
            sets.join(", "),
            cols.len() + 1
        );
        let mut ps: Vec<SqlParam> = cols.iter().map(|(_, v)| SqlParam(v.clone())).collect();
        ps.push(SqlParam(json!(id)));
        self.run_job(move |c| {
            let refs: Vec<&(dyn ToSql + Sync)> =
                ps.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            Ok(c.execute(sql.as_str(), &refs)?)
        })
    }

    /// 通用按主键批量删除。
    pub fn delete_ids(&self, table: &str, id_col: &str, ids: &[i64]) -> Result<u64, StoreError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
        let sql = format!(
            "DELETE FROM {table} WHERE {id_col} IN ({})",
            placeholders.join(",")
        );
        let params: Vec<Value> = ids.iter().map(|i| json!(i)).collect();
        self.execute(&sql, &params)
    }

    pub fn delete_where(
        &self,
        table: &str,
        where_sql: &str,
        params: &[Value],
    ) -> Result<u64, StoreError> {
        let sql = format!("DELETE FROM {table} WHERE {where_sql}");
        self.execute(&sql, params)
    }

    /// 种子数据写入显式 ID 后，重置全部自增序列到当前最大值。
    pub fn reset_sequences(&self) -> Result<(), StoreError> {
        for (table, pk) in SERIAL_TABLES {
            let sql = format!(
                "SELECT setval(pg_get_serial_sequence('{table}', '{pk}'), COALESCE(MAX({pk}), 1), MAX({pk}) IS NOT NULL) FROM {table}"
            );
            let _ = self.query_i64(&sql, &[])?;
        }
        Ok(())
    }
}

/// 专用数据库工作线程：不在 tokio 运行时内，安全使用同步 postgres 驱动。
fn db_worker(dsn: String, accept_invalid: bool, rx: std::sync::mpsc::Receiver<DbJob>) {
    let mut client: Option<Client> = None;
    while let Ok(job) = rx.recv() {
        // 建立/恢复连接
        let need_open = match client.as_ref() {
            None => true,
            Some(c) => c.is_closed(),
        };
        if need_open {
            match Db::open_client(&dsn, accept_invalid) {
                Ok(c) => client = Some(c),
                Err(e) => {
                    let _ = job.reply.send(Err(e));
                    continue;
                }
            }
        }
        let mut result = (job.func)(client.as_mut().expect("client connected"));
        // 连接恰好断开时重连并重试一次（远程库空闲断连场景）
        if result.is_err() && client.as_ref().map(|c| c.is_closed()).unwrap_or(false) {
            if let Ok(new_client) = Db::open_client(&dsn, accept_invalid) {
                client = Some(new_client);
                result = (job.func)(client.as_mut().expect("client reconnected"));
            }
        }
        let _ = job.reply.send(result);
    }
}

fn scalar_i64(row: &Row, idx: usize) -> i64 {
    let ty = row.columns()[idx].type_();
    if *ty == Type::INT8 {
        row.try_get::<_, Option<i64>>(idx)
            .ok()
            .flatten()
            .unwrap_or(0)
    } else if matches!(*ty, Type::INT4 | Type::INT2) {
        row.try_get::<_, Option<i32>>(idx)
            .ok()
            .flatten()
            .unwrap_or(0) as i64
    } else if *ty == Type::BOOL {
        row.try_get::<_, Option<bool>>(idx)
            .ok()
            .flatten()
            .map(|b| b as i64)
            .unwrap_or(0)
    } else {
        0
    }
}

fn scalar_f64(row: &Row, idx: usize) -> f64 {
    let ty = row.columns()[idx].type_();
    if *ty == Type::FLOAT8 || *ty == Type::FLOAT4 {
        row.try_get::<_, Option<f64>>(idx)
            .ok()
            .flatten()
            .unwrap_or(0.0)
    } else {
        scalar_i64(row, idx) as f64
    }
}

fn row_to_json(row: &Row) -> Value {
    let mut map = Map::new();
    for (i, col) in row.columns().iter().enumerate() {
        let ty = col.type_();
        let v: Value = if *ty == Type::BOOL {
            row.try_get::<_, Option<bool>>(i)
                .ok()
                .flatten()
                .map(Value::Bool)
                .unwrap_or(Value::Null)
        } else if *ty == Type::INT8 {
            row.try_get::<_, Option<i64>>(i)
                .ok()
                .flatten()
                .map(|n| json!(n))
                .unwrap_or(Value::Null)
        } else if matches!(*ty, Type::INT4 | Type::INT2) {
            row.try_get::<_, Option<i32>>(i)
                .ok()
                .flatten()
                .map(|n| json!(n))
                .unwrap_or(Value::Null)
        } else if matches!(*ty, Type::FLOAT8 | Type::FLOAT4) {
            row.try_get::<_, Option<f64>>(i)
                .ok()
                .flatten()
                .map(|n| json!(n))
                .unwrap_or(Value::Null)
        } else {
            row.try_get::<_, Option<String>>(i)
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null)
        };
        map.insert(col.name().to_string(), v);
    }
    Value::Object(map)
}

/// 将查询结果 JSON 中的 JSON 文本列还原为结构化值，并把 0/1 布尔列还原为 bool，
/// 再反序列化为领域模型。
pub fn decode_model<T: serde::de::DeserializeOwned>(
    mut v: Value,
    json_fields: &[&str],
) -> Result<T, StoreError> {
    if let Some(map) = v.as_object_mut() {
        for f in json_fields {
            if let Some(Value::String(s)) = map.get(*f).cloned() {
                if let Ok(parsed) = serde_json::from_str::<Value>(&s) {
                    map.insert((*f).to_string(), parsed);
                }
            }
        }
        for key in [
            "inScope",
            "goalMet",
            "enabled",
            "builtin",
            "isDefault",
            "auditPassed",
        ] {
            if let Some(Value::Number(n)) = map.get(key).cloned() {
                if let Some(i) = n.as_i64() {
                    map.insert(key.to_string(), Value::Bool(i != 0));
                }
            }
        }
    }
    Ok(serde_json::from_value(v)?)
}

/// 解析逗号分隔的 id 列表（若依路径参数 `1,2,3`）。
pub fn parse_ids(raw: &str) -> Vec<i64> {
    raw.split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_sql_rewrites_placeholders_and_aliases() {
        let sql = "SELECT task_id AS taskId, task_name AS taskName, status FROM biz_task WHERE task_name LIKE ? AND status = ? AND note <> 'a?b' LIMIT ? OFFSET ?";
        let out = pg_sql(sql);
        assert!(out.contains("AS \"taskId\""));
        assert!(out.contains("AS \"taskName\""));
        assert!(out.contains("status FROM"));
        assert!(out.contains("LIKE $1 AND status = $2"));
        assert!(out.contains("'a?b'"));
        assert!(out.contains("LIMIT $3 OFFSET $4"));
        // CAST 里的类型关键字不应被加引号
        let cast = pg_sql("SELECT CAST(x AS BIGINT) AS totalCount FROM t");
        assert!(cast.contains("CAST(x AS BIGINT)"));
        assert!(cast.contains("AS \"totalCount\""));
    }

    #[test]
    fn schema_and_generic_crud_work() {
        let dsn = std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
            "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
        });
        let db = Db::connect(&dsn).expect("connect test pg");
        db.reset_schema().unwrap();
        let id = db
            .insert(
                "sys_config",
                &[
                    ("config_name", json!("测试参数")),
                    ("config_key", json!("test.key")),
                    ("config_value", json!("v1")),
                    ("config_type", json!("N")),
                ],
            )
            .unwrap();
        assert!(id > 0);
        let row = db
            .query_one(
                "SELECT config_key AS configKey, config_value AS configValue FROM sys_config WHERE config_id = ?",
                &[json!(id)],
            )
            .unwrap()
            .unwrap();
        assert_eq!(row["configKey"], "test.key");
        db.update(
            "sys_config",
            "config_id",
            id,
            &[("config_value", json!("v2"))],
        )
        .unwrap();
        let v = db
            .query_one(
                "SELECT config_value AS v FROM sys_config WHERE config_id = ?",
                &[json!(id)],
            )
            .unwrap()
            .unwrap();
        assert_eq!(v["v"], "v2");
        assert_eq!(db.delete_ids("sys_config", "config_id", &[id]).unwrap(), 1);
        assert_eq!(db.count("sys_config", "", &[]).unwrap(), 0);
        assert_eq!(parse_ids("1, 2,3"), vec![1, 2, 3]);
        // 显式主键插入返回该主键；复合主键表插入返回 0
        let uid = db
            .insert(
                "sys_dept",
                &[("dept_id", json!(100)), ("dept_name", json!("总部"))],
            )
            .unwrap();
        assert_eq!(uid, 100);
        let composite = db
            .insert(
                "sys_user_role",
                &[("user_id", json!(1)), ("role_id", json!(1))],
            )
            .unwrap();
        assert_eq!(composite, 0);
    }
}
