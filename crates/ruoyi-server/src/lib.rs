//! ruoyi-server — 若依风格 HTTP API 服务。
//!
//! 路由分组：
//! - 登录认证：`/captchaImage` `/login` `/logout` `/getInfo` `/getRouters`
//! - 系统管理：`/system/{user,role,menu,dept,post,dict,config,notice}`
//! - 系统监控：`/monitor/{operlog,logininfor,online,job,server,cache}`
//! - 系统工具：`/tool/gen/*`
//! - 文件工具：`/common/{upload,uploads,download,download/resource}`
//! - 业务扩展：`/business/{task,goal,intent,asset,finding,evidence,scope,intercept,agent,llm,conversation,report,harness,babel,dashboard,token}`

pub mod agent_contract;
pub mod agent_tools;
pub mod artifact_data;
pub mod asset_guard;
pub mod audit;
pub mod auth;
pub mod c2_relay;
pub mod capabilities;
pub mod context;
pub mod engine;
pub mod enterprise_auth;
pub mod gateway;
pub mod honeyguard;
pub mod host_install;
pub mod hostenv;
pub mod lateral_opsec;
pub mod llm;
pub mod llm_knowledge;
pub mod llmguard;
pub mod mcp;
pub mod mitm;
pub mod opsec;
pub mod redact;
pub mod report_docx;
pub mod report_sync;
pub mod routes;
pub mod sandbox;
pub mod scheduler;
pub mod secret;
pub mod sliver;
pub mod state;
pub mod state_md;
pub mod storage;
pub mod telemetry;
pub mod util;

use axum::handler::Handler;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router, middleware};
use ruoyi_core::response::{RuoYi, code};
use serde_json::json;
use state::AppState;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

pub use state::AppState as ServerState;

/// 构建完整路由。
pub fn build_router(state: AppState) -> Router {
    let public = Router::new()
        .route("/captchaImage", get(routes::auth::captcha_image))
        .route("/login", post(routes::auth::login))
        .route("/auth/providers", get(enterprise_auth::providers))
        .route("/auth/ldap/login", post(enterprise_auth::ldap_login))
        .route("/auth/oidc/login", get(enterprise_auth::oidc_login))
        .route("/auth/oidc/callback", get(enterprise_auth::oidc_callback))
        // ---------- 模型网关（OFM 兼容面：OpenAI Chat / Anthropic Messages / Responses，网关密钥鉴权） ----------
        .route("/v1/models", get(routes::gateway::v1_models))
        .route(
            "/v1/chat/completions",
            post(routes::gateway::v1_chat_completions),
        )
        .route("/v1/messages", post(routes::gateway::v1_messages))
        .route(
            "/v1/messages/count_tokens",
            post(routes::gateway::v1_count_tokens),
        )
        .route("/v1/responses", post(routes::gateway::v1_responses))
        // 兼容直连后端时以 /api/v1 作为 Base URL 的配置（反向代理/Worker 会先剥离 /api）
        .route("/api/v1/models", get(routes::gateway::v1_models))
        .route(
            "/api/v1/chat/completions",
            post(routes::gateway::v1_chat_completions),
        )
        .route("/api/v1/messages", post(routes::gateway::v1_messages))
        .route(
            "/api/v1/messages/count_tokens",
            post(routes::gateway::v1_count_tokens),
        )
        .route("/api/v1/responses", post(routes::gateway::v1_responses))
        .route("/health", get(health))
        .route("/readyz", get(routes::advanced::readyz))
        .route("/metrics", get(routes::advanced::metrics))
        .route(
            "/business/task/{task_id}/terminal/ws",
            get(routes::advanced::terminal_ws),
        )
        .route("/version", get(version))
        .route("/mfa/verify", post(routes::auth::mfa_verify))
        .route("/i18n/locales", get(routes::p2::i18n_locales))
        .route("/i18n/messages", get(routes::p2::i18n_messages))
        .route("/c2/beacon/{token}", post(routes::p2::c2_beacon))
        .route(
            "/oast/{token}",
            get(routes::p2::oast_probe_get).post(routes::p2::oast_probe_post),
        )
        .route("/oast/{token}/{*rest}", get(routes::p2::oast_probe_rest));

    let protected = Router::new()
        // ---------- 登录认证 ----------
        .route("/logout", post(routes::auth::logout))
        .route("/getInfo", get(routes::auth::get_info))
        .route("/getRouters", get(routes::auth::get_routers))
        // ---------- 用户管理 ----------
        .route("/system/user/list", get(routes::system::user_list))
        .route("/system/user/export", get(routes::system::user_export))
        .route(
            "/system/user/importTemplate",
            get(routes::system::user_import_template),
        )
        .route(
            "/system/user/importData",
            post(routes::system::user_import_data),
        )
        .route(
            "/system/user/profile",
            get(routes::system::user_profile_get),
        )
        .route(
            "/system/user/profile",
            put(routes::system::user_profile_update),
        )
        .route(
            "/system/user/profile/updatePwd",
            put(routes::system::user_profile_update_pwd),
        )
        .route(
            "/system/user/profile/avatar",
            post(routes::system::user_profile_avatar),
        )
        .route(
            "/system/user/changeStatus",
            put(routes::system::user_change_status),
        )
        .route("/system/user/resetPwd", put(routes::system::user_reset_pwd))
        .route("/system/user", post(routes::system::user_add))
        .route("/system/user", put(routes::system::user_edit))
        .route("/system/user/{user_id}", get(routes::system::user_get))
        .route(
            "/system/user/{user_id}",
            delete(routes::system::user_delete),
        )
        // ---------- 角色管理 ----------
        .route("/system/role/list", get(routes::system::role_list))
        .route("/system/role/export", get(routes::system::role_export))
        .route(
            "/system/role/optionselect",
            get(routes::system::role_optionselect),
        )
        .route(
            "/system/role/changeStatus",
            put(routes::system::role_change_status),
        )
        .route(
            "/system/role/dataScope",
            put(routes::system::role_data_scope),
        )
        .route("/system/role", post(routes::system::role_add))
        .route("/system/role", put(routes::system::role_edit))
        .route("/system/role/{role_id}", get(routes::system::role_get))
        .route(
            "/system/role/{role_id}",
            delete(routes::system::role_delete),
        )
        // ---------- 菜单管理 ----------
        .route("/system/menu/list", get(routes::system::menu_list))
        .route(
            "/system/menu/treeSelect",
            get(routes::system::menu_tree_select),
        )
        .route(
            "/system/menu/roleMenuTreeselect/{role_id}",
            get(routes::system::role_menu_treeselect),
        )
        .route("/system/menu", post(routes::system::menu_add))
        .route("/system/menu", put(routes::system::menu_edit))
        .route("/system/menu/{menu_id}", get(routes::system::menu_get))
        .route(
            "/system/menu/{menu_id}",
            delete(routes::system::menu_delete),
        )
        // ---------- 部门管理 ----------
        .route("/system/dept/list", get(routes::system::dept_list))
        .route(
            "/system/dept/treeSelect",
            get(routes::system::dept_tree_select),
        )
        .route(
            "/system/dept/roleDeptTreeselect/{role_id}",
            get(routes::system::role_dept_treeselect),
        )
        .route("/system/dept", post(routes::system::dept_add))
        .route("/system/dept", put(routes::system::dept_edit))
        .route("/system/dept/{dept_id}", get(routes::system::dept_get))
        .route(
            "/system/dept/{dept_id}",
            delete(routes::system::dept_delete),
        )
        // ---------- 岗位管理 ----------
        .route("/system/post/list", get(routes::system::post_list))
        .route("/system/post/export", get(routes::system::post_export))
        .route(
            "/system/post/optionselect",
            get(routes::system::post_optionselect),
        )
        .route("/system/post", post(routes::system::post_add))
        .route("/system/post", put(routes::system::post_edit))
        .route("/system/post/{post_id}", get(routes::system::post_get))
        .route(
            "/system/post/{post_id}",
            delete(routes::system::post_delete),
        )
        // ---------- 字典管理 ----------
        .route(
            "/system/dict/type/list",
            get(routes::system::dict_type_list),
        )
        .route(
            "/system/dict/type/optionselect",
            get(routes::system::dict_type_optionselect),
        )
        .route(
            "/system/dict/type/export",
            get(routes::system::dict_type_export),
        )
        .route(
            "/system/dict/type/refreshCache",
            put(routes::system::dict_refresh_cache),
        )
        .route("/system/dict/type", post(routes::system::dict_type_add))
        .route("/system/dict/type", put(routes::system::dict_type_edit))
        .route(
            "/system/dict/type/{dict_id}",
            get(routes::system::dict_type_get),
        )
        .route(
            "/system/dict/type/{dict_id}",
            delete(routes::system::dict_type_delete),
        )
        .route(
            "/system/dict/data/list",
            get(routes::system::dict_data_list),
        )
        .route(
            "/system/dict/data/export",
            get(routes::system::dict_data_export),
        )
        .route(
            "/system/dict/data/type/{dict_type}",
            get(routes::system::dict_data_by_type),
        )
        .route("/system/dict/data", post(routes::system::dict_data_add))
        .route("/system/dict/data", put(routes::system::dict_data_edit))
        .route(
            "/system/dict/data/{dict_code}",
            get(routes::system::dict_data_get),
        )
        .route(
            "/system/dict/data/{dict_code}",
            delete(routes::system::dict_data_delete),
        )
        // ---------- 参数管理 ----------
        .route("/system/config/list", get(routes::system::config_list))
        .route("/system/config/export", get(routes::system::config_export))
        // 全量明文备份导出（测试/迁移）：所有表全量行 + 数据目录文件，解密不脱敏
        .route("/system/backup/export", get(routes::backup::backup_export))
        .route(
            "/business/backup/export",
            get(routes::backup::backup_export),
        )
        .route(
            "/system/config/refreshCache",
            put(routes::system::config_refresh_cache),
        )
        .route(
            "/system/config/configKey/{config_key}",
            get(routes::system::config_by_key),
        )
        .route("/system/config", post(routes::system::config_add))
        .route("/system/config", put(routes::system::config_edit))
        .route(
            "/system/config/{config_id}",
            get(routes::system::config_get),
        )
        .route(
            "/system/config/{config_id}",
            delete(routes::system::config_delete),
        )
        // ---------- 通知公告 ----------
        .route("/system/notice/list", get(routes::system::notice_list))
        .route("/system/notice", post(routes::system::notice_add))
        .route("/system/notice", put(routes::system::notice_edit))
        .route(
            "/system/notice/{notice_id}",
            get(routes::system::notice_get),
        )
        .route(
            "/system/notice/{notice_id}",
            delete(routes::system::notice_delete),
        )
        // ---------- 操作日志 ----------
        .route("/monitor/operlog/list", get(routes::monitor::operlog_list))
        .route(
            "/monitor/operlog/export",
            get(routes::monitor::operlog_export),
        )
        .route(
            "/monitor/operlog/clean",
            put(routes::monitor::operlog_clean),
        )
        .route(
            "/monitor/operlog/{oper_ids}",
            delete(routes::monitor::operlog_delete),
        )
        // ---------- 登录日志 ----------
        .route(
            "/monitor/logininfor/list",
            get(routes::monitor::logininfor_list),
        )
        .route(
            "/monitor/logininfor/export",
            get(routes::monitor::logininfor_export),
        )
        .route(
            "/monitor/logininfor/clean",
            put(routes::monitor::logininfor_clean),
        )
        .route(
            "/monitor/logininfor/unlock/{user_name}",
            get(routes::monitor::logininfor_unlock),
        )
        .route(
            "/monitor/logininfor/{info_ids}",
            delete(routes::monitor::logininfor_delete),
        )
        // ---------- 在线用户 ----------
        .route("/monitor/online/list", get(routes::monitor::online_list))
        .route("/monitor/audit/list", get(routes::advanced::audit_list))
        .route("/monitor/logs/list", get(routes::advanced::app_log_list))
        .route(
            "/business/storage/status",
            get(routes::advanced::storage_status),
        )
        .route(
            "/monitor/online/{token_id}",
            delete(routes::monitor::online_force_logout),
        )
        // ---------- 定时任务 ----------
        .route("/monitor/job/list", get(routes::monitor::job_list))
        .route("/monitor/job/export", get(routes::monitor::job_export))
        .route(
            "/monitor/job/changeStatus",
            put(routes::monitor::job_change_status),
        )
        .route("/monitor/job/run", put(routes::monitor::job_run))
        .route("/monitor/job", post(routes::monitor::job_add))
        .route("/monitor/job", put(routes::monitor::job_edit))
        .route("/monitor/job/{job_id}", get(routes::monitor::job_get))
        .route("/monitor/job/{job_id}", delete(routes::monitor::job_delete))
        // ---------- 系统监控 ----------
        .route("/monitor/server", get(routes::monitor::server_info))
        .route("/monitor/cache", get(routes::monitor::cache_info))
        .route("/monitor/cache/getNames", get(routes::monitor::cache_names))
        .route(
            "/monitor/cache/getKeys/{cache_name}",
            get(routes::monitor::cache_keys),
        )
        .route(
            "/monitor/cache/getValue/{cache_name}/{cache_key}",
            get(routes::monitor::cache_value),
        )
        .route(
            "/monitor/cache/clearCacheName/{cache_name}",
            delete(routes::monitor::cache_clear_name),
        )
        .route(
            "/monitor/cache/clearCacheKey/{cache_name}/{cache_key}",
            delete(routes::monitor::cache_clear_key),
        )
        .route(
            "/monitor/cache/clearCacheAll",
            delete(routes::monitor::cache_clear_all),
        )
        // ---------- 代码生成 ----------
        .route("/tool/gen/list", get(routes::codegen::gen_list))
        .route("/tool/gen/db/list", get(routes::codegen::gen_db_list))
        .route(
            "/tool/gen/importTable",
            post(routes::codegen::gen_import_table),
        )
        .route("/tool/gen/synchDb", put(routes::codegen::gen_synch_db))
        .route(
            "/tool/gen/preview/{table_id}",
            put(routes::codegen::gen_preview),
        )
        .route(
            "/tool/gen/genCode/{table_name}",
            put(routes::codegen::gen_code),
        )
        .route("/tool/gen/{table_id}", get(routes::codegen::gen_get))
        .route("/tool/gen/{table_id}", delete(routes::codegen::gen_delete))
        // ---------- 文件工具 ----------
        .route("/common/upload", post(routes::common::upload))
        .route("/common/uploads", post(routes::common::uploads))
        .route("/common/download", get(routes::common::download))
        .route(
            "/common/download/resource",
            get(routes::common::download_resource),
        )
        // ---------- 业务扩展：任务 ----------
        .route("/business/task/list", get(routes::business::task_list))
        .route("/business/task/export", get(routes::business::task_export))
        .route(
            "/business/task/control",
            put(routes::business::task_control),
        )
        .route("/business/task", post(routes::business::task_add))
        .route("/business/task", put(routes::business::task_edit))
        .route(
            "/business/task/upload",
            post(routes::business::task_upload).layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .route("/business/task/{task_id}/run", post(routes::run::task_run))
        .route(
            "/business/task/{task_id}/report",
            get(routes::business::task_report),
        )
        .route("/business/task/{task_id}", get(routes::business::task_get))
        .route(
            "/business/task/{task_id}",
            delete(routes::business::task_delete),
        )
        // ---------- 业务扩展：目标 ----------
        .route("/business/goal/list", get(routes::business::goal_list))
        .route("/business/goal", post(routes::business::goal_add))
        .route("/business/goal", put(routes::business::goal_edit))
        .route(
            "/business/goal/{goal_ids}",
            delete(routes::business::goal_delete),
        )
        // ---------- 业务扩展：意图 ----------
        .route("/business/intent/list", get(routes::business::intent_list))
        .route("/business/intent", post(routes::business::intent_add))
        .route("/business/intent", put(routes::business::intent_edit))
        .route(
            "/business/intent/{intent_id}",
            delete(routes::business::intent_delete),
        )
        // ---------- 业务扩展：资产 ----------
        .route("/business/asset/list", get(routes::business::asset_list))
        .route(
            "/business/asset/export",
            get(routes::business::asset_export),
        )
        .route(
            "/business/asset/import",
            post(routes::business::asset_import),
        )
        .route("/business/asset", post(routes::business::asset_add))
        .route("/business/asset", put(routes::business::asset_edit))
        .route(
            "/business/asset/{asset_ids}",
            delete(routes::business::asset_delete),
        )
        // ---------- 业务扩展：漏洞 ----------
        .route(
            "/business/finding/list",
            get(routes::business::finding_list),
        )
        .route(
            "/business/finding/stats",
            get(routes::business::finding_stats),
        )
        .route(
            "/business/finding/export",
            get(routes::business::finding_export),
        )
        .route(
            "/business/finding/retest",
            put(routes::business::finding_retest),
        )
        .route("/business/finding", post(routes::business::finding_add))
        .route("/business/finding", put(routes::business::finding_edit))
        .route(
            "/business/finding/{finding_id}/detail",
            get(routes::business::finding_detail),
        )
        .route(
            "/business/finding/{finding_id}/export",
            get(routes::business::finding_export_one),
        )
        .route(
            "/business/finding/{finding_id}",
            get(routes::business::finding_get),
        )
        .route(
            "/business/finding/{finding_id}",
            delete(routes::business::finding_delete),
        )
        // ---------- 业务扩展：证据 ----------
        .route(
            "/business/evidence/list",
            get(routes::business::evidence_list),
        )
        .route("/business/evidence", post(routes::business::evidence_add))
        .route(
            "/business/evidence/{evidence_ids}",
            delete(routes::business::evidence_delete),
        )
        // ---------- 业务扩展：范围 ----------
        .route("/business/scope/list", get(routes::business::scope_list))
        .route("/business/scope/check", post(routes::business::scope_check))
        .route(
            "/business/scope/approve/{scope_id}",
            put(routes::business::scope_approve),
        )
        .route(
            "/business/scope/reject/{scope_id}",
            put(routes::business::scope_reject),
        )
        .route(
            "/business/scope/violations/{task_id}",
            get(routes::business::scope_violations),
        )
        .route("/business/scope", post(routes::business::scope_add))
        .route("/business/scope", put(routes::business::scope_edit))
        .route(
            "/business/scope/{scope_ids}",
            delete(routes::business::scope_delete),
        )
        // ---------- 业务扩展：拦截规则 ----------
        .route(
            "/business/intercept/list",
            get(routes::business::intercept_list),
        )
        .route(
            "/business/intercept/check",
            post(routes::business::intercept_check),
        )
        .route(
            "/business/intercept/changeStatus",
            put(routes::business::intercept_toggle),
        )
        .route("/business/intercept", post(routes::business::intercept_add))
        .route("/business/intercept", put(routes::business::intercept_edit))
        .route(
            "/business/intercept/{rule_ids}",
            delete(routes::business::intercept_delete),
        )
        // ---------- 业务扩展：智能体 ----------
        .route("/business/agent/list", get(routes::platform::agent_list))
        .route(
            "/business/agent/prompt",
            put(routes::platform::agent_prompt),
        )
        .route("/business/agent", post(routes::platform::agent_add))
        .route("/business/agent", put(routes::platform::agent_edit))
        .route(
            "/business/agent/{agent_key}",
            get(routes::platform::agent_get),
        )
        .route(
            "/business/agent/{agent_key}",
            delete(routes::platform::agent_delete),
        )
        // ---------- 业务扩展：LLM 通道 ----------
        .route(
            "/business/llm/profile/list",
            get(routes::platform::llm_list),
        )
        .route(
            "/business/llm/profile/active/{profile_id}",
            put(routes::platform::llm_set_active),
        )
        .route("/business/llm/profile", post(routes::platform::llm_add))
        .route("/business/llm/profile", put(routes::platform::llm_edit))
        .route(
            "/business/llm/profile/{profile_id}",
            get(routes::platform::llm_get),
        )
        .route(
            "/business/llm/profile/{profile_id}",
            delete(routes::platform::llm_delete),
        )
        // ---------- 低可见横向移动（红队 OPSEC：策略/手法画像/计划/真实执行记录） ----------
        .route("/business/lateral/overview", get(routes::lateral::overview))
        .route("/business/lateral/events", get(routes::lateral::events))
        .route("/business/lateral/plan", post(routes::lateral::plan))
        .route(
            "/business/sandbox/status",
            get(routes::lateral::sandbox_status),
        )
        .route(
            "/business/sandbox/reset",
            post(routes::lateral::sandbox_reset),
        )
        // ---------- LLM 厂商知识层（对齐原版，三步向导数据支撑） ----------
        .route(
            "/business/llm/presets",
            get(routes::llm_knowledge::llm_presets),
        )
        .route(
            "/business/llm/model-meta",
            get(routes::llm_knowledge::llm_model_meta),
        )
        .route(
            "/business/llm/url-hint",
            post(routes::llm_knowledge::llm_url_hint),
        )
        .route(
            "/business/llm/models",
            post(routes::llm_knowledge::llm_models),
        )
        .route(
            "/business/llm/check",
            post(routes::llm_knowledge::llm_check),
        )
        .route(
            "/business/llm/probe",
            post(routes::llm_knowledge::llm_probe),
        )
        // ---------- 业务扩展：会话（BabelTele 消息） ----------
        .route(
            "/business/conversation/list",
            get(routes::platform::conversation_list),
        )
        .route(
            "/business/conversation/{conversation_id}/messages",
            get(routes::platform::conversation_messages),
        )
        .route(
            "/business/conversation/{conversation_id}/messages",
            post(routes::platform::conversation_send),
        )
        .route(
            "/business/conversation",
            post(routes::platform::conversation_add),
        )
        .route(
            "/business/conversation",
            put(routes::platform::conversation_edit),
        )
        .route(
            "/business/conversation/{conversation_id}",
            delete(routes::platform::conversation_delete),
        )
        // ---------- 业务扩展：报告 ----------
        .route("/business/report/list", get(routes::platform::report_list))
        .route(
            "/business/report/generate",
            post(routes::platform::report_generate),
        )
        .route(
            "/business/report/publish",
            put(routes::platform::report_publish),
        )
        .route(
            "/business/report/export/{report_id}",
            get(routes::platform::report_export),
        )
        .route(
            "/business/report/{report_id}",
            get(routes::platform::report_get),
        )
        .route(
            "/business/report/{report_id}",
            delete(routes::platform::report_delete),
        )
        // ---------- 业务扩展：Harness ----------
        .route(
            "/business/harness/graph",
            get(routes::platform::harness_graph),
        )
        .route(
            "/business/harness/runs",
            get(routes::platform::harness_runs),
        )
        .route(
            "/business/harness/stats",
            get(routes::platform::harness_stats),
        )
        .route(
            "/business/harness/run/{run_id}",
            get(routes::platform::harness_run_get),
        )
        // ---------- 业务扩展：BabelTele ----------
        .route(
            "/business/babel/compile",
            post(routes::babel::babel_compile),
        )
        .route("/business/babel/decode", post(routes::babel::babel_decode))
        .route("/business/babel/check", post(routes::babel::babel_check))
        .route("/business/babel/seal", post(routes::babel::babel_seal))
        .route("/business/babel/audit", post(routes::babel::babel_audit))
        .route("/business/babel/open", post(routes::babel::babel_open))
        .route(
            "/business/babel/messages",
            get(routes::babel::babel_messages),
        )
        .route("/business/babel/stats", get(routes::babel::babel_stats))
        .route("/business/babel/lexicon", get(routes::babel::babel_lexicon))
        // ---------- 业务扩展：仪表盘与 Token ----------
        .route(
            "/business/dashboard/overview",
            get(routes::platform::dashboard_overview),
        )
        .route(
            "/business/dashboard/summary",
            get(routes::platform::dashboard_summary),
        )
        .route("/business/token/usage", get(routes::platform::token_usage))
        .route("/business/token/daily", get(routes::platform::token_daily))
        .route(
            "/business/token/summary",
            get(routes::platform::token_summary),
        )
        // ---------- 自主任务引擎 ----------
        .route(
            "/business/task/{task_id}/start",
            post(routes::engine::engine_start),
        )
        .route(
            "/business/task/{task_id}/priority",
            put(routes::business::task_priority),
        )
        .route(
            "/business/task/{task_id}/autopilot",
            post(routes::engine::autopilot),
        )
        .route(
            "/business/task/{task_id}/engine",
            get(routes::engine::engine_status),
        )
        .route(
            "/business/task/{task_id}/engine/pause",
            post(routes::engine::engine_pause),
        )
        .route(
            "/business/task/{task_id}/engine/resume",
            post(routes::engine::engine_resume),
        )
        .route(
            "/business/task/{task_id}/engine/stop",
            post(routes::engine::engine_stop),
        )
        .route(
            "/business/task/{task_id}/plan-review",
            get(routes::engine::plan_review_get).post(routes::engine::plan_review_create),
        )
        .route(
            "/business/intent/{intent_id}/cancel",
            post(routes::engine::intent_cancel),
        )
        .route(
            "/business/task/{task_id}/intents/rerun",
            post(routes::engine::intents_rerun),
        )
        // ---------- 原生 HTTP 工具 / 流量 ----------
        .route("/business/tool/http", post(routes::tools::http_request))
        .route("/business/tool/http/login", post(routes::tools::http_login))
        .route("/business/traffic/list", get(routes::tools::traffic_list))
        .route(
            "/business/traffic/hosts",
            get(routes::tools::traffic_hosts).delete(routes::workbench::traffic_delete_host),
        )
        .route(
            "/business/traffic/task/{task_id}",
            delete(routes::tools::traffic_clear_task),
        )
        .route(
            "/business/traffic/{traffic_id}",
            get(routes::tools::traffic_get).delete(routes::tools::traffic_delete),
        )
        .route(
            "/business/traffic/{traffic_id}/replay",
            post(routes::tools::traffic_replay),
        )
        // ---------- 漏洞-流量绑定 / 复测 / 回归 / 谱系 ----------
        .route(
            "/business/finding/{finding_id}/traffic",
            get(routes::tools::finding_traffic_list).post(routes::tools::finding_traffic_bind),
        )
        .route(
            "/business/finding-traffic/{binding_id}",
            delete(routes::tools::finding_traffic_unbind),
        )
        .route(
            "/business/finding/{finding_id}/retests",
            get(routes::tools::finding_retests_list).post(routes::tools::finding_retest_add),
        )
        .route(
            "/business/finding/{finding_id}/regression",
            get(routes::tools::finding_regression),
        )
        .route(
            "/business/finding/{finding_id}/lineage",
            get(routes::tools::finding_lineage),
        )
        // ---------- 证据附件 ----------
        .route(
            "/business/task/{task_id}/artifacts",
            get(routes::tools::artifact_list).post(
                routes::tools::artifact_upload.layer(axum::extract::DefaultBodyLimit::disable()),
            ),
        )
        .route(
            "/business/task/{task_id}/artifacts/export",
            get(routes::tools::artifact_export_zip),
        )
        .route(
            "/business/artifact/{artifact_id}/download",
            get(routes::tools::artifact_download),
        )
        .route(
            "/business/artifact/{artifact_id}",
            patch(routes::tools::artifact_patch).delete(routes::tools::artifact_delete),
        )
        // ---------- 凭据池 / 约束 / Program Profile / 公司范围 ----------
        .route(
            "/business/credential/list",
            get(routes::tools::credential_list),
        )
        .route(
            "/business/credential",
            post(routes::tools::credential_add).put(routes::tools::credential_edit),
        )
        .route(
            "/business/credential/{credential_id}",
            delete(routes::tools::credential_delete),
        )
        .route(
            "/business/credential/{credential_id}/check",
            post(routes::tools::credential_check),
        )
        .route(
            "/business/constraint/list",
            get(routes::tools::constraint_list),
        )
        .route(
            "/business/constraint",
            post(routes::tools::constraint_add).put(routes::tools::constraint_edit),
        )
        .route(
            "/business/constraint/{constraint_ids}",
            delete(routes::tools::constraint_delete),
        )
        .route(
            "/business/task/{task_id}/program-profile",
            get(routes::tools::program_profile_get).put(routes::tools::program_profile_put),
        )
        .route("/business/company/list", get(routes::tools::company_list))
        .route(
            "/business/company",
            post(routes::tools::company_add).put(routes::tools::company_edit),
        )
        .route(
            "/business/company/{company_id}",
            delete(routes::tools::company_delete),
        )
        .route(
            "/business/company/{company_id}/scope",
            get(routes::tools::company_scope_list).post(routes::tools::company_scope_add),
        )
        .route(
            "/business/company-scope/{scope_id}/approve",
            put(routes::tools::company_scope_approve),
        )
        .route(
            "/business/company-scope/{scope_id}/reject",
            put(routes::tools::company_scope_reject),
        )
        // ---------- 拦截审批队列 ----------
        .route(
            "/business/intercept/evaluate",
            post(routes::tools::intercept_evaluate),
        )
        .route(
            "/business/intercept/pending",
            get(routes::tools::intercept_pending_list),
        )
        .route(
            "/business/intercept/pending/{pending_id}/decide",
            post(routes::tools::intercept_decide),
        )
        .route(
            "/business/intercept/history",
            get(routes::tools::intercept_history),
        )
        // ---------- 工作区 / 宿主环境 ----------
        .route(
            "/business/workspace/list",
            get(routes::tools::workspace_list),
        )
        .route(
            "/business/workspace/read",
            get(routes::tools::workspace_read),
        )
        .route(
            "/business/workspace/write",
            post(routes::tools::workspace_write),
        )
        .route(
            "/business/workspace/mkdir",
            post(routes::tools::workspace_mkdir),
        )
        .route(
            "/business/workspace/delete",
            delete(routes::tools::workspace_delete),
        )
        .route(
            "/business/workspace/download",
            get(routes::tools::workspace_download),
        )
        .route(
            "/business/workspace/upload",
            post(routes::tools::workspace_upload.layer(axum::extract::DefaultBodyLimit::disable())),
        )
        .route(
            "/business/hostenv/status",
            get(routes::tools::hostenv_status),
        )
        // ---------- 平台化：技能 / MCP / 自定义工具 ----------
        .route("/business/skill/list", get(routes::platform2::skill_list))
        .route(
            "/business/skill/match",
            post(routes::platform2::skill_match),
        )
        .route(
            "/business/skill",
            post(routes::platform2::skill_add).put(routes::platform2::skill_edit),
        )
        .route(
            "/business/skill/{skill_ids}",
            delete(routes::platform2::skill_delete),
        )
        .route("/business/mcp/list", get(routes::platform2::mcp_list))
        .route(
            "/business/mcp/presets",
            get(routes::platform2::mcp_presets_handler),
        )
        .route(
            "/business/mcp",
            post(routes::platform2::mcp_add).put(routes::platform2::mcp_edit),
        )
        .route(
            "/business/mcp/{server_id}",
            delete(routes::platform2::mcp_delete),
        )
        .route(
            "/business/mcp/{server_id}/test",
            post(routes::platform2::mcp_test),
        )
        .route(
            "/business/mcp/{server_id}/tools",
            get(routes::platform2::mcp_tools),
        )
        .route(
            "/business/custom-tool/list",
            get(routes::platform2::custom_tool_list),
        )
        .route(
            "/business/custom-tool",
            post(routes::platform2::custom_tool_add).put(routes::platform2::custom_tool_edit),
        )
        .route(
            "/business/custom-tool/{tool_id}",
            delete(routes::platform2::custom_tool_delete),
        )
        .route(
            "/business/custom-tool/{tool_id}/test",
            post(routes::platform2::custom_tool_test),
        )
        // ---------- 通知 / 情报 / 知识库 ----------
        .route(
            "/business/notify/channel/list",
            get(routes::platform2::notify_channel_list),
        )
        .route(
            "/business/notify/channel",
            post(routes::platform2::notify_channel_add).put(routes::platform2::notify_channel_edit),
        )
        .route(
            "/business/notify/channel/{channel_id}",
            delete(routes::platform2::notify_channel_delete),
        )
        .route(
            "/business/notify/channel/{channel_id}/test",
            post(routes::platform2::notify_channel_test),
        )
        .route(
            "/business/notify/delivery/list",
            get(routes::platform2::notify_delivery_list),
        )
        .route(
            "/business/notify/delivery/{delivery_id}/retry",
            post(routes::platform2::notify_delivery_retry),
        )
        .route(
            "/business/vulnintel/list",
            get(routes::platform2::vulnintel_list),
        )
        .route(
            "/business/vulnintel/sync",
            post(routes::platform2::vulnintel_sync),
        )
        .route(
            "/business/knowledge/list",
            get(routes::platform2::knowledge_list),
        )
        .route(
            "/business/knowledge",
            post(routes::platform2::knowledge_add).put(routes::platform2::knowledge_edit),
        )
        .route(
            "/business/knowledge/{knowledge_ids}",
            delete(routes::platform2::knowledge_delete),
        )
        .route(
            "/business/knowledge/search",
            get(routes::platform2::knowledge_search),
        )
        // ---------- 资产同步（ScopeSentry 数据源）----------
        .route(
            "/business/assetsync/status",
            get(routes::platform2::assetsync_status),
        )
        .route(
            "/business/assetsync/config",
            put(routes::platform2::assetsync_config_put),
        )
        .route(
            "/business/assetsync/test",
            post(routes::platform2::assetsync_test),
        )
        .route(
            "/business/assetsync/sync",
            post(routes::platform2::assetsync_sync),
        )
        // ---------- 任务模板 / 归档 ----------
        .route(
            "/business/task-template/list",
            get(routes::platform2::task_template_list),
        )
        .route(
            "/business/task-template",
            post(routes::platform2::task_template_add),
        )
        .route(
            "/business/task-template/{template_ids}",
            delete(routes::platform2::task_template_delete),
        )
        .route(
            "/business/task/from-template",
            post(routes::platform2::task_from_template),
        )
        .route(
            "/business/task/archives",
            get(routes::platform2::task_archives),
        )
        .route(
            "/business/task/{task_id}/archive",
            post(routes::platform2::task_archive),
        )
        .route(
            "/business/task/{task_id}/restore",
            post(routes::platform2::task_restore),
        )
        // ---------- LLM 通道池 / 记录 / 配额 ----------
        .route(
            "/business/llm/pool/status",
            get(routes::platform2::llm_pool_status),
        )
        .route(
            "/business/llm/pool/reset",
            post(routes::platform2::llm_pool_reset),
        )
        // ---------- 模型网关管理面（渠道 / 组合链 / 密钥 / 设置 / 看板 / 账本 / 接入配方） ----------
        .route(
            "/business/gateway/providers",
            get(routes::gateway::providers_list),
        )
        .route(
            "/business/gateway/provider",
            put(routes::gateway::provider_save),
        )
        .route(
            "/business/gateway/provider/test",
            post(routes::gateway::provider_test),
        )
        .route(
            "/business/gateway/provider/discover",
            post(routes::gateway::provider_discover),
        )
        .route(
            "/business/gateway/free/refresh",
            post(routes::gateway::free_refresh),
        )
        .route(
            "/business/gateway/llm-profile",
            post(routes::gateway::gateway_llm_profile),
        )
        .route("/business/gateway/keys", get(routes::gateway::keys_list))
        .route("/business/gateway/key", post(routes::gateway::key_create))
        .route(
            "/business/gateway/key/{key_id}",
            put(routes::gateway::key_update).delete(routes::gateway::key_delete),
        )
        .route(
            "/business/gateway/combos",
            get(routes::gateway::combos_list),
        )
        .route("/business/gateway/combo", post(routes::gateway::combo_save))
        .route(
            "/business/gateway/combo/{combo_id}",
            delete(routes::gateway::combo_delete),
        )
        .route(
            "/business/gateway/settings",
            get(routes::gateway::settings_get),
        )
        .route(
            "/business/gateway/settings",
            put(routes::gateway::settings_save),
        )
        .route(
            "/business/gateway/stats/overview",
            get(routes::gateway::stats_overview),
        )
        .route(
            "/business/gateway/stats/heatmap",
            get(routes::gateway::stats_heatmap),
        )
        .route(
            "/business/gateway/stats/series",
            get(routes::gateway::stats_series),
        )
        .route(
            "/business/gateway/stats/models",
            get(routes::gateway::stats_models),
        )
        .route(
            "/business/gateway/requests",
            get(routes::gateway::requests_list),
        )
        .route("/business/gateway/recipes", get(routes::gateway::recipes))
        .route("/business/llm/records", get(routes::platform2::llm_records))
        .route(
            "/business/llm/records/delete-task-chat",
            post(routes::platform2::llm_delete_task_chat),
        )
        .route(
            "/business/llm/quota/refresh",
            post(routes::platform2::llm_quota_refresh),
        )
        .route("/business/llm/test", post(routes::platform2::llm_test))
        .route(
            "/business/llm/chat/stream",
            post(routes::advanced::llm_chat_stream),
        )
        // ---------- 双图 / 覆盖 / 前沿 / 活动 / 评测 / MFA / 会话 ----------
        .route(
            "/business/graph/exploration",
            get(routes::platform2::graph_exploration),
        )
        .route(
            "/business/task/{task_id}/coverage",
            get(routes::platform2::task_coverage),
        )
        .route(
            "/business/task/{task_id}/frontier",
            get(routes::platform2::task_frontier),
        )
        .route(
            "/business/activity/list",
            get(routes::platform2::activity_list),
        )
        .route(
            "/business/eval/scenarios",
            get(routes::platform2::eval_scenarios),
        )
        .route("/business/eval/run", post(routes::platform2::eval_run))
        .route("/business/mfa/status", get(routes::platform2::mfa_status))
        .route("/business/mfa/setup", post(routes::platform2::mfa_setup))
        .route("/business/mfa/enable", post(routes::platform2::mfa_enable))
        .route(
            "/business/mfa/disable",
            post(routes::platform2::mfa_disable),
        )
        .route(
            "/business/session/revoke-all",
            post(routes::platform2::session_revoke_all),
        )
        .route(
            "/business/session/revoke-current",
            post(routes::platform2::session_revoke_current),
        )
        // ---------- P2：代理池 / MITM / mihomo / SSH 出口 ----------
        .route("/business/proxypool/list", get(routes::p2::proxy_list))
        .route(
            "/business/proxypool",
            post(routes::p2::proxy_add).put(routes::p2::proxy_edit),
        )
        .route(
            "/business/proxypool/{proxy_ids}",
            delete(routes::p2::proxy_delete),
        )
        .route("/business/proxypool/bulk", post(routes::p2::proxy_bulk))
        .route("/business/proxypool/check", post(routes::p2::proxy_check))
        .route(
            "/business/proxypool/detect-local",
            post(routes::p2::proxy_detect_local),
        )
        .route(
            "/business/proxypool/subscription/fetch",
            post(routes::p2::proxy_subscription_fetch),
        )
        .route(
            "/business/proxypool/mihomo/status",
            get(routes::p2::mihomo_status),
        )
        .route(
            "/business/proxypool/mihomo/config",
            get(routes::p2::mihomo_config),
        )
        .route(
            "/business/proxypool/mihomo/install",
            post(routes::p2::mihomo_install),
        )
        .route(
            "/business/proxypool/mihomo/start",
            post(routes::p2::mihomo_start),
        )
        .route(
            "/business/proxypool/mihomo/stop",
            post(routes::p2::mihomo_stop),
        )
        .route(
            "/business/proxypool/mihomo/delays",
            post(routes::p2::mihomo_delays),
        )
        .route(
            "/business/proxypool/mitm/start",
            post(routes::p2::mitm_start),
        )
        .route("/business/proxypool/mitm/stop", post(routes::p2::mitm_stop))
        .route(
            "/business/proxypool/mitm/status",
            get(routes::p2::mitm_status),
        )
        .route(
            "/business/egress/ssh",
            get(routes::p2::egress_ssh_list).post(routes::p2::egress_ssh_add),
        )
        .route(
            "/business/egress/ssh/{egress_id}",
            delete(routes::p2::egress_ssh_delete),
        )
        .route(
            "/business/egress/ssh/{egress_id}/start",
            post(routes::p2::egress_ssh_start),
        )
        .route(
            "/business/egress/ssh/{egress_id}/stop",
            post(routes::p2::egress_ssh_stop),
        )
        .route(
            "/business/egress/ssh/{egress_id}/use",
            post(routes::p2::egress_ssh_use),
        )
        .route(
            "/business/egress/ssh/{egress_id}/test",
            post(routes::p2::egress_ssh_test),
        )
        .route(
            "/business/task/{task_id}/egress",
            get(routes::p2::task_egress),
        )
        // ---------- P2：listener / 原生 C2 / Payload Lab / OAST ----------
        .route("/business/listener/list", get(routes::p2::listener_list))
        .route("/business/listener/start", post(routes::p2::listener_start))
        .route(
            "/business/sliver/status",
            get(routes::c2bridge::sliver_status),
        )
        .route(
            "/business/sliver/profile",
            post(routes::c2bridge::sliver_profile),
        )
        .route(
            "/business/c2/config",
            get(routes::c2bridge::c2_config_get).put(routes::c2bridge::c2_config_put),
        )
        .route(
            "/business/listener/{name}/sessions",
            get(routes::p2::listener_sessions),
        )
        .route(
            "/business/listener/{name}/stop",
            post(routes::p2::listener_stop),
        )
        .route(
            "/business/c2n/listeners",
            get(routes::p2::c2_list_listeners).post(routes::p2::c2_create_listener),
        )
        .route(
            "/business/c2n/listeners/{listener_id}",
            delete(routes::p2::c2_delete_listener),
        )
        .route(
            "/business/c2n/listeners/{listener_id}/status",
            post(routes::p2::c2_listener_action),
        )
        .route("/business/c2n/sessions", get(routes::p2::c2_list_sessions))
        .route(
            "/business/c2n/sessions/{session_id}/decide",
            post(routes::p2::c2_session_decision),
        )
        .route(
            "/business/c2n/sessions/{session_id}/tasks",
            get(routes::p2::c2_session_tasks_list).post(routes::p2::c2_session_task_add),
        )
        .route(
            "/business/c2n/tasks/{task_id}/action",
            post(routes::p2::c2_task_action),
        )
        .route("/business/c2n/events", get(routes::p2::c2_events))
        .route(
            "/business/payload-lab/templates",
            get(routes::p2::payload_templates),
        )
        .route(
            "/business/payload-lab/build",
            post(routes::p2::payload_build),
        )
        .route(
            "/business/payload-lab/builds",
            get(routes::p2::payload_builds),
        )
        .route(
            "/business/payload-lab/builds/{build_id}/download",
            get(routes::p2::payload_download),
        )
        .route("/business/payload-lab/scan", post(routes::p2::payload_scan))
        .route("/business/oast/list", get(routes::p2::oast_list))
        .route("/business/oast/hits", get(routes::p2::oast_hits))
        .route("/business/oast/generate", post(routes::p2::oast_generate))
        // ---------- P2：TLS / 宿主作业 / hostd / 自更新 / 遥测 ----------
        .route("/business/tls/status", get(routes::p2::tls_status))
        .route("/business/tls/selfsigned", post(routes::p2::tls_selfsigned))
        .route("/business/tls/import", post(routes::p2::tls_import))
        .route("/business/tls/acme", post(routes::p2::tls_acme))
        .route(
            "/business/tls/acme/{cert_id}/complete",
            post(routes::p2::tls_acme_complete),
        )
        .route("/business/tls/certs", get(routes::p2::tls_cert_list))
        .route("/business/tls/ca.pem", get(routes::p2::tls_ca_pem))
        .route(
            "/business/tls/settings",
            get(routes::p2::tls_settings_get).put(routes::p2::tls_settings_put),
        )
        .route("/business/tls/restart", post(routes::p2::tls_restart))
        .route(
            "/business/hostenv/install",
            post(routes::p2::hostenv_install),
        )
        .route(
            "/business/hostenv/install-batch",
            post(routes::p2::hostenv_install_batch),
        )
        .route(
            "/business/hostenv/jobs/{job_id}",
            get(routes::p2::hostenv_job_get),
        )
        .route(
            "/business/hostenv/jobs/{job_id}/cancel",
            post(routes::p2::hostenv_cancel),
        )
        .route(
            "/business/hostenv/proxy-check",
            post(routes::p2::hostenv_proxy_check),
        )
        .route(
            "/business/hostenv/fix",
            get(routes::p2::host_fix_get).post(routes::p2::host_fix_create),
        )
        .route("/business/hostd/status", get(routes::p2::hostd_status))
        .route("/business/update/check", get(routes::p2::update_check))
        .route("/business/update/apply", post(routes::p2::update_apply))
        .route(
            "/business/update/rollback",
            post(routes::p2::update_rollback),
        )
        .route(
            "/business/update/proxy-test",
            post(routes::p2::update_proxy_test),
        )
        .route(
            "/business/telemetry/metrics",
            get(routes::p2::telemetry_metrics),
        )
        // ---------- 成熟平台补齐（P0/P1/P2）：主智能体/纠偏/双图/证据/审计/运营 ----------
        .route(
            "/business/task/{task_id}/chat",
            post(routes::ops::task_chat),
        )
        .route(
            "/business/task/{task_id}/steer",
            post(routes::ops::task_steer),
        )
        .route(
            "/business/task/{task_id}/hints",
            get(routes::ops::task_hints),
        )
        .route(
            "/business/task/{task_id}/broadcast",
            post(routes::ops::task_broadcast),
        )
        .route(
            "/business/task/{task_id}/restart",
            post(routes::ops::task_restart),
        )
        .route(
            "/business/task/{task_id}/side-question",
            post(routes::ops::task_side_question),
        )
        .route(
            "/business/task/{task_id}/side-questions",
            get(routes::ops::task_side_questions),
        )
        .route(
            "/business/task/{task_id}/scripts",
            get(routes::ops::task_scripts_list).post(routes::ops::task_scripts_save),
        )
        .route(
            "/business/task/{task_id}/jobs",
            get(routes::ops::task_jobs_list),
        )
        .route(
            "/business/graph/overview",
            get(routes::ops::graph_overview_get),
        )
        .route(
            "/business/scope/policy",
            get(routes::ops::scope_policy_get).put(routes::ops::scope_policy_put),
        )
        .route(
            "/business/task/{task_id}/scope/apply",
            post(routes::ops::task_scope_apply),
        )
        .route(
            "/business/finding/{finding_id}/regression/replay",
            post(routes::ops::finding_regression_replay),
        )
        .route(
            "/business/finding/{finding_id}/self-check",
            post(routes::ops::finding_self_check),
        )
        .route(
            "/business/traffic/{traffic_id}/role",
            post(routes::ops::traffic_set_role),
        )
        .route("/business/audit/tools", get(routes::ops::tool_audit_list))
        .route("/business/logs/recent", get(routes::ops::logs_recent))
        .route("/business/logs/history", get(routes::ops::logs_history))
        .route(
            "/business/diagnostics/export",
            get(routes::ops::diagnostics_export),
        )
        .route(
            "/business/traffic/retention/status",
            get(routes::ops::traffic_retention_status),
        )
        .route(
            "/business/traffic/retention/cleanup",
            post(routes::ops::traffic_retention_cleanup),
        )
        .route("/business/task/batch", post(routes::ops::task_batch))
        .route(
            "/business/task/categories",
            get(routes::ops::task_categories),
        )
        .route(
            "/business/task/category",
            post(asset_guard::task_category_add).put(asset_guard::task_category_edit),
        )
        .route(
            "/business/task/category/{ids}",
            delete(asset_guard::task_category_delete),
        )
        // ---------- 资产拦截（全局黑名单） / 系统工具清单 ----------
        .route(
            "/business/asset-intercept/rules",
            get(asset_guard::asset_intercept_list),
        )
        .route(
            "/business/asset-intercept/rule",
            post(asset_guard::asset_intercept_add).put(asset_guard::asset_intercept_edit),
        )
        .route(
            "/business/asset-intercept/rule/{ids}",
            delete(asset_guard::asset_intercept_delete),
        )
        .route(
            "/business/asset-intercept/changeStatus",
            put(asset_guard::asset_intercept_change_status),
        )
        .route(
            "/business/asset-intercept/check",
            post(asset_guard::asset_intercept_check),
        )
        .route(
            "/business/system-tools/list",
            get(asset_guard::system_tools_list),
        )
        .route(
            "/business/system-tools/override",
            put(asset_guard::system_tool_override_put),
        )
        .route(
            "/business/task/{task_id}/meta",
            put(routes::ops::task_meta_update),
        )
        .route(
            "/business/task/{task_id}/relations",
            get(routes::ops::task_relations_list).post(routes::ops::task_relations_add),
        )
        .route(
            "/business/task/relations/{relation_id}",
            delete(routes::ops::task_relations_delete),
        )
        .route(
            "/business/scheduler/status",
            get(routes::ops::scheduler_status),
        )
        .route(
            "/business/scheduler/peak-valley",
            put(routes::ops::scheduler_peak_valley_put),
        )
        .route("/business/settings/all", get(routes::ops::settings_all))
        .route(
            "/business/settings/traffic-retention",
            put(routes::ops::settings_retention_put),
        )
        .route(
            "/business/hostenv/catalog",
            get(routes::ops::hostenv_catalog),
        )
        .route(
            "/business/capabilities/status",
            get(routes::ops::capabilities_status),
        )
        .route(
            "/business/tool/web-search",
            post(routes::ops::tool_web_search),
        )
        .route("/business/tool/vision", post(routes::ops::tool_vision))
        .route(
            "/business/miniapp/unpack",
            post(routes::ops::miniapp_unpack_handler),
        )
        .route(
            "/business/egress/ssh/{egress_id}/tunnel/start",
            post(routes::ops::egress_tunnel_start),
        )
        .route(
            "/business/egress/ssh/{egress_id}/tunnel/stop",
            post(routes::ops::egress_tunnel_stop),
        )
        .route("/business/egress/tunnels", get(routes::ops::egress_tunnels))
        .route(
            "/business/llm/profile/{profile_id}/role",
            put(routes::ops::llm_role_set),
        )
        .route(
            "/business/llm/pricing",
            get(routes::ops::llm_pricing_list).put(routes::ops::llm_pricing_put),
        )
        .route(
            "/business/vulnintel/sync-state",
            get(routes::ops::vulnintel_sync_state),
        )
        .route(
            "/business/vulnintel/match-assets",
            post(routes::ops::vulnintel_match_assets),
        )
        .route(
            "/business/vulnintel/check-version",
            get(routes::ops::vulnintel_check_version),
        )
        .route(
            "/business/mcp/health/check",
            post(routes::ops::mcp_health_check),
        )
        .route(
            "/business/conversation/{conversation_id}/pin",
            post(routes::ops::conversation_pin),
        )
        .route("/business/webshell/list", get(routes::ops::webshell_list))
        .route(
            "/business/webshell",
            post(routes::ops::webshell_add).put(routes::ops::webshell_edit),
        )
        .route(
            "/business/webshell/{ids}",
            delete(routes::ops::webshell_delete),
        )
        .route(
            "/business/webshell/{webshell_id}/audit",
            post(routes::ops::webshell_audit),
        )
        .route(
            "/business/report/{report_id}/versions",
            get(routes::ops::report_versions),
        )
        .route(
            "/business/report/{report_id}/versions/diff",
            get(routes::ops::report_version_diff),
        )
        .route(
            "/business/report/{report_id}/docx-zip",
            get(routes::ops::report_docx_zip),
        )
        // ---------- P0 WebUI 工作台：任务聚合/批量控制/任务级 CRUD/漏洞/资产 DSL/流量/设置/对话 ----------
        .route(
            "/business/task/{task_id}/workbench",
            get(routes::workbench::task_workbench),
        )
        .route(
            "/business/task/control/batch",
            post(routes::workbench::task_batch_control),
        )
        .route(
            "/business/task/{task_id}/intercept-rules",
            get(routes::workbench::task_rules_list).post(routes::workbench::task_rule_add),
        )
        .route(
            "/business/task/{task_id}/intercept-rules/{rule_id}",
            put(routes::workbench::task_rule_edit).delete(routes::workbench::task_rule_delete),
        )
        .route(
            "/business/task/{task_id}/intercept-rules/{rule_id}/toggle",
            post(routes::workbench::task_rule_toggle),
        )
        .route(
            "/business/task/{task_id}/assets",
            get(routes::workbench::task_assets_list).post(routes::workbench::task_asset_add),
        )
        .route(
            "/business/task/{task_id}/assets/{asset_id}",
            delete(routes::workbench::task_asset_delete),
        )
        .route(
            "/business/task/{task_id}/asset-refs",
            get(routes::workbench::task_asset_refs),
        )
        .route(
            "/business/task/{task_id}/scope",
            get(routes::workbench::task_scope_list).post(routes::workbench::task_scope_add),
        )
        .route(
            "/business/task/{task_id}/scope/{scope_id}",
            delete(routes::workbench::task_scope_delete),
        )
        .route(
            "/business/task/{task_id}/scope/{scope_id}/{decision}",
            post(routes::workbench::task_scope_decide),
        )
        .route(
            "/business/task/{task_id}/quarantine",
            get(routes::workbench::task_quarantine_list),
        )
        .route(
            "/business/task/{task_id}/quarantine/{quarantine_id}",
            delete(routes::workbench::task_quarantine_delete),
        )
        .route(
            "/business/task/{task_id}/scope-violations",
            get(routes::workbench::task_scope_violations),
        )
        .route(
            "/business/task/{task_id}/goals",
            get(routes::workbench::task_goals_list).post(routes::workbench::task_goal_add),
        )
        .route(
            "/business/task/{task_id}/goals/{goal_id}",
            put(routes::workbench::task_goal_edit).delete(routes::workbench::task_goal_delete),
        )
        .route(
            "/business/task/{task_id}/constraints",
            get(routes::workbench::task_constraints_list)
                .post(routes::workbench::task_constraint_add),
        )
        .route(
            "/business/task/{task_id}/constraints/{constraint_id}",
            put(routes::workbench::task_constraint_edit)
                .delete(routes::workbench::task_constraint_delete),
        )
        .route(
            "/business/task/{task_id}/llm",
            get(routes::workbench::task_llm_get).put(routes::workbench::task_llm_put),
        )
        .route(
            "/business/task/{task_id}/intents",
            get(routes::workbench::task_intents_list),
        )
        .route(
            "/business/task/{task_id}/intents/rerun-blocked",
            post(routes::workbench::task_intents_rerun_blocked),
        )
        .route(
            "/business/task/{task_id}/intents/{intent_id}/control",
            post(routes::workbench::task_intent_control),
        )
        .route(
            "/business/task/{task_id}/intents/{intent_id}/messages",
            get(routes::workbench::task_intent_messages)
                .post(routes::workbench::task_intent_message),
        )
        .route(
            "/business/task/{task_id}/coverage-graph",
            get(routes::workbench::task_coverage_graph),
        )
        .route(
            "/business/finding/groups",
            get(routes::workbench::finding_groups),
        )
        .route(
            "/business/finding/retests/active",
            get(routes::workbench::finding_retests_active),
        )
        .route(
            "/business/finding/asset-tree",
            get(routes::workbench::finding_asset_tree),
        )
        .route(
            "/business/finding/export-zip",
            get(routes::workbench::finding_export_zip),
        )
        .route(
            "/business/finding/{finding_id}/deepen",
            post(routes::workbench::finding_deepen),
        )
        .route(
            "/business/asset/search",
            get(routes::workbench::asset_search),
        )
        .route(
            "/business/asset/counts",
            get(routes::workbench::asset_counts),
        )
        .route(
            "/business/traffic/exchange",
            get(routes::workbench::traffic_exchange),
        )
        .route(
            "/business/traffic/blob",
            get(routes::workbench::traffic_blob),
        )
        .route(
            "/business/traffic/all",
            delete(routes::workbench::traffic_delete_all),
        )
        .route(
            "/business/traffic/export",
            get(routes::workbench::traffic_export),
        )
        .route(
            "/business/cleanup/jobs",
            get(routes::workbench::cleanup_jobs_list),
        )
        .route(
            "/business/cleanup/jobs/{cleanup_id}/retry",
            post(routes::workbench::cleanup_job_retry),
        )
        .route(
            "/business/settings/full",
            get(routes::workbench::settings_full),
        )
        .route("/business/settings", put(routes::workbench::settings_put))
        .route(
            "/business/settings/security",
            put(routes::workbench::settings_security_put),
        )
        .route(
            "/business/settings/web-search/test",
            post(routes::workbench::settings_web_search_test),
        )
        .route(
            "/business/mfa/recovery-codes",
            get(routes::workbench::mfa_recovery_get),
        )
        .route(
            "/business/mfa/recovery-codes/regenerate",
            post(routes::workbench::mfa_recovery_regenerate),
        )
        .route(
            "/business/conversations",
            get(routes::chat::conversations_list),
        )
        .route(
            "/business/conversations/batch-delete",
            post(routes::chat::conversations_batch_delete),
        )
        .route(
            "/business/conversations/{conversation_id}",
            patch(routes::chat::conversation_patch),
        )
        .route(
            "/business/conversations/{conversation_id}/messages",
            get(routes::chat::conversation_messages_detail),
        )
        .route(
            "/business/conversations/{conversation_id}/upload",
            post(routes::chat::conversation_upload),
        )
        .route(
            "/business/chat-uploads/{name}",
            get(routes::chat::chat_upload_get),
        )
        .route("/business/chat/mentions", get(routes::chat::chat_mentions))
        .route(
            "/business/task/{task_id}/chat/stream",
            post(routes::chat::task_chat_stream),
        )
        .route(
            "/business/task/{task_id}/chat/stop",
            post(routes::chat::task_chat_stop),
        )
        .route("/business/search", get(routes::chat::global_search))
        .route(
            "/business/sidebar-status",
            get(routes::chat::sidebar_status),
        )
        .route("/business/tasks/active", get(routes::chat::tasks_active))
        .route("/business/stats", get(routes::chat::stats_overview))
        // ---------- P1/P2 扩展：Agent 配置/提示词/触发器/可见性、技能文件树、MCP 调用、SSE 流、情报运营、通知、资源/GC ----------
        .route("/business/agents", get(routes::p1::agents_overview))
        .route("/business/agents/{agent_key}", get(routes::p1::agent_get))
        .route(
            "/business/agents/{agent_key}/config",
            put(routes::p1::agent_config_put),
        )
        .route(
            "/business/agents/{agent_key}/prompt",
            get(routes::p1::agent_prompt_get).put(routes::p1::agent_prompt_put),
        )
        .route(
            "/business/agents/{agent_key}/prompt/versions",
            get(routes::p1::agent_prompt_versions),
        )
        .route(
            "/business/agents/{agent_key}/prompt/reset",
            post(routes::p1::agent_prompt_reset),
        )
        .route(
            "/business/agents/{agent_key}/prompt/preview",
            post(routes::p1::agent_prompt_preview),
        )
        .route(
            "/business/agents/{agent_key}/prompt/chain",
            get(routes::p1::agent_prompt_chain),
        )
        .route(
            "/business/agents/{agent_key}/triggers",
            get(routes::p1::agent_triggers_list).post(routes::p1::agent_trigger_add),
        )
        .route(
            "/business/agents/{agent_key}/triggers/run/{task_id}",
            post(routes::p1::agent_triggers_run),
        )
        .route(
            "/business/triggers/{trigger_id}",
            put(routes::p1::agent_trigger_edit).delete(routes::p1::agent_trigger_delete),
        )
        .route(
            "/business/agents/{agent_key}/visibility",
            get(routes::p1::agent_visibility_get).put(routes::p1::agent_visibility_put),
        )
        .route(
            "/business/agents/{agent_key}/llm-route",
            get(routes::p1::agent_llm_route),
        )
        .route(
            "/business/agents/{agent_key}/llm-overrides",
            post(routes::p1::agent_llm_override_put),
        )
        .route(
            "/business/agents/{agent_key}/llm-overrides/{profile_id}",
            delete(routes::p1::agent_llm_override_delete),
        )
        .route("/business/skills", get(routes::p1::skills_list))
        .route("/business/skills/upload", post(routes::p1::skill_upload))
        .route("/business/skills/missing", get(routes::p1::skills_missing))
        .route("/business/skills/{name}", delete(routes::p1::skill_delete))
        .route(
            "/business/skills/{name}/files",
            get(routes::p1::skill_files_list),
        )
        .route(
            "/business/skills/{name}/files/{*path}",
            get(routes::p1::skill_file_read)
                .put(routes::p1::skill_file_write)
                .delete(routes::p1::skill_file_delete),
        )
        .route(
            "/business/skills/{name}/dirs",
            post(routes::p1::skill_dir_create),
        )
        .route(
            "/business/skills/{name}/usage",
            get(routes::p1::skill_usage),
        )
        .route(
            "/business/skills/{name}/meta",
            put(routes::p1::skill_meta_put),
        )
        .route(
            "/business/mcp/{server_id}/refresh",
            post(routes::p1::mcp_refresh),
        )
        .route("/business/mcp/{server_id}/call", post(routes::p1::mcp_call))
        .route("/business/logs/stream", get(routes::p1::logs_stream))
        .route(
            "/business/task/{task_id}/activity/stream",
            get(routes::p1::task_activity_stream),
        )
        .route(
            "/business/vulnintel/status",
            get(routes::p1::vulnintel_status),
        )
        .route(
            "/business/vulnintel/config",
            put(routes::p1::vulnintel_config_put),
        )
        .route(
            "/business/vulnintel/sync/cancel",
            post(routes::p1::vulnintel_sync_cancel),
        )
        .route(
            "/business/vulnintel/probe",
            post(routes::p1::vulnintel_probe),
        )
        .route(
            "/business/vulnintel/epss/import",
            post(routes::p1::vulnintel_epss_import),
        )
        .route(
            "/business/vulnintel/pocs/import",
            post(routes::p1::vulnintel_pocs_import),
        )
        .route(
            "/business/vulnintel/nuclei/sync",
            post(routes::p1::vulnintel_nuclei_sync),
        )
        .route(
            "/business/knowledge/stats",
            get(routes::p1::knowledge_stats),
        )
        .route(
            "/business/knowledge/facets",
            get(routes::p1::knowledge_facets),
        )
        .route("/business/notify/meta", get(routes::p1::notify_meta))
        .route(
            "/business/notify/settings",
            get(routes::platform2::notify_settings_get).put(routes::platform2::notify_settings_put),
        )
        .route("/business/report/{report_id}", put(routes::p1::report_edit))
        .route(
            "/business/resource",
            get(routes::p1::resource_status).put(routes::p1::resource_put),
        )
        .route(
            "/business/resource/retune",
            post(routes::p1::resource_retune),
        )
        .route("/business/gc", post(routes::p1::gc_run))
        // ---------- P2 红队增强：C2 启停/Payload、WebShell 探测/交互/资产/审计、出口总览 ----------
        .route(
            "/business/c2n/listeners/{listener_id}/start",
            post(routes::p2ext::c2_listener_start),
        )
        .route(
            "/business/c2n/listeners/{listener_id}/stop",
            post(routes::p2ext::c2_listener_stop),
        )
        .route(
            "/business/c2n/listeners/{listener_id}/payload",
            post(routes::p2ext::c2_listener_payload),
        )
        .route(
            "/business/c2n/sessions/{session_id}/approve",
            post(routes::p2ext::c2_session_approve),
        )
        .route(
            "/business/c2n/tasks/{task_id}/approve",
            post(routes::p2ext::c2_task_approve),
        )
        .route(
            "/business/c2n/tasks/{task_id}/cancel",
            post(routes::p2ext::c2_task_cancel),
        )
        .route(
            "/business/webshells",
            get(routes::ops::webshell_list)
                .post(routes::ops::webshell_add)
                .put(routes::ops::webshell_edit),
        )
        .route(
            "/business/webshells/probe-all",
            post(routes::p2ext::webshell_probe_all),
        )
        .route(
            "/business/webshells/{webshell_id}",
            delete(routes::ops::webshell_delete),
        )
        .route(
            "/business/webshells/{webshell_id}/probe",
            post(routes::p2ext::webshell_probe),
        )
        .route(
            "/business/webshells/{webshell_id}/exec",
            post(routes::p2ext::webshell_exec),
        )
        .route(
            "/business/webshells/{webshell_id}/register-asset",
            post(routes::p2ext::webshell_register_asset),
        )
        .route(
            "/business/webshells/{webshell_id}/audit",
            get(routes::p2ext::webshell_audit_list),
        )
        .route("/business/egress/status", get(routes::p2ext::egress_status))
        .route(
            "/business/api-token/list",
            get(routes::advanced::api_token_list),
        )
        .route(
            "/business/api-token",
            post(routes::advanced::api_token_create),
        )
        .route(
            "/business/api-token/{token_id}",
            delete(routes::advanced::api_token_revoke),
        )
        .route(
            "/business/config/audit",
            get(routes::advanced::config_audit_list),
        )
        .route(
            "/business/llm/cost-report",
            get(routes::advanced::llm_cost_report),
        )
        .route(
            "/business/artifact/{artifact_id}/preview",
            get(routes::advanced::artifact_preview),
        )
        .route(
            "/business/artifact/{artifact_id}/preview/meta",
            get(routes::advanced::artifact_preview_meta),
        )
        .route(
            "/business/artifact/{artifact_id}/preview/page/{page}",
            get(routes::advanced::artifact_preview_page),
        )
        .route(
            "/business/artifact/{artifact_id}/preview/regenerate",
            post(routes::advanced::artifact_preview_regenerate),
        )
        .route(
            "/business/artifact/{artifact_id}/data-preview",
            get(routes::advanced::artifact_data_preview),
        )
        .route(
            "/business/finding/{finding_id}/auto-retest",
            post(routes::advanced::finding_retest),
        )
        .route(
            "/business/finding/{finding_id}/auto-retests",
            get(routes::advanced::finding_retests),
        )
        .route(
            "/business/asset/enrich",
            post(routes::advanced::asset_enrich),
        )
        .route(
            "/business/telemetry/status",
            get(routes::p2::telemetry_metrics),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            routes::monitor::oper_log_middleware,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ));

    let cors = cors_layer(&state.config.cors_origins);
    let runtime_prefix = state
        .settings
        .lock()
        .get("sys.admin.pathPrefix")
        .cloned()
        .unwrap_or_default();
    let prefix = if runtime_prefix.trim().is_empty() {
        state
            .config
            .admin_path_prefix
            .trim()
            .trim_end_matches('/')
            .to_string()
    } else {
        runtime_prefix.trim().trim_end_matches('/').to_string()
    };
    let metrics = state.telemetry.clone();
    let log_ring = state.logs.clone();
    let health_state = state.clone();
    let guard_state = state.clone();
    let app = public
        .merge(protected)
        .with_state(state)
        .layer(cors)
        .layer(middleware::from_fn(redact_path_middleware))
        .layer(middleware::from_fn(
            move |req: axum::extract::Request, next: middleware::Next| {
                let m = metrics.clone();
                let logs = log_ring.clone();
                async move {
                    let method = req.method().as_str().to_string();
                    let path = req.uri().path().to_string();
                    let started = std::time::Instant::now();
                    let resp = next.run(req).await;
                    let status = resp.status().as_u16();
                    let ms = started.elapsed().as_millis() as u64;
                    m.record(&method, &path, status, ms);
                    // 写入实时日志环：变更类请求与所有错误响应（跳过健康检查/指标/SSE 长连接）
                    let skip = path == "/health"
                        || path == "/readyz"
                        || path == "/metrics"
                        || path.contains("/logs/stream")
                        || path.contains("/stream");
                    if !skip {
                        let is_mutation = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
                        if status >= 500 {
                            logs.push(
                                "error",
                                "api",
                                &format!("{method} {path} -> {status} ({ms}ms)"),
                            );
                        } else if status >= 400 {
                            logs.push(
                                "warn",
                                "api",
                                &format!("{method} {path} -> {status} ({ms}ms)"),
                            );
                        } else if is_mutation {
                            logs.push(
                                "info",
                                "api",
                                &format!("{method} {path} -> {status} ({ms}ms)"),
                            );
                        }
                    }
                    resp
                }
            },
        ));
    let app = app.layer(middleware::from_fn(move |req, next| {
        let st = guard_state.clone();
        async move { admin_host_guard(st, req, next).await }
    }));
    let app = if prefix.is_empty() {
        app.fallback(not_found)
    } else {
        // 管理面路径前缀：全部接口挂载到前缀下，仅 /health 保留在根路径供 Tunnel / 探针使用
        Router::new()
            .route("/health", get(health))
            .nest(&prefix, app)
    };
    health_state.logs.push(
        "info",
        "server",
        &format!(
            "ruoyi 服务已就绪（{}，监听管理面 API；日志落库间隔 1.5s）",
            health_state.started_time
        ),
    );
    routes::ops::spawn_mcp_health_loop(health_state.clone());
    scheduler::spawn_log_flusher(health_state.clone());
    engine::spawn_recovery(health_state.clone());
    scheduler::spawn_scheduler(health_state);
    app
}

/// 全局响应脱敏中间件：把所有文本 / JSON 响应中的 GitHub Actions 运行器绝对路径
/// 改写为相对路径（规则见 `redact` 模块），对全部接口生效。
async fn redact_path_middleware(
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let resp = next.run(req).await;
    let (mut parts, body) = resp.into_parts();
    if parts.status == StatusCode::SWITCHING_PROTOCOLS {
        return axum::response::Response::from_parts(parts, body);
    }
    if parts
        .headers
        .contains_key(axum::http::header::CONTENT_ENCODING)
    {
        return axum::response::Response::from_parts(parts, body);
    }
    let ct = parts
        .headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let textual = ct.contains("json")
        || ct.starts_with("text/")
        || ct.contains("javascript")
        || ct.contains("xml")
        || ct.contains("x-www-form-urlencoded");
    if !textual || ct.contains("text/event-stream") {
        return axum::response::Response::from_parts(parts, body);
    }
    const MAX: usize = 64 * 1024 * 1024;
    if let Some(n) = parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if n > MAX {
            return axum::response::Response::from_parts(parts, body);
        }
    } else if !ct.contains("json") {
        // 未知长度的非 JSON 流式响应不缓冲，避免影响大文件下载
        return axum::response::Response::from_parts(parts, body);
    }
    match axum::body::to_bytes(body, MAX).await {
        Ok(bytes) => {
            let out = match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    let cleaned = crate::redact::sanitize_text(text);
                    if cleaned == text {
                        bytes
                    } else {
                        bytes::Bytes::from(cleaned)
                    }
                }
                Err(_) => bytes,
            };
            parts.headers.remove(axum::http::header::CONTENT_LENGTH);
            if let Ok(v) = HeaderValue::from_str(&out.len().to_string()) {
                parts.headers.insert(axum::http::header::CONTENT_LENGTH, v);
            }
            axum::response::Response::from_parts(parts, axum::body::Body::from(out))
        }
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            r#"{"code":502,"msg":"响应过大，无法脱敏输出"}"#,
        )
            .into_response(),
    }
}

/// 管理面 Host 白名单守卫（`RUOYI_ADMIN_HOST_ALLOW` 或系统设置 sys.admin.hostAllow，逗号分隔，支持 `*`）。
async fn admin_host_guard(
    state: AppState,
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let allow = {
        let override_val = state
            .settings
            .lock()
            .get("sys.admin.hostAllow")
            .cloned()
            .unwrap_or_default();
        if override_val.trim().is_empty() {
            state.config.admin_host_allow.trim().to_string()
        } else {
            override_val.trim().to_string()
        }
    };
    if allow.trim().is_empty() {
        return next.run(req).await;
    }
    let host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed: Vec<String> = allow
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let matched = allowed.iter().any(|a| {
        if a == "*" || a == &host {
            true
        } else if let Some(suffix) = a.strip_prefix("*.") {
            host == suffix || host.ends_with(&format!(".{suffix}"))
        } else {
            false
        }
    });
    if allowed.is_empty() || matched {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(
                json!({ "code": 403, "msg": "Host 不在管理面白名单内（RUOYI_ADMIN_HOST_ALLOW）" }),
            ),
        )
            .into_response()
    }
}

/// 跨域策略：默认允许任意来源（适配 Cloudflare Workers 前端直连或经 Worker 代理）；
/// 设置 `RUOYI_CORS_ORIGINS=https://a.example.com,https://b.example.com` 可收紧白名单。
fn cors_layer(origins_cfg: &str) -> CorsLayer {
    let trimmed = origins_cfg.trim();
    let layer = CorsLayer::new()
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers([HeaderName::from_static("content-disposition")])
        .max_age(std::time::Duration::from_secs(3600));
    if trimmed.is_empty() || trimmed == "*" {
        layer.allow_origin(Any)
    } else {
        let list: Vec<HeaderValue> = trimmed
            .split(',')
            .filter_map(|s| s.trim().parse::<HeaderValue>().ok())
            .collect();
        if list.is_empty() {
            layer.allow_origin(Any)
        } else {
            layer.allow_origin(AllowOrigin::list(list))
        }
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({
        "msg": "操作成功",
        "code": code::SUCCESS,
        "status": "UP",
        "service": "ruoyi",
        "framework": "ruoyi（若依）Rust 重构版",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn version() -> Json<serde_json::Value> {
    Json(RuoYi::ok_extra(json!({
        "name": "ruoyi",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Rust 重构的 AI 自主渗透测试平台（融合 HarnessMM EDG/GDR/CCS + FreeHand 极简运行时 + BabelTele 强制通信）"
    })))
}

async fn not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(RuoYi::err(code::NOT_FOUND, "请求地址不存在")),
    )
}

pub use routes::run::execute_task_pipeline;
