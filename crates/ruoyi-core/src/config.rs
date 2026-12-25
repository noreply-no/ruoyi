//! 全局配置：可由环境变量与命令行覆盖。
//!
//! 数据库使用外部 PostgreSQL（远程数据库），保证 GitHub Actions 等无状态运行环境在
//! 多次接棒（job 重启 / 下一轮 workflow）之间数据不丢失。
//! 连接串读取优先级：`DATABASE_URL` > `RUOYI_PG_DSN` > 本地默认值。

use std::path::PathBuf;

pub const DEFAULT_PG_DSN: &str =
    "postgres://postgres:postgres@127.0.0.1:5432/ruoyi?sslmode=disable";

#[derive(Debug, Clone)]
pub struct AppConfig {
    /// 监听地址，默认 `127.0.0.1:8080`（与 ruoyi-api.md 的 BaseURL 一致）
    pub addr: String,
    /// PostgreSQL 连接串（支持 sslmode=require 等远程 TLS 连接）
    pub pg_dsn: String,
    /// 是否跳过 PostgreSQL TLS 证书校验（自签证书/内网测试用，生产不建议）
    pub pg_ssl_accept_invalid: bool,
    /// 数据目录（上传、工作区、导出文件、任务 transcript）
    pub data_dir: PathBuf,
    /// JWT 签名密钥
    pub jwt_secret: String,
    /// Token 有效期（分钟）
    pub token_expire_minutes: i64,
    /// 是否开启验证码
    pub captcha_enabled: bool,
    /// 默认 BabelTele 压缩档位（BT-L0..BT-L3）
    pub babeltele_tier: String,
    /// 允许跨域的前端来源（逗号分隔；`*` 表示任意来源，默认 `*`，适配 Cloudflare Workers 前端）
    pub cors_origins: String,
    /// 对外公开的基础 URL（如 Cloudflare Tunnel 域名 `https://ruoyi-api.example.com`），用于拼接上传文件 URL；留空则按请求头推断
    pub public_base_url: String,
    /// 管理面 Host 白名单（逗号分隔；留空不限制；设置后仅允许这些 Host 访问）
    pub admin_host_allow: String,
    /// 管理面路径前缀（如 `/ruoyi-admin`；留空不启用；启用后全部接口挂载到该前缀下，仅 /health 保留在根路径）
    pub admin_path_prefix: String,
    /// OpenTelemetry OTLP/HTTP 端点（如 `http://127.0.0.1:4318`；留空仅本地指标）
    pub otel_endpoint: String,
    /// 自更新检查地址（返回 `{version,url,notes}` JSON；留空禁用在线检查）
    pub update_url: String,
    /// 宿主环境安装命令模板（含 `{tool}` 占位符；留空则只探测不安装）
    pub host_install_cmd: String,
    /// 是否允许自动执行宿主安装命令（默认 false，防止 CI 环境误装）
    pub allow_install: bool,
    /// 是否允许自更新实际替换当前二进制（默认 false，仅下载并记录）
    pub update_exec: bool,
    /// 是否启用 hostd 特权助手模式（仅状态展示）
    pub hostd_enabled: bool,
    /// LLM 网关（OpenAI 兼容）
    pub llm_base_url: String,
    pub llm_api_key: String,
    pub llm_model: String,
    /// 仅测试/自检使用：显式允许确定性 Mock 执行（默认 false；生产运行不再静默回退 Mock）
    pub allow_mock_execution: bool,
    /// 是否把 Agent 的 bash/工具命令放入 Docker 沙箱容器执行（默认 false = 宿主机）
    pub sandbox_enabled: bool,
    /// 沙箱镜像（内置 Kali 工具链，见 deploy/sandbox/Dockerfile）
    pub sandbox_image: String,
    /// 沙箱容器网络（默认 ruoyi-sandbox-net，与平台管理面隔离）
    pub sandbox_network: String,
    /// 追加给 `docker run` 的额外参数（空格分隔，如 `--memory 2g`）
    pub sandbox_extra_args: String,
    /// 宿主侧数据目录（当 ruoyi 自身运行在容器内时，用于把任务工作目录正确挂载进沙箱容器）
    pub sandbox_host_data_dir: String,
    /// 全局出口代理（http/https/socks5；代理池 `biz_proxy` 为空时所有目标流量走它，空=直连）
    pub global_proxy: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:8080".to_string(),
            pg_dsn: DEFAULT_PG_DSN.to_string(),
            pg_ssl_accept_invalid: false,
            data_dir: PathBuf::from("data"),
            jwt_secret: "ruoyi-rust-jwt-secret-change-me-in-production-0123456789abcdef"
                .to_string(),
            token_expire_minutes: 720,
            captcha_enabled: true,
            babeltele_tier: "BT-L2".to_string(),
            cors_origins: "*".to_string(),
            public_base_url: String::new(),
            admin_host_allow: String::new(),
            admin_path_prefix: String::new(),
            otel_endpoint: String::new(),
            update_url: String::new(),
            host_install_cmd: String::new(),
            allow_install: false,
            update_exec: false,
            hostd_enabled: false,
            llm_base_url: String::new(),
            llm_api_key: String::new(),
            llm_model: String::new(),
            allow_mock_execution: false,
            sandbox_enabled: false,
            sandbox_image: "ruoyi-sandbox:kali".to_string(),
            sandbox_network: "ruoyi-sandbox-net".to_string(),
            sandbox_extra_args: String::new(),
            sandbox_host_data_dir: String::new(),
            global_proxy: String::new(),
        }
    }
}

impl AppConfig {
    /// 读取环境变量覆盖默认值。
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("RUOYI_ADDR") {
            if !v.trim().is_empty() {
                cfg.addr = v;
            }
        }
        // 数据库连接串：DATABASE_URL 优先（GitHub Actions / 常见 PaaS 约定），其次 RUOYI_PG_DSN
        for key in ["DATABASE_URL", "RUOYI_PG_DSN"] {
            if let Ok(v) = std::env::var(key) {
                if !v.trim().is_empty() {
                    cfg.pg_dsn = v.trim().to_string();
                    break;
                }
            }
        }
        if let Ok(v) = std::env::var("RUOYI_PG_SSL_ACCEPT_INVALID") {
            cfg.pg_ssl_accept_invalid = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("RUOYI_DATA_DIR") {
            if !v.trim().is_empty() {
                cfg.data_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("RUOYI_JWT_SECRET") {
            if !v.trim().is_empty() {
                cfg.jwt_secret = v;
            }
        }
        if let Ok(v) = std::env::var("RUOYI_TOKEN_EXPIRE_MINUTES") {
            if let Ok(n) = v.parse::<i64>() {
                cfg.token_expire_minutes = n;
            }
        }
        if let Ok(v) = std::env::var("RUOYI_CAPTCHA_ENABLED") {
            cfg.captcha_enabled = !(v == "0" || v.eq_ignore_ascii_case("false"));
        }
        if let Ok(v) = std::env::var("RUOYI_BABELTELE_TIER") {
            if !v.trim().is_empty() {
                cfg.babeltele_tier = v;
            }
        }
        if let Ok(v) = std::env::var("RUOYI_CORS_ORIGINS") {
            cfg.cors_origins = v;
        }
        if let Ok(v) = std::env::var("RUOYI_PUBLIC_BASE_URL") {
            cfg.public_base_url = v.trim().trim_end_matches('/').to_string();
        }
        if let Ok(v) = std::env::var("RUOYI_ADMIN_HOST_ALLOW") {
            cfg.admin_host_allow = v;
        }
        if let Ok(v) = std::env::var("RUOYI_ADMIN_PATH_PREFIX") {
            let p = v.trim().trim_end_matches('/').to_string();
            if p.is_empty() || p.starts_with('/') {
                cfg.admin_path_prefix = p;
            } else {
                cfg.admin_path_prefix = format!("/{p}");
            }
        }
        if let Ok(v) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
            cfg.otel_endpoint = v.trim().trim_end_matches('/').to_string();
        }
        if let Ok(v) = std::env::var("RUOYI_UPDATE_URL") {
            cfg.update_url = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("RUOYI_HOST_INSTALL_CMD") {
            cfg.host_install_cmd = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("RUOYI_ALLOW_INSTALL") {
            cfg.allow_install = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("RUOYI_UPDATE_EXEC") {
            cfg.update_exec = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("RUOYI_HOSTD_ENABLED") {
            cfg.hostd_enabled = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("RUOYI_LLM_BASE_URL") {
            cfg.llm_base_url = v;
        }
        if let Ok(v) = std::env::var("RUOYI_LLM_API_KEY") {
            cfg.llm_api_key = v;
        }
        if let Ok(v) = std::env::var("RUOYI_LLM_MODEL") {
            cfg.llm_model = v;
        }
        if let Ok(v) = std::env::var("RUOYI_ALLOW_MOCK_EXECUTION") {
            cfg.allow_mock_execution = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("RUOYI_SANDBOX_ENABLED") {
            cfg.sandbox_enabled = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("RUOYI_SANDBOX_IMAGE") {
            if !v.trim().is_empty() {
                cfg.sandbox_image = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("RUOYI_SANDBOX_NETWORK") {
            if !v.trim().is_empty() {
                cfg.sandbox_network = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("RUOYI_SANDBOX_EXTRA_ARGS") {
            cfg.sandbox_extra_args = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("RUOYI_SANDBOX_HOST_DATA_DIR") {
            cfg.sandbox_host_data_dir = v.trim().trim_end_matches('/').to_string();
        }
        // 全局出口代理（部署时指向本机 ProxyCat 代理池，例如 http://127.0.0.1:1080）
        for key in ["RUOYI_GLOBAL_PROXY", "GLOBAL_PROXY"] {
            if let Ok(v) = std::env::var(key) {
                if !v.trim().is_empty() {
                    cfg.global_proxy = v.trim().to_string();
                    break;
                }
            }
        }
        cfg
    }
}
