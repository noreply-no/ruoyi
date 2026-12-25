//! ruoyi（若依）命令行入口。

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ruoyi_babeltele::compiler::{Tier, compile};
use ruoyi_babeltele::decode::decode;
use ruoyi_babeltele::fidelity::fidelity_check;
use ruoyi_babeltele::lexicon;
use ruoyi_core::config::AppConfig;
use ruoyi_harness::{
    HarnessRuntime, MockBashExecutor, MockProvider, RunOptions, build_pentest_harness_graph,
};
use ruoyi_server::build_router;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "ruoyi",
    version,
    about = "ruoyi（若依）— Rust 重构的后台管理系统（HarnessMM EDG/GDR/CCS + FreeHand 极简运行时 + BabelTele 通信）"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 启动若依风格 HTTP API 服务（默认 127.0.0.1:8080，数据存远程 PostgreSQL）
    Serve {
        #[arg(long)]
        addr: Option<String>,
        /// PostgreSQL 连接串（也可用环境变量 DATABASE_URL / RUOYI_PG_DSN）
        #[arg(long, alias = "database-url")]
        pg_dsn: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 关闭登录验证码（仅本地调试用）
        #[arg(long)]
        no_captcha: bool,
    },
    /// 初始化/迁移 PostgreSQL 数据库并写入若依 + ruoyi种子数据
    Migrate {
        /// PostgreSQL 连接串（也可用环境变量 DATABASE_URL / RUOYI_PG_DSN）
        #[arg(long, alias = "database-url")]
        pg_dsn: Option<String>,
    },
    /// BabelTele（巴别语）协议工具
    Bt {
        #[command(subcommand)]
        cmd: BtCmd,
    },
    /// Harness（EDG + GDR/CCS + FreeHand 极简运行时）离线演示
    Harness {
        #[command(subcommand)]
        cmd: HarnessCmd,
    },
    /// 重置指定用户口令（运维脚本用；直接更新 PostgreSQL）
    ResetPassword {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        #[arg(long, alias = "database-url")]
        pg_dsn: Option<String>,
    },
    /// 预装宿主工具：按内置配方安装全部缺失工具（apt / pip / GitHub Release / 安装脚本）
    HostenvInstall {
        /// 安装目录中所有缺失工具
        #[arg(long)]
        all: bool,
        /// 仅安装指定工具（名称见宿主工具目录）
        #[arg(long)]
        tool: Option<String>,
        /// 即使探测为可用也重新安装（配合 --all）
        #[arg(long)]
        force: bool,
    },
    /// 版本与架构信息
    Version,
}

#[derive(Subcommand)]
enum BtCmd {
    /// 编译自然语言为 BabelTele（默认 BT-L2）
    Compile {
        text: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value = "BT-L2")]
        tier: String,
    },
    /// 回译 BabelTele 为近似中文
    Decode { text: String },
    /// 保真校验：实体保留率必须为 1.0
    Check {
        #[arg(long)]
        src: PathBuf,
        #[arg(long)]
        dst: PathBuf,
    },
    /// 查看内嵌词表统计
    List,
}

#[derive(Subcommand)]
enum HarnessCmd {
    /// 运行默认 Mock 演示：EDG + GDR/CCS 3 次替换 + Token 账本
    Demo {
        #[arg(long, default_value = "BT-L2")]
        tier: String,
        #[arg(
            long,
            default_value = "对授权目标 http://127.0.0.1:8080 进行越权测试并登记可复现证据"
        )]
        goal: String,
        #[arg(long)]
        workdir: Option<PathBuf>,
    },
    /// 打印 EDG 执行决策图
    Graph,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            addr,
            pg_dsn,
            data_dir,
            no_captcha,
        } => serve(addr, pg_dsn, data_dir, no_captcha).await,
        Commands::Migrate { pg_dsn } => migrate(pg_dsn),
        Commands::Bt { cmd } => bt(cmd),
        Commands::Harness { cmd } => harness(cmd).await,
        Commands::ResetPassword {
            username,
            password,
            pg_dsn,
        } => reset_password(&username, &password, pg_dsn),
        Commands::HostenvInstall { all, tool, force } => hostenv_install(all, tool, force).await,
        Commands::Version => {
            println!("ruoyi（若依）v{}", env!("CARGO_PKG_VERSION"));
            println!(
                "Rust 重构版 · 融合 HarnessMM（EDG/GDR/CCS）与 FreeHand（极简运行时）· BabelTele 强制 Agent 通信"
            );
            println!(
                "crates: ruoyi-core / ruoyi-babeltele / ruoyi-harness / ruoyi-domain / ruoyi-store / ruoyi-server / ruoyi-cli"
            );
            Ok(())
        }
    }
}

async fn hostenv_install(all: bool, tool: Option<String>, force: bool) -> Result<()> {
    if let Some(t) = tool {
        let name = t.trim().to_string();
        if name.is_empty() {
            bail!("--tool 不能为空");
        }
        match ruoyi_server::host_install::install_tool(&name, Default::default()).await {
            Ok(msg) => {
                println!("[ok] {msg}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("[fail] {name}: {e}");
                std::process::exit(1);
            }
        }
    }
    if !all {
        bail!("请指定 --all 安装全部缺失工具，或 --tool <名称> 安装单个工具");
    }
    let failed = ruoyi_server::host_install::install_all(force).await;
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

fn mask_dsn(dsn: &str) -> String {
    // 隐藏连接串中的口令，避免日志泄露
    if let Some(scheme_end) = dsn.find("://") {
        let rest = &dsn[scheme_end + 3..];
        if let Some(at) = rest.rfind('@') {
            let creds = &rest[..at];
            let host_part = &rest[at..];
            if let Some(colon) = creds.find(':') {
                return format!(
                    "{}://{}:***{}",
                    &dsn[..scheme_end],
                    &creds[..colon],
                    host_part
                );
            }
        }
    }
    dsn.to_string()
}

fn migrate(pg_dsn: Option<String>) -> Result<()> {
    let mut cfg = AppConfig::from_env();
    if let Some(dsn) = pg_dsn {
        cfg.pg_dsn = dsn;
    }
    let db = Db::connect_with_ssl(&cfg.pg_dsn, cfg.pg_ssl_accept_invalid)
        .with_context(|| format!("连接 PostgreSQL 失败: {}", mask_dsn(&cfg.pg_dsn)))?;
    seed_all(&db)?;
    println!("PostgreSQL 数据库已就绪：{}", mask_dsn(&cfg.pg_dsn));
    println!(
        "  sys_user={} sys_role={} sys_menu={} biz_task={} biz_finding={} biz_agent={}",
        db.count("sys_user", "", &[])?,
        db.count("sys_role", "", &[])?,
        db.count("sys_menu", "", &[])?,
        db.count("biz_task", "", &[])?,
        db.count("biz_finding", "", &[])?,
        db.count("biz_agent", "", &[])?
    );
    println!(
        "初始管理员账号/密码由环境变量 RUOYI_ADMIN_USERNAME / RUOYI_ADMIN_PASSWORD 注入（仅首次空库 seed 生效）"
    );
    Ok(())
}

async fn serve(
    addr: Option<String>,
    pg_dsn: Option<String>,
    data_dir: Option<PathBuf>,
    no_captcha: bool,
) -> Result<()> {
    let mut cfg = AppConfig::from_env();
    if let Some(a) = addr {
        cfg.addr = a;
    }
    if let Some(dsn) = pg_dsn {
        cfg.pg_dsn = dsn;
    }
    if let Some(d) = data_dir {
        cfg.data_dir = d;
    }
    if no_captcha {
        cfg.captcha_enabled = false;
    }
    std::fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("创建数据目录失败: {}", cfg.data_dir.display()))?;
    let db = Db::connect_with_ssl(&cfg.pg_dsn, cfg.pg_ssl_accept_invalid)
        .with_context(|| format!("连接 PostgreSQL 失败: {}", mask_dsn(&cfg.pg_dsn)))?;
    seed_all(&db)?;
    if no_captcha {
        db.execute("UPDATE sys_config SET config_value = 'false' WHERE config_key = 'sys.account.captchaEnabled'", &[])?;
    }
    let addr = cfg.addr.clone();
    let dsn_display = mask_dsn(&cfg.pg_dsn);
    let data_dir = cfg.data_dir.display().to_string();
    let state = AppState::new(db, cfg);
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("监听 {addr} 失败"))?;
    println!("==============================================================");
    println!("  ruoyi（若依）v{} 服务已启动", env!("CARGO_PKG_VERSION"));
    println!("  BaseURL : http://{addr}");
    println!("  数据库  : PostgreSQL {dsn_display}（外部持久化，跨 GitHub Actions 接棒不丢数据）");
    println!("  数据目录: {data_dir}");
    println!("  初始账号: 由 RUOYI_ADMIN_USERNAME / RUOYI_ADMIN_PASSWORD 配置");
    println!("  健康检查: GET /health   版本: GET /version");
    println!("  登录流程: GET /captchaImage -> POST /login -> GET /getInfo -> GET /getRouters");
    println!(
        "  业务接口: /business/{{task,finding,asset,evidence,report,scope,agent,harness,babel,...}}"
    );
    println!("==============================================================");
    axum::serve(listener, app)
        .await
        .context("HTTP 服务异常退出")?;
    Ok(())
}

fn bt(cmd: BtCmd) -> Result<()> {
    match cmd {
        BtCmd::Compile { text, file, tier } => {
            let raw = match (text, file) {
                (Some(t), _) => t,
                (None, Some(p)) => std::fs::read_to_string(&p)
                    .with_context(|| format!("读取文件失败: {}", p.display()))?,
                (None, None) => bail!("请提供待编译文本或 --file"),
            };
            let tier = Tier::parse(&tier).ok_or_else(|| {
                anyhow::anyhow!("未知档位 {tier}（允许 BT-L0/BT-L1/BT-L2/BT-L3）")
            })?;
            let compiled = compile(&raw, tier);
            let report = fidelity_check(&raw, &compiled);
            println!("{compiled}");
            eprintln!("--- fidelity ---");
            eprintln!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                bail!(
                    "保真闸门未通过：实体保留率 {} < 1.0，缺失实体 {:?}",
                    report.entity_retention,
                    report.missing
                );
            }
            Ok(())
        }
        BtCmd::Decode { text } => {
            println!("{}", decode(&text));
            Ok(())
        }
        BtCmd::Check { src, dst } => {
            let s = std::fs::read_to_string(&src)
                .with_context(|| format!("读取 {} 失败", src.display()))?;
            let d = std::fs::read_to_string(&dst)
                .with_context(|| format!("读取 {} 失败", dst.display()))?;
            let report = fidelity_check(&s, &d);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                bail!("[FAIL] entity_retention={} < 1.0", report.entity_retention);
            }
            println!(
                "[PASS] entity_retention={} compression={}",
                report.entity_retention, report.compression
            );
            Ok(())
        }
        BtCmd::List => {
            println!(
                "{}",
                serde_json::to_string_pretty(&lexicon::global().stats())?
            );
            Ok(())
        }
    }
}

async fn harness(cmd: HarnessCmd) -> Result<()> {
    match cmd {
        HarnessCmd::Graph => {
            let graph = build_pentest_harness_graph();
            println!("{}", serde_json::to_string_pretty(&graph.to_json())?);
            eprintln!("--- summary ---");
            eprintln!("{}", serde_json::to_string_pretty(&graph.summary_json())?);
            Ok(())
        }
        HarnessCmd::Demo {
            tier,
            goal,
            workdir,
        } => {
            let tier = Tier::parse(&tier).ok_or_else(|| anyhow::anyhow!("未知档位 {tier}"))?;
            let workdir = workdir.unwrap_or_else(|| {
                std::env::temp_dir().join(format!("ruoyi-harness-demo-{}", &uuid_simple()[..8]))
            });
            let opts = RunOptions::new(0, &goal, &workdir)
                .with_tier(tier)
                .with_model("mock-ruoyi-agent");
            let provider = MockProvider::default_pentest_script();
            let executor = MockBashExecutor::new();
            let report = HarnessRuntime::run(&provider, &executor, &opts)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            println!("=== Harness 运行结果（FreeHand 极简循环 + HarnessMM EDG/GDR/CCS）===");
            println!(
                "状态: {}   回合: {}   模型: {}",
                report.status, report.turns, report.model
            );
            println!("最终答复: {}", report.final_text);
            println!("上下文文件: {}", report.transcript_path);
            println!("\n--- EDG 摘要 ---");
            println!(
                "{}",
                serde_json::to_string_pretty(&report.graph.summary_json())?
            );
            println!("\n--- 决策库准入（GDR） ---");
            println!("{}", serde_json::to_string_pretty(&report.bank_admission)?);
            println!("\n--- Token 账本 ---");
            println!(
                "{}",
                serde_json::to_string_pretty(&report.ledger.summary_json(&report.model))?
            );
            println!("\n--- 替换证书（CCS） ---");
            for c in &report.certificates {
                println!(
                    "[{}] candidate={} bypassed={} call={} schema={} valid={}",
                    c.candidate_id,
                    c.candidate_id,
                    c.bypassed_slow_callback_id,
                    c.call_id,
                    c.schema,
                    c.valid_substitution
                );
            }
            println!("\n--- 账本流水 ---");
            for e in &report.ledger.entries {
                println!(
                    "#{} {:>18} {:<8} tokens={:<5} saved={:<5} {}",
                    e.seq, e.kind, e.label, e.tokens, e.saved_tokens, e.detail
                );
            }
            Ok(())
        }
    }
}

fn uuid_simple() -> String {
    // 避免为 CLI 增加 uuid 依赖：用时间 + 进程号拼一个唯一后缀
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{now:x}{:x}", std::process::id())
}

fn reset_password(username: &str, password: &str, pg_dsn: Option<String>) -> Result<()> {
    if password.len() < 6 {
        bail!("新口令长度至少 6 位");
    }
    let mut cfg = AppConfig::from_env();
    if let Some(dsn) = pg_dsn {
        if !dsn.trim().is_empty() {
            cfg.pg_dsn = dsn.trim().to_string();
        }
    }
    let db = Db::connect(&cfg.pg_dsn).context("连接 PostgreSQL 失败")?;
    let row = db
        .query_one(
            "SELECT user_id AS userId FROM sys_user WHERE user_name = ?",
            &[serde_json::json!(username)],
        )
        .context("查询用户失败")?
        .ok_or_else(|| anyhow::anyhow!("用户不存在：{username}"))?;
    let uid = row["userId"].as_i64().unwrap_or(0);
    db.reset_user_pwd(uid, password).context("重置口令失败")?;
    println!("已重置用户 {username}（user_id={uid}）的口令");
    Ok(())
}
