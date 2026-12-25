//! 宿主工具安装执行器：按 `assets/hostenv_recipes.json` 的固定配方安装缺失工具。
//!
//! 配方来自上游 `ruoyi-hostd` 的工具目录（apt / pip / GitHub Release / 安装脚本），
//! 本模块只接受目录里登记的固定 argv/脚本，不接受自由命令输入。
//! 供 CLI（`ruoyi hostenv-install --all`）、部署工作流后台预装与 Web 端「一键安装」共用。

use crate::hostenv::{self, ToolDef};
use futures_util::stream::{self, StreamExt};
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Recipe {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub apt: String,
    #[serde(default)]
    pub dnf: String,
    #[serde(default)]
    pub pip: String,
    #[serde(default)]
    pub pip_library: bool,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub asset_tmpl: String,
    #[serde(default)]
    pub bin_in_zip: String,
    #[serde(default)]
    pub raw: bool,
    #[serde(default)]
    pub dest_path: String,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub detect: String,
}

static RECIPES: Lazy<HashMap<String, Recipe>> = Lazy::new(|| {
    let raw = include_str!("../assets/hostenv_recipes.json");
    serde_json::from_str::<HashMap<String, Recipe>>(raw).unwrap_or_default()
});

pub fn recipe_for(name: &str) -> Option<&'static Recipe> {
    RECIPES.get(name)
}

fn effective_kind(t: &ToolDef) -> &'static str {
    match recipe_for(t.name) {
        Some(r) if !r.kind.is_empty() => match r.kind.as_str() {
            "apt" => "apt",
            "pip" => "pip",
            "github" => "github",
            "script" => "script",
            "manual" => "manual",
            _ => "manual",
        },
        _ => t.kind,
    }
}

fn bin_name_of(t: &ToolDef) -> String {
    if !t.bin.is_empty() {
        t.bin.to_string()
    } else {
        t.name.to_string()
    }
}

/// 安装选项：代理 / 额外环境变量 / 单工具超时。
#[derive(Debug, Clone)]
pub struct InstallOpts {
    pub proxy: Option<String>,
    pub extra_env: Vec<(String, String)>,
    pub timeout_secs: u64,
}

impl Default for InstallOpts {
    fn default() -> Self {
        Self::from_env()
    }
}

impl InstallOpts {
    pub fn from_env() -> Self {
        let proxy = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .map(|v| v.trim().to_string())
            .find(|v| !v.is_empty());
        let mut extra_env = Vec::new();
        for k in [
            "PIP_INDEX_URL",
            "PIP_EXTRA_INDEX_URL",
            "PIP_TRUSTED_HOST",
            "GITHUB_TOKEN",
            "GH_TOKEN",
        ] {
            if let Ok(v) = std::env::var(k) {
                if !v.trim().is_empty() {
                    extra_env.push((k.to_string(), v));
                }
            }
        }
        Self {
            proxy,
            extra_env,
            timeout_secs: 1200,
        }
    }

    pub fn envs(&self) -> Vec<(String, String)> {
        let mut envs = vec![
            ("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string()),
            ("GIT_TERMINAL_PROMPT".to_string(), "0".to_string()),
            ("PIP_DISABLE_PIP_VERSION_CHECK".to_string(), "1".to_string()),
            ("NO_COLOR".to_string(), "1".to_string()),
        ];
        if let Some(p) = self
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            for k in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                envs.push((k.to_string(), p.to_string()));
            }
        }
        for (k, v) in &self.extra_env {
            envs.push((k.clone(), v.clone()));
        }
        envs
    }
}

static INSTALL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static APT_UPDATED: AtomicBool = AtomicBool::new(false);
static PIP_READY: AtomicBool = AtomicBool::new(false);

fn tail_text(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.trim().to_string();
    }
    text.chars().skip(total - max_chars).collect::<String>()
}

#[cfg(unix)]
fn is_root() -> bool {
    static ROOT: Lazy<bool> = Lazy::new(|| {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            })
            .map(|u| u == 0)
            .unwrap_or(false)
    });
    *ROOT
}

fn needs_sudo() -> bool {
    #[cfg(unix)]
    {
        !is_root() && hostenv::which_bin("sudo").is_some()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

async fn run_command(
    program: &str,
    args: &[String],
    envs: &[(String, String)],
    timeout_s: u64,
    privileged: bool,
) -> Result<String, String> {
    let mut cmd = if privileged && needs_sudo() {
        let mut c = Command::new("sudo");
        c.arg("-n").arg("env");
        for (k, v) in envs {
            c.arg(format!("{k}={v}"));
        }
        c.arg(program);
        c
    } else {
        let mut c = Command::new(program);
        for (k, v) in envs {
            c.env(k, v);
        }
        c
    };
    for a in args {
        cmd.arg(a);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let child = cmd
        .spawn()
        .map_err(|e| format!("无法执行 {program}: {e}"))?;
    let pid = child.id();
    match tokio::time::timeout(Duration::from_secs(timeout_s), child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if out.status.success() {
                Ok(tail_text(&text, 2000))
            } else {
                Err(format!(
                    "命令退出码 {:?}（{program}）：{}",
                    out.status.code(),
                    tail_text(&text, 1200)
                ))
            }
        }
        Ok(Err(e)) => Err(format!("无法执行 {program}: {e}")),
        Err(_) => {
            // 超时必须杀掉整个进程组：否则 sudo/apt-get 子进程会继续存活并持有 dpkg 锁，
            // 导致后续所有 apt 安装都报 "Could not get lock /var/lib/dpkg/lock-frontend"。
            #[cfg(unix)]
            if let Some(pid) = pid {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
            Err(format!("命令超时（{timeout_s}s，已终止进程组）：{program}"))
        }
    }
}

/// 执行 apt-get，并在遇到 dpkg 锁占用时等待重试。
async fn apt_cmd(
    envs: &[(String, String)],
    args: &[&str],
    timeout_s: u64,
    label: &str,
) -> Result<String, String> {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut last = String::new();
    for attempt in 1..=5u32 {
        match run_command("apt-get", &argv, envs, timeout_s, true).await {
            Ok(out) => return Ok(out),
            Err(e) => {
                let locked = e.contains("Could not get lock")
                    || e.contains("Unable to acquire the dpkg frontend lock")
                    || e.contains("dpkg frontend lock");
                if locked && attempt < 5 {
                    println!("[warn] apt-get {label} 等待 dpkg 锁释放（第 {attempt} 次重试）...");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                    tokio::time::sleep(Duration::from_secs(8)).await;
                    last = e;
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(last)
}

async fn apt_install(
    packages: &[String],
    envs: &[(String, String)],
    timeout_s: u64,
) -> Result<String, String> {
    if packages.is_empty() {
        return Ok(String::new());
    }
    let has_apt = hostenv::which_bin("apt-get").is_some() || Path::new("/usr/bin/apt-get").exists();
    let has_dnf = hostenv::which_bin("dnf").is_some();
    if has_apt {
        if !APT_UPDATED.load(Ordering::SeqCst) {
            let upd = apt_cmd(
                envs,
                &[
                    "-o",
                    "DPkg::Lock::Timeout=300",
                    "-o",
                    "Acquire::Retries=3",
                    "update",
                    "-qq",
                ],
                300,
                "update",
            )
            .await;
            match upd {
                Ok(_) => APT_UPDATED.store(true, Ordering::SeqCst),
                Err(e) => println!("[warn] apt-get update 失败（继续尝试安装）：{e}"),
            }
        }
        let mut args = vec![
            "-o".to_string(),
            "DPkg::Lock::Timeout=300".to_string(),
            "-o".to_string(),
            "Acquire::Retries=3".to_string(),
            "install".to_string(),
            "-y".to_string(),
            "--no-install-recommends".to_string(),
        ];
        args.extend(packages.iter().cloned());
        let argv: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        apt_cmd(envs, &argv, timeout_s, "install")
            .await
            .map(|_| format!("apt 已安装：{}", packages.join(" ")))
    } else if has_dnf {
        let mut args = vec!["install".to_string(), "-y".to_string()];
        args.extend(packages.iter().cloned());
        run_command("dnf", &args, envs, timeout_s, true)
            .await
            .map(|_| format!("dnf 已安装：{}", packages.join(" ")))
    } else {
        Err("本机未检测到 apt-get/dnf，无法安装系统包".into())
    }
}

fn python_cmd() -> String {
    if hostenv::which_bin("python3").is_some() {
        "python3".into()
    } else if hostenv::which_bin("python").is_some() {
        "python".into()
    } else {
        "python3".into()
    }
}

async fn ensure_pip(envs: &[(String, String)]) -> Result<(), String> {
    if PIP_READY.load(Ordering::SeqCst) {
        return Ok(());
    }
    let py = python_cmd();
    let probe = vec!["-m".to_string(), "pip".to_string(), "--version".to_string()];
    if run_command(&py, &probe, envs, 30, false).await.is_ok() {
        PIP_READY.store(true, Ordering::SeqCst);
        return Ok(());
    }
    if cfg!(unix) {
        let _ = apt_install(
            &["python3-pip".to_string(), "python3-venv".to_string()],
            envs,
            300,
        )
        .await;
    }
    if run_command(&py, &probe, envs, 30, false).await.is_ok() {
        PIP_READY.store(true, Ordering::SeqCst);
        Ok(())
    } else {
        Err("python3 pip 不可用（尝试安装 python3-pip 后仍失败）".into())
    }
}

async fn pip_install(
    packages: &[String],
    envs: &[(String, String)],
    timeout_s: u64,
) -> Result<String, String> {
    if packages.is_empty() {
        return Ok(String::new());
    }
    ensure_pip(envs).await?;
    let py = python_cmd();
    let mut args = vec![
        "-m".to_string(),
        "pip".to_string(),
        "install".to_string(),
        "--no-cache-dir".to_string(),
    ];
    if cfg!(unix) {
        args.push("--break-system-packages".to_string());
        // 发行版自带包（如 python3-typing-extensions）没有 pip RECORD，升级时会报
        // uninstall-no-record-file；忽略已安装状态直接覆盖到 /usr/local 即可。
        args.push("--ignore-installed".to_string());
    }
    args.extend(packages.iter().cloned());
    run_command(&py, &args, envs, timeout_s, true)
        .await
        .map(|_| format!("pip 已安装：{}", packages.join(" ")))
}

fn arch_amd64() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86" => "386",
        _ => "amd64",
    }
}

fn arch_x86_64() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86" => "i386",
        _ => "x86_64",
    }
}

fn arch_short() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm",
        "x86" => "386",
        _ => "x86",
    }
}

fn arch_x64() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "x64",
    }
}

fn arch_long() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "ARM64",
        "x86" => "32bit",
        _ => "64bit",
    }
}

fn expand_asset(tmpl: &str, tag: &str) -> String {
    let ver = tag.trim_start_matches('v');
    tmpl.replace("{ver}", ver)
        .replace("{verv}", tag)
        .replace("{arch}", arch_amd64())
        .replace("{arch2}", arch_x86_64())
        .replace("{arch3}", arch_short())
        .replace("{arch4}", arch_x64())
        .replace("{arch5}", arch_long())
}

fn asset_platform_mismatch(name: &str) -> bool {
    let n = name.to_lowercase();
    let has_linux = n.contains("linux");
    let has_win = n.contains("windows") || n.contains("win64") || n.contains("win32");
    let has_mac = n.contains("darwin") || n.contains("macos") || n.contains("apple");
    if cfg!(target_os = "windows") {
        has_linux || has_mac
    } else if cfg!(target_os = "macos") {
        has_linux || has_win
    } else {
        has_win || has_mac
    }
}

fn pick_asset(
    assets: &[(String, String)],
    tmpl: &str,
    tag: &str,
    bin_name: &str,
) -> Option<(String, String)> {
    if !tmpl.trim().is_empty() {
        for raw in tmpl.split("||") {
            let cand = expand_asset(raw.trim(), tag);
            if cand.is_empty() || asset_platform_mismatch(&cand) {
                continue;
            }
            if let Some(a) = assets.iter().find(|(n, _)| n.eq_ignore_ascii_case(&cand)) {
                return Some(a.clone());
            }
        }
    }
    // 通用兜底：按平台/架构/工具名对资产名打分
    let os_tokens: &[&str] = if cfg!(target_os = "windows") {
        &["windows", "win64", "win32", "win"]
    } else if cfg!(target_os = "macos") {
        &["darwin", "macos", "apple"]
    } else {
        &["linux"]
    };
    let arch_tokens: &[&str] = match std::env::consts::ARCH {
        "aarch64" => &["arm64", "aarch64"],
        "x86" => &["386", "i386", "i686", "x86"],
        _ => &["amd64", "x86_64", "x64", "64bit"],
    };
    let bad = [
        "checksum",
        "sha256",
        ".sig",
        ".asc",
        ".txt",
        ".deb",
        ".rpm",
        ".apk",
        ".msi",
        ".pkg",
        ".blockmap",
        ".sbom",
    ];
    let bin_l = bin_name.to_lowercase();
    let mut best: Option<(i32, &(String, String))> = None;
    for a in assets {
        let n = a.0.to_lowercase();
        if bad.iter().any(|b| n.contains(b)) {
            continue;
        }
        if !os_tokens.iter().any(|t| n.contains(t)) {
            continue;
        }
        if !arch_tokens.iter().any(|t| n.contains(t)) {
            continue;
        }
        let mut score = 8;
        if bin_l.len() >= 3 && n.contains(&bin_l) {
            score += 3;
        }
        if n.ends_with(".tar.gz")
            || n.ends_with(".tgz")
            || n.ends_with(".zip")
            || n.ends_with(".gz")
        {
            score += 1;
        }
        if best.map(|(s, _)| score > s).unwrap_or(true) {
            best = Some((score, a));
        }
    }
    best.map(|(_, a)| a.clone())
}

#[cfg(unix)]
fn file_is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn file_is_executable(_p: &Path) -> bool {
    true
}

fn find_binary(root: &Path, bin_name: &str) -> Option<PathBuf> {
    let want = bin_name.to_lowercase();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut files: Vec<PathBuf> = Vec::new();
    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push((p, depth + 1));
            } else if p.is_file() {
                files.push(p);
            }
        }
    }
    let exact = |p: &PathBuf| {
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        name == want || name == format!("{want}.exe")
    };
    if let Some(p) = files.iter().find(|p| exact(p)) {
        return Some(p.clone());
    }
    let bad_ext = [
        ".txt", ".md", ".json", ".yaml", ".yml", ".sha256", ".asc", ".sig", ".so", ".dll", ".a",
        ".h",
    ];
    let is_exec = |p: &PathBuf| -> bool {
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        !bad_ext.iter().any(|e| name.ends_with(e)) && file_is_executable(p)
    };
    if let Some(p) = files.iter().find(|p| is_exec(p)) {
        return Some(p.clone());
    }
    files.into_iter().next()
}

fn decompress_gz(src: &Path, dst: &Path) -> Result<(), String> {
    let f = std::fs::File::open(src).map_err(|e| format!("打开压缩包失败: {e}"))?;
    let mut gz = flate2::read::GzDecoder::new(f);
    let mut out = std::fs::File::create(dst).map_err(|e| format!("创建解压文件失败: {e}"))?;
    std::io::copy(&mut gz, &mut out).map_err(|e| format!("解压 .gz 失败: {e}"))?;
    Ok(())
}

fn default_bin_dir() -> PathBuf {
    if let Ok(d) = std::env::var("RUOYI_TOOLS_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d.trim());
        }
    }
    #[cfg(unix)]
    {
        PathBuf::from("/usr/local/bin")
    }
    #[cfg(not(unix))]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".ruoyi")
            .join("tools")
            .join("bin")
    }
}

async fn install_binary(src: &Path, dest: &Path, envs: &[(String, String)]) -> Result<(), String> {
    if cfg!(unix) {
        if let Some(parent) = dest.parent() {
            if !parent.exists() {
                let _ = run_command(
                    "mkdir",
                    &["-p".to_string(), parent.to_string_lossy().to_string()],
                    envs,
                    30,
                    true,
                )
                .await;
            }
        }
        let args = vec![
            "-m".to_string(),
            "0755".to_string(),
            src.to_string_lossy().to_string(),
            dest.to_string_lossy().to_string(),
        ];
        match run_command("install", &args, envs, 120, true).await {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("安装二进制到 {} 失败：{e}", dest.display())),
        }
    } else {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        std::fs::copy(src, dest).map_err(|e| format!("复制二进制失败: {e}"))?;
        Ok(())
    }
}

async fn github_install(
    t: &ToolDef,
    recipe: &Recipe,
    envs: &[(String, String)],
    opts: &InstallOpts,
) -> Result<String, String> {
    let repo = if !recipe.repo.is_empty() {
        recipe.repo.as_str()
    } else {
        t.repo
    };
    if repo.is_empty() {
        return Err(format!("{} 缺少 GitHub 仓库配方", t.name));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(10))
        .user_agent("ruoyi-hostenv-installer")
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
    let api = format!("https://api.github.com/repos/{repo}/releases/latest");
    let mut req = client
        .get(&api)
        .header("Accept", "application/vnd.github+json");
    if let Ok(tok) = std::env::var("GITHUB_TOKEN").or_else(|_| std::env::var("GH_TOKEN")) {
        if !tok.trim().is_empty() {
            req = req.header("Authorization", format!("Bearer {}", tok.trim()));
        }
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("查询 GitHub Release 失败（{repo}）: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "GitHub API {repo} 返回 HTTP {}",
            resp.status().as_u16()
        ));
    }
    let j: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 GitHub Release 响应失败: {e}"))?;
    let tag = j["tag_name"]
        .as_str()
        .ok_or_else(|| format!("{repo} 最新 Release 缺少 tag_name"))?
        .to_string();
    let assets: Vec<(String, String)> = j["assets"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|a| {
                    Some((
                        a["name"].as_str()?.to_string(),
                        a["browser_download_url"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let bin_name = if !recipe.bin_in_zip.is_empty() {
        recipe.bin_in_zip.clone()
    } else {
        bin_name_of(t)
    };
    let (asset_name, url) =
        pick_asset(&assets, &recipe.asset_tmpl, &tag, &bin_name).ok_or_else(|| {
            format!(
                "{repo}@{tag} 未找到匹配资产（模板 {}；可用资产：{}）",
                recipe.asset_tmpl,
                assets
                    .iter()
                    .take(8)
                    .map(|a| a.0.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;

    let tmpdir = std::env::temp_dir().join(format!(
        "ruoyi-hostinstall-{}-{}",
        t.name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>(),
        uuid::Uuid::new_v4().simple()
    ));
    tokio::fs::create_dir_all(&tmpdir)
        .await
        .map_err(|e| format!("创建临时目录失败: {e}"))?;
    let safe_name: String = asset_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dl_path = tmpdir.join(&safe_name);
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("下载 {asset_name} 失败: {e}"))?;
    if !resp.status().is_success() {
        let _ = tokio::fs::remove_dir_all(&tmpdir).await;
        return Err(format!(
            "下载 {asset_name} 返回 HTTP {}",
            resp.status().as_u16()
        ));
    }
    {
        let mut file = tokio::fs::File::create(&dl_path)
            .await
            .map_err(|e| format!("创建下载文件失败: {e}"))?;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| format!("下载 {asset_name} 中断: {e}"))?;
            file.write_all(&bytes)
                .await
                .map_err(|e| format!("写入下载文件失败: {e}"))?;
        }
        file.flush().await.ok();
    }

    let lower = asset_name.to_lowercase();
    let extract_dir = tmpdir.join("x");
    let src: PathBuf;
    if recipe.raw
        || !(lower.ends_with(".zip")
            || lower.ends_with(".tar.gz")
            || lower.ends_with(".tgz")
            || lower.ends_with(".gz"))
    {
        src = dl_path.clone();
    } else {
        tokio::fs::create_dir_all(&extract_dir)
            .await
            .map_err(|e| format!("创建解压目录失败: {e}"))?;
        if lower.ends_with(".zip") {
            let args = vec![
                "-q".to_string(),
                "-o".to_string(),
                dl_path.to_string_lossy().to_string(),
                "-d".to_string(),
                extract_dir.to_string_lossy().to_string(),
            ];
            if run_command("unzip", &args, envs, 300, false).await.is_err() {
                let args = vec![
                    "-xf".to_string(),
                    dl_path.to_string_lossy().to_string(),
                    "-C".to_string(),
                    extract_dir.to_string_lossy().to_string(),
                ];
                run_command("tar", &args, envs, 300, false)
                    .await
                    .map_err(|e| format!("解压 zip 失败: {e}"))?;
            }
            src = find_binary(&extract_dir, &bin_name)
                .ok_or_else(|| format!("压缩包 {asset_name} 内未找到二进制 {bin_name}"))?;
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            let args = vec![
                "-xzf".to_string(),
                dl_path.to_string_lossy().to_string(),
                "-C".to_string(),
                extract_dir.to_string_lossy().to_string(),
            ];
            run_command("tar", &args, envs, 300, false)
                .await
                .map_err(|e| format!("解压 tar 失败: {e}"))?;
            src = find_binary(&extract_dir, &bin_name)
                .ok_or_else(|| format!("压缩包 {asset_name} 内未找到二进制 {bin_name}"))?;
        } else {
            let out_name = asset_name.trim_end_matches(".gz");
            let out = tmpdir.join(out_name);
            decompress_gz(&dl_path, &out)?;
            src = out;
        }
    }

    let dest = if !recipe.dest_path.is_empty() {
        PathBuf::from(recipe.dest_path.trim())
    } else {
        let mut name = bin_name_of(t);
        if cfg!(windows) && !name.to_lowercase().ends_with(".exe") {
            name.push_str(".exe");
        }
        default_bin_dir().join(name)
    };
    let res = install_binary(&src, &dest, envs).await;
    let _ = tokio::fs::remove_dir_all(&tmpdir).await;
    res?;
    let _ = opts.timeout_secs;
    Ok(format!(
        "已从 GitHub Release 安装 {} → {}",
        asset_name,
        dest.display()
    ))
}

async fn install_tool_impl(t: &ToolDef, opts: &InstallOpts) -> Result<String, String> {
    if hostenv::tool_available(t) {
        return Ok(format!("工具已存在：{}", t.name));
    }
    let kind = effective_kind(t);
    if kind == "manual" {
        return Err(format!("{} 需手工安装（无自动配方）", t.name));
    }
    let envs = opts.envs();
    let recipe = recipe_for(t.name).cloned().unwrap_or_default();
    let timeout_s = opts.timeout_secs.max(60);
    match kind {
        "apt" => {
            let pkg = if !recipe.apt.trim().is_empty() {
                recipe.apt.clone()
            } else if !t.apt.trim().is_empty() {
                t.apt.to_string()
            } else {
                t.name.to_string()
            };
            let pkgs: Vec<String> = pkg.split_whitespace().map(|s| s.to_string()).collect();
            apt_install(&pkgs, &envs, timeout_s).await?;
        }
        "pip" => {
            let pkg = if !recipe.pip.trim().is_empty() {
                recipe.pip.clone()
            } else if !t.pip.trim().is_empty() {
                t.pip.to_string()
            } else {
                t.name.to_string()
            };
            let pkgs: Vec<String> = pkg.split_whitespace().map(|s| s.to_string()).collect();
            let _ = recipe.pip_library;
            pip_install(&pkgs, &envs, timeout_s).await?;
            hostenv::clear_probe_cache();
        }
        "github" => {
            github_install(t, &recipe, &envs, opts).await?;
        }
        "script" => {
            if recipe.script.trim().is_empty() {
                return Err(format!("{} 缺少安装脚本配方", t.name));
            }
            if cfg!(windows) {
                return Err(format!("{} 的安装脚本仅支持 Linux 宿主", t.name));
            }
            let script_timeout = opts.timeout_secs.max(300);
            let args = vec!["-lc".to_string(), recipe.script.clone()];
            run_command("bash", &args, &envs, script_timeout, true).await?;
            hostenv::clear_probe_cache();
        }
        other => return Err(format!("{} 的安装类型 {other} 不受支持", t.name)),
    }
    hostenv::clear_probe_cache();
    if hostenv::tool_available(t) {
        Ok(format!("已安装 {}", t.name))
    } else {
        Err(format!(
            "安装命令已执行，但探测仍显示 {} 不可用（请查看上方日志/依赖）",
            t.name
        ))
    }
}

/// 安装单个工具（全局串行，供 Web 端「安装 / 一键安装」与 CLI `--tool` 使用）。
pub async fn install_tool(tool_name: &str, opts: InstallOpts) -> Result<String, String> {
    let Some(t) = hostenv::find_tool(tool_name) else {
        return Err(format!("工具 {tool_name} 不在宿主工具目录中"));
    };
    let _guard = INSTALL_LOCK.lock().await;
    install_tool_impl(t, &opts).await
}

fn pip_packages_of(t: &ToolDef, recipe: Option<&Recipe>) -> Vec<String> {
    let raw = recipe
        .map(|r| r.pip.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if t.pip.trim().is_empty() {
                t.name.to_string()
            } else {
                t.pip.to_string()
            }
        });
    raw.split_whitespace().map(|s| s.to_string()).collect()
}

fn apt_packages_of(t: &ToolDef, recipe: Option<&Recipe>) -> Vec<String> {
    let raw = recipe
        .map(|r| r.apt.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if t.apt.trim().is_empty() {
                t.name.to_string()
            } else {
                t.apt.to_string()
            }
        });
    raw.split_whitespace().map(|s| s.to_string()).collect()
}

fn push_unique_pkg(out: &mut Vec<String>, items: &[String]) {
    for it in items {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(it)) {
            out.push(it.clone());
        }
    }
}

/// 预装目录中所有缺失（或 force 全部）工具，返回失败数量。
pub async fn install_all(force: bool) -> usize {
    let opts = InstallOpts::from_env();
    let envs = opts.envs();
    hostenv::clear_probe_cache();
    let mut missing: Vec<&'static ToolDef> = Vec::new();
    for t in hostenv::CATALOG {
        if !force && hostenv::tool_available(t) {
            continue;
        }
        if effective_kind(t) == "manual" {
            continue;
        }
        missing.push(t);
    }
    let total_missing = missing.len();
    println!(
        "[hostenv] 目录 {} 项，待安装 {} 项",
        hostenv::CATALOG.len(),
        total_missing
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
    if missing.is_empty() {
        let avail = hostenv::CATALOG
            .iter()
            .filter(|t| hostenv::tool_available(t))
            .count();
        println!(
            "[hostenv] 所有工具均已可用：{avail}/{}",
            hostenv::CATALOG.len()
        );
        return 0;
    }

    let mut failed: Vec<(String, String)> = Vec::new();

    // 基础依赖：python3-pip / unzip / tar / git 等（脚本与 pip/github 配方都会用到）
    if cfg!(unix) {
        let base = [
            "python3-pip",
            "python3-venv",
            "unzip",
            "zip",
            "tar",
            "gzip",
            "git",
            "curl",
            "ca-certificates",
            "golang-go",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
        println!("[hostenv] 确保基础依赖：{}", base.join(" "));
        let _ = std::io::Write::flush(&mut std::io::stdout());
        if let Err(e) = apt_install(&base, &envs, 600).await {
            println!("[warn] 基础依赖安装返回：{e}");
        }
    }

    // 1) apt 批量（失败时逐包回退）
    let apt_tools: Vec<&'static ToolDef> = missing
        .iter()
        .copied()
        .filter(|t| effective_kind(t) == "apt")
        .collect();
    if !apt_tools.is_empty() {
        // 拆成小批次：单个大包（libreoffice 等）单独成批并放宽超时，
        // 避免整批超时/单包失败导致所有 apt 工具一起失败。
        let mut rest: Vec<&'static ToolDef> = Vec::new();
        let mut big: Vec<&'static ToolDef> = Vec::new();
        for t in &apt_tools {
            let pkgs = apt_packages_of(t, recipe_for(t.name));
            if pkgs.iter().any(|p| p.starts_with("libreoffice")) {
                big.push(*t);
            } else {
                rest.push(*t);
            }
        }
        let mut chunks: Vec<Vec<&'static ToolDef>> = rest.chunks(4).map(|c| c.to_vec()).collect();
        if !big.is_empty() {
            chunks.push(big);
        }
        for (idx, chunk) in chunks.iter().enumerate() {
            let mut pkgs: Vec<String> = Vec::new();
            for t in chunk {
                push_unique_pkg(&mut pkgs, &apt_packages_of(t, recipe_for(t.name)));
            }
            let is_big = chunk.iter().any(|t| {
                apt_packages_of(t, recipe_for(t.name))
                    .iter()
                    .any(|p| p.starts_with("libreoffice"))
            });
            let timeout = if is_big { 2400 } else { 600 };
            println!(
                "[hostenv] apt 批次 {}/{} 安装 {} 个包（{} 项工具，超时 {}s）...",
                idx + 1,
                chunks.len(),
                pkgs.len(),
                chunk.len(),
                timeout
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if let Err(e) = apt_install(&pkgs, &envs, timeout).await {
                println!(
                    "[warn] apt 批次 {}/{} 失败，逐项重试：{e}",
                    idx + 1,
                    chunks.len()
                );
                for t in chunk {
                    let p = apt_packages_of(t, recipe_for(t.name));
                    if let Err(e2) = apt_install(&p, &envs, timeout).await {
                        println!("[fail] {:<22} {e2}", t.name);
                    }
                }
            }
        }
        for t in &apt_tools {
            if hostenv::tool_available(t) {
                println!("[ok]   {:<22} 完成", t.name);
            } else {
                println!("[fail] {:<22} 安装后仍不可用", t.name);
                failed.push((t.name.to_string(), "apt 安装后仍不可用".into()));
            }
        }
    }

    // 2) pip 批量（失败时逐项回退）
    let pip_tools: Vec<&'static ToolDef> = missing
        .iter()
        .copied()
        .filter(|t| effective_kind(t) == "pip")
        .collect();
    if !pip_tools.is_empty() {
        let mut pkgs: Vec<String> = Vec::new();
        for t in &pip_tools {
            push_unique_pkg(&mut pkgs, &pip_packages_of(t, recipe_for(t.name)));
        }
        println!(
            "[hostenv] pip 批量安装 {} 个包（{} 项工具）...",
            pkgs.len(),
            pip_tools.len()
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
        if let Err(e) = pip_install(&pkgs, &envs, 1800).await {
            println!("[warn] pip 批量安装失败，逐项重试：{e}");
            for t in &pip_tools {
                let p = pip_packages_of(t, recipe_for(t.name));
                if let Err(e2) = pip_install(&p, &envs, 600).await {
                    println!("[fail] {:<22} {e2}", t.name);
                }
            }
        }
        hostenv::clear_probe_cache();
        for t in &pip_tools {
            if hostenv::tool_available(t) {
                println!("[ok]   {:<22} 完成", t.name);
            } else {
                println!("[fail] {:<22} 安装后仍不可用", t.name);
                failed.push((t.name.to_string(), "pip 安装后仍不可用".into()));
            }
        }
    }

    // 3) GitHub Release 并发下载（4 并发）
    let gh_tools: Vec<&'static ToolDef> = missing
        .iter()
        .copied()
        .filter(|t| effective_kind(t) == "github")
        .collect();
    if !gh_tools.is_empty() {
        println!(
            "[hostenv] GitHub Release 安装 {} 个工具（并发 4）...",
            gh_tools.len()
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let opts_ref = opts.clone();
        let results: Vec<(String, Result<String, String>)> =
            stream::iter(gh_tools.iter().map(|t| {
                let o = opts_ref.clone();
                async move {
                    let r = install_tool_impl(t, &o).await;
                    (t.name.to_string(), r)
                }
            }))
            .buffer_unordered(4)
            .collect()
            .await;
        let mut sorted = results;
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, r) in sorted {
            match r {
                Ok(msg) => println!("[ok]   {:<22} {msg}", name),
                Err(e) => {
                    println!("[fail] {:<22} {e}", name);
                    failed.push((name, e));
                }
            }
        }
    }

    // 4) 安装脚本顺序执行
    let script_tools: Vec<&'static ToolDef> = missing
        .iter()
        .copied()
        .filter(|t| effective_kind(t) == "script")
        .collect();
    if !script_tools.is_empty() {
        println!(
            "[hostenv] 安装脚本 {} 个工具（顺序执行）...",
            script_tools.len()
        );
        for t in &script_tools {
            println!("[install] {:<22} {}", t.name, t.purpose);
            let _ = std::io::Write::flush(&mut std::io::stdout());
            match install_tool_impl(t, &opts).await {
                Ok(msg) => println!("[ok]   {:<22} {msg}", t.name),
                Err(e) => {
                    println!("[fail] {:<22} {e}", t.name);
                    failed.push((t.name.to_string(), e));
                }
            }
        }
    }

    hostenv::clear_probe_cache();
    let now_avail = hostenv::CATALOG
        .iter()
        .filter(|t| hostenv::tool_available(t))
        .count();
    println!(
        "[hostenv] 预装结束：初始缺失 {}，失败 {}，当前可用 {}/{}",
        total_missing,
        failed.len(),
        now_avail,
        hostenv::CATALOG.len()
    );
    for (n, e) in &failed {
        println!("[fail] {}: {}", n, tail_text(e, 300));
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    failed.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipes_cover_catalog() {
        for t in hostenv::CATALOG {
            let r = recipe_for(t.name);
            assert!(r.is_some(), "缺少安装配方: {}", t.name);
            let r = r.unwrap();
            assert!(
                ["apt", "pip", "github", "script"].contains(&r.kind.as_str()),
                "{} 配方类型非法: {}",
                t.name,
                r.kind
            );
            match r.kind.as_str() {
                "apt" => assert!(!r.apt.is_empty(), "{} 缺少 apt 包名", t.name),
                "pip" => assert!(!r.pip.is_empty(), "{} 缺少 pip 包名", t.name),
                "github" => {
                    assert!(!r.repo.is_empty(), "{} 缺少 repo", t.name);
                    assert!(!r.asset_tmpl.is_empty(), "{} 缺少 assetTmpl", t.name);
                }
                "script" => assert!(!r.script.is_empty(), "{} 缺少脚本", t.name),
                _ => {}
            }
        }
    }

    #[test]
    fn pick_asset_uses_template_then_fallback() {
        let assets = vec![
            (
                "nuclei_3.4.10_linux_amd64.zip".to_string(),
                "u1".to_string(),
            ),
            ("nuclei_3.4.10_checksums.txt".to_string(), "u2".to_string()),
        ];
        let got = pick_asset(
            &assets,
            "nuclei_{ver}_linux_{arch}.zip",
            "v3.4.10",
            "nuclei",
        );
        if cfg!(target_os = "linux") && std::env::consts::ARCH == "x86_64" {
            assert_eq!(
                got.map(|a| a.0).as_deref(),
                Some("nuclei_3.4.10_linux_amd64.zip")
            );
        } else {
            // 非 Linux 宿主不应选中 linux 资产（模板与兜底都要跳过）
            assert!(got.is_none(), "{got:?}");
        }
        // 模板不匹配时按平台/架构兜底，且排除校验文件
        let assets2 = vec![
            ("tool_1.0_linux_amd64.tar.gz".to_string(), "u1".to_string()),
            (
                "tool_1.0_linux_amd64.tar.gz.sha256".to_string(),
                "u2".to_string(),
            ),
        ];
        let got2 = pick_asset(&assets2, "tool_{ver}_wrong.zip", "v1.0", "tool");
        if cfg!(target_os = "linux") && std::env::consts::ARCH == "x86_64" {
            assert_eq!(
                got2.map(|a| a.0).as_deref(),
                Some("tool_1.0_linux_amd64.tar.gz")
            );
        }
    }

    #[tokio::test]
    async fn install_unknown_tool_errors_and_available_is_noop() {
        let err = install_tool("no-such-tool-xyz", InstallOpts::from_env())
            .await
            .unwrap_err();
        assert!(err.contains("不在宿主工具目录"), "{err}");
        if let Some(t) = hostenv::CATALOG.iter().find(|t| hostenv::tool_available(t)) {
            let ok = install_tool(t.name, InstallOpts::from_env()).await;
            assert!(ok.is_ok(), "{ok:?}");
            assert!(ok.unwrap().contains("已存在"), "{}", t.name);
        }
    }

    #[test]
    fn expand_asset_placeholders() {
        let s = expand_asset("nuclei_{ver}_linux_{arch}.zip", "v3.4.10");
        assert_eq!(s, "nuclei_3.4.10_linux_amd64.zip");
        let s = expand_asset("gitleaks_{ver}_linux_{arch4}.tar.gz", "v8.30.1");
        assert!(s.starts_with("gitleaks_8.30.1_linux_"));
        let s = expand_asset("dalfox-{verv}-linux-{arch2}.tar.gz", "v3.3.0");
        assert!(s.starts_with("dalfox-v3.3.0-linux-"));
    }
}
