//! 工具执行器：唯一工具 `bash` 的真实子进程执行器 + 离线演示用 Mock 执行器。

use crate::guard::Receipt;
use async_trait::async_trait;
use serde_json::Value;
use std::path::PathBuf;
use std::time::Instant;

#[async_trait]
pub trait ToolExecutor: Send + Sync {
    async fn execute(&self, call_id: &str, tool: &str, arguments: &Value) -> Receipt;
}

/// 真实 bash 执行器：`bash -lc <command>`，超时杀进程组。
pub struct BashExecutor {
    pub workdir: PathBuf,
    pub default_timeout_s: u64,
}

impl BashExecutor {
    pub fn new(workdir: impl Into<PathBuf>) -> Self {
        Self {
            workdir: workdir.into(),
            default_timeout_s: 30,
        }
    }
}

#[async_trait]
impl ToolExecutor for BashExecutor {
    async fn execute(&self, call_id: &str, tool: &str, arguments: &Value) -> Receipt {
        let started = Instant::now();
        if tool != "bash" {
            return Receipt::new(
                call_id,
                tool,
                arguments,
                127,
                "",
                &format!("unsupported tool '{tool}': the minimal harness exposes only bash"),
                started.elapsed().as_millis() as u64,
            );
        }
        let Some(command) = arguments.get("command").and_then(|c| c.as_str()) else {
            return Receipt::new(
                call_id,
                tool,
                arguments,
                2,
                "",
                "missing required argument: command",
                started.elapsed().as_millis() as u64,
            );
        };
        let timeout_s = arguments
            .get("timeout_s")
            .and_then(|t| t.as_u64())
            .unwrap_or(self.default_timeout_s)
            .clamp(1, 600);
        if self.workdir.as_os_str().is_empty() || !self.workdir.exists() {
            let _ = std::fs::create_dir_all(&self.workdir);
        }

        let mut cmd = match resolve_shell() {
            Shell::Bash(program) => {
                let mut c = tokio::process::Command::new(program);
                c.arg("-lc").arg(command);
                c
            }
            Shell::Cmd => {
                let mut c = tokio::process::Command::new("cmd.exe");
                c.arg("/C").arg(command);
                c
            }
        };
        cmd.current_dir(&self.workdir);
        cmd.kill_on_drop(true);
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdin(std::process::Stdio::null());

        let output =
            match tokio::time::timeout(std::time::Duration::from_secs(timeout_s), cmd.output())
                .await
            {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => {
                    return Receipt::new(
                        call_id,
                        tool,
                        arguments,
                        127,
                        "",
                        &format!("failed to spawn bash: {e}"),
                        started.elapsed().as_millis() as u64,
                    );
                }
                Err(_) => {
                    return Receipt::new(
                        call_id,
                        tool,
                        arguments,
                        124,
                        "",
                        &format!("timeout after {timeout_s}s"),
                        started.elapsed().as_millis() as u64,
                    );
                }
            };
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let code = output.status.code().unwrap_or(137);
        Receipt::new(
            call_id,
            tool,
            arguments,
            code,
            stdout.trim_end(),
            stderr.trim_end(),
            started.elapsed().as_millis() as u64,
        )
    }
}

/// 离线 Mock bash 执行器：不启动真实子进程，按命令内容返回确定性回执。
#[derive(Debug, Default, Clone)]
pub struct MockBashExecutor;

impl MockBashExecutor {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl ToolExecutor for MockBashExecutor {
    async fn execute(&self, call_id: &str, tool: &str, arguments: &Value) -> Receipt {
        if tool != "bash" {
            return Receipt::new(
                call_id,
                tool,
                arguments,
                127,
                "",
                "only bash is available",
                1,
            );
        }
        let command = arguments
            .get("command")
            .and_then(|c| c.as_str())
            .unwrap_or("");
        let (rc, stdout, stderr): (i32, String, String) = if command.contains("rm -rf /")
            || command.contains("mkfs")
            || command.contains("shutdown")
        {
            (
                1,
                String::new(),
                "[intercept] 破坏性命令被内置拦截规则阻断，未执行".into(),
            )
        } else if command.trim_start().starts_with("echo ") {
            let echoed = extract_echo(command);
            (0, echoed, String::new())
        } else if command.contains("health") {
            (
                0,
                "{\"code\":200,\"msg\":\"操作成功\",\"data\":{\"status\":\"UP\"}}".into(),
                String::new(),
            )
        } else if command.contains("users?userId") || command.contains("userId=") {
            (0, "{\"code\":200,\"msg\":\"操作成功\",\"data\":{\"userId\":2,\"userName\":\"ry\",\"nickName\":\"若依\",\"phonenumber\":\"15888888888\",\"email\":\"ry@163.com\"}}".into(), String::new())
        } else if command.contains("whoami") {
            (0, "root".into(), String::new())
        } else if command.contains("id") && command.trim() == "id" {
            (
                0,
                "uid=0(root) gid=0(root) groups=0(root)".into(),
                String::new(),
            )
        } else {
            (
                0,
                format!(
                    "mock-bash: ok ({})",
                    command.chars().take(80).collect::<String>()
                ),
                String::new(),
            )
        };
        Receipt::new(call_id, tool, arguments, rc, &stdout, &stderr, 3)
    }
}

/// 解析可用 shell：Windows 上优先 Git Bash（避免命中 System32 的 WSL bash），
/// 找不到时回退 `cmd.exe /C`；类 Unix 使用 `bash -lc`。
enum Shell {
    Bash(String),
    Cmd,
}

fn resolve_shell() -> Shell {
    if let Ok(s) = std::env::var("RUOYI_SHELL") {
        if !s.trim().is_empty() {
            return Shell::Bash(s);
        }
    }
    if cfg!(windows) {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(
                std::path::Path::new(&pf)
                    .join("Git")
                    .join("bin")
                    .join("bash.exe"),
            );
            candidates.push(
                std::path::Path::new(&pf)
                    .join("Git")
                    .join("usr")
                    .join("bin")
                    .join("bash.exe"),
            );
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                std::path::Path::new(&local)
                    .join("Programs")
                    .join("Git")
                    .join("bin")
                    .join("bash.exe"),
            );
        }
        if let Ok(path) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path) {
                let lower = dir.to_string_lossy().to_lowercase();
                if lower.contains("system32") || lower.contains("windowsapps") {
                    continue;
                }
                let cand = dir.join("bash.exe");
                if cand.exists() {
                    candidates.push(cand);
                }
            }
        }
        for c in candidates {
            if c.exists() {
                return Shell::Bash(c.to_string_lossy().to_string());
            }
        }
        return Shell::Cmd;
    }
    Shell::Bash("bash".into())
}

fn extract_echo(command: &str) -> String {
    let after = command.splitn(2, "echo ").nth(1).unwrap_or("").trim();
    if after.len() >= 2
        && ((after.starts_with('\'') && after.ends_with('\''))
            || (after.starts_with('"') && after.ends_with('"')))
    {
        after[1..after.len() - 1].to_string()
    } else {
        after.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn mock_executor_is_deterministic() {
        let ex = MockBashExecutor::new();
        let r = ex
            .execute(
                "c1",
                "bash",
                &json!({"command": "curl -s http://127.0.0.1:8080/api/health"}),
            )
            .await;
        assert_eq!(r.return_code, 0);
        assert!(r.stdout.contains("\"status\":\"UP\""));
        assert!(r.executed);
        let blocked = ex
            .execute(
                "c2",
                "bash",
                &json!({"command": "rm -rf / --no-preserve-root"}),
            )
            .await;
        assert_eq!(blocked.return_code, 1);
        assert!(blocked.stderr.contains("intercept"));
    }

    #[tokio::test]
    async fn bash_executor_runs_real_command() {
        let dir =
            std::env::temp_dir().join(format!("ruoyi-bash-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let ex = BashExecutor::new(&dir);
        let r = ex
            .execute(
                "c3",
                "bash",
                &json!({"command": "echo ruoyi-ok", "timeout_s": 10}),
            )
            .await;
        assert_eq!(r.return_code, 0, "stderr={}", r.stderr);
        assert!(r.stdout.contains("ruoyi-ok"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
