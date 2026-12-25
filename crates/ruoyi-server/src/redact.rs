//! 响应脱敏：把 GitHub Actions 运行器上的绝对路径改写为相对路径。
//!
//! 规则（适用于所有功能响应）：
//! - `/home/runner/work/<owner>/<repo>/...` → 去掉运行器前缀，只保留仓库内相对路径；
//! - `/home/runner/work/<owner>/<repo>`（无尾斜杠）→ `.`；
//! - `/github/workspace/...`、`/home/runner/...` 同理；
//! - Windows 运行器 `D:\a\<repo>\<repo>\...` 同理。
//!
//! 目的：避免通过弱口令进入后从响应里的绝对路径直接定位到 GitHub 仓库。

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

/// `/home/runner/work/<owner>/<repo>` 前缀（含可选尾斜杠，捕获组 1 为 `/` 或空）。
fn re_unix_workspace() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"/home/runner/work/[^/\s"'<>|,;()\[\]{}]+/[^/\s"'<>|,;()\[\]{}]+(/?)"#)
            .unwrap()
    })
}

/// `/github/workspace` 前缀。
fn re_github_workspace() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"/github/workspace(/?)"#).unwrap())
}

/// 其它 `/home/runner` 前缀（非 workspace 路径）。
fn re_home_runner() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"/home/runner(/?)"#).unwrap())
}

/// Windows 运行器 `C:\a\<repo>\<repo>` 前缀。
fn re_win_workspace() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)[A-Za-z]:\\a\\[^\\\s"'<>|,;]+\\[^\\\s"'<>|,;]+(\\?)"#).unwrap()
    })
}

/// Windows 运行器用户目录 `C:\Users\runneradmin`。
fn re_win_runner_home() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)[A-Za-z]:\\Users\\runneradmin(\\?)"#).unwrap())
}

fn replace_prefix(s: &str, re: &Regex, sep: &str) -> String {
    re.replace_all(s, |caps: &regex::Captures| {
        if caps.get(1).map(|m| m.as_str()) == Some(sep) {
            String::new()
        } else {
            ".".to_string()
        }
    })
    .into_owned()
}

/// 将文本中的 GitHub Actions 运行器绝对路径改写为相对路径。
pub fn sanitize_text(s: &str) -> String {
    if !s.contains("runner") && !s.contains("/github/workspace") && !s.contains(":\\a\\") {
        return s.to_string();
    }
    let mut out = replace_prefix(s, re_unix_workspace(), "/");
    out = replace_prefix(&out, re_github_workspace(), "/");
    out = replace_prefix(&out, re_win_workspace(), "\\");
    out = replace_prefix(&out, re_win_runner_home(), "\\");
    // 剩余 /home/runner 路径同样改成相对路径
    out = replace_prefix(&out, re_home_runner(), "/");
    out
}

/// 递归清洗 JSON 值中的全部字符串。
pub fn sanitize_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            let cleaned = sanitize_text(s);
            if cleaned != *s {
                *s = cleaned;
            }
        }
        Value::Array(items) => {
            for it in items.iter_mut() {
                sanitize_value(it);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                sanitize_value(val);
            }
        }
        _ => {}
    }
}

/// 判断文本中是否仍包含 GitHub Actions 运行器绝对路径（单测/自检用）。
pub fn contains_runner_abs_path(s: &str) -> bool {
    s.contains("/home/runner/") || s.contains("/github/workspace") || s.contains(":\\a\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_runner_workspace_prefix() {
        let cases = [
            (
                "/home/runner/work/ruoyi-deploy/ruoyi-deploy/.app-data/tasks/1",
                ".app-data/tasks/1",
            ),
            (
                "/home/runner/work/ruoyi-deploy/ruoyi-deploy/target/release/ruoyi",
                "target/release/ruoyi",
            ),
            ("/home/runner/work/ruoyi-deploy/ruoyi-deploy", "."),
            (
                "cd /home/runner/work/ruoyi-deploy/ruoyi-deploy/.app-data/tasks/48 && ls",
                "cd .app-data/tasks/48 && ls",
            ),
            ("/github/workspace/app", "app"),
            ("/home/runner/.cache/x", ".cache/x"),
            (r"D:\a\ruoyi-deploy\ruoyi-deploy\tasks\1", r"tasks\1"),
        ];
        for (input, want) in cases {
            assert_eq!(sanitize_text(input), want, "input={input}");
        }
        assert!(!contains_runner_abs_path(&sanitize_text(cases[0].0)));
    }

    #[test]
    fn sanitize_json_value_recursive() {
        let mut v = json!({
            "home": "/home/runner/work/r/r/target/release/ruoyi",
            "args": ["--data-dir", "/home/runner/work/r/r/.app-data"],
            "nested": { "msg": "路径 /home/runner/work/r/r/x/y 存在" }
        });
        sanitize_value(&mut v);
        assert_eq!(v["home"], "target/release/ruoyi");
        assert_eq!(v["args"][1], ".app-data");
        assert_eq!(v["nested"]["msg"], "路径 x/y 存在");
    }
}
