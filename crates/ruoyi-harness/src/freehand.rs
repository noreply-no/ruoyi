//! FreeHand 极简运行时要素：约 200 词运行时说明、唯一 `bash` 工具、模型自控的可编辑上下文文件。
//!
//! 设计红线（来自 FreeHand `AGENTS.md`）：不替模型做决定——没有 plan mode、没有 todo 工具、
//! 没有子 Agent 工具、没有自动压缩、没有审批提示。模型编辑自己的 transcript 文件即可管理上下文。

use crate::provider::ToolCall;
use ruoyi_babeltele::fidelity::est_tokens;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_millis;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// 运行时说明（约 200 英文词，对齐 FreeHand `prompt.md` 的理念）。
pub const RUNTIME_PROMPT: &str = "You are an agent. You run inside a minimal framework: one loop that sends this conversation to you, executes the tools you call, and appends their results. Nothing else is decided for you. How you approach the task, how you use your context, and so on are all yours to manage. We do not restrict how you complete the task; your goal is to complete it as efficiently and accurately as possible, giving it your best effort.\n\nTool: bash.\n\nYour editable context is stored in {transcript_path}. The framework writes it after every turn. You can edit it to remove, shorten or reorganize anything; if the file changes, your version is what gets sent next. Good context management should reduce overhead and remove irrelevant information from the context so you can stay more focused and do better work. To view an image, add it as {image_part} to {transcript_path}; you will see it on the next turn.\n\nAfter each turn the framework appends one line with the turn number, the current context size, tokens and cost so far, and elapsed time. When the task is done, reply without calling a tool: that reply ends the task, so say what was produced and where.";

/// 唯一允许的工具名列表（用于测试与运行时校验）。
pub const TOOL_NAMES: &[&str] = &["bash"];

/// 渲染运行时提示，填入上下文文件路径与图片占位符。
pub fn render_runtime_prompt(transcript_path: &str, image_part: &str) -> String {
    RUNTIME_PROMPT
        .replace("{transcript_path}", transcript_path)
        .replace("{image_part}", image_part)
}

/// 唯一工具 `bash` 的 JSON Schema（对齐 FreeHand `tool_specs`）。
pub fn bash_tool_spec(user: &str) -> Value {
    json!({
        "type": "function",
        "function": {
            "name": "bash",
            "description": format!(
                "Run a bash command (bash -lc) as {user} in the workdir from config. Returns combined stdout+stderr and the exit code; the process group is killed after timeout_s seconds (default from config). For a job that should keep running, start it detached and log to a file: nohup CMD > LOG 2>&1 & then read LOG later."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "timeout_s": { "type": "integer", "description": "seconds before the command is killed" },
                    "description": { "type": "string", "description": "Required: a clear, concise description of what this command does, in active voice and in the person's language. Never use words like 'complex' or 'risk'; just describe what it does. Do not echo the command's text, flags or file paths." }
                },
                "required": ["command"]
            }
        }
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TranscriptMessage {
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl TranscriptMessage {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: content.into(),
            tool_calls: vec![],
            tool_call_id: None,
            name: None,
        }
    }
    pub fn assistant(content: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: "assistant".into(),
            content: content.into(),
            tool_calls,
            tool_call_id: None,
            name: None,
        }
    }
    pub fn tool(call_id: &str, name: &str, content: impl Into<String>) -> Self {
        Self {
            role: "tool".into(),
            content: content.into(),
            tool_calls: vec![],
            tool_call_id: Some(call_id.to_string()),
            name: Some(name.to_string()),
        }
    }
}

/// 可编辑的上下文文件（JSON）。模型可以随时通过 bash 编辑它；运行时下一回合会检测文件变化并加载模型版本。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transcript {
    pub path: String,
    pub workdir: String,
    pub goal: String,
    pub tier: String,
    pub messages: Vec<TranscriptMessage>,
    pub turn: u64,
    pub total_tokens: u64,
    pub cost_usd: f64,
    pub started_ms: i64,
    /// SMFT 上下文折叠累计省下的 token（每回合随 transcript 持久化，续跑不丢）
    #[serde(default)]
    pub folded_saved_tokens: u64,
    #[serde(skip)]
    last_hash: String,
}

impl Transcript {
    pub fn create(path: &Path, workdir: &str, goal: &str, tier: &str) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let initial = format!(
            "Workdir: {workdir}\nGoal: {goal}\nBabelTele tier for agent-to-agent messages: {tier}\nYour editable context file: {}\nEdit this file freely to remove, shorten or reorganize context; the framework reloads it after every turn.",
            path.display()
        );
        let mut t = Self {
            path: path.display().to_string(),
            workdir: workdir.to_string(),
            goal: goal.to_string(),
            tier: tier.to_string(),
            messages: vec![TranscriptMessage::user(initial)],
            turn: 0,
            total_tokens: 0,
            cost_usd: 0.0,
            started_ms: now_millis(),
            folded_saved_tokens: 0,
            last_hash: String::new(),
        };
        t.save()?;
        Ok(t)
    }

    pub fn load(path: &Path) -> std::io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let mut t: Transcript = serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        t.path = path.display().to_string();
        t.last_hash = sha256_hex(raw.as_bytes());
        Ok(t)
    }

    pub fn save(&mut self) -> std::io::Result<()> {
        if let Some(parent) = Path::new(&self.path).parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(self).unwrap_or_default();
        std::fs::write(&self.path, raw.as_bytes())?;
        self.last_hash = sha256_hex(raw.as_bytes());
        Ok(())
    }

    /// 模型可能通过 bash 编辑了 transcript 文件：检测哈希变化并加载模型版本。
    pub fn reload_if_changed(&mut self) -> std::io::Result<bool> {
        let path = PathBuf::from(&self.path);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Ok(false);
        };
        let hash = sha256_hex(raw.as_bytes());
        if hash == self.last_hash {
            return Ok(false);
        }
        let Ok(v) = serde_json::from_str::<Value>(&raw) else {
            return Ok(false);
        };
        if !v.get("messages").map(|m| m.is_array()).unwrap_or(false) {
            return Ok(false);
        }
        let Ok(edited) = serde_json::from_value::<Transcript>(v) else {
            return Ok(false);
        };
        self.messages = edited.messages;
        self.turn = edited.turn;
        self.total_tokens = edited.total_tokens;
        self.cost_usd = edited.cost_usd;
        self.last_hash = hash;
        Ok(true)
    }

    pub fn append(&mut self, msg: TranscriptMessage) {
        self.messages.push(msg);
    }

    pub fn append_assistant(&mut self, content: impl Into<String>, tool_calls: Vec<ToolCall>) {
        self.append(TranscriptMessage::assistant(content, tool_calls));
    }

    pub fn append_tool(&mut self, call_id: &str, name: &str, output: impl Into<String>) {
        self.append(TranscriptMessage::tool(call_id, name, output));
    }

    pub fn append_user(&mut self, content: impl Into<String>) {
        self.append(TranscriptMessage::user(content));
    }

    /// 估算当前上下文 token 数。
    pub fn context_tokens(&self) -> usize {
        self.messages
            .iter()
            .map(|m| {
                est_tokens(&m.content)
                    + m.tool_calls
                        .iter()
                        .map(|c| est_tokens(&c.arguments.to_string()) + 4)
                        .sum::<usize>()
            })
            .sum()
    }

    /// 每回合追加的一行状态：回合数、上下文大小、累计 token、成本、耗时。
    pub fn footer_line(&self, elapsed_ms: u64) -> String {
        format!(
            "turn {} · context {} tokens · total {} tokens · ${:.4} · {:.1}s",
            self.turn,
            self.context_tokens(),
            self.total_tokens,
            self.cost_usd,
            elapsed_ms as f64 / 1000.0
        )
    }
}

/// 极简运行时配置。
#[derive(Debug, Clone)]
pub struct FreehandConfig {
    pub workdir: PathBuf,
    pub transcript_path: PathBuf,
    pub timeout_s: u64,
    pub max_turns: u32,
    pub shell: Option<String>,
}

impl FreehandConfig {
    pub fn new(workdir: impl Into<PathBuf>, transcript_path: impl Into<PathBuf>) -> Self {
        Self {
            workdir: workdir.into(),
            transcript_path: transcript_path.into(),
            timeout_s: 30,
            max_turns: 12,
            shell: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_prompt_is_about_200_words_and_has_no_extra_tools() {
        let words = RUNTIME_PROMPT.split_whitespace().count();
        assert!(
            (170..=240).contains(&words),
            "runtime prompt words = {words}"
        );
        assert_eq!(TOOL_NAMES, &["bash"]);
        let spec = bash_tool_spec("root");
        assert_eq!(spec["function"]["name"], "bash");
        assert!(
            spec["function"]["parameters"]["properties"]
                .get("command")
                .is_some()
        );
        let rendered = render_runtime_prompt("/tmp/t.json", "{image_part}");
        assert!(rendered.contains("/tmp/t.json"));
        assert!(!rendered.contains("{transcript_path}"));
    }

    #[test]
    fn transcript_can_be_edited_by_the_model() {
        let dir = std::env::temp_dir().join(format!("ruoyi-fh-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("transcript.json");
        let mut t = Transcript::create(&path, dir.to_str().unwrap(), "测试目标", "BT-L2").unwrap();
        t.append_assistant("hello", vec![]);
        t.save().unwrap();
        assert_eq!(t.messages.len(), 2);

        // 模拟模型用 bash 编辑 transcript：删掉第一条消息
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        v["messages"].as_array_mut().unwrap().remove(0);
        std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
        let changed = t.reload_if_changed().unwrap();
        assert!(changed);
        assert_eq!(t.messages.len(), 1);
        assert_eq!(t.messages[0].content, "hello");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
