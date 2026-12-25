# Rattle 形式化契约参考规格（Agent 策略核心）

本目录是 ruoyi-main「Agent 能力契约守卫层」纯策略函数的 **Rattle 形式化参考规格**，对应 Rust 生产实现
`crates/ruoyi-server/src/agent_contract.rs`。Rust 实现是唯一在运行时执行的代码；Rattle 规格用于记录并（在具备
工具链的 x86-64 Linux 环境）机械验证 Contract-1（Schema / 执行一致性）的纯策略不变量。

> **当前状态（如实说明）**：本目录的 Rattle 规格文件**未在本机编译或证明**（Windows 环境无 Rattle 编译器；
> Rattle 仅支持 `x86_64-linux`，自举需 4–6 小时、32 GiB 内存）。GitHub 托管 `ubuntu-latest`（16 GiB）不满足
> 自举要求，因此**托管 Actions 上的形式化验证由 `.github/workflows/formal-verification.yml` 使用 Kani 对
> `crates/ruoyi-contract` 纯策略核心做有界模型检验**（每次 push/PR 自动运行）；本目录 Rattle 规格仅作
> 可选的自托管深度验证参考（`rattle-contracts.yml` 手动触发）。

## 规格与 Rust 实现的对应关系

| Rattle 函数 (`src/lib.rt`) | Rust 实现 (`agent_contract.rs`) | 不变量 |
|---|---|---|
| `tool_in_whitelist` | `agent_base_allowed_names` + `agent_policy_allows` | 白名单为空=全部启用目录；非空严格精确匹配，**无「过滤为空回退全量」** |
| `skill_allowed` | `skill_allowed` | `enabled_skills` 为空=全部启用技能；非空仅绑定技能可检索/加载 |
| `mcp_allowed` | `mcp_allowed` | 直接可见 ∪ 技能 `mcps:` 解锁；全局停用由调用方额外约束 |
| `effective_run_seconds` | `effective_run_seconds` | 0=不限；否则不超过任一非零上限（Agent `run_seconds` 与任务 `minute_budget` 剩余取最小） |
| `default_should_fill` | `apply_defaults_to_args` | 默认值只补齐缺失/null 参数，绝不覆盖显式传参 |
| `bash_enabled` | `execute_intent` 的 `bash_enabled` | Harness 仅在全局启用且策略允许时注入 `bash` Schema |
| `bitmask_contains` | （允许掩码编码的等价参考） | 位与判定成员关系 |
| `agent_score_better` | `select_agent_for_intent` | 仅启用且分数严格更高才替换候选（同分保留优先级靠前项） |

## 在 x86-64 Linux 上验证的步骤

前置条件（来自 Rattle 官方 README，未在本机执行过）：

- x86-64 Linux + AVX2 CPU、gcc、Bash 4.4+、Bazelisk（命令名 `bazel`）、rustup；
- 构建编译器需 **32 GiB 内存**、约 10 GB 磁盘、4–6 小时；运行编译器验证需 16 GiB 内存；
- 需要联网。

步骤：

```bash
# 1) 获取 Rattle 源码并构建编译器（首次 4–6 小时，产物在 rattle/build/rattle）
git clone <rattle-repo-url> rattle
cd rattle
./bootstrap.sh

# 2) 将本规格包作为 Rattle 工作区内的一个 Bazel 包放入（或使用 local_repository 挂载）
mkdir -p contracts/agent_policy
cp -r /path/to/ruoyi-main/contracts/rattle/* contracts/agent_policy/

# 3) 类型检查并证明契约（rattle_library 目标名与 BUILD.bazel 中的 name 一致）
bazel build //contracts/agent_policy:agent_policy

# 4) 仅做快速迭代（跳过证明，不提供任何正确性保证，禁止作为验收结论）
build/rattle build --unproved ...
```

若需在 CI 中自动执行，请使用**自托管 x86-64 Linux runner**（≥32 GiB 内存 + 已构建好的 Rattle 编译器），
参见 `.github/workflows/rattle-contracts.yml`（手动 `workflow_dispatch` 触发）。GitHub 托管
`ubuntu-latest` 仅有 16 GiB 内存，低于编译器自举所需 32 GiB，因此默认工作流只运行 Rust 侧契约测试，
不会在托管 runner 上触发 Rattle 自举构建。
