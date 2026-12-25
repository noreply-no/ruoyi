# Rattle 形式化契约参考规格（Agent 策略核心）

本目录是 ruoyi-main「Agent 能力契约守卫层」纯策略函数的 **Rattle 形式化参考规格**，对应零依赖 Rust 纯策略核心
`crates/ruoyi-contract/src/lib.rs`（由 `crates/ruoyi-server/src/agent_contract.rs` re-export 并接入 Schema 装配、
`execute_raw` 运行期门禁、MCP 门禁、自定义工具校验、可见性裁剪与 Harness 动态工具合并）。Rust 实现是唯一在运行时执行的
代码；Rattle 规格用于记录并（在具备工具链的 x86-64 Linux 环境）机械验证 Contract-1（Schema / 执行一致性）的纯策略不变量。

> **当前状态（如实说明）**：本目录的 Rattle 规格文件**未在本机编译或证明**（Windows 环境无 Rattle 编译器；
> Rattle 仅支持 `x86_64-linux`，自举需 4–6 小时、32 GiB 内存）。GitHub 托管 `ubuntu-latest`（16 GiB）不满足
> 自举要求，因此**托管 Actions 上的形式化验证由 `.github/workflows/formal-verification.yml` 使用 Kani 对
> `crates/ruoyi-contract` 纯策略核心做有界模型检验**（每次 push/PR 自动运行）；本目录 Rattle 规格仅作
> 可选的自托管深度验证参考（`rattle-contracts.yml` 手动触发）。

## 规格与 Rust 实现的对应关系

下表中的纯策略函数位于 `crates/ruoyi-contract/src/lib.rs`，并由 `.github/workflows/formal-verification.yml`
在 GitHub 托管 runner 上使用 Kani 做有界模型检验（`#[cfg(kani)] mod proofs` 共 16 个 proof harness）。

| Rattle 函数 (`src/lib.rt`) | Rust 纯函数（`ruoyi-contract`）与生产接线点 | 不变量 / Kani 证明 |
|---|---|---|
| `tool_in_whitelist` | `whitelist_permits`（`agent_base_allowed_names` + `agent_policy_allows`） | 白名单为空=全部启用目录；非空严格精确匹配，**无「过滤为空回退全量」** |
| `skill_allowed` | `skill_allowed`（字符串集合查找由单元测试覆盖） | `enabled_skills` 为空=全部启用技能；非空仅绑定技能可检索/加载 |
| `mcp_allowed` | `mcp_allowed` / `mcp_allowed_flags`（`mcp_call` 与 MCP 门禁） | 直接可见 ∪ 技能 `mcps:` 解锁 |
| `effective_run_seconds` | `effective_run_seconds` / `effective_run_seconds_capped` | 0=不限；不超过任一非零上限；**Agent 正上限钳制到 86400s**（任务上限不受 86400 限制；Rattle 侧参数为 `u64` 非负，Rust 侧 `<=0` 的负数归一为 0 由单元测试覆盖） |
| `default_should_fill` | `default_should_fill`（`apply_defaults_to_args`） | 默认值只补齐缺失/null 参数，绝不覆盖显式传参 |
| `bash_enabled` | `bash_enabled` | Harness 仅在全局启用且策略允许时注入 `bash` Schema |
| `bitmask_contains` | （允许掩码编码的等价参考） | 位与判定成员关系 |
| `agent_score_better` | `agent_score_better`（`select_agent_for_intent`） | 仅启用且分数严格更高才替换候选（同分保留优先级靠前项） |
| `policy_allows_tool` | `policy_allows_tool`（`agent_policy_allows`，Schema/执行共用） | 全局停用恒拒绝；有 `policy_override` 时独占判定、不回退 base；无 override 看 base |
| `should_include_tool_in_schema` | `should_include_tool_in_schema`（`apply_tool_overrides`） | Agent Schema（`keep_disabled=false`）与运行期门禁在「全局停用」上严格一致 |
| `mcp_visibility_flags` | `mcp_visibility_flags`（`mcp_visible_to_agent`） | `visibility_agents` 空列表放行全部；非空仅 `"*"` / 原 key / canonical key 命中 |
| `mcp_server_gate_ok` | `mcp_server_gate` + `McpDenyReason`（`mcp_server_allowed_for_agent`） | 六重门禁合取成立才 Ok，拒绝原因匹配首个失败门禁；**技能 `mcps:` 解锁不能绕过全局停用** |
| `visible_needs_search_tools` | `visible_needs_search_tools` + `visible_limit_active` + `visible_search_tools_occurrences`（`visible_tool_specs`） | `search_tools` 在目录内任意位置、任意 `limit` 下输出中**恰好出现 1 次**（不重复、不丢失） |
| `should_append_dynamic_tool` | `should_append_dynamic_tool`（Harness `merge_unique_tools`） | 动态工具按回合合并不追加空名、不重复同名 Schema |

此外 Kani 还覆盖了字符/数值/有界切片性质（未在 Rattle 侧单列）：
- `custom_tool_name_char_ok` / `custom_tool_name_len_ok` / `custom_tool_name_ok_flags`：对**全部 Unicode 标量 `char`**
  符号输入证明仅放行 `[A-Za-z0-9_-]`，长度严格 `1..=64`（生产接线：`custom_name_ok`）。
- `all_ascii_digits_nonempty`：对有界符号字节切片证明「非空且全 ASCII 数字」判定（生产接线：`canonical_agent_key` 的 `worker-*` 槽位归一）。

字符串解析类函数（如 `parse_skill_mcps` 完整 YAML frontmatter 解析）含变长堆分配与字符串切分，不适合无界 CBMC 展开，
目前由 `ruoyi-contract` 单元测试与 `agent_contract` / 集成测试覆盖。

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
