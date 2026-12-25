# ruoyi 详细设计说明

## 1. 模块依赖

```
ruoyi-core  (响应/分页/加密/JWT/配置)
   ▲
   ├── ruoyi-babeltele  (BT-Spec v1.0 协议)
   ├── ruoyi-domain     (业务领域：范围/拦截/证据/报告)
   ├── ruoyi-harness    (EDG/GDR/CCS/Token 账本/FreeHand/AgentBus)  ──▶ ruoyi-babeltele
   ├── ruoyi-store      (PostgreSQL：sys_* + biz_*，种子，专用 DB 线程) ──▶ ruoyi-domain
   ├── ruoyi-server     (axum HTTP：若依 API + 业务扩展 + 编排)       ──▶ 以上全部
   ├── ruoyi-cli        (二进制 ruoyi)
   └── frontend/        (Cloudflare Workers 前端：静态资源 + /api 反向代理 → Cloudflare Tunnel → Actions 后端)
```

## 2. Harness 运行时

### 2.1 FreeHand 极简循环（`ruoyi-harness::freehand` + `runtime`）

- `RUNTIME_PROMPT`：201 个英文词，直接对齐 FreeHand `prompt.md` 的语义：一个循环、唯一 `bash` 工具、可编辑上下文文件、每回合 footer；无 plan mode、无 todo、无子 Agent 工具、无自动压缩。
- `Transcript`：JSON 文件，保存 `messages / turn / total_tokens / cost_usd`。运行时每回合先 `reload_if_changed()`：若模型通过 bash 修改了该文件（例如删掉早期消息、重排上下文），下一回合以模型版本为准。
- `bash_tool_spec`：JSON Schema，仅 `command`（必填）、`timeout_s`、`description`（可选）。
- `BashExecutor`：真实子进程执行 `bash -lc <command>`；Windows 下优先解析 Git Bash（避免命中 System32 的 WSL bash），找不到时回退 `cmd /C`；超时杀进程（退出码 124）。
- `MockBashExecutor`：离线演示/测试用确定性回执（health / users?userId / echo / 阻断破坏性命令）。

### 2.2 HarnessMM 决策图与替换（`edg` / `gdr` / `ccs` / `meter`）

- `ExecutableDecisionGraph`：节点类型 `prompt_construct / model_call / tool_call / guard_check / compact / finish / decision`；边类型 `control_flow / prerequisite`。标准图 `ruoyi-pentest-harness` 共 10 节点 13 边，`gdr_bank` 与 `ccs_substitute` 标记为可绕过节点。
- 守卫 `Guard`：`return_code`、`stdout_contains`、`stdout_equals`、`stderr_empty`、`json_equals{path,value}`；任何无法判定的守卫（`known=false`）都回退慢路径。
- GDR 准入：
  1. 决策库链深 `chain_depth("root") >= 3` 且序列化体积 `<= 8192` 字节；
  2. 候选的前置回执存在且守卫满足、依赖已完成、回执非错误；
  3. 已消费候选（回执 `call_id` 以 `_<label>` 结尾）不再重复执行；
  4. 估算净节省 = 上次慢调用 token − 快速路径上界 > 1024 token。
- CCS：`SubstitutionLedger::register` 登记待替换调用 → `observe_tool` 校验工具名与参数逐字一致、回执已原生执行，签发 `certified-native-substitution/v1` 证书（含 `bank_sha256 / candidate_id / bypassed_slow_callback_id / native_receipt_sha256 / native_action_hash / slow_counterfactual=1 / slow_intervention=0`）。
- Token 账本：记录 `slow_model_call / gdr_hit / fast_substitution / tool_call` 流水，统计基线、实际、节省与比例，并给出按模型参考价的成本估算。

### 2.3 Mock 演示脚本

`MockProvider::default_pentest_script()`：

1. 慢调用 1（900+260 tokens）：正文内联 `<CHISEL_PLAN>{root_id, candidates:[A,B,C]}</CHISEL_PLAN>`，并调用 `bash: curl -s http://127.0.0.1:8080/api/health`。
2. 候选 A（after=root，守卫 `return_code=0 & stdout_contains "\"status\":\"UP\""`）→ 探测 `/api/users?userId=2`。
3. 候选 B（after=A，守卫 `stdout_contains "15888888888"`）→ echo 登记 IDOR 证据。
4. 候选 C（after=B，守卫 `stdout_contains "IDOR"`）→ echo 确认落盘。
5. 慢调用 2（700+180 tokens）：中文最终总结。

预期结果：`slow_model_calls=2`、`fast_substitutions=3`、`saved_tokens=3480`、`baseline=5520`、`actual=2040`、`saving_ratio=0.6304`。

## 3. BabelTele 协议层

- 词表：内嵌官方 `lexicon.json`（filler 51 / intent 185 / symbols 60 / abbrev 99），运行时预编译为按源长度降序的大小写不敏感正则。
- 实体保护：url / ipv4 / path / ident / camel / acronym / domain / param / quoted / number；`path` 与 `number` 的前置字符约束手工校验（Rust regex 无 lookaround），其余与参考实现一致。事实类实体（含 camel）参与保真闸门。
- 档位：
  - `BT-L0`：去寒暄 + 缩写（电报体）
  - `BT-L1`：词表全量替换（intent→abbrev→symbols），保留标点
  - `BT-L2`（默认）：+ 分句（`，`→`;`）、并列 `∧`、中文标点转 ASCII
  - `BT-L3`：+ 剥离虚词（的/语气词）、去算子两侧空格
- 保真闸门：`fidelity_check(src, dst)` 返回 `entitiesSrc / entitiesDst / entityRetention / missing / added / tokensSrc / tokensDst / compression / passed`；`entityRetention` 必须为 1.0。
- 信封：`jsonrpc=2.0, method=agent/message, params.id, params.message.{role, metadata, parts}`；`metadata` 含 `content_encoding=babeltele/1.0 / bt_tier / compressor_model / source_sha256 / source_tokens / encoded_tokens / anchors / natural_language_exempt / channel / from / to`。
- 审计网关：
  - Tier-1 硬锚点：编码声明、64 位十六进制 sha256、`source_tokens>0`、`encoded_tokens` 与正文估算一致、每个 anchor 逐字出现在正文、agent 通道保留率在档位区间且不膨胀（>1.02 拒绝）。
  - Tier-2 结构：jsonrpc=2.0、parts 非空且均为 text、无哨兵残留、括号配平、params.id 非空。
  - Tier-3 护栏：agent 通道禁止豁免标记、禁止 `cjk_ratio>0.35 && operators<2` 的纯自然语言散文、禁止句尾 `。`；report/finding_detail 必须带匹配的豁免标记与 `NATURAL-ZH` 档位，且中文占比 ≥ 0.25、中文最少 20/6 字。
- SMFT：`SmftStore::push_t1` 把原文折叠为 T1 摘要（原文进冷存储，可按 id 或原始 sha256 无损解引用）；前沿 T1 超过 8 个时最旧 4 个折叠为 T2，T2 超过 3 个折叠为 T3。

## 4. 任务运行流水线（`ruoyi-server::routes::run`）

1. 任务状态置 `running`（进度 10），获取运行锁（同任务并发返回 601 警告）。
2. Planner 生成中文派发说明 → `AgentBus::send_agent("planner","worker-1", ...)`（BabelTele 压缩 + 审计）→ 落库 `biz_babel_message`。
3. Worker 运行 Harness：`RunOptions` 指定任务上下文目录 `data/tasks/<taskId>/task-<taskId>.transcript.json` 与档位；`mode=llm` 且激活通道有 `base_url` 时使用 `OpenAiCompatProvider + BashExecutor`，否则 `MockProvider + MockBashExecutor`。
4. 持久化 `biz_harness_run`（含完整 `report_json`：EDG、账本、证书、bank_admission、transcript 消息）、`biz_token_usage`，累加任务 token/saved。
5. Worker 生成事实回报 → `AgentBus::send_agent("worker-1","planner", ...)` → 落库。
6. 写回：无资产则按任务 target 生成范围内资产；无漏洞则为演示目标生成中文 IDOR 漏洞 + HTTP 证据（L3/high），并把中文漏洞详情经 `send_finding_detail` 豁免通道封缄落库；意图标记 `done`，目标标记 `met`。
7. Reporter 用 `generate_report` 生成中文 Markdown 报告（测试概述 / 目标达成情况 / 漏洞统计 / 漏洞详情 / 修复路线图 / 声明）→ 落库 `biz_report` → `send_report` 中文豁免通道落库。
8. 刷新任务计数，状态置 `completed`（进度 100），释放运行锁，返回汇总 JSON。

## 5. 若依 API 兼容细节

- 登录响应平铺 `token`；`/getInfo` 平铺 `user / roles / permissions`；`/captchaImage` 平铺 `captchaEnabled / uuid / img`；列表返回 `{total, rows, code, msg}`；详情/业务数据放 `data`。
- 验证码：4 位字符（去掉易混淆的 0/O/1/I），SVG 内嵌 `<text>`，base64 前缀 `data:image/svg+xml;base64,`，5 分钟有效且一次性消费；由 `sys.account.captchaEnabled` 参数控制。
- JWT：HS512，claims 为 `{sub, login_user_key, iat, exp}`；`login_user_key` 对应内存会话表（`login_tokens` 缓存），支持在线列表与强退；退出登录立即失效。
- 权限：角色 → 菜单（`sys_role_menu`）→ `perms`；管理员（`role_id=1` 或 `role_key=admin`）返回 `*:*:*`；`require(user, perm)` 在 handler 入口校验，支持 `*` 段通配。
- 操作日志中间件：记录所有非 GET 请求（标题按路径映射：用户管理/角色管理/…/渗透任务/BabelTele 通信），字段对齐 `sys_oper_log`。
- 上传：手动解析 multipart（不引入 multer），字段 `file`，保存到 `data/upload/YYYY/MM/DD/<uuid>.<ext>`；下载做 `..` 与目录逃逸校验。
- 代码生成：`PRAGMA table_info` 读取列，生成 Rust 结构体、若依风格 `api.ts` 与菜单 SQL 占位。

## 6. PostgreSQL 持久化与 GitHub Actions 接棒

- **外部数据库**：`ruoyi-store` 使用 `postgres` + `postgres-native-tls` 连接外部 PostgreSQL；连接串读取顺序 `DATABASE_URL` > `RUOYI_PG_DSN` > 本地默认值；`sslmode` 非 `disable` 时自动启用 TLS（可用 `RUOYI_PG_SSL_ACCEPT_INVALID=true` 跳过证书校验）。
- **专用数据库工作线程**：同步 `postgres` 驱动内部会创建 tokio 运行时，不能在 axum 异步 handler 线程内直接调用（会触发 `Cannot start a runtime from within a runtime`）。`Db` 启动独立 OS 线程持有连接，所有数据库操作经 `sync_channel` 投递并阻塞等待结果；对上层保持同步 API，CLI / axum handler / 测试均可直接调用。
- **自动重连**：工作线程在每次执行前检查连接是否关闭，若执行中连接断开（远程库空闲回收、网络抖动）则自动重连并重试一次。
- **SQL 方言改写**：业务层 SQL 继续使用 `?` 占位符与 `AS camelCaseAlias`，由 `db::pg_sql` 自动改写为 `$1..$n` 与 `AS "camelCaseAlias"`（PostgreSQL 未加引号标识符会折叠为小写；`CAST(x AS BIGINT)` 等类型关键字不误加引号）。
- **Schema 与种子**：DDL 使用 `BIGSERIAL PRIMARY KEY` / `BIGINT` / `DOUBLE PRECISION`；布尔语义列统一 `BIGINT 0/1`，由 `decode_model` 还原为 bool。种子显式写入主键后调用 `reset_sequences()`（`setval(pg_get_serial_sequence(...))`）避免后续自增冲突。
- **代码生成元数据**：`/tool/gen/db/list`、`/tool/gen/importTable`、`/tool/gen/preview` 等改用 `information_schema.tables/columns`。
- **GitHub Actions**：`.github/workflows/ci.yml` 的 `ci` job 使用 `postgres:16-alpine` service 跑全量测试与 HTTP 冒烟；`handoff` job 在配置 `secrets.RUOYI_PG_DSN` 后每轮写入「接棒探针」任务并断言总数递增，验证跨 workflow 运行的数据持久化。登录会话/验证码保存在进程内存，每轮重新登录即可；业务数据全部在远程 PostgreSQL。

## 7. 前后端分离：Cloudflare Workers 前端 + Actions 后端 + Cloudflare Tunnel

- **部署拓扑**：浏览器 → Cloudflare Workers（`frontend/`：`public/` 静态资源 + `src/worker.js`）→ `/api/*` 反向代理 → Cloudflare Tunnel Public Hostname → GitHub Actions runner 内的 `cloudflared` → `ruoyi serve 127.0.0.1:8080` → 外部 PostgreSQL。
- **Worker 代理**：去掉 `/api` 前缀后转发到 `env.BACKEND_ORIGIN`，透传方法/请求头/请求体/响应流；删除 hop-by-hop 头与 `content-encoding/content-length`；流式请求体带 `duplex: "half"`（兼容 Workers 与 Node/undici 冒烟测试）；后端不可达返回 502 JSON，未配置 `BACKEND_ORIGIN` 返回 503 JSON。
- **Actions 后端**：`.github/workflows/backend-tunnel.yml` 构建 release → `ruoyi migrate` → 后台启动后端 → 下载并运行 `cloudflared tunnel --no-autoupdate run --token "$CLOUDFLARE_TUNNEL_TOKEN"` → 保活循环（每 30s 健康检查后端与 cloudflared 进程，`keepalive_minutes` 上限 350）；依赖 Secrets `RUOYI_PG_DSN`、`CLOUDFLARE_TUNNEL_TOKEN`，可选 `RUOYI_JWT_SECRET`。
- **会话持久化**：登录会话写入 PostgreSQL `sys_session`（`TokenStore` 由内存 HashMap 改为 Db 查询），后端实例重启/接棒后旧 JWT 仍可命中会话；退出/强退/在线列表在多实例间一致。验证码仍在内存（5 分钟一次性消费），重启后刷新即可。
- **反向代理头**：`client_ip` 优先 `CF-Connecting-IP` → `X-Forwarded-For` → `X-Real-IP`；上传 URL 优先 `RUOYI_PUBLIC_BASE_URL`，否则按 `X-Forwarded-Proto` + Host 生成 `https://...`。
- **CORS**：`RUOYI_CORS_ORIGINS` 默认 `*`，支持逗号分隔白名单；暴露 `Content-Disposition` 供前端读取导出文件名；Worker 同源代理模式下浏览器不触发预检。
- **前端控制台**（`frontend/public/`，原生 ES Module 无构建）：登录（验证码）、仪表盘、渗透任务（新建/运行/启动引擎/详情/删除）、漏洞管理（中文详情/导出）、资产管理（批量导入）、范围管理（审批/越界记录）、拦截规则（启停/命中测试）、报告管理（生成/查看/导出）、智能体（提示词保存）、Harness 图谱（EDG/运行记录/证书账本/离线演示）、BabelTele 通信（编译/回译/封缄/消息）、扩展页面（引擎与活动、流量与回放、审批队列、凭据与约束、任务模板、技能与 MCP、LLM 通道池、情报与知识库、评测自检）、P2 页面（代理池与出口、回连与 C2、证书/宿主/更新）、若依系统管理（用户/角色/字典/参数/公告）与监控（在线/操作日志/登录日志/服务器）。侧边栏按 `getInfo` 返回的权限标识动态过滤（支持 `*` 段通配）。
- **本地联调**：`frontend/dev-server.mjs` 用 Node 内置 http 实现与 Worker 相同的静态资源 + `/api` 代理，`frontend/smoke.mjs` 在 Node 中直接加载 Worker 模块完成端到端冒烟。

## 8. 平台化扩展（本轮补齐）

- **自主引擎（`ruoyi-server::engine`）**：`start_engine` 注册 `EngineHandle{stop,pause,phase}` 后 `tokio::spawn(run_engine)`；规划阶段复用未完成意图或生成启发式/LLM 计划；运行阶段逐条认领意图（`open → claimed`），每条意图运行一次 `HarnessRuntime`（Mock 或 `PoolProvider` + bash），持久化 `biz_harness_run`/`biz_token_usage` 并写回资产与漏洞；循环顶部检查 stop / pause / 超时预算；收尾执行目标闸门（`evaluate_goal_gate`）、生成中文报告、发送通知、写活动流水并置 `completed`；`autopilot` 对未达成目标补一条补充验证意图。
- **原生 HTTP 与 cookie 会话（`ruoyi-harness::http` + `routes::tools`）**：`send_http` 用 reqwest 直发（不跟随重定向、60s 上限、响应截断 64KB、全量 SHA-256）；`Set-Cookie` 合并进 `biz_http_session(task_id, session_name)` 持久化，后续请求自动带 `Cookie`；每次请求写 `biz_traffic`；`replay` 复用原请求头/体与会话生成新流量。
- **安全校验顺序**：`scope_guard`（Program Profile 拒绝/允许/dry-run/时间窗口 + 任务授权范围，失败记 `biz_scope_violation`）→ `evaluate_action`（规则层 → 启发式裁判层 → ask 待审批；`approvalId` 匹配 `payload_hash` 且状态为 `approved` 时消费并放行一次）→ 实际发包。
- **凭据保险库**：`ruoyi_core::crypto::seal_secret/open_secret`（HMAC-SHA256 计数器密钥流 + 16B 随机 nonce，Base64 存储）；API 列表/详情只返回 `********`；`/check` 解密后走原生登录并更新状态。
- **DOCX**：`ruoyi-domain::docx` 自研 stored ZIP（CRC32 + 本地文件头/中央目录/EOCD）+ OOXML（`document.xml` 段落/标题/表格/代码块、`styles.xml` 中文字体、`core/app` 属性）；`markdown_to_docx` 直接复用中文 Markdown 报告/详情。
- **LLM 池（`ruoyi-server::llm`）**：`load_pool` 按 `priority DESC, is_default DESC, profile_id` 读取启用通道；`complete_with_pool` 轮询起点递增，跳过熔断/配额耗尽通道，单通道 `retry_max+1` 次重试，连续 3 次失败冷却 60s；每次调用写 `biz_llm_call` 并累加 `quota_used`；Mock 通道（`base_url` 为空）离线返回确定性响应。
- **MFA / 加固**：`ruoyi-core::totp` 实现 Base32 与 RFC 6238 TOTP；启用后 `/login` 返回 `mfaRequired + mfaToken`（5 分钟挑战票据），`POST /mfa/verify` 校验后签发 JWT；`RUOYI_ADMIN_HOST_ALLOW` 中间件按 Host（支持 `*` 与 `*.suffix`）拦截；`RUOYI_ADMIN_PATH_PREFIX` 将全部路由 `nest` 到前缀下（`/health` 保留根路径）。
- **数据权限**：`Db::list_tasks_scoped` 支持创建者白名单；`task_list` 按角色最小 `data_scope` 过滤（5 仅本人 / 3、4 本部门及以下 / 其余全部）。
- **活动流水与可观测**：`biz_activity` 记录引擎各阶段事件；`/business/activity/list?since=` 增量拉取；前端「引擎与活动」页面在运行中自动轮询刷新。
- **种子扩展**：`biz_task_template`（5 Playbook）、`biz_skill`（12 技能包）、`biz_vuln_intel`（12 条情报）随 `seed_ext` 幂等写入并重置序列。

## 8.1 P2 基础设施实现

- **代理池与 mihomo（`routes::p2`）**：`biz_proxy` 存 url/kind/source/status/latency_ms/fail_count/enabled；`normalize_proxy_line` 统一 `http://` / `socks5://` / `host:port`；订阅拉取仅在整体为 base64 字符集且不含明文 `:` 时尝试解码；`generate_mihomo_config` 按启用代理生成 `mixed-port: 7890` 的 `proxies` / `proxy-groups` / `rules` 并写入 `data/mihomo/config.yaml`；原生 HTTP 工具经 `select_proxy` 按延迟优先选启用代理，无可用代理时返回 `egress_blocked`（fail-closed）。
- **MITM 记录代理（`ruoyi-server::mitm`）**：`ensure_ca` 生成/加载 CA（`data/mitm/ca.pem`），`leaf_for_host` 按 Host 动态签发叶证书并缓存；`start_proxy` 监听本地端口，对 HTTP 请求做正向代理、对 `CONNECT` 先回 `200 Connection Established` 后用 `tokio-rustls` 终结 TLS 再转发，请求与响应写入 `biz_traffic`（`source=mitm_http / mitm_https`，`task_id` 取配置默认任务或 1）。
- **SSH 跳板出口与回执**：`biz_egress_ssh` 的 `secret` 用 `seal_secret` 加密，列表固定返回 `********` 并标记 `active`（`sys_config.biz.egress.active`）；`egress_probe` 做 TCP 探测更新 `status=ready/failed`；`GET /business/task/{id}/egress` 首次查询冻结写入 `biz_task_egress`（代理快照、当前出口、回执哈希），后续直接返回已冻结回执。
- **listener / 原生 C2**：`ListenerRegistry` 保存 `ListenerHandle{port,stop}`，`tokio::spawn` 循环 `accept` 并写 `biz_listener_session`；C2 由 `biz_c2_listener`（token/path/status）、`biz_c2_session`（pending/approved/rejected）、`biz_c2_task`（pending/approved/cancelled/done）组成，公开 `POST /c2/beacon/{token}` 只下发 `approved` 任务并把结果写回 `output`。
- **Payload Lab / OAST**：`builtin_payload_templates` 5 个模板 + 占位符替换；`scan_payload` 规则扫描（明文密钥/破坏性命令/超过 32KB）；`biz_payload_build` 保存内容/SHA-256/扫描结果并提供下载。OAST 用 `biz_oast_token` + `biz_oast_hit`，公开探针记录 method/path/query/UA 并累加 `hits`。
- **TLS / hostd / 自更新**：`biz_tls_cert` 支持 selfsigned / imported / acme（DNS-01 挑战记录 + complete 提交证书），`x509-parser` 解析 `notAfter`；`biz_host_job` 记录宿主工具安装作业（内嵌执行器按 `RUOYI_HOST_INSTALL_CMD` 模板执行，需 `RUOYI_ALLOW_INSTALL=true`）；`update_check` 用 semver 段比较，`update_apply` 下载到 `data/updates` 并写 `biz_update_history`，`RUOYI_UPDATE_EXEC=true` 时替换当前二进制，`rollback` 恢复上一版本。
- **遥测与 i18n**：`telemetry::Metrics` 用原子计数 + 环形延迟样本，`record` 在配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 时 `tokio::spawn` 发送 OTLP/HTTP JSON span 到 `/v1/traces`；`assets/locales/*.json` 5 语言内嵌，`/i18n/messages` 支持 `?lang=` 与 `Accept-Language` 协商。
- **部署产物**：`Dockerfile`（rust:1-bookworm 构建 → debian:bookworm-slim 运行，非 root 用户，`/data` 卷）、`docker-compose.yml`（PostgreSQL 16 + ruoyi，`entrypoint sh -c "ruoyi migrate && ruoyi serve"`）、`install.sh`（预编译二进制或 cargo 源码构建，自动生成 `.env` 并可选迁移）。

## 8.2 成熟平台补齐实现

- **Agent 工具与引擎**：`ruoyi-server::agent_tools` 提供 `AgentToolExecutor`（实现 `ToolExecutor`），30+ 领域工具统一走范围/拦截/审批/写回守卫/不可信输出包裹/命令审计；`runtime::RunOptions::with_extra_tools` 在不破坏 FreeHand 单一 bash 默认行为的前提下注入平台工具。引擎 `run_engine` 改为多轮循环：轮间评估目标闸门 → 未达成唤醒 Planner（`fallback_plan` 第 2 轮起按未达成目标生成补充验证意图）→ 轮次上限后诚实终态 `timeout`；`evaluate_acceptance` 支持 `L3/L4/高危/资产/漏洞/包含:xxx` 等验收标准逐条 AND 判定；`budget_snapshot` 计算 token/USD/分钟预算比例并在 80% 告警、100% 强制收尾；`peak_valley_paused` 在峰值时段暂停等待；`spawn_recovery` 启动时把遗留 running 任务标记 paused 并按 `RUOYI_AUTO_RESUME` 自动续跑。
- **上下文与双图**：`context.rs` 提供 `upsert_graph_node/add_graph_edge/graph_json` 与 `build_index`（≤3000B）/`build_summary`（≤12000B）/`graph_overview` 三视图，约束与 hint 作为纪律字段优先保留；`bm25_search_tools` 实现中英文分词 BM25 检索，`visible_tool_specs` 按 `RUOYI_TOOL_VISIBILITY_LIMIT` 裁剪并保留 `search_tools`。
- **证据链**：`biz_traffic.evidence_role` 与 `biz_finding_traffic.role/snapshot_sha256/version` 记录四类证据与快照版本；`finding_regression_replay` 回放绑定流量（写方法需 `allowWrite=true`），`assertion_eval` 按 token>diff>status 优先级输出 pass/fail/inconclusive；`finding_self_check` 做确定性对抗式自检。
- **范围与治理**：`scope_auto_approve` 配置（all/covered/off）+ `task_scope_apply` 防拼写变体；`asset_write_guard` 在 record_fact/report_finding 写回前校验 own/foreign；Program Profile 的 `rps` 通过 `rate_limit` 时间戳实现最小间隔限制，`maxConcurrent` 通过 `inflight` 槽位计数，`X-Bug-Bounty` 头由 `program_extra_headers` 自动补齐；`record_proxy_failure` 连续 3 次失败自动停用代理（熔断）。
- **模型治理**：`llm.rs` 角色路由优先匹配 `biz_llm_profile.role`，回退通用通道；`model_cost` 按 `biz_model_price` 计算 `cost_usd`；`biz_llm_call` 记录 role/cost/request_json/response_json（截断 4000 字符）；`pool_status` 增加按角色汇总。
- **运营接口**：`routes::ops` 聚合主智能体对话/纠偏/广播/侧问/重启、图谱总览、范围策略、回归回放/自检、命令审计、日志环形缓冲、诊断包 zip（`build_stored_zip`）、流量保留清理（保护 finding 绑定流量）、任务批量/分类/元数据/关系、调度峰谷、设置聚合、92 项宿主工具目录、LLM 角色/定价、情报同步水位/指纹反查/版本判定、MCP 健康检查（启动 200ms 后全量检查 + 10 分钟冷却 + 每 10 分钟循环）、WebShell 台账、报告版本与一漏洞一 docx zip、会话置顶。
- **前端与 CLI**：`app.js` 新增 8 个页面与任务批量/重启、顶栏语言切换；5 语言 locale 补齐新导航键；CLI 新增 `ruoyi reset-password`，配套 `reset-password.sh`。

## 8.3 环境能力探测与补全（`hostenv` + `capabilities`）

- **`hostenv.rs`**：92 项工具目录（`ToolDef{name,bin,category,kind,apt,pip,detect,repo,purpose}`，12 个分类按攻击面排序）与 `hosttools` 对齐；`tool_available` 支持 PATH 查找（Windows 兼容 PATHEXT/.exe）、`path:`/`dir:` 路径探测、`python:module` 探测（60s 缓存）；`inventory(state, refresh)` 用 `JoinSet` 并发探测并缓存 30s，输出 `{total,available,missing,summary,categories,tools,hostd,capabilities}`；`hostd_info` 探测 `ruoyi-hostd` 二进制/socket 并给出横幅文案。
- **`capabilities.rs`**：
  - `web_search`：`search_config` 依次读取系统配置/环境变量并自动选择 DeepSeek（`/v1/tools/search`，可回退官方 LLM 通道）/Tavily/Serper/Brave/通用网关；结果归一化为 `{title,url,snippet}`；未配置返回 `configured:false` + hints。
  - `vision_analyze`：`vision_config` 从环境变量、`biz.llm.vision.profile_id`、`role=vision` 通道或视觉模型名特征解析；`resolve_image` 校验任务目录边界（canonicalize）、magic bytes（png/jpeg/gif/webp）、大小限制；按 OpenAI `image_url` 多模态消息调用并写入 `biz_llm_call(role=vision)` 与成本。
  - `miniapp_unpack`：内嵌三个脚本（`assets/miniapp/`），运行时落到 `data/scripts/miniapp` 并调用 bash+python3 完成安全解包/V1MMWX 解密/质量门禁；无 python3 时回退 `extract_plain_wxapkg`（纯 Rust 解析索引、兼容 14/18 字节头与绝对/相对 offset、严格路径清洗）；解包后扫描审计并把 AppID/接口域名写入 `biz_asset(source=miniapp-unpack)`。
  - SSH 隧道：`tunnel_start/tunnel_stop/tunnel_list` 基于 `hostenv::which_bin("ssh")` 与 `sshpass` 探测；密钥认证写临时 key 文件（0600），密码认证使用 `sshpass -e`；`socks5` 模式自动登记 `biz_proxy(source=ssh-egress)`；子进程存放于 `AppState.tunnels`。
  - `capabilities()` 汇总四项能力的 `{key,name,available,provider,detail,hint}`，同时进入 `/business/hostenv/catalog`、`/business/capabilities/status` 与 Agent 工具集（`web_search`/`vision_analyze`/`miniapp_unpack`）。
- **前端**：「宿主环境」页改为 原版风格：hostd 横幅、可用/缺失统计、能力卡片、12 类工具表（工具/用途/状态/安装方式与提示），支持重新检测与缺失工具修复作业。

## 8.4 P0 WebUI 重构与工作台

- **前端外壳（`frontend/public/app.js` + `styles.css`）**：原生 ES Module 单页；`state` 增加主题/折叠/工作台/对话/流量选择等状态；`applyTheme` + CSS 变量实现浅色/暗色主题（`index.html` 首屏脚本避免闪烁）；`renderShell` 提供可折叠侧边栏、实时计数徽标（`/business/sidebar-status`）、全局搜索（`/business/search`）、更新徽标、语言切换与用户菜单（改密/MFA+恢复码/吊销会话）；`apiStream` 基于 `fetch` + `ReadableStream` 解析 SSE；`mdLite` 轻量 Markdown 渲染；`openModal` 统一弹窗。
- **任务工作台（`views.workbench`）**：一次拉取 `GET /business/task/{id}/workbench` 聚合数据（task/goals/intents/assets/findings/evidences/scopes/violations/quarantine/interceptRules/pendingApprovals/activities/reports/trafficCount/latestRun/artifacts/credentials/constraints/hints/programProfile/egressReceipt/coverage/graph/engine/budget/conversation/llm），9 个 Tab 懒渲染；运行中任务每 3.5s 刷新头部与活动流（输入聚焦时不打断输入）。
- **对话工作台（`mountChatPanel`）**：左侧会话列表支持搜索/新建/置顶/删除/批量删除；右侧消息线程支持 Markdown、@提及候选、附件上传（`POST /business/conversations/{id}/upload` → `/business/chat-uploads/{name}`）；发送走 `POST /business/task/{id}/chat/stream`（mpsc + `futures_util::stream::unfold` 输出 `event: meta/delta/done`），`POST /business/task/{id}/chat/stop` 置位取消标记；完成后落库 `biz_conversation_message(channel=chat)` 并刷新会话。
- **漏洞/资产/流量工作台**：漏洞详情弹窗聚合 detail/traffic/retests/lineage/regression/self-check；资产 DSL 解析器（`parse_asset_dsl`）支持字段白名单、比较操作符、紧凑写法归一化、顶层 OR 与 AND、参数化 SQL 与未知字段报错；流量交换查看器复用 `exchangeHtml/bindExchangeActions`；清理作业可重试。
- **可编辑设置与安全加固**：`AppState.settings` 在启动时加载 `sys_config` 快照，`set_runtime_setting` 同步更新数据库与内存快照；`admin_host_guard` 改为读取运行期 `sys.admin.hostAllow`（即时生效），`build_router` 启动时读取 `sys.admin.pathPrefix` 覆盖（重启生效）；`settings_put` 仅允许白名单键并校验取值。
- **MFA 恢复码**：`sys_user.mfa_recovery_codes` 存 sha256 哈希数组；`POST /business/mfa/recovery-codes/regenerate` 生成 8 个一次性 `XXXX-XXXX` 明文（仅展示一次）；`mfa_verify` 在 TOTP 失败后尝试匹配并消费恢复码。
- **测试**：`tests/workbench.rs` 覆盖上述全部接口；`cargo test --workspace --locked` 69 项全过；`frontend/smoke.mjs` Worker 代理冒烟通过。

## 8.5 P1/P2 深化实现

- **Agent 配置化（`routes/p1.rs`）**：`agents_overview/agent_get/agent_config_put` 管理 `max_turns/run_seconds/web_search/interactive_shell/llm_profile_id/enabled_tools/enabled_skills/enabled_mcp/prompt_variables/wrapup`；`agent_prompt_put` 每次保存递增 `prompt_version` 并写 `biz_agent_prompt_version`，`agent_prompt_preview` 合并 Agent 已存变量 + 内置变量（agent_key/date/user/task_*）+ 请求覆盖后渲染并列出未解析变量，`agent_prompt_reset` 写回内置默认提示词；`agent_prompt_for` 供引擎统一渲染 Planner/Worker/MainAgent 提示词。触发器表 `biz_agent_trigger` 支持 `on_start/on_complete/on_finding/manual/schedule`，`evaluate_triggers` 按条件（逗号分隔 AND、`!` 排除）匹配任务名/目标/事件文本，动作模板渲染后写 `biz_task_hint(kind=trigger)` 并记活动；引擎启动、目标闸门后、写入漏洞后自动触发。`biz_agent_llm_override` 按 `(agent_key, profile_id)` 保存 effort/prompt 覆盖。
- **技能文件与 MCP 调用**：`skills_root = data_dir/skills`，`skill_files_list` 首次浏览时从 `biz_skill.content` 物化 `SKILL.md`（技能被删除后返回 404，不重建）；`sanitize_rel` 拒绝 `..`/空字节/超长路径；`skill_upload` 支持 JSON `{name, files[]}`、`{name, content}`、multipart zip（自研 `parse_stored_zip` 解析未压缩 ZIP 本地文件头）或单文件；`skill_usage` 汇总 `biz_skill_usage`；`skills_missing` 对比 Agent `enabled_skills` 与现有技能。`mcp_refresh` 复用 `ops::mcp_check_one_public`；`mcp_call` 对 HTTP MCP 发 JSON-RPC `tools/call`（带自定义 headers，30s 超时），记录活动与延迟。
- **SSE 流**：`logs_stream` 读取 `AppState.logs`（`LogRing` 环形缓冲 + 递增 seq）按 `since` 增量推送 `event: log`，空闲每 20 次轮询发 keepalive；`task_activity_stream` 按 `biz_activity.seq > since` 推送 `event: activity`。前端 `views.logs` 用 `apiStream(method:"GET")` 消费并在 `navigate` 时 abort；`views.engine` 以 SSE 增量追加活动流水（按 seq 去重）。
- **情报运营**：`intel_cfg` 读运行期 `biz.vulnintel.*`；`vulnintel_status` 汇总 CVE/KEV/GHSA/PoC/EPSS 评分/nuclei 模板计数与同步水位；`vulnintel_config_put` 白名单保存；`vulnintel_sync_cancel` 置位取消标记；`vulnintel_probe` 探测 NVD/KEV/GHSA 或自定义 URL；`vulnintel_epss_import` 支持 JSON 数组、CSV（cve,epss,...）与 entries；`vulnintel_pocs_import` 更新 `poc_available/poc_url`；`vulnintel_nuclei_sync` 遍历模板目录解析 `tags` 写 `biz_nuclei_template`。
- **知识库 / 通知 / 报告 / 资源**：`knowledge_stats` 汇总来源分布、标签 Top20、`biz_kb_retrieval_log` 检索次数与最近检索；`knowledge_list` 同时接受 `keyword`/`q` 并写检索日志；`notify_meta` 返回渠道类型元数据与投递统计，`dispatch_notifications` 支持 telegram（`sendMessage`）与 `min_interval_s` 限流（未到间隔写 `queued` 投递记录）；`report_edit` 更新报告并写 `biz_report_version` 新版本；`resource_status/resource_put/resource_retune` 读写 `biz.resource.*` 运行期配置并统计数据目录大小；`gc_run` 按天清理 `biz_activity/biz_llm_call/biz_cleanup_log`（支持 dry-run，真实删除写 `biz_cleanup_log`）。
- **红队台账（`routes/p2ext.rs`）**：`c2_listener_start/stop` 切换 `active/disabled`；`c2_listener_payload` 按 listener 的 callbackAddr/token 生成 bash/python/powershell/http 模板（interval 3..300s）；`c2_session_approve`、`c2_task_approve/cancel`；`webshell_probe/probe_all` 探测连通性并更新状态与审计，`webshell_exec` 以 POST form 或 GET query 发送命令（15s 超时，输出截断 4000B，写 `biz_webshell_audit` 并关联任务活动），`webshell_register_asset` 幂等创建 `service=webshell` 资产，`webshell_audit_list` 返回审计时间线；`egress_status` 汇总当前出口、SSH 出口列表、代理池生效项、活跃隧道与 listener 数。
- **测试**：`tests/p1p2.rs`（3 项）覆盖上述接口；全量 72 项测试通过。

## 8.6 P0 接线与 P1/P2 深化（4 类缺口收口）

- **P0 接线**：`routes/p1.rs` 新增 `agent_tool_specs/agent_tool_note/record_skill_usage`，引擎 Worker 按 `enabled_tools/enabled_skills/enabled_mcp` 装配工具与提示词并追加 `mcp_call`；`engine.rs` 新增 `resource_limits/heartbeat/drain_queue`，`start_engine` 在并发上限时把任务入队（返回 `status=queued`），`run_engine` 每轮与每个意图更新 `heartbeat_at/lease_owner`，结束时触发 `drain_queue`；`spawn_recovery` 跳过其他实例持有且心跳 <120s 的任务。`tools.rs::program_max_concurrent` 受 `biz.resource.concurrency_limit` 约束。
- **调度循环**：`scheduler.rs` 每 20s（可配）执行：队列 drain、`platform2::retry_queued_notifications`（attempts/退避/渠道限流）、`p1::evaluate_triggers(event=schedule)`（`condition_expr` 解析为间隔 + `last_fired_at`）、`auto_gc`（6h 节流，`biz_cleanup_log` 判定）、`auto_retention`（6h 节流）、`enrich_assets`（DNS 解析写回 ip + 活动）、`auto_intel_sync`（内置情报补齐 + `biz_vuln_sync_state`）。
- **P1 模块**：`honeyguard.rs`（静态模式扫描 + `git_safe_env/sanitize_command`，接入 `AgentToolExecutor` bash 分支，模式 audit/ask/block）、`opsec.rs`（`normalize_command` 扫描器 UA 注入）、`llmguard.rs`（`is_refusal/hint`，接入 `llm::complete_with_pool` 真实通道重试）、`mcp.rs`（HTTP 与 stdio 子进程 JSON-RPC 的 `refresh/call_tool/call_by_name`，stdio 走 initialize → notifications/initialized → tools/list|tools/call）、`routes/advanced.rs::artifact_preview`（LibreOffice + pdftoppm 渲染首页 PNG）、`host_memory`（/proc + cgroup v2）。`deploy/egress-guard/` + `docker-compose.egress-guard.yml` 为可选网络层出站白名单模板。
- **P2**：`ruoyi-store/src/db.rs` 改为 N 个专用工作线程连接池（`RUOYI_DB_POOL_SIZE`，轮询投递）；`auth.rs::resolve_api_token` 支持 `rypat_` Token（sha256 匹配、有效期、吊销、last_used_at）；`workbench.rs`/`ops.rs` 设置写入时记录 `biz_config_audit`（旧值/新值/操作人）；`routes/advanced.rs` 提供 API Token 管理、配置审计查询、LLM 成本报表（按日/模型/角色/任务）。迁移新增 `biz_agent_trigger.last_fired_at`、`biz_notify_delivery.attempts/last_attempt_at`、`biz_task.heartbeat_at/lease_owner`、`sys_api_token`、`biz_config_audit`。前端补全系统管理 CRUD、API Token/配置审计/成本报表/防线配置卡片，并修复重复 `views.assets` 与错位事件绑定。
- **测试**：`tests/wiring.rs`（3 项）；全量 79 项测试通过。

## 8.7 P0 加固与 P1/P2 深化（第二轮）

- **调度与多实例**：`scheduler.rs` 增加 `try_acquire_leader/leader_info`（`biz_scheduler_leader`，TTL 45s，`ON CONFLICT DO UPDATE ... WHERE expires_at < now OR owner = self` 原子抢占/续期）；`tick` 始终执行 `drain_queue/lease_renew_once/flush_logs`，其余周期任务仅主节点执行；`lease_renew_once` 续期本实例运行中任务心跳，发现 `lease_owner` 被他人接管则 `engine.stop`；`p1::evaluate_triggers` 的 schedule 分支改为 CAS 更新 `last_fired_at`。
- **任务内并行与检查点**：`engine.rs` 将单意图执行抽为 `execute_intent`，每轮最多 `biz.resource.worker_concurrency` 个意图用 `futures_util::stream::buffer_unordered` 并行；每意图独立 transcript `intent-{id}.transcript.json`；`biz_intent_checkpoint` 记录 round/turns/state；启动时把残留 `claimed` 意图回退 `pending`；`RunOptions.resume` 让 Harness 从已有 transcript 继续回合（`runtime.rs`）。
- **日志/存储/审计/密钥**：`LogRing.pending` + `scheduler::flush_logs` → `biz_app_log`；`storage.rs` 实现 S3 SigV4（PUT/GET/DELETE，path-style/virtual-host），接入 `artifact_upload/download/delete`、`artifact_preview`、`chat_upload/upload_get`；`secret.rs` 提供 AES-256-GCM `encrypt/decrypt/mask_secret/encrypt_json_secrets/decrypt_json_secrets/mask_json_secrets/is_sensitive_key`，接入设置读写（`set_runtime_setting`/`ops::set_config`/`settings_full`/`settings_put`）、LLM 通道 CRUD 与加载、通知渠道配置、系统参数 CRUD；`audit.rs` 统一审计（`biz_audit_log`）覆盖认证/系统管理/Token/任务/导出/设置/复测/终端等。
- **认证与口令**：`routes/auth.rs` 重建并增强：IP 限速、账号锁定（`sys_login_lock`）、口令策略 `validate_password`、MFA 校验（TOTP ±1 窗口）、getRouters 动态菜单树、logout 吊销会话；`ruoyi-core::crypto` PBKDF2 100,000 次；`enterprise_auth.rs` 实现 LDAP（ldap3）与 OIDC（discovery/state/token/userinfo）及 `provision_external_user`。
- **LLM/知识/报告**：`provider.rs` 增加 `complete_stream` 默认实现与 OpenAI 兼容 SSE 解析；`llm.rs` 增加 `ensure_llm_budget/chat_stream`；`/business/llm/chat/stream` SSE；`biz_knowledge` GIN 表达式索引 + `/business/knowledge/search` 混合打分；`ruoyi_domain::markdown_to_html`、报告 `format=html/pdf` 与 `versions/diff` LCS。
- **P2 协议与运维**：`mcp.rs` 增加 `sse_rpc/streamable_rpc` 与 `RUOYI_MCP_TIMEOUT_SECS`；`p1.rs` cron 解析（`cron_matches`）；任务 `priority` 列 + 队列优先级排序 + `/business/task/{id}/priority`；`platform2.rs::send_email_notify`（lettre）；`/business/finding/{id}/auto-retest`；`/business/task/{id}/terminal/ws` WebSocket 行模式终端；`/metrics`、`/readyz`、`scheduler::check_alerts`；`deploy/egress-guard/sync_scope.sh` 与部署运维文档。
- **前端**：`views-admin.js` ES Module 拆分系统管理视图；登录页企业认证入口与 `oidc_token` 启动消费；LLM 流式测试、知识检索、报告 HTML/PDF/diff、自动复测、任务优先级、工作空间终端、审计/持久化日志/预算/告警阈值配置。
- **测试**：`hardening.rs`、`p1_enterprise.rs`、`p2_hardening.rs` 与单元测试；全量 90 项通过。

## 8.8 附件能力与 WebUI 交互补全（对齐 对比表）

- **配额可配置**：`tools.rs::artifact_quota` 读取 `biz.artifact.max_count` / `biz.artifact.max_bytes`（0=不限制），上传校验与列表 quota 统一走该函数；设置白名单新增 `biz.artifact.max_count`、`biz.artifact.max_bytes`、`biz.docpreview.max_pages`（1-10）并带校验。
- **多页文档预览**：`advanced.rs` 重构预览为 `ensure_doc_preview`（缓存目录 `data_dir/previews/artifact-{id}`，meta.json 记录 pages/maxPages/sourceSize/sourceMtime/generatedAt；LibreOffice `-env:UserInstallation` 隔离 profile + HOME 临时目录；`pdftoppm -png -f 1 -l max_pages` 多页渲染），新增 `/preview/meta`、`/preview/page/{page}`、`POST /preview/regenerate`，保留 `/preview` 兼容（图片直出、文档默认第 1 页、`?page=N` 指定页）。
- **结构化数据查看**：`artifact_data.rs` 解析 JSON（信封下钻 data/rows/list/result/records）、JSONL/NDJSON、CSV/TSV（引号/转义/引号内换行）、纯文本（200 行）、gzip（flate2）、zip 中央目录清单；限额 20MB/100 行/300 字符，truncated 标记；`GET /business/artifact/{id}/data-preview`。
- **整包下载**：`GET /business/task/{task_id}/artifacts/export` 生成 zip（`ruoyi_domain::build_stored_zip`）：`artifacts/<name>` 同名去重 + `manifest.json`（含 sha256/大小/归属/时间），S3 缺失本地时回源对象存储，写 `artifact_export_zip` 审计。
- **发送方式偏好**：`frontend/public/chat-prefs.js`（localStorage + storage 事件 + BroadcastChannel + 同页订阅；`shouldSubmitOnKey` 判定 isComposing/keyCode 229；Enter 与 Ctrl/Cmd+Enter 两种模式）；聊天面板与设置页均有选择器；输入框监听 compositionstart/end 兜底。
- **前端附件 UI**：任务工作台新增「证据附件」Tab（配额徽标、上传、预览/数据查看/下载/删除、整包下载按钮）；`openArtifactPreviewModal` 多页翻页 + 重新生成 + 下载；`openArtifactDataModal` 表格/文本数据查看器；设置页新增「附件配额与文档预览」「界面偏好」卡片。
- **测试**：`artifact_data` 单测（3）、`tests/artifacts.rs`（2）、`frontend/tests/chat-prefs.test.mjs`；全量 95 项 Rust 测试通过，前端 `npm run check && npm run test:unit` 通过。

## 8.9 缺陷表闭环：工程化 / i18n / 质量门禁 / 发布 / 无障碍

- **前端模块化**：`app.js` 从 5178 行降到约 2330 行；按 `views-<域>.js` 拆分视图模块 + `artifact-viewer/ui-utils/i18n/chat-prefs` 核心模块；模块通过 `register*Views(ctx)` 注入共享依赖，app.js 在启动前统一注册。
- **类型检查**：`tsconfig.json` 对 `i18n/ui-utils/chat-prefs/artifact-viewer`/Worker 开启 `strict+checkJs`；`npm run typecheck`；CI 与 `check/test` 一起执行。
- **前端测试**：node:test 6 文件 18 用例（chat-prefs、ui-utils、i18n 完整性与管理页硬编码守护、artifact 分类、模块化比例、a11y 静态检查）。
- **i18n**：locale JSON 5 语言 × 263 键；`i18n.js` 提供 normalize/lookup/uiKey/formatMessage；`t()/tf()/tr()`；views-admin/views-monitor 全量使用，settings 78 处。
- **质量门禁**：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -D warnings`；`[workspace.lints.clippy]` 集中放行历史风格 lint，新增代码零警告。
- **发布**：tag 触发 release matrix（linux/darwin/windows）打包 + `scripts/release-checksums.sh` 校验和 + Release 资产；`macos-install-smoke.yml` 在 macos-14 上验证 tarball 校验和与 install.sh 安装。
- **无障碍**：skip link、toast live region、dialog 语义与焦点陷阱、aria-current、图标 aria-label、`prefers-reduced-motion`。
- **测试**：前端 18/18，后端 95，全部门禁通过。

## 9. 已知边界与后续演进

- 数据库访问为小型连接池（默认 4 个专用工作线程，`RUOYI_DB_POOL_SIZE` 可调）；更高并发可将 handler 改为 `spawn_blocking`/异步驱动并引入跨语句事务。
- `data/` 目录（上传文件、附件、工作区、任务 transcript、MITM CA、mihomo 配置、更新包）仍为本地文件系统：在 GitHub Actions 中属于可丢弃产物，需要跨轮保留时应外接对象存储。
- P2 中依赖外部程序的部分以探测/模板方式对接：mihomo 内核需在 PATH 中；SSH 跳板以 TCP 探测 + 出口配置为主（真实隧道由系统 `ssh` 客户端承载）；ACME 为 DNS-01 订单流程（返回挑战记录，验证后提交证书）；自更新默认仅下载不替换二进制。
- LLM 模式走 OpenAI 兼容 Chat Completions 工具调用；GDR/CCS 依赖模型在正文中输出 `<CHISEL_PLAN>` 决策库，未输出时自动退化为标准 FreeHand 循环。

## 10. 真实执行链路（去 Mock）、沙箱、技能/专用工具与 OPSEC 执行适配器

### 10.1 真实化（默认 fail-closed）

- `AppConfig.allow_mock_execution` 默认 `false`（`RUOYI_ALLOW_MOCK_EXECUTION=true` 仅用于测试/自检）。
- 任务默认 `mode = "llm"`（schema/模板/种子/前端向导/批量创建统一）；`engine.rs`、`routes/run.rs` 在无真实 LLM 通道且未显式允许 Mock 时直接拒绝执行并写入 `engine_blocked` 活动记录，不再静默回退 `MockProvider` / `MockBashExecutor`。
- `llm.rs` 的通道池与流式对话在无 `base_url` 时 fail-closed 报错；新增/编辑/激活空 Base URL 通道被拒绝；`routes/platform.rs` 删除 `harness_demo` 与 `/business/harness/demo` 路由；前端移除演示按钮与 `mock` 模式下拉。
- `seed.rs` 幂等迁移历史 `mode='mock'`、`model='mock-ruoyi-agent'` 与空地址 Mock 通道；`platform2.rs` 自检中的 harness 夹具受 `allow_mock_execution` 门控。

### 10.2 沙箱执行底座（`sandbox.rs`）

- `RUOYI_SANDBOX_ENABLED=true` 时，`AgentToolExecutor::run_bash` 与流水线工具执行统一走 Docker：`docker run -d --name ruoyi-sbx-{taskId} --network <sandbox_network> --cap-add NET_RAW --cap-add NET_ADMIN -v <hostWorkdir>:/workspace <image> sleep infinity`，每条命令 `docker exec -i <name> bash -lc <cmd>`，超时强杀。
- 工作目录挂载：容器内 `/workspace` 对应宿主机 `RUOYI_SANDBOX_HOST_DATA_DIR`（缺省 `data_dir`）下的任务工作区；任务结束/流水线结束自动 `cleanup`；`GET /business/sandbox/status`、`POST /business/sandbox/reset` 供设置页展示与手动销毁。
- 镜像与编排：`deploy/sandbox/Dockerfile`（`kalilinux/kali-rolling` + nmap/masscan/whatweb/smbclient/ldap-utils/nxc/impacket/certipy/bloodhound-python/ffuf/gobuster/nuclei/chisel 等，`INSTALL_BROWSER=true` 额外装 chromium）；`docker-compose.sandbox.yml` 以 overlay 方式开启沙箱并挂载 `docker.sock` 与数据目录。

### 10.3 技能知识库与专用工具

- `builtin_skills()` 新增 9 个可执行手册：`initial-access-web`、`ad-attack-chain`、`lateral-movement-playbook`、`c2-pivoting`、`phishing-initial-access`、`cloud-initial-access`、`oast-callback`、`browser-automation`、`tool-runner`；`seed.rs` 对未修改的内置技能自动升级内容；`p1.rs` 的 `agent_tool_note` 在无显式技能时注入技能索引，有技能时摘录上限提升到 2500 字并提示 `load_skill`。
- Agent 新增 9 个工具：`load_skill`（索引/全文 14000 字节）、`nmap_scan`、`nuclei_scan`、`web_dir_scan`、`ad_recon`（smb/ldap/bloodhound/kerberos）、`run_tool`（35 个二进制白名单 + argv 转义 + 目标必填）、`oast_new`/`oast_poll`、`browser_render`（无头 Chromium `--dump-dom`，可选截图，沙箱内写 `/workspace`）。
- 所有专用工具统一经 `run_external_tool`：scope 校验 → `evaluate_action` 三层拦截/审批 → `opsec::normalize_command` UA 注入 → `lateral_opsec::guard` 适配 → 沙箱/宿主执行 → `<UNTRUSTED_TOOL_OUTPUT>` 包裹。

### 10.4 OPSEC 执行适配器与 RoE 强化

- `lateral_opsec::guard` 返回 `GuardOutcome::Allow { hint, command: Option<String> }`；`adapt_command` 对 nmap/masscan/nuclei/ffuf/gobuster/sqlmap/hydra/nikto/wpscan 幂等注入低噪声限速参数，改写后的命令写回 `exec_args` 并记录 `adapted` 活动；`opsec.rs` 对 curl/wget 统一注入 UA。
- RoE 强化（`routes/tools.rs::scope_guard` + `workbench.rs` 设置白名单 + 设置页）：`biz.roe.require_scope`（默认 true，任务无已批准 scope 即拒发，fail-closed）、`biz.roe.window_start/window_end`（授权时间窗，窗外拒绝并记 `roe_blocked`）、`biz.roe.max_rps`（全局最小间隔限速，Program Profile 无 `rps` 时生效）。

## 11. Agent 专业化编排、知识库扩充、工具覆盖与 Docker 沙箱 CI 实测

### 11.1 Agent 编排：意图 → 专家 Agent 路由

- `biz_agent` 内置档案由 4 个扩展到 9 个（`seed.rs` 按 `agent_key` 幂等补种，既有部署自动补齐）：
  `planner / worker / reporter / mainagent` + 专家 `recon`（侦察）、`web_operator`（Web/接口）、`ad_operator`（AD/内网）、`cloud_operator`（云/容器）、`verifier`（验证复核）。
- 每个专家 Agent 配置独立的 `enabled_tools`（聚焦工具集）、`enabled_skills`（自动注入 2-5 个相关手册摘录）与角色 prompt。
- `engine.rs::select_agent_for_intent` 根据任务名/目标/目标地址/意图摘要关键词选择专家（AD/云/侦察/验证/Web 规则，未命中回退 `worker`）；仅当 Agent 在库中且启用时生效，并写入 `agent_selected` 活动记录。
- 意图执行时按所选 Agent 读取 prompt、`max_turns`、工具集与技能说明，仍复用统一的双图探索、GDR/CCS、BabelTele 与证据门禁。

### 11.2 知识库：技能扩充与检索

- `builtin_skills()` 新增 10 个可执行手册（共 54 个）：`linux-privilege-escalation`、`windows-privilege-escalation`、`credential-attacks`、`persistence-playbook`、`ics-ot-recon`、`iot-embedded-recon`、`wireless-assessment`、`supply-chain-audit`、`dfir-triage`、`osint-recon`；覆盖后渗透、凭证、工控/IoT、无线、供应链、应急与 OSINT。
- `load_skill` 支持 `query` 关键词检索（名称/分类/描述/正文 ILIKE，返回命中列表与 600 字摘要）；不传参数返回全量索引（上限 200）；`agent_tool_note` 注入完整技能索引与检索提示；专家 Agent 自动注入已分配技能摘录（2500 字）。

### 11.3 工具覆盖

- 新增 4 个专用工具：`sqlmap_scan`（`--batch --smart --delay=1 --threads=1 --level 1..3`）、`subdomain_enum`（subfinder 被动枚举，域名校验）、`tls_scan`（testssl.sh 或 nmap ssl-enum-ciphers/ssl-cert）、`ssh_exec`（sshpass/密钥执行，密码写入临时 0600 文件并在执行后删除，不出现在命令与审计中）。
- `web_dir_scan` 支持 `mode=dir|vhost` 与 `extensions`；`run_tool` 白名单扩展到 70+ 二进制（新增 subfinder/amass/feroxbuster/dalfox/arjun/wpscan/testssl.sh/hashcat/john/binwalk/radare2/gitleaks/trufflehog/semgrep/trivy/syft/grype/kubectl/awscli/tcpdump 等），目标推断支持域名。
- 所有专用工具继续走统一 `run_external_tool`（scope → evaluate_action → UA → 横向 OPSEC 适配 → 沙箱/宿主执行 → 不可信输出包裹）。
- 后台作业 `job_start` 修复为与同步 bash 一致：统一 UA + 横向适配；沙箱开启时在容器内 `nohup` 执行并写脚本到 `/workspace/jobs/`，`job_stop` 在容器内 `kill`，`job_output` 读取挂载日志并回填 DB。
- 沙箱 `ensure` 自动创建隔离网络（`docker network inspect` 失败则 `docker network create`），`/business/sandbox/status` 返回当前运行中的 `ruoyi-sbx-*` 容器列表与数量。

### 11.4 Docker 沙箱在 GitHub Actions 的实测方案

- `sandbox.rs` 新增 `#[ignore]` 测试 `docker_sandbox_roundtrip`（`RUOYI_TEST_DOCKER=1` 运行）：验证隔离网络创建、容器创建/幂等复用、`/workspace` 挂载与宿主机文件互通、`docker exec` 执行、超时返回 124、清理。
- `.github/workflows/sandbox-smoke.yml` 两级策略（适配 GitHub 免费 4C/16G ubuntu-latest，Docker 预装）：
  1. `docker-mechanics`：每次相关改动/PR 运行，使用 `debian:bookworm-slim`（拉取快、耗时约 1 分钟），验证沙箱机制；
  2. `kali-image`：仅 `workflow_dispatch` 与每周一定时运行，用 GHA 缓存构建 `deploy/sandbox/Dockerfile` 并做工具版本冒烟与沙箱往返测试，避免每次 PR 消耗构建分钟。
- `ci.yml` 冒烟步骤显式设置 `RUOYI_ALLOW_MOCK_EXECUTION=true` 仅用于 harness 账本冒烟；交接探针任务模式改为 `llm`。
