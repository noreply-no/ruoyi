# egress-guard 出站白名单：部署与运维

> 适用范围：**Linux + Docker**。Windows / macOS 的 Docker Desktop 不支持 host 网络模式 + NET_ADMIN 管理宿主机防火墙，叠加 override 会失败，请勿启用。
> 应用层已具备代理池 fail-closed 与出口回执（`/business/egress/status`）；egress-guard 是**可选的网络层硬闸**，用于防止工具/脚本绕过代理直接把敏感数据外传。

## 1. 组成

| 文件 | 作用 |
|---|---|
| `docker-compose.egress-guard.yml` | override：`egress-guard`（host 网络 + NET_ADMIN）与受保护网络 `ruoyi-guard`（172.31.250.0/24） |
| `deploy/egress-guard/entrypoint.sh` | 启动 dnsmasq + ipset/iptables 规则（DOCKER-USER 链），支持 SIGUSR1 热重载 |
| `deploy/egress-guard/lists/base-domains.txt` | 人工维护的常用工具站与平台依赖（LLM、GitHub 更新源、情报源、通知渠道等） |
| `deploy/egress-guard/lists/scope-domains.txt` / `scope-cidrs.txt` | 由 `sync_scope.sh` 从 `biz_scope`（approved/coverage）自动生成 |
| `deploy/egress-guard/sync_scope.sh` | 查询 PostgreSQL 授权范围 → 原子替换清单 → SIGUSR1 热重载 |
| `deploy/egress-guard/report.sh` / `selftest.sh` | 从 dnsmasq 日志校准白名单 / 自检规则 |

## 2. 部署

```bash
cp .env.example .env    # 至少修改 RUOYI_JWT_SECRET、POSTGRES_PASSWORD
docker compose -f docker-compose.yml -f docker-compose.egress-guard.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.egress-guard.yml ps
```

- 受保护网络固定 `172.31.250.0/24`，网关 `172.31.250.1`（dnsmasq 监听地址）；`ruoyi` 容器 `dns: 172.31.250.1`。
- 默认 `EGRESS_MODE=monitor`（只记录「本会拦截」的日志，不实际拦截）。校准无误后在 `.env` 中设置 `EGRESS_MODE=enforce` 并重启 egress-guard。
- `enforce` 启动是 **fail-closed**：先装「整网段出站全拒」再撤白名单，任何步骤失败都保持全拒并以非零码退出等待 Docker 重启。

## 3. 授权范围联动（sync_scope.sh）

```bash
# 手工执行一次（cron 建议每 2 分钟）
RUOYI_PG_DSN='postgres://ruoyi:ruoyi@127.0.0.1:5432/ruoyi?sslmode=disable' \
  ./deploy/egress-guard/sync_scope.sh

# crontab 示例
*/2 * * * * cd /opt/ruoyi && ./deploy/egress-guard/sync_scope.sh >> deploy/egress-guard/logs/sync.log 2>&1
```

- 只同步 `biz_scope.state IN ('approved','coverage')` 的范围：`domain` → `scope-domains.txt`，`ip`/`cidr` → `scope-cidrs.txt`；
- 清单采用临时文件 + `mv` 原子替换，查询失败时保留旧清单不覆盖；
- 脚本通过 `docker kill -s SIGUSR1 ruoyi-egress-guard` 触发热重载（entrypoint/tini 转发给 dnsmasq 重灌 ipset），容器不存在时回退 `docker compose ... restart egress-guard`。

## 4. 模式与校准

| EGRESS_MODE | 行为 |
|---|---|
| `monitor`（默认） | 记录本会拦截的流量（内核日志前缀 `ARTEX-EGRESS-*`），不拦截 |
| `enforce` | 白名单生效：仅允许白名单域名解析出的 IP + `scope-cidrs.txt` 目的地址出站，其余 REJECT |
| `off` | 不装防火墙规则，仅提供 DNS |

校准步骤：`monitor` 运行一个完整任务 → `deploy/egress-guard/report.sh` 汇总被记录的目的地 → 将必要工具站补进 `base-domains.txt`（逐条注释用途）→ 切换 `enforce` → 跑 `selftest.sh` 与 `/business/egress/status` 验证。

## 5. 验证清单

- [ ] `docker compose ... ps` 中 `egress-guard` 为 healthy，`/run/egress-guard/dnsmasq.pid` 存在；
- [ ] `docker exec ruoyi-egress-guard nslookup api.deepseek.com` 成功解析，未知域名解析被拒/不加入 ipset；
- [ ] `enforce` 下从 `ruoyi` 容器 `curl https://example.com` 被拒，`curl https://api.deepseek.com` 放行；
- [ ] 在 `biz_scope` 新增一个 `approved` 域名后执行 `sync_scope.sh`，`scope-domains.txt` 更新且热重载生效；
- [ ] `/business/egress/status` 显示代理池与出口状态正常。

## 6. 已知限制

- 仅 Linux + Docker 生效；不保护容器内直连宿主机代理端口的旁路（可设 `EGRESS_FILTER_GATEWAY=1` 关闭网关非 DNS 流量）；
- 白名单以域名为粒度，共享 CDN/对象存储域名（如 `githubusercontent.com`、`gh-proxy`）仍是潜在外传通道，按需收紧；
- `sync_scope.sh` 依赖 `psql` 与 Docker CLI，可在宿主机 cron 或 CI 中运行。
