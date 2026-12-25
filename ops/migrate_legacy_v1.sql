-- 从旧版 ruoyi-vs 的 83 张旧表迁移「任务 / 漏洞 / 资产 / 范围 / 证据 / 复测 / 模板 / LLM 配置」到本项目 biz_* 表。
-- 幂等：仅当 sys_config 中没有 migration.legacy_v1 标记、且旧表存在时执行一次（整个脚本单事务）。
-- 用法：psql "$APP_PG_DSN" -v ON_ERROR_STOP=1 -f ops/migrate_legacy_v1.sql

\set ON_ERROR_STOP on
BEGIN;

SELECT (
  to_regclass('public.tasks') IS NOT NULL
  AND to_regclass('public.findings') IS NOT NULL
  AND to_regclass('public.assets') IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM sys_config WHERE config_key = 'migration.legacy_v1')
) AS do_migrate \gset

\if :do_migrate

-- ============================================================
-- 0) 删除演示种子任务（「示例：...」）及其关联数据，腾出 1..N 主键给历史数据
-- ============================================================
CREATE TEMP TABLE _legacy_demo ON COMMIT DROP AS
  SELECT task_id FROM biz_task WHERE task_name LIKE '示例：%';

DELETE FROM biz_goal                WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_intent              WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_scope               WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_scope_violation     WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_asset               WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_asset_quarantine    WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_finding_retest      WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_finding_traffic     WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_finding             WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_evidence            WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_report              WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_report_version      WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_activity            WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_task_relation       WHERE task_id IN (SELECT task_id FROM _legacy_demo)
                                       OR related_task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_artifact            WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_constraint          WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_task_hint           WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_task_job            WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_task_egress         WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_program_profile     WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_token_usage         WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_babel_message       WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_harness_run         WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_traffic             WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_conversation_message WHERE conversation_id IN (
  SELECT conversation_id FROM biz_conversation WHERE task_id IN (SELECT task_id FROM _legacy_demo));
DELETE FROM biz_conversation        WHERE task_id IN (SELECT task_id FROM _legacy_demo);
DELETE FROM biz_task                WHERE task_id IN (SELECT task_id FROM _legacy_demo);

-- ============================================================
-- 1) LLM 配置：llm_profiles -> biz_llm_profile（保留原 id，任务可继续引用）
-- ============================================================
INSERT INTO biz_llm_profile (
  profile_id, profile_name, base_url, api_key, model, is_default, status, remark,
  create_time, format, preset_id, proxy, max_tokens, max_tokens_field,
  thinking_type, reasoning_effort, session_header_key, user_agent,
  strip_history_thinking, api_key_hint, vision_mode, vision, vision_source,
  priority, quota_limit, quota_used, fail_count, cooldown_until, retry_max, role, context_window
)
SELECT
  p.id,
  COALESCE(NULLIF(p.name, ''), '旧版配置 #' || p.id),
  COALESCE(p.base_url, ''),
  COALESCE(p.api_key, ''),
  COALESCE(p.model, ''),
  CASE WHEN p.is_default THEN 1 ELSE 0 END,
  '0',
  '从旧版 llm_profiles 迁移',
  to_char(COALESCE(p.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  COALESCE(NULLIF(p.format, ''), 'openai'),
  COALESCE(p.preset_id, ''),
  COALESCE(p.proxy, ''),
  COALESCE(p.max_tokens, 0),
  COALESCE(p.max_tokens_field, ''),
  COALESCE(p.thinking_type, ''),
  COALESCE(p.reasoning_effort, ''),
  COALESCE(p.session_header_key, ''),
  COALESCE(p.user_agent, ''),
  0,
  COALESCE(p.api_key_hint, ''),
  COALESCE(p.vision_mode, ''),
  CASE WHEN COALESCE(p.vision_mode, '') <> '' AND p.vision_mode <> 'off' THEN 1 ELSE 0 END,
  '',
  COALESCE(p.priority, 0),
  0, 0, 0, 0,
  COALESCE(p.retry_stream_attempts, 2),
  '',
  CASE WHEN COALESCE(p.context_window_k, 0) > 0 THEN p.context_window_k::bigint * 1000 ELSE 0 END
FROM llm_profiles p
ORDER BY p.id;

-- ============================================================
-- 2) 任务：tasks -> biz_task（保留原 id；状态映射 done->completed / timeout->failed / 其余->paused）
-- ============================================================
CREATE TEMP TABLE _legacy_task_meta (
  task_id bigint PRIMARY KEY,
  target text NOT NULL,
  category text NOT NULL
) ON COMMIT DROP;

INSERT INTO _legacy_task_meta (task_id, target, category) VALUES
  (1,  'asobimo.com', 'Web 应用'),
  (2,  'hopegoo.com', 'Web 应用'),
  (3,  'agoda.com', 'Web 应用'),
  (4,  'zcys.nhc.cintcm.ac.cn, *.cintcm.ac.cn', 'Web 应用'),
  (5,  '*.gov.kn', 'Web 应用'),
  (6,  '*.digital.go.jp', 'Web 应用'),
  (7,  '三星集团（全球范围，见任务描述）', 'Web 应用'),
  (8,  '全部已发现资产（见任务描述）', 'Web 应用'),
  (9,  'SK集团（韩国，见任务描述）', 'Web 应用'),
  (10, 'sambaaccess.samba.com.pk', 'Web 应用'),
  (11, 'sambaaccess.samba.com.pk', '默认'),
  (12, '韶关政府及关联系统（见任务描述）', 'Web 应用'),
  (13, 'toram 相关服务与数据库', 'Web 应用'),
  (14, '刚果银行（BGFIBank Congo 等，见任务描述）', 'Web 应用'),
  (15, 'SK集团（韩国）', 'Web 应用'),
  (16, 'SK集团（韩国）', 'Web 应用'),
  (17, 'toram 相关服务', 'Web 应用'),
  (18, '*.digital.go.jp', 'Web 应用'),
  (19, '*.cintcm.ac.cn', 'Web 应用'),
  (20, '数据库全库备份（见任务描述）', '默认'),
  (21, '*.gov.mt', 'Web 应用'),
  (22, '*.gov.dm', 'Web 应用'),
  (23, '*.gov.ag', 'Web 应用'),
  (24, '注册机（outlook.tw 邮箱接口，见任务描述）', '默认'),
  (25, '*.j-taxfree.jp, *.jprefund.com, *.service.ocean.inc', 'Web 应用'),
  (26, '巴西主要银行（见任务描述）', 'Web 应用'),
  (27, '敏感数据备份（见任务描述）', '默认'),
  (28, 'toram 相关服务', '移动端'),
  (29, 'toram 相关服务', '移动端'),
  (31, 'toram 相关服务', '移动端'),
  (32, '*.xrea.com', 'Web 应用'),
  (33, '资产数据存在漏洞的主机（见任务描述）', '资产测绘'),
  (34, '资产数据存在漏洞的主机（见任务描述）', '资产测绘'),
  (35, '*.cyberdriver.ai', 'Web 应用'),
  (36, 'agribank.com.vn, bidv.com.vn, vietinbank.vn 等越南银行', 'Web 应用'),
  (37, '越南金融核心数据库（见任务描述）', 'Web 应用'),
  (38, '*.gztcm.com.cn, 58.252.218.108', 'Web 应用'),
  (39, '*.ghzyj.gz.gov.cn, *.bdcws.gzlpc.gov.cn', 'Web 应用'),
  (40, '*.qiumeiapp.com', '小程序'),
  (41, '*.corecode.live', 'Web 应用'),
  (42, '*.zdai.xyz, *.wbzai.cn', 'Web 应用'),
  (43, '微诺娜（小程序，见任务描述）', '小程序');

INSERT INTO biz_task (
  task_id, task_name, target, goal, description, status, mode, category, babel_tier,
  tokens_used, saved_tokens, finding_count, asset_count, progress,
  create_by, create_time, update_time, remark,
  llm_profile_id, llm_profile_ids, active_llm_profile_id,
  archived, archive_time, dept_id, timeout_seconds, started_at, finished_at,
  tags, parent_task_id, engine_rounds, stop_reason, pinned, priority
)
SELECT
  t.id,
  COALESCE(NULLIF(t.name, ''), left(COALESCE(NULLIF(t.goal, ''), t.description, ''), 60), '历史任务 #' || t.id),
  COALESCE(m.target, left(COALESCE(NULLIF(t.name, ''), t.goal, 'legacy'), 120)),
  COALESCE(t.goal, ''),
  COALESCE(t.description, ''),
  CASE t.status
    WHEN 'done' THEN 'completed'
    WHEN 'timeout' THEN 'failed'
    ELSE 'paused'
  END,
  'llm',
  COALESCE(m.category, '默认'),
  'BT-L2',
  0, 0,
  (SELECT COUNT(*) FROM findings f WHERE f.task_id = t.id),
  (SELECT COUNT(*) FROM task_asset_links l WHERE l.task_id = t.id),
  CASE t.status WHEN 'done' THEN 100 WHEN 'timeout' THEN 80 ELSE 50 END,
  'admin',
  to_char(COALESCE(t.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  to_char(COALESCE(t.updated_at, t.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  '旧版任务 #' || t.id || ' 迁移；原状态 ' || t.status || CASE WHEN t.paused THEN '（已暂停）' ELSE '' END,
  COALESCE(t.llm_profile_id, 0),
  CASE WHEN t.llm_profile_id IS NOT NULL THEN '[' || t.llm_profile_id || ']' ELSE '' END,
  COALESCE(t.active_llm_profile_id, COALESCE(t.llm_profile_id, 0)),
  0,
  '',
  COALESCE((SELECT dept_id FROM sys_user WHERE user_name = 'admin' LIMIT 1), 0),
  COALESCE(t.timeout_seconds, 0),
  to_char(COALESCE(t.first_run_at, t.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  CASE WHEN t.completed_at IS NOT NULL
       THEN to_char(t.completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') ELSE '' END,
  '',
  0,
  0,
  CASE t.status WHEN 'done' THEN 'completed' WHEN 'timeout' THEN 'timeout' ELSE '' END,
  CASE WHEN t.pinned_at IS NOT NULL THEN 1 ELSE 0 END,
  0
FROM tasks t
LEFT JOIN _legacy_task_meta m ON m.task_id = t.id
ORDER BY t.id;

-- 目标：每个任务补一条历史目标（若原任务未达成则保持 pending）
INSERT INTO biz_goal (task_id, title, acceptance, status, goal_met, sort, create_time, update_time)
SELECT
  t.id,
  left(COALESCE(NULLIF(t.goal, ''), '完成历史任务目标'), 200),
  '历史任务迁移：保留原任务目标、范围与已发现漏洞记录',
  CASE WHEN t.status = 'done' THEN 'met' ELSE 'pending' END,
  CASE WHEN t.status = 'done' THEN 1 ELSE 0 END,
  1,
  to_char(COALESCE(t.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  to_char(COALESCE(t.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM tasks t
WHERE NOT EXISTS (SELECT 1 FROM biz_goal g WHERE g.task_id = t.id);

-- 引擎轮次 / token 用量（从旧版进度与 llm_usage 汇总）
UPDATE biz_task bt
SET engine_rounds = p.round_no
FROM task_progress p
WHERE p.task_id ~ '^[0-9]+$' AND bt.task_id = p.task_id::bigint;

UPDATE biz_task bt
SET tokens_used = u.total
FROM (
  SELECT task_id::bigint AS tid,
         SUM(COALESCE(input_tokens, 0) + COALESCE(output_tokens, 0))::bigint AS total
  FROM llm_usage
  WHERE task_id ~ '^[0-9]+$'
  GROUP BY task_id
) u
WHERE bt.task_id = u.tid;

-- ============================================================
-- 3) 资产：assets + task_asset_links -> biz_asset（保留原 id，task_id 取最早关联的任务）
-- ============================================================
INSERT INTO biz_asset (
  asset_id, task_id, host, ip, port, protocol, service, fingerprint,
  source, status, in_scope, create_time, update_time
)
SELECT
  a.id,
  COALESCE(p.task_id, (a.task_ids[1])::bigint, 0),
  COALESCE(NULLIF(a.domain, ''), NULLIF(a.ip, ''), NULLIF(a.app_name, ''), 'asset-' || a.id),
  COALESCE(a.ip, ''),
  COALESCE(a.port, 0),
  CASE
    WHEN a.url LIKE 'https://%' THEN 'https'
    WHEN a.url LIKE 'http://%' THEN 'http'
    WHEN a.type = 'ip' THEN 'ip'
    WHEN a.type IN ('root_domain', 'subdomain') THEN 'dns'
    WHEN a.type = 'app' THEN 'app'
    ELSE 'http'
  END,
  COALESCE(NULLIF(a.service_name, ''), NULLIF(a.app_name, ''), NULLIF(a.page_title, ''), a.type, ''),
  concat_ws(' | ',
    CASE WHEN a.status_code IS NOT NULL THEN 'status=' || a.status_code END,
    NULLIF(a.page_title, ''),
    NULLIF(array_to_string(a.technologies, ','), ''),
    NULLIF(a.service_name, ''),
    NULLIF(a.record_type, '')
  ),
  'legacy',
  'active',
  1,
  to_char(COALESCE(a.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  to_char(COALESCE(a.updated_at, a.last_seen, a.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM assets a
LEFT JOIN (
  SELECT DISTINCT ON (asset_id) asset_id, task_id
  FROM task_asset_links
  ORDER BY asset_id, created_at, task_id
) p ON p.asset_id = a.id
ORDER BY a.id;

-- ============================================================
-- 4) 漏洞：findings -> biz_finding（保留原 id，asset_id 取 asset_ids 首个资产）
-- ============================================================
INSERT INTO biz_finding (
  finding_id, task_id, asset_id, title, severity, status, evidence_level,
  cvss, cwe, fingerprint, summary, detail, remediation, evidence_ids,
  create_by, create_time, update_time
)
SELECT
  f.id,
  COALESCE(f.task_id, 0),
  CASE WHEN jsonb_array_length(f.asset_ids) > 0 AND (f.asset_ids ->> 0) ~ '^[0-9]+$'
       THEN (f.asset_ids ->> 0)::bigint ELSE 0 END,
  COALESCE(NULLIF(f.name, ''), '未命名漏洞 #' || f.id),
  CASE lower(COALESCE(f.severity, ''))
    WHEN 'critical' THEN 'critical'
    WHEN 'high' THEN 'high'
    WHEN 'low' THEN 'low'
    WHEN 'info' THEN 'info'
    ELSE 'medium'
  END,
  'confirmed',
  CASE WHEN COALESCE(f.evidence, '') <> '' THEN 'L3' ELSE 'L2' END,
  0,
  '',
  COALESCE(NULLIF(f.fingerprint, ''), md5(COALESCE(f.task_id, 0)::text || '|' || COALESCE(f.name, ''))),
  COALESCE(f.summary, ''),
  -- 旧版 findings.report 存在错位（约 8% 与 finding 标题不对应，且常是整份汇总报告），
  -- 因此详情改用与 finding 一一对应的 evidence 原文；evidence 同时另存为 biz_evidence。
  COALESCE(NULLIF(f.evidence, ''), f.summary, ''),
  '',
  '[]',
  'admin',
  to_char(COALESCE(f.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  to_char(COALESCE(f.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM findings f
ORDER BY f.id;

-- ============================================================
-- 5) 证据：findings.evidence + finding_updates(kind=merge) -> biz_evidence
-- ============================================================
INSERT INTO biz_evidence (task_id, finding_id, kind, title, content, sha256, create_time)
SELECT
  f.task_id,
  f.id,
  'http',
  '旧版漏洞证据：' || left(COALESCE(NULLIF(f.name, ''), 'finding #' || f.id), 80),
  f.evidence,
  md5(f.evidence),
  to_char(COALESCE(f.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM findings f
WHERE COALESCE(f.evidence, '') <> ''
ORDER BY f.id;

INSERT INTO biz_evidence (task_id, finding_id, kind, title, content, sha256, create_time)
SELECT
  f.task_id,
  u.finding_id,
  'merge',
  '旧版补充证据（' || COALESCE(NULLIF(u.worker, ''), 'merge') || '）：' || left(COALESCE(NULLIF(u.summary, ''), 'finding #' || u.finding_id), 80),
  COALESCE(NULLIF(u.evidence, ''), NULLIF(u.report, ''), u.summary, ''),
  md5(COALESCE(NULLIF(u.evidence, ''), NULLIF(u.report, ''), u.summary, '')),
  to_char(COALESCE(u.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM finding_updates u
JOIN findings f ON f.id = u.finding_id
WHERE u.kind = 'merge'
  AND COALESCE(NULLIF(u.evidence, ''), NULLIF(u.report, ''), NULLIF(u.summary, '')) IS NOT NULL
ORDER BY u.id;

UPDATE biz_finding bf
SET evidence_ids = COALESCE((
  SELECT json_agg(e.evidence_id ORDER BY e.evidence_id)::text
  FROM biz_evidence e WHERE e.finding_id = bf.finding_id
), '[]')
WHERE EXISTS (SELECT 1 FROM findings f WHERE f.id = bf.finding_id);

-- ============================================================
-- 6) 复测记录：finding_retests -> biz_finding_retest
-- ============================================================
INSERT INTO biz_finding_retest (finding_id, task_id, status, evidence_level, note, create_by, create_time)
SELECT
  r.finding_id,
  COALESCE(f.task_id, 0),
  CASE r.verdict
    WHEN 'reproduced' THEN 'retested'
    WHEN 'inconclusive' THEN 'confirmed'
    ELSE 'draft'
  END,
  CASE WHEN r.verdict = 'reproduced' THEN 'L3' ELSE '' END,
  concat_ws(E'\n',
    NULLIF('旧版复测结论：' || COALESCE(NULLIF(r.verdict, ''), r.status, ''), ''),
    NULLIF(r.summary, ''),
    NULLIF(r.notes, ''),
    NULLIF(r.evidence, '')
  ),
  'legacy',
  to_char(COALESCE(r.finished_at, r.started_at, r.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM finding_retests r
LEFT JOIN findings f ON f.id = r.finding_id
ORDER BY r.id;

-- ============================================================
-- 7) 范围：task_scope -> biz_scope
-- ============================================================
INSERT INTO biz_scope (task_id, target, scope_type, state, source, remark, create_by, create_time, update_time)
SELECT
  s.task_id,
  COALESCE(NULLIF(s.domain, ''), NULLIF(s.value, ''), s.net::text),
  CASE s.kind
    WHEN 'root_domain' THEN 'domain'
    WHEN 'subdomain' THEN 'domain'
    WHEN 'ip' THEN 'host'
    WHEN 'cidr' THEN 'cidr'
    WHEN 'keyword' THEN 'domain'
    ELSE 'domain'
  END,
  'approved',
  CASE WHEN s.source IN ('auto', 'agent') THEN s.source ELSE 'manual' END,
  COALESCE(s.reason, ''),
  'legacy',
  to_char(COALESCE(s.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  to_char(COALESCE(s.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM task_scope s
WHERE COALESCE(NULLIF(s.domain, ''), NULLIF(s.value, ''), s.net::text) IS NOT NULL
ORDER BY s.id;

-- ============================================================
-- 8) 任务关系：task_relations -> biz_task_relation
-- ============================================================
INSERT INTO biz_task_relation (task_id, related_task_id, kind, create_time)
SELECT
  r.task_id,
  r.source_task_id,
  'related',
  to_char(COALESCE(r.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM task_relations r
WHERE EXISTS (SELECT 1 FROM biz_task t WHERE t.task_id = r.task_id)
  AND EXISTS (SELECT 1 FROM biz_task t WHERE t.task_id = r.source_task_id)
ORDER BY r.created_at, r.task_id, r.source_task_id;

-- ============================================================
-- 9) 约束：task_constraints -> biz_constraint（按 exploration_id 归属到任务）
-- ============================================================
INSERT INTO biz_constraint (task_id, kind, content, enabled, create_time)
SELECT
  t.id,
  CASE WHEN c.kind IN ('allow', 'deny') THEN c.kind ELSE 'note' END,
  COALESCE(c.text, ''),
  1,
  to_char(COALESCE(c.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM task_constraints c
JOIN tasks t ON t.exploration_id = c.exploration_id
ORDER BY c.id;

-- ============================================================
-- 10) 附件元数据：task_artifacts -> biz_artifact（旧 runner 文件本体已不在，仅保留元数据）
-- ============================================================
INSERT INTO biz_artifact (
  task_id, finding_id, filename, stored_path, content_type, size, sha256, kind, create_by, create_time
)
SELECT
  CASE WHEN a.task_id ~ '^[0-9]+$' THEN a.task_id::bigint ELSE 0 END,
  a.finding_id,
  COALESCE(a.name, 'artifact'),
  COALESCE(a.storage_path, ''),
  COALESCE(a.mime, 'application/octet-stream'),
  COALESCE(a.size_bytes, 0),
  COALESCE(a.sha256, ''),
  COALESCE(NULLIF(a.kind, ''), 'file'),
  'legacy',
  to_char(COALESCE(a.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM task_artifacts a
ORDER BY a.id;

-- ============================================================
-- 11) 任务模板：task_templates -> biz_task_template（Playbook，去重追加）
-- ============================================================
INSERT INTO biz_task_template (
  template_name, category, description, goal_template, target_template,
  mode, babel_tier, playbook, builtin, create_time
)
SELECT
  COALESCE(NULLIF(t.name, ''), '旧版模板 #' || t.id),
  'Playbook',
  COALESCE(t.description, ''),
  COALESCE(t.goal, ''),
  '',
  'llm',
  'BT-L2',
  '[]',
  1,
  to_char(COALESCE(t.created_at, now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
FROM task_templates t
WHERE NOT EXISTS (
  SELECT 1 FROM biz_task_template b WHERE b.template_name = COALESCE(NULLIF(t.name, ''), '旧版模板 #' || t.id)
)
ORDER BY t.id;

-- ============================================================
-- 12) 写入迁移完成标记
-- ============================================================
INSERT INTO sys_config (config_id, config_name, config_key, config_value, config_type, create_by, create_time, update_time, remark)
VALUES (
  (SELECT COALESCE(MAX(config_id), 0) + 1 FROM sys_config),
  '旧版数据迁移标记',
  'migration.legacy_v1',
  'done',
  'N',
  'migration',
  to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
  '从旧版 ruoyi-vs 83 张表迁移任务/漏洞/资产/范围/证据/复测/模板/LLM 配置到 biz_*（幂等，仅执行一次）'
)
ON CONFLICT (config_key) DO UPDATE SET
  config_value = 'done',
  update_time = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS');

\endif

COMMIT;
