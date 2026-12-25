//! 全局资产拦截黑名单、系统工具清单、任务分类管理。

use axum::Json;
use axum::extract::{Extension, Path, State};
use ruoyi_core::response::RuoYi;
use ruoyi_core::time::now_string;
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok};

// ==================== 资产拦截（全局黑名单） ====================

pub const ASSET_RULE_TYPES: &[&str] = &[
    "domain_fuzzy",
    "domain_exact",
    "ip",
    "cidr",
    "url",
    "keyword",
];

/// 从原始目标/URL 中提取小写主机名（IPv4 保留原样）。
pub fn target_host(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.contains("://") {
        ruoyi_domain::scope::extract_host(s)
            .unwrap_or_default()
            .to_lowercase()
    } else {
        ruoyi_domain::scope::normalize_host(s)
    }
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v: u32 = 0;
    for p in parts {
        let n: u32 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        v = (v << 8) | n;
    }
    Some(v)
}

fn ipv4_in_cidr(host: &str, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits.parse::<u32>() else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let (Some(h), Some(n)) = (parse_ipv4(host), parse_ipv4(net)) else {
        return false;
    };
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (h & mask) == (n & mask)
}

/// 单条规则匹配：rule_type + pattern 对 host / url 是否命中。
pub fn rule_matches(rule_type: &str, pattern: &str, host: &str, url: &str) -> bool {
    let p = pattern.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    let h = host.to_lowercase();
    let u = url.to_lowercase();
    match rule_type {
        "domain_fuzzy" => {
            let bare = p.trim_start_matches('.');
            let suffix = format!(".{bare}");
            !h.is_empty() && (h == bare || h.ends_with(&suffix))
        }
        "domain_exact" => !h.is_empty() && h == p,
        "ip" => !h.is_empty() && h == p,
        "cidr" => ipv4_in_cidr(&h, &p),
        "url" => !u.is_empty() && u.contains(&p),
        "keyword" => (!h.is_empty() && h.contains(&p)) || (!u.is_empty() && u.contains(&p)),
        _ => false,
    }
}

/// 检查主机/URL 是否命中全局资产拦截黑名单；命中返回规则信息。
pub fn host_blocked(db: &ruoyi_store::db::Db, host: &str, url: &str) -> Option<Value> {
    let rows = db
        .query_json(
            "SELECT rule_id AS ruleId, rule_type AS ruleType, pattern, remark FROM biz_asset_intercept_rule WHERE enabled <> 0 ORDER BY rule_id",
            &[],
        )
        .ok()?;
    for r in rows {
        let rt = r["ruleType"].as_str().unwrap_or("");
        let pat = r["pattern"].as_str().unwrap_or("");
        if rule_matches(rt, pat, host, url) {
            return Some(json!({
                "ruleId": r["ruleId"],
                "ruleType": rt,
                "pattern": pat,
                "remark": r["remark"]
            }));
        }
    }
    None
}

/// URL 级别检查：提取主机后查黑名单。
pub fn url_blocked(db: &ruoyi_store::db::Db, url: &str) -> Option<Value> {
    let host = target_host(url);
    host_blocked(db, &host, url)
}

/// 规则命中后的可读原因。
pub fn blocked_reason(rule: &Value) -> String {
    format!(
        "命中资产拦截规则 {}「{}」{}",
        rule["ruleType"].as_str().unwrap_or(""),
        rule["pattern"].as_str().unwrap_or(""),
        rule["remark"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| format!("（{s}）"))
            .unwrap_or_default()
    )
}

pub async fn asset_intercept_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT rule_id AS ruleId, rule_type AS ruleType, pattern, remark, enabled, builtin, create_time AS createTime, update_time AS updateTime FROM biz_asset_intercept_rule ORDER BY builtin DESC, rule_id",
            &[],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(o) = r.as_object_mut() {
                let en = o.get("enabled").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                let bi = o.get("builtin").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                o.insert("enabled".into(), json!(en));
                o.insert("builtin".into(), json!(bi));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn asset_intercept_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let rule_type = {
        let t = body_str(&body, "ruleType");
        if t.is_empty() {
            "domain_fuzzy".into()
        } else {
            t
        }
    };
    if !ASSET_RULE_TYPES.contains(&rule_type.as_str()) {
        return Err(ruoyi_core::response::ApiError::bad_request(format!(
            "不支持的规则类型: {rule_type}（可选 domain_fuzzy/domain_exact/ip/cidr/url/keyword）"
        )));
    }
    let pattern = body_str(&body, "pattern").trim().to_string();
    if pattern.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request(
            "pattern 不能为空",
        ));
    }
    let now = now_string();
    let id = state
        .db
        .insert(
            "biz_asset_intercept_rule",
            &[
                ("rule_type", json!(rule_type)),
                ("pattern", json!(pattern)),
                ("remark", json!(body_str(&body, "remark"))),
                (
                    "enabled",
                    json!(if body
                        .get("enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true)
                    {
                        1
                    } else {
                        0
                    }),
                ),
                ("builtin", json!(0)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "ruleId": id })))
}

pub async fn asset_intercept_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let rule_type = body_str(&body, "ruleType");
    if !rule_type.is_empty() && !ASSET_RULE_TYPES.contains(&rule_type.as_str()) {
        return Err(ruoyi_core::response::ApiError::bad_request(format!(
            "不支持的规则类型: {rule_type}"
        )));
    }
    let mut fields: Vec<(&str, Value)> = Vec::new();
    if !rule_type.is_empty() {
        fields.push(("rule_type", json!(rule_type)));
    }
    let pattern = body_str(&body, "pattern").trim().to_string();
    if !pattern.is_empty() {
        fields.push(("pattern", json!(pattern)));
    }
    if body.get("remark").is_some() {
        fields.push(("remark", json!(body_str(&body, "remark"))));
    }
    if let Some(en) = body.get("enabled").and_then(|v| v.as_bool()) {
        fields.push(("enabled", json!(if en { 1 } else { 0 })));
    }
    fields.push(("update_time", json!(now_string())));
    state
        .db
        .update(
            "biz_asset_intercept_rule",
            "rule_id",
            body_i64(&body, "ruleId"),
            &fields,
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn asset_intercept_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let id_vec: Vec<i64> = parse_ids(&ids)
        .into_iter()
        .filter(|id| {
            state
                .db
                .query_i64(
                    "SELECT COUNT(*) FROM biz_asset_intercept_rule WHERE rule_id = ? AND builtin = 1",
                    &[json!(id)],
                )
                .unwrap_or(0)
                == 0
        })
        .collect();
    if id_vec.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request(
            "内置规则不可删除（可停用）",
        ));
    }
    state
        .db
        .delete_ids("biz_asset_intercept_rule", "rule_id", &id_vec)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn asset_intercept_change_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    state
        .db
        .update(
            "biz_asset_intercept_rule",
            "rule_id",
            body_i64(&body, "ruleId"),
            &[
                ("enabled", json!(if enabled { 1 } else { 0 })),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("状态已更新"))
}

pub async fn asset_intercept_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let value = body_str(&body, "value");
    let host = target_host(&value);
    let url = if value.contains("://") {
        value.clone()
    } else {
        String::new()
    };
    let hit = host_blocked(&state.db, &host, &url);
    json_ok(RuoYi::ok_data(json!({
        "host": host,
        "blocked": hit.is_some(),
        "rule": hit,
        "reason": hit.as_ref().map(blocked_reason).unwrap_or_default()
    })))
}

// ==================== 系统工具清单（只读） ====================

pub async fn system_tools_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let overrides = crate::agent_contract::load_tool_overrides(&state);
    let custom_names: std::collections::BTreeSet<String> =
        crate::agent_tools::custom_tool_specs(&state)
            .iter()
            .filter_map(|s| {
                s.pointer("/function/name")
                    .and_then(|v| v.as_str())
                    .map(|x| x.to_string())
            })
            .collect();
    let mut specs = crate::agent_tools::domain_tool_specs();
    specs.push(crate::agent_tools::bash_spec());
    specs.push(crate::agent_tools::search_tools_spec());
    specs.push(crate::agent_tools::mcp_call_spec());
    specs.push(crate::agent_tools::mcp_describe_spec());
    specs.push(crate::agent_tools::refresh_mcp_spec());
    specs.extend(crate::agent_tools::custom_tool_specs(&state));
    // 管理页需要看到被停用的工具（便于重新启用），因此 keep_disabled=true。
    let mut specs = crate::agent_contract::apply_tool_overrides(specs, &overrides, true);
    let rows = state
        .db
        .query_json(
            "SELECT tool, COUNT(*) AS calls, COALESCE(SUM(CASE WHEN status IN ('error','blocked') THEN 1 ELSE 0 END),0) AS errors FROM biz_tool_audit GROUP BY tool",
            &[],
        )
        .unwrap_or_default();
    let mut counts: std::collections::HashMap<String, (i64, i64)> =
        std::collections::HashMap::new();
    for r in rows {
        if let Some(name) = r["tool"].as_str() {
            counts.insert(
                name.to_string(),
                (
                    r["calls"].as_i64().unwrap_or(0),
                    r["errors"].as_i64().unwrap_or(0),
                ),
            );
        }
    }
    for s in specs.iter_mut() {
        if let Some(obj) = s.get_mut("function").and_then(|f| f.as_object_mut()) {
            let name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let (calls, errors) = counts.get(&name).copied().unwrap_or((0, 0));
            obj.insert("calls".into(), json!(calls));
            obj.insert("errors".into(), json!(errors));
            let is_custom = custom_names.contains(&name);
            obj.insert("system".into(), json!(!is_custom));
            obj.insert(
                "kind".into(),
                json!(if is_custom { "custom" } else { "system" }),
            );
            let ov = overrides.get(&name);
            obj.insert(
                "enabled".into(),
                json!(ov.map(|o| o.enabled).unwrap_or(true)),
            );
            obj.insert(
                "descriptionOverride".into(),
                json!(ov.map(|o| o.description.clone()).unwrap_or_default()),
            );
            obj.insert(
                "defaults".into(),
                json!(
                    ov.map(|o| Value::Object(o.defaults.clone()))
                        .unwrap_or_else(|| json!({}))
                ),
            );
        }
    }
    let total = specs.len();
    json_ok(RuoYi::ok_data(json!({ "total": total, "tools": specs })))
}

/// PUT /business/system-tools/override — 保存全局工具覆写（启用开关 / 描述覆盖 / 参数默认值）。
/// 覆写在 Schema 装配（`agent_tool_specs`）与运行期门禁（`execute_raw`）同时生效。
pub async fn system_tool_override_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let tool = {
        let t = body_str(&body, "tool");
        if t.trim().is_empty() {
            body_str(&body, "name")
        } else {
            t
        }
    };
    let tool = tool.trim().to_string();
    if tool.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request("tool 不能为空"));
    }
    let mut known = crate::agent_tools::builtin_tool_names().clone();
    known.insert("search_tools".to_string());
    for n in crate::agent_tools::all_custom_tool_names(&state) {
        known.insert(n);
    }
    if !known.contains(&tool) {
        return Err(ruoyi_core::response::ApiError::bad_request(format!(
            "未知工具名「{tool}」，无法保存覆写"
        )));
    }
    let prev = state
        .db
        .query_one(
            "SELECT enabled, description_override, defaults_json FROM biz_tool_override WHERE tool_name = ?",
            &[json!(tool)],
        )
        .ok()
        .flatten();
    let old_snapshot = match &prev {
        Some(r) => json!({
            "enabled": r["enabled"].as_i64().unwrap_or(1) != 0,
            "description": r["description_override"].as_str().unwrap_or(""),
            "defaults": r["defaults_json"].as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()).unwrap_or_else(|| json!({})),
        }),
        None => Value::Null,
    };
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .or_else(|| {
            prev.as_ref()
                .map(|r| r["enabled"].as_i64().unwrap_or(1) != 0)
        })
        .unwrap_or(true);
    let description = if body.get("description").is_some() {
        body_str(&body, "description").trim().to_string()
    } else {
        prev.as_ref()
            .and_then(|r| r["description_override"].as_str())
            .unwrap_or("")
            .to_string()
    };
    let defaults_val: Value = match body.get("defaults").or_else(|| body.get("defaultsJson")) {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).map_err(|_| {
            ruoyi_core::response::ApiError::bad_request("defaults 必须是合法 JSON 对象")
        })?,
        Some(v) if v.is_object() => v.clone(),
        Some(Value::Null) | None => prev
            .as_ref()
            .and_then(|r| r["defaults_json"].as_str())
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or_else(|| json!({})),
        Some(_) => {
            return Err(ruoyi_core::response::ApiError::bad_request(
                "defaults 必须是 JSON 对象",
            ));
        }
    };
    if !defaults_val.is_object() {
        return Err(ruoyi_core::response::ApiError::bad_request(
            "defaults 必须是 JSON 对象",
        ));
    }
    let defaults_str = defaults_val.to_string();
    state
        .db
        .execute(
            "INSERT INTO biz_tool_override (tool_name, enabled, description_override, defaults_json, update_time) VALUES (?, ?, ?, ?, ?) ON CONFLICT (tool_name) DO UPDATE SET enabled = EXCLUDED.enabled, description_override = EXCLUDED.description_override, defaults_json = EXCLUDED.defaults_json, update_time = EXCLUDED.update_time",
            &[
                json!(tool),
                json!(if enabled { 1 } else { 0 }),
                json!(description),
                json!(defaults_str),
                json!(now_string()),
            ],
        )
        .map_err(db_err)?;
    let new_snapshot = json!({
        "enabled": enabled,
        "description": description,
        "defaults": defaults_val,
    });
    let _ = state.db.insert(
        "biz_config_audit",
        &[
            ("config_key", json!(format!("tool_override:{tool}"))),
            ("old_value", json!(old_snapshot.to_string())),
            ("new_value", json!(new_snapshot.to_string())),
            ("actor", json!(user.user_name)),
            ("create_time", json!(now_string())),
        ],
    );
    json_ok(RuoYi::ok_msg_data(
        "工具覆写已保存",
        json!({ "tool": tool, "enabled": enabled, "description": description, "defaults": defaults_val }),
    ))
}

// ==================== 任务分类管理 ====================

pub async fn task_category_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let name = body_str(&body, "name").trim().to_string();
    if name.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request("name 不能为空"));
    }
    let now = now_string();
    let id = state
        .db
        .insert(
            "biz_task_category",
            &[
                ("name", json!(name)),
                ("sort", json!(body_i64(&body, "sort"))),
                ("remark", json!(body_str(&body, "remark"))),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "categoryId": id })))
}

pub async fn task_category_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = body_str(&body, "name").trim().to_string();
    if name.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request("name 不能为空"));
    }
    let fields: Vec<(&str, Value)> = vec![
        ("name", json!(name)),
        ("sort", json!(body_i64(&body, "sort"))),
        ("remark", json!(body_str(&body, "remark"))),
        ("update_time", json!(now_string())),
    ];
    state
        .db
        .update(
            "biz_task_category",
            "category_id",
            body_i64(&body, "categoryId"),
            &fields,
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn task_category_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_task_category", "category_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}
