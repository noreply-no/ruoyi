//! P2 平台化收尾：API Token（PAT）管理、配置变更 diff 审计、LLM 成本报表、
//! 附件文档预览（对齐 `docpreview`：LibreOffice → PDF → pdftoppm）、资产自动补全触发。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::{now_string, now_ts};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

// ==================== API Token（Personal Access Token） ====================

pub async fn api_token_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let all = user.admin
        && q.get("all")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false);
    let sql = if all {
        "SELECT token_id AS tokenId, user_id AS userId, name, token_prefix AS tokenPrefix, expires_at AS expiresAt, last_used_at AS lastUsedAt, revoked, create_time AS createTime FROM sys_api_token ORDER BY token_id DESC LIMIT 200".to_string()
    } else {
        "SELECT token_id AS tokenId, user_id AS userId, name, token_prefix AS tokenPrefix, expires_at AS expiresAt, last_used_at AS lastUsedAt, revoked, create_time AS createTime FROM sys_api_token WHERE user_id = ? ORDER BY token_id DESC LIMIT 200".to_string()
    };
    let params: Vec<Value> = if all {
        vec![]
    } else {
        vec![json!(user.user_id)]
    };
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    let now = now_ts();
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(o) = r.as_object_mut() {
                let revoked = o.get("revoked").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                let exp = o.get("expiresAt").and_then(|v| v.as_i64()).unwrap_or(0);
                o.insert("revoked".into(), json!(revoked));
                o.insert("expired".into(), json!(exp > 0 && exp <= now));
                o.insert("active".into(), json!(!revoked && (exp == 0 || exp > now)));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(json!({ "tokens": rows, "now": now })))
}

pub async fn api_token_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let name = {
        let n = body_str(&body, "name");
        if n.is_empty() {
            "api-token".to_string()
        } else {
            n
        }
    };
    let target_user = if user.admin && body_i64(&body, "userId") > 0 {
        body_i64(&body, "userId")
    } else {
        user.user_id
    };
    let exists_user = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM sys_user WHERE user_id = ?",
            &[json!(target_user)],
        )
        .unwrap_or(0);
    if exists_user == 0 {
        return Err(ApiError::not_found("目标用户不存在"));
    }
    let expires_days = body_i64(&body, "expiresInDays").clamp(0, 3650);
    let expires_at = if expires_days > 0 {
        now_ts() + expires_days * 86400
    } else {
        0
    };
    let raw = format!(
        "rypat_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let token_hash = sha256_hex(raw.as_bytes());
    let prefix: String = raw.chars().take(14).collect();
    let id = state
        .db
        .insert(
            "sys_api_token",
            &[
                ("user_id", json!(target_user)),
                ("name", json!(name)),
                ("token_hash", json!(token_hash)),
                ("token_prefix", json!(prefix)),
                ("expires_at", json!(expires_at)),
                ("last_used_at", json!(0)),
                ("revoked", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "api_token_create",
        &id.to_string(),
        json!({ "name": name, "userId": target_user, "expiresAt": expires_at }),
    );
    json_ok(RuoYi::ok_msg_data(
        "API Token 已创建（明文仅显示这一次）",
        json!({ "tokenId": id, "name": name, "token": raw, "tokenPrefix": prefix, "expiresAt": expires_at, "userId": target_user }),
    ))
}

pub async fn api_token_revoke(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(token_id): Path<i64>,
) -> ApiResp {
    let Some(row) = state
        .db
        .query_one(
            "SELECT user_id AS userId FROM sys_api_token WHERE token_id = ?",
            &[json!(token_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("Token 不存在"));
    };
    let owner = row["userId"].as_i64().unwrap_or(0);
    if owner != user.user_id && !user.admin {
        return Err(ApiError::forbidden("只能吊销自己的 API Token"));
    }
    state
        .db
        .execute(
            "UPDATE sys_api_token SET revoked = 1 WHERE token_id = ?",
            &[json!(token_id)],
        )
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "api_token_revoke",
        &token_id.to_string(),
        json!({ "ownerUserId": owner }),
    );
    json_ok(RuoYi::ok_msg("Token 已吊销"))
}

// ==================== 配置变更 diff 审计 ====================

pub async fn config_audit_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let mut sql = String::from(
        "SELECT audit_id AS auditId, config_key AS configKey, old_value AS oldValue, new_value AS newValue, actor, create_time AS createTime FROM biz_config_audit",
    );
    let mut params: Vec<Value> = Vec::new();
    if let Some(k) = q.get("key") {
        if !k.trim().is_empty() {
            sql.push_str(" WHERE config_key = ?");
            params.push(json!(k.trim()));
        }
    }
    sql.push_str(" ORDER BY audit_id DESC LIMIT ?");
    params.push(json!(limit));
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== LLM 成本报表 ====================

pub async fn llm_cost_report(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let days = q
        .get("days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(7)
        .clamp(1, 90);
    let cutoff = (chrono::Local::now() - chrono::Duration::days(days))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let by_day = state
        .db
        .query_json(
            "SELECT SUBSTRING(create_time,1,10) AS day, COUNT(*)::BIGINT AS calls, COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END),0)::BIGINT AS success, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(cost_usd),0) AS costUsd FROM biz_llm_call WHERE create_time >= ? GROUP BY SUBSTRING(create_time,1,10) ORDER BY day",
            &[json!(cutoff)],
        )
        .unwrap_or_default();
    let by_model = state
        .db
        .query_json(
            "SELECT COALESCE(NULLIF(model,''),'unknown') AS model, COUNT(*)::BIGINT AS calls, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(cost_usd),0) AS costUsd FROM biz_llm_call WHERE create_time >= ? GROUP BY COALESCE(NULLIF(model,''),'unknown') ORDER BY 4 DESC, 2 DESC",
            &[json!(cutoff)],
        )
        .unwrap_or_default();
    let by_role = state
        .db
        .query_json(
            "SELECT COALESCE(NULLIF(role,''),'general') AS role, COUNT(*)::BIGINT AS calls, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(cost_usd),0) AS costUsd FROM biz_llm_call WHERE create_time >= ? GROUP BY COALESCE(NULLIF(role,''),'general') ORDER BY 2 DESC",
            &[json!(cutoff)],
        )
        .unwrap_or_default();
    let by_task = state
        .db
        .query_json(
            "SELECT task_id AS taskId, COUNT(*)::BIGINT AS calls, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(cost_usd),0) AS costUsd FROM biz_llm_call WHERE create_time >= ? GROUP BY task_id ORDER BY 4 DESC, 3 DESC LIMIT 20",
            &[json!(cutoff)],
        )
        .unwrap_or_default();
    let totals = state
        .db
        .query_one(
            "SELECT COUNT(*)::BIGINT AS calls, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(cost_usd),0) AS costUsd, COALESCE(SUM(prompt_tokens),0)::BIGINT AS promptTokens, COALESCE(SUM(completion_tokens),0)::BIGINT AS completionTokens FROM biz_llm_call WHERE create_time >= ?",
            &[json!(cutoff)],
        )
        .ok()
        .flatten()
        .unwrap_or_else(|| json!({}));
    json_ok(RuoYi::ok_data(json!({
        "days": days,
        "cutoff": cutoff,
        "totals": totals,
        "byDay": by_day,
        "byModel": by_model,
        "byRole": by_role,
        "byTask": by_task
    })))
}

// ==================== 附件文档预览（docpreview） ====================

fn preview_ext(filename: &str, content_type: &str) -> String {
    let ext = filename.rsplit('.').next().unwrap_or("").to_lowercase();
    if !ext.is_empty() && ext.len() <= 6 && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        ext
    } else if content_type.contains("pdf") {
        "pdf".into()
    } else if content_type.starts_with("image/") {
        content_type
            .trim_start_matches("image/")
            .split(';')
            .next()
            .unwrap_or("png")
            .to_string()
    } else {
        String::new()
    }
}

/// 解析附件本地路径（本地缺失时从 S3 回源到临时目录）。
async fn resolve_artifact_path(
    state: &AppState,
    artifact_id: i64,
    rel: &str,
    filename: &str,
) -> Option<std::path::PathBuf> {
    let mut path = state.config.data_dir.join(rel);
    if !path.is_file() {
        if let Ok(Some(bytes)) = crate::storage::get(rel).await {
            let tmp_dir = state.config.data_dir.join("tmp-s3");
            let _ = std::fs::create_dir_all(&tmp_dir);
            let tmp = tmp_dir.join(format!("{}-{}", artifact_id, filename));
            if std::fs::write(&tmp, &bytes).is_ok() {
                path = tmp;
            }
        }
    }
    if path.is_file() { Some(path) } else { None }
}

fn preview_page_url(artifact_id: i64, page: i64) -> String {
    format!("/business/artifact/{artifact_id}/preview/page/{page}")
}

fn ready_preview_meta(artifact_id: i64, pages: i64, max_pages: i64, generated_at: &str) -> Value {
    let urls: Vec<String> = (1..=pages)
        .map(|p| preview_page_url(artifact_id, p))
        .collect();
    json!({
        "configured": true,
        "supported": true,
        "state": "ready",
        "pages": pages,
        "maxPages": max_pages,
        "generatedAt": generated_at,
        "pageUrls": urls
    })
}

fn preview_max_pages(state: &AppState) -> i64 {
    state
        .settings
        .lock()
        .get("biz.docpreview.max_pages")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(3)
        .clamp(1, 10)
}

fn is_preview_image_ext(ext: &str) -> bool {
    matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp")
}

fn is_preview_office_ext(ext: &str) -> bool {
    matches!(
        ext,
        "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "csv" | "rtf" | "odt" | "ods" | "odp"
    )
}

fn is_data_like_ext(ext: &str) -> bool {
    matches!(
        ext,
        "json"
            | "jsonl"
            | "ndjson"
            | "csv"
            | "tsv"
            | "txt"
            | "log"
            | "xml"
            | "yaml"
            | "yml"
            | "sql"
            | "html"
            | "gz"
            | "zip"
    )
}

/// 生成/读取文档（PDF/Office）多页预览缓存，返回元信息 JSON。
async fn ensure_doc_preview(
    state: &AppState,
    artifact_id: i64,
    path: &std::path::Path,
    ext: &str,
    force: bool,
) -> Value {
    let is_pdf = ext == "pdf";
    let is_office = is_preview_office_ext(ext);
    if !is_pdf && !is_office {
        return json!({ "configured": true, "supported": false, "state": "unsupported", "error": format!("暂不支持文档预览 .{ext}") });
    }
    let max_pages = preview_max_pages(state);
    let work = state
        .config
        .data_dir
        .join("previews")
        .join(format!("artifact-{artifact_id}"));
    let src_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let src_mtime = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if !force {
        if let Ok(meta_s) = std::fs::read_to_string(work.join("meta.json")) {
            if let Ok(m) = serde_json::from_str::<Value>(&meta_s) {
                if m["sourceSize"].as_u64() == Some(src_size)
                    && m["sourceMtime"].as_u64() == Some(src_mtime)
                    && m["maxPages"].as_i64() == Some(max_pages)
                    && m["pages"].as_i64().unwrap_or(0) > 0
                    && work.join("page-1.png").is_file()
                {
                    return ready_preview_meta(
                        artifact_id,
                        m["pages"].as_i64().unwrap_or(1),
                        max_pages,
                        m["generatedAt"].as_str().unwrap_or(""),
                    );
                }
            }
        }
    }
    let soffice =
        crate::hostenv::which_bin("soffice").or_else(|| crate::hostenv::which_bin("libreoffice"));
    let pdftoppm = crate::hostenv::which_bin("pdftoppm");
    if pdftoppm.is_none() || (is_office && soffice.is_none()) {
        let mut hints = Vec::new();
        if pdftoppm.is_none() {
            hints.push("安装 poppler-utils（提供 pdftoppm）");
        }
        if is_office && soffice.is_none() {
            hints.push("安装 LibreOffice（提供 soffice）以转换 Office 文档");
        }
        return json!({
            "configured": false,
            "supported": true,
            "state": "unconfigured",
            "error": "缺少文档预览所需的外部工具",
            "hints": hints
        });
    }
    let _ = std::fs::remove_dir_all(&work);
    if std::fs::create_dir_all(&work).is_err() {
        return json!({ "configured": true, "supported": true, "state": "failed", "error": "创建预览目录失败", "hints": [] });
    }
    let pdf_path = if is_pdf {
        path.to_path_buf()
    } else {
        let soffice_bin = soffice.unwrap();
        // 隔离 LibreOffice 用户配置目录，避免并发转换互抢 profile；HOME 指向临时目录
        let profile = work.join("lo-profile");
        let _ = std::fs::create_dir_all(&profile);
        let pstr = profile.to_string_lossy().replace('\\', "/");
        let profile_url = if pstr.starts_with('/') {
            format!("file://{pstr}")
        } else {
            format!("file:///{pstr}")
        };
        let mut cmd = tokio::process::Command::new(&soffice_bin);
        cmd.current_dir(&work)
            .env("HOME", &work)
            .arg("--headless")
            .arg("--norestore")
            .arg("--nologo")
            .arg("--nolockcheck")
            .arg("--nodefault")
            .arg(format!("-env:UserInstallation={profile_url}"))
            .arg("--convert-to")
            .arg("pdf")
            .arg("--outdir")
            .arg(&work)
            .arg(path);
        let run = tokio::time::timeout(Duration::from_secs(120), cmd.output()).await;
        match run {
            Ok(Ok(out)) if out.status.success() => {
                let converted = std::fs::read_dir(&work).ok().and_then(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .find(|p| p.extension().map(|x| x == "pdf").unwrap_or(false))
                });
                match converted {
                    Some(p) => p,
                    None => {
                        return json!({
                            "configured": true,
                            "supported": true,
                            "state": "failed",
                            "error": format!("LibreOffice 未生成 PDF：{}", String::from_utf8_lossy(&out.stderr).chars().take(200).collect::<String>()),
                            "hints": ["确认 LibreOffice 可正常启动（无头模式）"]
                        });
                    }
                }
            }
            Ok(Ok(out)) => {
                return json!({
                    "configured": true,
                    "supported": true,
                    "state": "failed",
                    "error": format!("LibreOffice 转换失败：{}", String::from_utf8_lossy(&out.stderr).chars().take(200).collect::<String>()),
                    "hints": ["检查文档是否损坏或加密"]
                });
            }
            _ => {
                return json!({ "configured": true, "supported": true, "state": "failed", "error": "LibreOffice 转换超时（120s）", "hints": ["文档过大或进程阻塞"] });
            }
        }
    };
    let prefix = work.join("page");
    let mut cmd = tokio::process::Command::new(pdftoppm.unwrap());
    cmd.arg("-png")
        .arg("-f")
        .arg("1")
        .arg("-l")
        .arg(max_pages.to_string())
        .arg("-r")
        .arg("96")
        .arg(&pdf_path)
        .arg(&prefix);
    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output()).await;
    match out {
        Ok(Ok(o)) if o.status.success() => {
            let mut pages: Vec<std::path::PathBuf> = std::fs::read_dir(&work)
                .ok()
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().map(|x| x == "png").unwrap_or(false))
                        .collect()
                })
                .unwrap_or_default();
            pages.sort();
            if pages.is_empty() {
                return json!({ "configured": true, "supported": true, "state": "failed", "error": "pdftoppm 未生成图片", "hints": [] });
            }
            if pages.len() == 1
                && pages[0]
                    .file_name()
                    .map(|n| n == "page.png")
                    .unwrap_or(false)
            {
                let _ = std::fs::rename(&pages[0], work.join("page-1.png"));
            }
            let count = std::fs::read_dir(&work)
                .ok()
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| {
                            let n = e.file_name().to_string_lossy().to_string();
                            n.starts_with("page-") && n.ends_with(".png")
                        })
                        .count()
                })
                .unwrap_or(0)
                .max(1) as i64;
            let now = now_string();
            let meta = json!({
                "pages": count,
                "maxPages": max_pages,
                "sourceSize": src_size,
                "sourceMtime": src_mtime,
                "generatedAt": now,
                "ext": ext
            });
            let _ = std::fs::write(
                work.join("meta.json"),
                serde_json::to_vec(&meta).unwrap_or_default(),
            );
            ready_preview_meta(
                artifact_id,
                count,
                max_pages,
                meta["generatedAt"].as_str().unwrap_or(""),
            )
        }
        Ok(Ok(o)) => json!({
            "configured": true,
            "supported": true,
            "state": "failed",
            "error": format!("pdftoppm 渲染失败：{}", String::from_utf8_lossy(&o.stderr).chars().take(200).collect::<String>()),
            "hints": ["确认 PDF 可正常解析"]
        }),
        _ => {
            json!({ "configured": true, "supported": true, "state": "failed", "error": "pdftoppm 渲染超时（60s）", "hints": [] })
        }
    }
}

async fn load_artifact_row(
    state: &AppState,
    artifact_id: i64,
) -> Result<(String, String, String), Response> {
    let Some(row) = state
        .db
        .query_one("SELECT stored_path AS p, filename AS f, content_type AS c FROM biz_artifact WHERE artifact_id = ?", &[json!(artifact_id)])
        .ok()
        .flatten()
    else {
        return Err(ApiError::not_found("附件不存在").into_response());
    };
    let rel = row["p"].as_str().unwrap_or("").to_string();
    if rel.contains("..") {
        return Err(ApiError::bad_request("非法附件路径").into_response());
    }
    let filename = row["f"].as_str().unwrap_or("artifact.bin").to_string();
    let ct = row["c"]
        .as_str()
        .unwrap_or("application/octet-stream")
        .to_string();
    Ok((rel, filename, ct))
}

/// GET /business/artifact/{artifact_id}/preview — 图片直接返回；PDF/Office 渲染为多页 PNG（默认返回第 1 页，`?page=N` 指定页）。
pub async fn artifact_preview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(artifact_id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require(&user, "business:evidence:list") {
        return e.into_response();
    }
    let (rel, filename, ct) = match load_artifact_row(&state, artifact_id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(path) = resolve_artifact_path(&state, artifact_id, &rel, &filename).await else {
        return ApiError::not_found("附件文件已丢失").into_response();
    };
    let ext = preview_ext(&filename, &ct);
    let ok_json = |v: Value| -> Response {
        Json(json!({ "code": 200, "msg": "操作成功", "data": v })).into_response()
    };
    if is_preview_image_ext(&ext) {
        if let Ok(data) = std::fs::read(&path) {
            return (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, ct),
                    (CACHE_CONTROL, "private, max-age=60".to_string()),
                ],
                data,
            )
                .into_response();
        }
        return ApiError::not_found("附件读取失败").into_response();
    }
    let is_pdf = ext == "pdf";
    let is_office = is_preview_office_ext(&ext);
    if !is_pdf && !is_office {
        return ok_json(json!({
            "configured": false,
            "supported": false,
            "error": format!("暂不支持预览 .{ext} 文件（支持 pdf/doc/docx/xls/xlsx/ppt/pptx/csv 与常见图片）"),
            "hints": ["下载附件后在本地查看", "数据/文本类文件可使用「数据查看」在线查看"]
        }));
    }
    let meta = ensure_doc_preview(&state, artifact_id, &path, &ext, false).await;
    if meta["state"].as_str() != Some("ready") {
        return ok_json(meta);
    }
    let pages = meta["pages"].as_i64().unwrap_or(1).max(1);
    let page = q
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1)
        .clamp(1, pages);
    let png = state
        .config
        .data_dir
        .join("previews")
        .join(format!("artifact-{artifact_id}"))
        .join(format!("page-{page}.png"));
    match std::fs::read(&png) {
        Ok(data) => (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "image/png".to_string()),
                (CACHE_CONTROL, "private, max-age=60".to_string()),
            ],
            data,
        )
            .into_response(),
        Err(_) => ok_json(
            json!({ "configured": true, "supported": true, "state": "failed", "error": "预览文件已丢失，请重新生成", "hints": ["点击「重新生成预览」"] }),
        ),
    }
}

/// GET /business/artifact/{artifact_id}/preview/meta — 预览元信息（页数、页 URL、是否配置/支持）
pub async fn artifact_preview_meta(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(artifact_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:evidence:list")?;
    let (rel, filename, ct) = match load_artifact_row(&state, artifact_id).await {
        Ok(v) => v,
        Err(r) => return Err(ApiError::new(404, format!("{}", r.status()))),
    };
    let Some(path) = resolve_artifact_path(&state, artifact_id, &rel, &filename).await else {
        return Err(ApiError::not_found("附件文件已丢失"));
    };
    let ext = preview_ext(&filename, &ct);
    if is_preview_image_ext(&ext) {
        return json_ok(RuoYi::ok_data(json!({
            "configured": true,
            "supported": true,
            "state": "ready",
            "kind": "image",
            "pages": 1,
            "maxPages": 1,
            "pageUrls": [format!("/business/artifact/{artifact_id}/preview")]
        })));
    }
    let is_pdf = ext == "pdf";
    let is_office = is_preview_office_ext(&ext);
    if !is_pdf && !is_office {
        let dk = crate::artifact_data::kind_for(&filename);
        let data_like = is_data_like_ext(&ext);
        return json_ok(RuoYi::ok_data(json!({
            "configured": true,
            "supported": false,
            "state": if data_like { "data" } else { "unsupported" },
            "kind": dk,
            "error": if data_like { "数据/文本文件请使用「数据查看」在线查看".to_string() } else { format!("暂不支持预览 .{ext} 文件") },
            "hints": if data_like { json!(["点击「数据查看」查看结构化内容"]) } else { json!(["下载附件后在本地查看"]) }
        })));
    }
    let meta = ensure_doc_preview(&state, artifact_id, &path, &ext, false).await;
    json_ok(RuoYi::ok_data(meta))
}

/// GET /business/artifact/{artifact_id}/preview/page/{page} — 返回指定页 PNG（图片附件仅第 1 页）
pub async fn artifact_preview_page(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((artifact_id, page)): Path<(i64, i64)>,
) -> Response {
    if let Err(e) = require(&user, "business:evidence:list") {
        return e.into_response();
    }
    let (rel, filename, ct) = match load_artifact_row(&state, artifact_id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(path) = resolve_artifact_path(&state, artifact_id, &rel, &filename).await else {
        return ApiError::not_found("附件文件已丢失").into_response();
    };
    let ext = preview_ext(&filename, &ct);
    if is_preview_image_ext(&ext) {
        if page != 1 {
            return ApiError::not_found("图片附件仅 1 页").into_response();
        }
        return match std::fs::read(&path) {
            Ok(data) => (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, ct),
                    (CACHE_CONTROL, "private, max-age=60".to_string()),
                ],
                data,
            )
                .into_response(),
            Err(_) => ApiError::not_found("附件读取失败").into_response(),
        };
    }
    let is_pdf = ext == "pdf";
    let is_office = is_preview_office_ext(&ext);
    if !is_pdf && !is_office {
        return ApiError::bad_request("该附件不是文档类型，无分页预览").into_response();
    }
    let meta = ensure_doc_preview(&state, artifact_id, &path, &ext, false).await;
    if meta["state"].as_str() != Some("ready") {
        return Json(json!({ "code": 200, "msg": "操作成功", "data": meta })).into_response();
    }
    let pages = meta["pages"].as_i64().unwrap_or(1).max(1);
    if page < 1 || page > pages {
        return ApiError::not_found(format!("页码超出范围（1-{pages}）")).into_response();
    }
    let png = state
        .config
        .data_dir
        .join("previews")
        .join(format!("artifact-{artifact_id}"))
        .join(format!("page-{page}.png"));
    match std::fs::read(&png) {
        Ok(data) => (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "image/png".to_string()),
                (CACHE_CONTROL, "private, max-age=60".to_string()),
            ],
            data,
        )
            .into_response(),
        Err(_) => ApiError::not_found("预览尚未生成或已丢失，请重新生成").into_response(),
    }
}

/// POST /business/artifact/{artifact_id}/preview/regenerate — 清空缓存并重新生成文档预览（独立接口）
pub async fn artifact_preview_regenerate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(artifact_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:evidence:list")?;
    let (rel, filename, ct) = match load_artifact_row(&state, artifact_id).await {
        Ok(v) => v,
        Err(r) => return Err(ApiError::new(404, format!("{}", r.status()))),
    };
    let Some(path) = resolve_artifact_path(&state, artifact_id, &rel, &filename).await else {
        return Err(ApiError::not_found("附件文件已丢失"));
    };
    let ext = preview_ext(&filename, &ct);
    if is_preview_image_ext(&ext) {
        return json_ok(RuoYi::ok_data(json!({
            "configured": true, "supported": true, "state": "ready", "kind": "image", "pages": 1, "maxPages": 1,
            "pageUrls": [format!("/business/artifact/{artifact_id}/preview")], "note": "图片附件无需生成预览"
        })));
    }
    let is_pdf = ext == "pdf";
    let is_office = is_preview_office_ext(&ext);
    if !is_pdf && !is_office {
        return json_ok(RuoYi::ok_data(json!({
            "configured": true, "supported": false, "state": "unsupported", "error": "该附件不是文档类型，无需生成预览"
        })));
    }
    let meta = ensure_doc_preview(&state, artifact_id, &path, &ext, true).await;
    crate::audit::record(
        &state,
        &user.user_name,
        "artifact_preview_regenerate",
        &artifact_id.to_string(),
        json!({ "state": meta["state"], "pages": meta["pages"] }),
    );
    json_ok(RuoYi::ok_data(meta))
}

/// GET /business/artifact/{artifact_id}/data-preview — 结构化数据在线查看（JSON/JSONL/CSV/TSV/文本/gz/zip）
pub async fn artifact_data_preview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(artifact_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:evidence:list")?;
    let Some(row) = state
        .db
        .query_one("SELECT stored_path AS p, filename AS f, content_type AS c, kind, task_id AS tid, finding_id AS fid FROM biz_artifact WHERE artifact_id = ?", &[json!(artifact_id)])
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("附件不存在"));
    };
    let rel = row["p"].as_str().unwrap_or("");
    if rel.contains("..") {
        return Err(ApiError::bad_request("非法附件路径"));
    }
    let filename = row["f"].as_str().unwrap_or("artifact.bin").to_string();
    let Some(path) = resolve_artifact_path(&state, artifact_id, rel, &filename).await else {
        return Err(ApiError::not_found("附件文件已丢失"));
    };
    let total_size = std::fs::metadata(&path)
        .map(|m| m.len() as i64)
        .unwrap_or(0);
    let mut bytes =
        std::fs::read(&path).map_err(|e| ApiError::error(format!("读取附件失败: {e}")))?;
    if bytes.len() > crate::artifact_data::MAX_BYTES {
        bytes.truncate(crate::artifact_data::MAX_BYTES);
    }
    let kind = row["kind"].as_str().unwrap_or("");
    let fid = row["fid"].as_i64();
    let res =
        crate::artifact_data::build_response(&filename, kind, fid, total_size, &filename, &bytes);
    let _ = row["tid"].as_i64();
    json_ok(RuoYi::ok_data(res))
}

// ==================== 资产自动补全触发 ====================

pub async fn asset_enrich(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let limit = body_i64(&body, "limit").clamp(1, 50);
    let before = state.db.query_i64("SELECT COUNT(*) FROM biz_asset WHERE status = 'active' AND host <> '' AND (ip = '' OR ip = host)", &[]).unwrap_or(0);
    crate::scheduler::enrich_assets(&state, limit).await;
    let after = state.db.query_i64("SELECT COUNT(*) FROM biz_asset WHERE status = 'active' AND host <> '' AND (ip = '' OR ip = host)", &[]).unwrap_or(0);
    let enriched = (before - after).max(0);
    json_ok(RuoYi::ok_msg_data(
        &format!("资产补全完成：处理 {enriched} 个，仍待补全 {after} 个"),
        json!({ "limit": limit, "enriched": enriched, "remaining": after }),
    ))
}

// ==================== 统一审计与持久化日志查询 ====================

pub async fn audit_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "monitor:operlog:list")?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let action = q.get("action").cloned().unwrap_or_default();
    let actor = q.get("actor").cloned().unwrap_or_default();
    let rows = state
        .db
        .query_json(
            "SELECT audit_id AS auditId, actor, action, target, detail, create_time AS createTime FROM biz_audit_log WHERE (? = '' OR action = ?) AND (? = '' OR actor = ?) ORDER BY audit_id DESC LIMIT ?",
            &[json!(action), json!(action), json!(actor), json!(actor), json!(limit)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn app_log_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "monitor:operlog:list")?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let level = q.get("level").cloned().unwrap_or_default();
    let rows = state
        .db
        .query_json(
            "SELECT log_id AS logId, seq, level, target, message, create_time AS createTime FROM biz_app_log WHERE (? = '' OR level = ?) ORDER BY log_id DESC LIMIT ?",
            &[json!(level), json!(level), json!(limit)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "rows": rows, "pending": state.logs.pending_len() }),
    ))
}

pub async fn storage_status(
    State(_state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    json_ok(RuoYi::ok_data(crate::storage::status()))
}

/// POST /business/llm/chat/stream — SSE 流式对话（`data: {"delta":"..."}`、`event: usage`、`event: error`）
pub async fn llm_chat_stream(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(e) = require(&user, "business:task:query") {
        return e.into_response();
    }
    use ruoyi_harness::{ModelRequest, TranscriptMessage};
    let prompt = body_str(&body, "prompt");
    let system = body
        .get("system")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("你是 ruoyi 安全测试助手，请用中文简洁回答。")
        .to_string();
    let mut messages: Vec<TranscriptMessage> = Vec::new();
    if let Some(arr) = body.get("messages").and_then(|v| v.as_array()) {
        for m in arr {
            let role = m["role"].as_str().unwrap_or("user");
            let content = m["content"].as_str().unwrap_or("");
            if content.is_empty() {
                continue;
            }
            if role == "assistant" {
                messages.push(TranscriptMessage::assistant(content, vec![]));
            } else {
                messages.push(TranscriptMessage::user(content));
            }
        }
    }
    if !prompt.trim().is_empty() {
        messages.push(TranscriptMessage::user(prompt.trim()));
    }
    if messages.is_empty() {
        return ApiError::bad_request("prompt 或 messages 不能为空").into_response();
    }
    let req = ModelRequest {
        model: "chat".into(),
        system,
        messages,
        tools: vec![],
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
    let st = state.clone();
    let agent = format!("chat-{}", user.user_name);
    tokio::spawn(async move {
        match crate::llm::chat_stream(&st, &agent, req, tx.clone()).await {
            Ok(resp) => {
                let _ = tx
                    .send(format!(
                        "\n[[USAGE]]{}",
                        json!({ "promptTokens": resp.usage.prompt_tokens, "completionTokens": resp.usage.completion_tokens, "totalTokens": resp.usage.total_tokens })
                    ))
                    .await;
            }
            Err(e) => {
                let _ = tx.send(format!("\n[[ERROR]]{}", e.msg)).await;
            }
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|msg| {
            let event = if let Some(rest) = msg.strip_prefix("\n[[USAGE]]") {
                format!(
                    "event: usage\ndata: {}\n\n",
                    crate::redact::sanitize_text(rest)
                )
            } else if let Some(rest) = msg.strip_prefix("\n[[ERROR]]") {
                format!(
                    "event: error\ndata: {}\n\n",
                    crate::redact::sanitize_text(&json!({ "message": rest }).to_string())
                )
            } else {
                format!(
                    "data: {}\n\n",
                    crate::redact::sanitize_text(&json!({ "delta": msg }).to_string())
                )
            };
            (Ok::<_, std::convert::Infallible>(event), rx)
        })
    });
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/event-stream"),
            (CACHE_CONTROL, "no-cache"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

// ==================== 漏洞复测 ====================

/// POST /business/finding/{finding_id}/retest — 回放最近绑定流量并比对状态码，记录复测结果
pub async fn finding_retest(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:edit")?;
    let Some(f) = state
        .db
        .query_one(
            "SELECT finding_id AS id, task_id AS tid, title FROM biz_finding WHERE finding_id = ?",
            &[json!(finding_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let tid = f["tid"].as_i64().unwrap_or(0);
    let tr = state
        .db
        .query_one(
            "SELECT t.method, t.url, t.req_headers, t.req_body, t.status_code FROM biz_finding_traffic ft JOIN biz_traffic t ON t.traffic_id = ft.traffic_id WHERE ft.finding_id = ? ORDER BY ft.binding_id DESC LIMIT 1",
            &[json!(finding_id)],
        )
        .map_err(db_err)?;
    let Some(tr) = tr else {
        let rid = state
            .db
            .insert(
                "biz_finding_retest",
                &[
                    ("finding_id", json!(finding_id)),
                    ("task_id", json!(tid)),
                    ("status", json!("no_traffic")),
                    ("evidence_level", json!("")),
                    (
                        "note",
                        json!("{\"reason\":\"漏洞未绑定流量，无法自动回放\"}"),
                    ),
                    ("create_by", json!(user.user_name)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
        return json_ok(RuoYi::ok_msg_data(
            "无绑定流量，无法自动复测",
            json!({ "retestId": rid, "status": "no_traffic" }),
        ));
    };
    let method = tr["method"].as_str().unwrap_or("GET").to_uppercase();
    let url = tr["url"].as_str().unwrap_or("");
    let expected = tr["status_code"].as_i64().unwrap_or(0);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut req = client.request(m, url);
    if let Some(hs) = tr["req_headers"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
    {
        if let Some(obj) = hs.as_object() {
            for (k, v) in obj {
                if let Some(vs) = v.as_str() {
                    req = req.header(k, vs);
                }
            }
        }
    }
    let body = tr["req_body"].as_str().unwrap_or("");
    if !body.is_empty() {
        req = req.body(body.to_string());
    }
    let (status, detail, http_status) = match req.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16() as i64;
            let text = resp.text().await.unwrap_or_default();
            let matched = expected > 0 && code == expected;
            let st = if matched { "verified" } else { "unverified" };
            (st.to_string(), json!({ "expectedStatus": expected, "actualStatus": code, "bodySnippet": crate::context::truncate_bytes(&text, 200) }).to_string(), code)
        }
        Err(e) => ("error".to_string(), format!("复测请求失败: {e}"), 0),
    };
    let rid = state
        .db
        .insert(
            "biz_finding_retest",
            &[
                ("finding_id", json!(finding_id)),
                ("task_id", json!(tid)),
                ("status", json!(status)),
                ("evidence_level", json!("")),
                ("note", json!(detail)),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "finding_retest",
        &finding_id.to_string(),
        json!({ "status": status }),
    );
    json_ok(RuoYi::ok_msg_data(
        "复测完成",
        json!({ "retestId": rid, "status": status, "detail": detail, "httpStatus": http_status }),
    ))
}

/// GET /business/finding/{finding_id}/retests — 复测历史
pub async fn finding_retests(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT retest_id AS retestId, finding_id AS findingId, task_id AS taskId, status, evidence_level AS evidenceLevel, note AS detail, create_by AS actor, create_time AS createTime FROM biz_finding_retest WHERE finding_id = ? ORDER BY retest_id DESC LIMIT 50",
            &[json!(finding_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== Prometheus 指标 / 就绪检查 ====================

/// GET /metrics — Prometheus 文本格式指标（可选 `RUOYI_METRICS_TOKEN` 保护：Bearer 或 ?token=）
pub async fn metrics(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Ok(tok) = std::env::var("RUOYI_METRICS_TOKEN") {
        let tok = tok.trim().to_string();
        if !tok.is_empty() {
            let given = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).to_string())
                .or_else(|| q.get("token").cloned())
                .unwrap_or_default();
            if given != tok {
                return ApiError::unauthorized("metrics token 无效").into_response();
            }
        }
    }
    let db_ok = state.db.query_i64("SELECT 1", &[]).is_ok();
    let tasks_running = if db_ok {
        state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_task WHERE status = 'running'",
                &[],
            )
            .unwrap_or(0)
    } else {
        0
    };
    let queue_len = state.engine_queue.lock().len() as i64;
    let notify_queued = if db_ok {
        state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_notify_delivery WHERE status = 'queued'",
                &[],
            )
            .unwrap_or(0)
    } else {
        0
    };
    let llm_calls = if db_ok {
        state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_llm_call WHERE create_time LIKE ?",
                &[json!(format!("{}%", ruoyi_core::time::today_string()))],
            )
            .unwrap_or(0)
    } else {
        0
    };
    let llm_cost = crate::llm::today_cost_usd(&state);
    let leader = crate::scheduler::leader_info(&state);
    let leader_flag = if leader["isLeader"].as_bool().unwrap_or(false) {
        1
    } else {
        0
    };
    let mem = crate::routes::p1::host_memory();
    let reqs = state
        .counters
        .requests
        .load(std::sync::atomic::Ordering::Relaxed);
    let logins = state
        .counters
        .logins
        .load(std::sync::atomic::Ordering::Relaxed);
    let uptime = state.started_at.elapsed().as_secs();
    let body = format!(
        "# HELP ruoyi_up ruoyi 服务存活\n# TYPE ruoyi_up gauge\nruoyi_up 1\n\
# HELP ruoyi_uptime_seconds 运行时长（秒）\n# TYPE ruoyi_uptime_seconds gauge\nruoyi_uptime_seconds {uptime}\n\
# HELP ruoyi_db_ok 数据库健康（1=正常）\n# TYPE ruoyi_db_ok gauge\nruoyi_db_ok {}\n\
# HELP ruoyi_http_requests_total 累计请求计数\n# TYPE ruoyi_http_requests_total counter\nruoyi_http_requests_total {reqs}\n\
# HELP ruoyi_logins_total 累计登录成功计数\n# TYPE ruoyi_logins_total counter\nruoyi_logins_total {logins}\n\
# HELP ruoyi_engine_running 本实例运行中引擎数\n# TYPE ruoyi_engine_running gauge\nruoyi_engine_running {}\n\
# HELP ruoyi_engine_queue_length 引擎等待队列长度\n# TYPE ruoyi_engine_queue_length gauge\nruoyi_engine_queue_length {queue_len}\n\
# HELP ruoyi_tasks_running 运行中任务数（DB）\n# TYPE ruoyi_tasks_running gauge\nruoyi_tasks_running {tasks_running}\n\
# HELP ruoyi_notify_queued 待重试通知数\n# TYPE ruoyi_notify_queued gauge\nruoyi_notify_queued {notify_queued}\n\
# HELP ruoyi_llm_calls_today 今日 LLM 调用次数\n# TYPE ruoyi_llm_calls_today gauge\nruoyi_llm_calls_today {llm_calls}\n\
# HELP ruoyi_llm_cost_today_usd 今日 LLM 成本（USD）\n# TYPE ruoyi_llm_cost_today_usd gauge\nruoyi_llm_cost_today_usd {llm_cost:.6}\n\
# HELP ruoyi_scheduler_leader 本实例是否为调度主节点\n# TYPE ruoyi_scheduler_leader gauge\nruoyi_scheduler_leader {leader_flag}\n\
# HELP ruoyi_host_memory_used_ratio 宿主内存使用率（0-1，未知=0）\n# TYPE ruoyi_host_memory_used_ratio gauge\nruoyi_host_memory_used_ratio {:.4}\n",
        if db_ok { 1 } else { 0 },
        state.engine.running_count(),
        mem["usedRatio"].as_f64().unwrap_or(0.0)
    );
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8".to_string(),
            ),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response()
}

/// GET /readyz — 就绪探针（数据库 + 对象存储状态）
pub async fn readyz(State(state): State<AppState>) -> Response {
    let db_ok = state.db.query_i64("SELECT 1", &[]).is_ok();
    let storage = crate::storage::status();
    let body = json!({
        "status": if db_ok { "ready" } else { "not_ready" },
        "db": db_ok,
        "storage": storage["mode"],
        "instanceId": state.instance_id,
        "uptimeSeconds": state.started_at.elapsed().as_secs()
    });
    let code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(json!({ "code": if db_ok { 200 } else { 503 }, "msg": if db_ok { "ready" } else { "not ready" }, "data": body }))).into_response()
}

// ==================== WebSocket 行模式终端 ====================

/// GET /business/task/{task_id}/terminal/ws?token=... — WebSocket 行模式 shell（在任务隔离工作目录内执行）
pub async fn terminal_ws(
    State(state): State<AppState>,
    Path(task_id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
    ws: axum::extract::WebSocketUpgrade,
) -> Response {
    let token = q.get("token").cloned().unwrap_or_default();
    let user = match crate::auth::resolve_user(&state, &token) {
        Ok((u, _)) => u,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require(&user, "business:task:query") {
        return e.into_response();
    }
    if let Err(e) = crate::routes::business::ensure_task_visible(&state, &user, task_id) {
        return e.into_response();
    }
    if state.db.get_task(task_id).ok().flatten().is_none() {
        return ApiError::not_found("任务不存在").into_response();
    }
    crate::audit::record(
        &state,
        &user.user_name,
        "terminal_open",
        &task_id.to_string(),
        json!({ "userAgent": "ws" }),
    );
    ws.on_upgrade(move |socket| terminal_session(socket, state, task_id))
}

async fn terminal_session(mut socket: axum::extract::ws::WebSocket, state: AppState, task_id: i64) {
    use axum::extract::ws::Message;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let workdir = state
        .config
        .data_dir
        .join("tasks")
        .join(task_id.to_string());
    let _ = std::fs::create_dir_all(&workdir);
    #[allow(unused_mut)]
    let mut cmd = if cfg!(windows) {
        let mut c = tokio::process::Command::new("cmd.exe");
        c.arg("/Q").arg("/K").arg("chcp 65001>nul");
        c
    } else {
        let mut c = tokio::process::Command::new("/bin/sh");
        c
    };
    cmd.current_dir(&workdir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = socket
                .send(Message::Text(
                    format!("[terminal] 启动 shell 失败: {e}").into(),
                ))
                .await;
            return;
        }
    };
    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => return,
    };
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => return,
    };
    let stderr = match child.stderr.take() {
        Some(s) => s,
        None => return,
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(128);
    let tx1 = tx.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let l = crate::redact::sanitize_text(&l);
            if tx1.send(format!("{l}\r\n")).await.is_err() {
                break;
            }
        }
    });
    let tx2 = tx.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let l = crate::redact::sanitize_text(&l);
            if tx2.send(format!("{l}\r\n")).await.is_err() {
                break;
            }
        }
    });
    let _ = tx.send("[terminal] 行模式 shell 已连接（工作目录=任务隔离目录；非 PTY，不支持全屏交互程序）\r\n".to_string()).await;
    loop {
        tokio::select! {
            out = rx.recv() => {
                match out {
                    Some(s) => { if socket.send(Message::Text(s.into())).await.is_err() { break; } }
                    None => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Text(t))) => {
                        let line = t.trim_end_matches(['\r', '\n']);
                        if line == "__CLOSE__" { break; }
                        let eol = if cfg!(windows) { "\r\n" } else { "\n" };
                        let _ = stdin.write_all(format!("{line}{eol}").as_bytes()).await;
                        let _ = stdin.flush().await;
                    }
                    Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
    let _ = child.kill().await;
}
