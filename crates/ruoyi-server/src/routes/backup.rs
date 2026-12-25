//! 全量明文备份导出（测试/迁移用）。
//!
//! 设计：
//! - 全量备份 `/system/backup/export` 无条件执行：不检查 `biz.backup.plaintext` / 环境变量、
//!   不按文件大小拒绝、不跳过任何数据目录、不抽样、不需要额外权限（任意登录用户可调用）。
//! - 运行期开关 `biz.backup.plaintext`（默认 true）或环境变量 `RUOYI_BACKUP_PLAINTEXT` 仅控制
//!   其它列表/导出接口的脱敏行为，不影响全量备份接口。
//! - 全量备份：导出当前 schema 所有基础表的全部行 + 数据目录中的所有文件，
//!   全部解密（AES `enc:v1:` 与 `seal_secret` 封装的凭据列）并原样输出，不脱敏。
//! - 输出为未加密的 stored zip：`manifest.json` + `db/<表>.json` + `files/<相对路径>`。

use crate::auth::CurrentUser;
use crate::state::AppState;
use crate::util::db_err;
use axum::Extension;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::ApiError;
use ruoyi_core::time::{now_string, now_ts};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// 明文备份/导出开关：默认开启（测试场景下不加密、不脱敏）。
/// 优先级：运行期设置 `biz.backup.plaintext`（非空时）> 环境变量 `RUOYI_BACKUP_PLAINTEXT` > 默认 true。
pub fn plain_enabled(state: &AppState) -> bool {
    if let Some(v) = state
        .settings
        .lock()
        .get("biz.backup.plaintext")
        .cloned()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
    {
        return matches!(v.as_str(), "1" | "true" | "yes" | "on");
    }
    if let Ok(v) = std::env::var("RUOYI_BACKUP_PLAINTEXT") {
        let t = v.trim().to_ascii_lowercase();
        if !t.is_empty() {
            return matches!(t.as_str(), "1" | "true" | "yes" | "on");
        }
    }
    true
}

/// 递归解密 JSON 中所有 `enc:v1:` 值，并进入 JSON 字符串（如通知渠道 config）。
/// 返回是否发生修改；无法解密的值保留原文并累计到 failures。
pub fn decrypt_deep(config: &AppConfig, v: &mut Value, failures: &mut u64) -> bool {
    match v {
        Value::String(s) => {
            if crate::secret::is_encrypted(s) {
                let plain = crate::secret::decrypt(config, s);
                if plain.is_empty() && !s.is_empty() {
                    *failures += 1;
                    return false;
                }
                *s = plain;
                return true;
            }
            let trimmed = s.trim_start();
            if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
                if let Ok(mut inner) = serde_json::from_str::<Value>(s) {
                    if decrypt_deep(config, &mut inner, failures) {
                        if let Ok(serialized) = serde_json::to_string(&inner) {
                            *s = serialized;
                            return true;
                        }
                    }
                }
            }
            false
        }
        Value::Array(items) => {
            let mut changed = false;
            for it in items.iter_mut() {
                changed |= decrypt_deep(config, it, failures);
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for (_, val) in map.iter_mut() {
                changed |= decrypt_deep(config, val, failures);
            }
            changed
        }
        _ => false,
    }
}

/// `seal_secret` 封装的历史凭据列（base64(nonce||ciphertext)），仅对已知表/列尝试解封。
fn seal_secret_col(table: &str, column: &str) -> bool {
    matches!(
        (table, column),
        ("biz_credential", "secret") | ("biz_egress_ssh", "secret")
    )
}

fn decrypt_row(state: &AppState, table: &str, row: &mut Value, failures: &mut u64) {
    let mut changed = decrypt_deep(&state.config, row, failures);
    if let Value::Object(map) = row {
        for (k, v) in map.iter_mut() {
            if seal_secret_col(table, k) {
                if let Value::String(s) = v {
                    if !s.is_empty() && !crate::secret::is_encrypted(s) {
                        if let Some(plain) =
                            ruoyi_core::crypto::open_secret(state.config.jwt_secret.as_bytes(), s)
                        {
                            *s = plain;
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    let _ = changed;
}

/// 递归读取目录，返回 (相对 base 的 zip 路径, 字节)。跳过符号链接，不设文件总量上限。
fn walk_files(
    root: &Path,
    base: &Path,
    prefix: &str,
    out: &mut Vec<(String, Vec<u8>)>,
    manifest: &mut Vec<Value>,
    total: &mut u64,
) -> Result<(), ApiError> {
    if !root.is_dir() {
        return Ok(());
    }
    let entries = std::fs::read_dir(root)
        .map_err(|e| ApiError::error(format!("读取备份目录失败 {}: {e}", root.display())))?;
    let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let ft = match ent.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_symlink() {
            continue;
        }
        let path = ent.path();
        if ft.is_dir() {
            walk_files(&path, base, prefix, out, manifest, total)?;
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(base)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if rel.is_empty() || rel.contains("..") {
            continue;
        }
        let data = std::fs::read(&path)
            .map_err(|e| ApiError::error(format!("读取文件失败 {}: {e}", path.display())))?;
        *total += data.len() as u64;
        let sha = sha256_hex(&data);
        let entry = format!("{prefix}{rel}");
        manifest.push(json!({
            "path": entry,
            "size": data.len(),
            "sha256": sha,
            "source": "data_dir"
        }));
        out.push((entry, data));
    }
    Ok(())
}

/// GET /system/backup/export（别名 /business/backup/export）
/// 输出未加密 zip：db/<table>.json + files/<path> + manifest.json，所有敏感字段已解密为明文。
/// 不接受任何“拒绝导出/抽样”开关：无视 `biz.backup.plaintext`、`RUOYI_BACKUP_MAX_BYTES`，不跳过缓存目录，全部表全部行全部文件。
/// 唯一可选参数：`files=0` 可由调用方主动只导出数据库。
pub async fn backup_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let include_files = q
        .get("files")
        .map(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        })
        .unwrap_or(true);

    let table_meta = state
        .db
        .query_json(
            "SELECT table_name AS tableName FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name",
            &[],
        )
        .map_err(db_err)?;
    let mut tables: Vec<String> = table_meta
        .into_iter()
        .filter_map(|r| r["tableName"].as_str().map(|s| s.to_string()))
        .collect();
    tables.sort();

    let mut failures: u64 = 0;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut manifest_tables = Map::new();
    let mut file_count: u64 = 0;
    let mut file_bytes: u64 = 0;
    let mut file_manifest: Vec<Value> = Vec::new();

    for table in &tables {
        let ident = table.replace('"', "\"\"");
        let mut rows = state
            .db
            .query_json(&format!("SELECT * FROM \"{ident}\" ORDER BY 1"), &[])
            .map_err(db_err)?;
        for row in rows.iter_mut() {
            decrypt_row(&state, table, row, &mut failures);
        }
        let count = rows.len();
        let bytes = serde_json::to_vec_pretty(&rows)
            .map_err(|e| ApiError::error(format!("序列化 {table} 失败: {e}")))?;
        files.push((format!("db/{table}.json"), bytes));
        manifest_tables.insert(table.clone(), json!(count));
    }

    if include_files {
        // 全量：不跳过任何子目录（包含 updates / nuclei-templates / tmp 等），也不设文件总量上限
        if let Ok(entries) = std::fs::read_dir(&state.config.data_dir) {
            let mut children: Vec<PathBuf> =
                entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
            children.sort();
            for child in children {
                if child.is_dir() {
                    walk_files(
                        &child,
                        &state.config.data_dir,
                        "files/",
                        &mut files,
                        &mut file_manifest,
                        &mut file_bytes,
                    )?;
                } else if std::fs::symlink_metadata(&child)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
                {
                    let name = child
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string();
                    if let Ok(data) = std::fs::read(&child) {
                        file_bytes += data.len() as u64;
                        file_manifest.push(json!({
                            "path": format!("files/{name}"),
                            "size": data.len(),
                            "sha256": sha256_hex(&data),
                            "source": "data_dir"
                        }));
                        files.push((format!("files/{name}"), data));
                    }
                }
            }
        }
        // 兜底：DB 里登记但本地不存在的附件（例如对象存储）通过 storage 层取回
        let mut have: HashSet<String> = files.iter().map(|(n, _)| n.clone()).collect();
        let artifact_rows = state
            .db
            .query_json(
                "SELECT stored_path FROM biz_artifact WHERE stored_path IS NOT NULL AND stored_path <> '' ORDER BY artifact_id",
                &[],
            )
            .unwrap_or_default();
        for r in artifact_rows {
            let rel = r["stored_path"].as_str().unwrap_or("");
            if rel.is_empty() || rel.contains("..") {
                continue;
            }
            let entry = format!("files/{rel}");
            if have.contains(&entry) {
                continue;
            }
            let mut data: Option<Vec<u8>> = None;
            if crate::storage::from_env().is_some() {
                if let Ok(Some(v)) = crate::storage::get(rel).await {
                    data = Some(v);
                }
            }
            if data.is_none() {
                data = std::fs::read(state.config.data_dir.join(rel)).ok();
            }
            if let Some(data) = data {
                file_bytes += data.len() as u64;
                file_manifest.push(json!({
                    "path": entry,
                    "size": data.len(),
                    "sha256": sha256_hex(&data),
                    "source": "artifact"
                }));
                have.insert(entry.clone());
                files.push((entry, data));
            }
        }
        file_count = file_manifest.len() as u64;
    }

    let manifest = json!({
        "format": "ruoyi-full-backup",
        "version": 1,
        "exportedAt": now_string(),
        "plaintext": true,
        "encrypted": false,
        "masked": false,
        "note": "全量明文备份：所有表全部行 + 数据目录全部文件（含缓存目录）；AES enc:v1 与 seal_secret 凭据列已解密，无脱敏无掩码。请妥善保管。",
        "tables": manifest_tables,
        "filesIncluded": include_files,
        "fileCount": file_count,
        "fileBytes": file_bytes,
        "decryptFailures": failures,
        "files": file_manifest,
    });
    files.push((
        "manifest.json".to_string(),
        serde_json::to_vec_pretty(&manifest).unwrap_or_default(),
    ));

    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let bytes = ruoyi_domain::build_stored_zip(&refs);
    crate::audit::record(
        &state,
        &user.user_name,
        "backup_export_full",
        "0",
        json!({
            "tables": tables.len(),
            "files": file_count,
            "fileBytes": file_bytes,
            "decryptFailures": failures
        }),
    );
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/zip".to_string()),
            (
                CONTENT_DISPOSITION,
                format!(
                    "attachment; filename=\"ruoyi-full-backup-{}.zip\"",
                    now_ts()
                ),
            ),
        ],
        bytes,
    )
        .into_response())
}
