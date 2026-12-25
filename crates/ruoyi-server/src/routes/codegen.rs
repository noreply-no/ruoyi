//! 代码生成接口（`/tool/gen/*`），基于 PostgreSQL information_schema 元数据生成 Rust 结构体与若依风格 API 片段。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_str, db_err, json_ok};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use ruoyi_core::query::PageQuery;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;

pub async fn gen_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "tool:gen:list")?;
    let page = PageQuery::from_map(&q);
    let (rows, total) = state.db.list_gen_tables(&page).map_err(db_err)?;
    json_ok(RuoYi::table(Value::Array(rows), total))
}

pub async fn gen_db_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "tool:gen:list")?;
    let page = PageQuery::from_map(&q);
    let (rows, total) = state.db.list_db_tables(&page).map_err(db_err)?;
    json_ok(RuoYi::table(Value::Array(rows), total))
}

pub async fn gen_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(table_id): Path<i64>,
) -> ApiResp {
    require(&user, "tool:gen:query")?;
    match state.db.get_gen_table(table_id).map_err(db_err)? {
        Some(v) => {
            let preview = state.db.preview_gen_code(table_id).map_err(db_err)?;
            let mut data = v;
            if let Some(obj) = data.as_object_mut() {
                obj.insert(
                    "columns".into(),
                    preview.get("columns").cloned().unwrap_or(json!([])),
                );
            }
            json_ok(RuoYi::ok_data(data))
        }
        None => Err(ApiError::not_found("生成表不存在")),
    }
}

pub async fn gen_import_table(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "tool:gen:add")?;
    let tables = body_str(&body, "tables");
    if tables.trim().is_empty() {
        return Err(ApiError::bad_request("tables 不能为空"));
    }
    let count = state.db.import_tables(&tables).map_err(db_err)?;
    json_ok(RuoYi::ok_msg(&format!("已导入 {count} 张表")))
}

pub async fn gen_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "tool:gen:remove")?;
    state
        .db
        .delete_gen_tables(&parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn gen_preview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(table_id): Path<i64>,
) -> ApiResp {
    require(&user, "tool:gen:preview")?;
    let preview = state.db.preview_gen_code(table_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(preview))
}

pub async fn gen_code(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(table_name): Path<String>,
) -> ApiResp {
    require(&user, "tool:gen:code")?;
    let code = state.db.gen_code_by_table(&table_name).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "生成成功（返回生成文件内容，可另存为 zip）",
        code,
    ))
}

pub async fn gen_synch_db(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "tool:gen:edit")?;
    let table_name = body_str(&body, "tableName");
    if table_name.is_empty() {
        return Ok(Json(RuoYi::ok_msg("同步成功")));
    }
    let columns = state
        .db
        .query_json(
            "SELECT column_name AS name, data_type AS type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ? ORDER BY ordinal_position",
            &[serde_json::json!(table_name)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "同步成功",
        json!({ "tableName": table_name, "columns": columns }),
    ))
}
