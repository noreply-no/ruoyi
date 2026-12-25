//! 若依系统管理接口：用户、角色、菜单、部门、岗位、字典、参数、通知公告。

use crate::auth::{CurrentUser, require};
use crate::routes::auth::verify_old_password;
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, csv_response, db_err, json_ok, ok_msg};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::crypto::hash_password;
use ruoyi_core::query::PageQuery;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;

fn page_of(q: &HashMap<String, String>) -> PageQuery {
    PageQuery::from_map(q)
}

fn all_page(mut p: PageQuery) -> PageQuery {
    p.page_num = 1;
    p.page_size = 1_000_000;
    p
}

macro_rules! list_endpoint {
    ($fn_name:ident, $perm:expr, $method:ident) => {
        pub async fn $fn_name(
            State(state): State<AppState>,
            Extension(user): Extension<CurrentUser>,
            Query(q): Query<HashMap<String, String>>,
        ) -> ApiResp {
            require(&user, $perm)?;
            let page = page_of(&q);
            let (rows, total) = state.db.$method(&page).map_err(db_err)?;
            json_ok(RuoYi::table(
                serde_json::to_value(rows).unwrap_or(json!([])),
                total,
            ))
        }
    };
}

macro_rules! create_endpoint {
    ($fn_name:ident, $perm:expr, $method:ident, $msg:expr) => {
        pub async fn $fn_name(
            State(state): State<AppState>,
            Extension(user): Extension<CurrentUser>,
            Json(body): Json<Value>,
        ) -> ApiResp {
            require(&user, $perm)?;
            state.db.$method(&body, &user.user_name).map_err(db_err)?;
            crate::audit::record(
                &state,
                &user.user_name,
                stringify!($fn_name),
                "",
                crate::audit::sanitize_body(&body),
            );
            json_ok(RuoYi::ok_msg($msg))
        }
    };
}

macro_rules! get_endpoint {
    ($fn_name:ident, $perm:expr, $method:ident, $notfound:expr) => {
        pub async fn $fn_name(
            State(state): State<AppState>,
            Extension(user): Extension<CurrentUser>,
            Path(id): Path<i64>,
        ) -> ApiResp {
            require(&user, $perm)?;
            match state.db.$method(id).map_err(db_err)? {
                Some(v) => json_ok(RuoYi::ok_data(
                    serde_json::to_value(v).unwrap_or(Value::Null),
                )),
                None => Err(ApiError::not_found($notfound)),
            }
        }
    };
}

macro_rules! delete_endpoint {
    ($fn_name:ident, $perm:expr, $method:ident, $msg:expr) => {
        pub async fn $fn_name(
            State(state): State<AppState>,
            Extension(user): Extension<CurrentUser>,
            Path(ids): Path<String>,
        ) -> ApiResp {
            require(&user, $perm)?;
            let id_vec = parse_ids(&ids);
            state.db.$method(&id_vec).map_err(db_err)?;
            crate::audit::record(&state, &user.user_name, stringify!($fn_name), &ids, json!({ "ids": id_vec }));
            json_ok(RuoYi::ok_msg($msg))
        }
    };
}

// ==================== 用户 ====================
list_endpoint!(user_list, "system:user:list", list_users);
pub async fn user_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:user:add")?;
    let pwd = body_str(&body, "password");
    if !pwd.is_empty() {
        crate::routes::auth::validate_password(&pwd).map_err(ApiError::bad_request)?;
    }
    let uid = state
        .db
        .create_user(&body, &user.user_name)
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "user_add",
        &uid.to_string(),
        crate::audit::sanitize_body(&body),
    );
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "userId": uid })))
}
create_endpoint!(user_edit, "system:user:edit", update_user, "修改成功");
get_endpoint!(user_get, "system:user:query", get_user, "用户不存在");
delete_endpoint!(user_delete, "system:user:remove", delete_users, "删除成功");

pub async fn user_change_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:user:edit")?;
    let uid = body_i64(&body, "userId");
    let st = body_str(&body, "status");
    state
        .db
        .change_user_status(uid, &st, &user.user_name)
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "user_change_status",
        &uid.to_string(),
        json!({ "status": st }),
    );
    json_ok(RuoYi::ok_msg("状态修改成功"))
}

pub async fn user_reset_pwd(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:user:resetPwd")?;
    let pwd = body_str(&body, "password");
    crate::routes::auth::validate_password(&pwd).map_err(ApiError::bad_request)?;
    let uid = body_i64(&body, "userId");
    state.db.reset_user_pwd(uid, &pwd).map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "user_reset_pwd",
        &uid.to_string(),
        json!({}),
    );
    json_ok(RuoYi::ok_msg("重置成功"))
}

pub async fn user_profile_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let Some(u) = state.db.get_user(user.user_id).map_err(db_err)? else {
        return Err(ApiError::not_found("用户不存在"));
    };
    let mut data = u.clone();
    if let Some(obj) = data.as_object_mut() {
        obj.insert("roleGroup".into(), json!(user.roles.join(",")));
        obj.insert("postGroup".into(), json!(""));
    }
    json_ok(RuoYi::ok_extra(
        json!({ "data": data, "roleGroup": user.roles.join(","), "postGroup": "" }),
    ))
}

pub async fn user_profile_update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    state
        .db
        .update_user_profile(
            user.user_id,
            &body_str(&body, "nickName"),
            &body_str(&body, "email"),
            &body_str(&body, "phonenumber"),
            &body_str(&body, "sex"),
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn user_profile_update_pwd(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let old_pwd = body_str(&body, "oldPassword");
    let new_pwd = body_str(&body, "newPassword");
    if new_pwd.chars().count() < 6 || new_pwd.chars().count() > 20 {
        return Err(ApiError::bad_request("新密码长度必须在 6 到 20 个字符之间"));
    }
    if old_pwd == new_pwd {
        return Err(ApiError::bad_request("新密码不能与旧密码相同"));
    }
    verify_old_password(&state, user.user_id, &old_pwd)?;
    state
        .db
        .update_user_password_hash(user.user_id, &hash_password(&new_pwd))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn user_profile_avatar(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let avatar = body_str(&body, "avatar");
    if avatar.is_empty() {
        return Err(ApiError::bad_request("头像内容不能为空"));
    }
    state
        .db
        .set_user_avatar(user.user_id, &avatar)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_extra(json!({ "img": avatar })))
}

pub async fn user_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "system:user:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_users(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["userId"].to_string(),
                r["userName"].as_str().unwrap_or("").to_string(),
                r["nickName"].as_str().unwrap_or("").to_string(),
                r["email"].as_str().unwrap_or("").to_string(),
                r["phonenumber"].as_str().unwrap_or("").to_string(),
                r["status"].as_str().unwrap_or("").to_string(),
                r["createTime"].as_str().unwrap_or("").to_string(),
            ]
        })
        .collect();
    Ok(csv_response(
        "users.csv",
        &[
            "用户编号",
            "登录名称",
            "用户名称",
            "邮箱",
            "手机号码",
            "状态",
            "创建时间",
        ],
        &data,
    ))
}

pub async fn user_import_template() -> Result<Response, ApiError> {
    let csv = "\u{feff}userName,nickName,deptId,phonenumber,email,sex,status,password\nzhangsan,张三,103,13900000000,zhangsan@example.com,0,0,123456\n";
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=\"user_import_template.csv\"",
            ),
        ],
        csv.as_bytes().to_vec(),
    )
        .into_response())
}

pub async fn user_import_data(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:user:import")?;
    let mut imported = 0usize;
    if let Some(arr) = body.get("users").and_then(|v| v.as_array()) {
        for item in arr {
            let uname = body_str(item, "userName");
            if uname.is_empty() || state.db.get_user_auth(&uname).map_err(db_err)?.is_some() {
                continue;
            }
            let mut data = item.clone();
            if data.get("nickName").is_none() {
                data["nickName"] = json!(uname);
            }
            if state.db.create_user(&data, &user.user_name).is_ok() {
                imported += 1;
            }
        }
    } else if let Some(csv) = body.get("data").and_then(|v| v.as_str()) {
        for line in csv.lines().skip(1) {
            let cols: Vec<&str> = line.split(',').map(|c| c.trim()).collect();
            if cols.len() < 2 || cols[0].is_empty() {
                continue;
            }
            if state.db.get_user_auth(cols[0]).map_err(db_err)?.is_some() {
                continue;
            }
            let data = json!({
                "userName": cols[0],
                "nickName": cols.get(1).unwrap_or(&cols[0]),
                "deptId": cols.get(2).and_then(|v| v.parse::<i64>().ok()).unwrap_or(103),
                "phonenumber": cols.get(3).unwrap_or(&""),
                "email": cols.get(4).unwrap_or(&""),
                "sex": cols.get(5).unwrap_or(&"0"),
                "status": cols.get(6).unwrap_or(&"0"),
                "password": cols.get(7).unwrap_or(&""),
                "roleIds": [2]
            });
            if state.db.create_user(&data, &user.user_name).is_ok() {
                imported += 1;
            }
        }
    }
    json_ok(RuoYi::ok_msg(&format!("导入成功 {imported} 条用户数据")))
}

// ==================== 角色 ====================
list_endpoint!(role_list, "system:role:list", list_roles);
create_endpoint!(role_add, "system:role:add", create_role, "新增成功");
create_endpoint!(role_edit, "system:role:edit", update_role, "修改成功");
get_endpoint!(role_get, "system:role:query", get_role, "角色不存在");
delete_endpoint!(role_delete, "system:role:remove", delete_roles, "删除成功");

pub async fn role_optionselect(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let rows = state.db.role_optionselect().map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn role_change_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:role:edit")?;
    let rid = body_i64(&body, "roleId");
    let st = body_str(&body, "status");
    state
        .db
        .change_role_status(rid, &st, &user.user_name)
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "role_change_status",
        &rid.to_string(),
        json!({ "status": st }),
    );
    json_ok(RuoYi::ok_msg("状态修改成功"))
}

pub async fn role_data_scope(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:role:edit")?;
    state
        .db
        .update_role_data_scope(&body, &user.user_name)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn role_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "system:role:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_roles(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["roleId"].to_string(),
                r["roleName"].as_str().unwrap_or("").to_string(),
                r["roleKey"].as_str().unwrap_or("").to_string(),
                r["roleSort"].to_string(),
                r["status"].as_str().unwrap_or("").to_string(),
                r["createTime"].as_str().unwrap_or("").to_string(),
            ]
        })
        .collect();
    Ok(csv_response(
        "roles.csv",
        &[
            "角色编号",
            "角色名称",
            "权限字符",
            "显示顺序",
            "状态",
            "创建时间",
        ],
        &data,
    ))
}

// ==================== 菜单 ====================
pub async fn menu_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "system:menu:list")?;
    let page = page_of(&q);
    let rows = state.db.list_menus(&page).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn menu_tree_select(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let tree = state.db.menu_tree_select().map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(tree)))
}

pub async fn role_menu_treeselect(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(role_id): Path<i64>,
) -> ApiResp {
    require(&user, "system:role:list")?;
    let tree = state.db.menu_tree_select().map_err(db_err)?;
    let checked = state.db.list_role_menu_ids(role_id).map_err(db_err)?;
    json_ok(RuoYi::ok_extra(
        json!({ "menus": tree, "checkedKeys": checked }),
    ))
}

create_endpoint!(menu_add, "system:menu:add", create_menu, "新增成功");
create_endpoint!(menu_edit, "system:menu:edit", update_menu, "修改成功");
get_endpoint!(menu_get, "system:menu:query", get_menu, "菜单不存在");

pub async fn menu_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(menu_id): Path<i64>,
) -> ApiResp {
    require(&user, "system:menu:remove")?;
    state.db.delete_menu(menu_id).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 部门 ====================
pub async fn dept_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "system:dept:list")?;
    let page = page_of(&q);
    let rows = state.db.list_depts(&page).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn dept_tree_select(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let tree = state.db.dept_tree_select().map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(tree)))
}

pub async fn role_dept_treeselect(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(role_id): Path<i64>,
) -> ApiResp {
    require(&user, "system:role:list")?;
    let tree = state.db.dept_tree_select().map_err(db_err)?;
    let checked = state.db.list_role_dept_ids(role_id).map_err(db_err)?;
    json_ok(RuoYi::ok_extra(
        json!({ "depts": tree, "checkedKeys": checked }),
    ))
}

create_endpoint!(dept_add, "system:dept:add", create_dept, "新增成功");
create_endpoint!(dept_edit, "system:dept:edit", update_dept, "修改成功");
get_endpoint!(dept_get, "system:dept:query", get_dept, "部门不存在");

pub async fn dept_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(dept_id): Path<i64>,
) -> ApiResp {
    require(&user, "system:dept:remove")?;
    state.db.delete_dept(dept_id).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 岗位 ====================
list_endpoint!(post_list, "system:post:list", list_posts);
create_endpoint!(post_add, "system:post:add", create_post, "新增成功");
create_endpoint!(post_edit, "system:post:edit", update_post, "修改成功");
get_endpoint!(post_get, "system:post:query", get_post, "岗位不存在");
delete_endpoint!(post_delete, "system:post:remove", delete_posts, "删除成功");

pub async fn post_optionselect(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    json_ok(RuoYi::ok_data(Value::Array(
        state.db.post_optionselect().map_err(db_err)?,
    )))
}

pub async fn post_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "system:post:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_posts(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["postId"].to_string(),
                r["postCode"].as_str().unwrap_or("").into(),
                r["postName"].as_str().unwrap_or("").into(),
                r["status"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    Ok(csv_response(
        "posts.csv",
        &["岗位编号", "岗位编码", "岗位名称", "状态"],
        &data,
    ))
}

// ==================== 字典 ====================
list_endpoint!(dict_type_list, "system:dict:list", list_dict_types);
create_endpoint!(
    dict_type_add,
    "system:dict:add",
    create_dict_type,
    "新增成功"
);
create_endpoint!(
    dict_type_edit,
    "system:dict:edit",
    update_dict_type,
    "修改成功"
);
get_endpoint!(
    dict_type_get,
    "system:dict:query",
    get_dict_type,
    "字典类型不存在"
);
delete_endpoint!(
    dict_type_delete,
    "system:dict:remove",
    delete_dict_types,
    "删除成功"
);

pub async fn dict_type_optionselect(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    json_ok(RuoYi::ok_data(Value::Array(
        state.db.dict_type_optionselect().map_err(db_err)?,
    )))
}

pub async fn dict_refresh_cache(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "system:dict:remove")?;
    json_ok(RuoYi::ok_msg("刷新缓存成功"))
}

pub async fn dict_type_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "system:dict:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_dict_types(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["dictId"].to_string(),
                r["dictName"].as_str().unwrap_or("").into(),
                r["dictType"].as_str().unwrap_or("").into(),
                r["status"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    Ok(csv_response(
        "dict_types.csv",
        &["字典主键", "字典名称", "字典类型", "状态"],
        &data,
    ))
}

list_endpoint!(dict_data_list, "system:dict:list", list_dict_data);
create_endpoint!(
    dict_data_add,
    "system:dict:add",
    create_dict_data,
    "新增成功"
);
create_endpoint!(
    dict_data_edit,
    "system:dict:edit",
    update_dict_data,
    "修改成功"
);
get_endpoint!(
    dict_data_get,
    "system:dict:query",
    get_dict_data,
    "字典数据不存在"
);
delete_endpoint!(
    dict_data_delete,
    "system:dict:remove",
    delete_dict_data,
    "删除成功"
);

pub async fn dict_data_by_type(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Path(dict_type): Path<String>,
) -> ApiResp {
    let rows = state.db.dict_data_by_type(&dict_type).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn dict_data_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "system:dict:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_dict_data(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["dictCode"].to_string(),
                r["dictType"].as_str().unwrap_or("").into(),
                r["dictLabel"].as_str().unwrap_or("").into(),
                r["dictValue"].as_str().unwrap_or("").into(),
                r["status"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    Ok(csv_response(
        "dict_data.csv",
        &["字典编码", "字典类型", "字典标签", "字典键值", "状态"],
        &data,
    ))
}

// ==================== 参数 ====================
pub async fn config_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "system:config:list")?;
    let page = page_of(&q);
    let (rows, total) = state.db.list_configs(&page).map_err(db_err)?;
    let mut v = serde_json::to_value(rows).unwrap_or(json!([]));
    if let Some(arr) = v.as_array_mut() {
        for r in arr.iter_mut() {
            if let Some(o) = r.as_object_mut() {
                let key = o
                    .get("configKey")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if crate::secret::is_sensitive_key(&key) {
                    let plain = o
                        .get("configValue")
                        .and_then(|x| x.as_str())
                        .map(|x| crate::secret::decrypt(&state.config, x))
                        .unwrap_or_default();
                    let plain_mode = crate::routes::backup::plain_enabled(&state);
                    o.insert(
                        "configValue".into(),
                        json!(if plain_mode {
                            plain
                        } else {
                            crate::secret::mask_secret(&plain)
                        }),
                    );
                }
            }
        }
    }
    json_ok(RuoYi::table(v, total))
}

pub async fn config_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:config:add")?;
    let key = body_str(&body, "configKey");
    let val = body_str(&body, "configValue");
    let mut b = body.clone();
    if crate::secret::is_sensitive_key(&key) {
        if let Some(o) = b.as_object_mut() {
            o.insert(
                "configValue".into(),
                json!(crate::secret::encrypt(&state.config, &val)),
            );
        }
    }
    let id = state
        .db
        .create_config(&b, &user.user_name)
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "config_add",
        &id.to_string(),
        json!({ "configKey": key }),
    );
    json_ok(RuoYi::ok_msg("新增成功"))
}

pub async fn config_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "system:config:edit")?;
    let key = body_str(&body, "configKey");
    let val = body_str(&body, "configValue");
    let mut b = body.clone();
    if crate::secret::is_sensitive_key(&key) {
        if let Some(o) = b.as_object_mut() {
            let enc = if crate::secret::is_masked(&val) {
                state
                    .db
                    .get_config(body_i64(&body, "configId"))
                    .ok()
                    .flatten()
                    .and_then(|c| {
                        c.get("configValue")
                            .and_then(|x| x.as_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_default()
            } else {
                crate::secret::encrypt(&state.config, &val)
            };
            o.insert("configValue".into(), json!(enc));
        }
    }
    state
        .db
        .update_config(&b, &user.user_name)
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "config_edit",
        &body_i64(&body, "configId").to_string(),
        json!({ "configKey": key }),
    );
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn config_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResp {
    require(&user, "system:config:query")?;
    match state.db.get_config(id).map_err(db_err)? {
        Some(mut v) => {
            let key = v
                .get("configKey")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if crate::secret::is_sensitive_key(&key) {
                if let Some(o) = v.as_object_mut() {
                    let plain = o
                        .get("configValue")
                        .and_then(|x| x.as_str())
                        .map(|x| crate::secret::decrypt(&state.config, x))
                        .unwrap_or_default();
                    let plain_mode = crate::routes::backup::plain_enabled(&state);
                    o.insert(
                        "configValue".into(),
                        json!(if plain_mode {
                            plain
                        } else {
                            crate::secret::mask_secret(&plain)
                        }),
                    );
                }
            }
            json_ok(RuoYi::ok_data(v))
        }
        None => Err(ApiError::not_found("参数不存在")),
    }
}
delete_endpoint!(
    config_delete,
    "system:config:remove",
    delete_configs,
    "删除成功"
);

pub async fn config_by_key(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Path(config_key): Path<String>,
) -> ApiResp {
    match state.db.config_by_key(&config_key).map_err(db_err)? {
        Some(v) => {
            if crate::secret::is_sensitive_key(&config_key) {
                let plain = crate::secret::decrypt(&state.config, &v);
                let shown = if crate::routes::backup::plain_enabled(&state) {
                    plain
                } else {
                    crate::secret::mask_secret(&plain)
                };
                return json_ok(RuoYi::ok_data(json!(shown)));
            }
            json_ok(RuoYi::ok_data(json!(v)))
        }
        None => json_ok(RuoYi::ok_data(Value::Null)),
    }
}

pub async fn config_refresh_cache(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "system:config:remove")?;
    json_ok(RuoYi::ok_msg("刷新缓存成功"))
}

pub async fn config_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "system:config:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_configs(&page).map_err(db_err)?;
    let plain_mode = crate::routes::backup::plain_enabled(&state);
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let key = r["configKey"].as_str().unwrap_or("");
            let raw_val = r["configValue"].as_str().unwrap_or("");
            let val = if crate::secret::is_sensitive_key(key) {
                let plain = crate::secret::decrypt(&state.config, raw_val);
                if plain_mode {
                    plain
                } else {
                    crate::secret::mask_secret(&plain)
                }
            } else {
                raw_val.to_string()
            };
            vec![
                r["configId"].to_string(),
                r["configName"].as_str().unwrap_or("").into(),
                key.into(),
                val,
                r["configType"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    Ok(csv_response(
        "configs.csv",
        &["参数主键", "参数名称", "参数键名", "参数键值", "系统内置"],
        &data,
    ))
}

// ==================== 通知公告 ====================
list_endpoint!(notice_list, "system:notice:list", list_notices);
create_endpoint!(notice_add, "system:notice:add", create_notice, "新增成功");
create_endpoint!(notice_edit, "system:notice:edit", update_notice, "修改成功");
get_endpoint!(notice_get, "system:notice:query", get_notice, "公告不存在");
delete_endpoint!(
    notice_delete,
    "system:notice:remove",
    delete_notices,
    "删除成功"
);

#[allow(dead_code)]
fn _unused(_: fn() -> Value) {
    let _ = ok_msg("");
}
