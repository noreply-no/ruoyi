//! 登录认证接口（SysLoginController 对齐）：验证码、登录、退出、用户信息、动态路由。

use crate::auth::CurrentUser;
use crate::state::{AppState, SessionInfo};
use crate::util::{
    ApiResp, body_str, client_ip, db_err, json_ok, parse_client, random_client, random_ip,
};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::header::USER_AGENT;
use axum::{Extension, Json};
use base64::Engine;
use ruoyi_core::crypto::{JwtClaims, jwt_encode, verify_password};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::{now_string, now_ts};
use serde::Deserialize;
use serde_json::{Value, json};

const CHARSET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// GET /captchaImage
pub async fn captcha_image(State(state): State<AppState>) -> ApiResp {
    let enabled = state
        .db
        .config_by_key("sys.account.captchaEnabled")
        .ok()
        .flatten()
        .map(|v| v != "false" && v != "0")
        .unwrap_or(state.config.captcha_enabled);
    if !enabled {
        return json_ok(RuoYi::ok_extra(json!({
            "captchaEnabled": false,
            "uuid": "",
            "img": ""
        })));
    }
    let rnd = uuid::Uuid::new_v4();
    let bytes = rnd.as_bytes();
    let mut code = String::new();
    for i in 0..4 {
        let idx = (bytes[i] as usize + bytes[i + 4] as usize * 31) % CHARSET.len();
        code.push(CHARSET[idx] as char);
    }
    let uuid = state.captcha.issue(&code);
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40" viewBox="0 0 120 40"><rect width="120" height="40" fill="#f5f7fa"/><text x="12" y="28" font-family="monospace" font-size="24" letter-spacing="4" fill="#2c3e50">{}</text></svg>"##,
        code
    );
    let img = format!(
        "data:image/svg+xml;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(svg.as_bytes())
    );
    json_ok(RuoYi::ok_extra(json!({
        "captchaEnabled": true,
        "uuid": uuid,
        "img": img
    })))
}

#[derive(Debug, Deserialize)]
pub struct LoginBody {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub uuid: String,
}

/// POST /login
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> ApiResp {
    let ip = client_ip(&headers);
    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (browser, os) = parse_client(ua);
    let username = body.username.trim().to_string();

    let captcha_enabled = state
        .db
        .config_by_key("sys.account.captchaEnabled")
        .ok()
        .flatten()
        .map(|v| v != "false" && v != "0")
        .unwrap_or(state.config.captcha_enabled);
    if captcha_enabled {
        if body.uuid.trim().is_empty() || body.code.trim().is_empty() {
            log_login(&state, &username, "1", "验证码不能为空");
            return Err(ApiError::new(500, "验证码不能为空"));
        }
        if !state.captcha.verify(&body.uuid, &body.code) {
            log_login(&state, &username, "1", "验证码错误");
            return Err(ApiError::new(500, "验证码错误"));
        }
    }
    if username.is_empty() || body.password.is_empty() {
        return Err(ApiError::bad_request("用户名和密码不能为空"));
    }
    // 登录限速：单 IP 5 分钟内最多 30 次尝试；单账号连续失败 5 次锁定 15 分钟
    if !rl_allow(&state, &format!("ip:{ip}"), 30, 300) {
        log_login(&state, &username, "1", "登录请求过于频繁");
        return Err(ApiError::new(429, "登录请求过于频繁，请稍后再试"));
    }
    let locked = login_locked_secs(&state, &username);
    if locked > 0 {
        log_login(&state, &username, "1", "账号已锁定");
        return Err(ApiError::new(
            429,
            format!("登录失败次数过多，账号已锁定，请 {locked} 秒后重试"),
        ));
    }
    let Some(auth) = state.db.get_user_auth(&username).map_err(db_err)? else {
        return Err(fail_login(&state, &username, &ip, "用户不存在/密码错误"));
    };
    if auth["delFlag"].as_str().unwrap_or("0") != "0" {
        log_login(&state, &username, "1", "用户已注销");
        return Err(ApiError::new(500, "用户已注销"));
    }
    let hash = auth["password"].as_str().unwrap_or("");
    if !verify_password(&body.password, hash) {
        return Err(fail_login(&state, &username, &ip, "密码错误"));
    }
    clear_login_failures(&state, &username);
    if auth["status"].as_str().unwrap_or("0") == "1" {
        log_login(&state, &username, "1", "用户已停用");
        return Err(ApiError::new(500, "用户已停用"));
    }
    let user_id = auth["userId"].as_i64().unwrap_or(0);
    let nick_name = auth["nickName"].as_str().unwrap_or("").to_string();
    let dept_id = auth["deptId"].as_i64().unwrap_or(0);
    let dept_name = state
        .db
        .get_dept(dept_id)
        .ok()
        .flatten()
        .and_then(|d| {
            d.get("deptName")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    // MFA 第二因子：启用后先返回短时挑战票据，由 POST /mfa/verify 校验 TOTP 后再签发 JWT
    let mfa_enabled = state
        .db
        .query_i64(
            "SELECT mfa_enabled FROM sys_user WHERE user_id = ?",
            &[json!(user_id)],
        )
        .unwrap_or(0)
        != 0;
    if mfa_enabled {
        let mfa_token = state.mfa.issue(user_id);
        return json_ok(RuoYi::ok_extra(json!({
            "msg": "需要 MFA 验证码",
            "mfaRequired": true,
            "mfaToken": mfa_token,
            "token": Value::Null
        })));
    }
    let token = create_session_for_user(
        &state, &headers, user_id, &username, &nick_name, dept_id, &dept_name,
    )?;
    let _ = state.db.update_user_login(user_id, &ip);
    log_login(&state, &username, "0", "登录成功");
    crate::audit::record(
        &state,
        &username,
        "login_success",
        &ip,
        json!({ "browser": browser, "os": os }),
    );
    state
        .counters
        .logins
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    json_ok(RuoYi::ok_extra(json!({ "token": token })))
}

/// 为已通过认证（口令或 MFA）的用户创建 PostgreSQL 会话并签发 HS512 JWT。
pub fn create_session_for_user(
    state: &AppState,
    _headers: &HeaderMap,
    user_id: i64,
    username: &str,
    nick_name: &str,
    dept_id: i64,
    dept_name: &str,
) -> Result<String, ApiError> {
    // 在线用户（sys_session）只落库随机假 IP / 浏览器 / 系统，响应层再统一打码为 *
    let ip = random_ip();
    let (browser, os) = random_client();
    let token_id = uuid::Uuid::new_v4().simple().to_string();
    let iat = now_ts();
    let exp = iat + state.config.token_expire_minutes.max(1) * 60;
    let claims = JwtClaims {
        sub: username.to_string(),
        login_user_key: token_id.clone(),
        iat,
        exp,
    };
    let token = jwt_encode(&claims, state.config.jwt_secret.as_bytes());
    let login_time = now_string();
    state
        .tokens
        .insert(SessionInfo {
            token_id,
            user_id,
            user_name: username.to_string(),
            nick_name: nick_name.to_string(),
            dept_id,
            dept_name: dept_name.to_string(),
            ipaddr: ip,
            login_location: "内网IP".into(),
            browser,
            os,
            login_time,
            expire_at: exp,
            token: token.clone(),
        })
        .map_err(db_err)?;
    Ok(token)
}

/// POST /mfa/verify — 校验 MFA 挑战票据 + 6 位 TOTP，签发 JWT（公开接口，无需登录）
pub async fn mfa_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResp {
    let mfa_token = body_str(&body, "mfaToken");
    let code = body_str(&body, "code");
    let Some(user_id) = state.mfa.take(&mfa_token) else {
        return Err(ApiError::bad_request(
            "MFA 挑战票据无效或已过期，请重新登录",
        ));
    };
    let Some(row) = state
        .db
        .query_one(
            "SELECT user_name AS u, nick_name AS n, dept_id AS d, mfa_secret AS s, status AS st FROM sys_user WHERE user_id = ?",
            &[json!(user_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::new(500, "用户不存在"));
    };
    if row["st"].as_str().unwrap_or("0") == "1" {
        return Err(ApiError::new(500, "用户已停用"));
    }
    let secret = row["s"].as_str().unwrap_or("");
    let step = now_ts().max(0) as u64 / 30;
    let mut ok = false;
    for delta in [-1i64, 0, 1] {
        let s = (step as i64 + delta).max(0) as u64;
        if let Some(expect) = ruoyi_core::totp::totp_code(secret, s, 6) {
            if expect == code.trim() {
                ok = true;
                break;
            }
        }
    }
    if !ok {
        return Err(ApiError::new(500, "MFA 验证码错误"));
    }
    let username = row["u"].as_str().unwrap_or("");
    let nick_name = row["n"].as_str().unwrap_or("");
    let dept_id = row["d"].as_i64().unwrap_or(0);
    let dept_name = state
        .db
        .get_dept(dept_id)
        .ok()
        .flatten()
        .and_then(|d| {
            d.get("deptName")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    let token = create_session_for_user(
        &state, &headers, user_id, username, nick_name, dept_id, &dept_name,
    )?;
    let ip = client_ip(&headers);
    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (browser, os) = parse_client(ua);
    let _ = state.db.update_user_login(user_id, &ip);
    log_login(&state, username, "0", "MFA 登录成功");
    crate::audit::record(
        &state,
        username,
        "login_success_mfa",
        &ip,
        json!({ "browser": browser, "os": os }),
    );
    json_ok(RuoYi::ok_extra(json!({ "token": token })))
}

/// POST /logout — 注销当前会话（JWT 会话立即失效）
pub async fn logout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    state.tokens.remove(&user.token_id);
    crate::audit::record(&state, &user.user_name, "logout", &user.token_id, json!({}));
    json_ok(RuoYi::ok_msg("退出成功"))
}

/// GET /getInfo — 当前用户信息 + 角色 + 权限（平铺 user/roles/permissions）
pub async fn get_info(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let mut u = state
        .db
        .get_user(user.user_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| json!({}));
    if let Some(o) = u.as_object_mut() {
        o.insert("admin".into(), json!(user.admin));
        o.insert("userId".into(), json!(user.user_id));
        o.insert("userName".into(), json!(user.user_name));
        o.insert("nickName".into(), json!(user.nick_name));
        o.insert("deptId".into(), json!(user.dept_id));
        o.insert("deptName".into(), json!(user.dept_name));
        o.remove("password");
    }
    json_ok(RuoYi::ok_extra(json!({
        "user": u,
        "roles": user.roles,
        "permissions": user.permissions
    })))
}

/// GET /getRouters — 动态路由树（按当前用户菜单权限过滤；顶层目录 component=Layout）
pub async fn get_routers(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let ids = state
        .db
        .list_user_menu_ids(user.user_id)
        .unwrap_or_default();
    let rows = state
        .db
        .query_json(
            "SELECT menu_id AS menuId, menu_name AS menuName, parent_id AS parentId, order_num AS orderNum, path, component, menu_type AS menuType, icon, perms FROM sys_menu WHERE status = '0' AND menu_type IN ('M','C') ORDER BY parent_id ASC, order_num ASC",
            &[],
        )
        .unwrap_or_default();
    let visible: Vec<Value> = rows
        .into_iter()
        .filter(|r| ids.contains(&r["menuId"].as_i64().unwrap_or(0)))
        .collect();
    fn build(rows: &[Value], parent: i64) -> Vec<Value> {
        let mut out = Vec::new();
        for r in rows {
            if r["parentId"].as_i64().unwrap_or(0) != parent {
                continue;
            }
            let id = r["menuId"].as_i64().unwrap_or(0);
            let is_dir = r["menuType"].as_str().unwrap_or("C") == "M";
            let path = r["path"].as_str().unwrap_or("");
            let full_path = if parent == 0 && is_dir {
                format!("/{path}")
            } else {
                path.to_string()
            };
            let component = if is_dir {
                "Layout".to_string()
            } else {
                r["component"].as_str().unwrap_or("").to_string()
            };
            let children = build(rows, id);
            let mut node = json!({
                "name": format!("Menu{id}"),
                "path": full_path,
                "hidden": false,
                "component": component,
                "meta": {
                    "title": r["menuName"].as_str().unwrap_or(""),
                    "icon": r["icon"].as_str().unwrap_or(""),
                    "noCache": false
                }
            });
            if !children.is_empty() {
                if let Some(o) = node.as_object_mut() {
                    o.insert("children".into(), Value::Array(children));
                    o.insert("redirect".into(), json!("noRedirect"));
                }
            }
            out.push(node);
        }
        out
    }
    let routers = build(&visible, 0);
    json_ok(RuoYi::ok_data(Value::Array(routers)))
}

/// 校验旧口令（修改密码时使用）。
pub fn verify_old_password(state: &AppState, user_id: i64, old_pwd: &str) -> Result<(), ApiError> {
    let hash = state
        .db
        .query_one(
            "SELECT password FROM sys_user WHERE user_id = ?",
            &[json!(user_id)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["password"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    if !verify_password(old_pwd, &hash) {
        return Err(ApiError::new(500, "修改密码失败，旧密码错误"));
    }
    Ok(())
}

/// 口令强度策略：长度 8-64，且同时包含字母与数字。
pub fn validate_password(pwd: &str) -> Result<(), String> {
    let n = pwd.chars().count();
    if !(8..=64).contains(&n) {
        return Err("密码长度需为 8-64 个字符".into());
    }
    let has_letter = pwd.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = pwd.chars().any(|c| c.is_ascii_digit());
    if !(has_letter && has_digit) {
        return Err("密码需同时包含字母与数字".into());
    }
    Ok(())
}

fn rl_allow(state: &AppState, key: &str, max: usize, window_s: i64) -> bool {
    let now = now_ts();
    let mut map = state.login_rl.lock();
    let e = map.entry(key.to_string()).or_default();
    e.retain(|t| now - *t < window_s);
    if e.len() >= max {
        return false;
    }
    e.push(now);
    true
}

fn login_locked_secs(state: &AppState, username: &str) -> i64 {
    let now = now_ts();
    state
        .db
        .query_one(
            "SELECT locked_until AS lu FROM sys_login_lock WHERE user_name = ?",
            &[json!(username)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["lu"].as_i64())
        .map(|lu| (lu - now).max(0))
        .unwrap_or(0)
}

fn record_login_failure(state: &AppState, username: &str) -> i64 {
    let now = now_ts();
    let _ = state.db.execute(
        "INSERT INTO sys_login_lock (user_name, fail_count, locked_until, last_fail_at) VALUES (?, 1, 0, ?) ON CONFLICT (user_name) DO UPDATE SET fail_count = sys_login_lock.fail_count + 1, last_fail_at = EXCLUDED.last_fail_at",
        &[json!(username), json!(now)],
    );
    let cnt = state
        .db
        .query_i64(
            "SELECT fail_count FROM sys_login_lock WHERE user_name = ?",
            &[json!(username)],
        )
        .unwrap_or(0);
    if cnt >= 5 {
        let until = now + 900;
        let _ = state.db.execute(
            "UPDATE sys_login_lock SET locked_until = ?, fail_count = 0 WHERE user_name = ?",
            &[json!(until), json!(username)],
        );
        return 900;
    }
    0
}

fn clear_login_failures(state: &AppState, username: &str) {
    let _ = state.db.execute(
        "DELETE FROM sys_login_lock WHERE user_name = ?",
        &[json!(username)],
    );
}

/// 登录日志落库：IP 与浏览器/系统均随机伪造，避免暴露真实来源指纹。
fn log_login(state: &AppState, username: &str, status: &str, msg: &str) {
    let (browser, os) = random_client();
    let _ = state
        .db
        .insert_login_info(username, &random_ip(), &browser, &os, status, msg);
    if status == "0" {
        state.logs.push(
            "info",
            "auth",
            &format!(
                "用户 {username} 登录成功{}",
                if msg.is_empty() {
                    String::new()
                } else {
                    format!("（{msg}）")
                }
            ),
        );
    } else {
        state
            .logs
            .push("warn", "auth", &format!("用户 {username} 登录失败：{msg}"));
    }
}

fn fail_login(state: &AppState, username: &str, ip: &str, msg: &str) -> ApiError {
    let locked = record_login_failure(state, username);
    log_login(state, username, "1", msg);
    crate::audit::record(
        state,
        username,
        "login_fail",
        ip,
        json!({ "reason": msg, "locked": locked > 0 }),
    );
    if locked > 0 {
        ApiError::new(429, "登录失败次数过多，账号已锁定 15 分钟")
    } else {
        ApiError::new(500, msg)
    }
}
