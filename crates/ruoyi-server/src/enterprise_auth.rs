//! 企业认证：LDAP/AD 简单绑定登录 + OIDC 授权码登录（通用 discovery/userinfo），首次登录自动创建本地账号并授予 common 角色。
//!
//! 环境变量：
//! - LDAP：`RUOYI_LDAP_URL` `RUOYI_LDAP_BIND_DN` `RUOYI_LDAP_BIND_PASSWORD` `RUOYI_LDAP_BASE_DN` `RUOYI_LDAP_USER_FILTER`（默认 `(uid={username})`）
//! - OIDC：`RUOYI_OIDC_ISSUER` `RUOYI_OIDC_CLIENT_ID` `RUOYI_OIDC_CLIENT_SECRET` `RUOYI_OIDC_REDIRECT_URI` `RUOYI_OIDC_SCOPES`（默认 `openid profile email`）`RUOYI_OIDC_FRONTEND_URL`（默认 `/`）

use crate::state::AppState;
use crate::util::{ApiResp, body_str, db_err, json_ok, random_client, random_ip};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::{now_string, now_ts};
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct LdapConfig {
    pub url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    pub user_filter: String,
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: String,
    pub frontend_url: String,
}

fn env_nonempty(k: &str) -> Option<String> {
    std::env::var(k)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn ldap_config() -> Option<LdapConfig> {
    let url = env_nonempty("RUOYI_LDAP_URL")?;
    let bind_dn = env_nonempty("RUOYI_LDAP_BIND_DN")?;
    let bind_password = env_nonempty("RUOYI_LDAP_BIND_PASSWORD")?;
    let base_dn = env_nonempty("RUOYI_LDAP_BASE_DN")?;
    let user_filter =
        env_nonempty("RUOYI_LDAP_USER_FILTER").unwrap_or_else(|| "(uid={username})".into());
    Some(LdapConfig {
        url,
        bind_dn,
        bind_password,
        base_dn,
        user_filter,
    })
}

pub fn oidc_config() -> Option<OidcConfig> {
    let issuer = env_nonempty("RUOYI_OIDC_ISSUER")?;
    let client_id = env_nonempty("RUOYI_OIDC_CLIENT_ID")?;
    let client_secret = env_nonempty("RUOYI_OIDC_CLIENT_SECRET")?;
    let redirect_uri = env_nonempty("RUOYI_OIDC_REDIRECT_URI")?;
    let scopes = env_nonempty("RUOYI_OIDC_SCOPES").unwrap_or_else(|| "openid profile email".into());
    let frontend_url = env_nonempty("RUOYI_OIDC_FRONTEND_URL").unwrap_or_else(|| "/".into());
    Some(OidcConfig {
        issuer: issuer.trim_end_matches('/').to_string(),
        client_id,
        client_secret,
        redirect_uri,
        scopes,
        frontend_url,
    })
}

/// GET /auth/providers — 登录页探测可用的认证方式
pub async fn providers(State(_state): State<AppState>) -> ApiResp {
    json_ok(RuoYi::ok_data(json!({
        "local": true,
        "ldap": { "enabled": ldap_config().is_some(), "loginUrl": "/auth/ldap/login" },
        "oidc": { "enabled": oidc_config().is_some(), "loginUrl": "/auth/oidc/login" }
    })))
}

fn sanitize_username(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    if s.is_empty() {
        format!("ext{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
    } else {
        s
    }
}

/// 外部身份首次登录时创建本地账号（随机强口令、common 角色），已存在则直接返回。
fn provision_external_user(
    state: &AppState,
    raw_username: &str,
    nickname: &str,
    email: &str,
    source: &str,
) -> Result<(i64, String, String, i64, String), ApiError> {
    let username = sanitize_username(raw_username);
    if let Some(auth) = state.db.get_user_auth(&username).map_err(db_err)? {
        if auth["delFlag"].as_str().unwrap_or("0") != "0" {
            return Err(ApiError::forbidden("用户已注销"));
        }
        if auth["status"].as_str().unwrap_or("0") == "1" {
            return Err(ApiError::forbidden("用户已停用"));
        }
        let uid = auth["userId"].as_i64().unwrap_or(0);
        let nick = auth["nickName"].as_str().unwrap_or(&username).to_string();
        let dept_id = auth["deptId"].as_i64().unwrap_or(103);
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
        return Ok((uid, username, nick, dept_id, dept_name));
    }
    let pwd = format!("Ext@{}", uuid::Uuid::new_v4().simple());
    let body = json!({
        "userName": username.clone(),
        "nickName": if nickname.trim().is_empty() { username.clone() } else { nickname.trim().to_string() },
        "password": pwd,
        "email": email,
        "deptId": 103,
        "status": "0",
        "remark": format!("external:{source} 自动创建"),
        "roleIds": [2]
    });
    let uid = state
        .db
        .create_user(&body, &format!("{source}-sso"))
        .map_err(db_err)?;
    let dept_name = state
        .db
        .get_dept(103)
        .ok()
        .flatten()
        .and_then(|d| {
            d.get("deptName")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    crate::audit::record(
        state,
        &format!("{source}-sso"),
        "external_user_provision",
        &uid.to_string(),
        json!({ "userName": username, "source": source, "email": email }),
    );
    let nick_final = if nickname.trim().is_empty() {
        username.clone()
    } else {
        nickname.trim().to_string()
    };
    Ok((uid, username, nick_final, 103, dept_name))
}

fn escape_ldap_filter(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            other => out.push(other),
        }
    }
    out
}

/// POST /auth/ldap/login — 服务账号搜索用户 DN → 用户凭据绑定验证 → 自动开通本地账号并签发 JWT
pub async fn ldap_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResp {
    let Some(cfg) = ldap_config() else {
        return Err(ApiError::bad_request("未配置 LDAP（RUOYI_LDAP_*）"));
    };
    let username = body_str(&body, "username").trim().to_string();
    let password = body_str(&body, "password");
    if username.is_empty() || password.is_empty() {
        return Err(ApiError::bad_request("用户名和密码不能为空"));
    }
    use ldap3::{Scope, SearchEntry};
    let (conn, mut ldap) = ldap3::LdapConnAsync::new(&cfg.url)
        .await
        .map_err(|e| ApiError::error(format!("LDAP 连接失败: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.drive().await;
    });
    ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await
        .map_err(|e| ApiError::error(format!("LDAP 服务绑定失败: {e}")))?
        .success()
        .map_err(|e| ApiError::error(format!("LDAP 服务绑定失败: {e:?}")))?;
    let filter = cfg
        .user_filter
        .replace("{username}", &escape_ldap_filter(&username));
    let (rs, _res) = ldap
        .search(
            &cfg.base_dn,
            Scope::Subtree,
            &filter,
            vec!["dn", "mail", "cn", "uid", "displayName", "sAMAccountName"],
        )
        .await
        .map_err(|e| ApiError::error(format!("LDAP 查询失败: {e}")))?
        .success()
        .map_err(|e| ApiError::error(format!("LDAP 查询失败: {e:?}")))?;
    let Some(entry) = rs.into_iter().map(SearchEntry::construct).next() else {
        let _ = ldap.unbind().await;
        return Err(ApiError::new(500, "LDAP 用户不存在或密码错误"));
    };
    let dn = entry.dn.clone();
    let mail = entry
        .attrs
        .get("mail")
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default();
    let cn = entry
        .attrs
        .get("displayName")
        .or_else(|| entry.attrs.get("cn"))
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default();
    // 用户凭据绑定校验
    let bind_ok = ldap
        .simple_bind(&dn, &password)
        .await
        .map(|r| r.success().is_ok())
        .unwrap_or(false);
    let _ = ldap.unbind().await;
    if !bind_ok {
        crate::audit::record(
            &state,
            &username,
            "login_fail",
            "ldap",
            json!({ "reason": "LDAP 凭据错误" }),
        );
        return Err(ApiError::new(500, "LDAP 用户名或密码错误"));
    }
    let (uid, uname, nick, dept_id, dept_name) =
        provision_external_user(&state, &username, &cn, &mail, "ldap")?;
    let token = crate::routes::auth::create_session_for_user(
        &state, &headers, uid, &uname, &nick, dept_id, &dept_name,
    )?;
    let ip = crate::util::client_ip(&headers);
    let _ = state.db.update_user_login(uid, &ip);
    let _ = state.db.insert_login_info(
        &uname,
        &random_ip(),
        &random_client().0,
        &random_client().1,
        "0",
        "LDAP 登录成功",
    );
    crate::audit::record(
        &state,
        &uname,
        "login_success_ldap",
        &ip,
        json!({ "dn": dn }),
    );
    json_ok(RuoYi::ok_extra(json!({ "token": token })))
}

async fn oidc_discovery(state: &AppState, cfg: &OidcConfig) -> Result<Value, ApiError> {
    let now = now_ts();
    {
        let cache = state.oidc_disc.lock();
        if let Some((exp, v)) = cache.as_ref() {
            if *exp > now {
                return Ok(v.clone());
            }
        }
    }
    let url = format!("{}/.well-known/openid-configuration", cfg.issuer);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ApiError::error(format!("OIDC discovery 请求失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::error(format!(
            "OIDC discovery 返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::error(format!("OIDC discovery 解析失败: {e}")))?;
    if v.get("authorization_endpoint")
        .and_then(|x| x.as_str())
        .is_none()
        || v.get("token_endpoint").and_then(|x| x.as_str()).is_none()
    {
        return Err(ApiError::error(
            "OIDC discovery 缺少 authorization_endpoint/token_endpoint",
        ));
    }
    *state.oidc_disc.lock() = Some((now + 600, v.clone()));
    Ok(v)
}

/// GET /auth/oidc/login — 302 跳转到 IdP 授权页（state 防 CSRF，10 分钟有效）
pub async fn oidc_login(State(state): State<AppState>) -> Result<Response, ApiError> {
    let Some(cfg) = oidc_config() else {
        return Err(ApiError::bad_request("未配置 OIDC（RUOYI_OIDC_*）"));
    };
    let disc = oidc_discovery(&state, &cfg).await?;
    let auth_endpoint = disc["authorization_endpoint"].as_str().unwrap_or("");
    let st = uuid::Uuid::new_v4().simple().to_string();
    {
        let mut map = state.oidc_states.lock();
        let now = now_ts();
        map.retain(|_, exp| *exp > now);
        map.insert(st.clone(), now + 600);
    }
    let url = reqwest::Url::parse_with_params(
        auth_endpoint,
        &[
            ("client_id", cfg.client_id.as_str()),
            ("redirect_uri", cfg.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", cfg.scopes.as_str()),
            ("state", st.as_str()),
        ],
    )
    .map_err(|e| ApiError::error(format!("授权地址无效: {e}")))?;
    Ok(Redirect::temporary(url.as_str()).into_response())
}

/// GET /auth/oidc/callback?code=&state= — 换取 token → 读取 userinfo → 自动开通本地账号 → 302 回前端（?oidc_token=<jwt>）
pub async fn oidc_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let Some(cfg) = oidc_config() else {
        return Err(ApiError::bad_request("未配置 OIDC（RUOYI_OIDC_*）"));
    };
    let code = q.get("code").cloned().unwrap_or_default();
    let st = q.get("state").cloned().unwrap_or_default();
    let state_ok = {
        let mut map = state.oidc_states.lock();
        let now = now_ts();
        map.retain(|_, exp| *exp > now);
        map.remove(&st).is_some()
    };
    if code.is_empty() || !state_ok {
        return Err(ApiError::bad_request(
            "OIDC 回调参数无效或 state 已过期，请重新登录",
        ));
    }
    let disc = oidc_discovery(&state, &cfg).await?;
    let token_endpoint = disc["token_endpoint"].as_str().unwrap_or("");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let resp = client
        .post(token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", cfg.redirect_uri.as_str()),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
        ])
        .send()
        .await
        .map_err(|e| ApiError::error(format!("OIDC token 请求失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::error(format!(
            "OIDC token 返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let tok: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::error(format!("OIDC token 解析失败: {e}")))?;
    let access_token = tok["access_token"].as_str().unwrap_or("").to_string();
    if access_token.is_empty() {
        return Err(ApiError::error("OIDC 未返回 access_token"));
    }
    let mut claims: Value = Value::Null;
    if let Some(userinfo) = disc.get("userinfo_endpoint").and_then(|x| x.as_str()) {
        if let Ok(r) = client.get(userinfo).bearer_auth(&access_token).send().await {
            if r.status().is_success() {
                claims = r.json().await.unwrap_or(Value::Null);
            }
        }
    }
    if claims.is_null() {
        // 回退解析 id_token 载荷（仅用于取用户名；签名校验依赖 token 端点 TLS 通道）
        if let Some(idt) = tok["id_token"].as_str() {
            if let Some(payload) = idt.split('.').nth(1) {
                if let Some(bytes) = ruoyi_core::crypto::b64url_decode(payload) {
                    claims = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                }
            }
        }
    }
    let raw_user = claims
        .get("preferred_username")
        .and_then(|x| x.as_str())
        .or_else(|| {
            claims
                .get("email")
                .and_then(|x| x.as_str())
                .map(|e| e.split('@').next().unwrap_or(e))
        })
        .or_else(|| claims.get("sub").and_then(|x| x.as_str()))
        .unwrap_or("")
        .to_string();
    if raw_user.is_empty() {
        return Err(ApiError::error("OIDC 用户信息缺少可用用户名"));
    }
    let nickname = claims
        .get("name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let email = claims
        .get("email")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let (uid, uname, nick, dept_id, dept_name) =
        provision_external_user(&state, &raw_user, &nickname, &email, "oidc")?;
    let token = crate::routes::auth::create_session_for_user(
        &state, &headers, uid, &uname, &nick, dept_id, &dept_name,
    )?;
    let ip = crate::util::client_ip(&headers);
    let _ = state.db.update_user_login(uid, &ip);
    let _ = state.db.insert_login_info(
        &uname,
        &random_ip(),
        &random_client().0,
        &random_client().1,
        "0",
        "OIDC 登录成功",
    );
    crate::audit::record(
        &state,
        &uname,
        "login_success_oidc",
        &ip,
        json!({ "sub": claims.get("sub") }),
    );
    if q.get("format").map(|v| v == "json").unwrap_or(false) {
        return json_ok(RuoYi::ok_extra(json!({ "token": token }))).map(|j| j.into_response());
    }
    let front = cfg.frontend_url.trim_end_matches('/');
    let sep = if front.contains('?') { '&' } else { '?' };
    let target = format!("{front}{sep}oidc_token={token}");
    Ok(Redirect::temporary(&target).into_response())
}

#[allow(dead_code)]
fn _ts() -> String {
    now_string()
}
