//! 认证与鉴权：JWT（HS512）+ 会话存储 + 权限标识校验 + 认证中间件。

use crate::state::AppState;
use axum::extract::{Request, State};
use axum::http::header::AUTHORIZATION;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ruoyi_core::crypto::{JwtClaims, jwt_decode};
use ruoyi_core::response::ApiError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// 当前登录用户（由认证中间件注入请求扩展）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrentUser {
    pub user_id: i64,
    pub user_name: String,
    pub nick_name: String,
    pub dept_id: i64,
    pub dept_name: String,
    pub token_id: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub admin: bool,
}

impl CurrentUser {
    /// 权限判断：管理员或 `*:*:*` 放行一切；否则精确匹配或通配匹配（如 `business:*:*`）。
    pub fn has_perm(&self, perm: &str) -> bool {
        if self.admin || self.permissions.iter().any(|p| p == "*:*:*") {
            return true;
        }
        self.permissions
            .iter()
            .any(|p| p == perm || perm_match(p, perm))
    }
}

/// 支持 `*` 通配的权限匹配（如 `business:task:*` 匹配 `business:task:list`）。
pub fn perm_match(pattern: &str, perm: &str) -> bool {
    let p: Vec<&str> = pattern.split(':').collect();
    let q: Vec<&str> = perm.split(':').collect();
    if p.len() != q.len() {
        return false;
    }
    p.iter().zip(q.iter()).all(|(a, b)| *a == "*" || a == b)
}

/// 权限校验辅助：无权限返回 403 业务错误。
pub fn require(user: &CurrentUser, perm: &str) -> Result<(), ApiError> {
    if user.has_perm(perm) {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!(
            "没有权限，请联系管理员授权：{perm}"
        )))
    }
}

/// 从请求头提取 Bearer Token。
pub fn bearer_token(req: &Request) -> Option<String> {
    let raw = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let token = raw.strip_prefix("Bearer ").unwrap_or(raw).trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// 根据 token 解析并加载当前用户（支持 JWT 会话与 `rypat_` API Token 两种凭证）。
pub fn resolve_user(state: &AppState, token: &str) -> Result<(CurrentUser, JwtClaims), ApiError> {
    if token.starts_with("rypat_") {
        return resolve_api_token(state, token);
    }
    let Some(claims) = jwt_decode(token, state.config.jwt_secret.as_bytes()) else {
        return Err(ApiError::unauthorized("令牌已过期或验证失败，请重新登录"));
    };
    let Some(session) = state.tokens.get(&claims.login_user_key) else {
        return Err(ApiError::unauthorized("登录状态已过期，请重新登录"));
    };
    let roles = state
        .db
        .list_user_role_keys(session.user_id)
        .unwrap_or_default();
    let permissions = state
        .db
        .list_user_permissions(session.user_id)
        .unwrap_or_default();
    let admin = state.db.user_is_admin(session.user_id).unwrap_or(false);
    let user = CurrentUser {
        user_id: session.user_id,
        user_name: session.user_name,
        nick_name: session.nick_name,
        dept_id: session.dept_id,
        dept_name: session.dept_name,
        token_id: session.token_id,
        roles,
        permissions,
        admin,
    };
    Ok((user, claims))
}

/// 解析 `rypat_` API Token：sha256 匹配未吊销/未过期记录，加载用户与权限并更新 last_used_at。
fn resolve_api_token(state: &AppState, token: &str) -> Result<(CurrentUser, JwtClaims), ApiError> {
    let hash = ruoyi_core::crypto::sha256_hex(token.as_bytes());
    let now = ruoyi_core::time::now_ts();
    let Some(tok) = state
        .db
        .query_one("SELECT token_id AS id, user_id AS userId, expires_at AS expiresAt FROM sys_api_token WHERE token_hash = ? AND revoked = 0", &[serde_json::json!(hash)])
        .ok()
        .flatten()
    else {
        return Err(ApiError::unauthorized("API Token 无效或已吊销"));
    };
    let exp = tok["expiresAt"].as_i64().unwrap_or(0);
    if exp > 0 && exp <= now {
        return Err(ApiError::unauthorized("API Token 已过期"));
    }
    let token_id = tok["id"].as_i64().unwrap_or(0);
    let user_id = tok["userId"].as_i64().unwrap_or(0);
    let Some(u) = state
        .db
        .query_one(
            "SELECT u.user_id AS userId, u.user_name AS userName, u.nick_name AS nickName, u.dept_id AS deptId, COALESCE(d.dept_name,'') AS deptName FROM sys_user u LEFT JOIN sys_dept d ON d.dept_id = u.dept_id WHERE u.user_id = ? AND u.status = '0'",
            &[serde_json::json!(user_id)],
        )
        .ok()
        .flatten()
    else {
        return Err(ApiError::unauthorized("API Token 对应用户不存在或已停用"));
    };
    let _ = state.db.execute(
        "UPDATE sys_api_token SET last_used_at = ? WHERE token_id = ?",
        &[serde_json::json!(now), serde_json::json!(token_id)],
    );
    let roles = state.db.list_user_role_keys(user_id).unwrap_or_default();
    let permissions = state.db.list_user_permissions(user_id).unwrap_or_default();
    let admin = state.db.user_is_admin(user_id).unwrap_or(false);
    let user_name = u["userName"].as_str().unwrap_or("").to_string();
    let user = CurrentUser {
        user_id,
        user_name: user_name.clone(),
        nick_name: u["nickName"].as_str().unwrap_or("").to_string(),
        dept_id: u["deptId"].as_i64().unwrap_or(0),
        dept_name: u["deptName"].as_str().unwrap_or("").to_string(),
        token_id: format!("pat-{token_id}"),
        roles,
        permissions,
        admin,
    };
    let claims = JwtClaims {
        sub: user_name,
        login_user_key: format!("pat-{token_id}"),
        iat: now,
        exp: exp.max(now + 3600),
    };
    Ok((user, claims))
}

/// 认证中间件：校验 `Authorization: Bearer <token>` 并把 [`CurrentUser`] 注入请求扩展。
pub async fn auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    state
        .counters
        .requests
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let Some(token) = bearer_token(&req) else {
        return ApiError::unauthorized("认证失败，无法访问系统资源").into_response();
    };
    match resolve_user(&state, &token) {
        Ok((user, _claims)) => {
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        Err(e) => e.into_response(),
    }
}

/// 校验权限集合是否覆盖（供测试使用）。
pub fn missing_perms(user: &CurrentUser, required: &[&str]) -> Vec<String> {
    let set: HashSet<&str> = required.iter().copied().collect();
    set.into_iter()
        .filter(|p| !user.has_perm(p))
        .map(|p| p.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_wildcards_work() {
        assert!(perm_match("business:task:*", "business:task:list"));
        assert!(perm_match("*:*:*", "anything:at:all"));
        assert!(!perm_match("business:task:*", "business:asset:list"));
        let user = CurrentUser {
            user_id: 2,
            user_name: "ry".into(),
            nick_name: "若依".into(),
            dept_id: 105,
            dept_name: "测试部门".into(),
            token_id: "t".into(),
            roles: vec!["common".into()],
            permissions: vec!["business:task:list".into(), "business:task:*".into()],
            admin: false,
        };
        assert!(user.has_perm("business:task:list"));
        assert!(user.has_perm("business:task:run"));
        assert!(!user.has_perm("system:user:add"));
        assert!(require(&user, "system:user:add").is_err());
    }
}
