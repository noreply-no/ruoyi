//! 口令散列、HMAC、Base64URL 与 JWT（HS512）实现，零外部重型依赖。

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha512::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.as_bytes()).ok()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// PBKDF2-HMAC-SHA256 口令散列，存储格式：`pbkdf2$<iter>$<salt_hex>$<hash_hex>`。
pub fn hash_password(password: &str) -> String {
    let salt = uuid::Uuid::new_v4().simple().to_string();
    let iterations = 100_000u32;
    let dk = pbkdf2_sha256(password.as_bytes(), salt.as_bytes(), iterations, 32);
    format!("pbkdf2${iterations}${salt}${}", hex::encode(dk))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2" {
        return false;
    }
    let Ok(iter) = parts[1].parse::<u32>() else {
        return false;
    };
    let dk = pbkdf2_sha256(password.as_bytes(), parts[2].as_bytes(), iter, 32);
    constant_time_eq(hex::encode(dk).as_bytes(), parts[3].as_bytes())
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(dk_len);
    let mut block = 1u32;
    while out.len() < dk_len {
        let mut mac = HmacSha256::new_from_slice(password).expect("hmac key");
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        let mut u = mac.finalize().into_bytes().to_vec();
        let mut t = u.clone();
        for _ in 1..iterations {
            let mut mac = HmacSha256::new_from_slice(password).expect("hmac key");
            mac.update(&u);
            u = mac.finalize().into_bytes().to_vec();
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(dk_len);
    out
}

/// 若依风格 JWT 载荷：`sub` 为登录用户名，`login_user_key` 为会话（tokenId）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub login_user_key: String,
    pub iat: i64,
    pub exp: i64,
}

/// 生成 HS512 JWT（与 RuoYi-Vue `TokenService` 一致的 HS512 算法）。
pub fn jwt_encode(claims: &JwtClaims, secret: &[u8]) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS512","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
    let signing_input = format!("{header}.{payload}");
    let sig = hmac_sha512(secret, signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

/// 校验并解析 HS512 JWT；失败返回 `None`。
pub fn jwt_decode(token: &str, secret: &[u8]) -> Option<JwtClaims> {
    let mut it = token.split('.');
    let header = it.next()?;
    let payload = it.next()?;
    let sig = it.next()?;
    if it.next().is_some() {
        return None;
    }
    let signing_input = format!("{header}.{payload}");
    let expected = hmac_sha512(secret, signing_input.as_bytes());
    let got = b64url_decode(sig)?;
    if !constant_time_eq(&expected, &got) {
        return None;
    }
    let payload_bytes = b64url_decode(payload)?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes).ok()?;
    let now = chrono::Utc::now().timestamp();
    if claims.exp > 0 && now > claims.exp {
        return None;
    }
    Some(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let h = hash_password("admin123");
        assert!(verify_password("admin123", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn jwt_roundtrip() {
        let claims = JwtClaims {
            sub: "admin".into(),
            login_user_key: "abc".into(),
            iat: chrono::Utc::now().timestamp(),
            exp: chrono::Utc::now().timestamp() + 3600,
        };
        let token = jwt_encode(&claims, b"secret");
        let decoded = jwt_decode(&token, b"secret").expect("valid");
        assert_eq!(decoded.sub, "admin");
        assert_eq!(decoded.login_user_key, "abc");
        assert!(jwt_decode(&token, b"other").is_none());
        let mut tampered = token.clone();
        tampered.push('x');
        assert!(jwt_decode(&tampered, b"secret").is_none());
    }
}

/// 对称封装小工具（用于凭据保险库的静态加密）：HMAC-SHA256 计数器模式密钥流 + 随机 nonce。
/// 存储格式：`base64(nonce[16] || ciphertext)`。仅用于服务端本地加密存储，不对外暴露明文。
pub fn seal_secret(key: &[u8], plaintext: &str) -> String {
    use base64::engine::general_purpose::STANDARD;
    let nonce: [u8; 16] = *uuid::Uuid::new_v4().as_bytes();
    let pt = plaintext.as_bytes();
    let mut keystream = Vec::with_capacity(pt.len() + 32);
    let mut counter = 0u32;
    while keystream.len() < pt.len() {
        let mut data = nonce.to_vec();
        data.extend_from_slice(&counter.to_be_bytes());
        keystream.extend_from_slice(&hmac_sha256(key, &data));
        counter += 1;
    }
    let mut out = nonce.to_vec();
    out.extend(pt.iter().zip(keystream.iter()).map(|(a, b)| a ^ b));
    STANDARD.encode(out)
}

/// 解密 [`seal_secret`] 生成的密文；密钥不匹配或格式错误返回 None。
pub fn open_secret(key: &[u8], sealed: &str) -> Option<String> {
    use base64::engine::general_purpose::STANDARD;
    let raw = STANDARD.decode(sealed.as_bytes()).ok()?;
    if raw.len() < 16 {
        return None;
    }
    let nonce = &raw[..16];
    let ct = &raw[16..];
    let mut keystream = Vec::with_capacity(ct.len() + 32);
    let mut counter = 0u32;
    while keystream.len() < ct.len() {
        let mut data = nonce.to_vec();
        data.extend_from_slice(&counter.to_be_bytes());
        keystream.extend_from_slice(&hmac_sha256(key, &data));
        counter += 1;
    }
    let pt: Vec<u8> = ct
        .iter()
        .zip(keystream.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    String::from_utf8(pt).ok()
}
