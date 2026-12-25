//! 敏感配置静态加密（AES-256-GCM）与脱敏辅助。
//!
//! - 密钥来源：`RUOYI_SECRET_KEY`（推荐，生产必须配置）；未设置时回退为 `SHA-256(jwt_secret)`，保证单机可用。
//! - 存储格式：`enc:v1:<base64(nonce12)>:<base64(ciphertext)>`；非 `enc:v1:` 前缀按明文兼容处理（历史数据/测试数据）。
//! - 加密范围：运行期设置中的敏感键（api_key / secret / token / password 等）、LLM 通道 api_key、通知渠道配置中的敏感字段。

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::sha256_hex;
use serde_json::Value;

pub const PREFIX: &str = "enc:v1:";

fn derive_key(config: &AppConfig) -> [u8; 32] {
    let raw = std::env::var("RUOYI_SECRET_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| config.jwt_secret.clone());
    let h = sha256_hex(raw.as_bytes());
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    k
}

pub fn is_encrypted(s: &str) -> bool {
    s.starts_with(PREFIX)
}

pub fn encrypt(config: &AppConfig, plain: &str) -> String {
    if plain.is_empty() || is_encrypted(plain) {
        return plain.to_string();
    }
    let key = derive_key(config);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("aes key");
    // 12 字节随机 nonce：取自 uuid v4（OS CSPRNG）两段拼接，避免引入额外 rand 依赖
    let u1 = uuid::Uuid::new_v4();
    let u2 = uuid::Uuid::new_v4();
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[..8].copy_from_slice(&u1.as_bytes()[..8]);
    nonce_bytes[8..].copy_from_slice(&u2.as_bytes()[..4]);
    let nonce = Nonce::from_slice(&nonce_bytes);
    match cipher.encrypt(nonce, plain.as_bytes()) {
        Ok(ct) => {
            let b64 = base64::engine::general_purpose::STANDARD;
            format!("{PREFIX}{}:{}", b64.encode(nonce_bytes), b64.encode(ct))
        }
        Err(_) => plain.to_string(),
    }
}

pub fn decrypt(config: &AppConfig, stored: &str) -> String {
    if !is_encrypted(stored) {
        return stored.to_string();
    }
    let rest = &stored[PREFIX.len()..];
    let Some((n_b64, ct_b64)) = rest.split_once(':') else {
        return String::new();
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let (Ok(nonce_bytes), Ok(ct)) = (b64.decode(n_b64), b64.decode(ct_b64)) else {
        return String::new();
    };
    if nonce_bytes.len() != 12 {
        return String::new();
    }
    let key = derive_key(config);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("aes key");
    let nonce = Nonce::from_slice(&nonce_bytes);
    match cipher.decrypt(nonce, ct.as_slice()) {
        Ok(pt) => String::from_utf8(pt).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// 判断配置键是否属于敏感键（命中即加密落库 / 返回脱敏）。
pub fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "api_key",
        "apikey",
        "secret",
        "token",
        "password",
        "passwd",
        "access_key",
        "secret_key",
        "private_key",
        "cookie",
        "authorization",
        "credential",
    ]
    .iter()
    .any(|p| k.contains(p))
}

pub fn is_masked(s: &str) -> bool {
    s.starts_with("******")
}

/// 脱敏展示：空值原样返回；非空返回 `******` + 末 4 位（长度不足 4 则纯星号）。
pub fn mask_secret(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 4 {
        "******".to_string()
    } else {
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("******{tail}")
    }
}

/// 递归加密 JSON 对象中键名敏感的字符串字段；返回是否发生了加密。
pub fn encrypt_json_secrets(config: &AppConfig, v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                let nv = match val {
                    Value::String(s) if is_sensitive_key(k) && !s.is_empty() && !is_masked(s) => {
                        Value::String(encrypt(config, s))
                    }
                    Value::Object(_) | Value::Array(_) => encrypt_json_secrets(config, val),
                    other => other.clone(),
                };
                out.insert(k.clone(), nv);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|x| encrypt_json_secrets(config, x))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// 递归解密 JSON 对象中键名敏感的字符串字段。
pub fn decrypt_json_secrets(config: &AppConfig, v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                let nv = match val {
                    Value::String(s) if is_sensitive_key(k) && is_encrypted(s) => {
                        Value::String(decrypt(config, s))
                    }
                    Value::Object(_) | Value::Array(_) => decrypt_json_secrets(config, val),
                    other => other.clone(),
                };
                out.insert(k.clone(), nv);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|x| decrypt_json_secrets(config, x))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// 递归脱敏 JSON 对象中键名敏感的字符串字段（用于接口返回）。
pub fn mask_json_secrets(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                let nv = match val {
                    Value::String(s) if is_sensitive_key(k) && !s.is_empty() => {
                        Value::String(mask_secret(s))
                    }
                    Value::Object(_) | Value::Array(_) => mask_json_secrets(val),
                    other => other.clone(),
                };
                out.insert(k.clone(), nv);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(mask_json_secrets).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> AppConfig {
        AppConfig {
            jwt_secret: "unit-test-secret".into(),
            ..Default::default()
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let c = cfg();
        let enc = encrypt(&c, "sk-abc123456");
        assert!(is_encrypted(&enc));
        assert_ne!(enc, "sk-abc123456");
        assert_eq!(decrypt(&c, &enc), "sk-abc123456");
        // 明文兼容
        assert_eq!(decrypt(&c, "plain-key"), "plain-key");
        // 空值不加密
        assert_eq!(encrypt(&c, ""), "");
        // 篡改密文不返回垃圾
        let mut bad = enc.clone();
        bad.push('A');
        assert!(decrypt(&c, &bad).is_empty());
    }

    #[test]
    fn mask_and_json_secrets() {
        assert_eq!(mask_secret("sk-1234567890"), "******7890");
        assert_eq!(mask_secret("abc"), "******");
        assert!(is_masked("******7890"));
        let c = cfg();
        let v = serde_json::json!({"botToken": "tg-secret-token", "chatId": "12345", "url": "https://x"});
        let enc = encrypt_json_secrets(&c, &v);
        assert!(enc["botToken"].as_str().unwrap().starts_with(PREFIX));
        assert_eq!(enc["chatId"], "12345");
        let dec = decrypt_json_secrets(&c, &enc);
        assert_eq!(dec["botToken"], "tg-secret-token");
        let masked = mask_json_secrets(&dec);
        assert!(masked["botToken"].as_str().unwrap().starts_with("******"));
        assert_eq!(masked["chatId"], "12345");
    }
}
