//! TOTP（RFC 6238，HMAC-SHA1，6 位，30 秒步长）与 Base32，用于 MFA 第二因子。

use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for b in data {
        buffer = (buffer << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for ch in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let up = ch.to_ascii_uppercase();
        let idx = ALPHABET.iter().position(|&a| a as char == up)? as u32;
        buffer = (buffer << 5) | idx;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// 生成 160 位随机 Base32 密钥。
pub fn generate_secret() -> String {
    let mut bytes = Vec::with_capacity(20);
    while bytes.len() < 20 {
        let u = uuid::Uuid::new_v4();
        bytes.extend_from_slice(u.as_bytes());
    }
    bytes.truncate(20);
    base32_encode(&bytes)
}

pub fn totp_code(secret_b32: &str, time_step: u64, digits: u32) -> Option<String> {
    let key = base32_decode(secret_b32)?;
    let mut mac = HmacSha1::new_from_slice(&key).ok()?;
    mac.update(&time_step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let modulo = 10u32.pow(digits);
    Some(format!(
        "{:0width$}",
        binary % modulo,
        width = digits as usize
    ))
}

/// 校验 6 位验证码，允许前后各 1 个时间步（±30s 时钟漂移）。
pub fn verify_totp(secret_b32: &str, code: &str) -> bool {
    let code = code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let step = chrono::Utc::now().timestamp().max(0) as u64 / 30;
    for delta in [-1i64, 0, 1] {
        let s = (step as i64 + delta).max(0) as u64;
        if let Some(expected) = totp_code(secret_b32, s, 6) {
            if crate::crypto::constant_time_eq(expected.as_bytes(), code.as_bytes()) {
                return true;
            }
        }
    }
    false
}

pub fn otpauth_url(issuer: &str, account: &str, secret_b32: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30",
        issuer, account, secret_b32, issuer
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip_and_totp_verify() {
        let secret = generate_secret();
        let decoded = base32_decode(&secret).unwrap();
        assert_eq!(decoded.len(), 20);
        assert_eq!(base32_encode(&decoded), secret);
        let step = chrono::Utc::now().timestamp() as u64 / 30;
        let code = totp_code(&secret, step, 6).unwrap();
        assert_eq!(code.len(), 6);
        assert!(verify_totp(&secret, &code));
        assert!(!verify_totp(&secret, "000000"));
    }
}
