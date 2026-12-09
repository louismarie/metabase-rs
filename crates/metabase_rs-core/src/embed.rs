use crate::error::QueryError;
use crate::security::{
    constant_time_eq, hmac_sha256, validate_json_nesting_depth, MAX_JSON_NESTING_DEPTH,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64_STD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes as RFC 4648 base64url without padding (`=`), used by JWT segments.
pub fn base64url_encode(input: &[u8]) -> String {
    encode_base64_with_alphabet(input, BASE64URL_ALPHABET, false)
}

/// Encode bytes as standard RFC 4648 base64 with `=` padding (e.g. binary XLSX alert attachments).
pub fn base64_encode(input: &[u8]) -> String {
    encode_base64_with_alphabet(input, BASE64_STD_ALPHABET, true)
}

fn encode_base64_with_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input.get(i).copied().unwrap_or(0);
        let b1 = input.get(i + 1).copied();
        let b2 = input.get(i + 2).copied();

        let idx0 = usize::from(b0 >> 2);
        let idx1 = usize::from(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4));
        if let Some(&c) = alphabet.get(idx0) {
            out.push(char::from(c));
        }
        if let Some(&c) = alphabet.get(idx1) {
            out.push(char::from(c));
        }

        if let Some(v1) = b1 {
            let idx2 = usize::from(((v1 & 0x0f) << 2) | (b2.unwrap_or(0) >> 6));
            if let Some(&c) = alphabet.get(idx2) {
                out.push(char::from(c));
            }
        } else if pad {
            out.push('=');
        }

        if let Some(v2) = b2 {
            let idx3 = usize::from(v2 & 0x3f);
            if let Some(&c) = alphabet.get(idx3) {
                out.push(char::from(c));
            }
        } else if pad {
            out.push('=');
        }

        i += 3;
    }
    out
}

fn decode_base64url_byte(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decode RFC 4648 base64url without padding. Rejects whitespace, padding characters,
/// invalid lengths (`len % 4 == 1`), and non-zero trailing canonical bits.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, QueryError> {
    let bytes = input.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return Err(QueryError::Unauthorized(
            "invalid base64url segment length".to_string(),
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let v0 = bytes
            .get(i)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        let v1 = bytes
            .get(i + 1)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        let v2 = bytes
            .get(i + 2)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        let v3 = bytes
            .get(i + 3)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;

        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
        i += 4;
    }

    if rem == 2 {
        let v0 = bytes
            .get(i)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        let v1 = bytes
            .get(i + 1)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        if (v1 & 0x0f) != 0 {
            return Err(QueryError::Unauthorized(
                "non-canonical base64url trailing bits".to_string(),
            ));
        }
        out.push((v0 << 2) | (v1 >> 4));
    } else if rem == 3 {
        let v0 = bytes
            .get(i)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        let v1 = bytes
            .get(i + 1)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        let v2 = bytes
            .get(i + 2)
            .and_then(|&b| decode_base64url_byte(b))
            .ok_or_else(|| QueryError::Unauthorized("invalid base64url character".to_string()))?;
        if (v2 & 0x03) != 0 {
            return Err(QueryError::Unauthorized(
                "non-canonical base64url trailing bits".to_string(),
            ));
        }
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
    }

    Ok(out)
}

/// Target resource inside a Metabase static embedding JWT payload:
/// `{ "dashboard": id }` or `{ "card": id }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmbedResource {
    Dashboard(i64),
    Card(i64),
}

impl EmbedResource {
    pub fn id(self) -> i64 {
        match self {
            Self::Dashboard(id) | Self::Card(id) => id,
        }
    }

    pub fn kind_name(self) -> &'static str {
        match self {
            Self::Dashboard(_) => "dashboard",
            Self::Card(_) => "card",
        }
    }
}

/// Metabase-compatible HS256 static embedding JWT payload.
///
/// Format:
/// ```json
/// {
///   "resource": { "dashboard": 1 },
///   "params": { "tenant_id": 42 },
///   "exp": 1735689600
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedTokenClaims {
    pub resource: EmbedResource,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    /// Optional catalog user ID signed inside the JWT so underlying RBAC & row/field sandboxing
    /// is enforced alongside locked JWT parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<i64>,
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Sign an `EmbedTokenClaims` payload into a compact HS256 JWT (`header.payload.signature`).
pub fn sign_embed_token(claims: &EmbedTokenClaims, secret: &str) -> Result<String, QueryError> {
    if secret.trim().is_empty() {
        return Err(QueryError::Unauthorized(
            "embedding signing secret cannot be empty".to_string(),
        ));
    }
    if claims.resource.id() <= 0 {
        return Err(QueryError::Forbidden(
            "embed resource ID must be a positive integer".to_string(),
        ));
    }

    let header_json = r#"{"alg":"HS256","typ":"JWT"}"#;
    let payload_bytes =
        serde_json::to_vec(claims).map_err(|e| QueryError::Serialization(e.to_string()))?;

    let header_b64 = base64url_encode(header_json.as_bytes());
    let payload_b64 = base64url_encode(&payload_bytes);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let mac = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    let sig_b64 = base64url_encode(&mac);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verify an HS256 static embedding JWT using constant-time HMAC-SHA256 verification.
///
/// Strictly enforces:
/// - Compact 3-part JWT structure
/// - Header `"alg"` MUST be `"HS256"` (`alg: "none"`, `RS256`, `HS384`, missing `alg`, etc. rejected with 401)
/// - Constant-time HMAC-SHA256 signature verification
/// - Strict expiration check (`now_unix < claims.exp`)
/// - Positive resource ID
pub fn verify_embed_token(
    token: &str,
    secret: &str,
    now_unix: i64,
) -> Result<EmbedTokenClaims, QueryError> {
    if secret.trim().is_empty() {
        return Err(QueryError::Unauthorized(
            "embedding signing secret is not configured".to_string(),
        ));
    }
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(QueryError::Unauthorized("missing embed JWT".to_string()));
    }

    let mut parts = trimmed.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(QueryError::Unauthorized(
            "malformed JWT: expected 3 dot-separated segments".to_string(),
        ));
    };
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(QueryError::Unauthorized(
            "malformed JWT: invalid segment structure".to_string(),
        ));
    }

    let header_bytes = base64url_decode(header_b64)?;
    validate_json_nesting_depth(&header_bytes, 8)?;
    let header_val: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| QueryError::Unauthorized("malformed JWT header JSON".to_string()))?;
    let header_obj = header_val
        .as_object()
        .ok_or_else(|| QueryError::Unauthorized("JWT header must be a JSON object".to_string()))?;

    let alg = header_obj.get("alg").and_then(Value::as_str).unwrap_or("");
    if alg != "HS256" {
        return Err(QueryError::Unauthorized(format!(
            "unsupported JWT algorithm '{alg}': only HS256 is permitted"
        )));
    }
    if let Some(typ) = header_obj.get("typ").and_then(Value::as_str) {
        if !typ.eq_ignore_ascii_case("JWT") {
            return Err(QueryError::Unauthorized(format!(
                "unsupported JWT typ '{typ}'"
            )));
        }
    }

    let provided_sig = base64url_decode(sig_b64)?;
    if provided_sig.len() != 32 {
        return Err(QueryError::Unauthorized(
            "invalid JWT signature length".to_string(),
        ));
    }

    let signing_input = format!("{header_b64}.{payload_b64}");
    let expected_sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    if !constant_time_eq(&expected_sig, &provided_sig) {
        return Err(QueryError::Unauthorized(
            "invalid JWT signature".to_string(),
        ));
    }

    let payload_bytes = base64url_decode(payload_b64)?;
    validate_json_nesting_depth(&payload_bytes, MAX_JSON_NESTING_DEPTH)?;
    let payload_val: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| QueryError::Unauthorized("malformed JWT payload JSON".to_string()))?;

    // Reject payloads that define BOTH dashboard and card in `resource` (ambiguous scope).
    if let Some(res_obj) = payload_val.get("resource").and_then(Value::as_object) {
        if res_obj.len() != 1 {
            return Err(QueryError::Forbidden(
                "JWT resource must specify exactly one dashboard or card id".to_string(),
            ));
        }
    } else {
        return Err(QueryError::Forbidden(
            "JWT payload missing 'resource' object".to_string(),
        ));
    }

    let claims: EmbedTokenClaims = serde_json::from_value(payload_val)
        .map_err(|e| QueryError::Unauthorized(format!("invalid JWT claims: {e}")))?;

    if now_unix >= claims.exp {
        return Err(QueryError::Unauthorized(
            "embed JWT has expired".to_string(),
        ));
    }
    if claims.resource.id() <= 0 {
        return Err(QueryError::Forbidden(
            "JWT resource ID must be a positive integer".to_string(),
        ));
    }

    Ok(claims)
}

/// Verify an HS256 JWT and enforce that it matches an exact expected resource (`Dashboard(id)` or `Card(id)`).
pub fn verify_embed_token_for_resource(
    token: &str,
    secret: &str,
    expected: EmbedResource,
    now_unix: i64,
) -> Result<EmbedTokenClaims, QueryError> {
    let claims = verify_embed_token(token, secret, now_unix)?;
    if claims.resource != expected {
        return Err(QueryError::Forbidden(format!(
            "embed JWT resource mismatch: token grants {} {}, requested {} {}",
            claims.resource.kind_name(),
            claims.resource.id(),
            expected.kind_name(),
            expected.id()
        )));
    }
    Ok(claims)
}

/// Verify an HS256 JWT and require that its resource is a `Dashboard(id)`.
pub fn verify_embed_token_for_dashboard(
    token: &str,
    secret: &str,
    now_unix: i64,
) -> Result<(i64, EmbedTokenClaims), QueryError> {
    let claims = verify_embed_token(token, secret, now_unix)?;
    match claims.resource {
        EmbedResource::Dashboard(id) => Ok((id, claims)),
        EmbedResource::Card(card_id) => Err(QueryError::Forbidden(format!(
            "embed JWT is scoped to card {card_id}, not a dashboard"
        ))),
    }
}

/// Verify an HS256 JWT and require that its resource is a `Card(id)`.
pub fn verify_embed_token_for_card(
    token: &str,
    secret: &str,
    now_unix: i64,
) -> Result<(i64, EmbedTokenClaims), QueryError> {
    let claims = verify_embed_token(token, secret, now_unix)?;
    match claims.resource {
        EmbedResource::Card(id) => Ok((id, claims)),
        EmbedResource::Dashboard(dash_id) => Err(QueryError::Forbidden(format!(
            "embed JWT is scoped to dashboard {dash_id}, not a standalone card"
        ))),
    }
}

/// Parse an unlocked HTTP query-string parameter value into a typed JSON `Value`
/// (preserving numeric, boolean, comma-free strings, or JSON array syntax safely).
pub fn parse_embed_query_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::String(String::new());
    }
    if (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with('{') && trimmed.ends_with('}'))
    {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            return v;
        }
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        // Keep leading-zero strings (e.g. postal codes "00123") as text.
        if trimmed == i.to_string() {
            return Value::Number(i.into());
        }
    }
    Value::String(trimmed.to_string())
}

/// Merge signed locked JWT parameters with HTTP query-string parameters.
///
/// **CRITICAL SECURITY INVARIANT:**
/// Any parameter key locked inside the signed JWT (`locked_params`) MUST NEVER be overridden
/// by HTTP query-string parameters. If `query_params` contains any key matching a locked key
/// (exact or ASCII case-insensitive), this function rejects the request with `QueryError::Forbidden`.
/// Defense-in-depth: locked parameters are also written last into the returned map.
pub fn resolve_embed_params(
    locked_params: &BTreeMap<String, Value>,
    query_params: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Value>, QueryError> {
    let locked_lower: BTreeMap<String, String> = locked_params
        .keys()
        .map(|k| (k.trim().to_ascii_lowercase(), k.clone()))
        .collect();

    let mut merged = BTreeMap::new();
    for (k, raw_v) in query_params {
        let norm = k.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        if let Some(locked_key) = locked_lower.get(&norm) {
            return Err(QueryError::Forbidden(format!(
                "locked embed parameter '{locked_key}' cannot be overridden via HTTP query parameters"
            )));
        }
        // Ignore internal embed display/export query controls if passed.
        if matches!(
            norm.as_str(),
            "bordered" | "titled" | "theme" | "hide_download_button"
        ) {
            continue;
        }
        merged.insert(k.clone(), parse_embed_query_value(raw_v));
    }

    // Defense-in-depth: locked JWT parameters always take absolute precedence.
    for (k, v) in locked_params {
        merged.insert(k.clone(), v.clone());
    }
    Ok(merged)
}

/// Convert a merged parameter map into Metabase-compatible parameter objects (`id`, `slug`, `name`, `value`).
pub fn embed_params_to_supplied_list(params: &BTreeMap<String, Value>) -> Vec<Value> {
    params
        .iter()
        .map(|(k, v)| {
            json!({
                "id": k,
                "slug": k,
                "name": k,
                "value": v,
            })
        })
        .collect()
}
