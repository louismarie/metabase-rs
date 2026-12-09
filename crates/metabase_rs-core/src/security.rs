use crate::error::QueryError;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 10_000;
const SALT_LEN: usize = 16;
const DERIVED_LEN: usize = 32;
pub const MAX_JSON_NESTING_DEPTH: usize = 32;

// Fixed dummy hash used to equalize login timing when a user email does not exist or is disabled.
const DUMMY_PBKDF2_SALT: [u8; SALT_LEN] = [
    0x4d, 0x65, 0x74, 0x61, 0x62, 0x61, 0x73, 0x65, 0x52, 0x73, 0x44, 0x75, 0x6d, 0x6d, 0x79, 0x21,
];

static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

// Standard FIPS 180-4 SHA-256 round constants.
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Clone)]
struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            h: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let b = i * 4;
            *slot = u32::from_be_bytes([block[b], block[b + 1], block[b + 2], block[b + 3]]);
        }
        for i in 16..64 {
            let w15 = w[i - 15];
            let w2 = w[i - 2];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            Self::compress(&mut self.h, block);
        }
        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut pad = [0u8; 64];
        pad[0] = 0x80;
        let pad_len = if self.buf_len < 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        // Feed padding in at most two stack slices (zero heap allocation).
        if pad_len <= 64 {
            if let Some(slice) = pad.get(..pad_len) {
                self.update(slice);
            }
        } else {
            self.update(&pad);
            let zeros = [0u8; 64];
            if let Some(slice) = zeros.get(..pad_len - 64) {
                self.update(slice);
            }
        }
        self.update(&bit_len.to_be_bytes());

        let mut out = [0u8; 32];
        for (idx, word) in self.h.iter().enumerate() {
            let bytes = word.to_be_bytes();
            if let Some(slice) = out.get_mut(idx * 4..idx * 4 + 4) {
                slice.copy_from_slice(&bytes);
            }
        }
        out
    }
}

/// Compute SHA-256 digest of `data`. Pure Rust, zero `unsafe`, zero heap allocation.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = Sha256State::new();
    state.update(data);
    state.finalize()
}

fn hmac_midstates(key: &[u8]) -> (Sha256State, Sha256State) {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else if let Some(prefix) = key_block.get_mut(..key.len()) {
        prefix.copy_from_slice(key);
    }

    let mut i_pad = [0u8; 64];
    let mut o_pad = [0u8; 64];
    for i in 0..64 {
        i_pad[i] = key_block[i] ^ 0x36;
        o_pad[i] = key_block[i] ^ 0x5c;
    }

    let mut i_state = Sha256State::new();
    i_state.update(&i_pad);
    let mut o_state = Sha256State::new();
    o_state.update(&o_pad);
    (i_state, o_state)
}

/// Compute RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let (mut i_state, mut o_state) = hmac_midstates(key);
    i_state.update(msg);
    let inner = i_state.finalize();
    o_state.update(&inner);
    o_state.finalize()
}

/// Derive a 32-byte key using RFC 2898 PBKDF2-HMAC-SHA256 with precomputed HMAC midstates.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; DERIVED_LEN] {
    let iters = iterations.max(1);
    let (i_base, o_base) = hmac_midstates(password);

    let mut i_first = i_base.clone();
    i_first.update(salt);
    i_first.update(&1u32.to_be_bytes());
    let inner = i_first.finalize();
    let mut o_first = o_base.clone();
    o_first.update(&inner);
    let mut u = o_first.finalize();
    let mut dk = u;

    for _ in 1..iters {
        let mut i_st = i_base.clone();
        i_st.update(&u);
        let inner_hash = i_st.finalize();
        let mut o_st = o_base.clone();
        o_st.update(&inner_hash);
        u = o_st.finalize();
        for i in 0..DERIVED_LEN {
            dk[i] ^= u[i];
        }
    }
    dk
}

/// Constant-time byte-slice equality check.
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

/// Fill `buf` with cryptographically strong random bytes from `/dev/urandom` (with a SHA-256
/// entropy-mixed fallback on platforms without `/dev/urandom`).
pub fn fill_random_bytes(buf: &mut [u8]) {
    if let Ok(mut file) = File::open("/dev/urandom") {
        if file.read_exact(buf).is_ok() {
            return;
        }
    }
    // Fallback entropy mixer if /dev/urandom is unavailable.
    let mut offset = 0usize;
    while offset < buf.len() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let ctr = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let mut seed = Vec::with_capacity(32);
        seed.extend_from_slice(&nanos.to_le_bytes());
        seed.extend_from_slice(&ctr.to_le_bytes());
        seed.extend_from_slice(&pid.to_le_bytes());
        let block = sha256(&seed);
        let take = (buf.len() - offset).min(block.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(offset..offset + take), block.get(..take)) {
            dst.copy_from_slice(src);
        }
        offset += take;
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let chunk = hex.get(i..i + 2)?;
        let val = u8::from_str_radix(chunk, 16).ok()?;
        out.push(val);
        i += 2;
    }
    Some(out)
}

/// Hash a plaintext password with a fresh 16-byte random salt using PBKDF2-HMAC-SHA256.
pub fn hash_password(password: &str) -> Result<String, QueryError> {
    hash_password_with_iterations(password, DEFAULT_PBKDF2_ITERATIONS)
}

pub fn hash_password_with_iterations(
    password: &str,
    iterations: u32,
) -> Result<String, QueryError> {
    if password.is_empty() {
        return Err(QueryError::Unauthorized(
            "password cannot be empty".to_string(),
        ));
    }
    let mut salt = [0u8; SALT_LEN];
    fill_random_bytes(&mut salt);
    let derived = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
    Ok(format!(
        "pbkdf2_sha256${iterations}${}${}",
        hex_encode(&salt),
        hex_encode(&derived)
    ))
}

/// Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash string.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let Some(algo) = parts.next() else {
        return false;
    };
    if algo != "pbkdf2_sha256" {
        return false;
    }
    let Some(iters_str) = parts.next() else {
        return false;
    };
    let Some(salt_hex) = parts.next() else {
        return false;
    };
    let Some(hash_hex) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let Ok(iterations) = iters_str.parse::<u32>() else {
        return false;
    };
    let Some(salt) = hex_decode(salt_hex) else {
        return false;
    };
    let Some(expected) = hex_decode(hash_hex) else {
        return false;
    };
    let actual = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
    constant_time_eq(&actual, &expected)
}

/// Run a full-cost PBKDF2-HMAC-SHA256 derivation against a dummy salt to prevent timing-based
/// user account enumeration when an email is unknown or disabled.
pub fn dummy_password_verify(password: &str) {
    let actual = pbkdf2_hmac_sha256(
        password.as_bytes(),
        &DUMMY_PBKDF2_SALT,
        DEFAULT_PBKDF2_ITERATIONS,
    );
    let _ = constant_time_eq(&actual, &[0u8; DERIVED_LEN]);
}

/// Generate a 256-bit cryptographically random session token (hex-encoded).
pub fn generate_session_token() -> String {
    let mut raw = [0u8; 32];
    fill_random_bytes(&mut raw);
    hex_encode(&raw)
}

/// Hash a session token with SHA-256 so raw bearer tokens are never persisted in storage.
pub fn hash_session_token(token: &str) -> String {
    let digest = sha256(token.trim().as_bytes());
    hex_encode(&digest)
}

/// Verify a session token against its stored SHA-256 hex digest in constant time.
pub fn verify_session_token_hash(token: &str, stored_hash_hex: &str) -> bool {
    let actual = sha256(token.trim().as_bytes());
    let Some(expected) = hex_decode(stored_hash_hex) else {
        return false;
    };
    constant_time_eq(&actual, &expected)
}

/// Neutralize spreadsheet formula injection (CSV / Excel / LibreOffice Calc) on string cells.
/// Any text beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` is prefixed with a leading single
/// quote (`'`) so spreadsheet engines treat it strictly as literal text.
pub fn sanitize_spreadsheet_cell(value: &str) -> Cow<'_, str> {
    let Some(first) = value.chars().next() else {
        return Cow::Borrowed(value);
    };
    if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') {
        let mut out = String::with_capacity(value.len() + 1);
        out.push('\'');
        out.push_str(value);
        Cow::Owned(out)
    } else {
        Cow::Borrowed(value)
    }
}

/// Verify that a raw JSON payload does not exceed `max_depth` nested objects/arrays before passing
/// it to `serde_json`, defending against deeply nested JSON DoS payloads.
pub fn validate_json_nesting_depth(body: &[u8], max_depth: usize) -> Result<(), QueryError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for &b in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(QueryError::InvalidMbql(format!(
                        "JSON nesting depth exceeds maximum limit of {max_depth}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Static analysis result of a native SQL query for RBAC & safety enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSqlAnalysis {
    pub tables: BTreeSet<String>,
    pub is_write_or_ddl: bool,
    pub has_multiple_statements: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    QuotedIdent(String),
    Punct(char),
}

fn tokenize_sql(sql: &str) -> Vec<SqlToken> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars.get(i).copied().unwrap_or('\0');
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        // Line comment: -- ...
        if ch == '-' && chars.get(i + 1) == Some(&'-') {
            i += 2;
            while i < chars.len() && chars.get(i) != Some(&'\n') {
                i += 1;
            }
            continue;
        }
        // Block comment: /* ... */
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < chars.len() {
                if chars.get(i) == Some(&'*') && chars.get(i + 1) == Some(&'/') {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = chars.len();
            }
            continue;
        }
        // PostgreSQL dollar-quoted string literal: $$...$$ or $tag$...$tag$
        if ch == '$' {
            let mut tag_end = i + 1;
            while tag_end < chars.len() {
                let c = chars.get(tag_end).copied().unwrap_or('\0');
                if c == '$' {
                    break;
                }
                if c.is_ascii_alphanumeric() || c == '_' {
                    tag_end += 1;
                } else {
                    tag_end = chars.len();
                    break;
                }
            }
            if tag_end < chars.len() && chars.get(tag_end) == Some(&'$') {
                let tag: Vec<char> = chars.get(i..=tag_end).unwrap_or(&[]).to_vec();
                let tag_len = tag.len();
                i = tag_end + 1;
                let mut found_end = false;
                while i + tag_len <= chars.len() {
                    if chars.get(i..i + tag_len) == Some(tag.as_slice()) {
                        i += tag_len;
                        found_end = true;
                        break;
                    }
                    i += 1;
                }
                if !found_end {
                    i = chars.len();
                }
                continue;
            }
        }
        // Single-quoted string literal: skip contents completely.
        if ch == '\'' {
            i += 1;
            while i < chars.len() {
                if chars.get(i) == Some(&'\'') {
                    if chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Double-quoted or backtick-quoted identifier.
        if ch == '"' || ch == '`' {
            let quote = ch;
            i += 1;
            let mut ident = String::new();
            while i < chars.len() {
                let c = chars.get(i).copied().unwrap_or('\0');
                if c == quote {
                    if chars.get(i + 1) == Some(&quote) {
                        ident.push(quote);
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    ident.push(c);
                    i += 1;
                }
            }
            tokens.push(SqlToken::QuotedIdent(ident));
            continue;
        }
        // Bracket-quoted identifier [table]
        if ch == '[' {
            i += 1;
            let mut ident = String::new();
            while i < chars.len() && chars.get(i) != Some(&']') {
                if let Some(c) = chars.get(i) {
                    ident.push(*c);
                }
                i += 1;
            }
            if chars.get(i) == Some(&']') {
                i += 1;
            }
            tokens.push(SqlToken::QuotedIdent(ident));
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            let mut word = String::new();
            while i < chars.len() {
                let c = chars.get(i).copied().unwrap_or('\0');
                if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                    word.push(c);
                    i += 1;
                } else {
                    break;
                }
            }
            tokens.push(SqlToken::Word(word));
            continue;
        }
        tokens.push(SqlToken::Punct(ch));
        i += 1;
    }

    tokens
}

fn token_ident(tok: &SqlToken) -> Option<&str> {
    match tok {
        SqlToken::Word(s) | SqlToken::QuotedIdent(s) => Some(s.as_str()),
        SqlToken::Punct(_) => None,
    }
}

fn is_keyword(tok: &SqlToken, kw: &str) -> bool {
    matches!(tok, SqlToken::Word(w) if w.eq_ignore_ascii_case(kw))
}

/// Return the set of lowercased identifier tokens (both bare words and quoted identifiers)
/// appearing in a SQL query, ignoring string literals and comments.
pub fn extract_sql_identifiers(sql: &str) -> BTreeSet<String> {
    tokenize_sql(sql)
        .into_iter()
        .filter_map(|tok| match tok {
            SqlToken::Word(w) | SqlToken::QuotedIdent(w) => Some(w.to_ascii_lowercase()),
            SqlToken::Punct(_) => None,
        })
        .collect()
}

/// Analyze a compiled native SQL statement to extract referenced physical tables and detect
/// DDL/DML writes or stacked multi-statement payloads.
pub fn analyze_native_sql(sql: &str) -> NativeSqlAnalysis {
    let tokens = tokenize_sql(sql);
    let mut tables = BTreeSet::new();
    let mut cte_names = BTreeSet::new();
    let mut is_write_or_ddl = false;
    let mut has_multiple_statements = false;

    // Check for multi-statement (semicolon followed by any further token).
    for (idx, tok) in tokens.iter().enumerate() {
        if *tok == SqlToken::Punct(';') && idx + 1 < tokens.len() {
            has_multiple_statements = true;
        }
        if let SqlToken::Word(w) = tok {
            let upper = w.to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "INSERT"
                    | "UPDATE"
                    | "DELETE"
                    | "REPLACE"
                    | "MERGE"
                    | "DROP"
                    | "ALTER"
                    | "CREATE"
                    | "ATTACH"
                    | "DETACH"
                    | "PRAGMA"
                    | "VACUUM"
                    | "REINDEX"
                    | "TRUNCATE"
                    | "GRANT"
                    | "REVOKE"
                    | "COPY"
                    | "DO"
                    | "CALL"
                    | "EXECUTE"
                    | "PREPARE"
                    | "DEALLOCATE"
                    | "SET"
                    | "RESET"
                    | "LOCK"
                    | "CLUSTER"
                    | "REFRESH"
                    | "ANALYZE"
                    | "COMMENT"
                    | "SECURITY"
                    | "LOAD"
                    | "LISTEN"
                    | "NOTIFY"
                    | "DISCARD"
                    | "IMPORT"
                    | "REASSIGN"
            ) {
                is_write_or_ddl = true;
            }
        }
    }

    // Collect CTE names declared in `WITH [RECURSIVE] cte_name AS (...)`.
    let mut i = 0usize;
    while i < tokens.len() {
        if let Some(tok) = tokens.get(i) {
            if is_keyword(tok, "WITH") {
                i += 1;
                if tokens.get(i).is_some_and(|t| is_keyword(t, "RECURSIVE")) {
                    i += 1;
                }
                while let Some(name) = tokens.get(i).and_then(token_ident) {
                    cte_names.insert(name.to_ascii_lowercase());
                    i += 1;
                    // Skip optional column list: cte(a, b)
                    if tokens.get(i) == Some(&SqlToken::Punct('(')) {
                        let mut depth = 0usize;
                        while i < tokens.len() {
                            if tokens.get(i) == Some(&SqlToken::Punct('(')) {
                                depth += 1;
                            } else if tokens.get(i) == Some(&SqlToken::Punct(')')) {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            i += 1;
                        }
                    }
                    if tokens.get(i).is_some_and(|t| is_keyword(t, "AS")) {
                        i += 1;
                    }
                    if tokens.get(i) == Some(&SqlToken::Punct('(')) {
                        let mut depth = 0usize;
                        while i < tokens.len() {
                            if tokens.get(i) == Some(&SqlToken::Punct('(')) {
                                depth += 1;
                            } else if tokens.get(i) == Some(&SqlToken::Punct(')')) {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            i += 1;
                        }
                    }
                    if tokens.get(i) == Some(&SqlToken::Punct(',')) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                continue;
            }
        }
        i += 1;
    }

    // Extract table names after FROM, JOIN, INTO, UPDATE.
    let mut idx = 0usize;
    while idx < tokens.len() {
        let Some(tok) = tokens.get(idx) else {
            break;
        };
        if is_keyword(tok, "FROM")
            || is_keyword(tok, "JOIN")
            || is_keyword(tok, "INTO")
            || is_keyword(tok, "UPDATE")
        {
            let is_from = is_keyword(tok, "FROM");
            idx += 1;
            while let Some(next) = tokens.get(idx) {
                if *next == SqlToken::Punct('(') {
                    // Subquery in FROM/JOIN — inner FROM will be visited by main loop.
                    break;
                }
                if let Some(mut name) = token_ident(next).map(ToString::to_string) {
                    // Handle schema.table qualification (e.g. main.orders -> orders)
                    if tokens.get(idx + 1) == Some(&SqlToken::Punct('.')) {
                        if let Some(tbl) = tokens.get(idx + 2).and_then(token_ident) {
                            name = tbl.to_string();
                            idx += 2;
                        }
                    }
                    let lower = name.to_ascii_lowercase();
                    if !cte_names.contains(&lower)
                        && !matches!(
                            lower.as_str(),
                            "select" | "where" | "group" | "order" | "limit" | "lateral" | "only"
                        )
                    {
                        tables.insert(name);
                    }
                    idx += 1;
                } else {
                    break;
                }

                if !is_from {
                    break;
                }

                // Skip optional alias: [AS] alias (including quoted aliases)
                if tokens.get(idx).is_some_and(|t| is_keyword(t, "AS")) {
                    idx += 2;
                } else if matches!(tokens.get(idx), Some(SqlToken::QuotedIdent(_))) {
                    idx += 1;
                } else if let Some(SqlToken::Word(w)) = tokens.get(idx) {
                    let upper = w.to_ascii_uppercase();
                    if !matches!(
                        upper.as_str(),
                        "WHERE"
                            | "JOIN"
                            | "LEFT"
                            | "RIGHT"
                            | "INNER"
                            | "OUTER"
                            | "FULL"
                            | "CROSS"
                            | "GROUP"
                            | "ORDER"
                            | "HAVING"
                            | "LIMIT"
                            | "UNION"
                            | "EXCEPT"
                            | "INTERSECT"
                            | "ON"
                    ) {
                        idx += 1;
                    }
                }

                // Handle comma-separated tables in FROM a, b
                if tokens.get(idx) == Some(&SqlToken::Punct(',')) {
                    idx += 1;
                } else {
                    break;
                }
            }
            continue;
        }
        idx += 1;
    }

    NativeSqlAnalysis {
        tables,
        is_write_or_ddl,
        has_multiple_statements,
    }
}

/// Recursively redact sensitive credential keys (`password`, `token`, `secret`, `session`,
/// `cookie`, `authorization`, `api_key`, `credential`, `passwd`, `private_key`) from any audit
/// log JSON detail payload so plaintext passwords or session tokens are NEVER persisted.
pub fn sanitize_audit_detail(detail: &serde_json::Value) -> serde_json::Value {
    sanitize_audit_detail_inner(detail, 0)
}

fn sanitize_audit_detail_inner(val: &serde_json::Value, depth: usize) -> serde_json::Value {
    if depth >= 16 {
        return serde_json::Value::String("[TRUNCATED]".to_string());
    }
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_audit_key(k) {
                    out.insert(
                        k.clone(),
                        serde_json::Value::String("[REDACTED]".to_string()),
                    );
                } else {
                    out.insert(k.clone(), sanitize_audit_detail_inner(v, depth + 1));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|item| sanitize_audit_detail_inner(item, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn is_sensitive_audit_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("session")
        || lower.contains("cookie")
        || lower.contains("authorization")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("credential")
        || lower.contains("private_key")
}
