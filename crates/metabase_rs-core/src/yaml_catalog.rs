use crate::alerts::{
    redact_webhook_url, AlertAttachmentFormat, AlertChannelType, AlertConditionType, AnomalyMethod,
    CreateAlertInput, GoalComparison,
};
use crate::catalog::{
    AddDashcardInput, CardRecord, Catalog, CreateCardInput, CreateDashboardInput, ParameterMapping,
};
use crate::error::QueryError;
use crate::postgres_driver::PostgresConfig;
use crate::sandbox::TableSandboxPolicy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Number, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_YAML_DEPTH: usize = 64;

// -----------------------------------------------------------------------------
// Pure-Rust Deterministic YAML 1.2 Emitter & Parser for serde_json::Value
// (zero external dependencies, zero unsafe, zero panics)
// -----------------------------------------------------------------------------

/// Serialize any `serde_json::Value` into canonical, deterministic, human-readable YAML
/// (sorted object keys via `BTreeMap`, 2-space indentation, lossless scalar quoting).
pub fn value_to_yaml(val: &Value) -> String {
    let mut out = String::new();
    emit_yaml_root(val, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn emit_yaml_root(val: &Value, out: &mut String) {
    match val {
        Value::Object(map) if !map.is_empty() => emit_yaml_map(map, 0, out),
        Value::Array(arr) if !arr.is_empty() => emit_yaml_seq(arr, 0, out),
        other => emit_yaml_scalar(other, out),
    }
}

fn push_indent(indent: usize, out: &mut String) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn emit_yaml_map(map: &Map<String, Value>, indent: usize, out: &mut String) {
    let sorted: BTreeMap<&String, &Value> = map.iter().collect();
    for (idx, (k, v)) in sorted.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            push_indent(indent, out);
        }
        emit_yaml_key(k, out);
        out.push(':');
        match v {
            Value::Object(child) if !child.is_empty() => {
                out.push('\n');
                push_indent(indent + 2, out);
                emit_yaml_map(child, indent + 2, out);
            }
            Value::Array(arr) if !arr.is_empty() => {
                out.push('\n');
                push_indent(indent + 2, out);
                emit_yaml_seq(arr, indent + 2, out);
            }
            other => {
                out.push(' ');
                emit_yaml_scalar(other, out);
            }
        }
    }
}

fn emit_yaml_seq(arr: &[Value], indent: usize, out: &mut String) {
    for (idx, item) in arr.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            push_indent(indent, out);
        }
        match item {
            Value::Object(map) if !map.is_empty() => {
                out.push_str("- ");
                emit_yaml_map(map, indent + 2, out);
            }
            Value::Array(sub) if !sub.is_empty() => {
                out.push_str("- ");
                emit_yaml_seq(sub, indent + 2, out);
            }
            other => {
                out.push_str("- ");
                emit_yaml_scalar(other, out);
            }
        }
    }
}

fn emit_yaml_key(key: &str, out: &mut String) {
    if is_safe_plain_key(key) {
        out.push_str(key);
    } else {
        emit_yaml_quoted_string(key, out);
    }
}

fn is_safe_plain_key(s: &str) -> bool {
    if s.is_empty() || is_yaml_reserved_word(s) || looks_like_yaml_number(s) {
        return false;
    }
    let Some(first) = s.chars().next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn emit_yaml_scalar(val: &Value, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::Array(_) => out.push_str("[]"),
        Value::Object(_) => out.push_str("{}"),
        Value::String(s) => {
            if is_safe_plain_scalar(s) {
                out.push_str(s);
            } else {
                emit_yaml_quoted_string(s, out);
            }
        }
    }
}

fn is_yaml_reserved_word(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "null"
            | "~"
            | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | ".nan"
            | ".inf"
            | "-.inf"
            | "+.inf"
    )
}

fn looks_like_yaml_number(s: &str) -> bool {
    s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok()
        || s.starts_with("0x")
        || s.starts_with("0X")
        || s.starts_with("0o")
        || s.starts_with("0O")
}

fn is_safe_plain_scalar(s: &str) -> bool {
    if s.is_empty() || s.trim() != s {
        return false;
    }
    if is_yaml_reserved_word(s) || looks_like_yaml_number(s) {
        return false;
    }
    let Some(first) = s.chars().next() else {
        return false;
    };
    if matches!(
        first,
        '-' | '?'
            | ':'
            | ','
            | '['
            | ']'
            | '{'
            | '}'
            | '#'
            | '&'
            | '*'
            | '!'
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
            | '@'
            | '`'
            | ' '
            | '\t'
    ) {
        return false;
    }
    if s.contains(": ")
        || s.contains(" #")
        || s.ends_with(':')
        || s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\n' | '\r' | '\t' | '"' | '\'' | '\\' | '[' | ']' | '{' | '}' | ',' | '#'
                )
        })
    {
        return false;
    }
    true
}

fn emit_yaml_quoted_string(s: &str, out: &mut String) {
    // JSON double-quoted strings are 100% valid YAML 1.2 double-quoted scalars.
    match serde_json::to_string(s) {
        Ok(q) => out.push_str(&q),
        Err(_) => {
            out.push('"');
            out.push_str(s);
            out.push('"');
        }
    }
}

#[derive(Debug, Clone)]
struct YamlLine {
    indent: usize,
    text: String,
}

/// Parse deterministic YAML (produced by `value_to_yaml` or hand-authored GitOps YAML files)
/// into a `serde_json::Value`.
pub fn yaml_to_value(input: &str) -> Result<Value, QueryError> {
    let mut lines: Vec<YamlLine> = Vec::new();
    for raw_line in input.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = stripped.bytes().take_while(|&b| b == b' ').count();
        let rest = stripped.get(indent..).unwrap_or("").trim_end().to_string();
        if !rest.is_empty() {
            lines.push(YamlLine { indent, text: rest });
        }
    }
    if lines.is_empty() {
        return Ok(Value::Null);
    }
    let mut idx = 0usize;
    let first_indent = lines.first().map(|l| l.indent).unwrap_or(0);
    parse_yaml_block(&lines, &mut idx, first_indent, 0)
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0
                    || bytes
                        .get(i.saturating_sub(1))
                        .is_some_and(|&p| p == b' ' || p == b'\t') =>
                {
                    return line.get(..i).unwrap_or(line);
                }
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn parse_yaml_block(
    lines: &[YamlLine],
    idx: &mut usize,
    min_indent: usize,
    depth: usize,
) -> Result<Value, QueryError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(QueryError::Serialization(
            "YAML nesting depth exceeds maximum limit".to_string(),
        ));
    }
    let Some(cur) = lines.get(*idx) else {
        return Ok(Value::Null);
    };
    if cur.text == "-" || cur.text.starts_with("- ") {
        parse_yaml_sequence(lines, idx, cur.indent, depth)
    } else if split_yaml_key_value(&cur.text).is_some() {
        parse_yaml_mapping(lines, idx, cur.indent, depth)
    } else if cur.indent >= min_indent {
        let text = cur.text.clone();
        *idx += 1;
        parse_yaml_scalar(&text)
    } else {
        Ok(Value::Null)
    }
}

fn parse_yaml_sequence(
    lines: &[YamlLine],
    idx: &mut usize,
    seq_indent: usize,
    depth: usize,
) -> Result<Value, QueryError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(QueryError::Serialization(
            "YAML nesting depth exceeds maximum limit".to_string(),
        ));
    }
    let mut items = Vec::new();
    while let Some(line) = lines.get(*idx) {
        if line.indent != seq_indent || !(line.text == "-" || line.text.starts_with("- ")) {
            break;
        }
        let after_dash = line.text.strip_prefix('-').unwrap_or("").trim_start();
        let dash_content_indent = line.indent + (line.text.len() - after_dash.len());

        if after_dash.is_empty() {
            *idx += 1;
            if let Some(next) = lines.get(*idx) {
                if next.indent > seq_indent {
                    let val = parse_yaml_block(lines, idx, next.indent, depth + 1)?;
                    items.push(val);
                } else {
                    items.push(Value::Null);
                }
            } else {
                items.push(Value::Null);
            }
        } else if after_dash == "-" || after_dash.starts_with("- ") {
            // Nested inline sequence item: `- - item`
            // Synthesize virtual sub-lines for this nested sequence element.
            let mut sub_lines = vec![YamlLine {
                indent: dash_content_indent,
                text: after_dash.to_string(),
            }];
            *idx += 1;
            while let Some(next) = lines.get(*idx) {
                if next.indent >= dash_content_indent {
                    sub_lines.push(next.clone());
                    *idx += 1;
                } else {
                    break;
                }
            }
            let mut sub_idx = 0usize;
            let val =
                parse_yaml_sequence(&sub_lines, &mut sub_idx, dash_content_indent, depth + 1)?;
            items.push(val);
        } else if split_yaml_key_value(after_dash).is_some() {
            // Inline mapping start inside a sequence item: `- key: value`
            let mut sub_lines = vec![YamlLine {
                indent: dash_content_indent,
                text: after_dash.to_string(),
            }];
            *idx += 1;
            while let Some(next) = lines.get(*idx) {
                if next.indent >= dash_content_indent {
                    sub_lines.push(next.clone());
                    *idx += 1;
                } else {
                    break;
                }
            }
            let mut sub_idx = 0usize;
            let val = parse_yaml_mapping(&sub_lines, &mut sub_idx, dash_content_indent, depth + 1)?;
            items.push(val);
        } else {
            let val = parse_yaml_scalar(after_dash)?;
            *idx += 1;
            items.push(val);
        }
    }
    Ok(Value::Array(items))
}

fn parse_yaml_mapping(
    lines: &[YamlLine],
    idx: &mut usize,
    map_indent: usize,
    depth: usize,
) -> Result<Value, QueryError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(QueryError::Serialization(
            "YAML nesting depth exceeds maximum limit".to_string(),
        ));
    }
    let mut map = Map::new();
    while let Some(line) = lines.get(*idx) {
        if line.indent != map_indent {
            break;
        }
        let Some((raw_key, raw_val)) = split_yaml_key_value(&line.text) else {
            break;
        };
        let key = parse_yaml_key(raw_key)?;
        let trimmed_val = raw_val.trim();
        *idx += 1;

        let value = if trimmed_val.is_empty() {
            if let Some(next) = lines.get(*idx) {
                if next.indent > map_indent {
                    parse_yaml_block(lines, idx, next.indent, depth + 1)?
                } else {
                    Value::Null
                }
            } else {
                Value::Null
            }
        } else if trimmed_val == "|"
            || trimmed_val == "|-"
            || trimmed_val == ">"
            || trimmed_val == ">-"
        {
            let folded = trimmed_val.starts_with('>');
            let mut block_lines = Vec::new();
            let block_indent = lines.get(*idx).map(|l| l.indent).unwrap_or(map_indent + 2);
            while let Some(next) = lines.get(*idx) {
                if next.indent > map_indent {
                    let extra = next.indent.saturating_sub(block_indent);
                    let mut s = " ".repeat(extra);
                    s.push_str(&next.text);
                    block_lines.push(s);
                    *idx += 1;
                } else {
                    break;
                }
            }
            let joined = if folded {
                block_lines.join(" ")
            } else {
                block_lines.join("\n")
            };
            Value::String(joined)
        } else {
            parse_yaml_scalar(trimmed_val)?
        };
        map.insert(key, value);
    }
    Ok(Value::Object(map))
}

fn split_yaml_key_value(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'{' | b'[' if i == 0 => return None,
                b':' => {
                    let next = bytes.get(i + 1).copied();
                    if next.is_none() || next == Some(b' ') || next == Some(b'\t') {
                        let key = line.get(..i)?;
                        let val = line.get(i + 1..).unwrap_or("");
                        return Some((key.trim(), val));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn parse_yaml_key(raw: &str) -> Result<String, QueryError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') {
        serde_json::from_str::<String>(trimmed)
            .map_err(|e| QueryError::Serialization(format!("invalid quoted YAML key: {e}")))
    } else if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        Ok(trimmed
            .get(1..trimmed.len() - 1)
            .unwrap_or("")
            .replace("''", "'"))
    } else {
        Ok(trimmed.to_string())
    }
}

fn parse_yaml_scalar(raw: &str) -> Result<Value, QueryError> {
    let s = raw.trim();
    if s.is_empty() || s == "null" || s == "~" {
        return Ok(Value::Null);
    }
    if s == "true" {
        return Ok(Value::Bool(true));
    }
    if s == "false" {
        return Ok(Value::Bool(false));
    }
    if s == "[]" {
        return Ok(Value::Array(Vec::new()));
    }
    if s == "{}" {
        return Ok(Value::Object(Map::new()));
    }
    if s.starts_with('"') && s.ends_with('"') {
        let parsed: String = serde_json::from_str(s).map_err(|e| {
            QueryError::Serialization(format!("invalid double-quoted YAML string: {e}"))
        })?;
        return Ok(Value::String(parsed));
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        let inner = s.get(1..s.len() - 1).unwrap_or("");
        return Ok(Value::String(inner.replace("''", "'")));
    }
    if (s.starts_with('[') && s.ends_with(']')) || (s.starts_with('{') && s.ends_with('}')) {
        if let Ok(v) = serde_json::from_str::<Value>(s) {
            return Ok(v);
        }
    }
    if let Ok(i) = s.parse::<i64>() {
        if s == i.to_string() {
            return Ok(Value::Number(i.into()));
        }
    }
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() && (s.contains('.') || s.contains('e') || s.contains('E')) {
            if let Some(n) = Number::from_f64(f) {
                return Ok(Value::Number(n));
            }
        }
    }
    Ok(Value::String(s.to_string()))
}

// -----------------------------------------------------------------------------
// Strict Path Confinement & Secret Redaction Guards
// -----------------------------------------------------------------------------

/// Confine `relative` strictly within `root`, blocking `..` parent traversal, absolute paths,
/// backslash escapes, NUL bytes, and symlink escapes outside `root`.
pub fn confine_catalog_path(root: &Path, relative: &str) -> Result<PathBuf, QueryError> {
    if relative.is_empty() || relative.contains('\0') || relative.contains('\\') {
        return Err(QueryError::Forbidden(format!(
            "unsafe catalog path rejected: '{relative}'"
        )));
    }
    let rel_path = Path::new(relative);
    if rel_path.is_absolute() {
        return Err(QueryError::Forbidden(format!(
            "absolute catalog path rejected: '{relative}'"
        )));
    }
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(QueryError::Forbidden(format!(
                    "path traversal outside catalog root rejected: '{relative}'"
                )));
            }
        }
    }

    let canonical_root = fs::canonicalize(root)
        .map_err(|e| QueryError::Io(format!("failed to canonicalize catalog root: {e}")))?;
    let joined = canonical_root.join(rel_path);

    if joined.exists() {
        let canonical_target = fs::canonicalize(&joined)
            .map_err(|e| QueryError::Io(format!("failed to canonicalize target path: {e}")))?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(QueryError::Forbidden(format!(
                "symlink escape outside catalog root rejected: '{relative}'"
            )));
        }
        return Ok(canonical_target);
    }

    // For write targets that don't exist yet, verify the nearest existing ancestor is inside root.
    let mut ancestor = joined.parent();
    while let Some(p) = ancestor {
        if p.exists() {
            let canon_anc = fs::canonicalize(p)
                .map_err(|e| QueryError::Io(format!("failed to canonicalize parent: {e}")))?;
            if !canon_anc.starts_with(&canonical_root) {
                return Err(QueryError::Forbidden(format!(
                    "path ancestor escapes catalog root: '{relative}'"
                )));
            }
            break;
        }
        ancestor = p.parent();
    }

    Ok(joined)
}

fn is_secret_yaml_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("credential")
        || lower.contains("private_key")
        || lower.contains("jwt")
        || lower.contains("session")
        || lower.contains("cookie")
        || lower.contains("authorization")
}

/// Recursively strip/omit ALL secret keys (`password`, `secret`, `token`, `jwt`, `api_key`, etc.)
/// from a JSON `Value` before YAML serialization so secrets are NEVER written to disk.
pub fn strip_secrets_for_yaml(val: &Value) -> Value {
    strip_secrets_inner(val, 0)
}

fn strip_secrets_inner(val: &Value, depth: usize) -> Value {
    if depth >= 32 {
        return Value::Null;
    }
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_secret_yaml_key(k) {
                    // Strictly OMIT sensitive credential fields from YAML exports.
                    continue;
                }
                out.insert(k.clone(), strip_secrets_inner(v, depth + 1));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| strip_secrets_inner(item, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Scrub any embedded `:password@` credential from a database URI (e.g. `postgres://user:pass@host/db`
/// -> `postgres://user@host/db`) before exporting to YAML.
pub fn scrub_uri_password(uri: &str) -> String {
    let Some(scheme_end) = uri.find("://") else {
        return uri.to_string();
    };
    let scheme = uri.get(..scheme_end + 3).unwrap_or("");
    let rest = uri.get(scheme_end + 3..).unwrap_or("");
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (rest.get(..idx).unwrap_or(""), rest.get(idx..).unwrap_or("")),
        None => (rest, ""),
    };
    let clean_authority = if let Some((userinfo, host_part)) = authority.rsplit_once('@') {
        match userinfo.split_once(':') {
            Some((user, _pass)) => format!("{user}@{host_part}"),
            None => format!("{userinfo}@{host_part}"),
        }
    } else {
        authority.to_string()
    };
    format!("{scheme}{clean_authority}{tail}")
}

fn slugify_segment(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_' || ch == '.') && !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_slug(base: &str, used: &mut BTreeSet<String>) -> String {
    let clean = slugify_segment(base);
    if used.insert(clean.clone()) {
        return clean;
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{clean}_{n}");
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

fn rewrite_card_refs_to_slugs(val: &Value, id_to_slug: &BTreeMap<i64, String>) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "source-table" {
                    if let Some(s) = v.as_str() {
                        if let Some(id_str) = s.strip_prefix("card__") {
                            if let Ok(cid) = id_str.parse::<i64>() {
                                if let Some(slug) = id_to_slug.get(&cid) {
                                    out.insert(
                                        k.clone(),
                                        Value::String(format!("card_slug__{slug}")),
                                    );
                                    continue;
                                }
                            }
                        }
                    }
                }
                out.insert(k.clone(), rewrite_card_refs_to_slugs(v, id_to_slug));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| rewrite_card_refs_to_slugs(v, id_to_slug))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn rewrite_slug_refs_to_card_ids(
    val: &Value,
    slug_to_id: &BTreeMap<String, i64>,
    new_db_id: Option<i64>,
) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "database" {
                    if let Some(db_id) = new_db_id {
                        out.insert(k.clone(), json!(db_id));
                        continue;
                    }
                }
                if k == "source-table" {
                    if let Some(s) = v.as_str() {
                        if let Some(slug) = s.strip_prefix("card_slug__") {
                            if let Some(&cid) = slug_to_id.get(slug) {
                                out.insert(k.clone(), Value::String(format!("card__{cid}")));
                                continue;
                            }
                        }
                    }
                }
                out.insert(
                    k.clone(),
                    rewrite_slug_refs_to_card_ids(v, slug_to_id, None),
                );
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| rewrite_slug_refs_to_card_ids(v, slug_to_id, None))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn extract_card_slug_deps(val: &Value, deps: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            if let Some(s) = map.get("source-table").and_then(Value::as_str) {
                if let Some(slug) = s.strip_prefix("card_slug__") {
                    deps.insert(slug.to_string());
                }
            }
            for v in map.values() {
                extract_card_slug_deps(v, deps);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                extract_card_slug_deps(item, deps);
            }
        }
        _ => {}
    }
}

// -----------------------------------------------------------------------------
// Export & Import Reports
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogExportReport {
    pub output_dir: String,
    pub databases: usize,
    pub groups: usize,
    pub collections: usize,
    pub models: usize,
    pub cards: usize,
    pub dashboards: usize,
    pub sandboxes: usize,
    pub alerts: usize,
    pub files_written: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CatalogImportReport {
    pub input_dir: String,
    pub databases_imported: usize,
    pub groups_created: usize,
    pub groups_reused: usize,
    pub collections_created: usize,
    pub collections_updated: usize,
    pub models_created: usize,
    pub models_updated: usize,
    pub cards_created: usize,
    pub cards_updated: usize,
    pub dashboards_created: usize,
    pub dashboards_updated: usize,
    pub sandboxes_upserted: usize,
    pub alerts_created: usize,
    pub alerts_updated: usize,
    pub card_id_map: BTreeMap<String, i64>,
    pub dashboard_id_map: BTreeMap<String, i64>,
    pub collection_id_map: BTreeMap<String, i64>,
}

// -----------------------------------------------------------------------------
// Export Catalog -> Deterministic Secret-Free GitOps YAML Directory Tree
// -----------------------------------------------------------------------------

/// Export databases (redacted), groups, collections, models, cards, dashboards, sandboxes, and
/// alerts from `catalog` into a deterministic, version-controllable YAML directory tree at
/// `out_dir`. STRICTLY omits/redacts all database passwords, tokens, and signing secrets.
pub fn export_catalog_to_yaml_dir(
    catalog: &Catalog,
    out_dir: &Path,
) -> Result<CatalogExportReport, QueryError> {
    fs::create_dir_all(out_dir)
        .map_err(|e| QueryError::Io(format!("failed to create export dir: {e}")))?;

    let databases = catalog.list_databases()?;
    let groups = catalog.list_groups()?;
    let collections = catalog.list_collections()?;
    let all_cards = catalog.list_cards(None)?;
    let dashboards = catalog.list_dashboards()?;
    let sandboxes = catalog.list_table_sandboxes(None)?;
    let alerts = catalog.list_alerts()?;

    let db_id_to_name: BTreeMap<i64, String> =
        databases.iter().map(|d| (d.id, d.name.clone())).collect();
    let group_id_to_name: BTreeMap<i64, String> =
        groups.iter().map(|g| (g.id, g.name.clone())).collect();
    let col_id_to_slug: BTreeMap<i64, String> =
        collections.iter().map(|c| (c.id, c.slug.clone())).collect();

    // Assign deterministic unique slugs for every card/model.
    let mut used_card_slugs = BTreeSet::new();
    let mut card_id_to_slug: BTreeMap<i64, String> = BTreeMap::new();
    for card in &all_cards {
        let slug = unique_slug(&card.name, &mut used_card_slugs);
        card_id_to_slug.insert(card.id, slug);
    }

    let mut files_written: Vec<String> = Vec::new();
    let mut manifest_files: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // Helper to write a confined YAML file safely.
    let mut write_yaml_entry =
        |category: &str, rel_path: String, doc: Value| -> Result<(), QueryError> {
            let safe_doc = strip_secrets_for_yaml(&doc);
            let full_path = confine_catalog_path(out_dir, &rel_path)?;
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| QueryError::Io(format!("failed to create subdir: {e}")))?;
            }
            let yaml_str = value_to_yaml(&safe_doc);
            fs::write(&full_path, yaml_str)
                .map_err(|e| QueryError::Io(format!("failed to write YAML '{rel_path}': {e}")))?;
            manifest_files
                .entry(category.to_string())
                .or_default()
                .push(rel_path.clone());
            files_written.push(rel_path);
            Ok(())
        };

    // 1. Databases (STRICTLY stripping passwords & credentials)
    for (idx, db) in databases.iter().enumerate() {
        let slug = slugify_segment(&db.name);
        let rel = format!("databases/{:03}_{slug}.yaml", idx + 1);
        let clean_details = strip_secrets_for_yaml(&db.details);
        let clean_path = scrub_uri_password(&db.path);
        write_yaml_entry(
            "databases",
            rel,
            json!({
                "kind": "database",
                "name": db.name,
                "engine": db.engine,
                "path": clean_path,
                "details": clean_details,
            }),
        )?;
    }

    // 2. Permission groups
    for (idx, grp) in groups.iter().enumerate() {
        let slug = slugify_segment(&grp.name);
        let rel = format!("groups/{:03}_{slug}.yaml", idx + 1);
        write_yaml_entry(
            "groups",
            rel,
            json!({
                "kind": "group",
                "name": grp.name,
            }),
        )?;
    }

    // 3. Collections (skipping private user-owned personal collections so no user PII/secrets leak)
    let mut exported_collections = 0usize;
    for col in &collections {
        if col.owner_id.is_some() {
            continue;
        }
        exported_collections += 1;
        let file_slug = slugify_segment(&col.slug);
        let rel = format!("collections/{:03}_{file_slug}.yaml", exported_collections);
        let parent_slug = col
            .parent_id
            .and_then(|pid| col_id_to_slug.get(&pid).cloned());
        write_yaml_entry(
            "collections",
            rel,
            json!({
                "kind": "collection",
                "name": col.name,
                "slug": col.slug,
                "description": col.description,
                "color": col.color,
                "parent_slug": parent_slug,
            }),
        )?;
    }

    // 4. Models (is_model == true) & 5. Cards (is_model == false)
    let models: Vec<&CardRecord> = all_cards.iter().filter(|c| c.is_model).collect();
    let cards: Vec<&CardRecord> = all_cards.iter().filter(|c| !c.is_model).collect();

    for (idx, m) in models.iter().enumerate() {
        let slug = card_id_to_slug
            .get(&m.id)
            .cloned()
            .unwrap_or_else(|| slugify_segment(&m.name));
        let rel = format!("models/{:03}_{slug}.yaml", idx + 1);
        let db_name = db_id_to_name
            .get(&m.database_id)
            .cloned()
            .unwrap_or_else(|| "Analytics DB".to_string());
        let col_slug = m
            .collection_id
            .and_then(|cid| col_id_to_slug.get(&cid).cloned());
        let rewritten_query = rewrite_card_refs_to_slugs(&m.dataset_query, &card_id_to_slug);
        write_yaml_entry(
            "models",
            rel,
            json!({
                "kind": "model",
                "slug": slug,
                "name": m.name,
                "description": m.description,
                "database_name": db_name,
                "collection_slug": col_slug,
                "display": m.display,
                "is_model": true,
                "dataset_query": rewritten_query,
                "visualization_settings": m.visualization_settings,
            }),
        )?;
    }

    for (idx, c) in cards.iter().enumerate() {
        let slug = card_id_to_slug
            .get(&c.id)
            .cloned()
            .unwrap_or_else(|| slugify_segment(&c.name));
        let rel = format!("cards/{:03}_{slug}.yaml", idx + 1);
        let db_name = db_id_to_name
            .get(&c.database_id)
            .cloned()
            .unwrap_or_else(|| "Analytics DB".to_string());
        let col_slug = c
            .collection_id
            .and_then(|cid| col_id_to_slug.get(&cid).cloned());
        let rewritten_query = rewrite_card_refs_to_slugs(&c.dataset_query, &card_id_to_slug);
        write_yaml_entry(
            "cards",
            rel,
            json!({
                "kind": "card",
                "slug": slug,
                "name": c.name,
                "description": c.description,
                "database_name": db_name,
                "collection_slug": col_slug,
                "display": c.display,
                "is_model": false,
                "dataset_query": rewritten_query,
                "visualization_settings": c.visualization_settings,
            }),
        )?;
    }

    // 6. Dashboards
    let mut used_dash_slugs = BTreeSet::new();
    for (idx, d) in dashboards.iter().enumerate() {
        let slug = unique_slug(&d.name, &mut used_dash_slugs);
        let rel = format!("dashboards/{:03}_{slug}.yaml", idx + 1);
        let col_slug = d
            .collection_id
            .and_then(|cid| col_id_to_slug.get(&cid).cloned());
        let dashcards_yaml: Vec<Value> = d
            .dashcards
            .iter()
            .map(|dc| {
                let c_slug = card_id_to_slug
                    .get(&dc.card_id)
                    .cloned()
                    .unwrap_or_default();
                let mappings_yaml: Vec<Value> = dc
                    .parameter_mappings
                    .iter()
                    .map(|pm| {
                        json!({
                            "parameter_id": pm.parameter_id,
                            "card_slug": pm.card_id.and_then(|cid| card_id_to_slug.get(&cid).cloned()),
                            "target": pm.target,
                        })
                    })
                    .collect();
                json!({
                    "card_slug": c_slug,
                    "row": dc.row,
                    "col": dc.col,
                    "size_x": dc.size_x,
                    "size_y": dc.size_y,
                    "parameter_mappings": mappings_yaml,
                    "visualization_settings": dc.visualization_settings,
                })
            })
            .collect();
        write_yaml_entry(
            "dashboards",
            rel,
            json!({
                "kind": "dashboard",
                "slug": slug,
                "name": d.name,
                "description": d.description,
                "collection_slug": col_slug,
                "parameters": d.parameters,
                "dashcards": dashcards_yaml,
            }),
        )?;
    }

    // 7. Sandboxes
    for (idx, sb) in sandboxes.iter().enumerate() {
        let g_name = group_id_to_name
            .get(&sb.group_id)
            .cloned()
            .unwrap_or_else(|| format!("group_{}", sb.group_id));
        let d_name = db_id_to_name
            .get(&sb.database_id)
            .cloned()
            .unwrap_or_else(|| "Analytics DB".to_string());
        let fname = format!(
            "{:03}_{}__{}__{}.yaml",
            idx + 1,
            slugify_segment(&g_name),
            slugify_segment(&d_name),
            slugify_segment(&sb.table_name)
        );
        let rel = format!("sandboxes/{fname}");
        write_yaml_entry(
            "sandboxes",
            rel,
            json!({
                "kind": "sandbox",
                "group_name": g_name,
                "database_name": d_name,
                "table_name": sb.table_name,
                "column_name": sb.column_name,
                "attribute_key": sb.attribute_key,
                "allowed_fields": sb.allowed_fields,
            }),
        )?;
    }

    // 8. Alerts (redacting webhook query tokens/secrets!)
    let mut used_alert_slugs = BTreeSet::new();
    for (idx, a) in alerts.iter().enumerate() {
        let slug = unique_slug(&a.name, &mut used_alert_slugs);
        let rel = format!("alerts/{:03}_{slug}.yaml", idx + 1);
        let card_slug = card_id_to_slug.get(&a.card_id).cloned().unwrap_or_default();
        let mut alert_doc = serde_json::Map::new();
        alert_doc.insert("kind".to_string(), json!("alert"));
        alert_doc.insert("slug".to_string(), json!(slug));
        alert_doc.insert("name".to_string(), json!(a.name));
        alert_doc.insert("card_slug".to_string(), json!(card_slug));
        alert_doc.insert("condition".to_string(), json!(a.condition.as_str()));
        alert_doc.insert("goal_value".to_string(), json!(a.goal_value));
        if let Some(hi) = a.goal_upper_value {
            alert_doc.insert("goal_upper_value".to_string(), json!(hi));
        }
        alert_doc.insert(
            "goal_comparison".to_string(),
            json!(a.goal_comparison.as_str()),
        );
        if let Some(m) = a.anomaly_method {
            alert_doc.insert("anomaly_method".to_string(), json!(m.as_str()));
        }
        if let Some(w) = a.rolling_window {
            alert_doc.insert("rolling_window".to_string(), json!(w));
        }
        if let Some(cd) = a.cooldown_secs {
            alert_doc.insert("cooldown_secs".to_string(), json!(cd));
        }
        if let Some(ref g) = a.group_by_column {
            alert_doc.insert("group_by_column".to_string(), json!(g));
        }
        if let Some(ref mc) = a.metric_column {
            alert_doc.insert("metric_column".to_string(), json!(mc));
        }
        if !a.pii_columns.is_empty() {
            alert_doc.insert("pii_columns".to_string(), json!(a.pii_columns));
        }
        alert_doc.insert("channel_type".to_string(), json!(a.channel_type.as_str()));
        alert_doc.insert(
            "channel_target".to_string(),
            json!(redact_webhook_url(&a.channel_target)),
        );
        alert_doc.insert("enabled".to_string(), json!(a.enabled));
        alert_doc.insert("cron_schedule".to_string(), json!(a.cron_schedule));
        alert_doc.insert(
            "attachment_format".to_string(),
            json!(a.attachment_format.map(|f| f.as_str())),
        );
        write_yaml_entry("alerts", rel, Value::Object(alert_doc))?;
    }

    // 9. Deterministic manifest.yaml
    let manifest_doc = json!({
        "schema_version": 1,
        "format": "metabase-rs-gitops-yaml",
        "counts": {
            "databases": databases.len(),
            "groups": groups.len(),
            "collections": exported_collections,
            "models": models.len(),
            "cards": cards.len(),
            "dashboards": dashboards.len(),
            "sandboxes": sandboxes.len(),
            "alerts": alerts.len(),
        },
        "files": manifest_files,
    });
    let manifest_path = confine_catalog_path(out_dir, "manifest.yaml")?;
    fs::write(&manifest_path, value_to_yaml(&manifest_doc))
        .map_err(|e| QueryError::Io(format!("failed to write manifest.yaml: {e}")))?;
    files_written.push("manifest.yaml".to_string());
    files_written.sort();

    Ok(CatalogExportReport {
        output_dir: out_dir.to_string_lossy().into_owned(),
        databases: databases.len(),
        groups: groups.len(),
        collections: exported_collections,
        models: models.len(),
        cards: cards.len(),
        dashboards: dashboards.len(),
        sandboxes: sandboxes.len(),
        alerts: alerts.len(),
        files_written,
    })
}

// -----------------------------------------------------------------------------
// Import Catalog <- GitOps YAML Directory Tree (Idempotent & Path-Confined)
// -----------------------------------------------------------------------------

fn collect_category_files(
    root: &Path,
    manifest: Option<&Value>,
    category: &str,
) -> Result<Vec<PathBuf>, QueryError> {
    if let Some(m) = manifest {
        if let Some(arr) = m
            .get("files")
            .and_then(|f| f.get(category))
            .and_then(Value::as_array)
        {
            let mut paths = Vec::with_capacity(arr.len());
            for item in arr {
                let rel = item.as_str().ok_or_else(|| {
                    QueryError::Serialization(format!(
                        "manifest.yaml '{category}' entry must be a string path"
                    ))
                })?;
                let confined = confine_catalog_path(root, rel)?;
                paths.push(confined);
            }
            return Ok(paths);
        }
    }

    let subdir = confine_catalog_path(root, category)?;
    if !subdir.is_dir() {
        return Ok(Vec::new());
    }
    let mut rel_files: Vec<String> = Vec::new();
    let entries = fs::read_dir(&subdir)
        .map_err(|e| QueryError::Io(format!("failed to read '{category}' dir: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| QueryError::Io(e.to_string()))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.ends_with(".yaml") || fname.ends_with(".yml") {
            rel_files.push(format!("{category}/{fname}"));
        }
    }
    rel_files.sort();
    let mut out = Vec::with_capacity(rel_files.len());
    for rel in rel_files {
        out.push(confine_catalog_path(root, &rel)?);
    }
    Ok(out)
}

fn read_yaml_doc(path: &Path) -> Result<Value, QueryError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| QueryError::Io(format!("failed to read YAML file: {e}")))?;
    yaml_to_value(&raw)
}

/// Import a GitOps YAML catalog directory tree into `catalog` with strict path confinement
/// (blocking `../` traversal and symlink escapes), deterministic topological ID remapping,
/// and 100% idempotent re-import (zero duplicates on subsequent imports).
pub fn import_catalog_from_yaml_dir(
    catalog: &Catalog,
    in_dir: &Path,
) -> Result<CatalogImportReport, QueryError> {
    if !in_dir.is_dir() {
        return Err(QueryError::NotFound(format!(
            "catalog import directory not found: {}",
            in_dir.display()
        )));
    }

    let manifest_candidate = confine_catalog_path(in_dir, "manifest.yaml")?;
    let manifest_val = if manifest_candidate.is_file() {
        Some(read_yaml_doc(&manifest_candidate)?)
    } else {
        None
    };

    let mut report = CatalogImportReport {
        input_dir: in_dir.to_string_lossy().into_owned(),
        ..CatalogImportReport::default()
    };

    // Pre-populate maps from existing catalog entries so partial/incremental imports also resolve.
    let mut db_name_to_id: BTreeMap<String, i64> = catalog
        .list_databases()?
        .into_iter()
        .map(|d| (d.name, d.id))
        .collect();
    let mut group_name_to_id: BTreeMap<String, i64> = catalog
        .list_groups()?
        .into_iter()
        .map(|g| (g.name, g.id))
        .collect();
    let mut col_slug_to_id: BTreeMap<String, i64> = catalog
        .list_collections()?
        .into_iter()
        .map(|c| (c.slug, c.id))
        .collect();

    // 1. Databases
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "databases")? {
        let doc = read_yaml_doc(&path)?;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        let engine = doc
            .get("engine")
            .and_then(Value::as_str)
            .unwrap_or("sqlite")
            .trim()
            .to_ascii_lowercase();
        let rec = match engine.as_str() {
            "postgres" | "postgresql" | "pg" => {
                let details = doc.get("details").cloned().unwrap_or_else(|| json!({}));
                let cfg = PostgresConfig {
                    host: details
                        .get("host")
                        .and_then(Value::as_str)
                        .unwrap_or("127.0.0.1")
                        .to_string(),
                    port: details
                        .get("port")
                        .and_then(Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .unwrap_or(5432),
                    dbname: details
                        .get("dbname")
                        .and_then(Value::as_str)
                        .unwrap_or("postgres")
                        .to_string(),
                    user: details
                        .get("user")
                        .and_then(Value::as_str)
                        .unwrap_or("postgres")
                        .to_string(),
                    password: String::new(),
                    sslmode: details
                        .get("sslmode")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                };
                catalog.register_postgres_database(name, &cfg)?
            }
            _ => {
                let db_path = doc
                    .get("path")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        doc.get("details")
                            .and_then(|d| d.get("db"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or(":memory:");
                catalog.register_sqlite_database(name, db_path)?
            }
        };
        db_name_to_id.insert(rec.name.clone(), rec.id);
        report.databases_imported += 1;
    }

    // 2. Permission groups
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "groups")? {
        let doc = read_yaml_doc(&path)?;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        let (grp, created) = catalog.ensure_group(name)?;
        group_name_to_id.insert(grp.name.clone(), grp.id);
        if created {
            report.groups_created += 1;
        } else {
            report.groups_reused += 1;
        }
    }

    // 3. Collections (topological passes so parent collections are upserted before children)
    let mut pending_cols: Vec<Value> = Vec::new();
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "collections")? {
        pending_cols.push(read_yaml_doc(&path)?);
    }
    for _pass in 0..=pending_cols.len() {
        if pending_cols.is_empty() {
            break;
        }
        let mut remaining = Vec::new();
        let mut progressed = false;
        for doc in pending_cols {
            let parent_slug = doc.get("parent_slug").and_then(Value::as_str);
            if let Some(ps) = parent_slug {
                if !col_slug_to_id.contains_key(ps) {
                    remaining.push(doc);
                    continue;
                }
            }
            let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
            let slug = doc
                .get("slug")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| slugify_segment(name));
            let desc = doc.get("description").and_then(Value::as_str);
            let color = doc.get("color").and_then(Value::as_str);
            let parent_id = parent_slug.and_then(|ps| col_slug_to_id.get(ps).copied());
            let (rec, created) =
                catalog.upsert_collection_by_slug(name, &slug, desc, color, parent_id)?;
            col_slug_to_id.insert(rec.slug.clone(), rec.id);
            report.collection_id_map.insert(rec.slug.clone(), rec.id);
            if created {
                report.collections_created += 1;
            } else {
                report.collections_updated += 1;
            }
            progressed = true;
        }
        pending_cols = remaining;
        if !progressed {
            // Break any cyclic/missing parent gracefully by importing remaining at root.
            for doc in pending_cols.drain(..) {
                let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
                let slug = doc
                    .get("slug")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| slugify_segment(name));
                let desc = doc.get("description").and_then(Value::as_str);
                let color = doc.get("color").and_then(Value::as_str);
                let (rec, created) =
                    catalog.upsert_collection_by_slug(name, &slug, desc, color, None)?;
                col_slug_to_id.insert(rec.slug.clone(), rec.id);
                report.collection_id_map.insert(rec.slug.clone(), rec.id);
                if created {
                    report.collections_created += 1;
                } else {
                    report.collections_updated += 1;
                }
            }
            break;
        }
    }

    // 4. Models (topological order for nested model -> model CTE dependencies)
    let mut card_slug_to_id: BTreeMap<String, i64> = BTreeMap::new();
    let default_db_id = db_name_to_id.values().next().copied().unwrap_or(1);

    let mut pending_models: Vec<Value> = Vec::new();
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "models")? {
        pending_models.push(read_yaml_doc(&path)?);
    }
    for _pass in 0..=pending_models.len() {
        if pending_models.is_empty() {
            break;
        }
        let mut remaining = Vec::new();
        let mut progressed = false;
        for doc in pending_models {
            let raw_query = doc
                .get("dataset_query")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let mut deps = BTreeSet::new();
            extract_card_slug_deps(&raw_query, &mut deps);
            if deps.iter().any(|d| !card_slug_to_id.contains_key(d)) {
                remaining.push(doc);
                continue;
            }
            let (slug, rec, created) = import_card_doc(
                catalog,
                &doc,
                true,
                &db_name_to_id,
                default_db_id,
                &col_slug_to_id,
                &card_slug_to_id,
            )?;
            card_slug_to_id.insert(slug.clone(), rec.id);
            report.card_id_map.insert(slug, rec.id);
            if created {
                report.models_created += 1;
            } else {
                report.models_updated += 1;
            }
            progressed = true;
        }
        pending_models = remaining;
        if !progressed {
            for doc in pending_models.drain(..) {
                let (slug, rec, created) = import_card_doc(
                    catalog,
                    &doc,
                    true,
                    &db_name_to_id,
                    default_db_id,
                    &col_slug_to_id,
                    &card_slug_to_id,
                )?;
                card_slug_to_id.insert(slug.clone(), rec.id);
                report.card_id_map.insert(slug, rec.id);
                if created {
                    report.models_created += 1;
                } else {
                    report.models_updated += 1;
                }
            }
            break;
        }
    }

    // 5. Cards (non-model saved questions, remapping any `card_slug__<model>` references)
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "cards")? {
        let doc = read_yaml_doc(&path)?;
        let (slug, rec, created) = import_card_doc(
            catalog,
            &doc,
            false,
            &db_name_to_id,
            default_db_id,
            &col_slug_to_id,
            &card_slug_to_id,
        )?;
        card_slug_to_id.insert(slug.clone(), rec.id);
        report.card_id_map.insert(slug, rec.id);
        if created {
            report.cards_created += 1;
        } else {
            report.cards_updated += 1;
        }
    }

    // 6. Dashboards (idempotent upsert + atomic dashcard replacement with remapped card IDs)
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "dashboards")? {
        let doc = read_yaml_doc(&path)?;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
        let slug = doc
            .get("slug")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| slugify_segment(name));
        let desc = doc
            .get("description")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let col_id = doc
            .get("collection_slug")
            .and_then(Value::as_str)
            .and_then(|s| col_slug_to_id.get(s).copied());
        let parameters = doc
            .get("parameters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let (dash, created) = catalog.upsert_dashboard_by_identity(
            &CreateDashboardInput {
                name: name.to_string(),
                description: desc,
                collection_id: col_id,
                parameters,
            },
            None,
        )?;
        report.dashboard_id_map.insert(slug, dash.id);
        if created {
            report.dashboards_created += 1;
        } else {
            report.dashboards_updated += 1;
        }

        let mut dashcards_in: Vec<AddDashcardInput> = Vec::new();
        if let Some(dcs) = doc.get("dashcards").and_then(Value::as_array) {
            for dc in dcs {
                let c_slug = dc.get("card_slug").and_then(Value::as_str).unwrap_or("");
                let Some(&mapped_card_id) = card_slug_to_id.get(c_slug) else {
                    return Err(QueryError::NotFound(format!(
                        "dashboard '{name}' references unknown card slug '{c_slug}'"
                    )));
                };
                let mut mappings = Vec::new();
                if let Some(pms) = dc.get("parameter_mappings").and_then(Value::as_array) {
                    for pm in pms {
                        let parameter_id = pm
                            .get("parameter_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let pm_card_id = pm
                            .get("card_slug")
                            .and_then(Value::as_str)
                            .and_then(|s| card_slug_to_id.get(s).copied())
                            .or(Some(mapped_card_id));
                        let target = pm.get("target").cloned().unwrap_or(Value::Null);
                        mappings.push(ParameterMapping {
                            parameter_id,
                            card_id: pm_card_id,
                            target,
                        });
                    }
                }
                dashcards_in.push(AddDashcardInput {
                    card_id: mapped_card_id,
                    row: dc.get("row").and_then(Value::as_i64).unwrap_or(0),
                    col: dc.get("col").and_then(Value::as_i64).unwrap_or(0),
                    size_x: dc.get("size_x").and_then(Value::as_i64).unwrap_or(6),
                    size_y: dc.get("size_y").and_then(Value::as_i64).unwrap_or(4),
                    parameter_mappings: mappings,
                    visualization_settings: dc
                        .get("visualization_settings")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                });
            }
        }
        let _ = catalog.replace_dashboard_cards(dash.id, &dashcards_in)?;
    }

    // 7. Sandboxes
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "sandboxes")? {
        let doc = read_yaml_doc(&path)?;
        let g_name = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
        let d_name = doc
            .get("database_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let group_id = match group_name_to_id.get(g_name).copied() {
            Some(id) => id,
            None => {
                let (grp, created) = catalog.ensure_group(g_name)?;
                group_name_to_id.insert(grp.name.clone(), grp.id);
                if created {
                    report.groups_created += 1;
                }
                grp.id
            }
        };
        let database_id = db_name_to_id.get(d_name).copied().unwrap_or(default_db_id);
        let allowed_fields = doc
            .get("allowed_fields")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            });
        catalog.set_table_sandbox(&TableSandboxPolicy {
            group_id,
            database_id,
            table_name: doc
                .get("table_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            column_name: doc
                .get("column_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            attribute_key: doc
                .get("attribute_key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            allowed_fields,
        })?;
        report.sandboxes_upserted += 1;
    }

    // 8. Alerts
    for path in collect_category_files(in_dir, manifest_val.as_ref(), "alerts")? {
        let doc = read_yaml_doc(&path)?;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
        let card_slug = doc.get("card_slug").and_then(Value::as_str).unwrap_or("");
        let Some(&mapped_card_id) = card_slug_to_id.get(card_slug) else {
            return Err(QueryError::NotFound(format!(
                "alert '{name}' references unknown card slug '{card_slug}'"
            )));
        };
        let condition = AlertConditionType::from_str_kind(
            doc.get("condition")
                .and_then(Value::as_str)
                .unwrap_or("rows"),
        )?;
        let goal_comparison = GoalComparison::from_str_cmp(
            doc.get("goal_comparison")
                .and_then(Value::as_str)
                .unwrap_or("above_or_equal"),
        )?;
        let channel_type = AlertChannelType::from_str_channel(
            doc.get("channel_type")
                .and_then(Value::as_str)
                .unwrap_or("webhook"),
        )?;
        let attachment_format = match doc.get("attachment_format").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => Some(AlertAttachmentFormat::from_str_format(s)?),
            _ => None,
        };
        let anomaly_method = match doc.get("anomaly_method").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => Some(AnomalyMethod::from_str_method(s)?),
            _ => None,
        };
        let pii_columns: Vec<String> = doc
            .get("pii_columns")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let input = CreateAlertInput {
            name: name.to_string(),
            card_id: mapped_card_id,
            condition,
            goal_value: doc.get("goal_value").and_then(Value::as_f64),
            goal_upper_value: doc.get("goal_upper_value").and_then(Value::as_f64),
            goal_comparison,
            anomaly_method,
            rolling_window: doc
                .get("rolling_window")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok()),
            cooldown_secs: doc.get("cooldown_secs").and_then(Value::as_i64),
            group_by_column: doc
                .get("group_by_column")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            metric_column: doc
                .get("metric_column")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            pii_columns,
            channel_type,
            channel_target: doc
                .get("channel_target")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            enabled: doc.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            cron_schedule: doc
                .get("cron_schedule")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            attachment_format,
        };
        let (_, created) = catalog.upsert_alert_by_identity(&input, None)?;
        if created {
            report.alerts_created += 1;
        } else {
            report.alerts_updated += 1;
        }
    }

    Ok(report)
}

fn import_card_doc(
    catalog: &Catalog,
    doc: &Value,
    is_model: bool,
    db_name_to_id: &BTreeMap<String, i64>,
    default_db_id: i64,
    col_slug_to_id: &BTreeMap<String, i64>,
    card_slug_to_id: &BTreeMap<String, i64>,
) -> Result<(String, CardRecord, bool), QueryError> {
    let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
    let slug = doc
        .get("slug")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .unwrap_or_else(|| slugify_segment(name));
    let db_name = doc
        .get("database_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let database_id = db_name_to_id.get(db_name).copied().unwrap_or(default_db_id);
    let collection_id = doc
        .get("collection_slug")
        .and_then(Value::as_str)
        .and_then(|s| col_slug_to_id.get(s).copied());
    let raw_query = doc
        .get("dataset_query")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let remapped_query =
        rewrite_slug_refs_to_card_ids(&raw_query, card_slug_to_id, Some(database_id));
    let input = CreateCardInput {
        name: name.to_string(),
        description: doc
            .get("description")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        collection_id,
        database_id: Some(database_id),
        dataset_query: remapped_query,
        display: doc
            .get("display")
            .and_then(Value::as_str)
            .unwrap_or("table")
            .to_string(),
        visualization_settings: doc
            .get("visualization_settings")
            .cloned()
            .unwrap_or_else(|| json!({})),
        is_model,
    };
    let (rec, created) = catalog.upsert_card_by_identity(&input, None)?;
    Ok((slug, rec, created))
}
