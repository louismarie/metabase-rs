use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SNIPPET_DEPTH: usize = 16;

/// Persistent reusable SQL snippet stored in the metadata catalog and invoked via
/// `{{snippet: Name}}` (or with parameter scoping `{{snippet: Name | local=outer}}`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SqlSnippetRecord {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub content: String,
    pub collection_id: Option<i64>,
    pub archived: bool,
    pub creator_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateSnippetInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub content: String,
    #[serde(default)]
    pub collection_id: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateSnippetInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub collection_id: Option<Option<i64>>,
    #[serde(default)]
    pub archived: Option<bool>,
}

/// Parsed `{{snippet: Name}}` or `{{snippet: Name | local_var=outer_var, ...}}` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetInvocation {
    pub name: String,
    pub param_scope: BTreeMap<String, String>,
}

/// Parse the inner text of a `{{...}}` tag if it is a `snippet:` invocation.
/// Returns `Ok(None)` for ordinary non-snippet template variables like `{{status}}`.
pub fn parse_snippet_invocation(tag_inner: &str) -> Result<Option<SnippetInvocation>, QueryError> {
    let trimmed = tag_inner.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(prefix_len) = lower
        .strip_prefix("snippet:")
        .map(|rest| trimmed.len() - rest.len())
    else {
        return Ok(None);
    };
    let after_prefix = trimmed.get(prefix_len..).unwrap_or("").trim();
    if after_prefix.is_empty() {
        return Err(QueryError::InvalidNativeTemplate(
            "empty SQL snippet name in '{{snippet:}}'".into(),
        ));
    }
    if after_prefix.contains('\0') {
        return Err(QueryError::InvalidNativeTemplate(
            "SQL snippet reference cannot contain NUL bytes".into(),
        ));
    }

    let (raw_name, raw_scope) = match after_prefix.split_once('|') {
        Some((n, s)) => (n.trim(), Some(s.trim())),
        None => (after_prefix, None),
    };
    if raw_name.is_empty() {
        return Err(QueryError::InvalidNativeTemplate(
            "SQL snippet name cannot be empty".into(),
        ));
    }

    let mut param_scope = BTreeMap::new();
    if let Some(scope_str) = raw_scope {
        for pair in scope_str.split(',') {
            let p = pair.trim();
            if p.is_empty() {
                continue;
            }
            let Some((lhs, rhs)) = p.split_once('=') else {
                return Err(QueryError::InvalidNativeTemplate(format!(
                    "invalid snippet parameter scoping '{p}': expected 'local=outer'"
                )));
            };
            let local_var = lhs.trim();
            let outer_var = rhs.trim();
            if local_var.is_empty() || outer_var.is_empty() {
                return Err(QueryError::InvalidNativeTemplate(format!(
                    "invalid snippet parameter scoping '{p}': variable names cannot be empty"
                )));
            }
            param_scope.insert(local_var.to_string(), outer_var.to_string());
        }
    }

    Ok(Some(SnippetInvocation {
        name: raw_name.to_string(),
        param_scope,
    }))
}

/// Extract all distinct snippet names referenced in a SQL template (`{{snippet: Name}}`),
/// sorted deterministically.
pub fn extract_snippet_references(sql: &str) -> Vec<String> {
    let mut refs = BTreeSet::new();
    let mut rest = sql;
    while let Some(start) = rest.find("{{") {
        let Some(after_open) = rest.get(start + 2..) else {
            break;
        };
        let Some(end) = after_open.find("}}") else {
            break;
        };
        if let Some(inner) = after_open.get(..end) {
            if let Ok(Some(inv)) = parse_snippet_invocation(inner) {
                refs.insert(inv.name);
            }
        }
        rest = after_open.get(end + 2..).unwrap_or("");
    }
    refs.into_iter().collect()
}

/// Validate that a snippet body has balanced `[[` / `]]` optional clauses and no unclosed `{{`
/// tags so expanding it into an outer query can never corrupt outer clauses.
pub fn validate_snippet_content(name: &str, content: &str) -> Result<(), QueryError> {
    if content.trim().is_empty() {
        return Err(QueryError::InvalidNativeTemplate(format!(
            "SQL snippet '{name}' content cannot be empty"
        )));
    }
    if content.contains('\0') {
        return Err(QueryError::InvalidNativeTemplate(format!(
            "SQL snippet '{name}' cannot contain NUL bytes"
        )));
    }
    // Check balanced `[[` and `]]` without nesting.
    let mut rest = content;
    while let Some(open) = rest.find("[[") {
        let before = rest.get(..open).unwrap_or("");
        if before.contains("]]") {
            return Err(QueryError::InvalidNativeTemplate(format!(
                "unbalanced ']]' inside SQL snippet '{name}'"
            )));
        }
        let after = rest.get(open + 2..).unwrap_or("");
        let Some(close) = after.find("]]") else {
            return Err(QueryError::InvalidNativeTemplate(format!(
                "unclosed '[[' optional clause inside SQL snippet '{name}'"
            )));
        };
        let inner = after.get(..close).unwrap_or("");
        if inner.contains("[[") {
            return Err(QueryError::InvalidNativeTemplate(format!(
                "nested '[[' optional clauses inside SQL snippet '{name}' are not supported"
            )));
        }
        rest = after.get(close + 2..).unwrap_or("");
    }
    if rest.contains("]]") {
        return Err(QueryError::InvalidNativeTemplate(format!(
            "unbalanced ']]' inside SQL snippet '{name}'"
        )));
    }
    Ok(())
}

/// Apply parameter scoping rewrites (`{{local}}` -> `{{outer}}`) to a snippet body while leaving
/// nested `{{snippet: ...}}` invocations intact (rewriting their RHS outer variable mappings if
/// chained).
fn apply_param_scope(body: &str, scope: &BTreeMap<String, String>) -> Result<String, QueryError> {
    if scope.is_empty() {
        return Ok(body.to_string());
    }
    let mut out = String::with_capacity(body.len());
    let mut rest = body;

    while let Some(start) = rest.find("{{") {
        out.push_str(rest.get(..start).unwrap_or(""));
        let after_open = rest.get(start + 2..).unwrap_or("");
        let Some(end) = after_open.find("}}") else {
            return Err(QueryError::InvalidNativeTemplate(
                "unclosed template tag '{{' inside SQL snippet".into(),
            ));
        };
        let inner = after_open.get(..end).unwrap_or("").trim();
        if let Some(inv) = parse_snippet_invocation(inner)? {
            // Propagate scope mappings into nested snippet invocations.
            if inv.param_scope.is_empty() {
                let pairs: Vec<String> = scope.iter().map(|(k, v)| format!("{k}={v}")).collect();
                out.push_str(&format!(
                    "{{{{snippet: {} | {}}}}}",
                    inv.name,
                    pairs.join(", ")
                ));
            } else {
                let pairs: Vec<String> = inv
                    .param_scope
                    .iter()
                    .map(|(k, v)| {
                        let mapped = scope.get(v).map(String::as_str).unwrap_or(v.as_str());
                        format!("{k}={mapped}")
                    })
                    .collect();
                out.push_str(&format!(
                    "{{{{snippet: {} | {}}}}}",
                    inv.name,
                    pairs.join(", ")
                ));
            }
        } else if let Some(remapped) = scope.get(inner) {
            out.push_str("{{");
            out.push_str(remapped);
            out.push_str("}}");
        } else {
            out.push_str("{{");
            out.push_str(inner);
            out.push_str("}}");
        }
        rest = after_open.get(end + 2..).unwrap_or("");
    }
    out.push_str(rest);
    Ok(out)
}

/// Recursively expand all `{{snippet: Name}}` tags in `template` using the caller-provided
/// lookup closure, enforcing cycle detection, maximum nesting depth, balanced optional clauses,
/// and scoped parameter renaming.
pub fn expand_sql_snippets_with<F>(template: &str, lookup: &mut F) -> Result<String, QueryError>
where
    F: FnMut(&str) -> Result<String, QueryError>,
{
    let mut visiting: Vec<String> = Vec::new();
    expand_inner(template, lookup, &mut visiting, 0)
}

/// Convenience helper expanding `{{snippet: Name}}` tags against an in-memory map of snippets.
pub fn expand_sql_snippets_map(
    template: &str,
    snippets: &BTreeMap<String, String>,
) -> Result<String, QueryError> {
    let lower_map: BTreeMap<String, String> = snippets
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.clone()))
        .collect();
    expand_sql_snippets_with(template, &mut |name| {
        lower_map
            .get(&name.trim().to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| {
                QueryError::InvalidNativeTemplate(format!("unknown SQL snippet '{name}'"))
            })
    })
}

fn expand_inner<F>(
    input: &str,
    lookup: &mut F,
    visiting: &mut Vec<String>,
    depth: usize,
) -> Result<String, QueryError>
where
    F: FnMut(&str) -> Result<String, QueryError>,
{
    if depth > MAX_SNIPPET_DEPTH {
        return Err(QueryError::InvalidNativeTemplate(
            "maximum SQL snippet nesting depth exceeded".into(),
        ));
    }
    if !input.contains("{{") {
        return Ok(input.to_string());
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find("{{") {
        out.push_str(rest.get(..start).unwrap_or(""));
        let after_open = rest.get(start + 2..).unwrap_or("");
        let Some(end) = after_open.find("}}") else {
            // Preserve tail for downstream native template parser to report unclosed `{{`.
            out.push_str("{{");
            out.push_str(after_open);
            return Ok(out);
        };
        let inner = after_open.get(..end).unwrap_or("");
        if let Some(inv) = parse_snippet_invocation(inner)? {
            let norm_key = inv.name.to_ascii_lowercase();
            if let Some(cycle_pos) = visiting.iter().position(|v| v == &norm_key) {
                let mut chain: Vec<String> = visiting.get(cycle_pos..).unwrap_or(&[]).to_vec();
                chain.push(norm_key);
                return Err(QueryError::InvalidNativeTemplate(format!(
                    "cyclic SQL snippet reference detected: {}",
                    chain.join(" -> ")
                )));
            }
            let raw_body = lookup(&inv.name)?;
            validate_snippet_content(&inv.name, &raw_body)?;
            let scoped_body = apply_param_scope(&raw_body, &inv.param_scope)?;
            visiting.push(norm_key);
            let expanded = expand_inner(&scoped_body, lookup, visiting, depth + 1)?;
            visiting.pop();
            out.push_str(&expanded);
        } else {
            out.push_str("{{");
            out.push_str(inner);
            out.push_str("}}");
        }
        rest = after_open.get(end + 2..).unwrap_or("");
    }
    out.push_str(rest);
    Ok(out)
}
