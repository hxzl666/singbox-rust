//! JSONC comment stripping, deep config merging, and `-c`/`-C` config file loading.

use anyhow::{anyhow, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Strip `//` line comments and `/* ... */` block comments from JSON input
/// while preserving string literals (including escaped quotes and `//` / `/*`
/// inside strings) and line breaks for accurate error line numbers.
pub fn strip_json_comments(input: &str) -> Result<String> {
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;

    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }

        if c == '"' {
            in_string = true;
            out.push(c);
            continue;
        }

        if c == '/' {
            match chars.peek().copied() {
                Some('/') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                    continue;
                }
                Some('*') => {
                    chars.next();
                    let mut closed = false;
                    while let Some(nc) = chars.next() {
                        if nc == '\n' {
                            out.push('\n');
                        } else if nc == '*' && chars.peek().copied() == Some('/') {
                            chars.next();
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(anyhow!("unterminated /* block comment in JSON"));
                    }
                    continue;
                }
                _ => {}
            }
        }

        out.push(c);
    }

    Ok(out)
}

/// Parse JSON text after stripping `//` and `/* ... */` comments.
pub fn parse_json_with_comments(input: &str) -> Result<Value> {
    let stripped = strip_json_comments(input)?;
    Ok(serde_json::from_str(&stripped)?)
}

/// Load a single JSON/JSONC file from disk.
pub fn load_config_file(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow!("failed to read config '{}': {e}", path.display()))?;
    parse_json_with_comments(&text)
        .map_err(|e| anyhow!("failed to parse config '{}': {e}", path.display()))
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn merge_json_at(base: Value, overlay: Value, path: &str) -> Result<Value> {
    match (base, overlay) {
        (Value::Null, other) | (other, Value::Null) => Ok(other),
        (Value::Object(mut a), Value::Object(b)) => {
            for (k, v) in b {
                if let Some(prev) = a.remove(&k) {
                    let child = format!("{path}.{k}");
                    a.insert(k, merge_json_at(prev, v, &child)?);
                } else {
                    a.insert(k, v);
                }
            }
            Ok(Value::Object(a))
        }
        (Value::Array(mut a), Value::Array(b)) => {
            a.extend(b);
            Ok(Value::Array(a))
        }
        // Upstream sing-box merge semantics: keep the EARLIER scalar value
        // (first file wins when merging sorted config paths).
        (Value::Bool(a), Value::Bool(_)) => Ok(Value::Bool(a)),
        (Value::Number(a), Value::Number(_)) => Ok(Value::Number(a)),
        (Value::String(a), Value::String(_)) => Ok(Value::String(a)),
        (a, b) => Err(anyhow!(
            "config merge type conflict at '{path}': {} vs {}",
            json_type_name(&a),
            json_type_name(&b)
        )),
    }
}

/// Deep-merge two JSON values following upstream sing-box config merge semantics:
/// - Objects: merged recursively by key
/// - Arrays: appended (`base` followed by `overlay`)
/// - Same-type scalars (`bool`, `number`, `string`): keeps the EARLIER value (`base` / first file wins)
/// - Null: treated as unset (the non-null side wins)
/// - Mismatched JSON types: returns an explicit type-conflict error
pub fn merge_json(base: Value, overlay: Value) -> Result<Value> {
    merge_json_at(base, overlay, "$")
}

/// Source entry specified via `-c`/`--config` or `-C`/`--config-directory`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigSource {
    File(PathBuf),
    Dir(PathBuf),
}

/// Expand config sources into an ordered list of config file paths.
/// Each directory source expands to its immediate `*.json` files, and all
/// collected paths across `-c` and `-C` are sorted globally by path string
/// to match upstream sing-box config ordering.
pub fn expand_config_sources(sources: &[ConfigSource]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for src in sources {
        match src {
            ConfigSource::File(p) => paths.push(p.clone()),
            ConfigSource::Dir(dir) => {
                let entries = std::fs::read_dir(dir).map_err(|e| {
                    anyhow!("failed to read config directory '{}': {e}", dir.display())
                })?;
                for entry in entries {
                    let entry = entry.map_err(|e| {
                        anyhow!(
                            "failed to read entry in config directory '{}': {e}",
                            dir.display()
                        )
                    })?;
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".json") {
                        paths.push(path);
                    }
                }
            }
        }
    }
    if paths.is_empty() {
        return Err(anyhow!("no config files found"));
    }
    // Upstream sing-box sorts all expanded config paths lexicographically by path string.
    paths.sort_by(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()));
    Ok(paths)
}

/// Load and merge all config files from the given sources in sorted path order.
pub fn load_merged_configs(sources: &[ConfigSource]) -> Result<Value> {
    let paths = expand_config_sources(sources)?;
    let mut iter = paths.into_iter();
    let first = iter
        .next()
        .ok_or_else(|| anyhow!("no config files found"))?;
    let mut acc = load_config_file(&first)?;
    for path in iter {
        let next = load_config_file(&path)?;
        acc = merge_json(acc, next)?;
    }
    Ok(acc)
}
