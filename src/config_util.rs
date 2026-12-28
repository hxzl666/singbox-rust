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

/// Deep-merge two JSON values:
/// - Objects: merged recursively by key
/// - Arrays: concatenated (`base` followed by `overlay`)
/// - Scalars / mismatched types: `overlay` overwrites `base`
pub fn merge_json(base: Value, overlay: Value) -> Value {
    match (base, overlay) {
        (Value::Object(mut a), Value::Object(b)) => {
            for (k, v) in b {
                if let Some(prev) = a.remove(&k) {
                    a.insert(k, merge_json(prev, v));
                } else {
                    a.insert(k, v);
                }
            }
            Value::Object(a)
        }
        (Value::Array(mut a), Value::Array(b)) => {
            a.extend(b);
            Value::Array(a)
        }
        (_, other) => other,
    }
}

/// Source entry specified via `-c`/`--config` or `-C`/`--config-directory`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigSource {
    File(PathBuf),
    Dir(PathBuf),
}

/// Expand config sources into an ordered list of config file paths.
/// Each directory source expands to its immediate `*.json` files sorted
/// lexicographically by filename.
pub fn expand_config_sources(sources: &[ConfigSource]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for src in sources {
        match src {
            ConfigSource::File(p) => paths.push(p.clone()),
            ConfigSource::Dir(dir) => {
                let entries = std::fs::read_dir(dir).map_err(|e| {
                    anyhow!("failed to read config directory '{}': {e}", dir.display())
                })?;
                let mut json_files: Vec<(String, PathBuf)> = Vec::new();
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
                        json_files.push((name, path));
                    }
                }
                json_files.sort_by(|a, b| a.0.cmp(&b.0));
                for (_, p) in json_files {
                    paths.push(p);
                }
            }
        }
    }
    if paths.is_empty() {
        return Err(anyhow!("no config files found"));
    }
    Ok(paths)
}

/// Load and merge all config files from the given sources in order.
pub fn load_merged_configs(sources: &[ConfigSource]) -> Result<Value> {
    let paths = expand_config_sources(sources)?;
    let mut iter = paths.into_iter();
    let first = iter
        .next()
        .ok_or_else(|| anyhow!("no config files found"))?;
    let mut acc = load_config_file(&first)?;
    for path in iter {
        let next = load_config_file(&path)?;
        acc = merge_json(acc, next);
    }
    Ok(acc)
}
