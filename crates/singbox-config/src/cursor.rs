use std::collections::HashSet;
use std::net::IpAddr;

use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::diag::{Diagnostics, ErrorCode};

pub fn join_key(base: &str, key: &str) -> String {
    let simple = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if simple {
        format!("{base}.{key}")
    } else {
        let escaped = key.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{base}[\"{escaped}\"]")
    }
}

pub fn join_index(base: &str, index: usize) -> String {
    format!("{base}[{index}]")
}

/// Key-tracking cursor over a JSON object that enforces zero-silent-ignore.
pub struct ObjectCursor<'a> {
    map: &'a Map<String, Value>,
    path: String,
    consumed: HashSet<&'a str>,
}

impl<'a> ObjectCursor<'a> {
    pub fn new(map: &'a Map<String, Value>, path: impl Into<String>) -> Self {
        Self {
            map,
            path: path.into(),
            consumed: HashSet::new(),
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn child_path(&self, key: &str) -> String {
        join_key(&self.path, key)
    }

    pub fn has(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    pub fn take_raw(&mut self, key: &str) -> Option<&'a Value> {
        if let Some((k, v)) = self.map.get_key_value(key) {
            self.consumed.insert(k.as_str());
            Some(v)
        } else {
            None
        }
    }

    pub fn opt_str(&mut self, key: &str, diags: &mut Diagnostics) -> Option<String> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a string",
                );
                None
            }
        }
    }

    pub fn req_str(&mut self, key: &str, diags: &mut Diagnostics) -> Option<String> {
        match self.opt_str(key, diags) {
            Some(s) if !s.is_empty() => Some(s),
            Some(_) => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::MissingRequiredField,
                    format!("required field \"{key}\" must not be empty"),
                );
                None
            }
            None => {
                if !self.has(key) || matches!(self.map.get(key), Some(Value::Null)) {
                    diags.push(
                        self.child_path(key),
                        ErrorCode::MissingRequiredField,
                        format!("missing required field \"{key}\""),
                    );
                }
                None
            }
        }
    }

    pub fn opt_bool(&mut self, key: &str, diags: &mut Diagnostics) -> Option<bool> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::Bool(b) => Some(*b),
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a boolean",
                );
                None
            }
        }
    }

    pub fn req_bool(&mut self, key: &str, diags: &mut Diagnostics) -> Option<bool> {
        match self.opt_bool(key, diags) {
            Some(b) => Some(b),
            None => {
                if !self.has(key) || matches!(self.map.get(key), Some(Value::Null)) {
                    diags.push(
                        self.child_path(key),
                        ErrorCode::MissingRequiredField,
                        format!("missing required boolean field \"{key}\""),
                    );
                }
                None
            }
        }
    }

    pub fn opt_u16(&mut self, key: &str, diags: &mut Diagnostics) -> Option<u16> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()).or_else(|| {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected an integer in 0..=65535",
                );
                None
            }),
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected an integer in 0..=65535",
                );
                None
            }
        }
    }

    pub fn req_port(&mut self, key: &str, diags: &mut Diagnostics) -> Option<u16> {
        match self.opt_u16(key, diags) {
            Some(0) => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "port must be in 1..=65535",
                );
                None
            }
            Some(p) => Some(p),
            None => {
                if !self.has(key) || matches!(self.map.get(key), Some(Value::Null)) {
                    diags.push(
                        self.child_path(key),
                        ErrorCode::MissingRequiredField,
                        format!("missing required port field \"{key}\""),
                    );
                }
                None
            }
        }
    }

    pub fn opt_u32(&mut self, key: &str, diags: &mut Diagnostics) -> Option<u32> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()).or_else(|| {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a non-negative 32-bit integer",
                );
                None
            }),
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a non-negative 32-bit integer",
                );
                None
            }
        }
    }

    pub fn opt_u64(&mut self, key: &str, diags: &mut Diagnostics) -> Option<u64> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::Number(n) => n.as_u64().or_else(|| {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a non-negative 64-bit integer",
                );
                None
            }),
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a non-negative 64-bit integer",
                );
                None
            }
        }
    }

    pub fn opt_i64(&mut self, key: &str, diags: &mut Diagnostics) -> Option<i64> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::Number(n) => n.as_i64().or_else(|| {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a 64-bit integer",
                );
                None
            }),
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a 64-bit integer",
                );
                None
            }
        }
    }

    pub fn opt_routing_mark(&mut self, key: &str, diags: &mut Diagnostics) -> Option<u32> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()).or_else(|| {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a u32 routing mark",
                );
                None
            }),
            Value::String(s) => {
                let trimmed = s.trim();
                let parsed = if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    trimmed.parse::<u32>().ok()
                };
                if parsed.is_none() {
                    diags.push(
                        self.child_path(key),
                        ErrorCode::InvalidValue,
                        "expected a u32 integer or hex string (e.g. \"0xff\")",
                    );
                }
                parsed
            }
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a u32 integer or hex string",
                );
                None
            }
        }
    }

    pub fn opt_str_or_int(&mut self, key: &str, diags: &mut Diagnostics) -> Option<String> {
        let val = self.take_raw(key)?;
        match val {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
            _ => {
                diags.push(
                    self.child_path(key),
                    ErrorCode::InvalidValue,
                    "expected a string or integer",
                );
                None
            }
        }
    }

    pub fn opt_listable_str(&mut self, key: &str, diags: &mut Diagnostics) -> Option<Vec<String>> {
        let val = self.take_raw(key)?;
        let path = self.child_path(key);
        match val {
            Value::Null => None,
            Value::String(s) => Some(vec![s.clone()]),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    match item {
                        Value::String(s) => out.push(s.clone()),
                        _ => diags.push(
                            join_index(&path, i),
                            ErrorCode::InvalidValue,
                            "expected a string",
                        ),
                    }
                }
                Some(out)
            }
            _ => {
                diags.push(
                    path,
                    ErrorCode::InvalidValue,
                    "expected a string or array of strings",
                );
                None
            }
        }
    }

    pub fn opt_listable_u16(&mut self, key: &str, diags: &mut Diagnostics) -> Option<Vec<u16>> {
        let val = self.take_raw(key)?;
        let path = self.child_path(key);
        match val {
            Value::Null => None,
            Value::Number(n) => {
                if let Some(p) = n.as_u64().and_then(|v| u16::try_from(v).ok()) {
                    Some(vec![p])
                } else {
                    diags.push(
                        path,
                        ErrorCode::InvalidValue,
                        "expected an integer in 0..=65535",
                    );
                    None
                }
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    match item.as_u64().and_then(|v| u16::try_from(v).ok()) {
                        Some(p) => out.push(p),
                        None => diags.push(
                            join_index(&path, i),
                            ErrorCode::InvalidValue,
                            "expected an integer in 0..=65535",
                        ),
                    }
                }
                Some(out)
            }
            _ => {
                diags.push(
                    path,
                    ErrorCode::InvalidValue,
                    "expected an integer or array of integers",
                );
                None
            }
        }
    }

    pub fn opt_listable_u32(&mut self, key: &str, diags: &mut Diagnostics) -> Option<Vec<u32>> {
        let val = self.take_raw(key)?;
        let path = self.child_path(key);
        match val {
            Value::Null => None,
            Value::Number(n) => {
                if let Some(v) = n.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    Some(vec![v])
                } else {
                    diags.push(path, ErrorCode::InvalidValue, "expected a u32 integer");
                    None
                }
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    match item.as_u64().and_then(|v| u32::try_from(v).ok()) {
                        Some(v) => out.push(v),
                        None => diags.push(
                            join_index(&path, i),
                            ErrorCode::InvalidValue,
                            "expected a u32 integer",
                        ),
                    }
                }
                Some(out)
            }
            _ => {
                diags.push(
                    path,
                    ErrorCode::InvalidValue,
                    "expected a u32 integer or array",
                );
                None
            }
        }
    }

    pub fn opt_str_array(&mut self, key: &str, diags: &mut Diagnostics) -> Option<Vec<String>> {
        let val = self.take_raw(key)?;
        let path = self.child_path(key);
        match val {
            Value::Null => None,
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    match item {
                        Value::String(s) => out.push(s.clone()),
                        _ => diags.push(
                            join_index(&path, i),
                            ErrorCode::InvalidValue,
                            "expected a string",
                        ),
                    }
                }
                Some(out)
            }
            _ => {
                diags.push(
                    path,
                    ErrorCode::InvalidValue,
                    "expected an array of strings",
                );
                None
            }
        }
    }

    pub fn opt_string_map(
        &mut self,
        key: &str,
        diags: &mut Diagnostics,
    ) -> Option<IndexMap<String, String>> {
        let val = self.take_raw(key)?;
        let path = self.child_path(key);
        match val {
            Value::Null => None,
            Value::Object(map) => {
                let mut out = IndexMap::with_capacity(map.len());
                for (k, v) in map {
                    match v {
                        Value::String(s) => {
                            out.insert(k.clone(), s.clone());
                        }
                        Value::Array(arr) => {
                            let mut parts = Vec::with_capacity(arr.len());
                            let mut ok = true;
                            for (i, item) in arr.iter().enumerate() {
                                if let Value::String(s) = item {
                                    parts.push(s.as_str());
                                } else {
                                    ok = false;
                                    diags.push(
                                        join_index(&join_key(&path, k), i),
                                        ErrorCode::InvalidValue,
                                        "expected a string header value",
                                    );
                                }
                            }
                            if ok {
                                out.insert(k.clone(), parts.join(", "));
                            }
                        }
                        _ => diags.push(
                            join_key(&path, k),
                            ErrorCode::InvalidValue,
                            "expected a string",
                        ),
                    }
                }
                Some(out)
            }
            _ => {
                diags.push(path, ErrorCode::InvalidValue, "expected an object");
                None
            }
        }
    }

    pub fn opt_object(&mut self, key: &str, diags: &mut Diagnostics) -> Option<ObjectCursor<'a>> {
        let val = self.take_raw(key)?;
        let path = self.child_path(key);
        match val {
            Value::Null => None,
            Value::Object(map) => Some(ObjectCursor::new(map, path)),
            _ => {
                diags.push(path, ErrorCode::InvalidValue, "expected an object");
                None
            }
        }
    }

    pub fn opt_array(&mut self, key: &str, diags: &mut Diagnostics) -> Option<&'a Vec<Value>> {
        let val = self.take_raw(key)?;
        let path = self.child_path(key);
        match val {
            Value::Null => None,
            Value::Array(arr) => Some(arr),
            _ => {
                diags.push(path, ErrorCode::InvalidValue, "expected an array");
                None
            }
        }
    }

    pub fn reject_unsupported(&mut self, key: &str, reason: &str, diags: &mut Diagnostics) {
        if let Some(val) = self.take_raw(key)
            && !val.is_null()
        {
            diags.push(self.child_path(key), ErrorCode::UnsupportedField, reason);
        }
    }

    pub fn reject_unsupported_with_code(
        &mut self,
        key: &str,
        code: ErrorCode,
        reason: &str,
        diags: &mut Diagnostics,
    ) {
        if let Some(val) = self.take_raw(key)
            && !val.is_null()
        {
            diags.push(self.child_path(key), code, reason);
        }
    }

    pub fn reject_if_true(
        &mut self,
        key: &str,
        code: ErrorCode,
        reason: &str,
        diags: &mut Diagnostics,
    ) {
        if let Some(true) = self.opt_bool(key, diags) {
            diags.push(self.child_path(key), code, reason);
        }
    }

    pub fn finish(self, diags: &mut Diagnostics) {
        for key in self.map.keys() {
            if !self.consumed.contains(key.as_str()) {
                diags.push(
                    join_key(&self.path, key),
                    ErrorCode::UnknownField,
                    format!("unknown field \"{key}\""),
                );
            }
        }
    }
}

/// Parses a Go-style duration string (e.g. `"3m"`, `"5s"`, `"1h30m"`, `"500ms"`) into milliseconds.
pub fn parse_duration_ms(text: &str) -> Result<u64, String> {
    let s = text.trim();
    if s.is_empty() {
        return Err("duration must not be empty".to_owned());
    }
    if s == "0" {
        return Ok(0);
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_ms: u128 = 0;
    let mut saw_part = false;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return Err(format!("invalid duration \"{text}\""));
        }
        let num: u128 = s[start..i]
            .parse()
            .map_err(|_| format!("invalid number in duration \"{text}\""))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult: u128 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "" => {
                return Err(format!(
                    "missing unit in duration \"{text}\" (expected ms/s/m/h/d)"
                ));
            }
            other => {
                return Err(format!(
                    "unsupported duration unit \"{other}\" in \"{text}\""
                ));
            }
        };
        total_ms = total_ms
            .checked_add(num.saturating_mul(mult))
            .ok_or_else(|| format!("duration overflow in \"{text}\""))?;
        saw_part = true;
    }
    if !saw_part {
        return Err(format!("invalid duration \"{text}\""));
    }
    u64::try_from(total_ms).map_err(|_| format!("duration overflow in \"{text}\""))
}

pub fn parse_duration_secs(text: &str) -> Result<u64, String> {
    let ms = parse_duration_ms(text)?;
    Ok(ms / 1_000)
}

pub fn parse_duration_us(text: &str) -> Result<u64, String> {
    let ms = parse_duration_ms(text)?;
    ms.checked_mul(1_000)
        .ok_or_else(|| format!("duration overflow in \"{text}\""))
}

pub fn parse_size_bytes(val: &Value) -> Result<u64, String> {
    match val {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| "expected a non-negative byte size".to_owned()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            if let Ok(n) = trimmed.parse::<u64>() {
                return Ok(n);
            }
            let idx = trimmed
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(trimmed.len());
            let num: u64 = trimmed[..idx]
                .parse()
                .map_err(|_| format!("invalid byte size \"{s}\""))?;
            let unit = trimmed[idx..].trim().to_ascii_lowercase();
            let mult: u64 = match unit.as_str() {
                "" | "b" => 1,
                "k" | "kb" | "kib" => 1024,
                "m" | "mb" | "mib" => 1024 * 1024,
                "g" | "gb" | "gib" => 1024 * 1024 * 1024,
                other => return Err(format!("unsupported byte size unit \"{other}\" in \"{s}\"")),
            };
            num.checked_mul(mult)
                .ok_or_else(|| format!("byte size overflow in \"{s}\""))
        }
        _ => Err("expected an integer or byte size string".to_owned()),
    }
}

pub fn validate_ip_literal(text: &str) -> Result<IpAddr, String> {
    text.trim()
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid IP address literal \"{text}\""))
}

pub fn validate_cidr(text: &str) -> Result<concord_config::net::IpCidr, String> {
    concord_config::net::parse_cidr(text.trim()).map_err(|_| format!("invalid CIDR \"{text}\""))
}

pub fn validate_uuid(text: &str) -> Result<(), String> {
    uuid::Uuid::parse_str(text.trim())
        .map(|_| ())
        .map_err(|_| "invalid UUID format".to_owned())
}

pub fn parse_singbox_port_range(text: &str) -> Result<(u16, u16), String> {
    let trimmed = text.trim();
    let (a, b) = trimmed
        .split_once(':')
        .ok_or_else(|| format!("invalid port_range \"{text}\" (expected \"start:end\")"))?;
    let start: u16 = if a.is_empty() {
        0
    } else {
        a.parse()
            .map_err(|_| format!("invalid start port in \"{text}\""))?
    };
    let end: u16 = if b.is_empty() {
        65535
    } else {
        b.parse()
            .map_err(|_| format!("invalid end port in \"{text}\""))?
    };
    if start > end {
        return Err(format!("port_range start > end in \"{text}\""));
    }
    Ok((start, end))
}

/// Validates an IP literal or CIDR string (for DNS `client_subnet`), returning a normalized CIDR.
pub fn validate_ip_or_cidr(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.contains('/') {
        validate_cidr(trimmed)?;
        Ok(trimmed.to_owned())
    } else {
        match trimmed.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => Ok(format!("{trimmed}/32")),
            Ok(IpAddr::V6(_)) => Ok(format!("{trimmed}/128")),
            Err(_) => Err(format!("invalid IP or CIDR \"{text}\"")),
        }
    }
}

/// Parsed `sing-box` 1.12 domain resolver reference (string or object form),
/// used by `route.default_domain_resolver` and per-outbound `domain_resolver`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainResolverSpec {
    pub path: String,
    pub server: String,
    pub strategy: Option<String>,
    pub client_subnet: Option<String>,
}

pub fn parse_domain_resolver_value(
    val: &Value,
    path: &str,
    diags: &mut Diagnostics,
) -> Option<DomainResolverSpec> {
    match val {
        Value::Null => None,
        Value::String(s) => {
            if s.is_empty() {
                None
            } else {
                Some(DomainResolverSpec {
                    path: path.to_owned(),
                    server: s.clone(),
                    strategy: None,
                    client_subnet: None,
                })
            }
        }
        Value::Object(map) => {
            let mut cur = ObjectCursor::new(map, path);
            let server = cur.req_str("server", diags);
            let strategy = cur.opt_str("strategy", diags).filter(|s| !s.is_empty());
            if let Some(st) = &strategy
                && !matches!(
                    st.as_str(),
                    "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
                )
            {
                diags.push(
                    join_key(path, "strategy"),
                    ErrorCode::InvalidValue,
                    format!(
                        "invalid domain_resolver strategy \"{st}\"; supported: prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only"
                    ),
                );
            }
            let client_subnet = cur
                .opt_str("client_subnet", diags)
                .filter(|s| !s.is_empty())
                .and_then(|cs| match validate_ip_or_cidr(&cs) {
                    Ok(norm) => Some(norm),
                    Err(msg) => {
                        diags.push(
                            join_key(path, "client_subnet"),
                            ErrorCode::InvalidValue,
                            msg,
                        );
                        None
                    }
                });
            cur.reject_if_true(
                "disable_cache",
                ErrorCode::UnsupportedValue,
                "domain_resolver.disable_cache: true is not supported because Concord's DNS resolver always caches",
                diags,
            );
            cur.reject_if_true(
                "disable_optimistic_cache",
                ErrorCode::UnsupportedValue,
                "domain_resolver.disable_optimistic_cache: true is not supported in Concord",
                diags,
            );
            cur.reject_unsupported(
                "rewrite_ttl",
                "domain_resolver.rewrite_ttl is not supported in Concord",
                diags,
            );
            cur.finish(diags);

            server.map(|server| DomainResolverSpec {
                path: path.to_owned(),
                server,
                strategy,
                client_subnet,
            })
        }
        _ => {
            diags.push(
                path,
                ErrorCode::InvalidValue,
                "domain_resolver must be a DNS server tag string or object { server, strategy?, client_subnet? }",
            );
            None
        }
    }
}
