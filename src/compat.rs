//! Upstream compatibility contract (feature-gap assessment 2026-12-28).
//!
//! Locked upstream baseline: **sing-box v1.14.11** (the interop binary in
//! `singbox-interop/`). Fields that only exist in 1.15+ (e.g.
//! `external_ui_update_interval`) are unknown fields here, not silently
//! accepted; fields removed/deprecated in 1.14 keep their 1.14 migration
//! semantics. Every assessed feature is either truly wired or rejected
//! with an explicit error at `check`/`run` time — never silently dropped
//! or faked. See `docs/FEATURE-GAP.md` for the per-item status table.
//!
//! Clara's principles (2026-12-28, final): external backends are optional
//! and must not pollute the default core; unimplemented features fail
//! loudly; approximations are labelled as approximations, never passed
//! off as equivalents; a feature counts as done only when it is wired at
//! runtime AND passes interop tests against the locked upstream.

use crate::core::{arr, kind_of, s, tag_of};
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::sync::{Once, RwLock};

pub const UPSTREAM_LOCK: &str = "sing-box v1.14.11 (revision dd41fd809165ededc39f55d8017713cc7a223b30)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportStatus {
    Implemented,
    DeprecatedButSupported,
    UnsupportedPlatform,
    UnsupportedFeature,
}

#[derive(Debug, Clone, Copy)]
pub struct FieldSupport {
    pub field: &'static str,
    pub status: SupportStatus,
    pub note: &'static str,
}

/// Registry of assessed features that are NOT implemented as upstream
/// equivalents. Configs that request them fail loudly (see
/// [`validate_unsupported`]); this table is the single source the docs
/// table is generated from by hand.
pub const UNSUPPORTED: &[FieldSupport] = &[
    FieldSupport {
        field: "endpoints[type=tailscale]",
        status: SupportStatus::UnsupportedFeature,
        note: "no pure-Rust Tailscale control plane/DERP/MagicDNS equivalent; use external tailscaled",
    },
    FieldSupport {
        field: "inbounds[type=tun].stack=gvisor|mixed",
        status: SupportStatus::UnsupportedFeature,
        note: "gVisor is a Go userspace stack; smoltcp here is not behaviour-equivalent",
    },
    FieldSupport {
        field: "outbounds[type=hysteria2].disable_chrome_parrot=false",
        status: SupportStatus::UnsupportedFeature,
        note: "Chrome QUIC parrot not implemented; plain Quinn QUIC only, never claimed as Chrome",
    },
    FieldSupport {
        field: "experimental.cache_file.store_dns|store_rdrc",
        status: SupportStatus::UnsupportedFeature,
        note: "no DNS response-cache layer to persist yet",
    },
    FieldSupport {
        field: "experimental.clash_api.external_ui_download_url",
        status: SupportStatus::UnsupportedFeature,
        note: "UI auto-download not implemented; pre-populate external_ui directory",
    },
    FieldSupport {
        field: "experimental.v2ray_api",
        status: SupportStatus::UnsupportedFeature,
        note: "gRPC stats service not implemented",
    },
];

// ---------------------------------------------------------------------------
// Clash mode (shared by route `clash_mode` matcher and Clash API)
// ---------------------------------------------------------------------------

static CLASH_MODE: RwLock<Option<String>> = RwLock::new(None);

pub fn clash_mode() -> String {
    CLASH_MODE
        .read()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "rule".to_string())
}

pub fn set_clash_mode(mode: &str) -> Result<()> {
    let m = mode.to_ascii_lowercase();
    if m.is_empty() || m.len() > 64 || !m.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(anyhow!("invalid clash mode '{mode}'"));
    }
    *CLASH_MODE.write().unwrap() = Some(m);
    Ok(())
}

// ---------------------------------------------------------------------------
// Typed AST for experimental.clash_api / experimental.cache_file
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CacheFileConfig {
    pub enabled: bool,
    pub path: String,
    pub cache_id: String,
    pub store_fakeip: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClashApiConfig {
    pub external_controller: String,
    pub external_ui: String,
    pub secret: String,
    pub access_control_allow_origin: Vec<String>,
    pub access_control_allow_private_network: bool,
    pub default_mode: String,
    /// Resolved cache settings after legacy-field migration.
    pub cache: CacheFileConfig,
    /// Whether selector/mode persistence is active (cache enabled).
    pub store_selected: bool,
    pub store_mode: bool,
}

fn reject_unknown(obj: &Value, allowed: &[&str], ctx: &str) -> Result<()> {
    let Some(map) = obj.as_object() else {
        return Err(anyhow!("{ctx}: must be an object"));
    };
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(anyhow!(
                "{ctx}: unknown field '{k}' (locked to {UPSTREAM_LOCK} schema; not silently ignored)"
            ));
        }
    }
    Ok(())
}

fn opt_bool(v: &Value, k: &str, ctx: &str) -> Result<Option<bool>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(x)) => Ok(Some(*x)),
        Some(other) => Err(anyhow!("{ctx}.{k}: must be bool, got {other}")),
    }
}

fn opt_string(v: &Value, k: &str, ctx: &str) -> Result<Option<String>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x)) => Ok(Some(x.clone())),
        Some(other) => Err(anyhow!("{ctx}.{k}: must be string, got {other}")),
    }
}

const CACHE_FILE_FIELDS: &[&str] = &[
    "enabled",
    "path",
    "cache_id",
    "store_fakeip",
    "store_rdrc",
    "store_dns",
];

const CLASH_API_FIELDS: &[&str] = &[
    "external_controller",
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
    "external_ui_http_client",
    "secret",
    "access_control_allow_origin",
    "access_control_allow_private_network",
    "default_mode",
    // Deprecated since 1.8, migrated to experimental.cache_file:
    "store_mode",
    "store_selected",
    "store_fakeip",
    "cache_file",
    "cache_id",
];

/// Parse `experimental` into typed Clash API + cache config, applying the
/// 1.14 legacy migration rules:
/// - `clash_api.cache_file` (path) / `cache_id` / `store_fakeip` migrate to
///   `experimental.cache_file.*`; setting both with conflicting values is
///   an error, never a silent pick.
/// - `store_mode` / `store_selected` are enabled by default when the cache
///   file is enabled; explicit `false` disables that persistence.
/// Returns `Ok(None)` when neither section is present.
pub fn parse_experimental(cfg: &Value) -> Result<Option<ClashApiConfig>> {
    let Some(exp) = cfg.get("experimental") else {
        return Ok(None);
    };
    if exp.is_null() {
        return Ok(None);
    }
    reject_unknown(
        exp,
        &["cache_file", "clash_api", "v2ray_api", "debug"],
        "experimental",
    )?;
    if let Some(v2) = exp.get("v2ray_api") {
        if !v2.is_null() && v2.as_object().map(|o| !o.is_empty()).unwrap_or(true) {
            return Err(anyhow!(
                "experimental.v2ray_api: unsupported feature (gRPC stats service not implemented in this kernel)"
            ));
        }
    }
    if let Some(dbg) = exp.get("debug") {
        if !dbg.is_null() && dbg.as_object().map(|o| !o.is_empty()).unwrap_or(true) {
            return Err(anyhow!(
                "experimental.debug: unsupported feature (debug options not implemented in this kernel)"
            ));
        }
    }
    let clash = exp.get("clash_api").filter(|v| !v.is_null());
    let cache_sec = exp.get("cache_file").filter(|v| !v.is_null());
    if clash.is_none() && cache_sec.is_none() {
        return Ok(None);
    }

    let mut out = ClashApiConfig {
        default_mode: "rule".into(),
        ..Default::default()
    };
    out.cache.path = "cache.db".into();

    // --- cache_file section (current form) ---
    let mut sec_path: Option<String> = None;
    let mut sec_id: Option<String> = None;
    let mut sec_fakeip: Option<bool> = None;
    if let Some(sec) = cache_sec {
        reject_unknown(sec, CACHE_FILE_FIELDS, "experimental.cache_file")?;
        out.cache.enabled = opt_bool(sec, "enabled", "experimental.cache_file")?.unwrap_or(false);
        sec_path = opt_string(sec, "path", "experimental.cache_file")?;
        sec_id = opt_string(sec, "cache_id", "experimental.cache_file")?;
        sec_fakeip = opt_bool(sec, "store_fakeip", "experimental.cache_file")?;
        for k in ["store_rdrc", "store_dns"] {
            if opt_bool(sec, k, "experimental.cache_file")? == Some(true) {
                return Err(anyhow!(
                    "experimental.cache_file.{k}: unsupported feature (no DNS response-cache layer to persist in this kernel)"
                ));
            }
        }
    }

    // --- clash_api section + legacy migration ---
    let mut legacy_path: Option<String> = None;
    let mut legacy_id: Option<String> = None;
    let mut legacy_fakeip: Option<bool> = None;
    let mut legacy_store_mode: Option<bool> = None;
    let mut legacy_store_selected: Option<bool> = None;
    if let Some(c) = clash {
        reject_unknown(c, CLASH_API_FIELDS, "experimental.clash_api")?;
        out.external_controller =
            opt_string(c, "external_controller", "experimental.clash_api")?.unwrap_or_default();
        out.external_ui =
            opt_string(c, "external_ui", "experimental.clash_api")?.unwrap_or_default();
        out.secret = opt_string(c, "secret", "experimental.clash_api")?.unwrap_or_default();
        if let Some(m) = opt_string(c, "default_mode", "experimental.clash_api")? {
            if !m.is_empty() {
                out.default_mode = m.to_ascii_lowercase();
            }
        }
        out.access_control_allow_private_network = opt_bool(
            c,
            "access_control_allow_private_network",
            "experimental.clash_api",
        )?
        .unwrap_or(false);
        match c.get("access_control_allow_origin") {
            None | Some(Value::Null) => {}
            Some(Value::String(x)) => out.access_control_allow_origin.push(x.clone()),
            Some(Value::Array(items)) => {
                for it in items {
                    let x = it.as_str().ok_or_else(|| {
                        anyhow!("experimental.clash_api.access_control_allow_origin: must be string list")
                    })?;
                    out.access_control_allow_origin.push(x.to_string());
                }
            }
            Some(other) => {
                return Err(anyhow!(
                    "experimental.clash_api.access_control_allow_origin: must be string or string list, got {other}"
                ))
            }
        }
        if let Some(url) = opt_string(c, "external_ui_download_url", "experimental.clash_api")? {
            if !url.is_empty() {
                return Err(anyhow!(
                    "experimental.clash_api.external_ui_download_url: unsupported feature (UI auto-download not implemented; pre-populate external_ui directory)"
                ));
            }
        }
        for k in ["external_ui_download_detour", "external_ui_http_client"] {
            match c.get(k) {
                None | Some(Value::Null) => {}
                Some(Value::String(x)) if x.is_empty() => {}
                Some(_) => {
                    return Err(anyhow!(
                        "experimental.clash_api.{k}: unsupported feature (only used for external UI download, which is not implemented)"
                    ))
                }
            }
        }
        legacy_path = opt_string(c, "cache_file", "experimental.clash_api")?;
        legacy_id = opt_string(c, "cache_id", "experimental.clash_api")?;
        legacy_fakeip = opt_bool(c, "store_fakeip", "experimental.clash_api")?;
        legacy_store_mode = opt_bool(c, "store_mode", "experimental.clash_api")?;
        legacy_store_selected = opt_bool(c, "store_selected", "experimental.clash_api")?;
    }

    // --- merge with conflict detection ---
    let merge_str = |sec: Option<String>, legacy: Option<String>, name: &str| -> Result<Option<String>> {
        match (sec, legacy) {
            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() && a != b => Err(anyhow!(
                "experimental: conflicting {name}: cache_file section '{a}' vs deprecated clash_api field '{b}'"
            )),
            (Some(a), _) if !a.is_empty() => Ok(Some(a)),
            (_, Some(b)) if !b.is_empty() => Ok(Some(b)),
            // Empty string means unset; never clobber the default.
            _ => Ok(None),
        }
    };
    if let Some(p) = merge_str(sec_path, legacy_path.clone(), "cache path")? {
        out.cache.path = p;
    }
    if let Some(i) = merge_str(sec_id, legacy_id, "cache_id")? {
        out.cache.cache_id = i;
    }
    match (sec_fakeip, legacy_fakeip) {
        (Some(a), Some(b)) if a != b => {
            return Err(anyhow!(
                "experimental: conflicting store_fakeip: cache_file section {a} vs deprecated clash_api field {b}"
            ))
        }
        (Some(a), _) => out.cache.store_fakeip = a,
        (_, Some(b)) => out.cache.store_fakeip = b,
        _ => {}
    }
    // Legacy clash_api.cache_file path (or store_*=true) implies enabled,
    // matching pre-1.8 behaviour where the path alone turned the cache on.
    if legacy_path.as_deref().map(|p| !p.is_empty()).unwrap_or(false)
        || legacy_store_mode == Some(true)
        || legacy_store_selected == Some(true)
        || legacy_fakeip == Some(true)
    {
        out.cache.enabled = true;
    }
    out.store_mode = legacy_store_mode.unwrap_or(out.cache.enabled);
    out.store_selected = legacy_store_selected.unwrap_or(out.cache.enabled);
    if !out.cache.enabled {
        out.store_mode = false;
        out.store_selected = false;
        out.cache.store_fakeip = false;
    }
    Ok(Some(out))
}

// ---------------------------------------------------------------------------
// Explicit rejection of assessed-but-unsupported features
// ---------------------------------------------------------------------------

static PARROT_WARN: Once = Once::new();
static BRUTAL_WARN: Once = Once::new();

/// Validate the whole config for features this kernel explicitly does not
/// implement as upstream equivalents. Called from `Engine::new` so `check`
/// and `run` agree.
pub fn validate_unsupported(cfg: &Value) -> Result<()> {
    for v in arr(cfg, "endpoints") {
        if kind_of(v) == "hysteria2"
            && (crate::core::u(v, "up_mbps").unwrap_or(0) > 0
                || crate::core::u(v, "down_mbps").unwrap_or(0) > 0)
        {
            // Bandwidth values are advertised to the peer, but the Brutal
            // congestion controller itself is not in this branch (hy2
            // window/brutal group owns it). Label the approximation
            // loudly instead of silently claiming Brutal behaviour.
            BRUTAL_WARN.call_once(|| {
                tracing::warn!(
                    "hysteria2: up_mbps/down_mbps advertised, but Brutal congestion control                      is not implemented in this kernel yet; Quinn default congestion control                      is used (approximation, not Brutal-equivalent)"
                );
            });
        }
        if kind_of(v) == "tailscale" {
            return Err(anyhow!(
                "endpoint {}: tailscale endpoint unsupported feature (no pure-Rust Tailscale control plane/DERP/MagicDNS equivalent in this kernel; use an external tailscaled)",
                tag_of(v)
            ));
        }
    }
    for v in arr(cfg, "inbounds") {
        if kind_of(v) == "tun" {
            match s(v, "stack").unwrap_or("system") {
                "system" | "" => {}
                "gvisor" | "mixed" => {
                    return Err(anyhow!(
                        "inbound {}: tun stack '{}' unsupported feature (gVisor is a Go userspace stack; this kernel's smoltcp stack is not behaviour-equivalent and is not claimed as gVisor)",
                        tag_of(v),
                        s(v, "stack").unwrap_or("")
                    ))
                }
                other => {
                    return Err(anyhow!(
                        "inbound {}: unknown tun stack '{other}' (expected system|gvisor|mixed in {UPSTREAM_LOCK})",
                        tag_of(v)
                    ))
                }
            }
        }
    }
    for v in arr(cfg, "outbounds") {
        if kind_of(v) == "hysteria2" {
            match v.get("disable_chrome_parrot") {
                Some(Value::Bool(false)) => {
                    return Err(anyhow!(
                        "outbound {}: Chrome QUIC parrot unsupported feature (disable_chrome_parrot=false requests Chrome handshake parroting; this kernel speaks plain Quinn QUIC and does not claim a Chrome fingerprint — set disable_chrome_parrot=true)",
                        tag_of(v)
                    ))
                }
                Some(Value::Bool(true)) | None | Some(Value::Null) => {
                    if v.get("disable_chrome_parrot").is_none() {
                        // Upstream 1.14 defaults parrot ON. Absence keeps
                        // existing configs running but must never be silent.
                        PARROT_WARN.call_once(|| {
                            tracing::warn!(
                                "hysteria2: Chrome QUIC parrot is not implemented in this kernel; \
                                 using plain Quinn QUIC (upstream {UPSTREAM_LOCK} parrots Chrome by default). \
                                 Set disable_chrome_parrot=true to acknowledge."
                            );
                        });
                    }
                }
                Some(other) => {
                    return Err(anyhow!(
                        "outbound {}: disable_chrome_parrot must be bool, got {other}",
                        tag_of(v)
                    ))
                }
            }
        }
        if kind_of(v) == "hysteria2"
            && (crate::core::u(v, "up_mbps").unwrap_or(0) > 0
                || crate::core::u(v, "down_mbps").unwrap_or(0) > 0)
        {
            // Bandwidth values are advertised to the peer, but the Brutal
            // congestion controller itself is not in this branch (hy2
            // window/brutal group owns it). Label the approximation
            // loudly instead of silently claiming Brutal behaviour.
            BRUTAL_WARN.call_once(|| {
                tracing::warn!(
                    "hysteria2: up_mbps/down_mbps advertised, but Brutal congestion control                      is not implemented in this kernel yet; Quinn default congestion control                      is used (approximation, not Brutal-equivalent)"
                );
            });
        }
        if kind_of(v) == "tailscale" {
            return Err(anyhow!(
                "outbound {}: tailscale unsupported feature (use an external tailscaled)",
                tag_of(v)
            ));
        }
    }
    // Typed experimental AST (also rejects v2ray_api/debug/unknown fields).
    parse_experimental(cfg)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_clash_cache_migration() {
        let cfg = json!({"experimental": {"clash_api": {
            "external_controller": "127.0.0.1:9090",
            "cache_file": "legacy.db", "cache_id": "a",
            "store_selected": true, "store_fakeip": true
        }}});
        let c = parse_experimental(&cfg).unwrap().unwrap();
        assert!(c.cache.enabled);
        assert_eq!(c.cache.path, "legacy.db");
        assert_eq!(c.cache.cache_id, "a");
        assert!(c.store_selected && c.cache.store_fakeip);
        assert!(c.store_mode, "store_mode defaults on when cache enabled");
    }

    #[test]
    fn cache_conflict_and_unknown_field_rejected() {
        let conflict = json!({"experimental": {
            "cache_file": {"enabled": true, "path": "a.db"},
            "clash_api": {"cache_file": "b.db"}
        }});
        assert!(parse_experimental(&conflict).unwrap_err().to_string().contains("conflicting"));
        // 1.15-only field must not be silently accepted under the 1.14 lock.
        let future = json!({"experimental": {"clash_api": {"external_ui_update_interval": "1d"}}});
        assert!(parse_experimental(&future).unwrap_err().to_string().contains("unknown field"));
        let rdrc = json!({"experimental": {"cache_file": {"enabled": true, "store_dns": true}}});
        assert!(parse_experimental(&rdrc).unwrap_err().to_string().contains("unsupported"));
    }

    #[test]
    fn unsupported_features_fail_loudly() {
        assert!(validate_unsupported(&json!({"endpoints":[{"type":"tailscale","tag":"ts"}]}))
            .unwrap_err().to_string().contains("tailscale endpoint unsupported"));
        assert!(validate_unsupported(&json!({"inbounds":[{"type":"tun","tag":"tun","stack":"gvisor"}]}))
            .unwrap_err().to_string().contains("not behaviour-equivalent"));
        assert!(validate_unsupported(&json!({"inbounds":[{"type":"tun","tag":"tun","stack":"mixed"}]})).is_err());
        assert!(validate_unsupported(&json!({"inbounds":[{"type":"tun","tag":"tun","stack":"system"}]})).is_ok());
        assert!(validate_unsupported(&json!({"outbounds":[{"type":"hysteria2","tag":"h","disable_chrome_parrot":false}]}))
            .unwrap_err().to_string().contains("Chrome QUIC parrot unsupported"));
        assert!(validate_unsupported(&json!({"outbounds":[{"type":"hysteria2","tag":"h","disable_chrome_parrot":true}]})).is_ok());
    }
}
