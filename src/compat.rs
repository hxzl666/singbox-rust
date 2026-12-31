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

use crate::core::{arr_strict, kind_of, s_strict, tag_of};
use anyhow::{anyhow, Result};
use serde_json::Value;

pub const UPSTREAM_LOCK: &str =
    "sing-box v1.14.11 (revision dd41fd809165ededc39f55d8017713cc7a223b30)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportStatus {
    Implemented,
    Approximate,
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
        note:
            "no pure-Rust Tailscale control plane/DERP/MagicDNS equivalent; use external tailscaled",
    },
    FieldSupport {
        field: "inbounds[type=tun].stack=gvisor|mixed",
        status: SupportStatus::UnsupportedFeature,
        note: "gVisor is a Go userspace stack; smoltcp here is not behaviour-equivalent",
    },
    FieldSupport {
        field: "outbounds[type=hysteria2].disable_chrome_parrot",
        status: SupportStatus::Approximate,
        note: "approximate stock quinn/rustls Chrome QUIC shaping (idle 30s, 6/15MiB windows, 100/103 streams, 1250 MTU, 8B random initial dst CID, 0-len src CID, TLS 1.3 cipher/kx/8-scheme sigalgs order, no 0-RTT/resumption); NOT byte-identical or JA4-equivalent (missing Initial packet chaos/split, Chrome TP encoding/GREASE, X25519MLKEM768 key share, ALPS, trust_anchors, ECH GREASE, extension shuffling, Brotli cert compression, rsa_pkcs1_sha1)",
    },
    FieldSupport {
        field: "experimental.clash_api.external_ui_download_detour|external_ui_http_client",
        status: SupportStatus::UnsupportedFeature,
        note: "UI auto-download uses direct built-in HTTP/HTTPS only; custom detour/http_client not implemented",
    },
    FieldSupport {
        field: "experimental.v2ray_api",
        status: SupportStatus::UnsupportedFeature,
        note: "gRPC stats service not implemented",
    },
    FieldSupport {
        field: "outbounds[type=tor].executable_path|extra_args|torrc",
        status: SupportStatus::UnsupportedFeature,
        note: "embedded pure-Rust arti-client does not spawn an external tor binary or parse tor CLI flags/torrc directives",
    },
];

// Clash mode lives on the Router (Arc<RwLock<String>>, shared with the
// Clash API) — no process-global mode state.

// ---------------------------------------------------------------------------
// Typed AST for experimental.clash_api / experimental.cache_file
// ---------------------------------------------------------------------------

/// Default RDRC TTL matching upstream `sing-box v1.14.11` (`7d = 604800s`).
pub const DEFAULT_RDRC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);

#[derive(Debug, Clone, PartialEq)]
pub struct CacheFileConfig {
    pub enabled: bool,
    pub path: String,
    pub cache_id: String,
    pub store_fakeip: bool,
    pub store_dns: bool,
    pub store_rdrc: bool,
    pub rdrc_timeout: std::time::Duration,
}

impl Default for CacheFileConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: String::new(),
            cache_id: String::new(),
            store_fakeip: false,
            store_dns: false,
            store_rdrc: false,
            rdrc_timeout: DEFAULT_RDRC_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClashApiConfig {
    pub external_controller: String,
    pub external_ui: String,
    pub external_ui_download_url: String,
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
    "rdrc_timeout",
];

/// Parse `experimental` into typed Clash API + cache config, applying the
/// 1.14 legacy migration rules:
/// - `clash_api.cache_file` (path) / `cache_id` / `store_fakeip` migrate to
///   `experimental.cache_file.*`; setting both with conflicting values is
///   an error, never a silent pick.
/// - `store_mode` / `store_selected` are enabled by default when the cache
///   file is enabled; explicit `false` disables that persistence.
///
/// Returns `Ok(None)` when neither section is present.
pub fn parse_experimental(cfg: &Value) -> Result<Option<ClashApiConfig>> {
    let Some(exp) = cfg.get("experimental") else {
        return Ok(None);
    };
    if exp.is_null() {
        return Ok(None);
    }
    parse_experimental_section(exp)
}

/// Shared validator + parser for the `experimental` JSON object.
/// Called by both `validate::validate_experimental` and `parse_experimental`
/// so validate, `Engine::new`, `check`, and `ClashApi::from_config` cannot drift.
pub(crate) fn parse_experimental_section(exp: &Value) -> Result<Option<ClashApiConfig>> {
    reject_unknown(
        exp,
        &["cache_file", "clash_api", "v2ray_api", "debug"],
        "experimental",
    )?;
    if let Some(v2) = exp.get("v2ray_api").filter(|v| !v.is_null()) {
        crate::validate::validate_v2ray_api(v2)?;
    }
    if let Some(dbg) = exp.get("debug").filter(|v| !v.is_null()) {
        crate::validate::validate_debug(dbg)?;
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
    let mut sec_dns: Option<bool> = None;
    let mut sec_rdrc: Option<bool> = None;
    if let Some(sec) = cache_sec {
        reject_unknown(sec, CACHE_FILE_FIELDS, "experimental.cache_file")?;
        out.cache.enabled = opt_bool(sec, "enabled", "experimental.cache_file")?.unwrap_or(false);
        sec_path = opt_string(sec, "path", "experimental.cache_file")?;
        sec_id = opt_string(sec, "cache_id", "experimental.cache_file")?;
        sec_fakeip = opt_bool(sec, "store_fakeip", "experimental.cache_file")?;
        sec_dns = opt_bool(sec, "store_dns", "experimental.cache_file")?;
        sec_rdrc = opt_bool(sec, "store_rdrc", "experimental.cache_file")?;
        if let Some(t) = opt_string(sec, "rdrc_timeout", "experimental.cache_file")? {
            if !t.trim().is_empty() {
                let d = crate::route::parse_duration(&t).map_err(|e| {
                    anyhow!("experimental.cache_file.rdrc_timeout: invalid duration '{t}': {e}")
                })?;
                out.cache.rdrc_timeout = if d.is_zero() { DEFAULT_RDRC_TIMEOUT } else { d };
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
        let parsed = crate::clash_api::parse_and_validate(c)?;
        out.external_controller = parsed.external_controller.unwrap_or_default();
        out.external_ui =
            opt_string(c, "external_ui", "experimental.clash_api")?.unwrap_or_default();
        out.external_ui_download_url = parsed.external_ui_download_url.unwrap_or_default();
        out.secret = parsed.secret.unwrap_or_default();
        out.default_mode = parsed.default_mode;
        out.access_control_allow_origin = parsed.allow_origin;
        out.access_control_allow_private_network = parsed.allow_private_network;
        legacy_path = opt_string(c, "cache_file", "experimental.clash_api")?;
        legacy_id = opt_string(c, "cache_id", "experimental.clash_api")?;
        legacy_fakeip = opt_bool(c, "store_fakeip", "experimental.clash_api")?;
        legacy_store_mode = opt_bool(c, "store_mode", "experimental.clash_api")?;
        legacy_store_selected = opt_bool(c, "store_selected", "experimental.clash_api")?;
    }

    // --- merge with conflict detection ---
    let merge_str = |sec: Option<String>,
                     legacy: Option<String>,
                     name: &str|
     -> Result<Option<String>> {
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
    out.cache.store_dns = sec_dns.unwrap_or(false);
    out.cache.store_rdrc = sec_rdrc.unwrap_or(false);
    // Legacy clash_api.cache_file path (or store_*=true) implies enabled,
    // matching pre-1.8 behaviour where the path alone turned the cache on.
    if legacy_path
        .as_deref()
        .map(|p| !p.is_empty())
        .unwrap_or(false)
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
        out.cache.store_dns = false;
        out.cache.store_rdrc = false;
    }
    if out.cache.store_rdrc {
        static RDRC_DEPRECATION_WARN: std::sync::Once = std::sync::Once::new();
        RDRC_DEPRECATION_WARN.call_once(|| {
            tracing::warn!(
                "experimental.cache_file.store_rdrc is deprecated in sing-box 1.14.0 and will be removed in 1.16.0"
            );
        });
    }
    Ok(Some(out))
}

// ---------------------------------------------------------------------------
// Explicit rejection of assessed-but-unsupported features
// ---------------------------------------------------------------------------

/// Validate the whole config for features this kernel explicitly does not
/// implement as upstream equivalents. Called from `Engine::new` so `check`
/// and `run` agree.
pub fn validate_unsupported(cfg: &Value) -> Result<()> {
    // Wrong-typed type/tag/stack must loud-fail here too, not read
    // as "" and skip the unsupported-feature gates below.
    for section in ["endpoints", "inbounds", "outbounds"] {
        for v in arr_strict(cfg, section, "config")? {
            if !v.is_object() {
                return Err(anyhow!("{section} entry must be a JSON object"));
            }
            s_strict(v, "type", section)?;
            s_strict(v, "tag", section)?;
        }
    }
    for v in arr_strict(cfg, "endpoints", "config")? {
        if kind_of(v) == "tailscale" {
            return Err(anyhow!(
                "endpoint {}: tailscale endpoint unsupported feature (no pure-Rust Tailscale control plane/DERP/MagicDNS equivalent in this kernel; use an external tailscaled)",
                tag_of(v)
            ));
        }
    }
    for v in arr_strict(cfg, "inbounds", "config")? {
        if kind_of(v) == "tun" {
            match s_strict(v, "stack", "tun inbound")?.unwrap_or("system") {
                "system" | "" => {}
                "gvisor" | "mixed" => {
                    return Err(anyhow!(
                        "inbound {}: tun stack '{}' unsupported feature (gVisor is a Go userspace stack; this kernel's smoltcp stack is not behaviour-equivalent and is not claimed as gVisor)",
                        tag_of(v),
                        s_strict(v, "stack", "tun inbound")?.unwrap_or("")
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
    for v in arr_strict(cfg, "outbounds", "config")? {
        if kind_of(v) == "hysteria2"
            && crate::chrome_parrot::parse_hy2_outbound_enabled(v)
                .map_err(|e| anyhow!("outbound {}: {e}", tag_of(v)))?
        {
            crate::chrome_parrot::warn_approx_once();
        }
        if kind_of(v) == "tailscale" {
            return Err(anyhow!(
                "outbound {}: tailscale unsupported feature (use an external tailscaled)",
                tag_of(v)
            ));
        }
        if kind_of(v) == "tor" {
            let ctx = format!("outbound '{}' (tor)", tag_of(v));
            crate::proto_tor::validate_unsupported_tor_fields(v, &ctx)?;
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
    fn compat_store_rdrc_and_timeout_parsing_defaults() {
        // Default rdrc_timeout is 7d (604800s).
        let cfg = json!({
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "store_rdrc": true
                }
            }
        });
        let parsed = parse_experimental(&cfg).unwrap().unwrap();
        assert!(parsed.cache.store_rdrc);
        assert_eq!(parsed.cache.rdrc_timeout, DEFAULT_RDRC_TIMEOUT);

        // Explicit "0" / "0s" / "" fall back to 7d default (matching upstream 1.14.11).
        for zero in ["", "0", "0s"] {
            let c = json!({
                "experimental": {
                    "cache_file": {
                        "enabled": true,
                        "store_rdrc": true,
                        "rdrc_timeout": zero
                    }
                }
            });
            let p = parse_experimental(&c).unwrap().unwrap();
            assert_eq!(p.cache.rdrc_timeout, DEFAULT_RDRC_TIMEOUT, "for '{zero}'");
        }

        // Custom duration ("12h", "2d") parses accurately.
        let c_12h = json!({
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "store_rdrc": true,
                    "rdrc_timeout": "12h"
                }
            }
        });
        let p_12h = parse_experimental(&c_12h).unwrap().unwrap();
        assert_eq!(p_12h.cache.rdrc_timeout, std::time::Duration::from_secs(12 * 3600));

        // Disabled cache clears store_rdrc.
        let c_off = json!({
            "experimental": {
                "cache_file": {
                    "enabled": false,
                    "store_rdrc": true
                }
            }
        });
        let p_off = parse_experimental(&c_off).unwrap().unwrap();
        assert!(!p_off.cache.store_rdrc);

        // Invalid duration fails loudly.
        for bad in ["bogus", "-1s", "7w"] {
            let c_bad = json!({
                "experimental": {
                    "cache_file": {
                        "enabled": true,
                        "rdrc_timeout": bad
                    }
                }
            });
            assert!(
                parse_experimental(&c_bad).is_err(),
                "invalid rdrc_timeout '{bad}' must be rejected"
            );
        }
    }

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
        assert!(parse_experimental(&conflict)
            .unwrap_err()
            .to_string()
            .contains("conflicting"));
        // 1.15-only field must not be silently accepted under the 1.14 lock.
        let future = json!({"experimental": {"clash_api": {"external_ui_update_interval": "1d"}}});
        assert!(parse_experimental(&future)
            .unwrap_err()
            .to_string()
            .contains("unknown field"));
        let rdrc = json!({"experimental": {"cache_file": {"enabled": true, "store_rdrc": true}}});
        let parsed_rdrc = parse_experimental(&rdrc).unwrap().unwrap();
        assert!(parsed_rdrc.cache.store_rdrc);
        assert_eq!(parsed_rdrc.cache.rdrc_timeout, DEFAULT_RDRC_TIMEOUT);
        let dns = json!({"experimental": {"cache_file": {"enabled": true, "store_dns": true}}});
        assert!(parse_experimental(&dns).unwrap().unwrap().cache.store_dns);
        let ui_dl = json!({"experimental": {"clash_api": {
            "external_ui": "ui",
            "external_ui_download_url": "https://example.com/ui.zip"
        }}});
        assert_eq!(
            parse_experimental(&ui_dl)
                .unwrap()
                .unwrap()
                .external_ui_download_url,
            "https://example.com/ui.zip"
        );
        let bad_url = json!({"experimental": {"clash_api": {
            "external_ui_download_url": "ftp://example.com/ui.zip"
        }}});
        assert!(parse_experimental(&bad_url)
            .unwrap_err()
            .to_string()
            .contains("external_ui_download_url"));
        let detour = json!({"experimental": {"clash_api": {
            "external_ui_download_detour": "proxy"
        }}});
        assert!(parse_experimental(&detour)
            .unwrap_err()
            .to_string()
            .contains("external_ui_download_detour"));
        let http_client = json!({"experimental": {"clash_api": {
            "external_ui_http_client": "custom"
        }}});
        assert!(parse_experimental(&http_client)
            .unwrap_err()
            .to_string()
            .contains("external_ui_http_client"));
    }

    #[test]
    fn unsupported_features_fail_loudly() {
        assert!(
            validate_unsupported(&json!({"endpoints":[{"type":"tailscale","tag":"ts"}]}))
                .unwrap_err()
                .to_string()
                .contains("tailscale endpoint unsupported")
        );
        assert!(validate_unsupported(
            &json!({"inbounds":[{"type":"tun","tag":"tun","stack":"gvisor"}]})
        )
        .unwrap_err()
        .to_string()
        .contains("not behaviour-equivalent"));
        assert!(validate_unsupported(
            &json!({"inbounds":[{"type":"tun","tag":"tun","stack":"mixed"}]})
        )
        .is_err());
        assert!(validate_unsupported(
            &json!({"inbounds":[{"type":"tun","tag":"tun","stack":"system"}]})
        )
        .is_ok());
        assert!(validate_unsupported(
            &json!({"outbounds":[{"type":"hysteria2","tag":"h","disable_chrome_parrot":false}]})
        )
        .is_ok());
        assert!(validate_unsupported(
            &json!({"outbounds":[{"type":"hysteria2","tag":"h","disable_chrome_parrot":true}]})
        )
        .is_ok());
        assert!(validate_unsupported(
            &json!({"outbounds":[{"type":"hysteria2","tag":"h","disable_chrome_parrot":null}]})
        )
        .is_ok());
        assert!(
            validate_unsupported(&json!({"outbounds":[{"type":"hysteria2","tag":"h"}]})).is_ok()
        );
        assert!(validate_unsupported(
            &json!({"outbounds":[{"type":"hysteria2","tag":"h","disable_chrome_parrot":"false"}]})
        )
        .unwrap_err()
        .to_string()
        .contains("disable_chrome_parrot"));
        // Tor unsupported upstream process-wrapper fields: zero-values ok, non-empty loud fail
        assert!(validate_unsupported(&json!({"outbounds":[{
            "type":"tor","tag":"t","data_directory":"/tmp/t",
            "executable_path":"","extra_args":[],"torrc":{}
        }]}))
        .is_ok());
        assert!(validate_unsupported(&json!({"outbounds":[{
            "type":"tor","tag":"t","data_directory":"/tmp/t",
            "executable_path":null,"extra_args":null,"torrc":null
        }]}))
        .is_ok());
        assert!(validate_unsupported(&json!({"outbounds":[{
            "type":"tor","tag":"t","data_directory":"/tmp/t",
            "executable_path":"/usr/bin/tor"
        }]}))
        .unwrap_err()
        .to_string()
        .contains("executable_path is unsupported"));
        assert!(validate_unsupported(&json!({"outbounds":[{
            "type":"tor","tag":"t","data_directory":"/tmp/t",
            "extra_args":["--SocksPort","0"]
        }]}))
        .unwrap_err()
        .to_string()
        .contains("extra_args is unsupported"));
        assert!(validate_unsupported(&json!({"outbounds":[{
            "type":"tor","tag":"t","data_directory":"/tmp/t",
            "torrc":{"ExitNodes":"{us}"}
        }]}))
        .unwrap_err()
        .to_string()
        .contains("torrc is unsupported"));
    }
}
