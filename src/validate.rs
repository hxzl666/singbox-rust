//! Strict configuration validator: ensures no upstream sing-box parameter is
//! silently ignored. Every parameter is either wired in this kernel, accepted
//! when disabled/default, or rejected with an explicit error naming the field.

use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::HashSet;

/// Top-level keys permitted in a sing-box configuration.
const TOP_LEVEL_KEYS: &[&str] = &[
    "$schema",
    "log",
    "dns",
    "ntp",
    "endpoints",
    "inbounds",
    "outbounds",
    "route",
    "experimental",
    "certificate",
    "certificate_providers",
    "services",
    "http_clients",
    "network_namespaces",
];

const LOG_KEYS: &[&str] = &["disabled", "level", "output", "timestamp"];
const LOG_LEVELS: &[&str] = &["trace", "debug", "info", "warn", "error", "fatal", "panic"];

const NTP_KEYS: &[&str] = &[
    "enabled",
    "server",
    "server_port",
    "interval",
    "write_to_system",
    // Common dial fields accepted when ntp.enabled == false
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "bind_address_no_port",
    "protect_path",
];

const EXPERIMENTAL_KEYS: &[&str] = &["clash_api", "v2ray_api", "cache_file", "debug"];
const V2RAY_API_KEYS: &[&str] = &["listen", "stats"];
const V2RAY_API_STATS_KEYS: &[&str] = &["enabled", "inbounds", "outbounds", "users"];
const CACHE_FILE_KEYS: &[&str] = &[
    "enabled",
    "path",
    "cache_id",
    "store_fakeip",
    "store_rdrc",
    "rdrc_timeout",
];
const DEBUG_KEYS: &[&str] = &[
    "listen",
    "gc_percent",
    "max_stack",
    "max_threads",
    "panic_on_fault",
    "trace_back",
    "memory_limit",
    "oom_killer",
];

/// Common sing-box dialer fields NOT wired in core (error if set non-default).
/// `detour` is handled separately because shadowsocks/shadowtls/snell/mieru wire it.
const UNWIRED_DIAL_FIELDS: &[&str] = &[
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "bind_address_no_port",
    "protect_path",
];

/// Common sing-box listener fields NOT wired in core (error if set non-default).
/// `detour` is handled separately because shadowtls inbound wires it.
const UNWIRED_LISTEN_FIELDS: &[&str] = &[
    "bind_interface",
    "routing_mark",
    "reuse_addr",
    "netns",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "udp_timeout",
    "sniff",
    "sniff_override_destination",
    "sniff_timeout",
    "domain_strategy",
    "udp_disable_domain_unmapping",
];

/// Inbound types actually served by `engine::serve_inbound`.
pub const SUPPORTED_INBOUND_TYPES: &[&str] = &[
    "socks",
    "http",
    "mixed",
    "shadowsocks",
    "shadowtls",
    "snell",
    "mieru",
    "vmess",
    "vless",
    "trojan",
    "anytls",
    "tun",
    "tproxy",
    "redirect",
    "hysteria2",
    "tuic",
    "naive",
];

/// Outbound types built by `engine::build_outbound`.
pub const SUPPORTED_OUTBOUND_TYPES: &[&str] = &[
    "direct",
    "block",
    "dns",
    "selector",
    "urltest",
    "socks",
    "http",
    "shadowsocks",
    "shadowtls",
    "snell",
    "mieru",
    "vless",
    "trojan",
    "anytls",
    "naive",
    "vmess",
    "hysteria2",
    "tuic",
    "masque",
    "wireguard",
    "openvpn",
    "psiphon",
];

const DETOUR_OUTBOUND_TYPES: &[&str] = &["shadowsocks", "shadowtls", "snell", "mieru", "naive"];

/// Route-level wired fields.
const ROUTE_WIRED_KEYS: &[&str] = &["final", "rules", "rule_set"];

/// Route-level upstream fields not implemented in this kernel (error if set non-default).
const ROUTE_UNWIRED_KEYS: &[&str] = &[
    "auto_detect_interface",
    "override_android_vpn",
    "default_interface",
    "default_mark",
    "default_domain_resolver",
    "default_network_strategy",
    "default_network_type",
    "default_fallback_network_type",
    "default_fallback_delay",
    "find_process",
    "geoip",
    "geosite",
    "network_strategy",
];

/// Wired route-rule matcher & structural keys.
const ROUTE_RULE_MATCHER_KEYS: &[&str] = &[
    "type",
    "mode",
    "rules",
    "invert",
    "inbound",
    "protocol",
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "ip_cidr",
    "ip_is_private",
    "source_ip_cidr",
    "source_ip_is_private",
    "port",
    "port_range",
    "source_port",
    "source_port_range",
    "network",
    "query_type",
    "rule_set",
    "clash_mode",
];

/// Wired route-rule action keys (only valid on top-level route rules, not inside headless rule_set).
const ROUTE_RULE_ACTION_KEYS: &[&str] = &[
    "action",
    "outbound",
    "sniffer",
    "override_destination",
    "server",
    "strategy",
    "disable_cache",
    "method",
    "no_drop",
];

/// Never-match OS/device/session metadata matchers that must explicitly error.
pub const ROUTE_UNSUPPORTED_METADATA_MATCHERS: &[&str] = &[
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "wifi_ssid",
    "wifi_bssid",
    "network_type",
    "network_is_expensive",
    "network_is_constrained",
    "default_interface_address",
    "auth_user",
    "source_mac_address",
    "source_hostname",
    "preferred_by",
    "network_interface_address",
    "user",
    "user_id",
    "client",
];

/// Other upstream route-rule fields not wired in this kernel (error if set non-default).
const ROUTE_RULE_UNWIRED_KEYS: &[&str] = &[
    "ip_version",
    "rule_set_ip_cidr_match_source",
    "rule_set_ip_cidr_accept_empty",
    "geoip",
    "geosite",
    "source_geoip",
    "timeout",
    "rewrite_ttl",
    "client_subnet",
    "override_address",
    "override_port",
    "network_strategy",
    "fallback_delay",
    "udp_disable_domain_unmapping",
    "udp_connect",
    "udp_timeout",
    "tls_fragment",
    "tls_fragment_fallback_delay",
    "tls_record_fragment",
];

const WIREGUARD_KEYS: &[&str] = &[
    "tag",
    "type",
    "system",
    "name",
    "mtu",
    "address",
    "local_address",
    "private_key",
    "listen_port",
    "peers",
    "udp_timeout",
    "workers",
    "peer_public_key",
    "server",
    "server_port",
    "allowed_ips",
    "pre_shared_key",
    "persistent_keepalive_interval",
    "reserved",
];

const WIREGUARD_PEER_KEYS: &[&str] = &[
    "public_key",
    "endpoint",
    "address",
    "port",
    "allowed_ips",
    "pre_shared_key",
    "persistent_keepalive_interval",
    "reserved",
];

const TLS_WIRED_KEYS: &[&str] = &[
    "enabled",
    "server_name",
    "insecure",
    "alpn",
    "certificate",
    "certificate_path",
    "key",
    "key_path",
    "reality",
];

const TLS_UNWIRED_KEYS: &[&str] = &[
    "disable_sni",
    "min_version",
    "max_version",
    "cipher_suites",
    "curve_preferences",
    "client_authentication",
    "client_certificate",
    "client_certificate_path",
    "client_key",
    "client_key_path",
    "certificate_public_key_sha256",
    "fragment",
    "fragment_fallback_delay",
    "record_fragment",
    "kernel_tx",
    "kernel_rx",
    "ktls",
];

const TLS_ACME_KEYS: &[&str] = &[
    "enabled",
    "domain",
    "data_directory",
    "default_server_name",
    "email",
    "provider",
    "disable_http_challenge",
    "disable_tls_alpn_challenge",
    "alternative_http_port",
    "alternative_tls_port",
    "external_account",
    "dns01_challenge",
];

const TLS_ECH_KEYS: &[&str] = &[
    "enabled",
    "pq_signature_schemes_enabled",
    "dynamic_record_sizing_disabled",
    "config",
    "config_path",
    "key",
    "key_path",
    "query_server_name",
];

const TLS_UTLS_KEYS: &[&str] = &["enabled", "fingerprint"];

const TLS_REALITY_KEYS: &[&str] = &[
    "enabled",
    "public_key",
    "private_key",
    "short_id",
    "handshake",
    "max_time_difference",
    "mldsa65_verify",
    "mldsa65_seed",
    "mldsa65Verify",
    "mldsa65Seed",
];

const MULTIPLEX_KEYS: &[&str] = &[
    "enabled",
    "protocol",
    "max_connections",
    "min_streams",
    "max_streams",
    "padding",
    "brutal",
];

fn is_non_default(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u != 0
            } else if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(f) = n.as_f64() {
                f != 0.0
            } else {
                true
            }
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// JSON type check for known bool/uint/string fields: a present
/// field of the wrong type (e.g. `"auto_redirect": "true"`,
/// `"udp_nat_max": "1024"`) must loud-fail instead of reading as
/// the field default and bypassing the unimplemented-field gates
/// below (`is_non_default` alone accepts default-like wrong types
/// such as `0`/`""`/`false` for any field).
fn validate_field_types(
    v: &Value,
    ctx: &str,
    bools: &[&str],
    uints: &[&str],
    strings: &[&str],
) -> Result<()> {
    for k in bools {
        crate::core::b_strict(v, k, ctx)?;
    }
    for k in uints {
        crate::core::u_strict(v, k, ctx)?;
    }
    for k in strings {
        crate::core::s_strict(v, k, ctx)?;
    }
    Ok(())
}

/// Top-level strict configuration validation. Called from `Engine::new` (enforced
/// by both `check` and `run`).
pub fn validate_config(cfg: &Value) -> Result<()> {
    let obj = cfg
        .as_object()
        .ok_or_else(|| anyhow!("config root must be a JSON object"))?;

    // 1. Top-level keys
    for k in obj.keys() {
        if !TOP_LEVEL_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("unknown top-level config field '{k}'"));
        }
    }

    // 1b. Optional JSON schema URI
    if let Some(v) = obj.get("$schema").filter(|v| !v.is_null()) {
        if !v.is_string() {
            return Err(anyhow!("$schema must be a string"));
        }
    }

    // 1c. Unimplemented top-level array sections (empty/absent ok, non-empty -> explicit error)
    for section in ["services", "http_clients", "network_namespaces"] {
        if let Some(v) = obj.get(section).filter(|v| !v.is_null()) {
            let arr = v
                .as_array()
                .ok_or_else(|| anyhow!("{section} not implemented (must be an array)"))?;
            if !arr.is_empty() {
                return Err(anyhow!("{section} not implemented"));
            }
        }
    }

    // 2. Global scan for tls.acme / tls.certificate_provider anywhere in config
    scan_tls_forbidden_anywhere(cfg, "$")?;

    // 3. log
    if let Some(v) = obj.get("log").filter(|v| !v.is_null()) {
        validate_log(v)?;
    }

    // 4. ntp
    if let Some(v) = obj.get("ntp").filter(|v| !v.is_null()) {
        validate_ntp(v)?;
    }

    // 5. certificate / certificate_providers
    if let Some(v) = obj.get("certificate").filter(|v| !v.is_null()) {
        validate_certificate(v)?;
    }
    if let Some(v) = obj.get("certificate_providers").filter(|v| !v.is_null()) {
        validate_certificate_providers(v)?;
    }

    // 6. experimental
    if let Some(v) = obj.get("experimental").filter(|v| !v.is_null()) {
        validate_experimental(v)?;
    }

    // 7 & 9. endpoints + outbounds share one tag namespace in Registry.
    let mut outbound_tags = HashSet::new();
    if let Some(v) = obj.get("endpoints").filter(|v| !v.is_null()) {
        validate_endpoints(v, &mut outbound_tags)?;
    }

    // 8. inbounds
    if let Some(v) = obj.get("inbounds").filter(|v| !v.is_null()) {
        validate_inbounds(v)?;
    }

    // 9. outbounds
    if let Some(v) = obj.get("outbounds").filter(|v| !v.is_null()) {
        validate_outbounds(v, &mut outbound_tags)?;
    }

    // 10. route (note: Router::new also calls validate_route_section + checks route.final)
    if let Some(v) = obj.get("route").filter(|v| !v.is_null()) {
        validate_route_section(v)?;
    }

    Ok(())
}

/// Recursively scan the entire config for `tls.acme` (enabled != false) and
/// `tls.certificate_provider` so they are rejected anywhere they appear.
fn scan_tls_forbidden_anywhere(v: &Value, path: &str) -> Result<()> {
    match v {
        Value::Object(map) => {
            if let Some(tls) = map.get("tls").filter(|t| t.is_object()) {
                check_tls_acme_and_provider(tls, &format!("{path}.tls"))?;
            }
            for (k, child) in map {
                if k == "tls" {
                    continue;
                }
                scan_tls_forbidden_anywhere(child, &format!("{path}.{k}"))?;
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                scan_tls_forbidden_anywhere(item, &format!("{path}[{i}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_tls_acme_and_provider(tls: &Value, ctx: &str) -> Result<()> {
    if let Some(acme) = tls.get("acme").filter(|a| !a.is_null()) {
        let Some(acme_obj) = acme.as_object() else {
            return Err(anyhow!(
                "{ctx}: tls.acme not implemented (use certificate_path/key_path)"
            ));
        };
        for k in acme_obj.keys() {
            if !TLS_ACME_KEYS.contains(&k.as_str()) {
                return Err(anyhow!("{ctx}.acme: unknown field '{k}'"));
            }
        }
        if acme_obj.get("enabled") != Some(&Value::Bool(false)) {
            return Err(anyhow!(
                "{ctx}: tls.acme not implemented (use certificate_path/key_path)"
            ));
        }
    }
    if let Some(cp) = tls.get("certificate_provider").filter(|x| !x.is_null()) {
        let non_empty = match cp {
            Value::String(s) => !s.is_empty(),
            _ => true,
        };
        if non_empty {
            return Err(anyhow!("{ctx}: tls.certificate_provider not implemented"));
        }
    }
    Ok(())
}

pub fn validate_log(v: &Value) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("log must be a JSON object"))?;
    for (k, val) in obj {
        if !LOG_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("log: unknown field '{k}'"));
        }
        match k.as_str() {
            "disabled" | "timestamp" => {
                if !val.is_null() && !val.is_boolean() {
                    return Err(anyhow!("log.{k} must be a boolean"));
                }
            }
            "output" => {
                if !val.is_null() && !val.is_string() {
                    return Err(anyhow!("log.output must be a string"));
                }
            }
            "level" if !val.is_null() => {
                let lvl = val
                    .as_str()
                    .ok_or_else(|| anyhow!("log.level must be a string"))?
                    .to_ascii_lowercase();
                if !lvl.is_empty() && !LOG_LEVELS.contains(&lvl.as_str()) {
                    return Err(anyhow!(
                        "log.level: unknown level '{lvl}' (expected trace|debug|info|warn|error|fatal|panic)"
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_ntp(v: &Value) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("ntp must be a JSON object"))?;
    for k in obj.keys() {
        if !NTP_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("ntp: unknown field '{k}'"));
        }
    }
    if obj.get("enabled") != Some(&Value::Bool(false)) {
        return Err(anyhow!("ntp not implemented"));
    }
    Ok(())
}

fn validate_certificate(v: &Value) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("certificate not implemented (must be an object)"))?;
    if !obj.is_empty() {
        return Err(anyhow!("certificate section not implemented"));
    }
    Ok(())
}

fn validate_certificate_providers(v: &Value) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("certificate_providers not implemented (must be an array)"))?;
    if !arr.is_empty() {
        return Err(anyhow!("certificate_providers not implemented"));
    }
    Ok(())
}

fn validate_experimental(v: &Value) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("experimental must be a JSON object"))?;
    for (k, val) in obj {
        if !EXPERIMENTAL_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("experimental: unknown field '{k}'"));
        }
        if val.is_null() {
            continue;
        }
        match k.as_str() {
            "clash_api" => {
                crate::clash_api::parse_and_validate(val)?;
            }
            "v2ray_api" => {
                let va = val
                    .as_object()
                    .ok_or_else(|| anyhow!("experimental.v2ray_api must be a JSON object"))?;
                for vk in va.keys() {
                    if !V2RAY_API_KEYS.contains(&vk.as_str()) {
                        return Err(anyhow!("experimental.v2ray_api: unknown field '{vk}'"));
                    }
                }
                if let Some(listen) = va.get("listen") {
                    if !listen.is_null() && !listen.is_string() {
                        return Err(anyhow!("experimental.v2ray_api.listen must be a string"));
                    }
                    if is_non_default(listen) {
                        return Err(anyhow!(
                            "experimental.v2ray_api not implemented (listen is unsupported)"
                        ));
                    }
                }
                if let Some(stats) = va.get("stats").filter(|s| !s.is_null()) {
                    let sobj = stats.as_object().ok_or_else(|| {
                        anyhow!("experimental.v2ray_api.stats must be a JSON object")
                    })?;
                    for (sk, sv) in sobj {
                        if !V2RAY_API_STATS_KEYS.contains(&sk.as_str()) {
                            return Err(anyhow!(
                                "experimental.v2ray_api.stats: unknown field '{sk}'"
                            ));
                        }
                        if sv.is_null() {
                            continue;
                        }
                        match sk.as_str() {
                            "enabled" => {
                                if !sv.is_boolean() {
                                    return Err(anyhow!(
                                        "experimental.v2ray_api.stats.enabled must be a boolean"
                                    ));
                                }
                            }
                            "inbounds" | "outbounds" | "users" => {
                                validate_str_or_str_array(
                                    sv,
                                    &format!("experimental.v2ray_api.stats.{sk}"),
                                )?;
                            }
                            _ => {}
                        }
                    }
                    if sobj.get("enabled") == Some(&Value::Bool(true))
                        || sobj.values().any(is_non_default)
                    {
                        return Err(anyhow!("experimental.v2ray_api.stats is not implemented"));
                    }
                }
            }
            "cache_file" => {
                let cf = val
                    .as_object()
                    .ok_or_else(|| anyhow!("experimental.cache_file must be a JSON object"))?;
                for ck in cf.keys() {
                    if !CACHE_FILE_KEYS.contains(&ck.as_str()) {
                        return Err(anyhow!("experimental.cache_file: unknown field '{ck}'"));
                    }
                }
                // cache_file is implemented (clash_api::CacheStore);
                // store_dns/store_rdrc remain loud errors via compat.
                for k in ["store_dns", "store_rdrc"] {
                    if cf.get(k) == Some(&Value::Bool(true)) {
                        return Err(anyhow!(
                            "experimental.cache_file.{k}: unsupported feature (no DNS response-cache layer to persist in this kernel)"
                        ));
                    }
                }
            }
            "debug" => {
                let dbg = val
                    .as_object()
                    .ok_or_else(|| anyhow!("experimental.debug must be a JSON object"))?;
                for (dk, dv) in dbg {
                    if !DEBUG_KEYS.contains(&dk.as_str()) {
                        return Err(anyhow!("experimental.debug: unknown field '{dk}'"));
                    }
                    if is_non_default(dv) {
                        return Err(anyhow!("experimental.debug.{dk} not implemented"));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_endpoints(v: &Value, seen_tags: &mut HashSet<String>) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("endpoints must be a JSON array"))?;
    for (idx, ep) in arr.iter().enumerate() {
        let obj = ep
            .as_object()
            .ok_or_else(|| anyhow!("endpoints[{idx}] must be a JSON object"))?;
        if let Some(tag_val) = obj.get("tag").filter(|x| !x.is_null()) {
            let tag = tag_val
                .as_str()
                .ok_or_else(|| anyhow!("endpoints[{idx}].tag must be a string"))?;
            if !tag.is_empty() && !seen_tags.insert(tag.to_string()) {
                return Err(anyhow!("duplicate outbound/endpoint tag '{tag}'"));
            }
        }
        let kind = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");
        match kind {
            "wireguard" => validate_wireguard_endpoint(ep, &format!("endpoints[{idx}]"))?,
            "tailscale" => return Err(anyhow!("tailscale endpoint not implemented")),
            other => return Err(anyhow!("unsupported endpoint type: '{other}'")),
        }
    }
    Ok(())
}

fn validate_wireguard_endpoint(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    validate_field_types(
        v,
        ctx,
        &["system", "gso"],
        &[
            "mtu",
            "listen_port",
            "workers",
            "udp_nat_max",
            "server_port",
            "persistent_keepalive_interval",
        ],
        &[
            "name",
            "interface_name",
            "network",
            "server",
            "private_key",
            "peer_public_key",
            "pre_shared_key",
            "udp_mapping",
            "udp_filtering",
        ],
    )?;
    if obj.get("system") == Some(&Value::Bool(true)) {
        return Err(anyhow!(
            "{ctx}: wireguard system: true is not implemented (userspace stack only)"
        ));
    }
    for (k, val) in obj {
        let ks = k.as_str();
        if WIREGUARD_KEYS.contains(&ks) {
            continue;
        }
        if ks == "detour" || UNWIRED_DIAL_FIELDS.contains(&ks) {
            if is_non_default(val) {
                return Err(anyhow!(
                    "{ctx} (wireguard): dial field '{k}' is not implemented"
                ));
            }
            continue;
        }
        if matches!(ks, "gso" | "network" | "interface_name") {
            if is_non_default(val) {
                return Err(anyhow!("{ctx} (wireguard): field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx} (wireguard): unknown field '{k}'"));
    }
    if let Some(peers) = obj.get("peers").and_then(|p| p.as_array()) {
        for (pi, peer) in peers.iter().enumerate() {
            let pobj = peer
                .as_object()
                .ok_or_else(|| anyhow!("{ctx}.peers[{pi}] must be a JSON object"))?;
            for pk in pobj.keys() {
                if !WIREGUARD_PEER_KEYS.contains(&pk.as_str()) {
                    return Err(anyhow!("{ctx}.peers[{pi}]: unknown field '{pk}'"));
                }
            }
            validate_field_types(
                peer,
                &format!("{ctx}.peers[{pi}]"),
                &[],
                &["port", "persistent_keepalive_interval"],
                &["public_key", "endpoint", "address", "pre_shared_key"],
            )?;
        }
    }
    Ok(())
}

fn validate_str_or_str_array(v: &Value, ctx: &str) -> Result<()> {
    match v {
        Value::Null | Value::String(_) => Ok(()),
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                if !item.is_string() {
                    return Err(anyhow!("{ctx}[{i}] must be a string"));
                }
            }
            Ok(())
        }
        _ => Err(anyhow!("{ctx} must be a string or array of strings")),
    }
}

fn validate_port_val(v: &Value, ctx: &str) -> Result<()> {
    let check_one = |item: &Value, label: &str| -> Result<()> {
        let Some(n) = item.as_u64() else {
            return Err(anyhow!("{label} must be a port number (0..=65535)"));
        };
        if n > u16::MAX as u64 {
            return Err(anyhow!("{label} port {n} out of range (0..=65535)"));
        }
        Ok(())
    };
    match v {
        Value::Null => Ok(()),
        Value::Number(_) => check_one(v, ctx),
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                check_one(item, &format!("{ctx}[{i}]"))?;
            }
            Ok(())
        }
        _ => Err(anyhow!(
            "{ctx} must be a port number or array of port numbers"
        )),
    }
}

fn validate_query_type_val(v: &Value, ctx: &str) -> Result<()> {
    let check_one = |item: &Value, label: &str| -> Result<()> {
        match item {
            Value::String(_) => Ok(()),
            Value::Number(n) => {
                let Some(u) = n.as_u64() else {
                    return Err(anyhow!("{label} must be a string or u16 integer"));
                };
                if u > u16::MAX as u64 {
                    return Err(anyhow!("{label} query_type {u} out of u16 range"));
                }
                Ok(())
            }
            _ => Err(anyhow!("{label} must be a string or u16 integer")),
        }
    };
    match v {
        Value::Null => Ok(()),
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                check_one(item, &format!("{ctx}[{i}]"))?;
            }
            Ok(())
        }
        other => check_one(other, ctx),
    }
}

/// Validate the `route` section (also called directly from `Router::new`).
pub fn validate_route_section(v: &Value) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("route must be a JSON object"))?;
    for (k, val) in obj {
        let ks = k.as_str();
        if ROUTE_WIRED_KEYS.contains(&ks) {
            continue;
        }
        if ROUTE_UNWIRED_KEYS.contains(&ks) {
            if is_non_default(val) {
                return Err(anyhow!("route: field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("route: unknown field '{k}'"));
    }
    if let Some(final_val) = obj.get("final").filter(|x| !x.is_null()) {
        if !final_val.is_string() {
            return Err(anyhow!("route.final must be a string"));
        }
    }
    if let Some(rs_val) = obj.get("rule_set").filter(|x| !x.is_null()) {
        let arr = rs_val
            .as_array()
            .ok_or_else(|| anyhow!("route.rule_set must be a JSON array"))?;
        let mut seen_rs = HashSet::new();
        for (idx, rs) in arr.iter().enumerate() {
            validate_rule_set_entry(rs, idx, &mut seen_rs)?;
        }
    }
    if let Some(rules_val) = obj.get("rules").filter(|x| !x.is_null()) {
        let arr = rules_val
            .as_array()
            .ok_or_else(|| anyhow!("route.rules must be a JSON array"))?;
        for (idx, r) in arr.iter().enumerate() {
            validate_route_rule(r, true, &format!("route.rules[{idx}]"))?;
        }
    }
    Ok(())
}

fn validate_rule_set_entry(v: &Value, idx: usize, seen_tags: &mut HashSet<String>) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("route.rule_set[{idx}] must be a JSON object"))?;
    if let Some(tag_val) = obj.get("tag").filter(|x| !x.is_null()) {
        let tag = tag_val
            .as_str()
            .ok_or_else(|| anyhow!("route.rule_set[{idx}].tag must be a string"))?;
        if !tag.is_empty() && !seen_tags.insert(tag.to_string()) {
            return Err(anyhow!("duplicate rule_set tag '{tag}'"));
        }
    }
    let rs_type = match obj.get("type") {
        Some(Value::String(t)) if !t.is_empty() => t.as_str(),
        None | Some(Value::Null) if obj.get("rules").and_then(|x| x.as_array()).is_some() => {
            "inline"
        }
        Some(Value::String(_)) | None | Some(Value::Null) => {
            return Err(anyhow!("route.rule_set[{idx}]: missing type"))
        }
        Some(_) => return Err(anyhow!("route.rule_set[{idx}].type must be a string")),
    };
    let allowed: &[&str] = match rs_type {
        "inline" => &["tag", "type", "rules"],
        "local" => &["tag", "type", "format", "path"],
        "remote" => &[
            "tag",
            "type",
            "format",
            "url",
            "download_detour",
            "update_interval",
            "tls",
        ],
        other => return Err(anyhow!("route.rule_set[{idx}]: unsupported type '{other}'")),
    };
    for (k, val) in obj {
        let ks = k.as_str();
        if !allowed.contains(&ks) {
            return Err(anyhow!(
                "route.rule_set[{idx}] (type '{rs_type}'): unknown field '{k}'"
            ));
        }
        if val.is_null() {
            continue;
        }
        if matches!(
            ks,
            "tag" | "type" | "format" | "path" | "url" | "download_detour" | "update_interval"
        ) && !val.is_string()
        {
            return Err(anyhow!("route.rule_set[{idx}].{k} must be a string"));
        }
    }
    if let Some(tls) = obj.get("tls").filter(|x| !x.is_null()) {
        validate_tls(tls, &format!("route.rule_set[{idx}].tls"))?;
    }
    if rs_type == "inline" {
        if let Some(rules_val) = obj.get("rules").filter(|x| !x.is_null()) {
            let rules = rules_val
                .as_array()
                .ok_or_else(|| anyhow!("route.rule_set[{idx}].rules must be a JSON array"))?;
            for (ri, r) in rules.iter().enumerate() {
                validate_route_rule(r, false, &format!("route.rule_set[{idx}].rules[{ri}]"))?;
            }
        }
    }
    Ok(())
}

/// Validate a route rule (top-level or nested logical sub-rule, or headless rule_set rule).
pub fn validate_route_rule(v: &Value, allow_action: bool, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;

    let rule_type = match obj.get("type") {
        None | Some(Value::Null) => "default",
        Some(Value::String(s)) if s.is_empty() => "default",
        Some(Value::String(s)) if s == "default" || s == "logical" => s.as_str(),
        Some(Value::String(other)) => {
            return Err(anyhow!("{ctx}.type: unsupported rule type '{other}'"));
        }
        Some(_) => return Err(anyhow!("{ctx}.type must be a string")),
    };

    let eff_action = if allow_action {
        match obj.get("action") {
            None | Some(Value::Null) => "route",
            Some(Value::String(s)) if s.is_empty() => "route",
            Some(Value::String(s)) => {
                if !matches!(
                    s.as_str(),
                    "route" | "reject" | "sniff" | "resolve" | "hijack-dns"
                ) {
                    return Err(anyhow!("{ctx}.action: unsupported action '{s}'"));
                }
                s.as_str()
            }
            Some(_) => return Err(anyhow!("{ctx}.action must be a string")),
        }
    } else {
        ""
    };

    for (k, val) in obj {
        let ks = k.as_str();
        if ROUTE_UNSUPPORTED_METADATA_MATCHERS.contains(&ks) {
            if is_non_default(val) {
                return Err(anyhow!(
                    "{ctx}: unsupported metadata matcher '{k}' is not implemented"
                ));
            }
            continue;
        }
        if ROUTE_RULE_MATCHER_KEYS.contains(&ks) {
            if val.is_null() {
                continue;
            }
            match ks {
                "type" => {} // already checked above
                "mode" => {
                    if rule_type != "logical" {
                        return Err(anyhow!("{ctx}.mode is only valid for logical rules"));
                    }
                    let Some(m) = val.as_str() else {
                        return Err(anyhow!("{ctx}.mode must be a string ('and' or 'or')"));
                    };
                    if !matches!(m, "and" | "or") {
                        return Err(anyhow!("{ctx}.mode: invalid logical mode '{m}'"));
                    }
                }
                "rules" => {
                    if rule_type != "logical" {
                        return Err(anyhow!("{ctx}.rules is only valid for logical rules"));
                    }
                    if !val.is_array() {
                        return Err(anyhow!("{ctx}.rules must be a JSON array"));
                    }
                }
                "invert" | "ip_is_private" | "source_ip_is_private" => {
                    if !val.is_boolean() {
                        return Err(anyhow!("{ctx}.{k} must be a boolean"));
                    }
                }
                "clash_mode" => {
                    if !val.is_string() {
                        return Err(anyhow!("{ctx}.clash_mode must be a string"));
                    }
                }
                "inbound" | "protocol" | "domain" | "domain_suffix" | "domain_keyword"
                | "domain_regex" | "ip_cidr" | "source_ip_cidr" | "port_range"
                | "source_port_range" | "network" | "rule_set" => {
                    validate_str_or_str_array(val, &format!("{ctx}.{k}"))?;
                }
                "port" | "source_port" => {
                    validate_port_val(val, &format!("{ctx}.{k}"))?;
                }
                "query_type" => {
                    validate_query_type_val(val, &format!("{ctx}.query_type"))?;
                }
                _ => {}
            }
            continue;
        }
        if allow_action && ROUTE_RULE_ACTION_KEYS.contains(&ks) {
            if val.is_null() {
                continue;
            }
            match ks {
                "action" => {} // already checked above
                "outbound" => {
                    if eff_action != "route" {
                        return Err(anyhow!(
                            "{ctx}: field 'outbound' is only valid for action 'route' (got '{eff_action}')"
                        ));
                    }
                    if !val.is_string() {
                        return Err(anyhow!("{ctx}.outbound must be a string"));
                    }
                }
                "server" | "strategy" => {
                    if eff_action != "resolve" {
                        return Err(anyhow!(
                            "{ctx}: field '{k}' is only valid for action 'resolve' (got '{eff_action}')"
                        ));
                    }
                    if !val.is_string() {
                        return Err(anyhow!("{ctx}.{k} must be a string"));
                    }
                }
                "disable_cache" => {
                    if eff_action != "resolve" {
                        return Err(anyhow!(
                            "{ctx}: field 'disable_cache' is only valid for action 'resolve' (got '{eff_action}')"
                        ));
                    }
                    if !val.is_boolean() {
                        return Err(anyhow!("{ctx}.disable_cache must be a boolean"));
                    }
                }
                "sniffer" => {
                    if eff_action != "sniff" {
                        return Err(anyhow!(
                            "{ctx}: field 'sniffer' is only valid for action 'sniff' (got '{eff_action}')"
                        ));
                    }
                    validate_str_or_str_array(val, &format!("{ctx}.sniffer"))?;
                }
                "override_destination" => {
                    if eff_action != "sniff" {
                        return Err(anyhow!(
                            "{ctx}: field 'override_destination' is only valid for action 'sniff' (got '{eff_action}')"
                        ));
                    }
                    if !val.is_boolean() {
                        return Err(anyhow!("{ctx}.override_destination must be a boolean"));
                    }
                }
                "method" => {
                    if eff_action != "reject" {
                        return Err(anyhow!(
                            "{ctx}: field 'method' is only valid for action 'reject' (got '{eff_action}')"
                        ));
                    }
                    if !val.is_string() {
                        return Err(anyhow!("{ctx}.method must be a string"));
                    }
                    if is_non_default(val) {
                        return Err(anyhow!("{ctx}: field 'method' is not implemented"));
                    }
                }
                "no_drop" => {
                    if eff_action != "reject" {
                        return Err(anyhow!(
                            "{ctx}: field 'no_drop' is only valid for action 'reject' (got '{eff_action}')"
                        ));
                    }
                    if !val.is_boolean() {
                        return Err(anyhow!("{ctx}.no_drop must be a boolean"));
                    }
                    if is_non_default(val) {
                        return Err(anyhow!("{ctx}: field 'no_drop' is not implemented"));
                    }
                }
                _ => {}
            }
            continue;
        }
        if ROUTE_RULE_UNWIRED_KEYS.contains(&ks) {
            if is_non_default(val) {
                return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }

    if rule_type == "logical" {
        if obj.get("mode").is_none_or(|x| x.is_null()) {
            return Err(anyhow!("{ctx}: logical rule missing 'mode'"));
        }
        let Some(sub_rules) = obj.get("rules").and_then(|x| x.as_array()) else {
            return Err(anyhow!("{ctx}: logical rule missing 'rules' array"));
        };
        for (si, sr) in sub_rules.iter().enumerate() {
            validate_route_rule(sr, false, &format!("{ctx}.rules[{si}]"))?;
        }
    }
    Ok(())
}

fn validate_tls(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    check_tls_acme_and_provider(v, ctx)?;
    for (k, val) in obj {
        let ks = k.as_str();
        if matches!(ks, "acme" | "certificate_provider") {
            continue;
        }
        if TLS_WIRED_KEYS.contains(&ks) {
            continue;
        }
        if ks == "ech" {
            if val.is_null() {
                continue;
            }
            let Some(eobj) = val.as_object() else {
                return Err(anyhow!("{ctx}.ech not implemented"));
            };
            for ek in eobj.keys() {
                if !TLS_ECH_KEYS.contains(&ek.as_str()) {
                    return Err(anyhow!("{ctx}.ech: unknown field '{ek}'"));
                }
            }
            let disabled = eobj.get("enabled") == Some(&Value::Bool(false));
            let has_config = ["config", "config_path", "key", "key_path"]
                .iter()
                .any(|f| eobj.get(*f).is_some_and(is_non_default));
            if !disabled
                && (eobj.get("enabled") == Some(&Value::Bool(true))
                    || has_config
                    || !eobj.is_empty())
            {
                return Err(anyhow!("{ctx}.ech not implemented"));
            }
            continue;
        }
        if ks == "utls" {
            if val.is_null() {
                continue;
            }
            let Some(uobj) = val.as_object() else {
                return Err(anyhow!("{ctx}.utls must be a JSON object"));
            };
            for uk in uobj.keys() {
                if !TLS_UTLS_KEYS.contains(&uk.as_str()) {
                    return Err(anyhow!("{ctx}.utls: unknown field '{uk}'"));
                }
            }
            // uTLS shaping is implemented (best-effort rustls shaping,
            // labelled approximate in README); validate the fingerprint
            // eagerly so unknown names fail at check time. Inbound-side
            // rejection (client-only) lives in Engine::new.
            crate::tls_util::validate_utls(v)?;
            continue;
        }
        if TLS_UNWIRED_KEYS.contains(&ks) {
            let set = if ks == "client_authentication" {
                match val {
                    Value::Null => false,
                    Value::String(s) => !s.is_empty() && s != "no",
                    _ => true,
                }
            } else {
                is_non_default(val)
            };
            if set {
                return Err(anyhow!("{ctx}.{k} is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }

    if let Some(reality) = obj.get("reality").filter(|x| !x.is_null()) {
        let robj = reality
            .as_object()
            .ok_or_else(|| anyhow!("{ctx}.reality must be a JSON object"))?;
        for rk in robj.keys() {
            if !TLS_REALITY_KEYS.contains(&rk.as_str()) {
                return Err(anyhow!("{ctx}.reality: unknown field '{rk}'"));
            }
        }
        if let Some(hs) = robj.get("handshake").filter(|x| !x.is_null()) {
            validate_handshake_obj(hs, &format!("{ctx}.reality.handshake"))?;
        }
    }
    Ok(())
}

fn validate_handshake_obj(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    for (k, val) in obj {
        let ks = k.as_str();
        if matches!(ks, "server" | "server_port") {
            continue;
        }
        if ks == "detour" || UNWIRED_DIAL_FIELDS.contains(&ks) {
            if is_non_default(val) {
                return Err(anyhow!("{ctx}: dial field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }
    Ok(())
}

fn validate_transport_obj(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    let ttype = obj
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ttype.is_empty() {
        if obj.is_empty() {
            return Ok(());
        }
        return Err(anyhow!("{ctx}: missing transport type"));
    }
    let (wired, unwired): (&[&str], &[&str]) = match ttype.as_str() {
        "ws" | "websocket" => (
            &["type", "path", "headers", "host", "max_early_data"],
            &["early_data_header_name"],
        ),
        "httpupgrade" => (&["type", "host", "path", "headers"], &[]),
        "xhttp" | "splithttp" => (&["type", "host", "path", "headers", "mode"], &[]),
        "grpc" => (
            &["type", "service_name", "host", "headers"],
            &["idle_timeout", "ping_timeout", "permit_without_stream"],
        ),
        other => return Err(anyhow!("{ctx}: unsupported transport type '{other}'")),
    };
    for (k, val) in obj {
        let ks = k.as_str();
        if wired.contains(&ks) {
            continue;
        }
        if unwired.contains(&ks) {
            if is_non_default(val) {
                return Err(anyhow!("{ctx} ({ttype}): field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx} ({ttype}): unknown field '{k}'"));
    }
    Ok(())
}

fn validate_multiplex(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    for k in obj.keys() {
        if !MULTIPLEX_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
    }
    if obj.get("enabled") == Some(&Value::Bool(true)) {
        return Err(anyhow!("{ctx}: multiplex is not implemented"));
    }
    Ok(())
}

/// `implemented` kinds (naive, shadowsocks outbound) wire UoT v1/v2
/// in their protocol modules; other kinds (socks) loud-reject an
/// enabled UoT instead of silently ignoring it. Version rules mirror
/// the runtime parsers exactly: naive treats the Go zero value 0 as
/// unset (defaults to v2), shadowsocks accepts only 1/2.
fn validate_udp_over_tcp(v: &Value, ctx: &str, kind: &str) -> Result<()> {
    let implemented = matches!(kind, "naive" | "shadowsocks");
    match v {
        Value::Null | Value::Bool(false) => Ok(()),
        Value::Bool(true) => {
            if implemented {
                Ok(())
            } else {
                Err(anyhow!("{ctx}: udp_over_tcp is not implemented"))
            }
        }
        Value::Object(obj) => {
            for k in obj.keys() {
                if !matches!(k.as_str(), "enabled" | "version") {
                    return Err(anyhow!("{ctx}: unknown field '{k}'"));
                }
            }
            let enabled = match obj.get("enabled") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(other) => {
                    return Err(anyhow!(
                        "{ctx}: udp_over_tcp.enabled must be a boolean, got {other}"
                    ))
                }
            };
            if let Some(version) = obj.get("version").filter(|x| !x.is_null()) {
                let n = version.as_u64().ok_or_else(|| {
                    anyhow!(
                        "{ctx}: udp_over_tcp.version must be a non-negative integer, got {version}"
                    )
                })?;
                let ok = if kind == "naive" {
                    matches!(n, 0..=2)
                } else {
                    matches!(n, 1 | 2)
                };
                if !ok {
                    return Err(anyhow!(
                        "{ctx}: unknown udp_over_tcp version: {n} (supported: 1, 2)"
                    ));
                }
            }
            if enabled && !implemented {
                return Err(anyhow!("{ctx}: udp_over_tcp is not implemented"));
            }
            Ok(())
        }
        _ => Err(anyhow!("{ctx}: udp_over_tcp must be a boolean or object")),
    }
}

/// Hysteria2 bandwidth fields are wired in quic_proto (Brutal-like
/// fixed-rate CC + auth negotiation). Upstream sing-box semantics:
/// `up_mbps`/`down_mbps` are max bandwidth in Mbps from this side's
/// point of view, empty/0 = not limited (BBR); `ignore_client_bandwidth`
/// (inbound only) is a bool. Negative or non-integer values must
/// loud-fail here: the runtime `core::u` reader would otherwise
/// silently treat them as 0 (unlimited), swallowing the parameter.
fn validate_hy2_bandwidth(
    obj: &serde_json::Map<String, Value>,
    ctx: &str,
    inbound: bool,
) -> Result<()> {
    for field in ["up_mbps", "down_mbps"] {
        if let Some(val) = obj.get(field).filter(|x| !x.is_null()) {
            if val.as_u64().is_none() {
                return Err(anyhow!(
                    "{ctx}: field '{field}' must be a non-negative integer (Mbps, 0 = unlimited), got {val}"
                ));
            }
        }
    }
    if inbound {
        if let Some(val) = obj.get("ignore_client_bandwidth").filter(|x| !x.is_null()) {
            if !val.is_boolean() {
                return Err(anyhow!(
                    "{ctx}: field 'ignore_client_bandwidth' must be a boolean, got {val}"
                ));
            }
        }
    }
    Ok(())
}

fn validate_obfs(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "type" | "password") {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
    }
    if let Some(t) = obj
        .get("type")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
    {
        if t != "salamander" {
            return Err(anyhow!("{ctx}: unsupported obfs type '{t}'"));
        }
    }
    Ok(())
}

fn validate_users(v: &Value, allowed: &[&str], ctx: &str) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON array"))?;
    for (i, u) in arr.iter().enumerate() {
        let obj = u
            .as_object()
            .ok_or_else(|| anyhow!("{ctx}[{i}] must be a JSON object"))?;
        for (k, val) in obj {
            let ks = k.as_str();
            if !allowed.contains(&ks) {
                return Err(anyhow!("{ctx}[{i}]: unknown field '{k}'"));
            }
            if val.is_null() {
                continue;
            }
            match ks {
                "username" | "password" | "name" | "uuid" | "flow" | "psk" => {
                    if !val.is_string() {
                        return Err(anyhow!("{ctx}[{i}].{k} must be a string"));
                    }
                }
                "alterId" | "alter_id" if val.as_u64().is_none() => {
                    return Err(anyhow!("{ctx}[{i}].{k} must be a non-negative integer"));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn validate_port_bindings(v: &Value, ctx: &str) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON array"))?;
    for (i, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("{ctx}[{i}] must be a JSON object"))?;
        for k in obj.keys() {
            if !matches!(k.as_str(), "port" | "port_range" | "portRange" | "protocol") {
                return Err(anyhow!("{ctx}[{i}]: unknown field '{k}'"));
            }
        }
    }
    Ok(())
}

fn validate_inbounds(v: &Value) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("inbounds must be a JSON array"))?;
    let mut seen_tags = HashSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("inbounds[{idx}] must be a JSON object"))?;
        let kind = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");
        if let Some(tag_val) = obj.get("tag").filter(|x| !x.is_null()) {
            let tag = tag_val
                .as_str()
                .ok_or_else(|| anyhow!("inbounds[{idx}].tag must be a string"))?;
            if !tag.is_empty() && !seen_tags.insert(tag.to_string()) {
                return Err(anyhow!("duplicate inbound tag '{tag}'"));
            }
        }
        let tag = obj.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        let ctx = if tag.is_empty() {
            format!("inbounds[{idx}] ({kind})")
        } else {
            format!("inbound '{tag}' ({kind})")
        };
        if !SUPPORTED_INBOUND_TYPES.contains(&kind) {
            return Err(anyhow!("unsupported inbound type: {kind}"));
        }
        if kind == "tun" {
            // Wrong-typed tun fields must not bypass the
            // unimplemented-field gates (see validate_field_types);
            // tun_in::parse_tun_config enforces the same on the
            // engine check/serve path.
            validate_field_types(
                item,
                &ctx,
                &[
                    "auto_route",
                    "strict_route",
                    "auto_redirect",
                    "multi_queue",
                    "exclude_mptcp",
                    "gso",
                    "endpoint_independent_nat",
                ],
                &[
                    "mtu",
                    "listen_port",
                    "udp_nat_max",
                    "auto_redirect_input_mark",
                    "auto_redirect_output_mark",
                    "auto_redirect_reset_mark",
                    "auto_redirect_nfqueue",
                    "auto_redirect_iproute2_fallback_rule_index",
                    "iproute2_table_index",
                    "iproute2_rule_index",
                ],
                &[
                    "interface_name",
                    "stack",
                    "dns_mode",
                    "netns",
                    "udp_mapping",
                    "udp_filtering",
                    "listen",
                ],
            )?;
        }

        type InboundSpec = (
            &'static [&'static str],
            &'static [&'static str],
            Option<&'static [&'static str]>,
            bool,
            bool,
            bool,
        );
        let (wired, unwired_specific, users_keys, has_tls, has_transport_obj, has_multiplex): InboundSpec =
            match kind {
            "socks" => (
                &["type", "tag", "listen", "listen_port", "users"],
                &[],
                Some(&["username", "password"]),
                false,
                false,
                false,
            ),
            "http" => (
                &["type", "tag", "listen", "listen_port", "users"],
                &["set_system_proxy", "tls"],
                Some(&["username", "password"]),
                false,
                false,
                false,
            ),
            "mixed" => (
                &["type", "tag", "listen", "listen_port", "users"],
                &["set_system_proxy"],
                Some(&["username", "password"]),
                false,
                false,
                false,
            ),
            "shadowsocks" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "method",
                    "password",
                    "network",
                    "plugin",
                    "plugin_opts",
                    "users",
                    "udp_over_tcp",
                    "multiplex",
                ],
                &["managed"],
                Some(&["name", "password"]),
                false,
                false,
                true,
            ),
            "shadowtls" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "version",
                    "password",
                    "users",
                    "handshake",
                    "handshake_for_server_name",
                    "strict_mode",
                    "detour",
                ],
                &["wildcard_sni"],
                Some(&["name", "password"]),
                false,
                false,
                false,
            ),
            "snell" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "version",
                    "psk",
                    "users",
                    "obfs_mode",
                    "obfs_host",
                    "network",
                    "userkey",
                    "mode",
                ],
                &[],
                Some(&["name", "psk"]),
                false,
                false,
                false,
            ),
            "mieru" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "listen_ports",
                    "port_bindings",
                    "portBindings",
                    "transport",
                    "users",
                    "traffic_pattern",
                ],
                &[],
                Some(&["name", "username", "password"]),
                false,
                false,
                false,
            ),
            "vmess" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "uuid",
                    "alter_id",
                    "security",
                    "tls",
                    "transport",
                    "multiplex",
                    "global_padding",
                    "authenticated_length",
                    "packet_encoding",
                ],
                &[],
                Some(&["name", "uuid", "alterId", "alter_id"]),
                true,
                true,
                true,
            ),
            "vless" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "uuid",
                    "flow",
                    "decryption",
                    "tls",
                    "transport",
                    "multiplex",
                ],
                &[],
                Some(&["name", "uuid", "flow"]),
                true,
                true,
                true,
            ),
            "trojan" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "password",
                    "flow",
                    "tls",
                    "transport",
                    "multiplex",
                ],
                &["fallback", "fallback_for_alpn"],
                Some(&["name", "password", "flow"]),
                true,
                true,
                true,
            ),
            "anytls" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "password",
                    "tls",
                    "transport",
                ],
                &["padding_scheme"],
                Some(&["name", "password"]),
                true,
                true,
                false,
            ),
            "tun" => (
                &[
                    "type",
                    "tag",
                    "interface_name",
                    "mtu",
                    "address",
                    "inet4_address",
                    "inet6_address",
                    "auto_route",
                ],
                &[
                    "stack",
                    "gso",
                    "strict_route",
                    "auto_redirect",
                    "auto_redirect_input_mark",
                    "auto_redirect_output_mark",
                    "auto_redirect_reset_mark",
                    "auto_redirect_nfqueue",
                    "exclude_mptcp",
                    "loopback_address",
                    "route_address",
                    "inet4_route_address",
                    "inet6_route_address",
                    "route_exclude_address",
                    "inet4_route_exclude_address",
                    "inet6_route_exclude_address",
                    "route_address_set",
                    "route_exclude_address_set",
                    "endpoint_independent_nat",
                    "include_interface",
                    "exclude_interface",
                    "include_uid",
                    "include_uid_range",
                    "exclude_uid",
                    "exclude_uid_range",
                    "include_android_user",
                    "include_package",
                    "exclude_package",
                    "platform",
                    "iproute2_table_index",
                    "iproute2_rule_index",
                ],
                None,
                false,
                false,
                false,
            ),
            "tproxy" => (
                &["type", "tag", "listen", "listen_port"],
                &["network"],
                None,
                false,
                false,
                false,
            ),
            "redirect" => (
                &["type", "tag", "listen", "listen_port"],
                &[],
                None,
                false,
                false,
                false,
            ),
            "hysteria2" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "password",
                    "obfs",
                    "up_mbps",
                    "down_mbps",
                    "ignore_client_bandwidth",
                    "tls",
                ],
                &[
                    "masquerade",
                    "brutal_debug",
                    "bbr_profile",
                ],
                Some(&["name", "password"]),
                true,
                false,
                false,
            ),
            "tuic" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "uuid",
                    "password",
                    "tls",
                ],
                &[
                    "congestion_control",
                    "auth_timeout",
                    "zero_rtt_handshake",
                    "heartbeat",
                ],
                Some(&["name", "uuid", "password"]),
                true,
                false,
                false,
            ),
            "naive" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "users",
                    "network",
                    "quic_congestion_control",
                    "tls",
                ],
                &[],
                Some(&["username", "password"]),
                true,
                false,
                false,
            ),
            _ => unreachable!(),
        };

        for (k, val) in obj {
            let ks = k.as_str();
            if wired.contains(&ks) {
                continue;
            }
            if unwired_specific.contains(&ks) {
                if ks == "tls" {
                    if let Some(tobj) = val.as_object() {
                        validate_tls(val, &format!("{ctx}.tls"))?;
                        if tobj.get("enabled") == Some(&Value::Bool(true)) {
                            return Err(anyhow!("{ctx}: field 'tls' is not implemented"));
                        }
                    } else if is_non_default(val) {
                        return Err(anyhow!("{ctx}: field 'tls' is not implemented"));
                    }
                    continue;
                }
                if is_non_default(val) {
                    return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
                }
                continue;
            }
            if ks == "detour" || UNWIRED_LISTEN_FIELDS.contains(&ks) {
                if is_non_default(val) {
                    return Err(anyhow!("{ctx}: listen field '{k}' is not implemented"));
                }
                continue;
            }
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }

        if has_tls {
            if let Some(tls) = obj.get("tls").filter(|x| !x.is_null()) {
                validate_tls(tls, &format!("{ctx}.tls"))?;
            }
        }
        if has_transport_obj {
            if let Some(tr) = obj.get("transport").filter(|x| !x.is_null()) {
                validate_transport_obj(tr, &format!("{ctx}.transport"))?;
            }
        }
        if has_multiplex {
            if let Some(mux) = obj.get("multiplex").filter(|x| !x.is_null()) {
                validate_multiplex(mux, &format!("{ctx}.multiplex"))?;
            }
        }
        if let Some(ukeys) = users_keys {
            if let Some(users) = obj.get("users").filter(|x| !x.is_null()) {
                validate_users(users, ukeys, &format!("{ctx}.users"))?;
            }
        }
        if kind == "hysteria2" {
            validate_hy2_bandwidth(obj, &ctx, true)?;
            if let Some(obfs) = obj.get("obfs").filter(|x| !x.is_null()) {
                validate_obfs(obfs, &format!("{ctx}.obfs"))?;
            }
        }
        if kind == "shadowsocks" {
            // Inbound udp_over_tcp is not a sing-box inbound field
            // (UoT is accepted on the magic destination regardless);
            // runtime rejects it enabled, validate mirrors that.
            if let Some(uot) = obj.get("udp_over_tcp").filter(|x| !x.is_null()) {
                validate_udp_over_tcp(uot, &format!("{ctx}.udp_over_tcp"), "shadowsocks-inbound")?;
            }
        }
        if kind == "shadowtls" {
            if let Some(hs) = obj.get("handshake").filter(|x| !x.is_null()) {
                validate_handshake_obj(hs, &format!("{ctx}.handshake"))?;
            }
            if let Some(map) = obj
                .get("handshake_for_server_name")
                .and_then(|x| x.as_object())
            {
                for (sni, hs) in map {
                    validate_handshake_obj(
                        hs,
                        &format!("{ctx}.handshake_for_server_name['{sni}']"),
                    )?;
                }
            }
        }
        if kind == "mieru" {
            for pk in ["port_bindings", "portBindings"] {
                if let Some(pb) = obj.get(pk).filter(|x| !x.is_null()) {
                    validate_port_bindings(pb, &format!("{ctx}.{pk}"))?;
                }
            }
        }
    }
    Ok(())
}

fn validate_outbounds(v: &Value, seen_tags: &mut HashSet<String>) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("outbounds must be a JSON array"))?;
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("outbounds[{idx}] must be a JSON object"))?;
        if let Some(tag_val) = obj.get("tag").filter(|x| !x.is_null()) {
            let tag = tag_val
                .as_str()
                .ok_or_else(|| anyhow!("outbounds[{idx}].tag must be a string"))?;
            if !tag.is_empty() && !seen_tags.insert(tag.to_string()) {
                return Err(anyhow!("duplicate outbound tag '{tag}'"));
            }
        }
        let kind = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let tag = obj.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        let ctx = if tag.is_empty() {
            format!("outbounds[{idx}] ({kind})")
        } else {
            format!("outbound '{tag}' ({kind})")
        };
        if !SUPPORTED_OUTBOUND_TYPES.contains(&kind) {
            return Err(anyhow!("unsupported outbound type: {kind}"));
        }

        if kind == "wireguard" {
            validate_wireguard_endpoint(item, &ctx)?;
            continue;
        }

        let (wired, unwired_specific, has_dial, has_tls, has_transport_obj, has_multiplex): (
            &[&str],
            &[&str],
            bool,
            bool,
            bool,
            bool,
        ) = match kind {
            "direct" => (
                &["type", "tag"],
                &["override_address", "override_port", "proxy_protocol"],
                true,
                false,
                false,
                false,
            ),
            "block" | "dns" => (&["type", "tag"], &[], false, false, false, false),
            "selector" => (
                &["type", "tag", "outbounds", "default"],
                &["interrupt_exist_connections"],
                false,
                false,
                false,
                false,
            ),
            "urltest" => (
                &["type", "tag", "outbounds", "url", "interval", "tolerance"],
                &["idle_timeout", "interrupt_exist_connections"],
                false,
                false,
                false,
                false,
            ),
            "socks" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "version",
                    "username",
                    "password",
                    "udp_over_tcp",
                ],
                &["network"],
                true,
                false,
                false,
                false,
            ),
            "http" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "username",
                    "password",
                ],
                &["path", "headers", "tls"],
                true,
                false,
                false,
                false,
            ),
            "shadowsocks" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "method",
                    "password",
                    "network",
                    "plugin",
                    "plugin_opts",
                    "detour",
                    "udp_over_tcp",
                    "multiplex",
                    "users",
                ],
                &[],
                true,
                false,
                false,
                true,
            ),
            "shadowtls" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "version",
                    "password",
                    "tls",
                    "detour",
                ],
                &[],
                true,
                true,
                false,
                false,
            ),
            "snell" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "version",
                    "psk",
                    "obfs_mode",
                    "obfs_host",
                    "network",
                    "reuse",
                    "detour",
                    "userkey",
                    "mode",
                ],
                &[],
                true,
                false,
                false,
                false,
            ),
            "mieru" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "server_ports",
                    "port_bindings",
                    "portBindings",
                    "transport",
                    "username",
                    "password",
                    "multiplexing",
                    "handshake_mode",
                    "network",
                    "detour",
                    "traffic_pattern",
                ],
                &[],
                true,
                false,
                false,
                false,
            ),
            "vless" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "uuid",
                    "flow",
                    "encryption",
                    "encryption_cipher",
                    "packet_encoding",
                    "tls",
                    "transport",
                    "multiplex",
                ],
                &["network"],
                true,
                true,
                true,
                true,
            ),
            "trojan" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "password",
                    "flow",
                    "tls",
                    "transport",
                    "multiplex",
                ],
                &["network"],
                true,
                true,
                true,
                true,
            ),
            "anytls" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "password",
                    "tls",
                    "transport",
                ],
                &[
                    "idle_session_check_interval",
                    "idle_session_timeout",
                    "min_idle_session",
                    "network",
                ],
                true,
                true,
                true,
                false,
            ),
            "naive" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "username",
                    "password",
                    "quic",
                    "quic_congestion_control",
                    "extra_headers",
                    "insecure_concurrency",
                    "connection_rotation_interval",
                    "stream_receive_window",
                    "connection_receive_window",
                    "quic_session_receive_window",
                    "tls",
                    "udp_over_tcp",
                ],
                &["network"],
                true,
                true,
                false,
                false,
            ),
            "vmess" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "uuid",
                    "alter_id",
                    "security",
                    "tls",
                    "transport",
                    "multiplex",
                    "global_padding",
                    "authenticated_length",
                    "packet_encoding",
                ],
                &["network"],
                true,
                true,
                true,
                true,
            ),
            "hysteria2" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "password",
                    "obfs",
                    "up_mbps",
                    "down_mbps",
                    "tls",
                ],
                &[
                    "server_ports",
                    "hop_interval",
                    "network",
                    "brutal_debug",
                    "bbr_profile",
                ],
                true,
                true,
                false,
                false,
            ),
            "tuic" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "uuid",
                    "password",
                    "udp_relay_mode",
                    "tls",
                ],
                &[
                    "congestion_control",
                    "udp_over_stream",
                    "zero_rtt_handshake",
                    "heartbeat",
                    "network",
                ],
                true,
                true,
                false,
                false,
            ),
            "masque" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "protocol",
                    "path",
                    "ip",
                    "ipv6",
                    "mtu",
                    "tls",
                ],
                &["network"],
                true,
                true,
                false,
                false,
            ),
            "openvpn" => (
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "username",
                    "password",
                    "tls_crypt",
                    "tls_crypt_path",
                    "tls_auth",
                    "tls_auth_path",
                    "key_direction",
                    "ca",
                    "ca_path",
                    "cert",
                    "certificate",
                    "client_cert",
                    "cert_path",
                    "certificate_path",
                    "client_cert_path",
                    "key",
                    "private_key",
                    "client_key",
                    "key_path",
                    "private_key_path",
                    "client_key_path",
                    "protocol",
                    "proto",
                    "network",
                    "transport",
                    "cipher",
                    "auth",
                    "server_name",
                    "tls_server_name",
                    "verify_x509_name",
                    "mtu",
                ],
                &[],
                true,
                false,
                false,
                false,
            ),
            "psiphon" => (
                &[
                    "type",
                    "tag",
                    "egress_region",
                    "protocols",
                    "propagation_channel_id",
                    "sponsor_id",
                    "server_entry",
                    "server_entries",
                    "server_list_url",
                    "server_list_file",
                ],
                &[],
                true,
                false,
                false,
                false,
            ),
            _ => unreachable!(),
        };

        for (k, val) in obj {
            let ks = k.as_str();
            if wired.contains(&ks) {
                continue;
            }
            if unwired_specific.contains(&ks) {
                if ks == "tls" {
                    if let Some(tobj) = val.as_object() {
                        validate_tls(val, &format!("{ctx}.tls"))?;
                        if tobj.get("enabled") == Some(&Value::Bool(true)) {
                            return Err(anyhow!("{ctx}: field 'tls' is not implemented"));
                        }
                    } else if is_non_default(val) {
                        return Err(anyhow!("{ctx}: field 'tls' is not implemented"));
                    }
                    continue;
                }
                if is_non_default(val) {
                    return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
                }
                continue;
            }
            if has_dial {
                if ks == "detour" {
                    if !DETOUR_OUTBOUND_TYPES.contains(&kind) && is_non_default(val) {
                        return Err(anyhow!(
                            "{ctx}: dial field 'detour' is not implemented for outbound type {kind}"
                        ));
                    }
                    continue;
                }
                if UNWIRED_DIAL_FIELDS.contains(&ks) {
                    if is_non_default(val) {
                        return Err(anyhow!("{ctx}: dial field '{k}' is not implemented"));
                    }
                    continue;
                }
            }
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }

        if has_tls {
            if let Some(tls) = obj.get("tls").filter(|x| !x.is_null()) {
                validate_tls(tls, &format!("{ctx}.tls"))?;
            }
        }
        if has_transport_obj {
            if let Some(tr) = obj.get("transport").filter(|x| !x.is_null()) {
                validate_transport_obj(tr, &format!("{ctx}.transport"))?;
            }
        }
        if has_multiplex {
            if let Some(mux) = obj.get("multiplex").filter(|x| !x.is_null()) {
                validate_multiplex(mux, &format!("{ctx}.multiplex"))?;
            }
        }
        if kind == "hysteria2" {
            validate_hy2_bandwidth(obj, &ctx, false)?;
            if let Some(obfs) = obj.get("obfs").filter(|x| !x.is_null()) {
                validate_obfs(obfs, &format!("{ctx}.obfs"))?;
            }
        }
        if matches!(kind, "shadowsocks" | "socks" | "naive") {
            if let Some(uot) = obj.get("udp_over_tcp").filter(|x| !x.is_null()) {
                validate_udp_over_tcp(uot, &format!("{ctx}.udp_over_tcp"), kind)?;
            }
        }
        if kind == "mieru" {
            for pk in ["port_bindings", "portBindings"] {
                if let Some(pb) = obj.get(pk).filter(|x| !x.is_null()) {
                    validate_port_bindings(pb, &format!("{ctx}.{pk}"))?;
                }
            }
        }
    }
    Ok(())
}
