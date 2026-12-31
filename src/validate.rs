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

const V2RAY_API_KEYS: &[&str] = &["listen", "stats"];
const V2RAY_API_STATS_KEYS: &[&str] = &["enabled", "inbounds", "outbounds", "users"];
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
    "hysteria",
    "hysteria2",
    "tuic",
    "naive",
    "sstp",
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
    "hysteria",
    "hysteria2",
    "tuic",
    "masque",
    "wireguard",
    "openvpn",
    "psiphon",
    "ssh",
    "warp",
    "tor",
    "sstp",
];

const DETOUR_OUTBOUND_TYPES: &[&str] = &[
    "shadowsocks",
    "shadowtls",
    "snell",
    "mieru",
    "naive",
    "ssh",
    "sstp",
];

/// Route-level wired fields.
const ROUTE_WIRED_KEYS: &[&str] = &["final", "rules", "rule_set", "find_process"];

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
    "ip_version",
    "source_ip_cidr",
    "source_ip_is_private",
    "port",
    "port_range",
    "source_port",
    "source_port_range",
    "network",
    "query_type",
    "process_name",
    "process_path",
    "process_path_regex",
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
    "tag",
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
    "account_key",
    "profile",
];

pub(crate) const TLS_ECH_KEYS: &[&str] = &[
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
    "limit_fallback_upload",
    "limit_fallback_download",
    "limitFallbackUpload",
    "limitFallbackDownload",
    "spider_x",
    "spiderX",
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

/// Declared JSON type of a config field. The generic unwired-field
/// gates (dial/listen/tls/route/transport/specific) must check the
/// declared type BEFORE `is_non_default`: otherwise a default-like
/// wrong-typed value (`routing_mark: false`, `network: false`,
/// `auto_detect_interface: 0`) reads as the field default and slips
/// past the loud-fail that a correctly-typed non-default triggers.
/// Upstream Go JSON decoding rejects the wrong type outright; so do
/// we. `null`/absent stays accepted (Go zero value).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FieldType {
    Bool,
    Uint,
    Int,
    Str,
    /// sing-box Listable[string]: string or array of strings.
    StrOrList,
    /// uint or array of uints (e.g. reserved, include_uid).
    UintOrList,
    Object,
    Array,
    BoolOrObject,
    StrOrObject,
    /// Go duration: string ("5m") or number of seconds. The runtime
    /// parsers (tun/shadowsocks/wireguard udp_timeout) accept both.
    Duration,
    /// Byte-size: uint or unit string ("8MB", naive receive windows).
    UintOrStr,
    /// Port list: string range, uint, or array mixing both (mieru).
    PortList,
    /// Array of strings only (padding_scheme, protocols, ...).
    StrArray,
    /// Array of uints only (wireguard reserved).
    UintArray,
}

pub(crate) fn check_field_type(ctx: &str, k: &str, val: &Value, ty: FieldType) -> Result<()> {
    use FieldType::*;
    let ok = match (ty, val) {
        (_, Value::Null) => true,
        (Bool, Value::Bool(_)) => true,
        (Uint, Value::Number(n)) => n.as_u64().is_some(),
        (Int, Value::Number(n)) => n.as_i64().is_some(),
        (Str, Value::String(_)) => true,
        (StrOrList, Value::String(_)) => true,
        (StrOrList, Value::Array(a)) => a.iter().all(|x| x.is_string()),
        (UintOrList, Value::Number(n)) => n.as_u64().is_some(),
        (UintOrList, Value::Array(a)) => a.iter().all(|x| x.as_u64().is_some()),
        (Object, Value::Object(_)) => true,
        (Array, Value::Array(_)) => true,
        (BoolOrObject, Value::Bool(_) | Value::Object(_)) => true,
        (StrOrObject, Value::String(_) | Value::Object(_)) => true,
        (Duration, Value::String(_) | Value::Number(_)) => true,
        (UintOrStr, Value::String(_)) => true,
        (UintOrStr, Value::Number(n)) => n.as_u64().is_some(),
        (PortList, Value::String(_)) => true,
        (PortList, Value::Number(n)) => n.as_u64().is_some(),
        (PortList, Value::Array(a)) => a.iter().all(|x| x.is_string() || x.as_u64().is_some()),
        (StrArray, Value::Array(a)) => a.iter().all(|x| x.is_string()),
        (UintArray, Value::Array(a)) => a.iter().all(|x| x.as_u64().is_some()),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(anyhow!(
            "{ctx} {k} has wrong type: expected {}, got {val}",
            match ty {
                Bool => "a boolean",
                Uint => "a non-negative integer",
                Int => "an integer",
                Str => "a string",
                StrOrList => "a string or array of strings",
                UintOrList => "a non-negative integer or array of non-negative integers",
                Object => "an object",
                Array => "an array",
                BoolOrObject => "a boolean or object",
                StrOrObject => "a string or object",
                Duration => "a duration string or number of seconds",
                UintOrStr => "a non-negative integer or byte-size string",
                PortList => "a port, port range string, or array of those",
                StrArray => "an array of strings",
                UintArray => "an array of non-negative integers",
            }
        ))
    }
}

/// Type-check first, then report whether an unwired field is set to a
/// non-default value. A field with no declared type in the tables
/// below is treated as set whenever present non-null: without a
/// declared type we cannot tell a default from a wrong-typed value,
/// and loud beats silent.
pub(crate) fn typed_is_non_default(
    ctx: &str,
    k: &str,
    val: &Value,
    ty: Option<FieldType>,
) -> Result<bool> {
    match ty {
        Some(ty) => {
            check_field_type(ctx, k, val, ty)?;
            Ok(is_non_default(val))
        }
        None => Ok(!val.is_null()),
    }
}

/// Declared types for the generic unwired dial fields
/// (`UNWIRED_DIAL_FIELDS` + `detour`).
pub(crate) fn dial_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "detour"
        | "bind_interface"
        | "inet4_bind_address"
        | "inet6_bind_address"
        | "netns"
        | "connect_timeout"
        | "tcp_keep_alive"
        | "tcp_keep_alive_interval"
        | "domain_strategy"
        | "fallback_delay"
        | "network_strategy"
        | "protect_path" => Str,
        "routing_mark" => Uint,
        "udp_timeout" => Duration,
        "reuse_addr"
        | "tcp_fast_open"
        | "tcp_multi_path"
        | "disable_tcp_keep_alive"
        | "udp_fragment"
        | "bind_address_no_port" => Bool,
        "domain_resolver" => StrOrObject,
        "network_type" | "fallback_network_type" => StrOrList,
        _ => return None,
    })
}

/// Declared types for the generic unwired listen fields
/// (`UNWIRED_LISTEN_FIELDS` + `detour`).
fn listen_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "detour"
        | "bind_interface"
        | "netns"
        | "tcp_keep_alive"
        | "tcp_keep_alive_interval"
        | "sniff_timeout"
        | "domain_strategy" => Str,
        "routing_mark" => Uint,
        "udp_timeout" => Duration,
        "reuse_addr"
        | "tcp_fast_open"
        | "tcp_multi_path"
        | "disable_tcp_keep_alive"
        | "udp_fragment"
        | "sniff"
        | "sniff_override_destination"
        | "udp_disable_domain_unmapping" => Bool,
        _ => return None,
    })
}

/// Declared types for unwired `tls.*` fields (`TLS_UNWIRED_KEYS`).
fn tls_unwired_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "disable_sni" | "fragment" | "record_fragment" | "kernel_tx" | "kernel_rx" | "ktls" => Bool,
        "min_version"
        | "max_version"
        | "client_authentication"
        | "client_certificate_path"
        | "client_key_path"
        | "fragment_fallback_delay" => Str,
        "cipher_suites"
        | "curve_preferences"
        | "client_certificate"
        | "client_key"
        | "certificate_public_key_sha256" => StrOrList,
        _ => return None,
    })
}

/// Declared types for wired `tls.*` fields (`TLS_WIRED_KEYS` plus the
/// ech/utls/acme/certificate_provider sub-objects).
fn tls_wired_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "enabled" | "insecure" => Bool,
        "server_name" | "certificate_path" | "key_path" | "certificate_provider" => Str,
        "alpn" | "certificate" | "key" => StrOrList,
        "reality" | "ech" | "utls" | "acme" => Object,
        _ => return None,
    })
}

fn reality_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "enabled" => Bool,
        "public_key"
        | "private_key"
        | "max_time_difference"
        | "mldsa65_verify"
        | "mldsa65_seed"
        | "mldsa65Verify"
        | "mldsa65Seed"
        | "spider_x"
        | "spiderX" => Str,
        "short_id" => StrOrList,
        "handshake"
        | "limit_fallback_upload"
        | "limit_fallback_download"
        | "limitFallbackUpload"
        | "limitFallbackDownload" => Object,
        _ => return None,
    })
}

pub(crate) fn ech_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "enabled" | "pq_signature_schemes_enabled" | "dynamic_record_sizing_disabled" => Bool,
        "config" | "key" => StrOrList,
        "config_path" | "key_path" | "query_server_name" => Str,
        _ => return None,
    })
}

fn acme_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "enabled" | "disable_http_challenge" | "disable_tls_alpn_challenge" => Bool,
        "domain" => StrOrList,
        "data_directory"
        | "default_server_name"
        | "email"
        | "provider"
        | "account_key"
        | "profile" => Str,
        "alternative_http_port" | "alternative_tls_port" => Uint,
        "external_account" | "dns01_challenge" => Object,
        _ => return None,
    })
}

/// Declared types for unwired route-level fields (`ROUTE_UNWIRED_KEYS`).
fn route_unwired_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "auto_detect_interface" | "override_android_vpn" => Bool,
        "default_interface"
        | "default_network_strategy"
        | "default_fallback_delay"
        | "network_strategy" => Str,
        "default_mark" => Uint,
        "default_domain_resolver" => StrOrObject,
        "default_network_type" | "default_fallback_network_type" => StrOrList,
        "geoip" | "geosite" => Object,
        _ => return None,
    })
}

/// Declared types for unwired route-rule fields
/// (`ROUTE_RULE_UNWIRED_KEYS`).
fn route_rule_unwired_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "rule_set_ip_cidr_match_source"
        | "rule_set_ip_cidr_accept_empty"
        | "udp_disable_domain_unmapping"
        | "udp_connect"
        | "tls_fragment"
        | "tls_record_fragment" => Bool,
        "rewrite_ttl" | "override_port" => Uint,
        "timeout"
        | "override_address"
        | "network_strategy"
        | "fallback_delay"
        | "udp_timeout"
        | "tls_fragment_fallback_delay" => Str,
        "geoip" | "geosite" | "source_geoip" | "client_subnet" => StrOrList,
        _ => return None,
    })
}

/// Declared types for unsupported metadata matchers
/// (`ROUTE_UNSUPPORTED_METADATA_MATCHERS`).
pub(crate) fn metadata_matcher_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "network_is_expensive" | "network_is_constrained" => Bool,
        "user_id" => UintOrList,
        "package_name"
        | "wifi_ssid"
        | "wifi_bssid"
        | "network_type"
        | "default_interface_address"
        | "auth_user"
        | "source_mac_address"
        | "source_hostname"
        | "preferred_by"
        | "network_interface_address"
        | "user"
        | "client" => StrOrList,
        _ => return None,
    })
}

/// Declared types for unwired transport fields.
fn transport_unwired_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "early_data_header_name" | "idle_timeout" | "ping_timeout" => Str,
        "permit_without_stream" => Bool,
        _ => return None,
    })
}

/// Declared types for per-kind unwired-specific inbound/outbound
/// fields (including the TUN unwired list).
fn specific_unwired_field_type(k: &str) -> Option<FieldType> {
    use FieldType::*;
    Some(match k {
        "set_system_proxy"
        | "managed"
        | "wildcard_sni"
        | "brutal_debug"
        | "zero_rtt_handshake"
        | "udp_over_stream"
        | "interrupt_exist_connections"
        | "gso"
        | "strict_route"
        | "auto_redirect"
        | "exclude_mptcp"
        | "multi_queue"
        | "global_padding"
        | "authenticated_length"
        | "multi_user_authentication" => Bool,
        "override_port"
        | "proxy_protocol"
        | "min_idle_session"
        | "auto_redirect_input_mark"
        | "auto_redirect_output_mark"
        | "auto_redirect_reset_mark"
        | "auto_redirect_nfqueue"
        | "auto_redirect_iproute2_fallback_rule_index"
        | "iproute2_table_index"
        | "iproute2_rule_index"
        | "udp_nat_max"
        | "listen_port" => Uint,
        "bbr_profile"
        | "congestion_control"
        | "auth_timeout"
        | "heartbeat"
        | "network"
        | "override_address"
        | "idle_timeout"
        | "path"
        | "hop_interval"
        | "hop_interval_max"
        | "idle_session_check_interval"
        | "idle_session_timeout"
        | "udp_mapping"
        | "udp_filtering"
        | "userkey"
        | "mode"
        | "packet_encoding"
        | "encryption_cipher"
        | "flow"
        | "listen"
        | "stack" => Str,
        "server_ports"
        | "loopback_address"
        | "route_address_set"
        | "route_exclude_address_set"
        | "include_interface"
        | "exclude_interface"
        | "include_uid_range"
        | "exclude_uid_range"
        | "include_package"
        | "exclude_package"
        | "include_android_package"
        | "exclude_android_package" => StrOrList,
        "include_uid" | "exclude_uid" | "include_android_user" => UintOrList,
        "tls" | "fallback" | "fallback_for_alpn" | "headers" | "platform" => Object,
        "traffic_pattern" => StrOrObject,
        "padding_scheme" => StrArray,
        "users" | "destinations" => Array,
        "udp_timeout" => Duration,
        _ => return None,
    })
}

/// Declared types for wired inbound/outbound/endpoint fields, by
/// field name with per-kind overrides for the names whose type
/// differs between kinds (`version`, `transport`).
fn wired_field_type(kind: &str, k: &str) -> Option<FieldType> {
    use FieldType::*;
    // Per-kind overrides first.
    match (kind, k) {
        ("socks", "version") => return Some(Str),
        ("mieru", "transport") => return Some(Str),
        // OpenVPN proto selector is a string, not a transport object.
        ("openvpn", "transport") => return Some(Str),
        // Naive inbound network accepts "tcp"/"udp" or a list of both.
        ("naive", "network") => return Some(StrOrList),
        // Hysteria2 server_ports accepts only string or string array (no integers).
        ("hysteria2", "server_ports") => return Some(StrOrList),
        // Hysteria v1 obfs is a string (xplus key), unlike hysteria2's object.
        ("hysteria", "obfs") => return Some(Str),
        // SSH cipher is Listable[string], unlike OpenVPN's single cipher string.
        ("ssh", "cipher") => return Some(StrOrList),
        _ => {}
    }
    Some(match k {
        "auto_route"
        | "strict_mode"
        | "reuse"
        | "quic"
        | "ignore_client_bandwidth"
        | "disable_chrome_parrot"
        | "disable_mtu_discovery"
        | "endpoint_independent_nat"
        | "system" => Bool,
        "listen_port"
        | "server_port"
        | "mtu"
        | "alter_id"
        | "version"
        | "tolerance"
        | "insecure_concurrency"
        | "up_mbps"
        | "down_mbps"
        | "recv_window_conn"
        | "recv_window"
        | "recv_window_client"
        | "max_conn_client"
        | "key_direction"
        | "workers"
        | "persistent_keepalive_interval"
        | "alterId"
        | "port" => Uint,
        "type"
        | "tag"
        | "listen"
        | "server"
        | "user"
        | "username"
        | "password"
        | "private_key_passphrase"
        | "client_version"
        | "uuid"
        | "flow"
        | "packet_encoding"
        | "method"
        | "network"
        | "plugin"
        | "plugin_opts"
        | "detour"
        | "obfs_mode"
        | "obfs_host"
        | "psk"
        | "userkey"
        | "mode"
        | "security"
        | "decryption"
        | "encryption"
        | "quic_congestion_control"
        | "default"
        | "url"
        | "interval"
        | "udp_relay_mode"
        | "protocol"
        | "proto"
        | "path"
        | "ip"
        | "ipv6"
        | "cipher"
        | "auth"
        | "auth_str"
        | "up"
        | "down"
        | "server_name"
        | "tls_server_name"
        | "verify_x509_name"
        | "ca_path"
        | "cert_path"
        | "certificate_path"
        | "client_cert_path"
        | "key_path"
        | "private_key_path"
        | "client_key_path"
        | "tls_crypt_path"
        | "tls_auth_path"
        | "egress_region"
        | "propagation_channel_id"
        | "sponsor_id"
        | "server_entry"
        | "server_list_url"
        | "server_list_file"
        | "multiplexing"
        | "handshake_mode"
        | "interface_name"
        | "dns_mode"
        | "name"
        | "endpoint"
        | "pre_shared_key"
        | "peer_public_key"
        | "public_key"
        | "connection_rotation_interval"
        | "hop_interval"
        | "hop_interval_max" => Str,
        "address"
        | "inet4_address"
        | "inet6_address"
        | "local_address"
        | "allowed_ips"
        | "dns_address"
        | "route_address"
        | "inet4_route_address"
        | "inet6_route_address"
        | "route_exclude_address"
        | "inet4_route_exclude_address"
        | "inet6_route_exclude_address"
        | "ca"
        | "cert"
        | "certificate"
        | "client_cert"
        | "key"
        | "private_key"
        | "host_key"
        | "host_key_algorithms"
        | "mac"
        | "key_exchange"
        | "client_key"
        | "tls_crypt"
        | "tls_auth" => StrOrList,
        "reserved" => UintArray,
        "udp_timeout" => Duration,
        "server_ports" | "listen_ports" => PortList,
        "stream_receive_window" | "connection_receive_window" | "quic_session_receive_window" => {
            UintOrStr
        }
        "outbounds" | "padding_scheme" | "protocols" | "server_entries" => StrArray,
        "users" | "peers" | "port_bindings" | "portBindings" | "destinations" => Array,
        "tls"
        | "transport"
        | "multiplex"
        | "obfs"
        | "realm"
        | "handshake"
        | "handshake_for_server_name"
        | "extra_headers" => Object,
        "udp_over_tcp" => BoolOrObject,
        "masquerade" => StrOrObject,
        _ => return None,
    })
}

/// Seconds value of a duration field in the forms the runtime
/// parsers accept: number, or string with ms/s/m/h suffix (bare
/// number string = seconds). `None` for null/wrong type/unparseable.
fn duration_secs_value(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite() && *f >= 0.0),
        Value::String(s) => {
            let s = s.trim();
            let (num, mult) = if let Some(x) = s.strip_suffix("ms") {
                (x, 0.001)
            } else if let Some(x) = s.strip_suffix('s') {
                (x, 1.0)
            } else if let Some(x) = s.strip_suffix('m') {
                (x, 60.0)
            } else if let Some(x) = s.strip_suffix('h') {
                (x, 3600.0)
            } else {
                (s, 1.0)
            };
            num.parse::<f64>()
                .ok()
                .map(|n| n * mult)
                .filter(|f| f.is_finite() && *f >= 0.0)
        }
        _ => None,
    }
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
    // Outbounds first so endpoint/outbound duplicate tags are
    // reported before endpoint semantics errors.
    let mut outbound_tags = HashSet::new();
    if let Some(v) = obj.get("outbounds").filter(|v| !v.is_null()) {
        validate_outbounds(v, &mut outbound_tags)?;
    }
    if let Some(v) = obj.get("endpoints").filter(|v| !v.is_null()) {
        validate_endpoints(v, &mut outbound_tags)?;
    }

    // 8. inbounds
    if let Some(v) = obj.get("inbounds").filter(|v| !v.is_null()) {
        validate_inbounds(v)?;
    }

    // 9b. Outbound/endpoint dependency graph (detour + selector/urltest
    // members must exist and form a DAG, matching Engine::new).
    validate_outbound_dependencies(cfg, &outbound_tags)?;

    // 10. route (note: Router::new also calls validate_route_section + checks route.final)
    if let Some(v) = obj.get("route").filter(|v| !v.is_null()) {
        validate_route_section(v)?;
        if let Some(final_tag) = v
            .get("final")
            .and_then(|x| x.as_str())
            .filter(|t| !t.is_empty())
        {
            let exists = if outbound_tags.is_empty() {
                // Engine::new synthesizes a "direct" outbound when both
                // outbounds and endpoints are absent/empty.
                final_tag == "direct"
            } else {
                outbound_tags.contains(final_tag)
            };
            if !exists {
                return Err(anyhow!("route.final: outbound not found: '{final_tag}'"));
            }
        }
    }

    // 11. dns section: builder-equivalent shared parse
    // (DnsClient::new), including required fields and
    // server_port type/range (DNS-SERVER-SHAPE-02).
    crate::dns::validate_dns_section(cfg)?;

    // 12. Cross-references for warp outbounds and dns.servers[].detour.
    let mut outbound_kinds: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for section in ["outbounds", "endpoints"] {
        if let Some(arr) = obj.get(section).and_then(|x| x.as_array()) {
            for item in arr {
                if let (Some(t), Some(k)) = (
                    item.get("tag").and_then(|x| x.as_str()),
                    item.get("type").and_then(|x| x.as_str()),
                ) {
                    outbound_kinds.insert(t.to_string(), k.to_string());
                }
            }
        }
    }
    crate::warp::validate_warp_and_dns_cross_refs(cfg, &outbound_kinds, &outbound_tags)?;

    Ok(())
}

/// Recursively scan the entire config for `tls.acme` (schema/semantics) and
/// `tls.certificate_provider` (unimplemented loud-fail) anywhere they appear.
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
            return Err(anyhow!("{ctx}.acme must be a JSON object"));
        };
        for (k, val) in acme_obj {
            if !TLS_ACME_KEYS.contains(&k.as_str()) {
                return Err(anyhow!("{ctx}.acme: unknown field '{k}'"));
            }
            if let Some(ty) = acme_field_type(k) {
                check_field_type(&format!("{ctx}.acme"), k, val, ty)?;
            }
        }
        crate::core::u16_strict(acme, "alternative_http_port", &format!("{ctx}.acme"))?;
        crate::core::u16_strict(acme, "alternative_tls_port", &format!("{ctx}.acme"))?;
        // Full semantic validation (provider, ports, challenge flags, external_account,
        // dns01_challenge loud-fail, account_key PEM check, static cert conflict).
        let _ = crate::acme::AcmeConfig::parse_with_ctx(tls, ctx)?;
    }
    if let Some(cp) = tls.get("certificate_provider").filter(|x| !x.is_null()) {
        check_field_type(ctx, "certificate_provider", cp, FieldType::Str)?;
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
    for (k, val) in obj {
        if !NTP_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("ntp: unknown field '{k}'"));
        }
        let ty = match k.as_str() {
            "enabled" | "write_to_system" => Some(FieldType::Bool),
            "server" | "interval" => Some(FieldType::Str),
            "server_port" => Some(FieldType::Uint),
            other => dial_field_type(other),
        };
        if let Some(ty) = ty {
            check_field_type("ntp", k, val, ty)?;
        }
    }
    crate::core::u16_strict(v, "server_port", "ntp")?;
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

pub(crate) fn validate_v2ray_api(val: &Value) -> Result<()> {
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
        let sobj = stats
            .as_object()
            .ok_or_else(|| anyhow!("experimental.v2ray_api.stats must be a JSON object"))?;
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
                    validate_str_or_str_array(sv, &format!("experimental.v2ray_api.stats.{sk}"))?;
                }
                _ => {}
            }
        }
        if sobj.get("enabled") == Some(&Value::Bool(true)) || sobj.values().any(is_non_default) {
            return Err(anyhow!("experimental.v2ray_api.stats is not implemented"));
        }
    }
    Ok(())
}

pub(crate) fn validate_debug(val: &Value) -> Result<()> {
    let dbg = val
        .as_object()
        .ok_or_else(|| anyhow!("experimental.debug must be a JSON object"))?;
    for (dk, dv) in dbg {
        if !DEBUG_KEYS.contains(&dk.as_str()) {
            return Err(anyhow!("experimental.debug: unknown field '{dk}'"));
        }
        let ty = match dk.as_str() {
            "listen" | "trace_back" => Some(FieldType::Str),
            "panic_on_fault" | "oom_killer" => Some(FieldType::Bool),
            "gc_percent" => Some(FieldType::Int),
            "memory_limit" => Some(FieldType::UintOrStr),
            _ => Some(FieldType::Uint),
        };
        if typed_is_non_default("experimental.debug", dk, dv, ty)? {
            return Err(anyhow!("experimental.debug.{dk} not implemented"));
        }
    }
    Ok(())
}

fn validate_experimental(v: &Value) -> Result<()> {
    crate::compat::parse_experimental_section(v).map(|_| ())
}

fn validate_endpoints(v: &Value, seen_tags: &mut HashSet<String>) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("endpoints must be a JSON array"))?;
    // Pass 1: tags/types only, so duplicate outbound/endpoint tags
    // are reported before per-endpoint semantics errors.
    for (idx, ep) in arr.iter().enumerate() {
        let obj = ep
            .as_object()
            .ok_or_else(|| anyhow!("endpoints[{idx}] must be a JSON object"))?;
        let tag = match obj.get("tag") {
            Some(Value::String(s)) if !s.is_empty() => s.as_str(),
            None | Some(Value::Null) | Some(Value::String(_)) => {
                return Err(anyhow!("endpoints[{idx}]: endpoint missing tag"));
            }
            Some(_) => return Err(anyhow!("endpoints[{idx}].tag must be a string")),
        };
        if !seen_tags.insert(tag.to_string()) {
            return Err(anyhow!("duplicate outbound/endpoint tag '{tag}'"));
        }
        if let Some(tv) = obj.get("type").filter(|x| !x.is_null()) {
            check_field_type(&format!("endpoints[{idx}]"), "type", tv, FieldType::Str)?;
        }
    }
    // Pass 2: per-endpoint semantics.
    for (idx, ep) in arr.iter().enumerate() {
        let obj = ep.as_object().expect("checked in pass 1");
        let kind = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");
        match kind {
            "wireguard" => validate_wireguard_endpoint(ep, &format!("endpoints[{idx}]"))?,
            "tailscale" => return Err(anyhow!("tailscale endpoint not implemented")),
            other => return Err(anyhow!("unsupported endpoint type: '{other}'")),
        }
    }
    Ok(())
}

pub(crate) fn validate_wireguard_schema(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    // With a non-empty `peers` list the builder never reads the
    // legacy top-level fields, so validate must not type/range
    // check them either (inert-field parity,
    // VALIDATE-WIREGUARD-ENDPOINT-SEMANTICS-01).
    let peers_nonempty = obj
        .get("peers")
        .and_then(|p| p.as_array())
        .is_some_and(|a| !a.is_empty());
    const WG_LEGACY_KEYS: &[&str] = &[
        "server",
        "server_port",
        "allowed_ips",
        "peer_public_key",
        "pre_shared_key",
        "persistent_keepalive_interval",
    ];
    let mut uints: Vec<&str> = vec!["mtu", "listen_port", "workers", "udp_nat_max"];
    let mut strings: Vec<&str> = vec![
        "name",
        "interface_name",
        "network",
        "private_key",
        "udp_mapping",
        "udp_filtering",
    ];
    if !peers_nonempty {
        uints.extend(["server_port", "persistent_keepalive_interval"]);
        strings.extend(["server", "peer_public_key", "pre_shared_key"]);
    }
    validate_field_types(v, ctx, &["system", "gso"], &uints, &strings)?;
    if obj.get("system") == Some(&Value::Bool(true)) {
        return Err(anyhow!(
            "{ctx}: wireguard system: true is not implemented (userspace stack only)"
        ));
    }
    if obj
        .get("name")
        .and_then(|x| x.as_str())
        .is_some_and(|s| !s.is_empty())
    {
        return Err(anyhow!(
            "{ctx}: wireguard name is only for system interface (not implemented)"
        ));
    }
    if obj
        .get("workers")
        .and_then(|x| x.as_u64())
        .is_some_and(|n| n != 0)
    {
        return Err(anyhow!(
            "{ctx}: wireguard workers is not implemented (single worker)"
        ));
    }
    for (k, val) in obj {
        let ks = k.as_str();
        if WIREGUARD_KEYS.contains(&ks) {
            continue;
        }
        if ks == "detour" || UNWIRED_DIAL_FIELDS.contains(&ks) {
            if typed_is_non_default(ctx, ks, val, dial_field_type(ks))? {
                return Err(anyhow!(
                    "{ctx} (wireguard): dial field '{k}' is not implemented"
                ));
            }
            continue;
        }
        if matches!(
            ks,
            "gso" | "network" | "interface_name" | "udp_mapping" | "udp_filtering" | "udp_nat_max"
        ) {
            let ty = match ks {
                "gso" => FieldType::Bool,
                "udp_nat_max" => FieldType::Uint,
                _ => FieldType::Str,
            };
            if typed_is_non_default(ctx, ks, val, Some(ty))? {
                return Err(anyhow!("{ctx} (wireguard): field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx} (wireguard): unknown field '{k}'"));
    }
    for (k, val) in obj {
        if peers_nonempty && WG_LEGACY_KEYS.contains(&k.as_str()) {
            continue;
        }
        if let Some(ty) = wired_field_type("wireguard", k) {
            check_field_type(ctx, k, val, ty)?;
        }
    }
    crate::core::u16_strict(v, "listen_port", ctx)?;
    if !peers_nonempty {
        crate::core::u16_strict(v, "server_port", ctx)?;
        crate::core::u16_strict(v, "persistent_keepalive_interval", ctx)?;
    }
    validate_numeric_ranges("wireguard", v, ctx)?;
    // udp_timeout duration format/range, mirroring vpn's parser.
    match obj.get("udp_timeout") {
        None | Some(Value::Null) => {}
        Some(Value::Number(n)) => {
            crate::core::duration_from_secs_f64(
                n.as_f64()
                    .ok_or_else(|| anyhow!("{ctx}: udp_timeout bad duration"))?,
            )
            .map_err(|e| anyhow!("{ctx}: udp_timeout: {e}"))?;
        }
        Some(Value::String(s)) => {
            crate::core::parse_go_duration(s).map_err(|e| anyhow!("{ctx}: udp_timeout: {e}"))?;
        }
        Some(other) => {
            return Err(anyhow!("{ctx}: udp_timeout must be duration, got {other}"));
        }
    }
    if let Some(peers_val) = obj.get("peers").filter(|p| !p.is_null()) {
        let peers = peers_val
            .as_array()
            .ok_or_else(|| anyhow!("{ctx}.peers must be a JSON array"))?;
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
                &["tag", "public_key", "endpoint", "address", "pre_shared_key"],
            )?;
            if peer
                .get("tag")
                .and_then(|x| x.as_str())
                .is_some_and(|s| !s.is_empty())
            {
                return Err(anyhow!(
                    "{ctx}.peers[{pi}]: wireguard peers[].tag route selection is not implemented"
                ));
            }
            for (pk, pv) in pobj {
                if let Some(ty) = wired_field_type("wireguard", pk) {
                    check_field_type(&format!("{ctx}.peers[{pi}]"), pk, pv, ty)?;
                }
            }
            crate::core::u16_strict(peer, "port", &format!("{ctx}.peers[{pi}]"))?;
            crate::core::u16_strict(
                peer,
                "persistent_keepalive_interval",
                &format!("{ctx}.peers[{pi}]"),
            )?;
        }
    }
    Ok(())
}

fn validate_wireguard_endpoint(v: &Value, ctx: &str) -> Result<()> {
    validate_wireguard_schema(v, ctx)?;
    // Endpoint host:port format, address/port pairing, legacy
    // server_port range, reserved/allowed_ips/address/key formats,
    // and endpoint-form required fields via the builder's parser.
    crate::vpn::validate_wireguard_semantics(v)?;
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
            if typed_is_non_default("route", ks, val, route_unwired_field_type(ks))? {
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
    if let Some(fp) = obj.get("find_process").filter(|x| !x.is_null()) {
        if !fp.is_boolean() {
            return Err(anyhow!("route.find_process must be a boolean"));
        }
    }
    let mut seen_rs = HashSet::new();
    if let Some(rs_val) = obj.get("rule_set").filter(|x| !x.is_null()) {
        let arr = rs_val
            .as_array()
            .ok_or_else(|| anyhow!("route.rule_set must be a JSON array"))?;
        for (idx, rs) in arr.iter().enumerate() {
            validate_rule_set_entry(rs, idx, &mut seen_rs)?;
        }
    }
    if let Some(rules_val) = obj.get("rules").filter(|x| !x.is_null()) {
        let arr = rules_val
            .as_array()
            .ok_or_else(|| anyhow!("route.rules must be a JSON array"))?;
        for (idx, r) in arr.iter().enumerate() {
            validate_route_rule_with_sets(r, true, &format!("route.rules[{idx}]"), Some(&seen_rs))?;
        }
    }
    Ok(())
}

fn validate_rule_set_entry(v: &Value, idx: usize, seen_tags: &mut HashSet<String>) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("route.rule_set[{idx}] must be a JSON object"))?;
    let tag = match obj.get("tag") {
        Some(Value::String(s)) if !s.is_empty() => s.as_str(),
        None | Some(Value::Null) | Some(Value::String(_)) => {
            return Err(anyhow!("route.rule_set[{idx}]: missing tag"));
        }
        Some(_) => return Err(anyhow!("route.rule_set[{idx}].tag must be a string")),
    };
    if !seen_tags.insert(tag.to_string()) {
        return Err(anyhow!("duplicate rule_set tag '{tag}'"));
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
    if matches!(rs_type, "local" | "remote") {
        if let Some(fmt) = obj
            .get("format")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            let lower = fmt.to_ascii_lowercase();
            if lower != "binary" && lower != "source" {
                return Err(anyhow!(
                    "route.rule_set[{idx}].format: unsupported format '{fmt}'"
                ));
            }
        }
    }
    if let Some(tls) = obj.get("tls").filter(|x| !x.is_null()) {
        validate_tls(tls, &format!("route.rule_set[{idx}].tls"), false)?;
    }
    if rs_type == "local" {
        if obj
            .get("path")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .is_none()
        {
            return Err(anyhow!(
                "route.rule_set[{idx}]: local rule_set missing path"
            ));
        }
        crate::route::validate_local_rule_set(tag, v)
            .map_err(|e| anyhow!("route.rule_set[{idx}]: {e}"))?;
    }
    if rs_type == "remote" {
        if let Some(detour) = obj
            .get("download_detour")
            .and_then(|x| x.as_str())
            .filter(|d| !d.is_empty())
        {
            return Err(anyhow!(
                "route.rule_set[{idx}].download_detour: '{detour}' is not supported"
            ));
        }
        let url = obj
            .get("url")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("route.rule_set[{idx}]: remote rule_set missing url"))?;
        crate::route::validate_http_url(url)
            .map_err(|e| anyhow!("route.rule_set[{idx}].url: {e}"))?;
        crate::route::parse_remote_rule_set_tls(v, url, &format!("route.rule_set[{idx}]"))?;
        if let Some(dur_s) = obj
            .get("update_interval")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            crate::route::parse_duration(dur_s)
                .map_err(|e| anyhow!("route.rule_set[{idx}].update_interval: {e}"))?;
        }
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
    validate_route_rule_with_sets(v, allow_action, ctx, None)
}

fn validate_route_rule_with_sets(
    v: &Value,
    allow_action: bool,
    ctx: &str,
    known_rule_sets: Option<&HashSet<String>>,
) -> Result<()> {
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
            if typed_is_non_default(ctx, ks, val, metadata_matcher_type(ks))? {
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
                | "source_port_range" | "network" | "rule_set" | "process_name"
                | "process_path" | "process_path_regex" => {
                    validate_str_or_str_array(val, &format!("{ctx}.{k}"))?;
                }
                "port" | "source_port" => {
                    validate_port_val(val, &format!("{ctx}.{k}"))?;
                }
                "query_type" => {
                    validate_query_type_val(val, &format!("{ctx}.query_type"))?;
                }
                "ip_version" => match val.as_u64() {
                    Some(4 | 6) => {}
                    _ => {
                        return Err(anyhow!(
                            "{ctx}.ip_version must be integer 4 or 6, got {val}"
                        ));
                    }
                },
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
            if typed_is_non_default(ctx, ks, val, route_rule_unwired_field_type(ks))? {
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
            validate_route_rule_with_sets(
                sr,
                false,
                &format!("{ctx}.rules[{si}]"),
                known_rule_sets,
            )?;
        }
    }
    // Value semantics (regex, CIDR, port_range, query_type, action=route
    // required outbound, resolve strategy, sniff sniffer, rule_set refs)
    // via the router's shared parser.
    crate::route::validate_route_rule_semantics(v, allow_action, known_rule_sets)
        .map_err(|e| anyhow!("{ctx}: {e}"))?;
    Ok(())
}

pub(crate) fn validate_tls(v: &Value, ctx: &str, is_inbound: bool) -> Result<()> {
    validate_tls_with_side(v, ctx, Some(is_inbound))
}

pub(crate) fn validate_tls_with_side(v: &Value, ctx: &str, is_inbound: Option<bool>) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    check_tls_acme_and_provider(v, ctx)?;
    if is_inbound == Some(false) && crate::acme::acme_requested_or_active(v, ctx)? {
        return Err(anyhow!(
            "{ctx}: tls.acme is inbound-only and not supported on outbounds"
        ));
    }
    for (k, val) in obj {
        let ks = k.as_str();
        if matches!(ks, "acme" | "certificate_provider") {
            continue;
        }
        if TLS_WIRED_KEYS.contains(&ks) {
            if let Some(ty) = tls_wired_field_type(ks) {
                check_field_type(ctx, ks, val, ty)?;
            }
            // SNI format, not just type: a garbage server_name
            // would only fail at connect/cert time
            // (TLS-SNI-FORMAT-01). Empty = unset.
            if ks == "server_name" {
                if let Some(name) = val.as_str() {
                    crate::core::check_server_name(name, &format!("{ctx}.server_name"))?;
                }
            }
            continue;
        }
        if ks == "ech" {
            // Side-agnostic (None) validation treats ECH as client-side:
            // every merged caller passes an explicit side, and server
            // paths pass Some(true) so server-side ECH still loud-fails.
            crate::ech::validate_and_parse_ech(v, ctx, is_inbound.unwrap_or(false))?;
            continue;
        }
        if ks == "utls" {
            if val.is_null() {
                continue;
            }
            let Some(uobj) = val.as_object() else {
                return Err(anyhow!("{ctx}.utls must be a JSON object"));
            };
            for (uk, uv) in uobj {
                if !TLS_UTLS_KEYS.contains(&uk.as_str()) {
                    return Err(anyhow!("{ctx}.utls: unknown field '{uk}'"));
                }
                let ty = if uk == "enabled" {
                    FieldType::Bool
                } else {
                    FieldType::Str
                };
                check_field_type(&format!("{ctx}.utls"), uk, uv, ty)?;
            }
            // uTLS shaping is implemented (best-effort rustls shaping,
            // labelled approximate in README); validate the fingerprint
            // eagerly and reject client-only uTLS on inbounds so
            // validate_config, Engine::new, check and tls_acceptor agree.
            crate::tls_util::validate_utls(v)?;
            if is_inbound == Some(true) && crate::tls_util::utls_enabled(v) {
                return Err(anyhow!(
                    "{ctx}: tls.utls is client-only and not supported on inbounds"
                ));
            }
            continue;
        }
        if TLS_UNWIRED_KEYS.contains(&ks) {
            if let Some(ty) = tls_unwired_field_type(ks) {
                check_field_type(ctx, ks, val, ty)?;
            }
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
        for (rk, rv) in robj {
            if !TLS_REALITY_KEYS.contains(&rk.as_str()) {
                return Err(anyhow!("{ctx}.reality: unknown field '{rk}'"));
            }
            if let Some(ty) = reality_field_type(rk) {
                check_field_type(&format!("{ctx}.reality"), rk, rv, ty)?;
            }
        }
        if let Some(hs) = robj.get("handshake").filter(|x| !x.is_null()) {
            validate_handshake_obj(hs, &format!("{ctx}.reality.handshake"))?;
        }
        crate::reality::validate_reality_subfields(reality)?;
        match is_inbound {
            Some(true) => {
                for k in [
                    "spider_x",
                    "spiderX",
                    "public_key",
                    "mldsa65_verify",
                    "mldsa65Verify",
                ] {
                    if robj.get(k).is_some_and(|x| !x.is_null()) {
                        return Err(anyhow!(
                            "{ctx}.reality.{k}: client-only field must not be set on an inbound"
                        ));
                    }
                }
            }
            Some(false) => {
                for k in [
                    "limit_fallback_upload",
                    "limit_fallback_download",
                    "limitFallbackUpload",
                    "limitFallbackDownload",
                    "private_key",
                    "handshake",
                    "max_time_difference",
                    "mldsa65_seed",
                    "mldsa65Seed",
                ] {
                    if robj.get(k).is_some_and(|x| !x.is_null()) {
                        return Err(anyhow!(
                            "{ctx}.reality.{k}: server-only field must not be set on an outbound"
                        ));
                    }
                }
            }
            None => {}
        }
    }
    Ok(())
}

pub(crate) fn validate_handshake_obj(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    for (k, val) in obj {
        let ks = k.as_str();
        if matches!(ks, "server" | "server_port") {
            let ty = if ks == "server" {
                FieldType::Str
            } else {
                FieldType::Uint
            };
            check_field_type(ctx, ks, val, ty)?;
            continue;
        }
        if ks == "detour" || UNWIRED_DIAL_FIELDS.contains(&ks) {
            if typed_is_non_default(ctx, ks, val, dial_field_type(ks))? {
                return Err(anyhow!("{ctx}: dial field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }
    if v.get("server_port").is_some_and(|x| !x.is_null()) {
        crate::core::u_strict_range(v, "server_port", ctx, 1, u16::MAX as u64)?;
    }
    // Explicit handshake server must be a real host, mirroring
    // `core::server_addr` in the shadowtls/reality builders.
    if let Some(server) = v.get("server").and_then(|x| x.as_str()) {
        if !crate::core::is_valid_bare_host(server) {
            return Err(anyhow!("{ctx}: server '{server}' is not a valid host"));
        }
    }
    Ok(())
}

pub(crate) fn validate_transport_obj(v: &Value, ctx: &str) -> Result<()> {
    validate_transport_obj_inner(v, ctx, false)
}

pub(crate) fn validate_transport_obj_inner(
    v: &Value,
    ctx: &str,
    allow_internal: bool,
) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    if let Some(tv) = obj.get("type").filter(|x| !x.is_null()) {
        check_field_type(ctx, "type", tv, FieldType::Str)?;
    }
    let ttype = obj
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // xhttp / splithttp has its own comprehensive schema + semantics
    // parser (`xhttp::parse_config`: camelCase/snake_case, `extra`,
    // `xmux`, `downloadSettings`, `h2Params`, padding/session/uplink
    // fields). Reject internal-only keys on user configs, then
    // delegate directly so validate never rejects implemented fields
    // or drifts from the runtime parser.
    if matches!(ttype.as_str(), "xhttp" | "splithttp") {
        if !allow_internal {
            for k in ["_tls_cfg", "_sni"] {
                if obj.contains_key(k) {
                    return Err(anyhow!("{ctx} ({ttype}): unknown field '{k}'"));
                }
            }
        }
        crate::xhttp::parse_config(v)?;
        return Ok(());
    }
    let (wired, unwired): (&[&str], &[&str]) = match ttype.as_str() {
        // Absent/empty type and tcp/raw are the raw transport the
        // runtime wraps as a no-op.
        "" | "tcp" | "raw" => (&["type"], &[]),
        "ws" | "websocket" => (
            &["type", "path", "headers", "host", "max_early_data"],
            &["early_data_header_name"],
        ),
        "http" => (
            &[
                "type",
                "host",
                "path",
                "method",
                "headers",
                "idle_timeout",
                "ping_timeout",
            ],
            &[],
        ),
        "httpupgrade" => (&["type", "host", "path", "headers"], &[]),
        "grpc" => (
            &["type", "service_name", "host", "headers"],
            &["idle_timeout", "ping_timeout", "permit_without_stream"],
        ),
        other => return Err(anyhow!("{ctx}: unsupported transport type '{other}'")),
    };
    for (k, val) in obj {
        let ks = k.as_str();
        if allow_internal && matches!(ks, "_tls_cfg" | "_sni") {
            continue;
        }
        if wired.contains(&ks) {
            let ty = match ks {
                "max_early_data" => FieldType::Uint,
                "headers" => FieldType::Object,
                // Only `http` transport accepts `host` as a list;
                // ws/httpupgrade/grpc parse `host` as a single string.
                "host" if ttype == "http" => FieldType::StrOrList,
                _ => FieldType::Str,
            };
            check_field_type(ctx, ks, val, ty)?;
            if ks == "max_early_data" {
                crate::core::u_strict_range(v, ks, ctx, 0, u32::MAX as u64)?;
            }
            if ks == "headers" {
                if let Some(hobj) = val.as_object() {
                    for (hk, hv) in hobj {
                        if hv.is_null() {
                            return Err(anyhow!(
                                "{ctx}.headers {hk} has wrong type: expected a string or array of strings, got null"
                            ));
                        }
                        check_field_type(&format!("{ctx}.headers"), hk, hv, FieldType::StrOrList)?;
                    }
                }
            }
            continue;
        }
        if unwired.contains(&ks) {
            if typed_is_non_default(ctx, ks, val, transport_unwired_field_type(ks))? {
                return Err(anyhow!("{ctx} ({ttype}): field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx} ({ttype}): unknown field '{k}'"));
    }
    // Value semantics (http transport durations) via the runtime parser.
    if ttype == "http" {
        crate::transport_http::parse_config(v)?;
    }
    Ok(())
}

fn validate_multiplex(v: &Value, ctx: &str) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    for (k, val) in obj {
        if !MULTIPLEX_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
        let ty = match k.as_str() {
            "enabled" | "padding" => FieldType::Bool,
            "protocol" => FieldType::Str,
            "brutal" => FieldType::Object,
            _ => FieldType::Uint,
        };
        check_field_type(ctx, k, val, ty)?;
        if k == "brutal" {
            if let Some(bobj) = val.as_object() {
                for (bk, bv) in bobj {
                    let bty = match bk.as_str() {
                        "enabled" => FieldType::Bool,
                        "up_mbps" | "down_mbps" => FieldType::Uint,
                        _ => {
                            return Err(anyhow!("{ctx}.brutal: unknown field '{bk}'"));
                        }
                    };
                    check_field_type(&format!("{ctx}.brutal"), bk, bv, bty)?;
                }
            }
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

/// Hysteria2 bandwidth fields are wired in quic_proto (Brutal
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
    crate::quic_proto::parse_hy2_obfs_object(v, ctx).map(|_| ())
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
                "username" | "password" | "name" | "uuid" | "flow" | "psk" | "userkey"
                | "security" | "auth" | "auth_str" => {
                    if !val.is_string() {
                        return Err(anyhow!("{ctx}[{i}].{k} must be a string"));
                    }
                    if ks == "flow"
                        && ctx.contains("(trojan)")
                        && val.as_str().is_some_and(|f| !f.trim().is_empty())
                    {
                        return Err(anyhow!("{ctx}[{i}].flow is not implemented for trojan"));
                    }
                }
                "alterId" | "alter_id" => {
                    crate::core::u_strict_range(u, ks, &format!("{ctx}[{i}]"), 0, 1024)?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Schema-check mieru port bindings. `limit` bounds how many
/// leading entries are checked: the outbound builder stops at
/// the first transport-matching binding, so entries after it
/// are inert and unchecked (MIERU-PORT-BINDINGS-LAZY-01);
/// inbound parses every binding (`limit` = None).
fn validate_port_bindings(v: &Value, ctx: &str, limit: Option<usize>) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON array"))?;
    for (i, item) in arr.iter().take(limit.unwrap_or(usize::MAX)).enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("{ctx}[{i}] must be a JSON object"))?;
        for (k, val) in obj {
            if !matches!(k.as_str(), "port" | "port_range" | "portRange" | "protocol") {
                return Err(anyhow!("{ctx}[{i}]: unknown field '{k}'"));
            }
            // Runtime alias priority: a present non-null
            // `portRange` makes `port_range` inert, so its value
            // is not checked either.
            if k == "port_range" && item.get("portRange").is_some_and(|x| !x.is_null()) {
                continue;
            }
            let ty = if k == "port" {
                FieldType::UintOrStr
            } else {
                FieldType::Str
            };
            check_field_type(&format!("{ctx}[{i}]"), k, val, ty)?;
        }
        if item.get("port").is_some_and(|x| x.is_number()) {
            crate::core::u16_strict(item, "port", &format!("{ctx}[{i}]"))?;
        }
    }
    Ok(())
}

/// Numeric range checks mirroring the runtime constructors, so
/// `Engine::new` (which does not build inbounds) rejects wrap /
/// out-of-range values exactly like `check` and the serve path.
fn validate_numeric_ranges(kind: &str, v: &Value, ctx: &str) -> Result<()> {
    let ranges: &[(&str, u64, u64)] = match kind {
        "tun" | "wireguard" | "openvpn" => &[("mtu", 576, 65535)],
        "masque" => &[("mtu", 68, 65535)],
        "shadowtls" => &[("version", 1, 3)],
        "snell" => &[("version", 1, 6)],
        "vmess" => &[("alter_id", 0, 1024), ("alterId", 0, 1024)],
        "urltest" => &[("tolerance", 0, 65535)],
        "hysteria2" => &[
            ("up_mbps", 0, u64::MAX / 1_000_000),
            ("down_mbps", 0, u64::MAX / 1_000_000),
        ],
        _ => &[],
    };
    for (k, min, max) in ranges {
        crate::core::u_strict_range(v, k, ctx, *min, *max)?;
    }
    if kind == "openvpn" {
        crate::core::u_strict_range(v, "key_direction", ctx, 0, 1)?;
    }
    Ok(())
}

/// Unwired-specific fields whose runtime parser trims before
/// deciding "set" (mieru `traffic_pattern`, vmess
/// `packet_encoding`, vless `encryption_cipher`, trojan `flow`):
/// a whitespace-only string is the builder's empty default and
/// must not be rejected by the generic non-default gate, while a
/// non-empty value loud-fails exactly like the builder. Returns
/// true when the field was handled here.
fn check_unwired_trim_semantics(
    kind: &str,
    ks: &str,
    val: &Value,
    item: &Value,
    ctx: &str,
) -> Result<bool> {
    if kind == "mieru" && ks == "traffic_pattern" {
        crate::proto_mieru::check_traffic_pattern(item)?;
        return Ok(true);
    }
    if matches!(ks, "packet_encoding" | "encryption_cipher" | "flow") {
        check_field_type(ctx, ks, val, FieldType::Str)?;
        match val {
            Value::Null => return Ok(true),
            Value::String(s) if s.trim().is_empty() => return Ok(true),
            _ => {
                return Err(anyhow!("{ctx}: field '{ks}' is not implemented"));
            }
        }
    }
    Ok(false)
}

/// Effective mieru port-bindings alias: runtime
/// `parse_port_bindings` prefers `portBindings` and ignores
/// `port_bindings` when both are present non-null, so validate
/// checks only the effective one
/// (VALIDATE-MIERU-PORT-BINDINGS-ALIAS-01).
fn effective_port_bindings(obj: &serde_json::Map<String, Value>) -> Option<(&'static str, &Value)> {
    if let Some(pb) = obj.get("portBindings").filter(|x| !x.is_null()) {
        Some(("portBindings", pb))
    } else if let Some(pb) = obj.get("port_bindings").filter(|x| !x.is_null()) {
        Some(("port_bindings", pb))
    } else {
        None
    }
}

pub(crate) fn check_unwired_dial_fields(v: &Value, ctx: &str) -> Result<()> {
    let Some(obj) = v.as_object() else {
        return Ok(());
    };
    for (k, val) in obj {
        let ks = k.as_str();
        if UNWIRED_DIAL_FIELDS.contains(&ks)
            && typed_is_non_default(ctx, ks, val, dial_field_type(ks))?
        {
            return Err(anyhow!("{ctx}: dial field '{k}' is not implemented"));
        }
    }
    Ok(())
}

pub(crate) fn check_unwired_listen_fields(v: &Value, ctx: &str) -> Result<()> {
    let Some(obj) = v.as_object() else {
        return Ok(());
    };
    for (k, val) in obj {
        let ks = k.as_str();
        // shadowsocks inbound implements listen udp_timeout
        // (proto_ss::parse_inbound_udp_timeout); not unwired there.
        if ctx == "shadowsocks" && ks == "udp_timeout" {
            continue;
        }
        if (ks == "detour" || UNWIRED_LISTEN_FIELDS.contains(&ks))
            && typed_is_non_default(ctx, ks, val, listen_field_type(ks))?
        {
            return Err(anyhow!("{ctx}: listen field '{k}' is not implemented"));
        }
    }
    Ok(())
}

/// Schema validation for a single inbound object of known `kind`:
/// known/unknown keys, wired field types, unwired specific/listen
/// fields, numeric ranges, listen IP/port, and nested sub-objects
/// (`tls`, `transport`, `multiplex`, `users`, `udp_over_tcp`,
/// `handshake`, `handshake_for_server_name`, `portBindings`).
/// Shared by `validate_inbounds` and direct protocol builders so
/// unknown/unwired fields and sub-objects cannot slip past direct
/// calls. Does NOT invoke protocol semantics parsers (no recursion).
pub(crate) fn validate_inbound_schema_for_kind(kind: &str, item: &Value, ctx: &str) -> Result<()> {
    let obj = item
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    if !SUPPORTED_INBOUND_TYPES.contains(&kind) {
        return Err(anyhow!("unsupported inbound type: {kind}"));
    }
    if kind == "sstp" {
        return crate::proto_sstp::validate_inbound(item, ctx);
    }
    if kind == "tun" {
        // Wrong-typed tun fields must not bypass the
        // unimplemented-field gates (see validate_field_types);
        // tun_in::parse_tun_config enforces the same on the
        // engine check/serve path.
        validate_field_types(
            item,
            ctx,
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
                    "destinations",
                    "udp_timeout",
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
                    "mode",
                    "obfs_mode",
                    "obfs_host",
                    "network",
                ],
                &["userkey", "multi_user_authentication"],
                Some(&["name", "psk", "userkey"]),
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
                ],
                &["traffic_pattern"],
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
                    "alterId",
                    "security",
                    "tls",
                    "transport",
                    "multiplex",
                ],
                &["global_padding", "authenticated_length", "packet_encoding"],
                Some(&["name", "uuid", "alterId", "alter_id", "security"]),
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
                    "tls",
                    "transport",
                    "multiplex",
                ],
                &["fallback", "fallback_for_alpn", "flow"],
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
                    "padding_scheme",
                    "tls",
                    "transport",
                ],
                &[],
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
                    "route_address",
                    "inet4_route_address",
                    "inet6_route_address",
                    "route_exclude_address",
                    "inet4_route_exclude_address",
                    "inet6_route_exclude_address",
                    "dns_mode",
                    "dns_address",
                    "udp_timeout",
                    "endpoint_independent_nat",
                ],
                &[
                    "stack",
                    "gso",
                    "strict_route",
                    "auto_redirect",
                    "multi_queue",
                    "auto_redirect_input_mark",
                    "auto_redirect_output_mark",
                    "auto_redirect_reset_mark",
                    "auto_redirect_nfqueue",
                    "auto_redirect_iproute2_fallback_rule_index",
                    "exclude_mptcp",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "loopback_address",
                    "route_address_set",
                    "route_exclude_address_set",
                    "include_interface",
                    "exclude_interface",
                    "include_uid",
                    "include_uid_range",
                    "exclude_uid",
                    "exclude_uid_range",
                    "include_android_user",
                    "include_android_package",
                    "exclude_android_package",
                    "include_package",
                    "exclude_package",
                    "platform",
                    "iproute2_table_index",
                    "iproute2_rule_index",
                    "listen",
                    "listen_port",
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
            "hysteria" => (
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "up",
                    "down",
                    "up_mbps",
                    "down_mbps",
                    "obfs",
                    "users",
                    "recv_window_conn",
                    "recv_window_client",
                    "max_conn_client",
                    "disable_mtu_discovery",
                    "tls",
                ],
                &[],
                Some(&["name", "auth", "auth_str"]),
                true,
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
                    "masquerade",
                    "realm",
                    "tls",
                ],
                &[
                    "server_ports",
                    "hop_interval",
                    "hop_interval_max",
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
            // Mieru: `portBindings` wins over `port_bindings`;
            // the inert alias is not type-checked either
            // (VALIDATE-MIERU-PORT-BINDINGS-ALIAS-02).
            let inert_mieru_alias = kind == "mieru"
                && ks == "port_bindings"
                && obj.get("portBindings").is_some_and(|x| !x.is_null());
            if !inert_mieru_alias {
                if let Some(ty) = wired_field_type(kind, ks) {
                    check_field_type(ctx, ks, val, ty)?;
                }
            }
            continue;
        }
        if unwired_specific.contains(&ks) {
            if ks == "tls" {
                if val.is_null() {
                    continue;
                }
                let tobj = val
                    .as_object()
                    .ok_or_else(|| anyhow!("{ctx}.tls must be a JSON object"))?;
                validate_tls(val, &format!("{ctx}.tls"), true)?;
                if tobj.get("enabled") == Some(&Value::Bool(true)) {
                    return Err(anyhow!("{ctx}: field 'tls' is not implemented"));
                }
                continue;
            }
            // tun listen/listen_port are not upstream TUN fields:
            // strict upstream decoding rejects them at any value
            // including zero (parse_tun_config parity), unlike
            // upstream-but-unimplemented fields whose explicit
            // zero value is accepted below.
            if kind == "tun" && matches!(ks, "listen" | "listen_port") {
                if let Some(ty) = specific_unwired_field_type(ks) {
                    check_field_type(ctx, ks, val, ty)?;
                }
                if !val.is_null() {
                    return Err(anyhow!("{ctx}: field '{k}' is not a tun field"));
                }
                continue;
            }
            // tun stack: ""/"system" is the implemented userspace
            // stack; gvisor/mixed loud-fail (parse_tun_config parity).
            if kind == "tun" && ks == "stack" {
                check_field_type(ctx, ks, val, FieldType::Str)?;
                match val.as_str() {
                    None | Some("" | "system") => continue,
                    Some(other) => {
                        return Err(anyhow!(
                            "{ctx}: field 'stack' value '{other}' is not implemented"
                        ));
                    }
                }
            }
            if check_unwired_trim_semantics(kind, ks, val, item, ctx)? {
                continue;
            }
            if typed_is_non_default(ctx, ks, val, specific_unwired_field_type(ks))? {
                return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
            }
            continue;
        }
        if ks == "detour" || UNWIRED_LISTEN_FIELDS.contains(&ks) {
            // shadowsocks inbound implements listen udp_timeout;
            // duration semantics checked via parse_inbound_udp_timeout.
            if kind == "shadowsocks" && ks == "udp_timeout" {
                continue;
            }
            // TUN has no generic listen options upstream (only
            // netns/udp_timeout, handled above): detour and the
            // other listen fields are unknown fields there and
            // rejected at any non-null value, matching
            // parse_tun_config's known-field list.
            if kind == "tun" && ks != "netns" {
                if let Some(ty) = listen_field_type(ks) {
                    check_field_type(ctx, ks, val, ty)?;
                }
                if !val.is_null() {
                    return Err(anyhow!("{ctx}: field '{k}' is not a tun field"));
                }
                continue;
            }
            if typed_is_non_default(ctx, ks, val, listen_field_type(ks))? {
                return Err(anyhow!("{ctx}: listen field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }
    crate::core::u16_strict(item, "listen_port", ctx)?;
    // Listen address format, not just type: `listen` is an IP
    // literal for every inbound kind (tun rejects the field
    // above); garbage would only fail at bind time
    // (HOST-FORMAT-02). Empty = zero value/default.
    if kind != "tun" {
        crate::core::parse_listen_ip(item, ctx, "0.0.0.0")?;
    }
    validate_numeric_ranges(kind, item, ctx)?;
    if kind == "tun" {
        // Reuse the runtime parser (including address-required)
        // so validate_config, Engine::new, check, and serve_tun
        // agree identically on all TUN field values and required
        // fields.
        crate::tun_in::validate_tun_inbound(item)?;
    }

    if has_tls {
        if let Some(tls) = obj.get("tls").filter(|x| !x.is_null()) {
            validate_tls(tls, &format!("{ctx}.tls"), true)?;
        }
    }
    if has_transport_obj {
        if let Some(tr) = obj.get("transport").filter(|x| !x.is_null()) {
            validate_transport_obj(tr, &format!("{ctx}.transport"))?;
            if crate::xhttp::is_xhttp_transport(tr) {
                crate::xhttp::validate_inbound(tr, obj.get("tls").unwrap_or(&Value::Null))?;
            }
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
    if kind == "hysteria" {
        crate::proto_hysteria::validate_hysteria_fields(item, ctx, true)?;
    }
    if kind == "hysteria2" {
        validate_hy2_bandwidth(obj, ctx, true)?;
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
        // udp_timeout duration format/range, runtime parser.
        crate::proto_ss::parse_inbound_udp_timeout(item)?;
    }
    if kind == "shadowtls" {
        if let Some(hs) = obj.get("handshake").filter(|x| !x.is_null()) {
            validate_handshake_obj(hs, &format!("{ctx}.handshake"))?;
        }
        if let Some(map_val) = obj
            .get("handshake_for_server_name")
            .filter(|x| !x.is_null())
        {
            let map = map_val
                .as_object()
                .ok_or_else(|| anyhow!("{ctx}.handshake_for_server_name must be a JSON object"))?;
            for (sni, hs) in map {
                // Map keys are exact SNI names or `*.suffix`
                // wildcards; a garbage key can never match a
                // ClientHello SNI (TLS-SNI-FORMAT-01 sweep).
                crate::core::check_sni_map_key(sni, &format!("{ctx}.handshake_for_server_name"))?;
                validate_handshake_obj(hs, &format!("{ctx}.handshake_for_server_name['{sni}']"))?;
            }
        }
    }
    if kind == "mieru" {
        if let Some((pk, pb)) = effective_port_bindings(obj) {
            validate_port_bindings(pb, &format!("{ctx}.{pk}"), None)?;
        }
    }
    Ok(())
}

fn validate_inbounds(v: &Value) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("inbounds must be a JSON array"))?;
    let mut seen_tags = HashSet::new();
    let mut inbound_tags = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("inbounds[{idx}] must be a JSON object"))?;
        if let Some(tv) = obj.get("type").filter(|x| !x.is_null()) {
            check_field_type(&format!("inbounds[{idx}]"), "type", tv, FieldType::Str)?;
        }
        if let Some(tag_val) = obj.get("tag").filter(|x| !x.is_null()) {
            let tag = tag_val
                .as_str()
                .ok_or_else(|| anyhow!("inbounds[{idx}].tag must be a string"))?;
            if !tag.is_empty() && !seen_tags.insert(tag.to_string()) {
                return Err(anyhow!("duplicate inbound tag '{tag}'"));
            }
            inbound_tags.push(tag.to_string());
        } else {
            inbound_tags.push(String::new());
        }
    }
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("inbounds[{idx}] must be a JSON object"))?;
        let kind = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let tag = obj.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        let ctx = if tag.is_empty() {
            format!("inbounds[{idx}] ({kind})")
        } else {
            format!("inbound '{tag}' ({kind})")
        };
        validate_inbound_schema_for_kind(kind, item, &ctx)?;
        crate::reality::validate_inbound(item)?;
        match kind {
            "socks" | "http" | "mixed" => crate::inbound_local::validate_inbound_semantics(item)?,
            "tproxy" => crate::tun_in::validate_transparent_inbound(item, true)?,
            "redirect" => crate::tun_in::validate_transparent_inbound(item, false)?,
            "hysteria" => crate::proto_hysteria::validate_inbound(item)?,
            "hysteria2" | "tuic" => crate::quic_proto::validate_inbound(item)?,
            "shadowtls" => {
                crate::proto_shadowtls::validate_inbound_semantics(item)?;
                let detour = obj.get("detour").and_then(|x| x.as_str()).unwrap_or("");
                if !inbound_tags.iter().any(|t| t == detour) {
                    return Err(anyhow!(
                        "shadowtls inbound {tag}: detour inbound not found: {detour}"
                    ));
                }
            }
            "snell" => crate::proto_snell::validate_inbound_semantics(item)?,
            "mieru" => crate::proto_mieru::validate_semantics(item, true)?,
            "naive" => crate::proto_naive::validate_inbound_semantics(item)?,
            "shadowsocks" => crate::proto_ss::validate_semantics(item, true)?,
            "vmess" => crate::proto_vmess::validate_inbound_semantics(item)?,
            "vless" | "trojan" | "anytls" => {
                crate::proto_vless_trojan::validate_inbound_semantics(kind, item)?
            }
            "tun" => crate::tun_in::validate_tun_inbound(item)?,
            "sstp" => {}
            other => return Err(anyhow!("unsupported inbound type: {other}")),
        }
    }
    Ok(())
}

/// Schema validation for a single outbound object of known `kind`:
/// known/unknown keys, wired field types, unwired specific/dial
/// fields, server/server_port syntax, numeric ranges, and nested
/// sub-objects (`tls`, `transport`, `multiplex`, `udp_over_tcp`,
/// `portBindings`). Shared by `validate_outbounds` and direct
/// protocol builders; does NOT invoke protocol semantics parsers.
pub(crate) fn validate_outbound_schema_for_kind(kind: &str, item: &Value, ctx: &str) -> Result<()> {
    let obj = item
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    if !SUPPORTED_OUTBOUND_TYPES.contains(&kind) {
        return Err(anyhow!("unsupported outbound type: {kind}"));
    }
    if kind == "wireguard" {
        return validate_wireguard_endpoint(item, ctx);
    }
    if kind == "warp" {
        return crate::warp::validate_warp_outbound(item, ctx);
    }
    if kind == "tor" {
        return crate::proto_tor::validate_tor_outbound(item, ctx);
    }
    if kind == "sstp" {
        return crate::proto_sstp::validate_outbound(item, ctx);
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
            ],
            &["users", "destinations", "udp_timeout"],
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
                "userkey",
                "mode",
                "obfs_mode",
                "obfs_host",
                "network",
                "reuse",
                "detour",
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
            ],
            &["traffic_pattern"],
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
                "packet_encoding",
                "encryption",
                "tls",
                "transport",
                "multiplex",
            ],
            &["network", "encryption_cipher"],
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
                "tls",
                "transport",
                "multiplex",
            ],
            &["network", "flow"],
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
                "padding_scheme",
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
                "multiplex",
            ],
            &["network"],
            true,
            true,
            false,
            true,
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
            ],
            &[
                "network",
                "global_padding",
                "authenticated_length",
                "packet_encoding",
            ],
            true,
            true,
            true,
            true,
        ),
        "hysteria" => (
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "up",
                "down",
                "up_mbps",
                "down_mbps",
                "obfs",
                "auth",
                "auth_str",
                "network",
                "tls",
                "recv_window_conn",
                "recv_window",
                "disable_mtu_discovery",
            ],
            &["server_ports", "hop_interval"],
            true,
            true,
            false,
            false,
        ),
        "hysteria2" => (
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "server_ports",
                "hop_interval",
                "hop_interval_max",
                "password",
                "obfs",
                "up_mbps",
                "down_mbps",
                "disable_chrome_parrot",
                "realm",
                "tls",
            ],
            &["network", "brutal_debug", "bbr_profile"],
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
        "ssh" => (
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "user",
                "password",
                "private_key",
                "private_key_path",
                "private_key_passphrase",
                "host_key",
                "host_key_algorithms",
                "client_version",
                "cipher",
                "mac",
                "key_exchange",
                "detour",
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
            // Mieru: `portBindings` wins over `port_bindings`;
            // the inert alias is not type-checked either
            // (VALIDATE-MIERU-PORT-BINDINGS-ALIAS-02).
            let inert_mieru_alias = kind == "mieru"
                && ks == "port_bindings"
                && obj.get("portBindings").is_some_and(|x| !x.is_null());
            if !inert_mieru_alias {
                if let Some(ty) = wired_field_type(kind, ks) {
                    check_field_type(ctx, ks, val, ty)?;
                }
            }
            continue;
        }
        if unwired_specific.contains(&ks) {
            if ks == "tls" {
                if val.is_null() {
                    continue;
                }
                let tobj = val
                    .as_object()
                    .ok_or_else(|| anyhow!("{ctx}.tls must be a JSON object"))?;
                validate_tls(val, &format!("{ctx}.tls"), false)?;
                if tobj.get("enabled") == Some(&Value::Bool(true)) {
                    return Err(anyhow!("{ctx}: field 'tls' is not implemented"));
                }
                continue;
            }
            // AnyTLS session-pool fields: upstream defaults
            // (30s) are accepted by the runtime parser; only
            // non-default values loud-fail.
            if kind == "anytls"
                && matches!(ks, "idle_session_check_interval" | "idle_session_timeout")
            {
                match duration_secs_value(val) {
                    Some(secs) if (secs - 30.0).abs() <= f64::EPSILON => continue,
                    Some(_) => {
                        return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
                    }
                    None if val.is_null() => continue,
                    None => {
                        return Err(anyhow!(
                            "{ctx} {k} has wrong type: expected a duration, got {val}"
                        ));
                    }
                }
            }
            // shadowsocks outbound udp_timeout is not an upstream
            // outbound field (listen-only): rejected at any
            // non-null value including 0, matching the builder.
            if kind == "shadowsocks" && ks == "udp_timeout" {
                check_field_type(ctx, ks, val, FieldType::Duration)?;
                if !val.is_null() {
                    return Err(anyhow!(
                        "{ctx}: field 'udp_timeout' is not a shadowsocks outbound field"
                    ));
                }
                continue;
            }
            if check_unwired_trim_semantics(kind, ks, val, item, ctx)? {
                continue;
            }
            if typed_is_non_default(ctx, ks, val, specific_unwired_field_type(ks))? {
                return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
            }
            continue;
        }
        if has_dial {
            if ks == "detour" {
                check_field_type(ctx, ks, val, FieldType::Str)?;
                if !DETOUR_OUTBOUND_TYPES.contains(&kind) && is_non_default(val) {
                    return Err(anyhow!(
                        "{ctx}: dial field 'detour' is not implemented for outbound type {kind}"
                    ));
                }
                continue;
            }
            if UNWIRED_DIAL_FIELDS.contains(&ks) {
                if typed_is_non_default(ctx, ks, val, dial_field_type(ks))? {
                    return Err(anyhow!("{ctx}: dial field '{k}' is not implemented"));
                }
                continue;
            }
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }
    // Explicit server_port must be a real port for every
    // outbound builder (VALIDATE-PORT-ZERO-PARITY-01), except
    // shadowsocks with detour and no server, where the
    // builder leaves server/server_port inert. Absent/null
    // is completeness, left to the builders.
    let ss_detour_no_server = kind == "shadowsocks"
        && obj
            .get("detour")
            .and_then(|x| x.as_str())
            .is_some_and(|s| !s.is_empty())
        && obj.get("server").is_none_or(|x| x.is_null());
    let hy2_has_server_ports = kind == "hysteria2"
        && obj.get("server_ports").is_some_and(|x| match x {
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => !a.is_empty(),
            _ => false,
        });
    let hy2_has_realm = kind == "hysteria2"
        && obj
            .get("realm")
            .is_some_and(|x| x.as_object().is_some_and(|m| !m.is_empty()));
    if item.get("server_port").is_some_and(|x| !x.is_null()) {
        if ss_detour_no_server || hy2_has_server_ports || hy2_has_realm {
            crate::core::u16_strict(item, "server_port", ctx)?;
        } else {
            crate::core::u_strict_range(item, "server_port", ctx, 1, u16::MAX as u64)?;
        }
    }
    // Explicit `server` must be a real host (empty/bracketed/
    // whitespace/control reject, mirroring
    // `core::server_addr`), except mieru /
    // snell with a detour, whose builders treat an empty
    // server as omitted, and hysteria2 with `realm` (whose empty
    // zero value is allowed and non-empty server conflicts in
    // `validate_outbound_semantics`). Absent/null is completeness.
    if wired.contains(&"server") {
        if let Some(server) = obj.get("server").and_then(|x| x.as_str()) {
            let detour_omits_empty = matches!(kind, "mieru" | "snell")
                && server.is_empty()
                && obj
                    .get("detour")
                    .and_then(|x| x.as_str())
                    .is_some_and(|s| !s.is_empty());
            let realm_omits_empty = hy2_has_realm && server.is_empty();
            if !detour_omits_empty && !realm_omits_empty && !crate::core::is_valid_bare_host(server)
            {
                return Err(anyhow!("{ctx}: server '{server}' is not a valid host"));
            }
        }
    }
    validate_numeric_ranges(kind, item, ctx)?;

    if has_tls {
        if let Some(tls) = obj.get("tls").filter(|x| !x.is_null()) {
            validate_tls(tls, &format!("{ctx}.tls"), false)?;
        }
    }
    if has_transport_obj {
        if let Some(tr) = obj.get("transport").filter(|x| !x.is_null()) {
            validate_transport_obj(tr, &format!("{ctx}.transport"))?;
            if crate::xhttp::is_xhttp_transport(tr) {
                crate::xhttp::validate(tr, obj.get("tls").unwrap_or(&Value::Null))?;
            }
        }
    }
    if has_multiplex {
        if let Some(mux) = obj.get("multiplex").filter(|x| !x.is_null()) {
            validate_multiplex(mux, &format!("{ctx}.multiplex"))?;
        }
    }
    if kind == "hysteria" {
        crate::proto_hysteria::validate_hysteria_fields(item, ctx, false)?;
    }
    if kind == "hysteria2" {
        validate_hy2_bandwidth(obj, ctx, false)?;
        if let Some(obfs) = obj.get("obfs").filter(|x| !x.is_null()) {
            validate_obfs(obfs, &format!("{ctx}.obfs"))?;
        }
    }
    if matches!(kind, "socks" | "http") {
        let addr = crate::core::server_addr(item)?;
        if addr.port() == 0 {
            return Err(anyhow!("{ctx} server_port must be in 1..=65535, got 0"));
        }
    }
    if matches!(kind, "selector" | "urltest") {
        let members = crate::core::arr_strict(item, "outbounds", ctx)?;
        if members.is_empty() {
            return Err(anyhow!("{ctx}: missing outbounds"));
        }
        if kind == "selector" {
            if let Some(def) =
                crate::core::s_strict(item, "default", ctx)?.filter(|d| !d.is_empty())
            {
                if !members.iter().any(|m| m.as_str() == Some(def)) {
                    return Err(anyhow!("{ctx}: default outbound '{def}' not in outbounds"));
                }
            }
        }
    }
    if matches!(kind, "shadowsocks" | "socks" | "naive") {
        if let Some(uot) = obj.get("udp_over_tcp").filter(|x| !x.is_null()) {
            validate_udp_over_tcp(uot, &format!("{ctx}.udp_over_tcp"), kind)?;
        }
    }
    if kind == "mieru" {
        if let Some((pk, pb)) = effective_port_bindings(obj) {
            // Outbound builder stops at the first
            // transport-matching binding; later bindings are
            // inert and must not be schema-checked either.
            let limit = crate::proto_mieru::outbound_binding_check_limit(item)?;
            validate_port_bindings(pb, &format!("{ctx}.{pk}"), limit)?;
        }
    }
    if kind == "urltest" {
        if let Some(iv) = obj.get("interval").filter(|x| !x.is_null()) {
            let s = iv
                .as_str()
                .ok_or_else(|| anyhow!("{ctx}: interval must be a duration string"))?;
            if !s.is_empty() {
                crate::outbound_basic::parse_duration(s)
                    .map_err(|e| anyhow!("{ctx}: interval: {e}"))?;
            }
        }
    }
    Ok(())
}

/// Thin wrapper shared with `outbound_basic::build` so direct outbound
/// construction cannot silently ignore unknown or unwired fields.
pub(crate) fn validate_outbound_item_fields(item: &Value, kind: &str, ctx: &str) -> Result<()> {
    validate_outbound_schema_for_kind(kind, item, ctx)
}

fn validate_outbounds(v: &Value, seen_tags: &mut HashSet<String>) -> Result<()> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("outbounds must be a JSON array"))?;
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("outbounds[{idx}] must be a JSON object"))?;
        let tag = match obj.get("tag") {
            Some(Value::String(s)) if !s.is_empty() => s.as_str(),
            None | Some(Value::Null) | Some(Value::String(_)) => {
                return Err(anyhow!("outbounds[{idx}]: outbound missing tag"));
            }
            Some(_) => return Err(anyhow!("outbounds[{idx}].tag must be a string")),
        };
        if !seen_tags.insert(tag.to_string()) {
            return Err(anyhow!("duplicate outbound tag '{tag}'"));
        }
        if let Some(tv) = obj.get("type").filter(|x| !x.is_null()) {
            check_field_type(&format!("outbounds[{idx}]"), "type", tv, FieldType::Str)?;
        }
        let kind = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let ctx = format!("outbound '{tag}' ({kind})");
        validate_outbound_schema_for_kind(kind, item, &ctx)?;
        if kind != "naive" {
            crate::reality::validate_outbound(item)?;
        }
        if kind == "wireguard" || kind == "warp" || kind == "tor" || kind == "sstp" {
            continue;
        }
        // Protocol semantics + builder-equivalent required-field checks via
        // each protocol module's shared parser.
        match kind {
            "socks" | "urltest" => crate::outbound_basic::validate_semantics(kind, item)?,
            "shadowsocks" => crate::proto_ss::validate_semantics(item, false)?,
            "shadowtls" => crate::proto_shadowtls::validate_outbound_semantics(item)?,
            "snell" => crate::proto_snell::validate_outbound_semantics(item)?,
            "mieru" => crate::proto_mieru::validate_semantics(item, false)?,
            "naive" => crate::proto_naive::validate_outbound_semantics(item)?,
            "vmess" => crate::proto_vmess::validate_outbound_semantics(item)?,
            "vless" | "trojan" | "anytls" => {
                crate::proto_vless_trojan::validate_outbound_semantics(kind, item)?
            }
            "hysteria" => crate::proto_hysteria::validate_outbound_semantics(item)?,
            "hysteria2" | "tuic" | "masque" => {
                crate::quic_proto::validate_outbound_semantics(kind, item)?
            }
            "openvpn" => crate::vpn::validate_openvpn_semantics(item)?,
            "psiphon" => crate::vpn::validate_psiphon_semantics(item)?,
            "ssh" => crate::proto_ssh::validate_outbound_semantics(item)?,
            _ => {}
        }
    }
    Ok(())
}

/// Validate that every outbound `detour` target and every `selector`/`urltest`
/// member exists in `known_tags` and that outbound dependencies form a DAG
/// (no cycles), matching `Engine::new`'s dependency resolution.
fn validate_outbound_dependencies(cfg: &Value, known_tags: &HashSet<String>) -> Result<()> {
    let mut nodes: Vec<(String, Vec<String>)> = Vec::new();
    for section in ["outbounds", "endpoints"] {
        let Some(arr) = cfg.get(section).and_then(|x| x.as_array()) else {
            continue;
        };
        for v in arr {
            let tag = v
                .get("tag")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
            let mut deps = Vec::new();
            if let Some(d) = v
                .get("detour")
                .and_then(|x| x.as_str())
                .filter(|x| !x.is_empty())
            {
                if !known_tags.contains(d) {
                    return Err(anyhow!(
                        "outbound '{tag}': detour outbound not found: '{d}'"
                    ));
                }
                deps.push(d.to_string());
            }
            if matches!(kind, "selector" | "urltest") {
                if let Some(members) = v.get("outbounds").and_then(|x| x.as_array()) {
                    for m in members {
                        if let Some(t) = m.as_str() {
                            if !known_tags.contains(t) {
                                return Err(anyhow!(
                                    "outbound '{tag}': member outbound not found: '{t}'"
                                ));
                            }
                            deps.push(t.to_string());
                        }
                    }
                }
            }
            if kind == "warp" {
                for dep in crate::warp::warp_outbound_deps(v)? {
                    if !known_tags.contains(&dep) {
                        return Err(anyhow!(
                            "outbound '{tag}': direct_outbound not found: '{dep}'"
                        ));
                    }
                    deps.push(dep);
                }
            }
            nodes.push((tag, deps));
        }
    }
    let mut built: HashSet<String> = HashSet::new();
    let mut pending = nodes;
    loop {
        let mut progressed = false;
        let mut next = Vec::new();
        for (tag, deps) in pending {
            if deps.iter().all(|d| built.contains(d)) {
                built.insert(tag);
                progressed = true;
            } else {
                next.push((tag, deps));
            }
        }
        if next.is_empty() {
            break;
        }
        if !progressed {
            let tags: Vec<String> = next.into_iter().map(|(t, _)| t).collect();
            return Err(anyhow!(
                "outbound dependency cycle or missing detour/group member: {}",
                tags.join(", ")
            ));
        }
        pending = next;
    }
    Ok(())
}

/// Shared schema check (unknown keys, wired/unwired field types &
/// defaults, dial/listen fields) for direct builder/validator calls
/// in `quic_proto`, `vpn` (openvpn), and `tun_in` (tproxy/redirect)
/// so direct calls never silently ignore unknown or unwired fields.
pub(crate) fn validate_outbound_schema_for(kind: &str, item: &Value, ctx: &str) -> Result<()> {
    let obj = item
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    let (wired, unwired_specific): (&[&str], &[&str]) = match kind {
        "hysteria2" => (
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "server_ports",
                "hop_interval",
                "hop_interval_max",
                "password",
                "obfs",
                "up_mbps",
                "down_mbps",
                "disable_chrome_parrot",
                "realm",
                "tls",
            ],
            &["network", "brutal_debug", "bbr_profile"],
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
        ),
        _ => return Ok(()),
    };
    for (k, val) in obj {
        let ks = k.as_str();
        if wired.contains(&ks) {
            if let Some(ty) = wired_field_type(kind, ks) {
                check_field_type(ctx, ks, val, ty)?;
            }
            continue;
        }
        if unwired_specific.contains(&ks) {
            if typed_is_non_default(ctx, ks, val, specific_unwired_field_type(ks))? {
                return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
            }
            continue;
        }
        if ks == "detour" {
            check_field_type(ctx, ks, val, FieldType::Str)?;
            if is_non_default(val) {
                return Err(anyhow!(
                    "{ctx}: dial field 'detour' is not implemented for outbound type {kind}"
                ));
            }
            continue;
        }
        if UNWIRED_DIAL_FIELDS.contains(&ks) {
            if typed_is_non_default(ctx, ks, val, dial_field_type(ks))? {
                return Err(anyhow!("{ctx}: dial field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }
    Ok(())
}

/// Shared inbound schema check for direct `quic_proto` and `tun_in`
/// (`tproxy`/`redirect`) validator/serve calls.
pub(crate) fn validate_inbound_schema_for(kind: &str, item: &Value, ctx: &str) -> Result<()> {
    let obj = item
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    let (wired, unwired_specific, users_keys): (&[&str], &[&str], Option<&[&str]>) = match kind {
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
                "masquerade",
                "realm",
                "tls",
            ],
            &[
                "server_ports",
                "hop_interval",
                "hop_interval_max",
                "brutal_debug",
                "bbr_profile",
            ],
            Some(&["name", "password"]),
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
        ),
        "tproxy" => (
            &["type", "tag", "listen", "listen_port"],
            &["network"],
            None,
        ),
        "redirect" => (&["type", "tag", "listen", "listen_port"], &[], None),
        _ => return Ok(()),
    };
    for (k, val) in obj {
        let ks = k.as_str();
        if wired.contains(&ks) {
            if let Some(ty) = wired_field_type(kind, ks) {
                check_field_type(ctx, ks, val, ty)?;
            }
            continue;
        }
        if unwired_specific.contains(&ks) {
            if typed_is_non_default(ctx, ks, val, specific_unwired_field_type(ks))? {
                return Err(anyhow!("{ctx}: field '{k}' is not implemented"));
            }
            continue;
        }
        if ks == "detour" || UNWIRED_LISTEN_FIELDS.contains(&ks) {
            if typed_is_non_default(ctx, ks, val, listen_field_type(ks))? {
                return Err(anyhow!("{ctx}: listen field '{k}' is not implemented"));
            }
            continue;
        }
        return Err(anyhow!("{ctx}: unknown field '{k}'"));
    }
    if let Some(ukeys) = users_keys {
        if let Some(users) = obj.get("users").filter(|x| !x.is_null()) {
            validate_users(users, ukeys, &format!("{ctx}.users"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tun_full_config() -> Value {
        json!({
            "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "mtu": 9000,
                "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"],
                "inet4_address": ["172.19.0.1/30"],
                "inet6_address": ["fdfe:dcba:9877::1/126"],
                "auto_route": true,
                "route_address": ["10.0.0.0/8"],
                "inet4_route_address": ["192.168.0.0/16"],
                "inet6_route_address": ["2001:db8::/32"],
                "route_exclude_address": ["203.0.113.0/24"],
                "inet4_route_exclude_address": ["198.51.100.0/24"],
                "inet6_route_exclude_address": ["2001:db8:1::/48"],
                "dns_mode": "hijack",
                "dns_address": ["172.18.0.2", "fdfe:dcba:9876::2"],
                "udp_timeout": "60s",
                "endpoint_independent_nat": true,
                "stack": "system",
                "strict_route": false,
                "multi_queue": false,
                "udp_nat_max": 0,
                "include_android_package": [],
                "exclude_android_package": []
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        })
    }

    /// VALIDATE-TUN-IMPLEMENTED-01: every implemented TUN field must
    /// pass validate + Engine::new + check (parse_tun_config parity).
    #[test]
    fn tun_implemented_fields_pass_validate_engine_and_check() {
        let cfg = tun_full_config();
        validate_config(&cfg).expect("validate_config must accept wired TUN fields");
        crate::engine::Engine::new(&cfg).expect("Engine::new must accept wired TUN fields");
        crate::engine::check(&cfg).expect("check must accept wired TUN fields");

        // Numeric udp_timeout and string dns_address forms are also
        // accepted by parse_tun_config.
        let mut cfg = tun_full_config();
        cfg["inbounds"][0]["udp_timeout"] = json!(60);
        cfg["inbounds"][0]["dns_address"] = json!("172.18.0.2");
        cfg["inbounds"][0]["route_address"] = json!("10.0.0.0/8");
        validate_config(&cfg).expect("numeric udp_timeout / string lists");
        crate::engine::check(&cfg).expect("check numeric udp_timeout");
    }

    #[test]
    fn tun_wrong_typed_and_unimplemented_fields_rejected() {
        for (field, value) in [
            ("dns_mode", json!(123)),
            ("dns_mode", json!(false)),
            ("dns_address", json!(123)),
            ("dns_address", json!([123])),
            ("udp_timeout", json!(false)),
            ("udp_timeout", json!([60])),
            ("endpoint_independent_nat", json!("true")),
            ("route_address", json!([123])),
            ("inet4_route_exclude_address", json!(123)),
            ("stack", json!(123)),
            ("stack", json!("gvisor")),
            ("strict_route", json!(true)),
            ("multi_queue", json!(true)),
            ("udp_nat_max", json!(1024)),
            ("include_android_package", json!(["com.example"])),
            ("bogus_field", json!(true)),
        ] {
            let mut cfg = tun_full_config();
            cfg["inbounds"][0][field] = value;
            assert!(
                validate_config(&cfg).is_err(),
                "validate_config must reject tun {field}={}",
                cfg["inbounds"][0][field]
            );
            assert!(
                crate::engine::Engine::new(&cfg).is_err(),
                "Engine::new must reject tun {field}"
            );
        }
    }

    /// Same-class audit: implemented fields on other inbounds /
    /// outbounds / endpoints that validate used to mis-reject.
    #[test]
    fn other_implemented_fields_not_misrejected() {
        let ok_configs = [
            // shadowsocks inbound udp_timeout (listen field, wired)
            json!({"inbounds": [{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1",
                "listen_port": 8388, "method": "aes-128-gcm", "password": "pw",
                "udp_timeout": "30s", "destinations": []}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            // anytls inbound padding_scheme (wired, pushed to clients)
            json!({"inbounds": [{"type": "anytls", "tag": "at", "listen": "127.0.0.1",
                "listen_port": 8443, "password": "pw",
                "padding_scheme": ["stop=8", "0=30-30"]}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            // vmess inbound root alterId + user security
            json!({"inbounds": [{"type": "vmess", "tag": "v", "listen": "127.0.0.1",
                "listen_port": 8443, "alterId": 0,
                "users": [{"name": "u", "uuid": "00000000-0000-0000-0000-000000000001",
                    "security": "auto"}]}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            // naive inbound network list form
            json!({"inbounds": [{"type": "naive", "tag": "n", "listen": "127.0.0.1",
                "listen_port": 8443, "network": ["tcp"],
                "users": [{"username": "u", "password": "p"}]}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            // openvpn transport string form
            json!({"outbounds": [{"type": "openvpn", "tag": "ov", "server": "127.0.0.1",
                "server_port": 1194, "transport": "udp"}]}),
            // mieru numeric server_ports / listen_ports + string port binding
            json!({"inbounds": [{"type": "mieru", "tag": "m", "listen": "127.0.0.1",
                "listen_ports": [8000, "8001-8002"],
                "port_bindings": [{"protocol": "TCP", "port": "8003-8004"}],
                "users": [{"name": "u", "password": "p"}]}],
                "outbounds": [{"type": "mieru", "tag": "mo", "server": "127.0.0.1",
                    "server_ports": 8000, "username": "u", "password": "p"}]}),
            // naive outbound byte-size windows + disabled multiplex
            json!({"outbounds": [{"type": "naive", "tag": "n", "server": "127.0.0.1",
                "server_port": 443, "username": "u", "password": "p",
                "stream_receive_window": "8MB",
                "multiplex": {"enabled": false},
                "tls": {"enabled": true}}]}),
            // anytls outbound idle-session upstream defaults
            json!({"outbounds": [{"type": "anytls", "tag": "at", "server": "127.0.0.1",
                "server_port": 443, "password": "pw",
                "idle_session_check_interval": "30s",
                "idle_session_timeout": 30,
                "min_idle_session": 0}]}),
            // wireguard endpoint numeric udp_timeout + default unwired fields
            json!({"endpoints": [{"type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/32"], "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "udp_timeout": 60, "udp_nat_max": 0, "udp_mapping": "",
                "peers": [{"tag": "", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "address": "127.0.0.1", "port": 51820,
                    "allowed_ips": ["0.0.0.0/0"], "reserved": [0, 0, 0]}]}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            // vless outbound packet_encoding = "xudp" (wired)
            json!({"outbounds": [{"type": "vless", "tag": "vl", "server": "127.0.0.1",
                "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000001",
                "packet_encoding": "xudp"}]}),
            // hysteria v1 inbound + outbound with string obfs (xplus)
            json!({"inbounds": [{"type": "hysteria", "tag": "hy1-in", "listen": "127.0.0.1",
                "listen_port": 4433, "up": "10 Mbps", "down": "10 Mbps", "obfs": "xplus-key",
                "users": [{"name": "u1", "auth_str": "pw"}],
                "recv_window_conn": 15728640, "recv_window_client": 67108864,
                "max_conn_client": 256, "disable_mtu_discovery": true,
                "tls": {"enabled": true}}],
                "outbounds": [{"type": "direct", "tag": "d"},
                {"type": "hysteria", "tag": "hy1-out", "server": "127.0.0.1",
                "server_port": 4433, "up_mbps": 10, "down_mbps": 10, "obfs": "xplus-key",
                "auth_str": "pw", "network": "tcp", "recv_window_conn": 0, "recv_window": 0,
                "disable_mtu_discovery": false, "tls": {"enabled": true, "insecure": true}}]}),
            // known-unimplemented fields at their defaults
            json!({"inbounds": [{"type": "snell", "tag": "s", "listen": "127.0.0.1",
                "listen_port": 8443, "psk": "k", "userkey": "", "mode": ""},
                {"type": "mieru", "tag": "m", "listen": "127.0.0.1", "listen_port": 8000,
                "traffic_pattern": {},
                "users": [{"name": "u", "password": "p"}]}],
                "outbounds": [{"type": "vmess", "tag": "v", "server": "127.0.0.1",
                    "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000001",
                    "global_padding": false, "packet_encoding": ""}]}),
        ];
        for cfg in &ok_configs {
            validate_config(cfg)
                .unwrap_or_else(|e| panic!("validate_config mis-rejected {cfg}: {e}"));
        }
    }

    #[test]
    fn unimplemented_non_default_fields_still_rejected() {
        let bad_configs = [
            json!({"inbounds": [{"type": "snell", "tag": "s", "listen_port": 8443,
                "psk": "k", "userkey": "u"}]}),
            json!({"inbounds": [{"type": "mieru", "tag": "m", "listen_port": 8000,
                "traffic_pattern": "x", "users": [{"name": "u", "password": "p"}]}]}),
            json!({"outbounds": [{"type": "vmess", "tag": "v", "server": "127.0.0.1",
                "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000001",
                "global_padding": true}]}),
            json!({"outbounds": [{"type": "vless", "tag": "v", "server": "127.0.0.1",
                "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000001",
                "packet_encoding": "packetaddr"}]}),
            json!({"outbounds": [{"type": "hysteria", "tag": "hy1", "server": "127.0.0.1",
                "server_port": 443, "up_mbps": 10, "down_mbps": 10,
                "server_ports": ["20000:30000"], "tls": {"enabled": true}}]}),
            json!({"outbounds": [{"type": "trojan", "tag": "t", "server": "127.0.0.1",
                "server_port": 443, "password": "pw", "flow": "xtls-rprx-vision"}]}),
            json!({"outbounds": [{"type": "anytls", "tag": "at", "server": "127.0.0.1",
                "server_port": 443, "password": "pw", "idle_session_timeout": "60s"}]}),
            json!({"outbounds": [{"type": "naive", "tag": "n", "server": "127.0.0.1",
                "server_port": 443, "multiplex": {"enabled": true}}]}),
            json!({"outbounds": [{"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1",
                "server_port": 8388, "method": "aes-128-gcm", "password": "pw",
                "users": [{"name": "u", "password": "p"}]}]}),
            json!({"inbounds": [{"type": "anytls", "tag": "at", "listen_port": 8443,
                "password": "pw", "padding_scheme": "stop=8"}]}),
            json!({"endpoints": [{"type": "wireguard", "tag": "wg", "udp_nat_max": 5}]}),
        ];
        for cfg in &bad_configs {
            assert!(
                validate_config(cfg).is_err(),
                "validate_config must reject {cfg}"
            );
        }
    }

    /// validate_config, Engine::new (build) and check must agree:
    /// a config accepted by one path is accepted by all, and a
    /// config rejected by the builder is already rejected by
    /// validate (VALIDATE-TUN-DEFAULT-PARITY-01 /
    /// VALIDATE-NAIVE-SEMANTICS-01).
    fn assert_all_paths_agree(cfg: &Value, expect_ok: bool, label: &str) {
        let v = validate_config(cfg);
        let e = crate::engine::Engine::new(cfg);
        let c = crate::engine::check(cfg);
        assert_eq!(
            v.is_ok(),
            expect_ok,
            "{label}: validate_config ok={} err={:?}",
            v.is_ok(),
            v.err()
        );
        assert_eq!(
            e.is_ok(),
            expect_ok,
            "{label}: Engine::new ok={} err={:?}",
            e.is_ok(),
            e.err()
        );
        assert_eq!(
            c.is_ok(),
            expect_ok,
            "{label}: check ok={} err={:?}",
            c.is_ok(),
            c.err()
        );
    }

    #[test]
    fn tun_unimplemented_defaults_agree_all_paths() {
        // Upstream TUN fields at explicit zero values: accepted
        // everywhere (Go zero value == absent upstream).
        let mut cfg = tun_full_config();
        for (field, value) in [
            ("auto_redirect_input_mark", json!(0)),
            ("auto_redirect_output_mark", json!(0)),
            ("auto_redirect_reset_mark", json!(0)),
            ("auto_redirect_nfqueue", json!(0)),
            ("auto_redirect_iproute2_fallback_rule_index", json!(0)),
            ("udp_mapping", json!("")),
            ("udp_filtering", json!("")),
            ("iproute2_table_index", json!(0)),
            ("iproute2_rule_index", json!(0)),
            ("netns", json!("")),
            ("platform", json!({})),
            ("include_uid", json!([])),
            ("route_address_set", json!([])),
            ("loopback_address", json!([])),
        ] {
            cfg["inbounds"][0][field] = value;
        }
        assert_all_paths_agree(&cfg, true, "tun explicit defaults");

        // Non-default values, non-TUN fields at any value (incl.
        // zero), and wired-field value errors: rejected everywhere.
        for (field, value) in [
            ("auto_redirect_input_mark", json!(1)),
            ("auto_redirect_nfqueue", json!(1)),
            ("udp_mapping", json!("endpoint-independent")),
            ("udp_filtering", json!("endpoint-independent")),
            ("iproute2_table_index", json!(2022)),
            ("iproute2_rule_index", json!(9000)),
            ("listen", json!("")),
            ("listen", json!("127.0.0.1")),
            ("listen_port", json!(0)),
            ("listen_port", json!(1080)),
            ("detour", json!("")),
            ("sniff", json!(false)),
            ("dns_mode", json!("bogus")),
            ("dns_mode", json!("native")),
            ("dns_address", json!(["999.0.0.1"])),
            ("address", json!(["bogus"])),
            ("udp_timeout", json!("nonsense")),
            ("udp_timeout", json!(-5)),
            ("interface_name", json!("waytoolonginterfacename")),
            ("include_uid", json!(0)),
            ("route_address_set", json!("")),
        ] {
            let mut cfg = tun_full_config();
            cfg["inbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("tun {field}"));
        }
        // route_address without auto_route.
        let mut cfg = tun_full_config();
        cfg["inbounds"][0]["auto_route"] = json!(false);
        assert_all_paths_agree(&cfg, false, "tun route without auto_route");
    }

    #[test]
    fn naive_semantics_agree_all_paths() {
        let base = json!({"outbounds": [{"type": "naive", "tag": "n",
            "server": "127.0.0.1", "server_port": 443,
            "username": "u", "password": "p",
            "tls": {"enabled": true, "server_name": "example.com"}}]});
        assert_all_paths_agree(&base, true, "naive base");
        for (field, value) in [
            ("insecure_concurrency", json!(4096)),
            ("connection_rotation_interval", json!("10m")),
            ("connection_rotation_interval", json!("")),
            ("stream_receive_window", json!("8MB")),
            ("connection_receive_window", json!(8388608)),
            ("quic_congestion_control", json!("bbr")),
        ] {
            let mut cfg = base.clone();
            cfg["outbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, true, &format!("naive ok {field}"));
        }
        for (field, value) in [
            ("insecure_concurrency", json!(5000)),
            ("insecure_concurrency", json!(4097)),
            ("connection_rotation_interval", json!("nonsense")),
            ("connection_rotation_interval", json!("-5m")),
            ("stream_receive_window", json!("8XB")),
            ("stream_receive_window", json!("4GB")),
            ("connection_receive_window", json!("bogus")),
            (
                "quic_session_receive_window",
                json!("999999999999999999999GB"),
            ),
            ("quic_congestion_control", json!("bogus")),
            ("quic_congestion_control", json!("bbr2")),
            ("extra_headers", json!({"x-test": 123})),
            ("server_port", json!(0)),
        ] {
            let mut cfg = base.clone();
            cfg["outbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("naive bad {field}"));
        }
        // Naive inbound enum fields.
        let inbound = json!({"inbounds": [{"type": "naive", "tag": "n",
                "listen": "127.0.0.1", "listen_port": 8443,
                "network": ["tcp"],
                "users": [{"username": "u", "password": "p"}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&inbound, true, "naive inbound base");
        for (field, value) in [
            ("network", json!(["sctp"])),
            ("network", json!("sctp")),
            ("quic_congestion_control", json!("bogus")),
        ] {
            let mut cfg = inbound.clone();
            cfg["inbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("naive inbound bad {field}"));
        }
    }

    #[test]
    fn same_class_semantics_agree_all_paths() {
        // shadowsocks inbound udp_timeout format/range.
        let ss_in = json!({"inbounds": [{"type": "shadowsocks", "tag": "ss",
                "listen": "127.0.0.1", "listen_port": 8388,
                "method": "aes-128-gcm", "password": "pw",
                "udp_timeout": "30s"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&ss_in, true, "ss inbound udp_timeout ok");
        for value in [json!(-5), json!("nonsense"), json!("-5s")] {
            let mut cfg = ss_in.clone();
            cfg["inbounds"][0]["udp_timeout"] = value;
            assert_all_paths_agree(&cfg, false, "ss inbound udp_timeout bad");
        }
        // shadowsocks outbound udp_timeout: not an outbound field,
        // rejected at any non-null value including 0.
        let ss_out = json!({"outbounds": [{"type": "shadowsocks", "tag": "ss",
            "server": "127.0.0.1", "server_port": 8388,
            "method": "aes-128-gcm", "password": "pw"}]});
        assert_all_paths_agree(&ss_out, true, "ss outbound base");
        for value in [json!(0), json!("0s"), json!(30)] {
            let mut cfg = ss_out.clone();
            cfg["outbounds"][0]["udp_timeout"] = value;
            assert_all_paths_agree(&cfg, false, "ss outbound udp_timeout");
        }

        // wireguard endpoint unimplemented-field defaults + udp_timeout.
        let wg = json!({"endpoints": [{"type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/32"],
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "udp_timeout": 60, "udp_nat_max": 0, "udp_mapping": "",
                "udp_filtering": "", "gso": false,
                "peers": [{"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "address": "127.0.0.1", "port": 51820,
                    "allowed_ips": ["0.0.0.0/0"], "reserved": [0, 0, 0]}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&wg, true, "wg defaults");
        for (field, value) in [
            ("udp_timeout", json!("nonsense")),
            ("udp_timeout", json!(-1)),
            ("udp_mapping", json!("endpoint-independent")),
            ("gso", json!(true)),
            ("interface_name", json!("wg0")),
            ("network", json!("tcp")),
        ] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("wg bad {field}"));
        }

        // hysteria2 unimplemented-field defaults + outbound port hopping.
        let hy2 = json!({"outbounds": [{"type": "hysteria2", "tag": "hy2",
            "server": "127.0.0.1", "server_port": 24443,
            "password": "secret", "server_ports": "",
            "hop_interval": "", "hop_interval_max": "", "bbr_profile": "", "network": "",
            "tls": {"enabled": true, "server_name": "example.com",
                    "insecure": true}}]});
        assert_all_paths_agree(&hy2, true, "hy2 outbound defaults");
        let mut cfg = hy2.clone();
        cfg["outbounds"][0]["server_ports"] = json!([]);
        assert_all_paths_agree(&cfg, true, "hy2 empty-list defaults");
        for (field, value) in [
            ("server_ports", json!(["443-444"])),
            ("server_ports", json!(["2080:3000", "443"])),
            ("server_ports", json!("2080:3000")),
            // Without server_ports (port hopping disabled), upstream sing-quic
            // never calls NewHopConn, so any Go-valid duration strings (including
            // zero, negative, <5s, or solo hop_interval_max) are accepted across
            // all paths.
            ("hop_interval", json!("0s")),
            ("hop_interval", json!("-5s")),
            ("hop_interval", json!("100ms")),
            ("hop_interval", json!("4999ms")),
            ("hop_interval", json!("5s")),
            ("hop_interval", json!("30s")),
            ("hop_interval_max", json!("0s")),
            ("hop_interval_max", json!("-5s")),
            ("hop_interval_max", json!("20s")),
            ("hop_interval_max", json!("60s")),
        ] {
            let mut cfg = hy2.clone();
            cfg["outbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, true, &format!("hy2 outbound valid {field}"));
        }
        // Without server_ports: paired hop_interval + hop_interval_max (even min > max)
        // is accepted across all paths.
        for (min_s, max_s, label) in [
            ("30s", "60s", "valid pair"),
            ("20s", "10s", "min>max without server_ports"),
            ("4s", "10s", "sub-5s without server_ports"),
        ] {
            let mut cfg = hy2.clone();
            cfg["outbounds"][0]["hop_interval"] = json!(min_s);
            cfg["outbounds"][0]["hop_interval_max"] = json!(max_s);
            assert_all_paths_agree(&cfg, true, &format!("hy2 outbound no-hop {label}"));
        }
        // Outbound server_ports allows omitting server_port or setting it to 0.
        let mut cfg = hy2.clone();
        cfg["outbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("server_port");
        cfg["outbounds"][0]["server_ports"] = json!(["2080:3000"]);
        cfg["outbounds"][0]["hop_interval"] = json!("10s");
        cfg["outbounds"][0]["hop_interval_max"] = json!("20s");
        assert_all_paths_agree(&cfg, true, "hy2 outbound server_ports without server_port");
        cfg["outbounds"][0]["server_port"] = json!(0);
        assert_all_paths_agree(&cfg, true, "hy2 outbound server_ports with server_port 0");
        cfg["outbounds"][0]["server_port"] = json!("443");
        assert_all_paths_agree(
            &cfg,
            false,
            "hy2 outbound server_ports bad server_port type",
        );
        // With server_ports enabled: upstream NewHopConn rules (explicit zero
        // defaults, 5s floor incl. negative rejection, hop_interval_max pairing,
        // min <= max) must agree across all paths.
        let mut hy2_hop = hy2.clone();
        hy2_hop["outbounds"][0]["server_ports"] = json!(["2080:3000"]);
        for (min_s, max_s, expect_ok, label) in [
            ("", "", true, "default 30s"),
            ("0s", "", true, "explicit 0s defaults to 30s"),
            ("", "0s", true, "solo max 0s defaults to 30s"),
            ("0s", "0s", true, "both 0s defaults to 30s"),
            ("5s", "0s", true, "5s + max 0s fixed 5s"),
            ("5s", "", true, "exact 5s"),
            ("5s", "5s", true, "5s==5s"),
            ("30s", "60s", true, "30s..60s"),
            ("-5s", "", false, "negative hop_interval rejected"),
            ("-5s", "10s", false, "negative hop_interval pair rejected"),
            ("10s", "-5s", false, "negative hop_interval_max rejected"),
            ("", "-5s", false, "solo negative max rejected"),
            ("0s", "10s", false, "0s + non-zero max rejected"),
            ("4s", "0s", false, "4s + max 0s rejected"),
            ("100ms", "", false, "100ms rejected"),
            ("4999ms", "", false, "4999ms rejected"),
            ("", "20s", false, "solo max 20s rejected"),
            ("", "60s", false, "solo max 60s rejected"),
            ("20s", "10s", false, "min>max rejected"),
            ("4s", "10s", false, "min<5s pair rejected"),
            ("10s", "4s", false, "max<5s pair rejected"),
        ] {
            let mut cfg = hy2_hop.clone();
            cfg["outbounds"][0]["hop_interval"] = json!(min_s);
            cfg["outbounds"][0]["hop_interval_max"] = json!(max_s);
            assert_all_paths_agree(&cfg, expect_ok, &format!("hy2 outbound hop {label}"));
        }
        // Neither server_port nor server_ports must fail.
        let mut cfg = hy2.clone();
        cfg["outbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("server_port");
        assert_all_paths_agree(&cfg, false, "hy2 outbound missing both port fields");
        for (field, value) in [
            // masquerade is inbound-only: any value rejects outbound.
            ("masquerade", json!("")),
            ("masquerade", json!("https://example.com")),
            ("ignore_client_bandwidth", json!(false)),
            ("server_ports", json!(["0"])),
            ("server_ports", json!(["3000:2080"])),
            ("server_ports", json!([443])),
            ("hop_interval", json!("--5s")),
            ("hop_interval", json!("5")),
            ("hop_interval", json!("bogus")),
            ("hop_interval", json!(30)),
            ("hop_interval_max", json!("--5s")),
            ("hop_interval_max", json!("-")),
            ("hop_interval_max", json!("bogus")),
            ("hop_interval_max", json!(60)),
            ("bbr_profile", json!("standard")),
            ("network", json!("tcp")),
        ] {
            let mut cfg = hy2.clone();
            cfg["outbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("hy2 outbound bad {field}"));
        }
        // Inbound defaults incl. masquerade "" / {} and outbound-only hop fields as zero values.
        let hy2_in = json!({"inbounds": [{"type": "hysteria2", "tag": "hy2-in",
                "listen": "127.0.0.1", "listen_port": 24443,
                "users": [{"password": "secret"}],
                "masquerade": "", "server_ports": "", "hop_interval": "",
                "hop_interval_max": "", "bbr_profile": "",
                "tls": {"enabled": true, "server_name": "example.com"}}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&hy2_in, true, "hy2 inbound defaults");
        let mut cfg = hy2_in.clone();
        cfg["inbounds"][0]["masquerade"] = json!({});
        cfg["inbounds"][0]["server_ports"] = json!([]);
        assert_all_paths_agree(&cfg, true, "hy2 inbound empty defaults");
        for (field, value) in [
            ("server_ports", json!(["443-444"])),
            ("hop_interval", json!("30s")),
            ("hop_interval_max", json!("60s")),
            ("network", json!("")),
        ] {
            let mut cfg = hy2_in.clone();
            cfg["inbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("hy2 inbound bad {field}"));
        }
        // Valid inbound masquerade forms (string URL and file/proxy/string objects).
        for (label, masq) in [
            ("string file", json!("file:///var/www")),
            ("string file localhost", json!("file://localhost/var/www")),
            ("string http", json!("http://example.com")),
            ("string https", json!("https://example.com:8443/sub")),
            ("obj file", json!({"type": "file", "directory": "/var/www"})),
            (
                "obj proxy",
                json!({"type": "proxy", "url": "https://example.com", "rewrite_host": true}),
            ),
            (
                "obj string full",
                json!({
                    "type": "string",
                    "status_code": 403,
                    "headers": {"Content-Type": "text/plain", "X-Multi": ["a", "b"]},
                    "content": "forbidden"
                }),
            ),
            (
                "obj string empty content",
                json!({"type": "string", "content": ""}),
            ),
        ] {
            let mut cfg = hy2_in.clone();
            cfg["inbounds"][0]["masquerade"] = masq;
            assert_all_paths_agree(&cfg, true, &format!("hy2 inbound valid masquerade {label}"));
        }
        // Invalid inbound masquerade forms must fail on all paths.
        for (label, masq) in [
            ("wrong json type int", json!(123)),
            ("wrong json type bool", json!(true)),
            ("wrong json type array", json!([])),
            ("bad scheme", json!("ftp://example.com")),
            ("no scheme", json!("example.com")),
            ("file non-localhost host", json!("file://remote/var/www")),
            ("proxy bad port", json!("http://example.com:0")),
            ("proxy missing host", json!("http:///path")),
            ("missing type", json!({"directory": "/var/www"})),
            (
                "bad type",
                json!({"type": "redirect", "url": "https://example.com"}),
            ),
            (
                "file unknown subfield",
                json!({"type": "file", "directory": "/var/www", "extra": 1}),
            ),
            (
                "file unknown null subfield",
                json!({"type": "file", "directory": "/var/www", "extra": null}),
            ),
            ("file missing directory", json!({"type": "file"})),
            (
                "proxy missing url",
                json!({"type": "proxy", "rewrite_host": true}),
            ),
            (
                "proxy file scheme",
                json!({"type": "proxy", "url": "file:///var/www"}),
            ),
            (
                "proxy bad rewrite_host",
                json!({"type": "proxy", "url": "https://example.com", "rewrite_host": "yes"}),
            ),
            (
                "proxy unknown subfield",
                json!({"type": "proxy", "url": "https://example.com", "extra": true}),
            ),
            ("string missing content", json!({"type": "string"})),
            (
                "string status_code too low",
                json!({"type": "string", "status_code": 99, "content": "x"}),
            ),
            (
                "string status_code too high",
                json!({"type": "string", "status_code": 600, "content": "x"}),
            ),
            (
                "string status_code zero",
                json!({"type": "string", "status_code": 0, "content": "x"}),
            ),
            (
                "string headers not object",
                json!({"type": "string", "headers": "bad", "content": "x"}),
            ),
            (
                "string header value int",
                json!({"type": "string", "headers": {"X-Test": 123}, "content": "x"}),
            ),
            (
                "string header array elem int",
                json!({"type": "string", "headers": {"X-Test": ["ok", 42]}, "content": "x"}),
            ),
            (
                "string unknown subfield",
                json!({"type": "string", "content": "x", "extra": null}),
            ),
        ] {
            let mut cfg = hy2_in.clone();
            cfg["inbounds"][0]["masquerade"] = masq;
            assert_all_paths_agree(&cfg, false, &format!("hy2 inbound bad masquerade {label}"));
        }

        // mieru port-list format/range + enum fields.
        let mieru_in = json!({"inbounds": [{"type": "mieru", "tag": "m",
                "listen": "127.0.0.1", "listen_ports": [8000, "8001-8002"],
                "users": [{"name": "u", "password": "p"}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&mieru_in, true, "mieru inbound base");
        for (field, value) in [
            ("listen_ports", json!(["abc"])),
            ("listen_ports", json!(["9000-8000"])),
            ("listen_ports", json!([0])),
            ("listen_port", json!(0)),
            ("transport", json!("sctp")),
            ("port_bindings", json!([{"protocol": "TCP", "port": "abc"}])),
        ] {
            let mut cfg = mieru_in.clone();
            cfg["inbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("mieru inbound bad {field}"));
        }
        let mieru_out = json!({"outbounds": [{"type": "mieru", "tag": "mo",
            "server": "127.0.0.1", "server_ports": 8000,
            "username": "u", "password": "p"}]});
        assert_all_paths_agree(&mieru_out, true, "mieru outbound base");
        for (field, value) in [
            ("server_ports", json!("abc")),
            ("server_port", json!(0)),
            ("multiplexing", json!("bogus")),
            ("handshake_mode", json!("bogus")),
            ("network", json!("bogus")),
        ] {
            let mut cfg = mieru_out.clone();
            cfg["outbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("mieru outbound bad {field}"));
        }

        // urltest interval format.
        let urltest = json!({"outbounds": [
            {"type": "direct", "tag": "d"},
            {"type": "urltest", "tag": "ut", "outbounds": ["d"],
             "interval": "3m"}]});
        assert_all_paths_agree(&urltest, true, "urltest base");
        let mut cfg = urltest.clone();
        cfg["outbounds"][1]["interval"] = json!("nonsense");
        assert_all_paths_agree(&cfg, false, "urltest interval bad");

        // ws transport max_early_data u32 range.
        let vmess = json!({"outbounds": [{"type": "vmess", "tag": "v",
            "server": "127.0.0.1", "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "transport": {"type": "ws", "path": "/",
                          "max_early_data": 2048}}]});
        assert_all_paths_agree(&vmess, true, "vmess ws base");
        let mut cfg = vmess.clone();
        cfg["outbounds"][0]["transport"]["max_early_data"] = json!(4294967296u64);
        assert_all_paths_agree(&cfg, false, "max_early_data wrap");
    }

    /// Seven-round rereview P2x5/P3x2 + enum sweep: validate_config,
    /// Engine::new (build) and check must agree on every case.
    #[test]
    fn rereview7_semantics_agree_all_paths() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        // ---- #1 generic server_port 0, every outbound kind ----
        let outbound_bases = [
            json!({"type": "socks", "tag": "o", "server": "127.0.0.1", "server_port": 443}),
            json!({"type": "http", "tag": "o", "server": "127.0.0.1", "server_port": 443}),
            json!({"type": "shadowsocks", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "method": "aes-128-gcm", "password": "pw"}),
            json!({"type": "shadowtls", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "version": 3, "password": "pw"}),
            json!({"type": "snell", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "psk": "k"}),
            json!({"type": "mieru", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "username": "u", "password": "p"}),
            json!({"type": "vless", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "uuid": uuid}),
            json!({"type": "trojan", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "password": "pw"}),
            json!({"type": "anytls", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "password": "pw"}),
            json!({"type": "naive", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "username": "u", "password": "p",
                "tls": {"enabled": true, "server_name": "example.com"}}),
            json!({"type": "vmess", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "uuid": uuid}),
            json!({"type": "hysteria2", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "password": "pw",
                "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}),
            json!({"type": "tuic", "tag": "o", "server": "127.0.0.1",
                "server_port": 443, "uuid": uuid, "password": "pw"}),
            json!({"type": "masque", "tag": "o", "server": "127.0.0.1",
                "server_port": 443}),
            json!({"type": "openvpn", "tag": "o", "server": "127.0.0.1",
                "server_port": 443}),
        ];
        for base in &outbound_bases {
            let kind = base["type"].as_str().unwrap();
            assert_all_paths_agree(&json!({"outbounds": [base]}), true, &format!("{kind} base"));
            let mut bad = base.clone();
            bad["server_port"] = json!(0);
            assert_all_paths_agree(
                &json!({"outbounds": [bad]}),
                false,
                &format!("{kind} server_port 0"),
            );
        }
        // Detour exception: shadowsocks detour + no server leaves
        // server_port inert in the builder, incl. explicit 0.
        assert_all_paths_agree(
            &json!({"outbounds": [
                {"type": "direct", "tag": "d"},
                {"type": "shadowsocks", "tag": "ss", "detour": "d",
                 "server_port": 0, "method": "aes-128-gcm", "password": "pw"}]}),
            true,
            "ss detour no-server server_port 0 inert",
        );
        // ...but with a server present, port 0 rejects again.
        assert_all_paths_agree(
            &json!({"outbounds": [
                {"type": "direct", "tag": "d"},
                {"type": "shadowsocks", "tag": "ss", "detour": "d",
                 "server": "127.0.0.1", "server_port": 0,
                 "method": "aes-128-gcm", "password": "pw"}]}),
            false,
            "ss detour with server server_port 0",
        );
        // Handshake server_port 0 (shadowtls inbound + reality).
        assert_all_paths_agree(
            &json!({"inbounds": [
                {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080},
                {"type": "shadowtls", "tag": "st", "listen": "127.0.0.1",
                 "listen_port": 8443, "version": 3, "password": "pw",
                 "handshake": {"server": "127.0.0.1", "server_port": 0},
                 "detour": "in"}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            false,
            "shadowtls handshake server_port 0",
        );

        // ---- #2 wireguard endpoint semantics ----
        let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let wg = json!({"endpoints": [{"type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/32"], "private_key": wg_key,
                "peers": [{"public_key": wg_key, "endpoint": "127.0.0.1:51820",
                    "allowed_ips": ["0.0.0.0/0"], "reserved": [0, 0, 0]}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&wg, true, "wg endpoint ok");
        for ep in [
            "127.0.0.1:0",
            "127.0.0.1",
            "127.0.0.1:abc",
            "127.0.0.1:65536",
            "::1:51820",
            "[::1]51820",
            "[::1]:0",
            "",
            ":51820x",
        ] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0]["peers"][0]["endpoint"] = json!(ep);
            assert_all_paths_agree(&cfg, false, &format!("wg endpoint {ep:?}"));
        }
        let mut cfg = wg.clone();
        cfg["endpoints"][0]["peers"][0]["endpoint"] = json!("[::1]:51820");
        assert_all_paths_agree(&cfg, true, "wg endpoint v6 ok");
        // Endpoint present: address/port inert, port 0 accepted.
        let mut cfg = wg.clone();
        cfg["endpoints"][0]["peers"][0]["address"] = json!("10.0.0.1");
        cfg["endpoints"][0]["peers"][0]["port"] = json!(0);
        assert_all_paths_agree(&cfg, true, "wg endpoint wins over port 0");
        // Address without endpoint: port required and non-zero.
        for port in [json!(0), json!(null)] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0]["peers"][0] = json!({"public_key": wg_key,
                "address": "127.0.0.1", "port": port,
                "allowed_ips": ["0.0.0.0/0"]});
            assert_all_paths_agree(&cfg, false, "wg address port missing/0");
        }
        // Legacy form server_port 0; endpoint form server_port inert.
        assert_all_paths_agree(
            &json!({"outbounds": [{"type": "wireguard", "tag": "wg",
                "private_key": wg_key, "peer_public_key": wg_key,
                "server": "127.0.0.1", "server_port": 0}]}),
            false,
            "wg legacy server_port 0",
        );
        let mut cfg = wg.clone();
        cfg["endpoints"][0]["server_port"] = json!(0);
        assert_all_paths_agree(&cfg, true, "wg endpoint-form server_port inert");
        // reserved / allowed_ips / address formats.
        for (path, value) in [
            ("reserved", json!([0, 0])),
            ("reserved", json!([0, 0, 256])),
            ("allowed_ips", json!(["bogus"])),
            ("address", json!(["bogus"])),
        ] {
            let mut cfg = wg.clone();
            if path == "address" {
                cfg["endpoints"][0][path] = value;
            } else {
                cfg["endpoints"][0]["peers"][0][path] = value;
            }
            assert_all_paths_agree(&cfg, false, &format!("wg bad {path}"));
        }

        // ---- #3 snell semantics, both directions ----
        let snell_out = json!({"outbounds": [{"type": "snell", "tag": "s",
            "server": "127.0.0.1", "server_port": 443, "psk": "k"}]});
        let snell_in = json!({"inbounds": [{"type": "snell", "tag": "s",
                "listen": "127.0.0.1", "listen_port": 8443, "psk": "k"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for (base, section) in [(&snell_out, "outbounds"), (&snell_in, "inbounds")] {
            assert_all_paths_agree(base, true, "snell base");
            for (field, value) in [
                ("network", json!("bogus")),
                ("obfs_mode", json!("bogus")),
                ("obfs_mode", json!("tls")), // default version 4
                ("obfs_host", json!("a".repeat(256))),
                ("userkey", json!("x")),
                ("mode", json!("x")),
            ] {
                let mut cfg = base.clone();
                cfg[section][0][field] = value;
                assert_all_paths_agree(&cfg, false, &format!("snell bad {field}"));
            }
            for (field, value) in [
                ("network", json!("tcp")),
                ("obfs_mode", json!("http")),
                ("obfs_host", json!("a".repeat(255))),
                ("userkey", json!("")),
                ("mode", json!("")),
            ] {
                let mut cfg = base.clone();
                cfg[section][0][field] = value;
                assert_all_paths_agree(&cfg, true, &format!("snell ok {field}"));
            }
            let mut cfg = base.clone();
            cfg[section][0]["version"] = json!(3);
            cfg[section][0]["obfs_mode"] = json!("tls");
            assert_all_paths_agree(&cfg, true, "snell v3 obfs tls ok");
        }

        // ---- #3b snell v6 semantics, both directions ----
        let snell6_out = json!({"outbounds": [{"type": "snell", "tag": "s6",
            "server": "127.0.0.1", "server_port": 443, "version": 6,
            "psk": "0123456789ab"}]});
        let snell6_in = json!({"inbounds": [{"type": "snell", "tag": "s6",
                "listen": "127.0.0.1", "listen_port": 8443, "version": 6,
                "psk": "0123456789ab"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for (base, section) in [(&snell6_out, "outbounds"), (&snell6_in, "inbounds")] {
            assert_all_paths_agree(base, true, "snell v6 base");
            for (field, value) in [
                ("mode", json!("default")),
                ("mode", json!("unshaped")),
                ("mode", json!("unsafe-raw")),
                ("obfs_mode", json!("none")),
                ("psk", json!("a".repeat(255))),
            ] {
                let mut cfg = base.clone();
                cfg[section][0][field] = value;
                assert_all_paths_agree(&cfg, true, &format!("snell v6 ok {field}"));
            }
            for (field, value) in [
                ("mode", json!("bogus")),
                ("obfs_mode", json!("http")),
                ("obfs_mode", json!("tls")),
                ("obfs_host", json!("bing.com")),
                ("psk", json!("a".repeat(11))),
                ("psk", json!("a".repeat(256))),
            ] {
                let mut cfg = base.clone();
                cfg[section][0][field] = value;
                assert_all_paths_agree(&cfg, false, &format!("snell v6 bad {field}"));
            }
        }
        // v6 outbound userkey & inbound users[].userkey / multi_user_authentication
        {
            let mut cfg = snell6_out.clone();
            cfg["outbounds"][0]["userkey"] = json!("alice-uk");
            assert_all_paths_agree(&cfg, true, "snell v6 out userkey ok");
            cfg["outbounds"][0]["userkey"] = json!("u".repeat(256));
            assert_all_paths_agree(&cfg, false, "snell v6 out userkey too long");
        }
        {
            let mut cfg = snell6_in.clone();
            cfg["inbounds"][0]["users"] = json!([{"name": "alice", "userkey": "alice-uk"}]);
            assert_all_paths_agree(&cfg, true, "snell v6 in users userkey ok");
            cfg["inbounds"][0]["users"] =
                json!([{"name": "alice", "psk": "0123456789ab", "userkey": "alice-uk"}]);
            assert_all_paths_agree(&cfg, false, "snell v6 in users psk+userkey mutex");
            cfg["inbounds"][0]["users"] = json!([]);
            cfg["inbounds"][0]["multi_user_authentication"] = json!(true);
            assert_all_paths_agree(&cfg, false, "snell v6 in multi_user_authentication err");
        }

        // ---- #4 vmess security, incl. legacy branch + inbound ----
        let vmess_out = json!({"outbounds": [{"type": "vmess", "tag": "v",
            "server": "127.0.0.1", "server_port": 443, "uuid": uuid}]});
        assert_all_paths_agree(&vmess_out, true, "vmess base");
        for (alter, security, ok) in [
            (0, "auto", true),
            (0, "aes-128-gcm", true),
            (0, "chacha20-poly1305", true),
            (0, "bogus", false),
            (0, "", false),
            (0, "aes-128-cfb", false),
            (0, "none", false),
            (4, "auto", true),
            (4, "aes-128-cfb", true),
            (4, "none", true),
            (4, "zero", true),
            (4, "bogus", false),
            (4, "", false),
        ] {
            let mut cfg = vmess_out.clone();
            cfg["outbounds"][0]["alter_id"] = json!(alter);
            cfg["outbounds"][0]["security"] = json!(security);
            assert_all_paths_agree(
                &cfg,
                ok,
                &format!("vmess alter={alter} security={security}"),
            );
        }
        let vmess_in = json!({"inbounds": [{"type": "vmess", "tag": "v",
                "listen": "127.0.0.1", "listen_port": 8443,
                "users": [{"uuid": uuid}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&vmess_in, true, "vmess inbound base");
        let mut cfg = vmess_in.clone();
        cfg["inbounds"][0]["security"] = json!("bogus");
        assert_all_paths_agree(&cfg, false, "vmess inbound root security bogus");
        let mut cfg = vmess_in.clone();
        cfg["inbounds"][0]["users"][0]["security"] = json!("bogus");
        assert_all_paths_agree(&cfg, false, "vmess inbound user security bogus");
        let mut cfg = vmess_in.clone();
        cfg["inbounds"][0]["users"][0]["alter_id"] = json!(4);
        cfg["inbounds"][0]["users"][0]["security"] = json!("none");
        assert_all_paths_agree(&cfg, true, "vmess inbound user legacy security ok");
        // packet_encoding whitespace is the builder's empty default.
        let mut cfg = vmess_out.clone();
        cfg["outbounds"][0]["packet_encoding"] = json!("  ");
        assert_all_paths_agree(&cfg, true, "vmess packet_encoding whitespace");

        // ---- #5 vless/trojan flow + vision dependency ----
        let vless_out = json!({"outbounds": [{"type": "vless", "tag": "v",
            "server": "127.0.0.1", "server_port": 443, "uuid": uuid}]});
        assert_all_paths_agree(&vless_out, true, "vless base");
        for (mutate, ok, label) in [
            (json!({"flow": "bogus"}), false, "vless flow bogus"),
            (
                json!({"flow": "xtls-rprx-vision"}),
                false,
                "vision without tls",
            ),
            (
                json!({"flow": "xtls-rprx-vision",
                       "tls": {"enabled": true, "server_name": "example.com"}}),
                true,
                "vision with tls",
            ),
            (
                json!({"flow": "xtls-rprx-vision",
                       "tls": {"enabled": true, "server_name": "example.com"},
                       "transport": {"type": "tcp"}}),
                true,
                "vision with tcp transport",
            ),
            (
                json!({"flow": "xtls-rprx-vision",
                       "tls": {"enabled": true, "server_name": "example.com"},
                       "transport": {"type": "ws", "path": "/"}}),
                false,
                "vision with ws transport",
            ),
            (
                json!({"encryption": "bogus"}),
                false,
                "vless encryption bogus",
            ),
            (
                json!({"encryption_cipher": "  "}),
                true,
                "encryption_cipher ws",
            ),
            (
                json!({"packet_encoding": "xudp"}),
                true,
                "packet_encoding xudp",
            ),
            (
                json!({"packet_encoding": ""}),
                true,
                "packet_encoding empty (cmd=2)",
            ),
            (
                json!({"packet_encoding": "packetaddr"}),
                false,
                "packet_encoding packetaddr unsupported",
            ),
            (
                json!({"packet_encoding": "bogus"}),
                false,
                "packet_encoding unknown",
            ),
            (
                json!({"packet_encoding": "  "}),
                false,
                "packet_encoding whitespace rejected",
            ),
            (
                json!({"packet_encoding": 123}),
                false,
                "packet_encoding non-string",
            ),
            (
                json!({"flow": "xtls-rprx-vision",
                       "tls": {"enabled": true, "server_name": "example.com"},
                       "packet_encoding": ""}),
                false,
                "vision forbids packet_encoding empty",
            ),
            (
                json!({"flow": "xtls-rprx-vision",
                       "tls": {"enabled": true, "server_name": "example.com"},
                       "packet_encoding": "xudp"}),
                true,
                "vision with packet_encoding xudp ok",
            ),
        ] {
            let mut cfg = vless_out.clone();
            for (k, v) in mutate.as_object().unwrap() {
                cfg["outbounds"][0][k] = v.clone();
            }
            assert_all_paths_agree(&cfg, ok, label);
        }
        let trojan_out = json!({"outbounds": [{"type": "trojan", "tag": "t",
            "server": "127.0.0.1", "server_port": 443, "password": "pw"}]});
        for (flow, ok) in [("", true), ("  ", true), ("xtls-rprx-vision", false)] {
            let mut cfg = trojan_out.clone();
            cfg["outbounds"][0]["flow"] = json!(flow);
            assert_all_paths_agree(&cfg, ok, &format!("trojan flow {flow:?}"));
        }
        let vless_in = json!({"inbounds": [{"type": "vless", "tag": "v",
                "listen": "127.0.0.1", "listen_port": 8443,
                "users": [{"uuid": uuid}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&vless_in, true, "vless inbound base");
        let mut cfg = vless_in.clone();
        cfg["inbounds"][0]["flow"] = json!("bogus");
        assert_all_paths_agree(&cfg, false, "vless inbound root flow bogus");
        let mut cfg = vless_in.clone();
        cfg["inbounds"][0]["users"][0]["flow"] = json!("bogus");
        assert_all_paths_agree(&cfg, false, "vless inbound user flow bogus");
        let mut cfg = vless_in.clone();
        cfg["inbounds"][0]["users"][0]["flow"] = json!("xtls-rprx-vision");
        assert_all_paths_agree(&cfg, false, "vless inbound vision without tls");
        cfg["inbounds"][0]["tls"] = json!({"enabled": true, "server_name": "example.com"});
        assert_all_paths_agree(&cfg, true, "vless inbound vision with tls");
        let mut cfg = vless_in.clone();
        cfg["inbounds"][0]["decryption"] = json!("bogus");
        assert_all_paths_agree(&cfg, false, "vless inbound decryption bogus");
        let trojan_in = json!({"inbounds": [{"type": "trojan", "tag": "t",
                "listen": "127.0.0.1", "listen_port": 8443,
                "users": [{"password": "pw"}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        let mut cfg = trojan_in.clone();
        cfg["inbounds"][0]["flow"] = json!("  ");
        assert_all_paths_agree(&cfg, true, "trojan inbound flow whitespace");
        let mut cfg = trojan_in.clone();
        cfg["inbounds"][0]["users"][0]["flow"] = json!("xtls-rprx-vision");
        assert_all_paths_agree(&cfg, false, "trojan inbound user flow");

        // ---- #6/#7 mieru traffic_pattern + port_bindings alias ----
        let mieru_out = json!({"outbounds": [{"type": "mieru", "tag": "m",
            "server": "127.0.0.1", "server_port": 8000,
            "username": "u", "password": "p"}]});
        let mieru_in = json!({"inbounds": [{"type": "mieru", "tag": "m",
                "listen": "127.0.0.1", "listen_port": 8000,
                "users": [{"name": "u", "password": "p"}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for (base, section) in [(&mieru_out, "outbounds"), (&mieru_in, "inbounds")] {
            for (tp, ok) in [
                (json!(""), true),
                (json!("  \t "), true),
                (json!({}), true),
                (json!("x"), false),
                (json!({"a": 1}), false),
            ] {
                let mut cfg = base.clone();
                cfg[section][0]["traffic_pattern"] = tp;
                assert_all_paths_agree(&cfg, ok, "mieru traffic_pattern");
            }
            // camelCase wins: invalid snake_case is inert.
            let mut cfg = base.clone();
            cfg[section][0]["portBindings"] = json!([{"protocol": "TCP", "port": 8001}]);
            cfg[section][0]["port_bindings"] = json!([{"protocol": "TCP", "port": "abc"}]);
            assert_all_paths_agree(&cfg, true, "mieru camel wins over snake");
            // Inner alias: portRange wins over port_range.
            let mut cfg = base.clone();
            cfg[section][0]["portBindings"] =
                json!([{"protocol": "TCP", "portRange": "8001-8002", "port_range": 123}]);
            assert_all_paths_agree(&cfg, true, "mieru portRange wins");
            // Effective alias invalid still rejects.
            let mut cfg = base.clone();
            cfg[section][0]["portBindings"] = json!([{"protocol": "TCP", "port": "abc"}]);
            cfg[section][0]["port_bindings"] = json!([{"protocol": "TCP", "port": 8001}]);
            assert_all_paths_agree(&cfg, false, "mieru effective alias invalid");
            let mut cfg = base.clone();
            cfg[section][0]["port_bindings"] = json!([{"protocol": "bogus", "port": 8001}]);
            assert_all_paths_agree(&cfg, false, "mieru snake-only invalid");
        }

        // ---- enum sweep: no protocol enum is type-checked only ----
        // shadowsocks method/network/plugin, both directions.
        let ss_out = json!({"outbounds": [{"type": "shadowsocks", "tag": "ss",
            "server": "127.0.0.1", "server_port": 8388,
            "method": "aes-128-gcm", "password": "pw"}]});
        let ss_in = json!({"inbounds": [{"type": "shadowsocks", "tag": "ss",
                "listen": "127.0.0.1", "listen_port": 8388,
                "method": "aes-128-gcm", "password": "pw"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for (base, section) in [(&ss_out, "outbounds"), (&ss_in, "inbounds")] {
            for (field, value, ok) in [
                ("method", json!("bogus"), false),
                ("method", json!(""), false),
                ("network", json!("bogus"), false),
                ("network", json!("tcp"), true),
                ("plugin", json!("bogus"), false),
                ("plugin", json!(""), true),
                ("plugin", json!("  "), true),
            ] {
                let mut cfg = base.clone();
                cfg[section][0][field] = value;
                assert_all_paths_agree(&cfg, ok, &format!("ss {field}"));
            }
            let mut cfg = base.clone();
            cfg[section][0]["plugin"] = json!("simple-obfs");
            cfg[section][0]["plugin_opts"] = json!("obfs=bogus");
            assert_all_paths_agree(&cfg, false, "ss simple-obfs mode bogus");
            let mut cfg = base.clone();
            cfg[section][0]["plugin"] = json!("v2ray-plugin");
            cfg[section][0]["plugin_opts"] = json!("mode=quic");
            assert_all_paths_agree(&cfg, false, "ss v2ray-plugin mode bogus");
        }
        // mieru string transport enum (not a transport object).
        let mut cfg = mieru_out.clone();
        cfg["outbounds"][0]["transport"] = json!("UDP");
        assert_all_paths_agree(&cfg, true, "mieru outbound transport UDP");
        let mut cfg = mieru_in.clone();
        cfg["inbounds"][0]["transport"] = json!("UDP");
        assert_all_paths_agree(&cfg, true, "mieru inbound transport UDP");
        // socks version, tuic udp_relay_mode, masque protocol/ip,
        // openvpn protocol alias, psiphon protocols, urltest url.
        let mut cfg = json!({"outbounds": [{"type": "socks", "tag": "s",
            "server": "127.0.0.1", "server_port": 1080, "version": "5"}]});
        assert_all_paths_agree(&cfg, true, "socks version 5");
        cfg["outbounds"][0]["version"] = json!("4");
        assert_all_paths_agree(&cfg, false, "socks version 4");
        cfg["outbounds"][0]["version"] = json!("");
        assert_all_paths_agree(&cfg, false, "socks version empty");
        let tuic = json!({"outbounds": [{"type": "tuic", "tag": "t",
            "server": "127.0.0.1", "server_port": 443, "uuid": uuid,
            "password": "pw"}]});
        for (mode, ok) in [
            ("", true),
            ("quic", true),
            ("native", true),
            ("bogus", false),
        ] {
            let mut cfg = tuic.clone();
            cfg["outbounds"][0]["udp_relay_mode"] = json!(mode);
            assert_all_paths_agree(&cfg, ok, &format!("tuic udp_relay_mode {mode}"));
        }
        let masque = json!({"outbounds": [{"type": "masque", "tag": "m",
            "server": "127.0.0.1", "server_port": 443}]});
        for (field, value, ok) in [
            ("protocol", json!("connect-udp"), true),
            ("protocol", json!(""), false),
            ("protocol", json!("bogus"), false),
            ("ip", json!("10.0.0.2/32"), true),
            ("ip", json!("bogus"), false),
            ("ipv6", json!("fd00::2/128"), true),
            ("ipv6", json!(""), false),
        ] {
            let mut cfg = masque.clone();
            cfg["outbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, ok, &format!("masque {field}"));
        }
        let ovpn = json!({"outbounds": [{"type": "openvpn", "tag": "ov",
            "server": "127.0.0.1", "server_port": 1194}]});
        for (mutate, ok, label) in [
            (json!({"protocol": "tcp"}), true, "ovpn protocol tcp"),
            (json!({"protocol": "bogus"}), false, "ovpn protocol bogus"),
            (json!({"protocol": ""}), false, "ovpn protocol empty"),
            (
                json!({"protocol": "udp", "proto": "bogus"}),
                true,
                "ovpn first alias wins",
            ),
            (
                json!({"transport": "tcp-client"}),
                true,
                "ovpn transport alias",
            ),
            (
                json!({"network": "sctp"}),
                false,
                "ovpn network alias bogus",
            ),
        ] {
            let mut cfg = ovpn.clone();
            for (k, v) in mutate.as_object().unwrap() {
                cfg["outbounds"][0][k] = v.clone();
            }
            assert_all_paths_agree(&cfg, ok, label);
        }
        assert_all_paths_agree(
            &json!({"outbounds": [{"type": "psiphon", "tag": "psi",
                "protocols": ["OSSH"]}]}),
            true,
            "psiphon protocols ok",
        );
        assert_all_paths_agree(
            &json!({"outbounds": [{"type": "psiphon", "tag": "psi",
                "protocols": ["BOGUS"]}]}),
            false,
            "psiphon protocols bogus",
        );
        let urltest = json!({"outbounds": [
            {"type": "direct", "tag": "d"},
            {"type": "urltest", "tag": "ut", "outbounds": ["d"],
             "url": "https://example.com/generate_204"}]});
        assert_all_paths_agree(&urltest, true, "urltest url ok");
        let mut cfg = urltest.clone();
        cfg["outbounds"][1]["url"] = json!("");
        assert_all_paths_agree(&cfg, false, "urltest url empty");
        // anytls inbound padding_scheme format; shadowtls
        // strict_mode/version pairing; xhttp mode; http transport.
        let anytls_in = json!({"inbounds": [{"type": "anytls", "tag": "at",
                "listen": "127.0.0.1", "listen_port": 8443, "password": "pw"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        let mut cfg = anytls_in.clone();
        cfg["inbounds"][0]["padding_scheme"] = json!(["bogus"]);
        assert_all_paths_agree(&cfg, false, "anytls padding_scheme bogus");
        let mut cfg = anytls_in.clone();
        cfg["inbounds"][0]["padding_scheme"] = json!(["stop=8", "0=30-30"]);
        assert_all_paths_agree(&cfg, true, "anytls padding_scheme ok");
        assert_all_paths_agree(
            &json!({"inbounds": [
                {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080},
                {"type": "shadowtls", "tag": "st", "listen": "127.0.0.1",
                 "listen_port": 8443, "version": 2, "password": "pw",
                 "strict_mode": true,
                 "handshake": {"server": "127.0.0.1", "server_port": 443},
                 "detour": "in"}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            false,
            "shadowtls strict_mode version 2",
        );
        let mut cfg = vless_out.clone();
        cfg["outbounds"][0]["transport"] = json!({"type": "xhttp", "mode": "bogus"});
        assert_all_paths_agree(&cfg, false, "xhttp mode bogus");
        let mut cfg = vless_out.clone();
        cfg["outbounds"][0]["transport"] = json!({"type": "xhttp", "mode": "stream-up"});
        assert_all_paths_agree(&cfg, true, "xhttp mode ok");
        let mut cfg = vless_out.clone();
        cfg["outbounds"][0]["transport"] =
            json!({"type": "http", "host": "example.com", "idle_timeout": "bogus"});
        assert_all_paths_agree(&cfg, false, "http transport idle_timeout bogus");
        let mut cfg = vless_out.clone();
        cfg["outbounds"][0]["transport"] = json!({"type": "http", "host": "example.com"});
        assert_all_paths_agree(&cfg, true, "http transport ok");
    }

    /// Eight-round rereview P2x3/P3x1 + same-class sweep (empty
    /// host parsing, inert-field over-checks): validate_config,
    /// Engine::new (build) and check must agree on every case.
    #[test]
    fn rereview8_semantics_agree_all_paths() {
        let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        // ---- #1 WG endpoint empty host / bracketed non-IPv6 ----
        let wg = json!({"endpoints": [{"type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/32"], "private_key": wg_key,
                "peers": [{"public_key": wg_key, "endpoint": "127.0.0.1:51820",
                    "allowed_ips": ["0.0.0.0/0"]}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&wg, true, "wg endpoint ok");
        for ep in [
            ":51820",
            "[]:51820",
            "[not-v6]:51820",
            "[127.0.0.1]:51820",
            "host]:51820",
        ] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0]["peers"][0]["endpoint"] = json!(ep);
            assert_all_paths_agree(&cfg, false, &format!("wg endpoint {ep:?}"));
        }
        for ep in ["[::1]:51820", "example.com:51820"] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0]["peers"][0]["endpoint"] = json!(ep);
            assert_all_paths_agree(&cfg, true, &format!("wg endpoint {ep:?} ok"));
        }
        // Peer address form: empty/bracketed host rejects, bare
        // IPv6 accepts, endpoint present makes address inert.
        for (addr, ok) in [("", false), ("[::1]", false), ("::1", true)] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0]["peers"][0] = json!({"public_key": wg_key,
                "address": addr, "port": 51820, "allowed_ips": ["0.0.0.0/0"]});
            assert_all_paths_agree(&cfg, ok, &format!("wg peer address {addr:?}"));
        }
        let mut cfg = wg.clone();
        cfg["endpoints"][0]["peers"][0]["address"] = json!("");
        assert_all_paths_agree(&cfg, true, "wg endpoint wins over empty address");

        // ---- #2 peers non-empty: legacy top-level fields inert ----
        let mut cfg = wg.clone();
        for (field, value) in [
            ("server", json!(123)),
            ("server_port", json!("abc")),
            ("allowed_ips", json!(["bogus"])),
            ("peer_public_key", json!(123)),
            ("pre_shared_key", json!(123)),
            ("persistent_keepalive_interval", json!("x")),
        ] {
            cfg["endpoints"][0][field] = value;
        }
        assert_all_paths_agree(&cfg, true, "wg peers form legacy fields inert");
        let mut cfg = wg.clone();
        cfg["endpoints"][0]["server"] = json!("");
        cfg["endpoints"][0]["server_port"] = json!(65536);
        cfg["endpoints"][0]["allowed_ips"] = json!(123);
        assert_all_paths_agree(&cfg, true, "wg peers form legacy values inert");
        // Legacy form still checks them.
        let wg_legacy = json!({"outbounds": [{"type": "wireguard", "tag": "wg",
            "private_key": wg_key, "peer_public_key": wg_key,
            "server": "127.0.0.1", "server_port": 51820,
            "allowed_ips": ["0.0.0.0/0"]}]});
        assert_all_paths_agree(&wg_legacy, true, "wg legacy ok");
        for (field, value) in [
            ("server", json!("")),
            ("server", json!("[::1]")),
            ("server", json!(123)),
            ("server_port", json!("abc")),
            ("allowed_ips", json!(["bogus"])),
            ("allowed_ips", json!(123)),
            ("peer_public_key", json!(123)),
            ("pre_shared_key", json!(123)),
            ("persistent_keepalive_interval", json!("x")),
        ] {
            let mut cfg = wg_legacy.clone();
            cfg["outbounds"][0][field] = value;
            assert_all_paths_agree(&cfg, false, &format!("wg legacy bad {field}"));
        }

        // ---- #3 urltest URL empty host / authority rules ----
        let urltest = json!({"outbounds": [
            {"type": "direct", "tag": "d"},
            {"type": "urltest", "tag": "ut", "outbounds": ["d"],
             "url": "https://example.com/generate_204"}]});
        assert_all_paths_agree(&urltest, true, "urltest url ok");
        for url in [
            ":443",
            "http://:80/",
            "https://[]/",
            "http://[not-v6]/",
            "http://[127.0.0.1]/",
            "http://host:0/",
            "http://::1:8080/",
            "http:///path",
            "https://user@:443/",
        ] {
            let mut cfg = urltest.clone();
            cfg["outbounds"][1]["url"] = json!(url);
            assert_all_paths_agree(&cfg, false, &format!("urltest url {url:?}"));
        }
        for url in [
            "https://user:pass@example.com/generate_204",
            "http://[::1]:8080/",
            "example.com:8080",
        ] {
            let mut cfg = urltest.clone();
            cfg["outbounds"][1]["url"] = json!(url);
            assert_all_paths_agree(&cfg, true, &format!("urltest url {url:?} ok"));
        }

        // ---- #4 mieru inert alias not type-checked ----
        let mieru_out = json!({"outbounds": [{"type": "mieru", "tag": "m",
            "server": "127.0.0.1", "server_port": 8000,
            "username": "u", "password": "p"}]});
        let mieru_in = json!({"inbounds": [{"type": "mieru", "tag": "m",
                "listen": "127.0.0.1", "listen_port": 8000,
                "users": [{"name": "u", "password": "p"}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for (base, section) in [(&mieru_out, "outbounds"), (&mieru_in, "inbounds")] {
            for inert in [json!("x"), json!(123), json!({})] {
                let mut cfg = base.clone();
                cfg[section][0]["portBindings"] = json!([{"protocol": "TCP", "port": 8001}]);
                cfg[section][0]["port_bindings"] = inert;
                assert_all_paths_agree(&cfg, true, "mieru inert alias wrong type");
            }
            // Effective alias wrong type still rejects both ways.
            let mut cfg = base.clone();
            cfg[section][0]["portBindings"] = json!("x");
            cfg[section][0]["port_bindings"] = json!([{"protocol": "TCP", "port": 8001}]);
            assert_all_paths_agree(&cfg, false, "mieru effective alias wrong type");
            let mut cfg = base.clone();
            cfg[section][0]["port_bindings"] = json!("x");
            assert_all_paths_agree(&cfg, false, "mieru snake-only wrong type");
        }
        // Outbound stops at the first matching binding; inbound
        // parses all of them.
        let mut cfg = mieru_out.clone();
        cfg["outbounds"][0]["portBindings"] = json!([
            {"protocol": "TCP", "port": 8001},
            {"protocol": "TCP", "port": "abc"}]);
        assert_all_paths_agree(&cfg, true, "mieru outbound later binding inert");
        let mut cfg = mieru_in.clone();
        cfg["inbounds"][0]["portBindings"] = json!([
            {"protocol": "TCP", "port": 8001},
            {"protocol": "TCP", "port": "abc"}]);
        assert_all_paths_agree(&cfg, false, "mieru inbound later binding checked");

        // ---- sweep: generic empty/bracketed server host ----
        for base in [
            json!({"outbounds": [{"type": "socks", "tag": "s",
                "server": "127.0.0.1", "server_port": 1080}]}),
            json!({"outbounds": [{"type": "vmess", "tag": "v",
                "server": "127.0.0.1", "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001"}]}),
            json!({"outbounds": [{"type": "shadowsocks", "tag": "ss",
                "server": "127.0.0.1", "server_port": 8388,
                "method": "aes-128-gcm", "password": "pw"}]}),
        ] {
            assert_all_paths_agree(&base, true, "server host base");
            for server in ["", "[::1]"] {
                let mut cfg = base.clone();
                cfg["outbounds"][0]["server"] = json!(server);
                assert_all_paths_agree(&cfg, false, &format!("server {server:?}"));
            }
        }
        // SS detour does not make an explicit empty server inert.
        assert_all_paths_agree(
            &json!({"outbounds": [
                {"type": "direct", "tag": "d"},
                {"type": "shadowsocks", "tag": "ss", "detour": "d",
                 "server": "", "server_port": 8388,
                 "method": "aes-128-gcm", "password": "pw"}]}),
            false,
            "ss detour empty server",
        );
        // Mieru/snell detour treats empty server as omitted.
        assert_all_paths_agree(
            &json!({"outbounds": [
                {"type": "direct", "tag": "d"},
                {"type": "mieru", "tag": "m", "detour": "d", "server": "",
                 "server_port": 8000, "username": "u", "password": "p"}]}),
            true,
            "mieru detour empty server omitted",
        );
        assert_all_paths_agree(
            &json!({"outbounds": [
                {"type": "direct", "tag": "d"},
                {"type": "snell", "tag": "s", "detour": "d", "server": "",
                 "psk": "k"}]}),
            true,
            "snell detour empty server omitted",
        );
        let mut cfg = mieru_out.clone();
        cfg["outbounds"][0]["server"] = json!("[::1]");
        assert_all_paths_agree(&cfg, false, "mieru bracketed server");
        // Handshake server empty host.
        assert_all_paths_agree(
            &json!({"inbounds": [
                {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080},
                {"type": "shadowtls", "tag": "st", "listen": "127.0.0.1",
                 "listen_port": 8443, "version": 3, "password": "pw",
                 "handshake": {"server": "", "server_port": 443},
                 "detour": "in"}],
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            false,
            "shadowtls handshake empty server",
        );
    }
    /// Nine-round rereview P2x3 (whitespace/control host,
    /// SOCKS credential byte limit, mieru first-match binding
    /// laziness) + same-class sweep: all three paths agree.
    #[test]
    fn rereview9_semantics_agree_all_paths() {
        // ---- #1 whitespace/control host: generic server ----
        for kind in ["socks", "http"] {
            let base = json!({"outbounds": [{"type": kind, "tag": "o",
                "server": "127.0.0.1", "server_port": 1080}]});
            assert_all_paths_agree(&base, true, &format!("{kind} base"));
            for server in [
                "bad host",
                "bad\thost",
                "bad\u{1}host",
                " example.com",
                "example.com ",
            ] {
                let mut cfg = base.clone();
                cfg["outbounds"][0]["server"] = json!(server);
                assert_all_paths_agree(&cfg, false, &format!("{kind} server {server:?}"));
            }
            for server in ["example.com", "::1", "127.0.0.1"] {
                let mut cfg = base.clone();
                cfg["outbounds"][0]["server"] = json!(server);
                assert_all_paths_agree(&cfg, true, &format!("{kind} server {server:?} ok"));
            }
        }
        // Mieru/snell detour omits only the empty server, not a
        // whitespace one.
        for (kind, extra) in [
            (
                "mieru",
                json!({"server_port": 8000, "username": "u", "password": "p"}),
            ),
            ("snell", json!({"psk": "k"})),
        ] {
            let mut ob = json!({"type": kind, "tag": "o", "detour": "d", "server": " "});
            ob.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert_all_paths_agree(
                &json!({"outbounds": [{"type": "direct", "tag": "d"}, ob]}),
                false,
                &format!("{kind} detour whitespace server"),
            );
        }
        // WG endpoint / peer address / legacy server.
        let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let wg = json!({"endpoints": [{"type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/32"], "private_key": wg_key,
                "peers": [{"public_key": wg_key, "endpoint": "127.0.0.1:51820",
                    "allowed_ips": ["0.0.0.0/0"]}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for ep in ["bad host:51820", "bad\u{7f}host:51820"] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0]["peers"][0]["endpoint"] = json!(ep);
            assert_all_paths_agree(&cfg, false, &format!("wg endpoint {ep:?}"));
        }
        let mut cfg = wg.clone();
        cfg["endpoints"][0]["peers"][0] = json!({"public_key": wg_key,
            "address": "bad host", "port": 51820, "allowed_ips": ["0.0.0.0/0"]});
        assert_all_paths_agree(&cfg, false, "wg peer address whitespace");
        assert_all_paths_agree(
            &json!({"outbounds": [{"type": "wireguard", "tag": "wg",
                "private_key": wg_key, "peer_public_key": wg_key,
                "server": "bad host", "server_port": 51820,
                "allowed_ips": ["0.0.0.0/0"]}]}),
            false,
            "wg legacy server whitespace",
        );
        // Handshake server (shadowtls inbound + SNI map).
        let st = json!({"inbounds": [
                {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080},
                {"type": "shadowtls", "tag": "st", "listen": "127.0.0.1",
                 "listen_port": 8443, "version": 3, "password": "pw",
                 "handshake": {"server": "127.0.0.1", "server_port": 443},
                 "detour": "in"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&st, true, "shadowtls handshake base");
        let mut cfg = st.clone();
        cfg["inbounds"][1]["handshake"]["server"] = json!("bad host");
        assert_all_paths_agree(&cfg, false, "shadowtls handshake whitespace server");
        let mut cfg = st.clone();
        cfg["inbounds"][1]["handshake_for_server_name"] =
            json!({"example.com": {"server": "bad host", "server_port": 443}});
        assert_all_paths_agree(
            &cfg,
            false,
            "shadowtls handshake_for_server_name whitespace",
        );
        // DNS server host: modern + legacy forms.
        for (server, ok) in [
            (
                json!({"type": "udp", "tag": "u", "server": "bad host"}),
                false,
            ),
            (
                json!({"type": "https", "tag": "u", "server": "bad\thost"}),
                false,
            ),
            (json!({"type": "udp", "tag": "u", "server": "::1"}), true),
            (json!({"type": "udp", "tag": "u", "server": ""}), false),
            (json!({"tag": "u", "address": ""}), false),
            (json!({"tag": "u", "address": "bad host"}), false),
            (json!({"tag": "u", "address": "tls://bad host:853"}), false),
            (json!({"tag": "u", "address": "bad host:53"}), false),
            (json!({"tag": "u", "address": ":53"}), false),
            (json!({"tag": "u", "address": "[::1]:53"}), true),
            (json!({"tag": "u", "address": "1.1.1.1"}), true),
        ] {
            assert_all_paths_agree(
                &json!({"dns": {"servers": [server]},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                ok,
                "dns server host",
            );
        }
        // Clash API external_controller host.
        for (addr, ok) in [("127.0.0.1:9090", true), ("bad host:9090", false)] {
            assert_all_paths_agree(
                &json!({"experimental": {"clash_api": {"external_controller": addr}},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                ok,
                &format!("clash external_controller {addr:?}"),
            );
        }

        // ---- #2 SOCKS credential 255-byte limit ----
        let socks = json!({"outbounds": [{"type": "socks", "tag": "s",
            "server": "127.0.0.1", "server_port": 1080}]});
        for (user, pass, ok, label) in [
            (Some("a".repeat(255)), None, true, "username 255B"),
            (Some("a".repeat(256)), None, false, "username 256B"),
            (
                Some("u".to_string()),
                Some("p".repeat(255)),
                true,
                "password 255B",
            ),
            (
                Some("u".to_string()),
                Some("p".repeat(256)),
                false,
                "password 256B",
            ),
            (
                None,
                Some("p".repeat(256)),
                true,
                "password inert without username",
            ),
            (
                Some(String::new()),
                Some("p".repeat(256)),
                true,
                "password inert empty username",
            ),
            (
                Some("\u{e9}".repeat(127) + "a"),
                None,
                true,
                "username 255B multibyte",
            ),
            (
                Some("\u{e9}".repeat(128)),
                None,
                false,
                "username 256B multibyte",
            ),
        ] {
            let mut cfg = socks.clone();
            if let Some(u) = user {
                cfg["outbounds"][0]["username"] = json!(u);
            }
            if let Some(pw) = pass {
                cfg["outbounds"][0]["password"] = json!(pw);
            }
            assert_all_paths_agree(&cfg, ok, label);
        }

        // ---- #3 mieru bindings after first match are inert ----
        let mieru_out = json!({"outbounds": [{"type": "mieru", "tag": "m",
            "server": "127.0.0.1", "server_port": 8000,
            "username": "u", "password": "p"}]});
        let mieru_in = json!({"inbounds": [{"type": "mieru", "tag": "m",
                "listen": "127.0.0.1", "listen_port": 8000,
                "users": [{"name": "u", "password": "p"}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for (bindings, ok, label) in [
            (
                json!([{"protocol": "TCP", "port": 443}, {"protocol": 123, "port": 444}]),
                true,
                "outbound later binding wrong-typed protocol inert",
            ),
            (
                json!([{"protocol": "TCP", "port": 443}, {"protocol": "TCP", "port": 444, "bogus": 1}]),
                true,
                "outbound later binding unknown field inert",
            ),
            (
                json!([{"protocol": "TCP", "port": 443}, 123]),
                true,
                "outbound later binding non-object inert",
            ),
            (
                json!([{"protocol": "UDP", "port": 443}, {"protocol": 123, "port": 444}]),
                false,
                "outbound binding before match still checked",
            ),
            (
                json!([{"protocol": "UDP", "port": "abc"}, {"protocol": "TCP", "port": 443}]),
                false,
                "outbound non-matching binding port still parsed",
            ),
            (
                json!([{"protocol": 123, "port": 443}]),
                false,
                "outbound first binding wrong-typed protocol",
            ),
        ] {
            let mut cfg = mieru_out.clone();
            cfg["outbounds"][0]["portBindings"] = bindings;
            assert_all_paths_agree(&cfg, ok, label);
        }
        // UDP transport: first UDP binding ends the scan.
        let mut cfg = mieru_out.clone();
        cfg["outbounds"][0]["transport"] = json!("UDP");
        cfg["outbounds"][0]["portBindings"] = json!([{"protocol": "TCP", "port": 443}, {"protocol": "UDP", "port": 444}, {"protocol": 123, "port": 445}]);
        assert_all_paths_agree(&cfg, true, "mieru udp first match stops scan");
        // Inbound parses every binding.
        for bindings in [
            json!([{"protocol": "TCP", "port": 443}, {"protocol": 123, "port": 444}]),
            json!([{"protocol": "TCP", "port": 443}, {"protocol": "TCP", "port": 444, "bogus": 1}]),
            json!([{"protocol": "TCP", "port": 443}, 123]),
        ] {
            let mut cfg = mieru_in.clone();
            cfg["inbounds"][0]["portBindings"] = bindings;
            assert_all_paths_agree(&cfg, false, "mieru inbound later binding checked");
        }
    }
    /// Ten-round rereview P2 (HOST-FORMAT-01): bare host fields
    /// validate IP/domain syntax, URL authorities split
    /// userinfo/port/brackets first; all three paths agree.
    #[test]
    fn rereview10_host_format_agree_all_paths() {
        // Core syntax table.
        for host in [
            "example.com",
            "example.com.",
            "localhost",
            "xn--nxasmq6b.example",
            "127.0.0.1",
            "::1",
            "2001:db8::1",
            "a-b.c-d.example",
        ] {
            assert!(crate::core::is_valid_bare_host(host), "{host:?} ok");
        }
        for host in [
            "user@example.com",
            "example.com/path",
            "example.com:bad",
            "example.com:1080",
            "-bad.com",
            "bad-.com",
            "a..b.com",
            ".example.com",
            "exam_ple.com",
            "999.1.1.1",
            "1.2.3",
            "[::1]",
            "",
        ] {
            assert!(!crate::core::is_valid_bare_host(host), "{host:?} bad");
        }
        assert!(!crate::core::is_valid_bare_host(&format!(
            "{}.com",
            "a".repeat(64)
        )));

        // Generic outbound server: the three defect forms plus
        // bad labels reject; valid domain/IPv4/bare IPv6 keep.
        let socks = json!({"outbounds": [{"type": "socks", "tag": "o",
            "server": "127.0.0.1", "server_port": 1080}]});
        for server in [
            "user@example.com",
            "example.com/path",
            "example.com:bad",
            "example.com:1080",
            "-bad.com",
            "a..b.com",
            "999.1.1.1",
        ] {
            let mut cfg = socks.clone();
            cfg["outbounds"][0]["server"] = json!(server);
            assert_all_paths_agree(&cfg, false, &format!("socks server {server:?}"));
        }
        for server in ["example.com", "example.com.", "localhost", "::1"] {
            let mut cfg = socks.clone();
            cfg["outbounds"][0]["server"] = json!(server);
            assert_all_paths_agree(&cfg, true, &format!("socks server {server:?} ok"));
        }

        // Hysteria2 server (priority outbound) same rules.
        let hy2 = json!({"outbounds": [{"type": "hysteria2", "tag": "o",
            "server": "127.0.0.1", "server_port": 443, "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]});
        assert_all_paths_agree(&hy2, true, "hy2 base");
        for server in ["user@example.com", "example.com/path", "example.com:bad"] {
            let mut cfg = hy2.clone();
            cfg["outbounds"][0]["server"] = json!(server);
            assert_all_paths_agree(&cfg, false, &format!("hy2 server {server:?}"));
        }

        // DNS: modern server + legacy address forms. Scheme-form
        // userinfo is URL authority (stripped); bare user@host is
        // an invalid host. Bracketed must be IPv6 with clean tail.
        for (server, ok) in [
            (
                json!({"type": "udp", "tag": "u", "server": "user@8.8.8.8"}),
                false,
            ),
            (
                json!({"type": "udp", "tag": "u", "server": "example.com/path"}),
                false,
            ),
            (
                json!({"type": "udp", "tag": "u", "server": "example.com:bad"}),
                false,
            ),
            (
                json!({"type": "udp", "tag": "u", "server": "dns.example"}),
                true,
            ),
            (json!({"tag": "u", "address": "user@8.8.8.8"}), false),
            (json!({"tag": "u", "address": "example.com/path"}), false),
            (json!({"tag": "u", "address": "host:bad"}), false),
            (json!({"tag": "u", "address": "[not-v6]:53"}), false),
            (json!({"tag": "u", "address": "[127.0.0.1]:53"}), false),
            (json!({"tag": "u", "address": "[::1]junk"}), false),
            (
                json!({"tag": "u", "address": "tls://user@dns.example:bad"}),
                false,
            ),
            (
                json!({"tag": "u", "address": "https://user@dns.example/dns-query"}),
                true,
            ),
            (
                json!({"tag": "u", "address": "tls://dns.example:853"}),
                true,
            ),
            (json!({"tag": "u", "address": "[::1]:53"}), true),
        ] {
            assert_all_paths_agree(
                &json!({"dns": {"servers": [server]},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                ok,
                "dns host format",
            );
        }

        // WireGuard endpoint / peer address / legacy server.
        let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let wg = json!({"endpoints": [{"type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/32"], "private_key": wg_key,
                "peers": [{"public_key": wg_key, "endpoint": "127.0.0.1:51820",
                    "allowed_ips": ["0.0.0.0/0"]}]}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for ep in [
            "user@host.example:51820",
            "host.example/path:51820",
            "host.example:bad",
        ] {
            let mut cfg = wg.clone();
            cfg["endpoints"][0]["peers"][0]["endpoint"] = json!(ep);
            assert_all_paths_agree(&cfg, false, &format!("wg endpoint {ep:?}"));
        }
        let mut cfg = wg.clone();
        cfg["endpoints"][0]["peers"][0] = json!({"public_key": wg_key,
            "address": "user@host.example", "port": 51820, "allowed_ips": ["0.0.0.0/0"]});
        assert_all_paths_agree(&cfg, false, "wg peer address userinfo");
        assert_all_paths_agree(
            &json!({"outbounds": [{"type": "wireguard", "tag": "wg",
                "private_key": wg_key, "peer_public_key": wg_key,
                "server": "host.example/path", "server_port": 51820,
                "allowed_ips": ["0.0.0.0/0"]}]}),
            false,
            "wg legacy server path",
        );

        // Handshake server (shadowtls).
        let st = json!({"inbounds": [
                {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080},
                {"type": "shadowtls", "tag": "st", "listen": "127.0.0.1",
                 "listen_port": 8443, "version": 3, "password": "pw",
                 "handshake": {"server": "127.0.0.1", "server_port": 443},
                 "detour": "in"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for server in ["user@example.com", "example.com/path", "example.com:bad"] {
            let mut cfg = st.clone();
            cfg["inbounds"][1]["handshake"]["server"] = json!(server);
            assert_all_paths_agree(&cfg, false, &format!("handshake server {server:?}"));
        }

        // Clash API external_controller.
        for (addr, ok) in [
            ("user@host.example:9090", false),
            ("host.example/path:9090", false),
            ("host.example:bad", false),
            ("::1:9090", false),
            ("localhost:9090", true),
            ("[::1]:0", true),
        ] {
            assert_all_paths_agree(
                &json!({"experimental": {"clash_api": {"external_controller": addr}},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                ok,
                &format!("clash external_controller {addr:?}"),
            );
        }

        // Route remote rule_set URL authority (parse only in
        // validate; builder fetch rejects before any dial).
        for url in [
            "https://user@:443/rules.json",
            "https://-bad.example/rules.json",
            "https://host.example:bad/rules.json",
            "https://[not-v6]/rules.json",
            "https://::1:8080/rules.json",
            "https://999.1.1.1/rules.json",
        ] {
            assert_all_paths_agree(
                &json!({"route": {"rule_set": [{"type": "remote", "tag": "rs",
                        "format": "source", "url": url}]},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                &format!("rule_set url {url:?}"),
            );
        }
        for url in [
            "https://user:pass@example.com/rules.json",
            "http://[::1]:8080/rules.json",
            "https://example.com./rules.json#frag",
        ] {
            assert!(
                crate::route::validate_http_url(url).is_ok(),
                "route url {url:?} ok"
            );
        }

        // urltest URL host syntax (userinfo stripped first).
        let urltest = json!({"outbounds": [
            {"type": "direct", "tag": "d"},
            {"type": "urltest", "tag": "ut", "outbounds": ["d"],
             "url": "https://example.com/generate_204"}]});
        for url in ["https://-bad.example/", "https://999.1.1.1/"] {
            let mut cfg = urltest.clone();
            cfg["outbounds"][1]["url"] = json!(url);
            assert_all_paths_agree(&cfg, false, &format!("urltest url {url:?}"));
        }
    }
    /// Eleven-round rereview P2x4: inbound listen format, DNS
    /// legacy userinfo/scheme parity, dns.servers shape, TLS
    /// server_name format -- validate_config, Engine::new and
    /// check must agree on every case.
    #[test]
    fn rereview11_listen_dns_sni_agree_all_paths() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        // ---- #1 listen format: every inbound kind ----
        // `listen` is an IP literal; empty = default. Garbage and
        // hostnames reject everywhere, bare IPv6 accepts.
        let inbounds: Vec<Value> = vec![
            json!({"type": "socks", "tag": "in", "listen_port": 1080}),
            json!({"type": "http", "tag": "in", "listen_port": 1080}),
            json!({"type": "mixed", "tag": "in", "listen_port": 1080}),
            json!({"type": "shadowsocks", "tag": "in", "listen_port": 8388,
                   "method": "aes-128-gcm", "password": "pw"}),
            json!({"type": "snell", "tag": "in", "listen_port": 8443, "psk": "k"}),
            json!({"type": "mieru", "tag": "in", "listen_port": 8000,
                   "users": [{"name": "u", "password": "p"}]}),
            json!({"type": "vmess", "tag": "in", "listen_port": 8443,
                   "users": [{"uuid": uuid}]}),
            json!({"type": "vless", "tag": "in", "listen_port": 8443,
                   "users": [{"uuid": uuid}]}),
            json!({"type": "trojan", "tag": "in", "listen_port": 8443,
                   "users": [{"password": "pw"}]}),
            json!({"type": "anytls", "tag": "in", "listen_port": 8443,
                   "password": "pw"}),
            json!({"type": "hysteria2", "tag": "in", "listen_port": 8443,
                   "users": [{"password": "pw"}]}),
            json!({"type": "tuic", "tag": "in", "listen_port": 8443,
                   "users": [{"uuid": uuid, "password": "pw"}]}),
            json!({"type": "naive", "tag": "in", "listen_port": 8443,
                   "network": ["tcp"],
                   "users": [{"username": "u", "password": "p"}]}),
            json!({"type": "tproxy", "tag": "in", "listen_port": 8443}),
            json!({"type": "redirect", "tag": "in", "listen_port": 8443}),
        ];
        for inbound in &inbounds {
            let kind = inbound["type"].as_str().unwrap();
            for (listen, ok) in [
                ("127.0.0.1", true),
                ("0.0.0.0", true),
                ("::1", true),
                ("::", true),
                ("", true),
                ("user@host", false),
                ("localhost", false),
                ("bad host", false),
                ("example.com/path", false),
                ("127.0.0.1:1080", false),
                ("[::1]", false),
                ("999.1.1.1", false),
            ] {
                let mut ib = inbound.clone();
                ib["listen"] = json!(listen);
                assert_all_paths_agree(
                    &json!({"inbounds": [ib],
                        "outbounds": [{"type": "direct", "tag": "d"}]}),
                    ok,
                    &format!("{kind} listen {listen:?}"),
                );
            }
        }
        // ShadowTLS inbound (needs a detour inbound alongside).
        for (listen, ok) in [
            ("127.0.0.1", true),
            ("::1", true),
            ("user@host", false),
            ("", true),
        ] {
            assert_all_paths_agree(
                &json!({"inbounds": [
                    {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080},
                    {"type": "shadowtls", "tag": "st", "listen": listen,
                     "listen_port": 8443, "version": 3, "password": "pw",
                     "handshake": {"server": "127.0.0.1", "server_port": 443},
                     "detour": "in"}],
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                ok,
                &format!("shadowtls listen {listen:?}"),
            );
        }

        // ---- #2 DNS legacy userinfo / scheme parity ----
        // Scheme-form userinfo is URL authority: accepted and
        // ignored on both paths. Unknown/unimplemented schemes
        // and bare user@host reject on both paths.
        for (addr, ok) in [
            ("https://user:pass@dns.example/dns-query", true),
            ("https://user@dns.example:8443/dns-query", true),
            ("HTTPS://user:pass@dns.example/dns-query", true),
            ("tls://user:pass@dns.example:853", true),
            ("tcp://user:pass@dns.example:53", true),
            ("quic://user:pass@dns.example:853", true),
            ("h3://user:pass@dns.example/dns-query", true),
            ("http3://user:pass@dns.example/dns-query", true),
            ("https://user:pass@[::1]/dns-query", true),
            ("https://user:pass@dns.example:bad/dns-query", false),
            ("https://user:pass@/dns-query", false),
            ("user:pass@dns.example", false),
            ("udp://8.8.8.8", false),
            ("foo://dns.example", false),
            ("dhcp://auto", false),
            ("mdns://dns.example", false),
            ("rcode://success", false),
            ("tls://dns.example/path", false),
        ] {
            assert_all_paths_agree(
                &json!({"dns": {"servers": [{"tag": "u", "address": addr}]},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                ok,
                &format!("dns legacy address {addr:?}"),
            );
        }

        // ---- #3 dns.servers shape ----
        for servers in [
            json!([false]),
            json!([null]),
            json!(["8.8.8.8"]),
            json!([123]),
            json!([[]]),
            json!([{"type": false, "server": "8.8.8.8"}]),
            json!([{"type": "bogus", "server": "8.8.8.8"}]),
            json!([{"type": "udp", "server": false}]),
            json!([{"address": false}]),
            json!([{"tag": false, "address": "8.8.8.8"}]),
        ] {
            assert_all_paths_agree(
                &json!({"dns": {"servers": servers},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                "dns.servers shape",
            );
        }
        for dns in [
            json!(false),
            json!({"servers": false}),
            json!({"servers": {}}),
        ] {
            assert_all_paths_agree(
                &json!({"dns": dns, "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                "dns section shape",
            );
        }
        assert_all_paths_agree(
            &json!({"dns": {"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}]},
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            true,
            "dns.servers ok",
        );

        // ---- #4 TLS server_name format ----
        // Core syntax table (runtime ServerName parser).
        for name in ["example.com", "localhost", "127.0.0.1", "::1", ""] {
            assert!(
                crate::core::check_server_name(name, "sni").is_ok(),
                "{name:?} ok"
            );
        }
        for name in [
            "bad/name",
            "bad host",
            "user@example.com",
            "example.com:443",
            "*.example.com",
            "[::1]",
            "-bad.com",
            "a..b.com",
        ] {
            assert!(
                crate::core::check_server_name(name, "sni").is_err(),
                "{name:?} bad"
            );
        }
        // hy2 outbound (priority): bad SNI rejects, empty = server
        // host default, IP SNI accepts.
        let hy2 = json!({"outbounds": [{"type": "hysteria2", "tag": "o",
            "server": "127.0.0.1", "server_port": 443, "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]});
        for (sni, ok) in [
            ("example.com", true),
            ("localhost", true),
            ("127.0.0.1", true),
            ("::1", true),
            ("", true),
            ("bad/name", false),
            ("bad host", false),
            ("user@example.com", false),
            ("example.com:443", false),
            ("*.example.com", false),
        ] {
            let mut cfg = hy2.clone();
            cfg["outbounds"][0]["tls"]["server_name"] = json!(sni);
            assert_all_paths_agree(&cfg, ok, &format!("hy2 server_name {sni:?}"));
        }
        // tuic / masque outbound SNI.
        for base in [
            json!({"outbounds": [{"type": "tuic", "tag": "o",
                "server": "127.0.0.1", "server_port": 443, "uuid": uuid,
                "password": "pw",
                "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]}),
            json!({"outbounds": [{"type": "masque", "tag": "o",
                "server": "127.0.0.1", "server_port": 443,
                "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]}),
        ] {
            assert_all_paths_agree(&base, true, "quic outbound sni base");
            for (sni, ok) in [("bad/name", false), ("", true)] {
                let mut cfg = base.clone();
                cfg["outbounds"][0]["tls"]["server_name"] = json!(sni);
                assert_all_paths_agree(&cfg, ok, &format!("quic outbound sni {sni:?}"));
            }
        }
        // Generic TLS outbound + inbound cert name.
        let trojan = json!({"outbounds": [{"type": "trojan", "tag": "o",
            "server": "127.0.0.1", "server_port": 443, "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]});
        let mut cfg = trojan.clone();
        cfg["outbounds"][0]["tls"]["server_name"] = json!("bad/name");
        assert_all_paths_agree(&cfg, false, "trojan server_name bad");
        let hy2_in = json!({"inbounds": [{"type": "hysteria2", "tag": "in",
                "listen": "127.0.0.1", "listen_port": 8443,
                "users": [{"password": "pw"}],
                "tls": {"enabled": true, "server_name": "example.com"}}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        assert_all_paths_agree(&hy2_in, true, "hy2 inbound sni base");
        let mut cfg = hy2_in.clone();
        cfg["inbounds"][0]["tls"]["server_name"] = json!("bad/name");
        assert_all_paths_agree(&cfg, false, "hy2 inbound server_name bad");
        // Naive outbound/inbound SNI.
        let naive = json!({"outbounds": [{"type": "naive", "tag": "o",
            "server": "127.0.0.1", "server_port": 443,
            "tls": {"enabled": true, "server_name": "example.com"}}]});
        assert_all_paths_agree(&naive, true, "naive sni base");
        let mut cfg = naive.clone();
        cfg["outbounds"][0]["tls"]["server_name"] = json!("bad/name");
        assert_all_paths_agree(&cfg, false, "naive outbound server_name bad");
        // DNS quic/h3 tls.server_name (modern + legacy).
        for server in [
            json!({"type": "quic", "tag": "u", "server": "dns.example",
                   "tls": {"server_name": "bad/name"}}),
            json!({"tag": "u", "address": "quic://dns.example:853",
                   "tls": {"server_name": "bad/name"}}),
            json!({"type": "h3", "tag": "u", "server": "dns.example",
                   "tls": {"server_name": "bad host"}}),
        ] {
            assert_all_paths_agree(
                &json!({"dns": {"servers": [server]},
                    "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                "dns tls server_name bad",
            );
        }
        assert_all_paths_agree(
            &json!({"dns": {"servers": [{"type": "quic", "tag": "u",
                        "server": "dns.example",
                        "tls": {"server_name": "example.com"}}]},
                "outbounds": [{"type": "direct", "tag": "d"}]}),
            true,
            "dns tls server_name ok",
        );
        // OpenVPN verify-name aliases: first non-empty wins.
        let ovpn = json!({"outbounds": [{"type": "openvpn", "tag": "ov",
            "server": "127.0.0.1", "server_port": 1194}]});
        for (mutate, ok, label) in [
            (json!({"server_name": "example.com"}), true, "ovpn sni ok"),
            (json!({"server_name": "bad/name"}), false, "ovpn sni bad"),
            (
                json!({"tls_server_name": "bad/name"}),
                false,
                "ovpn tls sni bad",
            ),
            (
                json!({"verify_x509_name": "bad/name"}),
                false,
                "ovpn verify name bad",
            ),
            (
                json!({"server_name": "", "tls_server_name": "example.com"}),
                true,
                "ovpn empty alias unset",
            ),
            (
                json!({"server_name": "example.com", "tls_server_name": "bad/name"}),
                true,
                "ovpn later alias inert",
            ),
        ] {
            let mut cfg = ovpn.clone();
            for (k, v) in mutate.as_object().unwrap() {
                cfg["outbounds"][0][k] = v.clone();
            }
            assert_all_paths_agree(&cfg, ok, label);
        }
        // ShadowTLS handshake_for_server_name keys: exact or
        // `*.suffix` wildcard; garbage keys reject.
        let st = json!({"inbounds": [
                {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080},
                {"type": "shadowtls", "tag": "st", "listen": "127.0.0.1",
                 "listen_port": 8443, "version": 3, "password": "pw",
                 "handshake": {"server": "127.0.0.1", "server_port": 443},
                 "detour": "in"}],
            "outbounds": [{"type": "direct", "tag": "d"}]});
        for (key, ok) in [
            ("example.com", true),
            ("*.example.com", true),
            ("bad/name", false),
            ("*.", false),
            ("", false),
            ("*.*.example.com", false),
        ] {
            let mut cfg = st.clone();
            cfg["inbounds"][1]["handshake_for_server_name"] =
                json!({key: {"server": "127.0.0.1", "server_port": 443}});
            assert_all_paths_agree(&cfg, ok, &format!("shadowtls sni map key {key:?}"));
        }
    }
    /// Twelve-round rereview P2 DNS-SERVER-SHAPE-02: validate
    /// must do the builder-equivalent required-field and
    /// server_port type/range checks for dns.servers (and the
    /// rest of the dns section) via the shared DnsClient parse
    /// -- validate_config, Engine::new and check agree.
    #[test]
    fn rereview12_dns_server_shape02_agree_all_paths() {
        let wrap = |dns: Value| json!({"dns": dns, "outbounds": [{"type": "direct", "tag": "d"}]});
        let srv = |server: Value| wrap(json!({"servers": [server]}));

        // ---- required fields: empty / missing type+address ----
        for server in [
            json!({}),
            json!({"tag": "u"}),
            json!({"type": null}),
            json!({"address": ""}),
            json!({"address": null}),
            json!({"type": ""}),
        ] {
            assert_all_paths_agree(&srv(server), false, "dns server missing type/address");
        }
        // ---- each remote type: server required, port checked ----
        for kind in ["udp", "tcp", "tls", "https", "quic", "h3"] {
            for server in [
                json!({"type": kind, "tag": "u"}),
                json!({"type": kind, "tag": "u", "server": ""}),
                json!({"type": kind, "tag": "u", "server": null}),
            ] {
                assert_all_paths_agree(&srv(server), false, &format!("dns {kind} missing server"));
            }
            for port in [
                json!(65536),
                json!(65537),
                json!(-1),
                json!(53.5),
                json!("53"),
                json!(true),
                json!([]),
            ] {
                assert_all_paths_agree(
                    &srv(json!({"type": kind, "tag": "u", "server": "8.8.8.8",
                                "server_port": port})),
                    false,
                    &format!("dns {kind} bad server_port"),
                );
            }
            // Absent/null/0 port = type default; valid port ok.
            for port in [json!(null), json!(0), json!(53), json!(65535)] {
                assert_all_paths_agree(
                    &srv(json!({"type": kind, "tag": "u", "server": "8.8.8.8",
                                "server_port": port})),
                    true,
                    &format!("dns {kind} server_port ok"),
                );
            }
            assert_all_paths_agree(
                &srv(json!({"type": kind, "tag": "u", "server": "8.8.8.8"})),
                true,
                &format!("dns {kind} minimal ok"),
            );
        }
        // Legacy inert server/server_port/path are still
        // type/range-checked; well-typed inert fields accept,
        // explicit :0 in the address means the default port.
        for server in [
            json!({"tag": "u", "address": "8.8.8.8", "server_port": 65536}),
            json!({"tag": "u", "address": "8.8.8.8", "server_port": "53"}),
            json!({"tag": "u", "address": "8.8.8.8", "server": 123}),
            json!({"tag": "u", "address": "https://dns.example/dns-query", "path": 123}),
            json!({"tag": "u", "address": "8.8.8.8:65536"}),
            json!({"tag": "u", "address": "tls://dns.example:bad"}),
        ] {
            assert_all_paths_agree(&srv(server), false, "dns legacy inert field bad");
        }
        for server in [
            json!({"tag": "u", "address": "8.8.8.8", "server": "1.1.1.1",
                   "server_port": 5353}),
            json!({"tag": "u", "address": "8.8.8.8:0"}),
            json!({"tag": "u", "address": "tls://dns.example:0"}),
            json!({"tag": "u", "address": "[::1]:0"}),
        ] {
            assert_all_paths_agree(&srv(server), true, "dns legacy inert/default ok");
        }

        // ---- type-specific fields ----
        for server in [
            json!({"type": "local", "tag": "u", "server": "8.8.8.8"}),
            json!({"type": "local", "tag": "u", "server_port": 53}),
            json!({"type": "fakeip", "tag": "u", "server": "8.8.8.8",
                   "inet4_range": "198.18.0.0/15"}),
            json!({"type": "hosts", "tag": "u", "server_port": 53}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8", "path": "/x"}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8", "headers": {}}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8", "tls": {}}),
            json!({"type": "tcp", "tag": "u", "server": "8.8.8.8", "tls": {}}),
            json!({"type": "https", "tag": "u", "server": "8.8.8.8",
                   "inet4_range": "198.18.0.0/15"}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8",
                   "address": "1.1.1.1"}),
            json!({"type": "quic", "tag": "u", "server": "8.8.8.8", "headers": {}}),
            json!({"type": "https", "tag": "u", "server": "8.8.8.8", "path": 123}),
            json!({"type": "https", "tag": "u", "server": "8.8.8.8", "headers": []}),
            json!({"type": "https", "tag": "u", "server": "8.8.8.8",
                   "headers": {"X-Test": 123}}),
            json!({"type": "https", "tag": "u", "server": "8.8.8.8",
                   "tls": {"server_name": "dns.example"}}),
            json!({"type": "tls", "tag": "u", "server": "8.8.8.8", "tls": false}),
            json!({"type": "quic", "tag": "u", "server": "8.8.8.8",
                   "tls": {"enabled": false}}),
            json!({"type": "quic", "tag": "u", "server": "8.8.8.8",
                   "tls": {"alpn": ["doq"]}}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8",
                   "strategy": "bogus"}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8",
                   "client_subnet": "999.0.0.0/24"}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8", "detour": "x"}),
            json!({"type": "udp", "tag": "u", "server": "8.8.8.8", "detour": false}),
        ] {
            assert_all_paths_agree(&srv(server), false, "dns type-specific field bad");
        }
        for server in [
            json!({"type": "local", "tag": "u"}),
            json!({"type": "hosts", "tag": "u"}),
            json!({"type": "hosts", "tag": "u",
                   "predefined": {"a.example": "1.2.3.4"}}),
            json!({"type": "https", "tag": "u", "server": "8.8.8.8", "path": ""}),
            json!({"type": "https", "tag": "u", "server": "8.8.8.8",
                   "path": "/custom", "headers": {"X-Test": "v"}}),
            json!({"type": "h3", "tag": "u", "server": "8.8.8.8",
                   "headers": {"X-Test": ["v"]}}),
        ] {
            assert_all_paths_agree(&srv(server), true, "dns type-specific ok");
        }

        // ---- fakeip / hosts required + value checks ----
        for dns in [
            json!({"servers": [{"type": "fakeip", "tag": "f"}]}),
            json!({"servers": [{"type": "fakeip", "tag": "f",
                                "inet4_range": "bad"}]}),
            json!({"servers": [{"type": "fakeip", "tag": "f",
                                "inet4_range": 123}]}),
            json!({"fakeip": {"enabled": false, "inet4_range": "198.18.0.0/15"},
                   "servers": [{"type": "fakeip", "tag": "f"}]}),
            json!({"fakeip": {"inet4_range": "bad"}}),
            json!({"fakeip": {"enabled": "yes"}}),
            json!({"fakeip": {"bogus": true}}),
            json!({"servers": [{"type": "hosts", "tag": "h", "predefined": []}]}),
            json!({"servers": [{"type": "hosts", "tag": "h",
                                "predefined": {"a.example": 123}}]}),
            json!({"servers": [{"type": "hosts", "tag": "h",
                                "predefined": {"a.example": "999.1.1.1"}}]}),
            json!({"servers": [{"type": "hosts", "tag": "h", "hosts_path": 123}]}),
            json!({"servers": [{"type": "hosts", "tag": "h",
                                "hosts_path": "/nonexistent/dns-hosts-xyz"}]}),
        ] {
            assert_all_paths_agree(&wrap(dns), false, "dns fakeip/hosts bad");
        }
        for dns in [
            json!({"servers": [{"type": "fakeip", "tag": "f",
                                "inet4_range": "198.18.0.0/15"}]}),
            json!({"fakeip": {"inet4_range": "198.18.0.0/15"},
                   "servers": [{"type": "fakeip", "tag": "f"}]}),
            json!({}),
            json!({"servers": []}),
            json!({"servers": null}),
        ] {
            assert_all_paths_agree(&wrap(dns), true, "dns fakeip/empty ok");
        }

        // ---- rest of the dns section ----
        for dns in [
            json!({"bogus": true}),
            json!({"disable_cache": "yes"}),
            json!({"cache_capacity": -1}),
            json!({"cache_capacity": "4096"}),
            json!({"cache_capacity": 1.5}),
            json!({"reverse_mapping": true}),
            json!({"optimistic": true}),
            json!({"strategy": "bogus"}),
            json!({"strategy": 123}),
            json!({"client_subnet": "999.0.0.0/24"}),
            json!({"final": "nope"}),
            json!({"final": 123}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "final": "nope"}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"},
                               {"type": "tcp", "tag": "u", "server": "8.8.8.8"}]}),
            json!({"rules": false}),
            json!({"rules": [false]}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "rules": [{}]}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "rules": [{"server": "nope"}]}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "rules": [{"action": "bogus", "server": "u"}]}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "rules": [{"action": "reject", "method": "bogus"}]}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "rules": [{"action": "predefined", "rcode": 16}]}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "rules": [{"type": "logical", "server": "u"}]}),
            json!({"servers": [{"type": "udp", "tag": "u", "server": "8.8.8.8"}],
                   "rules": [{"type": "logical", "mode": "and", "server": "u"}]}),
        ] {
            assert_all_paths_agree(&wrap(dns), false, "dns section bad");
        }
        assert_all_paths_agree(
            &wrap(json!({"servers": [{"type": "udp", "tag": "u",
                                      "server": "8.8.8.8"}],
                         "final": "u", "strategy": "prefer_ipv6",
                         "rules": [{"server": "u",
                                    "domain_suffix": ["example"]},
                                   {"action": "reject", "method": "drop",
                                    "domain": ["ads.example"]},
                                   {"action": "predefined",
                                    "rcode": "NXDOMAIN",
                                    "domain": ["x.example"]},
                                   {"type": "logical", "mode": "and",
                                    "server": "u",
                                    "rules": [{"domain_suffix":
                                               ["example"]}]}]})),
            true,
            "dns section ok",
        );
    }

    #[test]
    fn hy2_obfs_requires_type_when_password_set() {
        // Direct validate_obfs checks: password set with missing/null/empty type must loud-fail.
        for bad in [
            json!({"password": "secret"}),
            json!({"type": null, "password": "secret"}),
            json!({"type": "", "password": "secret"}),
            json!({"password": ""}),
            json!({"type": "", "password": ""}),
        ] {
            let err = validate_obfs(&bad, "outbounds[0](hysteria2).obfs")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("outbounds[0](hysteria2).obfs")
                    && err.contains("obfs.type")
                    && err.contains("salamander"),
                "unexpected error for {bad}: {err}"
            );
        }

        // Empty / null-only / explicit empty type without password, and valid salamander remain ok.
        for ok in [
            json!({}),
            json!({"type": null}),
            json!({"password": null}),
            json!({"type": null, "password": null}),
            json!({"type": ""}),
            json!({"type": "salamander", "password": "secret"}),
        ] {
            assert!(
                validate_obfs(&ok, "outbounds[0](hysteria2).obfs").is_ok(),
                "expected ok for {ok}"
            );
        }

        // Salamander requires a non-empty password: missing, null, and "" must all fail consistently.
        for bad in [
            json!({"type": "salamander"}),
            json!({"type": "salamander", "password": null}),
            json!({"type": "salamander", "password": ""}),
        ] {
            let err = validate_obfs(&bad, "outbounds[0](hysteria2).obfs")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("outbounds[0](hysteria2).obfs")
                    && err.contains("missing obfs password")
                    && err.contains("salamander"),
                "unexpected error for {bad}: {err}"
            );
        }

        // Unsupported type errors.
        for bad in [
            json!({"type": "unknown"}),
            json!({"type": "unknown", "password": "secret"}),
        ] {
            let err = validate_obfs(&bad, "outbounds[0](hysteria2).obfs")
                .unwrap_err()
                .to_string();
            assert!(err.contains("unsupported obfs type"), "got: {err}");
        }

        // Full config parity across validate_config / Engine::new / check for outbound & inbound.
        let hy2_out = json!({"outbounds": [{"type": "hysteria2", "tag": "hy2-out",
            "server": "127.0.0.1", "server_port": 443, "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]});
        let hy2_in = json!({"inbounds": [{"type": "hysteria2", "tag": "hy2-in",
                "listen": "127.0.0.1", "listen_port": 8443,
                "users": [{"password": "pw"}],
                "tls": {"enabled": true, "server_name": "example.com"}}],
            "outbounds": [{"type": "direct", "tag": "d"}]});

        for (obfs, expect_ok, label) in [
            (
                json!({"password": "secret"}),
                false,
                "password without type",
            ),
            (
                json!({"type": null, "password": "secret"}),
                false,
                "password with null type",
            ),
            (
                json!({"type": "", "password": "secret"}),
                false,
                "password with empty type",
            ),
            (
                json!({"password": ""}),
                false,
                "empty password without type",
            ),
            (json!({}), true, "empty obfs object"),
            (
                json!({"type": "salamander"}),
                false,
                "salamander missing password",
            ),
            (
                json!({"type": "salamander", "password": null}),
                false,
                "salamander null password",
            ),
            (
                json!({"type": "salamander", "password": ""}),
                false,
                "salamander empty password",
            ),
            (
                json!({"type": "salamander", "password": "secret"}),
                true,
                "salamander with password",
            ),
            (
                json!({"type": "unknown", "password": "secret"}),
                false,
                "unsupported obfs type",
            ),
        ] {
            let mut cfg = hy2_out.clone();
            cfg["outbounds"][0]["obfs"] = obfs.clone();
            assert_all_paths_agree(&cfg, expect_ok, &format!("hy2 outbound obfs: {label}"));

            let mut cfg = hy2_in.clone();
            cfg["inbounds"][0]["obfs"] = obfs;
            assert_all_paths_agree(&cfg, expect_ok, &format!("hy2 inbound obfs: {label}"));
        }
    }

    #[test]
    fn hy2_obfs_unknown_fields_agree_all_paths() {
        let hy2_out = json!({"outbounds": [{"type": "hysteria2", "tag": "hy2-out",
            "server": "127.0.0.1", "server_port": 443, "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]});
        let hy2_in = json!({"inbounds": [{"type": "hysteria2", "tag": "hy2-in",
                "listen": "127.0.0.1", "listen_port": 8443,
                "users": [{"password": "pw"}],
                "tls": {"enabled": true, "server_name": "example.com"}}],
            "outbounds": [{"type": "direct", "tag": "d"}]});

        for (obfs, label) in [
            (
                json!({"type": "salamander", "password": "secret", "extra": 1}),
                "non-null extra with salamander",
            ),
            (
                json!({"type": "salamander", "password": "secret", "extra": null}),
                "null extra with salamander",
            ),
            (json!({"extra": "x"}), "only non-null extra"),
            (json!({"extra": null}), "only null extra"),
        ] {
            let err = validate_obfs(&obfs, "outbounds[0](hysteria2).obfs")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unknown field") && err.contains("extra"),
                "validate_obfs {label}: {err}"
            );

            let mut cfg = hy2_out.clone();
            cfg["outbounds"][0]["obfs"] = obfs.clone();
            assert_all_paths_agree(&cfg, false, &format!("hy2 outbound obfs: {label}"));

            let mut cfg = hy2_in.clone();
            cfg["inbounds"][0]["obfs"] = obfs;
            assert_all_paths_agree(&cfg, false, &format!("hy2 inbound obfs: {label}"));
        }
    }

    #[test]
    fn route_rule_set_required_fields_and_duration_agree_all_paths() {
        let wrap = |rs: Value| {
            json!({
                "outbounds": [{"type": "direct", "tag": "d"}],
                "route": {"rule_set": [rs]}
            })
        };

        // Invalid rule_set configs must fail validate_config, Engine::new, and check.
        for (rs, label) in [
            (json!({"tag": "r", "type": "remote"}), "remote missing url"),
            (
                json!({"tag": "r", "type": "remote", "url": null}),
                "remote null url",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": ""}),
                "remote empty url",
            ),
            (json!({"tag": "l", "type": "local"}), "local missing path"),
            (
                json!({"tag": "l", "type": "local", "path": null}),
                "local null path",
            ),
            (
                json!({"tag": "l", "type": "local", "path": ""}),
                "local empty path",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "update_interval": "bad"}),
                "remote bad update_interval",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "update_interval": "-5m"}),
                "remote negative update_interval",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "update_interval": "10"}),
                "remote unitless update_interval",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "update_interval": "10w"}),
                "remote unknown unit update_interval",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "update_interval": "   "}),
                "remote whitespace update_interval",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "update_interval": "999999999999999999d"}),
                "remote overflow update_interval",
            ),
            (json!({"type": "inline", "rules": []}), "inline missing tag"),
            (
                json!({"tag": "", "type": "inline", "rules": []}),
                "inline empty tag",
            ),
            (
                json!({"tag": "l", "type": "local", "path": "/nonexistent.json", "format": "yaml"}),
                "local unsupported format",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "format": "yaml"}),
                "remote unsupported format",
            ),
            (
                json!({"tag": "r", "type": "remote", "url": "https://example.com/r.json", "download_detour": "d"}),
                "remote unsupported download_detour",
            ),
        ] {
            assert_all_paths_agree(&wrap(rs), false, label);
        }

        // Valid local rule_set (real temp file) passes validate_config, Engine::new, and check.
        let tmp_path = std::env::temp_dir().join(format!(
            "singbox_validate_local_rs_{}.json",
            std::process::id()
        ));
        std::fs::write(
            &tmp_path,
            r#"{"version": 2, "rules": [{"domain": ["example.com"]}]}"#,
        )
        .unwrap();
        let tmp_str = tmp_path.to_str().unwrap().to_string();
        for (rs, label) in [
            (
                json!({"tag": "loc", "type": "local", "path": &tmp_str}),
                "valid local inferred format",
            ),
            (
                json!({"tag": "loc", "type": "local", "path": &tmp_str, "format": "source"}),
                "valid local explicit source format",
            ),
            (
                json!({"tag": "loc", "type": "local", "path": &tmp_str, "format": "SOURCE"}),
                "valid local uppercase source format",
            ),
        ] {
            assert_all_paths_agree(&wrap(rs), true, label);
        }
        let _ = std::fs::remove_file(&tmp_path);

        // Valid remote rule_set (local loopback HTTP server) passes validate_config, Engine::new, and check.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = br#"{"version": 2, "rules": [{"domain": ["remote.example"]}]}"#;
        let remote_cases: Vec<(Value, &str)> = vec![
            (
                json!({
                    "tag": "rem", "type": "remote",
                    "url": format!("http://127.0.0.1:{port}/rules.json"),
                    "update_interval": "0"
                }),
                "valid remote update_interval 0",
            ),
            (
                json!({
                    "tag": "rem", "type": "remote",
                    "format": "SOURCE",
                    "url": format!("http://127.0.0.1:{port}/rules.json"),
                    "update_interval": "1h30m",
                    "download_detour": ""
                }),
                "valid remote update_interval 1h30m",
            ),
            (
                json!({
                    "tag": "rem", "type": "remote",
                    "url": format!("http://127.0.0.1:{port}/rules.json"),
                    "update_interval": ""
                }),
                "valid remote empty update_interval",
            ),
            (
                json!({
                    "tag": "rem", "type": "remote",
                    "url": format!("http://127.0.0.1:{port}/rules.json")
                }),
                "valid remote omitted update_interval",
            ),
        ];
        // Each case triggers 2 fetches: Engine::new + check.
        let expected_hits = remote_cases.len() * 2;
        let srv = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for _ in 0..expected_hits {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req = [0u8; 1024];
                let _ = stream.read(&mut req);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });
        for (rs, label) in remote_cases {
            assert_all_paths_agree(&wrap(rs), true, label);
        }
        let _ = srv.join();
    }

    #[test]
    fn route_local_rule_set_file_and_content_agree_all_paths() {
        use flate2::{write::ZlibEncoder, Compression};
        use std::io::Write;

        let wrap = |rs: Value| {
            json!({
                "outbounds": [{"type": "direct", "tag": "d"}],
                "route": {"rule_set": [rs]}
            })
        };
        let pid = std::process::id();

        // 1. Nonexistent path fails validate_config, Engine::new, and check,
        //    with error naming both tag and path.
        let missing_json = std::env::temp_dir()
            .join(format!("singbox_missing_rs_{pid}.json"))
            .to_string_lossy()
            .into_owned();
        let missing_srs = std::env::temp_dir()
            .join(format!("singbox_missing_rs_{pid}.srs"))
            .to_string_lossy()
            .into_owned();
        let _ = std::fs::remove_file(&missing_json);
        let _ = std::fs::remove_file(&missing_srs);

        for (rs, tag, path, label) in [
            (
                json!({"tag": "miss-src", "type": "local", "format": "source", "path": &missing_json}),
                "miss-src",
                missing_json.as_str(),
                "nonexistent explicit source",
            ),
            (
                json!({"tag": "miss-inf", "type": "local", "path": &missing_json}),
                "miss-inf",
                missing_json.as_str(),
                "nonexistent inferred source",
            ),
            (
                json!({"tag": "miss-bin", "type": "local", "format": "binary", "path": &missing_srs}),
                "miss-bin",
                missing_srs.as_str(),
                "nonexistent explicit binary",
            ),
            (
                json!({"tag": "miss-srs", "type": "local", "path": &missing_srs}),
                "miss-srs",
                missing_srs.as_str(),
                "nonexistent inferred binary",
            ),
        ] {
            let cfg = wrap(rs);
            assert_all_paths_agree(&cfg, false, label);
            let err = validate_config(&cfg).unwrap_err().to_string();
            assert!(
                err.contains(tag) && err.contains(path),
                "{label}: expected error naming tag '{tag}' and path '{path}', got: {err}"
            );
        }

        // 2. Unreadable path (directory) fails all paths with tag and path in error.
        let dir_path = std::env::temp_dir().to_string_lossy().into_owned();
        let dir_cfg = wrap(json!({
            "tag": "dir-rs",
            "type": "local",
            "format": "source",
            "path": &dir_path
        }));
        assert_all_paths_agree(&dir_cfg, false, "directory as local rule_set");
        let err = validate_config(&dir_cfg).unwrap_err().to_string();
        assert!(
            err.contains("dir-rs") && err.contains(&dir_path),
            "directory error should name tag and path, got: {err}"
        );

        // 3. Existing-but-invalid source content fails all paths with tag and path in error.
        let bad_src_path = std::env::temp_dir().join(format!("singbox_bad_src_rs_{pid}.json"));
        let bad_src_str = bad_src_path.to_str().unwrap().to_string();
        for (bytes, label) in [
            (b"{not valid json".as_slice(), "invalid JSON"),
            (
                br#"{"version": 2, "bogus": 1, "rules": []}"#.as_slice(),
                "unknown top-level key",
            ),
            (
                br#"{"version": 2, "rules": [{"unknown_matcher": "x"}]}"#.as_slice(),
                "unknown rule field",
            ),
            (
                br#"{"version": 2, "rules": [{"domain_regex": "[unclosed"}]}"#.as_slice(),
                "invalid domain_regex",
            ),
            (b"\xff\xfe\xfd".as_slice(), "non-UTF-8 source"),
        ] {
            std::fs::write(&bad_src_path, bytes).unwrap();
            let cfg = wrap(json!({
                "tag": "bad-src",
                "type": "local",
                "format": "source",
                "path": &bad_src_str
            }));
            assert_all_paths_agree(&cfg, false, label);
            let err = validate_config(&cfg).unwrap_err().to_string();
            assert!(
                err.contains("bad-src") && err.contains(&bad_src_str),
                "{label}: expected error naming tag and path, got: {err}"
            );
        }
        let _ = std::fs::remove_file(&bad_src_path);

        // 4. Existing-but-invalid binary .srs content fails all paths with tag and path in error.
        let bad_bin_path = std::env::temp_dir().join(format!("singbox_bad_bin_rs_{pid}.srs"));
        let bad_bin_str = bad_bin_path.to_str().unwrap().to_string();
        for (bytes, label) in [
            (b"NOPE".as_slice(), "bad srs magic"),
            (b"SRS\x09".as_slice(), "unsupported srs version"),
            (b"SRS\x03not-zlib".as_slice(), "corrupt srs zlib"),
        ] {
            std::fs::write(&bad_bin_path, bytes).unwrap();
            let cfg = wrap(json!({
                "tag": "bad-bin",
                "type": "local",
                "path": &bad_bin_str
            }));
            assert_all_paths_agree(&cfg, false, label);
            let err = validate_config(&cfg).unwrap_err().to_string();
            assert!(
                err.contains("bad-bin") && err.contains(&bad_bin_str),
                "{label}: expected error naming tag and path, got: {err}"
            );
        }
        let _ = std::fs::remove_file(&bad_bin_path);

        // 5. Valid source file passes validate_config, Engine::new, and check.
        let ok_src_path = std::env::temp_dir().join(format!("singbox_ok_src_rs_{pid}.json"));
        let ok_src_str = ok_src_path.to_str().unwrap().to_string();
        std::fs::write(
            &ok_src_path,
            r#"{"version": 2, "rules": [{"domain_suffix": ["example.com"]}]}"#,
        )
        .unwrap();
        for (rs, label) in [
            (
                json!({"tag": "ok-src", "type": "local", "format": "source", "path": &ok_src_str}),
                "valid explicit source",
            ),
            (
                json!({"tag": "ok-src", "type": "local", "path": &ok_src_str}),
                "valid inferred source",
            ),
        ] {
            assert_all_paths_agree(&wrap(rs), true, label);
        }
        let _ = std::fs::remove_file(&ok_src_path);

        // 6. Valid binary .srs file passes validate_config, Engine::new, and check.
        let ok_bin_path = std::env::temp_dir().join(format!("singbox_ok_bin_rs_{pid}.srs"));
        let ok_bin_str = ok_bin_path.to_str().unwrap().to_string();
        let mut srs = vec![b'S', b'R', b'S', 3];
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&[0u8]).unwrap(); // 0 rules
        srs.extend_from_slice(&enc.finish().unwrap());
        std::fs::write(&ok_bin_path, &srs).unwrap();
        for (rs, label) in [
            (
                json!({"tag": "ok-bin", "type": "local", "format": "binary", "path": &ok_bin_str}),
                "valid explicit binary",
            ),
            (
                json!({"tag": "ok-bin", "type": "local", "path": &ok_bin_str}),
                "valid inferred binary",
            ),
        ] {
            assert_all_paths_agree(&wrap(rs), true, label);
        }
        let _ = std::fs::remove_file(&ok_bin_path);

        // 7. Remote rule_sets are NOT fetched by validate_config.
        let remote_cfg = wrap(json!({
            "tag": "rem-nofetch",
            "type": "remote",
            "format": "source",
            "url": "http://127.0.0.1:1/does-not-fetch.json"
        }));
        assert!(
            validate_config(&remote_cfg).is_ok(),
            "validate_config must not fetch remote rule_set"
        );
    }

    #[test]
    fn quic_custom_ca_agrees_all_paths() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let ca_path = std::env::temp_dir().join(format!(
            "singbox_validate_quic_ca_{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, &cert_pem).unwrap();
        let ca_path_str = ca_path.to_str().unwrap().to_string();
        let missing_path = "/nonexistent/singbox-validate-missing-ca.pem";

        let outbounds: Vec<(&str, Value)> = vec![
            (
                "hysteria2",
                json!({
                    "type": "hysteria2", "tag": "o",
                    "server": "127.0.0.1", "server_port": 443,
                    "password": "pw"
                }),
            ),
            (
                "tuic",
                json!({
                    "type": "tuic", "tag": "o",
                    "server": "127.0.0.1", "server_port": 443,
                    "uuid": "123e4567-e89b-12d3-a456-426614174000",
                    "password": "pw"
                }),
            ),
            (
                "masque",
                json!({
                    "type": "masque", "tag": "o",
                    "server": "127.0.0.1", "server_port": 443
                }),
            ),
            (
                "naive-h3",
                json!({
                    "type": "naive", "tag": "o",
                    "server": "127.0.0.1", "server_port": 443,
                    "quic": true
                }),
            ),
        ];

        for (name, base) in outbounds {
            for (label, tls_val, expect_ok) in [
                (
                    "valid inline PEM",
                    json!({"enabled": true, "insecure": false, "certificate": &cert_pem}),
                    true,
                ),
                (
                    "valid certificate_path",
                    json!({"enabled": true, "insecure": false, "certificate_path": &ca_path_str}),
                    true,
                ),
                (
                    "invalid inline PEM",
                    json!({"enabled": true, "insecure": false, "certificate": "not-a-pem"}),
                    false,
                ),
                (
                    "invalid X.509 DER in PEM",
                    json!({"enabled": true, "insecure": false, "certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}),
                    false,
                ),
                (
                    "missing certificate_path",
                    json!({"enabled": true, "insecure": false, "certificate_path": missing_path}),
                    false,
                ),
            ] {
                let mut ob = base.clone();
                ob["tls"] = tls_val;
                assert_all_paths_agree(
                    &json!({"outbounds": [ob]}),
                    expect_ok,
                    &format!("{name} {label}"),
                );
            }
        }

        // DNS over QUIC (doq) and DNS over HTTP/3 (h3) custom CA parity.
        for kind in ["quic", "h3"] {
            for (label, tls_val, expect_ok) in [
                (
                    "valid inline PEM",
                    json!({"enabled": true, "certificate": &cert_pem}),
                    true,
                ),
                (
                    "valid certificate_path",
                    json!({"enabled": true, "certificate_path": &ca_path_str}),
                    true,
                ),
                (
                    "invalid inline PEM",
                    json!({"enabled": true, "certificate": "not-a-pem"}),
                    false,
                ),
                (
                    "missing certificate_path",
                    json!({"enabled": true, "certificate_path": missing_path}),
                    false,
                ),
            ] {
                let cfg = json!({
                    "dns": {
                        "servers": [{
                            "type": kind,
                            "tag": "d",
                            "server": "127.0.0.1",
                            "tls": tls_val
                        }]
                    }
                });
                assert_all_paths_agree(&cfg, expect_ok, &format!("dns {kind} {label}"));
            }
        }

        let _ = std::fs::remove_file(&ca_path);
    }

    #[test]
    fn xhttp_download_settings_all_paths_agree() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let dl_sb = json!({
            "server": "127.0.0.1",
            "server_port": 8443,
            "tls": {"enabled": true, "server_name": "dl.example"},
            "transport": {"type": "xhttp", "path": "/dl"}
        });
        let dl_xr = json!({
            "address": "127.0.0.1",
            "port": 8443,
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"serverName": "dl.example"},
            "xhttpSettings": {"path": "/dl"}
        });

        // Outbound VLESS & VMess with valid sing-box and Xray downloadSettings: accepted everywhere.
        for (label, dl) in [("sing-box", &dl_sb), ("xray", &dl_xr)] {
            for kind in ["vless", "vmess"] {
                let cfg = json!({"outbounds": [{
                    "type": kind, "tag": "out",
                    "server": "127.0.0.1", "server_port": 443, "uuid": uuid,
                    "transport": {"type": "xhttp", "path": "/up", "mode": "stream-up", "downloadSettings": dl}
                }]});
                assert_all_paths_agree(&cfg, true, &format!("{kind} outbound {label} dl ok"));
            }
        }

        // Inbound VLESS, Trojan, VMess with downloadSettings: rejected everywhere (client-only).
        for (label, dl) in [("sing-box", &dl_sb), ("xray", &dl_xr)] {
            for (kind, extra) in [
                ("vless", json!({"users": [{"uuid": uuid}]})),
                ("vmess", json!({"users": [{"uuid": uuid}]})),
                ("trojan", json!({"users": [{"password": "pw"}]})),
            ] {
                let mut inb = json!({
                    "type": kind, "tag": "in",
                    "listen": "127.0.0.1", "listen_port": 18445,
                    "transport": {"type": "xhttp", "path": "/up", "downloadSettings": dl}
                });
                for (k, v) in extra.as_object().unwrap() {
                    inb[k] = v.clone();
                }
                let cfg = json!({"inbounds": [inb], "outbounds": [{"type": "direct", "tag": "d"}]});
                assert_all_paths_agree(&cfg, false, &format!("{kind} inbound {label} dl rejected"));
            }
        }

        // Outbound invalid downloadSettings (nested, bad ALPN, omitted Xray network, non-auto mode): rejected everywhere.
        for (label, dl) in [
            (
                "nested",
                json!({"server": "127.0.0.1", "server_port": 8443,
                    "transport": {"type": "xhttp", "downloadSettings": dl_sb}}),
            ),
            (
                "bad alpn",
                json!({"server": "127.0.0.1", "server_port": 8443,
                    "tls": {"enabled": true, "alpn": ["h3", "h2"]},
                    "transport": {"type": "xhttp"}}),
            ),
            (
                "xray missing network",
                json!({"address": "127.0.0.1", "port": 8443}),
            ),
            (
                "download non-auto mode",
                json!({"address": "127.0.0.1", "port": 8443, "network": "xhttp",
                    "xhttpSettings": {"mode": "stream-one"}}),
            ),
        ] {
            let cfg = json!({"outbounds": [{
                "type": "vless", "tag": "out",
                "server": "127.0.0.1", "server_port": 443, "uuid": uuid,
                "transport": {"type": "xhttp", "path": "/up", "mode": "stream-up", "downloadSettings": dl}
            }]});
            assert_all_paths_agree(&cfg, false, &format!("outbound {label} rejected"));
        }
    }

    #[test]
    fn hysteria_v1_validate_builder_parity() {
        let base_out = json!({
            "type": "hysteria",
            "tag": "hy1-out",
            "server": "127.0.0.1",
            "server_port": 4433,
            "up": "50 Mbps",
            "down": "100 Mbps",
            "obfs": "xplus-key",
            "auth_str": "secret",
            "network": "tcp",
            "recv_window_conn": 15728640,
            "recv_window": 67108864,
            "disable_mtu_discovery": true,
            "tls": {"enabled": true, "insecure": true}
        });
        assert_all_paths_agree(&json!({"outbounds": [&base_out]}), true, "hy1 out base");
        assert!(crate::proto_hysteria::build_outbound(&base_out)
            .unwrap()
            .is_some());

        for (label, mutate) in [
            ("unknown field", json!({"bogus": 1})),
            ("unwired detour", json!({"detour": "direct"})),
            (
                "unwired server_ports",
                json!({"server_ports": ["20000:30000"]}),
            ),
            (
                "unwired server_ports wrong type",
                json!({"server_ports": 0}),
            ),
            ("unwired hop_interval", json!({"hop_interval": "30s"})),
            (
                "obfs object instead of string",
                json!({"obfs": {"type": "salamander", "password": "p"}}),
            ),
            ("bad server host", json!({"server": "bad/host"})),
            ("server_port zero", json!({"server_port": 0})),
            ("network array", json!({"network": ["tcp"]})),
            ("tls disabled", json!({"tls": {"enabled": false}})),
            (
                "tls reality unsupported",
                json!({"tls": {"enabled": true, "reality": {"enabled": true, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}),
            ),
            (
                "tls bad ca",
                json!({"tls": {"enabled": true, "certificate": "not-a-pem"}}),
            ),
            (
                "tls missing ca path",
                json!({"tls": {"enabled": true, "certificate_path": "/nonexistent/hy1-missing-ca.pem"}}),
            ),
        ] {
            let mut ob = base_out.clone();
            for (k, v) in mutate.as_object().unwrap() {
                ob[k] = v.clone();
            }
            assert_all_paths_agree(
                &json!({"outbounds": [&ob]}),
                false,
                &format!("hy1 out {label}"),
            );
            assert!(
                crate::proto_hysteria::build_outbound(&ob).is_err(),
                "direct proto_hysteria::build_outbound must reject {label}"
            );
        }

        let base_in = json!({
            "type": "hysteria",
            "tag": "hy1-in",
            "listen": "127.0.0.1",
            "listen_port": 4433,
            "up_mbps": 50,
            "down_mbps": 100,
            "obfs": "xplus-key",
            "users": [{"name": "u1", "auth_str": "secret"}],
            "recv_window_conn": 15728640,
            "recv_window_client": 67108864,
            "max_conn_client": 256,
            "disable_mtu_discovery": true,
            "tls": {"enabled": true}
        });
        assert_all_paths_agree(
            &json!({"inbounds": [&base_in], "outbounds": [{"type": "direct", "tag": "d"}]}),
            true,
            "hy1 in base",
        );
        assert!(crate::proto_hysteria::validate_inbound(&base_in).is_ok());

        for (label, mutate) in [
            ("unknown field", json!({"bogus": 1})),
            ("unwired sniff", json!({"sniff": true})),
            (
                "obfs object instead of string",
                json!({"obfs": {"type": "salamander", "password": "p"}}),
            ),
            ("bad listen ip", json!({"listen": "not-an-ip"})),
            (
                "users unknown field",
                json!({"users": [{"name": "u1", "auth_str": "s", "extra": 1}]}),
            ),
            ("tls disabled", json!({"tls": {"enabled": false}})),
            (
                "tls reality unsupported",
                json!({"tls": {"enabled": true, "reality": {"enabled": true, "handshake": {"server": "example.com", "server_port": 443}, "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}),
            ),
        ] {
            let mut ib = base_in.clone();
            for (k, v) in mutate.as_object().unwrap() {
                ib[k] = v.clone();
            }
            assert_all_paths_agree(
                &json!({"inbounds": [&ib], "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                &format!("hy1 in {label}"),
            );
            assert!(
                crate::proto_hysteria::validate_inbound(&ib).is_err(),
                "direct proto_hysteria::validate_inbound must reject {label}"
            );
        }
    }

    #[test]
    fn hy2_realm_config_matrix_agrees_all_paths() {
        let valid_realm = json!({
            "server_url": "https://realm.example.com:8443/prefix",
            "token": "my-secret",
            "realm_id": "my_realm-01",
            "stun_servers": ["127.0.0.1:3478", "stun.example.com"],
            "ip_version": 4,
            "port_mapping": {
                "enabled": false,
                "timeout": "10s",
                "lifetime": "10m"
            }
        });

        // ---- Valid outbound realm forms ----
        let base_out = json!({
            "type": "hysteria2",
            "tag": "hy2-realm-out",
            "password": "secret",
            "realm": valid_realm,
            "tls": {"enabled": true, "insecure": true}
        });
        assert_all_paths_agree(
            &json!({"outbounds": [&base_out]}),
            true,
            "hy2 realm outbound base",
        );
        // Explicit zero values for server/server_port/hop/token/ip_version/http_client
        let mut out_zeros = base_out.clone();
        out_zeros["server"] = json!("");
        out_zeros["server_port"] = json!(0);
        out_zeros["server_ports"] = json!([]);
        out_zeros["hop_interval"] = json!("");
        out_zeros["hop_interval_max"] = json!("");
        out_zeros["realm"]["token"] = json!("");
        out_zeros["realm"]["ip_version"] = json!(0);
        out_zeros["realm"]["http_client"] = json!("");
        assert_all_paths_agree(
            &json!({"outbounds": [&out_zeros]}),
            true,
            "hy2 realm outbound explicit zeros",
        );
        // String stun_servers, IPv6 ip_version, empty string ip_version, omitted token.
        let mut out_v6 = base_out.clone();
        out_v6["realm"]["stun_servers"] = json!("[2001:db8::1]:3478");
        out_v6["realm"]["ip_version"] = json!(6);
        out_v6["realm"].as_object_mut().unwrap().remove("token");
        assert_all_paths_agree(
            &json!({"outbounds": [&out_v6]}),
            true,
            "hy2 realm outbound v6 + string stun + omitted token",
        );
        let mut out_empty_ipv = base_out.clone();
        out_empty_ipv["realm"]["ip_version"] = json!("");
        assert_all_paths_agree(
            &json!({"outbounds": [&out_empty_ipv]}),
            true,
            "hy2 realm outbound empty-string ip_version",
        );
        // Explicit realm: null / {} on normal hy2 outbound leaves normal mode intact.
        for (label, rv) in [("null", json!(null)), ("empty obj", json!({}))] {
            let cfg = json!({"outbounds": [{
                "type": "hysteria2",
                "tag": "hy2-plain",
                "server": "127.0.0.1",
                "server_port": 443,
                "password": "secret",
                "realm": rv,
                "tls": {"enabled": true, "insecure": true}
            }]});
            assert_all_paths_agree(&cfg, true, &format!("hy2 plain outbound realm {label}"));
        }

        // ---- Valid inbound realm forms ----
        let base_in = json!({
            "type": "hysteria2",
            "tag": "hy2-realm-in",
            "users": [{"password": "secret"}],
            "realm": valid_realm,
            "tls": {"enabled": true}
        });
        assert_all_paths_agree(
            &json!({"inbounds": [&base_in], "outbounds": [{"type": "direct", "tag": "d"}]}),
            true,
            "hy2 realm inbound base (no listen/listen_port)",
        );
        let mut in_v6 = base_in.clone();
        in_v6["listen"] = json!("::1");
        in_v6["listen_port"] = json!(0);
        in_v6["realm"]["ip_version"] = json!(6);
        in_v6["realm"]["stun_domain_resolver"] = json!("");
        assert_all_paths_agree(
            &json!({"inbounds": [&in_v6], "outbounds": [{"type": "direct", "tag": "d"}]}),
            true,
            "hy2 realm inbound v6 + compatible listen + empty stun_domain_resolver",
        );
        for (label, rv) in [("null", json!(null)), ("empty obj", json!({}))] {
            let cfg = json!({
                "inbounds": [{
                    "type": "hysteria2",
                    "tag": "hy2-plain-in",
                    "listen": "127.0.0.1",
                    "listen_port": 24443,
                    "users": [{"password": "secret"}],
                    "realm": rv,
                    "tls": {"enabled": true}
                }],
                "outbounds": [{"type": "direct", "tag": "d"}]
            });
            assert_all_paths_agree(&cfg, true, &format!("hy2 plain inbound realm {label}"));
        }

        // ---- Invalid realm subfields (rejected on both inbound and outbound) ----
        let bad_realm_cases: Vec<(&str, Value)> = vec![
            (
                "missing server_url",
                json!({"realm_id": "r1", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "missing realm_id",
                json!({"server_url": "https://a.com", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "missing stun_servers",
                json!({"server_url": "https://a.com", "realm_id": "r1"}),
            ),
            (
                "empty stun_servers array",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": []}),
            ),
            (
                "empty stun_servers string",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ""}),
            ),
            (
                "bad stun server port 0",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:0"]}),
            ),
            (
                "bad stun server non-string",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": [3478]}),
            ),
            (
                "bad realm_id leading hyphen",
                json!({"server_url": "https://a.com", "realm_id": "-bad", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad realm_id slash",
                json!({"server_url": "https://a.com", "realm_id": "a/b", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad realm_id 65 chars",
                json!({"server_url": "https://a.com", "realm_id": "a".repeat(65), "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad server_url scheme ftp",
                json!({"server_url": "ftp://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad server_url no scheme",
                json!({"server_url": "a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad server_url missing host",
                json!({"server_url": "https:///v1", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad server_url query",
                json!({"server_url": "https://a.com?x=1", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad server_url port 0",
                json!({"server_url": "https://a.com:0", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"]}),
            ),
            (
                "bad ip_version 5",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "ip_version": 5}),
            ),
            (
                "bad ip_version string",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "ip_version": "ipv4"}),
            ),
            (
                "unknown realm subfield",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "extra": null}),
            ),
            (
                "unknown port_mapping subfield",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "port_mapping": {"enabled": false, "extra": 1}}),
            ),
            (
                "invalid port_mapping timeout even when disabled",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "port_mapping": {"enabled": false, "timeout": "0s"}}),
            ),
            (
                "invalid port_mapping lifetime even when disabled",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "port_mapping": {"enabled": false, "lifetime": "bogus"}}),
            ),
            (
                "loud-fail port_mapping enabled",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "port_mapping": {"enabled": true}}),
            ),
            (
                "loud-fail port_mapping enabled + ip_version 6 conflict",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "ip_version": 6, "port_mapping": {"enabled": true}}),
            ),
            (
                "loud-fail http_client tag",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "http_client": "my-http"}),
            ),
            (
                "loud-fail http_client object",
                json!({"server_url": "https://a.com", "realm_id": "r1", "stun_servers": ["127.0.0.1:3478"], "http_client": {"detour": "d"}}),
            ),
            ("wrong realm json type", json!("realm://example.com/r1")),
        ];
        for (label, bad_realm) in bad_realm_cases {
            let mut ob = base_out.clone();
            ob["realm"] = bad_realm.clone();
            assert_all_paths_agree(
                &json!({"outbounds": [&ob]}),
                false,
                &format!("hy2 realm out bad: {label}"),
            );
            let mut ib = base_in.clone();
            ib["realm"] = bad_realm;
            assert_all_paths_agree(
                &json!({"inbounds": [&ib], "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                &format!("hy2 realm in bad: {label}"),
            );
        }

        // ---- Direction-specific conflicts & loud-fails ----
        for (label, key, val) in [
            ("server conflict", "server", json!("127.0.0.1")),
            ("server_port conflict", "server_port", json!(443)),
            ("server_ports conflict", "server_ports", json!(["443-444"])),
            ("hop_interval conflict", "hop_interval", json!("10s")),
            (
                "hop_interval_max conflict",
                "hop_interval_max",
                json!("60s"),
            ),
        ] {
            let mut ob = base_out.clone();
            ob[key] = val;
            assert_all_paths_agree(
                &json!({"outbounds": [&ob]}),
                false,
                &format!("hy2 realm out {label}"),
            );
        }
        // stun_domain_resolver is inbound-only (rejected on outbound even if empty).
        let mut ob_sdr = base_out.clone();
        ob_sdr["realm"]["stun_domain_resolver"] = json!("");
        assert_all_paths_agree(
            &json!({"outbounds": [&ob_sdr]}),
            false,
            "hy2 realm out rejects stun_domain_resolver",
        );
        // Inbound stun_domain_resolver non-default loud-fails.
        for (label, val) in [
            ("tag", json!("dns-local")),
            ("object", json!({"server": "dns-local"})),
        ] {
            let mut ib = base_in.clone();
            ib["realm"]["stun_domain_resolver"] = val;
            assert_all_paths_agree(
                &json!({"inbounds": [&ib], "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                &format!("hy2 realm in loud-fail stun_domain_resolver {label}"),
            );
        }
        // Inbound listen vs ip_version conflicts.
        let mut ib_v4_on_v6 = base_in.clone();
        ib_v4_on_v6["listen"] = json!("127.0.0.1");
        ib_v4_on_v6["realm"]["ip_version"] = json!(6);
        assert_all_paths_agree(
            &json!({"inbounds": [&ib_v4_on_v6], "outbounds": [{"type": "direct", "tag": "d"}]}),
            false,
            "hy2 realm in listen v4 conflicts with ip_version 6",
        );
        let mut ib_v6_on_v4 = base_in.clone();
        ib_v6_on_v4["listen"] = json!("::1");
        ib_v6_on_v4["realm"]["ip_version"] = json!(4);
        assert_all_paths_agree(
            &json!({"inbounds": [&ib_v6_on_v4], "outbounds": [{"type": "direct", "tag": "d"}]}),
            false,
            "hy2 realm in listen v6 conflicts with ip_version 4",
        );
        // hysteria-realm service type remains rejected.
        let svc_cfg = json!({
            "services": [{"type": "hysteria-realm", "tag": "rdv"}],
            "outbounds": [{"type": "direct", "tag": "d"}]
        });
        assert_all_paths_agree(&svc_cfg, false, "hysteria-realm service remains ERR");
    }

    #[test]
    fn hy2_disable_chrome_parrot_all_paths_agree() {
        let base_out = json!({
            "type": "hysteria2",
            "tag": "hy2-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "secret",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}
        });
        // Outbound: absent, null, false (parrot ON), true (parrot OFF) all accepted.
        assert_all_paths_agree(
            &json!({"outbounds": [&base_out]}),
            true,
            "hy2 out disable_chrome_parrot absent",
        );
        for (label, val) in [
            ("null", json!(null)),
            ("false", json!(false)),
            ("true", json!(true)),
        ] {
            let mut ob = base_out.clone();
            ob["disable_chrome_parrot"] = val;
            assert_all_paths_agree(
                &json!({"outbounds": [&ob]}),
                true,
                &format!("hy2 out disable_chrome_parrot={label}"),
            );
        }
        // Outbound non-bool loud-fails across all paths.
        for (label, val) in [("string", json!("false")), ("int", json!(1))] {
            let mut ob = base_out.clone();
            ob["disable_chrome_parrot"] = val;
            assert_all_paths_agree(
                &json!({"outbounds": [&ob]}),
                false,
                &format!("hy2 out disable_chrome_parrot non-bool {label}"),
            );
        }
        // Inbound disable_chrome_parrot remains loud-fail.
        for (label, val) in [("false", json!(false)), ("true", json!(true))] {
            let ib = json!({
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "127.0.0.1",
                "listen_port": 14443,
                "users": [{"password": "secret"}],
                "disable_chrome_parrot": val,
                "tls": {"enabled": true, "server_name": "example.com"}
            });
            assert_all_paths_agree(
                &json!({"inbounds": [&ib], "outbounds": [{"type": "direct", "tag": "d"}]}),
                false,
                &format!("hy2 in disable_chrome_parrot={label} rejected"),
            );
        }
    }
}
