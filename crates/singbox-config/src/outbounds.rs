use std::collections::{HashMap, HashSet};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::cursor::{
    DomainResolverSpec, ObjectCursor, join_index, join_key, parse_domain_resolver_value,
    parse_duration_ms, parse_duration_secs, parse_singbox_port_range, parse_size_bytes,
    validate_cidr, validate_uuid,
};
use crate::diag::{Diagnostics, ErrorCode};
use crate::tls_transport::{
    ParsedMultiplex, ParsedTls, TlsContext, apply_tls_to_map, parse_multiplex, parse_tls,
    parse_transport, read_pem_file_noticed, string_map_to_value,
};

#[derive(Clone, Debug)]
pub struct OutboundEntry {
    pub index: usize,
    pub path: String,
    pub tag: String,
    pub concord_name: String,
    pub kind: String,
}

#[derive(Clone, Debug)]
pub struct OutboundDomainResolver {
    pub server: String,
    pub resolver: DomainResolverSpec,
}

#[derive(Clone, Debug, Default)]
pub struct OutboundRegistry {
    /// sing-box tag -> OutboundEntry (includes outbounds[] and endpoints[])
    pub by_tag: IndexMap<String, OutboundEntry>,
    /// concord_name -> JSONPath (e.g., $.outbounds[i] or $.endpoints[i])
    pub concord_to_path: HashMap<String, String>,
    pub first_tag: Option<String>,
    pub dns_tags: HashSet<String>,
    pub shadowtls_tags: HashSet<String>,
}

impl OutboundRegistry {
    pub fn resolve_target(&self, tag: &str) -> Option<&str> {
        self.by_tag.get(tag).map(|e| e.concord_name.as_str())
    }

    pub fn is_shadowtls(&self, tag: &str) -> bool {
        self.shadowtls_tags.contains(tag)
    }
}

#[derive(Clone, Debug, Default)]
pub struct OutboundsTranslation {
    pub registry: OutboundRegistry,
    pub proxies: Vec<Map<String, Value>>,
    pub proxy_groups: Vec<Map<String, Value>>,
    pub mesh_tailscale: Option<Map<String, Value>>,
    pub tailscale_endpoint_path: Option<String>,
    pub domain_resolvers: Vec<OutboundDomainResolver>,
    pub notices: Vec<String>,
}

struct PendingGroup {
    index: usize,
    path: String,
    tag: String,
    concord_name: String,
    kind: GroupType,
    members: Vec<String>,
    default_member: Option<String>,
    url: String,
    interval: u32,
    tolerance: u16,
    lazy: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupType {
    Selector,
    UrlTest,
}

struct PendingDetour {
    path: String,
    from_tag: String,
    to_tag: String,
}

#[derive(Clone, Debug)]
struct DialerOpts {
    detour: Option<String>,
    interface_name: Option<String>,
    routing_mark: Option<u32>,
    tfo: bool,
    mptcp: bool,
    ip_version: Option<String>,
    udp: bool,
    domain_resolver: Option<DomainResolverSpec>,
    has_any_custom: bool,
}

#[derive(Clone, Debug)]
struct PendingShadowTls {
    #[allow(dead_code)]
    path: String,
    tag: String,
    server: String,
    server_port: u16,
    version: u8,
    password: String,
    tls: ParsedTls,
    dialer: DialerOpts,
}

#[derive(Clone, Debug)]
struct PendingProxy {
    path: String,
    tag: String,
    kind: String,
    server: Option<String>,
    server_port: Option<u16>,
    /// Whether this proxy has TLS/REALITY/ECH already enabled (conflicts with shadowtls folding)
    has_tls_layer: bool,
    /// Whether this proxy requires tls.enabled: true when NOT wrapped by shadowtls
    requires_tls_without_stls: bool,
    /// Whether this proxy already has a plugin/obfs (conflicts with shadowtls folding on ss/snell)
    has_plugin_or_obfs: bool,
    dialer: DialerOpts,
    map: Map<String, Value>,
}

const VMESS_CIPHERS: &[&str] = &["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"];
const SHADOWTLS_FOLDABLE_OUTBOUNDS: &[&str] =
    &["shadowsocks", "snell", "vmess", "vless", "trojan", "anytls"];

const MIERU_MULTIPLEXING: &[&str] = &[
    "",
    "MULTIPLEXING_DEFAULT",
    "MULTIPLEXING_OFF",
    "MULTIPLEXING_LOW",
    "MULTIPLEXING_MIDDLE",
    "MULTIPLEXING_HIGH",
];

const OPENVPN_CIPHERS: &[&str] = &[
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
    "CHACHA20-POLY1305",
];

const OPENVPN_AUTHS: &[&str] = &["SHA1", "SHA256", "SHA384", "SHA512"];

const MIERU_HANDSHAKE_MODES: &[&str] = &[
    "",
    "HANDSHAKE_DEFAULT",
    "HANDSHAKE_STANDARD",
    "HANDSHAKE_NO_WAIT",
];

fn concord_name_for(tag: &str, kind: &str, plain_direct_or_block: bool) -> String {
    if plain_direct_or_block {
        if tag == "DIRECT" && kind == "direct" {
            return "DIRECT".to_owned();
        }
        if tag == "REJECT" && kind == "block" {
            return "REJECT".to_owned();
        }
    }
    if concord_config::builtin::is_builtin(tag) {
        format!("sb:{tag}")
    } else {
        tag.to_owned()
    }
}

pub fn parse_outbounds(
    items: &[Value],
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> OutboundsTranslation {
    parse_outbounds_and_endpoints(items, None, base_dir, diags)
}

pub fn parse_outbounds_and_endpoints(
    outbounds_items: &[Value],
    endpoints_items: Option<&[Value]>,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> OutboundsTranslation {
    let mut out = OutboundsTranslation::default();
    if outbounds_items.is_empty() {
        diags.push(
            "$.outbounds",
            ErrorCode::MissingRequiredField,
            "outbounds must be a non-empty array",
        );
        return out;
    }

    let mut pending_proxies: Vec<PendingProxy> = Vec::new();
    let mut shadowtls_map: IndexMap<String, PendingShadowTls> = IndexMap::new();
    let mut pending_groups: Vec<PendingGroup> = Vec::new();
    let mut pending_detours: Vec<PendingDetour> = Vec::new();
    let mut tailscale_detour: Option<(String, String, String)> = None; // (path, ts_tag, detour_tag)

    for (idx, item) in outbounds_items.iter().enumerate() {
        let path = join_index("$.outbounds", idx);
        let Some(map) = item.as_object() else {
            diags.push(
                &path,
                ErrorCode::InvalidValue,
                "outbound entry must be an object",
            );
            continue;
        };
        let mut cur = ObjectCursor::new(map, &path);
        let tag = cur.req_str("tag", diags);
        let kind = cur.req_str("type", diags);
        let (Some(tag), Some(kind)) = (tag, kind) else {
            cur.finish(diags);
            continue;
        };

        if out.registry.by_tag.contains_key(&tag) {
            diags.push(
                join_key(&path, "tag"),
                ErrorCode::Conflict,
                format!("duplicate outbound tag \"{tag}\""),
            );
            continue;
        }
        if out.registry.first_tag.is_none() && kind != "shadowtls" {
            out.registry.first_tag = Some(tag.clone());
        }

        match kind.as_str() {
            "direct" => {
                cur.reject_unsupported(
                    "override_address",
                    "direct.override_address is not supported in Concord",
                    diags,
                );
                cur.reject_unsupported(
                    "override_port",
                    "direct.override_port is not supported in Concord",
                    diags,
                );
                cur.reject_unsupported(
                    "multiplex",
                    "multiplex is not supported on direct outbounds",
                    diags,
                );
                let dialer = parse_dialer(&mut cur, true, true, diags);
                cur.finish(diags);

                let plain = !dialer.has_any_custom;
                let cname = concord_name_for(&tag, &kind, plain);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if !(plain && cname == "DIRECT") {
                    let mut p = Map::new();
                    p.insert("name".into(), Value::String(cname));
                    p.insert("type".into(), Value::String("direct".into()));
                    pending_proxies.push(PendingProxy {
                        path,
                        tag,
                        kind,
                        server: None,
                        server_port: None,
                        has_tls_layer: false,
                        requires_tls_without_stls: false,
                        has_plugin_or_obfs: false,
                        dialer,
                        map: p,
                    });
                }
            }
            "block" => {
                cur.reject_unsupported(
                    "multiplex",
                    "multiplex is not supported on block outbounds",
                    diags,
                );
                cur.finish(diags);

                let cname = concord_name_for(&tag, &kind, true);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if cname != "REJECT" {
                    let mut p = Map::new();
                    p.insert("name".into(), Value::String(cname));
                    p.insert("type".into(), Value::String("reject".into()));
                    pending_proxies.push(PendingProxy {
                        path,
                        tag,
                        kind,
                        server: None,
                        server_port: None,
                        has_tls_layer: false,
                        requires_tls_without_stls: false,
                        has_plugin_or_obfs: false,
                        dialer: default_dialer(false),
                        map: p,
                    });
                }
            }
            "dns" => {
                cur.reject_unsupported(
                    "multiplex",
                    "multiplex is not supported on dns outbounds",
                    diags,
                );
                cur.finish(diags);

                let cname = concord_name_for(&tag, &kind, false);
                out.registry.dns_tags.insert(tag.clone());
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                let mut p = Map::new();
                p.insert("name".into(), Value::String(cname));
                p.insert("type".into(), Value::String("dns".into()));
                pending_proxies.push(PendingProxy {
                    path,
                    tag,
                    kind,
                    server: None,
                    server_port: None,
                    has_tls_layer: false,
                    requires_tls_without_stls: false,
                    has_plugin_or_obfs: false,
                    dialer: default_dialer(false),
                    map: p,
                });
            }
            "selector" => {
                let members = cur.opt_str_array("outbounds", diags).unwrap_or_default();
                if members.is_empty() {
                    diags.push(
                        join_key(&path, "outbounds"),
                        ErrorCode::MissingRequiredField,
                        "selector.outbounds must be a non-empty array of outbound tags",
                    );
                }
                let default_member = cur.opt_str("default", diags);
                cur.reject_if_true(
                    "interrupt_exist_connections",
                    ErrorCode::UnsupportedValue,
                    "selector.interrupt_exist_connections: true is not supported in Concord",
                    diags,
                );
                cur.reject_unsupported(
                    "multiplex",
                    "multiplex is not supported on selector outbounds",
                    diags,
                );
                cur.finish(diags);

                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                pending_groups.push(PendingGroup {
                    index: idx,
                    path,
                    tag,
                    concord_name: cname,
                    kind: GroupType::Selector,
                    members,
                    default_member,
                    url: String::new(),
                    interval: 0,
                    tolerance: 0,
                    lazy: true,
                });
            }
            "urltest" => {
                let members = cur.opt_str_array("outbounds", diags).unwrap_or_default();
                if members.is_empty() {
                    diags.push(
                        join_key(&path, "outbounds"),
                        ErrorCode::MissingRequiredField,
                        "urltest.outbounds must be a non-empty array of outbound tags",
                    );
                }
                let url = cur
                    .opt_str("url", diags)
                    .filter(|u| !u.is_empty())
                    .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_owned());
                let interval = match cur.opt_str("interval", diags) {
                    Some(s) if !s.is_empty() => match parse_duration_secs(&s) {
                        Ok(secs) if secs > 0 && secs <= u64::from(u32::MAX) => secs as u32,
                        Ok(_) => {
                            diags.push(
                                join_key(&path, "interval"),
                                ErrorCode::InvalidValue,
                                "urltest.interval must be at least 1s",
                            );
                            180
                        }
                        Err(msg) => {
                            diags.push(join_key(&path, "interval"), ErrorCode::InvalidValue, msg);
                            180
                        }
                    },
                    _ => 180,
                };
                let tolerance = cur.opt_u16("tolerance", diags).unwrap_or(50);
                if let Some(idle) = cur.opt_str("idle_timeout", diags)
                    && !idle.is_empty()
                    && let Err(msg) = parse_duration_secs(&idle)
                {
                    diags.push(
                        join_key(&path, "idle_timeout"),
                        ErrorCode::InvalidValue,
                        msg,
                    );
                }
                cur.reject_if_true(
                    "interrupt_exist_connections",
                    ErrorCode::UnsupportedValue,
                    "urltest.interrupt_exist_connections: true is not supported in Concord",
                    diags,
                );
                cur.reject_unsupported(
                    "multiplex",
                    "multiplex is not supported on urltest outbounds",
                    diags,
                );
                cur.finish(diags);

                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                pending_groups.push(PendingGroup {
                    index: idx,
                    path,
                    tag,
                    concord_name: cname,
                    kind: GroupType::UrlTest,
                    members,
                    default_member: None,
                    url,
                    interval,
                    tolerance,
                    lazy: true,
                });
            }
            "vless" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_vless(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "vmess" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_vmess(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "trojan" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_trojan(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "shadowsocks" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_shadowsocks(cur, &tag, &cname, &path, diags) {
                    pending_proxies.push(p);
                }
            }
            "hysteria2" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_hysteria2(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "tuic" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_tuic(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "wireguard" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_wireguard(cur, &tag, &cname, &path, false, diags) {
                    pending_proxies.push(p);
                }
            }
            "socks" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_socks(cur, &tag, &cname, &path, diags) {
                    pending_proxies.push(p);
                }
            }
            "http" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_http(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "anytls" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_anytls(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "naive" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_naive(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "shadowtls" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                out.registry.shadowtls_tags.insert(tag.clone());
                if let Some(stls) = parse_shadowtls(cur, &tag, &path, base_dir, diags) {
                    shadowtls_map.insert(tag, stls);
                }
            }
            "mieru" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_mieru(cur, &tag, &cname, &path, diags) {
                    pending_proxies.push(p);
                }
            }
            "snell" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_snell(cur, &tag, &cname, &path, diags) {
                    pending_proxies.push(p);
                }
            }
            "masque" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) = parse_masque(cur, &tag, &cname, &path, base_dir, diags) {
                    pending_proxies.push(p);
                }
            }
            "openvpn" => {
                let cname = concord_name_for(&tag, &kind, false);
                register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                if let Some(p) =
                    parse_openvpn(cur, &tag, &cname, &path, base_dir, &mut out.notices, diags)
                {
                    pending_proxies.push(p);
                }
            }
            "tailscale" => {
                cur.finish(diags);
                diags.push(
                    join_key(&path, "type"),
                    ErrorCode::UnsupportedValue,
                    "\"tailscale\" is an endpoint type; declare it under top-level \"endpoints[]\" instead of \"outbounds[]\"",
                );
            }
            other => {
                cur.finish(diags);
                diags.push(
                    join_key(&path, "type"),
                    ErrorCode::UnsupportedValue,
                    format!(
                        "unsupported outbound type \"{other}\"; supported types: direct, block, dns, selector, urltest, vless, vmess, trojan, shadowsocks, hysteria2, tuic, wireguard, socks, http, anytls, naive, shadowtls, mieru, snell, masque, openvpn"
                    ),
                );
            }
        }
    }

    // Parse top-level endpoints[] (wireguard, masque, tailscale)
    if let Some(ep_items) = endpoints_items {
        let mut tailscale_seen = false;
        for (idx, item) in ep_items.iter().enumerate() {
            let path = join_index("$.endpoints", idx);
            let Some(map) = item.as_object() else {
                diags.push(
                    &path,
                    ErrorCode::InvalidValue,
                    "endpoint entry must be an object",
                );
                continue;
            };
            let mut cur = ObjectCursor::new(map, &path);
            let tag = cur.req_str("tag", diags);
            let kind = cur.req_str("type", diags);
            let (Some(tag), Some(kind)) = (tag, kind) else {
                cur.finish(diags);
                continue;
            };

            if out.registry.by_tag.contains_key(&tag) {
                diags.push(
                    join_key(&path, "tag"),
                    ErrorCode::Conflict,
                    format!("duplicate outbound/endpoint tag \"{tag}\""),
                );
                continue;
            }

            match kind.as_str() {
                "wireguard" => {
                    let cname = concord_name_for(&tag, &kind, false);
                    register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                    if let Some(p) = parse_wireguard(cur, &tag, &cname, &path, true, diags) {
                        pending_proxies.push(p);
                    }
                }
                "masque" => {
                    let cname = concord_name_for(&tag, &kind, false);
                    register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                    if let Some(p) = parse_masque(cur, &tag, &cname, &path, base_dir, diags) {
                        pending_proxies.push(p);
                    }
                }
                "tailscale" => {
                    if tailscale_seen {
                        diags.push(
                            &path,
                            ErrorCode::Conflict,
                            "at most one tailscale endpoint is supported by Concord",
                        );
                        continue;
                    }
                    tailscale_seen = true;
                    let cname = concord_common::mesh::TAILSCALE.to_owned();
                    register_outbound(&mut out.registry, idx, &path, &tag, &cname, &kind);
                    let (ts_map, detour_opt) = parse_tailscale_endpoint(cur, &path, &tag, diags);
                    if let Some(dt) = detour_opt {
                        tailscale_detour = Some((join_key(&path, "detour"), tag.clone(), dt));
                    }
                    out.mesh_tailscale = Some(ts_map);
                    out.tailscale_endpoint_path = Some(path);
                }
                other => {
                    cur.finish(diags);
                    diags.push(
                        join_key(&path, "type"),
                        ErrorCode::UnsupportedValue,
                        format!(
                            "unsupported endpoint type \"{other}\"; supported v0.2 types: wireguard, masque, tailscale"
                        ),
                    );
                }
            }
        }
    }

    // Pass 2: fold shadowtls detours onto inner outbounds, check required fields, collect detours & domain_resolvers
    let mut finalized_proxies: Vec<Map<String, Value>> = Vec::new();

    for mut p in pending_proxies {
        let mut effective_server = p.server.clone();
        let mut effective_dialer = p.dialer.clone();

        if let Some(detour_tag) = p.dialer.detour.clone()
            && out.registry.is_shadowtls(&detour_tag)
        {
            let detour_path = join_key(&p.path, "detour");
            if !SHADOWTLS_FOLDABLE_OUTBOUNDS.contains(&p.kind.as_str()) {
                diags.push(
                    &detour_path,
                    ErrorCode::EngineUnsupported,
                    format!(
                        "outbound \"{}\" (type \"{}\") cannot detour through shadowtls \"{}\" in Concord; supported inner types: {}",
                        p.tag,
                        p.kind,
                        detour_tag,
                        SHADOWTLS_FOLDABLE_OUTBOUNDS.join(", ")
                    ),
                );
                continue;
            }
            if let Some(stls) = shadowtls_map.get(&detour_tag) {
                // Address inheritance: superseded by stls.server:stls.server_port
                if let Some(inner_srv) = &p.server
                    && (inner_srv != &stls.server || p.server_port != Some(stls.server_port))
                {
                    out.notices.push(format!(
                        "{}: server {}:{} superseded by shadowtls detour \"{}\" endpoint {}:{}",
                        p.path,
                        inner_srv,
                        p.server_port.unwrap_or(0),
                        stls.tag,
                        stls.server,
                        stls.server_port
                    ));
                }
                p.map
                    .insert("server".into(), Value::String(stls.server.clone()));
                p.map.insert("port".into(), Value::from(stls.server_port));
                effective_server = Some(stls.server.clone());

                // Merge dialer options from stls
                if let Some(merged) =
                    merge_shadowtls_dialer(&p.dialer, &stls.dialer, &detour_path, diags)
                {
                    effective_dialer = merged;
                }

                // Check chained shadowtls detour (shadowtls -> shadowtls unsupported)
                if let Some(chained) = &effective_dialer.detour
                    && out.registry.is_shadowtls(chained)
                {
                    diags.push(
                        &detour_path,
                        ErrorCode::EngineUnsupported,
                        format!(
                            "chained shadowtls detour \"{}\" -> \"{}\" is not supported",
                            stls.tag, chained
                        ),
                    );
                    continue;
                }

                // Fold shadowtls into the inner protocol's Concord representation
                fold_shadowtls_into_proxy(
                    &p.kind,
                    &p.path,
                    &detour_path,
                    p.has_tls_layer,
                    p.has_plugin_or_obfs,
                    stls,
                    &mut p.map,
                    diags,
                );
            }
        } else {
            // Not wrapped by shadowtls: enforce required server/port/tls for foldable types
            if SHADOWTLS_FOLDABLE_OUTBOUNDS.contains(&p.kind.as_str()) {
                if p.server.as_deref().is_none_or(str::is_empty) {
                    diags.push(
                        join_key(&p.path, "server"),
                        ErrorCode::MissingRequiredField,
                        "missing required field \"server\"",
                    );
                    continue;
                }
                if p.server_port.unwrap_or(0) == 0 {
                    diags.push(
                        join_key(&p.path, "server_port"),
                        ErrorCode::MissingRequiredField,
                        "missing required field \"server_port\"",
                    );
                    continue;
                }
                if p.requires_tls_without_stls && !p.has_tls_layer {
                    diags.push(
                        join_key(&p.path, "tls"),
                        ErrorCode::EngineUnsupported,
                        format!(
                            "{} outbound requires tls.enabled: true (unless wrapped by a shadowtls detour)",
                            p.kind
                        ),
                    );
                    continue;
                }
            }
        }

        if let Some(d) = &effective_dialer.detour {
            pending_detours.push(PendingDetour {
                path: join_key(&p.path, "detour"),
                from_tag: p.tag.clone(),
                to_tag: d.clone(),
            });
        }
        if let Some(dr) = effective_dialer.domain_resolver.clone() {
            out.domain_resolvers.push(OutboundDomainResolver {
                server: effective_server.unwrap_or_default(),
                resolver: dr,
            });
        }

        apply_dialer(&effective_dialer, &mut p.map);
        finalized_proxies.push(p.map);
    }

    // Also validate any unreferenced shadowtls outbound's own detour & domain_resolver
    for stls in shadowtls_map.values() {
        if let Some(d) = &stls.dialer.detour {
            let dp = join_key(&stls.path, "detour");
            if out.registry.is_shadowtls(d) {
                diags.push(
                    &dp,
                    ErrorCode::EngineUnsupported,
                    format!(
                        "shadowtls outbound \"{}\" cannot detour through another shadowtls \"{}\"",
                        stls.tag, d
                    ),
                );
            } else if !out.registry.by_tag.contains_key(d) {
                diags.push(
                    &dp,
                    ErrorCode::InvalidValue,
                    format!("detour references unknown outbound tag \"{d}\""),
                );
            }
        }
        if let Some(dr) = stls.dialer.domain_resolver.clone() {
            out.domain_resolvers.push(OutboundDomainResolver {
                server: stls.server.clone(),
                resolver: dr,
            });
        }
    }

    // Validate tailscale endpoint detour
    if let Some((dt_path, ts_tag, dt_tag)) = tailscale_detour {
        if dt_tag == ts_tag {
            diags.push(
                &dt_path,
                ErrorCode::Conflict,
                "tailscale endpoint detour cannot reference itself",
            );
        } else if out.registry.is_shadowtls(&dt_tag) {
            diags.push(
                &dt_path,
                ErrorCode::EngineUnsupported,
                format!(
                    "tailscale endpoint detour cannot reference shadowtls outbound \"{dt_tag}\""
                ),
            );
        } else if let Some(cname) = out.registry.resolve_target(&dt_tag) {
            if let Some(ts_map) = out.mesh_tailscale.as_mut() {
                ts_map.insert("dialer-proxy".into(), Value::String(cname.to_owned()));
            }
            pending_detours.push(PendingDetour {
                path: dt_path,
                from_tag: ts_tag,
                to_tag: dt_tag,
            });
        } else {
            diags.push(
                &dt_path,
                ErrorCode::InvalidValue,
                format!("tailscale endpoint detour references unknown outbound tag \"{dt_tag}\""),
            );
        }
    }

    // Resolve detours -> concord names & detect detour cycles
    let mut detour_graph: HashMap<&str, &str> = HashMap::new();
    for d in &pending_detours {
        if out.registry.is_shadowtls(&d.to_tag) {
            diags.push(
                &d.path,
                ErrorCode::EngineUnsupported,
                format!(
                    "detour cannot reference shadowtls outbound \"{}\"",
                    d.to_tag
                ),
            );
        } else if out.registry.by_tag.contains_key(&d.to_tag) {
            detour_graph.insert(d.from_tag.as_str(), d.to_tag.as_str());
        } else {
            diags.push(
                &d.path,
                ErrorCode::InvalidValue,
                format!("detour references unknown outbound tag \"{}\"", d.to_tag),
            );
        }
    }
    for d in &pending_detours {
        let mut seen = HashSet::new();
        let mut cur_tag = Some(d.from_tag.as_str());
        while let Some(t) = cur_tag {
            if !seen.insert(t) {
                diags.push(
                    &d.path,
                    ErrorCode::Conflict,
                    format!("circular detour dependency involving \"{}\"", d.from_tag),
                );
                break;
            }
            cur_tag = detour_graph.get(t).copied();
        }
    }

    // Rewrite dialer-proxy in finalized_proxies to resolved Concord names
    for mut map in finalized_proxies {
        if let Some(Value::String(detour_tag)) = map.get("dialer-proxy")
            && let Some(resolved) = out.registry.resolve_target(detour_tag)
        {
            map.insert("dialer-proxy".into(), Value::String(resolved.to_owned()));
        }
        out.proxies.push(map);
    }

    // Validate groups & detect group cycles
    let mut group_members_map: HashMap<&str, Vec<&str>> = HashMap::new();
    for g in &pending_groups {
        let mut resolved_members = Vec::with_capacity(g.members.len());
        let mut member_refs = Vec::new();
        for (mi, member) in g.members.iter().enumerate() {
            if out.registry.is_shadowtls(member) {
                diags.push(
                    join_index(&join_key(&g.path, "outbounds"), mi),
                    ErrorCode::EngineUnsupported,
                    format!(
                        "shadowtls outbound \"{member}\" cannot be referenced directly in a proxy group (attach it via detour on an inner outbound)"
                    ),
                );
            } else if let Some(cname) = out.registry.resolve_target(member) {
                resolved_members.push(Value::String(cname.to_owned()));
                member_refs.push(member.as_str());
            } else {
                diags.push(
                    join_index(&join_key(&g.path, "outbounds"), mi),
                    ErrorCode::InvalidValue,
                    format!("references unknown outbound tag \"{member}\""),
                );
            }
        }
        group_members_map.insert(g.tag.as_str(), member_refs);

        let mut gmap = Map::new();
        gmap.insert("name".into(), Value::String(g.concord_name.clone()));
        match g.kind {
            GroupType::Selector => {
                gmap.insert("type".into(), Value::String("select".into()));
                if let Some(def) = &g.default_member {
                    if !g.members.iter().any(|m| m == def) {
                        diags.push(
                            join_key(&g.path, "default"),
                            ErrorCode::InvalidValue,
                            format!("selector default \"{def}\" is not listed in outbounds"),
                        );
                    } else if let Some(cname) = out.registry.resolve_target(def) {
                        gmap.insert("default-selected".into(), Value::String(cname.to_owned()));
                    }
                }
            }
            GroupType::UrlTest => {
                gmap.insert("type".into(), Value::String("url-test".into()));
                gmap.insert("url".into(), Value::String(g.url.clone()));
                gmap.insert("interval".into(), Value::from(g.interval));
                gmap.insert("tolerance".into(), Value::from(g.tolerance));
                gmap.insert("lazy".into(), Value::Bool(g.lazy));
            }
        }
        gmap.insert("proxies".into(), Value::Array(resolved_members));
        out.proxy_groups.push(gmap);
    }

    // Group cycle check via DFS
    for g in &pending_groups {
        let mut stack = vec![(g.tag.as_str(), vec![g.tag.as_str()])];
        let mut reported = false;
        while let Some((node, chain)) = stack.pop() {
            if reported {
                break;
            }
            if let Some(children) = group_members_map.get(node) {
                for &child in children {
                    if chain.contains(&child) {
                        diags.push(
                            join_key(&g.path, "outbounds"),
                            ErrorCode::Conflict,
                            format!("circular outbound group reference involving \"{}\"", g.tag),
                        );
                        reported = true;
                        break;
                    }
                    if group_members_map.contains_key(child) {
                        let mut next = chain.clone();
                        next.push(child);
                        stack.push((child, next));
                    }
                }
            }
        }
        let _ = g.index;
    }

    out
}

fn default_dialer(udp: bool) -> DialerOpts {
    DialerOpts {
        detour: None,
        interface_name: None,
        routing_mark: None,
        tfo: false,
        mptcp: false,
        ip_version: None,
        udp,
        domain_resolver: None,
        has_any_custom: false,
    }
}

fn merge_shadowtls_dialer(
    inner: &DialerOpts,
    stls: &DialerOpts,
    detour_path: &str,
    diags: &mut Diagnostics,
) -> Option<DialerOpts> {
    let mut merged = inner.clone();
    merged.detour = stls.detour.clone();

    if let (Some(a), Some(b)) = (&inner.interface_name, &stls.interface_name)
        && a != b
    {
        diags.push(
            detour_path,
            ErrorCode::Conflict,
            "conflicting bind_interface between inner outbound and shadowtls detour",
        );
    } else if merged.interface_name.is_none() {
        merged.interface_name = stls.interface_name.clone();
    }

    if let (Some(a), Some(b)) = (inner.routing_mark, stls.routing_mark)
        && a != b
    {
        diags.push(
            detour_path,
            ErrorCode::Conflict,
            "conflicting routing_mark between inner outbound and shadowtls detour",
        );
    } else if merged.routing_mark.is_none() {
        merged.routing_mark = stls.routing_mark;
    }

    if let (Some(a), Some(b)) = (&inner.ip_version, &stls.ip_version)
        && a != b
    {
        diags.push(
            detour_path,
            ErrorCode::Conflict,
            "conflicting domain_strategy between inner outbound and shadowtls detour",
        );
    } else if merged.ip_version.is_none() {
        merged.ip_version = stls.ip_version.clone();
    }

    if let (Some(a), Some(b)) = (&inner.domain_resolver, &stls.domain_resolver)
        && (a.server != b.server || a.strategy != b.strategy || a.client_subnet != b.client_subnet)
    {
        diags.push(
            detour_path,
            ErrorCode::Conflict,
            "conflicting domain_resolver between inner outbound and shadowtls detour",
        );
    } else if merged.domain_resolver.is_none() {
        merged.domain_resolver = stls.domain_resolver.clone();
    }

    merged.tfo = inner.tfo || stls.tfo;
    merged.mptcp = inner.mptcp || stls.mptcp;
    Some(merged)
}

#[allow(clippy::too_many_arguments)]
fn fold_shadowtls_into_proxy(
    kind: &str,
    proxy_path: &str,
    detour_path: &str,
    has_tls_layer: bool,
    has_plugin_or_obfs: bool,
    stls: &PendingShadowTls,
    dst: &mut Map<String, Value>,
    diags: &mut Diagnostics,
) {
    let host = stls
        .tls
        .server_name
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| stls.server.clone());

    match kind {
        "shadowsocks" => {
            if has_plugin_or_obfs {
                diags.push(
                    detour_path,
                    ErrorCode::Conflict,
                    "shadowsocks outbound with an existing plugin cannot also detour through shadowtls",
                );
                return;
            }
            let mut opts = Map::new();
            opts.insert("host".into(), Value::String(host));
            opts.insert("version".into(), Value::from(stls.version));
            if !stls.password.is_empty() {
                opts.insert("password".into(), Value::String(stls.password.clone()));
            }
            if stls.tls.insecure {
                opts.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            if let Some(alpn) = &stls.tls.alpn {
                opts.insert(
                    "alpn".into(),
                    Value::Array(alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if let Some(cert) = &stls.tls.certificate {
                opts.insert("certificate".into(), Value::String(cert.clone()));
            }
            dst.insert("plugin".into(), Value::String("shadow-tls".into()));
            dst.insert("plugin-opts".into(), Value::Object(opts));
            if let Some(fp) = &stls.tls.client_fingerprint {
                dst.insert("client-fingerprint".into(), Value::String(fp.clone()));
            }
        }
        "snell" => {
            if has_plugin_or_obfs {
                diags.push(
                    detour_path,
                    ErrorCode::Conflict,
                    "snell outbound with existing obfs cannot also detour through shadowtls",
                );
                return;
            }
            let mut opts = Map::new();
            opts.insert("mode".into(), Value::String("shadow-tls".into()));
            opts.insert("host".into(), Value::String(host));
            opts.insert("version".into(), Value::from(stls.version));
            if !stls.password.is_empty() {
                opts.insert("password".into(), Value::String(stls.password.clone()));
            }
            if stls.tls.insecure {
                opts.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            if let Some(alpn) = &stls.tls.alpn {
                opts.insert(
                    "alpn".into(),
                    Value::Array(alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if let Some(cert) = &stls.tls.certificate {
                opts.insert("certificate".into(), Value::String(cert.clone()));
            }
            dst.insert("obfs-opts".into(), Value::Object(opts));
            if let Some(fp) = &stls.tls.client_fingerprint {
                dst.insert("client-fingerprint".into(), Value::String(fp.clone()));
            }
        }
        "vmess" | "vless" | "trojan" | "anytls" => {
            if has_tls_layer {
                diags.push(
                    join_key(proxy_path, "tls"),
                    ErrorCode::Conflict,
                    format!(
                        "{kind} outbound with tls.enabled: true cannot also detour through shadowtls in Concord"
                    ),
                );
                return;
            }
            let ctx = match kind {
                "vmess" | "vless" => TlsContext::VlessVmess,
                "trojan" => TlsContext::Trojan,
                _ => TlsContext::AnyTls,
            };
            let mut folded_tls = stls.tls.clone();
            folded_tls.enabled = true;
            if folded_tls.server_name.as_deref().is_none_or(str::is_empty) {
                folded_tls.server_name = Some(host);
            }
            apply_tls_to_map(&folded_tls, ctx, dst);
            let mut stls_opts = Map::new();
            stls_opts.insert("version".into(), Value::from(stls.version));
            if !stls.password.is_empty() {
                stls_opts.insert("password".into(), Value::String(stls.password.clone()));
            }
            dst.insert("shadow-tls-opts".into(), Value::Object(stls_opts));
        }
        _ => {}
    }
}

fn register_outbound(
    registry: &mut OutboundRegistry,
    index: usize,
    path: &str,
    tag: &str,
    concord_name: &str,
    kind: &str,
) {
    registry
        .concord_to_path
        .insert(concord_name.to_owned(), path.to_owned());
    registry.by_tag.insert(
        tag.to_owned(),
        OutboundEntry {
            index,
            path: path.to_owned(),
            tag: tag.to_owned(),
            concord_name: concord_name.to_owned(),
            kind: kind.to_owned(),
        },
    );
}

fn parse_dialer(
    cur: &mut ObjectCursor<'_>,
    default_udp: bool,
    parse_network: bool,
    diags: &mut Diagnostics,
) -> DialerOpts {
    let detour = cur.opt_str("detour", diags).filter(|s| !s.is_empty());
    let interface_name = cur
        .opt_str("bind_interface", diags)
        .filter(|s| !s.is_empty());
    let routing_mark = cur.opt_routing_mark("routing_mark", diags);
    let tfo = cur.opt_bool("tcp_fast_open", diags).unwrap_or(false);
    let mptcp = cur.opt_bool("tcp_multi_path", diags).unwrap_or(false);
    let domain_strategy = cur.opt_str("domain_strategy", diags);
    let ip_version = match domain_strategy.as_deref() {
        None | Some("") => None,
        Some("ipv4_only") => Some("ipv4".to_owned()),
        Some("ipv6_only") => Some("ipv6".to_owned()),
        Some("prefer_ipv4") => Some("ipv4-prefer".to_owned()),
        Some("prefer_ipv6") => Some("ipv6-prefer".to_owned()),
        Some(other) => {
            diags.push(
                cur.child_path("domain_strategy"),
                ErrorCode::InvalidValue,
                format!(
                    "invalid domain_strategy \"{other}\"; supported: ipv4_only, ipv6_only, prefer_ipv4, prefer_ipv6"
                ),
            );
            None
        }
    };

    let domain_resolver = cur.take_raw("domain_resolver").and_then(|val| {
        let p = cur.child_path("domain_resolver");
        parse_domain_resolver_value(val, &p, diags)
    });

    let (udp, network_set) = if parse_network {
        let network = cur.opt_str("network", diags);
        let u = match network.as_deref() {
            None | Some("") => default_udp,
            Some("tcp") => false,
            Some("udp") => {
                diags.push(
                    cur.child_path("network"),
                    ErrorCode::UnsupportedValue,
                    "network: \"udp\"-only cannot disable TCP in Concord; omit network or use \"tcp\"",
                );
                true
            }
            Some(other) => {
                diags.push(
                    cur.child_path("network"),
                    ErrorCode::InvalidValue,
                    format!("invalid network \"{other}\"; supported: \"tcp\" or omitted (tcp+udp)"),
                );
                default_udp
            }
        };
        (u, network.is_some())
    } else {
        (default_udp, false)
    };

    let has_any_custom = detour.is_some()
        || interface_name.is_some()
        || routing_mark.is_some()
        || tfo
        || mptcp
        || ip_version.is_some()
        || domain_resolver.is_some()
        || network_set;

    DialerOpts {
        detour,
        interface_name,
        routing_mark,
        tfo,
        mptcp,
        ip_version,
        udp,
        domain_resolver,
        has_any_custom,
    }
}

fn apply_dialer(dialer: &DialerOpts, dst: &mut Map<String, Value>) {
    if let Some(d) = &dialer.detour {
        dst.insert("dialer-proxy".into(), Value::String(d.clone()));
    }
    if let Some(iface) = &dialer.interface_name {
        dst.insert("interface-name".into(), Value::String(iface.clone()));
    }
    if let Some(mark) = dialer.routing_mark {
        dst.insert("routing-mark".into(), Value::from(mark));
    }
    if dialer.tfo {
        dst.insert("tfo".into(), Value::Bool(true));
    }
    if dialer.mptcp {
        dst.insert("mptcp".into(), Value::Bool(true));
    }
    if let Some(ipv) = &dialer.ip_version {
        dst.insert("ip-version".into(), Value::String(ipv.clone()));
    }
    dst.insert("udp".into(), Value::Bool(dialer.udp));
}

fn parse_packet_encoding(cur: &mut ObjectCursor<'_>, diags: &mut Diagnostics) -> Option<String> {
    let pe = cur.opt_str("packet_encoding", diags)?;
    match pe.as_str() {
        "" | "xudp" | "packetaddr" => Some(pe),
        other => {
            diags.push(
                cur.child_path("packet_encoding"),
                ErrorCode::UnsupportedValue,
                format!(
                    "unsupported packet_encoding \"{other}\"; supported: \"\", \"xudp\", \"packetaddr\""
                ),
            );
            None
        }
    }
}

fn parse_duration_or_u32_secs(
    cur: &mut ObjectCursor<'_>,
    key: &str,
    diags: &mut Diagnostics,
) -> Option<u32> {
    let raw = cur.take_raw(key)?;
    let path = cur.child_path(key);
    match raw {
        Value::Null => None,
        Value::Number(n) => {
            if let Some(v) = n.as_u64()
                && let Ok(u) = u32::try_from(v)
            {
                Some(u)
            } else {
                diags.push(
                    path,
                    ErrorCode::InvalidValue,
                    format!("{key} must be a non-negative 32-bit integer or duration string"),
                );
                None
            }
        }
        Value::String(s) => {
            if s.is_empty() {
                None
            } else if let Ok(v) = s.trim().parse::<u32>() {
                Some(v)
            } else {
                match parse_duration_secs(s) {
                    Ok(secs) => match u32::try_from(secs) {
                        Ok(u) => Some(u),
                        Err(_) => {
                            diags.push(
                                path,
                                ErrorCode::InvalidValue,
                                format!("{key} overflows u32"),
                            );
                            None
                        }
                    },
                    Err(msg) => {
                        diags.push(path, ErrorCode::InvalidValue, msg);
                        None
                    }
                }
            }
        }
        _ => {
            diags.push(
                path,
                ErrorCode::InvalidValue,
                format!("{key} must be a duration string or integer seconds"),
            );
            None
        }
    }
}

fn parse_duration_or_u64_secs(
    cur: &mut ObjectCursor<'_>,
    key: &str,
    diags: &mut Diagnostics,
) -> Option<u64> {
    let raw = cur.take_raw(key)?;
    let path = cur.child_path(key);
    match raw {
        Value::Null => None,
        Value::Number(n) => {
            if let Some(v) = n.as_u64() {
                Some(v)
            } else {
                diags.push(
                    path,
                    ErrorCode::InvalidValue,
                    format!("{key} must be a non-negative integer or duration string"),
                );
                None
            }
        }
        Value::String(s) => {
            if s.is_empty() {
                None
            } else if let Ok(v) = s.trim().parse::<u64>() {
                Some(v)
            } else {
                match parse_duration_secs(s) {
                    Ok(secs) => Some(secs),
                    Err(msg) => {
                        diags.push(path, ErrorCode::InvalidValue, msg);
                        None
                    }
                }
            }
        }
        _ => {
            diags.push(
                path,
                ErrorCode::InvalidValue,
                format!("{key} must be a duration string or integer seconds"),
            );
            None
        }
    }
}

fn parse_vless(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.opt_str("server", diags).filter(|s| !s.is_empty());
    let port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let uuid = cur.req_str("uuid", diags);
    if let Some(u) = &uuid
        && let Err(msg) = validate_uuid(u)
    {
        diags.push(join_key(path, "uuid"), ErrorCode::InvalidValue, msg);
    }

    let flow = cur.opt_str("flow", diags).unwrap_or_default();
    if !matches!(
        flow.as_str(),
        "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
    ) {
        diags.push(
            join_key(path, "flow"),
            ErrorCode::UnsupportedValue,
            format!(
                "unsupported VLESS flow \"{flow}\"; supported: \"\", \"xtls-rprx-vision\", \"xtls-rprx-vision-udp443\""
            ),
        );
    }

    let raw_enc = cur.opt_str("encryption", diags).unwrap_or_default();
    let encryption = if raw_enc.is_empty() || raw_enc == "none" {
        String::new()
    } else {
        raw_enc
    };

    let packet_encoding = parse_packet_encoding(&mut cur, diags);
    let tls = cur
        .opt_object("tls", diags)
        .map(|c| parse_tls(c, TlsContext::VlessVmess, base_dir, diags))
        .unwrap_or_default();
    let transport = cur
        .opt_object("transport", diags)
        .and_then(|c| parse_transport(c, tls.enabled, false, base_dir, diags));
    let mux: Option<ParsedMultiplex> = cur
        .opt_object("multiplex", diags)
        .map(|c| parse_multiplex(c, diags));
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    // Vision conflict checks
    if !flow.is_empty() {
        if !tls.enabled && encryption.is_empty() && dialer.detour.is_none() {
            diags.push(
                join_key(path, "flow"),
                ErrorCode::Conflict,
                "VLESS Vision flow requires tls.enabled: true or non-empty VLESS encryption",
            );
        }
        if transport.is_some() {
            diags.push(
                join_key(path, "transport"),
                ErrorCode::Conflict,
                "VLESS Vision flow cannot be combined with a non-TCP transport",
            );
        }
        if mux.as_ref().is_some_and(|m| m.enabled) {
            diags.push(
                join_key(path, "multiplex"),
                ErrorCode::Conflict,
                "VLESS Vision flow cannot be combined with multiplex",
            );
        }
    }

    let uuid = uuid?;

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("vless".into()));
    if let Some(s) = &server {
        p.insert("server".into(), Value::String(s.clone()));
    }
    if let Some(pt) = port {
        p.insert("port".into(), Value::from(pt));
    }
    p.insert("uuid".into(), Value::String(uuid));
    if !flow.is_empty() {
        p.insert("flow".into(), Value::String(flow));
    }
    if !encryption.is_empty() {
        p.insert("encryption".into(), Value::String(encryption));
    }
    if let Some(pe) = packet_encoding
        && !pe.is_empty()
    {
        p.insert("packet-encoding".into(), Value::String(pe));
    }
    apply_tls_to_map(&tls, TlsContext::VlessVmess, &mut p);
    if let Some(tr) = transport {
        p.insert("network".into(), Value::String(tr.network));
        p.insert(tr.opts_key, Value::Object(tr.opts));
    }
    if let Some(m) = mux
        && m.enabled
    {
        p.insert("smux".into(), Value::Object(m.map));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "vless".to_owned(),
        server,
        server_port: port,
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_vmess(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.opt_str("server", diags).filter(|s| !s.is_empty());
    let port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let uuid = cur.req_str("uuid", diags);
    if let Some(u) = &uuid
        && let Err(msg) = validate_uuid(u)
    {
        diags.push(join_key(path, "uuid"), ErrorCode::InvalidValue, msg);
    }

    let security = cur
        .opt_str("security", diags)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_owned());
    let sec_lower = security.to_ascii_lowercase();
    if !VMESS_CIPHERS.contains(&sec_lower.as_str()) {
        diags.push(
            join_key(path, "security"),
            ErrorCode::UnsupportedValue,
            format!(
                "unsupported VMess security cipher \"{security}\"; supported: {}",
                VMESS_CIPHERS.join(", ")
            ),
        );
    }
    let alter_id = cur.opt_u32("alter_id", diags).unwrap_or(0);
    let global_padding = cur.opt_bool("global_padding", diags).unwrap_or(false);
    let authenticated_length = cur.opt_bool("authenticated_length", diags).unwrap_or(false);
    let packet_encoding = parse_packet_encoding(&mut cur, diags);
    let tls = cur
        .opt_object("tls", diags)
        .map(|c| parse_tls(c, TlsContext::VlessVmess, base_dir, diags))
        .unwrap_or_default();
    let transport = cur
        .opt_object("transport", diags)
        .and_then(|c| parse_transport(c, tls.enabled, false, base_dir, diags));
    let mux = cur
        .opt_object("multiplex", diags)
        .map(|c| parse_multiplex(c, diags));
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let uuid = uuid?;

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("vmess".into()));
    if let Some(s) = &server {
        p.insert("server".into(), Value::String(s.clone()));
    }
    if let Some(pt) = port {
        p.insert("port".into(), Value::from(pt));
    }
    p.insert("uuid".into(), Value::String(uuid));
    p.insert("cipher".into(), Value::String(sec_lower));
    p.insert("alterId".into(), Value::from(alter_id));
    if global_padding {
        p.insert("global-padding".into(), Value::Bool(true));
    }
    if authenticated_length {
        p.insert("authenticated-length".into(), Value::Bool(true));
    }
    if let Some(pe) = packet_encoding
        && !pe.is_empty()
    {
        p.insert("packet-encoding".into(), Value::String(pe));
    }
    apply_tls_to_map(&tls, TlsContext::VlessVmess, &mut p);
    if let Some(tr) = transport {
        p.insert("network".into(), Value::String(tr.network));
        p.insert(tr.opts_key, Value::Object(tr.opts));
    }
    if let Some(m) = mux
        && m.enabled
    {
        p.insert("smux".into(), Value::Object(m.map));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "vmess".to_owned(),
        server,
        server_port: port,
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_trojan(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.opt_str("server", diags).filter(|s| !s.is_empty());
    let port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let password = cur.req_str("password", diags);

    let tls = cur
        .opt_object("tls", diags)
        .map(|c| parse_tls(c, TlsContext::Trojan, base_dir, diags))
        .unwrap_or_default();
    let transport = cur
        .opt_object("transport", diags)
        .and_then(|c| parse_transport(c, tls.enabled, true, base_dir, diags));
    let mux = cur
        .opt_object("multiplex", diags)
        .map(|c| parse_multiplex(c, diags));
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let password = password?;

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("trojan".into()));
    if let Some(s) = &server {
        p.insert("server".into(), Value::String(s.clone()));
    }
    if let Some(pt) = port {
        p.insert("port".into(), Value::from(pt));
    }
    p.insert("password".into(), Value::String(password));
    if tls.enabled {
        apply_tls_to_map(&tls, TlsContext::Trojan, &mut p);
    }
    if let Some(tr) = transport {
        p.insert("network".into(), Value::String(tr.network));
        p.insert(tr.opts_key, Value::Object(tr.opts));
    }
    if let Some(m) = mux
        && m.enabled
    {
        p.insert("smux".into(), Value::Object(m.map));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "trojan".to_owned(),
        server,
        server_port: port,
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: true,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_shadowsocks(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.opt_str("server", diags).filter(|s| !s.is_empty());
    let port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let method = cur.req_str("method", diags);
    let password = cur.req_str("password", diags);

    let plugin = cur.opt_str("plugin", diags).unwrap_or_default();
    let plugin_opts_str = cur.opt_str("plugin_opts", diags).unwrap_or_default();

    let (mapped_plugin, mapped_plugin_opts) = if plugin.is_empty() {
        if !plugin_opts_str.is_empty() {
            diags.push(
                join_key(path, "plugin_opts"),
                ErrorCode::Conflict,
                "plugin_opts set without plugin",
            );
        }
        (None, None)
    } else {
        match plugin.as_str() {
            "obfs-local" | "obfs" => {
                let mut opts = Map::new();
                for part in plugin_opts_str.split(';').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = part.split_once('=') {
                        match k.trim() {
                            "obfs" | "mode" => {
                                opts.insert("mode".into(), Value::String(v.trim().to_owned()));
                            }
                            "obfs-host" | "host" => {
                                opts.insert("host".into(), Value::String(v.trim().to_owned()));
                            }
                            other => {
                                diags.push(
                                    join_key(path, "plugin_opts"),
                                    ErrorCode::UnsupportedValue,
                                    format!("unsupported obfs plugin_opts key \"{other}\""),
                                );
                            }
                        }
                    } else {
                        diags.push(
                            join_key(path, "plugin_opts"),
                            ErrorCode::InvalidValue,
                            format!("invalid plugin_opts entry \"{part}\""),
                        );
                    }
                }
                (Some("obfs".to_owned()), Some(opts))
            }
            "v2ray-plugin" => {
                // Hardening F2: strict allowlist of Concord V2rayPlugin keys
                let mut opts = Map::new();
                for part in plugin_opts_str.split(';').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = part.split_once('=') {
                        let k = k.trim();
                        let v = v.trim();
                        match k {
                            "mode" | "host" | "path" | "fingerprint" | "certificate"
                            | "private-key" | "name-cert-verify" => {
                                opts.insert(k.to_owned(), Value::String(v.to_owned()));
                            }
                            "tls"
                            | "mux"
                            | "skip-cert-verify"
                            | "v2ray-http-upgrade"
                            | "v2ray-http-upgrade-fast-open" => {
                                if v.eq_ignore_ascii_case("true") || v == "1" {
                                    opts.insert(k.to_owned(), Value::Bool(true));
                                } else if v.eq_ignore_ascii_case("false") || v == "0" {
                                    opts.insert(k.to_owned(), Value::Bool(false));
                                } else {
                                    diags.push(
                                        join_key(path, "plugin_opts"),
                                        ErrorCode::InvalidValue,
                                        format!(
                                            "invalid boolean value \"{v}\" for v2ray-plugin key \"{k}\""
                                        ),
                                    );
                                }
                            }
                            other => {
                                diags.push(
                                    join_key(path, "plugin_opts"),
                                    ErrorCode::UnsupportedValue,
                                    format!("unsupported v2ray-plugin plugin_opts key \"{other}\""),
                                );
                            }
                        }
                    } else {
                        match part.trim() {
                            "tls"
                            | "mux"
                            | "skip-cert-verify"
                            | "v2ray-http-upgrade"
                            | "v2ray-http-upgrade-fast-open" => {
                                opts.insert(part.trim().to_owned(), Value::Bool(true));
                            }
                            other => {
                                diags.push(
                                    join_key(path, "plugin_opts"),
                                    ErrorCode::UnsupportedValue,
                                    format!(
                                        "unsupported v2ray-plugin plugin_opts flag \"{other}\""
                                    ),
                                );
                            }
                        }
                    }
                }
                if !opts.contains_key("mode") {
                    opts.insert("mode".into(), Value::String("websocket".into()));
                }
                (Some("v2ray-plugin".to_owned()), Some(opts))
            }
            other => {
                diags.push(
                    join_key(path, "plugin"),
                    ErrorCode::UnsupportedValue,
                    format!(
                        "unsupported shadowsocks plugin \"{other}\"; supported: obfs-local, v2ray-plugin"
                    ),
                );
                (None, None)
            }
        }
    };

    let mut uot_enabled = false;
    let mut uot_version: Option<u32> = None;
    if let Some(raw_uot) = cur.take_raw("udp_over_tcp") {
        let uot_path = join_key(path, "udp_over_tcp");
        match raw_uot {
            Value::Null => {}
            Value::Bool(b) => uot_enabled = *b,
            Value::Object(map) => {
                let mut uc = ObjectCursor::new(map, &uot_path);
                uot_enabled = uc.opt_bool("enabled", diags).unwrap_or(false);
                uot_version = uc.opt_u32("version", diags);
                uc.finish(diags);
            }
            _ => diags.push(
                uot_path,
                ErrorCode::InvalidValue,
                "udp_over_tcp must be a boolean or object { enabled, version }",
            ),
        }
    }

    let mux = cur
        .opt_object("multiplex", diags)
        .map(|c| parse_multiplex(c, diags));
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let (Some(method), Some(password)) = (method, password) else {
        return None;
    };

    let has_plugin = mapped_plugin.is_some();
    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("ss".into()));
    if let Some(s) = &server {
        p.insert("server".into(), Value::String(s.clone()));
    }
    if let Some(pt) = port {
        p.insert("port".into(), Value::from(pt));
    }
    p.insert("cipher".into(), Value::String(method));
    p.insert("password".into(), Value::String(password));
    if let Some(pl) = mapped_plugin {
        p.insert("plugin".into(), Value::String(pl));
        if let Some(po) = mapped_plugin_opts {
            p.insert("plugin-opts".into(), Value::Object(po));
        }
    }
    if uot_enabled {
        p.insert("udp-over-tcp".into(), Value::Bool(true));
        if let Some(ver) = uot_version {
            p.insert("udp-over-tcp-version".into(), Value::from(ver));
        }
    }
    if let Some(m) = mux
        && m.enabled
    {
        p.insert("smux".into(), Value::Object(m.map));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "shadowsocks".to_owned(),
        server,
        server_port: port,
        has_tls_layer: false,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: has_plugin,
        dialer,
        map: p,
    })
}

fn parse_hysteria2(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags);
    let server_port = cur.opt_u16("server_port", diags);
    let server_ports = cur.opt_listable_str("server_ports", diags);
    if server_port.unwrap_or(0) == 0 && server_ports.as_ref().is_none_or(Vec::is_empty) {
        diags.push(
            join_key(path, "server_port"),
            ErrorCode::MissingRequiredField,
            "hysteria2 requires either server_port or server_ports",
        );
    }

    let mut translated_ports = Vec::new();
    if let Some(list) = &server_ports {
        for (i, entry) in list.iter().enumerate() {
            match parse_singbox_port_range(entry) {
                Ok((s, e)) => translated_ports.push(format!("{s}-{e}")),
                Err(msg) => diags.push(
                    join_index(&join_key(path, "server_ports"), i),
                    ErrorCode::InvalidValue,
                    msg,
                ),
            }
        }
    }

    let hop_interval = match cur.opt_str("hop_interval", diags) {
        Some(s) if !s.is_empty() => match parse_duration_secs(&s) {
            Ok(secs) if secs > 0 => Some(secs.to_string()),
            Ok(_) => {
                diags.push(
                    join_key(path, "hop_interval"),
                    ErrorCode::InvalidValue,
                    "hop_interval must be >= 1s",
                );
                None
            }
            Err(msg) => {
                diags.push(join_key(path, "hop_interval"), ErrorCode::InvalidValue, msg);
                None
            }
        },
        _ => None,
    };

    let up_mbps = cur.opt_u32("up_mbps", diags);
    let down_mbps = cur.opt_u32("down_mbps", diags);
    let password = cur.req_str("password", diags);

    let mut obfs_type = None;
    let mut obfs_pass = None;
    if let Some(mut obfs) = cur.opt_object("obfs", diags) {
        let otype = obfs.req_str("type", diags);
        let opass = obfs.req_str("password", diags);
        obfs.finish(diags);
        if let Some(t) = otype {
            if t != "salamander" {
                diags.push(
                    join_key(&join_key(path, "obfs"), "type"),
                    ErrorCode::UnsupportedValue,
                    format!("unsupported hysteria2 obfs type \"{t}\"; supported: \"salamander\""),
                );
            } else {
                obfs_type = Some(t);
                obfs_pass = opass;
            }
        }
    }

    let tls = match cur.opt_object("tls", diags) {
        Some(c) => parse_tls(c, TlsContext::Hysteria2, base_dir, diags),
        None => {
            diags.push(
                join_key(path, "tls"),
                ErrorCode::EngineUnsupported,
                "hysteria2 outbound requires tls.enabled: true in Concord",
            );
            ParsedTls::default()
        }
    };

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on hysteria2 outbounds",
        diags,
    );
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let (Some(server), Some(password)) = (server, password) else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("hysteria2".into()));
    p.insert("server".into(), Value::String(server.clone()));
    if let Some(port) = server_port
        && port > 0
    {
        p.insert("port".into(), Value::from(port));
    }
    if !translated_ports.is_empty() {
        p.insert("ports".into(), Value::String(translated_ports.join(",")));
    }
    if let Some(hi) = hop_interval {
        p.insert("hop-interval".into(), Value::String(hi));
    }
    if let Some(up) = up_mbps {
        p.insert("up".into(), Value::String(format!("{up} Mbps")));
    }
    if let Some(down) = down_mbps {
        p.insert("down".into(), Value::String(format!("{down} Mbps")));
    }
    p.insert("password".into(), Value::String(password));
    if let (Some(ot), Some(op)) = (obfs_type, obfs_pass) {
        p.insert("obfs".into(), Value::String(ot));
        p.insert("obfs-password".into(), Value::String(op));
    }
    apply_tls_to_map(&tls, TlsContext::Hysteria2, &mut p);

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "hysteria2".to_owned(),
        server: Some(server),
        server_port,
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: true,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_tuic(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags);
    let port = cur.req_port("server_port", diags);
    let uuid = cur.req_str("uuid", diags);
    if let Some(u) = &uuid
        && let Err(msg) = validate_uuid(u)
    {
        diags.push(join_key(path, "uuid"), ErrorCode::InvalidValue, msg);
    }
    let password = cur.req_str("password", diags);

    let cc = cur.opt_str("congestion_control", diags);
    if let Some(c) = &cc
        && !matches!(c.as_str(), "cubic" | "new_reno" | "bbr")
    {
        diags.push(
            join_key(path, "congestion_control"),
            ErrorCode::UnsupportedValue,
            format!("unsupported tuic congestion_control \"{c}\"; supported: cubic, new_reno, bbr"),
        );
    }

    let udp_relay_mode = cur.opt_str("udp_relay_mode", diags);
    if let Some(m) = &udp_relay_mode
        && !matches!(m.as_str(), "native" | "quic")
    {
        diags.push(
            join_key(path, "udp_relay_mode"),
            ErrorCode::UnsupportedValue,
            format!("unsupported tuic udp_relay_mode \"{m}\"; supported: native, quic"),
        );
    }

    let udp_over_stream = cur.opt_bool("udp_over_stream", diags).unwrap_or(false);
    let zero_rtt = cur.opt_bool("zero_rtt_handshake", diags).unwrap_or(false);
    let heartbeat_ms = match cur.opt_str("heartbeat", diags) {
        Some(s) if !s.is_empty() => match parse_duration_ms(&s) {
            Ok(ms) if ms > 0 => Some(ms),
            Ok(_) => {
                diags.push(
                    join_key(path, "heartbeat"),
                    ErrorCode::InvalidValue,
                    "heartbeat must be > 0",
                );
                None
            }
            Err(msg) => {
                diags.push(join_key(path, "heartbeat"), ErrorCode::InvalidValue, msg);
                None
            }
        },
        _ => None,
    };

    let tls = match cur.opt_object("tls", diags) {
        Some(c) => parse_tls(c, TlsContext::Tuic, base_dir, diags),
        None => {
            diags.push(
                join_key(path, "tls"),
                ErrorCode::EngineUnsupported,
                "tuic outbound requires tls.enabled: true in Concord",
            );
            ParsedTls::default()
        }
    };

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on tuic outbounds",
        diags,
    );
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let (Some(server), Some(port), Some(uuid), Some(password)) = (server, port, uuid, password)
    else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("tuic".into()));
    p.insert("server".into(), Value::String(server.clone()));
    p.insert("port".into(), Value::from(port));
    p.insert("uuid".into(), Value::String(uuid));
    p.insert("password".into(), Value::String(password));
    if let Some(c) = cc {
        p.insert("congestion-controller".into(), Value::String(c));
    }
    if let Some(m) = udp_relay_mode {
        p.insert("udp-relay-mode".into(), Value::String(m));
    }
    if udp_over_stream {
        p.insert("udp-over-stream".into(), Value::Bool(true));
    }
    if zero_rtt {
        p.insert("reduce-rtt".into(), Value::Bool(true));
        p.insert("fast-open".into(), Value::Bool(true));
    }
    if let Some(ms) = heartbeat_ms {
        p.insert("heartbeat-interval".into(), Value::from(ms));
    }
    apply_tls_to_map(&tls, TlsContext::Tuic, &mut p);

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "tuic".to_owned(),
        server: Some(server),
        server_port: Some(port),
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: true,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_wg_reserved(cur: &mut ObjectCursor<'_>, diags: &mut Diagnostics) -> Option<Vec<Value>> {
    let val = cur.take_raw("reserved")?;
    let r_path = cur.child_path("reserved");
    match val {
        Value::Null => None,
        Value::Array(arr) => {
            if arr.len() != 3 {
                diags.push(
                    r_path,
                    ErrorCode::InvalidValue,
                    "wireguard reserved byte array must have exactly 3 elements",
                );
                return None;
            }
            let mut out = Vec::with_capacity(3);
            for (i, item) in arr.iter().enumerate() {
                match item.as_u64().and_then(|v| u8::try_from(v).ok()) {
                    Some(b) => out.push(Value::from(b)),
                    None => {
                        diags.push(
                            join_index(&r_path, i),
                            ErrorCode::InvalidValue,
                            "expected an integer in 0..=255",
                        );
                        return None;
                    }
                }
            }
            Some(out)
        }
        Value::String(s) => match STANDARD.decode(s.trim().as_bytes()) {
            Ok(bytes) if bytes.len() == 3 => Some(bytes.into_iter().map(Value::from).collect()),
            _ => {
                diags.push(
                    r_path,
                    ErrorCode::InvalidValue,
                    "wireguard reserved base64 must decode to exactly 3 bytes",
                );
                None
            }
        },
        _ => {
            diags.push(
                r_path,
                ErrorCode::InvalidValue,
                "wireguard reserved must be [u8; 3] or 3-byte base64 string",
            );
            None
        }
    }
}

fn parse_cidr_pair(
    addrs: &[String],
    field_path: &str,
    diags: &mut Diagnostics,
) -> (Option<String>, Option<String>) {
    let mut ipv4: Option<String> = None;
    let mut ipv6: Option<String> = None;
    let mut v4_overflow = false;
    let mut v6_overflow = false;
    for (i, a) in addrs.iter().enumerate() {
        match validate_cidr(a) {
            Ok(cidr) if cidr.is_ipv4() => {
                if ipv4.is_none() {
                    ipv4 = Some(a.clone());
                } else if !v4_overflow {
                    v4_overflow = true;
                    diags.push(
                        field_path,
                        ErrorCode::EngineUnsupported,
                        "Concord supports at most one IPv4 CIDR in address/local_address",
                    );
                }
            }
            Ok(_) => {
                if ipv6.is_none() {
                    ipv6 = Some(a.clone());
                } else if !v6_overflow {
                    v6_overflow = true;
                    diags.push(
                        field_path,
                        ErrorCode::EngineUnsupported,
                        "Concord supports at most one IPv6 CIDR in address/local_address",
                    );
                }
            }
            Err(msg) => {
                diags.push(join_index(field_path, i), ErrorCode::InvalidValue, msg);
            }
        }
    }
    (ipv4, ipv6)
}

fn parse_wireguard(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    is_endpoint: bool,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let private_key = cur.req_str("private_key", diags);

    let local_address = cur.opt_listable_str("local_address", diags);
    let address = cur.opt_listable_str("address", diags);
    let addr_key = if address.is_some() {
        "address"
    } else {
        "local_address"
    };
    let addrs = match (local_address, address) {
        (Some(_), Some(_)) => {
            diags.push(
                join_key(path, "address"),
                ErrorCode::Conflict,
                "wireguard cannot specify both local_address and address",
            );
            Vec::new()
        }
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => {
            diags.push(
                join_key(
                    path,
                    if is_endpoint {
                        "address"
                    } else {
                        "local_address"
                    },
                ),
                ErrorCode::MissingRequiredField,
                "wireguard requires local_address (or address)",
            );
            Vec::new()
        }
    };

    let (ipv4, ipv6) = parse_cidr_pair(&addrs, &join_key(path, addr_key), diags);

    let server = cur.opt_str("server", diags).filter(|s| !s.is_empty());
    let server_port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let peer_public_key = cur
        .opt_str("peer_public_key", diags)
        .filter(|s| !s.is_empty());
    let pre_shared_key = cur
        .opt_str("pre_shared_key", diags)
        .filter(|s| !s.is_empty());
    let reserved = parse_wg_reserved(&mut cur, diags);
    let mtu = cur.opt_u32("mtu", diags);

    cur.reject_if_true(
        "system_interface",
        ErrorCode::UnsupportedValue,
        "wireguard.system_interface: true is not supported in Concord",
        diags,
    );
    if is_endpoint {
        cur.reject_if_true(
            "system",
            ErrorCode::UnsupportedValue,
            "wireguard endpoint system: true is not supported in Concord",
            diags,
        );
        if let Some(lp) = cur.opt_u16("listen_port", diags)
            && lp > 0
        {
            diags.push(
                join_key(path, "listen_port"),
                ErrorCode::UnsupportedField,
                "wireguard endpoint non-zero listen_port is not supported in Concord",
            );
        }
    }
    cur.reject_unsupported(
        "interface_name",
        "wireguard.interface_name (system interface) is not supported in Concord",
        diags,
    );
    cur.reject_unsupported("gso", "wireguard.gso is not supported in Concord", diags);
    cur.reject_unsupported(
        "workers",
        "wireguard.workers is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on wireguard outbounds",
        diags,
    );

    let mut peers_out = Vec::new();
    let mut keepalive: Option<u32> = None;
    let mut first_peer_server: Option<String> = None;
    if let Some(peers_arr) = cur.opt_array("peers", diags) {
        let peers_path = join_key(path, "peers");
        for (pi, item) in peers_arr.iter().enumerate() {
            let p_path = join_index(&peers_path, pi);
            let Some(pmap) = item.as_object() else {
                diags.push(&p_path, ErrorCode::InvalidValue, "peer must be an object");
                continue;
            };
            let mut pc = ObjectCursor::new(pmap, &p_path);
            let ps_server = pc.opt_str("server", diags).filter(|s| !s.is_empty());
            let ps_address = pc.opt_str("address", diags).filter(|s| !s.is_empty());
            let ps = match (ps_server, ps_address) {
                (Some(_), Some(_)) => {
                    diags.push(
                        join_key(&p_path, "address"),
                        ErrorCode::Conflict,
                        "wireguard peer cannot specify both server and address",
                    );
                    None
                }
                (Some(s), None) | (None, Some(s)) => Some(s),
                (None, None) => {
                    diags.push(
                        join_key(&p_path, if is_endpoint { "address" } else { "server" }),
                        ErrorCode::MissingRequiredField,
                        "wireguard peer requires server (or address)",
                    );
                    None
                }
            };

            let pp_server_port = pc.opt_u16("server_port", diags).filter(|&p| p > 0);
            let pp_port = pc.opt_u16("port", diags).filter(|&p| p > 0);
            let pp = match (pp_server_port, pp_port) {
                (Some(_), Some(_)) => {
                    diags.push(
                        join_key(&p_path, "port"),
                        ErrorCode::Conflict,
                        "wireguard peer cannot specify both server_port and port",
                    );
                    None
                }
                (Some(p), None) | (None, Some(p)) => Some(p),
                (None, None) => {
                    diags.push(
                        join_key(&p_path, if is_endpoint { "port" } else { "server_port" }),
                        ErrorCode::MissingRequiredField,
                        "wireguard peer requires server_port (or port)",
                    );
                    None
                }
            };

            let ppk = pc.req_str("public_key", diags);
            let psk = pc.opt_str("pre_shared_key", diags);
            let allowed = pc
                .opt_listable_str("allowed_ips", diags)
                .unwrap_or_else(|| vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]);
            for (ai, cidr) in allowed.iter().enumerate() {
                if let Err(msg) = validate_cidr(cidr) {
                    diags.push(
                        join_index(&join_key(&p_path, "allowed_ips"), ai),
                        ErrorCode::InvalidValue,
                        msg,
                    );
                }
            }
            let pres = parse_wg_reserved(&mut pc, diags);
            if let Some(ka) = pc.opt_u32("persistent_keepalive_interval", diags)
                && ka > 0
                && keepalive.is_none()
            {
                keepalive = Some(ka);
            }
            pc.finish(diags);

            if let (Some(ps), Some(pp), Some(ppk)) = (ps, pp, ppk) {
                if first_peer_server.is_none() {
                    first_peer_server = Some(ps.clone());
                }
                let mut pm = Map::new();
                pm.insert("server".into(), Value::String(ps));
                pm.insert("port".into(), Value::from(pp));
                pm.insert("public-key".into(), Value::String(ppk));
                if let Some(k) = psk
                    && !k.is_empty()
                {
                    pm.insert("pre-shared-key".into(), Value::String(k));
                }
                pm.insert(
                    "allowed-ips".into(),
                    Value::Array(allowed.into_iter().map(Value::String).collect()),
                );
                if let Some(r) = pres {
                    pm.insert("reserved".into(), Value::Array(r));
                }
                peers_out.push(Value::Object(pm));
            }
        }
    }

    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    // Hardening F7: forbid simultaneous peers[] and top-level peer fields
    let has_top_peer = server.is_some()
        || server_port.is_some()
        || peer_public_key.is_some()
        || pre_shared_key.is_some()
        || reserved.is_some();

    if !peers_out.is_empty() && has_top_peer {
        diags.push(
            join_key(path, "peers"),
            ErrorCode::Conflict,
            "wireguard cannot specify both peers[] and top-level peer fields (server/server_port/peer_public_key/pre_shared_key/reserved)",
        );
    } else if peers_out.is_empty()
        && (server.is_none() || server_port.is_none() || peer_public_key.is_none())
    {
        diags.push(
            path,
            ErrorCode::MissingRequiredField,
            "wireguard requires either peers[] or server + server_port + peer_public_key",
        );
    }

    let private_key = private_key?;

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("wireguard".into()));
    p.insert("private-key".into(), Value::String(private_key));
    if let Some(ip) = ipv4 {
        p.insert("ip".into(), Value::String(ip));
    }
    if let Some(ip6) = ipv6 {
        p.insert("ipv6".into(), Value::String(ip6));
    }
    if !peers_out.is_empty() {
        p.insert("peers".into(), Value::Array(peers_out));
    } else {
        if let Some(s) = &server {
            p.insert("server".into(), Value::String(s.clone()));
        }
        if let Some(port) = server_port {
            p.insert("port".into(), Value::from(port));
        }
        if let Some(pk) = peer_public_key {
            p.insert("public-key".into(), Value::String(pk));
        }
        if let Some(psk) = pre_shared_key {
            p.insert("pre-shared-key".into(), Value::String(psk));
        }
    }
    if let Some(r) = reserved {
        p.insert("reserved".into(), Value::Array(r));
    }
    if let Some(m) = mtu {
        p.insert("mtu".into(), Value::from(m));
    }
    if let Some(ka) = keepalive {
        p.insert("persistent-keepalive".into(), Value::from(ka));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "wireguard".to_owned(),
        server: server.or(first_peer_server),
        server_port,
        has_tls_layer: false,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_socks(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags);
    let port = cur.req_port("server_port", diags);

    if let Some(ver) = cur.opt_str("version", diags)
        && ver != "5"
    {
        diags.push(
            join_key(path, "version"),
            ErrorCode::UnsupportedValue,
            format!("unsupported SOCKS version \"{ver}\"; only SOCKS5 (\"5\") is supported"),
        );
    }

    let username = cur.opt_str("username", diags).unwrap_or_default();
    let password = cur.opt_str("password", diags).unwrap_or_default();

    if let Some(raw_uot) = cur.take_raw("udp_over_tcp") {
        let uot_path = join_key(path, "udp_over_tcp");
        let enabled = match raw_uot {
            Value::Null | Value::Bool(false) => false,
            Value::Bool(true) => true,
            Value::Object(map) => {
                let mut uc = ObjectCursor::new(map, &uot_path);
                let en = uc.opt_bool("enabled", diags).unwrap_or(false);
                let _ = uc.opt_u32("version", diags);
                uc.finish(diags);
                en
            }
            _ => {
                diags.push(
                    &uot_path,
                    ErrorCode::InvalidValue,
                    "udp_over_tcp must be a boolean or object",
                );
                false
            }
        };
        if enabled {
            diags.push(
                uot_path,
                ErrorCode::EngineUnsupported,
                "socks.udp_over_tcp: true is not supported by Concord socks5 outbound",
            );
        }
    }

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on socks outbounds",
        diags,
    );
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let (Some(server), Some(port)) = (server, port) else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("socks5".into()));
    p.insert("server".into(), Value::String(server.clone()));
    p.insert("port".into(), Value::from(port));
    if !username.is_empty() {
        p.insert("username".into(), Value::String(username));
    }
    if !password.is_empty() {
        p.insert("password".into(), Value::String(password));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "socks".to_owned(),
        server: Some(server),
        server_port: Some(port),
        has_tls_layer: false,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_http(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags);
    let port = cur.req_port("server_port", diags);
    let username = cur.opt_str("username", diags).unwrap_or_default();
    let password = cur.opt_str("password", diags).unwrap_or_default();
    let headers = cur.opt_string_map("headers", diags).unwrap_or_default();

    if let Some(hp) = cur.opt_str("path", diags)
        && !hp.is_empty()
    {
        diags.push(
            join_key(path, "path"),
            ErrorCode::UnsupportedField,
            "http outbound custom path is not supported in Concord",
        );
    }

    let tls = cur
        .opt_object("tls", diags)
        .map(|c| parse_tls(c, TlsContext::Http, base_dir, diags))
        .unwrap_or_default();
    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on http outbounds",
        diags,
    );
    let dialer = parse_dialer(&mut cur, false, true, diags);
    cur.finish(diags);

    let (Some(server), Some(port)) = (server, port) else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("http".into()));
    p.insert("server".into(), Value::String(server.clone()));
    p.insert("port".into(), Value::from(port));
    if !username.is_empty() {
        p.insert("username".into(), Value::String(username));
    }
    if !password.is_empty() {
        p.insert("password".into(), Value::String(password));
    }
    if !headers.is_empty() {
        p.insert("headers".into(), string_map_to_value(&headers));
    }
    apply_tls_to_map(&tls, TlsContext::Http, &mut p);

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "http".to_owned(),
        server: Some(server),
        server_port: Some(port),
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_anytls(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.opt_str("server", diags).filter(|s| !s.is_empty());
    let port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let password = cur.req_str("password", diags);
    let idle_check = parse_duration_or_u32_secs(&mut cur, "idle_session_check_interval", diags);
    let idle_timeout = parse_duration_or_u32_secs(&mut cur, "idle_session_timeout", diags);
    let min_idle = cur.opt_u32("min_idle_session", diags);
    let client_metadata = cur
        .opt_str("client_metadata", diags)
        .filter(|s| !s.is_empty());
    let disable_reuse = cur.opt_bool("disable_reuse", diags).unwrap_or(false);

    let tls = cur
        .opt_object("tls", diags)
        .map(|c| parse_tls(c, TlsContext::AnyTls, base_dir, diags))
        .unwrap_or_default();
    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on anytls outbounds",
        diags,
    );
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let password = password?;

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("anytls".into()));
    if let Some(s) = &server {
        p.insert("server".into(), Value::String(s.clone()));
    }
    if let Some(pt) = port {
        p.insert("port".into(), Value::from(pt));
    }
    p.insert("password".into(), Value::String(password));
    if let Some(v) = idle_check {
        p.insert("idle-session-check-interval".into(), Value::from(v));
    }
    if let Some(v) = idle_timeout {
        p.insert("idle-session-timeout".into(), Value::from(v));
    }
    if let Some(v) = min_idle {
        p.insert("min-idle-session".into(), Value::from(v));
    }
    if let Some(meta) = client_metadata {
        p.insert("client-metadata".into(), Value::String(meta));
    }
    if disable_reuse {
        p.insert("disable-reuse".into(), Value::Bool(true));
    }
    if tls.enabled {
        apply_tls_to_map(&tls, TlsContext::AnyTls, &mut p);
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "anytls".to_owned(),
        server,
        server_port: port,
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: true,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_naive(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags);
    let port = cur.req_port("server_port", diags);
    let username = cur.opt_str("username", diags).unwrap_or_default();
    let password = cur.opt_str("password", diags).unwrap_or_default();
    let quic = cur.opt_bool("quic", diags).unwrap_or(false);
    let qcc = cur
        .opt_str("quic_congestion_control", diags)
        .unwrap_or_default();
    if qcc == "bbr2" {
        diags.push(
            join_key(path, "quic_congestion_control"),
            ErrorCode::EngineUnsupported,
            "naive quic_congestion_control \"bbr2\" is not supported by Concord",
        );
    } else if !matches!(qcc.as_str(), "" | "bbr" | "cubic" | "reno") {
        diags.push(
            join_key(path, "quic_congestion_control"),
            ErrorCode::InvalidValue,
            format!("invalid naive quic_congestion_control \"{qcc}\"; supported: bbr, cubic, reno"),
        );
    }
    let insecure_concurrency = cur.opt_u32("insecure_concurrency", diags);
    let extra_headers = cur
        .opt_string_map("extra_headers", diags)
        .unwrap_or_default();

    let mut uot_enabled = false;
    let mut uot_version: Option<u32> = None;
    if let Some(raw_uot) = cur.take_raw("udp_over_tcp") {
        let uot_path = join_key(path, "udp_over_tcp");
        match raw_uot {
            Value::Null => {}
            Value::Bool(b) => uot_enabled = *b,
            Value::Object(map) => {
                let mut uc = ObjectCursor::new(map, &uot_path);
                uot_enabled = uc.opt_bool("enabled", diags).unwrap_or(false);
                uot_version = uc.opt_u32("version", diags);
                uc.finish(diags);
            }
            _ => diags.push(
                uot_path,
                ErrorCode::InvalidValue,
                "udp_over_tcp must be a boolean or object { enabled, version }",
            ),
        }
    }

    let stream_recv_win = cur.take_raw("stream_receive_window").and_then(|v| {
        if v.is_null() {
            None
        } else {
            match parse_size_bytes(v) {
                Ok(b) => Some(b),
                Err(msg) => {
                    diags.push(
                        join_key(path, "stream_receive_window"),
                        ErrorCode::InvalidValue,
                        msg,
                    );
                    None
                }
            }
        }
    });
    let quic_sess_win = cur.take_raw("quic_session_receive_window").and_then(|v| {
        if v.is_null() {
            None
        } else {
            match parse_size_bytes(v) {
                Ok(b) => Some(b),
                Err(msg) => {
                    diags.push(
                        join_key(path, "quic_session_receive_window"),
                        ErrorCode::InvalidValue,
                        msg,
                    );
                    None
                }
            }
        }
    });

    let tls = match cur.opt_object("tls", diags) {
        Some(c) => parse_tls(c, TlsContext::Naive, base_dir, diags),
        None => {
            diags.push(
                join_key(path, "tls"),
                ErrorCode::EngineUnsupported,
                "naive outbound requires tls.enabled: true in Concord",
            );
            ParsedTls::default()
        }
    };

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on naive outbounds",
        diags,
    );
    let mut dialer = parse_dialer(&mut cur, uot_enabled, true, diags);
    if uot_enabled {
        dialer.udp = true;
    }
    cur.finish(diags);

    let (Some(server), Some(port)) = (server, port) else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("naive".into()));
    p.insert("server".into(), Value::String(server.clone()));
    p.insert("port".into(), Value::from(port));
    if !username.is_empty() {
        p.insert("username".into(), Value::String(username));
    }
    if !password.is_empty() {
        p.insert("password".into(), Value::String(password));
    }
    if quic {
        p.insert("quic".into(), Value::Bool(true));
    }
    if !qcc.is_empty() {
        p.insert("quic-congestion-control".into(), Value::String(qcc));
    }
    if let Some(ic) = insecure_concurrency {
        p.insert("insecure-concurrency".into(), Value::from(ic));
    }
    if !extra_headers.is_empty() {
        p.insert("headers".into(), string_map_to_value(&extra_headers));
    }
    if uot_enabled {
        p.insert("udp-over-tcp".into(), Value::Bool(true));
        if let Some(ver) = uot_version {
            p.insert("udp-over-tcp-version".into(), Value::from(ver));
        }
    }
    if let Some(w) = stream_recv_win {
        p.insert("stream-receive-window".into(), Value::from(w));
    }
    if let Some(w) = quic_sess_win {
        p.insert("quic-session-receive-window".into(), Value::from(w));
    }
    apply_tls_to_map(&tls, TlsContext::Naive, &mut p);

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "naive".to_owned(),
        server: Some(server),
        server_port: Some(port),
        has_tls_layer: tls.enabled,
        requires_tls_without_stls: true,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_shadowtls(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingShadowTls> {
    let server = cur.req_str("server", diags);
    let port = cur.req_port("server_port", diags);
    let version_u32 = cur.opt_u32("version", diags).unwrap_or(1);
    let version = if (1..=3).contains(&version_u32) {
        version_u32 as u8
    } else {
        diags.push(
            join_key(path, "version"),
            ErrorCode::InvalidValue,
            format!("invalid shadowtls version {version_u32}; supported: 1, 2, 3"),
        );
        2
    };
    let password = cur.opt_str("password", diags).unwrap_or_default();
    if version >= 2 && password.is_empty() {
        diags.push(
            join_key(path, "password"),
            ErrorCode::MissingRequiredField,
            format!("shadowtls v{version} requires non-empty password"),
        );
    }

    let tls = match cur.opt_object("tls", diags) {
        Some(c) => parse_tls(c, TlsContext::ShadowTls, base_dir, diags),
        None => {
            diags.push(
                join_key(path, "tls"),
                ErrorCode::MissingRequiredField,
                "shadowtls outbound requires tls object with enabled: true",
            );
            ParsedTls::default()
        }
    };
    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on shadowtls outbounds",
        diags,
    );
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let (Some(server), Some(server_port)) = (server, port) else {
        return None;
    };

    Some(PendingShadowTls {
        path: path.to_owned(),
        tag: tag.to_owned(),
        server,
        server_port,
        version,
        password,
        tls,
        dialer,
    })
}

fn parse_mieru(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags);
    let server_port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let port_range_raw = cur.opt_str("port_range", diags).filter(|s| !s.is_empty());

    let port_range = match (server_port, port_range_raw) {
        (Some(_), Some(_)) => {
            diags.push(
                join_key(path, "port_range"),
                ErrorCode::Conflict,
                "mieru cannot specify both server_port and port_range",
            );
            None
        }
        (None, None) => {
            diags.push(
                join_key(path, "server_port"),
                ErrorCode::MissingRequiredField,
                "mieru requires either server_port or port_range",
            );
            None
        }
        (Some(_), None) => None,
        (None, Some(raw)) => {
            let normalized = if raw.contains(':') {
                match parse_singbox_port_range(&raw) {
                    Ok((s, e)) => Some(format!("{s}-{e}")),
                    Err(msg) => {
                        diags.push(join_key(path, "port_range"), ErrorCode::InvalidValue, msg);
                        None
                    }
                }
            } else if let Some((a, b)) = raw.split_once('-') {
                match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    (Ok(s), Ok(e)) if s > 0 && s <= e => Some(format!("{s}-{e}")),
                    _ => {
                        diags.push(
                            join_key(path, "port_range"),
                            ErrorCode::InvalidValue,
                            format!("invalid mieru port_range \"{raw}\""),
                        );
                        None
                    }
                }
            } else {
                diags.push(
                    join_key(path, "port_range"),
                    ErrorCode::InvalidValue,
                    format!("invalid mieru port_range \"{raw}\" (expected \"start-end\" or \"start:end\")"),
                );
                None
            };
            normalized
        }
    };

    let transport = cur.req_str("transport", diags).and_then(|t| {
        let up = t.to_ascii_uppercase();
        if matches!(up.as_str(), "TCP" | "UDP") {
            Some(up)
        } else {
            diags.push(
                join_key(path, "transport"),
                ErrorCode::InvalidValue,
                format!("invalid mieru transport \"{t}\"; supported: TCP, UDP"),
            );
            None
        }
    });
    let username = cur.req_str("username", diags);
    let password = cur.req_str("password", diags);

    let multiplexing = cur.opt_str("multiplexing", diags).unwrap_or_default();
    if !MIERU_MULTIPLEXING.contains(&multiplexing.as_str()) {
        diags.push(
            join_key(path, "multiplexing"),
            ErrorCode::InvalidValue,
            format!("invalid mieru multiplexing \"{multiplexing}\""),
        );
    }
    let handshake_mode = cur.opt_str("handshake_mode", diags).unwrap_or_default();
    if !MIERU_HANDSHAKE_MODES.contains(&handshake_mode.as_str()) {
        diags.push(
            join_key(path, "handshake_mode"),
            ErrorCode::InvalidValue,
            format!("invalid mieru handshake_mode \"{handshake_mode}\""),
        );
    }
    let traffic_pattern = cur
        .opt_str("traffic_pattern", diags)
        .filter(|s| !s.is_empty());

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on mieru outbounds (use mieru.multiplexing)",
        diags,
    );
    let dialer = parse_dialer(&mut cur, true, true, diags);
    cur.finish(diags);

    let (Some(server), Some(transport), Some(username), Some(password)) =
        (server, transport, username, password)
    else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("mieru".into()));
    p.insert("server".into(), Value::String(server.clone()));
    if let Some(pt) = server_port {
        p.insert("port".into(), Value::from(pt));
    }
    if let Some(pr) = port_range {
        p.insert("port-range".into(), Value::String(pr));
    }
    p.insert("transport".into(), Value::String(transport));
    p.insert("username".into(), Value::String(username));
    p.insert("password".into(), Value::String(password));
    if !multiplexing.is_empty() {
        p.insert("multiplexing".into(), Value::String(multiplexing));
    }
    if !handshake_mode.is_empty() {
        p.insert("handshake-mode".into(), Value::String(handshake_mode));
    }
    if let Some(tp) = traffic_pattern {
        p.insert("traffic-pattern".into(), Value::String(tp));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "mieru".to_owned(),
        server: Some(server),
        server_port,
        has_tls_layer: false,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_snell(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.opt_str("server", diags).filter(|s| !s.is_empty());
    let port = cur.opt_u16("server_port", diags).filter(|&p| p > 0);
    let psk = cur.req_str("psk", diags);
    let version = cur.opt_u32("version", diags).unwrap_or(4);
    if !(1..=6).contains(&version) {
        diags.push(
            join_key(path, "version"),
            ErrorCode::InvalidValue,
            format!("invalid snell version {version}; supported: 1..=6"),
        );
    }
    let reuse = cur.opt_bool("reuse", diags).unwrap_or(false);
    let mode = cur.opt_str("mode", diags).filter(|s| !s.is_empty());
    let userkey = cur.opt_str("userkey", diags).filter(|s| !s.is_empty());
    let client_fp = cur
        .opt_str("client_fingerprint", diags)
        .filter(|s| !s.is_empty());

    if version != 6 {
        if mode.is_some() {
            diags.push(
                join_key(path, "mode"),
                ErrorCode::Conflict,
                "snell mode is only supported on snell version 6",
            );
        }
        if userkey.is_some() {
            diags.push(
                join_key(path, "userkey"),
                ErrorCode::Conflict,
                "snell userkey is only supported on snell version 6",
            );
        }
    } else if let Some(uk) = &userkey
        && uk.len() > 255
    {
        diags.push(
            join_key(path, "userkey"),
            ErrorCode::InvalidValue,
            "snell userkey must be at most 255 bytes",
        );
    }

    let mut obfs_opts: Option<Map<String, Value>> = None;
    if let Some(mut obfs) = cur.opt_object("obfs", diags) {
        let o_path = obfs.path().to_owned();
        let omode = obfs.req_str("mode", diags);
        let ohost = obfs.opt_str("host", diags).filter(|s| !s.is_empty());
        obfs.finish(diags);
        if version == 6 {
            diags.push(
                o_path,
                ErrorCode::Conflict,
                "snell obfs is not supported on snell version 6",
            );
        } else if let Some(m) = omode {
            if !matches!(m.as_str(), "http" | "tls") {
                diags.push(
                    join_key(&o_path, "mode"),
                    ErrorCode::UnsupportedValue,
                    format!("unsupported snell obfs mode \"{m}\"; supported: http, tls"),
                );
            } else {
                let mut om = Map::new();
                om.insert("mode".into(), Value::String(m));
                if let Some(h) = ohost {
                    om.insert("host".into(), Value::String(h));
                }
                obfs_opts = Some(om);
            }
        }
    }

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on snell outbounds",
        diags,
    );
    let default_udp = version >= 3;
    let dialer = parse_dialer(&mut cur, default_udp, true, diags);
    cur.finish(diags);

    let psk = psk?;
    let has_obfs = obfs_opts.is_some();

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("snell".into()));
    if let Some(s) = &server {
        p.insert("server".into(), Value::String(s.clone()));
    }
    if let Some(pt) = port {
        p.insert("port".into(), Value::from(pt));
    }
    p.insert("psk".into(), Value::String(psk));
    p.insert("version".into(), Value::from(version));
    if reuse {
        p.insert("reuse".into(), Value::Bool(true));
    }
    if version == 6 {
        if let Some(m) = mode {
            p.insert("mode".into(), Value::String(m));
        }
        if let Some(uk) = userkey {
            p.insert("userkey".into(), Value::String(uk));
        }
    }
    if let Some(fp) = client_fp {
        p.insert("client-fingerprint".into(), Value::String(fp));
    }
    if let Some(om) = obfs_opts {
        p.insert("obfs-opts".into(), Value::Object(om));
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "snell".to_owned(),
        server,
        server_port: port,
        has_tls_layer: false,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: has_obfs,
        dialer,
        map: p,
    })
}

fn parse_masque(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags);
    let port = cur.req_port("server_port", diags);
    let private_key = cur.req_str("private_key", diags);
    let public_key = cur.req_str("public_key", diags);

    let network = cur.opt_str("network", diags).unwrap_or_default();
    if !matches!(network.as_str(), "" | "h3-ip" | "h3-l4proxy") {
        diags.push(
            join_key(path, "network"),
            ErrorCode::UnsupportedValue,
            format!("unsupported masque network \"{network}\"; supported: \"\", \"h3-ip\", \"h3-l4proxy\""),
        );
    }

    let local_address = cur.opt_listable_str("local_address", diags);
    let address = cur.opt_listable_str("address", diags);
    let addr_key = if address.is_some() {
        "address"
    } else {
        "local_address"
    };
    let addrs = match (local_address, address) {
        (Some(_), Some(_)) => {
            diags.push(
                join_key(path, "address"),
                ErrorCode::Conflict,
                "masque cannot specify both local_address and address",
            );
            Vec::new()
        }
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => {
            if network != "h3-l4proxy" {
                diags.push(
                    join_key(path, "local_address"),
                    ErrorCode::MissingRequiredField,
                    "masque requires local_address (or address) unless network is \"h3-l4proxy\"",
                );
            }
            Vec::new()
        }
    };
    let (ipv4, ipv6) = parse_cidr_pair(&addrs, &join_key(path, addr_key), diags);

    let uri = cur
        .opt_str("uri", diags)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://cloudflareaccess.com".to_owned());
    if !uri.starts_with("http://") && !uri.starts_with("https://") {
        diags.push(
            join_key(path, "uri"),
            ErrorCode::InvalidValue,
            "masque uri must start with http:// or https://",
        );
    }

    let top_sni = cur.opt_str("sni", diags).filter(|s| !s.is_empty());
    let tls = cur
        .opt_object("tls", diags)
        .map(|c| parse_tls(c, TlsContext::Masque, base_dir, diags));
    let sni = match (
        top_sni,
        tls.as_ref()
            .and_then(|t| t.server_name.clone())
            .filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) if a != b => {
            diags.push(
                join_key(path, "sni"),
                ErrorCode::Conflict,
                "conflicting sni and tls.server_name on masque outbound",
            );
            Some(a)
        }
        (Some(a), _) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    let skip_cert_verify = tls.as_ref().is_some_and(|t| t.insecure);

    let mtu = cur.opt_u32("mtu", diags);
    if let Some(m) = mtu
        && !(40..=65535).contains(&m)
    {
        diags.push(
            join_key(path, "mtu"),
            ErrorCode::InvalidValue,
            "masque mtu must be in 40..=65535",
        );
    }
    let handshake_timeout = parse_duration_or_u64_secs(&mut cur, "handshake_timeout", diags);
    let cc = cur
        .opt_str("congestion_control", diags)
        .filter(|s| !s.is_empty());
    let cwnd = cur.opt_u32("cwnd", diags);
    let bbr_profile = cur.opt_str("bbr_profile", diags).filter(|s| !s.is_empty());
    let remote_dns = cur.opt_bool("remote_dns_resolve", diags).unwrap_or(false);
    let dns = cur.opt_listable_str("dns", diags).unwrap_or_default();

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on masque outbounds",
        diags,
    );
    let dialer = parse_dialer(&mut cur, true, false, diags);
    cur.finish(diags);

    let (Some(server), Some(port), Some(private_key), Some(public_key)) =
        (server, port, private_key, public_key)
    else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("masque".into()));
    p.insert("server".into(), Value::String(server.clone()));
    p.insert("port".into(), Value::from(port));
    p.insert("private-key".into(), Value::String(private_key));
    p.insert("public-key".into(), Value::String(public_key));
    if let Some(ip) = ipv4 {
        p.insert("ip".into(), Value::String(ip));
    }
    if let Some(ip6) = ipv6 {
        p.insert("ipv6".into(), Value::String(ip6));
    }
    p.insert("uri".into(), Value::String(uri));
    if let Some(s) = sni {
        p.insert("sni".into(), Value::String(s));
    }
    if skip_cert_verify {
        p.insert("skip-cert-verify".into(), Value::Bool(true));
    }
    if let Some(m) = mtu {
        p.insert("mtu".into(), Value::from(m));
    }
    if let Some(ht) = handshake_timeout {
        p.insert("handshake-timeout".into(), Value::from(ht));
    }
    if !network.is_empty() {
        p.insert("network".into(), Value::String(network));
    }
    if let Some(c) = cc {
        p.insert("congestion-controller".into(), Value::String(c));
    }
    if let Some(cw) = cwnd {
        p.insert("cwnd".into(), Value::from(cw));
    }
    if let Some(bp) = bbr_profile {
        p.insert("bbr-profile".into(), Value::String(bp));
    }
    if remote_dns {
        p.insert("remote-dns-resolve".into(), Value::Bool(true));
    }
    if !dns.is_empty() {
        p.insert(
            "dns".into(),
            Value::Array(dns.into_iter().map(Value::String).collect()),
        );
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "masque".to_owned(),
        server: Some(server),
        server_port: Some(port),
        has_tls_layer: false,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

/// Inline PEM/static-key text (`ca`, `certificate`, ...) or its `_path` file form,
/// inlined at translation time like `tls.certificate_path`. Both set -> `conflict`.
/// Returns the text plus the field it came from (`ca` vs `ca_path`) so later
/// validation reports the exact JSONPath and a failed `_path` read does not
/// also emit a secondary missing-field diagnostic (P3-R13).
fn parse_pem_or_path(
    cur: &mut ObjectCursor<'_>,
    inline_key: &'static str,
    path_key: &'static str,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> (Option<String>, Option<&'static str>) {
    let inline = cur
        .opt_listable_str(inline_key, diags)
        .map(|lines| lines.join("\n"))
        .filter(|text| !text.trim().is_empty());
    let file = cur.opt_str(path_key, diags).filter(|s| !s.is_empty());
    match (inline, file) {
        (Some(_), Some(_)) => {
            diags.push(
                cur.child_path(path_key),
                ErrorCode::Conflict,
                format!("openvpn {inline_key} and {path_key} cannot both be set"),
            );
            (None, Some(path_key))
        }
        (Some(text), None) => (Some(text), Some(inline_key)),
        (None, Some(file)) => (
            read_pem_file_noticed(
                &file,
                base_dir,
                &cur.child_path(path_key),
                Some(notices),
                diags,
            ),
            Some(path_key),
        ),
        (None, None) => (None, None),
    }
}

/// P2-R9: `server` must be an IP literal (bracketed IPv6 is normalized to the
/// bare literal the engine dials) or an RFC 1123 hostname. Returns the value
/// to emit, or `None` after pushing a diagnostic.
fn validate_openvpn_server(srv: &str, path: &str, diags: &mut Diagnostics) -> Option<String> {
    let invalid = |diags: &mut Diagnostics| {
        diags.push(
            join_key(path, "server"),
            ErrorCode::InvalidValue,
            "openvpn server must be an IP literal or RFC 1123 hostname (labels of letters/digits/hyphens, max 253 chars)",
        );
        None
    };
    if srv.len() > 253 {
        return invalid(diags);
    }
    if let Some(inner) = srv.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return match inner.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => Some(ip.to_string()),
            Err(_) => invalid(diags),
        };
    }
    if let Ok(ip) = srv.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }
    let host = srv.strip_suffix('.').unwrap_or(srv);
    let labels: Vec<&str> = host.split('.').collect();
    let hostname_ok = !host.is_empty()
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        // All-numeric dotted forms are IPv4 attempts, not hostnames:
        // 999.1.1.1 must not slip through as a "hostname".
        && !labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit()));
    if hostname_ok {
        Some(srv.to_owned())
    } else {
        invalid(diags)
    }
}

/// P2-R7: parse one `dns` entry with the engine grammar (bare IP, `IP:port`,
/// bracketed IPv6 with/without port, `udp://`/`tcp://` prefixes). Returns a
/// normalized `(scheme, ip, port)` key for duplicate detection.
fn parse_openvpn_dns_entry(entry: &str) -> Option<(&'static str, std::net::IpAddr, u16)> {
    if entry.is_empty() || entry.len() > 64 {
        return None;
    }
    let (scheme, host_port) = if let Some(rest) = entry.strip_prefix("udp://") {
        ("udp", rest)
    } else if let Some(rest) = entry.strip_prefix("tcp://") {
        ("tcp", rest)
    } else if entry.contains("://") {
        return None;
    } else {
        ("udp", entry)
    };
    if host_port.contains(['/', '#', '?', ' ', '\t', '\r', '\n']) {
        return None;
    }
    if let Ok(addr) = host_port.parse::<std::net::SocketAddr>() {
        return (addr.port() > 0).then(|| (scheme, addr.ip(), addr.port()));
    }
    let bare = host_port
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(host_port);
    bare.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| (scheme, ip, 53))
}

fn normalize_openvpn_cipher(
    raw: &str,
    full_path: &str,
    key: &str,
    diags: &mut Diagnostics,
) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let normalized = if upper == "AES-CBC" {
        "AES-128-CBC".to_owned()
    } else {
        upper
    };
    if OPENVPN_CIPHERS.contains(&normalized.as_str()) {
        Some(normalized)
    } else {
        diags.push(
            full_path,
            ErrorCode::InvalidValue,
            format!(
                "invalid openvpn {key} \"{raw}\"; supported: {}",
                OPENVPN_CIPHERS.join(", ")
            ),
        );
        None
    }
}

fn parse_openvpn(
    mut cur: ObjectCursor<'_>,
    tag: &str,
    cname: &str,
    path: &str,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> Option<PendingProxy> {
    let server = cur.req_str("server", diags).and_then(|s| {
        let trimmed = s.trim().to_owned();
        if trimmed.is_empty() {
            diags.push(
                join_key(path, "server"),
                ErrorCode::MissingRequiredField,
                "openvpn server must not be blank",
            );
            None
        } else {
            Some(trimmed)
        }
    });
    let server = server.and_then(|srv| validate_openvpn_server(&srv, path, diags));
    let port = cur.req_port("server_port", diags);

    let mut proto = cur
        .opt_str("proto", diags)
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty());
    if let Some(p) = &proto
        && !matches!(p.as_str(), "udp" | "tcp")
    {
        diags.push(
            join_key(path, "proto"),
            ErrorCode::InvalidValue,
            format!("invalid openvpn proto \"{p}\"; supported: udp, tcp"),
        );
        proto = None;
    }

    let cipher = cur
        .opt_str("cipher", diags)
        .filter(|c| !c.trim().is_empty())
        .and_then(|c| normalize_openvpn_cipher(&c, &join_key(path, "cipher"), "cipher", diags));
    let data_ciphers_raw = cur.opt_listable_str("data_ciphers", diags);
    let data_ciphers_given = data_ciphers_raw.is_some();
    let mut data_ciphers: Vec<String> = Vec::new();
    let mut data_cipher_names = 0usize;
    for (j, entry) in data_ciphers_raw.unwrap_or_default().iter().enumerate() {
        for name in entry.split(':').map(str::trim).filter(|n| !n.is_empty()) {
            data_cipher_names += 1;
            if let Some(c) = normalize_openvpn_cipher(
                name,
                &format!("{path}.data_ciphers[{j}]"),
                "data_ciphers",
                diags,
            ) && !data_ciphers.contains(&c)
            {
                data_ciphers.push(c);
            }
        }
    }
    // P2-R8: an explicitly empty data_ciphers must not silently become the
    // default AEAD policy.
    if data_ciphers_given && data_cipher_names == 0 {
        diags.push(
            join_key(path, "data_ciphers"),
            ErrorCode::InvalidValue,
            "openvpn data_ciphers must not be empty; omit it for the default AEAD policy",
        );
    }
    let data_ciphers_fallback = cur
        .opt_str("data_ciphers_fallback", diags)
        .filter(|c| !c.trim().is_empty())
        .and_then(|c| {
            normalize_openvpn_cipher(
                &c,
                &join_key(path, "data_ciphers_fallback"),
                "data_ciphers_fallback",
                diags,
            )
        });

    // P0-1 fail-closed cipher policy: always emit an explicit non-empty
    // cipher + data-ciphers so a server-pushed cipher can never silently
    // downgrade AEAD -> CBC through the engine's empty-default negotiation.
    let explicit_cbc = cipher
        .iter()
        .chain(data_ciphers.iter())
        .chain(data_ciphers_fallback.iter())
        .any(|c| c.ends_with("-CBC"));
    let (cipher, data_ciphers) = match (cipher, data_ciphers) {
        (None, empty) if empty.is_empty() => (
            "AES-256-GCM".to_owned(),
            vec![
                "AES-256-GCM".to_owned(),
                "AES-128-GCM".to_owned(),
                "CHACHA20-POLY1305".to_owned(),
            ],
        ),
        (Some(c), empty) if empty.is_empty() => (c.clone(), vec![c]),
        (None, list) => (list[0].clone(), list),
        (Some(c), list) => {
            if list[0] != c {
                diags.push(
                    join_key(path, "cipher"),
                    ErrorCode::Conflict,
                    "openvpn cipher must equal data_ciphers[0] (the advertised primary cipher)",
                );
            }
            (c, list)
        }
    };
    if explicit_cbc {
        notices.push(format!(
            "{path}: openvpn CBC cipher explicitly configured (legacy, no AEAD); server-pushed ciphers are limited to the configured data_ciphers policy"
        ));
    }
    let data_ciphers_fallback = data_ciphers_fallback.filter(|fb| {
        if fb.ends_with("-CBC") {
            diags.push(
                join_key(path, "data_ciphers_fallback"),
                ErrorCode::UnsupportedValue,
                "openvpn data_ciphers_fallback must be AEAD; a CBC fallback would let a server-pushed unknown cipher downgrade the tunnel",
            );
            false
        } else if !data_ciphers.contains(fb) {
            diags.push(
                join_key(path, "data_ciphers_fallback"),
                ErrorCode::Conflict,
                "openvpn data_ciphers_fallback must be present in data_ciphers",
            );
            false
        } else {
            true
        }
    });

    let auth = cur
        .opt_str("auth", diags)
        .map(|a| a.trim().to_ascii_uppercase())
        .filter(|a| !a.is_empty())
        .and_then(|a| {
            let normalized = if a == "SHA-1" { "SHA1".to_owned() } else { a };
            if normalized == "MD5" {
                diags.push(
                    join_key(path, "auth"),
                    ErrorCode::UnsupportedValue,
                    "openvpn auth MD5 is refused (broken hash; no legacy opt-in); use SHA256 or stronger",
                );
                None
            } else if OPENVPN_AUTHS.contains(&normalized.as_str()) {
                Some(normalized)
            } else {
                diags.push(
                    join_key(path, "auth"),
                    ErrorCode::InvalidValue,
                    format!(
                        "invalid openvpn auth \"{normalized}\"; supported: {}",
                        OPENVPN_AUTHS.join(", ")
                    ),
                );
                None
            }
        });

    let auth = auth.unwrap_or_else(|| "SHA256".to_owned());
    if auth == "SHA1" {
        notices.push(format!(
            "{path}: openvpn auth {auth} is legacy; prefer SHA256 or stronger"
        ));
    }
    let comp_lzo = cur.opt_bool("comp_lzo", diags).unwrap_or(false);
    if comp_lzo && data_ciphers.iter().any(|c| c.ends_with("-CBC")) {
        diags.push(
            join_key(path, "comp_lzo"),
            ErrorCode::Conflict,
            "openvpn comp_lzo with a CBC data cipher is refused (compression + CBC oracle risk); use an AEAD policy",
        );
    } else if comp_lzo {
        notices.push(format!(
            "{path}: openvpn comp_lzo is enabled (deprecated compression; AEAD policy required and in effect)"
        ));
    }

    let (ca, ca_source) = parse_pem_or_path(&mut cur, "ca", "ca_path", base_dir, notices, diags);
    if ca.is_none() && ca_source.is_none() {
        diags.push(
            join_key(path, "ca"),
            ErrorCode::MissingRequiredField,
            "openvpn requires ca (inline PEM) or ca_path",
        );
    }
    // P1-R3 single-CA pinning: exactly one CERTIFICATE block. The engine
    // accepts a bundle as multiple trust anchors and ignores hostname
    // mismatch on every chain (all-v3 included), so a multi-root bundle
    // would silently widen trust beyond the one dedicated CA.
    if let Some(ca_text) = &ca {
        let begins = ca_text.matches("-----BEGIN CERTIFICATE-----").count();
        let ends = ca_text.matches("-----END CERTIFICATE-----").count();
        if begins != 1 || ends != 1 {
            diags.push(
                join_key(path, ca_source.unwrap_or("ca")),
                ErrorCode::InvalidValue,
                "openvpn ca must contain exactly one CERTIFICATE PEM block (single dedicated CA per outbound; multi-root bundles are refused)",
            );
        }
    }
    notices.push(format!(
        "{path}: openvpn server certificates are verified against the single configured ca only, with no hostname binding or revocation on any chain (pre-v3/v1 certificates included); pin a dedicated CA per outbound"
    ));
    let (certificate, _) = parse_pem_or_path(
        &mut cur,
        "certificate",
        "certificate_path",
        base_dir,
        notices,
        diags,
    );
    let (key, _) = parse_pem_or_path(&mut cur, "key", "key_path", base_dir, notices, diags);
    let (tls_auth, _) = parse_pem_or_path(
        &mut cur,
        "tls_auth",
        "tls_auth_path",
        base_dir,
        notices,
        diags,
    );
    let (tls_crypt, _) = parse_pem_or_path(
        &mut cur,
        "tls_crypt",
        "tls_crypt_path",
        base_dir,
        notices,
        diags,
    );
    let (tls_crypt_v2, tls_crypt_v2_source) = parse_pem_or_path(
        &mut cur,
        "tls_crypt_v2",
        "tls_crypt_v2_path",
        base_dir,
        notices,
        diags,
    );

    let key_direction = match cur.take_raw("key_direction") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v @ (0 | 1)) => Some(v.to_string()),
            _ => {
                diags.push(
                    join_key(path, "key_direction"),
                    ErrorCode::InvalidValue,
                    "openvpn key_direction must be 0 or 1",
                );
                None
            }
        },
        Some(Value::String(s)) if matches!(s.trim(), "0" | "1") => Some(s.trim().to_owned()),
        Some(_) => {
            diags.push(
                join_key(path, "key_direction"),
                ErrorCode::InvalidValue,
                "openvpn key_direction must be 0 or 1",
            );
            None
        }
    };
    if key_direction.is_some() && tls_auth.is_none() {
        diags.push(
            join_key(path, "key_direction"),
            ErrorCode::Conflict,
            "openvpn key_direction only applies with tls_auth/tls_auth_path",
        );
    }

    // tls-auth / tls-crypt / tls-crypt-v2 are mutually exclusive (engine rule).
    let wrap_set = [
        ("tls_auth", tls_auth.is_some()),
        ("tls_crypt", tls_crypt.is_some()),
        ("tls_crypt_v2", tls_crypt_v2.is_some()),
    ];
    let set_wraps: Vec<&str> = wrap_set
        .iter()
        .filter(|(_, set)| *set)
        .map(|(k, _)| *k)
        .collect();
    if set_wraps.len() > 1 {
        diags.push(
            join_key(path, set_wraps[1]),
            ErrorCode::Conflict,
            format!("openvpn {} are mutually exclusive", set_wraps.join(", ")),
        );
    }

    if let Some(v2) = &tls_crypt_v2 {
        // Mirror the engine: one labelled PEM block whose base64 body
        // decodes to >256 bytes (256-byte key + wrapped client key).
        let begin = "-----BEGIN OpenVPN tls-crypt-v2 client key-----";
        let end = "-----END OpenVPN tls-crypt-v2 client key-----";
        let decoded_len = v2
            .split_once(begin)
            .and_then(|(_, rest)| rest.split_once(end))
            .and_then(|(body, _)| {
                let encoded: String = body.split_whitespace().collect();
                STANDARD.decode(encoded).ok()
            })
            .map(|bytes| bytes.len());
        if v2.matches(begin).count() != 1
            || v2.matches(end).count() != 1
            || !matches!(decoded_len, Some(n) if n > 256)
        {
            diags.push(
                join_key(path, tls_crypt_v2_source.unwrap_or("tls_crypt_v2")),
                ErrorCode::InvalidValue,
                "openvpn tls_crypt_v2 must be one '-----BEGIN OpenVPN tls-crypt-v2 client key-----' PEM block whose base64 body decodes to more than 256 bytes (key + wrapped client key)",
            );
        }
    }
    if tls_auth.is_some() && key_direction.is_none() {
        notices.push(format!(
            "{path}: openvpn tls_auth without key_direction uses bidirectional slot-0 mode; most client configs need key_direction: 1"
        ));
    }

    let username = cur.opt_str("username", diags).filter(|s| !s.is_empty());
    let password = cur.opt_str("password", diags).filter(|s| !s.is_empty());
    for (key_name, value) in [("username", &username), ("password", &password)] {
        if let Some(v) = value
            && v.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            diags.push(
                join_key(path, key_name),
                ErrorCode::InvalidValue,
                format!("openvpn {key_name} must not contain CR, LF, or NUL"),
            );
        }
        if let Some(v) = value
            && v.len() > 256
        {
            diags.push(
                join_key(path, key_name),
                ErrorCode::InvalidValue,
                format!("openvpn {key_name} must be at most 256 bytes"),
            );
        }
    }
    match (&certificate, &key) {
        (Some(_), None) | (None, Some(_)) => {
            diags.push(
                join_key(
                    path,
                    if certificate.is_some() {
                        "key"
                    } else {
                        "certificate"
                    },
                ),
                ErrorCode::MissingRequiredField,
                "openvpn certificate and key must both be set when using client certificate auth",
            );
        }
        (None, None) if username.is_none() => {
            diags.push(
                join_key(path, "username"),
                ErrorCode::MissingRequiredField,
                "openvpn requires either certificate+key or username (auth-user-pass)",
            );
        }
        _ => {}
    }

    let ping = parse_duration_or_u64_secs(&mut cur, "ping", diags);
    let ping_restart = parse_duration_or_u64_secs(&mut cur, "ping_restart", diags);
    let tran_window = parse_duration_or_u64_secs(&mut cur, "tran_window", diags);
    let handshake_timeout = parse_duration_or_u64_secs(&mut cur, "handshake_timeout", diags);
    let mtu = cur.opt_u32("mtu", diags);
    if let Some(m) = mtu
        && !(1280..=65495).contains(&m)
    {
        diags.push(
            join_key(path, "mtu"),
            ErrorCode::InvalidValue,
            "openvpn mtu must be in 1280..=65495 (engine range; no silent clamping)",
        );
    }
    let remote_dns_resolve = cur.opt_bool("remote_dns_resolve", diags).unwrap_or(false);
    let dns = cur.opt_listable_str("dns", diags).unwrap_or_default();
    // P0-2 no-leak: remote_dns_resolve/dns must agree, otherwise the engine
    // silently resolves destination names with the host resolver.
    if remote_dns_resolve && dns.is_empty() {
        diags.push(
            join_key(path, "dns"),
            ErrorCode::MissingRequiredField,
            "openvpn remote_dns_resolve: true requires a non-empty dns list (otherwise names leak to the host resolver)",
        );
    }
    if !remote_dns_resolve && !dns.is_empty() {
        diags.push(
            join_key(path, "remote_dns_resolve"),
            ErrorCode::Conflict,
            "openvpn dns is set but remote_dns_resolve is not true; the configured DNS would be silently ignored",
        );
    }
    if !remote_dns_resolve {
        notices.push(format!(
            "{path}: openvpn remote_dns_resolve is off; destination names are resolved by the local resolver outside the tunnel"
        ));
    }
    if dns.len() > 8 {
        diags.push(
            join_key(path, "dns"),
            ErrorCode::InvalidValue,
            "openvpn dns accepts at most 8 entries",
        );
    }
    let mut seen_dns: Vec<(&'static str, std::net::IpAddr, u16)> = Vec::new();
    for (i, entry) in dns.iter().enumerate() {
        match parse_openvpn_dns_entry(entry) {
            Some(key) if seen_dns.contains(&key) => {
                diags.push(
                    format!("{path}.dns[{i}]"),
                    ErrorCode::InvalidValue,
                    "openvpn dns entries must not repeat the same server",
                );
            }
            Some(key) => seen_dns.push(key),
            None => {
                diags.push(
                    format!("{path}.dns[{i}]"),
                    ErrorCode::InvalidValue,
                    "openvpn dns entry must be an IP literal (bare IPv6 accepted), IP:port, [IPv6]:port, udp://IP[:port], or tcp://IP[:port] with port 1..=65535 (hostnames would leak to the host resolver)",
                );
            }
        }
    }
    let peer_info = cur.opt_string_map("peer_info", diags).unwrap_or_default();
    // P2-1: peer_info is formatted raw as key=value lines by the engine.
    if peer_info.len() > 32 {
        diags.push(
            join_key(path, "peer_info"),
            ErrorCode::InvalidValue,
            "openvpn peer_info accepts at most 32 entries",
        );
    }
    for (k, v) in &peer_info {
        let key_ok = !k.is_empty()
            && k.len() <= 64
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !matches!(k.as_str(), "IV_PROTO" | "IV_CIPHERS" | "IV_LZO" | "IV_VER");
        let value_ok = v.len() <= 255
            && !v
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '\0' | '=') || c.is_control());
        if !key_ok || !value_ok {
            diags.push(
                join_key(path, "peer_info"),
                ErrorCode::InvalidValue,
                "openvpn peer_info keys must match [A-Za-z0-9_]{1,64} (reserved IV_PROTO/IV_CIPHERS/IV_LZO/IV_VER refused; the engine advertises its own version) and values must be printable without CR/LF/NUL/'=' (max 255 chars)",
            );
            break;
        }
    }
    let mut congestion_controller = cur
        .opt_str("congestion_controller", diags)
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty());
    if let Some(cc) = &congestion_controller
        && !matches!(cc.as_str(), "cubic" | "reno" | "bbr")
    {
        diags.push(
            join_key(path, "congestion_controller"),
            ErrorCode::InvalidValue,
            format!("invalid openvpn congestion_controller \"{cc}\"; supported: cubic, reno, bbr"),
        );
        congestion_controller = None;
    }

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on openvpn outbounds",
        diags,
    );
    // No `network` field: `proto` selects udp/tcp, mirroring masque (parse_network=false),
    // so `network` is rejected as unknown instead of silently ignored.
    let dialer = parse_dialer(&mut cur, true, false, diags);
    cur.finish(diags);

    let (Some(server), Some(port), Some(ca)) = (server, port, ca) else {
        return None;
    };

    let mut p = Map::new();
    p.insert("name".into(), Value::String(cname.to_owned()));
    p.insert("type".into(), Value::String("openvpn".into()));
    p.insert("server".into(), Value::String(server.clone()));
    p.insert("port".into(), Value::from(port));
    if let Some(proto) = proto {
        p.insert("proto".into(), Value::String(proto));
    }
    p.insert("cipher".into(), Value::String(cipher));
    p.insert(
        "data-ciphers".into(),
        Value::Array(data_ciphers.into_iter().map(Value::String).collect()),
    );
    if let Some(c) = data_ciphers_fallback {
        p.insert("data-ciphers-fallback".into(), Value::String(c));
    }
    p.insert("auth".into(), Value::String(auth));
    if comp_lzo {
        // Engine/mihomo form is the string "yes"/"adaptive", not a bool.
        p.insert("comp-lzo".into(), Value::String("yes".into()));
    }
    p.insert("ca".into(), Value::String(ca));
    if let Some(c) = certificate {
        p.insert("cert".into(), Value::String(c));
    }
    if let Some(k) = key {
        p.insert("key".into(), Value::String(k));
    }
    if let Some(t) = tls_auth {
        p.insert("tls-auth".into(), Value::String(t));
    }
    if let Some(kd) = key_direction {
        p.insert("key-direction".into(), Value::String(kd));
    }
    if let Some(t) = tls_crypt {
        p.insert("tls-crypt".into(), Value::String(t));
    }
    if let Some(t) = tls_crypt_v2 {
        p.insert("tls-crypt-v2".into(), Value::String(t));
    }
    if let Some(u) = username {
        p.insert("username".into(), Value::String(u));
    }
    if let Some(pw) = password {
        p.insert("password".into(), Value::String(pw));
    }
    if !peer_info.is_empty() {
        p.insert("peer-info".into(), string_map_to_value(&peer_info));
    }
    if let Some(v) = ping {
        p.insert("ping".into(), Value::from(v));
    }
    if let Some(v) = ping_restart {
        p.insert("ping-restart".into(), Value::from(v));
    }
    if let Some(v) = tran_window {
        p.insert("tran-window".into(), Value::from(v));
    }
    if let Some(v) = handshake_timeout {
        p.insert("handshake-timeout".into(), Value::from(v));
    }
    if let Some(m) = mtu {
        p.insert("mtu".into(), Value::from(m));
    }
    if let Some(cc) = congestion_controller {
        let mut stack = Map::new();
        stack.insert("congestion-controller".into(), Value::String(cc));
        p.insert("ip-stack".into(), Value::Object(stack));
    }
    if remote_dns_resolve {
        p.insert("remote-dns-resolve".into(), Value::Bool(true));
    }
    if !dns.is_empty() {
        p.insert(
            "dns".into(),
            Value::Array(dns.into_iter().map(Value::String).collect()),
        );
    }

    Some(PendingProxy {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "openvpn".to_owned(),
        server: Some(server),
        server_port: Some(port),
        has_tls_layer: false,
        requires_tls_without_stls: false,
        has_plugin_or_obfs: false,
        dialer,
        map: p,
    })
}

fn parse_tailscale_endpoint(
    mut cur: ObjectCursor<'_>,
    path: &str,
    _tag: &str,
    diags: &mut Diagnostics,
) -> (Map<String, Value>, Option<String>) {
    let state_dir = cur
        .opt_str("state_directory", diags)
        .filter(|s| !s.is_empty());
    let auth_key = cur.opt_str("auth_key", diags).filter(|s| !s.is_empty());
    let control_url = cur.opt_str("control_url", diags).filter(|s| !s.is_empty());
    if let Some(url) = &control_url
        && (!url.starts_with("http://") && !url.starts_with("https://"))
    {
        diags.push(
            join_key(path, "control_url"),
            ErrorCode::InvalidValue,
            "tailscale control_url must be an http:// or https:// URL",
        );
    }
    let ephemeral = cur.opt_bool("ephemeral", diags).unwrap_or(false);
    let hostname = cur.opt_str("hostname", diags).filter(|s| !s.is_empty());
    let accept_routes = cur.opt_bool("accept_routes", diags).unwrap_or(false);
    let exit_node = cur.opt_str("exit_node", diags).filter(|s| !s.is_empty());
    let exit_node_lan = cur
        .opt_bool("exit_node_allow_lan_access", diags)
        .unwrap_or(false);
    let detour = cur.opt_str("detour", diags).filter(|s| !s.is_empty());
    let bind_iface = cur
        .opt_str("bind_interface", diags)
        .filter(|s| !s.is_empty());
    let routing_mark = cur.opt_routing_mark("routing_mark", diags);

    // Unsupported Tailscale endpoint fields
    for (field, msg) in [
        (
            "advertise_routes",
            "tailscale advertise_routes is not supported in Concord",
        ),
        (
            "advertise_exit_node",
            "tailscale advertise_exit_node is not supported in Concord",
        ),
        (
            "advertise_tags",
            "tailscale advertise_tags is not supported in Concord",
        ),
        (
            "udp_timeout",
            "tailscale udp_timeout is not supported in Concord",
        ),
        (
            "relay_server_port",
            "tailscale relay_server_port is not supported in Concord",
        ),
        (
            "relay_server_static_endpoints",
            "tailscale relay_server_static_endpoints is not supported in Concord",
        ),
        (
            "system_interface",
            "tailscale system_interface is not supported in Concord",
        ),
        (
            "system_interface_name",
            "tailscale system_interface_name is not supported in Concord",
        ),
        (
            "system_interface_mtu",
            "tailscale system_interface_mtu is not supported in Concord",
        ),
    ] {
        cur.reject_unsupported(field, msg, diags);
    }
    if let Some(use_ns) = cur.opt_bool("use_netstack", diags)
        && !use_ns
    {
        diags.push(
            join_key(path, "use_netstack"),
            ErrorCode::UnsupportedValue,
            "tailscale use_netstack: false is not supported in Concord",
        );
    }
    cur.reject_if_true(
        "route_all",
        ErrorCode::UnsupportedValue,
        "tailscale route_all: true is not supported in Concord",
        diags,
    );
    cur.finish(diags);

    let mut ts = Map::new();
    ts.insert("enable".into(), Value::Bool(true));
    if let Some(sd) = state_dir {
        ts.insert("state-dir".into(), Value::String(sd));
    }
    if let Some(ak) = auth_key {
        ts.insert("auth-key".into(), Value::String(ak));
    }
    if let Some(cu) = control_url {
        ts.insert("control-url".into(), Value::String(cu));
    }
    if ephemeral {
        ts.insert("ephemeral".into(), Value::Bool(true));
    }
    if let Some(hn) = hostname {
        ts.insert("hostname".into(), Value::String(hn));
    }
    if accept_routes {
        ts.insert("accept-routes".into(), Value::Bool(true));
    }
    if let Some(en) = exit_node {
        ts.insert("exit-node".into(), Value::String(en));
    }
    if exit_node_lan {
        ts.insert("exit-node-allow-lan-access".into(), Value::Bool(true));
    }
    if let Some(bi) = bind_iface {
        ts.insert("interface-name".into(), Value::String(bi));
    }
    if let Some(rm) = routing_mark {
        ts.insert("routing-mark".into(), Value::from(rm));
    }
    (ts, detour)
}
