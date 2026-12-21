use std::collections::{HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::cursor::{
    ObjectCursor, join_index, join_key, parse_duration_ms, parse_duration_secs, validate_cidr,
    validate_ip_literal, validate_uuid,
};
use crate::diag::{Diagnostics, ErrorCode};
use crate::outbounds::OutboundRegistry;
use crate::tls_transport::{
    ParsedServerTls, ServerTlsKind, apply_server_tls_to_listener,
    apply_server_transport_to_listener, parse_server_multiplex, parse_server_tls,
    parse_server_transport,
};

#[derive(Clone, Debug, Default)]
pub struct InboundsTranslation {
    pub tags: HashSet<String>,
    pub listeners: Vec<Map<String, Value>>,
    /// Concord listener name -> originating JSONPath `$.inbounds[i]`
    pub listener_paths: HashMap<String, String>,
    /// If an inbound tag was a detour-only target of one or more shadowtls inbounds,
    /// maps `<target_tag>` -> `[<shadowtls_tag>, ...]` for `IN-NAME` rewriting in route rules.
    pub tag_rewrites: HashMap<String, Vec<String>>,
    pub tun: Option<Map<String, Value>>,
    pub sniff_enabled: bool,
    pub sniff_override_destination: Option<bool>,
    pub notices: Vec<String>,
}

struct PendingInbound {
    path: String,
    tag: String,
    kind: String,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    has_tls_or_reality: bool,
    needs_tls_or_shadowtls: bool,
    /// Needs `allow-insecure: true` if emitted as plain (non-TLS, non-ShadowTLS, non-decryption)
    needs_allow_insecure_if_plain: bool,
    /// Protocol-specific listener fields (excluding name, listen, port, shadow-tls)
    listener_fields: Map<String, Value>,
    /// For `shadowtls` inbounds: target tag + concord `shadow-tls` block
    shadowtls: Option<PendingShadowTls>,
}

struct PendingShadowTls {
    detour_target: String,
    detour_path: String,
    config_block: Map<String, Value>,
}

const SHADOWTLS_COMPATIBLE_INBOUNDS: &[&str] =
    &["shadowsocks", "snell", "vmess", "vless", "trojan", "anytls"];

pub fn parse_inbounds(
    items: &[Value],
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> InboundsTranslation {
    let mut out = InboundsTranslation::default();
    let mut tun_seen = false;
    let mut pending: Vec<PendingInbound> = Vec::new();
    let mut by_tag_idx: IndexMap<String, usize> = IndexMap::new();

    for (idx, item) in items.iter().enumerate() {
        let path = join_index("$.inbounds", idx);
        let Some(map) = item.as_object() else {
            diags.push(
                &path,
                ErrorCode::InvalidValue,
                "inbound entry must be an object",
            );
            continue;
        };
        let mut cur = ObjectCursor::new(map, &path);
        let kind = cur.req_str("type", diags);
        let tag = cur.req_str("tag", diags);
        let (Some(kind), Some(tag)) = (kind, tag) else {
            cur.finish(diags);
            continue;
        };

        if !out.tags.insert(tag.clone()) {
            diags.push(
                join_key(&path, "tag"),
                ErrorCode::Conflict,
                format!("duplicate inbound tag \"{tag}\""),
            );
            cur.finish(diags);
            continue;
        }

        // Common sniff & deprecated/unsupported inbound fields
        let sniff = cur.opt_bool("sniff", diags).unwrap_or(false);
        let sniff_override = cur.opt_bool("sniff_override_destination", diags);
        if sniff {
            out.sniff_enabled = true;
            let want_override = sniff_override.unwrap_or(false);
            match out.sniff_override_destination {
                None => out.sniff_override_destination = Some(want_override),
                Some(prev) if prev != want_override => {
                    diags.push(
                        join_key(&path, "sniff_override_destination"),
                        ErrorCode::Conflict,
                        "conflicting sniff_override_destination values across sniffing inbounds (Concord sniffer.override-destination is global)",
                    );
                }
                Some(_) => {}
            }
        }

        if let Some(st) = cur.opt_str("sniff_timeout", diags)
            && !st.is_empty()
            && st != "300ms"
        {
            diags.push(
                join_key(&path, "sniff_timeout"),
                ErrorCode::UnsupportedField,
                "inbound sniff_timeout is not supported unless omitted or \"300ms\"",
            );
        }
        if let Some(ds) = cur.opt_str("domain_strategy", diags)
            && !ds.is_empty()
        {
            diags.push(
                join_key(&path, "domain_strategy"),
                ErrorCode::UnsupportedField,
                "per-inbound domain_strategy is not supported in Concord",
            );
        }
        cur.reject_unsupported(
            "udp_disable_domain_unmapping",
            "inbound udp_disable_domain_unmapping is not supported in Concord",
            diags,
        );

        if kind == "tun" {
            if tun_seen {
                diags.push(
                    &path,
                    ErrorCode::Conflict,
                    "only one TUN inbound is supported by Concord",
                );
                cur.finish(diags);
                continue;
            }
            tun_seen = true;
            let tun_map = parse_tun(cur, &path, diags);
            out.tun = Some(tun_map);
            continue;
        }

        // Common non-TUN listener fields
        let listen = cur
            .opt_str("listen", diags)
            .unwrap_or_else(|| "::".to_owned());
        if let Err(msg) = validate_ip_literal(&listen) {
            diags.push(join_key(&path, "listen"), ErrorCode::InvalidValue, msg);
        }
        let port = cur.opt_u16("listen_port", diags).filter(|&p| p > 0);
        let routing_mark = cur.opt_routing_mark("routing_mark", diags);

        cur.reject_if_true(
            "tcp_fast_open",
            ErrorCode::UnsupportedValue,
            "inbound tcp_fast_open: true is not supported in Concord",
            diags,
        );
        cur.reject_if_true(
            "tcp_multi_path",
            ErrorCode::UnsupportedValue,
            "inbound tcp_multi_path: true is not supported in Concord",
            diags,
        );
        cur.reject_if_true(
            "udp_fragment",
            ErrorCode::UnsupportedValue,
            "inbound udp_fragment: true is not supported in Concord",
            diags,
        );
        cur.reject_unsupported(
            "udp_timeout",
            "inbound udp_timeout is only supported on tun inbounds in Concord",
            diags,
        );
        if kind != "shadowtls" {
            cur.reject_unsupported(
                "detour",
                "inbound detour is only supported on shadowtls inbounds",
                diags,
            );
        }

        let entry = match kind.as_str() {
            "socks" | "http" | "mixed" => parse_local_proxy_inbound(
                cur,
                &path,
                &tag,
                &kind,
                listen,
                port,
                routing_mark,
                diags,
            ),
            "tproxy" => parse_tproxy_inbound(cur, &path, &tag, listen, port, routing_mark, diags),
            "redirect" => {
                parse_redirect_inbound(cur, &path, &tag, listen, port, routing_mark, diags)
            }
            "anytls" => parse_anytls_inbound(
                cur,
                &path,
                &tag,
                listen,
                port,
                routing_mark,
                outbounds,
                base_dir,
                &mut out.notices,
                diags,
            ),
            "hysteria2" => parse_hysteria2_inbound(
                cur,
                &path,
                &tag,
                listen,
                port,
                routing_mark,
                outbounds,
                base_dir,
                &mut out.notices,
                diags,
            ),
            "vmess" => parse_vmess_inbound(
                cur,
                &path,
                &tag,
                listen,
                port,
                routing_mark,
                outbounds,
                base_dir,
                &mut out.notices,
                diags,
            ),
            "vless" => parse_vless_inbound(
                cur,
                &path,
                &tag,
                listen,
                port,
                routing_mark,
                outbounds,
                base_dir,
                &mut out.notices,
                diags,
            ),
            "trojan" => parse_trojan_inbound(
                cur,
                &path,
                &tag,
                listen,
                port,
                routing_mark,
                outbounds,
                base_dir,
                &mut out.notices,
                diags,
            ),
            "shadowsocks" => {
                parse_shadowsocks_inbound(cur, &path, &tag, listen, port, routing_mark, diags)
            }
            "tuic" => parse_tuic_inbound(
                cur,
                &path,
                &tag,
                listen,
                port,
                routing_mark,
                outbounds,
                base_dir,
                &mut out.notices,
                diags,
            ),
            "shadowtls" => parse_shadowtls_inbound(
                cur,
                &path,
                &tag,
                listen,
                port,
                routing_mark,
                outbounds,
                diags,
            ),
            "mieru" => parse_mieru_inbound(cur, &path, &tag, listen, port, routing_mark, diags),
            "snell" => parse_snell_inbound(cur, &path, &tag, listen, port, routing_mark, diags),
            other => {
                cur.finish(diags);
                diags.push(
                    join_key(&path, "type"),
                    ErrorCode::UnsupportedValue,
                    format!(
                        "unsupported inbound type \"{other}\"; supported v0.2 types: socks, http, mixed, tproxy, redirect, tun, anytls, hysteria2, vmess, vless, trojan, shadowsocks, tuic, shadowtls, mieru, snell"
                    ),
                );
                None
            }
        };

        if let Some(p) = entry {
            by_tag_idx.insert(p.tag.clone(), pending.len());
            pending.push(p);
        }
    }

    // Second pass: resolve shadowtls detour targets & emit final Concord listeners
    let mut target_shadowtls_users: HashMap<String, Vec<String>> = HashMap::new();
    for p in &pending {
        if let Some(stls) = &p.shadowtls {
            target_shadowtls_users
                .entry(stls.detour_target.clone())
                .or_default()
                .push(p.tag.clone());
        }
    }

    for p in &pending {
        if let Some(stls) = &p.shadowtls {
            // ShadowTLS inbound folds onto its target protocol inbound
            let Some(&t_idx) = by_tag_idx.get(&stls.detour_target) else {
                diags.push(
                    &stls.detour_path,
                    ErrorCode::InvalidValue,
                    format!(
                        "shadowtls detour references unknown inbound tag \"{}\"",
                        stls.detour_target
                    ),
                );
                continue;
            };
            let target = &pending[t_idx];
            if !SHADOWTLS_COMPATIBLE_INBOUNDS.contains(&target.kind.as_str()) {
                diags.push(
                    &stls.detour_path,
                    ErrorCode::EngineUnsupported,
                    format!(
                        "shadowtls detour target \"{}\" (type \"{}\") cannot be wrapped by shadow-tls in Concord; supported targets: {}",
                        target.tag,
                        target.kind,
                        SHADOWTLS_COMPATIBLE_INBOUNDS.join(", ")
                    ),
                );
                continue;
            }
            if target.has_tls_or_reality {
                diags.push(
                    &stls.detour_path,
                    ErrorCode::Conflict,
                    format!(
                        "shadowtls detour target \"{}\" already has TLS or REALITY enabled (mutually exclusive with shadow-tls in Concord)",
                        target.tag
                    ),
                );
                continue;
            }
            let Some(port) = p.port else {
                diags.push(
                    join_key(&p.path, "listen_port"),
                    ErrorCode::MissingRequiredField,
                    "shadowtls inbound requires listen_port > 0",
                );
                continue;
            };
            let mut l = target.listener_fields.clone();
            l.insert("name".into(), Value::String(p.tag.clone()));
            l.insert("listen".into(), Value::String(p.listen.clone()));
            l.insert("port".into(), Value::from(port));
            if let Some(mark) = p.routing_mark.or(target.routing_mark) {
                l.insert("routing-mark".into(), Value::from(mark));
            }
            l.insert(
                "shadow-tls".into(),
                Value::Object(stls.config_block.clone()),
            );
            out.listener_paths.insert(p.tag.clone(), p.path.clone());
            out.listeners.push(l);
            continue;
        }

        let wrappers = target_shadowtls_users.get(&p.tag);
        let is_wrapped = wrappers.is_some_and(|w| !w.is_empty());

        if p.port.is_none() {
            if is_wrapped && SHADOWTLS_COMPATIBLE_INBOUNDS.contains(&p.kind.as_str()) {
                // Detour-only inner inbound: no standalone listener emitted; record IN-NAME rewrites
                if let Some(w) = wrappers {
                    out.tag_rewrites.insert(p.tag.clone(), w.clone());
                }
                continue;
            } else {
                diags.push(
                    join_key(&p.path, "listen_port"),
                    ErrorCode::MissingRequiredField,
                    "missing required listen_port (> 0)",
                );
                continue;
            }
        }

        // Standalone listener emitted (port > 0)
        if p.needs_tls_or_shadowtls && !p.has_tls_or_reality {
            diags.push(
                join_key(&p.path, "tls"),
                ErrorCode::MissingRequiredField,
                format!(
                    "{} inbound requires tls.enabled: true when listening directly without shadowtls detour",
                    p.kind
                ),
            );
            continue;
        }

        let mut l = p.listener_fields.clone();
        l.insert("name".into(), Value::String(p.tag.clone()));
        l.insert("listen".into(), Value::String(p.listen.clone()));
        l.insert("port".into(), Value::from(p.port.unwrap_or(0)));
        if let Some(mark) = p.routing_mark {
            l.insert("routing-mark".into(), Value::from(mark));
        }
        if p.needs_allow_insecure_if_plain && !p.has_tls_or_reality {
            l.insert("allow-insecure".into(), Value::Bool(true));
        }
        out.listener_paths.insert(p.tag.clone(), p.path.clone());
        out.listeners.push(l);
    }

    out
}

fn parse_local_proxy_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    kind: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let users = parse_proxy_users(&mut cur, path, diags);
    if let Some(tls_val) = cur.take_raw("tls") {
        let tls_path = join_key(path, "tls");
        match tls_val {
            Value::Null => {}
            Value::Object(tmap) => {
                let mut tc = ObjectCursor::new(tmap, &tls_path);
                let en = tc.opt_bool("enabled", diags).unwrap_or(false);
                if en {
                    diags.push(
                        &tls_path,
                        ErrorCode::UnsupportedField,
                        "server-side TLS on local HTTP/SOCKS/mixed inbounds is not supported by Concord",
                    );
                } else {
                    tc.finish(diags);
                }
            }
            _ => diags.push(&tls_path, ErrorCode::InvalidValue, "expected an object"),
        }
    }
    if kind == "mixed" || kind == "http" {
        cur.reject_if_true(
            "set_system_proxy",
            ErrorCode::UnsupportedValue,
            "set_system_proxy: true is not supported in Concord",
            diags,
        );
    }
    cur.finish(diags);

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String(kind.to_owned()));
    fields.insert("users".into(), Value::Array(users));
    if kind == "socks" || kind == "mixed" {
        fields.insert("udp".into(), Value::Bool(true));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: kind.to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: false,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

fn parse_tproxy_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let network = cur.opt_str("network", diags);
    let udp = match network.as_deref() {
        None | Some("") => true,
        Some("tcp") => false,
        Some("udp") => {
            diags.push(
                join_key(path, "network"),
                ErrorCode::UnsupportedValue,
                "tproxy network: \"udp\"-only is unsupported because Concord tproxy always binds TCP",
            );
            true
        }
        Some(other) => {
            diags.push(
                join_key(path, "network"),
                ErrorCode::InvalidValue,
                format!(
                    "invalid tproxy network \"{other}\"; supported: \"tcp\" or omitted (tcp+udp)"
                ),
            );
            true
        }
    };
    cur.finish(diags);

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("tproxy".into()));
    fields.insert("udp".into(), Value::Bool(udp));

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "tproxy".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: false,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

fn parse_redirect_inbound(
    cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    cur.finish(diags);
    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("redir".into()));
    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "redirect".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: false,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_anytls_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let users = parse_name_password_users_map(&mut cur, path, true, diags);
    let padding_scheme = cur.opt_listable_str("padding_scheme", diags);
    let tls = cur
        .opt_object("tls", diags)
        .map(|tc| parse_server_tls(tc, ServerTlsKind::AnyTls, None, outbounds, base_dir, diags))
        .unwrap_or_default();
    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on anytls inbounds",
        diags,
    );
    cur.finish(diags);
    notices.extend(tls.notices.clone());

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("anytls".into()));
    fields.insert("users".into(), Value::Object(users));
    if let Some(ps) = padding_scheme {
        let joined = ps.join("\n");
        if !joined.is_empty() {
            fields.insert("padding-scheme".into(), Value::String(joined));
        }
    }
    apply_server_tls_to_listener(&tls, &mut fields);

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "anytls".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: tls.enabled,
        needs_tls_or_shadowtls: true,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_hysteria2_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let users = parse_name_password_users_map(&mut cur, path, true, diags);
    let up_mbps = cur.opt_u32("up_mbps", diags);
    let down_mbps = cur.opt_u32("down_mbps", diags);
    let ignore_bw = cur
        .opt_bool("ignore_client_bandwidth", diags)
        .unwrap_or(false);
    if ignore_bw && (up_mbps.unwrap_or(0) > 0 || down_mbps.unwrap_or(0) > 0) {
        diags.push(
            join_key(path, "ignore_client_bandwidth"),
            ErrorCode::Conflict,
            "hysteria2 ignore_client_bandwidth: true conflicts with non-zero up_mbps/down_mbps",
        );
    }

    let mut obfs_type: Option<String> = None;
    let mut obfs_pass: Option<String> = None;
    let mut obfs_min: Option<u32> = None;
    let mut obfs_max: Option<u32> = None;
    if let Some(mut obfs) = cur.opt_object("obfs", diags) {
        let otype = obfs.req_str("type", diags);
        let opass = obfs.req_str("password", diags);
        let omin = obfs.opt_u32("min_packet_size", diags);
        let omax = obfs.opt_u32("max_packet_size", diags);
        obfs.finish(diags);
        if let Some(t) = otype {
            if matches!(t.as_str(), "salamander" | "gecko") {
                obfs_type = Some(t);
                obfs_pass = opass;
                obfs_min = omin;
                obfs_max = omax;
            } else {
                diags.push(
                    join_key(&join_key(path, "obfs"), "type"),
                    ErrorCode::UnsupportedValue,
                    format!(
                        "unsupported hysteria2 obfs type \"{t}\"; supported: salamander, gecko"
                    ),
                );
            }
        }
    }

    let mut masquerade_url: Option<String> = None;
    if let Some(raw_masq) = cur.take_raw("masquerade") {
        let m_path = join_key(path, "masquerade");
        match raw_masq {
            Value::Null => {}
            Value::String(s) => {
                if !s.is_empty() {
                    if s.starts_with("http://")
                        || s.starts_with("https://")
                        || s.starts_with("file://")
                    {
                        masquerade_url = Some(s.clone());
                    } else {
                        diags.push(
                            &m_path,
                            ErrorCode::InvalidValue,
                            "hysteria2 masquerade string must be an http://, https://, or file:// URL",
                        );
                    }
                }
            }
            Value::Object(mmap) => {
                let mut mc = ObjectCursor::new(mmap, &m_path);
                let mtype = mc.req_str("type", diags);
                match mtype.as_deref() {
                    Some("proxy") => {
                        let url = mc.req_str("url", diags);
                        mc.reject_if_true(
                            "rewrite_host",
                            ErrorCode::EngineUnsupported,
                            "hysteria2 masquerade rewrite_host: true is not supported by Concord",
                            diags,
                        );
                        mc.finish(diags);
                        masquerade_url = url;
                    }
                    Some("file") => {
                        let dir = mc.req_str("directory", diags);
                        mc.finish(diags);
                        if let Some(d) = dir {
                            masquerade_url = Some(if d.starts_with("file://") {
                                d
                            } else {
                                format!("file://{d}")
                            });
                        }
                    }
                    Some("string") => {
                        let _ = mc.take_raw("status_code");
                        let _ = mc.take_raw("headers");
                        let _ = mc.take_raw("content");
                        mc.finish(diags);
                        diags.push(
                            join_key(&m_path, "type"),
                            ErrorCode::EngineUnsupported,
                            "hysteria2 masquerade type \"string\" is not supported by Concord (use \"proxy\" or \"file\")",
                        );
                    }
                    Some(other) => {
                        mc.finish(diags);
                        diags.push(
                            join_key(&m_path, "type"),
                            ErrorCode::UnsupportedValue,
                            format!("unsupported hysteria2 masquerade type \"{other}\""),
                        );
                    }
                    None => mc.finish(diags),
                }
            }
            _ => diags.push(
                &m_path,
                ErrorCode::InvalidValue,
                "hysteria2 masquerade must be a URL string or object",
            ),
        }
    }

    let bbr_profile = cur.opt_str("bbr_profile", diags).filter(|s| !s.is_empty());
    let cwnd = cur.opt_u32("cwnd", diags);
    let udp_mtu = cur.opt_u32("udp_mtu", diags);
    cur.reject_if_true(
        "brutal_debug",
        ErrorCode::UnsupportedValue,
        "hysteria2 brutal_debug: true is not supported in Concord",
        diags,
    );

    let tls = match cur.opt_object("tls", diags) {
        Some(tc) => parse_server_tls(tc, ServerTlsKind::Quic, None, outbounds, base_dir, diags),
        None => {
            diags.push(
                join_key(path, "tls"),
                ErrorCode::MissingRequiredField,
                "hysteria2 inbound requires tls object with enabled: true",
            );
            ParsedServerTls::default()
        }
    };
    if !tls.enabled {
        diags.push(
            join_key(&join_key(path, "tls"), "enabled"),
            ErrorCode::InvalidValue,
            "hysteria2 inbound requires tls.enabled: true",
        );
    }
    let mux = cur
        .opt_object("multiplex", diags)
        .and_then(|mc| parse_server_multiplex(mc, diags));
    cur.finish(diags);
    notices.extend(tls.notices.clone());

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("hysteria2".into()));
    fields.insert("users".into(), Value::Object(users));
    if let Some(up) = up_mbps
        && up > 0
    {
        fields.insert("up".into(), Value::String(format!("{up} Mbps")));
    }
    if let Some(down) = down_mbps
        && down > 0
    {
        fields.insert("down".into(), Value::String(format!("{down} Mbps")));
    }
    if ignore_bw {
        fields.insert("ignore-client-bandwidth".into(), Value::Bool(true));
    }
    if let (Some(ot), Some(op)) = (obfs_type, obfs_pass) {
        fields.insert("obfs".into(), Value::String(ot));
        fields.insert("obfs-password".into(), Value::String(op));
        if let Some(mn) = obfs_min {
            fields.insert("obfs-min-packet-size".into(), Value::from(mn));
        }
        if let Some(mx) = obfs_max {
            fields.insert("obfs-max-packet-size".into(), Value::from(mx));
        }
    }
    if let Some(m) = masquerade_url {
        fields.insert("masquerade".into(), Value::String(m));
    }
    if let Some(bbr) = bbr_profile {
        fields.insert("bbr-profile".into(), Value::String(bbr));
    }
    if let Some(c) = cwnd {
        fields.insert("cwnd".into(), Value::from(c));
    }
    if let Some(mtu) = udp_mtu {
        fields.insert("udp-mtu".into(), Value::from(mtu));
    }
    apply_server_tls_to_listener(&tls, &mut fields);
    if let Some(m) = mux {
        fields.insert("mux-option".into(), Value::Object(m));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "hysteria2".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: true,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_vmess_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let mut users_out = Vec::new();
    let users_path = join_key(path, "users");
    if let Some(arr) = cur.opt_array("users", diags) {
        if arr.is_empty() {
            diags.push(
                &users_path,
                ErrorCode::MissingRequiredField,
                "vmess inbound users[] must not be empty",
            );
        }
        for (i, item) in arr.iter().enumerate() {
            let up = join_index(&users_path, i);
            let Some(umap) = item.as_object() else {
                diags.push(&up, ErrorCode::InvalidValue, "user entry must be an object");
                continue;
            };
            let mut uc = ObjectCursor::new(umap, &up);
            let name = uc.opt_str("name", diags).unwrap_or_default();
            let uuid = uc.req_str("uuid", diags);
            if let Some(u) = &uuid
                && let Err(msg) = validate_uuid(u)
            {
                diags.push(join_key(&up, "uuid"), ErrorCode::InvalidValue, msg);
            }
            let a1 = uc.opt_u16("alterId", diags);
            let a2 = uc.opt_u16("alter_id", diags);
            let alter_id = match (a1, a2) {
                (Some(_), Some(_)) => {
                    diags.push(
                        join_key(&up, "alter_id"),
                        ErrorCode::Conflict,
                        "vmess user cannot specify both alterId and alter_id",
                    );
                    0
                }
                (Some(v), None) => {
                    if v > 0 {
                        diags.push(
                            join_key(&up, "alterId"),
                            ErrorCode::EngineUnsupported,
                            "Concord VMess server is AEAD-only and does not support alterId > 0",
                        );
                    }
                    v
                }
                (None, Some(v)) => {
                    if v > 0 {
                        diags.push(
                            join_key(&up, "alter_id"),
                            ErrorCode::EngineUnsupported,
                            "Concord VMess server is AEAD-only and does not support alter_id > 0",
                        );
                    }
                    v
                }
                (None, None) => 0,
            };
            uc.finish(diags);
            if let Some(u) = uuid {
                let mut m = Map::new();
                if !name.is_empty() {
                    m.insert("username".into(), Value::String(name));
                }
                m.insert("uuid".into(), Value::String(u));
                m.insert("alterId".into(), Value::String(alter_id.to_string()));
                users_out.push(Value::Object(m));
            }
        }
    } else {
        diags.push(
            &users_path,
            ErrorCode::MissingRequiredField,
            "vmess inbound requires users[]",
        );
    }

    let transport = cur
        .opt_object("transport", diags)
        .and_then(|tc| parse_server_transport(tc, "vmess", diags));
    let tls = cur
        .opt_object("tls", diags)
        .map(|tc| {
            parse_server_tls(
                tc,
                ServerTlsKind::TcpWithReality,
                transport.as_ref().map(|t| t.kind.as_str()),
                outbounds,
                base_dir,
                diags,
            )
        })
        .unwrap_or_default();
    let mux = cur
        .opt_object("multiplex", diags)
        .and_then(|mc| parse_server_multiplex(mc, diags));
    cur.finish(diags);
    notices.extend(tls.notices.clone());
    if let Some(tr) = &transport {
        notices.extend(tr.notices.clone());
    }

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("vmess".into()));
    fields.insert("users".into(), Value::Array(users_out));
    apply_server_tls_to_listener(&tls, &mut fields);
    if let Some(tr) = &transport {
        apply_server_transport_to_listener(tr, &mut fields);
    }
    if let Some(m) = mux {
        fields.insert("mux-option".into(), Value::Object(m));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "vmess".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: tls.enabled,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_vless_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let mut users_out = Vec::new();
    let mut any_vision = false;
    let users_path = join_key(path, "users");
    if let Some(arr) = cur.opt_array("users", diags) {
        if arr.is_empty() {
            diags.push(
                &users_path,
                ErrorCode::MissingRequiredField,
                "vless inbound users[] must not be empty",
            );
        }
        for (i, item) in arr.iter().enumerate() {
            let up = join_index(&users_path, i);
            let Some(umap) = item.as_object() else {
                diags.push(&up, ErrorCode::InvalidValue, "user entry must be an object");
                continue;
            };
            let mut uc = ObjectCursor::new(umap, &up);
            let name = uc.opt_str("name", diags).unwrap_or_default();
            let uuid = uc.req_str("uuid", diags);
            if let Some(u) = &uuid
                && let Err(msg) = validate_uuid(u)
            {
                diags.push(join_key(&up, "uuid"), ErrorCode::InvalidValue, msg);
            }
            let flow = uc.opt_str("flow", diags).unwrap_or_default();
            if !matches!(flow.as_str(), "" | "xtls-rprx-vision") {
                diags.push(
                    join_key(&up, "flow"),
                    ErrorCode::UnsupportedValue,
                    format!(
                        "unsupported vless server flow \"{flow}\"; supported: \"\", \"xtls-rprx-vision\""
                    ),
                );
            } else if !flow.is_empty() {
                any_vision = true;
            }
            uc.finish(diags);
            if let Some(u) = uuid {
                let mut m = Map::new();
                if !name.is_empty() {
                    m.insert("username".into(), Value::String(name));
                }
                m.insert("uuid".into(), Value::String(u));
                if !flow.is_empty() {
                    m.insert("flow".into(), Value::String(flow));
                }
                users_out.push(Value::Object(m));
            }
        }
    } else {
        diags.push(
            &users_path,
            ErrorCode::MissingRequiredField,
            "vless inbound requires users[]",
        );
    }

    let raw_dec = cur.opt_str("decryption", diags).unwrap_or_default();
    let decryption = if raw_dec.is_empty() || raw_dec == "none" {
        None
    } else {
        Some(raw_dec)
    };

    let transport = cur
        .opt_object("transport", diags)
        .and_then(|tc| parse_server_transport(tc, "vless", diags));
    let tls = cur
        .opt_object("tls", diags)
        .map(|tc| {
            parse_server_tls(
                tc,
                ServerTlsKind::TcpWithReality,
                transport.as_ref().map(|t| t.kind.as_str()),
                outbounds,
                base_dir,
                diags,
            )
        })
        .unwrap_or_default();
    let mux = cur
        .opt_object("multiplex", diags)
        .and_then(|mc| parse_server_multiplex(mc, diags));
    cur.finish(diags);
    notices.extend(tls.notices.clone());
    if let Some(tr) = &transport {
        notices.extend(tr.notices.clone());
    }

    if any_vision {
        if transport.is_some() {
            diags.push(
                join_key(path, "transport"),
                ErrorCode::Conflict,
                "VLESS Vision flow cannot be combined with non-TCP server transport",
            );
        }
        if mux.is_some() {
            diags.push(
                join_key(path, "multiplex"),
                ErrorCode::Conflict,
                "VLESS Vision flow cannot be combined with server multiplex",
            );
        }
    }

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("vless".into()));
    fields.insert("users".into(), Value::Array(users_out));
    if let Some(dec) = &decryption {
        fields.insert("decryption".into(), Value::String(dec.clone()));
    }
    apply_server_tls_to_listener(&tls, &mut fields);
    if let Some(tr) = &transport {
        apply_server_transport_to_listener(tr, &mut fields);
    }
    if let Some(m) = mux {
        fields.insert("mux-option".into(), Value::Object(m));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "vless".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: tls.enabled,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: decryption.is_none(),
        listener_fields: fields,
        shadowtls: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_trojan_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let mut users_out = Vec::new();
    let users_path = join_key(path, "users");
    if let Some(arr) = cur.opt_array("users", diags) {
        if arr.is_empty() {
            diags.push(
                &users_path,
                ErrorCode::MissingRequiredField,
                "trojan inbound users[] must not be empty",
            );
        }
        for (i, item) in arr.iter().enumerate() {
            let up = join_index(&users_path, i);
            let Some(umap) = item.as_object() else {
                diags.push(&up, ErrorCode::InvalidValue, "user entry must be an object");
                continue;
            };
            let mut uc = ObjectCursor::new(umap, &up);
            let name = uc.opt_str("name", diags).unwrap_or_default();
            let password = uc.req_str("password", diags);
            uc.finish(diags);
            if let Some(pw) = password {
                let mut m = Map::new();
                if !name.is_empty() {
                    m.insert("username".into(), Value::String(name));
                }
                m.insert("password".into(), Value::String(pw));
                users_out.push(Value::Object(m));
            }
        }
    } else {
        diags.push(
            &users_path,
            ErrorCode::MissingRequiredField,
            "trojan inbound requires users[]",
        );
    }

    cur.reject_unsupported_with_code(
        "fallback",
        ErrorCode::EngineUnsupported,
        "trojan inbound fallback is not supported by Concord",
        diags,
    );
    cur.reject_unsupported_with_code(
        "fallback_for_alpn",
        ErrorCode::EngineUnsupported,
        "trojan inbound fallback_for_alpn is not supported by Concord",
        diags,
    );

    let transport = cur
        .opt_object("transport", diags)
        .and_then(|tc| parse_server_transport(tc, "trojan", diags));
    let tls = cur
        .opt_object("tls", diags)
        .map(|tc| {
            parse_server_tls(
                tc,
                ServerTlsKind::TcpWithReality,
                transport.as_ref().map(|t| t.kind.as_str()),
                outbounds,
                base_dir,
                diags,
            )
        })
        .unwrap_or_default();
    let mux = cur
        .opt_object("multiplex", diags)
        .and_then(|mc| parse_server_multiplex(mc, diags));
    cur.finish(diags);
    notices.extend(tls.notices.clone());
    if let Some(tr) = &transport {
        notices.extend(tr.notices.clone());
    }

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("trojan".into()));
    fields.insert("users".into(), Value::Array(users_out));
    apply_server_tls_to_listener(&tls, &mut fields);
    if let Some(tr) = &transport {
        apply_server_transport_to_listener(tr, &mut fields);
    }
    if let Some(m) = mux {
        fields.insert("mux-option".into(), Value::Object(m));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "trojan".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: tls.enabled,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: true,
        listener_fields: fields,
        shadowtls: None,
    })
}

fn parse_shadowsocks_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let method = cur.req_str("method", diags);
    let password = cur.opt_str("password", diags).unwrap_or_default();
    let users = parse_name_password_users_map(&mut cur, path, false, diags);
    if password.is_empty() && users.is_empty() {
        diags.push(
            join_key(path, "password"),
            ErrorCode::MissingRequiredField,
            "shadowsocks inbound requires password or users[]",
        );
    }
    let network = cur.opt_str("network", diags);
    let udp = match network.as_deref() {
        None | Some("") => true,
        Some("tcp") => false,
        Some("udp") => {
            diags.push(
                join_key(path, "network"),
                ErrorCode::UnsupportedValue,
                "shadowsocks inbound network: \"udp\"-only is unsupported (Concord SS listener always binds TCP)",
            );
            true
        }
        Some(other) => {
            diags.push(
                join_key(path, "network"),
                ErrorCode::InvalidValue,
                format!("invalid shadowsocks network \"{other}\""),
            );
            true
        }
    };
    cur.reject_if_true(
        "managed",
        ErrorCode::UnsupportedValue,
        "shadowsocks managed: true is not supported in Concord",
        diags,
    );
    let mux = cur
        .opt_object("multiplex", diags)
        .and_then(|mc| parse_server_multiplex(mc, diags));
    cur.finish(diags);

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("shadowsocks".into()));
    if let Some(m) = method {
        fields.insert("cipher".into(), Value::String(m));
    }
    if !password.is_empty() {
        fields.insert("password".into(), Value::String(password));
    }
    if !users.is_empty() {
        fields.insert("users".into(), Value::Object(users));
    }
    fields.insert("udp".into(), Value::Bool(udp));
    if let Some(m) = mux {
        fields.insert("mux-option".into(), Value::Object(m));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "shadowsocks".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: false,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_tuic_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    notices: &mut Vec<String>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let mut users_map = Map::new();
    let users_path = join_key(path, "users");
    if let Some(arr) = cur.opt_array("users", diags) {
        if arr.is_empty() {
            diags.push(
                &users_path,
                ErrorCode::MissingRequiredField,
                "tuic inbound users[] must not be empty",
            );
        }
        for (i, item) in arr.iter().enumerate() {
            let up = join_index(&users_path, i);
            let Some(umap) = item.as_object() else {
                diags.push(&up, ErrorCode::InvalidValue, "user entry must be an object");
                continue;
            };
            let mut uc = ObjectCursor::new(umap, &up);
            let _name = uc.opt_str("name", diags);
            let uuid = uc.req_str("uuid", diags);
            let password = uc.req_str("password", diags);
            uc.finish(diags);
            if let Some(u) = &uuid
                && let Err(msg) = validate_uuid(u)
            {
                diags.push(join_key(&up, "uuid"), ErrorCode::InvalidValue, msg);
            }
            if let (Some(u), Some(pw)) = (uuid, password) {
                if users_map.contains_key(&u) {
                    diags.push(
                        join_key(&up, "uuid"),
                        ErrorCode::InvalidValue,
                        format!("duplicate tuic user uuid \"{u}\""),
                    );
                } else {
                    users_map.insert(u, Value::String(pw));
                }
            }
        }
    } else {
        diags.push(
            &users_path,
            ErrorCode::MissingRequiredField,
            "tuic inbound requires users[]",
        );
    }

    let cc = cur.opt_str("congestion_control", diags);
    if let Some(c) = &cc
        && !matches!(c.as_str(), "" | "cubic" | "new_reno" | "bbr")
    {
        diags.push(
            join_key(path, "congestion_control"),
            ErrorCode::UnsupportedValue,
            format!("unsupported tuic congestion_control \"{c}\"; supported: cubic, new_reno, bbr"),
        );
    }

    let auth_timeout_ms = cur
        .opt_str("auth_timeout", diags)
        .filter(|s| !s.is_empty())
        .and_then(|s| match parse_duration_ms(&s) {
            Ok(ms) => Some(ms),
            Err(msg) => {
                diags.push(join_key(path, "auth_timeout"), ErrorCode::InvalidValue, msg);
                None
            }
        });
    if let Some(false) = cur.opt_bool("zero_rtt_handshake", diags) {
        notices.push(format!(
            "{path}.zero_rtt_handshake: Concord TUIC server enables 0-RTT natively"
        ));
    }
    cur.reject_unsupported(
        "heartbeat",
        "tuic inbound heartbeat is not supported in Concord",
        diags,
    );
    let max_idle_ms = cur
        .opt_str("max_idle_time", diags)
        .filter(|s| !s.is_empty())
        .and_then(|s| match parse_duration_ms(&s) {
            Ok(ms) => Some(ms),
            Err(msg) => {
                diags.push(
                    join_key(path, "max_idle_time"),
                    ErrorCode::InvalidValue,
                    msg,
                );
                None
            }
        });
    let max_udp_pkt = cur.opt_u32("max_udp_relay_packet_size", diags);

    let tls = match cur.opt_object("tls", diags) {
        Some(tc) => parse_server_tls(tc, ServerTlsKind::Quic, None, outbounds, base_dir, diags),
        None => {
            diags.push(
                join_key(path, "tls"),
                ErrorCode::MissingRequiredField,
                "tuic inbound requires tls object with enabled: true",
            );
            ParsedServerTls::default()
        }
    };
    if !tls.enabled {
        diags.push(
            join_key(&join_key(path, "tls"), "enabled"),
            ErrorCode::InvalidValue,
            "tuic inbound requires tls.enabled: true",
        );
    }
    let mux = cur
        .opt_object("multiplex", diags)
        .and_then(|mc| parse_server_multiplex(mc, diags));
    cur.finish(diags);
    notices.extend(tls.notices.clone());

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("tuic".into()));
    fields.insert("users".into(), Value::Object(users_map));
    if let Some(c) = cc
        && !c.is_empty()
    {
        fields.insert("congestion-controller".into(), Value::String(c));
    }
    if let Some(ms) = auth_timeout_ms {
        fields.insert("authentication-timeout".into(), Value::from(ms));
    }
    if let Some(ms) = max_idle_ms {
        fields.insert("max-idle-time".into(), Value::from(ms));
    }
    if let Some(sz) = max_udp_pkt {
        fields.insert("max-udp-relay-packet-size".into(), Value::from(sz));
    }
    apply_server_tls_to_listener(&tls, &mut fields);
    if let Some(m) = mux {
        fields.insert("mux-option".into(), Value::Object(m));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "tuic".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: true,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_shadowtls_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    outbounds: &OutboundRegistry,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let version = cur.opt_u16("version", diags).unwrap_or(1);
    if !(1..=3).contains(&version) {
        diags.push(
            join_key(path, "version"),
            ErrorCode::InvalidValue,
            format!("invalid shadowtls version {version}; supported: 1, 2, 3"),
        );
    }
    let password = cur.opt_str("password", diags).unwrap_or_default();
    let mut users_out = Vec::new();
    if let Some(arr) = cur.opt_array("users", diags) {
        let upath = join_key(path, "users");
        for (i, item) in arr.iter().enumerate() {
            let p = join_index(&upath, i);
            let Some(umap) = item.as_object() else {
                diags.push(&p, ErrorCode::InvalidValue, "user must be an object");
                continue;
            };
            let mut uc = ObjectCursor::new(umap, &p);
            let name = uc.opt_str("name", diags).unwrap_or_default();
            let pw = uc.req_str("password", diags);
            uc.finish(diags);
            if let Some(pw) = pw {
                let mut m = Map::new();
                m.insert("name".into(), Value::String(name));
                m.insert("password".into(), Value::String(pw));
                users_out.push(Value::Object(m));
            }
        }
    }
    if version == 3 && users_out.is_empty() {
        diags.push(
            join_key(path, "users"),
            ErrorCode::MissingRequiredField,
            "shadowtls v3 requires at least one user in users[]",
        );
    }

    let handshake = cur
        .opt_object("handshake", diags)
        .map(|hc| parse_shadowtls_handshake(hc, outbounds, diags));

    let mut by_name = Map::new();
    if let Some(raw_hmap) = cur.take_raw("handshake_for_server_name") {
        let hpath = join_key(path, "handshake_for_server_name");
        match raw_hmap {
            Value::Null => {}
            Value::Object(map) => {
                for (sni, val) in map {
                    let sp = join_key(&hpath, sni);
                    let Some(hobj) = val.as_object() else {
                        diags.push(
                            &sp,
                            ErrorCode::InvalidValue,
                            "handshake entry must be an object",
                        );
                        continue;
                    };
                    let hs =
                        parse_shadowtls_handshake(ObjectCursor::new(hobj, &sp), outbounds, diags);
                    by_name.insert(sni.clone(), Value::Object(hs));
                }
            }
            _ => diags.push(&hpath, ErrorCode::InvalidValue, "expected an object"),
        }
    }

    let strict_mode = cur.opt_bool("strict_mode", diags).unwrap_or(false);
    let wildcard_sni = cur.opt_str("wildcard_sni", diags).unwrap_or_default();
    if !matches!(wildcard_sni.as_str(), "" | "off" | "authed" | "all") {
        diags.push(
            join_key(path, "wildcard_sni"),
            ErrorCode::InvalidValue,
            format!(
                "invalid shadowtls wildcard_sni \"{wildcard_sni}\"; supported: off, authed, all"
            ),
        );
    }

    if handshake.is_none() && (version < 3 || matches!(wildcard_sni.as_str(), "" | "off")) {
        diags.push(
            join_key(path, "handshake"),
            ErrorCode::MissingRequiredField,
            "shadowtls requires handshake (unless version == 3 with wildcard_sni \"authed\" or \"all\")",
        );
    }

    let detour = cur.req_str("detour", diags);
    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on shadowtls inbounds",
        diags,
    );
    cur.finish(diags);

    let mut block = Map::new();
    block.insert("enable".into(), Value::Bool(true));
    block.insert("version".into(), Value::from(version));
    if !password.is_empty() {
        block.insert("password".into(), Value::String(password));
    }
    if !users_out.is_empty() {
        block.insert("users".into(), Value::Array(users_out));
    }
    if let Some(hs) = handshake {
        block.insert("handshake".into(), Value::Object(hs));
    }
    if !by_name.is_empty() {
        block.insert("handshake-for-server-name".into(), Value::Object(by_name));
    }
    if strict_mode {
        block.insert("strict-mode".into(), Value::Bool(true));
    }
    if !wildcard_sni.is_empty() && wildcard_sni != "off" {
        block.insert("wildcard-sni".into(), Value::String(wildcard_sni));
    }

    let detour_target = detour?;
    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "shadowtls".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: false,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: Map::new(),
        shadowtls: Some(PendingShadowTls {
            detour_target,
            detour_path: join_key(path, "detour"),
            config_block: block,
        }),
    })
}

fn parse_shadowtls_handshake(
    mut cur: ObjectCursor<'_>,
    outbounds: &OutboundRegistry,
    diags: &mut Diagnostics,
) -> Map<String, Value> {
    let detour_path = cur.child_path("detour");
    let server = cur.req_str("server", diags);
    let port = cur.req_port("server_port", diags);
    let detour = cur.opt_str("detour", diags).filter(|s| !s.is_empty());
    cur.finish(diags);

    let mut m = Map::new();
    if let (Some(s), Some(p)) = (server, port) {
        let dest = if s.contains(':') && !s.starts_with('[') {
            format!("[{s}]:{p}")
        } else {
            format!("{s}:{p}")
        };
        m.insert("dest".into(), Value::String(dest));
    }
    if let Some(d) = detour {
        if let Some(cname) = outbounds.resolve_target(&d) {
            m.insert("proxy".into(), Value::String(cname.to_owned()));
        } else {
            diags.push(
                detour_path,
                ErrorCode::InvalidValue,
                format!("shadowtls handshake.detour references unknown outbound \"{d}\""),
            );
        }
    }
    m
}

fn parse_mieru_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let transport = cur.req_str("transport", diags).map(|t| {
        let up = t.to_ascii_uppercase();
        if !matches!(up.as_str(), "TCP" | "UDP") {
            diags.push(
                join_key(path, "transport"),
                ErrorCode::InvalidValue,
                format!("invalid mieru transport \"{t}\"; expected TCP or UDP"),
            );
        }
        up
    });

    let mut users_map = Map::new();
    let users_path = join_key(path, "users");
    if let Some(arr) = cur.opt_array("users", diags) {
        if arr.is_empty() {
            diags.push(
                &users_path,
                ErrorCode::MissingRequiredField,
                "mieru inbound users[] must not be empty",
            );
        }
        for (i, item) in arr.iter().enumerate() {
            let up = join_index(&users_path, i);
            let Some(umap) = item.as_object() else {
                diags.push(&up, ErrorCode::InvalidValue, "user entry must be an object");
                continue;
            };
            let mut uc = ObjectCursor::new(umap, &up);
            let n1 = uc.opt_str("name", diags);
            let n2 = uc.opt_str("username", diags);
            let uname = match (n1, n2) {
                (Some(_), Some(_)) => {
                    diags.push(
                        join_key(&up, "username"),
                        ErrorCode::Conflict,
                        "mieru user cannot specify both name and username",
                    );
                    None
                }
                (Some(s), None) | (None, Some(s)) if !s.is_empty() => Some(s),
                _ => {
                    diags.push(
                        join_key(&up, "name"),
                        ErrorCode::MissingRequiredField,
                        "mieru user requires name or username",
                    );
                    None
                }
            };
            let pw = uc.req_str("password", diags);
            uc.finish(diags);
            if let (Some(u), Some(p)) = (uname, pw) {
                if users_map.contains_key(&u) {
                    diags.push(
                        join_key(&up, "name"),
                        ErrorCode::InvalidValue,
                        format!("duplicate mieru username \"{u}\""),
                    );
                } else {
                    users_map.insert(u, Value::String(p));
                }
            }
        }
    } else {
        diags.push(
            &users_path,
            ErrorCode::MissingRequiredField,
            "mieru inbound requires users[]",
        );
    }

    let traffic_pattern = cur
        .opt_str("traffic_pattern", diags)
        .filter(|s| !s.is_empty());
    let user_hint = cur
        .opt_bool("user_hint_is_mandatory", diags)
        .unwrap_or(false);
    let tcp_idle_timeout: Option<u64> = if let Some(raw) = cur.take_raw("tcp_idle_timeout") {
        let tpath = join_key(path, "tcp_idle_timeout");
        match raw {
            Value::Null => None,
            Value::Number(n) => match n.as_u64() {
                Some(v) if v == 0 || v >= 60 => Some(v),
                _ => {
                    diags.push(
                        tpath,
                        ErrorCode::InvalidValue,
                        "mieru tcp_idle_timeout must be 0 or >= 60 seconds",
                    );
                    None
                }
            },
            Value::String(s) if !s.is_empty() => match parse_duration_secs(s) {
                Ok(v) if v == 0 || v >= 60 => Some(v),
                Ok(_) => {
                    diags.push(
                        tpath,
                        ErrorCode::InvalidValue,
                        "mieru tcp_idle_timeout must be 0 or >= 60 seconds",
                    );
                    None
                }
                Err(msg) => {
                    diags.push(tpath, ErrorCode::InvalidValue, msg);
                    None
                }
            },
            Value::String(_) => None,
            _ => {
                diags.push(
                    tpath,
                    ErrorCode::InvalidValue,
                    "mieru tcp_idle_timeout must be integer seconds or duration string",
                );
                None
            }
        }
    } else {
        None
    };

    cur.reject_unsupported(
        "multiplex",
        "multiplex is not supported on mieru inbounds",
        diags,
    );
    cur.finish(diags);

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("mieru".into()));
    if let Some(tr) = transport {
        fields.insert("transport".into(), Value::String(tr));
    }
    fields.insert("users".into(), Value::Object(users_map));
    if let Some(tp) = traffic_pattern {
        fields.insert("traffic-pattern".into(), Value::String(tp));
    }
    if user_hint {
        fields.insert("user-hint-is-mandatory".into(), Value::Bool(true));
    }
    if let Some(t) = tcp_idle_timeout
        && t > 0
    {
        fields.insert("tcp-idle-timeout".into(), Value::from(t));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "mieru".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: false,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

fn parse_snell_inbound(
    mut cur: ObjectCursor<'_>,
    path: &str,
    tag: &str,
    listen: String,
    port: Option<u16>,
    routing_mark: Option<u32>,
    diags: &mut Diagnostics,
) -> Option<PendingInbound> {
    let psk = cur.req_str("psk", diags);
    let version = cur.opt_u16("version", diags).unwrap_or(4);
    if !(1..=6).contains(&version) {
        diags.push(
            join_key(path, "version"),
            ErrorCode::InvalidValue,
            format!("unsupported snell inbound version {version}; supported: 1..=6"),
        );
    }
    let mode = cur.opt_str("mode", diags).filter(|s| !s.is_empty());
    if mode.is_some() && version != 6 {
        diags.push(
            join_key(path, "mode"),
            ErrorCode::Conflict,
            "snell inbound mode is only supported on version 6",
        );
    }
    let network = cur.opt_str("network", diags);
    let udp = match network.as_deref() {
        None | Some("") => true,
        Some("tcp") => false,
        Some("udp") => {
            diags.push(
                join_key(path, "network"),
                ErrorCode::UnsupportedValue,
                "snell inbound network: \"udp\"-only is unsupported",
            );
            true
        }
        Some(other) => {
            diags.push(
                join_key(path, "network"),
                ErrorCode::InvalidValue,
                format!("invalid snell network \"{other}\""),
            );
            true
        }
    };

    let mut obfs_opts = None;
    if let Some(mut obfs) = cur.opt_object("obfs", diags) {
        let omode = obfs.req_str("mode", diags);
        let ohost = obfs.opt_str("host", diags).filter(|s| !s.is_empty());
        obfs.finish(diags);
        if let Some(m) = omode {
            if !matches!(m.as_str(), "http" | "tls") {
                diags.push(
                    join_key(&join_key(path, "obfs"), "mode"),
                    ErrorCode::UnsupportedValue,
                    format!("unsupported snell obfs mode \"{m}\"; supported: http, tls"),
                );
            } else if version == 6 {
                diags.push(
                    join_key(path, "obfs"),
                    ErrorCode::Conflict,
                    "snell inbound version 6 does not support obfs",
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
        "multiplex is not supported on snell inbounds",
        diags,
    );
    cur.finish(diags);

    let mut fields = Map::new();
    fields.insert("type".into(), Value::String("snell".into()));
    if let Some(k) = psk {
        fields.insert("psk".into(), Value::String(k));
    }
    fields.insert("version".into(), Value::from(version));
    if let Some(m) = mode {
        fields.insert("mode".into(), Value::String(m));
    }
    fields.insert("udp".into(), Value::Bool(udp));
    if let Some(om) = obfs_opts {
        fields.insert("obfs-opts".into(), Value::Object(om));
    }

    Some(PendingInbound {
        path: path.to_owned(),
        tag: tag.to_owned(),
        kind: "snell".to_owned(),
        listen,
        port,
        routing_mark,
        has_tls_or_reality: false,
        needs_tls_or_shadowtls: false,
        needs_allow_insecure_if_plain: false,
        listener_fields: fields,
        shadowtls: None,
    })
}

fn parse_name_password_users_map(
    cur: &mut ObjectCursor<'_>,
    parent_path: &str,
    required: bool,
    diags: &mut Diagnostics,
) -> Map<String, Value> {
    let mut users_map = Map::new();
    let users_path = join_key(parent_path, "users");
    let Some(arr) = cur.opt_array("users", diags) else {
        if required {
            diags.push(
                &users_path,
                ErrorCode::MissingRequiredField,
                "inbound requires non-empty users[]",
            );
        }
        return users_map;
    };
    if required && arr.is_empty() {
        diags.push(
            &users_path,
            ErrorCode::MissingRequiredField,
            "inbound users[] must not be empty",
        );
        return users_map;
    }

    let mut parsed_entries: Vec<(Option<String>, String, String)> = Vec::new();
    for (i, item) in arr.iter().enumerate() {
        let up = join_index(&users_path, i);
        let Some(umap) = item.as_object() else {
            diags.push(&up, ErrorCode::InvalidValue, "user entry must be an object");
            continue;
        };
        let mut uc = ObjectCursor::new(umap, &up);
        let name = uc.opt_str("name", diags).filter(|s| !s.is_empty());
        let password = uc.req_str("password", diags);
        uc.finish(diags);
        if let Some(pw) = password {
            parsed_entries.push((name, pw, up));
        }
    }

    let nameless_count = parsed_entries
        .iter()
        .filter(|(n, _, _)| n.is_none())
        .count();
    let mut synth_idx = 0usize;
    for (name_opt, pw, up) in parsed_entries {
        let key = match name_opt {
            Some(n) => {
                if users_map.contains_key(&n) {
                    diags.push(
                        join_key(&up, "name"),
                        ErrorCode::InvalidValue,
                        format!("duplicate user name \"{n}\""),
                    );
                    continue;
                }
                n
            }
            None => {
                if nameless_count == 1 && !users_map.contains_key("") {
                    String::new()
                } else {
                    let mut candidate = format!("user-{synth_idx}");
                    synth_idx += 1;
                    while users_map.contains_key(&candidate) {
                        candidate = format!("user-{synth_idx}");
                        synth_idx += 1;
                    }
                    candidate
                }
            }
        };
        users_map.insert(key, Value::String(pw));
    }
    users_map
}

fn parse_proxy_users(
    cur: &mut ObjectCursor<'_>,
    parent_path: &str,
    diags: &mut Diagnostics,
) -> Vec<Value> {
    let mut users_out = Vec::new();
    let Some(arr) = cur.opt_array("users", diags) else {
        return users_out;
    };
    let users_path = join_key(parent_path, "users");
    for (i, item) in arr.iter().enumerate() {
        let u_path = join_index(&users_path, i);
        let Some(umap) = item.as_object() else {
            diags.push(
                &u_path,
                ErrorCode::InvalidValue,
                "user entry must be an object",
            );
            continue;
        };
        let mut uc = ObjectCursor::new(umap, &u_path);
        let username = uc.req_str("username", diags);
        let password = uc.req_str("password", diags);
        uc.finish(diags);
        if let (Some(u), Some(p)) = (username, password) {
            let mut m = Map::new();
            m.insert("username".into(), Value::String(u));
            m.insert("password".into(), Value::String(p));
            users_out.push(Value::Object(m));
        }
    }
    users_out
}

fn parse_tun(mut cur: ObjectCursor<'_>, path: &str, diags: &mut Diagnostics) -> Map<String, Value> {
    let mut tun = Map::new();
    tun.insert("enable".into(), Value::Bool(true));

    if let Some(dev) = cur.opt_str("interface_name", diags)
        && !dev.is_empty()
    {
        tun.insert("device".into(), Value::String(dev));
    }
    if let Some(mtu) = cur.opt_u32("mtu", diags) {
        if mtu == 0 {
            diags.push(
                join_key(path, "mtu"),
                ErrorCode::InvalidValue,
                "mtu must be > 0",
            );
        } else {
            tun.insert("mtu".into(), Value::from(mtu));
        }
    }

    let auto_route = cur.opt_bool("auto_route", diags).unwrap_or(false);
    let strict_route = cur.opt_bool("strict_route", diags).unwrap_or(false);
    tun.insert("auto-route".into(), Value::Bool(auto_route));
    tun.insert("strict-route".into(), Value::Bool(strict_route));

    cur.reject_if_true(
        "auto_redirect",
        ErrorCode::EngineUnsupported,
        "tun.auto_redirect is not supported by Concord",
        diags,
    );
    cur.reject_if_true(
        "endpoint_independent_nat",
        ErrorCode::EngineUnsupported,
        "tun.endpoint_independent_nat is not supported by Concord (uses per-flow UDP NAT)",
        diags,
    );

    for (field, reason) in [
        (
            "include_package",
            "tun.include_package is not supported in Concord",
        ),
        (
            "exclude_package",
            "tun.exclude_package is not supported in Concord",
        ),
        (
            "include_android_user",
            "tun.include_android_user is not supported in Concord",
        ),
        (
            "route_address_set",
            "tun.route_address_set is not supported in Concord",
        ),
        (
            "route_exclude_address_set",
            "tun.route_exclude_address_set is not supported in Concord",
        ),
        (
            "platform",
            "tun.platform (http_proxy) is not supported in Concord",
        ),
        (
            "include_uid_range",
            "tun.include_uid_range is not supported in Concord",
        ),
        (
            "exclude_uid_range",
            "tun.exclude_uid_range is not supported in Concord",
        ),
    ] {
        cur.reject_unsupported(field, reason, diags);
    }

    for key in ["address", "inet4_address", "inet6_address"] {
        if let Some(list) = cur.opt_listable_str(key, diags) {
            let kpath = join_key(path, key);
            for (i, cidr) in list.iter().enumerate() {
                if let Err(msg) = validate_cidr(cidr) {
                    diags.push(join_index(&kpath, i), ErrorCode::InvalidValue, msg);
                }
            }
        }
    }

    if let Some(stack) = cur.opt_str("stack", diags)
        && !matches!(stack.as_str(), "mixed" | "gvisor" | "system")
    {
        diags.push(
            join_key(path, "stack"),
            ErrorCode::InvalidValue,
            format!("invalid tun.stack \"{stack}\"; supported: mixed, gvisor, system"),
        );
    }

    let mut route_addrs = Vec::new();
    for key in [
        "route_address",
        "inet4_route_address",
        "inet6_route_address",
    ] {
        if let Some(list) = cur.opt_listable_str(key, diags) {
            let kpath = join_key(path, key);
            for (i, cidr) in list.into_iter().enumerate() {
                if let Err(msg) = validate_cidr(&cidr) {
                    diags.push(join_index(&kpath, i), ErrorCode::InvalidValue, msg);
                } else {
                    route_addrs.push(Value::String(cidr));
                }
            }
        }
    }
    if !route_addrs.is_empty() {
        tun.insert("route-address".into(), Value::Array(route_addrs));
    }

    let mut route_excl = Vec::new();
    for key in [
        "route_exclude_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
    ] {
        if let Some(list) = cur.opt_listable_str(key, diags) {
            let kpath = join_key(path, key);
            for (i, cidr) in list.into_iter().enumerate() {
                if let Err(msg) = validate_cidr(&cidr) {
                    diags.push(join_index(&kpath, i), ErrorCode::InvalidValue, msg);
                } else {
                    route_excl.push(Value::String(cidr));
                }
            }
        }
    }
    if !route_excl.is_empty() {
        tun.insert("route-exclude-address".into(), Value::Array(route_excl));
    }

    if let Some(list) = cur.opt_listable_str("include_interface", diags) {
        tun.insert(
            "include-interface".into(),
            Value::Array(list.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(list) = cur.opt_listable_str("exclude_interface", diags) {
        tun.insert(
            "exclude-interface".into(),
            Value::Array(list.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(list) = cur.opt_listable_u32("include_uid", diags) {
        tun.insert(
            "include-uid".into(),
            Value::Array(list.into_iter().map(Value::from).collect()),
        );
    }
    if let Some(list) = cur.opt_listable_u32("exclude_uid", diags) {
        tun.insert(
            "exclude-uid".into(),
            Value::Array(list.into_iter().map(Value::from).collect()),
        );
    }
    if let Some(gso) = cur.opt_bool("gso", diags) {
        tun.insert("gso".into(), Value::Bool(gso));
    }

    if let Some(raw_to) = cur.take_raw("udp_timeout") {
        let t_path = join_key(path, "udp_timeout");
        match raw_to {
            Value::Null => {}
            Value::Number(n) => {
                if let Some(secs) = n.as_i64()
                    && secs >= 0
                {
                    tun.insert("udp-timeout".into(), Value::from(secs));
                } else {
                    diags.push(
                        t_path,
                        ErrorCode::InvalidValue,
                        "udp_timeout must be a non-negative integer or duration string",
                    );
                }
            }
            Value::String(s) => match parse_duration_secs(s) {
                Ok(secs) => {
                    tun.insert("udp-timeout".into(), Value::from(secs as i64));
                }
                Err(msg) => diags.push(t_path, ErrorCode::InvalidValue, msg),
            },
            _ => diags.push(
                t_path,
                ErrorCode::InvalidValue,
                "udp_timeout must be a duration string or integer seconds",
            ),
        }
    }

    cur.finish(diags);
    tun
}
