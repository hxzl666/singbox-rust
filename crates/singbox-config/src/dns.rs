use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use indexmap::IndexMap;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value};

use crate::cursor::{
    DomainResolverSpec, ObjectCursor, join_index, join_key, validate_cidr, validate_ip_or_cidr,
};
use crate::diag::{Diagnostics, ErrorCode};
use crate::outbounds::{OutboundDomainResolver, OutboundRegistry};

#[derive(Clone, Debug)]
struct DnsServerEntry {
    #[allow(dead_code)]
    tag: String,
    is_fakeip: bool,
    is_network: bool,
    /// Base URL without fragment parameters (e.g. `https://dns.alidns.com/dns-query`, `udp://223.5.5.5:53`, `system://`, `rcode://refused`)
    base_url: Option<String>,
    detour_concord: Option<String>,
    is_h3: bool,
    strategy: Option<String>,
    client_subnet: Option<String>,
    /// Pre-composed default URL for this server (with server/global strategy & client_subnet)
    upstream_url: Option<String>,
    is_pure_ip: bool,
    has_detour: bool,
    resolver_ref: Option<(String, String)>, // (ref_tag, json_path)
}

impl DnsServerEntry {
    fn compose_url(
        &self,
        override_strategy: Option<&str>,
        override_client_subnet: Option<&str>,
    ) -> Option<String> {
        let base = self.base_url.as_deref()?;
        if !self.is_network {
            return Some(base.to_owned());
        }
        let strat = override_strategy.or(self.strategy.as_deref());
        let ecs = override_client_subnet.or(self.client_subnet.as_deref());
        Some(build_network_upstream_url(
            base,
            self.detour_concord.as_deref(),
            self.is_h3,
            strat,
            ecs,
        ))
    }
}

#[derive(Clone, Debug, Default)]
pub struct DnsTranslation {
    pub map: Option<Map<String, Value>>,
}

const VALID_RCODES: &[&str] = &[
    "success",
    "format_error",
    "server_failure",
    "name_error",
    "not_implemented",
    "refused",
];

fn encode_detour(detour: &str) -> String {
    utf8_percent_encode(detour, NON_ALPHANUMERIC).to_string()
}

fn build_network_upstream_url(
    base: &str,
    detour: Option<&str>,
    h3: bool,
    strategy: Option<&str>,
    client_subnet: Option<&str>,
) -> String {
    let mut parts = Vec::new();
    if let Some(d) = detour {
        parts.push(encode_detour(d));
    }
    if h3 {
        parts.push("h3=true".to_owned());
    }
    match strategy {
        Some("ipv4_only") => parts.push("disable-ipv6=true".to_owned()),
        Some("ipv6_only") => parts.push("disable-ipv4=true".to_owned()),
        _ => {}
    }
    if let Some(ecs) = client_subnet
        && !ecs.is_empty()
    {
        parts.push(format!("ecs={ecs}"));
    }
    if parts.is_empty() {
        base.to_owned()
    } else if base.contains('#') {
        format!("{base}&{}", parts.join("&"))
    } else {
        format!("{base}#{}", parts.join("&"))
    }
}

fn format_host_port(host: &str, port: Option<u16>) -> String {
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match port {
        Some(p) => format!("{bracketed}:{p}"),
        None => bracketed,
    }
}

fn validate_dns_strategy(strat: &str, path: &str, diags: &mut Diagnostics) -> Option<String> {
    match strat {
        "" => None,
        "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" => Some(strat.to_owned()),
        other => {
            diags.push(
                path,
                ErrorCode::InvalidValue,
                format!(
                    "invalid DNS strategy \"{other}\"; supported: prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only"
                ),
            );
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn parse_dns(
    dns_cur: Option<ObjectCursor<'_>>,
    outbounds: &OutboundRegistry,
    rule_set_tags: &HashSet<String>,
    default_domain_resolver: Option<&DomainResolverSpec>,
    outbound_domain_resolvers: &[OutboundDomainResolver],
    diags: &mut Diagnostics,
) -> DnsTranslation {
    let Some(mut cur) = dns_cur else {
        // Even if top-level `dns` is omitted, validate any resolver references cleanly
        if let Some(ddr) = default_domain_resolver {
            diags.push(
                &ddr.path,
                ErrorCode::InvalidValue,
                format!(
                    "route.default_domain_resolver references DNS server \"{}\" but no top-level \"dns.servers\" is defined",
                    ddr.server
                ),
            );
        }
        for odr in outbound_domain_resolvers {
            diags.push(
                &odr.resolver.path,
                ErrorCode::InvalidValue,
                format!(
                    "outbound domain_resolver references DNS server \"{}\" but no top-level \"dns.servers\" is defined",
                    odr.resolver.server
                ),
            );
        }
        return DnsTranslation { map: None };
    };

    // Global strategy
    let strategy_raw = cur.opt_str("strategy", diags).unwrap_or_default();
    let global_strategy = validate_dns_strategy(&strategy_raw, "$.dns.strategy", diags);
    let ipv6 = global_strategy.as_deref() != Some("ipv4_only");
    let global_upstream_strat: Option<&str> = match global_strategy.as_deref() {
        Some("ipv6_only") => Some("ipv6_only"),
        _ => None,
    };

    // Global client_subnet (NEW v0.2)
    let global_client_subnet = cur
        .opt_str("client_subnet", diags)
        .filter(|s| !s.is_empty())
        .and_then(|cs| match validate_ip_or_cidr(&cs) {
            Ok(norm) => Some(norm),
            Err(msg) => {
                diags.push("$.dns.client_subnet", ErrorCode::InvalidValue, msg);
                None
            }
        });

    // Verified against Concord crates/dns/src/resolver.rs:206-210:
    // cache_max_size <= 0 falls back to DEFAULT_CACHE_SIZE (cannot disable DNS cache).
    cur.reject_if_true(
        "disable_cache",
        ErrorCode::UnsupportedField,
        "dns.disable_cache: true is not supported because Concord's DNS resolver always caches (cache-max-size: 0 uses the default size)",
        diags,
    );
    cur.reject_if_true(
        "independent_cache",
        ErrorCode::UnsupportedValue,
        "dns.independent_cache: true is not supported in Concord",
        diags,
    );
    cur.reject_if_true(
        "reverse_mapping",
        ErrorCode::UnsupportedValue,
        "dns.reverse_mapping: true is not supported in Concord",
        diags,
    );
    cur.reject_if_true(
        "disable_expire",
        ErrorCode::UnsupportedValue,
        "dns.disable_expire: true is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "cache_capacity",
        "dns.cache_capacity is not supported in Concord",
        diags,
    );

    // Top-level fakeip object (legacy sing-box style)
    let mut fakeip_enabled = false;
    let mut fakeip_v4: Option<String> = None;
    let mut fakeip_v6: Option<String> = None;
    if let Some(mut fip) = cur.opt_object("fakeip", diags) {
        fakeip_enabled = fip.opt_bool("enabled", diags).unwrap_or(false);
        if let Some(r4) = fip.opt_str("inet4_range", diags)
            && !r4.is_empty()
        {
            match validate_cidr(&r4) {
                Ok(c) if c.is_ipv4() => fakeip_v4 = Some(r4),
                _ => diags.push(
                    "$.dns.fakeip.inet4_range",
                    ErrorCode::InvalidValue,
                    format!("invalid IPv4 CIDR \"{r4}\""),
                ),
            }
        }
        if let Some(r6) = fip.opt_str("inet6_range", diags)
            && !r6.is_empty()
        {
            match validate_cidr(&r6) {
                Ok(c) if !c.is_ipv4() => fakeip_v6 = Some(r6),
                _ => diags.push(
                    "$.dns.fakeip.inet6_range",
                    ErrorCode::InvalidValue,
                    format!("invalid IPv6 CIDR \"{r6}\""),
                ),
            }
        }
        fip.finish(diags);
    }

    // Parse dns.servers[]
    let mut servers: IndexMap<String, DnsServerEntry> = IndexMap::new();
    let mut first_server_tag: Option<String> = None;
    let mut any_detour = false;

    if let Some(arr) = cur.opt_array("servers", diags) {
        for (i, item) in arr.iter().enumerate() {
            let spath = join_index("$.dns.servers", i);
            let Some(map) = item.as_object() else {
                diags.push(
                    &spath,
                    ErrorCode::InvalidValue,
                    "DNS server must be an object",
                );
                continue;
            };
            let mut sc = ObjectCursor::new(map, &spath);
            let tag = sc.req_str("tag", diags);
            let has_type = sc.has("type");
            let has_address = sc.has("address");

            if has_type && has_address {
                diags.push(
                    &spath,
                    ErrorCode::Conflict,
                    "DNS server cannot specify both \"type\" (1.12 form) and \"address\" (legacy form)",
                );
                let _ = sc.take_raw("type");
                let _ = sc.take_raw("address");
                sc.finish(diags);
                continue;
            }

            let Some(tag) = tag else {
                sc.finish(diags);
                continue;
            };
            if servers.contains_key(&tag) {
                diags.push(
                    join_key(&spath, "tag"),
                    ErrorCode::Conflict,
                    format!("duplicate DNS server tag \"{tag}\""),
                );
                sc.finish(diags);
                continue;
            }
            if first_server_tag.is_none() {
                first_server_tag = Some(tag.clone());
            }

            // Per-server strategy & client_subnet (NEW v0.2)
            let srv_strat_raw = sc.opt_str("strategy", diags).unwrap_or_default();
            let srv_strategy = if srv_strat_raw.is_empty() {
                global_upstream_strat.map(str::to_owned)
            } else {
                validate_dns_strategy(&srv_strat_raw, &join_key(&spath, "strategy"), diags)
            };

            let srv_client_subnet = sc
                .opt_str("client_subnet", diags)
                .filter(|s| !s.is_empty())
                .and_then(|cs| match validate_ip_or_cidr(&cs) {
                    Ok(norm) => Some(norm),
                    Err(msg) => {
                        diags.push(
                            join_key(&spath, "client_subnet"),
                            ErrorCode::InvalidValue,
                            msg,
                        );
                        None
                    }
                })
                .or_else(|| global_client_subnet.clone());

            let detour_raw = sc.opt_str("detour", diags).filter(|s| !s.is_empty());
            let detour_concord = detour_raw.as_deref().and_then(|d| {
                if outbounds.is_shadowtls(d) {
                    diags.push(
                        join_key(&spath, "detour"),
                        ErrorCode::EngineUnsupported,
                        format!(
                            "DNS server detour cannot reference shadowtls outbound \"{d}\" directly"
                        ),
                    );
                    None
                } else if let Some(c) = outbounds.resolve_target(d) {
                    Some(c.to_owned())
                } else {
                    diags.push(
                        join_key(&spath, "detour"),
                        ErrorCode::InvalidValue,
                        format!("DNS server detour references unknown outbound tag \"{d}\""),
                    );
                    None
                }
            });

            if has_type {
                let stype = sc.req_str("type", diags).unwrap_or_default();
                let domain_resolver = sc
                    .opt_str("domain_resolver", diags)
                    .filter(|s| !s.is_empty())
                    .map(|r| (r, join_key(&spath, "domain_resolver")));

                match stype.as_str() {
                    "local" => {
                        // Hardening F4: forbid detour on local DNS server
                        if detour_raw.is_some() {
                            diags.push(
                                join_key(&spath, "detour"),
                                ErrorCode::Conflict,
                                "detour cannot be set on a \"local\" DNS server",
                            );
                        }
                        sc.finish(diags);
                        servers.insert(
                            tag.clone(),
                            DnsServerEntry {
                                tag,
                                is_fakeip: false,
                                is_network: false,
                                base_url: Some("system://".to_owned()),
                                detour_concord: None,
                                is_h3: false,
                                strategy: None,
                                client_subnet: None,
                                upstream_url: Some("system://".to_owned()),
                                is_pure_ip: true,
                                has_detour: false,
                                resolver_ref: domain_resolver,
                            },
                        );
                    }
                    "fakeip" => {
                        // Hardening F4: forbid detour on fakeip DNS server
                        if detour_raw.is_some() {
                            diags.push(
                                join_key(&spath, "detour"),
                                ErrorCode::Conflict,
                                "detour cannot be set on a \"fakeip\" DNS server",
                            );
                        }
                        if let Some(r4) = sc.opt_str("inet4_range", diags)
                            && !r4.is_empty()
                        {
                            match validate_cidr(&r4) {
                                Ok(c) if c.is_ipv4() => fakeip_v4 = Some(r4),
                                _ => diags.push(
                                    join_key(&spath, "inet4_range"),
                                    ErrorCode::InvalidValue,
                                    format!("invalid IPv4 CIDR \"{r4}\""),
                                ),
                            }
                        }
                        if let Some(r6) = sc.opt_str("inet6_range", diags)
                            && !r6.is_empty()
                        {
                            match validate_cidr(&r6) {
                                Ok(c) if !c.is_ipv4() => fakeip_v6 = Some(r6),
                                _ => diags.push(
                                    join_key(&spath, "inet6_range"),
                                    ErrorCode::InvalidValue,
                                    format!("invalid IPv6 CIDR \"{r6}\""),
                                ),
                            }
                        }
                        sc.finish(diags);
                        fakeip_enabled = true;
                        servers.insert(
                            tag.clone(),
                            DnsServerEntry {
                                tag,
                                is_fakeip: true,
                                is_network: false,
                                base_url: None,
                                detour_concord: None,
                                is_h3: false,
                                strategy: None,
                                client_subnet: None,
                                upstream_url: None,
                                is_pure_ip: false,
                                has_detour: false,
                                resolver_ref: None,
                            },
                        );
                    }
                    "udp" | "tcp" | "tls" | "https" | "h3" | "quic" => {
                        let server = sc.req_str("server", diags);
                        let port = sc.opt_u16("server_port", diags);
                        let path = sc.opt_str("path", diags);
                        sc.finish(diags);

                        if detour_concord.is_some() {
                            any_detour = true;
                        }
                        if let Some(host) = server {
                            let is_ip = host.parse::<IpAddr>().is_ok();
                            let hp = format_host_port(&host, port);
                            let (base, is_h3) = match stype.as_str() {
                                "h3" => {
                                    let p = path.unwrap_or_else(|| "/dns-query".to_owned());
                                    (format!("https://{hp}{p}"), true)
                                }
                                "https" => {
                                    let p = path.unwrap_or_else(|| "/dns-query".to_owned());
                                    (format!("https://{hp}{p}"), false)
                                }
                                other => (format!("{other}://{hp}"), false),
                            };
                            let url = build_network_upstream_url(
                                &base,
                                detour_concord.as_deref(),
                                is_h3,
                                srv_strategy.as_deref(),
                                srv_client_subnet.as_deref(),
                            );
                            servers.insert(
                                tag.clone(),
                                DnsServerEntry {
                                    tag,
                                    is_fakeip: false,
                                    is_network: true,
                                    base_url: Some(base),
                                    detour_concord: detour_concord.clone(),
                                    is_h3,
                                    strategy: srv_strategy,
                                    client_subnet: srv_client_subnet,
                                    upstream_url: Some(url),
                                    is_pure_ip: is_ip,
                                    has_detour: detour_concord.is_some(),
                                    resolver_ref: domain_resolver,
                                },
                            );
                        }
                    }
                    other => {
                        sc.finish(diags);
                        diags.push(
                            join_key(&spath, "type"),
                            ErrorCode::UnsupportedValue,
                            format!(
                                "unsupported DNS server type \"{other}\"; supported: udp, tcp, tls, https, h3, quic, local, fakeip"
                            ),
                        );
                    }
                }
            } else {
                // Legacy address form
                let addr = sc.req_str("address", diags);
                let address_resolver = sc
                    .opt_str("address_resolver", diags)
                    .filter(|s| !s.is_empty())
                    .map(|r| (r, join_key(&spath, "address_resolver")));
                sc.reject_unsupported(
                    "address_strategy",
                    "dns.servers[].address_strategy is not supported in Concord",
                    diags,
                );
                sc.finish(diags);

                let Some(addr) = addr else {
                    continue;
                };
                if addr == "local" {
                    // Hardening F4
                    if detour_raw.is_some() {
                        diags.push(
                            join_key(&spath, "detour"),
                            ErrorCode::Conflict,
                            "detour cannot be set on a \"local\" DNS server",
                        );
                    }
                    servers.insert(
                        tag.clone(),
                        DnsServerEntry {
                            tag,
                            is_fakeip: false,
                            is_network: false,
                            base_url: Some("system://".to_owned()),
                            detour_concord: None,
                            is_h3: false,
                            strategy: None,
                            client_subnet: None,
                            upstream_url: Some("system://".to_owned()),
                            is_pure_ip: true,
                            has_detour: false,
                            resolver_ref: address_resolver,
                        },
                    );
                } else if addr == "fakeip" {
                    // Hardening F4
                    if detour_raw.is_some() {
                        diags.push(
                            join_key(&spath, "detour"),
                            ErrorCode::Conflict,
                            "detour cannot be set on a \"fakeip\" DNS server",
                        );
                    }
                    if !fakeip_enabled {
                        diags.push(
                            join_key(&spath, "address"),
                            ErrorCode::Conflict,
                            "fakeip DNS server requires dns.fakeip.enabled: true",
                        );
                    }
                    servers.insert(
                        tag.clone(),
                        DnsServerEntry {
                            tag,
                            is_fakeip: true,
                            is_network: false,
                            base_url: None,
                            detour_concord: None,
                            is_h3: false,
                            strategy: None,
                            client_subnet: None,
                            upstream_url: None,
                            is_pure_ip: false,
                            has_detour: false,
                            resolver_ref: None,
                        },
                    );
                } else if let Some(rcode) = addr.strip_prefix("rcode://") {
                    // Hardening F4
                    if detour_raw.is_some() {
                        diags.push(
                            join_key(&spath, "detour"),
                            ErrorCode::Conflict,
                            "detour cannot be set on an \"rcode://\" DNS server",
                        );
                    }
                    if !VALID_RCODES.contains(&rcode) {
                        diags.push(
                            join_key(&spath, "address"),
                            ErrorCode::InvalidValue,
                            format!(
                                "invalid DNS rcode \"{rcode}\"; supported: {}",
                                VALID_RCODES.join(", ")
                            ),
                        );
                    } else {
                        servers.insert(
                            tag.clone(),
                            DnsServerEntry {
                                tag,
                                is_fakeip: false,
                                is_network: false,
                                base_url: Some(addr.clone()),
                                detour_concord: None,
                                is_h3: false,
                                strategy: None,
                                client_subnet: None,
                                upstream_url: Some(addr),
                                is_pure_ip: false,
                                has_detour: false,
                                resolver_ref: None,
                            },
                        );
                    }
                } else if let Some(rest) = addr.strip_prefix("h3://") {
                    if detour_concord.is_some() {
                        any_detour = true;
                    }
                    let base = format!("https://{rest}");
                    let url = build_network_upstream_url(
                        &base,
                        detour_concord.as_deref(),
                        true,
                        srv_strategy.as_deref(),
                        srv_client_subnet.as_deref(),
                    );
                    let host = rest.split(['/', ':', '#']).next().unwrap_or("");
                    let is_ip = host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok();
                    servers.insert(
                        tag.clone(),
                        DnsServerEntry {
                            tag,
                            is_fakeip: false,
                            is_network: true,
                            base_url: Some(base),
                            detour_concord: detour_concord.clone(),
                            is_h3: true,
                            strategy: srv_strategy,
                            client_subnet: srv_client_subnet,
                            upstream_url: Some(url),
                            is_pure_ip: is_ip,
                            has_detour: detour_concord.is_some(),
                            resolver_ref: address_resolver,
                        },
                    );
                } else if addr.contains("://") {
                    let (scheme, rest) = addr.split_once("://").unwrap_or(("", ""));
                    if !matches!(scheme, "udp" | "tcp" | "tls" | "https" | "quic") {
                        diags.push(
                            join_key(&spath, "address"),
                            ErrorCode::UnsupportedValue,
                            format!(
                                "unsupported DNS server scheme \"{scheme}://\"; supported: udp, tcp, tls, https, h3, quic, rcode, local, fakeip"
                            ),
                        );
                    } else {
                        if detour_concord.is_some() {
                            any_detour = true;
                        }
                        let url = build_network_upstream_url(
                            &addr,
                            detour_concord.as_deref(),
                            false,
                            srv_strategy.as_deref(),
                            srv_client_subnet.as_deref(),
                        );
                        let authority = rest.split(['/', '#']).next().unwrap_or("");
                        let host = if authority.starts_with('[') {
                            authority
                                .split_once(']')
                                .map_or(authority, |(h, _)| &h[1..])
                        } else {
                            authority.split(':').next().unwrap_or(authority)
                        };
                        let is_ip = host.parse::<IpAddr>().is_ok();
                        servers.insert(
                            tag.clone(),
                            DnsServerEntry {
                                tag,
                                is_fakeip: false,
                                is_network: true,
                                base_url: Some(addr),
                                detour_concord: detour_concord.clone(),
                                is_h3: false,
                                strategy: srv_strategy,
                                client_subnet: srv_client_subnet,
                                upstream_url: Some(url),
                                is_pure_ip: is_ip,
                                has_detour: detour_concord.is_some(),
                                resolver_ref: address_resolver,
                            },
                        );
                    }
                } else {
                    if detour_concord.is_some() {
                        any_detour = true;
                    }
                    let is_ip = addr.parse::<IpAddr>().is_ok();
                    let url = build_network_upstream_url(
                        &addr,
                        detour_concord.as_deref(),
                        false,
                        srv_strategy.as_deref(),
                        srv_client_subnet.as_deref(),
                    );
                    servers.insert(
                        tag.clone(),
                        DnsServerEntry {
                            tag,
                            is_fakeip: false,
                            is_network: true,
                            base_url: Some(addr),
                            detour_concord: detour_concord.clone(),
                            is_h3: false,
                            strategy: srv_strategy,
                            client_subnet: srv_client_subnet,
                            upstream_url: Some(url),
                            is_pure_ip: is_ip,
                            has_detour: detour_concord.is_some(),
                            resolver_ref: address_resolver,
                        },
                    );
                }
            }
        }
    }

    // Validate address_resolver / domain_resolver references
    let mut default_nameservers: Vec<String> = Vec::new();
    for entry in servers.values() {
        if let Some((ref_tag, ref_path)) = &entry.resolver_ref {
            match servers.get(ref_tag) {
                None => diags.push(
                    ref_path,
                    ErrorCode::InvalidValue,
                    format!("references unknown DNS server tag \"{ref_tag}\""),
                ),
                Some(target) if !target.is_pure_ip => diags.push(
                    ref_path,
                    ErrorCode::InvalidValue,
                    format!(
                        "bootstrap resolver \"{ref_tag}\" must be a pure-IP or local DNS server"
                    ),
                ),
                Some(target) => {
                    if let Some(u) = &target.upstream_url
                        && !default_nameservers.contains(u)
                    {
                        default_nameservers.push(u.clone());
                    }
                }
            }
        }
    }

    // Parse dns.rules[]
    let mut policy: Map<String, Value> = Map::new();
    let mut fakeip_filter_rules: Vec<String> = Vec::new();
    let mut proxy_server_ns: Vec<String> = Vec::new();
    let mut empty_non_fakeip_default: Option<(String, String)> = None; // (rule_path, target_url)
    let mut fakeip_terminal_seen = false;

    if let Some(rules) = cur.opt_array("rules", diags) {
        for (i, item) in rules.iter().enumerate() {
            let rpath = join_index("$.dns.rules", i);
            let Some(map) = item.as_object() else {
                diags.push(
                    &rpath,
                    ErrorCode::InvalidValue,
                    "DNS rule must be an object",
                );
                continue;
            };
            let mut rc = ObjectCursor::new(map, &rpath);

            let rtype = rc.opt_str("type", diags);
            if rtype.as_deref() == Some("logical") {
                let mode = rc.req_str("mode", diags);
                let invert = rc.opt_bool("invert", diags).unwrap_or(false);
                let action = rc.opt_str("action", diags);
                let server_tag = rc.opt_str("server", diags);
                let method = rc.opt_str("method", diags);
                let sub_arr = rc.opt_array("rules", diags);
                let mut sub_exprs = Vec::new();
                if let Some(subs) = sub_arr {
                    let rbase = join_key(&rpath, "rules");
                    for (j, sr) in subs.iter().enumerate() {
                        let sp = join_index(&rbase, j);
                        let Some(smap) = sr.as_object() else {
                            diags.push(
                                &sp,
                                ErrorCode::InvalidValue,
                                "logical DNS sub-rule must be an object",
                            );
                            continue;
                        };
                        if let Some(expr) = parse_dns_logical_subrule(
                            ObjectCursor::new(smap, &sp),
                            rule_set_tags,
                            diags,
                        ) {
                            sub_exprs.push(expr);
                        }
                    }
                } else {
                    diags.push(
                        join_key(&rpath, "rules"),
                        ErrorCode::MissingRequiredField,
                        "logical DNS rule requires rules[]",
                    );
                }
                rc.finish(diags);

                let (is_fakeip_target, _) = resolve_dns_rule_action(
                    action.as_deref(),
                    server_tag.as_deref(),
                    method.as_deref(),
                    &rpath,
                    &servers,
                    diags,
                );
                if !is_fakeip_target {
                    diags.push(
                        &rpath,
                        ErrorCode::EngineUnsupported,
                        "logical dns.rules[] are only supported when targeting a fakeip server (Concord nameserver-policy is flat key-based)",
                    );
                    continue;
                }
                if !sub_exprs.is_empty() && !fakeip_terminal_seen {
                    let combined = match mode.as_deref() {
                        Some("and") => {
                            let base = if sub_exprs.len() == 1 {
                                sub_exprs.remove(0)
                            } else {
                                let inner = sub_exprs
                                    .into_iter()
                                    .map(|e| format!("({e})"))
                                    .collect::<Vec<_>>()
                                    .join(",");
                                format!("AND,({inner})")
                            };
                            if invert {
                                format!("NOT,(({base}))")
                            } else {
                                base
                            }
                        }
                        Some("or") => {
                            let base = if sub_exprs.len() == 1 {
                                sub_exprs.remove(0)
                            } else {
                                let inner = sub_exprs
                                    .into_iter()
                                    .map(|e| format!("({e})"))
                                    .collect::<Vec<_>>()
                                    .join(",");
                                format!("OR,({inner})")
                            };
                            if invert {
                                format!("NOT,(({base}))")
                            } else {
                                base
                            }
                        }
                        Some(other) => {
                            diags.push(
                                join_key(&rpath, "mode"),
                                ErrorCode::InvalidValue,
                                format!(
                                    "invalid logical DNS rule mode \"{other}\"; supported: and, or"
                                ),
                            );
                            continue;
                        }
                        None => continue,
                    };
                    fakeip_filter_rules.push(format!("{combined},fake-ip"));
                }
                continue;
            } else if let Some(other) = rtype
                && !other.is_empty()
                && other != "default"
            {
                diags.push(
                    join_key(&rpath, "type"),
                    ErrorCode::UnsupportedValue,
                    format!("unsupported DNS rule type \"{other}\"; supported: default, logical"),
                );
            }

            for (field, reason) in [
                (
                    "clash_mode",
                    "dns rule clash_mode is not supported in Concord",
                ),
                (
                    "source_ip_cidr",
                    "dns rule source_ip_cidr is not supported in Concord",
                ),
                ("ip_cidr", "dns rule ip_cidr is not supported in Concord"),
                (
                    "rewrite_ttl",
                    "dns rule rewrite_ttl is not supported in Concord",
                ),
                (
                    "client_subnet",
                    "dns rule client_subnet is not supported in Concord",
                ),
                ("geosite", "dns rule geosite is deprecated and unsupported"),
                ("geoip", "dns rule geoip is deprecated and unsupported"),
                (
                    "domain_regex",
                    "dns rule domain_regex is not supported in Concord",
                ),
                (
                    "disable_cache",
                    "dns rule disable_cache is not supported in Concord",
                ),
            ] {
                rc.reject_unsupported(field, reason, diags);
            }

            let domains = rc.opt_listable_str("domain", diags).unwrap_or_default();
            let suffixes = rc
                .opt_listable_str("domain_suffix", diags)
                .unwrap_or_default();
            let keywords = rc
                .opt_listable_str("domain_keyword", diags)
                .unwrap_or_default();
            let rule_sets = rc.opt_listable_str("rule_set", diags).unwrap_or_default();
            let outbounds_match = rc.opt_listable_str("outbound", diags).unwrap_or_default();
            let query_types = rc.opt_listable_str("query_type", diags).unwrap_or_default();
            let invert = rc.opt_bool("invert", diags).unwrap_or(false);

            let action = rc.opt_str("action", diags);
            let server_tag = rc.opt_str("server", diags);
            let method = rc.opt_str("method", diags);
            rc.finish(diags);

            // Validate rule_set refs
            for (ri, rs) in rule_sets.iter().enumerate() {
                if !rule_set_tags.contains(rs) {
                    diags.push(
                        join_index(&join_key(&rpath, "rule_set"), ri),
                        ErrorCode::InvalidValue,
                        format!("DNS rule references unknown rule_set tag \"{rs}\""),
                    );
                }
            }

            let (is_fakeip_target, target_url) = resolve_dns_rule_action(
                action.as_deref(),
                server_tag.as_deref(),
                method.as_deref(),
                &rpath,
                &servers,
                diags,
            );
            if !is_fakeip_target && target_url.is_none() {
                continue;
            }

            if invert && !is_fakeip_target {
                diags.push(
                    join_key(&rpath, "invert"),
                    ErrorCode::UnsupportedField,
                    "dns rule invert: true is only supported for fakeip rules in Concord",
                );
            }

            // Validate query_type
            if !query_types.is_empty() {
                let all_a_aaaa = query_types
                    .iter()
                    .all(|q| matches!(q.to_ascii_uppercase().as_str(), "A" | "AAAA"));
                if !(is_fakeip_target && all_a_aaaa) {
                    diags.push(
                        join_key(&rpath, "query_type"),
                        ErrorCode::UnsupportedValue,
                        "dns.rules[].query_type is only supported with [\"A\", \"AAAA\"] targeting a fakeip server",
                    );
                }
            }

            // Handle `outbound: "any"` -> proxy-server-nameserver
            if !outbounds_match.is_empty() {
                let mut valid_any = true;
                for (oi, ob) in outbounds_match.iter().enumerate() {
                    if ob != "any" {
                        valid_any = false;
                        diags.push(
                            join_index(&join_key(&rpath, "outbound"), oi),
                            ErrorCode::UnsupportedValue,
                            format!(
                                "dns rule outbound \"{ob}\" is not supported; only \"any\" is supported (maps to proxy-server-nameserver)"
                            ),
                        );
                    }
                }
                if valid_any
                    && let Some(url) = &target_url
                    && !proxy_server_ns.contains(url)
                {
                    proxy_server_ns.push(url.clone());
                }
                if domains.is_empty()
                    && suffixes.is_empty()
                    && keywords.is_empty()
                    && rule_sets.is_empty()
                {
                    continue;
                }
            }

            let has_matchers = !domains.is_empty()
                || !suffixes.is_empty()
                || !keywords.is_empty()
                || !rule_sets.is_empty();

            if is_fakeip_target {
                if !fakeip_terminal_seen {
                    if !has_matchers {
                        // Empty-matcher (or query_type-only) fakeip rule -> MATCH,fake-ip
                        fakeip_filter_rules.push("MATCH,fake-ip".to_owned());
                        fakeip_terminal_seen = true;
                    } else if invert {
                        let mut atoms = Vec::new();
                        for d in &domains {
                            atoms.push(format!("DOMAIN,{d}"));
                        }
                        for s in &suffixes {
                            let s = s.trim_start_matches('.');
                            atoms.push(format!("DOMAIN-SUFFIX,{s}"));
                        }
                        for k in &keywords {
                            atoms.push(format!("DOMAIN-KEYWORD,{k}"));
                        }
                        for rs in &rule_sets {
                            atoms.push(format!("RULE-SET,{rs}"));
                        }
                        let base = if atoms.len() == 1 {
                            atoms.remove(0)
                        } else {
                            let inner = atoms
                                .into_iter()
                                .map(|a| format!("({a})"))
                                .collect::<Vec<_>>()
                                .join(",");
                            format!("OR,({inner})")
                        };
                        fakeip_filter_rules.push(format!("NOT,(({base})),fake-ip"));
                    } else {
                        for d in &domains {
                            fakeip_filter_rules.push(format!("DOMAIN,{d},fake-ip"));
                        }
                        for s in &suffixes {
                            let s = s.trim_start_matches('.');
                            fakeip_filter_rules.push(format!("DOMAIN-SUFFIX,{s},fake-ip"));
                        }
                        for k in &keywords {
                            fakeip_filter_rules.push(format!("DOMAIN-KEYWORD,{k},fake-ip"));
                        }
                        for rs in &rule_sets {
                            fakeip_filter_rules.push(format!("RULE-SET,{rs},fake-ip"));
                        }
                    }
                }
            } else {
                // Non-fakeip target
                if !keywords.is_empty() {
                    diags.push(
                        join_key(&rpath, "domain_keyword"),
                        ErrorCode::UnsupportedField,
                        "domain_keyword in non-fakeip DNS rules is not supported by Concord nameserver-policy",
                    );
                }
                let Some(url) = target_url else {
                    continue;
                };

                if !has_matchers {
                    // Hardening F4: empty-matcher non-fakeip DNS rule acts as match-all default
                    // (never silently dropped!). If another empty default was already seen or
                    // subsequent policy rules follow it, report Conflict.
                    if empty_non_fakeip_default.is_none() {
                        empty_non_fakeip_default = Some((rpath.clone(), url));
                        if fakeip_enabled && !fakeip_terminal_seen {
                            fakeip_filter_rules.push("MATCH,real-ip".to_owned());
                            fakeip_terminal_seen = true;
                        }
                    } else {
                        diags.push(
                            &rpath,
                            ErrorCode::Conflict,
                            "multiple match-all (empty-matcher) non-fakeip DNS rules cannot be represented in Concord",
                        );
                    }
                } else {
                    if let Some((prev_empty_path, _)) = &empty_non_fakeip_default {
                        diags.push(
                            prev_empty_path,
                            ErrorCode::Conflict,
                            format!(
                                "match-all DNS rule at {prev_empty_path} precedes specific rule at {rpath}, which cannot be shadowed in Concord's flat nameserver-policy"
                            ),
                        );
                    }
                    for d in &domains {
                        policy.insert(d.clone(), Value::String(url.clone()));
                        if fakeip_enabled && !fakeip_terminal_seen {
                            fakeip_filter_rules.push(format!("DOMAIN,{d},real-ip"));
                        }
                    }
                    for s in &suffixes {
                        let stripped = s.trim_start_matches('.');
                        policy.insert(format!("+.{stripped}"), Value::String(url.clone()));
                        if fakeip_enabled && !fakeip_terminal_seen {
                            fakeip_filter_rules.push(format!("DOMAIN-SUFFIX,{stripped},real-ip"));
                        }
                    }
                    for rs in &rule_sets {
                        policy.insert(format!("rule-set:{rs}"), Value::String(url.clone()));
                        if fakeip_enabled && !fakeip_terminal_seen {
                            fakeip_filter_rules.push(format!("RULE-SET,{rs},real-ip"));
                        }
                    }
                }
            }
        }
    }

    // Resolve `route.default_domain_resolver` (§5.7.1)
    let mut direct_ns: Vec<String> = Vec::new();
    let mut ddr_resolved_url: Option<String> = None;
    let mut ddr_is_pure_bootstrap = false;
    if let Some(ddr) = default_domain_resolver
        && let Some((url, is_pure_no_detour)) = resolve_domain_resolver_spec(ddr, &servers, diags)
    {
        if !proxy_server_ns.contains(&url) {
            proxy_server_ns.push(url.clone());
        }
        if !direct_ns.contains(&url) {
            direct_ns.push(url.clone());
        }
        ddr_is_pure_bootstrap = is_pure_no_detour;
        ddr_resolved_url = Some(url);
    }

    // Resolve per-outbound `domain_resolver` (§5.5.1) -> `proxy-server-nameserver-policy`
    let mut proxy_server_ns_policy: HashMap<String, String> = HashMap::new();
    for odr in outbound_domain_resolvers {
        if let Some((url, _)) = resolve_domain_resolver_spec(&odr.resolver, &servers, diags) {
            let host = odr.server.trim();
            if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                if let Some(existing) = proxy_server_ns_policy.get(host) {
                    if existing != &url {
                        diags.push(
                            &odr.resolver.path,
                            ErrorCode::Conflict,
                            format!(
                                "conflicting per-outbound domain_resolver for server host \"{host}\""
                            ),
                        );
                    }
                } else {
                    proxy_server_ns_policy.insert(host.to_owned(), url);
                }
            }
        }
    }

    // Final DNS server
    let explicit_final = cur.opt_str("final", diags).filter(|s| !s.is_empty());
    cur.finish(diags);

    if servers.is_empty() {
        return DnsTranslation { map: None };
    }

    let mut nameservers: Vec<String> = Vec::new();
    let mut final_is_fakeip = false;

    if let Some((_, override_url)) = empty_non_fakeip_default {
        // Match-all non-fakeip rule overrides effective default nameserver
        nameservers.push(override_url);
        // Still validate explicit `dns.final` if set
        if let Some(ftag) = &explicit_final
            && !servers.contains_key(ftag)
        {
            diags.push(
                "$.dns.final",
                ErrorCode::InvalidValue,
                format!("dns.final references unknown server tag \"{ftag}\""),
            );
        }
    } else if let Some(ftag) = explicit_final.as_ref() {
        match servers.get(ftag) {
            None => {
                diags.push(
                    "$.dns.final",
                    ErrorCode::InvalidValue,
                    format!("dns.final references unknown server tag \"{ftag}\""),
                );
            }
            Some(entry) if entry.is_fakeip => {
                final_is_fakeip = true;
                for s in servers.values() {
                    if !s.is_fakeip
                        && let Some(u) = &s.upstream_url
                    {
                        nameservers.push(u.clone());
                        break;
                    }
                }
            }
            Some(entry) => {
                if let Some(u) = &entry.upstream_url {
                    nameservers.push(u.clone());
                }
            }
        }
    } else if let Some(ddr_url) = &ddr_resolved_url {
        nameservers.push(ddr_url.clone());
    } else if let Some(ftag) = &first_server_tag
        && let Some(entry) = servers.get(ftag)
    {
        if entry.is_fakeip {
            final_is_fakeip = true;
            for s in servers.values() {
                if !s.is_fakeip
                    && let Some(u) = &s.upstream_url
                {
                    nameservers.push(u.clone());
                    break;
                }
            }
        } else if let Some(u) = &entry.upstream_url {
            nameservers.push(u.clone());
        }
    }

    if nameservers.is_empty() {
        nameservers.push("system://".to_owned());
    }

    // Populate default_nameservers if empty (Concord requires at least one pure-IP default-nameserver)
    if default_nameservers.is_empty() {
        if ddr_is_pure_bootstrap && let Some(u) = &ddr_resolved_url {
            default_nameservers.push(u.clone());
        }
        for s in servers.values() {
            if s.is_pure_ip
                && !s.has_detour
                && let Some(u) = &s.upstream_url
                && !default_nameservers.contains(u)
            {
                default_nameservers.push(u.clone());
            }
        }
        if default_nameservers.is_empty() {
            default_nameservers.push("system://".to_owned());
        }
    }

    let respect_rules = any_detour || !proxy_server_ns.is_empty();
    if (respect_rules || !proxy_server_ns_policy.is_empty()) && proxy_server_ns.is_empty() {
        proxy_server_ns = nameservers.clone();
    }

    let mut dns_map = Map::new();
    dns_map.insert("enable".into(), Value::Bool(true));
    dns_map.insert("ipv6".into(), Value::Bool(ipv6));
    dns_map.insert(
        "nameserver".into(),
        Value::Array(nameservers.into_iter().map(Value::String).collect()),
    );
    dns_map.insert(
        "default-nameserver".into(),
        Value::Array(default_nameservers.into_iter().map(Value::String).collect()),
    );
    if !policy.is_empty() {
        dns_map.insert("nameserver-policy".into(), Value::Object(policy));
    }
    if !proxy_server_ns.is_empty() {
        dns_map.insert(
            "proxy-server-nameserver".into(),
            Value::Array(proxy_server_ns.into_iter().map(Value::String).collect()),
        );
    }
    if !proxy_server_ns_policy.is_empty() {
        let mut pmap = Map::new();
        let mut keys: Vec<String> = proxy_server_ns_policy.keys().cloned().collect();
        keys.sort();
        for k in keys {
            if let Some(v) = proxy_server_ns_policy.get(&k) {
                pmap.insert(k, Value::Array(vec![Value::String(v.clone())]));
            }
        }
        dns_map.insert("proxy-server-nameserver-policy".into(), Value::Object(pmap));
    }
    if !direct_ns.is_empty() {
        dns_map.insert(
            "direct-nameserver".into(),
            Value::Array(direct_ns.into_iter().map(Value::String).collect()),
        );
    }
    dns_map.insert("respect-rules".into(), Value::Bool(respect_rules));

    if fakeip_enabled {
        dns_map.insert("enhanced-mode".into(), Value::String("fake-ip".into()));
        dns_map.insert("fake-ip-filter-mode".into(), Value::String("rule".into()));
        dns_map.insert(
            "fake-ip-range".into(),
            Value::String(fakeip_v4.unwrap_or_else(|| "198.18.0.0/15".to_owned())),
        );
        if let Some(r6) = fakeip_v6 {
            dns_map.insert("fake-ip-range6".into(), Value::String(r6));
        }
        if !fakeip_filter_rules
            .last()
            .is_some_and(|l| l.starts_with("MATCH,"))
        {
            fakeip_filter_rules.push(if final_is_fakeip {
                "MATCH,fake-ip".to_owned()
            } else {
                "MATCH,real-ip".to_owned()
            });
        }
        dns_map.insert(
            "fake-ip-filter".into(),
            Value::Array(fakeip_filter_rules.into_iter().map(Value::String).collect()),
        );
    } else {
        dns_map.insert("enhanced-mode".into(), Value::String("normal".into()));
        dns_map.insert("fake-ip-filter".into(), Value::Array(Vec::new()));
    }

    DnsTranslation { map: Some(dns_map) }
}

fn resolve_domain_resolver_spec(
    spec: &DomainResolverSpec,
    servers: &IndexMap<String, DnsServerEntry>,
    diags: &mut Diagnostics,
) -> Option<(String, bool)> {
    let Some(entry) = servers.get(&spec.server) else {
        diags.push(
            &spec.path,
            ErrorCode::InvalidValue,
            format!(
                "domain_resolver references unknown DNS server tag \"{}\"",
                spec.server
            ),
        );
        return None;
    };
    if entry.is_fakeip {
        diags.push(
            &spec.path,
            ErrorCode::Conflict,
            format!(
                "domain_resolver cannot reference fakeip DNS server \"{}\"",
                spec.server
            ),
        );
        return None;
    }
    let url = entry.compose_url(spec.strategy.as_deref(), spec.client_subnet.as_deref())?;
    Some((url, entry.is_pure_ip && !entry.has_detour))
}

fn resolve_dns_rule_action(
    action: Option<&str>,
    server_tag: Option<&str>,
    method: Option<&str>,
    rpath: &str,
    servers: &IndexMap<String, DnsServerEntry>,
    diags: &mut Diagnostics,
) -> (bool, Option<String>) {
    match action.unwrap_or("route") {
        "route" => {
            let Some(stag) = server_tag.filter(|s| !s.is_empty()) else {
                diags.push(
                    join_key(rpath, "server"),
                    ErrorCode::MissingRequiredField,
                    "DNS rule requires \"server\" tag",
                );
                return (false, None);
            };
            match servers.get(stag) {
                None => {
                    diags.push(
                        join_key(rpath, "server"),
                        ErrorCode::InvalidValue,
                        format!("DNS rule references unknown server tag \"{stag}\""),
                    );
                    (false, None)
                }
                Some(entry) => (entry.is_fakeip, entry.upstream_url.clone()),
            }
        }
        "reject" => {
            if let Some(m) = method
                && !matches!(m, "" | "default" | "drop")
            {
                diags.push(
                    join_key(rpath, "method"),
                    ErrorCode::UnsupportedValue,
                    format!("unsupported DNS reject method \"{m}\""),
                );
            }
            (false, Some("rcode://refused".to_owned()))
        }
        other => {
            diags.push(
                join_key(rpath, "action"),
                ErrorCode::UnsupportedValue,
                format!("unsupported DNS rule action \"{other}\"; supported: route, reject"),
            );
            (false, None)
        }
    }
}

fn parse_dns_logical_subrule(
    mut cur: ObjectCursor<'_>,
    rule_set_tags: &HashSet<String>,
    diags: &mut Diagnostics,
) -> Option<String> {
    let path = cur.path().to_owned();
    let domains = cur.opt_listable_str("domain", diags).unwrap_or_default();
    let suffixes = cur
        .opt_listable_str("domain_suffix", diags)
        .unwrap_or_default();
    let keywords = cur
        .opt_listable_str("domain_keyword", diags)
        .unwrap_or_default();
    let rule_sets = cur.opt_listable_str("rule_set", diags).unwrap_or_default();
    let invert = cur.opt_bool("invert", diags).unwrap_or(false);
    cur.finish(diags);

    let mut exprs = Vec::new();
    if !domains.is_empty() {
        let atoms: Vec<String> = domains.into_iter().map(|d| format!("DOMAIN,{d}")).collect();
        exprs.push(join_or(atoms));
    }
    if !suffixes.is_empty() {
        let atoms: Vec<String> = suffixes
            .into_iter()
            .map(|s| format!("DOMAIN-SUFFIX,{}", s.trim_start_matches('.')))
            .collect();
        exprs.push(join_or(atoms));
    }
    if !keywords.is_empty() {
        let atoms: Vec<String> = keywords
            .into_iter()
            .map(|k| format!("DOMAIN-KEYWORD,{k}"))
            .collect();
        exprs.push(join_or(atoms));
    }
    if !rule_sets.is_empty() {
        let mut atoms = Vec::new();
        for (i, rs) in rule_sets.iter().enumerate() {
            if !rule_set_tags.contains(rs) {
                diags.push(
                    join_index(&join_key(&path, "rule_set"), i),
                    ErrorCode::InvalidValue,
                    format!("DNS rule references unknown rule_set tag \"{rs}\""),
                );
            } else {
                atoms.push(format!("RULE-SET,{rs}"));
            }
        }
        if !atoms.is_empty() {
            exprs.push(join_or(atoms));
        }
    }
    if exprs.is_empty() {
        return None;
    }
    let base = if exprs.len() == 1 {
        exprs.remove(0)
    } else {
        let inner = exprs
            .into_iter()
            .map(|e| format!("({e})"))
            .collect::<Vec<_>>()
            .join(",");
        format!("AND,({inner})")
    };
    Some(if invert {
        format!("NOT,(({base}))")
    } else {
        base
    })
}

fn join_or(mut atoms: Vec<String>) -> String {
    if atoms.len() == 1 {
        atoms.remove(0)
    } else {
        let inner = atoms
            .into_iter()
            .map(|a| format!("({a})"))
            .collect::<Vec<_>>()
            .join(",");
        format!("OR,({inner})")
    }
}
