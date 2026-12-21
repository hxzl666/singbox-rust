use std::collections::{HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::cursor::{
    DomainResolverSpec, ObjectCursor, join_index, join_key, parse_domain_resolver_value,
    parse_duration_secs, parse_singbox_port_range, validate_cidr,
};
use crate::diag::{Diagnostics, ErrorCode};
use crate::outbounds::OutboundRegistry;
use crate::srs::{self, MAX_SRS_COMPRESSED_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranslateMode {
    /// Offline `sing-box check`: remote rule-sets use an empty inline stub and perform zero I/O.
    Check,
    /// Runtime `sing-box run`: remote rule-sets emit `type: file` providers synced by the runner.
    Run,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteRuleSetFormat {
    Binary,
    Source,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRuleSetSpec {
    pub tag: String,
    pub format: RemoteRuleSetFormat,
    pub url: String,
    pub download_detour_tag: Option<String>,
    pub download_detour_concord: Option<String>,
    pub download_detour_is_direct: bool,
    pub update_interval_secs: u64,
    /// Path relative to `-D` working directory, e.g. `cache/rule-sets/<sanitized>-<hash>.txt`
    pub cache_rel_path: String,
}

#[derive(Clone, Debug, Default)]
pub struct RouteTranslation {
    pub rules: Vec<String>,
    pub rule_providers: IndexMap<String, Map<String, Value>>,
    pub rule_set_tags: HashSet<String>,
    pub remote_rule_sets: Vec<RemoteRuleSetSpec>,
    pub default_domain_resolver: Option<DomainResolverSpec>,
    pub auto_detect_interface: Option<bool>,
    pub default_interface: Option<String>,
    pub default_mark: Option<u32>,
    pub find_process: Option<bool>,
    pub need_tun_dns_hijack: bool,
    pub need_synthetic_dns_proxy: bool,
    pub sniff_enabled: bool,
    pub sniff_override_destination: Option<bool>,
    pub notices: Vec<String>,
}

pub const SYNTHETIC_DNS_PROXY_NAME: &str = "sb:dns";
const DEFAULT_REMOTE_UPDATE_INTERVAL_SECS: u64 = 24 * 3600;
const MAX_LOGICAL_DEPTH: usize = 16;

/// Computes a safe, collision-resistant relative cache path under `cache/rule-sets/`.
pub fn remote_ruleset_cache_rel_path(tag: &str) -> String {
    let mut sanitized = String::with_capacity(tag.len().min(48));
    for ch in tag.chars() {
        if sanitized.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
    }
    if sanitized.is_empty() {
        sanitized.push_str("ruleset");
    }
    let digest = Sha256::digest(tag.as_bytes());
    let short_hash = hex::encode(&digest[..4]);
    format!("cache/rule-sets/{sanitized}-{short_hash}.txt")
}

#[allow(clippy::too_many_arguments)]
pub fn parse_route(
    mut cur: ObjectCursor<'_>,
    outbounds: &OutboundRegistry,
    inbound_tags: &HashSet<String>,
    inbound_tag_rewrites: &HashMap<String, Vec<String>>,
    base_dir: &Path,
    mode: TranslateMode,
    diags: &mut Diagnostics,
) -> RouteTranslation {
    let mut out = RouteTranslation::default();

    out.auto_detect_interface = cur.opt_bool("auto_detect_interface", diags);
    out.default_interface = cur
        .opt_str("default_interface", diags)
        .filter(|s| !s.is_empty());
    out.default_mark = cur.opt_routing_mark("default_mark", diags);
    out.find_process = cur.opt_bool("find_process", diags);

    if let Some(raw_ddr) = cur.take_raw("default_domain_resolver") {
        out.default_domain_resolver =
            parse_domain_resolver_value(raw_ddr, "$.route.default_domain_resolver", diags);
    }

    cur.reject_unsupported(
        "geoip",
        "route.geoip is deprecated in sing-box 1.12 and not supported",
        diags,
    );
    cur.reject_unsupported(
        "geosite",
        "route.geosite is deprecated in sing-box 1.12 and not supported",
        diags,
    );
    cur.reject_unsupported(
        "default_network_strategy",
        "route.default_network_strategy is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "default_network_type",
        "route.default_network_type is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "default_fallback_network_type",
        "route.default_fallback_network_type is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "default_fallback_delay",
        "route.default_fallback_delay is not supported in Concord",
        diags,
    );

    // Parse rule_set first so route.rules can validate references
    if let Some(sets) = cur.opt_array("rule_set", diags) {
        for (i, item) in sets.iter().enumerate() {
            let path = join_index("$.route.rule_set", i);
            let Some(map) = item.as_object() else {
                diags.push(
                    &path,
                    ErrorCode::InvalidValue,
                    "rule_set entry must be an object",
                );
                continue;
            };
            parse_rule_set(
                ObjectCursor::new(map, &path),
                outbounds,
                base_dir,
                mode,
                &mut out,
                diags,
            );
        }
    }

    // Parse route.rules
    let mut terminal_match_emitted = false;
    let mut resolve_active = false;
    if let Some(rules) = cur.opt_array("rules", diags) {
        for (i, item) in rules.iter().enumerate() {
            let path = join_index("$.route.rules", i);
            let Some(map) = item.as_object() else {
                diags.push(
                    &path,
                    ErrorCode::InvalidValue,
                    "route rule must be an object",
                );
                continue;
            };
            parse_route_rule(
                ObjectCursor::new(map, &path),
                outbounds,
                inbound_tags,
                inbound_tag_rewrites,
                &mut resolve_active,
                &mut terminal_match_emitted,
                &mut out,
                diags,
            );
        }
    }

    // Resolve final target (always validated even if an earlier match-all short-circuited)
    let final_tag = cur.opt_str("final", diags);
    cur.finish(diags);

    match final_tag {
        Some(tag) if !tag.is_empty() => {
            if outbounds.is_shadowtls(&tag) {
                diags.push(
                    "$.route.final",
                    ErrorCode::EngineUnsupported,
                    format!(
                        "route.final cannot reference shadowtls outbound \"{tag}\" directly (attach it via detour on an inner outbound)"
                    ),
                );
            } else if let Some(cname) = outbounds.resolve_target(&tag) {
                if !terminal_match_emitted {
                    out.rules.push(format!("MATCH,{cname}"));
                }
            } else {
                diags.push(
                    "$.route.final",
                    ErrorCode::InvalidValue,
                    format!("route.final references unknown outbound tag \"{tag}\""),
                );
            }
        }
        _ => {
            if !terminal_match_emitted
                && let Some(first) = &outbounds.first_tag
                && let Some(cname) = outbounds.resolve_target(first)
            {
                out.rules.push(format!("MATCH,{cname}"));
                if let Some(notice) = openvpn_direct_default_notice(outbounds) {
                    out.notices.push(notice);
                }
            }
        }
    }

    out
}

/// P2-R4: `route.final` omitted defaults to the first outbound. When that
/// default is a `direct` outbound beside an `openvpn` outbound, traffic
/// silently bypasses the tunnel unless the user is told.
pub fn openvpn_direct_default_notice(outbounds: &OutboundRegistry) -> Option<String> {
    let first = outbounds.first_tag.as_ref()?;
    let first_entry = outbounds.by_tag.get(first)?;
    if first_entry.kind != "direct" {
        return None;
    }
    if !outbounds.by_tag.values().any(|e| e.kind == "openvpn") {
        return None;
    }
    Some(format!(
        "$.route.final: route.final is omitted, so traffic defaults to the first outbound \"{first}\" (direct) and bypasses the openvpn outbound; set route.final to the openvpn tag to tunnel by default"
    ))
}

fn validate_http_url(url: &str) -> Result<(), String> {
    let uri: http::Uri = url.parse().map_err(|_| format!("invalid URL \"{url}\""))?;
    let scheme = uri.scheme_str().unwrap_or("");
    if !matches!(scheme, "http" | "https") {
        return Err(format!(
            "remote rule_set url must use http:// or https:// scheme, got \"{url}\""
        ));
    }
    if uri.host().is_none_or(str::is_empty) {
        return Err(format!("remote rule_set url missing host: \"{url}\""));
    }
    Ok(())
}

fn parse_rule_set(
    mut cur: ObjectCursor<'_>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    mode: TranslateMode,
    out: &mut RouteTranslation,
    diags: &mut Diagnostics,
) {
    let path = cur.path().to_owned();
    let tag = cur.req_str("tag", diags);
    let kind = cur.req_str("type", diags);
    let (Some(tag), Some(kind)) = (tag, kind) else {
        cur.finish(diags);
        return;
    };

    if !out.rule_set_tags.insert(tag.clone()) {
        diags.push(
            join_key(&path, "tag"),
            ErrorCode::Conflict,
            format!("duplicate rule_set tag \"{tag}\""),
        );
        cur.finish(diags);
        return;
    }

    match kind.as_str() {
        "inline" => {
            let mut payload = Vec::new();
            if let Some(rules) = cur.opt_array("rules", diags) {
                let rbase = join_key(&path, "rules");
                for (j, r) in rules.iter().enumerate() {
                    let rpath = join_index(&rbase, j);
                    let Some(rmap) = r.as_object() else {
                        diags.push(
                            &rpath,
                            ErrorCode::InvalidValue,
                            "inline rule must be an object",
                        );
                        continue;
                    };
                    extract_headless_rule(ObjectCursor::new(rmap, &rpath), 0, &mut payload, diags);
                }
            } else {
                diags.push(
                    join_key(&path, "rules"),
                    ErrorCode::MissingRequiredField,
                    "inline rule_set requires rules[]",
                );
            }
            cur.finish(diags);

            let mut prov = Map::new();
            prov.insert("type".into(), Value::String("inline".into()));
            prov.insert("behavior".into(), Value::String("classical".into()));
            prov.insert(
                "payload".into(),
                Value::Array(payload.into_iter().map(Value::String).collect()),
            );
            out.rule_providers.insert(tag, prov);
        }
        "local" => {
            let format = cur.req_str("format", diags);
            let file_path = cur.req_str("path", diags);
            cur.finish(diags);

            let (Some(format), Some(file_path)) = (format, file_path) else {
                return;
            };
            let resolved = if Path::new(&file_path).is_absolute() {
                Path::new(&file_path).to_path_buf()
            } else {
                base_dir.join(&file_path)
            };

            match format.as_str() {
                "binary" => {
                    let bytes = match std::fs::read(&resolved) {
                        Ok(b) => b,
                        Err(err) => {
                            diags.push(
                                join_key(&path, "path"),
                                ErrorCode::InvalidValue,
                                format!("cannot read local .srs rule_set \"{file_path}\": {err}"),
                            );
                            return;
                        }
                    };
                    if bytes.len() > MAX_SRS_COMPRESSED_BYTES {
                        diags.push(
                            join_key(&path, "path"),
                            ErrorCode::InvalidValue,
                            format!(
                                "local .srs rule_set \"{file_path}\" exceeds max size ({} bytes)",
                                MAX_SRS_COMPRESSED_BYTES
                            ),
                        );
                        return;
                    }
                    match srs::parse_srs(&bytes) {
                        Ok(decoded) => {
                            let converted = srs::srs_to_concord_provider(&decoded);
                            let mut prov = Map::new();
                            prov.insert("type".into(), Value::String("inline".into()));
                            prov.insert(
                                "behavior".into(),
                                Value::String(converted.behavior.as_str().to_owned()),
                            );
                            prov.insert(
                                "payload".into(),
                                Value::Array(
                                    converted.payload.into_iter().map(Value::String).collect(),
                                ),
                            );
                            out.rule_providers.insert(tag, prov);
                        }
                        Err(err) => {
                            diags.push(
                                join_key(&path, "path"),
                                err.error_code(),
                                format!("invalid .srs rule_set \"{file_path}\": {err}"),
                            );
                        }
                    }
                }
                "source" => {
                    let text = match std::fs::read_to_string(&resolved) {
                        Ok(t) => t,
                        Err(err) => {
                            diags.push(
                                join_key(&path, "path"),
                                ErrorCode::InvalidValue,
                                format!("cannot read local rule_set \"{file_path}\": {err}"),
                            );
                            return;
                        }
                    };
                    let mut payload = Vec::new();
                    parse_source_ruleset_json(&text, &path, &file_path, &mut payload, diags);

                    let mut prov = Map::new();
                    prov.insert("type".into(), Value::String("inline".into()));
                    prov.insert("behavior".into(), Value::String("classical".into()));
                    prov.insert(
                        "payload".into(),
                        Value::Array(payload.into_iter().map(Value::String).collect()),
                    );
                    out.rule_providers.insert(tag, prov);
                }
                other => {
                    diags.push(
                        join_key(&path, "format"),
                        ErrorCode::UnsupportedValue,
                        format!(
                            "unsupported rule_set format \"{other}\"; supported: \"source\", \"binary\""
                        ),
                    );
                }
            }
        }
        "remote" => {
            let format_str = cur.req_str("format", diags);
            let url = cur.req_str("url", diags);
            let download_detour = cur
                .opt_str("download_detour", diags)
                .filter(|s| !s.is_empty());
            let update_interval_str = cur
                .opt_str("update_interval", diags)
                .filter(|s| !s.is_empty());
            cur.finish(diags);

            let format = match format_str.as_deref() {
                Some("binary") => Some(RemoteRuleSetFormat::Binary),
                Some("source") => Some(RemoteRuleSetFormat::Source),
                Some(other) => {
                    diags.push(
                        join_key(&path, "format"),
                        ErrorCode::UnsupportedValue,
                        format!(
                            "unsupported remote rule_set format \"{other}\"; supported: \"binary\", \"source\""
                        ),
                    );
                    None
                }
                None => None,
            };

            if let Some(u) = &url
                && let Err(msg) = validate_http_url(u)
            {
                diags.push(join_key(&path, "url"), ErrorCode::InvalidValue, msg);
            }

            let mut download_detour_concord = None;
            let mut download_detour_is_direct = download_detour.is_none();
            if let Some(dt) = &download_detour {
                if outbounds.is_shadowtls(dt) {
                    diags.push(
                        join_key(&path, "download_detour"),
                        ErrorCode::EngineUnsupported,
                        format!(
                            "remote rule_set download_detour cannot reference shadowtls outbound \"{dt}\""
                        ),
                    );
                } else if let Some(entry) = outbounds.by_tag.get(dt) {
                    if entry.kind == "direct" && entry.concord_name == "DIRECT" {
                        download_detour_is_direct = true;
                    } else {
                        download_detour_is_direct = false;
                        download_detour_concord = Some(entry.concord_name.clone());
                    }
                } else {
                    diags.push(
                        join_key(&path, "download_detour"),
                        ErrorCode::InvalidValue,
                        format!(
                            "remote rule_set download_detour references unknown outbound tag \"{dt}\""
                        ),
                    );
                }
            }

            let update_interval_secs = match update_interval_str {
                Some(s) => match parse_duration_secs(&s) {
                    Ok(secs) if secs > 0 => secs,
                    Ok(_) => {
                        diags.push(
                            join_key(&path, "update_interval"),
                            ErrorCode::InvalidValue,
                            "remote rule_set update_interval must be > 0",
                        );
                        DEFAULT_REMOTE_UPDATE_INTERVAL_SECS
                    }
                    Err(msg) => {
                        diags.push(
                            join_key(&path, "update_interval"),
                            ErrorCode::InvalidValue,
                            msg,
                        );
                        DEFAULT_REMOTE_UPDATE_INTERVAL_SECS
                    }
                },
                None => DEFAULT_REMOTE_UPDATE_INTERVAL_SECS,
            };

            let cache_rel_path = remote_ruleset_cache_rel_path(&tag);
            if let (Some(fmt), Some(u)) = (format, url) {
                out.remote_rule_sets.push(RemoteRuleSetSpec {
                    tag: tag.clone(),
                    format: fmt,
                    url: u,
                    download_detour_tag: download_detour,
                    download_detour_concord,
                    download_detour_is_direct,
                    update_interval_secs,
                    cache_rel_path: cache_rel_path.clone(),
                });
            }

            let mut prov = Map::new();
            match mode {
                TranslateMode::Check => {
                    prov.insert("type".into(), Value::String("inline".into()));
                    prov.insert("behavior".into(), Value::String("classical".into()));
                    prov.insert("payload".into(), Value::Array(Vec::new()));
                }
                TranslateMode::Run => {
                    prov.insert("type".into(), Value::String("file".into()));
                    prov.insert("behavior".into(), Value::String("classical".into()));
                    prov.insert("format".into(), Value::String("text".into()));
                    prov.insert("path".into(), Value::String(cache_rel_path));
                }
            }
            out.rule_providers.insert(tag, prov);
        }
        other => {
            cur.finish(diags);
            diags.push(
                join_key(&path, "type"),
                ErrorCode::UnsupportedValue,
                format!("unsupported rule_set type \"{other}\"; supported: inline, local, remote"),
            );
        }
    }
}

fn parse_source_ruleset_json(
    text: &str,
    path: &str,
    source_name: &str,
    payload: &mut Vec<String>,
    diags: &mut Diagnostics,
) {
    let val: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            diags.push(
                join_key(path, "path"),
                ErrorCode::SyntaxError,
                format!("invalid JSON in rule_set \"{source_name}\": {err}"),
            );
            return;
        }
    };
    let Some(root) = val.as_object() else {
        diags.push(
            join_key(path, "path"),
            ErrorCode::InvalidValue,
            "rule_set source file root must be a JSON object",
        );
        return;
    };
    let mut fc = ObjectCursor::new(root, path);
    if let Some(ver) = fc.opt_u32("version", diags)
        && !(1..=4).contains(&ver)
    {
        diags.push(
            join_key(path, "path"),
            ErrorCode::UnsupportedValue,
            format!("unsupported rule_set source version {ver}; supported: 1..=4"),
        );
    }
    if let Some(rules) = fc.opt_array("rules", diags) {
        let rbase = format!("{path}#rules");
        for (j, r) in rules.iter().enumerate() {
            let rpath = join_index(&rbase, j);
            let Some(rmap) = r.as_object() else {
                diags.push(
                    &rpath,
                    ErrorCode::InvalidValue,
                    "rule_set rule must be an object",
                );
                continue;
            };
            extract_headless_rule(ObjectCursor::new(rmap, &rpath), 0, payload, diags);
        }
    } else {
        diags.push(
            join_key(path, "path"),
            ErrorCode::MissingRequiredField,
            "rule_set source file must contain rules[]",
        );
    }
    fc.finish(diags);
}

/// Parses a downloaded `format: "source"` JSON rule-set into Concord classical text lines
/// (used at runtime by `bins/sing-box` remote rule-set sync).
pub fn parse_source_ruleset_to_classical(json_text: &str) -> Result<Vec<String>, String> {
    let mut diags = Diagnostics::new();
    let mut payload = Vec::new();
    parse_source_ruleset_json(json_text, "$", "remote", &mut payload, &mut diags);
    if !diags.is_empty() {
        let msgs: Vec<String> = diags
            .into_vec()
            .into_iter()
            .map(|d| format!("{}: {}", d.path, d.message))
            .collect();
        return Err(msgs.join("; "));
    }
    Ok(payload)
}

fn extract_headless_rule(
    mut cur: ObjectCursor<'_>,
    depth: usize,
    payload: &mut Vec<String>,
    diags: &mut Diagnostics,
) {
    let path = cur.path().to_owned();
    if depth > MAX_LOGICAL_DEPTH {
        cur.finish(diags);
        diags.push(
            &path,
            ErrorCode::InvalidValue,
            "rule_set logical rule nesting exceeds maximum depth",
        );
        return;
    }

    let rtype = cur.opt_str("type", diags);
    if rtype.as_deref() == Some("logical") {
        let mode = cur.req_str("mode", diags);
        let invert = cur.opt_bool("invert", diags).unwrap_or(false);
        let mut sub_exprs = Vec::new();
        if let Some(sub_rules) = cur.opt_array("rules", diags) {
            let rbase = join_key(&path, "rules");
            for (j, sr) in sub_rules.iter().enumerate() {
                let spath = join_index(&rbase, j);
                let Some(smap) = sr.as_object() else {
                    diags.push(
                        &spath,
                        ErrorCode::InvalidValue,
                        "logical sub-rule must be an object",
                    );
                    continue;
                };
                let mut sub_lines = Vec::new();
                extract_headless_rule(
                    ObjectCursor::new(smap, &spath),
                    depth + 1,
                    &mut sub_lines,
                    diags,
                );
                if sub_lines.len() == 1 {
                    sub_exprs.push(sub_lines.remove(0));
                } else if sub_lines.len() > 1 {
                    sub_exprs.push(combine_or_atoms(sub_lines));
                }
            }
        } else {
            diags.push(
                join_key(&path, "rules"),
                ErrorCode::MissingRequiredField,
                "logical rule requires rules[]",
            );
        }
        cur.finish(diags);
        if !sub_exprs.is_empty() {
            match mode.as_deref() {
                Some("and") => payload.push(combine_and_exprs(sub_exprs, invert)),
                Some("or") => {
                    let base = combine_or_atoms(sub_exprs);
                    if invert {
                        payload.push(format!("NOT,(({base}))"));
                    } else {
                        payload.push(base);
                    }
                }
                Some(other) => diags.push(
                    join_key(&path, "mode"),
                    ErrorCode::InvalidValue,
                    format!("invalid logical rule mode \"{other}\"; supported: and, or"),
                ),
                None => {}
            }
        }
        return;
    } else if let Some(other) = rtype
        && !other.is_empty()
        && other != "default"
    {
        diags.push(
            join_key(&path, "type"),
            ErrorCode::UnsupportedValue,
            format!("unsupported rule_set rule type \"{other}\"; supported: default, logical"),
        );
    }

    let mut field_exprs: Vec<String> = Vec::new();
    collect_common_match_exprs(&mut cur, &path, true, &mut field_exprs, diags);

    if let Some(pnames) = cur.opt_listable_str("process_name", diags) {
        let atoms: Vec<String> = pnames
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-NAME,{s}"))
            .collect();
        if !atoms.is_empty() {
            field_exprs.push(combine_or_atoms(atoms));
        }
    }
    if let Some(ppaths) = cur.opt_listable_str("process_path", diags) {
        let atoms: Vec<String> = ppaths
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-PATH,{s}"))
            .collect();
        if !atoms.is_empty() {
            field_exprs.push(combine_or_atoms(atoms));
        }
    }
    if let Some(pregex) = cur.opt_listable_str("process_path_regex", diags) {
        let atoms: Vec<String> = pregex
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-PATH-REGEX,{s}"))
            .collect();
        if !atoms.is_empty() {
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    for (field, reason) in [
        ("geosite", "geosite is deprecated and not supported"),
        ("geoip", "geoip is deprecated and not supported"),
        ("wifi_ssid", "wifi_ssid is not supported in Concord"),
        ("wifi_bssid", "wifi_bssid is not supported in Concord"),
        ("package_name", "package_name is not supported in Concord"),
        (
            "query_type",
            "query_type in headless rule_set is not supported in Concord",
        ),
        (
            "adguard_domain",
            "adguard_domain is not supported in Concord",
        ),
        ("network_type", "network_type is not supported in Concord"),
        (
            "network_is_expensive",
            "network_is_expensive is not supported in Concord",
        ),
        (
            "network_is_constrained",
            "network_is_constrained is not supported in Concord",
        ),
    ] {
        cur.reject_unsupported(field, reason, diags);
    }

    let invert = cur.opt_bool("invert", diags).unwrap_or(false);
    cur.finish(diags);

    if field_exprs.is_empty() {
        return;
    }

    if !invert && field_exprs.len() == 1 {
        let only = field_exprs.remove(0);
        payload.push(only);
    } else {
        let combined = combine_and_exprs(field_exprs, invert);
        payload.push(combined);
    }
}

struct ParsedRuleCond {
    /// None means zero matchers (empty / match-all)
    expr: Option<String>,
    /// True if any matcher other than `inbound` was present (used for F3 sniff check)
    has_non_inbound_matcher: bool,
    has_inbound_matcher: bool,
    has_dns_protocol: bool,
    is_logical: bool,
}

#[allow(clippy::too_many_arguments)]
fn parse_route_rule(
    mut cur: ObjectCursor<'_>,
    outbounds: &OutboundRegistry,
    inbound_tags: &HashSet<String>,
    inbound_tag_rewrites: &HashMap<String, Vec<String>>,
    resolve_active: &mut bool,
    terminal_match_emitted: &mut bool,
    out: &mut RouteTranslation,
    diags: &mut Diagnostics,
) {
    let path = cur.path().to_owned();

    // Parse action & action-specific options upfront so we can enforce F3 field discipline cleanly
    let action_raw = cur.opt_str("action", diags);
    let outbound = cur.opt_str("outbound", diags);
    let method = cur.opt_str("method", diags);
    let no_drop = cur.opt_bool("no_drop", diags);
    let sniff_override = cur.opt_bool("override_destination", diags);
    let sniffer_list = cur.opt_listable_str("sniffer", diags);
    let sniff_timeout = cur.opt_str("timeout", diags);
    // Resolve-action options
    let resolve_server = cur.opt_str("server", diags);
    let resolve_strategy = cur.opt_str("strategy", diags);
    let resolve_disable_cache = cur.opt_bool("disable_cache", diags);
    let resolve_rewrite_ttl = cur.take_raw("rewrite_ttl").is_some();
    let resolve_client_subnet = cur.opt_str("client_subnet", diags);

    let effective_action = action_raw.as_deref().unwrap_or("route");

    // Parse condition(s) (handles both default and logical rules)
    let cond = parse_rule_condition(
        &mut cur,
        &path,
        0,
        inbound_tags,
        inbound_tag_rewrites,
        &out.rule_set_tags,
        *resolve_active,
        diags,
    );

    cur.finish(diags);

    // Helper closures for F3 forbidden-option checks
    let forbid_action_field =
        |cond_present: bool, field: &str, act: &str, diags: &mut Diagnostics| {
            if cond_present {
                diags.push(
                    join_key(&path, field),
                    ErrorCode::Conflict,
                    format!("field \"{field}\" is not allowed on route rule with action \"{act}\""),
                );
            }
        };

    match effective_action {
        "sniff" => {
            forbid_action_field(outbound.is_some(), "outbound", "sniff", diags);
            forbid_action_field(method.is_some(), "method", "sniff", diags);
            forbid_action_field(no_drop.is_some(), "no_drop", "sniff", diags);
            forbid_action_field(resolve_server.is_some(), "server", "sniff", diags);
            forbid_action_field(resolve_strategy.is_some(), "strategy", "sniff", diags);
            forbid_action_field(
                resolve_disable_cache.is_some(),
                "disable_cache",
                "sniff",
                diags,
            );
            forbid_action_field(resolve_rewrite_ttl, "rewrite_ttl", "sniff", diags);
            forbid_action_field(
                resolve_client_subnet.is_some(),
                "client_subnet",
                "sniff",
                diags,
            );

            if cond.has_non_inbound_matcher || cond.is_logical {
                diags.push(
                    &path,
                    ErrorCode::Conflict,
                    "action \"sniff\" only allows no matchers or \"inbound\"; other matchers are not supported on sniff rules",
                );
            }
            if cond.has_inbound_matcher {
                out.notices.push(format!(
                    "{path}: sniff action specifies inbound filter; Concord sniffing applies globally across inbounds"
                ));
            }
            if let Some(t) = sniff_timeout
                && !t.is_empty()
                && t != "300ms"
            {
                diags.push(
                    join_key(&path, "timeout"),
                    ErrorCode::UnsupportedValue,
                    "sniff action timeout is not supported unless omitted or \"300ms\"",
                );
            }
            if let Some(list) = sniffer_list {
                for (i, s) in list.iter().enumerate() {
                    if !matches!(s.to_ascii_lowercase().as_str(), "http" | "tls" | "quic") {
                        diags.push(
                            join_index(&join_key(&path, "sniffer"), i),
                            ErrorCode::UnsupportedValue,
                            format!(
                                "unsupported sniffer protocol \"{s}\"; Concord supports: http, tls, quic"
                            ),
                        );
                    }
                }
            }
            out.sniff_enabled = true;
            if let Some(ov) = sniff_override {
                match out.sniff_override_destination {
                    None => out.sniff_override_destination = Some(ov),
                    Some(prev) if prev != ov => {
                        diags.push(
                            join_key(&path, "override_destination"),
                            ErrorCode::Conflict,
                            "conflicting override_destination values for sniffer",
                        );
                    }
                    Some(_) => {}
                }
            }
        }
        "resolve" => {
            forbid_action_field(outbound.is_some(), "outbound", "resolve", diags);
            forbid_action_field(method.is_some(), "method", "resolve", diags);
            forbid_action_field(no_drop.is_some(), "no_drop", "resolve", diags);
            forbid_action_field(sniffer_list.is_some(), "sniffer", "resolve", diags);
            forbid_action_field(
                sniff_override.is_some(),
                "override_destination",
                "resolve",
                diags,
            );
            forbid_action_field(sniff_timeout.is_some(), "timeout", "resolve", diags);

            if cond.expr.is_some() {
                diags.push(
                    &path,
                    ErrorCode::EngineUnsupported,
                    "action \"resolve\" with per-rule matchers is not supported in Concord (only bare global {\"action\": \"resolve\"} is supported)",
                );
            }
            if resolve_server.as_deref().is_some_and(|s| !s.is_empty()) {
                diags.push(
                    join_key(&path, "server"),
                    ErrorCode::UnsupportedField,
                    "resolve action per-rule \"server\" is not supported in Concord",
                );
            }
            if resolve_rewrite_ttl {
                diags.push(
                    join_key(&path, "rewrite_ttl"),
                    ErrorCode::UnsupportedField,
                    "resolve action \"rewrite_ttl\" is not supported in Concord",
                );
            }
            if resolve_disable_cache == Some(true) {
                diags.push(
                    join_key(&path, "disable_cache"),
                    ErrorCode::UnsupportedValue,
                    "resolve action \"disable_cache: true\" is not supported in Concord",
                );
            }
            if resolve_client_subnet
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            {
                diags.push(
                    join_key(&path, "client_subnet"),
                    ErrorCode::UnsupportedField,
                    "resolve action \"client_subnet\" is not supported in Concord",
                );
            }
            if let Some(st) = &resolve_strategy
                && !matches!(
                    st.as_str(),
                    "" | "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
                )
            {
                diags.push(
                    join_key(&path, "strategy"),
                    ErrorCode::InvalidValue,
                    format!("invalid resolve strategy \"{st}\""),
                );
            }
            *resolve_active = true;
        }
        "route" => {
            forbid_action_field(method.is_some(), "method", "route", diags);
            forbid_action_field(no_drop.is_some(), "no_drop", "route", diags);
            forbid_action_field(sniffer_list.is_some(), "sniffer", "route", diags);
            forbid_action_field(sniff_timeout.is_some(), "timeout", "route", diags);
            forbid_action_field(
                sniff_override.is_some(),
                "override_destination",
                "route",
                diags,
            );
            forbid_action_field(resolve_server.is_some(), "server", "route", diags);
            forbid_action_field(resolve_strategy.is_some(), "strategy", "route", diags);
            forbid_action_field(
                resolve_disable_cache.is_some(),
                "disable_cache",
                "route",
                diags,
            );
            forbid_action_field(resolve_rewrite_ttl, "rewrite_ttl", "route", diags);
            forbid_action_field(
                resolve_client_subnet.is_some(),
                "client_subnet",
                "route",
                diags,
            );

            let Some(ob_tag) = outbound.filter(|s| !s.is_empty()) else {
                diags.push(
                    join_key(&path, "outbound"),
                    ErrorCode::MissingRequiredField,
                    "route rule requires outbound tag",
                );
                return;
            };
            if outbounds.is_shadowtls(&ob_tag) {
                diags.push(
                    join_key(&path, "outbound"),
                    ErrorCode::EngineUnsupported,
                    format!(
                        "route rule cannot reference shadowtls outbound \"{ob_tag}\" directly (attach it via detour on an inner outbound)"
                    ),
                );
                return;
            }
            let Some(cname) = outbounds.resolve_target(&ob_tag) else {
                diags.push(
                    join_key(&path, "outbound"),
                    ErrorCode::InvalidValue,
                    format!("route rule references unknown outbound tag \"{ob_tag}\""),
                );
                return;
            };
            if cond.has_dns_protocol && outbounds.dns_tags.contains(&ob_tag) {
                out.need_tun_dns_hijack = true;
            }
            if !*terminal_match_emitted {
                if let Some(expr) = cond.expr {
                    emit_rule_line(expr, cname, &mut out.rules);
                } else {
                    out.rules.push(format!("MATCH,{cname}"));
                    *terminal_match_emitted = true;
                }
            }
        }
        "reject" => {
            forbid_action_field(outbound.is_some(), "outbound", "reject", diags);
            forbid_action_field(sniffer_list.is_some(), "sniffer", "reject", diags);
            forbid_action_field(sniff_timeout.is_some(), "timeout", "reject", diags);
            forbid_action_field(
                sniff_override.is_some(),
                "override_destination",
                "reject",
                diags,
            );
            forbid_action_field(resolve_server.is_some(), "server", "reject", diags);
            forbid_action_field(resolve_strategy.is_some(), "strategy", "reject", diags);
            forbid_action_field(
                resolve_disable_cache.is_some(),
                "disable_cache",
                "reject",
                diags,
            );
            forbid_action_field(resolve_rewrite_ttl, "rewrite_ttl", "reject", diags);
            forbid_action_field(
                resolve_client_subnet.is_some(),
                "client_subnet",
                "reject",
                diags,
            );

            if no_drop == Some(true) {
                diags.push(
                    join_key(&path, "no_drop"),
                    ErrorCode::UnsupportedValue,
                    "reject action no_drop: true is not supported in Concord",
                );
            }
            let target = match method.as_deref() {
                None | Some("") | Some("default") => "REJECT",
                Some("drop") => "REJECT-DROP",
                Some(other) => {
                    diags.push(
                        join_key(&path, "method"),
                        ErrorCode::UnsupportedValue,
                        format!("unsupported reject method \"{other}\"; supported: default, drop"),
                    );
                    return;
                }
            };
            if !*terminal_match_emitted {
                if let Some(expr) = cond.expr {
                    emit_rule_line(expr, target, &mut out.rules);
                } else {
                    out.rules.push(format!("MATCH,{target}"));
                    *terminal_match_emitted = true;
                }
            }
        }
        "hijack-dns" => {
            forbid_action_field(outbound.is_some(), "outbound", "hijack-dns", diags);
            forbid_action_field(method.is_some(), "method", "hijack-dns", diags);
            forbid_action_field(no_drop.is_some(), "no_drop", "hijack-dns", diags);
            forbid_action_field(sniffer_list.is_some(), "sniffer", "hijack-dns", diags);
            forbid_action_field(sniff_timeout.is_some(), "timeout", "hijack-dns", diags);
            forbid_action_field(
                sniff_override.is_some(),
                "override_destination",
                "hijack-dns",
                diags,
            );
            forbid_action_field(resolve_server.is_some(), "server", "hijack-dns", diags);
            forbid_action_field(resolve_strategy.is_some(), "strategy", "hijack-dns", diags);
            forbid_action_field(
                resolve_disable_cache.is_some(),
                "disable_cache",
                "hijack-dns",
                diags,
            );
            forbid_action_field(resolve_rewrite_ttl, "rewrite_ttl", "hijack-dns", diags);
            forbid_action_field(
                resolve_client_subnet.is_some(),
                "client_subnet",
                "hijack-dns",
                diags,
            );

            out.need_tun_dns_hijack = true;
            let target = if let Some(dns_tag) = outbounds.dns_tags.iter().next() {
                outbounds
                    .resolve_target(dns_tag)
                    .unwrap_or(SYNTHETIC_DNS_PROXY_NAME)
            } else {
                out.need_synthetic_dns_proxy = true;
                SYNTHETIC_DNS_PROXY_NAME
            };
            if !*terminal_match_emitted {
                if let Some(expr) = cond.expr {
                    emit_rule_line(expr, target, &mut out.rules);
                } else {
                    out.rules.push(format!("MATCH,{target}"));
                    *terminal_match_emitted = true;
                }
            }
        }
        other => {
            diags.push(
                join_key(&path, "action"),
                ErrorCode::UnsupportedValue,
                format!(
                    "unsupported route rule action \"{other}\"; supported: route, reject, hijack-dns, sniff, resolve"
                ),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_rule_condition(
    cur: &mut ObjectCursor<'_>,
    path: &str,
    depth: usize,
    inbound_tags: &HashSet<String>,
    inbound_tag_rewrites: &HashMap<String, Vec<String>>,
    rule_set_tags: &HashSet<String>,
    resolve_active: bool,
    diags: &mut Diagnostics,
) -> ParsedRuleCond {
    if depth > MAX_LOGICAL_DEPTH {
        diags.push(
            path,
            ErrorCode::InvalidValue,
            "logical route rule nesting exceeds maximum depth",
        );
        return ParsedRuleCond {
            expr: None,
            has_non_inbound_matcher: false,
            has_inbound_matcher: false,
            has_dns_protocol: false,
            is_logical: true,
        };
    }

    let rtype = cur.opt_str("type", diags);
    if rtype.as_deref() == Some("logical") {
        let mode = cur.req_str("mode", diags);
        let invert = cur.opt_bool("invert", diags).unwrap_or(false);
        let mut sub_exprs = Vec::new();
        let mut has_dns_protocol = false;

        if let Some(sub_arr) = cur.opt_array("rules", diags) {
            if sub_arr.is_empty() {
                diags.push(
                    join_key(path, "rules"),
                    ErrorCode::MissingRequiredField,
                    "logical route rule requires non-empty rules[]",
                );
            }
            let rbase = join_key(path, "rules");
            for (j, item) in sub_arr.iter().enumerate() {
                let spath = join_index(&rbase, j);
                let Some(smap) = item.as_object() else {
                    diags.push(
                        &spath,
                        ErrorCode::InvalidValue,
                        "logical sub-rule must be an object",
                    );
                    continue;
                };
                let mut sc = ObjectCursor::new(smap, &spath);
                // Sub-rules must not carry action/outbound
                for forbidden in ["action", "outbound", "method"] {
                    if sc.take_raw(forbidden).is_some() {
                        diags.push(
                            join_key(&spath, forbidden),
                            ErrorCode::Conflict,
                            format!("logical sub-rule cannot specify \"{forbidden}\""),
                        );
                    }
                }
                let sub = parse_rule_condition(
                    &mut sc,
                    &spath,
                    depth + 1,
                    inbound_tags,
                    inbound_tag_rewrites,
                    rule_set_tags,
                    resolve_active,
                    diags,
                );
                sc.finish(diags);
                has_dns_protocol |= sub.has_dns_protocol;
                if let Some(e) = sub.expr {
                    sub_exprs.push(e);
                } else {
                    diags.push(
                        &spath,
                        ErrorCode::InvalidValue,
                        "logical sub-rule must specify at least one match condition",
                    );
                }
            }
        } else {
            diags.push(
                join_key(path, "rules"),
                ErrorCode::MissingRequiredField,
                "logical route rule requires rules[]",
            );
        }

        let expr = if sub_exprs.is_empty() {
            None
        } else {
            match mode.as_deref() {
                Some("and") => Some(combine_and_exprs(sub_exprs, invert)),
                Some("or") => {
                    let base = combine_or_atoms(sub_exprs);
                    Some(if invert {
                        format!("NOT,(({base}))")
                    } else {
                        base
                    })
                }
                Some(other) => {
                    diags.push(
                        join_key(path, "mode"),
                        ErrorCode::InvalidValue,
                        format!("invalid logical rule mode \"{other}\"; supported: and, or"),
                    );
                    None
                }
                None => None,
            }
        };

        return ParsedRuleCond {
            expr,
            has_non_inbound_matcher: true,
            has_inbound_matcher: false,
            has_dns_protocol,
            is_logical: true,
        };
    } else if let Some(other) = rtype
        && !other.is_empty()
        && other != "default"
    {
        diags.push(
            join_key(path, "type"),
            ErrorCode::UnsupportedValue,
            format!("unsupported route rule type \"{other}\"; supported: default, logical"),
        );
    }

    // Explicitly rejected route rule fields
    for (field, reason) in [
        (
            "geosite",
            "route rule geosite is deprecated and unsupported",
        ),
        ("geoip", "route rule geoip is deprecated and unsupported"),
        ("source_geoip", "route rule source_geoip is unsupported"),
        (
            "wifi_ssid",
            "route rule wifi_ssid is unsupported in Concord",
        ),
        (
            "wifi_bssid",
            "route rule wifi_bssid is unsupported in Concord",
        ),
        (
            "clash_mode",
            "route rule clash_mode is unsupported in Concord",
        ),
        (
            "package_name",
            "route rule package_name is unsupported in Concord",
        ),
        ("user", "route rule user is unsupported in Concord"),
        ("user_id", "route rule user_id is unsupported in Concord"),
        (
            "network_type",
            "route rule network_type is unsupported in Concord",
        ),
        (
            "network_is_expensive",
            "route rule network_is_expensive is unsupported in Concord",
        ),
        (
            "network_is_constrained",
            "route rule network_is_constrained is unsupported in Concord",
        ),
        (
            "override_address",
            "route rule override_address is unsupported in Concord",
        ),
        (
            "override_port",
            "route rule override_port is unsupported in Concord",
        ),
        (
            "tls_fragment",
            "route rule tls_fragment is unsupported in Concord",
        ),
        (
            "tls_record_fragment",
            "route rule tls_record_fragment is unsupported in Concord",
        ),
        (
            "udp_disable_domain_unmapping",
            "route rule udp_disable_domain_unmapping is unsupported in Concord",
        ),
    ] {
        cur.reject_unsupported(field, reason, diags);
    }

    let mut field_exprs: Vec<String> = Vec::new();
    let initial_len = field_exprs.len();
    collect_common_match_exprs(cur, path, !resolve_active, &mut field_exprs, diags);
    let mut has_non_inbound_matcher = field_exprs.len() > initial_len;
    let mut has_inbound_matcher = false;

    // ip_version (4 or 6) -> IP-CIDR,0.0.0.0/0 / IP-CIDR6,::/0 (triggers DNS resolve)
    if let Some(raw_iv) = cur.take_raw("ip_version") {
        let iv_path = join_key(path, "ip_version");
        match raw_iv {
            Value::Null => {}
            Value::Number(n) => match n.as_u64() {
                Some(4) => {
                    field_exprs.push("IP-CIDR,0.0.0.0/0".to_owned());
                    has_non_inbound_matcher = true;
                }
                Some(6) => {
                    field_exprs.push("IP-CIDR6,::/0".to_owned());
                    has_non_inbound_matcher = true;
                }
                _ => {
                    diags.push(
                        iv_path,
                        ErrorCode::InvalidValue,
                        "route rule ip_version must be 4 or 6",
                    );
                    has_non_inbound_matcher = true;
                }
            },
            _ => {
                diags.push(
                    iv_path,
                    ErrorCode::InvalidValue,
                    "route rule ip_version must be integer 4 or 6",
                );
                has_non_inbound_matcher = true;
            }
        }
    }

    // ip_is_private -> GEOIP,LAN / NOT,((GEOIP,LAN))
    if let Some(priv_ip) = cur.opt_bool("ip_is_private", diags) {
        has_non_inbound_matcher = true;
        if priv_ip {
            field_exprs.push("GEOIP,LAN".to_owned());
        } else {
            field_exprs.push("NOT,((GEOIP,LAN))".to_owned());
        }
    }

    // source_ip_is_private -> SRC-GEOIP,LAN / NOT,((SRC-GEOIP,LAN))
    if let Some(src_priv) = cur.opt_bool("source_ip_is_private", diags) {
        has_non_inbound_matcher = true;
        if src_priv {
            field_exprs.push("SRC-GEOIP,LAN".to_owned());
        } else {
            field_exprs.push("NOT,((SRC-GEOIP,LAN))".to_owned());
        }
    }

    if let Some(inbounds) = cur.opt_listable_str("inbound", diags) {
        let ipath = join_key(path, "inbound");
        let mut atoms = Vec::new();
        for (i, tag) in inbounds.iter().enumerate() {
            if !inbound_tags.contains(tag) {
                diags.push(
                    join_index(&ipath, i),
                    ErrorCode::InvalidValue,
                    format!("route rule references unknown inbound tag \"{tag}\""),
                );
            } else if let Some(rewritten) = inbound_tag_rewrites.get(tag) {
                for rtag in rewritten {
                    atoms.push(format!("IN-NAME,{rtag}"));
                }
            } else {
                atoms.push(format!("IN-NAME,{tag}"));
            }
        }
        if !atoms.is_empty() {
            has_inbound_matcher = true;
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    if let Some(users) = cur.opt_listable_str("auth_user", diags) {
        let atoms: Vec<String> = users
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|u| format!("IN-USER,{u}"))
            .collect();
        if !atoms.is_empty() {
            has_non_inbound_matcher = true;
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    if let Some(pnames) = cur.opt_listable_str("process_name", diags) {
        let atoms: Vec<String> = pnames
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-NAME,{s}"))
            .collect();
        if !atoms.is_empty() {
            has_non_inbound_matcher = true;
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    if let Some(ppaths) = cur.opt_listable_str("process_path", diags) {
        let atoms: Vec<String> = ppaths
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-PATH,{s}"))
            .collect();
        if !atoms.is_empty() {
            has_non_inbound_matcher = true;
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    if let Some(pregex) = cur.opt_listable_str("process_path_regex", diags) {
        let atoms: Vec<String> = pregex
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-PATH-REGEX,{s}"))
            .collect();
        if !atoms.is_empty() {
            has_non_inbound_matcher = true;
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    let rs_match_src_canon = cur.opt_bool("rule_set_ip_cidr_match_source", diags);
    let rs_match_src_legacy = cur.opt_bool("rule_set_ipcidr_match_source", diags);
    let rs_match_src = match (rs_match_src_canon, rs_match_src_legacy) {
        (Some(_), Some(_)) => {
            diags.push(
                join_key(path, "rule_set_ipcidr_match_source"),
                ErrorCode::Conflict,
                "cannot specify both rule_set_ip_cidr_match_source and legacy alias rule_set_ipcidr_match_source",
            );
            false
        }
        (Some(v), None) | (None, Some(v)) => v,
        (None, None) => false,
    };
    cur.reject_if_true(
        "rule_set_ip_cidr_accept_empty",
        ErrorCode::UnsupportedValue,
        "rule_set_ip_cidr_accept_empty: true is not supported in Concord",
        diags,
    );

    if let Some(rsets) = cur.opt_listable_str("rule_set", diags) {
        let rpath = join_key(path, "rule_set");
        let mut atoms = Vec::new();
        for (i, rs) in rsets.iter().enumerate() {
            if !rule_set_tags.contains(rs) {
                diags.push(
                    join_index(&rpath, i),
                    ErrorCode::InvalidValue,
                    format!("route rule references unknown rule_set tag \"{rs}\""),
                );
            } else if rs_match_src {
                atoms.push(format!("RULE-SET,{rs},src"));
            } else {
                atoms.push(format!("RULE-SET,{rs}"));
            }
        }
        if !atoms.is_empty() {
            has_non_inbound_matcher = true;
            field_exprs.push(combine_or_atoms(atoms));
        }
    } else if rs_match_src {
        diags.push(
            join_key(path, "rule_set_ip_cidr_match_source"),
            ErrorCode::Conflict,
            "rule_set_ip_cidr_match_source: true requires rule_set on the same rule",
        );
    }

    let mut has_dns_protocol = false;
    if let Some(protos) = cur.opt_listable_str("protocol", diags) {
        let ppath = join_key(path, "protocol");
        let mut ok_dns = false;
        for (i, p) in protos.iter().enumerate() {
            if p == "dns" {
                ok_dns = true;
            } else {
                let err_path = if protos.len() == 1 {
                    ppath.clone()
                } else {
                    join_index(&ppath, i)
                };
                diags.push(
                    err_path,
                    ErrorCode::EngineUnsupported,
                    format!(
                        "route rule protocol \"{p}\" is not supported by Concord (only protocol: \"dns\" is supported)"
                    ),
                );
            }
        }
        if ok_dns {
            has_dns_protocol = true;
            has_non_inbound_matcher = true;
            field_exprs.push("DST-PORT,53".to_owned());
        }
    }

    let invert = cur.opt_bool("invert", diags).unwrap_or(false);
    if invert {
        has_non_inbound_matcher = true;
        if field_exprs.is_empty() {
            diags.push(
                join_key(path, "invert"),
                ErrorCode::InvalidValue,
                "invert: true cannot be used on a rule with zero match conditions",
            );
        }
    }

    let expr = if field_exprs.is_empty() {
        None
    } else {
        Some(combine_and_exprs(field_exprs, invert))
    };

    ParsedRuleCond {
        expr,
        has_non_inbound_matcher,
        has_inbound_matcher,
        has_dns_protocol,
        is_logical: false,
    }
}

fn collect_common_match_exprs(
    cur: &mut ObjectCursor<'_>,
    path: &str,
    add_no_resolve: bool,
    field_exprs: &mut Vec<String>,
    diags: &mut Diagnostics,
) {
    // Same-family domain matchers OR together within a rule.
    let mut domain_atoms: Vec<String> = Vec::new();
    if let Some(domains) = cur.opt_listable_str("domain", diags) {
        domain_atoms.extend(
            domains
                .into_iter()
                .filter(|s| !s.is_empty())
                .map(|d| format!("DOMAIN,{d}")),
        );
    }
    if let Some(suffixes) = cur.opt_listable_str("domain_suffix", diags) {
        domain_atoms.extend(suffixes.into_iter().filter_map(|s| {
            let stripped = s.trim_start_matches('.');
            (!stripped.is_empty()).then(|| format!("DOMAIN-SUFFIX,{stripped}"))
        }));
    }
    if let Some(kws) = cur.opt_listable_str("domain_keyword", diags) {
        domain_atoms.extend(
            kws.into_iter()
                .filter(|s| !s.is_empty())
                .map(|k| format!("DOMAIN-KEYWORD,{k}")),
        );
    }
    if let Some(regexes) = cur.opt_listable_str("domain_regex", diags) {
        domain_atoms.extend(
            regexes
                .into_iter()
                .filter(|s| !s.is_empty())
                .map(|r| format!("DOMAIN-REGEX,{r}")),
        );
    }
    if !domain_atoms.is_empty() {
        field_exprs.push(combine_or_atoms(domain_atoms));
    }

    if let Some(cidrs) = cur.opt_listable_str("ip_cidr", diags) {
        let cpath = join_key(path, "ip_cidr");
        let suffix = if add_no_resolve { ",no-resolve" } else { "" };
        let mut atoms = Vec::new();
        for (i, c) in cidrs.iter().enumerate() {
            match validate_cidr(c) {
                Ok(parsed) if parsed.is_ipv4() => atoms.push(format!("IP-CIDR,{c}{suffix}")),
                Ok(_) => atoms.push(format!("IP-CIDR6,{c}{suffix}")),
                Err(msg) => diags.push(join_index(&cpath, i), ErrorCode::InvalidValue, msg),
            }
        }
        if !atoms.is_empty() {
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    if let Some(cidrs) = cur.opt_listable_str("source_ip_cidr", diags) {
        let cpath = join_key(path, "source_ip_cidr");
        let mut atoms = Vec::new();
        for (i, c) in cidrs.iter().enumerate() {
            if let Err(msg) = validate_cidr(c) {
                diags.push(join_index(&cpath, i), ErrorCode::InvalidValue, msg);
            } else {
                atoms.push(format!("SRC-IP-CIDR,{c}"));
            }
        }
        if !atoms.is_empty() {
            field_exprs.push(combine_or_atoms(atoms));
        }
    }

    // Same-family destination port matchers OR together within a rule.
    let mut port_atoms: Vec<String> = Vec::new();
    if let Some(ports) = cur.opt_listable_u16("port", diags) {
        port_atoms.extend(ports.into_iter().map(|p| format!("DST-PORT,{p}")));
    }
    if let Some(ranges) = cur.opt_listable_str("port_range", diags) {
        let rpath = join_key(path, "port_range");
        for (i, r) in ranges.iter().enumerate() {
            match parse_singbox_port_range(r) {
                Ok((s, e)) => port_atoms.push(format!("DST-PORT,{s}-{e}")),
                Err(msg) => diags.push(join_index(&rpath, i), ErrorCode::InvalidValue, msg),
            }
        }
    }
    if !port_atoms.is_empty() {
        field_exprs.push(combine_or_atoms(port_atoms));
    }

    // Same-family source port matchers OR together within a rule.
    let mut source_port_atoms: Vec<String> = Vec::new();
    if let Some(sports) = cur.opt_listable_u16("source_port", diags) {
        source_port_atoms.extend(sports.into_iter().map(|p| format!("SRC-PORT,{p}")));
    }
    if let Some(sranges) = cur.opt_listable_str("source_port_range", diags) {
        let rpath = join_key(path, "source_port_range");
        for (i, r) in sranges.iter().enumerate() {
            match parse_singbox_port_range(r) {
                Ok((s, e)) => source_port_atoms.push(format!("SRC-PORT,{s}-{e}")),
                Err(msg) => diags.push(join_index(&rpath, i), ErrorCode::InvalidValue, msg),
            }
        }
    }
    if !source_port_atoms.is_empty() {
        field_exprs.push(combine_or_atoms(source_port_atoms));
    }

    if let Some(nets) = cur.opt_listable_str("network", diags) {
        let npath = join_key(path, "network");
        let mut atoms = Vec::new();
        for (i, n) in nets.iter().enumerate() {
            match n.to_ascii_lowercase().as_str() {
                "tcp" => atoms.push("NETWORK,TCP".to_owned()),
                "udp" => atoms.push("NETWORK,UDP".to_owned()),
                other => diags.push(
                    join_index(&npath, i),
                    ErrorCode::InvalidValue,
                    format!("invalid network \"{other}\"; supported: tcp, udp"),
                ),
            }
        }
        if !atoms.is_empty() {
            field_exprs.push(combine_or_atoms(atoms));
        }
    }
}

fn combine_or_atoms(mut atoms: Vec<String>) -> String {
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

fn combine_and_exprs(mut exprs: Vec<String>, invert: bool) -> String {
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
    if invert {
        format!("NOT,(({base}))")
    } else {
        base
    }
}

fn emit_rule_line(cond: String, target: &str, out: &mut Vec<String>) {
    // Top-level Concord rules place `<target>` BEFORE trailing flags (`src`, `no-resolve`):
    // e.g. `IP-CIDR,x,<target>,no-resolve` or `RULE-SET,tag,<target>,src`.
    if cond.starts_with("IP-CIDR,") || cond.starts_with("IP-CIDR6,") {
        if let Some(prefix) = cond.strip_suffix(",no-resolve") {
            out.push(format!("{prefix},{target},no-resolve"));
            return;
        }
    } else if cond.starts_with("RULE-SET,") {
        if let Some(prefix) = cond.strip_suffix(",src,no-resolve") {
            out.push(format!("{prefix},{target},src,no-resolve"));
            return;
        }
        if let Some(prefix) = cond.strip_suffix(",src") {
            out.push(format!("{prefix},{target},src"));
            return;
        }
        if let Some(prefix) = cond.strip_suffix(",no-resolve") {
            out.push(format!("{prefix},{target},no-resolve"));
            return;
        }
    }
    out.push(format!("{cond},{target}"));
}
