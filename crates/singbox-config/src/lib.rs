pub mod cursor;
pub mod diag;
pub mod dns;
pub mod experimental;
pub mod inbounds;
pub mod log;
pub mod outbounds;
pub mod route;
pub mod srs;
pub mod tls_transport;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use concord_common::{ClockOffset, Tasks};
use concord_config::listener::SkippedListener;
use concord_config::{Capabilities, Level, LoadOptions, Platform, Profile, RawConfig};
use concord_platform::HomeDir;
use concord_proxy::BuildCtx;
use concord_proxy::server::{Carried, Keep, ServerEnv};
use concord_tls::TrustStore;
use serde_json::{Map, Value};
use tokio::runtime::{Builder as RuntimeBuilder, Handle};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::cursor::ObjectCursor;
use crate::diag::{Diagnostic, Diagnostics, ErrorCode};
use crate::dns::parse_dns;
use crate::experimental::{apply_experimental, parse_experimental};
use crate::inbounds::parse_inbounds;
use crate::log::{LogRuntimeConfig, parse_log};
use crate::outbounds::parse_outbounds_and_endpoints;
use crate::route::{SYNTHETIC_DNS_PROXY_NAME, parse_route};

pub use crate::route::{
    RemoteRuleSetFormat, RemoteRuleSetSpec, TranslateMode, parse_source_ruleset_to_classical,
    remote_ruleset_cache_rel_path,
};

/// Result of translating and dry-run validating a `sing-box` JSON configuration.
pub struct TranslatedConfig {
    pub raw: RawConfig,
    pub yaml: String,
    pub profile: Profile,
    pub log: LogRuntimeConfig,
    pub outbound_paths: HashMap<String, String>,
    pub listener_paths: HashMap<String, String>,
    pub remote_rule_sets: Vec<RemoteRuleSetSpec>,
    pub notices: Vec<String>,
}

/// Parses, strictly validates, translates to Concord `RawConfig` + YAML, and runs
/// Concord's full dry-run gate (`load_raw` + zero-quarantine + zero-skipped-listener +
/// zero-warning + `build_outbound` + `server::build` + `tsnet` availability gate).
pub fn translate_and_validate(
    json_text: &str,
    base_dir: &Path,
) -> Result<TranslatedConfig, Vec<Diagnostic>> {
    translate_and_validate_with_mode(json_text, base_dir, TranslateMode::Check)
}

/// Same as [`translate_and_validate`], selecting offline `Check` vs runtime `Run` translation mode
/// (affecting how `type: "remote"` rule-sets are materialized in Concord `rule-providers`).
pub fn translate_and_validate_with_mode(
    json_text: &str,
    base_dir: &Path,
    mode: TranslateMode,
) -> Result<TranslatedConfig, Vec<Diagnostic>> {
    translate_internal(json_text, base_dir, mode, true)
}

/// Translates and runs Concord `load_raw` + outbound/server dry-run WITHOUT enforcing the runtime
/// `libconcord_tsnet.so` availability gate (for unit-testing Tailscale schema translation).
pub fn translate_and_validate_without_tsnet_gate(
    json_text: &str,
    base_dir: &Path,
) -> Result<TranslatedConfig, Vec<Diagnostic>> {
    translate_internal(json_text, base_dir, TranslateMode::Check, false)
}

fn translate_internal(
    json_text: &str,
    base_dir: &Path,
    mode: TranslateMode,
    enforce_tsnet_gate: bool,
) -> Result<TranslatedConfig, Vec<Diagnostic>> {
    let root_value: Value = serde_json::from_str(json_text).map_err(|err| {
        vec![Diagnostic::new(
            "$",
            ErrorCode::SyntaxError,
            format!(
                "invalid JSON syntax at line {}, column {}: {err}",
                err.line(),
                err.column()
            ),
        )]
    })?;

    let Some(root_map) = root_value.as_object() else {
        return Err(vec![Diagnostic::new(
            "$",
            ErrorCode::InvalidValue,
            "top-level configuration must be a JSON object",
        )]);
    };

    let mut diags = Diagnostics::new();
    let mut cur = ObjectCursor::new(root_map, "$");

    // Explicitly rejected top-level sing-box sections in v0.2
    cur.reject_unsupported(
        "ntp",
        "top-level ntp section is not supported in v0.2",
        &mut diags,
    );
    cur.reject_unsupported(
        "certificate",
        "top-level certificate section is not supported in v0.2",
        &mut diags,
    );
    cur.reject_unsupported(
        "services",
        "top-level services section is not supported in v0.2",
        &mut diags,
    );

    // 1. log
    let log_cfg = if let Some(log_cur) = cur.opt_object("log", &mut diags) {
        parse_log(log_cur, &mut diags)
    } else {
        LogRuntimeConfig::default()
    };

    // 2. outbounds (required, non-empty) + endpoints (optional, v0.2)
    // Parsed before inbounds so server inbounds (REALITY/ShadowTLS handshake detour) can validate outbound tags.
    let endpoints_arr = cur.opt_array("endpoints", &mut diags);
    let outbounds_res = match cur.take_raw("outbounds") {
        None | Some(Value::Null) => {
            diags.push(
                "$.outbounds",
                ErrorCode::MissingRequiredField,
                "missing required top-level \"outbounds\" array",
            );
            outbounds::OutboundsTranslation::default()
        }
        Some(Value::Array(arr)) => parse_outbounds_and_endpoints(
            arr,
            endpoints_arr.map(Vec::as_slice),
            base_dir,
            &mut diags,
        ),
        Some(_) => {
            diags.push(
                "$.outbounds",
                ErrorCode::InvalidValue,
                "top-level \"outbounds\" must be an array",
            );
            outbounds::OutboundsTranslation::default()
        }
    };

    // 3. inbounds (local + 10 server protocol inbounds)
    let inbounds_res = if let Some(arr) = cur.opt_array("inbounds", &mut diags) {
        parse_inbounds(arr, &outbounds_res.registry, base_dir, &mut diags)
    } else {
        inbounds::InboundsTranslation::default()
    };

    // 4. route (parsed before dns so dns can validate rule_set tags & route.default_domain_resolver)
    let route_res = if let Some(route_cur) = cur.opt_object("route", &mut diags) {
        parse_route(
            route_cur,
            &outbounds_res.registry,
            &inbounds_res.tags,
            &inbounds_res.tag_rewrites,
            base_dir,
            mode,
            &mut diags,
        )
    } else {
        let mut r = route::RouteTranslation::default();
        if let Some(first) = &outbounds_res.registry.first_tag
            && let Some(cname) = outbounds_res.registry.resolve_target(first)
        {
            r.rules.push(format!("MATCH,{cname}"));
            if let Some(notice) = route::openvpn_direct_default_notice(&outbounds_res.registry) {
                r.notices.push(notice);
            }
        }
        r
    };

    // 5. dns
    let dns_cur = cur.opt_object("dns", &mut diags);
    let dns_res = parse_dns(
        dns_cur,
        &outbounds_res.registry,
        &route_res.rule_set_tags,
        route_res.default_domain_resolver.as_ref(),
        &outbounds_res.domain_resolvers,
        &mut diags,
    );

    // 6. experimental
    let exp_res = if let Some(exp_cur) = cur.opt_object("experimental", &mut diags) {
        parse_experimental(exp_cur, &mut diags)
    } else {
        experimental::ExperimentalTranslation::default()
    };

    cur.finish(&mut diags);

    // Check sniff_override_destination compatibility between inbounds and route
    let sniff_enabled = inbounds_res.sniff_enabled || route_res.sniff_enabled;
    let sniff_override = match (
        inbounds_res.sniff_override_destination,
        route_res.sniff_override_destination,
    ) {
        (Some(a), Some(b)) if a != b => {
            diags.push(
                "$.route.rules",
                ErrorCode::Conflict,
                "conflicting sniff override_destination between inbounds and route sniff action",
            );
            Some(a)
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if !diags.is_empty() {
        return Err(diags.into_vec());
    }

    // Build Concord RawConfig
    let mut raw = RawConfig::default();
    raw.general
        .insert("mode".into(), Value::String("rule".into()));
    raw.general
        .insert("log-level".into(), Value::String(log_cfg.level.clone()));

    let listener_paths = inbounds_res.listener_paths;
    if !inbounds_res.listeners.is_empty() {
        raw.general.insert(
            "listeners".into(),
            Value::Array(
                inbounds_res
                    .listeners
                    .into_iter()
                    .map(Value::Object)
                    .collect(),
            ),
        );
    }

    if let Some(iface) = &route_res.default_interface {
        raw.general
            .insert("interface-name".into(), Value::String(iface.clone()));
    }
    if let Some(mark) = route_res.default_mark {
        raw.general
            .insert("routing-mark".into(), Value::Number(mark.into()));
    }
    if let Some(fp) = route_res.find_process {
        raw.general.insert(
            "find-process-mode".into(),
            Value::String(if fp { "strict" } else { "off" }.into()),
        );
    }

    apply_experimental(&exp_res, &mut raw.general, &mut raw.profile);

    // Mesh (Tailscale endpoint)
    if let Some(ts_map) = outbounds_res.mesh_tailscale {
        raw.mesh.insert("tailscale".into(), Value::Object(ts_map));
    }

    // Proxies & proxy-groups
    let mut proxies = outbounds_res.proxies;
    let mut outbound_paths = outbounds_res.registry.concord_to_path;
    if route_res.need_synthetic_dns_proxy {
        let mut dns_proxy = Map::new();
        dns_proxy.insert(
            "name".into(),
            Value::String(SYNTHETIC_DNS_PROXY_NAME.into()),
        );
        dns_proxy.insert("type".into(), Value::String("dns".into()));
        proxies.push(dns_proxy);
        outbound_paths.insert(
            SYNTHETIC_DNS_PROXY_NAME.to_owned(),
            "$.route.rules".to_owned(),
        );
    }
    raw.proxies = proxies;
    raw.proxy_groups = outbounds_res.proxy_groups;
    raw.rule_providers = route_res.rule_providers;
    raw.rules = route_res.rules.iter().map(String::as_str).collect();

    // DNS
    if let Some(dns_map) = dns_res.map {
        raw.dns = concord_config::keys::overlay(&concord_config::keys::dns_defaults(), dns_map);
    } else {
        raw.dns.insert("enable".into(), Value::Bool(false));
    }

    // TUN
    if let Some(mut tun_map) = inbounds_res.tun {
        let auto_detect = route_res.auto_detect_interface.unwrap_or(false);
        tun_map.insert("auto-detect-interface".into(), Value::Bool(auto_detect));
        if route_res.need_tun_dns_hijack {
            tun_map.insert(
                "dns-hijack".into(),
                Value::Array(vec![Value::String("any:53".into())]),
            );
        } else {
            tun_map.insert("dns-hijack".into(), Value::Array(Vec::new()));
        }
        raw.tun = concord_config::keys::overlay(&concord_config::keys::tun_defaults(), tun_map);
    } else {
        raw.tun.insert("enable".into(), Value::Bool(false));
        raw.tun.insert("auto-route".into(), Value::Bool(false));
        raw.tun
            .insert("auto-detect-interface".into(), Value::Bool(false));
    }

    // Sniffer
    if sniff_enabled {
        raw.sniffer.insert("enable".into(), Value::Bool(true));
        raw.sniffer.insert(
            "override-destination".into(),
            Value::Bool(sniff_override.unwrap_or(false)),
        );
        let mut sniff_map = Map::new();
        sniff_map.insert("HTTP".into(), Value::Object(Map::new()));
        sniff_map.insert("TLS".into(), Value::Object(Map::new()));
        sniff_map.insert("QUIC".into(), Value::Object(Map::new()));
        raw.sniffer.insert("sniff".into(), Value::Object(sniff_map));
    } else {
        raw.sniffer.insert("enable".into(), Value::Bool(false));
        raw.sniffer
            .insert("override-destination".into(), Value::Bool(false));
    }

    // Emit canonical Concord YAML (round-trip safe for Concord Engine apply)
    let yaml = concord_config::raw_to_yaml(&raw);

    // Dry-Run Engine Gate (runs in BOTH `check` and `run`):
    // 1. Parse back through Concord's YAML loader to verify exact runtime fidelity
    let reparsed = concord_config::parse_raw_str(&yaml).map_err(|err| {
        vec![Diagnostic::new(
            "$",
            ErrorCode::EngineUnsupported,
            format!("Concord raw YAML validation failed: {err}"),
        )]
    })?;

    let options = LoadOptions {
        capabilities: Capabilities::full(),
        platform: Platform::TARGET,
        ..LoadOptions::default()
    };

    let profile = concord_config::load_raw(reparsed, &options).map_err(|err| {
        vec![Diagnostic::new(
            "$",
            ErrorCode::EngineUnsupported,
            format!("Concord profile validation failed: {err}"),
        )]
    })?;

    let mut engine_diags = Diagnostics::new();
    let mut notices = Vec::new();
    notices.extend(inbounds_res.notices);
    notices.extend(outbounds_res.notices);
    notices.extend(route_res.notices);

    // 2. Zero-quarantine gate
    for q in &profile.quarantined {
        let path = outbound_paths
            .get(&q.name)
            .cloned()
            .unwrap_or_else(|| "$.outbounds".to_owned());
        engine_diags.push(
            path,
            ErrorCode::EngineUnsupported,
            format!(
                "outbound \"{}\" rejected by Concord engine: {}",
                q.name, q.reason
            ),
        );
    }

    // 3. Zero-skipped-listener gate (NEW v0.2)
    for skipped in &profile.inbounds.skipped {
        let (name, path) = match skipped {
            SkippedListener::Named(n) => (
                n.clone(),
                listener_paths
                    .get(n)
                    .cloned()
                    .unwrap_or_else(|| "$.inbounds".to_owned()),
            ),
            SkippedListener::Default(k) => ((*k).to_owned(), "$.inbounds".to_owned()),
        };
        engine_diags.push(
            path,
            ErrorCode::EngineUnsupported,
            format!("inbound listener \"{name}\" was skipped by Concord engine"),
        );
    }

    // 4. Reject any Warning-level notice from Concord (zero-silent-ignore invariant)
    for w in profile.warnings() {
        if w.level() == Level::Warning {
            let path = w
                .subject()
                .and_then(|s| {
                    outbound_paths
                        .get(&s.name)
                        .or_else(|| listener_paths.get(&s.name))
                })
                .cloned()
                .unwrap_or_else(|| format!("$ (concord:{})", w.path()));
            engine_diags.push(
                path,
                ErrorCode::EngineUnsupported,
                format!("Concord warning [{}]: {}", w.code(), w.message()),
            );
        } else {
            notices.push(format!("[{}] {}: {}", w.code(), w.path(), w.message()));
        }
    }

    if !engine_diags.is_empty() {
        return Err(engine_diags.into_vec());
    }

    // 5. Dry-run `concord_proxy::build_outbound` and `concord_proxy::server::build`
    dry_run_build_outbounds_and_servers(
        &profile,
        base_dir,
        &outbound_paths,
        &listener_paths,
        &mut engine_diags,
    );
    if !engine_diags.is_empty() {
        return Err(engine_diags.into_vec());
    }

    // 6. Explicit `concord-tsnet` availability gate (never silent!)
    if enforce_tsnet_gate && profile.mesh.tailscale.is_some() && !is_tsnet_available() {
        let ts_path = outbounds_res
            .tailscale_endpoint_path
            .unwrap_or_else(|| "$.endpoints".to_owned());
        return Err(vec![Diagnostic::new(
            ts_path,
            ErrorCode::EngineUnsupported,
            "tailscale endpoint requires libconcord_tsnet.so (Go tsnet runtime), which is unavailable in this build/environment",
        )]);
    }

    Ok(TranslatedConfig {
        raw,
        yaml,
        profile,
        log: log_cfg,
        outbound_paths,
        listener_paths,
        remote_rule_sets: route_res.remote_rule_sets,
        notices,
    })
}

/// Checks whether the `libconcord_tsnet.so` Go tsnet shared library is loadable in this build/environment.
pub fn is_tsnet_available() -> bool {
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        false
    }
    #[cfg(not(all(target_os = "linux", target_env = "musl")))]
    {
        concord_tsnet::Library::get().is_ok()
    }
}

fn dry_run_build_outbounds_and_servers(
    profile: &Profile,
    base_dir: &Path,
    outbound_paths: &HashMap<String, String>,
    listener_paths: &HashMap<String, String>,
    diags: &mut Diagnostics,
) {
    let mut run_with_handle = |handle: Handle| {
        let stop = CancellationToken::new();
        let tracker = TaskTracker::new();
        let tasks = Tasks::new(tracker.clone(), stop.clone(), handle);
        let trust = Arc::new(TrustStore::new(&[], Vec::new()));
        let resolved_home =
            std::path::absolute(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
        let home = Arc::new(HomeDir::new(resolved_home));
        let ctx =
            BuildCtx::new(TrustStore::new(&[], Vec::new()), tasks.clone()).with_home(home.clone());

        for proxy in &profile.proxies {
            if let Err(err) = concord_proxy::build_outbound(proxy, &ctx) {
                let base_path = outbound_paths
                    .get(&proxy.name)
                    .cloned()
                    .unwrap_or_else(|| "$.outbounds".to_owned());
                // P1-3: never forward engine text for openvpn — it can quote
                // CA/cert/key/static-key material. Generic message + path only.
                let msg = if matches!(proxy.kind, concord_config::ProxyKind::OpenVpn(_)) {
                    "openvpn outbound failed engine validation; check ca/certificate/key/tls_auth/tls_crypt/tls_crypt_v2 material and cipher/auth settings"
                        .to_owned()
                } else {
                    err.to_string()
                };
                let (path, code) = if msg.starts_with("VLESS encryption:") {
                    (
                        format!("{base_path}.encryption"),
                        if err.is_unsupported() {
                            ErrorCode::EngineUnsupported
                        } else {
                            ErrorCode::InvalidValue
                        },
                    )
                } else if err.is_unsupported() {
                    (base_path, ErrorCode::EngineUnsupported)
                } else {
                    (base_path, ErrorCode::InvalidValue)
                };
                diags.push(path, code, msg);
            }
        }

        // Dry-run `concord_proxy::server::build` on every protocol server listener
        let installed = Carried::default();
        let mut carried = Carried::default();
        let clock = Arc::new(ClockOffset::default());

        for listener in &profile.inbounds.listeners {
            let keep = Keep::Named(Arc::from(listener.name.as_str()));
            let mut env = ServerEnv {
                home: &home,
                tasks: &tasks,
                keep: &keep,
                installed: &installed,
                carried: &mut carried,
                clock: &clock,
                resolver: None,
                trust: Some(&trust),
            };
            if let Err(err) = concord_proxy::server::build(&listener.kind, &mut env) {
                let base_path = listener_paths
                    .get(&listener.name)
                    .cloned()
                    .unwrap_or_else(|| "$.inbounds".to_owned());
                diags.push(
                    base_path,
                    ErrorCode::InvalidValue,
                    format!("server listener \"{}\" build failed: {err}", listener.name),
                );
            }
        }

        stop.cancel();
        tracker.close();
    };

    if let Ok(handle) = Handle::try_current() {
        run_with_handle(handle);
    } else {
        match RuntimeBuilder::new_current_thread().enable_all().build() {
            Ok(rt) => {
                let handle = rt.handle().clone();
                let _guard = rt.enter();
                run_with_handle(handle);
            }
            Err(err) => {
                diags.push(
                    "$",
                    ErrorCode::EngineUnsupported,
                    format!("failed to create dry-run validation runtime: {err}"),
                );
            }
        }
    }
}

/// Formats strict RFC 8259 JSON with 2-space indentation and a single trailing newline,
/// preserving object key order.
pub fn format_json(input: &str) -> Result<String, Diagnostic> {
    let value: Value = serde_json::from_str(input).map_err(|err| {
        Diagnostic::new(
            "$",
            ErrorCode::SyntaxError,
            format!(
                "invalid JSON syntax at line {}, column {}: {err}",
                err.line(),
                err.column()
            ),
        )
    })?;
    let mut formatted = serde_json::to_string_pretty(&value).map_err(|err| {
        Diagnostic::new(
            "$",
            ErrorCode::SyntaxError,
            format!("failed to serialize JSON: {err}"),
        )
    })?;
    formatted.push('\n');
    Ok(formatted)
}
