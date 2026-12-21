use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::xhttp::Range;
use concord_common::{BoxStream, Tasks};
use concord_config::ProxyKind;
use concord_config::listener::ListenerKind;
use concord_config::proxy::{Transport, XhttpOpts};
use concord_transport::server::{HttpCarriers, OnStream, accept};
use concord_transport::{DialFn, DialScope, XhttpClient, XhttpOptions, XhttpServer};
use serde_json::{Value, json};
use singbox_config::diag::ErrorCode;
use singbox_config::translate_and_validate;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

fn test_tasks() -> Tasks {
    Tasks::current(TaskTracker::new(), CancellationToken::new())
}

fn check_ok_in(val: Value, dir: &Path) -> singbox_config::TranslatedConfig {
    let text = serde_json::to_string_pretty(&val).unwrap();
    match translate_and_validate(&text, dir) {
        Ok(t) => t,
        Err(errs) => panic!(
            "expected Ok, got errors:\n{}",
            errs.iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        ),
    }
}

fn check_ok(val: Value) -> singbox_config::TranslatedConfig {
    check_ok_in(val, Path::new("."))
}

fn check_err_in(val: Value, dir: &Path, expected_path: &str, expected_code: ErrorCode) {
    let text = serde_json::to_string_pretty(&val).unwrap();
    let errs = match translate_and_validate(&text, dir) {
        Ok(_) => panic!("expected error ({expected_code} at {expected_path}), got Ok"),
        Err(e) => e,
    };
    assert!(
        errs.iter()
            .any(|d| d.path == expected_path && d.code == expected_code),
        "expected {expected_code} at {expected_path}, got:\n{}",
        errs.iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn check_err(val: Value, expected_path: &str, expected_code: ErrorCode) {
    check_err_in(val, Path::new("."), expected_path, expected_code);
}

fn generate_test_cert_files(dir: &Path) -> (String, String) {
    let certified = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
        "test.example.com".to_owned(),
    ])
    .unwrap();
    std::fs::write(dir.join("cert.pem"), certified.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), certified.signing_key.serialize_pem()).unwrap();
    ("cert.pem".to_owned(), "key.pem".to_owned())
}

fn extract_outbound_xhttp<'a>(
    translated: &'a singbox_config::TranslatedConfig,
    tag: &str,
) -> &'a XhttpOpts {
    let proxy = translated
        .profile
        .proxies
        .iter()
        .find(|p| p.name == tag)
        .unwrap_or_else(|| panic!("proxy \"{tag}\" not found"));
    let transport = match &proxy.kind {
        ProxyKind::Vless(v) => &v.transport,
        ProxyKind::Vmess(v) => &v.transport,
        ProxyKind::Trojan(t) => &t.transport,
        other => panic!("unexpected proxy kind for \"{tag}\": {other:?}"),
    };
    match transport {
        Transport::Xhttp(x) => x,
        other => panic!("expected Xhttp transport for \"{tag}\", got {other:?}"),
    }
}

fn extract_inbound_xhttp(
    translated: &singbox_config::TranslatedConfig,
    tag: &str,
) -> concord_common::xhttp::XhttpServerOptions {
    let listener = translated
        .profile
        .inbounds
        .listeners
        .iter()
        .find(|l| l.name == tag)
        .unwrap_or_else(|| panic!("listener \"{tag}\" not found"));
    let ListenerKind::Vless(v) = &listener.kind else {
        panic!("expected Vless listener for \"{tag}\"");
    };
    v.carriers
        .xhttp
        .clone()
        .expect("expected xhttp config on vless listener")
}

fn xhttp_opts_to_client_options(opts: &XhttpOpts, http1: bool) -> XhttpOptions {
    XhttpOptions {
        host: if opts.host.is_empty() {
            "localhost".to_owned()
        } else {
            opts.host.clone()
        },
        path: opts.path.clone(),
        mode: opts.mode.clone(),
        headers: opts
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        no_grpc_header: opts.no_grpc_header,
        x_padding_bytes: opts.x_padding_bytes.clone(),
        x_padding_obfs_mode: opts.x_padding_obfs_mode,
        x_padding_key: opts.x_padding_key.clone(),
        x_padding_header: opts.x_padding_header.clone(),
        x_padding_placement: opts.x_padding_placement.clone(),
        x_padding_method: opts.x_padding_method.clone(),
        uplink_http_method: opts.uplink_http_method.clone(),
        session_placement: opts.session_placement.clone(),
        session_key: opts.session_key.clone(),
        session_table: opts.session_table.clone(),
        session_length: opts.session_length.clone(),
        seq_placement: opts.seq_placement.clone(),
        seq_key: opts.seq_key.clone(),
        uplink_data_placement: opts.uplink_data_placement.clone(),
        uplink_data_key: opts.uplink_data_key.clone(),
        uplink_chunk_size: opts.uplink_chunk_size.clone(),
        sc_max_each_post_bytes: opts.sc_max_each_post_bytes.clone(),
        sc_min_posts_interval_ms: opts.sc_min_posts_interval_ms.clone(),
        reuse: None,
        keep_alive_period: 0,
        http1,
        has_reality: false,
    }
}

// =========================================================================
// V021-T1: Top-level snake_case fields (inbound + outbound)
// =========================================================================

#[test]
fn v021_t1_top_level_snake_case_inbound_and_outbound() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());

    let translated = check_ok_in(
        json!({
            "inbounds": [
                {
                    "type": "vless",
                    "tag": "in-vless-range",
                    "listen": "127.0.0.1",
                    "listen_port": 14431,
                    "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555"}],
                    "tls": {
                        "enabled": true,
                        "certificate_path": cert_rel,
                        "key_path": key_rel
                    },
                    "transport": {
                        "type": "xhttp",
                        "mode": "auto",
                        "path": "/xh-in",
                        "x_padding_bytes": "100-1000",
                        "sc_max_each_post_bytes": 1000000,
                        "sc_min_posts_interval_ms": 30
                    }
                },
                {
                    "type": "vless",
                    "tag": "in-vless-fixed",
                    "listen": "127.0.0.1",
                    "listen_port": 14432,
                    "users": [{"name": "u2", "uuid": "11111111-2222-3333-4444-555555555555"}],
                    "tls": {
                        "enabled": true,
                        "certificate_path": cert_rel,
                        "key_path": key_rel
                    },
                    "transport": {
                        "type": "xhttp",
                        "mode": "packet-up",
                        "path": "/xh-in-2",
                        "x_padding_bytes": 256,
                        "sc_max_each_post_bytes": "500000-1000000",
                        "sc_min_posts_interval_ms": "10-50"
                    }
                }
            ],
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "out-vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["h2"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "packet-up",
                        "path": "/xh",
                        "x_padding_bytes": "100-1000",
                        "sc_max_each_post_bytes": 1000000,
                        "sc_min_posts_interval_ms": 30
                    }
                },
                {
                    "type": "vmess",
                    "tag": "out-vmess",
                    "server": "198.51.100.11",
                    "server_port": 443,
                    "uuid": "22222222-3333-4444-5555-666666666666",
                    "security": "auto",
                    "alter_id": 0,
                    "tls": {"enabled": true, "server_name": "vm.example.com", "alpn": ["h2"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "packet-up",
                        "path": "/vm",
                        "x_padding_bytes": 256,
                        "sc_max_each_post_bytes": "500000-1000000",
                        "sc_min_posts_interval_ms": "10-50"
                    }
                },
                {
                    "type": "trojan",
                    "tag": "out-trojan",
                    "server": "198.51.100.12",
                    "server_port": 443,
                    "password": "secret-password",
                    "tls": {"enabled": true, "server_name": "tj.example.com", "alpn": ["h2"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "auto",
                        "path": "/tj",
                        "x_padding_bytes": "120-240",
                        "sc_max_each_post_bytes": 262144,
                        "sc_min_posts_interval_ms": 15
                    }
                },
                {"type": "direct", "tag": "direct"}
            ]
        }),
        dir.path(),
    );

    let out_vless = extract_outbound_xhttp(&translated, "out-vless");
    assert_eq!(out_vless.x_padding_bytes, "100-1000");
    assert_eq!(out_vless.sc_max_each_post_bytes, "1000000");
    assert_eq!(out_vless.sc_min_posts_interval_ms, "30");

    let out_vmess = extract_outbound_xhttp(&translated, "out-vmess");
    assert_eq!(out_vmess.x_padding_bytes, "256");
    assert_eq!(out_vmess.sc_max_each_post_bytes, "500000-1000000");
    assert_eq!(out_vmess.sc_min_posts_interval_ms, "10-50");

    let out_trojan = extract_outbound_xhttp(&translated, "out-trojan");
    assert_eq!(out_trojan.x_padding_bytes, "120-240");
    assert_eq!(out_trojan.sc_max_each_post_bytes, "262144");
    assert_eq!(out_trojan.sc_min_posts_interval_ms, "15");

    let in_range = extract_inbound_xhttp(&translated, "in-vless-range");
    assert_eq!(in_range.x_padding_bytes, Range::new(100, 1000));
    assert_eq!(*in_range.sc_max_each_post_bytes, Range::fixed(1_000_000));

    let in_fixed = extract_inbound_xhttp(&translated, "in-vless-fixed");
    assert_eq!(in_fixed.x_padding_bytes, Range::fixed(256));
    assert_eq!(
        *in_fixed.sc_max_each_post_bytes,
        Range::new(500_000, 1_000_000)
    );

    // Server inbound sc_min_posts_interval_ms produces informational notices, never errors/warnings
    assert!(
        translated.notices.iter().any(
            |n| n.contains("$.inbounds[0].transport") && n.contains("sc_min_posts_interval_ms")
        ),
        "expected server sc_min_posts_interval_ms notice for inbounds[0], got: {:?}",
        translated.notices
    );
    assert!(
        translated.notices.iter().any(
            |n| n.contains("$.inbounds[1].transport") && n.contains("sc_min_posts_interval_ms")
        ),
        "expected server sc_min_posts_interval_ms notice for inbounds[1], got: {:?}",
        translated.notices
    );
}

// =========================================================================
// V021-T2: extra camelCase wrapper (inbound + outbound)
// =========================================================================

#[test]
fn v021_t2_extra_camelcase_wrapper_inbound_and_outbound() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());

    let extra_translated = check_ok_in(
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "in-vless",
                "listen": "127.0.0.1",
                "listen_port": 14433,
                "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": {
                    "type": "xhttp",
                    "mode": "packet-up",
                    "path": "/xh",
                    "extra": {
                        "xPaddingBytes": "120-240",
                        "scMaxEachPostBytes": 262144,
                        "scMinPostsIntervalMs": "15-35"
                    }
                }
            }],
            "outbounds": [{
                "type": "vless",
                "tag": "out-vless",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["h2"]},
                "transport": {
                    "type": "xhttp",
                    "mode": "packet-up",
                    "path": "/xh",
                    "extra": {
                        "xPaddingBytes": "120-240",
                        "scMaxEachPostBytes": 262144,
                        "scMinPostsIntervalMs": "15-35"
                    }
                }
            }]
        }),
        dir.path(),
    );

    let snake_translated = check_ok_in(
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "in-vless",
                "listen": "127.0.0.1",
                "listen_port": 14433,
                "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": {
                    "type": "xhttp",
                    "mode": "packet-up",
                    "path": "/xh",
                    "x_padding_bytes": "120-240",
                    "sc_max_each_post_bytes": 262144,
                    "sc_min_posts_interval_ms": "15-35"
                }
            }],
            "outbounds": [{
                "type": "vless",
                "tag": "out-vless",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["h2"]},
                "transport": {
                    "type": "xhttp",
                    "mode": "packet-up",
                    "path": "/xh",
                    "x_padding_bytes": "120-240",
                    "sc_max_each_post_bytes": 262144,
                    "sc_min_posts_interval_ms": "15-35"
                }
            }]
        }),
        dir.path(),
    );

    assert_eq!(
        extract_outbound_xhttp(&extra_translated, "out-vless"),
        extract_outbound_xhttp(&snake_translated, "out-vless")
    );
    assert_eq!(
        extract_inbound_xhttp(&extra_translated, "in-vless"),
        extract_inbound_xhttp(&snake_translated, "in-vless")
    );
    assert!(
        extra_translated
            .notices
            .iter()
            .any(|n| n.contains("sc_min_posts_interval_ms")),
        "expected informational notice for extra.scMinPostsIntervalMs on server inbound"
    );
}

// =========================================================================
// V021-T3: Dual-form equivalence, conflict, defaults, invalid JSONPaths,
//          and non-VLESS server inbound XHTTP guard
// =========================================================================

#[test]
fn v021_t3_equivalence_conflict_defaults_and_invalid_jsonpaths() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());

    // 1. Dual-form equivalence (normalized equality -> PASS)
    let eq_cfg = check_ok_in(
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "in-eq",
                "listen": "127.0.0.1",
                "listen_port": 14434,
                "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": {
                    "type": "xhttp",
                    "x_padding_bytes": "100-200",
                    "sc_max_each_post_bytes": 1000000,
                    "sc_min_posts_interval_ms": 30,
                    "extra": {
                        "xPaddingBytes": " 100 - 200 ",
                        "scMaxEachPostBytes": "1000000",
                        "scMinPostsIntervalMs": "30-30"
                    }
                }
            }],
            "outbounds": [{
                "type": "vless",
                "tag": "out-eq",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": true, "server_name": "xh.example.com"},
                "transport": {
                    "type": "xhttp",
                    "x_padding_bytes": "100-200",
                    "sc_max_each_post_bytes": 1000000,
                    "sc_min_posts_interval_ms": "0-30",
                    "extra": {
                        "xPaddingBytes": " 100 - 200 ",
                        "scMaxEachPostBytes": "1000000",
                        "scMinPostsIntervalMs": "0 - 30"
                    }
                }
            }]
        }),
        dir.path(),
    );
    let out_eq = extract_outbound_xhttp(&eq_cfg, "out-eq");
    assert_eq!(out_eq.x_padding_bytes, "100-200");
    assert_eq!(out_eq.sc_max_each_post_bytes, "1000000");
    assert_eq!(out_eq.sc_min_posts_interval_ms, "0-30");

    // 2. Dual-form conflict -> ErrorCode::Conflict at $.{outbounds,inbounds}[0].transport.extra.<camel>
    for (snake, camel, top_val, extra_val) in [
        (
            "x_padding_bytes",
            "xPaddingBytes",
            json!("100-200"),
            json!("300-400"),
        ),
        (
            "sc_max_each_post_bytes",
            "scMaxEachPostBytes",
            json!(100000),
            json!(200000),
        ),
        (
            "sc_min_posts_interval_ms",
            "scMinPostsIntervalMs",
            json!(20),
            json!(40),
        ),
    ] {
        // Outbound conflict
        let mut tr = serde_json::Map::new();
        tr.insert("type".into(), json!("xhttp"));
        tr.insert(snake.into(), top_val.clone());
        let mut ex = serde_json::Map::new();
        ex.insert(camel.into(), extra_val.clone());
        tr.insert("extra".into(), Value::Object(ex));
        check_err(
            json!({
                "outbounds": [{
                    "type": "vless",
                    "tag": "out-c",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "xh.example.com"},
                    "transport": Value::Object(tr.clone())
                }]
            }),
            &format!("$.outbounds[0].transport.extra.{camel}"),
            ErrorCode::Conflict,
        );

        // Inbound conflict
        check_err_in(
            json!({
                "inbounds": [{
                    "type": "vless",
                    "tag": "in-c",
                    "listen": "127.0.0.1",
                    "listen_port": 14435,
                    "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                    "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                    "transport": Value::Object(tr)
                }]
            }),
            dir.path(),
            &format!("$.inbounds[0].transport.extra.{camel}"),
            ErrorCode::Conflict,
        );
    }

    // 3. Absent / null / empty string -> Concord defaults preserved
    let defaults_cfg = check_ok_in(
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "in-def",
                "listen": "127.0.0.1",
                "listen_port": 14436,
                "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": {
                    "type": "xhttp",
                    "x_padding_bytes": null,
                    "sc_max_each_post_bytes": "",
                    "sc_min_posts_interval_ms": "   "
                }
            }],
            "outbounds": [{
                "type": "vless",
                "tag": "out-def",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": true, "server_name": "xh.example.com"},
                "transport": {
                    "type": "xhttp",
                    "x_padding_bytes": "",
                    "sc_max_each_post_bytes": null,
                    "sc_min_posts_interval_ms": "  "
                }
            }]
        }),
        dir.path(),
    );
    let out_def = extract_outbound_xhttp(&defaults_cfg, "out-def");
    assert!(out_def.x_padding_bytes.is_empty());
    assert!(out_def.sc_max_each_post_bytes.is_empty());
    assert!(out_def.sc_min_posts_interval_ms.is_empty());
    let in_def = extract_inbound_xhttp(&defaults_cfg, "in-def");
    assert_eq!(in_def.x_padding_bytes, Range::new(100, 1000));
    assert_eq!(*in_def.sc_max_each_post_bytes, Range::fixed(1_000_000));
    assert!(
        !defaults_cfg
            .notices
            .iter()
            .any(|n| n.contains("sc_min_posts_interval_ms")),
        "absent/empty sc_min_posts_interval_ms should not emit a notice"
    );

    // Client x_padding_bytes: 0 is valid (disables client padding); server x_padding_bytes: "0-100" is valid
    let edge_ok = check_ok_in(
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "in-edge",
                "listen": "127.0.0.1",
                "listen_port": 14437,
                "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": {
                    "type": "xhttp",
                    "x_padding_bytes": "0-100"
                }
            }],
            "outbounds": [{
                "type": "vless",
                "tag": "out-edge",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": true, "server_name": "xh.example.com"},
                "transport": {
                    "type": "xhttp",
                    "x_padding_bytes": 0
                }
            }]
        }),
        dir.path(),
    );
    assert_eq!(
        extract_outbound_xhttp(&edge_ok, "out-edge").x_padding_bytes,
        "0"
    );
    assert_eq!(
        extract_inbound_xhttp(&edge_ok, "in-edge").x_padding_bytes,
        Range::new(0, 100)
    );

    // 4. All invalid-value rows from SPEC §3.4
    let make_outbound = |tr: Value| {
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": true, "server_name": "xh.example.com"},
                "transport": tr
            }]
        })
    };
    let make_inbound = |tr: Value| {
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "in1",
                "listen": "127.0.0.1",
                "listen_port": 14438,
                "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": tr
            }]
        })
    };

    // Outbound top-level x_padding_bytes invalid values
    for bad in [
        json!("1000-100"),
        json!(-1),
        json!("-10"),
        json!("10-"),
        json!("1-2-3"),
        json!("+100"),
        json!("abc"),
        json!(true),
        json!(12.5),
        json!(10.0),
        json!(2_000_000),
        json!(1_048_577),
    ] {
        check_err(
            make_outbound(json!({"type": "xhttp", "x_padding_bytes": bad})),
            "$.outbounds[0].transport.x_padding_bytes",
            ErrorCode::InvalidValue,
        );
    }

    // Inbound top-level x_padding_bytes invalid values (including 0 / "0" / "0-0")
    for bad in [
        json!(0),
        json!("0"),
        json!("0-0"),
        json!(2_000_000),
        json!("500-100"),
    ] {
        check_err_in(
            make_inbound(json!({"type": "xhttp", "x_padding_bytes": bad})),
            dir.path(),
            "$.inbounds[0].transport.x_padding_bytes",
            ErrorCode::InvalidValue,
        );
    }

    // Outbound sc_max_each_post_bytes invalid values (including 0 / "0" / "0-100")
    for bad in [
        json!(0),
        json!("0"),
        json!("0-100"),
        json!(-5),
        json!(2_147_483_648u64),
    ] {
        check_err(
            make_outbound(json!({"type": "xhttp", "sc_max_each_post_bytes": bad})),
            "$.outbounds[0].transport.sc_max_each_post_bytes",
            ErrorCode::InvalidValue,
        );
    }

    // Inbound sc_max_each_post_bytes invalid values
    for bad in [json!(0), json!("0-100"), json!("500-100")] {
        check_err_in(
            make_inbound(json!({"type": "xhttp", "sc_max_each_post_bytes": bad})),
            dir.path(),
            "$.inbounds[0].transport.sc_max_each_post_bytes",
            ErrorCode::InvalidValue,
        );
    }

    // Outbound sc_min_posts_interval_ms invalid values
    for bad in [
        json!(0),
        json!("0"),
        json!("0-0"),
        json!(-5),
        json!(2_147_483_648u64),
    ] {
        check_err(
            make_outbound(json!({"type": "xhttp", "sc_min_posts_interval_ms": bad})),
            "$.outbounds[0].transport.sc_min_posts_interval_ms",
            ErrorCode::InvalidValue,
        );
    }

    // Inbound sc_min_posts_interval_ms invalid values
    for bad in [json!("bad"), json!(0), json!("0-0")] {
        check_err_in(
            make_inbound(json!({"type": "xhttp", "sc_min_posts_interval_ms": bad})),
            dir.path(),
            "$.inbounds[0].transport.sc_min_posts_interval_ms",
            ErrorCode::InvalidValue,
        );
    }

    // Extra wrapper invalid values (exact JSONPath inside extra)
    check_err(
        make_outbound(json!({"type": "xhttp", "extra": {"xPaddingBytes": "500-100"}})),
        "$.outbounds[0].transport.extra.xPaddingBytes",
        ErrorCode::InvalidValue,
    );
    check_err_in(
        make_inbound(json!({"type": "xhttp", "extra": {"scMaxEachPostBytes": 0}})),
        dir.path(),
        "$.inbounds[0].transport.extra.scMaxEachPostBytes",
        ErrorCode::InvalidValue,
    );
    check_err_in(
        make_inbound(json!({"type": "xhttp", "extra": {"scMinPostsIntervalMs": "0"}})),
        dir.path(),
        "$.inbounds[0].transport.extra.scMinPostsIntervalMs",
        ErrorCode::InvalidValue,
    );

    // 5. Non-VLESS server inbound (vmess / trojan) with xhttp + snake_case fields
    //    must emit ONE clean engine_unsupported on transport.type (no unknown_field)
    for (kind, extra_fields) in [
        (
            "vmess",
            json!({"users": [{"uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0}]}),
        ),
        ("trojan", json!({"users": [{"password": "pw"}]})),
    ] {
        let mut obj = extra_fields.as_object().unwrap().clone();
        obj.insert("type".into(), json!(kind));
        obj.insert("tag".into(), json!("non-vless"));
        obj.insert("listen".into(), json!("127.0.0.1"));
        obj.insert("listen_port".into(), json!(14439));
        obj.insert(
            "tls".into(),
            json!({"enabled": true, "certificate_path": cert_rel, "key_path": key_rel}),
        );
        obj.insert(
            "transport".into(),
            json!({
                "type": "xhttp",
                "path": "/xh",
                "mode": "packet-up",
                "x_padding_bytes": "100-1000",
                "sc_max_each_post_bytes": 1000000,
                "sc_min_posts_interval_ms": 30
            }),
        );
        let text = serde_json::to_string_pretty(&json!({
            "inbounds": [Value::Object(obj)],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }))
        .unwrap();
        let errs = translate_and_validate(&text, dir.path()).err().unwrap();
        assert_eq!(
            errs.len(),
            1,
            "expected single engine_unsupported for {kind} xhttp inbound, got: {errs:?}"
        );
        assert_eq!(errs[0].path, "$.inbounds[0].transport.type");
        assert_eq!(errs[0].code, ErrorCode::EngineUnsupported);
    }
}

// =========================================================================
// Wire-Level HTTP/1.1 Test Helpers (for V021-T4, V021-T5, V021-T6)
// =========================================================================

async fn read_h1_head(stream: &mut (impl AsyncReadExt + Unpin)) -> Option<(String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let rest = raw[head_end..].to_vec();
    Some((head, rest))
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

async fn read_h1_response(stream: &mut (impl AsyncReadExt + Unpin)) -> (u16, String, Vec<u8>) {
    let (head, mut body) = read_h1_head(stream).await.expect("response head");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    if let Some(cl) = header_value(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        let mut buf = [0u8; 4096];
        while body.len() < cl {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(cl);
    }
    (status, head, body)
}

fn extract_referer_x_padding(head: &str) -> String {
    let referer = header_value(head, "referer")
        .unwrap_or_else(|| panic!("expected Referer header in request:\n{head}"));
    let (_, query) = referer
        .split_once('?')
        .unwrap_or_else(|| panic!("expected query in Referer: {referer}"));
    for pair in query.split('&') {
        if let Some(val) = pair.strip_prefix("x_padding=") {
            return val.to_owned();
        }
    }
    panic!("x_padding parameter not found in Referer: {referer}");
}

#[derive(Clone, Debug)]
struct RecordedPost {
    seq: u64,
    body: Vec<u8>,
    received_at: Instant,
}

fn spawn_packet_up_recorder(
    posts: Arc<Mutex<Vec<RecordedPost>>>,
    post_notify: Arc<Notify>,
) -> DialFn {
    Arc::new(move || {
        let posts = posts.clone();
        let post_notify = post_notify.clone();
        Box::pin(async move {
            let (client_io, mut server_io) = duplex(1 << 16);
            tokio::spawn(async move {
                let mut carry = Vec::new();
                loop {
                    // Read next HTTP/1.1 request head (reusing carry bytes from prior request if any)
                    let mut raw = std::mem::take(&mut carry);
                    let mut buf = [0u8; 4096];
                    let head_end = loop {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match server_io.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => raw.extend_from_slice(&buf[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                    let mut body_buf = raw[head_end..].to_vec();
                    let first_line = head.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");

                    if method == "GET" {
                        // Streaming download response kept open until client drops
                        let _ = server_io
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                        let mut drain = [0u8; 64];
                        let _ = server_io.read(&mut drain).await;
                        return;
                    }

                    if method == "POST" {
                        let cl = header_value(&head, "content-length")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        while body_buf.len() < cl {
                            match server_io.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => body_buf.extend_from_slice(&buf[..n]),
                            }
                        }
                        carry = body_buf.split_off(cl);
                        let path_only = target.split('?').next().unwrap_or(target);
                        let seq: u64 = path_only
                            .rsplit('/')
                            .next()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(u64::MAX);
                        let now = Instant::now();
                        posts.lock().unwrap().push(RecordedPost {
                            seq,
                            body: body_buf,
                            received_at: now,
                        });
                        post_notify.notify_waiters();
                        if server_io
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else {
                        return;
                    }
                }
            });
            Ok(Box::new(client_io) as BoxStream)
        })
    })
}

// =========================================================================
// V021-T4: Wire-level padding length in range (client + server)
// =========================================================================

#[tokio::test]
async fn v021_t4_wire_padding_length_in_range_client_and_server() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());

    // 1. Client outbound: range "120-240" and fixed 180
    let translated = check_ok_in(
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "srv-xhttp",
                "listen": "127.0.0.1",
                "listen_port": 14440,
                "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": {
                    "type": "xhttp",
                    "mode": "auto",
                    "path": "/xh",
                    "x_padding_bytes": "120-240"
                }
            }],
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "cli-range",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["http/1.1"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "stream-one",
                        "path": "/xh",
                        "x_padding_bytes": "120-240"
                    }
                },
                {
                    "type": "vless",
                    "tag": "cli-fixed",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["http/1.1"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "stream-one",
                        "path": "/xh",
                        "x_padding_bytes": 180
                    }
                }
            ]
        }),
        dir.path(),
    );

    let tasks = test_tasks();

    for (tag, min_len, max_len, trials) in [
        ("cli-range", 120usize, 240usize, 8usize),
        ("cli-fixed", 180usize, 180usize, 4usize),
    ] {
        let recorded_lengths = Arc::new(Mutex::new(Vec::<usize>::new()));
        let rec_clone = recorded_lengths.clone();
        let dial: DialFn = Arc::new(move || {
            let rec = rec_clone.clone();
            Box::pin(async move {
                let (client_io, mut server_io) = duplex(1 << 16);
                tokio::spawn(async move {
                    if let Some((head, _)) = read_h1_head(&mut server_io).await {
                        let pad = extract_referer_x_padding(&head);
                        rec.lock().unwrap().push(pad.len());
                        let _ = server_io
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
                Ok(Box::new(client_io) as BoxStream)
            })
        });

        let opts = xhttp_opts_to_client_options(extract_outbound_xhttp(&translated, tag), true);
        let client = XhttpClient::new(opts, dial, None, tasks.clone()).unwrap();
        for _ in 0..trials {
            let mut stream = client.dial(&DialScope::default()).await.unwrap();
            let _ = stream.write_all(b"hi").await;
            let _ = stream.shutdown().await;
            let mut sink = [0u8; 16];
            let _ = stream.read(&mut sink).await;
        }

        let lengths = recorded_lengths.lock().unwrap().clone();
        assert_eq!(
            lengths.len(),
            trials,
            "expected {trials} requests for {tag}"
        );
        for len in lengths {
            assert!(
                (min_len..=max_len).contains(&len),
                "{tag}: observed padding length {len} outside {min_len}..={max_len}"
            );
        }
    }

    // 2. Server inbound: valid padding (150B) -> 200 OK + response X-Padding in 120..=240;
    //    out-of-range (50B, 300B) -> 400 Bad Request ("invalid xpadding")
    let srv_opts = extract_inbound_xhttp(&translated, "srv-xhttp");
    let server = XhttpServer::new(srv_opts);
    let carriers = HttpCarriers {
        ws_path: None,
        grpc_service_name: None,
        xhttp: Some(server),
    };
    let on_stream: OnStream = Arc::new(|_stream, _auth| {});

    // Valid padding (150 bytes) via packet-up POST -> 200 OK with response X-Padding in 120..=240
    let valid_pad = "X".repeat(150);
    let valid_req = format!(
        "POST /xh/pad-session-1/0 HTTP/1.1\r\nHost: localhost\r\nReferer: https://localhost/xh/?x_padding={valid_pad}\r\nContent-Length: 4\r\n\r\ntest"
    );
    let (mut cli_ok, srv_ok) = duplex(1 << 16);
    let c_ok = tokio::spawn(async move {
        cli_ok.write_all(valid_req.as_bytes()).await.unwrap();
        read_h1_response(&mut cli_ok).await
    });
    accept(Box::new(srv_ok), &carriers, &tasks, on_stream.clone())
        .await
        .unwrap();
    let (status, head, _body) = c_ok.await.unwrap();
    assert_eq!(
        status, 200,
        "expected 200 OK for valid 150B padding:\n{head}"
    );
    let resp_pad = header_value(&head, "x-padding")
        .unwrap_or_else(|| panic!("expected X-Padding response header:\n{head}"));
    assert!(
        (120..=240).contains(&resp_pad.len()),
        "server response X-Padding len {} outside 120..=240",
        resp_pad.len()
    );

    // Out-of-range padding: too short (50B) and too long (300B) -> 400 Bad Request
    for bad_len in [50usize, 300usize] {
        let bad_pad = "X".repeat(bad_len);
        let bad_req = format!(
            "POST /xh/pad-session-bad/0 HTTP/1.1\r\nHost: localhost\r\nReferer: https://localhost/xh/?x_padding={bad_pad}\r\nContent-Length: 4\r\n\r\ntest"
        );
        let (mut cli_bad, srv_bad) = duplex(1 << 16);
        let c_bad = tokio::spawn(async move {
            cli_bad.write_all(bad_req.as_bytes()).await.unwrap();
            read_h1_response(&mut cli_bad).await
        });
        accept(Box::new(srv_bad), &carriers, &tasks, on_stream.clone())
            .await
            .unwrap();
        let (status, head, body) = c_bad.await.unwrap();
        assert_eq!(
            status, 400,
            "expected 400 for {bad_len}B padding, got {status}:\n{head}"
        );
        let body_str = String::from_utf8_lossy(&body);
        assert!(
            body_str.contains("invalid xpadding"),
            "expected 'invalid xpadding' body for {bad_len}B padding, got {body_str:?}"
        );
    }
}

// =========================================================================
// V021-T5: Wire-level POST chunk size <= sc_max_each_post_bytes (client + server)
// =========================================================================

#[tokio::test]
async fn v021_t5_wire_post_chunk_cap_client_and_server() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());

    let translated = check_ok_in(
        json!({
            "inbounds": [{
                "type": "vless",
                "tag": "srv-cap",
                "listen": "127.0.0.1",
                "listen_port": 14441,
                "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel},
                "transport": {
                    "type": "xhttp",
                    "mode": "packet-up",
                    "path": "/xh",
                    "x_padding_bytes": "100-200",
                    "sc_max_each_post_bytes": 256
                }
            }],
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "cli-fixed-256",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["http/1.1"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "packet-up",
                        "path": "/xh",
                        "sc_max_each_post_bytes": 256,
                        "sc_min_posts_interval_ms": 5
                    }
                },
                {
                    "type": "vless",
                    "tag": "cli-range-128-256",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["http/1.1"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "packet-up",
                        "path": "/xh",
                        "sc_max_each_post_bytes": "128-256",
                        "sc_min_posts_interval_ms": 5
                    }
                }
            ]
        }),
        dir.path(),
    );

    let tasks = test_tasks();
    let payload: Vec<u8> = (0..1200usize)
        .map(|i| ((i * 37 + 11) & 0xFF) as u8)
        .collect();

    // 1. Client outbound chunking (both fixed 256 and range 128-256)
    for tag in ["cli-fixed-256", "cli-range-128-256"] {
        let posts = Arc::new(Mutex::new(Vec::<RecordedPost>::new()));
        let notify = Arc::new(Notify::new());
        let dial = spawn_packet_up_recorder(posts.clone(), notify);

        let opts = xhttp_opts_to_client_options(extract_outbound_xhttp(&translated, tag), true);
        let client = XhttpClient::new(opts, dial, None, tasks.clone()).unwrap();
        let mut stream = client.dial(&DialScope::default()).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut recorded = posts.lock().unwrap().clone();
        assert!(
            recorded.len() >= 5,
            "{tag}: expected >= 5 POST chunks for 1200B payload capped at <= 256B, got {}",
            recorded.len()
        );
        recorded.sort_by_key(|p| p.seq);
        let mut reassembled = Vec::new();
        for (idx, p) in recorded.iter().enumerate() {
            assert_eq!(p.seq, idx as u64, "{tag}: missing or out-of-order seq");
            assert!(
                !p.body.is_empty() && p.body.len() <= 256,
                "{tag}: POST seq={} body len {} outside 1..=256",
                p.seq,
                p.body.len()
            );
            reassembled.extend_from_slice(&p.body);
        }
        assert_eq!(
            reassembled, payload,
            "{tag}: reassembled POST bodies mismatch"
        );
    }

    // 2. Server inbound: 512-byte POST against sc_max_each_post_bytes=256 -> 413 Payload Too Large
    let srv_opts = extract_inbound_xhttp(&translated, "srv-cap");
    let server = XhttpServer::new(srv_opts);
    let carriers = HttpCarriers {
        ws_path: None,
        grpc_service_name: None,
        xhttp: Some(server),
    };
    let on_stream: OnStream = Arc::new(|_stream, _auth| {});

    let pad = "P".repeat(150);
    let oversized_body = vec![b'A'; 512];
    let mut raw = format!(
        "POST /xh/test-session-id/0 HTTP/1.1\r\nHost: localhost\r\nReferer: https://localhost/xh?x_padding={pad}\r\nContent-Length: {}\r\n\r\n",
        oversized_body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&oversized_body);

    let (mut cli, srv) = duplex(1 << 16);
    let c = tokio::spawn(async move {
        cli.write_all(&raw).await.unwrap();
        read_h1_response(&mut cli).await
    });
    accept(Box::new(srv), &carriers, &tasks, on_stream)
        .await
        .unwrap();
    let (status, head, _body) = c.await.unwrap();
    assert_eq!(
        status, 413,
        "expected 413 Payload Too Large for 512B POST against 256B cap, got {status}:\n{head}"
    );
}

// =========================================================================
// V021-T6: Wire-level min POST interval honored (timing-tolerant)
// =========================================================================

#[tokio::test]
async fn v021_t6_wire_min_posts_interval_honored() {
    let translated = check_ok(json!({
        "outbounds": [{
            "type": "vless",
            "tag": "cli-paced",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": true, "server_name": "xh.example.com", "alpn": ["http/1.1"]},
            "transport": {
                "type": "xhttp",
                "mode": "packet-up",
                "path": "/xh",
                "sc_max_each_post_bytes": 64,
                "sc_min_posts_interval_ms": 80
            }
        }]
    }));

    let tasks = test_tasks();
    let posts = Arc::new(Mutex::new(Vec::<RecordedPost>::new()));
    let notify = Arc::new(Notify::new());
    let dial = spawn_packet_up_recorder(posts.clone(), notify.clone());

    let opts = xhttp_opts_to_client_options(extract_outbound_xhttp(&translated, "cli-paced"), true);
    let client = XhttpClient::new(opts, dial, None, tasks).unwrap();
    let mut stream = client.dial(&DialScope::default()).await.unwrap();

    // Write 256 bytes across 4 chunks of 64 bytes without calling shutdown() yet so that
    // >= 3 POSTs are dispatched under normal interval pacing (shutdown cancels the final sleep).
    let chunk = [0x5Au8; 64];
    for _ in 0..4 {
        stream.write_all(&chunk).await.unwrap();
    }

    // Wait until at least 3 POSTs have been received BEFORE calling shutdown()
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notified = notify.notified();
            if posts.lock().unwrap().len() >= 3 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("timed out waiting for 3 non-shutdown packet-up POSTs");

    let non_shutdown_times: Vec<Instant> = {
        let mut guard = posts.lock().unwrap().clone();
        guard.sort_by_key(|p| p.seq);
        guard.into_iter().take(3).map(|p| p.received_at).collect()
    };

    // Now cleanly finish the stream
    stream.shutdown().await.unwrap();

    assert_eq!(non_shutdown_times.len(), 3);
    for k in 1..non_shutdown_times.len() {
        let delta = non_shutdown_times[k].saturating_duration_since(non_shutdown_times[k - 1]);
        assert!(
            delta >= Duration::from_millis(45),
            "inter-POST interval t[{k}] - t[{}] = {:?} was < 45ms (expected ~80ms pacing)",
            k - 1,
            delta
        );
    }
    let total_span = non_shutdown_times[2].saturating_duration_since(non_shutdown_times[0]);
    assert!(
        total_span >= Duration::from_millis(90),
        "total span across 3 non-shutdown POSTs was {:?} (< 90ms)",
        total_span
    );
}
