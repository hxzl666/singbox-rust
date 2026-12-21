use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use concord_config::ProxyKind;
use serde_json::json;
use singbox_config::diag::ErrorCode;
use singbox_config::{format_json, translate_and_validate};

fn check_ok(val: serde_json::Value) -> singbox_config::TranslatedConfig {
    let text = serde_json::to_string_pretty(&val).unwrap();
    match translate_and_validate(&text, Path::new(".")) {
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

fn check_err(val: serde_json::Value, expected_path: &str, expected_code: ErrorCode) {
    let text = serde_json::to_string_pretty(&val).unwrap();
    let errs = match translate_and_validate(&text, Path::new(".")) {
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

fn valid_reality_pk() -> String {
    URL_SAFE_NO_PAD.encode([0x22u8; 32])
}

fn valid_mlkem_encryption() -> String {
    let x25519_pub = URL_SAFE_NO_PAD.encode([0x11u8; 32]);
    // 1184 bytes of 0x01: every 12-bit coefficient is <= 0x101 (257 < 3329), canonical ML-KEM-768 key
    let mlkem_pub = URL_SAFE_NO_PAD.encode([0x01u8; 1184]);
    format!("mlkem768x25519plus.native.0rtt.100-35-35.{x25519_pub}.{mlkem_pub}")
}

// =========================================================================
// T1: Strict Error Policy & Negative Config Matrix
// =========================================================================

#[test]
fn t1_unknown_top_level_key() {
    check_err(
        json!({
            "bogus_section": {},
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.bogus_section",
        ErrorCode::UnknownField,
    );
}

#[test]
fn t1_unsupported_top_level_key_ntp_and_unknown_endpoint_type() {
    check_err(
        json!({
            "ntp": {"enabled": true},
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.ntp",
        ErrorCode::UnsupportedField,
    );

    check_err(
        json!({
            "endpoints": [{"type": "bogus_ep", "tag": "ep1"}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.endpoints[0].type",
        ErrorCode::UnsupportedValue,
    );
}

#[test]
fn t1_unknown_nested_key_in_outbound() {
    check_err(
        json!({
            "outbounds": [{
                "type": "direct",
                "tag": "direct",
                "unknown_opt": 123
            }]
        }),
        "$.outbounds[0].unknown_opt",
        ErrorCode::UnknownField,
    );
}

#[test]
fn t1_unsupported_security_field_tls_min_version() {
    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "min_version": "1.3"
                }
            }]
        }),
        "$.outbounds[0].tls.min_version",
        ErrorCode::UnsupportedField,
    );
}

#[test]
fn t1_unsupported_tun_flags() {
    check_err(
        json!({
            "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "auto_redirect": true
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.inbounds[0].auto_redirect",
        ErrorCode::EngineUnsupported,
    );

    check_err(
        json!({
            "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "endpoint_independent_nat": true
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.inbounds[0].endpoint_independent_nat",
        ErrorCode::EngineUnsupported,
    );
}

#[test]
fn t1_duplicate_tun_inbound() {
    check_err(
        json!({
            "inbounds": [
                {"type": "tun", "tag": "tun-1"},
                {"type": "tun", "tag": "tun-2"}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.inbounds[1]",
        ErrorCode::Conflict,
    );
}

#[test]
fn t1_invalid_reality_public_key_and_short_id() {
    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": true,
                        "public_key": "not-valid-32-bytes",
                        "short_id": "abc"
                    }
                }
            }]
        }),
        "$.outbounds[0].tls.reality.public_key",
        ErrorCode::InvalidValue,
    );

    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": true,
                        "public_key": valid_reality_pk(),
                        "short_id": "abc"
                    }
                }
            }]
        }),
        "$.outbounds[0].tls.reality.short_id",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn t1_invalid_utls_fingerprint() {
    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "utls": {"enabled": true, "fingerprint": "qq_custom"}
                }
            }]
        }),
        "$.outbounds[0].tls.utls.fingerprint",
        ErrorCode::UnsupportedValue,
    );
}

#[test]
fn t1_vless_vision_conflicts() {
    // Vision + XHTTP transport conflict
    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": true, "server_name": "example.com"},
                "transport": {"type": "xhttp", "path": "/x"}
            }]
        }),
        "$.outbounds[0].transport",
        ErrorCode::Conflict,
    );

    // Vision + multiplex conflict
    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": true, "server_name": "example.com"},
                "multiplex": {"enabled": true, "protocol": "h2mux"}
            }]
        }),
        "$.outbounds[0].multiplex",
        ErrorCode::Conflict,
    );
}

#[test]
fn t1_vless_invalid_encryption() {
    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "encryption": "bogus-algo.native.0rtt.badkey"
            }]
        }),
        "$.outbounds[0].encryption",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn t1_ruleset_format_and_non_dns_protocol_and_ui_download_url() {
    check_err(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rule_set": [{
                    "type": "local",
                    "tag": "geo",
                    "format": "yaml_unsupported",
                    "path": "geo.yaml"
                }]
            }
        }),
        "$.route.rule_set[0].format",
        ErrorCode::UnsupportedValue,
    );

    check_err(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [{
                    "protocol": "bittorrent",
                    "action": "reject"
                }]
            }
        }),
        "$.route.rules[0].protocol",
        ErrorCode::EngineUnsupported,
    );

    check_err(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "external_ui_download_url": "https://example.com/ui.zip"
                }
            }
        }),
        "$.experimental.clash_api.external_ui_download_url",
        ErrorCode::UnsupportedField,
    );

    check_err(
        json!({
            "dns": {
                "servers": [{"tag": "local", "address": "1.1.1.1"}],
                "disable_cache": true
            },
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.dns.disable_cache",
        ErrorCode::UnsupportedField,
    );
}

// =========================================================================
// T2: All 14 Outbound Types Parse + Concord load_raw + build_outbound
// =========================================================================

#[test]
fn t2_all_14_outbound_types_build_cleanly() {
    let wg_priv = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
    let wg_pub = base64::engine::general_purpose::STANDARD.encode([0x44u8; 32]);
    let ss_2022_pass = base64::engine::general_purpose::STANDARD.encode([0x55u8; 16]);

    let cfg = json!({
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
            {"type": "dns", "tag": "dns-out"},
            {
                "type": "selector",
                "tag": "sel",
                "outbounds": ["auto", "vless-1", "direct"],
                "default": "vless-1"
            },
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": ["vless-1", "vmess-1", "trojan-1"],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m",
                "tolerance": 50
            },
            {
                "type": "vless",
                "tag": "vless-1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": true, "server_name": "vless.example.com"}
            },
            {
                "type": "vmess",
                "tag": "vmess-1",
                "server": "198.51.100.2",
                "server_port": 443,
                "uuid": "22222222-3333-4444-5555-666666666666",
                "security": "aes-128-gcm",
                "alter_id": 0,
                "tls": {"enabled": true, "server_name": "vmess.example.com"},
                "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "vmess.example.com"}}
            },
            {
                "type": "trojan",
                "tag": "trojan-1",
                "server": "198.51.100.3",
                "server_port": 443,
                "password": "test-trojan-password",
                "tls": {"enabled": true, "server_name": "trojan.example.com"},
                "transport": {"type": "grpc", "service_name": "gun"}
            },
            {
                "type": "shadowsocks",
                "tag": "ss-1",
                "server": "198.51.100.4",
                "server_port": 8388,
                "method": "2022-blake3-aes-128-gcm",
                "password": ss_2022_pass,
                "udp_over_tcp": {"enabled": true, "version": 2}
            },
            {
                "type": "hysteria2",
                "tag": "hy2-1",
                "server": "198.51.100.5",
                "server_port": 8443,
                "password": "test-hy2-password",
                "up_mbps": 50,
                "down_mbps": 100,
                "obfs": {"type": "salamander", "password": "test-obfs-password"},
                "tls": {"enabled": true, "server_name": "hy2.example.com"}
            },
            {
                "type": "tuic",
                "tag": "tuic-1",
                "server": "198.51.100.6",
                "server_port": 9443,
                "uuid": "33333333-4444-5555-6666-777777777777",
                "password": "test-tuic-password",
                "congestion_control": "bbr",
                "udp_relay_mode": "native",
                "zero_rtt_handshake": true,
                "heartbeat": "10s",
                "tls": {"enabled": true, "server_name": "tuic.example.com", "disable_sni": true}
            },
            {
                "type": "wireguard",
                "tag": "wg-1",
                "server": "198.51.100.7",
                "server_port": 51820,
                "local_address": ["10.0.0.2/32", "fd00::2/128"],
                "private_key": wg_priv,
                "peer_public_key": wg_pub,
                "reserved": [1, 2, 3],
                "mtu": 1280
            },
            {
                "type": "socks",
                "tag": "socks-1",
                "server": "198.51.100.8",
                "server_port": 1080,
                "version": "5",
                "username": "u",
                "password": "p"
            },
            {
                "type": "http",
                "tag": "http-1",
                "server": "198.51.100.9",
                "server_port": 8080,
                "username": "u",
                "password": "p",
                "headers": {"X-Test": "1"},
                "tls": {"enabled": true, "server_name": "http.example.com"}
            }
        ],
        "route": {"final": "sel"}
    });

    let translated = check_ok(cfg);
    assert!(translated.profile.quarantined.is_empty());
    // 2 user groups (sel + auto) + Concord's built-in GLOBAL group
    assert!(translated.profile.groups.iter().any(|g| g.name == "sel"));
    assert!(translated.profile.groups.iter().any(|g| g.name == "auto"));
    // 9 protocol proxies + dns-out + direct/block mapped cleanly (direct & block named "direct"/"block" are non-builtin lowercase, so named ProxyDef)
    assert!(translated.profile.proxies.len() >= 10);
}

// =========================================================================
// T3: Xray Extensions Translation & Dry-Run Build
// =========================================================================

#[test]
fn t3a_vless_vision_reality_utls() {
    let pk = valid_reality_pk();
    let translated = check_ok(json!({
        "outbounds": [{
            "type": "vless",
            "tag": "vision-node",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": true,
                "server_name": "www.example.com",
                "utls": {"enabled": true, "fingerprint": "chrome"},
                "reality": {
                    "enabled": true,
                    "public_key": pk,
                    "short_id": "0123456789abcdef",
                    "support_x25519_mlkem768": true
                }
            }
        }]
    }));
    let p = translated
        .profile
        .proxies
        .iter()
        .find(|p| p.name == "vision-node")
        .unwrap();
    let ProxyKind::Vless(v) = &p.kind else {
        panic!("expected Vless");
    };
    assert_eq!(v.flow, "xtls-rprx-vision");
    assert_eq!(v.tls.client_fingerprint, "chrome");
    let reality = v.tls.reality.as_ref().expect("reality opts");
    assert_eq!(reality.public_key, pk);
    assert_eq!(reality.short_id, "0123456789abcdef");
    assert!(reality.support_x25519_mlkem768);
}

#[test]
fn t3b_vless_xhttp_all_4_modes_and_split_download() {
    let pk = valid_reality_pk();
    // Split downloadSettings is supported on stream-up, packet-up, and auto
    for mode in ["stream-up", "packet-up", "auto"] {
        let translated = check_ok(json!({
            "outbounds": [{
                "type": "vless",
                "tag": "xhttp-node",
                "server": "198.51.100.20",
                "server_port": 443,
                "uuid": "22222222-3333-4444-5555-666666666666",
                "tls": {
                    "enabled": true,
                    "server_name": "up.example.com",
                    "alpn": ["h2"],
                    "utls": {"enabled": true, "fingerprint": "chrome"}
                },
                "transport": {
                    "type": "xhttp",
                    "mode": mode,
                    "path": "/xhttp",
                    "host": "up.example.com",
                    "extra": {
                        "noGRPCHeader": true,
                        "xPaddingBytes": "100-1000",
                        "xmux": {
                            "maxConcurrency": "16-32",
                            "hKeepAlivePeriod": 30
                        },
                        "downloadSettings": {
                            "server": "198.51.100.21",
                            "server_port": 443,
                            "path": "/down",
                            "host": "down.example.com",
                            "tls": {
                                "enabled": true,
                                "server_name": "down.example.com",
                                "utls": {"enabled": true, "fingerprint": "chrome"},
                                "reality": {
                                    "enabled": true,
                                    "public_key": pk,
                                    "short_id": "a1b2"
                                }
                            }
                        }
                    }
                }
            }]
        }));
        let p = translated
            .profile
            .proxies
            .iter()
            .find(|p| p.name == "xhttp-node")
            .unwrap();
        let ProxyKind::Vless(v) = &p.kind else {
            panic!("expected Vless");
        };
        let concord_config::proxy::Transport::Xhttp(xhttp) = &v.transport else {
            panic!("expected Xhttp transport");
        };
        assert_eq!(xhttp.mode, mode);
        assert_eq!(xhttp.path, "/xhttp");
        assert_eq!(xhttp.host, "up.example.com");
        assert!(xhttp.no_grpc_header);
        assert_eq!(xhttp.x_padding_bytes, "100-1000");
        let reuse = xhttp.reuse.as_ref().expect("reuse settings");
        assert_eq!(reuse.max_concurrency, "16-32");
        assert_eq!(reuse.h_keep_alive_period, 30);
        let dl = xhttp.download.as_ref().expect("download settings");
        assert_eq!(dl.server.as_deref(), Some("198.51.100.21"));
        assert_eq!(dl.port, Some(443));
        assert_eq!(dl.path.as_deref(), Some("/down"));
        assert_eq!(dl.host.as_deref(), Some("down.example.com"));
        assert!(dl.reality.is_some());
    }

    // stream-one is single-stream bidirectional (no downloadSettings)
    let stream_one = check_ok(json!({
        "outbounds": [{
            "type": "vless",
            "tag": "xhttp-one",
            "server": "198.51.100.20",
            "server_port": 443,
            "uuid": "22222222-3333-4444-5555-666666666666",
            "tls": {
                "enabled": true,
                "server_name": "up.example.com",
                "alpn": ["h2"],
                "utls": {"enabled": true, "fingerprint": "chrome"}
            },
            "transport": {
                "type": "xhttp",
                "mode": "stream-one",
                "path": "/xhttp",
                "host": "up.example.com",
                "extra": {
                    "noGRPCHeader": true,
                    "xPaddingBytes": "100-1000",
                    "xmux": {
                        "maxConcurrency": "16-32",
                        "hKeepAlivePeriod": 30
                    }
                }
            }
        }]
    }));
    let p = stream_one
        .profile
        .proxies
        .iter()
        .find(|p| p.name == "xhttp-one")
        .unwrap();
    let ProxyKind::Vless(v) = &p.kind else {
        panic!("expected Vless");
    };
    let concord_config::proxy::Transport::Xhttp(xhttp) = &v.transport else {
        panic!("expected Xhttp transport");
    };
    assert_eq!(xhttp.mode, "stream-one");
    assert!(xhttp.download.is_none());

    // stream-one + downloadSettings MUST be rejected explicitly
    check_err(
        json!({
            "outbounds": [{
                "type": "vless",
                "tag": "xhttp-bad",
                "server": "198.51.100.20",
                "server_port": 443,
                "uuid": "22222222-3333-4444-5555-666666666666",
                "tls": {"enabled": true, "server_name": "up.example.com"},
                "transport": {
                    "type": "xhttp",
                    "mode": "stream-one",
                    "path": "/xhttp",
                    "extra": {
                        "downloadSettings": {
                            "server": "198.51.100.21",
                            "server_port": 443
                        }
                    }
                }
            }]
        }),
        "$.outbounds[0]",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn t3c_vless_mlkem768_encryption() {
    let enc = valid_mlkem_encryption();
    let translated = check_ok(json!({
        "outbounds": [{
            "type": "vless",
            "tag": "pq-node",
            "server": "198.51.100.40",
            "server_port": 443,
            "uuid": "44444444-5555-6666-7777-888888888888",
            "encryption": enc
        }]
    }));
    let p = translated
        .profile
        .proxies
        .iter()
        .find(|p| p.name == "pq-node")
        .unwrap();
    let ProxyKind::Vless(v) = &p.kind else {
        panic!("expected Vless");
    };
    assert_eq!(v.encryption, enc);
}

#[test]
fn t3d_multiplex_smux_yamux_h2mux_with_brutal() {
    for proto in ["h2mux", "smux", "yamux"] {
        let translated = check_ok(json!({
            "outbounds": [{
                "type": "trojan",
                "tag": "mux-node",
                "server": "198.51.100.50",
                "server_port": 443,
                "password": "test-password",
                "tls": {"enabled": true, "server_name": "mux.example.com"},
                "multiplex": {
                    "enabled": true,
                    "protocol": proto,
                    "max_connections": 4,
                    "min_streams": 4,
                    "padding": true,
                    "brutal": {
                        "enabled": true,
                        "up_mbps": 100,
                        "down_mbps": 200
                    }
                }
            }]
        }));
        let p = translated
            .profile
            .proxies
            .iter()
            .find(|p| p.name == "mux-node")
            .unwrap();
        let smux = p.smux.as_ref().expect("smux opts");
        assert!(smux.enabled);
        assert_eq!(smux.protocol, proto);
        assert!(smux.padding);
        let brutal = smux.brutal.as_ref().expect("brutal opts");
        assert!(brutal.enabled);
    }
}

#[test]
fn t3e_dns_fakeip_doh3_detour_and_inline_ruleset() {
    let translated = check_ok(json!({
        "dns": {
            "servers": [
                {"tag": "bootstrap", "type": "udp", "server": "1.1.1.1", "server_port": 53},
                {"tag": "remote-h3", "address": "h3://dns.google/dns-query", "address_resolver": "bootstrap", "detour": "direct"},
                {"tag": "fakeip", "address": "fakeip"}
            ],
            "rules": [
                {"outbound": "any", "server": "bootstrap"},
                {"rule_set": ["direct-set"], "server": "bootstrap"},
                {"query_type": ["A", "AAAA"], "server": "fakeip"}
            ],
            "final": "remote-h3",
            "fakeip": {"enabled": true, "inet4_range": "198.18.0.0/15"}
        },
        "outbounds": [
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "rule_set": [{
                "type": "inline",
                "tag": "direct-set",
                "rules": [{"domain_suffix": ["local.example"]}]
            }],
            "rules": [
                {"rule_set": ["direct-set"], "outbound": "direct"}
            ],
            "final": "direct"
        }
    }));

    assert!(translated.profile.dns.enable);
    assert_eq!(translated.profile.rule_providers.len(), 1);
    assert_eq!(translated.profile.rule_providers[0].name, "direct-set");
    assert!(
        translated
            .yaml
            .contains("https://dns.google/dns-query#direct&h3=true"),
        "expected h3:// translated to https://...#direct&h3=true in YAML:\n{}",
        translated.yaml
    );
}

#[test]
fn t4_format_json_preserves_order_and_canonicalizes() {
    let raw = r#"{"z":1,"a":{"d":true,"b":[1,2]}}"#;
    let formatted = format_json(raw).unwrap();
    let expected = "{\n  \"z\": 1,\n  \"a\": {\n    \"d\": true,\n    \"b\": [\n      1,\n      2\n    ]\n  }\n}\n";
    assert_eq!(formatted, expected);
    assert!(format_json("{bad").is_err());
}
