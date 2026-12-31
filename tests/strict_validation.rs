use serde_json::{json, Value};
use singbox_native::engine::{check, Engine};

fn assert_reject(cfg: &Value, expected_substr: &str) {
    let err = check(cfg).expect_err(&format!(
        "expected check() to reject config containing '{expected_substr}', but it succeeded"
    ));
    let msg = err.to_string();
    assert!(
        msg.to_ascii_lowercase()
            .contains(&expected_substr.to_ascii_lowercase()),
        "expected error mentioning '{expected_substr}', got: {msg}"
    );
    // Engine::new must also reject identically (run enforces same validation).
    assert!(
        Engine::new(cfg).is_err(),
        "expected Engine::new() to reject config as well"
    );
}

#[test]
fn reject_01_unknown_top_level_key() {
    let cfg = json!({
        "bogus_top_section": {},
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "bogus_top_section");
}

#[test]
fn reject_02_log_unknown_field() {
    let cfg = json!({
        "log": { "level": "info", "bogus_log_opt": true },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "bogus_log_opt");
}

#[test]
fn reject_03_log_invalid_level() {
    let cfg = json!({
        "log": { "level": "verbose" },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "verbose");
}

#[test]
fn reject_04_ntp_enabled_true() {
    let cfg = json!({
        "ntp": { "enabled": true, "server": "time.apple.com", "server_port": 123 },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "ntp not implemented");
}

#[test]
fn reject_05_ntp_enabled_omitted() {
    let cfg = json!({
        "ntp": { "server": "time.apple.com" },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "ntp not implemented");
}

#[test]
fn reject_06_ntp_unknown_field_when_disabled() {
    let cfg = json!({
        "ntp": { "enabled": false, "unknown_ntp_param": 42 },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "unknown_ntp_param");
}

#[test]
fn reject_07_certificate_non_empty() {
    let cfg = json!({
        "certificate": { "store": "mozilla" },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "certificate");
}

#[test]
fn reject_08_certificate_providers_non_empty() {
    let cfg = json!({
        "certificate_providers": [{ "type": "acme", "tag": "cp1" }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "certificate_providers");
}

#[test]
fn accept_09_tls_acme_on_inbound() {
    let cfg = json!({
        "inbounds": [
            {
                "type": "vless",
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "listen_port": 1443,
                "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
                "tls": {
                    "enabled": true,
                    "acme": { "domain": ["example.com"] }
                }
            },
            {
                "type": "vmess",
                "tag": "vmess-in",
                "listen": "127.0.0.1",
                "listen_port": 1444,
                "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
                "tls": {
                    "enabled": true,
                    "acme": { "domain": "vmess.example.com" }
                }
            },
            {
                "type": "trojan",
                "tag": "trojan-in",
                "listen": "127.0.0.1",
                "listen_port": 1445,
                "users": [{ "password": "pw" }],
                "transport": { "type": "xhttp", "path": "/xh" },
                "tls": {
                    "enabled": true,
                    "acme": { "domain": ["xhttp.example.com"] }
                }
            },
            {
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "127.0.0.1",
                "listen_port": 1446,
                "users": [{ "password": "pw" }],
                "tls": {
                    "enabled": true,
                    "acme": { "domain": ["hy2.example.com"] }
                }
            },
            {
                "type": "naive",
                "tag": "naive-in",
                "listen": "127.0.0.1",
                "listen_port": 1447,
                "users": [{ "username": "u", "password": "p" }],
                "tls": {
                    "enabled": true,
                    "acme": { "domain": ["naive.example.com"] }
                }
            }
        ],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    if let Err(e) = singbox_native::validate::validate_config(&cfg) {
        panic!("valid inbound tls.acme across protocols should be accepted, got: {e}");
    }
}

#[test]
fn reject_09b_tls_acme_dns01_unimplemented() {
    let cfg = json!({
        "inbounds": [{
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": 1443,
            "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
            "tls": {
                "enabled": true,
                "acme": {
                    "domain": ["example.com"],
                    "dns01_challenge": { "provider": "cloudflare" }
                }
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "dns01_challenge not implemented");
}

#[test]
fn accept_09c_tls_acme_profile() {
    for profile_val in ["shortlived", "tlsserver", ""] {
        let cfg = json!({
            "inbounds": [{
                "type": "vless",
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "listen_port": 1443,
                "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
                "tls": {
                    "enabled": true,
                    "acme": {
                        "domain": ["example.com"],
                        "profile": profile_val
                    }
                }
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        if let Err(e) = singbox_native::validate::validate_config(&cfg) {
            panic!("valid inbound tls.acme.profile={profile_val:?} should be accepted, got: {e}");
        }
    }

    // Non-string profile still rejected by strict type check
    let bad_cfg = json!({
        "inbounds": [{
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": 1443,
            "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
            "tls": {
                "enabled": true,
                "acme": {
                    "domain": ["example.com"],
                    "profile": 123
                }
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&bad_cfg, "profile");
}

#[test]
fn reject_09d_tls_acme_key_type_unknown_and_conflicts() {
    // key_type belongs to certificate_providers[type=acme] in 1.14.11, not inline tls.acme
    let cfg_key_type = json!({
        "inbounds": [{
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": 1443,
            "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
            "tls": {
                "enabled": true,
                "acme": {
                    "domain": ["example.com"],
                    "key_type": "p256"
                }
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg_key_type, "unknown field 'key_type'");

    // wildcard domain loud-fails
    let cfg_wildcard = json!({
        "inbounds": [{
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": 1443,
            "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
            "tls": {
                "enabled": true,
                "acme": { "domain": ["*.example.com"] }
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg_wildcard, "wildcard domain");

    // static cert/key + active tls.acme loud-fails
    let cfg_static_conflict = json!({
        "inbounds": [{
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": 1443,
            "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
            "tls": {
                "enabled": true,
                "certificate_path": "/tmp/cert.pem",
                "key_path": "/tmp/key.pem",
                "acme": { "domain": ["example.com"] }
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg_static_conflict, "static tls certificate/key");

    // tls.acme + tls.reality loud-fails
    let cfg_reality_conflict = json!({
        "inbounds": [{
            "type": "vless",
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "listen_port": 1443,
            "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "acme": { "domain": ["example.com"] },
                "reality": {
                    "enabled": true,
                    "handshake": { "server": "example.com", "server_port": 443 },
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id": [""]
                }
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(
        &cfg_reality_conflict,
        "must not be combined with tls.reality",
    );
}

#[test]
fn reject_10_tls_acme_enabled_true_on_outbound() {
    let cfg = json!({
        "outbounds": [{
            "type": "trojan",
            "tag": "tr-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "acme": { "enabled": true }
            }
        }]
    });
    assert_reject(
        &cfg,
        "tls.acme is inbound-only and not supported on outbounds",
    );
}

#[test]
fn reject_11_tls_certificate_provider() {
    let cfg = json!({
        "inbounds": [{
            "type": "trojan",
            "tag": "tr-in",
            "listen": "127.0.0.1",
            "listen_port": 2443,
            "users": [{ "password": "secret" }],
            "tls": {
                "enabled": true,
                "certificate_provider": "acme-provider"
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "tls.certificate_provider");
}

#[test]
fn reject_12_experimental_unknown_key() {
    let cfg = json!({
        "experimental": { "mystery_feature": true },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "mystery_feature");
}

#[test]
fn reject_13_experimental_v2ray_api_listen() {
    let cfg = json!({
        "experimental": {
            "v2ray_api": { "listen": "127.0.0.1:8080" }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "v2ray_api");
}

#[test]
fn reject_14_experimental_cache_file_enabled() {
    // cache_file is implemented (single Clash API graft): enabled is
    // accepted; store_dns is implemented, store_rdrc remains an explicit rejection.
    let dir = std::env::temp_dir().join(format!("sb-strict-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = json!({
        "experimental": {
            "cache_file": { "enabled": true, "path": dir.join("cache.db").to_str().unwrap() }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(check(&cfg).is_ok(), "cache_file enabled must be accepted");
    let cfg_dns = json!({
        "experimental": {
            "cache_file": {
                "enabled": true,
                "path": dir.join("cache-dns.db").to_str().unwrap(),
                "store_dns": true
            }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(
        check(&cfg_dns).is_ok(),
        "cache_file store_dns must be accepted"
    );
    let cfg_rdrc = json!({
        "experimental": {
            "cache_file": {
                "enabled": true,
                "path": dir.join("cache-rdrc.db").to_str().unwrap(),
                "store_rdrc": true,
                "rdrc_timeout": "12h"
            }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(
        check(&cfg_rdrc).is_ok(),
        "cache_file store_rdrc + rdrc_timeout must be accepted"
    );
    let cfg_bad_rdrc = json!({
        "experimental": {
            "cache_file": { "enabled": true, "rdrc_timeout": "bogus" }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg_bad_rdrc, "rdrc_timeout");
}

#[test]
fn clash_api_external_ui_download_and_store_dns_validation() {
    let dir = std::env::temp_dir().join(format!("sb-strict-clash-ui-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Valid external_ui_download_url accepted (no network I/O during check).
    let ok_ui = json!({
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:0",
                "external_ui": dir.join("ui").to_str().unwrap(),
                "external_ui_download_url": "https://example.com/ui.zip"
            }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(
        check(&ok_ui).is_ok(),
        "valid external_ui_download_url must be accepted"
    );

    // Invalid URL schemes / malformed hosts loud-fail.
    for bad_url in [
        "ftp://example.com/ui.zip",
        "not-a-url",
        "http://127.0.0.1/bad path.zip",
        "http://:80/ui.zip",
    ] {
        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_ui_download_url": bad_url
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        assert_reject(&cfg, "external_ui_download_url");
    }

    // Unimplemented detour / http_client / 1.15-only update_interval loud-fail.
    for (field, val) in [
        ("external_ui_download_detour", json!("direct")),
        ("external_ui_http_client", json!("custom")),
        ("external_ui_update_interval", json!("1d")),
    ] {
        let mut clash = serde_json::Map::new();
        clash.insert(field.to_string(), val);
        let cfg = json!({
            "experimental": { "clash_api": Value::Object(clash) },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        assert_reject(&cfg, field);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reject_15_experimental_debug_known_subfield_set() {
    let cfg = json!({
        "experimental": {
            "debug": { "listen": "127.0.0.1:6060" }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "debug.listen");
}

#[test]
fn reject_16_experimental_debug_unknown_subfield() {
    let cfg = json!({
        "experimental": {
            "debug": { "pprof_magic": true }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "pprof_magic");
}

#[test]
fn reject_17_endpoint_tailscale() {
    let cfg = json!({
        "endpoints": [{
            "type": "tailscale",
            "tag": "ts-ep"
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "tailscale endpoint not implemented");
}

#[test]
fn reject_18_endpoint_wireguard_system_true() {
    let cfg = json!({
        "endpoints": [{
            "type": "wireguard",
            "tag": "wg-ep",
            "system": true,
            "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "peers": [{
                "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "address": "1.2.3.4",
                "port": 51820
            }]
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "system");
}

#[test]
fn reject_19_endpoint_unknown_type() {
    let cfg = json!({
        "endpoints": [{
            "type": "zerotier",
            "tag": "zt-ep"
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "zerotier");
}

#[test]
fn reject_20_endpoint_wireguard_unknown_field() {
    let cfg = json!({
        "endpoints": [{
            "type": "wireguard",
            "tag": "wg-ep",
            "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "bogus_wg_field": 123,
            "peers": [{
                "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "address": "1.2.3.4",
                "port": 51820
            }]
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "bogus_wg_field");
}

#[test]
fn reject_21_check_unknown_inbound_type() {
    let cfg = json!({
        "inbounds": [{
            "type": "direct",
            "tag": "bad-in",
            "listen": "127.0.0.1",
            "listen_port": 1080
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "unsupported inbound type");
}

#[test]
fn reject_22_route_unknown_action() {
    let cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "final": "direct",
            "rules": [
                { "domain": "example.com", "action": "teleport" }
            ]
        }
    });
    assert_reject(&cfg, "teleport");
}

#[test]
fn reject_23_route_metadata_matchers_never_match_error() {
    let cases: &[(&str, Value)] = &[
        ("package_name", json!("com.example.app")),
        ("wifi_ssid", json!("CorpWiFi")),
        ("wifi_bssid", json!("00:11:22:33:44:55")),
        ("network_type", json!("wifi")),
        ("network_is_expensive", json!(true)),
        ("network_is_constrained", json!(true)),
        ("default_interface_address", json!(["192.168.1.0/24"])),
        ("auth_user", json!("alice")),
        ("source_mac_address", json!("aa:bb:cc:dd:ee:ff")),
        ("source_hostname", json!("laptop.local")),
        ("preferred_by", json!(["direct"])),
    ];
    for (field, val) in cases {
        let mut rule = serde_json::Map::new();
        rule.insert((*field).to_string(), val.clone());
        rule.insert("outbound".to_string(), json!("direct"));
        let cfg = json!({
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": {
                "final": "direct",
                "rules": [Value::Object(rule)]
            }
        });
        assert_reject(&cfg, field);
    }
}

#[test]
fn reject_24_route_unknown_rule_field() {
    let cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "final": "direct",
            "rules": [
                { "domain": "example.com", "bogus_matcher": "abc", "outbound": "direct" }
            ]
        }
    });
    assert_reject(&cfg, "bogus_matcher");
}

#[test]
fn accept_23b_process_rules_and_find_process() {
    let cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "find_process": true,
            "final": "direct",
            "rule_set": [
                {
                    "tag": "proc-rs",
                    "type": "inline",
                    "rules": [
                        { "process_name": "firefox" },
                        { "process_path": "/usr/bin/firefox" },
                        { "process_path_regex": "^/usr/lib/firefox/.*$" }
                    ]
                }
            ],
            "rules": [
                { "process_name": ["curl"], "outbound": "direct" },
                { "process_name": "wget", "outbound": "direct" },
                { "process_path": ["/usr/bin/curl"], "outbound": "direct" },
                { "process_path_regex": ["^/usr/bin/.+$"], "outbound": "direct" },
                { "rule_set": "proc-rs", "outbound": "direct" }
            ]
        }
    });
    check(&cfg).expect("process rules and find_process should be accepted");

    let cfg_false = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": { "find_process": false, "final": "direct" }
    });
    check(&cfg_false).expect("find_process: false should be accepted");

    let bad_cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": { "find_process": "true" }
    });
    assert_reject(&bad_cfg, "find_process");

    let bad_regex_cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                { "process_path_regex": ["[unclosed"], "outbound": "direct" }
            ]
        }
    });
    assert_reject(&bad_regex_cfg, "process_path_regex");

    let bad_rs_regex_cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "rule_set": [
                {
                    "tag": "bad-proc-rs",
                    "type": "inline",
                    "rules": [{ "process_path_regex": "(" }]
                }
            ],
            "rules": [{ "rule_set": "bad-proc-rs", "outbound": "direct" }]
        }
    });
    assert_reject(&bad_rs_regex_cfg, "process_path_regex");
}

#[test]
fn reject_25_route_unknown_top_field() {
    let cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "final": "direct",
            "bogus_route_key": true
        }
    });
    assert_reject(&cfg, "bogus_route_key");
}

#[test]
fn reject_26_route_final_nonexistent_outbound() {
    let cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "final": "does-not-exist"
        }
    });
    assert_reject(&cfg, "does-not-exist");
}

#[test]
fn reject_27_route_rule_set_unknown_field() {
    let cfg = json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "final": "direct",
            "rule_set": [{
                "tag": "rs1",
                "type": "inline",
                "rules": [{ "domain": "example.com" }],
                "bogus_rs_key": 1
            }]
        }
    });
    assert_reject(&cfg, "bogus_rs_key");
}

#[test]
fn reject_28_inbound_unknown_field() {
    let cfg = json!({
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": 2080,
            "nonexistent_in_field": 99
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "nonexistent_in_field");
}

#[test]
fn reject_29_outbound_unknown_field() {
    let cfg = json!({
        "outbounds": [{
            "type": "socks",
            "tag": "socks-out",
            "server": "127.0.0.1",
            "server_port": 1080,
            "nonexistent_out_field": "abc"
        }]
    });
    assert_reject(&cfg, "nonexistent_out_field");
}

#[test]
fn reject_30_inbound_unwired_listen_field_non_default() {
    let cfg = json!({
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": 1080,
            "tcp_fast_open": true
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "tcp_fast_open");
}

#[test]
fn reject_31_outbound_unwired_dial_field_non_default() {
    let cfg = json!({
        "outbounds": [{
            "type": "direct",
            "tag": "direct",
            "bind_interface": "eth0"
        }]
    });
    assert_reject(&cfg, "bind_interface");
}

#[test]
fn reject_32_transport_unknown_field() {
    let cfg = json!({
        "outbounds": [{
            "type": "vless",
            "tag": "vl-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "transport": {
                "type": "ws",
                "path": "/ws",
                "bogus_ws_opt": true
            }
        }]
    });
    assert_reject(&cfg, "bogus_ws_opt");
}

#[test]
fn reject_33_tls_unknown_field() {
    let cfg = json!({
        "outbounds": [{
            "type": "trojan",
            "tag": "tr-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "bogus_tls_field": 1
            }
        }]
    });
    assert_reject(&cfg, "bogus_tls_field");
}

#[test]
fn reject_34_tls_unwired_fields_ech_client_cert_utls() {
    // ECH
    let cfg_ech = json!({
        "outbounds": [{
            "type": "trojan",
            "tag": "tr-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "ech": { "enabled": true }
            }
        }]
    });
    assert_reject(&cfg_ech, "ech");

    // client_certificate
    let cfg_cc = json!({
        "outbounds": [{
            "type": "trojan",
            "tag": "tr-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "client_certificate": ["-----BEGIN CERTIFICATE-----"]
            }
        }]
    });
    assert_reject(&cfg_cc, "client_certificate");

    // utls shaping is implemented: valid fingerprint accepted,
    // unknown fingerprint rejected eagerly.
    let cfg_utls = json!({
        "outbounds": [{
            "type": "trojan",
            "tag": "tr-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "utls": { "enabled": true, "fingerprint": "chrome" }
            }
        }]
    });
    assert!(
        check(&cfg_utls).is_ok(),
        "utls chrome shaping must be accepted"
    );
    let mut cfg_utls_bad = cfg_utls.clone();
    cfg_utls_bad["outbounds"][0]["tls"]["utls"]["fingerprint"] = json!("bogus-fp");
    assert_reject(&cfg_utls_bad, "fingerprint");
}

#[test]
fn reject_35_multiplex_unknown_field_and_enabled() {
    let cfg_unk = json!({
        "outbounds": [{
            "type": "vmess",
            "tag": "vm-out",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "multiplex": {
                "enabled": false,
                "bogus_mux_opt": 1
            }
        }]
    });
    assert_reject(&cfg_unk, "bogus_mux_opt");

    let cfg_on = json!({
        "inbounds": [{
            "type": "vless",
            "tag": "vl-in",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "users": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
            "multiplex": { "enabled": true, "protocol": "h2mux" }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg_on, "multiplex");
}

#[test]
fn valid_examples_minimal_passes() {
    let text =
        std::fs::read_to_string("examples/minimal.json").expect("read examples/minimal.json");
    let cfg: Value = serde_json::from_str(&text).expect("parse minimal.json");
    let lines = check(&cfg).expect("minimal.json must pass check()");
    assert!(!lines.is_empty());
}

#[test]
fn valid_comprehensive_config_passes() {
    let cfg = json!({
        "log": {
            "disabled": false,
            "level": "debug",
            "output": "stderr",
            "timestamp": false
        },
        "ntp": {
            "enabled": false,
            "server": "time.apple.com",
            "server_port": 123,
            "interval": "30m"
        },
        "certificate": {},
        "certificate_providers": [],
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090"
            },
            "v2ray_api": {
                "listen": ""
            },
            "cache_file": {
                "enabled": false,
                "path": "cache.db"
            },
            "debug": {}
        },
        "endpoints": [{
            "type": "wireguard",
            "tag": "wg-ep",
            "system": false,
            // "name" (system interface only) and "workers" are
            // loud-fail unimplemented in the userspace WG stack.
            "mtu": 1280,
            "address": ["10.0.0.2/32"],
            "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "listen_port": 0,
            "udp_timeout": "5m",
            "peers": [{
                "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "address": "1.2.3.4",
                "port": 51820,
                "allowed_ips": ["0.0.0.0/0"]
            }]
        }],
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080,
                "tcp_fast_open": false,
                "sniff": false
            },
            {
                "type": "vless",
                "tag": "vl-in",
                "listen": "127.0.0.1",
                "listen_port": 8443,
                "users": [{ "name": "u1", "uuid": "11111111-1111-1111-1111-111111111111" }],
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "acme": { "enabled": false },
                    "ech": { "enabled": false },
                    "utls": { "enabled": false }
                },
                "transport": {
                    "type": "ws",
                    "path": "/ws",
                    "max_early_data": 2048
                },
                "multiplex": {
                    "enabled": false
                }
            }
        ],
        "outbounds": [
            { "type": "direct", "tag": "direct", "tcp_fast_open": false, "bind_interface": "" },
            { "type": "block", "tag": "block" },
            {
                "type": "trojan",
                "tag": "tr-out",
                "server": "127.0.0.1",
                "server_port": 443,
                "password": "secret",
                "tls": { "enabled": true, "server_name": "example.com", "insecure": true },
                "transport": { "type": "grpc", "service_name": "GunService" }
            }
        ],
        "route": {
            "final": "direct",
            "auto_detect_interface": false,
            "rule_set": [{
                "tag": "ads",
                "type": "inline",
                "rules": [{ "domain_suffix": ["ads.example.com"] }]
            }],
            "rules": [
                { "action": "sniff" },
                { "rule_set": ["ads"], "action": "reject" },
                { "domain_suffix": "example.org", "outbound": "tr-out" },
                { "ip_cidr": "10.0.0.0/8", "outbound": "wg-ep" }
            ]
        }
    });
    let lines = check(&cfg).expect("comprehensive valid config must pass check()");
    assert!(lines.iter().any(|l| l.contains("wg-ep")));
    assert!(lines.iter().any(|l| l.contains("vl-in")));
}

#[test]
fn reject_36_v2ray_api_stats_and_unknown_subfields() {
    // stats.enabled: true -> explicit error
    assert_reject(
        &json!({
            "experimental": {
                "v2ray_api": { "stats": { "enabled": true } }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "stats",
    );

    // stats.inbounds non-empty -> explicit error
    assert_reject(
        &json!({
            "experimental": {
                "v2ray_api": { "stats": { "inbounds": ["in1"] } }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "stats",
    );

    // unknown stats subfield -> error naming subfield
    assert_reject(
        &json!({
            "experimental": {
                "v2ray_api": { "stats": { "enabled": false, "bogus_stat": true } }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "bogus_stat",
    );

    // disabled empty stats is allowed
    let ok_cfg = json!({
        "experimental": {
            "v2ray_api": { "listen": "", "stats": { "enabled": false } }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(check(&ok_cfg).is_ok());
}

#[test]
fn schema_and_unimplemented_top_level_array_sections() {
    // Top-level $schema string + empty services/http_clients/network_namespaces are accepted
    let ok_cfg = json!({
        "$schema": "https://sing-box.sagernet.org/schema.json",
        "services": [],
        "http_clients": [],
        "network_namespaces": [],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(check(&ok_cfg).is_ok());

    // Non-string $schema rejected
    assert_reject(
        &json!({
            "$schema": 123,
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "$schema",
    );

    // Non-empty services / http_clients / network_namespaces -> explicit not implemented error
    for section in ["services", "http_clients", "network_namespaces"] {
        let mut map = serde_json::Map::new();
        map.insert(section.to_string(), json!([{ "tag": "x" }]));
        map.insert(
            "outbounds".to_string(),
            json!([{ "type": "direct", "tag": "direct" }]),
        );
        assert_reject(&Value::Object(map), "not implemented");
    }
}

#[test]
fn reject_37_route_value_types_and_action_scoped_fields() {
    // route.final non-string
    assert_reject(
        &json!({
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "final": 42 }
        }),
        "route.final",
    );

    // Malformed matcher field types
    let bad_rules: &[(&str, Value)] = &[
        ("domain", json!({ "domain": 123, "outbound": "direct" })),
        (
            "domain_suffix",
            json!({ "domain_suffix": [123], "outbound": "direct" }),
        ),
        ("port", json!({ "port": "80", "outbound": "direct" })),
        ("port", json!({ "port": [70000], "outbound": "direct" })),
        (
            "invert",
            json!({ "domain": "a.com", "invert": "yes", "outbound": "direct" }),
        ),
        (
            "ip_is_private",
            json!({ "ip_is_private": "true", "outbound": "direct" }),
        ),
        (
            "clash_mode",
            json!({ "clash_mode": 123, "outbound": "direct" }),
        ),
        (
            "rules",
            json!({ "type": "logical", "mode": "and", "rules": "nope", "outbound": "direct" }),
        ),
        ("action", json!({ "domain": "a.com", "action": 123 })),
        ("outbound", json!({ "domain": "a.com", "outbound": 123 })),
    ];
    for (field, rule) in bad_rules {
        let cfg = json!({
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "final": "direct", "rules": [rule] }
        });
        assert_reject(&cfg, field);
    }

    // Action-scoped fields on wrong actions
    let scoped_bad: &[(&str, Value)] = &[
        (
            "outbound",
            json!({ "domain": "a.com", "action": "reject", "outbound": "direct" }),
        ),
        (
            "outbound",
            json!({ "domain": "a.com", "action": "sniff", "outbound": "direct" }),
        ),
        (
            "server",
            json!({ "domain": "a.com", "action": "route", "outbound": "direct", "server": "loc" }),
        ),
        (
            "strategy",
            json!({ "domain": "a.com", "action": "route", "outbound": "direct", "strategy": "ipv4_only" }),
        ),
        (
            "disable_cache",
            json!({ "domain": "a.com", "action": "route", "outbound": "direct", "disable_cache": true }),
        ),
        (
            "sniffer",
            json!({ "domain": "a.com", "action": "route", "outbound": "direct", "sniffer": ["tls"] }),
        ),
        (
            "override_destination",
            json!({ "domain": "a.com", "action": "route", "outbound": "direct", "override_destination": true }),
        ),
        (
            "method",
            json!({ "domain": "a.com", "action": "route", "outbound": "direct", "method": "drop" }),
        ),
        (
            "no_drop",
            json!({ "domain": "a.com", "action": "route", "outbound": "direct", "no_drop": true }),
        ),
    ];
    for (field, rule) in scoped_bad {
        let cfg = json!({
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "final": "direct", "rules": [rule] }
        });
        assert_reject(&cfg, field);
    }

    // Valid clash_mode rule passes check()
    let valid_clash_mode = json!({
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" }
        ],
        "route": {
            "final": "direct",
            "rules": [
                { "clash_mode": "global", "outbound": "block" }
            ]
        }
    });
    assert!(check(&valid_clash_mode).is_ok());
}

#[test]
fn reject_38_inbound_users_non_string_credentials() {
    assert_reject(
        &json!({
            "inbounds": [{
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": 1080,
                "users": [{ "username": 123, "password": "pw" }]
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "username",
    );
    assert_reject(
        &json!({
            "inbounds": [{
                "type": "http",
                "tag": "http-in",
                "listen": "127.0.0.1",
                "listen_port": 8080,
                "users": [{ "username": "alice", "password": true }]
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "password",
    );
}

#[test]
fn reject_39_duplicate_tags_inbound_outbound_dns() {
    // Duplicate inbound tag
    assert_reject(
        &json!({
            "inbounds": [
                { "type": "socks", "tag": "dup-in", "listen": "127.0.0.1", "listen_port": 1080 },
                { "type": "http", "tag": "dup-in", "listen": "127.0.0.1", "listen_port": 8080 }
            ],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "dup-in",
    );

    // Duplicate outbound tag
    assert_reject(
        &json!({
            "outbounds": [
                { "type": "direct", "tag": "dup-out" },
                { "type": "block", "tag": "dup-out" }
            ]
        }),
        "dup-out",
    );

    // Duplicate endpoint + outbound tag
    assert_reject(
        &json!({
            "endpoints": [{
                "type": "wireguard",
                "tag": "shared-tag",
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "peers": [{
                    "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                    "address": "1.2.3.4",
                    "port": 51820
                }]
            }],
            "outbounds": [
                { "type": "direct", "tag": "shared-tag" }
            ]
        }),
        "shared-tag",
    );

    // Duplicate DNS server tag
    assert_reject(
        &json!({
            "dns": {
                "servers": [
                    { "type": "local", "tag": "dup-dns" },
                    { "type": "local", "tag": "dup-dns" }
                ]
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        }),
        "dup-dns",
    );
}

#[test]
fn hy2_bandwidth_fields_accepted_and_invalid_rejected() {
    // Wired in quic_proto (negotiation + Brutal-like CC): inbound
    // up/down/ignore_client_bandwidth and outbound up/down must pass
    // check, including 0 (= unlimited/BBR upstream semantics).
    let ok = json!({
        "inbounds": [{
            "type": "hysteria2", "tag": "hy2-in",
            "listen": "127.0.0.1", "listen_port": 24443,
            "users": [{ "password": "secret" }],
            "up_mbps": 50, "down_mbps": 100,
            "ignore_client_bandwidth": true,
            "tls": { "enabled": true, "server_name": "example.com" }
        }],
        "outbounds": [{
            "type": "hysteria2", "tag": "hy2-out",
            "server": "127.0.0.1", "server_port": 24443,
            "password": "secret",
            "up_mbps": 20, "down_mbps": 0,
            "tls": { "enabled": true, "server_name": "example.com", "insecure": true }
        }]
    });
    assert!(check(&ok).is_ok(), "hy2 bandwidth config must pass check()");

    // Negative / fractional / string bandwidth would be silently read
    // as 0 (unlimited) by the runtime reader: loud-fail instead.
    for (field, val) in [
        ("up_mbps", json!(-5)),
        ("down_mbps", json!(1.5)),
        ("up_mbps", json!("50")),
    ] {
        let mut cfg = ok.clone();
        cfg["inbounds"][0][field] = val.clone();
        assert_reject(&cfg, field);
        let mut cfg = ok.clone();
        cfg["outbounds"][0][field] = val;
        assert_reject(&cfg, field);
    }
    let mut cfg = ok.clone();
    cfg["inbounds"][0]["ignore_client_bandwidth"] = json!("yes");
    assert_reject(&cfg, "ignore_client_bandwidth");
}

#[test]
fn naive_and_ss_udp_over_tcp_accepted_socks_rejected() {
    // naive + shadowsocks outbound UoT v1/v2 is implemented
    // (proto_naive / proto_ss via crate::uot); check must accept it.
    for uot in [
        json!(true),
        json!({ "enabled": true, "version": 1 }),
        json!({ "enabled": true, "version": 2 }),
        json!({ "enabled": true, "version": 0 }),
        json!(false),
    ] {
        let cfg = json!({
            "outbounds": [{
                "type": "naive", "tag": "n",
                "server": "127.0.0.1", "server_port": 443,
                "username": "u", "password": "p",
                "tls": { "enabled": true, "server_name": "localhost" },
                "udp_over_tcp": uot
            }]
        });
        assert!(check(&cfg).is_ok(), "naive udp_over_tcp must pass check()");
    }
    for uot in [
        json!(true),
        json!({ "enabled": true, "version": 1 }),
        json!({ "enabled": true, "version": 2 }),
    ] {
        let cfg = json!({
            "outbounds": [{
                "type": "shadowsocks", "tag": "ss",
                "server": "127.0.0.1", "server_port": 8388,
                "method": "aes-128-gcm", "password": "secret",
                "udp_over_tcp": uot
            }]
        });
        assert!(check(&cfg).is_ok(), "ss udp_over_tcp must pass check()");
    }
    // Unknown version / non-bool enabled loud-fail (mirrors runtime).
    assert_reject(
        &json!({
            "outbounds": [{
                "type": "naive", "tag": "n",
                "server": "127.0.0.1", "server_port": 443,
                "tls": { "enabled": true, "server_name": "localhost" },
                "udp_over_tcp": { "enabled": true, "version": 3 }
            }]
        }),
        "udp_over_tcp",
    );
    assert_reject(
        &json!({
            "outbounds": [{
                "type": "naive", "tag": "n",
                "server": "127.0.0.1", "server_port": 443,
                "tls": { "enabled": true, "server_name": "localhost" },
                "udp_over_tcp": { "enabled": "true" }
            }]
        }),
        "udp_over_tcp",
    );
    // socks UoT is not implemented: keep loud-reject.
    assert_reject(
        &json!({
            "outbounds": [{
                "type": "socks", "tag": "s",
                "server": "127.0.0.1", "server_port": 1080,
                "udp_over_tcp": true
            }]
        }),
        "udp_over_tcp",
    );
}

#[test]
fn reject_tun_wrong_typed_unimplemented_fields() {
    // TUN-LOUD-01: wrong JSON type must not bypass loud-fail.
    for (extra, name) in [
        (json!({"auto_redirect": "true"}), "auto_redirect"),
        (json!({"auto_redirect": 1}), "auto_redirect"),
        (json!({"udp_nat_max": "1024"}), "udp_nat_max"),
        (json!({"strict_route": "true"}), "strict_route"),
        (json!({"mtu": "1400"}), "mtu"),
        // correct-typed unimplemented field still rejected
        (json!({"auto_redirect": true}), "auto_redirect"),
    ] {
        let mut tun = json!({"type": "tun", "tag": "tun-in",
                             "address": ["172.18.0.1/30"]});
        tun.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let cfg = json!({
            "inbounds": [tun],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        assert_reject(&cfg, name);
    }
    // Implemented fields with correct types still pass check().
    let cfg = json!({
        "inbounds": [{"type": "tun", "tag": "tun-in",
                      "address": ["172.18.0.1/30"], "mtu": 1400,
                      "auto_route": false}],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(
        check(&cfg).is_ok(),
        "valid tun config must pass: {:?}",
        check(&cfg).err()
    );
}

#[test]
fn reject_wireguard_wrong_typed_system() {
    let cfg = json!({
        "endpoints": [{"type": "wireguard", "tag": "wg", "system": "true",
                       "address": ["10.0.0.1/32"]}],
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert_reject(&cfg, "system");
}

// ---------------------------------------------------------------------------
// Round-4 review (P2x8): narrowing wrap, validate generic-gate type
// checks, and implemented-field strict reads. Default-like wrong
// types (false/0/"") and wrap values must loud-fail naming the field.
// ---------------------------------------------------------------------------

#[test]
fn reject_r4_narrowing_wrap() {
    // TUN mtu 4294968796 wraps to 1500 via `as u32`.
    assert_reject(
        &json!({
            "inbounds": [{"type": "tun", "tag": "tun-in",
                          "address": ["172.18.0.1/30"], "mtu": 4294968796u64}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "mtu",
    );
    // WireGuard peer port 65537 wraps to 1 via `as u16`.
    assert_reject(
        &json!({
            "endpoints": [{"type": "wireguard", "tag": "wg",
                           "address": ["10.0.0.1/32"],
                           "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                           "peers": [{"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                      "address": "127.0.0.1", "port": 65537,
                                      "allowed_ips": ["0.0.0.0/0"]}]}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "port",
    );
    // OpenVPN key_direction 257 wraps to 1 via `as u8`.
    assert_reject(
        &json!({
            "outbounds": [{"type": "openvpn", "tag": "ovpn",
                           "server": "127.0.0.1", "server_port": 1194,
                           "key_direction": 257}]
        }),
        "key_direction",
    );
    // server_port / listen_port wrap.
    assert_reject(
        &json!({
            "outbounds": [{"type": "socks", "tag": "s",
                           "server": "127.0.0.1", "server_port": 65537}]
        }),
        "server_port",
    );
    assert_reject(
        &json!({
            "inbounds": [{"type": "socks", "tag": "in", "listen_port": 65537}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "listen_port",
    );
}

#[test]
fn reject_r4_validate_generic_gate_wrong_types() {
    // Named examples: WG routing_mark:false, VLESS network:false.
    assert_reject(
        &json!({
            "endpoints": [{"type": "wireguard", "tag": "wg",
                           "address": ["10.0.0.1/32"], "routing_mark": false}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "routing_mark",
    );
    assert_reject(
        &json!({
            "outbounds": [{"type": "vless", "tag": "v", "server": "127.0.0.1",
                           "server_port": 443,
                           "uuid": "00000000-0000-0000-0000-000000000001",
                           "network": false}]
        }),
        "network",
    );
    // Generic dial / listen / tls / route / transport / multiplex gates.
    for (cfg, name) in [
        (
            json!({"outbounds": [{"type": "direct", "tag": "direct",
                                  "routing_mark": false}]}),
            "routing_mark",
        ),
        (
            json!({"outbounds": [{"type": "direct", "tag": "direct",
                                  "bind_interface": 0}]}),
            "bind_interface",
        ),
        (
            json!({"inbounds": [{"type": "socks", "tag": "in", "listen_port": 1080,
                                 "sniff": 0}],
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "sniff",
        ),
        (
            json!({"outbounds": [{"type": "trojan", "tag": "t", "server": "127.0.0.1",
                                  "server_port": 443, "password": "x",
                                  "tls": {"enabled": true, "disable_sni": 0}}]}),
            "disable_sni",
        ),
        (
            json!({"outbounds": [{"type": "trojan", "tag": "t", "server": "127.0.0.1",
                                  "server_port": 443, "password": "x",
                                  "tls": {"enabled": "true"}}]}),
            "enabled",
        ),
        (
            json!({"route": {"auto_detect_interface": 0},
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "auto_detect_interface",
        ),
        (
            json!({"route": {"rules": [{"process_name": false,
                                        "outbound": "direct"}]},
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "process_name",
        ),
        (
            json!({"route": {"rules": [{"ip_version": false,
                                        "outbound": "direct"}]},
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "ip_version",
        ),
        (
            json!({"outbounds": [{"type": "vless", "tag": "v", "server": "127.0.0.1",
                                  "server_port": 443,
                                  "uuid": "00000000-0000-0000-0000-000000000001",
                                  "transport": {"type": "ws",
                                                "early_data_header_name": false}}]}),
            "early_data_header_name",
        ),
        (
            json!({"outbounds": [{"type": "vless", "tag": "v", "server": "127.0.0.1",
                                  "server_port": 443,
                                  "uuid": "00000000-0000-0000-0000-000000000001",
                                  "multiplex": {"enabled": "false"}}]}),
            "enabled",
        ),
        (
            json!({"experimental": {"debug": {"gc_percent": false}},
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "gc_percent",
        ),
        (
            json!({"experimental": {"clash_api":
                        {"external_ui_download_url": false}},
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "external_ui_download_url",
        ),
        (
            json!({"ntp": {"enabled": false, "server": 123},
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "server",
        ),
        (
            json!({"dns": {"servers": [{"type": "udp", "tag": "u",
                                        "server": "8.8.8.8", "detour": false}]},
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "detour",
        ),
        (
            json!({"outbounds": [{"type": "shadowsocks", "tag": "ss",
                                  "server": "127.0.0.1", "server_port": 8388,
                                  "method": "aes-128-gcm", "password": "x",
                                  "detour": false}]}),
            "detour",
        ),
    ] {
        assert_reject(&cfg, name);
    }
    // Correctly-typed defaults on unwired fields still pass.
    let cfg = json!({
        "outbounds": [{"type": "direct", "tag": "direct", "routing_mark": 0}]
    });
    assert!(
        check(&cfg).is_ok(),
        "routing_mark: 0 must pass: {:?}",
        check(&cfg).err()
    );
}

#[test]
fn reject_r4_implemented_field_wrong_types() {
    for (cfg, name) in [
        // OpenVPN string fields.
        (
            json!({"outbounds": [{"type": "openvpn", "tag": "o",
                                  "server": "127.0.0.1", "server_port": 1194,
                                  "username": 123}]}),
            "username",
        ),
        (
            json!({"outbounds": [{"type": "openvpn", "tag": "o",
                                  "server": "127.0.0.1", "server_port": 1194,
                                  "protocol": 123}]}),
            "protocol",
        ),
        // VMess alter_id / security, outbound and inbound users.
        (
            json!({"outbounds": [{"type": "vmess", "tag": "v", "server": "127.0.0.1",
                                  "server_port": 443,
                                  "uuid": "00000000-0000-0000-0000-000000000001",
                                  "alter_id": "5"}]}),
            "alter_id",
        ),
        (
            json!({"outbounds": [{"type": "vmess", "tag": "v", "server": "127.0.0.1",
                                  "server_port": 443,
                                  "uuid": "00000000-0000-0000-0000-000000000001",
                                  "security": 123}]}),
            "security",
        ),
        (
            json!({"inbounds": [{"type": "vmess", "tag": "in", "listen_port": 10086,
                                 "users": [{"uuid": "00000000-0000-0000-0000-000000000001",
                                            "alter_id": "5"}]}],
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "alter_id",
        ),
        // VLESS inbound flow, root and users.
        (
            json!({"inbounds": [{"type": "vless", "tag": "in", "listen_port": 443,
                                 "uuid": "00000000-0000-0000-0000-000000000001",
                                 "flow": false}],
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "flow",
        ),
        (
            json!({"inbounds": [{"type": "vless", "tag": "in", "listen_port": 443,
                                 "users": [{"uuid": "00000000-0000-0000-0000-000000000001",
                                            "flow": false}]}],
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "flow",
        ),
        // ShadowTLS version / strict_mode / tls.insecure.
        (
            json!({"outbounds": [{"type": "shadowtls", "tag": "st",
                                  "server": "127.0.0.1", "server_port": 443,
                                  "version": "3", "password": "x",
                                  "tls": {"enabled": true,
                                          "server_name": "example.com"}}]}),
            "version",
        ),
        (
            json!({"inbounds": [{"type": "shadowtls", "tag": "in",
                                 "listen_port": 443, "version": 3,
                                 "password": "x", "strict_mode": "true",
                                 "handshake": {"server": "127.0.0.1",
                                               "server_port": 443},
                                 "detour": "in"}],
                   "outbounds": [{"type": "direct", "tag": "direct"}]}),
            "strict_mode",
        ),
        (
            json!({"outbounds": [{"type": "shadowtls", "tag": "st",
                                  "server": "127.0.0.1", "server_port": 443,
                                  "version": 3, "password": "x",
                                  "tls": {"enabled": true,
                                          "server_name": "example.com",
                                          "insecure": "true"}}]}),
            "insecure",
        ),
    ] {
        assert_reject(&cfg, name);
    }
}
