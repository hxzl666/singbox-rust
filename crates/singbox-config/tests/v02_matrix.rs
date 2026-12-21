use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use concord_config::ProxyKind;
use rcgen::PublicKeyData;
use serde_json::{Value, json};
use singbox_config::diag::ErrorCode;
use singbox_config::srs::{
    LogicalMode, SrsDefaultRule, SrsLogicalRule, SrsRule, SrsRuleSet, encode_srs,
};
use singbox_config::{
    TranslateMode, translate_and_validate, translate_and_validate_with_mode,
    translate_and_validate_without_tsnet_gate,
};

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
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert_pem).unwrap();
    std::fs::write(&key_path, key_pem).unwrap();
    ("cert.pem".to_owned(), "key.pem".to_owned())
}

fn valid_reality_key() -> String {
    URL_SAFE_NO_PAD.encode([0x22u8; 32])
}

// =========================================================================
// T1: v0.1 Hardening Fixes (F1-F7) + v0.2 Negative Matrix
// =========================================================================

#[test]
fn t1_v01_hardening_f1_tls_disabled_conflicts() {
    for (tls_obj, expected_path) in [
        (
            json!({"enabled": false, "insecure": true}),
            "$.outbounds[0].tls.insecure",
        ),
        (
            json!({"enabled": false, "server_name": "example.com"}),
            "$.outbounds[0].tls.server_name",
        ),
        (
            json!({"enabled": false, "utls": {"enabled": true, "fingerprint": "chrome"}}),
            "$.outbounds[0].tls.utls",
        ),
        (
            json!({"enabled": false, "ech": {"enabled": true}}),
            "$.outbounds[0].tls.ech",
        ),
    ] {
        check_err(
            json!({
                "outbounds": [{
                    "type": "vless",
                    "tag": "v1",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": tls_obj
                }]
            }),
            expected_path,
            ErrorCode::Conflict,
        );
    }
}

#[test]
fn t1_v01_hardening_f2_ss_v2ray_plugin_allowlist() {
    check_err(
        json!({
            "outbounds": [{
                "type": "shadowsocks",
                "tag": "ss1",
                "server": "198.51.100.2",
                "server_port": 443,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "v2ray-plugin",
                "plugin_opts": "tls;bogus_key=123"
            }]
        }),
        "$.outbounds[0].plugin_opts",
        ErrorCode::UnsupportedValue,
    );

    check_err(
        json!({
            "outbounds": [{
                "type": "shadowsocks",
                "tag": "ss1",
                "server": "198.51.100.2",
                "server_port": 443,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "v2ray-plugin",
                "plugin_opts": "tls;loglevel=none"
            }]
        }),
        "$.outbounds[0].plugin_opts",
        ErrorCode::UnsupportedValue,
    );
}

#[test]
fn t1_v01_hardening_f3_route_rule_action_field_discipline() {
    // action: sniff + domain -> conflict
    check_err(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [{
                    "action": "sniff",
                    "domain": ["example.com"]
                }]
            }
        }),
        "$.route.rules[0]",
        ErrorCode::Conflict,
    );

    // action: sniff + outbound -> conflict
    check_err(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [{
                    "action": "sniff",
                    "outbound": "direct"
                }]
            }
        }),
        "$.route.rules[0].outbound",
        ErrorCode::Conflict,
    );

    // action: route + method -> conflict
    check_err(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [{
                    "action": "route",
                    "domain": ["example.com"],
                    "outbound": "direct",
                    "method": "drop"
                }]
            }
        }),
        "$.route.rules[0].method",
        ErrorCode::Conflict,
    );
}

#[test]
fn t1_v01_hardening_f4_dns_detour_and_empty_rule() {
    // detour on local / fakeip / rcode:// -> conflict
    for srv in [
        json!({"tag": "s1", "type": "local", "detour": "direct"}),
        json!({"tag": "s1", "type": "fakeip", "detour": "direct"}),
        json!({"tag": "s1", "address": "rcode://refused", "detour": "direct"}),
    ] {
        check_err(
            json!({
                "dns": {"servers": [srv]},
                "outbounds": [{"type": "direct", "tag": "direct"}]
            }),
            "$.dns.servers[0].detour",
            ErrorCode::Conflict,
        );
    }

    // Empty-matcher non-fakeip dns rule at end acts as match-all (not silently dropped!)
    let t = check_ok(json!({
        "dns": {
            "servers": [
                {"tag": "d1", "type": "udp", "server": "1.1.1.1"}
            ],
            "rules": [
                {"domain_suffix": ["ok.example"], "server": "d1"},
                {"action": "reject"}
            ]
        },
        "outbounds": [{"type": "direct", "tag": "direct"}]
    }));
    assert!(
        t.yaml.contains("rcode://refused"),
        "expected empty reject dns rule to emit rcode://refused:\n{}",
        t.yaml
    );

    // Empty-matcher non-fakeip rule preceding a specific rule -> Conflict
    check_err(
        json!({
            "dns": {
                "servers": [
                    {"tag": "d1", "type": "udp", "server": "1.1.1.1"}
                ],
                "rules": [
                    {"action": "reject"},
                    {"domain_suffix": ["ok.example"], "server": "d1"}
                ]
            },
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        "$.dns.rules[0]",
        ErrorCode::Conflict,
    );
}

#[test]
fn t1_v01_hardening_f7_wireguard_conflicts() {
    let wg_priv = STANDARD.encode([0x33u8; 32]);
    let wg_pub = STANDARD.encode([0x44u8; 32]);

    // >1 IPv4 CIDR -> engine_unsupported
    check_err(
        json!({
            "outbounds": [{
                "type": "wireguard",
                "tag": "wg1",
                "private_key": wg_priv,
                "local_address": ["10.0.0.2/32", "10.0.0.3/32"],
                "server": "198.51.100.7",
                "server_port": 51820,
                "peer_public_key": wg_pub
            }]
        }),
        "$.outbounds[0].local_address",
        ErrorCode::EngineUnsupported,
    );

    // Simultaneous peers[] and top-level peer fields -> conflict
    check_err(
        json!({
            "outbounds": [{
                "type": "wireguard",
                "tag": "wg1",
                "private_key": wg_priv,
                "local_address": ["10.0.0.2/32"],
                "server": "198.51.100.7",
                "server_port": 51820,
                "peer_public_key": wg_pub,
                "peers": [{
                    "server": "198.51.100.8",
                    "server_port": 51820,
                    "public_key": wg_pub
                }]
            }]
        }),
        "$.outbounds[0].peers",
        ErrorCode::Conflict,
    );
}

#[test]
fn t1_v02_negative_matrix() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());

    // Server inbound transport http / httpupgrade -> engine_unsupported
    for tr_type in ["http", "httpupgrade"] {
        check_err_in(
            json!({
                "inbounds": [{
                    "type": "vmess",
                    "tag": "vm-in",
                    "listen": "127.0.0.1",
                    "listen_port": 10086,
                    "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                    "transport": {"type": tr_type, "path": "/p"}
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}]
            }),
            dir.path(),
            "$.inbounds[0].transport.type",
            ErrorCode::EngineUnsupported,
        );
    }

    // Server inbound vmess alterId > 0 -> engine_unsupported
    check_err_in(
        json!({
            "inbounds": [{
                "type": "vmess",
                "tag": "vm-in",
                "listen": "127.0.0.1",
                "listen_port": 10086,
                "users": [{"uuid": "11111111-2222-3333-4444-555555555555", "alterId": 64}]
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        dir.path(),
        "$.inbounds[0].users[0].alterId",
        ErrorCode::EngineUnsupported,
    );

    // Server inbound hysteria2 masquerade type string -> engine_unsupported
    check_err_in(
        json!({
            "inbounds": [{
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "127.0.0.1",
                "listen_port": 45896,
                "users": [{"password": "p"}],
                "masquerade": {"type": "string", "status_code": 404, "content": "nope"},
                "tls": {"enabled": true}
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        dir.path(),
        "$.inbounds[0].masquerade.type",
        ErrorCode::EngineUnsupported,
    );

    // Server inbound hysteria2 tls.ech.enabled: true -> engine_unsupported
    check_err_in(
        json!({
            "inbounds": [{
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "127.0.0.1",
                "listen_port": 45896,
                "users": [{"password": "p"}],
                "tls": {
                    "enabled": true,
                    "ech": {"enabled": true, "key": "dummy"}
                }
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        dir.path(),
        "$.inbounds[0].tls.ech",
        ErrorCode::EngineUnsupported,
    );

    // Server inbound shadowtls detour targeting socks -> engine_unsupported
    check_err_in(
        json!({
            "inbounds": [
                {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080},
                {
                    "type": "shadowtls",
                    "tag": "stls-in",
                    "listen": "127.0.0.1",
                    "listen_port": 8443,
                    "version": 3,
                    "users": [{"name": "u", "password": "p"}],
                    "handshake": {"server": "example.com", "server_port": 443},
                    "detour": "socks-in"
                }
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        dir.path(),
        "$.inbounds[1].detour",
        ErrorCode::EngineUnsupported,
    );

    // Server inbound shadowtls detour targeting TLS-enabled vmess -> conflict
    check_err_in(
        json!({
            "inbounds": [
                {
                    "type": "vmess",
                    "tag": "vm-tls",
                    "listen": "127.0.0.1",
                    "listen_port": 10087,
                    "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                    "tls": {
                        "enabled": true,
                        "certificate_path": cert_rel,
                        "key_path": key_rel
                    }
                },
                {
                    "type": "shadowtls",
                    "tag": "stls-in",
                    "listen": "127.0.0.1",
                    "listen_port": 8443,
                    "version": 3,
                    "users": [{"name": "u", "password": "p"}],
                    "handshake": {"server": "example.com", "server_port": 443},
                    "detour": "vm-tls"
                }
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        dir.path(),
        "$.inbounds[1].detour",
        ErrorCode::Conflict,
    );

    // Outbound shadowtls referenced directly in route.final or selector -> engine_unsupported
    check_err(
        json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "shadowtls",
                    "tag": "stls-out",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "version": 3,
                    "password": "secret",
                    "tls": {"enabled": true, "server_name": "example.com"}
                }
            ],
            "route": {"final": "stls-out"}
        }),
        "$.route.final",
        ErrorCode::EngineUnsupported,
    );

    check_err(
        json!({
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "sel",
                    "outbounds": ["stls-out"]
                },
                {
                    "type": "shadowtls",
                    "tag": "stls-out",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "version": 3,
                    "password": "secret",
                    "tls": {"enabled": true, "server_name": "example.com"}
                }
            ]
        }),
        "$.outbounds[0].outbounds[0]",
        ErrorCode::EngineUnsupported,
    );

    // Outbound naive bbr2 / certificate / alpn -> engine_unsupported
    check_err(
        json!({
            "outbounds": [{
                "type": "naive",
                "tag": "n1",
                "server": "198.51.100.1",
                "server_port": 443,
                "quic": true,
                "quic_congestion_control": "bbr2",
                "tls": {"enabled": true, "server_name": "example.com"}
            }]
        }),
        "$.outbounds[0].quic_congestion_control",
        ErrorCode::EngineUnsupported,
    );

    check_err(
        json!({
            "outbounds": [{
                "type": "naive",
                "tag": "n1",
                "server": "198.51.100.1",
                "server_port": 443,
                "tls": {"enabled": true, "server_name": "example.com", "alpn": ["h2"]}
            }]
        }),
        "$.outbounds[0].tls.alpn",
        ErrorCode::EngineUnsupported,
    );

    // route.default_domain_resolver referencing fakeip / disable_cache: true
    check_err(
        json!({
            "dns": {
                "servers": [{"tag": "fip", "type": "fakeip"}]
            },
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "default_domain_resolver": "fip"
            }
        }),
        "$.route.default_domain_resolver",
        ErrorCode::Conflict,
    );

    check_err(
        json!({
            "dns": {
                "servers": [{"tag": "d1", "type": "udp", "server": "1.1.1.1"}]
            },
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "default_domain_resolver": {
                    "server": "d1",
                    "disable_cache": true
                }
            }
        }),
        "$.route.default_domain_resolver.disable_cache",
        ErrorCode::UnsupportedValue,
    );

    // route.rules[].ip_version: 5 -> invalid_value
    check_err(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [{"ip_version": 5, "action": "reject"}]
            }
        }),
        "$.route.rules[0].ip_version",
        ErrorCode::InvalidValue,
    );

    // .srs bad magic, version 99, unsupported item 0x0E (package_name)
    let bad_magic = dir.path().join("bad_magic.srs");
    std::fs::write(&bad_magic, b"NOTSRS1234").unwrap();
    check_err_in(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rule_set": [{"type": "local", "tag": "s", "format": "binary", "path": "bad_magic.srs"}]
            }
        }),
        dir.path(),
        "$.route.rule_set[0].path",
        ErrorCode::InvalidValue,
    );

    let bad_ver = dir.path().join("bad_ver.srs");
    std::fs::write(&bad_ver, [b'S', b'R', b'S', 99u8, 0x78, 0x9c]).unwrap();
    check_err_in(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rule_set": [{"type": "local", "tag": "s", "format": "binary", "path": "bad_ver.srs"}]
            }
        }),
        dir.path(),
        "$.route.rule_set[0].path",
        ErrorCode::UnsupportedValue,
    );

    // Craft raw SRS with item 0x0E (package_name) -> engine_unsupported
    let mut raw_body = Vec::new();
    raw_body.push(1); // rule_count = 1
    raw_body.push(0x00); // default rule
    raw_body.push(0x0E); // package_name item
    raw_body.push(1); // 1 string
    raw_body.push(3); // len 3
    raw_body.extend_from_slice(b"app");
    raw_body.push(0xFF); // end items
    raw_body.push(0x00); // invert = false
    let mut enc =
        flate2::write::ZlibEncoder::new(vec![b'S', b'R', b'S', 1], flate2::Compression::default());
    std::io::Write::write_all(&mut enc, &raw_body).unwrap();
    let pkg_srs_bytes = enc.finish().unwrap();
    std::fs::write(dir.path().join("pkg.srs"), pkg_srs_bytes).unwrap();
    check_err_in(
        json!({
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rule_set": [{"type": "local", "tag": "s", "format": "binary", "path": "pkg.srs"}]
            }
        }),
        dir.path(),
        "$.route.rule_set[0].path",
        ErrorCode::EngineUnsupported,
    );
}

// =========================================================================
// T2: All 6 New Outbounds + endpoints[] Parse & build_outbound Dry-Run
// =========================================================================

#[test]
fn t2_v02_new_outbounds_and_endpoints_build_cleanly() {
    let wg_priv = STANDARD.encode([0x33u8; 32]);
    let wg_pub = STANDARD.encode([0x44u8; 32]);
    // Valid ECDSA P-256 SEC1 private key + SPKI public key (base64 DER) for MASQUE
    let masque_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pkcs8 = masque_kp.serialize_der();
    let d_pos = pkcs8.windows(2).position(|w| w == [0x04, 0x20]).unwrap();
    let d_bytes = &pkcs8[d_pos + 2..d_pos + 34];
    let mut sec1_inner = Vec::new();
    sec1_inner.extend_from_slice(&[0x02, 0x01, 0x01, 0x04, 0x20]);
    sec1_inner.extend_from_slice(d_bytes);
    sec1_inner.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    let mut sec1_der = vec![0x30, sec1_inner.len() as u8];
    sec1_der.extend_from_slice(&sec1_inner);
    let masque_priv_pem = STANDARD.encode(&sec1_der);
    let masque_pub_pem = STANDARD.encode(masque_kp.subject_public_key_info());

    let cfg = json!({
        "dns": {
            "servers": [
                {"tag": "local-dns", "type": "udp", "server": "1.1.1.1"}
            ]
        },
        "endpoints": [
            {
                "type": "wireguard",
                "tag": "wg-ep",
                "address": ["10.10.0.2/32", "fd00:10::2/128"],
                "private_key": wg_priv,
                "mtu": 1280,
                "peers": [{
                    "address": "198.51.100.10",
                    "port": 51820,
                    "public_key": wg_pub,
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "persistent_keepalive_interval": 25
                }]
            },
            {
                "type": "masque",
                "tag": "masque-ep",
                "server": "162.159.198.1",
                "server_port": 443,
                "private_key": masque_priv_pem,
                "public_key": masque_pub_pem,
                "address": ["172.16.0.2/32"],
                "mtu": 1280
            }
        ],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {
                "type": "anytls",
                "tag": "anytls-out",
                "server": "anytls.example.com",
                "server_port": 443,
                "password": "anytls-secret-password",
                "idle_session_check_interval": "30s",
                "idle_session_timeout": "60s",
                "min_idle_session": 2,
                "domain_resolver": "local-dns",
                "tls": {
                    "enabled": true,
                    "server_name": "anytls.example.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"}
                }
            },
            {
                "type": "naive",
                "tag": "naive-h2",
                "server": "198.51.100.20",
                "server_port": 443,
                "username": "alice",
                "password": "secret",
                "extra_headers": {"X-Custom": "1"},
                "udp_over_tcp": {"enabled": true, "version": 2},
                "tls": {"enabled": true, "server_name": "naive.example.com"}
            },
            {
                "type": "naive",
                "tag": "naive-h3",
                "server": "198.51.100.21",
                "server_port": 443,
                "username": "bob",
                "password": "secret",
                "quic": true,
                "quic_congestion_control": "bbr",
                "insecure_concurrency": 2,
                "stream_receive_window": "1mb",
                "quic_session_receive_window": 2097152,
                "tls": {"enabled": true, "server_name": "naive3.example.com"}
            },
            {
                "type": "shadowtls",
                "tag": "stls-v3",
                "server": "198.51.100.30",
                "server_port": 443,
                "version": 3,
                "password": "stls-password",
                "tls": {
                    "enabled": true,
                    "server_name": "www.microsoft.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"}
                }
            },
            {
                "type": "shadowsocks",
                "tag": "ss-via-stls",
                "method": "aes-128-gcm",
                "password": "ss-password",
                "detour": "stls-v3"
            },
            {
                "type": "vless",
                "tag": "vless-via-stls",
                "uuid": "11111111-2222-3333-4444-555555555555",
                "detour": "stls-v3"
            },
            {
                "type": "snell",
                "tag": "snell-via-stls",
                "psk": "snell-psk-value",
                "version": 4,
                "detour": "stls-v3"
            },
            {
                "type": "mieru",
                "tag": "mieru-tcp",
                "server": "198.51.100.40",
                "server_port": 9000,
                "transport": "tcp",
                "username": "muser",
                "password": "mpassword",
                "multiplexing": "MULTIPLEXING_MIDDLE",
                "handshake_mode": "HANDSHAKE_STANDARD"
            },
            {
                "type": "mieru",
                "tag": "mieru-udp",
                "server": "198.51.100.41",
                "port_range": "20000:20010",
                "transport": "UDP",
                "username": "muser2",
                "password": "mpassword2"
            },
            {
                "type": "snell",
                "tag": "snell-v4",
                "server": "198.51.100.50",
                "server_port": 6160,
                "psk": "snell-psk-v4",
                "version": 4,
                "obfs": {"mode": "tls", "host": "bing.com"}
            },
            {
                "type": "snell",
                "tag": "snell-v6",
                "server": "198.51.100.51",
                "server_port": 6161,
                "psk": "snell-psk-v6-0123456789",
                "version": 6,
                "mode": "default",
                "userkey": "uk-1234"
            },
            {
                "type": "masque",
                "tag": "masque-l4",
                "server": "198.51.100.60",
                "server_port": 443,
                "private_key": masque_priv_pem,
                "public_key": masque_pub_pem,
                "network": "h3-l4proxy",
                "sni": "masque.example.com"
            }
        ],
        "route": {
            "default_domain_resolver": "local-dns",
            "final": "anytls-out"
        }
    });

    let t = check_ok(cfg);
    assert!(t.profile.quarantined.is_empty());
    // shadowtls outbound itself is folded and NOT emitted as standalone proxy
    assert!(!t.profile.proxies.iter().any(|p| p.name == "stls-v3"));
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "anytls-out" && matches!(p.kind, ProxyKind::AnyTls(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "naive-h2" && matches!(p.kind, ProxyKind::Naive(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "naive-h3" && matches!(p.kind, ProxyKind::Naive(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "ss-via-stls" && matches!(p.kind, ProxyKind::Ss(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "vless-via-stls" && matches!(p.kind, ProxyKind::Vless(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "snell-via-stls" && matches!(p.kind, ProxyKind::Snell(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "mieru-tcp" && matches!(p.kind, ProxyKind::Mieru(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "mieru-udp" && matches!(p.kind, ProxyKind::Mieru(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "snell-v4" && matches!(p.kind, ProxyKind::Snell(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "snell-v6" && matches!(p.kind, ProxyKind::Snell(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "masque-ep" && matches!(p.kind, ProxyKind::Masque(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "masque-l4" && matches!(p.kind, ProxyKind::Masque(_)))
    );
    assert!(
        t.profile
            .proxies
            .iter()
            .any(|p| p.name == "wg-ep" && matches!(p.kind, ProxyKind::WireGuard(_)))
    );
    // Per-outbound domain_resolver emitted into proxy-server-nameserver-policy
    assert!(t.yaml.contains("proxy-server-nameserver-policy"));
    assert!(t.yaml.contains("anytls.example.com"));
}

#[test]
fn t2_tailscale_endpoint_schema_translation_and_fail_closed_tsnet_gate() {
    let cfg = json!({
        "endpoints": [{
            "type": "tailscale",
            "tag": "ts-ep",
            "state_directory": "ts-state",
            "auth_key": "tskey-auth-test",
            "control_url": "https://controlplane.tailscale.com",
            "hostname": "my-router",
            "ephemeral": true,
            "accept_routes": true,
            "exit_node": "100.64.0.1",
            "exit_node_allow_lan_access": true
        }],
        "outbounds": [
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "rules": [
                {"ip_cidr": ["100.64.0.0/10"], "outbound": "ts-ep"}
            ],
            "final": "direct"
        }
    });

    // 1. Without tsnet gate, schema translation & Concord load_raw MUST succeed with TAILSCALE target!
    let text = serde_json::to_string_pretty(&cfg).unwrap();
    let translated = translate_and_validate_without_tsnet_gate(&text, Path::new(".")).unwrap();
    let ts = translated
        .profile
        .mesh
        .tailscale
        .as_ref()
        .expect("mesh.tailscale translated");
    assert_eq!(ts.hostname, "my-router");
    assert_eq!(ts.state_dir, "ts-state");
    assert!(ts.ephemeral);
    assert!(ts.accept_routes);
    assert!(
        translated
            .yaml
            .contains("IP-CIDR,100.64.0.0/10,TAILSCALE,no-resolve")
    );

    // 2. Full translate_and_validate MUST fail closed when libconcord_tsnet.so is absent
    if !singbox_config::is_tsnet_available() {
        check_err(cfg, "$.endpoints[0]", ErrorCode::EngineUnsupported);
    }
}

// =========================================================================
// T3: All 10 Server Protocol Inbounds Parse & server::build Dry-Run
// =========================================================================

#[test]
fn t3_all_10_server_protocol_inbounds_build_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());
    let ss_2022_server_pass = STANDARD.encode([0x11u8; 16]);
    let ss_2022_user_pass = STANDARD.encode([0x22u8; 16]);
    let reality_priv = valid_reality_key();

    let cfg = json!({
        "inbounds": [
            // 1. anytls
            {
                "type": "anytls",
                "tag": "srv-anytls",
                "listen": "127.0.0.1",
                "listen_port": 12586,
                "users": [{"name": "u1", "password": "anytls-pass"}],
                "padding_scheme": [
                    "stop=8",
                    "0=30-30",
                    "1=100-400"
                ],
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_rel,
                    "key_path": key_rel
                }
            },
            // 2. hysteria2 (proxy masquerade + salamander)
            {
                "type": "hysteria2",
                "tag": "srv-hy2",
                "listen": "127.0.0.1",
                "listen_port": 45896,
                "users": [{"name": "h1", "password": "hy2-pass"}],
                "up_mbps": 100,
                "down_mbps": 200,
                "obfs": {"type": "salamander", "password": "obfs-secret"},
                "masquerade": {"type": "proxy", "url": "https://example.com"},
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_rel,
                    "key_path": key_rel
                }
            },
            // 3a. vmess WS (plain reverse-proxy mode)
            {
                "type": "vmess",
                "tag": "srv-vmess-ws",
                "listen": "127.0.0.1",
                "listen_port": 10086,
                "users": [{"name": "v1", "uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0}],
                "transport": {"type": "ws", "path": "/vmess-ws"}
            },
            // 3b. vmess gRPC + TLS
            {
                "type": "vmess",
                "tag": "srv-vmess-grpc",
                "listen": "127.0.0.1",
                "listen_port": 10087,
                "users": [{"uuid": "22222222-3333-4444-5555-666666666666"}],
                "transport": {"type": "grpc", "service_name": "vmess-grpc"},
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_rel,
                    "key_path": key_rel
                }
            },
            // 4a. vless Vision + REALITY
            {
                "type": "vless",
                "tag": "srv-vless-reality",
                "listen": "127.0.0.1",
                "listen_port": 10443,
                "users": [{"uuid": "33333333-4444-5555-6666-777777777777", "flow": "xtls-rprx-vision"}],
                "tls": {
                    "enabled": true,
                    "server_name": "www.example.com",
                    "reality": {
                        "enabled": true,
                        "handshake": {"server": "www.example.com", "server_port": 443},
                        "private_key": reality_priv,
                        "short_id": ["01234567"]
                    }
                }
            },
            // 4b. vless XHTTP + TLS
            {
                "type": "vless",
                "tag": "srv-vless-xhttp",
                "listen": "127.0.0.1",
                "listen_port": 10444,
                "users": [{"uuid": "44444444-5555-6666-7777-888888888888"}],
                "transport": {"type": "xhttp", "path": "/xhttp", "mode": "auto"},
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_rel,
                    "key_path": key_rel
                }
            },
            // 5. trojan TLS + WS
            {
                "type": "trojan",
                "tag": "srv-trojan",
                "listen": "127.0.0.1",
                "listen_port": 10445,
                "users": [{"name": "t1", "password": "trojan-pass"}],
                "transport": {"type": "ws", "path": "/trojan"},
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_rel,
                    "key_path": key_rel
                }
            },
            // 6. shadowsocks SS-2022 multi-user
            {
                "type": "shadowsocks",
                "tag": "srv-ss",
                "listen": "127.0.0.1",
                "listen_port": 18388,
                "method": "2022-blake3-aes-128-gcm",
                "password": ss_2022_server_pass,
                "users": [{"name": "alice", "password": ss_2022_user_pass}]
            },
            // 7. tuic v5
            {
                "type": "tuic",
                "tag": "srv-tuic",
                "listen": "127.0.0.1",
                "listen_port": 19443,
                "users": [{"uuid": "55555555-6666-7777-8888-999999999999", "password": "tuic-pass"}],
                "congestion_control": "bbr",
                "auth_timeout": "3s",
                "max_idle_time": "15s",
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_rel,
                    "key_path": key_rel
                }
            },
            // 8a. shadowtls v3 detour-folded onto detour-only shadowsocks (no listen_port)
            {
                "type": "shadowsocks",
                "tag": "ss-detour-only",
                "method": "aes-128-gcm",
                "password": "inner-ss-password"
            },
            {
                "type": "shadowtls",
                "tag": "srv-stls-ss",
                "listen": "127.0.0.1",
                "listen_port": 18443,
                "version": 3,
                "users": [{"name": "stls-u", "password": "stls-pass"}],
                "handshake": {"server": "www.example.com", "server_port": 443},
                "strict_mode": true,
                "detour": "ss-detour-only"
            },
            // 8b. shadowtls v3 detour-folded onto dual-listen vmess (with own listen_port)
            {
                "type": "vmess",
                "tag": "vm-dual",
                "listen": "127.0.0.1",
                "listen_port": 18444,
                "users": [{"uuid": "66666666-7777-8888-9999-aaaaaaaaaaaa"}]
            },
            {
                "type": "shadowtls",
                "tag": "srv-stls-vm",
                "listen": "127.0.0.1",
                "listen_port": 18445,
                "version": 3,
                "users": [{"name": "stls-v", "password": "stls-vpass"}],
                "handshake": {"server": "www.example.com", "server_port": 443},
                "detour": "vm-dual"
            },
            // 9a. mieru TCP
            {
                "type": "mieru",
                "tag": "srv-mieru-tcp",
                "listen": "127.0.0.1",
                "listen_port": 19001,
                "transport": "TCP",
                "users": [{"name": "m1", "password": "m1-password"}]
            },
            // 9b. mieru UDP
            {
                "type": "mieru",
                "tag": "srv-mieru-udp",
                "listen": "127.0.0.1",
                "listen_port": 19002,
                "transport": "udp",
                "users": [{"username": "m2", "password": "m2-password"}]
            },
            // 10. snell v4 + obfs
            {
                "type": "snell",
                "tag": "srv-snell",
                "listen": "127.0.0.1",
                "listen_port": 16160,
                "psk": "snell-server-psk",
                "version": 4,
                "obfs": {"mode": "http", "host": "bing.com"}
            }
        ],
        "outbounds": [
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "rules": [
                {"inbound": ["ss-detour-only"], "outbound": "direct"}
            ],
            "final": "direct"
        }
    });

    let t = check_ok_in(cfg, dir.path());
    assert!(t.profile.inbounds.skipped.is_empty());
    // 15 emitted listeners (16 inbounds minus detour-only ss-detour-only)
    assert_eq!(t.profile.inbounds.listeners.len(), 15);
    // Verify IN-NAME rewrite for detour-only target ss-detour-only -> srv-stls-ss
    assert!(
        t.yaml.contains("IN-NAME,srv-stls-ss,direct"),
        "expected IN-NAME rewrite in YAML:\n{}",
        t.yaml
    );
}

// =========================================================================
// T4: Synthetic MT3000 Production-Shape Config Check (~100 Outbounds + Servers)
// =========================================================================

#[test]
fn t4_synthetic_mt3000_prod_shape_config_check() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_rel, key_rel) = generate_test_cert_files(dir.path());

    // Write a local .srs binary rule-set
    let srs_bytes = encode_srs(&SrsRuleSet {
        version: 2,
        rules: vec![SrsRule::Default(SrsDefaultRule {
            domain: vec!["exact.prod.invalid".to_owned()],
            domain_suffix: vec!["blocked.prod.invalid".to_owned()],
            ..Default::default()
        })],
    })
    .unwrap();
    std::fs::write(dir.path().join("local-block.srs"), srs_bytes).unwrap();

    let mut outbounds: Vec<Value> = vec![
        json!({"type": "direct", "tag": "direct"}),
        json!({"type": "block", "tag": "block"}),
        json!({"type": "dns", "tag": "dns-out"}),
    ];

    let mut proxy_tags: Vec<String> = Vec::new();
    let wg_priv = STANDARD.encode([0x33u8; 32]);
    let wg_pub = STANDARD.encode([0x44u8; 32]);
    let reality_pk = valid_reality_key();

    // Generate 96 realistic proxy outbounds across protocols
    for i in 0..96 {
        let tag = format!("node-{i:02}");
        proxy_tags.push(tag.clone());
        let ob = match i % 10 {
            0 => json!({
                "type": "vless",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": true,
                    "server_name": "www.example.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"},
                    "reality": {"enabled": true, "public_key": reality_pk, "short_id": "a1b2"}
                }
            }),
            1 => json!({
                "type": "vless",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 443,
                "uuid": "22222222-3333-4444-5555-666666666666",
                "tls": {"enabled": true, "server_name": "xhttp.example.com"},
                "transport": {"type": "xhttp", "path": "/x", "mode": "auto"}
            }),
            2 => json!({
                "type": "vmess",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 443,
                "uuid": "33333333-4444-5555-6666-777777777777",
                "security": "auto",
                "tls": {"enabled": true, "server_name": "vm.example.com"},
                "transport": {"type": "ws", "path": "/ws"}
            }),
            3 => json!({
                "type": "trojan",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 443,
                "password": "tp",
                "tls": {"enabled": true, "server_name": "tr.example.com"}
            }),
            4 => json!({
                "type": "shadowsocks",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "sp"
            }),
            5 => json!({
                "type": "hysteria2",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 8443,
                "password": "hp",
                "obfs": {"type": "salamander", "password": "op"},
                "tls": {"enabled": true, "server_name": "hy2.example.com"}
            }),
            6 => json!({
                "type": "tuic",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 9443,
                "uuid": "44444444-5555-6666-7777-888888888888",
                "password": "tuicp",
                "congestion_control": "bbr",
                "tls": {"enabled": true, "server_name": "tuic.example.com"}
            }),
            7 => json!({
                "type": "anytls",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 12586,
                "password": "ap",
                "tls": {"enabled": true, "server_name": "anytls.example.com"}
            }),
            8 => json!({
                "type": "naive",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 443,
                "username": "u",
                "password": "p",
                "tls": {"enabled": true, "server_name": "naive.example.com"}
            }),
            _ => json!({
                "type": "wireguard",
                "tag": tag,
                "server": format!("198.51.100.{}", (i % 200) + 1),
                "server_port": 51820,
                "local_address": ["10.0.0.2/32"],
                "private_key": wg_priv,
                "peer_public_key": wg_pub
            }),
        };
        outbounds.push(ob);
    }

    outbounds.push(json!({
        "type": "urltest",
        "tag": "auto",
        "outbounds": proxy_tags,
        "interval": "3m",
        "tolerance": 50
    }));
    outbounds.push(json!({
        "type": "selector",
        "tag": "proxy",
        "outbounds": ["auto", "node-00", "direct"],
        "default": "auto"
    }));

    // Test both string and object forms of route.default_domain_resolver
    for ddr in [
        json!("alidns"),
        json!({"server": "alidns", "strategy": "ipv4_only", "client_subnet": "1.2.3.0/24"}),
    ] {
        let cfg = json!({
            "log": {"level": "info", "timestamp": true},
            "dns": {
                "servers": [
                    {"tag": "alidns", "type": "udp", "server": "223.5.5.5", "server_port": 53},
                    {"tag": "cf-doh", "type": "https", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "proxy"}
                ],
                "rules": [
                    {"domain_suffix": ["cn"], "server": "alidns"}
                ],
                "final": "cf-doh"
            },
            "inbounds": [
                {
                    "type": "anytls",
                    "tag": "anytls-in",
                    "listen": "::",
                    "listen_port": 12586,
                    "users": [{"name": "admin", "password": "anytls-secret"}],
                    "padding_scheme": ["stop=8", "0=30-30"],
                    "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel}
                },
                {
                    "type": "hysteria2",
                    "tag": "hy2-in",
                    "listen": "::",
                    "listen_port": 45896,
                    "users": [{"name": "admin", "password": "hy2-secret"}],
                    "up_mbps": 100,
                    "down_mbps": 300,
                    "obfs": {"type": "salamander", "password": "salamander-secret"},
                    "masquerade": "https://example.com",
                    "tls": {"enabled": true, "certificate_path": cert_rel, "key_path": key_rel}
                },
                {
                    "type": "vmess",
                    "tag": "vmess-ws-in",
                    "listen": "127.0.0.1",
                    "listen_port": 10086,
                    "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}],
                    "transport": {"type": "ws", "path": "/ray"}
                },
                {
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": 1080
                },
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": 7890
                }
            ],
            "outbounds": outbounds,
            "route": {
                "default_domain_resolver": ddr,
                "find_process": true,
                "rule_set": [
                    {
                        "type": "local",
                        "tag": "local-srs",
                        "format": "binary",
                        "path": "local-block.srs"
                    },
                    {
                        "type": "remote",
                        "tag": "remote-srs",
                        "format": "binary",
                        "url": "https://rules.example.invalid/geosite-ads.srs",
                        "download_detour": "proxy",
                        "update_interval": "12h"
                    }
                ],
                "rules": [
                    {"action": "sniff"},
                    {"protocol": "dns", "action": "hijack-dns"},
                    {"ip_version": 6, "action": "reject"},
                    {"ip_is_private": true, "outbound": "direct"},
                    {"rule_set": ["local-srs", "remote-srs"], "action": "reject"},
                    {
                        "type": "logical",
                        "mode": "and",
                        "rules": [
                            {"network": ["tcp"]},
                            {"port": [443], "domain_suffix": ["example.org"]}
                        ],
                        "outbound": "proxy"
                    },
                    {"action": "reject"}
                ],
                "final": "proxy"
            }
        });

        let t = check_ok_in(cfg, dir.path());
        assert!(t.profile.quarantined.is_empty());
        assert!(t.profile.inbounds.skipped.is_empty());
        assert_eq!(t.profile.inbounds.listeners.len(), 5);
        assert!(t.profile.proxies.len() >= 96);
        assert!(t.yaml.contains("IP-CIDR6,::/0,REJECT"));
        assert!(t.yaml.contains("GEOIP,LAN,direct"));
        assert!(t.yaml.contains("MATCH,REJECT"));
        assert!(t.yaml.contains("direct-nameserver"));
    }
}

// =========================================================================
// T5: Clean-Room .srs Binary Rule-Set Fixture Tests (v1, v2, v3 + Remote)
// =========================================================================

#[test]
fn t5_srs_binary_ruleset_v1_v2_v3_and_remote_modes() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Pure domain .srs (v1) -> behavior: domain
    let dom_srs = encode_srs(&SrsRuleSet {
        version: 1,
        rules: vec![SrsRule::Default(SrsDefaultRule {
            domain: vec!["exact.example.com".to_owned()],
            domain_suffix: vec!["sub.example.org".to_owned()],
            ..Default::default()
        })],
    })
    .unwrap();
    std::fs::write(dir.path().join("dom.srs"), dom_srs).unwrap();

    // 2. Pure IP CIDR .srs (v2) -> behavior: ipcidr
    let ip_srs = encode_srs(&SrsRuleSet {
        version: 2,
        rules: vec![SrsRule::Default(SrsDefaultRule {
            ip_cidr: vec!["203.0.113.0/24".to_owned(), "2001:db8::/32".to_owned()],
            ..Default::default()
        })],
    })
    .unwrap();
    std::fs::write(dir.path().join("ip.srs"), ip_srs).unwrap();

    // 3. Mixed + Logical + Invert .srs (v3) -> behavior: classical
    let mixed_srs = encode_srs(&SrsRuleSet {
        version: 3,
        rules: vec![
            SrsRule::Default(SrsDefaultRule {
                domain_keyword: vec!["ads".to_owned()],
                domain_regex: vec!["^track\\..*".to_owned()],
                source_ip_cidr: vec!["192.168.0.0/16".to_owned()],
                port: vec![443],
                port_range: vec!["8000:8080".to_owned()],
                ..Default::default()
            }),
            SrsRule::Logical(SrsLogicalRule {
                mode: LogicalMode::And,
                rules: vec![
                    SrsRule::Default(SrsDefaultRule {
                        network: vec!["tcp".to_owned()],
                        ..Default::default()
                    }),
                    SrsRule::Default(SrsDefaultRule {
                        domain_suffix: vec!["tracker.invalid".to_owned()],
                        ..Default::default()
                    }),
                ],
                invert: true,
            }),
        ],
    })
    .unwrap();
    std::fs::write(dir.path().join("mixed.srs"), mixed_srs).unwrap();

    let cfg = json!({
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "rule_set": [
                {"type": "local", "tag": "rs-dom", "format": "binary", "path": "dom.srs"},
                {"type": "local", "tag": "rs-ip", "format": "binary", "path": "ip.srs"},
                {"type": "local", "tag": "rs-mixed", "format": "binary", "path": "mixed.srs"},
                {
                    "type": "remote",
                    "tag": "rs-remote",
                    "format": "binary",
                    "url": "https://example.invalid/rules.srs",
                    "download_detour": "direct",
                    "update_interval": "6h"
                }
            ],
            "rules": [
                {"rule_set": ["rs-dom"], "action": "reject"},
                {"rule_set": ["rs-ip"], "rule_set_ip_cidr_match_source": true, "action": "reject"},
                {"rule_set": ["rs-mixed", "rs-remote"], "action": "reject"}
            ],
            "final": "direct"
        }
    });

    // Check mode (offline)
    let text = serde_json::to_string_pretty(&cfg).unwrap();
    let check_res =
        translate_and_validate_with_mode(&text, dir.path(), TranslateMode::Check).unwrap();
    assert_eq!(check_res.profile.rule_providers.len(), 4);
    assert_eq!(check_res.remote_rule_sets.len(), 1);
    assert_eq!(check_res.remote_rule_sets[0].tag, "rs-remote");
    assert_eq!(check_res.remote_rule_sets[0].update_interval_secs, 6 * 3600);
    assert!(check_res.yaml.contains("behavior: domain"));
    assert!(check_res.yaml.contains("behavior: ipcidr"));
    assert!(check_res.yaml.contains("RULE-SET,rs-ip,REJECT,src"));

    // Run mode emits `type: file` provider for rs-remote
    let run_res = translate_and_validate_with_mode(&text, dir.path(), TranslateMode::Run).unwrap();
    assert!(run_res.yaml.contains("type: file"));
    assert!(run_res.yaml.contains("cache/rule-sets/rs-remote-"));
    // Verify mixed.srs classical payload ORs same-family matchers (domain & port) rather than ANDing them
    assert!(
        check_res.yaml.contains(
            r#"AND,((OR,((DOMAIN-KEYWORD,ads),(DOMAIN-REGEX,^track\\..*))),(SRC-IP-CIDR,192.168.0.0/16),(OR,((DST-PORT,443),(DST-PORT,8000-8080))))"#
        ),
        "expected same-family OR inside mixed.srs classical rule, got:\n{}",
        check_res.yaml
    );
}

// =========================================================================
// P1-1 & P3-1 Regression Tests
// =========================================================================

#[test]
fn p1_1_regression_route_same_family_matchers_or_not_and() {
    let cfg = json!({
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "rule_set": [
                {
                    "type": "inline",
                    "tag": "inline-same-family",
                    "rules": [
                        {
                            "domain": ["exact.inline.invalid"],
                            "domain_suffix": ["suf.inline.invalid"]
                        },
                        {
                            "port": [443],
                            "port_range": ["8000:8080"]
                        }
                    ]
                }
            ],
            "rules": [
                {
                    "domain": ["localhost"],
                    "domain_suffix": ["other.invalid"],
                    "action": "reject"
                },
                {
                    "port": [443],
                    "port_range": ["8000:8080"],
                    "action": "reject"
                },
                {
                    "source_port": [12345],
                    "source_port_range": ["20000:20010"],
                    "action": "reject"
                },
                {
                    "domain": ["a.invalid"],
                    "domain_suffix": ["b.invalid"],
                    "domain_keyword": ["kw"],
                    "domain_regex": ["^re\\."],
                    "port": [80],
                    "port_range": ["8080:8090"],
                    "action": "reject"
                },
                {
                    "rule_set": ["inline-same-family"],
                    "action": "reject"
                }
            ],
            "final": "direct"
        }
    });

    let t = check_ok(cfg);
    assert!(
        t.yaml
            .contains("OR,((DOMAIN,localhost),(DOMAIN-SUFFIX,other.invalid)),REJECT"),
        "route domain+domain_suffix must OR not AND:\n{}",
        t.yaml
    );
    assert!(
        !t.yaml
            .contains("AND,((DOMAIN,localhost),(DOMAIN-SUFFIX,other.invalid))"),
        "route domain+domain_suffix must not AND:\n{}",
        t.yaml
    );
    assert!(
        t.yaml
            .contains("OR,((DST-PORT,443),(DST-PORT,8000-8080)),REJECT"),
        "route port+port_range must OR not AND:\n{}",
        t.yaml
    );
    assert!(
        t.yaml
            .contains("OR,((SRC-PORT,12345),(SRC-PORT,20000-20010)),REJECT"),
        "route source_port+source_port_range must OR not AND:\n{}",
        t.yaml
    );
    assert!(
        t.yaml.contains(
            r#"AND,((OR,((DOMAIN,a.invalid),(DOMAIN-SUFFIX,b.invalid),(DOMAIN-KEYWORD,kw),(DOMAIN-REGEX,^re\\.))),(OR,((DST-PORT,80),(DST-PORT,8080-8090)))),REJECT"#
        ),
        "cross-family rule must AND distinct families while ORing same-family matchers:\n{}",
        t.yaml
    );
    assert!(
        t.yaml
            .contains("OR,((DOMAIN,exact.inline.invalid),(DOMAIN-SUFFIX,suf.inline.invalid))"),
        "inline rule_set domain+domain_suffix must OR:\n{}",
        t.yaml
    );
    assert!(
        t.yaml.contains("OR,((DST-PORT,443),(DST-PORT,8000-8080))"),
        "inline rule_set port+port_range must OR:\n{}",
        t.yaml
    );
}

#[test]
fn p1_1_regression_remote_srs_domain_and_suffix_classical_or() {
    // Remote binary .srs files always translate via srs_to_classical_lines() into a classical text provider.
    let srs_bytes = encode_srs(&SrsRuleSet {
        version: 1,
        rules: vec![SrsRule::Default(SrsDefaultRule {
            domain: vec!["localhost".to_owned()],
            domain_suffix: vec!["other.invalid".to_owned()],
            ..Default::default()
        })],
    })
    .unwrap();
    let decoded = singbox_config::srs::parse_srs(&srs_bytes).unwrap();
    let lines = singbox_config::srs::srs_to_classical_lines(&decoded.rules);
    assert_eq!(
        lines,
        vec!["DOMAIN,localhost", "DOMAIN-SUFFIX,other.invalid"]
    );
    assert!(
        lines.iter().all(|l| !l.starts_with("AND,")),
        "remote .srs domain+domain_suffix must never emit AND: {lines:?}"
    );

    // Feed the exact classical text lines into a Concord rule-provider and verify Concord loads them cleanly.
    let dir = tempfile::tempdir().unwrap();
    let cache_rel = singbox_config::route::remote_ruleset_cache_rel_path("remote-dom-suf");
    let cache_abs = dir.path().join(&cache_rel);
    std::fs::create_dir_all(cache_abs.parent().unwrap()).unwrap();
    std::fs::write(&cache_abs, format!("{}\n", lines.join("\n"))).unwrap();

    let cfg = json!({
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "rule_set": [
                {
                    "type": "remote",
                    "tag": "remote-dom-suf",
                    "format": "binary",
                    "url": "https://example.invalid/dom-suf.srs"
                }
            ],
            "rules": [
                {"rule_set": ["remote-dom-suf"], "action": "reject"}
            ],
            "final": "direct"
        }
    });
    let text = serde_json::to_string_pretty(&cfg).unwrap();
    let run_res = translate_and_validate_with_mode(&text, dir.path(), TranslateMode::Run).unwrap();
    assert!(run_res.profile.quarantined.is_empty());
    assert_eq!(run_res.profile.rule_providers.len(), 1);
    assert_eq!(run_res.profile.rule_providers[0].name, "remote-dom-suf");
}

#[test]
fn p3_1_duplicate_endpoint_tag_no_spurious_unknown_field() {
    let cfg = json!({
        "outbounds": [{"type": "direct", "tag": "dup"}],
        "endpoints": [
            {
                "type": "wireguard",
                "tag": "dup",
                "address": ["10.0.0.2/32"],
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "peers": [
                    {
                        "address": "198.51.100.1",
                        "port": 51820,
                        "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                        "allowed_ips": ["0.0.0.0/0"]
                    }
                ]
            }
        ],
        "route": {"final": "dup"}
    });
    let text = serde_json::to_string_pretty(&cfg).unwrap();
    let Err(errs) = translate_and_validate(&text, Path::new(".")) else {
        panic!("expected duplicate endpoint tag error, got Ok");
    };
    assert_eq!(
        errs.len(),
        1,
        "duplicate endpoint tag should emit only the conflict diagnostic, got: {errs:?}"
    );
    assert_eq!(errs[0].path, "$.endpoints[0].tag");
    assert_eq!(errs[0].code, ErrorCode::Conflict);
}
