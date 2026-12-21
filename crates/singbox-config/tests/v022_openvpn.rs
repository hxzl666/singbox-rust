use std::path::Path;

use concord_config::ProxyKind;
use concord_config::proxy::OpenVpnOpts;
use serde_json::{Value, json};
use singbox_config::diag::ErrorCode;
use singbox_config::translate_and_validate;

fn ca_pem() -> String {
    rcgen::generate_simple_self_signed(vec!["openvpn.example.com".to_owned()])
        .unwrap()
        .cert
        .pem()
}

fn client_cert_key() -> (String, String) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["client.example.com".to_owned()]).unwrap();
    (certified.cert.pem(), certified.signing_key.serialize_pem())
}

fn static_key() -> String {
    let hex: String = (0..=255u8).map(|b| format!("{b:02x}")).collect();
    let lines: Vec<String> = hex
        .as_bytes()
        .chunks(32)
        .map(|c| std::str::from_utf8(c).unwrap().to_owned())
        .collect();
    format!(
        "-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n",
        lines.join("\n")
    )
}

fn config(outbound: Value) -> Value {
    json!({
        "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 7890}],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "ovpn"}
    })
}

fn minimal() -> Value {
    json!({
        "type": "openvpn", "tag": "ovpn",
        "server": "198.51.100.20", "server_port": 1194,
        "ca": ca_pem(), "username": "alice", "password": "secret"
    })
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

fn check_err(val: Value, expected_path: &str, expected_code: ErrorCode) {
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

fn opts(t: &singbox_config::TranslatedConfig) -> &OpenVpnOpts {
    let proxy = t
        .profile
        .proxies
        .iter()
        .find(|p| p.name == "ovpn")
        .expect("ovpn proxy");
    match &proxy.kind {
        ProxyKind::OpenVpn(o) => o,
        other => panic!("expected OpenVpn, got {other:?}"),
    }
}

#[test]
fn minimal_username_password() {
    let t = check_ok(config(minimal()));
    let o = opts(&t);
    assert_eq!(o.server, "198.51.100.20");
    assert_eq!(o.port, 1194);
    assert!(!o.tcp);
    assert_eq!(o.cipher, "AES-256-GCM");
    assert_eq!(o.auth, "SHA256");
    assert_eq!(o.username, "alice");
    assert!(o.ca.contains("BEGIN CERTIFICATE"));
}

#[test]
fn full_fields_translate() {
    let (cert, key) = client_cert_key();
    let mut ob = minimal();
    ob["proto"] = json!("TCP");
    ob["cipher"] = json!("aes-256-gcm");
    ob["data_ciphers"] = json!(["AES-256-GCM", "CHACHA20-POLY1305:AES-128-GCM"]);
    ob["data_ciphers_fallback"] = json!("AES-128-GCM");
    ob["auth"] = json!("SHA-1");
    ob["comp_lzo"] = json!(true);
    ob["certificate"] = json!(cert);
    ob["key"] = json!(key);
    ob["tls_auth"] = json!(static_key());
    ob["key_direction"] = json!(1);
    ob["ping"] = json!(10);
    ob["ping_restart"] = json!("60s");
    ob["tran_window"] = json!(3600);
    ob["handshake_timeout"] = json!(30);
    ob["mtu"] = json!(1400);
    ob["remote_dns_resolve"] = json!(true);
    ob["dns"] = json!(["1.1.1.1"]);
    ob["peer_info"] = json!({"IV_GUI_VER": "singbox-rust"});
    ob["congestion_controller"] = json!("bbr");
    ob["detour"] = json!("direct");
    let t = check_ok(config(ob));
    let o = opts(&t);
    assert!(o.tcp);
    assert_eq!(o.cipher, "AES-256-GCM");
    assert_eq!(
        o.data_ciphers,
        ["AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM"]
    );
    assert_eq!(o.data_ciphers_fallback, "AES-128-GCM");
    assert_eq!(o.auth, "SHA1");
    assert!(o.comp_lzo);
    assert!(o.cert.contains("BEGIN CERTIFICATE"));
    assert!(o.key.contains("PRIVATE KEY"));
    assert!(o.tls_auth.contains("Static key"));
    assert_eq!(o.key_direction, "1");
    assert_eq!(o.ping, 10);
    assert_eq!(o.ping_restart, 60);
    assert_eq!(o.tran_window, Some(3600));
    assert_eq!(o.handshake_timeout, 30);
    assert_eq!(o.mtu, 1400);
    assert!(o.remote_dns_resolve);
    assert_eq!(o.dns, ["1.1.1.1"]);
    assert_eq!(
        o.peer_info.get("IV_GUI_VER").map(String::as_str),
        Some("singbox-rust")
    );
    assert_eq!(o.ip_stack_congestion_controller, "bbr");
}

#[test]
fn path_fields_are_inlined() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = client_cert_key();
    std::fs::write(dir.path().join("ca.pem"), ca_pem()).unwrap();
    std::fs::write(dir.path().join("cert.pem"), &cert).unwrap();
    std::fs::write(dir.path().join("key.pem"), &key).unwrap();
    std::fs::write(dir.path().join("ta.key"), static_key()).unwrap();
    let ob = json!({
        "type": "openvpn", "tag": "ovpn",
        "server": "vpn.example.com", "server_port": 1194,
        "ca_path": "ca.pem", "certificate_path": "cert.pem", "key_path": "key.pem",
        "tls_auth_path": "ta.key", "key_direction": "0"
    });
    let t = check_ok_in(config(ob), dir.path());
    let o = opts(&t);
    assert!(o.ca.contains("BEGIN CERTIFICATE"));
    assert_eq!(o.cert, cert);
    assert_eq!(o.key, key);
    assert!(o.tls_auth.contains("Static key"));
    assert_eq!(o.key_direction, "0");
}

#[test]
fn missing_ca_and_missing_credentials() {
    let mut ob = minimal();
    ob.as_object_mut().unwrap().remove("ca");
    check_err(
        config(ob),
        "$.outbounds[0].ca",
        ErrorCode::MissingRequiredField,
    );

    let mut ob = minimal();
    ob.as_object_mut().unwrap().remove("username");
    ob.as_object_mut().unwrap().remove("password");
    check_err(
        config(ob),
        "$.outbounds[0].username",
        ErrorCode::MissingRequiredField,
    );

    let (cert, _key) = client_cert_key();
    let mut ob = minimal();
    ob["certificate"] = json!(cert);
    check_err(
        config(ob),
        "$.outbounds[0].key",
        ErrorCode::MissingRequiredField,
    );
}

#[test]
fn inline_and_path_conflict() {
    let mut ob = minimal();
    ob["ca_path"] = json!("ca.pem");
    check_err(config(ob), "$.outbounds[0].ca_path", ErrorCode::Conflict);
}

#[test]
fn tls_wrap_mutual_exclusion() {
    let mut ob = minimal();
    ob["tls_auth"] = json!(static_key());
    ob["tls_crypt"] = json!(static_key());
    check_err(config(ob), "$.outbounds[0].tls_crypt", ErrorCode::Conflict);

    let mut ob = minimal();
    ob["tls_crypt"] = json!(static_key());
    ob["tls_crypt_v2"] = json!(static_key());
    check_err(
        config(ob),
        "$.outbounds[0].tls_crypt_v2",
        ErrorCode::Conflict,
    );
}

#[test]
fn bad_enums_and_key_direction() {
    let mut ob = minimal();
    ob["proto"] = json!("sctp");
    check_err(config(ob), "$.outbounds[0].proto", ErrorCode::InvalidValue);

    let mut ob = minimal();
    ob["cipher"] = json!("BF-CBC");
    check_err(config(ob), "$.outbounds[0].cipher", ErrorCode::InvalidValue);

    let mut ob = minimal();
    ob["auth"] = json!("CRC32");
    check_err(config(ob), "$.outbounds[0].auth", ErrorCode::InvalidValue);

    let mut ob = minimal();
    ob["tls_auth"] = json!(static_key());
    ob["key_direction"] = json!(2);
    check_err(
        config(ob),
        "$.outbounds[0].key_direction",
        ErrorCode::InvalidValue,
    );

    let mut ob = minimal();
    ob["key_direction"] = json!(1);
    check_err(
        config(ob),
        "$.outbounds[0].key_direction",
        ErrorCode::Conflict,
    );
}

#[test]
fn unknown_and_unsupported_fields_rejected() {
    let mut ob = minimal();
    ob["bogus_field"] = json!(true);
    check_err(
        config(ob),
        "$.outbounds[0].bogus_field",
        ErrorCode::UnknownField,
    );

    // mihomo aliases are not part of this frontend's conventions
    // (server_port / certificate everywhere else), so they stay unknown.
    let mut ob = minimal();
    ob["port"] = json!(1194);
    check_err(config(ob), "$.outbounds[0].port", ErrorCode::UnknownField);

    let mut ob = minimal();
    ob["multiplex"] = json!({"enabled": true});
    check_err(
        config(ob),
        "$.outbounds[0].multiplex",
        ErrorCode::UnsupportedField,
    );
}

#[test]
fn missing_server_or_port() {
    let mut ob = minimal();
    ob.as_object_mut().unwrap().remove("server");
    check_err(
        config(ob),
        "$.outbounds[0].server",
        ErrorCode::MissingRequiredField,
    );

    let mut ob = minimal();
    ob.as_object_mut().unwrap().remove("server_port");
    check_err(
        config(ob),
        "$.outbounds[0].server_port",
        ErrorCode::MissingRequiredField,
    );
}

#[test]
fn cipher_policy_defaults_and_conflicts() {
    // Defaults: explicit AEAD policy, never engine empty-default.
    let t = check_ok(config(minimal()));
    let o = opts(&t);
    assert_eq!(o.cipher, "AES-256-GCM");
    assert_eq!(
        o.data_ciphers,
        ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]
    );
    assert_eq!(o.auth, "SHA256");
    // Local-DNS notice is non-silent.
    assert!(
        t.notices
            .iter()
            .any(|n| n.contains("remote_dns_resolve is off")),
        "notices: {:?}",
        t.notices
    );

    // cipher only -> data-ciphers pinned to it (no pushed-CBC downgrade).
    let mut ob = minimal();
    ob["cipher"] = json!("AES-128-GCM");
    let t = check_ok(config(ob));
    assert_eq!(opts(&t).data_ciphers, ["AES-128-GCM"]);

    // cipher != data_ciphers[0] -> conflict.
    let mut ob = minimal();
    ob["cipher"] = json!("AES-256-GCM");
    ob["data_ciphers"] = json!(["AES-128-GCM", "AES-256-GCM"]);
    check_err(config(ob), "$.outbounds[0].cipher", ErrorCode::Conflict);

    // CBC fallback refused; AEAD fallback outside policy refused.
    let mut ob = minimal();
    ob["data_ciphers_fallback"] = json!("AES-256-CBC");
    check_err(
        config(ob),
        "$.outbounds[0].data_ciphers_fallback",
        ErrorCode::UnsupportedValue,
    );
    let mut ob = minimal();
    ob["cipher"] = json!("AES-128-GCM");
    ob["data_ciphers_fallback"] = json!("AES-256-GCM");
    check_err(
        config(ob),
        "$.outbounds[0].data_ciphers_fallback",
        ErrorCode::Conflict,
    );

    // Explicit CBC policy accepted with notice; comp_lzo+CBC refused.
    let mut ob = minimal();
    ob["cipher"] = json!("AES-256-CBC");
    let t = check_ok(config(ob.clone()));
    assert_eq!(opts(&t).data_ciphers, ["AES-256-CBC"]);
    assert!(
        t.notices
            .iter()
            .any(|n| n.contains("CBC cipher explicitly"))
    );
    ob["comp_lzo"] = json!(true);
    check_err(config(ob), "$.outbounds[0].comp_lzo", ErrorCode::Conflict);
}

#[test]
fn dns_no_leak_consistency() {
    let mut ob = minimal();
    ob["remote_dns_resolve"] = json!(true);
    check_err(
        config(ob),
        "$.outbounds[0].dns",
        ErrorCode::MissingRequiredField,
    );

    let mut ob = minimal();
    ob["dns"] = json!(["1.1.1.1"]);
    check_err(
        config(ob),
        "$.outbounds[0].remote_dns_resolve",
        ErrorCode::Conflict,
    );

    let mut ob = minimal();
    ob["remote_dns_resolve"] = json!(true);
    ob["dns"] = json!(["dns.example.com"]);
    check_err(config(ob), "$.outbounds[0].dns[0]", ErrorCode::InvalidValue);

    let mut ob = minimal();
    ob["remote_dns_resolve"] = json!(true);
    ob["dns"] = json!(["udp://1.1.1.1:53", "tcp://[2606:4700:4700::1111]:53"]);
    check_ok(config(ob));
}

#[test]
fn injection_and_bounds_rejected() {
    let mut ob = minimal();
    ob["peer_info"] = json!({"x\nIV_PROTO": "99"});
    check_err(
        config(ob),
        "$.outbounds[0].peer_info",
        ErrorCode::InvalidValue,
    );

    let mut ob = minimal();
    ob["peer_info"] = json!({"IV_CIPHERS": "AES-256-CBC"});
    check_err(
        config(ob),
        "$.outbounds[0].peer_info",
        ErrorCode::InvalidValue,
    );

    let mut ob = minimal();
    ob["username"] = json!("alice\nIV_PROTO=99");
    check_err(
        config(ob),
        "$.outbounds[0].username",
        ErrorCode::InvalidValue,
    );

    let mut ob = minimal();
    ob["mtu"] = json!(576);
    check_err(config(ob), "$.outbounds[0].mtu", ErrorCode::InvalidValue);

    let mut ob = minimal();
    ob["server"] = json!("vpn example.com");
    check_err(config(ob), "$.outbounds[0].server", ErrorCode::InvalidValue);

    let mut ob = minimal();
    ob["tls_crypt_v2"] = json!(static_key());
    check_err(
        config(ob),
        "$.outbounds[0].tls_crypt_v2",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn secrets_never_in_diagnostics_or_notices() {
    const SENTINEL: &str = "SENTINEL-SECRET-7f3a9c";
    // Error config: bad CA + sentinel password/peer_info/tls_auth.
    let mut ob = minimal();
    ob["ca"] = json!(format!(
        "-----BEGIN CERTIFICATE-----\n{SENTINEL}\n-----END CERTIFICATE-----\n"
    ));
    ob["password"] = json!(SENTINEL);
    ob["peer_info"] = json!({"IV_GUI_VER": SENTINEL});
    ob["tls_auth"] = json!(format!(
        "-----BEGIN OpenVPN Static key V1-----\n{SENTINEL}\n-----END OpenVPN Static key V1-----\n"
    ));
    let text = serde_json::to_string_pretty(&config(ob)).unwrap();
    let errs = match translate_and_validate(&text, Path::new(".")) {
        Ok(_) => panic!("expected error"),
        Err(e) => e,
    };
    for d in &errs {
        assert!(!d.to_string().contains(SENTINEL), "leaked in diag: {d}");
    }
    // Valid config: notices must not carry secrets either.
    let mut ob = minimal();
    ob["password"] = json!(SENTINEL);
    ob["peer_info"] = json!({"IV_GUI_VER": SENTINEL});
    let t = check_ok(config(ob));
    assert!(t.notices.iter().all(|n| !n.contains(SENTINEL)));
}

#[test]
fn tls_auth_without_key_direction_notice() {
    let mut ob = minimal();
    ob["tls_auth"] = json!(static_key());
    let t = check_ok(config(ob));
    assert!(
        t.notices.iter().any(|n| n.contains("bidirectional slot-0")),
        "notices: {:?}",
        t.notices
    );
}

// ---------------------------------------------------------------------------
// Rework regression matrix (hermes-review P1-R1..R3, P2-R4..R10, P3-R11..R16)
// Runtime E2E rows (real OpenVPN 2.6.19 v3/v1/userpass/wrong-CA/no-leak) are
// covered by the acceptance fixture in reports-v022/acceptance/; the tests
// below cover every frontend-feasible row.
// ---------------------------------------------------------------------------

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

#[test]
fn single_ca_pinning_and_ca_only_notice() {
    // P1-R3: multi-root bundle refused at the exact field, inline and _path.
    let ca = ca_pem();
    let mut ob = minimal();
    ob["ca"] = json!(format!("{ca}{ca}"));
    check_err(config(ob), "$.outbounds[0].ca", ErrorCode::InvalidValue);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ca.pem"), format!("{ca}{ca}")).unwrap();
    let mut ob = minimal();
    ob.as_object_mut().unwrap().remove("ca");
    ob["ca_path"] = json!("ca.pem");
    check_err_in(
        config(ob),
        dir.path(),
        "$.outbounds[0].ca_path",
        ErrorCode::InvalidValue,
    );

    // Zero CERTIFICATE blocks refused in the frontend, not the engine.
    let mut ob = minimal();
    ob["ca"] = json!("not a pem at all");
    check_err(config(ob), "$.outbounds[0].ca", ErrorCode::InvalidValue);

    // Every openvpn outbound carries the CA-only/no-hostname notice.
    let t = check_ok(config(minimal()));
    assert!(
        t.notices
            .iter()
            .any(|n| n.contains("no hostname binding or revocation on any chain")),
        "notices: {:?}",
        t.notices
    );
}

#[test]
fn path_confinement_matrix() {
    let base = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("ca.pem"), ca_pem()).unwrap();
    std::fs::write(base.path().join("ca.pem"), ca_pem()).unwrap();

    let ob_with_ca_path = |p: &str| {
        let mut ob = minimal();
        ob.as_object_mut().unwrap().remove("ca");
        ob["ca_path"] = json!(p);
        config(ob)
    };

    // Relative ../ escape rejected.
    let escape = format!(
        "../{}/ca.pem",
        outside.path().file_name().unwrap().to_str().unwrap()
    );
    check_err_in(
        ob_with_ca_path(&escape),
        base.path(),
        "$.outbounds[0].ca_path",
        ErrorCode::InvalidValue,
    );

    // Absolute path outside base: allowed (explicit in config) + notice.
    let abs_outside = outside.path().join("ca.pem");
    let t = check_ok_in(ob_with_ca_path(abs_outside.to_str().unwrap()), base.path());
    assert!(
        t.notices
            .iter()
            .any(|n| n.contains("outside the -D working directory")),
        "notices: {:?}",
        t.notices
    );

    // Absolute path inside base: allowed, no outside notice.
    let abs_inside = base.path().join("ca.pem");
    let t = check_ok_in(ob_with_ca_path(abs_inside.to_str().unwrap()), base.path());
    assert!(
        !t.notices
            .iter()
            .any(|n| n.contains("outside the -D working directory")),
        "notices: {:?}",
        t.notices
    );

    // Missing _path file: one diagnostic at ca_path, no duplicate missing ca.
    let text = serde_json::to_string_pretty(&ob_with_ca_path("nope.pem")).unwrap();
    let errs = translate_and_validate(&text, base.path()).err().unwrap();
    assert!(
        errs.iter().any(|d| d.path == "$.outbounds[0].ca_path"),
        "errs: {errs:?}"
    );
    assert!(
        !errs
            .iter()
            .any(|d| d.path == "$.outbounds[0].ca" && d.code == ErrorCode::MissingRequiredField),
        "duplicate missing-ca diagnostic: {errs:?}"
    );

    // Oversized and invalid-UTF-8 files rejected at ca_path.
    std::fs::write(base.path().join("big.pem"), "x".repeat(1024 * 1024 + 1)).unwrap();
    check_err_in(
        ob_with_ca_path("big.pem"),
        base.path(),
        "$.outbounds[0].ca_path",
        ErrorCode::InvalidValue,
    );
    std::fs::write(base.path().join("bad.pem"), [0xff, 0xfe, 0xfd]).unwrap();
    check_err_in(
        ob_with_ca_path("bad.pem"),
        base.path(),
        "$.outbounds[0].ca_path",
        ErrorCode::InvalidValue,
    );

    #[cfg(unix)]
    {
        // Relative symlink escaping base rejected; in-base symlink accepted.
        std::os::unix::fs::symlink(&abs_outside, base.path().join("link-out.pem")).unwrap();
        check_err_in(
            ob_with_ca_path("link-out.pem"),
            base.path(),
            "$.outbounds[0].ca_path",
            ErrorCode::InvalidValue,
        );
        std::os::unix::fs::symlink("ca.pem", base.path().join("link-in.pem")).unwrap();
        check_ok_in(ob_with_ca_path("link-in.pem"), base.path());

        // FIFO rejected without hanging.
        let fifo = base.path().join("fifo.pem");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        check_err_in(
            ob_with_ca_path("fifo.pem"),
            base.path(),
            "$.outbounds[0].ca_path",
            ErrorCode::InvalidValue,
        );
    }
}

#[test]
fn route_final_omitted_direct_first_notice() {
    // P2-R4: route present but final omitted, direct first beside openvpn.
    let val = json!({
        "outbounds": [{"type": "direct", "tag": "direct"}, minimal()],
        "route": {}
    });
    let t = check_ok(val);
    assert!(
        t.notices
            .iter()
            .any(|n| n.contains("route.final is omitted") && n.contains("bypasses the openvpn")),
        "notices: {:?}",
        t.notices
    );

    // No route section at all: same notice.
    let val = json!({
        "outbounds": [{"type": "direct", "tag": "direct"}, minimal()]
    });
    let t = check_ok(val);
    assert!(
        t.notices
            .iter()
            .any(|n| n.contains("route.final is omitted")),
        "notices: {:?}",
        t.notices
    );

    // Explicit final=openvpn: no such notice. Openvpn first: no notice.
    let t = check_ok(config(minimal()));
    assert!(
        !t.notices
            .iter()
            .any(|n| n.contains("route.final is omitted")),
        "notices: {:?}",
        t.notices
    );
    let val = json!({
        "outbounds": [minimal(), {"type": "direct", "tag": "direct"}],
        "route": {}
    });
    let t = check_ok(val);
    assert!(
        !t.notices
            .iter()
            .any(|n| n.contains("route.final is omitted")),
        "notices: {:?}",
        t.notices
    );
}

#[test]
fn legacy_auth_and_comp_lzo_gating() {
    // P2-R6: MD5 refused outright; SHA1 notice; comp_lzo+AEAD notice.
    let mut ob = minimal();
    ob["auth"] = json!("MD5");
    check_err(
        config(ob),
        "$.outbounds[0].auth",
        ErrorCode::UnsupportedValue,
    );

    let mut ob = minimal();
    ob["auth"] = json!("SHA1");
    let t = check_ok(config(ob));
    assert!(t.notices.iter().any(|n| n.contains("auth SHA1 is legacy")));

    let mut ob = minimal();
    ob["comp_lzo"] = json!(true);
    let t = check_ok(config(ob));
    assert!(
        t.notices.iter().any(|n| n.contains("comp_lzo is enabled")),
        "notices: {:?}",
        t.notices
    );
}

#[test]
fn dns_bare_ipv6_and_duplicates() {
    // P2-R7: bare/bracketed IPv6 accepted; duplicates and port 0 rejected.
    let mut ob = minimal();
    ob["remote_dns_resolve"] = json!(true);
    ob["dns"] = json!([
        "2606:4700:4700::1111",
        "[2606:4700:4700::1001]",
        "1.1.1.1:5353"
    ]);
    check_ok(config(ob));

    for dns in [
        json!(["1.1.1.1", "1.1.1.1"]),
        json!(["1.1.1.1", "udp://1.1.1.1:53"]),
        json!(["1.1.1.1:0"]),
        json!(["https://1.1.1.1"]),
        json!(["[2606:4700:4700::1111]:0"]),
    ] {
        let mut ob = minimal();
        ob["remote_dns_resolve"] = json!(true);
        ob["dns"] = dns;
        let text = serde_json::to_string_pretty(&config(ob)).unwrap();
        assert!(
            translate_and_validate(&text, Path::new(".")).is_err(),
            "dns should be rejected"
        );
    }
    // Duplicate reported at the duplicate index.
    let mut ob = minimal();
    ob["remote_dns_resolve"] = json!(true);
    ob["dns"] = json!(["1.1.1.1", "8.8.8.8", "1.1.1.1"]);
    check_err(config(ob), "$.outbounds[0].dns[2]", ErrorCode::InvalidValue);
}

#[test]
fn empty_data_ciphers_rejected() {
    // P2-R8: explicit empty forms never silently default; invalid entry index.
    for dc in [json!([]), json!([""]), json!([":"]), json!("")] {
        let mut ob = minimal();
        ob["data_ciphers"] = dc;
        check_err(
            config(ob),
            "$.outbounds[0].data_ciphers",
            ErrorCode::InvalidValue,
        );
    }
    let mut ob = minimal();
    ob["cipher"] = json!("AES-256-GCM");
    ob["data_ciphers"] = json!([]);
    check_err(
        config(ob),
        "$.outbounds[0].data_ciphers",
        ErrorCode::InvalidValue,
    );

    let mut ob = minimal();
    ob["data_ciphers"] = json!(["AES-256-GCM", "BF-CBC"]);
    check_err(
        config(ob),
        "$.outbounds[0].data_ciphers[1]",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn server_and_credential_bounds() {
    // P2-R9: malformed hosts rejected; IP/hostname forms accepted.
    for bad in [
        "user@host?x",
        "[]",
        ":",
        "999.1.1.1",
        "-bad.example.com",
        "a..b",
        "under_score.example.com",
        "host/name",
        "[not-an-ip]",
    ] {
        let mut ob = minimal();
        ob["server"] = json!(bad);
        check_err(config(ob), "$.outbounds[0].server", ErrorCode::InvalidValue);
    }
    for good in [
        "vpn.example.com",
        "localhost",
        "198.51.100.20",
        "::1",
        "vpn.example.com.",
    ] {
        let mut ob = minimal();
        ob["server"] = json!(good);
        check_ok(config(ob));
    }
    // Bracketed IPv6 normalized to the bare literal.
    let mut ob = minimal();
    ob["server"] = json!("[2001:db8::1]");
    let t = check_ok(config(ob));
    assert_eq!(opts(&t).server, "2001:db8::1");

    let mut ob = minimal();
    ob["username"] = json!("u".repeat(257));
    check_err(
        config(ob),
        "$.outbounds[0].username",
        ErrorCode::InvalidValue,
    );
    let mut ob = minimal();
    ob["password"] = json!("p".repeat(257));
    check_err(
        config(ob),
        "$.outbounds[0].password",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn tls_aliases_and_peer_info_iv_ver_rejected() {
    for field in ["tls", "insecure", "skip_cert_verify", "skip-cert-verify"] {
        let mut ob = minimal();
        ob[field] = json!(true);
        check_err(
            config(ob),
            &format!("$.outbounds[0].{field}"),
            ErrorCode::UnknownField,
        );
    }
    let mut ob = minimal();
    ob["peer_info"] = json!({"IV_VER": "2.6.19"});
    check_err(
        config(ob),
        "$.outbounds[0].peer_info",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn tls_crypt_v2_structure_validated() {
    // P3-R14: BEGIN-only, bad base64, and short bodies rejected at the field;
    // a well-formed >256-byte body accepted.
    for bad in [
        "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n".to_owned(),
        "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n!!!not-base64!!!\n-----END OpenVPN tls-crypt-v2 client key-----\n".to_owned(),
        format!(
            "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n{}\n-----END OpenVPN tls-crypt-v2 client key-----\n",
            // 16 zero bytes, valid base64 but far too short
            "AAAAAAAAAAAAAAAAAAAAAA=="
        ),
    ] {
        let mut ob = minimal();
        ob["tls_crypt_v2"] = json!(bad);
        check_err(
            config(ob),
            "$.outbounds[0].tls_crypt_v2",
            ErrorCode::InvalidValue,
        );
    }
    // 300 bytes of key material, base64 without a helper crate: reuse the
    // static-key hex trick via a fixed known encoding of 300 zero bytes is
    // 400 'A' chars.
    let good = format!(
        "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n{}\n-----END OpenVPN tls-crypt-v2 client key-----\n",
        "A".repeat(400)
    );
    let mut ob = minimal();
    ob["tls_crypt_v2"] = json!(good);
    check_ok(config(ob));

    // _path form reports tls_crypt_v2_path, not the inline field (P3-R13).
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("v2.key"), static_key()).unwrap();
    let mut ob = minimal();
    ob["tls_crypt_v2_path"] = json!("v2.key");
    check_err_in(
        config(ob),
        dir.path(),
        "$.outbounds[0].tls_crypt_v2_path",
        ErrorCode::InvalidValue,
    );
}

#[test]
fn secrets_never_in_diagnostics_expanded() {
    const SENTINEL: &str = "SENTINEL-SECRET-9b1d2e";
    // Each secret-bearing field, in an error config, must not echo.
    let cases: Vec<Value> = {
        let mut v = Vec::new();
        let mut ob = minimal();
        ob["username"] = json!(format!("{SENTINEL}\nIV_PROTO=99"));
        v.push(ob);
        let (cert, key) = client_cert_key();
        let mut ob = minimal();
        ob["certificate"] = json!(format!(
            "-----BEGIN CERTIFICATE-----\n{SENTINEL}\n-----END CERTIFICATE-----\n"
        ));
        ob["key"] = json!(key.clone());
        v.push(ob);
        let mut ob = minimal();
        ob["certificate"] = json!(cert);
        ob["key"] = json!(format!(
            "-----BEGIN PRIVATE KEY-----\n{SENTINEL}\n-----END PRIVATE KEY-----\n"
        ));
        v.push(ob);
        let mut ob = minimal();
        ob["tls_crypt"] = json!(format!(
            "-----BEGIN OpenVPN Static key V1-----\n{SENTINEL}\n-----END OpenVPN Static key V1-----\n"
        ));
        v.push(ob);
        let mut ob = minimal();
        ob["tls_crypt_v2"] = json!(format!(
            "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n{SENTINEL}\n-----END OpenVPN tls-crypt-v2 client key-----\n"
        ));
        v.push(ob);
        v
    };
    for ob in cases {
        let text = serde_json::to_string_pretty(&config(ob)).unwrap();
        let errs = match translate_and_validate(&text, Path::new(".")) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        for d in &errs {
            assert!(!d.to_string().contains(SENTINEL), "leaked in diag: {d}");
        }
    }
    // Valid config: username/password/peer_info sentinels not in notices.
    let mut ob = minimal();
    ob["username"] = json!(SENTINEL);
    ob["password"] = json!(SENTINEL);
    ob["peer_info"] = json!({"IV_GUI_VER": SENTINEL});
    let t = check_ok(config(ob));
    assert!(t.notices.iter().all(|n| !n.contains(SENTINEL)));
}

#[test]
fn example_openvpn_json_checks() {
    // P3-R16: automated check of the shipped example (also via CLI tests).
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/openvpn.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let dir = path.parent().unwrap();
    translate_and_validate(&text, dir).expect("examples/openvpn.json must check");
}
