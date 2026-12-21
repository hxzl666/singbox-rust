use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sing-box"))
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn cli_version_output_matches_spec() {
    let out = Command::new(bin_path()).arg("version").output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first = stdout.lines().next().unwrap_or("");
    assert_eq!(first, "sing-box version 0.2.2-rust");
    assert!(stdout.contains("Environment: rust "), "stdout: {stdout}");
    assert!(stdout.contains("Engine: concord 0.1.0"), "stdout: {stdout}");
    assert!(
        stdout.contains("Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_openvpn,with_srs,with_server_inbounds"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("with_tailscale"),
        "must not claim with_tailscale when libconcord_tsnet.so is absent: {stdout}"
    );

    // Alias -V
    let out2 = Command::new(bin_path()).arg("-V").output().unwrap();
    assert!(out2.status.success());
    assert_eq!(out.stdout, out2.stdout);
}

#[test]
fn cli_format_stdout_check_and_write() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("cfg.json");
    std::fs::write(&file, r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();

    // --check fails on minified
    let check1 = Command::new(bin_path())
        .args(["format", "--check", "-c", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!check1.status.success());

    // stdout prints formatted
    let fmt_out = Command::new(bin_path())
        .args(["format", "-c", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fmt_out.status.success());
    let formatted = String::from_utf8(fmt_out.stdout).unwrap();
    assert!(formatted.starts_with("{\n  \"outbounds\": ["));
    assert!(formatted.ends_with('\n'));

    // -w writes atomically in place
    let wr = Command::new(bin_path())
        .args(["format", "-w", "-c", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(wr.status.success());

    // --check now passes
    let check2 = Command::new(bin_path())
        .args(["format", "--check", "-c", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(check2.status.success());

    // invalid JSON fails with exit 1
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{not-json").unwrap();
    let bad_out = Command::new(bin_path())
        .args(["format", "-c", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
}

#[test]
fn cli_check_all_examples_pass() {
    let examples_dir = workspace_root().join("examples");
    let mut count = 0;
    for entry in std::fs::read_dir(&examples_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        count += 1;
        let out = Command::new(bin_path())
            .args([
                "check",
                "-c",
                path.to_str().unwrap(),
                "-D",
                examples_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "example {} failed check:\nstdout={stdout}\nstderr={stderr}",
            path.display()
        );
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            report["ok"],
            true,
            "example {} report: {report}",
            path.display()
        );
    }
    assert!(
        count >= 5,
        "expected at least 5 example configs, found {count}"
    );
}

#[test]
fn cli_check_negative_json_report_contains_jsonpath_and_code() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bad.json");
    std::fs::write(
        &file,
        r#"{
  "outbounds": [
    {
      "type": "vless",
      "tag": "v1",
      "server": "198.51.100.1",
      "server_port": 443,
      "uuid": "11111111-2222-3333-4444-555555555555",
      "tls": {
        "enabled": true,
        "server_name": "example.com",
        "utls": {
          "enabled": true,
          "fingerprint": "qq_custom"
        }
      }
    }
  ]
}"#,
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args(["check", "-c", file.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], false);
    let errs = report["errors"].as_array().unwrap();
    assert!(errs.iter().any(|e| {
        e["path"] == "$.outbounds[0].tls.utls.fingerprint" && e["code"] == "unsupported_value"
    }));
}

#[test]
fn cli_check_v021_xhttp_snake_case_extra_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), certified.cert.pem()).unwrap();
    std::fs::write(
        dir.path().join("key.pem"),
        certified.signing_key.serialize_pem(),
    )
    .unwrap();

    // 1. Top-level snake_case fields (inbound + outbound) PASS unchanged
    let snake_file = dir.path().join("xhttp-snake.json");
    std::fs::write(
        &snake_file,
        r#"{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-xhttp-in",
      "listen": "127.0.0.1",
      "listen_port": 15443,
      "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555"}],
      "tls": {"enabled": true, "certificate_path": "cert.pem", "key_path": "key.pem"},
      "transport": {
        "type": "xhttp",
        "mode": "auto",
        "path": "/xh",
        "x_padding_bytes": "100-1000",
        "sc_max_each_post_bytes": 1000000,
        "sc_min_posts_interval_ms": 30
      }
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "vless-xhttp-out",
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
    {"type": "direct", "tag": "direct"}
  ],
  "route": {"final": "direct"}
}"#,
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args([
            "check",
            "-c",
            snake_file.to_str().unwrap(),
            "-D",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "snake_case check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["errors"].as_array().unwrap().len(), 0);

    // 2. extra camelCase wrapper (inbound + outbound) PASS
    let extra_file = dir.path().join("xhttp-extra.json");
    std::fs::write(
        &extra_file,
        r#"{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-xhttp-in",
      "listen": "127.0.0.1",
      "listen_port": 15444,
      "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555"}],
      "tls": {"enabled": true, "certificate_path": "cert.pem", "key_path": "key.pem"},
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
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "vless-xhttp-out",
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
    }
  ]
}"#,
    )
    .unwrap();

    let out2 = Command::new(bin_path())
        .args([
            "check",
            "-c",
            extra_file.to_str().unwrap(),
            "-D",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "extra wrapper check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    let report2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(report2["ok"], true);

    // 3. Invalid value & conflict JSONPath diagnostics
    let bad_file = dir.path().join("xhttp-bad.json");
    std::fs::write(
        &bad_file,
        r#"{
  "outbounds": [
    {
      "type": "vless",
      "tag": "v1",
      "server": "198.51.100.10",
      "server_port": 443,
      "uuid": "11111111-2222-3333-4444-555555555555",
      "tls": {"enabled": true, "server_name": "xh.example.com"},
      "transport": {
        "type": "xhttp",
        "x_padding_bytes": "1000-100",
        "sc_max_each_post_bytes": 100000,
        "extra": {
          "scMaxEachPostBytes": 200000
        }
      }
    }
  ]
}"#,
    )
    .unwrap();

    let bad_out = Command::new(bin_path())
        .args(["check", "-c", bad_file.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let bad_report: serde_json::Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_report["ok"], false);
    let errs = bad_report["errors"].as_array().unwrap();
    assert!(errs.iter().any(|e| {
        e["path"] == "$.outbounds[0].transport.x_padding_bytes" && e["code"] == "invalid_value"
    }));
    assert!(errs.iter().any(|e| {
        e["path"] == "$.outbounds[0].transport.extra.scMaxEachPostBytes" && e["code"] == "conflict"
    }));
}

#[test]
fn cli_v021_loopback_vless_xhttp_transfer() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    fn free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    fn wait_port(port: u16, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("timeout waiting for port {port}");
    }

    fn socks5_post(proxy_port: u16, target_port: u16, body: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut s = TcpStream::connect(("127.0.0.1", proxy_port))?;
        s.set_read_timeout(Some(Duration::from_secs(8)))?;
        s.set_write_timeout(Some(Duration::from_secs(8)))?;
        s.write_all(&[0x05, 0x01, 0x00])?;
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet)?;
        assert_eq!(greet, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&req)?;
        let mut rep = [0u8; 4];
        s.read_exact(&mut rep)?;
        if rep[1] != 0 {
            return Err(std::io::Error::other(format!("socks5 rejected: {rep:?}")));
        }
        match rep[3] {
            1 => {
                let mut skip = [0u8; 6];
                s.read_exact(&mut skip)?;
            }
            3 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len)?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                s.read_exact(&mut skip)?;
            }
            4 => {
                let mut skip = [0u8; 18];
                s.read_exact(&mut skip)?;
            }
            other => return Err(std::io::Error::other(format!("unknown atyp {other}"))),
        }
        let head = format!(
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes())?;
        s.write_all(body)?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp)?;
        Ok(resp)
    }

    // Start local HTTP POST echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    echo_listener.set_nonblocking(true).unwrap();
    let stop_echo = Arc::new(AtomicBool::new(false));
    let stop_clone = stop_echo.clone();
    let echo_thread = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match echo_listener.accept() {
                Ok((mut conn, _)) => {
                    std::thread::spawn(move || {
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let head_end = loop {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            match conn.read(&mut buf) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => raw.extend_from_slice(&buf[..n]),
                            }
                        };
                        let head = String::from_utf8_lossy(&raw[..head_end]);
                        let cl = head
                            .lines()
                            .skip(1)
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let mut body = raw[head_end..].to_vec();
                        while body.len() < cl {
                            match conn.read(&mut buf) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => body.extend_from_slice(&buf[..n]),
                            }
                        }
                        body.truncate(cl);
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = conn.write_all(resp_head.as_bytes());
                        let _ = conn.write_all(&body);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();

    let srv_port = free_port();
    let cli_ok_port = free_port();
    let cli_bad_port = free_port();

    let srv_cfg = dir.path().join("srv.json");
    let cli_cfg = dir.path().join("cli.json");
    let srv_home = dir.path().join("srv-home");
    let cli_home = dir.path().join("cli-home");
    std::fs::create_dir_all(&srv_home).unwrap();
    std::fs::create_dir_all(&cli_home).unwrap();

    std::fs::write(
        &srv_cfg,
        serde_json::to_string_pretty(&serde_json::json!({
            "log": {"level": "info"},
            "inbounds": [{
                "type": "vless",
                "tag": "srv-vless-xhttp",
                "listen": "127.0.0.1",
                "listen_port": srv_port,
                "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555"}],
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_path.to_str().unwrap(),
                    "key_path": key_path.to_str().unwrap()
                },
                "transport": {
                    "type": "xhttp",
                    "mode": "auto",
                    "path": "/xh",
                    "x_padding_bytes": "120-240",
                    "sc_max_each_post_bytes": 512,
                    "sc_min_posts_interval_ms": 15
                }
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}
        }))
        .unwrap(),
    )
    .unwrap();

    std::fs::write(
        &cli_cfg,
        serde_json::to_string_pretty(&serde_json::json!({
            "log": {"level": "info"},
            "inbounds": [
                {"type": "socks", "tag": "in-ok", "listen": "127.0.0.1", "listen_port": cli_ok_port},
                {"type": "socks", "tag": "in-bad", "listen": "127.0.0.1", "listen_port": cli_bad_port}
            ],
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "out-ok",
                    "server": "127.0.0.1",
                    "server_port": srv_port,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "localhost", "insecure": true, "alpn": ["h2"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "packet-up",
                        "path": "/xh",
                        "x_padding_bytes": "120-240",
                        "sc_max_each_post_bytes": 512,
                        "sc_min_posts_interval_ms": 15
                    }
                },
                {
                    "type": "vless",
                    "tag": "out-bad",
                    "server": "127.0.0.1",
                    "server_port": srv_port,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "server_name": "localhost", "insecure": true, "alpn": ["h2"]},
                    "transport": {
                        "type": "xhttp",
                        "mode": "packet-up",
                        "path": "/xh",
                        "x_padding_bytes": "10-20",
                        "sc_max_each_post_bytes": 512,
                        "sc_min_posts_interval_ms": 15
                    }
                },
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "rules": [
                    {"inbound": ["in-ok"], "outbound": "out-ok"},
                    {"inbound": ["in-bad"], "outbound": "out-bad"}
                ],
                "final": "direct"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut srv_proc = Command::new(bin_path())
        .args([
            "run",
            "-c",
            srv_cfg.to_str().unwrap(),
            "-D",
            srv_home.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();
    let mut cli_proc = Command::new(bin_path())
        .args([
            "run",
            "-c",
            cli_cfg.to_str().unwrap(),
            "-D",
            cli_home.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();

    let test_res = std::panic::catch_unwind(|| {
        wait_port(srv_port, Duration::from_secs(10));
        wait_port(cli_ok_port, Duration::from_secs(10));
        wait_port(cli_bad_port, Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(200));

        // 2048-byte payload (> 512B sc_max_each_post_bytes) echoed verbatim
        let payload: Vec<u8> = (0..2048usize)
            .map(|i| ((i * 29 + 5) & 0xFF) as u8)
            .collect();
        let resp = socks5_post(cli_ok_port, echo_port, &payload).expect("xhttp transfer ok");
        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response separator");
        let head = String::from_utf8_lossy(&resp[..split]);
        assert!(head.contains("200 OK"), "expected 200 OK, got:\n{head}");
        assert_eq!(&resp[split + 4..], payload.as_slice());

        // Mismatched client padding ("10-20" vs server "120-240") must fail
        let bad_res = socks5_post(cli_bad_port, echo_port, b"should-fail");
        let failed = match bad_res {
            Err(_) => true,
            Ok(bytes) => !String::from_utf8_lossy(&bytes).contains("200 OK"),
        };
        assert!(
            failed,
            "expected mismatched padding to be rejected by server"
        );
    });

    let _ = cli_proc.kill();
    let _ = cli_proc.wait();
    let _ = srv_proc.kill();
    let _ = srv_proc.wait();
    stop_echo.store(true, Ordering::Relaxed);
    let _ = echo_thread.join();

    if let Err(payload) = test_res {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn cli_check_openvpn_notices_visible_and_secrets_hidden() {
    // P1-R1/R10: notices surface in check text (stderr) and --json
    // (warnings array), exit code stays 0, secrets never echo.
    const SENTINEL: &str = "SENTINEL-SECRET-cli-4d2a";
    let example = workspace_root().join("examples/openvpn.json");
    let mut cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&example).unwrap()).unwrap();
    // Remote DNS off -> local-resolver notice; CBC -> legacy notice.
    cfg["outbounds"][0]["remote_dns_resolve"] = serde_json::json!(false);
    cfg["outbounds"][0].as_object_mut().unwrap().remove("dns");
    cfg["outbounds"][0]["cipher"] = serde_json::json!("AES-256-CBC");
    cfg["outbounds"][0]["data_ciphers"] = serde_json::json!(["AES-256-CBC"]);
    cfg["outbounds"][0]
        .as_object_mut()
        .unwrap()
        .remove("data_ciphers_fallback");
    cfg["outbounds"][0]["password"] = serde_json::json!(SENTINEL);

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ovpn.json");
    std::fs::write(&file, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let out = Command::new(bin_path())
        .args([
            "check",
            "-c",
            file.to_str().unwrap(),
            "-D",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "check must stay exit 0 with notices");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stderr.contains("[NOTICE]"), "stderr: {stderr}");
    assert!(
        stderr.contains("remote_dns_resolve is off"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("CBC cipher explicitly"), "stderr: {stderr}");
    assert!(stderr.contains("no hostname binding"), "stderr: {stderr}");
    assert!(!stderr.contains(SENTINEL) && !stdout.contains(SENTINEL));

    let out = Command::new(bin_path())
        .args([
            "check",
            "-c",
            file.to_str().unwrap(),
            "-D",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains(SENTINEL) && !stderr.contains(SENTINEL));
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], true);
    let warnings = report["warnings"].as_array().expect("warnings array");
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("remote_dns_resolve is off")),
        "warnings: {warnings:?}"
    );
    assert_eq!(report["notices"], report["warnings"]);
}

#[test]
fn cli_run_openvpn_notices_at_startup() {
    // P1-R1: `run` prints notices to stderr at startup.
    let example = workspace_root().join("examples/openvpn.json");
    let mut cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&example).unwrap()).unwrap();
    cfg["outbounds"][0]["remote_dns_resolve"] = serde_json::json!(false);
    cfg["outbounds"][0].as_object_mut().unwrap().remove("dns");
    // Ephemeral inbound port.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cfg["inbounds"][0]["listen_port"] = serde_json::json!(port);

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ovpn.json");
    std::fs::write(&file, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let mut child = Command::new(bin_path())
        .args([
            "run",
            "-c",
            file.to_str().unwrap(),
            "-D",
            dir.path().to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[NOTICE]") && stderr.contains("remote_dns_resolve is off"),
        "run stderr must carry notices:\n{stderr}"
    );
}
