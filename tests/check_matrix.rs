//! Phase-0 check/run validation gate (Naive + utls), desired behaviour
//! aligned with upstream sing-box. See tests/README-naive-utls-matrix.md.
//!
//! On master 66e7828 the `#[ignore]`d matrix FAILS by design (naive inbound
//! missing, swallow-params, utls ignored -- audit 2026-12-28). Un-ignore it
//! when Phase 0-3 land; it must then pass without edits. The non-ignored
//! smoke test guards the harness itself on every `cargo test`.

use std::io::Write;
use std::process::Command;

fn check_exit(config: &str) -> i32 {
    let mut f = tempfile_path();
    f.write_all(config.as_bytes()).unwrap();
    let path = f.path().to_path_buf();
    drop(f);
    let status = Command::new(env!("CARGO_BIN_EXE_sing-box"))
        .args(["check", "-c"])
        .arg(&path)
        .output()
        .expect("run sing-box check");
    let _ = std::fs::remove_file(&path);
    status.status.code().unwrap_or(-1)
}

// Minimal temp file without extra dev-dependencies.
struct TempCfg(std::path::PathBuf);
impl TempCfg {
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Write for TempCfg {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&self.0)?
            .write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn tempfile_path() -> TempCfg {
    let p = std::env::temp_dir().join(format!(
        "singbox-check-matrix-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&p, b"").unwrap();
    TempCfg(p)
}

#[test]
fn smoke_valid_direct_config_checks_ok() {
    assert_eq!(
        check_exit(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#),
        0
    );
    assert_ne!(check_exit(r#"{"outbounds":[{"type":"bogus","tag":"x"}]}"#), 0);
}

/// Desired Phase 0-3 behaviour. Each case: (label, config, expect_ok).
#[test]
#[ignore = "pending Naive/utls Phase 0-3 (audit 2026-12-28); red on 66e7828 by design"]
fn naive_utls_check_matrix() {
    let naive_out = |extra: &str| {
        format!(
            r#"{{"outbounds":[{{"type":"naive","tag":"n","server":"127.0.0.1","server_port":443,
               "username":"u","password":"p",
               "tls":{{"enabled":true,"server_name":"localhost"}}{extra}}}]}}"#
        )
    };
    let cases: Vec<(&str, String, bool)> = vec![
        ("naive-out valid", naive_out(""), true),
        ("naive-out quic valid", naive_out(r#","quic":true"#), true),
        (
            "naive-out bogus congestion rejected",
            naive_out(r#","quic":true,"quic_congestion_control":"bogus""#),
            false,
        ),
        (
            "naive-out udp_over_tcp v3 rejected",
            naive_out(r#","udp_over_tcp":{"enabled":true,"version":3}"#),
            false,
        ),
        (
            "naive-out extra_headers array ok",
            naive_out(r#","extra_headers":{"x-a":["1","2"]}"#),
            true,
        ),
        (
            "naive-out tls.insecure rejected",
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"127.0.0.1","server_port":443,
                "tls":{"enabled":true,"insecure":true}}]}"#
                .into(),
            false,
        ),
        (
            // upstream 1.14.11 check accepts explicit insecure:false (verified)
            "naive-out tls.insecure:false accepted like upstream",
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"127.0.0.1","server_port":443,
                "tls":{"enabled":true,"insecure":false}}]}"#
                .into(),
            true,
        ),
        (
            "naive-out tls.utls rejected",
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"127.0.0.1","server_port":443,
                "tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"chrome"}}}]}"#
                .into(),
            false,
        ),
        (
            "naive-out tls disabled rejected",
            r#"{"outbounds":[{"type":"naive","tag":"n","server":"127.0.0.1","server_port":443,
                "tls":{"enabled":false}}]}"#
                .into(),
            false,
        ),
        (
            "naive-in empty users rejected",
            r#"{"inbounds":[{"type":"naive","tag":"in","listen":"127.0.0.1","listen_port":18443,
                "users":[],"tls":{"enabled":true}}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#
                .into(),
            false,
        ),
        (
            "naive-in udp without tls rejected",
            r#"{"inbounds":[{"type":"naive","tag":"in","listen":"127.0.0.1","listen_port":18443,
                "network":"udp","users":[{"username":"u","password":"p"}]}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#
                .into(),
            false,
        ),
        (
            "unknown inbound type rejected at check (not only run)",
            r#"{"inbounds":[{"type":"bogus-in","tag":"x","listen_port":1}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#
                .into(),
            false,
        ),
        (
            "utls chrome ok",
            r#"{"outbounds":[{"type":"vless","tag":"v","server":"127.0.0.1","server_port":443,
                "uuid":"00000000-0000-4000-8000-000000000000",
                "tls":{"enabled":true,"server_name":"localhost",
                       "utls":{"enabled":true,"fingerprint":"chrome"}}}]}"#
                .into(),
            true,
        ),
        (
            "utls bogus fingerprint rejected",
            r#"{"outbounds":[{"type":"vless","tag":"v","server":"127.0.0.1","server_port":443,
                "uuid":"00000000-0000-4000-8000-000000000000",
                "tls":{"enabled":true,"server_name":"localhost",
                       "utls":{"enabled":true,"fingerprint":"bogus-fp"}}}]}"#
                .into(),
            false,
        ),
    ];
    let mut failures = Vec::new();
    for (label, cfg, expect_ok) in &cases {
        let rc = check_exit(cfg);
        if (rc == 0) != *expect_ok {
            failures.push(format!("{label}: exit={rc}, expect_ok={expect_ok}"));
        }
    }
    assert!(failures.is_empty(), "check matrix failures:\n{}", failures.join("\n"));
}
