use serde_json::{json, Value};
use singbox_native::config_util::{
    load_merged_configs, merge_json, parse_json_with_comments, strip_json_comments, ConfigSource,
};
use singbox_native::engine::{check, Engine};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "singbox_align3_test_{}_{}_{}",
        label,
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

struct RawHttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> RawHttpResp {
    let mut stream = TcpStream::connect(addr).await.expect("connect clash api");
    let body_bytes = body.map(|b| b.as_bytes()).unwrap_or(&[]);
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response separator");
    let head = std::str::from_utf8(&raw[..sep]).unwrap();
    let body = String::from_utf8(raw[sep + 4..].to_vec()).unwrap();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdrs = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResp {
        status,
        headers: hdrs,
        body,
    }
}

#[tokio::test]
async fn clash_api_full_tcp_localhost() {
    let cfg = json!({
        "log": { "level": "debug" },
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:0",
                "secret": "my-secret-token",
                "default_mode": "global",
                "access_control_allow_origin": ["https://yacd.example"],
                "access_control_allow_private_network": true
            }
        },
        "inbounds": [
            { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 },
            { "type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 2080 },
            { "type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 8080 }
        ],
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" },
            {
                "type": "selector",
                "tag": "proxy",
                "outbounds": ["direct", "block"],
                "default": "block"
            },
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": ["direct", "block"]
            }
        ],
        "route": {
            "final": "proxy",
            "rules": [
                { "domain_suffix": ["example.com"], "outbound": "direct" },
                { "ip_cidr": ["10.0.0.0/8"], "action": "reject" }
            ]
        }
    });

    let eng = Engine::new(&cfg).expect("Engine::new with clash_api");
    let api = eng.clash_api().expect("clash_api present");
    let (addr, handle) = api.spawn().await.expect("spawn clash_api on localhost");

    let auth = [("Authorization", "Bearer my-secret-token")];

    // 1. Auth enforcement: 401 without secret and with wrong secret, 200 with valid Bearer.
    let unauth = http_req(addr, "GET", "/version", &[], None).await;
    assert_eq!(unauth.status, 401);
    let wrong = http_req(
        addr,
        "GET",
        "/version",
        &[("Authorization", "Bearer wrong")],
        None,
    )
    .await;
    assert_eq!(wrong.status, 401);

    // 2. OPTIONS CORS preflight succeeds without auth and returns CORS + private-network headers.
    let opt = http_req(
        addr,
        "OPTIONS",
        "/version",
        &[("Origin", "https://yacd.example")],
        None,
    )
    .await;
    assert_eq!(opt.status, 204);
    assert_eq!(
        opt.headers
            .get("access-control-allow-origin")
            .map(|s| s.as_str()),
        Some("https://yacd.example")
    );
    assert_eq!(
        opt.headers
            .get("access-control-allow-private-network")
            .map(|s| s.as_str()),
        Some("true")
    );

    // 3. GET / hello + GET /version
    let hello = http_req(addr, "GET", "/", &auth, None).await;
    assert_eq!(hello.status, 200);
    let hello_json: Value = serde_json::from_str(&hello.body).unwrap();
    assert!(hello_json.get("hello").is_some());

    let ver = http_req(
        addr,
        "GET",
        "/version",
        &[
            ("Authorization", "Bearer my-secret-token"),
            ("Origin", "https://yacd.example"),
        ],
        None,
    )
    .await;
    assert_eq!(ver.status, 200);
    assert_eq!(
        ver.headers
            .get("access-control-allow-origin")
            .map(|s| s.as_str()),
        Some("https://yacd.example")
    );
    let ver_json: Value = serde_json::from_str(&ver.body).unwrap();
    assert_eq!(ver_json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(ver_json["premium"], true);

    // 4. GET /configs reflects inbounds, default_mode, log-level.
    let cfgs = http_req(addr, "GET", "/configs", &auth, None).await;
    assert_eq!(cfgs.status, 200);
    let cfgs_json: Value = serde_json::from_str(&cfgs.body).unwrap();
    assert_eq!(cfgs_json["socks-port"], 1080);
    assert_eq!(cfgs_json["mixed-port"], 2080);
    assert_eq!(cfgs_json["port"], 8080);
    assert_eq!(cfgs_json["allow-lan"], true);
    assert_eq!(cfgs_json["mode"], "global");
    assert_eq!(cfgs_json["log-level"], "debug");

    // 5. PATCH /configs validates mode and updates state.
    let bad_mode = http_req(
        addr,
        "PATCH",
        "/configs",
        &auth,
        Some(r#"{"mode":"invalid"}"#),
    )
    .await;
    assert_eq!(bad_mode.status, 400);

    let ok_mode = http_req(
        addr,
        "PATCH",
        "/configs",
        &auth,
        Some(r#"{"mode":"direct"}"#),
    )
    .await;
    assert_eq!(ok_mode.status, 204);

    let cfgs2 = http_req(addr, "GET", "/configs", &auth, None).await;
    let cfgs2_json: Value = serde_json::from_str(&cfgs2.body).unwrap();
    assert_eq!(cfgs2_json["mode"], "direct");

    // 6. GET /proxies reflects real registry + selector/urltest accessors; PUT switches selector.
    let proxies = http_req(addr, "GET", "/proxies", &auth, None).await;
    assert_eq!(proxies.status, 200);
    let pj: Value = serde_json::from_str(&proxies.body).unwrap();
    assert_eq!(pj["proxies"]["proxy"]["type"], "Selector");
    assert_eq!(pj["proxies"]["proxy"]["now"], "block");
    assert_eq!(pj["proxies"]["proxy"]["all"], json!(["direct", "block"]));
    assert_eq!(pj["proxies"]["proxy"]["history"], json!([]));
    assert_eq!(pj["proxies"]["auto"]["type"], "URLTest");
    assert_eq!(pj["proxies"]["auto"]["now"], "direct");
    assert_eq!(pj["proxies"]["auto"]["all"], json!(["direct", "block"]));
    assert!(pj["proxies"]["direct"].get("now").is_none());
    assert!(pj["proxies"]["direct"].get("all").is_none());

    // Switch selector to "direct"
    let sw = http_req(
        addr,
        "PUT",
        "/proxies/proxy",
        &auth,
        Some(r#"{"name":"direct"}"#),
    )
    .await;
    assert_eq!(sw.status, 204);

    let single = http_req(addr, "GET", "/proxies/proxy", &auth, None).await;
    assert_eq!(single.status, 200);
    let sj: Value = serde_json::from_str(&single.body).unwrap();
    assert_eq!(sj["now"], "direct");

    // Selector invalid member -> 400; non-selector (direct / urltest) -> 400; unknown -> 404.
    let bad_member = http_req(
        addr,
        "PUT",
        "/proxies/proxy",
        &auth,
        Some(r#"{"name":"nope"}"#),
    )
    .await;
    assert_eq!(bad_member.status, 400);

    let put_direct = http_req(
        addr,
        "PUT",
        "/proxies/direct",
        &auth,
        Some(r#"{"name":"block"}"#),
    )
    .await;
    assert_eq!(put_direct.status, 400);

    let put_urltest = http_req(
        addr,
        "PUT",
        "/proxies/auto",
        &auth,
        Some(r#"{"name":"block"}"#),
    )
    .await;
    assert_eq!(put_urltest.status, 400);

    let put_missing = http_req(
        addr,
        "PUT",
        "/proxies/missing",
        &auth,
        Some(r#"{"name":"direct"}"#),
    )
    .await;
    assert_eq!(put_missing.status, 404);

    // 7. GET /rules & GET /connections
    let rules = http_req(addr, "GET", "/rules", &auth, None).await;
    assert_eq!(rules.status, 200);
    let rj: Value = serde_json::from_str(&rules.body).unwrap();
    assert_eq!(rj["rules"].as_array().unwrap().len(), 2);
    assert_eq!(rj["rules"][0]["proxy"], "direct");
    assert_eq!(rj["rules"][1]["proxy"], "reject");

    let conns = http_req(addr, "GET", "/connections", &auth, None).await;
    assert_eq!(conns.status, 200);
    let cj: Value = serde_json::from_str(&conns.body).unwrap();
    assert_eq!(cj["downloadTotal"], 0);
    assert_eq!(cj["uploadTotal"], 0);
    assert_eq!(cj["connections"], json!([]));

    // 8. Explicit 501 endpoints: delay, traffic, logs, memory.
    for ep in [
        "/proxies/proxy/delay?timeout=5000&url=https://www.gstatic.com/generate_204",
        "/traffic",
        "/logs",
        "/memory",
    ] {
        let r = http_req(addr, "GET", ep, &auth, None).await;
        assert_eq!(r.status, 501, "expected 501 for {ep}, got {}", r.status);
        let j: Value = serde_json::from_str(&r.body).expect("501 body must be JSON");
        assert!(j.get("message").is_some());
    }

    // 9. Unknown path -> 404 JSON
    let nf = http_req(addr, "GET", "/no-such-route", &auth, None).await;
    assert_eq!(nf.status, 404);
    let nfj: Value = serde_json::from_str(&nf.body).unwrap();
    assert!(nfj.get("message").is_some());

    handle.abort();
}

#[test]
fn clash_api_rejects_unknown_and_unsupported_fields() {
    let cases: &[(&str, Value)] = &[
        ("unknown_clash_opt", json!({ "unknown_clash_opt": true })),
        ("store_mode", json!({ "store_mode": true })),
        ("store_selected", json!({ "store_selected": true })),
        ("store_fakeip", json!({ "store_fakeip": true })),
        ("cache_file", json!({ "cache_file": "cache.db" })),
        ("cache_id", json!({ "cache_id": "cid" })),
        ("external_ui", json!({ "external_ui": "ui" })),
        (
            "external_ui_download_url",
            json!({ "external_ui_download_url": "https://example.com/ui.zip" }),
        ),
        (
            "external_ui_download_detour",
            json!({ "external_ui_download_detour": "direct" }),
        ),
        ("default_mode", json!({ "default_mode": "turbo" })),
    ];

    for (expected_field, clash_obj) in cases {
        let cfg = json!({
            "experimental": { "clash_api": clash_obj },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let err = Engine::new(&cfg)
            .err()
            .expect(&format!("Engine::new must reject '{expected_field}'"));
        let msg = err.to_string();
        assert!(
            msg.contains(expected_field),
            "expected error naming '{expected_field}', got: {msg}"
        );
        assert!(check(&cfg).is_err());
    }

    // Default/disabled values for unsupported fields are accepted.
    let ok_cfg = json!({
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "store_mode": false,
                "store_selected": false,
                "store_fakeip": false,
                "cache_file": "",
                "cache_id": "",
                "external_ui": "",
                "external_ui_download_url": "",
                "external_ui_download_detour": ""
            }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(Engine::new(&ok_cfg).is_ok());
}

#[test]
fn jsonc_comment_stripping_and_deep_merge() {
    let input = r#"
    // Leading comment
    {
        /* Block comment
           spanning multiple lines */
        "url": "https://example.com/a//b/*not-a-comment*/",
        "escaped": "quote \" // still string",
        "log": { "level": "info" } // trailing comment
    }
    "#;
    let parsed = parse_json_with_comments(input).expect("parse JSONC");
    assert_eq!(
        parsed["url"],
        "https://example.com/a//b/*not-a-comment*/"
    );
    assert_eq!(parsed["escaped"], "quote \" // still string");
    assert_eq!(parsed["log"]["level"], "info");

    assert!(strip_json_comments("{ /* unterminated").is_err());

    let a = json!({
        "log": { "level": "info", "timestamp": true },
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": { "final": "direct", "rules": [{ "domain": "a.com", "outbound": "direct" }] }
    });
    let b = json!({
        "log": { "level": "debug" },
        "outbounds": [{ "type": "block", "tag": "block" }],
        "route": { "final": "block", "rules": [{ "domain": "b.com", "outbound": "block" }] }
    });
    let merged = merge_json(a, b);
    assert_eq!(merged["log"]["level"], "debug");
    assert_eq!(merged["log"]["timestamp"], true);
    assert_eq!(merged["outbounds"].as_array().unwrap().len(), 2);
    assert_eq!(merged["outbounds"][0]["tag"], "direct");
    assert_eq!(merged["outbounds"][1]["tag"], "block");
    assert_eq!(merged["route"]["final"], "block");
    assert_eq!(merged["route"]["rules"].as_array().unwrap().len(), 2);
}

#[test]
fn cli_format_merge_dir_and_unimplemented_commands() {
    let bin = env!("CARGO_BIN_EXE_sing-box");
    let dir = make_temp_dir("cli");

    let cfg_a = dir.join("01-base.json");
    let cfg_b = dir.join("02-override.json");
    let ignored = dir.join("README.txt");
    let merged_out = dir.join("merged.json");

    std::fs::write(
        &cfg_a,
        r#"// base config
{"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"direct"}]}
"#,
    )
    .unwrap();
    std::fs::write(
        &cfg_b,
        r#"/* override config */
{"log":{"level":"warn"},"outbounds":[{"type":"block","tag":"block"}],"route":{"final":"direct"}}
"#,
    )
    .unwrap();
    std::fs::write(&ignored, "not json at all!").unwrap();

    // 1. format to stdout (comment-aware)
    let fmt_out = Command::new(bin)
        .args(["format", "-c", cfg_a.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fmt_out.status.success(), "format failed: {:?}", fmt_out);
    let stdout = String::from_utf8(fmt_out.stdout).unwrap();
    assert!(stdout.contains('\n'));
    let parsed_fmt: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed_fmt["log"]["level"], "info");

    // 2. format -w in-place
    let fmt_copy = dir.join("fmt-write.json");
    std::fs::write(&fmt_copy, "// comment\n{\"a\":1}\n").unwrap();
    let fmt_w = Command::new(bin)
        .args(["format", "-w", "-c", fmt_copy.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fmt_w.status.success());
    let written = std::fs::read_to_string(&fmt_copy).unwrap();
    assert!(!written.contains("// comment"));
    assert_eq!(serde_json::from_str::<Value>(&written).unwrap(), json!({"a": 1}));

    // 3. merge <output> -c a -c b
    let m_out = Command::new(bin)
        .args([
            "merge",
            merged_out.to_str().unwrap(),
            "-c",
            cfg_a.to_str().unwrap(),
            "-c",
            cfg_b.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(m_out.status.success(), "merge failed: {:?}", m_out);
    let merged_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&merged_out).unwrap()).unwrap();
    assert_eq!(merged_val["log"]["level"], "warn");
    assert_eq!(merged_val["outbounds"].as_array().unwrap().len(), 2);

    // 4. multiple -c merge for check + --disable-color
    let chk_multi = Command::new(bin)
        .args([
            "--disable-color",
            "check",
            "-c",
            cfg_a.to_str().unwrap(),
            "-c",
            cfg_b.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(chk_multi.status.success(), "multi -c check failed: {:?}", chk_multi);
    let chk_stdout = String::from_utf8(chk_multi.stdout).unwrap();
    assert!(chk_stdout.contains("configuration OK"));

    // 5. -C config-directory sorted merge (only *.json in sub-dir)
    let conf_d = dir.join("conf.d");
    std::fs::create_dir_all(&conf_d).unwrap();
    std::fs::copy(&cfg_a, conf_d.join("01-base.json")).unwrap();
    std::fs::copy(&cfg_b, conf_d.join("02-override.json")).unwrap();
    std::fs::write(conf_d.join("notes.txt"), "ignored").unwrap();

    let loaded = load_merged_configs(&[ConfigSource::Dir(conf_d.clone())]).unwrap();
    assert_eq!(loaded["log"]["level"], "warn");
    assert_eq!(loaded["outbounds"].as_array().unwrap().len(), 2);

    let chk_dir = Command::new(bin)
        .args(["check", "-C", conf_d.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(chk_dir.status.success(), "-C check failed: {:?}", chk_dir);

    // 6. rule-set / tools / geoip / geosite -> explicit "not implemented in this kernel" error
    for sub in ["rule-set", "tools", "geoip", "geosite"] {
        let out = Command::new(bin).arg(sub).output().unwrap();
        assert!(!out.status.success(), "expected {sub} to fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not implemented in this kernel"),
            "expected explicit error for {sub}, got: {stderr}"
        );
    }

    // 7. unknown generate subcommand -> explicit error
    let gen_bad = Command::new(bin)
        .args(["generate", "bogus-subcmd"])
        .output()
        .unwrap();
    assert!(!gen_bad.status.success());
    let gen_err = String::from_utf8_lossy(&gen_bad.stderr);
    assert!(
        gen_err.contains("unknown generate subcommand"),
        "expected explicit generate error, got: {gen_err}"
    );

    // 8. --disable-color accepted on version
    let ver_out = Command::new(bin)
        .args(["--disable-color", "version"])
        .output()
        .unwrap();
    assert!(ver_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}
