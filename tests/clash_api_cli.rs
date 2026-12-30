use serde_json::{json, Value};
use singbox_native::config_util::{
    expand_config_sources, load_merged_configs, merge_json, parse_json_with_comments,
    strip_json_comments, ConfigSource,
};
use singbox_native::core::Addr;
use singbox_native::engine::{check, Engine};
use singbox_native::route::{RouteContext, RouteDecision};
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

    // 5b. PUT /configs: reload not implemented, explicit 501 (API-01;
    // was unconditional fake 204).
    let put_cfg = http_req(addr, "PUT", "/configs?force=true", &auth, Some("{}")).await;
    assert_eq!(put_cfg.status, 501);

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

    // 7. GET /rules & GET /connections (real live snapshot + totals)
    let rules = http_req(addr, "GET", "/rules", &auth, None).await;
    assert_eq!(rules.status, 200);
    let rj: Value = serde_json::from_str(&rules.body).unwrap();
    assert_eq!(rj["rules"].as_array().unwrap().len(), 2);
    assert_eq!(rj["rules"][0]["proxy"], "direct");
    assert_eq!(rj["rules"][1]["proxy"], "reject");

    let conns = http_req(addr, "GET", "/connections", &auth, None).await;
    assert_eq!(conns.status, 200);
    let cj: Value = serde_json::from_str(&conns.body).unwrap();
    assert!(cj["downloadTotal"].is_u64());
    assert!(cj["uploadTotal"].is_u64());
    assert!(cj["connections"].is_array());

    let del_missing = http_req(addr, "DELETE", "/connections/no-such-id", &auth, None).await;
    assert_eq!(del_missing.status, 404);
    let del_all = http_req(addr, "DELETE", "/connections", &auth, None).await;
    assert_eq!(del_all.status, 204);

    // 8. Delay on unknown proxy returns 404 before 501; existing proxy returns 501.
    let delay_missing = http_req(
        addr,
        "GET",
        "/proxies/no-such-proxy/delay?timeout=1000&url=https://www.gstatic.com/generate_204",
        &auth,
        None,
    )
    .await;
    assert_eq!(delay_missing.status, 404);

    // Delay is a real HTTP probe through the outbound: point it at a
    // local HTTP server via the selector (now switched to direct).
    let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let probe_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = probe_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    for ep in [
        format!("/proxies/proxy/delay?timeout=5000&url=http://{probe_addr}/generate_204"),
        format!("/group/proxy/delay?timeout=5000&url=http://{probe_addr}/generate_204"),
    ] {
        let r = http_req(addr, "GET", &ep, &auth, None).await;
        assert_eq!(r.status, 200, "delay probe {ep}: {}", r.body);
        let j: Value = serde_json::from_str(&r.body).unwrap();
        assert!(j["delay"].is_number(), "delay must be numeric: {j}");
    }
    probe_srv.abort();

    // GET /traffic returns numeric up/down rates; /logs and /memory remain 501.
    let traffic_r = http_req(addr, "GET", "/traffic", &auth, None).await;
    assert_eq!(
        traffic_r.status, 200,
        "GET /traffic failed: {}",
        traffic_r.body
    );
    let tj: Value = serde_json::from_str(&traffic_r.body).expect("traffic body must be JSON");
    assert!(tj["up"].is_u64(), "traffic up must be numeric: {tj}");
    assert!(tj["down"].is_u64(), "traffic down must be numeric: {tj}");

    for ep in ["/logs", "/memory"] {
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
        (
            "external_ui_download_url",
            json!({ "external_ui_download_url": "ftp://example.com/ui.zip" }),
        ),
        (
            "external_ui_download_detour",
            json!({ "external_ui_download_detour": "direct" }),
        ),
        (
            "external_ui_http_client",
            json!({ "external_ui_http_client": "custom" }),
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
            .unwrap_or_else(|| panic!("Engine::new must reject '{expected_field}'"));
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

    // store_*/cache_file/external_ui are implemented (single Clash API
    // graft): accepted, with cache persisted under the given path.
    let dir = make_temp_dir("clash-cache");
    let cache_path = dir.join("cache.db");
    let cache_cfg = json!({
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:0",
                "store_mode": true,
                "store_selected": true,
                "cache_file": cache_path.to_str().unwrap(),
                "cache_id": "cid",
                "external_ui": dir.to_str().unwrap()
            }
        },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    assert!(Engine::new(&cache_cfg).is_ok());
    assert!(check(&cache_cfg).is_ok());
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
    assert_eq!(parsed["url"], "https://example.com/a//b/*not-a-comment*/");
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
    let merged = merge_json(a, b).expect("merge compatible JSON");
    // Upstream sing-box merge semantics: earlier scalar (first file) wins, arrays append.
    assert_eq!(merged["log"]["level"], "info");
    assert_eq!(merged["log"]["timestamp"], true);
    assert_eq!(merged["outbounds"].as_array().unwrap().len(), 2);
    assert_eq!(merged["outbounds"][0]["tag"], "direct");
    assert_eq!(merged["outbounds"][1]["tag"], "block");
    assert_eq!(merged["route"]["final"], "direct");
    assert_eq!(merged["route"]["rules"].as_array().unwrap().len(), 2);

    // Type conflict must return explicit error
    let conflict = merge_json(
        json!({ "log": { "level": "info" } }),
        json!({ "log": { "level": 42 } }),
    );
    let err = conflict.expect_err("type conflict must fail merge");
    assert!(
        err.to_string().contains("log.level") && err.to_string().contains("conflict"),
        "unexpected merge conflict error: {err}"
    );
}

#[tokio::test]
async fn clash_api_mode_wired_to_router_and_clash_mode_rule() {
    // 1) PATCH mode direct/global changes Router::route_decision live.
    let cfg = json!({
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:0",
                "default_mode": "rule"
            }
        },
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" },
            { "type": "selector", "tag": "GLOBAL", "outbounds": ["block", "direct"], "default": "block" }
        ],
        "route": {
            "final": "direct",
            "rules": [
                { "domain_suffix": ["blocked.example"], "outbound": "block" }
            ]
        }
    });
    let eng = Engine::new(&cfg).expect("Engine::new");
    let api = eng.clash_api().expect("clash_api");
    let (addr, handle) = api.spawn().await.expect("spawn clash_api");

    let dest = Addr::Domain("sub.blocked.example".into(), 443);
    let other = Addr::Domain("other.example".into(), 443);

    // mode=rule: blocked.example -> block, other.example -> direct
    let RouteDecision::Outbound { outbound, .. } = eng
        .router
        .route_decision("in", &dest, &RouteContext::default())
        .await
        .unwrap()
    else {
        panic!("expected outbound");
    };
    assert_eq!(outbound.tag(), "block");

    // PATCH mode -> direct: blocked.example now routes to direct!
    let r = http_req(addr, "PATCH", "/configs", &[], Some(r#"{"mode":"direct"}"#)).await;
    assert_eq!(r.status, 204);
    let RouteDecision::Outbound { outbound, .. } = eng
        .router
        .route_decision("in", &dest, &RouteContext::default())
        .await
        .unwrap()
    else {
        panic!("expected outbound");
    };
    assert_eq!(outbound.tag(), "direct");

    // PATCH mode -> global: uses GLOBAL selector (whose active tag is GLOBAL)!
    let r = http_req(addr, "PATCH", "/configs", &[], Some(r#"{"mode":"global"}"#)).await;
    assert_eq!(r.status, 204);
    let RouteDecision::Outbound { outbound, .. } = eng
        .router
        .route_decision("in", &other, &RouteContext::default())
        .await
        .unwrap()
    else {
        panic!("expected outbound");
    };
    assert_eq!(outbound.tag(), "GLOBAL");

    handle.abort();

    // 2) Explicit clash_mode route rules match current mode.
    let cfg_cm = json!({
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:0",
                "default_mode": "rule"
            }
        },
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" }
        ],
        "route": {
            "final": "direct",
            "rules": [
                { "clash_mode": "global", "outbound": "block" },
                { "clash_mode": "rule", "domain": "rule-only.example", "outbound": "block" }
            ]
        }
    });
    let eng2 = Engine::new(&cfg_cm).unwrap();
    let api2 = eng2.clash_api().unwrap();
    let (addr2, handle2) = api2.spawn().await.unwrap();

    // mode=rule: rule-only.example -> block, other -> direct
    assert_eq!(
        eng2.router
            .route("in", &Addr::Domain("rule-only.example".into(), 443))
            .await
            .unwrap()
            .tag(),
        "block"
    );
    assert_eq!(
        eng2.router.route("in", &other).await.unwrap().tag(),
        "direct"
    );

    // mode=global: clash_mode="global" rule matches -> block
    let r = http_req(
        addr2,
        "PATCH",
        "/configs",
        &[],
        Some(r#"{"mode":"global"}"#),
    )
    .await;
    assert_eq!(r.status, 204);
    assert_eq!(
        eng2.router.route("in", &other).await.unwrap().tag(),
        "block"
    );

    // mode=direct: rule-only.example no longer matches rule, routes to direct
    let r = http_req(
        addr2,
        "PATCH",
        "/configs",
        &[],
        Some(r#"{"mode":"direct"}"#),
    )
    .await;
    assert_eq!(r.status, 204);
    assert_eq!(
        eng2.router
            .route("in", &Addr::Domain("rule-only.example".into(), 443))
            .await
            .unwrap()
            .tag(),
        "direct"
    );
    handle2.abort();

    // 3) PATCH mode=direct fails with 400 if no direct outbound exists.
    let cfg_nodirect = json!({
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:0",
                "default_mode": "rule"
            }
        },
        "outbounds": [{ "type": "block", "tag": "block" }],
        "route": { "final": "block" }
    });
    let eng3 = Engine::new(&cfg_nodirect).unwrap();
    let api3 = eng3.clash_api().unwrap();
    let (addr3, handle3) = api3.spawn().await.unwrap();
    let r = http_req(
        addr3,
        "PATCH",
        "/configs",
        &[],
        Some(r#"{"mode":"direct"}"#),
    )
    .await;
    assert_eq!(r.status, 400);
    handle3.abort();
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

    // 2. format -w in-place (rewrites changed file, skips unchanged file)
    let fmt_copy = dir.join("fmt-write.json");
    std::fs::write(&fmt_copy, "// comment\n{\"a\":1}\n").unwrap();
    let fmt_w = Command::new(bin)
        .args(["format", "-w", "-c", fmt_copy.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fmt_w.status.success());
    let written = std::fs::read_to_string(&fmt_copy).unwrap();
    assert!(!written.contains("// comment"));
    assert_eq!(
        serde_json::from_str::<Value>(&written).unwrap(),
        json!({"a": 1})
    );

    // Re-running format -w on an already-formatted file must skip writing (preserve mtime).
    let old_time =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fmt_copy)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    let mtime_before = std::fs::metadata(&fmt_copy).unwrap().modified().unwrap();
    let fmt_w2 = Command::new(bin)
        .args(["format", "-w", "-c", fmt_copy.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fmt_w2.status.success());
    let mtime_after = std::fs::metadata(&fmt_copy).unwrap().modified().unwrap();
    assert_eq!(
        mtime_before, mtime_after,
        "format -w must skip unchanged file"
    );

    // 3. merge <output> -c b -c a (globally sorted by path string; earlier scalar wins!)
    let m_out = Command::new(bin)
        .args([
            "merge",
            merged_out.to_str().unwrap(),
            "-c",
            cfg_b.to_str().unwrap(),
            "-c",
            cfg_a.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(m_out.status.success(), "merge failed: {:?}", m_out);
    let merged_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&merged_out).unwrap()).unwrap();
    // 01-base.json sorts before 02-override.json -> 01-base.json's scalar "info" wins!
    assert_eq!(merged_val["log"]["level"], "info");
    assert_eq!(merged_val["outbounds"].as_array().unwrap().len(), 2);
    assert_eq!(merged_val["outbounds"][0]["tag"], "direct");
    assert_eq!(merged_val["outbounds"][1]["tag"], "block");

    // Verify expand_config_sources globally sorts mixed -c and -C paths
    let expanded = expand_config_sources(&[
        ConfigSource::File(cfg_b.clone()),
        ConfigSource::File(cfg_a.clone()),
    ])
    .unwrap();
    assert_eq!(expanded, vec![cfg_a.clone(), cfg_b.clone()]);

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
    assert!(
        chk_multi.status.success(),
        "multi -c check failed: {:?}",
        chk_multi
    );
    let chk_stdout = String::from_utf8(chk_multi.stdout).unwrap();
    assert!(chk_stdout.contains("configuration OK"));

    // 5. -C config-directory sorted merge (only *.json in sub-dir)
    let conf_d = dir.join("conf.d");
    std::fs::create_dir_all(&conf_d).unwrap();
    std::fs::copy(&cfg_a, conf_d.join("01-base.json")).unwrap();
    std::fs::copy(&cfg_b, conf_d.join("02-override.json")).unwrap();
    std::fs::write(conf_d.join("notes.txt"), "ignored").unwrap();

    let loaded = load_merged_configs(&[ConfigSource::Dir(conf_d.clone())]).unwrap();
    assert_eq!(loaded["log"]["level"], "info");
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

    // 9. log.output "stderr" writes tracing logs to stderr (not stdout).
    let stderr_cfg = dir.join("log-stderr.json");
    std::fs::write(
        &stderr_cfg,
        json!({
            "log": { "level": "info", "output": "stderr", "timestamp": false },
            "experimental": { "clash_api": { "external_controller": "127.0.0.1:0" } },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        })
        .to_string(),
    )
    .unwrap();
    let mut child = Command::new(bin)
        .args(["--disable-color", "run", "-c", stderr_cfg.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let _ = child.kill();
    let run_out = child.wait_with_output().unwrap();
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_stderr.contains("clash_api listening on"),
        "expected tracing info on stderr, got stdout={run_stdout:?} stderr={run_stderr:?}"
    );
    assert!(
        !run_stdout.contains("clash_api listening on"),
        "log.output=stderr must not write logs to stdout, got stdout={run_stdout:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
