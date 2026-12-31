//! V2Ray QUIC transport (`transport: {"type": "quic"}`), aligned with
//! locked upstream `sing-box v1.14.11` (`transport/v2rayquic`).
//!
//! Upstream invariants verified against `sing-box v1.14.11`:
//! - `transport` accepts zero extra fields (`{"type": "quic"}` only;
//!   legacy V2Ray `security`/`key`/`header` are unknown fields).
//! - Supported on `vless`, `vmess`, and `trojan` inbounds and outbounds.
//! - Both inbound and outbound require `tls.enabled == true`.
//! - When `tls.alpn` is omitted/empty, defaults to `["h3"]` on both
//!   client and server; explicit `tls.alpn` overrides the default.
//! - Each proxy stream maps 1:1 to a raw QUIC bidirectional stream with
//!   no extra framing header.

use crate::core::{self, Addr, BoxStream};
use crate::quic_proto::{
    self, box_quic_state, evict_cached_conn, fresh_open_fail, open_bi_timed, shared_open_fail,
    CachedConnState, ConnActivity, StreamActivityGuard,
};
use anyhow::{anyhow, bail, Result};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

/// Upstream `v2rayquic.NewClient` / `v2rayquic.NewServer` default ALPN
/// when `tls.alpn` is omitted or empty.
pub(crate) const DEFAULT_ALPN: &str = "h3";

const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) type StreamCallback = Arc<dyn Fn(BoxStream) + Send + Sync>;

/// Validate a `vless`/`vmess`/`trojan` inbound or outbound config using
/// `transport.type == "quic"`. Enforces `check == run` parity.
pub(crate) fn validate(v: &Value, proto: &str, inbound: bool) -> Result<()> {
    let side = if inbound { "inbound" } else { "outbound" };
    let ctx = format!("{proto} {side}");
    if !matches!(proto, "vless" | "vmess" | "trojan") {
        bail!("{ctx}: quic transport is only supported on vless, vmess, and trojan");
    }
    let tr = v
        .get("transport")
        .and_then(|x| x.as_object())
        .ok_or_else(|| anyhow!("{ctx} transport must be a JSON object"))?;
    let tr_type = tr
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if tr_type != "quic" {
        bail!("{ctx} transport: expected type 'quic', got '{tr_type}'");
    }
    for k in tr.keys() {
        if k != "type" {
            bail!("{ctx} transport (quic): unknown field '{k}'");
        }
    }

    let tls = match v.get("tls") {
        Some(t) if t.is_object() => t,
        None | Some(Value::Null) => {
            bail!("{ctx}: quic: TLS required (tls.enabled must be true)");
        }
        Some(other) => bail!("{ctx} tls must be an object, got {other}"),
    };
    let tctx = format!("{ctx} tls");
    if !core::b_strict(tls, "enabled", &tctx)? {
        bail!("{ctx}: quic: TLS required (tls.enabled must be true)");
    }
    if inbound {
        if crate::tls_util::utls_enabled(tls) {
            bail!("{ctx}: tls.utls is client-only and not supported on inbounds");
        }
        quic_proto::validate_server_tls_fields(v, DEFAULT_ALPN, &ctx)?;
    } else {
        // Validate exact runtime client TLS/ALPN/CA/ECH/reality rules
        // with warn_utls=false so offline `check` stays quiet.
        let _ = quic_proto::build_client_config(v, DEFAULT_ALPN, &ctx, false)?;
    }
    Ok(())
}

struct QuicConnState {
    conn: quinn::Connection,
}

impl CachedConnState for QuicConnState {
    fn conn(&self) -> &quinn::Connection {
        &self.conn
    }
}

/// Outbound-owned V2Ray QUIC client multiplexing proxy streams onto a
/// single cached QUIC connection (matching upstream `v2rayquic.Client`),
/// with automatic eviction and retry-once reconnect on dead connections.
pub(crate) struct QuicTransportClient {
    server: Addr,
    sni: String,
    client_cfg: quinn::ClientConfig,
    conn: Mutex<Option<Arc<QuicConnState>>>,
    connecting: Mutex<()>,
}

impl QuicTransportClient {
    pub(crate) fn new(v: &Value, proto: &str, server: Addr) -> Result<Self> {
        validate(v, proto, false)?;
        let ctx = format!("{proto} outbound");
        let sni = quic_proto::tls_str(v, "server_name", &ctx)?
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| server.host());
        let (client_cfg, _cc) = quic_proto::build_client_config(v, DEFAULT_ALPN, &ctx, true)?;
        Ok(Self {
            server,
            sni,
            client_cfg,
            conn: Mutex::new(None),
            connecting: Mutex::new(()),
        })
    }

    /// Dial a new raw bidirectional QUIC stream, reusing the cached
    /// connection when healthy and reconnecting once if the cached
    /// connection was closed or stalled.
    pub(crate) async fn dial_stream(&self) -> Result<BoxStream> {
        // Fast path: reuse healthy cached connection.
        // Drop the MutexGuard before awaiting open_bi_timed / shared_open_fail /
        // evict_cached_conn, which re-lock `self.conn` (and must not serialize opens).
        let cached = self.conn.lock().await.clone();
        if let Some(state) = cached {
            if state.conn.close_reason().is_none() {
                match open_bi_timed(&state.conn).await {
                    Ok((send, recv)) => return Ok(box_quic_state(state, send, recv)),
                    Err(fail) => {
                        // Evict stale/stalled cached connection and retry once on a fresh conn.
                        let _ = shared_open_fail(&self.conn, &state.conn, fail).await;
                    }
                }
            } else {
                evict_cached_conn(&self.conn, &state.conn).await;
            }
        }

        // Slow path: serialize reconnect attempts.
        let _connecting = self.connecting.lock().await;
        let cached = self.conn.lock().await.clone();
        if let Some(state) = cached {
            if state.conn.close_reason().is_none() {
                drop(_connecting);
                return match open_bi_timed(&state.conn).await {
                    Ok((send, recv)) => Ok(box_quic_state(state, send, recv)),
                    Err(fail) => Err(shared_open_fail(&self.conn, &state.conn, fail).await),
                };
            }
            evict_cached_conn(&self.conn, &state.conn).await;
        }

        let addr = self.server.resolve().await?;
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let endpoint = quic_proto::make_endpoint(bind, None, None)?;
        let connecting = endpoint
            .connect_with(self.client_cfg.clone(), addr, &self.sni)
            .map_err(|e| anyhow!("quic transport connect: {e}"))?;
        let conn = tokio::time::timeout(QUIC_HANDSHAKE_TIMEOUT, connecting)
            .await
            .map_err(|_| anyhow!("quic transport handshake timeout"))?
            .map_err(|e| anyhow!("quic transport handshake: {e}"))?;
        let (send, recv) = match open_bi_timed(&conn).await {
            Ok(pair) => pair,
            Err(fail) => return Err(fresh_open_fail(&conn, fail)),
        };
        let state = Arc::new(QuicConnState { conn });
        *self.conn.lock().await = Some(state.clone());
        Ok(box_quic_state(state, send, recv))
    }

    #[cfg(test)]
    async fn cached_conn(&self) -> Option<quinn::Connection> {
        self.conn.lock().await.as_ref().map(|s| s.conn.clone())
    }
}

/// Bind a V2Ray QUIC inbound endpoint (reusing `quic_proto::server_config`
/// and `quic_proto::make_endpoint` for `quic-go` compatibility on normal
/// hosts and `FallbackUdpSocket` in EPERM sandboxes).
pub(crate) fn bind_inbound(
    v: &Value,
    proto: &str,
) -> Result<(quinn::Endpoint, SocketAddr, String)> {
    validate(v, proto, true)?;
    let ctx = format!("{proto} inbound");
    let bind_addr = quic_proto::listen_addr(v, &ctx)?;
    let server_cfg = quic_proto::server_config(v, DEFAULT_ALPN, &ctx)?;
    let endpoint = quic_proto::make_endpoint(bind_addr, Some(server_cfg), None)?;
    let local_addr = endpoint.local_addr()?;
    let tag = core::s_strict(v, "tag", &ctx)?.unwrap_or("").to_string();
    Ok((endpoint, local_addr, tag))
}

/// Accept loop for an already-bound V2Ray QUIC inbound endpoint.
pub(crate) async fn serve_endpoint(
    endpoint: quinn::Endpoint,
    tag: String,
    on_stream: StreamCallback,
) -> Result<()> {
    while let Some(incoming) = endpoint.accept().await {
        let Some(pending) = crate::relay::try_acquire_pending() else {
            incoming.refuse();
            continue;
        };
        let Some(conn_permit) = crate::relay::try_acquire_quic_connection() else {
            incoming.refuse();
            continue;
        };
        let tag = tag.clone();
        let on_stream = on_stream.clone();
        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            let conn = {
                let _pending = pending;
                match tokio::time::timeout(QUIC_HANDSHAKE_TIMEOUT, incoming).await {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(e)) => {
                        tracing::debug!("{tag} quic transport handshake failed: {e}");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("{tag} quic transport handshake timed out");
                        return;
                    }
                }
            };
            let authed = Arc::new(AtomicBool::new(true));
            let activity = ConnActivity::new();
            quic_proto::spawn_conn_watchdog(
                Arc::from(tag.as_str()),
                &conn,
                &authed,
                None,
                &activity,
            );
            loop {
                match conn.accept_bi().await {
                    Ok((send, recv)) => {
                        let guard = Arc::new(StreamActivityGuard::new(&activity));
                        let stream = box_quic_state(guard, send, recv);
                        on_stream(stream);
                    }
                    Err(e) => {
                        tracing::debug!("{tag} quic transport conn closed: {e}");
                        break;
                    }
                }
            }
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                quic_proto::trim_allocator();
            });
        });
    }
    Ok(())
}

/// Bind and serve a V2Ray QUIC inbound until the endpoint closes.
pub(crate) async fn serve_inbound(
    v: &Value,
    proto: &str,
    on_stream: StreamCallback,
) -> Result<()> {
    let (endpoint, _local, tag) = bind_inbound(v, proto)?;
    serve_endpoint(endpoint, tag, on_stream).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_test_cert_pair() -> (String, String) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        (
            certified.cert.pem(),
            certified.key_pair.serialize_pem(),
        )
    }

    #[test]
    fn quic_transport_validates_tls_required_and_rejects_reality() {
        // Missing tls -> ERR
        let no_tls = json!({
            "type": "vless",
            "transport": { "type": "quic" }
        });
        let err = validate(&no_tls, "vless", false).unwrap_err().to_string();
        assert!(err.contains("TLS required"), "unexpected err: {err}");
        let err_in = validate(&no_tls, "vless", true).unwrap_err().to_string();
        assert!(err_in.contains("TLS required"), "unexpected err: {err_in}");

        // tls.enabled = false -> ERR
        let tls_off = json!({
            "type": "vmess",
            "tls": { "enabled": false },
            "transport": { "type": "quic" }
        });
        assert!(validate(&tls_off, "vmess", false)
            .unwrap_err()
            .to_string()
            .contains("TLS required"));
        assert!(validate(&tls_off, "vmess", true)
            .unwrap_err()
            .to_string()
            .contains("TLS required"));

        // Extra legacy V2Ray field in transport -> ERR
        let extra = json!({
            "type": "vless",
            "tls": { "enabled": true, "insecure": true },
            "transport": { "type": "quic", "security": "none" }
        });
        let err = validate(&extra, "vless", false).unwrap_err().to_string();
        assert!(err.contains("unknown field 'security'"), "got: {err}");

        // tls.reality -> ERR on both sides
        let reality_out = json!({
            "type": "vless",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "reality": {
                    "enabled": true,
                    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id": "01020304"
                }
            },
            "transport": { "type": "quic" }
        });
        let err = validate(&reality_out, "vless", false).unwrap_err().to_string();
        assert!(err.contains("reality"), "got: {err}");

        let reality_in = json!({
            "type": "vless",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "reality": {
                    "enabled": true,
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id": ["01020304"],
                    "handshake": { "server": "example.com", "server_port": 443 }
                }
            },
            "transport": { "type": "quic" }
        });
        let err = validate(&reality_in, "vless", true).unwrap_err().to_string();
        assert!(err.contains("reality"), "got: {err}");

        // Unsupported protocol (anytls) -> ERR
        let anytls = json!({
            "type": "anytls",
            "tls": { "enabled": true, "insecure": true },
            "transport": { "type": "quic" }
        });
        assert!(validate(&anytls, "anytls", false)
            .unwrap_err()
            .to_string()
            .contains("only supported on vless, vmess, and trojan"));

        // Inbound tls.utls -> ERR
        let utls_in = json!({
            "type": "trojan",
            "tls": { "enabled": true, "utls": { "enabled": true, "fingerprint": "chrome" } },
            "transport": { "type": "quic" }
        });
        assert!(validate(&utls_in, "trojan", true)
            .unwrap_err()
            .to_string()
            .contains("utls"));

        // Valid vless / vmess / trojan inbound and outbound
        for proto in ["vless", "vmess", "trojan"] {
            let valid_out = json!({
                "type": proto,
                "tls": { "enabled": true, "insecure": true, "server_name": "localhost" },
                "transport": { "type": "quic" }
            });
            validate(&valid_out, proto, false).expect("valid outbound");
            let valid_in = json!({
                "type": proto,
                "tls": { "enabled": true, "server_name": "localhost" },
                "transport": { "type": "quic" }
            });
            validate(&valid_in, proto, true).expect("valid inbound");
        }
    }

    fn spawn_echo_endpoint(endpoint: quinn::Endpoint, tag: String) -> tokio::task::JoinHandle<()> {
        let on_stream: StreamCallback = Arc::new(|mut stream: BoxStream| {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        });
        tokio::spawn(async move {
            let _ = serve_endpoint(endpoint, tag, on_stream).await;
        })
    }

    #[tokio::test]
    async fn quic_transport_loopback_multiplex_custom_alpn_and_reconnect() {
        let (cert_pem, key_pem) = make_test_cert_pair();

        // 1. Default ALPN ("h3") + verified custom CA + 4-stream multiplexing on 1 QUIC conn
        let srv_cfg = json!({
            "type": "vless",
            "tag": "q-in",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "certificate": cert_pem,
                "key": key_pem
            },
            "transport": { "type": "quic" }
        });
        let (ep1, addr1, tag1) = bind_inbound(&srv_cfg, "vless").expect("bind inbound");
        let ep1_handle = ep1.clone();
        let srv1_task = spawn_echo_endpoint(ep1, tag1);

        let cli_cfg = json!({
            "type": "vless",
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "certificate": cert_pem
            },
            "transport": { "type": "quic" }
        });
        let client = Arc::new(
            QuicTransportClient::new(&cli_cfg, "vless", Addr::Socket(addr1)).expect("build client"),
        );

        let mut tasks = Vec::new();
        for i in 0..4u8 {
            let client = client.clone();
            tasks.push(tokio::spawn(async move {
                let mut s = tokio::time::timeout(Duration::from_secs(5), client.dial_stream())
                    .await
                    .expect("phase1 dial timeout")
                    .expect("dial stream");
                let payload = vec![0x30 + i; 8192];
                s.write_all(&payload).await.expect("write");
                s.shutdown().await.expect("shutdown write");
                let mut got = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
                    .await
                    .expect("phase1 read timeout")
                    .expect("read");
                assert_eq!(got, payload);
            }));
        }
        for t in tasks {
            t.await.expect("stream task");
        }
        let first_conn = client
            .cached_conn()
            .await
            .expect("connection should be cached");
        let first_id = first_conn.stable_id();

        // Another dial reuses the exact same QUIC connection.
        {
            let mut s = tokio::time::timeout(Duration::from_secs(5), client.dial_stream())
                .await
                .expect("phase1b reuse dial timeout")
                .expect("reuse dial");
            s.write_all(b"ping-reuse").await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
                .await
                .expect("phase1b read timeout")
                .unwrap();
            assert_eq!(got, b"ping-reuse");
        }
        assert_eq!(
            client.cached_conn().await.map(|c| c.stable_id()),
            Some(first_id),
            "subsequent stream must multiplex onto the same QUIC connection"
        );

        // 2. Server restart on the same port -> client evicts dead conn and reconnects
        ep1_handle.close(0u32.into(), b"server restart");
        let _ = tokio::time::timeout(Duration::from_secs(2), ep1_handle.wait_idle()).await;
        srv1_task.abort();
        let _ = srv1_task.await;
        drop(ep1_handle);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let srv_cfg_restart = json!({
            "type": "vless",
            "tag": "q-in-2",
            "listen": "127.0.0.1",
            "listen_port": addr1.port(),
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "certificate": cert_pem,
                "key": key_pem
            },
            "transport": { "type": "quic" }
        });
        let (ep2, _addr2, tag2) = bind_inbound(&srv_cfg_restart, "vless").expect("rebind inbound");
        let ep2_handle = ep2.clone();
        let srv2_task = spawn_echo_endpoint(ep2, tag2);

        {
            let mut s = tokio::time::timeout(Duration::from_secs(5), client.dial_stream())
                .await
                .expect("phase2 reconnect dial timeout")
                .expect("client must reconnect after server restart");
            s.write_all(b"after-restart").await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
                .await
                .expect("phase2 read timeout")
                .unwrap();
            assert_eq!(got, b"after-restart");
        }
        // Hold `first_conn` alive across the reconnect so allocator reuse of
        // `Arc<ConnectionInner>` cannot produce an ABA `stable_id()` collision.
        let second_conn = client
            .cached_conn()
            .await
            .expect("new connection should be cached");
        let second_id = second_conn.stable_id();
        assert!(
            first_conn.close_reason().is_some(),
            "evicted connection must be closed"
        );
        assert!(
            second_conn.close_reason().is_none(),
            "reconnected connection must be live"
        );
        assert_ne!(
            first_id, second_id,
            "reconnected client must use a fresh QUIC connection"
        );
        drop(first_conn);
        drop(second_conn);
        ep2_handle.close(0u32.into(), b"done");
        srv2_task.abort();
        let _ = srv2_task.await;
        drop(ep2_handle);

        // 3. Explicit custom ALPN overrides default "h3"; mismatched ALPN fails handshake
        let custom_srv_cfg = json!({
            "type": "trojan",
            "tag": "q-alpn",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "alpn": ["custom-q"],
                "certificate": cert_pem,
                "key": key_pem
            },
            "transport": { "type": "quic" }
        });
        let (ep3, addr3, tag3) = bind_inbound(&custom_srv_cfg, "trojan").expect("bind custom alpn");
        let ep3_handle = ep3.clone();
        let srv3_task = spawn_echo_endpoint(ep3, tag3);

        // Matching custom ALPN succeeds
        let ok_cli_cfg = json!({
            "type": "trojan",
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "alpn": ["custom-q"],
                "certificate": cert_pem
            },
            "transport": { "type": "quic" }
        });
        let ok_cli =
            QuicTransportClient::new(&ok_cli_cfg, "trojan", Addr::Socket(addr3)).expect("ok client");
        {
            let mut s = tokio::time::timeout(Duration::from_secs(5), ok_cli.dial_stream())
                .await
                .expect("phase3 ok_cli dial timeout")
                .expect("custom alpn dial");
            s.write_all(b"custom-alpn-ok").await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
                .await
                .expect("phase3 ok_cli read timeout")
                .unwrap();
            assert_eq!(got, b"custom-alpn-ok");
        }

        // Default ALPN ("h3") against server requiring ["custom-q"] fails handshake
        let bad_cli_cfg = json!({
            "type": "trojan",
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "certificate": cert_pem
            },
            "transport": { "type": "quic" }
        });
        let bad_cli =
            QuicTransportClient::new(&bad_cli_cfg, "trojan", Addr::Socket(addr3)).expect("bad client");
        assert!(
            tokio::time::timeout(Duration::from_secs(5), bad_cli.dial_stream())
                .await
                .expect("phase3 bad_cli dial timeout")
                .is_err(),
            "mismatched ALPN must fail QUIC handshake"
        );

        ep3_handle.close(0u32.into(), b"done");
        srv3_task.abort();
        let _ = srv3_task.await;
        drop(ep3_handle);
    }
}
