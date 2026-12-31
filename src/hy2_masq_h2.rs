//! Pooled HTTP/2 + HTTP/1.1 dual-stack HTTPS client for Hysteria2 masquerade `proxy` mode.
//!
//! Aligns HTTPS masquerade proxying with Go's `http.Transport` / `httputil.ReverseProxy`:
//! - Advertises ALPN `["h2", "http/1.1"]` over `rustls` with `webpki-roots` verification.
//! - Pools negotiated `h2` connections per `(host, port)` (up to 4 connections/target,
//!   32 targets LRU-evicted, 90s idle TTL, automatic GOAWAY/error eviction + one retry
//!   before committing response headers).
//! - Streams arbitrary request and response bodies in 16 KiB chunks with end-to-end
//!   H2 flow-control backpressure (`release_capacity` only after H3 write completes)
//!   and per-chunk idle timeouts (no 2 MiB / 64 MiB body caps).

use crate::quic_proto::{
    h3_write_data_chunk_timed, h3_write_headers, is_hop_by_hop_header, is_http_token,
    is_valid_header_value, join_proxy_target, parse_connection_tokens,
    proxy_h1_exchange_prefetched, H1PrefetchedBody, H3ReqBodyReader, Hy2ProxyTarget,
    ProxyStreamErr, MASQ_H3_DATA_CHUNK, MASQ_PROXY_CONNECT_TIMEOUT,
    MASQ_PROXY_RESP_HEADER_TIMEOUT,
};
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

const MASQ_H2_POOL_MAX_TARGETS: usize = 32;
const MASQ_H2_POOL_MAX_CONNS_PER_TARGET: usize = 4;
const MASQ_H2_POOL_IDLE_TTL: Duration = Duration::from_secs(90);

struct PooledH2Conn {
    send_req: h2::client::SendRequest<Bytes>,
    dead: Arc<AtomicBool>,
    last_used: Instant,
}

struct TargetPool {
    conns: Vec<PooledH2Conn>,
    last_access: Instant,
}

/// Bounded per-target HTTP/2 client connection pool for masquerade `proxy` mode.
pub(crate) struct MasqH2Pool {
    targets: Mutex<HashMap<(String, u16), TargetPool>>,
}

impl MasqH2Pool {
    pub(crate) fn new() -> Self {
        Self {
            targets: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn global() -> &'static Self {
        static POOL: OnceLock<MasqH2Pool> = OnceLock::new();
        POOL.get_or_init(MasqH2Pool::new)
    }

    pub(crate) fn try_acquire(
        &self,
        host: &str,
        port: u16,
    ) -> Option<(h2::client::SendRequest<Bytes>, Arc<AtomicBool>)> {
        let now = Instant::now();
        let mut guard = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        let key = (host.to_string(), port);
        let tp = guard.get_mut(&key)?;
        tp.conns.retain(|c| {
            !c.dead.load(Ordering::Acquire)
                && now.saturating_duration_since(c.last_used) <= MASQ_H2_POOL_IDLE_TTL
        });
        if tp.conns.is_empty() {
            guard.remove(&key);
            return None;
        }
        tp.last_access = now;
        // Pick the most recently used live connection for optimal HTTP/2 multiplexing.
        let entry = tp.conns.last_mut()?;
        entry.last_used = now;
        Some((entry.send_req.clone(), entry.dead.clone()))
    }

    pub(crate) fn insert(
        &self,
        host: String,
        port: u16,
        send_req: h2::client::SendRequest<Bytes>,
        dead: Arc<AtomicBool>,
    ) {
        let now = Instant::now();
        let mut guard = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        let key = (host, port);
        if !guard.contains_key(&key) && guard.len() >= MASQ_H2_POOL_MAX_TARGETS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, tp)| tp.last_access)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        let tp = guard.entry(key).or_insert_with(|| TargetPool {
            conns: Vec::new(),
            last_access: now,
        });
        tp.last_access = now;
        tp.conns.retain(|c| {
            !c.dead.load(Ordering::Acquire)
                && now.saturating_duration_since(c.last_used) <= MASQ_H2_POOL_IDLE_TTL
        });
        while tp.conns.len() >= MASQ_H2_POOL_MAX_CONNS_PER_TARGET {
            tp.conns.remove(0);
        }
        tp.conns.push(PooledH2Conn {
            send_req,
            dead,
            last_used: now,
        });
    }

    #[cfg(test)]
    pub(crate) fn live_conn_count(&self, host: &str, port: u16) -> usize {
        let guard = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&(host.to_string(), port))
            .map(|tp| {
                tp.conns
                    .iter()
                    .filter(|c| !c.dead.load(Ordering::Acquire))
                    .count()
            })
            .unwrap_or(0)
    }
}

/// Production HTTPS client config for masquerade proxy: `webpki-roots` + ALPN `["h2", "http/1.1"]`.
pub(crate) fn masquerade_https_client_config() -> Result<Arc<rustls::ClientConfig>> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CFG.get() {
        return Ok(cfg.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls_util::ring_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("masquerade tls versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);
    let _ = CFG.set(arc.clone());
    Ok(arc)
}

pub(crate) async fn connect_proxy_tcp(target: &Hy2ProxyTarget) -> Result<tokio::net::TcpStream> {
    tokio::time::timeout(MASQ_PROXY_CONNECT_TIMEOUT, async {
        if let Ok(ip) = target.host.parse::<std::net::IpAddr>() {
            return tokio::net::TcpStream::connect(SocketAddr::new(ip, target.port))
                .await
                .map_err(|e| anyhow!("proxy connect: {e}"));
        }
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((target.host.as_str(), target.port))
            .await
            .map_err(|e| anyhow!("proxy dns lookup: {e}"))?
            .collect();
        if addrs.is_empty() {
            bail!("proxy dns lookup returned no addresses");
        }
        let mut last_err = None;
        for sa in addrs {
            match tokio::net::TcpStream::connect(sa).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
        Err(anyhow!(
            "proxy connect failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no addresses".into())
        ))
    })
    .await
    .map_err(|_| anyhow!("proxy connect timeout"))?
}

async fn h2_send_chunk_timed(
    h2_send: &mut h2::SendStream<Bytes>,
    data: &[u8],
    idle_timeout: Duration,
) -> Result<()> {
    let mut off = 0;
    while off < data.len() {
        let want = (data.len() - off).min(MASQ_H3_DATA_CHUNK);
        h2_send.reserve_capacity(want);
        let avail = tokio::time::timeout(
            idle_timeout,
            std::future::poll_fn(|cx| h2_send.poll_capacity(cx)),
        )
        .await
        .map_err(|_| anyhow!("proxy h2 send capacity idle timeout"))?
        .ok_or_else(|| anyhow!("proxy h2 send stream closed"))?
        .map_err(|e| anyhow!("proxy h2 send capacity error: {e}"))?;
        if avail == 0 {
            continue;
        }
        let take = avail.min(data.len() - off);
        h2_send
            .send_data(Bytes::copy_from_slice(&data[off..off + take]), false)
            .map_err(|e| anyhow!("proxy h2 send_data: {e}"))?;
        off += take;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_h2_stream<R, W>(
    mut ready_sr: h2::client::SendRequest<Bytes>,
    method: &str,
    full_target: &str,
    host_hdr: &str,
    req_headers: &[(String, String)],
    prefetched: H1PrefetchedBody,
    req_body: &mut H3ReqBodyReader<'_, R>,
    send: &mut W,
    idle_timeout: Duration,
) -> std::result::Result<(), ProxyStreamErr>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let http_method = http::Method::from_bytes(method.as_bytes())
        .map_err(|e| ProxyStreamErr::BeforeHeaders(anyhow!("invalid HTTP method: {e}")))?;
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(host_hdr)
        .path_and_query(full_target)
        .build()
        .map_err(|e| ProxyStreamErr::BeforeHeaders(anyhow!("invalid H2 URI: {e}")))?;

    let mut req_builder = http::Request::builder().method(http_method).uri(uri);
    let conn_tokens = parse_connection_tokens(req_headers);
    for (k, v) in req_headers {
        if k.starts_with(':') {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || is_hop_by_hop_header(&lower, &conn_tokens)
        {
            continue;
        }
        if !is_http_token(&lower) || !is_valid_header_value(v) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            http::header::HeaderName::from_bytes(lower.as_bytes()),
            http::header::HeaderValue::from_str(v),
        ) {
            req_builder = req_builder.header(hn, hv);
        }
    }

    let end_of_stream = match &prefetched {
        H1PrefetchedBody::Fixed(0) => {
            req_builder = req_builder.header(http::header::CONTENT_LENGTH, "0");
            true
        }
        H1PrefetchedBody::Fixed(cl) => {
            req_builder = req_builder.header(http::header::CONTENT_LENGTH, cl.to_string());
            false
        }
        H1PrefetchedBody::BufferedSmall(buf) => {
            if !buf.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
                req_builder =
                    req_builder.header(http::header::CONTENT_LENGTH, buf.len().to_string());
            }
            buf.is_empty()
        }
        H1PrefetchedBody::Chunked { .. } => false,
    };

    let req = req_builder
        .body(())
        .map_err(|e| ProxyStreamErr::BeforeHeaders(anyhow!("build H2 request: {e}")))?;

    let (resp_fut, mut h2_send) = ready_sr
        .send_request(req, end_of_stream)
        .map_err(|e| ProxyStreamErr::BeforeHeaders(anyhow!("proxy h2 send_request: {e}")))?;

    let is_head = method == "HEAD";
    let headers_committed = AtomicBool::new(false);

    let upload_fut = async {
        if end_of_stream {
            return Ok::<(), anyhow::Error>(());
        }
        match prefetched {
            H1PrefetchedBody::Fixed(expected_cl) => {
                let mut sent: u64 = 0;
                let mut buf = vec![0u8; MASQ_H3_DATA_CHUNK];
                loop {
                    let n = req_body
                        .next_chunk(&mut buf)
                        .await
                        .map_err(|e| anyhow!("h3 req body read: {e:?}"))?;
                    if n == 0 {
                        break;
                    }
                    sent = sent
                        .checked_add(n as u64)
                        .ok_or_else(|| anyhow!("request body length overflow"))?;
                    if sent > expected_cl {
                        h2_send.send_reset(h2::Reason::CANCEL);
                        bail!("request body exceeded declared content-length {expected_cl}");
                    }
                    h2_send_chunk_timed(&mut h2_send, &buf[..n], idle_timeout).await?;
                }
                if sent != expected_cl {
                    h2_send.send_reset(h2::Reason::CANCEL);
                    bail!("request body truncated: got {sent}B, declared {expected_cl}B");
                }
                h2_send
                    .send_data(Bytes::new(), true)
                    .map_err(|e| anyhow!("proxy h2 end_stream: {e}"))?;
            }
            H1PrefetchedBody::BufferedSmall(buf) => {
                if !buf.is_empty() {
                    h2_send_chunk_timed(&mut h2_send, &buf, idle_timeout).await?;
                }
                h2_send
                    .send_data(Bytes::new(), true)
                    .map_err(|e| anyhow!("proxy h2 end_stream: {e}"))?;
            }
            H1PrefetchedBody::Chunked { first } => {
                if !first.is_empty() {
                    h2_send_chunk_timed(&mut h2_send, &first, idle_timeout).await?;
                }
                let mut buf = vec![0u8; MASQ_H3_DATA_CHUNK];
                loop {
                    let n = req_body
                        .next_chunk(&mut buf)
                        .await
                        .map_err(|e| anyhow!("h3 req body read: {e:?}"))?;
                    if n == 0 {
                        break;
                    }
                    h2_send_chunk_timed(&mut h2_send, &buf[..n], idle_timeout).await?;
                }
                h2_send
                    .send_data(Bytes::new(), true)
                    .map_err(|e| anyhow!("proxy h2 end_stream: {e}"))?;
            }
        }
        Ok(())
    };

    let download_fut = async {
        let resp = tokio::time::timeout(MASQ_PROXY_RESP_HEADER_TIMEOUT, resp_fut)
            .await
            .map_err(|_| ProxyStreamErr::BeforeHeaders(anyhow!("proxy h2 response header timeout")))?
            .map_err(|e| ProxyStreamErr::BeforeHeaders(anyhow!("proxy h2 response: {e}")))?;

        let status = resp.status().as_u16();
        let mut raw_headers: Vec<(String, String)> = Vec::with_capacity(resp.headers().len());
        for (k, v) in resp.headers() {
            let lower = k.as_str().to_ascii_lowercase();
            if let Ok(vs) = v.to_str() {
                if is_http_token(&lower) && is_valid_header_value(vs) {
                    raw_headers.push((lower, vs.to_string()));
                }
            }
        }
        let resp_conn_tokens = parse_connection_tokens(&raw_headers);
        let mut out_headers = Vec::with_capacity(raw_headers.len());
        for (k, v) in raw_headers {
            if k.starts_with(':') || is_hop_by_hop_header(&k, &resp_conn_tokens) {
                continue;
            }
            out_headers.push((k, v));
        }

        headers_committed.store(true, Ordering::Release);
        h3_write_headers(send, status, &out_headers)
            .await
            .map_err(ProxyStreamErr::AfterHeaders)?;

        let no_body = is_head || (100..=199).contains(&status) || status == 204 || status == 304;
        if no_body {
            return Ok(());
        }

        let mut body = resp.into_body();
        loop {
            match tokio::time::timeout(idle_timeout, body.data()).await {
                Ok(Some(Ok(chunk))) => {
                    let n = chunk.len();
                    if n > 0 {
                        h3_write_data_chunk_timed(send, &chunk, idle_timeout)
                            .await
                            .map_err(ProxyStreamErr::AfterHeaders)?;
                        // End-to-end backpressure: only release H2 receive window after
                        // downstream H3 write completes.
                        let _ = body.flow_control().release_capacity(n);
                    }
                }
                Ok(Some(Err(e))) => {
                    return Err(ProxyStreamErr::AfterHeaders(anyhow!(
                        "proxy h2 recv body: {e}"
                    )));
                }
                Ok(None) => break,
                Err(_) => {
                    return Err(ProxyStreamErr::AfterHeaders(anyhow!(
                        "proxy h2 recv body idle timeout"
                    )));
                }
            }
        }
        Ok(())
    };

    tokio::pin!(upload_fut);
    tokio::pin!(download_fut);
    let mut upload_done = false;
    loop {
        if upload_done {
            return download_fut.await;
        }
        tokio::select! {
            biased;
            r = &mut download_fut => {
                return r;
            }
            u = &mut upload_fut => {
                match u {
                    Ok(()) => upload_done = true,
                    Err(e) => {
                        return Err(if headers_committed.load(Ordering::Acquire) {
                            ProxyStreamErr::AfterHeaders(e)
                        } else {
                            ProxyStreamErr::BeforeHeaders(e)
                        });
                    }
                }
            }
        }
    }
}

/// HTTPS dual-stack proxy entry point: tries pooled H2 first (with 1-shot retry on stale
/// pooled connection before headers are committed), otherwise dials TLS with ALPN
/// `["h2", "http/1.1"]` and dispatches to H2 or streaming H1.1 based on negotiated ALPN.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_https_dual_stack<R, W>(
    pool: &MasqH2Pool,
    tls_cfg: Arc<rustls::ClientConfig>,
    target: &Hy2ProxyTarget,
    rewrite_host: bool,
    method: &str,
    path: &str,
    authority: &str,
    req_headers: &[(String, String)],
    prefetched: H1PrefetchedBody,
    req_body: &mut H3ReqBodyReader<'_, R>,
    send: &mut W,
    idle_timeout: Duration,
) -> std::result::Result<(), ProxyStreamErr>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let full_target = join_proxy_target(target, path);
    let host_hdr = if rewrite_host {
        target.authority.as_str()
    } else if !authority.is_empty() && is_valid_header_value(authority) {
        authority
    } else if let Some(h) =
        crate::quic_proto::header_get(req_headers, "host").filter(|h| is_valid_header_value(h))
    {
        h
    } else {
        target.authority.as_str()
    };

    // 1) Fast path: try an existing live pooled H2 connection.
    if let Some((sr, dead)) = pool.try_acquire(&target.host, target.port) {
        match tokio::time::timeout(MASQ_PROXY_CONNECT_TIMEOUT, sr.ready()).await {
            Ok(Ok(ready_sr)) => {
                return Box::pin(execute_h2_stream(
                    ready_sr,
                    method,
                    &full_target,
                    host_hdr,
                    req_headers,
                    prefetched,
                    req_body,
                    send,
                    idle_timeout,
                ))
                .await;
            }
            _ => {
                // Stale/GOAWAY'd pooled connection before sending any bytes: evict & dial fresh.
                dead.store(true, Ordering::Release);
            }
        }
    }

    // 2) Dial fresh TCP + TLS advertising ALPN ["h2", "http/1.1"].
    let tcp = connect_proxy_tcp(target)
        .await
        .map_err(ProxyStreamErr::BeforeHeaders)?;
    let sni = rustls::pki_types::ServerName::try_from(target.host.clone()).map_err(|_| {
        ProxyStreamErr::BeforeHeaders(anyhow!("proxy invalid SNI '{}'", target.host))
    })?;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let tls = tokio::time::timeout(MASQ_PROXY_CONNECT_TIMEOUT, connector.connect(sni, tcp))
        .await
        .map_err(|_| ProxyStreamErr::BeforeHeaders(anyhow!("proxy tls handshake timeout")))?
        .map_err(|e| ProxyStreamErr::BeforeHeaders(anyhow!("proxy tls handshake: {e}")))?;

    let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    if negotiated_h2 {
        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_window_size(1 << 20)
            .initial_connection_window_size(2 << 20)
            .max_send_buffer_size(256 << 10)
            .max_header_list_size(64 << 10);
        let (send_req, conn) =
            tokio::time::timeout(MASQ_PROXY_CONNECT_TIMEOUT, builder.handshake(tls))
                .await
                .map_err(|_| ProxyStreamErr::BeforeHeaders(anyhow!("proxy h2 handshake timeout")))?
                .map_err(|e| ProxyStreamErr::BeforeHeaders(anyhow!("proxy h2 handshake: {e}")))?;
        let dead = Arc::new(AtomicBool::new(false));
        let dead_bg = dead.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            dead_bg.store(true, Ordering::Release);
        });
        pool.insert(
            target.host.clone(),
            target.port,
            send_req.clone(),
            dead.clone(),
        );
        let ready_sr = tokio::time::timeout(MASQ_PROXY_CONNECT_TIMEOUT, send_req.ready())
            .await
            .map_err(|_| ProxyStreamErr::BeforeHeaders(anyhow!("proxy h2 ready timeout")))?
            .map_err(|e| {
                dead.store(true, Ordering::Release);
                ProxyStreamErr::BeforeHeaders(anyhow!("proxy h2 ready: {e}"))
            })?;
        Box::pin(execute_h2_stream(
            ready_sr,
            method,
            &full_target,
            host_hdr,
            req_headers,
            prefetched,
            req_body,
            send,
            idle_timeout,
        ))
        .await
    } else {
        Box::pin(proxy_h1_exchange_prefetched(
            tls,
            method,
            &full_target,
            host_hdr,
            req_headers,
            prefetched,
            req_body,
            send,
            "https",
            idle_timeout,
        ))
        .await
    }
}
