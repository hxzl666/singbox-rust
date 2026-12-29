//! HTTP/2 client and server connection layer for xhttp transport (RFC 9113).
//!
//! Wraps the `h2` crate behind the version-agnostic [`HttpRequest`],
//! [`HttpResponseHead`], [`ClientExchange`], and [`ServerExchange`] types so
//! xhttp session logic can drive streams over plain `AsyncRead`/`AsyncWrite`
//! (`BoxStream`) without knowing HTTP/2 framing details.
//!
//! Design choices & honest limits:
//! - Bodies are adapted directly onto `h2::SendStream` / `h2::RecvStream`
//!   without spawning extra per-stream pump tasks. Writes reserve and await
//!   stream/connection flow-control capacity in chunks of at most 16 KiB so
//!   memory stays bounded under backpressure; reads release flow-control
//!   capacity byte-for-byte as callers consume data.
//! - Neither client nor server injects `content-length` automatically, matching
//!   streaming DATA-frame semantics (equivalent to HTTP/1.1 chunked encoding).
//! - Response/request trailers are ignored (treated as end of body).
//! - If a server handler drops [`ServerExchange`] without invoking `respond`,
//!   an empty HTTP `500` response (`END_STREAM`) is sent so the client sees a
//!   clean failure and the connection remains reusable for subsequent streams.
//! - Server push is disabled on the client (`SETTINGS_ENABLE_PUSH = 0`).
//! - `H2ClientConn::close()` immediately terminates the driver task and drops
//!   the underlying transport; dropping all `H2ClientConn` clones without
//!   calling `close()` lets active streams drain before the driver sends
//!   `GOAWAY(NO_ERROR)` and exits.
//! - `serve(..., max_header_bytes)` treats `0` as no explicit cap beyond `h2`
//!   defaults (16 MiB). When non-zero, requests whose combined pseudo-header
//!   values (`method` + `path` + `authority`) and regular header names+values
//!   exceed `max_header_bytes` are rejected with `RST_STREAM(ENHANCE_YOUR_CALM)`.

use crate::core::BoxStream;
use crate::http_types::{
    ClientExchange, H2ConnParams, HttpRequest, HttpResponseHead, ServerExchange, ServerHandler,
};
use anyhow::{anyhow, Context as _, Result};
use bytes::{Buf, Bytes};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Maximum payload per HTTP/2 DATA frame written by `H2SendBody` (matches the
/// RFC 9113 default `SETTINGS_MAX_FRAME_SIZE` of 16 KiB).
const MAX_DATA_CHUNK: usize = 16 * 1024;

/// Initial stream-level receive flow-control window (1 MiB).
const INITIAL_STREAM_WINDOW: u32 = 1 << 20;

/// Initial connection-level receive flow-control window (2 MiB).
const INITIAL_CONN_WINDOW: u32 = 2 << 20;

/// Per-stream send buffer cap inside `h2` (256 KiB) to prevent unbounded
/// buffering even if a remote advertises a huge window.
const MAX_SEND_BUFFER: usize = 256 * 1024;

/// Client max received header list size (1 MiB) so long padding headers
/// (100-1000+ bytes and beyond) are accepted without hitting small defaults.
const CLIENT_MAX_HEADER_LIST_SIZE: u32 = 1 << 20;

/// Server concurrent stream limit per connection.
const SERVER_MAX_CONCURRENT_STREAMS: u32 = 256;

struct PingState {
    pp: h2::PingPong,
    /// True if a prior `ping()` sent a PING frame and was cancelled before
    /// observing the PONG. `h2` rejects overlapping user pings, so the next
    /// caller drains the pending PONG first.
    in_flight: bool,
}

struct ClientConnInner {
    send_req: h2::client::SendRequest<Bytes>,
    ping_pong: tokio::sync::Mutex<PingState>,
    closed: Arc<AtomicBool>,
    close_tx: tokio::sync::watch::Sender<bool>,
}

/// Multiplexed HTTP/2 client connection handle.
///
/// Cheap to clone; all clones share the same underlying HTTP/2 connection and
/// background driver task.
#[derive(Clone)]
pub struct H2ClientConn {
    inner: Arc<ClientConnInner>,
}

impl H2ClientConn {
    /// Take over an already-connected (TCP/TLS/REALITY) stream, run the
    /// HTTP/2 client handshake, and spawn the connection driver task.
    pub async fn connect(stream: BoxStream) -> Result<Self> {
        Self::connect_with_params(stream, H2ConnParams::default()).await
    }

    /// Like `connect`, applying Xray `h2Params` (Go HTTP2Config):
    /// receive buffers map to initial flow-control windows,
    /// MaxReadFrameSize to SETTINGS_MAX_FRAME_SIZE, header table
    /// sizes to HPACK table limits. MaxConcurrentStreams is a
    /// server-side setting and is applied in `serve_with_params`.
    pub async fn connect_with_params(
        stream: BoxStream,
        params: H2ConnParams,
    ) -> Result<Self> {
        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_window_size(
                params
                    .max_receive_buffer_per_stream
                    .unwrap_or(INITIAL_STREAM_WINDOW),
            )
            .initial_connection_window_size(
                params
                    .max_receive_buffer_per_connection
                    .unwrap_or(INITIAL_CONN_WINDOW),
            )
            .max_header_list_size(CLIENT_MAX_HEADER_LIST_SIZE)
            .max_send_buffer_size(MAX_SEND_BUFFER);
        if let Some(n) = params.max_read_frame_size {
            builder.max_frame_size(n);
        }
        if let Some(n) = params.max_decoder_header_table_size {
            builder.header_table_size(n);
        }

        let (send_req, mut conn) = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            builder.handshake::<BoxStream, Bytes>(stream),
        )
        .await
        .map_err(|_| anyhow!("h2 client handshake deadline"))?
        .context("h2 client handshake failed")?;

        let ping_pong = conn
            .ping_pong()
            .ok_or_else(|| anyhow!("h2 client connection missing PingPong handle"))?;

        let closed = Arc::new(AtomicBool::new(false));
        let closed_driver = closed.clone();
        let (close_tx, mut close_rx) = tokio::sync::watch::channel(false);

        tokio::spawn(async move {
            tokio::select! {
                res = &mut conn => {
                    if let Err(e) = res {
                        tracing::debug!("h2 client connection driver ended: {e}");
                    }
                }
                _ = async {
                    loop {
                        if *close_rx.borrow_and_update() {
                            break;
                        }
                        if close_rx.changed().await.is_err() {
                            // All H2ClientConn handles were dropped without
                            // calling close(). Stay pending so `conn` finishes
                            // any active streams and exits cleanly once its
                            // last reference drops.
                            std::future::pending::<()>().await;
                        }
                    }
                } => {
                    tracing::debug!("h2 client connection closed by caller");
                }
            }
            closed_driver.store(true, Ordering::Release);
            // Dropping `conn` here closes the underlying socket and wakes any
            // waiting SendRequest / SendStream / RecvStream / PingPong handles.
        });

        Ok(Self {
            inner: Arc::new(ClientConnInner {
                send_req,
                ping_pong: tokio::sync::Mutex::new(PingState {
                    pp: ping_pong,
                    in_flight: false,
                }),
                closed,
                close_tx,
            }),
        })
    }

    /// Open one request stream. If `end_of_stream` is true, no request body
    /// will be sent (`send_body` is already closed). Waits for stream capacity
    /// before sending headers.
    pub async fn request(&self, req: HttpRequest, end_of_stream: bool) -> Result<ClientExchange> {
        if self.is_closed() {
            return Err(anyhow!("h2 client connection is closed"));
        }

        let http_req = build_h2_request(&req)?;

        // Wait for stream concurrency capacity on a cloned handle so multiple
        // callers can open streams concurrently without an outer mutex.
        let sr = self.inner.send_req.clone();
        let mut sr = sr.ready().await.map_err(|e| {
            self.inner.closed.store(true, Ordering::Release);
            anyhow!("h2 client connection not ready: {e}")
        })?;

        if self.is_closed() {
            return Err(anyhow!("h2 client connection is closed"));
        }

        let (resp_fut, send_stream) = sr
            .send_request(http_req, end_of_stream)
            .context("h2 send_request failed")?;

        let send_body: BoxStream = if end_of_stream {
            drop(send_stream);
            Box::pin(H2SendBody::closed())
        } else {
            Box::pin(H2SendBody::new(send_stream))
        };

        let response = Box::pin(async move {
            let resp = resp_fut.await.context("h2 response headers failed")?;
            let status = resp.status().as_u16();
            let headers = header_map_to_vec(resp.headers());
            let recv_body: BoxStream = Box::pin(H2RecvBody::new(resp.into_body()));
            Ok((HttpResponseHead { status, headers }, recv_body))
        });

        Ok(ClientExchange {
            send_body,
            response,
        })
    }

    /// Returns true once the connection driver has exited (including after
    /// peer GOAWAY/EOF) or `close()` was called.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Send an HTTP/2 PING and await the PONG; returns `Err` if the connection
    /// is dead or closed. Used for keepalive probes.
    pub async fn ping(&self) -> Result<()> {
        if self.is_closed() {
            return Err(anyhow!("h2 client connection is closed"));
        }

        let mut guard = self.inner.ping_pong.lock().await;
        if self.is_closed() {
            return Err(anyhow!("h2 client connection is closed"));
        }

        if guard.in_flight {
            futures::future::poll_fn(|cx| guard.pp.poll_pong(cx))
                .await
                .context("h2 ping failed awaiting prior pong")?;
            guard.in_flight = false;
        }

        guard
            .pp
            .send_ping(h2::Ping::opaque())
            .context("h2 send_ping failed")?;
        guard.in_flight = true;

        let res = futures::future::poll_fn(|cx| guard.pp.poll_pong(cx)).await;
        guard.in_flight = false;
        res.context("h2 ping failed")?;
        Ok(())
    }

    /// Immediately close the connection and stop the background driver task.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        let _ = self.inner.close_tx.send(true);
    }
}

/// Serve one HTTP/2 connection (server side): accept request streams and
/// invoke `handler` for each. Returns when the connection ends or errors.
///
/// `max_header_bytes`: reject (`RST_STREAM` with `ENHANCE_YOUR_CALM`) requests
/// whose header list exceeds this many bytes (sum of regular header name+value
/// lengths plus `method`, `path`, and `authority` lengths). `0` means no
/// explicit cap beyond `h2`'s defaults (16 MiB).
pub async fn serve(
    stream: BoxStream,
    handler: ServerHandler,
    max_header_bytes: usize,
) -> Result<()> {
    serve_with_params(stream, handler, max_header_bytes, H2ConnParams::default()).await
}

/// Like `serve`, applying Xray `h2Params`: MaxConcurrentStreams,
/// receive buffers (initial windows), MaxReadFrameSize and HPACK
/// header table size.
pub async fn serve_with_params(
    stream: BoxStream,
    handler: ServerHandler,
    max_header_bytes: usize,
    params: H2ConnParams,
) -> Result<()> {
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(
            params
                .max_receive_buffer_per_stream
                .unwrap_or(INITIAL_STREAM_WINDOW),
        )
        .initial_connection_window_size(
            params
                .max_receive_buffer_per_connection
                .unwrap_or(INITIAL_CONN_WINDOW),
        )
        .max_concurrent_streams(
            params
                .max_concurrent_streams
                .unwrap_or(SERVER_MAX_CONCURRENT_STREAMS),
        )
        .max_send_buffer_size(MAX_SEND_BUFFER);
    if let Some(n) = params.max_read_frame_size {
        builder.max_frame_size(n);
    }
    if let Some(n) = params.max_decoder_header_table_size {
        builder.header_table_size(n);
    }

    if max_header_bytes > 0 {
        // RFC 9113 counts +32 bytes per field plus pseudo-headers toward
        // SETTINGS_MAX_HEADER_LIST_SIZE; give the codec enough headroom so
        // legitimate requests within `max_header_bytes` aren't falsely rejected
        // while still capping HPACK decode memory against abuse.
        let codec_cap = max_header_bytes
            .saturating_mul(2)
            .saturating_add(4096)
            .min(u32::MAX as usize) as u32;
        builder.max_header_list_size(codec_cap);
    }

    let mut conn = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        builder.handshake::<BoxStream, Bytes>(stream),
    )
    .await
    .map_err(|_| anyhow!("h2 server handshake deadline"))?
    .context("h2 server handshake failed")?;

    while let Some(res) = conn.accept().await {
        let (req, mut send_resp) = res.context("h2 server accept failed")?;
        let http_req = parse_h2_request(&req);

        if max_header_bytes > 0 && request_header_bytes(&http_req) > max_header_bytes {
            send_resp.send_reset(h2::Reason::ENHANCE_YOUR_CALM);
            continue;
        }

        let recv_body: BoxStream = Box::pin(H2RecvBody::new(req.into_body()));
        let mut guard = RespondGuard(Some(send_resp));

        let respond = Box::new(move |status: u16, headers: Vec<(String, String)>| -> Result<BoxStream> {
            let mut sr = guard
                .0
                .take()
                .ok_or_else(|| anyhow!("h2 response already sent"))?;
            let resp = build_h2_response(status, &headers)?;
            let send_stream = sr
                .send_response(resp, false)
                .context("h2 send_response failed")?;
            Ok(Box::pin(H2SendBody::new(send_stream)))
        });

        handler(ServerExchange {
            request: http_req,
            recv_body,
            respond,
        });
    }

    // Ensure the underlying connection has flushed any final frames (e.g.
    // GOAWAY / RST_STREAM) before returning.
    futures::future::poll_fn(|cx| conn.poll_closed(cx))
        .await
        .context("h2 server close failed")?;

    Ok(())
}

/// Sends an empty HTTP 500 response if the server handler drops
/// [`ServerExchange`] without invoking `respond`, keeping the connection
/// healthy for subsequent streams.
struct RespondGuard(Option<h2::server::SendResponse<Bytes>>);

impl Drop for RespondGuard {
    fn drop(&mut self) {
        if let Some(mut sr) = self.0.take() {
            if let Ok(resp) = http::Response::builder()
                .status(http::StatusCode::INTERNAL_SERVER_ERROR)
                .version(http::Version::HTTP_2)
                .body(())
            {
                let _ = sr.send_response(resp, true);
            }
        }
    }
}

/// Write-side body adapter over `h2::SendStream<Bytes>`.
///
/// Respects HTTP/2 stream and connection flow control via `reserve_capacity` /
/// `poll_capacity` and limits writes to [`MAX_DATA_CHUNK`] bytes at a time.
/// `poll_shutdown` sends an empty DATA frame with `END_STREAM`.
/// Dropping before shutdown lets `h2::SendStream` send `RST_STREAM(CANCEL)` so
/// the peer observes an error rather than a silent EOF.
struct H2SendBody {
    stream: Option<h2::SendStream<Bytes>>,
    ended: bool,
}

impl H2SendBody {
    fn new(stream: h2::SendStream<Bytes>) -> Self {
        Self {
            stream: Some(stream),
            ended: false,
        }
    }

    fn closed() -> Self {
        Self {
            stream: None,
            ended: true,
        }
    }
}

impl AsyncRead for H2SendBody {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Write-only body stream: reads immediately report EOF.
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2SendBody {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.ended {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 send stream already closed",
            )));
        }
        let stream = match self.stream.as_mut() {
            Some(s) => s,
            _ => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 send stream already closed",
                )));
            }
        };

        let want = buf.len().min(MAX_DATA_CHUNK);
        let cap = if stream.capacity() > 0 {
            stream.capacity()
        } else {
            stream.reserve_capacity(want);
            match stream.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.ended = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/2 stream closed or reset by peer",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    self.ended = true;
                    return Poll::Ready(Err(h2_err_to_io(e)));
                }
                Poll::Ready(Some(Ok(n))) => n,
            }
        };

        let to_send = want.min(cap);
        let data = Bytes::copy_from_slice(&buf[..to_send]);
        if let Err(e) = stream.send_data(data, false) {
            self.ended = true;
            return Poll::Ready(Err(h2_err_to_io(e)));
        }

        // Return any excess assigned capacity (possible if a prior larger
        // write was cancelled after reservation) so sibling streams are not
        // starved of connection window.
        if stream.capacity() > 0 {
            stream.reserve_capacity(0);
        }

        Poll::Ready(Ok(to_send))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // `send_data` already hands frames to the connection driver task.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        self.ended = true;
        if let Some(mut stream) = self.stream.take() {
            stream
                .send_data(Bytes::new(), true)
                .map_err(h2_err_to_io)?;
        }
        Poll::Ready(Ok(()))
    }
}

/// Read-side body adapter over `h2::RecvStream`.
///
/// Releases HTTP/2 flow-control capacity only as bytes are copied into the
/// caller's `ReadBuf`, ignores trailers, skips empty DATA frames, and surfaces
/// mid-stream resets/errors as `io::Error` rather than silent EOF.
struct H2RecvBody {
    recv: Option<h2::RecvStream>,
    buf: Bytes,
}

impl H2RecvBody {
    fn new(recv: h2::RecvStream) -> Self {
        Self {
            recv: Some(recv),
            buf: Bytes::new(),
        }
    }
}

impl AsyncRead for H2RecvBody {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        read_buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if read_buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.buf.is_empty() {
            let n = self.buf.len().min(read_buf.remaining());
            read_buf.put_slice(&self.buf[..n]);
            self.buf.advance(n);
            if let Some(recv) = self.recv.as_mut() {
                let _ = recv.flow_control().release_capacity(n);
            }
            return Poll::Ready(Ok(()));
        }

        loop {
            let recv = match self.recv.as_mut() {
                Some(r) => r,
                None => return Poll::Ready(Ok(())),
            };

            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // END_STREAM reached (or trailers arrived, which we ignore).
                    self.recv = None;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    self.recv = None;
                    return Poll::Ready(Err(h2_err_to_io(e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        // Do not confuse an empty DATA frame with EOF.
                        continue;
                    }
                    let n = chunk.len().min(read_buf.remaining());
                    read_buf.put_slice(&chunk[..n]);
                    let _ = recv.flow_control().release_capacity(n);
                    if n < chunk.len() {
                        self.buf = chunk.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2RecvBody {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "HTTP/2 receive body is read-only",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn is_hop_by_hop(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "connection" | "transfer-encoding" | "keep-alive" | "upgrade" | "proxy-connection"
    )
}

fn append_headers(dst: &mut http::HeaderMap, headers: &[(String, String)]) -> Result<()> {
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        // RFC 9113 §8.2.2 forbids HTTP/1.1 connection-specific headers on H2.
        if is_hop_by_hop(&lower) {
            continue;
        }
        if lower == "te" && !v.eq_ignore_ascii_case("trailers") {
            continue;
        }
        let name = http::header::HeaderName::from_bytes(lower.as_bytes())
            .with_context(|| format!("invalid header name: {k:?}"))?;
        let val = http::header::HeaderValue::from_bytes(v.as_bytes())
            .with_context(|| format!("invalid header value for {k:?}"))?;
        dst.append(name, val);
    }
    Ok(())
}

fn header_map_to_vec(map: &http::HeaderMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn build_h2_request(req: &HttpRequest) -> Result<http::Request<()>> {
    let method_str = if req.method.is_empty() {
        "GET"
    } else {
        req.method.as_str()
    };
    let method = http::Method::from_bytes(method_str.as_bytes())
        .with_context(|| format!("invalid HTTP method: {:?}", req.method))?;

    let authority = if !req.authority.is_empty() {
        req.authority.as_str()
    } else {
        req.header("host").unwrap_or("localhost")
    };

    let path = if req.path.is_empty() {
        "/"
    } else {
        req.path.as_str()
    };

    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()
        .with_context(|| format!("invalid HTTP/2 URI: authority={authority:?} path={path:?}"))?;

    let mut http_req = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(http::Version::HTTP_2)
        .body(())
        .context("failed to build HTTP/2 request")?;

    append_headers(http_req.headers_mut(), &req.headers)?;
    Ok(http_req)
}

fn parse_h2_request(req: &http::Request<h2::RecvStream>) -> HttpRequest {
    let method = req.method().as_str().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    let headers = header_map_to_vec(req.headers());
    HttpRequest {
        method,
        path,
        authority,
        headers,
    }
}

fn build_h2_response(status: u16, headers: &[(String, String)]) -> Result<http::Response<()>> {
    let status_code = http::StatusCode::from_u16(status)
        .with_context(|| format!("invalid HTTP status code: {status}"))?;
    let mut resp = http::Response::builder()
        .status(status_code)
        .version(http::Version::HTTP_2)
        .body(())
        .context("failed to build HTTP/2 response")?;
    append_headers(resp.headers_mut(), headers)?;
    Ok(resp)
}

fn request_header_bytes(req: &HttpRequest) -> usize {
    let mut total = req
        .method
        .len()
        .saturating_add(req.path.len())
        .saturating_add(req.authority.len());
    for (k, v) in &req.headers {
        total = total.saturating_add(k.len()).saturating_add(v.len());
    }
    total
}

fn h2_err_to_io(err: h2::Error) -> io::Error {
    if let Some(io_err) = err.get_io() {
        return io::Error::new(io_err.kind(), err.to_string());
    }
    if err.is_reset() || err.is_go_away() {
        return io::Error::new(io::ErrorKind::ConnectionReset, err.to_string());
    }
    io::Error::new(io::ErrorKind::Other, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    async fn setup_pair(
        handler: ServerHandler,
        max_header_bytes: usize,
    ) -> (H2ClientConn, tokio::task::JoinHandle<Result<()>>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            serve(Box::pin(server_io), handler, max_header_bytes).await
        });
        let client = H2ClientConn::connect(Box::pin(client_io))
            .await
            .expect("client connect");
        (client, server_task)
    }

    #[tokio::test]
    async fn test_h2_stream_one_echo_and_long_padding_header() {
        timeout(TEST_TIMEOUT, async {
            let padding = "p".repeat(1000);
            let expected_padding = padding.clone();

            let handler: ServerHandler = Arc::new(move |mut ex: ServerExchange| {
                let expected_padding = expected_padding.clone();
                tokio::spawn(async move {
                    assert_eq!(ex.request.method, "POST");
                    assert_eq!(ex.request.path, "/xhttp/stream-one?pad=1");
                    assert_eq!(ex.request.authority, "edge.example.com");
                    assert_eq!(
                        ex.request.header("x-padding"),
                        Some(expected_padding.as_str())
                    );
                    assert_eq!(ex.request.header("x-custom"), Some("alpha"));
                    assert!(ex.request.header("content-length").is_none());

                    let mut resp_body = (ex.respond)(
                        200,
                        vec![
                            ("x-echo-padding".into(), expected_padding),
                            ("content-type".into(), "application/octet-stream".into()),
                        ],
                    )
                    .expect("server respond");

                    let mut buf = [0u8; 256];
                    loop {
                        let n = ex.recv_body.read(&mut buf).await.expect("server read");
                        if n == 0 {
                            break;
                        }
                        resp_body
                            .write_all(&buf[..n])
                            .await
                            .expect("server write");
                    }
                    resp_body.shutdown().await.expect("server shutdown");
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;

            let req = HttpRequest {
                method: "POST".into(),
                path: "/xhttp/stream-one?pad=1".into(),
                authority: "edge.example.com".into(),
                headers: vec![
                    ("x-padding".into(), padding.clone()),
                    ("x-custom".into(), "alpha".into()),
                ],
            };
            let mut ex = client.request(req, false).await.expect("client request");

            let chunks: &[&[u8]] = &[
                b"first-chunk-",
                b"second-chunk-",
                b"third-chunk-0123456789-",
                b"fourth-chunk-end",
            ];
            let mut expected = Vec::new();
            for chunk in chunks {
                expected.extend_from_slice(chunk);
                ex.send_body
                    .write_all(chunk)
                    .await
                    .expect("client write chunk");
            }
            ex.send_body.shutdown().await.expect("client shutdown");

            let (head, mut recv_body) = ex.response.await.expect("client response");
            assert_eq!(head.status, 200);
            assert_eq!(head.header("x-echo-padding"), Some(padding.as_str()));
            assert_eq!(head.header("content-type"), Some("application/octet-stream"));
            assert!(head.header("content-length").is_none());

            let mut got = Vec::new();
            recv_body.read_to_end(&mut got).await.expect("client read");
            assert_eq!(got, expected);

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_get_end_of_stream_download() {
        timeout(TEST_TIMEOUT, async {
            let payload = b"streaming-download-body-payload-0123456789".repeat(50);
            let server_payload = payload.clone();

            let handler: ServerHandler = Arc::new(move |mut ex: ServerExchange| {
                let server_payload = server_payload.clone();
                tokio::spawn(async move {
                    assert_eq!(ex.request.method, "GET");
                    assert_eq!(ex.request.path, "/xhttp/session-42");

                    let mut req_bytes = Vec::new();
                    ex.recv_body
                        .read_to_end(&mut req_bytes)
                        .await
                        .expect("server read empty body");
                    assert!(req_bytes.is_empty());

                    let mut resp_body = (ex.respond)(
                        200,
                        vec![("cache-control".into(), "no-store".into())],
                    )
                    .expect("server respond");

                    for chunk in server_payload.chunks(128) {
                        resp_body.write_all(chunk).await.expect("server write");
                    }
                    resp_body.shutdown().await.expect("server shutdown");
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;

            let req = HttpRequest {
                method: "GET".into(),
                path: "/xhttp/session-42".into(),
                authority: "dl.example.com".into(),
                headers: vec![],
            };
            let mut ex = client.request(req, true).await.expect("client GET");
            // Writing to an end_of_stream request body must error.
            assert!(ex.send_body.write_all(b"nope").await.is_err());

            let (head, mut recv_body) = ex.response.await.expect("client response");
            assert_eq!(head.status, 200);
            assert_eq!(head.header("cache-control"), Some("no-store"));

            let mut got = Vec::new();
            recv_body.read_to_end(&mut got).await.expect("client read");
            assert_eq!(got, payload);

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_concurrent_streams() {
        timeout(TEST_TIMEOUT, async {
            let handler: ServerHandler = Arc::new(|mut ex: ServerExchange| {
                tokio::spawn(async move {
                    let id = ex
                        .request
                        .header("x-stream-idx")
                        .unwrap_or("")
                        .to_string();
                    let mut body = Vec::new();
                    ex.recv_body
                        .read_to_end(&mut body)
                        .await
                        .expect("server read");

                    let mut resp_body = (ex.respond)(200, vec![("x-stream-idx".into(), id)])
                        .expect("server respond");
                    resp_body.write_all(&body).await.expect("server write");
                    resp_body.shutdown().await.expect("server shutdown");
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;

            let mut tasks = Vec::new();
            for i in 0..8usize {
                let c = client.clone();
                tasks.push(tokio::spawn(async move {
                    let payload = vec![(i as u8).wrapping_mul(31).wrapping_add(7); 4096 + i * 513];
                    let req = HttpRequest {
                        method: "POST".into(),
                        path: format!("/stream/{i}"),
                        authority: "mux.example.com".into(),
                        headers: vec![("x-stream-idx".into(), i.to_string())],
                    };
                    let mut ex = c.request(req, false).await.expect("request");
                    for part in payload.chunks(777) {
                        ex.send_body.write_all(part).await.expect("write");
                    }
                    ex.send_body.shutdown().await.expect("shutdown");

                    let (head, mut recv_body) = ex.response.await.expect("response");
                    assert_eq!(head.status, 200);
                    assert_eq!(head.header("x-stream-idx"), Some(i.to_string().as_str()));

                    let mut got = Vec::new();
                    recv_body.read_to_end(&mut got).await.expect("read");
                    assert_eq!(got, payload);
                }));
            }

            for t in tasks {
                t.await.expect("stream task panicked");
            }

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_half_close() {
        timeout(TEST_TIMEOUT, async {
            let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
            let eof_tx = Arc::new(std::sync::Mutex::new(Some(eof_tx)));

            let handler: ServerHandler = Arc::new(move |mut ex: ServerExchange| {
                let eof_tx = eof_tx.clone();
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    ex.recv_body
                        .read_to_end(&mut got)
                        .await
                        .expect("server read to EOF");
                    assert_eq!(got, b"client-half-close-payload");

                    // Signal that server observed EOF before sending any response.
                    if let Some(tx) = eof_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }

                    let mut resp_body = (ex.respond)(200, vec![]).expect("server respond");
                    resp_body
                        .write_all(b"server-full-response-after-client-eof")
                        .await
                        .expect("server write");
                    resp_body.shutdown().await.expect("server shutdown");
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;

            let req = HttpRequest {
                method: "POST".into(),
                path: "/half-close".into(),
                authority: "hc.example.com".into(),
                headers: vec![],
            };
            let mut ex = client.request(req, false).await.expect("request");
            ex.send_body
                .write_all(b"client-half-close-payload")
                .await
                .expect("write");
            ex.send_body.shutdown().await.expect("shutdown");

            // Server must observe request EOF while client still awaits response.
            eof_rx.await.expect("server observed EOF");

            let (head, mut recv_body) = ex.response.await.expect("response");
            assert_eq!(head.status, 200);
            let mut resp = Vec::new();
            recv_body.read_to_end(&mut resp).await.expect("read resp");
            assert_eq!(resp, b"server-full-response-after-client-eof");

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_handler_drop_sends_500_and_conn_reusable() {
        timeout(TEST_TIMEOUT, async {
            let handler: ServerHandler = Arc::new(|ex: ServerExchange| {
                if ex.request.path == "/drop" {
                    // Drop exchange without calling `respond`.
                    drop(ex);
                    return;
                }
                tokio::spawn(async move {
                    let mut resp_body = (ex.respond)(200, vec![]).expect("respond");
                    resp_body.write_all(b"still-alive").await.expect("write");
                    resp_body.shutdown().await.expect("shutdown");
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;

            let ex1 = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/drop".into(),
                        authority: "drop.example.com".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .expect("request 1");

            let (head1, mut body1) = ex1.response.await.expect("500 response");
            assert_eq!(head1.status, 500);
            let mut b1 = Vec::new();
            body1.read_to_end(&mut b1).await.expect("read 500 body");
            assert!(b1.is_empty());

            // Connection must remain healthy for subsequent requests.
            let ex2 = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/ok".into(),
                        authority: "drop.example.com".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .expect("request 2");

            let (head2, mut body2) = ex2.response.await.expect("200 response");
            assert_eq!(head2.status, 200);
            let mut b2 = Vec::new();
            body2.read_to_end(&mut b2).await.expect("read 200 body");
            assert_eq!(b2, b"still-alive");

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_ping_and_close_detection() {
        timeout(TEST_TIMEOUT, async {
            let handler: ServerHandler = Arc::new(|ex: ServerExchange| {
                tokio::spawn(async move {
                    let mut w = (ex.respond)(200, vec![]).expect("respond");
                    let _ = w.shutdown().await;
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;
            assert!(!client.is_closed());

            // Live connection responds to PING.
            client.ping().await.expect("ping on live conn");

            // Terminate server side so underlying duplex closes.
            server_task.abort();
            let _ = server_task.await;

            // Client driver should observe EOF and mark connection closed.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !client.is_closed() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "is_closed() did not become true after server closed"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            assert!(client.ping().await.is_err());
            assert!(
                client
                    .request(
                        HttpRequest {
                            method: "GET".into(),
                            path: "/after-close".into(),
                            authority: "dead.example.com".into(),
                            headers: vec![],
                        },
                        true,
                    )
                    .await
                    .is_err()
            );
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_flow_control_large_transfer() {
        timeout(TEST_TIMEOUT, async {
            // 2.5 MiB exceeds both the 1 MiB stream window and 2 MiB connection
            // window, exercising both send reserve/poll_capacity and receive
            // flow_control().release_capacity().
            let total_len = 2_500_000usize;
            let payload: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();

            let handler: ServerHandler = Arc::new(|mut ex: ServerExchange| {
                tokio::spawn(async move {
                    let mut resp_body = (ex.respond)(200, vec![]).expect("respond");
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        let n = ex.recv_body.read(&mut buf).await.expect("server read");
                        if n == 0 {
                            break;
                        }
                        resp_body
                            .write_all(&buf[..n])
                            .await
                            .expect("server write");
                    }
                    resp_body.shutdown().await.expect("server shutdown");
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;

            let mut ex = client
                .request(
                    HttpRequest {
                        method: "POST".into(),
                        path: "/large".into(),
                        authority: "fc.example.com".into(),
                        headers: vec![],
                    },
                    false,
                )
                .await
                .expect("request");

            let to_send = payload.clone();
            let writer = tokio::spawn(async move {
                for chunk in to_send.chunks(24 * 1024) {
                    ex.send_body.write_all(chunk).await.expect("client write");
                }
                ex.send_body.shutdown().await.expect("client shutdown");
            });

            let (head, mut recv_body) = ex.response.await.expect("response");
            assert_eq!(head.status, 200);
            let mut got = Vec::with_capacity(total_len);
            recv_body
                .read_to_end(&mut got)
                .await
                .expect("client read large");
            writer.await.expect("writer task");
            assert_eq!(got.len(), payload.len());
            assert_eq!(got, payload);

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_max_header_bytes_rejects_oversized_only() {
        timeout(TEST_TIMEOUT, async {
            let handler: ServerHandler = Arc::new(|ex: ServerExchange| {
                tokio::spawn(async move {
                    let mut w = (ex.respond)(200, vec![]).expect("respond");
                    w.write_all(b"ok").await.expect("write");
                    w.shutdown().await.expect("shutdown");
                });
            });

            let (client, server_task) = setup_pair(handler, 512).await;

            let big_ex = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/too-big".into(),
                        authority: "cap.example.com".into(),
                        headers: vec![("x-padding".into(), "x".repeat(1000))],
                    },
                    true,
                )
                .await
                .expect("send oversized request");
            assert!(big_ex.response.await.is_err());

            // Subsequent small request on the same connection still succeeds.
            let ok_ex = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/small".into(),
                        authority: "cap.example.com".into(),
                        headers: vec![("x-padding".into(), "y".repeat(64))],
                    },
                    true,
                )
                .await
                .expect("send small request");
            let (head, mut body) = ok_ex.response.await.expect("small response");
            assert_eq!(head.status, 200);
            let mut buf = Vec::new();
            body.read_to_end(&mut buf).await.expect("read");
            assert_eq!(buf, b"ok");

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn test_h2_mid_stream_reset_errors_read() {
        timeout(TEST_TIMEOUT, async {
            let (got_first_tx, got_first_rx) = tokio::sync::oneshot::channel();
            let got_first_rx = Arc::new(tokio::sync::Mutex::new(Some(got_first_rx)));

            let handler: ServerHandler = Arc::new(move |ex: ServerExchange| {
                let got_first_rx = got_first_rx.clone();
                tokio::spawn(async move {
                    let mut w = (ex.respond)(200, vec![]).expect("respond");
                    w.write_all(b"partial-data").await.expect("write partial");
                    // Wait until client receives the first chunk, then drop
                    // `w` without shutdown to trigger RST_STREAM mid-body.
                    if let Some(rx) = got_first_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    drop(w);
                });
            });

            let (client, server_task) = setup_pair(handler, 0).await;

            let ex = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/reset-mid".into(),
                        authority: "rst.example.com".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .expect("request");

            let (head, mut recv_body) = ex.response.await.expect("headers");
            assert_eq!(head.status, 200);

            let mut first = [0u8; 12];
            recv_body
                .read_exact(&mut first)
                .await
                .expect("read first chunk");
            assert_eq!(&first, b"partial-data");

            let _ = got_first_tx.send(());

            let mut rest = Vec::new();
            let err = recv_body
                .read_to_end(&mut rest)
                .await
                .expect_err("mid-stream reset must error, not return silent EOF");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

            client.close();
            let _ = server_task.await;
        })
        .await
        .expect("test timed out");
    }
}
