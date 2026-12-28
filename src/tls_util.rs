//! TLS client/server helpers (rustls + webpki-roots), written from public
//! sing-box config semantics. No Concord code used.
//!
//! Implemented: client TLS (SNI, ALPN, insecure, custom CA PEM inline/path),
//! server TLS (cert/key PEM inline/path, rcgen self-signed fallback, ALPN),
//! REALITY client + server (see `crate::reality`: two-pass ClientHello on
//! stock rustls, dest splice on auth failure; no uTLS fingerprint, no dest
//! mimicry, no spider), and record-gated extractable Vision wires
//! (`VisionWire` / `tls_client_vision` / `tls_accept_vision`) for VLESS
//! Vision `CommandPaddingDirect (0x02)` raw splice (emit + unwrap, split
//! read/write direct state via raw bypass of rustls).
//! NOT implemented (explicit errors, never faked):
//! - ECH, uTLS fingerprint mimicry (utls field is ignored: rustls hello).

use crate::core::{b, s, BoxStream};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde_json::Value;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

/// Ring crypto provider. `default_provider` is deprecated only
/// because ring has no post-quantum groups; that is deliberate
/// here (MLKEM key_share stalls Go hy2 peers, see quic_proto),
/// and REALITY adds its own X25519MLKEM768 group where needed.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn tls_enabled(cfg: &Value) -> bool {
    b(cfg, "enabled")
}

pub(crate) fn alpn_list(cfg: &Value) -> Vec<Vec<u8>> {
    match cfg.get("alpn") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str())
            .map(|x| x.as_bytes().to_vec())
            .collect(),
        Some(Value::String(x)) => vec![x.as_bytes().to_vec()],
        _ => Vec::new(),
    }
}

/// TLS record-boundary-gated reader wrapper.
///
/// Never returns bytes beyond the end of the current TLS record to the
/// caller (rustls): each `poll_read` stops at a record boundary, parsing the
/// 5-byte record header (type/version/length) to know where the record ends.
/// Handles fragmented records (header or body split across TCP reads),
/// ChangeCipherSpec/alert/handshake/application-data records, and zero-length
/// records. This is what makes Vision `CommandPaddingDirect (0x02)` unwrap
/// possible: once the record carrying the direct frame has been delivered to
/// rustls and decrypted, the underlying stream is positioned exactly at the
/// first raw-splice byte, and rustls cannot have read ahead into raw bytes
/// (which it would otherwise try to decrypt as a TLS record and lose).
///
/// Gating alone is not sufficient: callers must also avoid batch reads that
/// loop into the next record (tokio-rustls `poll_read` does this). The Vision
/// bridge therefore reads via `AsyncBufRead::poll_fill_buf`, which returns at
/// most one decrypted record chunk and stops while plaintext is buffered.
pub struct RecordGatedStream {
    inner: BoxStream,
    /// Record header bytes accumulated so far (valid when `body_remaining`
    /// is `None`).
    header: [u8; 5],
    header_filled: usize,
    /// `Some(n)` while delivering a record body with `n` bytes left;
    /// `None` while accumulating the next record header.
    body_remaining: Option<usize>,
    /// Error to surface on the next read after already-filled bytes have
    /// been returned (returning it immediately would discard those bytes).
    pending_err: Option<io::Error>,
}

impl RecordGatedStream {
    pub fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            header: [0u8; 5],
            header_filled: 0,
            body_remaining: None,
            pending_err: None,
        }
    }

    /// True when positioned exactly between TLS records (no partial header
    /// or body has been consumed from the underlying stream).
    pub fn at_record_boundary(&self) -> bool {
        self.body_remaining.is_none() && self.header_filled == 0
    }

    pub fn into_inner(self) -> BoxStream {
        self.inner
    }
}

impl AsyncRead for RecordGatedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = self.pending_err.take() {
            return Poll::Ready(Err(err));
        }
        let start_filled = buf.filled().len();
        let mut tmp = [0u8; 4096];
        loop {
            // How many bytes may we take from the inner stream without
            // crossing the current record boundary?
            let cap = match self.body_remaining {
                Some(remaining) => remaining.min(buf.remaining()).min(tmp.len()),
                None => (5 - self.header_filled).min(buf.remaining()).min(tmp.len()),
            };
            if cap == 0 {
                // Caller buffer full (zero-length records return at header
                // completion below): stop here.
                return Poll::Ready(Ok(()));
            }
            let mut sub = ReadBuf::new(&mut tmp[..cap]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                Poll::Pending => {
                    // Registering the waker already happened via the inner
                    // poll; return whatever we have (possibly nothing).
                    return if buf.filled().len() > start_filled {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(err)) => {
                    return if buf.filled().len() > start_filled {
                        self.pending_err = Some(err);
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(err))
                    };
                }
                Poll::Ready(Ok(())) => {
                    let n = sub.filled().len();
                    if n == 0 {
                        // EOF (possibly mid-record; rustls surfaces that as
                        // an unclean-closure error on its side).
                        return Poll::Ready(Ok(()));
                    }
                    let bytes = tmp[..n].to_vec();
                    buf.put_slice(&bytes);
                    match self.body_remaining {
                        Some(remaining) => {
                            let left = remaining - n;
                            if left == 0 {
                                // Record boundary reached: return now, even
                                // if the caller buffer still has room, so
                                // rustls never sees the next record (or raw
                                // Vision splice bytes) in this read.
                                self.body_remaining = None;
                                self.header_filled = 0;
                                return Poll::Ready(Ok(()));
                            }
                            self.body_remaining = Some(left);
                        }
                        None => {
                            let filled = self.header_filled;
                            self.header[filled..filled + n].copy_from_slice(&bytes);
                            self.header_filled += n;
                            if self.header_filled == 5 {
                                let rec_type = self.header[0];
                                let rec_major = self.header[1];
                                let rec_len =
                                    u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                                // 20=CCS, 21=alert, 22=handshake, 23=appdata;
                                // max ciphertext record is 2^14 + 2048.
                                if !(20..=23).contains(&rec_type)
                                    || rec_major != 3
                                    || rec_len > 18432
                                {
                                    let err = io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "tls record gate: invalid record header \
                                             type={rec_type} version={}.{} len={rec_len}",
                                            self.header[1], self.header[2]
                                        ),
                                    );
                                    // Header bytes are already in the caller
                                    // buffer; surface the error next read.
                                    self.pending_err = Some(err);
                                    return Poll::Ready(Ok(()));
                                }
                                if rec_len == 0 {
                                    self.header_filled = 0;
                                    return Poll::Ready(Ok(()));
                                }
                                self.body_remaining = Some(rec_len);
                            }
                        }
                    }
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    // Otherwise loop to coalesce fragments of the same
                    // record into this read.
                }
            }
        }
    }
}

impl AsyncWrite for RecordGatedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A wire stream that may be unwrappable to the raw underlying stream for
/// Vision `CommandPaddingDirect (0x02)` raw splice.
///
/// `Client`/`Server` are rustls streams over a [`RecordGatedStream`], so
/// reads/writes can bypass rustls to the raw stream exactly at a TLS
/// record boundary (split read/write direct state), or the raw stream can
/// be extracted outright ([`VisionWire::into_raw`]).
/// `Boxed` is any other stream (no TLS, VLESS encryption record layer,
/// transport framing): direct splice over it is unsupported and the Vision
/// bridge errors explicitly if a peer requests it.
pub enum VisionWire {
    Boxed {
        inner: BoxStream,
        buf: Vec<u8>,
        pos: usize,
    },
    Client(tokio_rustls::client::TlsStream<RecordGatedStream>),
    Server(tokio_rustls::server::TlsStream<RecordGatedStream>),
}

impl VisionWire {
    pub fn boxed(inner: BoxStream) -> Self {
        Self::Boxed {
            inner,
            buf: Vec::new(),
            pos: 0,
        }
    }

    pub fn is_extractable(&self) -> bool {
        !matches!(self, Self::Boxed { .. })
    }

    /// Drain plaintext rustls has already decrypted and buffered, for the
    /// Vision read-direction direct transition: deliver these bytes before
    /// any raw-splice bytes. Fails if the gated reader is not exactly at a
    /// TLS record boundary (partial-record ciphertext would be lost by
    /// switching reads to raw, so fail loudly instead). `Boxed` wires
    /// cannot splice and error explicitly.
    pub fn take_buffered_plaintext(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Boxed { .. } => Err(anyhow!(
                "vision direct: raw splice unsupported without outer TLS \
                 (VLESS encryption / transport / plain wire cannot be unwrapped)"
            )),
            Self::Client(tls) => {
                let (gated, session) = tls.get_mut();
                if !gated.at_record_boundary() {
                    return Err(anyhow!(
                        "vision direct: gated reader not at TLS record boundary; \
                         refusing to discard partial-record ciphertext"
                    ));
                }
                Ok(drain_session_plaintext(session))
            }
            Self::Server(tls) => {
                let (gated, session) = tls.get_mut();
                if !gated.at_record_boundary() {
                    return Err(anyhow!(
                        "vision direct: gated reader not at TLS record boundary; \
                         refusing to discard partial-record ciphertext"
                    ));
                }
                Ok(drain_session_plaintext(session))
            }
        }
    }

    /// Read raw-splice bytes, bypassing rustls and the record gate,
    /// straight from the underlying stream. Caller must have completed the
    /// read-direction direct transition ([`Self::take_buffered_plaintext`]
    /// succeeded) so the stream is positioned at the first raw byte; the
    /// boundary is re-checked here and a non-boundary position errors
    /// instead of feeding ciphertext to the application. Writes may still
    /// go through TLS (split read/write direct state).
    pub fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed { .. } => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vision direct: raw read unsupported without outer TLS",
            ))),
            Self::Client(tls) => {
                let gated = tls.get_mut().0;
                if !gated.at_record_boundary() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vision direct: gated reader not at TLS record boundary",
                    )));
                }
                Pin::new(&mut gated.inner).poll_read(cx, buf)
            }
            Self::Server(tls) => {
                let gated = tls.get_mut().0;
                if !gated.at_record_boundary() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vision direct: gated reader not at TLS record boundary",
                    )));
                }
                Pin::new(&mut gated.inner).poll_read(cx, buf)
            }
        }
    }

    /// Write raw-splice bytes, bypassing rustls, straight to the
    /// underlying stream. Caller must have flushed the encrypted direct
    /// frame through TLS first (queued ciphertext would otherwise be
    /// overtaken by raw bytes). Reads may still go through TLS (split
    /// read/write direct state).
    pub fn poll_write_raw(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Self::Boxed { .. } => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vision direct: raw write unsupported without outer TLS",
            ))),
            Self::Client(tls) => Pin::new(&mut tls.get_mut().0.inner).poll_write(cx, buf),
            Self::Server(tls) => Pin::new(&mut tls.get_mut().0.inner).poll_write(cx, buf),
        }
    }

    pub fn poll_flush_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed { .. } => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vision direct: raw flush unsupported without outer TLS",
            ))),
            Self::Client(tls) => Pin::new(&mut tls.get_mut().0.inner).poll_flush(cx),
            Self::Server(tls) => Pin::new(&mut tls.get_mut().0.inner).poll_flush(cx),
        }
    }

    /// Shut down the raw write half (TCP FIN) without sending a TLS
    /// `close_notify` into the peer's raw reader. Reads (TLS or raw) are
    /// unaffected.
    pub fn poll_shutdown_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed { .. } => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vision direct: raw shutdown unsupported without outer TLS",
            ))),
            Self::Client(tls) => Pin::new(&mut tls.get_mut().0.inner).poll_shutdown(cx),
            Self::Server(tls) => Pin::new(&mut tls.get_mut().0.inner).poll_shutdown(cx),
        }
    }

    /// Extract the raw underlying stream plus any plaintext rustls had
    /// already decrypted and buffered (deliver it before raw bytes).
    ///
    /// Caller must have flushed all pending TLS writes first, or ciphertext
    /// buffered inside rustls would be discarded with the session. Fails if
    /// the gated reader is not at a record boundary (by construction it is,
    /// once the direct frame's record has been decrypted; anything else
    /// means partial-record ciphertext would be lost, so fail loudly).
    pub fn into_raw(self) -> Result<(BoxStream, Vec<u8>)> {
        match self {
            Self::Boxed { .. } => Err(anyhow!(
                "vision direct: raw splice unsupported without outer TLS \
                 (VLESS encryption / transport / plain wire cannot be unwrapped)"
            )),
            Self::Client(tls) => {
                let (gated, mut session) = tls.into_inner();
                let plain = drain_session_plaintext(&mut session);
                if !gated.at_record_boundary() {
                    return Err(anyhow!(
                        "vision direct: gated reader not at TLS record boundary; \
                         refusing to discard partial-record ciphertext"
                    ));
                }
                Ok((gated.into_inner(), plain))
            }
            Self::Server(tls) => {
                let (gated, mut session) = tls.into_inner();
                let plain = drain_session_plaintext(&mut session);
                if !gated.at_record_boundary() {
                    return Err(anyhow!(
                        "vision direct: gated reader not at TLS record boundary; \
                         refusing to discard partial-record ciphertext"
                    ));
                }
                Ok((gated.into_inner(), plain))
            }
        }
    }
}

fn drain_session_plaintext<C, SD>(session: &mut C) -> Vec<u8>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<SD>>,
    SD: rustls::SideData,
{
    use std::io::Read as _;
    let mut plain = Vec::new();
    let mut reader = session.reader();
    loop {
        let mut tmp = [0u8; 4096];
        match reader.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => plain.extend_from_slice(&tmp[..n]),
            // WouldBlock = nothing buffered; other errors (close_notify /
            // EOF states) also mean no more plaintext to rescue.
            Err(_) => break,
        }
    }
    plain
}

impl AsyncRead for VisionWire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Boxed { inner, buf: b, pos } => {
                if *pos < b.len() {
                    let n = (b.len() - *pos).min(buf.remaining());
                    buf.put_slice(&b[*pos..*pos + n]);
                    *pos += n;
                    if *pos == b.len() {
                        b.clear();
                        *pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                Pin::new(inner).poll_read(cx, buf)
            }
            Self::Client(tls) => Pin::new(tls).poll_read(cx, buf),
            Self::Server(tls) => Pin::new(tls).poll_read(cx, buf),
        }
    }
}

impl AsyncBufRead for VisionWire {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        // SAFETY of the reborrow pattern: we only hand out a slice tied to
        // the `&mut Self` borrow, matching AsyncBufRead's contract.
        let this = self.get_mut();
        match this {
            Self::Boxed { inner, buf, pos } => {
                if *pos >= buf.len() {
                    buf.clear();
                    *pos = 0;
                    buf.resize(16384, 0);
                    let mut rb = ReadBuf::new(buf);
                    match Pin::new(inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            buf.truncate(n);
                        }
                        Poll::Ready(Err(err)) => {
                            buf.clear();
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => {
                            buf.clear();
                            return Poll::Pending;
                        }
                    }
                }
                Poll::Ready(Ok(&buf[*pos..]))
            }
            Self::Client(tls) => Pin::new(tls).poll_fill_buf(cx),
            Self::Server(tls) => Pin::new(tls).poll_fill_buf(cx),
        }
    }

    fn consume(mut self: Pin<&mut Self>, amt: usize) {
        match &mut *self {
            Self::Boxed { buf, pos, .. } => {
                *pos = (*pos + amt).min(buf.len());
                if *pos == buf.len() {
                    buf.clear();
                    *pos = 0;
                }
            }
            Self::Client(tls) => Pin::new(tls).consume(amt),
            Self::Server(tls) => Pin::new(tls).consume(amt),
        }
    }
}

impl AsyncWrite for VisionWire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Boxed { inner, .. } => Pin::new(inner).poll_write(cx, buf),
            Self::Client(tls) => Pin::new(tls).poll_write(cx, buf),
            Self::Server(tls) => Pin::new(tls).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Boxed { inner, .. } => Pin::new(inner).poll_flush(cx),
            Self::Client(tls) => Pin::new(tls).poll_flush(cx),
            Self::Server(tls) => Pin::new(tls).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Boxed { inner, .. } => Pin::new(inner).poll_shutdown(cx),
            Self::Client(tls) => Pin::new(tls).poll_shutdown(cx),
            Self::Server(tls) => Pin::new(tls).poll_shutdown(cx),
        }
    }
}

/// Parse all PEM blocks, returning (label, der) pairs.
pub fn parse_pem(data: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in data.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            label = Some(rest.trim_end_matches('-').trim().to_string());
            body.clear();
        } else if line.starts_with("-----END ") {
            if let Some(l) = label.take() {
                if let Ok(der) = STANDARD.decode(body.as_bytes()) {
                    out.push((l, der));
                }
            }
        } else if label.is_some() && !line.contains(':') {
            body.push_str(line);
        }
    }
    out
}

pub(crate) fn pem_from_cfg(cfg: &Value, inline_key: &str, path_key: &str) -> Result<Option<String>> {
    if let Some(p) = s(cfg, path_key) {
        return Ok(Some(std::fs::read_to_string(p)?));
    }
    if let Some(v) = cfg.get(inline_key) {
        match v {
            Value::String(x) => return Ok(Some(x.clone())),
            Value::Array(a) => {
                let parts: Vec<&str> = a.iter().filter_map(|x| x.as_str()).collect();
                if !parts.is_empty() {
                    return Ok(Some(parts.join("\n")));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

#[derive(Debug)]
pub(crate) struct NoVerify(pub(crate) Arc<rustls::crypto::CryptoProvider>);
impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub(crate) fn check_unsupported(cfg: &Value) -> Result<()> {
    if let Some(e) = cfg.get("ech") {
        if b(e, "enabled") {
            return Err(anyhow!("ECH unsupported in this kernel build"));
        }
    }
    Ok(())
}

/// Plain-TLS client config + SNI from the sing-box `tls` object.
/// Caller handles null/disabled/REALITY cases first.
fn plain_client_config(
    cfg: &Value,
    default_sni: &str,
) -> Result<(Arc<ClientConfig>, ServerName<'static>)> {
    check_unsupported(cfg)?;
    let provider = Arc::new(ring_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("tls versions: {e}"))?;
    let mut config = if b(cfg, "insecure") {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = pem_from_cfg(cfg, "certificate", "certificate_path")? {
            for (label, der) in parse_pem(&pem) {
                if label == "CERTIFICATE" {
                    roots
                        .add(CertificateDer::from(der))
                        .map_err(|e| anyhow!("custom CA cert: {e}"))?;
                }
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let alpn = alpn_list(cfg);
    if !alpn.is_empty() {
        config.alpn_protocols = alpn;
    }
    let sni = s(cfg, "server_name")
        .filter(|x| !x.is_empty())
        .unwrap_or(default_sni);
    if sni.is_empty() {
        return Err(anyhow!("tls: empty server_name and no default SNI"));
    }
    let server_name =
        ServerName::try_from(sni.to_string()).map_err(|_| anyhow!("tls: bad SNI {sni}"))?;
    Ok((Arc::new(config), server_name))
}

/// Client TLS wrap. `cfg` is the sing-box `tls` object; disabled/absent
/// returns the stream unchanged.
pub async fn tls_client(stream: BoxStream, cfg: &Value, default_sni: &str) -> Result<BoxStream> {
    if cfg.is_null() {
        return Ok(stream);
    }
    if crate::reality::reality_enabled(cfg) {
        check_unsupported(cfg)?;
        return crate::reality::client(stream, cfg, default_sni).await;
    }
    if !tls_enabled(cfg) {
        return Ok(stream);
    }
    let (config, server_name) = plain_client_config(cfg, default_sni)?;
    let connector = tokio_rustls::TlsConnector::from(config);
    // Bounded handshake: a peer dripping TLS records must not pin
    // the dial task / pending permit indefinitely.
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        connector.connect(server_name, stream),
    )
    .await
    .map_err(|_| anyhow!("tls client handshake timeout"))??;
    Ok(Box::pin(tls))
}


/// Client TLS wrap reporting negotiated ALPN (xhttp H2/H1 decision).
/// REALITY returns `None` (server selects no ALPN; xhttp forces H2).
pub async fn tls_client_alpn(
    stream: BoxStream,
    cfg: &Value,
    default_sni: &str,
) -> Result<(BoxStream, Option<Vec<u8>>)> {
    if cfg.is_null() || (!reality_enabled_pub(cfg) && !tls_enabled(cfg)) {
        return Ok((stream, None));
    }
    if reality_enabled_pub(cfg) {
        check_unsupported(cfg)?;
        let s = crate::reality::client(stream, cfg, default_sni).await?;
        return Ok((s, None));
    }
    let (config, server_name) = plain_client_config(cfg, default_sni)?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        connector.connect(server_name, stream),
    )
    .await
    .map_err(|_| anyhow!("tls client handshake timeout"))??;
    let alpn = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
    Ok((Box::pin(tls), alpn))
}

fn reality_enabled_pub(cfg: &Value) -> bool {
    crate::reality::reality_enabled(cfg)
}

/// Accept-side TLS reporting negotiated ALPN. `Ok((None, _))` =
/// REALITY unauthenticated connection spliced to dest.
pub async fn tls_accept_alpn(
    stream: BoxStream,
    cfg: &Value,
) -> Result<(Option<BoxStream>, Option<Vec<u8>>)> {
    if crate::reality::reality_enabled(cfg) {
        check_unsupported(cfg)?;
        return Ok(match crate::reality::server(stream, cfg).await? {
            crate::reality::ServerOutcome::Stream(s) => (Some(s), None),
            crate::reality::ServerOutcome::Proxied => (None, None),
        });
    }
    match tls_acceptor(cfg)? {
        None => Ok((Some(stream), None)),
        Some(acc) => {
            let tls = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                acc.accept(stream),
            )
            .await
            .map_err(|_| anyhow!("tls server handshake timeout"))??;
            let alpn = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
            Ok((Some(Box::pin(tls)), alpn))
        }
    }
}

/// Client TLS wrap for VLESS Vision: same as [`tls_client`], but the rustls
/// stream sits on a [`RecordGatedStream`] and stays extractable for
/// `CommandPaddingDirect (0x02)` raw splice. Disabled TLS returns
/// [`VisionWire::Boxed`] (direct then errors explicitly in the bridge).
pub async fn tls_client_vision(
    stream: BoxStream,
    cfg: &Value,
    default_sni: &str,
) -> Result<VisionWire> {
    if cfg.is_null() {
        return Ok(VisionWire::boxed(stream));
    }
    if crate::reality::reality_enabled(cfg) {
        check_unsupported(cfg)?;
        return crate::reality::client_vision(stream, cfg, default_sni).await;
    }
    if !tls_enabled(cfg) {
        return Ok(VisionWire::boxed(stream));
    }
    let (config, server_name) = plain_client_config(cfg, default_sni)?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        connector.connect(server_name, RecordGatedStream::new(stream)),
    )
    .await
    .map_err(|_| anyhow!("tls client handshake timeout"))??;
    Ok(VisionWire::Client(tls))
}

/// Server TLS acceptor from the sing-box `tls` object. `Ok(None)` when TLS
/// disabled. Self-signed (rcgen) when no cert/key supplied.
pub fn tls_acceptor(cfg: &Value) -> Result<Option<tokio_rustls::TlsAcceptor>> {
    if crate::reality::reality_enabled(cfg) {
        return Err(anyhow!(
            "tls.reality server is per-connection; use tls_accept, not tls_acceptor"
        ));
    }
    if cfg.is_null() || !tls_enabled(cfg) {
        return Ok(None);
    }
    check_unsupported(cfg)?;
    let cert_pem = pem_from_cfg(cfg, "certificate", "certificate_path")?;
    let key_pem = pem_from_cfg(cfg, "key", "key_path")?;
    let (certs, key): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) =
        match (cert_pem, key_pem) {
            (Some(cp), Some(kp)) => {
                let certs: Vec<_> = parse_pem(&cp)
                    .into_iter()
                    .filter(|(l, _)| l == "CERTIFICATE")
                    .map(|(_, der)| CertificateDer::from(der))
                    .collect();
                if certs.is_empty() {
                    return Err(anyhow!("tls: no CERTIFICATE block in certificate PEM"));
                }
                let key = parse_pem(&kp)
                    .into_iter()
                    .find_map(|(l, der)| match l.as_str() {
                        "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
                        "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
                        "RSA PRIVATE KEY" => {
                            Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)))
                        }
                        _ => None,
                    })
                    .ok_or_else(|| anyhow!("tls: no private key block in key PEM"))?;
                (certs, key)
            }
            _ => {
                let name = s(cfg, "server_name")
                    .filter(|x| !x.is_empty())
                    .unwrap_or("localhost")
                    .to_string();
                let signed = rcgen::generate_simple_self_signed(vec![name])
                    .map_err(|e| anyhow!("rcgen self-signed: {e}"))?;
                let cert = CertificateDer::from(signed.cert.der().to_vec());
                let key =
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signed.key_pair.serialize_der()));
                (vec![cert], key)
            }
        };
    let provider = Arc::new(ring_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow!("tls server cert: {e}"))?;
    let alpn = alpn_list(cfg);
    if !alpn.is_empty() {
        config.alpn_protocols = alpn;
    }
    Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))))
}

/// Accept-side TLS result. `Proxied` only occurs for REALITY: the
/// unauthenticated connection was spliced to the handshake dest and has
/// ended; the caller must not run any proxy-protocol parsing on it.
pub enum TlsAccept {
    Stream(BoxStream),
    Proxied,
}

/// Accept-side TLS wrap, REALITY-aware.
pub async fn tls_accept(stream: BoxStream, cfg: &Value) -> Result<TlsAccept> {
    if crate::reality::reality_enabled(cfg) {
        check_unsupported(cfg)?;
        return Ok(match crate::reality::server(stream, cfg).await? {
            crate::reality::ServerOutcome::Stream(s) => TlsAccept::Stream(s),
            crate::reality::ServerOutcome::Proxied => TlsAccept::Proxied,
        });
    }
    match tls_acceptor(cfg)? {
        None => Ok(TlsAccept::Stream(stream)),
        Some(acc) => Ok(TlsAccept::Stream(Box::pin(
            tokio::time::timeout(std::time::Duration::from_secs(30), acc.accept(stream))
                .await
                .map_err(|_| anyhow!("tls server handshake timeout"))??,
        ))),
    }
}

/// Accept-side TLS result for VLESS Vision (extractable wire).
pub enum TlsAcceptVision {
    Stream(VisionWire),
    Proxied,
}

/// Accept-side TLS wrap for VLESS Vision: same as [`tls_accept`], but the
/// rustls stream sits on a [`RecordGatedStream`] and stays extractable for
/// `CommandPaddingDirect (0x02)` raw splice.
pub async fn tls_accept_vision(stream: BoxStream, cfg: &Value) -> Result<TlsAcceptVision> {
    if crate::reality::reality_enabled(cfg) {
        check_unsupported(cfg)?;
        return Ok(match crate::reality::server_vision(stream, cfg).await? {
            crate::reality::ServerOutcomeVision::Stream(s) => TlsAcceptVision::Stream(s),
            crate::reality::ServerOutcomeVision::Proxied => TlsAcceptVision::Proxied,
        });
    }
    match tls_acceptor(cfg)? {
        None => Ok(TlsAcceptVision::Stream(VisionWire::boxed(stream))),
        Some(acc) => Ok(TlsAcceptVision::Stream(VisionWire::Server(
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                acc.accept(RecordGatedStream::new(stream)),
            )
            .await
            .map_err(|_| anyhow!("tls server handshake timeout"))??,
        ))),
    }
}

/// Convenience: accept-side TLS wrap using `tls_acceptor`.
/// REALITY callers must use `tls_accept` so a dest-spliced connection is
/// never mistaken for a proxy stream; this wrapper errors after such a
/// splice ends instead of returning a stream.
pub async fn tls_server(stream: BoxStream, cfg: &Value) -> Result<BoxStream> {
    match tls_accept(stream, cfg).await? {
        TlsAccept::Stream(s) => Ok(s),
        TlsAccept::Proxied => Err(anyhow!(
            "reality: unauthenticated connection was proxied to dest"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn record(rec_type: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![rec_type, 0x03, 0x03];
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    #[tokio::test]
    async fn record_gate_caps_at_record_boundary_coalesced() {
        let (mut peer, gated_end) = tokio::io::duplex(65536);
        let mut gated = RecordGatedStream::new(Box::pin(gated_end));
        // Two records + raw splice bytes in a single write.
        let mut wire = record(23, b"first-record");
        wire.extend_from_slice(&record(23, b"second"));
        wire.extend_from_slice(b"raw-splice-bytes");
        peer.write_all(&wire).await.unwrap();

        let mut buf = vec![0u8; 16384];
        let n = gated.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &record(23, b"first-record")[..]);
        assert!(gated.at_record_boundary());
        let n = gated.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &record(23, b"second")[..]);
        assert!(gated.at_record_boundary());
        // Raw bytes remain untouched in the underlying stream.
        let mut raw = gated.into_inner();
        let mut rest = vec![0u8; 16];
        raw.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"raw-splice-bytes");
    }

    #[tokio::test]
    async fn record_gate_fragmented_header_and_body_and_ccs() {
        let (mut peer, gated_end) = tokio::io::duplex(65536);
        let mut gated = RecordGatedStream::new(Box::pin(gated_end));
        let ccs = record(20, &[1]);
        let app = record(23, b"fragmented-body");
        // Feed 1 byte at a time, reading after each byte: partial header /
        // body bytes are returned as they arrive, never beyond the record.
        let mut got = Vec::new();
        for b in ccs.iter().chain(app.iter()) {
            peer.write_all(&[*b]).await.unwrap();
            let mut buf = vec![0u8; 16384];
            let n = gated.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        let mut expected = ccs.clone();
        expected.extend_from_slice(&app);
        assert_eq!(got, expected);
        assert!(gated.at_record_boundary());
    }

    #[tokio::test]
    async fn record_gate_multiple_records_and_empty_record() {
        let (mut peer, gated_end) = tokio::io::duplex(65536);
        let mut gated = RecordGatedStream::new(Box::pin(gated_end));
        let mut wire = record(22, b"hello");
        wire.extend_from_slice(&record(23, b""));
        wire.extend_from_slice(&record(23, b"data"));
        peer.write_all(&wire).await.unwrap();
        let mut buf = vec![0u8; 16384];
        let n = gated.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &record(22, b"hello")[..]);
        let n = gated.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &record(23, b"")[..]);
        assert!(gated.at_record_boundary());
        let n = gated.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &record(23, b"data")[..]);
        assert!(gated.at_record_boundary());
    }

    #[tokio::test]
    async fn record_gate_invalid_header_errors_after_header_bytes() {
        let (mut peer, gated_end) = tokio::io::duplex(65536);
        let mut gated = RecordGatedStream::new(Box::pin(gated_end));
        peer.write_all(&[0xFF, 0x03, 0x03, 0x00, 0x01, 0xAA])
            .await
            .unwrap();
        let mut buf = vec![0u8; 16384];
        let n = gated.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xFF, 0x03, 0x03, 0x00, 0x01]);
        let err = gated.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn record_gate_small_caller_buffer() {
        let (mut peer, gated_end) = tokio::io::duplex(65536);
        let mut gated = RecordGatedStream::new(Box::pin(gated_end));
        peer.write_all(&record(23, b"0123456789")).await.unwrap();
        let mut got = Vec::new();
        loop {
            let mut buf = vec![0u8; 4];
            let n = gated.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            if gated.at_record_boundary() {
                break;
            }
        }
        assert_eq!(got, record(23, b"0123456789"));
    }
}
