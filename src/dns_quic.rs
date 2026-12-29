//! DNS over QUIC (DoQ, RFC 9250) and DNS over HTTP/3 (DoH3) clients.
//!
//! DoQ: one query per bidirectional QUIC stream, ALPN `doq`, DNS message
//! ID zeroed on the wire (RFC 9250 §4.2.1), 2-byte length prefix, stream
//! finished after the query. Default port 853.
//!
//! DoH3: minimal HTTP/3 client over Quinn (ALPN `h3`): control stream
//! with SETTINGS, QPACK encoder/decoder streams (dynamic table disabled),
//! one request stream with HEADERS (POST, `application/dns-message`) +
//! DATA. The server's own control-stream SETTINGS is awaited (bounded)
//! before the request stream is opened; a peer that withholds it is
//! closed with `H3_MISSING_SETTINGS` and never receives the query.
//! Default port 443, default path `/dns-query`. Response status and
//! content-type are validated; chunked framing does not exist in H3.
//!
//! TLS options honoured from the server `tls` object: `server_name`
//! (SNI/verification name override), `insecure`, `certificate`, and
//! `certificate_path`. Other TLS fields are rejected by the caller in
//! dns.rs rather than silently ignored.

use anyhow::{anyhow, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded wait for the server's control-stream SETTINGS before the
/// DoH3 request stream is opened (RFC 9114 §6.2.1). Leaves the rest
/// of the 5s exchange budget for the request/response itself; a
/// server that withholds SETTINGS fails the query instead of
/// receiving a request anyway.
const PEER_SETTINGS_TIMEOUT: Duration = Duration::from_secs(4);
// HTTP/3 application error codes (RFC 9114 §8.1).
const H3_STREAM_CREATION_ERROR: u32 = 0x103;
const H3_FRAME_UNEXPECTED: u32 = 0x105;
const H3_FRAME_ERROR: u32 = 0x106;
const H3_SETTINGS_ERROR: u32 = 0x109;
const H3_MISSING_SETTINGS: u32 = 0x10a;
const MAX_PEER_SETTINGS_FRAME: u64 = 16 * 1024;
const MAX_PEER_CONTROL_FRAME: u64 = 64 * 1024;

#[derive(Debug, Clone, Default)]
pub struct DnsTlsOpts {
    pub server_name: Option<String>,
    pub insecure: bool,
    pub ca_pem: Option<String>,
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

fn quic_client_config(alpn: &[u8], tls: &DnsTlsOpts) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(crate::tls_util::ring_provider());
    let mut cfg = if tls.insecure {
        if let Some(pem) = tls.ca_pem.as_deref() {
            let _ = crate::tls_util::root_cert_store_with_pem(Some(pem))?;
        }
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| anyhow!("dns quic tls: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let roots = crate::tls_util::root_cert_store_with_pem(tls.ca_pem.as_deref())?;
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| anyhow!("dns quic tls: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
        .map_err(|e| anyhow!("dns quic config: {e}"))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_cfg)))
}

async fn connect(
    target: SocketAddr,
    server_name: &str,
    alpn: &[u8],
    tls: &DnsTlsOpts,
) -> Result<quinn::Connection> {
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(quic_client_config(alpn, tls)?);
    let conn = tokio::time::timeout(TIMEOUT, endpoint.connect(target, server_name)?)
        .await
        .map_err(|_| anyhow!("dns quic connect timeout to {target}"))?
        .map_err(|e| anyhow!("dns quic connect {target}: {e}"))?;
    Ok(conn)
}

/// One DoQ exchange. `req` is a full DNS wire query; the returned response
/// has the original message ID restored.
pub async fn query_doq(
    target: SocketAddr,
    host: &str,
    tls: &DnsTlsOpts,
    req: &[u8],
) -> Result<Vec<u8>> {
    if req.len() < 12 {
        return Err(anyhow!("doq: query too short"));
    }
    let server_name = tls.server_name.as_deref().unwrap_or(host);
    let conn = connect(target, server_name, b"doq", tls).await?;
    let result = tokio::time::timeout(TIMEOUT, async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| anyhow!("doq open stream: {e}"))?;
        // RFC 9250: message ID MUST be 0 on the wire.
        let mut wire = req.to_vec();
        wire[0] = 0;
        wire[1] = 0;
        let len = u16::try_from(wire.len()).map_err(|_| anyhow!("doq query too large"))?;
        send.write_all(&len.to_be_bytes())
            .await
            .map_err(|e| anyhow!("doq write: {e}"))?;
        send.write_all(&wire)
            .await
            .map_err(|e| anyhow!("doq write: {e}"))?;
        send.finish().map_err(|e| anyhow!("doq finish: {e}"))?;
        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| anyhow!("doq read length: {e}"))?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| anyhow!("doq read response: {e}"))?;
        if resp.len() >= 2 {
            resp[0] = req[0];
            resp[1] = req[1];
        }
        Ok::<_, anyhow::Error>(resp)
    })
    .await
    .map_err(|_| anyhow!("doq exchange timeout"))?;
    conn.close(0u32.into(), b"done");
    result
}

// ---------------------------------------------------------------------------
// Minimal HTTP/3 client for DoH3
// ---------------------------------------------------------------------------

fn write_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos >= buf.len() {
        return Err(anyhow!("h3: truncated varint"));
    }
    let first = buf[*pos];
    let len = 1usize << (first >> 6);
    if *pos + len > buf.len() {
        return Err(anyhow!("h3: truncated varint"));
    }
    let mut v = (first & 0x3F) as u64;
    for i in 1..len {
        v = (v << 8) | buf[*pos + i] as u64;
    }
    *pos += len;
    Ok(v)
}

fn h3_frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    write_varint(&mut out, ty);
    write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn qpack_encode(headers: &[(String, String)]) -> Vec<u8> {
    let mut enc = simoom_qpack::Encoder::new();
    let fields: Vec<(&[u8], &[u8])> = headers
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    let mut out = Vec::new();
    enc.encode(0, &fields, &mut out);
    out
}

fn qpack_decode(buf: &[u8]) -> Result<Vec<(String, String)>> {
    let mut dec = simoom_qpack::Decoder::new(0, 0, 65536);
    match dec.decode(0, buf) {
        Ok(simoom_qpack::Decoded::Fields(fields)) => Ok(fields
            .into_iter()
            .map(|f| {
                (
                    String::from_utf8_lossy(&f.name).to_string(),
                    String::from_utf8_lossy(&f.value).to_string(),
                )
            })
            .collect()),
        Ok(simoom_qpack::Decoded::Blocked) => Err(anyhow!("doh3: qpack blocked (dynamic table)")),
        Err(e) => Err(anyhow!("doh3: qpack decode: {e}")),
    }
}

/// Read one QUIC varint from a stream, byte at a time (stream type /
/// frame header fields are at most 8 bytes).
async fn read_stream_varint(recv: &mut quinn::RecvStream) -> Result<u64> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut buf = vec![first[0]];
    if len > 1 {
        let start = buf.len();
        buf.resize(len, 0);
        recv.read_exact(&mut buf[start..]).await?;
    }
    let mut pos = 0;
    read_varint(&buf, &mut pos)
}

/// Validate a peer SETTINGS payload (RFC 9114 §7.2.4): identifier/
/// value varint pairs, no duplicates, no HTTP/2-reserved identifiers
/// (0x02..=0x05), boolean settings must be 0/1. Unknown/GREASE ids
/// are ignored. Mirrors the Naive inbound's validator.
fn validate_peer_settings(payload: &[u8]) -> Result<()> {
    let mut pos = 0usize;
    let mut seen: Vec<u64> = Vec::new();
    while pos < payload.len() {
        let id = read_varint(payload, &mut pos).map_err(|_| anyhow!("doh3: truncated SETTINGS"))?;
        let value =
            read_varint(payload, &mut pos).map_err(|_| anyhow!("doh3: truncated SETTINGS"))?;
        if seen.contains(&id) {
            return Err(anyhow!("doh3: SETTINGS duplicate identifier {id:#x}"));
        }
        seen.push(id);
        match id {
            0x02..=0x05 => {
                return Err(anyhow!("doh3: SETTINGS reserved HTTP/2 identifier {id:#x}"))
            }
            // ENABLE_CONNECT_PROTOCOL / H3_DATAGRAM are boolean.
            0x08 | 0x33 if value > 1 => {
                return Err(anyhow!(
                    "doh3: SETTINGS boolean identifier {id:#x} has value {value}"
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

/// Handle one peer unidirectional stream for the SETTINGS gate.
/// The control stream (type 0x00) must carry SETTINGS as its first
/// frame: success is reported on `gate_tx`, violations close the
/// connection with the RFC 9114 error code and report the failure.
/// Other streams (QPACK encoder/decoder, push, GREASE) are drained
/// so the peer is never blocked on them. After SETTINGS the control
/// stream keeps being drained and a second SETTINGS is a connection
/// error (H3_FRAME_UNEXPECTED).
async fn handle_peer_uni_stream(
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    seen_control: Arc<AtomicBool>,
    gate_tx: tokio::sync::mpsc::Sender<std::result::Result<(), (u32, String)>>,
) {
    let fail = |conn: &quinn::Connection,
                gate_tx: &tokio::sync::mpsc::Sender<std::result::Result<(), (u32, String)>>,
                code: u32,
                msg: String| {
        conn.close(code.into(), msg.as_bytes());
        let _ = gate_tx.try_send(Err((code, msg)));
    };
    let ty = match read_stream_varint(&mut recv).await {
        Ok(ty) => ty,
        Err(_) => return, // stream reset / connection lost
    };
    if ty != 0x00 {
        let _ = recv.read_to_end(256 * 1024).await;
        return;
    }
    if seen_control.swap(true, Ordering::AcqRel) {
        fail(
            &conn,
            &gate_tx,
            H3_STREAM_CREATION_ERROR,
            "doh3: duplicate HTTP/3 control stream".into(),
        );
        return;
    }
    // First control-stream frame must be SETTINGS.
    let frame_ty = match read_stream_varint(&mut recv).await {
        Ok(t) => t,
        Err(_) => {
            fail(
                &conn,
                &gate_tx,
                H3_MISSING_SETTINGS,
                "doh3: control stream closed before SETTINGS".into(),
            );
            return;
        }
    };
    if frame_ty != 0x04 {
        fail(
            &conn,
            &gate_tx,
            H3_MISSING_SETTINGS,
            format!("doh3: first control stream frame is {frame_ty:#x}, not SETTINGS"),
        );
        return;
    }
    let len = match read_stream_varint(&mut recv).await {
        Ok(l) => l,
        Err(_) => return,
    };
    if len > MAX_PEER_SETTINGS_FRAME {
        fail(
            &conn,
            &gate_tx,
            H3_FRAME_ERROR,
            "doh3: oversized SETTINGS frame".into(),
        );
        return;
    }
    let mut payload = vec![0u8; len as usize];
    if recv.read_exact(&mut payload).await.is_err() {
        return;
    }
    if let Err(e) = validate_peer_settings(&payload) {
        fail(&conn, &gate_tx, H3_SETTINGS_ERROR, e.to_string());
        return;
    }
    let _ = gate_tx.try_send(Ok(()));
    // Drain the rest of the control stream (GOAWAY etc. ignored for
    // this single-exchange client); a second SETTINGS is fatal.
    loop {
        let frame_ty = match read_stream_varint(&mut recv).await {
            Ok(t) => t,
            Err(_) => return,
        };
        let len = match read_stream_varint(&mut recv).await {
            Ok(l) => l,
            Err(_) => return,
        };
        if frame_ty == 0x04 {
            conn.close(
                H3_FRAME_UNEXPECTED.into(),
                b"doh3: second SETTINGS frame on control stream",
            );
            return;
        }
        if len > MAX_PEER_CONTROL_FRAME {
            conn.close(H3_FRAME_ERROR.into(), b"doh3: oversized control frame");
            return;
        }
        let mut sink = vec![0u8; len as usize];
        if recv.read_exact(&mut sink).await.is_err() {
            return;
        }
    }
}

/// Wait (bounded) for the server's control-stream SETTINGS before
/// any request is sent — the DoH3 equivalent of h3conn's
/// `PeerSettingsGate` / `H3ClientConn::connect` gate. A server that
/// never opens a control stream, delays SETTINGS past `timeout`, or
/// sends something else first fails the query and the connection is
/// closed with H3_MISSING_SETTINGS; it never receives the request.
/// On success a background drainer keeps accepting peer uni streams
/// for the rest of the exchange.
async fn await_peer_settings(conn: &quinn::Connection, timeout: Duration) -> Result<()> {
    let (gate_tx, mut gate_rx) =
        tokio::sync::mpsc::channel::<std::result::Result<(), (u32, String)>>(4);
    let seen_control = Arc::new(AtomicBool::new(false));
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                conn.close(
                    H3_MISSING_SETTINGS.into(),
                    b"doh3: peer SETTINGS not received",
                );
                return Err(anyhow!(
                    "doh3: peer SETTINGS not received within {timeout:?} (H3_MISSING_SETTINGS)"
                ));
            }
            ev = gate_rx.recv() => match ev {
                Some(Ok(())) => {
                    // Keep draining peer uni streams until the
                    // connection closes at the end of the exchange.
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        while let Ok(recv) = conn.accept_uni().await {
                            tokio::spawn(handle_peer_uni_stream(
                                recv,
                                conn.clone(),
                                seen_control.clone(),
                                gate_tx.clone(),
                            ));
                        }
                    });
                    return Ok(());
                }
                Some(Err((code, msg))) => {
                    return Err(anyhow!("doh3: peer SETTINGS rejected ({code:#x}): {msg}"));
                }
                None => {
                    return Err(anyhow!(
                        "doh3: peer SETTINGS not received (H3_MISSING_SETTINGS)"
                    ));
                }
            },
            accepted = conn.accept_uni() => {
                let recv = accepted.map_err(|e| {
                    anyhow!("doh3: connection closed before peer SETTINGS: {e} (H3_MISSING_SETTINGS)")
                })?;
                tokio::spawn(handle_peer_uni_stream(
                    recv,
                    conn.clone(),
                    seen_control.clone(),
                    gate_tx.clone(),
                ));
            }
        }
    }
}

/// One DoH3 exchange (POST). Extra `headers` are sent verbatim; a `Host`
/// header overrides `:authority` (sing-box semantics).
pub async fn query_doh3(
    target: SocketAddr,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    tls: &DnsTlsOpts,
    req: &[u8],
) -> Result<Vec<u8>> {
    let server_name = tls.server_name.as_deref().unwrap_or(host);
    let conn = connect(target, server_name, b"h3", tls).await?;
    let authority = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| {
            if port == 443 {
                host.to_string()
            } else if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        });
    let result = tokio::time::timeout(TIMEOUT, async {
        // Control stream (type 0x00) with empty SETTINGS; QPACK encoder
        // (0x02) and decoder (0x03) streams, kept open for the exchange.
        let mut control = conn
            .open_uni()
            .await
            .map_err(|e| anyhow!("doh3 control stream: {e}"))?;
        let mut ctrl = Vec::new();
        write_varint(&mut ctrl, 0x00);
        ctrl.extend(h3_frame(0x04, &[]));
        control
            .write_all(&ctrl)
            .await
            .map_err(|e| anyhow!("doh3 control write: {e}"))?;
        let mut qenc = conn
            .open_uni()
            .await
            .map_err(|e| anyhow!("doh3 qpack encoder stream: {e}"))?;
        qenc.write_all(&[0x02])
            .await
            .map_err(|e| anyhow!("doh3 qpack write: {e}"))?;
        let mut qdec = conn
            .open_uni()
            .await
            .map_err(|e| anyhow!("doh3 qpack decoder stream: {e}"))?;
        qdec.write_all(&[0x03])
            .await
            .map_err(|e| anyhow!("doh3 qpack write: {e}"))?;

        // Peer SETTINGS gate: the server must open its control
        // stream and send SETTINGS first (RFC 9114 §6.2.1). No
        // request stream is opened before it arrives; a server
        // that withholds SETTINGS fails here, closed with
        // H3_MISSING_SETTINGS, instead of receiving the query.
        await_peer_settings(&conn, PEER_SETTINGS_TIMEOUT).await?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| anyhow!("doh3 request stream: {e}"))?;
        let mut hdrs: Vec<(String, String)> = vec![
            (":method".into(), "POST".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), authority),
            (":path".into(), path.to_string()),
            ("content-type".into(), "application/dns-message".into()),
            ("accept".into(), "application/dns-message".into()),
            ("content-length".into(), req.len().to_string()),
        ];
        for (k, v) in headers {
            if !k.eq_ignore_ascii_case("host") {
                hdrs.push((k.to_ascii_lowercase(), v.clone()));
            }
        }
        send.write_all(&h3_frame(0x01, &qpack_encode(&hdrs)))
            .await
            .map_err(|e| anyhow!("doh3 headers write: {e}"))?;
        send.write_all(&h3_frame(0x00, req))
            .await
            .map_err(|e| anyhow!("doh3 data write: {e}"))?;
        send.finish().map_err(|e| anyhow!("doh3 finish: {e}"))?;

        let raw = recv
            .read_to_end(1 << 20)
            .await
            .map_err(|e| anyhow!("doh3 read response: {e}"))?;
        parse_h3_response(&raw)
    })
    .await
    .map_err(|_| anyhow!("doh3 exchange timeout"))?;
    conn.close(0u32.into(), b"done");
    result
}

fn parse_h3_response(raw: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut status: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut body = Vec::new();
    while pos < raw.len() {
        let ty = read_varint(raw, &mut pos)?;
        let len = read_varint(raw, &mut pos)? as usize;
        if pos + len > raw.len() {
            return Err(anyhow!("doh3: truncated frame"));
        }
        let payload = &raw[pos..pos + len];
        pos += len;
        match ty {
            0x01 => {
                for (k, v) in qpack_decode(payload)? {
                    if k == ":status" {
                        status = Some(v);
                    } else if k.eq_ignore_ascii_case("content-type")
                        && content_type.replace(v).is_some()
                    {
                        return Err(anyhow!("doh3: duplicate content-type"));
                    }
                }
            }
            0x00 => body.extend_from_slice(payload),
            _ => {} // SETTINGS/GOAWAY/etc. on the request stream: ignore
        }
    }
    match status.as_deref() {
        Some("200") => {}
        Some(other) => return Err(anyhow!("doh3 HTTP status {other}")),
        None => return Err(anyhow!("doh3: no :status in response")),
    }
    // RFC 8484 §4.2.1: the response media type is exactly
    // `application/dns-message`. A missing header is not a DNS
    // message, and a prefix match would wrongly accept e.g.
    // `application/dns-messageevil`; only `;`-parameters (RFC 9110
    // §8.3) may follow the media type.
    let Some(ct) = content_type else {
        return Err(anyhow!("doh3: missing content-type"));
    };
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/dns-message") {
        return Err(anyhow!("doh3: unexpected content-type {ct}"));
    }
    if body.len() < 12 {
        return Err(anyhow!(
            "doh3: response body too short ({} bytes)",
            body.len()
        ));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_and_h3_response_parse() {
        for v in [0u64, 63, 64, 16383, 16384, 1 << 30, u64::MAX >> 2] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v);
            let mut pos = 0;
            assert_eq!(read_varint(&buf, &mut pos).unwrap(), v);
        }
        let dns = vec![0u8; 12];
        let mut raw = h3_frame(
            0x01,
            &qpack_encode(&[
                (":status".into(), "200".into()),
                ("content-type".into(), "application/dns-message".into()),
            ]),
        );
        raw.extend(h3_frame(0x00, &dns));
        assert_eq!(parse_h3_response(&raw).unwrap(), dns);
        let bad = h3_frame(0x01, &qpack_encode(&[(":status".into(), "500".into())]));
        assert!(parse_h3_response(&bad).is_err());
    }

    #[test]
    fn doh3_content_type_must_be_exact_dns_message() {
        let dns = vec![0u8; 12];
        let build = |headers: Vec<(String, String)>| {
            let mut raw = h3_frame(0x01, &qpack_encode(&headers));
            raw.extend(h3_frame(0x00, &dns));
            raw
        };
        let status = (":status".to_string(), "200".to_string());
        // Missing content-type: rejected (previously accepted).
        assert!(parse_h3_response(&build(vec![status.clone()])).is_err());
        for ct in [
            // Prefix lookalikes must not pass.
            "application/dns-messageevil",
            "application/dns-message2",
            "application/dns-message/",
            "text/html",
            "",
        ] {
            let raw = build(vec![
                status.clone(),
                ("content-type".into(), ct.to_string()),
            ]);
            assert!(parse_h3_response(&raw).is_err(), "ct {ct:?} must reject");
        }
        for ct in [
            "application/dns-message",
            "Application/DNS-Message",
            // RFC 9110 media-type parameters after ';' are allowed.
            "application/dns-message; charset=binary",
            "application/dns-message ;foo=bar",
        ] {
            let raw = build(vec![
                status.clone(),
                ("content-type".into(), ct.to_string()),
            ]);
            assert_eq!(
                parse_h3_response(&raw).unwrap(),
                dns,
                "ct {ct:?} must accept"
            );
        }
        // Duplicate content-type is ambiguous: rejected.
        let dup = build(vec![
            status,
            ("content-type".into(), "application/dns-message".into()),
            ("content-type".into(), "application/dns-message".into()),
        ]);
        assert!(parse_h3_response(&dup).is_err());
    }
    fn test_server(alpn: &[u8]) -> (quinn::Endpoint, SocketAddr) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let provider = Arc::new(crate::tls_util::ring_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        cfg.alpn_protocols = vec![alpn.to_vec()];
        cfg.max_early_data_size = u32::MAX;
        let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(cfg).unwrap();
        let sc = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
        let endpoint = quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        (endpoint, addr)
    }

    fn dns_query() -> Vec<u8> {
        // id=0x1234, RD, qd=1, example.com A IN
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\x00");
        q.extend_from_slice(&[0, 1, 0, 1]);
        q
    }

    fn dns_response(req: &[u8]) -> Vec<u8> {
        let mut r = req.to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[6] = 0;
        r[7] = 1; // ancount
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        r
    }

    // Ignored in the sandbox: UDP send (even loopback) is blocked
    // there (EPERM), so QUIC cannot handshake. Run on a real host:
    // cargo test -- --ignored dns_quic
    #[tokio::test]
    #[ignore = "UDP blocked in sandbox"]
    async fn doq_local_server_roundtrip() {
        let (endpoint, addr) = test_server(b"doq");
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut len_b = [0u8; 2];
            recv.read_exact(&mut len_b).await.unwrap();
            let len = u16::from_be_bytes(len_b) as usize;
            let mut req = vec![0u8; len];
            recv.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..2], &[0, 0], "DoQ message ID must be zeroed");
            let resp = dns_response(&req);
            send.write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&resp).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let tls = DnsTlsOpts {
            server_name: None,
            insecure: true,
            ca_pem: None,
        };
        let resp = query_doq(addr, "localhost", &tls, &dns_query())
            .await
            .unwrap();
        assert_eq!(&resp[..2], &[0x12, 0x34], "message ID restored");
        assert_eq!(&resp[resp.len() - 4..], &[93, 184, 216, 34]);
    }

    #[tokio::test]
    #[ignore = "UDP blocked in sandbox"]
    async fn doh3_local_server_roundtrip() {
        let (endpoint, addr) = test_server(b"h3");
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            // Server critical streams: control + SETTINGS first, then
            // QPACK encoder/decoder, kept open for the exchange. The
            // client must not send its request before SETTINGS.
            let mut ctl = conn.open_uni().await.unwrap();
            let mut ctrl = vec![0x00];
            ctrl.extend(h3_frame(0x04, &[]));
            ctl.write_all(&ctrl).await.unwrap();
            let mut qenc = conn.open_uni().await.unwrap();
            qenc.write_all(&[0x02]).await.unwrap();
            let mut qdec = conn.open_uni().await.unwrap();
            qdec.write_all(&[0x03]).await.unwrap();
            // Drain uni streams (control/qpack) in background.
            let c2 = conn.clone();
            tokio::spawn(async move {
                while let Ok(mut s) = c2.accept_uni().await {
                    tokio::spawn(async move {
                        let _ = s.read_to_end(65536).await;
                    });
                }
            });
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let raw = recv.read_to_end(65536).await.unwrap();
            // Parse request frames: HEADERS + DATA(dns query).
            let mut pos = 0usize;
            let mut body = Vec::new();
            let mut headers = Vec::new();
            while pos < raw.len() {
                let ty = read_varint(&raw, &mut pos).unwrap();
                let len = read_varint(&raw, &mut pos).unwrap() as usize;
                let payload = &raw[pos..pos + len];
                pos += len;
                match ty {
                    0x01 => headers = qpack_decode(payload).unwrap(),
                    0x00 => body.extend_from_slice(payload),
                    _ => {}
                }
            }
            assert!(headers.iter().any(|(k, v)| k == ":method" && v == "POST"));
            assert!(headers
                .iter()
                .any(|(k, v)| k == ":path" && v == "/dns-query"));
            let resp = dns_response(&body);
            let mut out = h3_frame(
                0x01,
                &qpack_encode(&[
                    (":status".into(), "200".into()),
                    ("content-type".into(), "application/dns-message".into()),
                ]),
            );
            out.extend(h3_frame(0x00, &resp));
            send.write_all(&out).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let tls = DnsTlsOpts {
            server_name: None,
            insecure: true,
            ca_pem: None,
        };
        let resp = query_doh3(
            addr,
            "localhost",
            addr.port(),
            "/dns-query",
            &[],
            &tls,
            &dns_query(),
        )
        .await
        .unwrap();
        assert_eq!(&resp[resp.len() - 4..], &[93, 184, 216, 34]);
    }

    #[test]
    fn peer_settings_validation() {
        // Empty SETTINGS and ordinary pairs pass.
        assert!(validate_peer_settings(&[]).is_ok());
        let mut ok = Vec::new();
        write_varint(&mut ok, 0x01); // QPACK_MAX_TABLE_CAPACITY
        write_varint(&mut ok, 0);
        write_varint(&mut ok, 0x08); // ENABLE_CONNECT_PROTOCOL (boolean)
        write_varint(&mut ok, 1);
        write_varint(&mut ok, 0x21); // GREASE
        write_varint(&mut ok, 7);
        assert!(validate_peer_settings(&ok).is_ok());
        // Duplicate identifier, reserved HTTP/2 identifier, boolean
        // out of range, and truncation all fail.
        let mut dup = Vec::new();
        write_varint(&mut dup, 0x01);
        write_varint(&mut dup, 0);
        write_varint(&mut dup, 0x01);
        write_varint(&mut dup, 0);
        assert!(validate_peer_settings(&dup).is_err());
        let mut reserved = Vec::new();
        write_varint(&mut reserved, 0x03);
        write_varint(&mut reserved, 0);
        assert!(validate_peer_settings(&reserved).is_err());
        let mut bad_bool = Vec::new();
        write_varint(&mut bad_bool, 0x33);
        write_varint(&mut bad_bool, 2);
        assert!(validate_peer_settings(&bad_bool).is_err());
        assert!(validate_peer_settings(&[0x01]).is_err());
    }

    // H3-SETTINGS-DOH3-01: a server that never sends SETTINGS must
    // not receive the request; the query fails with
    // H3_MISSING_SETTINGS after the bounded gate wait.
    #[tokio::test]
    #[ignore = "UDP blocked in sandbox"]
    async fn doh3_missing_peer_settings_rejected_without_request() {
        let (endpoint, addr) = test_server(b"h3");
        let (bi_tx, mut bi_rx) = tokio::sync::mpsc::channel::<()>(1);
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            // Drain client uni streams; never open a control stream.
            let c2 = conn.clone();
            tokio::spawn(async move {
                while let Ok(mut s) = c2.accept_uni().await {
                    tokio::spawn(async move {
                        let _ = s.read_to_end(65536).await;
                    });
                }
            });
            if conn.accept_bi().await.is_ok() {
                let _ = bi_tx.send(()).await;
            }
        });
        let tls = DnsTlsOpts {
            server_name: None,
            insecure: true,
            ca_pem: None,
        };
        let err = query_doh3(
            addr,
            "localhost",
            addr.port(),
            "/dns-query",
            &[],
            &tls,
            &dns_query(),
        )
        .await
        .expect_err("missing peer SETTINGS must fail the query");
        assert!(
            err.to_string().contains("SETTINGS"),
            "unexpected error: {err}"
        );
        // The server never saw a request stream.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), bi_rx.recv())
                .await
                .is_err(),
            "request stream must not be opened before peer SETTINGS"
        );
    }

    // First control-stream frame is GOAWAY, not SETTINGS:
    // H3_MISSING_SETTINGS, no request sent.
    #[tokio::test]
    #[ignore = "UDP blocked in sandbox"]
    async fn doh3_peer_settings_not_first_frame_rejected() {
        let (endpoint, addr) = test_server(b"h3");
        let (bi_tx, mut bi_rx) = tokio::sync::mpsc::channel::<()>(1);
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let mut ctl = conn.open_uni().await.unwrap();
            let mut ctrl = vec![0x00];
            ctrl.extend(h3_frame(0x07, &[0x00])); // GOAWAY, not SETTINGS
            ctl.write_all(&ctrl).await.unwrap();
            if conn.accept_bi().await.is_ok() {
                let _ = bi_tx.send(()).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(ctl);
        });
        let tls = DnsTlsOpts {
            server_name: None,
            insecure: true,
            ca_pem: None,
        };
        let err = query_doh3(
            addr,
            "localhost",
            addr.port(),
            "/dns-query",
            &[],
            &tls,
            &dns_query(),
        )
        .await
        .expect_err("non-SETTINGS first frame must fail the query");
        assert!(
            err.to_string().contains("SETTINGS"),
            "unexpected error: {err}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), bi_rx.recv())
                .await
                .is_err(),
            "request stream must not be opened before peer SETTINGS"
        );
    }

    #[test]
    fn dns_quic_client_config_custom_ca_and_errors() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();

        let ok_tls = DnsTlsOpts {
            server_name: Some("localhost".to_string()),
            insecure: false,
            ca_pem: Some(cert_pem.clone()),
        };
        assert!(quic_client_config(b"doq", &ok_tls).is_ok());
        assert!(quic_client_config(b"h3", &ok_tls).is_ok());

        for bad_pem in [
            "not a pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        ] {
            let bad_tls = DnsTlsOpts {
                server_name: None,
                insecure: false,
                ca_pem: Some(bad_pem.to_string()),
            };
            assert!(
                quic_client_config(b"doq", &bad_tls).is_err(),
                "doq invalid CA PEM must error: {bad_pem:?}"
            );
            assert!(
                quic_client_config(b"h3", &bad_tls).is_err(),
                "doh3 invalid CA PEM must error: {bad_pem:?}"
            );
        }
    }
}
