//! DNS over QUIC (DoQ, RFC 9250) and DNS over HTTP/3 (DoH3) clients.
//!
//! DoQ: one query per bidirectional QUIC stream, ALPN `doq`, DNS message
//! ID zeroed on the wire (RFC 9250 §4.2.1), 2-byte length prefix, stream
//! finished after the query. Default port 853.
//!
//! DoH3: minimal HTTP/3 client over Quinn (ALPN `h3`): control stream
//! with SETTINGS, QPACK encoder/decoder streams (dynamic table disabled),
//! one request stream with HEADERS (POST, `application/dns-message`) +
//! DATA. Default port 443, default path `/dns-query`. Response status and
//! content-type are validated; chunked framing does not exist in H3.
//!
//! TLS options honoured from the server `tls` object: `server_name`
//! (SNI/verification name override) and `insecure`. Other TLS fields are
//! rejected by the caller in dns.rs rather than silently ignored.

use anyhow::{anyhow, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default)]
pub struct DnsTlsOpts {
    pub server_name: Option<String>,
    pub insecure: bool,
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

fn quic_client_config(alpn: &[u8], insecure: bool) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(crate::tls_util::ring_provider());
    let mut cfg = if insecure {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| anyhow!("dns quic tls: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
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
    insecure: bool,
) -> Result<quinn::Connection> {
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(quic_client_config(alpn, insecure)?);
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
    let conn = connect(target, server_name, b"doq", tls.insecure).await?;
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
    let conn = connect(target, server_name, b"h3", tls.insecure).await?;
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
}
