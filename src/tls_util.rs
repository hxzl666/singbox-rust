//! TLS client/server helpers (rustls + webpki-roots), written from public
//! sing-box config semantics. No Concord code used.
//!
//! Implemented: client TLS (SNI, ALPN, insecure, custom CA PEM inline/path),
//! server TLS (cert/key PEM inline/path, rcgen self-signed fallback, ALPN).
//! NOT implemented (explicit errors, never faked):
//! - REALITY client: needs ClientHello session_id forgery + custom cert
//!   verification of the REALITY auth payload; rustls does not expose
//!   ClientHello mutation, so `reality.enabled` returns unsupported.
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
use std::sync::Arc;

pub fn tls_enabled(cfg: &Value) -> bool {
    b(cfg, "enabled")
}

fn alpn_list(cfg: &Value) -> Vec<Vec<u8>> {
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

fn pem_from_cfg(cfg: &Value, inline_key: &str, path_key: &str) -> Result<Option<String>> {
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
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);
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

fn check_unsupported(cfg: &Value) -> Result<()> {
    if let Some(r) = cfg.get("reality") {
        if b(r, "enabled") {
            return Err(anyhow!(
                "REALITY client unsupported: rustls cannot forge ClientHello session_id / verify REALITY auth (public_key/short_id present but not usable here)"
            ));
        }
    }
    if let Some(e) = cfg.get("ech") {
        if b(e, "enabled") {
            return Err(anyhow!("ECH unsupported in this kernel build"));
        }
    }
    Ok(())
}

/// Client TLS wrap. `cfg` is the sing-box `tls` object; disabled/absent
/// returns the stream unchanged.
pub async fn tls_client(stream: BoxStream, cfg: &Value, default_sni: &str) -> Result<BoxStream> {
    if cfg.is_null() || !tls_enabled(cfg) {
        return Ok(stream);
    }
    check_unsupported(cfg)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tls = connector.connect(server_name, stream).await?;
    Ok(Box::pin(tls))
}

/// Server TLS acceptor from the sing-box `tls` object. `Ok(None)` when TLS
/// disabled. Self-signed (rcgen) when no cert/key supplied.
pub fn tls_acceptor(cfg: &Value) -> Result<Option<tokio_rustls::TlsAcceptor>> {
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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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

/// Convenience: accept-side TLS wrap using `tls_acceptor`.
pub async fn tls_server(stream: BoxStream, cfg: &Value) -> Result<BoxStream> {
    match tls_acceptor(cfg)? {
        None => Ok(stream),
        Some(acc) => Ok(Box::pin(acc.accept(stream).await?)),
    }
}
