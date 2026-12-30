//! Approximate Chrome QUIC parrot shaping for Hysteria2 outbounds.
//!
//! Upstream sing-box 1.14.11 enables `quic-go`'s Chrome QUIC parrot by default
//! on `hysteria2` outbounds unless `disable_chrome_parrot` is `true`
//! (absent / `null` / `false` => parrot enabled; `true` => disabled).
//!
//! Transport parameter and ClientHello constants below are sourced from
//! `apernet/quic-go`'s ChromeParrot (`populateConfig` /
//! `internal/handshake/chrome_client_hello.go`, also referenced by
//! `xray-rust`'s `chrome_parrot.rs`).
//!
//! # Approximation notice
//!
//! This kernel builds on stock `quinn` 0.11 and stock `rustls` 0.23 (`ring`),
//! without forked `quinn-proto` packet chaos or forked `rustls`
//! `ClientHelloCustomizer`. It shapes what stock APIs expose:
//!
//! - QUIC transport parameters: `max_idle_timeout` 30s, initial stream window
//!   6_291_456 bytes, connection window 15_728_640 bytes, 100 bidi streams,
//!   103 uni streams, initial/min MTU 1250 bytes.
//! - QUIC connection IDs: random 8-byte initial destination CID on client
//!   config; zero-length source CID on Hysteria2 client endpoints.
//! - TLS 1.3 ClientHello (best-effort): TLS 1.3-only cipher suites in Chrome
//!   order (`AES_128_GCM`, `AES_256_GCM`, `CHACHA20_POLY1305`), classic
//!   `supported_groups` order (`X25519`, `secp256r1`, `secp384r1`) with
//!   `X25519` key share, Chrome `signature_algorithms` order for the 8
//!   `ring`-supported schemes (omitting Chrome's 9th scheme `rsa_pkcs1_sha1`
//!   `0x0201`, unsupported by `ring`), and 0-RTT / session resumption
//!   disabled.
//!
//! **This is an approximation and NEVER claims byte-identical Chrome QUIC
//! packets or JA4 equivalence.** See [`APPROXIMATION_GAPS`] for the exact list
//! of unimplemented browser behaviors.

use anyhow::{bail, Result};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use std::sync::{Arc, Once};
use std::time::Duration;

/// `apernet/quic-go` `chromeMaxIdleTimeout` (30s).
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// `apernet/quic-go` `chromeInitialMaxStreamData` (6 MiB = 6_291_456 bytes).
pub const INITIAL_STREAM_RECEIVE_WINDOW: u64 = 6_291_456;
/// `apernet/quic-go` `chromeInitialMaxData` (15 MiB = 15_728_640 bytes).
pub const INITIAL_CONNECTION_RECEIVE_WINDOW: u64 = 15_728_640;
/// `apernet/quic-go` `chromeMaxIncomingStreams` (100 bidi streams).
pub const MAX_INCOMING_STREAMS: u64 = 100;
/// `apernet/quic-go` `chromeMaxIncomingUniStreams` (103 uni streams).
pub const MAX_INCOMING_UNI_STREAMS: u64 = 103;
/// `apernet/quic-go` `chromeInitialPacketSize` (1250 bytes).
pub const INITIAL_PACKET_SIZE: u16 = 1250;
/// `apernet/quic-go` `ChromeConnectionIDLenInitial` (8 bytes).
pub const INITIAL_CONNECTION_ID_LEN: usize = 8;

/// Documented gaps between this stock `quinn`/`rustls` approximation and
/// `apernet/quic-go` ChromeParrot / real Chrome QUIC handshakes.
pub const APPROXIMATION_GAPS: &[&str] = &[
    "QUIC Initial packet chaos/shaping (CRYPTO frame splitting, PING/PADDING interleaving, forced packet number length) requires forked quinn-proto",
    "Chrome QUIC transport parameter wire encoding (google_connection_options ORIG, GREASE transport parameter, version_information ordering) requires forked quinn-proto",
    "TLS post-quantum hybrid key share X25519MLKEM768 is unavailable in ring (classic X25519, secp256r1, secp384r1 supported_groups with X25519 key share only)",
    "TLS 9th Chrome signature algorithm rsa_pkcs1_sha1 (0x0201) is unsupported by ring (only the 8 SHA-256/384/512 Chrome schemes are emitted)",
    "TLS extensions ALPS (0x44cd), trust_anchors (0xca34), ECH GREASE (0xfe0d), per-connection extension shuffling, and Brotli certificate compression (0x001b) cannot be emitted by stock rustls",
    "Not byte-identical to Chrome or apernet/quic-go and does not claim JA4 equivalence",
];

/// Chrome QUIC ClientHello signature algorithms in `apernet/quic-go` / uTLS
/// `chrome_client_hello.go` order. `RSA_PKCS1_SHA1` (0x0201) is filtered out
/// automatically when the active crypto provider (`ring`) cannot verify SHA-1.
const CHROME_SIGNATURE_ALGORITHMS: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256, // 0x0403
    SignatureScheme::RSA_PSS_SHA256,        // 0x0804
    SignatureScheme::RSA_PKCS1_SHA256,      // 0x0401
    SignatureScheme::ECDSA_NISTP384_SHA384, // 0x0503
    SignatureScheme::RSA_PSS_SHA384,        // 0x0805
    SignatureScheme::RSA_PKCS1_SHA384,      // 0x0501
    SignatureScheme::RSA_PSS_SHA512,        // 0x0806
    SignatureScheme::RSA_PKCS1_SHA512,      // 0x0601
    SignatureScheme::RSA_PKCS1_SHA1,        // 0x0201 (dropped on ring)
];

static PARROT_APPROX_WARN: Once = Once::new();

/// Parse `disable_chrome_parrot` on a `hysteria2` outbound JSON object and
/// return whether Chrome QUIC parrot is **enabled**.
///
/// Upstream sing-box 1.14.11 semantics:
/// - absent / `null` / `false` => `Ok(true)` (parrot enabled)
/// - `true` => `Ok(false)` (parrot disabled)
/// - any non-boolean JSON value => loud `Err`
pub fn parse_hy2_outbound_enabled(v: &Value) -> Result<bool> {
    match v.get("disable_chrome_parrot") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(true),
        Some(Value::Bool(true)) => Ok(false),
        Some(other) => bail!("hysteria2 disable_chrome_parrot must be a boolean, got {other}"),
    }
}

/// Emit a one-time warning when Chrome QUIC parrot is active so operators know
/// the shaping is an approximation rather than a byte-identical Chrome stack.
pub fn warn_approx_once() {
    PARROT_APPROX_WARN.call_once(|| {
        tracing::warn!(
            "hysteria2: Chrome QUIC parrot is active using approximate stock quinn/rustls shaping \
             (not byte-identical to Chrome and not JA4-equivalent: missing Initial packet chaos/split, \
             Chrome transport-parameter encoding/GREASE, X25519MLKEM768 key share, ALPS, \
             trust_anchors, ECH GREASE, extension shuffling, Brotli cert compression, and rsa_pkcs1_sha1). \
             Set disable_chrome_parrot=true to disable."
        );
    });
}

/// Apply Chrome QUIC parrot transport parameters to a client `TransportConfig`.
///
/// Sets idle timeout (30s), stream/connection receive windows (6 MiB / 15 MiB),
/// bidi/uni incoming stream limits (100 / 103), and initial/min MTU (1250).
/// Caller keeps `keep_alive_interval` (10s <= 30s/3) and congestion control.
pub fn apply_transport(t: &mut quinn::TransportConfig) {
    if let Ok(idle) = quinn::IdleTimeout::try_from(MAX_IDLE_TIMEOUT) {
        t.max_idle_timeout(Some(idle));
    }
    t.stream_receive_window((INITIAL_STREAM_RECEIVE_WINDOW as u32).into());
    t.receive_window((INITIAL_CONNECTION_RECEIVE_WINDOW as u32).into());
    t.max_concurrent_bidi_streams((MAX_INCOMING_STREAMS as u32).into());
    t.max_concurrent_uni_streams((MAX_INCOMING_UNI_STREAMS as u32).into());
    t.initial_mtu(INITIAL_PACKET_SIZE);
    t.min_mtu(INITIAL_PACKET_SIZE);
}

/// Build a `rustls` `CryptoProvider` shaped for Chrome QUIC ClientHello:
/// - TLS 1.3-only cipher suites in Chrome order (`AES_128_GCM`, `AES_256_GCM`,
///   `CHACHA20_POLY1305`).
/// - Classic `kx_groups` in Chrome order (`X25519`, `secp256r1`, `secp384r1`).
///
/// Safety note vs server-side `quic_provider()`:
/// `quic_provider()` strips `secp256r1`/`secp384r1` so a *server* does not
/// prefer P-384 and trigger HelloRetryRequest against `quic-go` clients.
/// On the *client* side here, stock `rustls` advertises all `kx_groups` in
/// `supported_groups` (matching Chrome's classic group list) while sending a
/// `key_share` only for `kx_groups[0]` (`X25519`). Go (`quic-go`) and Rust
/// (`rustls`) servers accept `X25519` directly without HRR.
///
/// Approximation gap: `ring` does not provide `X25519MLKEM768`, so the
/// post-quantum hybrid group and its key share are absent.
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::{cipher_suite as cs, kx_group as kx};
    let mut provider = crate::tls_util::ring_provider();
    provider.cipher_suites = vec![
        cs::TLS13_AES_128_GCM_SHA256,
        cs::TLS13_AES_256_GCM_SHA384,
        cs::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = vec![kx::X25519, kx::SECP256R1, kx::SECP384R1];
    Arc::new(provider)
}

/// Return Chrome's signature algorithms in Chrome order, filtered to the
/// schemes supported by `provider` (8 SHA-256/384/512 schemes on `ring`;
/// `rsa_pkcs1_sha1` is dropped because `ring` does not verify SHA-1, and
/// `ed25519` is intentionally omitted to match Chrome's QUIC ClientHello).
pub fn chrome_signature_schemes(provider: &rustls::crypto::CryptoProvider) -> Vec<SignatureScheme> {
    let supported = provider
        .signature_verification_algorithms
        .supported_schemes();
    let mut out = Vec::with_capacity(CHROME_SIGNATURE_ALGORITHMS.len());
    for scheme in CHROME_SIGNATURE_ALGORITHMS {
        if supported.contains(scheme) && !out.contains(scheme) {
            out.push(*scheme);
        }
    }
    if out.is_empty() {
        supported
    } else {
        out
    }
}

/// Wraps a `ServerCertVerifier` so stock `rustls` emits Chrome's
/// `signature_algorithms` list/order while delegating all verification checks
/// unchanged to `inner`.
#[derive(Debug)]
struct ChromeSigAlgsVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for ChromeSigAlgsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// Wrap `inner` to advertise Chrome's `signature_algorithms` order.
pub fn wrap_verifier(
    inner: Arc<dyn ServerCertVerifier>,
    provider: &rustls::crypto::CryptoProvider,
) -> Arc<dyn ServerCertVerifier> {
    let schemes = chrome_signature_schemes(provider);
    Arc::new(ChromeSigAlgsVerifier { inner, schemes })
}

/// Generate a cryptographically random 8-byte initial destination CID matching
/// `ChromeConnectionIDLenInitial`.
pub fn random_initial_dst_cid() -> quinn::ConnectionId {
    let mut buf = [0u8; INITIAL_CONNECTION_ID_LEN];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    quinn::ConnectionId::new(&buf)
}

/// Apply Chrome QUIC parrot settings to a `quinn::ClientConfig` (8-byte random
/// initial destination CID).
pub fn apply_client_config(cc: &mut quinn::ClientConfig) {
    cc.initial_dst_cid_provider(Arc::new(random_initial_dst_cid));
}

/// Zero-length source CID generator matching Chrome / `apernet/quic-go`
/// `ZeroLengthConnectionIDGenerator` for single-connection client endpoints.
struct EmptyConnectionId;

impl quinn::ConnectionIdGenerator for EmptyConnectionId {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        quinn::ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Build a `quinn::EndpointConfig` using zero-length source CIDs for a
/// single-connection Hysteria2 client endpoint.
pub fn endpoint_config() -> quinn::EndpointConfig {
    let mut ep = quinn::EndpointConfig::default();
    ep.cid_generator(|| Box::new(EmptyConnectionId));
    ep
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::ConnectionIdGenerator;
    use rustls::{CipherSuite, NamedGroup};
    use serde_json::json;

    #[test]
    fn parse_four_states_and_reject_non_bool() {
        assert!(parse_hy2_outbound_enabled(&json!({})).unwrap());
        assert!(parse_hy2_outbound_enabled(&json!({"disable_chrome_parrot": null})).unwrap());
        assert!(parse_hy2_outbound_enabled(&json!({"disable_chrome_parrot": false})).unwrap());
        assert!(!parse_hy2_outbound_enabled(&json!({"disable_chrome_parrot": true})).unwrap());
        for bad in [
            json!("false"),
            json!("true"),
            json!(0),
            json!(1),
            json!([]),
            json!({}),
        ] {
            let err = parse_hy2_outbound_enabled(&json!({"disable_chrome_parrot": bad}))
                .expect_err("non-bool must fail loudly")
                .to_string();
            assert!(
                err.contains("disable_chrome_parrot") && err.contains("boolean"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn apply_transport_sets_chrome_values() {
        let mut t = quinn::TransportConfig::default();
        apply_transport(&mut t);
        let dbg = format!("{t:?}");
        assert!(
            dbg.contains("max_idle_timeout: Some(30000)"),
            "expected 30s idle timeout: {dbg}"
        );
        assert!(
            dbg.contains("stream_receive_window: 6291456"),
            "expected 6MiB stream window: {dbg}"
        );
        assert!(
            dbg.contains("receive_window: 15728640"),
            "expected 15MiB conn window: {dbg}"
        );
        assert!(
            dbg.contains("max_concurrent_bidi_streams: 100"),
            "expected 100 bidi streams: {dbg}"
        );
        assert!(
            dbg.contains("max_concurrent_uni_streams: 103"),
            "expected 103 uni streams: {dbg}"
        );
        assert!(
            dbg.contains("initial_mtu: 1250"),
            "expected initial_mtu 1250: {dbg}"
        );
        assert!(
            dbg.contains("min_mtu: 1250"),
            "expected min_mtu 1250: {dbg}"
        );
    }

    #[test]
    fn crypto_provider_has_chrome_tls13_suites_and_kx_order() {
        let p = crypto_provider();
        let suites: Vec<CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            suites,
            vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            vec![
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        let sigs = chrome_signature_schemes(&p);
        assert_eq!(
            sigs,
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA512,
            ]
        );
    }

    #[test]
    fn initial_dst_cid_is_8_random_bytes_and_empty_src_cid_is_zero() {
        let c1 = random_initial_dst_cid();
        let c2 = random_initial_dst_cid();
        assert_eq!(c1.len(), INITIAL_CONNECTION_ID_LEN);
        assert_eq!(c2.len(), INITIAL_CONNECTION_ID_LEN);
        assert_ne!(c1.as_ref(), c2.as_ref());

        let mut empty = EmptyConnectionId;
        assert_eq!(empty.cid_len(), 0);
        assert!(empty.generate_cid().is_empty());
        assert_eq!(empty.cid_lifetime(), None);
    }

    #[test]
    fn quic_client_hello_wire_matches_shaped_suites_groups_and_sigalgs() {
        let provider = crypto_provider();
        let base_verifier = Arc::new(crate::tls_util::NoVerify(provider.clone()));
        let verifier = wrap_verifier(base_verifier, &provider);
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        cfg.enable_early_data = false;
        cfg.resumption = rustls::client::Resumption::disabled();

        let mut conn = rustls::quic::ClientConnection::new(
            Arc::new(cfg),
            rustls::quic::Version::V1,
            ServerName::try_from("example.com").unwrap(),
            vec![0x01, 0x02, 0x80, 0x00],
        )
        .unwrap();
        let mut hello = Vec::new();
        conn.write_hs(&mut hello);

        // Parse TLS Handshake(ClientHello) header: type(1) + len(3) + version(2) + random(32)
        assert_eq!(hello[0], 0x01, "expected ClientHello handshake type");
        let mut p = 4 + 2 + 32;
        // session_id
        p += 1 + usize::from(hello[p]);
        // cipher_suites
        let cs_len = usize::from(u16::from_be_bytes([hello[p], hello[p + 1]]));
        p += 2;
        let suites: Vec<u16> = hello[p..p + cs_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        assert_eq!(suites, vec![0x1301, 0x1302, 0x1303]);
        p += cs_len;
        // compression_methods
        p += 1 + usize::from(hello[p]);
        // extensions
        let exts_len = usize::from(u16::from_be_bytes([hello[p], hello[p + 1]]));
        p += 2;
        let end = p + exts_len;
        let mut groups = None;
        let mut key_shares = None;
        let mut sigalgs = None;
        let mut versions = None;
        let mut has_early_data = false;
        while p < end {
            let ty = u16::from_be_bytes([hello[p], hello[p + 1]]);
            let len = usize::from(u16::from_be_bytes([hello[p + 2], hello[p + 3]]));
            let data = &hello[p + 4..p + 4 + len];
            match ty {
                0x000a => {
                    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    groups = Some(
                        data[2..2 + list_len]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&c| u16::from_be_bytes(c))
                            .collect::<Vec<_>>(),
                    );
                }
                0x000d => {
                    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    sigalgs = Some(
                        data[2..2 + list_len]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&c| u16::from_be_bytes(c))
                            .collect::<Vec<_>>(),
                    );
                }
                0x002a => has_early_data = true,
                0x002b => {
                    let list_len = usize::from(data[0]);
                    versions = Some(
                        data[1..1 + list_len]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&c| u16::from_be_bytes(c))
                            .collect::<Vec<_>>(),
                    );
                }
                0x0033 => {
                    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    let mut ks = Vec::new();
                    let mut q = 2;
                    while q < 2 + list_len {
                        let g = u16::from_be_bytes([data[q], data[q + 1]]);
                        let kl = usize::from(u16::from_be_bytes([data[q + 2], data[q + 3]]));
                        ks.push(g);
                        q += 4 + kl;
                    }
                    key_shares = Some(ks);
                }
                _ => {}
            }
            p += 4 + len;
        }
        assert_eq!(versions, Some(vec![0x0304]), "TLS 1.3 only");
        assert_eq!(
            groups,
            Some(vec![0x001d, 0x0017, 0x0018]),
            "X25519, secp256r1, secp384r1"
        );
        assert_eq!(key_shares, Some(vec![0x001d]), "X25519 key share only");
        assert_eq!(
            sigalgs,
            Some(vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
            ]),
            "Chrome 8 ring-supported signature_algorithms in order"
        );
        assert!(!has_early_data, "0-RTT early_data must be disabled");
        assert!(!APPROXIMATION_GAPS.is_empty());
    }
}
