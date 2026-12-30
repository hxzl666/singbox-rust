//! TLS client/server helpers (rustls + webpki-roots), written from public
//! sing-box config semantics.
//!
//! Implemented: client TLS (SNI, ALPN, insecure, custom CA PEM inline/path),
//! uTLS config validation (`validate_utls`, `utls_enabled`, `utls_fingerprint`)
//! with best-effort ClientHello shaping within rustls (per-profile cipher suite
//! order, key-exchange group order, protocol versions, signature_algorithms
//! order, and default ALPN, with a one-time warning per fingerprint; not
//! byte-identical browser mimicry — no GREASE, extension-order, or ALPS
//! emulation), server TLS (cert/key PEM
//! inline/path, rcgen self-signed fallback, ALPN), REALITY client + server
//! (see `crate::reality`: two-pass ClientHello on stock rustls, dest splice on
//! auth failure, optional spider GET on auth mismatch, server-side limit
//! fallback), and record-gated extractable
//! Vision wires (`VisionWire` / `tls_client_vision` / `tls_accept_vision`) for
//! VLESS Vision `CommandPaddingDirect (0x02)` raw splice (emit + unwrap, split
//! read/write direct state via raw bypass of rustls).
//! NOT implemented (explicit errors, never faked):
//! - ECH DNS HTTPS-RR fetch (`query_server_name` / config-less ECH) and server-side ECH decryption (`key`/`key_path`). Client-side ECH (`config`/`config_path` PEM `"ECH CONFIGS"`) is implemented in `crate::ech`.
//! - Byte-identical browser uTLS ClientHello mimicry (GREASE/extension-order/ALPS).
//!
//! uTLS capability table (`tls.utls.fingerprint`, e.g. `chrome`): this is
//! rustls ClientHello *shaping*, not a uTLS/browser fingerprint. In
//! particular `fingerprint: "chrome"` does NOT make the ClientHello match
//! Chrome's JA3/JA4, and nothing here claims JA3/JA4 equivalence.
//! | Aspect | Status |
//! |---|---|
//! | Profile name validation + aliases (chrome_* -> plain chrome, PSK/PQ/padding/shuffle variant behaviour not simulated and warns once; random per process, randomized reshuffled per connection) | implemented (unknown names are explicit errors) |
//! | Unsupported-extension classification (UTLS-01) | implemented as reporting: per-profile extensions rustls cannot emit (e.g. NPN 13172, ChannelID 30031, ALPS 17513) plus uncontrollable extension order are named in the one-time warning; the extensions themselves are not sent |
//! | Cipher-suite order (ring-supported suites only) | approximate (per-profile order; asserted by ClientHello parse test) |
//! | Key-exchange groups / key_share group choice | approximate (group order only; rustls picks the share) |
//! | Signature algorithms order (verifier `supported_verify_schemes`) | approximate (per-profile order emitted in signature_algorithms; verified by ClientHello parse test; ring-supported schemes only, ed25519 only on profiles that include it) |
//! | Protocol versions, default ALPN | approximate |
//! | GREASE values | not implemented |
//! | Extension set / extension order | not implemented (rustls fixed order) |
//! | ALPS, ECH, PSK/session-ticket browser behaviour | not implemented |
//! | Byte-level ClientHello / JA3 / JA4 equivalence | not implemented, never claimed |
//! | QUIC / REALITY / shadowtls transports | shaping not applied (one-time warning) |

use crate::core::{b, b_strict, s, s_strict, BoxStream};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde_json::Value;
use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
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

pub(crate) fn tls_enabled_strict(cfg: &Value) -> Result<bool> {
    b_strict(cfg, "enabled", "tls")
}

/// Process-lifetime selection for the `"random"` uTLS fingerprint, matching
/// upstream sing-box picking one of chrome/firefox/safari once at init.
fn process_random_fingerprint() -> &'static str {
    static RANDOM_FP: OnceLock<&'static str> = OnceLock::new();
    RANDOM_FP.get_or_init(|| {
        const CHOICES: [&str; 3] = ["chrome", "firefox", "safari"];
        use rand::Rng;
        let idx = rand::thread_rng().gen_range(0..CHOICES.len());
        CHOICES[idx]
    })
}

/// Resolve a raw sing-box `tls.utls.fingerprint` string to its effective
/// profile name, or return upstream's exact error on unknown names.
fn resolve_utls_fingerprint(raw: &str) -> Result<&'static str> {
    match raw {
        ""
        | "chrome"
        | "chrome_psk"
        | "chrome_psk_shuffle"
        | "chrome_padding_psk_shuffle"
        | "chrome_pq"
        | "chrome_pq_psk" => Ok("chrome"),
        "firefox" => Ok("firefox"),
        "edge" => Ok("edge"),
        "safari" => Ok("safari"),
        "360" => Ok("360"),
        "qq" => Ok("qq"),
        "ios" => Ok("ios"),
        "android" => Ok("android"),
        "random" => Ok(process_random_fingerprint()),
        "randomized" => Ok("randomized"),
        other => Err(anyhow!("unknown uTLS fingerprint: {other}")),
    }
}

/// Validate the optional `tls.utls` configuration on a sing-box `tls` object.
///
/// Strictness note: upstream sing-box only constructs a uTLS client when
/// `utls.enabled == true`, so an unknown `fingerprint` alongside
/// `enabled == false` would not be reached there. Here we validate any
/// non-empty `fingerprint` regardless of `enabled` (returning the exact error
/// `unknown uTLS fingerprint: {name}`) so bogus parameters are rejected
/// explicitly instead of silently swallowed.
pub fn validate_utls(tls_cfg: &Value) -> Result<()> {
    if tls_cfg.is_null() {
        return Ok(());
    }
    if !tls_cfg.is_object() {
        return Err(anyhow!("tls must be an object, got {tls_cfg}"));
    }
    let Some(utls) = tls_cfg.get("utls") else {
        return Ok(());
    };
    if utls.is_null() {
        return Ok(());
    }
    let Some(obj) = utls.as_object() else {
        return Err(anyhow!("tls.utls must be an object"));
    };
    for k in obj.keys() {
        if !matches!(k.as_str(), "enabled" | "fingerprint") {
            return Err(anyhow!("tls.utls: unknown field '{k}'"));
        }
    }
    let enabled = match obj.get("enabled") {
        None => false,
        Some(Value::Bool(v)) => *v,
        Some(_) => return Err(anyhow!("tls.utls.enabled must be a bool")),
    };
    let fp = match obj.get("fingerprint") {
        None => None,
        Some(Value::String(v)) => Some(v.as_str()),
        Some(_) => return Err(anyhow!("tls.utls.fingerprint must be a string")),
    };
    if enabled {
        resolve_utls_fingerprint(fp.unwrap_or(""))?;
    } else if let Some(name) = fp {
        if !name.is_empty() {
            resolve_utls_fingerprint(name)?;
        }
    }
    Ok(())
}

/// Return true if `tls.utls.enabled` is true on the sing-box `tls` object.
pub fn utls_enabled(tls_cfg: &Value) -> bool {
    tls_cfg
        .get("utls")
        .map(|u| b(u, "enabled"))
        .unwrap_or(false)
}

/// Return the resolved effective uTLS fingerprint name when `tls.utls.enabled`
/// is true (aliases and empty string resolve to `"chrome"`; `"random"` resolves
/// to the process-lifetime choice), or `None` when uTLS is disabled (or the
/// fingerprint is unrecognized).
pub fn utls_fingerprint(tls_cfg: &Value) -> Option<String> {
    if !utls_enabled(tls_cfg) {
        return None;
    }
    let raw = tls_cfg
        .get("utls")
        .and_then(|u| s(u, "fingerprint"))
        .unwrap_or("");
    resolve_utls_fingerprint(raw).ok().map(str::to_string)
}

/// Randomized cipher suite and key-exchange group ordering, reshuffled on
/// every profile build (i.e. per ClientConfig/connection) so `randomized`
/// does not degenerate into one process-fixed order. Always retains
/// TLS 1.3 suites and X25519.
fn randomized_utls_order() -> (
    Vec<rustls::SupportedCipherSuite>,
    Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) {
    use rand::seq::SliceRandom;
    use rustls::crypto::ring::{cipher_suite as cs, kx_group as kx};

    let mut rng = rand::thread_rng();
    let mut tls13 = vec![
        cs::TLS13_AES_128_GCM_SHA256,
        cs::TLS13_AES_256_GCM_SHA384,
        cs::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    tls13.shuffle(&mut rng);

    let mut tls12 = vec![
        cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    tls12.shuffle(&mut rng);

    let mut cipher_suites = tls13;
    cipher_suites.extend(tls12);

    let mut kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> =
        vec![kx::X25519, kx::SECP256R1, kx::SECP384R1];
    kx_groups.shuffle(&mut rng);
    (cipher_suites, kx_groups)
}

struct UtlsProfile {
    provider: rustls::crypto::CryptoProvider,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    default_alpn: Vec<Vec<u8>>,
    sig_algs: Vec<SignatureScheme>,
}

/// Keep only signature schemes the provider can verify, in the requested
/// order (deduped). Falls back to all provider schemes if the request had
/// nothing usable.
fn filter_sig_algs(
    provider: &rustls::crypto::CryptoProvider,
    wanted: &[SignatureScheme],
) -> Vec<SignatureScheme> {
    let supported = provider
        .signature_verification_algorithms
        .supported_schemes();
    let mut out = Vec::new();
    for s in wanted {
        if supported.contains(s) && !out.contains(s) {
            out.push(*s);
        }
    }
    if out.is_empty() {
        supported
    } else {
        out
    }
}

/// Build a best-effort rustls `CryptoProvider`, protocol versions, and default
/// ALPN list for a resolved uTLS fingerprint profile using only suites and
/// key-exchange groups supported by `ring`.
fn utls_profile(effective_fp: &str) -> UtlsProfile {
    use rustls::crypto::ring::{cipher_suite as cs, kx_group as kx};
    use rustls::version::{TLS12, TLS13};

    // Never disable TLS 1.3 for any profile — interop first.
    static TLS13_AND_12: &[&rustls::SupportedProtocolVersion] = &[&TLS13, &TLS12];

    let mut provider = ring_provider();
    let (cipher_suites, kx_groups, default_alpn): (
        Vec<rustls::SupportedCipherSuite>,
        Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        Vec<Vec<u8>>,
    ) = match effective_fp {
        "firefox" => (
            // NSS prefers AES-128-GCM then ChaCha20 then AES-256-GCM.
            vec![
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ],
            vec![kx::X25519, kx::SECP256R1, kx::SECP384R1],
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
        "safari" | "ios" => (
            // Apple TLS groups ECDSA suites ahead of RSA suites in TLS 1.2.
            vec![
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
            vec![kx::X25519, kx::SECP256R1, kx::SECP384R1],
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
        "android" => (
            // Conscrypt/OkHttp mobile ordering: AES-128 & ChaCha20 forward, X25519 + P256.
            vec![
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
            vec![kx::X25519, kx::SECP256R1],
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
        "360" => (
            // Older 360 profile: TLS 1.2 suites listed first, TLS 1.3 retained for interop.
            vec![
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            vec![kx::SECP256R1, kx::X25519, kx::SECP384R1],
            vec![b"http/1.1".to_vec()],
        ),
        "qq" => (
            // Older QQ profile: TLS 1.2 suites listed first, TLS 1.3 retained for interop.
            vec![
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            vec![kx::SECP256R1, kx::SECP384R1, kx::X25519],
            vec![b"http/1.1".to_vec()],
        ),
        "randomized" => {
            let (cipher_suites, kx_groups) = randomized_utls_order();
            (
                cipher_suites,
                kx_groups,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            )
        }
        // "chrome", "edge" (Chromium/BoringSSL), and aliases resolved to "chrome".
        _ => (
            vec![
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS13_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
            vec![kx::X25519, kx::SECP256R1, kx::SECP384R1],
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
    };

    provider.cipher_suites = cipher_suites;
    provider.kx_groups = kx_groups;
    let sig_algs = {
        use SignatureScheme::{
            ECDSA_NISTP256_SHA256 as ECDSA256, ECDSA_NISTP384_SHA384 as ECDSA384, ED25519,
            RSA_PKCS1_SHA256 as PKCS1_256, RSA_PKCS1_SHA384 as PKCS1_384,
            RSA_PKCS1_SHA512 as PKCS1_512, RSA_PSS_SHA256 as PSS_256, RSA_PSS_SHA384 as PSS_384,
            RSA_PSS_SHA512 as PSS_512,
        };
        let requested: Vec<SignatureScheme> = match effective_fp {
            // NSS-style order, ed25519 offered at the end.
            "firefox" => vec![
                ECDSA256, ECDSA384, PSS_256, PSS_384, PSS_512, PKCS1_256, PKCS1_384, PKCS1_512,
                ED25519,
            ],
            // Apple order: ECDSA suites ahead of RSA, interleaved by hash for RSA.
            "safari" | "ios" => vec![
                ECDSA256, ECDSA384, PSS_256, PKCS1_256, PSS_384, PKCS1_384, PSS_512, PKCS1_512,
            ],
            // Conscrypt-like order with ed25519.
            "android" => vec![
                ECDSA256, PSS_256, PKCS1_256, ECDSA384, PSS_384, PKCS1_384, PSS_512, PKCS1_512,
                ED25519,
            ],
            // Older Chromium forks: RSA first, no ed25519.
            "360" | "qq" => vec![
                PSS_256, PKCS1_256, ECDSA256, PSS_384, PKCS1_384, ECDSA384, PSS_512, PKCS1_512,
            ],
            "randomized" => {
                use rand::seq::SliceRandom;
                let mut rng = rand::thread_rng();
                let mut all = provider
                    .signature_verification_algorithms
                    .supported_schemes();
                all.shuffle(&mut rng);
                all
            }
            // chrome / edge (BoringSSL): the 8 classic schemes, no ed25519
            // per this kernel's profile template.
            _ => vec![
                ECDSA256, PSS_256, PKCS1_256, ECDSA384, PSS_384, PKCS1_384, PSS_512, PKCS1_512,
            ],
        };
        filter_sig_algs(&provider, &requested)
    };
    UtlsProfile {
        provider,
        versions: TLS13_AND_12,
        default_alpn,
        sig_algs,
    }
}

/// Record `(scope, effective_fp)` once per process so uTLS warnings fire once
/// per (scope, fingerprint) without spamming logs.
fn claim_utls_warn_slot(scope: &str, effective_fp: &str) -> bool {
    static WARNED: OnceLock<Mutex<HashSet<(String, String)>>> = OnceLock::new();
    let set = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let key = (scope.to_string(), effective_fp.to_string());
    match set.lock() {
        Ok(mut guard) => guard.insert(key),
        Err(poisoned) => poisoned.into_inner().insert(key),
    }
}

/// The ClientHello spec actually generated for one connection: effective
/// profile plus the concrete cipher/kx order chosen for it. For
/// `randomized` this is the per-connection reshuffled template, so
/// unsupported-feature reporting (UTLS-02) is derived from what will
/// really be sent, not from a static template lookup by name.
struct UtlsClientHelloSpec {
    effective_fp: String,
    cipher_suites: Vec<String>,
    kx_groups: Vec<String>,
    signature_algorithms: Vec<String>,
    default_alpn: Vec<String>,
}

impl UtlsClientHelloSpec {
    fn from_profile(effective_fp: &str, profile: &UtlsProfile) -> Self {
        Self {
            effective_fp: effective_fp.to_string(),
            cipher_suites: profile
                .provider
                .cipher_suites
                .iter()
                .map(|c| format!("{:?}", c.suite()))
                .collect(),
            kx_groups: profile
                .provider
                .kx_groups
                .iter()
                .map(|g| format!("{:?}", g.name()))
                .collect(),
            signature_algorithms: profile.sig_algs.iter().map(|s| format!("{s:?}")).collect(),
            default_alpn: profile
                .default_alpn
                .iter()
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect(),
        }
    }

    /// Extensions / ClientHello features of the named profile that rustls
    /// cannot emit, classified per profile (UTLS-01). This is a reporting
    /// classification, not an exhaustive byte template: anything listed
    /// here is NOT sent, and extension order is rustls-fixed for every
    /// profile. Derived from the actual spec where that matters (e.g. a
    /// randomized template whose kx list has no post-quantum group).
    fn unsupported_extensions(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = vec![
            "GREASE values",
            "extension order (rustls fixed order, not profile order)",
            "ECH (65037)",
        ];
        match self.effective_fp.as_str() {
            "chrome" | "edge" => out.extend([
                "ALPS/application_settings (17513)",
                "certificate compression (27)",
                "delegated credentials (34)",
            ]),
            "firefox" => out.extend(["delegated credentials (34)", "record size limit (28)"]),
            "safari" | "ios" => out.extend(["ALPS/application_settings (17513)"]),
            "android" => out.extend(["ALPS/application_settings (17513)"]),
            // Older Chromium forks: legacy extensions modern Chrome dropped
            // but these profiles still carry in uTLS templates.
            "360" => out.extend(["NPN/next_protocol_negotiation (13172)", "ChannelID (30031)"]),
            "qq" => out.extend([
                "NPN/next_protocol_negotiation (13172)",
                "ChannelID (30031)",
                "QQ ALPS/application_settings (17513)",
            ]),
            // Randomized: the generated template is only a cipher/kx
            // shuffle over the rustls extension set, so every browser
            // extension beyond that set is unsupported for this spec.
            "randomized" => out.extend([
                "ALPS/application_settings (17513)",
                "NPN/next_protocol_negotiation (13172)",
                "ChannelID (30031)",
                "certificate compression (27)",
                "delegated credentials (34)",
                "record size limit (28)",
            ]),
            _ => {}
        }
        if !self
            .kx_groups
            .iter()
            .any(|g| g.contains("MLKEM") || g.contains("mlkem"))
        {
            out.push("post-quantum key_share (e.g. X25519MLKEM768)");
        }
        out
    }
}

/// Whether a raw `tls.utls.fingerprint` spelling is one of the `chrome_*`
/// variant aliases whose PSK/post-quantum/padding/shuffle behaviour is not
/// simulated by our plain `chrome` rustls shaping.
fn is_utls_chrome_variant_alias(raw: &str) -> bool {
    matches!(
        raw,
        "chrome_psk"
            | "chrome_psk_shuffle"
            | "chrome_padding_psk_shuffle"
            | "chrome_pq"
            | "chrome_pq_psk"
    )
}

fn warn_utls_alias_if_applicable(tls_cfg: &Value, effective_fp: &str) {
    let raw = tls_cfg
        .get("utls")
        .and_then(|u| s(u, "fingerprint"))
        .unwrap_or("");
    if is_utls_chrome_variant_alias(raw) && claim_utls_warn_slot("alias", raw) {
        tracing::warn!(
            fingerprint = raw,
            effective = effective_fp,
            "tls.utls fingerprint alias resolves to plain {effective_fp} shaping; \
             its PSK/post-quantum/padding/shuffle variant behaviour is not simulated"
        );
    }
}

/// Emit a one-time warning per effective uTLS fingerprint explaining rustls
/// shaping limits on plain TLS so uTLS is never silently ignored or
/// misrepresented. Builds the profile spec when called without one so check
/// and dial paths both report concrete cipher/kx/sigalg/ALPN lists (UTLS-02).
fn warn_utls_once(effective_fp: &str) {
    let profile = utls_profile(effective_fp);
    warn_utls_spec_once(&UtlsClientHelloSpec::from_profile(effective_fp, &profile));
}

fn warn_utls_spec_once(spec: &UtlsClientHelloSpec) {
    if claim_utls_warn_slot("plain", &spec.effective_fp) {
        tracing::warn!(
            fingerprint = spec.effective_fp.as_str(),
            cipher_suites = spec.cipher_suites.join(",").as_str(),
            kx_groups = spec.kx_groups.join(",").as_str(),
            signature_algorithms = spec.signature_algorithms.join(",").as_str(),
            default_alpn = spec.default_alpn.join(",").as_str(),
            unsupported_extensions = spec.unsupported_extensions().join(", ").as_str(),
            "tls.utls fingerprint shaping is best-effort within rustls \
             (cipher/kx/signature_algorithms/ALPN/version order on plain TLS), not a byte-identical \
             browser ClientHello and not JA3/JA4-equivalent to the named \
             browser; listed extensions/features cannot be sent and \
             extension order is not profile-controlled"
        );
    }
}

/// If `tls.utls.enabled` is true with a valid fingerprint, emit a one-time
/// warning that uTLS fingerprint shaping is ignored / not applied for REALITY.
pub fn warn_utls_reality_if_enabled(tls_cfg: &Value) {
    if let Some(fp) = utls_fingerprint(tls_cfg) {
        if claim_utls_warn_slot("reality", &fp) {
            tracing::warn!(
                fingerprint = fp.as_str(),
                "tls.utls fingerprint is ignored and not applied for REALITY \
                 (REALITY keeps its fixed two-pass stock rustls ClientHello)"
            );
        }
    }
}

/// If `tls.utls.enabled` is true with a valid fingerprint, emit a one-time
/// warning that uTLS shaping is not applied on QUIC outbounds.
pub fn warn_utls_quic_if_enabled(tls_cfg: &Value) {
    if let Some(fp) = utls_fingerprint(tls_cfg) {
        if claim_utls_warn_slot("quic", &fp) {
            tracing::warn!(
                fingerprint = fp.as_str(),
                "tls.utls fingerprint shaping is not applied on QUIC outbounds \
                 (uses standard quinn/rustls TLS 1.3 ClientHello)"
            );
        }
    }
}

/// ShadowTLS builds its own TLS handshake wire; uTLS shaping is not applied.
pub fn warn_utls_shadowtls_if_enabled(tls_cfg: &Value) {
    if let Some(fp) = utls_fingerprint(tls_cfg) {
        if claim_utls_warn_slot("shadowtls", &fp) {
            tracing::warn!(
                fingerprint = fp.as_str(),
                "tls.utls fingerprint shaping is not applied on shadowtls \
                 (uses its own stock rustls ClientHello)"
            );
        }
    }
}

/// If `tls.utls.enabled` is true with a valid fingerprint, emit the appropriate
/// one-time warning for its effective fingerprint (REALITY ignored vs plain-TLS
/// best-effort shaping).
pub fn warn_utls_if_enabled(tls_cfg: &Value) {
    if crate::reality::reality_enabled(tls_cfg) {
        warn_utls_reality_if_enabled(tls_cfg);
    } else if let Some(fp) = utls_fingerprint(tls_cfg) {
        warn_utls_once(&fp);
        // chrome_psk / chrome_pq / padding / shuffle aliases resolve to the
        // plain chrome shaping above: the PSK, post-quantum key-share,
        // padding, and extension-shuffle behaviour their names imply is
        // NOT simulated. Say so instead of letting the alias imply it.
        warn_utls_alias_if_applicable(tls_cfg, &fp);
    }
}

pub(crate) fn validate_server_utls(tls_cfg: &Value) -> Result<()> {
    validate_utls(tls_cfg)?;
    if utls_enabled(tls_cfg) {
        return Err(anyhow!(
            "tls.utls is client-only and not supported on inbound/server TLS"
        ));
    }
    Ok(())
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

pub(crate) fn alpn_list_strict(cfg: &Value) -> Result<Vec<Vec<u8>>> {
    if !cfg.is_object() && !cfg.is_null() {
        return Err(anyhow!("tls must be an object, got {cfg}"));
    }
    match cfg.get("alpn") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(x)) => Ok(vec![x.as_bytes().to_vec()]),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                let x = item
                    .as_str()
                    .ok_or_else(|| anyhow!("tls alpn entries must be strings, got {item}"))?;
                out.push(x.as_bytes().to_vec());
            }
            Ok(out)
        }
        Some(other) => Err(anyhow!(
            "tls alpn must be a string or array of strings, got {other}"
        )),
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

/// Parse one or more `CERTIFICATE` PEM blocks strictly.
/// Rejects malformed/unclosed PEM blocks, invalid base64 inside a
/// `CERTIFICATE` block, and PEM text containing no `CERTIFICATE` blocks.
pub(crate) fn parse_pem_certs_strict(data: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in data.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if label.is_some() {
                return Err(anyhow!("invalid PEM: nested BEGIN without END"));
            }
            if !rest.ends_with("-----") {
                return Err(anyhow!("invalid PEM: malformed BEGIN header"));
            }
            label = Some(rest.trim_end_matches('-').trim().to_string());
            body.clear();
        } else if let Some(rest) = line.strip_prefix("-----END ") {
            if !rest.ends_with("-----") {
                return Err(anyhow!("invalid PEM: malformed END footer"));
            }
            let end_label = rest.trim_end_matches('-').trim();
            let Some(begin_label) = label.take() else {
                return Err(anyhow!("invalid PEM: END without matching BEGIN"));
            };
            if begin_label != end_label {
                return Err(anyhow!(
                    "invalid PEM: BEGIN '{begin_label}' does not match END '{end_label}'"
                ));
            }
            if begin_label == "CERTIFICATE" {
                let der = STANDARD
                    .decode(body.as_bytes())
                    .map_err(|e| anyhow!("invalid PEM certificate base64: {e}"))?;
                out.push(CertificateDer::from(der));
            }
            body.clear();
        } else if label.is_some() && !line.contains(':') {
            body.extend(line.chars().filter(|c| !c.is_whitespace()));
        }
    }
    if let Some(open) = label {
        return Err(anyhow!("invalid PEM: unclosed BEGIN '{open}' block"));
    }
    if out.is_empty() {
        return Err(anyhow!("no CERTIFICATE block in PEM"));
    }
    Ok(out)
}

/// Build a `RootCertStore` seeded with `webpki_roots` plus any custom CA
/// certificates from `pem` (if `Some`).
/// Errors if `pem` contains invalid PEM or invalid X.509 certificate(s).
pub(crate) fn root_cert_store_with_pem(pem: Option<&str>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = pem {
        for cert in parse_pem_certs_strict(pem)? {
            roots
                .add(cert)
                .map_err(|e| anyhow!("custom CA cert: {e}"))?;
        }
    }
    Ok(roots)
}

/// Build a client `RootCertStore` from a sing-box `tls` JSON object,
/// combining `webpki_roots` with any custom CA from `tls.certificate` or
/// `tls.certificate_path`.
/// Errors if `certificate_path` cannot be read, or if the PEM/cert is invalid.
pub(crate) fn client_root_cert_store(cfg: &Value) -> Result<RootCertStore> {
    let pem = pem_from_cfg(cfg, "certificate", "certificate_path")?;
    root_cert_store_with_pem(pem.as_deref())
}

/// Validate any configured custom CA PEM (`certificate` / `certificate_path`)
/// without constructing the full `webpki_roots` store (for `insecure: true`
/// paths so invalid PEM or missing `certificate_path` still errors consistently).
pub(crate) fn validate_client_ca(cfg: &Value) -> Result<()> {
    if let Some(pem) = pem_from_cfg(cfg, "certificate", "certificate_path")? {
        let mut roots = RootCertStore::empty();
        for cert in parse_pem_certs_strict(&pem)? {
            roots
                .add(cert)
                .map_err(|e| anyhow!("custom CA cert: {e}"))?;
        }
    }
    Ok(())
}

pub(crate) fn pem_from_cfg(
    cfg: &Value,
    inline_key: &str,
    path_key: &str,
) -> Result<Option<String>> {
    let path = s_strict(cfg, path_key, "tls")?.filter(|x| !x.is_empty());
    let inline = match cfg.get(inline_key) {
        None | Some(Value::Null) => None,
        Some(Value::String(x)) => (!x.is_empty()).then(|| x.clone()),
        Some(Value::Array(a)) => {
            let mut parts = Vec::with_capacity(a.len());
            for item in a {
                let part = item.as_str().ok_or_else(|| {
                    anyhow!("tls {inline_key} entries must be strings, got {item}")
                })?;
                parts.push(part);
            }
            let joined = parts.join("\n");
            if !joined.is_empty() {
                Some(joined)
            } else {
                None
            }
        }
        Some(other) => {
            return Err(anyhow!(
                "tls {inline_key} must be a string or array of strings, got {other}"
            ));
        }
    };
    if let Some(p) = path {
        return Ok(Some(
            std::fs::read_to_string(p).map_err(|e| anyhow!("tls {path_key} '{p}': {e}"))?,
        ));
    }
    Ok(inline)
}

/// Wraps a verifier to control the signature_algorithms order rustls sends
/// (rustls builds the ClientHello extension from
/// `verifier.supported_verify_schemes()`). Verification itself is delegated
/// unchanged, so schemes we advertise must already be verifiable by `inner`.
#[derive(Debug)]
struct SigAlgsVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for SigAlgsVerifier {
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

/// Type-check and schema-validate a `tls` config object regardless of
/// whether `enabled` or `insecure` is true, reusing
/// `validate::validate_tls_with_side` so direct TLS callers and
/// `validate_config` never drift on unknown or unwired TLS fields.
/// `is_inbound` selects the side-specific rules (REALITY spider_x /
/// limit_fallback / ML-DSA fields, client-only uTLS, client ECH config vs
/// server-side ECH loud-fail); `None` is the side-agnostic form.
fn validate_tls_fields_side(cfg: &Value, is_inbound: Option<bool>) -> Result<()> {
    if cfg.is_null() {
        return Ok(());
    }
    if !cfg.is_object() {
        return Err(anyhow!("tls must be an object, got {cfg}"));
    }
    crate::validate::validate_tls_with_side(cfg, "tls", is_inbound)?;
    Ok(())
}

/// Type-check and schema-validate a `tls` config object for the given side
/// (`is_inbound = false` for clients, `true` for servers).
pub(crate) fn validate_tls_fields_for_side(cfg: &Value, is_inbound: bool) -> Result<()> {
    validate_tls_fields_side(cfg, Some(is_inbound))
}

/// Type-check and schema-validate a client `tls` config object. All
/// merged callers of this name are client/outbound paths, so it keeps the
/// client-side semantics (client ECH `config`/`config_path` allowed,
/// server-only REALITY fields rejected).
pub(crate) fn validate_tls_fields(cfg: &Value) -> Result<()> {
    validate_tls_fields_side(cfg, Some(false))
}

/// Type-check and schema-validate a client `tls` config object.
pub(crate) fn validate_tls_client_fields(cfg: &Value) -> Result<()> {
    validate_tls_fields_side(cfg, Some(false))
}

/// Type-check and schema-validate a server/inbound `tls` config object
/// (server-side ECH and client-only REALITY/uTLS fields loud-fail).
pub(crate) fn validate_tls_server_fields(cfg: &Value) -> Result<()> {
    validate_tls_fields_side(cfg, Some(true))
}

/// Type-check and schema-validate a server/inbound `tls` config object.
pub(crate) fn validate_server_tls_fields(cfg: &Value) -> Result<()> {
    validate_tls_fields_side(cfg, Some(true))
}

/// Plain-TLS client config + SNI from the sing-box `tls` object.
/// Caller handles null/disabled/REALITY cases first.
fn plain_client_config(
    cfg: &Value,
    default_sni: &str,
) -> Result<(Arc<ClientConfig>, ServerName<'static>)> {
    validate_tls_client_fields(cfg)?;
    let (provider, builder, default_utls_alpn, profile_sig_algs) = if let Some(fp) =
        utls_fingerprint(cfg)
    {
        let profile = utls_profile(&fp);
        // UTLS-02: warn from the actual generated spec (for `randomized`,
        // the reshuffled template for this connection), not by name alone.
        warn_utls_spec_once(&UtlsClientHelloSpec::from_profile(&fp, &profile));
        warn_utls_alias_if_applicable(cfg, &fp);
        let default_alpn = profile.default_alpn.clone();
        let sig_algs = profile.sig_algs.clone();
        let provider = Arc::new(profile.provider);
        // ECH + uTLS is loud-fail in validate_and_parse_ech (already
        // rejected by validate_tls_client_fields above); routing the
        // uTLS branch through the same helper keeps that guard and the
        // profile protocol versions in one place.
        let builder = crate::ech::client_builder_with_ech_or_versions(
            provider.clone(),
            cfg,
            "tls",
            Some(profile.versions),
        )?;
        (provider, builder, Some(default_alpn), Some(sig_algs))
    } else {
        let provider = Arc::new(ring_provider());
        let builder =
            crate::ech::client_builder_with_ech_or_versions(provider.clone(), cfg, "tls", None)?;
        (provider, builder, None, None)
    };
    let base_verifier: Arc<dyn ServerCertVerifier> = if b_strict(cfg, "insecure", "tls")? {
        validate_client_ca(cfg)?;
        Arc::new(NoVerify(provider))
    } else {
        let roots = client_root_cert_store(cfg)?;
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| anyhow!("tls verifier: {e}"))?
    };
    let verifier: Arc<dyn ServerCertVerifier> = match profile_sig_algs {
        Some(schemes) if !schemes.is_empty() => Arc::new(SigAlgsVerifier {
            inner: base_verifier,
            schemes,
        }),
        _ => base_verifier,
    };
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let alpn = alpn_list_strict(cfg)?;
    if !alpn.is_empty() {
        config.alpn_protocols = alpn;
    } else if let Some(default_alpn) = default_utls_alpn {
        config.alpn_protocols = default_alpn;
    }
    let sni = s_strict(cfg, "server_name", "tls")?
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
    validate_tls_client_fields(cfg)?;
    if cfg.is_null() {
        return Ok(stream);
    }
    if crate::reality::reality_enabled_strict(cfg)? {
        warn_utls_if_enabled(cfg);
        return crate::reality::client(stream, cfg, default_sni).await;
    }
    if !tls_enabled_strict(cfg)? {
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
    validate_tls_client_fields(cfg)?;
    if cfg.is_null() {
        return Ok((stream, None));
    }
    if crate::reality::reality_enabled_strict(cfg)? {
        warn_utls_if_enabled(cfg);
        let s = crate::reality::client(stream, cfg, default_sni).await?;
        return Ok((s, None));
    }
    if !tls_enabled_strict(cfg)? {
        return Ok((stream, None));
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

/// Accept-side TLS reporting negotiated ALPN. `Ok((None, _))` =
/// REALITY unauthenticated connection spliced to dest.
pub async fn tls_accept_alpn(
    stream: BoxStream,
    cfg: &Value,
) -> Result<(Option<BoxStream>, Option<Vec<u8>>)> {
    validate_tls_server_fields(cfg)?;
    validate_server_utls(cfg)?;
    if crate::reality::reality_enabled_strict(cfg)? {
        return Ok(match crate::reality::server(stream, cfg).await? {
            crate::reality::ServerOutcome::Stream(s) => (Some(s), None),
            crate::reality::ServerOutcome::Proxied => (None, None),
        });
    }
    if !cfg.is_null() && tls_enabled_strict(cfg)? {
        if let Some(acme_cfg) = crate::acme::AcmeConfig::parse(cfg)? {
            let mgr = crate::acme::manager_for(acme_cfg)?;
            let alpn = alpn_list_strict(cfg)?;
            return match crate::acme::accept_tls(stream, &mgr, alpn).await? {
                None => Ok((None, None)),
                Some(tls) => {
                    let negotiated = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
                    Ok((Some(Box::pin(tls)), negotiated))
                }
            };
        }
    }
    match tls_acceptor(cfg)? {
        None => Ok((Some(stream), None)),
        Some(acc) => {
            let tls = tokio::time::timeout(std::time::Duration::from_secs(30), acc.accept(stream))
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
    validate_tls_client_fields(cfg)?;
    if cfg.is_null() {
        return Ok(VisionWire::boxed(stream));
    }
    if crate::reality::reality_enabled_strict(cfg)? {
        warn_utls_if_enabled(cfg);
        return crate::reality::client_vision(stream, cfg, default_sni).await;
    }
    if !tls_enabled_strict(cfg)? {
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
/// disabled. Uses ACME dynamic cert resolver when `tls.acme` is active; otherwise
/// static PEM or self-signed (rcgen) fallback.
pub fn tls_acceptor(cfg: &Value) -> Result<Option<tokio_rustls::TlsAcceptor>> {
    validate_tls_server_fields(cfg)?;
    validate_server_utls(cfg)?;
    if crate::reality::reality_enabled_strict(cfg)? {
        return Err(anyhow!(
            "tls.reality server is per-connection; use tls_accept, not tls_acceptor"
        ));
    }
    if cfg.is_null() || !tls_enabled_strict(cfg)? {
        return Ok(None);
    }
    if let Some(acme_cfg) = crate::acme::AcmeConfig::parse(cfg)? {
        let mgr = crate::acme::manager_for(acme_cfg)?;
        let provider = Arc::new(ring_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("tls versions: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(mgr.resolver());
        let alpn = alpn_list_strict(cfg)?;
        // Keep only user-configured ALPN here; `acme-tls/1` challenge probes are
        // dispatched via `acme::accept_tls` (`LazyConfigAcceptor`) so empty
        // `alpn_protocols` is never polluted (which would trigger rustls
        // `NoApplicationProtocol` for normal clients offering e.g. h2/http1.1).
        if !alpn.is_empty() {
            config.alpn_protocols = alpn;
        }
        return Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))));
    }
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
                let name = s_strict(cfg, "server_name", "tls")?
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
    let alpn = alpn_list_strict(cfg)?;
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
    validate_tls_server_fields(cfg)?;
    validate_server_utls(cfg)?;
    if crate::reality::reality_enabled_strict(cfg)? {
        return Ok(match crate::reality::server(stream, cfg).await? {
            crate::reality::ServerOutcome::Stream(s) => TlsAccept::Stream(s),
            crate::reality::ServerOutcome::Proxied => TlsAccept::Proxied,
        });
    }
    if !cfg.is_null() && tls_enabled_strict(cfg)? {
        if let Some(acme_cfg) = crate::acme::AcmeConfig::parse(cfg)? {
            let mgr = crate::acme::manager_for(acme_cfg)?;
            let alpn = alpn_list_strict(cfg)?;
            return Ok(match crate::acme::accept_tls(stream, &mgr, alpn).await? {
                None => TlsAccept::Proxied,
                Some(tls) => TlsAccept::Stream(Box::pin(tls)),
            });
        }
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
    Stream(Box<VisionWire>),
    Proxied,
}

/// Accept-side TLS wrap for VLESS Vision: same as [`tls_accept`], but the
/// rustls stream sits on a [`RecordGatedStream`] and stays extractable for
/// `CommandPaddingDirect (0x02)` raw splice.
pub async fn tls_accept_vision(stream: BoxStream, cfg: &Value) -> Result<TlsAcceptVision> {
    validate_tls_server_fields(cfg)?;
    validate_server_utls(cfg)?;
    if crate::reality::reality_enabled_strict(cfg)? {
        return Ok(match crate::reality::server_vision(stream, cfg).await? {
            crate::reality::ServerOutcomeVision::Stream(s) => TlsAcceptVision::Stream(s),
            crate::reality::ServerOutcomeVision::Proxied => TlsAcceptVision::Proxied,
        });
    }
    if !cfg.is_null() && tls_enabled_strict(cfg)? {
        if let Some(acme_cfg) = crate::acme::AcmeConfig::parse(cfg)? {
            let mgr = crate::acme::manager_for(acme_cfg)?;
            let alpn = alpn_list_strict(cfg)?;
            return Ok(
                match crate::acme::accept_tls(RecordGatedStream::new(stream), &mgr, alpn).await? {
                    None => TlsAcceptVision::Proxied,
                    Some(tls) => TlsAcceptVision::Stream(Box::new(VisionWire::Server(tls))),
                },
            );
        }
    }
    match tls_acceptor(cfg)? {
        None => Ok(TlsAcceptVision::Stream(Box::new(VisionWire::boxed(stream)))),
        Some(acc) => Ok(TlsAcceptVision::Stream(Box::new(VisionWire::Server(
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                acc.accept(RecordGatedStream::new(stream)),
            )
            .await
            .map_err(|_| anyhow!("tls server handshake timeout"))??,
        )))),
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

/// Client TLS wrap for MS-SSTP: requires TLS enabled (rejects `enabled: false`
/// and REALITY), performs handshake, and returns `(tls_stream, peer_leaf_cert_der)`
/// for mandatory `[MS-SSTP]` Crypto Binding `CertHash` calculation.
pub async fn tls_client_with_peer_cert(
    stream: BoxStream,
    cfg: &Value,
    default_sni: &str,
) -> Result<(BoxStream, Vec<u8>)> {
    let effective = if cfg.is_null() {
        serde_json::json!({"enabled": true})
    } else {
        cfg.clone()
    };
    validate_tls_client_fields(&effective)?;
    if crate::reality::reality_enabled_strict(&effective)? {
        return Err(anyhow!("sstp outbound: tls.reality is not supported"));
    }
    if !tls_enabled_strict(&effective)? {
        return Err(anyhow!("sstp outbound: tls.enabled must not be false"));
    }
    let (config, server_name) = plain_client_config(&effective, default_sni)?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        connector.connect(server_name, stream),
    )
    .await
    .map_err(|_| anyhow!("sstp tls client handshake timeout"))??;
    let leaf_der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| anyhow!("sstp tls client: server presented no leaf certificate"))?;
    Ok((Box::pin(tls), leaf_der))
}

#[derive(Debug)]
struct CapturingCertResolver {
    inner: Arc<dyn rustls::server::ResolvesServerCert>,
    leaf_der: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl rustls::server::ResolvesServerCert for CapturingCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let ck = self.inner.resolve(client_hello)?;
        if let Some(leaf) = ck.cert.first() {
            if let Ok(mut g) = self.leaf_der.lock() {
                *g = Some(leaf.as_ref().to_vec());
            }
        }
        Some(ck)
    }
}

/// Prepared server-side TLS acceptor for MS-SSTP inbound that exposes the
/// presented leaf certificate DER bytes for Crypto Binding verification.
pub enum SstpTlsServer {
    Static {
        acceptor: tokio_rustls::TlsAcceptor,
        leaf_cert_der: Vec<u8>,
    },
    Acme {
        mgr: Arc<crate::acme::AcmeManager>,
        alpn: Vec<Vec<u8>>,
    },
}

fn validate_sstp_tls_common(cfg: &Value, ctx: &str) -> Result<()> {
    if !cfg.is_object() {
        return Err(anyhow!("{ctx}: tls must be a JSON object"));
    }
    validate_tls_server_fields(cfg)?;
    validate_server_utls(cfg)?;
    if crate::reality::reality_enabled_strict(cfg)? {
        return Err(anyhow!("{ctx}: tls.reality is not supported on sstp inbound"));
    }
    if cfg.get("enabled") == Some(&Value::Bool(false)) || !tls_enabled_strict(cfg)? {
        return Err(anyhow!("{ctx}: tls must be enabled (enabled != false)"));
    }
    Ok(())
}

fn build_sstp_static_tls_server(cfg: &Value, ctx: &str) -> Result<SstpTlsServer> {
    let cert_pem = pem_from_cfg(cfg, "certificate", "certificate_path")?
        .ok_or_else(|| anyhow!("{ctx}: tls requires certificate/certificate_path (or acme)"))?;
    let key_pem = pem_from_cfg(cfg, "key", "key_path")?
        .ok_or_else(|| anyhow!("{ctx}: tls requires key/key_path (or acme)"))?;
    let certs: Vec<CertificateDer<'static>> = parse_pem(&cert_pem)
        .into_iter()
        .filter(|(l, _)| l == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err(anyhow!("{ctx}: tls: no CERTIFICATE block in certificate PEM"));
    }
    let leaf_cert_der = certs[0].as_ref().to_vec();
    let key = parse_pem(&key_pem)
        .into_iter()
        .find_map(|(l, der)| match l.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            _ => None,
        })
        .ok_or_else(|| anyhow!("{ctx}: tls: no private key block in key PEM"))?;
    let provider = Arc::new(ring_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("{ctx}: tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow!("{ctx}: tls server cert/key invalid: {e}"))?;
    let alpn = alpn_list_strict(cfg)?;
    if !alpn.is_empty() {
        config.alpn_protocols = alpn;
    }
    Ok(SstpTlsServer::Static {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        leaf_cert_der,
    })
}

/// Strictly build an MS-SSTP inbound `tls` server without falling back to
/// ephemeral self-signed certs: requires `enabled != false`, forbids REALITY and
/// uTLS, and requires either ACME or a valid static certificate + private key pair.
pub fn build_sstp_tls_server(cfg: &Value, ctx: &str) -> Result<SstpTlsServer> {
    validate_sstp_tls_common(cfg, ctx)?;
    if let Some(acme_cfg) = crate::acme::AcmeConfig::parse(cfg)? {
        let alpn = alpn_list_strict(cfg)?;
        let mgr = crate::acme::manager_for(acme_cfg)?;
        return Ok(SstpTlsServer::Acme { mgr, alpn });
    }
    build_sstp_static_tls_server(cfg, ctx)
}

/// Validate an MS-SSTP inbound `tls` object eagerly during `check` WITHOUT
/// triggering side effects such as spawning an ACME background manager.
pub fn validate_sstp_server_tls(cfg: &Value, ctx: &str) -> Result<()> {
    validate_sstp_tls_common(cfg, ctx)?;
    if crate::acme::AcmeConfig::parse(cfg)?.is_some() {
        let _ = alpn_list_strict(cfg)?;
        return Ok(());
    }
    build_sstp_static_tls_server(cfg, ctx).map(|_| ())
}

/// Accept one TLS connection on an [`SstpTlsServer`] and return `(tls_stream, leaf_cert_der)`.
/// Returns `Ok(None)` if the connection was an ACME TLS-ALPN-01 challenge probe.
pub async fn accept_sstp_tls(
    server: &SstpTlsServer,
    stream: BoxStream,
) -> Result<Option<(BoxStream, Vec<u8>)>> {
    match server {
        SstpTlsServer::Static {
            acceptor,
            leaf_cert_der,
        } => {
            let tls = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                acceptor.accept(stream),
            )
            .await
            .map_err(|_| anyhow!("sstp tls server handshake timeout"))??;
            Ok(Some((Box::pin(tls), leaf_cert_der.clone())))
        }
        SstpTlsServer::Acme { mgr, alpn } => {
            let lazy =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
            let start = tokio::time::timeout(std::time::Duration::from_secs(30), lazy)
                .await
                .map_err(|_| anyhow!("sstp tls server handshake timeout"))??;
            let is_acme_alpn = start
                .client_hello()
                .alpn()
                .is_some_and(|mut iter| iter.any(|p| p == b"acme-tls/1"));
            if is_acme_alpn && mgr.config().tls_alpn_challenge_enabled() {
                let provider = Arc::new(ring_provider());
                let mut alpn_cfg = ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| anyhow!("acme tls-alpn-01 versions: {e}"))?
                    .with_no_client_auth()
                    .with_cert_resolver(mgr.resolver());
                alpn_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    start.into_stream(Arc::new(alpn_cfg)),
                )
                .await;
                return Ok(None);
            }
            if !mgr.has_cert() {
                mgr.wait_ready(std::time::Duration::from_secs(60)).await?;
            }
            let captured = Arc::new(std::sync::Mutex::new(None));
            let resolver = Arc::new(CapturingCertResolver {
                inner: mgr.resolver(),
                leaf_der: captured.clone(),
            });
            let provider = Arc::new(ring_provider());
            let mut normal_cfg = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| anyhow!("tls versions: {e}"))?
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            if !alpn.is_empty() {
                normal_cfg.alpn_protocols = alpn.clone();
            }
            let tls = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                start.into_stream(Arc::new(normal_cfg)),
            )
            .await
            .map_err(|_| anyhow!("sstp tls server handshake timeout"))??;
            let leaf_der = captured
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .ok_or_else(|| anyhow!("sstp acme tls: resolved leaf certificate unavailable"))?;
            Ok(Some((Box::pin(tls), leaf_der)))
        }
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

    #[test]
    fn utls_validate_valid_fingerprints_and_aliases() {
        use serde_json::json;

        assert!(validate_utls(&Value::Null).is_ok());
        assert!(validate_utls(&json!({"enabled": true})).is_ok());
        assert!(validate_utls(&json!({"utls": null})).is_ok());
        assert!(validate_utls(&json!({"utls": {"enabled": true}})).is_ok());
        assert!(validate_utls(&json!({"utls": {"enabled": false, "fingerprint": ""}})).is_ok());

        let valid = [
            "",
            "chrome",
            "firefox",
            "edge",
            "safari",
            "360",
            "qq",
            "ios",
            "android",
            "random",
            "randomized",
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
        ];
        for fp in valid {
            let cfg = json!({"utls": {"enabled": true, "fingerprint": fp}});
            assert!(
                validate_utls(&cfg).is_ok(),
                "expected valid fingerprint {fp:?}"
            );
            assert!(utls_enabled(&cfg));
            let disabled_cfg = json!({"utls": {"enabled": false, "fingerprint": fp}});
            assert!(
                validate_utls(&disabled_cfg).is_ok(),
                "expected valid disabled fingerprint {fp:?}"
            );
        }

        for alias in [
            "",
            "chrome",
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
        ] {
            let cfg = json!({"utls": {"enabled": true, "fingerprint": alias}});
            assert_eq!(utls_fingerprint(&cfg).as_deref(), Some("chrome"));
        }
        assert_eq!(
            utls_fingerprint(&json!({"utls": {"enabled": true}})).as_deref(),
            Some("chrome")
        );
    }

    #[test]
    fn utls_unsupported_extension_classification() {
        // UTLS-01: legacy-profile extensions rustls cannot send are named.
        let qq = UtlsClientHelloSpec::from_profile("qq", &utls_profile("qq"));
        let qq_unsupported = qq.unsupported_extensions().join(", ");
        for needle in ["13172", "30031", "17513", "extension order"] {
            assert!(qq_unsupported.contains(needle), "qq missing {needle}");
        }
        let chrome = UtlsClientHelloSpec::from_profile("chrome", &utls_profile("chrome"));
        let chrome_unsupported = chrome.unsupported_extensions().join(", ");
        assert!(chrome_unsupported.contains("17513"));
        assert!(!chrome_unsupported.contains("13172"));
        assert!(!chrome_unsupported.contains("30031"));
        // UTLS-02: randomized classification comes from the actual
        // generated spec (concrete cipher/kx order), not a name lookup.
        let spec = UtlsClientHelloSpec::from_profile("randomized", &utls_profile("randomized"));
        assert!(!spec.cipher_suites.is_empty());
        assert!(!spec.kx_groups.is_empty());
        let unsupported = spec.unsupported_extensions().join(", ");
        for needle in ["13172", "30031", "17513", "post-quantum"] {
            assert!(unsupported.contains(needle), "randomized missing {needle}");
        }
    }

    #[test]
    fn utls_validate_unknown_and_malformed_errors() {
        use serde_json::json;

        let err =
            validate_utls(&json!({"utls": {"enabled": true, "fingerprint": "bogus"}})).unwrap_err();
        assert_eq!(err.to_string(), "unknown uTLS fingerprint: bogus");

        // Strictness: non-empty unknown fingerprint errors even when disabled.
        let err =
            validate_utls(&json!({"utls": {"enabled": false, "fingerprint": "nope"}})).unwrap_err();
        assert_eq!(err.to_string(), "unknown uTLS fingerprint: nope");

        let err = validate_utls(&json!({"utls": {"fingerprint": "badfp"}})).unwrap_err();
        assert_eq!(err.to_string(), "unknown uTLS fingerprint: badfp");

        // Type validation on utls, enabled, fingerprint.
        assert!(validate_utls(&json!({"utls": "chrome"})).is_err());
        assert!(validate_utls(&json!({"utls": true})).is_err());
        assert!(validate_utls(&json!({"utls": []})).is_err());
        assert!(validate_utls(&json!({"utls": {"enabled": "true"}})).is_err());
        assert!(validate_utls(&json!({"utls": {"enabled": 1}})).is_err());
        assert!(validate_utls(&json!({"utls": {"enabled": null}})).is_err());
        assert!(validate_utls(&json!({"utls": {"enabled": true, "fingerprint": 42}})).is_err());
        assert!(validate_utls(&json!({"utls": {"enabled": false, "fingerprint": []}})).is_err());
        assert!(validate_utls(&json!({"utls": {"enabled": true, "fingerprint": null}})).is_err());

        // Server TLS rejects client-only uTLS when enabled.
        let srv_err = tls_acceptor(&json!({
            "enabled": true,
            "utls": {"enabled": true, "fingerprint": "chrome"}
        }))
        .err()
        .expect("tls_acceptor must reject enabled uTLS");
        assert!(srv_err.to_string().contains("client-only"));
    }

    #[test]
    fn utls_random_and_randomized_resolution() {
        use serde_json::json;

        let random_cfg = json!({"utls": {"enabled": true, "fingerprint": "random"}});
        let first = utls_fingerprint(&random_cfg).expect("random resolves");
        assert!(
            matches!(first.as_str(), "chrome" | "firefox" | "safari"),
            "unexpected random choice: {first}"
        );
        for _ in 0..16 {
            assert_eq!(
                utls_fingerprint(&random_cfg).as_deref(),
                Some(first.as_str())
            );
        }

        let randomized_cfg = json!({"utls": {"enabled": true, "fingerprint": "randomized"}});
        assert_eq!(
            utls_fingerprint(&randomized_cfg).as_deref(),
            Some("randomized")
        );
        // Randomized reshuffles per profile build: same suite/group sets,
        // order not pinned to one process-fixed template.
        let p1 = utls_profile("randomized");
        let p2 = utls_profile("randomized");
        let mut suites1: Vec<_> = p1
            .provider
            .cipher_suites
            .iter()
            .map(|c| format!("{:?}", c.suite()))
            .collect();
        let mut suites2: Vec<_> = p2
            .provider
            .cipher_suites
            .iter()
            .map(|c| format!("{:?}", c.suite()))
            .collect();
        suites1.sort();
        suites2.sort();
        assert_eq!(suites1, suites2);
        let mut kx1: Vec<_> = p1
            .provider
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        let mut kx2: Vec<_> = p2
            .provider
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        kx1.sort();
        kx2.sort();
        assert_eq!(kx1, kx2);
        assert!(p1
            .provider
            .cipher_suites
            .iter()
            .any(|c| c.version() == &rustls::version::TLS13));
        assert!(p1
            .provider
            .kx_groups
            .iter()
            .any(|g| g.name() == rustls::NamedGroup::X25519));
    }

    #[test]
    fn utls_absent_and_disabled_return_none() {
        use serde_json::json;

        for cfg in [
            Value::Null,
            json!({}),
            json!({"enabled": true}),
            json!({"utls": null}),
            json!({"utls": {}}),
            json!({"utls": {"enabled": false, "fingerprint": "firefox"}}),
        ] {
            assert!(!utls_enabled(&cfg));
            assert_eq!(utls_fingerprint(&cfg), None);
        }
    }

    #[test]
    fn utls_shaping_builds_client_config_and_alpn() {
        use serde_json::json;

        let modern = [
            "",
            "chrome",
            "firefox",
            "edge",
            "safari",
            "ios",
            "android",
            "random",
            "randomized",
            "chrome_psk",
            "chrome_pq_psk",
        ];
        for fp in modern {
            let cfg = json!({
                "enabled": true,
                "insecure": true,
                "server_name": "example.com",
                "utls": {"enabled": true, "fingerprint": fp}
            });
            let (client_cfg, _) =
                plain_client_config(&cfg, "example.com").expect("plain_client_config ok");
            assert_eq!(
                client_cfg.alpn_protocols,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                "modern default ALPN for {fp:?}"
            );
        }

        for legacy in ["360", "qq"] {
            let cfg = json!({
                "enabled": true,
                "insecure": true,
                "server_name": "example.com",
                "utls": {"enabled": true, "fingerprint": legacy}
            });
            let (client_cfg, _) =
                plain_client_config(&cfg, "example.com").expect("plain_client_config ok");
            assert_eq!(
                client_cfg.alpn_protocols,
                vec![b"http/1.1".to_vec()],
                "legacy default ALPN for {legacy:?}"
            );
            // Verify TLS 1.2 is listed first while TLS 1.3 remains enabled.
            let p = utls_profile(legacy);
            assert_eq!(
                p.provider.cipher_suites[0].version(),
                &rustls::version::TLS12
            );
            assert!(p
                .provider
                .cipher_suites
                .iter()
                .any(|c| c.version() == &rustls::version::TLS13));
        }

        // Explicit user ALPN overrides uTLS default ALPN.
        let custom_alpn_cfg = json!({
            "enabled": true,
            "insecure": true,
            "server_name": "example.com",
            "alpn": ["http/1.1"],
            "utls": {"enabled": true, "fingerprint": "chrome"}
        });
        let (client_cfg, _) = plain_client_config(&custom_alpn_cfg, "example.com").unwrap();
        assert_eq!(client_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        // Dial path rejects unknown fingerprint even if validate_utls wasn't called beforehand.
        let bad_cfg = json!({
            "enabled": true,
            "insecure": true,
            "server_name": "example.com",
            "utls": {"enabled": true, "fingerprint": "nonexistent"}
        });
        let err = plain_client_config(&bad_cfg, "example.com").unwrap_err();
        assert_eq!(err.to_string(), "unknown uTLS fingerprint: nonexistent");
    }

    #[test]
    fn utls_warn_scopes_are_deduped_independently() {
        // Distinct scopes ("plain", "quic", "reality") each claim once per fingerprint.
        assert!(claim_utls_warn_slot("plain", "test-scope-fp"));
        assert!(!claim_utls_warn_slot("plain", "test-scope-fp"));
        assert!(claim_utls_warn_slot("quic", "test-scope-fp"));
        assert!(!claim_utls_warn_slot("quic", "test-scope-fp"));
        assert!(claim_utls_warn_slot("reality", "test-scope-fp"));
        assert!(!claim_utls_warn_slot("reality", "test-scope-fp"));
    }

    #[tokio::test]
    async fn tls_strict_rejects_wrong_types_and_non_objects() {
        use serde_json::json;

        for (bad, expect) in [
            (json!(true), "tls"),
            (json!("tls"), "tls"),
            (json!([]), "tls"),
            (json!({"enabled": "true"}), "enabled"),
            (json!({"enabled": 0}), "enabled"),
            (json!({"enabled": true, "insecure": "false"}), "insecure"),
            (json!({"enabled": true, "insecure": 0}), "insecure"),
            (json!({"enabled": false, "insecure": 1}), "insecure"),
            (
                json!({"enabled": true, "server_name": false}),
                "server_name",
            ),
            (json!({"enabled": true, "server_name": 123}), "server_name"),
            (json!({"enabled": false, "server_name": []}), "server_name"),
            (json!({"enabled": true, "alpn": false}), "alpn"),
            (json!({"enabled": true, "alpn": 123}), "alpn"),
            (json!({"enabled": true, "alpn": {}}), "alpn"),
            (json!({"enabled": true, "alpn": ["h2", 1]}), "alpn"),
            (
                json!({"enabled": true, "certificate_path": false}),
                "certificate_path",
            ),
            (json!({"enabled": true, "key_path": 0}), "key_path"),
            (
                json!({"enabled": true, "certificate": false}),
                "certificate",
            ),
            (
                json!({"enabled": true, "certificate": ["ok", 123]}),
                "certificate",
            ),
            (json!({"enabled": true, "key": 0}), "key"),
            (json!({"enabled": true, "ech": true}), "ech"),
            (json!({"enabled": true, "ech": []}), "ech"),
            (
                json!({"enabled": true, "ech": {"enabled": "true"}}),
                "enabled",
            ),
            (json!({"enabled": true, "ech": {"enabled": 0}}), "enabled"),
            (json!({"enabled": true, "reality": true}), "reality"),
            (json!({"enabled": true, "reality": []}), "reality"),
            (
                json!({"enabled": true, "reality": {"enabled": "true"}}),
                "enabled",
            ),
            (json!({"enabled": true, "utls": "chrome"}), "utls"),
            (json!({"enabled": true, "utls": {"enabled": 0}}), "enabled"),
        ] {
            let err = tls_acceptor(&bad)
                .err()
                .unwrap_or_else(|| panic!("tls_acceptor must reject {bad}"));
            assert!(
                err.to_string().contains(expect),
                "tls_acceptor expected '{expect}' for {bad}, got: {err}"
            );
            let (a, _b) = tokio::io::duplex(64);
            let err = tls_client(Box::pin(a), &bad, "example.com")
                .await
                .err()
                .unwrap_or_else(|| panic!("tls_client must reject {bad}"));
            assert!(
                err.to_string().contains(expect),
                "tls_client expected '{expect}' for {bad}, got: {err}"
            );
            let (a, _b) = tokio::io::duplex(64);
            let err = tls_client_alpn(Box::pin(a), &bad, "example.com")
                .await
                .err()
                .unwrap_or_else(|| panic!("tls_client_alpn must reject {bad}"));
            assert!(
                err.to_string().contains(expect),
                "tls_client_alpn expected '{expect}' for {bad}, got: {err}"
            );
            let (a, _b) = tokio::io::duplex(64);
            let err = tls_accept_alpn(Box::pin(a), &bad)
                .await
                .err()
                .unwrap_or_else(|| panic!("tls_accept_alpn must reject {bad}"));
            assert!(
                err.to_string().contains(expect),
                "tls_accept_alpn expected '{expect}' for {bad}, got: {err}"
            );
        }

        // Valid disabled / null configs keep working
        assert!(tls_acceptor(&Value::Null).unwrap().is_none());
        assert!(
            tls_acceptor(&json!({"enabled": false, "alpn": null, "ech": null}))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn client_root_cert_store_custom_ca_inline_path_and_errors() {
        use serde_json::json;

        let base_len = client_root_cert_store(&Value::Null).unwrap().len();
        assert_eq!(base_len, webpki_roots::TLS_SERVER_ROOTS.len());

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();

        // Inline string PEM adds the custom CA to the root store.
        let inline_store = client_root_cert_store(&json!({
            "enabled": true,
            "certificate": cert_pem
        }))
        .unwrap();
        assert_eq!(inline_store.len(), base_len + 1);

        // Inline array-of-lines PEM adds the custom CA to the root store.
        let pem_lines: Vec<Value> = cert_pem
            .lines()
            .map(|l| Value::String(l.to_string()))
            .collect();
        let array_store = client_root_cert_store(&json!({
            "enabled": true,
            "certificate": pem_lines
        }))
        .unwrap();
        assert_eq!(array_store.len(), base_len + 1);

        // certificate_path reads PEM from disk and adds the custom CA.
        let ca_path =
            std::env::temp_dir().join(format!("singbox_tls_util_ca_{}.pem", std::process::id()));
        std::fs::write(&ca_path, &cert_pem).unwrap();
        let path_store = client_root_cert_store(&json!({
            "enabled": true,
            "certificate_path": ca_path.to_str().unwrap()
        }))
        .unwrap();
        let _ = std::fs::remove_file(&ca_path);
        assert_eq!(path_store.len(), base_len + 1);

        // Invalid PEM variants must error.
        for bad_pem in [
            "not a pem",
            "-----BEGIN CERTIFICATE-----\n!!!bad-base64!!!\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\nMIIB",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----",
        ] {
            assert!(
                client_root_cert_store(&json!({"certificate": bad_pem})).is_err(),
                "expected error for invalid PEM: {bad_pem:?}"
            );
            assert!(
                validate_client_ca(&json!({"certificate": bad_pem})).is_err(),
                "validate_client_ca expected error for invalid PEM: {bad_pem:?}"
            );
        }

        // Missing certificate_path must error.
        let missing = "/nonexistent/singbox-missing-ca-file.pem";
        assert!(client_root_cert_store(&json!({"certificate_path": missing})).is_err());
        assert!(validate_client_ca(&json!({"certificate_path": missing})).is_err());
    }

    /// Drain the first TLS handshake message (ClientHello) out of a rustls
    /// ClientConnection and parse it with reality::parse_client_hello.
    fn parse_plain_clienthello(cfg: &Value) -> crate::reality::ClientHello {
        let (config, server_name) = plain_client_config(cfg, "example.com").unwrap();
        let mut conn = rustls::ClientConnection::new(config, server_name).unwrap();
        let mut raw = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut raw).unwrap();
        }
        let mut hs = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= raw.len() {
            let ty = raw[pos];
            let len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
            let body = &raw[pos + 5..pos + 5 + len];
            if ty == 22 {
                hs.extend_from_slice(body);
            }
            pos += 5 + len;
        }
        crate::reality::parse_client_hello(&hs).unwrap()
    }

    #[test]
    fn utls_clienthello_emits_profile_sigalgs_and_cipher_order() {
        use serde_json::json;
        let chrome_cfg = json!({
            "enabled": true,
            "server_name": "example.com",
            "insecure": true,
            "utls": {"enabled": true, "fingerprint": "chrome"}
        });
        let chrome = parse_plain_clienthello(&chrome_cfg);
        // ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256,
        // ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384, rsa_pkcs1_sha384,
        // rsa_pss_rsae_sha512, rsa_pkcs1_sha512
        assert_eq!(
            chrome.signature_algorithms,
            vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
        );
        assert_eq!(
            &chrome.cipher_suites[..3],
            &[0x1301, 0x1302, 0x1303],
            "chrome TLS1.3 cipher order"
        );
        // TLS1.2 legacy order retained too (at least one ECDSA then RSA).
        assert!(chrome.cipher_suites.contains(&0xc02b));
        assert!(chrome.cipher_suites.contains(&0xc02f));

        let firefox_cfg = json!({
            "enabled": true,
            "server_name": "example.com",
            "insecure": true,
            "utls": {"enabled": true, "fingerprint": "firefox"}
        });
        let firefox = parse_plain_clienthello(&firefox_cfg);
        assert_eq!(
            firefox.signature_algorithms,
            vec![0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807]
        );
        assert_eq!(
            &firefox.cipher_suites[..3],
            &[0x1301, 0x1303, 0x1302],
            "firefox TLS1.3 cipher order"
        );

        // Safari: no ed25519 in its sigalg list, ECDSA before RSA.
        let safari_cfg = json!({
            "enabled": true,
            "server_name": "example.com",
            "insecure": true,
            "utls": {"enabled": true, "fingerprint": "safari"}
        });
        let safari = parse_plain_clienthello(&safari_cfg);
        assert_eq!(
            safari.signature_algorithms,
            vec![0x0403, 0x0503, 0x0804, 0x0401, 0x0805, 0x0501, 0x0806, 0x0601]
        );

        // Non-uTLS default verifier still advertises the provider schemes.
        let plain_cfg = json!({
            "enabled": true,
            "server_name": "example.com",
            "insecure": true
        });
        let plain = parse_plain_clienthello(&plain_cfg);
        assert!(plain.signature_algorithms.contains(&0x0807));
        assert!(plain.signature_algorithms.contains(&0x0403));

        // Android: X25519 + P256 only (no P384), ed25519 included, h2 + http/1.1.
        let android = parse_plain_clienthello(&json!({
            "enabled": true,
            "server_name": "example.com",
            "insecure": true,
            "utls": {"enabled": true, "fingerprint": "android"}
        }));
        assert_eq!(android.supported_groups, vec![0x001d, 0x0017]);
        assert_eq!(android.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(android.signature_algorithms.contains(&0x0807));

        // 360 and qq: legacy P256-first group order, http/1.1-only default ALPN,
        // no ed25519 in signature_algorithms.
        let p360 = parse_plain_clienthello(&json!({
            "enabled": true,
            "server_name": "example.com",
            "insecure": true,
            "utls": {"enabled": true, "fingerprint": "360"}
        }));
        assert_eq!(p360.supported_groups, vec![0x0017, 0x001d, 0x0018]);
        assert_eq!(p360.alpn, vec![b"http/1.1".to_vec()]);
        assert!(!p360.signature_algorithms.contains(&0x0807));

        let qq = parse_plain_clienthello(&json!({
            "enabled": true,
            "server_name": "example.com",
            "insecure": true,
            "utls": {"enabled": true, "fingerprint": "qq"}
        }));
        assert_eq!(qq.supported_groups, vec![0x0017, 0x0018, 0x001d]);
        assert_eq!(qq.alpn, vec![b"http/1.1".to_vec()]);
        assert!(!qq.signature_algorithms.contains(&0x0807));

        // Alias classifier only matches chrome_* variant aliases, not "" or "random".
        assert!(is_utls_chrome_variant_alias("chrome_psk"));
        assert!(is_utls_chrome_variant_alias("chrome_pq_psk"));
        assert!(!is_utls_chrome_variant_alias(""));
        assert!(!is_utls_chrome_variant_alias("chrome"));
        assert!(!is_utls_chrome_variant_alias("random"));
        assert!(!is_utls_chrome_variant_alias("randomized"));
    }

    #[tokio::test]
    async fn utls_profiles_complete_loopback_tls_handshake() {
        use serde_json::json;
        let srv_cfg = json!({"enabled": true, "server_name": "example.com"});
        for fp in [
            "chrome",
            "firefox",
            "safari",
            "android",
            "360",
            "qq",
            "randomized",
        ] {
            let (cli_raw, srv_raw) = tokio::io::duplex(65536);
            let srv_cfg_c = srv_cfg.clone();
            let server = tokio::spawn(async move {
                let mut s = tls_server(Box::pin(srv_raw), &srv_cfg_c).await.unwrap();
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                s.write_all(b"pong").await.unwrap();
                s.flush().await.unwrap();
            });
            let cli_cfg = json!({
                "enabled": true,
                "server_name": "example.com",
                "insecure": true,
                "utls": {"enabled": true, "fingerprint": fp}
            });
            let mut c = tls_client(Box::pin(cli_raw), &cli_cfg, "example.com")
                .await
                .unwrap_or_else(|e| panic!("handshake failed for fp={fp}: {e}"));
            c.write_all(b"ping").await.unwrap();
            c.flush().await.unwrap();
            let mut resp = [0u8; 4];
            c.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong");
            drop(c);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn utls_sigalgs_verifier_enforces_cert_verification() {
        use serde_json::json;
        let signed = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        let cert_pem = signed.cert.pem();
        let key_pem = signed.key_pair.serialize_pem();
        let srv_cfg = json!({
            "enabled": true,
            "server_name": "example.com",
            "certificate": cert_pem,
            "key": key_pem,
        });

        // Untrusted self-signed cert with insecure=false + uTLS must fail verification.
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let srv_cfg1 = srv_cfg.clone();
        let server1 = tokio::spawn(async move {
            let _ = tls_server(Box::pin(srv_raw), &srv_cfg1).await;
        });
        let untrusted_cfg = json!({
            "enabled": true,
            "server_name": "example.com",
            "utls": {"enabled": true, "fingerprint": "chrome"}
        });
        assert!(
            tls_client(Box::pin(cli_raw), &untrusted_cfg, "example.com")
                .await
                .is_err(),
            "SigAlgsVerifier must not bypass certificate verification"
        );
        let _ = server1.await;

        // Same cert trusted via custom CA succeeds with uTLS enabled.
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let server2 = tokio::spawn(async move {
            let mut s = tls_server(Box::pin(srv_raw), &srv_cfg).await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").await.unwrap();
            s.flush().await.unwrap();
        });
        let trusted_cfg = json!({
            "enabled": true,
            "server_name": "example.com",
            "certificate": cert_pem,
            "utls": {"enabled": true, "fingerprint": "firefox"}
        });
        let ch = parse_plain_clienthello(&trusted_cfg);
        assert_eq!(
            ch.signature_algorithms,
            vec![0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807]
        );
        let mut c = tls_client(Box::pin(cli_raw), &trusted_cfg, "example.com")
            .await
            .unwrap();
        c.write_all(b"ping").await.unwrap();
        c.flush().await.unwrap();
        let mut resp = [0u8; 4];
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        drop(c);
        server2.await.unwrap();
    }
}
