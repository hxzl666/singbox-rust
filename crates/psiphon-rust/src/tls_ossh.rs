/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire format, and state machine semantics are derived from
 * Psiphon Inc.'s `psiphon-tunnel-core` (commit 515c9365b86dda204e0759e870f2ba6690e043f4),
 * which is licensed under the GNU General Public License v3.0 or later.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! TLS-OSSH transport.
//!
//! TLS-OSSH wraps the OSSH byte stream in a TLS 1.3 connection to the server's
//! `tlsOSSHPort` (or `meekServerPort` when no dedicated TLS-OSSH port is
//! present). Certificate verification is intentionally disabled: upstream sets
//! `SkipVerify=true` because authentication is provided by the OSSH host-key
//! pin plus the TLS passthrough proof in the ClientHello random field.
//!
//! The passthrough proof is a 32-byte value placed in the TLS ClientHello
//! `random` field:
//!
//! ```text
//! message        = nonce[16] || HMAC-SHA256(passthrough_key, nonce)[..16]
//! passthrough_key = HKDF-SHA256(
//!     secret = ASCII(meekObfuscatedKey),
//!     salt   = "passthrough-obfuscation-key"
//!              [ || LE-u64(rounded_period) when use_time_factor ],
//!     info   = "",
//!     len    = 32,
//! )
//! rounded_period = (unix_now + 600) / 1200   (20-minute period)
//! ```
//!
//! This matches `obfuscator.MakeTLSPassthroughMessage` /
//! `VerifyTLSPassthroughMessage` in upstream `psiphon/common/obfuscator/passthrough.go`.
//!
//! Upstream passes `useTimeFactor = !LegacyPassthrough` for unfronted meek
//! HTTPS (`meekConn.go`), so an unsuffixed or `-PASSTHROUGH-v2` server entry
//! uses the 20-minute time factor, while a legacy `-PASSTHROUGH` server entry
//! derives the key from `"passthrough-obfuscation-key"` alone (no time
//! factor). TLS-OSSH always uses the time factor (`tlsTunnelConn.go` and the
//! TLS-OSSH tunnel server both pass `true`).
//!
//! # SNI
//!
//! The SNI sent in the ClientHello defaults to `TlsOsshDialer::DEFAULT_SNI`
//! (`"www.example.com"`). Upstream normally receives a transformed SNI from
//! tactics; tactics-driven SNI selection is not implemented here. Callers that
//! need upstream's "SNI omitted, server name is the IP" behaviour (the default
//! for untransformed unfronted meek HTTPS) use [`tls_connect_with_options`]
//! with `sni = None`; rustls omits the SNI extension for `ServerName::IpAddress`.
//!
//! # rustls ClientHello random injection (fragile coupling)
//!
//! rustls 0.23.49 does not expose an API to set the ClientHello random. We
//! instead supply a custom [`SecureRandom`] in a cloned `CryptoProvider`.
//! In rustls **0.23.49** `src/client/hs.rs` (`ClientHelloInput::new`) the fill
//! order for a fresh TLS 1.3 handshake is:
//!
//! 1. `SessionId::random` -> [`SecureRandom::fill`] with len 32
//! 2. `random_u16`        -> [`SecureRandom::fill`] with len 2
//! 3. `Random::new`       -> [`SecureRandom::fill`] with len 32  (ClientHello random)
//!
//! [`PassthroughRandom`] therefore injects the passthrough message only if the
//! exact sequence of fill lengths `[32, 2, 32]` is observed. Any mismatch
//! permanently falls back to real random bytes for that connection rather than
//! writing the proof into an unknown position. This must be re-verified when
//! upgrading rustls.

use crate::config::Protocol;
use crate::instance::{BoxStream, TcpDialFuture, TcpDialer};
use crate::server_entry::ServerEntry;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256 as HkdfSha256;
use sha2_10::Sha256 as HmacSha256Impl;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use tokio_rustls::rustls::crypto::{GetRandomFailed, SecureRandom};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
};
use tokio_rustls::TlsConnector;

/// TLS passthrough message length (32 bytes, placed in ClientHello random).
pub const TLS_PASSTHROUGH_MESSAGE_SIZE: usize = 32;
/// Nonce prefix length in the passthrough message.
pub const TLS_PASSTHROUGH_NONCE_SIZE: usize = 16;
/// Passthrough time period in seconds (20 minutes).
pub const TLS_PASSTHROUGH_TIME_PERIOD_SECONDS: i64 = 20 * 60;

fn rounded_period(unix_now: i64, period_shift: i64) -> i64 {
    let half_period = TLS_PASSTHROUGH_TIME_PERIOD_SECONDS / 2;
    (unix_now
        + half_period
        + TLS_PASSTHROUGH_TIME_PERIOD_SECONDS * period_shift)
        / TLS_PASSTHROUGH_TIME_PERIOD_SECONDS
}

fn derive_passthrough_key(
    obfuscated_key: &str,
    use_time_factor: bool,
    rounded_period: i64,
) -> [u8; 32] {
    let mut salt = Vec::with_capacity(b"passthrough-obfuscation-key".len() + 8);
    salt.extend_from_slice(b"passthrough-obfuscation-key");
    if use_time_factor {
        salt.extend_from_slice(&(rounded_period as u64).to_le_bytes());
    }

    let hk = Hkdf::<HkdfSha256>::new(Some(&salt), obfuscated_key.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(&[], &mut key)
        .expect("32 bytes is always a valid HKDF-SHA256 output length");
    key
}

fn passthrough_mac(key: &[u8; 32], nonce: &[u8]) -> [u8; 16] {
    let mut mac = Hmac::<HmacSha256Impl>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(nonce);
    let output = mac.finalize().into_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&output[..16]);
    tag
}

fn ct_eq_16(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 16 || b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Generate a passthrough message for `obfuscated_key` at `unix_now`.
///
/// `use_time_factor` mirrors upstream `MakeTLSPassthroughMessage(useTimeFactor,
/// obfuscatedKey)`: `true` includes the rounded 20-minute period in the HKDF
/// salt; `false` is the legacy `-PASSTHROUGH` derivation with no time factor.
/// `unix_now` is passed explicitly so callers/tests can control the period.
/// The 16-byte nonce is sourced from the OS CSPRNG.
pub fn make_passthrough_message(
    obfuscated_key: &str,
    use_time_factor: bool,
    unix_now: i64,
) -> [u8; TLS_PASSTHROUGH_MESSAGE_SIZE] {
    let period = if use_time_factor {
        rounded_period(unix_now, 0)
    } else {
        0
    };
    let key = derive_passthrough_key(obfuscated_key, use_time_factor, period);

    let mut nonce = [0u8; TLS_PASSTHROUGH_NONCE_SIZE];
    getrandom::fill(&mut nonce).expect("OS CSPRNG unavailable");
    let tag = passthrough_mac(&key, &nonce);

    let mut message = [0u8; TLS_PASSTHROUGH_MESSAGE_SIZE];
    message[..TLS_PASSTHROUGH_NONCE_SIZE].copy_from_slice(&nonce);
    message[TLS_PASSTHROUGH_NONCE_SIZE..].copy_from_slice(&tag);
    message
}

/// Verify a passthrough message against `obfuscated_key`.
///
/// When `use_time_factor` is true, the current, previous, and next 20-minute
/// periods are checked (matching upstream's three-period window); the
/// comparison is constant-time over the 16-byte MAC and all three periods are
/// always evaluated. When false, only the legacy time-factor-free key is
/// checked (upstream `VerifyTLSPassthroughMessage(false, ...)`).
pub fn verify_passthrough_message(
    obfuscated_key: &str,
    msg: &[u8],
    use_time_factor: bool,
    unix_now: i64,
) -> bool {
    if msg.len() != TLS_PASSTHROUGH_MESSAGE_SIZE {
        return false;
    }
    let nonce = &msg[..TLS_PASSTHROUGH_NONCE_SIZE];
    let expected_tag = &msg[TLS_PASSTHROUGH_NONCE_SIZE..TLS_PASSTHROUGH_MESSAGE_SIZE];

    if !use_time_factor {
        let key = derive_passthrough_key(obfuscated_key, false, 0);
        let tag = passthrough_mac(&key, nonce);
        return ct_eq_16(expected_tag, &tag);
    }

    let mut matched = false;
    for period_shift in [-1i64, 0, 1] {
        let key = derive_passthrough_key(
            obfuscated_key,
            true,
            rounded_period(unix_now, period_shift),
        );
        let tag = passthrough_mac(&key, nonce);
        if ct_eq_16(expected_tag, &tag) {
            matched = true;
        }
    }
    matched
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FillAction {
    Random,
    Inject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FillStage {
    ExpectSessionId32,
    ExpectRandomU16,
    ExpectClientHelloRandom32,
    Done,
    Fallback,
}

/// Per-connection secure random source that injects a passthrough message into
/// the ClientHello random when rustls 0.23.49 performs the exact fill sequence
/// `[32, 2, 32]`, and otherwise falls back to real randomness.
///
/// `rustls::CryptoProvider::secure_random` requires `&'static dyn SecureRandom`,
/// so callers `Box::leak` one of these per connection. The leaked allocation is
/// small (a 32-byte message plus a small mutex/state enum, on the order of
/// ~100 bytes per connection).
pub struct PassthroughRandom {
    message: [u8; TLS_PASSTHROUGH_MESSAGE_SIZE],
    stage: Mutex<FillStage>,
}

impl PassthroughRandom {
    fn new(message: [u8; TLS_PASSTHROUGH_MESSAGE_SIZE]) -> Self {
        Self {
            message,
            stage: Mutex::new(FillStage::ExpectSessionId32),
        }
    }

    fn into_static(self) -> &'static Self {
        Box::leak(Box::new(self))
    }

    fn step(&self, len: usize) -> FillAction {
        let mut stage = self.stage.lock().unwrap_or_else(|e| e.into_inner());
        match *stage {
            FillStage::ExpectSessionId32 if len == 32 => {
                *stage = FillStage::ExpectRandomU16;
                FillAction::Random
            }
            FillStage::ExpectRandomU16 if len == 2 => {
                *stage = FillStage::ExpectClientHelloRandom32;
                FillAction::Random
            }
            FillStage::ExpectClientHelloRandom32 if len == 32 => {
                *stage = FillStage::Done;
                FillAction::Inject
            }
            _ => {
                *stage = FillStage::Fallback;
                FillAction::Random
            }
        }
    }
}

impl fmt::Debug for PassthroughRandom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PassthroughRandom")
    }
}

impl SecureRandom for PassthroughRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        match self.step(buf.len()) {
            FillAction::Inject => {
                debug_assert_eq!(buf.len(), TLS_PASSTHROUGH_MESSAGE_SIZE);
                buf.copy_from_slice(&self.message);
                Ok(())
            }
            FillAction::Random => getrandom::fill(buf).map_err(|_| GetRandomFailed),
        }
    }
}

/// Dangerous certificate verifier that accepts every server certificate and
/// handshake signature.
///
/// This mirrors upstream's `SkipVerify=true` for TLS-OSSH. Real authentication
/// comes from pinning the server's SSH host key in the ServerEntry and from the
/// passthrough message proving knowledge of `meekObfuscatedKey`.
#[derive(Debug)]
struct AcceptAnyServerCert;

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, RustlsError> {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_client_config(
    message: [u8; TLS_PASSTHROUGH_MESSAGE_SIZE],
    alpn_protocols: &[String],
) -> io::Result<ClientConfig> {
    let random: &'static PassthroughRandom = PassthroughRandom::new(message).into_static();
    #[allow(deprecated)]
    let mut provider = tokio_rustls::rustls::crypto::ring::default_provider();
    provider.secure_random = random;

    #[allow(deprecated)]
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS config: {e}")))?;

    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    Ok(config)
}

async fn tls_connect_with_server_name(
    stream: TcpStream,
    server_name: ServerName<'static>,
    message: [u8; TLS_PASSTHROUGH_MESSAGE_SIZE],
    alpn_protocols: &[String],
) -> io::Result<TlsStream<TcpStream>> {
    let config = build_client_config(message, alpn_protocols)?;
    let connector = TlsConnector::from(Arc::new(config));
    connector.connect(server_name, stream).await.map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TLS handshake failed: {e}"),
        )
    })
}

pub(crate) async fn tls_connect_with_message(
    stream: TcpStream,
    sni: &str,
    message: [u8; TLS_PASSTHROUGH_MESSAGE_SIZE],
) -> io::Result<TlsStream<TcpStream>> {
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {e}")))?;
    tls_connect_with_server_name(stream, server_name, message, &[]).await
}

/// Connect with optional SNI and explicit ALPN protocols.
///
/// `sni == None` uses `server_ip` as the `ServerName` (`ServerName::IpAddress`),
/// for which rustls omits the SNI extension. This matches upstream's default
/// behaviour for untransformed unfronted meek HTTPS: SNI is omitted when the
/// selected server name is the server IP address.
pub(crate) async fn tls_connect_with_options(
    stream: TcpStream,
    sni: Option<&str>,
    server_ip: IpAddr,
    message: [u8; TLS_PASSTHROUGH_MESSAGE_SIZE],
    alpn_protocols: &[String],
) -> io::Result<TlsStream<TcpStream>> {
    let server_name = match sni.filter(|s| !s.is_empty()) {
        Some(name) => ServerName::try_from(name.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {e}")))?,
        None => ServerName::IpAddress(server_ip.into()),
    };
    tls_connect_with_server_name(stream, server_name, message, alpn_protocols).await
}

/// TLS-OSSH dialer implementing [`TcpDialer`] for injection into an
/// [`crate::instance::Instance`].
///
/// `dial_tcp` ignores the destination address supplied by the instance and
/// dials `entry.ip_address` on `entry.dial_port(Protocol::TlsOssh)`. After the
/// TLS handshake the returned stream is the raw OSSH byte stream; the instance
/// layer applies `ObfuscatedSshStream` on top.
pub struct TlsOsshDialer {
    pub entry: Arc<ServerEntry>,
    pub sni: Option<String>,
}

impl TlsOsshDialer {
    /// Default SNI used when none is configured. Upstream uses a tactics-provided
    /// transformed SNI; tactics support is not implemented here.
    pub const DEFAULT_SNI: &'static str = "www.example.com";

    pub fn new(entry: Arc<ServerEntry>, sni: Option<String>) -> Self {
        Self { entry, sni }
    }

    fn sni_name(&self) -> &str {
        self.sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(Self::DEFAULT_SNI)
    }

    async fn dial_inner(&self) -> io::Result<BoxStream> {
        let port = self
            .entry
            .dial_port(Protocol::TlsOssh)
            .filter(|p| *p != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "server entry has no TLS-OSSH dial port",
                )
            })?;
        let obfuscated_key = self
            .entry
            .meek_obfuscated_key
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "server entry has no meekObfuscatedKey",
                )
            })?;

        let addr = SocketAddr::new(self.entry.ip_address, port);
        // TLS-OSSH always uses v2 passthrough (time factor), matching
        // upstream `tlsTunnelConn.go` / `server/tlsTunnel.go`.
        let message = make_passthrough_message(obfuscated_key, true, unix_now());
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        let tls = tls_connect_with_message(stream, self.sni_name(), message).await?;
        Ok(Box::new(tls) as BoxStream)
    }
}

impl TcpDialer for TlsOsshDialer {
    fn dial_tcp<'a>(&'a self, _dst: SocketAddr) -> TcpDialFuture<'a> {
        Box::pin(async move { self.dial_inner().await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    const TEST_KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn passthrough_message_verifies_in_same_period() {
        let now = 1200 * 100;
        let msg = make_passthrough_message(TEST_KEY, true, now);
        assert!(verify_passthrough_message(TEST_KEY, &msg, true, now));
    }

    #[test]
    fn passthrough_message_rejected_with_wrong_key() {
        let now = 1200 * 100;
        let msg = make_passthrough_message(TEST_KEY, true, now);
        let other = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
        assert!(!verify_passthrough_message(other, &msg, true, now));
        let legacy = make_passthrough_message(TEST_KEY, false, now);
        assert!(!verify_passthrough_message(other, &legacy, false, now));
    }

    #[test]
    fn passthrough_message_valid_across_adjacent_periods() {
        let now = 1200 * 100;
        let msg = make_passthrough_message(TEST_KEY, true, now);
        assert!(verify_passthrough_message(
            TEST_KEY,
            &msg,
            true,
            now + TLS_PASSTHROUGH_TIME_PERIOD_SECONDS
        ));
        assert!(verify_passthrough_message(
            TEST_KEY,
            &msg,
            true,
            now - TLS_PASSTHROUGH_TIME_PERIOD_SECONDS
        ));
    }

    #[test]
    fn passthrough_message_invalid_two_periods_away() {
        let now = 1200 * 100;
        let msg = make_passthrough_message(TEST_KEY, true, now);
        assert!(!verify_passthrough_message(
            TEST_KEY,
            &msg,
            true,
            now + 2 * TLS_PASSTHROUGH_TIME_PERIOD_SECONDS
        ));
        assert!(!verify_passthrough_message(
            TEST_KEY,
            &msg,
            true,
            now - 2 * TLS_PASSTHROUGH_TIME_PERIOD_SECONDS
        ));
    }

    #[test]
    fn legacy_passthrough_message_has_no_time_factor() {
        let now = 1200 * 100;
        let msg = make_passthrough_message(TEST_KEY, false, now);
        // Valid at the generation time and arbitrarily far in the future or
        // past, since the legacy key derivation ignores the time period.
        assert!(verify_passthrough_message(TEST_KEY, &msg, false, now));
        assert!(verify_passthrough_message(
            TEST_KEY,
            &msg,
            false,
            now + 10 * TLS_PASSTHROUGH_TIME_PERIOD_SECONDS
        ));
        assert!(verify_passthrough_message(
            TEST_KEY,
            &msg,
            false,
            now - 10 * TLS_PASSTHROUGH_TIME_PERIOD_SECONDS
        ));
    }

    #[test]
    fn passthrough_message_modes_reject_each_other() {
        let now = 1200 * 100;
        let v2 = make_passthrough_message(TEST_KEY, true, now);
        let legacy = make_passthrough_message(TEST_KEY, false, now);
        // -PASSTHROUGH-v2/unsuffixed and legacy -PASSTHROUGH derive different
        // HKDF salts and must not cross-verify.
        assert!(!verify_passthrough_message(TEST_KEY, &v2, false, now));
        assert!(!verify_passthrough_message(TEST_KEY, &legacy, true, now));
    }

    #[test]
    fn passthrough_key_derivation_matches_independent_vector() {
        // Expected HMAC tag computed independently with Python (hashlib HKDF +
        // hmac) for nonce 000102...0f.
        let nonce = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let key = derive_passthrough_key(TEST_KEY, false, 0);
        let tag = passthrough_mac(&key, &nonce);
        assert_eq!(hex::encode(tag), "01820d8cac637a35eed80cf9bc95e448");
        let key_v2 = derive_passthrough_key(TEST_KEY, true, rounded_period(1200 * 100, 0));
        let tag_v2 = passthrough_mac(&key_v2, &nonce);
        assert_eq!(hex::encode(tag_v2), "3cb98bbdbeb3f1775297eed72b793627");
    }

    #[test]
    fn passthrough_random_injects_only_on_exact_fill_sequence() {
        let message = [0x5au8; 32];

        let rng = PassthroughRandom::new(message);
        let mut session_id = [0u8; 32];
        rng.fill(&mut session_id).unwrap();
        let mut u16_buf = [0u8; 2];
        rng.fill(&mut u16_buf).unwrap();
        let mut hello_random = [0u8; 32];
        rng.fill(&mut hello_random).unwrap();
        assert_eq!(hello_random, message);
        let mut later = [0u8; 32];
        rng.fill(&mut later).unwrap();
        assert_ne!(later, message);

        // Unexpected first fill length disables injection for the connection.
        let rng = PassthroughRandom::new(message);
        let mut wrong = [0u8; 4];
        rng.fill(&mut wrong).unwrap();
        let mut u16_buf = [0u8; 2];
        rng.fill(&mut u16_buf).unwrap();
        let mut hello_random = [0u8; 32];
        rng.fill(&mut hello_random).unwrap();
        assert_ne!(hello_random, message);
    }

    fn client_hello_extension_payloads(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
        // record: 5-byte TLS record header + 4-byte handshake header +
        // 2-byte version + 32-byte random + session id + cipher suites +
        // compression methods + extensions.
        let mut pos = 5 + 4 + 2 + 32;
        let session_id_len = record[pos] as usize;
        pos += 1 + session_id_len;
        let cipher_suites_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
        pos += 2 + cipher_suites_len;
        let compression_len = record[pos] as usize;
        pos += 1 + compression_len;
        let extensions_len =
            u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
        pos += 2;
        let end = pos + extensions_len;
        let mut extensions = Vec::new();
        while pos + 4 <= end {
            let kind = u16::from_be_bytes([record[pos], record[pos + 1]]);
            let len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
            pos += 4;
            extensions.push((kind, record[pos..pos + len].to_vec()));
            pos += len;
        }
        extensions
    }

    #[tokio::test]
    async fn client_hello_options_control_sni_and_alpn() {
        let now = unix_now();
        for sni in [None, Some("sni.example.test")] {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let capture = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut record_header = [0u8; 5];
                sock.read_exact(&mut record_header).await.unwrap();
                let record_len =
                    u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
                let mut record_body = vec![0u8; record_len];
                sock.read_exact(&mut record_body).await.unwrap();
                drop(sock);
                (record_header, record_body)
            });

            let message = make_passthrough_message(TEST_KEY, true, now);
            let stream = TcpStream::connect(addr).await.unwrap();
            let result = tls_connect_with_options(
                stream,
                sni,
                "127.0.0.1".parse().unwrap(),
                message,
                &["http/1.1".to_string()],
            )
            .await;
            assert!(result.is_err(), "server closed without ServerHello");
            let (record_header, record_body) = capture.await.unwrap();
            let mut full = Vec::with_capacity(5 + record_body.len());
            full.extend_from_slice(&record_header);
            full.extend_from_slice(&record_body);
            let extensions = client_hello_extension_payloads(&full);
            let server_name = extensions.iter().find(|(kind, _)| *kind == 0x0000);
            match sni {
                None => assert!(
                    server_name.is_none(),
                    "IP ServerName must omit the SNI extension"
                ),
                Some(name) => {
                    let payload = server_name
                        .map(|(_, payload)| payload.as_slice())
                        .expect("expected SNI extension");
                    assert!(
                        payload.windows(name.len()).any(|w| w == name.as_bytes()),
                        "SNI extension must carry {name}"
                    );
                }
            }
            let alpn = extensions
                .iter()
                .find(|(kind, _)| *kind == 0x0010)
                .map(|(_, payload)| payload.as_slice())
                .expect("expected ALPN extension");
            assert!(
                alpn.windows(b"http/1.1".len())
                    .any(|w| w == b"http/1.1"),
                "ALPN must offer http/1.1"
            );
        }
    }

    #[tokio::test]
    async fn client_hello_random_is_passthrough_message() {
        let now = unix_now();
        let message = make_passthrough_message(TEST_KEY, true, now);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let capture = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut record_header = [0u8; 5];
            sock.read_exact(&mut record_header).await.unwrap();
            assert_eq!(record_header[0], 0x16, "expected TLS handshake record");
            let record_len = u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
            let mut record_body = vec![0u8; record_len];
            sock.read_exact(&mut record_body).await.unwrap();
            // Close without replying so the client handshake fails promptly.
            drop(sock);
            (record_header, record_body)
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let result =
            tls_connect_with_message(stream, TlsOsshDialer::DEFAULT_SNI, message).await;
        assert!(result.is_err(), "server closed without ServerHello");

        let (record_header, record_body) = capture.await.unwrap();
        let mut full = Vec::with_capacity(5 + record_body.len());
        full.extend_from_slice(&record_header);
        full.extend_from_slice(&record_body);
        assert!(full.len() >= 43, "ClientHello too short");
        // 5-byte TLS record header + 4-byte handshake header + 2-byte version.
        let random: [u8; 32] = full[11..43].try_into().unwrap();
        assert_eq!(random, message, "ClientHello random must carry passthrough");
        assert!(verify_passthrough_message(TEST_KEY, &random, true, now));
    }
}
