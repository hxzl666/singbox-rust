//! Pure-Rust RFC 9180 Base-Mode HPKE + TLS ECH (Encrypted Client Hello) helpers.
//!
//! Supported HPKE suites for `rustls::crypto::hpke::Hpke`:
//! - KEM: `DHKEM(X25519, HKDF-SHA256)` (`0x0020`)
//! - KDF: `HKDF-SHA256` (`0x0001`)
//! - AEAD:
//!   - `AES-128-GCM` (`0x0001`)
//!   - `AES-256-GCM` (`0x0002`)
//!   - `ChaCha20Poly1305` (`0x0003`)
//!
//! Client-side `tls.ech` (`enabled` + `config` / `config_path` PEM `"ECH CONFIGS"`)
//! is wired into rustls via `ClientConfig::builder_with_provider(...).with_ech(...)`.
//! Unimplemented upstream ECH features fail loudly:
//! - DNS HTTPS-RR ECH config fetch (enabled without `config`/`config_path`, or `query_server_name`)
//! - Server-side ECH decryption (`ech.enabled=true` and/or `key`/`key_path` on inbounds)
//! - Deprecated bools `pq_signature_schemes_enabled=true` / `dynamic_record_sizing_disabled=true`
//! - Combinations with `utls.enabled`, `reality.enabled`, `disable_sni=true`, or `max_version < 1.3`.

use crate::core::s_strict;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::client::{EchConfig, EchMode};
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use rustls::pki_types::EchConfigListBytes;
use rustls::{ClientConfig, ConfigBuilder, Error as RustlsError, OtherError, WantsVerifier};
use serde_json::Value;
use sha2::Sha256;
use std::fmt::{self, Debug, Display, Formatter};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Arc;

const X25519_LEN: usize = 32;
const HKDF_SHA256_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const MAX_SEQ: u128 = (1u128 << (NONCE_LEN * 8)) - 1;
const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];

#[derive(Debug)]
struct HpkeError(String);

impl Display for HpkeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HpkeError {}

fn hpke_err(msg: impl Into<String>) -> RustlsError {
    RustlsError::Other(OtherError(Arc::new(HpkeError(msg.into()))))
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

struct ZeroizingArray<const N: usize>([u8; N]);

impl<const N: usize> Drop for ZeroizingArray<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct ZeroizingKey(Vec<u8>);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AeadAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadAlg {
    const fn id(self) -> HpkeAead {
        match self {
            Self::Aes128Gcm => HpkeAead::AES_128_GCM,
            Self::Aes256Gcm => HpkeAead::AES_256_GCM,
            Self::ChaCha20Poly1305 => HpkeAead::CHACHA20_POLY_1305,
        }
    }

    const fn id_be(self) -> [u8; 2] {
        match self {
            Self::Aes128Gcm => [0x00, 0x01],
            Self::Aes256Gcm => [0x00, 0x02],
            Self::ChaCha20Poly1305 => [0x00, 0x03],
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    const fn hpke_suite_id(self) -> [u8; 10] {
        let [hi, lo] = self.id_be();
        [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, hi, lo]
    }

    fn seal(
        self,
        key: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RustlsError> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Self::Aes128Gcm => {
                let cipher = Aes128Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("hpke: invalid AES-128-GCM key length"))?;
                cipher
                    .encrypt(nonce.into(), payload)
                    .map_err(|_| hpke_err("hpke: AES-128-GCM seal failed"))
            }
            Self::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("hpke: invalid AES-256-GCM key length"))?;
                cipher
                    .encrypt(nonce.into(), payload)
                    .map_err(|_| hpke_err("hpke: AES-256-GCM seal failed"))
            }
            Self::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| hpke_err("hpke: invalid ChaCha20Poly1305 key length"))?;
                cipher
                    .encrypt(nonce.into(), payload)
                    .map_err(|_| hpke_err("hpke: ChaCha20Poly1305 seal failed"))
            }
        }
    }

    fn open(
        self,
        key: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RustlsError> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self {
            Self::Aes128Gcm => {
                let cipher = Aes128Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("hpke: invalid AES-128-GCM key length"))?;
                cipher
                    .decrypt(nonce.into(), payload)
                    .map_err(|_| hpke_err("hpke: AES-128-GCM open failed"))
            }
            Self::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("hpke: invalid AES-256-GCM key length"))?;
                cipher
                    .decrypt(nonce.into(), payload)
                    .map_err(|_| hpke_err("hpke: AES-256-GCM open failed"))
            }
            Self::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| hpke_err("hpke: invalid ChaCha20Poly1305 key length"))?;
                cipher
                    .decrypt(nonce.into(), payload)
                    .map_err(|_| hpke_err("hpke: ChaCha20Poly1305 open failed"))
            }
        }
    }
}

/// Pure-Rust RFC 9180 Base-Mode HPKE suite for `DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256`.
pub struct X25519Hpke {
    aead: AeadAlg,
}

impl X25519Hpke {
    const fn hpke_suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: self.aead.id(),
            },
        }
    }

    fn key_schedule(
        &self,
        shared_secret: &ZeroizingArray<HKDF_SHA256_LEN>,
        info: &[u8],
    ) -> Result<KeySchedule, RustlsError> {
        let suite_id = self.aead.hpke_suite_id();

        // RFC 9180 §5.1 (Base mode: mode=0x00, psk="", psk_id="")
        let (psk_id_hash, _) = labeled_extract(&suite_id, None, b"psk_id_hash", &[]);
        let (info_hash, _) = labeled_extract(&suite_id, None, b"info_hash", info);

        let mut ks_context = Vec::with_capacity(1 + HKDF_SHA256_LEN * 2);
        ks_context.push(0x00); // mode_base
        ks_context.extend_from_slice(&psk_id_hash);
        ks_context.extend_from_slice(&info_hash);

        let (_, secret_hkdf) = labeled_extract(&suite_id, Some(&shared_secret.0), b"secret", &[]);

        let mut key_buf = vec![0u8; self.aead.key_len()];
        labeled_expand(&suite_id, &secret_hkdf, b"key", &ks_context, &mut key_buf)?;

        let mut base_nonce = [0u8; NONCE_LEN];
        labeled_expand(
            &suite_id,
            &secret_hkdf,
            b"base_nonce",
            &ks_context,
            &mut base_nonce,
        )?;

        Ok(KeySchedule {
            aead: self.aead,
            key: ZeroizingKey(key_buf),
            base_nonce: ZeroizingArray(base_nonce),
            seq: 0,
        })
    }

    #[cfg(test)]
    fn setup_sealer_deterministic(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
        sk_e: &[u8; X25519_LEN],
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), RustlsError> {
        let (shared_secret, enc) = dhkem_encap_with_sk(pub_key, sk_e)?;
        let ks = self.key_schedule(&shared_secret, info)?;
        Ok((enc, Box::new(X25519Sealer { ks })))
    }
}

impl Debug for X25519Hpke {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.hpke_suite().fmt(f)
    }
}

pub static DHKEM_X25519_HKDF_SHA256_AES_128: &X25519Hpke = &X25519Hpke {
    aead: AeadAlg::Aes128Gcm,
};
pub static DHKEM_X25519_HKDF_SHA256_AES_256: &X25519Hpke = &X25519Hpke {
    aead: AeadAlg::Aes256Gcm,
};
pub static DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305: &X25519Hpke = &X25519Hpke {
    aead: AeadAlg::ChaCha20Poly1305,
};

/// All pure-Rust HPKE suites supported for TLS ECH.
pub static HPKE_SUITES: &[&'static dyn Hpke] = &[
    DHKEM_X25519_HKDF_SHA256_AES_128,
    DHKEM_X25519_HKDF_SHA256_AES_256,
    DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
];

fn labeled_extract(
    suite_id: &[u8],
    salt: Option<&[u8]>,
    label: &[u8],
    ikm: &[u8],
) -> ([u8; HKDF_SHA256_LEN], Hkdf<Sha256>) {
    let mut labeled_ikm = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    let (prk_ga, hk) = Hkdf::<Sha256>::extract(salt, &labeled_ikm);
    zeroize_bytes(&mut labeled_ikm);
    let mut prk = [0u8; HKDF_SHA256_LEN];
    prk.copy_from_slice(&prk_ga);
    (prk, hk)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &Hkdf<Sha256>,
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), RustlsError> {
    let l = u16::try_from(out.len()).map_err(|_| hpke_err("hpke: expand length exceeds u16"))?;
    let l_be = l.to_be_bytes();
    prk.expand_multi_info(&[&l_be, b"HPKE-v1", suite_id, label, info], out)
        .map_err(|_| hpke_err("hpke: HKDF-Expand failed"))
}

fn x25519_dh_checked(
    sk: &[u8; X25519_LEN],
    pk: &[u8; X25519_LEN],
) -> Result<ZeroizingArray<X25519_LEN>, RustlsError> {
    let dh = x25519_dalek::x25519(*sk, *pk);
    // Reject all-zero shared secret (low-order curve points, RFC 7748 §6.1 / RFC 9180 §7.1.4).
    let acc = dh.iter().fold(0u8, |a, &b| a | b);
    if acc == 0 {
        return Err(hpke_err(
            "hpke x25519: rejected low-order / all-zero shared secret",
        ));
    }
    Ok(ZeroizingArray(dh))
}

fn dhkem_extract_and_expand(
    dh: &ZeroizingArray<X25519_LEN>,
    kem_context: &[u8; X25519_LEN * 2],
) -> Result<ZeroizingArray<HKDF_SHA256_LEN>, RustlsError> {
    let (_, eae_prk) = labeled_extract(&KEM_SUITE_ID, None, b"eae_prk", &dh.0);
    let mut shared_secret = [0u8; HKDF_SHA256_LEN];
    labeled_expand(
        &KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        kem_context,
        &mut shared_secret,
    )?;
    Ok(ZeroizingArray(shared_secret))
}

fn dhkem_encap_with_sk(
    pub_key: &HpkePublicKey,
    sk_e: &[u8; X25519_LEN],
) -> Result<(ZeroizingArray<HKDF_SHA256_LEN>, EncapsulatedSecret), RustlsError> {
    let pk_r: [u8; X25519_LEN] = pub_key
        .0
        .as_slice()
        .try_into()
        .map_err(|_| hpke_err("hpke x25519: recipient public key must be 32 bytes"))?;
    let pk_e = x25519_dalek::x25519(*sk_e, x25519_dalek::X25519_BASEPOINT_BYTES);
    let dh = x25519_dh_checked(sk_e, &pk_r)?;

    let mut kem_context = [0u8; X25519_LEN * 2];
    kem_context[..X25519_LEN].copy_from_slice(&pk_e);
    kem_context[X25519_LEN..].copy_from_slice(&pk_r);

    let shared_secret = dhkem_extract_and_expand(&dh, &kem_context)?;
    Ok((shared_secret, EncapsulatedSecret(pk_e.to_vec())))
}

fn dhkem_encap(
    pub_key: &HpkePublicKey,
) -> Result<(ZeroizingArray<HKDF_SHA256_LEN>, EncapsulatedSecret), RustlsError> {
    let mut sk_e = ZeroizingArray([0u8; X25519_LEN]);
    OsRng.fill_bytes(&mut sk_e.0);
    dhkem_encap_with_sk(pub_key, &sk_e.0)
}

fn dhkem_decap(
    enc: &EncapsulatedSecret,
    secret_key: &HpkePrivateKey,
) -> Result<ZeroizingArray<HKDF_SHA256_LEN>, RustlsError> {
    let pk_e: [u8; X25519_LEN] = enc
        .0
        .as_slice()
        .try_into()
        .map_err(|_| hpke_err("hpke x25519: encapsulated secret must be 32 bytes"))?;
    let sk_r_bytes: [u8; X25519_LEN] = secret_key
        .secret_bytes()
        .try_into()
        .map_err(|_| hpke_err("hpke x25519: recipient private key must be 32 bytes"))?;
    let sk_r = ZeroizingArray(sk_r_bytes);
    let pk_rm = x25519_dalek::x25519(sk_r.0, x25519_dalek::X25519_BASEPOINT_BYTES);
    let dh = x25519_dh_checked(&sk_r.0, &pk_e)?;

    let mut kem_context = [0u8; X25519_LEN * 2];
    kem_context[..X25519_LEN].copy_from_slice(&pk_e);
    kem_context[X25519_LEN..].copy_from_slice(&pk_rm);

    dhkem_extract_and_expand(&dh, &kem_context)
}

struct KeySchedule {
    aead: AeadAlg,
    key: ZeroizingKey,
    base_nonce: ZeroizingArray<NONCE_LEN>,
    seq: u128,
}

impl KeySchedule {
    fn compute_nonce(&self) -> [u8; NONCE_LEN] {
        let seq_be = self.seq.to_be_bytes();
        let mut nonce = self.base_nonce.0;
        for (n, &s) in nonce.iter_mut().zip(&seq_be[16 - NONCE_LEN..]) {
            *n ^= s;
        }
        nonce
    }

    fn increment_seq(&mut self) -> Result<(), RustlsError> {
        if self.seq >= MAX_SEQ {
            return Err(hpke_err("hpke: message sequence limit reached"));
        }
        self.seq += 1;
        Ok(())
    }
}

struct X25519Sealer {
    ks: KeySchedule,
}

impl Debug for X25519Sealer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519Sealer")
            .field("aead", &self.ks.aead)
            .finish()
    }
}

impl HpkeSealer for X25519Sealer {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let nonce = self.ks.compute_nonce();
        self.ks.increment_seq()?;
        self.ks.aead.seal(&self.ks.key.0, &nonce, aad, plaintext)
    }
}

struct X25519Opener {
    ks: KeySchedule,
}

impl Debug for X25519Opener {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519Opener")
            .field("aead", &self.ks.aead)
            .finish()
    }
}

impl HpkeOpener for X25519Opener {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let nonce = self.ks.compute_nonce();
        // RFC 9180 §5.2: do not increment seq if Open fails.
        let pt = self.ks.aead.open(&self.ks.key.0, &nonce, aad, ciphertext)?;
        self.ks.increment_seq()?;
        Ok(pt)
    }
}

impl Hpke for X25519Hpke {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), RustlsError> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        Ok((enc, sealer.seal(aad, plaintext)?))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), RustlsError> {
        let (shared_secret, enc) = dhkem_encap(pub_key)?;
        let ks = self.key_schedule(&shared_secret, info)?;
        Ok((enc, Box::new(X25519Sealer { ks })))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, RustlsError> {
        self.setup_opener(enc, info, secret_key)?
            .open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, RustlsError> {
        let shared_secret = dhkem_decap(enc, secret_key)?;
        let ks = self.key_schedule(&shared_secret, info)?;
        Ok(Box::new(X25519Opener { ks }))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), RustlsError> {
        let mut sk = ZeroizingArray([0u8; X25519_LEN]);
        OsRng.fill_bytes(&mut sk.0);
        let pk = x25519_dalek::x25519(sk.0, x25519_dalek::X25519_BASEPOINT_BYTES);
        Ok((
            HpkePublicKey(pk.to_vec()),
            HpkePrivateKey::from(sk.0.to_vec()),
        ))
    }

    fn suite(&self) -> HpkeSuite {
        self.hpke_suite()
    }
}

// ============================================================================
// ECH Config PEM Parsing & Validation (shared across validate + all builders)
// ============================================================================

/// Strictly parse a PEM document containing **exactly one** `ECH CONFIGS` block.
/// Rejects malformed/unclosed PEM, non-whitespace outside blocks, wrong block
/// labels (e.g. `ECH KEYS` or `CERTIFICATE`), multiple blocks, bad base64, and
/// empty bodies.
pub(crate) fn parse_pem_ech_configs_strict(data: &str) -> Result<Vec<u8>> {
    let mut found: Option<Vec<u8>> = None;
    let mut label: Option<String> = None;
    let mut body = String::new();

    for line in data.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if label.is_some() {
                return Err(anyhow!("invalid ECH PEM: nested BEGIN without END"));
            }
            if !rest.ends_with("-----") {
                return Err(anyhow!("invalid ECH PEM: malformed BEGIN header"));
            }
            let lbl = rest[..rest.len() - 5].trim();
            if lbl.is_empty() {
                return Err(anyhow!("invalid ECH PEM: empty BEGIN label"));
            }
            label = Some(lbl.to_string());
            body.clear();
        } else if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if !rest.ends_with("-----") {
                return Err(anyhow!("invalid ECH PEM: malformed END footer"));
            }
            let end_label = rest[..rest.len() - 5].trim();
            let Some(begin_label) = label.take() else {
                return Err(anyhow!("invalid ECH PEM: END without matching BEGIN"));
            };
            if begin_label != end_label {
                return Err(anyhow!(
                    "invalid ECH PEM: BEGIN '{begin_label}' does not match END '{end_label}'"
                ));
            }
            if begin_label != "ECH CONFIGS" {
                return Err(anyhow!(
                    "invalid ECH PEM: unexpected block label '{begin_label}', expected 'ECH CONFIGS'"
                ));
            }
            if found.is_some() {
                return Err(anyhow!(
                    "invalid ECH PEM: multiple ECH CONFIGS blocks are not allowed"
                ));
            }
            let der = STANDARD
                .decode(body.as_bytes())
                .map_err(|e| anyhow!("invalid ECH PEM base64: {e}"))?;
            if der.is_empty() {
                return Err(anyhow!("invalid ECH PEM: empty ECH CONFIGS block"));
            }
            found = Some(der);
            body.clear();
        } else if label.is_some() {
            body.extend(trimmed.chars().filter(|c| !c.is_whitespace()));
        } else if !trimmed.is_empty() {
            return Err(anyhow!(
                "invalid ECH PEM: unexpected text outside PEM block"
            ));
        }
    }

    if let Some(open) = label {
        return Err(anyhow!("invalid ECH PEM: unclosed BEGIN '{open}' block"));
    }
    found.ok_or_else(|| anyhow!("invalid ECH PEM: no ECH CONFIGS block found"))
}

fn is_non_default_val(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u != 0
            } else if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(f) = n.as_f64() {
                f != 0.0
            } else {
                true
            }
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// Extract ECH PEM text from `ech.config_path` (takes precedence) or `ech.config`
/// (string or array of lines), matching `tls_util::pem_from_cfg`.
fn ech_pem_from_cfg(ech: &Value, ctx: &str) -> Result<Option<String>> {
    let path = s_strict(ech, "config_path", ctx)?.filter(|x| !x.is_empty());
    let inline = match ech.get("config") {
        None | Some(Value::Null) => None,
        Some(Value::String(x)) => (!x.is_empty()).then(|| x.clone()),
        Some(Value::Array(a)) => {
            let mut parts = Vec::with_capacity(a.len());
            for item in a {
                let part = item
                    .as_str()
                    .ok_or_else(|| anyhow!("{ctx}.config entries must be strings, got {item}"))?;
                parts.push(part);
            }
            let joined = parts.join("\n");
            (!joined.is_empty()).then_some(joined)
        }
        Some(other) => {
            return Err(anyhow!(
                "{ctx}.config must be a string or array of strings, got {other}"
            ));
        }
    };
    if let Some(p) = path {
        return Ok(Some(
            std::fs::read_to_string(p).map_err(|e| anyhow!("{ctx}.config_path '{p}': {e}"))?,
        ));
    }
    Ok(inline)
}

/// Validate `tls.ech` on a sing-box `tls` JSON object for either client
/// (`is_inbound == false`) or server (`is_inbound == true`) side, and return
/// the parsed `rustls::client::EchConfig` when client ECH is enabled.
///
/// Shared by `validate::validate_tls` and every TLS/QUIC builder so config
/// validation and runtime dialing never drift.
pub(crate) fn validate_and_parse_ech(
    tls_cfg: &Value,
    ctx: &str,
    is_inbound: bool,
) -> Result<Option<EchConfig>> {
    if tls_cfg.is_null() {
        return Ok(None);
    }
    let Some(tls_obj) = tls_cfg.as_object() else {
        return Err(anyhow!("{ctx} must be a JSON object"));
    };
    let Some(ech) = tls_obj.get("ech").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let Some(eobj) = ech.as_object() else {
        return Err(anyhow!("{ctx}.ech must be a JSON object, got {ech}"));
    };

    let ectx = format!("{ctx}.ech");
    for (ek, ev) in eobj {
        if !crate::validate::TLS_ECH_KEYS.contains(&ek.as_str()) {
            return Err(anyhow!("{ectx}: unknown field '{ek}'"));
        }
        if let Some(ty) = crate::validate::ech_field_type(ek) {
            crate::validate::check_field_type(&ectx, ek, ev, ty)?;
        }
    }

    let enabled = eobj.get("enabled") == Some(&Value::Bool(true));
    let has = |k: &str| eobj.get(k).is_some_and(is_non_default_val);

    if is_inbound {
        if enabled {
            if has("config") || has("config_path") || has("query_server_name") {
                return Err(anyhow!(
                    "{ectx}: config/config_path/query_server_name are client-only and not supported on inbound/server TLS"
                ));
            }
            return Err(anyhow!(
                "{ectx}: server-side ECH is not implemented (rustls server has no ECH decryption)"
            ));
        }
        if has("key") || has("key_path") {
            return Err(anyhow!(
                "{ectx}: server-side ECH key/key_path is not implemented (rustls server has no ECH decryption)"
            ));
        }
        return Ok(None);
    }

    // Client (outbound): when enabled is absent or false, upstream ignores other ech fields
    // (unknown keys and wrong types were already rejected above).
    if !enabled {
        return Ok(None);
    }

    if has("key") || has("key_path") {
        return Err(anyhow!(
            "{ectx}: key/key_path are server-only and not supported on outbound/client TLS"
        ));
    }
    if eobj.get("pq_signature_schemes_enabled") == Some(&Value::Bool(true)) {
        return Err(anyhow!(
            "{ectx}.pq_signature_schemes_enabled is deprecated and not implemented"
        ));
    }
    if eobj.get("dynamic_record_sizing_disabled") == Some(&Value::Bool(true)) {
        return Err(anyhow!(
            "{ectx}.dynamic_record_sizing_disabled is deprecated and not implemented"
        ));
    }

    // Incompatible sibling TLS options when ECH is enabled.
    if tls_obj
        .get("utls")
        .and_then(|u| u.as_object())
        .and_then(|u| u.get("enabled"))
        == Some(&Value::Bool(true))
    {
        return Err(anyhow!("{ctx}: tls.ech cannot be combined with tls.utls"));
    }
    if tls_obj
        .get("reality")
        .and_then(|r| r.as_object())
        .and_then(|r| r.get("enabled"))
        == Some(&Value::Bool(true))
    {
        return Err(anyhow!(
            "{ctx}: tls.ech cannot be combined with tls.reality"
        ));
    }
    if tls_obj.get("disable_sni") == Some(&Value::Bool(true)) {
        return Err(anyhow!(
            "{ctx}: tls.ech cannot be combined with tls.disable_sni"
        ));
    }
    if let Some(mv) = tls_obj
        .get("max_version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        if mv != "1.3" {
            return Err(anyhow!(
                "{ctx}: tls.ech requires TLS 1.3 and cannot be combined with tls.max_version '{mv}'"
            ));
        }
    }

    if has("query_server_name") {
        return Err(anyhow!(
            "{ectx}.query_server_name is not implemented (DNS HTTPS-RR ECH config fetch is unsupported)"
        ));
    }

    let Some(pem) = ech_pem_from_cfg(ech, &ectx)? else {
        return Err(anyhow!(
            "{ectx}: enabled without config or config_path (DNS HTTPS-RR ECH config fetch is not implemented)"
        ));
    };

    let der = parse_pem_ech_configs_strict(&pem).map_err(|e| anyhow!("{ectx}: {e}"))?;
    let ech_config = EchConfig::new(EchConfigListBytes::from(der), HPKE_SUITES).map_err(|e| {
        anyhow!(
            "{ectx}: invalid or incompatible ECH config (supported HPKE: DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM / AES-256-GCM / ChaCha20Poly1305): {e}"
        )
    })?;
    Ok(Some(ech_config))
}

/// Shared client `ConfigBuilder` helper applying either ECH (forces TLS 1.3)
/// or the requested protocol versions (`None` = safe defaults).
pub(crate) fn client_builder_with_ech_or_versions(
    provider: Arc<rustls::crypto::CryptoProvider>,
    tls_cfg: &Value,
    ctx: &str,
    versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    let builder = ClientConfig::builder_with_provider(provider);
    if let Some(ech_config) = validate_and_parse_ech(tls_cfg, ctx, false)? {
        return builder
            .with_ech(EchMode::Enable(ech_config))
            .map_err(|e| anyhow!("{ctx}.ech: {e}"));
    }
    match versions {
        Some(v) => builder
            .with_protocol_versions(v)
            .map_err(|e| anyhow!("{ctx} versions: {e}")),
        None => builder
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("{ctx} versions: {e}")),
    }
}

// ============================================================================
// `generate ech-keypair` helpers (parse our own ECH PEM output)
// ============================================================================

/// Build a `rustls::client::EchConfig` from raw RFC 9849 `ECHConfigList` bytes
/// using this kernel's supported HPKE suites (X25519 + HKDF-SHA256 + AES-128-GCM
/// / AES-256-GCM / ChaCha20Poly1305).
pub fn parse_ech_config_list(der: &[u8]) -> Result<EchConfig> {
    EchConfig::new(EchConfigListBytes::from(der), HPKE_SUITES).map_err(|e| {
        anyhow!(
            "invalid or incompatible ECHConfigList: {e} (supported KEM: X25519; KDF: HKDF-SHA256; AEAD: AES-128-GCM, AES-256-GCM, ChaCha20Poly1305)"
        )
    })
}

/// Decoded entry from an `ECH KEYS` PEM block (upstream sing-box / Go stdlib
/// `UnmarshalECHKeys` format: `u16_len(private_key) || u16_len(ech_config)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchServerKey {
    pub private_key: Vec<u8>,
    pub config: Vec<u8>,
}

/// Parse an `ECH KEYS` PEM block (upstream `tls.ech.key` / `key_path` format,
/// matching `common/tls/ech.go::UnmarshalECHKeys`). Used by `generate
/// ech-keypair` round-trip tests; server-side ECH decryption itself is not
/// implemented in this kernel (loud-fail in `validate_and_parse_ech`).
pub fn parse_ech_keys_pem(pem_text: &str) -> Result<Vec<EchServerKey>> {
    let mut label: Option<String> = None;
    let mut body = String::new();
    let mut der: Option<Vec<u8>> = None;
    for line in pem_text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let lbl = rest
                .strip_suffix("-----")
                .ok_or_else(|| anyhow!("invalid ECH KEYS PEM: malformed BEGIN header"))?;
            if label.is_some() || der.is_some() {
                return Err(anyhow!(
                    "invalid ECH KEYS PEM: multiple blocks are not allowed"
                ));
            }
            if lbl != "ECH KEYS" {
                return Err(anyhow!(
                    "invalid ECH KEYS PEM: unexpected block label '{lbl}', expected 'ECH KEYS'"
                ));
            }
            label = Some(lbl.to_string());
            body.clear();
        } else if let Some(rest) = line.strip_prefix("-----END ") {
            let end_label = rest
                .strip_suffix("-----")
                .ok_or_else(|| anyhow!("invalid ECH KEYS PEM: malformed END footer"))?;
            let Some(begin_label) = label.take() else {
                return Err(anyhow!("invalid ECH KEYS PEM: END without matching BEGIN"));
            };
            if begin_label != end_label {
                return Err(anyhow!(
                    "invalid ECH KEYS PEM: BEGIN '{begin_label}' does not match END '{end_label}'"
                ));
            }
            let decoded = STANDARD
                .decode(body.as_bytes())
                .map_err(|e| anyhow!("invalid ECH KEYS PEM base64: {e}"))?;
            if decoded.is_empty() {
                return Err(anyhow!("invalid ECH KEYS PEM: empty ECH KEYS block"));
            }
            der = Some(decoded);
            body.clear();
        } else if label.is_some() {
            body.extend(line.chars().filter(|c| !c.is_whitespace()));
        } else if !line.is_empty() {
            return Err(anyhow!(
                "invalid ECH KEYS PEM: unexpected text outside PEM block"
            ));
        }
    }
    if let Some(open) = label {
        return Err(anyhow!(
            "invalid ECH KEYS PEM: unclosed BEGIN '{open}' block"
        ));
    }
    let raw = der.ok_or_else(|| anyhow!("invalid ECH KEYS PEM: no ECH KEYS block found"))?;
    unmarshal_ech_keys(&raw)
}

/// Unmarshal binary `ECH KEYS` payload: repeated `u16_len(priv) || u16_len(config)`.
pub fn unmarshal_ech_keys(raw: &[u8]) -> Result<Vec<EchServerKey>> {
    let mut keys = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        if pos + 2 > raw.len() {
            bail!("error parsing ECH keys: truncated private key length");
        }
        let priv_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if pos + priv_len > raw.len() {
            bail!("error parsing ECH keys: truncated private key");
        }
        let private_key = raw[pos..pos + priv_len].to_vec();
        pos += priv_len;

        if pos + 2 > raw.len() {
            bail!("error parsing ECH keys: truncated config length");
        }
        let cfg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if pos + cfg_len > raw.len() {
            bail!("error parsing ECH keys: truncated config");
        }
        let config = raw[pos..pos + cfg_len].to_vec();
        pos += cfg_len;

        if private_key.is_empty() || config.is_empty() {
            bail!("error parsing ECH keys: empty private key or config entry");
        }
        keys.push(EchServerKey {
            private_key,
            config,
        });
    }
    if keys.is_empty() {
        bail!("empty ECH keys");
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncReadExt;

    #[test]
    fn hpke_roundtrip_and_tamper_rejection_all_suites() {
        let info = b"Ode on a Grecian Urn";
        let aad0 = b"Count-0";
        let pt0 = b"Beauty is truth, truth beauty";
        let aad1 = b"Count-1";
        let pt1 = b"second message with incremented sequence";

        for suite in HPKE_SUITES {
            let _ = format!("{suite:?}");
            let (pk, sk) = suite.generate_key_pair().expect("generate_key_pair");
            assert_eq!(pk.0.len(), 32);
            assert_eq!(sk.secret_bytes().len(), 32);

            // Single-shot seal/open
            let (enc, ct) = suite.seal(info, aad0, pt0, &pk).expect("seal");
            assert_eq!(enc.0.len(), 32);
            assert_eq!(ct.len(), pt0.len() + 16);
            let opened = suite.open(&enc, info, aad0, &ct, &sk).expect("open");
            assert_eq!(opened, pt0);

            // Empty plaintext roundtrip
            let (enc_e, ct_e) = suite.seal(b"", b"", b"", &pk).expect("seal empty");
            let opened_e = suite
                .open(&enc_e, b"", b"", &ct_e, &sk)
                .expect("open empty");
            assert!(opened_e.is_empty());

            // Multi-message stateful sealer/opener + failed open does not advance seq
            let (enc2, mut sealer) = suite.setup_sealer(info, &pk).expect("setup_sealer");
            let _ = format!("{sealer:?}");
            let c0 = sealer.seal(aad0, pt0).expect("seal 0");
            let c1 = sealer.seal(aad1, pt1).expect("seal 1");

            let mut opener = suite.setup_opener(&enc2, info, &sk).expect("setup_opener");
            let _ = format!("{opener:?}");

            // Wrong AAD must fail and NOT consume sequence 0
            assert!(opener.open(b"wrong-aad", &c0).is_err());
            // Tampered ciphertext must fail and NOT consume sequence 0
            let mut tampered = c0.clone();
            tampered[0] ^= 0x80;
            assert!(opener.open(aad0, &tampered).is_err());
            // Truncated ciphertext must fail
            assert!(opener.open(aad0, &c0[..8]).is_err());

            // Valid sequence 0 and 1 still succeed
            assert_eq!(opener.open(aad0, &c0).expect("open 0"), pt0);
            assert_eq!(opener.open(aad1, &c1).expect("open 1"), pt1);

            // Wrong info fails
            assert!(suite.open(&enc, b"wrong-info", aad0, &ct, &sk).is_err());
            // Wrong private key fails
            let mut wrong_sk = sk.secret_bytes().to_vec();
            wrong_sk[5] ^= 0xff;
            assert!(suite
                .open(&enc, info, aad0, &ct, &HpkePrivateKey::from(wrong_sk))
                .is_err());
            // Wrong enc fails
            let mut wrong_enc = enc.0.clone();
            wrong_enc[3] ^= 0xff;
            assert!(suite
                .open(&EncapsulatedSecret(wrong_enc), info, aad0, &ct, &sk)
                .is_err());
        }
    }

    #[test]
    fn hpke_rejects_low_order_points_and_bad_key_lengths() {
        let low_order_points: [[u8; 32]; 3] = [
            [0u8; 32],
            {
                let mut p = [0u8; 32];
                p[0] = 1;
                p
            },
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
        ];
        let suite = DHKEM_X25519_HKDF_SHA256_AES_128;
        let (_pk, sk) = suite.generate_key_pair().unwrap();

        for pt in low_order_points {
            let err = suite
                .setup_sealer(b"info", &HpkePublicKey(pt.to_vec()))
                .unwrap_err();
            assert!(
                err.to_string().contains("low-order") || err.to_string().contains("all-zero"),
                "unexpected error for low-order pk: {err}"
            );
            let err = suite
                .setup_opener(&EncapsulatedSecret(pt.to_vec()), b"info", &sk)
                .unwrap_err();
            assert!(
                err.to_string().contains("low-order") || err.to_string().contains("all-zero"),
                "unexpected error for low-order enc: {err}"
            );
        }

        // Invalid lengths
        assert!(suite.setup_sealer(b"info", &HpkePublicKey(vec![])).is_err());
        assert!(suite
            .setup_sealer(b"info", &HpkePublicKey(vec![1u8; 31]))
            .is_err());
        assert!(suite
            .setup_opener(&EncapsulatedSecret(vec![1u8; 33]), b"info", &sk)
            .is_err());
        let (pk, _) = suite.generate_key_pair().unwrap();
        let (enc, _) = suite.setup_sealer(b"info", &pk).unwrap();
        assert!(suite
            .setup_opener(&enc, b"info", &HpkePrivateKey::from(vec![1u8; 16]))
            .is_err());
    }

    #[test]
    fn hpke_generate_ech_keypair_interop() {
        let kp = crate::generate::generate_ech_keypair("public.ech.test").expect("generate");
        let der = parse_pem_ech_configs_strict(&kp.configs_pem).expect("parse pem");
        assert_eq!(der, kp.configs_der);

        // Accepted by rustls EchConfig::new with our HPKE suites.
        let ech_cfg =
            EchConfig::new(EchConfigListBytes::from(der.clone()), HPKE_SUITES).expect("EchConfig");
        let _ = format!("{ech_cfg:?}");

        // Extract X25519 public key from generated ECHConfigList:
        // list_len(2) + version(2) + contents_len(2) + config_id(1) + kem_id(2) + pk_len(2) + pk(32)
        let pk_len = u16::from_be_bytes([der[9], der[10]]) as usize;
        assert_eq!(pk_len, 32);
        let pub_key = HpkePublicKey(der[11..43].to_vec());
        let priv_key = HpkePrivateKey::from(kp.private_key.to_vec());

        // Seal & open with both suites advertised by generate_ech_keypair (AES-128-GCM and ChaCha20Poly1305)
        for suite in [
            DHKEM_X25519_HKDF_SHA256_AES_128,
            DHKEM_X25519_HKDF_SHA256_AES_256,
            DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
        ] {
            let mut info = b"tls ech\0".to_vec();
            info.extend_from_slice(&der[2..]);
            let (enc, ct) = suite
                .seal(&info, b"outer-aad", b"inner-hello-payload", &pub_key)
                .expect("seal");
            let pt = suite
                .open(&enc, &info, b"outer-aad", &ct, &priv_key)
                .expect("open with generated raw private key");
            assert_eq!(pt, b"inner-hello-payload");
        }
    }

    #[test]
    fn hpke_deterministic_sealer_consistency() {
        let sk_e = [0x42u8; 32];
        let sk_r = [0x24u8; 32];
        let pk_r = x25519_dalek::x25519(sk_r, x25519_dalek::X25519_BASEPOINT_BYTES);
        let pk = HpkePublicKey(pk_r.to_vec());
        let sk = HpkePrivateKey::from(sk_r.to_vec());

        for suite in [
            DHKEM_X25519_HKDF_SHA256_AES_128,
            DHKEM_X25519_HKDF_SHA256_AES_256,
            DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
        ] {
            let (enc1, mut s1) = suite
                .setup_sealer_deterministic(b"info", &pk, &sk_e)
                .unwrap();
            let (enc2, mut s2) = suite
                .setup_sealer_deterministic(b"info", &pk, &sk_e)
                .unwrap();
            assert_eq!(enc1.0, enc2.0);
            let ct1 = s1.seal(b"aad", b"hello").unwrap();
            let ct2 = s2.seal(b"aad", b"hello").unwrap();
            assert_eq!(ct1, ct2);
            let pt = suite.open(&enc1, b"info", b"aad", &ct1, &sk).unwrap();
            assert_eq!(pt, b"hello");
        }
    }

    /// Parse a raw TLS ClientHello body (`ClientHelloPayload`, without the 4-byte
    /// handshake header) and return `(outer_sni, ech_ext_info)` where `ech_ext_info`
    /// is `(kdf_id, aead_id, config_id, enc, payload_range_in_body)`.
    #[allow(clippy::type_complexity)]
    fn parse_client_hello_extensions(
        body: &[u8],
    ) -> (
        Option<String>,
        Option<(u16, u16, u8, Vec<u8>, (usize, usize))>,
    ) {
        // legacy_version (2) + random (32)
        let mut pos = 34;
        let sid_len = body[pos] as usize;
        pos += 1 + sid_len;
        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2 + cs_len;
        let comp_len = body[pos] as usize;
        pos += 1 + comp_len;
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos + exts_len;

        let mut sni = None;
        let mut ech = None;

        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            let data_start = pos + 4;
            let data = &body[data_start..data_start + ext_len];
            pos = data_start + ext_len;

            if ext_type == 0x0000 {
                // server_name extension: u16 list_len, u8 name_type(0), u16 name_len, name
                let _list_len = u16::from_be_bytes([data[0], data[1]]);
                assert_eq!(data[2], 0, "expected host_name SNI type");
                let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
                sni = Some(String::from_utf8(data[5..5 + name_len].to_vec()).unwrap());
            } else if ext_type == 0xfe0d {
                // encrypted_client_hello outer:
                //   u8 type (0 = outer)
                //   u16 kdf_id, u16 aead_id
                //   u8 config_id
                //   u16 enc_len + enc
                //   u16 payload_len + payload
                assert_eq!(data[0], 0, "expected ECH outer type (0)");
                let kdf_id = u16::from_be_bytes([data[1], data[2]]);
                let aead_id = u16::from_be_bytes([data[3], data[4]]);
                let config_id = data[5];
                let enc_len = u16::from_be_bytes([data[6], data[7]]) as usize;
                let enc = data[8..8 + enc_len].to_vec();
                let p_off = 8 + enc_len;
                let payload_len = u16::from_be_bytes([data[p_off], data[p_off + 1]]) as usize;
                let payload_start = data_start + p_off + 2;
                let payload_end = payload_start + payload_len;
                ech = Some((
                    kdf_id,
                    aead_id,
                    config_id,
                    enc,
                    (payload_start, payload_end),
                ));
            }
        }
        (sni, ech)
    }

    #[tokio::test]
    async fn wire_client_hello_sends_ech_and_hides_inner_sni() {
        let public_name = "outer-cover.example.com";
        let inner_name = "secret-inner.example.org";
        let kp = crate::generate::generate_ech_keypair(public_name).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let tls_cfg = json!({
            "enabled": true,
            "insecure": true,
            "server_name": inner_name,
            "ech": {
                "enabled": true,
                "config": kp.configs_pem,
            }
        });

        let client_task = tokio::spawn(async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            // Server closes after capturing ClientHello, so handshake errors — expected.
            let _ = crate::tls_util::tls_client(Box::pin(tcp), &tls_cfg, inner_name).await;
        });

        let (mut srv, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 5];
        srv.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x16, "expected TLS Handshake record");
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut rec_body = vec![0u8; rec_len];
        srv.read_exact(&mut rec_body).await.unwrap();
        drop(srv);
        let _ = client_task.await;

        assert_eq!(rec_body[0], 0x01, "expected ClientHello handshake type");
        let ch_len =
            ((rec_body[1] as usize) << 16) | ((rec_body[2] as usize) << 8) | (rec_body[3] as usize);
        let ch_body = &rec_body[4..4 + ch_len];

        // Inner SNI must NOT appear anywhere in plaintext wire bytes.
        assert!(
            !rec_body
                .windows(inner_name.len())
                .any(|w| w == inner_name.as_bytes()),
            "inner server_name leaked in plaintext ClientHello"
        );

        let (outer_sni, ech_opt) = parse_client_hello_extensions(ch_body);
        assert_eq!(outer_sni.as_deref(), Some(public_name));
        let (kdf_id, aead_id, config_id, enc, (p_start, p_end)) =
            ech_opt.expect("encrypted_client_hello (0xfe0d) extension missing");
        assert_eq!(kdf_id, 0x0001);
        assert!(matches!(aead_id, 0x0001..=0x0003));
        assert_eq!(config_id, kp.configs_der[6]);
        assert_eq!(enc.len(), 32);
        assert!(p_end > p_start);

        // End-to-end cryptographic check: decrypt the captured rustls ECH payload
        // using our HPKE opener and the generated raw private key.
        let mut aad = ch_body.to_vec();
        aad[p_start..p_end].fill(0);
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&kp.configs_der[2..]);
        let suite: &dyn Hpke = match aead_id {
            0x0001 => DHKEM_X25519_HKDF_SHA256_AES_128,
            0x0002 => DHKEM_X25519_HKDF_SHA256_AES_256,
            0x0003 => DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
            other => panic!("unexpected aead_id {other:#x}"),
        };
        let encoded_inner = suite
            .open(
                &EncapsulatedSecret(enc),
                &info,
                &aad,
                &ch_body[p_start..p_end],
                &HpkePrivateKey::from(kp.private_key.to_vec()),
            )
            .expect("decrypt captured ECH payload");
        assert!(
            encoded_inner
                .windows(inner_name.len())
                .any(|w| w == inner_name.as_bytes()),
            "decrypted EncodedClientHelloInner must contain inner server_name"
        );
    }

    /// Build a syntactically valid ECHConfigList using P-256 KEM (0x0010, unsupported by our suites).
    fn p256_ech_config_pem() -> String {
        let mut contents = Vec::new();
        contents.push(1u8); // config_id
        contents.extend_from_slice(&0x0010u16.to_be_bytes()); // DHKEM(P-256, HKDF-SHA256)
        contents.extend_from_slice(&65u16.to_be_bytes());
        contents.push(0x04);
        contents.extend_from_slice(&[0x11u8; 64]);
        contents.extend_from_slice(&4u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.push(0u8);
        let name = b"p256.example.com";
        contents.push(name.len() as u8);
        contents.extend_from_slice(name);
        contents.extend_from_slice(&0u16.to_be_bytes());

        let mut ech_cfg = Vec::new();
        ech_cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
        ech_cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        ech_cfg.extend_from_slice(&contents);

        let mut list = Vec::new();
        list.extend_from_slice(&(ech_cfg.len() as u16).to_be_bytes());
        list.extend_from_slice(&ech_cfg);

        format!(
            "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----\n",
            STANDARD.encode(&list)
        )
    }

    #[tokio::test]
    async fn ech_validate_and_builder_matrix() {
        let kp = crate::generate::generate_ech_keypair("public.example.com").unwrap();
        let pem_lines: Vec<Value> = kp
            .configs_pem
            .lines()
            .map(|l| Value::String(l.to_string()))
            .collect();

        // 1. Valid client ECH: inline string and array of lines
        for cfg in [
            json!({"enabled": true, "server_name": "inner.example", "ech": {"enabled": true, "config": kp.configs_pem}}),
            json!({"enabled": true, "server_name": "inner.example", "ech": {"enabled": true, "config": pem_lines, "pq_signature_schemes_enabled": false, "dynamic_record_sizing_disabled": false}}),
        ] {
            crate::validate::validate_tls(&cfg, "tls", false).expect("client validate ok");
            assert!(validate_and_parse_ech(&cfg, "tls", false)
                .unwrap()
                .is_some());
            // QUIC client builder accepts ECH too
            let quic_ob = json!({
                "type": "hysteria2",
                "tag": "hy2-ech",
                "server": "127.0.0.1",
                "server_port": 443,
                "password": "pw",
                "tls": cfg,
            });
            crate::quic_proto::build_client_config(&quic_ob, "h3", "hy2", false)
                .expect("quic client_config with ECH ok");
        }

        // 2. config_path works and takes precedence over config; missing config_path fails even if config is valid
        let tmp_path =
            std::env::temp_dir().join(format!("singbox_ech_cfg_{}.pem", std::process::id()));
        std::fs::write(&tmp_path, &kp.configs_pem).unwrap();
        let path_str = tmp_path.to_str().unwrap();
        let path_prec = json!({
            "enabled": true,
            "ech": {
                "enabled": true,
                "config": "not-valid-pem-ignored-because-path-wins",
                "config_path": path_str,
            }
        });
        crate::validate::validate_tls(&path_prec, "tls", false)
            .expect("config_path takes precedence");
        let _ = std::fs::remove_file(&tmp_path);

        let missing_path = json!({
            "enabled": true,
            "ech": {
                "enabled": true,
                "config": kp.configs_pem,
                "config_path": "/nonexistent/singbox-missing-ech-config.pem",
            }
        });
        assert!(crate::validate::validate_tls(&missing_path, "tls", false).is_err());

        // 3. Enabled without config/config_path -> error naming DNS HTTPS-RR
        let no_cfg = json!({"enabled": true, "ech": {"enabled": true}});
        let err = crate::validate::validate_tls(&no_cfg, "tls", false).unwrap_err();
        assert!(err.to_string().contains("DNS HTTPS-RR"), "got: {err}");

        // 4. query_server_name set (with or without config) -> error
        for q in [
            json!({"enabled": true, "ech": {"enabled": true, "query_server_name": "dns.example"}}),
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem, "query_server_name": "dns.example"}}),
        ] {
            let err = crate::validate::validate_tls(&q, "tls", false).unwrap_err();
            assert!(err.to_string().contains("query_server_name"), "got: {err}");
        }

        // 5. Server side (inbound): enabled=true AND/OR key/key_path -> error in validate_tls AND tls_acceptor/tls_accept
        for srv_cfg in [
            json!({"enabled": true, "ech": {"enabled": true}}),
            json!({"enabled": true, "ech": {"enabled": true, "key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"enabled": false, "key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"key_path": "/tmp/ech.key"}}),
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem}}),
            json!({"enabled": true, "ech": {"enabled": true, "config_path": "/tmp/ech.pem"}}),
            json!({"enabled": true, "ech": {"enabled": true, "query_server_name": "q.example"}}),
        ] {
            assert!(
                crate::validate::validate_tls(&srv_cfg, "tls", true).is_err(),
                "validate_tls(inbound=true) must reject {srv_cfg}"
            );
            assert!(
                crate::tls_util::tls_acceptor(&srv_cfg).is_err(),
                "tls_acceptor must reject {srv_cfg}"
            );
            let (a, _b) = tokio::io::duplex(64);
            assert!(
                crate::tls_util::tls_accept(Box::pin(a), &srv_cfg)
                    .await
                    .is_err(),
                "tls_accept must reject {srv_cfg}"
            );
        }

        // 6. Wrong-side fields on client when enabled
        for wrong in [
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem, "key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem, "key_path": "/tmp/k.pem"}}),
        ] {
            let err = crate::validate::validate_tls(&wrong, "tls", false).unwrap_err();
            assert!(err.to_string().contains("server-only"), "got: {err}");
        }

        // 7. Deprecated bools true -> error
        for dep in [
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem, "pq_signature_schemes_enabled": true}}),
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem, "dynamic_record_sizing_disabled": true}}),
        ] {
            let err = crate::validate::validate_tls(&dep, "tls", false).unwrap_err();
            assert!(err.to_string().contains("deprecated"), "got: {err}");
        }

        // 8. Incompatible sibling TLS options: utls, reality, max_version < 1.3, disable_sni
        let err = crate::validate::validate_tls(
            &json!({
                "enabled": true,
                "ech": {"enabled": true, "config": kp.configs_pem},
                "utls": {"enabled": true, "fingerprint": "chrome"}
            }),
            "tls",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("utls"), "got: {err}");

        let err = crate::validate::validate_tls(
            &json!({
                "enabled": true,
                "ech": {"enabled": true, "config": kp.configs_pem},
                "reality": {"enabled": true, "public_key": "abc"}
            }),
            "tls",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("reality"), "got: {err}");

        let err = crate::validate::validate_tls(
            &json!({
                "enabled": true,
                "max_version": "1.2",
                "ech": {"enabled": true, "config": kp.configs_pem}
            }),
            "tls",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("1.3"), "got: {err}");

        assert!(crate::validate::validate_tls(
            &json!({
                "enabled": true,
                "disable_sni": true,
                "ech": {"enabled": true, "config": kp.configs_pem}
            }),
            "tls",
            false,
        )
        .is_err());

        // 9. Malformed PEM / wrong label / bad base64 / multi-block / incompatible KEM
        let bad_pems = [
            "not a pem at all".to_string(),
            kp.keys_pem.clone(), // wrong label: ECH KEYS
            format!("{}\n{}", kp.configs_pem, kp.configs_pem), // multiple blocks
            format!("{}\n{}", kp.configs_pem, kp.keys_pem), // extra ECH KEYS block
            "-----BEGIN ECH CONFIGS-----\n!!!not-base64!!!\n-----END ECH CONFIGS-----".to_string(),
            "-----BEGIN ECH CONFIGS-----\n\n-----END ECH CONFIGS-----".to_string(),
            "-----BEGIN ECH CONFIGS-----\nAAAA".to_string(), // unclosed
            "garbage\n-----BEGIN ECH CONFIGS-----\nAAAA\n-----END ECH CONFIGS-----".to_string(),
            "-----BEGIN ECH CONFIGS-----\nAAAA\n-----END ECH CONFIGS-----".to_string(), // invalid ECHConfigList
            p256_ech_config_pem(), // unsupported KEM (P-256)
        ];
        for bad in bad_pems {
            let cfg = json!({"enabled": true, "ech": {"enabled": true, "config": bad}});
            assert!(
                crate::validate::validate_tls(&cfg, "tls", false).is_err(),
                "expected error for bad ECH PEM: {bad:?}"
            );
        }

        // 10. Disabled ECH (enabled=false or absent) with other fields set -> accepted & ignored on client
        for disabled_cfg in [
            json!({"enabled": true, "ech": {}}),
            json!({"enabled": true, "ech": {"enabled": false}}),
            json!({"enabled": true, "ech": {"enabled": false, "config": "not-even-pem", "query_server_name": "q.example", "pq_signature_schemes_enabled": true}}),
            json!({"enabled": true, "ech": {"config": kp.configs_pem}}),
        ] {
            crate::validate::validate_tls(&disabled_cfg, "tls", false).unwrap_or_else(|e| {
                panic!("disabled ECH should be accepted for {disabled_cfg}: {e}")
            });
            assert!(validate_and_parse_ech(&disabled_cfg, "tls", false)
                .unwrap()
                .is_none());
        }
        // Inbound disabled ECH with no key/key_path -> accepted
        crate::validate::validate_tls(
            &json!({"enabled": true, "ech": {"enabled": false}}),
            "tls",
            true,
        )
        .expect("inbound disabled ech ok");
        assert!(crate::tls_util::tls_acceptor(
            &json!({"enabled": true, "ech": {"enabled": false}})
        )
        .unwrap()
        .is_some());

        // 11. Unknown field / wrong type / non-object ech (even when disabled)
        let err = crate::validate::validate_tls(
            &json!({"enabled": true, "ech": {"enabled": false, "bogus": 1}}),
            "tls",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "got: {err}");

        for non_obj in [json!(true), json!([]), json!("yes"), json!(42)] {
            let err = crate::validate::validate_tls(
                &json!({"enabled": true, "ech": non_obj}),
                "tls",
                false,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("must be a JSON object"),
                "expected 'must be a JSON object', got: {err}"
            );
            assert!(
                !err.to_string().contains("not implemented"),
                "must not say 'not implemented' for non-object, got: {err}"
            );
        }

        // 12. ShadowTLS outbound still loudly rejects enabled ECH with specific message
        let st_ob = json!({
            "type": "shadowtls",
            "tag": "st-ech",
            "version": 3,
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "ech": {"enabled": true, "config": kp.configs_pem}}
        });
        let err = crate::proto_shadowtls::validate_outbound_semantics(&st_ob).unwrap_err();
        assert!(err.to_string().contains("shadowtls"), "got: {err}");
    }
}
