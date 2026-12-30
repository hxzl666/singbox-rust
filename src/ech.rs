//! Pure-Rust RFC 9180 Base-Mode HPKE + TLS ECH (Encrypted Client Hello) helpers.
//!
//! Supported HPKE suites for `rustls::crypto::hpke::Hpke`:
//! - KEMs:
//!   - `DHKEM(X25519, HKDF-SHA256)` (`0x0020`)
//!   - `DHKEM(P-256, HKDF-SHA256)` (`0x0010`)
//! - KDF: `HKDF-SHA256` (`0x0001`)
//! - AEAD:
//!   - `AES-128-GCM` (`0x0001`)
//!   - `AES-256-GCM` (`0x0002`)
//!   - `ChaCha20Poly1305` (`0x0003`)
//!
//! Client-side `tls.ech` (`enabled` + `config` / `config_path` PEM `"ECH CONFIGS"`)
//! is wired into rustls via `ClientConfig::builder_with_provider(...).with_ech(...)`.
//! An RFC 9460 DNS `HTTPS` (Type 65) / `SVCB` (Type 64) `ech` SvcParam (key 5)
//! wire parser is included for future DNS wiring, while dynamic DNS fetching
//! remains unwired.
//!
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
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::sec1::ToSec1Point;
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
const P256_SCALAR_LEN: usize = 32;
const P256_UNCOMPRESSED_LEN: usize = 65;
const HKDF_SHA256_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const MAX_SEQ: u128 = (1u128 << (NONCE_LEN * 8)) - 1;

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
enum KemAlg {
    X25519,
    P256,
}

impl KemAlg {
    const fn id(self) -> HpkeKem {
        match self {
            Self::X25519 => HpkeKem::DHKEM_X25519_HKDF_SHA256,
            Self::P256 => HpkeKem::DHKEM_P256_HKDF_SHA256,
        }
    }

    const fn id_be(self) -> [u8; 2] {
        match self {
            Self::X25519 => [0x00, 0x20],
            Self::P256 => [0x00, 0x10],
        }
    }

    const fn kem_suite_id(self) -> [u8; 5] {
        let [hi, lo] = self.id_be();
        [b'K', b'E', b'M', hi, lo]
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

    const fn hpke_suite_id(self, kem: KemAlg) -> [u8; 10] {
        let [kem_hi, kem_lo] = kem.id_be();
        let [hi, lo] = self.id_be();
        [b'H', b'P', b'K', b'E', kem_hi, kem_lo, 0x00, 0x01, hi, lo]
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

/// Pure-Rust RFC 9180 Base-Mode HPKE suite for `DHKEM(X25519 | P-256, HKDF-SHA256)` + `HKDF-SHA256`.
pub struct PureRustHpke {
    kem: KemAlg,
    aead: AeadAlg,
}

impl PureRustHpke {
    const fn hpke_suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: self.kem.id(),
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
        let suite_id = self.aead.hpke_suite_id(self.kem);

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
        sk_e: &[u8],
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), RustlsError> {
        let (shared_secret, enc) = dhkem_encap_with_sk(self.kem, pub_key, sk_e)?;
        let ks = self.key_schedule(&shared_secret, info)?;
        Ok((enc, Box::new(PureSealer { ks })))
    }
}

impl Debug for PureRustHpke {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.hpke_suite().fmt(f)
    }
}

pub static DHKEM_X25519_HKDF_SHA256_AES_128: &PureRustHpke = &PureRustHpke {
    kem: KemAlg::X25519,
    aead: AeadAlg::Aes128Gcm,
};
pub static DHKEM_X25519_HKDF_SHA256_AES_256: &PureRustHpke = &PureRustHpke {
    kem: KemAlg::X25519,
    aead: AeadAlg::Aes256Gcm,
};
pub static DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305: &PureRustHpke = &PureRustHpke {
    kem: KemAlg::X25519,
    aead: AeadAlg::ChaCha20Poly1305,
};
pub static DHKEM_P256_HKDF_SHA256_AES_128: &PureRustHpke = &PureRustHpke {
    kem: KemAlg::P256,
    aead: AeadAlg::Aes128Gcm,
};
pub static DHKEM_P256_HKDF_SHA256_AES_256: &PureRustHpke = &PureRustHpke {
    kem: KemAlg::P256,
    aead: AeadAlg::Aes256Gcm,
};
pub static DHKEM_P256_HKDF_SHA256_CHACHA20_POLY1305: &PureRustHpke = &PureRustHpke {
    kem: KemAlg::P256,
    aead: AeadAlg::ChaCha20Poly1305,
};

/// All pure-Rust HPKE suites supported for TLS ECH (`X25519` + `P-256`, 3 AEADs each).
pub static HPKE_SUITES: &[&'static dyn Hpke] = &[
    DHKEM_X25519_HKDF_SHA256_AES_128,
    DHKEM_X25519_HKDF_SHA256_AES_256,
    DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
    DHKEM_P256_HKDF_SHA256_AES_128,
    DHKEM_P256_HKDF_SHA256_AES_256,
    DHKEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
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
    kem: KemAlg,
    dh: &ZeroizingArray<HKDF_SHA256_LEN>,
    kem_context: &[u8],
) -> Result<ZeroizingArray<HKDF_SHA256_LEN>, RustlsError> {
    let kem_suite_id = kem.kem_suite_id();
    let (_, eae_prk) = labeled_extract(&kem_suite_id, None, b"eae_prk", &dh.0);
    let mut shared_secret = [0u8; HKDF_SHA256_LEN];
    labeled_expand(
        &kem_suite_id,
        &eae_prk,
        b"shared_secret",
        kem_context,
        &mut shared_secret,
    )?;
    Ok(ZeroizingArray(shared_secret))
}

fn generate_p256_secret() -> p256::SecretKey {
    loop {
        let mut raw = ZeroizingArray([0u8; P256_SCALAR_LEN]);
        OsRng.fill_bytes(&mut raw.0);
        if let Ok(sk) = p256::SecretKey::from_slice(&raw.0) {
            return sk;
        }
    }
}

fn p256_dh_checked(
    sk: &p256::SecretKey,
    pk: &p256::PublicKey,
) -> Result<ZeroizingArray<P256_SCALAR_LEN>, RustlsError> {
    let dh_point = p256::ProjectivePoint::from(*pk.as_affine()) * *sk.to_nonzero_scalar();
    if bool::from(dh_point.is_identity()) {
        return Err(hpke_err("hpke p256: rejected identity shared point"));
    }
    let dh_affine = dh_point.to_affine();
    let dh_sec1 = dh_affine.to_sec1_point(false);
    let mut dh = [0u8; P256_SCALAR_LEN];
    dh.copy_from_slice(&dh_sec1.as_bytes()[1..1 + P256_SCALAR_LEN]);
    Ok(ZeroizingArray(dh))
}

fn dhkem_encap_with_sk(
    kem: KemAlg,
    pub_key: &HpkePublicKey,
    sk_e: &[u8],
) -> Result<(ZeroizingArray<HKDF_SHA256_LEN>, EncapsulatedSecret), RustlsError> {
    match kem {
        KemAlg::X25519 => {
            let sk_arr: [u8; X25519_LEN] = sk_e
                .try_into()
                .map_err(|_| hpke_err("hpke x25519: ephemeral private key must be 32 bytes"))?;
            let sk_arr = ZeroizingArray(sk_arr);
            let pk_r: [u8; X25519_LEN] = pub_key
                .0
                .as_slice()
                .try_into()
                .map_err(|_| hpke_err("hpke x25519: recipient public key must be 32 bytes"))?;
            let pk_e = x25519_dalek::x25519(sk_arr.0, x25519_dalek::X25519_BASEPOINT_BYTES);
            let dh = x25519_dh_checked(&sk_arr.0, &pk_r)?;

            let mut kem_context = [0u8; X25519_LEN * 2];
            kem_context[..X25519_LEN].copy_from_slice(&pk_e);
            kem_context[X25519_LEN..].copy_from_slice(&pk_r);

            let shared_secret = dhkem_extract_and_expand(kem, &dh, &kem_context)?;
            Ok((shared_secret, EncapsulatedSecret(pk_e.to_vec())))
        }
        KemAlg::P256 => {
            if pub_key.0.len() != P256_UNCOMPRESSED_LEN || pub_key.0[0] != 0x04 {
                return Err(hpke_err(
                    "hpke p256: recipient public key must be 65-byte uncompressed SEC1 point",
                ));
            }
            let pk_r = p256::PublicKey::from_sec1_bytes(&pub_key.0)
                .map_err(|_| hpke_err("hpke p256: invalid recipient public key point"))?;
            let sk = p256::SecretKey::from_slice(sk_e)
                .map_err(|_| hpke_err("hpke p256: invalid ephemeral private key scalar"))?;
            let pk_e = sk.public_key().to_sec1_point(false);
            let dh = p256_dh_checked(&sk, &pk_r)?;

            let mut kem_context = Vec::with_capacity(P256_UNCOMPRESSED_LEN * 2);
            kem_context.extend_from_slice(pk_e.as_bytes());
            kem_context.extend_from_slice(&pub_key.0);

            let shared_secret = dhkem_extract_and_expand(kem, &dh, &kem_context)?;
            Ok((shared_secret, EncapsulatedSecret(pk_e.as_bytes().to_vec())))
        }
    }
}

fn dhkem_encap(
    kem: KemAlg,
    pub_key: &HpkePublicKey,
) -> Result<(ZeroizingArray<HKDF_SHA256_LEN>, EncapsulatedSecret), RustlsError> {
    match kem {
        KemAlg::X25519 => {
            let mut sk_e = ZeroizingArray([0u8; X25519_LEN]);
            OsRng.fill_bytes(&mut sk_e.0);
            dhkem_encap_with_sk(kem, pub_key, &sk_e.0)
        }
        KemAlg::P256 => {
            let sk = generate_p256_secret();
            let mut sk_bytes = sk.to_bytes();
            let res = dhkem_encap_with_sk(kem, pub_key, &sk_bytes);
            zeroize_bytes(&mut sk_bytes);
            res
        }
    }
}

fn dhkem_decap(
    kem: KemAlg,
    enc: &EncapsulatedSecret,
    secret_key: &HpkePrivateKey,
) -> Result<ZeroizingArray<HKDF_SHA256_LEN>, RustlsError> {
    match kem {
        KemAlg::X25519 => {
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

            dhkem_extract_and_expand(kem, &dh, &kem_context)
        }
        KemAlg::P256 => {
            if enc.0.len() != P256_UNCOMPRESSED_LEN || enc.0[0] != 0x04 {
                return Err(hpke_err(
                    "hpke p256: encapsulated secret must be 65-byte uncompressed SEC1 point",
                ));
            }
            let pk_e = p256::PublicKey::from_sec1_bytes(&enc.0)
                .map_err(|_| hpke_err("hpke p256: invalid encapsulated public key point"))?;
            let sk_r = p256::SecretKey::from_slice(secret_key.secret_bytes())
                .map_err(|_| hpke_err("hpke p256: invalid recipient private key scalar"))?;
            let pk_rm = sk_r.public_key().to_sec1_point(false);
            let dh = p256_dh_checked(&sk_r, &pk_e)?;

            let mut kem_context = Vec::with_capacity(P256_UNCOMPRESSED_LEN * 2);
            kem_context.extend_from_slice(&enc.0);
            kem_context.extend_from_slice(pk_rm.as_bytes());

            dhkem_extract_and_expand(kem, &dh, &kem_context)
        }
    }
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

struct PureSealer {
    ks: KeySchedule,
}

impl Debug for PureSealer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PureSealer")
            .field("aead", &self.ks.aead)
            .finish()
    }
}

impl HpkeSealer for PureSealer {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let nonce = self.ks.compute_nonce();
        self.ks.increment_seq()?;
        self.ks.aead.seal(&self.ks.key.0, &nonce, aad, plaintext)
    }
}

struct PureOpener {
    ks: KeySchedule,
}

impl Debug for PureOpener {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PureOpener")
            .field("aead", &self.ks.aead)
            .finish()
    }
}

impl HpkeOpener for PureOpener {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let nonce = self.ks.compute_nonce();
        // RFC 9180 §5.2: do not increment seq if Open fails.
        let pt = self.ks.aead.open(&self.ks.key.0, &nonce, aad, ciphertext)?;
        self.ks.increment_seq()?;
        Ok(pt)
    }
}

impl Hpke for PureRustHpke {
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
        let (shared_secret, enc) = dhkem_encap(self.kem, pub_key)?;
        let ks = self.key_schedule(&shared_secret, info)?;
        Ok((enc, Box::new(PureSealer { ks })))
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
        let shared_secret = dhkem_decap(self.kem, enc, secret_key)?;
        let ks = self.key_schedule(&shared_secret, info)?;
        Ok(Box::new(PureOpener { ks }))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), RustlsError> {
        match self.kem {
            KemAlg::X25519 => {
                let mut sk = ZeroizingArray([0u8; X25519_LEN]);
                OsRng.fill_bytes(&mut sk.0);
                let pk = x25519_dalek::x25519(sk.0, x25519_dalek::X25519_BASEPOINT_BYTES);
                Ok((
                    HpkePublicKey(pk.to_vec()),
                    HpkePrivateKey::from(sk.0.to_vec()),
                ))
            }
            KemAlg::P256 => {
                let sk = generate_p256_secret();
                let pk = sk.public_key().to_sec1_point(false).as_bytes().to_vec();
                let mut sk_bytes = sk.to_bytes();
                let res = (HpkePublicKey(pk), HpkePrivateKey::from(sk_bytes.to_vec()));
                zeroize_bytes(&mut sk_bytes);
                Ok(res)
            }
        }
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
        if eobj.contains_key("config")
            || eobj.contains_key("config_path")
            || eobj.contains_key("query_server_name")
        {
            return Err(anyhow!(
                "{ectx}: config/config_path/query_server_name are client-only and not supported on inbound/server TLS"
            ));
        }
        if enabled {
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

    if eobj.contains_key("key") || eobj.contains_key("key_path") {
        return Err(anyhow!(
            "{ectx}: key/key_path are server-only and not supported on outbound/client TLS"
        ));
    }

    // Client (outbound): when enabled is absent or false, upstream ignores other ech fields
    // (unknown keys, wrong-side keys, and wrong types were already rejected above).
    if !enabled {
        return Ok(None);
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
            "{ectx}: invalid or incompatible ECH config (supported HPKE: DHKEM(X25519 | P-256, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM / AES-256-GCM / ChaCha20Poly1305): {e}"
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
/// using this kernel's supported HPKE suites (X25519 / P-256 + HKDF-SHA256 +
/// AES-128-GCM / AES-256-GCM / ChaCha20Poly1305).
pub fn parse_ech_config_list(der: &[u8]) -> Result<EchConfig> {
    EchConfig::new(EchConfigListBytes::from(der), HPKE_SUITES).map_err(|e| {
        anyhow!(
            "invalid or incompatible ECHConfigList: {e} (supported KEMs: X25519, P-256; KDF: HKDF-SHA256; AEAD: AES-128-GCM, AES-256-GCM, ChaCha20Poly1305)"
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

// ============================================================================
// RFC 9460 DNS HTTPS (Type 65) / SVCB (Type 64) `ech` SvcParam (key 5) parser
// (Unit-tested helper; dynamic outbound DNS ECH fetching is NOT yet wired.)
// ============================================================================

/// Parse a DNS wire-format response message and extract the first RFC 9460
/// `HTTPS` (Type 65) or `SVCB` (Type 64) ServiceMode (`SvcPriority > 0`)
/// record's `ech` SvcParam (key 5) along with its RR TTL.
///
/// Returns `Ok(None)` if the DNS response has `RCODE == 0` but contains no
/// ServiceMode HTTPS/SVCB record carrying a non-empty `ech` SvcParam.
///
/// Note: dynamic DNS HTTPS-RR fetching is not yet wired into outbound TLS;
/// `validate_and_parse_ech` continues to loud-fail on config-less ECH and
/// `query_server_name`.
pub fn parse_https_svcb_ech_config_list(dns_wire: &[u8]) -> Result<Option<(Vec<u8>, u32)>> {
    const QTYPE_SVCB: u16 = 64;
    const QTYPE_HTTPS: u16 = 65;
    const SVCPARAM_ECH: u16 = 5;

    if dns_wire.len() < 12 {
        bail!("dns response too short for header");
    }
    let rcode = dns_wire[3] & 0x0f;
    if rcode != 0 {
        bail!("dns response returned rcode {rcode}");
    }
    let qdcount = u16::from_be_bytes([dns_wire[4], dns_wire[5]]) as usize;
    let ancount = u16::from_be_bytes([dns_wire[6], dns_wire[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(dns_wire, pos)?;
        if pos + 4 > dns_wire.len() {
            bail!("dns response truncated in question");
        }
        pos += 4; // QTYPE + QCLASS
    }

    for _ in 0..ancount {
        pos = skip_dns_name(dns_wire, pos)?;
        if pos + 10 > dns_wire.len() {
            bail!("dns response truncated in answer header");
        }
        let rtype = u16::from_be_bytes([dns_wire[pos], dns_wire[pos + 1]]);
        let ttl = u32::from_be_bytes([
            dns_wire[pos + 4],
            dns_wire[pos + 5],
            dns_wire[pos + 6],
            dns_wire[pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([dns_wire[pos + 8], dns_wire[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > dns_wire.len() {
            bail!("dns response truncated in answer rdata");
        }
        let rdata = &dns_wire[pos..pos + rdlen];
        pos += rdlen;

        if rtype != QTYPE_HTTPS && rtype != QTYPE_SVCB {
            continue;
        }
        if rdata.len() < 3 {
            continue;
        }
        let svc_priority = u16::from_be_bytes([rdata[0], rdata[1]]);
        // SvcPriority (2 bytes) + TargetName (uncompressed DNS name per RFC 9460 §2.2)
        let mut rpos = skip_dns_name_uncompressed(rdata, 2)?;
        // RFC 9460 §2.4.2: AliasMode (SvcPriority == 0) carries no ServiceMode SvcParams.
        if svc_priority == 0 {
            continue;
        }
        let mut last_key: Option<u16> = None;
        let mut ech_val: Option<Vec<u8>> = None;
        while rpos < rdata.len() {
            if rpos + 4 > rdata.len() {
                bail!("malformed HTTPS/SVCB SvcParam header");
            }
            let key = u16::from_be_bytes([rdata[rpos], rdata[rpos + 1]]);
            let vlen = u16::from_be_bytes([rdata[rpos + 2], rdata[rpos + 3]]) as usize;
            rpos += 4;
            if rpos + vlen > rdata.len() {
                bail!("malformed HTTPS/SVCB SvcParam value");
            }
            // RFC 9460 §2.2: SvcParams MUST be in strictly increasing key order.
            if let Some(prev) = last_key {
                if key <= prev {
                    bail!("malformed HTTPS/SVCB SvcParams: keys not strictly increasing");
                }
            }
            last_key = Some(key);
            let val = &rdata[rpos..rpos + vlen];
            rpos += vlen;
            if key == SVCPARAM_ECH && !val.is_empty() {
                ech_val = Some(val.to_vec());
            }
        }
        if let Some(ech) = ech_val {
            return Ok(Some((ech, ttl)));
        }
    }
    Ok(None)
}

fn skip_dns_name(msg: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumped = false;
    let mut end_pos = pos;
    let mut hops = 0usize;
    loop {
        if pos >= msg.len() {
            bail!("dns name out of bounds");
        }
        let len = msg[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            return Ok(end_pos);
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= msg.len() {
                bail!("dns name truncated pointer");
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (msg[pos + 1] as usize);
            if ptr >= msg.len() {
                bail!("dns name pointer out of bounds");
            }
            hops += 1;
            if hops > 64 {
                bail!("dns name pointer loop");
            }
            pos = ptr;
        } else if len & 0xc0 == 0 {
            pos += 1 + (len as usize);
            if pos > msg.len() {
                bail!("dns label out of bounds");
            }
        } else {
            bail!("invalid dns label type");
        }
    }
}

fn skip_dns_name_uncompressed(buf: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        if pos >= buf.len() {
            bail!("uncompressed dns name out of bounds");
        }
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xc0 != 0 {
            bail!("compression pointer forbidden in HTTPS/SVCB TargetName");
        }
        pos += 1 + (len as usize);
        if pos > buf.len() {
            bail!("uncompressed dns label out of bounds");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncReadExt;

    #[test]
    fn hpke_rfc9180_appendix_a_kat_vectors() {
        // Official RFC 9180 Appendix A Base-mode (mode=0) test vectors for all 6
        // supported suites (X25519 + P-256) x HKDF-SHA256 x {AES-128-GCM, AES-256-GCM, ChaCha20Poly1305},
        // checking enc, seq=0, failed-open non-advancement, and seq=1.
        struct Vector {
            suite: &'static PureRustHpke,
            info: &'static str,
            pk_rm: &'static str,
            sk_rm: &'static str,
            sk_em: &'static str,
            enc: &'static str,
            aad0: &'static str,
            pt0: &'static str,
            ct0: &'static str,
            aad1: &'static str,
            pt1: &'static str,
            ct1: &'static str,
        }

        let vectors = [
            // A.1.1 DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM
            Vector {
                suite: DHKEM_X25519_HKDF_SHA256_AES_128,
                info: "4f6465206f6e2061204772656369616e2055726e",
                pk_rm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
                sk_rm: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
                sk_em: "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
                enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
                aad0: "436f756e742d30",
                pt0: "4265617574792069732074727574682c20747275746820626561757479",
                ct0: "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
                aad1: "436f756e742d31",
                pt1: "4265617574792069732074727574682c20747275746820626561757479",
                ct1: "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
            },
            // DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
            Vector {
                suite: DHKEM_X25519_HKDF_SHA256_AES_256,
                info: "4f6465206f6e2061204772656369616e2055726e",
                pk_rm: "430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c",
                sk_rm: "497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d",
                sk_em: "179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11",
                enc: "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
                aad0: "436f756e742d30",
                pt0: "4265617574792069732074727574682c20747275746820626561757479",
                ct0: "e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a",
                aad1: "436f756e742d31",
                pt1: "4265617574792069732074727574682c20747275746820626561757479",
                ct1: "2c43aff25343fdbff864506f0818b9d87df84ea01b1a2144d23b4d40c26bf655fdf197fe40297a8aebeed5cc2d",
            },
            // A.2.1 DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305
            Vector {
                suite: DHKEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
                info: "4f6465206f6e2061204772656369616e2055726e",
                pk_rm: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
                sk_rm: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
                sk_em: "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
                enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
                aad0: "436f756e742d30",
                pt0: "4265617574792069732074727574682c20747275746820626561757479",
                ct0: "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
                aad1: "436f756e742d31",
                pt1: "4265617574792069732074727574682c20747275746820626561757479",
                ct1: "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
            },
            // A.3.1 DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM
            Vector {
                suite: DHKEM_P256_HKDF_SHA256_AES_128,
                info: "4f6465206f6e2061204772656369616e2055726e",
                pk_rm: "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
                sk_rm: "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
                sk_em: "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
                enc: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
                aad0: "436f756e742d30",
                pt0: "4265617574792069732074727574682c20747275746820626561757479",
                ct0: "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
                aad1: "436f756e742d31",
                pt1: "4265617574792069732074727574682c20747275746820626561757479",
                ct1: "fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06646e0329cbdf3c3cd655b28e82",
            },
            // DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
            Vector {
                suite: DHKEM_P256_HKDF_SHA256_AES_256,
                info: "4f6465206f6e2061204772656369616e2055726e",
                pk_rm: "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c",
                sk_rm: "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2",
                sk_em: "90345e3a1d116c1dd39ae76d95ab858c142223a63e44f8f85318cfa91a84858e",
                enc: "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
                aad0: "436f756e742d30",
                pt0: "4265617574792069732074727574682c20747275746820626561757479",
                ct0: "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
                aad1: "436f756e742d31",
                pt1: "4265617574792069732074727574682c20747275746820626561757479",
                ct1: "b4e7c90d1dd62cb563694956eb517ab55d5e7d1f6366a0066c04ababaa444dbaf60a30d7bb7d3e91b969762dee",
            },
            // DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305
            Vector {
                suite: DHKEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
                info: "4f6465206f6e2061204772656369616e2055726e",
                pk_rm: "04a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40bad9bb726f68a5c013806a790ec716ab8669f84f6b694596c2987cf35baba2a006",
                sk_rm: "a4d1c55836aa30f9b3fbb6ac98d338c877c2867dd3a77396d13f68d3ab150d3b",
                sk_em: "7550253e1147aae48839c1f8af80d2770fb7a4c763afe7d0afa7e0f42a5b3689",
                enc: "04c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824fc1559eac6fb9e3c70cd3193968994e7fe9781aa103f5b50e934b5b2f387e381291",
                aad0: "436f756e742d30",
                pt0: "4265617574792069732074727574682c20747275746820626561757479",
                ct0: "6469c41c5c81d3aa85432531ecf6460ec945bde1eb428cb2fedf7a29f5a685b4ccb0d057f03ea2952a27bb458b",
                aad1: "436f756e742d31",
                pt1: "4265617574792069732074727574682c20747275746820626561757479",
                ct1: "f1564199f7e0e110ec9c1bcdde332177fc35c1adf6e57f8d1df24022227ffa8716862dbda2b1dc546c9d114374",
            },
        ];

        for v in vectors {
            let info = hex::decode(v.info).unwrap();
            let pk_rm = HpkePublicKey(hex::decode(v.pk_rm).unwrap());
            let sk_rm = HpkePrivateKey::from(hex::decode(v.sk_rm).unwrap());
            let sk_em = hex::decode(v.sk_em).unwrap();
            let expected_enc = hex::decode(v.enc).unwrap();

            let (enc, mut sealer) = v
                .suite
                .setup_sealer_deterministic(&info, &pk_rm, &sk_em)
                .unwrap();
            assert_eq!(enc.0, expected_enc, "enc mismatch for {:?}", v.suite);

            let mut opener = v.suite.setup_opener(&enc, &info, &sk_rm).unwrap();

            let aad0 = hex::decode(v.aad0).unwrap();
            let pt0 = hex::decode(v.pt0).unwrap();
            let ct0_exp = hex::decode(v.ct0).unwrap();
            let ct0 = sealer.seal(&aad0, &pt0).unwrap();
            assert_eq!(ct0, ct0_exp, "ct0 mismatch for {:?}", v.suite);
            assert!(opener.open(b"wrong-aad", &ct0).is_err());
            assert_eq!(opener.open(&aad0, &ct0).unwrap(), pt0);

            let aad1 = hex::decode(v.aad1).unwrap();
            let pt1 = hex::decode(v.pt1).unwrap();
            let ct1_exp = hex::decode(v.ct1).unwrap();
            let ct1 = sealer.seal(&aad1, &pt1).unwrap();
            assert_eq!(ct1, ct1_exp, "ct1 mismatch for {:?}", v.suite);
            assert_eq!(opener.open(&aad1, &ct1).unwrap(), pt1);
        }
    }

    #[test]
    fn hpke_roundtrip_and_tamper_rejection_all_suites() {
        let info = b"Ode on a Grecian Urn";
        let aad0 = b"Count-0";
        let pt0 = b"Beauty is truth, truth beauty";
        let aad1 = b"Count-1";
        let pt1 = b"second message with incremented sequence";

        assert_eq!(HPKE_SUITES.len(), 6);
        for suite in HPKE_SUITES {
            let _ = format!("{suite:?}");
            let expected_pk_len = match suite.suite().kem {
                HpkeKem::DHKEM_X25519_HKDF_SHA256 => 32,
                HpkeKem::DHKEM_P256_HKDF_SHA256 => 65,
                other => panic!("unexpected kem {other:?}"),
            };
            let (pk, sk) = suite.generate_key_pair().expect("generate_key_pair");
            assert_eq!(pk.0.len(), expected_pk_len);
            if expected_pk_len == 65 {
                assert_eq!(pk.0[0], 0x04);
            }
            assert_eq!(sk.secret_bytes().len(), 32);

            // Single-shot seal/open
            let (enc, ct) = suite.seal(info, aad0, pt0, &pk).expect("seal");
            assert_eq!(enc.0.len(), expected_pk_len);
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

        // Invalid lengths (X25519)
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

        // Invalid P-256 public keys, compressed points, off-curve points, zero private key
        let p256_suite = DHKEM_P256_HKDF_SHA256_AES_128;
        let (p256_pk, p256_sk) = p256_suite.generate_key_pair().unwrap();
        assert!(p256_suite
            .setup_sealer(b"info", &HpkePublicKey(vec![]))
            .is_err());
        // Wrong prefix / compressed point (33 bytes)
        assert!(p256_suite
            .setup_sealer(b"info", &HpkePublicKey(vec![0x02u8; 33]))
            .is_err());
        // 65 bytes but wrong prefix
        let mut bad_prefix = p256_pk.0.clone();
        bad_prefix[0] = 0x02;
        assert!(p256_suite
            .setup_sealer(b"info", &HpkePublicKey(bad_prefix))
            .is_err());
        // 65 bytes with 0x04 prefix but off-curve point
        let mut off_curve = vec![0x04u8];
        off_curve.extend_from_slice(&[0x11u8; 64]);
        assert!(p256_suite
            .setup_sealer(b"info", &HpkePublicKey(off_curve.clone()))
            .is_err());
        assert!(p256_suite
            .setup_opener(&EncapsulatedSecret(off_curve), b"info", &p256_sk)
            .is_err());
        // All-zero private scalar must be rejected
        let (p256_enc, _) = p256_suite.setup_sealer(b"info", &p256_pk).unwrap();
        assert!(p256_suite
            .setup_opener(&p256_enc, b"info", &HpkePrivateKey::from(vec![0u8; 32]))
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

    /// Build a valid RFC 9849 `ECHConfigList` (DER + PEM) using a freshly generated
    /// `DHKEM(P-256, HKDF-SHA256)` keypair, advertising all 3 supported AEADs.
    fn generate_p256_ech_config(public_name: &str) -> (Vec<u8>, String, HpkePrivateKey) {
        let (pk, sk) = DHKEM_P256_HKDF_SHA256_AES_128.generate_key_pair().unwrap();
        assert_eq!(pk.0.len(), P256_UNCOMPRESSED_LEN);

        let mut contents = Vec::new();
        contents.push(7u8); // config_id
        contents.extend_from_slice(&0x0010u16.to_be_bytes()); // DHKEM(P-256, HKDF-SHA256)
        contents.extend_from_slice(&(pk.0.len() as u16).to_be_bytes());
        contents.extend_from_slice(&pk.0);
        contents.extend_from_slice(&12u16.to_be_bytes()); // 3 cipher suites
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.extend_from_slice(&0x0002u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.extend_from_slice(&0x0003u16.to_be_bytes());
        contents.push(0u8); // maximum_name_length
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions

        let mut ech_cfg = Vec::new();
        ech_cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
        ech_cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        ech_cfg.extend_from_slice(&contents);

        let mut list = Vec::new();
        list.extend_from_slice(&(ech_cfg.len() as u16).to_be_bytes());
        list.extend_from_slice(&ech_cfg);

        let pem = format!(
            "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----\n",
            STANDARD.encode(&list)
        );
        (list, pem, sk)
    }

    /// Build a syntactically valid ECHConfigList using P-384 KEM (`0x0011`, unsupported by our suites).
    fn p384_ech_config_pem() -> String {
        let mut contents = Vec::new();
        contents.push(1u8); // config_id
        contents.extend_from_slice(&0x0011u16.to_be_bytes()); // DHKEM(P-384, HKDF-SHA384)
        contents.extend_from_slice(&97u16.to_be_bytes());
        contents.push(0x04);
        contents.extend_from_slice(&[0x11u8; 96]);
        contents.extend_from_slice(&4u16.to_be_bytes());
        contents.extend_from_slice(&0x0002u16.to_be_bytes()); // HKDF-SHA384
        contents.extend_from_slice(&0x0002u16.to_be_bytes()); // AES-256-GCM
        contents.push(0u8);
        let name = b"p384.example.com";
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
    async fn wire_client_hello_p256_ech_hides_inner_sni() {
        let public_name = "outer-p256.example.com";
        let inner_name = "secret-p256-inner.example.org";
        let (configs_der, configs_pem, priv_key) = generate_p256_ech_config(public_name);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let tls_cfg = json!({
            "enabled": true,
            "insecure": true,
            "server_name": inner_name,
            "ech": {
                "enabled": true,
                "config": configs_pem,
            }
        });

        let client_task = tokio::spawn(async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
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
        assert_eq!(config_id, 7u8);
        assert_eq!(enc.len(), P256_UNCOMPRESSED_LEN);
        assert_eq!(enc[0], 0x04);
        assert!(p_end > p_start);

        let mut aad = ch_body.to_vec();
        aad[p_start..p_end].fill(0);
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&configs_der[2..]);
        let suite: &dyn Hpke = match aead_id {
            0x0001 => DHKEM_P256_HKDF_SHA256_AES_128,
            0x0002 => DHKEM_P256_HKDF_SHA256_AES_256,
            0x0003 => DHKEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
            other => panic!("unexpected aead_id {other:#x}"),
        };
        let encoded_inner = suite
            .open(
                &EncapsulatedSecret(enc),
                &info,
                &aad,
                &ch_body[p_start..p_end],
                &priv_key,
            )
            .expect("decrypt captured P-256 ECH payload");
        assert!(
            encoded_inner
                .windows(inner_name.len())
                .any(|w| w == inner_name.as_bytes()),
            "decrypted EncodedClientHelloInner must contain inner server_name"
        );
    }

    #[test]
    fn parse_https_svcb_dns_wire_ech_param() {
        let kp = crate::generate::generate_ech_keypair("public.example").unwrap();
        let ech_bytes = &kp.configs_der;

        let build_msg = |rtype: u16, answers: &[(&[u8], u32)]| -> Vec<u8> {
            let mut msg = Vec::new();
            // Header: ID=0x1234, QR=1|RD=1|RA=1 (0x8180), QDCOUNT=1, ANCOUNT=answers.len()
            msg.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01]);
            msg.extend_from_slice(&(answers.len() as u16).to_be_bytes());
            msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            let qname_offset = msg.len();
            msg.extend_from_slice(b"\x06secret\x07example\x00");
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());

            for (rdata, ttl) in answers {
                msg.extend_from_slice(&(0xc000u16 | (qname_offset as u16)).to_be_bytes());
                msg.extend_from_slice(&rtype.to_be_bytes());
                msg.extend_from_slice(&1u16.to_be_bytes());
                msg.extend_from_slice(&ttl.to_be_bytes());
                msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                msg.extend_from_slice(rdata);
            }
            msg
        };

        // 1. HTTPS (Type 65) ServiceMode with alpn(1) + ech(5)
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // SvcPriority = 1
        rdata.push(0x00); // TargetName = "."
        rdata.extend_from_slice(&1u16.to_be_bytes()); // alpn
        rdata.extend_from_slice(&3u16.to_be_bytes());
        rdata.extend_from_slice(b"\x02h2");
        rdata.extend_from_slice(&5u16.to_be_bytes()); // ech
        rdata.extend_from_slice(&(ech_bytes.len() as u16).to_be_bytes());
        rdata.extend_from_slice(ech_bytes);

        let msg = build_msg(65, &[(&rdata, 300)]);
        let (parsed_ech, ttl) = parse_https_svcb_ech_config_list(&msg)
            .unwrap()
            .expect("ech config present");
        assert_eq!(ttl, 300);
        assert_eq!(parsed_ech, *ech_bytes);
        parse_ech_config_list(&parsed_ech).unwrap();

        // 2. SVCB (Type 64) after an AliasMode (SvcPriority=0) record
        let alias_rdata = vec![0x00, 0x00, 0x03, b'c', b'd', b'n', 0x00];
        let svcb_msg = build_msg(64, &[(&alias_rdata, 60), (&rdata, 120)]);
        let (parsed_svcb, ttl_svcb) = parse_https_svcb_ech_config_list(&svcb_msg)
            .unwrap()
            .expect("ech config present in SVCB");
        assert_eq!(ttl_svcb, 120);
        assert_eq!(parsed_svcb, *ech_bytes);

        // 3. HTTPS RR without ech SvcParam -> Ok(None)
        let mut no_ech_rdata = Vec::new();
        no_ech_rdata.extend_from_slice(&1u16.to_be_bytes());
        no_ech_rdata.push(0x00);
        no_ech_rdata.extend_from_slice(&1u16.to_be_bytes());
        no_ech_rdata.extend_from_slice(&3u16.to_be_bytes());
        no_ech_rdata.extend_from_slice(b"\x02h2");
        assert!(
            parse_https_svcb_ech_config_list(&build_msg(65, &[(&no_ech_rdata, 60)]))
                .unwrap()
                .is_none()
        );

        // 4. Error cases: short header, non-zero RCODE, out-of-order SvcParams, compressed TargetName
        assert!(parse_https_svcb_ech_config_list(&[0u8; 8]).is_err());

        let mut nxdomain = msg.clone();
        nxdomain[3] = (nxdomain[3] & 0xf0) | 3; // NXDOMAIN
        assert!(parse_https_svcb_ech_config_list(&nxdomain).is_err());

        let mut bad_order = Vec::new();
        bad_order.extend_from_slice(&1u16.to_be_bytes());
        bad_order.push(0x00);
        bad_order.extend_from_slice(&5u16.to_be_bytes());
        bad_order.extend_from_slice(&1u16.to_be_bytes());
        bad_order.push(0xaa);
        bad_order.extend_from_slice(&1u16.to_be_bytes()); // key 1 after key 5
        bad_order.extend_from_slice(&1u16.to_be_bytes());
        bad_order.push(0xbb);
        assert!(parse_https_svcb_ech_config_list(&build_msg(65, &[(&bad_order, 60)])).is_err());

        let compressed_target = vec![0x00, 0x01, 0xc0, 0x0c];
        assert!(
            parse_https_svcb_ech_config_list(&build_msg(65, &[(&compressed_target, 60)])).is_err()
        );
    }

    #[tokio::test]
    async fn ech_validate_and_builder_matrix() {
        let kp = crate::generate::generate_ech_keypair("public.example.com").unwrap();
        let (_p256_der, p256_pem, _p256_sk) = generate_p256_ech_config("p256.example.com");
        let pem_lines: Vec<Value> = kp
            .configs_pem
            .lines()
            .map(|l| Value::String(l.to_string()))
            .collect();

        // 1. Valid client ECH: inline string (X25519 + P-256) and array of lines
        for cfg in [
            json!({"enabled": true, "server_name": "inner.example", "ech": {"enabled": true, "config": kp.configs_pem}}),
            json!({"enabled": true, "server_name": "inner.example", "ech": {"enabled": true, "config": p256_pem}}),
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

        // 5. Server side (inbound): enabled=true AND/OR key/key_path OR client-only fields -> error in validate_tls AND tls_acceptor/tls_accept
        for srv_cfg in [
            json!({"enabled": true, "ech": {"enabled": true}}),
            json!({"enabled": true, "ech": {"enabled": true, "key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"enabled": false, "key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"key_path": "/tmp/ech.key"}}),
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem}}),
            json!({"enabled": true, "ech": {"enabled": false, "config": kp.configs_pem}}),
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

        // 6. Wrong-side fields on client (both when enabled and disabled)
        for wrong in [
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem, "key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"enabled": true, "config": kp.configs_pem, "key_path": "/tmp/k.pem"}}),
            json!({"enabled": true, "ech": {"enabled": false, "key": kp.keys_pem}}),
            json!({"enabled": true, "ech": {"enabled": false, "key_path": "/tmp/k.pem"}}),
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
            p384_ech_config_pem(), // unsupported KEM (P-384)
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
