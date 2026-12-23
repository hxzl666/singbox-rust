/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire formats, cryptographic derivations, and state-machine
 * semantics in this file are derived from Psiphon Inc.'s `psiphon-tunnel-core`
 * (`psiphon/common/osl/`, `psiphon/common/sss/`, `psiphon/common/authPackage.go`,
 * `psiphon/common/crypto/nacl/secretbox/`, GPL-3.0-or-later) via clean-room
 * specification analysis.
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

//! Obfuscated Server List (OSL) and Server List Obfuscation Key (SLOK) pipeline.
//!
//! ## Implementation Status
//! - **Real implementation**:
//!   - OSL scheme/config, `OslRegistry`, `OslFileSpec`, and recursive `KeyShares`
//!     JSON + CBOR parsing and validation (`osl.go`).
//!   - HKDF-Expand-SHA256 SLOK key/ID derivation, deterministic `osl-file-key`
//!     and `osl-file-split-key-material-seed` derivation (`osl.go:deriveKeyHKDF`,
//!     `deriveSLOK`, `makeOSLFileSpec`).
//!   - AES-256-CTR deterministic key material reader (`osl.go:newSeededKeyMaterialReader`).
//!   - GF(2^8) Shamir secret sharing (`0x11b`, generator `0x03`, `sss/*`).
//!   - NaCl `secretbox` (HSalsa20 + Salsa20 + Poly1305, 24-byte zero nonce for
//!     OSL share/file encryption, verified against the standard NaCl test vector).
//!   - `AuthenticatedDataPackage` zlib decompression, JSON parsing, and
//!     `SHA256(signingPublicKey)` digest verification (`common/authPackage.go`).
//!   - Post-decryption newline-separated hex Psiphon server entry extraction
//!     (compatible with `psiphon-rust::ServerEntry` wire format).
//! - **Stubs**:
//!   - RSA-4096 PKCS#1 v1.5 SHA-256 signature verification inside
//!     `AuthenticatedDataPackage` is abstracted via [`PackageSignatureVerifier`];
//!     no production RSA PKIX verifier is wired (tests inject a mock/HMAC stub).
//!   - Remote HTTP resumable OSL registry/file download and persistent SQLite/DB
//!     SLOK storage are **NOT implemented** (in-memory [`SlokStore`] provided).
//! - **Unverified**:
//!   - **Not verified against real production Psiphon OSL/SLOK samples** (no
//!     real credentials or server-entry data touched). Verified via self-constructed
//!     end-to-end vectors and the standard NaCl `secretbox` test vector.

use crate::cbor::{self, CborError, CborValue, IntMapEncoder};
use aes::Aes256;
use base64::Engine as _;
use ctr::cipher::{KeyIvInit, StreamCipher};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use poly1305_08::universal_hash::KeyInit as PolyKeyInit;
use poly1305_08::Poly1305;
use rsa::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::Sha256 as RsaSha256;
use sha2_10::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::IpAddr;
use subtle::ConstantTimeEq;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Upstream constants (psiphon/common/osl/osl.go)
// ---------------------------------------------------------------------------

/// Length in bytes of MasterKey, SeedSpec.ID, SLOK ID/Key, and OSL file key (`osl.go:53`).
pub const KEY_LENGTH_BYTES: usize = 32;
/// Registry file name on OSL distribution hosts (`osl.go:54`).
pub const REGISTRY_FILENAME: &str = "osl-registry";
/// Filename prefix for encrypted OSL files (`osl.go:55`: `osl-%s`).
pub const OSL_FILENAME_PREFIX: &str = "osl-";
/// NaCl secretbox nonce size in bytes. OSL uses an all-zero 24-byte nonce (`osl.go:1722`).
pub const SECRETBOX_NONCE_LEN: usize = 24;
/// NaCl secretbox Poly1305 tag overhead in bytes (`secretbox.go:42`).
pub const SECRETBOX_OVERHEAD: usize = 16;
/// Maximum Shamir total share count accepted by upstream (`osl.go:1658`).
pub const SHAMIR_MAX_TOTAL: usize = 254;
/// HKDF context string for deterministic OSL file key derivation (`osl.go:1145`).
pub const OSL_FILE_KEY_DOMAIN: &[u8] = b"osl-file-key";
/// HKDF context string for deterministic split key-material seed (`osl.go:1151`).
pub const OSL_SPLIT_SEED_DOMAIN: &[u8] = b"osl-file-split-key-material-seed";
/// Conservative decompressed `AuthenticatedDataPackage` size limit (64 MiB,
/// matching `server_list::MAX_DECOMPRESSED_SIZE` to bound zip-bomb expansion).
pub const MAX_PACKAGE_DECOMPRESSED_SIZE: usize = 64 * 1024 * 1024;

/// Classified errors for OSL config, SLOK validation, decryption, and server entry extraction.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum OslError {
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("invalid CBOR: {0}")]
    InvalidCbor(#[from] CborError),
    #[error("invalid base64: {0}")]
    InvalidBase64(String),
    #[error("invalid hex: {0}")]
    InvalidHex(String),
    #[error("invalid master key length: expected {KEY_LENGTH_BYTES}, got {0}")]
    InvalidMasterKeyLen(usize),
    #[error("invalid seed spec ID length: expected {KEY_LENGTH_BYTES}, got {0}")]
    InvalidSeedSpecIdLen(usize),
    #[error("invalid SLOK ID length: expected {KEY_LENGTH_BYTES}, got {0}")]
    InvalidSlokIdLen(usize),
    #[error("invalid SLOK key length: expected {KEY_LENGTH_BYTES}, got {0}")]
    InvalidSlokKeyLen(usize),
    #[error("invalid seed/epoch configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid Shamir key split: total={total}, threshold={threshold}")]
    InvalidKeySplit { total: usize, threshold: usize },
    #[error("malformed KeyShares tree: {0}")]
    MalformedKeyShares(String),
    #[error("insufficient SLOKs to reassemble OSL key")]
    InsufficientSloks,
    #[error("NaCl secretbox decryption/authentication failed")]
    SecretboxAuthFailed,
    #[error("OSL ciphertext MD5 checksum mismatch")]
    Md5Mismatch,
    #[error("zlib decompression failed: {0}")]
    DecompressionFailed(String),
    #[error("decompressed package exceeds the {0} byte limit")]
    DecompressedTooLarge(usize),
    #[error("authenticated data package format error: {0}")]
    PackageFormat(String),
    #[error("signing public key SHA-256 digest mismatch")]
    PublicKeyDigestMismatch,
    #[error("package signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("server entry decode error on line {line}: {reason}")]
    ServerEntryDecode { line: usize, reason: String },
}

// ---------------------------------------------------------------------------
// HKDF-Expand-SHA256 & Deterministic AES-256-CTR Key Material Reader
// ---------------------------------------------------------------------------

/// Single-block HKDF-Expand (RFC 5869, SHA-256, `L = 32`) matching `osl.go:1645-1655`.
///
/// Computes `HMAC-SHA256(key = prk, msg = concat(context_parts...) || 0x01)`.
///
/// Upstream `osl.go:deriveKeyHKDF` is intentionally **Expand-only** (it is
/// documented as "implements HKDF-Expand as defined in RFC 5869 where
/// masterKey = PRK, context = info, and L = 32" and carries a
/// `// TODO: use golang.org/x/crypto/hkdf?` comment); it does **not** perform
/// the Extract step used by `inproxy`'s `hkdf.New` wrapper. The apparent
/// contradiction with `inproxy.rs` is therefore intentional upstream behavior:
/// OSL/SLOK derivation uses this Expand-only HMAC construction.
pub fn hkdf_expand_sha256(prk: &[u8; KEY_LENGTH_BYTES], context_parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk).expect("HMAC accepts 32-byte key");
    for part in context_parts {
        mac.update(part);
    }
    mac.update(&[0x01]);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Derive a [`Slok`] (32-byte ID and 32-byte key) from scheme master key,
/// propagation channel ID, seed spec ID, and UTC timestamp in nanoseconds (`osl.go:753-774`).
pub fn derive_slok(
    master_key: &[u8; KEY_LENGTH_BYTES],
    propagation_channel_id: &str,
    seed_spec_id: &[u8; KEY_LENGTH_BYTES],
    slok_time_unix_nanos: i64,
) -> Slok {
    let time_le = (slok_time_unix_nanos as u64).to_le_bytes();
    let key = hkdf_expand_sha256(
        master_key,
        &[propagation_channel_id.as_bytes(), seed_spec_id, &time_le],
    );
    let id = hkdf_expand_sha256(master_key, &[&key]);
    Slok { id, key }
}

/// Encode the scheme split structure (`16 * (1 + key_splits.len())` little-endian bytes)
/// used as HKDF context in `osl.go:1132-1141`.
pub fn encode_split_structure(
    seed_spec_count: usize,
    seed_spec_threshold: usize,
    key_splits: &[KeySplit],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 * (1 + key_splits.len()));
    out.extend_from_slice(&(seed_spec_count as u64).to_le_bytes());
    out.extend_from_slice(&(seed_spec_threshold as u64).to_le_bytes());
    for split in key_splits {
        out.extend_from_slice(&(split.total as u64).to_le_bytes());
        out.extend_from_slice(&(split.threshold as u64).to_le_bytes());
    }
    out
}

/// Derive the deterministic 32-byte OSL file encryption key (`osl.go:1143-1147`).
pub fn derive_osl_file_key(
    master_key: &[u8; KEY_LENGTH_BYTES],
    split_structure: &[u8],
    osl_id: &[u8; KEY_LENGTH_BYTES],
) -> [u8; KEY_LENGTH_BYTES] {
    hkdf_expand_sha256(master_key, &[split_structure, OSL_FILE_KEY_DOMAIN, osl_id])
}

/// Derive the deterministic 32-byte AES-CTR seed for key-splitting (`osl.go:1149-1153`).
pub fn derive_split_material_seed(
    master_key: &[u8; KEY_LENGTH_BYTES],
    split_structure: &[u8],
    osl_id: &[u8; KEY_LENGTH_BYTES],
) -> [u8; KEY_LENGTH_BYTES] {
    hkdf_expand_sha256(master_key, &[split_structure, OSL_SPLIT_SEED_DOMAIN, osl_id])
}

/// Deterministic AES-256-CTR stream reader with all-zero 16-byte IV, matching
/// Go's `newSeededKeyMaterialReader` (`osl.go:1625-1643`).
pub struct SeededKeyMaterialReader {
    cipher: ctr::Ctr128BE<Aes256>,
}

impl SeededKeyMaterialReader {
    pub fn new(seed: &[u8; KEY_LENGTH_BYTES]) -> Self {
        let iv = [0u8; 16];
        Self {
            cipher: ctr::Ctr128BE::<Aes256>::new(seed.into(), (&iv).into()),
        }
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0u8);
        self.cipher.apply_keystream(dest);
    }

    pub fn next_byte(&mut self) -> u8 {
        let mut b = [0u8; 1];
        self.fill_bytes(&mut b);
        b[0]
    }
}

// ---------------------------------------------------------------------------
// GF(2^8) Shamir Secret Sharing (psiphon/common/sss/*)
// ---------------------------------------------------------------------------

/// GF(2^8) multiplication modulo irreducible polynomial `0x11b` (`x^8 + x^4 + x^3 + x + 1`).
#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    acc
}

/// GF(2^8) multiplicative inverse (`a^254` in GF(2^8), 0 maps to 0).
#[inline]
fn gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = gf256_mul(result, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    result
}

#[inline]
fn gf256_div(a: u8, b: u8) -> u8 {
    assert_ne!(b, 0, "GF(2^8) division by zero");
    if a == 0 {
        return 0;
    }
    gf256_mul(a, gf256_inv(b))
}

fn poly_eval(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf256_mul(acc, x) ^ c;
    }
    acc
}

/// Validate Shamir split parameters (`osl.go:1657-1662`).
pub fn is_valid_shamir_split(total: usize, threshold: usize) -> bool {
    (1..=SHAMIR_MAX_TOTAL).contains(&total) && (1..=total).contains(&threshold)
}

/// Split `secret` into `total` shares with threshold `threshold` over GF(2^8),
/// consuming polynomial coefficients from `reader` in the exact order used by
/// `psiphon/common/sss/sss.go` and `osl.go:1665-1695`.
pub fn shamir_split(
    secret: &[u8],
    total: usize,
    threshold: usize,
    reader: &mut SeededKeyMaterialReader,
) -> Result<Vec<Vec<u8>>, OslError> {
    if !is_valid_shamir_split(total, threshold) {
        return Err(OslError::InvalidKeySplit { total, threshold });
    }
    if threshold == 1 {
        return Ok(vec![secret.to_vec(); total]);
    }

    let degree = threshold - 1;
    let mut shares = vec![Vec::with_capacity(secret.len()); total];
    let mut coeffs = vec![0u8; threshold];

    for &secret_byte in secret {
        coeffs[0] = secret_byte;
        if degree > 1 {
            reader.fill_bytes(&mut coeffs[1..degree]);
        }
        // Highest-degree coefficient must be non-zero (`polynomial.go:30-39`).
        loop {
            let b = reader.next_byte();
            if b != 0 {
                coeffs[degree] = b;
                break;
            }
        }
        for (idx, share) in shares.iter_mut().enumerate() {
            let x = (idx + 1) as u8;
            share.push(poly_eval(&coeffs, x));
        }
    }

    Ok(shares)
}

/// Combine 1-indexed shares (stored at 0-based slice positions where `Some` is present)
/// via Lagrange interpolation at `x = 0` (`osl.go:1697-1715`, `sss/sss.go:95-115`).
pub fn shamir_combine(shares: &[Option<Vec<u8>>]) -> Result<Vec<u8>, OslError> {
    if shares.len() > SHAMIR_MAX_TOTAL {
        return Err(OslError::InvalidKeySplit {
            total: shares.len(),
            threshold: 0,
        });
    }
    if shares.len() == 1 {
        return shares[0]
            .clone()
            .ok_or(OslError::InsufficientSloks);
    }
    let present: Vec<(u8, &[u8])> = shares
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let x = u8::try_from(i + 1).map_err(|_| OslError::InvalidKeySplit {
                total: shares.len(),
                threshold: 0,
            })?;
            Ok(s.as_deref().map(|bytes| (x, bytes)))
        })
        .collect::<Result<Vec<_>, OslError>>()?
        .into_iter()
        .flatten()
        .collect();
    if present.is_empty() {
        return Err(OslError::InsufficientSloks);
    }
    let secret_len = present[0].1.len();
    if present.iter().any(|(_, s)| s.len() != secret_len) {
        return Err(OslError::MalformedKeyShares(
            "inconsistent decrypted share lengths".into(),
        ));
    }

    let mut secret = vec![0u8; secret_len];
    for (byte_idx, out) in secret.iter_mut().enumerate() {
        let mut value = 0u8;
        for (i, &(xi, si)) in present.iter().enumerate() {
            let mut weight = 1u8;
            for (j, &(xj, _)) in present.iter().enumerate() {
                if i != j {
                    let top = xj; // 0 ^ xj
                    let bottom = xi ^ xj;
                    weight = gf256_mul(weight, gf256_div(top, bottom));
                }
            }
            value ^= gf256_mul(weight, si[byte_idx]);
        }
        *out = value;
    }
    Ok(secret)
}

// ---------------------------------------------------------------------------
// NaCl secretbox (XSalsa20-Poly1305, psiphon/common/crypto/nacl/secretbox)
// ---------------------------------------------------------------------------

const SALSA_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn salsa20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[b] ^= state[a].wrapping_add(state[d]).rotate_left(7);
    state[c] ^= state[b].wrapping_add(state[a]).rotate_left(9);
    state[d] ^= state[c].wrapping_add(state[b]).rotate_left(13);
    state[a] ^= state[d].wrapping_add(state[c]).rotate_left(18);
}

fn salsa20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column rounds
        salsa20_quarter_round(x, 0, 4, 8, 12);
        salsa20_quarter_round(x, 5, 9, 13, 1);
        salsa20_quarter_round(x, 10, 14, 2, 6);
        salsa20_quarter_round(x, 15, 3, 7, 11);
        // Row rounds
        salsa20_quarter_round(x, 0, 1, 2, 3);
        salsa20_quarter_round(x, 5, 6, 7, 4);
        salsa20_quarter_round(x, 10, 11, 8, 9);
        salsa20_quarter_round(x, 15, 12, 13, 14);
    }
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut x = [
        SALSA_SIGMA[0],
        read_u32_le(&key[0..4]),
        read_u32_le(&key[4..8]),
        read_u32_le(&key[8..12]),
        read_u32_le(&key[12..16]),
        SALSA_SIGMA[1],
        read_u32_le(&nonce16[0..4]),
        read_u32_le(&nonce16[4..8]),
        read_u32_le(&nonce16[8..12]),
        read_u32_le(&nonce16[12..16]),
        SALSA_SIGMA[2],
        read_u32_le(&key[16..20]),
        read_u32_le(&key[20..24]),
        read_u32_le(&key[24..28]),
        read_u32_le(&key[28..32]),
        SALSA_SIGMA[3],
    ];
    salsa20_rounds(&mut x);
    let words = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]];
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn salsa20_block(subkey: &[u8; 32], nonce8: &[u8; 8], counter: u64) -> [u8; 64] {
    let init = [
        SALSA_SIGMA[0],
        read_u32_le(&subkey[0..4]),
        read_u32_le(&subkey[4..8]),
        read_u32_le(&subkey[8..12]),
        read_u32_le(&subkey[12..16]),
        SALSA_SIGMA[1],
        read_u32_le(&nonce8[0..4]),
        read_u32_le(&nonce8[4..8]),
        (counter & 0xffff_ffff) as u32,
        (counter >> 32) as u32,
        SALSA_SIGMA[2],
        read_u32_le(&subkey[16..20]),
        read_u32_le(&subkey[20..24]),
        read_u32_le(&subkey[24..28]),
        read_u32_le(&subkey[28..32]),
        SALSA_SIGMA[3],
    ];
    let mut x = init;
    salsa20_rounds(&mut x);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// NaCl `crypto_secretbox` (XSalsa20-Poly1305) encryption: returns `16-byte tag || ciphertext`.
pub fn secretbox_seal(
    key: &[u8; KEY_LENGTH_BYTES],
    nonce: &[u8; SECRETBOX_NONCE_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut nonce16 = [0u8; 16];
    nonce16.copy_from_slice(&nonce[..16]);
    let mut nonce8 = [0u8; 8];
    nonce8.copy_from_slice(&nonce[16..24]);

    let subkey = hsalsa20(key, &nonce16);
    let first_block = salsa20_block(&subkey, &nonce8, 0);

    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&first_block[..32]);

    let mut out = vec![0u8; SECRETBOX_OVERHEAD + plaintext.len()];
    let ct = &mut out[SECRETBOX_OVERHEAD..];

    let first_len = plaintext.len().min(32);
    for i in 0..first_len {
        ct[i] = plaintext[i] ^ first_block[32 + i];
    }

    let mut offset = first_len;
    let mut counter = 1u64;
    while offset < plaintext.len() {
        let block = salsa20_block(&subkey, &nonce8, counter);
        let chunk = (plaintext.len() - offset).min(64);
        for i in 0..chunk {
            ct[offset + i] = plaintext[offset + i] ^ block[i];
        }
        offset += chunk;
        counter += 1;
    }

    let poly = Poly1305::new((&poly_key).into());
    let tag = poly.compute_unpadded(ct);
    out[..SECRETBOX_OVERHEAD].copy_from_slice(&tag);
    out
}

/// NaCl `crypto_secretbox_open` (XSalsa20-Poly1305) authenticated decryption.
pub fn secretbox_open(
    key: &[u8; KEY_LENGTH_BYTES],
    nonce: &[u8; SECRETBOX_NONCE_LEN],
    boxed: &[u8],
) -> Result<Vec<u8>, OslError> {
    if boxed.len() < SECRETBOX_OVERHEAD {
        return Err(OslError::SecretboxAuthFailed);
    }
    let (given_tag, ct) = boxed.split_at(SECRETBOX_OVERHEAD);

    let mut nonce16 = [0u8; 16];
    nonce16.copy_from_slice(&nonce[..16]);
    let mut nonce8 = [0u8; 8];
    nonce8.copy_from_slice(&nonce[16..24]);

    let subkey = hsalsa20(key, &nonce16);
    let first_block = salsa20_block(&subkey, &nonce8, 0);

    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&first_block[..32]);

    let poly = Poly1305::new((&poly_key).into());
    let expected_tag = poly.compute_unpadded(ct);
    if !bool::from(expected_tag.as_slice().ct_eq(given_tag)) {
        return Err(OslError::SecretboxAuthFailed);
    }

    let mut plaintext = vec![0u8; ct.len()];
    let first_len = ct.len().min(32);
    for i in 0..first_len {
        plaintext[i] = ct[i] ^ first_block[32 + i];
    }

    let mut offset = first_len;
    let mut counter = 1u64;
    while offset < ct.len() {
        let block = salsa20_block(&subkey, &nonce8, counter);
        let chunk = (ct.len() - offset).min(64);
        for i in 0..chunk {
            plaintext[offset + i] = ct[offset + i] ^ block[i];
        }
        offset += chunk;
        counter += 1;
    }
    Ok(plaintext)
}

/// OSL convenience wrapper using the fixed all-zero 24-byte nonce (`osl.go:1718-1740`).
pub fn osl_box(key: &[u8; KEY_LENGTH_BYTES], plaintext: &[u8]) -> Vec<u8> {
    secretbox_seal(key, &[0u8; SECRETBOX_NONCE_LEN], plaintext)
}

/// OSL convenience wrapper using the fixed all-zero 24-byte nonce (`osl.go:1730-1740`).
pub fn osl_unbox(key: &[u8; KEY_LENGTH_BYTES], boxed: &[u8]) -> Result<Vec<u8>, OslError> {
    secretbox_open(key, &[0u8; SECRETBOX_NONCE_LEN], boxed)
}

// ---------------------------------------------------------------------------
// OSL Config, SLOK, Registry, KeyShares Data Structures
// ---------------------------------------------------------------------------

/// A single Server List Obfuscation Key (`osl.go:258-261`).
#[derive(Clone, PartialEq, Eq)]
pub struct Slok {
    pub id: [u8; KEY_LENGTH_BYTES],
    pub key: [u8; KEY_LENGTH_BYTES],
}

impl Slok {
    pub fn from_slices(id: &[u8], key: &[u8]) -> Result<Self, OslError> {
        if id.len() != KEY_LENGTH_BYTES {
            return Err(OslError::InvalidSlokIdLen(id.len()));
        }
        if key.len() != KEY_LENGTH_BYTES {
            return Err(OslError::InvalidSlokKeyLen(key.len()));
        }
        let mut id_arr = [0u8; KEY_LENGTH_BYTES];
        let mut key_arr = [0u8; KEY_LENGTH_BYTES];
        id_arr.copy_from_slice(id);
        key_arr.copy_from_slice(key);
        Ok(Self {
            id: id_arr,
            key: key_arr,
        })
    }

    pub fn from_base64(id_b64: &str, key_b64: &str) -> Result<Self, OslError> {
        let id = base64::engine::general_purpose::STANDARD
            .decode(id_b64)
            .map_err(|e| OslError::InvalidBase64(e.to_string()))?;
        let key = base64::engine::general_purpose::STANDARD
            .decode(key_b64)
            .map_err(|e| OslError::InvalidBase64(e.to_string()))?;
        Self::from_slices(&id, &key)
    }
}

impl fmt::Debug for Slok {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Slok")
            .field("id", &hex::encode(self.id))
            .field("key", &"<redacted>")
            .finish()
    }
}

/// In-memory SLOK store (stub replacement for tunnel-core's SQLite client datastore).
#[derive(Debug, Default, Clone)]
pub struct SlokStore {
    by_id: HashMap<[u8; KEY_LENGTH_BYTES], [u8; KEY_LENGTH_BYTES]>,
}

impl SlokStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, slok: Slok) {
        self.by_id.insert(slok.id, slok.key);
    }

    pub fn get(&self, id: &[u8]) -> Option<[u8; KEY_LENGTH_BYTES]> {
        if id.len() != KEY_LENGTH_BYTES {
            return None;
        }
        let mut arr = [0u8; KEY_LENGTH_BYTES];
        arr.copy_from_slice(id);
        self.by_id.get(&arr).copied()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// `KeySplit` (`osl.go:196-199`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySplit {
    #[serde(rename = "Total")]
    pub total: usize,
    #[serde(rename = "Threshold")]
    pub threshold: usize,
}

/// `TrafficValues` (`osl.go:167-171`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficValues {
    #[serde(rename = "BytesRead", default)]
    pub bytes_read: i64,
    #[serde(rename = "BytesWritten", default)]
    pub bytes_written: i64,
    #[serde(rename = "PortForwardDurationNanoseconds", default)]
    pub port_forward_duration_nanoseconds: i64,
}

/// `SeedSpec` (`osl.go:150-157`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedSpec {
    pub description: String,
    pub id: [u8; KEY_LENGTH_BYTES],
    pub upstream_subnets: Vec<String>,
    pub upstream_asns: Vec<String>,
    pub targets: TrafficValues,
}

/// `Scheme` (`osl.go:71-141`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OslScheme {
    /// Epoch in Unix nanoseconds (UTC, aligned to `seed_period_nanoseconds`).
    pub epoch_unix_nanos: i64,
    pub pave_data_osl_count: usize,
    pub regions: Vec<String>,
    pub propagation_channel_ids: Vec<String>,
    pub master_key: [u8; KEY_LENGTH_BYTES],
    pub seed_specs: Vec<SeedSpec>,
    pub seed_spec_threshold: usize,
    pub seed_period_nanoseconds: i64,
    pub seed_period_key_splits: Vec<KeySplit>,
}

impl OslScheme {
    /// Validate scheme invariants matching `osl.go:LoadConfig` (lines 304-396).
    pub fn validate(&self) -> Result<(), OslError> {
        if self.seed_period_nanoseconds <= 0 {
            return Err(OslError::InvalidConfig(
                "SeedPeriodNanoseconds must be > 0".into(),
            ));
        }
        if self.epoch_unix_nanos.rem_euclid(self.seed_period_nanoseconds) != 0 {
            return Err(OslError::InvalidConfig(
                "Epoch must be a multiple of SeedPeriodNanoseconds".into(),
            ));
        }
        if !is_valid_shamir_split(self.seed_specs.len(), self.seed_spec_threshold) {
            return Err(OslError::InvalidKeySplit {
                total: self.seed_specs.len(),
                threshold: self.seed_spec_threshold,
            });
        }
        if self.seed_period_key_splits.is_empty() {
            return Err(OslError::InvalidConfig(
                "SeedPeriodKeySplits must contain at least one level".into(),
            ));
        }
        for split in &self.seed_period_key_splits {
            if !is_valid_shamir_split(split.total, split.threshold) {
                return Err(OslError::InvalidKeySplit {
                    total: split.total,
                    threshold: split.threshold,
                });
            }
        }
        for spec in &self.seed_specs {
            let mut seen = HashSet::new();
            for asn in &spec.upstream_asns {
                if !seen.insert(asn) {
                    return Err(OslError::InvalidConfig(format!(
                        "duplicate upstream ASN `{asn}`"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Total duration of one OSL in nanoseconds (`osl.go:780-788`).
    pub fn osl_duration_nanos(&self) -> Option<i64> {
        let mut periods: i64 = 1;
        for split in &self.seed_period_key_splits {
            periods = periods.checked_mul(split.total as i64)?;
        }
        periods.checked_mul(self.seed_period_nanoseconds)
    }

    /// Derive a SLOK for `(propagation_channel_id, seed_spec_index, slok_time_unix_nanos)`.
    pub fn derive_slok(
        &self,
        propagation_channel_id: &str,
        seed_spec_index: usize,
        slok_time_unix_nanos: i64,
    ) -> Result<Slok, OslError> {
        let spec = self.seed_specs.get(seed_spec_index).ok_or_else(|| {
            OslError::InvalidConfig(format!("seed spec index {seed_spec_index} out of bounds"))
        })?;
        Ok(derive_slok(
            &self.master_key,
            propagation_channel_id,
            &spec.id,
            slok_time_unix_nanos,
        ))
    }

    /// Deterministically construct `(file_key, OslFileSpec)` for `first_slok_time_unix_nanos`,
    /// matching `osl.go:makeOSLFileSpec` (lines 1105-1280).
    pub fn make_osl_file_spec(
        &self,
        propagation_channel_id: &str,
        first_slok_time_unix_nanos: i64,
    ) -> Result<([u8; KEY_LENGTH_BYTES], OslFileSpec), OslError> {
        self.validate()?;
        let first_slok = self.derive_slok(propagation_channel_id, 0, first_slok_time_unix_nanos)?;
        let osl_id = first_slok.id;

        let split_structure = encode_split_structure(
            self.seed_specs.len(),
            self.seed_spec_threshold,
            &self.seed_period_key_splits,
        );
        let file_key = derive_osl_file_key(&self.master_key, &split_structure, &osl_id);
        let split_seed = derive_split_material_seed(&self.master_key, &split_structure, &osl_id);

        let mut reader = SeededKeyMaterialReader::new(&split_seed);
        let mut next_slok_time = first_slok_time_unix_nanos;
        let key_shares = self.divide_key(
            &mut reader,
            &file_key,
            &self.seed_period_key_splits,
            propagation_channel_id,
            &mut next_slok_time,
        )?;

        Ok((
            file_key,
            OslFileSpec {
                id: osl_id.to_vec(),
                key_shares,
                md5_sum: None,
            },
        ))
    }

    fn divide_key(
        &self,
        reader: &mut SeededKeyMaterialReader,
        key: &[u8; KEY_LENGTH_BYTES],
        key_splits: &[KeySplit],
        propagation_channel_id: &str,
        next_slok_time: &mut i64,
    ) -> Result<KeyShares, OslError> {
        let idx = key_splits.len() - 1;
        let split = key_splits[idx];
        let shares = shamir_split(key, split.total, split.threshold, reader)?;

        let mut boxed_shares = Vec::with_capacity(shares.len());
        let mut child_shares = Vec::with_capacity(shares.len());

        for share in &shares {
            let mut share_key = [0u8; KEY_LENGTH_BYTES];
            reader.fill_bytes(&mut share_key);

            let child = if idx > 0 {
                self.divide_key(
                    reader,
                    &share_key,
                    &key_splits[..idx],
                    propagation_channel_id,
                    next_slok_time,
                )?
            } else {
                let leaf = self.divide_key_with_seed_specs(
                    reader,
                    &share_key,
                    propagation_channel_id,
                    *next_slok_time,
                )?;
                *next_slok_time = next_slok_time
                    .checked_add(self.seed_period_nanoseconds)
                    .ok_or_else(|| OslError::InvalidConfig("timestamp overflow".into()))?;
                leaf
            };
            child_shares.push(child);
            boxed_shares.push(osl_box(&share_key, share));
        }

        Ok(KeyShares {
            threshold: split.threshold,
            boxed_shares,
            slok_ids: Vec::new(),
            key_shares: child_shares,
        })
    }

    fn divide_key_with_seed_specs(
        &self,
        reader: &mut SeededKeyMaterialReader,
        key: &[u8; KEY_LENGTH_BYTES],
        propagation_channel_id: &str,
        slok_time: i64,
    ) -> Result<KeyShares, OslError> {
        let shares = shamir_split(key, self.seed_specs.len(), self.seed_spec_threshold, reader)?;
        let mut boxed_shares = Vec::with_capacity(self.seed_specs.len());
        let mut slok_ids = Vec::with_capacity(self.seed_specs.len());

        for (i, spec) in self.seed_specs.iter().enumerate() {
            let slok = derive_slok(
                &self.master_key,
                propagation_channel_id,
                &spec.id,
                slok_time,
            );
            boxed_shares.push(osl_box(&slok.key, &shares[i]));
            slok_ids.push(slok.id.to_vec());
        }

        Ok(KeyShares {
            threshold: self.seed_spec_threshold,
            boxed_shares,
            slok_ids,
            key_shares: Vec::new(),
        })
    }
}

/// OSL Registry (`osl.go:802-804`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OslRegistry {
    pub file_specs: Vec<OslFileSpec>,
}

/// OSL FileSpec (`osl.go:817-821`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OslFileSpec {
    pub id: Vec<u8>,
    pub key_shares: KeyShares,
    pub md5_sum: Option<Vec<u8>>,
}

/// Recursive `KeyShares` tree (`osl.go:832-837`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyShares {
    pub threshold: usize,
    pub boxed_shares: Vec<Vec<u8>>,
    pub slok_ids: Vec<Vec<u8>>,
    pub key_shares: Vec<KeyShares>,
}

impl KeyShares {
    /// Validate structural invariants matching `osl.go:1289-1293` and
    /// `isValidShamirSplit` (`total <= 254`, `1 <= threshold <= total`).
    pub fn validate(&self) -> Result<(), OslError> {
        if self.threshold == 0 {
            return Err(OslError::MalformedKeyShares("threshold must be > 0".into()));
        }
        if self.boxed_shares.len() > SHAMIR_MAX_TOTAL
            || self.slok_ids.len() > SHAMIR_MAX_TOTAL
            || self.key_shares.len() > SHAMIR_MAX_TOTAL
        {
            return Err(OslError::InvalidKeySplit {
                total: self
                    .boxed_shares
                    .len()
                    .max(self.slok_ids.len())
                    .max(self.key_shares.len()),
                threshold: self.threshold,
            });
        }
        if !is_valid_shamir_split(self.boxed_shares.len(), self.threshold) {
            return Err(OslError::InvalidKeySplit {
                total: self.boxed_shares.len(),
                threshold: self.threshold,
            });
        }
        let has_sloks = !self.slok_ids.is_empty();
        let has_children = !self.key_shares.is_empty();
        if has_sloks && has_children {
            return Err(OslError::MalformedKeyShares(
                "node cannot contain both SLOKIDs and child KeyShares".into(),
            ));
        }
        if !has_sloks && !has_children {
            return Err(OslError::MalformedKeyShares(
                "node must contain either SLOKIDs or child KeyShares".into(),
            ));
        }
        if has_sloks && self.slok_ids.len() != self.boxed_shares.len() {
            return Err(OslError::MalformedKeyShares(
                "SLOKIDs length mismatch with BoxedShares".into(),
            ));
        }
        if has_children && self.key_shares.len() != self.boxed_shares.len() {
            return Err(OslError::MalformedKeyShares(
                "child KeyShares length mismatch with BoxedShares".into(),
            ));
        }
        if self.threshold > self.boxed_shares.len() {
            return Err(OslError::MalformedKeyShares(
                "threshold exceeds share count".into(),
            ));
        }
        for child in &self.key_shares {
            child.validate()?;
        }
        Ok(())
    }

    /// Check whether `store` holds enough SLOKs to unlock this tree without performing
    /// any decryption (`osl.go:reassembleKey(lookup, false)`).
    pub fn can_reassemble(&self, store: &SlokStore) -> Result<bool, OslError> {
        let (ok, _) = self.reassemble_inner(store, false)?;
        Ok(ok)
    }

    /// Recursively unbox shares and Shamir-combine them to recover the 32-byte OSL file key
    /// (`osl.go:reassembleKey(lookup, true)`).
    pub fn reassemble_key(&self, store: &SlokStore) -> Result<[u8; KEY_LENGTH_BYTES], OslError> {
        let (ok, key_opt) = self.reassemble_inner(store, true)?;
        if !ok {
            return Err(OslError::InsufficientSloks);
        }
        let key = key_opt.ok_or(OslError::InsufficientSloks)?;
        if key.len() != KEY_LENGTH_BYTES {
            return Err(OslError::InvalidSlokKeyLen(key.len()));
        }
        let mut out = [0u8; KEY_LENGTH_BYTES];
        out.copy_from_slice(&key);
        Ok(out)
    }

    fn reassemble_inner(
        &self,
        store: &SlokStore,
        unbox_key: bool,
    ) -> Result<(bool, Option<Vec<u8>>), OslError> {
        self.validate()?;

        let mut share_count = 0usize;
        let mut shares: Vec<Option<Vec<u8>>> = if unbox_key {
            vec![None; self.boxed_shares.len()]
        } else {
            Vec::new()
        };

        if !self.slok_ids.is_empty() {
            for i in 0..self.slok_ids.len() {
                if share_count >= self.threshold {
                    break;
                }
                let Some(slok_key) = store.get(&self.slok_ids[i]) else {
                    continue;
                };
                share_count += 1;
                if unbox_key {
                    let decrypted = osl_unbox(&slok_key, &self.boxed_shares[i])?;
                    shares[i] = Some(decrypted);
                }
            }
        } else {
            for i in 0..self.key_shares.len() {
                if share_count >= self.threshold {
                    break;
                }
                let (ok, child_key_opt) = self.key_shares[i].reassemble_inner(store, unbox_key)?;
                if !ok {
                    continue;
                }
                share_count += 1;
                if unbox_key {
                    let child_key = child_key_opt.ok_or(OslError::InsufficientSloks)?;
                    if child_key.len() != KEY_LENGTH_BYTES {
                        return Err(OslError::InvalidSlokKeyLen(child_key.len()));
                    }
                    let mut key_arr = [0u8; KEY_LENGTH_BYTES];
                    key_arr.copy_from_slice(&child_key);
                    let decrypted = osl_unbox(&key_arr, &self.boxed_shares[i])?;
                    shares[i] = Some(decrypted);
                }
            }
        }

        if share_count < self.threshold {
            return Ok((false, None));
        }
        if !unbox_key {
            return Ok((true, None));
        }
        let combined = shamir_combine(&shares)?;
        Ok((true, Some(combined)))
    }

    /// Encode to compact CBOR (`1:Threshold, 2:BoxedShares, 3:SLOKIDs, 4:KeyShares`).
    pub fn to_cbor(&self) -> CborValue {
        let mut m = IntMapEncoder::new();
        m.insert_u64_if_nonzero(1, self.threshold as u64);
        if !self.boxed_shares.is_empty() {
            m.insert(
                2,
                CborValue::Array(
                    self.boxed_shares
                        .iter()
                        .map(|b| CborValue::Bytes(b.clone()))
                        .collect(),
                ),
            );
        }
        if !self.slok_ids.is_empty() {
            m.insert(
                3,
                CborValue::Array(
                    self.slok_ids
                        .iter()
                        .map(|b| CborValue::Bytes(b.clone()))
                        .collect(),
                ),
            );
        }
        if !self.key_shares.is_empty() {
            m.insert(
                4,
                CborValue::Array(self.key_shares.iter().map(KeyShares::to_cbor).collect()),
            );
        }
        m.finish()
    }

    pub fn from_cbor(v: CborValue) -> Result<Self, OslError> {
        let mut m = v.into_int_map()?;
        let threshold = match m.remove(&1) {
            Some(v) => usize::try_from(v.as_u64()?)
                .map_err(|_| OslError::MalformedKeyShares("threshold overflow".into()))?,
            None => 0,
        };
        let boxed_shares = decode_cbor_bytes_list(m.remove(&2))?;
        let slok_ids = decode_cbor_bytes_list(m.remove(&3))?;
        let key_shares = match m.remove(&4) {
            Some(v) => {
                let mut out = Vec::new();
                for item in v.as_array()? {
                    out.push(KeyShares::from_cbor(item.clone())?);
                }
                out
            }
            None => Vec::new(),
        };
        let shares = Self {
            threshold,
            boxed_shares,
            slok_ids,
            key_shares,
        };
        shares.validate()?;
        Ok(shares)
    }
}

fn decode_cbor_bytes_list(val: Option<CborValue>) -> Result<Vec<Vec<u8>>, OslError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in v.as_array()? {
        out.push(item.as_bytes()?.to_vec());
    }
    Ok(out)
}

impl OslFileSpec {
    pub fn hex_id(&self) -> String {
        hex::encode(&self.id)
    }

    pub fn filename(&self) -> String {
        format!("{OSL_FILENAME_PREFIX}{}", self.hex_id())
    }

    /// Encode to compact CBOR (`1:ID, 2:KeyShares, 3:MD5Sum`).
    pub fn to_cbor_bytes(&self) -> Vec<u8> {
        let mut m = IntMapEncoder::new();
        m.insert_bytes_if_nonempty(1, &self.id);
        m.insert(2, self.key_shares.to_cbor());
        if let Some(md5) = &self.md5_sum {
            m.insert_bytes_if_nonempty(3, md5);
        }
        m.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, OslError> {
        let mut m = cbor::decode(bytes)?.into_int_map()?;
        let id = match m.remove(&1) {
            Some(v) => v.as_bytes()?.to_vec(),
            None => Vec::new(),
        };
        let key_shares = match m.remove(&2) {
            Some(v) => KeyShares::from_cbor(v)?,
            None => {
                return Err(OslError::MalformedKeyShares(
                    "missing KeyShares in OSLFileSpec".into(),
                ))
            }
        };
        let md5_sum = match m.remove(&3) {
            Some(v) => Some(v.as_bytes()?.to_vec()),
            None => None,
        };
        Ok(Self {
            id,
            key_shares,
            md5_sum,
        })
    }
}

// JSON serialization matching Go `encoding/json` (`[]byte` as standard base64 strings).

#[derive(Serialize, Deserialize)]
struct RawRegistry {
    #[serde(rename = "FileSpecs", default)]
    file_specs: Vec<RawFileSpec>,
}

#[derive(Serialize, Deserialize)]
struct RawFileSpec {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "KeyShares")]
    key_shares: RawKeyShares,
    #[serde(rename = "MD5Sum", default, skip_serializing_if = "Option::is_none")]
    md5_sum: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct RawKeyShares {
    #[serde(rename = "Threshold")]
    threshold: usize,
    #[serde(rename = "BoxedShares", default)]
    boxed_shares: Vec<String>,
    #[serde(rename = "SLOKIDs", default, skip_serializing_if = "Vec::is_empty")]
    slok_ids: Vec<String>,
    #[serde(rename = "KeyShares", default, skip_serializing_if = "Vec::is_empty")]
    key_shares: Vec<RawKeyShares>,
}

fn b64_enc(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn b64_dec(s: &str) -> Result<Vec<u8>, OslError> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| OslError::InvalidBase64(e.to_string()))
}

impl RawKeyShares {
    fn from_domain(ks: &KeyShares) -> Self {
        Self {
            threshold: ks.threshold,
            boxed_shares: ks.boxed_shares.iter().map(|b| b64_enc(b)).collect(),
            slok_ids: ks.slok_ids.iter().map(|b| b64_enc(b)).collect(),
            key_shares: ks.key_shares.iter().map(Self::from_domain).collect(),
        }
    }

    fn into_domain(self) -> Result<KeyShares, OslError> {
        let mut boxed_shares = Vec::with_capacity(self.boxed_shares.len());
        for s in self.boxed_shares {
            boxed_shares.push(b64_dec(&s)?);
        }
        let mut slok_ids = Vec::with_capacity(self.slok_ids.len());
        for s in self.slok_ids {
            slok_ids.push(b64_dec(&s)?);
        }
        let mut key_shares = Vec::with_capacity(self.key_shares.len());
        for child in self.key_shares {
            key_shares.push(child.into_domain()?);
        }
        Ok(KeyShares {
            threshold: self.threshold,
            boxed_shares,
            slok_ids,
            key_shares,
        })
    }
}

impl OslRegistry {
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, OslError> {
        let raw = RawRegistry {
            file_specs: self
                .file_specs
                .iter()
                .map(|fs| RawFileSpec {
                    id: b64_enc(&fs.id),
                    key_shares: RawKeyShares::from_domain(&fs.key_shares),
                    md5_sum: fs.md5_sum.as_ref().map(|m| b64_enc(m)),
                })
                .collect(),
        };
        serde_json::to_vec(&raw).map_err(|e| OslError::InvalidJson(e.to_string()))
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, OslError> {
        let raw: RawRegistry =
            serde_json::from_slice(bytes).map_err(|e| OslError::InvalidJson(e.to_string()))?;
        let mut file_specs = Vec::with_capacity(raw.file_specs.len());
        for rfs in raw.file_specs {
            let id = b64_dec(&rfs.id)?;
            let key_shares = rfs.key_shares.into_domain()?;
            let md5_sum = match rfs.md5_sum {
                Some(s) => Some(b64_dec(&s)?),
                None => None,
            };
            file_specs.push(OslFileSpec {
                id,
                key_shares,
                md5_sum,
            });
        }
        Ok(Self { file_specs })
    }

    /// Return all file specs that can be decrypted with `store` (without unboxing).
    pub fn unlockable_specs<'a>(
        &'a self,
        store: &SlokStore,
    ) -> Result<Vec<&'a OslFileSpec>, OslError> {
        let mut out = Vec::new();
        for spec in &self.file_specs {
            if spec.key_shares.can_reassemble(store)? {
                out.push(spec);
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// AuthenticatedDataPackage (psiphon/common/authPackage.go) & Verifier STUB
// ---------------------------------------------------------------------------

/// Wire JSON schema of `common.AuthenticatedDataPackage` (`authPackage.go:46-50`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedDataPackage {
    pub data: String,
    #[serde(rename = "signingPublicKeyDigest")]
    pub signing_public_key_digest_b64: String,
    #[serde(rename = "signature")]
    pub signature_b64: String,
}

/// **STUB BOUNDARY** for `AuthenticatedDataPackage` RSA-4096 PKCS#1 v1.5 SHA-256
/// signature verification (`authPackage.go:154-161`).
///
/// The SHA-256 public-key digest check and zlib/JSON envelope parsing are **real**;
/// RSA signature verification is delegated to this trait so no heavy RSA/X.509
/// dependency is pulled in by default.
pub trait PackageSignatureVerifier {
    fn verify(
        &self,
        signing_public_key: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), OslError>;
}

/// **TEST-ONLY STUB — MUST NOT BE USED FOR PRODUCTION SIGNATURE VERIFICATION.**
///
/// Computes HMAC-SHA256 using `signing_public_key` as a test-only key for
/// self-consistent unit tests. **NOT compatible with real Psiphon RSA-4096
/// signatures and provides no asymmetric authentication.** Gated behind
/// `#[cfg(test)]` so production builds only expose [`RsaPackageSignatureVerifier`].
#[cfg(test)]
pub struct StubHmacPackageVerifier;

#[cfg(test)]
impl StubHmacPackageVerifier {
    pub fn sign_for_test(signing_public_key: &str, data: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(signing_public_key.as_bytes())
            .expect("HMAC accepts any key");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }
}

#[cfg(test)]
impl PackageSignatureVerifier for StubHmacPackageVerifier {
    fn verify(
        &self,
        signing_public_key: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), OslError> {
        let expected = Self::sign_for_test(signing_public_key, data);
        if bool::from(expected.as_slice().ct_eq(signature)) {
            Ok(())
        } else {
            Err(OslError::SignatureInvalid("stub HMAC mismatch".into()))
        }
    }
}

/// Real production verifier for `AuthenticatedDataPackage`: RSA PKCS#1 v1.5
/// with SHA-256 over the package `data` bytes, using a base64-encoded DER
/// SubjectPublicKeyInfo (SPKI) public key (same parsing path as
/// `server_list.rs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RsaPackageSignatureVerifier;

impl PackageSignatureVerifier for RsaPackageSignatureVerifier {
    fn verify(
        &self,
        signing_public_key: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), OslError> {
        let der = b64_dec(signing_public_key)?;
        let public_key = rsa::PublicKey::from_public_key_der(&der)
            .map_err(|e| OslError::SignatureInvalid(format!("invalid signing public key: {e}")))?;
        public_key
            .pkcs1v15_verify::<RsaSha256>(data, signature)
            .map_err(|_| {
                OslError::SignatureInvalid(
                    "RSA PKCS#1 v1.5 SHA-256 signature verification failed".into(),
                )
            })
    }
}

/// Wrap `data` into a zlib-compressed `AuthenticatedDataPackage` (`authPackage.go:79-118`).
pub fn write_authenticated_data_package(
    data: &str,
    signing_public_key: &str,
    signature: &[u8],
) -> Result<Vec<u8>, OslError> {
    let key_digest = <Sha256 as sha2_10::Digest>::digest(signing_public_key.as_bytes());
    let pkg = AuthenticatedDataPackage {
        data: data.to_owned(),
        signing_public_key_digest_b64: b64_enc(&key_digest),
        signature_b64: b64_enc(signature),
    };
    let json = serde_json::to_vec(&pkg).map_err(|e| OslError::PackageFormat(e.to_string()))?;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&json)
        .map_err(|e| OslError::DecompressionFailed(e.to_string()))?;
    encoder
        .finish()
        .map_err(|e| OslError::DecompressionFailed(e.to_string()))
}

/// Decompress (if `compressed`, bounded to [`MAX_PACKAGE_DECOMPRESSED_SIZE`]),
/// parse, verify `signingPublicKeyDigest == SHA256(signing_public_key)`, and
/// invoke `verifier` to authenticate an `AuthenticatedDataPackage`
/// (`authPackage.go:126-175`).
///
/// Note on ordering: the RSA signature covers the inner `data` field, so the
/// compressed JSON envelope must be decoded first to obtain `data` and the
/// signature. The signature is verified immediately after envelope parsing and
/// **before** `data` is returned or parsed into server entries (and before any
/// inner payload processing). Decompression itself is strictly bounded above.
pub fn read_authenticated_data_package(
    raw_package: &[u8],
    compressed: bool,
    signing_public_key: &str,
    verifier: &dyn PackageSignatureVerifier,
) -> Result<String, OslError> {
    read_authenticated_data_package_with_limit(
        raw_package,
        compressed,
        signing_public_key,
        verifier,
        MAX_PACKAGE_DECOMPRESSED_SIZE,
    )
}

fn read_authenticated_data_package_with_limit(
    raw_package: &[u8],
    compressed: bool,
    signing_public_key: &str,
    verifier: &dyn PackageSignatureVerifier,
    max_decompressed_size: usize,
) -> Result<String, OslError> {
    let json_bytes = if compressed {
        let decoder = ZlibDecoder::new(raw_package);
        let mut out = Vec::new();
        decoder
            .take((max_decompressed_size as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| OslError::DecompressionFailed(e.to_string()))?;
        if out.len() > max_decompressed_size {
            return Err(OslError::DecompressedTooLarge(max_decompressed_size));
        }
        out
    } else {
        if raw_package.len() > max_decompressed_size {
            return Err(OslError::DecompressedTooLarge(max_decompressed_size));
        }
        raw_package.to_vec()
    };

    let pkg: AuthenticatedDataPackage = serde_json::from_slice(&json_bytes)
        .map_err(|e| OslError::PackageFormat(e.to_string()))?;

    let given_digest = b64_dec(&pkg.signing_public_key_digest_b64)?;
    let expected_digest = <Sha256 as sha2_10::Digest>::digest(signing_public_key.as_bytes());
    if !bool::from(given_digest.as_slice().ct_eq(expected_digest.as_slice())) {
        return Err(OslError::PublicKeyDigestMismatch);
    }

    let sig = b64_dec(&pkg.signature_b64)?;
    verifier.verify(signing_public_key, pkg.data.as_bytes(), &sig)?;
    Ok(pkg.data)
}

// ---------------------------------------------------------------------------
// Decrypted Server Entry List Extraction & Full OSL Decryption Pipeline
// ---------------------------------------------------------------------------

/// Extracted Psiphon server entry decoded from a decrypted OSL payload, matching
/// the hex wire format in `psiphon-rust/src/server_entry.rs`:
/// `hex("<ip> <webPort> <webSecret> <webCert> <JSON>")`.
#[derive(Clone, PartialEq)]
pub struct DecodedServerEntry {
    pub ip_address: IpAddr,
    pub tag: Option<String>,
    pub region: Option<String>,
    pub ssh_obfuscated_port: Option<u16>,
    pub capabilities: Vec<String>,
    pub legacy_prefix: [String; 4],
    pub fields: BTreeMap<String, serde_json::Value>,
}

impl fmt::Debug for DecodedServerEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedServerEntry")
            .field("ip_address", &self.ip_address)
            .field("tag", &self.tag)
            .field("region", &self.region)
            .field("ssh_obfuscated_port", &self.ssh_obfuscated_port)
            .field("capabilities", &self.capabilities)
            .field("fields", &"<redacted>")
            .finish()
    }
}

/// Decode a single hex-encoded Psiphon server entry.
pub fn decode_hex_server_entry(encoded: &str) -> Result<DecodedServerEntry, OslError> {
    let raw = hex::decode(encoded.trim()).map_err(|e| OslError::InvalidHex(e.to_string()))?;
    let text = String::from_utf8(raw).map_err(|e| OslError::ServerEntryDecode {
        line: 0,
        reason: format!("invalid UTF-8: {e}"),
    })?;
    let mut parts = text.splitn(5, ' ');
    let p0 = parts.next();
    let p1 = parts.next();
    let p2 = parts.next();
    let p3 = parts.next();
    let json_part = parts.next();
    let (Some(p0), Some(p1), Some(p2), Some(p3), Some(json_str)) = (p0, p1, p2, p3, json_part)
    else {
        return Err(OslError::ServerEntryDecode {
            line: 0,
            reason: "expected 4 legacy prefix fields followed by JSON".into(),
        });
    };

    let val: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| OslError::InvalidJson(e.to_string()))?;
    let obj = val
        .as_object()
        .ok_or_else(|| OslError::InvalidJson("server entry JSON must be an object".into()))?;

    let ip_str = obj
        .get("ipAddress")
        .and_then(|v| v.as_str())
        .ok_or_else(|| OslError::ServerEntryDecode {
            line: 0,
            reason: "missing string ipAddress".into(),
        })?;
    let ip_address: IpAddr = ip_str.parse().map_err(|_| OslError::ServerEntryDecode {
        line: 0,
        reason: format!("invalid IP address `{ip_str}`"),
    })?;

    let tag = obj
        .get("tag")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let region = obj
        .get("region")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let ssh_obfuscated_port = match obj.get("sshObfuscatedPort") {
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| OslError::ServerEntryDecode {
                line: 0,
                reason: "sshObfuscatedPort must be integer".into(),
            })?;
            Some(u16::try_from(n).map_err(|_| OslError::ServerEntryDecode {
                line: 0,
                reason: "sshObfuscatedPort out of range".into(),
            })?)
        }
        None => None,
    };
    let capabilities = match obj.get("capabilities") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(items)) => {
            let mut caps = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| OslError::ServerEntryDecode {
                    line: 0,
                    reason: "capability must be string".into(),
                })?;
                caps.push(s.to_owned());
            }
            caps
        }
        Some(_) => {
            return Err(OslError::ServerEntryDecode {
                line: 0,
                reason: "capabilities must be array".into(),
            })
        }
    };

    let fields = obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    Ok(DecodedServerEntry {
        ip_address,
        tag,
        region,
        ssh_obfuscated_port,
        capabilities,
        legacy_prefix: [p0.to_owned(), p1.to_owned(), p2.to_owned(), p3.to_owned()],
        fields,
    })
}

/// Decode a newline-separated list of hex-encoded server entries (blank lines skipped).
pub fn decode_server_entry_list(payload: &str) -> Result<Vec<DecodedServerEntry>, OslError> {
    let mut entries = Vec::new();
    for (idx, line) in payload.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry = decode_hex_server_entry(trimmed).map_err(|e| OslError::ServerEntryDecode {
            line: idx + 1,
            reason: e.to_string(),
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Complete OSL decryption pipeline:
/// 1. Optionally checks `file_spec.md5_sum` against `encrypted_osl_file` (when present).
/// 2. Reassembles the 32-byte file key from `file_spec.key_shares` + `slok_store`.
/// 3. Unboxes `encrypted_osl_file` via NaCl `secretbox` (24-byte zero nonce).
/// 4. Decompresses & authenticates the inner `AuthenticatedDataPackage`.
/// 5. Decodes the newline-separated hex server entries.
pub fn decrypt_osl_to_server_entries(
    encrypted_osl_file: &[u8],
    file_spec: &OslFileSpec,
    slok_store: &SlokStore,
    signing_public_key: &str,
    verifier: &dyn PackageSignatureVerifier,
) -> Result<Vec<DecodedServerEntry>, OslError> {
    if let Some(expected_md5) = &file_spec.md5_sum {
        let actual_md5 = Md5::digest(encrypted_osl_file);
        if !bool::from(actual_md5.as_slice().ct_eq(expected_md5.as_slice())) {
            return Err(OslError::Md5Mismatch);
        }
    }

    let file_key = file_spec.key_shares.reassemble_key(slok_store)?;
    let package_bytes = osl_unbox(&file_key, encrypted_osl_file)?;
    let entry_list_text =
        read_authenticated_data_package(&package_bytes, true, signing_public_key, verifier)?;
    decode_server_entry_list(&entry_list_text)
}

/// Reference synthetic OSL paver for testing (`osl.go:Pave` core per-file flow).
///
/// Sorts `hex_server_entries` lexicographically, signs via `sign_fn`, wraps in a
/// zlib-compressed `AuthenticatedDataPackage`, seals with NaCl secretbox using
/// the derived `file_key`, and records `md5_sum` on the returned `OslFileSpec`.
pub fn pave_synthetic_osl_file<F>(
    scheme: &OslScheme,
    propagation_channel_id: &str,
    first_slok_time_unix_nanos: i64,
    signing_public_key: &str,
    sign_fn: F,
    mut hex_server_entries: Vec<String>,
) -> Result<(OslFileSpec, Vec<u8>), OslError>
where
    F: Fn(&[u8]) -> Vec<u8>,
{
    let (file_key, mut file_spec) =
        scheme.make_osl_file_spec(propagation_channel_id, first_slok_time_unix_nanos)?;
    hex_server_entries.sort();
    let payload = hex_server_entries.join("\n");
    let sig = sign_fn(payload.as_bytes());
    let pkg = write_authenticated_data_package(&payload, signing_public_key, &sig)?;
    let boxed = osl_box(&file_key, &pkg);
    let md5sum = Md5::digest(&boxed);
    file_spec.md5_sum = Some(md5sum.to_vec());
    Ok((file_spec, boxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scheme() -> OslScheme {
        OslScheme {
            epoch_unix_nanos: 1_700_000_000_000_000_000,
            pave_data_osl_count: 1,
            regions: vec!["US".into()],
            propagation_channel_ids: vec!["PROP-CH-1".into()],
            master_key: [0x11u8; 32],
            seed_specs: vec![
                SeedSpec {
                    description: "spec1".into(),
                    id: [0x21u8; 32],
                    upstream_subnets: vec!["192.0.2.0/24".into()],
                    upstream_asns: vec!["64512".into()],
                    targets: TrafficValues {
                        bytes_read: 100,
                        bytes_written: 100,
                        port_forward_duration_nanoseconds: 1_000,
                    },
                },
                SeedSpec {
                    description: "spec2".into(),
                    id: [0x22u8; 32],
                    upstream_subnets: vec!["198.51.100.0/24".into()],
                    upstream_asns: vec!["64513".into()],
                    targets: TrafficValues::default(),
                },
                SeedSpec {
                    description: "spec3".into(),
                    id: [0x23u8; 32],
                    upstream_subnets: vec!["203.0.113.0/24".into()],
                    upstream_asns: vec!["64514".into()],
                    targets: TrafficValues::default(),
                },
            ],
            seed_spec_threshold: 2,
            seed_period_nanoseconds: 1_000_000_000, // 1s
            // Two-level time split: 2-of-3 periods inside 2-of-2 super-periods (total 6 periods).
            seed_period_key_splits: vec![
                KeySplit {
                    total: 3,
                    threshold: 2,
                },
                KeySplit {
                    total: 2,
                    threshold: 2,
                },
            ],
        }
    }

    fn make_synthetic_hex_entry(ip: &str, port: u16, tag: &str) -> String {
        let json = format!(
            r#"{{"ipAddress":"{ip}","sshObfuscatedPort":{port},"tag":"{tag}","region":"US","capabilities":["OSSH","ssh-api-requests"]}}"#
        );
        hex::encode(format!("{ip} 0 0 0 {json}"))
    }

    #[test]
    fn nacl_secretbox_matches_standard_bernstein_test_vector() {
        // Official NaCl crypto_secretbox test vector (Bernstein / libsodium / Go x/crypto).
        let key: [u8; 32] = hex::decode(
            "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 24] = hex::decode("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
            .unwrap()
            .try_into()
            .unwrap();
        let msg = hex::decode(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffce5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb310e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f937763848645e0705",
        )
        .unwrap();
        let expected_box = hex::decode(
            "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74e355a5",
        )
        .unwrap();

        let sealed = secretbox_seal(&key, &nonce, &msg);
        assert_eq!(sealed, expected_box);

        let opened = secretbox_open(&key, &nonce, &sealed).unwrap();
        assert_eq!(opened, msg);

        // Single-bit flip must fail authentication.
        let mut tampered = sealed.clone();
        tampered[20] ^= 0x01;
        assert_eq!(
            secretbox_open(&key, &nonce, &tampered).unwrap_err(),
            OslError::SecretboxAuthFailed
        );
    }

    #[test]
    fn gf256_and_shamir_split_combine_round_trip() {
        for a in 1u8..=255 {
            assert_eq!(gf256_mul(a, gf256_inv(a)), 1);
            assert_eq!(gf256_div(a, a), 1);
        }

        let secret = [0xa5u8; 32];
        let mut reader = SeededKeyMaterialReader::new(&[0x33u8; 32]);
        let shares = shamir_split(&secret, 5, 3, &mut reader).unwrap();
        assert_eq!(shares.len(), 5);

        // Any 3 shares recover the exact secret.
        let subset = vec![
            None,
            Some(shares[1].clone()),
            None,
            Some(shares[3].clone()),
            Some(shares[4].clone()),
        ];
        assert_eq!(shamir_combine(&subset).unwrap(), secret);

        // Threshold 1 special case.
        let shares_t1 = shamir_split(&secret, 3, 1, &mut reader).unwrap();
        assert!(shares_t1.iter().all(|s| s == &secret));
        assert_eq!(
            shamir_combine(&[Some(shares_t1[0].clone())]).unwrap(),
            secret
        );

        // Invalid split parameters rejected.
        assert!(matches!(
            shamir_split(&secret, 0, 1, &mut reader),
            Err(OslError::InvalidKeySplit { .. })
        ));
        assert!(matches!(
            shamir_split(&secret, 255, 2, &mut reader),
            Err(OslError::InvalidKeySplit { .. })
        ));
        assert!(matches!(
            shamir_split(&secret, 2, 3, &mut reader),
            Err(OslError::InvalidKeySplit { .. })
        ));
    }

    #[test]
    fn slok_derivation_is_deterministic_and_channel_isolated() {
        let mk = [0x42u8; 32];
        let spec_id = [0x99u8; 32];
        let s1 = derive_slok(&mk, "CH-A", &spec_id, 1_700_000_000_000_000_000);
        let s2 = derive_slok(&mk, "CH-A", &spec_id, 1_700_000_000_000_000_000);
        let s_other_ch = derive_slok(&mk, "CH-B", &spec_id, 1_700_000_000_000_000_000);
        let s_other_time = derive_slok(&mk, "CH-A", &spec_id, 1_700_000_001_000_000_000);

        assert_eq!(s1, s2);
        assert_ne!(s1.key, s_other_ch.key);
        assert_ne!(s1.id, s_other_ch.id);
        assert_ne!(s1.key, s_other_time.key);

        // Length validation on SLOK creation.
        assert_eq!(
            Slok::from_slices(&[0u8; 16], &[0u8; 32]).unwrap_err(),
            OslError::InvalidSlokIdLen(16)
        );
        assert_eq!(
            Slok::from_slices(&[0u8; 32], &[0u8; 31]).unwrap_err(),
            OslError::InvalidSlokKeyLen(31)
        );
    }

    #[test]
    fn end_to_end_synthetic_osl_pave_registry_cbor_and_decrypt_entries() {
        let scheme = sample_scheme();
        assert_eq!(scheme.osl_duration_nanos(), Some(6_000_000_000));

        let pubkey = "SYNTHETIC-TEST-PUBKEY-NOT-REAL";
        let e1 = make_synthetic_hex_entry("198.51.100.10", 443, "srv-alpha");
        let e2 = make_synthetic_hex_entry("203.0.113.20", 8443, "srv-beta");

        let (file_spec, encrypted_osl) = pave_synthetic_osl_file(
            &scheme,
            "PROP-CH-1",
            scheme.epoch_unix_nanos,
            pubkey,
            |data| StubHmacPackageVerifier::sign_for_test(pubkey, data),
            vec![e2.clone(), e1.clone()],
        )
        .unwrap();

        // Registry JSON round-trip.
        let reg = OslRegistry {
            file_specs: vec![file_spec.clone()],
        };
        let reg_json = reg.to_json_bytes().unwrap();
        let reg_dec = OslRegistry::from_json_bytes(&reg_json).unwrap();
        assert_eq!(reg_dec, reg);

        // FileSpec CBOR round-trip.
        let cbor_bytes = file_spec.to_cbor_bytes();
        let spec_from_cbor = OslFileSpec::from_cbor_bytes(&cbor_bytes).unwrap();
        assert_eq!(spec_from_cbor, file_spec);

        // Deterministic paving check: second call yields identical ciphertext and MD5.
        let (file_spec2, encrypted_osl2) = pave_synthetic_osl_file(
            &scheme,
            "PROP-CH-1",
            scheme.epoch_unix_nanos,
            pubkey,
            |data| StubHmacPackageVerifier::sign_for_test(pubkey, data),
            vec![e1.clone(), e2.clone()],
        )
        .unwrap();
        assert_eq!(encrypted_osl, encrypted_osl2);
        assert_eq!(file_spec.md5_sum, file_spec2.md5_sum);

        // Insufficient SLOKs: only seed super-period 0 (need 2-of-2 super-periods).
        let mut store = SlokStore::new();
        for period in [0i64, 1] {
            let t = scheme.epoch_unix_nanos + period * scheme.seed_period_nanoseconds;
            store.insert(scheme.derive_slok("PROP-CH-1", 0, t).unwrap());
            store.insert(scheme.derive_slok("PROP-CH-1", 2, t).unwrap());
        }
        assert!(!file_spec.key_shares.can_reassemble(&store).unwrap());
        assert_eq!(
            decrypt_osl_to_server_entries(
                &encrypted_osl,
                &file_spec,
                &store,
                pubkey,
                &StubHmacPackageVerifier
            )
            .unwrap_err(),
            OslError::InsufficientSloks
        );

        // Add 2-of-3 periods in super-period 1 (periods 3 and 5, specs 1 and 2).
        for period in [3i64, 5] {
            let t = scheme.epoch_unix_nanos + period * scheme.seed_period_nanoseconds;
            store.insert(scheme.derive_slok("PROP-CH-1", 1, t).unwrap());
            store.insert(scheme.derive_slok("PROP-CH-1", 2, t).unwrap());
        }
        assert!(file_spec.key_shares.can_reassemble(&store).unwrap());
        assert_eq!(reg.unlockable_specs(&store).unwrap().len(), 1);

        // Full decryption + server entry extraction succeeds!
        let entries = decrypt_osl_to_server_entries(
            &encrypted_osl,
            &file_spec,
            &store,
            pubkey,
            &StubHmacPackageVerifier,
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        let tags: HashSet<&str> = entries
            .iter()
            .filter_map(|e| e.tag.as_deref())
            .collect();
        assert!(tags.contains("srv-alpha"));
        assert!(tags.contains("srv-beta"));

        // Wrong signing public key fails public key digest check.
        assert_eq!(
            decrypt_osl_to_server_entries(
                &encrypted_osl,
                &file_spec,
                &store,
                "WRONG-PUBKEY",
                &StubHmacPackageVerifier
            )
            .unwrap_err(),
            OslError::PublicKeyDigestMismatch
        );

        // Corrupted ciphertext fails MD5 check (and secretbox if MD5 omitted).
        let mut corrupted = encrypted_osl.clone();
        corrupted[10] ^= 0xff;
        assert_eq!(
            decrypt_osl_to_server_entries(
                &corrupted,
                &file_spec,
                &store,
                pubkey,
                &StubHmacPackageVerifier
            )
            .unwrap_err(),
            OslError::Md5Mismatch
        );
        let mut no_md5_spec = file_spec.clone();
        no_md5_spec.md5_sum = None;
        assert_eq!(
            decrypt_osl_to_server_entries(
                &corrupted,
                &no_md5_spec,
                &store,
                pubkey,
                &StubHmacPackageVerifier
            )
            .unwrap_err(),
            OslError::SecretboxAuthFailed
        );
    }

    #[test]
    fn config_and_keyshares_validation_error_classification() {
        let mut bad_epoch = sample_scheme();
        bad_epoch.epoch_unix_nanos += 7;
        assert!(matches!(
            bad_epoch.validate(),
            Err(OslError::InvalidConfig(_))
        ));

        let mut dup_asn = sample_scheme();
        dup_asn.seed_specs[0].upstream_asns = vec!["64512".into(), "64512".into()];
        assert!(matches!(dup_asn.validate(), Err(OslError::InvalidConfig(_))));

        let malformed_ks = KeyShares {
            threshold: 1,
            boxed_shares: vec![vec![1]],
            slok_ids: vec![vec![2]],
            key_shares: vec![KeyShares {
                threshold: 1,
                boxed_shares: vec![vec![3]],
                slok_ids: vec![vec![4]],
                key_shares: vec![],
            }],
        };
        assert!(matches!(
            malformed_ks.validate(),
            Err(OslError::MalformedKeyShares(_))
        ));
    }

    #[test]
    fn server_entry_list_handles_empty_and_reports_malformed_lines() {
        assert!(decode_server_entry_list("\n   \n").unwrap().is_empty());

        let good = make_synthetic_hex_entry("198.51.100.1", 443, "ok");
        let list = format!("{good}\nnot-valid-hex\n");
        let err = decode_server_entry_list(&list).unwrap_err();
        assert!(matches!(err, OslError::ServerEntryDecode { line: 2, .. }));

        let bad_prefix = hex::encode("1.1.1.1 0 {}");
        assert!(matches!(
            decode_hex_server_entry(&bad_prefix),
            Err(OslError::ServerEntryDecode { .. })
        ));
    }

    #[test]
    fn hkdf_expand_golden_vectors_match_independent_python_hmac() {
        // Independently computed with Python hmac/hashlib (RFC 5869 Expand-only
        // matching upstream osl.go:deriveKeyHKDF, i.e. HMAC(key=masterKey,
        // msg=context||0x01)):
        //   key = hmac.new(bytes([0x42])*32, b"CH-A" + bytes([0x99])*32 +
        //                  struct.pack("<Q", 1700000000000000000) + b"\x01", hashlib.sha256).digest()
        //   id  = hmac.new(bytes([0x42])*32, key + b"\x01", hashlib.sha256).digest()
        //   split = struct.pack("<QQ",3,2)+struct.pack("<QQ",3,2)+struct.pack("<QQ",2,2)
        //   file_key = hmac.new(mk, split + b"osl-file-key" + id + b"\x01", sha256).digest()
        //   split_seed = hmac.new(mk, split + b"osl-file-split-key-material-seed" + id + b"\x01", sha256).digest()
        let mk = [0x42u8; 32];
        let spec_id = [0x99u8; 32];
        let slok = derive_slok(&mk, "CH-A", &spec_id, 1_700_000_000_000_000_000);
        assert_eq!(
            hex::encode(slok.key),
            "869ce348a803a143184dbffa8ca276605504f23460655ecc5bfc95b1f546e1ae"
        );
        assert_eq!(
            hex::encode(slok.id),
            "f22a1c72f1cb722dd22c6d713ba5329934145fd3e68ab49d96f34fe63556a829"
        );

        let splits = [
            KeySplit {
                total: 3,
                threshold: 2,
            },
            KeySplit {
                total: 2,
                threshold: 2,
            },
        ];
        let split_structure = encode_split_structure(3, 2, &splits);
        assert_eq!(
            hex::encode(&split_structure),
            "030000000000000002000000000000000300000000000000020000000000000002000000000000000200000000000000"
        );
        assert_eq!(
            hex::encode(derive_osl_file_key(&mk, &split_structure, &slok.id)),
            "c2b3c65e524de0ca9b18778a5e928362c138e87a72f774893ff2c41af53690a5"
        );
        assert_eq!(
            hex::encode(derive_split_material_seed(&mk, &split_structure, &slok.id)),
            "02f9508af62781b665b2adc728d4c979e3cb608e4062d885fd3d3f4a2c08412f"
        );
    }

    #[test]
    fn shamir_and_keyshares_enforce_254_share_limit() {
        let shares: Vec<Option<Vec<u8>>> =
            (0..257).map(|_| Some(vec![0x55u8; 32])).collect();
        assert!(matches!(
            shamir_combine(&shares),
            Err(OslError::InvalidKeySplit { .. })
        ));

        let over_limit = KeyShares {
            threshold: 2,
            boxed_shares: vec![vec![0u8; 4]; 255],
            slok_ids: (0..255).map(|_| vec![0x11u8; 32]).collect(),
            key_shares: Vec::new(),
        };
        assert!(matches!(
            over_limit.validate(),
            Err(OslError::InvalidKeySplit { .. })
        ));
        let cbor = over_limit.to_cbor();
        assert!(matches!(
            KeyShares::from_cbor(cbor),
            Err(OslError::InvalidKeySplit { .. })
        ));

        let threshold_too_large = KeyShares {
            threshold: 3,
            boxed_shares: vec![vec![0u8; 4]; 2],
            slok_ids: vec![vec![0x11u8; 32]; 2],
            key_shares: Vec::new(),
        };
        assert!(matches!(
            threshold_too_large.validate(),
            Err(OslError::InvalidKeySplit { .. })
        ));
    }

    #[test]
    fn rsa_package_verifier_accepts_valid_and_rejects_tampering() {
        use rsa::pkcs8::EncodePublicKey;

        let mut rng = rand::rng();
        let private = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let public_der = private.to_public_key().to_public_key_der().unwrap();
        let public_b64 = b64_enc(public_der.as_bytes());

        let data = "rsa-signed-osl-payload";
        let signature = private.pkcs1v15_sign::<RsaSha256>(data.as_bytes()).unwrap();
        let package = write_authenticated_data_package(data, &public_b64, &signature).unwrap();

        let verified = read_authenticated_data_package(
            &package,
            true,
            &public_b64,
            &RsaPackageSignatureVerifier,
        )
        .unwrap();
        assert_eq!(verified, data);

        // Embedded data tampered after signing -> signature rejected.
        let tampered_pkg =
            write_authenticated_data_package("rsa-signed-osl-payload!", &public_b64, &signature)
                .unwrap();
        assert!(matches!(
            read_authenticated_data_package(
                &tampered_pkg,
                true,
                &public_b64,
                &RsaPackageSignatureVerifier
            ),
            Err(OslError::SignatureInvalid(_))
        ));

        // Signature bytes tampered -> signature rejected.
        let mut bad_sig = signature.clone();
        bad_sig[0] ^= 0x01;
        let bad_sig_pkg =
            write_authenticated_data_package(data, &public_b64, &bad_sig).unwrap();
        assert!(matches!(
            read_authenticated_data_package(
                &bad_sig_pkg,
                true,
                &public_b64,
                &RsaPackageSignatureVerifier
            ),
            Err(OslError::SignatureInvalid(_))
        ));

        // Wrong configured public key fails the digest binding before RSA verify.
        let mut rng2 = rand::rng();
        let other = rsa::PrivateKey::new(&mut rng2, 2048).unwrap();
        let other_b64 = b64_enc(other.to_public_key().to_public_key_der().unwrap().as_bytes());
        assert_eq!(
            read_authenticated_data_package(
                &package,
                true,
                &other_b64,
                &RsaPackageSignatureVerifier
            )
            .unwrap_err(),
            OslError::PublicKeyDigestMismatch
        );
    }

    #[test]
    fn authenticated_data_package_enforces_decompression_size_limit() {
        assert_eq!(
            MAX_PACKAGE_DECOMPRESSED_SIZE,
            crate::server_list::MAX_DECOMPRESSED_SIZE
        );

        let pubkey = "SYNTHETIC-TEST-PUBKEY-NOT-REAL";
        let payload = "hello authenticated osl package";
        let sig = StubHmacPackageVerifier::sign_for_test(pubkey, payload.as_bytes());
        let compressed = write_authenticated_data_package(payload, pubkey, &sig).unwrap();

        // Determine exact decompressed JSON length to test exact boundary.
        let mut raw_json = Vec::new();
        ZlibDecoder::new(compressed.as_slice())
            .read_to_end(&mut raw_json)
            .unwrap();
        let exact_len = raw_json.len();

        let decoded = read_authenticated_data_package_with_limit(
            &compressed,
            true,
            pubkey,
            &StubHmacPackageVerifier,
            exact_len,
        )
        .unwrap();
        assert_eq!(decoded, payload);

        // One byte over the limit must fail before JSON parsing / verification.
        let err = read_authenticated_data_package_with_limit(
            &compressed,
            true,
            pubkey,
            &StubHmacPackageVerifier,
            exact_len - 1,
        )
        .unwrap_err();
        assert_eq!(err, OslError::DecompressedTooLarge(exact_len - 1));

        // Uncompressed oversized input is also rejected.
        let err = read_authenticated_data_package_with_limit(
            &raw_json,
            false,
            pubkey,
            &StubHmacPackageVerifier,
            exact_len - 1,
        )
        .unwrap_err();
        assert_eq!(err, OslError::DecompressedTooLarge(exact_len - 1));

        // Zip-bomb style highly-compressible stream stops at take(MAX + 1).
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![0u8; 1024 * 1024]).unwrap();
        let bomb = encoder.finish().unwrap();
        assert!(bomb.len() < 4096, "compressed bomb size {}", bomb.len());
        let err = read_authenticated_data_package_with_limit(
            &bomb,
            true,
            pubkey,
            &StubHmacPackageVerifier,
            4096,
        )
        .unwrap_err();
        assert_eq!(err, OslError::DecompressedTooLarge(4096));
    }
}
