/*
 * Copyright (c) 2026 agy-ossh contributors
 *
 * Protocol constants, key derivation, PRNG layout, preamble framing, and SSH
 * NEWKEYS state machine transitions are derived from Psiphon Inc.'s
 * `psiphon-tunnel-core` (commit 515c9365b86dda204e0759e870f2ba6690e043f4):
 *   - psiphon/common/obfuscator/obfuscator.go
 *   - psiphon/common/obfuscator/obfuscatedSshConn.go
 *   - psiphon/common/obfuscator/skipReader.go
 *   - psiphon/common/prng/prng.go
 *   - psiphon/common/crypto/Yawning/chacha20/chacha20.go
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

//! OSSH (Obfuscated SSH) obfuscator core transforms and `AsyncRead`/`AsyncWrite` state machine.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use pin_project_lite::pin_project;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

// ---------------------------------------------------------------------------
// Protocol Constants (extracted from psiphon-tunnel-core @ 515c9365b86dda204e0759e870f2ba6690e043f4)
// ---------------------------------------------------------------------------

/// `psiphon/common/obfuscator/obfuscator.go:40`
pub const OBFUSCATE_SEED_LENGTH: usize = 16;
/// `psiphon/common/obfuscator/obfuscator.go:41`
pub const OBFUSCATE_KEY_LENGTH: usize = 16;
/// `psiphon/common/obfuscator/obfuscator.go:42` (6000 extra iterations after initial SHA-1 = 6001 total)
pub const OBFUSCATE_HASH_ITERATIONS: usize = 6000;
/// `psiphon/common/obfuscator/obfuscator.go:43`
pub const OBFUSCATE_MAX_PADDING: usize = 8192;
/// `psiphon/common/obfuscator/obfuscator.go:44`
pub const OBFUSCATE_MAGIC_VALUE: u32 = 0x0BF5_CA7E;
/// `psiphon/common/obfuscator/obfuscator.go:45`
pub const OBFUSCATE_CLIENT_TO_SERVER_IV: &[u8] = b"client_to_server";
/// `psiphon/common/obfuscator/obfuscator.go:46`
pub const OBFUSCATE_SERVER_TO_CLIENT_IV: &[u8] = b"server_to_client";

/// `psiphon/common/obfuscator/obfuscator.go:50` (16B seed + 4B magic + 4B padding length)
pub const PREAMBLE_HEADER_LENGTH: usize = OBFUSCATE_SEED_LENGTH + 8;

/// `psiphon/common/obfuscator/obfuscator.go:52`
pub const PREFIX_TERMINATOR_LENGTH: usize = 16;
/// `psiphon/common/obfuscator/obfuscator.go:53`
pub const PREFIX_TERM_SEARCH_BUF_SIZE: usize = 8192;
/// `psiphon/common/obfuscator/obfuscator.go:54`
pub const PREFIX_MAX_LENGTH: usize = 65536;
/// `psiphon/common/obfuscator/obfuscator.go:55`
pub const PREFIX_MAX_HEADER_LENGTH: usize = 4096;
/// `psiphon/common/obfuscator/obfuscator.go:732,764`
pub const PREFIX_HEADER_VERSION: u16 = 0x0001;

/// `psiphon/common/prng/prng.go:65`
pub const PRNG_SEED_LENGTH: usize = 32;
/// `psiphon/common/prng/prng.go:151` (`2^38 - 64`)
pub const PRNG_REKEY_LIMIT: u64 = (1u64 << 38) - 64;

/// `psiphon/common/obfuscator/obfuscatedSshConn.go:207`
pub const SSH_PADDING_PRNG_SALT: &[u8] = b"obfuscated-ssh-padding";
/// `psiphon/common/obfuscator/obfuscatedSshConn.go:309`
pub const SSH_PREFIX_SPLIT_PRNG_SALT: &[u8] = b"obfuscated-ssh-prefix-split";

/// `psiphon/common/obfuscator/obfuscatedSshConn.go:39`
pub const SSH_MAX_SERVER_LINE_LENGTH: usize = 1024;
/// `psiphon/common/obfuscator/obfuscatedSshConn.go:40` (uint32 packet_length + u8 padding_length)
pub const SSH_PACKET_PREFIX_LENGTH: usize = 5;
/// `psiphon/common/obfuscator/obfuscatedSshConn.go:41`
pub const SSH_MAX_PACKET_LENGTH: usize = 256 * 1024;
/// `psiphon/common/obfuscator/obfuscatedSshConn.go:42`
pub const SSH_MSG_NEWKEYS: u8 = 21;
/// `psiphon/common/obfuscator/obfuscatedSshConn.go:43`
pub const SSH_MAX_PADDING_LENGTH: usize = 255;
/// `psiphon/common/obfuscator/obfuscatedSshConn.go:44`
pub const SSH_PADDING_MULTIPLE: usize = 16;

/// `psiphon/common/obfuscator/obfuscatedSshConn.go:794-795`
const SERVER_IDENT_PADDING_MIN_LINE_LEN: usize = 2;
const SERVER_IDENT_PADDING_MAX_LINE_LEN: usize = 512;

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum ObfuscatorError {
    #[error("missing obfuscation keyword")]
    MissingKeyword,

    #[error("invalid obfuscator magic value")]
    InvalidMagic,

    #[error("duplicate obfuscation seed")]
    DuplicateSeed,

    #[error("invalid obfuscator padding length: {0}")]
    InvalidPaddingLength(i32),

    #[error("invalid prefix header version: 0x{0:04x}")]
    InvalidPrefixVersion(u16),

    #[error("invalid prefix header length: {0}")]
    InvalidPrefixHeaderLength(usize),

    #[error("invalid prefix direction IV")]
    InvalidDirection,

    #[error("prefix bytes shorter than {PREAMBLE_HEADER_LENGTH} bytes")]
    PrefixTooShort,

    #[error("prefix bytes longer than {PREFIX_MAX_LENGTH} bytes: {0}")]
    PrefixTooLong(usize),

    #[error("prefix terminator not found within {PREFIX_MAX_LENGTH} bytes")]
    PrefixTerminatorNotFound,

    #[error("input buffer truncated / unexpected EOF")]
    UnexpectedEof,

    #[error("invalid SSH identification line (missing CRLF within {SSH_MAX_SERVER_LINE_LENGTH} bytes)")]
    InvalidIdentificationLine,

    #[error("invalid SSH packet length: {0}")]
    InvalidSshPacketLength(u32),

    #[error("invalid SSH packet padding length {padding_length} for packet_length {packet_length}")]
    InvalidSshPaddingLength {
        packet_length: u32,
        padding_length: u8,
    },

    #[error("random number generator error: {0}")]
    Rng(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl From<ObfuscatorError> for io::Error {
    fn from(err: ObfuscatorError) -> Self {
        match err {
            ObfuscatorError::Io(e) => e,
            ObfuscatorError::UnexpectedEof => {
                io::Error::new(io::ErrorKind::UnexpectedEof, err.to_string())
            }
            other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Standard RC4 Stream Cipher (matches Go `crypto/rc4`, 0 dropped bytes)
// ---------------------------------------------------------------------------

/// Standard RC4 stream cipher with zero initial keystream drop, matching Go's
/// `crypto/rc4.Cipher` used in `psiphon/common/obfuscator/obfuscator.go:317-325`.
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl std::fmt::Debug for Rc4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rc4")
            .field("i", &self.i)
            .field("j", &self.j)
            .finish_non_exhaustive()
    }
}

impl Rc4 {
    /// Initializes an RC4 cipher using standard KSA. Panics if `key` is empty or > 256 bytes.
    pub fn new(key: &[u8]) -> Self {
        assert!(!key.is_empty() && key.len() <= 256, "invalid RC4 key length");
        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    /// XORs `data` in place with the next `data.len()` bytes of RC4 keystream.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        let mut i = self.i;
        let mut j = self.j;
        for b in data.iter_mut() {
            i = i.wrapping_add(1);
            let x = self.s[i as usize];
            j = j.wrapping_add(x);
            let y = self.s[j as usize];
            self.s[i as usize] = y;
            self.s[j as usize] = x;
            let k = self.s[x.wrapping_add(y) as usize];
            *b ^= k;
        }
        self.i = i;
        self.j = j;
    }
}

// ---------------------------------------------------------------------------
// Pure Key Derivation & HKDF Functions
// ---------------------------------------------------------------------------

/// Derives a 16-byte RC4 key per `obfuscator.go:330-349`:
/// `digest_0 = SHA1(seed || keyword || iv)`, followed by 6000 iterations of
/// `digest = SHA1(digest)` (6001 SHA-1 calls total), returning `digest[0..16]`.
pub fn derive_key(
    obfuscator_seed: &[u8; OBFUSCATE_SEED_LENGTH],
    keyword: &[u8],
    iv: &[u8],
) -> [u8; OBFUSCATE_KEY_LENGTH] {
    let (_digest_0, digest_6000) = derive_key_digests(obfuscator_seed, keyword, iv);
    let mut key = [0u8; OBFUSCATE_KEY_LENGTH];
    key.copy_from_slice(&digest_6000[..OBFUSCATE_KEY_LENGTH]);
    key
}

/// Same derivation as [`derive_key`], returning both the initial
/// `digest_0 = SHA1(seed || keyword || iv)` (20 bytes) and the final digest
/// after the 6000 chained SHA-1 iterations (20 bytes, whose first 16 bytes are
/// the RC4 key). Exposed for golden-vector verification of intermediate values.
pub fn derive_key_digests(
    obfuscator_seed: &[u8; OBFUSCATE_SEED_LENGTH],
    keyword: &[u8],
    iv: &[u8],
) -> ([u8; 20], [u8; 20]) {
    let mut hasher = Sha1::new();
    hasher.update(obfuscator_seed);
    hasher.update(keyword);
    hasher.update(iv);
    let digest_0: [u8; 20] = hasher.finalize().into();
    let mut digest = digest_0;

    for _ in 0..OBFUSCATE_HASH_ITERATIONS {
        let mut iter_hasher = Sha1::new();
        iter_hasher.update(digest);
        digest = iter_hasher.finalize().into();
    }

    (digest_0, digest)
}

/// Initializes `(client_to_server, server_to_client)` RC4 stream ciphers
/// per `obfuscator.go:304-328`.
pub fn init_obfuscator_ciphers(
    obfuscator_seed: &[u8; OBFUSCATE_SEED_LENGTH],
    keyword: &str,
) -> Result<(Rc4, Rc4), ObfuscatorError> {
    if keyword.is_empty() {
        return Err(ObfuscatorError::MissingKeyword);
    }
    let kw = keyword.as_bytes();
    let c2s_key = derive_key(obfuscator_seed, kw, OBFUSCATE_CLIENT_TO_SERVER_IV);
    let s2c_key = derive_key(obfuscator_seed, kw, OBFUSCATE_SERVER_TO_CLIENT_IV);
    Ok((Rc4::new(&c2s_key), Rc4::new(&s2c_key)))
}

/// Derives a 32-byte salted PRNG seed via `HKDF-SHA256(ikm=seed, salt=salt, info=b"")`
/// per `psiphon/common/prng/prng.go:86-94`.
pub fn derive_salted_seed(seed: &[u8; PRNG_SEED_LENGTH], salt: &[u8]) -> [u8; PRNG_SEED_LENGTH] {
    let hk = Hkdf::<Sha256>::new(Some(salt), seed);
    let mut out = [0u8; PRNG_SEED_LENGTH];
    hk.expand(&[], &mut out)
        .expect("32 bytes is always a valid HKDF-SHA256 output length");
    out
}

/// Computes the 16-byte OSSH prefix terminator via
/// `HKDF-SHA256(ikm=keyword, salt=prefix[..24], info=direction_iv)`
/// per `obfuscator.go:677-701`.
pub fn make_terminator(
    keyword: &str,
    prefix_bytes: &[u8],
    direction_iv: &[u8],
) -> Result<[u8; PREFIX_TERMINATOR_LENGTH], ObfuscatorError> {
    if keyword.is_empty() {
        return Err(ObfuscatorError::MissingKeyword);
    }
    if prefix_bytes.len() < PREAMBLE_HEADER_LENGTH {
        return Err(ObfuscatorError::PrefixTooShort);
    }
    if direction_iv != OBFUSCATE_CLIENT_TO_SERVER_IV
        && direction_iv != OBFUSCATE_SERVER_TO_CLIENT_IV
    {
        return Err(ObfuscatorError::InvalidDirection);
    }

    let hk = Hkdf::<Sha256>::new(
        Some(&prefix_bytes[..PREAMBLE_HEADER_LENGTH]),
        keyword.as_bytes(),
    );
    let mut terminator = [0u8; PREFIX_TERMINATOR_LENGTH];
    hk.expand(direction_iv, &mut terminator)
        .expect("16 bytes is always a valid HKDF-SHA256 output length");
    Ok(terminator)
}

/// Encodes a prefix header: `[u16 BE version=0x0001][u16 BE spec_len][spec_name]`
/// per `obfuscator.go:724-746`.
pub fn encode_prefix_header(spec_name: &str) -> Result<Vec<u8>, ObfuscatorError> {
    let name_bytes = spec_name.as_bytes();
    if name_bytes.len() > PREFIX_MAX_HEADER_LENGTH {
        return Err(ObfuscatorError::InvalidPrefixHeaderLength(name_bytes.len()));
    }
    let mut out = Vec::with_capacity(4 + name_bytes.len());
    out.extend_from_slice(&PREFIX_HEADER_VERSION.to_be_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(name_bytes);
    Ok(out)
}

/// Decodes a decrypted prefix header, returning `(spec_name, total_bytes_consumed)`
/// per `obfuscator.go:748-791`.
pub fn decode_prefix_header(buf: &[u8]) -> Result<(String, usize), ObfuscatorError> {
    if buf.len() < 4 {
        return Err(ObfuscatorError::UnexpectedEof);
    }
    let version = u16::from_be_bytes([buf[0], buf[1]]);
    if version != PREFIX_HEADER_VERSION {
        return Err(ObfuscatorError::InvalidPrefixVersion(version));
    }
    let spec_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if spec_len > PREFIX_MAX_HEADER_LENGTH {
        return Err(ObfuscatorError::InvalidPrefixHeaderLength(spec_len));
    }
    let total = 4 + spec_len;
    if buf.len() < total {
        return Err(ObfuscatorError::UnexpectedEof);
    }
    let spec_name = String::from_utf8_lossy(&buf[4..total]).into_owned();
    Ok((spec_name, total))
}

// ---------------------------------------------------------------------------
// Psiphon ChaCha20 PRNG (exact match to `psiphon/common/prng/prng.go`)
// ---------------------------------------------------------------------------

/// Seeded, replayable ChaCha20 PRNG matching `psiphon/common/prng/prng.go`
/// and Go's `math/rand` integer sampling over `Int63`.
pub struct PsiphonPrng {
    seed: [u8; PRNG_SEED_LENGTH],
    stream: ChaCha20,
    used: u64,
    rekey_count: u64,
}

impl std::fmt::Debug for PsiphonPrng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PsiphonPrng")
            .field("used", &self.used)
            .field("rekey_count", &self.rekey_count)
            .finish_non_exhaustive()
    }
}

impl PsiphonPrng {
    /// Creates a PRNG initialized with `seed` (`rekey_count = 0 -> 1`), matching `prng.go:116-123`.
    pub fn from_seed(seed: [u8; PRNG_SEED_LENGTH]) -> Self {
        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&0u64.to_be_bytes());
        let stream = ChaCha20::new(&seed.into(), &nonce.into());
        Self {
            seed,
            stream,
            used: 0,
            rekey_count: 1,
        }
    }

    /// Creates a PRNG from an OS-random 32-byte seed (`prng.go:72-80, 107-113`).
    pub fn new_random() -> Result<Self, ObfuscatorError> {
        let mut seed = [0u8; PRNG_SEED_LENGTH];
        getrandom::fill(&mut seed).map_err(|e| ObfuscatorError::Rng(e.to_string()))?;
        Ok(Self::from_seed(seed))
    }

    /// Creates a PRNG using a salted seed (`prng.go:127-133`).
    pub fn from_salted_seed(seed: &[u8; PRNG_SEED_LENGTH], salt: &[u8]) -> Self {
        Self::from_seed(derive_salted_seed(seed, salt))
    }

    /// Returns the underlying 32-byte seed.
    pub fn seed(&self) -> &[u8; PRNG_SEED_LENGTH] {
        &self.seed
    }

    /// Returns how many bytes have been drawn since the last rekey.
    pub fn bytes_used(&self) -> u64 {
        self.used
    }

    /// Returns the next rekey counter value (`1` immediately after initialization).
    pub fn rekey_count(&self) -> u64 {
        self.rekey_count
    }

    fn rekey(&mut self) {
        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&self.rekey_count.to_be_bytes());
        self.stream = ChaCha20::new(&self.seed.into(), &nonce.into());
        self.rekey_count = self.rekey_count.wrapping_add(1);
        self.used = 0;
    }

    /// Fills `dst` with raw ChaCha20 keystream bytes, rekeying before `2^38 - 64` bytes
    /// per `prng.go:145-159`.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        if self.used.saturating_add(dst.len() as u64) >= PRNG_REKEY_LIMIT {
            self.rekey();
        }
        dst.fill(0);
        self.stream.apply_keystream(dst);
        self.used += dst.len() as u64;
    }

    /// Reads 8 bytes as big-endian `u64` (`prng.go:199-203`).
    pub fn uint64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_be_bytes(buf)
    }

    /// Returns a non-negative 63-bit integer `Uint64() & ((1<<63) - 1)` (`prng.go:193-196`).
    pub fn int63(&mut self) -> i64 {
        (self.uint64() & ((1u64 << 63) - 1)) as i64
    }

    /// Equivalent to Go's `math/rand.Rand.Int31()`: `int32(Int63() >> 32)`.
    pub fn int31(&mut self) -> i32 {
        (self.int63() >> 32) as i32
    }

    /// Equivalent to Go's `math/rand.Rand.Int31n(n)`.
    pub fn int31n(&mut self, n: i32) -> i32 {
        if n <= 0 {
            return 0;
        }
        if n & (n - 1) == 0 {
            return self.int31() & (n - 1);
        }
        let max = ((1u32 << 31) - 1 - ((1u32 << 31) % (n as u32))) as i32;
        let mut v = self.int31();
        while v > max {
            v = self.int31();
        }
        v % n
    }

    /// Equivalent to Go's `prng.Int63n(n)` (`prng.go:243-249`).
    pub fn int63n(&mut self, n: i64) -> i64 {
        if n <= 0 {
            return 0;
        }
        if n & (n - 1) == 0 {
            return self.int63() & (n - 1);
        }
        let max = ((1u64 << 63) - 1 - ((1u64 << 63) % (n as u64))) as i64;
        let mut v = self.int63();
        while v > max {
            v = self.int63();
        }
        v % n
    }

    /// Equivalent to Go's `prng.Intn(n)` (`prng.go:233-239`, using Go `math/rand.Intn`).
    pub fn intn(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        if n <= ((1usize << 31) - 1) {
            self.int31n(n as i32) as usize
        } else {
            self.int63n(n as i64) as usize
        }
    }

    /// Equivalent to Go's `prng.Range(min, max)` (`prng.go:279-290`).
    pub fn range(&mut self, min: usize, max: usize) -> usize {
        if max < min {
            return min;
        }
        min + self.intn(max - min + 1)
    }

    /// Equivalent to Go's `prng.Bytes(length)` (`prng.go:301-305`).
    pub fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut out = vec![0u8; length];
        self.fill_bytes(&mut out);
        out
    }

    /// Equivalent to Go's `prng.Padding(min_length, max_length)` (`prng.go:310-313`).
    pub fn padding(&mut self, min_length: usize, max_length: usize) -> Vec<u8> {
        let len = self.range(min_length, max_length);
        self.bytes(len)
    }
}

// ---------------------------------------------------------------------------
// Pure Preamble, Padding, and SSH Framing Transforms
// ---------------------------------------------------------------------------

/// Resolves `(min_padding, max_padding)` using the exact fallback rules from
/// `psiphon/common/obfuscator/obfuscator.go:177-191`.
pub fn resolve_padding_bounds(
    min_padding: Option<usize>,
    max_padding: Option<usize>,
) -> (usize, usize) {
    let min = match min_padding {
        Some(v) if (PRNG_SEED_LENGTH..=OBFUSCATE_MAX_PADDING).contains(&v) => v,
        _ => PRNG_SEED_LENGTH,
    };
    let max = match max_padding {
        Some(v) if (PRNG_SEED_LENGTH..=OBFUSCATE_MAX_PADDING).contains(&v) && v >= min => v,
        _ => OBFUSCATE_MAX_PADDING,
    };
    (min, max)
}

/// Optional client prefix configuration for prefixed OSSH streams.
///
/// If `prefix_bytes` is shorter than 24 bytes (`PREAMBLE_HEADER_LENGTH`), the
/// preamble builder appends random bytes to reach 24 bytes before computing the
/// terminator (matching upstream `ApplyPrefix`/`makeTerminatedPrefixWithPadding`).
/// An empty `prefix_bytes` is treated as "no prefix": the stream is emitted as
/// an unprefixed OSSH connection and `spec_name` is ignored.
#[derive(Clone)]
pub struct ClientPrefixConfig {
    /// Spec name written in the RC4-encrypted prefix header (`obfuscator.go:724-746`).
    pub spec_name: String,
    /// Raw prefix bytes; shorter-than-24-byte prefixes are padded to 24 bytes.
    pub prefix_bytes: Vec<u8>,
}

impl std::fmt::Debug for ClientPrefixConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientPrefixConfig")
            .field("spec_name", &self.spec_name)
            .field("prefix_bytes_len", &self.prefix_bytes.len())
            .finish()
    }
}

/// Optional server prefix response configuration.
#[derive(Clone)]
pub struct ServerPrefixSpec {
    pub spec_name: String,
    pub prefix_bytes: Vec<u8>,
}

impl std::fmt::Debug for ServerPrefixSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerPrefixSpec")
            .field("spec_name", &self.spec_name)
            .field("prefix_bytes_len", &self.prefix_bytes.len())
            .finish()
    }
}

/// Output of [`make_client_preamble_with_seed`].
pub struct ClientPreamble {
    /// Full wire-ready preamble bytes (`[prefix][terminator][seed][RC4(magic||pad_len||pad||prefix_hdr)]`).
    pub wire_bytes: Vec<u8>,
    /// Length of the (possibly padded) prefix portion before the terminator if a
    /// prefix was applied, else `0`.
    pub prefix_len: usize,
    /// Length of the generated random padding field.
    pub padding_len: usize,
    /// Optional prefix spec name echoed in the encrypted prefix header.
    pub prefix_spec_name: Option<String>,
}

impl std::fmt::Debug for ClientPreamble {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientPreamble")
            .field(
                "wire_bytes",
                &format!("<redacted len={}>", self.wire_bytes.len()),
            )
            .field("prefix_len", &self.prefix_len)
            .field("padding_len", &self.padding_len)
            .field("prefix_spec_name", &self.prefix_spec_name)
            .finish()
    }
}

/// Pads `prefix` to `min_len` bytes using bytes from a fresh ChaCha20
/// `PsiphonPrng` seeded with `seed` (random 32 bytes when `None`). Matches
/// upstream `transforms.Spec.ApplyPrefix(seed, minLength)` random suffix
/// generation (`transforms.go:180-184`).
fn pad_prefix_to_min_len(
    prefix: &[u8],
    min_len: usize,
    seed: Option<&[u8; PRNG_SEED_LENGTH]>,
) -> Result<Vec<u8>, ObfuscatorError> {
    let mut out = Vec::with_capacity(prefix.len().max(min_len));
    out.extend_from_slice(prefix);
    if out.len() < min_len {
        let mut prng_seed = [0u8; PRNG_SEED_LENGTH];
        match seed {
            Some(s) => prng_seed.copy_from_slice(s),
            None => {
                getrandom::fill(&mut prng_seed).map_err(|e| ObfuscatorError::Rng(e.to_string()))?;
            }
        }
        let mut prng = PsiphonPrng::from_seed(prng_seed);
        // Upstream `regen.NewGenerator` draws `RngSource.Int63()` once for its
        // random seed before generating the literal prefix (`regen.go:177`),
        // so the padding bytes start 8 bytes into the PRNG stream.
        let _generator_seed = prng.int63();
        out.extend_from_slice(&prng.bytes(min_len - out.len()));
    }
    Ok(out)
}

/// Builds the client OSSH preamble and advances `c2s_cipher` across
/// `[magic || padding_length || padding || optional prefix_header]`.
///
/// Pure deterministic function given `obfuscator_seed` and `padding_prng`, matching
/// `psiphon/common/obfuscator/obfuscator.go:386-455`.
///
/// Prefixes shorter than 24 bytes are padded with random bytes using the OS
/// CSPRNG. Use [`make_client_preamble_with_seed_and_prefix_seed`] to supply the
/// prefix-padding seed deterministically (tests/vector replay). An empty prefix
/// is treated as no prefix.
pub fn make_client_preamble_with_seed(
    keyword: &str,
    prefix: Option<&ClientPrefixConfig>,
    padding_prng: &mut PsiphonPrng,
    min_padding: usize,
    max_padding: usize,
    obfuscator_seed: &[u8; OBFUSCATE_SEED_LENGTH],
    c2s_cipher: &mut Rc4,
) -> Result<ClientPreamble, ObfuscatorError> {
    make_client_preamble_with_seed_and_prefix_seed(
        keyword,
        prefix,
        padding_prng,
        min_padding,
        max_padding,
        obfuscator_seed,
        c2s_cipher,
        None,
    )
}

/// Same as [`make_client_preamble_with_seed`] with an optional 32-byte seed
/// used solely to generate prefix-padding bytes when `prefix.prefix_bytes` is
/// shorter than 24 bytes. When `None`, those bytes come from the OS CSPRNG.
#[allow(clippy::too_many_arguments)]
pub fn make_client_preamble_with_seed_and_prefix_seed(
    keyword: &str,
    prefix: Option<&ClientPrefixConfig>,
    padding_prng: &mut PsiphonPrng,
    min_padding: usize,
    max_padding: usize,
    obfuscator_seed: &[u8; OBFUSCATE_SEED_LENGTH],
    c2s_cipher: &mut Rc4,
    prefix_padding_seed: Option<&[u8; PRNG_SEED_LENGTH]>,
) -> Result<ClientPreamble, ObfuscatorError> {
    if keyword.is_empty() {
        return Err(ObfuscatorError::MissingKeyword);
    }

    let padding = padding_prng.padding(min_padding, max_padding);
    let mut buf = Vec::with_capacity(PREAMBLE_HEADER_LENGTH + padding.len() + 64);
    let mut magic_start_index = OBFUSCATE_SEED_LENGTH;
    let mut prefix_len = 0usize;
    let mut prefix_spec_name = None;

    if let Some(p) = prefix {
        if !p.prefix_bytes.is_empty() {
            if p.prefix_bytes.len() > PREFIX_MAX_LENGTH {
                return Err(ObfuscatorError::PrefixTooLong(p.prefix_bytes.len()));
            }
            let padded = pad_prefix_to_min_len(
                &p.prefix_bytes,
                PREAMBLE_HEADER_LENGTH,
                prefix_padding_seed,
            )?;
            let terminator = make_terminator(keyword, &padded, OBFUSCATE_CLIENT_TO_SERVER_IV)?;
            prefix_len = padded.len();
            buf.extend_from_slice(&padded);
            buf.extend_from_slice(&terminator);
            magic_start_index += padded.len() + terminator.len();
            prefix_spec_name = Some(p.spec_name.clone());
        }
    }

    // Plaintext 16-byte obfuscator seed (`obfuscator.go:416`).
    buf.extend_from_slice(obfuscator_seed);
    // Big-endian uint32 magic + padding length (`obfuscator.go:420-427`).
    buf.extend_from_slice(&OBFUSCATE_MAGIC_VALUE.to_be_bytes());
    buf.extend_from_slice(&(padding.len() as u32).to_be_bytes());
    buf.extend_from_slice(&padding);

    if prefix_spec_name.is_some() {
        let spec_name = prefix
            .map(|p| p.spec_name.as_str())
            .expect("prefix_spec_name is only set when a prefix was present");
        let header = encode_prefix_header(spec_name)?;
        buf.extend_from_slice(&header);
    }

    // RC4-encrypt starting at the magic value (`obfuscator.go:450-452`).
    c2s_cipher.apply_keystream(&mut buf[magic_start_index..]);

    Ok(ClientPreamble {
        wire_bytes: buf,
        prefix_len,
        padding_len: padding.len(),
        prefix_spec_name,
    })
}

/// Builds a server preamble `[prefix][terminator]` for prefixed OSSH streams
/// (`obfuscator.go:461-487`). Returns `Ok(None)` when `prefix_bytes` is `None`
/// or empty. Short prefixes are padded randomly to 24 bytes; use
/// [`make_server_preamble_with_seed`] for deterministic padding bytes.
pub fn make_server_preamble(
    keyword: &str,
    prefix_bytes: Option<&[u8]>,
) -> Result<Option<(Vec<u8>, usize)>, ObfuscatorError> {
    make_server_preamble_with_seed(keyword, prefix_bytes, None)
}

/// Same as [`make_server_preamble`] with an optional 32-byte seed for
/// deterministic prefix-padding bytes. The returned prefix length is the
/// padded length (24 when the input was shorter).
pub fn make_server_preamble_with_seed(
    keyword: &str,
    prefix_bytes: Option<&[u8]>,
    prefix_padding_seed: Option<&[u8; PRNG_SEED_LENGTH]>,
) -> Result<Option<(Vec<u8>, usize)>, ObfuscatorError> {
    if keyword.is_empty() {
        return Err(ObfuscatorError::MissingKeyword);
    }
    let Some(prefix) = prefix_bytes else {
        return Ok(None);
    };
    if prefix.is_empty() {
        return Ok(None);
    }
    if prefix.len() > PREFIX_MAX_LENGTH {
        return Err(ObfuscatorError::PrefixTooLong(prefix.len()));
    }
    let padded = pad_prefix_to_min_len(prefix, PREAMBLE_HEADER_LENGTH, prefix_padding_seed)?;
    let terminator = make_terminator(keyword, &padded, OBFUSCATE_SERVER_TO_CLIENT_IV)?;
    let padded_len = padded.len();
    let mut out = Vec::with_capacity(padded_len + terminator.len());
    out.extend_from_slice(&padded);
    out.extend_from_slice(&terminator);
    Ok(Some((out, padded_len)))
}

/// Output of parsing a client OSSH preamble on the server side.
pub struct ParsedClientPreamble {
    pub obfuscator_seed: [u8; OBFUSCATE_SEED_LENGTH],
    pub c2s_cipher: Rc4,
    pub s2c_cipher: Rc4,
    pub padding_len: usize,
    /// Server's padding PRNG seed extracted from `padding[0..32]` when `padding.len() >= 32`,
    /// or `None` for legacy clients sending `< 32` bytes of padding (`obfuscator.go:623-634`).
    pub extracted_padding_seed: Option<[u8; PRNG_SEED_LENGTH]>,
    pub prefix_spec_name: Option<String>,
    /// Total wire bytes consumed from the input buffer.
    pub consumed: usize,
}

impl std::fmt::Debug for ParsedClientPreamble {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedClientPreamble")
            .field("obfuscator_seed", &"<redacted>")
            .field("c2s_cipher", &self.c2s_cipher)
            .field("s2c_cipher", &self.s2c_cipher)
            .field("padding_len", &self.padding_len)
            .field(
                "extracted_padding_seed",
                &self
                    .extracted_padding_seed
                    .map(|_| "<redacted>")
                    .unwrap_or("<none>"),
            )
            .field("prefix_spec_name", &self.prefix_spec_name)
            .field("consumed", &self.consumed)
            .finish()
    }
}

/// Pure server-side parser for a client preamble (supports both non-prefixed and prefixed
/// streams), matching `psiphon/common/obfuscator/obfuscator.go:494-671`.
///
/// Validates `OBFUSCATE_MAGIC_VALUE` **before** checking `padding_length` per `obfuscator.go:533-535`.
pub fn parse_client_preamble(
    wire: &[u8],
    keyword: &str,
) -> Result<ParsedClientPreamble, ObfuscatorError> {
    parse_client_preamble_inner(wire, keyword, false, 0)
}

fn parse_client_preamble_inner(
    wire: &[u8],
    keyword: &str,
    removed_prefix: bool,
    base_offset: usize,
) -> Result<ParsedClientPreamble, ObfuscatorError> {
    if keyword.is_empty() {
        return Err(ObfuscatorError::MissingKeyword);
    }
    if wire.len() < PREAMBLE_HEADER_LENGTH {
        return Err(ObfuscatorError::UnexpectedEof);
    }

    let mut ossh_seed = [0u8; OBFUSCATE_SEED_LENGTH];
    ossh_seed.copy_from_slice(&wire[..OBFUSCATE_SEED_LENGTH]);

    let (mut c2s_cipher, s2c_cipher) = init_obfuscator_ciphers(&ossh_seed, keyword)?;

    let mut fixed = [0u8; 8];
    fixed.copy_from_slice(&wire[OBFUSCATE_SEED_LENGTH..PREAMBLE_HEADER_LENGTH]);
    c2s_cipher.apply_keystream(&mut fixed);

    let magic = u32::from_be_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
    let padding_len_i32 = i32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);

    // Validate magic BEFORE acting on padding_len (`obfuscator.go:533-535`).
    if magic == OBFUSCATE_MAGIC_VALUE {
        if padding_len_i32 < 0 || (padding_len_i32 as usize) > OBFUSCATE_MAX_PADDING {
            return Err(ObfuscatorError::InvalidPaddingLength(padding_len_i32));
        }
        let padding_len = padding_len_i32 as usize;
        let pad_end = PREAMBLE_HEADER_LENGTH + padding_len;
        if wire.len() < pad_end {
            return Err(ObfuscatorError::UnexpectedEof);
        }

        let mut padding = wire[PREAMBLE_HEADER_LENGTH..pad_end].to_vec();
        c2s_cipher.apply_keystream(&mut padding);

        let mut cursor = pad_end;
        let mut prefix_spec_name = None;
        if removed_prefix {
            if wire.len() < cursor + 4 {
                return Err(ObfuscatorError::UnexpectedEof);
            }
            let mut hdr_fixed = [0u8; 4];
            hdr_fixed.copy_from_slice(&wire[cursor..cursor + 4]);
            c2s_cipher.apply_keystream(&mut hdr_fixed);
            let version = u16::from_be_bytes([hdr_fixed[0], hdr_fixed[1]]);
            if version != PREFIX_HEADER_VERSION {
                return Err(ObfuscatorError::InvalidPrefixVersion(version));
            }
            let spec_len = u16::from_be_bytes([hdr_fixed[2], hdr_fixed[3]]) as usize;
            if spec_len > PREFIX_MAX_HEADER_LENGTH {
                return Err(ObfuscatorError::InvalidPrefixHeaderLength(spec_len));
            }
            cursor += 4;
            if wire.len() < cursor + spec_len {
                return Err(ObfuscatorError::UnexpectedEof);
            }
            let mut spec_bytes = wire[cursor..cursor + spec_len].to_vec();
            c2s_cipher.apply_keystream(&mut spec_bytes);
            cursor += spec_len;
            prefix_spec_name = Some(String::from_utf8_lossy(&spec_bytes).into_owned());
        }

        let extracted_padding_seed = if padding.len() >= PRNG_SEED_LENGTH {
            let mut s = [0u8; PRNG_SEED_LENGTH];
            s.copy_from_slice(&padding[..PRNG_SEED_LENGTH]);
            Some(s)
        } else {
            None
        };

        return Ok(ParsedClientPreamble {
            obfuscator_seed: ossh_seed,
            c2s_cipher,
            s2c_cipher,
            padding_len,
            extracted_padding_seed,
            prefix_spec_name,
            consumed: base_offset + cursor,
        });
    }

    if removed_prefix {
        return Err(ObfuscatorError::InvalidMagic);
    }

    // No valid magic in first 24 bytes: attempt prefixed stream terminator search
    // (`obfuscator.go:639-667`).
    let terminator = make_terminator(
        keyword,
        &wire[..PREAMBLE_HEADER_LENGTH],
        OBFUSCATE_CLIENT_TO_SERVER_IV,
    )?;
    let search_region_end = wire.len().min(PREAMBLE_HEADER_LENGTH + PREFIX_MAX_LENGTH);
    let search_slice = &wire[PREAMBLE_HEADER_LENGTH..search_region_end];
    let Some(pos) = find_subslice(search_slice, &terminator) else {
        return Err(ObfuscatorError::InvalidMagic);
    };
    let after_terminator = PREAMBLE_HEADER_LENGTH + pos + PREFIX_TERMINATOR_LENGTH;
    parse_client_preamble_inner(
        &wire[after_terminator..],
        keyword,
        true,
        base_offset + after_terminator,
    )
}

/// Generates server SSH identification-line padding per
/// `psiphon/common/obfuscator/obfuscatedSshConn.go:783-814`.
///
/// Total length is uniformly sampled in `[2, 8192]`. Bytes are zero except `\r\n`
/// at the end of each line (line length in `[2, 512]` inclusive).
pub fn make_server_identification_line_padding(prng: &mut PsiphonPrng) -> Vec<u8> {
    let mut padding_length = prng.intn(OBFUSCATE_MAX_PADDING - 2 + 1) + 2;
    let mut padding = vec![0u8; padding_length];

    let mut line_start = 0usize;
    while padding_length > 0 {
        let mut line_length = padding_length.min(SERVER_IDENT_PADDING_MAX_LINE_LEN);
        if padding_length - line_length > 0
            && padding_length - line_length < SERVER_IDENT_PADDING_MIN_LINE_LEN
        {
            line_length -= SERVER_IDENT_PADDING_MIN_LINE_LEN - (padding_length - line_length);
        }
        padding[line_start + line_length - 2] = b'\r';
        padding[line_start + line_length - 1] = b'\n';
        line_start += line_length;
        padding_length -= line_length;
    }

    padding
}

/// Parsed 5-byte SSH binary packet header (`obfuscatedSshConn.go:897-914`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshPacketPrefix {
    pub packet_length: usize,
    pub padding_length: usize,
    pub payload_length: usize,
    /// Full wire size of the packet in KEX phase (MAC length = 0): `4 + packet_length`.
    pub message_length: usize,
}

/// Parses and validates a 5-byte SSH packet prefix (`obfuscatedSshConn.go:897-914`).
pub fn parse_ssh_packet_prefix(
    prefix: &[u8; SSH_PACKET_PREFIX_LENGTH],
) -> Result<SshPacketPrefix, ObfuscatorError> {
    let packet_length_u32 = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    let packet_length = packet_length_u32 as usize;
    if !(1..=SSH_MAX_PACKET_LENGTH).contains(&packet_length) {
        return Err(ObfuscatorError::InvalidSshPacketLength(packet_length_u32));
    }

    let padding_length_u8 = prefix[4];
    let padding_length = padding_length_u8 as usize;
    if padding_length >= packet_length {
        return Err(ObfuscatorError::InvalidSshPaddingLength {
            packet_length: packet_length_u32,
            padding_length: padding_length_u8,
        });
    }

    let payload_length = packet_length - padding_length - 1;
    let message_length = SSH_PACKET_PREFIX_LENGTH + packet_length - 1;
    Ok(SshPacketPrefix {
        packet_length,
        padding_length,
        payload_length,
        message_length,
    })
}

/// Writes `packet_length` (BE u32) and `padding_length` (u8) into the first 5 bytes of `buf`
/// (`obfuscatedSshConn.go:916-919`).
pub fn write_ssh_packet_prefix(buf: &mut [u8], packet_length: u32, padding_length: u8) {
    debug_assert!(buf.len() >= SSH_PACKET_PREFIX_LENGTH);
    buf[0..4].copy_from_slice(&packet_length.to_be_bytes());
    buf[4] = padding_length;
}

/// Extracts a `\r\n`-terminated SSH identification line from the front of `write_buf`
/// (`obfuscatedSshConn.go:816-824`).
pub fn extract_ssh_identification_line(write_buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let pos = find_subslice(write_buf, b"\r\n")?;
    let line_len = pos + 2;
    let line = write_buf.drain(..line_len).collect();
    Some(line)
}

/// Applies the write-side KEX packet padding transform to a single complete SSH packet
/// (`obfuscatedSshConn.go:826-895`).
///
/// Returns `(transformed_packet_plaintext, is_msg_newkeys)`.
pub fn transform_ssh_kex_packet(
    packet: &[u8],
    padding_prng: &mut PsiphonPrng,
    legacy_padding: bool,
    enable_extra_padding: bool,
) -> Result<(Vec<u8>, bool), ObfuscatorError> {
    if packet.len() < SSH_PACKET_PREFIX_LENGTH {
        return Err(ObfuscatorError::UnexpectedEof);
    }
    let prefix_arr: [u8; SSH_PACKET_PREFIX_LENGTH] = packet[..SSH_PACKET_PREFIX_LENGTH]
        .try_into()
        .expect("slice length is 5");
    let hdr = parse_ssh_packet_prefix(&prefix_arr)?;
    if packet.len() != hdr.message_length {
        return Err(ObfuscatorError::UnexpectedEof);
    }

    let is_msg_newkeys = hdr.payload_length > 0 && packet[SSH_PACKET_PREFIX_LENGTH] == SSH_MSG_NEWKEYS;

    let extra_padding_len = if !enable_extra_padding {
        0
    } else if !legacy_padding {
        let possible = SSH_MAX_PADDING_LENGTH - hdr.padding_length;
        if possible > 0 {
            padding_prng.intn(possible + 1)
        } else {
            0
        }
    } else {
        let possible_blocks = (SSH_MAX_PADDING_LENGTH - hdr.padding_length) / SSH_PADDING_MULTIPLE;
        if possible_blocks > 0 {
            padding_prng.intn(possible_blocks) * SSH_PADDING_MULTIPLE
        } else {
            0
        }
    };

    let mut out = Vec::with_capacity(packet.len() + extra_padding_len);
    out.extend_from_slice(packet);
    if extra_padding_len > 0 {
        let extra = padding_prng.bytes(extra_padding_len);
        write_ssh_packet_prefix(
            &mut out,
            (hdr.packet_length + extra_padding_len) as u32,
            (hdr.padding_length + extra_padding_len) as u8,
        );
        out.extend_from_slice(&extra);
    }

    Ok((out, is_msg_newkeys))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// State Machine Types & Configurations
// ---------------------------------------------------------------------------

/// Role of the OSSH endpoint (`obfuscatedSshConn.go:78-83`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObfuscationMode {
    Client,
    Server,
}

/// Read-direction obfuscation state (`obfuscatedSshConn.go:85-95`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadState {
    ClientReadPrefix,
    IdentificationLines,
    KexPackets,
    Flush,
    Finished,
}

/// Write-direction obfuscation state (`obfuscatedSshConn.go:97-105`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteState {
    ClientSendPreamble,
    ServerSendPrefixAndIdentPadding,
    IdentificationLine,
    KexPackets,
    Finished,
}

/// Client configuration for [`ObfuscatedSshStream::new_client`].
#[derive(Clone)]
pub struct ClientConfig {
    /// Shared OSSH keyword (raw UTF-8/ASCII bytes, e.g., `ServerEntry.sshObfuscatedKey`).
    pub keyword: String,
    /// Optional explicit 16-byte obfuscator seed (uses CSPRNG if `None`).
    /// Production callers MUST leave `None` so every connection gets a fresh seed.
    pub obfuscator_seed: Option<[u8; OBFUSCATE_SEED_LENGTH]>,
    /// Optional explicit 32-byte padding PRNG seed (uses CSPRNG if `None`).
    pub padding_prng_seed: Option<[u8; PRNG_SEED_LENGTH]>,
    /// Optional minimum client preamble padding (clamped/fallback to `[32, 8192]`).
    pub min_padding: Option<usize>,
    /// Optional maximum client preamble padding (clamped/fallback to `[32, 8192]`).
    pub max_padding: Option<usize>,
    /// Optional OSSH prefix specification.
    pub prefix: Option<ClientPrefixConfig>,
    /// Whether to inject random KEX extra padding on write (default: `true`, matches Go).
    pub enable_kex_extra_padding: bool,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("keyword", &"<redacted>")
            .field("keyword_len", &self.keyword.len())
            .field(
                "obfuscator_seed",
                &self
                    .obfuscator_seed
                    .as_ref()
                    .map(|s| format!("<redacted len={}>", s.len()))
                    .unwrap_or_else(|| "<none>".to_string()),
            )
            .field(
                "padding_prng_seed",
                &self
                    .padding_prng_seed
                    .as_ref()
                    .map(|s| format!("<redacted len={}>", s.len()))
                    .unwrap_or_else(|| "<none>".to_string()),
            )
            .field("min_padding", &self.min_padding)
            .field("max_padding", &self.max_padding)
            .field("prefix", &self.prefix)
            .field("enable_kex_extra_padding", &self.enable_kex_extra_padding)
            .finish()
    }
}

impl ClientConfig {
    /// Creates a standard client configuration for `keyword` with secure random seeds.
    pub fn new(keyword: impl Into<String>) -> Self {
        Self {
            keyword: keyword.into(),
            obfuscator_seed: None,
            padding_prng_seed: None,
            min_padding: None,
            max_padding: None,
            prefix: None,
            enable_kex_extra_padding: true,
        }
    }
}

/// Server configuration for [`ObfuscatedSshStream::accept_server`].
#[derive(Clone)]
pub struct ServerConfig {
    /// Shared OSSH keyword.
    pub keyword: String,
    /// Optional server prefix specs keyed by spec name (used only if client sent a prefix).
    pub prefix_specs: Vec<ServerPrefixSpec>,
    /// Whether to inject random KEX extra padding on write (default: `true`, matches Go).
    pub enable_kex_extra_padding: bool,
    /// Optional replay-detection history. When `None` (default), duplicate seeds
    /// are not checked, preserving the original behavior.
    pub seed_history: Option<Arc<SeedHistory>>,
    /// Whether duplicates from the same client IP are rejected. Defaults to
    /// `true`, matching upstream's strict-history default (`DisableStrictHistoryMode == false`).
    pub strict_mode: bool,
    /// Client/peer IP address string recorded in [`Self::seed_history`]. Empty by default.
    pub client_ip: String,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("keyword", &"<redacted>")
            .field("keyword_len", &self.keyword.len())
            .field("prefix_specs", &self.prefix_specs)
            .field("enable_kex_extra_padding", &self.enable_kex_extra_padding)
            .field("seed_history_enabled", &self.seed_history.is_some())
            .field("strict_mode", &self.strict_mode)
            .field("client_ip", &self.client_ip)
            .finish()
    }
}

impl ServerConfig {
    pub fn new(keyword: impl Into<String>) -> Self {
        Self {
            keyword: keyword.into(),
            prefix_specs: Vec::new(),
            enable_kex_extra_padding: true,
            seed_history: None,
            strict_mode: true,
            client_ip: String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Seed History (matches psiphon/common/obfuscator/history.go)
// ---------------------------------------------------------------------------

/// Default seed TTL: 24 hours (`HISTORY_SEED_TTL`, `history.go:35`).
pub const HISTORY_SEED_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Default seed max entries: 1,000,000 (`HISTORY_SEED_MAX_ENTRIES`, `history.go:36`).
pub const HISTORY_SEED_MAX_ENTRIES: usize = 1_000_000;
/// Default client IP TTL: 2 minutes (`HISTORY_CLIENT_IP_TTL`, `history.go:37`).
pub const HISTORY_CLIENT_IP_TTL: Duration = Duration::from_secs(2 * 60);
/// Default client IP max entries: 10,000 (`HISTORY_CLIENT_IP_MAX_ENTRIES`, `history.go:38`).
pub const HISTORY_CLIENT_IP_MAX_ENTRIES: usize = 10_000;

/// Configuration for [`SeedHistory`]. Zero-valued fields fall back to the
/// defaults above when passed to [`SeedHistory::new`], matching upstream
/// `NewSeedHistory` (`history.go:61-95`).
#[derive(Debug, Clone, Copy)]
pub struct SeedHistoryConfig {
    pub seed_ttl: Duration,
    pub seed_max_entries: usize,
    pub client_ip_ttl: Duration,
    pub client_ip_max_entries: usize,
}

impl Default for SeedHistoryConfig {
    fn default() -> Self {
        Self {
            seed_ttl: HISTORY_SEED_TTL,
            seed_max_entries: HISTORY_SEED_MAX_ENTRIES,
            client_ip_ttl: HISTORY_CLIENT_IP_TTL,
            client_ip_max_entries: HISTORY_CLIENT_IP_MAX_ENTRIES,
        }
    }
}

/// Outcome of [`SeedHistory::add_new`] / [`SeedHistory::add_new_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedHistoryOutcome {
    /// Seed was not present (or its TTL expired); accepted and recorded.
    AcceptedNew,
    /// Duplicate seed from the same client IP, accepted because strict mode is off.
    AcceptedDuplicateSameIp,
    /// Duplicate seed from the same client IP, rejected because strict mode is on.
    RejectedDuplicateSameIpStrict,
    /// Duplicate seed from a different client IP, rejected.
    RejectedDuplicateDifferentIp,
    /// Duplicate seed whose client-IP record expired or was evicted, rejected.
    RejectedDuplicateUnknownIp,
}

impl SeedHistoryOutcome {
    /// Whether the seed is allowed to proceed.
    pub fn accepted(&self) -> bool {
        matches!(
            self,
            Self::AcceptedNew | Self::AcceptedDuplicateSameIp
        )
    }

    /// Whether the seed was already present in the history.
    pub fn is_duplicate(&self) -> bool {
        !matches!(self, Self::AcceptedNew)
    }
}

/// Replay-detection history for OSSH seeds, matching the semantics of
/// upstream `psiphon/common/obfuscator/history.go`.
///
/// Seeds are tracked with `seed_ttl` and a separate, shorter-lived map stores
/// the client IP observed when the seed was first added (`client_ip_ttl`).
///
/// Capacity eviction is FIFO by insertion time (the oldest inserted entry is
/// evicted when the map is full). Upstream uses an LRU cache; because seed
/// entries are written once and read only on duplicate arrival, FIFO is a close
/// approximation, but a duplicate read does not refresh recency here, so which
/// entry is evicted can differ from upstream under mixed traffic. Duplicate
/// lookups also do not extend the seed or client-IP TTL. These differences are
/// documented and intentional.
pub struct SeedHistory {
    inner: Mutex<SeedHistoryInner>,
}

struct SeedHistoryInner {
    config: SeedHistoryConfig,
    /// `seed -> (inserted_at, insertion_seq)`. TTL is measured from `inserted_at`;
    /// duplicate lookups never refresh it (matching the documented semantics).
    seeds: HashMap<Vec<u8>, (Instant, u64)>,
    /// FIFO insertion queue for `seeds`, ordered oldest-first by insertion time.
    /// Stale entries (superseded/removed keys) are discarded lazily by sequence id.
    seed_order: VecDeque<(Vec<u8>, u64)>,
    client_ips: HashMap<Vec<u8>, (String, Instant, u64)>,
    /// FIFO insertion queue for `client_ips`, same lazy-stale handling.
    ip_order: VecDeque<(Vec<u8>, u64)>,
    next_seq: u64,
}

impl SeedHistory {
    /// Creates a new history. `None` (or zero fields in `Some(config)`) uses
    /// the upstream defaults.
    pub fn new(config: Option<SeedHistoryConfig>) -> Self {
        let defaults = SeedHistoryConfig::default();
        let config = match config {
            None => defaults,
            Some(cfg) => SeedHistoryConfig {
                seed_ttl: if cfg.seed_ttl.is_zero() {
                    defaults.seed_ttl
                } else {
                    cfg.seed_ttl
                },
                seed_max_entries: if cfg.seed_max_entries == 0 {
                    defaults.seed_max_entries
                } else {
                    cfg.seed_max_entries
                },
                client_ip_ttl: if cfg.client_ip_ttl.is_zero() {
                    defaults.client_ip_ttl
                } else {
                    cfg.client_ip_ttl
                },
                client_ip_max_entries: if cfg.client_ip_max_entries == 0 {
                    defaults.client_ip_max_entries
                } else {
                    cfg.client_ip_max_entries
                },
            },
        };
        Self {
            inner: Mutex::new(SeedHistoryInner {
                config,
                seeds: HashMap::new(),
                seed_order: VecDeque::new(),
                client_ips: HashMap::new(),
                ip_order: VecDeque::new(),
                next_seq: 0,
            }),
        }
    }

    /// Records `seed` using the current time. See [`Self::add_new_at`].
    pub fn add_new(&self, strict_mode: bool, client_ip: &str, seed: &[u8]) -> SeedHistoryOutcome {
        self.add_new_at(Instant::now(), strict_mode, client_ip, seed)
    }

    /// Time-injectable variant of [`Self::add_new`] for deterministic tests.
    pub fn add_new_at(
        &self,
        now: Instant,
        strict_mode: bool,
        client_ip: &str,
        seed: &[u8],
    ) -> SeedHistoryOutcome {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.purge_expired(now);

        if inner.seeds.get(seed).copied().is_some() {
            return match inner.client_ips.get(seed) {
                Some((previous_ip, _, _)) => {
                    if previous_ip == client_ip {
                        if strict_mode {
                            SeedHistoryOutcome::RejectedDuplicateSameIpStrict
                        } else {
                            SeedHistoryOutcome::AcceptedDuplicateSameIp
                        }
                    } else {
                        SeedHistoryOutcome::RejectedDuplicateDifferentIp
                    }
                }
                None => SeedHistoryOutcome::RejectedDuplicateUnknownIp,
            };
        }

        inner.insert(seed.to_vec(), client_ip.to_string(), now);
        SeedHistoryOutcome::AcceptedNew
    }
}

impl SeedHistoryInner {
    /// Incrementally drops entries whose TTL has elapsed. Because both tables
    /// are ordered oldest-first by insertion time, only the front of each queue
    /// can be expired; this is amortized O(1) per insertion instead of scanning
    /// the full tables.
    fn purge_expired(&mut self, now: Instant) {
        let seed_ttl = self.config.seed_ttl;
        while let Some((key, seq)) = self.seed_order.front().map(|(k, s)| (k.clone(), *s)) {
            let (at, map_seq) = match self.seeds.get(&key) {
                Some(&(at, map_seq)) => (at, map_seq),
                None => {
                    self.seed_order.pop_front();
                    continue;
                }
            };
            if map_seq != seq {
                self.seed_order.pop_front();
                continue;
            }
            if now.saturating_duration_since(at) < seed_ttl {
                break;
            }
            self.seed_order.pop_front();
            self.seeds.remove(&key);
            self.client_ips.remove(&key);
        }

        let ip_ttl = self.config.client_ip_ttl;
        while let Some((key, seq)) = self.ip_order.front().map(|(k, s)| (k.clone(), *s)) {
            let (at, map_seq) = match self.client_ips.get(&key) {
                Some((_, at, map_seq)) => (*at, *map_seq),
                None => {
                    self.ip_order.pop_front();
                    continue;
                }
            };
            if map_seq != seq {
                self.ip_order.pop_front();
                continue;
            }
            if now.saturating_duration_since(at) < ip_ttl {
                break;
            }
            self.ip_order.pop_front();
            self.client_ips.remove(&key);
        }
    }

    /// Inserts a new seed, evicting the oldest entry in O(1) when at capacity.
    fn insert(&mut self, seed: Vec<u8>, client_ip: String, now: Instant) {
        if self.config.seed_max_entries > 0 && self.seeds.len() >= self.config.seed_max_entries {
            while let Some((old_key, old_seq)) = self.seed_order.pop_front() {
                let current = matches!(
                    self.seeds.get(&old_key),
                    Some(&(_, seq)) if seq == old_seq
                );
                if current {
                    self.seeds.remove(&old_key);
                    self.client_ips.remove(&old_key);
                    break;
                }
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.seeds.insert(seed.clone(), (now, seq));
        self.seed_order.push_back((seed.clone(), seq));

        if self.config.client_ip_max_entries > 0
            && self.client_ips.len() >= self.config.client_ip_max_entries
            && !self.client_ips.contains_key(&seed)
        {
            while let Some((old_key, old_seq)) = self.ip_order.pop_front() {
                let current = matches!(
                    self.client_ips.get(&old_key),
                    Some((_, _, seq)) if *seq == old_seq
                );
                if current {
                    self.client_ips.remove(&old_key);
                    break;
                }
            }
        }
        let ip_seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.client_ips.insert(seed.clone(), (client_ip, now, ip_seq));
        self.ip_order.push_back((seed, ip_seq));
    }
}

// ---------------------------------------------------------------------------
// Internal Async Read/Write Sub-States (Cancel/Pending Safe, Zero Over-Read)
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum PrefixReadPhase {
    /// Reading initial 24 bytes to compute the S2C terminator.
    ReadingHead {
        buf: [u8; PREAMBLE_HEADER_LENGTH],
        filled: usize,
    },
    /// Scanning incoming chunks up to `PREFIX_MAX_LENGTH` for the 16-byte terminator.
    Scanning {
        terminator: [u8; PREFIX_TERMINATOR_LENGTH],
        window: Vec<u8>,
        total_searched: usize,
    },
}

#[derive(Debug)]
enum KexReadPhase {
    /// Reading exact remaining bytes of the 5-byte SSH packet prefix.
    ReadingPrefix {
        buf: [u8; SSH_PACKET_PREFIX_LENGTH],
        filled: usize,
    },
    /// Reading exact remaining bytes of the SSH packet body (`message_length - 5`).
    ReadingBody {
        pkt: Vec<u8>,
        filled: usize,
        payload_length: usize,
    },
}

// ---------------------------------------------------------------------------
// AsyncRead / AsyncWrite Wrapper: ObfuscatedSshStream<T>
// ---------------------------------------------------------------------------

pin_project! {
    /// `tokio::io::AsyncRead` + `tokio::io::AsyncWrite` wrapper implementing the
    /// Psiphon OSSH obfuscation state machine.
    ///
    /// - Client mode ([`Self::new_client`]) is non-blocking; the preamble is injected
    ///   together with the SSH identification line on the first write.
    /// - Server mode ([`Self::accept_server`]) asynchronously reads and validates the
    ///   client preamble before returning the wrapped stream.
    /// - Read and write directions switch independently to zero-overhead passthrough
    ///   (`ReadState::Finished` / `WriteState::Finished`) after their respective first
    ///   `SSH_MSG_NEWKEYS` packet is delivered/sent.
    pub struct ObfuscatedSshStream<T> {
        #[pin]
        inner: T,
        mode: ObfuscationMode,
        keyword: String,
        enable_kex_extra_padding: bool,

        // Stream ciphers (directionally assigned in constructor).
        read_cipher: Rc4,
        write_cipher: Rc4,

        // Padding PRNG derived with salt "obfuscated-ssh-padding" (`obfuscatedSshConn.go:207`).
        padding_prng_seed: [u8; PRNG_SEED_LENGTH],
        padding_prng: PsiphonPrng,
        legacy_padding: bool,

        // Staged wire preamble (consumed once on first write).
        preamble: Option<Vec<u8>>,
        prefix_spec_name: Option<String>,
        client_padding_len: Option<usize>,
        server_ident_padding_len: Option<usize>,

        // Read state machine.
        read_state: ReadState,
        prefix_read_phase: Option<PrefixReadPhase>,
        // Leftover raw wire bytes buffered after locating a prefix terminator.
        prefix_leftover: Vec<u8>,
        prefix_leftover_pos: usize,
        // Current identification line being accumulated byte-by-byte.
        ident_line_buf: Vec<u8>,
        // Current KEX packet read sub-phase.
        kex_read_phase: KexReadPhase,
        // Decrypted bytes ready to be delivered to upper-layer `poll_read`.
        read_deliver_buf: Vec<u8>,
        read_deliver_pos: usize,
        // Pending transition to apply once `read_deliver_buf` is fully drained.
        read_next_state: Option<ReadState>,

        // Write state machine.
        write_state: WriteState,
        // Unprocessed plaintext bytes received from upper-layer `poll_write`.
        write_plain_buf: Vec<u8>,
        // Wire-ready bytes queued to be written to `inner`.
        write_wire_buf: Vec<u8>,
        write_wire_pos: usize,
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for ObfuscatedSshStream<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObfuscatedSshStream")
            .field("inner", &self.inner)
            .field("mode", &self.mode)
            .field("keyword", &"<redacted>")
            .field("keyword_len", &self.keyword.len())
            .field("enable_kex_extra_padding", &self.enable_kex_extra_padding)
            .field("read_cipher", &self.read_cipher)
            .field("write_cipher", &self.write_cipher)
            .field("padding_prng_seed", &"<redacted>")
            .field("padding_prng", &self.padding_prng)
            .field("legacy_padding", &self.legacy_padding)
            .field(
                "preamble",
                &self
                    .preamble
                    .as_ref()
                    .map(|p| format!("<redacted len={}>", p.len())),
            )
            .field("prefix_spec_name", &self.prefix_spec_name)
            .field("client_padding_len", &self.client_padding_len)
            .field("server_ident_padding_len", &self.server_ident_padding_len)
            .field("read_state", &self.read_state)
            .field("read_deliver_len", &self.read_deliver_buf.len())
            .field("write_state", &self.write_state)
            .field("write_plain_len", &self.write_plain_buf.len())
            .field("write_wire_len", &self.write_wire_buf.len())
            .finish_non_exhaustive()
    }
}

impl<T> ObfuscatedSshStream<T> {
    /// Creates a client-mode OSSH stream wrapper without performing network I/O
    /// (`obfuscatedSshConn.go:114-116, 151-171`).
    pub fn new_client(inner: T, config: ClientConfig) -> Result<Self, ObfuscatorError> {
        if config.keyword.is_empty() {
            return Err(ObfuscatorError::MissingKeyword);
        }

        let obfuscator_seed = match config.obfuscator_seed {
            Some(s) => s,
            None => {
                let mut s = [0u8; OBFUSCATE_SEED_LENGTH];
                getrandom::fill(&mut s).map_err(|e| ObfuscatorError::Rng(e.to_string()))?;
                s
            }
        };

        let padding_prng_seed = match config.padding_prng_seed {
            Some(s) => s,
            None => {
                let mut s = [0u8; PRNG_SEED_LENGTH];
                getrandom::fill(&mut s).map_err(|e| ObfuscatorError::Rng(e.to_string()))?;
                s
            }
        };

        let mut init_padding_prng = PsiphonPrng::from_seed(padding_prng_seed);
        let (mut c2s_cipher, s2c_cipher) = init_obfuscator_ciphers(&obfuscator_seed, &config.keyword)?;
        let (min_pad, max_pad) = resolve_padding_bounds(config.min_padding, config.max_padding);

        let preamble = make_client_preamble_with_seed(
            &config.keyword,
            config.prefix.as_ref(),
            &mut init_padding_prng,
            min_pad,
            max_pad,
            &obfuscator_seed,
            &mut c2s_cipher,
        )?;

        let has_prefix = preamble.prefix_spec_name.is_some();
        let read_state = if has_prefix {
            ReadState::ClientReadPrefix
        } else {
            ReadState::IdentificationLines
        };
        let prefix_read_phase = if has_prefix {
            Some(PrefixReadPhase::ReadingHead {
                buf: [0u8; PREAMBLE_HEADER_LENGTH],
                filled: 0,
            })
        } else {
            None
        };

        let derived_padding_prng =
            PsiphonPrng::from_salted_seed(&padding_prng_seed, SSH_PADDING_PRNG_SALT);

        Ok(Self {
            inner,
            mode: ObfuscationMode::Client,
            keyword: config.keyword,
            enable_kex_extra_padding: config.enable_kex_extra_padding,
            read_cipher: s2c_cipher,
            write_cipher: c2s_cipher,
            padding_prng_seed,
            padding_prng: derived_padding_prng,
            legacy_padding: false,
            preamble: Some(preamble.wire_bytes),
            prefix_spec_name: preamble.prefix_spec_name,
            client_padding_len: Some(preamble.padding_len),
            server_ident_padding_len: None,
            read_state,
            prefix_read_phase,
            prefix_leftover: Vec::new(),
            prefix_leftover_pos: 0,
            ident_line_buf: Vec::new(),
            kex_read_phase: KexReadPhase::ReadingPrefix {
                buf: [0u8; SSH_PACKET_PREFIX_LENGTH],
                filled: 0,
            },
            read_deliver_buf: Vec::new(),
            read_deliver_pos: 0,
            read_next_state: None,
            write_state: WriteState::ClientSendPreamble,
            write_plain_buf: Vec::new(),
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
        })
    }

    /// Returns the endpoint mode (`Client` or `Server`).
    pub fn mode(&self) -> ObfuscationMode {
        self.mode
    }

    /// Returns the current read state.
    pub fn read_state(&self) -> ReadState {
        self.read_state
    }

    /// Returns the current write state.
    pub fn write_state(&self) -> WriteState {
        self.write_state
    }

    /// Returns `true` when the read direction has switched to un-obfuscated passthrough.
    pub fn is_read_finished(&self) -> bool {
        self.read_state == ReadState::Finished
    }

    /// Returns `true` when the write direction has switched to un-obfuscated passthrough.
    pub fn is_write_finished(&self) -> bool {
        self.write_state == WriteState::Finished
    }

    /// Returns `true` if peer's identification line contained `"Ganymed"` (`obfuscatedSshConn.go:468-470`).
    pub fn legacy_padding(&self) -> bool {
        self.legacy_padding
    }

    /// Returns the negotiated prefix spec name if this is a prefixed OSSH stream.
    pub fn prefix_spec_name(&self) -> Option<&str> {
        self.prefix_spec_name.as_deref()
    }

    /// Returns the 32-byte padding PRNG seed (client-configured or server-extracted from padding).
    pub fn padding_prng_seed(&self) -> &[u8; PRNG_SEED_LENGTH] {
        &self.padding_prng_seed
    }

    /// Returns the client preamble padding length (client mode only).
    pub fn client_padding_len(&self) -> Option<usize> {
        self.client_padding_len
    }

    /// Returns the server identification-line padding length (server mode, after first write).
    pub fn server_ident_padding_len(&self) -> Option<usize> {
        self.server_ident_padding_len
    }

    /// Shared reference to the inner transport.
    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    /// Mutable reference to the inner transport.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Consumes the wrapper and returns the inner transport.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + Unpin> ObfuscatedSshStream<T> {
    /// Accepts an incoming client OSSH stream by asynchronously reading and validating
    /// the client preamble (with optional prefix terminator search), matching
    /// `obfuscator.go:219-250, 494-671` and `obfuscatedSshConn.go:173-205`.
    pub async fn accept_server(
        mut inner: T,
        config: ServerConfig,
    ) -> Result<Self, ObfuscatorError> {
        if config.keyword.is_empty() {
            return Err(ObfuscatorError::MissingKeyword);
        }

        let (parsed, leftover) = read_server_preamble_async(&mut inner, &config).await?;

        let padding_prng_seed = match parsed.extracted_padding_seed {
            Some(s) => s,
            None => {
                let mut s = [0u8; PRNG_SEED_LENGTH];
                getrandom::fill(&mut s).map_err(|e| ObfuscatorError::Rng(e.to_string()))?;
                s
            }
        };

        let server_preamble = if let Some(ref spec_name) = parsed.prefix_spec_name {
            let prefix_bytes = if let Some(spec) =
                config.prefix_specs.iter().find(|s| &s.spec_name == spec_name)
            {
                spec.prefix_bytes.clone()
            } else {
                // Unknown spec -> 24 random bytes (`obfuscator.go:472-476`).
                let mut rnd = vec![0u8; PREAMBLE_HEADER_LENGTH];
                getrandom::fill(&mut rnd).map_err(|e| ObfuscatorError::Rng(e.to_string()))?;
                rnd
            };
            make_server_preamble(&config.keyword, Some(&prefix_bytes))?.map(|(bytes, _)| bytes)
        } else {
            None
        };

        let derived_padding_prng =
            PsiphonPrng::from_salted_seed(&padding_prng_seed, SSH_PADDING_PRNG_SALT);

        Ok(Self {
            inner,
            mode: ObfuscationMode::Server,
            keyword: config.keyword,
            enable_kex_extra_padding: config.enable_kex_extra_padding,
            read_cipher: parsed.c2s_cipher,
            write_cipher: parsed.s2c_cipher,
            padding_prng_seed,
            padding_prng: derived_padding_prng,
            legacy_padding: false,
            preamble: server_preamble,
            prefix_spec_name: parsed.prefix_spec_name,
            client_padding_len: Some(parsed.padding_len),
            server_ident_padding_len: None,
            read_state: ReadState::IdentificationLines,
            prefix_read_phase: None,
            prefix_leftover: leftover,
            prefix_leftover_pos: 0,
            ident_line_buf: Vec::new(),
            kex_read_phase: KexReadPhase::ReadingPrefix {
                buf: [0u8; SSH_PACKET_PREFIX_LENGTH],
                filled: 0,
            },
            read_deliver_buf: Vec::new(),
            read_deliver_pos: 0,
            read_next_state: None,
            write_state: WriteState::ServerSendPrefixAndIdentPadding,
            write_plain_buf: Vec::new(),
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
        })
    }
}

/// Applies optional server-side seed replay detection after the preamble magic
/// value has been validated (matching `obfuscator.go:564-581`).
fn check_seed_history(config: &ServerConfig, seed: &[u8; OBFUSCATE_SEED_LENGTH]) -> Result<(), ObfuscatorError> {
    if let Some(history) = &config.seed_history {
        let outcome = history.add_new(config.strict_mode, &config.client_ip, seed);
        if !outcome.accepted() {
            return Err(ObfuscatorError::DuplicateSeed);
        }
    }
    Ok(())
}

/// Async helper that reads the client preamble without over-reading in the non-prefixed case,
/// and returns any leftover bytes from the terminator search buffer in the prefixed case.
async fn read_server_preamble_async<T: AsyncRead + Unpin>(
    inner: &mut T,
    config: &ServerConfig,
) -> Result<(ParsedClientPreamble, Vec<u8>), ObfuscatorError> {
    let keyword = config.keyword.as_str();
    let mut head = [0u8; PREAMBLE_HEADER_LENGTH];
    read_exact_mapped(inner, &mut head).await?;

    let mut seed = [0u8; OBFUSCATE_SEED_LENGTH];
    seed.copy_from_slice(&head[..OBFUSCATE_SEED_LENGTH]);
    let (mut c2s, s2c) = init_obfuscator_ciphers(&seed, keyword)?;

    let mut fixed = [0u8; 8];
    fixed.copy_from_slice(&head[OBFUSCATE_SEED_LENGTH..]);
    c2s.apply_keystream(&mut fixed);
    let magic = u32::from_be_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
    let padding_len_i32 = i32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);

    if magic == OBFUSCATE_MAGIC_VALUE {
        // Check the seed history only after a valid magic value, before any
        // other work, matching upstream ordering (`obfuscator.go:564-581`).
        check_seed_history(config, &seed)?;
        if padding_len_i32 < 0 || (padding_len_i32 as usize) > OBFUSCATE_MAX_PADDING {
            return Err(ObfuscatorError::InvalidPaddingLength(padding_len_i32));
        }
        let padding_len = padding_len_i32 as usize;
        let mut padding = vec![0u8; padding_len];
        read_exact_mapped(inner, &mut padding).await?;
        c2s.apply_keystream(&mut padding);

        let extracted_padding_seed = if padding.len() >= PRNG_SEED_LENGTH {
            let mut s = [0u8; PRNG_SEED_LENGTH];
            s.copy_from_slice(&padding[..PRNG_SEED_LENGTH]);
            Some(s)
        } else {
            None
        };

        return Ok((
            ParsedClientPreamble {
                obfuscator_seed: seed,
                c2s_cipher: c2s,
                s2c_cipher: s2c,
                padding_len,
                extracted_padding_seed,
                prefix_spec_name: None,
                consumed: PREAMBLE_HEADER_LENGTH + padding_len,
            },
            Vec::new(),
        ));
    }

    // Prefixed stream fallback: search for HKDF terminator (`obfuscator.go:639-667`).
    let terminator = make_terminator(keyword, &head, OBFUSCATE_CLIENT_TO_SERVER_IV)?;
    let mut leftover = skip_up_to_token_async(inner, &terminator).await?;

    // Read post-terminator 24-byte header from leftover + inner.
    let mut post_head = [0u8; PREAMBLE_HEADER_LENGTH];
    read_from_leftover_or_inner(inner, &mut leftover, &mut post_head).await?;

    let mut post_seed = [0u8; OBFUSCATE_SEED_LENGTH];
    post_seed.copy_from_slice(&post_head[..OBFUSCATE_SEED_LENGTH]);
    let (mut post_c2s, post_s2c) = init_obfuscator_ciphers(&post_seed, keyword)?;

    let mut post_fixed = [0u8; 8];
    post_fixed.copy_from_slice(&post_head[OBFUSCATE_SEED_LENGTH..]);
    post_c2s.apply_keystream(&mut post_fixed);

    let post_magic = u32::from_be_bytes([post_fixed[0], post_fixed[1], post_fixed[2], post_fixed[3]]);
    let post_pad_i32 =
        i32::from_be_bytes([post_fixed[4], post_fixed[5], post_fixed[6], post_fixed[7]]);
    if post_magic != OBFUSCATE_MAGIC_VALUE {
        return Err(ObfuscatorError::InvalidMagic);
    }
    check_seed_history(config, &post_seed)?;
    if post_pad_i32 < 0 || (post_pad_i32 as usize) > OBFUSCATE_MAX_PADDING {
        return Err(ObfuscatorError::InvalidPaddingLength(post_pad_i32));
    }
    let padding_len = post_pad_i32 as usize;
    let mut padding = vec![0u8; padding_len];
    read_from_leftover_or_inner(inner, &mut leftover, &mut padding).await?;
    post_c2s.apply_keystream(&mut padding);

    // Read RC4-encrypted prefix header (`obfuscator.go:748-791`).
    let mut hdr_fixed = [0u8; 4];
    read_from_leftover_or_inner(inner, &mut leftover, &mut hdr_fixed).await?;
    post_c2s.apply_keystream(&mut hdr_fixed);
    let version = u16::from_be_bytes([hdr_fixed[0], hdr_fixed[1]]);
    if version != PREFIX_HEADER_VERSION {
        return Err(ObfuscatorError::InvalidPrefixVersion(version));
    }
    let spec_len = u16::from_be_bytes([hdr_fixed[2], hdr_fixed[3]]) as usize;
    if spec_len > PREFIX_MAX_HEADER_LENGTH {
        return Err(ObfuscatorError::InvalidPrefixHeaderLength(spec_len));
    }
    let mut spec_bytes = vec![0u8; spec_len];
    read_from_leftover_or_inner(inner, &mut leftover, &mut spec_bytes).await?;
    post_c2s.apply_keystream(&mut spec_bytes);
    let spec_name = String::from_utf8_lossy(&spec_bytes).into_owned();

    let extracted_padding_seed = if padding.len() >= PRNG_SEED_LENGTH {
        let mut s = [0u8; PRNG_SEED_LENGTH];
        s.copy_from_slice(&padding[..PRNG_SEED_LENGTH]);
        Some(s)
    } else {
        None
    };

    Ok((
        ParsedClientPreamble {
            obfuscator_seed: post_seed,
            c2s_cipher: post_c2s,
            s2c_cipher: post_s2c,
            padding_len,
            extracted_padding_seed,
            prefix_spec_name: Some(spec_name),
            consumed: PREAMBLE_HEADER_LENGTH + padding_len + 4 + spec_len,
        },
        leftover,
    ))
}

async fn read_exact_mapped<T: AsyncRead + Unpin>(
    inner: &mut T,
    buf: &mut [u8],
) -> Result<(), ObfuscatorError> {
    inner.read_exact(buf).await.map(|_| ()).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            ObfuscatorError::UnexpectedEof
        } else {
            ObfuscatorError::Io(e)
        }
    })
}

async fn read_from_leftover_or_inner<T: AsyncRead + Unpin>(
    inner: &mut T,
    leftover: &mut Vec<u8>,
    dst: &mut [u8],
) -> Result<(), ObfuscatorError> {
    let from_buf = leftover.len().min(dst.len());
    if from_buf > 0 {
        dst[..from_buf].copy_from_slice(&leftover[..from_buf]);
        leftover.drain(..from_buf);
    }
    if from_buf < dst.len() {
        read_exact_mapped(inner, &mut dst[from_buf..]).await?;
    }
    Ok(())
}

/// Async equivalent of `SkipReader.SkipUpToToken` (`skipReader.go:55-114`).
async fn skip_up_to_token_async<T: AsyncRead + Unpin>(
    inner: &mut T,
    token: &[u8; PREFIX_TERMINATOR_LENGTH],
) -> Result<Vec<u8>, ObfuscatorError> {
    let mut window = vec![0u8; PREFIX_TERMINATOR_LENGTH];
    read_exact_mapped(inner, &mut window).await?;
    if window.as_slice() == token {
        return Ok(Vec::new());
    }
    let mut total_read = PREFIX_TERMINATOR_LENGTH;
    let mut chunk = vec![0u8; PREFIX_TERM_SEARCH_BUF_SIZE];
    while total_read < PREFIX_MAX_LENGTH {
        let n = inner.read(&mut chunk).await?;
        if n == 0 {
            return Err(ObfuscatorError::PrefixTerminatorNotFound);
        }
        window.extend_from_slice(&chunk[..n]);
        if let Some(idx) = find_subslice(&window, token) {
            return Ok(window[idx + token.len()..].to_vec());
        }
        // Retain only the last `token.len()` bytes to catch boundary-spanning matches.
        let keep_from = window.len() - token.len();
        window.drain(..keep_from);
        total_read += n;
    }
    Err(ObfuscatorError::PrefixTerminatorNotFound)
}

// ---------------------------------------------------------------------------
// Helper: Poll raw bytes from `prefix_leftover` first, then `inner`
// ---------------------------------------------------------------------------

fn poll_raw_read<T: AsyncRead>(
    inner: Pin<&mut T>,
    leftover: &mut Vec<u8>,
    leftover_pos: &mut usize,
    cx: &mut Context<'_>,
    dst: &mut [u8],
) -> Poll<io::Result<usize>> {
    if *leftover_pos < leftover.len() {
        let avail = leftover.len() - *leftover_pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&leftover[*leftover_pos..*leftover_pos + n]);
        *leftover_pos += n;
        if *leftover_pos == leftover.len() {
            leftover.clear();
            *leftover_pos = 0;
        }
        return Poll::Ready(Ok(n));
    }
    let mut rbuf = ReadBuf::new(dst);
    match inner.poll_read(cx, &mut rbuf) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
    }
}

// ---------------------------------------------------------------------------
// AsyncRead Implementation
// ---------------------------------------------------------------------------

impl<T: AsyncRead> AsyncRead for ObfuscatedSshStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut this = self.project();

        loop {
            // Fast path: passthrough once Finished (`obfuscatedSshConn.go:338-341`).
            if *this.read_state == ReadState::Finished {
                if *this.prefix_leftover_pos < this.prefix_leftover.len() {
                    let avail = this.prefix_leftover.len() - *this.prefix_leftover_pos;
                    let n = avail.min(buf.remaining());
                    buf.put_slice(
                        &this.prefix_leftover[*this.prefix_leftover_pos..*this.prefix_leftover_pos + n],
                    );
                    *this.prefix_leftover_pos += n;
                    if *this.prefix_leftover_pos == this.prefix_leftover.len() {
                        this.prefix_leftover.clear();
                        *this.prefix_leftover_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                return this.inner.poll_read(cx, buf);
            }

            // Deliver any already-decrypted bytes waiting in `read_deliver_buf`.
            if *this.read_deliver_pos < this.read_deliver_buf.len() {
                let avail = this.read_deliver_buf.len() - *this.read_deliver_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(
                    &this.read_deliver_buf[*this.read_deliver_pos..*this.read_deliver_pos + n],
                );
                *this.read_deliver_pos += n;
                if *this.read_deliver_pos == this.read_deliver_buf.len() {
                    this.read_deliver_buf.clear();
                    *this.read_deliver_pos = 0;
                    if let Some(next) = this.read_next_state.take() {
                        *this.read_state = next;
                        if *this.read_state == ReadState::Flush {
                            // Delivery of the NEWKEYS packet finished cleanly in this read.
                            *this.read_state = ReadState::Finished;
                            this.read_deliver_buf.shrink_to(0);
                            this.ident_line_buf.clear();
                            this.ident_line_buf.shrink_to(0);
                        }
                    }
                }
                return Poll::Ready(Ok(()));
            }

            // If we somehow entered Flush with an empty buffer, finish immediately.
            if *this.read_state == ReadState::Flush {
                *this.read_state = ReadState::Finished;
                continue;
            }

            match *this.read_state {
                ReadState::ClientReadPrefix => {
                    let phase = this
                        .prefix_read_phase
                        .as_mut()
                        .expect("prefix_read_phase must be initialized in ClientReadPrefix");
                    match phase {
                        PrefixReadPhase::ReadingHead {
                            buf: head_buf,
                            filled,
                        } => {
                            while *filled < PREAMBLE_HEADER_LENGTH {
                                let n = match poll_raw_read(
                                    this.inner.as_mut(),
                                    this.prefix_leftover,
                                    this.prefix_leftover_pos,
                                    cx,
                                    &mut head_buf[*filled..],
                                ) {
                                    Poll::Pending => return Poll::Pending,
                                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                    Poll::Ready(Ok(0)) => {
                                        return Poll::Ready(Err(
                                            ObfuscatorError::UnexpectedEof.into(),
                                        ));
                                    }
                                    Poll::Ready(Ok(n)) => n,
                                };
                                *filled += n;
                            }
                            let terminator = match make_terminator(
                                this.keyword,
                                head_buf,
                                OBFUSCATE_SERVER_TO_CLIENT_IV,
                            ) {
                                Ok(t) => t,
                                Err(e) => return Poll::Ready(Err(e.into())),
                            };
                            *phase = PrefixReadPhase::Scanning {
                                terminator,
                                window: Vec::with_capacity(
                                    PREFIX_TERM_SEARCH_BUF_SIZE + PREFIX_TERMINATOR_LENGTH,
                                ),
                                total_searched: 0,
                            };
                        }
                        PrefixReadPhase::Scanning {
                            terminator,
                            window,
                            total_searched,
                        } => {
                            let mut tmp = [0u8; 1024];
                            let n = match poll_raw_read(
                                this.inner.as_mut(),
                                this.prefix_leftover,
                                this.prefix_leftover_pos,
                                cx,
                                &mut tmp,
                            ) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(
                                        ObfuscatorError::PrefixTerminatorNotFound.into(),
                                    ));
                                }
                                Poll::Ready(Ok(n)) => n,
                            };
                            window.extend_from_slice(&tmp[..n]);
                            *total_searched += n;
                            if let Some(idx) = find_subslice(window, terminator) {
                                let after = idx + terminator.len();
                                if after < window.len() {
                                    let mut rem = window[after..].to_vec();
                                    if *this.prefix_leftover_pos < this.prefix_leftover.len() {
                                        rem.extend_from_slice(
                                            &this.prefix_leftover[*this.prefix_leftover_pos..],
                                        );
                                    }
                                    *this.prefix_leftover = rem;
                                    *this.prefix_leftover_pos = 0;
                                }
                                *this.prefix_read_phase = None;
                                *this.read_state = ReadState::IdentificationLines;
                            } else {
                                if *total_searched >= PREFIX_MAX_LENGTH {
                                    return Poll::Ready(Err(
                                        ObfuscatorError::PrefixTerminatorNotFound.into(),
                                    ));
                                }
                                if window.len() > PREFIX_TERMINATOR_LENGTH {
                                    let keep_from = window.len() - PREFIX_TERMINATOR_LENGTH;
                                    window.drain(..keep_from);
                                }
                            }
                        }
                    }
                }

                ReadState::IdentificationLines => {
                    // Read 1 byte at a time so we never over-read past `\r\n` (`obfuscatedSshConn.go:707-732`).
                    let mut one = [0u8; 1];
                    match poll_raw_read(
                        this.inner.as_mut(),
                        this.prefix_leftover,
                        this.prefix_leftover_pos,
                        cx,
                        &mut one,
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(ObfuscatorError::UnexpectedEof.into()));
                        }
                        Poll::Ready(Ok(_)) => {
                            this.read_cipher.apply_keystream(&mut one);
                            this.ident_line_buf.push(one[0]);
                            if this.ident_line_buf.ends_with(b"\r\n") {
                                if this.ident_line_buf.starts_with(b"SSH-") {
                                    if find_subslice(this.ident_line_buf, b"Ganymed").is_some() {
                                        *this.legacy_padding = true;
                                    }
                                    std::mem::swap(this.read_deliver_buf, this.ident_line_buf);
                                    this.ident_line_buf.clear();
                                    *this.read_deliver_pos = 0;
                                    *this.read_next_state = Some(ReadState::KexPackets);
                                } else {
                                    // RFC 4253 §4.2 extra line before version line -> discard.
                                    this.ident_line_buf.clear();
                                }
                            } else if this.ident_line_buf.len() >= SSH_MAX_SERVER_LINE_LENGTH {
                                return Poll::Ready(Err(
                                    ObfuscatorError::InvalidIdentificationLine.into(),
                                ));
                            }
                        }
                    }
                }

                ReadState::KexPackets => match this.kex_read_phase {
                    KexReadPhase::ReadingPrefix {
                        buf: prefix_buf,
                        filled,
                    } => {
                        while *filled < SSH_PACKET_PREFIX_LENGTH {
                            let n = match poll_raw_read(
                                this.inner.as_mut(),
                                this.prefix_leftover,
                                this.prefix_leftover_pos,
                                cx,
                                &mut prefix_buf[*filled..],
                            ) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(ObfuscatorError::UnexpectedEof.into()));
                                }
                                Poll::Ready(Ok(n)) => n,
                            };
                            *filled += n;
                        }
                        this.read_cipher.apply_keystream(prefix_buf);
                        let hdr = match parse_ssh_packet_prefix(prefix_buf) {
                            Ok(h) => h,
                            Err(e) => return Poll::Ready(Err(e.into())),
                        };
                        let mut pkt = vec![0u8; hdr.message_length];
                        pkt[..SSH_PACKET_PREFIX_LENGTH].copy_from_slice(prefix_buf);
                        *this.kex_read_phase = KexReadPhase::ReadingBody {
                            pkt,
                            filled: SSH_PACKET_PREFIX_LENGTH,
                            payload_length: hdr.payload_length,
                        };
                    }
                    KexReadPhase::ReadingBody {
                        pkt,
                        filled,
                        payload_length,
                    } => {
                        let total_len = pkt.len();
                        while *filled < total_len {
                            let n = match poll_raw_read(
                                this.inner.as_mut(),
                                this.prefix_leftover,
                                this.prefix_leftover_pos,
                                cx,
                                &mut pkt[*filled..],
                            ) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(ObfuscatorError::UnexpectedEof.into()));
                                }
                                Poll::Ready(Ok(n)) => n,
                            };
                            *filled += n;
                        }
                        this.read_cipher
                            .apply_keystream(&mut pkt[SSH_PACKET_PREFIX_LENGTH..]);
                        let is_newkeys =
                            *payload_length > 0 && pkt[SSH_PACKET_PREFIX_LENGTH] == SSH_MSG_NEWKEYS;

                        let finished_pkt = std::mem::take(pkt);
                        *this.kex_read_phase = KexReadPhase::ReadingPrefix {
                            buf: [0u8; SSH_PACKET_PREFIX_LENGTH],
                            filled: 0,
                        };

                        *this.read_deliver_buf = finished_pkt;
                        *this.read_deliver_pos = 0;
                        if is_newkeys {
                            // Transition to Flush -> Finished once delivered (`obfuscatedSshConn.go:486-488`).
                            *this.read_state = ReadState::Flush;
                            *this.read_next_state = Some(ReadState::Finished);
                        }
                    }
                },

                ReadState::Flush | ReadState::Finished => unreachable!(),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AsyncWrite Implementation
// ---------------------------------------------------------------------------

impl<T: AsyncWrite> AsyncWrite for ObfuscatedSshStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut this = self.project();

        // First flush any previously staged wire bytes so we never drop/duplicate caller `buf`.
        while *this.write_wire_pos < this.write_wire_buf.len() {
            match this
                .inner
                .as_mut()
                .poll_write(cx, &this.write_wire_buf[*this.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying transport wrote 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    *this.write_wire_pos += n;
                }
            }
        }
        this.write_wire_buf.clear();
        *this.write_wire_pos = 0;

        // Passthrough once Finished (`obfuscatedSshConn.go:351-354`).
        if *this.write_state == WriteState::Finished {
            return this.inner.poll_write(cx, buf);
        }

        // Stage initial wire-ready preamble / server ident padding on the first write.
        let mut pending_data: Vec<u8> = Vec::new();
        match *this.write_state {
            WriteState::ClientSendPreamble => {
                if let Some(p) = this.preamble.take() {
                    pending_data = p;
                }
                *this.write_state = WriteState::IdentificationLine;
            }
            WriteState::ServerSendPrefixAndIdentPadding => {
                if let Some(p) = this.preamble.take() {
                    pending_data.extend_from_slice(&p);
                }
                let mut ident_pad = make_server_identification_line_padding(this.padding_prng);
                *this.server_ident_padding_len = Some(ident_pad.len());
                this.write_cipher.apply_keystream(&mut ident_pad);
                pending_data.extend_from_slice(&ident_pad);
                *this.write_state = WriteState::IdentificationLine;
            }
            _ => {}
        }

        // Accept caller's plaintext bytes into the state machine buffer.
        this.write_plain_buf.extend_from_slice(buf);

        let mut to_encrypt = Vec::new();

        // Loop allows coalesced writes (e.g., ident line + KEXINIT in one write) to progress
        // cleanly without requiring an extra dummy write.
        loop {
            match *this.write_state {
                WriteState::IdentificationLine => {
                    if let Some(line) = extract_ssh_identification_line(this.write_plain_buf) {
                        to_encrypt.extend_from_slice(&line);
                        *this.write_state = WriteState::KexPackets;
                        continue;
                    }
                    break;
                }
                WriteState::KexPackets => {
                    let mut reached_newkeys = false;
                    while this.write_plain_buf.len() >= SSH_PACKET_PREFIX_LENGTH {
                        let prefix_arr: [u8; SSH_PACKET_PREFIX_LENGTH] = this.write_plain_buf
                            [..SSH_PACKET_PREFIX_LENGTH]
                            .try_into()
                            .expect("slice length is 5");
                        let hdr = match parse_ssh_packet_prefix(&prefix_arr) {
                            Ok(h) => h,
                            Err(e) => return Poll::Ready(Err(e.into())),
                        };
                        if this.write_plain_buf.len() < hdr.message_length {
                            break;
                        }
                        let pkt: Vec<u8> =
                            this.write_plain_buf.drain(..hdr.message_length).collect();
                        let (transformed, is_newkeys) = match transform_ssh_kex_packet(
                            &pkt,
                            this.padding_prng,
                            *this.legacy_padding,
                            *this.enable_kex_extra_padding,
                        ) {
                            Ok(res) => res,
                            Err(e) => return Poll::Ready(Err(e.into())),
                        };
                        to_encrypt.extend_from_slice(&transformed);
                        if is_newkeys {
                            reached_newkeys = true;
                            // Stop immediately so any trailing post-NEWKEYS bytes remain raw!
                            break;
                        }
                    }
                    if reached_newkeys {
                        *this.write_state = WriteState::Finished;
                    }
                    break;
                }
                WriteState::Finished => break,
                WriteState::ClientSendPreamble | WriteState::ServerSendPrefixAndIdentPadding => {
                    unreachable!()
                }
            }
        }

        // Assemble wire output: [pending_data (already wire-form)] + [RC4(to_encrypt)] + [post-NEWKEYS raw].
        if !pending_data.is_empty() {
            this.write_wire_buf.extend_from_slice(&pending_data);
        }
        if !to_encrypt.is_empty() {
            this.write_cipher.apply_keystream(&mut to_encrypt);
            this.write_wire_buf.extend_from_slice(&to_encrypt);
        }
        if *this.write_state == WriteState::Finished && !this.write_plain_buf.is_empty() {
            // Post-NEWKEYS trailing bytes are sent un-obfuscated (`obfuscatedSshConn.go:689-695`).
            this.write_wire_buf.extend_from_slice(this.write_plain_buf);
            this.write_plain_buf.clear();
            this.write_plain_buf.shrink_to(0);
        }

        // Eagerly attempt to push staged wire bytes to inner transport; if Pending, bytes stay
        // buffered and will be drained on the next `poll_write` or `poll_flush`.
        while *this.write_wire_pos < this.write_wire_buf.len() {
            match this
                .inner
                .as_mut()
                .poll_write(cx, &this.write_wire_buf[*this.write_wire_pos..])
            {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying transport wrote 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    *this.write_wire_pos += n;
                }
            }
        }
        if *this.write_wire_pos == this.write_wire_buf.len() {
            this.write_wire_buf.clear();
            *this.write_wire_pos = 0;
        }

        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self.project();
        while *this.write_wire_pos < this.write_wire_buf.len() {
            match this
                .inner
                .as_mut()
                .poll_write(cx, &this.write_wire_buf[*this.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying transport wrote 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    *this.write_wire_pos += n;
                }
            }
        }
        this.write_wire_buf.clear();
        *this.write_wire_pos = 0;
        this.inner.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        self.project().inner.poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Unit Tests & Self-Consistent Protocol Vectors
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Helper to build a valid SSH binary packet (RFC 4253 §6, MAC=0 during KEX).
    fn build_ssh_packet(payload: &[u8], padding_len: u8) -> Vec<u8> {
        let packet_length = (1 + payload.len() + padding_len as usize) as u32;
        let mut pkt = Vec::with_capacity(4 + packet_length as usize);
        pkt.extend_from_slice(&packet_length.to_be_bytes());
        pkt.push(padding_len);
        pkt.extend_from_slice(payload);
        for i in 0..padding_len {
            pkt.push(i.wrapping_mul(7).wrapping_add(1));
        }
        pkt
    }

    /// Helper to parse an SSH packet payload back out (ignoring variable KEX extra padding).
    fn extract_ssh_payload(pkt: &[u8]) -> Vec<u8> {
        let prefix: [u8; 5] = pkt[..5].try_into().unwrap();
        let hdr = parse_ssh_packet_prefix(&prefix).unwrap();
        assert_eq!(pkt.len(), hdr.message_length);
        pkt[5..5 + hdr.payload_length].to_vec()
    }

    /// Reads one complete SSH binary packet from an `AsyncRead`.
    async fn read_one_ssh_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Vec<u8> {
        let mut prefix = [0u8; 5];
        reader.read_exact(&mut prefix).await.unwrap();
        let hdr = parse_ssh_packet_prefix(&prefix).unwrap();
        let mut pkt = vec![0u8; hdr.message_length];
        pkt[..5].copy_from_slice(&prefix);
        reader.read_exact(&mut pkt[5..]).await.unwrap();
        pkt
    }

    /// Reads a `\r\n`-terminated line from an `AsyncRead`.
    async fn read_crlf_line<R: AsyncRead + Unpin>(reader: &mut R) -> Vec<u8> {
        let mut line = Vec::new();
        loop {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b).await.unwrap();
            line.push(b[0]);
            if line.ends_with(b"\r\n") {
                return line;
            }
        }
    }

    // -----------------------------------------------------------------------
    // 1. RC4 Official Test Vectors & Streaming Consistency
    // -----------------------------------------------------------------------

    #[test]
    fn rc4_known_vectors_and_streaming() {
        // Standard RC4 test vector: key="Key", plaintext="Plaintext" -> BBF316E8D940AF0AD3
        let mut c1 = Rc4::new(b"Key");
        let mut data = b"Plaintext".to_vec();
        c1.apply_keystream(&mut data);
        assert_eq!(hex::encode(&data), "bbf316e8d940af0ad3");

        // Second vector: key="Wiki", plaintext="pedia" -> 1021BF0420
        let mut c2 = Rc4::new(b"Wiki");
        let mut data2 = b"pedia".to_vec();
        c2.apply_keystream(&mut data2);
        assert_eq!(hex::encode(&data2), "1021bf0420");

        // Streaming equivalence: byte-by-byte XOR == single-slice XOR, and involution restores plaintext.
        let mut stream_enc = Rc4::new(b"Secret");
        let mut stream_dec = Rc4::new(b"Secret");
        let plaintext = b"Attack at dawn! Streaming RC4 check.";
        let mut one_shot = plaintext.to_vec();
        stream_enc.apply_keystream(&mut one_shot);

        let mut chunked = plaintext.to_vec();
        for chunk in chunked.chunks_mut(3) {
            stream_dec.apply_keystream(chunk);
        }
        assert_eq!(one_shot, chunked);

        let mut decryptor = Rc4::new(b"Secret");
        decryptor.apply_keystream(&mut chunked);
        assert_eq!(chunked, plaintext);
    }

    // -----------------------------------------------------------------------
    // 2. Key Derivation (6001 SHA-1 rounds, ASCII keyword, C2S vs S2C)
    // -----------------------------------------------------------------------

    #[test]
    fn derive_key_6001_sha1_reference_consistency() {
        let seed: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        // Realistic Psiphon hex keyword string (participates as raw ASCII bytes, NOT decoded).
        let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let c2s = derive_key(&seed, keyword.as_bytes(), OBFUSCATE_CLIENT_TO_SERVER_IV);
        let s2c = derive_key(&seed, keyword.as_bytes(), OBFUSCATE_SERVER_TO_CLIENT_IV);
        assert_ne!(c2s, s2c);

        // Independent reference calculation (1 initial + 6000 iterations = 6001 SHA-1 hashes).
        let mut initial_input = Vec::new();
        initial_input.extend_from_slice(&seed);
        initial_input.extend_from_slice(keyword.as_bytes());
        initial_input.extend_from_slice(b"client_to_server");
        let mut d: [u8; 20] = Sha1::digest(&initial_input).into();
        for _ in 0..6000 {
            d = Sha1::digest(d).into();
        }
        assert_eq!(c2s, &d[..16]);

        // Verify raw ASCII keyword != hex-decoded keyword.
        let decoded_kw = hex::decode(keyword).unwrap();
        let wrong_c2s = derive_key(&seed, &decoded_kw, OBFUSCATE_CLIENT_TO_SERVER_IV);
        assert_ne!(c2s, wrong_c2s);

        // Empty keyword must be rejected (`obfuscator.go:140-142`).
        assert!(matches!(
            init_obfuscator_ciphers(&seed, ""),
            Err(ObfuscatorError::MissingKeyword)
        ));
    }

    // -----------------------------------------------------------------------
    // 3. Psiphon ChaCha20 PRNG (RFC 8439 counter=0, replay, salted HKDF, rekey)
    // -----------------------------------------------------------------------

    #[test]
    fn chacha20_prng_rfc8439_block0_and_replay() {
        // RFC 8439 Section 2.3.2 key = 00..1f, nonce = 00000000_00000000_00000000, counter = 0.
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut prng1 = PsiphonPrng::from_seed(key);
        let mut prng2 = PsiphonPrng::from_seed(key);

        let mut block0_a = [0u8; 64];
        let mut block0_b = [0u8; 64];
        prng1.fill_bytes(&mut block0_a);

        // Independent ChaCha20 with zero 12-byte nonce & counter=0.
        let mut raw = ChaCha20::new(&key.into(), &[0u8; 12].into());
        raw.apply_keystream(&mut block0_b);
        assert_eq!(block0_a, block0_b);

        // Verify deterministic replay across range/padding/bytes.
        let mut r1 = PsiphonPrng::from_seed([0x42; 32]);
        let mut r2 = PsiphonPrng::from_seed([0x42; 32]);
        assert_eq!(r1.uint64(), r2.uint64());
        assert_eq!(r1.int63(), r2.int63());
        assert_eq!(r1.intn(1000), r2.intn(1000));
        assert_eq!(r1.padding(32, 256), r2.padding(32, 256));

        // Verify salted seed produces distinct independent stream (`prng.go:86-94`).
        let s1 = derive_salted_seed(&[0x42; 32], SSH_PADDING_PRNG_SALT);
        let s2 = derive_salted_seed(&[0x42; 32], SSH_PREFIX_SPLIT_PRNG_SALT);
        assert_ne!(s1, [0x42; 32]);
        assert_ne!(s1, s2);

        // Verify rekey at PRNG_REKEY_LIMIT (`2^38 - 64`) switches nonce to BE_u64(1) || [0; 4].
        prng2.used = PRNG_REKEY_LIMIT - 4;
        let mut after_rekey = [0u8; 16];
        prng2.fill_bytes(&mut after_rekey);
        assert_eq!(prng2.rekey_count(), 2);
        assert_eq!(prng2.bytes_used(), 16);

        let mut expected_nonce = [0u8; 12];
        expected_nonce[0..8].copy_from_slice(&1u64.to_be_bytes());
        let mut expected = [0u8; 16];
        ChaCha20::new(&key.into(), &expected_nonce.into()).apply_keystream(&mut expected);
        assert_eq!(after_rekey, expected);
    }

    // -----------------------------------------------------------------------
    // 4. Preamble Wire Layout, Magic-Before-Padding Check, & Prefix Round-Trip
    // -----------------------------------------------------------------------

    #[test]
    fn padding_bounds_fallback_rules() {
        assert_eq!(resolve_padding_bounds(None, None), (32, 8192));
        assert_eq!(resolve_padding_bounds(Some(10), None), (32, 8192));
        assert_eq!(resolve_padding_bounds(Some(100), Some(50)), (100, 8192));
        assert_eq!(resolve_padding_bounds(Some(64), Some(128)), (64, 128));
        assert_eq!(resolve_padding_bounds(Some(9000), Some(9000)), (32, 8192));
    }

    #[test]
    fn preamble_roundtrip_and_cipher_alignment() {
        let keyword = "test-ossh-keyword-hex-0123456789abcdef";
        let seed = [0xA5u8; 16];
        let pad_seed = [0x5Au8; 32];

        let mut client_prng = PsiphonPrng::from_seed(pad_seed);
        let (mut client_c2s, mut client_s2c) = init_obfuscator_ciphers(&seed, keyword).unwrap();
        let preamble = make_client_preamble_with_seed(
            keyword,
            None,
            &mut client_prng,
            64,
            128,
            &seed,
            &mut client_c2s,
        )
        .unwrap();

        // Plaintext seed must appear verbatim in bytes 0..16.
        assert_eq!(&preamble.wire_bytes[..16], &seed);
        assert!((64..=128).contains(&preamble.padding_len));
        assert_eq!(preamble.wire_bytes.len(), 24 + preamble.padding_len);

        // Server parses preamble and gets aligned RC4 streams + padding PRNG seed.
        let mut parsed = parse_client_preamble(&preamble.wire_bytes, keyword).unwrap();
        assert_eq!(parsed.obfuscator_seed, seed);
        assert_eq!(parsed.padding_len, preamble.padding_len);
        assert_eq!(parsed.consumed, preamble.wire_bytes.len());
        assert!(parsed.prefix_spec_name.is_none());

        // Verify server extracted the exact first 32 bytes of plaintext padding.
        let mut replay_prng = PsiphonPrng::from_seed(pad_seed);
        let expected_padding = replay_prng.padding(64, 128);
        assert_eq!(parsed.extracted_padding_seed.unwrap(), expected_padding[..32]);

        // Verify C2S and S2C RC4 streams remain byte-aligned after preamble!
        let mut c2s_msg = b"SSH-2.0-Client\r\n".to_vec();
        client_c2s.apply_keystream(&mut c2s_msg);
        assert_ne!(&c2s_msg, b"SSH-2.0-Client\r\n");
        parsed.c2s_cipher.apply_keystream(&mut c2s_msg);
        assert_eq!(&c2s_msg, b"SSH-2.0-Client\r\n");

        let mut s2c_msg = b"SSH-2.0-Psiphon\r\n".to_vec();
        parsed.s2c_cipher.apply_keystream(&mut s2c_msg);
        client_s2c.apply_keystream(&mut s2c_msg);
        assert_eq!(&s2c_msg, b"SSH-2.0-Psiphon\r\n");
    }

    #[test]
    fn preamble_validates_magic_before_padding_length() {
        let keyword = "security-test-keyword";
        let seed = [0x11u8; 16];
        let (mut c2s, _) = init_obfuscator_ciphers(&seed, keyword).unwrap();

        // Craft wire bytes with WRONG magic AND invalid negative padding_length.
        let mut bad_wire = Vec::new();
        bad_wire.extend_from_slice(&seed);
        bad_wire.extend_from_slice(&0xDEADBEEF_u32.to_be_bytes());
        bad_wire.extend_from_slice(&(-999i32).to_be_bytes());
        c2s.apply_keystream(&mut bad_wire[16..]);

        // Must fail with InvalidMagic (not InvalidPaddingLength).
        assert!(matches!(
            parse_client_preamble(&bad_wire, keyword),
            Err(ObfuscatorError::InvalidMagic)
        ));

        // Craft wire bytes with VALID magic but padding_length > 8192.
        let (mut c2s_2, _) = init_obfuscator_ciphers(&seed, keyword).unwrap();
        let mut bad_pad_wire = Vec::new();
        bad_pad_wire.extend_from_slice(&seed);
        bad_pad_wire.extend_from_slice(&OBFUSCATE_MAGIC_VALUE.to_be_bytes());
        bad_pad_wire.extend_from_slice(&((OBFUSCATE_MAX_PADDING + 1) as u32).to_be_bytes());
        c2s_2.apply_keystream(&mut bad_pad_wire[16..]);

        assert!(matches!(
            parse_client_preamble(&bad_pad_wire, keyword),
            Err(ObfuscatorError::InvalidPaddingLength(8193))
        ));
    }

    #[test]
    fn prefixed_preamble_pure_roundtrip() {
        let keyword = "prefix-test-keyword";
        let seed = [0x77u8; 16];
        let pad_seed = [0x33u8; 32];
        let prefix_cfg = ClientPrefixConfig {
            spec_name: "tls-client-hello-sim".to_string(),
            prefix_bytes: b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        };

        let mut prng = PsiphonPrng::from_seed(pad_seed);
        let (mut client_c2s, _) = init_obfuscator_ciphers(&seed, keyword).unwrap();
        let preamble = make_client_preamble_with_seed(
            keyword,
            Some(&prefix_cfg),
            &mut prng,
            32,
            64,
            &seed,
            &mut client_c2s,
        )
        .unwrap();

        assert_eq!(preamble.prefix_len, prefix_cfg.prefix_bytes.len());
        assert_eq!(
            &preamble.wire_bytes[..prefix_cfg.prefix_bytes.len()],
            prefix_cfg.prefix_bytes.as_slice()
        );

        let mut parsed = parse_client_preamble(&preamble.wire_bytes, keyword).unwrap();
        assert_eq!(parsed.obfuscator_seed, seed);
        assert_eq!(
            parsed.prefix_spec_name.as_deref(),
            Some("tls-client-hello-sim")
        );
        assert_eq!(parsed.consumed, preamble.wire_bytes.len());

        // C2S RC4 stream remains synchronized right after the encrypted prefix header.
        let mut msg = b"post-prefix-ident\r\n".to_vec();
        client_c2s.apply_keystream(&mut msg);
        parsed.c2s_cipher.apply_keystream(&mut msg);
        assert_eq!(&msg, b"post-prefix-ident\r\n");
    }

    #[test]
    fn server_ident_padding_invariants() {
        let mut prng = PsiphonPrng::from_seed([0x99; 32]);
        for _ in 0..64 {
            let pad = make_server_identification_line_padding(&mut prng);
            assert!((2..=OBFUSCATE_MAX_PADDING).contains(&pad.len()));
            assert!(pad.ends_with(b"\r\n"));

            // Split on \r\n and verify every line is in [2, 512] bytes and zero-filled before CRLF.
            let mut cursor = 0usize;
            while cursor < pad.len() {
                let rel = find_subslice(&pad[cursor..], b"\r\n").expect("every line ends in CRLF");
                let line_len = rel + 2;
                assert!(
                    (2..=512).contains(&line_len),
                    "invalid server padding line length: {line_len}"
                );
                assert!(pad[cursor..cursor + rel].iter().all(|&b| b == 0));
                cursor += line_len;
            }
        }
    }

    #[test]
    fn kex_padding_transform_standard_and_legacy() {
        let pkt = build_ssh_packet(&[20, 1, 2, 3, 4, 5], 8);
        let mut prng = PsiphonPrng::from_seed([0xCC; 32]);

        let (t_std, is_nk) = transform_ssh_kex_packet(&pkt, &mut prng, false, true).unwrap();
        assert!(!is_nk);
        assert_eq!(extract_ssh_payload(&t_std), vec![20, 1, 2, 3, 4, 5]);
        assert!(t_std.len() >= pkt.len());
        assert!(t_std[4] >= 8);

        // Legacy (Ganymed) mode: extra padding must be a multiple of 16 bytes.
        for _ in 0..32 {
            let (t_leg, _) = transform_ssh_kex_packet(&pkt, &mut prng, true, true).unwrap();
            let extra = t_leg.len() - pkt.len();
            assert_eq!(extra % SSH_PADDING_MULTIPLE, 0);
            assert_eq!(extract_ssh_payload(&t_leg), vec![20, 1, 2, 3, 4, 5]);
        }

        // NEWKEYS packet detection (type 21).
        let nk_pkt = build_ssh_packet(&[SSH_MSG_NEWKEYS], 10);
        let (t_nk, is_nk2) = transform_ssh_kex_packet(&nk_pkt, &mut prng, false, true).unwrap();
        assert!(is_nk2);
        assert_eq!(extract_ssh_payload(&t_nk), vec![SSH_MSG_NEWKEYS]);
    }

    // -----------------------------------------------------------------------
    // 5. Full AsyncRead / AsyncWrite State Machine & NEWKEYS Switch Tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn full_client_server_handshake_and_independent_newkeys_switch() {
        let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let mut client_cfg = ClientConfig::new(keyword);
        client_cfg.obfuscator_seed = Some([0x12; 16]);
        client_cfg.padding_prng_seed = Some([0x34; 32]);
        client_cfg.min_padding = Some(48);
        client_cfg.max_padding = Some(96);

        let mut client = ObfuscatedSshStream::new_client(client_io, client_cfg).unwrap();
        assert_eq!(client.read_state(), ReadState::IdentificationLines);
        assert_eq!(client.write_state(), WriteState::ClientSendPreamble);

        let server_task = tokio::spawn(async move {
            let mut server = ObfuscatedSshStream::accept_server(server_io, ServerConfig::new(keyword))
                .await
                .unwrap();
            assert_eq!(server.read_state(), ReadState::IdentificationLines);
            assert_eq!(
                server.write_state(),
                WriteState::ServerSendPrefixAndIdentPadding
            );

            // 1. Read client identification line.
            let c_ident = read_crlf_line(&mut server).await;
            assert_eq!(c_ident, b"SSH-2.0-RustOsshClient\r\n");
            assert_eq!(server.read_state(), ReadState::KexPackets);

            // 2. Send server identification line (prepended automatically with obfuscated ident padding).
            server.write_all(b"SSH-2.0-Psiphon\r\n").await.unwrap();
            server.flush().await.unwrap();
            assert_eq!(server.write_state(), WriteState::KexPackets);
            assert!(server.server_ident_padding_len().unwrap() >= 2);

            // 3. Receive client KEXINIT (type 20) and client NEWKEYS (type 21).
            let c_kexinit = read_one_ssh_packet(&mut server).await;
            assert_eq!(extract_ssh_payload(&c_kexinit), b"\x14client-kexinit");
            assert_eq!(server.read_state(), ReadState::KexPackets);

            let c_newkeys = read_one_ssh_packet(&mut server).await;
            assert_eq!(extract_ssh_payload(&c_newkeys), vec![SSH_MSG_NEWKEYS]);
            // Server read direction is now Finished, while server write is STILL KexPackets!
            assert_eq!(server.read_state(), ReadState::Finished);
            assert_eq!(server.write_state(), WriteState::KexPackets);

            // 4. Read raw post-NEWKEYS data sent by client BEFORE server sends its own NEWKEYS!
            let mut c_post = [0u8; 25];
            server.read_exact(&mut c_post).await.unwrap();
            assert_eq!(&c_post, b"CLIENT_POST_NEWKEYS_RAW!!");

            // 5. Server sends its KEXINIT (still obfuscated!) and then NEWKEYS.
            let s_kexinit = build_ssh_packet(b"\x14server-kexinit", 6);
            server.write_all(&s_kexinit).await.unwrap();
            server.flush().await.unwrap();
            assert_eq!(server.write_state(), WriteState::KexPackets);

            // Coalesce server NEWKEYS + raw post-NEWKEYS payload into a SINGLE write call!
            let mut coalesced = build_ssh_packet(&[SSH_MSG_NEWKEYS], 12);
            coalesced.extend_from_slice(b"SERVER_POST_NEWKEYS_RAW!!");
            server.write_all(&coalesced).await.unwrap();
            server.flush().await.unwrap();
            assert_eq!(server.write_state(), WriteState::Finished);

            server
        });

        // Client side:
        client
            .write_all(b"SSH-2.0-RustOsshClient\r\n")
            .await
            .unwrap();
        client.flush().await.unwrap();
        assert_eq!(client.write_state(), WriteState::KexPackets);

        // Client reads server identification line (server's extra padding lines transparently skipped!).
        let s_ident = read_crlf_line(&mut client).await;
        assert_eq!(s_ident, b"SSH-2.0-Psiphon\r\n");
        assert_eq!(client.read_state(), ReadState::KexPackets);

        // Client sends KEXINIT + NEWKEYS + post-NEWKEYS raw bytes in one coalesced write!
        let mut c_batch = build_ssh_packet(b"\x14client-kexinit", 7);
        c_batch.extend_from_slice(&build_ssh_packet(&[SSH_MSG_NEWKEYS], 9));
        c_batch.extend_from_slice(b"CLIENT_POST_NEWKEYS_RAW!!");
        client.write_all(&c_batch).await.unwrap();
        client.flush().await.unwrap();

        // Independent directional switch: client write is Finished, read is still KexPackets!
        assert_eq!(client.write_state(), WriteState::Finished);
        assert_eq!(client.read_state(), ReadState::KexPackets);

        // Client receives server's still-obfuscated KEXINIT, then server NEWKEYS.
        let s_kex = read_one_ssh_packet(&mut client).await;
        assert_eq!(extract_ssh_payload(&s_kex), b"\x14server-kexinit");
        assert_eq!(client.read_state(), ReadState::KexPackets);

        let s_nk = read_one_ssh_packet(&mut client).await;
        assert_eq!(extract_ssh_payload(&s_nk), vec![SSH_MSG_NEWKEYS]);
        assert_eq!(client.read_state(), ReadState::Finished);

        // Client receives server's raw post-NEWKEYS payload verbatim.
        let mut s_post = [0u8; 25];
        client.read_exact(&mut s_post).await.unwrap();
        assert_eq!(&s_post, b"SERVER_POST_NEWKEYS_RAW!!");

        let server = server_task.await.unwrap();
        assert!(client.is_read_finished() && client.is_write_finished());
        assert!(server.is_read_finished() && server.is_write_finished());
    }

    #[tokio::test]
    async fn wire_passthrough_verified_raw_after_newkeys() {
        // Verify on the raw underlying duplex bytes that pre-NEWKEYS is obfuscated and
        // post-NEWKEYS appears verbatim in plaintext on the wire!
        let keyword = "wire-inspection-keyword";
        let (client_io, mut raw_wire) = tokio::io::duplex(64 * 1024);

        let mut cfg = ClientConfig::new(keyword);
        cfg.obfuscator_seed = Some([0xAB; 16]);
        cfg.padding_prng_seed = Some([0xCD; 32]);
        cfg.min_padding = Some(32);
        cfg.max_padding = Some(32);
        cfg.enable_kex_extra_padding = false;

        let mut client = ObfuscatedSshStream::new_client(client_io, cfg).unwrap();
        client.write_all(b"SSH-2.0-WireTest\r\n").await.unwrap();
        let nk = build_ssh_packet(&[SSH_MSG_NEWKEYS], 10);
        client.write_all(&nk).await.unwrap();
        client
            .write_all(b"POST_NEWKEYS_SENTINEL_MARKER")
            .await
            .unwrap();
        client.flush().await.unwrap();
        drop(client);

        let mut captured = Vec::new();
        raw_wire.read_to_end(&mut captured).await.unwrap();

        // Identification line must NOT appear in plaintext on the wire.
        assert!(find_subslice(&captured, b"SSH-2.0-WireTest").is_none());
        // Post-NEWKEYS marker MUST appear verbatim at the end of the wire stream!
        assert!(captured.ends_with(b"POST_NEWKEYS_SENTINEL_MARKER"));
        // Exact wire length: 24 + 32 (preamble) + 18 (ident) + 16 (NEWKEYS) + 28 (sentinel).
        assert_eq!(captured.len(), 24 + 32 + 18 + nk.len() + 28);
    }

    #[tokio::test]
    async fn ganymed_legacy_padding_detection() {
        let keyword = "ganymed-test-keyword";
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let mut client_cfg = ClientConfig::new(keyword);
        client_cfg.min_padding = Some(32);
        client_cfg.max_padding = Some(64);
        let mut client = ObfuscatedSshStream::new_client(client_io, client_cfg).unwrap();

        let server_task = tokio::spawn(async move {
            let mut server =
                ObfuscatedSshStream::accept_server(server_io, ServerConfig::new(keyword))
                    .await
                    .unwrap();
            let line = read_crlf_line(&mut server).await;
            assert_eq!(line, b"SSH-2.0-Ganymed_262\r\n");
            assert!(server.legacy_padding());

            server.write_all(b"SSH-2.0-Psiphon\r\n").await.unwrap();
            let base_pkt = build_ssh_packet(&[20, 0xAA, 0xBB, 0xCC], 7);
            server.write_all(&base_pkt).await.unwrap();
            server.flush().await.unwrap();
            (server, base_pkt.len())
        });

        client.write_all(b"SSH-2.0-Ganymed_262\r\n").await.unwrap();
        client.flush().await.unwrap();

        let s_ident = read_crlf_line(&mut client).await;
        assert_eq!(s_ident, b"SSH-2.0-Psiphon\r\n");
        let pkt = read_one_ssh_packet(&mut client).await;

        let (_, base_len) = server_task.await.unwrap();
        assert_eq!((pkt.len() - base_len) % SSH_PADDING_MULTIPLE, 0);
        assert_eq!(extract_ssh_payload(&pkt), vec![20, 0xAA, 0xBB, 0xCC]);
    }

    #[tokio::test]
    async fn prefixed_client_server_stream_end_to_end() {
        let keyword = "prefixed-stream-keyword";
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let mut client_cfg = ClientConfig::new(keyword);
        client_cfg.min_padding = Some(32);
        client_cfg.max_padding = Some(48);
        client_cfg.prefix = Some(ClientPrefixConfig {
            spec_name: "http-get".to_string(),
            prefix_bytes: b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n".to_vec(),
        });

        let mut server_cfg = ServerConfig::new(keyword);
        server_cfg.prefix_specs.push(ServerPrefixSpec {
            spec_name: "http-get".to_string(),
            prefix_bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n".to_vec(),
        });

        let mut client = ObfuscatedSshStream::new_client(client_io, client_cfg).unwrap();
        assert_eq!(client.read_state(), ReadState::ClientReadPrefix);

        let server_task = tokio::spawn(async move {
            let mut server = ObfuscatedSshStream::accept_server(server_io, server_cfg)
                .await
                .unwrap();
            assert_eq!(server.prefix_spec_name(), Some("http-get"));
            assert_eq!(read_crlf_line(&mut server).await, b"SSH-2.0-Prefixed\r\n");
            server.write_all(b"SSH-2.0-Psiphon\r\n").await.unwrap();
            server
                .write_all(&build_ssh_packet(&[SSH_MSG_NEWKEYS], 8))
                .await
                .unwrap();
            server.write_all(b"DONE_S2C").await.unwrap();
            server.flush().await.unwrap();

            let nk = read_one_ssh_packet(&mut server).await;
            assert_eq!(extract_ssh_payload(&nk), vec![SSH_MSG_NEWKEYS]);
            let mut tail = [0u8; 8];
            server.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"DONE_C2S");
        });

        client.write_all(b"SSH-2.0-Prefixed\r\n").await.unwrap();
        client
            .write_all(&build_ssh_packet(&[SSH_MSG_NEWKEYS], 8))
            .await
            .unwrap();
        client.write_all(b"DONE_C2S").await.unwrap();
        client.flush().await.unwrap();

        assert_eq!(read_crlf_line(&mut client).await, b"SSH-2.0-Psiphon\r\n");
        let nk = read_one_ssh_packet(&mut client).await;
        assert_eq!(extract_ssh_payload(&nk), vec![SSH_MSG_NEWKEYS]);
        let mut tail = [0u8; 8];
        client.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"DONE_S2C");

        server_task.await.unwrap();
    }

    // -----------------------------------------------------------------------
    // 6. Choppy 1-Byte + Poll::Pending Resilience Test
    // -----------------------------------------------------------------------

    /// Wrapper that forces 1-byte reads/writes and injects `Poll::Pending` every other poll
    /// to verify state-machine resume safety across arbitrary async boundaries.
    struct ChoppyStream<T> {
        inner: T,
        read_toggle: bool,
        write_toggle: bool,
    }

    impl<T> ChoppyStream<T> {
        fn new(inner: T) -> Self {
            Self {
                inner,
                read_toggle: false,
                write_toggle: false,
            }
        }
    }

    impl<T: AsyncRead + Unpin> AsyncRead for ChoppyStream<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.read_toggle = !self.read_toggle;
            if self.read_toggle {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut one = [0u8; 1];
            let mut sub = ReadBuf::new(&mut one);
            match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    buf.put_slice(sub.filled());
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for ChoppyStream<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_toggle = !self.write_toggle;
            if self.write_toggle {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let limit = buf.len().min(1);
            Pin::new(&mut self.inner).poll_write(cx, &buf[..limit])
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn choppy_one_byte_and_pending_resilience() {
        let keyword = "choppy-pending-test-keyword";
        let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);

        let mut c_cfg = ClientConfig::new(keyword);
        c_cfg.min_padding = Some(32);
        c_cfg.max_padding = Some(40);
        let mut client = ObfuscatedSshStream::new_client(ChoppyStream::new(c_raw), c_cfg).unwrap();

        let server_task = tokio::spawn(async move {
            let mut server = ObfuscatedSshStream::accept_server(
                ChoppyStream::new(s_raw),
                ServerConfig::new(keyword),
            )
            .await
            .unwrap();
            assert_eq!(read_crlf_line(&mut server).await, b"SSH-2.0-Choppy\r\n");
            server.write_all(b"SSH-2.0-Psiphon\r\n").await.unwrap();
            server
                .write_all(&build_ssh_packet(&[20, 1, 2, 3], 6))
                .await
                .unwrap();
            server
                .write_all(&build_ssh_packet(&[SSH_MSG_NEWKEYS], 6))
                .await
                .unwrap();
            server.write_all(b"AFTER_NEWKEYS_S2C").await.unwrap();
            server.flush().await.unwrap();

            let p1 = read_one_ssh_packet(&mut server).await;
            assert_eq!(extract_ssh_payload(&p1), vec![20, 9, 8, 7]);
            let nk = read_one_ssh_packet(&mut server).await;
            assert_eq!(extract_ssh_payload(&nk), vec![SSH_MSG_NEWKEYS]);
            let mut tail = [0u8; 17];
            server.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"AFTER_NEWKEYS_C2S");
        });

        // Write client ident line in tiny fragments to test partial buffering + pending.
        client.write_all(b"SSH-2.0-").await.unwrap();
        client.write_all(b"Choppy\r\n").await.unwrap();
        let pkt1 = build_ssh_packet(&[20, 9, 8, 7], 6);
        client.write_all(&pkt1[..3]).await.unwrap();
        client.write_all(&pkt1[3..]).await.unwrap();
        client
            .write_all(&build_ssh_packet(&[SSH_MSG_NEWKEYS], 6))
            .await
            .unwrap();
        client.write_all(b"AFTER_NEWKEYS_C2S").await.unwrap();
        client.flush().await.unwrap();

        // Read server ident line, KEX, NEWKEYS, and raw post-NEWKEYS bytes with 1-byte reads.
        assert_eq!(read_crlf_line(&mut client).await, b"SSH-2.0-Psiphon\r\n");
        let p1 = read_one_ssh_packet(&mut client).await;
        assert_eq!(extract_ssh_payload(&p1), vec![20, 1, 2, 3]);
        let nk = read_one_ssh_packet(&mut client).await;
        assert_eq!(extract_ssh_payload(&nk), vec![SSH_MSG_NEWKEYS]);
        let mut tail = [0u8; 17];
        client.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"AFTER_NEWKEYS_S2C");

        server_task.await.unwrap();
    }
    // -----------------------------------------------------------------------
    // 7. Debug Redaction, Prefix Padding, SeedHistory, Replay Rejection
    // -----------------------------------------------------------------------

    #[test]
    fn debug_redacts_keyword_seeds_and_wire_preamble() {
        let keyword = "KEYWORD-SECRET-abc123";
        let obf_seed = [0xabu8; 16];
        let pad_seed = [0xcdu8; 32];
        let mut client_cfg = ClientConfig::new(keyword);
        client_cfg.obfuscator_seed = Some(obf_seed);
        client_cfg.padding_prng_seed = Some(pad_seed);
        let client_dbg = format!("{client_cfg:?}");
        assert!(!client_dbg.contains(keyword));
        assert!(!client_dbg.contains("ababab"));
        assert!(!client_dbg.contains("cdcdcd"));
        assert!(client_dbg.contains("<redacted>"));

        let mut server_cfg = ServerConfig::new(keyword);
        server_cfg.seed_history = Some(Arc::new(SeedHistory::new(None)));
        server_cfg.client_ip = "192.0.2.1".to_owned();
        let server_dbg = format!("{server_cfg:?}");
        assert!(!server_dbg.contains(keyword));
        assert!(server_dbg.contains("<redacted>"));

        let mut stream_cfg = ClientConfig::new(keyword);
        stream_cfg.obfuscator_seed = Some(obf_seed);
        stream_cfg.padding_prng_seed = Some(pad_seed);
        stream_cfg.min_padding = Some(32);
        stream_cfg.max_padding = Some(40);
        let (client_io, _server_io) = tokio::io::duplex(4096);
        let stream = ObfuscatedSshStream::new_client(client_io, stream_cfg).unwrap();
        let stream_dbg = format!("{stream:?}");
        assert!(!stream_dbg.contains(keyword));
        assert!(!stream_dbg.contains("ababab"));
        assert!(!stream_dbg.contains("cdcdcd"));
        assert!(stream_dbg.contains("<redacted"));

        let prefix_cfg = ClientPrefixConfig {
            spec_name: "spec-x".to_owned(),
            prefix_bytes: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let prefix_dbg = format!("{prefix_cfg:?}");
        assert!(prefix_dbg.contains("spec-x"));
        assert!(!prefix_dbg.contains("deadbeef"));
        let server_spec = ServerPrefixSpec {
            spec_name: "spec-y".to_owned(),
            prefix_bytes: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let server_spec_dbg = format!("{server_spec:?}");
        assert!(server_spec_dbg.contains("spec-y"));
        assert!(!server_spec_dbg.contains("deadbeef"));

        let prng = PsiphonPrng::from_seed([0xaau8; 32]);
        let prng_dbg = format!("{prng:?}");
        assert!(!prng_dbg.contains("aaaaaaaa"));
        let mut rc4 = Rc4::new(b"super-secret-rc4-key");
        rc4.apply_keystream(&mut [1u8, 2, 3]);
        let rc4_dbg = format!("{rc4:?}");
        assert!(!rc4_dbg.contains("super-secret"));

        // ClientPreamble / ParsedClientPreamble must not expose seeds or wire bytes.
        let keyword2 = "golden-debug-keyword";
        let seed = [0x01u8; 16];
        let pad = [0x10u8; 32];
        let mut p = PsiphonPrng::from_seed(pad);
        let (mut c2s, _) = init_obfuscator_ciphers(&seed, keyword2).unwrap();
        let preamble =
            make_client_preamble_with_seed(keyword2, None, &mut p, 32, 64, &seed, &mut c2s)
                .unwrap();
        let preamble_dbg = format!("{preamble:?}");
        assert!(!preamble_dbg.contains("01010101"));
        assert!(!preamble_dbg.contains("10101010"));
        assert!(preamble_dbg.contains("<redacted"));
        let parsed = parse_client_preamble(&preamble.wire_bytes, keyword2).unwrap();
        let parsed_dbg = format!("{parsed:?}");
        assert!(!parsed_dbg.contains("01010101"));
        assert!(!parsed_dbg.contains("10101010"));
        assert!(parsed_dbg.contains("<redacted>"));
    }

    #[test]
    fn short_prefix_is_padded_to_24_parseable_and_terminator_matches() {
        let keyword = "short-prefix-keyword";
        let obf_seed = [0x11u8; 16];
        let pad_seed = [0x33u8; 32];
        let prefix_padding_seed = [0x22u8; 32];
        let raw_prefix = b"HELLO123";
        let prefix_cfg = ClientPrefixConfig {
            spec_name: "short-pfx-test".to_owned(),
            prefix_bytes: raw_prefix.to_vec(),
        };

        let mut prng = PsiphonPrng::from_seed(pad_seed);
        let (mut c2s, _) = init_obfuscator_ciphers(&obf_seed, keyword).unwrap();
        let preamble = make_client_preamble_with_seed_and_prefix_seed(
            keyword,
            Some(&prefix_cfg),
            &mut prng,
            32,
            64,
            &obf_seed,
            &mut c2s,
            Some(&prefix_padding_seed),
        )
        .unwrap();

        assert_eq!(preamble.prefix_len, 24);
        assert_eq!(&preamble.wire_bytes[..8], raw_prefix);
        let padded_prefix = &preamble.wire_bytes[..24];
        let expected_terminator =
            make_terminator(keyword, padded_prefix, OBFUSCATE_CLIENT_TO_SERVER_IV).unwrap();
        assert_eq!(&preamble.wire_bytes[24..40], &expected_terminator);

        let parsed = parse_client_preamble(&preamble.wire_bytes, keyword).unwrap();
        assert_eq!(parsed.prefix_spec_name.as_deref(), Some("short-pfx-test"));
        assert_eq!(parsed.consumed, preamble.wire_bytes.len());
        assert_eq!(parsed.obfuscator_seed, obf_seed);

        // Server-side preamble uses the same padded first 24 bytes and S2C terminator.
        let (server_out, server_prefix_len) =
            make_server_preamble_with_seed(keyword, Some(raw_prefix), Some(&prefix_padding_seed))
                .unwrap()
                .unwrap();
        assert_eq!(server_prefix_len, 24);
        assert_eq!(&server_out[..24], padded_prefix);
        let expected_s2c =
            make_terminator(keyword, padded_prefix, OBFUSCATE_SERVER_TO_CLIENT_IV).unwrap();
        assert_eq!(&server_out[24..], &expected_s2c);

        // Empty prefix is explicitly treated as "no prefix".
        let empty_cfg = ClientPrefixConfig {
            spec_name: "ignored".to_owned(),
            prefix_bytes: Vec::new(),
        };
        let mut prng2 = PsiphonPrng::from_seed(pad_seed);
        let (mut c2s2, _) = init_obfuscator_ciphers(&obf_seed, keyword).unwrap();
        let no_prefix = make_client_preamble_with_seed(
            keyword,
            Some(&empty_cfg),
            &mut prng2,
            32,
            64,
            &obf_seed,
            &mut c2s2,
        )
        .unwrap();
        assert_eq!(no_prefix.prefix_len, 0);
        assert!(no_prefix.prefix_spec_name.is_none());
        assert_eq!(
            parse_client_preamble(&no_prefix.wire_bytes, keyword)
                .unwrap()
                .prefix_spec_name,
            None
        );
        assert!(make_server_preamble(keyword, Some(&[])).unwrap().is_none());
    }

    #[test]
    fn seed_history_semantics_ttl_and_capacity() {
        let cfg = SeedHistoryConfig {
            seed_ttl: Duration::from_secs(3600),
            seed_max_entries: 2,
            client_ip_ttl: Duration::from_secs(120),
            client_ip_max_entries: 2,
        };
        let history = SeedHistory::new(Some(cfg));
        let t0 = Instant::now();
        let seed_a = [1u8; 16];
        let seed_b = [2u8; 16];
        let seed_c = [3u8; 16];

        // New seed accepted; duplicate same IP strict rejected; non-strict accepted.
        assert_eq!(
            history.add_new_at(t0, true, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::AcceptedNew
        );
        assert_eq!(
            history.add_new_at(t0 + Duration::from_secs(1), true, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::RejectedDuplicateSameIpStrict
        );
        assert_eq!(
            history.add_new_at(
                t0 + Duration::from_secs(1),
                false,
                "10.0.0.1",
                &seed_a
            ),
            SeedHistoryOutcome::AcceptedDuplicateSameIp
        );
        // Duplicate from different IP rejected.
        assert_eq!(
            history.add_new_at(t0 + Duration::from_secs(1), false, "10.0.0.2", &seed_a),
            SeedHistoryOutcome::RejectedDuplicateDifferentIp
        );
        // Client IP record expires (2 min) while seed TTL (1h) remains -> unknown IP.
        assert_eq!(
            history.add_new_at(t0 + Duration::from_secs(121), false, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::RejectedDuplicateUnknownIp
        );
        // Seed TTL expiry accepts the same seed again.
        assert_eq!(
            history.add_new_at(t0 + Duration::from_secs(3601), true, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::AcceptedNew
        );

        // Capacity eviction: max 2 seeds, FIFO oldest evicted.
        let evict = SeedHistory::new(Some(cfg));
        assert_eq!(
            evict.add_new_at(t0, true, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::AcceptedNew
        );
        assert_eq!(
            evict.add_new_at(t0 + Duration::from_secs(1), true, "10.0.0.1", &seed_b),
            SeedHistoryOutcome::AcceptedNew
        );
        assert_eq!(
            evict.add_new_at(t0 + Duration::from_secs(2), true, "10.0.0.1", &seed_c),
            SeedHistoryOutcome::AcceptedNew
        );
        // seed_b is still present, seed_a was evicted.
        assert_eq!(
            evict.add_new_at(t0 + Duration::from_secs(3), true, "10.0.0.1", &seed_b),
            SeedHistoryOutcome::RejectedDuplicateSameIpStrict
        );
        assert_eq!(
            evict.add_new_at(t0 + Duration::from_secs(3), true, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::AcceptedNew
        );

        // Client-IP table capacity eviction: max 1 IP record, older seed's IP
        // record is dropped while its seed remains -> duplicate has unknown IP.
        let ip_evict = SeedHistory::new(Some(SeedHistoryConfig {
            seed_ttl: Duration::from_secs(3600),
            seed_max_entries: 10,
            client_ip_ttl: Duration::from_secs(120),
            client_ip_max_entries: 1,
        }));
        assert_eq!(
            ip_evict.add_new_at(t0, true, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::AcceptedNew
        );
        assert_eq!(
            ip_evict.add_new_at(t0 + Duration::from_secs(1), true, "10.0.0.2", &seed_b),
            SeedHistoryOutcome::AcceptedNew
        );
        assert_eq!(
            ip_evict.add_new_at(t0 + Duration::from_secs(2), true, "10.0.0.1", &seed_a),
            SeedHistoryOutcome::RejectedDuplicateUnknownIp
        );
    }

    #[tokio::test]
    async fn accept_server_rejects_replayed_seed_plain_and_prefixed() {
        let keyword = "replay-keyword";
        let fixed_seed = [0x44u8; 16];
        let fixed_pad_seed = [0x55u8; 32];

        for prefixed in [false, true] {
            let history = Arc::new(SeedHistory::new(None));
            let mut server_cfg = ServerConfig::new(keyword);
            server_cfg.seed_history = Some(Arc::clone(&history));
            server_cfg.strict_mode = true;
            server_cfg.client_ip = "192.0.2.10".to_owned();

            for round in 0..2 {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let mut client_cfg = ClientConfig::new(keyword);
                client_cfg.obfuscator_seed = Some(fixed_seed);
                client_cfg.padding_prng_seed = Some(fixed_pad_seed);
                client_cfg.min_padding = Some(32);
                client_cfg.max_padding = Some(40);
                if prefixed {
                    client_cfg.prefix = Some(ClientPrefixConfig {
                        spec_name: "replay-pfx".to_owned(),
                        prefix_bytes: b"GET / HTTP/1.1\r\nHost: x\r\n".to_vec(),
                    });
                }
                let mut client = ObfuscatedSshStream::new_client(client_io, client_cfg).unwrap();
                client.write_all(b"SSH-2.0-ReplayTest\r\n").await.unwrap();
                client.flush().await.unwrap();

                let result = ObfuscatedSshStream::accept_server(server_io, server_cfg.clone()).await;
                if round == 0 {
                    assert!(
                        result.is_ok(),
                        "prefixed={prefixed} first accept failed: {:?}",
                        result.err()
                    );
                } else {
                    assert!(
                        matches!(result, Err(ObfuscatorError::DuplicateSeed)),
                        "prefixed={prefixed} second accept must reject duplicate seed, got ok={}",
                        result.is_ok()
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn accept_server_allows_same_ip_duplicate_when_not_strict() {
        let keyword = "replay-nonstrict";
        let fixed_seed = [0x46u8; 16];
        let fixed_pad_seed = [0x57u8; 32];
        let history = Arc::new(SeedHistory::new(None));
        let mut server_cfg = ServerConfig::new(keyword);
        server_cfg.seed_history = Some(history);
        server_cfg.strict_mode = false;
        server_cfg.client_ip = "192.0.2.11".to_owned();

        for _ in 0..2 {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let mut client_cfg = ClientConfig::new(keyword);
            client_cfg.obfuscator_seed = Some(fixed_seed);
            client_cfg.padding_prng_seed = Some(fixed_pad_seed);
            client_cfg.min_padding = Some(32);
            client_cfg.max_padding = Some(40);
            let mut client = ObfuscatedSshStream::new_client(client_io, client_cfg).unwrap();
            client.write_all(b"SSH-2.0-ReplayTest\r\n").await.unwrap();
            client.flush().await.unwrap();
            assert!(ObfuscatedSshStream::accept_server(server_io, server_cfg.clone())
                .await
                .is_ok());
        }
    }

    #[test]
    fn seed_history_is_thread_safe_and_defaults_match_upstream() {
        assert_eq!(SeedHistoryConfig::default().seed_ttl, Duration::from_secs(24 * 3600));
        assert_eq!(SeedHistoryConfig::default().seed_max_entries, 1_000_000);
        assert_eq!(SeedHistoryConfig::default().client_ip_ttl, Duration::from_secs(120));
        assert_eq!(SeedHistoryConfig::default().client_ip_max_entries, 10_000);

        let history = Arc::new(SeedHistory::new(None));
        let mut handles = Vec::new();
        for thread in 0..8u8 {
            let history = Arc::clone(&history);
            handles.push(std::thread::spawn(move || {
                let mut seed = [0u8; 16];
                seed[0] = thread;
                assert_eq!(
                    history.add_new(true, "10.0.0.1", &seed),
                    SeedHistoryOutcome::AcceptedNew
                );
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn seed_history_large_table_incremental_purge_is_fast_and_correct() {
        let cfg = SeedHistoryConfig {
            seed_ttl: Duration::from_secs(3600),
            seed_max_entries: 200_000,
            client_ip_ttl: Duration::from_secs(120),
            client_ip_max_entries: 10_000,
        };
        let history = SeedHistory::new(Some(cfg));
        let t0 = Instant::now();
        let started = Instant::now();
        for i in 0..100_000u32 {
            let mut seed = [0u8; 16];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let now = t0 + Duration::from_millis(u64::from(i));
            assert_eq!(
                history.add_new_at(now, true, "10.0.0.1", &seed),
                SeedHistoryOutcome::AcceptedNew
            );
        }
        let insert_elapsed = started.elapsed();
        assert!(
            insert_elapsed < Duration::from_secs(10),
            "100k inserts took {insert_elapsed:?}"
        );

        // Recent seed retains its same-IP record; an old seed's IP record was
        // evicted by the 10k IP cap -> unknown IP, while the seed entry remains.
        let mut recent = [0u8; 16];
        recent[..4].copy_from_slice(&99_999u32.to_le_bytes());
        assert_eq!(
            history.add_new_at(
                t0 + Duration::from_millis(99_999),
                true,
                "10.0.0.1",
                &recent
            ),
            SeedHistoryOutcome::RejectedDuplicateSameIpStrict
        );
        let old = [0u8; 16];
        assert_eq!(
            history.add_new_at(t0 + Duration::from_secs(100), true, "10.0.0.1", &old),
            SeedHistoryOutcome::RejectedDuplicateUnknownIp
        );

        // Advancing past seed_ttl incrementally purges all expired entries.
        let purge_started = Instant::now();
        assert_eq!(
            history.add_new_at(
                t0 + Duration::from_secs(7200),
                true,
                "10.0.0.1",
                &old
            ),
            SeedHistoryOutcome::AcceptedNew
        );
        let purge_elapsed = purge_started.elapsed();
        assert!(
            purge_elapsed < Duration::from_secs(10),
            "bulk expiry took {purge_elapsed:?}"
        );
        let inner = history.inner.lock().unwrap();
        assert_eq!(inner.seeds.len(), 1);
        assert_eq!(inner.seed_order.len(), 1);
        assert_eq!(inner.client_ips.len(), 1);
        assert_eq!(inner.ip_order.len(), 1);
    }

    #[test]
    fn seed_history_capacity_eviction_large_volume_is_amortized() {
        let cfg = SeedHistoryConfig {
            seed_ttl: Duration::from_secs(3600),
            seed_max_entries: 1000,
            client_ip_ttl: Duration::from_secs(120),
            client_ip_max_entries: 1000,
        };
        let history = SeedHistory::new(Some(cfg));
        let t0 = Instant::now();
        let started = Instant::now();
        for i in 0..50_000u32 {
            let mut seed = [0u8; 16];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let now = t0 + Duration::from_millis(u64::from(i));
            assert_eq!(
                history.add_new_at(now, true, "10.0.0.1", &seed),
                SeedHistoryOutcome::AcceptedNew
            );
        }
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(10), "50k inserts took {elapsed:?}");

        let mut first = [0u8; 16];
        first[..4].copy_from_slice(&0u32.to_le_bytes());
        let mut last = [0u8; 16];
        last[..4].copy_from_slice(&49_999u32.to_le_bytes());
        {
            let inner = history.inner.lock().unwrap();
            assert_eq!(inner.seeds.len(), 1000);
            assert_eq!(inner.seed_order.len(), 1000);
            assert_eq!(inner.client_ips.len(), 1000);
            assert!(!inner.seeds.contains_key(first.as_slice()));
            assert!(inner.seeds.contains_key(last.as_slice()));
            // At most one stale FIFO entry from the last eviction awaits lazy cleanup.
            assert!(inner.ip_order.len() <= 1001);
        }
        // Bulk expiry after capacity churn purges everything except the new seed.
        assert_eq!(
            history.add_new_at(
                t0 + Duration::from_secs(7200),
                true,
                "10.0.0.1",
                &last
            ),
            SeedHistoryOutcome::AcceptedNew
        );
        let inner = history.inner.lock().unwrap();
        assert_eq!(inner.seeds.len(), 1);
        assert_eq!(inner.seed_order.len(), 1);
        assert_eq!(inner.client_ips.len(), 1);
        assert_eq!(inner.ip_order.len(), 1);
    }

    #[test]
    fn prefix_longer_than_max_length_rejected_client_and_server() {
        let keyword = "prefix-limit-keyword";
        let obf_seed = [0x12u8; 16];
        let pad_seed = [0x34u8; 32];
        let big = vec![0x41u8; PREFIX_MAX_LENGTH + 1];

        let prefix_cfg = ClientPrefixConfig {
            spec_name: "too-long".to_owned(),
            prefix_bytes: big.clone(),
        };
        let mut prng = PsiphonPrng::from_seed(pad_seed);
        let (mut c2s, _) = init_obfuscator_ciphers(&obf_seed, keyword).unwrap();
        let err = make_client_preamble_with_seed(
            keyword,
            Some(&prefix_cfg),
            &mut prng,
            32,
            64,
            &obf_seed,
            &mut c2s,
        )
        .expect_err("oversized client prefix must be rejected");
        assert!(matches!(
            err,
            ObfuscatorError::PrefixTooLong(len) if len == PREFIX_MAX_LENGTH + 1
        ));

        let mut client_cfg = ClientConfig::new(keyword);
        client_cfg.prefix = Some(prefix_cfg);
        let (client_io, _server_io) = tokio::io::duplex(1024);
        let err = ObfuscatedSshStream::new_client(client_io, client_cfg)
            .expect_err("new_client must reject oversized prefix");
        assert!(matches!(
            err,
            ObfuscatorError::PrefixTooLong(len) if len == PREFIX_MAX_LENGTH + 1
        ));

        let err = make_server_preamble(keyword, Some(&big))
            .expect_err("oversized server prefix must be rejected");
        assert!(matches!(
            err,
            ObfuscatorError::PrefixTooLong(len) if len == PREFIX_MAX_LENGTH + 1
        ));
    }

}
