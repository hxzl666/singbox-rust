//! VLESS / Trojan / AnyTLS / Naive clients + VLESS/Trojan/AnyTLS inbounds,
//! from public protocol specs. No Concord code used.
//!
//! Implemented:
//! - VLESS TCP (`cmd = 1`): UUID auth, protobuf addons encode/decode (field 1
//!   `Flow`), outer TLS + transport, response header stripped lazily.
//! - VLESS Encryption (`mlkem768x25519plus`, outbound `encryption` + inbound
//!   `decryption`, aligned to Xray-core's wire specification):
//!   - Modes: `native` (`xor_mode=0`), `xorpub` (`xor_mode=1`, AES-256-CTR
//!     masking of NFS relay pubkey/ciphertext), `random` (`xor_mode=2`,
//!     pubkeys + 5-byte record headers masked via AES-256-CTR).
//!   - RTT: `1rtt` and `0rtt` (client caches ticket + PFS key up to server TTL;
//!     server stores tickets with per-session NFS replay protection, expiry,
//!     and random-noise rejection on expired/unknown tickets causing client
//!     ticket invalidation).
//!   - Keys: X25519 (32B pub/priv) and ML-KEM-768 (1184B ek / 64B FIPS-203
//!     seed), single-key and multi-key NFS relay chains (CTR-encrypted BLAKE3
//!     Hash32 linking relays).
//!   - Padding DSL: `probability-min-max` dot-separated alternating length/gap
//!     segments (default `100-111-1111.75-0-111.50-0-3333`, first segment
//!     prob >= 100 and min/max >= 35, total max <= 65553).
//!   - Handshake & record layer: 16B IV, multi-chunk raw-byte-context BLAKE3
//!     `derive_key`, 1232B authenticated PFS client exchange (ephemeral
//!     ML-KEM-768 + X25519), 1136B server PFS reply authenticated with
//!     `MaxNonce` (`[0xFF; 12]`), 96B `unitedKey = pfsKey(64B) || nfsKey(32B)`,
//!     directional record AEADs, 5-byte TLS-style record header (`23,3,3,hi,lo`)
//!     as AAD, big-endian pre-increment nonce with nonce-wrap rekeying.
//!   - AEAD selection: client chooses AES-256-GCM when hardware AES-GCM is
//!     detected (else ChaCha20-Poly1305); server auto-probes AES-256-GCM then
//!     ChaCha20-Poly1305 on the first encrypted length frame.
//!   - Wraps inside transport/TLS and outside VLESS header; works with plain
//!     TCP, UDP (`cmd = 2`), and `flow = xtls-rprx-vision` without outer TLS.
//! - VLESS flow `xtls-rprx-vision` (client `flow` + server `users[].flow`):
//!   requires outer TLS (`tls.enabled = true`) OR VLESS encryption/decryption,
//!   and raw TCP (no ws/grpc/xhttp/httpupgrade transport); wire-compatible
//!   Vision padding/unpadding layer (addons protobuf encoding, 16-byte UUID
//!   prefix on first block, command `0`=continue / `1`=end, `u16` BE
//!   `contentLen` + `paddingLen`, random padding, streaming state machine
//!   handling arbitrary split/coalesced reads). Sits inside the VLESS
//!   encryption record layer when encryption is enabled.
//!   NOTE: Because `BoxStream` abstracts `tokio-rustls` / `VlessEncStream` and
//!   cannot unwrap the raw TCP socket for kernel/direct splice bypassing outer
//!   encryption, our writer always terminates padding with `CommandPaddingEnd`
//!   (`0x01`, keeping outer TLS/encryption active) and never emits
//!   `CommandPaddingDirect` (`0x02`). If a real Xray-core / sing-box peer sends
//!   `CommandPaddingDirect` (`0x02`, e.g. for inner TLS 1.3), our reader
//!   returns an explicit unsupported error instead of silently corrupting the
//!   stream.
//! - VLESS UDP (`cmd = 2`, outbound `dial_udp` + inbound Router forwarding):
//!   fixed destination per stream (mismatched destination rejected), `u16` BE
//!   length-prefixed datagrams, >65535-byte packets rejected; works over VLESS
//!   encryption; rejected when `flow = xtls-rprx-vision` (requires XUDP).
//! - Trojan TCP (`cmd = 1`) and Trojan UDP (`cmd = 3`, outbound `dial_udp` +
//!   inbound multi-destination Router forwarding): SHA-224 hex auth, strict
//!   CRLF framing, per-packet `SOCKS5 addr + u16 BE len + CRLF + payload`,
//!   >65535-byte packets rejected.
//! - AnyTLS (SHA-256 auth + padding, frame codec cmd/sid/len, one stream per
//!   session), Naive client (HTTPS HTTP/2 CONNECT with Basic auth).
//! - Helper `generate_vless_mlkem_keypair(mode)` produces Xray `xray vlessenc`
//!   compatible pure ML-KEM-768 `decryption`/`encryption` config strings (64B
//!   seed / 1184B encapsulation key, `native`/`xorpub`/`random`).
//!
//! Explicitly NOT implemented / unverified (errors where configured, never faked):
//! - VLESS `xtls-rprx-vision` raw-TCP splice (`CommandPaddingDirect = 0x02`).
//! - VLESS XUDP (`cmd = 3` / `packet_encoding: "xudp"` / `"packetaddr"`),
//!   `multiplex`, Trojan flows, VLESS flows other than `xtls-rprx-vision`,
//!   AnyTLS UDP and multi-stream session reuse.
//! - Naive server.
//! - Interop verified 2026-12-23 against Xray 26.12.22 (VLESS encryption
//!   native/xorpub/random x X25519/ML-KEM-768 keys x 1rtt/0rtt, both
//!   directions, 24/24) and sing-box 1.14.11 (Vision over TLS both
//!   directions; VLESS/Trojan UDP one-way decode - full UDP round-trip
//!   blocked by sandbox seccomp denying unconnected UDP sendto).
//!
//! Router: crate::route::Router::route(inbound_tag,&Addr)->OutboundRef.

use crate::core::*;
use crate::tls_util::{tls_client, tls_enabled, tls_server};
use crate::transport::{bridged, h2_frame, h2_read_frame, hpack_literal, wrap_client, wrap_server};
use aes::cipher::{KeyIvInit, StreamCipher};
use aes_gcm::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload as AeadPayload},
    Aes256Gcm, Nonce as AesNonce,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    Ciphertext as MlKemCiphertext, DecapsulationKey, EncapsulationKey, Key as MlKemKey, MlKem768,
    Seed as MlKemSeed,
};
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha224, Sha256};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

const FLOW_VISION: &str = "xtls-rprx-vision";

const VISION_CMD_CONTINUE: u8 = 0x00;
const VISION_CMD_END: u8 = 0x01;
const VISION_CMD_DIRECT: u8 = 0x02;
const VISION_PACKETS_TO_FILTER: usize = 8;

fn tls_cfg(v: &Value) -> Value {
    v.get("tls").cloned().unwrap_or(Value::Null)
}
fn transport_cfg(v: &Value) -> Value {
    v.get("transport").cloned().unwrap_or(Value::Null)
}

async fn dial_wire(v: &Value, server: &Addr) -> Result<BoxStream> {
    let addr = server.resolve().await?;
    let mut stream = Box::pin(TcpStream::connect(addr).await?) as BoxStream;
    stream = tls_client(stream, &tls_cfg(v), &server.host()).await?;
    stream = wrap_client(stream, &transport_cfg(v), server).await?;
    Ok(stream)
}

async fn accept_wire(stream: BoxStream, v: &Value) -> Result<BoxStream> {
    let stream = tls_server(stream, &tls_cfg(v)).await?;
    wrap_server(stream, &transport_cfg(v)).await
}

fn parse_uuid(sv: &str) -> Result<[u8; 16]> {
    let u = uuid::Uuid::parse_str(sv).map_err(|_| anyhow!("bad uuid: {sv}"))?;
    Ok(*u.as_bytes())
}

fn validate_flow(flow: &str) -> Result<String> {
    match flow {
        "" => Ok(String::new()),
        FLOW_VISION => Ok(FLOW_VISION.to_string()),
        other => Err(anyhow!(
            "vless flow '{other}' unsupported (only '{FLOW_VISION}' or empty is supported)"
        )),
    }
}

fn validate_vision_transport(v: &Value, has_vision: bool, has_encryption: bool) -> Result<()> {
    if !has_vision {
        return Ok(());
    }
    if !tls_enabled(&tls_cfg(v)) && !has_encryption {
        return Err(anyhow!(
            "vless flow '{FLOW_VISION}' requires TLS (tls.enabled = true) or VLESS encryption/decryption"
        ));
    }
    let tr = transport_cfg(v);
    if !tr.is_null() {
        let tr_type = s(&tr, "type").unwrap_or("").trim();
        if !tr_type.is_empty() && tr_type != "tcp" {
            return Err(anyhow!(
                "vless flow '{FLOW_VISION}' requires raw TCP + TLS/encryption (transport '{tr_type}' is unsupported with vision)"
            ));
        }
    }
    Ok(())
}

fn validate_no_multiplex(v: &Value, proto: &str) -> Result<()> {
    if let Some(m) = v.get("multiplex") {
        if b(m, "enabled") {
            return Err(anyhow!("{proto} multiplex is unsupported in this kernel"));
        }
    }
    Ok(())
}

// ---------------- VLESS Encryption (Xray mlkem768x25519plus) ----------------

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

const VLESS_ENC_MAX_NONCE: [u8; 12] = [0xFF; 12];
const VLESS_ENC_MAX_WRITE_CHUNK: usize = 8192;
const VLESS_ENC_MIN_RECORD_LEN: usize = 17;
const VLESS_ENC_MAX_RECORD_LEN: usize = 16640; // TLS 1.3 max record: 16384 + 256
const VLESS_ENC_PFS_CLIENT_LEN: usize = 1184 + 32 + 16; // 1232
const VLESS_ENC_PFS_SERVER_LEN: usize = 1088 + 32 + 16; // 1136

// Multi-chunk BLAKE3 supporting arbitrary input lengths and raw byte contexts (>1024B).
const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;
const B3_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const B3_DERIVE_KEY_MATERIAL: u32 = 1 << 6;

#[inline]
fn b3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn b3_compress(cv: &[u32; 8], block: &[u8; 64], counter: u64, block_len: u32, flags: u32) -> [u32; 16] {
    let mut msg = [0u32; 16];
    for i in 0..16 {
        msg[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let mut st = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        B3_IV[0],
        B3_IV[1],
        B3_IV[2],
        B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for round in 0..7 {
        b3_g(&mut st, 0, 4, 8, 12, msg[0], msg[1]);
        b3_g(&mut st, 1, 5, 9, 13, msg[2], msg[3]);
        b3_g(&mut st, 2, 6, 10, 14, msg[4], msg[5]);
        b3_g(&mut st, 3, 7, 11, 15, msg[6], msg[7]);
        b3_g(&mut st, 0, 5, 10, 15, msg[8], msg[9]);
        b3_g(&mut st, 1, 6, 11, 12, msg[10], msg[11]);
        b3_g(&mut st, 2, 7, 8, 13, msg[12], msg[13]);
        b3_g(&mut st, 3, 4, 9, 14, msg[14], msg[15]);
        if round < 6 {
            let mut perm = [0u32; 16];
            for i in 0..16 {
                perm[i] = msg[B3_MSG_PERM[i]];
            }
            msg = perm;
        }
    }
    let mut out = [0u32; 16];
    for i in 0..8 {
        out[i] = st[i] ^ st[i + 8];
        out[i + 8] = st[i + 8] ^ cv[i];
    }
    out
}

fn b3_words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    out
}

fn b3_bytes_to_words(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
    }
    out
}

fn b3_compress_chunk(
    key: [u32; 8],
    flags: u32,
    chunk_counter: u64,
    chunk: &[u8],
    is_root: bool,
) -> [u32; 8] {
    let mut cv = key;
    if chunk.is_empty() {
        let block = [0u8; 64];
        let mut f = flags | B3_CHUNK_START | B3_CHUNK_END;
        if is_root {
            f |= B3_ROOT;
        }
        let out = b3_compress(&cv, &block, chunk_counter, 0, f);
        cv.copy_from_slice(&out[..8]);
        return cv;
    }
    let total_blocks = chunk.len().div_ceil(64);
    for (idx, blk) in chunk.chunks(64).enumerate() {
        let mut block = [0u8; 64];
        block[..blk.len()].copy_from_slice(blk);
        let mut f = flags;
        if idx == 0 {
            f |= B3_CHUNK_START;
        }
        if idx + 1 == total_blocks {
            f |= B3_CHUNK_END;
            if is_root {
                f |= B3_ROOT;
            }
        }
        let out = b3_compress(&cv, &block, chunk_counter, blk.len() as u32, f);
        cv.copy_from_slice(&out[..8]);
    }
    cv
}

fn b3_parent_cv(
    left: [u32; 8],
    right: [u32; 8],
    key: [u32; 8],
    flags: u32,
    is_root: bool,
) -> [u32; 8] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&b3_words_to_bytes(&left));
    block[32..].copy_from_slice(&b3_words_to_bytes(&right));
    let mut f = flags | B3_PARENT;
    if is_root {
        f |= B3_ROOT;
    }
    let out = b3_compress(&key, &block, 0, 64, f);
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&out[..8]);
    cv
}

fn blake3_hash_mode(key: [u32; 8], flags: u32, input: &[u8]) -> [u8; 32] {
    if input.len() <= 1024 {
        let cv = b3_compress_chunk(key, flags, 0, input, true);
        return b3_words_to_bytes(&cv);
    }
    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let total_chunks = input.len().div_ceil(1024);
    for (idx, chunk) in input.chunks(1024).enumerate() {
        let mut new_cv = b3_compress_chunk(key, flags, idx as u64, chunk, false);
        if idx + 1 < total_chunks {
            let mut count = idx + 1;
            while count & 1 == 0 {
                let left = cv_stack.pop().unwrap();
                new_cv = b3_parent_cv(left, new_cv, key, flags, false);
                count >>= 1;
            }
            cv_stack.push(new_cv);
        } else {
            let mut right = new_cv;
            while let Some(left) = cv_stack.pop() {
                let is_root = cv_stack.is_empty();
                right = b3_parent_cv(left, right, key, flags, is_root);
            }
            return b3_words_to_bytes(&right);
        }
    }
    unreachable!()
}

fn vless_blake3_sum256(input: &[u8]) -> [u8; 32] {
    blake3_hash_mode(B3_IV, 0, input)
}

fn vless_blake3_derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    let context_key = blake3_hash_mode(B3_IV, B3_DERIVE_KEY_CONTEXT, context);
    let key_words = b3_bytes_to_words(&context_key);
    blake3_hash_mode(key_words, B3_DERIVE_KEY_MATERIAL, material)
}

fn vless_new_ctr(key: &[u8], iv: &[u8]) -> Aes256Ctr {
    let k = vless_blake3_derive_key(b"VLESS", key);
    Aes256Ctr::new_from_slices(&k, iv).expect("AES-256-CTR 32B key / 16B iv")
}

fn has_aes_gcm_hardware_support() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

enum VlessAeadCipher {
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

struct VlessAead {
    cipher: VlessAeadCipher,
    nonce: [u8; 12],
}

impl VlessAead {
    fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let k = vless_blake3_derive_key(ctx, key);
        let cipher = if use_aes {
            VlessAeadCipher::Aes256Gcm(Box::new(
                Aes256Gcm::new_from_slice(&k).expect("32B AES-256-GCM key"),
            ))
        } else {
            VlessAeadCipher::ChaCha20Poly1305(Box::new(
                ChaCha20Poly1305::new_from_slice(&k).expect("32B ChaCha20-Poly1305 key"),
            ))
        };
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn increase_nonce(&mut self) -> [u8; 12] {
        for i in 0..12 {
            let idx = 11 - i;
            self.nonce[idx] = self.nonce[idx].wrapping_add(1);
            if self.nonce[idx] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn is_max_nonce(&self) -> bool {
        self.nonce == VLESS_ENC_MAX_NONCE
    }

    fn seal_with_nonce(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let payload = AeadPayload {
            msg: plaintext,
            aad,
        };
        match &self.cipher {
            VlessAeadCipher::Aes256Gcm(c) => c
                .encrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| anyhow!("vless enc: aes-gcm seal failed")),
            VlessAeadCipher::ChaCha20Poly1305(c) => c
                .encrypt(ChaChaNonce::from_slice(nonce), payload)
                .map_err(|_| anyhow!("vless enc: chacha20poly1305 seal failed")),
        }
    }

    fn open_with_nonce(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let payload = AeadPayload {
            msg: ciphertext,
            aad,
        };
        match &self.cipher {
            VlessAeadCipher::Aes256Gcm(c) => c
                .decrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| anyhow!("vless enc: aes-gcm open failed")),
            VlessAeadCipher::ChaCha20Poly1305(c) => c
                .decrypt(ChaChaNonce::from_slice(nonce), payload)
                .map_err(|_| anyhow!("vless enc: chacha20poly1305 open failed")),
        }
    }

    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.increase_nonce();
        self.seal_with_nonce(&nonce, plaintext, aad)
    }

    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.increase_nonce();
        self.open_with_nonce(&nonce, ciphertext, aad)
    }
}

#[inline]
fn vless_enc_encode_len(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

#[inline]
fn vless_enc_decode_len(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | (b[1] as usize)
}

#[inline]
fn vless_enc_encode_header(l: usize) -> [u8; 5] {
    [23, 3, 3, (l >> 8) as u8, l as u8]
}

fn vless_enc_decode_header(h: &[u8; 5]) -> Result<usize> {
    let mut l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    if !(VLESS_ENC_MIN_RECORD_LEN..=VLESS_ENC_MAX_RECORD_LEN).contains(&l) {
        return Err(anyhow!("invalid header: {h:?}"));
    }
    Ok(l)
}

/// Half-open random integer in `[from, to)`, matching Xray `crypto.RandBetween`.
fn vless_rand_between(mut from: i64, mut to: i64) -> i64 {
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let diff = to - from;
    if diff <= 1 {
        return from;
    }
    let range = diff as u64;
    let limit = u64::MAX - (u64::MAX % range);
    loop {
        let mut bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut bytes);
        let v = u64::from_le_bytes(bytes);
        if v < limit {
            return from + (v % range) as i64;
        }
    }
}

fn parse_vless_enc_padding(padding: &str) -> Result<(Vec<[i32; 3]>, Vec<[i32; 3]>)> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len: i64 = 0;
    for (i, seg) in padding.split('.').enumerate() {
        let parts: Vec<&str> = seg.split('-').collect();
        if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
            return Err(anyhow!("invalid padding length/gap parameter: {seg}"));
        }
        let y0: i32 = parts[0]
            .parse()
            .map_err(|e| anyhow!("invalid padding parameter '{seg}': {e}"))?;
        let y1: i32 = parts[1]
            .parse()
            .map_err(|e| anyhow!("invalid padding parameter '{seg}': {e}"))?;
        let y2: i32 = parts[2]
            .parse()
            .map_err(|e| anyhow!("invalid padding parameter '{seg}': {e}"))?;
        if y1 < 0 || y2 < 0 {
            return Err(anyhow!("padding length/gap must be non-negative: {seg}"));
        }
        if i == 0 && (y0 < 100 || y1 < 18 + 17 || y2 < 18 + 17) {
            return Err(anyhow!("first padding length must not be smaller than 35"));
        }
        let y = [y0, y1, y2];
        if i % 2 == 0 {
            lens.push(y);
            max_len += std::cmp::max(y1, y2) as i64;
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err(anyhow!(
            "total padding length must not be larger than 65553"
        ));
    }
    Ok((lens, gaps))
}

fn create_vless_enc_padding(
    padding_lens: &[[i32; 3]],
    padding_gaps: &[[i32; 3]],
) -> (usize, Vec<usize>, Vec<Duration>) {
    const DEFAULT_LENS: [[i32; 3]; 2] = [[100, 111, 1111], [50, 0, 3333]];
    const DEFAULT_GAPS: [[i32; 3]; 1] = [[75, 0, 111]];
    let (lens_cfg, gaps_cfg): (&[[i32; 3]], &[[i32; 3]]) = if padding_lens.is_empty() {
        (&DEFAULT_LENS, &DEFAULT_GAPS)
    } else {
        (padding_lens, padding_gaps)
    };
    let mut total_len = 0usize;
    let mut lens = Vec::with_capacity(lens_cfg.len());
    for y in lens_cfg {
        let l = if (y[0] as i64) >= vless_rand_between(0, 100) {
            vless_rand_between(y[1] as i64, y[2] as i64) as usize
        } else {
            0
        };
        lens.push(l);
        total_len += l;
    }
    let mut gaps = Vec::with_capacity(gaps_cfg.len());
    for y in gaps_cfg {
        let g = if (y[0] as i64) >= vless_rand_between(0, 100) {
            vless_rand_between(y[1] as i64, y[2] as i64) as u64
        } else {
            0
        };
        gaps.push(Duration::from_millis(g));
    }
    (total_len, lens, gaps)
}

struct ParsedVlessEncConfig {
    xor_mode: u32,
    seconds: u32,       // outbound: 0 = 1rtt, 1 = 0rtt
    seconds_from: i64,  // inbound
    seconds_to: i64,    // inbound
    padding: String,
    keys: Vec<Vec<u8>>, // decoded key bytes
}

fn parse_vless_enc_config(raw: &str, is_outbound: bool) -> Result<Option<ParsedVlessEncConfig>> {
    let val = raw.trim();
    if val.is_empty() || val == "none" {
        return Ok(None);
    }
    let field = if is_outbound {
        "encryption"
    } else {
        "decryption"
    };
    let parts: Vec<&str> = val.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(anyhow!("vless {field}: unsupported value '{val}'"));
    }
    let xor_mode = match parts[1] {
        "native" => 0u32,
        "xorpub" => 1u32,
        "random" => 2u32,
        other => return Err(anyhow!("vless {field}: unsupported mode '{other}'")),
    };
    let mut seconds = 0u32;
    let mut seconds_from = 0i64;
    let mut seconds_to = 0i64;
    if is_outbound {
        match parts[2] {
            "1rtt" => seconds = 0,
            "0rtt" => seconds = 1,
            other => return Err(anyhow!("vless {field}: unsupported rtt '{other}'")),
        }
    } else {
        let trimmed = parts[2].strip_suffix('s').unwrap_or(parts[2]);
        let mut split = trimmed.splitn(2, '-');
        let first = split.next().unwrap_or("");
        seconds_from = first
            .parse::<i64>()
            .map_err(|e| anyhow!("vless {field}: invalid seconds '{}': {e}", parts[2]))?;
        if seconds_from < 0 {
            return Err(anyhow!(
                "vless {field}: negative seconds '{}'",
                parts[2]
            ));
        }
        if let Some(second) = split.next() {
            seconds_to = second
                .parse::<i64>()
                .map_err(|e| anyhow!("vless {field}: invalid seconds '{}': {e}", parts[2]))?;
            if seconds_to < 0 {
                return Err(anyhow!(
                    "vless {field}: negative seconds '{}'",
                    parts[2]
                ));
            }
        }
    }

    let alt_key_len = if is_outbound { 1184 } else { 64 };
    let rest = &parts[3..];
    let first_key_idx = rest
        .iter()
        .position(|seg| seg.len() >= 20)
        .ok_or_else(|| anyhow!("vless {field}: missing key segment"))?;
    let padding = rest[..first_key_idx].join(".");
    let mut keys = Vec::with_capacity(rest.len() - first_key_idx);
    for seg in &rest[first_key_idx..] {
        let decoded = URL_SAFE_NO_PAD
            .decode(seg)
            .map_err(|_| anyhow!("vless {field}: invalid base64url key segment"))?;
        if decoded.len() != 32 && decoded.len() != alt_key_len {
            return Err(anyhow!(
                "vless {field}: invalid key length {} (expected 32 or {alt_key_len})",
                decoded.len()
            ));
        }
        keys.push(decoded);
    }

    Ok(Some(ParsedVlessEncConfig {
        xor_mode,
        seconds,
        seconds_from,
        seconds_to,
        padding,
        keys,
    }))
}

enum ClientNfsKey {
    X25519([u8; 32]),
    MlKem768(Box<EncapsulationKey<MlKem768>>),
}

struct ClientTicketCache {
    expire: SystemTime,
    pfs_key: [u8; 64],
    ticket: [u8; 16],
}

struct VlessEncClient {
    nfs_pkeys: Vec<ClientNfsKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding_lens: Vec<[i32; 3]>,
    padding_gaps: Vec<[i32; 3]>,
    cache: StdRwLock<Option<ClientTicketCache>>,
}

impl VlessEncClient {
    fn from_config(raw: &str) -> Result<Option<Arc<Self>>> {
        let Some(cfg) = parse_vless_enc_config(raw, true)? else {
            return Ok(None);
        };
        let (padding_lens, padding_gaps) = parse_vless_enc_padding(&cfg.padding)?;
        let mut nfs_pkeys = Vec::with_capacity(cfg.keys.len());
        let mut nfs_pkeys_bytes = Vec::with_capacity(cfg.keys.len());
        let mut hash32s = Vec::with_capacity(cfg.keys.len());
        let mut relays_length = 0usize;
        for k in cfg.keys {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&k);
                nfs_pkeys.push(ClientNfsKey::X25519(arr));
                relays_length += 32 + 32;
            } else {
                let ek_arr = MlKemKey::<EncapsulationKey<MlKem768>>::try_from(k.as_slice())
                    .map_err(|_| anyhow!("vless encryption: bad ML-KEM-768 key length"))?;
                let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
                    .map_err(|_| anyhow!("vless encryption: invalid ML-KEM-768 encapsulation key"))?;
                nfs_pkeys.push(ClientNfsKey::MlKem768(Box::new(ek)));
                relays_length += 1088 + 32;
            }
            hash32s.push(vless_blake3_sum256(&k));
            nfs_pkeys_bytes.push(k);
        }
        relays_length -= 32;
        Ok(Some(Arc::new(Self {
            nfs_pkeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode: cfg.xor_mode,
            seconds: cfg.seconds,
            padding_lens,
            padding_gaps,
            cache: StdRwLock::new(None),
        })))
    }

    fn invalidate_if_matching(&self, united_key: &[u8]) {
        if let Ok(mut guard) = self.cache.write() {
            if let Some(ref c) = *guard {
                if united_key.starts_with(&c.pfs_key) {
                    *guard = None;
                }
            }
        }
    }

    async fn handshake(self: &Arc<Self>, conn: BoxStream) -> Result<BoxStream> {
        self.handshake_with_cipher(conn, has_aes_gcm_hardware_support())
            .await
    }

    async fn handshake_with_cipher(
        self: &Arc<Self>,
        mut conn: BoxStream,
        use_aes: bool,
    ) -> Result<BoxStream> {
        let iv_and_relays_len = 16 + self.relays_length;
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);

        let mut iv_and_relays = vec![0u8; iv_and_relays_len];
        iv_and_relays[..16].copy_from_slice(&iv);
        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut pos = 16usize;

        for (j, k) in self.nfs_pkeys.iter().enumerate() {
            let index = match k {
                ClientNfsKey::X25519(server_pk) => {
                    let mut eph_sk = [0u8; 32];
                    rand::thread_rng().fill_bytes(&mut eph_sk);
                    let eph_pk = x25519(eph_sk, X25519_BASEPOINT_BYTES);
                    let shared = x25519(eph_sk, *server_pk);
                    if shared == [0u8; 32] {
                        return Err(anyhow!("vless encryption: non-contributory X25519 shared secret"));
                    }
                    iv_and_relays[pos..pos + 32].copy_from_slice(&eph_pk);
                    nfs_key = shared;
                    32usize
                }
                ClientNfsKey::MlKem768(ek) => {
                    let (ct, ss) = ek.encapsulate();
                    iv_and_relays[pos..pos + 1088].copy_from_slice(ct.as_slice());
                    nfs_key.copy_from_slice(ss.as_slice());
                    1088usize
                }
            };
            if self.xor_mode > 0 {
                vless_new_ctr(&self.nfs_pkeys_bytes[j], &iv)
                    .apply_keystream(&mut iv_and_relays[pos..pos + index]);
            }
            if let Some(ref mut ctr) = last_ctr {
                ctr.apply_keystream(&mut iv_and_relays[pos..pos + 32]);
            }
            if j + 1 == self.nfs_pkeys.len() {
                break;
            }
            let mut next_ctr = vless_new_ctr(&nfs_key, &iv);
            iv_and_relays[pos + index..pos + index + 32].copy_from_slice(&self.hash32s[j + 1]);
            next_ctr.apply_keystream(&mut iv_and_relays[pos + index..pos + index + 32]);
            last_ctr = Some(next_ctr);
            pos += index + 32;
        }

        let mut nfs_aead = VlessAead::new(&iv, &nfs_key, use_aes);

        // 0-RTT path when a valid cached ticket exists
        if self.seconds > 0 {
            let cached = self
                .cache
                .read()
                .ok()
                .and_then(|g| {
                    g.as_ref().and_then(|c| {
                        if SystemTime::now() < c.expire {
                            Some((c.pfs_key, c.ticket))
                        } else {
                            None
                        }
                    })
                });
            if let Some((pfs_key, ticket)) = cached {
                let mut united_key = Vec::with_capacity(96);
                united_key.extend_from_slice(&pfs_key);
                united_key.extend_from_slice(&nfs_key);

                let enc_len = nfs_aead.seal(&vless_enc_encode_len(32), &[])?;
                let enc_ticket = nfs_aead.seal(&ticket, &[])?;

                let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                pre_write.extend_from_slice(&iv_and_relays);
                pre_write.extend_from_slice(&enc_len);
                pre_write.extend_from_slice(&enc_ticket);

                let aead = VlessAead::new(&enc_ticket, &united_key, use_aes);
                let out_ctr = if self.xor_mode == 2 {
                    Some(vless_new_ctr(&united_key, &iv))
                } else {
                    None
                };

                return Ok(Box::pin(VlessEncStream::new_client_0rtt(
                    conn,
                    Arc::clone(self),
                    united_key,
                    use_aes,
                    self.xor_mode,
                    pre_write,
                    aead,
                    out_ctr,
                )));
            }
        }

        // 1-RTT handshake
        let pfs_key_exchange_len = 18 + VLESS_ENC_PFS_CLIENT_LEN; // 1250
        let (padding_len, mut padding_lens, padding_gaps) =
            create_vless_enc_padding(&self.padding_lens, &self.padding_gaps);

        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let mut x25519_sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut x25519_sk);
        let x25519_pk = x25519(x25519_sk, X25519_BASEPOINT_BYTES);

        let mut pfs_pub = Vec::with_capacity(1184 + 32);
        pfs_pub.extend_from_slice(mlkem_ek.to_bytes().as_slice());
        pfs_pub.extend_from_slice(&x25519_pk);

        let enc_pfs_len = nfs_aead.seal(&vless_enc_encode_len(VLESS_ENC_PFS_CLIENT_LEN), &[])?;
        let enc_pfs_pub = nfs_aead.seal(&pfs_pub, &[])?;
        let enc_pad_len = nfs_aead.seal(&vless_enc_encode_len(padding_len - 18), &[])?;
        let pad_zeros = vec![0u8; padding_len - 18 - 16];
        let enc_pad_body = nfs_aead.seal(&pad_zeros, &[])?;

        let mut client_hello =
            Vec::with_capacity(iv_and_relays_len + pfs_key_exchange_len + padding_len);
        client_hello.extend_from_slice(&iv_and_relays);
        client_hello.extend_from_slice(&enc_pfs_len);
        client_hello.extend_from_slice(&enc_pfs_pub);
        client_hello.extend_from_slice(&enc_pad_len);
        client_hello.extend_from_slice(&enc_pad_body);

        padding_lens[0] += iv_and_relays_len + pfs_key_exchange_len;
        let mut offset = 0usize;
        for (idx, chunk_len) in padding_lens.iter().copied().enumerate() {
            if chunk_len > 0 {
                conn.write_all(&client_hello[offset..offset + chunk_len])
                    .await?;
                conn.flush().await?;
                offset += chunk_len;
            }
            if idx < padding_gaps.len() && !padding_gaps[idx].is_zero() {
                tokio::time::sleep(padding_gaps[idx]).await;
            }
        }

        // Server PFS reply (1136B, authenticated with MaxNonce)
        let mut enc_server_pfs = vec![0u8; VLESS_ENC_PFS_SERVER_LEN];
        conn.read_exact(&mut enc_server_pfs).await?;
        let server_pfs_pub =
            nfs_aead.open_with_nonce(&VLESS_ENC_MAX_NONCE, &enc_server_pfs, &[])?;
        if server_pfs_pub.len() != 1088 + 32 {
            return Err(anyhow!("vless encryption: bad server PFS reply length"));
        }

        let ct = MlKemCiphertext::<MlKem768>::try_from(&server_pfs_pub[..1088])
            .map_err(|_| anyhow!("vless encryption: bad server ML-KEM ciphertext"))?;
        let mlkem_ss = mlkem_dk.decapsulate(&ct);
        let mut peer_x25519_pk = [0u8; 32];
        peer_x25519_pk.copy_from_slice(&server_pfs_pub[1088..1120]);
        let x25519_ss = x25519(x25519_sk, peer_x25519_pk);
        if x25519_ss == [0u8; 32] {
            return Err(anyhow!("vless encryption: non-contributory server X25519 key"));
        }

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_ss.as_slice());
        pfs_key[32..].copy_from_slice(&x25519_ss);

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let aead = VlessAead::new(&pfs_pub, &united_key, use_aes);
        let mut peer_aead = VlessAead::new(&server_pfs_pub, &united_key, use_aes);

        // Encrypted ticket (32B -> 16B plaintext)
        let mut enc_ticket = [0u8; 32];
        conn.read_exact(&mut enc_ticket).await?;
        let ticket_plain = peer_aead.open(&enc_ticket, &[])?;
        if ticket_plain.len() != 16 {
            return Err(anyhow!("vless encryption: bad decrypted ticket length"));
        }
        let mut ticket = [0u8; 16];
        ticket.copy_from_slice(&ticket_plain);
        let ticket_seconds = vless_enc_decode_len(&ticket[..2]);
        if self.seconds > 0 && ticket_seconds > 0 {
            if let Ok(mut guard) = self.cache.write() {
                *guard = Some(ClientTicketCache {
                    expire: SystemTime::now() + Duration::from_secs(ticket_seconds as u64),
                    pfs_key,
                    ticket,
                });
            }
        }

        // Encrypted server padding length (18B -> 2B)
        let mut enc_pad_len_srv = [0u8; 18];
        conn.read_exact(&mut enc_pad_len_srv).await?;
        let pad_len_bytes = peer_aead.open(&enc_pad_len_srv, &[])?;
        if pad_len_bytes.len() != 2 {
            return Err(anyhow!("vless encryption: bad server padding length field"));
        }
        let peer_padding_len = vless_enc_decode_len(&pad_len_bytes);
        if peer_padding_len < 16 {
            return Err(anyhow!(
                "vless encryption: server padding length {peer_padding_len} < 16"
            ));
        }

        let (out_ctr, in_ctr) = if self.xor_mode == 2 {
            (
                Some(vless_new_ctr(&united_key, &iv)),
                Some(vless_new_ctr(&united_key, &ticket)),
            )
        } else {
            (None, None)
        };

        Ok(Box::pin(VlessEncStream::new_client_1rtt(
            conn,
            united_key,
            use_aes,
            self.xor_mode,
            aead,
            peer_aead,
            peer_padding_len,
            out_ctr,
            in_ctr,
        )))
    }
}

enum ServerNfsKey {
    X25519([u8; 32]),
    MlKem768(Box<DecapsulationKey<MlKem768>>),
}

struct ServerTicketSession {
    pfs_key: [u8; 64],
    nfs_keys: StdMutex<HashSet<[u8; 32]>>,
    expire_at: SystemTime,
}

struct VlessEncServer {
    nfs_skeys: Vec<ServerNfsKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    padding_lens: Vec<[i32; 3]>,
    padding_gaps: Vec<[i32; 3]>,
    sessions: StdRwLock<HashMap<[u8; 16], Arc<ServerTicketSession>>>,
}

impl VlessEncServer {
    fn from_config(raw: &str) -> Result<Option<Arc<Self>>> {
        let Some(cfg) = parse_vless_enc_config(raw, false)? else {
            return Ok(None);
        };
        let (padding_lens, padding_gaps) = parse_vless_enc_padding(&cfg.padding)?;
        let mut nfs_skeys = Vec::with_capacity(cfg.keys.len());
        let mut nfs_pkeys_bytes = Vec::with_capacity(cfg.keys.len());
        let mut hash32s = Vec::with_capacity(cfg.keys.len());
        let mut relays_length = 0usize;
        for k in cfg.keys {
            if k.len() == 32 {
                let mut sk = [0u8; 32];
                sk.copy_from_slice(&k);
                let pk = x25519(sk, X25519_BASEPOINT_BYTES).to_vec();
                hash32s.push(vless_blake3_sum256(&pk));
                nfs_pkeys_bytes.push(pk);
                nfs_skeys.push(ServerNfsKey::X25519(sk));
                relays_length += 32 + 32;
            } else {
                let mut seed_arr = [0u8; 64];
                seed_arr.copy_from_slice(&k);
                let dk = DecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(seed_arr));
                let ek_bytes = dk.encapsulation_key().to_bytes().as_slice().to_vec();
                hash32s.push(vless_blake3_sum256(&ek_bytes));
                nfs_pkeys_bytes.push(ek_bytes);
                nfs_skeys.push(ServerNfsKey::MlKem768(Box::new(dk)));
                relays_length += 1088 + 32;
            }
        }
        relays_length -= 32;
        Ok(Some(Arc::new(Self {
            nfs_skeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode: cfg.xor_mode,
            seconds_from: cfg.seconds_from,
            seconds_to: cfg.seconds_to,
            padding_lens,
            padding_gaps,
            sessions: StdRwLock::new(HashMap::new()),
        })))
    }

    async fn handshake(&self, mut conn: BoxStream) -> Result<BoxStream> {
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        conn.read_exact(&mut iv_and_relays).await?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_and_relays[..16]);

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut pos = 16usize;

        for (j, sk) in self.nfs_skeys.iter().enumerate() {
            if let Some(ref mut ctr) = last_ctr {
                ctr.apply_keystream(&mut iv_and_relays[pos..pos + 32]);
            }
            let index = match sk {
                ServerNfsKey::X25519(_) => 32usize,
                ServerNfsKey::MlKem768(_) => 1088usize,
            };
            if self.xor_mode > 0 {
                vless_new_ctr(&self.nfs_pkeys_bytes[j], &iv)
                    .apply_keystream(&mut iv_and_relays[pos..pos + index]);
            }
            match sk {
                ServerNfsKey::X25519(sk_bytes) => {
                    let mut peer_pk = [0u8; 32];
                    peer_pk.copy_from_slice(&iv_and_relays[pos..pos + 32]);
                    if peer_pk[31] > 127 {
                        return Err(anyhow!(
                            "vless decryption: highest bit of peer X25519 public key is not 0"
                        ));
                    }
                    let shared = x25519(*sk_bytes, peer_pk);
                    if shared == [0u8; 32] {
                        return Err(anyhow!("vless decryption: non-contributory X25519 key"));
                    }
                    nfs_key = shared;
                }
                ServerNfsKey::MlKem768(dk) => {
                    let ct = MlKemCiphertext::<MlKem768>::try_from(&iv_and_relays[pos..pos + 1088])
                        .map_err(|_| anyhow!("vless decryption: bad ML-KEM-768 ciphertext"))?;
                    let ss = dk.decapsulate(&ct);
                    nfs_key.copy_from_slice(ss.as_slice());
                }
            }
            if j + 1 == self.nfs_skeys.len() {
                break;
            }
            pos += index;
            let mut next_ctr = vless_new_ctr(&nfs_key, &iv);
            next_ctr.apply_keystream(&mut iv_and_relays[pos..pos + 32]);
            if iv_and_relays[pos..pos + 32] != self.hash32s[j + 1] {
                return Err(anyhow!("vless decryption: unexpected relay hash32"));
            }
            last_ctr = Some(next_ctr);
            pos += 32;
        }

        // Probe AES-256-GCM first, then ChaCha20-Poly1305 on the 18B encrypted length
        let mut enc_length = [0u8; 18];
        conn.read_exact(&mut enc_length).await?;

        let mut use_aes = true;
        let mut nfs_aead = VlessAead::new(&iv, &nfs_key, true);
        let dec_len_bytes = match nfs_aead.open(&enc_length, &[]) {
            Ok(b) => b,
            Err(_) => {
                use_aes = false;
                nfs_aead = VlessAead::new(&iv, &nfs_key, false);
                nfs_aead.open(&enc_length, &[])?
            }
        };
        if dec_len_bytes.len() != 2 {
            return Err(anyhow!("vless decryption: bad decrypted length size"));
        }
        let length = vless_enc_decode_len(&dec_len_bytes);

        // 0-RTT branch
        if length == 32 {
            if self.seconds_from == 0 && self.seconds_to == 0 {
                return Err(anyhow!("vless decryption: 0-RTT is not allowed"));
            }
            let mut enc_ticket = [0u8; 32];
            conn.read_exact(&mut enc_ticket).await?;
            let ticket_plain = nfs_aead.open(&enc_ticket, &[])?;
            if ticket_plain.len() != 16 {
                return Err(anyhow!("vless decryption: invalid ticket size"));
            }
            let mut ticket = [0u8; 16];
            ticket.copy_from_slice(&ticket_plain);

            let now = SystemTime::now();
            let session = self.sessions.read().ok().and_then(|g| {
                g.get(&ticket)
                    .filter(|s| s.expire_at > now)
                    .cloned()
            });
            let Some(session) = session else {
                // Send random noise failing DecodeHeader so client invalidates its ticket
                let noise_len = vless_rand_between(1279, 2279) as usize;
                let mut noises = vec![0u8; noise_len];
                loop {
                    rand::thread_rng().fill_bytes(&mut noises);
                    let h0: [u8; 5] = noises[..5].try_into().unwrap();
                    let h1: [u8; 5] = noises[16..21].try_into().unwrap();
                    if vless_enc_decode_header(&h0).is_err()
                        && vless_enc_decode_header(&h1).is_err()
                    {
                        break;
                    }
                }
                let _ = conn.write_all(&noises).await;
                let _ = conn.flush().await;
                return Err(anyhow!("vless decryption: expired ticket"));
            };

            {
                let mut seen = session
                    .nfs_keys
                    .lock()
                    .map_err(|_| anyhow!("vless decryption: session lock poisoned"))?;
                if !seen.insert(nfs_key) {
                    return Err(anyhow!("vless decryption: 0-RTT replay detected"));
                }
            }

            let mut united_key = Vec::with_capacity(96);
            united_key.extend_from_slice(&session.pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let mut server_random = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut server_random);
            let aead = VlessAead::new(&server_random, &united_key, use_aes);
            let peer_aead = VlessAead::new(&enc_ticket, &united_key, use_aes);

            let (out_ctr, in_ctr) = if self.xor_mode == 2 {
                (
                    Some(vless_new_ctr(&united_key, &server_random)),
                    Some(vless_new_ctr(&united_key, &iv)),
                )
            } else {
                (None, None)
            };

            return Ok(Box::pin(VlessEncStream::new_server(
                conn,
                united_key,
                use_aes,
                self.xor_mode,
                Some(server_random.to_vec()),
                aead,
                peer_aead,
                out_ctr,
                in_ctr,
            )));
        }

        // 1-RTT branch
        if length < VLESS_ENC_PFS_CLIENT_LEN {
            return Err(anyhow!("vless decryption: PFS exchange length too short"));
        }
        let mut enc_pfs_pub = vec![0u8; length];
        conn.read_exact(&mut enc_pfs_pub).await?;
        let client_pfs_pub = nfs_aead.open(&enc_pfs_pub, &[])?;
        if client_pfs_pub.len() < 1184 + 32 {
            return Err(anyhow!("vless decryption: decrypted PFS key too short"));
        }

        let ek_arr = MlKemKey::<EncapsulationKey<MlKem768>>::try_from(&client_pfs_pub[..1184])
            .map_err(|_| anyhow!("vless decryption: bad client ML-KEM key size"))?;
        let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| anyhow!("vless decryption: invalid client ML-KEM encapsulation key"))?;
        let (mlkem_ct, mlkem_ss) = mlkem_ek.encapsulate();

        let mut peer_x25519_pk = [0u8; 32];
        peer_x25519_pk.copy_from_slice(&client_pfs_pub[1184..1216]);
        let mut x25519_sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut x25519_sk);
        let x25519_pk = x25519(x25519_sk, X25519_BASEPOINT_BYTES);
        let x25519_ss = x25519(x25519_sk, peer_x25519_pk);
        if x25519_ss == [0u8; 32] {
            return Err(anyhow!("vless decryption: non-contributory client X25519 key"));
        }

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_ss.as_slice());
        pfs_key[32..].copy_from_slice(&x25519_ss);

        let mut server_pfs_pub = Vec::with_capacity(1088 + 32);
        server_pfs_pub.extend_from_slice(mlkem_ct.as_slice());
        server_pfs_pub.extend_from_slice(&x25519_pk);

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let mut aead = VlessAead::new(&server_pfs_pub, &united_key, use_aes);
        let peer_aead = VlessAead::new(&client_pfs_pub[..1184 + 32], &united_key, use_aes);

        // Issue ticket if 0-RTT window configured
        let mut ticket = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut ticket);
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * vless_rand_between(50, 100) / 100
        } else {
            vless_rand_between(self.seconds_from, self.seconds_to)
        }
        .clamp(0, u16::MAX as i64);
        ticket[..2].copy_from_slice(&vless_enc_encode_len(seconds as usize));
        if seconds > 0 {
            let max_sec = std::cmp::max(self.seconds_from, self.seconds_to).max(0) as u64;
            let now = SystemTime::now();
            let expire_at = now + Duration::from_secs(max_sec + 120);
            if let Ok(mut guard) = self.sessions.write() {
                guard.retain(|_, s| s.expire_at > now);
                guard.insert(
                    ticket,
                    Arc::new(ServerTicketSession {
                        pfs_key,
                        nfs_keys: StdMutex::new(HashSet::new()),
                        expire_at,
                    }),
                );
            }
        }

        // Build and send ServerHello: PFS reply (MaxNonce) || ticket || padding
        let (padding_len, mut padding_lens, padding_gaps) =
            create_vless_enc_padding(&self.padding_lens, &self.padding_gaps);
        let enc_server_pfs =
            nfs_aead.seal_with_nonce(&VLESS_ENC_MAX_NONCE, &server_pfs_pub, &[])?;
        let enc_ticket = aead.seal(&ticket, &[])?;
        let enc_pad_len = aead.seal(&vless_enc_encode_len(padding_len - 18), &[])?;
        let pad_zeros = vec![0u8; padding_len - 18 - 16];
        let enc_pad_body = aead.seal(&pad_zeros, &[])?;

        let mut server_hello =
            Vec::with_capacity(VLESS_ENC_PFS_SERVER_LEN + 32 + padding_len);
        server_hello.extend_from_slice(&enc_server_pfs);
        server_hello.extend_from_slice(&enc_ticket);
        server_hello.extend_from_slice(&enc_pad_len);
        server_hello.extend_from_slice(&enc_pad_body);

        padding_lens[0] += VLESS_ENC_PFS_SERVER_LEN + 32;
        let mut offset = 0usize;
        for (idx, chunk_len) in padding_lens.iter().copied().enumerate() {
            if chunk_len > 0 {
                conn.write_all(&server_hello[offset..offset + chunk_len])
                    .await?;
                conn.flush().await?;
                offset += chunk_len;
            }
            if idx < padding_gaps.len() && !padding_gaps[idx].is_zero() {
                tokio::time::sleep(padding_gaps[idx]).await;
            }
        }

        // Read & authenticate client padding (nonces 3 and 4 of nfs_aead)
        conn.read_exact(&mut enc_length).await?;
        let client_pad_len_bytes = nfs_aead.open(&enc_length, &[])?;
        if client_pad_len_bytes.len() != 2 {
            return Err(anyhow!("vless decryption: bad client padding length"));
        }
        let client_pad_len = vless_enc_decode_len(&client_pad_len_bytes);
        if client_pad_len < 16 {
            return Err(anyhow!(
                "vless decryption: client padding length {client_pad_len} < 16"
            ));
        }
        let mut enc_client_pad = vec![0u8; client_pad_len];
        conn.read_exact(&mut enc_client_pad).await?;
        let _ = nfs_aead.open(&enc_client_pad, &[])?;

        let (out_ctr, in_ctr) = if self.xor_mode == 2 {
            (
                Some(vless_new_ctr(&united_key, &ticket)),
                Some(vless_new_ctr(&united_key, &iv)),
            )
        } else {
            (None, None)
        };

        Ok(Box::pin(VlessEncStream::new_server(
            conn,
            united_key,
            use_aes,
            self.xor_mode,
            None,
            aead,
            peer_aead,
            out_ctr,
            in_ctr,
        )))
    }
}

enum EncReadPhase {
    ReadServerRandom { buf: [u8; 16], filled: usize },
    ReadPeerPadding { buf: Vec<u8>, filled: usize },
    ReadHeader { buf: [u8; 5], filled: usize },
    ReadBody { header: [u8; 5], buf: Vec<u8>, filled: usize },
    DeliverPlain { buf: Vec<u8>, pos: usize },
}

struct VlessEncStream {
    inner: BoxStream,
    united_key: Vec<u8>,
    use_aes: bool,
    xor_mode: u32,
    // Write side
    pre_write: Option<Vec<u8>>,
    aead: VlessAead,
    out_ctr: Option<Aes256Ctr>,
    pending_out: Vec<u8>,
    pending_pos: usize,
    // Read side
    peer_aead: Option<VlessAead>,
    in_ctr: Option<Aes256Ctr>,
    read_phase: EncReadPhase,
    client_0rtt: Option<Arc<VlessEncClient>>,
}

impl VlessEncStream {
    #[allow(clippy::too_many_arguments)]
    fn new_client_0rtt(
        inner: BoxStream,
        client: Arc<VlessEncClient>,
        united_key: Vec<u8>,
        use_aes: bool,
        xor_mode: u32,
        pre_write: Vec<u8>,
        aead: VlessAead,
        out_ctr: Option<Aes256Ctr>,
    ) -> Self {
        Self {
            inner,
            united_key,
            use_aes,
            xor_mode,
            pre_write: Some(pre_write),
            aead,
            out_ctr,
            pending_out: Vec::new(),
            pending_pos: 0,
            peer_aead: None,
            in_ctr: None,
            read_phase: EncReadPhase::ReadServerRandom {
                buf: [0u8; 16],
                filled: 0,
            },
            client_0rtt: Some(client),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_client_1rtt(
        inner: BoxStream,
        united_key: Vec<u8>,
        use_aes: bool,
        xor_mode: u32,
        aead: VlessAead,
        peer_aead: VlessAead,
        peer_padding_len: usize,
        out_ctr: Option<Aes256Ctr>,
        in_ctr: Option<Aes256Ctr>,
    ) -> Self {
        Self {
            inner,
            united_key,
            use_aes,
            xor_mode,
            pre_write: None,
            aead,
            out_ctr,
            pending_out: Vec::new(),
            pending_pos: 0,
            peer_aead: Some(peer_aead),
            in_ctr,
            read_phase: EncReadPhase::ReadPeerPadding {
                buf: vec![0u8; peer_padding_len],
                filled: 0,
            },
            client_0rtt: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_server(
        inner: BoxStream,
        united_key: Vec<u8>,
        use_aes: bool,
        xor_mode: u32,
        pre_write: Option<Vec<u8>>,
        aead: VlessAead,
        peer_aead: VlessAead,
        out_ctr: Option<Aes256Ctr>,
        in_ctr: Option<Aes256Ctr>,
    ) -> Self {
        Self {
            inner,
            united_key,
            use_aes,
            xor_mode,
            pre_write,
            aead,
            out_ctr,
            pending_out: Vec::new(),
            pending_pos: 0,
            peer_aead: Some(peer_aead),
            in_ctr,
            read_phase: EncReadPhase::ReadHeader {
                buf: [0u8; 5],
                filled: 0,
            },
            client_0rtt: None,
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending_out.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.pending_out[self.pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless enc: underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                }
            }
        }
        self.pending_out.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VlessEncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.read_phase {
                EncReadPhase::DeliverPlain { buf: plain, pos } => {
                    let take = std::cmp::min(plain.len() - *pos, buf.remaining());
                    buf.put_slice(&plain[*pos..*pos + take]);
                    *pos += take;
                    if *pos == plain.len() {
                        this.read_phase = EncReadPhase::ReadHeader {
                            buf: [0u8; 5],
                            filled: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                EncReadPhase::ReadServerRandom { buf: sr, filled } => {
                    let mut rb = ReadBuf::new(&mut sr[*filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vless enc: eof reading 0-RTT server random",
                                )));
                            }
                            *filled += n;
                            if *filled == 16 {
                                let server_random = *sr;
                                this.peer_aead = Some(VlessAead::new(
                                    &server_random,
                                    &this.united_key,
                                    this.use_aes,
                                ));
                                if this.xor_mode == 2 {
                                    this.in_ctr =
                                        Some(vless_new_ctr(&this.united_key, &server_random));
                                }
                                this.read_phase = EncReadPhase::ReadHeader {
                                    buf: [0u8; 5],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                EncReadPhase::ReadPeerPadding { buf: pad, filled } => {
                    let mut rb = ReadBuf::new(&mut pad[*filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vless enc: eof reading peer padding",
                                )));
                            }
                            *filled += n;
                            if *filled == pad.len() {
                                let peer_aead = this.peer_aead.as_mut().unwrap();
                                if let Err(e) = peer_aead.open(pad, &[]) {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("vless enc: peer padding auth failed: {e}"),
                                    )));
                                }
                                this.read_phase = EncReadPhase::ReadHeader {
                                    buf: [0u8; 5],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                EncReadPhase::ReadHeader { buf: hdr, filled } => {
                    let mut rb = ReadBuf::new(&mut hdr[*filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                if *filled == 0 {
                                    return Poll::Ready(Ok(())); // clean EOF
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vless enc: truncated record header",
                                )));
                            }
                            *filled += n;
                            if *filled == 5 {
                                let mut header = *hdr;
                                if let Some(ref mut ctr) = this.in_ctr {
                                    ctr.apply_keystream(&mut header);
                                }
                                match vless_enc_decode_header(&header) {
                                    Ok(l) => {
                                        this.client_0rtt = None;
                                        this.read_phase = EncReadPhase::ReadBody {
                                            header,
                                            buf: vec![0u8; l],
                                            filled: 0,
                                        };
                                    }
                                    Err(e) => {
                                        if let Some(client) = this.client_0rtt.take() {
                                            client.invalidate_if_matching(&this.united_key);
                                            return Poll::Ready(Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "new handshake needed",
                                            )));
                                        }
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
                EncReadPhase::ReadBody {
                    header,
                    buf: body,
                    filled,
                } => {
                    let mut rb = ReadBuf::new(&mut body[*filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vless enc: truncated record body",
                                )));
                            }
                            *filled += n;
                            if *filled == body.len() {
                                let hdr = *header;
                                let peer_aead = this.peer_aead.as_mut().unwrap();
                                let new_aead = if peer_aead.is_max_nonce() {
                                    let mut ctx = Vec::with_capacity(5 + body.len());
                                    ctx.extend_from_slice(&hdr);
                                    ctx.extend_from_slice(body);
                                    Some(VlessAead::new(&ctx, &this.united_key, this.use_aes))
                                } else {
                                    None
                                };
                                let plain = match peer_aead.open(body, &hdr) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                if let Some(na) = new_aead {
                                    *peer_aead = na;
                                }
                                this.read_phase = EncReadPhase::DeliverPlain {
                                    buf: plain,
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VlessEncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Poll::Pending = this.poll_drain_pending(cx)? {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = std::cmp::min(buf.len(), VLESS_ENC_MAX_WRITE_CHUNK);
        let chunk = &buf[..chunk_len];

        let pre_len = this.pre_write.as_ref().map(|p| p.len()).unwrap_or(0);
        this.pending_out.clear();
        this.pending_out.reserve(pre_len + 5 + chunk_len + 16);
        this.pending_pos = 0;

        if let Some(pw) = this.pre_write.take() {
            this.pending_out.extend_from_slice(&pw);
        }

        let rec_start = this.pending_out.len();
        let header = vless_enc_encode_header(chunk_len + 16);
        let will_rekey = this.aead.is_max_nonce();
        let ct = this
            .aead
            .seal(chunk, &header)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        this.pending_out.extend_from_slice(&header);
        this.pending_out.extend_from_slice(&ct);

        if will_rekey {
            this.aead = VlessAead::new(
                &this.pending_out[rec_start..],
                &this.united_key,
                this.use_aes,
            );
        }
        if let Some(ref mut ctr) = this.out_ctr {
            ctr.apply_keystream(&mut this.pending_out[rec_start..rec_start + 5]);
        }

        // Best-effort immediate push; remaining bytes (if Pending) are flushed by poll_flush / next poll_write.
        let _ = this.poll_drain_pending(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Poll::Pending = this.poll_drain_pending(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Poll::Pending = this.poll_drain_pending(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------- VLESS Addons Protobuf ----------------

fn encode_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(anyhow!("vless addons: truncated varint"));
        }
        let b = buf[*pos];
        *pos += 1;
        if shift >= 64 || (shift == 63 && b > 1) {
            return Err(anyhow!("vless addons: varint overflow"));
        }
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Encode VLESS Addons protobuf: `message Addons { string Flow = 1; bytes Seed = 2; }`.
fn encode_vless_addons(flow: &str) -> Vec<u8> {
    if flow.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + flow.len());
    out.push(0x0A); // field 1, wire type 2 (length-delimited)
    encode_varint(flow.len() as u64, &mut out);
    out.extend_from_slice(flow.as_bytes());
    out
}

/// Decode VLESS Addons protobuf and extract field 1 (`Flow`).
fn decode_vless_addons(buf: &[u8]) -> Result<String> {
    let mut pos = 0usize;
    let mut flow = String::new();
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let _ = decode_varint(buf, &mut pos)?;
            }
            1 => {
                if buf.len() - pos < 8 {
                    return Err(anyhow!("vless addons: truncated 64-bit field"));
                }
                pos += 8;
            }
            2 => {
                let len_u64 = decode_varint(buf, &mut pos)?;
                let len = usize::try_from(len_u64)
                    .map_err(|_| anyhow!("vless addons: length overflows usize"))?;
                if len > buf.len() - pos {
                    return Err(anyhow!("vless addons: truncated length-delimited field"));
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                if field_num == 1 {
                    flow = String::from_utf8(slice.to_vec())
                        .map_err(|_| anyhow!("vless addons: invalid utf-8 in flow"))?;
                }
            }
            5 => {
                if buf.len() - pos < 4 {
                    return Err(anyhow!("vless addons: truncated 32-bit field"));
                }
                pos += 4;
            }
            other => return Err(anyhow!("vless addons: unsupported wire type {other}")),
        }
    }
    Ok(flow)
}

// ---------------- VLESS xtls-rprx-vision Padding/Unpadding ----------------

/// Write-side Vision framing state machine.
///
/// Prepends 16-byte user UUID to the first padded block, emits
/// `[cmd: u8][content_len: u16 BE][padding_len: u16 BE][content][random padding]`
/// blocks, and transitions to unpadded outer-TLS passthrough with
/// `CommandPaddingEnd (0x01)` once inner TLS Application Data (`0x17 0x03 0x03`)
/// is observed or `VISION_PACKETS_TO_FILTER` packets have been filtered.
/// Never emits `CommandPaddingDirect (0x02)` because `BoxStream` remains inside
/// outer `tokio-rustls` and cannot unwrap the raw TCP socket.
struct VisionPadder {
    uuid: [u8; 16],
    write_uuid: bool,
    packets_left: usize,
    padding_ended: bool,
}

impl VisionPadder {
    fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            write_uuid: true,
            packets_left: VISION_PACKETS_TO_FILTER,
            padding_ended: false,
        }
    }

    fn is_padding_ended(&self) -> bool {
        self.padding_ended
    }

    fn pad(&mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        if self.padding_ended {
            return data.to_vec();
        }
        let is_tls_appdata = data.len() >= 3 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03;
        self.packets_left = self.packets_left.saturating_sub(1);

        let end_padding = is_tls_appdata || self.packets_left == 0;
        let final_cmd = if end_padding {
            VISION_CMD_END
        } else {
            VISION_CMD_CONTINUE
        };

        let mut out = Vec::new();
        let chunks: Vec<&[u8]> = data.chunks(8192).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last = idx + 1 == chunks.len();
            let cmd = if is_last {
                final_cmd
            } else {
                VISION_CMD_CONTINUE
            };
            let pad_len: usize = if chunk.len() < 900 {
                let base = 900 - chunk.len();
                let jitter = (rand::random::<u16>() as usize) % 400;
                std::cmp::min(base + jitter, 2048)
            } else {
                (rand::random::<u16>() as usize) % 256
            };
            if self.write_uuid {
                out.extend_from_slice(&self.uuid);
                self.write_uuid = false;
            }
            out.push(cmd);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(&(pad_len as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            if pad_len > 0 {
                let start = out.len();
                out.resize(start + pad_len, 0);
                rand::thread_rng().fill_bytes(&mut out[start..]);
            }
        }
        if end_padding {
            self.padding_ended = true;
        }
        out
    }
}

enum VisionUnpadState {
    ReadUuid { buf: [u8; 16], filled: usize },
    ReadHeader { buf: [u8; 5], filled: usize },
    ReadContent {
        cmd: u8,
        content_rem: usize,
        padding_rem: usize,
    },
    SkipPadding {
        cmd: u8,
        padding_rem: usize,
    },
    Unpadded,
}

/// Read-side Vision streaming unpadder.
///
/// Correctly handles arbitrary TCP read splits (even 1 byte per read) and
/// coalesced reads (multiple padded frames or a terminating `CommandPaddingEnd`
/// frame followed immediately by raw unpadded bytes in the same read buffer).
/// Rejects `CommandPaddingDirect (0x02)` with an explicit error because
/// `tokio-rustls` cannot unwrap the underlying TCP socket to follow a peer's
/// raw-TCP splice.
struct VisionUnpadder {
    expected_uuid: [u8; 16],
    state: VisionUnpadState,
}

impl VisionUnpadder {
    fn new(expected_uuid: [u8; 16]) -> Self {
        Self {
            expected_uuid,
            state: VisionUnpadState::ReadUuid {
                buf: [0u8; 16],
                filled: 0,
            },
        }
    }

    fn is_unpadded(&self) -> bool {
        matches!(self.state, VisionUnpadState::Unpadded)
    }

    fn feed(&mut self, mut input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while !input.is_empty() {
            match &mut self.state {
                VisionUnpadState::Unpadded => {
                    out.extend_from_slice(input);
                    break;
                }
                VisionUnpadState::ReadUuid { buf, filled } => {
                    let take = std::cmp::min(16 - *filled, input.len());
                    buf[*filled..*filled + take].copy_from_slice(&input[..take]);
                    *filled += take;
                    input = &input[take..];
                    if *filled == 16 {
                        if *buf != self.expected_uuid {
                            return Err(anyhow!("vision unpad: UUID mismatch"));
                        }
                        self.state = VisionUnpadState::ReadHeader {
                            buf: [0u8; 5],
                            filled: 0,
                        };
                    }
                }
                VisionUnpadState::ReadHeader { buf, filled } => {
                    let take = std::cmp::min(5 - *filled, input.len());
                    buf[*filled..*filled + take].copy_from_slice(&input[..take]);
                    *filled += take;
                    input = &input[take..];
                    if *filled == 5 {
                        let cmd = buf[0];
                        if cmd == VISION_CMD_DIRECT {
                            return Err(anyhow!(
                                "vision unpad: peer requested CommandPaddingDirect (0x02) raw-TCP splice, unsupported without raw socket unwrap"
                            ));
                        }
                        if cmd > VISION_CMD_END {
                            return Err(anyhow!("vision unpad: invalid command {cmd}"));
                        }
                        let content_rem = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                        let padding_rem = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                        if content_rem > 0 {
                            self.state = VisionUnpadState::ReadContent {
                                cmd,
                                content_rem,
                                padding_rem,
                            };
                        } else if padding_rem > 0 {
                            self.state = VisionUnpadState::SkipPadding { cmd, padding_rem };
                        } else {
                            self.state = Self::next_after_frame(cmd);
                        }
                    }
                }
                VisionUnpadState::ReadContent {
                    cmd,
                    content_rem,
                    padding_rem,
                } => {
                    let take = std::cmp::min(*content_rem, input.len());
                    out.extend_from_slice(&input[..take]);
                    *content_rem -= take;
                    input = &input[take..];
                    if *content_rem == 0 {
                        let c = *cmd;
                        let p = *padding_rem;
                        if p > 0 {
                            self.state = VisionUnpadState::SkipPadding {
                                cmd: c,
                                padding_rem: p,
                            };
                        } else {
                            self.state = Self::next_after_frame(c);
                        }
                    }
                }
                VisionUnpadState::SkipPadding { cmd, padding_rem } => {
                    let take = std::cmp::min(*padding_rem, input.len());
                    *padding_rem -= take;
                    input = &input[take..];
                    if *padding_rem == 0 {
                        let c = *cmd;
                        self.state = Self::next_after_frame(c);
                    }
                }
            }
        }
        Ok(out)
    }

    fn next_after_frame(cmd: u8) -> VisionUnpadState {
        if cmd == VISION_CMD_CONTINUE {
            VisionUnpadState::ReadHeader {
                buf: [0u8; 5],
                filled: 0,
            }
        } else {
            VisionUnpadState::Unpadded
        }
    }
}

fn vision_bridge(
    wire: BoxStream,
    uuid: [u8; 16],
    strip_vless_resp: bool,
    prepend_vless_resp: bool,
) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let up = tokio::spawn(async move {
            let mut padder = VisionPadder::new(uuid);
            let mut pending_resp = prepend_vless_resp;
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        if pending_resp {
                            let _ = wire_w.write_all(&[0u8, 0u8]).await;
                            let _ = wire_w.flush().await;
                        }
                        break;
                    }
                    Ok(n) => {
                        let framed = padder.pad(&buf[..n]);
                        let to_write = if pending_resp {
                            pending_resp = false;
                            let mut combined = Vec::with_capacity(2 + framed.len());
                            combined.extend_from_slice(&[0u8, 0u8]);
                            combined.extend_from_slice(&framed);
                            combined
                        } else {
                            framed
                        };
                        if wire_w.write_all(&to_write).await.is_err()
                            || wire_w.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });

        let ok = if strip_vless_resp {
            let mut resp = [0u8; 2];
            if wire_r.read_exact(&mut resp).await.is_ok() && resp[0] == 0 {
                let addon_len = resp[1] as usize;
                if addon_len > 0 {
                    let mut addons = vec![0u8; addon_len];
                    wire_r.read_exact(&mut addons).await.is_ok()
                } else {
                    true
                }
            } else {
                false
            }
        } else {
            true
        };

        if ok {
            let mut unpadder = VisionUnpadder::new(uuid);
            let mut buf = vec![0u8; 16384];
            loop {
                match wire_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => match unpadder.feed(&buf[..n]) {
                        Ok(plain) => {
                            if !plain.is_empty() && far_w.write_all(&plain).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::debug!("vision unpad failed: {e}");
                            break;
                        }
                    },
                }
            }
        }
        let _ = far_w.shutdown().await;
        up.abort();
    })
}

// ---------------- VLESS Encryption Keygen Helper (Xray vlessenc format) ----------------

/// Generate a fresh Xray-core (`xray vlessenc`) compatible `(decryption, encryption)`
/// config string pair for pure ML-KEM-768 authentication (`mlkem768x25519plus`):
/// - `decryption`: `mlkem768x25519plus.<mode>.600s.<64B_FIPS203_seed_base64url>`
/// - `encryption`: `mlkem768x25519plus.<mode>.1rtt.<1184B_ek_base64url>`
///
/// Matches Xray's requirement to use a single authentication type (never mixing
/// X25519 and ML-KEM-768 keys in the same string).
pub fn generate_vless_mlkem_keypair(mode: &str) -> Result<(String, String)> {
    match mode {
        "native" | "xorpub" | "random" => {}
        other => {
            return Err(anyhow!(
                "vless encryption: unknown appearance mode '{other}' (expected native, xorpub, or random)"
            ))
        }
    }
    let mut ml_seed_bytes = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut ml_seed_bytes);
    let ml_dk = DecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(ml_seed_bytes));
    let ml_ek_bytes = ml_dk.encapsulation_key().to_bytes();

    let dec = format!(
        "mlkem768x25519plus.{mode}.600s.{}",
        URL_SAFE_NO_PAD.encode(ml_seed_bytes),
    );
    let enc = format!(
        "mlkem768x25519plus.{mode}.1rtt.{}",
        URL_SAFE_NO_PAD.encode(ml_ek_bytes.as_slice()),
    );
    Ok((dec, enc))
}

/// VLESS/Trojan address encoding: atyp 1=ipv4 2=domain 3=ipv6, port first
/// for VLESS (handled by caller), addr then port here.
fn encode_addr_vless(dest: &Addr) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    match dest {
        Addr::Socket(SocketAddr::V4(a)) => {
            v.push(1);
            v.extend_from_slice(&a.ip().octets());
        }
        Addr::Domain(h, _) => {
            if h.len() > u8::MAX as usize {
                return Err(anyhow!("vless domain too long: {} > 255", h.len()));
            }
            v.push(2);
            v.push(h.len() as u8);
            v.extend_from_slice(h.as_bytes());
        }
        Addr::Socket(SocketAddr::V6(a)) => {
            v.push(3);
            v.extend_from_slice(&a.ip().octets());
        }
    }
    Ok(v)
}
async fn read_addr_vless(stream: &mut BoxStream) -> Result<Addr> {
    let atyp = stream.read_u8().await?;
    match atyp {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ok(Addr::Socket(SocketAddr::from((ip, 0))))
        }
        2 => {
            let len = stream.read_u8().await? as usize;
            let mut h = vec![0u8; len];
            stream.read_exact(&mut h).await?;
            Ok(Addr::Domain(String::from_utf8(h)?, 0))
        }
        3 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ok(Addr::Socket(SocketAddr::from((ip, 0))))
        }
        _ => Err(anyhow!("vless bad atyp {atyp}")),
    }
}
fn with_port(addr: Addr, port: u16) -> Addr {
    match addr {
        Addr::Domain(h, _) => Addr::Domain(h, port),
        Addr::Socket(sa) => Addr::Socket(SocketAddr::new(sa.ip(), port)),
    }
}

// ---------------- VLESS ----------------

struct VlessOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    uuid: [u8; 16],
    flow: String,
    encryption: Option<Arc<VlessEncClient>>,
}

impl VlessOutbound {
    async fn dial_vless_stream(&self) -> Result<BoxStream> {
        let mut wire = dial_wire(&self.cfg, &self.server).await?;
        if let Some(ref enc) = self.encryption {
            wire = enc.handshake(wire).await?;
        }
        Ok(wire)
    }
}

struct VlessUdpSession {
    dest: Addr,
    reader: tokio::sync::Mutex<(tokio::io::ReadHalf<BoxStream>, bool)>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
}

#[async_trait]
impl UdpSession for VlessUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if dest != &self.dest {
            return Err(anyhow!(
                "vless udp (cmd=2) session is bound to fixed dest {}, cannot send to {dest} (XUDP not implemented)",
                self.dest
            ));
        }
        if data.len() > u16::MAX as usize {
            return Err(anyhow!(
                "vless udp packet too large: {} > {}",
                data.len(),
                u16::MAX
            ));
        }
        let mut w = self.writer.lock().await;
        w.write_all(&(data.len() as u16).to_be_bytes()).await?;
        if !data.is_empty() {
            w.write_all(data).await?;
        }
        w.flush().await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut g = self.reader.lock().await;
        let (r, resp_stripped) = &mut *g;
        if !*resp_stripped {
            let mut resp = [0u8; 2];
            r.read_exact(&mut resp).await?;
            if resp[0] != 0 {
                return Err(anyhow!("vless udp: bad response version {}", resp[0]));
            }
            let addon_len = resp[1] as usize;
            if addon_len > 0 {
                let mut addons = vec![0u8; addon_len];
                r.read_exact(&mut addons).await?;
            }
            *resp_stripped = true;
        }
        let len = r.read_u16().await? as usize;
        let mut buf = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut buf).await?;
        }
        Ok((self.dest.clone(), buf))
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "vless"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let addr_enc = encode_addr_vless(dest)?;
        let mut wire = self.dial_vless_stream().await?;
        let addons = encode_vless_addons(&self.flow);
        let mut header = vec![0u8]; // version
        header.extend_from_slice(&self.uuid);
        header.push(addons.len() as u8);
        header.extend_from_slice(&addons);
        header.push(1); // cmd TCP
        header.extend_from_slice(&dest.port().to_be_bytes());
        header.extend_from_slice(&addr_enc);
        wire.write_all(&header).await?;
        wire.flush().await?;

        if self.flow == FLOW_VISION {
            Ok(vision_bridge(wire, self.uuid, true, false))
        } else {
            // Lazily strip response header (version + addons) on downlink.
            Ok(bridged(move |far| async move {
                let (mut far_r, mut far_w) = tokio::io::split(far);
                let (mut wire_r, mut wire_w) = tokio::io::split(wire);
                let up = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut far_r, &mut wire_w).await;
                    let _ = wire_w.shutdown().await;
                });
                let mut resp = [0u8; 2];
                if wire_r.read_exact(&mut resp).await.is_ok() && resp[0] == 0 {
                    let addon_len = resp[1] as usize;
                    if addon_len > 0 {
                        let mut addons = vec![0u8; addon_len];
                        if wire_r.read_exact(&mut addons).await.is_ok() {
                            let _ = tokio::io::copy(&mut wire_r, &mut far_w).await;
                        }
                    } else {
                        let _ = tokio::io::copy(&mut wire_r, &mut far_w).await;
                    }
                }
                let _ = far_w.shutdown().await;
                up.abort();
            }))
        }
    }

    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if self.flow == FLOW_VISION {
            return Err(anyhow!(
                "vless udp with flow='{FLOW_VISION}' requires XUDP (cmd=3), which is not implemented"
            ));
        }
        let addr_enc = encode_addr_vless(dest)?;
        let mut wire = self.dial_vless_stream().await?;
        let mut header = vec![0u8]; // version
        header.extend_from_slice(&self.uuid);
        header.push(0); // no addons
        header.push(2); // cmd UDP
        header.extend_from_slice(&dest.port().to_be_bytes());
        header.extend_from_slice(&addr_enc);
        wire.write_all(&header).await?;
        wire.flush().await?;
        let (r, w) = tokio::io::split(wire);
        Ok(Box::new(VlessUdpSession {
            dest: dest.clone(),
            reader: tokio::sync::Mutex::new((r, false)),
            writer: tokio::sync::Mutex::new(w),
        }))
    }
}

// ---------------- Trojan ----------------

fn trojan_hash(password: &str) -> String {
    hex::encode(Sha224::digest(password.as_bytes()))
}
struct TrojanOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    password: String,
}

struct TrojanUdpSession {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
}

#[async_trait]
impl UdpSession for TrojanUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if let Addr::Domain(h, _) = dest {
            if h.len() > u8::MAX as usize {
                return Err(anyhow!("trojan udp domain too long: {} > 255", h.len()));
            }
        }
        if data.len() > u16::MAX as usize {
            return Err(anyhow!(
                "trojan udp packet too large: {} > {}",
                data.len(),
                u16::MAX
            ));
        }
        let addr_bytes = dest.encode_socks();
        let mut frame = Vec::with_capacity(addr_bytes.len() + 4 + data.len());
        frame.extend_from_slice(&addr_bytes);
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut r = self.reader.lock().await;
        let addr = read_socks_addr(&mut *r).await?;
        let len = r.read_u16().await? as usize;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(anyhow!("trojan udp: missing CRLF separator"));
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut buf).await?;
        }
        Ok((addr, buf))
    }
}

#[async_trait]
impl Outbound for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "trojan"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let mut wire = dial_wire(&self.cfg, &self.server).await?;
        let mut header = Vec::new();
        header.extend_from_slice(trojan_hash(&self.password).as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(1); // CONNECT
        header.extend_from_slice(&dest.encode_socks());
        header.extend_from_slice(b"\r\n");
        wire.write_all(&header).await?;
        Ok(wire)
    }

    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let mut wire = dial_wire(&self.cfg, &self.server).await?;
        let mut header = Vec::new();
        header.extend_from_slice(trojan_hash(&self.password).as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(3); // UDP ASSOCIATE
        header.extend_from_slice(&dest.encode_socks());
        header.extend_from_slice(b"\r\n");
        wire.write_all(&header).await?;
        wire.flush().await?;
        let (r, w) = tokio::io::split(wire);
        Ok(Box::new(TrojanUdpSession {
            reader: tokio::sync::Mutex::new(r),
            writer: tokio::sync::Mutex::new(w),
        }))
    }
}

// ---------------- AnyTLS ----------------
// Frame: cmd u8 | stream_id u32 BE | length u16 BE | payload
// cmd: 0 padding, 1 SYN, 2 PSH, 3 FIN, 4 settings, 5 alert,
//      6 update-padding-scheme, 7 heartbeat-request, 8 heartbeat-response,
//      9 server-settings
const ANYTLS_SYN: u8 = 1;
const ANYTLS_PSH: u8 = 2;
const ANYTLS_FIN: u8 = 3;
const ANYTLS_SETTINGS: u8 = 4;
const ANYTLS_HEARTBEAT_REQ: u8 = 7;
const ANYTLS_HEARTBEAT_RESP: u8 = 8;

async fn anytls_write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    cmd: u8,
    sid: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    for chunk in payload.chunks(0xffff) {
        let mut head = vec![cmd];
        head.extend_from_slice(&sid.to_be_bytes());
        head.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        w.write_all(&head).await?;
        w.write_all(chunk).await?;
    }
    if payload.is_empty() {
        let mut head = vec![cmd];
        head.extend_from_slice(&sid.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        w.write_all(&head).await?;
    }
    w.flush().await
}
async fn anytls_read_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<Option<(u8, u32, Vec<u8>)>> {
    let mut head = [0u8; 7];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let sid = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let len = u16::from_be_bytes([head[5], head[6]]) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some((head[0], sid, payload)))
}

fn anytls_bridge(wire: BoxStream, first_payload: Vec<u8>, prefix: Vec<u8>) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, wire_w) = tokio::io::split(wire);
        let wire_w = Arc::new(tokio::sync::Mutex::new(wire_w));
        if !prefix.is_empty() {
            let _ = far_w.write_all(&prefix).await;
        }
        let ww = wire_w.clone();
        let up = tokio::spawn(async move {
            {
                let mut w = ww.lock().await;
                if !first_payload.is_empty()
                    && anytls_write_frame(&mut *w, ANYTLS_PSH, 1, &first_payload)
                        .await
                        .is_err()
                {
                    return;
                }
            }
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let mut w = ww.lock().await;
                        let _ = anytls_write_frame(&mut *w, ANYTLS_FIN, 1, &[]).await;
                        break;
                    }
                    Ok(n) => {
                        let mut w = ww.lock().await;
                        if anytls_write_frame(&mut *w, ANYTLS_PSH, 1, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        loop {
            match anytls_read_frame(&mut wire_r).await {
                Ok(Some((cmd, _sid, payload))) => match cmd {
                    ANYTLS_PSH => {
                        if far_w.write_all(&payload).await.is_err() {
                            break;
                        }
                    }
                    ANYTLS_FIN => break,
                    ANYTLS_HEARTBEAT_REQ => {
                        let mut w = wire_w.lock().await;
                        let _ = anytls_write_frame(&mut *w, ANYTLS_HEARTBEAT_RESP, 0, &[]).await;
                    }
                    _ => {} // padding/settings/alert ignored
                },
                _ => break,
            }
        }
        let _ = far_w.shutdown().await;
        up.abort();
    })
}

struct AnyTlsOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    password: String,
}
#[async_trait]
impl Outbound for AnyTlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "anytls"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let mut wire = dial_wire(&self.cfg, &self.server).await?;
        // auth: sha256(password) + padding_len u16 BE + padding
        let mut auth = Sha256::digest(self.password.as_bytes()).to_vec();
        let pad_len = (rand::random::<u16>() % 128) as usize;
        auth.extend_from_slice(&(pad_len as u16).to_be_bytes());
        let mut pad = vec![0u8; pad_len];
        rand::thread_rng().fill_bytes(&mut pad);
        auth.extend_from_slice(&pad);
        wire.write_all(&auth).await?;
        // settings + SYN, then PSH with dest as first payload via bridge
        anytls_write_frame(
            &mut wire,
            ANYTLS_SETTINGS,
            0,
            b"v=2\nclient=singbox-native\n",
        )
        .await?;
        anytls_write_frame(&mut wire, ANYTLS_SYN, 1, &[]).await?;
        Ok(anytls_bridge(wire, dest.encode_socks(), Vec::new()))
    }
}

// ---------------- Naive (HTTPS h2 CONNECT client) ----------------

struct NaiveOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    username: String,
    password: String,
}
#[async_trait]
impl Outbound for NaiveOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "naive"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        if b(&self.cfg, "quic") {
            return Err(anyhow!("naive QUIC/H3 unsupported (HTTPS/H2 only)"));
        }
        let addr = self.server.resolve().await?;
        let raw = Box::pin(TcpStream::connect(addr).await?) as BoxStream;
        // force ALPN h2
        let mut tls = tls_cfg(&self.cfg);
        if tls.is_null() {
            tls = serde_json::json!({"enabled": true});
        }
        if let Some(obj) = tls.as_object_mut() {
            obj.insert("enabled".into(), Value::Bool(true));
            obj.insert(
                "alpn".into(),
                Value::Array(vec![Value::String("h2".into())]),
            );
        }
        let mut wire = tls_client(raw, &tls, &self.server.host()).await?;
        wire.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await?;
        wire.write_all(&h2_frame(4, 0, 0, &[])).await?;
        let authority = dest.to_string();
        let mut hp = Vec::new();
        hp.extend(hpack_literal(":method", "CONNECT"));
        hp.extend(hpack_literal(":authority", &authority));
        if !self.username.is_empty() || !self.password.is_empty() {
            let cred = STANDARD.encode(format!("{}:{}", self.username, self.password));
            hp.extend(hpack_literal("authorization", &format!("Basic {cred}")));
        }
        let mut pad = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut pad);
        hp.extend(hpack_literal("padding", &hex::encode(&pad)));
        if let Some(h) = self.cfg.get("extra_headers").and_then(|x| x.as_object()) {
            for (k, v) in h {
                if let Some(vs) = v.as_str() {
                    hp.extend(hpack_literal(&k.to_lowercase(), vs));
                }
            }
        }
        wire.write_all(&h2_frame(1, 0x4, 1, &hp)).await?;
        // read frames until HEADERS with :status 200 (indexed 0x88 or literal)
        let mut leftover: Vec<u8> = Vec::new();
        loop {
            let (typ, flags, sid, payload) = h2_read_frame(&mut wire)
                .await?
                .ok_or_else(|| anyhow!("naive: eof before CONNECT response"))?;
            match typ {
                1 => {
                    if payload.contains(&0x88) || String::from_utf8_lossy(&payload).contains("200")
                    {
                        break;
                    }
                    return Err(anyhow!("naive CONNECT rejected (non-200 HEADERS)"));
                }
                0 => leftover.extend_from_slice(&payload),
                4 if flags & 0x1 == 0 => {
                    wire.write_all(&h2_frame(4, 0x1, 0, &[])).await?;
                }
                6 if flags & 0x1 == 0 => {
                    wire.write_all(&h2_frame(6, 0x1, 0, &payload)).await?;
                }
                7 => return Err(anyhow!("naive: GOAWAY before CONNECT response")),
                _ => {
                    let _ = sid;
                }
            }
        }
        Ok(bridged(move |far| async move {
            let (mut far_r, mut far_w) = tokio::io::split(far);
            let (mut wire_r, wire_w) = tokio::io::split(wire);
            let wire_w = Arc::new(tokio::sync::Mutex::new(wire_w));
            if !leftover.is_empty() {
                let _ = far_w.write_all(&leftover).await;
            }
            let ww = wire_w.clone();
            let up = tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    match far_r.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let mut w = ww.lock().await;
                            let _ = w.write_all(&h2_frame(0, 0x1, 1, &[])).await;
                            break;
                        }
                        Ok(n) => {
                            let mut w = ww.lock().await;
                            if w.write_all(&h2_frame(0, 0, 1, &buf[..n])).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            loop {
                match h2_read_frame(&mut wire_r).await {
                    Ok(Some((typ, flags, sid, payload))) => match typ {
                        0 => {
                            if far_w.write_all(&payload).await.is_err() {
                                break;
                            }
                            let mut w = wire_w.lock().await;
                            let inc = (payload.len() as u32).max(1).to_be_bytes();
                            let _ = w.write_all(&h2_frame(8, 0, 0, &inc)).await;
                            if sid != 0 {
                                let _ = w.write_all(&h2_frame(8, 0, sid, &inc)).await;
                            }
                            if flags & 0x1 != 0 {
                                break;
                            }
                        }
                        4 if flags & 0x1 == 0 => {
                            let mut w = wire_w.lock().await;
                            let _ = w.write_all(&h2_frame(4, 0x1, 0, &[])).await;
                        }
                        6 if flags & 0x1 == 0 => {
                            let mut w = wire_w.lock().await;
                            let _ = w.write_all(&h2_frame(6, 0x1, 0, &payload)).await;
                        }
                        7 => break,
                        _ => {}
                    },
                    _ => break,
                }
            }
            let _ = far_w.shutdown().await;
            up.abort();
        }))
    }
}

// ---------------- build_outbound ----------------

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    match kind_of(v).as_str() {
        "vless" => {
            validate_no_multiplex(v, "vless")?;
            let flow = validate_flow(s(v, "flow").unwrap_or(""))?;
            let encryption = VlessEncClient::from_config(s(v, "encryption").unwrap_or(""))?;
            validate_vision_transport(v, flow == FLOW_VISION, encryption.is_some())?;
            if let Some(ec) = s(v, "encryption_cipher") {
                if !ec.trim().is_empty() {
                    return Err(anyhow!(
                        "vless encryption_cipher '{ec}' is not a standard Xray VLESS encryption field"
                    ));
                }
            }
            if let Some(pe) = s(v, "packet_encoding") {
                if !pe.trim().is_empty() {
                    return Err(anyhow!(
                        "vless packet_encoding '{pe}' unsupported (XUDP/PacketAddr not implemented; omit packet_encoding for cmd=2 UDP)"
                    ));
                }
            }
            let uuid = parse_uuid(s(v, "uuid").ok_or_else(|| anyhow!("vless: missing uuid"))?)?;
            Ok(Some(Arc::new(VlessOutbound {
                tag: tag_of(v),
                cfg: v.clone(),
                server: server_addr(v)?,
                uuid,
                flow,
                encryption,
            })))
        }
        "trojan" => {
            validate_no_multiplex(v, "trojan")?;
            if let Some(fl) = s(v, "flow") {
                if !fl.trim().is_empty() {
                    return Err(anyhow!("trojan flow '{fl}' unsupported"));
                }
            }
            Ok(Some(Arc::new(TrojanOutbound {
                tag: tag_of(v),
                cfg: v.clone(),
                server: server_addr(v)?,
                password: s(v, "password")
                    .ok_or_else(|| anyhow!("trojan: missing password"))?
                    .to_string(),
            })))
        }
        "anytls" => Ok(Some(Arc::new(AnyTlsOutbound {
            tag: tag_of(v),
            cfg: v.clone(),
            server: server_addr(v)?,
            password: s(v, "password")
                .ok_or_else(|| anyhow!("anytls: missing password"))?
                .to_string(),
        }))),
        "naive" => Ok(Some(Arc::new(NaiveOutbound {
            tag: tag_of(v),
            cfg: v.clone(),
            server: server_addr(v)?,
            username: s(v, "username").unwrap_or("").to_string(),
            password: s(v, "password").unwrap_or("").to_string(),
        }))),
        _ => Ok(None),
    }
}

// ---------------- inbounds ----------------

fn listen_addr(v: &Value) -> Result<SocketAddr> {
    let listen = s(v, "listen").unwrap_or("0.0.0.0");
    let port = u(v, "listen_port")
        .ok_or_else(|| anyhow!("inbound {}: missing listen_port", kind_of(v)))?
        as u16;
    Ok(format!("{listen}:{port}").parse()?)
}

fn user_passwords(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = s(v, "password") {
        out.push(p.to_string());
    }
    for user in arr(v, "users") {
        if let Some(p) = s(user, "password") {
            out.push(p.to_string());
        }
    }
    out
}

#[derive(Clone)]
struct VlessUser {
    uuid: [u8; 16],
    flow: String,
}

fn vless_users(v: &Value) -> Result<Vec<VlessUser>> {
    let mut out = Vec::new();
    if let Some(x) = s(v, "uuid") {
        let flow = validate_flow(s(v, "flow").unwrap_or(""))?;
        out.push(VlessUser {
            uuid: parse_uuid(x)?,
            flow,
        });
    }
    for user in arr(v, "users") {
        let flow = validate_flow(s(user, "flow").unwrap_or(""))?;
        if let Some(x) = s(user, "uuid") {
            out.push(VlessUser {
                uuid: parse_uuid(x)?,
                flow,
            });
        }
    }
    Ok(out)
}

async fn handle_vless(
    mut stream: BoxStream,
    inbound_tag: &str,
    users: Vec<VlessUser>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let version = stream.read_u8().await?;
    if version != 0 {
        return Err(anyhow!("vless bad version {version}"));
    }
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    let matched_user = users
        .iter()
        .find(|u| u.uuid == uuid)
        .cloned()
        .ok_or_else(|| anyhow!("vless uuid not authorized"))?;
    let addon_len = stream.read_u8().await? as usize;
    let client_flow = if addon_len > 0 {
        let mut addons = vec![0u8; addon_len];
        stream.read_exact(&mut addons).await?;
        validate_flow(&decode_vless_addons(&addons)?)?
    } else {
        String::new()
    };
    let cmd = stream.read_u8().await?;
    if cmd != 1 && cmd != 2 {
        return Err(anyhow!("vless cmd {cmd} unsupported (TCP=1 / UDP=2 only)"));
    }
    let port = stream.read_u16().await?;
    let dest = with_port(read_addr_vless(&mut stream).await?, port);

    if cmd == 1 {
        let use_vision = if matched_user.flow == FLOW_VISION {
            if client_flow != FLOW_VISION {
                return Err(anyhow!(
                    "vless inbound: user requires flow '{FLOW_VISION}', client sent '{client_flow}'"
                ));
            }
            true
        } else if !client_flow.is_empty() {
            return Err(anyhow!(
                "vless inbound: client requested flow '{client_flow}' but user flow is empty"
            ));
        } else {
            false
        };
        let app_stream = if use_vision {
            // Coalesce 2-byte VLESS response header [0, 0] with first Vision padded write
            vision_bridge(stream, uuid, false, true)
        } else {
            stream.write_all(&[0u8, 0u8]).await?;
            stream.flush().await?;
            stream
        };
        crate::proto_ss::route_and_copy(&router, inbound_tag, &dest, app_stream).await
    } else {
        // UDP (cmd = 2): Vision requires XUDP (cmd = 3), reject rather than faking
        if matched_user.flow == FLOW_VISION || client_flow == FLOW_VISION {
            return Err(anyhow!(
                "vless inbound: UDP with flow '{FLOW_VISION}' requires XUDP (cmd=3), which is not implemented"
            ));
        }
        stream.write_all(&[0u8, 0u8]).await?;
        stream.flush().await?;
        handle_vless_udp(stream, inbound_tag, &dest, router).await
    }
}

async fn handle_vless_udp(
    stream: BoxStream,
    inbound_tag: &str,
    dest: &Addr,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let outbound = router.route(inbound_tag, dest).await?;
    let upstream_box = match outbound.dial_udp(dest).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(
                outbound = %outbound.tag(),
                dest = %dest,
                error = %e,
                "vless udp inbound: outbound does not support UDP or dial failed"
            );
            return Err(e);
        }
    };
    let upstream: Arc<dyn UdpSession> = Arc::from(upstream_box);
    let (mut r, mut w) = tokio::io::split(stream);
    let up_recv = upstream.clone();
    let down = tokio::spawn(async move {
        while let Ok((_from, data)) = up_recv.recv().await {
            if data.len() > u16::MAX as usize {
                tracing::warn!("vless udp inbound: dropping oversized reply {}B", data.len());
                continue;
            }
            if w.write_all(&(data.len() as u16).to_be_bytes()).await.is_err() {
                break;
            }
            if !data.is_empty() && w.write_all(&data).await.is_err() {
                break;
            }
            if w.flush().await.is_err() {
                break;
            }
        }
        let _ = w.shutdown().await;
    });

    loop {
        let len = match r.read_u16().await {
            Ok(l) => l as usize,
            Err(_) => break,
        };
        let mut buf = vec![0u8; len];
        if len > 0 && r.read_exact(&mut buf).await.is_err() {
            break;
        }
        if let Err(e) = upstream.send(dest, &buf).await {
            tracing::debug!("vless udp inbound upstream send failed: {e}");
            break;
        }
    }
    down.abort();
    Ok(())
}

async fn handle_trojan(
    mut stream: BoxStream,
    inbound_tag: &str,
    passwords: Vec<String>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let mut hash = vec![0u8; 56];
    stream.read_exact(&mut hash).await?;
    let hash = String::from_utf8(hash)?;
    if !passwords.iter().any(|p| trojan_hash(p) == hash) {
        return Err(anyhow!("trojan auth failed"));
    }
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(anyhow!("trojan: missing CRLF after password hash"));
    }
    let cmd = stream.read_u8().await?;
    let dest = read_socks_addr(&mut stream).await?;
    stream.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(anyhow!("trojan: missing CRLF after target address"));
    }
    match cmd {
        1 => crate::proto_ss::route_and_copy(&router, inbound_tag, &dest, stream).await,
        3 => handle_trojan_udp(stream, inbound_tag, router).await,
        other => Err(anyhow!("trojan cmd {other} unsupported (TCP=1 / UDP=3 only)")),
    }
}

async fn handle_trojan_udp(
    stream: BoxStream,
    inbound_tag: &str,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let (mut r, w) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(w));
    let mut sessions: HashMap<Addr, (Arc<dyn UdpSession>, tokio::task::JoinHandle<()>)> =
        HashMap::new();

    loop {
        let pkt_dest = match read_socks_addr(&mut r).await {
            Ok(a) => a,
            Err(_) => break,
        };
        let len = match r.read_u16().await {
            Ok(l) => l as usize,
            Err(_) => break,
        };
        let mut crlf = [0u8; 2];
        if r.read_exact(&mut crlf).await.is_err() || crlf != *b"\r\n" {
            break;
        }
        let mut payload = vec![0u8; len];
        if len > 0 && r.read_exact(&mut payload).await.is_err() {
            break;
        }

        let sess = if let Some((existing, _)) = sessions.get(&pkt_dest) {
            existing.clone()
        } else {
            let ob = match router.route(inbound_tag, &pkt_dest).await {
                Ok(o) => o,
                Err(e) => {
                    tracing::warn!(dest = %pkt_dest, error = %e, "trojan udp inbound: route failed");
                    continue;
                }
            };
            let sess_box = match ob.dial_udp(&pkt_dest).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(
                        outbound = %ob.tag(),
                        dest = %pkt_dest,
                        error = %e,
                        "trojan udp inbound: outbound does not support UDP or dial failed"
                    );
                    continue;
                }
            };
            let sess: Arc<dyn UdpSession> = Arc::from(sess_box);
            let sess_r = sess.clone();
            let writer_c = writer.clone();
            let handle = tokio::spawn(async move {
                while let Ok((from_addr, data)) = sess_r.recv().await {
                    if data.len() > u16::MAX as usize {
                        tracing::warn!(
                            "trojan udp inbound: dropping oversized reply {}B",
                            data.len()
                        );
                        continue;
                    }
                    let addr_bytes = from_addr.encode_socks();
                    let mut frame = Vec::with_capacity(addr_bytes.len() + 4 + data.len());
                    frame.extend_from_slice(&addr_bytes);
                    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&data);
                    let mut w = writer_c.lock().await;
                    if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                        break;
                    }
                }
            });
            sessions.insert(pkt_dest.clone(), (sess.clone(), handle));
            sess
        };

        if let Err(e) = sess.send(&pkt_dest, &payload).await {
            tracing::debug!(dest = %pkt_dest, error = %e, "trojan udp inbound send failed");
            if let Some((_, task)) = sessions.remove(&pkt_dest) {
                task.abort();
            }
        }
    }

    for (_, (_, t)) in sessions {
        t.abort();
    }
    Ok(())
}

async fn handle_anytls(
    mut stream: BoxStream,
    inbound_tag: &str,
    passwords: Vec<String>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let mut auth = [0u8; 32];
    stream.read_exact(&mut auth).await?;
    if !passwords
        .iter()
        .any(|p| Sha256::digest(p.as_bytes()).as_slice() == auth.as_slice())
    {
        return Err(anyhow!("anytls auth failed"));
    }
    let pad_len = stream.read_u16().await? as usize;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        stream.read_exact(&mut pad).await?;
    }
    // frames until first PSH carrying dest addr
    loop {
        let (cmd, _sid, payload) = anytls_read_frame(&mut stream)
            .await?
            .ok_or_else(|| anyhow!("anytls eof before SYN/PSH"))?;
        match cmd {
            ANYTLS_PSH => {
                let mut cur = std::io::Cursor::new(payload);
                let dest = crate::proto_ss::parse_socks_addr_bytes(&mut cur)?;
                let pos = cur.position() as usize;
                let rest = cur.into_inner()[pos..].to_vec();
                let bridged_stream = anytls_bridge(stream, Vec::new(), rest);
                return crate::proto_ss::route_and_copy(
                    &router,
                    inbound_tag,
                    &dest,
                    bridged_stream,
                )
                .await;
            }
            ANYTLS_SYN | ANYTLS_SETTINGS => continue,
            ANYTLS_HEARTBEAT_REQ => {
                anytls_write_frame(&mut stream, ANYTLS_HEARTBEAT_RESP, 0, &[]).await?;
            }
            _ => continue,
        }
    }
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    let kind = kind_of(&v);
    match kind.as_str() {
        "vless" | "trojan" | "anytls" => {}
        _ => return Ok(None),
    }
    // Validate inbound config eagerly at startup so bad flow/decryption/users fail fast
    let (vless_users_cfg, vless_dec_cfg) = if kind == "vless" {
        validate_no_multiplex(&v, "vless")?;
        let dec = VlessEncServer::from_config(s(&v, "decryption").unwrap_or(""))?;
        let users = vless_users(&v)?;
        if users.is_empty() {
            return Err(anyhow!("vless inbound: no users configured"));
        }
        let has_vision = users.iter().any(|u| u.flow == FLOW_VISION);
        validate_vision_transport(&v, has_vision, dec.is_some())?;
        (Some(users), dec)
    } else if kind == "trojan" {
        validate_no_multiplex(&v, "trojan")?;
        if let Some(fl) = s(&v, "flow") {
            if !fl.trim().is_empty() {
                return Err(anyhow!("trojan inbound flow '{fl}' unsupported"));
            }
        }
        for user in arr(&v, "users") {
            if let Some(fl) = s(user, "flow") {
                if !fl.trim().is_empty() {
                    return Err(anyhow!("trojan inbound user flow '{fl}' unsupported"));
                }
            }
        }
        if user_passwords(&v).is_empty() {
            return Err(anyhow!("trojan inbound: no users configured"));
        }
        (None, None)
    } else {
        if user_passwords(&v).is_empty() {
            return Err(anyhow!("anytls inbound: no users configured"));
        }
        (None, None)
    };

    let listener = TcpListener::bind(listen_addr(&v)?).await?;
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let v = v.clone();
        let router = router.clone();
        let kind = kind.clone();
        let vless_users_cfg = vless_users_cfg.clone();
        let vless_dec_cfg = vless_dec_cfg.clone();
        tokio::spawn(async move {
            let result: Result<()> = async {
                let mut stream = accept_wire(Box::pin(tcp) as BoxStream, &v).await?;
                match kind.as_str() {
                    "vless" => {
                        if let Some(ref dec) = vless_dec_cfg {
                            stream = dec.handshake(stream).await?;
                        }
                        handle_vless(stream, &tag_of(&v), vless_users_cfg.unwrap(), router).await
                    }
                    "trojan" => {
                        handle_trojan(stream, &tag_of(&v), user_passwords(&v), router).await
                    }
                    _ => handle_anytls(stream, &tag_of(&v), user_passwords(&v), router).await,
                }
            }
            .await;
            if let Err(e) = result {
                tracing::debug!("{kind} inbound conn ended: {e}");
            }
        });
    }
}

/// Handle one already-accepted stream as a vless/trojan/anytls inbound
/// connection (used for shadowtls inbound `detour` injection). Applies the
/// inbound's tls/transport (and optional VLESS decryption) wrapping first,
/// like serve_inbound does.
pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let kind = kind_of(v);
    match kind.as_str() {
        "vless" => {
            validate_no_multiplex(v, "vless")?;
            let dec = VlessEncServer::from_config(s(v, "decryption").unwrap_or(""))?;
            let users = vless_users(v)?;
            if users.is_empty() {
                return Err(anyhow!("vless inbound: no users configured"));
            }
            let has_vision = users.iter().any(|u| u.flow == FLOW_VISION);
            validate_vision_transport(v, has_vision, dec.is_some())?;
            let mut stream = accept_wire(stream, v).await?;
            if let Some(ref dec) = dec {
                stream = dec.handshake(stream).await?;
            }
            handle_vless(stream, &tag_of(v), users, router).await
        }
        "trojan" => {
            validate_no_multiplex(v, "trojan")?;
            if let Some(fl) = s(v, "flow") {
                if !fl.trim().is_empty() {
                    return Err(anyhow!("trojan inbound flow '{fl}' unsupported"));
                }
            }
            for user in arr(v, "users") {
                if let Some(fl) = s(user, "flow") {
                    if !fl.trim().is_empty() {
                        return Err(anyhow!("trojan inbound user flow '{fl}' unsupported"));
                    }
                }
            }
            let passwords = user_passwords(v);
            if passwords.is_empty() {
                return Err(anyhow!("trojan inbound: no users configured"));
            }
            let stream = accept_wire(stream, v).await?;
            handle_trojan(stream, &tag_of(v), passwords, router).await
        }
        "anytls" => {
            let passwords = user_passwords(v);
            if passwords.is_empty() {
                return Err(anyhow!("anytls inbound: no users configured"));
            }
            let stream = accept_wire(stream, v).await?;
            handle_anytls(stream, &tag_of(v), passwords, router).await
        }
        other => Err(anyhow!("handle_stream unsupported inbound type: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound_basic;
    use crate::route::Router;
    use serde_json::json;
    use std::time::Duration;

    struct MemUdpEchoSession {
        tx: tokio::sync::mpsc::UnboundedSender<(Addr, Vec<u8>)>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Addr, Vec<u8>)>>,
    }

    #[async_trait]
    impl UdpSession for MemUdpEchoSession {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            self.tx
                .send((dest.clone(), data.to_vec()))
                .map_err(|_| anyhow!("echo closed"))
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow!("echo eof"))
        }
    }

    struct MemUdpEchoOutbound;
    #[async_trait]
    impl Outbound for MemUdpEchoOutbound {
        fn tag(&self) -> &str {
            "udp-echo"
        }
        fn kind(&self) -> &str {
            "direct"
        }
        async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
            let addr = dest.resolve().await?;
            Ok(Box::pin(TcpStream::connect(addr).await?))
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(MemUdpEchoSession {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
    }

    struct TcpOnlyOutbound;
    #[async_trait]
    impl Outbound for TcpOnlyOutbound {
        fn tag(&self) -> &str {
            "tcp-only"
        }
        fn kind(&self) -> &str {
            "http"
        }
        async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
            Err(anyhow!("tcp-only test stub"))
        }
    }

    fn direct_router() -> Arc<Router> {
        let mut reg = Registry::default();
        let d = outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), d);
        Arc::new(Router::new(&json!({}), reg).unwrap())
    }

    fn udp_test_router() -> Arc<Router> {
        let mut reg = Registry::default();
        reg.order.push("udp-echo".into());
        reg.outbounds
            .insert("udp-echo".into(), Arc::new(MemUdpEchoOutbound));
        reg.order.push("tcp-only".into());
        reg.outbounds
            .insert("tcp-only".into(), Arc::new(TcpOnlyOutbound));
        let cfg = json!({
            "route": {
                "final": "udp-echo",
                "rules": [
                    { "port": 9999, "outbound": "tcp-only" }
                ]
            }
        });
        Arc::new(Router::new(&cfg, reg).unwrap())
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    async fn reserve_port() -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ln.local_addr().unwrap().port()
    }

    #[test]
    fn vless_addons_protobuf_roundtrip_and_malicious_varint_no_panic() {
        let enc = encode_vless_addons(FLOW_VISION);
        assert_eq!(enc[0], 0x0A);
        assert_eq!(enc[1], FLOW_VISION.len() as u8);
        assert_eq!(decode_vless_addons(&enc).unwrap(), FLOW_VISION);
        assert_eq!(decode_vless_addons(&[]).unwrap(), "");
        // Unknown field 2 (seed bytes) should be skipped cleanly
        let mut with_seed = enc.clone();
        with_seed.extend_from_slice(&[0x12, 0x04, 1, 2, 3, 4]);
        assert_eq!(decode_vless_addons(&with_seed).unwrap(), FLOW_VISION);

        // Malicious varint length = u64::MAX (0xFF * 9 + 0x01) must error cleanly without panic
        let malicious_max_len = [
            0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x41,
        ];
        assert!(decode_vless_addons(&malicious_max_len).is_err());

        // Malicious varint overflow (shift=63 with value > 1)
        let malicious_overflow = [
            0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02,
        ];
        assert!(decode_vless_addons(&malicious_overflow).is_err());
    }

    #[test]
    fn vision_padder_unpadder_split_coalesced_end_cmd_and_reject_direct() {
        let uuid = parse_uuid("11111111-2222-3333-4444-555555555555").unwrap();
        let mut padder = VisionPadder::new(uuid);

        // Simulated inner TLS handshake -> stays in padding mode (cmd=0x00)
        let ch = [0x16u8, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
        let w1 = padder.pad(&ch);
        assert_eq!(&w1[..16], &uuid);
        assert_eq!(w1[16], VISION_CMD_CONTINUE);
        assert!(!padder.is_padding_ended());

        // Simulated inner TLS Application Data (0x17 0x03 0x03) -> ends padding with
        // CommandPaddingEnd (0x01), NEVER CommandPaddingDirect (0x02) since outer TLS stays active
        let app1 = [0x17u8, 0x03, 0x03, 0x00, 0x04, b'a', b'b', b'c', b'd'];
        let w2 = padder.pad(&app1);
        assert_eq!(w2[0], VISION_CMD_END);
        assert!(padder.is_padding_ended());

        // Subsequent data is emitted unpadded with zero Vision header
        let unpadded_tail = b"raw-unpadded-over-outer-tls";
        let w3 = padder.pad(unpadded_tail);
        assert_eq!(w3, unpadded_tail);

        // Coalesce all three into one buffer and test BOTH single-read coalesced AND 1-byte split
        let mut all_wire = Vec::new();
        all_wire.extend_from_slice(&w1);
        all_wire.extend_from_slice(&w2);
        all_wire.extend_from_slice(&w3);

        let mut expected = Vec::new();
        expected.extend_from_slice(&ch);
        expected.extend_from_slice(&app1);
        expected.extend_from_slice(unpadded_tail);

        // 1) Coalesced single feed
        let mut unpad_coalesced = VisionUnpadder::new(uuid);
        let out_coalesced = unpad_coalesced.feed(&all_wire).unwrap();
        assert_eq!(out_coalesced, expected);
        assert!(unpad_coalesced.is_unpadded());

        // 2) Extreme split: 1 byte at a time across UUID, header, content, padding, and unpadded tail
        let mut unpad_split = VisionUnpadder::new(uuid);
        let mut out_split = Vec::new();
        for b in &all_wire {
            out_split.extend_from_slice(&unpad_split.feed(&[*b]).unwrap());
        }
        assert_eq!(out_split, expected);
        assert!(unpad_split.is_unpadded());

        // 3) Wrong UUID rejected
        let wrong_uuid = [0xFFu8; 16];
        let mut unpad_bad = VisionUnpadder::new(wrong_uuid);
        assert!(unpad_bad.feed(&all_wire).is_err());

        // 4) Incoming CommandPaddingDirect (0x02) MUST return explicit unsupported error
        let mut direct_frame = Vec::new();
        direct_frame.extend_from_slice(&uuid);
        direct_frame.push(VISION_CMD_DIRECT);
        direct_frame.extend_from_slice(&4u16.to_be_bytes());
        direct_frame.extend_from_slice(&0u16.to_be_bytes());
        direct_frame.extend_from_slice(b"test");
        let mut unpad_direct = VisionUnpadder::new(uuid);
        let err = unpad_direct.feed(&direct_frame).unwrap_err();
        assert!(
            err.to_string().contains("CommandPaddingDirect"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_vless_blake3_multi_chunk_and_derive_key() {
        // 1) Empty input official BLAKE3 vector
        assert_eq!(
            hex::encode(vless_blake3_sum256(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        // 2) Single-chunk derive_key matches official vector and proto_ss::blake3_derive_key
        let ctx = b"BLAKE3 2019-12-27 16:29:52 test vectors context";
        let dk_empty = vless_blake3_derive_key(ctx, b"");
        assert_eq!(
            dk_empty,
            crate::proto_ss::blake3_derive_key(ctx, b"")
        );
        let dk_ss = vless_blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32]);
        assert_eq!(
            dk_ss,
            crate::proto_ss::blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32])
        );
        // 3) Exact multi-chunk BLAKE3 reference vectors (verified against blake3 1.8.9)
        let make_vec = |n: usize| -> Vec<u8> { (0..n).map(|i| (i % 251) as u8).collect() };
        for (len, expected_hex) in [
            (1usize, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
            (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
            (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
            (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
            (1184, "5809210169e4ac6cd23cb2f8dcae689976c78a11a3ddcdba7fffcaaefb59db87"),
            (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
            (2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"),
            (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"),
            (3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"),
            (5121, "628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff"),
            (16645, "936dbf10fdc20844a98bf787dbd3a55555944c12b8d0a2c99c238284de44a1b5"),
        ] {
            assert_eq!(
                hex::encode(vless_blake3_sum256(&make_vec(len))),
                expected_hex,
                "blake3_sum256 mismatch at len={len}"
            );
        }
        // Multi-chunk derive_key (1216B context, 96B unitedKey material) verified against blake3 1.8.9
        let ctx_long: Vec<u8> = (0..1216).map(|i| b'a' + (i % 26) as u8).collect();
        let mat96: Vec<u8> = (0..96).map(|i| (i * 7) as u8).collect();
        assert_eq!(
            hex::encode(vless_blake3_derive_key(&ctx_long, &mat96)),
            "2fcb738d8602c7393b5e2f41068c69ef30362fbd035287cb5208d45376adc0c8"
        );
        // 4) Raw non-UTF-8 byte context > 1024B (as used for client 1216B PFS pub & rekey records)
        let mut raw_ctx = vec![0xFFu8; 16645];
        for (i, b) in raw_ctx.iter_mut().enumerate() {
            *b = ((i * 73 + 0x80) & 0xFF) as u8;
        }
        let k1 = vless_blake3_derive_key(&raw_ctx, &[0xAB; 96]);
        let mut raw_ctx_mod = raw_ctx.clone();
        raw_ctx_mod[16644] ^= 0x01;
        let k2 = vless_blake3_derive_key(&raw_ctx_mod, &[0xAB; 96]);
        assert_ne!(k1, k2);
    }

    fn gen_x25519_enc_pair(mode: &str, srv_sec: &str, cli_rtt: &str, pad: &str) -> (String, String) {
        let mut sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        let pk = x25519(sk, X25519_BASEPOINT_BYTES);
        let pad_part = if pad.is_empty() {
            String::new()
        } else {
            format!("{pad}.")
        };
        let dec = format!(
            "mlkem768x25519plus.{mode}.{srv_sec}.{pad_part}{}",
            URL_SAFE_NO_PAD.encode(sk)
        );
        let enc = format!(
            "mlkem768x25519plus.{mode}.{cli_rtt}.{pad_part}{}",
            URL_SAFE_NO_PAD.encode(pk)
        );
        (dec, enc)
    }

    fn gen_mlkem_enc_pair(mode: &str, srv_sec: &str, cli_rtt: &str, pad: &str) -> (String, String) {
        let mut seed = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(seed));
        let ek = dk.encapsulation_key().to_bytes();
        let pad_part = if pad.is_empty() {
            String::new()
        } else {
            format!("{pad}.")
        };
        let dec = format!(
            "mlkem768x25519plus.{mode}.{srv_sec}.{pad_part}{}",
            URL_SAFE_NO_PAD.encode(seed)
        );
        let enc = format!(
            "mlkem768x25519plus.{mode}.{cli_rtt}.{pad_part}{}",
            URL_SAFE_NO_PAD.encode(ek.as_slice())
        );
        (dec, enc)
    }

    #[tokio::test]
    async fn vless_encryption_keygen_xray_format_and_config_validation() {
        let uuid = "11111111-2222-3333-4444-555555555555";

        // 1) generate_vless_mlkem_keypair produces valid Xray vlessenc pure ML-KEM-768 format
        //    and is directly accepted by our parser + build_outbound!
        for mode in ["native", "xorpub", "random"] {
            let (dec, enc) = generate_vless_mlkem_keypair(mode).unwrap();
            let dec_parts: Vec<&str> = dec.split('.').collect();
            let enc_parts: Vec<&str> = enc.split('.').collect();
            assert_eq!(dec_parts.len(), 4);
            assert_eq!(enc_parts.len(), 4);
            assert_eq!(dec_parts[0], "mlkem768x25519plus");
            assert_eq!(dec_parts[1], mode);
            assert_eq!(dec_parts[2], "600s");
            assert_eq!(enc_parts[0], "mlkem768x25519plus");
            assert_eq!(enc_parts[1], mode);
            assert_eq!(enc_parts[2], "1rtt");

            let seed_raw = URL_SAFE_NO_PAD.decode(dec_parts[3]).unwrap();
            let ek_raw = URL_SAFE_NO_PAD.decode(enc_parts[3]).unwrap();
            assert_eq!(seed_raw.len(), 64);
            assert_eq!(ek_raw.len(), 1184);

            // Verify parser accepts both dec and enc
            assert!(VlessEncServer::from_config(&dec).unwrap().is_some());
            assert!(VlessEncClient::from_config(&enc).unwrap().is_some());

            // build_outbound accepts enc (including with Vision and NO TLS!)
            assert!(build_outbound(&json!({
                "type": "vless",
                "tag": "v-enc",
                "server": "127.0.0.1",
                "server_port": 443,
                "uuid": uuid,
                "encryption": enc
            }))
            .is_ok());
            assert!(build_outbound(&json!({
                "type": "vless",
                "tag": "v-enc-vision",
                "server": "127.0.0.1",
                "server_port": 443,
                "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "encryption": enc
            }))
            .is_ok());
        }
        assert!(generate_vless_mlkem_keypair("invalid").is_err());

        // 2) Invalid encryption/decryption strings rejected
        let (_, good_enc) = gen_x25519_enc_pair("native", "600s", "1rtt", "");
        let good_key = good_enc.split('.').last().unwrap();
        for bad_enc in [
            "unknown-proto",
            "mlkem768x25519plus.badmode.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &format!("mlkem768x25519plus.native.2rtt.{good_key}"),
            &format!("mlkem768x25519plus.native.600s.{good_key}"), // server syntax on client
            "mlkem768x25519plus.native.1rtt.shortkey",
            &format!("mlkem768x25519plus.native.1rtt.99-35-100.{good_key}"), // first prob < 100
            &format!("mlkem768x25519plus.native.1rtt.100-34-100.{good_key}"), // first min < 35
            &format!("mlkem768x25519plus.native.1rtt.100-35-34.{good_key}"),  // first max < 35
            &format!("mlkem768x25519plus.native.1rtt.100-35-65554.{good_key}"), // total > 65553
            &format!("mlkem768x25519plus.native.1rtt.100-35.{good_key}"),       // missing triplet field
        ] {
            assert!(
                VlessEncClient::from_config(bad_enc).is_err(),
                "expected error for client config: {bad_enc}"
            );
        }
        // Valid server seconds formats: 0s, 600s, 100-600s
        let (dec_range, _) = gen_x25519_enc_pair("native", "100-600s", "0rtt", "100-35-35");
        assert!(VlessEncServer::from_config(&dec_range).unwrap().is_some());
        let (dec_zero, _) = gen_x25519_enc_pair("native", "0s", "1rtt", "");
        assert!(VlessEncServer::from_config(&dec_zero).unwrap().is_some());
        assert!(VlessEncServer::from_config(&format!(
            "mlkem768x25519plus.native.-5s.{good_key}"
        ))
        .is_err());

        // 3) Vision requires (TLS OR encryption) + raw TCP
        // Missing BOTH TLS and encryption -> error
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-notls",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "flow": "xtls-rprx-vision"
        }))
        .is_err());
        // Non-TCP transport with Vision + TLS -> error
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-ws",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "tls": {"enabled": true},
            "transport": {"type": "ws", "path": "/"}
        }))
        .is_err());
        // Non-TCP transport with Vision + encryption -> error
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-ws-enc",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "encryption": good_enc,
            "transport": {"type": "ws", "path": "/"}
        }))
        .is_err());
        // Inbound missing BOTH TLS and decryption with Vision -> error
        let port = reserve_port().await;
        assert!(serve_inbound(
            json!({
                "type": "vless",
                "tag": "v-in-notls",
                "listen": "127.0.0.1",
                "listen_port": port,
                "users": [{"uuid": uuid, "flow": "xtls-rprx-vision"}]
            }),
            direct_router()
        )
        .await
        .is_err());
        // Inbound empty users rejected
        assert!(serve_inbound(
            json!({
                "type": "vless",
                "tag": "v-in-empty",
                "listen": "127.0.0.1",
                "listen_port": port
            }),
            direct_router()
        )
        .await
        .is_err());

        // 4) Unknown flow, packet_encoding, multiplex, encryption_cipher, Trojan flow rejected
        assert!(validate_flow("xtls-rprx-direct").is_err());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-badfield",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "encryption_cipher": "aes-256-gcm"
        }))
        .is_err());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-xudp",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "packet_encoding": "xudp"
        }))
        .is_err());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-mux",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "multiplex": {"enabled": true}
        }))
        .is_err());
        assert!(build_outbound(&json!({
            "type": "trojan",
            "tag": "t-flow",
            "server": "127.0.0.1",
            "server_port": 443,
            "password": "pw",
            "flow": "xtls-rprx-vision"
        }))
        .is_err());
    }

    async fn run_vless_enc_tcp_case(dec: String, enc: String, label: &str) {
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let uuid = "55555555-6666-7777-8888-999999999999";
        let router = direct_router();

        let in_cfg = json!({
            "type": "vless",
            "tag": format!("vless-enc-in-{label}"),
            "listen": "127.0.0.1",
            "listen_port": port,
            "decryption": dec,
            "users": [{"uuid": uuid}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let ob = build_outbound(&json!({
            "type": "vless",
            "tag": format!("vless-enc-out-{label}"),
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "encryption": enc
        }))
        .unwrap()
        .unwrap();

        let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
        let small = format!("hello-{label}");
        stream.write_all(small.as_bytes()).await.unwrap();
        let mut got = vec![0u8; small.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, small.as_bytes(), "small echo failed for {label}");

        // Multi-record transfer (> 8192B chunk boundary)
        let big: Vec<u8> = (0..25000u32).map(|i| ((i * 29 + 7) % 256) as u8).collect();
        stream.write_all(&big).await.unwrap();
        let mut got_big = vec![0u8; big.len()];
        stream.read_exact(&mut got_big).await.unwrap();
        assert_eq!(got_big, big, "big echo failed for {label}");

        srv.abort();
    }

    #[tokio::test]
    async fn test_vless_enc_loopback_matrix_1rtt() {
        for mode in ["native", "xorpub", "random"] {
            // Fast custom padding to avoid long sleeps in matrix test
            let (dec_x, enc_x) = gen_x25519_enc_pair(mode, "600s", "1rtt", "100-40-60");
            run_vless_enc_tcp_case(dec_x, enc_x, &format!("x25519-{mode}-1rtt")).await;

            let (dec_m, enc_m) = gen_mlkem_enc_pair(mode, "600s", "1rtt", "100-40-60");
            run_vless_enc_tcp_case(dec_m, enc_m, &format!("mlkem-{mode}-1rtt")).await;
        }
        // Also verify default padding (no custom padding segments) with generate_vless_mlkem_keypair
        let (dec_def, enc_def) = generate_vless_mlkem_keypair("random").unwrap();
        run_vless_enc_tcp_case(dec_def, enc_def, "keygen-default-pad").await;
    }

    #[tokio::test]
    async fn test_vless_enc_loopback_0rtt_ticket_reuse_and_expiry_recovery() {
        let echo = spawn_tcp_echo().await;
        let uuid = "66666666-7777-8888-9999-aaaaaaaaaaaa";

        for (mode, use_mlkem) in [("native", false), ("random", true)] {
            let (dec, enc) = if use_mlkem {
                gen_mlkem_enc_pair(mode, "600s", "0rtt", "100-40-50")
            } else {
                gen_x25519_enc_pair(mode, "600s", "0rtt", "100-40-50")
            };
            let port = reserve_port().await;
            let router = direct_router();
            let in_cfg = json!({
                "type": "vless",
                "tag": "vless-0rtt-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "decryption": dec,
                "users": [{"uuid": uuid}]
            });
            let srv = tokio::spawn(async move {
                let _ = serve_inbound(in_cfg, router).await;
            });
            tokio::time::sleep(Duration::from_millis(50)).await;

            let ob = build_outbound(&json!({
                "type": "vless",
                "tag": "vless-0rtt-out",
                "server": "127.0.0.1",
                "server_port": port,
                "uuid": uuid,
                "encryption": enc
            }))
            .unwrap()
            .unwrap();

            // Connection 1: 1-RTT, obtains and caches ticket
            {
                let mut s1 = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
                s1.write_all(b"conn1-1rtt").await.unwrap();
                let mut r1 = [0u8; 10];
                s1.read_exact(&mut r1).await.unwrap();
                assert_eq!(&r1, b"conn1-1rtt");
            }

            // Connection 2 & 3: 0-RTT reusing cached ticket
            for msg in [b"conn2-0rtt-reuse" as &[u8], b"conn3-0rtt-again"] {
                let mut s = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
                s.write_all(msg).await.unwrap();
                let mut r = vec![0u8; msg.len()];
                s.read_exact(&mut r).await.unwrap();
                assert_eq!(r, msg);
            }

            // Verify server restart (lost tickets) triggers 0-RTT noise -> client invalidates cache -> next conn recovers via 1-RTT
            srv.abort();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let router2 = direct_router();
            let in_cfg2 = json!({
                "type": "vless",
                "tag": "vless-0rtt-in-restarted",
                "listen": "127.0.0.1",
                "listen_port": port,
                "decryption": dec,
                "users": [{"uuid": uuid}]
            });
            let srv2 = tokio::spawn(async move {
                let _ = serve_inbound(in_cfg2, router2).await;
            });
            tokio::time::sleep(Duration::from_millis(50)).await;

            // Stale 0-RTT connection fails on read & clears cached ticket
            {
                let mut s_stale = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
                let _ = s_stale.write_all(b"stale-0rtt").await;
                let mut r_stale = [0u8; 10];
                assert!(
                    tokio::time::timeout(Duration::from_secs(2), s_stale.read_exact(&mut r_stale))
                        .await
                        .unwrap()
                        .is_err(),
                    "stale 0-RTT ticket must be rejected after server restart"
                );
            }

            // Next connection automatically performs fresh 1-RTT and succeeds
            {
                let mut s_rec = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
                s_rec.write_all(b"recovered-1rtt").await.unwrap();
                let mut r_rec = [0u8; 14];
                s_rec.read_exact(&mut r_rec).await.unwrap();
                assert_eq!(&r_rec, b"recovered-1rtt");
            }

            srv2.abort();
        }
    }

    #[tokio::test]
    async fn test_vless_enc_custom_padding_and_multi_key_nfs_relay() {
        // 1) Custom multi-segment padding with gaps
        let (dec_pad, enc_pad) = gen_x25519_enc_pair(
            "xorpub",
            "300-600s",
            "1rtt",
            "100-35-55.100-2-5.100-15-35.50-1-3.100-10-20",
        );
        run_vless_enc_tcp_case(dec_pad, enc_pad, "custom-padding-dsl").await;

        // 2) Multi-key NFS relay chain: X25519 -> ML-KEM-768 in random mode
        let mut sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk);
        let pk = x25519(sk, X25519_BASEPOINT_BYTES);
        let mut seed = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(seed));
        let ek = dk.encapsulation_key().to_bytes();

        let dec_chain = format!(
            "mlkem768x25519plus.random.600s.100-35-45.{}.{}",
            URL_SAFE_NO_PAD.encode(sk),
            URL_SAFE_NO_PAD.encode(seed)
        );
        let enc_chain = format!(
            "mlkem768x25519plus.random.1rtt.100-35-45.{}.{}",
            URL_SAFE_NO_PAD.encode(pk),
            URL_SAFE_NO_PAD.encode(ek.as_slice())
        );
        run_vless_enc_tcp_case(dec_chain, enc_chain, "multi-key-x25519-mlkem").await;

        // 3) Reverse order chain: ML-KEM-768 -> X25519 in xorpub mode
        let dec_chain2 = format!(
            "mlkem768x25519plus.xorpub.600s.100-35-45.{}.{}",
            URL_SAFE_NO_PAD.encode(seed),
            URL_SAFE_NO_PAD.encode(sk)
        );
        let enc_chain2 = format!(
            "mlkem768x25519plus.xorpub.1rtt.100-35-45.{}.{}",
            URL_SAFE_NO_PAD.encode(ek.as_slice()),
            URL_SAFE_NO_PAD.encode(pk)
        );
        run_vless_enc_tcp_case(dec_chain2, enc_chain2, "multi-key-mlkem-x25519").await;
    }

    #[tokio::test]
    async fn test_vless_enc_chacha20_probe_and_nonce_wrap_rekey() {
        // Test BOTH AES-256-GCM (use_aes=true) and ChaCha20-Poly1305 (use_aes=false)
        // against VlessEncServer's cipher auto-probing, AND verify nonce-wrap rekeying!
        for (use_aes, mode) in [(true, "native"), (false, "random")] {
            let (dec, enc) = gen_x25519_enc_pair(mode, "600s", "1rtt", "100-35-45");
            let server = VlessEncServer::from_config(&dec).unwrap().unwrap();
            let client = VlessEncClient::from_config(&enc).unwrap().unwrap();

            let (c_raw, s_raw) = tokio::io::duplex(65536);
            let s_task = tokio::spawn(async move {
                server.handshake(Box::pin(s_raw) as BoxStream).await.unwrap()
            });
            let mut c_stream = client
                .handshake_with_cipher(Box::pin(c_raw) as BoxStream, use_aes)
                .await
                .unwrap();
            let mut s_stream = s_task.await.unwrap();

            // Regular message exchange
            c_stream.write_all(b"cipher-probe-c2s").await.unwrap();
            c_stream.flush().await.unwrap();
            let mut buf = [0u8; 16];
            s_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"cipher-probe-c2s");

            s_stream.write_all(b"cipher-probe-s2c").await.unwrap();
            s_stream.flush().await.unwrap();
            c_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"cipher-probe-s2c");
        }

        // Direct VlessEncStream nonce-wrap rekey test (nonce = MaxNonce -> [0;12] -> rekey -> 1)
        for xor_mode in [0u32, 2u32] {
            let united_key = vec![0x42u8; 96];
            let iv = [0x11u8; 16];
            let ticket = [0x22u8; 16];
            let mut c_aead = VlessAead::new(b"client-ctx", &united_key, true);
            let mut s_peer_aead = VlessAead::new(b"client-ctx", &united_key, true);
            // Fast-forward both sides to MaxNonce so the very next record triggers wrap + rekey!
            c_aead.nonce = VLESS_ENC_MAX_NONCE;
            s_peer_aead.nonce = VLESS_ENC_MAX_NONCE;

            let c_peer_aead = VlessAead::new(b"server-ctx", &united_key, true);
            let s_aead = VlessAead::new(b"server-ctx", &united_key, true);

            let (c_raw, s_raw) = tokio::io::duplex(65536);
            let mut c_enc = VlessEncStream::new_server(
                Box::pin(c_raw),
                united_key.clone(),
                true,
                xor_mode,
                None,
                c_aead,
                c_peer_aead,
                if xor_mode == 2 {
                    Some(vless_new_ctr(&united_key, &iv))
                } else {
                    None
                },
                if xor_mode == 2 {
                    Some(vless_new_ctr(&united_key, &ticket))
                } else {
                    None
                },
            );
            let mut s_enc = VlessEncStream::new_server(
                Box::pin(s_raw),
                united_key.clone(),
                true,
                xor_mode,
                None,
                s_aead,
                s_peer_aead,
                if xor_mode == 2 {
                    Some(vless_new_ctr(&united_key, &ticket))
                } else {
                    None
                },
                if xor_mode == 2 {
                    Some(vless_new_ctr(&united_key, &iv))
                } else {
                    None
                },
            );

            // Message 1 uses wrapped nonce [0; 12] and triggers rekey on BOTH writer & reader
            c_enc.write_all(b"wrap-trigger-msg").await.unwrap();
            c_enc.flush().await.unwrap();
            // Message 2 uses the NEW rekeyed AEAD with nonce = 1
            c_enc.write_all(b"post-rekey-msg!!").await.unwrap();
            c_enc.flush().await.unwrap();

            let mut r1 = [0u8; 16];
            s_enc.read_exact(&mut r1).await.unwrap();
            assert_eq!(&r1, b"wrap-trigger-msg");
            let mut r2 = [0u8; 16];
            s_enc.read_exact(&mut r2).await.unwrap();
            assert_eq!(&r2, b"post-rekey-msg!!");
        }
    }

    #[tokio::test]
    async fn test_vless_enc_vision_without_tls_loopback() {
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let uuid = "77777777-8888-9999-aaaa-bbbbbbbbbbbb";
        let (dec, enc) = gen_mlkem_enc_pair("random", "600s", "1rtt", "100-40-60");
        let router = direct_router();

        // NO outer TLS — VLESS encryption replaces TLS for Vision!
        let in_cfg = json!({
            "type": "vless",
            "tag": "vless-enc-vision-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "decryption": dec,
            "users": [{"uuid": uuid, "flow": "xtls-rprx-vision"}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let ob = build_outbound(&json!({
            "type": "vless",
            "tag": "vless-enc-vision-out",
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "encryption": enc
        }))
        .unwrap()
        .unwrap();

        // Vision UDP still rejected (XUDP not implemented)
        assert!(ob
            .dial_udp(&Addr::Socket("127.0.0.1:53".parse().unwrap()))
            .await
            .is_err());

        let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();

        // Inner TLS handshake + AppData triggering Vision CommandPaddingEnd (0x01)
        let inner_ch = [0x16u8, 0x03, 0x01, 0x00, 0x06, 1, 2, 3, 4, 5, 6];
        stream.write_all(&inner_ch).await.unwrap();
        let mut got1 = vec![0u8; inner_ch.len()];
        stream.read_exact(&mut got1).await.unwrap();
        assert_eq!(got1, inner_ch);

        let inner_app = [0x17u8, 0x03, 0x03, 0x00, 0x05, 9, 8, 7, 6, 5];
        stream.write_all(&inner_app).await.unwrap();
        let mut got2 = vec![0u8; inner_app.len()];
        stream.read_exact(&mut got2).await.unwrap();
        assert_eq!(got2, inner_app);

        // Bulk transfer after Vision padding ends, still encrypted by VLESS encryption
        let big: Vec<u8> = (0..32768u32).map(|i| ((i * 37) % 256) as u8).collect();
        stream.write_all(&big).await.unwrap();
        let mut got_big = vec![0u8; big.len()];
        stream.read_exact(&mut got_big).await.unwrap();
        assert_eq!(got_big, big);

        srv.abort();
    }

    #[tokio::test]
    async fn test_vless_enc_udp_cmd2_loopback() {
        let port = reserve_port().await;
        let uuid = "88888888-9999-aaaa-bbbb-cccccccccccc";
        let (dec, enc) = gen_x25519_enc_pair("random", "600s", "0rtt", "100-40-50");
        let router = udp_test_router();

        let in_cfg = json!({
            "type": "vless",
            "tag": "vless-enc-udp-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "decryption": dec,
            "users": [{"uuid": uuid}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let ob = build_outbound(&json!({
            "type": "vless",
            "tag": "vless-enc-udp-out",
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "encryption": enc
        }))
        .unwrap()
        .unwrap();

        let dest = Addr::Socket("127.0.0.1:5353".parse().unwrap());
        // Session 1 (1-RTT) and Session 2 (0-RTT ticket reuse)
        for sess_idx in 0..2 {
            let sess = ob.dial_udp(&dest).await.unwrap();
            let packets: Vec<Vec<u8>> = vec![
                format!("enc-udp-s{sess_idx}-p1").into_bytes(),
                (0..18000u32).map(|i| ((i + sess_idx * 7) % 251) as u8).collect(),
            ];
            for p in &packets {
                sess.send(&dest, p).await.unwrap();
            }
            for expected in &packets {
                let (from, got) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(from, dest);
                assert_eq!(got, *expected);
            }
        }

        srv.abort();
    }

    #[tokio::test]
    async fn test_vless_enc_wrong_key_and_tampered_ciphertext_rejected() {
        let echo = spawn_tcp_echo().await;
        let uuid = "99999999-aaaa-bbbb-cccc-dddddddddddd";

        // 1) Wrong key rejected (X25519 and ML-KEM-768)
        for use_mlkem in [false, true] {
            let (dec_srv, _) = if use_mlkem {
                gen_mlkem_enc_pair("xorpub", "600s", "1rtt", "100-40-50")
            } else {
                gen_x25519_enc_pair("xorpub", "600s", "1rtt", "100-40-50")
            };
            let (_, enc_wrong) = if use_mlkem {
                gen_mlkem_enc_pair("xorpub", "600s", "1rtt", "100-40-50")
            } else {
                gen_x25519_enc_pair("xorpub", "600s", "1rtt", "100-40-50")
            };
            let port = reserve_port().await;
            let router = direct_router();
            let in_cfg = json!({
                "type": "vless",
                "tag": "vless-wrongkey-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "decryption": dec_srv,
                "users": [{"uuid": uuid}]
            });
            let srv = tokio::spawn(async move {
                let _ = serve_inbound(in_cfg, router).await;
            });
            tokio::time::sleep(Duration::from_millis(50)).await;

            let ob = build_outbound(&json!({
                "type": "vless",
                "tag": "vless-wrongkey-out",
                "server": "127.0.0.1",
                "server_port": port,
                "uuid": uuid,
                "encryption": enc_wrong
            }))
            .unwrap()
            .unwrap();

            let res = tokio::time::timeout(Duration::from_secs(2), ob.dial_tcp(&Addr::Socket(echo)))
                .await
                .unwrap();
            assert!(res.is_err(), "wrong key handshake must fail (mlkem={use_mlkem})");
            srv.abort();
        }

        // 2) Tampered record ciphertext via MITM TCP proxy rejected (no corrupted plaintext delivered)
        let (dec, enc) = gen_x25519_enc_pair("random", "600s", "1rtt", "100-40-40");
        let real_port = reserve_port().await;
        let router = direct_router();
        let in_cfg = json!({
            "type": "vless",
            "tag": "vless-tamper-in",
            "listen": "127.0.0.1",
            "listen_port": real_port,
            "decryption": dec,
            "users": [{"uuid": uuid}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Spawn MITM proxy that forwards handshake untouched, then flips a byte after byte 2000 on s2c
        let mitm_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mitm_port = mitm_ln.local_addr().unwrap().port();
        let mitm = tokio::spawn(async move {
            let (client_tcp, _) = mitm_ln.accept().await.unwrap();
            let server_tcp = TcpStream::connect(format!("127.0.0.1:{real_port}"))
                .await
                .unwrap();
            let (mut cr, mut cw) = tokio::io::split(client_tcp);
            let (mut sr, mut sw) = tokio::io::split(server_tcp);
            let c2s = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut cr, &mut sw).await;
            });
            let mut total_s2c = 0usize;
            let mut flipped = false;
            let mut buf = [0u8; 4096];
            loop {
                match sr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        // ServerHello is 1136 + 32 + 40 = 1208B; flip inside first data record (>1220B)
                        let start = total_s2c;
                        total_s2c += n;
                        if !flipped && total_s2c > 1225 {
                            let idx = 1225usize.saturating_sub(start);
                            if idx < n {
                                buf[idx] ^= 0xFF;
                                flipped = true;
                            }
                        }
                        if cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            c2s.abort();
        });

        let ob = build_outbound(&json!({
            "type": "vless",
            "tag": "vless-tamper-out",
            "server": "127.0.0.1",
            "server_port": mitm_port,
            "uuid": uuid,
            "encryption": enc
        }))
        .unwrap()
        .unwrap();

        let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
        stream.write_all(b"tamper-detection-payload-1234567890").await.unwrap();
        let mut got = [0u8; 35];
        let read_res =
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut got))
                .await
                .unwrap();
        assert!(
            read_res.is_err(),
            "tampered record ciphertext must be rejected, got: {got:?}"
        );

        mitm.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn test_vless_vision_loopback_tls_and_udp_rejected() {
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let uuid = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
        let router = direct_router();

        let in_cfg = json!({
            "type": "vless",
            "tag": "vless-vision-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": [{"uuid": uuid, "flow": "xtls-rprx-vision"}],
            "tls": {"enabled": true, "server_name": "localhost"}
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let ob = build_outbound(&json!({
            "type": "vless",
            "tag": "vless-vision-out",
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();

        // 0) Vision outbound dial_udp MUST explicitly error (XUDP not implemented)
        let udp_err = ob
            .dial_udp(&Addr::Socket("127.0.0.1:53".parse().unwrap()))
            .await
            .err()
            .expect("vision dial_udp must error");
        assert!(
            udp_err.to_string().contains("XUDP"),
            "unexpected error: {udp_err}"
        );

        let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();

        // 1) Simulated inner TLS handshake + TLS AppData triggering CommandPaddingEnd (0x01)
        let inner_ch = [0x16u8, 0x03, 0x01, 0x00, 0x06, 10, 20, 30, 40, 50, 60];
        stream.write_all(&inner_ch).await.unwrap();
        let mut got = vec![0u8; inner_ch.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, inner_ch);

        let inner_app = [0x17u8, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
        stream.write_all(&inner_app).await.unwrap();
        let mut got2 = vec![0u8; inner_app.len()];
        stream.read_exact(&mut got2).await.unwrap();
        assert_eq!(got2, inner_app);

        // 2) Large payload (64 KiB) after padding end
        let big: Vec<u8> = (0..65536u32).map(|i| ((i * 31) % 256) as u8).collect();
        stream.write_all(&big).await.unwrap();
        let mut got_big = vec![0u8; big.len()];
        stream.read_exact(&mut got_big).await.unwrap();
        assert_eq!(got_big, big);

        // 3) Packet-count transition (12 non-TLS messages > 8 packet filter)
        let mut stream2 = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
        for i in 0..12u8 {
            let msg = vec![i; 128];
            stream2.write_all(&msg).await.unwrap();
            let mut r = vec![0u8; 128];
            stream2.read_exact(&mut r).await.unwrap();
            assert_eq!(r, msg);
        }

        srv.abort();
    }

    #[tokio::test]
    async fn test_vless_udp_cmd2_loopback() {
        let port = reserve_port().await;
        let uuid = "33333333-4444-5555-6666-777777777777";
        let router = udp_test_router();

        let in_cfg = json!({
            "type": "vless",
            "tag": "vless-udp-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "tls": {"enabled": true, "server_name": "localhost"},
            "users": [{"uuid": uuid}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let ob = build_outbound(&json!({
            "type": "vless",
            "tag": "vless-udp-out",
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();

        let dest = Addr::Socket("127.0.0.1:5353".parse().unwrap());
        let sess = ob.dial_udp(&dest).await.unwrap();

        let packets: Vec<Vec<u8>> = vec![
            b"vless-udp-1".to_vec(),
            b"vless-udp-2-coalesced".to_vec(),
            (0..24000u32).map(|i| (i % 241) as u8).collect(),
        ];
        for p in &packets {
            sess.send(&dest, p).await.unwrap();
        }
        for expected in &packets {
            let (from, got) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, dest);
            assert_eq!(got, *expected);
        }

        // Fixed-target cmd=2 must reject mismatched destination rather than misrouting
        let other = Addr::Socket("127.0.0.1:5354".parse().unwrap());
        assert!(sess.send(&other, b"wrong-dest").await.is_err());

        // > 65535 bytes must error
        assert!(sess.send(&dest, &vec![0u8; 65536]).await.is_err());

        // Unsupported UDP outbound closes stream cleanly
        let bad_dest = Addr::Socket("127.0.0.1:9999".parse().unwrap());
        let sess2 = ob.dial_udp(&bad_dest).await.unwrap();
        let _ = sess2.send(&bad_dest, b"x").await;
        let res = tokio::time::timeout(Duration::from_secs(2), sess2.recv()).await;
        assert!(matches!(res, Ok(Err(_))));

        srv.abort();
    }

    #[tokio::test]
    async fn test_trojan_udp_cmd3_multi_target_loopback() {
        let port = reserve_port().await;
        let password = "trojan-udp-secret-pw";
        let router = udp_test_router();

        let in_cfg = json!({
            "type": "trojan",
            "tag": "trojan-udp-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": [{"password": password}],
            "tls": {"enabled": true, "server_name": "localhost"}
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let ob = build_outbound(&json!({
            "type": "trojan",
            "tag": "trojan-udp-out",
            "server": "127.0.0.1",
            "server_port": port,
            "password": password,
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();

        let d1 = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let d2 = Addr::Domain("udp.example.test".into(), 5302);
        let d_unsupported = Addr::Socket("127.0.0.1:9999".parse().unwrap());
        let sess = ob.dial_udp(&d1).await.unwrap();

        // Send to multiple distinct targets (including domain + large 25 KiB packet + dropped unsupported target)
        let p1 = b"trojan-target-one".to_vec();
        let p2 = b"trojan-target-two-domain".to_vec();
        let p3: Vec<u8> = (0..25000u32).map(|i| ((i * 23) % 256) as u8).collect();

        sess.send(&d1, &p1).await.unwrap();
        let (f1, g1) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f1, d1);
        assert_eq!(g1, p1);

        // Send to unsupported UDP outbound -> silently dropped, session stays alive for other targets!
        sess.send(&d_unsupported, b"should-drop").await.unwrap();

        sess.send(&d2, &p2).await.unwrap();
        let (f2, g2) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f2, d2);
        assert_eq!(g2, p2);

        sess.send(&d1, &p3).await.unwrap();
        let (f3, g3) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f3, d1);
        assert_eq!(g3, p3);

        // > 65535 bytes must error
        assert!(sess.send(&d1, &vec![0u8; 65536]).await.is_err());

        srv.abort();
    }

    #[tokio::test]
    async fn test_vless_and_trojan_plain_tcp_no_regression() {
        let echo = spawn_tcp_echo().await;
        let router = direct_router();

        // Plain VLESS TCP
        let vport = reserve_port().await;
        let uuid = "44444444-5555-6666-7777-888888888888";
        let vin = json!({
            "type": "vless",
            "tag": "vless-plain-in",
            "listen": "127.0.0.1",
            "listen_port": vport,
            "users": [{"uuid": uuid}]
        });
        let r1 = router.clone();
        let vsrv = tokio::spawn(async move {
            let _ = serve_inbound(vin, r1).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let vob = build_outbound(&json!({
            "type": "vless",
            "tag": "vless-plain-out",
            "server": "127.0.0.1",
            "server_port": vport,
            "uuid": uuid
        }))
        .unwrap()
        .unwrap();
        let mut vs = vob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
        vs.write_all(b"vless-plain-tcp").await.unwrap();
        let mut vgot = [0u8; 15];
        vs.read_exact(&mut vgot).await.unwrap();
        assert_eq!(&vgot, b"vless-plain-tcp");
        vsrv.abort();

        // Plain Trojan TCP
        let tport = reserve_port().await;
        let pw = "trojan-plain-pw";
        let tin = json!({
            "type": "trojan",
            "tag": "trojan-plain-in",
            "listen": "127.0.0.1",
            "listen_port": tport,
            "users": [{"password": pw}]
        });
        let tsrv = tokio::spawn(async move {
            let _ = serve_inbound(tin, router).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let tob = build_outbound(&json!({
            "type": "trojan",
            "tag": "trojan-plain-out",
            "server": "127.0.0.1",
            "server_port": tport,
            "password": pw
        }))
        .unwrap()
        .unwrap();
        let mut ts = tob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
        ts.write_all(b"trojan-plain-tcp").await.unwrap();
        let mut tgot = [0u8; 16];
        ts.read_exact(&mut tgot).await.unwrap();
        assert_eq!(&tgot, b"trojan-plain-tcp");
        tsrv.abort();
    }
}
