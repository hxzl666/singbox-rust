//! Shadowsocks AEAD client + server inbound, from public SIP004/SIP022 specs.
//! No Concord code used.
//!
//! Implemented: aes-128-gcm / aes-256-gcm / chacha20-poly1305 (classic,
//! EVP_BytesToKey + HKDF-SHA1 "ss-subkey", length-prefixed AEAD chunks),
//! 2022-blake3-* TCP (base64 PSK, hand-written BLAKE3 derive_key with
//! context "shadowsocks 2022 session subkey", fixed header chunk +
//! padding chunk + length chunks, response header echoing request salt),
//! classic UDP relay both sides.
//! NOT implemented: 2022 UDP (session header / separate-header format),
//! 2022 multi-user identity headers, plugin (obfs/v2ray-plugin via
//! `plugin` field returns unsupported), udp_over_tcp.
//! Router: crate::route::Router::route(inbound_tag,&Addr)->OutboundRef.

use crate::core::*;
use crate::transport::bridged;
use aes_gcm::aead::{Aead, KeyInit};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use rand::RngCore;
use serde_json::Value;
use sha1::Sha1;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha,
}
impl Cipher {
    fn key_len(&self) -> usize {
        match self {
            Cipher::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn encrypt(&self, key: &[u8], nonce_ctr: u64, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_ctr.to_le_bytes());
        let out = match self {
            Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plain),
            Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plain),
            Cipher::ChaCha => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plain),
        };
        out.map_err(|e| anyhow!("aead encrypt: {e}"))
    }
    fn decrypt(&self, key: &[u8], nonce_ctr: u64, cipher: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_ctr.to_le_bytes());
        let out = match self {
            Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), cipher),
            Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), cipher),
            Cipher::ChaCha => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), cipher),
        };
        out.map_err(|_| anyhow!("aead decrypt failed (bad password/method?)"))
    }
}

#[derive(Clone)]
struct SsConfig {
    tag: String,
    server: Addr,
    cipher: Cipher,
    is2022: bool,
    /// classic: master key from EVP_BytesToKey; 2022: raw PSK
    key_material: Vec<u8>,
}

fn parse_method(method: &str) -> Result<(Cipher, bool)> {
    Ok(match method {
        "aes-128-gcm" => (Cipher::Aes128Gcm, false),
        "aes-256-gcm" => (Cipher::Aes256Gcm, false),
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => (Cipher::ChaCha, false),
        "2022-blake3-aes-128-gcm" => (Cipher::Aes128Gcm, true),
        "2022-blake3-aes-256-gcm" => (Cipher::Aes256Gcm, true),
        "2022-blake3-chacha20-poly1305" => (Cipher::ChaCha, true),
        other => return Err(anyhow!("unsupported shadowsocks method: {other}")),
    })
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut ctx = md5::Context::new();
        ctx.consume(&prev);
        ctx.consume(password);
        prev = ctx.compute().0.to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn session_key(cfg: &SsConfig, salt: &[u8]) -> Vec<u8> {
    let kl = cfg.cipher.key_len();
    let mut key = vec![0u8; kl];
    if cfg.is2022 {
        let mut material = cfg.key_material.clone();
        material.extend_from_slice(salt);
        let derived = blake3_derive_key(b"shadowsocks 2022 session subkey", &material);
        key.copy_from_slice(&derived[..kl]);
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), &cfg.key_material);
        hk.expand(b"ss-subkey", &mut key)
            .expect("hkdf expand length ok");
    }
    key
}

// ---------- BLAKE3 (derive_key mode, single chunk <=1024B input) ----------
const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}
fn blake3_compress(
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut msg = m;
    for round in 0..7 {
        blake3_g(&mut state, 0, 4, 8, 12, msg[0], msg[1]);
        blake3_g(&mut state, 1, 5, 9, 13, msg[2], msg[3]);
        blake3_g(&mut state, 2, 6, 10, 14, msg[4], msg[5]);
        blake3_g(&mut state, 3, 7, 11, 15, msg[6], msg[7]);
        blake3_g(&mut state, 0, 5, 10, 15, msg[8], msg[9]);
        blake3_g(&mut state, 1, 6, 11, 12, msg[10], msg[11]);
        blake3_g(&mut state, 2, 7, 8, 13, msg[12], msg[13]);
        blake3_g(&mut state, 3, 4, 9, 14, msg[14], msg[15]);
        if round < 6 {
            let mut permuted = [0u32; 16];
            for i in 0..16 {
                permuted[i] = msg[MSG_PERMUTATION[i]];
            }
            msg = permuted;
        }
    }
    let mut out = [0u32; 16];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
        out[i + 8] = state[i + 8] ^ cv[i];
    }
    out
}
/// Single-chunk BLAKE3 with given key words + flags; returns 32-byte output.
fn blake3_chunk(key: [u32; 8], flags: u32, input: &[u8]) -> [u8; 32] {
    assert!(input.len() <= 1024, "blake3_chunk single-chunk only");
    const CHUNK_START: u32 = 1;
    const CHUNK_END: u32 = 2;
    const ROOT: u32 = 8;
    let mut cv = key;
    let blocks: Vec<&[u8]> = if input.is_empty() {
        vec![&[]]
    } else {
        input.chunks(64).collect()
    };
    let mut out_words = [0u32; 16];
    for (i, blk) in blocks.iter().enumerate() {
        let last = i == blocks.len() - 1;
        let mut block = [0u8; 64];
        block[..blk.len()].copy_from_slice(blk);
        let mut f = flags;
        if i == 0 {
            f |= CHUNK_START;
        }
        if last {
            f |= CHUNK_END | ROOT;
        }
        out_words = blake3_compress(&cv, &block, 0, blk.len() as u32, f);
        if !last {
            cv.copy_from_slice(&out_words[..8]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&out_words[i].to_le_bytes());
    }
    out
}
pub fn blake3_derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    const DERIVE_KEY_CONTEXT: u32 = 32;
    const DERIVE_KEY_MATERIAL: u32 = 64;
    let context_key = blake3_chunk(BLAKE3_IV, DERIVE_KEY_CONTEXT, context);
    let mut key_words = [0u32; 8];
    for i in 0..8 {
        key_words[i] = u32::from_le_bytes([
            context_key[i * 4],
            context_key[i * 4 + 1],
            context_key[i * 4 + 2],
            context_key[i * 4 + 3],
        ]);
    }
    blake3_chunk(key_words, DERIVE_KEY_MATERIAL, material)
}

// ---------- encrypted stream bridge ----------

enum DecInit {
    /// session key already known
    Key(Vec<u8>),
    /// read salt from wire, derive; if Some(client_salt) also consume+verify
    /// a 2022 response header (fixed AEAD chunk)
    Salt {
        cfg: SsConfig,
        expect_resp_header_salt: Option<Vec<u8>>,
    },
}

/// Bridge variant with explicit starting nonce counters (2022 response
/// header consumes nonce 0 on the server->client direction).
fn ss_bridge_ctr(
    wire: BoxStream,
    cipher: Cipher,
    enc_key: Vec<u8>,
    enc_ctr_start: u64,
    dec: DecInit,
    dec_ctr_start: u64,
    raw_prefix: Vec<u8>,
    first_chunk: Vec<u8>,
) -> BoxStream {
    // Reuse ss_bridge logic by wrapping: counters are handled inside a
    // dedicated implementation below to avoid convention hacks.
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let up = tokio::spawn(async move {
            let mut ctr = enc_ctr_start;
            if !raw_prefix.is_empty() && wire_w.write_all(&raw_prefix).await.is_err() {
                return;
            }
            let mut pending = first_chunk;
            let mut buf = vec![0u8; 0x3fff];
            loop {
                let data: Vec<u8> = if !pending.is_empty() {
                    std::mem::take(&mut pending)
                } else {
                    match far_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf[..n].to_vec(),
                    }
                };
                for chunk in data.chunks(0x3fff) {
                    let len_enc =
                        match cipher.encrypt(&enc_key, ctr, &(chunk.len() as u16).to_be_bytes()) {
                            Ok(x) => x,
                            Err(_) => return,
                        };
                    ctr += 1;
                    let payload_enc = match cipher.encrypt(&enc_key, ctr, chunk) {
                        Ok(x) => x,
                        Err(_) => return,
                    };
                    ctr += 1;
                    if wire_w.write_all(&len_enc).await.is_err()
                        || wire_w.write_all(&payload_enc).await.is_err()
                        || wire_w.flush().await.is_err()
                    {
                        return;
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });
        let (dec_key, mut ctr) = match dec {
            DecInit::Key(k) => (k, dec_ctr_start),
            DecInit::Salt {
                cfg,
                expect_resp_header_salt,
            } => {
                let mut salt = vec![0u8; cfg.cipher.key_len()];
                if wire_r.read_exact(&mut salt).await.is_err() {
                    up.abort();
                    return;
                }
                let key = session_key(&cfg, &salt);
                let mut c = dec_ctr_start;
                if let Some(client_salt) = expect_resp_header_salt {
                    let hlen = 1 + 8 + client_salt.len() + 16;
                    let mut h = vec![0u8; hlen];
                    if wire_r.read_exact(&mut h).await.is_err() {
                        up.abort();
                        return;
                    }
                    match cfg.cipher.decrypt(&key, c, &h) {
                        Ok(plain) if plain[0] == 1 && plain[9..] == client_salt[..] => {}
                        _ => {
                            up.abort();
                            return;
                        }
                    }
                    c += 1;
                }
                (key, c)
            }
        };
        loop {
            let mut len_enc = [0u8; 18];
            if wire_r.read_exact(&mut len_enc).await.is_err() {
                break;
            }
            let len_plain = match cipher.decrypt(&dec_key, ctr, &len_enc) {
                Ok(x) => x,
                Err(_) => break,
            };
            ctr += 1;
            if len_plain.len() != 2 {
                break;
            }
            let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            let mut payload_enc = vec![0u8; len + 16];
            if wire_r.read_exact(&mut payload_enc).await.is_err() {
                break;
            }
            let plain = match cipher.decrypt(&dec_key, ctr, &payload_enc) {
                Ok(x) => x,
                Err(_) => break,
            };
            ctr += 1;
            if far_w.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = far_w.shutdown().await;
        up.abort();
    })
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct SsOutbound {
    cfg: SsConfig,
    detour: Option<OutboundRef>,
}
#[async_trait]
impl Outbound for SsOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }
    fn kind(&self) -> &str {
        "shadowsocks"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        // sing-box `detour`: dial the SS server through another outbound
        // (typically shadowtls, which ignores the destination and dials
        // its own server). Without detour, plain TCP to the SS server.
        let wire = match &self.detour {
            Some(d) => d.dial_tcp(&self.cfg.server).await?,
            None => {
                let addr = self.cfg.server.resolve().await?;
                Box::pin(TcpStream::connect(addr).await?) as BoxStream
            }
        };
        let kl = self.cfg.cipher.key_len();
        let mut salt = vec![0u8; kl];
        rand::thread_rng().fill_bytes(&mut salt);
        let enc_key = session_key(&self.cfg, &salt);
        if self.cfg.is2022 {
            // salt + AEAD(header type0|ts|padlen) + AEAD(padding), then
            // length chunks starting at nonce 2 (header=0, padding=1;
            // padding chunk sent even when empty to keep counter simple)
            let pad_len = (rand::random::<u16>() % 32) as usize;
            let mut header = vec![0u8];
            header.extend_from_slice(&now_secs().to_be_bytes());
            header.extend_from_slice(&(pad_len as u16).to_be_bytes());
            let header_enc = self.cfg.cipher.encrypt(&enc_key, 0, &header)?;
            let padding = vec![0u8; pad_len];
            let pad_enc = self.cfg.cipher.encrypt(&enc_key, 1, &padding)?;
            let mut raw = salt.clone();
            raw.extend_from_slice(&header_enc);
            raw.extend_from_slice(&pad_enc);
            Ok(ss_bridge_ctr(
                wire,
                self.cfg.cipher,
                enc_key,
                2,
                DecInit::Salt {
                    cfg: self.cfg.clone(),
                    expect_resp_header_salt: Some(salt),
                },
                0,
                raw,
                dest.encode_socks(),
            ))
        } else {
            Ok(ss_bridge_ctr(
                wire,
                self.cfg.cipher,
                enc_key,
                0,
                DecInit::Salt {
                    cfg: self.cfg.clone(),
                    expect_resp_header_salt: None,
                },
                0,
                salt,
                dest.encode_socks(),
            ))
        }
    }
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if self.detour.is_some() {
            return Err(anyhow!(
                "shadowsocks UDP over detour unsupported (shadowtls is TCP-only)"
            ));
        }
        if self.cfg.is2022 {
            return Err(anyhow!(
                "shadowsocks 2022 UDP unsupported in this kernel (TCP only)"
            ));
        }
        let server = self.cfg.server.resolve().await?;
        let bind: SocketAddr = if server.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind).await?;
        sock.connect(server).await?;
        Ok(Box::new(SsUdpSession {
            cfg: self.cfg.clone(),
            sock,
        }))
    }
}

struct SsUdpSession {
    cfg: SsConfig,
    sock: UdpSocket,
}
#[async_trait]
impl UdpSession for SsUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let kl = self.cfg.cipher.key_len();
        let mut salt = vec![0u8; kl];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = session_key(&self.cfg, &salt);
        let mut plain = dest.encode_socks();
        plain.extend_from_slice(data);
        let enc = self.cfg.cipher.encrypt(&key, 0, &plain)?;
        let mut packet = salt;
        packet.extend_from_slice(&enc);
        self.sock.send(&packet).await?;
        Ok(())
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut buf = vec![0u8; 65536];
        let n = self.sock.recv(&mut buf).await?;
        let kl = self.cfg.cipher.key_len();
        if n <= kl + 16 {
            return Err(anyhow!("ss udp packet too short"));
        }
        let key = session_key(&self.cfg, &buf[..kl]);
        let plain = self.cfg.cipher.decrypt(&key, 0, &buf[kl..n])?;
        let mut cur = std::io::Cursor::new(plain);
        // parse socks addr from cursor synchronously
        let addr = parse_socks_addr_bytes(&mut cur)?;
        let pos = cur.position() as usize;
        Ok((addr, cur.into_inner()[pos..].to_vec()))
    }
}

pub fn parse_socks_addr_bytes(cur: &mut std::io::Cursor<Vec<u8>>) -> Result<Addr> {
    let mut atyp = [0u8; 1];
    std::io::Read::read_exact(&mut *cur, &mut atyp)?;
    match atyp[0] {
        1 => {
            let mut ip = [0u8; 4];
            std::io::Read::read_exact(&mut *cur, &mut ip)?;
            let mut p = [0u8; 2];
            std::io::Read::read_exact(&mut *cur, &mut p)?;
            Ok(Addr::Socket(SocketAddr::from((ip, u16::from_be_bytes(p)))))
        }
        3 => {
            let mut l = [0u8; 1];
            std::io::Read::read_exact(&mut *cur, &mut l)?;
            let mut h = vec![0u8; l[0] as usize];
            std::io::Read::read_exact(&mut *cur, &mut h)?;
            let mut p = [0u8; 2];
            std::io::Read::read_exact(&mut *cur, &mut p)?;
            Ok(Addr::Domain(String::from_utf8(h)?, u16::from_be_bytes(p)))
        }
        4 => {
            let mut ip = [0u8; 16];
            std::io::Read::read_exact(&mut *cur, &mut ip)?;
            let mut p = [0u8; 2];
            std::io::Read::read_exact(&mut *cur, &mut p)?;
            Ok(Addr::Socket(SocketAddr::from((ip, u16::from_be_bytes(p)))))
        }
        _ => Err(anyhow!("bad address type {}", atyp[0])),
    }
}

fn config_from_value(v: &Value, need_server: bool) -> Result<SsConfig> {
    let method = s(v, "method").ok_or_else(|| anyhow!("shadowsocks: missing method"))?;
    let (cipher, is2022) = parse_method(method)?;
    let password = s(v, "password").ok_or_else(|| anyhow!("shadowsocks: missing password"))?;
    if v.get("plugin").is_some() {
        return Err(anyhow!("shadowsocks plugin unsupported"));
    }
    let key_material = if is2022 {
        let psk = STANDARD
            .decode(password)
            .map_err(|_| anyhow!("shadowsocks 2022 password must be base64 PSK"))?;
        if psk.len() != cipher.key_len() {
            return Err(anyhow!(
                "shadowsocks 2022 PSK length {} != key length {}",
                psk.len(),
                cipher.key_len()
            ));
        }
        psk
    } else {
        evp_bytes_to_key(password.as_bytes(), cipher.key_len())
    };
    let server = if need_server {
        server_addr(v)?
    } else {
        Addr::Domain(String::new(), 0)
    };
    Ok(SsConfig {
        tag: tag_of(v),
        server,
        cipher,
        is2022,
        key_material,
    })
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "shadowsocks" {
        return Ok(None);
    }
    let detour = match s(v, "detour").filter(|x| !x.is_empty()) {
        Some(tag) => Some(reg.get(tag).map_err(|_| {
            anyhow!("shadowsocks outbound {}: detour outbound not found: {tag}", tag_of(v))
        })?),
        None => None,
    };
    // With detour, sing-box allows omitting server/server_port (the detour
    // outbound dials its own server); use a placeholder destination then.
    let cfg = if detour.is_some() && s(v, "server").is_none() {
        let mut v2 = v.clone();
        v2["server"] = Value::String("0.0.0.0".into());
        v2["server_port"] = Value::from(0);
        config_from_value(&v2, true)?
    } else {
        config_from_value(v, true)?
    };
    Ok(Some(Arc::new(SsOutbound { cfg, detour })))
}

/// Handle one already-accepted stream as a shadowsocks inbound connection
/// (used for shadowtls inbound `detour` injection).
pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let cfg = config_from_value(v, false)?;
    handle_tcp_conn(stream, cfg, router, tag_of(v)).await
}

async fn handle_tcp_conn(
    mut wire: BoxStream,
    cfg: SsConfig,
    router: Arc<crate::route::Router>,
    inbound_tag: String,
) -> Result<()> {
    let kl = cfg.cipher.key_len();
    let mut salt = vec![0u8; kl];
    wire.read_exact(&mut salt).await?;
    let dec_key = session_key(&cfg, &salt);
    let mut my_salt = vec![0u8; kl];
    rand::thread_rng().fill_bytes(&mut my_salt);
    let enc_key = session_key(&cfg, &my_salt);
    let (dec_ctr, enc_ctr, raw_prefix) = if cfg.is2022 {
        // consume header chunk (nonce 0) + padding chunk (nonce 1)
        let mut h = vec![0u8; 11 + 16];
        wire.read_exact(&mut h).await?;
        let header = cfg.cipher.decrypt(&dec_key, 0, &h)?;
        if header[0] != 0 {
            return Err(anyhow!("ss2022: bad request header type {}", header[0]));
        }
        let ts = u64::from_be_bytes(header[1..9].try_into().unwrap());
        if ts.abs_diff(now_secs()) > 300 {
            tracing::warn!("ss2022 timestamp skew {ts}");
        }
        let pad_len = u16::from_be_bytes([header[9], header[10]]) as usize;
        let mut p = vec![0u8; pad_len + 16];
        wire.read_exact(&mut p).await?;
        let _ = cfg.cipher.decrypt(&dec_key, 1, &p)?;
        // response: salt + AEAD(type1|ts|request_salt) at nonce 0
        let mut resp = vec![1u8];
        resp.extend_from_slice(&now_secs().to_be_bytes());
        resp.extend_from_slice(&salt);
        let resp_enc = cfg.cipher.encrypt(&enc_key, 0, &resp)?;
        let mut raw = my_salt;
        raw.extend_from_slice(&resp_enc);
        (2u64, 1u64, raw)
    } else {
        (0u64, 0u64, my_salt)
    };
    let mut stream = ss_bridge_ctr(
        wire,
        cfg.cipher,
        enc_key,
        enc_ctr,
        DecInit::Key(dec_key),
        dec_ctr,
        raw_prefix,
        Vec::new(),
    );
    let dest = read_socks_addr(&mut stream).await?;
    route_and_copy(&router, &inbound_tag, &dest, stream).await
}

async fn udp_relay(sock: UdpSocket, cfg: SsConfig) {
    // NAT: client addr -> (upstream socket, last dest)
    let nat: Arc<tokio::sync::Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, client) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => break,
        };
        let packet = buf[..n].to_vec();
        let cfg = cfg.clone();
        let sock = sock.clone();
        let nat = nat.clone();
        tokio::spawn(async move {
            let kl = cfg.cipher.key_len();
            if packet.len() <= kl + 16 {
                return;
            }
            let key = session_key(&cfg, &packet[..kl]);
            let plain = match cfg.cipher.decrypt(&key, 0, &packet[kl..]) {
                Ok(x) => x,
                Err(_) => return,
            };
            let mut cur = std::io::Cursor::new(plain);
            let dest = match parse_socks_addr_bytes(&mut cur) {
                Ok(d) => d,
                Err(_) => return,
            };
            let pos = cur.position() as usize;
            let data = cur.into_inner()[pos..].to_vec();
            let dest_addr = match dest.resolve().await {
                Ok(a) => a,
                Err(_) => return,
            };
            let upstream = {
                let mut map = nat.lock().await;
                if let Some(u) = map.get(&client) {
                    u.clone()
                } else {
                    let bind: SocketAddr = if dest_addr.is_ipv6() {
                        "[::]:0".parse().unwrap()
                    } else {
                        "0.0.0.0:0".parse().unwrap()
                    };
                    match UdpSocket::bind(bind).await {
                        Ok(u) => {
                            let u = Arc::new(u);
                            map.insert(client, u.clone());
                            // reply pump
                            let u2 = u.clone();
                            let sock2 = sock.clone();
                            let cfg2 = cfg.clone();
                            tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 65536];
                                loop {
                                    match u2.recv_from(&mut rbuf).await {
                                        Ok((rn, from)) => {
                                            let kl = cfg2.cipher.key_len();
                                            let mut salt = vec![0u8; kl];
                                            rand::thread_rng().fill_bytes(&mut salt);
                                            let key = session_key(&cfg2, &salt);
                                            let mut plain = Addr::Socket(from).encode_socks();
                                            plain.extend_from_slice(&rbuf[..rn]);
                                            if let Ok(enc) = cfg2.cipher.encrypt(&key, 0, &plain) {
                                                let mut pkt = salt;
                                                pkt.extend_from_slice(&enc);
                                                let _ = sock2.send_to(&pkt, client).await;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            });
                            u
                        }
                        Err(_) => return,
                    }
                }
            };
            let _ = upstream.send_to(&data, dest_addr).await;
        });
    }
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<()> {
    let cfg = config_from_value(&v, false)?;
    let listen = s(&v, "listen").unwrap_or("0.0.0.0");
    let port = u(&v, "listen_port")
        .ok_or_else(|| anyhow!("shadowsocks inbound: missing listen_port"))? as u16;
    let bind: SocketAddr = format!("{listen}:{port}").parse()?;
    let listener = TcpListener::bind(bind).await?;
    let network = s(&v, "network").unwrap_or("");
    if network != "tcp" {
        if cfg.is2022 {
            tracing::warn!("ss2022 UDP inbound unsupported, TCP only");
        } else {
            let udp = UdpSocket::bind(bind).await?;
            let cfg2 = cfg.clone();
            tokio::spawn(async move { udp_relay(udp, cfg2).await });
        }
    }
    let inbound_tag = tag_of(&v);
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let inbound_tag = inbound_tag.clone();
        let cfg = cfg.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let wire = Box::pin(tcp) as BoxStream;
            if let Err(e) = handle_tcp_conn(wire, cfg, router, inbound_tag).await {
                tracing::debug!("ss inbound conn ended: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blake3_empty_hash_vector() {
        // BLAKE3("") known vector, plain hash mode flags=0
        let out = blake3_chunk(BLAKE3_IV, 0, b"");
        assert_eq!(
            hex::encode(out),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }
    #[test]
    fn blake3_derive_key_deterministic() {
        let a = blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32]);
        let b = blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32]);
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}

/// Route via Router::route(inbound_tag, dest) then dial + bidirectional copy.
pub async fn route_and_copy(
    router: &crate::route::Router,
    inbound_tag: &str,
    dest: &Addr,
    mut stream: BoxStream,
) -> Result<()> {
    let outbound = router.route(inbound_tag, dest).await?;
    let mut upstream = outbound.dial_tcp(dest).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}
