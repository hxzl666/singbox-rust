//! VMess legacy protocol (`alter_id > 0`), client + server.
//!
//! Wire format as implemented by sing-box 1.14.11 / sing-vmess (verified
//! by packet capture + interop, 2026-12-28):
//! - Alter IDs: `id[0] = uuid`,
//!   `id[n+1] = MD5(id[n] || "16167dc8-16b6-4e6d-b8bb-65dd68113a81")`
//!   (note: a different salt from the cmd-key salt). The sing-vmess
//!   client authenticates with `id[1]` whenever `alter_id > 0`; the
//!   server accepts any ID in the chain up to `alter_id` (other legacy
//!   clients pick randomly). `alter_id = 0` never reaches this module
//!   (AEAD path in proto_vmess.rs is untouched).
//! - Auth (16B): `HMAC-MD5(key = chosen alter ID, msg = timestamp BE64)`.
//!   Server window ±120s.
//! - Header: same plain layout as AEAD VMess, encrypted AES-128-CFB with
//!   key `MD5(primary_uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`
//!   (primary UUID, not the chosen alter ID) and IV
//!   `MD5(ts || ts || ts || ts)` (ts = BE64 auth timestamp).
//! - Body securities (legacy header pairs with any body security):
//!   - `aes-128-cfb` (1, `auto` default), opt=0x01: one continuous
//!     AES-128-CFB stream (data_key/data_iv) over chunk framing
//!     `[u16 BE len][FNV1a32(data)][data]`, len = 4 + data len.
//!   - `none`/`zero` (5), opt=0x00: raw unchunked stream.
//!   - `aes-128-gcm` (3) / `chacha20-poly1305` (4), opt=0x05: AEAD
//!     chunks `[u16 BE len XOR shake128(data_iv) mask][AEAD(data)]`,
//!     nonce = counter BE16 || data_iv[2..12].
//! - Response: 4-byte header `[resp_header, opt, 0, 0]` encrypted
//!   AES-128-CFB with key `MD5(data_key)`, IV `MD5(data_iv)`. For
//!   security 1 the same CFB stream continues over the chunk framing;
//!   for 5 the body is raw; for 3/4 AEAD chunks use key
//!   `MD5(data_key)`, nonce IV `MD5(data_iv)`, length mask
//!   `shake128(MD5(data_iv))`.
//! - UDP (cmd=2): one chunk per datagram for securities 1/3/4. For
//!   security 5 (raw) there is no datagram framing upstream either;
//!   datagrams are sent raw and reads return whatever arrives —
//!   labelled approximation, TCP is the verified path.

use crate::core::{Addr, BoxStream, UdpSession};
use crate::proto_vmess::aes128_encrypt_block;
use crate::transport::bridged;
use aes_gcm::aead::{Aead as _, KeyInit as _};
use anyhow::{anyhow, Result};
use rand::Rng as _;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const SEC_AES128CFB: u8 = 1;
pub const SEC_AES128GCM: u8 = 3;
pub const SEC_CHACHA: u8 = 4;
pub const SEC_NONE: u8 = 5;
const CMD_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const ALTER_SALT: &[u8] = b"16167dc8-16b6-4e6d-b8bb-65dd68113a81";
const AUTH_WINDOW_SECS: u64 = 120;

pub fn security_of_legacy(name: &str) -> Result<u8> {
    match name {
        "auto" | "aes-128-cfb" => Ok(SEC_AES128CFB),
        "aes-128-gcm" => Ok(SEC_AES128GCM),
        "chacha20-poly1305" => Ok(SEC_CHACHA),
        "none" | "zero" => Ok(SEC_NONE),
        other => Err(anyhow!(
            "vmess alter_id>0 with security {other} unsupported (auto/aes-128-cfb/aes-128-gcm/chacha20-poly1305/none/zero)"
        )),
    }
}

fn opt_of(security: u8) -> u8 {
    match security {
        SEC_AES128CFB => 0x01,
        SEC_AES128GCM | SEC_CHACHA => 0x05,
        _ => 0x00,
    }
}

fn md5_of(parts: &[&[u8]]) -> [u8; 16] {
    let mut ctx = md5::Context::new();
    for p in parts {
        ctx.consume(p);
    }
    ctx.compute().0
}

fn cmd_key(id: &[u8; 16]) -> [u8; 16] {
    md5_of(&[id, CMD_SALT])
}

/// Primary UUID plus `alter_id` derived IDs (alter salt, not cmd salt).
pub fn alter_chain(uuid: &[u8; 16], alter_id: u32) -> Vec<[u8; 16]> {
    let mut chain = vec![*uuid];
    for _ in 0..alter_id {
        let next = md5_of(&[chain.last().unwrap(), ALTER_SALT]);
        chain.push(next);
    }
    chain
}

fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..16].copy_from_slice(&md5_of(&[key]));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let inner = md5_of(&[&ipad, msg]);
    md5_of(&[&opad, &inner])
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn legacy_auth(id: &[u8; 16], ts: u64) -> [u8; 16] {
    hmac_md5(id, &ts.to_be_bytes())
}

/// Identify which user a legacy auth block belongs to. Returns the
/// *primary* UUID (header key derives from it) and the auth timestamp.
/// None when not a legacy auth (caller falls back to AEAD / rejects).
pub fn identify_auth(users: &[([u8; 16], u32)], auth: &[u8; 16]) -> Option<([u8; 16], u64)> {
    let now = now_secs();
    for (uuid, alter_id) in users {
        if *alter_id == 0 {
            continue;
        }
        for id in alter_chain(uuid, *alter_id) {
            for delta in 0..=AUTH_WINDOW_SECS {
                for ts in [now.wrapping_sub(delta), now.wrapping_add(delta)] {
                    if &legacy_auth(&id, ts) == auth {
                        return Some((*uuid, ts));
                    }
                }
            }
        }
    }
    None
}

/// AES-128-CFB128 stream.
#[derive(Clone)]
pub struct Cfb {
    key: [u8; 16],
    feedback: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl Cfb {
    pub fn new(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self {
            key,
            feedback: iv,
            keystream: [0; 16],
            pos: 16,
        }
    }
    fn next_byte(&mut self) -> u8 {
        if self.pos >= 16 {
            self.keystream = aes128_encrypt_block(&self.key, &self.feedback);
            self.pos = 0;
        }
        let b = self.keystream[self.pos];
        self.pos += 1;
        b
    }
    pub fn encrypt(&mut self, data: &mut [u8]) {
        for i in 0..data.len() {
            let ks = self.next_byte();
            data[i] ^= ks;
            let idx = (self.pos - 1) % 16;
            self.feedback[idx] = data[i];
        }
    }
    pub fn decrypt(&mut self, data: &mut [u8]) {
        for i in 0..data.len() {
            let cipher = data[i];
            let ks = self.next_byte();
            data[i] ^= ks;
            let idx = (self.pos - 1) % 16;
            self.feedback[idx] = cipher;
        }
    }
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

// ----- SHAKE128 (chunk length masking), Keccak-f1600, rate 168 -----

pub struct Shake128 {
    state: [u64; 25],
    block: [u8; 168],
    block_pos: usize,
    squeezing: bool,
}

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for rc in KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

impl Shake128 {
    pub fn new(seed: &[u8]) -> Self {
        let mut s = Self {
            state: [0; 25],
            block: [0; 168],
            block_pos: 168,
            squeezing: false,
        };
        // Absorb seed (always <= 16 bytes here, single block).
        let mut rate_block = [0u8; 168];
        rate_block[..seed.len()].copy_from_slice(seed);
        rate_block[seed.len()] = 0x1f;
        rate_block[167] |= 0x80;
        for i in 0..21 {
            s.state[i] = u64::from_le_bytes(rate_block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        keccak_f1600(&mut s.state);
        s.squeezing = true;
        s
    }
    pub fn next_bytes(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            if self.block_pos >= 168 {
                for i in 0..21 {
                    self.block[i * 8..i * 8 + 8]
                        .copy_from_slice(&self.state[i].to_le_bytes());
                }
                self.block_pos = 0;
            }
            *byte = self.block[self.block_pos];
            self.block_pos += 1;
            if self.block_pos >= 168 {
                keccak_f1600(&mut self.state);
            }
        }
    }
}

// ----- body framing -----

struct AeadBody {
    security: u8,
    key: Vec<u8>,
    iv: [u8; 16],
    counter: u16,
    mask: Shake128,
}

impl AeadBody {
    fn new(security: u8, key16: [u8; 16], iv: [u8; 16]) -> Self {
        let key = if security == SEC_CHACHA {
            let h1 = md5_of(&[&key16]);
            let h2 = md5_of(&[&h1]);
            let mut k = h1.to_vec();
            k.extend_from_slice(&h2);
            k
        } else {
            key16.to_vec()
        };
        Self {
            security,
            key,
            iv,
            counter: 0,
            mask: Shake128::new(&iv),
        }
    }
    fn nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&self.counter.to_be_bytes());
        n[2..].copy_from_slice(&self.iv[2..12]);
        n
    }
    fn encrypt_chunk(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce();
        let enc = if self.security == SEC_CHACHA {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plain)
        } else {
            aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plain)
        }
        .map_err(|e| anyhow!("vmess legacy body encrypt: {e}"))?;
        self.counter = self.counter.wrapping_add(1);
        let mut mask = [0u8; 2];
        self.mask.next_bytes(&mut mask);
        let len = (enc.len() as u16).to_be_bytes();
        let mut out = vec![len[0] ^ mask[0], len[1] ^ mask[1]];
        out.extend_from_slice(&enc);
        Ok(out)
    }
    fn decrypt_chunk(&mut self, len_bytes: [u8; 2], cipher: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce();
        let plain = if self.security == SEC_CHACHA {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), cipher)
        } else {
            aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), cipher)
        }
        .map_err(|_| anyhow!("vmess legacy body decrypt failed"))?;
        self.counter = self.counter.wrapping_add(1);
        let _ = len_bytes;
        Ok(plain)
    }
    fn unmask_len(&mut self, len_bytes: [u8; 2]) -> usize {
        let mut mask = [0u8; 2];
        self.mask.next_bytes(&mut mask);
        u16::from_be_bytes([len_bytes[0] ^ mask[0], len_bytes[1] ^ mask[1]]) as usize
    }
}

/// One direction of the legacy body. `resp` direction additionally
/// carries the 4-byte response header at the head of its CFB stream.
enum BodyDir {
    Cfb(Cfb),
    Raw,
    Aead(Box<AeadBody>),
}

pub struct LegacySession {
    security: u8,
    opt: u8,
    resp_header: u8,
    /// client->server direction state
    up: BodyDir,
    /// server->client direction state (CFB includes response header)
    down: BodyDir,
    down_cfb: Cfb,
}

impl LegacySession {
    fn new(security: u8, data_key: [u8; 16], data_iv: [u8; 16], resp_header: u8) -> Self {
        let resp_key = md5_of(&[&data_key]);
        let resp_iv = md5_of(&[&data_iv]);
        let up = match security {
            SEC_AES128CFB => BodyDir::Cfb(Cfb::new(data_key, data_iv)),
            SEC_AES128GCM | SEC_CHACHA => {
                BodyDir::Aead(Box::new(AeadBody::new(security, data_key, data_iv)))
            }
            _ => BodyDir::Raw,
        };
        let down = match security {
            SEC_AES128CFB => BodyDir::Cfb(Cfb::new(resp_key, resp_iv)),
            SEC_AES128GCM | SEC_CHACHA => {
                BodyDir::Aead(Box::new(AeadBody::new(security, resp_key, resp_iv)))
            }
            _ => BodyDir::Raw,
        };
        Self {
            security,
            opt: opt_of(security),
            resp_header,
            up,
            down,
            down_cfb: Cfb::new(resp_key, resp_iv),
        }
    }
}

/// Encode one chunk for a direction. For Raw, data passes through.
fn encode_chunk(dir: &mut BodyDir, data: &[u8]) -> Result<Vec<u8>> {
    match dir {
        BodyDir::Raw => Ok(data.to_vec()),
        BodyDir::Cfb(cfb) => {
            let mut frame = Vec::with_capacity(6 + data.len());
            frame.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
            frame.extend_from_slice(&fnv1a32(data).to_be_bytes());
            frame.extend_from_slice(data);
            cfb.encrypt(&mut frame);
            Ok(frame)
        }
        BodyDir::Aead(a) => a.encrypt_chunk(data),
    }
}

/// Read one chunk (or raw read) from a direction.
async fn read_chunk<R: AsyncReadExt + Unpin>(
    dir: &mut BodyDir,
    r: &mut R,
    raw_buf: &mut [u8],
) -> Result<Vec<u8>> {
    match dir {
        BodyDir::Raw => {
            let n = r.read(raw_buf).await?;
            Ok(raw_buf[..n].to_vec())
        }
        BodyDir::Cfb(cfb) => {
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            cfb.decrypt(&mut len_b);
            let len = u16::from_be_bytes(len_b) as usize;
            if len < 4 {
                return Err(anyhow!("vmess legacy chunk too short: {len}"));
            }
            let mut frame = vec![0u8; len];
            r.read_exact(&mut frame).await?;
            cfb.decrypt(&mut frame);
            let checksum = u32::from_be_bytes(frame[..4].try_into().unwrap());
            let data = frame[4..].to_vec();
            if fnv1a32(&data) != checksum {
                return Err(anyhow!("vmess legacy chunk checksum mismatch"));
            }
            Ok(data)
        }
        BodyDir::Aead(a) => {
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            let len = a.unmask_len(len_b);
            if len < 16 {
                return Err(anyhow!("vmess legacy aead chunk too short: {len}"));
            }
            let mut cipher = vec![0u8; len];
            r.read_exact(&mut cipher).await?;
            a.decrypt_chunk(len_b, &cipher)
        }
    }
}

/// Client handshake over an already-connected (TLS/transport-wrapped)
/// stream. Returns the raw proxied stream (response header stripped).
pub async fn client_handshake(
    mut wire: BoxStream,
    uuid: &[u8; 16],
    alter_id: u32,
    security: u8,
    dest: &Addr,
    cmd: u8,
) -> Result<(BoxStream, LegacyUdpParts)> {
    if alter_id == 0 {
        return Err(anyhow!("vmess legacy handshake requires alter_id > 0"));
    }
    // sing-vmess authenticates with AlterId(uuid) once; header key from
    // the primary UUID (capture-verified).
    let auth_id = alter_chain(uuid, 1)[1];
    // Random timestamp within ±30s (upstream behaviour): the auth is a
    // deterministic HMAC of (id, ts), so exact-now timestamps collide
    // across rapid reconnects and trip the server replay cache.
    let ts = (now_secs() as i64 + rand::thread_rng().gen_range(-30..=30)) as u64;
    let auth = legacy_auth(&auth_id, ts);

    let mut data_iv = [0u8; 16];
    let mut data_key = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data_iv);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data_key);
    let resp_header = rand::random::<u8>();
    let pad_len = (rand::random::<u8>() % 16) as usize;

    let mut header = vec![1u8];
    header.extend_from_slice(&data_iv);
    header.extend_from_slice(&data_key);
    header.push(resp_header);
    header.push(opt_of(security));
    header.push(((pad_len as u8) << 4) | (security & 0x0f));
    header.push(0);
    header.push(cmd);
    header.extend_from_slice(&dest.port().to_be_bytes());
    match dest {
        Addr::Socket(SocketAddr::V4(a)) => {
            header.push(1);
            header.extend_from_slice(&a.ip().octets());
        }
        Addr::Domain(h, _) => {
            if h.len() > 255 {
                return Err(anyhow!("vmess domain too long"));
            }
            header.push(2);
            header.push(h.len() as u8);
            header.extend_from_slice(h.as_bytes());
        }
        Addr::Socket(SocketAddr::V6(a)) => {
            header.push(3);
            header.extend_from_slice(&a.ip().octets());
        }
    }
    let mut pad = vec![0u8; pad_len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut pad);
    header.extend_from_slice(&pad);
    let checksum = fnv1a32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    let tsb = ts.to_be_bytes();
    let header_iv = md5_of(&[&tsb, &tsb, &tsb, &tsb]);
    let mut header_enc = header.clone();
    Cfb::new(cmd_key(uuid), header_iv).encrypt(&mut header_enc);

    wire.write_all(&auth).await?;
    wire.write_all(&header_enc).await?;
    wire.flush().await?;

    let session = LegacySession::new(security, data_key, data_iv, resp_header);
    if cmd == 2 {
        return Ok((
            Box::pin(tokio::io::empty()) as BoxStream,
            LegacyUdpParts {
                session: Some((wire, session)),
            },
        ));
    }
    let (stream, udp) = legacy_bridge(wire, session, true);
    Ok((stream, udp))
}

pub struct LegacyUdpParts {
    pub session: Option<(BoxStream, LegacySession)>,
}

fn legacy_bridge(
    wire: BoxStream,
    mut session: LegacySession,
    is_client: bool,
) -> (BoxStream, LegacyUdpParts) {
    let stream = bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        // Direction this side writes to the wire / reads from the wire.
        let mut write_dir = if is_client {
            std::mem::replace(&mut session.up, BodyDir::Raw)
        } else {
            std::mem::replace(&mut session.down, BodyDir::Raw)
        };
        let mut read_dir = if is_client {
            std::mem::replace(&mut session.down, BodyDir::Raw)
        } else {
            std::mem::replace(&mut session.up, BodyDir::Raw)
        };
        let mut down_cfb = session.down_cfb.clone();
        let security = session.security;
        let opt = session.opt;
        let resp_header = session.resp_header;
        let mut down_cfb_up = down_cfb.clone();
        let up = tokio::spawn(async move {
            if !is_client {
                // Response header first, CFB(md5 key/iv). For security 1
                // this advances the same CFB stream the chunks use.
                let mut resp = vec![resp_header, opt, 0, 0];
                if security == SEC_AES128CFB {
                    if let BodyDir::Cfb(cfb) = &mut write_dir {
                        cfb.encrypt(&mut resp);
                    }
                } else {
                    down_cfb_up.encrypt(&mut resp);
                }
                if wire_w.write_all(&resp).await.is_err() {
                    return;
                }
                let _ = wire_w.flush().await;
            }
            let mut buf = vec![0u8; 8192];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let frame = match encode_chunk(&mut write_dir, &buf[..n]) {
                            Ok(f) => f,
                            Err(_) => break,
                        };
                        if wire_w.write_all(&frame).await.is_err()
                            || wire_w.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });
        let _up = crate::transport::AbortOnDrop(up);
        if is_client {
            let mut resp = [0u8; 4];
            if wire_r.read_exact(&mut resp).await.is_err() {
                return;
            }
            if security == SEC_AES128CFB {
                if let BodyDir::Cfb(cfb) = &mut read_dir {
                    cfb.decrypt(&mut resp);
                }
            } else {
                down_cfb.decrypt(&mut resp);
            }
            if resp[0] != resp_header {
                tracing::debug!("vmess legacy: response header mismatch");
                return;
            }
        }
        let mut raw_buf = vec![0u8; 8192];
        loop {
            match read_chunk(&mut read_dir, &mut wire_r, &mut raw_buf).await {
                Ok(data) => {
                    if data.is_empty() {
                        break;
                    }
                    if far_w.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = far_w.flush().await;
                }
                Err(_) => break,
            }
        }
        let _ = far_w.shutdown().await;
    });
    (stream, LegacyUdpParts { session: None })
}

/// UDP session over the legacy chunk stream: one chunk per datagram
/// (securities 1/3/4). Security 5 is raw (see module docs).
pub struct LegacyUdpSession {
    dest: Addr,
    // Reader and writer locks are separate: recv() blocks holding the
    // reader lock, send() must still proceed (single-lock version
    // deadlocked any send-after-recv-started pattern).
    reader: tokio::sync::Mutex<LegacyUdpReader>,
    writer: tokio::sync::Mutex<LegacyUdpWriter>,
}

struct LegacyUdpReader {
    wire_r: tokio::io::ReadHalf<BoxStream>,
    down: BodyDir,
    down_cfb: Cfb,
    security: u8,
    resp_header: u8,
    resp_stripped: bool,
}

struct LegacyUdpWriter {
    wire_w: tokio::io::WriteHalf<BoxStream>,
    up: BodyDir,
}

impl LegacyUdpSession {
    pub fn from_parts(parts: LegacyUdpParts, dest: Addr) -> Result<Self> {
        let (wire, mut session) = parts
            .session
            .ok_or_else(|| anyhow!("vmess legacy udp: missing session parts"))?;
        let (wire_r, wire_w) = tokio::io::split(wire);
        Ok(Self {
            dest,
            reader: tokio::sync::Mutex::new(LegacyUdpReader {
                wire_r,
                down: std::mem::replace(&mut session.down, BodyDir::Raw),
                down_cfb: session.down_cfb.clone(),
                security: session.security,
                resp_header: session.resp_header,
                resp_stripped: false,
            }),
            writer: tokio::sync::Mutex::new(LegacyUdpWriter {
                wire_w,
                up: std::mem::replace(&mut session.up, BodyDir::Raw),
            }),
        })
    }
}

#[async_trait]
impl UdpSession for LegacyUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if dest != &self.dest {
            return Err(anyhow!(
                "vmess legacy udp: fixed target session, dest mismatch"
            ));
        }
        if data.len() > 65519 {
            return Err(anyhow!("vmess legacy udp: packet too large"));
        }
        let mut g = self.writer.lock().await;
        let frame = encode_chunk(&mut g.up, data)?;
        g.wire_w.write_all(&frame).await?;
        g.wire_w.flush().await?;
        Ok(())
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut g = self.reader.lock().await;
        if !g.resp_stripped {
            g.resp_stripped = true;
            let mut resp = [0u8; 4];
            g.wire_r.read_exact(&mut resp).await?;
            if g.security == SEC_AES128CFB {
                if let BodyDir::Cfb(cfb) = &mut g.down {
                    cfb.decrypt(&mut resp);
                }
            } else {
                g.down_cfb.decrypt(&mut resp);
            }
            if resp[0] != g.resp_header {
                return Err(anyhow!("vmess legacy udp: response header mismatch"));
            }
        }
        let mut raw_buf = vec![0u8; 65535];
        let LegacyUdpReader { wire_r, down, .. } = &mut *g;
        let data = read_chunk(down, wire_r, &mut raw_buf).await?;
        Ok((self.dest.clone(), data))
    }
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

pub struct LegacyRequest {
    pub dest: Addr,
    pub cmd: u8,
    pub stream: BoxStream,
    pub udp_parts: Option<(BoxStream, LegacySession)>,
}

/// Handle a connection whose first 16 bytes matched a legacy auth.
/// `uuid` is the primary UUID, `ts` the auth timestamp.
pub async fn server_handshake(
    mut wire: BoxStream,
    uuid: [u8; 16],
    ts: u64,
) -> Result<LegacyRequest> {
    let tsb = ts.to_be_bytes();
    let header_iv = md5_of(&[&tsb, &tsb, &tsb, &tsb]);
    let mut cfb = Cfb::new(cmd_key(&uuid), header_iv);
    let mut head = vec![0u8; 41];
    wire.read_exact(&mut head).await?;
    cfb.decrypt(&mut head);
    if head[0] != 1 {
        return Err(anyhow!("vmess legacy bad header version {}", head[0]));
    }
    let mut data_iv = [0u8; 16];
    let mut data_key = [0u8; 16];
    data_iv.copy_from_slice(&head[1..17]);
    data_key.copy_from_slice(&head[17..33]);
    let resp_header = head[33];
    let opt = head[34];
    let pad_len = (head[35] >> 4) as usize;
    let security = head[35] & 0x0f;
    let expected_opt = opt_of(security);
    if !matches!(
        security,
        SEC_AES128CFB | SEC_AES128GCM | SEC_CHACHA | SEC_NONE
    ) {
        return Err(anyhow!(
            "vmess legacy security {security} unsupported (1/3/4/5 only)"
        ));
    }
    if opt != expected_opt {
        return Err(anyhow!(
            "vmess legacy opt 0x{opt:02x} unsupported for security {security} (expected 0x{expected_opt:02x}; chunk masking/global padding/authenticated length not implemented)"
        ));
    }
    let cmd = head[37];
    if cmd != 1 && cmd != 2 {
        return Err(anyhow!("vmess legacy cmd {cmd} unsupported (TCP=1/UDP=2)"));
    }
    let port = u16::from_be_bytes([head[38], head[39]]);
    let atyp = head[40];
    let addr_len = match atyp {
        1 => 4,
        3 => 16,
        2 => {
            let mut len_b = [0u8; 1];
            wire.read_exact(&mut len_b).await?;
            cfb.decrypt(&mut len_b);
            head.extend_from_slice(&len_b);
            len_b[0] as usize
        }
        _ => return Err(anyhow!("vmess legacy bad atyp {atyp}")),
    };
    let rest_len = addr_len + pad_len + 4;
    let mut rest = vec![0u8; rest_len];
    wire.read_exact(&mut rest).await?;
    cfb.decrypt(&mut rest);
    let addr_bytes = &rest[..addr_len];
    let dest = match atyp {
        1 => Addr::Socket(SocketAddr::from((
            [addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]],
            port,
        ))),
        3 => {
            let octets: [u8; 16] = addr_bytes.try_into().unwrap();
            Addr::Socket(SocketAddr::from((octets, port)))
        }
        _ => Addr::Domain(String::from_utf8(addr_bytes.to_vec())?, port),
    };
    let mut full = head.clone();
    full.extend_from_slice(&rest);
    let checksum = u32::from_be_bytes(full[full.len() - 4..].try_into().unwrap());
    if fnv1a32(&full[..full.len() - 4]) != checksum {
        return Err(anyhow!("vmess legacy header checksum mismatch"));
    }
    let session = LegacySession::new(security, data_key, data_iv, resp_header);
    if cmd == 2 {
        return Ok(LegacyRequest {
            dest,
            cmd,
            stream: Box::pin(tokio::io::empty()) as BoxStream,
            udp_parts: Some((wire, session)),
        });
    }
    let (stream, _udp) = legacy_bridge(wire, session, false);
    Ok(LegacyRequest {
        dest,
        cmd,
        stream,
        udp_parts: None,
    })
}

/// Server UDP forwarding for legacy cmd=2: one chunk per datagram.
pub async fn serve_udp(
    req: LegacyRequest,
    inbound_tag: &str,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    let _udp_permit = crate::relay::try_acquire_udp_session()
        .ok_or_else(|| anyhow!("global UDP session quota exceeded"))?;
    let outbound = router.route(inbound_tag, &req.dest).await?;
    let upstream: Arc<dyn UdpSession> = Arc::from(outbound.dial_udp(&req.dest).await?);
    crate::relay::release_pending();
    let (wire, mut session) = req
        .udp_parts
        .ok_or_else(|| anyhow!("vmess legacy udp: missing session parts"))?;
    let (mut wire_r, mut wire_w) = tokio::io::split(wire);
    let security = session.security;
    let opt = session.opt;
    let resp_header = session.resp_header;
    let mut down_dir = std::mem::replace(&mut session.down, BodyDir::Raw);
    let mut up_dir = std::mem::replace(&mut session.up, BodyDir::Raw);
    let mut down_cfb = session.down_cfb;
    let up = upstream.clone();
    let down = tokio::spawn(async move {
        let mut resp = vec![resp_header, opt, 0, 0];
        if security == SEC_AES128CFB {
            if let BodyDir::Cfb(cfb) = &mut down_dir {
                cfb.encrypt(&mut resp);
            }
        } else {
            down_cfb.encrypt(&mut resp);
        }
        if wire_w.write_all(&resp).await.is_err() {
            return;
        }
        let _ = wire_w.flush().await;
        while let Ok((_from, data)) = up.recv().await {
            if data.len() > 65519 {
                continue;
            }
            let frame = match encode_chunk(&mut down_dir, &data) {
                Ok(f) => f,
                Err(_) => break,
            };
            if wire_w.write_all(&frame).await.is_err() || wire_w.flush().await.is_err() {
                break;
            }
        }
    });
    let mut raw_buf = vec![0u8; 65535];
    loop {
        match read_chunk(&mut up_dir, &mut wire_r, &mut raw_buf).await {
            Ok(data) => {
                if data.is_empty() {
                    break;
                }
                if upstream.send(&req.dest, &data).await.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    down.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn alter_chain_and_auth_identify() {
        let uuid = [7u8; 16];
        let chain = alter_chain(&uuid, 4);
        assert_eq!(chain.len(), 5);
        assert_eq!(chain[0], uuid);
        assert_eq!(chain[1], md5_of(&[&uuid, ALTER_SALT]));
        assert_ne!(chain[1], cmd_key(&uuid));
        let auth = legacy_auth(&chain[3], now_secs());
        let (primary, _ts) = identify_auth(&[(uuid, 4)], &auth).unwrap();
        assert_eq!(primary, uuid);
        assert!(identify_auth(&[(uuid, 0)], &auth).is_none());
        let stale = legacy_auth(&chain[1], now_secs() - 3600);
        assert!(identify_auth(&[(uuid, 4)], &stale).is_none());
    }

    #[test]
    fn shake128_mask_vector() {
        // Capture-verified: shake128(data_iv) mask for the 2026-12-28
        // sing-box 1.14.11 VMess legacy aes-128-gcm capture.
        let iv: [u8; 16] = [
            0xba, 0x47, 0x27, 0xcd, 0x94, 0x18, 0x46, 0xda, 0x89, 0x80, 0x70, 0xbd, 0x73, 0x2c,
            0xf9, 0x63,
        ];
        let mut shake = Shake128::new(&iv);
        let mut out = [0u8; 4];
        shake.next_bytes(&mut out);
        assert_eq!(out, [0x45, 0xe1, 0x44, 0x00]);
    }

    #[test]
    fn cfb_roundtrip_partial_blocks() {
        let key = [3u8; 16];
        let iv = [9u8; 16];
        let plain = b"hello vmess legacy world, spanning blocks!!".to_vec();
        let mut enc = Cfb::new(key, iv);
        let mut cipher = plain.clone();
        enc.encrypt(&mut cipher[..5]);
        enc.encrypt(&mut cipher[5..]);
        let mut dec = Cfb::new(key, iv);
        let mut back = cipher.clone();
        dec.decrypt(&mut back[..7]);
        dec.decrypt(&mut back[7..]);
        assert_eq!(back, plain);
    }

    #[tokio::test]
    async fn legacy_tcp_loopback() {
        for security in [SEC_AES128CFB, SEC_NONE, SEC_AES128GCM, SEC_CHACHA] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let uuid = [11u8; 16];
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut auth = [0u8; 16];
                stream.read_exact(&mut auth).await.unwrap();
                let (primary, ts) = identify_auth(&[(uuid, 4)], &auth).unwrap();
                let mut req = server_handshake(Box::pin(stream), primary, ts)
                    .await
                    .unwrap();
                assert_eq!(req.cmd, 1);
                let mut buf = [0u8; 5];
                req.stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello");
                req.stream.write_all(b"world!").await.unwrap();
                req.stream.flush().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            });
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let dest = Addr::Domain("example.com".into(), 443);
            let (mut c, _udp) = client_handshake(Box::pin(tcp), &uuid, 4, security, &dest, 1)
                .await
                .unwrap();
            c.write_all(b"hello").await.unwrap();
            c.flush().await.unwrap();
            let mut buf = [0u8; 6];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                c.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, b"world!", "security {security}");
        }
    }
}
