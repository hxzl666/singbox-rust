//! VMess AEAD client + server (alter_id=0), from public V2Ray VMess AEAD
//! spec. No Concord code used.
//!
//! Implemented: AuthID (AES-128-ECB, hand-written AES), header AEAD with
//! HMAC-SHA256 KDF ("VMess AEAD KDF" path derivation), body chunk AEAD
//! aes-128-gcm / chacha20-poly1305, tls+transport, multi-user server with
//! timestamp+CRC AuthID validation.
//! NOT implemented: alter_id>0 (legacy MD5 auth), security none/zero/legacy,
//! UDP command, chunk masking / global padding / authenticated-length
//! options (opt byte = chunk-stream only). Interop with real V2Ray/Xray
//! servers is unverified; loopback client<->server is tested.
//! Router: crate::route::Router::route(inbound_tag,&Addr)->OutboundRef.

use crate::core::*;
use crate::tls_util::{tls_client, tls_server};
use crate::transport::{bridged, wrap_client, wrap_server};
use aes_gcm::aead::{Aead, KeyInit};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const VMESS_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const SEC_AES128GCM: u8 = 3;
const SEC_CHACHA: u8 = 4;

fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut ctx = md5::Context::new();
    ctx.consume(uuid);
    ctx.consume(VMESS_SALT);
    ctx.compute().0
}

fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"VMess AEAD KDF").unwrap();
    mac.update(key);
    let mut cur = mac.finalize().into_bytes();
    for p in path {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&cur).unwrap();
        mac.update(p);
        cur = mac.finalize().into_bytes();
    }
    cur.into()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

// ----- AES-128 block encrypt (for AuthID ECB), S-box generated via GF(2^8)
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = if a & 0x80 != 0 {
            (a << 1) ^ 0x1b
        } else {
            a << 1
        };
        b >>= 1;
    }
    r
}
fn aes_sbox(x: u8) -> u8 {
    // multiplicative inverse in GF(2^8), then affine transform
    let inv = if x == 0 {
        0
    } else {
        (1..=255u16)
            .map(|i| i as u8)
            .find(|&i| gf_mul(x, i) == 1)
            .unwrap_or(0)
    };
    let mut s = inv;
    for i in 1..=4 {
        s ^= inv.rotate_left(i);
    }
    s ^ 0x63
}
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    // key expansion
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i] = [key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]];
    }
    let mut rcon = 1u8;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [
                aes_sbox(t[1]) ^ rcon,
                aes_sbox(t[2]),
                aes_sbox(t[3]),
                aes_sbox(t[0]),
            ];
            rcon = gf_mul(rcon, 2);
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    // state column-major
    let mut st = [0u8; 16];
    st.copy_from_slice(block);
    let add_rk = |st: &mut [u8; 16], round: usize| {
        for c in 0..4 {
            for r in 0..4 {
                st[c * 4 + r] ^= w[round * 4 + c][r];
            }
        }
    };
    add_rk(&mut st, 0);
    for round in 1..10 {
        for b in st.iter_mut() {
            *b = aes_sbox(*b);
        }
        // shift rows
        let old = st;
        for r in 0..4 {
            for c in 0..4 {
                st[c * 4 + r] = old[((c + r) % 4) * 4 + r];
            }
        }
        // mix columns
        for c in 0..4 {
            let a = [st[c * 4], st[c * 4 + 1], st[c * 4 + 2], st[c * 4 + 3]];
            st[c * 4] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
            st[c * 4 + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
            st[c * 4 + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
            st[c * 4 + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
        }
        add_rk(&mut st, round);
    }
    for b in st.iter_mut() {
        *b = aes_sbox(*b);
    }
    let old = st;
    for r in 0..4 {
        for c in 0..4 {
            st[c * 4 + r] = old[((c + r) % 4) * 4 + r];
        }
    }
    add_rk(&mut st, 10);
    st
}
fn aes128_decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    // Brute inverse via encrypting is not possible; implement decrypt with
    // inverse S-box derived from forward S-box table.
    let mut inv_sbox = [0u8; 256];
    for i in 0..256 {
        inv_sbox[aes_sbox(i as u8) as usize] = i as u8;
    }
    // key expansion (same as encrypt)
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i] = [key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]];
    }
    let mut rcon = 1u8;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [
                aes_sbox(t[1]) ^ rcon,
                aes_sbox(t[2]),
                aes_sbox(t[3]),
                aes_sbox(t[0]),
            ];
            rcon = gf_mul(rcon, 2);
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    let mut st = [0u8; 16];
    st.copy_from_slice(block);
    let add_rk = |st: &mut [u8; 16], round: usize| {
        for c in 0..4 {
            for r in 0..4 {
                st[c * 4 + r] ^= w[round * 4 + c][r];
            }
        }
    };
    add_rk(&mut st, 10);
    for round in (1..10).rev() {
        // inv shift rows
        let old = st;
        for r in 0..4 {
            for c in 0..4 {
                st[c * 4 + r] = old[((c + 4 - r) % 4) * 4 + r];
            }
        }
        for b in st.iter_mut() {
            *b = inv_sbox[*b as usize];
        }
        add_rk(&mut st, round);
        // inv mix columns
        for c in 0..4 {
            let a = [st[c * 4], st[c * 4 + 1], st[c * 4 + 2], st[c * 4 + 3]];
            st[c * 4] = gf_mul(a[0], 14) ^ gf_mul(a[1], 11) ^ gf_mul(a[2], 13) ^ gf_mul(a[3], 9);
            st[c * 4 + 1] =
                gf_mul(a[0], 9) ^ gf_mul(a[1], 14) ^ gf_mul(a[2], 11) ^ gf_mul(a[3], 13);
            st[c * 4 + 2] =
                gf_mul(a[0], 13) ^ gf_mul(a[1], 9) ^ gf_mul(a[2], 14) ^ gf_mul(a[3], 11);
            st[c * 4 + 3] =
                gf_mul(a[0], 11) ^ gf_mul(a[1], 13) ^ gf_mul(a[2], 9) ^ gf_mul(a[3], 14);
        }
    }
    let old = st;
    for r in 0..4 {
        for c in 0..4 {
            st[c * 4 + r] = old[((c + 4 - r) % 4) * 4 + r];
        }
    }
    for b in st.iter_mut() {
        *b = inv_sbox[*b as usize];
    }
    add_rk(&mut st, 0);
    st
}

fn make_auth_id(cmd_key: &[u8; 16]) -> [u8; 16] {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&ts.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut plain[8..12]);
    let crc = crc32(&plain[..12]);
    plain[12..].copy_from_slice(&crc.to_be_bytes());
    aes128_encrypt_block(cmd_key, &plain)
}
fn check_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> bool {
    let plain = aes128_decrypt_block(cmd_key, auth_id);
    let crc = u32::from_be_bytes(plain[12..].try_into().unwrap());
    if crc32(&plain[..12]) != crc {
        return false;
    }
    let ts = u64::from_be_bytes(plain[..8].try_into().unwrap());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ts.abs_diff(now) <= 120
}

// ----- body chunk AEAD -----
#[derive(Clone)]
struct BodyCipher {
    security: u8,
    key: Vec<u8>, // 16 aes / 32 chacha
    iv: [u8; 16],
}
impl BodyCipher {
    fn new(security: u8, data_key: &[u8; 16], data_iv: &[u8; 16]) -> Self {
        let key = if security == SEC_CHACHA {
            let h1 = md5::compute(data_key).0;
            let h2 = md5::compute(h1).0;
            let mut k = h1.to_vec();
            k.extend_from_slice(&h2);
            k
        } else {
            data_key.to_vec()
        };
        Self {
            security,
            key,
            iv: *data_iv,
        }
    }
    fn nonce(&self, counter: u16) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&counter.to_be_bytes());
        n[2..].copy_from_slice(&self.iv[2..12]);
        n
    }
    fn encrypt(&self, counter: u16, plain: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce(counter);
        let out = if self.security == SEC_CHACHA {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plain)
        } else {
            aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plain)
        };
        out.map_err(|e| anyhow!("vmess body encrypt: {e}"))
    }
    fn decrypt(&self, counter: u16, cipher: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce(counter);
        let out = if self.security == SEC_CHACHA {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), cipher)
        } else {
            aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), cipher)
        };
        out.map_err(|_| anyhow!("vmess body decrypt failed"))
    }
}

fn vmess_bridge(
    wire: BoxStream,
    enc: BodyCipher,
    dec: BodyCipher,
    first_plain: Vec<u8>,
    strip_prefix: usize,
) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let up = tokio::spawn(async move {
            let mut counter: u16 = 0;
            let mut pending = first_plain;
            let mut buf = vec![0u8; 8192];
            loop {
                let data: Vec<u8> = if !pending.is_empty() {
                    std::mem::take(&mut pending)
                } else {
                    match far_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf[..n].to_vec(),
                    }
                };
                for chunk in data.chunks(8192) {
                    let enc_data = match enc.encrypt(counter, chunk) {
                        Ok(x) => x,
                        Err(_) => return,
                    };
                    counter = counter.wrapping_add(1);
                    if wire_w
                        .write_all(&(enc_data.len() as u16).to_be_bytes())
                        .await
                        .is_err()
                        || wire_w.write_all(&enc_data).await.is_err()
                        || wire_w.flush().await.is_err()
                    {
                        return;
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });
        let mut counter: u16 = 0;
        let mut to_strip = strip_prefix;
        loop {
            let len = match wire_r.read_u16().await {
                Ok(x) => x as usize,
                Err(_) => break,
            };
            if len < 16 || len > 65535 {
                break;
            }
            let mut enc_data = vec![0u8; len];
            if wire_r.read_exact(&mut enc_data).await.is_err() {
                break;
            }
            let plain = match dec.decrypt(counter, &enc_data) {
                Ok(x) => x,
                Err(_) => break,
            };
            counter = counter.wrapping_add(1);
            let plain: &[u8] = if to_strip > 0 {
                let skip = std::cmp::min(to_strip, plain.len());
                to_strip -= skip;
                &plain[skip..]
            } else {
                &plain
            };
            if !plain.is_empty() && far_w.write_all(plain).await.is_err() {
                break;
            }
        }
        let _ = far_w.shutdown().await;
        up.abort();
    })
}

fn parse_uuid(sv: &str) -> Result<[u8; 16]> {
    Ok(*uuid::Uuid::parse_str(sv)
        .map_err(|_| anyhow!("bad uuid: {sv}"))?
        .as_bytes())
}
fn security_of(v: &Value) -> Result<u8> {
    match s(v, "security").unwrap_or("auto") {
        "auto" | "aes-128-gcm" => Ok(SEC_AES128GCM),
        "chacha20-poly1305" => Ok(SEC_CHACHA),
        other => Err(anyhow!(
            "vmess security {other} unsupported (aes-128-gcm/chacha20-poly1305 only)"
        )),
    }
}

struct VmessOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    uuid: [u8; 16],
    security: u8,
}
#[async_trait]
impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "vmess"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let addr = self.server.resolve().await?;
        let mut wire = Box::pin(TcpStream::connect(addr).await?) as BoxStream;
        wire = tls_client(
            wire,
            &self.cfg.get("tls").cloned().unwrap_or(Value::Null),
            &self.server.host(),
        )
        .await?;
        wire = wrap_client(
            wire,
            &self.cfg.get("transport").cloned().unwrap_or(Value::Null),
            &self.server,
        )
        .await?;

        let ck = cmd_key(&self.uuid);
        let auth_id = make_auth_id(&ck);
        let mut data_iv = [0u8; 16];
        let mut data_key = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut data_iv);
        rand::thread_rng().fill_bytes(&mut data_key);
        let resp_header = rand::random::<u8>();

        // header plain
        let mut header = vec![1u8];
        header.extend_from_slice(&data_iv);
        header.extend_from_slice(&data_key);
        header.push(resp_header);
        header.push(0x01); // opt: chunk stream
        header.push(self.security);
        header.push(0); // reserved
        header.push(1); // cmd TCP
        header.extend_from_slice(&dest.port().to_be_bytes());
        match dest {
            Addr::Socket(SocketAddr::V4(a)) => {
                header.push(1);
                header.extend_from_slice(&a.ip().octets());
            }
            Addr::Domain(h, _) => {
                header.push(2);
                header.push(h.len() as u8);
                header.extend_from_slice(h.as_bytes());
            }
            Addr::Socket(SocketAddr::V6(a)) => {
                header.push(3);
                header.extend_from_slice(&a.ip().octets());
            }
        }
        let pad_len = (rand::random::<u8>() % 16) as usize;
        let mut pad = vec![0u8; pad_len];
        rand::thread_rng().fill_bytes(&mut pad);
        header.extend_from_slice(&pad);
        let checksum = fnv1a32(&header);
        header.extend_from_slice(&checksum.to_be_bytes());

        let mut nonce = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut nonce);
        let len_key = kdf(&ck, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]);
        let len_nonce = kdf(&ck, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]);
        let header_key = kdf(&ck, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
        let header_nonce = kdf(&ck, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
        let len_enc = aes_gcm::Aes128Gcm::new_from_slice(&len_key[..16])
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(&len_nonce[..12]),
                (header.len() as u16).to_be_bytes().as_slice(),
            )
            .map_err(|e| anyhow!("vmess header len encrypt: {e}"))?;
        let header_enc = aes_gcm::Aes128Gcm::new_from_slice(&header_key[..16])
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(&header_nonce[..12]),
                header.as_slice(),
            )
            .map_err(|e| anyhow!("vmess header encrypt: {e}"))?;
        let mut wire_head = auth_id.to_vec();
        wire_head.extend_from_slice(&len_enc);
        wire_head.extend_from_slice(&nonce);
        wire_head.extend_from_slice(&header_enc);
        wire.write_all(&wire_head).await?;

        let enc = BodyCipher::new(self.security, &data_key, &data_iv);
        let resp_key_full = Sha256::digest(data_key);
        let resp_iv_full = Sha256::digest(data_iv);
        let mut resp_key = [0u8; 16];
        let mut resp_iv = [0u8; 16];
        resp_key.copy_from_slice(&resp_key_full[..16]);
        resp_iv.copy_from_slice(&resp_iv_full[..16]);
        let dec = BodyCipher::new(self.security, &resp_key, &resp_iv);
        // strip 4-byte response header from decrypted downlink
        Ok(vmess_bridge(wire, enc, dec, Vec::new(), 4))
    }
}

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "vmess" {
        return Ok(None);
    }
    if u(v, "alter_id").unwrap_or(0) != 0 {
        return Err(anyhow!("vmess alter_id>0 unsupported (AEAD only)"));
    }
    Ok(Some(Arc::new(VmessOutbound {
        tag: tag_of(v),
        cfg: v.clone(),
        server: server_addr(v)?,
        uuid: parse_uuid(s(v, "uuid").ok_or_else(|| anyhow!("vmess: missing uuid"))?)?,
        security: security_of(v)?,
    })))
}

async fn handle_vmess(
    mut stream: BoxStream,
    inbound_tag: &str,
    uuids: Vec<[u8; 16]>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let mut auth_id = [0u8; 16];
    stream.read_exact(&mut auth_id).await?;
    let mut len_enc = [0u8; 18];
    stream.read_exact(&mut len_enc).await?;
    let mut nonce = [0u8; 8];
    stream.read_exact(&mut nonce).await?;
    // identify user
    let mut found: Option<([u8; 16], usize)> = None;
    for uuid in &uuids {
        let ck = cmd_key(uuid);
        if !check_auth_id(&ck, &auth_id) {
            continue;
        }
        let len_key = kdf(&ck, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]);
        let len_nonce = kdf(&ck, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]);
        if let Ok(len_plain) = aes_gcm::Aes128Gcm::new_from_slice(&len_key[..16])
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(&len_nonce[..12]),
                len_enc.as_slice(),
            )
        {
            if len_plain.len() == 2 {
                let hlen = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                if (41..=1024).contains(&hlen) {
                    found = Some((ck, hlen));
                    break;
                }
            }
        }
    }
    let (ck, hlen) = found.ok_or_else(|| anyhow!("vmess auth failed"))?;
    let mut header_enc = vec![0u8; hlen + 16];
    stream.read_exact(&mut header_enc).await?;
    let header_key = kdf(&ck, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
    let header_nonce = kdf(&ck, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
    let header = aes_gcm::Aes128Gcm::new_from_slice(&header_key[..16])
        .unwrap()
        .decrypt(
            aes_gcm::Nonce::from_slice(&header_nonce[..12]),
            header_enc.as_slice(),
        )
        .map_err(|_| anyhow!("vmess header decrypt failed"))?;
    if header.len() < 41 || header[0] != 1 {
        return Err(anyhow!("vmess bad header"));
    }
    let checksum = u32::from_be_bytes(header[header.len() - 4..].try_into().unwrap());
    if fnv1a32(&header[..header.len() - 4]) != checksum {
        return Err(anyhow!("vmess header checksum mismatch"));
    }
    let mut data_iv = [0u8; 16];
    let mut data_key = [0u8; 16];
    data_iv.copy_from_slice(&header[1..17]);
    data_key.copy_from_slice(&header[17..33]);
    let resp_header = header[33];
    let security = header[35];
    if security != SEC_AES128GCM && security != SEC_CHACHA {
        return Err(anyhow!("vmess security {security} unsupported"));
    }
    let cmd = header[37];
    if cmd != 1 {
        return Err(anyhow!("vmess cmd {cmd} unsupported (TCP only)"));
    }
    let port = u16::from_be_bytes([header[38], header[39]]);
    let atyp = header[40];
    let dest = match atyp {
        1 => {
            let ip: [u8; 4] = header[41..45]
                .try_into()
                .map_err(|_| anyhow!("vmess addr"))?;
            Addr::Socket(SocketAddr::from((ip, port)))
        }
        2 => {
            let len = header[41] as usize;
            let host = String::from_utf8(header[42..42 + len].to_vec())?;
            Addr::Domain(host, port)
        }
        3 => {
            let ip: [u8; 16] = header[41..57]
                .try_into()
                .map_err(|_| anyhow!("vmess addr"))?;
            Addr::Socket(SocketAddr::from((ip, port)))
        }
        _ => return Err(anyhow!("vmess bad atyp {atyp}")),
    };
    let dec = BodyCipher::new(security, &data_key, &data_iv);
    let resp_key_full = Sha256::digest(data_key);
    let resp_iv_full = Sha256::digest(data_iv);
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    resp_iv.copy_from_slice(&resp_iv_full[..16]);
    let enc = BodyCipher::new(security, &resp_key, &resp_iv);
    let resp_plain = vec![resp_header, 0x01, 0, 0];
    let bridged_stream = vmess_bridge(stream, enc, dec, resp_plain, 0);
    crate::proto_ss::route_and_copy(&router, inbound_tag, &dest, bridged_stream).await
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    if kind_of(&v) != "vmess" {
        return Ok(None);
    }
    let mut uuids = Vec::new();
    if let Some(x) = s(&v, "uuid") {
        uuids.push(parse_uuid(x)?);
    }
    for user in arr(&v, "users") {
        if u(user, "alter_id").unwrap_or(0) != 0 {
            return Err(anyhow!("vmess inbound alter_id>0 unsupported"));
        }
        if let Some(x) = s(user, "uuid") {
            uuids.push(parse_uuid(x)?);
        }
    }
    if uuids.is_empty() {
        return Err(anyhow!("vmess inbound: no users"));
    }
    let listen = s(&v, "listen").unwrap_or("0.0.0.0");
    let port =
        u(&v, "listen_port").ok_or_else(|| anyhow!("vmess inbound: missing listen_port"))? as u16;
    let listener = TcpListener::bind(format!("{listen}:{port}").parse::<SocketAddr>()?).await?;
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let v = v.clone();
        let uuids = uuids.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let result: Result<()> = async {
                let mut stream = Box::pin(tcp) as BoxStream;
                stream = tls_server(stream, &v.get("tls").cloned().unwrap_or(Value::Null)).await?;
                stream = wrap_server(stream, &v.get("transport").cloned().unwrap_or(Value::Null))
                    .await?;
                handle_vmess(stream, &tag_of(&v), uuids, router).await
            }
            .await;
            if let Err(e) = result {
                tracing::debug!("vmess inbound conn ended: {e}");
            }
        });
    }
}


/// Handle one already-accepted stream as a vmess inbound connection
/// (used for shadowtls inbound `detour` injection).
pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let mut uuids = Vec::new();
    if let Some(x) = s(v, "uuid") {
        uuids.push(parse_uuid(x)?);
    }
    for user in arr(v, "users") {
        if let Some(x) = s(user, "uuid") {
            uuids.push(parse_uuid(x)?);
        }
    }
    if uuids.is_empty() {
        return Err(anyhow!("vmess inbound: no users"));
    }
    let mut stream = stream;
    stream = tls_server(stream, &v.get("tls").cloned().unwrap_or(Value::Null)).await?;
    stream = wrap_server(stream, &v.get("transport").cloned().unwrap_or(Value::Null)).await?;
    handle_vmess(stream, &tag_of(v), uuids, router).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aes128_known_vector() {
        // FIPS-197 example
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ct = aes128_encrypt_block(&key, &pt);
        assert_eq!(hex::encode(ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes128_decrypt_block(&key, &ct), pt);
    }
}
