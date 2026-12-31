//! VMess AEAD client + server (alter_id=0), from public V2Ray VMess AEAD
//! spec.
//!
//! Implemented:
//! - AuthID (AES-128-ECB, hand-written AES), header AEAD with HMAC-SHA256 KDF
//!   ("VMess AEAD KDF" path derivation), body chunk AEAD `aes-128-gcm` /
//!   `chacha20-poly1305`, tls+transport, multi-user server with timestamp+CRC
//!   AuthID validation.
//! - TCP command (`cmd = 1`) and UDP command (`cmd = 2`, outbound `dial_udp` +
//!   inbound UDP forwarding via `Router::route` + `Outbound::dial_udp`, fixed
//!   target per session with mismatch rejection, one AEAD body chunk per UDP
//!   datagram with NO extra inner length prefix per V2Ray/sing-vmess spec,
//!   >65519-byte packets rejected).
//!
//! `alter_id > 0` legacy protocol lives in proto_vmess_legacy.rs
//! (HMAC-MD5 auth, AES-128-CFB header/body, security aes-128-cfb/none).
//! NOT implemented (explicit errors where configured, never faked):
//! - `security` zero/legacy names, AEAD body securities with alter_id>0.
//! - `cmd = 3` (Mux), `multiplex`, chunk masking (`Opt(M)`) / global padding
//!   (`Opt(P)` / `global_padding`) / authenticated-length (`Opt(A)` /
//!   `authenticated_length`) options (opt byte = chunk-stream `0x01` only).
//! - XUDP / PacketAddr (`packet_encoding`) multi-destination UDP over a single
//!   VMess stream.
//! - NOTE (pre-existing response header limitation): the 4-byte VMess response
//!   header is carried inside AEAD body chunk 0 rather than separate AEAD
//!   response-header KDF framing (`"AEAD Resp Header Len Key"` / `"AEAD Resp
//!   Header Key"`). TCP interop verified 2026-12-23 against sing-box 1.14.11
//!   both directions despite this; UDP cmd=2 accepted by Xray 26.12.22
//!   (full round-trip blocked by sandbox UDP sendto seccomp).
//!
//! Router: crate::route::Router::route(inbound_tag,&Addr)->OutboundRef.

use crate::core::*;
use crate::tls_util::{tls_accept, tls_client, TlsAccept};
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
use tokio::net::TcpListener;

const VMESS_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const SEC_AES128GCM: u8 = 3;
const SEC_CHACHA: u8 = 4;
const VMESS_UDP_MAX_PACKET: usize = u16::MAX as usize - 16; // 65519B plain + 16B AEAD tag = 65535B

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
        // Guarded: pump abort (near drop) must not detach this sub-pump.
        let _up = crate::transport::AbortOnDrop(up);
        let mut counter: u16 = 0;
        let mut to_strip = strip_prefix;
        while let Ok(x) = wire_r.read_u16().await {
            let len = x as usize;
            if !(16..=65535).contains(&len) {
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
    })
}

fn parse_uuid(sv: &str) -> Result<[u8; 16]> {
    Ok(*uuid::Uuid::parse_str(sv)
        .map_err(|_| anyhow!("bad uuid: {sv}"))?
        .as_bytes())
}
fn obj_strict<'a>(v: &'a Value, k: &str, ctx: &str) -> Result<Option<&'a Value>> {
    if !v.is_object() && !v.is_null() {
        return Err(anyhow!("{ctx} must be an object, got {v}"));
    }
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(o) if o.is_object() => Ok(Some(o)),
        Some(other) => Err(anyhow!("{ctx} {k} must be an object, got {other}")),
    }
}

fn security_of_str(sec: &str) -> Result<u8> {
    match sec {
        "auto" | "aes-128-gcm" => Ok(SEC_AES128GCM),
        "chacha20-poly1305" => Ok(SEC_CHACHA),
        other => Err(anyhow!(
            "vmess security {other} unsupported (aes-128-gcm/chacha20-poly1305 only)"
        )),
    }
}

fn security_of(v: &Value) -> Result<u8> {
    security_of_str(s_strict(v, "security", "vmess outbound")?.unwrap_or("auto"))
}

/// Explicit `security` value semantics: AEAD names for
/// alter_id == 0, the legacy name set for alter_id > 0. Absent /
/// null is the builder default ("auto"); an explicit "" is not a
/// valid name in either branch and rejects, like the builder.
fn check_security(sec: Option<&str>, alter_id: u64) -> Result<()> {
    match sec {
        None => Ok(()),
        Some(s) if alter_id > 0 => {
            crate::proto_vmess_legacy::security_of_legacy(s)?;
            Ok(())
        }
        Some(s) => {
            security_of_str(s)?;
            Ok(())
        }
    }
}

/// `validate_config` entry point (outbound): shares the exact
/// required-field, UUID, alter_id, security, common cfg, REALITY, and
/// xhttp checks with `build_outbound`.
pub(crate) fn validate_outbound_semantics(v: &Value) -> Result<()> {
    parse_vmess_outbound_cfg(v).map(|_| ())
}

/// `validate_config` entry point (inbound): shares `parse_vmess_inbound_cfg`
/// so `validate_config`, `Engine::new`, `check`, `serve_inbound`, and
/// `handle_stream` enforce identical users/UUID/alter_id/security/TLS checks.
pub(crate) fn validate_inbound_semantics(v: &Value) -> Result<()> {
    parse_vmess_inbound_cfg(v).map(|_| ())
}

fn validate_vmess_common_cfg(v: &Value, inbound: bool) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("vmess config must be an object, got {v}"));
    }
    if let Some(tls) = obj_strict(v, "tls", "vmess")? {
        crate::tls_util::validate_tls_fields_for_side(tls, inbound)?;
        crate::tls_util::validate_utls(tls)?;
        if inbound && crate::tls_util::utls_enabled(tls) {
            return Err(anyhow!(
                "vmess inbound: tls.utls is client-only and not supported on inbounds"
            ));
        }
    }
    if let Some(tr) = obj_strict(v, "transport", "vmess")? {
        let _ = s_strict(tr, "type", "vmess transport")?;
        if crate::xhttp::is_xhttp_transport(tr) {
            let tls = v.get("tls").cloned().unwrap_or(Value::Null);
            if inbound {
                crate::xhttp::validate_inbound(tr, &tls)?;
            } else {
                crate::xhttp::validate(tr, &tls)?;
            }
        }
    }
    if let Some(m) = obj_strict(v, "multiplex", "vmess")? {
        if b_strict(m, "enabled", "vmess multiplex")? {
            return Err(anyhow!("vmess multiplex is unsupported in this kernel"));
        }
    }
    if b_strict(v, "global_padding", "vmess")? {
        return Err(anyhow!(
            "vmess global_padding is unsupported in this kernel"
        ));
    }
    if b_strict(v, "authenticated_length", "vmess")? {
        return Err(anyhow!(
            "vmess authenticated_length is unsupported in this kernel"
        ));
    }
    if let Some(pe) = s_strict(v, "packet_encoding", "vmess")? {
        if !pe.trim().is_empty() {
            return Err(anyhow!(
                "vmess packet_encoding '{pe}' unsupported (XUDP/PacketAddr not implemented; omit packet_encoding for cmd=2 UDP)"
            ));
        }
    }
    Ok(())
}

struct VmessOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    uuid: [u8; 16],
    security: u8,
    alter_id: u32,
}

impl VmessOutbound {
    async fn dial_wire(&self, _dest: &Addr) -> Result<BoxStream> {
        // xhttp owns dialing (H2/H3 ALPN + session legs); pre-dialing
        // TCP+TLS here would negotiate the wrong protocol.
        let transport = self.cfg.get("transport").cloned().unwrap_or(Value::Null);
        if crate::xhttp::is_xhttp_transport(&transport) {
            return crate::xhttp::dial(
                &transport,
                &self.cfg.get("tls").cloned().unwrap_or(Value::Null),
                &self.server,
            )
            .await;
        }
        let addr = self.server.resolve().await?;
        let mut wire = Box::pin(connect_tcp(addr).await?) as BoxStream;
        let mut tr = self.cfg.get("transport").cloned().unwrap_or(Value::Null);
        let tls = crate::transport::client_tls_for_transport(
            &self.cfg.get("tls").cloned().unwrap_or(Value::Null),
            &tr,
        );
        wire = tls_client(wire, &tls, &self.server.host()).await?;
        // HTTP transport must know TLS is on (H2 vs HTTP/1.1 raw);
        // xhttp legs need it to re-dial. Same injection as VLESS.
        if let Some(obj) = tr.as_object_mut() {
            obj.insert("_tls_cfg".into(), tls);
            obj.insert("_sni".into(), Value::String(self.server.host()));
        }
        wire = wrap_client(wire, &tr, &self.server).await?;
        Ok(wire)
    }

    async fn dial_wire_handshake(
        &self,
        dest: &Addr,
        cmd: u8,
    ) -> Result<(BoxStream, BodyCipher, BodyCipher)> {
        if let Addr::Domain(h, _) = dest {
            if h.len() > u8::MAX as usize {
                return Err(anyhow!("vmess domain too long: {} > 255", h.len()));
            }
        }
        let mut wire = self.dial_wire(dest).await?;

        let ck = cmd_key(&self.uuid);
        let auth_id = make_auth_id(&ck);
        let mut data_iv = [0u8; 16];
        let mut data_key = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut data_iv);
        rand::thread_rng().fill_bytes(&mut data_key);
        let resp_header = rand::random::<u8>();

        let pad_len = (rand::random::<u8>() % 16) as usize;

        // header plain
        let mut header = vec![1u8];
        header.extend_from_slice(&data_iv);
        header.extend_from_slice(&data_key);
        header.push(resp_header);
        header.push(0x01); // opt: chunk stream
        header.push(((pad_len as u8) << 4) | (self.security & 0x0f));
        header.push(0); // reserved
        header.push(cmd); // 1=TCP, 2=UDP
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
        wire.flush().await?;

        let enc = BodyCipher::new(self.security, &data_key, &data_iv);
        let resp_key_full = Sha256::digest(data_key);
        let resp_iv_full = Sha256::digest(data_iv);
        let mut resp_key = [0u8; 16];
        let mut resp_iv = [0u8; 16];
        resp_key.copy_from_slice(&resp_key_full[..16]);
        resp_iv.copy_from_slice(&resp_iv_full[..16]);
        let dec = BodyCipher::new(self.security, &resp_key, &resp_iv);
        Ok((wire, enc, dec))
    }
}

/// VMess UDP (`cmd = 2`) session: per V2Ray / sing-vmess ChunkStream UDP spec,
/// each AEAD body chunk (`[u16 BE enc_len][AEAD(nonce, payload)]`) carries
/// exactly one UDP datagram with NO extra inner length prefix.
struct VmessUdpSession {
    dest: Addr,
    enc: BodyCipher,
    dec: BodyCipher,
    reader: tokio::sync::Mutex<(tokio::io::ReadHalf<BoxStream>, u16, bool)>,
    writer: tokio::sync::Mutex<(tokio::io::WriteHalf<BoxStream>, u16)>,
}

async fn vmess_write_chunk<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    enc: &BodyCipher,
    counter: &mut u16,
    plain: &[u8],
) -> Result<()> {
    if plain.len() > VMESS_UDP_MAX_PACKET {
        return Err(anyhow!(
            "vmess udp packet too large: {} > {}",
            plain.len(),
            VMESS_UDP_MAX_PACKET
        ));
    }
    let enc_data = enc.encrypt(*counter, plain)?;
    *counter = counter.wrapping_add(1);
    w.write_all(&(enc_data.len() as u16).to_be_bytes()).await?;
    w.write_all(&enc_data).await?;
    w.flush().await?;
    Ok(())
}

async fn vmess_read_chunk<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    dec: &BodyCipher,
    counter: &mut u16,
) -> Result<Vec<u8>> {
    let len = r.read_u16().await? as usize;
    if len < 16 {
        return Err(anyhow!("vmess udp chunk too short: {len}"));
    }
    let mut enc_data = vec![0u8; len];
    r.read_exact(&mut enc_data).await?;
    let plain = dec.decrypt(*counter, &enc_data)?;
    *counter = counter.wrapping_add(1);
    Ok(plain)
}

#[async_trait]
impl UdpSession for VmessUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if dest != &self.dest {
            return Err(anyhow!(
                "vmess udp (cmd=2) session is bound to fixed dest {}, cannot send to {dest} (XUDP/PacketAddr not implemented)",
                self.dest
            ));
        }
        let mut g = self.writer.lock().await;
        let (w, counter) = &mut *g;
        vmess_write_chunk(w, &self.enc, counter, data).await
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut g = self.reader.lock().await;
        let (r, counter, resp_stripped) = &mut *g;
        loop {
            let plain = vmess_read_chunk(r, &self.dec, counter).await?;
            if !*resp_stripped {
                *resp_stripped = true;
                if plain.len() < 4 {
                    return Err(anyhow!("vmess udp: truncated response header chunk"));
                }
                if plain.len() == 4 {
                    // Dedicated 4-byte response header chunk; read next chunk for UDP datagram
                    continue;
                }
                return Ok((self.dest.clone(), plain[4..].to_vec()));
            }
            return Ok((self.dest.clone(), plain));
        }
    }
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
        if self.alter_id > 0 {
            let wire = self.dial_wire(dest).await?;
            let (stream, _udp) = crate::proto_vmess_legacy::client_handshake(
                wire,
                &self.uuid,
                self.alter_id,
                self.security,
                dest,
                1,
            )
            .await?;
            return Ok(stream);
        }
        let (wire, enc, dec) = self.dial_wire_handshake(dest, 1).await?;
        // strip 4-byte response header from decrypted downlink
        Ok(vmess_bridge(wire, enc, dec, Vec::new(), 4))
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if self.alter_id > 0 {
            let wire = self.dial_wire(dest).await?;
            let (_stream, udp) = crate::proto_vmess_legacy::client_handshake(
                wire,
                &self.uuid,
                self.alter_id,
                self.security,
                dest,
                2,
            )
            .await?;
            return Ok(Box::new(
                crate::proto_vmess_legacy::LegacyUdpSession::from_parts(udp, dest.clone())?,
            ));
        }
        let (wire, enc, dec) = self.dial_wire_handshake(dest, 2).await?;
        let (r, w) = tokio::io::split(wire);
        Ok(Box::new(VmessUdpSession {
            dest: dest.clone(),
            enc,
            dec,
            reader: tokio::sync::Mutex::new((r, 0, false)),
            writer: tokio::sync::Mutex::new((w, 0)),
        }))
    }
}

fn parse_vmess_outbound_cfg(v: &Value) -> Result<VmessOutbound> {
    validate_vmess_common_cfg(v, false)?;
    let _ = s_strict(v, "tag", "vmess outbound")?;
    crate::reality::validate_outbound(v)?;
    let alter_id = u_strict_range(v, "alter_id", "vmess outbound", 0, 1024)?.unwrap_or(0);
    let security = if alter_id > 0 {
        crate::proto_vmess_legacy::security_of_legacy(
            s_strict(v, "security", "vmess outbound")?.unwrap_or("auto"),
        )?
    } else {
        security_of(v)?
    };
    let server = server_addr(v)?;
    if server.port() == 0 {
        return Err(anyhow!(
            "vmess outbound server_port must be in 1..=65535, got 0"
        ));
    }
    let uuid_str = s_strict(v, "uuid", "vmess outbound")?
        .ok_or_else(|| anyhow!("vmess outbound: missing uuid"))?;
    Ok(VmessOutbound {
        tag: tag_of(v),
        cfg: v.clone(),
        server,
        uuid: parse_uuid(uuid_str)?,
        security,
        alter_id: alter_id as u32,
    })
}

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "vmess" {
        return Ok(None);
    }
    let ob = parse_vmess_outbound_cfg(v)?;
    crate::validate::validate_outbound_schema_for_kind("vmess", v, "vmess outbound")?;
    Ok(Some(Arc::new(ob)))
}

struct ParsedVmessHeader {
    data_iv: [u8; 16],
    data_key: [u8; 16],
    resp_header: u8,
    security: u8,
    cmd: u8,
    dest: Addr,
}

fn parse_vmess_header(header: &[u8]) -> Result<ParsedVmessHeader> {
    if header.len() < 45 || header[0] != 1 {
        return Err(anyhow!("vmess bad header"));
    }
    let checksum = u32::from_be_bytes(header[header.len() - 4..].try_into().unwrap());
    if fnv1a32(&header[..header.len() - 4]) != checksum {
        return Err(anyhow!("vmess header checksum mismatch"));
    }
    let body_end = header.len() - 4;
    let mut data_iv = [0u8; 16];
    let mut data_key = [0u8; 16];
    data_iv.copy_from_slice(&header[1..17]);
    data_key.copy_from_slice(&header[17..33]);
    let resp_header = header[33];
    let opt = header[34];
    if (opt & !0x01) != 0 {
        return Err(anyhow!(
            "vmess unsupported opt flags 0x{opt:02x} (only chunk stream 0x01 supported)"
        ));
    }
    let padding_len = (header[35] >> 4) as usize;
    let security = header[35] & 0x0f;
    if security != SEC_AES128GCM && security != SEC_CHACHA {
        return Err(anyhow!("vmess security {security} unsupported"));
    }
    let cmd = header[37];
    if cmd != 1 && cmd != 2 {
        return Err(anyhow!("vmess cmd {cmd} unsupported (TCP=1 / UDP=2 only)"));
    }
    let port = u16::from_be_bytes([header[38], header[39]]);
    let atyp = header[40];
    let (dest, addr_end) = match atyp {
        1 => {
            if body_end < 45 {
                return Err(anyhow!("vmess truncated ipv4 addr"));
            }
            let ip: [u8; 4] = header[41..45].try_into().unwrap();
            (Addr::Socket(SocketAddr::from((ip, port))), 45)
        }
        2 => {
            if body_end < 42 {
                return Err(anyhow!("vmess truncated domain len"));
            }
            let len = header[41] as usize;
            if body_end < 42 + len {
                return Err(anyhow!("vmess truncated domain addr"));
            }
            let host = String::from_utf8(header[42..42 + len].to_vec())?;
            (Addr::Domain(host, port), 42 + len)
        }
        3 => {
            if body_end < 57 {
                return Err(anyhow!("vmess truncated ipv6 addr"));
            }
            let ip: [u8; 16] = header[41..57].try_into().unwrap();
            (Addr::Socket(SocketAddr::from((ip, port))), 57)
        }
        _ => return Err(anyhow!("vmess bad atyp {atyp}")),
    };
    let expected_len = addr_end + padding_len + 4;
    if header.len() != expected_len {
        return Err(anyhow!(
            "vmess header length mismatch: got {}, expected {} (addr_end={addr_end}, padding_len={padding_len})",
            header.len(),
            expected_len
        ));
    }
    Ok(ParsedVmessHeader {
        data_iv,
        data_key,
        resp_header,
        security,
        cmd,
        dest,
    })
}

async fn handle_vmess(
    mut stream: BoxStream,
    inbound_tag: &str,
    uuids: Vec<[u8; 16]>,
    legacy_users: Vec<([u8; 16], u32)>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let mut auth_id = [0u8; 16];
    stream.read_exact(&mut auth_id).await?;
    // Legacy (alter_id>0) vs AEAD discrimination on the 16-byte auth:
    // a legacy HMAC-MD5 match takes the legacy path; anything else is
    // treated as an AEAD AuthID (and rejected there if invalid).
    if !legacy_users.is_empty() {
        if let Some((id, ts)) = crate::proto_vmess_legacy::identify_auth(&legacy_users, &auth_id) {
            let req = crate::proto_vmess_legacy::server_handshake(stream, id, ts).await?;
            if req.cmd == 1 {
                return crate::proto_ss::route_and_copy(
                    &router,
                    inbound_tag,
                    &req.dest.clone(),
                    req.stream,
                )
                .await;
            }
            return crate::proto_vmess_legacy::serve_udp(req, inbound_tag, router).await;
        }
    }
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
    let parsed = parse_vmess_header(&header)?;
    let dec = BodyCipher::new(parsed.security, &parsed.data_key, &parsed.data_iv);
    let resp_key_full = Sha256::digest(parsed.data_key);
    let resp_iv_full = Sha256::digest(parsed.data_iv);
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    resp_iv.copy_from_slice(&resp_iv_full[..16]);
    let enc = BodyCipher::new(parsed.security, &resp_key, &resp_iv);
    let resp_plain = vec![parsed.resp_header, 0x01, 0, 0];
    if parsed.cmd == 1 {
        let bridged_stream = vmess_bridge(stream, enc, dec, resp_plain, 0);
        crate::proto_ss::route_and_copy(&router, inbound_tag, &parsed.dest, bridged_stream).await
    } else {
        handle_vmess_udp(
            stream,
            enc,
            dec,
            resp_plain,
            inbound_tag,
            &parsed.dest,
            router,
        )
        .await
    }
}

async fn handle_vmess_udp(
    stream: BoxStream,
    enc: BodyCipher,
    dec: BodyCipher,
    resp_plain: Vec<u8>,
    inbound_tag: &str,
    dest: &Addr,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    // Permits before route/dial (quota-full refuses without dialling).
    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    let _udp_permit = crate::relay::try_acquire_udp_session()
        .ok_or_else(|| anyhow!("global UDP session quota exceeded"))?;
    let (outbound, final_dest, dial_ctx) = router.route_with_ctx(inbound_tag, dest, "udp").await?;
    let upstream_box = match crate::core::dial_udp_routed(&outbound, dest, &final_dest, &dial_ctx).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(
                outbound = %outbound.tag(),
                dest = %dest,
                error = %e,
                "vmess udp inbound: outbound does not support UDP or dial failed"
            );
            return Err(e);
        }
    };
    let upstream: Arc<dyn UdpSession> = Arc::from(upstream_box);
    // Release pending only now: the 180s deadline covered route+dial.
    crate::relay::release_pending();
    let activity = crate::relay::UdpActivity::new();
    let act_d = activity.clone();
    let (mut r, mut w) = tokio::io::split(stream);
    let up_recv = upstream.clone();
    let down = tokio::spawn(async move {
        let mut w_ctr: u16 = 0;
        if vmess_write_chunk(&mut w, &enc, &mut w_ctr, &resp_plain)
            .await
            .is_err()
        {
            let _ = w.shutdown().await;
            return;
        }
        while let Ok((_from, data)) = up_recv.recv().await {
            act_d.touch();
            if data.len() > VMESS_UDP_MAX_PACKET {
                tracing::warn!(
                    "vmess udp inbound: dropping oversized reply {}B > {}",
                    data.len(),
                    VMESS_UDP_MAX_PACKET
                );
                continue;
            }
            if vmess_write_chunk(&mut w, &enc, &mut w_ctr, &data)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = w.shutdown().await;
    });

    let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let reader = tokio::spawn(async move {
        let mut r_ctr: u16 = 0;
        loop {
            let plain = match vmess_read_chunk(&mut r, &dec, &mut r_ctr).await {
                Ok(p) => p,
                Err(_) => break,
            };
            if pkt_tx.send(plain).await.is_err() {
                break;
            }
        }
    });
    let mut reap = tokio::time::interval(std::time::Duration::from_secs(30));
    reap.tick().await;
    loop {
        let plain = tokio::select! {
            _ = reap.tick() => {
                if activity.expired() {
                    break;
                }
                continue;
            }
            pkt = pkt_rx.recv() => match pkt {
                Some(p) => p,
                None => break,
            },
        };
        activity.touch();
        if let Err(e) = upstream.send(dest, &plain).await {
            tracing::debug!("vmess udp inbound upstream send failed: {e}");
            break;
        }
    }
    reader.abort();
    down.abort();
    Ok(())
}

type VmessInboundCfg = (Vec<[u8; 16]>, Vec<([u8; 16], u32)>);

fn parse_vmess_inbound_cfg(v: &Value) -> Result<VmessInboundCfg> {
    validate_vmess_common_cfg(v, true)?;
    let _ = s_strict(v, "tag", "vmess inbound")?;
    parse_listen_ip(v, "vmess inbound", "0.0.0.0")?;
    let _ = u16_strict(v, "listen_port", "vmess inbound")?;
    crate::reality::validate_inbound(v)?;
    let mut uuids = Vec::new();
    let mut legacy_users: Vec<([u8; 16], u32)> = Vec::new();
    let root_alter_snake = u_strict_range(v, "alter_id", "vmess inbound", 0, 1024)?;
    let root_alter_camel = u_strict_range(v, "alterId", "vmess inbound", 0, 1024)?;
    let root_alter = root_alter_snake.or(root_alter_camel).unwrap_or(0);
    check_security(s_strict(v, "security", "vmess inbound")?, root_alter)?;
    if let Some(x) = s_strict(v, "uuid", "vmess inbound")? {
        let uuid = parse_uuid(x)?;
        uuids.push(uuid);
        if root_alter > 0 {
            legacy_users.push((uuid, root_alter as u32));
        }
    }
    for (idx, user) in arr_strict(v, "users", "vmess inbound")?
        .into_iter()
        .enumerate()
    {
        if !user.is_object() {
            return Err(anyhow!(
                "vmess inbound users[{idx}] must be an object, got {user}"
            ));
        }
        let user_ctx = format!("vmess inbound users[{idx}]");
        let _ = s_strict(user, "name", &user_ctx)?;
        let alter_snake = u_strict_range(user, "alter_id", &user_ctx, 0, 1024)?;
        let alter_camel = u_strict_range(user, "alterId", &user_ctx, 0, 1024)?;
        let alter = alter_snake.or(alter_camel).unwrap_or(0);
        check_security(s_strict(user, "security", &user_ctx)?, alter)?;
        let x = s_strict(user, "uuid", &user_ctx)?
            .ok_or_else(|| anyhow!("{user_ctx}: missing uuid"))?;
        let uuid = parse_uuid(x)?;
        uuids.push(uuid);
        if alter > 0 {
            legacy_users.push((uuid, alter as u32));
        }
    }
    if uuids.is_empty() {
        return Err(anyhow!("vmess inbound: no users"));
    }
    Ok((uuids, legacy_users))
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    if kind_of(&v) != "vmess" {
        return Ok(None);
    }
    let (uuids, legacy_users) = parse_vmess_inbound_cfg(&v)?;
    crate::validate::validate_inbound_schema_for_kind("vmess", &v, "vmess inbound")?;
    let listen = parse_listen_ip(&v, "vmess inbound", "0.0.0.0")?;
    let port = u16_strict(&v, "listen_port", "vmess inbound")?
        .ok_or_else(|| anyhow!("vmess inbound: missing listen_port"))?;
    let transport = v.get("transport").cloned().unwrap_or(Value::Null);
    let tls = v.get("tls").cloned().unwrap_or(Value::Null);
    if crate::xhttp::is_xhttp_transport(&transport) {
        crate::xhttp::validate_inbound(&transport, &tls)?;
        let inbound_tag = tag_of(&v);
        let scope = format!("inbound:{inbound_tag}");
        let on_session: crate::xhttp::SessionCallback = {
            let router = router.clone();
            let legacy_users = legacy_users.clone();
            std::sync::Arc::new(move |stream: BoxStream| {
                let Some(pending) = crate::relay::try_acquire_pending() else {
                    return;
                };
                let router = router.clone();
                let uuids = uuids.clone();
                let legacy_users = legacy_users.clone();
                let inbound_tag = inbound_tag.clone();
                tokio::spawn(crate::relay::with_pending(pending, async move {
                    if let Err(e) =
                        handle_vmess(stream, &inbound_tag, uuids, legacy_users, router).await
                    {
                        tracing::debug!("vmess xhttp session ended: {e}");
                    }
                }));
            })
        };
        crate::xhttp::serve_inbound(&v, scope, on_session).await?;
        return Ok(Some(()));
    }
    let listener = TcpListener::bind(SocketAddr::new(listen, port)).await?;
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let Some(pending) = crate::relay::try_acquire_pending() else {
            drop(tcp);
            continue;
        };
        let v = v.clone();
        let uuids = uuids.clone();
        let legacy_users = legacy_users.clone();
        let router = router.clone();
        tokio::spawn(crate::relay::with_pending(pending, async move {
            let result: Result<()> = async {
                let stream = Box::pin(tcp) as BoxStream;
                let mut stream = match tls_accept(
                    stream,
                    &v.get("tls").cloned().unwrap_or(Value::Null),
                )
                .await?
                {
                    TlsAccept::Stream(s) => s,
                    TlsAccept::Proxied => return Ok(()),
                };
                stream = wrap_server(stream, &v.get("transport").cloned().unwrap_or(Value::Null))
                    .await?;
                handle_vmess(stream, &tag_of(&v), uuids, legacy_users, router).await
            }
            .await;
            if let Err(e) = result {
                tracing::debug!("vmess inbound conn ended: {e}");
            }
        }));
    }
}

/// Handle one already-accepted stream as a vmess inbound connection
/// (used for shadowtls inbound `detour` injection).
pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let (uuids, legacy_users) = parse_vmess_inbound_cfg(v)?;
    crate::validate::validate_inbound_schema_for_kind("vmess", v, "vmess inbound")?;
    parse_listen_ip(v, "vmess inbound", "0.0.0.0")?;
    let _ = u16_strict(v, "listen_port", "vmess inbound")?;
    let transport = v.get("transport").cloned().unwrap_or(Value::Null);
    let tls = if crate::xhttp::is_xhttp_transport(&transport) {
        crate::xhttp::server_tls_for_xhttp(&v.get("tls").cloned().unwrap_or(Value::Null))
    } else {
        v.get("tls").cloned().unwrap_or(Value::Null)
    };
    let mut stream = match tls_accept(stream, &tls).await? {
        TlsAccept::Stream(s) => s,
        TlsAccept::Proxied => return Ok(()),
    };
    stream = wrap_server(stream, &transport).await?;
    handle_vmess(stream, &tag_of(v), uuids, legacy_users, router).await
}

#[cfg(test)]
mod tests {
    use super::*;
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
        async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
            Err(anyhow!("tcp not used"))
        }
        async fn dial_tcp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<BoxStream> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_tcp(dest).await
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(MemUdpEchoSession {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_udp(dest).await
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
            Err(anyhow!("not used"))
        }
    }

    fn test_udp_router() -> Arc<Router> {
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

    async fn reserve_port() -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ln.local_addr().unwrap().port()
    }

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

    #[tokio::test]
    async fn test_vmess_udp_loopback_multi_and_large_packet() {
        for sec in ["aes-128-gcm", "chacha20-poly1305"] {
            let port = reserve_port().await;
            let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
            let router = test_udp_router();
            let in_cfg = json!({
                "type": "vmess",
                "tag": "vmess-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "users": [{"uuid": uuid, "alter_id": 0}]
            });
            let srv = tokio::spawn(async move {
                let _ = serve_inbound(in_cfg, router).await;
            });
            tokio::time::sleep(Duration::from_millis(50)).await;

            let ob = build_outbound(&json!({
                "type": "vmess",
                "tag": "vmess-out",
                "server": "127.0.0.1",
                "server_port": port,
                "uuid": uuid,
                "security": sec
            }))
            .unwrap()
            .unwrap();

            let dest = Addr::Socket("127.0.0.1:5353".parse().unwrap());
            let sess = ob.dial_udp(&dest).await.unwrap();

            // Multi-packet burst plus a 20 KiB packet (each sent as a single AEAD chunk, no inner u16 len)
            let packets: Vec<Vec<u8>> = vec![
                b"vmess-udp-pkt-1".to_vec(),
                b"vmess-udp-pkt-2-back-to-back".to_vec(),
                vec![0xAB; 1],
                (0..20000u32).map(|i| ((i * 13) % 251) as u8).collect(),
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

            // Mismatched destination on fixed-target cmd=2 session must error
            let other_dest = Addr::Socket("127.0.0.1:5354".parse().unwrap());
            assert!(sess.send(&other_dest, b"wrong").await.is_err());

            // Oversized > 65519 bytes (u16::MAX - 16 tag) must explicitly error
            let huge = vec![0u8; VMESS_UDP_MAX_PACKET + 1];
            assert!(sess.send(&dest, &huge).await.is_err());

            // Routing to TCP-only outbound (dial_udp unsupported) closes cleanly without faking
            let no_udp_dest = Addr::Socket("127.0.0.1:9999".parse().unwrap());
            let sess2 = ob.dial_udp(&no_udp_dest).await.unwrap();
            let _ = sess2.send(&no_udp_dest, b"drop-me").await;
            let res = tokio::time::timeout(Duration::from_secs(2), sess2.recv()).await;
            assert!(
                matches!(res, Ok(Err(_))),
                "expected EOF/error from unsupported UDP outbound, got {res:?}"
            );

            srv.abort();
        }
    }

    #[tokio::test]
    async fn test_vmess_udp_wire_one_aead_chunk_per_packet_no_inner_u16() {
        // Verify directly on the wire that VmessUdpSession encodes 1 UDP packet = 1 AEAD chunk
        // with NO extra 2-byte inner length prefix inside the AEAD plaintext.
        let (cli_end, mut srv_end) = tokio::io::duplex(65536);
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let cipher = BodyCipher::new(SEC_AES128GCM, &key, &iv);
        let (r, w) = tokio::io::split(Box::pin(cli_end) as BoxStream);
        let dest = Addr::Socket("8.8.8.8:53".parse().unwrap());
        let sess = VmessUdpSession {
            dest: dest.clone(),
            enc: cipher.clone(),
            dec: cipher.clone(),
            reader: tokio::sync::Mutex::new((r, 0, true)),
            writer: tokio::sync::Mutex::new((w, 0)),
        };

        let payload = b"raw-udp-no-u16-prefix";
        sess.send(&dest, payload).await.unwrap();

        let wire_len = srv_end.read_u16().await.unwrap() as usize;
        // Exact AEAD chunk length = payload.len() + 16B tag (NOT payload.len() + 2 + 16!)
        assert_eq!(wire_len, payload.len() + 16);
        let mut ct = vec![0u8; wire_len];
        srv_end.read_exact(&mut ct).await.unwrap();
        let plain = cipher.decrypt(0, &ct).unwrap();
        assert_eq!(plain, payload);
    }

    #[test]
    fn vmess_malformed_truncated_headers_no_panic_and_config_validation() {
        // Construct minimal valid-checksum headers with truncated address bodies (atyp 1/2/3)
        for atyp in [1u8, 2u8, 3u8] {
            let mut h = vec![0u8; 41];
            h[0] = 1; // version
            h[34] = 0x01; // opt
            h[35] = SEC_AES128GCM;
            h[37] = 1; // cmd TCP
            h[40] = atyp;
            if atyp == 2 {
                h.push(50); // claims 50-byte domain with 0 bytes following
            }
            let csum = fnv1a32(&h);
            h.extend_from_slice(&csum.to_be_bytes());
            assert!(
                parse_vmess_header(&h).is_err(),
                "truncated atyp={atyp} must error cleanly without panic"
            );
        }

        // Unsupported opt flags (e.g. Opt(M) = 0x04) must error
        let mut h_opt = vec![0u8; 45];
        h_opt[0] = 1;
        h_opt[34] = 0x05; // ChunkStream | ChunkMasking
        h_opt[35] = SEC_AES128GCM;
        h_opt[37] = 1;
        h_opt[40] = 1; // IPv4
        let csum = fnv1a32(&h_opt);
        h_opt.extend_from_slice(&csum.to_be_bytes());
        assert!(parse_vmess_header(&h_opt).is_err());

        // Unsupported outbound config options must error
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        for bad in [
            json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "packet_encoding": "xudp"}),
            json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "multiplex": {"enabled": true}}),
            json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "global_padding": true}),
            json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "authenticated_length": true}),
        ] {
            assert!(build_outbound(&bad).is_err(), "expected error for {bad}");
        }
    }

    #[tokio::test]
    async fn test_vmess_tcp_loopback_no_regression() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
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

        let mut reg = Registry::default();
        let d = crate::outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), d);
        let router = Arc::new(Router::new(&json!({}), reg).unwrap());

        let port = reserve_port().await;
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let in_cfg = json!({
            "type": "vmess",
            "tag": "vmess-tcp-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": [{"uuid": uuid, "alter_id": 0}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let ob = build_outbound(&json!({
            "type": "vmess",
            "tag": "vmess-tcp-out",
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "security": "aes-128-gcm"
        }))
        .unwrap()
        .unwrap();

        let mut stream = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        stream.write_all(b"vmess-tcp-ok").await.unwrap();
        let mut got = [0u8; 12];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"vmess-tcp-ok");
        srv.abort();
    }

    #[test]
    fn vmess_header_padding_len_parse_and_length_validation() {
        let build_raw = |sec_byte: u8, cmd: u8, dest: &Addr, actual_pad: usize| {
            let mut h = vec![1u8];
            h.extend_from_slice(&[0x11u8; 16]); // data_iv
            h.extend_from_slice(&[0x22u8; 16]); // data_key
            h.push(0x7a); // resp_header
            h.push(0x01); // opt
            h.push(sec_byte); // (padding_len << 4) | security
            h.push(0); // reserved
            h.push(cmd);
            h.extend_from_slice(&dest.port().to_be_bytes());
            match dest {
                Addr::Socket(SocketAddr::V4(a)) => {
                    h.push(1);
                    h.extend_from_slice(&a.ip().octets());
                }
                Addr::Domain(host, _) => {
                    h.push(2);
                    h.push(host.len() as u8);
                    h.extend_from_slice(host.as_bytes());
                }
                Addr::Socket(SocketAddr::V6(a)) => {
                    h.push(3);
                    h.extend_from_slice(&a.ip().octets());
                }
            }
            h.extend(std::iter::repeat_n(0x5au8, actual_pad));
            let csum = fnv1a32(&h);
            h.extend_from_slice(&csum.to_be_bytes());
            h
        };

        let dests = [
            Addr::Socket("1.2.3.4:443".parse().unwrap()),
            Addr::Domain("example.com".into(), 8443),
            Addr::Socket("[2001:db8::1]:53".parse().unwrap()),
        ];

        // Valid headers across padding_len 0..=15 (including real-client non-zero like 0x53/0x54)
        for dest in &dests {
            for sec in [SEC_AES128GCM, SEC_CHACHA] {
                for pad_len in 0u8..=15u8 {
                    let byte35 = (pad_len << 4) | sec;
                    let h = build_raw(byte35, 1, dest, pad_len as usize);
                    let parsed = parse_vmess_header(&h).unwrap_or_else(|e| {
                        panic!("expected valid header (pad_len={pad_len}, sec={sec}, dest={dest}): {e}")
                    });
                    assert_eq!(parsed.security, sec);
                    assert_eq!(parsed.cmd, 1);
                    assert_eq!(parsed.dest, *dest);
                }
            }
        }

        // Mismatch: header[35] claims padding_len=0, but actual padding=5 (the old outbound bug)
        let mismatch_zero = build_raw(SEC_AES128GCM, 1, &dests[0], 5);
        assert!(parse_vmess_header(&mismatch_zero).is_err());

        // Mismatch: header[35] claims padding_len=8, but actual padding=3 (short)
        let mismatch_short = build_raw((8 << 4) | SEC_AES128GCM, 2, &dests[1], 3);
        assert!(parse_vmess_header(&mismatch_short).is_err());

        // Mismatch: header[35] claims padding_len=2, but actual padding=6 (long)
        let mismatch_long = build_raw((2 << 4) | SEC_CHACHA, 1, &dests[2], 6);
        assert!(parse_vmess_header(&mismatch_long).is_err());
    }

    #[tokio::test]
    async fn test_vmess_outbound_wire_header_padding_nibble_matches() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let ck = cmd_key(&parse_uuid(uuid_str).unwrap());

        let cases = [
            (
                "aes-128-gcm",
                SEC_AES128GCM,
                Addr::Socket("1.2.3.4:443".parse().unwrap()),
            ),
            (
                "chacha20-poly1305",
                SEC_CHACHA,
                Addr::Domain("example.com".into(), 443),
            ),
            (
                "aes-128-gcm",
                SEC_AES128GCM,
                Addr::Socket("[2001:db8::1]:53".parse().unwrap()),
            ),
        ];
        let total = 24usize;

        let capture = tokio::spawn(async move {
            let mut headers = Vec::with_capacity(total);
            for _ in 0..total {
                let (mut s, _) = ln.accept().await.unwrap();
                let mut auth_id = [0u8; 16];
                s.read_exact(&mut auth_id).await.unwrap();
                assert!(check_auth_id(&ck, &auth_id));
                let mut len_enc = [0u8; 18];
                s.read_exact(&mut len_enc).await.unwrap();
                let mut nonce = [0u8; 8];
                s.read_exact(&mut nonce).await.unwrap();

                let len_key = kdf(&ck, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]);
                let len_nonce = kdf(&ck, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]);
                let len_plain = aes_gcm::Aes128Gcm::new_from_slice(&len_key[..16])
                    .unwrap()
                    .decrypt(
                        aes_gcm::Nonce::from_slice(&len_nonce[..12]),
                        len_enc.as_slice(),
                    )
                    .unwrap();
                let hlen = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

                let mut header_enc = vec![0u8; hlen + 16];
                s.read_exact(&mut header_enc).await.unwrap();
                let header_key = kdf(&ck, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
                let header_nonce = kdf(&ck, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
                let header = aes_gcm::Aes128Gcm::new_from_slice(&header_key[..16])
                    .unwrap()
                    .decrypt(
                        aes_gcm::Nonce::from_slice(&header_nonce[..12]),
                        header_enc.as_slice(),
                    )
                    .unwrap();
                headers.push(header);
            }
            headers
        });

        for i in 0..total {
            let (sec_str, _, dest) = &cases[i % cases.len()];
            let ob = build_outbound(&json!({
                "type": "vmess",
                "tag": "vmess-wire-test",
                "server": "127.0.0.1",
                "server_port": port,
                "uuid": uuid_str,
                "security": sec_str
            }))
            .unwrap()
            .unwrap();
            let _ = ob.dial_tcp(dest).await.unwrap();
        }

        let headers = tokio::time::timeout(Duration::from_secs(5), capture)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(headers.len(), total);

        let mut saw_nonzero_padding = false;
        for (i, h) in headers.iter().enumerate() {
            let (_, expected_sec, expected_dest) = &cases[i % cases.len()];
            let encoded_pad_len = (h[35] >> 4) as usize;
            let encoded_sec = h[35] & 0x0f;
            assert_eq!(encoded_sec, *expected_sec);
            let addr_end = match h[40] {
                1 => 45,
                2 => 42 + h[41] as usize,
                3 => 57,
                other => panic!("unexpected atyp {other}"),
            };
            let actual_pad_len = h.len() - 4 - addr_end;
            assert_eq!(
                encoded_pad_len, actual_pad_len,
                "byte35 high nibble ({encoded_pad_len}) must match actual padding length ({actual_pad_len})"
            );
            if actual_pad_len > 0 {
                saw_nonzero_padding = true;
            }
            let parsed = parse_vmess_header(h).unwrap();
            assert_eq!(parsed.security, *expected_sec);
            assert_eq!(parsed.dest, *expected_dest);
        }
        assert!(
            saw_nonzero_padding,
            "expected at least one non-zero random padding_len across {total} dials"
        );
    }

    #[tokio::test]
    async fn vmess_strict_config_type_and_range_validation() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";

        // Outbound: wrong types (incl. default-like) and narrowing wraps
        let bad_outbounds: Vec<(&str, Value)> = vec![
            (
                "alter_id",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "alter_id": "5"}),
            ),
            (
                "alter_id",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "alter_id": ""}),
            ),
            (
                "alter_id",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "alter_id": 4294967297u64}),
            ),
            (
                "security",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "security": false}),
            ),
            (
                "security",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "alter_id": 4, "security": 123}),
            ),
            (
                "uuid",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": 12345}),
            ),
            (
                "server_port",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 65537, "uuid": uuid}),
            ),
            (
                "server_port",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 0, "uuid": uuid}),
            ),
            (
                "tls",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "tls": []}),
            ),
            (
                "transport",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "transport": false}),
            ),
            (
                "multiplex",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "multiplex": []}),
            ),
            (
                "global_padding",
                json!({"type": "vmess", "tag": "v", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "global_padding": 0}),
            ),
        ];
        for (field, cfg) in bad_outbounds {
            let err = build_outbound(&cfg)
                .err()
                .unwrap_or_else(|| panic!("expected outbound error for {field}: {cfg}"));
            assert!(
                err.to_string().contains(field),
                "expected error to mention {field}, got: {err}"
            );
        }

        // Inbound: wrong types, non-object users[], listen_port wrap, both serve_inbound & handle_stream
        let router = test_udp_router();
        let bad_inbounds: Vec<(&str, Value)> = vec![
            (
                "alter_id",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "uuid": uuid, "alter_id": "5"}),
            ),
            (
                "alterId",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "uuid": uuid, "alterId": 4294967297u64}),
            ),
            (
                "uuid",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "uuid": false}),
            ),
            (
                "users",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "users": {}}),
            ),
            (
                "users[0]",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "users": ["not-an-object"]}),
            ),
            (
                "uuid",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "users": [{"uuid": uuid}, {"uuid": 123}]}),
            ),
            (
                "alter_id",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "users": [{"uuid": uuid, "alter_id": "5"}]}),
            ),
            (
                "security",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "users": [{"uuid": uuid, "security": false}]}),
            ),
            (
                "listen",
                json!({"type": "vmess", "tag": "vi", "listen": 123, "listen_port": 10001, "uuid": uuid}),
            ),
            (
                "listen_port",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 65537, "uuid": uuid}),
            ),
            (
                "tls",
                json!({"type": "vmess", "tag": "vi", "listen": "127.0.0.1", "listen_port": 10001, "uuid": uuid, "tls": []}),
            ),
        ];
        for (field, cfg) in bad_inbounds {
            let err = serve_inbound(cfg.clone(), router.clone())
                .await
                .err()
                .unwrap_or_else(|| panic!("expected serve_inbound error for {field}: {cfg}"));
            assert!(
                err.to_string().contains(field),
                "serve_inbound error should mention {field}, got: {err}"
            );
            let (a, _b) = tokio::io::duplex(64);
            let err_hs = handle_stream(&cfg, Box::pin(a), router.clone())
                .await
                .err()
                .unwrap_or_else(|| panic!("expected handle_stream error for {field}: {cfg}"));
            assert!(
                err_hs.to_string().contains(field),
                "handle_stream error should mention {field}, got: {err_hs}"
            );
        }
    }
}
