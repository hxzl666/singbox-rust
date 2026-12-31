//! VLESS / Trojan / AnyTLS clients + VLESS/Trojan/AnyTLS inbounds,
//! from public protocol specs.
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
//!   `CommandPaddingDirect` (`0x02`, raw-TCP splice bypassing outer TLS)
//!   is implemented in both directions for plain TLS and REALITY, client
//!   and server, with split read/write direct state (each direction
//!   switches independently): a shared inner-TLS filter across both
//!   directions (first 8 packets; ClientHello -> IsTLS, ServerHello
//!   selecting TLS 1.3 via `supported_versions` with a non-CCM8 cipher ->
//!   EnableXtls) decides whether the first inner application-data buffer
//!   (`17 03 03`) while padding emits `0x02` (EnableXtls + extractable
//!   wire) or `CommandPaddingEnd` `0x01`; padding ends either way, and
//!   ends early with `0x01` when the filter budget is exhausted below
//!   TLS 1.2+ (TLS 1.2+ padding continues past 8 packets until appdata).
//!   The outer rustls stream sits on a TLS record-boundary-gated reader
//!   (`tls_util::RecordGatedStream`) and the bridge reads via
//!   `poll_fill_buf` (never batch-reading into the next record). Write
//!   direct: the direct frame queues encrypted behind queued continue
//!   frames, later far data queues raw behind it, and after drain + TLS
//!   flush writes bypass rustls to the gated inner stream while reads
//!   stay on TLS. Read direct (peer `0x02`): buffered plaintext drains
//!   first, then reads bypass rustls at the record boundary while writes
//!   stay on TLS; peer direct before our own appdata appends an
//!   empty-content direct frame after queued encrypted frames (never
//!   after an emitted `0x01`), and far EOF before direct appends an empty
//!   direct frame when XTLS is enabled, then raw shutdown (no
//!   `close_notify` into a raw reader). Boxed wires (VLESS encryption
//!   record layer / non-TCP transport / no TLS) stay `0x01` and a peer
//!   direct over them errors explicitly in the bridge.
//! - VLESS UDP (`cmd = 2`, outbound `packet_encoding: ""` + inbound Router
//!   forwarding): fixed destination per stream (mismatched destination
//!   rejected), `u16` BE length-prefixed datagrams, >65535-byte packets
//!   rejected; works over VLESS encryption; rejected when
//!   `flow = xtls-rprx-vision` (requires XUDP).
//! - VLESS XUDP (`cmd = 3` Mux.Cool UDP subset, outbound default when
//!   `packet_encoding` is absent/null or `"xudp"`, plus inbound `cmd = 3`
//!   multi-destination Router forwarding):
//!   - Multi-destination UDP over one VLESS stream (`New` + 8-byte GlobalID on
//!     first frame, `Keep` with per-packet destination thereafter, `KeepAlive`
//!     skipped, `End` closes cleanly, `opt Error` errors); works with plain TLS,
//!     VLESS encryption, and `flow = xtls-rprx-vision` (XUDP frames over Vision
//!     padding).
//!   - GlobalID approximation (labelled): Xray derives GlobalID via keyed
//!     BLAKE3 of the local UDP source tuple for cone-NAT persistence across
//!     reconnects; our `UdpSession` API has no source tuple, so outbound
//!     generates a fresh random 8-byte GlobalID per session (cross-reconnect
//!     persistence not guaranteed), and inbound parses/echoes it on the first
//!     `New` reply without cross-connection GlobalID session reuse.
//!   - Interop vs Xray-core / official sing-box is NOT yet verified
//!     (loopback/in-memory tested only).
//! - Trojan TCP (`cmd = 1`) and Trojan UDP (`cmd = 3`, outbound `dial_udp` +
//!   inbound multi-destination Router forwarding): SHA-224 hex auth, strict
//!   CRLF framing, per-packet `SOCKS5 addr + u16 BE len + CRLF + payload`,
//!   >65535-byte packets rejected.
//! - AnyTLS (SHA-256 auth + padding, frame codec cmd/sid/len, one stream per
//!   session; UDP via UoT v2 magic destination, inbound `padding_scheme`
//!   validated/pushed via update-padding-scheme frame and applied by
//!   the client to subsequent frames in the session — auth-record
//!   padding is random and scheme check segments are not evaluated,
//!   labelled subset).
//! - Helper `generate_vless_mlkem_keypair(mode)` produces Xray `xray vlessenc`
//!   compatible pure ML-KEM-768 `decryption`/`encryption` config strings (64B
//!   seed / 1184B encapsulation key, `native`/`xorpub`/`random`).
//!
//! Explicitly NOT implemented / unverified (errors where configured, never faked):
//! - Vision `CommandPaddingDirect = 0x02` over VLESS encryption / non-TCP
//!   transports (plain TLS + REALITY emit + unwrap is implemented; see
//!   above).
//! - VLESS `packet_encoding: "packetaddr"`, VMess XUDP/PacketAddr, general
//!   Mux (`cmd = 3` non-zero `session_id` or TCP `network = 1` frames —
//!   explicit `"general mux not implemented"` error), `multiplex`, Trojan
//!   flows, VLESS flows other than `xtls-rprx-vision`, AnyTLS multi-stream
//!   session reuse (idle_session_*/min_idle_session non-default values are
//!   explicit errors, never swallowed).
//! - Interop verified 2026-12-23 against Xray 26.12.22 (VLESS encryption
//!   native/xorpub/random x X25519/ML-KEM-768 keys x 1rtt/0rtt, both
//!   directions, 24/24) and sing-box 1.14.11 (Vision over TLS both
//!   directions; VLESS/Trojan UDP one-way decode - full UDP round-trip
//!   blocked by sandbox seccomp denying unconnected UDP sendto).
//!
//! Router: crate::route::Router::route(inbound_tag,&Addr)->OutboundRef.

use crate::core::*;
use crate::tls_util::{
    tls_accept, tls_accept_vision, tls_client, tls_client_vision, tls_enabled, TlsAccept,
    TlsAcceptVision, VisionWire,
};
use crate::transport::{bridged, wrap_client, wrap_server};
use aes::cipher::{KeyIvInit, StreamCipher};
use aes_gcm::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload as AeadPayload},
    Aes256Gcm, Nonce as AesNonce,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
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
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::net::TcpStream;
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

fn validate_tls_and_transport_objects(v: &Value, ctx: &str, inbound: bool) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("{ctx} must be an object, got {v}"));
    }
    if let Some(tls) = v.get("tls").filter(|x| !x.is_null()) {
        if !tls.is_object() {
            return Err(anyhow!("{ctx} tls must be an object, got {tls}"));
        }
        let _ = b_strict(tls, "enabled", &format!("{ctx} tls"))?;
        crate::tls_util::validate_tls_fields_for_side(tls, inbound)?;
        crate::tls_util::validate_utls(tls)?;
        if inbound && crate::tls_util::utls_enabled(tls) {
            return Err(anyhow!(
                "{ctx}: tls.utls is client-only and not supported on inbounds"
            ));
        }
    }
    if let Some(tr) = v.get("transport").filter(|x| !x.is_null()) {
        if !tr.is_object() {
            return Err(anyhow!("{ctx} transport must be an object, got {tr}"));
        }
        let _ = s_strict(tr, "type", &format!("{ctx} transport"))?;
        if crate::xhttp::is_xhttp_transport(tr) {
            let tls = v.get("tls").cloned().unwrap_or(Value::Null);
            if inbound {
                crate::xhttp::validate_inbound(tr, &tls)?;
            } else {
                crate::xhttp::validate(tr, &tls)?;
            }
        }
    }
    Ok(())
}

async fn dial_wire(v: &Value, server: &Addr) -> Result<BoxStream> {
    crate::reality::validate_outbound(v)?;
    if crate::xhttp::is_xhttp_transport(&transport_cfg(v)) {
        // xhttp owns the whole dial (H1/H2/H3 decision, XMUX pooling).
        return crate::xhttp::dial(&transport_cfg(v), &tls_cfg(v), server).await;
    }
    let addr = server.resolve().await?;
    let mut stream = Box::pin(connect_tcp(addr).await?) as BoxStream;
    let mut tr = transport_cfg(v);
    let tls = crate::transport::client_tls_for_transport(&tls_cfg(v), &tr);
    stream = tls_client(stream, &tls, &server.host()).await?;
    // xhttp stream-up/packet-up open extra connections; give the transport
    // what it needs to repeat TCP+TLS for those legs.
    if let Some(obj) = tr.as_object_mut() {
        obj.insert("_tls_cfg".into(), tls);
        obj.insert("_sni".into(), Value::String(server.host()));
    }
    stream = wrap_client(stream, &tr, server).await?;
    Ok(stream)
}

/// `Ok(None)` = REALITY unauthenticated connection already spliced to the
/// dest; caller must not run proxy parsing.
async fn accept_wire(stream: BoxStream, v: &Value) -> Result<Option<BoxStream>> {
    crate::reality::validate_inbound(v)?;
    if crate::xhttp::is_xhttp_transport(&transport_cfg(v)) {
        // Detour-injected stream: TLS/REALITY + xhttp first session.
        // The listener path (serve_inbound) multiplexes properly.
        let tls = crate::xhttp::server_tls_for_xhttp(&tls_cfg(v));
        let (stream, alpn) = crate::tls_util::tls_accept_alpn(stream, &tls).await?;
        return match stream {
            None => Ok(None),
            Some(stream) => {
                let cfg = std::sync::Arc::new(crate::xhttp::validate_inbound(
                    &transport_cfg(v),
                    &tls_cfg(v),
                )?);
                let scope = format!("accept:{}", tag_of(v));
                let near = crate::xhttp::first_session(stream, alpn, cfg, scope).await?;
                Ok(Some(near))
            }
        };
    }
    match tls_accept(stream, &tls_cfg(v)).await? {
        TlsAccept::Proxied => Ok(None),
        TlsAccept::Stream(stream) => Ok(Some(wrap_server(stream, &transport_cfg(v)).await?)),
    }
}

/// Vision variant of [`dial_wire`]: outer TLS (plain or REALITY) stays
/// extractable for `CommandPaddingDirect (0x02)` raw splice. A non-TCP
/// transport (rejected for Vision by validation) degrades to `Boxed`, where
/// direct errors explicitly.
async fn dial_wire_vision(v: &Value, server: &Addr) -> Result<VisionWire> {
    crate::reality::validate_outbound(v)?;
    let addr = server.resolve().await?;
    let stream = Box::pin(connect_tcp(addr).await?) as BoxStream;
    let tr = transport_cfg(v);
    let tls = crate::transport::client_tls_for_transport(&tls_cfg(v), &tr);
    let wire = tls_client_vision(stream, &tls, &server.host()).await?;
    let tr_type = s_strict(&tr, "type", "vless transport")?
        .unwrap_or("")
        .trim();
    if tr_type.is_empty() || tr_type == "tcp" {
        Ok(wire)
    } else {
        Ok(VisionWire::boxed(
            wrap_client(Box::pin(wire), &tr, server).await?,
        ))
    }
}

/// Vision variant of [`accept_wire`]; see [`dial_wire_vision`].
async fn accept_wire_vision(stream: BoxStream, v: &Value) -> Result<Option<VisionWire>> {
    crate::reality::validate_inbound(v)?;
    match tls_accept_vision(stream, &tls_cfg(v)).await? {
        TlsAcceptVision::Proxied => Ok(None),
        TlsAcceptVision::Stream(wire) => {
            let wire = *wire;
            let tr = transport_cfg(v);
            let tr_type = s_strict(&tr, "type", "vless transport")?
                .unwrap_or("")
                .trim();
            if tr_type.is_empty() || tr_type == "tcp" {
                Ok(Some(wire))
            } else {
                Ok(Some(VisionWire::boxed(
                    wrap_server(Box::pin(wire), &tr).await?,
                )))
            }
        }
    }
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
        let tr_type = s_strict(&tr, "type", "vless transport")?
            .unwrap_or("")
            .trim();
        if !tr_type.is_empty() && tr_type != "tcp" {
            return Err(anyhow!(
                "vless flow '{FLOW_VISION}' requires raw TCP + TLS/encryption (transport '{tr_type}' is unsupported with vision)"
            ));
        }
    }
    Ok(())
}

fn validate_no_multiplex(v: &Value, proto: &str) -> Result<()> {
    if let Some(m) = v.get("multiplex").filter(|x| !x.is_null()) {
        if b_strict(m, "enabled", &format!("{proto} multiplex"))? {
            return Err(anyhow!("{proto} multiplex is unsupported in this kernel"));
        }
    }
    Ok(())
}

/// Trojan `flow` semantics (outbound, inbound root, inbound
/// users): only empty / whitespace-only is accepted, exactly like
/// the builders.
fn check_trojan_flow(v: &Value, ctx: &str) -> Result<()> {
    if let Some(fl) = s_strict(v, "flow", ctx)? {
        if !fl.trim().is_empty() {
            return Err(anyhow!("{ctx} flow '{fl}' unsupported"));
        }
    }
    Ok(())
}

/// `validate_config` entry point (outbound): shares the exact
/// required-field, UUID/encryption/flow/Vision/REALITY/xhttp/AnyTLS
/// checks with `build_outbound` so `validate_config`, `Engine::new`,
/// `check`, and direct `build_outbound` cannot drift.
pub(crate) fn validate_outbound_semantics(kind: &str, v: &Value) -> Result<()> {
    let ctx = format!("{kind} outbound");
    validate_tls_and_transport_objects(v, &ctx, false)?;
    let _ = s_strict(v, "tag", &ctx)?;
    crate::reality::validate_outbound(v)?;
    match kind {
        "vless" => {
            validate_no_multiplex(v, "vless")?;
            let flow = validate_flow(s_strict(v, "flow", "vless outbound")?.unwrap_or(""))?;
            let encryption = VlessEncClient::from_config(
                s_strict(v, "encryption", "vless outbound")?.unwrap_or(""),
            )?;
            validate_vision_transport(v, flow == FLOW_VISION, encryption.is_some())?;
            if let Some(ec) = s_strict(v, "encryption_cipher", "vless outbound")? {
                if !ec.trim().is_empty() {
                    return Err(anyhow!(
                        "vless encryption_cipher '{ec}' is not a standard Xray VLESS encryption field"
                    ));
                }
            }
            let _ = parse_vless_packet_encoding(v, &flow)?;
            let _ = parse_uuid(
                s_strict(v, "uuid", "vless outbound")?
                    .ok_or_else(|| anyhow!("vless outbound: missing uuid"))?,
            )?;
            let server = server_addr(v)?;
            if server.port() == 0 {
                return Err(anyhow!(
                    "vless outbound server_port must be in 1..=65535, got 0"
                ));
            }
            Ok(())
        }
        "trojan" => {
            validate_no_multiplex(v, "trojan")?;
            check_trojan_flow(v, "trojan outbound")?;
            let server = server_addr(v)?;
            if server.port() == 0 {
                return Err(anyhow!(
                    "trojan outbound server_port must be in 1..=65535, got 0"
                ));
            }
            let _ = s_strict(v, "password", "trojan outbound")?
                .ok_or_else(|| anyhow!("trojan outbound: missing password"))?;
            Ok(())
        }
        "anytls" => {
            validate_anytls_outbound(v)?;
            let server = server_addr(v)?;
            if server.port() == 0 {
                return Err(anyhow!(
                    "anytls outbound server_port must be in 1..=65535, got 0"
                ));
            }
            let _ = s_strict(v, "password", "anytls outbound")?
                .ok_or_else(|| anyhow!("anytls outbound: missing password"))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `validate_config` entry point (inbound): shares the exact
/// `validate_vless_inbound` / `validate_trojan_inbound` /
/// `validate_anytls_inbound_semantics` parsers used by `serve_inbound`
/// and `handle_stream` so all paths agree on required users, UUID
/// format, flow/Vision, REALITY, xhttp, and padding_scheme.
pub(crate) fn validate_inbound_semantics(kind: &str, v: &Value) -> Result<()> {
    match kind {
        "vless" => validate_vless_inbound(v).map(|_| ()),
        "trojan" => validate_trojan_inbound(v).map(|_| ()),
        "anytls" => validate_anytls_inbound_semantics(v),
        _ => Ok(()),
    }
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

fn b3_compress(
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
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

type VlessEncPaddingSpec = (Vec<[i32; 3]>, Vec<[i32; 3]>);

fn parse_vless_enc_padding(padding: &str) -> Result<VlessEncPaddingSpec> {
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
    seconds: u32,      // outbound: 0 = 1rtt, 1 = 0rtt
    seconds_from: i64, // inbound
    seconds_to: i64,   // inbound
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
            return Err(anyhow!("vless {field}: negative seconds '{}'", parts[2]));
        }
        if let Some(second) = split.next() {
            seconds_to = second
                .parse::<i64>()
                .map_err(|e| anyhow!("vless {field}: invalid seconds '{}': {e}", parts[2]))?;
            if seconds_to < 0 {
                return Err(anyhow!("vless {field}: negative seconds '{}'", parts[2]));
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
                let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| {
                    anyhow!("vless encryption: invalid ML-KEM-768 encapsulation key")
                })?;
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
                        return Err(anyhow!(
                            "vless encryption: non-contributory X25519 shared secret"
                        ));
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
            let cached = self.cache.read().ok().and_then(|g| {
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
            return Err(anyhow!(
                "vless encryption: non-contributory server X25519 key"
            ));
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
            let session = self
                .sessions
                .read()
                .ok()
                .and_then(|g| g.get(&ticket).filter(|s| s.expire_at > now).cloned());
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
            return Err(anyhow!(
                "vless decryption: non-contributory client X25519 key"
            ));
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

        let mut server_hello = Vec::with_capacity(VLESS_ENC_PFS_SERVER_LEN + 32 + padding_len);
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
    ReadServerRandom {
        buf: [u8; 16],
        filled: usize,
    },
    ReadPeerPadding {
        buf: Vec<u8>,
        filled: usize,
    },
    ReadHeader {
        buf: [u8; 5],
        filled: usize,
    },
    ReadBody {
        header: [u8; 5],
        buf: Vec<u8>,
        filled: usize,
    },
    DeliverPlain {
        buf: Vec<u8>,
        pos: usize,
    },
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
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_out[self.pending_pos..]) {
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
                                this.read_phase = EncReadPhase::DeliverPlain { buf: plain, pos: 0 };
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
        if this.poll_drain_pending(cx)?.is_pending() {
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
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_pending(cx)?.is_pending() {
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

/// Inner-TLS filter state, shared across both bridge directions (write
/// plaintext pre-padding and read plaintext post-unpadding feed the same
/// filter, first `VISION_PACKETS_TO_FILTER` packets). Ordered: comparisons
/// against `IsTls12OrAbove` implement the "TLS 1.2+" tests.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum VisionFilterState {
    Continue = 0,
    IsTls = 1,
    IsTls12OrAbove = 2,
    EnableXtls = 3,
}

/// Write-side Vision framing state machine with direct emit.
///
/// Prepends 16-byte user UUID to the first padded block, emits
/// `[cmd: u8][content_len: u16 BE][padding_len: u16 BE][content][random padding]`
/// blocks. Each direction switches independently: this writer switches by
/// emitting `CommandPaddingDirect (0x02)`, the reader switches on receiving
/// the peer's `0x02`. The first buffer starting with inner TLS Application
/// Data (`17 03 03`) while padding gets `0x02` when the shared filter has
/// reached `EnableXtls` (ClientHello seen, then a ServerHello selecting
/// TLS 1.3 via `supported_versions` with a non-CCM8 cipher) and the wire
/// is extractable (plain TLS / REALITY); otherwise it gets
/// `CommandPaddingEnd (0x01)`. Padding ends either way: after `0x01` the
/// write direction stays on outer TLS forever, after `0x02` subsequent
/// bytes go raw. Boxed wires (VLESS encryption / transport / no TLS)
/// always get `0x01`.
///
/// End-early rule: when the filter budget is exhausted and the state is
/// still below TLS 1.2+ (`<= IsTls`), the current write ends padding with
/// `0x01`. When TLS 1.2+ (or XTLS) was detected, padding does NOT end at
/// 8 packets; it continues until the first application-data buffer.
struct VisionPadder {
    uuid: [u8; 16],
    write_uuid: bool,
    packets_left: usize,
    filter_state: VisionFilterState,
    padding_ended: bool,
    direct_emitted: bool,
    /// Wire can be unwrapped to raw (plain TLS / REALITY). Boxed wires
    /// never emit direct.
    extractable: bool,
}

impl VisionPadder {
    fn new(uuid: [u8; 16], extractable: bool) -> Self {
        Self {
            uuid,
            write_uuid: true,
            packets_left: VISION_PACKETS_TO_FILTER,
            filter_state: VisionFilterState::Continue,
            padding_ended: false,
            direct_emitted: false,
            extractable,
        }
    }

    #[cfg(test)]
    fn is_padding_ended(&self) -> bool {
        self.padding_ended
    }

    fn direct_emitted(&self) -> bool {
        self.direct_emitted
    }

    #[cfg(test)]
    fn filter_state(&self) -> VisionFilterState {
        self.filter_state
    }

    /// Feed one packet of inner plaintext to the shared TLS filter. The
    /// bridge calls this for read-direction plaintext (post-unpadding);
    /// [`Self::pad`] calls it for write-direction plaintext (pre-padding).
    /// Only the first `VISION_PACKETS_TO_FILTER` packets across both
    /// directions are filtered, and filtering stops once the write
    /// direction has ended padding or emitted direct (state can no longer
    /// change the outcome).
    fn filter(&mut self, data: &[u8]) {
        if self.padding_ended || self.direct_emitted || self.packets_left == 0 {
            return;
        }
        self.packets_left -= 1;
        if data.len() < 6 || data[0] != 0x16 || data[1] != 0x03 {
            return;
        }
        match data[5] {
            // ClientHello.
            0x01 => {
                if self.filter_state < VisionFilterState::IsTls {
                    self.filter_state = VisionFilterState::IsTls;
                }
            }
            // ServerHello.
            0x02 => self.filter_server_hello(data),
            _ => {}
        }
    }

    /// Parse a ServerHello record at the start of `data`: legacy version,
    /// cipher suite, and the `supported_versions` extension. TLS 1.3
    /// (`supported_versions` = `0x0304`) with a non-CCM8 cipher
    /// (`!= 0x1305`, TLS_AES_128_CCM_8_SHA256) enables XTLS direct;
    /// legacy version `>= 0x0303` is TLS 1.2+. Truncated / split hellos
    /// degrade to whatever could be determined (never enable XTLS on a
    /// partial parse).
    fn filter_server_hello(&mut self, data: &[u8]) {
        // Record header (5) + handshake header (4) + legacy_version (2).
        if data.len() < 11 {
            if self.filter_state < VisionFilterState::IsTls {
                self.filter_state = VisionFilterState::IsTls;
            }
            return;
        }
        let legacy_version = u16::from_be_bytes([data[9], data[10]]);
        // random (32) + session_id_len (1) + session_id + cipher (2) +
        // compression (1) + extensions_len (2) + extensions.
        let mut pos = 11 + 32;
        let mut cipher: Option<u16> = None;
        let mut supported_version: Option<u16> = None;
        if pos < data.len() {
            let session_id_len = data[pos] as usize;
            pos += 1 + session_id_len;
            if pos + 2 <= data.len() {
                cipher = Some(u16::from_be_bytes([data[pos], data[pos + 1]]));
                pos += 2 + 1; // cipher + compression method
                if pos + 2 <= data.len() {
                    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                    pos += 2;
                    let ext_end = (pos + ext_total).min(data.len());
                    while pos + 4 <= ext_end {
                        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
                        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
                        pos += 4;
                        if pos + ext_len > ext_end {
                            break;
                        }
                        // supported_versions (43): server selects one version.
                        if ext_type == 0x002b && ext_len >= 2 {
                            supported_version =
                                Some(u16::from_be_bytes([data[pos], data[pos + 1]]));
                        }
                        pos += ext_len;
                    }
                }
            }
        }
        if supported_version == Some(0x0304) && cipher != Some(0x1305) && cipher.is_some() {
            self.filter_state = VisionFilterState::EnableXtls;
        } else if legacy_version >= 0x0303 {
            if self.filter_state < VisionFilterState::IsTls12OrAbove {
                self.filter_state = VisionFilterState::IsTls12OrAbove;
            }
        } else if self.filter_state < VisionFilterState::IsTls {
            self.filter_state = VisionFilterState::IsTls;
        }
    }

    fn frame(&mut self, cmd: u8, content: &[u8], out: &mut Vec<u8>) {
        let pad_len: usize = if content.len() < 900 {
            let base = 900 - content.len();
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
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        out.extend_from_slice(content);
        if pad_len > 0 {
            let start = out.len();
            out.resize(start + pad_len, 0);
            rand::thread_rng().fill_bytes(&mut out[start..]);
        }
    }

    fn pad(&mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        if self.padding_ended || self.direct_emitted {
            // 0x01 already emitted: outer-TLS passthrough. 0x02 already
            // emitted: bridge queues raw behind the direct frame and does
            // not call pad(); returning data unchanged is the safe fallback.
            return data.to_vec();
        }
        self.filter(data);
        let is_tls_appdata =
            data.len() >= 3 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03;
        let (final_cmd, end_padding) = if is_tls_appdata {
            if self.filter_state == VisionFilterState::EnableXtls && self.extractable {
                (VISION_CMD_DIRECT, true)
            } else {
                (VISION_CMD_END, true)
            }
        } else if self.packets_left == 0 && self.filter_state <= VisionFilterState::IsTls {
            // Filter budget exhausted without TLS 1.2+: end early. With
            // TLS 1.2+ padding continues past 8 packets until appdata.
            (VISION_CMD_END, true)
        } else {
            (VISION_CMD_CONTINUE, false)
        };

        let mut out = Vec::new();
        let chunks: Vec<&[u8]> = data.chunks(8192).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let cmd = if idx + 1 == chunks.len() {
                final_cmd
            } else {
                VISION_CMD_CONTINUE
            };
            self.frame(cmd, chunk, &mut out);
        }
        if end_padding {
            if final_cmd == VISION_CMD_DIRECT {
                self.direct_emitted = true;
            } else {
                self.padding_ended = true;
            }
        }
        out
    }

    /// Empty-content direct frame, for switching the write direction to
    /// raw when no application data is at hand (peer already sent direct,
    /// or far EOF with XTLS enabled). `None` when padding already ended
    /// with `0x01` (write direction stays on outer TLS; never emit direct
    /// after end), direct was already emitted, or the wire is boxed.
    fn empty_direct_frame(&mut self) -> Option<Vec<u8>> {
        if self.padding_ended || self.direct_emitted || !self.extractable {
            return None;
        }
        let mut out = Vec::new();
        self.frame(VISION_CMD_DIRECT, &[], &mut out);
        self.direct_emitted = true;
        Some(out)
    }

    /// [`Self::empty_direct_frame`] only when the filter enabled XTLS
    /// (far-EOF case: do not splice a non-TLS-1.3 stream on close).
    fn empty_direct_frame_if_enabled(&mut self) -> Option<Vec<u8>> {
        if self.filter_state != VisionFilterState::EnableXtls {
            return None;
        }
        self.empty_direct_frame()
    }
}

enum VisionUnpadState {
    ReadUuid {
        buf: [u8; 16],
        filled: usize,
    },
    ReadHeader {
        buf: [u8; 5],
        filled: usize,
    },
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
    /// `CommandPaddingDirect (0x02)` frame completed: outer TLS is being
    /// unwrapped and subsequent bytes arrive raw on the underlying socket.
    Direct,
}

/// Result of feeding decrypted bytes to [`VisionUnpadder`].
struct UnpadOutput {
    /// Application bytes (direct-frame content plus any already-decrypted
    /// bytes that followed the direct frame in the same input, in order).
    plain: Vec<u8>,
    /// True only on the feed that completed a `CommandPaddingDirect (0x02)`
    /// frame; the caller must then unwrap outer TLS and splice raw.
    direct: bool,
}

/// Read-side Vision streaming unpadder.
///
/// Correctly handles arbitrary TCP read splits (even 1 byte per read) and
/// coalesced reads (multiple padded frames, a terminating `CommandPaddingEnd`
/// frame, or a `CommandPaddingDirect (0x02)` frame, each followed immediately
/// by unpadded bytes in the same read buffer).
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

    #[cfg(test)]
    fn is_unpadded(&self) -> bool {
        matches!(self.state, VisionUnpadState::Unpadded)
    }

    #[cfg(test)]
    fn is_direct(&self) -> bool {
        matches!(self.state, VisionUnpadState::Direct)
    }

    fn feed(&mut self, mut input: &[u8]) -> Result<UnpadOutput> {
        let mut out = Vec::new();
        let mut direct = false;
        while !input.is_empty() {
            match &mut self.state {
                VisionUnpadState::Unpadded | VisionUnpadState::Direct => {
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
                        if cmd > VISION_CMD_DIRECT {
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
                            if cmd == VISION_CMD_DIRECT {
                                direct = true;
                            }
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
                            if c == VISION_CMD_DIRECT {
                                direct = true;
                            }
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
                        if c == VISION_CMD_DIRECT {
                            direct = true;
                        }
                        self.state = Self::next_after_frame(c);
                    }
                }
            }
        }
        Ok(UnpadOutput { plain: out, direct })
    }

    fn next_after_frame(cmd: u8) -> VisionUnpadState {
        match cmd {
            VISION_CMD_CONTINUE => VisionUnpadState::ReadHeader {
                buf: [0u8; 5],
                filled: 0,
            },
            VISION_CMD_DIRECT => VisionUnpadState::Direct,
            _ => VisionUnpadState::Unpadded,
        }
    }
}

enum RespStrip {
    Done,
    Head { buf: [u8; 2], filled: usize },
    Addons { remaining: usize },
}

/// Single-task Vision bridge state machine with split read/write direct
/// state. Each direction switches independently:
///
/// - Write: switches by emitting our own `CommandPaddingDirect (0x02)`
///   (padder decision on first inner appdata, an empty direct frame when
///   the peer went direct first, or an empty direct frame on far EOF when
///   XTLS is enabled). The direct frame queues encrypted behind any
///   already-queued continue frames; subsequent far data queues raw behind
///   it; once the encrypted queue drains and TLS flushes, writes bypass
///   rustls (`VisionWire::poll_write_raw`). Reads stay on TLS.
/// - Read: switches on receiving the peer's `0x02`. Buffered plaintext
///   (direct-frame content, already-decrypted leftovers, rustls-buffered
///   plaintext) is delivered first, then reads bypass rustls
///   (`VisionWire::poll_read_raw`, record-boundary checked). Writes stay
///   on TLS unless/until our own direct frame is emitted. If padding
///   already ended with `0x01`, no direct frame is appended and the write
///   direction stays on outer TLS for the life of the connection.
///
/// One task owns the whole wire (no `tokio::io::split` halves). Downlink
/// TLS reads use `poll_fill_buf` (at most one decrypted TLS record chunk,
/// never a batch read into the next record) over a record-gated reader,
/// so raw splice bytes are never fed to rustls. When both directions are
/// direct the bypass simply stays in place (no socket extraction needed).
/// Half-closes propagate in each direction independently: a direct write
/// direction shuts down raw (TCP FIN, no `close_notify` into the peer's
/// raw reader), a TLS write direction shuts down TLS.
struct VisionBridgeState {
    far_r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    far_w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    wire: VisionWire,
    padder: VisionPadder,
    unpadder: VisionUnpadder,
    resp_strip: RespStrip,
    pending_resp: bool,
    /// Bytes to write to the wire, from `up_pos`: Vision-framed/TLS bytes
    /// before the write-direction direct transition completes, raw bytes
    /// after. A queued direct frame is always the last encrypted item.
    up_pending: Vec<u8>,
    up_pos: usize,
    /// Far data received while the write direct transition is flushing
    /// encrypted bytes; sent raw immediately after the transition.
    up_raw_queued: Vec<u8>,
    /// Application bytes to write to the far end, from `down_pos`.
    down_pending: Vec<u8>,
    down_pos: usize,
    far_eof: bool,
    down_eof: bool,
    wire_write_shutdown: bool,
    far_write_shutdown: bool,
    /// Our direct frame is queued/flushing encrypted; write switch to raw
    /// is pending drain + TLS flush.
    write_direct_pending: bool,
    /// Write direction is raw (bypasses rustls).
    write_direct: bool,
    /// Read direction is raw (peer sent direct; bypasses rustls).
    read_direct: bool,
    up_tmp: Vec<u8>,
}

impl VisionBridgeState {
    fn up_drained(&self) -> bool {
        self.up_pos >= self.up_pending.len()
    }
    fn down_drained(&self) -> bool {
        self.down_pos >= self.down_pending.len()
    }

    /// Strip the VLESS response header (client side) from the head of the
    /// downlink, then unpad. Returns the unpadder output for the remainder.
    fn process_down_chunk(&mut self, mut chunk: &[u8]) -> Result<UnpadOutput> {
        loop {
            match &mut self.resp_strip {
                RespStrip::Done => break,
                RespStrip::Head { buf, filled } => {
                    let take = (2 - *filled).min(chunk.len());
                    buf[*filled..*filled + take].copy_from_slice(&chunk[..take]);
                    *filled += take;
                    chunk = &chunk[take..];
                    if *filled < 2 {
                        return Ok(UnpadOutput {
                            plain: Vec::new(),
                            direct: false,
                        });
                    }
                    if buf[0] != 0 {
                        return Err(anyhow!(
                            "vision bridge: bad VLESS response version {}",
                            buf[0]
                        ));
                    }
                    let addon_len = buf[1] as usize;
                    self.resp_strip = if addon_len > 0 {
                        RespStrip::Addons {
                            remaining: addon_len,
                        }
                    } else {
                        RespStrip::Done
                    };
                }
                RespStrip::Addons { remaining } => {
                    let take = (*remaining).min(chunk.len());
                    *remaining -= take;
                    chunk = &chunk[take..];
                    if *remaining > 0 {
                        return Ok(UnpadOutput {
                            plain: Vec::new(),
                            direct: false,
                        });
                    }
                    self.resp_strip = RespStrip::Done;
                }
            }
        }
        if chunk.is_empty() {
            return Ok(UnpadOutput {
                plain: Vec::new(),
                direct: false,
            });
        }
        self.unpadder.feed(chunk)
    }

    /// Queue an empty-content direct frame behind already-queued encrypted
    /// bytes (and a pending VLESS response header, which must still go out
    /// encrypted first), switching the write direction to raw once the
    /// queue drains. No-op when padding already ended with `0x01`, direct
    /// was already emitted, or the wire is boxed.
    fn queue_empty_direct(&mut self, only_if_enabled: bool) {
        let frame = if only_if_enabled {
            self.padder.empty_direct_frame_if_enabled()
        } else {
            self.padder.empty_direct_frame()
        };
        if let Some(frame) = frame {
            if self.pending_resp {
                self.pending_resp = false;
                self.up_pending.extend_from_slice(&[0u8, 0u8]);
            }
            self.up_pending.extend_from_slice(&frame);
            self.write_direct_pending = true;
        }
    }

    fn on_far_eof(&mut self) {
        self.far_eof = true;
        if self.write_direct || self.write_direct_pending {
            // Direct frame already queued/emitted; raw shutdown follows
            // the transition. No close_notify into the raw reader.
            return;
        }
        // Far EOF before direct: empty direct frame if XTLS is enabled,
        // then raw shutdown after it flushes.
        self.queue_empty_direct(true);
        if self.write_direct_pending {
            return;
        }
        if self.pending_resp {
            self.pending_resp = false;
            self.up_pending.extend_from_slice(&[0u8, 0u8]);
        }
    }

    /// Poll once; `Ready(())` means the bridge is finished (both directions
    /// closed or a fatal error). All ready-able directions are polled before
    /// returning `Pending`, so wakers are registered for every wait.
    fn poll_bridge(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        for _ in 0..128 {
            let mut progress = false;

            // 1) Write direct transition: once queued encrypted bytes
            //    (continue frames + direct frame) have drained, flush TLS
            //    (rustls may still buffer ciphertext), then writes go raw.
            if self.write_direct_pending && self.up_drained() {
                match Pin::new(&mut self.wire).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.write_direct_pending = false;
                        self.write_direct = true;
                        self.up_pending.clear();
                        self.up_pos = 0;
                        if !self.up_raw_queued.is_empty() {
                            self.up_pending = std::mem::take(&mut self.up_raw_queued);
                        }
                        progress = true;
                    }
                    Poll::Ready(Err(e)) => {
                        tracing::debug!("vision direct flush failed: {e}");
                        return Poll::Ready(());
                    }
                    Poll::Pending => {}
                }
            }

            // 2) Uplink write to wire (TLS until write-direct, raw after).
            if !self.up_drained() {
                let pending = std::mem::take(&mut self.up_pending);
                let pos = self.up_pos;
                let result = if self.write_direct {
                    self.wire.poll_write_raw(cx, &pending[pos..])
                } else {
                    Pin::new(&mut self.wire).poll_write(cx, &pending[pos..])
                };
                self.up_pending = pending;
                match result {
                    Poll::Ready(Ok(0)) => {
                        tracing::debug!("vision bridge: wire write returned 0");
                        return Poll::Ready(());
                    }
                    Poll::Ready(Ok(n)) => {
                        self.up_pos += n;
                        progress = true;
                        if self.up_drained() {
                            self.up_pending.clear();
                            self.up_pos = 0;
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        tracing::debug!("vision bridge: wire write failed: {e}");
                        return Poll::Ready(());
                    }
                    Poll::Pending => {}
                }
            } else {
                self.up_pending.clear();
                self.up_pos = 0;
                if self.far_eof && !self.write_direct_pending && !self.wire_write_shutdown {
                    let result = if self.write_direct {
                        self.wire.poll_shutdown_raw(cx)
                    } else {
                        Pin::new(&mut self.wire).poll_shutdown(cx)
                    };
                    match result {
                        Poll::Ready(result) => {
                            if let Err(e) = result {
                                tracing::debug!("vision bridge: wire shutdown: {e}");
                            }
                            self.wire_write_shutdown = true;
                            progress = true;
                        }
                        Poll::Pending => {}
                    }
                }
            }

            // 3) Downlink write to far end.
            if !self.down_drained() {
                let pending = std::mem::take(&mut self.down_pending);
                let pos = self.down_pos;
                let result = Pin::new(&mut self.far_w).poll_write(cx, &pending[pos..]);
                self.down_pending = pending;
                match result {
                    Poll::Ready(Ok(0)) => {
                        tracing::debug!("vision bridge: far write returned 0");
                        return Poll::Ready(());
                    }
                    Poll::Ready(Ok(n)) => {
                        self.down_pos += n;
                        progress = true;
                        if self.down_drained() {
                            self.down_pending.clear();
                            self.down_pos = 0;
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        tracing::debug!("vision bridge: far write failed: {e}");
                        return Poll::Ready(());
                    }
                    Poll::Pending => {}
                }
            } else {
                self.down_pending.clear();
                self.down_pos = 0;
                if self.down_eof && !self.far_write_shutdown {
                    match Pin::new(&mut self.far_w).poll_shutdown(cx) {
                        Poll::Ready(result) => {
                            if let Err(e) = result {
                                tracing::debug!("vision bridge: far shutdown: {e}");
                            }
                            self.far_write_shutdown = true;
                            progress = true;
                        }
                        Poll::Pending => {}
                    }
                }
            }

            // 4) Uplink read from far end (backpressured by queued writes).
            if !self.far_eof && self.up_drained() && self.up_raw_queued.is_empty() {
                let mut rb = ReadBuf::new(&mut self.up_tmp);
                match Pin::new(&mut self.far_r).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        progress = true;
                        if n == 0 {
                            self.on_far_eof();
                        } else {
                            let data = self.up_tmp[..n].to_vec();
                            if self.write_direct {
                                self.up_pending = data;
                                self.up_pos = 0;
                            } else if self.write_direct_pending {
                                self.up_raw_queued = data;
                            } else {
                                let framed = self.padder.pad(&data);
                                if self.padder.direct_emitted() {
                                    // Direct frame queued encrypted; raw
                                    // far data queues behind it.
                                    self.write_direct_pending = true;
                                }
                                self.up_pending = if self.pending_resp {
                                    self.pending_resp = false;
                                    let mut combined = Vec::with_capacity(2 + framed.len());
                                    combined.extend_from_slice(&[0u8, 0u8]);
                                    combined.extend_from_slice(&framed);
                                    combined
                                } else {
                                    framed
                                };
                                self.up_pos = 0;
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        tracing::debug!("vision bridge: far read failed: {e}");
                        progress = true;
                        self.on_far_eof();
                    }
                    Poll::Pending => {}
                }
            }

            // 5) Downlink read from wire (backpressured by far writes, so
            //    buffered plaintext is delivered before raw bytes).
            if !self.down_eof && self.down_drained() {
                enum DownRead {
                    Chunk(Vec<u8>, bool),
                    Raw(Vec<u8>),
                    Eof,
                    Pending,
                    Fatal,
                }
                let read = if self.read_direct {
                    let mut tmp = vec![0u8; 16384];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match self.wire.poll_read_raw(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                DownRead::Eof
                            } else {
                                tmp.truncate(n);
                                DownRead::Raw(tmp)
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            tracing::debug!("vision bridge: raw read failed: {e}");
                            DownRead::Fatal
                        }
                        Poll::Pending => DownRead::Pending,
                    }
                } else {
                    match Pin::new(&mut self.wire).poll_fill_buf(cx) {
                        Poll::Ready(Ok(chunk)) => {
                            let chunk = chunk.to_vec();
                            if chunk.is_empty() {
                                DownRead::Eof
                            } else {
                                let extractable = self.wire.is_extractable();
                                Pin::new(&mut self.wire).consume(chunk.len());
                                DownRead::Chunk(chunk, extractable)
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            tracing::debug!("vision bridge: wire read failed: {e}");
                            DownRead::Fatal
                        }
                        Poll::Pending => DownRead::Pending,
                    }
                };
                match read {
                    DownRead::Pending => {}
                    DownRead::Fatal => return Poll::Ready(()),
                    DownRead::Eof => {
                        self.down_eof = true;
                        progress = true;
                    }
                    DownRead::Raw(data) => {
                        self.down_pending.extend_from_slice(&data);
                        progress = true;
                    }
                    DownRead::Chunk(chunk, extractable) => {
                        progress = true;
                        match self.process_down_chunk(&chunk) {
                            Ok(out) => {
                                // Shared TLS filter: read plaintext
                                // (post-unpadding) counts toward the same
                                // first-8-packets budget as write plaintext.
                                if !out.plain.is_empty() {
                                    self.padder.filter(&out.plain);
                                }
                                if out.direct {
                                    if !extractable {
                                        tracing::debug!(
                                            "vision direct: peer requested \
                                             CommandPaddingDirect (0x02) raw splice \
                                             over a non-TLS wire (VLESS encryption / \
                                             transport), unsupported"
                                        );
                                        return Poll::Ready(());
                                    }
                                    // Drain plaintext rustls already
                                    // decrypted (delivered after this
                                    // chunk's plain, before raw bytes) and
                                    // verify the record boundary, then
                                    // reads go raw. Writes stay on TLS
                                    // unless our own direct follows.
                                    match self.wire.take_buffered_plaintext() {
                                        Ok(buffered) => {
                                            self.read_direct = true;
                                            if !out.plain.is_empty() {
                                                self.down_pending.extend_from_slice(&out.plain);
                                            }
                                            if !buffered.is_empty() {
                                                self.down_pending.extend_from_slice(&buffered);
                                            }
                                            // Peer direct before our own
                                            // appdata: append an
                                            // empty-content direct frame
                                            // after queued encrypted
                                            // continue frames, then raw.
                                            // Never after an emitted 0x01
                                            // (padder returns None).
                                            if !self.write_direct && !self.write_direct_pending {
                                                self.queue_empty_direct(false);
                                            }
                                        }
                                        Err(e) => {
                                            tracing::debug!("vision direct unwrap failed: {e}");
                                            return Poll::Ready(());
                                        }
                                    }
                                } else if !out.plain.is_empty() {
                                    self.down_pending.extend_from_slice(&out.plain);
                                }
                            }
                            Err(e) => {
                                tracing::debug!("vision unpad failed: {e}");
                                return Poll::Ready(());
                            }
                        }
                    }
                }
            }

            if self.far_eof
                && self.down_eof
                && self.up_drained()
                && self.up_raw_queued.is_empty()
                && self.down_drained()
                && self.wire_write_shutdown
                && self.far_write_shutdown
            {
                return Poll::Ready(());
            }
            if !progress {
                return Poll::Pending;
            }
        }
        // Fairness cap: yield to other tasks under continuous load.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn vision_bridge(
    wire: VisionWire,
    uuid: [u8; 16],
    strip_vless_resp: bool,
    prepend_vless_resp: bool,
) -> BoxStream {
    bridged(move |far| async move {
        let (far_r, far_w) = tokio::io::split(far);
        let extractable = wire.is_extractable();
        let mut state = VisionBridgeState {
            far_r,
            far_w,
            wire,
            padder: VisionPadder::new(uuid, extractable),
            unpadder: VisionUnpadder::new(uuid),
            resp_strip: if strip_vless_resp {
                RespStrip::Head {
                    buf: [0u8; 2],
                    filled: 0,
                }
            } else {
                RespStrip::Done
            },
            pending_resp: prepend_vless_resp,
            up_pending: Vec::new(),
            up_pos: 0,
            up_raw_queued: Vec::new(),
            down_pending: Vec::new(),
            down_pos: 0,
            far_eof: false,
            down_eof: false,
            wire_write_shutdown: false,
            far_write_shutdown: false,
            write_direct_pending: false,
            write_direct: false,
            read_direct: false,
            up_tmp: vec![0u8; 16384],
        };
        std::future::poll_fn(|cx| state.poll_bridge(cx)).await;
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
async fn read_addr_vless<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Addr> {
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

// ---------------- VLESS XUDP (Mux.Cool UDP subset) ----------------

const VLESS_CMD_TCP: u8 = 1;
const VLESS_CMD_UDP: u8 = 2;
const VLESS_CMD_MUX: u8 = 3;

const XUDP_STATUS_NEW: u8 = 1;
const XUDP_STATUS_KEEP: u8 = 2;
const XUDP_STATUS_END: u8 = 3;
const XUDP_STATUS_KEEPALIVE: u8 = 4;

const XUDP_OPT_DATA: u8 = 0x01;
const XUDP_OPT_ERROR: u8 = 0x02;

const XUDP_NET_UDP: u8 = 2;
const XUDP_MAX_META_LEN: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VlessPacketEncoding {
    /// Explicit `packet_encoding: ""` -> legacy fixed-destination `cmd = 2`.
    None,
    /// Absent/null or `"xudp"` -> multi-destination XUDP (`cmd = 3`).
    Xudp,
}

fn parse_vless_packet_encoding(v: &Value, flow: &str) -> Result<VlessPacketEncoding> {
    let enc = match v.get("packet_encoding") {
        None | Some(Value::Null) => VlessPacketEncoding::Xudp,
        Some(Value::String(raw)) => match raw.as_str() {
            "" => VlessPacketEncoding::None,
            "xudp" => VlessPacketEncoding::Xudp,
            "packetaddr" => {
                return Err(anyhow!(
                    "vless packet_encoding 'packetaddr' is not implemented in this kernel (use 'xudp' or '')"
                ));
            }
            other => {
                return Err(anyhow!(
                    "vless packet_encoding '{other}' unknown (expected 'xudp', '', or 'packetaddr')"
                ));
            }
        },
        Some(other) => {
            return Err(anyhow!(
                "vless packet_encoding must be a string, got {other}"
            ));
        }
    };
    if flow == FLOW_VISION && enc == VlessPacketEncoding::None {
        return Err(anyhow!(
            "vless flow '{FLOW_VISION}' requires XUDP (cannot disable packet_encoding with '')"
        ));
    }
    Ok(enc)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XudpFrame {
    session_id: u16,
    status: u8,
    opt: u8,
    addr: Option<Addr>,
    global_id: Option<[u8; 8]>,
    payload: Option<Vec<u8>>,
}

fn parse_addr_vless_slice(buf: &[u8], port: u16) -> Result<(Addr, usize)> {
    let Some(&atyp) = buf.first() else {
        return Err(anyhow!("vless xudp: truncated address atyp"));
    };
    match atyp {
        1 => {
            if buf.len() < 5 {
                return Err(anyhow!("vless xudp: truncated IPv4 address"));
            }
            let ip: [u8; 4] = buf[1..5].try_into().unwrap();
            Ok((Addr::Socket(SocketAddr::from((ip, port))), 5))
        }
        2 => {
            if buf.len() < 2 {
                return Err(anyhow!("vless xudp: truncated domain length"));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len {
                return Err(anyhow!("vless xudp: truncated domain address"));
            }
            let host = String::from_utf8(buf[2..2 + len].to_vec())
                .map_err(|_| anyhow!("vless xudp: invalid utf-8 domain"))?;
            Ok((Addr::Domain(host, port), 2 + len))
        }
        3 => {
            if buf.len() < 17 {
                return Err(anyhow!("vless xudp: truncated IPv6 address"));
            }
            let ip: [u8; 16] = buf[1..17].try_into().unwrap();
            Ok((Addr::Socket(SocketAddr::from((ip, port))), 17))
        }
        other => Err(anyhow!("vless xudp: bad atyp {other}")),
    }
}

fn encode_xudp_frame(
    status: u8,
    opt: u8,
    dest: Option<&Addr>,
    global_id: Option<[u8; 8]>,
    payload: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if let Some(data) = payload {
        if data.len() > u16::MAX as usize {
            return Err(anyhow!(
                "vless xudp packet too large: {} > {}",
                data.len(),
                u16::MAX
            ));
        }
    }
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&0u16.to_be_bytes()); // session_id = 0
    meta.push(status);
    meta.push(opt);
    match status {
        XUDP_STATUS_NEW | XUDP_STATUS_KEEP => {
            if let Some(addr) = dest {
                let addr_enc = encode_addr_vless(addr)?;
                meta.push(XUDP_NET_UDP);
                meta.extend_from_slice(&addr.port().to_be_bytes());
                meta.extend_from_slice(&addr_enc);
                if status == XUDP_STATUS_NEW {
                    if let Some(gid) = global_id {
                        meta.extend_from_slice(&gid);
                    }
                }
            }
        }
        XUDP_STATUS_END | XUDP_STATUS_KEEPALIVE => {}
        other => return Err(anyhow!("vless xudp: unknown frame status {other}")),
    }
    if meta.len() > XUDP_MAX_META_LEN {
        return Err(anyhow!(
            "vless xudp: encoded metadata {} exceeds limit {XUDP_MAX_META_LEN}",
            meta.len()
        ));
    }
    let data_cap = payload.map_or(0, |d| 2 + d.len());
    let mut out = Vec::with_capacity(2 + meta.len() + data_cap);
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    if let Some(data) = payload {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        if !data.is_empty() {
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

fn decode_xudp_meta(meta: &[u8]) -> Result<XudpFrame> {
    if meta.len() < 4 {
        return Err(anyhow!(
            "vless xudp: truncated metadata ({} < 4)",
            meta.len()
        ));
    }
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let opt = meta[3];
    let rest = &meta[4..];
    match status {
        XUDP_STATUS_NEW => {
            if session_id != 0 {
                return Err(anyhow!(
                    "vless xudp: general mux not implemented (session_id={session_id})"
                ));
            }
            if rest.len() < 4 {
                return Err(anyhow!("vless xudp: truncated metadata in New frame"));
            }
            let network = rest[0];
            if network != XUDP_NET_UDP {
                return Err(anyhow!(
                    "vless xudp: general mux not implemented (network={network}, expected UDP=2)"
                ));
            }
            let port = u16::from_be_bytes([rest[1], rest[2]]);
            let (addr, consumed) = parse_addr_vless_slice(&rest[3..], port)?;
            let tail = &rest[3 + consumed..];
            let global_id = match tail.len() {
                8 => Some(tail.try_into().unwrap()),
                0 => None,
                n => {
                    return Err(anyhow!(
                        "vless xudp: truncated or invalid global_id metadata length {n}"
                    ));
                }
            };
            Ok(XudpFrame {
                session_id,
                status,
                opt,
                addr: Some(addr),
                global_id,
                payload: None,
            })
        }
        XUDP_STATUS_KEEP => {
            if session_id != 0 {
                return Err(anyhow!(
                    "vless xudp: general mux not implemented (session_id={session_id})"
                ));
            }
            if rest.is_empty() {
                return Ok(XudpFrame {
                    session_id,
                    status,
                    opt,
                    addr: None,
                    global_id: None,
                    payload: None,
                });
            }
            if rest.len() < 4 {
                return Err(anyhow!("vless xudp: truncated metadata in Keep frame"));
            }
            let network = rest[0];
            if network != XUDP_NET_UDP {
                return Err(anyhow!(
                    "vless xudp: general mux not implemented (network={network}, expected UDP=2)"
                ));
            }
            let port = u16::from_be_bytes([rest[1], rest[2]]);
            let (addr, consumed) = parse_addr_vless_slice(&rest[3..], port)?;
            if 3 + consumed != rest.len() {
                return Err(anyhow!("vless xudp: trailing metadata bytes in Keep frame"));
            }
            Ok(XudpFrame {
                session_id,
                status,
                opt,
                addr: Some(addr),
                global_id: None,
                payload: None,
            })
        }
        XUDP_STATUS_END => {
            if session_id != 0 {
                return Err(anyhow!(
                    "vless xudp: general mux not implemented (session_id={session_id})"
                ));
            }
            if !rest.is_empty() {
                return Err(anyhow!("vless xudp: unexpected metadata in End frame"));
            }
            Ok(XudpFrame {
                session_id,
                status,
                opt,
                addr: None,
                global_id: None,
                payload: None,
            })
        }
        XUDP_STATUS_KEEPALIVE => {
            if !rest.is_empty() {
                return Err(anyhow!(
                    "vless xudp: unexpected metadata in KeepAlive frame"
                ));
            }
            Ok(XudpFrame {
                session_id,
                status,
                opt,
                addr: None,
                global_id: None,
                payload: None,
            })
        }
        other => Err(anyhow!("vless xudp: unknown frame status {other}")),
    }
}

async fn read_xudp_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<XudpFrame>> {
    let mut first = [0u8; 1];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let second = r
        .read_u8()
        .await
        .map_err(|e| anyhow!("vless xudp: truncated meta_len: {e}"))?;
    let meta_len = u16::from_be_bytes([first[0], second]) as usize;
    if meta_len < 4 {
        return Err(anyhow!("vless xudp: meta_len too small ({meta_len} < 4)"));
    }
    if meta_len > XUDP_MAX_META_LEN {
        return Err(anyhow!(
            "vless xudp: meta_len {meta_len} exceeds limit {XUDP_MAX_META_LEN}"
        ));
    }
    let mut meta = vec![0u8; meta_len];
    r.read_exact(&mut meta)
        .await
        .map_err(|e| anyhow!("vless xudp: truncated metadata: {e}"))?;
    let mut frame = decode_xudp_meta(&meta)?;
    if frame.opt & XUDP_OPT_DATA != 0 {
        let data_len = r
            .read_u16()
            .await
            .map_err(|e| anyhow!("vless xudp: truncated data length: {e}"))?
            as usize;
        let mut payload = vec![0u8; data_len];
        if data_len > 0 {
            r.read_exact(&mut payload)
                .await
                .map_err(|e| anyhow!("vless xudp: truncated payload: {e}"))?;
        }
        frame.payload = Some(payload);
    }
    if frame.opt & XUDP_OPT_ERROR != 0 {
        return Err(anyhow!(
            "vless xudp: peer error flag set (opt=0x{:02x})",
            frame.opt
        ));
    }
    Ok(Some(frame))
}

// ---------------- VLESS ----------------

struct VlessOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    uuid: [u8; 16],
    flow: String,
    packet_encoding: VlessPacketEncoding,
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

    /// Vision dial: outer TLS stays extractable for direct splice. With
    /// VLESS encryption also enabled the encryption record layer sits
    /// outside TLS, so the wire degrades to `Boxed` and a peer direct
    /// command errors explicitly (unwrap of the encryption layer is not
    /// implemented).
    async fn dial_vless_stream_vision(&self) -> Result<VisionWire> {
        let wire = dial_wire_vision(&self.cfg, &self.server).await?;
        if let Some(ref enc) = self.encryption {
            Ok(VisionWire::boxed(enc.handshake(Box::pin(wire)).await?))
        } else {
            Ok(wire)
        }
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
                "vless udp (cmd=2) session is bound to fixed dest {}, cannot send to {dest} (use packet_encoding 'xudp' for multi-destination UDP)",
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

/// Multi-destination VLESS XUDP (`cmd = 3`) outbound session.
///
/// GlobalID approximation: Xray derives GlobalID as keyed BLAKE3 of the local
/// UDP source tuple for cone-NAT persistence across reconnects; our
/// `UdpSession` API has no source tuple, so each outbound session generates a
/// fresh random 8-byte GlobalID (cross-reconnect NAT persistence is not
/// guaranteed).
struct VlessXudpSession {
    global_id: [u8; 8],
    reader: tokio::sync::Mutex<(tokio::io::ReadHalf<BoxStream>, bool, Option<Addr>)>,
    writer: tokio::sync::Mutex<(tokio::io::WriteHalf<BoxStream>, bool)>,
}

#[async_trait]
impl UdpSession for VlessXudpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let mut g = self.writer.lock().await;
        let (w, sent_first) = &mut *g;
        let (status, gid) = if !*sent_first {
            (XUDP_STATUS_NEW, Some(self.global_id))
        } else {
            (XUDP_STATUS_KEEP, None)
        };
        let frame = encode_xudp_frame(status, XUDP_OPT_DATA, Some(dest), gid, Some(data))?;
        w.write_all(&frame).await?;
        w.flush().await?;
        *sent_first = true;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut g = self.reader.lock().await;
        let (r, resp_stripped, last_addr) = &mut *g;
        if !*resp_stripped {
            let mut resp = [0u8; 2];
            r.read_exact(&mut resp).await?;
            if resp[0] != 0 {
                return Err(anyhow!("vless xudp: bad response version {}", resp[0]));
            }
            let addon_len = resp[1] as usize;
            if addon_len > 0 {
                let mut addons = vec![0u8; addon_len];
                r.read_exact(&mut addons).await?;
            }
            *resp_stripped = true;
        }
        loop {
            let Some(frame) = read_xudp_frame(r).await? else {
                return Err(anyhow!("vless xudp: stream closed (EOF)"));
            };
            match frame.status {
                XUDP_STATUS_KEEPALIVE => continue,
                XUDP_STATUS_END => return Err(anyhow!("vless xudp: session ended by peer")),
                XUDP_STATUS_NEW | XUDP_STATUS_KEEP => {
                    let from = match frame.addr {
                        Some(a) => {
                            *last_addr = Some(a.clone());
                            a
                        }
                        None => last_addr.clone().ok_or_else(|| {
                            anyhow!("vless xudp: Keep reply received without source address")
                        })?,
                    };
                    if let Some(payload) = frame.payload {
                        return Ok((from, payload));
                    }
                }
                other => return Err(anyhow!("vless xudp: unexpected reply status {other}")),
            }
        }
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
        let addons = encode_vless_addons(&self.flow);
        let mut header = vec![0u8]; // version
        header.extend_from_slice(&self.uuid);
        header.push(addons.len() as u8);
        header.extend_from_slice(&addons);
        header.push(1); // cmd TCP
        header.extend_from_slice(&dest.port().to_be_bytes());
        header.extend_from_slice(&addr_enc);

        if self.flow == FLOW_VISION {
            let mut wire = self.dial_vless_stream_vision().await?;
            wire.write_all(&header).await?;
            wire.flush().await?;
            Ok(vision_bridge(wire, self.uuid, true, false))
        } else {
            let mut wire = self.dial_vless_stream().await?;
            wire.write_all(&header).await?;
            wire.flush().await?;
            // Lazily strip response header (version + addons) on downlink.
            Ok(bridged(move |far| async move {
                let (mut far_r, mut far_w) = tokio::io::split(far);
                let (mut wire_r, mut wire_w) = tokio::io::split(wire);
                let up = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut far_r, &mut wire_w).await;
                    let _ = wire_w.shutdown().await;
                });
                // Guarded: pump abort (near drop) must not detach this sub-pump.
                let _up = crate::transport::AbortOnDrop(up);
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
            }))
        }
    }

    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        match self.packet_encoding {
            VlessPacketEncoding::None => {
                if self.flow == FLOW_VISION {
                    return Err(anyhow!(
                        "vless udp with flow='{FLOW_VISION}' requires XUDP (cannot use cmd=2)"
                    ));
                }
                let addr_enc = encode_addr_vless(dest)?;
                let mut wire = self.dial_vless_stream().await?;
                let mut header = vec![0u8]; // version
                header.extend_from_slice(&self.uuid);
                header.push(0); // no addons
                header.push(VLESS_CMD_UDP); // cmd UDP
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
            VlessPacketEncoding::Xudp => {
                let addons = encode_vless_addons(&self.flow);
                let mut header = vec![0u8]; // version
                header.extend_from_slice(&self.uuid);
                header.push(addons.len() as u8);
                header.extend_from_slice(&addons);
                header.push(VLESS_CMD_MUX); // cmd Mux (XUDP); port/addr omitted per Xray spec

                let (stream, resp_stripped) = if self.flow == FLOW_VISION {
                    let mut wire = self.dial_vless_stream_vision().await?;
                    wire.write_all(&header).await?;
                    wire.flush().await?;
                    // vision_bridge strips the 2-byte VLESS response header on downlink.
                    (vision_bridge(wire, self.uuid, true, false), true)
                } else {
                    let mut wire = self.dial_vless_stream().await?;
                    wire.write_all(&header).await?;
                    wire.flush().await?;
                    (wire, false)
                };
                let mut global_id = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut global_id);
                let (r, w) = tokio::io::split(stream);
                Ok(Box::new(VlessXudpSession {
                    global_id,
                    reader: tokio::sync::Mutex::new((r, resp_stripped, None)),
                    writer: tokio::sync::Mutex::new((w, false)),
                }))
            }
        }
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
const ANYTLS_UPDATE_PADDING_SCHEME: u8 = 6;

/// Validate an AnyTLS padding scheme (lines `stop=N` or
/// `N=min-max[,c,min-max...]`). Returns the joined scheme to push to
/// the client, or None when unset/empty (padding disabled upstream).
fn anytls_padding_scheme(v: &Value) -> Result<Option<String>> {
    let lines = arr_strict(v, "padding_scheme", "anytls")?;
    if lines.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for line in lines {
        let line = line
            .as_str()
            .ok_or_else(|| anyhow!("anytls padding_scheme entries must be strings"))?
            .trim();
        let (key, rest) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("anytls padding_scheme bad line '{line}'"))?;
        if key == "stop" {
            rest.parse::<u32>()
                .map_err(|_| anyhow!("anytls padding_scheme bad stop '{line}'"))?;
        } else {
            key.parse::<u32>()
                .map_err(|_| anyhow!("anytls padding_scheme bad packet index '{line}'"))?;
            for part in rest.split(',') {
                if part == "c" {
                    continue;
                }
                let (lo, hi) = part
                    .split_once('-')
                    .ok_or_else(|| anyhow!("anytls padding_scheme bad range '{line}'"))?;
                let lo: u32 = lo
                    .parse()
                    .map_err(|_| anyhow!("anytls padding_scheme bad range '{line}'"))?;
                let hi: u32 = hi
                    .parse()
                    .map_err(|_| anyhow!("anytls padding_scheme bad range '{line}'"))?;
                if lo > hi {
                    return Err(anyhow!("anytls padding_scheme range min>max '{line}'"));
                }
            }
        }
        out.push(line.to_string());
    }
    Ok(Some(out.join("\n")))
}

fn parse_duration_secs(v: &Value, key: &str) -> Result<Option<f64>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let secs = n
                .as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .ok_or_else(|| anyhow!("anytls {key}: bad duration {n}"))?;
            Ok(Some(secs))
        }
        Some(Value::String(s)) => {
            let s = s.trim();
            let (num, mult) = if let Some(x) = s.strip_suffix("ms") {
                (x, 0.001)
            } else if let Some(x) = s.strip_suffix('s') {
                (x, 1.0)
            } else if let Some(x) = s.strip_suffix('m') {
                (x, 60.0)
            } else if let Some(x) = s.strip_suffix('h') {
                (x, 3600.0)
            } else {
                (s, 1.0)
            };
            let secs = num
                .parse::<f64>()
                .map(|n| n * mult)
                .map_err(|_| anyhow!("anytls {key}: bad duration '{s}'"))?;
            if !secs.is_finite() || secs < 0.0 {
                return Err(anyhow!("anytls {key}: bad duration '{s}'"));
            }
            Ok(Some(secs))
        }
        Some(other) => Err(anyhow!("anytls {key} must be duration, got {other}")),
    }
}

/// Session-pool params imply multi-stream reuse, which is not
/// implemented: upstream defaults (check 30s, timeout 30s, min 0)
/// are accepted, anything else is an explicit error.
fn validate_anytls_outbound(v: &Value) -> Result<()> {
    if let Some(n) = parse_duration_secs(v, "idle_session_check_interval")? {
        if (n - 30.0).abs() > f64::EPSILON {
            return Err(anyhow!(
                "anytls idle_session_check_interval non-default unsupported (no session pool in this kernel)"
            ));
        }
    }
    if let Some(n) = parse_duration_secs(v, "idle_session_timeout")? {
        if (n - 30.0).abs() > f64::EPSILON {
            return Err(anyhow!(
                "anytls idle_session_timeout non-default unsupported (no session pool in this kernel)"
            ));
        }
    }
    if let Some(n) = u_strict_range(v, "min_idle_session", "anytls outbound", 0, i32::MAX as u64)? {
        if n != 0 {
            return Err(anyhow!(
                "anytls min_idle_session unsupported (no session pool in this kernel)"
            ));
        }
    }
    Ok(())
}

fn validate_anytls_inbound_semantics(v: &Value) -> Result<()> {
    validate_tls_and_transport_objects(v, "anytls inbound", true)?;
    let _ = s_strict(v, "tag", "anytls inbound")?;
    parse_listen_ip(v, "anytls inbound", "0.0.0.0")?;
    let _ = u16_strict(v, "listen_port", "anytls inbound")?;
    crate::reality::validate_inbound(v)?;
    anytls_padding_scheme(v)?;
    if user_passwords(v, "anytls inbound")?.is_empty() {
        return Err(anyhow!("anytls inbound: no users configured"));
    }
    Ok(())
}

pub fn validate_anytls_inbound(v: &Value) -> Result<()> {
    validate_anytls_inbound_semantics(v)?;
    crate::validate::validate_inbound_schema_for_kind("anytls", v, "anytls inbound")?;
    Ok(())
}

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

type AnytlsPaddingScheme = (u32, std::collections::HashMap<u32, (usize, usize)>);

/// Parse a pushed padding scheme into (stop, index -> (min,max)).
fn anytls_parse_scheme(text: &str) -> Option<AnytlsPaddingScheme> {
    let mut stop = 0u32;
    let mut rules = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(n) = line.strip_prefix("stop=") {
            stop = n.parse().ok()?;
            continue;
        }
        let (idx, rest) = line.split_once('=')?;
        let idx: u32 = idx.parse().ok()?;
        // first min-max segment (optional ,c,min-max check segments
        // are accepted but only the first range shapes padding)
        let range = rest.split(',').next()?;
        let (min, max) = range.split_once('-')?;
        rules.insert(idx, (min.parse().ok()?, max.parse().ok()?));
    }
    Some((stop, rules))
}

fn anytls_bridge(wire: BoxStream, first_payload: Vec<u8>, prefix: Vec<u8>) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, wire_w) = tokio::io::split(wire);
        let wire_w = Arc::new(tokio::sync::Mutex::new(wire_w));
        if !prefix.is_empty() {
            let _ = far_w.write_all(&prefix).await;
        }
        // Padding scheme pushed by the server (cmd 6) shapes
        // padding frames inserted before PSH frames for record
        // indices < stop.
        let scheme: Arc<tokio::sync::Mutex<Option<AnytlsPaddingScheme>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let ww = wire_w.clone();
        let scheme_up = scheme.clone();
        let up = tokio::spawn(async move {
            let mut record: u32 = 0;
            {
                let mut w = ww.lock().await;
                if !first_payload.is_empty()
                    && anytls_write_frame(&mut *w, ANYTLS_PSH, 1, &first_payload)
                        .await
                        .is_err()
                {
                    return;
                }
                record += 1;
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
                        if let Some((stop, rules)) = scheme_up.lock().await.as_ref() {
                            if record < *stop {
                                if let Some((min, max)) = rules.get(&record) {
                                    let span = max.saturating_sub(*min);
                                    let pad_len = if span == 0 {
                                        *min
                                    } else {
                                        *min + (rand::random::<usize>() % (span + 1))
                                    };
                                    let pad = vec![0u8; pad_len.min(0xffff)];
                                    let _ = anytls_write_frame(&mut *w, 0, 0, &pad).await;
                                }
                            }
                        }
                        record += 1;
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
        // Guarded: pump abort (near drop) must not detach this sub-pump.
        let _up = crate::transport::AbortOnDrop(up);
        while let Ok(Some((cmd, _sid, payload))) = anytls_read_frame(&mut wire_r).await {
            match cmd {
                ANYTLS_PSH => {
                    if far_w.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                ANYTLS_UPDATE_PADDING_SCHEME => {
                    if let Ok(text) = std::str::from_utf8(&payload) {
                        if let Some(parsed) = anytls_parse_scheme(text) {
                            *scheme.lock().await = Some(parsed);
                        }
                    }
                }
                ANYTLS_FIN => break,
                ANYTLS_HEARTBEAT_REQ => {
                    let mut w = wire_w.lock().await;
                    let _ = anytls_write_frame(&mut *w, ANYTLS_HEARTBEAT_RESP, 0, &[]).await;
                }
                _ => {} // padding/settings/alert ignored
            }
        }
        let _ = far_w.shutdown().await;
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
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        // Upstream AnyTLS UDP is UoT v2 over a normal stream to the
        // magic destination.
        let magic = Addr::Domain(crate::uot::UOT_V2_MAGIC.to_string(), 0);
        let stream = self.dial_tcp(&magic).await?;
        crate::uot::UotClientSession::new_client(stream, 2, dest).await
    }
}

// ---------------- build_outbound ----------------

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    let kind = kind_of(v);
    if matches!(kind.as_str(), "vless" | "trojan" | "anytls") {
        let ctx = format!("{kind} outbound");
        validate_tls_and_transport_objects(v, &ctx, false)?;
        let _ = s_strict(v, "tag", &ctx)?;
        crate::reality::validate_outbound(v)?;
    }
    match kind.as_str() {
        "vless" => {
            validate_no_multiplex(v, "vless")?;
            let flow = validate_flow(s_strict(v, "flow", "vless outbound")?.unwrap_or(""))?;
            let encryption = VlessEncClient::from_config(
                s_strict(v, "encryption", "vless outbound")?.unwrap_or(""),
            )?;
            validate_vision_transport(v, flow == FLOW_VISION, encryption.is_some())?;
            if let Some(ec) = s_strict(v, "encryption_cipher", "vless outbound")? {
                if !ec.trim().is_empty() {
                    return Err(anyhow!(
                        "vless encryption_cipher '{ec}' is not a standard Xray VLESS encryption field"
                    ));
                }
            }
            let packet_encoding = parse_vless_packet_encoding(v, &flow)?;
            let uuid = parse_uuid(
                s_strict(v, "uuid", "vless outbound")?
                    .ok_or_else(|| anyhow!("vless outbound: missing uuid"))?,
            )?;
            let server = server_addr(v)?;
            if server.port() == 0 {
                return Err(anyhow!(
                    "vless outbound server_port must be in 1..=65535, got 0"
                ));
            }
            crate::validate::validate_outbound_schema_for_kind("vless", v, "vless outbound")?;
            Ok(Some(Arc::new(VlessOutbound {
                tag: tag_of(v),
                cfg: v.clone(),
                server,
                uuid,
                flow,
                packet_encoding,
                encryption,
            })))
        }
        "trojan" => {
            validate_no_multiplex(v, "trojan")?;
            if let Some(fl) = s_strict(v, "flow", "trojan outbound")? {
                if !fl.trim().is_empty() {
                    return Err(anyhow!("trojan flow '{fl}' unsupported"));
                }
            }
            let server = server_addr(v)?;
            if server.port() == 0 {
                return Err(anyhow!(
                    "trojan outbound server_port must be in 1..=65535, got 0"
                ));
            }
            let password = s_strict(v, "password", "trojan outbound")?
                .ok_or_else(|| anyhow!("trojan outbound: missing password"))?
                .to_string();
            crate::validate::validate_outbound_schema_for_kind("trojan", v, "trojan outbound")?;
            Ok(Some(Arc::new(TrojanOutbound {
                tag: tag_of(v),
                cfg: v.clone(),
                server,
                password,
            })))
        }
        "anytls" => {
            validate_anytls_outbound(v)?;
            let server = server_addr(v)?;
            if server.port() == 0 {
                return Err(anyhow!(
                    "anytls outbound server_port must be in 1..=65535, got 0"
                ));
            }
            let password = s_strict(v, "password", "anytls outbound")?
                .ok_or_else(|| anyhow!("anytls outbound: missing password"))?
                .to_string();
            crate::validate::validate_outbound_schema_for_kind("anytls", v, "anytls outbound")?;
            Ok(Some(Arc::new(AnyTlsOutbound {
                tag: tag_of(v),
                cfg: v.clone(),
                server,
                password,
            })))
        }
        _ => Ok(None),
    }
}

// ---------------- inbounds ----------------

fn listen_addr(v: &Value) -> Result<SocketAddr> {
    let ctx = format!("{} inbound", kind_of(v));
    let listen = parse_listen_ip(v, &ctx, "0.0.0.0")?;
    let port =
        u16_strict(v, "listen_port", &ctx)?.ok_or_else(|| anyhow!("{ctx}: missing listen_port"))?;
    Ok(SocketAddr::new(listen, port))
}

fn user_passwords(v: &Value, ctx: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if let Some(p) = s_strict(v, "password", ctx)? {
        out.push(p.to_string());
    }
    for (idx, user) in arr_strict(v, "users", ctx)?.into_iter().enumerate() {
        if !user.is_object() {
            return Err(anyhow!("{ctx} users[{idx}] must be an object, got {user}"));
        }
        let user_ctx = format!("{ctx} users[{idx}]");
        let _ = s_strict(user, "name", &user_ctx)?;
        let p = s_strict(user, "password", &user_ctx)?
            .ok_or_else(|| anyhow!("{user_ctx}: missing password"))?;
        out.push(p.to_string());
    }
    Ok(out)
}

#[derive(Clone)]
struct VlessUser {
    uuid: [u8; 16],
    flow: String,
}

fn vless_users(v: &Value) -> Result<Vec<VlessUser>> {
    let mut out = Vec::new();
    let root_flow = validate_flow(s_strict(v, "flow", "vless inbound")?.unwrap_or(""))?;
    if let Some(x) = s_strict(v, "uuid", "vless inbound")? {
        out.push(VlessUser {
            uuid: parse_uuid(x)?,
            flow: root_flow,
        });
    }
    for (idx, user) in arr_strict(v, "users", "vless inbound")?
        .into_iter()
        .enumerate()
    {
        if !user.is_object() {
            return Err(anyhow!(
                "vless inbound users[{idx}] must be an object, got {user}"
            ));
        }
        let user_ctx = format!("vless inbound users[{idx}]");
        let _ = s_strict(user, "name", &user_ctx)?;
        let flow = validate_flow(s_strict(user, "flow", &user_ctx)?.unwrap_or(""))?;
        let x = s_strict(user, "uuid", &user_ctx)?
            .ok_or_else(|| anyhow!("{user_ctx}: missing uuid"))?;
        out.push(VlessUser {
            uuid: parse_uuid(x)?,
            flow,
        });
    }
    Ok(out)
}

async fn handle_vless(
    mut stream: VisionWire,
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
    match cmd {
        VLESS_CMD_TCP => {
            let port = stream.read_u16().await?;
            let dest = with_port(read_addr_vless(&mut stream).await?, port);
            let use_vision = check_vless_inbound_vision(&matched_user.flow, &client_flow)?;
            let app_stream = if use_vision {
                // Coalesce 2-byte VLESS response header [0, 0] with first Vision padded write
                vision_bridge(stream, uuid, false, true)
            } else {
                stream.write_all(&[0u8, 0u8]).await?;
                stream.flush().await?;
                Box::pin(stream) as BoxStream
            };
            crate::proto_ss::route_and_copy(&router, inbound_tag, &dest, app_stream).await
        }
        VLESS_CMD_UDP => {
            let port = stream.read_u16().await?;
            let dest = with_port(read_addr_vless(&mut stream).await?, port);
            // UDP (cmd = 2): Vision requires XUDP (cmd = 3), reject rather than faking
            if matched_user.flow == FLOW_VISION || client_flow == FLOW_VISION {
                return Err(anyhow!(
                    "vless inbound: cmd=2 UDP with flow '{FLOW_VISION}' is unsupported (Vision UDP requires XUDP cmd=3)"
                ));
            }
            stream.write_all(&[0u8, 0u8]).await?;
            stream.flush().await?;
            handle_vless_udp(Box::pin(stream), inbound_tag, &dest, router).await
        }
        VLESS_CMD_MUX => {
            // cmd = 3 (XUDP / Mux): port and address are omitted from the VLESS header.
            let use_vision = check_vless_inbound_vision(&matched_user.flow, &client_flow)?;
            let app_stream = if use_vision {
                // Coalesce 2-byte VLESS response header [0, 0] with first Vision padded write
                vision_bridge(stream, uuid, false, true)
            } else {
                stream.write_all(&[0u8, 0u8]).await?;
                stream.flush().await?;
                Box::pin(stream) as BoxStream
            };
            handle_vless_xudp(app_stream, inbound_tag, router).await
        }
        other => Err(anyhow!(
            "vless cmd {other} unsupported (TCP=1 / UDP=2 / XUDP=3 only)"
        )),
    }
}

fn check_vless_inbound_vision(user_flow: &str, client_flow: &str) -> Result<bool> {
    if user_flow == FLOW_VISION {
        if client_flow != FLOW_VISION {
            return Err(anyhow!(
                "vless inbound: user requires flow '{FLOW_VISION}', client sent '{client_flow}'"
            ));
        }
        Ok(true)
    } else if !client_flow.is_empty() {
        Err(anyhow!(
            "vless inbound: client requested flow '{client_flow}' but user flow is empty"
        ))
    } else {
        Ok(false)
    }
}

/// Handle VLESS `cmd = 3` XUDP (Mux.Cool UDP subset) inbound association.
///
/// Cross-connection GlobalID session reuse is NOT implemented: each XUDP
/// stream owns its own per-destination session table and echoes the client's
/// GlobalID on its first `New` reply.
async fn handle_vless_xudp(
    mut stream: BoxStream,
    inbound_tag: &str,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    // Parse initial frame(s) under the pending handshake permit/deadline.
    // KeepAlive frames before New are skipped; first non-KeepAlive frame must
    // be New (session_id=0, network=UDP) or End.
    let mut first_pkt: Option<(Addr, Vec<u8>)> = None;
    let mut last_addr: Option<Addr>;
    let client_global_id: Option<[u8; 8]>;
    loop {
        match read_xudp_frame(&mut stream).await? {
            None => return Ok(()),
            Some(frame) => match frame.status {
                XUDP_STATUS_KEEPALIVE => continue,
                XUDP_STATUS_END => return Ok(()),
                XUDP_STATUS_NEW => {
                    let dest = frame
                        .addr
                        .ok_or_else(|| anyhow!("vless xudp: New frame missing target address"))?;
                    client_global_id = frame.global_id;
                    last_addr = Some(dest.clone());
                    if let Some(payload) = frame.payload {
                        first_pkt = Some((dest, payload));
                    }
                    break;
                }
                XUDP_STATUS_KEEP => {
                    return Err(anyhow!("vless xudp: Keep frame received before New"));
                }
                other => {
                    return Err(anyhow!("vless xudp: unexpected frame status {other}"));
                }
            },
        }
    }

    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    crate::relay::release_pending();
    let (mut r, w) = tokio::io::split(stream);

    // Shared framed writer; `writer = None` means poisoned (possible
    // half-frame after a write timeout): other dest pumps stop and the
    // association closes.
    struct XudpSharedWriter {
        writer: Option<tokio::io::WriteHalf<BoxStream>>,
        sent_first_reply: bool,
    }
    let writer = Arc::new(tokio::sync::Mutex::new(XudpSharedWriter {
        writer: Some(w),
        sent_first_reply: false,
    }));
    let poisoned = Arc::new(tokio::sync::Notify::new());
    let poison_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let assoc_activity = crate::relay::UdpActivity::new();

    type XudpSessionEntry = (
        Arc<dyn UdpSession>,
        crate::relay::UdpActivity,
        tokio::task::JoinHandle<()>,
        tokio::sync::OwnedSemaphorePermit,
    );
    let mut sessions: HashMap<Addr, XudpSessionEntry> = HashMap::new();
    let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<Result<(Addr, Vec<u8>)>>(64);
    if let Some(pkt) = first_pkt {
        let _ = pkt_tx.try_send(Ok(pkt));
    }

    let reader = tokio::spawn(async move {
        loop {
            match read_xudp_frame(&mut r).await {
                Ok(None) => break,
                Ok(Some(frame)) => match frame.status {
                    XUDP_STATUS_KEEPALIVE => continue,
                    XUDP_STATUS_END => break,
                    XUDP_STATUS_NEW | XUDP_STATUS_KEEP => {
                        let pkt_dest = match frame.addr {
                            Some(a) => {
                                last_addr = Some(a.clone());
                                a
                            }
                            None => match last_addr.clone() {
                                Some(a) => a,
                                None => {
                                    let _ = pkt_tx
                                        .send(Err(anyhow!(
                                            "vless xudp: Keep frame missing target address"
                                        )))
                                        .await;
                                    break;
                                }
                            },
                        };
                        if let Some(payload) = frame.payload {
                            if pkt_tx.send(Ok((pkt_dest, payload))).await.is_err() {
                                break;
                            }
                        }
                    }
                    other => {
                        let _ = pkt_tx
                            .send(Err(anyhow!("vless xudp: unexpected frame status {other}")))
                            .await;
                        break;
                    }
                },
                Err(e) => {
                    let _ = pkt_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    let mut reap = tokio::time::interval(std::time::Duration::from_secs(30));
    reap.tick().await;
    let mut exit_err: Option<anyhow::Error> = None;
    loop {
        let (pkt_dest, payload) = tokio::select! {
            _ = poisoned.notified() => break,
            _ = reap.tick() => {
                if poison_flag.load(std::sync::atomic::Ordering::Acquire)
                    || assoc_activity.expired()
                {
                    break;
                }
                sessions.retain(|_, (_, last, task, _permit)| {
                    if last.expired() {
                        task.abort();
                        false
                    } else {
                        true
                    }
                });
                continue;
            }
            pkt = pkt_rx.recv() => match pkt {
                Some(Ok(x)) => x,
                Some(Err(e)) => {
                    exit_err = Some(e);
                    break;
                }
                None => break,
            },
        };
        assoc_activity.touch();
        sessions.retain(|_, (_, last, task, _permit)| {
            if last.expired() {
                task.abort();
                false
            } else {
                true
            }
        });
        let sess = if let Some((existing, last, _, _)) = sessions.get_mut(&pkt_dest) {
            last.touch();
            existing.clone()
        } else if sessions.len() >= crate::relay::UDP_MAX_SESSIONS {
            continue; // refuse new destination past cap
        } else {
            let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                continue;
            };
            let (ob, final_dest, dial_ctx) = match router.route_with_ctx(inbound_tag, &pkt_dest, "udp").await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(dest = %pkt_dest, error = %e, "vless xudp inbound: route failed");
                    continue;
                }
            };
            let sess_box = match crate::core::dial_udp_routed(&ob, &pkt_dest, &final_dest, &dial_ctx).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(
                        outbound = %ob.tag(),
                        dest = %pkt_dest,
                        error = %e,
                        "vless xudp inbound: outbound does not support UDP or dial failed"
                    );
                    continue;
                }
            };
            let sess: Arc<dyn UdpSession> = Arc::from(sess_box);
            let activity = crate::relay::UdpActivity::new();
            let act_r = activity.clone();
            let assoc_act_r = assoc_activity.clone();
            let sess_r = sess.clone();
            let writer_c = writer.clone();
            let poison_c = poisoned.clone();
            let poison_flag_c = poison_flag.clone();
            let handle = tokio::spawn(async move {
                while let Ok((from_addr, data)) = sess_r.recv().await {
                    act_r.touch();
                    assoc_act_r.touch();
                    if data.len() > u16::MAX as usize {
                        tracing::warn!(
                            "vless xudp inbound: dropping oversized reply {}B",
                            data.len()
                        );
                        continue;
                    }
                    let mut w = writer_c.lock().await;
                    let is_first = !w.sent_first_reply;
                    let (status, gid) = if is_first {
                        (XUDP_STATUS_NEW, client_global_id)
                    } else {
                        (XUDP_STATUS_KEEP, None)
                    };
                    let frame = match encode_xudp_frame(
                        status,
                        XUDP_OPT_DATA,
                        Some(&from_addr),
                        gid,
                        Some(&data),
                    ) {
                        Ok(f) => f,
                        Err(e) => {
                            tracing::warn!(
                                from = %from_addr,
                                error = %e,
                                "vless xudp inbound: dropping unencodable reply"
                            );
                            continue;
                        }
                    };
                    let Some(writer) = w.writer.as_mut() else {
                        break; // poisoned by another pump
                    };
                    let written = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                        writer.write_all(&frame).await?;
                        writer.flush().await
                    })
                    .await;
                    if matches!(written, Ok(Ok(()))) {
                        w.sent_first_reply = true;
                    } else {
                        w.writer = None;
                        poison_flag_c.store(true, std::sync::atomic::Ordering::Release);
                        poison_c.notify_waiters();
                        break;
                    }
                }
            });
            sessions.insert(
                pkt_dest.clone(),
                (sess.clone(), activity, handle, udp_permit),
            );
            sess
        };

        if let Err(e) = sess.send(&pkt_dest, &payload).await {
            tracing::debug!(dest = %pkt_dest, error = %e, "vless xudp inbound send failed");
            if let Some((_, _, task, _permit)) = sessions.remove(&pkt_dest) {
                task.abort();
            }
        }
    }
    reader.abort();
    for (_, (_, _, t, _permit)) in sessions {
        t.abort();
    }
    match exit_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn handle_vless_udp(
    stream: BoxStream,
    inbound_tag: &str,
    dest: &Addr,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    // Permits before route/dial: quota-full must refuse without
    // spending an upstream dial. Release pending (180s handshake
    // deadline must not kill a live association; idle reap bounds it).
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
                "vless udp inbound: outbound does not support UDP or dial failed"
            );
            return Err(e);
        }
    };
    let upstream: Arc<dyn UdpSession> = Arc::from(upstream_box);
    // Release pending only now: the 180s deadline covered route+dial.
    crate::relay::release_pending();
    let activity = crate::relay::UdpActivity::new();
    let (mut r, mut w) = tokio::io::split(stream);
    let up_recv = upstream.clone();
    let act_d = activity.clone();
    let down = tokio::spawn(async move {
        while let Ok((_from, data)) = up_recv.recv().await {
            act_d.touch();
            if data.len() > u16::MAX as usize {
                tracing::warn!(
                    "vless udp inbound: dropping oversized reply {}B",
                    data.len()
                );
                continue;
            }
            if w.write_all(&(data.len() as u16).to_be_bytes())
                .await
                .is_err()
            {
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

    // Reader task + channel so the idle check can run without
    // cancelling a partial read_u16/read_exact (which would lose
    // bytes and desync framing).
    let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let reader = tokio::spawn(async move {
        while let Ok(l) = r.read_u16().await {
            let len = l as usize;
            let mut buf = vec![0u8; len];
            if len > 0 && r.read_exact(&mut buf).await.is_err() {
                break;
            }
            if pkt_tx.send(buf).await.is_err() {
                break;
            }
        }
    });
    let mut reap = tokio::time::interval(std::time::Duration::from_secs(30));
    reap.tick().await;
    loop {
        let buf = tokio::select! {
            _ = reap.tick() => {
                if activity.expired() {
                    break;
                }
                continue;
            }
            pkt = pkt_rx.recv() => match pkt {
                Some(b) => b,
                None => break,
            },
        };
        activity.touch();
        if let Err(e) = upstream.send(dest, &buf).await {
            tracing::debug!("vless udp inbound upstream send failed: {e}");
            break;
        }
    }
    reader.abort();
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
        other => Err(anyhow!(
            "trojan cmd {other} unsupported (TCP=1 / UDP=3 only)"
        )),
    }
}

async fn handle_trojan_udp(
    stream: BoxStream,
    inbound_tag: &str,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    crate::relay::release_pending();
    let (mut r, w) = tokio::io::split(stream);
    // Shared framed writer; `None` = poisoned (possible half-frame
    // after a write timeout): other dest pumps must not keep writing
    // onto a desynced stream, the whole association closes.
    let writer = Arc::new(tokio::sync::Mutex::new(Some(w)));
    let poisoned = Arc::new(tokio::sync::Notify::new());
    let poison_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Association idle bound (300s, either direction): a silent
    // association must not pin its established permit forever.
    let assoc_activity = crate::relay::UdpActivity::new();
    // Capped + idle-reaped session table.
    type TrojanUdpSessionEntry = (
        Arc<dyn UdpSession>,
        crate::relay::UdpActivity,
        tokio::task::JoinHandle<()>,
        tokio::sync::OwnedSemaphorePermit,
    );
    let mut sessions: HashMap<Addr, TrojanUdpSessionEntry> = HashMap::new();
    let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<(Addr, Vec<u8>)>(64);
    let reader = tokio::spawn(async move {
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
            if pkt_tx.send((pkt_dest, payload)).await.is_err() {
                break;
            }
        }
    });
    let mut reap = tokio::time::interval(std::time::Duration::from_secs(30));
    reap.tick().await;
    loop {
        let (pkt_dest, payload) = tokio::select! {
            _ = poisoned.notified() => break,
            _ = reap.tick() => {
                if poison_flag.load(std::sync::atomic::Ordering::Acquire)
                    || assoc_activity.expired()
                {
                    break;
                }
                sessions.retain(|_, (_, last, task, _permit)| {
                    if last.expired() {
                        task.abort();
                        false
                    } else {
                        true
                    }
                });
                continue;
            }
            pkt = pkt_rx.recv() => match pkt {
                Some(x) => x,
                None => break,
            },
        };
        assoc_activity.touch();
        sessions.retain(|_, (_, last, task, _permit)| {
            if last.expired() {
                task.abort();
                false
            } else {
                true
            }
        });
        let sess = if let Some((existing, last, _, _)) = sessions.get_mut(&pkt_dest) {
            last.touch();
            existing.clone()
        } else if sessions.len() >= crate::relay::UDP_MAX_SESSIONS {
            continue; // refuse new destination past cap
        } else {
            let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                continue;
            };
            let (ob, final_dest, dial_ctx) = match router.route_with_ctx(inbound_tag, &pkt_dest, "udp").await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(dest = %pkt_dest, error = %e, "trojan udp inbound: route failed");
                    continue;
                }
            };
            let sess_box = match crate::core::dial_udp_routed(&ob, &pkt_dest, &final_dest, &dial_ctx).await {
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
            let activity = crate::relay::UdpActivity::new();
            let act_r = activity.clone();
            let assoc_act_r = assoc_activity.clone();
            let sess_r = sess.clone();
            let writer_c = writer.clone();
            let poison_c = poisoned.clone();
            let poison_flag_c = poison_flag.clone();
            let handle = tokio::spawn(async move {
                while let Ok((from_addr, data)) = sess_r.recv().await {
                    act_r.touch();
                    assoc_act_r.touch();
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
                    let Some(writer) = w.as_mut() else {
                        break; // poisoned by another pump
                    };
                    // Bounded write under the shared writer lock: a
                    // stalled client must not block every other
                    // destination's replies forever. On timeout a
                    // half-frame may be on the wire: poison + close
                    // the whole association instead of letting other
                    // pumps desync framing silently.
                    let written = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                        writer.write_all(&frame).await?;
                        writer.flush().await
                    })
                    .await;
                    if !matches!(written, Ok(Ok(()))) {
                        *w = None;
                        poison_flag_c.store(true, std::sync::atomic::Ordering::Release);
                        poison_c.notify_waiters();
                        break;
                    }
                }
            });
            sessions.insert(
                pkt_dest.clone(),
                (sess.clone(), activity, handle, udp_permit),
            );
            sess
        };

        if let Err(e) = sess.send(&pkt_dest, &payload).await {
            tracing::debug!(dest = %pkt_dest, error = %e, "trojan udp inbound send failed");
            if let Some((_, _, task, _permit)) = sessions.remove(&pkt_dest) {
                task.abort();
            }
        }
    }
    reader.abort();
    for (_, (_, _, t, _permit)) in sessions {
        t.abort();
    }
    Ok(())
}

/// Absolute pre-PSH pool deadline: a session-pool connection may
/// heartbeat while idle, but heartbeats must not renew its
/// established permit forever (512 heartbeating pool conns would
/// crowd out real traffic indefinitely). Past this bound from
/// authentication with no PSH, the connection closes and the
/// client pool redials.
const ANYTLS_POOL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(900);

async fn handle_anytls(
    stream: BoxStream,
    inbound_tag: &str,
    passwords: Vec<String>,
    router: Arc<crate::route::Router>,
    padding_scheme: Option<String>,
) -> Result<()> {
    handle_anytls_with_pool_deadline(
        stream,
        inbound_tag,
        passwords,
        router,
        ANYTLS_POOL_DEADLINE,
        padding_scheme,
    )
    .await
}

async fn handle_anytls_with_pool_deadline(
    mut stream: BoxStream,
    inbound_tag: &str,
    passwords: Vec<String>,
    router: Arc<crate::route::Router>,
    pool_deadline: std::time::Duration,
    padding_scheme: Option<String>,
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
    // Authenticated: established permit + release pending, so an
    // idle session-pool connection heartbeating past the 180s
    // pending deadline is not killed; the permit transfers to the
    // metered relay on PSH (counted once). The pool deadline is
    // absolute from here: heartbeat/SYN/settings frames do not
    // renew it, so a pool connection cannot pin the permit
    // indefinitely.
    let established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    crate::relay::release_pending();
    if let Some(scheme) = &padding_scheme {
        anytls_write_frame(
            &mut stream,
            ANYTLS_UPDATE_PADDING_SCHEME,
            0,
            scheme.as_bytes(),
        )
        .await?;
    }
    let deadline = tokio::time::Instant::now() + pool_deadline;
    // frames until first PSH carrying dest addr
    loop {
        let (cmd, _sid, payload) =
            tokio::time::timeout_at(deadline, anytls_read_frame(&mut stream))
                .await
                .map_err(|_| anyhow!("anytls pool deadline before SYN/PSH"))??
                .ok_or_else(|| anyhow!("anytls eof before SYN/PSH"))?;
        match cmd {
            ANYTLS_PSH => {
                let mut cur = std::io::Cursor::new(payload);
                let dest = crate::proto_ss::parse_socks_addr_bytes(&mut cur)?;
                let pos = cur.position() as usize;
                let rest = cur.into_inner()[pos..].to_vec();
                let bridged_stream = anytls_bridge(stream, Vec::new(), rest);
                if let Some(version) = crate::uot::magic_version(&dest) {
                    let _permit = established;
                    return crate::uot::serve(bridged_stream, version, router, inbound_tag).await;
                }
                return crate::proto_ss::route_and_copy_with_permit(
                    &router,
                    inbound_tag,
                    &dest,
                    bridged_stream,
                    established,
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

fn validate_vless_inbound(v: &Value) -> Result<(Vec<VlessUser>, Option<Arc<VlessEncServer>>)> {
    validate_tls_and_transport_objects(v, "vless inbound", true)?;
    let _ = s_strict(v, "tag", "vless inbound")?;
    parse_listen_ip(v, "vless inbound", "0.0.0.0")?;
    let _ = u16_strict(v, "listen_port", "vless inbound")?;
    crate::reality::validate_inbound(v)?;
    validate_no_multiplex(v, "vless")?;
    let dec =
        VlessEncServer::from_config(s_strict(v, "decryption", "vless inbound")?.unwrap_or(""))?;
    let users = vless_users(v)?;
    if users.is_empty() {
        return Err(anyhow!("vless inbound: no users configured"));
    }
    let has_vision = users.iter().any(|u| u.flow == FLOW_VISION);
    validate_vision_transport(v, has_vision, dec.is_some())?;
    Ok((users, dec))
}

fn validate_trojan_inbound(v: &Value) -> Result<Vec<String>> {
    validate_tls_and_transport_objects(v, "trojan inbound", true)?;
    let _ = s_strict(v, "tag", "trojan inbound")?;
    parse_listen_ip(v, "trojan inbound", "0.0.0.0")?;
    let _ = u16_strict(v, "listen_port", "trojan inbound")?;
    crate::reality::validate_inbound(v)?;
    validate_no_multiplex(v, "trojan")?;
    if let Some(fl) = s_strict(v, "flow", "trojan inbound")? {
        if !fl.trim().is_empty() {
            return Err(anyhow!("trojan inbound flow '{fl}' unsupported"));
        }
    }
    for (idx, user) in arr_strict(v, "users", "trojan inbound")?
        .into_iter()
        .enumerate()
    {
        if !user.is_object() {
            return Err(anyhow!(
                "trojan inbound users[{idx}] must be an object, got {user}"
            ));
        }
        let user_ctx = format!("trojan inbound users[{idx}]");
        if let Some(fl) = s_strict(user, "flow", &user_ctx)? {
            if !fl.trim().is_empty() {
                return Err(anyhow!("trojan inbound user flow '{fl}' unsupported"));
            }
        }
    }
    let passwords = user_passwords(v, "trojan inbound")?;
    if passwords.is_empty() {
        return Err(anyhow!("trojan inbound: no users configured"));
    }
    Ok(passwords)
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    let kind = kind_of(&v);
    match kind.as_str() {
        "vless" | "trojan" | "anytls" => {}
        _ => return Ok(None),
    }
    // Validate inbound config eagerly at startup so bad flow/decryption/users/types fail fast
    let (vless_users_cfg, vless_dec_cfg, passwords_cfg, anytls_pad_cfg) = if kind == "vless" {
        let (users, dec) = validate_vless_inbound(&v)?;
        crate::validate::validate_inbound_schema_for_kind("vless", &v, "vless inbound")?;
        (Some(users), dec, None, None)
    } else if kind == "trojan" {
        let passwords = validate_trojan_inbound(&v)?;
        crate::validate::validate_inbound_schema_for_kind("trojan", &v, "trojan inbound")?;
        (None, None, Some(passwords), None)
    } else {
        validate_anytls_inbound(&v)?;
        let passwords = user_passwords(&v, "anytls inbound")?;
        let pad = anytls_padding_scheme(&v)?;
        (None, None, Some(passwords), pad)
    };
    let bind_addr = listen_addr(&v)?;

    if crate::xhttp::is_xhttp_transport(&transport_cfg(&v)) {
        // xhttp listener: TCP H1/H2 or UDP H3, one callback per
        // logical session (XMUX multiplexing on the server side).
        crate::xhttp::validate_inbound(&transport_cfg(&v), &tls_cfg(&v))?;
        let inbound_tag = tag_of(&v);
        let scope = format!("inbound:{inbound_tag}");
        let on_session: crate::xhttp::SessionCallback = {
            let router = router.clone();
            let kind = kind.clone();
            let vless_users_cfg = vless_users_cfg.clone();
            let vless_dec_cfg = vless_dec_cfg.clone();
            let passwords_cfg = passwords_cfg.clone();
            let anytls_pad_cfg = anytls_pad_cfg.clone();
            std::sync::Arc::new(move |stream: BoxStream| {
                let Some(pending) = crate::relay::try_acquire_pending() else {
                    return;
                };
                let router = router.clone();
                let kind = kind.clone();
                let vless_users_cfg = vless_users_cfg.clone();
                let vless_dec_cfg = vless_dec_cfg.clone();
                let passwords_cfg = passwords_cfg.clone();
                let anytls_pad_cfg = anytls_pad_cfg.clone();
                let inbound_tag = inbound_tag.clone();
                tokio::spawn(crate::relay::with_pending(pending, async move {
                    let result: Result<()> = async {
                        match kind.as_str() {
                            "vless" => {
                                let users = vless_users_cfg.unwrap();
                                let mut wire = VisionWire::boxed(stream);
                                if let Some(ref dec) = vless_dec_cfg {
                                    wire = VisionWire::boxed(dec.handshake(Box::pin(wire)).await?);
                                }
                                handle_vless(wire, &inbound_tag, users, router).await
                            }
                            "trojan" => {
                                handle_trojan(stream, &inbound_tag, passwords_cfg.unwrap(), router)
                                    .await
                            }
                            _ => {
                                handle_anytls(
                                    stream,
                                    &inbound_tag,
                                    passwords_cfg.unwrap(),
                                    router,
                                    anytls_pad_cfg,
                                )
                                .await
                            }
                        }
                    }
                    .await;
                    if let Err(e) = result {
                        tracing::debug!("{kind} xhttp session ended: {e}");
                    }
                }));
            })
        };
        crate::xhttp::serve_inbound(&v, scope, on_session).await?;
        return Ok(Some(()));
    }

    let listener = TcpListener::bind(bind_addr).await?;
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let Some(pending) = crate::relay::try_acquire_pending() else {
            drop(tcp);
            continue;
        };
        let v = v.clone();
        let router = router.clone();
        let kind = kind.clone();
        let vless_users_cfg = vless_users_cfg.clone();
        let vless_dec_cfg = vless_dec_cfg.clone();
        let passwords_cfg = passwords_cfg.clone();
        let anytls_pad_cfg = anytls_pad_cfg.clone();
        tokio::spawn(crate::relay::with_pending(pending, async move {
            let result: Result<()> = async {
                match kind.as_str() {
                    "vless" => {
                        let users = vless_users_cfg.unwrap();
                        let has_vision = users.iter().any(|u| u.flow == FLOW_VISION);
                        let mut wire = if has_vision {
                            match accept_wire_vision(Box::pin(tcp) as BoxStream, &v).await? {
                                Some(w) => w,
                                None => return Ok(()), // REALITY proxied to dest
                            }
                        } else {
                            match accept_wire(Box::pin(tcp) as BoxStream, &v).await? {
                                Some(s) => VisionWire::boxed(s),
                                None => return Ok(()),
                            }
                        };
                        if let Some(ref dec) = vless_dec_cfg {
                            wire = VisionWire::boxed(dec.handshake(Box::pin(wire)).await?);
                        }
                        handle_vless(wire, &tag_of(&v), users, router).await
                    }
                    "trojan" => {
                        let stream = match accept_wire(Box::pin(tcp) as BoxStream, &v).await? {
                            Some(s) => s,
                            None => return Ok(()),
                        };
                        handle_trojan(stream, &tag_of(&v), passwords_cfg.unwrap(), router).await
                    }
                    _ => {
                        let stream = match accept_wire(Box::pin(tcp) as BoxStream, &v).await? {
                            Some(s) => s,
                            None => return Ok(()),
                        };
                        handle_anytls(
                            stream,
                            &tag_of(&v),
                            passwords_cfg.unwrap(),
                            router,
                            anytls_pad_cfg,
                        )
                        .await
                    }
                }
            }
            .await;
            if let Err(e) = result {
                tracing::debug!("{kind} inbound conn ended: {e}");
            }
        }));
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
            let (users, dec) = validate_vless_inbound(v)?;
            crate::validate::validate_inbound_schema_for_kind("vless", v, "vless inbound")?;
            let has_vision = users.iter().any(|u| u.flow == FLOW_VISION);
            let mut wire = if has_vision {
                match accept_wire_vision(stream, v).await? {
                    Some(w) => w,
                    None => return Ok(()),
                }
            } else {
                match accept_wire(stream, v).await? {
                    Some(s) => VisionWire::boxed(s),
                    None => return Ok(()),
                }
            };
            if let Some(ref dec) = dec {
                wire = VisionWire::boxed(dec.handshake(Box::pin(wire)).await?);
            }
            handle_vless(wire, &tag_of(v), users, router).await
        }
        "trojan" => {
            let passwords = validate_trojan_inbound(v)?;
            crate::validate::validate_inbound_schema_for_kind("trojan", v, "trojan inbound")?;
            let stream = match accept_wire(stream, v).await? {
                Some(s) => s,
                None => return Ok(()),
            };
            handle_trojan(stream, &tag_of(v), passwords, router).await
        }
        "anytls" => {
            validate_anytls_inbound(v)?;
            let passwords = user_passwords(v, "anytls inbound")?;
            let padding = anytls_padding_scheme(v)?;
            let stream = match accept_wire(stream, v).await? {
                Some(s) => s,
                None => return Ok(()),
            };
            handle_anytls(stream, &tag_of(v), passwords, router, padding).await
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
            Ok(Box::pin(connect_tcp(addr).await?))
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
    fn vision_padder_unpadder_split_coalesced_end_and_direct() {
        let uuid = parse_uuid("11111111-2222-3333-4444-555555555555").unwrap();
        let mut padder = VisionPadder::new(uuid, true);

        // Simulated inner TLS handshake -> stays in padding mode (cmd=0x00)
        let ch = [0x16u8, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
        let w1 = padder.pad(&ch);
        assert_eq!(&w1[..16], &uuid);
        assert_eq!(w1[16], VISION_CMD_CONTINUE);
        assert!(!padder.is_padding_ended());

        // Simulated inner TLS Application Data (0x17 0x03 0x03) without a
        // TLS 1.3 ServerHello in the filter -> ends padding with
        // CommandPaddingEnd (0x01), not CommandPaddingDirect (0x02)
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
        assert_eq!(out_coalesced.plain, expected);
        assert!(!out_coalesced.direct);
        assert!(unpad_coalesced.is_unpadded());

        // 2) Extreme split: 1 byte at a time across UUID, header, content, padding, and unpadded tail
        let mut unpad_split = VisionUnpadder::new(uuid);
        let mut out_split = Vec::new();
        for b in &all_wire {
            out_split.extend_from_slice(&unpad_split.feed(&[*b]).unwrap().plain);
        }
        assert_eq!(out_split, expected);
        assert!(unpad_split.is_unpadded());

        // 3) Wrong UUID rejected
        let wrong_uuid = [0xFFu8; 16];
        let mut unpad_bad = VisionUnpadder::new(wrong_uuid);
        assert!(unpad_bad.feed(&all_wire).is_err());

        // 4) Incoming CommandPaddingDirect (0x02): content delivered,
        //    direct flagged on the completing feed, bytes after the frame
        //    in the same input are application bytes, later feeds pass raw.
        let mut direct_frame = Vec::new();
        direct_frame.extend_from_slice(&uuid);
        direct_frame.push(VISION_CMD_DIRECT);
        direct_frame.extend_from_slice(&4u16.to_be_bytes());
        direct_frame.extend_from_slice(&3u16.to_be_bytes());
        direct_frame.extend_from_slice(b"test");
        direct_frame.extend_from_slice(b"pad");
        direct_frame.extend_from_slice(b"leftover-plain");
        let mut unpad_direct = VisionUnpadder::new(uuid);
        let out = unpad_direct.feed(&direct_frame).unwrap();
        assert!(out.direct);
        assert_eq!(out.plain, b"testleftover-plain");
        assert!(unpad_direct.is_direct());
        let out2 = unpad_direct.feed(b"raw-after").unwrap();
        assert!(!out2.direct);
        assert_eq!(out2.plain, b"raw-after");

        // 5) Direct frame split 1 byte at a time: direct only on completion.
        let mut unpad_direct_split = VisionUnpadder::new(uuid);
        let mut plain_split = Vec::new();
        let mut direct_count = 0;
        for b in &direct_frame[..direct_frame.len() - b"leftover-plain".len()] {
            let o = unpad_direct_split.feed(&[*b]).unwrap();
            plain_split.extend_from_slice(&o.plain);
            if o.direct {
                direct_count += 1;
            }
        }
        assert_eq!(plain_split, b"test");
        assert_eq!(direct_count, 1);
        assert!(unpad_direct_split.is_direct());

        // 6) Invalid command still rejected.
        let mut bad_frame = Vec::new();
        bad_frame.extend_from_slice(&uuid);
        bad_frame.push(0x03);
        bad_frame.extend_from_slice(&0u16.to_be_bytes());
        bad_frame.extend_from_slice(&0u16.to_be_bytes());
        let mut unpad_bad_cmd = VisionUnpadder::new(uuid);
        assert!(unpad_bad_cmd.feed(&bad_frame).is_err());
    }

    #[test]
    fn vision_padder_filter_direct_end_early_and_boxed() {
        let uuid = parse_uuid("11111111-2222-3333-4444-555555555555").unwrap();
        let ch = inner_client_hello();
        let sh13 = inner_server_hello(0x1301, Some(0x0304));
        let app = inner_appdata(b"finished-and-appdata");

        // TLS 1.3, client side: write CH (continue), read SH via shared
        // filter -> EnableXtls, first appdata buffer emits 0x02 with the
        // appdata as frame content, exactly one frame on the wire.
        let mut padder = VisionPadder::new(uuid, true);
        let (cmd, content, _) = parse_vision_frame(&padder.pad(&ch), true);
        assert_eq!(
            (cmd, content.as_slice()),
            (VISION_CMD_CONTINUE, ch.as_slice())
        );
        padder.filter(&sh13);
        assert_eq!(padder.filter_state(), VisionFilterState::EnableXtls);
        let wire = padder.pad(&app);
        let (cmd, content, total) = parse_vision_frame(&wire, false);
        assert_eq!(cmd, VISION_CMD_DIRECT);
        assert_eq!(content, app);
        assert_eq!(total, wire.len());
        assert!(padder.direct_emitted());
        assert!(padder.empty_direct_frame().is_none());

        // TLS 1.3, server side: read CH via filter, write SH (continue,
        // filter sees own SH), first appdata buffer emits 0x02.
        let mut padder = VisionPadder::new(uuid, true);
        padder.filter(&ch);
        assert_eq!(padder.filter_state(), VisionFilterState::IsTls);
        let (cmd, _, _) = parse_vision_frame(&padder.pad(&sh13), true);
        assert_eq!(cmd, VISION_CMD_CONTINUE);
        assert_eq!(padder.filter_state(), VisionFilterState::EnableXtls);
        let (cmd, content, _) = parse_vision_frame(&padder.pad(&app), false);
        assert_eq!(
            (cmd, content.as_slice()),
            (VISION_CMD_DIRECT, app.as_slice())
        );

        // TLS 1.2 ServerHello (no supported_versions): IsTls12OrAbove,
        // padding does NOT end at 8 packets, appdata emits 0x01.
        let mut padder = VisionPadder::new(uuid, true);
        padder.filter(&ch);
        padder.filter(&inner_server_hello(0xc02f, None));
        assert_eq!(padder.filter_state(), VisionFilterState::IsTls12OrAbove);
        for i in 0..12 {
            let (cmd, _, _) = parse_vision_frame(&padder.pad(b"tls12-handshake-flight"), i == 0);
            assert_eq!(cmd, VISION_CMD_CONTINUE, "packet {i} must keep padding");
        }
        let (cmd, _, _) = parse_vision_frame(&padder.pad(&app), false);
        assert_eq!(cmd, VISION_CMD_END);
        assert!(padder.is_padding_ended());
        assert!(
            padder.empty_direct_frame().is_none(),
            "never direct after 0x01"
        );

        // TLS 1.3 with CCM8 cipher (0x1305): not EnableXtls, appdata 0x01.
        let mut padder = VisionPadder::new(uuid, true);
        padder.filter(&ch);
        padder.filter(&inner_server_hello(0x1305, Some(0x0304)));
        assert_eq!(padder.filter_state(), VisionFilterState::IsTls12OrAbove);
        let (cmd, _, _) = parse_vision_frame(&padder.pad(&app), true);
        assert_eq!(cmd, VISION_CMD_END);

        // No filter evidence: appdata first emits 0x01.
        let mut padder = VisionPadder::new(uuid, true);
        let (cmd, _, _) = parse_vision_frame(&padder.pad(&app), true);
        assert_eq!(cmd, VISION_CMD_END);

        // End-early: 8 non-TLS packets, the 8th ends padding with 0x01.
        let mut padder = VisionPadder::new(uuid, true);
        for i in 0..8 {
            let (cmd, _, _) = parse_vision_frame(&padder.pad(b"plain-http-request"), i == 0);
            assert_eq!(
                cmd,
                if i < 7 {
                    VISION_CMD_CONTINUE
                } else {
                    VISION_CMD_END
                },
                "packet {i}"
            );
        }
        // CH only (IsTls, below TLS 1.2+): also ends at the 8th packet.
        let mut padder = VisionPadder::new(uuid, true);
        let (cmd, _, _) = parse_vision_frame(&padder.pad(&ch), true);
        assert_eq!(cmd, VISION_CMD_CONTINUE);
        for i in 1..8 {
            let (cmd, _, _) = parse_vision_frame(&padder.pad(b"more-flight"), false);
            assert_eq!(
                cmd,
                if i < 7 {
                    VISION_CMD_CONTINUE
                } else {
                    VISION_CMD_END
                },
                "packet {i}"
            );
        }

        // Boxed wire (VLESS encryption / transport): EnableXtls still
        // emits 0x01, never direct, no empty direct frame.
        let mut padder = VisionPadder::new(uuid, false);
        padder.filter(&ch);
        padder.filter(&sh13);
        assert_eq!(padder.filter_state(), VisionFilterState::EnableXtls);
        let (cmd, _, _) = parse_vision_frame(&padder.pad(&app), true);
        assert_eq!(cmd, VISION_CMD_END);
        assert!(!padder.direct_emitted());
        let mut padder = VisionPadder::new(uuid, false);
        padder.filter(&sh13);
        assert!(padder.empty_direct_frame_if_enabled().is_none());

        // Empty direct frame: peer-direct-before-appdata / EOF-if-enabled.
        let mut padder = VisionPadder::new(uuid, true);
        let _ = padder.pad(&ch);
        let frame = padder.empty_direct_frame().unwrap();
        let (cmd, content, total) = parse_vision_frame(&frame, false);
        assert_eq!(cmd, VISION_CMD_DIRECT);
        assert!(content.is_empty());
        assert_eq!(total, frame.len());
        assert!(padder.empty_direct_frame().is_none());
        // If-enabled variant requires EnableXtls and does not consume state.
        let mut padder = VisionPadder::new(uuid, true);
        padder.filter(&ch);
        assert!(padder.empty_direct_frame_if_enabled().is_none());
        padder.filter(&sh13);
        let frame = padder.empty_direct_frame_if_enabled().unwrap();
        let (cmd, content, _) = parse_vision_frame(&frame, true);
        assert_eq!(cmd, VISION_CMD_DIRECT);
        assert!(content.is_empty());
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
        assert_eq!(dk_empty, crate::proto_ss::blake3_derive_key(ctx, b""));
        let dk_ss = vless_blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32]);
        assert_eq!(
            dk_ss,
            crate::proto_ss::blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32])
        );
        // 3) Exact multi-chunk BLAKE3 reference vectors (verified against blake3 1.8.9)
        let make_vec = |n: usize| -> Vec<u8> { (0..n).map(|i| (i % 251) as u8).collect() };
        for (len, expected_hex) in [
            (
                1usize,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
            (
                1184,
                "5809210169e4ac6cd23cb2f8dcae689976c78a11a3ddcdba7fffcaaefb59db87",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
            ),
            (
                2049,
                "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
            ),
            (
                3072,
                "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
            ),
            (
                3073,
                "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
            ),
            (
                5121,
                "628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff",
            ),
            (
                16645,
                "936dbf10fdc20844a98bf787dbd3a55555944c12b8d0a2c99c238284de44a1b5",
            ),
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

    fn gen_x25519_enc_pair(
        mode: &str,
        srv_sec: &str,
        cli_rtt: &str,
        pad: &str,
    ) -> (String, String) {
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
        let good_key = good_enc.split('.').next_back().unwrap();
        for bad_enc in [
            "unknown-proto",
            "mlkem768x25519plus.badmode.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &format!("mlkem768x25519plus.native.2rtt.{good_key}"),
            &format!("mlkem768x25519plus.native.600s.{good_key}"), // server syntax on client
            "mlkem768x25519plus.native.1rtt.shortkey",
            &format!("mlkem768x25519plus.native.1rtt.99-35-100.{good_key}"), // first prob < 100
            &format!("mlkem768x25519plus.native.1rtt.100-34-100.{good_key}"), // first min < 35
            &format!("mlkem768x25519plus.native.1rtt.100-35-34.{good_key}"), // first max < 35
            &format!("mlkem768x25519plus.native.1rtt.100-35-65554.{good_key}"), // total > 65553
            &format!("mlkem768x25519plus.native.1rtt.100-35.{good_key}"), // missing triplet field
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
        assert!(
            VlessEncServer::from_config(&format!("mlkem768x25519plus.native.-5s.{good_key}"))
                .is_err()
        );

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

        // 4) Unknown flow, packet_encoding, multiplex, encryption_cipher, Trojan flow validation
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
        // packet_encoding: absent/null/"xudp"/"" accepted; "packetaddr"/unknown/non-string/vision+"" rejected
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-xudp",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "packet_encoding": "xudp"
        }))
        .is_ok());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-cmd2",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "packet_encoding": ""
        }))
        .is_ok());
        let pa_err = build_outbound(&json!({
            "type": "vless",
            "tag": "v-packetaddr",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "packet_encoding": "packetaddr"
        }))
        .err()
        .expect("packetaddr must error");
        assert!(
            pa_err.to_string().contains("packetaddr"),
            "unexpected error: {pa_err}"
        );
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-pe-unknown",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "packet_encoding": "bogus"
        }))
        .is_err());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-pe-nonstring-num",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "packet_encoding": 123
        }))
        .is_err());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-pe-nonstring-bool",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "packet_encoding": true
        }))
        .is_err());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-vision-no-xudp",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "packet_encoding": "",
            "tls": {"enabled": true, "server_name": "localhost"}
        }))
        .is_err());
        assert!(build_outbound(&json!({
            "type": "vless",
            "tag": "v-vision-xudp-ok",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "packet_encoding": "xudp",
            "tls": {"enabled": true, "server_name": "localhost"}
        }))
        .is_ok());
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
                server
                    .handshake(Box::pin(s_raw) as BoxStream)
                    .await
                    .unwrap()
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
        let router = udp_test_router();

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

        // Vision UDP over VLESS encryption uses XUDP (cmd=3) over Vision padding
        let u1 = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let u2 = Addr::Domain("enc-vision.example.test".into(), 5302);
        let udp_sess = ob.dial_udp(&u1).await.unwrap();
        udp_sess.send(&u1, b"enc-vision-xudp-1").await.unwrap();
        let (f1, g1) = tokio::time::timeout(Duration::from_secs(3), udp_sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f1, u1);
        assert_eq!(g1, b"enc-vision-xudp-1");
        udp_sess.send(&u2, b"enc-vision-xudp-2").await.unwrap();
        let (f2, g2) = tokio::time::timeout(Duration::from_secs(3), udp_sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f2, u2);
        assert_eq!(g2, b"enc-vision-xudp-2");
        drop(udp_sess);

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
            "packet_encoding": "",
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
                (0..18000u32)
                    .map(|i| ((i + sess_idx * 7) % 251) as u8)
                    .collect(),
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

            let res =
                tokio::time::timeout(Duration::from_secs(2), ob.dial_tcp(&Addr::Socket(echo)))
                    .await
                    .unwrap();
            assert!(
                res.is_err(),
                "wrong key handshake must fail (mlkem={use_mlkem})"
            );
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
        stream
            .write_all(b"tamper-detection-payload-1234567890")
            .await
            .unwrap();
        let mut got = [0u8; 35];
        let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut got))
            .await
            .unwrap();
        assert!(
            read_res.is_err(),
            "tampered record ciphertext must be rejected, got: {got:?}"
        );

        mitm.abort();
        srv.abort();
    }

    // ---- Vision CommandPaddingDirect (0x02) emit + unwrap, split state ----
    // Fake peers model Xray/sing-box: each direction switches
    // independently (emit own 0x02 to switch writes to raw, receive peer
    // 0x02 to switch reads to raw). The side under test is the opposite
    // bridge (client or server).

    fn vision_frame(uuid: Option<[u8; 16]>, cmd: u8, content: &[u8], pad_len: usize) -> Vec<u8> {
        let mut v = Vec::new();
        if let Some(u) = uuid {
            v.extend_from_slice(&u);
        }
        v.push(cmd);
        v.extend_from_slice(&(content.len() as u16).to_be_bytes());
        v.extend_from_slice(&(pad_len as u16).to_be_bytes());
        v.extend_from_slice(content);
        v.extend(std::iter::repeat_n(0xABu8, pad_len));
        v
    }

    async fn read_vless_header<R: AsyncRead + Unpin>(s: &mut R) {
        assert_eq!(s.read_u8().await.unwrap(), 0);
        let mut uuid = [0u8; 16];
        s.read_exact(&mut uuid).await.unwrap();
        let addon_len = s.read_u8().await.unwrap() as usize;
        let mut addons = vec![0u8; addon_len];
        s.read_exact(&mut addons).await.unwrap();
        assert_eq!(decode_vless_addons(&addons).unwrap(), FLOW_VISION);
        assert_eq!(s.read_u8().await.unwrap(), 1); // cmd TCP
        let _port = s.read_u16().await.unwrap();
        assert_eq!(s.read_u8().await.unwrap(), 1); // atyp IPv4
        let mut ip = [0u8; 4];
        s.read_exact(&mut ip).await.unwrap();
    }

    async fn read_vision_frame<R: AsyncRead + Unpin>(s: &mut R, with_uuid: bool) -> (u8, Vec<u8>) {
        if with_uuid {
            let mut uuid = [0u8; 16];
            s.read_exact(&mut uuid).await.unwrap();
        }
        let mut head = [0u8; 5];
        s.read_exact(&mut head).await.unwrap();
        let content_len = u16::from_be_bytes([head[1], head[2]]) as usize;
        let pad_len = u16::from_be_bytes([head[3], head[4]]) as usize;
        let mut content = vec![0u8; content_len];
        s.read_exact(&mut content).await.unwrap();
        let mut pad = vec![0u8; pad_len];
        s.read_exact(&mut pad).await.unwrap();
        (head[0], content)
    }

    fn parse_vision_frame(bytes: &[u8], with_uuid: bool) -> (u8, Vec<u8>, usize) {
        let mut pos = if with_uuid { 16 } else { 0 };
        let cmd = bytes[pos];
        let content_len = u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        let pad_len = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]) as usize;
        pos += 5;
        let content = bytes[pos..pos + content_len].to_vec();
        (cmd, content, pos + content_len + pad_len)
    }

    fn inner_client_hello() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0); // compression methods
        body.extend_from_slice(&0u16.to_be_bytes()); // extensions len
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn inner_server_hello(cipher: u16, supported_version: Option<u16>) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x22u8; 32]);
        body.push(0); // session id len
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // compression
        let mut exts = Vec::new();
        // key_share dummy extension before supported_versions (parser must skip)
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x1d, 0x00, 0x00]);
        if let Some(v) = supported_version {
            exts.extend_from_slice(&0x002bu16.to_be_bytes());
            exts.extend_from_slice(&2u16.to_be_bytes());
            exts.extend_from_slice(&v.to_be_bytes());
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn inner_appdata(payload: &[u8]) -> Vec<u8> {
        let mut rec = vec![0x17, 0x03, 0x03];
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    async fn read_raw_exact(wire: &mut VisionWire, buf: &mut [u8]) {
        let mut filled = 0;
        while filled < buf.len() {
            let n = std::future::poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf[filled..]);
                match wire.poll_read_raw(cx, &mut rb) {
                    Poll::Ready(Ok(())) => Poll::Ready(rb.filled().len()),
                    Poll::Ready(Err(e)) => panic!("raw read failed: {e}"),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await;
            assert!(n > 0, "raw EOF before {} bytes", buf.len());
            filled += n;
        }
    }

    async fn read_raw_eof(wire: &mut VisionWire) {
        let n = std::future::poll_fn(|cx| {
            let mut tmp = [0u8; 1];
            let mut rb = ReadBuf::new(&mut tmp);
            match wire.poll_read_raw(cx, &mut rb) {
                Poll::Ready(Ok(())) => Poll::Ready(rb.filled().len()),
                Poll::Ready(Err(e)) => panic!("raw read failed: {e}"),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        assert_eq!(n, 0, "expected raw EOF");
    }

    async fn write_raw_all(wire: &mut VisionWire, mut data: &[u8]) {
        while !data.is_empty() {
            let n = std::future::poll_fn(|cx| wire.poll_write_raw(cx, data))
                .await
                .unwrap();
            assert!(n > 0);
            data = &data[n..];
        }
        std::future::poll_fn(|cx| wire.poll_flush_raw(cx))
            .await
            .unwrap();
    }

    async fn shutdown_raw(wire: &mut VisionWire) {
        std::future::poll_fn(|cx| wire.poll_shutdown_raw(cx))
            .await
            .unwrap();
    }

    /// Fake official server: reads header + first padded frame, replies
    /// resp + direct frame over TLS, expects the client's empty-content
    /// direct frame back over TLS (peer direct before own appdata), then
    /// splices raw both ways.
    async fn fake_vision_direct_server(wire: VisionWire, uuid: [u8; 16]) {
        let mut wire = wire;
        read_vless_header(&mut wire).await;
        let (cmd, content) = read_vision_frame(&mut wire, true).await;
        assert_eq!(cmd, VISION_CMD_CONTINUE);
        assert_eq!(content, b"inner-client-hello");
        let mut out = vec![0u8, 0u8];
        out.extend_from_slice(&vision_frame(
            Some(uuid),
            VISION_CMD_DIRECT,
            b"direct-content",
            37,
        ));
        // Already-decrypted bytes after the direct frame in the same TLS
        // record must be delivered before raw splice bytes.
        out.extend_from_slice(b"leftover-plain");
        wire.write_all(&out).await.unwrap();
        wire.flush().await.unwrap();
        // Client appends an empty-content direct frame after its queued
        // encrypted continue frame, then switches writes to raw.
        let (cmd, content) = read_vision_frame(&mut wire, false).await;
        assert_eq!(cmd, VISION_CMD_DIRECT);
        assert!(content.is_empty(), "empty direct content: {content:?}");
        let (mut raw, buffered) = wire.into_raw().unwrap();
        assert!(buffered.is_empty(), "peer buffered plaintext: {buffered:?}");
        // Raw bytes immediately after the TLS record carrying direct.
        raw.write_all(b"raw-after-direct").await.unwrap();
        raw.flush().await.unwrap();
        // Client must now send raw (not TLS records / Vision frames).
        let mut buf = [0u8; 12];
        raw.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"client-raw-1");
        raw.write_all(b"echo:client-raw-1").await.unwrap();
        raw.flush().await.unwrap();
        // Half-close: client shutdowns write, we see EOF, then close.
        let mut one = [0u8; 1];
        assert_eq!(raw.read(&mut one).await.unwrap(), 0);
        raw.shutdown().await.unwrap();
    }

    async fn run_vision_direct_client_assertions(ob_cfg: Value, uuid: &str) {
        let ob = build_outbound(&ob_cfg).unwrap().unwrap();
        let mut stream = ob
            .dial_tcp(&Addr::Socket("127.0.0.1:443".parse().unwrap()))
            .await
            .unwrap();
        let _ = uuid;
        stream.write_all(b"inner-client-hello").await.unwrap();
        // Direct-frame content followed by raw splice bytes, in order.
        let mut got = vec![0u8; b"direct-contentleftover-plainraw-after-direct".len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"direct-contentleftover-plainraw-after-direct");
        // Subsequent writes go raw; echo comes back raw.
        stream.write_all(b"client-raw-1").await.unwrap();
        let mut echo = vec![0u8; b"echo:client-raw-1".len()];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, b"echo:client-raw-1");
        stream.shutdown().await.unwrap();
        let mut one = [0u8; 1];
        assert_eq!(stream.read(&mut one).await.unwrap(), 0);
    }

    /// Fake official client: header + padded frame, reads resp + padded
    /// echo, sends direct frame over TLS, expects the server's
    /// empty-content direct frame back over TLS, then splices raw.
    async fn fake_vision_direct_client(wire: VisionWire, uuid: [u8; 16], dest: SocketAddr) {
        let mut wire = wire;
        let addons = encode_vless_addons(FLOW_VISION);
        let mut out = vec![0u8];
        out.extend_from_slice(&uuid);
        out.push(addons.len() as u8);
        out.extend_from_slice(&addons);
        out.push(1);
        out.extend_from_slice(&dest.port().to_be_bytes());
        out.push(1);
        match dest.ip() {
            std::net::IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
            _ => panic!("ipv4 dest expected"),
        }
        out.extend_from_slice(&vision_frame(
            Some(uuid),
            VISION_CMD_CONTINUE,
            b"inner-client-hello",
            11,
        ));
        wire.write_all(&out).await.unwrap();
        wire.flush().await.unwrap();
        let mut resp = [0u8; 2];
        wire.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0, 0]);
        let (_cmd, content) = read_vision_frame(&mut wire, true).await;
        assert_eq!(content, b"inner-client-hello");
        wire.write_all(&vision_frame(
            None,
            VISION_CMD_DIRECT,
            b"direct-content",
            29,
        ))
        .await
        .unwrap();
        wire.flush().await.unwrap();
        // Server appends an empty-content direct frame after its queued
        // encrypted echo frame, then switches writes to raw.
        let (cmd, content) = read_vision_frame(&mut wire, false).await;
        assert_eq!(cmd, VISION_CMD_DIRECT);
        assert!(content.is_empty(), "empty direct content: {content:?}");
        let (mut raw, buffered) = wire.into_raw().unwrap();
        assert!(buffered.is_empty(), "peer buffered plaintext: {buffered:?}");
        raw.write_all(b"raw-client-bytes").await.unwrap();
        raw.flush().await.unwrap();
        // Server must now send raw echo (direct content + raw bytes).
        let mut got = vec![0u8; b"direct-contentraw-client-bytes".len()];
        raw.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"direct-contentraw-client-bytes");
        raw.write_all(b"more-raw").await.unwrap();
        let mut echo = vec![0u8; 8];
        raw.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, b"more-raw");
        raw.shutdown().await.unwrap();
        let mut one = [0u8; 1];
        assert_eq!(raw.read(&mut one).await.unwrap(), 0);
    }

    fn reality_test_tls_cfgs() -> (Value, Value) {
        let priv_key = [7u8; 32];
        let pub_key = x25519(priv_key, X25519_BASEPOINT_BYTES);
        let client_tls = json!({
            "enabled": true,
            "server_name": "example.com",
            "reality": {
                "enabled": true,
                "public_key": URL_SAFE_NO_PAD.encode(pub_key),
                "short_id": "abcd"
            }
        });
        let server_tls = json!({
            "enabled": true,
            "server_name": "example.com",
            "reality": {
                "enabled": true,
                "handshake": {"server": "127.0.0.1", "server_port": 9},
                "private_key": URL_SAFE_NO_PAD.encode(priv_key),
                "short_id": ["abcd"]
            }
        });
        (client_tls, server_tls)
    }

    #[tokio::test]
    async fn test_vision_direct_unwrap_client_plain_tls() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let wire = match tls_accept_vision(
                    Box::pin(tcp) as BoxStream,
                    &json!({"enabled": true, "server_name": "localhost"}),
                )
                .await
                .unwrap()
                {
                    TlsAcceptVision::Stream(w) => *w,
                    TlsAcceptVision::Proxied => panic!("plain TLS must not proxy"),
                };
                fake_vision_direct_server(wire, uuid).await;
            });
            run_vision_direct_client_assertions(
                json!({
                    "type": "vless", "tag": "vless-vision-direct-out",
                    "server": "127.0.0.1", "server_port": port,
                    "uuid": uuid_str, "flow": "xtls-rprx-vision",
                    "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
                }),
                uuid_str,
            )
            .await;
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_vision_direct_unwrap_client_reality() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let (client_tls, server_tls) = reality_test_tls_cfgs();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let wire = match tls_accept_vision(Box::pin(tcp) as BoxStream, &server_tls)
                    .await
                    .unwrap()
                {
                    TlsAcceptVision::Stream(w) => *w,
                    TlsAcceptVision::Proxied => panic!("authenticated REALITY must not proxy"),
                };
                fake_vision_direct_server(wire, uuid).await;
            });
            run_vision_direct_client_assertions(
                json!({
                    "type": "vless", "tag": "vless-vision-direct-reality-out",
                    "server": "127.0.0.1", "server_port": port,
                    "uuid": uuid_str, "flow": "xtls-rprx-vision",
                    "tls": client_tls
                }),
                uuid_str,
            )
            .await;
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_vision_direct_unwrap_server_plain_tls() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo = spawn_tcp_echo().await;
            let port = reserve_port().await;
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let in_cfg = json!({
                "type": "vless", "tag": "vless-vision-direct-in",
                "listen": "127.0.0.1", "listen_port": port,
                "users": [{"uuid": uuid_str, "flow": "xtls-rprx-vision"}],
                "tls": {"enabled": true, "server_name": "localhost"}
            });
            let srv = tokio::spawn(async move {
                let _ = serve_inbound(in_cfg, direct_router()).await;
            });
            tokio::time::sleep(Duration::from_millis(60)).await;
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let wire = tls_client_vision(
                Box::pin(tcp) as BoxStream,
                &json!({"enabled": true, "insecure": true, "server_name": "localhost"}),
                "localhost",
            )
            .await
            .unwrap();
            fake_vision_direct_client(wire, uuid, echo).await;
            srv.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_vision_direct_unwrap_server_reality() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo = spawn_tcp_echo().await;
            let port = reserve_port().await;
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let (client_tls, server_tls) = reality_test_tls_cfgs();
            let in_cfg = json!({
                "type": "vless", "tag": "vless-vision-direct-reality-in",
                "listen": "127.0.0.1", "listen_port": port,
                "users": [{"uuid": uuid_str, "flow": "xtls-rprx-vision"}],
                "tls": server_tls
            });
            let srv = tokio::spawn(async move {
                let _ = serve_inbound(in_cfg, direct_router()).await;
            });
            tokio::time::sleep(Duration::from_millis(60)).await;
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let wire = tls_client_vision(Box::pin(tcp) as BoxStream, &client_tls, "example.com")
                .await
                .unwrap();
            fake_vision_direct_client(wire, uuid, echo).await;
            srv.abort();
        })
        .await
        .unwrap();
    }

    /// Own direct emit, client side: CH -> SH (TLS 1.3) -> appdata must
    /// emit 0x02 on the wire, subsequent far data goes raw in exact order
    /// behind it, while the read direction stays on TLS until the fake
    /// server emits its own direct frame.
    #[tokio::test]
    async fn test_vision_client_own_direct_emit_split_state() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut wire = match tls_accept_vision(
                    Box::pin(tcp) as BoxStream,
                    &json!({"enabled": true, "server_name": "localhost"}),
                )
                .await
                .unwrap()
                {
                    TlsAcceptVision::Stream(w) => *w,
                    TlsAcceptVision::Proxied => panic!("plain TLS must not proxy"),
                };
                read_vless_header(&mut wire).await;
                let (cmd, content) = read_vision_frame(&mut wire, true).await;
                assert_eq!(cmd, VISION_CMD_CONTINUE);
                assert_eq!(content, inner_client_hello());
                let mut out = vec![0u8, 0u8];
                out.extend_from_slice(&vision_frame(
                    Some(uuid),
                    VISION_CMD_CONTINUE,
                    &inner_server_hello(0x1301, Some(0x0304)),
                    19,
                ));
                wire.write_all(&out).await.unwrap();
                wire.flush().await.unwrap();
                // Client's first appdata buffer: own 0x02 on the wire. The
                // far read may coalesce appdata + "raw-one-" into the
                // direct frame content; either way the exact byte stream
                // (frame content, then raw) must be appdata + raw-one- +
                // raw-two- with nothing interleaved.
                let app = inner_appdata(b"client-finished");
                let (cmd, content) = read_vision_frame(&mut wire, false).await;
                assert_eq!(cmd, VISION_CMD_DIRECT);
                assert!(content.starts_with(&app), "direct content: {content:?}");
                let mut stream = content[app.len()..].to_vec();
                // Opposite direction still encrypted: continue frame.
                wire.write_all(&vision_frame(None, VISION_CMD_CONTINUE, b"enc-after", 7))
                    .await
                    .unwrap();
                wire.flush().await.unwrap();
                let mut buf = vec![0u8; 16 - stream.len()];
                read_raw_exact(&mut wire, &mut buf).await;
                stream.extend_from_slice(&buf);
                assert_eq!(stream, b"raw-one-raw-two-");
                // Server emits its own direct, then writes raw.
                wire.write_all(&vision_frame(None, VISION_CMD_DIRECT, b"srv-direct", 5))
                    .await
                    .unwrap();
                wire.flush().await.unwrap();
                write_raw_all(&mut wire, b"raw-echo").await;
                read_raw_eof(&mut wire).await;
                shutdown_raw(&mut wire).await;
            });
            let ob = build_outbound(&json!({
                "type": "vless", "tag": "vless-vision-own-direct-out",
                "server": "127.0.0.1", "server_port": port,
                "uuid": uuid_str, "flow": "xtls-rprx-vision",
                "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
            }))
            .unwrap()
            .unwrap();
            let mut stream = ob
                .dial_tcp(&Addr::Socket("127.0.0.1:443".parse().unwrap()))
                .await
                .unwrap();
            stream.write_all(&inner_client_hello()).await.unwrap();
            let sh = inner_server_hello(0x1301, Some(0x0304));
            let mut got = vec![0u8; sh.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, sh);
            stream
                .write_all(&inner_appdata(b"client-finished"))
                .await
                .unwrap();
            stream.write_all(b"raw-one-").await.unwrap();
            let mut got = [0u8; 9];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"enc-after");
            stream.write_all(b"raw-two-").await.unwrap();
            let mut got = [0u8; 18];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"srv-directraw-echo");
            stream.shutdown().await.unwrap();
            let mut one = [0u8; 1];
            assert_eq!(stream.read(&mut one).await.unwrap(), 0);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    /// Own direct emit, server side (echo target): CH/SH echo as continue
    /// frames, appdata echo emits 0x02, subsequent echo goes raw while the
    /// read direction stays on TLS until the fake client emits direct.
    #[tokio::test]
    async fn test_vision_server_own_direct_emit_split_state() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo = spawn_tcp_echo().await;
            let port = reserve_port().await;
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let in_cfg = json!({
                "type": "vless", "tag": "vless-vision-own-direct-in",
                "listen": "127.0.0.1", "listen_port": port,
                "users": [{"uuid": uuid_str, "flow": "xtls-rprx-vision"}],
                "tls": {"enabled": true, "server_name": "localhost"}
            });
            let srv = tokio::spawn(async move {
                let _ = serve_inbound(in_cfg, direct_router()).await;
            });
            tokio::time::sleep(Duration::from_millis(60)).await;
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut wire = tls_client_vision(
                Box::pin(tcp) as BoxStream,
                &json!({"enabled": true, "insecure": true, "server_name": "localhost"}),
                "localhost",
            )
            .await
            .unwrap();
            let addons = encode_vless_addons(FLOW_VISION);
            let mut out = vec![0u8];
            out.extend_from_slice(&uuid);
            out.push(addons.len() as u8);
            out.extend_from_slice(&addons);
            out.push(1);
            out.extend_from_slice(&echo.port().to_be_bytes());
            out.push(1);
            match echo.ip() {
                std::net::IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
                _ => panic!("ipv4 dest expected"),
            }
            let ch = inner_client_hello();
            out.extend_from_slice(&vision_frame(Some(uuid), VISION_CMD_CONTINUE, &ch, 11));
            wire.write_all(&out).await.unwrap();
            wire.flush().await.unwrap();
            let mut resp = [0u8; 2];
            wire.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, [0, 0]);
            let (cmd, content) = read_vision_frame(&mut wire, true).await;
            assert_eq!(
                (cmd, content.as_slice()),
                (VISION_CMD_CONTINUE, ch.as_slice())
            );
            let sh = inner_server_hello(0x1302, Some(0x0304));
            wire.write_all(&vision_frame(None, VISION_CMD_CONTINUE, &sh, 13))
                .await
                .unwrap();
            wire.flush().await.unwrap();
            let (cmd, content) = read_vision_frame(&mut wire, false).await;
            assert_eq!(
                (cmd, content.as_slice()),
                (VISION_CMD_CONTINUE, sh.as_slice())
            );
            // Appdata echo: server's own 0x02 on the wire.
            let app = inner_appdata(b"server-finished");
            wire.write_all(&vision_frame(None, VISION_CMD_CONTINUE, &app, 3))
                .await
                .unwrap();
            wire.flush().await.unwrap();
            let (cmd, content) = read_vision_frame(&mut wire, false).await;
            assert_eq!(
                (cmd, content.as_slice()),
                (VISION_CMD_DIRECT, app.as_slice())
            );
            // Read direction still encrypted: a continue frame is accepted
            // and its echo now comes back raw, exact bytes.
            wire.write_all(&vision_frame(None, VISION_CMD_CONTINUE, b"still-enc", 9))
                .await
                .unwrap();
            wire.flush().await.unwrap();
            let mut buf = [0u8; 9];
            read_raw_exact(&mut wire, &mut buf).await;
            assert_eq!(&buf, b"still-enc");
            // Fake client emits direct; server read switches to raw (its
            // own direct already emitted, so no empty frame back).
            wire.write_all(&vision_frame(None, VISION_CMD_DIRECT, b"final-direct", 5))
                .await
                .unwrap();
            wire.flush().await.unwrap();
            let mut buf = [0u8; 12];
            read_raw_exact(&mut wire, &mut buf).await;
            assert_eq!(&buf, b"final-direct");
            write_raw_all(&mut wire, b"raw-after-both").await;
            let mut buf = [0u8; 14];
            read_raw_exact(&mut wire, &mut buf).await;
            assert_eq!(&buf, b"raw-after-both");
            shutdown_raw(&mut wire).await;
            read_raw_eof(&mut wire).await;
            srv.abort();
        })
        .await
        .unwrap();
    }

    /// Far EOF before appdata with XTLS enabled: empty direct frame, then
    /// raw shutdown (no close_notify into the raw reader).
    #[tokio::test]
    async fn test_vision_client_eof_empty_direct() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut wire = match tls_accept_vision(
                    Box::pin(tcp) as BoxStream,
                    &json!({"enabled": true, "server_name": "localhost"}),
                )
                .await
                .unwrap()
                {
                    TlsAcceptVision::Stream(w) => *w,
                    TlsAcceptVision::Proxied => panic!("plain TLS must not proxy"),
                };
                read_vless_header(&mut wire).await;
                let (cmd, content) = read_vision_frame(&mut wire, true).await;
                assert_eq!(cmd, VISION_CMD_CONTINUE);
                assert_eq!(content, inner_client_hello());
                let mut out = vec![0u8, 0u8];
                out.extend_from_slice(&vision_frame(
                    Some(uuid),
                    VISION_CMD_CONTINUE,
                    &inner_server_hello(0x1303, Some(0x0304)),
                    17,
                ));
                wire.write_all(&out).await.unwrap();
                wire.flush().await.unwrap();
                // EOF with EnableXtls: empty direct frame, then raw FIN.
                let (cmd, content) = read_vision_frame(&mut wire, false).await;
                assert_eq!(cmd, VISION_CMD_DIRECT);
                assert!(content.is_empty());
                read_raw_eof(&mut wire).await;
                // Read direction was still TLS: server direct + raw bye.
                wire.write_all(&vision_frame(None, VISION_CMD_DIRECT, b"bye", 5))
                    .await
                    .unwrap();
                wire.flush().await.unwrap();
                shutdown_raw(&mut wire).await;
            });
            let ob = build_outbound(&json!({
                "type": "vless", "tag": "vless-vision-eof-direct-out",
                "server": "127.0.0.1", "server_port": port,
                "uuid": uuid_str, "flow": "xtls-rprx-vision",
                "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
            }))
            .unwrap()
            .unwrap();
            let mut stream = ob
                .dial_tcp(&Addr::Socket("127.0.0.1:443".parse().unwrap()))
                .await
                .unwrap();
            stream.write_all(&inner_client_hello()).await.unwrap();
            let sh = inner_server_hello(0x1303, Some(0x0304));
            let mut got = vec![0u8; sh.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, sh);
            stream.shutdown().await.unwrap();
            let mut got = [0u8; 3];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"bye");
            let mut one = [0u8; 1];
            assert_eq!(stream.read(&mut one).await.unwrap(), 0);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    /// Peer direct after our padding already ended with 0x01: no empty
    /// direct frame back, write direction stays on outer TLS (unframed
    /// plaintext), read direction goes raw.
    #[tokio::test]
    async fn test_vision_peer_direct_after_end_write_stays_tls() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let uuid_str = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
            let uuid = parse_uuid(uuid_str).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut wire = match tls_accept_vision(
                    Box::pin(tcp) as BoxStream,
                    &json!({"enabled": true, "server_name": "localhost"}),
                )
                .await
                .unwrap()
                {
                    TlsAcceptVision::Stream(w) => *w,
                    TlsAcceptVision::Proxied => panic!("plain TLS must not proxy"),
                };
                read_vless_header(&mut wire).await;
                // Appdata with no TLS 1.3 filter evidence: 0x01 end.
                let app = inner_appdata(b"no-xtls");
                let (cmd, content) = read_vision_frame(&mut wire, true).await;
                assert_eq!((cmd, content.as_slice()), (VISION_CMD_END, app.as_slice()));
                let mut out = vec![0u8, 0u8];
                out.extend_from_slice(&vision_frame(
                    Some(uuid),
                    VISION_CMD_DIRECT,
                    b"peer-direct",
                    23,
                ));
                wire.write_all(&out).await.unwrap();
                wire.flush().await.unwrap();
                // Client write stays TLS + unframed (no direct frame).
                let mut buf = [0u8; 15];
                wire.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"still-tls-write");
                // Client read is raw.
                write_raw_all(&mut wire, b"raw-down").await;
                // Client TLS shutdown (close_notify) ends the read side.
                let mut one = [0u8; 1];
                assert_eq!(wire.read(&mut one).await.unwrap(), 0);
                shutdown_raw(&mut wire).await;
            });
            let ob = build_outbound(&json!({
                "type": "vless", "tag": "vless-vision-after-end-out",
                "server": "127.0.0.1", "server_port": port,
                "uuid": uuid_str, "flow": "xtls-rprx-vision",
                "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
            }))
            .unwrap()
            .unwrap();
            let mut stream = ob
                .dial_tcp(&Addr::Socket("127.0.0.1:443".parse().unwrap()))
                .await
                .unwrap();
            stream.write_all(&inner_appdata(b"no-xtls")).await.unwrap();
            let mut got = [0u8; 11];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"peer-direct");
            stream.write_all(b"still-tls-write").await.unwrap();
            let mut got = [0u8; 8];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"raw-down");
            stream.shutdown().await.unwrap();
            let mut one = [0u8; 1];
            assert_eq!(stream.read(&mut one).await.unwrap(), 0);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_vless_vision_loopback_tls_and_xudp() {
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let uuid = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
        let router = udp_test_router();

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

        // 0) Vision outbound dial_udp uses XUDP (cmd=3) over Vision padding,
        //    supporting multiple destinations and >8 packets (past Vision padding end).
        let d1 = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let d2 = Addr::Domain("vision-xudp.example.test".into(), 5302);
        let d3 = Addr::Socket("[::1]:5303".parse().unwrap());
        let udp_sess = ob.dial_udp(&d1).await.unwrap();
        for (idx, (dest, payload)) in [
            (&d1, b"vision-xudp-1".as_slice()),
            (&d2, b"vision-xudp-domain".as_slice()),
            (&d3, b"vision-xudp-v6".as_slice()),
            (&d1, b"".as_slice()), // empty datagram (data_len=0)
        ]
        .into_iter()
        .enumerate()
        {
            udp_sess.send(dest, payload).await.unwrap();
            let (from, got) = tokio::time::timeout(Duration::from_secs(3), udp_sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, *dest, "vision xudp reply {idx} addr mismatch");
            assert_eq!(got, payload, "vision xudp reply {idx} payload mismatch");
        }
        // Send 10 more packets to verify Vision transitions cleanly past 8-packet padding filter
        for i in 0..10u8 {
            let msg = vec![i; 64];
            let target = if i % 2 == 0 { &d1 } else { &d2 };
            udp_sess.send(target, &msg).await.unwrap();
            let (from, got) = tokio::time::timeout(Duration::from_secs(3), udp_sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, *target);
            assert_eq!(got, msg);
        }
        drop(udp_sess);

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
            "packet_encoding": "",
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
    async fn test_vless_xudp_multi_dest_default_and_encryption_loopback() {
        let port = reserve_port().await;
        let uuid = "34343434-4545-5656-6767-787878787878";
        let router = udp_test_router();

        let in_cfg = json!({
            "type": "vless",
            "tag": "vless-xudp-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "tls": {"enabled": true, "server_name": "localhost"},
            "users": [{"uuid": uuid}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(in_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 1) Absent packet_encoding defaults to XUDP (multi-destination cmd=3)
        // 2) Explicit packet_encoding: "xudp" behaves identically
        for explicit_pe in [None, Some("xudp")] {
            let mut cfg = json!({
                "type": "vless",
                "tag": "vless-xudp-out",
                "server": "127.0.0.1",
                "server_port": port,
                "uuid": uuid,
                "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
            });
            if let Some(pe) = explicit_pe {
                cfg["packet_encoding"] = json!(pe);
            }
            let ob = build_outbound(&cfg).unwrap().unwrap();

            let d1 = Addr::Socket("127.0.0.1:5301".parse().unwrap());
            let d2 = Addr::Domain("xudp.example.test".into(), 5302);
            let d3 = Addr::Socket("[::1]:5303".parse().unwrap());
            let d_unsupported = Addr::Socket("127.0.0.1:9999".parse().unwrap());
            let sess = ob.dial_udp(&d1).await.unwrap();

            let p1 = b"xudp-ipv4-first".to_vec();
            let p2 = b"xudp-domain-second".to_vec();
            let p3 = b"xudp-ipv6-third".to_vec();
            let p_empty: Vec<u8> = Vec::new();
            let p_big: Vec<u8> = (0..24000u32).map(|i| ((i * 19 + 3) % 256) as u8).collect();

            sess.send(&d1, &p1).await.unwrap();
            let (f1, g1) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(f1, d1);
            assert_eq!(g1, p1);

            // Unsupported UDP outbound dropped silently; session stays alive for other targets
            sess.send(&d_unsupported, b"drop-me").await.unwrap();

            sess.send(&d2, &p2).await.unwrap();
            let (f2, g2) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(f2, d2);
            assert_eq!(g2, p2);

            sess.send(&d3, &p3).await.unwrap();
            let (f3, g3) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(f3, d3);
            assert_eq!(g3, p3);

            // Empty payload datagram (data_len = 0) allowed
            sess.send(&d1, &p_empty).await.unwrap();
            let (fe, ge) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(fe, d1);
            assert!(ge.is_empty());

            // Large packet
            sess.send(&d2, &p_big).await.unwrap();
            let (fb, gb) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(fb, d2);
            assert_eq!(gb, p_big);

            // Oversized payload > 65535 must error on send
            assert!(sess.send(&d1, &vec![0u8; 65536]).await.is_err());
            // Domain > 255 bytes must error on send
            let long_dom = Addr::Domain("a".repeat(256), 53);
            assert!(sess.send(&long_dom, b"x").await.is_err());
        }
        srv.abort();

        // 3) VLESS encryption + default XUDP (1-RTT and 0-RTT)
        let enc_port = reserve_port().await;
        let (dec, enc) = gen_x25519_enc_pair("random", "600s", "0rtt", "100-40-50");
        let enc_router = udp_test_router();
        let enc_in = json!({
            "type": "vless",
            "tag": "vless-enc-xudp-in",
            "listen": "127.0.0.1",
            "listen_port": enc_port,
            "decryption": dec,
            "users": [{"uuid": uuid}]
        });
        let enc_srv = tokio::spawn(async move {
            let _ = serve_inbound(enc_in, enc_router).await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let enc_ob = build_outbound(&json!({
            "type": "vless",
            "tag": "vless-enc-xudp-out",
            "server": "127.0.0.1",
            "server_port": enc_port,
            "uuid": uuid,
            "encryption": enc
        }))
        .unwrap()
        .unwrap();
        let d1 = Addr::Socket("127.0.0.1:5310".parse().unwrap());
        let d2 = Addr::Domain("enc-xudp.example.test".into(), 5311);
        for _ in 0..2 {
            let sess = enc_ob.dial_udp(&d1).await.unwrap();
            sess.send(&d1, b"enc-xudp-1").await.unwrap();
            let (f1, g1) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!((f1, g1), (d1.clone(), b"enc-xudp-1".to_vec()));
            sess.send(&d2, b"enc-xudp-2").await.unwrap();
            let (f2, g2) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!((f2, g2), (d2.clone(), b"enc-xudp-2".to_vec()));
        }
        enc_srv.abort();
    }

    #[tokio::test]
    async fn test_vless_xudp_frame_codec_and_inbound_protocol_rules() {
        // 1) Exact wire bytes for New + GlobalID (IPv4)
        let gid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let v4 = Addr::Socket("1.2.3.4:5353".parse().unwrap());
        let new_bytes = encode_xudp_frame(
            XUDP_STATUS_NEW,
            XUDP_OPT_DATA,
            Some(&v4),
            Some(gid),
            Some(b"hi"),
        )
        .unwrap();
        let expected_new: Vec<u8> = vec![
            0x00, 0x14, // meta_len = 20 (2+1+1+1+2+1+4+8)
            0x00, 0x00, // session_id = 0
            0x01, // status = New
            0x01, // opt = Data
            0x02, // network = UDP
            0x14, 0xE9, // port = 5353 BE
            0x01, // atyp = IPv4
            1, 2, 3, 4, // IPv4 addr
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // global_id
            0x00, 0x02, // data_len = 2
            b'h', b'i',
        ];
        assert_eq!(new_bytes, expected_new);
        let mut cur = std::io::Cursor::new(new_bytes);
        let decoded = read_xudp_frame(&mut cur).await.unwrap().unwrap();
        assert_eq!(decoded.session_id, 0);
        assert_eq!(decoded.status, XUDP_STATUS_NEW);
        assert_eq!(decoded.opt, XUDP_OPT_DATA);
        assert_eq!(decoded.addr, Some(v4.clone()));
        assert_eq!(decoded.global_id, Some(gid));
        assert_eq!(decoded.payload, Some(b"hi".to_vec()));
        assert!(read_xudp_frame(&mut cur).await.unwrap().is_none());

        // 2) Keep with domain, IPv6, empty payload (data_len=0), and Keep without addr
        let dom = Addr::Domain("example.com".into(), 53);
        let keep_dom =
            encode_xudp_frame(XUDP_STATUS_KEEP, XUDP_OPT_DATA, Some(&dom), None, Some(b""))
                .unwrap();
        let dec_dom = read_xudp_frame(&mut std::io::Cursor::new(keep_dom))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dec_dom.status, XUDP_STATUS_KEEP);
        assert_eq!(dec_dom.addr, Some(dom.clone()));
        assert_eq!(dec_dom.global_id, None);
        assert_eq!(dec_dom.payload, Some(Vec::new()));

        let v6 = Addr::Socket("[2001:db8::1]:443".parse().unwrap());
        let keep_v6 = encode_xudp_frame(
            XUDP_STATUS_KEEP,
            XUDP_OPT_DATA,
            Some(&v6),
            None,
            Some(b"v6"),
        )
        .unwrap();
        let dec_v6 = read_xudp_frame(&mut std::io::Cursor::new(keep_v6))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dec_v6.addr, Some(v6));
        assert_eq!(dec_v6.payload, Some(b"v6".to_vec()));

        // Keep with meta_len=4 (no address; reuses last address)
        let keep_noaddr: Vec<u8> = vec![
            0x00,
            0x04, // meta_len = 4
            0x00,
            0x00, // sid = 0
            XUDP_STATUS_KEEP,
            XUDP_OPT_DATA,
            0x00,
            0x03, // data_len = 3
            b'a',
            b'b',
            b'c',
        ];
        let dec_noaddr = read_xudp_frame(&mut std::io::Cursor::new(keep_noaddr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dec_noaddr.addr, None);
        assert_eq!(dec_noaddr.payload, Some(b"abc".to_vec()));

        // 3) Codec error cases: meta_len > 512, meta_len < 4, bad atyp, truncated meta,
        //    general mux (sid != 0 or network = TCP), opt Error, oversized/long domain encode
        let mut over_meta = vec![0x02, 0x01]; // meta_len = 513 > 512
        over_meta.extend_from_slice(&vec![0u8; 513]);
        assert!(read_xudp_frame(&mut std::io::Cursor::new(over_meta))
            .await
            .is_err());

        assert!(
            read_xudp_frame(&mut std::io::Cursor::new(vec![0x00, 0x03, 0, 0, 1]))
                .await
                .is_err()
        );
        // Truncated IPv4 (atyp=1 with only 2 IP bytes)
        assert!(read_xudp_frame(&mut std::io::Cursor::new(vec![
            0x00,
            0x0A,
            0,
            0,
            XUDP_STATUS_NEW,
            0,
            XUDP_NET_UDP,
            0,
            53,
            1,
            127,
            0
        ]))
        .await
        .is_err());
        // Bad atyp = 9
        assert!(read_xudp_frame(&mut std::io::Cursor::new(vec![
            0x00,
            0x08,
            0,
            0,
            XUDP_STATUS_NEW,
            0,
            XUDP_NET_UDP,
            0,
            53,
            9
        ]))
        .await
        .is_err());
        // General mux: session_id = 1
        let gm_sid = read_xudp_frame(&mut std::io::Cursor::new(vec![
            0x00,
            0x0C,
            0x00,
            0x01,
            XUDP_STATUS_NEW,
            0,
            XUDP_NET_UDP,
            0,
            53,
            1,
            127,
            0,
            0,
            1,
        ]))
        .await
        .expect_err("non-zero session_id must error");
        assert!(
            gm_sid.to_string().contains("general mux not implemented"),
            "unexpected err: {gm_sid}"
        );
        // General mux: network = 1 (TCP)
        let gm_tcp = read_xudp_frame(&mut std::io::Cursor::new(vec![
            0x00,
            0x0C,
            0x00,
            0x00,
            XUDP_STATUS_NEW,
            0,
            1,
            0,
            80,
            1,
            127,
            0,
            0,
            1,
        ]))
        .await
        .expect_err("TCP network must error");
        assert!(
            gm_tcp.to_string().contains("general mux not implemented"),
            "unexpected err: {gm_tcp}"
        );
        // opt Error
        assert!(read_xudp_frame(&mut std::io::Cursor::new(vec![
            0x00,
            0x04,
            0,
            0,
            XUDP_STATUS_END,
            XUDP_OPT_ERROR,
        ]))
        .await
        .is_err());
        // Encode caps
        assert!(encode_xudp_frame(
            XUDP_STATUS_KEEP,
            XUDP_OPT_DATA,
            Some(&v4),
            None,
            Some(&vec![0u8; 65536])
        )
        .is_err());
        assert!(encode_xudp_frame(
            XUDP_STATUS_KEEP,
            XUDP_OPT_DATA,
            Some(&Addr::Domain("x".repeat(256), 53)),
            None,
            Some(b"ok"),
        )
        .is_err());

        // 4) Direct inbound handle_vless cmd=3 checks:
        //    - KeepAlive (with opt Data padding) skipped before & between packets
        //    - Server echoes client's GlobalID on first New reply, then Keep without GlobalID
        //    - End closes cleanly with Ok(())
        let uuid = parse_uuid("12121212-3434-5656-7878-9a9a9a9a9a9a").unwrap();
        let users = vec![VlessUser {
            uuid,
            flow: String::new(),
        }];
        {
            let (mut client, server) = tokio::io::duplex(65536);
            let h = tokio::spawn(handle_vless(
                VisionWire::boxed(Box::pin(server)),
                "xudp-unit",
                users.clone(),
                udp_test_router(),
            ));
            // VLESS cmd=3 header (no port/addr!)
            let mut hdr = vec![0u8];
            hdr.extend_from_slice(&uuid);
            hdr.push(0); // addon_len = 0
            hdr.push(VLESS_CMD_MUX);
            client.write_all(&hdr).await.unwrap();
            // KeepAlive with opt=Data padding BEFORE New
            let ka_pad = encode_xudp_frame(
                XUDP_STATUS_KEEPALIVE,
                XUDP_OPT_DATA,
                None,
                None,
                Some(b"pad-before-new"),
            )
            .unwrap();
            client.write_all(&ka_pad).await.unwrap();
            // First data frame: New + GlobalID
            let f_new = encode_xudp_frame(
                XUDP_STATUS_NEW,
                XUDP_OPT_DATA,
                Some(&v4),
                Some(gid),
                Some(b"one"),
            )
            .unwrap();
            client.write_all(&f_new).await.unwrap();
            client.flush().await.unwrap();

            // Read VLESS [0, 0] response header
            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, [0u8, 0u8]);

            // First reply must be New echoing client's GlobalID
            let r1 = tokio::time::timeout(Duration::from_secs(2), read_xudp_frame(&mut client))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(r1.status, XUDP_STATUS_NEW);
            assert_eq!(r1.global_id, Some(gid));
            assert_eq!(r1.addr, Some(v4.clone()));
            assert_eq!(r1.payload, Some(b"one".to_vec()));

            // KeepAlive without data, then Keep frame to domain
            let ka_plain = encode_xudp_frame(XUDP_STATUS_KEEPALIVE, 0, None, None, None).unwrap();
            let f_keep = encode_xudp_frame(
                XUDP_STATUS_KEEP,
                XUDP_OPT_DATA,
                Some(&dom),
                None,
                Some(b"two"),
            )
            .unwrap();
            client.write_all(&ka_plain).await.unwrap();
            client.write_all(&f_keep).await.unwrap();
            client.flush().await.unwrap();

            // Second reply must be Keep with no GlobalID
            let r2 = tokio::time::timeout(Duration::from_secs(2), read_xudp_frame(&mut client))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(r2.status, XUDP_STATUS_KEEP);
            assert_eq!(r2.global_id, None);
            assert_eq!(r2.addr, Some(dom.clone()));
            assert_eq!(r2.payload, Some(b"two".to_vec()));

            // Send End -> server closes cleanly with Ok(())
            let f_end = encode_xudp_frame(XUDP_STATUS_END, 0, None, None, None).unwrap();
            client.write_all(&f_end).await.unwrap();
            client.flush().await.unwrap();
            let srv_res = tokio::time::timeout(Duration::from_secs(2), h)
                .await
                .unwrap()
                .unwrap();
            assert!(srv_res.is_ok(), "End must close cleanly, got {srv_res:?}");
        }

        // 5) Keep before New must return explicit error
        {
            let (mut client, server) = tokio::io::duplex(4096);
            let h = tokio::spawn(handle_vless(
                VisionWire::boxed(Box::pin(server)),
                "xudp-unit",
                users.clone(),
                udp_test_router(),
            ));
            let mut hdr = vec![0u8];
            hdr.extend_from_slice(&uuid);
            hdr.push(0);
            hdr.push(VLESS_CMD_MUX);
            client.write_all(&hdr).await.unwrap();
            let f_keep = encode_xudp_frame(
                XUDP_STATUS_KEEP,
                XUDP_OPT_DATA,
                Some(&v4),
                None,
                Some(b"bad"),
            )
            .unwrap();
            client.write_all(&f_keep).await.unwrap();
            client.flush().await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(2), h)
                .await
                .unwrap()
                .unwrap()
                .expect_err("Keep before New must error");
            assert!(
                err.to_string().contains("Keep"),
                "unexpected Keep-before-New error: {err}"
            );
        }

        // 6) Inbound cmd=2 + Vision stays rejected; cmd=4 stays rejected; cmd=3 flow mismatch rejected
        {
            let vision_users = vec![VlessUser {
                uuid,
                flow: FLOW_VISION.to_string(),
            }];
            let (mut client, server) = tokio::io::duplex(4096);
            let h = tokio::spawn(handle_vless(
                VisionWire::boxed(Box::pin(server)),
                "xudp-unit",
                vision_users.clone(),
                udp_test_router(),
            ));
            let addons = encode_vless_addons(FLOW_VISION);
            let mut hdr = vec![0u8];
            hdr.extend_from_slice(&uuid);
            hdr.push(addons.len() as u8);
            hdr.extend_from_slice(&addons);
            hdr.push(VLESS_CMD_UDP);
            hdr.extend_from_slice(&53u16.to_be_bytes());
            hdr.extend_from_slice(&encode_addr_vless(&v4).unwrap());
            client.write_all(&hdr).await.unwrap();
            client.flush().await.unwrap();
            assert!(h.await.unwrap().is_err(), "cmd=2 + Vision must be rejected");

            // cmd=3 with Vision user but empty client flow must be rejected
            let (mut client, server) = tokio::io::duplex(4096);
            let h = tokio::spawn(handle_vless(
                VisionWire::boxed(Box::pin(server)),
                "xudp-unit",
                vision_users,
                udp_test_router(),
            ));
            let mut hdr = vec![0u8];
            hdr.extend_from_slice(&uuid);
            hdr.push(0);
            hdr.push(VLESS_CMD_MUX);
            client.write_all(&hdr).await.unwrap();
            client.flush().await.unwrap();
            assert!(
                h.await.unwrap().is_err(),
                "cmd=3 Vision user with empty client flow must error"
            );

            // cmd=4 must be rejected
            let (mut client, server) = tokio::io::duplex(4096);
            let h = tokio::spawn(handle_vless(
                VisionWire::boxed(Box::pin(server)),
                "xudp-unit",
                users,
                udp_test_router(),
            ));
            let mut hdr = vec![0u8];
            hdr.extend_from_slice(&uuid);
            hdr.push(0);
            hdr.push(4);
            client.write_all(&hdr).await.unwrap();
            client.flush().await.unwrap();
            assert!(h.await.unwrap().is_err(), "cmd=4 must be rejected");
        }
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

    #[tokio::test]
    async fn anytls_heartbeat_does_not_renew_pool_deadline() {
        let (mut client, server) = tokio::io::duplex(65536);
        let handler = tokio::spawn(handle_anytls_with_pool_deadline(
            Box::pin(server),
            "anytls-in",
            vec!["pool-pw".to_string()],
            direct_router(),
            Duration::from_millis(300),
            None,
        ));
        // Auth: sha256(password) + padding_len 0.
        client.write_all(&Sha256::digest(b"pool-pw")).await.unwrap();
        client.write_all(&0u16.to_be_bytes()).await.unwrap();
        client.flush().await.unwrap();
        // Heartbeat every 50ms: each gets a response, but the
        // absolute 300ms pool deadline must still close it.
        let heartbeats = tokio::spawn(async move {
            loop {
                if anytls_write_frame(&mut client, ANYTLS_HEARTBEAT_REQ, 0, &[])
                    .await
                    .is_err()
                {
                    break;
                }
                let mut buf = [0u8; 7];
                if client.read_exact(&mut buf).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let got = tokio::time::timeout(Duration::from_secs(2), handler)
            .await
            .expect("heartbeating pool connection not closed at deadline")
            .unwrap();
        assert!(got.is_err(), "pool deadline must error, got {got:?}");
        heartbeats.abort();
    }

    #[test]
    fn naive_outbound_validation_merged_semantics() {
        // Naive outbound lives in proto_naive (H2/H3 + UoT true-wired);
        // B-branch explicit-error validation was ported there, relaxing
        // quic/udp_over_tcp/insecure_concurrency/windows to real support.
        let reg = Registry::default();
        let build = |cfg: &Value| crate::proto_naive::build_outbound(cfg, &reg);
        let base = || {
            json!({
                "type": "naive", "tag": "naive-out",
                "server": "example.com", "server_port": 443,
                "username": "alice", "password": "secret",
                "tls": {"enabled": true, "server_name": "cdn.example.com"}
            })
        };
        assert!(build(&base()).unwrap().is_some());
        for (k, v) in [
            ("quic", json!(true)),
            ("insecure_concurrency", json!(99)),
            ("udp_over_tcp", json!({"enabled": true, "version": 2})),
            ("stream_receive_window", json!(6291456)),
            ("connection_rotation_interval", json!("5m")),
        ] {
            let mut cfg = base();
            cfg[k] = v;
            assert!(build(&cfg).unwrap().is_some(), "{k} must be supported");
        }
        for (k, v) in [
            ("quic", json!("true")),
            ("quic_congestion_control", json!("bogus")),
            ("quic_congestion_control", json!("bbr2")),
            ("insecure_concurrency", json!(-1)),
            ("udp_over_tcp", json!({"enabled": true, "version": 3})),
            ("username", json!(123)),
            ("multiplex", json!({"enabled": true})),
        ] {
            let mut cfg = base();
            cfg[k] = v.clone();
            assert!(build(&cfg).is_err(), "{k}={v} must error");
        }
        let mut cfg = base();
        cfg["tls"] = json!({"enabled": true, "insecure": true});
        assert!(build(&cfg).is_err());
        let mut cfg = base();
        cfg["tls"] = json!({"enabled": true, "utls": {"enabled": true, "fingerprint": "chrome"}});
        assert!(build(&cfg).is_err());
    }

    #[tokio::test]
    async fn anytls_udp_uot_loopback_and_param_validation() {
        // padding_scheme validation
        assert!(anytls_padding_scheme(
            &json!({"padding_scheme": ["stop=8", "0=30-30", "2=400-500,c,500-1000"]})
        )
        .unwrap()
        .is_some());
        assert!(anytls_padding_scheme(&json!({"padding_scheme": ["bogus"]})).is_err());
        assert!(anytls_padding_scheme(&json!({"padding_scheme": ["0=500-100"]})).is_err());
        assert!(anytls_padding_scheme(&json!({"padding_scheme": []}))
            .unwrap()
            .is_none());
        // idle pool params: defaults ok, non-default explicit error
        assert!(validate_anytls_outbound(
            &json!({"idle_session_timeout": "30s", "min_idle_session": 0})
        )
        .is_ok());
        assert!(validate_anytls_outbound(&json!({"min_idle_session": 2})).is_err());
        assert!(validate_anytls_outbound(&json!({"idle_session_timeout": "60s"})).is_err());

        let port = {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            ln.local_addr().unwrap().port()
        };
        let router = udp_test_router();
        let inbound = json!({
            "type": "anytls", "tag": "anytls-in", "listen": "127.0.0.1",
            "listen_port": port,
            "users": [{"name": "u", "password": "pw-anytls"}],
            "padding_scheme": ["stop=8", "0=30-30"]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(inbound, router).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let ob = build_outbound(&json!({
            "type": "anytls", "tag": "anytls-out", "server": "127.0.0.1",
            "server_port": port, "password": "pw-anytls"
        }))
        .unwrap()
        .unwrap();
        let dest = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let sess = ob.dial_udp(&dest).await.unwrap();
        sess.send(&dest, b"anytls-udp-1").await.unwrap();
        let (from, got) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, dest);
        assert_eq!(got, b"anytls-udp-1");
        // second destination over same UoT session (non-connect)
        let dest2 = Addr::Domain("echo.example.test".into(), 53);
        sess.send(&dest2, b"anytls-udp-2").await.unwrap();
        let (from2, got2) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from2, dest2);
        assert_eq!(got2, b"anytls-udp-2");
        srv.abort();
    }

    #[tokio::test]
    async fn vless_trojan_anytls_strict_config_type_and_range_validation() {
        let uuid = "11111111-2222-3333-4444-555555555555";

        // Outbounds: wrong types (incl. default-like), wraps, nested objects
        let bad_outbounds: Vec<(&str, Value)> = vec![
            (
                "uuid",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": 12345}),
            ),
            (
                "flow",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "flow": false}),
            ),
            (
                "packet_encoding",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "packet_encoding": 0}),
            ),
            (
                "server_port",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 65537, "uuid": uuid}),
            ),
            (
                "server_port",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 0, "uuid": uuid}),
            ),
            (
                "tls",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "tls": []}),
            ),
            (
                "enabled",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "tls": {"enabled": 0}}),
            ),
            (
                "transport",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "transport": false}),
            ),
            (
                "type",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "transport": {"type": 123}}),
            ),
            (
                "multiplex",
                json!({"type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": 443, "uuid": uuid, "multiplex": []}),
            ),
            (
                "password",
                json!({"type": "trojan", "tag": "tr", "server": "127.0.0.1", "server_port": 443, "password": 123}),
            ),
            (
                "flow",
                json!({"type": "trojan", "tag": "tr", "server": "127.0.0.1", "server_port": 443, "password": "pw", "flow": false}),
            ),
            (
                "server_port",
                json!({"type": "trojan", "tag": "tr", "server": "127.0.0.1", "server_port": 65537, "password": "pw"}),
            ),
            (
                "password",
                json!({"type": "anytls", "tag": "at", "server": "127.0.0.1", "server_port": 443, "password": false}),
            ),
            (
                "min_idle_session",
                json!({"type": "anytls", "tag": "at", "server": "127.0.0.1", "server_port": 443, "password": "pw", "min_idle_session": "5"}),
            ),
            (
                "min_idle_session",
                json!({"type": "anytls", "tag": "at", "server": "127.0.0.1", "server_port": 443, "password": "pw", "min_idle_session": ""}),
            ),
            (
                "min_idle_session",
                json!({"type": "anytls", "tag": "at", "server": "127.0.0.1", "server_port": 443, "password": "pw", "min_idle_session": 4294967296u64}),
            ),
            (
                "idle_session_timeout",
                json!({"type": "anytls", "tag": "at", "server": "127.0.0.1", "server_port": 443, "password": "pw", "idle_session_timeout": "NaN"}),
            ),
        ];
        for (field, cfg) in bad_outbounds {
            let err = build_outbound(&cfg)
                .err()
                .unwrap_or_else(|| panic!("expected outbound error for {field}: {cfg}"));
            assert!(
                err.to_string().contains(field),
                "expected outbound error mentioning {field}, got: {err}"
            );
        }

        // Inbounds (VLESS, Trojan, AnyTLS): both serve_inbound startup AND direct handle_stream
        let router = direct_router();
        let bad_inbounds: Vec<(&str, Value)> = vec![
            // VLESS-TYPE-01 exact cases
            (
                "flow",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "uuid": uuid, "flow": false}),
            ),
            (
                "flow",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"uuid": uuid, "flow": false}]}),
            ),
            (
                "decryption",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"uuid": uuid}], "decryption": false}),
            ),
            (
                "users",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "users": {}}),
            ),
            (
                "users[0]",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "users": ["not-an-object"]}),
            ),
            (
                "uuid",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"uuid": uuid}, {"uuid": 123}]}),
            ),
            (
                "listen_port",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 65537, "users": [{"uuid": uuid}]}),
            ),
            (
                "listen",
                json!({"type": "vless", "tag": "vli", "listen": 123, "listen_port": 10443, "users": [{"uuid": uuid}]}),
            ),
            (
                "tls",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"uuid": uuid}], "tls": []}),
            ),
            (
                "type",
                json!({"type": "vless", "tag": "vli", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"uuid": uuid}], "transport": {"type": false}}),
            ),
            // Trojan inbound
            (
                "flow",
                json!({"type": "trojan", "tag": "tri", "listen": "127.0.0.1", "listen_port": 10443, "password": "pw", "flow": false}),
            ),
            (
                "flow",
                json!({"type": "trojan", "tag": "tri", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"password": "pw", "flow": 123}]}),
            ),
            (
                "users[0]",
                json!({"type": "trojan", "tag": "tri", "listen": "127.0.0.1", "listen_port": 10443, "users": [null]}),
            ),
            (
                "password",
                json!({"type": "trojan", "tag": "tri", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"password": "ok"}, {"password": 123}]}),
            ),
            (
                "listen_port",
                json!({"type": "trojan", "tag": "tri", "listen": "127.0.0.1", "listen_port": 65537, "password": "pw"}),
            ),
            // AnyTLS inbound
            (
                "users[0]",
                json!({"type": "anytls", "tag": "ati", "listen": "127.0.0.1", "listen_port": 10443, "users": ["pw"]}),
            ),
            (
                "password",
                json!({"type": "anytls", "tag": "ati", "listen": "127.0.0.1", "listen_port": 10443, "users": [{"password": false}]}),
            ),
            (
                "padding_scheme",
                json!({"type": "anytls", "tag": "ati", "listen": "127.0.0.1", "listen_port": 10443, "password": "pw", "padding_scheme": false}),
            ),
            (
                "listen_port",
                json!({"type": "anytls", "tag": "ati", "listen": "127.0.0.1", "listen_port": 65537, "password": "pw"}),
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
            if cfg["type"] == "anytls" {
                let err_v = validate_anytls_inbound(&cfg).err().unwrap_or_else(|| {
                    panic!("expected validate_anytls_inbound error for {field}: {cfg}")
                });
                assert!(
                    err_v.to_string().contains(field),
                    "validate_anytls_inbound error should mention {field}, got: {err_v}"
                );
            }
        }
    }
}
