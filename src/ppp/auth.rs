//! PPP Authentication Protocols: PAP (RFC 1334), CHAP-MD5 (RFC 1994), and
//! MS-CHAPv2 (RFC 2759) + MPPE key derivation (RFC 3079 §3.3–3.4).
//!
//! Legacy cryptographic primitives (`md4`, `des`) are strictly confined to the
//! MS-CHAPv2 interoperability boundary here; all secret comparisons use constant-time
//! equality via `subtle::ConstantTimeEq`.

use super::frame::{decode_ctrl, encode_ctrl, encode_frame, PROTO_CHAP, PROTO_PAP};
use super::PppRole;
use anyhow::{anyhow, Result};
use des::cipher::{BlockCipherEncrypt, KeyInit};
use des::Des;
use md4::{Digest as Md4Digest, Md4};
use sha1::{Digest as Sha1Digest, Sha1};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

/// PAP codes (RFC 1334).
pub const PAP_AUTH_REQ: u8 = 1;
pub const PAP_AUTH_ACK: u8 = 2;
pub const PAP_AUTH_NAK: u8 = 3;

/// CHAP / MS-CHAPv2 codes (RFC 1994 / RFC 2759).
pub const CHAP_CHALLENGE: u8 = 1;
pub const CHAP_RESPONSE: u8 = 2;
pub const CHAP_SUCCESS: u8 = 3;
pub const CHAP_FAILURE: u8 = 4;

/// Negotiated PPP authentication method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PppAuthMethod {
    Pap,
    ChapMd5,
    MsChapV2,
}

/// MPPE initial session keys derived from MS-CHAPv2 (RFC 3079 §3.3–3.4).
///
/// Field semantics are fixed from the client perspective so both client and server
/// construct the identical 32-byte SSTP HLAK (`client_send_key || client_recv_key`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MppeKeys {
    /// Client-to-server send key (= server receive key), 16 bytes.
    pub client_send_key: [u8; 16],
    /// Client-to-server receive key (= server send key), 16 bytes.
    pub client_recv_key: [u8; 16],
}

/// Result emitted upon successful PPP authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PppAuthResult {
    pub username: String,
    pub method: PppAuthMethod,
    /// Always `Some` for `MsChapV2`; `None` for `Pap` and `ChapMd5`.
    pub mppe_keys: Option<MppeKeys>,
}

// ============================================================================
// RFC 2759 MS-CHAPv2 + RFC 3079 MPPE Cryptographic Primitives
// ============================================================================

/// Strip optional `DOMAIN\` prefix per RFC 2759 §8.2 ("excluding any prepended domain name").
pub(super) fn mschapv2_bare_username(username: &str) -> &str {
    match username.rfind('\\') {
        Some(idx) => &username[idx + 1..],
        None => username,
    }
}

/// RFC 2759 §8.3: `NtPasswordHash = MD4(UTF16LE(password))`.
pub(super) fn nt_password_hash(password: &str) -> [u8; 16] {
    let mut utf16le = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let digest = Md4::digest(&utf16le);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// RFC 2759 §8.4: `PasswordHashHash = MD4(NtPasswordHash)`.
pub(super) fn hash_nt_password_hash(password_hash: &[u8; 16]) -> [u8; 16] {
    let digest = Md4::digest(password_hash);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// RFC 2759 §8.2: `ChallengeHash = SHA1(PeerChallenge || AuthChallenge || UserName)[0..8]`.
pub(super) fn challenge_hash(
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> [u8; 8] {
    let bare = mschapv2_bare_username(username);
    let mut hasher = Sha1::new();
    hasher.update(peer_challenge);
    hasher.update(auth_challenge);
    hasher.update(bare.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// RFC 2759 §8.6: Expand 7-byte key into 8-byte odd-parity DES key and encrypt one 8-byte block.
pub(super) fn des_encrypt_block(clear: &[u8; 8], key7: &[u8; 7]) -> [u8; 8] {
    let mut key8 = [0u8; 8];
    key8[0] = key7[0] & 0xFE;
    key8[1] = ((key7[0] << 7) | (key7[1] >> 1)) & 0xFE;
    key8[2] = ((key7[1] << 6) | (key7[2] >> 2)) & 0xFE;
    key8[3] = ((key7[2] << 5) | (key7[3] >> 3)) & 0xFE;
    key8[4] = ((key7[3] << 4) | (key7[4] >> 4)) & 0xFE;
    key8[5] = ((key7[4] << 3) | (key7[5] >> 5)) & 0xFE;
    key8[6] = ((key7[5] << 2) | (key7[6] >> 6)) & 0xFE;
    key8[7] = (key7[6] << 1) & 0xFE;
    for b in &mut key8 {
        if b.count_ones() % 2 == 0 {
            *b |= 1;
        }
    }
    let cipher = Des::new_from_slice(&key8).expect("8-byte DES key");
    let mut block = (*clear).into();
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 8];
    out.copy_from_slice(&block);
    out
}

/// RFC 2759 §8.5: `ChallengeResponse(Challenge[8], PasswordHash[16]) -> Response[24]`.
pub(super) fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; 24] {
    let mut z_hash = [0u8; 21];
    z_hash[..16].copy_from_slice(password_hash);

    let mut resp = [0u8; 24];
    let k0: &[u8; 7] = z_hash[0..7].try_into().unwrap();
    let k1: &[u8; 7] = z_hash[7..14].try_into().unwrap();
    let k2: &[u8; 7] = z_hash[14..21].try_into().unwrap();
    resp[0..8].copy_from_slice(&des_encrypt_block(challenge, k0));
    resp[8..16].copy_from_slice(&des_encrypt_block(challenge, k1));
    resp[16..24].copy_from_slice(&des_encrypt_block(challenge, k2));
    resp
}

/// RFC 2759 §8.1: `GenerateNTResponse`.
#[cfg(test)]
pub(super) fn generate_nt_response(
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
    username: &str,
    password: &str,
) -> [u8; 24] {
    let ch = challenge_hash(peer_challenge, auth_challenge, username);
    let pw_hash = nt_password_hash(password);
    challenge_response(&ch, &pw_hash)
}

const MAGIC_AUTH_RESP_1: &[u8] = b"Magic server to client signing constant";
const MAGIC_AUTH_RESP_2: &[u8] = b"Pad to make it do more than one iteration";

/// RFC 2759 §8.7: `GenerateAuthenticatorResponse` (returns raw 20-byte digest).
pub(super) fn generate_authenticator_response(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> [u8; 20] {
    let mut h1 = Sha1::new();
    h1.update(password_hash_hash);
    h1.update(nt_response);
    h1.update(MAGIC_AUTH_RESP_1);
    let digest1 = h1.finalize();

    let ch = challenge_hash(peer_challenge, auth_challenge, username);
    let mut h2 = Sha1::new();
    h2.update(digest1);
    h2.update(ch);
    h2.update(MAGIC_AUTH_RESP_2);
    let digest2 = h2.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest2);
    out
}

/// Format RFC 2759 §8.7 AuthenticatorResponse string `S=<40 UPPERCASE HEX>`.
pub(super) fn format_authenticator_response(digest: &[u8; 20]) -> String {
    format!("S={}", hex::encode_upper(digest))
}

/// Parse `S=<40HEX>` from an MS-CHAPv2 Success message (may include trailing ` M=...`).
pub(super) fn parse_authenticator_response(msg: &str) -> Result<[u8; 20]> {
    let token = msg
        .split_ascii_whitespace()
        .find(|t| t.starts_with("S=") || t.starts_with("s="))
        .ok_or_else(|| anyhow!("mschapv2: Success packet missing 'S=' authenticator response"))?;
    let hex_part = &token[2..];
    if hex_part.len() != 40 {
        return Err(anyhow!(
            "mschapv2: invalid authenticator response length {} (expected 40 hex chars)",
            hex_part.len()
        ));
    }
    let decoded =
        hex::decode(hex_part).map_err(|e| anyhow!("mschapv2: invalid hex in S= response: {e}"))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&decoded);
    Ok(out)
}

const MPPE_MAGIC1: &[u8] = b"This is the MPPE Master Key";
const MPPE_MAGIC2: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
const MPPE_MAGIC3: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";

/// RFC 3079 §3.3: `GetMasterKey(PasswordHashHash, NTResponse) -> [u8; 16]`.
pub(super) fn mppe_master_key(password_hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 16] {
    let mut h = Sha1::new();
    h.update(password_hash_hash);
    h.update(nt_response);
    h.update(MPPE_MAGIC1);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// RFC 3079 §3.4: `GetAsymmetricStartKey(MasterKey, 16, is_send, is_server)`.
pub fn mppe_asymmetric_start_key(master_key: &[u8; 16], magic: &[u8]) -> [u8; 16] {
    let pad1 = [0x00u8; 40];
    let pad2 = [0xF2u8; 40];
    let mut h = Sha1::new();
    h.update(master_key);
    h.update(pad1);
    h.update(magic);
    h.update(pad2);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Derive both 16-byte MPPE keys from `PasswordHashHash` and `NTResponse`.
pub(super) fn derive_mppe_keys(password_hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> MppeKeys {
    let master = mppe_master_key(password_hash_hash, nt_response);
    MppeKeys {
        client_send_key: mppe_asymmetric_start_key(&master, MPPE_MAGIC2),
        client_recv_key: mppe_asymmetric_start_key(&master, MPPE_MAGIC3),
    }
}

/// Constant-time byte-slice equality helper.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

// ============================================================================
// PPP Auth State Machine (PAP / CHAP-MD5 / MS-CHAPv2)
// ============================================================================

/// Credentials supplied to the PPP authentication engine.
#[derive(Clone, Debug)]
pub enum PppCredentials {
    /// Client credentials.
    Client { username: String, password: String },
    /// Server user database (`username -> password`).
    Server {
        users: HashMap<String, String>,
        server_name: String,
    },
}

#[derive(Clone, Debug)]
pub struct AuthOutcome {
    pub outgoing_frames: Vec<Vec<u8>>,
    pub succeeded: Option<PppAuthResult>,
    pub failed: Option<String>,
}

impl AuthOutcome {
    fn empty() -> Self {
        Self {
            outgoing_frames: Vec::new(),
            succeeded: None,
            failed: None,
        }
    }
}

pub struct PppAuthState {
    role: PppRole,
    method: PppAuthMethod,
    creds: PppCredentials,
    acfc: bool,
    pfc: bool,
    /// Pending CHAP/MS-CHAPv2 challenge state.
    pending_id: Option<u8>,
    auth_challenge: Option<[u8; 16]>,
    peer_challenge: Option<[u8; 16]>,
    nt_response: Option<[u8; 24]>,
    password_hash_hash: Option<[u8; 16]>,
    chap_md5_challenge: Option<Vec<u8>>,
    pub completed: Option<PppAuthResult>,
}

impl PppAuthState {
    pub fn new(
        role: PppRole,
        method: PppAuthMethod,
        creds: PppCredentials,
        acfc: bool,
        pfc: bool,
    ) -> Self {
        Self {
            role,
            method,
            creds,
            acfc,
            pfc,
            pending_id: None,
            auth_challenge: None,
            peer_challenge: None,
            nt_response: None,
            password_hash_hash: None,
            chap_md5_challenge: None,
            completed: None,
        }
    }

    /// Start authentication after LCP reaches `Opened`.
    /// - Client starts PAP (`Authenticate-Request`); waits for server Challenge in CHAP/MS-CHAPv2.
    /// - Server starts CHAP/MS-CHAPv2 (`Challenge`); waits for client Request in PAP.
    pub fn start(&mut self) -> Result<Vec<Vec<u8>>> {
        let mut frames = Vec::new();
        match (self.role, self.method) {
            (PppRole::Client, PppAuthMethod::Pap) => {
                let id = 1u8;
                let (u, p) = {
                    let (u, p) = self.client_creds()?;
                    if u.len() > 255 || p.len() > 255 {
                        return Err(anyhow!("pap: username/password exceeds 255 bytes"));
                    }
                    (u.to_string(), p.to_string())
                };
                self.pending_id = Some(id);
                let mut data = Vec::with_capacity(2 + u.len() + p.len());
                data.push(u.len() as u8);
                data.extend_from_slice(u.as_bytes());
                data.push(p.len() as u8);
                data.extend_from_slice(p.as_bytes());
                let ctrl = encode_ctrl(PAP_AUTH_REQ, id, &data);
                frames.push(encode_frame(PROTO_PAP, &ctrl, self.acfc, self.pfc));
            }
            (PppRole::Server, PppAuthMethod::ChapMd5) => {
                let id = 1u8;
                let challenge: [u8; 16] = rand::random();
                self.pending_id = Some(id);
                self.chap_md5_challenge = Some(challenge.to_vec());
                let name = self.server_name();
                let mut data = Vec::with_capacity(1 + 16 + name.len());
                data.push(16);
                data.extend_from_slice(&challenge);
                data.extend_from_slice(name.as_bytes());
                let ctrl = encode_ctrl(CHAP_CHALLENGE, id, &data);
                frames.push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));
            }
            (PppRole::Server, PppAuthMethod::MsChapV2) => {
                let id = 1u8;
                let challenge: [u8; 16] = rand::random();
                self.pending_id = Some(id);
                self.auth_challenge = Some(challenge);
                let name = self.server_name();
                let mut data = Vec::with_capacity(1 + 16 + name.len());
                data.push(16);
                data.extend_from_slice(&challenge);
                data.extend_from_slice(name.as_bytes());
                let ctrl = encode_ctrl(CHAP_CHALLENGE, id, &data);
                frames.push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));
            }
            _ => {}
        }
        Ok(frames)
    }

    fn client_creds(&self) -> Result<(&str, &str)> {
        match &self.creds {
            PppCredentials::Client { username, password } => Ok((username, password)),
            PppCredentials::Server { .. } => Err(anyhow!("ppp auth: server creds in client role")),
        }
    }

    fn server_lookup(&self, username: &str) -> Option<&str> {
        match &self.creds {
            PppCredentials::Server { users, .. } => users
                .get(username)
                .or_else(|| users.get(mschapv2_bare_username(username)))
                .map(|s| s.as_str()),
            PppCredentials::Client { .. } => None,
        }
    }

    fn server_name(&self) -> &str {
        match &self.creds {
            PppCredentials::Server { server_name, .. } => server_name,
            PppCredentials::Client { .. } => "sing-box",
        }
    }

    pub fn handle_frame(&mut self, protocol: u16, payload: &[u8]) -> Result<AuthOutcome> {
        let mut out = AuthOutcome::empty();
        match (self.method, protocol) {
            (PppAuthMethod::Pap, PROTO_PAP) => self.handle_pap(payload, &mut out)?,
            (PppAuthMethod::ChapMd5, PROTO_CHAP) => self.handle_chap_md5(payload, &mut out)?,
            (PppAuthMethod::MsChapV2, PROTO_CHAP) => self.handle_mschapv2(payload, &mut out)?,
            _ => {
                out.failed = Some(format!(
                    "ppp auth: unexpected protocol 0x{protocol:04x} for method {:?}",
                    self.method
                ));
            }
        }
        Ok(out)
    }

    fn handle_pap(&mut self, payload: &[u8], out: &mut AuthOutcome) -> Result<()> {
        let pkt = decode_ctrl(payload)?;
        match (self.role, pkt.code) {
            (PppRole::Server, PAP_AUTH_REQ) => {
                if pkt.data.is_empty() {
                    return Err(anyhow!("pap: truncated request"));
                }
                let ulen = pkt.data[0] as usize;
                if 1 + ulen >= pkt.data.len() {
                    return Err(anyhow!("pap: truncated username/password length"));
                }
                let user = std::str::from_utf8(&pkt.data[1..1 + ulen])
                    .map_err(|_| anyhow!("pap: non-UTF-8 username"))?
                    .to_string();
                let plen = pkt.data[1 + ulen] as usize;
                if 2 + ulen + plen > pkt.data.len() {
                    return Err(anyhow!("pap: truncated password"));
                }
                let pass = &pkt.data[2 + ulen..2 + ulen + plen];
                let ok = self
                    .server_lookup(&user)
                    .is_some_and(|expected| ct_eq_bytes(expected.as_bytes(), pass));
                if ok {
                    let msg = b"Login ok";
                    let mut d = Vec::with_capacity(1 + msg.len());
                    d.push(msg.len() as u8);
                    d.extend_from_slice(msg);
                    let ctrl = encode_ctrl(PAP_AUTH_ACK, pkt.id, &d);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_PAP, &ctrl, self.acfc, self.pfc));
                    let res = PppAuthResult {
                        username: user,
                        method: PppAuthMethod::Pap,
                        mppe_keys: None,
                    };
                    self.completed = Some(res.clone());
                    out.succeeded = Some(res);
                } else {
                    let msg = b"Authentication failed";
                    let mut d = Vec::with_capacity(1 + msg.len());
                    d.push(msg.len() as u8);
                    d.extend_from_slice(msg);
                    let ctrl = encode_ctrl(PAP_AUTH_NAK, pkt.id, &d);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_PAP, &ctrl, self.acfc, self.pfc));
                    out.failed = Some(format!("pap: invalid credentials for user '{user}'"));
                }
            }
            (PppRole::Client, PAP_AUTH_ACK) => {
                if self.pending_id != Some(pkt.id) {
                    return Err(anyhow!(
                        "pap: unexpected Authenticate-Ack id {} (expected {:?})",
                        pkt.id,
                        self.pending_id
                    ));
                }
                let (u, _) = self.client_creds()?;
                let res = PppAuthResult {
                    username: u.to_string(),
                    method: PppAuthMethod::Pap,
                    mppe_keys: None,
                };
                self.completed = Some(res.clone());
                out.succeeded = Some(res);
            }
            (PppRole::Client, PAP_AUTH_NAK) => {
                let msg = if !pkt.data.is_empty() {
                    let mlen = (pkt.data[0] as usize).min(pkt.data.len() - 1);
                    String::from_utf8_lossy(&pkt.data[1..1 + mlen]).into_owned()
                } else {
                    String::new()
                };
                out.failed = Some(format!("pap: authentication rejected by peer ({msg})"));
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_chap_md5(&mut self, payload: &[u8], out: &mut AuthOutcome) -> Result<()> {
        let pkt = decode_ctrl(payload)?;
        match (self.role, pkt.code) {
            (PppRole::Client, CHAP_CHALLENGE) => {
                if pkt.data.is_empty() {
                    return Err(anyhow!("chap-md5: empty challenge"));
                }
                let vsize = pkt.data[0] as usize;
                if 1 + vsize > pkt.data.len() || vsize == 0 {
                    return Err(anyhow!("chap-md5: invalid challenge size {vsize}"));
                }
                let challenge = &pkt.data[1..1 + vsize];
                let (u, p) = self.client_creds()?;
                let mut ctx = md5::Context::new();
                ctx.consume([pkt.id]);
                ctx.consume(p.as_bytes());
                ctx.consume(challenge);
                let digest = ctx.compute();
                let mut data = Vec::with_capacity(1 + 16 + u.len());
                data.push(16);
                data.extend_from_slice(&digest.0);
                data.extend_from_slice(u.as_bytes());
                let ctrl = encode_ctrl(CHAP_RESPONSE, pkt.id, &data);
                out.outgoing_frames
                    .push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));
                self.pending_id = Some(pkt.id);
            }
            (PppRole::Server, CHAP_RESPONSE) => {
                if self.pending_id != Some(pkt.id) {
                    return Err(anyhow!("chap-md5: response id mismatch"));
                }
                if pkt.data.is_empty() {
                    return Err(anyhow!("chap-md5: empty response"));
                }
                let vsize = pkt.data[0] as usize;
                if vsize != 16 || 1 + vsize > pkt.data.len() {
                    return Err(anyhow!("chap-md5: invalid response value size {vsize}"));
                }
                let resp_val = &pkt.data[1..17];
                let user = std::str::from_utf8(&pkt.data[17..])
                    .map_err(|_| anyhow!("chap-md5: non-UTF-8 username"))?
                    .to_string();
                let challenge = self
                    .chap_md5_challenge
                    .as_deref()
                    .ok_or_else(|| anyhow!("chap-md5: missing server challenge"))?;
                let ok = self.server_lookup(&user).is_some_and(|pw| {
                    let mut ctx = md5::Context::new();
                    ctx.consume([pkt.id]);
                    ctx.consume(pw.as_bytes());
                    ctx.consume(challenge);
                    let expected = ctx.compute();
                    ct_eq_bytes(&expected.0, resp_val)
                });
                if ok {
                    let ctrl = encode_ctrl(CHAP_SUCCESS, pkt.id, b"CHAP authentication succeeded");
                    out.outgoing_frames
                        .push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));
                    let res = PppAuthResult {
                        username: user,
                        method: PppAuthMethod::ChapMd5,
                        mppe_keys: None,
                    };
                    self.completed = Some(res.clone());
                    out.succeeded = Some(res);
                } else {
                    let ctrl = encode_ctrl(CHAP_FAILURE, pkt.id, b"CHAP authentication failed");
                    out.outgoing_frames
                        .push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));
                    out.failed = Some(format!("chap-md5: invalid credentials for user '{user}'"));
                }
            }
            (PppRole::Client, CHAP_SUCCESS) => {
                if self.pending_id != Some(pkt.id) {
                    return Err(anyhow!(
                        "chap-md5: unexpected Success id {} (expected {:?})",
                        pkt.id,
                        self.pending_id
                    ));
                }
                let (u, _) = self.client_creds()?;
                let res = PppAuthResult {
                    username: u.to_string(),
                    method: PppAuthMethod::ChapMd5,
                    mppe_keys: None,
                };
                self.completed = Some(res.clone());
                out.succeeded = Some(res);
            }
            (PppRole::Client, CHAP_FAILURE) => {
                let msg = String::from_utf8_lossy(&pkt.data);
                out.failed = Some(format!("chap-md5: authentication failed ({msg})"));
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_mschapv2(&mut self, payload: &[u8], out: &mut AuthOutcome) -> Result<()> {
        let pkt = decode_ctrl(payload)?;
        match (self.role, pkt.code) {
            (PppRole::Client, CHAP_CHALLENGE) => {
                if pkt.data.is_empty() {
                    return Err(anyhow!("mschapv2: empty challenge"));
                }
                let vsize = pkt.data[0] as usize;
                if vsize != 16 || 1 + vsize > pkt.data.len() {
                    return Err(anyhow!(
                        "mschapv2: invalid auth challenge size {vsize} (expected 16)"
                    ));
                }
                let mut auth_challenge = [0u8; 16];
                auth_challenge.copy_from_slice(&pkt.data[1..17]);
                let peer_challenge: [u8; 16] = rand::random();
                let (u, p) = self.client_creds()?;
                let pw_hash = nt_password_hash(p);
                let pw_hash_hash = hash_nt_password_hash(&pw_hash);
                let ch = challenge_hash(&peer_challenge, &auth_challenge, u);
                let nt_resp = challenge_response(&ch, &pw_hash);

                // Value-Size (49) || Peer-Challenge(16) || Reserved(8) || NT-Response(24) || Flags(1) || Name
                let mut data = Vec::with_capacity(1 + 49 + u.len());
                data.push(49);
                data.extend_from_slice(&peer_challenge);
                data.extend_from_slice(&[0u8; 8]);
                data.extend_from_slice(&nt_resp);
                data.push(0); // Flags = 0
                data.extend_from_slice(u.as_bytes());
                let ctrl = encode_ctrl(CHAP_RESPONSE, pkt.id, &data);
                out.outgoing_frames
                    .push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));

                self.pending_id = Some(pkt.id);
                self.auth_challenge = Some(auth_challenge);
                self.peer_challenge = Some(peer_challenge);
                self.nt_response = Some(nt_resp);
                self.password_hash_hash = Some(pw_hash_hash);
            }
            (PppRole::Server, CHAP_RESPONSE) => {
                if self.pending_id != Some(pkt.id) {
                    return Err(anyhow!("mschapv2: response id mismatch"));
                }
                if pkt.data.is_empty() {
                    return Err(anyhow!("mschapv2: empty response"));
                }
                let vsize = pkt.data[0] as usize;
                if vsize != 49 || 1 + 49 > pkt.data.len() {
                    return Err(anyhow!(
                        "mschapv2: invalid response value size {vsize} (expected 49)"
                    ));
                }
                let mut peer_challenge = [0u8; 16];
                peer_challenge.copy_from_slice(&pkt.data[1..17]);
                let mut nt_resp = [0u8; 24];
                nt_resp.copy_from_slice(&pkt.data[25..49]);
                let user = std::str::from_utf8(&pkt.data[50..])
                    .map_err(|_| anyhow!("mschapv2: non-UTF-8 username"))?
                    .to_string();
                let auth_challenge = self
                    .auth_challenge
                    .ok_or_else(|| anyhow!("mschapv2: missing server auth challenge"))?;

                let verified = self.server_lookup(&user).and_then(|pw| {
                    let pw_hash = nt_password_hash(pw);
                    let ch = challenge_hash(&peer_challenge, &auth_challenge, &user);
                    let expected = challenge_response(&ch, &pw_hash);
                    if ct_eq_bytes(&expected, &nt_resp) {
                        Some(hash_nt_password_hash(&pw_hash))
                    } else {
                        None
                    }
                });

                if let Some(pw_hash_hash) = verified {
                    let auth_resp = generate_authenticator_response(
                        &pw_hash_hash,
                        &nt_resp,
                        &peer_challenge,
                        &auth_challenge,
                        &user,
                    );
                    let msg = format_authenticator_response(&auth_resp);
                    let ctrl = encode_ctrl(CHAP_SUCCESS, pkt.id, msg.as_bytes());
                    out.outgoing_frames
                        .push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));

                    let mppe_keys = derive_mppe_keys(&pw_hash_hash, &nt_resp);
                    let res = PppAuthResult {
                        username: user,
                        method: PppAuthMethod::MsChapV2,
                        mppe_keys: Some(mppe_keys),
                    };
                    self.completed = Some(res.clone());
                    out.succeeded = Some(res);
                } else {
                    let fail_msg = b"E=691 R=0 V=3 M=Authentication failed";
                    let ctrl = encode_ctrl(CHAP_FAILURE, pkt.id, fail_msg);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_CHAP, &ctrl, self.acfc, self.pfc));
                    out.failed = Some(format!("mschapv2: invalid credentials for user '{user}'"));
                }
            }
            (PppRole::Client, CHAP_SUCCESS) => {
                if self.pending_id != Some(pkt.id) {
                    return Err(anyhow!(
                        "mschapv2: unexpected Success id {} (expected {:?})",
                        pkt.id,
                        self.pending_id
                    ));
                }
                // Mutual authentication (RFC 2759 §8.7): MUST verify server's S=<40HEX>
                // in constant time to prevent MITM / rogue server impersonation.
                let auth_challenge = self
                    .auth_challenge
                    .ok_or_else(|| anyhow!("mschapv2: unexpected Success without challenge"))?;
                let peer_challenge = self
                    .peer_challenge
                    .ok_or_else(|| anyhow!("mschapv2: unexpected Success without peer challenge"))?;
                let nt_resp = self
                    .nt_response
                    .ok_or_else(|| anyhow!("mschapv2: unexpected Success without NT-Response"))?;
                let pw_hash_hash = self
                    .password_hash_hash
                    .ok_or_else(|| anyhow!("mschapv2: missing PasswordHashHash"))?;
                let (u, _) = self.client_creds()?;

                let msg = std::str::from_utf8(&pkt.data)
                    .map_err(|_| anyhow!("mschapv2: non-UTF-8 Success message"))?;
                let got_digest = parse_authenticator_response(msg)?;
                let expected_digest = generate_authenticator_response(
                    &pw_hash_hash,
                    &nt_resp,
                    &peer_challenge,
                    &auth_challenge,
                    u,
                );
                if !ct_eq_bytes(&got_digest, &expected_digest) {
                    out.failed = Some(
                        "mschapv2: server AuthenticatorResponse verification failed (possible MITM)"
                            .to_string(),
                    );
                    return Ok(());
                }
                let mppe_keys = derive_mppe_keys(&pw_hash_hash, &nt_resp);
                let res = PppAuthResult {
                    username: u.to_string(),
                    method: PppAuthMethod::MsChapV2,
                    mppe_keys: Some(mppe_keys),
                };
                self.completed = Some(res.clone());
                out.succeeded = Some(res);
            }
            (PppRole::Client, CHAP_FAILURE) => {
                let msg = String::from_utf8_lossy(&pkt.data);
                out.failed = Some(format!("mschapv2: authentication failed ({msg})"));
            }
            _ => {}
        }
        Ok(())
    }
}
