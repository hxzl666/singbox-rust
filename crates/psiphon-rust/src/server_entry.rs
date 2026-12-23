/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire format, and state machine semantics are derived from
 * Psiphon Inc.'s `psiphon-tunnel-core` (commit 515c9365b86dda204e0759e870f2ba6690e043f4),
 * which is licensed under the GNU General Public License v3.0 or later.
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

//! `ServerEntry` decoding (SPIKE_PROTOCOL.md §4).
//!
//! Wire format (§4.2):
//!
//! ```text
//! encoded = hex( "<ipAddress> <webServerPort> <webServerSecret> <webServerCertificate> <JSON>" )
//! ```
//!
//! The first four segments are a legacy prefix; the JSON body carries the
//! actual entry fields. Unknown JSON fields are preserved in
//! [`ServerEntry::fields`] so nothing is silently dropped.
//!
//! TODO(unverified): field names/types below follow SPIKE_PROTOCOL §4.1 table
//! (commit 515c9365b86dda204e0759e870f2ba6690e043f4) and have not been
//! cross-checked against a real `server-entry.dat` produced by `psiphond`.
//! Only the OSSH subset is typed; the rest stays in `fields`.

use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2_10::Sha256;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

use crate::config::Protocol;

/// Error type for `ServerEntry` decoding/validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServerEntryError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("hex-decoded entry is not valid UTF-8: {0}")]
    InvalidUtf8(String),
    #[error("expected 4 legacy prefix fields followed by a JSON body")]
    MalformedFormat,
    #[error("invalid JSON body: {0}")]
    InvalidJson(String),
    #[error("JSON body must be an object")]
    NotAnObject,
    #[error("missing or invalid required field `{0}`")]
    MissingField(&'static str),
    #[error("invalid IP address `{0}`")]
    InvalidIp(String),
    #[error("field `{field}` has wrong JSON type")]
    WrongType { field: &'static str },
    #[error("field `{field}` value {value} is out of range for a port")]
    PortOutOfRange { field: &'static str, value: i64 },
    #[error("entry has no usable sshObfuscatedPort")]
    MissingOsshPort,
    #[error("entry has no usable dial port for protocol `{0}`")]
    MissingDialPort(Protocol),
    #[error("entry has no sshObfuscatedKey")]
    MissingOsshKey,
    #[error("entry has no meekObfuscatedKey")]
    MissingMeekObfuscatedKey,
    #[error("entry has no meekCookieEncryptionPublicKey")]
    MissingMeekCookiePublicKey,
    #[error("meekCookieEncryptionPublicKey is not valid standard base64 decoding to 32 bytes")]
    InvalidMeekCookiePublicKey,
    #[error("entry has no sshUsername")]
    MissingSshUsername,
    #[error("entry has no sshPassword")]
    MissingSshPassword,
    #[error("entry has no sshHostKey")]
    MissingSshHostKey,
    #[error("sshHostKey is not a valid base64-encoded SSH wire public key")]
    InvalidSshHostKey,
    #[error("entry is missing required capability `{0}`")]
    MissingCapability(&'static str),
    #[error("invalid server entry list: {0}")]
    InvalidList(String),
}

/// Legacy prefix of the hex-encoded server entry (§4.2).
///
/// TODO(unverified): when the entry has no web server certificate the four
/// prefix fields collapse to `"0 0 0 0"` (§4.2); whether those values are ever
/// meaningful beyond placeholders was not checked against upstream code.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacyPrefix {
    pub ip_address: String,
    pub web_server_port: String,
    pub web_server_secret: String,
    pub web_server_certificate: String,
}

impl std::fmt::Debug for LegacyPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyPrefix")
            .field("ip_address", &self.ip_address)
            .field("web_server_port", &self.web_server_port)
            .field("web_server_secret", &"<redacted>")
            .field("web_server_certificate", &"<redacted>")
            .finish()
    }
}

/// Decoded server entry. Typed fields are the OSSH-relevant subset; every raw
/// JSON field is also kept in [`ServerEntry::fields`].
///
/// TODO(unverified): several fields in SPIKE_PROTOCOL §4.1 are intentionally
/// left untyped (QUIC/meek/Shadowsocks/inproxy/tactics/etc.). Adding them
/// requires checking the upstream definitions first.
#[derive(Clone, PartialEq)]
pub struct ServerEntry {
    /// Entry identifier. If absent it can be derived via [`Self::derive_tag`]
    /// from `webServerSecret` + `ipAddress` (§4.3).
    pub tag: Option<String>,
    /// Server IP address (required by §4.1: must parse as an IP).
    pub ip_address: IpAddr,
    /// String-typed legacy web API port (not an integer, §4.1).
    pub web_server_port: Option<String>,
    /// Legacy web API secret; also HMAC key for default tag derivation (§4.3).
    pub web_server_secret: Option<String>,
    /// Legacy web API certificate.
    pub web_server_certificate: Option<String>,
    /// Plain SSH port (no obfuscation).
    pub ssh_port: Option<u16>,
    /// SSH username (§3.1).
    pub ssh_username: Option<String>,
    /// SSH password; embedded into the JSON password payload (§3.1).
    pub ssh_password: Option<String>,
    /// Base64 SSH wire-format host public key, compared byte-for-byte (§3.1).
    pub ssh_host_key: Option<String>,
    /// OSSH port (§1, §3.1).
    pub ssh_obfuscated_port: Option<u16>,
    /// OSSH keyword: hex-encoded 32 random bytes, used as ASCII in key
    /// derivation (§1.2). TODO(unverified): length/hex validation against
    /// upstream not checked; only emptiness is checked for dialing.
    pub ssh_obfuscated_key: Option<String>,
    /// TLS-OSSH port (`tlsOSSHPort`).
    pub tls_ossh_port: Option<u16>,
    /// Meek fronting server port (`meekServerPort`).
    pub meek_server_port: Option<u16>,
    /// Meek cookie encryption public key (`meekCookieEncryptionPublicKey`).
    pub meek_cookie_encryption_public_key: Option<String>,
    /// Meek obfuscation key (`meekObfuscatedKey`); redacted in Debug output.
    pub meek_obfuscated_key: Option<String>,
    /// Capability list, e.g. `"ssh-api-requests"` (§3.2, §4.3).
    pub capabilities: Vec<String>,
    /// Optional egress/server region tag.
    pub region: Option<String>,
    /// Optional provider ID.
    pub provider_id: Option<String>,
    /// Ed25519 signature, base64 (not verified in this spike, §4.3).
    pub signature: Option<String>,
    /// Legacy prefix parsed from the outer hex encoding, if any.
    pub legacy_prefix: Option<LegacyPrefix>,
    /// All raw JSON fields, including unknown ones.
    pub fields: BTreeMap<String, Value>,
}

impl std::fmt::Debug for ServerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerEntry")
            .field("tag", &self.tag)
            .field("ip_address", &self.ip_address)
            .field("web_server_port", &self.web_server_port)
            .field("web_server_secret", &"<redacted>")
            .field("web_server_certificate", &"<redacted>")
            .field("ssh_port", &self.ssh_port)
            .field("ssh_username", &self.ssh_username)
            .field("ssh_password", &"<redacted>")
            .field("ssh_host_key", &self.ssh_host_key)
            .field("ssh_obfuscated_port", &self.ssh_obfuscated_port)
            .field("ssh_obfuscated_key", &"<redacted>")
            .field("tls_ossh_port", &self.tls_ossh_port)
            .field("meek_server_port", &self.meek_server_port)
            .field(
                "meek_cookie_encryption_public_key",
                &self.meek_cookie_encryption_public_key,
            )
            .field("meek_obfuscated_key", &"<redacted>")
            .field("capabilities", &self.capabilities)
            .field("region", &self.region)
            .field("provider_id", &self.provider_id)
            .field("signature", &self.signature)
            .field("legacy_prefix", &self.legacy_prefix)
            .field("fields", &"<redacted raw fields>")
            .finish()
    }
}

impl ServerEntry {
    /// Decode a single hex-encoded server entry (§4.2).
    pub fn decode(encoded: &str) -> Result<Self, ServerEntryError> {
        let trimmed = encoded.trim();
        let raw = hex::decode(trimmed).map_err(|e| ServerEntryError::InvalidHex(e.to_string()))?;
        let text = String::from_utf8(raw)
            .map_err(|e| ServerEntryError::InvalidUtf8(e.to_string()))?;

        // JSON may contain spaces; only the first four separators split the
        // legacy prefix. §4.2: SplitN(" ", 5).
        let mut parts = text.splitn(5, ' ');
        let ip = parts.next().ok_or(ServerEntryError::MalformedFormat)?;
        let web_port = parts.next().ok_or(ServerEntryError::MalformedFormat)?;
        let web_secret = parts.next().ok_or(ServerEntryError::MalformedFormat)?;
        let web_cert = parts.next().ok_or(ServerEntryError::MalformedFormat)?;
        let json = parts.next().ok_or(ServerEntryError::MalformedFormat)?;

        let mut entry = Self::from_json_str(json)?;
        // TODO(unverified): whether upstream merges/falls back to any of the
        // legacy prefix fields is not confirmed; they are only recorded here.
        entry.legacy_prefix = Some(LegacyPrefix {
            ip_address: ip.to_string(),
            web_server_port: web_port.to_string(),
            web_server_secret: web_secret.to_string(),
            web_server_certificate: web_cert.to_string(),
        });
        Ok(entry)
    }

    /// Decode a newline-separated list of hex-encoded entries (§4.2,
    /// `DecodeServerEntryList`). Blank lines are ignored.
    pub fn decode_list(encoded_list: &str) -> Result<Vec<Self>, ServerEntryError> {
        let mut out = Vec::new();
        for (idx, line) in encoded_list.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let entry = Self::decode(line).map_err(|e| {
                ServerEntryError::InvalidList(format!("line {}: {e}", idx + 1))
            })?;
            out.push(entry);
        }
        Ok(out)
    }

    /// Parse an entry directly from its JSON body.
    pub fn from_json_str(json: &str) -> Result<Self, ServerEntryError> {
        let value: Value =
            serde_json::from_str(json).map_err(|e| ServerEntryError::InvalidJson(e.to_string()))?;
        let obj = value.as_object().ok_or(ServerEntryError::NotAnObject)?;

        let ip_raw = obj
            .get("ipAddress")
            .ok_or(ServerEntryError::MissingField("ipAddress"))?
            .as_str()
            .ok_or(ServerEntryError::WrongType {
                field: "ipAddress",
            })?;
        let ip_address: IpAddr = ip_raw
            .parse()
            .map_err(|_| ServerEntryError::InvalidIp(ip_raw.to_string()))?;

        let capabilities = match obj.get("capabilities") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut caps = Vec::with_capacity(items.len());
                for item in items {
                    let s = item.as_str().ok_or(ServerEntryError::WrongType {
                        field: "capabilities",
                    })?;
                    caps.push(s.to_string());
                }
                caps
            }
            Some(_) => {
                return Err(ServerEntryError::WrongType {
                    field: "capabilities",
                })
            }
        };

        let fields: BTreeMap<String, Value> = obj
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        Ok(Self {
            tag: optional_string(obj, "tag")?,
            ip_address,
            web_server_port: optional_string(obj, "webServerPort")?,
            web_server_secret: optional_string(obj, "webServerSecret")?,
            web_server_certificate: optional_string(obj, "webServerCertificate")?,
            ssh_port: optional_port(obj, "sshPort")?,
            ssh_username: optional_string(obj, "sshUsername")?,
            ssh_password: optional_string(obj, "sshPassword")?,
            ssh_host_key: optional_string(obj, "sshHostKey")?,
            ssh_obfuscated_port: optional_port(obj, "sshObfuscatedPort")?,
            ssh_obfuscated_key: optional_string(obj, "sshObfuscatedKey")?,
            tls_ossh_port: optional_port(obj, "tlsOSSHPort")?,
            meek_server_port: optional_port(obj, "meekServerPort")?,
            meek_cookie_encryption_public_key: optional_string(
                obj,
                "meekCookieEncryptionPublicKey",
            )?,
            meek_obfuscated_key: optional_string(obj, "meekObfuscatedKey")?,
            capabilities,
            region: optional_string(obj, "region")?,
            provider_id: optional_string(obj, "providerID")?,
            signature: optional_string(obj, "signature")?,
            legacy_prefix: None,
            fields,
        })
    }

    /// Tag if present and non-empty, otherwise the HMAC-derived default from
    /// `webServerSecret` + `ipAddress` (§4.3).
    ///
    /// TODO(unverified): base64 variant/padding assumed to match Go
    /// `base64.StdEncoding` (standard alphabet, with `=` padding); not
    /// compared against an upstream test vector yet.
    pub fn resolved_tag(&self) -> Option<String> {
        if let Some(tag) = &self.tag {
            if !tag.is_empty() {
                return Some(tag.clone());
            }
        }
        let secret = self.web_server_secret.as_deref()?;
        if secret.is_empty() {
            return None;
        }
        // Use the raw JSON `ipAddress` string when available so IPv6 textual
        // normalization matches upstream (Go hashes the raw entry field).
        let ip_raw = self
            .fields
            .get("ipAddress")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| self.ip_address.to_string());
        Some(Self::derive_tag(secret, &ip_raw))
    }

    /// Default tag derivation: `base64(HMAC-SHA256(key=webServerSecret,
    /// msg=ipAddress))` (§4.3).
    pub fn derive_tag(web_server_secret: &str, ip_address: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(web_server_secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(ip_address.as_bytes());
        base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
    }

    /// Diagnostic ID = first 8 characters of the resolved tag (§4.3).
    pub fn diagnostic_id(&self) -> Option<String> {
        self.resolved_tag().map(|t| t.chars().take(8).collect())
    }

    /// Whether the entry advertises a capability (exact, case-sensitive match).
    pub fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
    }

    /// Whether the entry advertises support for `protocol`.
    ///
    /// Capability names are compared after stripping a trailing
    /// `"-PASSTHROUGH-v2"` or `"-PASSTHROUGH"` suffix. TLS-OSSH also accepts
    /// the special unfronted-meek passthrough v2 capabilities verbatim.
    ///
    /// Upstream `serverEntry.hasCapability` strips both suffixes, so the three
    /// unfronted meek HTTPS capability variants all select this protocol:
    /// `UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2` (server has passthrough enabled,
    /// v2 time-factor messages), `UNFRONTED-MEEK-HTTPS-PASSTHROUGH` (legacy
    /// passthrough server without time factor), and `UNFRONTED-MEEK-HTTPS`
    /// (no passthrough configured; clients still send a v2 message because
    /// they cannot know the server-side passthrough setting). Only the exact
    /// `-PASSTHROUGH-v2` capability additionally implies TLS-OSSH support
    /// (`capabilitySupportsTLSOSSH`).
    pub fn supports_protocol(&self, protocol: Protocol) -> bool {
        let expected = match protocol {
            Protocol::Ossh => "OSSH",
            Protocol::TlsOssh => "TLS",
            Protocol::UnfrontedMeek => "UNFRONTED-MEEK",
            Protocol::UnfrontedMeekHttps => "UNFRONTED-MEEK-HTTPS",
        };
        if self.capabilities.iter().any(|capability| {
            let base = capability
                .strip_suffix("-PASSTHROUGH-v2")
                .or_else(|| capability.strip_suffix("-PASSTHROUGH"))
                .unwrap_or(capability);
            base == expected
        }) {
            return true;
        }
        if protocol == Protocol::TlsOssh {
            return self.capabilities.iter().any(|capability| {
                capability == "UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2"
                    || capability == "UNFRONTED-MEEK-SESSION-TICKET-PASSTHROUGH-v2"
            });
        }
        false
    }

    /// Whether the entry advertises legacy passthrough for `protocol`.
    ///
    /// Mirrors upstream `ServerEntry.ProtocolUsesLegacyPassthrough`
    /// (`common/protocol/serverEntry.go`): true only when the exact
    /// capability `<PROTOCOL-CAPABILITY>-PASSTHROUGH` is present. Clients use
    /// this to pass `useTimeFactor = !LegacyPassthrough` to
    /// `MakeTLSPassthroughMessage`:
    ///
    /// * `UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2` -> false (v2 time factor)
    /// * `UNFRONTED-MEEK-HTTPS-PASSTHROUGH`    -> true  (legacy, no time factor)
    /// * `UNFRONTED-MEEK-HTTPS`                -> false (v2 time factor)
    pub fn protocol_uses_legacy_passthrough(&self, protocol: Protocol) -> bool {
        let capability = match protocol {
            Protocol::Ossh => "OSSH",
            Protocol::TlsOssh => "TLS",
            Protocol::UnfrontedMeek => "UNFRONTED-MEEK",
            Protocol::UnfrontedMeekHttps => "UNFRONTED-MEEK-HTTPS",
        };
        let legacy = format!("{capability}-PASSTHROUGH");
        self.capabilities.iter().any(|c| c == &legacy)
    }

    /// Dial port selected for `protocol`, treating port `0` as absent.
    pub fn dial_port(&self, protocol: Protocol) -> Option<u16> {
        fn nonzero(port: Option<u16>) -> Option<u16> {
            port.filter(|p| *p != 0)
        }
        match protocol {
            Protocol::Ossh => nonzero(self.ssh_obfuscated_port),
            Protocol::TlsOssh => {
                nonzero(self.tls_ossh_port).or_else(|| nonzero(self.meek_server_port))
            }
            Protocol::UnfrontedMeek | Protocol::UnfrontedMeekHttps => {
                nonzero(self.meek_server_port)
            }
        }
    }

    /// Target socket address for an OSSH dial: `ipAddress:sshObfuscatedPort`
    /// (§3.1, §6 step 1).
    pub fn ossh_endpoint(&self) -> Result<SocketAddr, ServerEntryError> {
        let port = self
            .ssh_obfuscated_port
            .filter(|p| *p != 0)
            .ok_or(ServerEntryError::MissingOsshPort)?;
        Ok(SocketAddr::new(self.ip_address, port))
    }

    /// Validate the fields required to dial `protocol` (SPIKE_PROTOCOL §4.1
    /// required subset + §3.1/§3.2 authentication and API prerequisites).
    ///
    /// Protocol support is checked against `protocol` (via
    /// [`Self::supports_protocol`]) rather than hard-coding `OSSH`, and the
    /// dial port is [`Self::dial_port`] for that protocol.
    pub fn validate_protocol(&self, protocol: Protocol) -> Result<(), ServerEntryError> {
        // OSSH keeps the historical MissingOsshPort error for workers/tests
        // written against `ossh_endpoint`; other protocols report which one.
        if self.dial_port(protocol).is_none() {
            return Err(match protocol {
                Protocol::Ossh => ServerEntryError::MissingOsshPort,
                other => ServerEntryError::MissingDialPort(other),
            });
        }
        match &self.ssh_obfuscated_key {
            Some(k) if !k.is_empty() => {}
            _ => return Err(ServerEntryError::MissingOsshKey),
        }
        match &self.ssh_username {
            Some(v) if !v.is_empty() => {}
            _ => return Err(ServerEntryError::MissingSshUsername),
        }
        match &self.ssh_password {
            Some(v) if !v.is_empty() => {}
            _ => return Err(ServerEntryError::MissingSshPassword),
        }
        let host_key = match &self.ssh_host_key {
            Some(v) if !v.is_empty() => v,
            _ => return Err(ServerEntryError::MissingSshHostKey),
        };
        // Validate the base64 blob decodes to a real SSH wire public key, not
        // merely any base64 (aligned with `HostKeyPolicy::from_psiphon_base64`).
        if russh::keys::parse_public_key_base64(host_key).is_err() {
            return Err(ServerEntryError::InvalidSshHostKey);
        }
        let capability = match protocol {
            Protocol::Ossh => "OSSH",
            Protocol::TlsOssh => "TLS",
            Protocol::UnfrontedMeek => "UNFRONTED-MEEK",
            Protocol::UnfrontedMeekHttps => "UNFRONTED-MEEK-HTTPS",
        };
        if !self.supports_protocol(protocol) {
            return Err(ServerEntryError::MissingCapability(capability));
        }
        if !self.has_capability("ssh-api-requests") {
            return Err(ServerEntryError::MissingCapability("ssh-api-requests"));
        }
        match protocol {
            Protocol::Ossh => {}
            Protocol::TlsOssh => match &self.meek_obfuscated_key {
                Some(k) if !k.is_empty() => {}
                _ => return Err(ServerEntryError::MissingMeekObfuscatedKey),
            },
            Protocol::UnfrontedMeek | Protocol::UnfrontedMeekHttps => {
                match &self.meek_obfuscated_key {
                    Some(k) if !k.is_empty() => {}
                    _ => return Err(ServerEntryError::MissingMeekObfuscatedKey),
                }
                let pubkey_b64 = match &self.meek_cookie_encryption_public_key {
                    Some(k) if !k.is_empty() => k,
                    _ => return Err(ServerEntryError::MissingMeekCookiePublicKey),
                };
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(pubkey_b64)
                    .map_err(|_| ServerEntryError::InvalidMeekCookiePublicKey)?;
                if decoded.len() != 32 {
                    return Err(ServerEntryError::InvalidMeekCookiePublicKey);
                }
            }
        }
        Ok(())
    }

    /// Validate the fields required to start an OSSH dial (SPIKE_PROTOCOL §4.1
    /// required subset + §3.1/§3.2 authentication and API prerequisites).
    pub fn validate_ossh(&self) -> Result<(), ServerEntryError> {
        self.validate_protocol(Protocol::Ossh)
    }
}

fn optional_string(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
) -> Result<Option<String>, ServerEntryError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ServerEntryError::WrongType { field }),
    }
}

fn optional_port(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
) -> Result<Option<u16>, ServerEntryError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_i64().ok_or(ServerEntryError::WrongType { field })?;
            if !(0..=u16::MAX as i64).contains(&v) {
                return Err(ServerEntryError::PortOutOfRange { field, value: v });
            }
            Ok(Some(v as u16))
        }
        Some(_) => Err(ServerEntryError::WrongType { field }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_HEX: &str = "3132372e302e302e31203020302030207b22697041646472657373223a223132372e302e302e31222c22737368506f7274223a32322c22737368557365726e616d65223a2270736970686f6e5f74657374222c2273736850617373776f7264223a22616263222c22737368486f73744b6579223a224141414143334e7a6143316c5a4449314e54453541414141494476525371747668724377643149524d46523657644d4f586b31356f6c6d35366838786f6746546857576e222c227373684f626675736361746564506f7274223a393939392c227373684f6266757363617465644b6579223a2230303131323233333434353536363737383839396161626263636464656566663030313132323333343435353636373738383939616162626363646465656666222c226361706162696c6974696573223a5b227373682d6170692d7265717565737473222c224f535348225d7d";

    #[test]
    fn decodes_hex_entry_with_zero_prefix() {
        let entry = ServerEntry::decode(SAMPLE_HEX).unwrap();
        assert_eq!(entry.ip_address, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(entry.ssh_port, Some(22));
        assert_eq!(entry.ssh_username.as_deref(), Some("psiphon_test"));
        assert_eq!(entry.ssh_password.as_deref(), Some("abc"));
        assert_eq!(
            entry.ssh_host_key.as_deref(),
            Some("AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn")
        );
        assert_eq!(entry.ssh_obfuscated_port, Some(9999));
        assert_eq!(
            entry.ssh_obfuscated_key.as_deref(),
            Some("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
        );
        assert!(entry.has_capability("ssh-api-requests"));
        assert!(entry.has_capability("OSSH"));
        assert!(!entry.has_capability("ssh-api-request"));
        let prefix = entry.legacy_prefix.as_ref().unwrap();
        assert_eq!(prefix.ip_address, "127.0.0.1");
        assert_eq!(prefix.web_server_port, "0");
        assert_eq!(prefix.web_server_secret, "0");
        assert_eq!(prefix.web_server_certificate, "0");
        assert_eq!(entry.ossh_endpoint().unwrap(), "127.0.0.1:9999".parse().unwrap());
        assert!(entry.validate_ossh().is_ok());
    }

    #[test]
    fn decodes_hex_entry_with_real_prefix_and_spaces_in_json() {
        let json = r#"{"ipAddress":"198.51.100.7","webServerPort":"8080","sshObfuscatedPort":443,"sshObfuscatedKey":"aabb","tag":"my tag"}"#;
        let text = format!("198.51.100.7 8080 topsecret certdata {json}");
        let encoded = hex::encode(text);
        let entry = ServerEntry::decode(&encoded).unwrap();
        assert_eq!(entry.tag.as_deref(), Some("my tag"));
        assert_eq!(entry.web_server_port.as_deref(), Some("8080"));
        // Legacy prefix is kept separately; no fallback merge into JSON
        // fields (TODO(unverified): upstream behavior not checked).
        assert_eq!(entry.web_server_secret, None);
        let prefix = entry.legacy_prefix.as_ref().unwrap();
        assert_eq!(prefix.web_server_secret, "topsecret");
        assert_eq!(prefix.web_server_certificate, "certdata");
        assert_eq!(entry.ossh_endpoint().unwrap(), "198.51.100.7:443".parse().unwrap());
    }

    #[test]
    fn rejects_bad_hex() {
        let err = ServerEntry::decode("zz-not-hex").unwrap_err();
        assert!(matches!(err, ServerEntryError::InvalidHex(_)));
    }

    #[test]
    fn rejects_malformed_prefix() {
        let err = ServerEntry::decode(&hex::encode("1.2.3.4 0 0 {}")).unwrap_err();
        assert_eq!(err, ServerEntryError::MalformedFormat);
    }

    #[test]
    fn rejects_missing_and_invalid_ip() {
        let err = ServerEntry::from_json_str(r#"{"sshPort":22}"#).unwrap_err();
        assert_eq!(err, ServerEntryError::MissingField("ipAddress"));

        let err = ServerEntry::from_json_str(r#"{"ipAddress":"not-an-ip"}"#).unwrap_err();
        assert_eq!(err, ServerEntryError::InvalidIp("not-an-ip".into()));
    }

    #[test]
    fn rejects_bad_field_types_and_ports() {
        let err =
            ServerEntry::from_json_str(r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":"9999"}"#)
                .unwrap_err();
        assert_eq!(
            err,
            ServerEntryError::WrongType {
                field: "sshObfuscatedPort"
            }
        );

        let err =
            ServerEntry::from_json_str(r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":70000}"#)
                .unwrap_err();
        assert_eq!(
            err,
            ServerEntryError::PortOutOfRange {
                field: "sshObfuscatedPort",
                value: 70000
            }
        );
    }

    #[test]
    fn keeps_unknown_fields() {
        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","tlsOSSHPort":443,"meekFrontingDisableSNI":true}"#,
        )
        .unwrap();
        assert_eq!(entry.fields.get("tlsOSSHPort"), Some(&serde_json::json!(443)));
        assert_eq!(
            entry.fields.get("meekFrontingDisableSNI"),
            Some(&serde_json::json!(true))
        );
    }

    #[test]
    fn derives_tag_with_hmac_sha256_base64() {
        // Expected value computed independently with Python hmac/base64.
        let tag = ServerEntry::derive_tag("secret123", "198.51.100.7");
        assert_eq!(tag, "TbkLJgRnnCHPZT4vStHYvmyHirJsUQSFavvtXJmo3Ac=");
        assert_eq!(&tag[..8], "TbkLJgRn");
    }

    #[test]
    fn resolved_tag_prefers_explicit_then_falls_back() {
        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.7","webServerSecret":"secret123"}"#,
        )
        .unwrap();
        assert_eq!(
            entry.resolved_tag().as_deref(),
            Some("TbkLJgRnnCHPZT4vStHYvmyHirJsUQSFavvtXJmo3Ac=")
        );
        assert_eq!(entry.diagnostic_id().as_deref(), Some("TbkLJgRn"));

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.7","webServerSecret":"secret123","tag":"explicit"}"#,
        )
        .unwrap();
        assert_eq!(entry.resolved_tag().as_deref(), Some("explicit"));
    }

    #[test]
    fn validate_ossh_requires_port_and_key() {
        let entry = ServerEntry::from_json_str(r#"{"ipAddress":"127.0.0.1"}"#).unwrap();
        assert_eq!(entry.ossh_endpoint().unwrap_err(), ServerEntryError::MissingOsshPort);

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb"}"#,
        )
        .unwrap();
        // Port and key alone are no longer sufficient: credentials are required.
        assert!(matches!(
            entry.validate_ossh(),
            Err(
                ServerEntryError::MissingSshUsername
                    | ServerEntryError::MissingSshPassword
                    | ServerEntryError::MissingSshHostKey
                    | ServerEntryError::InvalidSshHostKey
                    | ServerEntryError::MissingCapability(_)
            )
        ));

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":0,"sshObfuscatedKey":"aabb"}"#,
        )
        .unwrap();
        assert_eq!(entry.ossh_endpoint().unwrap_err(), ServerEntryError::MissingOsshPort);
    }

    #[test]
    fn validate_ossh_requires_credentials_hostkey_and_capabilities() {
        let base = r#""ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn","capabilities":["OSSH","ssh-api-requests"]"#;
        let ok = ServerEntry::from_json_str(&format!("{{{base}}}")).unwrap();
        assert!(ok.validate_ossh().is_ok());

        let cases = [
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshPassword":"p","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn","capabilities":["OSSH","ssh-api-requests"]}"#,
                ServerEntryError::MissingSshUsername,
            ),
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn","capabilities":["OSSH","ssh-api-requests"]}"#,
                ServerEntryError::MissingSshPassword,
            ),
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","capabilities":["OSSH","ssh-api-requests"]}"#,
                ServerEntryError::MissingSshHostKey,
            ),
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAAAAAAAAAAAAAAAAAAA==","capabilities":["OSSH","ssh-api-requests"]}"#,
                ServerEntryError::InvalidSshHostKey,
            ),
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"not*base64!","capabilities":["OSSH","ssh-api-requests"]}"#,
                ServerEntryError::InvalidSshHostKey,
            ),
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"A","capabilities":["OSSH","ssh-api-requests"]}"#,
                ServerEntryError::InvalidSshHostKey,
            ),
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn","capabilities":["ssh-api-requests"]}"#,
                ServerEntryError::MissingCapability("OSSH"),
            ),
            (
                r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn","capabilities":["OSSH"]}"#,
                ServerEntryError::MissingCapability("ssh-api-requests"),
            ),
        ];
        for (json, expected) in cases {
            let entry = ServerEntry::from_json_str(json).unwrap();
            assert_eq!(entry.validate_ossh().unwrap_err(), expected, "{json}");
        }
    }

    #[test]
    fn debug_redacts_secrets() {
        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","webServerSecret":"topsecret","sshPassword":"hunter2","sshObfuscatedKey":"deadbeefkey","meekObfuscatedKey":"meeksecretkey","sshUsername":"u"}"#,
        )
        .unwrap();
        let text = format!("{entry:?}");
        assert!(!text.contains("topsecret"));
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("deadbeefkey"));
        assert!(!text.contains("meeksecretkey"));
        assert!(text.contains("<redacted>"));
        assert!(text.contains("127.0.0.1"));
    }

    #[test]
    fn parses_typed_tls_and_meek_fields() {
        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","tlsOSSHPort":443,"meekServerPort":8443,"meekCookieEncryptionPublicKey":"cookie-key","meekObfuscatedKey":"meek-key"}"#,
        )
        .unwrap();
        assert_eq!(entry.tls_ossh_port, Some(443));
        assert_eq!(entry.meek_server_port, Some(8443));
        assert_eq!(
            entry.meek_cookie_encryption_public_key.as_deref(),
            Some("cookie-key")
        );
        assert_eq!(entry.meek_obfuscated_key.as_deref(), Some("meek-key"));
    }

    #[test]
    fn protocol_legacy_passthrough_matches_exact_legacy_capability() {
        let cases = [
            ("UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2", false),
            ("UNFRONTED-MEEK-HTTPS-PASSTHROUGH", true),
            ("UNFRONTED-MEEK-HTTPS", false),
        ];
        for (capability, expected) in cases {
            let entry = ServerEntry::from_json_str(&format!(
                r#"{{"ipAddress":"127.0.0.1","capabilities":["{capability}"]}}"#
            ))
            .unwrap();
            assert_eq!(
                entry.protocol_uses_legacy_passthrough(Protocol::UnfrontedMeekHttps),
                expected,
                "{capability}"
            );
            // Legacy passthrough is protocol-specific: none of these are
            // legacy passthrough for TLS-OSSH or plain meek.
            assert!(!entry.protocol_uses_legacy_passthrough(Protocol::TlsOssh));
            assert!(!entry.protocol_uses_legacy_passthrough(Protocol::UnfrontedMeek));
        }
    }

    #[test]
    fn supports_protocol_handles_passthrough_suffixes_and_tls_special_case() {
        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","capabilities":["OSSH-PASSTHROUGH-v2","TLS-PASSTHROUGH"]}"#,
        )
        .unwrap();
        assert!(entry.supports_protocol(Protocol::Ossh));
        assert!(entry.supports_protocol(Protocol::TlsOssh));
        assert!(!entry.supports_protocol(Protocol::UnfrontedMeek));
        assert!(!entry.supports_protocol(Protocol::UnfrontedMeekHttps));

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","capabilities":["UNFRONTED-MEEK"]}"#,
        )
        .unwrap();
        assert!(entry.supports_protocol(Protocol::UnfrontedMeek));
        assert!(!entry.supports_protocol(Protocol::UnfrontedMeekHttps));
        assert!(!entry.supports_protocol(Protocol::TlsOssh));

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","capabilities":["UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2"]}"#,
        )
        .unwrap();
        assert!(entry.supports_protocol(Protocol::TlsOssh));
        assert!(entry.supports_protocol(Protocol::UnfrontedMeekHttps));
        assert!(!entry.supports_protocol(Protocol::UnfrontedMeek));

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","capabilities":["UNFRONTED-MEEK-SESSION-TICKET-PASSTHROUGH-v2"]}"#,
        )
        .unwrap();
        assert!(entry.supports_protocol(Protocol::TlsOssh));
        assert!(!entry.supports_protocol(Protocol::UnfrontedMeek));
    }

    #[test]
    fn validate_protocol_checks_capability_and_dial_port_per_protocol() {
        let base = r#""ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"tlsOSSHPort":443,"meekServerPort":8443,"sshObfuscatedKey":"aabb","meekObfuscatedKey":"meekkey","meekCookieEncryptionPublicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn""#;

        // TLS-OSSH is validated by its own capability, not OSSH.
        let tls = ServerEntry::from_json_str(&format!(
            r#"{{{base},"capabilities":["TLS","ssh-api-requests"]}}"#
        ))
        .unwrap();
        assert!(tls.validate_protocol(Protocol::TlsOssh).is_ok());
        assert_eq!(
            tls.validate_protocol(Protocol::Ossh).unwrap_err(),
            ServerEntryError::MissingCapability("OSSH")
        );

        // Unfronted meek (HTTP and HTTPS) require their own capabilities.
        let meek = ServerEntry::from_json_str(&format!(
            r#"{{{base},"capabilities":["UNFRONTED-MEEK","ssh-api-requests"]}}"#
        ))
        .unwrap();
        assert!(meek.validate_protocol(Protocol::UnfrontedMeek).is_ok());
        assert_eq!(
            meek.validate_protocol(Protocol::UnfrontedMeekHttps)
                .unwrap_err(),
            ServerEntryError::MissingCapability("UNFRONTED-MEEK-HTTPS")
        );

        let meek_https = ServerEntry::from_json_str(&format!(
            r#"{{{base},"capabilities":["UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2","ssh-api-requests"]}}"#
        ))
        .unwrap();
        assert!(meek_https
            .validate_protocol(Protocol::UnfrontedMeekHttps)
            .is_ok());
        // The passthrough capability also advertises TLS-OSSH.
        assert!(meek_https.validate_protocol(Protocol::TlsOssh).is_ok());
        assert_eq!(
            meek_https
                .validate_protocol(Protocol::UnfrontedMeek)
                .unwrap_err(),
            ServerEntryError::MissingCapability("UNFRONTED-MEEK")
        );

        // Every protocol still requires ssh-api-requests.
        for protocol in [
            Protocol::Ossh,
            Protocol::TlsOssh,
            Protocol::UnfrontedMeek,
            Protocol::UnfrontedMeekHttps,
        ] {
            let capability = match protocol {
                Protocol::Ossh => "OSSH",
                Protocol::TlsOssh => "TLS",
                Protocol::UnfrontedMeek => "UNFRONTED-MEEK",
                Protocol::UnfrontedMeekHttps => "UNFRONTED-MEEK-HTTPS",
            };
            let entry = ServerEntry::from_json_str(&format!(
                r#"{{{base},"capabilities":["{capability}"]}}"#
            ))
            .unwrap();
            assert_eq!(
                entry.validate_protocol(protocol).unwrap_err(),
                ServerEntryError::MissingCapability("ssh-api-requests"),
                "{protocol}"
            );
        }

        // Missing dial port for the selected protocol.
        let no_meek_port = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn","capabilities":["UNFRONTED-MEEK","ssh-api-requests"]}"#,
        )
        .unwrap();
        assert_eq!(
            no_meek_port
                .validate_protocol(Protocol::UnfrontedMeek)
                .unwrap_err(),
            ServerEntryError::MissingDialPort(Protocol::UnfrontedMeek)
        );
    }

    #[test]
    fn dial_port_selects_per_protocol_and_treats_zero_as_absent() {
        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":9999,"tlsOSSHPort":443,"meekServerPort":8443}"#,
        )
        .unwrap();
        assert_eq!(entry.dial_port(Protocol::Ossh), Some(9999));
        assert_eq!(entry.dial_port(Protocol::TlsOssh), Some(443));
        assert_eq!(entry.dial_port(Protocol::UnfrontedMeek), Some(8443));
        assert_eq!(entry.dial_port(Protocol::UnfrontedMeekHttps), Some(8443));

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":0,"tlsOSSHPort":0,"meekServerPort":8443}"#,
        )
        .unwrap();
        assert_eq!(entry.dial_port(Protocol::Ossh), None);
        assert_eq!(entry.dial_port(Protocol::TlsOssh), Some(8443));
        assert_eq!(entry.dial_port(Protocol::UnfrontedMeek), Some(8443));

        let entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","meekServerPort":0}"#,
        )
        .unwrap();
        assert_eq!(entry.dial_port(Protocol::UnfrontedMeek), None);
        assert_eq!(entry.dial_port(Protocol::TlsOssh), None);
    }

    #[test]
    fn resolved_tag_uses_raw_ipv6_string_from_fields() {
        let raw = "0:0:0:0:0:0:0:1";
        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"{raw}","webServerSecret":"secret123"}}"#
        ))
        .unwrap();
        assert_eq!(
            entry.resolved_tag().as_deref(),
            Some(ServerEntry::derive_tag("secret123", raw).as_str())
        );
        assert_ne!(
            entry.resolved_tag(),
            Some(ServerEntry::derive_tag("secret123", "::1"))
        );
    }

    #[test]
    fn decodes_newline_separated_list() {
        let list = format!("{SAMPLE_HEX}\n\n{SAMPLE_HEX}\n");
        let entries = ServerEntry::decode_list(&list).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e.ssh_obfuscated_port == Some(9999)));

        let bad = format!("{SAMPLE_HEX}\nnothex");
        let err = ServerEntry::decode_list(&bad).unwrap_err();
        assert!(matches!(err, ServerEntryError::InvalidList(ref m) if m.contains("line 2")));
    }

    #[test]
    fn validate_protocol_checks_tls_and_meek_crypto_keys() {
        let valid_cookie_key = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
        let short_cookie_key = base64::engine::general_purpose::STANDARD.encode([0x42u8; 31]);
        let long_cookie_key = base64::engine::general_purpose::STANDARD.encode([0x42u8; 33]);
        let base_common = r#""ipAddress":"127.0.0.1","sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn""#;

        // Minimal TLS-OSSH entry: requires meekObfuscatedKey (cookie key not needed).
        let tls_ok = ServerEntry::from_json_str(&format!(
            r#"{{{base_common},"tlsOSSHPort":443,"meekObfuscatedKey":"obfs","capabilities":["TLS","ssh-api-requests"]}}"#
        ))
        .unwrap();
        assert!(tls_ok.validate_protocol(Protocol::TlsOssh).is_ok());

        for extra in ["", r#","meekObfuscatedKey":"""#] {
            let tls_missing = ServerEntry::from_json_str(&format!(
                r#"{{{base_common},"tlsOSSHPort":443{extra},"capabilities":["TLS","ssh-api-requests"]}}"#
            ))
            .unwrap();
            assert_eq!(
                tls_missing.validate_protocol(Protocol::TlsOssh).unwrap_err(),
                ServerEntryError::MissingMeekObfuscatedKey
            );
        }

        // Minimal UnfrontedMeek and UnfrontedMeekHttps entries.
        for (protocol, cap) in [
            (Protocol::UnfrontedMeek, "UNFRONTED-MEEK"),
            (Protocol::UnfrontedMeekHttps, "UNFRONTED-MEEK-HTTPS"),
        ] {
            let ok = ServerEntry::from_json_str(&format!(
                r#"{{{base_common},"meekServerPort":8443,"meekObfuscatedKey":"obfs","meekCookieEncryptionPublicKey":"{valid_cookie_key}","capabilities":["{cap}","ssh-api-requests"]}}"#
            ))
            .unwrap();
            assert!(ok.validate_protocol(protocol).is_ok(), "{protocol}");

            let missing_obfs = ServerEntry::from_json_str(&format!(
                r#"{{{base_common},"meekServerPort":8443,"meekCookieEncryptionPublicKey":"{valid_cookie_key}","capabilities":["{cap}","ssh-api-requests"]}}"#
            ))
            .unwrap();
            assert_eq!(
                missing_obfs.validate_protocol(protocol).unwrap_err(),
                ServerEntryError::MissingMeekObfuscatedKey
            );

            let empty_obfs = ServerEntry::from_json_str(&format!(
                r#"{{{base_common},"meekServerPort":8443,"meekObfuscatedKey":"","meekCookieEncryptionPublicKey":"{valid_cookie_key}","capabilities":["{cap}","ssh-api-requests"]}}"#
            ))
            .unwrap();
            assert_eq!(
                empty_obfs.validate_protocol(protocol).unwrap_err(),
                ServerEntryError::MissingMeekObfuscatedKey
            );

            let missing_cookie_key = ServerEntry::from_json_str(&format!(
                r#"{{{base_common},"meekServerPort":8443,"meekObfuscatedKey":"obfs","capabilities":["{cap}","ssh-api-requests"]}}"#
            ))
            .unwrap();
            assert_eq!(
                missing_cookie_key.validate_protocol(protocol).unwrap_err(),
                ServerEntryError::MissingMeekCookiePublicKey
            );

            let empty_cookie_key = ServerEntry::from_json_str(&format!(
                r#"{{{base_common},"meekServerPort":8443,"meekObfuscatedKey":"obfs","meekCookieEncryptionPublicKey":"","capabilities":["{cap}","ssh-api-requests"]}}"#
            ))
            .unwrap();
            assert_eq!(
                empty_cookie_key.validate_protocol(protocol).unwrap_err(),
                ServerEntryError::MissingMeekCookiePublicKey
            );

            for bad_key in [
                "not*valid*base64!",
                short_cookie_key.as_str(),
                long_cookie_key.as_str(),
            ] {
                let invalid_cookie = ServerEntry::from_json_str(&format!(
                    r#"{{{base_common},"meekServerPort":8443,"meekObfuscatedKey":"obfs","meekCookieEncryptionPublicKey":"{bad_key}","capabilities":["{cap}","ssh-api-requests"]}}"#
                ))
                .unwrap();
                assert_eq!(
                    invalid_cookie.validate_protocol(protocol).unwrap_err(),
                    ServerEntryError::InvalidMeekCookiePublicKey,
                    "{protocol} key={bad_key}"
                );
            }
        }
    }
}
