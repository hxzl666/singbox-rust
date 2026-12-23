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

//! `type: psiphon` outbound configuration (SPIKE_OUTBOUND.md §2, §5, §6.3, §7).
//!
//! Only the configuration surface required by the scaffold task is modelled:
//! `type` (must be `"psiphon"`), `tag`, `egress_region`, and `protocols`.
//! Unknown fields are rejected (SPIKE_OUTBOUND §6.1: strict parsing, unknown
//! key would be quarantined).
//!
//! TODO(unverified): the exact sing-box field names and defaults are a
//! proposal (SPIKE_OUTBOUND §5/§6.3); only `OSSH` is confirmed as a tunnel
//! protocol value (SPIKE_PROTOCOL §4.1). Other protocol names listed there
//! (`SSH`, `TLS-OSSH`, `SHADOWSOCKS-OSSH`, QUIC/meek variants) are not
//! enabled in this spike.
//! TODO(follow-up): `data_directory` / `data-dir`, common dialer fields
//! (`detour`, `bind_interface`, ...) and `handshake_timeout` are not modelled
//! yet (SPIKE_OUTBOUND §5, §7.1).

use serde::Deserialize;
use std::fmt;
use thiserror::Error;

/// Tunnel protocol selected for an outbound instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Obfuscated SSH (`TUNNEL_PROTOCOL_OBFUSCATED_SSH = "OSSH"`, SPIKE_PROTOCOL §4.1).
    Ossh,
    /// OSSH over TLS (`"TLS-OSSH"`).
    TlsOssh,
    /// Unfronted meek over OSSH (`"UNFRONTED-MEEK-OSSH"`, shorthand `"UNFRONTED-MEEK"`).
    UnfrontedMeek,
    /// Unfronted meek over HTTPS/OSSH (`"UNFRONTED-MEEK-HTTPS-OSSH"`).
    UnfrontedMeekHttps,
}

impl Protocol {
    /// Wire/config name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Ossh => "OSSH",
            Protocol::TlsOssh => "TLS-OSSH",
            Protocol::UnfrontedMeek => "UNFRONTED-MEEK-OSSH",
            Protocol::UnfrontedMeekHttps => "UNFRONTED-MEEK-HTTPS-OSSH",
        }
    }

    /// Parse a protocol name. Accepts the full names plus the
    /// `"UNFRONTED-MEEK"` shorthand for [`Protocol::UnfrontedMeek`].
    pub fn parse(name: &str) -> Result<Self, ConfigError> {
        match name {
            "OSSH" => Ok(Protocol::Ossh),
            "TLS-OSSH" => Ok(Protocol::TlsOssh),
            "UNFRONTED-MEEK-OSSH" | "UNFRONTED-MEEK" => Ok(Protocol::UnfrontedMeek),
            "UNFRONTED-MEEK-HTTPS-OSSH" => Ok(Protocol::UnfrontedMeekHttps),
            other => Err(ConfigError::UnsupportedProtocol(other.to_string())),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("invalid outbound config JSON: {0}")]
    InvalidJson(String),
    #[error("outbound `type` must be \"psiphon\", got `{0}`")]
    WrongType(String),
    #[error("outbound `tag` must be a non-empty string")]
    EmptyTag,
    #[error("`egress_region` must be a non-empty string when present")]
    EmptyEgressRegion,
    #[error("`protocols` must contain at least one protocol")]
    EmptyProtocols,
    #[error("`propagation_channel_id` must be a non-empty string when present")]
    EmptyPropagationChannelId,
    #[error("`sponsor_id` must be a non-empty string when present")]
    EmptySponsorId,
    #[error("unsupported protocol `{0}`")]
    UnsupportedProtocol(String),
    #[error("duplicate protocol `{0}`")]
    DuplicateProtocol(String),
}

/// Raw serde shape used for strict parsing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(rename = "type")]
    kind: String,
    tag: Option<String>,
    egress_region: Option<String>,
    protocols: Option<Vec<String>>,
    propagation_channel_id: Option<String>,
    sponsor_id: Option<String>,
}

/// Validated `type: psiphon` outbound configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundConfig {
    /// Unique outbound tag; also the basis for per-instance isolation
    /// (SPIKE_OUTBOUND §7.1). Renaming the tag means a new identity.
    pub tag: String,
    /// Optional egress region, e.g. `"US"`. Empty string is rejected.
    pub egress_region: Option<String>,
    /// Protocols to try, in order. Non-empty and de-duplicated.
    pub protocols: Vec<Protocol>,
    /// Psiphon client propagation channel id (SPIKE_PROTOCOL §3.4, unconditionally
    /// sent in `psiphon-handshake`). Optional in the config layer; no default is
    /// fabricated here.
    pub propagation_channel_id: Option<String>,
    /// Psiphon client sponsor id (SPIKE_PROTOCOL §3.1/§3.4). Optional in config.
    pub sponsor_id: Option<String>,
}

impl std::fmt::Debug for OutboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundConfig")
            .field("tag", &self.tag)
            .field("egress_region", &self.egress_region)
            .field("protocols", &self.protocols)
            .field(
                "propagation_channel_id",
                &self
                    .propagation_channel_id
                    .as_ref()
                    .map(|v| format!("<redacted len={}>", v.len())),
            )
            .field(
                "sponsor_id",
                &self
                    .sponsor_id
                    .as_ref()
                    .map(|v| format!("<redacted len={}>", v.len())),
            )
            .finish()
    }
}

impl OutboundConfig {
    /// Parse and validate a sing-box style JSON object.
    ///
    /// `protocols` defaults to `["OSSH"]` when omitted.
    pub fn from_json_str(json: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig =
            serde_json::from_str(json).map_err(|e| ConfigError::InvalidJson(e.to_string()))?;

        if raw.kind != "psiphon" {
            return Err(ConfigError::WrongType(raw.kind));
        }

        let tag = raw.tag.unwrap_or_default();
        let tag = tag.trim().to_string();
        if tag.is_empty() {
            return Err(ConfigError::EmptyTag);
        }

        let egress_region = match raw.egress_region {
            None => None,
            Some(region) => {
                let region = region.trim().to_string();
                if region.is_empty() {
                    return Err(ConfigError::EmptyEgressRegion);
                }
                Some(region)
            }
        };

        let names = raw
            .protocols
            .unwrap_or_else(|| vec![Protocol::Ossh.as_str().to_string()]);
        if names.is_empty() {
            return Err(ConfigError::EmptyProtocols);
        }
        let mut protocols = Vec::with_capacity(names.len());
        for name in names {
            let protocol = Protocol::parse(&name)?;
            if protocols.contains(&protocol) {
                return Err(ConfigError::DuplicateProtocol(name));
            }
            protocols.push(protocol);
        }

        let propagation_channel_id = match raw.propagation_channel_id {
            None => None,
            Some(value) => {
                let value = value.trim().to_string();
                if value.is_empty() {
                    return Err(ConfigError::EmptyPropagationChannelId);
                }
                Some(value)
            }
        };
        let sponsor_id = match raw.sponsor_id {
            None => None,
            Some(value) => {
                let value = value.trim().to_string();
                if value.is_empty() {
                    return Err(ConfigError::EmptySponsorId);
                }
                Some(value)
            }
        };

        Ok(Self {
            tag,
            egress_region,
            protocols,
            propagation_channel_id,
            sponsor_id,
        })
    }

    /// Protocol names in config order.
    pub fn protocol_names(&self) -> Vec<&'static str> {
        self.protocols.iter().map(|p| p.as_str()).collect()
    }

    /// Value for `OutboundInfo.addr` / exit identity (SPIKE_OUTBOUND §7.2).
    ///
    /// Shape: `psiphon://<region>/<protocols>/<tag>`, using `"unspecified"`
    /// when no egress region is configured. Matches [`crate::Instance::exit_identity`].
    /// TODO(unverified): final literal is a proposal; Dart/App side must be
    /// kept in sync if this becomes part of the wire contract (§8.6).
    pub fn exit_identity(&self) -> String {
        let region = self.egress_region.as_deref().unwrap_or("unspecified");
        format!(
            "psiphon://{}/{}/{}",
            region,
            self.protocol_names().join(","),
            self.tag
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config_with_default_protocol() {
        let cfg = OutboundConfig::from_json_str(r#"{"type":"psiphon","tag":"psi-us"}"#).unwrap();
        assert_eq!(cfg.tag, "psi-us");
        assert_eq!(cfg.egress_region, None);
        assert_eq!(cfg.protocols, vec![Protocol::Ossh]);
        assert_eq!(cfg.protocol_names(), vec!["OSSH"]);
    }

    #[test]
    fn parses_full_config() {
        let cfg = OutboundConfig::from_json_str(
            r#"{"type":"psiphon","tag":"psi-us","egress_region":"US","protocols":["OSSH"]}"#,
        )
        .unwrap();
        assert_eq!(cfg.tag, "psi-us");
        assert_eq!(cfg.egress_region.as_deref(), Some("US"));
        assert_eq!(cfg.exit_identity(), "psiphon://US/OSSH/psi-us");
    }

    #[test]
    fn exit_identity_without_region() {
        let cfg = OutboundConfig::from_json_str(r#"{"type":"psiphon","tag":"t"}"#).unwrap();
        assert_eq!(cfg.exit_identity(), "psiphon://unspecified/OSSH/t");
    }

    #[test]
    fn rejects_wrong_type() {
        let err = OutboundConfig::from_json_str(r#"{"type":"openvpn","tag":"t"}"#).unwrap_err();
        assert_eq!(err, ConfigError::WrongType("openvpn".into()));
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = OutboundConfig::from_json_str(
            r#"{"type":"psiphon","tag":"t","server":"1.2.3.4"}"#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidJson(_)));
    }

    #[test]
    fn rejects_empty_tag_and_region() {
        assert_eq!(
            OutboundConfig::from_json_str(r#"{"type":"psiphon"}"#).unwrap_err(),
            ConfigError::EmptyTag
        );
        assert_eq!(
            OutboundConfig::from_json_str(r#"{"type":"psiphon","tag":"  "}"#).unwrap_err(),
            ConfigError::EmptyTag
        );
        assert_eq!(
            OutboundConfig::from_json_str(
                r#"{"type":"psiphon","tag":"t","egress_region":"  "}"#
            )
            .unwrap_err(),
            ConfigError::EmptyEgressRegion
        );
    }

    #[test]
    fn rejects_bad_protocol_lists() {
        assert_eq!(
            OutboundConfig::from_json_str(r#"{"type":"psiphon","tag":"t","protocols":[]}"#)
                .unwrap_err(),
            ConfigError::EmptyProtocols
        );
        assert_eq!(
            OutboundConfig::from_json_str(
                r#"{"type":"psiphon","tag":"t","protocols":["MEOW"]}"#
            )
            .unwrap_err(),
            ConfigError::UnsupportedProtocol("MEOW".into())
        );
        assert_eq!(
            OutboundConfig::from_json_str(
                r#"{"type":"psiphon","tag":"t","protocols":["OSSH","OSSH"]}"#
            )
            .unwrap_err(),
            ConfigError::DuplicateProtocol("OSSH".into())
        );
    }

    #[test]
    fn parses_client_identity_fields() {
        let cfg = OutboundConfig::from_json_str(
            r#"{"type":"psiphon","tag":"psi-us","propagation_channel_id":"24BCA4EE20BEB92C","sponsor_id":"721AE60D76700F5A"}"#,
        )
        .unwrap();
        assert_eq!(cfg.propagation_channel_id.as_deref(), Some("24BCA4EE20BEB92C"));
        assert_eq!(cfg.sponsor_id.as_deref(), Some("721AE60D76700F5A"));

        assert_eq!(
            OutboundConfig::from_json_str(
                r#"{"type":"psiphon","tag":"t","propagation_channel_id":"  "}"#
            )
            .unwrap_err(),
            ConfigError::EmptyPropagationChannelId
        );
        assert_eq!(
            OutboundConfig::from_json_str(r#"{"type":"psiphon","tag":"t","sponsor_id":""}"#)
                .unwrap_err(),
            ConfigError::EmptySponsorId
        );
    }

    #[test]
    fn debug_redacts_propagation_and_sponsor_ids() {
        let cfg = OutboundConfig::from_json_str(
            r#"{"type":"psiphon","tag":"t","propagation_channel_id":"PROP-SECRET-ID","sponsor_id":"SPONSOR-SECRET-ID"}"#,
        )
        .unwrap();
        let text = format!("{cfg:?}");
        assert!(!text.contains("PROP-SECRET-ID"), "{text}");
        assert!(!text.contains("SPONSOR-SECRET-ID"), "{text}");
        assert!(text.contains("<redacted"), "{text}");
    }

    #[test]
    fn protocol_round_trip() {
        assert_eq!(Protocol::parse("OSSH").unwrap(), Protocol::Ossh);
        assert_eq!(Protocol::Ossh.to_string(), "OSSH");
    }

    #[test]
    fn parses_all_supported_protocols() {
        let cases = [
            ("OSSH", Protocol::Ossh, "OSSH"),
            ("TLS-OSSH", Protocol::TlsOssh, "TLS-OSSH"),
            (
                "UNFRONTED-MEEK-OSSH",
                Protocol::UnfrontedMeek,
                "UNFRONTED-MEEK-OSSH",
            ),
            ("UNFRONTED-MEEK", Protocol::UnfrontedMeek, "UNFRONTED-MEEK-OSSH"),
            (
                "UNFRONTED-MEEK-HTTPS-OSSH",
                Protocol::UnfrontedMeekHttps,
                "UNFRONTED-MEEK-HTTPS-OSSH",
            ),
        ];
        for (input, expected, canonical) in cases {
            let parsed = Protocol::parse(input).unwrap();
            assert_eq!(parsed, expected, "{input}");
            assert_eq!(parsed.as_str(), canonical, "{input}");
            assert_eq!(parsed.to_string(), canonical, "{input}");
            assert_eq!(Protocol::parse(canonical).unwrap(), expected, "{canonical}");
        }
        assert_eq!(
            Protocol::parse("MEOW").unwrap_err(),
            ConfigError::UnsupportedProtocol("MEOW".into())
        );
    }
}
